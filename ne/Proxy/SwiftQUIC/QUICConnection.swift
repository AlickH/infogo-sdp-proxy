import CryptoKit
import Foundation
import Network

/// 一个加密级别对应一个包号空间（0-RTT 与 1-RTT 共用 application 空间）。
enum QUICEncryptionLevel: Int, CaseIterable {
    case initial = 0
    case earlyData = 1
    case handshake = 2
    case application = 3

    var space: QUICPacketSpace {
        switch self {
        case .initial: return .initial
        case .earlyData, .application: return .application
        case .handshake: return .handshake
        }
    }
}

enum QUICPacketSpace: Int, CaseIterable {
    case initial = 0
    case handshake = 1
    case application = 2

    var encryptionLevel: QUICEncryptionLevel {
        switch self {
        case .initial: return .initial
        case .handshake: return .handshake
        case .application: return .application
        }
    }
}

/// qlog（JSON lines）。事件名沿用 qlog 的 transport:packet_sent 等，
/// 便于用 jq 或 qvis 直接查看。
final class QUICQLog {
    private let handle: FileHandle?

    init?(path: String) {
        let url = URL(fileURLWithPath: path)
        try? FileManager.default.createDirectory(at: url.deletingLastPathComponent(),
                                                 withIntermediateDirectories: true)
        FileManager.default.createFile(atPath: path, contents: nil)
        guard let handle = FileHandle(forWritingAtPath: path) else { return nil }
        self.handle = handle
    }

    deinit {
        try? handle?.close()
    }

    func event(_ name: String, _ fields: [String: Any]) {
        guard let handle else { return }
        let object: [String: Any] = [
            "time": Date().timeIntervalSince1970 * 1000,
            "name": name,
            "data": fields,
        ]
        guard let data = try? JSONSerialization.data(withJSONObject: object,
                                                    options: [.sortedKeys]) else {
            return
        }
        handle.write(data)
        handle.write(Data([0x0a]))
    }
}

struct QUICStats {
    var packetsSent = 0
    var packetsReceived = 0
    var bytesSent = 0
    var bytesReceived = 0
    var packetsLost = 0
    var ptoCount = 0
    var smoothedRTT: Double = 0
    var latestRTT: Double = 0
    var congestionWindow = 0
    var bytesInFlight = 0
    var handshakeDuration: Double = 0
    var peerMaxData: UInt64 = 0
    var peerMaxStreamsBidi: UInt64 = 0
    var negotiatedALPN = ""
    var cipherSuite: UInt16 = 0
    var datagramsSent = 0
    var datagramsReceived = 0
    var datagramsDropped = 0
    var congestionControl = ""
    var pacingRate: Double = 0
    var ackRate: Double = 1
    var sessionResumed = false
    var earlyDataOffered = false
    var earlyDataAccepted = false
    var earlyDataRejected = false
    /// 本次握手是否协商了 ECH（仅开了 ECH 的连接可能为 true）。
    var echAccepted = false
    var earlyDataBytesSent = 0
    var sessionTicketsReceived = 0
    var keyUpdates = 0
    var keyUpdateReads = 0
    var pathMigrations = 0
    var connectionIDRotations = 0
}

/// UDP 包连接层的编解码钩子（Hysteria2 的 salamander/gecko）。
///
/// QUIC 层只把「已经组好的 UDP 载荷」交给 codec：发送时 encode 返回一个或
/// 多个线上包（gecko 会把长头包分片），接收时 decode 每次消费一个线上包，
/// 分片未集齐时返回 nil。codec 的状态（gecko 的 message ID/重组表）只在
/// 连接内部队列上访问。
protocol QUICPacketTransform: AnyObject {
    func encode(_ packet: Data) -> [Data]
    func decode(_ packet: Data) -> Data?
}

/// NEW_TOKEN 地址验证令牌存储（RFC 9000 §8.1.3）：按服务器名（SNI host，
/// 无 SNI 时用目标 host）保存一个令牌，24 小时过期（与 QUICSessionCache
/// 的 maximumAge 同生命周期）。取用是一次性的（pop 后删除），与 quic-go
/// TokenStore 语义一致。仅内存：QUICSessionCache.swift 不在本次改动范围，
/// 未落盘，进程重启后需重新经历 Retry。
private final class QUICNewTokenStore: @unchecked Sendable {
    static let shared = QUICNewTokenStore()
    static let maximumAge: TimeInterval = 24 * 60 * 60

    private struct StoredToken {
        let token: [UInt8]
        let savedAt: Date
    }
    private let lock = NSLock()
    private var entries: [String: StoredToken] = [:]

    func store(token: [UInt8], forKey key: String) {
        guard !token.isEmpty, !key.isEmpty else { return }
        lock.lock()
        defer { lock.unlock() }
        entries[key] = StoredToken(token: token, savedAt: Date())
    }

    func pop(forKey key: String) -> [UInt8]? {
        lock.lock()
        defer { lock.unlock() }
        guard let entry = entries.removeValue(forKey: key) else { return nil }
        guard Date().timeIntervalSince(entry.savedAt) <= Self.maximumAge else { return nil }
        return entry.token
    }

    func remove(forKey key: String) {
        lock.lock()
        defer { lock.unlock() }
        entries.removeValue(forKey: key)
    }
}

/// SwiftQUIC 的连接。所有状态都在内部串行队列上；公开方法可从任意线程调用，
/// 回调也在该队列上执行。
final class SwiftQUICConnection: @unchecked Sendable {
    /// 默认物理出口网卡提供者（由 MergedProvider 注入 `PhysicalPath.shared.interface` / `.index`）。
    /// 对公网目标自动绑定物理网卡，避免 TUN 模式下 QUIC UDP 报文回环进 `utun`。
    nonisolated(unsafe) static var defaultPhysicalInterface: (@Sendable () -> NWInterface?)?
    nonisolated(unsafe) static var defaultPhysicalInterfaceIndex: (@Sendable () -> UInt32)?
    /// 可选协议级异常诊断回调（由 NE 主控挂接，独立单测默认 nil 零开销）。
    nonisolated(unsafe) static var diagnosticSink: (@Sendable (_ stage: String, _ message: String) -> Void)?
    enum State {
        case idle
        case connecting
        case connected
        case closing
        case closed
    }

    /// 客户端拨号，或服务端接受一条 QUIC 连接（目前只有 plaintext 支持服务端）。
    enum Role {
        case client
        case server
    }

    struct Configuration {
        /// SNI。nil/空表示不发 SNI（例如直接连 IP）。
        var serverName: String?
        var alpn: [String]
        var insecure: Bool = false
        var idleTimeout: Double = 30
        var handshakeTimeout: Double = 15
        /// 设置后把 qlog 写进该文件。
        var qlogPath: String?
        /// 单个 UDP 数据报的目标上限（QUIC 要求至少 1200）。
        var maxDatagramSize: Int = 1200
        /// 本端接收 DATAGRAM 帧的上限，写进 transport parameter
        /// `max_datagram_frame_size`（RFC 9221 §3）。0 表示不接收 DATAGRAM。
        var maxDatagramFrameSize: UInt64 = 65535
        /// 本端接收窗口。
        var initialMaxData: UInt64 = 4 * 1024 * 1024
        var initialMaxStreamData: UInt64 = 1024 * 1024
        /// 拥塞控制：newreno（默认）/ brutal。
        var congestionControl: QUICCongestionControlKind = .newReno
        /// 初始拥塞窗口（字节）。0 表示用拥塞算法的默认值（newreno 为
        /// RFC 9002 的 10×MSS = 12000B）。MASQUE 的 `cwnd` 选项（单位包）
        /// 由调用方换算成字节后填这里。
        var initialCongestionWindow: Int = 0
        /// Brutal 发送速率（bit/s，客户端→服务端）。cc=brutal 时必须 > 0。
        var brutalTXRate: UInt64 = 0
        /// Brutal 接收速率（bit/s，服务端→客户端）。只用于配置对称性。
        var brutalRXRate: UInt64 = 0
        /// 会话恢复缓存。设置后启用 TLS session ticket 缓存；有可用 ticket
        /// 且 enableEarlyData 为 true 时尝试 0-RTT。
        var sessionCache: QUICSessionCache?
        var enableEarlyData: Bool = true
        /// 握手确认后每隔多少秒自动发起一次 Key Update；0 表示不自动。
        var keyUpdateInterval: Double = 0
        /// 空闲多少秒后发一个 QUIC PING 保持 NAT 映射；0 表示关闭。
        var keepAliveInterval: Double = 0
        /// 无业务流/数据报活动超过该时长（秒）后停止发送 keep-alive PING，让 idleTimeout 自然回收连接；0 表示持续保活。
        var keepAliveMaxIdle: Double = 0
        /// UDP 包连接层编解码（Hysteria2 obfs）。nil 表示直接收发 QUIC 包。
        var packetTransform: QUICPacketTransform?
        /// 客户端证书链（leaf 在前，DER）。空表示不做客户端认证。
        var clientCertificateChainDER: [Data] = []
        /// 客户端私钥（SEC1 或 PKCS#8 DER）。
        var clientPrivateKeyDER: Data?
        /// 客户端证书 PEM（mTLS；可含多张证书，leaf 在前）。与 DER 形式二选一。
        var clientCertificatePEM: String?
        /// 客户端私钥 PEM（无密码）。与 DER 形式二选一。
        var clientPrivateKeyPEM: String?
        /// 固定服务端 leaf 证书的 SPKI（DER）。非空时握手完成后逐字节比对。
        var pinnedServerPublicKeyDER: Data?
        /// 固定服务端证书链任意一张证书的 DER SHA-256（64 位十六进制，mihomo `fingerprint`）。
        var pinnedCertificateSHA256: String?
        /// 可选：强制绑定出口网卡名（mihomo `interface-name`）。
        var interfaceName: String = ""
        /// 可选：目标解析地址族（dual / ipv4 / ipv6 / ipv4-prefer / ipv6-prefer）。
        var ipVersion: String = "dual"
        /// ECH：已解码的 ECHConfigList（含 2 字节长度前缀，见 QUICEchOptions）。
        /// nil 表示不开 ECH，ClientHello 与实现 ECH 之前完全一致。
        var echConfigList: Data?
        /// 自定义 TLS 握手。nil 时用 BoringSSL（QUICBoringSSLHandshakeProvider）。
        var handshakeProvider: ((QUICHandshakeParameters) throws -> QUICHandshakeProvider)?
        /// EasyTier `quic://` 的 plaintext 模式（quinn-plaintext 0.3.0）：
        /// 不做 TLS 握手，只交换裸 transport parameters；包不加密、不做头保护，
        /// 包尾 8 字节是 SeaHash(header+payload)。不能与 TLS 相关配置混用。
        var plaintext: Bool = false
        /// 服务端广告的 Stateless Reset token（16B）；监听器级注入时多条连接共用
        /// 同一个，监听层才能对未知 DCID 回出与广告一致的 Reset。nil 时连接自生成。
        var statelessResetToken: [UInt8]?

        init(alpn: [String]) {
            self.alpn = alpn
        }

        /// 将安全策略（insecure / 公钥 pin / 证书指纹 / ECH / mTLS 客户端证书）摘要入会话缓存键，
        /// 防止 insecure=true 或不同证书策略签发的 ticket 被跨策略复用。
        var sessionCachePolicyTag: String {
            var material = Data()
            material.append(insecure ? 1 : 0)
            if let pinned = pinnedServerPublicKeyDER, !pinned.isEmpty {
                material.append(1)
                material.append(pinned)
            } else {
                material.append(0)
            }
            if let fp = pinnedCertificateSHA256, !fp.isEmpty {
                material.append(1)
                material.append(Data(fp.lowercased().utf8))
            } else {
                material.append(0)
            }
            if let ech = echConfigList, !ech.isEmpty {
                material.append(1)
                material.append(ech)
            } else {
                material.append(0)
            }
            for cert in clientCertificateChainDER {
                material.append(cert)
            }
            if let pem = clientCertificatePEM {
                material.append(Data(pem.utf8))
            }
            let digest = SHA256.hash(data: material)
            return digest.prefix(8).map { String(format: "%02x", $0) }.joined()
        }
    }

    let host: String
    let port: UInt16
    let configuration: Configuration
    let queue: DispatchQueue

    private(set) var state: State = .idle
    private(set) var role: Role = .client
    var onStateChange: ((State) -> Void)?
    /// 对端发起的新流（H3 的服务端控制流/QPACK 流/推送流）。回调在连接队列上
    /// 执行；未设置时流入 `pendingPeerStreams`，由 `takePeerUnidirectionalStream`
    /// 拉取。
    var onPeerStream: ((SwiftQUICStream) -> Void)?
    private var pendingPeerStreams: [SwiftQUICStream] = []

    private var activePath: QUICPath?
    private var previousPath: QUICPath?
    private var pendingMigration: PendingMigration?
    /// Hysteria v1 端口跳跃：刚被替换掉的 UDP 路径，继续读迟到包。
    private var staleRebindPath: QUICPath?
    private var pendingRebind: PendingUDPPathSwitch?
    private var tls: (any QUICHandshakeProvider)?
    private var startCompletion: ((Result<Void, Error>) -> Void)?
    private var startTime: Double = 0
    private var connectedOnce = false
    /// 连接终结原因。关闭后新开的流/DATAGRAM 端点必须立刻按它失败，
    /// 否则关闭之后创建的流会把数据静默丢进空缓冲、读永远等不到回调。
    private var closeFailure: QUICError?

    // 连接 ID 与密钥
    private var sourceConnectionID: [UInt8] = []
    private var destinationConnectionID: [UInt8] = []
    private var originalDestinationConnectionID: [UInt8] = []
    private var serverConnectionID: [UInt8]?
    private var retryDestinationConnectionID: [UInt8]?
    private var token: [UInt8] = []
    private var retried = false
    private var versionNegotiated = false
    private var initialKeys: (read: QUICPacketProtection, write: QUICPacketProtection)?
    private var handshakeKeys = QUICKeySet()
    private var applicationKeys = QUICKeySet()
    private var earlyDataKeys = QUICKeySet()
    private var discardInitialKeys = false
    private var discardHandshakeKeys = false
    private var peerTransportParameters: QUICPeerTransportParameters?
    private var localActiveConnectionIDLimit: UInt64 = 4
    private var peerConnectionIDs: [UInt64: PeerConnectionID] = [:]
    /// 对端通过 retire_prior_to 要求退休的最高序列。用它判断重排/迟到的
    /// NEW_CONNECTION_ID 是否已经过期（RFC 9000 §19.15）。
    private var peerRetirePriorTo: UInt64 = 0
    /// 已经排进可靠控制队列的 RETIRE_CONNECTION_ID。重复的 NEW_CONNECTION_ID
    /// 会反复命中同一条过期序列，不能每次都再发一遍 RETIRE。
    private var retiredPeerCIDs: Set<UInt64> = []
    private var currentDestinationCIDSequence: UInt64 = 0
    /// 本端发给对端的 CID 池：sequence -> CID。服务端在每条新路径上需要
    /// 一个独立的 client CID 才能回 PATH_RESPONSE（RFC 9000 §9.5）。
    private var localConnectionIDs: [UInt64: [UInt8]] = [:]
    private var nextLocalConnectionIDSequence: UInt64 = 1

    // 包号/ACK/丢失恢复
    private var nextPacketNumber: [QUICPacketSpace: UInt64] = [.initial: 0,
                                                               .handshake: 0,
                                                               .application: 0]
    private var largestSentPacketNumber: [QUICPacketSpace: UInt64] = [:]
    private var ackStates: [QUICPacketSpace: QUICAckState] = [.initial: QUICAckState(),
                                                              .handshake: QUICAckState(),
                                                              .application: QUICAckState()]
    private var sentPackets: [QUICPacketSpace: [UInt64: QUICSentPacket]] = [.initial: [:],
                                                                             .handshake: [:],
                                                                             .application: [:]]
    /// 每个包号空间最老的未确认包号。包号按发送顺序单调递增、发送时刻也随包号
    /// 单调不减，所以「最老的未确认包」就是仍存在的最小包号，定时器只要看它。
    private var oldestSentNumber: [QUICPacketSpace: UInt64] = [:]
    /// 每个包号空间收到的最大已确认包号（RFC 9002 §6.1）。
    private var largestAckedPacketNumber: [QUICPacketSpace: UInt64] = [:]
    /// 每个包号空间最近一次发出 ack-eliciting 包的时间（RFC 9002 §6.2.1 PTO 基准）。
    private var lastAckElicitingTime: [QUICPacketSpace: Double] = [:]

    private var smoothedRTT = 0.1
    private var rttVariance = 0.05
    private var latestRTT = 0.1
    private var minRTT = Double.infinity
    /// minRTT 的 10 秒样本窗（RFC 9002 §5）：500ms 桶聚合，保留窗口内最小值。
    private var minRTTSamples: [(time: Double, value: Double)] = []
    private var ptoCount = 0
    private var ptoDuration = 0.3
    private var maxAckDelay = 0.025

    // RFC 9002 §7.6 持续拥塞：以丢包的发送时刻界定拥塞区间。区间内累计的
    // PTO 次数单独计数（全局 ptoCount 会在收到 ACK 时清零，不能反映区间跨度）；
    // ackBatchPTOCount 保存 ACK 到达批次清零前的 ptoCount，供该批次刚声明的
    // 丢包初始化区间计数。
    private var congestionPeriodStart: Double?
    private var congestionPeriodEnd: Double?
    private var congestionPeriodPTOs = 0
    private var pendingPersistentCongestion = false
    private var ackBatchPTOCount = 0

    /// 当前 Initial 携带的 token 是否来自 Retry（区分「存储的 NEW_TOKEN 被拒」）。
    private var tokenFromRetry = false
    /// 本端广告的 stateless reset token（仅服务端角色生成，连接生命周期内不变）。
    private var localStatelessResetToken: [UInt8]?

    // 拥塞控制（可插拔：NewReno / Brutal）
    private var congestionControl: QUICCongestionControl = QUICNewRenoCongestionControl()
    private var bytesInFlight = 0
    /// application 空间累计确认字节（只在 ACK 时推进）与最近一次推进
    /// 时刻：发送记录的 delivery-rate 快照从这两个值取。
    private var deliveredBytes = 0
    private var lastDeliveredTime: Double = 0
    private var pendingLossCount = 0
    private var pendingLossBytes = 0
    /// 上次发送尝试是否只被 pacing 挡住（用于补一个准确的唤醒定时器）。
    private var sendBlockedByPacing = false

    // CRYPTO 发送/接收
    private var cryptoStreams: [QUICEncryptionLevel: QUICCryptoStream] = [:]
    private var cryptoReceivedNext: [QUICEncryptionLevel: UInt64] = [:]
    private var cryptoReceivedPending: [QUICEncryptionLevel: [(UInt64, [UInt8])]] = [:]

    // 流
    private var streams: [UInt64: QUICStreamState] = [:]
    /// `streams` 的 id 升序视图，与字典同步增删；发送路径按序迭代它，不再逐帧排序。
    private var orderedStreamIDs: [UInt64] = []
    /// 当前有可发送数据的流 id（重传、待发字节或未发 FIN 之一）。发送循环用它
    /// 代替逐包遍历全部流。
    private var sendableStreamIDs: Set<UInt64> = []
    private var nextLocalStreamID: UInt64 = 0
    /// 客户端发起的单向流从 2 开始（id % 4 == 2）。
    private var nextLocalUniStreamID: UInt64 = 2
    private var peerMaxData: UInt64 = 0
    private var peerMaxStreamsBidi: UInt64 = 0
    private var peerMaxStreamsUni: UInt64 = 0
    private var localMaxData: UInt64 = 0
    private var localMaxStreamData: UInt64 = 0
    private var localMaxStreamDataBidiRemote: UInt64 = 0
    private var localMaxStreamDataUni: UInt64 = 0
    /// 本端允许对端开多少条流（advertised MAX_STREAMS）。
    private var localMaxStreamsBidi: UInt64 = 0
    private var localMaxStreamsUni: UInt64 = 0
    /// 对端已经开过的流数量（按 ID 索引），用于 STREAM_LIMIT 校验与回收。
    private var peerOpenedStreamsBidi: UInt64 = 0
    private var peerOpenedStreamsUni: UInt64 = 0
    private var closedStreamIDs = QUICRangeSet()
    private var receivedDataTotal: UInt64 = 0
    private var consumedDataTotal: UInt64 = 0
    private var streamsBlockedBidiSentAt: UInt64?
    private var streamsBlockedUniSentAt: UInt64?
    private var flowControlDirty = false
    private var pendingControlFrames: [QUICFrame] = []
    private var pendingControlFramesHead: Int = 0
    private var pendingReliableControls: [QUICFrame] = []
    private var pendingReliableControlsHead: Int = 0
    private var hasPendingControlFrames: Bool { pendingControlFramesHead < pendingControlFrames.count }
    private var hasPendingReliableControls: Bool { pendingReliableControlsHead < pendingReliableControls.count }

    // 0-RTT / 会话恢复
    private struct SessionCacheKey {
        let host: String
        let port: UInt16
        let alpn: String
        let serverName: String?
        let policy: String
    }
    private static let maxSessionBlobSize = 8192
    private var sessionCacheKey: SessionCacheKey?
    private var resumptionSession: Data?
    private var earlyDataMaxBytes: UInt64 = 0
    private var earlyPeerTransportParameters: QUICPeerTransportParameters?
    private var pendingEarlyDataRejection = false

    // 1-RTT Key Update（RFC 9001 §6）
    private var applicationReadPhase: UInt8 = 0
    private var applicationWritePhase: UInt8 = 0
    private var nextApplicationReadKeys: QUICPacketProtection?
    private var previousApplicationReadKeys: QUICPacketProtection?
    private var handshakeConfirmed = false
    private var keyUpdatePendingAck = false
    private var pendingPeerKeyUpdate = false
    private var lastKeyUpdateTime = 0.0

    // DATAGRAM（RFC 9221）：不重传、不参与流控。
    private var pendingDatagrams: [Data] = []
    private var pendingDatagramsHead: Int = 0
    private var datagramStates: [QUICDatagramState] = []
    /// 对端 transport parameter 里的 max_datagram_frame_size；0 表示不支持。
    private var peerMaxDatagramFrameSize: UInt64 = 0

    // 生命周期
    private var idleDeadline = Double.infinity
    /// 运行时 keep-alive 间隔（秒）；0 表示关闭。允许握手前/后调整。
    private var keepAliveInterval: Double = 0
    /// 最近一次发出 ack-eliciting 包的时间；keep-alive 用它判断空闲。
    private var lastAckElicitingSentAt = 0.0
    /// 最近一次业务活动（建流/收发流数据/收发 DATAGRAM）时间；用于 keepAliveMaxIdle 判定。
    private var lastBusinessActivityAt = 0.0
    private var timer: DispatchSourceTimer?
    private var scheduledTimerDeadline: Double = .infinity
    private let queueKey = DispatchSpecificKey<UInt8>()
    private var stats = QUICStats()
    private let qlog: QUICQLog?
    private let debug = ProcessInfo.processInfo.environment["SWIFT_QUIC_DEBUG"] != nil
    private static let udpBatchSize = 64
    private static let rxPlaintextCapacity = 65536
    /// 业务空闲超过该时长且没有待发/在途业务数据时释放可复用缓冲，下一次真实收发再分配。
    private static let reusableBufferIdleTimeout = 10.0
    /// POSIX 批量发送的 64 个槽位；首次真正成批发送时分配。
    private struct TXBatchBuffers {
        let data: UnsafeMutablePointer<UInt8>
        let lens: UnsafeMutablePointer<UInt32>
    }
    private let txBatchStride: Int
    /// 1-RTT 短头包解密出明文的目标缓冲；首次走 POSIX 快路径接收时分配。
    private var rxPlaintextBuf: UnsafeMutablePointer<UInt8>?
    /// 批量发送缓冲；首次把包写进批量槽位时分配。
    private var txBatch: TXBatchBuffers?
    /// 有待发的流数据或 DATAGRAM 业务负载。
    private var hasPendingBusinessSendWork: Bool {
        !sendableStreamIDs.isEmpty || pendingDatagramsHead < pendingDatagrams.count
    }
    /// 空闲回收后暂不重建复用缓冲：业务活动恢复前，收发走不依赖这两个缓冲的通用路径，
    /// 否则 keep-alive PING/ACK 会在回收后的下一轮立刻重新分配。
    private var reusableBuffersSuspended = false
    /// 累计已发流字节数（用于连接级流控 O(1) 计算，避免每包遍历所有流求和）。
    private var connectionSentTotal: UInt64 = 0
    /// 批量接收期间有新数据到达、待批次结束时合并投递的流。
    private var dirtyReceiveStreams: [QUICStreamState] = []

    init(host: String, port: UInt16, configuration: Configuration,
         queue: DispatchQueue? = nil) {
        self.host = host
        self.port = port
        self.configuration = configuration
        self.queue = queue ?? DispatchQueue(label: "swift-quic.connection")
        self.qlog = configuration.qlogPath.flatMap { QUICQLog(path: $0) }
        self.keepAliveInterval = configuration.keepAliveInterval
        let stride = max(2048, configuration.maxDatagramSize + 128)
        self.txBatchStride = stride
        self.queue.setSpecific(key: queueKey, value: 1)
    }

    deinit {
        timer?.cancel()
        // 服务端连接共享监听器的 UDP 路径，不能在这里取消。
        if role == .client {
            activePath?.cancel()
            previousPath?.cancel()
            pendingMigration?.path.cancel()
        }
        pendingRebind?.path.cancel()
        staleRebindPath?.cancel()
        releaseReusableBuffers()
    }

    // MARK: - 复用缓冲

    private func ensureRXPlaintextBuffer() -> UnsafeMutablePointer<UInt8> {
        if let buffer = rxPlaintextBuf { return buffer }
        let buffer = UnsafeMutablePointer<UInt8>.allocate(
            capacity: Self.rxPlaintextCapacity)
        rxPlaintextBuf = buffer
        return buffer
    }

    private func ensureTXBatchBuffers() -> TXBatchBuffers {
        if let buffers = txBatch { return buffers }
        let buffers = TXBatchBuffers(
            data: UnsafeMutablePointer<UInt8>.allocate(
                capacity: Self.udpBatchSize * txBatchStride),
            lens: UnsafeMutablePointer<UInt32>.allocate(capacity: Self.udpBatchSize))
        txBatch = buffers
        return buffers
    }

    /// 释放后指针置 nil；再次使用由 ensure 重新分配。
    private func releaseReusableBuffers() {
        rxPlaintextBuf?.deallocate()
        rxPlaintextBuf = nil
        if let buffers = txBatch {
            buffers.data.deallocate()
            buffers.lens.deallocate()
            txBatch = nil
        }
    }

    /// 业务空闲且没有待发/在途业务数据时释放可复用缓冲；连接再次收发时按需重新分配。
    private func releaseReusableBuffersIfIdle(now: Double) {
        guard rxPlaintextBuf != nil || txBatch != nil else { return }
        guard !hasPendingBusinessSendWork,
              sentPackets[.application]?.isEmpty ?? true,
              now - lastBusinessActivityAt >= Self.reusableBufferIdleTimeout else { return }
        releaseReusableBuffers()
        reusableBuffersSuspended = true
    }

    // MARK: - 公开 API

    func start(completion: @escaping (Result<Void, Error>) -> Void) {
        onQueue {
            guard case .idle = self.state else {
                completion(.failure(QUICError.connection("连接已启动过")))
                return
            }
            if self.configuration.congestionControl == .brutal,
               self.configuration.brutalTXRate == 0 {
                completion(.failure(QUICError.connection(
                    "cc=brutal 需要非零的 tx 速率（bit/s）")))
                return
            }
            self.state = .connecting
            self.startCompletion = completion
            self.startTime = SwiftQUICConnection.now()
            self.qlog?.event("connectivity:connection_started",
                             ["host": self.host, "port": Int(self.port)])
            // 连接级状态（含缓存 0-RTT 的 flow control limits）必须在
            // start() 同步完成：调用方紧接着 openStream 时窗口已经可用。
            self.prepareForHandshake()
            self.startTransport()
        }
    }

    /// 服务端入口（目前只支持 plaintext）。监听器按 DCID 解复用后调用；
    /// `sourceConnectionID` 由监听器预先生成并登记，后续数据报按它路由。
    func startServer(originalDestinationConnectionID: [UInt8],
                     peerSourceConnectionID: [UInt8],
                     sourceConnectionID: [UInt8],
                     path: QUICPath,
                     completion: @escaping (Result<Void, Error>) -> Void) {
        onQueue {
            guard case .idle = self.state else {
                completion(.failure(QUICError.connection("连接已启动过")))
                return
            }
            guard self.configuration.plaintext else {
                completion(.failure(QUICError.connection("服务端模式只支持 plaintext")))
                return
            }
            self.role = .server
            self.state = .connecting
            self.startCompletion = completion
            self.startTime = SwiftQUICConnection.now()
            self.qlog?.event("connectivity:connection_started", [
                "role": "server", "host": self.host, "port": Int(self.port),
            ])
            self.serverConnectionID = peerSourceConnectionID
            self.prepareForHandshake(
                serverOriginalDestinationCID: originalDestinationConnectionID,
                serverPeerCID: peerSourceConnectionID,
                serverSourceCID: sourceConnectionID)
            self.activePath = path
            self.beginHandshake()
        }
    }

    /// 服务端监听器把属于本连接的数据报投递进来。必须在连接内部队列上执行；
    /// `path` 是监听器持有的共享 UDP 路径。
    func handleInboundDatagram(_ bytes: [UInt8], from path: QUICPath) {
        onQueue {
            switch self.state {
            case .idle, .closing, .closed: return
            default: break
            }
            self.receiveDatagram(bytes, from: path)
        }
    }

    /// 监听器路由用：这个 CID 是否被本连接认领（含后续 NEW_CONNECTION_ID）。
    func acceptsConnectionID(_ cid: [UInt8]) -> Bool {
        syncOnQueue { self.isLocalConnectionID(cid) }
    }

    func openStream() -> SwiftQUICStream {
        syncOnQueue {
            let id = self.nextLocalStreamID
            self.nextLocalStreamID += 4
            let stream = QUICStreamState(id: id)
            stream.maxStreamData = self.peerMaxStreamDataForLocalStream(unidirectional: false)
            stream.recvLimit = self.localMaxStreamData
            // 连接已关闭时创建的流必须立刻暴露终止原因：握手后的对端拒绝
            // （例如 TLS 1.3 的服务端客户端证书校验）总是在客户端本地握手
            // 完成之后才到，调用方可能刚好在这个窗口里开流。
            stream.failure = self.closeFailure
            self.registerStream(stream)
            self.noteBusinessActivity()
            self.qlog?.event("transport:stream_created", ["stream_id": id])
            return SwiftQUICStream(connection: self, state: stream)
        }
    }

    /// 打开一条客户端发起的单向流（QUIC id % 4 == 2）。只有发送方向：
    /// HTTP/3 的 control/QPACK 流与 TUIC 的 Authenticate/Disconnect 用它。
    func openUnidirectionalStream() -> SwiftQUICStream {
        syncOnQueue {
            let id = self.nextLocalUniStreamID
            self.nextLocalUniStreamID += 4
            let stream = QUICStreamState(id: id, unidirectional: true)
            stream.maxStreamData = self.peerMaxStreamDataForLocalStream(unidirectional: true)
            stream.recvLimit = 0
            stream.failure = self.closeFailure
            self.registerStream(stream)
            self.qlog?.event("transport:stream_created", ["stream_id": id,
                                                          "unidirectional": true])
            return SwiftQUICStream(connection: self, state: stream)
        }
    }

    /// 取一条对端发起的单向流（服务端 uni 流 id % 4 == 3）。
    ///
    /// 没有设置 `onPeerStream` 时，新流在这里排队；设置了回调后队列为空。
    /// 只能拿到单向流：对端发起的双向流通过 `onPeerStream` 投递（H3 不使用）。
    func takePeerUnidirectionalStream() -> SwiftQUICStream? {
        syncOnQueue {
            guard let index = pendingPeerStreams.firstIndex(where: {
                $0.id % 4 == 3
            }) else { return nil }
            return pendingPeerStreams.remove(at: index)
        }
    }

    /// 调整空闲 keep-alive 间隔（秒）；0 关闭。握手前后都可以调用。
    func setKeepAliveInterval(_ seconds: Double) {
        onQueue {
            self.keepAliveInterval = max(0, seconds)
            self.scheduleTimer()
        }
    }

    /// 立即发一个 PING（ack-eliciting）。keepAliveInterval > 0 时会自动发。
    func sendPing() {
        onQueue {
            guard self.connectedOnce else { return }
            self.pendingControlFrames.append(.ping)
            self.sendPending()
        }
    }

    /// TLS keying material exporter。TUIC v5 的认证 token 用它派生。
    func exportKeyingMaterial(label: Data, context: Data, length: Int) -> Data? {
        syncOnQueue { () -> Data? in
            guard let tls else { return nil }
            return tls.exportKeyingMaterial(label: label, context: context,
                                            length: length)
        }
    }

    /// 连接终结原因（关闭后非 nil）。`onStateChange(.closed)` 只有状态没有
    /// 原因，需要给用户看原始错误（例如 TLS alert）的调用方用这个。
    var closeReason: Error? {
        syncOnQueue { self.closeFailure }
    }

    /// 打开一个 RFC 9221 DATAGRAM 端点。DATAGRAM 与流互不影响。
    func openDatagramTransport() -> SwiftQUICDatagramTransport {
        syncOnQueue {
            let state = QUICDatagramState()
            if let failure = self.closeFailure {
                // 同 openStream：关闭后才创建的端点不能表现成「可以收发」。
                state.closed = true
                state.failure = failure
            } else {
                self.datagramStates.append(state)
            }
            self.qlog?.event("transport:datagram_endpoint_opened", [:])
            return SwiftQUICDatagramTransport(connection: self, state: state)
        }
    }

    /// 单个 DATAGRAM 载荷上限：同时受本端 UDP 数据报大小与对端
    /// `max_datagram_frame_size` 限制。0 表示对端不支持 DATAGRAM。
    var datagramPayloadLimit: Int {
        syncOnQueue { self.datagramPayloadLimitOnQueue }
    }

    private var datagramPayloadLimitOnQueue: Int {
        guard peerMaxDatagramFrameSize > 0 else { return 0 }
        // 帧类型(1) + 长度字段(最多 8) + 载荷。
        let frameLimit = Int(min(peerMaxDatagramFrameSize, 65535)) - 9
        let packetLimit = configuration.maxDatagramSize - 100
        return max(0, min(frameLimit, packetLimit))
    }

    func close() {
        onQueue {
            self.closeWithError(.closed("本地关闭"), code: .noError,
                                application: self.connectedOnce)
        }
    }

    func statistics() -> QUICStats {
        syncOnQueue { self.stats }
    }

    /// 发起一次 1-RTT Key Update。握手确认前或上一次更新还没被 ACK 时忽略。
    func initiateKeyUpdate() {
        onQueue { self.performKeyUpdate() }
    }

    /// 切换到对端 NEW_CONNECTION_ID 提供的下一个 CID，并 RETIRE 旧的。
    @discardableResult
    func rotateConnectionID() -> Result<UInt64, Error> {
        syncOnQueue {
            guard connectedOnce else {
                return .failure(QUICError.connection("连接尚未建立"))
            }
            guard let sequence = peerConnectionIDs.keys.sorted().first else {
                return .failure(QUICError.connection(
                    "对端没有提供可用的 NEW_CONNECTION_ID"))
            }
            switchDestinationConnectionID(sequence: sequence)
            sendPending()
            return .success(sequence)
        }
    }

    /// 迁移到新的本地 UDP 路径（新的源端口），用 PATH_CHALLENGE/PATH_RESPONSE
    /// 验证新路径后切换。服务端设置 disable_active_migration 时直接拒绝。
    /// `port` 非空时新路径连到该服务端端口（Hysteria2 端口跳跃）。
    func migrateToNewPath(port overridePort: UInt16? = nil, timeout: Double = 5,
                          completion: @escaping (Result<Void, Error>) -> Void) {
        onQueue {
            guard self.role == .client else {
                completion(.failure(QUICError.connection("服务端连接不支持主动迁移")))
                return
            }
            guard self.connectedOnce, let active = self.activePath, active.ready else {
                completion(.failure(QUICError.connection("连接尚未建立")))
                return
            }
            guard self.pendingMigration == nil else {
                completion(.failure(QUICError.connection("已有迁移在进行")))
                return
            }
            if self.peerTransportParameters?.disableActiveMigration == true {
                completion(.failure(QUICError.connection(
                    "服务端设置了 disable_active_migration，拒绝迁移")))
                return
            }
            guard let path = self.makePath(port: overridePort) else {
                completion(.failure(QUICError.connection("无法创建迁移路径")))
                return
            }
            let sequence = self.peerConnectionIDs.keys.sorted().first
            let cid = sequence.flatMap { self.peerConnectionIDs[$0]?.cid }
                ?? (self.serverConnectionID ?? self.destinationConnectionID)
            var challenge = [UInt8](quicRandomBytes(8))
            if challenge.count != 8 {
                challenge = (0..<8).map { _ in UInt8.random(in: 0...255) }
            }
            let migration = PendingMigration(
                path: path, challenge: challenge, connectionID: cid,
                connectionIDSequence: sequence,
                previousConnectionIDSequence: self.currentDestinationCIDSequence,
                deadline: SwiftQUICConnection.now() + timeout,
                completion: completion)
            self.pendingMigration = migration
            self.qlog?.event("connectivity:path_migration_started", [
                "new_cid_sequence": sequence.map { Int($0) } ?? -1,
                "timeout": timeout,
                "port": Int(overridePort ?? self.port),
            ])
            self.start(path: path, isInitial: false)
            self.scheduleTimer()
        }
    }

    /// 换底层 UDP socket 与目标端口，但**不做** QUIC 路径迁移（Hysteria v1
    /// 端口跳跃）。
    ///
    /// v1 官方客户端只换本地 socket 和服务端端口，服务端（apernet/quic-go
    /// fork）收到新地址后自己 `SetRemoteAddr`；它同时声明了
    /// `disable_active_migration`，PATH_CHALLENGE 迁移会直接失败。这里保持
    /// 同一连接、同一 packet number 空间，只把发送切到新 NWConnection，
    /// 旧路径继续读 `keepPreviousFor` 秒接收服务端认识到新地址之前发往旧
    /// 端口的包。
    func switchUDPPath(port overridePort: UInt16? = nil,
                       keepPreviousFor: Double = 10,
                       completion: @escaping (Result<Void, Error>) -> Void) {
        onQueue {
            guard self.connectedOnce, let active = self.activePath, active.ready else {
                completion(.failure(QUICError.connection("连接尚未建立")))
                return
            }
            guard self.pendingMigration == nil, self.pendingRebind == nil else {
                completion(.failure(QUICError.connection("已有路径切换在进行")))
                return
            }
            guard let path = self.makePath(port: overridePort) else {
                completion(.failure(QUICError.connection("无法创建新的 UDP 路径")))
                return
            }
            let target = overridePort ?? self.port
            self.pendingRebind = PendingUDPPathSwitch(
                path: path, port: target, keepPreviousFor: keepPreviousFor,
                deadline: SwiftQUICConnection.now() + 5, completion: completion)
            self.qlog?.event("connectivity:udp_path_switch_started", [
                "port": Int(target),
            ])
            self.start(path: path, isInitial: false)
            self.scheduleTimer()
        }
    }

    /// Hysteria v1：控制流协商出服务端可接收速率后，调整 Brutal 的发送
    /// pacing（bit/s）。非 Brutal 连接上忽略。
    func updateBrutalTXRate(bitsPerSecond: UInt64) {
        onQueue {
            guard let brutal = self.congestionControl as? QUICBrutalCongestionControl else {
                return
            }
            brutal.updateRate(bytesPerSecond: Double(bitsPerSecond) / 8)
            self.syncCongestionStats()
            self.sendPending()
        }
    }

    /// 握手/协商完成后动态切换拥塞控制器（Hysteria2 `hysteria-cc-rx`、ShadowQUIC Brutal `0xff`）。
    func switchCongestionControl(to kind: QUICCongestionControlKind,
                                 brutalTXBitsPerSecond: UInt64 = 0) {
        onQueue {
            if kind == .brutal {
                let effectiveBits = brutalTXBitsPerSecond > 0
                    ? brutalTXBitsPerSecond : self.configuration.brutalTXRate
                guard effectiveBits > 0 else { return }
                if let brutal = self.congestionControl as? QUICBrutalCongestionControl {
                    brutal.updateRate(bytesPerSecond: Double(effectiveBits) / 8)
                    self.syncCongestionStats()
                    self.sendPending()
                    self.scheduleTimer()
                    return
                }
                let next = self.makeCongestionControl(kind: .brutal,
                                                      brutalTXBitsPerSecond: effectiveBits)
                if !self.minRTT.isInfinite && self.smoothedRTT > 0 {
                    next.onRTTUpdate(smoothedRTT: self.smoothedRTT)
                }
                self.congestionControl = next
                self.syncCongestionStats()
                self.sendPending()
                self.scheduleTimer()
                return
            }
            let next = self.makeCongestionControl(kind: kind, brutalTXBitsPerSecond: 0)
            if !self.minRTT.isInfinite && self.smoothedRTT > 0 {
                next.onRTTUpdate(smoothedRTT: self.smoothedRTT)
            }
            self.congestionControl = next
            self.syncCongestionStats()
            self.sendPending()
            self.scheduleTimer()
        }
    }

    // MARK: - 队列工具

    func runOnQueue(_ body: @escaping () -> Void) {
        onQueue(body)
    }

    private func onQueue(_ body: @escaping () -> Void) {
        if DispatchQueue.getSpecific(key: queueKey) != nil {
            body()
        } else {
            queue.async(execute: body)
        }
    }

    private func syncOnQueue<T>(_ body: () -> T) -> T {
        if DispatchQueue.getSpecific(key: queueKey) != nil {
            return body()
        }
        return queue.sync(execute: body)
    }

    private static func now() -> Double {
        Double(DispatchTime.now().uptimeNanoseconds) / 1_000_000_000
    }

    private func log(_ message: @autoclosure () -> String) {
        guard debug else { return }
        FileHandle.standardError.write(Data(("[swift-quic] " + message() + "\n").utf8))
    }

    // MARK: - UDP transport

    private func startTransport() {
        guard let path = makePath() else {
            fail(.connection("端口无效"))
            return
        }
        activePath = path
        start(path: path, isInitial: true)
    }

    private static func isPublicSockaddr(_ addr: UnsafePointer<sockaddr>) -> Bool {
        let family = Int32(addr.pointee.sa_family)
        if family == AF_INET {
            let sin = addr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee }
            let v = UInt32(bigEndian: sin.sin_addr.s_addr)
            let a = (v >> 24) & 0xFF
            let b = (v >> 16) & 0xFF
            if a == 0 || a == 10 || a == 127 { return false }
            if a == 100 && (b >= 64 && b <= 127) { return false }
            if a == 169 && b == 254 { return false }
            if a == 172 && (b >= 16 && b <= 31) { return false }
            if a == 192 && b == 168 { return false }
            if a >= 224 { return false }
            return true
        }
        if family == AF_INET6 {
            var sin6 = addr.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { $0.pointee }
            return withUnsafeBytes(of: &sin6.sin6_addr) { raw in
                guard raw.count == 16 else { return false }
                var allZero = true
                for i in 0..<15 where raw[i] != 0 { allZero = false; break }
                if allZero && (raw[15] == 0 || raw[15] == 1) { return false }
                if (raw[0] & 0xFE) == 0xFC { return false }
                if raw[0] == 0xFE && (raw[1] & 0xC0) == 0x80 { return false }
                if raw[0] == 0xFF { return false }
                return true
            }
        }
        return false
    }

    private static func isLoopbackOrUnspecified(_ addr: UnsafePointer<sockaddr>) -> Bool {
        let family = Int32(addr.pointee.sa_family)
        if family == AF_INET {
            let sin = addr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee }
            let v = UInt32(bigEndian: sin.sin_addr.s_addr)
            let a = (v >> 24) & 0xFF
            return a == 127 || v == 0
        }
        if family == AF_INET6 {
            var sin6 = addr.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { $0.pointee }
            return withUnsafeBytes(of: &sin6.sin6_addr) { raw in
                guard raw.count == 16 else { return false }
                for i in 0..<15 where raw[i] != 0 { return false }
                return raw[15] == 0 || raw[15] == 1
            }
        }
        return false
    }

    private static func openConnectedUDPSocket(host: String, port: UInt16,
                                               interfaceName: String = "",
                                               ipVersion: String = "dual") -> Int32 {
        let families: [Int32]
        switch ipVersion.lowercased() {
        case "ipv4": families = [AF_INET]
        case "ipv6": families = [AF_INET6]
        case "ipv4-prefer": families = [AF_INET, AF_INET6]
        case "ipv6-prefer": families = [AF_INET6, AF_INET]
        default: families = [AF_UNSPEC]
        }
        let explicitIfIndex: UInt32 = interfaceName.isEmpty ? 0 : if_nametoindex(interfaceName)
        let defaultIfIndex: UInt32 = explicitIfIndex == 0 ? (defaultPhysicalInterfaceIndex?() ?? 0) : 0

        for family in families {
            var hints = addrinfo()
            hints.ai_family = family
            hints.ai_socktype = SOCK_DGRAM
            hints.ai_protocol = IPPROTO_UDP
            var res: UnsafeMutablePointer<addrinfo>?
            let rc = getaddrinfo(host, String(port), &hints, &res)
            guard rc == 0, let first = res else { continue }
            defer { freeaddrinfo(first) }
            var cur: UnsafeMutablePointer<addrinfo>? = first
            while let ai = cur {
                let fd = socket(ai.pointee.ai_family, ai.pointee.ai_socktype, ai.pointee.ai_protocol)
                if fd >= 0 {
                    let flags = fcntl(fd, F_GETFL, 0)
                    if flags >= 0 { _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK) }
                    var one: Int32 = 1
                    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
                    var bufSize: Int32 = 4 * 1024 * 1024
                    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &bufSize, socklen_t(MemoryLayout<Int32>.size))
                    setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &bufSize, socklen_t(MemoryLayout<Int32>.size))
                    if let addr = ai.pointee.ai_addr {
                        var bindIdx: UInt32 = 0
                        if explicitIfIndex > 0 && !isLoopbackOrUnspecified(addr) {
                            bindIdx = explicitIfIndex
                        } else if defaultIfIndex > 0 && isPublicSockaddr(addr) {
                            bindIdx = defaultIfIndex
                        }
                        if bindIdx > 0 {
                            var idx = bindIdx
                            if ai.pointee.ai_family == AF_INET {
                                setsockopt(fd, IPPROTO_IP, IP_BOUND_IF, &idx, socklen_t(MemoryLayout<UInt32>.size))
                            } else if ai.pointee.ai_family == AF_INET6 {
                                setsockopt(fd, IPPROTO_IPV6, IPV6_BOUND_IF, &idx, socklen_t(MemoryLayout<UInt32>.size))
                            }
                        }
                    }
                    if Darwin.connect(fd, ai.pointee.ai_addr, ai.pointee.ai_addrlen) == 0 {
                        return fd
                    }
                    Darwin.close(fd)
                }
                cur = ai.pointee.ai_next
            }
        }
        return -1
    }

    private func makePath(port overridePort: UInt16? = nil) -> QUICPath? {
        let targetPort = overridePort ?? port
        // 优先使用直连 POSIX UDP socket（4MiB 收发缓冲 + DispatchSourceRead 批量排空 + 物理网卡绑定），
        // 省去 Network.framework Skywalk 每包 ObjC 闭包与 __channel_sync 调度开销。
        let fd = Self.openConnectedUDPSocket(host: host, port: targetPort,
                                             interfaceName: configuration.interfaceName,
                                             ipVersion: configuration.ipVersion)
        if fd >= 0 {
            return QUICPath(posixFD: fd)
        }
        let parameters = NWParameters.udp
        parameters.allowLocalEndpointReuse = true
        if configuration.interfaceName.isEmpty,
           let iface = Self.defaultPhysicalInterface?(),
           IPv4Address(host) != nil {
            var addr = in_addr()
            if host.withCString({ inet_pton(AF_INET, $0, &addr) }) == 1 {
                var sin = sockaddr_in()
                sin.sin_family = sa_family_t(AF_INET)
                sin.sin_addr = addr
                let isPublic = withUnsafePointer(to: &sin) { ptr in
                    ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { Self.isPublicSockaddr($0) }
                }
                if isPublic { parameters.requiredInterface = iface }
            }
        }
        guard let endpointPort = NWEndpoint.Port(rawValue: targetPort) else {
            return nil
        }
        let connection = ManagedNWConnection(host: NWEndpoint.Host(host),
                                             port: endpointPort, using: parameters)
        return QUICPath(connection: connection)
    }

    private func start(path: QUICPath, isInitial: Bool) {
        if path.posixFD >= 0 {
            let fd = path.posixFD
            let rxBatchSize = Self.udpBatchSize
            let rxStride = max(2048, configuration.maxDatagramSize + 128)
            let recvBatchBuf = UnsafeMutablePointer<UInt8>.allocate(capacity: rxBatchSize * rxStride)
            let recvBatchLens = UnsafeMutablePointer<UInt32>.allocate(capacity: rxBatchSize)
            let src = DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue)
            src.setEventHandler { [weak self, weak path] in
                guard let self, let path, !path.cancelled else { return }
                switch self.state {
                case .closed, .closing: return
                default: break
                }
                let codec = self.configuration.packetTransform
                var drained = 0
                var closedNow = false
                while drained < 256 && !closedNow {
                    let got = Int(QUICUDPRecvBatch(fd, recvBatchBuf, rxStride, recvBatchLens, Int32(rxBatchSize)))
                    guard got > 0 else { break }
                    for i in 0..<got {
                        let n = Int(recvBatchLens[i])
                        guard n > 0 else { continue }
                        let pktBase = recvBatchBuf.advanced(by: i * rxStride)
                        self.log("udp received \(n)")
                        if let codec {
                            let raw = Data(bytes: pktBase, count: n)
                            if let decoded = codec.decode(raw), !decoded.isEmpty {
                                self.receiveDatagram([UInt8](decoded), from: path, deferSend: true)
                            }
                        } else if self.connectedOnce, self.qlog == nil,
                                  n > 21, (pktBase[0] & 0x80) == 0 {
                            if !self.receiveShortDatagramFast(base: pktBase, count: n, from: path) {
                                let pkt = Array(UnsafeBufferPointer(start: pktBase, count: n))
                                self.receiveDatagram(pkt, from: path, deferSend: true)
                            }
                        } else {
                            let pkt = Array(UnsafeBufferPointer(start: pktBase, count: n))
                            self.receiveDatagram(pkt, from: path, deferSend: true)
                        }
                        drained += 1
                        if case .closed = self.state { closedNow = true; break }
                        if case .closing = self.state { closedNow = true; break }
                    }
                    if got < rxBatchSize { break }
                }
                if drained > 0 {
                    if !self.dirtyReceiveStreams.isEmpty {
                        let dirty = self.dirtyReceiveStreams
                        self.dirtyReceiveStreams.removeAll(keepingCapacity: true)
                        for stream in dirty {
                            self.deliverStreamData(stream, deferSend: true)
                        }
                    }
                    self.noteActivity()
                    self.sendPending()
                    self.scheduleTimer()
                }
            }
            src.setCancelHandler {
                recvBatchBuf.deallocate()
                recvBatchLens.deallocate()
                Darwin.close(fd)
            }
            path.readSource = src
            path.ready = true
            src.resume()
            queue.async { [weak self, weak path] in
                guard let self, let path, !path.cancelled else { return }
                self.log("udp ready (posix)")
                if isInitial {
                    self.beginHandshake()
                } else if let migration = self.pendingMigration,
                          migration.path === path {
                    self.sendPathChallenge(migration)
                } else if let rebind = self.pendingRebind, rebind.path === path {
                    self.completeUDPPathSwitch(rebind)
                }
            }
            return
        }
        guard let conn = path.connection else { return }
        conn.stateUpdateHandler = { [weak self, weak path] state in
            guard let self, let path, !path.cancelled else { return }
            switch state {
            case .ready:
                guard !path.ready else { return }
                path.ready = true
                self.log("udp ready")
                if isInitial {
                    self.beginHandshake()
                } else if let migration = self.pendingMigration,
                          migration.path === path {
                    self.sendPathChallenge(migration)
                } else if let rebind = self.pendingRebind, rebind.path === path {
                    self.completeUDPPathSwitch(rebind)
                }
            case .failed(let error):
                self.log("udp failed: \(error)")
                if isInitial {
                    self.fail(.connection("UDP 失败：\(error)"))
                } else if let rebind = self.pendingRebind, rebind.path === path {
                    self.pendingRebind = nil
                    rebind.path.cancel()
                    rebind.completion(.failure(
                        QUICError.connection("新 UDP 路径失败：\(error)")))
                } else {
                    self.abandonMigration(
                        QUICError.connection("迁移路径 UDP 失败：\(error)"))
                }
            default:
                break
            }
        }
        conn.start(queue: queue)
        receiveLoop(path)
    }

    private func completeUDPPathSwitch(_ rebind: PendingUDPPathSwitch) {
        guard pendingRebind?.path === rebind.path else { return }
        pendingRebind = nil
        let old = activePath
        activePath = rebind.path
        if let old, old !== rebind.path, rebind.keepPreviousFor > 0 {
            // 只保留上一跳：官方 v1 hop.go 也是在下一次 hop 时关闭 prevConn。
            staleRebindPath?.cancel()
            staleRebindPath = old
            queue.asyncAfter(deadline: .now() + rebind.keepPreviousFor) {
                [weak self, weak old] in
                guard let self, let old, old === self.staleRebindPath else { return }
                old.cancel()
                self.staleRebindPath = nil
            }
        } else if let old, old !== rebind.path {
            old.cancel()
        }
        qlog?.event("connectivity:udp_path_switched", ["port": Int(rebind.port)])
        rebind.completion(.success(()))
        sendPending()
        scheduleTimer()
    }

    private func receiveLoop(_ path: QUICPath) {
        guard let conn = path.connection else { return }
        conn.receiveMessage { [weak self, weak path] data, _, _, error in
            guard let self, let path, !path.cancelled else { return }
            switch self.state {
            case .closed, .closing: return
            default: break
            }
            if let data, !data.isEmpty {
                self.log("udp received \(data.count)")
                var payload: Data? = data
                if let codec = self.configuration.packetTransform {
                    payload = codec.decode(data)
                }
                if let payload, !payload.isEmpty {
                    self.noteActivity()
                    self.receiveDatagram([UInt8](payload), from: path)
                }
            }
            if let error {
                self.log("udp receive error: \(error)")
                if path === self.activePath {
                    self.fail(.connection("UDP 接收失败：\(error)"))
                }
                return
            }
            self.receiveLoop(path)
        }
    }

    private func sendDatagram(_ bytes: [UInt8], on path: QUICPath? = nil) {
        guard let path = path ?? activePath, path.ready, !path.cancelled else {
            return
        }
        stats.bytesSent += bytes.count
        if path.posixFD >= 0 {
            let fd = path.posixFD
            if let codec = configuration.packetTransform {
                for packet in codec.encode(Data(bytes)) where !packet.isEmpty {
                    packet.withUnsafeBytes { buf in
                        guard let base = buf.baseAddress else { return }
                        _ = Darwin.send(fd, base, buf.count, MSG_DONTWAIT)
                    }
                }
            } else {
                bytes.withUnsafeBufferPointer { buf in
                    guard let base = buf.baseAddress else { return }
                    _ = Darwin.send(fd, base, buf.count, MSG_DONTWAIT)
                }
            }
            return
        }
        guard let conn = path.connection else { return }
        let packets = configuration.packetTransform?.encode(Data(bytes)) ?? [Data(bytes)]
        for packet in packets where !packet.isEmpty {
            conn.send(content: packet,
                      completion: .contentProcessed { error in
                if let error {
                    self.log("udp send failed: \(error)")
                }
            })
        }
    }

    // MARK: - 连接 ID 轮换与路径迁移

    private func handleNewConnectionID(sequence: UInt64, retirePriorTo: UInt64,
                                       cid: [UInt8], token: [UInt8]) {
        guard !cid.isEmpty, cid.count <= 20 else {
            fail(.protocolViolation("NEW_CONNECTION_ID 的 CID 长度非法"),
                 code: .protocolViolation)
            return
        }
        // RFC 9000 §19.15：retire_prior_to 大于 sequence 属于帧编码错误。
        guard retirePriorTo <= sequence else {
            fail(.protocolViolation("NEW_CONNECTION_ID 的 retire_prior_to 大于 sequence"),
                 code: .frameEncodingError)
            return
        }
        // 丢包重传会让同一个 NEW_CONNECTION_ID 重复到达。重复帧不增加活跃
        // CID 数，必须按幂等处理，否则会把重传误判成超限并断开连接。
        if let existing = peerConnectionIDs[sequence] {
            guard existing.cid == cid, existing.resetToken == token else {
                fail(.protocolViolation("NEW_CONNECTION_ID 序列号重复但内容不一致"),
                     code: .protocolViolation)
                return
            }
            return
        }
        // 已经用过或已经被 retire_prior_to 退休的序列（含重排迟到的帧）：
        // 不再占用活跃 CID 名额，直接回 RETIRE（RFC 9000 §19.15）。
        let retiredUpTo = max(peerRetirePriorTo, currentDestinationCIDSequence)
        if sequence < retiredUpTo {
            retirePeerConnectionID(sequence, reason: "stale")
            return
        }
        if sequence == currentDestinationCIDSequence {
            // 当前正在用的 CID 的重传；内容必须一致。
            guard serverConnectionID == cid else {
                fail(.protocolViolation("NEW_CONNECTION_ID 重复了当前 CID 序列但内容不一致"),
                     code: .protocolViolation)
                return
            }
            return
        }
        // retire_prior_to 先于计数生效：对端用 retire_prior_to 腾出位置是合法
        // 的，活跃 CID 数要按退休之后算。
        if retirePriorTo > peerRetirePriorTo {
            peerRetirePriorTo = retirePriorTo
        }
        for old in peerConnectionIDs.keys where old < retirePriorTo {
            peerConnectionIDs.removeValue(forKey: old)
            retirePeerConnectionID(old, reason: "retire_prior_to")
        }
        // 活跃 CID = 当前使用的 1 个 + 已存但未用的；再加这一个。
        // retire_prior_to 把当前 CID 也退休掉时，新 CID 会顶上成为当前 CID，
        // 计数不再额外 +1。
        let currentRetired = retirePriorTo > currentDestinationCIDSequence
        let activeAfterAdd = peerConnectionIDs.count + 1 + (currentRetired ? 0 : 1)
        guard activeAfterAdd <= Int(localActiveConnectionIDLimit) else {
            // 对端确实发多了：忽略这个 CID 比断开连接合理，连接本身不受影响
            // （只是少一个可迁移的 CID）。
            log("NEW_CONNECTION_ID seq=\(sequence) 超过 active_connection_id_limit="
                + "\(localActiveConnectionIDLimit)，忽略")
            qlog?.event("transport:new_connection_id_dropped", [
                "sequence": sequence, "retire_prior_to": retirePriorTo,
                "limit": localActiveConnectionIDLimit,
            ])
            return
        }
        peerConnectionIDs[sequence] = PeerConnectionID(cid: cid, resetToken: token)
        qlog?.event("transport:new_connection_id", [
            "sequence": sequence, "retire_prior_to": retirePriorTo,
        ])
        if currentRetired, let replacement = peerConnectionIDs.keys.sorted().first {
            switchDestinationConnectionID(sequence: replacement)
            sendPending()
        }
    }

    private func isLocalConnectionID(_ cid: [UInt8]) -> Bool {
        if cid == sourceConnectionID { return true }
        // 服务端必须接受客户端首个 Initial 使用的原始 DCID（RFC 9000 §5.2）。
        if role == .server, cid == originalDestinationConnectionID { return true }
        for local in localConnectionIDs.values where local == cid {
            return true
        }
        return false
    }

    private func issueLocalConnectionIDs() {
        guard connectedOnce else { return }
        let limit = Int(peerTransportParameters?.activeConnectionIDLimit ?? 2)
        let target = min(4, max(2, limit))
        while localConnectionIDs.count < target {
            let sequence = nextLocalConnectionIDSequence
            nextLocalConnectionIDSequence += 1
            var cid = [UInt8](quicRandomBytes(8))
            if cid.count != 8 {
                cid = (0..<8).map { _ in UInt8.random(in: 0...255) }
            }
            var token = [UInt8](quicRandomBytes(16))
            if token.count != 16 {
                token = (0..<16).map { _ in UInt8.random(in: 0...255) }
            }
            localConnectionIDs[sequence] = cid
            enqueueReliableControl(.newConnectionID(
                sequence: sequence, retirePriorTo: 0,
                connectionID: cid, resetToken: token))
            qlog?.event("transport:local_connection_id_issued", [
                "sequence": sequence,
            ])
        }
    }

    private func handleRetireConnectionID(_ sequence: UInt64) {
        qlog?.event("transport:retire_connection_id_received",
                    ["sequence": sequence])
        localConnectionIDs.removeValue(forKey: sequence)
        issueLocalConnectionIDs()
    }

    private func switchDestinationConnectionID(sequence: UInt64) {
        guard sequence != currentDestinationCIDSequence,
              let next = peerConnectionIDs.removeValue(forKey: sequence) else {
            return
        }
        let previous = currentDestinationCIDSequence
        serverConnectionID = next.cid
        currentDestinationCIDSequence = sequence
        retirePeerConnectionID(previous, reason: "rotated")
        stats.connectionIDRotations += 1
        qlog?.event("transport:connection_id_rotated", [
            "sequence": sequence, "retired": previous,
        ])
    }

    /// RFC 9000 §19.16：对端序列只能 RETIRE 一次；重复的 NEW_CONNECTION_ID
    /// 可能反复命中同一序列，去重避免控制帧膨胀。
    private func retirePeerConnectionID(_ sequence: UInt64, reason: String) {
        guard retiredPeerCIDs.insert(sequence).inserted else { return }
        enqueueReliableControl(.retireConnectionID(sequence))
        qlog?.event("transport:retire_connection_id",
                    ["sequence": sequence, "reason": reason])
    }

    private func sendPathChallenge(_ migration: PendingMigration) {
        guard connectedOnce, let write = applicationKeys.write else { return }
        var writer = QUICWriter()
        QUICFrame.pathChallenge(migration.challenge).append(to: &writer)
        let number = nextPacketNumber[.application] ?? 0
        nextPacketNumber[.application] = number + 1
        // RFC 9000 §8.2.1：PATH_CHALLENGE 所在数据报必须至少 1200 字节。
        let overhead = 1 + migration.connectionID.count + 2 + write.tagLength
        let minPayload = max(0, 1200 - overhead)
        if writer.bytes.count < minPayload {
            QUICFrame.padding(minPayload - writer.bytes.count).append(to: &writer)
        }
        let bytes = QUICPacketCodec.buildShort(
            destinationConnectionID: migration.connectionID,
            packetNumber: number, largestAcked: largestAckedPacketNumber[.application],
            frames: writer.bytes, keys: write,
            keyPhase: applicationWritePhase)
        // 不用全局可靠控制队列：PATH_CHALLENGE 必须在迁移路径上重发，
        // 由 handleTimer 负责；放进全局队列会从旧路径发出去。
        recordAndSend(packet: bytes, space: .application, number: number,
                      frames: [.control],
                      ackEliciting: true, on: migration.path)
        migration.attempts += 1
        migration.nextChallengeAt = SwiftQUICConnection.now() + 0.5
        qlog?.event("connectivity:path_challenge_sent", [
            "new_cid_sequence": migration.connectionIDSequence.map { Int($0) } ?? -1,
            "size": bytes.count,
        ])
        scheduleTimer()
    }

    private func sendPathResponse(_ data: [UInt8], on path: QUICPath) {
        guard connectedOnce, let write = applicationKeys.write else { return }
        var writer = QUICWriter()
        QUICFrame.pathResponse(data).append(to: &writer)
        let number = nextPacketNumber[.application] ?? 0
        nextPacketNumber[.application] = number + 1
        let dcid = serverConnectionID ?? destinationConnectionID
        // RFC 9000 §8.2.2：PATH_RESPONSE 所在数据报必须至少 1200 字节。
        let overhead = 1 + dcid.count + 2 + write.tagLength
        let minPayload = max(0, 1200 - overhead)
        if writer.bytes.count < minPayload {
            QUICFrame.padding(minPayload - writer.bytes.count).append(to: &writer)
        }
        let bytes = QUICPacketCodec.buildShort(
            destinationConnectionID: dcid,
            packetNumber: number, largestAcked: largestAckedPacketNumber[.application],
            frames: writer.bytes, keys: write,
            keyPhase: applicationWritePhase)
        // PATH_RESPONSE 必须走收到 PATH_CHALLENGE 的那条路径。
        sendDatagram(bytes, on: path)
        largestSentPacketNumber[.application] = max(
            largestSentPacketNumber[.application] ?? 0, number)
        qlog?.event("connectivity:path_response_sent", ["size": bytes.count])
    }

    private func handlePathResponse(_ data: [UInt8], from path: QUICPath) {
        guard let migration = pendingMigration,
              migration.path === path,
              migration.challenge == data else {
            log("path response ignored: pending=\(pendingMigration != nil) "
                + "samePath=\(pendingMigration?.path === path) "
                + "match=\(pendingMigration?.challenge == data)")
            return
        }
        let oldPath = activePath
        activePath = migration.path
        previousPath?.cancel()
        previousPath = oldPath
        if let sequence = migration.connectionIDSequence {
            let previous = currentDestinationCIDSequence
            serverConnectionID = migration.connectionID
            currentDestinationCIDSequence = sequence
            peerConnectionIDs.removeValue(forKey: sequence)
            retirePeerConnectionID(previous, reason: "migrated")
            stats.connectionIDRotations += 1
            qlog?.event("transport:connection_id_rotated", [
                "sequence": sequence, "retired": previous,
            ])
        }
        pendingMigration = nil
        stats.pathMigrations += 1
        // 在新路径上发一个非探测包，触发服务端对客户端新地址的验证。
        pendingControlFrames.append(.ping)
        qlog?.event("connectivity:path_migration_completed", [
            "new_cid_sequence": migration.connectionIDSequence.map { Int($0) } ?? -1,
        ])
        migration.completion(.success(()))
        sendPending()
        scheduleTimer()
    }

    private func abandonMigration(_ error: Error) {
        guard let migration = pendingMigration else { return }
        pendingMigration = nil
        migration.path.cancel()
        qlog?.event("connectivity:path_validation_failed", [
            "reason": "\(error)",
        ])
        migration.completion(.failure(error))
        scheduleTimer()
    }

    // MARK: - 握手启动

    /// UDP 就绪前就要确定的状态：CID、flow control 窗口、缓存的对端
    /// transport parameters、拥塞控制。这样 start() 之后立刻 openStream +
    /// send 的 0-RTT 数据有正确的发送窗口。
    private func prepareForHandshake(
        serverOriginalDestinationCID: [UInt8]? = nil,
        serverPeerCID: [UInt8]? = nil,
        serverSourceCID: [UInt8]? = nil
    ) {
        if let serverOriginalDestinationCID, let serverPeerCID, let serverSourceCID {
            sourceConnectionID = serverSourceCID
            originalDestinationConnectionID = serverOriginalDestinationCID
            destinationConnectionID = serverPeerCID
            nextLocalStreamID = 1
            nextLocalUniStreamID = 3
        } else {
            sourceConnectionID = randomConnectionID()
            originalDestinationConnectionID = randomConnectionID()
            destinationConnectionID = originalDestinationConnectionID
            nextLocalStreamID = 0
            nextLocalUniStreamID = 2
            // 复用按服务器名保存的 NEW_TOKEN：取出即删除（一次性），
            // Initial 会带上它，服务端验证通过即可省去 Retry 的一个 RTT。
            token = QUICNewTokenStore.shared.pop(forKey: newTokenStoreKey()) ?? []
            tokenFromRetry = false
        }
        localConnectionIDs = [0: sourceConnectionID]
        nextLocalConnectionIDSequence = 1
        localMaxData = configuration.initialMaxData
        // 本端发起的双向流用 bidi_local，对端发起的双向流用 bidi_remote，
        // 单向流用 uni（RFC 9000 §18.2 的参数作用域）。
        localMaxStreamData = configuration.initialMaxStreamData
        localMaxStreamDataBidiRemote = configuration.initialMaxStreamData
        localMaxStreamDataUni = configuration.initialMaxStreamData
        localMaxStreamsBidi = QUICTransportParameters().initialMaxStreamsBidi
        localMaxStreamsUni = QUICTransportParameters().initialMaxStreamsUni
        congestionControl = makeCongestionControl()
        if role == .client {
            prepareSessionResumption()
        }
        cryptoStreams = Dictionary(uniqueKeysWithValues: QUICEncryptionLevel.allCases.map {
            ($0, QUICCryptoStream())
        })
        resetPacketState()
        deriveInitialKeys()
    }

    private func beginHandshake() {
        idleDeadline = SwiftQUICConnection.now() + configuration.handshakeTimeout
        guard startTLS() else { return }
        scheduleTimer()
    }

    /// NEW_TOKEN 存储键：服务器名优先，无 SNI 时用目标 host。
    private func newTokenStoreKey() -> String {
        if let serverName = configuration.serverName, !serverName.isEmpty {
            return serverName
        }
        return host
    }

    private func randomConnectionID() -> [UInt8] {
        Self.randomConnectionID()
    }

    static func randomConnectionID() -> [UInt8] {
        [UInt8](quicRandomBytes(8))
    }

    private func makeCongestionControl() -> QUICCongestionControl {
        makeCongestionControl(kind: configuration.congestionControl,
                              brutalTXBitsPerSecond: configuration.brutalTXRate)
    }

    private func makeCongestionControl(kind: QUICCongestionControlKind,
                                       brutalTXBitsPerSecond: UInt64) -> QUICCongestionControl {
        switch kind {
        case .newReno:
            return QUICNewRenoCongestionControl(
                initialCongestionWindow: configuration.initialCongestionWindow)
        case .cubic:
            return QUICCubicCongestionControl(
                initialCongestionWindow: configuration.initialCongestionWindow)
        case .bbr:
            return QUICBBRCongestionControl(
                initialCongestionWindow: configuration.initialCongestionWindow)
        case .brutal:
            // 配置用 bit/s，算法内部用字节/秒。
            return QUICBrutalCongestionControl(
                bytesPerSecond: Double(brutalTXBitsPerSecond) / 8,
                initialCongestionWindow: configuration.initialCongestionWindow)
        }
    }

    private func syncCongestionStats() {
        stats.bytesInFlight = bytesInFlight
        stats.congestionWindow = congestionControl.congestionWindow
        stats.congestionControl = congestionControl.name
        stats.pacingRate = congestionControl.pacingRate
        stats.ackRate = congestionControl.ackRate
    }

    // MARK: - 0-RTT / 会话恢复

    private func prepareSessionResumption() {
        earlyDataMaxBytes = 0
        guard let cache = configuration.sessionCache else { return }
        let alpn = configuration.alpn.first ?? ""
        let key = SessionCacheKey(host: host, port: port, alpn: alpn,
                                  serverName: configuration.serverName,
                                  policy: configuration.sessionCachePolicyTag)
        sessionCacheKey = key
        guard let entry = cache.entry(host: key.host, port: key.port,
                                      alpn: key.alpn, serverName: key.serverName,
                                      policy: key.policy)
        else { return }
        guard !entry.session.isEmpty, entry.session.count <= Self.maxSessionBlobSize else {
            qlog?.event("connectivity:session_resumption_rejected", [
                "bytes": entry.session.count,
                "limit": Self.maxSessionBlobSize,
            ])
            return
        }
        resumptionSession = entry.session
        if let ticket = try? SwiftQUICSessionTicket.decode(entry.session) {
            earlyDataMaxBytes = UInt64(ticket.maxEarlyDataSize)
        }
        guard let cached = try? QUICPeerTransportParameters.parse(
            [UInt8](entry.peerTransportParameters)) else {
            qlog?.event("connectivity:session_resumption_uncached_params", [:])
            return
        }
        earlyPeerTransportParameters = cached
        // 0-RTT 在握手完成前就要按缓存的 limits 发包。
        peerTransportParameters = cached
        peerMaxData = cached.initialMaxData
        peerMaxStreamsBidi = cached.initialMaxStreamsBidi
        peerMaxStreamsUni = cached.initialMaxStreamsUni
        peerMaxDatagramFrameSize = cached.maxDatagramFrameSize
        maxAckDelay = Double(cached.maxAckDelay) / 1000
        qlog?.event("connectivity:session_resumption_loaded", [
            "session_bytes": entry.session.count,
            "transport_params_bytes": entry.peerTransportParameters.count,
            "age_seconds": entry.age,
        ])
    }

    private func handleSessionTicket(_ blob: Data) {
        stats.sessionTicketsReceived += 1
        qlog?.event("connectivity:session_ticket", ["bytes": blob.count])
        guard !blob.isEmpty, blob.count <= Self.maxSessionBlobSize else {
            qlog?.event("connectivity:session_ticket_rejected", [
                "bytes": blob.count,
                "limit": Self.maxSessionBlobSize,
            ])
            return
        }
        guard let cache = configuration.sessionCache,
              let key = sessionCacheKey,
              let transportParams = tls?.peerTransportParams else { return }
        let entry = QUICSessionCacheEntry(
            session: blob,
            peerTransportParameters: transportParams,
            savedAt: Date())
        cache.store(entry, host: key.host, port: key.port, alpn: key.alpn,
                    serverName: key.serverName, policy: key.policy)
    }

    /// 服务端拒绝 0-RTT：丢弃已发的 0-RTT 包，把流数据回退到正常发送队列（受新 1-RTT 流控约束），
    /// 重置 TLS 后按 1-RTT 继续握手并重发。
    private func handleEarlyDataRejection() {
        stats.earlyDataRejected = true
        earlyDataKeys = QUICKeySet()
        earlyDataMaxBytes = 0
        qlog?.event("connectivity:early_data_rejected", [:])
        var releasedBytes = 0
        for (_, packet) in sentPackets[.application] ?? [:] {
            releasedBytes += packet.size
            for frame in packet.frames {
                switch frame {
                case .stream:
                    break
                case .control:
                    flowControlDirty = true
                case .reliableControl(let ctrl):
                    enqueueReliableControl(ctrl)
                case .datagram:
                    stats.datagramsDropped += 1
                case .crypto, .ping:
                    break
                }
            }
        }
        // RFC 9000 §7.4.1：0-RTT 被拒后服务端可能给更小的 1-RTT limits，
        // 必须回退 sentOffset 走正常发送路径，而不是塞进绕过流控的 retransmit。
        connectionSentTotal = 0
        for stream in streams.values {
            stream.sentOffset = stream.sendBaseOffset
            connectionSentTotal += stream.sentOffset
            stream.retransmit.removeAll()
            stream.retransmitHead = 0
            stream.finSent = false
            stream.streamDataBlockedSentAt = nil
            updateSendableStream(stream)
        }
        streamsBlockedBidiSentAt = nil
        streamsBlockedUniSentAt = nil
        sentPackets[.application] = [:]
        oldestSentNumber[.application] = nil
        largestAckedPacketNumber[.application] = nil
        lastAckElicitingTime[.application] = nil
        bytesInFlight = max(0, bytesInFlight - releasedBytes)
        ackStates[.application] = QUICAckState()
        guard let tls else { return }
        do {
            try tls.resetEarlyDataReject()
            try tls.start()
        } catch {
            fail(.tls("0-RTT 回退失败：\(error)"))
            return
        }
        if tls.isHandshakeComplete {
            finishHandshakeIfNeeded()
        } else {
            sendPending()
        }
    }

    /// RFC 9000 §7.4.1：接受 0-RTT 时，服务端不能把缓存里的 limits 调低。
    private func verifyCachedTransportParameters(
        _ parameters: QUICPeerTransportParameters) -> Bool {
        guard stats.earlyDataAccepted,
              let cached = earlyPeerTransportParameters else { return true }
        let violations: [String] = [
            parameters.initialMaxData < cached.initialMaxData
                ? "initial_max_data" : nil,
            parameters.initialMaxStreamDataBidiRemote
                < cached.initialMaxStreamDataBidiRemote
                ? "initial_max_stream_data_bidi_remote" : nil,
            parameters.initialMaxStreamsBidi < cached.initialMaxStreamsBidi
                ? "initial_max_streams_bidi" : nil,
            parameters.activeConnectionIDLimit < cached.activeConnectionIDLimit
                ? "active_connection_id_limit" : nil,
        ].compactMap { $0 }
        guard violations.isEmpty else {
            fail(.protocolViolation(
                "接受 0-RTT 却降低了缓存的 transport limits：\(violations.joined(separator: ", "))"),
                 code: .protocolViolation)
            return false
        }
        return true
    }

    private func resetPacketState() {
        nextPacketNumber = [.initial: 0, .handshake: 0, .application: 0]
        largestSentPacketNumber = [:]
        ackStates = [.initial: QUICAckState(), .handshake: QUICAckState(),
                     .application: QUICAckState()]
        sentPackets = [.initial: [:], .handshake: [:], .application: [:]]
        oldestSentNumber = [:]
        largestAckedPacketNumber = [:]
        lastAckElicitingTime = [:]
        bytesInFlight = 0
        deliveredBytes = 0
        lastDeliveredTime = 0
        pendingLossCount = 0
        pendingLossBytes = 0
        resetCongestionPeriod()
        pendingPersistentCongestion = false
        ackBatchPTOCount = 0
    }

    private func deriveInitialKeys() {
        if configuration.plaintext {
            initialKeys = (read: .plaintext(), write: .plaintext())
            return
        }
        initialKeys = (QUICInitialKeys.server(dcid: destinationConnectionID),
                       QUICInitialKeys.client(dcid: destinationConnectionID))
    }

    /// 客户端→服务端的 DCID：收到服务端第一个 Initial 之后必须换成服务端的 SCID。
    private var currentDestinationConnectionID: [UInt8] {
        serverConnectionID ?? destinationConnectionID
    }

    private func startTLS() -> Bool {
        var parameters = QUICTransportParameters()
        parameters.maxIdleTimeout = UInt64(configuration.idleTimeout * 1000)
        parameters.initialMaxData = configuration.initialMaxData
        parameters.initialMaxStreamDataBidiLocal = configuration.initialMaxStreamData
        parameters.initialMaxStreamDataBidiRemote = configuration.initialMaxStreamData
        parameters.initialMaxStreamDataUni = configuration.initialMaxStreamData
        parameters.maxDatagramFrameSize = configuration.maxDatagramFrameSize
        if role == .server {
            // 服务端必须回显客户端首个 Initial 的 DCID（RFC 9000 §7.3）。
            parameters.originalDestinationConnectionID = originalDestinationConnectionID
            // 广告本端 stateless reset token（RFC 9000 §10.3、§18.2）：
            // 连接生命周期内只生成一次；发送路径见 receiveDatagram 的
            // 未知 DCID 分支与 QUICPlaintextServer 的监听器路径说明。
            if localStatelessResetToken == nil {
                if let configured = configuration.statelessResetToken, configured.count == 16 {
                    localStatelessResetToken = configured
                } else {
                    var resetToken = [UInt8](quicRandomBytes(16))
                    if resetToken.count != 16 {
                        resetToken = (0..<16).map { _ in UInt8.random(in: 0...255) }
                    }
                    localStatelessResetToken = resetToken
                }
            }
            parameters.statelessResetToken = localStatelessResetToken
        }
        parameters.initialSourceConnectionID = sourceConnectionID
        localActiveConnectionIDLimit = parameters.activeConnectionIDLimit

        let handshakeParameters = QUICHandshakeParameters(
            serverName: configuration.serverName,
            verifyHost: configuration.serverName ?? host,
            alpn: configuration.alpn,
            insecure: configuration.insecure,
            transportParams: Data(parameters.encoded()),
            session: resumptionSession,
            enableEarlyData: resumptionSession != nil
                && configuration.enableEarlyData,
            clientCertificateChainDER: configuration.clientCertificateChainDER,
            clientPrivateKeyDER: configuration.clientPrivateKeyDER,
            clientCertificatePEM: configuration.clientCertificatePEM,
            clientPrivateKeyPEM: configuration.clientPrivateKeyPEM,
            pinnedServerPublicKeyDER: configuration.pinnedServerPublicKeyDER,
            pinnedCertificateSHA256: configuration.pinnedCertificateSHA256,
            echConfigList: configuration.echConfigList)

        do {
            let client: any QUICHandshakeProvider
            if configuration.plaintext {
                client = QUICPlaintextHandshakeProvider(
                    role: role == .server ? .server : .client,
                    transportParams: Data(parameters.encoded()))
            } else if let factory = configuration.handshakeProvider {
                client = try factory(handshakeParameters)
            } else {
                client = try QUICBoringSSLHandshakeProvider(
                    parameters: handshakeParameters)
            }
            tls = client
            client.handshakeDataHandler = { [weak self] level, data in
                self?.appendHandshakeData(level: level, data: data)
            }
            client.sessionHandler = { [weak self] blob in
                self?.handleSessionTicket(blob)
            }
            client.earlyDataRejectedHandler = { [weak self] in
                self?.pendingEarlyDataRejection = true
            }
            client.flushHandler = {}
            client.alertHandler = { [weak self] level, alert in
                self?.log("TLS alert \(alert) at level \(level)")
            }
            client.secretsHandler = { [weak self] level, read, write, cipherID in
                self?.installSecrets(level: level, read: read, write: write,
                                     cipherID: cipherID)
            }
            if configuration.plaintext {
                // quinn-plaintext 的 initial/handshake/1-RTT 都是同一组明文
                // 密钥：不加密、不做头保护、包尾 8 字节 SeaHash tag。
                handshakeKeys = QUICKeySet(read: .plaintext(), write: .plaintext())
                applicationKeys = QUICKeySet(read: .plaintext(), write: .plaintext())
                stats.cipherSuite = 0
                stats.negotiatedALPN = ""
            }
            try client.start()
        } catch {
            fail(.tls("\(error)"))
            return false
        }
        if tls?.isEarlyDataOffered == true {
            stats.earlyDataOffered = true
            qlog?.event("connectivity:early_data_offered", [:])
        }
        sendPending()
        return true
    }

    private func appendHandshakeData(level: Int, data: Data) {
        guard let encryptionLevel = QUICEncryptionLevel(rawValue: level) else { return }
        cryptoStreams[encryptionLevel]?.data.append(contentsOf: data)
    }

    private func installSecrets(level: Int, read: Data?, write: Data?,
                                cipherID: UInt16) {
        guard let encryptionLevel = QUICEncryptionLevel(rawValue: level),
              encryptionLevel == .earlyData || encryptionLevel == .handshake
                || encryptionLevel == .application else {
            return  // Initial 密钥由 QUIC 层自己从 DCID 派生
        }
        guard let suite = QUICCipherSuite.from(cipherID: cipherID) else {
            fail(.tls("未知 cipher suite 0x\(String(cipherID, radix: 16))"))
            return
        }
        stats.cipherSuite = cipherID
        if encryptionLevel == .earlyData {
            // 客户端只发送 0-RTT，不接收。
            if let write, !write.isEmpty {
                earlyDataKeys.write = QUICPacketProtection(
                    secret: [UInt8](write), suite: suite)
            }
            qlog?.event("connectivity:early_data_keys", ["has_write": write != nil])
            return
        }
        if encryptionLevel == .handshake {
            // 收到 ServerHello（Handshake 读密钥）后客户端不能再发 0-RTT。
            earlyDataKeys = QUICKeySet()
        }
        var keys = encryptionLevel == .handshake ? handshakeKeys : applicationKeys
        if let read, !read.isEmpty {
            keys.read = QUICPacketProtection(secret: [UInt8](read), suite: suite)
        }
        if let write, !write.isEmpty {
            keys.write = QUICPacketProtection(secret: [UInt8](write), suite: suite)
        }
        if encryptionLevel == .handshake {
            handshakeKeys = keys
        } else {
            if let read, !read.isEmpty {
                applicationReadPhase = 0
                previousApplicationReadKeys = nil
            }
            if let write, !write.isEmpty {
                applicationWritePhase = 0
            }
            applicationKeys = keys
            nextApplicationReadKeys = applicationKeys.read?.nextPhase()
        }
    }

    // MARK: - 数据报入口

    private func receiveDatagram(_ bytes: [UInt8], from path: QUICPath,
                                 deferSend: Bool = false) {
        guard !bytes.isEmpty else { return }
        switch state {
        case .closed, .closing: return
        default: break
        }
        stats.packetsReceived += 1
        stats.bytesReceived += bytes.count
        idleDeadline = SwiftQUICConnection.now() +
            (connectedOnce ? configuration.idleTimeout : configuration.handshakeTimeout)

        var offset = 0
        while offset < bytes.count {
            let header: QUICPacketHeader
            do {
                header = try QUICPacketCodec.parseHeader(
                    datagram: bytes, offset: offset,
                    destinationConnectionIDLength: sourceConnectionID.count)
            } catch {
                // RFC 9000 §10.2.1：未认证或畸形 UDP 包静默丢弃，不终止活跃连接。
                qlog?.event("transport:packet_dropped", ["reason": "parse_header"])
                return
            }
            switch header.kind {
            case .versionNegotiation:
                handleVersionNegotiation(header)
                return
            case .long(.retry):
                handleRetry(header)
                return
            case .long(.zeroRTT):
                return  // 客户端不接收 0-RTT
            case .long(.initial), .long(.handshake), .short:
                break
            }

            guard header.version == QUICPacketCodec.version1 else {
                return  // 不支持的版本，丢弃
            }
            guard isLocalConnectionID(header.destinationConnectionID) else {
                // 不是发给这个连接的包：处理 Stateless Reset（RFC 9000 §10.3.2）。
                // 只在数据报首包（offset == 0）时判断，合并包的中段不可能是 Reset。
                if offset == 0 {
                    handleUnmatchedDestinationPacket(header, datagram: bytes, path: path)
                }
                return
            }
            if case .short = header.kind {
                if let decrypted = decryptApplicationPacket(header: header) {
                    if pendingPeerKeyUpdate {
                        pendingPeerKeyUpdate = false
                        switchWriteKeysForPeerUpdate()
                    }
                    processPacket(decrypted, space: .application, from: path)
                } else {
                    log("decrypt failed pn-space=application size=\(header.bytes.count)")
                }
                break
            }
            let space: QUICPacketSpace
            let key: QUICPacketProtection
            switch header.kind {
            case .long(.initial):
                space = .initial
                guard let read = initialKeys?.read else {
                    offset += header.bytes.count
                    continue
                }
                key = read
            case .long(.handshake):
                space = .handshake
                guard let read = handshakeKeys.read else {
                    offset += header.bytes.count
                    continue
                }
                key = read
            default:
                return
            }
            let largest = ackStates[space]?.largestReceived
            do {
                if let decrypted = try QUICPacketCodec.removeProtectionAndDecrypt(
                    header: header, keys: key, largestReceived: largest) {
                    processPacket(decrypted, space: space, from: path)
                } else {
                    log("decrypt failed pn-space=\(space) size=\(header.bytes.count)")
                }
            } catch {
                fail(.protocolViolation("\(error)"), code: .frameEncodingError)
                return
            }
            offset += header.bytes.count
        }
        if !deferSend {
            sendPending()
            scheduleTimer()
        }
    }

    /// DCID 不匹配本连接的包：服务端角色回 Stateless Reset，客户端角色
    /// 比对尾部 16 字节与对端广告的 token，命中后静默终止（不回任何包）。
    /// 注意 plaintext 服务端监听器（QUICPlaintextServer）按 DCID 解复用时
    /// 未知 CID 的包不会路由到任何连接对象，那条路径无法在此发送 Reset，
    /// 需要监听器侧接入后才生效；这里覆盖的是已路由到本连接的未知 DCID 包。
    private func handleUnmatchedDestinationPacket(_ header: QUICPacketHeader,
                                                  datagram: [UInt8], path: QUICPath) {
        if role == .server {
            guard configuration.plaintext,
                  let resetToken = localStatelessResetToken,
                  resetToken.count == 16 else { return }
            let packet = QUICPacketCodec.buildStatelessReset(
                destinationConnectionID: header.destinationConnectionID, token: resetToken)
            sendDatagram(packet, on: path)
            stats.packetsSent += 1
            qlog?.event("transport:stateless_reset_sent", [
                "dcid_length": header.destinationConnectionID.count,
                "size": packet.count,
            ])
            return
        }
        guard datagram.count >= 38,
              let peerToken = peerTransportParameters?.statelessResetToken,
              peerToken.count == 16,
              Array(datagram.suffix(16)) == peerToken else { return }
        qlog?.event("transport:stateless_reset_received", [
            "size": datagram.count,
        ])
        closeWithError(.closed("收到 Stateless Reset"), code: .noError,
                       application: connectedOnce, sendClose: false)
    }

    @inline(__always)
    private static func readVarintRaw(_ base: UnsafePointer<UInt8>, _ offset: inout Int, _ end: Int) -> UInt64? {
        guard offset < end else { return nil }
        let first = base[offset]
        let length = 1 << Int(first >> 6)
        guard offset + length <= end else { return nil }
        var value = UInt64(first & 0x3f)
        if length > 1 {
            for i in 1..<length {
                value = (value << 8) | UInt64(base[offset + i])
            }
        }
        offset += length
        return value
    }

    /// 零拷贝 1-RTT 短包头快速接收路径：直接在 POSIX recv 缓冲上校验 DCID、栈上组 AAD、
    /// 解密到复用的明文缓冲，并原地解析 STREAM / ACK / MAX_DATA 等高频帧。
    /// 遇到 Key Update、非主本地 CID 或异常包时返回 false，由调用方无损回退到完整路径。
    private func receiveShortDatagramFast(base: UnsafePointer<UInt8>, count: Int,
                                          from path: QUICPath) -> Bool {
        guard !reusableBuffersSuspended else { return false }
        guard let readKey = applicationKeys.read, !readKey.isPlaintext else { return false }
        let dcidLen = sourceConnectionID.count
        let pnOffset = 1 + dcidLen
        let sampleOffset = pnOffset + 4
        guard sampleOffset + 16 <= count else { return false }
        // 快速比对主 sourceConnectionID；非主本地 CID（如连接迁移轮换后）回退通用路径。
        for i in 0..<dcidLen {
            if base[1 + i] != sourceConnectionID[i] { return false }
        }
        guard let mask = readKey.headerMaskRaw(sample: base.advanced(by: sampleOffset)) else {
            return false
        }
        let first = base[0] ^ (mask.0 & 0x1f)
        let keyPhase = (first >> 2) & 1
        if keyPhase != applicationReadPhase { return false }
        let pnLength = Int(first & 0x03) + 1
        let ctOffset = pnOffset + pnLength
        guard ctOffset + 16 <= count else { return false }

        let plaintextBuf = ensureRXPlaintextBuffer()
        var truncated: UInt64 = 0
        var plainLen: Int?
        var packetNumber: UInt64 = 0
        withUnsafeTemporaryAllocation(of: UInt8.self, capacity: ctOffset) { aadBuf in
            guard let aadBase = aadBuf.baseAddress else { return }
            aadBase[0] = first
            if dcidLen > 0 {
                aadBase.advanced(by: 1).initialize(from: base.advanced(by: 1), count: dcidLen)
            }
            for i in 0..<pnLength {
                let m: UInt8
                switch i {
                case 0: m = mask.1
                case 1: m = mask.2
                case 2: m = mask.3
                default: m = mask.4
                }
                let plain = base[pnOffset + i] ^ m
                aadBase[pnOffset + i] = plain
                truncated = (truncated << 8) | UInt64(plain)
            }
            let largest = ackStates[.application]?.largestReceived
            packetNumber = QUICPacketCodec.decodePacketNumber(
                truncated: truncated, length: pnLength, largestReceived: largest)
            plainLen = readKey.openRaw(
                packetNumber: packetNumber,
                aad: aadBase, aadLen: ctOffset,
                ciphertext: base.advanced(by: ctOffset), ciphertextLen: count - ctOffset,
                outPlaintext: plaintextBuf)
        }
        guard let plainLen else { return false }
        guard first & 0x18 == 0 else {
            fail(.protocolViolation("短头包保留位非 0"), code: .frameEncodingError)
            return true
        }

        stats.packetsReceived += 1
        stats.bytesReceived += count

        let isDuplicate = ackStates[.application]?.ranges.contains(packetNumber) ?? false
        if isDuplicate {
            // 重复包只需检查是否包含 ack-eliciting 帧
            var off = 0
            var ackEliciting = false
            while off < plainLen {
                let t = plaintextBuf[off]
                if t == 0x00 {
                    off += 1
                    continue
                }
                if t != 0x02 && t != 0x03 && t != 0x1c && t != 0x1d {
                    ackEliciting = true
                    break
                }
                break
            }
            if ackEliciting { ackStates[.application]?.pending = true }
            return true
        }

        var off = 0
        var ackEliciting = false
        while off < plainLen {
            let frameStart = off
            guard let frameType = Self.readVarintRaw(plaintextBuf, &off, plainLen) else {
                fail(.protocolViolation("数据包在帧类型处结束"), code: .frameEncodingError)
                return true
            }
            switch frameType {
            case 0x00:
                while off < plainLen && plaintextBuf[off] == 0x00 { off += 1 }
            case 0x01:
                ackEliciting = true
            case 0x08...0x0f:
                ackEliciting = true
                guard let streamID = Self.readVarintRaw(plaintextBuf, &off, plainLen) else {
                    fail(.protocolViolation("STREAM 帧缺少流 ID"), code: .frameEncodingError)
                    return true
                }
                let hasOffset = (frameType & 0x04) != 0
                let hasLength = (frameType & 0x02) != 0
                let fin = (frameType & 0x01) != 0
                let streamOffset: UInt64
                if hasOffset {
                    guard let v = Self.readVarintRaw(plaintextBuf, &off, plainLen) else {
                        fail(.protocolViolation("STREAM 帧缺少偏移"), code: .frameEncodingError)
                        return true
                    }
                    streamOffset = v
                } else {
                    streamOffset = 0
                }
                let dataLen: Int
                if hasLength {
                    guard let rawLen = Self.readVarintRaw(plaintextBuf, &off, plainLen),
                          rawLen <= UInt64(plainLen - off) else {
                        fail(.protocolViolation("STREAM 帧长度越界"), code: .frameEncodingError)
                        return true
                    }
                    dataLen = Int(rawLen)
                } else {
                    dataLen = plainLen - off
                }
                guard streamOffset < (1 << 62) else {
                    fail(.protocolViolation("STREAM 偏移溢出"), code: .frameEncodingError)
                    return true
                }
                handleStreamFrameRaw(id: streamID, offset: streamOffset, fin: fin,
                                     base: plaintextBuf.advanced(by: off), count: dataLen,
                                     deferDeliver: true)
                off += dataLen
            case 0x02, 0x03:
                guard let largest = Self.readVarintRaw(plaintextBuf, &off, plainLen),
                      let delay = Self.readVarintRaw(plaintextBuf, &off, plainLen),
                      let rangeCount = Self.readVarintRaw(plaintextBuf, &off, plainLen),
                      let firstRange = Self.readVarintRaw(plaintextBuf, &off, plainLen),
                      firstRange < (1 << 62), rangeCount < 1024, largest >= firstRange else {
                    fail(.protocolViolation("ACK 帧格式非法"), code: .frameEncodingError)
                    return true
                }
                var ranges: [(start: UInt64, end: UInt64)] = []
                ranges.reserveCapacity(Int(rangeCount) + 1)
                ranges.append((largest - firstRange, largest))
                if rangeCount > 0 {
                    for _ in 0..<rangeCount {
                        guard let gap = Self.readVarintRaw(plaintextBuf, &off, plainLen),
                              let length = Self.readVarintRaw(plaintextBuf, &off, plainLen),
                              gap < (1 << 62), length < (1 << 62) else {
                            fail(.protocolViolation("ACK 间隙非法"), code: .frameEncodingError)
                            return true
                        }
                        let nextEnd = ranges[ranges.count - 1].start
                        guard nextEnd >= gap + 2, nextEnd - gap - 2 >= length else {
                            fail(.protocolViolation("ACK 范围下溢"), code: .frameEncodingError)
                            return true
                        }
                        let end = nextEnd - gap - 2
                        ranges.append((end - length, end))
                    }
                }
                if frameType == 0x03 {
                    guard Self.readVarintRaw(plaintextBuf, &off, plainLen) != nil,
                          Self.readVarintRaw(plaintextBuf, &off, plainLen) != nil,
                          Self.readVarintRaw(plaintextBuf, &off, plainLen) != nil else {
                        fail(.protocolViolation("ACK ECN 计数截断"), code: .frameEncodingError)
                        return true
                    }
                }
                handleAck(QUICAckFrame(largestAcknowledged: largest, ackDelay: delay, ranges: ranges),
                          space: .application, deferTimer: true)
            case 0x10:
                ackEliciting = true
                guard let maximum = Self.readVarintRaw(plaintextBuf, &off, plainLen) else {
                    fail(.protocolViolation("MAX_DATA 截断"), code: .frameEncodingError)
                    return true
                }
                if maximum > peerMaxData {
                    peerMaxData = maximum
                    stats.peerMaxData = peerMaxData
                }
            case 0x11:
                ackEliciting = true
                guard let sid = Self.readVarintRaw(plaintextBuf, &off, plainLen),
                      let maximum = Self.readVarintRaw(plaintextBuf, &off, plainLen) else {
                    fail(.protocolViolation("MAX_STREAM_DATA 截断"), code: .frameEncodingError)
                    return true
                }
                if let stream = streams[sid], maximum > stream.maxStreamData {
                    stream.maxStreamData = maximum
                    stream.streamDataBlockedSentAt = nil
                }
            case 0x30, 0x31:
                // RFC 9221 DATAGRAM 零拷贝快路径（MASQUE CONNECT-IP / TUIC UDP / Hysteria2 UDP）
                ackEliciting = true
                let dataLen: Int
                if frameType == 0x31 {
                    guard let rawLen = Self.readVarintRaw(plaintextBuf, &off, plainLen),
                          rawLen <= UInt64(plainLen - off) else {
                        fail(.protocolViolation("DATAGRAM 帧长度越界"), code: .frameEncodingError)
                        return true
                    }
                    dataLen = Int(rawLen)
                } else {
                    dataLen = plainLen - off
                }
                deliverDatagramRaw(base: plaintextBuf.advanced(by: off), count: dataLen)
                off += dataLen
            default:
                // 低频控制帧回退通用解析器
                let slice = Array(UnsafeBufferPointer(start: plaintextBuf.advanced(by: frameStart),
                                                      count: plainLen - frameStart))
                var reader = QUICReader(slice)
                do {
                    let frame = try QUICFrame.parse(&reader)
                    if frame.isAckEliciting { ackEliciting = true }
                    off = frameStart + reader.offset
                    handleFrame(frame, space: .application, from: path)
                } catch {
                    fail(.protocolViolation("\(error)"), code: .frameEncodingError)
                    return true
                }
            }
            switch state {
            case .closed, .closing: return true
            default: break
            }
        }
        let now = SwiftQUICConnection.now()
        ackStates[.application]?.record(packetNumber, ackEliciting: ackEliciting,
                                        now: now, delay: 0.010)
        return true
    }

    // MARK: - Key Update（RFC 9001 §6）

    /// 依次尝试当前、下一、上一阶段的读密钥。用错阶段的头保护密钥会解出
    /// 随机首字节，失败只代表候选不对，不影响连接。
    private func decryptApplicationPacket(
        header: QUICPacketHeader) -> QUICDecryptedPacket? {
        let largest = ackStates[.application]?.largestReceived
        // plaintext 的 Key Update 没有密码学意义（quinn-plaintext 的
        // next_1rtt_keys 只是再给一份同样的明文密钥），但 quinn 仍会在发出
        // 随机 10..1000 个 1-RTT 包后翻转 Key Phase 位。SeaHash tag 覆盖首字节，
        // 所以按实际包头校验即可；这里不把 Key Phase 当成密钥选择条件。
        if let read = applicationKeys.read, read.isPlaintext {
            return try? QUICPacketCodec.removeProtectionAndDecrypt(
                header: header, keys: read, largestReceived: largest)
        }
        var candidates: [(key: QUICPacketProtection, phase: UInt8, isNew: Bool)] = []
        if let read = applicationKeys.read {
            candidates.append((read, applicationReadPhase, false))
        }
        if let next = nextApplicationReadKeys {
            candidates.append((next, applicationReadPhase ^ 1, true))
        }
        if let previous = previousApplicationReadKeys {
            candidates.append((previous, applicationReadPhase ^ 1, false))
        }
        for candidate in candidates {
            do {
                guard let packet = try QUICPacketCodec.removeProtectionAndDecrypt(
                    header: header, keys: candidate.key,
                    largestReceived: largest,
                    expectedKeyPhase: candidate.phase) else { continue }
                if candidate.isNew {
                    guard handshakeConfirmed else {
                        fail(.protocolViolation("握手确认前收到 Key Update"), code: .keyUpdateError)
                        return nil
                    }
                    promoteReadKeys()
                }
                return packet
            } catch {
                continue
            }
        }
        if !candidates.isEmpty {
            qlog?.event("transport:packet_dropped", ["reason": "key_phase"])
        }
        return nil
    }

    private func promoteReadKeys() {
        guard let next = nextApplicationReadKeys else { return }
        previousApplicationReadKeys = applicationKeys.read
        applicationKeys.read = next
        nextApplicationReadKeys = applicationKeys.read?.nextPhase()
        applicationReadPhase ^= 1
        stats.keyUpdateReads += 1
        qlog?.event("connectivity:key_update", [
            "direction": "read", "phase": Int(applicationReadPhase),
        ])
        // aioquic / quic-go 的 Key Update 是双向同步的：对端换了发送阶段后
        // 也期待我们的发送阶段跟着换，否则它会用新阶段解不开我们的包。
        if !keyUpdatePendingAck, handshakeConfirmed,
           applicationKeys.write != nil {
            pendingPeerKeyUpdate = true
        }
    }

    /// 对端先发起 Key Update 时，在处理该包/发送 ACK 之前先切换写密钥。
    private func switchWriteKeysForPeerUpdate() {
        guard connectedOnce, handshakeConfirmed, !keyUpdatePendingAck,
              let current = applicationKeys.write else { return }
        applicationKeys.write = current.nextPhase()
        applicationWritePhase ^= 1
        keyUpdatePendingAck = true
        lastKeyUpdateTime = SwiftQUICConnection.now()
        stats.keyUpdates += 1
        pendingControlFrames.append(.ping)
        qlog?.event("connectivity:key_update", [
            "direction": "write", "phase": Int(applicationWritePhase),
        ])
    }

    private func performKeyUpdate() {
        switchWriteKeysForPeerUpdate()
        sendPending()
    }

    private func resetKeyUpdateState() {
        applicationReadPhase = 0
        applicationWritePhase = 0
        nextApplicationReadKeys = nil
        previousApplicationReadKeys = nil
        handshakeConfirmed = false
        keyUpdatePendingAck = false
        pendingPeerKeyUpdate = false
        lastKeyUpdateTime = 0
    }

    private func processPacket(_ packet: QUICDecryptedPacket, space: QUICPacketSpace,
                               from path: QUICPath) {
        if space == .initial, serverConnectionID == nil,
           let source = packet.sourceConnectionID {
            serverConnectionID = source
        }
        let isDuplicate = ackStates[space]?.ranges.contains(packet.packetNumber) ?? false
        var frames: [QUICFrame] = []
        var reader = QUICReader(packet.payload)
        do {
            while !reader.isAtEnd {
                frames.append(try QUICFrame.parse(&reader))
            }
        } catch {
            fail(.protocolViolation("\(error)"), code: .frameEncodingError)
            return
        }
        let ackEliciting = frames.contains { $0.isAckEliciting }
        let now = SwiftQUICConnection.now()
        // RFC 9000 §13.2.2：Initial/Handshake 立即回 ACK；1-RTT 顺序包每 4 个合并回 ACK，
        // 乱序/重包立即回 ACK，不足 4 个时最迟 10ms（< max_ack_delay 25ms）由定时器刷出。
        let ackDelay: Double? = (space == .application && connectedOnce) ? 0.010 : nil
        if !isDuplicate {
            ackStates[space]?.record(packet.packetNumber, ackEliciting: ackEliciting,
                                     now: now, delay: ackDelay)
        } else if ackEliciting {
            ackStates[space]?.pending = true
        }
        qlog?.event("transport:packet_received", [
            "packet_number": packet.packetNumber,
            "space": "\(space)",
            "size": packet.bytes.count,
            "duplicate": isDuplicate,
        ])
        guard !isDuplicate else { return }
        for frame in frames {
            handleFrame(frame, space: space, from: path)
            switch state {
            case .closed, .closing: return
            default: break
            }
        }
        // 服务端要等客户端 ACK 完我们的 Handshake flight 才进入 established，
        // 与 quinn 一致：否则 HANDSHAKE_DONE 会让客户端在发出 Handshake ACK
        // 之前丢弃 Handshake 密钥，服务端会永远收不到 ACK 并反复重传。
        if role == .server, !connectedOnce, space == .handshake,
           tls?.isHandshakeComplete == true {
            finishHandshakeIfNeeded()
        }
    }

    // MARK: - 帧处理

    private func handleFrame(_ frame: QUICFrame, space: QUICPacketSpace,
                             from path: QUICPath) {
        switch frame {
        case .padding, .ping:
            break
        case .ack(let ack):
            handleAck(ack, space: space)
        case .crypto(let offset, let data):
            handleCryptoFrame(offset: offset, data: data,
                              level: space.encryptionLevel)
        case .stream(let id, let offset, let fin, let data):
            handleStreamFrame(id: id, offset: offset, fin: fin, data: data)
        case .resetStream(let id, let appErr, let finalSize):
            if appErr != 0 {
                Self.diagnosticSink?("quic_reset", "stream=\(id) appErr=\(appErr) finalSize=\(finalSize)")
            }
            handleResetStream(id: id, finalSize: finalSize)
        case .stopSending(let id, let appErr):
            if appErr != 0 {
                Self.diagnosticSink?("quic_stop_sending", "stream=\(id) appErr=\(appErr)")
            }
            if let stream = streams[id] {
                stream.sendStopped = true
                updateSendableStream(stream)
                sendPending()
            }
        case .maxData(let maximum):
            if maximum > peerMaxData {
                peerMaxData = maximum
                stats.peerMaxData = peerMaxData
                sendPending()
            }
        case .maxStreamData(let id, let maximum):
            if let stream = streams[id], maximum > stream.maxStreamData {
                stream.maxStreamData = maximum
                stream.streamDataBlockedSentAt = nil
                sendPending()
            }
        case .maxStreams(let bidirectional, let maximum):
            if bidirectional {
                if maximum > peerMaxStreamsBidi {
                    peerMaxStreamsBidi = maximum
                    stats.peerMaxStreamsBidi = peerMaxStreamsBidi
                    streamsBlockedBidiSentAt = nil
                    sendPending()
                }
            } else {
                if maximum > peerMaxStreamsUni {
                    peerMaxStreamsUni = maximum
                    streamsBlockedUniSentAt = nil
                    sendPending()
                }
            }
        case .newConnectionID(let sequence, let retire, let cid, let token):
            handleNewConnectionID(sequence: sequence, retirePriorTo: retire,
                                  cid: cid, token: token)
        case .retireConnectionID(let sequence):
            handleRetireConnectionID(sequence)
        case .dataBlocked:
            enqueueReliableControl(.maxData(localMaxData))
            sendPending()
        case .streamDataBlocked(let id, _):
            if let stream = streams[id] {
                enqueueReliableControl(.maxStreamData(streamID: id, maximum: stream.recvLimit))
                sendPending()
            }
        case .streamsBlocked(let bidirectional, _):
            let limit = bidirectional ? localMaxStreamsBidi : localMaxStreamsUni
            enqueueReliableControl(.maxStreams(bidirectional: bidirectional, maximum: limit))
            sendPending()
        case .newToken(let newToken):
            // RFC 9000 §8.1.3：仅服务端可发 NEW_TOKEN。客户端按服务器名保存，
            // 下次建连时一次性取出放入 Initial；过期（24h）或被服务端以
            // Retry 拒绝后作废（Retry 路径见 handleRetry）。
            if role == .client, !newToken.isEmpty {
                QUICNewTokenStore.shared.store(token: newToken, forKey: newTokenStoreKey())
                qlog?.event("connectivity:new_token_stored", [
                    "token_length": newToken.count,
                ])
            }
        case .pathResponse(let data):
            handlePathResponse(data, from: path)
        case .datagram(let data):
            deliverDatagram(data)
        case .pathChallenge(let data):
            sendPathResponse(data, on: path)
        case .connectionClose(let code, let frameType, let reason):
            if code != 0 {
                Self.diagnosticSink?("quic_close",
                                     "code=\(code) frame=\(frameType.map(String.init) ?? "app") reason=\(reason)")
            }
            if frameType != nil, (0x100...0x1ff).contains(code) {
                // RFC 9001 §4.8：传输层 CONNECTION_CLOSE 的 0x100–0x1ff 是
                // QUIC CRYPTO_ERROR，低 8 位是 TLS alert。TLS 1.3 里服务端
                // 校验客户端证书（mTLS）失败就发生在客户端本地握手「完成」
                // 之后，这里是唯一能拿到失败原因的地方；不解码就只剩一个
                // 裸数字，调用方无法归因。
                let alert = UInt8(truncatingIfNeeded: code & 0xff)
                closeWithError(.tls(Self.tlsAlertMessage(alert, reason: reason)),
                               code: .noError, application: false, sendClose: false)
            } else if frameType == nil && code == 0x100 {
                // HTTP/3 H3_NO_ERROR：对端正常回收连接，不是传输失败。
                closeWithError(.peerGracefulClose(code, reason), code: .noError,
                               application: false, sendClose: false)
            } else {
                let message = "对端关闭（code=\(code)，"
                    + "frame=\(frameType.map(String.init) ?? "app")，\(reason)）"
                closeWithError(.closed(message), code: .noError, application: false,
                               sendClose: false)
            }
        case .handshakeDone:
            discardHandshakeKeys = true
            handshakeConfirmed = true
            lastKeyUpdateTime = SwiftQUICConnection.now()
            updatePTO()
            qlog?.event("connectivity:handshake_confirmed", [:])
        }
    }

    private func handleAck(_ ack: QUICAckFrame, space: QUICPacketSpace, deferTimer: Bool = false) {
        if let sent = largestSentPacketNumber[space],
           ack.largestAcknowledged > sent {
            fail(.protocolViolation("ACK 确认了未发送的包"), code: .protocolViolation)
            return
        }
        let now = SwiftQUICConnection.now()
        var ackedBytes = 0
        var ackedCount = 0
        var largestPacket: QUICSentPacket?
        var keyUpdateConfirmed = false
        var ackedAppPackets: [QUICSentPacket] = []
        if let sentMap = sentPackets[space], !sentMap.isEmpty,
           let oldest = oldestSentNumber[space],
           let largestSent = largestSentPacketNumber[space] {
            // 按 [oldest, largestSent] 截断 ACK 区间直接哈希查找，避免每包 ACK 全表扫描 sentPackets。
            var span: UInt64 = 0
            for range in ack.ranges {
                if range.end < oldest { break }
                let lo = max(range.start, oldest)
                let hi = min(range.end, largestSent)
                if lo <= hi { span &+= (hi - lo + 1) }
            }
            if span <= UInt64(sentMap.count) {
                for range in ack.ranges {
                    if range.end < oldest { break }
                    let lo = max(range.start, oldest)
                    let hi = min(range.end, largestSent)
                    guard lo <= hi else { continue }
                    var num = hi
                    while true {
                        if let packet = sentPackets[space]?.removeValue(forKey: num) {
                            if num == ack.largestAcknowledged { largestPacket = packet }
                            ackedBytes += packet.size
                            ackedCount += 1
                            if space == .application { ackedAppPackets.append(packet) }
                            bytesInFlight -= packet.size
                            if keyUpdatePendingAck, packet.keyPhase == applicationWritePhase {
                                keyUpdateConfirmed = true
                            }
                            acknowledge(frames: packet.frames)
                        }
                        if num == lo { break }
                        num -= 1
                    }
                }
                if ackedCount > 0 { advanceOldestSentNumber(space: space) }
            } else {
                var matched: [(UInt64, QUICSentPacket)] = []
                for (number, packet) in sentMap {
                    if rfcAckContains(ack, number) {
                        matched.append((number, packet))
                    }
                }
                for (number, packet) in matched {
                    _ = sentPackets[space]?.removeValue(forKey: number)
                    if number == ack.largestAcknowledged { largestPacket = packet }
                    ackedBytes += packet.size
                    ackedCount += 1
                    if space == .application { ackedAppPackets.append(packet) }
                    bytesInFlight -= packet.size
                    if keyUpdatePendingAck, packet.keyPhase == applicationWritePhase {
                        keyUpdateConfirmed = true
                    }
                    acknowledge(frames: packet.frames)
                }
                if ackedCount > 0 { advanceOldestSentNumber(space: space) }
            }
        }
        // RFC 9002 §5.1：仅当新确认包中包含 ack.largestAcknowledged（且至少含 1 个
        // ack-eliciting 包；sentPackets 仅记录 ack-eliciting 包）时采样 RTT。
        if let largestPacket {
            updateRTT(sample: max(0, now - largestPacket.time), ackDelay: ack.ackDelay, space: space)
        }
        let spaceLargestAcked = max(largestAckedPacketNumber[space] ?? 0, ack.largestAcknowledged)
        largestAckedPacketNumber[space] = spaceLargestAcked
        if space == .application, ackedCount > 0 {
            // 先把本批确认计入 delivered 总账，再用各被确认包的发送快照
            // 算 delivery-rate 样本（Linux tcp_rate / BBR draft 等价式）：
            //   delta    = deliveredNow - packet.deliveredAtSend
            //   interval = max(now - packet.deliveredTimeAtSend,
            //                  now - packet.sentTime)
            // 一批取最大值后喂给 CC（只有 BBR 消费），先于 onPacketsAcked
            // 是为了让其本轮的窗口/pacing 模型用上新样本。虚假丢失的包
            // 记录已在 markLost 时删除，不会进入 ackedAppPackets。
            deliveredBytes += ackedBytes
            lastDeliveredTime = now
            var bestRate = 0.0
            for packet in ackedAppPackets {
                let delta = deliveredBytes - packet.deliveredAtSend
                guard delta > 0 else { continue }
                let interval = max(now - packet.deliveredTimeAtSend,
                                   now - packet.time)
                guard interval >= 0.001 else { continue }
                bestRate = max(bestRate, Double(delta) / interval)
            }
            if bestRate > 0 {
                congestionControl.onDeliveryRateSample(rate: bestRate, now: now)
            }
        }
        if ackedCount > 0 {
            congestionControl.onPacketsAcked(ackedBytes: ackedBytes,
                                             packets: ackedCount, now: now)
            if keyUpdateConfirmed {
                keyUpdatePendingAck = false
                qlog?.event("connectivity:key_update_confirmed",
                            ["phase": Int(applicationWritePhase)])
            }
        }
        if ackedBytes > 0 {
            ackBatchPTOCount = ptoCount
            ptoCount = 0
            updatePTO()
        }
        // 被 ACK 的包落在已打开的拥塞区间内（发送时刻在区间内）说明该区间
        // 期间链路并非全程阻塞，区间作废；ACK 的探测包发送时刻晚于区间末端，
        // 不作废区间，其后声明的丢失包仍可延长区间并触发持续拥塞。
        if let largestPacket, let start = congestionPeriodStart,
           let end = congestionPeriodEnd,
           largestPacket.time >= start, largestPacket.time <= end {
            resetCongestionPeriod()
        }
        detectLostPackets(space: space, now: now)
        flushCongestionLoss(now: now)
        ackBatchPTOCount = 0
        qlog?.event("recovery:metrics_updated", [
            "space": "\(space)",
            "latest_rtt": latestRTT * 1000,
            "smoothed_rtt": smoothedRTT * 1000,
            "congestion_window": congestionControl.congestionWindow,
            "bytes_in_flight": bytesInFlight,
            "cc": congestionControl.name,
            "pacing_rate": congestionControl.pacingRate,
            "ack_rate": congestionControl.ackRate,
        ])
        stats.smoothedRTT = smoothedRTT
        stats.latestRTT = latestRTT
        syncCongestionStats()
        if !deferTimer { scheduleTimer() }
    }

    private func rfcAckContains(_ ack: QUICAckFrame, _ number: UInt64) -> Bool {
        for range in ack.ranges {
            if number >= range.start && number <= range.end { return true }
            if number > range.end { return false }
        }
        return false
    }

    private func acknowledge(frames: [QUICSentFrame]) {
        for frame in frames {
            switch frame {
            case .crypto(let level, let offset, let length):
                cryptoStreams[level]?.acked.insert(offset..<(offset + UInt64(length)))
            case .stream(let id, let offset, let length, let fin):
                guard let stream = streams[id] else { continue }
                stream.acked.insert(offset..<(offset + UInt64(length)))
                trimAckedStreamData(stream)
                if fin { stream.finAcked = true }
                pruneStreamIfFinished(stream)
            case .datagram:
                break  // DATAGRAM 不可靠，不记录/重传
            case .ping, .control, .reliableControl:
                break
            }
        }
    }

    /// RFC 9002 §6.1.1 & §6.1.2：包阈值（largestAcked >= 3）与时间阈值（packet.number < largestAcked）。
    /// 因为包号与发送时间均单调递增，从 oldestSentNumber 顺序扫描并在首个未超阈值的在途包处提前终止。
    private func detectLostPackets(space: QUICPacketSpace, now: Double) {
        guard let largestAcked = largestAckedPacketNumber[space],
              var num = oldestSentNumber[space] else { return }
        let lossDelay = lossDetectionDelay()
        let packetThreshold: UInt64? = largestAcked >= 3 ? (largestAcked - 3) : nil
        while num < largestAcked {
            if let packet = sentPackets[space]?[num] {
                if let threshold = packetThreshold, num <= threshold {
                    markLost(packet, space: space)
                } else if now - packet.time >= lossDelay {
                    markLost(packet, space: space)
                } else {
                    break
                }
            }
            num += 1
        }
    }

    private func markLost(_ packet: QUICSentPacket, space: QUICPacketSpace) {
        guard removeSentPacket(packet.number, space: space) != nil else { return }
        bytesInFlight = max(0, bytesInFlight - packet.size)
        stats.packetsLost += 1
        stats.bytesInFlight = bytesInFlight
        for frame in packet.frames {
            switch frame {
            case .crypto(let level, let offset, let length):
                let end = offset + UInt64(length)
                if length > 0, let cs = cryptoStreams[level],
                   cs.acked.nextMissing(from: offset) < end {
                    cs.retransmit.append(offset..<end)
                }
            case .stream(let id, let offset, let length, let fin):
                guard let stream = streams[id] else { continue }
                if fin && !stream.finAcked { stream.finSent = false }  // FIN 丢了也要重发
                let end = offset + UInt64(length)
                if length > 0, stream.acked.nextMissing(from: offset) < end {
                    stream.retransmit.append(offset..<end)
                }
                updateSendableStream(stream)
            case .control:
                flowControlDirty = true
            case .reliableControl(let frame):
                enqueueReliableControl(frame)
            case .datagram:
                // 不可靠：丢包后直接丢弃，绝不重传。
                stats.datagramsDropped += 1
            case .ping:
                break
            }
        }
        pendingLossCount += 1
        pendingLossBytes += packet.size
        recordLostPacketForPersistentCongestion(sentAt: packet.time)
        qlog?.event("recovery:packet_lost", [
            "packet_number": packet.number,
            "space": "\(space)",
            "trigger": "loss_detection",
        ])
    }

    /// 删除一个在途包；如果它正好是最老包，把游标推进到下一个仍存在的包号。
    private func removeSentPacket(_ number: UInt64,
                                  space: QUICPacketSpace) -> QUICSentPacket? {
        guard let packet = sentPackets[space]?.removeValue(forKey: number) else {
            return nil
        }
        advanceOldestSentNumber(space: space)
        return packet
    }

    /// 最小包号游标只前进不后退：每个包号最多被检查一次，总代价 O(发出包数)。
    private func advanceOldestSentNumber(space: QUICPacketSpace) {
        guard let oldest = oldestSentNumber[space] else { return }
        var candidate = oldest
        while sentPackets[space]?[candidate] == nil {
            guard let largest = largestSentPacketNumber[space],
                  candidate < largest else {
                oldestSentNumber[space] = nil
                return
            }
            candidate += 1
        }
        oldestSentNumber[space] = candidate
    }

    private func flushCongestionLoss(now: Double) {
        guard pendingLossCount > 0 else { return }
        let count = pendingLossCount
        let bytes = pendingLossBytes
        pendingLossCount = 0
        pendingLossBytes = 0
        congestionControl.onPacketsLost(bytes: bytes, packets: count, now: now)
        // RFC 9002 §7.6：区间条件成立后在常规丢包反应之上再把窗口压到最小值。
        if pendingPersistentCongestion {
            pendingPersistentCongestion = false
            congestionControl.onPersistentCongestion(now: now)
            syncCongestionStats()
            qlog?.event("recovery:persistent_congestion", [
                "congestion_window": congestionControl.congestionWindow,
            ])
        }
    }

    /// 未带指数退避的 PTO 时长（RFC 9002 §7.6 的比较基准）。
    private func baseProbeTimeout() -> Double {
        let scale = pow(2.0, Double(max(ptoCount, 0)))
        guard scale > 0 else { return ptoDuration }
        return ptoDuration / scale
    }

    private func resetCongestionPeriod() {
        congestionPeriodStart = nil
        congestionPeriodEnd = nil
        congestionPeriodPTOs = 0
    }

    /// RFC 9002 §7.6：按丢包发送时刻累计持续拥塞区间。相邻丢失包发送间隔
    /// 不超过一个 base PTO 时视为同一区间，间隔更大则重新起区间；区间持续
    /// ≥3×PTO 且期间经历 ≥2 次 PTO 时置位 pendingPersistentCongestion，
    /// 单点丢包（区间时长近 0）永远不会触发。
    private func recordLostPacketForPersistentCongestion(sentAt: Double) {
        let basePTO = baseProbeTimeout()
        if congestionPeriodStart == nil {
            congestionPeriodStart = sentAt
            congestionPeriodEnd = sentAt
            congestionPeriodPTOs = max(ptoCount, ackBatchPTOCount)
        } else if sentAt < (congestionPeriodStart ?? sentAt) {
            congestionPeriodStart = sentAt
        } else if sentAt > (congestionPeriodEnd ?? sentAt) {
            if sentAt - (congestionPeriodEnd ?? sentAt) <= basePTO {
                congestionPeriodEnd = sentAt
            } else {
                congestionPeriodStart = sentAt
                congestionPeriodEnd = sentAt
                congestionPeriodPTOs = max(ptoCount, ackBatchPTOCount)
            }
        }
        if let start = congestionPeriodStart, let end = congestionPeriodEnd,
           end - start >= 3 * basePTO, congestionPeriodPTOs >= 2 {
            pendingPersistentCongestion = true
            resetCongestionPeriod()
        }
    }

    private func lossDetectionDelay() -> Double {
        max(latestRTT, smoothedRTT) * 9 / 8
    }

    private func updateRTT(sample: Double, ackDelay: UInt64, space: QUICPacketSpace) {
        latestRTT = sample
        let previousMinRTT = minRTT
        // RFC 9002 §5：minRTT 是最近 10 秒的最小值（窗口化后路径 RTT 抬升
        // 时钳制基准能跟随上升）。与 BBR 的 window10s 同法：500ms 桶聚合，
        // 每桶保留最小样本，窗口外样本过期删除。
        let now = SwiftQUICConnection.now()
        let bucketTime = floor(now * 2.0) / 2.0
        if let lastIndex = minRTTSamples.indices.last,
           minRTTSamples[lastIndex].time == bucketTime {
            if sample < minRTTSamples[lastIndex].value {
                minRTTSamples[lastIndex].value = sample
            }
        } else {
            minRTTSamples.append((time: bucketTime, value: sample))
        }
        let cutoff = bucketTime - 10.0
        if let firstValid = minRTTSamples.firstIndex(where: { $0.time >= cutoff }),
           firstValid > 0 {
            minRTTSamples.removeFirst(firstValid)
        }
        minRTT = minRTTSamples.map(\.value).min() ?? sample
        var adjusted = sample
        if space == .application {
            let exponent = Double(peerTransportParameters?.ackDelayExponent ?? 3)
            let delay = min(Double(ackDelay) * pow(2, exponent) / 1_000_000, maxAckDelay)
            // RFC 9002 §5.3：adjusted = max(sample - ackDelay, minRTT)。
            adjusted = max(sample - delay, minRTT)
        }
        if previousMinRTT.isInfinite {
            smoothedRTT = adjusted
            rttVariance = adjusted / 2
        } else {
            rttVariance = 0.75 * rttVariance + 0.25 * abs(smoothedRTT - adjusted)
            smoothedRTT = 0.875 * smoothedRTT + 0.125 * adjusted
        }
        congestionControl.onRTTUpdate(smoothedRTT: smoothedRTT)
        updatePTO()
    }

    private func updatePTO() {
        let ackDelayTerm = handshakeConfirmed ? maxAckDelay : 0
        let base = smoothedRTT + max(4 * rttVariance, 0.001) + ackDelayTerm
        ptoDuration = base * pow(2, Double(ptoCount))
        stats.smoothedRTT = smoothedRTT
        stats.latestRTT = latestRTT
    }

    // MARK: - CRYPTO

    private func handleCryptoFrame(offset: UInt64, data: [UInt8],
                                   level: QUICEncryptionLevel) {
        guard !data.isEmpty else { return }
        var next = cryptoReceivedNext[level] ?? 0
        var queue = cryptoReceivedPending[level] ?? []
        var payload = data
        var start = offset
        if start < next {
            let skip = Int(next - start)
            if skip >= payload.count { return }
            payload = Array(payload.dropFirst(skip))
            start = next
        }
        if start > next {
            if queue.count >= 256 || queue.reduce(0, { $0 + $1.1.count }) + payload.count > 64 * 1024 {
                fail(.protocolViolation("CRYPTO 缓冲超过上限"), code: .cryptoBufferExceeded)
                return
            }
            queue.append((start, payload))
            queue.sort { $0.0 < $1.0 }
            cryptoReceivedPending[level] = queue
            return
        }

        var ready: [(UInt64, [UInt8])] = [(next, payload)]
        next += UInt64(payload.count)
        var progressed = true
        while progressed {
            progressed = false
            var remaining: [(UInt64, [UInt8])] = []
            for (segmentOffset, segment) in queue {
                let segmentEnd = segmentOffset + UInt64(segment.count)
                if segmentOffset > next {
                    remaining.append((segmentOffset, segment))
                } else if segmentEnd > next {
                    let skip = Int(next - segmentOffset)
                    let trimmed = Array(segment.dropFirst(skip))
                    ready.append((next, trimmed))
                    next += UInt64(trimmed.count)
                    progressed = true
                } else {
                    progressed = true
                }
            }
            queue = remaining
        }
        cryptoReceivedPending[level] = queue
        cryptoReceivedNext[level] = next
        guard let tls else { return }
        do {
            for chunk in ready {
                try tls.provideHandshakeData(Data(chunk.1), level: level.rawValue)
            }
        } catch {
            fail(.tls("\(error)"))
            return
        }
        if pendingEarlyDataRejection {
            pendingEarlyDataRejection = false
            handleEarlyDataRejection()
        } else if tls.isHandshakeComplete, role == .client {
            finishHandshakeIfNeeded()
        }
    }

    private func finishHandshakeIfNeeded() {
        guard !connectedOnce, case .connecting = state else { return }
        guard let tls else { return }
        let parameters: QUICPeerTransportParameters
        let rawTransportParameters = [UInt8](tls.peerTransportParams)
        log("peer transport params: " + rawTransportParameters.map {
            String(format: "%02x", $0)
        }.joined())
        do {
            parameters = try QUICPeerTransportParameters.parse(rawTransportParameters)
            try validatePeerTransportParameters(parameters)
        } catch {
            fail(.protocolViolation("\(error)"), code: .transportParameterError)
            return
        }
        guard verifyCachedTransportParameters(parameters) else { return }
        peerTransportParameters = parameters
        peerMaxData = parameters.initialMaxData
        peerMaxStreamsBidi = parameters.initialMaxStreamsBidi
        peerMaxStreamsUni = parameters.initialMaxStreamsUni
        peerMaxDatagramFrameSize = parameters.maxDatagramFrameSize
        stats.sessionResumed = tls.isSessionReused
        stats.earlyDataAccepted = tls.isEarlyDataAccepted
        stats.echAccepted = tls.echAccepted
        earlyDataKeys = QUICKeySet()
        maxAckDelay = Double(parameters.maxAckDelay) / 1000
        stats.peerMaxData = peerMaxData
        stats.peerMaxStreamsBidi = peerMaxStreamsBidi
        stats.negotiatedALPN = tls.negotiatedALPN
        stats.cipherSuite = tls.cipherID
        syncCongestionStats()
        connectedOnce = true
        noteBusinessActivity()
        stats.handshakeDuration = SwiftQUICConnection.now() - startTime
        state = .connected
        discardInitialKeys = true
        issueLocalConnectionIDs()
        idleDeadline = SwiftQUICConnection.now() + configuration.idleTimeout
        lastAckElicitingSentAt = SwiftQUICConnection.now()
        for stream in streams.values {
            stream.maxStreamData = peerSendLimit(for: stream)
        }
        qlog?.event("connectivity:handshake_completed", [
            "duration_ms": stats.handshakeDuration * 1000,
            "alpn": stats.negotiatedALPN,
            "cipher": stats.cipherSuite,
            "session_resumed": stats.sessionResumed,
            "early_data_accepted": stats.earlyDataAccepted,
            "early_data_rejected": stats.earlyDataRejected,
            "role": role == .server ? "server" : "client",
        ])
        if role == .server {
            // 服务端在握手完成后用 1-RTT 发 HANDSHAKE_DONE（RFC 9001 §4.1.2）；
            // 丢失要重传，所以走可靠控制帧队列。
            enqueueReliableControl(.handshakeDone)
        }
        let completion = startCompletion
        startCompletion = nil
        completion?(.success(()))
        onStateChange?(.connected)
        sendPending()
    }

    private func validatePeerTransportParameters(
        _ parameters: QUICPeerTransportParameters) throws {
        guard let initialSource = parameters.initialSourceConnectionID,
              let remoteCID = serverConnectionID else {
            throw QUICError.protocolViolation("对端缺少 initial_source_connection_id")
        }
        guard initialSource == remoteCID else {
            throw QUICError.protocolViolation("initial_source_connection_id 与对端 SCID 不一致")
        }
        if role == .client {
            guard let original = parameters.originalDestinationConnectionID else {
                throw QUICError.protocolViolation("服务端缺少 original_destination_connection_id")
            }
            guard original == originalDestinationConnectionID else {
                throw QUICError.protocolViolation("original_destination_connection_id 不一致")
            }
            if let retryDestinationConnectionID {
                guard parameters.retrySourceConnectionID == retryDestinationConnectionID else {
                    throw QUICError.protocolViolation("retry_source_connection_id 不一致")
                }
            } else if parameters.retrySourceConnectionID != nil {
                throw QUICError.protocolViolation("未发生 Retry 却收到 retry_source_connection_id")
            }
        } else {
            // 客户端不能发送服务端专属参数（RFC 9000 §18.2）。
            guard parameters.originalDestinationConnectionID == nil else {
                throw QUICError.protocolViolation(
                    "客户端发送了 original_destination_connection_id")
            }
            guard parameters.retrySourceConnectionID == nil else {
                throw QUICError.protocolViolation("客户端发送了 retry_source_connection_id")
            }
        }
    }

    // MARK: - 流

    /// `streams` 新增流必须同时登记到 `orderedStreamIDs` 与 `sendableStreamIDs`。
    private func registerStream(_ stream: QUICStreamState) {
        streams[stream.id] = stream
        orderedStreamIDs.insert(stream.id, at: orderedStreamIndex(stream.id))
        updateSendableStream(stream)
    }

    private func unregisterStream(_ stream: QUICStreamState) {
        streams.removeValue(forKey: stream.id)
        let index = orderedStreamIndex(stream.id)
        if index < orderedStreamIDs.count, orderedStreamIDs[index] == stream.id {
            orderedStreamIDs.remove(at: index)
        }
        sendableStreamIDs.remove(stream.id)
    }

    private func removeAllStreams() {
        streams.removeAll()
        orderedStreamIDs.removeAll()
        sendableStreamIDs.removeAll()
    }

    /// `orderedStreamIDs` 里第一个 >= id 的下标。
    private func orderedStreamIndex(_ id: UInt64) -> Int {
        var low = 0
        var high = orderedStreamIDs.count
        while low < high {
            let mid = (low + high) / 2
            if orderedStreamIDs[mid] < id {
                low = mid + 1
            } else {
                high = mid
            }
        }
        return low
    }

    /// 流状态变化后刷新 `sendableStreamIDs`。集合谓词与发送循环的
    /// `hasOutgoingWork` 一致：有重传、待发字节或未发 FIN 的可发送流即计入。
    private func updateSendableStream(_ stream: QUICStreamState) {
        let sendable = stream.canSend
            && (stream.hasRetransmit || stream.sentOffset < stream.sendEndOffset
                || (stream.finQueued && !stream.finSent))
        if sendable {
            sendableStreamIDs.insert(stream.id)
        } else {
            sendableStreamIDs.remove(stream.id)
        }
    }

    private func handleStreamFrame(id: UInt64, offset: UInt64, fin: Bool,
                                   data: [UInt8]) {
        data.withUnsafeBufferPointer { buf in
            handleStreamFrameRaw(id: id, offset: offset, fin: fin,
                                 base: buf.baseAddress, count: buf.count,
                                 deferDeliver: false)
        }
    }

    private func handleStreamFrameRaw(id: UInt64, offset: UInt64, fin: Bool,
                                      base: UnsafePointer<UInt8>?, count: Int,
                                      deferDeliver: Bool) {
        // 客户端发起的流 id % 2 == 0；服务端视角下它们是对端发起的。
        let peerInitiated = role == .client ? (id % 2 == 1) : (id % 2 == 0)
        let stream: QUICStreamState
        if peerInitiated {
            guard let created = peerInitiatedStream(id: id) else { return }
            stream = created
        } else {
            guard let existing = streams[id] else {
                accountIgnoredStreamData(length: UInt64(count))
                return
            }
            guard !existing.unidirectional else {
                fail(.protocolViolation("单向流收到 STREAM 数据"),
                     code: .frameEncodingError)
                return
            }
            stream = existing
        }
        let end = offset + UInt64(count)
        guard end >= offset else {
            fail(.protocolViolation("STREAM 偏移溢出"), code: .frameEncodingError)
            return
        }
        if let finalSize = stream.receiveBuffer.finOffset, end > finalSize {
            fail(.protocolViolation("FIN 之后仍有流数据"), code: .finalSizeError)
            return
        }
        guard end <= stream.recvLimit else {
            log("stream \(id) end=\(end) recvLimit=\(stream.recvLimit) offset=\(offset) count=\(count) localMaxStreamData=\(localMaxStreamData)")
            fail(.protocolViolation("流数据超过接收窗口"), code: .flowControlError)
            return
        }
        if end > stream.maxReceivedOffset {
            receivedDataTotal += end - stream.maxReceivedOffset
            stream.maxReceivedOffset = end
            if receivedDataTotal > localMaxData {
                fail(.protocolViolation("连接级接收流控超限"), code: .flowControlError)
                return
            }
        }
        if fin {
            if end < stream.maxReceivedOffset {
                fail(.protocolViolation("FIN 的 final size 小于已收偏移"), code: .finalSizeError)
                return
            }
            if let existing = stream.receiveBuffer.finOffset, existing != end {
                fail(.protocolViolation("FIN 的 final size 不一致"), code: .finalSizeError)
                return
            }
            stream.receiveBuffer.finish(offset: end)
        }
        if let base, count > 0 {
            noteBusinessActivity()
            stream.receiveBuffer.insertRaw(offset: offset, base: base, count: count)
        }
        if deferDeliver {
            if let pending = stream.pendingReceive {
                if fin || stream.receiveBuffer.availableBytes >= pending.maximumLength {
                    deliverStreamData(stream, deferSend: true)
                } else if !dirtyReceiveStreams.contains(where: { $0 === stream }) {
                    dirtyReceiveStreams.append(stream)
                }
            }
            maybeUpdateFlowControl(stream: stream, deferSend: true)
        } else {
            deliverStreamData(stream)
            maybeUpdateFlowControl(stream: stream)
        }
    }

    /// 对端发起的流第一次出现时创建状态对象，并通过 `onPeerStream` 投递。
    /// 流 ID 必须落在此前 advertised 的 MAX_STREAMS 之内。
    private func peerInitiatedStream(id: UInt64) -> QUICStreamState? {
        if let existing = streams[id] { return existing }
        if closedStreamIDs.contains(id) { return nil }
        let bidirectional: Bool
        let index = id / 4
        // 对端发起的流类型：客户端发起的是 0/2，服务端发起的是 1/3。
        let kind = id % 4
        let remoteBidi = role == .client ? 1 : 0
        let remoteUni = role == .client ? 3 : 2
        if kind == remoteBidi {
            bidirectional = true
            guard index < localMaxStreamsBidi else {
                fail(.protocolViolation("对端发起双向流超过 MAX_STREAMS"),
                     code: .streamLimitError)
                return nil
            }
            peerOpenedStreamsBidi = max(peerOpenedStreamsBidi, index + 1)
        } else if kind == remoteUni {
            bidirectional = false
            guard index < localMaxStreamsUni else {
                fail(.protocolViolation("对端发起单向流超过 MAX_STREAMS"),
                     code: .streamLimitError)
                return nil
            }
            peerOpenedStreamsUni = max(peerOpenedStreamsUni, index + 1)
        } else {
            return nil
        }
        let stream = QUICStreamState(id: id, unidirectional: !bidirectional,
                                     peerInitiated: true)
        stream.recvLimit = bidirectional ? localMaxStreamDataBidiRemote
                                         : localMaxStreamDataUni
        stream.maxStreamData = peerSendLimit(for: stream)
        registerStream(stream)
        let handle = SwiftQUICStream(connection: self, state: stream)
        qlog?.event("transport:stream_created", [
            "stream_id": id, "peer_initiated": true,
            "unidirectional": !bidirectional,
        ])
        if let onPeerStream {
            onPeerStream(handle)
        } else {
            pendingPeerStreams.append(handle)
        }
        return stream
    }

    /// 关闭一条对端发起的流后回收一个流配额（MAX_STREAMS 是累计上限）。
    private func recyclePeerStream(_ stream: QUICStreamState) {
        guard stream.peerInitiated, !stream.peerClosed else { return }
        stream.peerClosed = true
        if stream.unidirectional {
            localMaxStreamsUni += 1
            enqueueReliableControl(.maxStreams(bidirectional: false,
                                               maximum: localMaxStreamsUni))
        } else {
            localMaxStreamsBidi += 1
            enqueueReliableControl(.maxStreams(bidirectional: true,
                                               maximum: localMaxStreamsBidi))
        }
        qlog?.event("transport:stream_closed", [
            "stream_id": stream.id, "peer_initiated": true,
        ])
    }

    private func peerSendLimit(for stream: QUICStreamState) -> UInt64 {
        guard let parameters = peerTransportParameters else { return 0 }
        if stream.unidirectional {
            return parameters.initialMaxStreamDataUni
        }
        return stream.peerInitiated ? parameters.initialMaxStreamDataBidiLocal
                                    : parameters.initialMaxStreamDataBidiRemote
    }

    private func accountIgnoredStreamData(length: UInt64) {
        receivedDataTotal += length
        if receivedDataTotal > localMaxData {
            fail(.protocolViolation("连接级接收流控超限"), code: .flowControlError)
        }
    }

    private func handleResetStream(id: UInt64, finalSize: UInt64) {
        guard let stream = streams[id] else { return }
        if let prev = stream.resetFinalSize {
            if prev != finalSize {
                fail(.protocolViolation("重复 RESET_STREAM 的 finalSize 不一致"),
                     code: .finalSizeError)
            }
            return
        }
        if finalSize < stream.maxReceivedOffset {
            fail(.protocolViolation("RESET_STREAM finalSize 小于已收偏移"),
                 code: .finalSizeError)
            return
        }
        if finalSize > stream.recvLimit {
            fail(.protocolViolation("RESET_STREAM finalSize 超过流接收流控上限"),
                 code: .flowControlError)
            return
        }
        let delta = finalSize - stream.maxReceivedOffset
        if receivedDataTotal + delta > localMaxData {
            fail(.protocolViolation("RESET_STREAM finalSize 超过连接接收流控上限"),
                 code: .flowControlError)
            return
        }
        receivedDataTotal += delta
        stream.maxReceivedOffset = finalSize
        stream.resetFinalSize = finalSize
        if finalSize > stream.receiveBuffer.readOffset {
            consumedDataTotal += finalSize - stream.receiveBuffer.readOffset
        }
        stream.failure = QUICError.closed("对端重置了流（final size \(finalSize)）")
        if stream.peerInitiated { recyclePeerStream(stream) }
        maybeUpdateFlowControl(stream: stream)
        deliverStreamData(stream)
    }

    private func deliverStreamData(_ stream: QUICStreamState, deferSend: Bool = false) {
        guard let pending = stream.pendingReceive else { return }
        if let failure = stream.failure {
            stream.pendingReceive = nil
            pending.completion(nil, false, failure)
            stream.onFailure?(failure)
            return
        }
        let chunk = stream.receiveBuffer.read(maximumLength: pending.maximumLength)
        if !chunk.isEmpty {
            consumedDataTotal += UInt64(chunk.count)
            stream.pendingReceive = nil
            pending.completion(chunk, false, nil)
            maybeUpdateFlowControl(stream: stream, deferSend: deferSend)
            return
        }
        if stream.receiveBuffer.isFinished {
            stream.pendingReceive = nil
            pending.completion(nil, true, nil)
            if stream.peerInitiated { recyclePeerStream(stream) }
            pruneStreamIfFinished(stream)
        }
    }

    private func maybeUpdateFlowControl(stream: QUICStreamState, deferSend: Bool = false) {
        let consumed = stream.receiveBuffer.readOffset
        let window = max(configuration.initialMaxStreamData, 1)
        if stream.recvLimit <= consumed || stream.recvLimit - consumed <= window / 2 {
            stream.recvLimit = consumed + window
            enqueueReliableControl(.maxStreamData(streamID: stream.id,
                                                  maximum: stream.recvLimit))
        }
        maybeUpdateConnectionFlowControl()
        if !deferSend, (hasPendingReliableControls || hasPendingControlFrames) {
            sendPending()
        }
    }

    /// 连接级 MAX_DATA：已消费字节推进到窗口一半以下时抬高窗口。
    /// 本地取消流时丢弃的已接收字节也要计入 consumed，否则窗口只减不增，
    /// 连接会被对端的发送窗口卡死。
    private func maybeUpdateConnectionFlowControl() {
        let connWindow = max(configuration.initialMaxData, 1)
        guard localMaxData <= consumedDataTotal
            || localMaxData - consumedDataTotal <= connWindow / 2 else { return }
        localMaxData = consumedDataTotal + connWindow
        enqueueReliableControl(.maxData(localMaxData))
    }

    private func trimAckedStreamData(_ stream: QUICStreamState) {
        let contiguous = stream.acked.nextMissing(from: stream.sendBaseOffset)
        guard contiguous > stream.sendBaseOffset else { return }
        let drop = Int(contiguous - stream.sendBaseOffset)
        guard drop <= stream.sendData.count - stream.sendDataStart else { return }
        stream.sendDataStart += drop
        stream.sendBaseOffset = contiguous
        if stream.sendDataStart == stream.sendData.count {
            stream.sendData.removeAll(keepingCapacity: stream.sendData.capacity < 64 * 1024)
            stream.sendDataStart = 0
            return
        }
        // 已确认前缀只推进游标，不立刻搬运。`removeFirst` 每次 ACK 都要把
        // 整个未确认缓冲向前搬一遍（8 MiB 流上≈每包搬数 MB），实测占
        // 处理 ACK 的绝大部分 CPU。攒到 64 KB 且超过剩余缓冲一半时再一次性
        // 压缩，均摊到每个字节仍是 O(1)，内存上界不变。
        guard stream.sendDataStart >= 64 * 1024,
              stream.sendDataStart * 2 >= stream.sendData.count else { return }
        stream.sendData.removeFirst(stream.sendDataStart)
        stream.sendDataStart = 0
    }

    private func pruneStreamIfFinished(_ stream: QUICStreamState) {
        let sendDone = !stream.canSend || stream.cancelled
            || (stream.finAcked && stream.sendDataStart == stream.sendData.count && !stream.hasRetransmit)
        let recvDone = !stream.canReceive || stream.cancelled
            || (stream.receiveBuffer.isFinished && stream.receiveBuffer.isEmpty)
        guard sendDone && recvDone else { return }
        stream.sendData.removeAll(keepingCapacity: false)
        stream.sendDataStart = 0
        stream.onFailure = nil
        if stream.peerInitiated {
            closedStreamIDs.insert(stream.id..<(stream.id + 1))
        }
        unregisterStream(stream)
    }

    private func noteBusinessActivity() {
        lastBusinessActivityAt = SwiftQUICConnection.now()
        reusableBuffersSuspended = false
    }

    private func shouldSendKeepAlive(now: Double) -> Bool {
        guard connectedOnce, keepAliveInterval > 0 else { return false }
        if configuration.keepAliveMaxIdle > 0,
           now - lastBusinessActivityAt >= configuration.keepAliveMaxIdle {
            return false
        }
        return true
    }

    private func peerMaxStreamDataForLocalStream(unidirectional: Bool) -> UInt64 {
        guard let parameters = peerTransportParameters else { return 0 }
        return unidirectional ? parameters.initialMaxStreamDataUni
                              : parameters.initialMaxStreamDataBidiRemote
    }

    func streamSend(stream: QUICStreamState, data: Data,
                    completion: @escaping (Error?) -> Void) {
        guard stream.canSend else {
            completion(QUICError.connection("对端发起的单向流没有发送方向"))
            return
        }
        if let failure = stream.failure {
            completion(failure)
            return
        }
        if stream.cancelled || stream.finQueued {
            completion(QUICError.closed("流已关闭写侧"))
            return
        }
        if !data.isEmpty { noteBusinessActivity() }
        stream.sendData.append(contentsOf: data)
        updateSendableStream(stream)
        completion(nil)
        sendPending()
    }

    func streamReceive(stream: QUICStreamState, maximumLength: Int,
                       completion: @escaping (Data?, Bool, Error?) -> Void) {
        guard stream.canReceive else {
            completion(nil, true, QUICError.connection("单向流没有接收方向"))
            return
        }
        if let failure = stream.failure {
            completion(nil, false, failure)
            return
        }
        if !stream.receiveBuffer.isEmpty {
            let chunk = stream.receiveBuffer.read(maximumLength: max(1, maximumLength))
            if !chunk.isEmpty {
                consumedDataTotal += UInt64(chunk.count)
                completion(chunk, false, nil)
                maybeUpdateFlowControl(stream: stream)
                return
            }
        }
        if stream.receiveBuffer.isFinished {
            completion(nil, true, nil)
            pruneStreamIfFinished(stream)
            return
        }
        stream.pendingReceive = QUICStreamState.PendingReceive(
            completion: completion, maximumLength: max(1, maximumLength))
    }

    func streamFinishSend(stream: QUICStreamState) {
        stream.finQueued = true
        updateSendableStream(stream)
        sendPending()
    }

    func streamCancel(stream: QUICStreamState) {
        guard !stream.cancelled else { return }
        stream.cancelled = true
        let error = QUICError.closed("流已取消")
        stream.failure = error
        if stream.canSend, !stream.finSent {
            enqueueReliableControl(.resetStream(streamID: stream.id,
                                                applicationError: 0,
                                                finalSize: stream.sentOffset))
        }
        if stream.canReceive, !stream.receiveBuffer.isFinished {
            enqueueReliableControl(.stopSending(streamID: stream.id,
                                                applicationError: 0))
        }
        // 丢弃流里已接收但未读取的字节：这些字节不会再交给应用，按已消费
        // 计入连接级流控，避免 MAX_DATA 窗口只减不增。RESET_STREAM 已经
        // 计过 finalSize 时跳过，防止重复计入。
        if stream.canReceive, stream.resetFinalSize == nil {
            let received = stream.maxReceivedOffset
            let consumed = stream.receiveBuffer.readOffset
            if received > consumed {
                consumedDataTotal += received - consumed
                maybeUpdateConnectionFlowControl()
            }
        }
        if stream.peerInitiated { recyclePeerStream(stream) }
        if let pending = stream.pendingReceive {
            stream.pendingReceive = nil
            pending.completion(nil, false, error)
        }
        stream.onFailure?(error)
        stream.sendData.removeAll(keepingCapacity: false)
        stream.sendDataStart = 0
        stream.receiveBuffer = QUICReceiveBuffer()
        stream.onFailure = nil
        if stream.peerInitiated {
            closedStreamIDs.insert(stream.id..<(stream.id + 1))
        }
        unregisterStream(stream)
        sendPending()
    }

    // MARK: - DATAGRAM

    func datagramSend(state: QUICDatagramState, data: Data,
                      completion: @escaping (Error?) -> Void) {
        if let failure = state.failure {
            completion(failure)
            return
        }
        if state.closed {
            completion(QUICError.closed("DATAGRAM 端点已关闭"))
            return
        }
        guard connectedOnce else {
            completion(QUICError.connection("握手完成前不发送 DATAGRAM"))
            return
        }
        let limit = datagramPayloadLimitOnQueue
        guard limit > 0 else {
            completion(QUICError.connection("对端没有启用 DATAGRAM（max_datagram_frame_size=0）"))
            return
        }
        guard !data.isEmpty, data.count <= limit else {
            completion(QUICError.connection(
                "DATAGRAM 载荷 \(data.count) 字节，超过上限 \(limit)"))
            return
        }
        guard pendingDatagrams.count < 256 else {
            completion(QUICError.connection("DATAGRAM 发送队列已满"))
            return
        }
        noteBusinessActivity()
        pendingDatagrams.append(data)
        completion(nil)
        sendPending()
    }

    /// 批量发送 DATAGRAM（MASQUE CONNECT-IP 批处理快路径）：整批入队后只触发一次 sendPending()，
    /// 让 sendApplicationIfNeeded() 通过单次 sendmsg_x 把整批 UDP 包发出去。
    func datagramSendBatch(state: QUICDatagramState, payloads: [Data]) {
        guard state.failure == nil, !state.closed, connectedOnce else { return }
        let limit = datagramPayloadLimitOnQueue
        guard limit > 0 else { return }
        var added = 0
        for data in payloads where !data.isEmpty && data.count <= limit {
            pendingDatagrams.append(data)
            added += 1
        }
        if added > 0 {
            sendPending()
        }
    }

    func datagramReceive(state: QUICDatagramState,
                         completion: @escaping (Data?, Error?) -> Void) {
        if let failure = state.failure {
            completion(nil, failure)
            return
        }
        if state.closed {
            completion(nil, QUICError.closed("DATAGRAM 端点已关闭"))
            return
        }
        if state.queuedHead < state.queued.count {
            let item = state.queued[state.queuedHead]
            state.queuedHead += 1
            if state.queuedHead == state.queued.count {
                state.queued.removeAll(keepingCapacity: true)
                state.queuedHead = 0
            } else if state.queuedHead >= 64 && state.queuedHead * 2 >= state.queued.count {
                state.queued.removeFirst(state.queuedHead)
                state.queuedHead = 0
            }
            completion(item, nil)
            return
        }
        guard state.pendingReceive == nil else {
            completion(nil, QUICError.connection("DATAGRAM receive 已经有一个在途"))
            return
        }
        state.pendingReceive = completion
    }

    func datagramSetHandler(state: QUICDatagramState,
                            onDatagram: ((Data) -> Void)?,
                            onError: ((Error) -> Void)?) {
        if let failure = state.failure {
            onError?(failure)
            return
        }
        if state.closed {
            onError?(QUICError.closed("DATAGRAM 端点已关闭"))
            return
        }
        state.onDatagram = onDatagram
        state.onError = onError
        if let onDatagram, state.queuedHead < state.queued.count {
            let buffered = Array(state.queued[state.queuedHead...])
            state.queued.removeAll(keepingCapacity: true)
            state.queuedHead = 0
            for item in buffered {
                if state.closed { break }
                onDatagram(item)
            }
        }
    }

    func datagramClose(state: QUICDatagramState) {
        state.closed = true
        let closeError = QUICError.closed("DATAGRAM 端点已关闭")
        if let pending = state.pendingReceive {
            state.pendingReceive = nil
            pending(nil, closeError)
        }
        if let onError = state.onError {
            state.onError = nil
            state.onDatagram = nil
            onError(closeError)
        } else {
            state.onDatagram = nil
        }
        state.queued.removeAll()
        state.queuedHead = 0
        datagramStates.removeAll { $0 === state }
    }

    private func deliverDatagram(_ data: [UInt8]) {
        data.withUnsafeBufferPointer { buf in
            if let base = buf.baseAddress {
                deliverDatagramRaw(base: base, count: buf.count)
            } else {
                deliverDatagramPayload(Data())
            }
        }
    }

    private func deliverDatagramRaw(base: UnsafePointer<UInt8>, count: Int) {
        deliverDatagramPayload(Data(bytes: base, count: count))
    }

    private func deliverDatagramPayload(_ payload: Data) {
        if !payload.isEmpty { noteBusinessActivity() }
        stats.datagramsReceived += 1
        qlog?.event("transport:datagram_received", ["size": payload.count])
        for state in datagramStates where !state.closed {
            if let onDatagram = state.onDatagram {
                onDatagram(payload)
                return
            }
            if let pending = state.pendingReceive {
                state.pendingReceive = nil
                pending(payload, nil)
                return
            }
        }
        // 没有等待者时缓存最近的数据报；512 槽位可吸收 L3 突发，超限时丢旧保新（O(1) 游标）。
        for state in datagramStates where !state.closed {
            state.queued.append(payload)
            if state.queued.count - state.queuedHead > 512 {
                state.queuedHead += 1
                if state.queuedHead >= 256 && state.queuedHead * 2 >= state.queued.count {
                    state.queued.removeFirst(state.queuedHead)
                    state.queuedHead = 0
                }
                stats.datagramsDropped += 1
            }
            return
        }
    }

    private func failDatagramStates(_ error: Error) {
        pendingDatagrams.removeAll()
        pendingDatagramsHead = 0
        for state in datagramStates {
            state.closed = true
            if let pending = state.pendingReceive {
                state.pendingReceive = nil
                pending(nil, error)
            }
            if let onError = state.onError {
                state.onError = nil
                state.onDatagram = nil
                onError(error)
            } else {
                state.onDatagram = nil
            }
        }
        datagramStates.removeAll()
    }

    // MARK: - 发送

    private func sendPending() {
        switch state {
        case .closed, .closing: return
        default: break
        }
        sendInitialIfNeeded()
        sendHandshakeIfNeeded()
        if connectedOnce {
            sendApplicationIfNeeded()
        } else {
            sendEarlyDataIfNeeded()
            sendAckOnlyIfNeeded(space: .application)
        }
    }

    /// 用 0-RTT 密钥把已排队的流数据发出去。0-RTT 与 1-RTT 共用
    /// application 包号空间；丢包重传会自然落到 1-RTT 路径。
    private func sendEarlyDataIfNeeded() {
        guard !connectedOnce, let write = earlyDataKeys.write else { return }
        guard earlyDataMaxBytes > 0 else { return }
        let space = QUICPacketSpace.application
        // 0-RTT 包在建握手密钥之前发出，DCID 仍是客户端随机选的 ODCID。
        let destination = destinationConnectionID
        let payloadLimit = max(configuration.maxDatagramSize - 80, 200)
        while true {
            let sentBeforePacket = UInt64(max(0, stats.earlyDataBytesSent))
            guard sentBeforePacket < earlyDataMaxBytes else { break }
            var writer = QUICWriter()
            var sentFrames: [QUICSentFrame] = []
            while writer.count < payloadLimit {
                let sentSoFar = UInt64(max(0, stats.earlyDataBytesSent))
                guard sentSoFar < earlyDataMaxBytes else { break }
                let remainingQuota = earlyDataMaxBytes - sentSoFar
                if bytesInFlight > 0,
                   bytesInFlight + writer.count + 100
                    > congestionControl.congestionWindow,
                   !sentFrames.isEmpty {
                    break
                }
                let frameBudget = payloadLimit - writer.count
                let maxEarlyChunk = Int(min(UInt64(frameBudget), remainingQuota))
                guard maxEarlyChunk > 0,
                      let chunk = nextStreamChunk(
                          maxBytes: frameBudget,
                          maxDataBytes: maxEarlyChunk) else {
                    break
                }
                QUICFrame.stream(streamID: chunk.streamID, offset: chunk.offset,
                                 fin: chunk.fin, data: chunk.data)
                    .append(to: &writer)
                sentFrames.append(.stream(id: chunk.streamID, offset: chunk.offset,
                                          length: chunk.data.count, fin: chunk.fin))
                stats.earlyDataBytesSent += chunk.data.count
            }
            if writer.count == 0 { break }
            let number = nextPacketNumber[space] ?? 0
            nextPacketNumber[space] = number + 1
            let bytes = QUICPacketCodec.buildLong(
                type: .zeroRTT,
                destinationConnectionID: destination,
                sourceConnectionID: sourceConnectionID, token: [],
                packetNumber: number, largestAcked: largestAckedPacketNumber[space],
                frames: writer.bytes, keys: write)
            recordAndSend(packet: bytes, space: space, number: number,
                          frames: sentFrames, ackEliciting: true)
            if sentFrames.isEmpty { break }
        }
    }

    private func sendInitialIfNeeded() {
        guard let initialKeys else { return }
        let space = QUICPacketSpace.initial
        if discardInitialKeys {
            guard let stream = cryptoStreams[.initial] else {
                self.initialKeys = nil
                return
            }
            let hasCrypto = nextCryptoChunkPeek(stream: stream)
            if !hasCrypto && ackStates[space]?.pending != true {
                self.initialKeys = nil
                sentPackets[.initial] = [:]
                oldestSentNumber[.initial] = nil
                largestAckedPacketNumber[.initial] = nil
                lastAckElicitingTime[.initial] = nil
                ackStates[.initial] = QUICAckState()
                cryptoStreams[.initial] = nil
                return
            }
        }
        guard let stream = cryptoStreams[.initial] else { return }
        while true {
            var writer = QUICWriter()
            var ackEliciting = false
            if let ack = ackStates[space]?.frameForSending() {
                QUICFrame.ack(ack).append(to: &writer)
            }
            var sentFrames: [QUICSentFrame] = []
            if let crypto = nextCryptoChunk(stream: stream, maxBytes: 900) {
                QUICFrame.crypto(offset: crypto.offset, data: crypto.data)
                    .append(to: &writer)
                sentFrames.append(.crypto(level: .initial, offset: crypto.offset,
                                          length: crypto.data.count))
                ackEliciting = true
            }
            if writer.count == 0 { break }
            let number = nextPacketNumber[space] ?? 0
            nextPacketNumber[space] = number + 1
            let bytes = QUICPacketCodec.buildLong(
                type: .initial, destinationConnectionID: currentDestinationConnectionID,
                sourceConnectionID: sourceConnectionID, token: token,
                packetNumber: number, largestAcked: largestAckedPacketNumber[space],
                frames: writer.bytes, keys: initialKeys.write,
                padTo: configuration.maxDatagramSize)
            recordAndSend(packet: bytes, space: space, number: number,
                          frames: sentFrames, ackEliciting: ackEliciting)
            if sentFrames.isEmpty { break }
        }
        if discardInitialKeys {
            self.initialKeys = nil
            sentPackets[.initial] = [:]
            oldestSentNumber[.initial] = nil
            largestAckedPacketNumber[.initial] = nil
            lastAckElicitingTime[.initial] = nil
            ackStates[.initial] = QUICAckState()
            cryptoStreams[.initial] = nil
        }
    }

    private func sendHandshakeIfNeeded() {
        if discardHandshakeKeys {
            handshakeKeys = QUICKeySet()
            sentPackets[.handshake] = [:]
            oldestSentNumber[.handshake] = nil
            largestAckedPacketNumber[.handshake] = nil
            lastAckElicitingTime[.handshake] = nil
            ackStates[.handshake] = QUICAckState()
            cryptoStreams[.handshake] = nil
            return
        }
        guard let write = handshakeKeys.write,
              let stream = cryptoStreams[.handshake] else { return }
        let space = QUICPacketSpace.handshake
        while true {
            var writer = QUICWriter()
            var sentFrames: [QUICSentFrame] = []
            var ackEliciting = false
            if let ack = ackStates[space]?.frameForSending() {
                QUICFrame.ack(ack).append(to: &writer)
            }
            if let crypto = nextCryptoChunk(stream: stream, maxBytes: 1000) {
                QUICFrame.crypto(offset: crypto.offset, data: crypto.data)
                    .append(to: &writer)
                sentFrames.append(.crypto(level: .handshake, offset: crypto.offset,
                                          length: crypto.data.count))
                ackEliciting = true
            }
            if writer.count == 0 { break }
            let number = nextPacketNumber[space] ?? 0
            nextPacketNumber[space] = number + 1
            let bytes = QUICPacketCodec.buildLong(
                type: .handshake, destinationConnectionID: currentDestinationConnectionID,
                sourceConnectionID: sourceConnectionID, token: [],
                packetNumber: number, largestAcked: largestAckedPacketNumber[space],
                frames: writer.bytes, keys: write)
            recordAndSend(packet: bytes, space: space, number: number,
                          frames: sentFrames, ackEliciting: ackEliciting)
            if sentFrames.isEmpty { break }
        }
    }

    private func sendApplicationIfNeeded() {
        guard let write = applicationKeys.write else { return }
        let space = QUICPacketSpace.application
        let destination = serverConnectionID ?? destinationConnectionID
        let payloadLimit = max(configuration.maxDatagramSize - 80, 200)
        let posixFastFD: Int32 = activePath.flatMap { ($0.ready && !$0.cancelled && $0.posixFD >= 0) ? $0.posixFD : -1 } ?? -1
        let usePosixFast = posixFastFD >= 0 && configuration.packetTransform == nil && !write.isPlaintext && qlog == nil
        if reusableBuffersSuspended, hasPendingBusinessSendWork {
            // 批量 DATAGRAM 入队不经过 noteBusinessActivity，这里按实际待发业务数据恢复复用缓冲。
            reusableBuffersSuspended = false
        }
        var sentAnyAckEliciting = false
        var needTimer = false
        var writer = QUICWriter()
        writer.reserveCapacity(payloadLimit + 64)
        var txBatchCount = 0
        func flushTXBatch() {
            guard txBatchCount > 0, let buffers = txBatch else { return }
            _ = QUICUDPSendBatch(posixFastFD, buffers.data, txBatchStride,
                                 buffers.lens, Int32(txBatchCount))
            txBatchCount = 0
        }
        while true {
            let now = SwiftQUICConnection.now()
            writer.reset()
            var sentFrames: [QUICSentFrame] = []
            sentFrames.reserveCapacity(2)
            var ackEliciting = false
            // 仅当 ACK 已达阈值/到期，或者本次有业务帧可顺带捎带时才写 ACK。
            let hasOutgoingWork = hasPendingReliableControls
                || hasPendingControlFrames
                || flowControlDirty
                || pendingDatagramsHead < pendingDatagrams.count
                || !sendableStreamIDs.isEmpty
            if let ack = ackStates[space]?.frameForSending(
                now: now, forceIfAny: hasOutgoingWork) {
                QUICFrame.ack(ack).append(to: &writer)
            }
            // 流控与可靠控制帧（MAX_DATA / MAX_STREAM_DATA 等）绝不能被拥塞 pacing 饿死，
            // 否则纯下载场景下极小的出向速率样本会导致控制帧发不出、整条连接死锁。
            while writer.count < payloadLimit, let control = takePendingControlFrame() {
                control.frame.append(to: &writer)
                sentFrames.append(control.reliable
                    ? .reliableControl(control.frame) : .control)
                ackEliciting = true
            }
            // Brutal/BBR 的 pacing 还没到预算时只允许把 ACK 与控制帧发出去；
            // 不能提前消费流数据，否则 nextStreamChunk 已推进 offset 却发不出去。
            let pacingGate = congestionControl.nextSendTime(now: now)
            let paced = pacingGate > now
            sendBlockedByPacing = paced
            let window = congestionControl.congestionWindow
            if !paced {
                while pendingDatagramsHead < pendingDatagrams.count {
                    let datagram = pendingDatagrams[pendingDatagramsHead]
                    let frameSize = 1 + QUICVarint.length(UInt64(datagram.count))
                        + datagram.count
                    if writer.count + frameSize > payloadLimit { break }
                    if bytesInFlight > 0,
                       bytesInFlight + writer.count + frameSize > window,
                       !sentFrames.isEmpty {
                        break
                    }
                    pendingDatagramsHead += 1
                    if pendingDatagramsHead == pendingDatagrams.count {
                        pendingDatagrams.removeAll(keepingCapacity: true)
                        pendingDatagramsHead = 0
                    } else if pendingDatagramsHead >= 64 && pendingDatagramsHead * 2 >= pendingDatagrams.count {
                        pendingDatagrams.removeFirst(pendingDatagramsHead)
                        pendingDatagramsHead = 0
                    }
                    writer.appendVarint(0x31)
                    writer.appendVarint(UInt64(datagram.count))
                    writer.append(datagram)
                    sentFrames.append(.datagram(datagram.count))
                    ackEliciting = true
                    stats.datagramsSent += 1
                }
                while writer.count < payloadLimit {
                    if bytesInFlight > 0,
                       bytesInFlight + writer.count + 100 > window,
                       !sentFrames.isEmpty {
                        break
                    }
                    guard let frameMeta = appendNextStreamFrame(
                        to: &writer, maxBytes: payloadLimit - writer.count) else {
                        break
                    }
                    sentFrames.append(.stream(id: frameMeta.streamID, offset: frameMeta.offset,
                                              length: frameMeta.length, fin: frameMeta.fin))
                    ackEliciting = true
                }
            }
            if writer.count == 0 {
                if paced || ackStates[space]?.ackDeadline != nil { needTimer = true }
                break
            }
            let number = nextPacketNumber[space] ?? 0
            nextPacketNumber[space] = number + 1
            let pnLength = QUICPacketCodec.packetNumberLengthForHeader(
                packetNumber: number, largestAcked: largestAckedPacketNumber[space])
            // RFC 9001 §5.4.2：短头包头保护采样需要 pnLength + payload + tagLength >= 20；
            // 单独发 keep-alive PING(1B) 或短控制帧时补 PADDING(0x00) 凑足最小负载。
            if !write.isPlaintext {
                let minPayload = max(0, 20 - pnLength - write.tagLength)
                if writer.count < minPayload {
                    QUICFrame.padding(minPayload - writer.count).append(to: &writer)
                }
            }
            if usePosixFast, !reusableBuffersSuspended,
               1 + destination.count + pnLength + writer.count + 16 <= txBatchStride {
                // 零分配批量发送快路径：直接在批量缓冲槽位中组短包头、原地 AEAD 加密、原地加头保护，
                // 满批（64 包）或循环结束时经 sendmsg_x 一次 syscall 发出。
                let buffers = txBatch ?? ensureTXBatchBuffers()
                let slotPtr = buffers.data.advanced(by: txBatchCount * txBatchStride)
                let dcidLen = destination.count
                let pnOffset = 1 + dcidLen
                let headerLen = pnOffset + pnLength
                slotPtr[0] = 0x40 | (applicationWritePhase << 2) | UInt8(pnLength - 1)
                if dcidLen > 0 {
                    destination.withUnsafeBufferPointer { dcidBuf in
                        if let dcidBase = dcidBuf.baseAddress {
                            slotPtr.advanced(by: 1).initialize(from: dcidBase, count: dcidLen)
                        }
                    }
                }
                for index in 0..<pnLength {
                    let shift = UInt64((pnLength - 1 - index) * 8)
                    slotPtr[pnOffset + index] = UInt8(truncatingIfNeeded: number >> shift)
                }
                let sealedLen: Int? = writer.bytes.withUnsafeBufferPointer { ptBuf in
                    write.sealRaw(packetNumber: number,
                                  aad: slotPtr, aadLen: headerLen,
                                  plaintext: ptBuf.baseAddress, plaintextLen: ptBuf.count,
                                  outCiphertext: slotPtr.advanced(by: headerLen))
                }
                guard let sealedLen else { fatalError("QUIC AEAD 加密失败") }
                let totalLen = headerLen + sealedLen
                // 头保护样本偏移恒为 pnOffset+4，与本次包号长度无关。
                let sampleOffset = pnOffset + 4
                guard sampleOffset + 16 <= totalLen,
                      let mask = write.headerMaskRaw(sample: slotPtr.advanced(by: sampleOffset)) else {
                    fatalError("QUIC 数据包太短，无法做头保护")
                }
                slotPtr[0] ^= mask.0 & 0x1f
                let maskBytes: [UInt8] = [mask.1, mask.2, mask.3, mask.4]
                for index in 0..<pnLength {
                    slotPtr[pnOffset + index] ^= maskBytes[index]
                }
                stats.bytesSent += totalLen
                buffers.lens[txBatchCount] = UInt32(totalLen)
                txBatchCount += 1
                if txBatchCount >= Self.udpBatchSize {
                    flushTXBatch()
                }
                recordSentMetadata(packetSize: totalLen, space: space, number: number,
                                   frames: sentFrames, ackEliciting: ackEliciting,
                                   now: now, deferTimer: true)
            } else {
                flushTXBatch()
                let bytes = QUICPacketCodec.buildShort(
                    destinationConnectionID: destination, packetNumber: number,
                    largestAcked: largestAckedPacketNumber[space],
                    frames: writer.bytes, keys: write,
                    keyPhase: applicationWritePhase)
                recordAndSend(packet: bytes, space: space, number: number,
                              frames: sentFrames, ackEliciting: ackEliciting,
                              deferTimer: true)
            }
            if ackEliciting { sentAnyAckEliciting = true }
            if sentFrames.isEmpty {
                // 只有 ACK 的包不携带流数据；如果 pacing 正在限流，必须显式
                // 安排下一次唤醒，否则剩下的流数据会一直不发。
                if paced { needTimer = true }
                break
            }
            if bytesInFlight >= congestionControl.congestionWindow { break }
        }
        flushTXBatch()
        if sentAnyAckEliciting || needTimer {
            scheduleTimer()
        }
    }

    private func sendAckOnlyIfNeeded(space: QUICPacketSpace) {
        guard space == .application, let write = applicationKeys.write,
              let ack = ackStates[space]?.frameForSending() else { return }
        var writer = QUICWriter()
        QUICFrame.ack(ack).append(to: &writer)
        let number = nextPacketNumber[space] ?? 0
        nextPacketNumber[space] = number + 1
        let bytes = QUICPacketCodec.buildShort(
            destinationConnectionID: serverConnectionID ?? destinationConnectionID,
            packetNumber: number, largestAcked: largestAckedPacketNumber[space],
            frames: writer.bytes, keys: write,
            keyPhase: applicationWritePhase)
        sendDatagram(bytes)
        largestSentPacketNumber[space] = max(
            largestSentPacketNumber[space] ?? 0, number)
        stats.packetsSent += 1
        qlog?.event("transport:packet_sent", [
            "packet_number": number, "space": "\(space)",
            "size": bytes.count, "ack_eliciting": false, "frames": ["ack"],
        ])
    }

    private func recordSentMetadata(packetSize: Int, space: QUICPacketSpace, number: UInt64,
                                    frames: [QUICSentFrame], ackEliciting: Bool,
                                    now: Double, deferTimer: Bool) {
        if ackEliciting {
            lastAckElicitingSentAt = now
            lastAckElicitingTime[space] = now
            idleDeadline = now + configuration.idleTimeout
        }
        stats.packetsSent += 1
        largestSentPacketNumber[space] = max(largestSentPacketNumber[space] ?? 0, number)
        if ackEliciting {
            // ACK-only 包不计入拥塞控制：它不消耗 bytesInFlight，也不会进入
            // sentPackets；若这里无条件 onPacketSent，BBR 的 inflight 会只增
            // 不减，最终被 cwnd 卡死。
            if space == .application {
                congestionControl.onPacketSent(bytes: packetSize, now: now)
            }
            sentPackets[space]?[number] = QUICSentPacket(
                number: number, time: now,
                size: packetSize, frames: frames,
                keyPhase: space == .application ? applicationWritePhase : nil,
                deliveredAtSend: space == .application ? deliveredBytes : 0,
                deliveredTimeAtSend: space == .application
                    ? (lastDeliveredTime > 0 ? lastDeliveredTime : now) : 0)
            if oldestSentNumber[space] == nil { oldestSentNumber[space] = number }
            bytesInFlight += packetSize
            stats.bytesInFlight = bytesInFlight
            updatePTO()
            syncCongestionStats()
            if !deferTimer { scheduleTimer() }
        }
        if let qlog {
            qlog.event("transport:packet_sent", [
                "packet_number": number,
                "space": "\(space)",
                "size": packetSize,
                "ack_eliciting": ackEliciting,
                "frames": frames.map { $0.description },
            ])
        }
    }

    private func recordAndSend(packet: [UInt8], space: QUICPacketSpace, number: UInt64,
                               frames: [QUICSentFrame], ackEliciting: Bool,
                               on path: QUICPath? = nil, deferTimer: Bool = false) {
        sendDatagram(packet, on: path)
        let now = SwiftQUICConnection.now()
        recordSentMetadata(packetSize: packet.count, space: space, number: number,
                           frames: frames, ackEliciting: ackEliciting,
                           now: now, deferTimer: deferTimer)
    }

    /// 收到/发出包都刷新空闲计时（RFC 9000 §10.1）。握手阶段的截止时间由
    /// 握手超时单独管理，这里只在连接建立后生效。
    private func noteActivity() {
        guard connectedOnce else { return }
        idleDeadline = SwiftQUICConnection.now() + configuration.idleTimeout
    }

    private func enqueueReliableControl(_ frame: QUICFrame) {
        pendingReliableControls.append(frame)
    }

    private func takePendingControlFrame() -> (frame: QUICFrame, reliable: Bool)? {
        if pendingReliableControlsHead < pendingReliableControls.count {
            let frame = pendingReliableControls[pendingReliableControlsHead]
            pendingReliableControlsHead += 1
            if pendingReliableControlsHead == pendingReliableControls.count {
                pendingReliableControls.removeAll(keepingCapacity: true)
                pendingReliableControlsHead = 0
            } else if pendingReliableControlsHead >= 64 && pendingReliableControlsHead * 2 >= pendingReliableControls.count {
                pendingReliableControls.removeFirst(pendingReliableControlsHead)
                pendingReliableControlsHead = 0
            }
            return (frame, true)
        }
        if pendingControlFramesHead < pendingControlFrames.count {
            let frame = pendingControlFrames[pendingControlFramesHead]
            pendingControlFramesHead += 1
            if pendingControlFramesHead == pendingControlFrames.count {
                pendingControlFrames.removeAll(keepingCapacity: true)
                pendingControlFramesHead = 0
            } else if pendingControlFramesHead >= 64 && pendingControlFramesHead * 2 >= pendingControlFrames.count {
                pendingControlFrames.removeFirst(pendingControlFramesHead)
                pendingControlFramesHead = 0
            }
            return (frame, false)
        }
        if flowControlDirty {
            flowControlDirty = false
            return (.maxData(localMaxData), false)
        }
        return nil
    }


    private struct StreamChunk {
        let streamID: UInt64
        let offset: UInt64
        let data: [UInt8]
        let fin: Bool
    }

    /// 零拷贝发送路径：直接把下一段 STREAM 帧头与切片写入 `writer`，省去每包临时 `[UInt8]` 堆分配。
    private func appendNextStreamFrame(
        to writer: inout QUICWriter, maxBytes: Int
    ) -> (streamID: UInt64, offset: UInt64, length: Int, fin: Bool)? {
        guard maxBytes > 12 else { return nil }
        let connectionSent = connectionSentTotal
        for id in orderedStreamIDs {
            guard let stream = streams[id], !stream.cancelled, !stream.sendStopped else {
                continue
            }
            if !stream.peerInitiated {
                let streamIndex = id / 4
                let limit = stream.unidirectional ? peerMaxStreamsUni : peerMaxStreamsBidi
                if streamIndex >= limit {
                    if stream.unidirectional {
                        if streamsBlockedUniSentAt != limit {
                            streamsBlockedUniSentAt = limit
                            pendingControlFrames.append(.streamsBlocked(bidirectional: false, maximum: limit))
                        }
                    } else {
                        if streamsBlockedBidiSentAt != limit {
                            streamsBlockedBidiSentAt = limit
                            pendingControlFrames.append(.streamsBlocked(bidirectional: true, maximum: limit))
                        }
                    }
                    continue
                }
            }
            let retransmit = retransmitStreamChunk(stream: stream, maxBytes: maxBytes)
            updateSendableStream(stream)
            if let chunk = retransmit {
                QUICFrame.stream(streamID: chunk.streamID, offset: chunk.offset,
                                 fin: chunk.fin, data: chunk.data).append(to: &writer)
                return (chunk.streamID, chunk.offset, chunk.data.count, chunk.fin)
            }
            if stream.finQueued && !stream.finSent && stream.sentOffset == stream.sendEndOffset {
                stream.finSent = true
                updateSendableStream(stream)
                writer.appendVarint(0x08 | 0x04 | 0x02 | 0x01)
                writer.appendVarint(id)
                writer.appendVarint(stream.sentOffset)
                writer.appendVarint(0)
                return (id, stream.sentOffset, 0, true)
            }
            guard stream.sentOffset < stream.sendEndOffset else { continue }
            let streamRoom = stream.maxStreamData > stream.sentOffset
                ? stream.maxStreamData - stream.sentOffset : 0
            let connectionRoom = peerMaxData > connectionSent
                ? peerMaxData - connectionSent : 0
            let allowed = min(streamRoom, connectionRoom, UInt64(maxBytes))
            guard allowed > 0 else {
                if streamRoom == 0, stream.streamDataBlockedSentAt != stream.maxStreamData {
                    stream.streamDataBlockedSentAt = stream.maxStreamData
                    pendingControlFrames.append(.streamDataBlocked(
                        streamID: id, maximum: stream.maxStreamData))
                }
                continue
            }
            let available = stream.sendEndOffset - stream.sentOffset
            let count = Int(min(allowed, available))
            let offset = stream.sentOffset
            let relative = Int(offset - stream.sendBaseOffset)
            let index = stream.sendDataStart + relative
            guard relative >= 0, index + count <= stream.sendData.count else { continue }
            stream.sentOffset += UInt64(count)
            connectionSentTotal += UInt64(count)
            var fin = false
            if stream.finQueued && stream.sentOffset == stream.sendEndOffset && !stream.finSent {
                stream.finSent = true
                fin = true
            }
            updateSendableStream(stream)
            writer.appendVarint(0x08 | 0x04 | 0x02 | (fin ? 0x01 : 0x00))
            writer.appendVarint(id)
            writer.appendVarint(offset)
            writer.appendVarint(UInt64(count))
            writer.append(stream.sendData[index..<index + count])
            return (id, offset, count, fin)
        }
        return nil
    }

    private func nextStreamChunk(maxBytes: Int, maxDataBytes: Int? = nil) -> StreamChunk? {
        guard maxBytes > 12 else { return nil }
        let dataLimit: Int
        if let cap = maxDataBytes {
            guard cap > 0 else { return nil }
            dataLimit = min(maxBytes, cap)
        } else {
            dataLimit = maxBytes
        }
        let connectionSent = connectionSentTotal
        for id in orderedStreamIDs {
            guard let stream = streams[id], !stream.cancelled, !stream.sendStopped else {
                continue
            }
            // RFC 9000 §4.6：本端发起的流编号超出对端 MAX_STREAMS 上限时，排队等待而不发非法 STREAM 帧。
            if !stream.peerInitiated {
                let streamIndex = id / 4
                let limit = stream.unidirectional ? peerMaxStreamsUni : peerMaxStreamsBidi
                if streamIndex >= limit {
                    if stream.unidirectional {
                        if streamsBlockedUniSentAt != limit {
                            streamsBlockedUniSentAt = limit
                            pendingControlFrames.append(.streamsBlocked(bidirectional: false, maximum: limit))
                        }
                    } else {
                        if streamsBlockedBidiSentAt != limit {
                            streamsBlockedBidiSentAt = limit
                            pendingControlFrames.append(.streamsBlocked(bidirectional: true, maximum: limit))
                        }
                    }
                    continue
                }
            }
            let retransmit = retransmitStreamChunk(stream: stream, maxBytes: dataLimit)
            updateSendableStream(stream)
            if let chunk = retransmit {
                return chunk
            }
            if stream.finQueued && !stream.finSent && stream.sentOffset == stream.sendEndOffset {
                stream.finSent = true
                updateSendableStream(stream)
                return StreamChunk(streamID: id, offset: stream.sentOffset,
                                   data: [], fin: true)
            }
            guard stream.sentOffset < stream.sendEndOffset else { continue }
            let streamRoom = stream.maxStreamData > stream.sentOffset
                ? stream.maxStreamData - stream.sentOffset : 0
            let connectionRoom = peerMaxData > connectionSent
                ? peerMaxData - connectionSent : 0
            let allowed = min(streamRoom, connectionRoom, UInt64(dataLimit))
            guard allowed > 0 else {
                if streamRoom == 0, stream.streamDataBlockedSentAt != stream.maxStreamData {
                    stream.streamDataBlockedSentAt = stream.maxStreamData
                    pendingControlFrames.append(.streamDataBlocked(
                        streamID: id, maximum: stream.maxStreamData))
                }
                continue
            }
            let available = stream.sendEndOffset - stream.sentOffset
            let count = Int(min(allowed, available))
            let offset = stream.sentOffset
            let relative = Int(offset - stream.sendBaseOffset)
            let index = stream.sendDataStart + relative
            guard relative >= 0, index + count <= stream.sendData.count else { continue }
            let data = Array(stream.sendData[index..<index + count])
            stream.sentOffset += UInt64(count)
            connectionSentTotal += UInt64(count)
            var fin = false
            if stream.finQueued && stream.sentOffset == stream.sendEndOffset && !stream.finSent {
                stream.finSent = true
                fin = true
            }
            updateSendableStream(stream)
            return StreamChunk(streamID: id, offset: offset, data: data, fin: fin)
        }
        return nil
    }

    private func retransmitStreamChunk(stream: QUICStreamState,
                                       maxBytes: Int) -> StreamChunk? {
        while stream.retransmitHead < stream.retransmit.count {
            let range = stream.retransmit[stream.retransmitHead]
            let end = range.upperBound
            // 跳过已确认前缀、并在下一个已确认位置截断：都按区间边界跳，
            // 不再逐字节调用 contains（丢包恢复时这是最热的循环之一）。
            let start = stream.acked.nextMissing(from: range.lowerBound)
            if start >= end {
                stream.popRetransmitHead()
                continue
            }
            let cursor = min(end, stream.acked.nextAcked(from: start),
                             start + UInt64(maxBytes))
            if cursor <= start {
                stream.popRetransmitHead()
                continue
            }
            if cursor >= end {
                stream.popRetransmitHead()
            } else {
                stream.retransmit[stream.retransmitHead] = cursor..<end
            }
            let relative = Int(start - stream.sendBaseOffset)
            let index = stream.sendDataStart + relative
            let count = Int(cursor - start)
            guard relative >= 0, index + count <= stream.sendData.count else { continue }
            var fin = false
            if stream.finQueued && cursor == stream.sendEndOffset && !stream.finSent {
                stream.finSent = true
                fin = true
            }
            return StreamChunk(streamID: stream.id, offset: start,
                               data: Array(stream.sendData[index..<index + count]),
                               fin: fin)
        }
        return nil
    }

    private func nextCryptoChunk(stream: QUICCryptoStream,
                                 maxBytes: Int) -> (offset: UInt64, data: [UInt8])? {
        while stream.retransmitHead < stream.retransmit.count {
            let range = stream.retransmit[stream.retransmitHead]
            var start = range.lowerBound
            let end = range.upperBound
            while start < end && stream.acked.contains(start) { start += 1 }
            if start >= end {
                stream.popRetransmitHead()
                continue
            }
            let cursor = min(end, start + UInt64(maxBytes))
            if cursor >= end {
                stream.popRetransmitHead()
            } else {
                stream.retransmit[stream.retransmitHead] = cursor..<end
            }
            let index = Int(start)
            let count = Int(cursor - start)
            guard index >= 0, index + count <= stream.data.count else { continue }
            return (start, Array(stream.data[index..<index + count]))
        }
        guard stream.sentOffset < stream.data.count else { return nil }
        let index = stream.sentOffset
        let count = min(maxBytes, stream.data.count - index)
        stream.sentOffset += count
        return (UInt64(index), Array(stream.data[index..<index + count]))
    }

    private func nextCryptoChunkPeek(stream: QUICCryptoStream) -> Bool {
        stream.sentOffset < stream.data.count || stream.hasRetransmit
    }

    // MARK: - 定时器

    private func scheduleTimer() {
        let now = SwiftQUICConnection.now()
        var deadline = idleDeadline
        // RFC 9002 §6.2.1：
        // - 时间阈值丢包闹钟仅在存在比 largestAcked 更老的未确认包时设置；
        // - PTO 闹钟基于该空间最近一次 ack-eliciting 包发送时刻 + ptoDuration。
        let lossDelay = lossDetectionDelay()
        let pto = ptoDuration
        for space in QUICPacketSpace.allCases {
            guard let oldest = oldestSentNumber[space],
                  let oldestPacket = sentPackets[space]?[oldest] else { continue }
            if let largestAcked = largestAckedPacketNumber[space], oldest < largestAcked {
                deadline = min(deadline, oldestPacket.time + lossDelay)
            }
            let ptoBase = lastAckElicitingTime[space] ?? oldestPacket.time
            deadline = min(deadline, ptoBase + pto)
        }
        let pacingDeadline = congestionControl.nextSendTime(now: now)
        if pacingDeadline > now {
            deadline = min(deadline, pacingDeadline)
        }
        // pacing 预算可能在两次取时间之间补齐：上次发送只被 pacing 挡住时，
        // 显式按放行时间（或立即）唤醒，否则会一直睡到 idle 超时。
        if sendBlockedByPacing {
            deadline = min(deadline, max(pacingDeadline, now + 0.001))
        }
        if connectedOnce, handshakeConfirmed,
           configuration.keyUpdateInterval > 0, !keyUpdatePendingAck {
            deadline = min(deadline,
                           lastKeyUpdateTime + configuration.keyUpdateInterval)
        }
        if shouldSendKeepAlive(now: now) {
            deadline = min(deadline,
                           lastAckElicitingSentAt + keepAliveInterval)
        }
        if let migration = pendingMigration {
            deadline = min(deadline, migration.deadline)
        }
        if let rebind = pendingRebind {
            deadline = min(deadline, rebind.deadline)
        }
        if let ackDeadline = ackStates[.application]?.ackDeadline {
            deadline = min(deadline, ackDeadline)
        }
        // 复用缓冲只在业务数据排空时安排回收唤醒；有在途/待发数据时不设该 deadline，
        // 否则已过去的 deadline 会在每个调度周期把定时器压到 1ms。
        if (rxPlaintextBuf != nil || txBatch != nil), lastBusinessActivityAt > 0,
           !hasPendingBusinessSendWork,
           sentPackets[.application]?.isEmpty ?? true {
            deadline = min(deadline, lastBusinessActivityAt + Self.reusableBufferIdleTimeout)
        }
        guard deadline.isFinite else {
            timer?.cancel()
            timer = nil
            scheduledTimerDeadline = .infinity
            return
        }
        // 定时器合并：已调度触发点在 [deadline - 25ms, deadline + 1ms] 且尚未过期时，
        // 跳过重复的 DispatchSourceTimer.schedule（kevent_qos）系统调用。
        if timer != nil,
           scheduledTimerDeadline.isFinite,
           scheduledTimerDeadline > now,
           scheduledTimerDeadline <= deadline + 0.001,
           deadline - scheduledTimerDeadline <= 0.025 {
            return
        }
        let delay = max(deadline - now, 0.001)
        scheduledTimerDeadline = now + delay
        if let existing = timer {
            existing.schedule(deadline: .now() + delay)
        } else {
            let newTimer = DispatchSource.makeTimerSource(queue: queue)
            newTimer.schedule(deadline: .now() + delay)
            newTimer.setEventHandler { [weak self] in
                self?.handleTimer()
            }
            newTimer.resume()
            timer = newTimer
        }
    }

    private func handleTimer() {
        scheduledTimerDeadline = .infinity
        let now = SwiftQUICConnection.now()
        if debug {
            let sinfo = streams.values.map { s in
                "\(s.id):r=\(s.receiveBuffer.readOffset)/m=\(s.maxReceivedOffset)/l=\(s.recvLimit)/seg=\(s.receiveBuffer.segmentCount)"
            }.joined(separator: ",")
            log("timer rxPkt=\(stats.packetsReceived) txPkt=\(stats.packetsSent) rxData=\(receivedDataTotal) cons=\(consumedDataTotal) maxData=\(localMaxData) inFlight=\(bytesInFlight) pendCtrl=\(pendingReliableControls.count - pendingReliableControlsHead) s=[\(sinfo)]")
        }
        if now >= idleDeadline {
            let error = connectedOnce ? QUICError.idleTimeout : QUICError.timeout
            closeWithError(error, code: .noError, application: connectedOnce)
            return
        }
        releaseReusableBuffersIfIdle(now: now)
        // RFC 9002 §6.2.1：先触发到期的时间阈值丢包，再检查 PTO。
        var lossDetected = false
        for space in QUICPacketSpace.allCases {
            let before = pendingLossCount
            detectLostPackets(space: space, now: now)
            if pendingLossCount > before {
                lossDetected = true
            }
        }
        if lossDetected {
            flushCongestionLoss(now: now)
        }
        for space in QUICPacketSpace.allCases {
            guard let oldest = oldestSentNumber[space],
                  let oldestPacket = sentPackets[space]?[oldest] else { continue }
            let ptoBase = lastAckElicitingTime[space] ?? oldestPacket.time
            if now >= ptoBase + ptoDuration {
                handlePTO(space: space)
            }
        }
        if let migration = pendingMigration {
            if now >= migration.deadline {
                abandonMigration(QUICError.connection("路径验证超时"))
            } else if migration.path.ready, migration.attempts < 3,
                      now >= migration.nextChallengeAt {
                sendPathChallenge(migration)
            }
        }
        if let rebind = pendingRebind, now >= rebind.deadline {
            pendingRebind = nil
            rebind.path.cancel()
            rebind.completion(.failure(QUICError.connection("UDP 路径切换超时")))
        }
        if connectedOnce, handshakeConfirmed,
           configuration.keyUpdateInterval > 0, !keyUpdatePendingAck,
           now - lastKeyUpdateTime >= configuration.keyUpdateInterval {
            performKeyUpdate()
        }
        if shouldSendKeepAlive(now: now),
           now - lastAckElicitingSentAt >= keepAliveInterval {
            pendingControlFrames.append(.ping)
            qlog?.event("connectivity:keep_alive", [:])
        }
        sendPending()
        scheduleTimer()
    }

    /// RFC 9002 §6.2.4：PTO 到期不将全部在途包标丢，而是绕过拥塞窗口发送 1–2 个探测包。
    private func handlePTO(space: QUICPacketSpace) {
        ptoCount += 1
        if congestionPeriodStart != nil {
            congestionPeriodPTOs += 1
        }
        stats.ptoCount = ptoCount
        updatePTO()
        congestionControl.onPTO(now: SwiftQUICConnection.now())
        qlog?.event("recovery:loss_timer_expired", [
            "space": "\(space)", "pto_count": ptoCount,
        ])
        sendPTOProbes(space: space)
    }

    private func sendPTOProbes(space: QUICPacketSpace) {
        switch space {
        case .initial:
            guard let initialKeys else { return }
            var writer = QUICWriter()
            var sentFrames: [QUICSentFrame] = []
            if let ack = ackStates[space]?.frameForSending() {
                QUICFrame.ack(ack).append(to: &writer)
            }
            if let probe = findUnackedCryptoProbe(space: .initial, level: .initial, maxBytes: 900) {
                QUICFrame.crypto(offset: probe.offset, data: probe.data).append(to: &writer)
                sentFrames.append(.crypto(level: .initial, offset: probe.offset, length: probe.data.count))
            } else {
                QUICFrame.ping.append(to: &writer)
                sentFrames.append(.ping)
            }
            let number = nextPacketNumber[space] ?? 0
            nextPacketNumber[space] = number + 1
            let bytes = QUICPacketCodec.buildLong(
                type: .initial, destinationConnectionID: currentDestinationConnectionID,
                sourceConnectionID: sourceConnectionID, token: token,
                packetNumber: number, largestAcked: largestAckedPacketNumber[space],
                frames: writer.bytes, keys: initialKeys.write,
                padTo: configuration.maxDatagramSize)
            recordAndSend(packet: bytes, space: space, number: number,
                          frames: sentFrames, ackEliciting: true)

        case .handshake:
            guard let write = handshakeKeys.write else { return }
            var writer = QUICWriter()
            var sentFrames: [QUICSentFrame] = []
            if let ack = ackStates[space]?.frameForSending() {
                QUICFrame.ack(ack).append(to: &writer)
            }
            if let probe = findUnackedCryptoProbe(space: .handshake, level: .handshake, maxBytes: 1000) {
                QUICFrame.crypto(offset: probe.offset, data: probe.data).append(to: &writer)
                sentFrames.append(.crypto(level: .handshake, offset: probe.offset, length: probe.data.count))
            } else {
                QUICFrame.ping.append(to: &writer)
                sentFrames.append(.ping)
            }
            let number = nextPacketNumber[space] ?? 0
            nextPacketNumber[space] = number + 1
            let bytes = QUICPacketCodec.buildLong(
                type: .handshake, destinationConnectionID: currentDestinationConnectionID,
                sourceConnectionID: sourceConnectionID, token: [],
                packetNumber: number, largestAcked: largestAckedPacketNumber[space],
                frames: writer.bytes, keys: write)
            recordAndSend(packet: bytes, space: space, number: number,
                          frames: sentFrames, ackEliciting: true)

        case .application:
            guard let write = applicationKeys.write else { return }
            let destination = serverConnectionID ?? destinationConnectionID
            let payloadLimit = max(configuration.maxDatagramSize - 80, 200)
            // 发送 1–2 个探测包（首包优先携带未确认流数据或可靠控制帧，次包发 PING 兼探 Key Update）。
            let probeCount = (sentPackets[space]?.isEmpty ?? true) ? 1 : 2
            for index in 0..<probeCount {
                var writer = QUICWriter()
                var sentFrames: [QUICSentFrame] = []
                if index == 0, let ack = ackStates[space]?.frameForSending() {
                    QUICFrame.ack(ack).append(to: &writer)
                }
                if index == 0, let control = takePendingControlFrame() {
                    control.frame.append(to: &writer)
                    sentFrames.append(control.reliable
                        ? .reliableControl(control.frame) : .control)
                } else if index == 0,
                          let chunk = nextStreamChunk(maxBytes: payloadLimit - writer.count)
                              ?? findUnackedStreamProbe(maxBytes: payloadLimit - writer.count) {
                    QUICFrame.stream(streamID: chunk.streamID, offset: chunk.offset,
                                     fin: chunk.fin, data: chunk.data).append(to: &writer)
                    sentFrames.append(.stream(id: chunk.streamID, offset: chunk.offset,
                                              length: chunk.data.count, fin: chunk.fin))
                } else {
                    QUICFrame.ping.append(to: &writer)
                    sentFrames.append(.ping)
                }
                let number = nextPacketNumber[space] ?? 0
                nextPacketNumber[space] = number + 1
                let bytes = QUICPacketCodec.buildShort(
                    destinationConnectionID: destination, packetNumber: number,
                    largestAcked: largestAckedPacketNumber[space],
                    frames: writer.bytes, keys: write,
                    keyPhase: applicationWritePhase)
                recordAndSend(packet: bytes, space: space, number: number,
                              frames: sentFrames, ackEliciting: true)
            }
        }
    }

    private func findUnackedCryptoProbe(space: QUICPacketSpace,
                                        level: QUICEncryptionLevel,
                                        maxBytes: Int) -> (offset: UInt64, data: [UInt8])? {
        guard let stream = cryptoStreams[level] else { return nil }
        if let chunk = nextCryptoChunk(stream: stream, maxBytes: maxBytes) {
            return chunk
        }
        let sorted = (sentPackets[space] ?? [:]).keys.sorted()
        for num in sorted {
            guard let packet = sentPackets[space]?[num] else { continue }
            for frame in packet.frames {
                if case .crypto(let frameLevel, let offset, let length) = frame,
                   frameLevel == level, length > 0 {
                    let end = offset + UInt64(length)
                    let start = stream.acked.nextMissing(from: offset)
                    guard start < end else { continue }
                    let cursor = min(end, stream.acked.nextAcked(from: start),
                                     start + UInt64(maxBytes))
                    let idx = Int(start)
                    let cnt = Int(cursor - start)
                    guard idx >= 0, cnt > 0, idx + cnt <= stream.data.count else { continue }
                    return (start, Array(stream.data[idx..<idx + cnt]))
                }
            }
        }
        return nil
    }

    private func findUnackedStreamProbe(maxBytes: Int) -> StreamChunk? {
        guard maxBytes > 12 else { return nil }
        let sorted = (sentPackets[.application] ?? [:]).keys.sorted()
        for num in sorted {
            guard let packet = sentPackets[.application]?[num] else { continue }
            for frame in packet.frames {
                if case .stream(let id, let offset, let length, let fin) = frame,
                   let stream = streams[id], !stream.cancelled, !stream.sendStopped {
                    if length > 0 {
                        let end = offset + UInt64(length)
                        let start = stream.acked.nextMissing(from: offset)
                        guard start < end else { continue }
                        let cursor = min(end, stream.acked.nextAcked(from: start),
                                         start + UInt64(maxBytes))
                        let relative = Int(start - stream.sendBaseOffset)
                        let index = stream.sendDataStart + relative
                        let count = Int(cursor - start)
                        guard relative >= 0, count > 0,
                              index + count <= stream.sendData.count else { continue }
                        let isFin = fin && cursor == stream.sendEndOffset && !stream.finAcked
                        return StreamChunk(streamID: id, offset: start,
                                           data: Array(stream.sendData[index..<index + count]),
                                           fin: isFin)
                    } else if fin && !stream.finAcked {
                        return StreamChunk(streamID: id, offset: offset, data: [], fin: true)
                    }
                }
            }
        }
        return nil
    }

    // MARK: - Retry / 版本协商

    private func handleRetry(_ header: QUICPacketHeader) {
        // tokenFromRetry=false 时当前 token 是存储的 NEW_TOKEN：服务端发
        // Retry 即表示该 token 被拒，丢弃它并改用 Retry token（pop 时已从
        // 存储中删除，这里只需显式移除以防并发写入的同键条目被误留）。
        guard !retried, !tokenFromRetry, serverConnectionID == nil,
              header.destinationConnectionID == sourceConnectionID else { return }
        let bytes = header.bytes
        guard bytes.count >= 16 else { return }
        var pseudoPacket: [UInt8] = [UInt8(originalDestinationConnectionID.count)]
        pseudoPacket.append(contentsOf: originalDestinationConnectionID)
        pseudoPacket.append(contentsOf: bytes[0..<(bytes.count - 16)])
        guard let expected = QUICInitialKeys.retryIntegrityTag(pseudoPacket: pseudoPacket),
              Array(bytes[(bytes.count - 16)...]) == expected else {
            qlog?.event("transport:packet_dropped", ["reason": "retry_integrity"])
            return
        }
        retried = true
        QUICNewTokenStore.shared.remove(forKey: newTokenStoreKey())
        token = header.token
        tokenFromRetry = true
        retryDestinationConnectionID = header.sourceConnectionID
        destinationConnectionID = header.sourceConnectionID
        qlog?.event("connectivity:connection_retry", [
            "token_length": token.count,
            "new_dcid": destinationConnectionID.map { String(format: "%02x", $0) }.joined(),
        ])
        // Retry 后必须换新 Initial 密钥并重发 ClientHello；重建 TLS 状态最干净。
        resetPacketState()
        cryptoStreams = Dictionary(uniqueKeysWithValues: QUICEncryptionLevel.allCases.map {
            ($0, QUICCryptoStream())
        })
        cryptoReceivedNext.removeAll()
        cryptoReceivedPending.removeAll()
        serverConnectionID = nil
        handshakeKeys = QUICKeySet()
        applicationKeys = QUICKeySet()
        earlyDataKeys = QUICKeySet()
        pendingEarlyDataRejection = false
        resetKeyUpdateState()
        discardInitialKeys = false
        tls = nil
        deriveInitialKeys()
        _ = startTLS()
    }

    private func handleVersionNegotiation(_ header: QUICPacketHeader) {
        guard !versionNegotiated, !connectedOnce, serverConnectionID == nil,
              header.destinationConnectionID == sourceConnectionID,
              header.sourceConnectionID == originalDestinationConnectionID else { return }
        versionNegotiated = true
        let versions = QUICPacketCodec.offeredVersions(from: header)
        guard versions.contains(QUICPacketCodec.version1) else {
            fail(.connection("服务端不支持 QUIC v1（可选版本：\(versions)）"))
            return
        }
        destinationConnectionID = randomConnectionID()
        originalDestinationConnectionID = destinationConnectionID
        resetPacketState()
        cryptoStreams = Dictionary(uniqueKeysWithValues: QUICEncryptionLevel.allCases.map {
            ($0, QUICCryptoStream())
        })
        cryptoReceivedNext.removeAll()
        cryptoReceivedPending.removeAll()
        handshakeKeys = QUICKeySet()
        applicationKeys = QUICKeySet()
        earlyDataKeys = QUICKeySet()
        pendingEarlyDataRejection = false
        resetKeyUpdateState()
        serverConnectionID = nil
        tls = nil
        deriveInitialKeys()
        _ = startTLS()
    }

    // MARK: - 关闭

    private func fail(_ error: QUICError, code: QUICTransportError = .internalError) {
        closeWithError(error, code: code, application: false)
    }

    private func closeWithError(_ error: QUICError, code: QUICTransportError,
                                application: Bool, sendClose: Bool = true) {
        switch state {
        case .closed, .closing: return
        default: break
        }
        log("close: \(error)")
        closeFailure = error
        state = .closing
        if code != .noError {
            Self.diagnosticSink?("quic_error", "\(error) (code=\(code.rawValue))")
        }
        qlog?.event("connectivity:connection_closed", [
            "reason": "\(error)", "code": code.rawValue,
        ])
        if sendClose {
            sendConnectionClose(error: error, code: code, application: application)
        }
        state = .closed
        timer?.cancel()
        timer = nil
        scheduledTimerDeadline = .infinity
        // 接收快路径可能还在用 rxPlaintextBuf 解析触发本次关闭的数据报，释放排到本轮队列任务之后。
        queue.async { [weak self] in self?.releaseReusableBuffers() }
        let pending = startCompletion
        startCompletion = nil
        pending?(.failure(error))
        for stream in streams.values {
            stream.failure = error
            if let pendingReceive = stream.pendingReceive {
                stream.pendingReceive = nil
                pendingReceive.completion(nil, false, error)
            }
            stream.onFailure?(error)
        }
        failDatagramStates(error)
        if role == .client {
            activePath?.cancel()
            previousPath?.cancel()
            if let migration = pendingMigration {
                migration.path.cancel()
                migration.completion(.failure(error))
            }
        }
        activePath = nil
        previousPath = nil
        pendingMigration = nil
        if let rebind = pendingRebind {
            pendingRebind = nil
            rebind.path.cancel()
            rebind.completion(.failure(error))
        }
        staleRebindPath?.cancel()
        staleRebindPath = nil
        removeAllStreams()
        pendingDatagrams.removeAll()
        onStateChange?(.closed)
    }

    /// 把 CRYPTO_ERROR 里的 TLS alert 翻成可读的失败原因。只列与客户端
    /// 证书（mTLS）相关的 alert 的具体含义，其余保留标准名字便于检索。
    private static func tlsAlertMessage(_ alert: UInt8, reason: String) -> String {
        let suffix = reason.isEmpty ? "" : "；服务端说明：\(reason)"
        switch alert {
        case 116:  // certificate_required
            return "服务端要求客户端证书（mTLS），但客户端未配置 "
                + "certificate/private-key（TLS alert 116 certificate_required\(suffix)）"
        case 48:  // unknown_ca
            return "服务端不信任客户端证书：签发它的 CA 不在服务端信任列表里"
                + "（TLS alert 48 unknown_ca\(suffix)）"
        case 42:  // bad_certificate
            return "服务端认为客户端证书无效（TLS alert 42 bad_certificate\(suffix)）"
        case 43:  // unsupported_certificate
            return "服务端不支持客户端证书的类型"
                + "（TLS alert 43 unsupported_certificate\(suffix)）"
        case 44:  // certificate_revoked
            return "服务端认为客户端证书已被吊销"
                + "（TLS alert 44 certificate_revoked\(suffix)）"
        case 45:  // certificate_expired
            return "服务端认为客户端证书已过期"
                + "（TLS alert 45 certificate_expired\(suffix)）"
        case 46:  // certificate_unknown
            return "服务端拒绝客户端证书（TLS alert 46 certificate_unknown\(suffix)）"
        case 49:  // access_denied
            return "服务端拒绝访问：客户端证书未通过校验"
                + "（TLS alert 49 access_denied\(suffix)）"
        case 40:  // handshake_failure
            return "服务端判定 TLS 握手失败（TLS alert 40 handshake_failure\(suffix)）"
        default:
            let name: String?
            switch alert {
            case 0: name = "close_notify"
            case 10: name = "unexpected_message"
            case 20: name = "bad_record_mac"
            case 22: name = "record_overflow"
            case 47: name = "illegal_parameter"
            case 50: name = "decode_error"
            case 51: name = "decrypt_error"
            case 70: name = "protocol_version"
            case 71: name = "insufficient_security"
            case 80: name = "internal_error"
            case 90: name = "user_canceled"
            case 109: name = "missing_extension"
            case 110: name = "unsupported_extension"
            case 112: name = "unrecognized_name"
            case 120: name = "no_application_protocol"
            default: name = nil
            }
            let nameText = name.map { " \($0)" } ?? ""
            return "服务端发送 TLS alert \(alert)\(nameText)\(suffix)"
        }
    }

    private func sendConnectionClose(error: QUICError, code: QUICTransportError,
                                     application: Bool) {
        let frame: QUICFrame = .connectionClose(errorCode: code.rawValue,
                                                frameType: application ? nil : 0,
                                                reason: error.description)
        var writer = QUICWriter()
        frame.append(to: &writer)
        if let write = applicationKeys.write {
            let number = nextPacketNumber[.application] ?? 0
            let bytes = QUICPacketCodec.buildShort(
                destinationConnectionID: serverConnectionID ?? destinationConnectionID,
                packetNumber: number, largestAcked: largestAckedPacketNumber[.application],
                frames: writer.bytes, keys: write,
                keyPhase: applicationWritePhase)
            sendDatagram(bytes)
        } else if let write = handshakeKeys.write {
            let number = nextPacketNumber[.handshake] ?? 0
            let bytes = QUICPacketCodec.buildLong(
                type: .handshake, destinationConnectionID: currentDestinationConnectionID,
                sourceConnectionID: sourceConnectionID, token: [],
                packetNumber: number, largestAcked: largestAckedPacketNumber[.handshake],
                frames: writer.bytes, keys: write)
            sendDatagram(bytes)
        } else if let initialKeys {
            let number = nextPacketNumber[.initial] ?? 0
            let bytes = QUICPacketCodec.buildLong(
                type: .initial, destinationConnectionID: currentDestinationConnectionID,
                sourceConnectionID: sourceConnectionID, token: token,
                packetNumber: number, largestAcked: largestAckedPacketNumber[.initial],
                frames: writer.bytes, keys: initialKeys.write,
                padTo: configuration.maxDatagramSize)
            sendDatagram(bytes)
        }
    }
}

// MARK: - 路径与连接 ID

/// 一条 UDP 路径（`ManagedNWConnection`）。迁移时会同时存在新旧两条路径：
/// 新路径验证通过后成为 active，旧路径只保留接收，处理乱序包。
final class QUICPath: @unchecked Sendable {
    let connection: ManagedNWConnection?
    let posixFD: Int32
    var readSource: DispatchSourceRead?
    /// 客户端路径拥有这条传输；服务端路径由监听器按远端 endpoint
    /// 共享，连接关闭时不能取消它。
    let ownsTransport: Bool
    var ready = false
    var cancelled = false

    init(connection: ManagedNWConnection, ownsTransport: Bool = true) {
        self.connection = connection
        self.posixFD = -1
        self.ownsTransport = ownsTransport
    }

    init(posixFD: Int32) {
        self.connection = nil
        self.posixFD = posixFD
        self.ownsTransport = true
    }

    func cancel() {
        guard !cancelled else { return }
        cancelled = true
        if let src = readSource {
            readSource = nil
            src.cancel()
        } else if posixFD >= 0 && ownsTransport {
            Darwin.close(posixFD)
        }
        connection?.close()
    }

    deinit {
        if let src = readSource {
            readSource = nil
            src.cancel()
        } else if posixFD >= 0 && ownsTransport && !cancelled {
            Darwin.close(posixFD)
        }
        connection?.close()
    }
}

struct PeerConnectionID {
    let cid: [UInt8]
    let resetToken: [UInt8]
}

/// 一次进行中的路径迁移。
final class PendingMigration {
    let path: QUICPath
    let challenge: [UInt8]
    let connectionID: [UInt8]
    let connectionIDSequence: UInt64?
    let previousConnectionIDSequence: UInt64
    let deadline: Double
    let completion: (Result<Void, Error>) -> Void
    var nextChallengeAt: Double = 0
    var attempts = 0

    init(path: QUICPath, challenge: [UInt8], connectionID: [UInt8],
         connectionIDSequence: UInt64?, previousConnectionIDSequence: UInt64,
         deadline: Double, completion: @escaping (Result<Void, Error>) -> Void) {
        self.path = path
        self.challenge = challenge
        self.connectionID = connectionID
        self.connectionIDSequence = connectionIDSequence
        self.previousConnectionIDSequence = previousConnectionIDSequence
        self.deadline = deadline
        self.completion = completion
    }
}

/// 一次 Hysteria v1 端口跳跃的 UDP 路径切换（不做 QUIC 迁移）。
final class PendingUDPPathSwitch {
    let path: QUICPath
    let port: UInt16
    let keepPreviousFor: Double
    let deadline: Double
    let completion: (Result<Void, Error>) -> Void

    init(path: QUICPath, port: UInt16, keepPreviousFor: Double,
         deadline: Double, completion: @escaping (Result<Void, Error>) -> Void) {
        self.path = path
        self.port = port
        self.keepPreviousFor = keepPreviousFor
        self.deadline = deadline
        self.completion = completion
    }
}

// MARK: - 内部状态类型

final class QUICCryptoStream {
    var data: [UInt8] = []
    var sentOffset: Int = 0
    var acked = QUICRangeSet()
    var retransmit: [Range<UInt64>] = []
    var retransmitHead: Int = 0
    var hasRetransmit: Bool { retransmitHead < retransmit.count }

    func popRetransmitHead() {
        retransmitHead += 1
        if retransmitHead == retransmit.count {
            retransmit.removeAll(keepingCapacity: true)
            retransmitHead = 0
        } else if retransmitHead >= 64 && retransmitHead * 2 >= retransmit.count {
            retransmit.removeFirst(retransmitHead)
            retransmitHead = 0
        }
    }
}

final class QUICAckState {
    var ranges = QUICRangeSet()
    var largestReceived: UInt64?
    var pending = false
    var ackElicitingCount = 0
    var ackDeadline: Double?

    func record(_ packetNumber: UInt64, ackEliciting: Bool,
                now: Double = 0, delay: Double? = nil) {
        let outOfOrder = largestReceived.map { packetNumber != $0 + 1 } ?? false
        ranges.insert(packetNumber..<(packetNumber + 1))
        ranges.trimToHighest(256)
        largestReceived = max(largestReceived ?? 0, packetNumber)
        if ackEliciting {
            ackElicitingCount += 1
            let threshold = (largestReceived ?? 0) < 64 ? 2 : 16
            if delay == nil || ackElicitingCount >= threshold || outOfOrder {
                pending = true
            } else if ackDeadline == nil, let delay {
                ackDeadline = now + delay
            }
        }
    }

    func frameForSending(now: Double = .infinity, forceIfAny: Bool = false) -> QUICAckFrame? {
        guard let largest = largestReceived else { return nil }
        let deadlineReached = ackDeadline.map { now >= $0 } ?? false
        let shouldSend = pending || (ackElicitingCount > 0 && (forceIfAny || deadlineReached))
        guard shouldSend else { return nil }
        pending = false
        ackElicitingCount = 0
        ackDeadline = nil
        return QUICAckFrame(largestAcknowledged: largest, ackDelay: 0,
                            ranges: ranges.descendingInclusive(limit: 64))
    }
}

enum QUICSentFrame {
    case crypto(level: QUICEncryptionLevel, offset: UInt64, length: Int)
    case stream(id: UInt64, offset: UInt64, length: Int, fin: Bool)
    case datagram(Int)
    case ping
    case control
    /// 需要可靠传输的控制帧（RETIRE_CONNECTION_ID / PATH_CHALLENGE 等），
    /// 丢包后原样重排。
    case reliableControl(QUICFrame)

    var description: String {
        switch self {
        case .crypto(let level, let offset, let length):
            return "crypto(\(level),\(offset),\(length))"
        case .stream(let id, let offset, let length, let fin):
            return "stream(\(id),\(offset),\(length),\(fin))"
        case .datagram(let length):
            return "datagram(\(length))"
        case .ping: return "ping"
        case .control: return "control"
        case .reliableControl(let frame): return "reliable(\(frame))"
        }
    }
}

struct QUICSentPacket {
    let number: UInt64
    let time: Double
    let size: Int
    let frames: [QUICSentFrame]
    /// 1-RTT 包发送时所在的 Key Phase；握手阶段为 nil。
    let keyPhase: UInt8?
    /// BBR delivery-rate 快照（仅 application 空间有意义）：发送时刻已
    /// 确认字节数、以及 delivered 计数最近一次推进的时刻。ACK 时样本
    /// 分子/分母都从这里取，保证重传（新包号新快照）与虚假丢失（记录
    /// 已删、不会进 ACK 批次）不双重计数。
    var deliveredAtSend: Int = 0
    var deliveredTimeAtSend: Double = 0
}

/// 按 offset 重组的接收缓冲（QUIC 数据可能乱序到达）。
struct QUICReceiveBuffer {
    private(set) var readOffset: UInt64 = 0
    private var segments: [(offset: UInt64, bytes: [UInt8])] = []
    /// 复用已消费完毕的段缓冲（上限 1 MiB），避免稳态顺序流反复分配 64 KiB+ 堆数组。
    private var spareSegment: [UInt8] = []
    /// segments[0].bytes 中尚未被消费的起始下标（O(1) 消费，避免每次 read 触发 O(N) removeFirst 搬移）。
    private var headOffset: Int = 0
    private(set) var finOffset: UInt64?

    var isEmpty: Bool {
        guard let first = segments.first else { return true }
        return first.offset + UInt64(headOffset) != readOffset || headOffset >= first.bytes.count
    }

    /// 当前从 readOffset 起可立即读取的连续字节数。
    var availableBytes: Int {
        guard let first = segments.first,
              first.offset + UInt64(headOffset) == readOffset else { return 0 }
        return max(0, first.bytes.count - headOffset)
    }

    var isFinished: Bool { finOffset == readOffset }
    var segmentCount: Int { segments.count }

    /// 零中间数组追加路径：直接从原始解密缓冲拷贝到末尾连续段。
    mutating func insertRaw(offset: UInt64, base: UnsafePointer<UInt8>, count: Int) {
        guard count > 0 else { return }
        var start = offset
        var ptr = base
        var len = count
        if start < readOffset {
            let skip = Int(readOffset - start)
            if skip >= len { return }
            ptr = ptr.advanced(by: skip)
            len -= skip
            start = readOffset
        }
        if segments.isEmpty {
            var buf: [UInt8]
            if spareSegment.capacity > 0 {
                buf = spareSegment
                spareSegment = []
                buf.removeAll(keepingCapacity: true)
                if buf.capacity < len { buf.reserveCapacity(len) }
            } else {
                buf = [UInt8]()
                buf.reserveCapacity(max(len, 65536 - 32))
            }
            buf.append(contentsOf: UnsafeBufferPointer(start: ptr, count: len))
            segments.append((start, buf))
            headOffset = 0
            return
        }
        let lastIdx = segments.count - 1
        let lastEnd = segments[lastIdx].offset + UInt64(segments[lastIdx].bytes.count)
        if start == lastEnd {
            segments[lastIdx].bytes.append(contentsOf: UnsafeBufferPointer(start: ptr, count: len))
            return
        }
        if start > lastEnd {
            segments.append((start, Array(UnsafeBufferPointer(start: ptr, count: len))))
            return
        }
        // 乱序/重叠路径回退通用合并逻辑（先收紧 headOffset 保持 segments[0].offset == readOffset）。
        compactHeadIfNeeded(force: true)
        insert(offset: start, bytes: Array(UnsafeBufferPointer(start: ptr, count: len)))
    }

    private mutating func compactHeadIfNeeded(force: Bool = false) {
        guard headOffset > 0, !segments.isEmpty else { return }
        if force || (headOffset >= 65536 && headOffset * 2 >= segments[0].bytes.count) {
            segments[0].bytes.removeFirst(headOffset)
            segments[0].offset += UInt64(headOffset)
            headOffset = 0
        }
    }

    mutating func insert(offset: UInt64, bytes: [UInt8]) {
        guard !bytes.isEmpty else { return }
        var start = offset
        var payload = bytes
        if start < readOffset {
            let skip = Int(readOffset - start)
            if skip >= payload.count { return }
            payload = Array(payload.dropFirst(skip))
            start = readOffset
        }
        // 高频顺序路径 O(1) 均摊追加，避免每包 O(N) 整段重分配拷贝。
        if let last = segments.last {
            let lastEnd = last.offset + UInt64(last.bytes.count)
            if start == lastEnd {
                segments[segments.count - 1].bytes.append(contentsOf: payload)
                return
            }
            if start > lastEnd {
                segments.append((start, payload))
                return
            }
        }
        compactHeadIfNeeded(force: true)
        var result: [(offset: UInt64, bytes: [UInt8])] = []
        var placed = false
        for segment in segments {
            let segmentEnd = segment.offset + UInt64(segment.bytes.count)
            let end = start + UInt64(payload.count)
            if segmentEnd < start {
                result.append(segment)
            } else if end < segment.offset {
                if !placed { result.append((start, payload)); placed = true }
                result.append(segment)
            } else {
                let lower = min(start, segment.offset)
                let upper = max(end, segmentEnd)
                var merged = [UInt8](repeating: 0, count: Int(upper - lower))
                merged.replaceSubrange(Int(segment.offset - lower)..<Int(segmentEnd - lower),
                                       with: segment.bytes)
                merged.replaceSubrange(Int(start - lower)..<Int(end - lower),
                                       with: payload)
                start = lower
                payload = merged
            }
        }
        if !placed { result.append((start, payload)) }
        segments = result
    }

    mutating func finish(offset: UInt64) {
        finOffset = offset
    }

    mutating func read(maximumLength: Int) -> Data {
        guard maximumLength > 0, let first = segments.first,
              first.offset + UInt64(headOffset) == readOffset,
              headOffset < first.bytes.count else {
            return Data()
        }
        let available = first.bytes.count - headOffset
        let count = min(maximumLength, available)
        let chunk: Data = first.bytes.withUnsafeBufferPointer { buf in
            guard let base = buf.baseAddress else { return Data() }
            return Data(bytes: base.advanced(by: headOffset), count: count)
        }
        if count == available {
            var finished = segments.removeFirst().bytes
            headOffset = 0
            if finished.capacity > spareSegment.capacity && finished.capacity <= 1024 * 1024 {
                finished.removeAll(keepingCapacity: true)
                spareSegment = finished
            }
        } else {
            headOffset += count
            compactHeadIfNeeded(force: false)
        }
        readOffset += UInt64(count)
        return chunk
    }
}

/// QUIC 流的状态。Connection 在内部队列上访问，SwiftQUICStream 只是句柄。
final class QUICStreamState: @unchecked Sendable {
    struct PendingReceive {
        let completion: (Data?, Bool, Error?) -> Void
        let maximumLength: Int
    }

    let id: UInt64
    var sendData: [UInt8] = []
    /// sendData 中第一个仍然有效的字节下标。已确认前缀只推进它，不搬运内存。
    var sendDataStart: Int = 0
    /// sendData[sendDataStart] 对应的流偏移。
    var sendBaseOffset: UInt64 = 0
    var sentOffset: UInt64 = 0
    var sendEndOffset: UInt64 { sendBaseOffset + UInt64(sendData.count - sendDataStart) }
    var acked = QUICRangeSet()
    var retransmit: [Range<UInt64>] = []
    var retransmitHead: Int = 0
    var hasRetransmit: Bool { retransmitHead < retransmit.count }

    func popRetransmitHead() {
        retransmitHead += 1
        if retransmitHead == retransmit.count {
            retransmit.removeAll(keepingCapacity: true)
            retransmitHead = 0
        } else if retransmitHead >= 64 && retransmitHead * 2 >= retransmit.count {
            retransmit.removeFirst(retransmitHead)
            retransmitHead = 0
        }
    }
    var finQueued = false
    var finSent = false
    var finAcked = false
    var maxStreamData: UInt64 = 0
    var streamDataBlockedSentAt: UInt64?
    var sendStopped = false
    var cancelled = false
    /// 流类型是单向流（只有发起方可以发送）。
    let unidirectional: Bool
    /// 对端发起的流：只有对端可以发送（单向流时）。
    let peerInitiated: Bool
    /// 已经回收过 MAX_STREAMS 配额。
    var peerClosed = false

    /// 本端能否在这个流上发送。
    var canSend: Bool { !(unidirectional && peerInitiated) }
    /// 本端能否在这个流上接收。
    var canReceive: Bool { !(unidirectional && !peerInitiated) }

    var receiveBuffer = QUICReceiveBuffer()
    var recvLimit: UInt64 = 0
    var maxReceivedOffset: UInt64 = 0
    var resetFinalSize: UInt64? = nil
    var pendingReceive: PendingReceive?
    var failure: Error?
    var onFailure: ((Error) -> Void)?

    init(id: UInt64, unidirectional: Bool = false,
         peerInitiated: Bool = false) {
        self.id = id
        self.unidirectional = unidirectional
        self.peerInitiated = peerInitiated
    }
}
