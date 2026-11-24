import CryptoKit
import Foundation

/// mihomo 的 TLSMirror 客户端（VMess 的 `tlsmirror-opts`）。
///
/// 协议依据：`github.com/metacubex/mihomo@v1.19.34`
///   - `transport/tlsmirror/client.go`（`Dial`：载体 TLS + hidden 记录层）
///   - `transport/tlsmirror/mirror.go`（记录镜像：按 TLS record 转发 + 插入）
///   - `transport/tlsmirror/crypto.go`（HKDF-SHA256 派生 + XOR-nonce AES-128-GCM）
///   - `transport/tlsmirror/conn.go`（hidden 流的读写/记录封装）
///   - `transport/tlsmirror/record.go`（TLS record 头解析）
///   - `transport/tlsmirror/padding.go`（transport-layer-padding）
///   - `listener/config/vmess.go` 的 `TLSMirrorConfig`、
///     `listener/sing_vmess/server.go` 的 tlsmirror 分支、
///     `adapter/outbound/tlsmirror.go` 的 `TLSMirrorOptions`、
///     docs/config.yaml 的 tlsmirror 示例。
///
/// TLSMirror 不是一条独立的隧道，而是「真 TLS 载体的记录层镜像 + 藏在里面的
/// 加密记录流」：
///
///   1. 客户端与一个**真实 TLS 服务端**（mihomo listener 的
///      `tlsmirror-config.dest`）完成一次真正的 TLS 1.3 握手：这条连接上的
///      record 被原样发给 tlsmirror 服务端，服务端再把它们转发给 dest。所以
///      证书、key share、Finished 全部是真握手，握手记录逐字节可见。
///   2. tlsmirror 服务端对每条客户端 TLS record 尝试用主密钥解密：能解开的是
///      hidden 记录，服务端自己消费掉、**不转发**给 dest；解不开的是载体
///      TLS 的真实记录，原样转发给 dest。服务端 -> 客户端方向同理：dest 的
///      真实记录转发给客户端载体的 TLS 栈，服务端插入的 hidden 记录被客户端
///      拦截解密、不进载体 TLS 栈。
///   3. hidden 流：AES-128-GCM（key/nonce-mask 由
///      HKDF-SHA256(primaryKey || clientRandom || serverRandom, tag) 派生，
///      tag 用 `:c2s` / `:s2c` 分方向），8 字节计数器经 XOR 拼进 12 字节 GCM
///      nonce；密文装进 TLS applicationData record（type 23），记录头里的
///      version 用载体协商出的版本。
///   4. 因此本实现需要一个「能给出/注入载体 TLS record」的 TLS 栈：这里用
///      BoringTLS（memory BIO）在 swiftside 完成真 TLS 1.3 握手，字节流经过
///      本文件的记录镜像层（`TLSMirrorStream`）搬到正常 TCP 上。
///
/// 只支持 TLS 1.3 载体：mihomo 的 TLS 1.2 载体要靠
/// `explicit-nonce-ciphersuites`（把 8 字节显式 nonce 塞进记录头）才能在客户端
/// 不发送应用数据时判定 hidden 层就绪，那条路径本实现未接线；协商到 TLS 1.2
/// 时明确失败而不是按 1.3 继续（记录/nonce 语义不同，会静默出错）。
///
/// 未实现、注册期明确拒绝（不静默忽略）的 mihomo 选项：
///   - `explicit-nonce-ciphersuites`（TLS 1.2 载体专用）
///   - `connection-enrolment`（要做一条经代理自身出口的 HTTP/2 控制连接）
///   - `sequence-watermarking-enabled`（XChaCha20 序列水印）
///   - `embedded-traffic-generator`（载体上的伪装 HTTP 流量）
///
/// 载体 TLS 的通用修饰器（mTLS / ECH / 证书 pinning / name-cert-verify）走
/// 与普通 TLS 相同的 BoringTLS 配置，因此可以和 tlsmirror 叠加；REALITY /
/// ShadowTLS / Restls / JLS 是另一种「外层 TLS 安全模式」，互斥。

// MARK: - 选项解析（mihomo `tlsmirror-opts`）

/// TLSMirror 客户端配置（字段与 mihomo `adapter/outbound.TLSMirrorOptions` 对齐）。
struct TLSMirrorClientOptions: Sendable, Equatable {
    /// 32 字节主密钥（`primary-key` 的 base64 解码结果）。
    let primaryKey: Data
    let primaryKeyText: String
    /// `defer-instance-derived-write-time`：首次 hidden 写入前的延迟。
    let deferBaseNanoseconds: UInt64
    let deferUniformRandomMultiplierNanoseconds: UInt64
    /// `transport-layer-padding.enabled`：hidden 明文尾部加 4 字节长度。
    let transportLayerPadding: Bool

    struct Parsed {
        /// 不是 TLSMirror 节点时为 nil。
        let options: TLSMirrorClientOptions?
        /// 非 nil = 该节点的 tlsmirror-opts 必须拒绝（注册与建连阶段都用）。
        let error: String?
    }

    /// 从节点配置解析。没有 `tlsmirror-opts`（或为空）返回 nil 配置、无错误。
    static func parse(config: [String: String],
                      maps: [String: [String: String]]) -> Parsed {
        guard let opts = maps["tlsmirror-opts"], !opts.isEmpty else {
            if config.bool("tlsmirror") {
                // mihomo 的开关是 tlsmirror-opts 的 primary-key；平铺布尔没有
                // 语义，静默忽略会让节点按普通 TLS 连接。
                return Parsed(options: nil, error:
                    "tlsmirror 是平铺开关，不支持；请用 tlsmirror-opts（primary-key 等）")
            }
            return Parsed(options: nil, error: nil)
        }

        let allowed: Set<String> = [
            "primary-key",
            "explicit-nonce-ciphersuites",
            "defer-instance-derived-write-time.base-nanoseconds",
            "defer-instance-derived-write-time.uniform-random-multiplier-nanoseconds",
            "transport-layer-padding.enabled",
            "connection-enrolment.primary-ingress-outbound",
            "connection-enrolment.primary-egress-outbound",
            "sequence-watermarking-enabled",
        ]
        // 这些字段在 mihomo 里是嵌套 map：ProfileYAML 会把「父 map 的 key」也
        // 拍成空字符串留在 maps 里（`transport-layer-padding: ""` 与
        // `transport-layer-padding.enabled: "true"` 同时存在），这里的容器 key
        // 只用来承载子字段，本身不算未知字段；但写成标量（非空）就是配置错误。
        let containerKeys: Set<String> = [
            "transport-layer-padding",
            "defer-instance-derived-write-time",
            "connection-enrolment",
            "embedded-traffic-generator",
        ]
        if let unknown = opts.keys.first(where: { key in
            if containerKeys.contains(key) { return false }
            // embedded-traffic-generator 是 map 列表；Profile 的 maps 装不下
            // 数组，这里按前缀识别，后面统一拒绝。
            if key.hasPrefix("embedded-traffic-generator.") { return false }
            return !allowed.contains(key)
        }) {
            return Parsed(options: nil, error:
                "tlsmirror-opts 不支持字段「\(unknown)」")
        }
        for container in containerKeys {
            guard let value = opts[container], !value.isEmpty else { continue }
            return Parsed(options: nil, error:
                "tlsmirror-opts.\(container) 必须是嵌套 map（收到标量「\(value)」）")
        }

        let primaryKeyText = (opts["primary-key"] ?? "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        guard !primaryKeyText.isEmpty else {
            return Parsed(options: nil, error: "需要 primary-key（32 字节主密钥的 base64）")
        }
        guard let keyData = Data(base64Encoded: primaryKeyText), keyData.count == 32 else {
            return Parsed(options: nil, error:
                "primary-key 必须是标准 base64 且解码为 32 字节（mihomo 同语义）")
        }

        if let raw = opts["explicit-nonce-ciphersuites"],
           !raw.trimmingCharacters(in: .whitespaces).isEmpty {
            return Parsed(options: nil, error:
                "explicit-nonce-ciphersuites 未实现（只用于 TLS 1.2 载体；"
                + "本实现要求 TLS 1.3 载体）")
        }
        // mihomo 的 ConnectionEnrolment 是指针：块出现就启用。这里只要看到
        // 容器或任一子字段就明确拒绝，不能静默忽略后按普通 tlsmirror 连接。
        if opts.keys.contains(where: { $0 == "connection-enrolment"
            || $0.hasPrefix("connection-enrolment.") }) {
            return Parsed(options: nil, error:
                "connection-enrolment 未实现（v2ray 兼容的连接登记需要一条经代理"
                + "自身出口的 HTTP/2 控制连接，本客户端没有这条出站链）")
        }
        if let raw = opts["sequence-watermarking-enabled"],
           ["true", "1", "yes"].contains(raw.lowercased()) {
            return Parsed(options: nil, error:
                "sequence-watermarking-enabled 未实现（XChaCha20 序列水印）")
        }
        if opts.keys.contains(where: { $0.hasPrefix("embedded-traffic-generator") }) {
            return Parsed(options: nil, error:
                "embedded-traffic-generator 未实现（载体上的伪装 HTTP 流量）")
        }

        let deferBase = parseUInt64(
            opts["defer-instance-derived-write-time.base-nanoseconds"])
        guard let deferBase else {
            return Parsed(options: nil, error:
                "defer-instance-derived-write-time.base-nanoseconds 不是合法的"
                + "无符号整数（纳秒）")
        }
        let deferUniform = parseUInt64(
            opts["defer-instance-derived-write-time.uniform-random-multiplier-nanoseconds"])
        guard let deferUniform else {
            return Parsed(options: nil, error:
                "defer-instance-derived-write-time.uniform-random-multiplier-"
                + "nanoseconds 不是合法的无符号整数（纳秒）")
        }
        let padding = ["true", "1", "yes"].contains(
            (opts["transport-layer-padding.enabled"] ?? "").lowercased())

        return Parsed(options: TLSMirrorClientOptions(
            primaryKey: keyData,
            primaryKeyText: primaryKeyText,
            deferBaseNanoseconds: deferBase,
            deferUniformRandomMultiplierNanoseconds: deferUniform,
            transportLayerPadding: padding), error: nil)
    }

    private static func parseUInt64(_ text: String?) -> UInt64? {
        let trimmed = (text ?? "").trimmingCharacters(in: .whitespaces)
        if trimmed.isEmpty { return 0 }
        return UInt64(trimmed)
    }
}

// MARK: - hidden 层的密码学

/// TLSMirror hidden 层的密钥（一个方向的加密或解密）。
///
/// 与 mihomo `transport/tlsmirror/crypto.go` 逐字节对齐：
///   combined = primaryKey(32) || clientRandom(32) || serverRandom(32)
///   key      = HKDF-SHA256-Expand(PRK=combined, info=
///              "v2ray-sp76YMKM-EkGrFUNL-rTJRJMkU:tlsmirror-encryption"+tag)[:16]
///   nonceMask= HKDF-SHA256-Expand(PRK=combined, info=
///              "v2ray-sp76YMKM-EkGrFUNL-rTJRJMkU:tlsmirror-noncemask"+tag)[:12]
///
/// 注意 Go 侧直接对 combined 做 hkdf.Expand（没有 Extract），CryptoKit 的
/// `expand(pseudoRandomKey:)` 正是只做 Expand，所以 PRK 就是 combined。
enum TLSMirrorCrypto {
    static let encryptionInfo = "v2ray-sp76YMKM-EkGrFUNL-rTJRJMkU:tlsmirror-encryption"
    static let nonceMaskInfo = "v2ray-sp76YMKM-EkGrFUNL-rTJRJMkU:tlsmirror-noncemask"

    static func deriveKeyMaterial(primaryKey: Data,
                                  clientRandom: [UInt8],
                                  serverRandom: [UInt8],
                                  tag: String) -> (key: Data, nonceMask: Data)? {
        guard primaryKey.count == 32, clientRandom.count == 32, serverRandom.count == 32 else {
            return nil
        }
        var combined = Data(primaryKey)
        combined.append(contentsOf: clientRandom)
        combined.append(contentsOf: serverRandom)
        let prk = SymmetricKey(data: combined)
        let key = derive(prk: prk, info: encryptionInfo + tag, count: 16)
        let mask = derive(prk: prk, info: nonceMaskInfo + tag, count: 12)
        return (key, mask)
    }

    private static func derive(prk: SymmetricKey, info: String, count: Int) -> Data {
        let okm = HKDF<SHA256>.expand(pseudoRandomKey: prk,
                                      info: Data(info.utf8),
                                      outputByteCount: count)
        return okm.withUnsafeBytes { Data($0) }
    }
}

/// 与 Go `nonceGenerator` / `explicitNonceGenerator` 一致的 8 字节计数器。
///
/// `nonceGenerator`（AEAD nonce）从 0xff..ff 开始、**从低位（数组首字节）**
/// 进位，第一次 Next 得到全 0；`explicitNonceGenerator` 从 0 开始、从数组
/// 末尾进位。两种都按 Go 的字节数组语义实现，不按整数语义。
struct TLSMirrorNonceCounter {
    private var next: [UInt8]
    private let fromTail: Bool

    private init(next: [UInt8], fromTail: Bool) {
        self.next = next
        self.fromTail = fromTail
    }

    /// Go `newNonceGenerator`：从 0xff..ff 开始，Next 后第一次为全 0。
    static func aead() -> TLSMirrorNonceCounter {
        TLSMirrorNonceCounter(next: [UInt8](repeating: 0xff, count: 8), fromTail: false)
    }

    /// Go `newExplicitNonceGenerator`：从 0 开始，从数组末尾进位。
    static func explicit() -> TLSMirrorNonceCounter {
        TLSMirrorNonceCounter(next: [UInt8](repeating: 0, count: 8), fromTail: true)
    }

    mutating func nextBytes() -> Data {
        if fromTail {
            var i = next.count - 1
            while i >= 0 {
                next[i] = next[i] &+ 1
                if next[i] != 0 { break }
                i -= 1
            }
        } else {
            var i = 0
            while i < next.count {
                next[i] = next[i] &+ 1
                if next[i] != 0 { break }
                i += 1
            }
        }
        return Data(next)
    }
}

/// mihomo `xorNonceAEAD`：AES-128-GCM，nonce = nonceMask，其中
/// nonceMask[4..<12] 与 8 字节计数器异或。Go 侧 Seal/Open 都复制一份 mask 再
/// 异或，所以这里不动 mask。
struct TLSMirrorAEAD {
    let key: SymmetricKey
    let nonceMask: [UInt8]

    init?(key: Data, nonceMask: Data) {
        guard key.count == 16, nonceMask.count == 12 else { return nil }
        self.key = SymmetricKey(data: key)
        self.nonceMask = [UInt8](nonceMask)
    }

    /// 8 字节计数器 -> 完整 12 字节 nonce。
    private func nonce(_ counter: Data) -> AES.GCM.Nonce? {
        var mask = nonceMask
        let bytes = [UInt8](counter)
        guard bytes.count == 8 else { return nil }
        for i in 0..<8 { mask[4 + i] ^= bytes[i] }
        return try? AES.GCM.Nonce(data: Data(mask))
    }

    func seal(_ plaintext: Data, counter: Data) -> Data? {
        guard let nonce = nonce(counter),
              let box = try? AES.GCM.seal(plaintext, using: key, nonce: nonce) else {
            return nil
        }
        return box.ciphertext + box.tag
    }

    func open(_ ciphertext: Data, counter: Data) -> Data? {
        guard ciphertext.count >= 16, let nonce = nonce(counter) else { return nil }
        let body = ciphertext.prefix(ciphertext.count - 16)
        let tag = ciphertext.suffix(16)
        guard let box = try? AES.GCM.SealedBox(nonce: nonce,
                                               ciphertext: body,
                                               tag: tag),
              let plain = try? AES.GCM.open(box, using: key) else {
            return nil
        }
        return plain
    }
}

/// hidden 写方向的加密器（与 Go `encryptor` 一致：每条记录取下一个 nonce）。
struct TLSMirrorEncryptor {
    private let aead: TLSMirrorAEAD
    private var counter = TLSMirrorNonceCounter.aead()

    init?(key: Data, nonceMask: Data) {
        guard let aead = TLSMirrorAEAD(key: key, nonceMask: nonceMask) else { return nil }
        self.aead = aead
    }

    mutating func seal(_ plaintext: Data) -> Data? {
        aead.seal(plaintext, counter: counter.nextBytes())
    }
}

/// hidden 读方向的解密器（与 Go `decryptor` 一致）。
///
/// 关键语义：只有成功解开一条记录才消耗 nonce；解密失败时把 nonce 留到下一次
/// 记录重试。载体 TLS 的真实记录会和 hidden 记录交错在同一条流里，失败重试
/// 正是 mihomo 能跳过这些真实记录的原因。
struct TLSMirrorDecryptor {
    /// `xorNonceAEAD.NonceSize()` 恒为 8（Go 侧）。
    static let nonceSize = 8
    private let aead: TLSMirrorAEAD
    private var counter = TLSMirrorNonceCounter.aead()
    private var pendingNonce: Data?

    init?(key: Data, nonceMask: Data) {
        guard let aead = TLSMirrorAEAD(key: key, nonceMask: nonceMask) else { return nil }
        self.aead = aead
    }

    mutating func open(_ ciphertext: Data) -> Data? {
        let nonce: Data
        if let pendingNonce {
            nonce = pendingNonce
        } else {
            nonce = counter.nextBytes()
        }
        guard let plain = aead.open(ciphertext, counter: nonce) else {
            pendingNonce = nonce
            return nil
        }
        pendingNonce = nil
        return plain
    }
}

/// mihomo `packPadding` / `unpackPadding`（transport-layer-padding）。
///
/// pack 只追加 4 字节大端明文长度（mihomo 客户端固定 paddingLength=0）；
/// unpack 失败（长度字段越过数据）返回 nil，调用方丢弃这条 hidden 记录。
enum TLSMirrorPadding {
    static func pack(_ data: Data) -> Data {
        var out = data
        let length = UInt32(data.count)
        out.append(UInt8((length >> 24) & 0xff))
        out.append(UInt8((length >> 16) & 0xff))
        out.append(UInt8((length >> 8) & 0xff))
        out.append(UInt8(length & 0xff))
        return out
    }

    static func unpack(_ data: Data) -> Data? {
        guard data.count >= 4 else { return nil }
        let bytes = [UInt8](data.suffix(4))
        let payloadLength = (Int(bytes[0]) << 24) | (Int(bytes[1]) << 16)
            | (Int(bytes[2]) << 8) | Int(bytes[3])
        guard payloadLength <= data.count - 4 else { return nil }
        return data.prefix(payloadLength)
    }
}

// MARK: - 建立连接

/// BoringTLSClient 只在 TLSMirrorStream 的串行 work 队列上使用；类本身不是
/// Sendable，用一个显式包装把它带进 `@Sendable` 的建连回调。
#if BORING_TLS
final class TLSMirrorCarrierClient: @unchecked Sendable {
    let client: BoringTLSClient
    init(_ client: BoringTLSClient) { self.client = client }
}
#endif

/// TLSMirror 客户端建连入口。
///
/// 完成后返回的 `ProxyStream` 上跑的是 hidden 加密流（mihomo `tlsmirror.Conn`
/// 的等价物）。VMess/ws/grpc 等上层协议直接写在它上面。
enum TLSMirrorClient {
    /// - Parameters:
    ///   - server/port：tlsmirror 服务端地址（mihomo vmess inbound）。
    ///   - tls：载体 TLS 参数（SNI/ALPN/skip-verify/mTLS/ECH/pinning/
    ///     name-cert-verify 都在这里生效；ALPN 由调用方按 transport 决定）。
    ///   - options：`tlsmirror-opts` 解析结果（primary-key 等）。
    static func connect(server: String, port: UInt16,
                        tls: ProxyTLS, options: TLSMirrorClientOptions,
                        queue: DispatchQueue,
                        completion: @escaping @Sendable
                        (Result<ProxyStream, Error>) -> Void) {
#if BORING_TLS
        let client: BoringTLSClient
        do {
            client = try BoringTLSClient(options: tls.boringOptions())
        } catch {
            let ns = error as NSError
            let message = "tlsmirror 载体 TLS 配置无效：\(ns.localizedDescription)"
            if BoringTLSIsConfigurationError(ns) {
                completion(.failure(DialerError.badConfig(message)))
            } else {
                completion(.failure(DialerError.transport(message)))
            }
            return
        }
        // 载体 TLS 必须是裸 TCP：BoringTLS 在内存 BIO 上跑握手，记录字节由
        // TLSMirrorStream 镜像到这条 TCP 上。
        let carrier = TLSMirrorCarrierClient(client)
        ProxyTransport.connect(server: server, port: port, tls: nil,
                               queue: queue) { result in
            switch result {
            case .failure(let error):
                completion(.failure(error))
            case .success(let conn):
                let base = NWConnectionStream(conn)
                let stream = TLSMirrorStream(base: base,
                                             client: carrier,
                                             options: options, queue: queue)
                stream.start { startResult in
                    switch startResult {
                    case .failure(let error):
                        completion(.failure(error))
                    case .success:
                        completion(.success(stream))
                    }
                }
            }
        }
#else
        // 这个构建没编 BoringTLS（多数自检脚本按最小源清单编译）。TLSMirror
        // 的载体必须是能镜像记录的真 TLS 栈，不能静默退回系统 TLS。
        completion(.failure(DialerError.badConfig(
            "该构建未启用 BoringTLS，无法使用 tlsmirror-opts")))
#endif
    }
}

#if BORING_TLS

// MARK: - hidden 流 + 记录镜像

/// 一条 TLSMirror 连接：载体 TLS 握手 + TLS record 镜像 + hidden 加密流。
///
/// 线程模型：所有状态都在内部串行 `work` 队列上；`ProxyStream` 的调用可从
/// 任意线程进来，完成回调投递到建连时传入的 `queue`。
final class TLSMirrorStream: ProxyStream, @unchecked Sendable {
    private static let handshakeTimeout: TimeInterval = 12
    /// mihomo `maxTLSRecordPayload`。
    private static let maxTLSRecordPayload = 16384
    /// GCM tag。
    private static let aeadOverhead = 16

    private enum InboundOutcome {
        /// 不是 hidden 记录：原样喂给载体 TLS。
        case carrier
        /// 是 hidden 记录：已消费，不喂给载体 TLS。
        case hidden(Data?)
    }

    private let base: ProxyStream
    private let client: BoringTLSClient
    private let options: TLSMirrorClientOptions
    private let queue: DispatchQueue
    private let work = DispatchQueue(label: "sdp.tlsmirror", qos: .userInitiated)

    private let failureLock = NSLock()
    private var failureHandler: ((Error) -> Void)?

    var onFailure: ((Error) -> Void)? {
        get {
            failureLock.lock()
            defer { failureLock.unlock() }
            return failureHandler
        }
        set {
            failureLock.lock()
            failureHandler = newValue
            failureLock.unlock()
        }
    }

    // 以下状态只在 work 队列上访问。
    private var inbound = Data()
    private var carrierOutCarry = Data()
    private var clientRandom: [UInt8]?
    private var serverRandom: [UInt8]?
    private var recordVersion: [UInt8] = [0x03, 0x03]
    private var encryptor: TLSMirrorEncryptor?
    private var decryptor: TLSMirrorDecryptor?
    private var carrierDone = false
    private var hiddenReady = false
    private var peerEOF = false
    private var cancelled = false
    private var failure: Error?
    private var failureReported = false
    private var readLoopRunning = false

    private struct OutItem {
        let data: Data
        let completion: ((Error?) -> Void)?
    }
    private var outQueue: [OutItem] = []
    private var outSending = false

    private var hiddenBuffer = Data()
    private var pendingRead: ((Data?, Bool, Error?) -> Void)?
    private var pendingReadMax = 0

    private var pendingWrites: [(Data, (Error?) -> Void)] = []
    private var firstWriteScheduled = false
    private var firstWriteDone = false

    private var startCompletion: ((Result<Void, Error>) -> Void)?

    init(base: ProxyStream, client: TLSMirrorCarrierClient,
         options: TLSMirrorClientOptions, queue: DispatchQueue) {
        self.base = base
        self.client = client.client
        self.options = options
        self.queue = queue
        base.onFailure = { [weak self] error in
            self?.work.async { self?.fail(DialerError.transport(
                "tlsmirror 底层连接失败：\(error.localizedDescription)")) }
        }
    }

    // MARK: - 启动

    func start(completion: @escaping (Result<Void, Error>) -> Void) {
        work.async {
            self.startCompletion = completion
            self.work.asyncAfter(deadline: .now() + Self.handshakeTimeout) { [weak self] in
                guard let self, !self.carrierDone, !self.cancelled,
                      self.failure == nil else { return }
                self.fail(DialerError.transport(
                    "tlsmirror 载体 TLS 握手超时（\(Int(Self.handshakeTimeout))s）"))
            }
            self.pumpRead()
            self.pumpCarrier()
        }
    }

    // MARK: - ProxyStream

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        work.async {
            if let failure = self.failure { self.deliver(completion, failure); return }
            if self.cancelled {
                self.deliver(completion, DialerError.transport("tlsmirror 流已取消"))
                return
            }
            guard !data.isEmpty else { self.deliver(completion, nil); return }
            self.pendingWrites.append((data, completion))
            self.pumpWrites()
        }
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        work.async {
            if let failure = self.failure {
                self.deliverRead(completion, nil, false, failure)
                return
            }
            if !self.hiddenBuffer.isEmpty {
                let n = min(maximumLength, self.hiddenBuffer.count)
                let chunk = Data(self.hiddenBuffer.prefix(n))
                self.hiddenBuffer.removeFirst(n)
                self.deliverRead(completion, chunk, false, nil)
                return
            }
            if self.cancelled {
                self.deliverRead(completion, nil, false,
                                 DialerError.transport("tlsmirror 流已取消"))
                return
            }
            if self.peerEOF {
                self.deliverRead(completion, nil, true, nil)
                return
            }
            self.pendingRead = completion
            self.pendingReadMax = maximumLength
        }
    }

    func finishSend() {
        // TLSMirror 协议没有半关闭语义（mihomo 的 tlsmirror.Conn 也没有
        // CloseWrite：hidden 记录里没有 FIN，服务端只能靠整条连接关闭感知
        // EOF）。这里不发送任何东西，读侧继续可用；整条连接由 cancel() 关闭。
    }

    func cancel() {
        work.async {
            guard !self.cancelled else { return }
            self.cancelled = true
            self.base.cancel()
            self.flushPending(error: DialerError.transport("tlsmirror 流已取消"))
        }
    }

    // MARK: - 载体 TLS 驱动

    private func pumpCarrier() {
        guard !carrierDone, failure == nil, !cancelled else { return }
        var error: NSError?
        let status = client.handshake(&error)
        drainCarrierOutput()
        switch status {
        case .OK:
            completeCarrierHandshake()
        case .wantRead:
            // 读循环持续在跑，收到服务端记录后 feedInput + 再次 pump。
            break
        case .wantWrite:
            // 输出已经进发送队列；下一轮继续推进状态机。
            work.async { [weak self] in self?.pumpCarrier() }
        case .closed:
            fail(DialerError.transport("tlsmirror 载体 TLS 握手时对端关闭连接"))
        case .error:
            fail(mapTLSPhaseError(error, phase: "tlsmirror 载体 TLS 握手"))
        @unknown default:
            fail(DialerError.transport("tlsmirror 载体 TLS 握手状态未知"))
        }
    }

    private func completeCarrierHandshake() {
        guard !carrierDone else { return }
        carrierDone = true
        // mihomo 的 TLS 1.2 载体依赖 explicit-nonce 才能判定 hidden 层就绪；
        // 本实现没有接线那条路径，必须明确失败，不能按 1.3 的 nonce 语义继续。
        if client.negotiatedVersion != "TLSv1.3" {
            fail(DialerError.transport(
                "tlsmirror 需要 TLS 1.3 载体（协商到 \(client.negotiatedVersion ?? "未知")）；"
                + "TLS 1.2 载体需要 explicit-nonce-ciphersuites，未实现"))
            return
        }
        guard let clientRandom, let serverRandom else {
            fail(DialerError.transport(
                "tlsmirror 没有从载体握手中取到 client/server random"))
            return
        }
        guard let enc = TLSMirrorCrypto.deriveKeyMaterial(
            primaryKey: options.primaryKey, clientRandom: clientRandom,
            serverRandom: serverRandom, tag: ":c2s"),
              let dec = TLSMirrorCrypto.deriveKeyMaterial(
            primaryKey: options.primaryKey, clientRandom: clientRandom,
            serverRandom: serverRandom, tag: ":s2c"),
              let encryptor = TLSMirrorEncryptor(key: enc.key, nonceMask: enc.nonceMask),
              let decryptor = TLSMirrorDecryptor(key: dec.key, nonceMask: dec.nonceMask) else {
            fail(DialerError.transport("tlsmirror hidden 层密钥派生失败"))
            return
        }
        self.encryptor = encryptor
        self.decryptor = decryptor
        hiddenReady = true
        let completion = startCompletion
        startCompletion = nil
        if let completion {
            queue.async { completion(.success(())) }
        }
        pumpWrites()
    }

    /// 把 BoringTLS 产出的载体记录按 record 切开发送；CH 里取 clientRandom。
    private func drainCarrierOutput() {
        while let out = client.takeOutput(), !out.isEmpty {
            carrierOutCarry.append(out)
            while let record = nextCompleteRecord(&carrierOutCarry) {
                processCarrierOutboundRecord(record)
            }
        }
    }

    private func processCarrierOutboundRecord(_ record: Data) {
        let bytes = [UInt8](record)
        guard bytes.count >= 5 else { return }
        let type = bytes[0]
        let fragment = Array(bytes[5...])
        if clientRandom == nil {
            guard type == 22, let random = parseClientRandom(fragment) else {
                fail(DialerError.transport(
                    "tlsmirror 载体 TLS 的第一条记录不是 ClientHello"))
                return
            }
            clientRandom = random
        }
        outQueue.append(OutItem(data: record, completion: nil))
        pumpWriter()
    }

    // MARK: - 载体入站记录

    private func pumpRead() {
        guard !cancelled, failure == nil, !peerEOF, !readLoopRunning else { return }
        readLoopRunning = true
        base.receive(maximumLength: 65536) { [weak self] data, isDone, error in
            guard let self else { return }
            self.work.async {
                self.readLoopRunning = false
                self.handleBaseReceive(data, isDone: isDone, error: error)
            }
        }
    }

    private func handleBaseReceive(_ data: Data?, isDone: Bool, error: Error?) {
        guard !cancelled, failure == nil else { return }
        if let error {
            fail(DialerError.transport(
                "tlsmirror 底层读失败：\(error.localizedDescription)"))
            return
        }
        if let data, !data.isEmpty {
            inbound.append(data)
            processInboundRecords()
            if failure != nil || cancelled { return }
        }
        if isDone {
            handlePeerEOF()
        } else {
            pumpRead()
        }
    }

    private func processInboundRecords() {
        while failure == nil, !cancelled {
            guard inbound.count >= 5 else { return }
            let header = [UInt8](inbound.prefix(5))
            let length = Int(header[3]) << 8 | Int(header[4])
            if length > Self.maxTLSRecordPayload {
                fail(DialerError.transport("tlsmirror：收到超长 TLS 记录"))
                return
            }
            let total = 5 + length
            guard inbound.count >= total else { return }
            let record = Data(inbound.prefix(total))
            inbound.removeFirst(total)
            processInboundRecord(record)
        }
    }

    private func processInboundRecord(_ record: Data) {
        let bytes = [UInt8](record)
        guard bytes.count >= 5 else { return }
        let type = bytes[0]
        let version = [bytes[1], bytes[2]]
        let fragment = Array(bytes[5...])

        if type == 22 {
            if serverRandom == nil, let random = parseServerHelloRandom(fragment) {
                serverRandom = random
            }
            feedCarrier(record)
            return
        }

        if type == 23 {
            // mihomo：hidden 层用「第一条 applicationData 记录的 version」
            // 作为插入记录的 record version。
            recordVersion = version
            switch takeHiddenPayload(fragment) {
            case .carrier:
                feedCarrier(record)
            case .hidden(let payload):
                if let payload, !payload.isEmpty {
                    hiddenBuffer.append(payload)
                    flushPendingRead()
                }
            }
            return
        }

        feedCarrier(record)
    }

    /// 尝试把一条 applicationData 记录解成 hidden 记录。
    ///
    /// 解密失败返回 `.carrier`（真实载体记录，继续喂给载体 TLS）；成功返回
    /// `.hidden(payload)`。padding 解包失败时 mihomo 也会丢弃该记录
    /// （`unpackPadding` 返回 nil -> drop），对应 `.hidden(nil)`。
    private func takeHiddenPayload(_ fragment: [UInt8]) -> InboundOutcome {
        guard let decryptor else { return .carrier }
        guard fragment.count >= TLSMirrorDecryptor.nonceSize else { return .carrier }
        var decryptorCopy = decryptor
        guard let plain = decryptorCopy.open(Data(fragment)) else {
            // 失败不消耗 nonce：把带 pendingNonce 的副本写回。
            self.decryptor = decryptorCopy
            return .carrier
        }
        self.decryptor = decryptorCopy
        if options.transportLayerPadding {
            guard let payload = TLSMirrorPadding.unpack(plain) else {
                return .hidden(nil)
            }
            return .hidden(payload)
        }
        return .hidden(plain)
    }

    private func feedCarrier(_ record: Data) {
        client.feedInput(record)
        if !carrierDone {
            pumpCarrier()
        }
    }

    private func handlePeerEOF() {
        if !inbound.isEmpty {
            fail(DialerError.transport("tlsmirror 对端在 TLS 记录中途关闭连接"))
            return
        }
        guard carrierDone else {
            fail(DialerError.transport("tlsmirror 对端在载体 TLS 握手完成前关闭连接"))
            return
        }
        // ProxyStream 的 isDone 是「对端不再发数据」的半关闭语义：写侧仍然
        // 可用（tlsmirror 没有独立的 FIN 记录，只能靠整条连接关闭感知 EOF），
        // 所以这里只结束读方向，写请求继续走底层 TCP。
        peerEOF = true
        flushPendingRead()
    }

    // MARK: - hidden 写

    private func pumpWrites() {
        // peerEOF 只是读方向半关闭（ProxyStream 语义），写仍然走底层 TCP。
        guard hiddenReady, failure == nil, !cancelled else { return }
        if !firstWriteScheduled {
            firstWriteScheduled = true
            let delay = firstWriteDelayNanoseconds()
            if delay > 0 {
                let nanos = UInt64(delay)
                work.asyncAfter(deadline: .now() + .nanoseconds(Int(min(nanos,
                    UInt64(Int.max)))) ) { [weak self] in
                    guard let self else { return }
                    self.firstWriteDone = true
                    self.pumpWrites()
                }
                return
            }
            firstWriteDone = true
        }
        guard firstWriteDone, !pendingWrites.isEmpty else { return }
        let batch = pendingWrites
        pendingWrites.removeAll(keepingCapacity: true)
        for (data, completion) in batch {
            emitHiddenRecords(data, completion: completion)
        }
        pumpWriter()
    }

    /// mihomo `TimeSpec.Duration()`：base + [0, uniform) 随机；这里换算成纳秒。
    private func firstWriteDelayNanoseconds() -> UInt64 {
        var delay = options.deferBaseNanoseconds
        let uniform = options.deferUniformRandomMultiplierNanoseconds
        if uniform > 0 {
            delay &+= UInt64.random(in: 0..<uniform)
        }
        return delay
    }

    private func emitHiddenRecords(_ data: Data, completion: @escaping (Error?) -> Void) {
        let paddingOverhead = options.transportLayerPadding ? 4 : 0
        let maxPlaintext = Self.maxTLSRecordPayload - Self.aeadOverhead - paddingOverhead
        guard maxPlaintext > 0, var encryptor else {
            fail(DialerError.transport("tlsmirror hidden 记录开销非法"))
            deliver(completion, DialerError.transport("tlsmirror hidden 记录开销非法"))
            return
        }
        let base = data.startIndex
        var offset = 0
        var records: [Data] = []
        while offset < data.count {
            let end = min(offset + maxPlaintext, data.count)
            var plain = Data(data[(base + offset)..<(base + end)])
            if options.transportLayerPadding {
                plain = TLSMirrorPadding.pack(plain)
            }
            guard let sealed = encryptor.seal(plain) else {
                fail(DialerError.transport("tlsmirror hidden 加密失败"))
                deliver(completion, DialerError.transport("tlsmirror hidden 加密失败"))
                return
            }
            records.append(makeRecord(type: 0x17, version: recordVersion,
                                      fragment: sealed))
            offset = end
        }
        self.encryptor = encryptor
        guard !records.isEmpty else {
            deliver(completion, nil)
            return
        }
        for (index, record) in records.enumerated() {
            outQueue.append(OutItem(
                data: record,
                completion: index == records.count - 1 ? { [weak self] error in
                    guard let self else { return }
                    self.deliver(completion, error)
                } : nil))
        }
    }

    private func makeRecord(type: UInt8, version: [UInt8], fragment: Data) -> Data {
        var record = Data(capacity: 5 + fragment.count)
        record.append(type)
        record.append(version.count >= 1 ? version[0] : 0x03)
        record.append(version.count >= 2 ? version[1] : 0x03)
        let length = UInt16(fragment.count)
        record.append(UInt8((length >> 8) & 0xff))
        record.append(UInt8(length & 0xff))
        record.append(fragment)
        return record
    }

    // MARK: - 单一 writer（保证载体/hidden 记录不交错在一半）

    private func pumpWriter() {
        guard !outSending, !outQueue.isEmpty, !cancelled else { return }
        let item = outQueue.removeFirst()
        outSending = true
        base.send(item.data) { [weak self] error in
            guard let self else { return }
            self.work.async {
                self.outSending = false
                if let error {
                    let wrapped = DialerError.transport(
                        "tlsmirror 底层写失败：\(error.localizedDescription)")
                    item.completion?(wrapped)
                    self.fail(wrapped)
                    return
                }
                item.completion?(nil)
                self.pumpWriter()
            }
        }
    }

    // MARK: - 读交付

    private func flushPendingRead() {
        guard let completion = pendingRead else { return }
        pendingRead = nil
        if !hiddenBuffer.isEmpty {
            let n = min(pendingReadMax, hiddenBuffer.count)
            let chunk = Data(hiddenBuffer.prefix(n))
            hiddenBuffer.removeFirst(n)
            deliverRead(completion, chunk, false, nil)
            return
        }
        if peerEOF {
            deliverRead(completion, nil, true, nil)
            return
        }
        if let failure {
            deliverRead(completion, nil, false, failure)
        }
    }

    // MARK: - 收尾

    private func fail(_ error: Error) {
        guard failure == nil, !cancelled else { return }
        failure = error
        base.cancel()
        if !failureReported {
            failureReported = true
            let handler = onFailure
            if let handler {
                queue.async { handler(error) }
            }
        }
        flushPending(error: error)
        let completion = startCompletion
        startCompletion = nil
        if let completion {
            queue.async { completion(.failure(error)) }
        }
    }

    private func flushPending(error: Error) {
        if let completion = pendingRead {
            pendingRead = nil
            deliverRead(completion, nil, false, error)
        }
        let writes = pendingWrites
        pendingWrites.removeAll(keepingCapacity: true)
        for (_, completion) in writes {
            deliver(completion, error)
        }
        var completions: [(Error?) -> Void] = []
        for item in outQueue {
            if let completion = item.completion { completions.append(completion) }
        }
        outQueue.removeAll(keepingCapacity: true)
        for completion in completions {
            deliver(completion, error)
        }
    }

    private func deliver(_ completion: @escaping (Error?) -> Void, _ error: Error?) {
        queue.async { completion(error) }
    }

    private func deliverRead(_ completion: @escaping (Data?, Bool, Error?) -> Void,
                             _ data: Data?, _ isDone: Bool, _ error: Error?) {
        queue.async { completion(data, isDone, error) }
    }

    private func mapTLSPhaseError(_ error: NSError?, phase: String) -> Error {
        let message = "\(phase)失败：\(error?.localizedDescription ?? "未知错误")"
        if let error, BoringTLSIsConfigurationError(error) {
            return DialerError.badConfig(message)
        }
        return DialerError.transport(message)
    }

    // MARK: - TLS record 解析

    /// 从缓冲区切出一条完整 TLS 记录（5 字节头 + fragment）。
    private func nextCompleteRecord(_ buffer: inout Data) -> Data? {
        guard buffer.count >= 5 else { return nil }
        let bytes = [UInt8](buffer.prefix(5))
        let length = Int(bytes[3]) << 8 | Int(bytes[4])
        guard length <= Self.maxTLSRecordPayload else {
            buffer.removeAll()
            return nil
        }
        guard buffer.count >= 5 + length else { return nil }
        let record = Data(buffer.prefix(5 + length))
        buffer.removeFirst(5 + length)
        return record
    }

    /// mihomo `parseClientRandom`：ClientHello 的 random 在握手消息偏移 6..<38。
    private func parseClientRandom(_ fragment: [UInt8]) -> [UInt8]? {
        guard fragment.count >= 38, fragment[0] == 1 else { return nil }
        return Array(fragment[6..<38])
    }

    /// mihomo `parseServerHello` 的 random 部分：ServerHello 的 random 同样在
    /// 偏移 6..<38（TLS 1.3 的 HelloRetryRequest 也是 type 2，但 mihomo 只解析
    /// 第一条；载体握手出现 HRR 时两边都会取到 HRR random、随后报错，不会静默
    /// 拆错——这里不额外处理，保持与上游一致）。
    private func parseServerHelloRandom(_ fragment: [UInt8]) -> [UInt8]? {
        guard fragment.count >= 41, fragment[0] == 2 else { return nil }
        return Array(fragment[6..<38])
    }
}

#endif
