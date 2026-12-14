import Dispatch
import Foundation
import Network
import Security

/// TUIC v5（QUIC）。
///
/// 线上格式（SPEC.md，实现是本仓库自己写的）：
///
///     一条 QUIC 连接（ALPN 默认 h3），认证一次：
///       单向流：[0x05][0x00][uuid 16][token 32]
///       token = TLS Keying Material Exporter(label=uuid 原始 16 字节,
///               context=原始口令, 32 字节)
///     每条 TCP：[0x05][0x01][地址] 之后就是裸 TCP 数据（双向流）
///     UDP：QUIC DATAGRAM，Packet 帧带 assoc/pkt/frag 头（见 sendUDP）
///     地址：0x00 域名（长度前缀）/ 0x01 IPv4 / 0x02 IPv6 + 端口 u16 BE
///
/// 默认走 SwiftQUIC（`ne/Proxy/SwiftQUIC`）：TLS 握手交给 BoringSSL，
/// SNI 可以独立于 server 配置，认证 token 用 BoringSSL 的 exporter。
/// 配置 `quic-stack=network` 时退回 Network.framework 的 QUIC（旧实现，
/// 用于对比与回退），它无法单独设置 SNI。
///
/// 一个 QUIC 连接被同一节点的所有连接复用。
final class TUICDialer: ProxyDialer, @unchecked Sendable {
    static var types: [String] { ["tuic"] }

    private let name: String
    private let server: String
    private let port: UInt16
    private let password: String
    private let core: (any TUICCoreHandle)?
    private let configError: String?
    private let udpOverStream: Bool
    private let udpOverStreamVersion: Int

    func resetPooledConnections() {
        guard let core else { return }
        Task { await core.resetConnection() }
    }

    init(name: String, config: [String: String],
         maps: [String: [String: String]] = [:]) {
        self.name = name
        let server = config["server"] ?? ""
        let port = UInt16(config["port"] ?? "") ?? 0
        let password = config["password"] ?? ""
        self.server = server
        self.port = port
        self.password = password

        var error: String?
        var created: (any TUICCoreHandle)?
        if server.isEmpty || port == 0 {
            error = "tuic 需要 server 与 port"
        } else if let uuid = TUICAddress.parseUUID(config["uuid"] ?? "") {
            let alpn = (config["alpn"] ?? "h3")
                .split(separator: ",")
                .map { $0.trimmingCharacters(in: .whitespaces) }
                .filter { !$0.isEmpty }
            let alpnList = alpn.isEmpty ? ["h3"] : alpn
            let skipVerify = config.bool("skip-cert-verify")
            let disableSNI = config.bool("disable-sni")
            let sni = disableSNI ? "" : (config["sni"] ?? "").trimmingCharacters(in: .whitespaces)
            let connectIP = (config["ip"] ?? "").trimmingCharacters(in: .whitespaces)
            let connectHost = connectIP.isEmpty ? server : connectIP
            let udpRelayMode = (config["udp-relay-mode"] ?? "native")
                .trimmingCharacters(in: .whitespaces).lowercased()
            let relayMode: TUICUDPRelayMode? = {
                switch udpRelayMode {
                case "", "native": return .native
                case "quic": return .quic
                default: return nil
                }
            }()
            let ccRaw = (config["congestion-controller"] ?? "")
                .trimmingCharacters(in: .whitespaces).lowercased()
            let ccKind: QUICCongestionControlKind = {
                switch ccRaw {
                case "cubic": return .cubic
                case "newreno", "new_reno", "new-reno": return .newReno
                default: return .bbr
                }
            }()
            let reduceRTT = config.bool("reduce-rtt")
            let cwndPackets = Int((config["cwnd"] ?? "").trimmingCharacters(in: .whitespaces)) ?? 0
            let heartbeatMs = Double((config["heartbeat-interval"] ?? "").trimmingCharacters(in: .whitespaces))
            let heartbeatInterval = max(1.0, (heartbeatMs ?? 10_000.0) / 1000.0)
            let stack = (config["quic-stack"] ?? "swift").lowercased()
            let ech = QUICEchOptions.parse(maps: maps)
            let clientCert = QUICClientCertificate.parse(config: config)
            let netParsed = NetOptions.parse(config: config)
            var parsedFingerprint = ""
            let rawFingerprint = (config["fingerprint"] ?? "")
                .trimmingCharacters(in: .whitespacesAndNewlines)
            if !rawFingerprint.isEmpty {
                let norm = rawFingerprint.replacingOccurrences(of: ":", with: "").lowercased()
                if norm.count == 64 && norm.allSatisfy({ $0.isHexDigit }) {
                    parsedFingerprint = norm
                } else {
                    error = "tuic fingerprint 必须是 32 字节（sha256）十六进制"
                }
            }
            if error == nil {
                if relayMode == nil {
                    error = "tuic 不支持的 udp-relay-mode=\(udpRelayMode)（只支持 native/quic）"
                } else if let echError = ech.configError {
                    error = "tuic \(echError)"
                } else if let certError = clientCert.error {
                    error = "tuic \(certError)"
                } else if let netError = netParsed.error {
                    error = "tuic 网络选项无效：\(netError)"
                } else if (ech.enabled || !parsedFingerprint.isEmpty || netParsed.options.hasOptions), stack == "network" {
                    error = "tuic quic-stack=network 不支持 ech-opts/fingerprint/网络选项；请用 quic-stack=swift"
                }
            }
            if error == nil, let relayMode {
                if stack == "network" {
                    created = TUICNetworkCore(host: connectHost, port: port, uuid: uuid,
                                              password: password, alpn: alpnList,
                                              skipVerify: skipVerify,
                                              heartbeatInterval: heartbeatInterval)
                } else if stack == "swift" {
                    created = TUICSwiftCore(host: connectHost, port: port,
                                            sniHost: disableSNI ? "" : server, sni: sni,
                                            uuid: uuid, password: password,
                                            alpn: alpnList,
                                            skipVerify: skipVerify,
                                            echConfigList: ech.configList,
                                            clientCertificate: clientCert,
                                            fingerprint: parsedFingerprint,
                                            interfaceName: netParsed.options.interfaceName,
                                            ipVersion: netParsed.options.ipVersion.rawValue,
                                            udpRelayMode: relayMode,
                                            congestionControl: ccKind,
                                            cwndPackets: cwndPackets,
                                            heartbeatInterval: heartbeatInterval,
                                            reduceRTT: reduceRTT)
                } else {
                    error = "tuic 不支持的 quic-stack=\(stack)"
                }
            }
            if error == nil, stack == "network", (disableSNI || (!sni.isEmpty && sni != server)) {
                error = "tuic quic-stack=network 不支持 disable-sni 或独立 SNI；请用 swift"
            }
        } else {
            error = "tuic 需要合法的 uuid"
        }
        // TUIC 的 UDP over stream：在 TUIC TCP 流上开一条 UOT magic 流。
        let udpOverStream = config.bool("udp-over-stream")
        let rawUOTVersion = Int((config["udp-over-stream-version"] ?? "")
            .trimmingCharacters(in: .whitespaces)) ?? 1
        let uotVersion = rawUOTVersion == 0 ? 1 : rawUOTVersion
        if udpOverStream && (uotVersion != 1 && uotVersion != 2) {
            error = "tuic udp-over-stream-version=\(rawUOTVersion) 不支持（只支持 1/2）"
        }
        if error == nil, let value = config["client-fingerprint"],
           !value.trimmingCharacters(in: .whitespaces).isEmpty {
            error = "tuic 尚未实现 client-fingerprint"
        }
        self.udpOverStream = udpOverStream
        self.udpOverStreamVersion = uotVersion
        self.core = created
        self.configError = error
    }

    func connect(host: String, port targetPort: UInt16,
                 queue: DispatchQueue,
                 completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        guard let core else {
            completion(.failure(DialerError.badConfig(configError ?? "tuic 配置无效")))
            return
        }
        guard let address = TUICAddress.encode(host: host, port: targetPort) else {
            completion(.failure(DialerError.badConfig("目标地址过长")))
            return
        }
        Task {
            do {
                let stream = try await core.openTCP(address: address, queue: queue)
                queue.async { completion(.success(stream)) }
            } catch {
                queue.async {
                    completion(.failure(DialerError.transport("tuic: \(error)")))
                }
            }
        }
    }

    /// UDP：默认走 TUIC v5 的 QUIC datagram；`udp-over-stream: true` 时
    /// 在 TUIC TCP 流上开 UOT magic host，按 sing-box UOT 帧承载。
    var supportsEndpointIndependentUDP: Bool { configError == nil && core != nil }

    func udpTransport(host: String, port: UInt16,
                      queue: DispatchQueue) -> UDPFlowTransport? {
        guard let core else { return nil }
        if udpOverStream {
            guard let magic = TUICUOT.magicAddress(version: udpOverStreamVersion),
                  let target = TUICAddress.encode(host: magic, port: 0) else {
                return nil
            }
            let semaphore = DispatchSemaphore(value: 0)
            let box = TUICStreamBox()
            Task {
                do {
                    box.stream = try await core.openTCP(address: target, queue: queue)
                } catch {
                    box.error = error
                }
                semaphore.signal()
            }
            guard semaphore.wait(timeout: .now() + 5) == .success,
                  let stream = box.stream else { return nil }
            return TUICUOTTransport(stream: stream, version: udpOverStreamVersion,
                                    initialHost: host, initialPort: port)
        }
        return TUICUDPTransport(core: core)
    }

    static func supports(config: [String: String],
                         maps: [String: [String: String]] = [:]) -> Bool {
        let server = config["server"] ?? ""
        guard !server.isEmpty,
              let port = UInt16(config["port"] ?? ""), port > 0,
              TUICAddress.parseUUID(config["uuid"] ?? "") != nil else {
            return false
        }
        // SNI 由 SwiftQUIC 的 Configuration.serverName 单独设置（IP + SNI 的
        // CDN 节点也能走原生）；只有 quic-stack=network 的旧实现不支持。
        // 未知的 quic-stack 值不在这里静默退回 Go，交给 init 报明确错误。
        let stack = (config["quic-stack"] ?? "swift").lowercased()
        if stack == "network" {
            let disableSNI = config.bool("disable-sni")
            let sni = (config["sni"] ?? "").trimmingCharacters(in: .whitespaces)
            if disableSNI || (!sni.isEmpty && sni != server) { return false }
        }
        if let value = config["client-fingerprint"],
           !value.trimmingCharacters(in: .whitespaces).isEmpty {
            return false
        }
        if NetOptions.parse(config: config).error != nil { return false }
        // ech-opts 已实现（swift 栈生效；network 栈/非法字段由 init 给出明确
        // 拒绝原因，这里返回 true 让节点注册、拨号时报错，而不是泛泛地说
        // 「该变体没有原生实现」）。
        if config.bool("udp-over-stream") {
            let raw = Int((config["udp-over-stream-version"] ?? "")
                .trimmingCharacters(in: .whitespaces)) ?? 1
            let version = raw == 0 ? 1 : raw
            if version != 1 && version != 2 { return false }
        }
        let relayMode = (config["udp-relay-mode"] ?? "native")
            .trimmingCharacters(in: .whitespaces).lowercased()
        if !relayMode.isEmpty && relayMode != "native" && relayMode != "quic" {
            return false
        }
        return true
    }
}

/// 两种 QUIC 栈共用的会话/流接口。
protocol TUICCoreHandle: TUICUDPBackend {
    /// 打开一条 TCP 流并把 TUIC Connect 帧写出去。返回的 stream 回调在
    /// 传入的 queue 上执行。
    func openTCP(address: Data, queue: DispatchQueue) async throws -> ProxyStream
    func openUDPFlow() async throws -> TUICUDPFlow
    func resetConnection() async
}

/// UDP 会话的发送/关闭后端（SwiftQUIC 与 Network.framework 共用）。
protocol TUICUDPBackend: AnyObject, Sendable {
    func sendUDP(_ payload: Data, host: String, port: UInt16,
                 assocID: UInt16) async throws
    func closeUDPFlow(assocID: UInt16) async
}

enum TUICUDPRelayMode: String, Sendable {
    case native
    case quic
}

/// TUIC v5 的 UDP 分片状态。非首片不携带地址（AtypNone=255），
/// 支持任意乱序到达（frag != 0 先到时 address 为 nil，凑齐后从 frag == 0 取地址），
/// 并带 10s TTL 与上限淘汰。
struct TUICDefragEntry {
    var total: UInt8
    var address: String?
    var parts: [UInt8: Data]
    var createdAt: Date = Date()
}

/// TUIC v5 分片重组器（SwiftQUIC 与 Network.framework 共用，同时便于单测直接覆盖）。
struct TUICDefragTable {
    static let ttl: TimeInterval = 10
    static let maxEntries = 256
    private(set) var entries: [UInt32: TUICDefragEntry] = [:]

    mutating func removeAssociation(_ assocID: UInt16) {
        entries = entries.filter { ($0.key >> 16) != UInt32(assocID) }
    }

    mutating func prune(now: Date = Date()) {
        entries = entries.filter { now.timeIntervalSince($0.value.createdAt) <= Self.ttl }
    }

    /// 喂入一条完整 TUIC v5 Packet（0x05 0x02 ...），若已凑齐则返回 (assocID, payload, address)。
    mutating func ingest(_ data: Data, now: Date = Date()) -> (assoc: UInt16, payload: Data, address: String)? {
        let b = data.startIndex
        if data.count == 2 && data[b] == 0x05 && data[b + 1] == 0x04 { return nil }
        guard data.count >= 10, data[b] == 0x05, data[b + 1] == 0x02 else { return nil }
        var offset = 2
        let assoc = UInt16(data[b + 2]) << 8 | UInt16(data[b + 3]); offset += 2
        let pkt = UInt16(data[b + 4]) << 8 | UInt16(data[b + 5]); offset += 2
        let total = data[b + 6]; offset += 1
        let frag = data[b + 7]; offset += 1
        let size = UInt16(data[b + 8]) << 8 | UInt16(data[b + 9]); offset += 2
        guard total > 0, frag < total else { return nil }

        let decodedAddress: String?
        if frag == 0 {
            guard let (host, port) = TUICAddress.decode(data, offset: &offset) else { return nil }
            decodedAddress = host.contains(":") ? "[\(host)]:\(port)" : "\(host):\(port)"
        } else {
            // 非首片：只写一个 AtypNone(255)
            guard offset < data.count, data[b + offset] == 255 else { return nil }
            offset += 1
            decodedAddress = nil
        }
        guard offset + Int(size) <= data.count else { return nil }
        let payload = Data(data[(b + offset)..<(b + offset + Int(size))])
        if total == 1 {
            guard let address = decodedAddress else { return nil }
            return (assoc, payload, address)
        }

        let key = UInt32(assoc) << 16 | UInt32(pkt)
        var entry: TUICDefragEntry
        if let existing = entries[key], existing.total == total,
           now.timeIntervalSince(existing.createdAt) <= Self.ttl {
            entry = existing
        } else {
            if !entries.isEmpty { prune(now: now) }
            if entries.count >= Self.maxEntries,
               let oldest = entries.min(by: { $0.value.createdAt < $1.value.createdAt })?.key {
                entries.removeValue(forKey: oldest)
            }
            entry = TUICDefragEntry(total: total, address: nil, parts: [:], createdAt: now)
        }
        if let addr = decodedAddress {
            entry.address = addr
        }
        entry.parts[frag] = payload

        if entry.parts.count >= Int(total), let finalAddr = entry.address {
            var totalLen = 0
            for i in 0..<total {
                guard let part = entry.parts[i] else {
                    entries[key] = entry
                    return nil
                }
                totalLen += part.count
            }
            var joined = Data(capacity: totalLen)
            for i in 0..<total {
                joined.append(entry.parts[i]!)
            }
            entries.removeValue(forKey: key)
            return (assoc, joined, finalAddr)
        }
        entries[key] = entry
        return nil
    }
}

// MARK: - SwiftQUIC 实现

/// 一个节点上的 QUIC 连接：认证一次，之后所有 TCP 连接共用。
actor TUICSwiftCore: TUICCoreHandle {
    private let host: String
    private let port: UInt16
    private let serverName: String?
    private let uuid: Data
    private let password: Data
    private let alpn: [String]
    private let skipVerify: Bool
    /// ECHConfigList（已解码）；nil 表示不开 ECH。
    private let echConfigList: Data?
    /// mTLS 客户端证书；空表示不做客户端认证。
    private let clientCertificate: QUICClientCertificate
    private let fingerprint: String
    private let interfaceName: String
    private let ipVersion: String
    private let udpRelayMode: TUICUDPRelayMode
    private let congestionControl: QUICCongestionControlKind
    private let cwndPackets: Int
    private let heartbeatInterval: TimeInterval
    private let reduceRTT: Bool
    private var connection: SwiftQUICConnection?
    private var authenticated = false
    /// 并发 connect 只允许一个在建立连接，其他人等它的结果
    private var creating: Task<SwiftQUICConnection, Error>?
    private var heartbeat: Task<Void, Never>?
    private var datagrams: SwiftQUICDatagramTransport?
    private var datagramTask: Task<Void, Never>?
    private var usableDatagram = 1100
    private var udpFlows: [UInt16: TUICUDPFlow] = [:]
    private var defrag = TUICDefragTable()
    private var nextAssoc: UInt16 = 1
    private var lastBusinessActivityAt = Date().timeIntervalSinceReferenceDate
    private static let heartbeatMaxIdle: TimeInterval = 60

    private func noteBusinessActivity() {
        lastBusinessActivityAt = Date().timeIntervalSinceReferenceDate
    }

    private func shouldSendHeartbeat() -> Bool {
        if !udpFlows.isEmpty { return true }
        return Date().timeIntervalSinceReferenceDate - lastBusinessActivityAt < Self.heartbeatMaxIdle
    }

    init(host: String, port: UInt16, sniHost: String, sni: String, uuid: Data, password: String,
         alpn: [String], skipVerify: Bool, echConfigList: Data?,
         clientCertificate: QUICClientCertificate,
         fingerprint: String = "", interfaceName: String = "", ipVersion: String = "dual",
         udpRelayMode: TUICUDPRelayMode = .native,
         congestionControl: QUICCongestionControlKind = .bbr,
         cwndPackets: Int = 0,
         heartbeatInterval: TimeInterval = 10,
         reduceRTT: Bool = false) {
        self.host = host
        self.port = port
        self.serverName = TUICSwiftCore.serverName(server: sniHost, sni: sni)
        self.uuid = uuid
        self.password = Data(password.utf8)
        self.alpn = alpn
        self.skipVerify = skipVerify
        self.echConfigList = echConfigList
        self.clientCertificate = clientCertificate
        self.fingerprint = fingerprint
        self.interfaceName = interfaceName
        self.ipVersion = ipVersion
        self.udpRelayMode = udpRelayMode
        self.congestionControl = congestionControl
        self.cwndPackets = cwndPackets
        self.heartbeatInterval = heartbeatInterval
        self.reduceRTT = reduceRTT
    }

    /// TUIC 的 SNI 独立于 server：显式 sni 优先；没配时域名用 server、
    /// IP 字面量不发 SNI（与 TLS 惯例一致）。
    private static func serverName(server: String, sni: String) -> String? {
        if !sni.isEmpty { return sni }
        var v4 = in_addr()
        var v6 = in6_addr()
        if inet_pton(AF_INET, server, &v4) == 1 { return nil }
        if inet_pton(AF_INET6, server, &v6) == 1 { return nil }
        return server
    }

    func openTCP(address: Data, queue: DispatchQueue) async throws -> ProxyStream {
        do {
            return try await openTCPOnce(address: address, queue: queue)
        } catch {
            // 连接可能已经断了（服务端空闲超时等）：完整清理并重置连接
            await resetConnection()
            return try await openTCPOnce(address: address, queue: queue)
        }
    }

    private func openTCPOnce(address: Data,
                             queue: DispatchQueue) async throws -> ProxyStream {
        noteBusinessActivity()
        let conn = try await ensure()
        let stream = conn.openStream()
        let wrapped = TUICProxyStream(stream: stream, queue: queue)
        var header = Data([0x05, 0x01])
        header.append(address)
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            stream.send(header) { error in
                if let error { continuation.resume(throwing: error) }
                else { continuation.resume() }
            }
        }
        return wrapped
    }

    // MARK: - UDP（Packet over QUIC datagram）

    func openUDPFlow() async throws -> TUICUDPFlow {
        noteBusinessActivity()
        _ = try await ensure()
        var assoc = nextAssoc
        while udpFlows[assoc] != nil {
            assoc = assoc &+ 1
            if assoc == 0 { assoc = 1 }
        }
        nextAssoc = assoc &+ 1
        if nextAssoc == 0 { nextAssoc = 1 }
        let flow = TUICUDPFlow(backend: self, assocID: assoc)
        udpFlows[assoc] = flow
        return flow
    }

    func sendUDP(_ payload: Data, host: String, port: UInt16,
                 assocID: UInt16) async throws {
        noteBusinessActivity()
        guard let address = TUICAddress.encode(host: host, port: port) else {
            throw DialerError.badConfig("tuic UDP 目标地址无效")
        }
        if udpRelayMode == .quic {
            let conn = try await ensure()
            guard payload.count <= Int(UInt16.max) else {
                throw DialerError.transport("tuic UDP 载荷过大")
            }
            let pktID = UInt16.random(in: .min ... .max)
            var packet = Data(capacity: 10 + address.count + payload.count)
            var hdr: (UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8) = (
                0x05, 0x02,
                UInt8(assocID >> 8), UInt8(assocID & 0xff),
                UInt8(pktID >> 8), UInt8(pktID & 0xff),
                1, 0,
                UInt8((payload.count >> 8) & 0xff), UInt8(payload.count & 0xff)
            )
            withUnsafeBytes(of: &hdr) { packet.append(contentsOf: $0) }
            packet.append(address)
            packet.append(payload)
            let stream = conn.openUnidirectionalStream()
            try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
                stream.send(packet) { error in
                    if let error { continuation.resume(throwing: error) }
                    else { continuation.resume() }
                }
            }
            stream.finishSend()
            return
        }
        guard let datagrams else {
            throw DialerError.transport("tuic datagram 未就绪")
        }
        let headerSize = 10 + address.count
        guard usableDatagram > headerSize + 1 else {
            throw DialerError.transport("tuic datagram 太小")
        }
        let maxPayload = usableDatagram - headerSize
        let total = max(1, (payload.count + maxPayload - 1) / maxPayload)
        guard total <= 255 else {
            throw DialerError.transport("tuic UDP 载荷过大")
        }
        let pktID = UInt16.random(in: .min ... .max)
        for i in 0..<total {
            let start = i * maxPayload
            let end = min(payload.count, start + maxPayload)
            let chunkLen = end - start
            var packet = Data(capacity: 10 + (i == 0 ? address.count : 1) + chunkLen)
            var hdr: (UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8) = (
                0x05, 0x02,
                UInt8(assocID >> 8), UInt8(assocID & 0xff),
                UInt8(pktID >> 8), UInt8(pktID & 0xff),
                UInt8(total), UInt8(i),
                UInt8((chunkLen >> 8) & 0xff), UInt8(chunkLen & 0xff)
            )
            withUnsafeBytes(of: &hdr) { packet.append(contentsOf: $0) }
            // TUIC v5：只有首片携带地址，后续片写 AtypNone=255。
            // 地址重复写在后续片会被服务端当成 payload/解析失败。
            if i == 0 { packet.append(address) } else { packet.append(255) }
            if chunkLen > 0 {
                let s = payload.startIndex + start
                packet.append(payload[s..<(s + chunkLen)])
            }
            guard packet.count <= usableDatagram else {
                throw DialerError.transport("tuic UDP 分片过大")
            }
            try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
                datagrams.send(packet) { error in
                    if let error { continuation.resume(throwing: error) }
                    else { continuation.resume() }
                }
            }
        }
    }

    func closeUDPFlow(assocID: UInt16) async {
        udpFlows.removeValue(forKey: assocID)
        defrag.removeAssociation(assocID)
        do {
            let conn = try await ensure()
            let stream = conn.openUnidirectionalStream()
            stream.send(Data([0x05, 0x03, UInt8(assocID >> 8), UInt8(assocID & 0xff)]),
                        completion: { _ in })
            stream.finishSend()
        } catch {}
    }

    func resetConnection() async {
        heartbeat?.cancel(); heartbeat = nil
        datagramTask?.cancel(); datagramTask = nil
        creating?.cancel(); creating = nil
        authenticated = false
        datagrams = nil
        let flows = Array(udpFlows.values)
        udpFlows.removeAll()
        for f in flows { f.closeLocally() }
        connection?.close()
        connection = nil
    }

    private func handleDatagram(_ data: Data) {
        if let result = defrag.ingest(data) {
            deliverUDP(result.assoc, result.payload, result.address)
        }
    }

    private func handlePeerUniStream(_ stream: SwiftQUICStream) {
        Task { [weak self] in
            var buf = Data()
            while buf.count < 65536 {
                let chunk: (Data?, Bool, Error?) = await withCheckedContinuation { cont in
                    stream.receive(maximumLength: 65536) { data, eof, error in
                        cont.resume(returning: (data, eof, error))
                    }
                }
                if let d = chunk.0, !d.isEmpty {
                    if buf.isEmpty {
                        buf = d
                    } else {
                        buf.append(d)
                    }
                }
                if chunk.1 || chunk.2 != nil { break }
            }
            guard let self, !buf.isEmpty else { return }
            await self.handleDatagram(buf)
        }
    }

    private func handleConnectionLost(for deadConn: SwiftQUICConnection) {
        guard connection === deadConn else { return }
        connection = nil
        authenticated = false
        datagrams = nil
        heartbeat?.cancel()
        heartbeat = nil
        datagramTask?.cancel()
        datagramTask = nil
        let flows = Array(udpFlows.values)
        udpFlows.removeAll()
        defrag = TUICDefragTable()
        for flow in flows {
            flow.closeLocally()
        }
    }

    private func deliverUDP(_ assoc: UInt16, _ payload: Data, _ address: String) {
        udpFlows[assoc]?.deliver(payload, address: address)
    }

    private func readU8(_ data: Data, _ offset: inout Int) -> UInt8? {
        guard offset < data.count else { return nil }
        defer { offset += 1 }
        return data[offset]
    }

    private func readU16(_ data: Data, _ offset: inout Int) -> UInt16? {
        guard offset + 2 <= data.count else { return nil }
        defer { offset += 2 }
        return UInt16(data[offset]) << 8 | UInt16(data[offset + 1])
    }

    private func ensure() async throws -> SwiftQUICConnection {
        if let connection, authenticated { return connection }
        if let creating { return try await creating.value }
        let task = Task { try await self.createConnection() }
        creating = task
        do {
            let conn = try await task.value
            connection = conn
            authenticated = true
            creating = nil
            return conn
        } catch {
            creating = nil
            throw error
        }
    }

    private func createConnection() async throws -> SwiftQUICConnection {
        var config = SwiftQUICConnection.Configuration(alpn: alpn)
        config.serverName = serverName
        config.insecure = skipVerify
        config.echConfigList = echConfigList
        config.pinnedCertificateSHA256 = fingerprint.isEmpty ? nil : fingerprint
        config.interfaceName = interfaceName
        config.ipVersion = ipVersion
        if !clientCertificate.isEmpty {
            config.clientCertificatePEM = clientCertificate.certificatePEM
            config.clientPrivateKeyPEM = clientCertificate.privateKeyPEM
        }
        config.maxDatagramSize = 1400
        config.initialMaxData = 64 * 1024 * 1024
        config.initialMaxStreamData = 16 * 1024 * 1024
        config.idleTimeout = 60
        config.congestionControl = congestionControl
        if cwndPackets > 0 {
            config.initialCongestionWindow = cwndPackets * config.maxDatagramSize
        }
        config.keepAliveInterval = heartbeatInterval
        config.keepAliveMaxIdle = Self.heartbeatMaxIdle
        config.sessionCache = QUICSessionCache.shared
        config.enableEarlyData = reduceRTT
        if let qlog = ProcessInfo.processInfo.environment["FLAME_SWIFT_QUIC_QLOG"],
           !qlog.isEmpty {
            config.qlogPath = qlog
        }
        let conn = SwiftQUICConnection(host: host, port: port, configuration: config)
        conn.onStateChange = { [weak self, weak conn] state in
            guard let self, let conn else { return }
            switch state {
            case .closed:
                Task { await self.handleConnectionLost(for: conn) }
            default:
                break
            }
        }
        if udpRelayMode == .quic {
            conn.onPeerStream = { [weak self] stream in
                guard let self else { return }
                Task { await self.handlePeerUniStream(stream) }
            }
        }
        try await withCheckedThrowingContinuation { continuation in
            let box = TUICReadyBox(continuation)
            conn.start { result in box.finish(result) }
        }
        if udpRelayMode == .quic {
            while let pending = conn.takePeerUnidirectionalStream() {
                handlePeerUniStream(pending)
            }
        }
        if echConfigList != nil {
            // ECH 证据：ECH 请求了但服务端没接受，桥会直接让握手失败；
            // 到达这里说明结果确定，把 ECH_ACCEPTED 写进诊断日志供自检断言。
            let stats = conn.statistics()
            Diag.log("tuic", "ECH_ACCEPTED=\(stats.echAccepted ? 1 : 0) "
                     + "server=\(host):\(port) sni=\(serverName ?? "")")
        }
        guard let token = conn.exportKeyingMaterial(label: uuid, context: password,
                                                    length: 32), token.count == 32 else {
            conn.close()
            throw DialerError.transport("tuic TLS exporter 失败")
        }
        let auth = conn.openUnidirectionalStream()
        var command = Data([0x05, 0x00])
        command.append(uuid)
        command.append(token)
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            auth.send(command) { error in
                if let error { continuation.resume(throwing: error) }
                else { continuation.resume() }
            }
        }
        auth.finishSend()
        let datagrams = conn.openDatagramTransport()
        let limit = datagrams.maxDatagramSize
        if udpRelayMode == .native {
            guard limit > 0 else {
                conn.close()
                throw DialerError.transport("tuic 服务端未启用 QUIC datagram")
            }
        }
        self.datagrams = limit > 0 ? datagrams : nil
        usableDatagram = limit
        datagramTask?.cancel()
        if limit > 0 {
            datagramTask = Task { [weak self] in
                while !Task.isCancelled {
                    do {
                        let message = try await withCheckedThrowingContinuation {
                            (continuation: CheckedContinuation<Data, Error>) in
                            datagrams.receive { data, error in
                                if let error { continuation.resume(throwing: error) }
                                else if let data { continuation.resume(returning: data) }
                                else { continuation.resume(throwing: DialerError.transport(
                                    "tuic datagram 空消息")) }
                            }
                        }
                        guard let self else { return }
                        await self.handleDatagram(message)
                    } catch {
                        if let self {
                            await self.handleConnectionLost(for: conn)
                        }
                        return
                    }
                }
            }
        }
        heartbeat?.cancel()
        noteBusinessActivity()
        if limit > 0 {
            let intervalNs = UInt64(heartbeatInterval * 1_000_000_000)
            heartbeat = Task { [weak self] in
                while !Task.isCancelled {
                    do {
                        try await Task.sleep(nanoseconds: intervalNs)
                    } catch {
                        return
                    }
                    guard !Task.isCancelled, let self else { return }
                    guard await self.shouldSendHeartbeat() else { continue }
                    await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
                        datagrams.send(Data([0x05, 0x04])) { _ in continuation.resume() }
                    }
                }
            }
        }
        return conn
    }

    private final class TUICReadyBox: @unchecked Sendable {
        private let lock = NSLock()
        private var continuation: CheckedContinuation<Void, Error>?
        init(_ continuation: CheckedContinuation<Void, Error>) {
            self.continuation = continuation
        }
        func finish(_ result: Result<Void, Error>) {
            lock.lock()
            let continuation = self.continuation
            self.continuation = nil
            lock.unlock()
            continuation?.resume(with: result)
        }
    }
}

/// 把 SwiftQUICStream 适配成 ProxyStream，并把回调切回引擎队列。
final class TUICProxyStream: ProxyStream, @unchecked Sendable {
    private let stream: SwiftQUICStream
    private let queue: DispatchQueue

    var onFailure: ((Error) -> Void)? {
        didSet {
            guard onFailure != nil else { return }
            stream.onFailure = { [weak self] error in
                guard let self else { return }
                self.queue.async { self.onFailure?(error) }
            }
        }
    }

    init(stream: SwiftQUICStream, queue: DispatchQueue) {
        self.stream = stream
        self.queue = queue
    }

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        stream.send(data) { [queue] error in
            queue.async { completion(error) }
        }
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        stream.receive(maximumLength: maximumLength) { [queue] data, eof, error in
            queue.async { completion(data, eof, error) }
        }
    }

    func finishSend() { stream.finishSend() }
    func cancel() { stream.cancel() }
}

// MARK: - Network.framework 实现（quic-stack=network，保留旧路径）

/// 一个节点上的 QUIC 连接：认证一次，之后所有 TCP 连接共用。
actor TUICNetworkCore: TUICCoreHandle {
    private let host: String
    private let port: UInt16
    private let uuid: Data
    private let password: Data
    private let alpn: [String]
    private let skipVerify: Bool
    private let heartbeatInterval: TimeInterval
    private var connection: NetworkConnection<QUIC>?
    private var authenticated = false
    private var creating: Task<NetworkConnection<QUIC>, Error>?
    private var heartbeat: Task<Void, Never>?
    private var datagrams: QUIC.Datagrams<QUICDatagram>?
    private var datagramTask: Task<Void, Never>?
    private var usableDatagram = 1200
    private var udpFlows: [UInt16: TUICUDPFlow] = [:]
    private var defrag = TUICDefragTable()
    private var nextAssoc: UInt16 = 1
    private var lastBusinessActivityAt = Date().timeIntervalSinceReferenceDate
    private static let heartbeatMaxIdle: TimeInterval = 60

    private func noteBusinessActivity() {
        lastBusinessActivityAt = Date().timeIntervalSinceReferenceDate
    }

    private func shouldSendHeartbeat() -> Bool {
        if !udpFlows.isEmpty { return true }
        return Date().timeIntervalSinceReferenceDate - lastBusinessActivityAt < Self.heartbeatMaxIdle
    }

    init(host: String, port: UInt16, uuid: Data, password: String,
         alpn: [String], skipVerify: Bool,
         heartbeatInterval: TimeInterval = 10) {
        self.host = host
        self.port = port
        self.uuid = uuid
        self.password = Data(password.utf8)
        self.alpn = alpn
        self.skipVerify = skipVerify
        self.heartbeatInterval = heartbeatInterval
    }

    func openTCP(address: Data, queue: DispatchQueue) async throws -> ProxyStream {
        do {
            return try await openTCPOnce(address: address, queue: queue)
        } catch {
            connection = nil
            authenticated = false
            return try await openTCPOnce(address: address, queue: queue)
        }
    }

    private func openTCPOnce(address: Data,
                             queue: DispatchQueue) async throws -> ProxyStream {
        noteBusinessActivity()
        let conn = try await ensure()
        let stream = try await conn.openStream(directionality: .bidirectional)
        var header = Data([0x05, 0x01])
        header.append(address)
        try await stream.send(header)
        return QUICProxyStream(stream: stream, queue: queue)
    }

    func openUDPFlow() async throws -> TUICUDPFlow {
        noteBusinessActivity()
        _ = try await ensure()
        var assoc = nextAssoc
        while udpFlows[assoc] != nil {
            assoc = assoc &+ 1
            if assoc == 0 { assoc = 1 }
        }
        nextAssoc = assoc &+ 1
        if nextAssoc == 0 { nextAssoc = 1 }
        let flow = TUICUDPFlow(backend: self, assocID: assoc)
        udpFlows[assoc] = flow
        return flow
    }

    func sendUDP(_ payload: Data, host: String, port: UInt16,
                 assocID: UInt16) async throws {
        noteBusinessActivity()
        guard let datagrams else {
            throw DialerError.transport("tuic datagram 未就绪")
        }
        guard let address = TUICAddress.encode(host: host, port: port) else {
            throw DialerError.badConfig("tuic UDP 目标地址无效")
        }
        let headerSize = 10 + address.count
        guard usableDatagram > headerSize + 1 else {
            throw DialerError.transport("tuic datagram 太小")
        }
        let maxPayload = usableDatagram - headerSize
        let total = max(1, (payload.count + maxPayload - 1) / maxPayload)
        guard total <= 255 else {
            throw DialerError.transport("tuic UDP 载荷过大")
        }
        let pktID = UInt16.random(in: .min ... .max)
        for i in 0..<total {
            let start = i * maxPayload
            let end = min(payload.count, start + maxPayload)
            let chunkLen = end - start
            var packet = Data(capacity: 10 + (i == 0 ? address.count : 1) + chunkLen)
            var hdr: (UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8) = (
                0x05, 0x02,
                UInt8(assocID >> 8), UInt8(assocID & 0xff),
                UInt8(pktID >> 8), UInt8(pktID & 0xff),
                UInt8(total), UInt8(i),
                UInt8((chunkLen >> 8) & 0xff), UInt8(chunkLen & 0xff)
            )
            withUnsafeBytes(of: &hdr) { packet.append(contentsOf: $0) }
            // TUIC v5：只有首片携带地址，后续片写 AtypNone=255。
            // 地址重复写在后续片会被服务端当成 payload/解析失败。
            if i == 0 { packet.append(address) } else { packet.append(255) }
            if chunkLen > 0 {
                let s = payload.startIndex + start
                packet.append(payload[s..<(s + chunkLen)])
            }
            guard packet.count <= usableDatagram else {
                throw DialerError.transport("tuic UDP 分片过大")
            }
            try await datagrams.send(packet)
        }
    }

    func closeUDPFlow(assocID: UInt16) async {
        udpFlows.removeValue(forKey: assocID)
        defrag.removeAssociation(assocID)
        do {
            let conn = try await ensure()
            let stream = try await conn.openStream(directionality: .unidirectional)
            try await stream.send(
                Data([0x05, 0x03, UInt8(assocID >> 8), UInt8(assocID & 0xff)]),
                endOfStream: true)
        } catch {}
    }

    func resetConnection() async {
        heartbeat?.cancel(); heartbeat = nil
        datagramTask?.cancel(); datagramTask = nil
        creating?.cancel(); creating = nil
        authenticated = false
        datagrams = nil
        let flows = Array(udpFlows.values)
        udpFlows.removeAll()
        for f in flows { f.closeLocally() }
        connection = nil
    }

    private func handleDatagram(_ data: Data) {
        if let result = defrag.ingest(data) {
            deliverUDP(result.assoc, result.payload, result.address)
        }
    }

    private func handleConnectionLost() {
        connection = nil
        authenticated = false
        datagrams = nil
        heartbeat?.cancel()
        heartbeat = nil
        datagramTask?.cancel()
        datagramTask = nil
        let flows = Array(udpFlows.values)
        udpFlows.removeAll()
        defrag = TUICDefragTable()
        for flow in flows {
            flow.closeLocally()
        }
    }

    private func deliverUDP(_ assoc: UInt16, _ payload: Data, _ address: String) {
        udpFlows[assoc]?.deliver(payload, address: address)
    }

    private func readU8(_ data: Data, _ offset: inout Int) -> UInt8? {
        guard offset < data.count else { return nil }
        defer { offset += 1 }
        return data[offset]
    }

    private func readU16(_ data: Data, _ offset: inout Int) -> UInt16? {
        guard offset + 2 <= data.count else { return nil }
        defer { offset += 2 }
        return UInt16(data[offset]) << 8 | UInt16(data[offset + 1])
    }

    private func ensure() async throws -> NetworkConnection<QUIC> {
        if let connection, authenticated { return connection }
        if let creating { return try await creating.value }
        let task = Task { try await self.createConnection() }
        creating = task
        do {
            let conn = try await task.value
            connection = conn
            authenticated = true
            creating = nil
            return conn
        } catch {
            creating = nil
            throw error
        }
    }

    private func createConnection() async throws -> NetworkConnection<QUIC> {
        var options = QUIC(alpn: alpn)
            .maxDatagramFrameSize(1200)
            .initialMaxData(64 * 1024 * 1024)
            .initialMaxStreamDataBidirectionalLocal(16 * 1024 * 1024)
            .initialMaxBidirectionalStreams(128)
        if skipVerify {
            options = options.tls.certificateValidator { _, _ in true }
        }
        guard let endpointPort = NWEndpoint.Port(rawValue: port) else {
            throw DialerError.badConfig("tuic 端口无效")
        }
        let conn = NetworkConnection(to: .hostPort(host: .init(host), port: endpointPort)) {
            options
        }
        try await waitReady(conn)
        guard let token = exportToken(meta: conn.securityProtocolMetadata) else {
            throw DialerError.transport("tuic TLS exporter 失败")
        }
        let auth = try await conn.openStream(directionality: .unidirectional)
        var command = Data([0x05, 0x00])
        command.append(uuid)
        command.append(token)
        try await auth.send(command, endOfStream: true)
        let datagrams = try await conn.datagrams
        self.datagrams = datagrams
        usableDatagram = max(512, min(conn.usableDatagramFrameSize,
                                      datagrams.maximumDatagramSize))
        datagramTask?.cancel()
        datagramTask = Task { [weak self] in
            while !Task.isCancelled {
                do {
                    let message = try await datagrams.receive()
                    guard let self else { return }
                    await self.handleDatagram(message.content)
                } catch {
                    if let self {
                        await self.handleConnectionLost()
                    }
                    return
                }
            }
        }
        heartbeat?.cancel()
        noteBusinessActivity()
        let intervalNs = UInt64(heartbeatInterval * 1_000_000_000)
        heartbeat = Task { [weak self] in
            while !Task.isCancelled {
                do {
                    try await Task.sleep(nanoseconds: intervalNs)
                } catch {
                    return
                }
                guard !Task.isCancelled, let self else { return }
                guard await self.shouldSendHeartbeat() else { continue }
                do {
                    try await datagrams.send(Data([0x05, 0x04]))
                } catch {
                    return
                }
            }
        }
        return conn
    }

    private func waitReady(_ conn: NetworkConnection<QUIC>) async throws {
        try await withCheckedThrowingContinuation { continuation in
            let box = QUICReadyBox(continuation)
            conn.onStateUpdate { _, state in box.update(state) }
            _ = conn.start()
        }
    }

    private func exportToken(meta: sec_protocol_metadata_t) -> Data? {
        var result: Data?
        var emptyContext: UInt8 = 0
        uuid.withUnsafeBytes { label in
            guard let labelBase = label.baseAddress else { return }
            password.withUnsafeBytes { context in
                let ctxPtr = context.baseAddress?.assumingMemoryBound(to: UInt8.self)
                let ptr = ctxPtr ?? withUnsafePointer(to: &emptyContext) { $0 }
                guard let secret = sec_protocol_metadata_create_secret_with_context(
                    meta, label.count, labelBase.assumingMemoryBound(to: CChar.self),
                    context.count, ptr,
                    32) else { return }
                result = Data(secret as DispatchData)
            }
        }
        return result
    }
}

/// 一条 UDP 会话（assoc ID）的客户端状态：发送走 core，接收由 datagram loop 投递。
final class TUICUDPFlow: UDPFlowTransport, @unchecked Sendable {
    let assocID: UInt16
    private weak var backend: (any TUICUDPBackend)?
    private let lock = NSCondition()
    private var queue: [(payload: Data, address: String)] = []
    private var queueHead = 0
    private var closed = false
    private var pushQueue: DispatchQueue?
    private var pushHandler: (@Sendable ((payload: Data, address: String)?) -> Void)?

    var isEndpointIndependent: Bool { true }

    init(backend: any TUICUDPBackend, assocID: UInt16) {
        self.backend = backend
        self.assocID = assocID
    }

    func send(_ payload: Data, host: String, port: UInt16) -> Error? {
        lock.lock()
        let isClosed = closed
        lock.unlock()
        if isClosed { return DialerError.transport("tuic UDP 已关闭") }
        guard let backend else { return DialerError.transport("tuic UDP 已释放") }
        let assoc = assocID
        Task {
            try? await backend.sendUDP(payload, host: host, port: port, assocID: assoc)
        }
        return nil
    }

    func receive() -> (payload: Data, address: String)? {
        lock.lock()
        defer { lock.unlock() }
        while queueHead >= queue.count && !closed { lock.wait() }
        guard queueHead < queue.count else { return nil }
        let item = queue[queueHead]
        queue[queueHead] = (Data(), "")
        queueHead += 1
        if queueHead == queue.count {
            queue.removeAll(keepingCapacity: true)
            queueHead = 0
        } else if queueHead >= 64 && queueHead * 2 >= queue.count {
            queue.removeFirst(queueHead)
            queueHead = 0
        }
        return item
    }

    func startReceiving(
        on queue: DispatchQueue,
        handler: @escaping @Sendable ((payload: Data, address: String)?) -> Void
    ) -> Bool {
        lock.lock()
        guard pushHandler == nil else { lock.unlock(); return false }
        let pending = Array(self.queue[queueHead...])
        self.queue.removeAll(keepingCapacity: false)
        queueHead = 0
        if closed {
            lock.unlock()
            queue.async {
                for item in pending { handler(item) }
                handler(nil)
            }
            return true
        }
        pushQueue = queue
        pushHandler = handler
        lock.unlock()
        if !pending.isEmpty {
            queue.async {
                for item in pending { handler(item) }
            }
        }
        return true
    }

    func close() {
        lock.lock()
        if closed { lock.unlock(); return }
        closed = true
        let q = pushQueue
        let h = pushHandler
        pushQueue = nil
        pushHandler = nil
        lock.broadcast()
        lock.unlock()
        let backend = self.backend
        Task { await backend?.closeUDPFlow(assocID: assocID) }
        if let q, let h { q.async { h(nil) } }
    }

    func closeLocally() {
        lock.lock()
        if closed { lock.unlock(); return }
        closed = true
        let q = pushQueue
        let h = pushHandler
        pushQueue = nil
        pushHandler = nil
        lock.broadcast()
        lock.unlock()
        if let q, let h { q.async { h(nil) } }
    }

    func deliver(_ payload: Data, address: String) {
        var pushTarget: (DispatchQueue, @Sendable ((payload: Data, address: String)?) -> Void)?
        lock.lock()
        if !closed {
            if let q = pushQueue, let h = pushHandler {
                pushTarget = (q, h)
            } else {
                if queue.count - queueHead >= 1024 {
                    queue[queueHead] = (Data(), "")
                    queueHead += 1
                    if queueHead >= 64 && queueHead * 2 >= queue.count {
                        queue.removeFirst(queueHead)
                        queueHead = 0
                    }
                }
                queue.append((payload, address))
                lock.signal()
            }
        }
        lock.unlock()
        if let (q, h) = pushTarget {
            q.async { h((payload, address)) }
        }
    }

    private final class ErrorBox: @unchecked Sendable {
        private let lock = NSLock()
        private var error: Error?
        func set(_ error: Error) { lock.lock(); self.error = error; lock.unlock() }
        func get() -> Error? { lock.lock(); defer { lock.unlock() }; return error }
    }
}

/// 懒建立 TUIC UDP 会话；引擎可能在创建 transport 后立刻 send。
final class TUICUDPTransport: UDPFlowTransport, @unchecked Sendable {
    private let core: any TUICCoreHandle
    private let lock = NSCondition()
    private var flow: TUICUDPFlow?
    private var failure: Error?
    private var opening = false
    private var closed = false
    private var pushQueue: DispatchQueue?
    private var pushHandler: (@Sendable ((payload: Data, address: String)?) -> Void)?

    var isEndpointIndependent: Bool { true }

    init(core: any TUICCoreHandle) { self.core = core }

    private func ensureFlow() -> TUICUDPFlow? {
        lock.lock()
        if let flow { lock.unlock(); return flow }
        if failure != nil || closed { lock.unlock(); return nil }
        if !opening {
            opening = true
            lock.unlock()
            Task { [weak self] in
                guard let self else { return }
                do {
                    let flow = try await self.core.openUDPFlow()
                    self.setFlow(flow)
                } catch {
                    self.setFailure(error)
                }
            }
        } else {
            lock.unlock()
        }
        lock.lock()
        while flow == nil && failure == nil && !closed { lock.wait() }
        let result = flow
        lock.unlock()
        return result
    }

    private func setFlow(_ flow: TUICUDPFlow) {
        lock.lock()
        self.flow = flow
        opening = false
        let q = pushQueue
        let h = pushHandler
        let isClosed = closed
        lock.broadcast()
        lock.unlock()
        if isClosed {
            flow.close()
            if let q, let h { q.async { h(nil) } }
        } else if let q, let h {
            _ = flow.startReceiving(on: q, handler: h)
        }
    }

    private func setFailure(_ error: Error) {
        lock.lock()
        failure = error
        opening = false
        let q = pushQueue
        let h = pushHandler
        pushQueue = nil
        pushHandler = nil
        lock.broadcast()
        lock.unlock()
        if let q, let h { q.async { h(nil) } }
    }

    func send(_ payload: Data, host: String, port: UInt16) -> Error? {
        guard let flow = ensureFlow() else {
            lock.lock(); defer { lock.unlock() }
            return failure ?? DialerError.transport("tuic UDP 未建立")
        }
        return flow.send(payload, host: host, port: port)
    }

    func receive() -> (payload: Data, address: String)? {
        guard let flow = ensureFlow() else { return nil }
        return flow.receive()
    }

    func startReceiving(
        on queue: DispatchQueue,
        handler: @escaping @Sendable ((payload: Data, address: String)?) -> Void
    ) -> Bool {
        lock.lock()
        if closed || failure != nil {
            lock.unlock()
            queue.async { handler(nil) }
            return true
        }
        if let flow {
            lock.unlock()
            return flow.startReceiving(on: queue, handler: handler)
        }
        guard pushHandler == nil else { lock.unlock(); return false }
        pushQueue = queue
        pushHandler = handler
        let needOpen = !opening
        if needOpen { opening = true }
        lock.unlock()
        if needOpen {
            Task { [weak self] in
                guard let self else { return }
                do {
                    let flow = try await self.core.openUDPFlow()
                    self.setFlow(flow)
                } catch {
                    self.setFailure(error)
                }
            }
        }
        return true
    }

    func close() {
        lock.lock()
        closed = true
        let flow = self.flow
        let q = pushQueue
        let h = pushHandler
        pushQueue = nil
        pushHandler = nil
        lock.broadcast()
        lock.unlock()
        flow?.close()
        if let q, let h { q.async { h(nil) } }
    }
}


// MARK: - TUIC UDP over stream（sing-box UOT）

private final class TUICStreamBox: @unchecked Sendable {
    var stream: ProxyStream?
    var error: Error?
}

/// TUIC 的 `udp-over-stream`：先按 TUIC TCP 开一条到 UOT magic host 的流，
/// 再按 sing-box UOT 帧承载 UDP。v1 使用 legacy magic（无 Request 帧），
/// v2 使用 sp.v2 magic（先写 isConnect + AddrPort）。
///
/// 注意两种 family byte 不同：
///   - UOT Request 用 SOCKS5 ATYP（0x01/0x04/0x03）；
///   - UOT Packet 用 uot.AddrParser（0x00 IPv4 / 0x01 IPv6 / 0x02 FQDN）。
private enum TUICUOT {
    static func magicAddress(version: Int) -> String? {
        switch version {
        case 1: return "sp.udp-over-tcp.arpa"
        case 2: return "sp.v2.udp-over-tcp.arpa"
        default: return nil
        }
    }

    static func encodePacketAddress(host: String, port: UInt16) -> Data? {
        var v4 = in_addr()
        if inet_pton(AF_INET, host, &v4) == 1 {
            var out = Data(capacity: 7)
            out.append(0x00)
            withUnsafeBytes(of: &v4) { out.append(contentsOf: $0) }
            var p: (UInt8, UInt8) = (UInt8(port >> 8), UInt8(port & 0xff))
            withUnsafeBytes(of: &p) { out.append(contentsOf: $0) }
            return out
        }
        var v6 = in6_addr()
        if inet_pton(AF_INET6, host, &v6) == 1 {
            var out = Data(capacity: 19)
            out.append(0x01)
            withUnsafeBytes(of: &v6) { out.append(contentsOf: $0) }
            var p: (UInt8, UInt8) = (UInt8(port >> 8), UInt8(port & 0xff))
            withUnsafeBytes(of: &p) { out.append(contentsOf: $0) }
            return out
        }
        let utf8 = host.utf8
        let count = utf8.count
        guard count > 0, count <= 255 else { return nil }
        var out = Data(capacity: 4 + count)
        out.append(0x02)
        out.append(UInt8(count))
        out.append(contentsOf: utf8)
        var p: (UInt8, UInt8) = (UInt8(port >> 8), UInt8(port & 0xff))
        withUnsafeBytes(of: &p) { out.append(contentsOf: $0) }
        return out
    }

    /// 零拷贝游标解码：直接从 Data[offset...] 读取，消除每包 [UInt8](data) 与尾部重建。
    static func decodePacket(_ data: Data, offset: inout Int) -> (payload: Data, address: String)? {
        let total = data.count
        guard offset < total else { return nil }
        let base = data.startIndex
        var cursor = offset
        let family = data[base + cursor]; cursor += 1
        let host: String
        switch family {
        case 0x00:
            guard cursor + 4 <= total else { return nil }
            let i = base + cursor
            host = "\(data[i]).\(data[i + 1]).\(data[i + 2]).\(data[i + 3])"
            cursor += 4
        case 0x01:
            guard cursor + 16 <= total else { return nil }
            var addr = in6_addr()
            let cur = cursor
            data.withUnsafeBytes { raw in
                guard let src = raw.baseAddress else { return }
                _ = withUnsafeMutableBytes(of: &addr) { dst in
                    memcpy(dst.baseAddress!, src.advanced(by: cur), 16)
                }
            }
            var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
            inet_ntop(AF_INET6, &addr, &buf, socklen_t(INET6_ADDRSTRLEN))
            host = String(cString: buf)
            cursor += 16
        case 0x02:
            guard cursor < total else { return nil }
            let length = Int(data[base + cursor]); cursor += 1
            guard cursor + length <= total else { return nil }
            host = String(decoding: data[(base + cursor)..<(base + cursor + length)], as: UTF8.self)
            cursor += length
        default:
            return nil
        }
        guard cursor + 4 <= total else { return nil }
        let port = UInt16(data[base + cursor]) << 8 | UInt16(data[base + cursor + 1])
        let length = Int(data[base + cursor + 2]) << 8 | Int(data[base + cursor + 3])
        cursor += 4
        guard cursor + length <= total else { return nil }
        let payload = Data(data[(base + cursor)..<(base + cursor + length)])
        offset = cursor + length
        let address = host.contains(":") && !host.hasPrefix("[")
            ? "[\(host)]:\(port)" : "\(host):\(port)"
        return (payload, address)
    }
}

private final class TUICUOTTransport: UDPFlowTransport, @unchecked Sendable {
    private let stream: ProxyStream
    private let version: Int
    private let initialHost: String
    private let initialPort: UInt16
    private let lock = NSLock()
    private let semaphore = DispatchSemaphore(value: 0)
    private var replies: [(Data, String)] = []
    private var repliesHead = 0
    private var buffer = Data()
    private var bufferOffset = 0
    private var requestSent = false
    private var closed = false
    private var reading = false
    private var pushQueue: DispatchQueue?
    private var pushHandler: (@Sendable ((payload: Data, address: String)?) -> Void)?

    var isEndpointIndependent: Bool { true }

    init(stream: ProxyStream, version: Int,
         initialHost: String, initialPort: UInt16) {
        self.stream = stream
        self.version = version
        self.initialHost = initialHost
        self.initialPort = initialPort
        stream.onFailure = { [weak self] _ in self?.close() }
    }

    func send(_ payload: Data, host: String, port: UInt16) -> Error? {
        guard payload.count <= 65535 else {
            return DialerError.badConfig("tuic UOT payload 超过 65535 字节")
        }
        guard let address = TUICUOT.encodePacketAddress(host: host, port: port)
        else { return DialerError.badConfig("tuic UOT 目标地址过长") }
        var initialHeader: [UInt8]?
        lock.lock()
        if closed { lock.unlock(); return DialerError.transport("tuic UOT 已关闭") }
        if version >= 2 && !requestSent {
            guard let initial = SOCKS5Address.encode(host: initialHost,
                                                     port: initialPort) else {
                lock.unlock()
                return DialerError.badConfig("tuic UOT 初始目标地址无效")
            }
            requestSent = true
            initialHeader = initial
        }
        lock.unlock()
        let prefixLen = initialHeader.map { 1 + $0.count } ?? 0
        var frame = Data(capacity: prefixLen + address.count + 2 + payload.count)
        if let initial = initialHeader {
            frame.append(0) // isConnect = false，每条 packet 带目标地址
            frame.append(contentsOf: initial)
        }
        frame.append(address)
        var lenBytes: (UInt8, UInt8) = (UInt8(payload.count >> 8), UInt8(payload.count & 0xff))
        withUnsafeBytes(of: &lenBytes) { frame.append(contentsOf: $0) }
        frame.append(payload)
        stream.send(frame) { [weak self] error in
            if error != nil { self?.close() }
        }
        startReading()
        return nil
    }

    private func startReading() {
        lock.lock()
        if closed || reading { lock.unlock(); return }
        reading = true
        lock.unlock()
        readNext()
    }

    func receive() -> (payload: Data, address: String)? {
        semaphore.wait()
        lock.lock(); defer { lock.unlock() }
        guard repliesHead < replies.count else { return nil }
        let item = replies[repliesHead]
        replies[repliesHead] = (Data(), "")
        repliesHead += 1
        if repliesHead == replies.count {
            replies.removeAll(keepingCapacity: true)
            repliesHead = 0
        } else if repliesHead >= 64 && repliesHead * 2 >= replies.count {
            replies.removeFirst(repliesHead)
            repliesHead = 0
        }
        return item
    }

    func startReceiving(
        on queue: DispatchQueue,
        handler: @escaping @Sendable ((payload: Data, address: String)?) -> Void
    ) -> Bool {
        lock.lock()
        guard pushHandler == nil else { lock.unlock(); return false }
        let pending = Array(replies[repliesHead...])
        replies.removeAll(keepingCapacity: false)
        repliesHead = 0
        if closed {
            lock.unlock()
            queue.async {
                for item in pending { handler(item) }
                handler(nil)
            }
            return true
        }
        pushQueue = queue
        pushHandler = handler
        let needStartReading = !reading
        if needStartReading { reading = true }
        lock.unlock()
        if !pending.isEmpty {
            queue.async {
                for item in pending { handler(item) }
            }
        }
        if needStartReading { readNext() }
        return true
    }

    func close() {
        lock.lock()
        if closed { lock.unlock(); return }
        closed = true
        let q = pushQueue
        let h = pushHandler
        pushQueue = nil
        pushHandler = nil
        lock.unlock()
        stream.cancel()
        semaphore.signal()
        if let q, let h { q.async { h(nil) } }
    }

    private func readNext() {
        lock.lock()
        if closed { lock.unlock(); return }
        lock.unlock()
        stream.receive(maximumLength: 262_144) { [weak self] data, done, error in
            guard let self else { return }
            if let data, !data.isEmpty {
                var decodedCount = 0
                var pushed: [(payload: Data, address: String)] = []
                var pushTarget: (DispatchQueue, @Sendable ((payload: Data, address: String)?) -> Void)?
                self.lock.lock()
                if self.bufferOffset == self.buffer.count {
                    self.buffer = data
                    self.bufferOffset = 0
                } else {
                    self.buffer.append(data)
                }
                while let packet = TUICUOT.decodePacket(self.buffer, offset: &self.bufferOffset) {
                    if let q = self.pushQueue, let h = self.pushHandler {
                        pushTarget = (q, h)
                        pushed.append((packet.payload, packet.address))
                    } else {
                        self.replies.append((packet.payload, packet.address))
                        decodedCount += 1
                    }
                }
                if self.bufferOffset == self.buffer.count {
                    if !self.buffer.isEmpty {
                        self.buffer = Data()
                        self.bufferOffset = 0
                    }
                } else if self.bufferOffset >= 65_536 && self.bufferOffset * 2 >= self.buffer.count {
                    self.buffer.removeFirst(self.bufferOffset)
                    self.bufferOffset = 0
                }
                self.lock.unlock()
                if let (q, h) = pushTarget, !pushed.isEmpty {
                    q.async {
                        for pkt in pushed { h(pkt) }
                    }
                } else {
                    for _ in 0..<decodedCount {
                        self.semaphore.signal()
                    }
                }
            }
            if error != nil || done {
                self.close()
                return
            }
            self.readNext()
        }
    }
}

/// TUIC 的地址编码与 UUID 解析。
enum TUICAddress {
    static func parseUUID(_ text: String) -> Data? {
        let hex = text.replacingOccurrences(of: "-", with: "").lowercased()
        guard hex.count == 32 else { return nil }
        var out = Data(capacity: 16)
        var index = hex.startIndex
        while index < hex.endIndex {
            let next = hex.index(index, offsetBy: 2)
            guard let byte = UInt8(hex[index..<next], radix: 16) else { return nil }
            out.append(byte)
            index = next
        }
        return out
    }

    /// 解析 Packet 里的地址：0x00 域名 / 0x01 IPv4 / 0x02 IPv6 + 端口 u16。
    static func decode(_ data: Data, offset: inout Int) -> (String, UInt16)? {
        let base = data.startIndex
        guard offset < data.count else { return nil }
        let type = data[base + offset]; offset += 1
        var host: String
        switch type {
        case 0x00:
            guard offset < data.count else { return nil }
            let length = Int(data[base + offset]); offset += 1
            guard offset + length <= data.count,
                  let name = String(data: data[(base + offset)..<(base + offset + length)], encoding: .utf8) else {
                return nil
            }
            host = name; offset += length
        case 0x01:
            guard offset + 4 <= data.count else { return nil }
            let i = base + offset
            host = "\(data[i]).\(data[i + 1]).\(data[i + 2]).\(data[i + 3])"
            offset += 4
        case 0x02:
            guard offset + 16 <= data.count else { return nil }
            var addr = in6_addr()
            let curOffset = offset
            data.withUnsafeBytes { raw in
                guard let src = raw.baseAddress else { return }
                _ = withUnsafeMutableBytes(of: &addr) { dst in
                    memcpy(dst.baseAddress!, src.advanced(by: curOffset), 16)
                }
            }
            var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
            guard inet_ntop(AF_INET6, &addr, &buf, socklen_t(INET6_ADDRSTRLEN)) != nil else {
                return nil
            }
            host = String(cString: buf); offset += 16
        default:
            return nil
        }
        guard offset + 2 <= data.count else { return nil }
        let port = UInt16(data[base + offset]) << 8 | UInt16(data[base + offset + 1]); offset += 2
        return (host, port)
    }

    /// 0x00 域名 / 0x01 IPv4 / 0x02 IPv6，然后端口 u16。
    static func encode(host: String, port: UInt16) -> Data? {
        var v4 = in_addr()
        if inet_pton(AF_INET, host, &v4) == 1 {
            var out = Data(capacity: 7)
            out.append(0x01)
            withUnsafeBytes(of: &v4) { out.append(contentsOf: $0) }
            var p: (UInt8, UInt8) = (UInt8(port >> 8), UInt8(port & 0xff))
            withUnsafeBytes(of: &p) { out.append(contentsOf: $0) }
            return out
        }
        var v6 = in6_addr()
        if inet_pton(AF_INET6, host, &v6) == 1 {
            var out = Data(capacity: 19)
            out.append(0x02)
            withUnsafeBytes(of: &v6) { out.append(contentsOf: $0) }
            var p: (UInt8, UInt8) = (UInt8(port >> 8), UInt8(port & 0xff))
            withUnsafeBytes(of: &p) { out.append(contentsOf: $0) }
            return out
        }
        let utf8 = host.utf8
        let count = utf8.count
        guard count > 0, count <= 255 else { return nil }
        var out = Data(capacity: 4 + count)
        out.append(0x00)
        out.append(UInt8(count))
        out.append(contentsOf: utf8)
        var p: (UInt8, UInt8) = (UInt8(port >> 8), UInt8(port & 0xff))
        withUnsafeBytes(of: &p) { out.append(contentsOf: $0) }
        return out
    }
}
