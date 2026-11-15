import Foundation
import Network
import NetworkExtension
import Security
import CommonCrypto

// MARK: - 配置

/// openvpn 节点的规范化配置。字段名与 mihomo 的 OpenVPNOption 对齐。
struct OVPNClientConfiguration {
    var host: String
    var port: UInt16
    /// "udp" 或 "tcp"
    var proto: String
    var cipher: OVPNCipher
    var dataCiphers: [OVPNCipher]
    var fallbackCipher: OVPNCipher?
    var auth: OVPNAuth
    var caPEM: String
    var certPEM: String
    var keyPEM: String
    var tlsAuthKey: [UInt8]?
    var tlsCryptKey: [UInt8]?
    var tlsCryptV2: (material: [UInt8], wrapped: [UInt8])?
    var keyDirection: String
    var username: String
    var password: String
    var routes: [String]
    var addresses: [String]
    var dns: [String]
    var mtu: Int?
    var ping: Int?
    var pingRestart: Int?
    /// `comp-lzo` / `compress` 配置（数据面压缩帧）。
    var compression: OVPNCompression = .none

    /// 控制通道连接用的 proto 名（OCC 里的 proto 字段）。
    var remoteAddress: String { "\(host):\(port)" }

    /// 只接受 mihomo adapter 支持的那些 cipher/auth；其余明确报错而不是走到
    /// 握手最后一步才发现服务端不认。
    static func parse(_ config: [String: Any]) throws -> OVPNClientConfiguration {
        func str(_ key: String) -> String? {
            if let s = config[key] as? String, !s.isEmpty { return s }
            return nil
        }
        func int(_ key: String) -> Int? {
            if let i = config[key] as? Int { return i }
            if let s = config[key] as? String { return Int(s.trimmingCharacters(in: .whitespaces)) }
            return nil
        }
        func list(_ key: String) -> [String] {
            (config[key] as? [String])?.filter { !$0.isEmpty } ?? []
        }

        guard let host = str("server"), !host.isEmpty else {
            throw OVPNError.config("缺少 server")
        }
        guard let port = int("port"), (1...65535).contains(port) else {
            throw OVPNError.config("缺少合法的 port")
        }
        var proto = (str("proto") ?? "udp").lowercased()
        switch proto {
        case "udp", "udp4", "udp6": proto = "udp"
        case "tcp", "tcp-client", "tcp4", "tcp4-client", "tcp6": proto = "tcp"
        default: throw OVPNError.config("不支持的 proto「\(proto)」，只有 udp / tcp")
        }

        let cipherName = str("cipher") ?? "AES-256-GCM"
        guard let cipher = OVPNCipher.named(cipherName) else {
            throw OVPNError.config("不支持的 cipher「\(cipherName)」")
        }
        var dataCiphers: [OVPNCipher] = []
        let dataCipherText = str("data-ciphers") ?? str("dataCiphers") ?? ""
        for raw in list("dataCiphers") + (dataCipherText.isEmpty ? [] : [dataCipherText]) {
            for part in raw.split(separator: ":") {
                let name = part.trimmingCharacters(in: .whitespaces)
                guard let c = OVPNCipher.named(name) else {
                    throw OVPNError.config("不支持的 data-ciphers 项「\(name)」")
                }
                if !dataCiphers.contains(c) { dataCiphers.append(c) }
            }
        }
        var fallback: OVPNCipher?
        if let raw = str("data-ciphers-fallback") ?? str("fallbackCipher") {
            guard let c = OVPNCipher.named(raw) else {
                throw OVPNError.config("不支持的 data-ciphers-fallback「\(raw)」")
            }
            fallback = c
        }
        let authName = str("auth") ?? "SHA256"
        guard let auth = OVPNAuth.named(authName) else {
            throw OVPNError.config("不支持的 auth「\(authName)」")
        }
        var compression: OVPNCompression = .none
        if let comp = str("comp-lzo") {
            guard let parsed = OVPNCompression.named(comp) else {
                throw OVPNError.config("不支持的 comp-lzo「\(comp)」（只支持 yes / no / adaptive）")
            }
            compression = parsed
        }
        if let comp = str("compress") {
            guard let parsed = OVPNCompression.named("compress \(comp)") else {
                throw OVPNError.config("不支持的 compress「\(comp)」（只支持 lzo / stub）")
            }
            if compression == .none { compression = parsed }
        }

        let caText = try loadPEM(str("ca"), field: "ca")
        guard !caText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw OVPNError.config("缺少 ca 证书（内联 PEM 或文件路径）")
        }
        let certText = try loadPEM(str("cert"), field: "cert", required: false)
        let keyText = try loadPEM(str("key"), field: "key", required: false)
        if certText.isEmpty != keyText.isEmpty {
            throw OVPNError.config("cert 与 key 必须成对配置")
        }
        let username = str("username") ?? ""
        if certText.isEmpty && username.isEmpty {
            throw OVPNError.config("需要 cert+key（客户端证书）或 username（auth-user-pass）")
        }

        var tlsAuthKey: [UInt8]?
        var tlsCryptKey: [UInt8]?
        var tlsCryptV2: (material: [UInt8], wrapped: [UInt8])?
        let tlsAuthText = try loadPEM(str("tls-auth") ?? str("tlsAuth"), field: "tls-auth", required: false)
        let tlsCryptText = try loadPEM(str("tls-crypt") ?? str("tlsCrypt"), field: "tls-crypt", required: false)
        let tlsCryptV2Text = try loadPEM(str("tls-crypt-v2") ?? str("tlsCryptV2"), field: "tls-crypt-v2", required: false)
        if !tlsAuthText.isEmpty { tlsAuthKey = try ovpnDecodeStaticKey(tlsAuthText) }
        if !tlsCryptText.isEmpty { tlsCryptKey = try ovpnDecodeStaticKey(tlsCryptText) }
        if !tlsCryptV2Text.isEmpty {
            guard let decoded = ovpnDecodeTLSCryptV2ClientKey(tlsCryptV2Text) else {
                throw OVPNError.config("tls-crypt-v2 客户端 PEM 无法解析")
            }
            tlsCryptV2 = (material: decoded.keyMaterial, wrapped: decoded.wrappedKey)
        }
        let keyCount = [tlsAuthKey != nil, tlsCryptKey != nil, tlsCryptV2 != nil].filter { $0 }.count
        if keyCount > 1 {
            throw OVPNError.config("tls-auth / tls-crypt / tls-crypt-v2 只能三选一")
        }
        let keyDirection = str("key-direction") ?? str("keyDirection") ?? ""
        if !["", "0", "1"].contains(keyDirection) {
            throw OVPNError.config("key-direction 只能是 0 / 1 / 留空")
        }

        let routes = list("routes")
        let addresses = list("addresses") + list("address")
        let dns = list("dns")
        let mtu = int("mtu")
        if let mtu, mtu < 576 { throw OVPNError.config("mtu 不能小于 576") }
        let ping = int("ping")
        let pingRestart = int("ping-restart") ?? int("pingRestart")

        return OVPNClientConfiguration(host: host, port: UInt16(port), proto: proto,
                                       cipher: cipher, dataCiphers: dataCiphers,
                                       fallbackCipher: fallback, auth: auth,
                                       caPEM: caText, certPEM: certText, keyPEM: keyText,
                                       tlsAuthKey: tlsAuthKey, tlsCryptKey: tlsCryptKey,
                                       tlsCryptV2: tlsCryptV2, keyDirection: keyDirection,
                                       username: username, password: str("password") ?? "",
                                       routes: routes, addresses: addresses, dns: dns,
                                       mtu: mtu, ping: ping, pingRestart: pingRestart,
                                       compression: compression)
    }

    /// 内联 PEM 优先；否则当成文件路径。NE 是沙箱进程，只能读到容器/用户授权路径，
    /// 读不到时明确报错（不能静默当成空值，否则会变成「证书解析失败」）。
    private static func loadPEM(_ value: String?, field: String, required: Bool = true) throws -> String {
        guard let value, !value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            if required { throw OVPNError.config("缺少 \(field)") }
            return ""
        }
        if value.contains("-----BEGIN") { return value }
        let path = (value as NSString).expandingTildeInPath
        var candidates = [path]
        // 相对路径再试一次 App Group 容器：沙箱里的扩展读不到用户主目录，
        // 但 App 与扩展都能访问 Group Containers。
        if !path.hasPrefix("/"),
           let base = FileManager.default.containerURL(
               forSecurityApplicationGroupIdentifier: "KLU8GF65GP.com.alick.sdp-proxy") {
            candidates.append(base.appendingPathComponent(path).path)
        }
        for candidate in candidates {
            if let text = try? String(contentsOfFile: candidate, encoding: .utf8) { return text }
        }
        throw OVPNError.config("\(field) 既不是内联 PEM，也无法读取文件 \(path)")
    }

    /// 数据通道 cipher 协商。规则与 mihomo 的 NegotiateCipher 一致。
    func negotiateCipher(pushed: OVPNPushReply) throws -> OVPNCipher {
        func normalized(_ raw: String) -> OVPNCipher? { OVPNCipher.named(raw) }
        if pushed.dataCiphers.isEmpty && (pushed.cipher ?? "").isEmpty {
            return cipher
        }
        if !dataCiphers.isEmpty {
            let serverList = pushed.dataCiphers.isEmpty ? [pushed.cipher ?? ""] : pushed.dataCiphers
            for server in serverList {
                guard let serverCipher = normalized(server) else { continue }
                if dataCiphers.contains(serverCipher) { return serverCipher }
            }
            if let fallbackCipher { return fallbackCipher }
            throw OVPNError.config("客户端 data-ciphers \(dataCiphers.map(\.rawValue)) 与服务端 \(serverList) 没有交集")
        }
        if let raw = pushed.cipher, !raw.isEmpty {
            guard let serverCipher = normalized(raw) else {
                throw OVPNError.config("服务端推送的 cipher「\(raw)」不支持")
            }
            if serverCipher == cipher { return serverCipher }
            if let fallbackCipher { return fallbackCipher }
            return serverCipher
        }
        for raw in pushed.dataCiphers {
            if let serverCipher = normalized(raw) {
                if let fallbackCipher { return fallbackCipher }
                return serverCipher
            }
        }
        return cipher
    }

    func controlCryptor() throws -> OVPNControlCryptor? {
        if let tlsCryptV2 {
            return try OVPNTLSCryptV2(keyMaterial: tlsCryptV2.material,
                                      wrappedClientKey: tlsCryptV2.wrapped)
        }
        if let tlsCryptKey {
            return try OVPNTLSCrypt(staticKey: tlsCryptKey, client: true)
        }
        if let tlsAuthKey {
            return try OVPNTLSAuth(staticKey: tlsAuthKey, keyDirection: keyDirection, auth: auth)
        }
        return nil
    }
}

// MARK: - 传输（UDP / TCP）

/// 一条到 OpenVPN 服务端的物理连接。
///
/// 只负责「整包收发」：UDP 一个 datagram 就是一个 OpenVPN 包；TCP 按
/// OpenVPN 的 2 字节长度前缀分帧。
final class OVPNTransport: @unchecked Sendable {
    private let host: String
    private let port: UInt16
    private let proto: String
    private let queue = DispatchQueue(label: "sdp.ovpn.transport")
    private let condition = NSCondition()

    private var conn: NWConnection?
    private var ready = false
    private var failure: Error?
    private var closed = false
    private var tcpBuffer: [UInt8] = []
    private var udpSendErrors = 0

    /// 在 transport queue 上调用。data 是完整的 OpenVPN 包。
    var onPacket: ((Data) -> Void)?
    var onFailure: ((Error) -> Void)?

    init(host: String, port: UInt16, proto: String) {
        self.host = host
        self.port = port
        self.proto = proto
    }

    var isTCP: Bool { proto == "tcp" }

    func start() {
        let params: NWParameters
        if isTCP {
            let tcp = NWProtocolTCP.Options()
            tcp.noDelay = true
            params = NWParameters(tls: nil, tcp: tcp)
        } else {
            params = NWParameters(dtls: nil, udp: NWProtocolUDP.Options())
        }
        guard let nwPort = NWEndpoint.Port(rawValue: port) else {
            setFailure(OVPNError.config("端口无效 \(port)"))
            return
        }
        let conn = NWConnection(host: NWEndpoint.Host(host), port: nwPort, using: params)
        condition.lock(); self.conn = conn; condition.unlock()
        conn.stateUpdateHandler = { [weak self] state in
            guard let self else { return }
            switch state {
            case .ready:
                self.condition.lock()
                self.ready = true
                self.condition.broadcast()
                self.condition.unlock()
                self.receiveLoop()
            case .failed(let error):
                self.setFailure(OVPNError.tls("传输失败：\(error)"))
            case .cancelled:
                self.setFailure(OVPNError.closed)
            case .waiting(let error):
                Diag.log("openvpn", "\(self.host):\(self.port) 等待网络：\(error)")
            default:
                break
            }
        }
        conn.start(queue: queue)
    }

    /// 阻塞等待 ready。返回 nil 表示已就绪。
    func waitReady(timeout: TimeInterval) -> Error? {
        let deadline = Date().addingTimeInterval(timeout)
        condition.lock()
        defer { condition.unlock() }
        while !ready && failure == nil && !closed {
            if !condition.wait(until: deadline) { break }
        }
        if let failure { return failure }
        if ready { return nil }
        return OVPNError.timeout("连接 \(host):\(port) 超时")
    }

    func send(_ packet: Data) {
        condition.lock()
        let conn = self.conn
        let closed = self.closed
        condition.unlock()
        guard let conn, !closed, !packet.isEmpty else { return }

        var framed = packet
        if isTCP {
            guard packet.count <= 0xFFFF else {
                Diag.log("openvpn", "TCP 帧过大 \(packet.count)B，丢弃")
                return
            }
            var prefix = Data([UInt8((packet.count >> 8) & 0xFF), UInt8(packet.count & 0xFF)])
            prefix.append(packet)
            framed = prefix
        }
        conn.send(content: framed, contentContext: .defaultMessage, isComplete: true,
                  completion: .contentProcessed { [weak self] error in
            guard let error, let self else { return }
            if self.isTCP {
                self.setFailure(OVPNError.tls("发送失败：\(error)"))
                return
            }
            // UDP 的发送错误是逐包的（EMSGSIZE / EHOSTUNREACH 等），
            // 关掉整条连接会把一个过大的包升级成断线重连。
            self.condition.lock()
            self.udpSendErrors += 1
            let count = self.udpSendErrors
            self.condition.unlock()
            if count <= 5 || count % 500 == 0 {
                Diag.log("openvpn", "UDP 发送失败 #\(count)：\(error)")
            }
        })
    }

    func close() {
        condition.lock()
        if closed {
            condition.unlock()
            return
        }
        closed = true
        let conn = self.conn
        self.conn = nil
        condition.broadcast()
        condition.unlock()
        conn?.cancel()
    }

    private func setFailure(_ error: Error) {
        condition.lock()
        if failure == nil { failure = error }
        condition.broadcast()
        let closed = self.closed
        condition.unlock()
        if !closed { onFailure?(error) }
    }

    private func receiveLoop() {
        condition.lock()
        let conn = self.conn
        let closed = self.closed
        condition.unlock()
        guard let conn, !closed else { return }
        if isTCP {
            conn.receive(minimumIncompleteLength: 1, maximumLength: 65536) { [weak self] data, _, isComplete, error in
                guard let self else { return }
                if let data, !data.isEmpty {
                    self.tcpBuffer.append(contentsOf: data)
                    self.drainTCPFrames()
                }
                if let error {
                    self.setFailure(OVPNError.tls("接收失败：\(error)"))
                    return
                }
                if isComplete {
                    self.setFailure(OVPNError.closed)
                    return
                }
                self.receiveLoop()
            }
        } else {
            conn.receiveMessage { [weak self] data, _, _, error in
                guard let self else { return }
                if let data, !data.isEmpty { self.onPacket?(data) }
                if let error {
                    self.setFailure(OVPNError.tls("接收失败：\(error)"))
                    return
                }
                // UDP 的 receiveMessage 对每个 datagram 都返回 isComplete=true，
                // 它表示「这条消息完整」，不是连接关闭——不能用它判断退出。
                self.receiveLoop()
            }
        }
    }

    private func drainTCPFrames() {
        while tcpBuffer.count >= 2 {
            let size = Int(tcpBuffer[0]) << 8 | Int(tcpBuffer[1])
            guard size > 0 else {
                setFailure(OVPNError.protocolViolation("OpenVPN TCP 帧长度为 0"))
                return
            }
            guard tcpBuffer.count >= 2 + size else { return }
            let packet = Data(tcpBuffer[2..<(2 + size)])
            tcpBuffer.removeFirst(2 + size)
            onPacket?(packet)
        }
    }
}

// MARK: - 控制通道（reliability + ACK + 重传）

/// OpenVPN 的可靠控制通道。
///
/// 所有可变状态只在控制线程上访问（`pump` / `readTLS` / `writeTLS`）。
/// 传输层回调只做一件事：把整个 datagram 放进队列并唤醒。
final class OVPNControlChannel: @unchecked Sendable {
    private let transport: OVPNTransport
    let cryptor: OVPNControlCryptor?
    let localSession: [UInt8]

    private let condition = NSCondition()
    private var rawQueue: [Data] = []
    private var tlsInbox: [UInt8] = []

    private(set) var remoteSession: [UInt8] = []
    private(set) var keyID: UInt8 = 0
    private var closed = false
    private var terminalError: Error?

    private var sendMessage: UInt32 = 0
    private var recvMessage: UInt32 = 0
    private var pending: [UInt32: OVPNControlPacket] = [:]
    private var recvPending: [UInt32: OVPNControlPacket] = [:]
    private var ackPending: [UInt32] = []
    private var ackMRU: [UInt32] = []

    private var sendPacketID: UInt32 = 0
    private var sendPacketTime: UInt32 = 0
    private var lastRetransmit = Date.distantPast
    private var pendingSoftReset: OVPNControlPacket?
    private(set) var lastReceive = Date()

    // 控制通道的抗重放窗口（tls-auth / tls-crypt 的 packet-id + 时间戳）
    private var replaySeen = false
    private var replayTime: UInt32 = 0
    private var replayHigh: UInt32 = 0
    private var replaySlots = [Bool](repeating: false, count: OVPN.controlReplayWindow)

    init(transport: OVPNTransport, cryptor: OVPNControlCryptor?) {
        self.transport = transport
        self.cryptor = cryptor
        self.localSession = (try? ovpnRandomBytes(OVPN.sessionIDSize)) ?? [UInt8](repeating: 0, count: 8)
    }

    var initialResetOpcode: OVPNOpcode {
        cryptor is OVPNTLSCryptV2 ? .controlHardResetClientV3 : .controlHardResetClientV2
    }

    /// 传输层回调调用：入队并唤醒控制线程。
    func enqueue(_ packet: Data) {
        condition.lock()
        rawQueue.append(packet)
        condition.broadcast()
        condition.unlock()
    }

    func close(error: Error? = nil) {
        condition.lock()
        if terminalError == nil { terminalError = error }
        closed = true
        condition.broadcast()
        condition.unlock()
        transport.close()
    }

    var isClosed: Bool {
        condition.lock(); defer { condition.unlock() }
        return closed
    }

    // MARK: 发送

    /// 发 hard reset（客户端第一包）。
    func sendInitialReset() throws {
        try sendReliable(opcode: initialResetOpcode, payload: [])
    }

    /// 发 soft reset（重协商时使用）。
    func sendSoftReset() throws {
        try sendReliable(opcode: .controlSoftResetV1, payload: [])
    }

    func sendReliable(opcode: OVPNOpcode, payload: [UInt8]) throws {
        guard !isClosed else { throw OVPNError.closed }
        let messageID = sendMessage
        sendMessage &+= 1
        var packet = OVPNControlPacket(opcode: opcode, keyID: keyID, localSession: localSession)
        // 首包 hard reset 还没有 remote session，不能带 ACK
        if !remoteSession.isEmpty {
            packet.ackIDs = takeAcks(max: OVPN.controlSendAckMax)
            packet.ackRemoteSession = remoteSession
        }
        packet.messageID = messageID
        packet.payload = payload
        pending[messageID] = packet
        try write(packet)
    }

    private func write(_ packet: OVPNControlPacket) throws {
        guard sendPacketID < UInt32.max else {
            throw OVPNError.crypto("控制通道 packet id 用尽")
        }
        sendPacketID &+= 1
        if sendPacketTime == 0 {
            sendPacketTime = UInt32(clamping: Int(Date().timeIntervalSince1970))
        }
        var encoded = try packet.encode(cryptor: cryptor, packetID: sendPacketID, unixTime: sendPacketTime)
        // tls-crypt-v2：首包（V3 hard reset）后面要附加 wrapped client key，
        // 服务端用它解出本客户端的会话密钥。
        if let v2 = cryptor as? OVPNTLSCryptV2,
           packet.opcode == .controlHardResetClientV3, packet.messageID == 0 {
            encoded.append(contentsOf: v2.wrappedClientKey)
        }
        transport.send(Data(encoded))
    }

    private func takeAcks(max: Int) -> [UInt32] {
        if !ackPending.isEmpty {
            let n = min(max, ackPending.count)
            for id in ackPending.prefix(n) {
                ackMRU.removeAll { $0 == id }
                ackMRU.insert(id, at: 0)
            }
            if ackMRU.count > OVPN.reliableAckSize { ackMRU.removeLast(ackMRU.count - OVPN.reliableAckSize) }
            ackPending.removeFirst(n)
        }
        return Array(ackMRU.prefix(max))
    }

    private func flushAcks() throws {
        guard !ackPending.isEmpty, !remoteSession.isEmpty else { return }
        let acks = takeAcks(max: OVPN.reliableAckSize)
        var packet = OVPNControlPacket(opcode: .ackV1, keyID: keyID, localSession: localSession)
        packet.ackIDs = acks
        packet.ackRemoteSession = remoteSession
        try write(packet)
    }

    private func retransmitIfNeeded() throws {
        guard !pending.isEmpty, Date().timeIntervalSince(lastRetransmit) >= 1.0 else { return }
        lastRetransmit = Date()
        let acks = takeAcks(max: OVPN.controlSendAckMax)
        for packet in pending.values.sorted(by: { $0.messageID < $1.messageID }) {
            var copy = packet
            copy.ackIDs = acks
            copy.ackRemoteSession = remoteSession
            try write(copy)
        }
    }

    // MARK: 接收

    /// 处理队列里的控制包，直到 tlsInbox 有数据 / 软重置 / 到 deadline。
    func pump(deadline: Date, stopOnSoftReset: Bool) throws {
        while true {
            let raws: [Data] = {
                condition.lock()
                let out = rawQueue
                rawQueue.removeAll()
                condition.unlock()
                return out
            }()
            for raw in raws { process(raw) }

            if let terminalError { throw terminalError }
            try flushAcks()
            try retransmitIfNeeded()
            if !tlsInbox.isEmpty { return }
            if stopOnSoftReset && pendingSoftReset != nil { return }

            let now = Date()
            if now >= deadline { return }
            // 最多睡 0.5s：keepalive/重传都要在这个粒度上被驱动
            let wake = min(deadline, now.addingTimeInterval(0.5))
            condition.lock()
            if rawQueue.isEmpty && !closed {
                condition.wait(until: wake)
            }
            let wasClosed = closed
            condition.unlock()
            if wasClosed { throw terminalError ?? OVPNError.closed }
        }
    }

    private func process(_ raw: Data) {
        let bytes = [UInt8](raw)
        guard !bytes.isEmpty else { return }
        let decoded: (packet: OVPNControlPacket, packetID: UInt32, unixTime: UInt32)
        do {
            decoded = try OVPNControlPacket.decode(cryptor: cryptor, packet: bytes)
        } catch {
            // UDP 上坏包/重放包按丢包处理，不能打断 TLS 流
            return
        }
        let packet = decoded.packet

        if cryptor != nil {
            guard checkReplay(packetID: decoded.packetID, unixTime: decoded.unixTime) else { return }
        }

        // 首个服务端 reset 决定 remote session id
        if remoteSession.isEmpty {
            let initial = (packet.opcode == .controlHardResetServerV2 || packet.opcode == .controlHardResetServerV1)
                && packet.keyID == keyID && packet.messageID == 0
            guard initial else { return }
            if packet.opcode == .controlHardResetServerV1 {
                terminalError = OVPNError.protocolViolation("服务端使用 key method 1（不支持），需要 OpenVPN 2.4+ 的 key method 2")
                return
            }
            remoteSession = packet.localSession
        }
        guard packet.localSession == remoteSession else { return }

        for ack in packet.ackIDs { pending.removeValue(forKey: ack) }
        lastReceive = Date()

        if packet.opcode == .controlSoftResetV1 {
            let expected = OVPN.nextKeyID(keyID)
            if packet.keyID == expected && packet.messageID == 0 && pendingSoftReset == nil {
                var reset = packet
                reset.receivedAt = Date()
                pendingSoftReset = reset
            }
            return
        }
        // 旧 epoch 的控制包不能喂给新 TLS 会话
        guard packet.keyID == keyID else { return }

        if packet.opcode == .ackV1 {
            return
        }
        guard packet.opcode.hasMessageID else { return }

        if isMessageBefore(packet.messageID, recvMessage) {
            // 已投递过的重传：重新 ACK，但不再投递
            noteAck(packet.messageID)
            return
        }
        if packet.messageID == recvMessage {
            noteAck(packet.messageID)
            deliver(packet)
            recvMessage &+= 1
            drainInOrder()
            return
        }
        // 乱序但仍在窗口内：缓存并 ACK
        if packet.messageID &- recvMessage < UInt32(OVPN.reliableCapacity),
           recvPending.count < OVPN.reliableCapacity,
           recvPending[packet.messageID] == nil {
            recvPending[packet.messageID] = packet
            noteAck(packet.messageID)
        }
    }

    private func drainInOrder() {
        while let packet = recvPending[recvMessage] {
            recvPending.removeValue(forKey: recvMessage)
            deliver(packet)
            recvMessage &+= 1
        }
    }

    private func deliver(_ packet: OVPNControlPacket) {
        guard packet.opcode == .controlV1, !packet.payload.isEmpty else { return }
        tlsInbox.append(contentsOf: packet.payload)
    }

    private func noteAck(_ messageID: UInt32) {
        if !ackPending.contains(messageID) { ackPending.append(messageID) }
    }

    /// 32 位回绕安全的「a 在 b 之前」判断。
    private func isMessageBefore(_ a: UInt32, _ b: UInt32) -> Bool {
        b &- a < UInt32(1) << 31 && b != a
    }

    private func checkReplay(packetID: UInt32, unixTime: UInt32) -> Bool {
        guard packetID != 0 else { return false }
        if !replaySeen || unixTime > replayTime {
            replaySeen = true
            replayTime = unixTime
            replayHigh = packetID
            replaySlots = [Bool](repeating: false, count: OVPN.controlReplayWindow)
            replaySlots[0] = true
            return true
        }
        if unixTime < replayTime { return false }
        if packetID > replayHigh {
            let shift = packetID &- replayHigh
            if shift >= UInt32(OVPN.controlReplayWindow) {
                replaySlots = [Bool](repeating: false, count: OVPN.controlReplayWindow)
            } else {
                var shifted = [Bool](repeating: false, count: OVPN.controlReplayWindow)
                for i in 0..<(OVPN.controlReplayWindow - Int(shift)) {
                    shifted[i + Int(shift)] = replaySlots[i]
                }
                replaySlots = shifted
            }
            replayHigh = packetID
            replaySlots[0] = true
            return true
        }
        let diff = replayHigh &- packetID
        guard diff < UInt32(OVPN.controlReplayWindow) else { return false }
        if replaySlots[Int(diff)] { return false }
        replaySlots[Int(diff)] = true
        return true
    }

    // MARK: TLS 字节流

    /// 读 TLS 明文字节。返回 nil 表示 deadline 到 / 通道关闭。
    func readTLS(max: Int, deadline: Date) -> [UInt8]? {
        while tlsInbox.isEmpty {
            if isClosed { return nil }
            let now = Date()
            if now >= deadline { return nil }
            do {
                try pump(deadline: min(deadline, now.addingTimeInterval(0.5)), stopOnSoftReset: false)
            } catch {
                // 控制通道内部错误（packet id 用尽 / 写失败）必须让 TLS 层
                // 也看到关闭，否则握手会一直等下去。
                close(error: error)
                return nil
            }
        }
        let n = min(max, tlsInbox.count)
        let out = Array(tlsInbox.prefix(n))
        tlsInbox.removeFirst(n)
        return out
    }

    func writeTLS(_ data: [UInt8]) throws {
        var offset = 0
        while offset < data.count {
            let end = min(offset + OVPN.maxTLSControlPayload, data.count)
            try sendReliable(opcode: .controlV1, payload: Array(data[offset..<end]))
            offset = end
        }
    }

    /// 重协商：切到新的 key epoch 并清空可靠层状态。
    func adoptEpoch(_ newKeyID: UInt8) {
        keyID = newKeyID & OVPN.keyIDMask
        sendMessage = 0
        recvMessage = 0
        ackPending.removeAll()
        ackMRU.removeAll()
        pending.removeAll()
        recvPending.removeAll()
        tlsInbox.removeAll()
        pendingSoftReset = nil
        lastRetransmit = .distantPast
    }

    func markReceived(_ messageID: UInt32) {
        noteAck(messageID)
        if messageID &+ 1 != recvMessage {
            recvMessage = messageID &+ 1
        }
        recvPending.removeValue(forKey: messageID)
    }

    func takePendingSoftReset() -> OVPNControlPacket? {
        let packet = pendingSoftReset
        pendingSoftReset = nil
        return packet
    }

    func discardTLSInbox() { tlsInbox.removeAll() }
}

// MARK: - TLS（SecureTransport over 控制通道）

/// SecureTransport 的读写回调。`SSLConnectionRef` 里放的是未持有引用的 self。
private let ovpnTLSReadCallback: SSLReadFunc = { connection, data, length in
    let tls = Unmanaged<OVPNTLSConnection>.fromOpaque(connection).takeUnretainedValue()
    return tls.handleRead(data, length: length)
}

private let ovpnTLSWriteCallback: SSLWriteFunc = { connection, data, length in
    let tls = Unmanaged<OVPNTLSConnection>.fromOpaque(connection).takeUnretainedValue()
    return tls.handleWrite(data, length: length)
}

/// 跑在 OpenVPN 控制通道之上的 TLS 客户端。
///
/// 为什么必须用 SecureTransport：OpenVPN 的 TLS 握手不是跑在 TCP 上，而是
/// 作为可靠控制通道（自定义 ACK/重传）里的字节流。Network.framework 的 TLS
/// 只能挂在 NWConnection 的 transport 上，无法塞进这条自定义通道。
/// SecureTransport 的 `SSLSetIOFuncs` 恰好允许把 TLS 的读写接到任意字节流。
///
/// 限制：SecureTransport 最高只支持 TLS 1.2（macOS 27 也不支持 1.3）。
final class OVPNTLSConnection: @unchecked Sendable {
    private let control: OVPNControlChannel
    private var context: SSLContext?
    private var deadline = Date.distantFuture
    private let lock = NSLock()
    private var closed = false
    private var failure: Error?
    /// SecureTransport 的读回调要求「一次填满它要的字节数」，不能像 socket 那样
    /// 返回短读。凑不满时先把已有的字节留在这里，并通过 errSSLWouldBlock 让
    /// 上层重试。
    private var pendingTLSRead: [UInt8] = []

    init(control: OVPNControlChannel, ca: [SecCertificate], identity: SecIdentity?,
         certificateChain: [SecCertificate] = []) throws {
        self.control = control
        self.ovpnCAAnchors = ca
        guard let ctx = SSLCreateContext(nil, .clientSide, .streamType) else {
            throw OVPNError.tls("SSLCreateContext 失败")
        }
        self.context = ctx
        SSLSetIOFuncs(ctx, ovpnTLSReadCallback, ovpnTLSWriteCallback)
        SSLSetConnection(ctx, Unmanaged.passUnretained(self).toOpaque())
        // 由我们自己验证证书链：OpenVPN 的 CA 是私有的，不能走系统根证书；
        // 同时也要避免 SecureTransport 用系统策略（例如证书有效期上限）拒绝
        // 常见的 10 年期 OpenVPN 证书。
        SSLSetSessionOption(ctx, .breakOnServerAuth, true)
        SSLSetProtocolVersionMin(ctx, .tlsProtocol12)
        SSLSetProtocolVersionMax(ctx, .tlsProtocol12)
        if let identity {
            // certRefs[0] 必须是 identity，其余是证书链。只给 identity 在部分
            // 服务端（会同时发 CertificateRequest）上会触发 errSecParam。
            let refs: [AnyObject] = [identity] + certificateChain
            let status = SSLSetCertificate(ctx, refs as CFArray)
            guard status == errSecSuccess else {
                throw OVPNError.tls("设置客户端证书失败 \(status)")
            }
        }
    }

    func handshake(deadline: Date) throws {
        lock.lock(); self.deadline = deadline; lock.unlock()
        guard let context else { throw OVPNError.closed }
        while true {
            if let failure { throw failure }
            let status = SSLHandshake(context)
            switch status {
            case errSecSuccess:
                return
            case OSStatus(-9841): // errSSLPeerAuthCompleted (breakOnServerAuth)
                try evaluatePeerTrust(context)
            case errSSLWouldBlock:
                if Date() >= deadline { throw OVPNError.timeout("TLS 握手超时") }
                // 正常路径下 read 回调会阻塞到有数据；这里只是防御性让步，
                // 避免极端情况下空转
                usleep(2000)
            case errSSLClosedGraceful, errSSLClosedAbort, errSSLClosedNoNotify:
                throw failure ?? OVPNError.closed
            default:
                throw failure ?? OVPNError.tls("TLS 握手失败 status=\(status)")
            }
        }
    }

    private func evaluatePeerTrust(_ context: SSLContext) throws {
        var trust: SecTrust?
        let status = SSLCopyPeerTrust(context, &trust)
        guard status == errSecSuccess, let trust else {
            throw OVPNError.tls("拿不到服务端证书链 \(status)")
        }
        // 用 basic X509 策略：只验证链和有效期，不附加系统 TLS 策略
        // （系统策略会拒绝 OpenVPN 常见的 10 年期证书，也不会校验主机名）。
        SecTrustSetPolicies(trust, SecPolicyCreateBasicX509())
        let anchors = ovpnCAAnchors
        if !anchors.isEmpty {
            SecTrustSetAnchorCertificates(trust, anchors as CFArray)
            SecTrustSetAnchorCertificatesOnly(trust, true)
        }
        var error: CFError?
        guard SecTrustEvaluateWithError(trust, &error) else {
            throw OVPNError.tls("服务端证书校验失败：\(error.map { String(describing: $0) } ?? "unknown")")
        }
    }

    private var ovpnCAAnchors: [SecCertificate] = []

    func read(max: Int, deadline: Date) throws -> [UInt8]? {
        guard let context else { throw OVPNError.closed }
        lock.lock(); self.deadline = deadline; lock.unlock()
        while true {
            var buffer = [UInt8](repeating: 0, count: max)
            var processed = 0
            let status = buffer.withUnsafeMutableBytes { raw -> OSStatus in
                guard let base = raw.baseAddress else { return errSSLInternal }
                return SSLRead(context, base, max, &processed)
            }
            if let failure { throw failure }
            switch status {
            case errSecSuccess:
                if processed > 0 { return Array(buffer.prefix(processed)) }
                if Date() >= deadline { return nil }
            case errSSLWouldBlock:
                if processed > 0 { return Array(buffer.prefix(processed)) }
                // read 回调只在 deadline 到或通道关闭时返回 wouldBlock
                return nil
            case errSSLClosedGraceful, errSSLClosedNoNotify:
                throw OVPNError.closed
            case errSSLClosedAbort:
                throw failure ?? OVPNError.closed
            default:
                throw failure ?? OVPNError.tls("TLS 读取失败 status=\(status)")
            }
        }
    }

    func write(_ data: [UInt8], deadline: Date) throws {
        guard let context else { throw OVPNError.closed }
        lock.lock(); self.deadline = deadline; lock.unlock()
        var offset = 0
        while offset < data.count {
            var written = 0
            let status = data.withUnsafeBytes { raw in
                SSLWrite(context, raw.baseAddress!.advanced(by: offset), data.count - offset, &written)
            }
            if let failure { throw failure }
            switch status {
            case errSecSuccess:
                offset += written
                if written == 0 { throw OVPNError.tls("TLS 写入没有进展") }
            case errSSLWouldBlock:
                offset += written
                if Date() >= deadline { throw OVPNError.timeout("TLS 写入超时") }
            default:
                throw failure ?? OVPNError.tls("TLS 写入失败 status=\(status)")
            }
        }
    }

    func close() {
        // 不能在这里调用 SSLClose：它可能与控制线程正在进行的 SSLRead 并发，
        // SecureTransport 的 context 不是线程安全的。标记关闭后由读回调
        // 返回 errSSLClosedAbort，上层结束时对象释放即可。
        lock.lock()
        closed = true
        lock.unlock()
    }

    func negotiated(protocolVersion: inout SSLProtocol, cipher: inout SSLCipherSuite) {
        guard let context else { return }
        SSLGetNegotiatedProtocolVersion(context, &protocolVersion)
        SSLGetNegotiatedCipher(context, &cipher)
    }

    // MARK: IO 回调

    fileprivate func handleRead(_ data: UnsafeMutableRawPointer, length: UnsafeMutablePointer<Int>) -> OSStatus {
        lock.lock()
        let wanted = length.pointee
        let deadline = self.deadline
        let closed = self.closed
        lock.unlock()
        guard !closed, wanted > 0 else {
            length.pointee = 0
            return errSSLClosedAbort
        }

        var buffer: [UInt8] = []
        lock.lock()
        if !pendingTLSRead.isEmpty {
            let take = min(wanted, pendingTLSRead.count)
            buffer = Array(pendingTLSRead.prefix(take))
            pendingTLSRead.removeFirst(take)
        }
        lock.unlock()

        // SecureTransport 期望回调把 length 个字节填满；短读会被它当成
        // errSecParam。内部循环一直读到够为止（或 deadline/关闭）。
        while buffer.count < wanted {
            let need = wanted - buffer.count
            guard let chunk = control.readTLS(max: need, deadline: deadline), !chunk.isEmpty else {
                lock.lock()
                pendingTLSRead.insert(contentsOf: buffer, at: 0)
                lock.unlock()
                length.pointee = 0
                if control.isClosed {
                    lock.lock()
                    if failure == nil { failure = OVPNError.closed }
                    lock.unlock()
                    return errSSLClosedAbort
                }
                return errSSLWouldBlock
            }
            buffer.append(contentsOf: chunk)
        }

        buffer.withUnsafeBytes { raw in
            if let base = raw.baseAddress {
                data.copyMemory(from: base, byteCount: wanted)
            }
        }
        length.pointee = wanted
        return errSecSuccess
    }

    fileprivate func handleWrite(_ data: UnsafeRawPointer, length: UnsafeMutablePointer<Int>) -> OSStatus {
        lock.lock()
        let count = length.pointee
        let closed = self.closed
        lock.unlock()
        guard !closed, count > 0 else {
            length.pointee = 0
            return errSSLClosedAbort
        }
        let bytes = [UInt8](UnsafeRawBufferPointer(start: data, count: count))
        do {
            try control.writeTLS(bytes)
            length.pointee = count
            return errSecSuccess
        } catch {
            if failure == nil { failure = error }
            length.pointee = 0
            return errSSLClosedAbort
        }
    }
}

// MARK: - 客户端证书（临时钥匙串）

/// 把 PEM 的 cert+key 变成 SecIdentity，供 SecureTransport 使用。
///
/// 为什么要临时钥匙串：`SSLSetCertificate` 只接受 SecIdentity，而
/// SecIdentity 必须由「同一钥匙串里的证书 + 私钥」构成。macOS 的
/// `SecItemImport` 不能只放内存，最干净的做法是建一个进程私有的临时
/// 钥匙串，停止时删掉——不污染用户登录钥匙串，也不会弹授权框。
final class OVPNClientIdentity: @unchecked Sendable {
    let identity: SecIdentity
    let certificates: [SecCertificate]
    private let keychain: SecKeychain
    private let path: String
    private var cleaned = false
    private let cleanupLock = NSLock()

    init(certPEM: String, keyPEM: String) throws {
        guard !certPEM.isEmpty, !keyPEM.isEmpty else {
            throw OVPNError.config("客户端证书/私钥为空")
        }
        let certs = OVPNClientIdentity.certificates(fromPEM: certPEM)
        guard let leaf = certs.first else {
            throw OVPNError.config("客户端证书 PEM 无法解析")
        }
        let dir = FileManager.default.temporaryDirectory
        let p = dir.appendingPathComponent("sdp-ovpn-\(UUID().uuidString).keychain-db").path
        var keychain: SecKeychain?
        let password = UUID().uuidString
        var status = SecKeychainCreate(p, UInt32(password.utf8.count), password, false, nil, &keychain)
        guard status == errSecSuccess, let kc = keychain else {
            throw OVPNError.config("创建临时钥匙串失败 \(status)")
        }
        self.keychain = kc
        self.path = p
        self.certificates = certs

        status = OVPNClientIdentity.importItem(certPEM, type: .itemTypeCertificate, into: kc)
        guard status == errSecSuccess else {
            try? FileManager.default.removeItem(atPath: p)
            throw OVPNError.config("导入客户端证书失败 \(status)")
        }
        status = OVPNClientIdentity.importItem(keyPEM, type: .itemTypePrivateKey, into: kc)
        guard status == errSecSuccess else {
            try? FileManager.default.removeItem(atPath: p)
            throw OVPNError.config("导入客户端私钥失败 \(status)")
        }
        var identity: SecIdentity?
        status = SecIdentityCreateWithCertificate(kc, leaf, &identity)
        guard status == errSecSuccess, let identity else {
            try? FileManager.default.removeItem(atPath: p)
            throw OVPNError.config("组合客户端身份失败 \(status)")
        }
        self.identity = identity
    }

    deinit { cleanup() }

    func cleanup() {
        cleanupLock.lock(); defer { cleanupLock.unlock() }
        guard !cleaned else { return }
        cleaned = true
        SecKeychainDelete(keychain)
        try? FileManager.default.removeItem(atPath: path)
    }

    private static func importItem(_ pem: String, type: SecExternalItemType,
                                   into keychain: SecKeychain) -> OSStatus {
        var format = SecExternalFormat.formatUnknown
        var itemType = type
        var items: CFArray?
        return SecItemImport(Data(pem.utf8) as CFData, nil, &format, &itemType, [],
                             nil, keychain, &items)
    }

    static func certificates(fromPEM text: String) -> [SecCertificate] {
        var out: [SecCertificate] = []
        var searchStart = text.startIndex
        while let begin = text.range(of: "-----BEGIN CERTIFICATE-----", range: searchStart..<text.endIndex),
              let end = text.range(of: "-----END CERTIFICATE-----", range: begin.upperBound..<text.endIndex) {
            let body = text[begin.upperBound..<end.lowerBound]
                .components(separatedBy: .whitespacesAndNewlines).joined()
            if let der = Data(base64Encoded: body),
               let cert = SecCertificateCreateWithData(nil, der as CFData) {
                out.append(cert)
            }
            searchStart = end.upperBound
        }
        return out
    }
}

// MARK: - 数据通道集合（含 rekey 的旧密钥过渡）

final class OVPNActiveChannels: @unchecked Sendable {
    private let lock = NSLock()
    private var byKey: [UInt8: OVPNDataChannel] = [:]
    private var current: OVPNDataChannel?
    private var outbound: OVPNDataChannel?
    private var outboundStart = Date()
    private var retiringKeyID: UInt8?
    private var retiringExpiry: Date?

    func reset() {
        lock.lock()
        byKey.removeAll()
        current = nil
        outbound = nil
        retiringKeyID = nil
        retiringExpiry = nil
        lock.unlock()
    }

    func install(_ channel: OVPNDataChannel, transitionWindow: TimeInterval = OVPN.transitionWindow) {
        lock.lock()
        let old = current
        current = channel
        if old != nil {
            // 重协商后出向仍用旧密钥，直到收到新密钥的包证明对端已激活
            // （OpenVPN 的 deferred auth / lame-duck 行为）
            outbound = old
        } else {
            outbound = channel
        }
        outboundStart = Date()
        if let old {
            byKey[old.keyID] = old
            retiringKeyID = old.keyID
            retiringExpiry = Date().addingTimeInterval(transitionWindow)
        }
        byKey[channel.keyID] = channel
        for id in Array(byKey.keys) where id != channel.keyID && id != old?.keyID {
            byKey.removeValue(forKey: id)
        }
        lock.unlock()
    }

    func outboundChannel() -> OVPNDataChannel? {
        lock.lock()
        defer { lock.unlock() }
        pruneLocked()
        guard let cur = current else { return outbound }
        if let out = outbound, out.keyID != cur.keyID {
            let retiringExpired = retiringExpiry.map { Date() > $0 } ?? false
            if cur.peerActive || Date().timeIntervalSince(outboundStart) >= OVPN.authDeferredExpire || retiringExpired {
                outbound = cur
                outboundStart = Date()
            }
        }
        return outbound ?? cur
    }

    /// 按 key id 找到对应 epoch 并解密；未知/过期 epoch 直接丢弃。
    func decrypt(_ packet: [UInt8]) -> (plain: [UInt8], channel: OVPNDataChannel)? {
        guard !packet.isEmpty, let (opcode, keyID) = Optional(OVPN.parseOpcode(packet[0])).map({ ($0.opcode, $0.keyID) }),
              opcode == .dataV1 || opcode == .dataV2 else { return nil }
        lock.lock()
        pruneLocked()
        let channel = byKey[keyID]
        let isCurrent = channel != nil && channel === current
        lock.unlock()
        guard let channel else { return nil }
        do {
            let plain = try channel.decrypt(packet)
            if isCurrent { channel.markPeerActive() }
            return (plain, channel)
        } catch {
            return nil
        }
    }

    private func pruneLocked() {
        if let expiry = retiringExpiry, Date() > expiry, let id = retiringKeyID {
            byKey.removeValue(forKey: id)
            retiringKeyID = nil
            retiringExpiry = nil
            if outbound?.keyID == id { outbound = current }
        }
    }
}

// MARK: - 延迟探测

/// 与 WG 相同的思路：往隧道里塞一个 TCP SYN，对端必然回 RST/SYN-ACK，
/// 在数据面解密循环里配对并算 RTT。OpenVPN 的数据通道本身没有 ping 应答，
/// 所以不能靠 keepalive ping 测 RTT。
final class OVPNProbe: @unchecked Sendable {
    static let shared = OVPNProbe()

    private struct Pending {
        let engine: String
        let sent: Date
        let source: UInt32
        let target: UInt32
    }

    private var nextPort: UInt16 = 43000
    private var pending: [UInt16: Pending] = [:]
    private let lock = NSLock()

    private init() {}

    func makeProbe(engine: String, target: String, source: String) -> Data? {
        guard let src = IPPrefix.parseIP(source), let dst = IPPrefix.parseIP(target) else { return nil }
        lock.lock()
        nextPort = nextPort >= 44000 ? 43000 : nextPort + 1
        let srcPort = nextPort
        pending[srcPort] = Pending(engine: engine, sent: Date(), source: src, target: dst)
        if pending.count > 64 {
            if let oldest = pending.min(by: { $0.value.sent < $1.value.sent }) {
                pending.removeValue(forKey: oldest.key)
            }
        }
        lock.unlock()
        return Self.buildSYN(src: source, dst: target, srcPort: srcPort)
    }

    func handleReply(_ packet: Data, engine: String) -> Bool {
        guard let dstPort = IPPrefix.destinationPort(of: packet),
              let src = IPPrefix.source(of: packet),
              let dst = IPPrefix.destination(of: packet) else { return false }
        lock.lock()
        guard let entry = pending[dstPort], entry.source == dst, entry.target == src,
              entry.engine == engine else {
            lock.unlock()
            return false
        }
        pending.removeValue(forKey: dstPort)
        lock.unlock()
        let rtt = Date().timeIntervalSince(entry.sent)
        LatencyStore.shared.report(engine: engine, rtt: rtt)
        Diag.log("latency", "\(engine) OpenVPN SYN 往返 \(Int(rtt * 1000))ms")
        return true
    }

    func sweep() {
        lock.lock(); defer { lock.unlock() }
        let now = Date()
        pending = pending.filter { now.timeIntervalSince($0.value.sent) < 3 }
    }

    private static func buildSYN(src: String, dst: String, srcPort: UInt16) -> Data? {
        guard let s = IPPrefix.parseIP(src), let d = IPPrefix.parseIP(dst) else { return nil }
        let srcBytes = withUnsafeBytes(of: s) { Array($0) }
        let dstBytes = withUnsafeBytes(of: d) { Array($0) }
        let dstPort: UInt16 = 9
        let seq = UInt32.random(in: 1...UInt32.max)
        var tcp: [UInt8] = []
        tcp += [UInt8(srcPort >> 8), UInt8(srcPort & 0xFF)]
        tcp += [UInt8(dstPort >> 8), UInt8(dstPort & 0xFF)]
        tcp += [UInt8(seq >> 24), UInt8((seq >> 16) & 0xFF), UInt8((seq >> 8) & 0xFF), UInt8(seq & 0xFF)]
        tcp += [0, 0, 0, 0]
        tcp += [0x50, 0x02]
        tcp += [0xFF, 0xFF, 0, 0, 0, 0]
        let pseudo = srcBytes + dstBytes + [0, 6, 0, 20]
        var sum: UInt32 = 0
        var i = 0
        while i < pseudo.count { sum += UInt32(pseudo[i]) << 8 | UInt32(pseudo[i + 1]); i += 2 }
        i = 0
        while i < tcp.count { sum += UInt32(tcp[i]) << 8 | UInt32(tcp[i + 1]); i += 2 }
        while sum >> 16 != 0 { sum = (sum & 0xFFFF) + (sum >> 16) }
        let ck = UInt16(~sum & 0xFFFF)
        tcp[16] = UInt8(ck >> 8)
        tcp[17] = UInt8(ck & 0xFF)

        let totalLen = 20 + tcp.count
        var out: [UInt8] = [0x45, 0x00, UInt8(totalLen >> 8), UInt8(totalLen & 0xFF),
                            0x00, 0x00, 0x00, 0x00, 64, 6, 0x00, 0x00]
        out += srcBytes
        out += dstBytes
        out += tcp
        var ipSum: UInt32 = 0
        i = 0
        while i < 20 { ipSum += UInt32(out[i]) << 8 | UInt32(out[i + 1]); i += 2 }
        while ipSum >> 16 != 0 { ipSum = (ipSum & 0xFFFF) + (ipSum >> 16) }
        let ipCk = UInt16(~ipSum & 0xFFFF)
        out[10] = UInt8(ipCk >> 8)
        out[11] = UInt8(ipCk & 0xFF)
        return Data(out)
    }
}

// MARK: - 客户端

/// 一次 OpenVPN 会话（含重连与重协商）。
final class OVPNClient: @unchecked Sendable {
    private let config: OVPNClientConfiguration
    private let engineName: String
    private let queue = DispatchQueue(label: "sdp.ovpn.client")
    private let stopCondition = NSCondition()

    private var stopped = false
    private var finished = false
    private var transport: OVPNTransport?
    private var control: OVPNControlChannel?
    private var tls: OVPNTLSConnection?
    private var identity: OVPNClientIdentity?
    private var caCerts: [SecCertificate] = []
    private let channels = OVPNActiveChannels()

    private var tlsBuffer: [UInt8] = []
    /// 已建立阶段收到的 push-continuation 分段（极少见）
    private var establishedPushPending: OVPNPushReply?
    private var push: OVPNPushReply?
    private var authUser: String
    private var authPass: String
    private var pingInterval: Int = 0
    private var pingRestart: Int = 0
    /// 数据通道最近一次成功发送/接收的时间。发送在 dispatcher 线程、
    /// 接收在 transport 线程、keepalive 判定在控制线程，因此由 stateLock 保护。
    private var lastDataSend = Date()
    private var lastDataReceive = Date()

    private let stateLock = NSLock()
    private var established = false
    private var lastError: String?
    private var stateCipher: String?
    private var stateLocalIP: String?
    private var statePeerID: UInt32 = OVPN.peerIDUnset
    private var stateKeyID: UInt8 = 0
    private var stateCompression: OVPNCompression = .none
    private var rxPackets = 0
    private var txPackets = 0
    private var rxBytes = 0
    private var txBytes = 0
    private var lastReceiveAt = Date()

    var onPacket: ((Data) -> Void)?
    var onReady: ((OVPNPushReply) -> Void)?
    var onStateChange: ((Bool) -> Void)?

    init(config: OVPNClientConfiguration, name: String) {
        self.config = config
        self.engineName = name
        self.authUser = config.username
        self.authPass = config.password
    }

    func start() {
        queue.async { [weak self] in self?.runLoop() }
    }

    func stop() {
        stopCondition.lock()
        stopped = true
        stopCondition.broadcast()
        stopCondition.unlock()
        control?.close(error: OVPNError.closed)
        transport?.close()
        // 控制线程退出前它可能还在用临时钥匙串里的身份；等它收尾（最多 1s），
        // 再把私钥从磁盘删掉——NE 进程随时可能被系统直接杀掉，不能只依赖
        // runLoop 末尾的清理。
        stopCondition.lock()
        let deadline = Date().addingTimeInterval(1)
        while !finished, stopCondition.wait(until: deadline) {}
        stopCondition.unlock()
        identity?.cleanup()
    }

    func deliver(_ packet: Data) {
        guard !packet.isEmpty else { return }
        guard let channel = channels.outboundChannel() else { return }
        do {
            let encrypted = try channel.encrypt([UInt8](packet))
            transport?.send(Data(encrypted))
            stateLock.lock()
            lastDataSend = Date()
            txPackets += 1
            txBytes += packet.count
            let seq = txPackets
            stateLock.unlock()
            if seq <= 8 || seq % 2000 == 0 {
                Diag.log("openvpn", "\(engineName) 发送 #\(seq) \(packet.count)B keyID=\(channel.keyID)")
            }
        } catch {
            Diag.log("openvpn", "\(engineName) 加密失败：\(error.localizedDescription)")
        }
    }

    struct Health {
        var established: Bool
        var lastReceive: Date
        var lastError: String?
        var cipher: String?
        var localIP: String?
        var peerID: UInt32
        var keyID: UInt8
        var rxPackets: Int
        var txPackets: Int
        var rxBytes: Int
        var txBytes: Int
    }

    func health() -> Health {
        stateLock.lock(); defer { stateLock.unlock() }
        return Health(established: established, lastReceive: lastReceiveAt, lastError: lastError,
                      cipher: stateCipher, localIP: stateLocalIP, peerID: statePeerID,
                      keyID: stateKeyID, rxPackets: rxPackets, txPackets: txPackets,
                      rxBytes: rxBytes, txBytes: txBytes)
    }

    // MARK: 会话循环

    private func runLoop() {
        defer {
            stopCondition.lock()
            finished = true
            stopCondition.broadcast()
            stopCondition.unlock()
        }
        stopCondition.lock()
        let alreadyStopped = stopped
        stopCondition.unlock()
        guard !alreadyStopped else { return }

        do {
            caCerts = OVPNClientIdentity.certificates(fromPEM: config.caPEM)
            guard !caCerts.isEmpty else { throw OVPNError.config("ca 里没有可解析的证书") }
            if !config.certPEM.isEmpty {
                identity = try OVPNClientIdentity(certPEM: config.certPEM, keyPEM: config.keyPEM)
            }
        } catch {
            recordError(error)
            return
        }

        var backoff: TimeInterval = 2
        while true {
            stopCondition.lock()
            let stop = stopped
            stopCondition.unlock()
            if stop { break }

            do {
                try runSession()
                // runSession 只在被停止时正常返回
                backoff = 2
            } catch {
                stopCondition.lock()
                let stopping = stopped
                stopCondition.unlock()
                if !stopping {
                    recordError(error)
                    Diag.log("openvpn", "\(engineName) 会话结束：\(error.localizedDescription)")
                }
                // 密码/证书被拒时重试没有意义，还会让服务端持续记录失败登录。
                // 配置修好会由 MergedProvider 热更新重建引擎。
                if case OVPNError.authentication = error {
                    cleanupSession()
                    setEstablished(false)
                    break
                }
            }
            cleanupSession()
            setEstablished(false)
            OVPNProbe.shared.sweep()

            stopCondition.lock()
            let stopNow = stopped
            if !stopNow { _ = stopCondition.wait(until: Date().addingTimeInterval(backoff)) }
            let stillStopped = stopped
            stopCondition.unlock()
            if stopNow || stillStopped { break }
            backoff = min(backoff * 2, 30)
        }
        identity?.cleanup()
        identity = nil
    }

    private func recordError(_ error: Error) {
        stateLock.lock()
        lastError = error.localizedDescription
        established = false
        stateLock.unlock()
        Diag.log("openvpn", "\(engineName) 错误：\(error.localizedDescription)")
    }

    private func setEstablished(_ value: Bool) {
        stateLock.lock()
        established = value
        stateLock.unlock()
        onStateChange?(value)
    }

    private func cleanupSession() {
        control?.close()
        control = nil
        transport?.close()
        transport = nil
        // TLS 对象只在控制线程上释放（SSLClose 不能跨线程）
        tls = nil
        channels.reset()
        tlsBuffer.removeAll()
    }

    private func runSession() throws {
        let transport = OVPNTransport(host: config.host, port: config.port, proto: config.proto)
        self.transport = transport
        let cryptor = try config.controlCryptor()
        let control = OVPNControlChannel(transport: transport, cryptor: cryptor)
        self.control = control
        transport.onPacket = { [weak self, weak control] raw in
            guard let self, let control else { return }
            self.handleRawPacket(raw, control: control)
        }
        transport.onFailure = { [weak self] error in
            self?.control?.close(error: error)
        }
        transport.start()
        if let error = transport.waitReady(timeout: 15) { throw error }

        Diag.log("openvpn", "\(engineName) 连接 \(config.remoteAddress) proto=\(config.proto)")

        // 1. 发 hard reset，等 server reset
        try control.sendInitialReset()
        let resetDeadline = Date().addingTimeInterval(10)
        while control.remoteSession.isEmpty {
            if Date() >= resetDeadline {
                throw OVPNError.timeout("等不到服务端 hard reset")
            }
            try control.pump(deadline: Date().addingTimeInterval(0.5), stopOnSoftReset: false)
        }
        Diag.log("openvpn", "\(engineName) 收到服务端 reset，开始 TLS 握手")

        // 2. TLS 握手（SecureTransport over 控制通道）
        let tls = try OVPNTLSConnection(control: control, ca: caCerts, identity: identity?.identity,
                                        certificateChain: identity?.certificates ?? [])
        self.tls = tls
        try tls.handshake(deadline: Date().addingTimeInterval(30))
        tlsBuffer.removeAll()
        printTLSVersion(tls)

        // 3. key method 2 交换
        let keys = try doKeyExchange(tls: tls, control: control, isRekey: false)
        // 4. PUSH_REQUEST / PUSH_REPLY
        let push = try requestPush(tls: tls, control: control)
        // auth-gen-token 服务端会推送一次性令牌，后续重协商必须用它代替密码
        if let user = push.authTokenUser, !user.isEmpty { authUser = user }
        if let token = push.authToken { authPass = token }
        let negotiated = try config.negotiateCipher(pushed: push)
        try installDataChannel(keys: keys, push: push, cipher: negotiated, keyID: control.keyID)
        Diag.log("openvpn", "\(engineName) 握手完成 local=\(push.localIP ?? "?")"
                 + "\(push.ipv6Local.map { " local6=\($0)/\(push.ipv6Prefix ?? 64)" } ?? "")"
                 + "\(push.ipv6Remote.map { " remote6=\($0)" } ?? "")"
                 + " tun-ipv6=\(push.tunIPv6)"
                 + " peerID=\(push.peerID == OVPN.peerIDUnset ? "v1" : "\(push.peerID)")"
                 + " cipher=\(negotiated.rawValue)"
                 + " comp=\(push.pushedCompression ? push.compression.rawValue : config.compression.rawValue)"
                 + " routes=\(push.routes) routes6=\(push.ipv6Routes) dns=\(push.dns)")

        stateLock.lock()
        lastError = nil
        stateLock.unlock()
        setEstablished(true)
        onReady?(push)

        // 5. 已建立：驱动 ACK/重传/keepalive，并处理服务端发起的重协商
        while true {
            stopCondition.lock()
            let stop = stopped
            stopCondition.unlock()
            if stop { throw OVPNError.closed }

            try control.pump(deadline: Date().addingTimeInterval(0.5), stopOnSoftReset: true)
            if let reset = control.takePendingSoftReset() {
                try performRekey(reset: reset)
            }
            // 服务端可能在已建立阶段主动推送 auth-token / AUTH_FAILED / RESTART。
            // 不读 TLS 的话这些字节会一直堆在 tlsInbox 里（内存增长），而且
            // 下一次重协商会因为令牌过期而失败。
            if let tls = self.tls {
                try drainEstablishedTLS(tls: tls)
            }
            try keepaliveTick(control: control)
        }
    }

    private func printTLSVersion(_ tls: OVPNTLSConnection) {
        var protocolVersion = SSLProtocol.tlsProtocol12
        var cipher: SSLCipherSuite = 0
        tls.negotiated(protocolVersion: &protocolVersion, cipher: &cipher)
        Diag.log("openvpn", "\(engineName) TLS 版本=\(protocolVersion.rawValue) cipher=\(cipher)")
    }

    // MARK: key method 2

    private func doKeyExchange(tls: OVPNTLSConnection, control: OVPNControlChannel,
                               isRekey: Bool) throws -> OVPNKeyMaterial {
        let primaryCipher = config.dataCiphers.first ?? config.cipher
        let options = ovpnInstallScriptOptionsString(proto: config.proto, cipher: primaryCipher,
                                                     auth: config.auth,
                                                     compression: config.compression)
        let peerInfo = ovpnInstallScriptPeerInfo(cipher: primaryCipher,
                                                 dataCiphers: config.dataCiphers,
                                                 compression: config.compression, extra: [:])
        var record = OVPNKeyMethod2Record()
        record.client = try OVPNKeySource.random()
        record.options = options
        record.peerInfo = peerInfo
        record.username = authUser
        record.password = authPass
        try tls.write(record.marshalClient(), deadline: Date().addingTimeInterval(10))

        var serverRecord: OVPNKeyMethod2Record?
        let deadline = Date().addingTimeInterval(30)
        while serverRecord == nil {
            switch ovpnParseServerKeyMethod2(tlsBuffer) {
            case .complete(let parsed, let consumed):
                tlsBuffer.removeFirst(consumed)
                serverRecord = parsed
            case .invalid(let message):
                throw OVPNError.protocolViolation("服务端 key-method-2 记录无效：\(message)")
            case .incomplete:
                if Date() >= deadline { throw OVPNError.timeout("读服务端 key-method-2 记录超时") }
                guard let chunk = try tls.read(max: 4096, deadline: deadline) else {
                    throw OVPNError.timeout("读服务端 key-method-2 记录超时")
                }
                tlsBuffer.append(contentsOf: chunk)
                if tlsBuffer.count > 1 << 20 { throw OVPNError.protocolViolation("TLS 控制缓冲过大") }
            }
        }
        guard let server = serverRecord else { throw OVPNError.protocolViolation("没有服务端记录") }
        record.server = server.server
        let keys = try ovpnDeriveClientKeyMaterial(sources: record,
                                                   clientSession: control.localSession,
                                                   serverSession: control.remoteSession)
        if isRekey {
            Diag.log("openvpn", "\(engineName) 重协商 key 派生完成（keyID=\(control.keyID)）")
        }
        return keys
    }

    // MARK: PUSH

    private func requestPush(tls: OVPNTLSConnection, control: OVPNControlChannel) throws -> OVPNPushReply {
        var overall = Date().addingTimeInterval(90)
        var pending: OVPNPushReply?
        var nextRequest = Date()
        while true {
            if Date() >= overall { throw OVPNError.timeout("等待 PUSH_REPLY 超时") }
            if Date() >= nextRequest {
                try tls.write(Array("PUSH_REQUEST\u{0}".utf8), deadline: Date().addingTimeInterval(5))
                nextRequest = Date().addingTimeInterval(5)
            }
            let deadline = min(overall, Date().addingTimeInterval(5))
            guard let message = try readControlMessage(tls: tls, deadline: deadline) else {
                continue
            }
            if let reply = try handleControlMessage(message, pending: &pending,
                                                    overallDeadline: &overall, extendAuthPending: true) {
                return reply
            }
        }
    }

    /// 读一条 NUL 结尾的 TLS 控制消息；超时返回 nil。
    private func readControlMessage(tls: OVPNTLSConnection, deadline: Date) throws -> String? {
        while true {
            if let index = tlsBuffer.firstIndex(of: 0) {
                let message = String(decoding: tlsBuffer[0..<index], as: UTF8.self)
                tlsBuffer.removeFirst(index + 1)
                return message
            }
            if Date() >= deadline { return nil }
            guard let chunk = try tls.read(max: 4096, deadline: deadline) else { return nil }
            tlsBuffer.append(contentsOf: chunk)
            if tlsBuffer.count > 1 << 20 { throw OVPNError.protocolViolation("TLS 控制缓冲过大") }
        }
    }

    /// 已建立阶段把 TLS 里所有完整控制消息消费掉。
    ///
    /// 这里用极短的 deadline：没有消息时 SSLRead 会立刻返回 wouldBlock，
    /// 不会拖慢控制循环。
    private func drainEstablishedTLS(tls: OVPNTLSConnection) throws {
        while true {
            var deadline = Date().addingTimeInterval(0.002)
            guard let message = try readControlMessage(tls: tls, deadline: deadline) else {
                return
            }
            if let reply = try handleControlMessage(message, pending: &establishedPushPending,
                                                    overallDeadline: &deadline,
                                                    extendAuthPending: false) {
                establishedPushPending = nil
                let merged = ovpnMergePushReply(push, reply)
                push = merged
                if let user = merged.authTokenUser, !user.isEmpty { authUser = user }
                if let token = merged.authToken { authPass = token }
                Diag.log("openvpn", "\(engineName) 已建立阶段收到控制消息：\(reply.raw.prefix(120))")
            }
        }
    }

    /// 处理一条控制消息。返回非 nil 表示 PUSH_REPLY 已完整。
    private func handleControlMessage(_ message: String, pending: inout OVPNPushReply?,
                                      overallDeadline: inout Date,
                                      extendAuthPending: Bool) throws -> OVPNPushReply? {
        if message.hasPrefix("AUTH_FAILED") {
            throw OVPNError.authentication(message)
        }
        if message.hasPrefix("AUTH_PENDING") {
            let timeout = Self.authPendingTimeout(message)
            Diag.log("openvpn", "\(engineName) 服务端要求延迟认证 timeout=\(timeout)s")
            // 仅初始握手的 PUSH 等待可以延长；重协商里的 token 探测必须保持短。
            if extendAuthPending {
                overallDeadline = max(overallDeadline, Date().addingTimeInterval(Double(timeout)))
            }
            return nil
        }
        if message.hasPrefix("RESTART") || message.hasPrefix("HALT") || message.hasPrefix("EXIT") {
            throw OVPNError.serverTerminated(message)
        }
        if message.hasPrefix("PUSH_REPLY") {
            let reply = try ovpnParsePushReply(message)
            let merged = ovpnMergePushReply(pending, reply)
            pending = merged
            if reply.pushContinuation == 2 { return nil }
            pending = nil
            return merged
        }
        if message.hasPrefix("INFO") {
            Diag.log("openvpn", "\(engineName) 服务端消息：\(message)")
            return nil
        }
        return nil
    }

    private static func authPendingTimeout(_ message: String) -> Int {
        for part in message.split(separator: ",") {
            let fields = part.split(whereSeparator: { $0 == " " })
            if fields.count == 2, fields[0] == "timeout", let n = Int(fields[1]) {
                return min(n, 1800)
            }
        }
        return 60
    }

    private func installDataChannel(keys: OVPNKeyMaterial, push: OVPNPushReply,
                                    cipher: OVPNCipher, keyID: UInt8) throws {
        // 服务端推送的压缩设置优先于本地配置（与 OpenVPN 的 push 语义一致）。
        let compression = push.pushedCompression ? push.compression : config.compression
        let channel = try OVPNDataChannel(keys: keys, cipher: cipher, auth: config.auth,
                                          peerID: push.peerID, keyID: keyID,
                                          compression: compression)
        channels.install(channel)
        self.push = push
        stateLock.lock()
        stateCompression = compression
        stateLock.unlock()
        self.pingInterval = push.ping ?? config.ping ?? 0
        self.pingRestart = push.pingRestart ?? config.pingRestart ?? 0
        stateLock.lock()
        lastDataReceive = Date()
        lastDataSend = Date()
        stateCipher = cipher.rawValue
        stateLocalIP = push.localIP
        statePeerID = push.peerID
        stateKeyID = keyID
        lastReceiveAt = Date()
        stateLock.unlock()
    }

    // MARK: 数据面

    private func handleRawPacket(_ raw: Data, control: OVPNControlChannel) {
        guard !raw.isEmpty else { return }
        let (opcode, _) = OVPN.parseOpcode(raw[0])
        if opcode == .dataV1 || opcode == .dataV2 {
            guard let decoded = channels.decrypt([UInt8](raw)) else { return }
            stateLock.lock()
            lastDataReceive = Date()
            rxPackets += 1
            rxBytes += decoded.plain.count
            lastReceiveAt = Date()
            stateLock.unlock()
            if decoded.plain == OVPN.pingPayload { return }
            if OVPNProbe.shared.handleReply(Data(decoded.plain), engine: engineName) { return }
            onPacket?(Data(decoded.plain))
        } else {
            control.enqueue(raw)
        }
    }

    private func keepaliveTick(control: OVPNControlChannel) throws {
        let now = Date()
        stateLock.lock()
        let sinceSend = now.timeIntervalSince(lastDataSend)
        let lastReceive = lastDataReceive
        stateLock.unlock()
        if pingInterval > 0, sinceSend >= Double(pingInterval) {
            if let channel = channels.outboundChannel() {
                do {
                    let encrypted = try channel.encrypt(OVPN.pingPayload)
                    transport?.send(Data(encrypted))
                    stateLock.lock()
                    lastDataSend = now
                    stateLock.unlock()
                    Diag.log("openvpn", "\(engineName) 空闲 \(pingInterval)s，发送 keepalive ping")
                } catch {
                    throw error
                }
            }
        }
        // 控制包（含 ACK）也算「收到过东西」：服务端的 ping 可能被它自己
        // 的 ping-restart 覆盖，但数据面完全静默时控制面仍可能有流量。
        let lastAny = max(lastReceive, control.lastReceive)
        if pingRestart > 0, now.timeIntervalSince(lastAny) >= Double(pingRestart) {
            throw OVPNError.timeout("\(pingRestart)s 内没有收到任何数据包（ping-restart）")
        }
    }

    // MARK: 重协商

    private func performRekey(reset: OVPNControlPacket) throws {
        guard let push else {
            throw OVPNError.protocolViolation("收到 soft reset 但还没有可用的会话状态")
        }
        let newKeyID = reset.keyID
        guard newKeyID == OVPN.nextKeyID(control?.keyID ?? 0) else {
            throw OVPNError.protocolViolation("soft reset 的 keyID 不是下一 epoch")
        }
        guard let control else { throw OVPNError.closed }
        Diag.log("openvpn", "\(engineName) 服务端发起重协商 keyID=\(newKeyID)")
        control.adoptEpoch(newKeyID)
        control.markReceived(reset.messageID)
        try control.sendSoftReset()

        tls?.close()
        tls = nil
        let tls = try OVPNTLSConnection(control: control, ca: caCerts, identity: identity?.identity,
                                        certificateChain: identity?.certificates ?? [])
        self.tls = tls
        tlsBuffer.removeAll()
        try tls.handshake(deadline: Date().addingTimeInterval(30))
        let keys = try doKeyExchange(tls: tls, control: control, isRekey: true)

        // OpenVPN 2.6 重协商时通常不重发 PUSH_REPLY，但可能推送新的 auth-token。
        // 这里只做很短的探测，不能因为服务端不发而卡住重协商。
        var newPush = push
        var pending: OVPNPushReply?
        var tokenDeadline = Date().addingTimeInterval(0.3)
        while true {
            if let message = try readControlMessage(tls: tls, deadline: tokenDeadline) {
                if let reply = try handleControlMessage(message, pending: &pending,
                                                        overallDeadline: &tokenDeadline,
                                                        extendAuthPending: false) {
                    newPush = ovpnMergePushReply(push, reply)
                }
            } else {
                break
            }
            if Date() >= tokenDeadline { break }
        }
        if let user = newPush.authTokenUser, !user.isEmpty { authUser = user }
        if let token = newPush.authToken { authPass = token }

        let cipher = try config.negotiateCipher(pushed: newPush)
        try installDataChannel(keys: keys, push: newPush, cipher: cipher, keyID: control.keyID)
        Diag.log("openvpn", "\(engineName) 重协商完成 keyID=\(control.keyID)")
    }
}

// MARK: - 引擎

/// 合并模式下的原生 OpenVPN 引擎（L3 / tun 透传）。
///
/// 与 WGEngine 同类：把明文 IP 包加密后发往服务端，回包解密后交给
/// PacketDispatcher。源地址由 dispatcher 改写成 PUSH_REPLY 里的 ifconfig
/// 地址（三层隧道必须，否则服务端按源地址回包对不上）。
final class OpenVPNEngine: TunnelEngine, @unchecked Sendable {
    let name: String
    private(set) var routes: [String] = []
    private(set) var addresses: [String] = []
    private(set) var dnsServers: [String] = []
    let dnsMatchDomain = ""
    private(set) var mtu = 1500
    private(set) var outboundTargets: [String] = []
    var terminatesFlows: Bool { false }

    var tunnelSourceAddress: String? {
        guard let first = addresses.first(where: { !$0.contains(":") }) else { return nil }
        return first.split(separator: "/").first.map(String.init) ?? first
    }

    var tunnelSourceAddress6: String? {
        guard let first = addresses.first(where: { $0.contains(":") }) else { return nil }
        return first.split(separator: "/").first.map(String.init) ?? first
    }

    private let stateLock = NSLock()
    private var configuration: OVPNClientConfiguration?
    private var configError: Error?
    private var discoveredPush: OVPNPushReply?
    private var client: OVPNClient?
    private var outbound: ((Data) -> Void)?
    private var networkChange: (() -> Void)?

    init(name: String) {
        self.name = name
    }

    /// 只计算路由 / 地址 / DNS / MTU。PUSH_REPLY 要等握手之后才拿到，
    /// 因此这里先用配置值；拿到 push 后由 onReady 重新计算并触发重下发。
    func prepare(config: [String: Any]) {
        stateLock.lock()
        defer { stateLock.unlock() }
        do {
            let parsed = try OVPNClientConfiguration.parse(config)
            configuration = parsed
            configError = nil
            outboundTargets = [parsed.remoteAddress]
        } catch {
            configError = error
            outboundTargets = []
        }
        recomputeLocked()
    }

    private func recomputeLocked() {
        guard let configuration else {
            routes = []
            addresses = []
            dnsServers = []
            mtu = 1500
            return
        }
        if let push = discoveredPush {
            if configuration.routes.isEmpty {
                var pushed = push.routes
                if push.redirect {
                    pushed = ["0.0.0.0/1", "128.0.0.0/1"] + pushed
                }
                // `route-ipv6` 推送与 IPv4 路由独立：即使服务端没推 IPv4
                // 路由，IPv6 路由也必须装上。
                routes = pushed + push.ipv6Routes
            } else {
                routes = configuration.routes + push.ipv6Routes
            }
            var configured = configuration.addresses
            if configured.isEmpty, let ip = push.localIP {
                configured = ["\(ip)/\(push.localPrefix ?? 32)"]
            }
            if let ip6 = push.ipv6Local {
                let cidr = "\(ip6)/\(push.ipv6Prefix ?? 64)"
                if !configured.contains(cidr) { configured.append(cidr) }
            }
            addresses = configured
            // 隧道内网段本身也要进分类表：utun 上挂了这个地址后，内核会把
            // 该网段的包直接送进 utun；若分类器不认识它就会判成 DIRECT 再写回
            // flow，形成回环（与 WG 的 10.0.0.0/24 同理）。IPv6 同理。
            if let ip = push.localIP, let addr = IPPrefix.parseIP(ip) {
                let covered = routes.contains { cidr in
                    IPPrefix(cidr: cidr)?.contains(addr) == true
                }
                if !covered, let prefixLength = push.localPrefix, prefixLength < 32,
                   let subnet = IPPrefix(cidr: "\(ip)/\(prefixLength)") {
                    routes.append("\(IPPrefix.string(subnet.address))/\(prefixLength)")
                }
            }
            if let ip6 = push.ipv6Local, let prefixLength = push.ipv6Prefix, prefixLength < 128,
               let prefix = IPv6Prefix(cidr: "\(ip6)/\(prefixLength)") {
                let cidr = "\(IPv6Prefix.string(prefix.address))/\(prefixLength)"
                if !routes.contains(cidr) { routes.append(cidr) }
            }
            dnsServers = configuration.dns.isEmpty ? push.dns : configuration.dns
            let pushedMTU = push.tunMTU ?? configuration.mtu ?? 1500
            mtu = max(576, pushedMTU)
        } else {
            routes = configuration.routes
            addresses = configuration.addresses
            dnsServers = configuration.dns
            mtu = max(576, configuration.mtu ?? 1500)
        }
    }

    func start(config: [String: Any], completion: @escaping (Error?) -> Void) {
        prepare(config: config)
        stateLock.lock()
        let configuration = self.configuration
        let error = self.configError
        stateLock.unlock()
        if let error {
            completion(error)
            return
        }
        guard let configuration else {
            completion(OVPNError.config("配置为空"))
            return
        }
        let client = OVPNClient(config: configuration, name: name)
        client.onPacket = { [weak self] packet in self?.outbound?(packet) }
        client.onReady = { [weak self] push in
            guard let self else { return }
            Diag.log("openvpn", "\(self.name) PUSH_REPLY local=\(push.localIP ?? "?")/"
                     + "\(push.localPrefix ?? 32) routes=\(push.routes.count) dns=\(push.dns.count)")
            self.stateLock.lock()
            self.discoveredPush = push
            self.recomputeLocked()
            self.stateLock.unlock()
            // 真实地址/路由只有握手后才知道，必须让 MergedProvider 重算并
            // 重新下发 utun 设置（与 Tailscale 拿到真实 100.x 的处理相同）。
            DispatchQueue.global(qos: .userInitiated).async {
                self.networkChange?()
            }
        }
        stateLock.lock()
        self.client = client
        stateLock.unlock()
        client.start()
        completion(nil)
    }

    func stop() {
        stateLock.lock()
        let client = self.client
        self.client = nil
        stateLock.unlock()
        client?.stop()
        OVPNProbe.shared.sweep()
    }

    func deliver(_ packet: Data, domain: String?, policy: String?) {
        client?.deliver(packet)
    }

    func onOutbound(_ handler: @escaping (Data) -> Void) {
        outbound = handler
    }

    func setNetworkChangeHandler(_ handler: @escaping () -> Void) {
        networkChange = handler
    }

    func health() -> Bool? {
        guard let client else { return nil }
        let health = client.health()
        if health.established { return true }
        return health.lastError == nil ? nil : false
    }

    func freshness() -> Double? {
        guard let client else { return nil }
        let health = client.health()
        guard health.established else { return nil }
        return Date().timeIntervalSince(health.lastReceive)
    }

    func logStatus(_ reason: String) {
        guard let client else {
            Diag.log("openvpn", "\(name) 状态(\(reason))：未启动")
            return
        }
        let health = client.health()
        let peer = health.peerID == OVPN.peerIDUnset ? "P_DATA_V1" : "P_DATA_V2 peer-id=\(health.peerID)"
        let state = health.established
            ? "已连接 local=\(health.localIP ?? "?") cipher=\(health.cipher ?? "?") \(peer) keyID=\(health.keyID)"
            : "未连接 error=\(health.lastError ?? "无")"
        Diag.log("openvpn", "\(name) 状态(\(reason))：\(state) rx=\(health.rxPackets)包/\(health.rxBytes)B tx=\(health.txPackets)包/\(health.txBytes)B")
    }

    /// 延迟探测：构造 TCP SYN 从本引擎送进隧道，回包在数据面被拦截并记 RTT。
    func probeLatency(completion: @escaping (Double?) -> Void) {
        stateLock.lock()
        let push = discoveredPush
        let source = tunnelSourceAddress
        let routeList = routes
        stateLock.unlock()
        guard health() != false, let source else {
            completion(nil)
            return
        }
        guard let target = Self.probeTarget(push: push, source: source, routes: routeList) else {
            Diag.log("latency", "\(name) 算不出 OpenVPN 探测目标")
            completion(nil)
            return
        }
        guard let packet = OVPNProbe.shared.makeProbe(engine: name, target: target, source: source) else {
            completion(nil)
            return
        }
        Diag.log("latency", "\(name) OpenVPN 发出 SYN \(source) → \(target)")
        deliver(packet, domain: nil, policy: nil)
        // 回包异步到达，由数据面记录到 LatencyStore
        completion(nil)
    }

    private static func probeTarget(push: OVPNPushReply?, source: String, routes: [String]) -> String? {
        if let remote = push?.remoteIP, remote != source { return remote }
        if let gateway = push?.gateway, gateway != source { return gateway }
        if let local = push?.localIP, let prefix = push?.localPrefix,
           let cidr = IPPrefix(cidr: "\(local)/\(prefix)") {
            var candidate = cidr.address &+ (1 << 24)
            if IPPrefix.string(candidate) == source { candidate = cidr.address &+ (2 << 24) }
            if cidr.contains(candidate) { return IPPrefix.string(candidate) }
        }
        for cidr in routes where !cidr.contains(":") {
            guard let prefix = IPPrefix(cidr: cidr) else { continue }
            var candidate = prefix.address &+ (1 << 24)
            if IPPrefix.string(candidate) == source { candidate = prefix.address &+ (2 << 24) }
            if prefix.contains(candidate) { return IPPrefix.string(candidate) }
        }
        return nil
    }

    func handleMessage(_ message: Data, completion: @escaping (Data?) -> Void) {
        let command = String(data: message, encoding: .utf8)?
            .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        guard command == "status", let client else {
            completion(nil)
            return
        }
        let health = client.health()
        let payload: [String: Any] = [
            "engine": name,
            "type": "openvpn",
            "state": health.established ? "connected" : "disconnected",
            "localIP": health.localIP ?? "",
            "cipher": health.cipher ?? "",
            "peerID": health.peerID == OVPN.peerIDUnset ? -1 : Int(health.peerID),
            "keyID": Int(health.keyID),
            "rxPackets": health.rxPackets,
            "txPackets": health.txPackets,
            "rxBytes": health.rxBytes,
            "txBytes": health.txBytes,
            "error": health.lastError ?? "",
        ]
        completion(try? JSONSerialization.data(withJSONObject: payload))
    }
}
