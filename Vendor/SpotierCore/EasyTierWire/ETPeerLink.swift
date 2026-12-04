import Foundation

/// 一条与官方节点（或另一个 Swift 节点）的 peer 连接。
///
/// 握手、心跳（Ping/Pong）与数据面加密都在这里完成；路由与 RPC 语义在
/// `ETWireEngine`。官方把 Ping/Pong 放在 PeerConn 层处理（不加密），
/// 数据/RPC 则按协商结果加密：
///   - 默认（legacy）：`PeerManager` 层网络级 AES-GCM；
///   - secure mode（Noise_XX）：`PeerSession` 层的会话 AEAD（见
///     `ETSecureSession`），Ping/Pong 与 Noise 握手包不加密。
///
/// 传输层抽象为 `ETWireTunnel`，TCP/UDP 都走同一套 ZCPacket 语义。
final class ETPeerLink: @unchecked Sendable {
    let remotePeerID: UInt32
    let isClient: Bool
    let isForeignRelay: Bool
    let remoteDescription: String
    let tunnelType: String
    /// 对端在 secure mode 下的 X25519 静态公钥（legacy 连接为 nil）。
    let remoteStaticPublicKey: Data?

    private let tunnel: ETWireTunnel
    private let secureSession: ETSecureSession?
    private weak var engine: ETWireEngine?
    private let sendLock = NSLock()

    private(set) var closed = false
    private var readStarted = false

    var latencyMicroseconds: Int = 0
    var rxBytes = 0
    var txBytes = 0
    var rxPackets = 0
    var txPackets = 0
    var lastPingSentAt: Date?
    var lastReceivedAt: Date = Date()
    var pingSequence: UInt64 = 0
    private var pendingPings: [UInt64: Date] = [:]

    /// 对齐官方 peer_conn.rs：长时间无任何收包/Pong 视为半开僵尸链路，主动关闭触发重连。
    func isTimedOut(now: Date = Date(), timeout: TimeInterval = 15) -> Bool {
        now.timeIntervalSince(lastReceivedAt) > timeout
    }

    init(
        tunnel: ETWireTunnel,
        remotePeerID: UInt32,
        isClient: Bool,
        isForeignRelay: Bool = false,
        remoteDescription: String,
        engine: ETWireEngine,
        secureSession: ETSecureSession? = nil,
        remoteStaticPublicKey: Data? = nil
    ) {
        self.tunnel = tunnel
        self.remotePeerID = remotePeerID
        self.isClient = isClient
        self.isForeignRelay = isForeignRelay
        self.remoteDescription = remoteDescription
        self.tunnelType = tunnel.tunnelType
        self.engine = engine
        self.secureSession = secureSession
        self.remoteStaticPublicKey = remoteStaticPublicKey
        if let secureSession {
            // 直连链路的 session 与 relay 的端到端 session 共用同一张表
            // （官方 PeerSessionStore 也只有一个 session/peer）。
            engine.registerSecureSession(secureSession, for: remotePeerID)
        }
    }

    var isSecureMode: Bool { secureSession != nil }

    // MARK: - 握手

    /// TCP 拨号（保持原 API）。UDP 等其它传输用下面的通用入口。
    static func connect(
        engine: ETWireEngine,
        host: String,
        port: UInt16,
        timeout: TimeInterval = 5
    ) throws -> ETPeerLink {
        let socket = try ETTCPSocket.connect(host: host, port: port, timeout: timeout)
        return try connect(
            engine: engine,
            tunnel: socket,
            remoteDescription: "tcp://\(host):\(port)"
        )
    }

    static func connect(
        engine: ETWireEngine,
        tunnel: ETWireTunnel,
        remoteDescription: String
    ) throws -> ETPeerLink {
        do {
            let link: ETPeerLink
            if engine.secureModeEnabled {
                let result = try ETSecureHandshake.client(
                    tunnel: tunnel,
                    localPeerID: engine.localPeerID,
                    networkName: engine.networkName,
                    networkSecret: engine.networkSecret,
                    secretDigest: engine.secretDigest,
                    keyPair: engine.secureKeyPair,
                    algorithm: engine.encryptionAlgorithm,
                    sessions: engine.relayPeerMap.sessions,
                    trustedPublicKeys: engine.trustedPeerPublicKeySet
                )
                engine.log(
                    "secure mode 握手完成 peer=\(result.remotePeerID) static=\(result.remoteStaticPublicKey.etHexPrefix())"
                )
                link = ETPeerLink(
                    tunnel: tunnel,
                    remotePeerID: result.remotePeerID,
                    isClient: true,
                    remoteDescription: remoteDescription,
                    engine: engine,
                    secureSession: result.session,
                    remoteStaticPublicKey: result.remoteStaticPublicKey
                )
            } else {
                let request = ETProto.HandshakeRequest(
                    myPeerID: engine.localPeerID,
                    networkName: engine.networkName,
                    networkSecretDigest: engine.secretDigest
                )
                let packet = ETPacket(
                    header: ETPeerHeader(
                        from: engine.localPeerID,
                        to: 0,
                        type: ETPacketType.handshake.rawValue,
                        length: UInt32(request.encode().count)
                    ),
                    payload: request.encode()
                )
                try tunnel.writePacket(packet)

                let response = try tunnel.readPacket()
                guard response.header.type == ETPacketType.handshake.rawValue else {
                    throw ETWireError.handshakeRejected(
                        "期望握手响应，收到类型 \(response.header.type)"
                    )
                }
                let decoded = try ETProto.HandshakeRequest.decode(response.payload)
                guard decoded.myPeerID != engine.localPeerID else {
                    throw ETWireError.handshakeRejected("peer id 冲突")
                }
                let isForeignRelay = decoded.networkName != engine.networkName
                if isForeignRelay {
                    engine.log(
                        "接入公共中继 peer=\(decoded.myPeerID) foreign_network=\(decoded.networkName)"
                    )
                } else {
                    guard decoded.networkSecretDigest == engine.secretDigest else {
                        throw ETWireError.handshakeRejected("network secret digest 不匹配")
                    }
                }
                link = ETPeerLink(
                    tunnel: tunnel,
                    remotePeerID: decoded.myPeerID,
                    isClient: true,
                    isForeignRelay: isForeignRelay,
                    remoteDescription: remoteDescription,
                    engine: engine
                )
            }
            link.start()
            return link
        } catch {
            tunnel.close()
            throw error
        }
    }

    static func accept(
        engine: ETWireEngine,
        socket: ETTCPSocket
    ) throws -> ETPeerLink {
        try accept(engine: engine, tunnel: socket, remoteDescription: "tcp (inbound)")
    }

    static func accept(
        engine: ETWireEngine,
        tunnel: ETWireTunnel,
        remoteDescription: String
    ) throws -> ETPeerLink {
        do {
            let firstPacket = try tunnel.readPacket()
            let link: ETPeerLink
            if engine.secureModeEnabled,
               firstPacket.header.type == ETPacketType.noiseHandshake1.rawValue {
                let result = try ETSecureHandshake.server(
                    tunnel: tunnel,
                    firstPacket: firstPacket,
                    localPeerID: engine.localPeerID,
                    networkName: engine.networkName,
                    networkSecret: engine.networkSecret,
                    secretDigest: engine.secretDigest,
                    keyPair: engine.secureKeyPair,
                    algorithm: engine.encryptionAlgorithm,
                    sessions: engine.relayPeerMap.sessions,
                    trustedPublicKeys: engine.trustedPeerPublicKeySet
                )
                engine.log(
                    "secure mode 入站握手完成 peer=\(result.remotePeerID) static=\(result.remoteStaticPublicKey.etHexPrefix())"
                )
                link = ETPeerLink(
                    tunnel: tunnel,
                    remotePeerID: result.remotePeerID,
                    isClient: false,
                    remoteDescription: remoteDescription,
                    engine: engine,
                    secureSession: result.session,
                    remoteStaticPublicKey: result.remoteStaticPublicKey
                )
            } else {
                // 官方 secure mode 节点也接受 legacy HandShake（数据面用网络级
                // AES-GCM），所以这里同样保留，便于安全模式节点与非安全模式
                // 节点混合组网。
                guard firstPacket.header.type == ETPacketType.handshake.rawValue else {
                    throw ETWireError.handshakeRejected(
                        "首包类型 \(firstPacket.header.type) 不是 HandShake/NoiseHandshakeMsg1"
                    )
                }
                let request = try ETProto.HandshakeRequest.decode(firstPacket.payload)
                guard request.networkName == engine.networkName else {
                    throw ETWireError.handshakeRejected("network name 不匹配")
                }
                guard request.networkSecretDigest == engine.secretDigest else {
                    throw ETWireError.handshakeRejected("network secret digest 不匹配")
                }
                guard request.myPeerID != engine.localPeerID else {
                    throw ETWireError.handshakeRejected("peer id 冲突")
                }
                let response = ETProto.HandshakeRequest(
                    myPeerID: engine.localPeerID,
                    networkName: engine.networkName,
                    networkSecretDigest: engine.secretDigest
                )
                try tunnel.writePacket(ETPacket(
                    header: ETPeerHeader(
                        from: engine.localPeerID,
                        to: 0,
                        type: ETPacketType.handshake.rawValue,
                        length: UInt32(response.encode().count)
                    ),
                    payload: response.encode()
                ))
                link = ETPeerLink(
                    tunnel: tunnel,
                    remotePeerID: request.myPeerID,
                    isClient: false,
                    remoteDescription: remoteDescription,
                    engine: engine
                )
            }
            link.start()
            return link
        } catch {
            tunnel.close()
            throw error
        }
    }

    // MARK: - 收发

    func start() {
        guard !readStarted else { return }
        readStarted = true
        let thread = Thread { [weak self] in
            self?.readLoop()
        }
        thread.name = "et-wire-read-\(remotePeerID)"
        thread.start()
    }

    private func readLoop() {
        while !closed {
            do {
                let packet = try tunnel.readPacket()
                lastReceivedAt = Date()
                rxBytes += Int(packet.header.length) + ETPeerHeader.size
                rxPackets += 1
                handle(packet)
            } catch {
                break
            }
        }
        close()
        engine?.linkClosed(self)
    }

    private func handle(_ packet: ETPacket) {
        guard let engine else { return }
        switch packet.header.type {
        case ETPacketType.ping.rawValue:
            // 官方在 PeerConn 层直接回 Pong，载荷原样带回，不加密。
            try? sendRaw(
                type: ETPacketType.pong.rawValue,
                to: packet.header.from,
                payload: packet.payload,
                flags: 0
            )
        case ETPacketType.pong.rawValue:
            let now = Date()
            let sentAt: Date?
            if packet.payload.count >= 8 {
                let seq = packet.payload.etReadLE64(at: 0)
                sendLock.lock()
                sentAt = pendingPings.removeValue(forKey: seq)
                sendLock.unlock()
            } else {
                sentAt = lastPingSentAt
            }
            if let sentAt {
                let sampleUs = max(1, Int(now.timeIntervalSince(sentAt) * 1_000_000))
                latencyMicroseconds = latencyMicroseconds == 0
                    ? sampleUs
                    : (latencyMicroseconds * 3 + sampleUs) / 4
            }
        case ETPacketType.handshake.rawValue:
            break
        case ETPacketType.noiseHandshake1.rawValue,
             ETPacketType.noiseHandshake2.rawValue,
             ETPacketType.noiseHandshake3.rawValue:
            break
        case ETPacketType.relayHandshake.rawValue,
             ETPacketType.relayHandshakeAck.rawValue:
            engine.handleRelayHandshakePacket(packet)
        case ETPacketType.data.rawValue:
            guard let payload = decodeInbound(packet, engine: engine) else { return }
            engine.receiveDataPacket(from: packet.header.from, to: packet.header.to, payload: payload)
        case ETPacketType.kcpSrc.rawValue, ETPacketType.kcpDst.rawValue:
            guard let payload = decodeInbound(packet, engine: engine) else { return }
            engine.receiveKCPPacket(
                type: packet.header.type,
                from: packet.header.from,
                to: packet.header.to,
                payload: payload
            )
        case ETPacketType.rpcRequest.rawValue:
            guard let payload = decodeInbound(packet, engine: engine) else { return }
            handleRPCRequest(payload)
        case ETPacketType.rpcResponse.rawValue:
            guard let payload = decodeInbound(packet, engine: engine) else { return }
            handleRPCResponse(payload)
        default:
            break
        }
    }

    /// 收包解密的统一入口：
    ///   - secure mode：目标不是自己就按 `to_peer_id` 原样转发（中继节点不可
    ///     解密），目标是自己则用**按来源 peer id 索引**的 session 解密——直连
    ///     链路和端到端 relay 会话走的是同一张表；
    ///   - legacy：每一跳都用网络级 AES-GCM 解/重加密。
    private func decodeInbound(_ packet: ETPacket, engine: ETWireEngine) -> Data? {
        if engine.secureModeEnabled {
            if packet.header.to != engine.localPeerID {
                engine.forwardPacket(packet)
                return nil
            }
            guard packet.header.isEncrypted else { return packet.payload }
            return engine.openSecure(packet)
        }
        if !engine.crypto.isEnabled {
            if packet.header.isEncrypted {
                engine.log("已关闭加密但收到加密包 type=\(packet.header.type)，丢弃")
                return nil
            }
            return packet.payload
        }
        guard packet.header.isEncrypted else { return packet.payload }
        do {
            return try engine.crypto.decrypt(packet.payload)
        } catch {
            engine.log("AEAD 解密失败 type=\(packet.header.type) flags=\(packet.header.flags) len=\(packet.payload.count)")
            return nil
        }
    }

    /// Ping（不加密）。
    func sendPing() {
        let now = Date()
        sendLock.lock()
        pingSequence &+= 1
        let seq = pingSequence
        pendingPings[seq] = now
        if pendingPings.count > 16 {
            let cutoff = now.addingTimeInterval(-30)
            pendingPings = pendingPings.filter { $0.value >= cutoff }
        }
        lastPingSentAt = now
        sendLock.unlock()
        var payload = Data()
        payload.append(contentsOf: withUnsafeBytes(of: seq.littleEndian) { Array($0) })
        try? sendRaw(type: ETPacketType.ping.rawValue, to: remotePeerID, payload: payload, flags: 0)
    }

    /// 数据包：to 是最终目的 peer id（可能不是这条连接的对端），由对端按
    /// 官方 OSPF 路由继续转发。
    func sendData(_ ipPacket: Data, to destination: UInt32) throws {
        try sendEncrypted(type: ETPacketType.data.rawValue, to: destination, payload: ipPacket)
    }

    /// 代理类数据包（如 KCP 的 KcpSrc/KcpDst）：与 data 一样按会话/网络密钥
    /// 加密，但对端按 `type` 分派到代理而不是 TUN。
    func sendPayload(type: UInt8, to destination: UInt32, payload: Data) throws {
        try sendEncrypted(type: type, to: destination, payload: payload)
    }

    func sendRPC(_ rpc: ETProto.RpcPacket) throws {
        if let engine, engine.isPublicServer(rpc.to) {
            try sendRaw(type: ETPacketType.rpcRequest.rawValue, to: rpc.to, payload: rpc.encode(), flags: 0)
            return
        }
        try sendEncrypted(type: ETPacketType.rpcRequest.rawValue, to: rpc.to, payload: rpc.encode())
    }

    func sendRPCResponse(_ rpc: ETProto.RpcPacket) throws {
        if let engine, engine.isPublicServer(rpc.to) {
            try sendRaw(type: ETPacketType.rpcResponse.rawValue, to: rpc.to, payload: rpc.encode(), flags: 0)
            return
        }
        try sendEncrypted(type: ETPacketType.rpcResponse.rawValue, to: rpc.to, payload: rpc.encode())
    }

    private func sendEncrypted(type: UInt8, to: UInt32, payload: Data) throws {
        guard let engine else { throw ETWireError.notRunning }
        if engine.secureModeEnabled {
            guard let ciphertext = engine.sealSecure(payload, type: type, to: to) else {
                // relay 会话建立中：数据已缓冲，等 RelayHandshake 完成后补发。
                return
            }
            try sendRaw(
                type: type,
                to: to,
                payload: ciphertext,
                flags: ETPeerHeader.encryptedFlag
            )
            return
        }
        if !engine.crypto.isEnabled {
            try sendRaw(type: type, to: to, payload: payload, flags: 0)
            return
        }
        let ciphertext = engine.crypto.encrypt(payload)
        try sendRaw(
            type: type,
            to: to,
            payload: ciphertext,
            flags: ETPeerHeader.encryptedFlag
        )
    }

    /// 原样写一个 ZCPacket：relay 转发与 RelayHandshake 不加密、不改 payload。
    func sendPacket(_ packet: ETPacket) throws {
        guard !closed else { throw ETWireError.connectionClosed }
        sendLock.lock()
        defer { sendLock.unlock() }
        guard !closed else { throw ETWireError.connectionClosed }
        try tunnel.writePacket(packet)
        txBytes += Int(packet.header.length) + ETPeerHeader.size
        txPackets += 1
    }

    private func sendRaw(type: UInt8, to: UInt32, payload: Data, flags: UInt8) throws {
        guard let engine else { throw ETWireError.notRunning }
        let packet = ETPacket(
            header: ETPeerHeader(
                from: engine.localPeerID,
                to: to,
                type: type,
                flags: flags,
                length: UInt32(payload.count)
            ),
            payload: payload
        )
        sendLock.lock()
        defer { sendLock.unlock() }
        guard !closed else { throw ETWireError.connectionClosed }
        try tunnel.writePacket(packet)
        txBytes += payload.count + ETPeerHeader.size
        txPackets += 1
    }

    // MARK: - RPC

    /// 把这条链路上收到的 RPC 请求交给引擎统一分发。请求的 `from` 用
    /// RpcPacket 里的源 peer id（经 relay 转发时不是这条链路的对端），
    /// 响应也由引擎按路由发回，所以链路层不再保存任何 RPC 状态。
    private func handleRPCRequest(_ payload: Data) {
        guard let rpc = try? ETProto.RpcPacket.decode(payload),
              let descriptor = rpc.descriptor,
              let engine else { return }
        guard let request = try? ETProto.RpcRequest.decode(rpc.body) else { return }
        engine.handleRPCRequest(
            from: rpc.from,
            transactionID: rpc.transactionID,
            descriptor: descriptor,
            request: request.request
        )
    }

    private func handleRPCResponse(_ payload: Data) {
        engine?.handleRPCResponse(payload)
    }

    func close() {
        guard !closed else { return }
        closed = true
        tunnel.close()
    }
}

extension Data {
    /// 日志里只显示公钥前 8 字节，避免刷屏。
    func etHexPrefix() -> String {
        map { String(format: "%02x", $0) }.prefix(8).joined()
    }
}
