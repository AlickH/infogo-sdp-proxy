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
    let remoteDescription: String
    let tunnelType: String
    /// 对端在 secure mode 下的 X25519 静态公钥（legacy 连接为 nil）。
    let remoteStaticPublicKey: Data?

    private let tunnel: ETWireTunnel
    private let secureSession: ETSecureSession?
    private weak var engine: ETWireEngine?
    private let sendLock = NSLock()
    private let pendingLock = NSLock()
    private var pendingRPC: [Int64: (Result<Data, Error>) -> Void] = [:]

    private(set) var closed = false
    private var readStarted = false

    private var transactionID: Int64 = Int64.random(in: 1..<Int64.max)
    var latencyMicroseconds: Int = 0
    var rxBytes = 0
    var txBytes = 0
    var rxPackets = 0
    var txPackets = 0
    var lastPingSentAt: Date?
    var pingSequence: UInt64 = 0

    init(
        tunnel: ETWireTunnel,
        remotePeerID: UInt32,
        isClient: Bool,
        remoteDescription: String,
        engine: ETWireEngine,
        secureSession: ETSecureSession? = nil,
        remoteStaticPublicKey: Data? = nil
    ) {
        self.tunnel = tunnel
        self.remotePeerID = remotePeerID
        self.isClient = isClient
        self.remoteDescription = remoteDescription
        self.tunnelType = tunnel.tunnelType
        self.engine = engine
        self.secureSession = secureSession
        self.remoteStaticPublicKey = remoteStaticPublicKey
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
                    algorithm: engine.encryptionAlgorithm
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
                guard decoded.networkName == engine.networkName else {
                    throw ETWireError.handshakeRejected(
                        "network name 不匹配：\(decoded.networkName) != \(engine.networkName)"
                    )
                }
                guard decoded.networkSecretDigest == engine.secretDigest else {
                    throw ETWireError.handshakeRejected("network secret digest 不匹配")
                }
                link = ETPeerLink(
                    tunnel: tunnel,
                    remotePeerID: decoded.myPeerID,
                    isClient: true,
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
                    algorithm: engine.encryptionAlgorithm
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
            if let sentAt = lastPingSentAt {
                latencyMicroseconds = Int(Date().timeIntervalSince(sentAt) * 1_000_000)
            }
        case ETPacketType.handshake.rawValue:
            break
        case ETPacketType.noiseHandshake1.rawValue,
             ETPacketType.noiseHandshake2.rawValue,
             ETPacketType.noiseHandshake3.rawValue:
            break
        case ETPacketType.data.rawValue:
            guard let payload = decryptIfNeeded(packet) else { return }
            engine?.receiveDataPacket(from: packet.header.from, to: packet.header.to, payload: payload)
        case ETPacketType.rpcRequest.rawValue:
            guard let payload = decryptIfNeeded(packet) else { return }
            handleRPCRequest(payload)
        case ETPacketType.rpcResponse.rawValue:
            guard let payload = decryptIfNeeded(packet) else { return }
            handleRPCResponse(payload)
        default:
            break
        }
    }

    private func decryptIfNeeded(_ packet: ETPacket) -> Data? {
        if let secureSession {
            guard packet.header.isEncrypted else { return packet.payload }
            do {
                return try secureSession.decrypt(
                    packet.payload,
                    sender: packet.header.from,
                    receiver: packet.header.to
                )
            } catch {
                engine?.log(
                    "secure session 解密失败 type=\(packet.header.type) len=\(packet.payload.count)：\(error.localizedDescription)"
                )
                return nil
            }
        }
        guard packet.header.isEncrypted else { return packet.payload }
        do {
            return try engine?.crypto.decrypt(packet.payload)
        } catch {
            engine?.log("AEAD 解密失败 type=\(packet.header.type) flags=\(packet.header.flags) len=\(packet.payload.count)")
            return nil
        }
    }

    /// Ping（不加密）。
    func sendPing() {
        pingSequence &+= 1
        var payload = Data()
        payload.append(contentsOf: withUnsafeBytes(of: pingSequence.littleEndian) { Array($0) })
        lastPingSentAt = Date()
        try? sendRaw(type: ETPacketType.ping.rawValue, to: remotePeerID, payload: payload, flags: 0)
    }

    /// 数据包：to 是最终目的 peer id（可能不是这条连接的对端），由对端按
    /// 官方 OSPF 路由继续转发。
    func sendData(_ ipPacket: Data, to destination: UInt32) throws {
        try sendEncrypted(type: ETPacketType.data.rawValue, to: destination, payload: ipPacket)
    }

    func sendRPC(_ rpc: ETProto.RpcPacket) throws {
        try sendEncrypted(type: ETPacketType.rpcRequest.rawValue, to: rpc.to, payload: rpc.encode())
    }

    func sendRPCResponse(_ rpc: ETProto.RpcPacket) throws {
        try sendEncrypted(type: ETPacketType.rpcResponse.rawValue, to: rpc.to, payload: rpc.encode())
    }

    private func sendEncrypted(type: UInt8, to: UInt32, payload: Data) throws {
        guard let engine else { throw ETWireError.notRunning }
        let ciphertext: Data
        if let secureSession {
            ciphertext = try secureSession.encrypt(
                payload,
                sender: engine.localPeerID,
                receiver: to
            )
        } else {
            ciphertext = engine.crypto.encrypt(payload)
        }
        try sendRaw(
            type: type,
            to: to,
            payload: ciphertext,
            flags: ETPeerHeader.encryptedFlag
        )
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

    func rpcCall(
        descriptor: ETProto.RpcDescriptor,
        request: Data,
        timeout: TimeInterval = 5,
        completion: @escaping (Result<Data, Error>) -> Void
    ) {
        transactionID &+= 1
        let tid = transactionID
        let body = ETProto.RpcRequest(request: request, timeoutMilliseconds: Int32(timeout * 1000)).encode()
        let packet = ETProto.RpcPacket(
            from: engine?.localPeerID ?? 0,
            to: remotePeerID,
            transactionID: tid,
            descriptor: descriptor,
            body: body,
            isRequest: true,
            totalPieces: 0,
            pieceIndex: 0,
            compressionAlgo: ETProto.compressionNone,
            acceptedCompression: ETProto.compressionNone
        )
        pendingLock.lock()
        pendingRPC[tid] = completion
        pendingLock.unlock()
        DispatchQueue.global().asyncAfter(deadline: .now() + timeout) { [weak self] in
            guard let self else { return }
            self.pendingLock.lock()
            let pending = self.pendingRPC.removeValue(forKey: tid)
            self.pendingLock.unlock()
            pending?(.failure(ETWireError.timeout))
        }
        do {
            try sendRPC(packet)
        } catch {
            pendingLock.lock()
            pendingRPC.removeValue(forKey: tid)
            pendingLock.unlock()
            completion(.failure(error))
        }
    }

    private func handleRPCResponse(_ payload: Data) {
        guard let rpc = try? ETProto.RpcPacket.decode(payload) else { return }
        pendingLock.lock()
        let completion = pendingRPC.removeValue(forKey: rpc.transactionID)
        pendingLock.unlock()
        guard let completion else { return }
        guard let response = try? ETProto.RpcResponse.decode(rpc.body) else {
            completion(.failure(ETWireError.malformedPacket("RPC 响应格式错误")))
            return
        }
        if let description = response.errorDescription {
            engine?.log("RPC 错误 tid=\(rpc.transactionID) \(description)")
        }
        completion(.success(response.response))
    }

    private func handleRPCRequest(_ payload: Data) {
        guard let rpc = try? ETProto.RpcPacket.decode(payload),
              let descriptor = rpc.descriptor,
              let engine else { return }
        guard let request = try? ETProto.RpcRequest.decode(rpc.body) else { return }
        engine.handleRPCRequest(
            from: remotePeerID,
            transactionID: rpc.transactionID,
            descriptor: descriptor,
            request: request.request
        ) { [weak self] response in
            guard let self else { return }
            let packet = ETProto.RpcPacket(
                from: engine.localPeerID,
                to: self.remotePeerID,
                transactionID: rpc.transactionID,
                descriptor: descriptor,
                body: ETProto.RpcResponse(response: response).encode(),
                isRequest: false,
                totalPieces: 0,
                pieceIndex: 0,
                compressionAlgo: ETProto.compressionNone,
                acceptedCompression: ETProto.compressionNone
            )
            try? self.sendRPCResponse(packet)
        }
    }

    func close() {
        guard !closed else { return }
        closed = true
        tunnel.close()
        pendingLock.lock()
        let pending = pendingRPC
        pendingRPC.removeAll()
        pendingLock.unlock()
        for (_, completion) in pending {
            completion(.failure(ETWireError.connectionClosed))
        }
    }
}

extension Data {
    /// 日志里只显示公钥前 8 字节，避免刷屏。
    func etHexPrefix() -> String {
        map { String(format: "%02x", $0) }.prefix(8).joined()
    }
}
