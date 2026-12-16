import Foundation
import Network

/// quinn-plaintext 0.3.0 的服务端：一个 UDP 端口上按 DCID 解复用多条连接。
///
/// 每条连接由 `SwiftQUICConnection` 的 plaintext 服务端模式承载。EasyTier
/// 客户端连上后立刻 `open_bi` 并发握手包，监听器把这条双向流交给上层。
/// 一个远端 endpoint 可能先后创建多条 QUIC 连接（官方 endpoint 池会复用
/// 本地端口），所以路由按 DCID 而不是按四元组。
final class QUICPlaintextServer: @unchecked Sendable {
    struct Accepted {
        let connection: SwiftQUICConnection
        let stream: SwiftQUICStream
        let remoteDescription: String
    }

    let host: String
    let requestedPort: UInt16
    private let configuration: SwiftQUICConnection.Configuration
    private let queue = DispatchQueue(label: "swift-quic.plaintext-server")
    private let condition = NSCondition()
    private var listener: NWListener?
    private var peers: [ObjectIdentifier: ServerPeer] = [:]
    private var pending: [Accepted] = []
    private var closed = false
    private var startError: Error?
    private(set) var localPort: UInt16 = 0
    /// 监听器级 Stateless Reset token：注入每条连接广告，未知 DCID 回包用它。
    let statelessResetToken: [UInt8]
    private let debug = ProcessInfo.processInfo.environment["SWIFT_QUIC_DEBUG"] != nil

    init(host: String, port: UInt16,
         configuration: SwiftQUICConnection.Configuration) {
        self.host = host
        self.requestedPort = port
        var configuration = configuration
        configuration.plaintext = true
        var resetToken = [UInt8](quicRandomBytes(16))
        if resetToken.count != 16 {
            resetToken = (0..<16).map { _ in UInt8.random(in: 0...255) }
        }
        self.statelessResetToken = resetToken
        configuration.statelessResetToken = resetToken
        self.configuration = configuration
    }

    func start() throws {
        guard let port = NWEndpoint.Port(rawValue: requestedPort) else {
            throw QUICError.connection("QUIC 监听端口非法：\(requestedPort)")
        }
        let parameters = NWParameters.udp
        parameters.allowLocalEndpointReuse = true
        if !host.isEmpty, host != "0.0.0.0", host != "::" {
            parameters.requiredLocalEndpoint = .hostPort(
                host: NWEndpoint.Host(host), port: port)
        }
        let listener = try NWListener(using: parameters, on: port)
        listener.newConnectionHandler = { [weak self] connection in
            self?.acceptPeer(connection)
        }
        let semaphore = DispatchSemaphore(value: 0)
        listener.stateUpdateHandler = { [weak self] state in
            switch state {
            case .ready:
                self?.localPort = listener.port?.rawValue ?? self?.requestedPort ?? 0
                semaphore.signal()
            case .failed(let error):
                self?.condition.lock()
                self?.startError = error
                self?.condition.broadcast()
                self?.condition.unlock()
                semaphore.signal()
            default:
                break
            }
        }
        self.listener = listener
        listener.start(queue: queue)
        guard semaphore.wait(timeout: .now() + 5) == .success else {
            listener.cancel()
            throw QUICError.connection("QUIC 监听器启动超时")
        }
        if let startError {
            listener.cancel()
            throw QUICError.connection("QUIC 监听失败：\(startError)")
        }
        log("监听 quic://\(host):\(localPort)（plaintext）")
    }

    /// 阻塞等待对端发起一条双向流。返回的 connection 由调用方负责关闭。
    func accept() throws -> Accepted {
        condition.lock()
        defer { condition.unlock() }
        while pending.isEmpty {
            if closed {
                throw QUICError.closed("QUIC 监听器已关闭")
            }
            if let startError {
                throw QUICError.connection("QUIC 监听失败：\(startError)")
            }
            condition.wait(until: Date().addingTimeInterval(1))
        }
        return pending.removeFirst()
    }

    func close() {
        condition.lock()
        if closed {
            condition.unlock()
            return
        }
        closed = true
        condition.broadcast()
        condition.unlock()
        queue.sync {
            listener?.cancel()
            listener = nil
            for peer in peers.values {
                peer.close()
            }
            peers.removeAll()
        }
    }

    // MARK: - 内部

    private func acceptPeer(_ connection: NWConnection) {
        let peer = ServerPeer(connection: connection, server: self)
        peers[ObjectIdentifier(connection)] = peer
        peer.start(on: queue)
    }

    private func deliver(connection: SwiftQUICConnection, stream: SwiftQUICStream,
                         remoteDescription: String) {
        condition.lock()
        if !closed {
            pending.append(Accepted(connection: connection, stream: stream,
                                    remoteDescription: remoteDescription))
            condition.broadcast()
        }
        condition.unlock()
    }

    private func makeConfiguration() -> SwiftQUICConnection.Configuration {
        var configuration = self.configuration
        configuration.maxDatagramSize = 1200
        // 官方 transport_config 的 max_idle_timeout 是 quinn 默认 30s；
        // 服务端不需要主动 keep-alive（客户端每 5s 发一个）。
        configuration.keepAliveInterval = 0
        return configuration
    }

    fileprivate func log(_ message: String) {
        guard debug else { return }
        FileHandle.standardError.write(Data(("[swift-quic-server] " + message + "\n").utf8))
    }

    /// 一个远端 endpoint 对应的 NWConnection 与它承载的 QUIC 连接表。
    /// 所有可变状态只在监听器的串行队列上访问。
    private final class ServerPeer: @unchecked Sendable {
        private let connection: NWConnection
        private weak var server: QUICPlaintextServer?
        private let path: QUICPath
        private var byInitialDCID: [Data: SwiftQUICConnection] = [:]
        private var byLocalCID: [Data: SwiftQUICConnection] = [:]
        private var connections: [SwiftQUICConnection] = []
        private var closed = false
        private let remoteDescription: String
        private let remoteHost: String
        private let remotePort: UInt16

        init(connection: NWConnection, server: QUICPlaintextServer) {
            self.connection = connection
            self.server = server
            // ServerPeer 持有监听器交出的 NWConnection 并负责 cancel；QUICPath 只借用这条共享路径。
            self.path = QUICPath(connection: ManagedNWConnection(connection, ownsConnection: false),
                                 ownsTransport: false)
            self.remoteDescription = "quic://\(connection.endpoint) (inbound)"
            if case let .hostPort(host, port) = connection.endpoint {
                self.remoteHost = "\(host)"
                self.remotePort = port.rawValue
            } else {
                self.remoteHost = "0.0.0.0"
                self.remotePort = 0
            }
        }

        func start(on queue: DispatchQueue) {
            connection.stateUpdateHandler = { [weak self] state in
                guard let self, !self.closed else { return }
                switch state {
                case .ready:
                    self.path.ready = true
                    self.receiveLoop()
                case .failed(let error):
                    self.server?.log("QUIC 监听器 endpoint 失败：\(error)")
                    self.shutdown()
                case .cancelled:
                    self.shutdown()
                default:
                    break
                }
            }
            connection.start(queue: queue)
        }

        func close() {
            shutdown()
        }

        private func shutdown() {
            guard !closed else { return }
            closed = true
            for connection in connections {
                connection.close()
            }
            connections.removeAll()
            byInitialDCID.removeAll()
            byLocalCID.removeAll()
            connection.cancel()
        }

        private func receiveLoop() {
            connection.receiveMessage { [weak self] data, _, _, error in
                guard let self, !self.closed else { return }
                if let data, !data.isEmpty {
                    self.handle([UInt8](data))
                }
                if let error {
                    self.server?.log("QUIC 监听器接收失败：\(error)")
                    self.shutdown()
                    return
                }
                self.receiveLoop()
            }
        }

        private func handle(_ bytes: [UInt8]) {
            guard let header = try? QUICPacketCodec.parseHeader(
                datagram: bytes, offset: 0, destinationConnectionIDLength: 8) else {
                return
            }
            let dcid = Data(header.destinationConnectionID)
            if let connection = byLocalCID[dcid] ?? byInitialDCID[dcid] {
                connection.handleInboundDatagram(bytes, from: path)
                return
            }
            for connection in connections
            where connection.acceptsConnectionID(header.destinationConnectionID) {
                byLocalCID[dcid] = connection
                connection.handleInboundDatagram(bytes, from: path)
                return
            }
            guard case .long(.initial) = header.kind,
                  header.version == QUICPacketCodec.version1,
                  !header.sourceConnectionID.isEmpty,
                  !header.destinationConnectionID.isEmpty,
                  let server else {
                // 非新连接 Initial 又无连接认领此 DCID：回 Stateless Reset
                // （RFC 9000 §10.3，token 与各连接广告的一致）。
                if let server, !header.destinationConnectionID.isEmpty {
                    let reset = QUICPacketCodec.buildStatelessReset(
                        destinationConnectionID: header.destinationConnectionID,
                        token: server.statelessResetToken)
                    connection.send(content: Data(reset), contentContext: .defaultMessage,
                                    isComplete: true, completion: .contentProcessed { _ in })
                }
                return
            }
            createConnection(header: header, bytes: bytes, server: server)
        }

        private func createConnection(header: QUICPacketHeader, bytes: [UInt8],
                                      server: QUICPlaintextServer) {
            let scid = SwiftQUICConnection.randomConnectionID()
            let connection = SwiftQUICConnection(host: remoteHost, port: remotePort,
                                                 configuration: server.makeConfiguration())
            connection.onPeerStream = { [weak self, weak connection] stream in
                guard let self, let connection else { return }
                // EasyTier 只用客户端发起的双向流（id % 4 == 0）。
                guard stream.id % 4 == 0 else {
                    stream.cancel()
                    return
                }
                server.deliver(connection: connection, stream: stream,
                               remoteDescription: self.remoteDescription)
            }
            byInitialDCID[Data(header.destinationConnectionID)] = connection
            byLocalCID[Data(scid)] = connection
            connections.append(connection)
            server.log("新 QUIC 连接 \(remoteDescription) odcid=\(header.destinationConnectionID.etHexPrefix())")
            connection.startServer(
                originalDestinationConnectionID: header.destinationConnectionID,
                peerSourceConnectionID: header.sourceConnectionID,
                sourceConnectionID: scid,
                path: path) { [weak self] result in
                if case .failure(let error) = result {
                    self?.server?.log("QUIC 服务端握手失败：\(error)")
                }
            }
            connection.handleInboundDatagram(bytes, from: path)
        }
    }
}

private extension Array where Element == UInt8 {
    func etHexPrefix() -> String {
        prefix(8).map { String(format: "%02x", $0) }.joined()
    }
}
