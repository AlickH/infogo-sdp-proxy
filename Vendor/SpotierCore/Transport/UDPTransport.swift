import Foundation
import Network

final class UDPTransport: Transport, @unchecked Sendable {
    let inboundFrames: AsyncStream<TransportInboundFrame>

    private let bindPort: UInt16
    private let queue = DispatchQueue(label: "spotier.udp.transport")
    private var listener: NWListener?
    private var continuation: AsyncStream<TransportInboundFrame>.Continuation?
    /// 每个远端 endpoint 保留一条 NWConnection：从它发出的包，对端回复会回到这条
    /// 连接的本地端口。之前每次发送都新建连接并在发送完成后 cancel，对端的
    /// hello 响应会打到一个已关闭的端口，bootstrap 永远建立不了会话。
    private var outboundConnections: [TransportEndpoint: NWConnection] = [:]
    /// 监听侧收到的连接：回复必须从同一条连接发出，源端口才是监听端口；
    /// 否则对端连到 listener 的 UDP socket 会因为源端口不匹配丢弃回复。
    private var inboundConnections: [TransportEndpoint: NWConnection] = [:]
    private let lock = NSLock()

    init(bindPort: UInt16) {
        self.bindPort = bindPort
        let stream = AsyncStream<TransportInboundFrame>.makeStream()
        inboundFrames = stream.stream
        continuation = stream.continuation
    }

    func start() async throws {
        let listener = try NWListener(
            using: .udp,
            on: NWEndpoint.Port(rawValue: bindPort)!
        )
        self.listener = listener

        listener.newConnectionHandler = { [weak self] connection in
            connection.start(queue: self?.queue ?? .main)
            self?.receive(on: connection, inbound: true)
        }
        listener.start(queue: queue)
    }

    func stop() async {
        listener?.cancel()
        listener = nil
        for connection in drainConnections() {
            connection.cancel()
        }
        continuation?.finish()
    }

    /// 同步取出并清空所有连接；NSLock 的 lock/unlock 不能直接出现在 async 函数里。
    private func drainConnections() -> [NWConnection] {
        lock.lock()
        defer { lock.unlock() }
        let connections = Array(outboundConnections.values) + Array(inboundConnections.values)
        outboundConnections.removeAll()
        inboundConnections.removeAll()
        return connections
    }

    func send(_ frame: CoreFrame, to endpoint: TransportEndpoint) async throws {
        let data = try FrameCodec.encode(frame)
        let connection = connection(for: endpoint)
        do {
            try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
                connection.send(content: data, completion: .contentProcessed { error in
                    if error == nil {
                        continuation.resume(returning: ())
                    } else {
                        continuation.resume(throwing: TransportError.sendFailed)
                    }
                })
            }
        } catch {
            discard(connection, for: endpoint)
            throw error
        }
    }

    private func connection(for endpoint: TransportEndpoint) -> NWConnection {
        lock.lock()
        defer { lock.unlock() }
        // 优先复用监听侧的连接：从它发出去的源端口是 listener 端口。
        if let inbound = inboundConnections[endpoint] { return inbound }
        if let existing = outboundConnections[endpoint] { return existing }
        let connection = NWConnection(to: endpoint.nwEndpoint, using: .udp)
        outboundConnections[endpoint] = connection
        connection.start(queue: queue)
        receive(on: connection, inbound: false)
        return connection
    }

    private func discard(_ connection: NWConnection, for endpoint: TransportEndpoint) {
        lock.lock()
        if outboundConnections[endpoint] === connection {
            outboundConnections.removeValue(forKey: endpoint)
        }
        if inboundConnections[endpoint] === connection {
            inboundConnections.removeValue(forKey: endpoint)
        }
        lock.unlock()
        connection.cancel()
    }

    private func receive(on connection: NWConnection, inbound: Bool) {
        connection.receiveMessage { [weak self] data, _, isComplete, error in
            guard let self else { return }
            let remoteEndpoint = self.remoteEndpoint(from: connection.endpoint)
            if let error {
                _ = error
                if let remoteEndpoint {
                    self.lock.lock()
                    if self.inboundConnections[remoteEndpoint] === connection {
                        self.inboundConnections.removeValue(forKey: remoteEndpoint)
                    }
                    self.lock.unlock()
                }
                return
            }
            if let data,
               let frame = try? FrameCodec.decode(data),
               let remoteEndpoint {
                if inbound {
                    self.lock.lock()
                    self.inboundConnections[remoteEndpoint] = connection
                    self.lock.unlock()
                }
                self.continuation?.yield(TransportInboundFrame(
                    frame: frame,
                    remoteEndpoint: remoteEndpoint
                ))
            }
            // UDP 的每个 datagram 都是 isComplete = true；不能把它当成
            // 连接关闭（TCP 语义）。这里必须继续 re-arm，否则只会读到第一个包。
            _ = isComplete
            self.receive(on: connection, inbound: inbound)
        }
    }

    private func remoteEndpoint(from endpoint: NWEndpoint) -> TransportEndpoint? {
        switch endpoint {
        case .hostPort(let host, let port):
            return TransportEndpoint(host: String(describing: host), port: port.rawValue)
        default:
            return nil
        }
    }
}
