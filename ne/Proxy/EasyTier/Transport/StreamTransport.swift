import Foundation
import Network

/// 面向流的传输（TCP；WebSocket 复用同一套帧编解码）。
///
/// 帧格式：4 字节大端长度 + `CoreFrame` 原文。加密在会话层
/// （数据帧 AEAD），链路层不做二次加密——否则中继节点必须解密才能
/// 转发，端到端就没有意义了。
///
/// 既可以作为客户端连到对端，也可以在 `listen` 模式下接受连接：
/// 每个接受进来的连接是独立的一条 link，收到的帧带各自的远端地址。
final class StreamTransport: Transport, @unchecked Sendable {
    let inboundFrames: AsyncStream<TransportInboundFrame>

    private let parameters: NWParameters
    private let queue = DispatchQueue(label: "spotier.stream.transport")
    private let listenPort: UInt16?
    private let connectEndpoint: TransportEndpoint?
    private let scheme: String

    private var listener: NWListener?
    private var connection: ManagedNWConnection?
    private var connections: [ObjectIdentifier: ManagedNWConnection] = [:]
    private var buffers: [ObjectIdentifier: Data] = [:]
    private var continuation: AsyncStream<TransportInboundFrame>.Continuation?
    private var startContinuation: CheckedContinuation<Void, Error>?
    private let lock = NSLock()

    /// 客户端模式：`tcp://host:port`。
    init(connect urlString: String) throws {
        guard let url = URL(string: urlString), let scheme = url.scheme else {
            throw TransportError.unsupportedPeerScheme
        }
        switch scheme {
        case "tcp":
            parameters = .tcp
        case "tls":
            parameters = .tls
        default:
            throw TransportError.unsupportedPeerScheme
        }
        self.scheme = scheme
        connectEndpoint = try TransportEndpoint(urlString: urlString)
        listenPort = nil
        let stream = AsyncStream<TransportInboundFrame>.makeStream(
            bufferingPolicy: .bufferingNewest(2048)
        )
        inboundFrames = stream.stream
        continuation = stream.continuation
    }

    /// 监听模式：`tcp://0.0.0.0:port`。
    init(listen urlString: String) throws {
        guard let url = URL(string: urlString), let scheme = url.scheme else {
            throw TransportError.unsupportedListenerScheme
        }
        switch scheme {
        case "tcp":
            parameters = .tcp
        case "tls":
            parameters = .tls
        default:
            throw TransportError.unsupportedListenerScheme
        }
        self.scheme = scheme
        let endpoint = try TransportEndpoint(urlString: urlString)
        listenPort = endpoint.port
        connectEndpoint = nil
        let stream = AsyncStream<TransportInboundFrame>.makeStream(
            bufferingPolicy: .bufferingNewest(2048)
        )
        inboundFrames = stream.stream
        continuation = stream.continuation
    }

    func start() async throws {
        if let connectEndpoint {
            let connection = ManagedNWConnection(to: connectEndpoint.nwEndpoint, using: parameters)
            lock.withLock {
                self.connection = connection
                connections[ObjectIdentifier(connection)] = connection
            }
            do {
                try await startConnection(connection)
            } catch {
                cleanup(connection)
                throw error
            }
            return
        }

        guard let listenPort else { throw TransportError.unsupportedListenerScheme }
        let listener = try NWListener(
            using: parameters,
            on: NWEndpoint.Port(rawValue: listenPort)!
        )
        self.listener = listener
        listener.newConnectionHandler = { [weak self] rawConnection in
            guard let self else {
                rawConnection.cancel()
                return
            }
            let connection = ManagedNWConnection(rawConnection)
            self.lock.lock()
            self.connections[ObjectIdentifier(connection)] = connection
            self.lock.unlock()
            connection.start(queue: self.queue)
            self.receive(on: connection)
        }
        listener.start(queue: queue)
    }

    func stop() async {
        listener?.cancel()
        listener = nil
        let current = drainConnections()
        for connection in current { connection.close() }
        resumeStart(throwing: TransportError.connectionUnavailable)
        continuation?.finish()
        continuation = nil
    }

    func send(_ frame: CoreFrame, to endpoint: TransportEndpoint) async throws {
        let connection: ManagedNWConnection?
        if let connectEndpoint, connectEndpoint.host == endpoint.host {
            connection = lock.withLock { self.connection }
        } else {
            connection = lock.withLock {
                connections.first { _, value in
                    guard case .hostPort(let host, let port) = value.endpoint else { return false }
                    return String(describing: host) == endpoint.host && port.rawValue == endpoint.port
                }?.value
            }
        }
        guard let connection else {
            throw TransportError.connectionUnavailable
        }

        let payload = try FrameCodec.encode(frame)
        var data = Data()
        data.appendUInt32(UInt32(payload.count))
        data.append(payload)
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            connection.send(content: data, completion: .contentProcessed { error in
                if error == nil {
                    continuation.resume(returning: ())
                } else {
                    continuation.resume(throwing: TransportError.sendFailed)
                }
            })
        }
    }

    private func startConnection(_ connection: ManagedNWConnection) async throws {
        // 必须带超时：连一个没有监听的端口时 NWConnection 会一直停在
        // `.waiting` 重试，不设超时会把整个引擎的启动卡死。
        let timeoutTask = Task { [weak self, weak connection] in
            try? await Task.sleep(nanoseconds: 5_000_000_000)
            guard !Task.isCancelled, let self else { return }
            if self.resumeStart(throwing: TransportError.connectTimeout), let connection {
                self.cleanup(connection)
            }
        }
        defer { timeoutTask.cancel() }
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            lock.withLock {
                startContinuation = continuation
            }
            connection.stateUpdateHandler = { [weak self, weak connection] state in
                guard let self, let connection else { return }
                switch state {
                case .ready:
                    self.resumeStart()
                    self.receive(on: connection)
                case .failed(let error):
                    self.cleanup(connection)
                    self.resumeStart(throwing: error)
                case .cancelled:
                    self.cleanup(connection)
                    self.resumeStart(throwing: TransportError.connectionUnavailable)
                default:
                    break
                }
            }
            connection.start(queue: queue)
        }
    }

    @discardableResult
    private func resumeStart(throwing error: Error? = nil) -> Bool {
        let continuation = lock.withLock {
            let pending = startContinuation
            startContinuation = nil
            return pending
        }
        guard let continuation else { return false }
        if let error {
            continuation.resume(throwing: error)
        } else {
            continuation.resume(returning: ())
        }
        return true
    }

    private func receive(on connection: ManagedNWConnection) {
        connection.receive(minimumIncompleteLength: 1, maximumLength: 64 * 1024) { [weak self] data, _, isComplete, error in
            guard let self else { return }
            let key = ObjectIdentifier(connection)

            self.lock.lock()
            if let data, !data.isEmpty {
                var buffer = self.buffers[key] ?? Data()
                buffer.append(data)
                // 重新归一化 startIndex：Data 切片的下标不是从 0 开始。
                buffer = Data(buffer)
                var frames: [Data] = []
                while buffer.count >= 4 {
                    let length = Int(buffer.readUInt32(at: 0))
                    guard length > 0, length <= FrameCodec.maximumFrameLength else {
                        buffer.removeAll()
                        break
                    }
                    guard buffer.count >= 4 + length else { break }
                    frames.append(buffer.subdata(in: 4..<(4 + length)))
                    buffer = Data(buffer.dropFirst(4 + length))
                }
                self.buffers[key] = buffer
                self.lock.unlock()

                for frame in frames {
                    guard let decoded = try? FrameCodec.decode(frame) else { continue }
                    self.continuation?.yield(TransportInboundFrame(
                        frame: decoded,
                        remoteEndpoint: self.remoteEndpoint(of: connection)
                    ))
                }
            } else {
                self.lock.unlock()
            }

            if let error {
                _ = error
                self.cleanup(connection)
                return
            }
            if isComplete {
                self.cleanup(connection)
                return
            }
            self.receive(on: connection)
        }
    }

    private func cleanup(_ connection: ManagedNWConnection) {
        let key = ObjectIdentifier(connection)
        lock.lock()
        connections.removeValue(forKey: key)
        buffers.removeValue(forKey: key)
        if self.connection === connection { self.connection = nil }
        lock.unlock()
        connection.close()
    }

    private func drainConnections() -> [ManagedNWConnection] {
        lock.lock()
        defer { lock.unlock() }
        let values = Array(connections.values)
        connections.removeAll()
        buffers.removeAll()
        return values
    }

    private func remoteEndpoint(of connection: ManagedNWConnection) -> TransportEndpoint {
        switch connection.endpoint {
        case .hostPort(let host, let port):
            return TransportEndpoint(scheme: scheme, host: String(describing: host), port: port.rawValue)
        default:
            return TransportEndpoint(scheme: scheme, host: "unknown", port: 0)
        }
    }
}
