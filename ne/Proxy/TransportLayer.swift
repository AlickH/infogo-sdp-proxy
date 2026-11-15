import Foundation
import Network

/// 传输层选择：纯 TCP/TLS、WebSocket、gRPC 或 HTTP/2。
///
/// 这些协议复用同一层——trojan / vless / vmess 的 `network` 字段决定用哪个。
enum TransportLayer {
    static func wrap(conn: NWConnection, config: [String: String],
                     maps: [String: [String: String]], server: String, sni: String,
                     scheme: String, queue: DispatchQueue,
                     completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        let network = (config["network"] ?? "tcp").lowercased()
        switch network {
        case "ws":
            let options = WebSocketOptions.make(config: config, maps: maps,
                                                server: server, sni: sni)
            WebSocket.open(conn: conn, path: options.path, host: options.host,
                           queue: queue, completion: completion)
        case "grpc":
            let options = GRPCOptions.make(config: config, maps: maps)
            GRPCStream.open(conn: conn, service: options.service,
                            host: sni.isEmpty ? server : sni, scheme: scheme,
                            queue: queue, completion: completion)
        case "h2":
            let options = H2Options.make(config: config, maps: maps,
                                         server: server, sni: sni)
            H2Stream.open(conn: conn, path: options.path, host: options.host,
                          scheme: scheme, queue: queue, completion: completion)
        default:
            completion(.success(NWConnectionStream(conn)))
        }
    }
}

/// 等待 QUIC 连接 ready 的桥；超时/失败都抛错。
final class QUICReadyBox: @unchecked Sendable {
    private let lock = NSLock()
    private var continuation: CheckedContinuation<Void, Error>?

    init(_ continuation: CheckedContinuation<Void, Error>) {
        self.continuation = continuation
        DispatchQueue.global().asyncAfter(deadline: .now() + 15) { [weak self] in
            self?.finish(.failure(DialerError.transport("QUIC 连接超时")))
        }
    }

    func update(_ state: NetworkChannel<QUIC>.State) {
        switch state {
        case .ready:
            finish(.success(()))
        case .failed(let error):
            finish(.failure(DialerError.transport("QUIC 连接失败：\(error)")))
        case .cancelled:
            finish(.failure(DialerError.transport("tuic 连接被取消")))
        default:
            break
        }
    }

    private func finish(_ result: Result<Void, Error>) {
        lock.lock()
        let continuation = self.continuation
        self.continuation = nil
        lock.unlock()
        continuation?.resume(with: result)
    }
}

/// 一条 QUIC 双向流，对转发层暴露 ProxyStream（TUIC / trojan 的 quic 传输共用）。
///
/// 发送走 AsyncStream 队列（保证顺序），接收用按需拉取（天然背压）：
/// 只有转发层要数据时才 await QUIC 的 receive。
final class QUICProxyStream: ProxyStream, @unchecked Sendable {
    private enum Outgoing: @unchecked Sendable {
        case data(Data, (Error?) -> Void)
        case finish
    }

    private let stream: QUIC.Stream<QUICStream>
    private let queue: DispatchQueue
    private let sendStream: AsyncStream<Outgoing>
    private let sendContinuation: AsyncStream<Outgoing>.Continuation

    private var inbound = Data()
    private var eof = false
    private var failure: Error?
    private var pendingReceive: ((Data?, Bool, Error?) -> Void)?
    private var pendingMaximum = 0
    private var pulling = false
    private var closed = false

    var onFailure: ((Error) -> Void)?

    init(stream: QUIC.Stream<QUICStream>, queue: DispatchQueue) {
        self.stream = stream
        self.queue = queue
        let pair = AsyncStream.makeStream(of: Outgoing.self)
        sendStream = pair.stream
        sendContinuation = pair.continuation
        Task { [weak self] in
            for await item in pair.stream {
                guard let self else { return }
                switch item {
                case .data(let data, let completion):
                    do {
                        try await self.stream.send(data)
                        self.queue.async { completion(nil) }
                    } catch {
                        self.queue.async {
                            completion(error)
                            self.fail(error)
                        }
                        return
                    }
                case .finish:
                    do {
                        try await self.stream.send(Data(), endOfStream: true)
                    } catch {
                        self.queue.async { self.fail(error) }
                    }
                    return
                }
            }
        }
    }

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        guard failure == nil, !closed else {
            completion(failure ?? DialerError.transport("流已关闭"))
            return
        }
        sendContinuation.yield(.data(data, completion))
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        if let failure { completion(nil, false, failure); return }
        if !inbound.isEmpty {
            let n = min(inbound.count, maximumLength)
            let chunk = Data(inbound.prefix(n))
            inbound.removeFirst(n)
            completion(chunk, false, nil)
            return
        }
        if eof {
            completion(nil, true, nil)
            return
        }
        pendingReceive = completion
        pendingMaximum = maximumLength
        pull()
    }

    func finishSend() {
        guard !closed else { return }
        closed = true
        sendContinuation.yield(.finish)
    }

    func cancel() {
        guard !closed else { return }
        closed = true
        sendContinuation.yield(.finish)
    }

    private func pull() {
        guard !pulling, !closed, failure == nil, !eof else { return }
        pulling = true
        Task { [weak self] in
            guard let self else { return }
            do {
                let message = try await self.stream.receive(atLeast: 1, atMost: 64 * 1024)
                let data = message.content
                let ended = message.metadata.endOfStream
                self.queue.async {
                    self.pulling = false
                    self.inbound.append(data)
                    if ended { self.eof = true }
                    self.deliver()
                }
            } catch {
                self.queue.async {
                    self.pulling = false
                    self.fail(error)
                }
            }
        }
    }

    private func deliver() {
        guard let completion = pendingReceive else { return }
        if !inbound.isEmpty {
            let n = min(inbound.count, max(1, pendingMaximum))
            let chunk = Data(inbound.prefix(n))
            inbound.removeFirst(n)
            pendingReceive = nil
            completion(chunk, false, nil)
        } else if eof {
            pendingReceive = nil
            completion(nil, true, nil)
        } else {
            pull()
        }
    }

    private func fail(_ error: Error) {
        guard failure == nil else { return }
        failure = error
        sendContinuation.finish()
        let pending = pendingReceive
        pendingReceive = nil
        pending?(nil, false, error)
        onFailure?(error)
    }
}

/// v2ray 的 QUIC 传输（`network: quic`）：一条 QUIC 连接上每次拨号开一条
/// 双向流，流里直接是代理协议字节（没有额外的帧头）。
///
/// SNI 由 Network.framework 取连接 endpoint 的 host——QUIC 的 TLS 选项没有
/// 暴露 server_name，和 TUIC 的情况相同。
actor QUICTransportCore {
    private let host: String
    private let port: UInt16
    private let alpn: [String]
    private let skipVerify: Bool
    private var connection: NetworkConnection<QUIC>?
    private var creating: Task<NetworkConnection<QUIC>, Error>?

    init(host: String, port: UInt16, alpn: [String], skipVerify: Bool) {
        self.host = host
        self.port = port
        self.alpn = alpn
        self.skipVerify = skipVerify
    }

    func openStream() async throws -> QUIC.Stream<QUICStream> {
        do {
            return try await openOnce()
        } catch {
            // 连接可能已经被服务端空闲关闭：丢掉重来一次
            connection = nil
            return try await openOnce()
        }
    }

    private func openOnce() async throws -> QUIC.Stream<QUICStream> {
        let conn = try await ensure()
        return try await conn.openStream(directionality: .bidirectional)
    }

    private func ensure() async throws -> NetworkConnection<QUIC> {
        if let connection { return connection }
        if let creating { return try await creating.value }
        let task = Task { try await self.createConnection() }
        creating = task
        do {
            let conn = try await task.value
            connection = conn
            creating = nil
            return conn
        } catch {
            creating = nil
            throw error
        }
    }

    private func createConnection() async throws -> NetworkConnection<QUIC> {
        var options = QUIC(alpn: alpn)
        if skipVerify {
            options = options.tls.certificateValidator { _, _ in true }
        }
        guard let endpointPort = NWEndpoint.Port(rawValue: port) else {
            throw DialerError.badConfig("QUIC 传输端口无效")
        }
        let conn = NetworkConnection(to: .hostPort(host: .init(host), port: endpointPort)) {
            options
        }
        try await withCheckedThrowingContinuation { continuation in
            let box = QUICReadyBox(continuation)
            conn.onStateUpdate { _, state in box.update(state) }
            _ = conn.start()
        }
        return conn
    }
}
