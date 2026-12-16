import CryptoKit
import Foundation
import Network

/// WebSocket 传输（RFC 6455）：在 TCP/TLS 上做 HTTP Upgrade，之后每个
/// 二进制消息承载一个 `CoreFrame`。
///
/// 为什么需要它：企业网/公共 Wi-Fi 经常只放行 80/443 上的 HTTP(S)，
/// UDP 与裸 TCP 都被丢。EasyTier 的 `ws://` / `wss://` 就是这个场景的
/// 连接路径；服务端模式只用于对等节点/自检，不是独立的「中继服务器」。
///
/// 只做协议需要的最小子集：二进制帧、掩码（客户端必须掩码）、控制帧
/// ping/pong/close、单帧消息。`CoreFrame` 上限 60KB，不需要分片。
final class WebSocketTransport: Transport, @unchecked Sendable {
    static let guid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

    let inboundFrames: AsyncStream<TransportInboundFrame>

    private enum Role {
        case client(host: String, port: UInt16, path: String)
        case listener(port: UInt16)
    }

    private let role: Role
    private let scheme: String
    private let parameters: NWParameters
    private let queue = DispatchQueue(label: "spotier.websocket.transport")
    private let lock = NSLock()

    private var listener: NWListener?
    private var connections: [ObjectIdentifier: WebSocketLink] = [:]
    private var pendingConnection: ManagedNWConnection?
    private var continuation: AsyncStream<TransportInboundFrame>.Continuation?
    private var startContinuation: CheckedContinuation<Void, Error>?

    init(connect urlString: String) throws {
        guard let url = URL(string: urlString), let scheme = url.scheme,
              let host = url.host, let port = url.port else {
            throw TransportError.unsupportedPeerScheme
        }
        switch scheme {
        case "ws": parameters = .tcp
        case "wss": parameters = .tls
        default: throw TransportError.unsupportedPeerScheme
        }
        self.scheme = scheme
        role = .client(host: host, port: UInt16(port), path: url.path.isEmpty ? "/" : url.path)
        let stream = AsyncStream<TransportInboundFrame>.makeStream(
            bufferingPolicy: .bufferingNewest(2048)
        )
        inboundFrames = stream.stream
        continuation = stream.continuation
    }

    init(listen urlString: String) throws {
        guard let url = URL(string: urlString), let scheme = url.scheme,
              let port = url.port else {
            throw TransportError.unsupportedListenerScheme
        }
        switch scheme {
        case "ws": parameters = .tcp
        case "wss": parameters = .tls
        default: throw TransportError.unsupportedListenerScheme
        }
        self.scheme = scheme
        role = .listener(port: UInt16(port))
        let stream = AsyncStream<TransportInboundFrame>.makeStream(
            bufferingPolicy: .bufferingNewest(2048)
        )
        inboundFrames = stream.stream
        continuation = stream.continuation
    }

    // MARK: - 生命周期

    func start() async throws {
        switch role {
        case .client(let host, let port, let path):
            let endpoint = NWEndpoint.hostPort(
                host: NWEndpoint.Host(host),
                port: NWEndpoint.Port(rawValue: port)!
            )
            let connection = ManagedNWConnection(to: endpoint, using: parameters)
            lock.withLock { pendingConnection = connection }
            do {
                try await connect(connection)
            } catch {
                lock.withLock { if pendingConnection === connection { pendingConnection = nil } }
                connection.close()
                throw error
            }
            lock.withLock { if pendingConnection === connection { pendingConnection = nil } }
            let link = WebSocketLink(
                connection: connection,
                queue: queue,
                masksOutbound: true,
                remote: TransportEndpoint(scheme: scheme, host: host, port: port),
                server: false
            )
            link.onFrame = { [weak self] frame in self?.deliver(frame, from: link) }
            link.onClose = { [weak self] in self?.cleanup(link) }
            lock.withLock { connections[ObjectIdentifier(connection)] = link }
            do {
                try await link.performClientHandshake(host: "\(host):\(port)", path: path)
            } catch {
                link.close()
                throw error
            }

        case .listener(let port):
            let listener = try NWListener(using: parameters, on: NWEndpoint.Port(rawValue: port)!)
            self.listener = listener
            listener.newConnectionHandler = { [weak self] rawConnection in
                guard let self else {
                    rawConnection.cancel()
                    return
                }
                let connection = ManagedNWConnection(rawConnection)
                connection.start(queue: self.queue)
                let link = WebSocketLink(
                    connection: connection,
                    queue: self.queue,
                    masksOutbound: false,
                    remote: self.remoteEndpoint(of: connection),
                    server: true
                )
                link.onFrame = { [weak self] frame in self?.deliver(frame, from: link) }
                link.onClose = { [weak self] in self?.cleanup(link) }
                self.lock.withLock {
                    self.connections[ObjectIdentifier(connection)] = link
                }
                link.acceptServerConnection()
            }
            listener.start(queue: queue)
        }
    }

    func stop() async {
        listener?.cancel()
        listener = nil
        let (links, pending) = lock.withLock { () -> ([WebSocketLink], ManagedNWConnection?) in
            let values = Array(connections.values)
            connections.removeAll()
            let pending = pendingConnection
            pendingConnection = nil
            return (values, pending)
        }
        for link in links { link.close() }
        pending?.close()
        resumeStart(throwing: TransportError.connectionUnavailable)
        continuation?.finish()
        continuation = nil
    }

    func send(_ frame: CoreFrame, to endpoint: TransportEndpoint) async throws {
        let link = lock.withLock { () -> WebSocketLink? in
            if case .client = role {
                return connections.values.first
            }
            return connections.first { _, value in
                value.remote.host == endpoint.host && value.remote.port == endpoint.port
            }?.value
        }
        guard let link else { throw TransportError.connectionUnavailable }
        try await link.send(frame: frame)
    }

    // MARK: - 内部

    private func deliver(_ frame: CoreFrame, from link: WebSocketLink) {
        continuation?.yield(TransportInboundFrame(frame: frame, remoteEndpoint: link.remote))
    }

    private func cleanup(_ link: WebSocketLink) {
        lock.withLock {
            connections.removeValue(forKey: ObjectIdentifier(link.connection))
        }
    }

    private func remoteEndpoint(of connection: ManagedNWConnection) -> TransportEndpoint {
        switch connection.endpoint {
        case .hostPort(let host, let port):
            return TransportEndpoint(
                scheme: scheme,
                host: String(describing: host),
                port: port.rawValue
            )
        default:
            return TransportEndpoint(scheme: scheme, host: "unknown", port: 0)
        }
    }

    private func connect(_ connection: ManagedNWConnection) async throws {
        let timeoutTask = Task { [weak self, weak connection] in
            try? await Task.sleep(nanoseconds: 5_000_000_000)
            guard !Task.isCancelled, let self else { return }
            if self.resumeStart(throwing: TransportError.connectTimeout) {
                connection?.close()
            }
        }
        defer { timeoutTask.cancel() }
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            lock.withLock { startContinuation = continuation }
            connection.stateUpdateHandler = { [weak self, weak connection] state in
                guard let self, let connection else { return }
                switch state {
                case .ready:
                    self.resumeStart()
                case .failed(let error):
                    connection.close()
                    self.resumeStart(throwing: error)
                case .cancelled:
                    connection.close()
                    self.resumeStart(throwing: TransportError.connectionUnavailable)
                default: break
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
}

/// 一条 WebSocket 连接：HTTP Upgrade + 帧编解码。
private final class WebSocketLink: @unchecked Sendable {
    let connection: ManagedNWConnection
    let remote: TransportEndpoint
    var onFrame: ((CoreFrame) -> Void)?
    var onClose: (() -> Void)?

    private let queue: DispatchQueue
    private let masksOutbound: Bool
    private let server: Bool
    private var buffer = Data()
    private var handshakeDone = false
    private var handshakeContinuation: CheckedContinuation<Void, Error>?
    private var closing = false
    private let key = Data((0..<16).map { _ in UInt8.random(in: 0...255) })

    init(connection: ManagedNWConnection, queue: DispatchQueue, masksOutbound: Bool,
         remote: TransportEndpoint, server: Bool) {
        self.connection = connection
        self.queue = queue
        self.masksOutbound = masksOutbound
        self.remote = remote
        self.server = server
    }

    // MARK: - 握手

    func performClientHandshake(host: String, path: String) async throws {
        var request = "GET \(path) HTTP/1.1\r\n"
        request += "Host: \(host)\r\n"
        request += "Upgrade: websocket\r\n"
        request += "Connection: Upgrade\r\n"
        request += "Sec-WebSocket-Key: \(key.base64EncodedString())\r\n"
        request += "Sec-WebSocket-Version: 13\r\n\r\n"
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            connection.send(content: Data(request.utf8), completion: .contentProcessed { error in
                if let error {
                    continuation.resume(throwing: error)
                } else {
                    continuation.resume(returning: ())
                }
            })
        }
        startReadLoop()
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            handshakeContinuation = continuation
        }
    }

    func acceptServerConnection() {
        startReadLoop()
    }

    private func startReadLoop() {
        guard !closing else { return }
        connection.receive(minimumIncompleteLength: 1, maximumLength: 64 * 1024) { [weak self] data, _, isComplete, error in
            guard let self else { return }
            if let data, !data.isEmpty {
                self.buffer.append(data)
                if !self.handshakeDone {
                    self.consumeHandshake()
                }
                if self.handshakeDone {
                    self.drainFrames()
                }
            }
            if let error {
                _ = error
                self.finish(with: TransportError.connectionUnavailable)
                return
            }
            if isComplete {
                self.finish(with: TransportError.connectionUnavailable)
                return
            }
            self.startReadLoop()
        }
    }

    private func consumeHandshake() {
        guard let marker = buffer.range(of: Data("\r\n\r\n".utf8)) else {
            if buffer.count > 64 * 1024 {
                finish(with: TransportError.websocketHandshake("握手超长"))
            }
            return
        }
        let head = buffer.subdata(in: buffer.startIndex..<marker.lowerBound)
        buffer.removeSubrange(buffer.startIndex..<marker.upperBound)
        buffer = Data(buffer)
        do {
            if server {
                try respondToClientHandshake(head)
            } else {
                try validateServerHandshake(head)
            }
            handshakeDone = true
            handshakeContinuation?.resume(returning: ())
            handshakeContinuation = nil
        } catch {
            finish(with: error)
        }
    }

    private func validateServerHandshake(_ head: Data) throws {
        guard let text = String(data: head, encoding: .isoLatin1) else {
            throw TransportError.websocketHandshake("响应不是文本")
        }
        let lines = text.components(separatedBy: "\r\n")
        guard let status = lines.first, status.contains(" 101 ") else {
            throw TransportError.websocketHandshake("状态行不是 101：\(lines.first ?? "")")
        }
        let expected = Self.acceptValue(for: key)
        let accept = lines.first { $0.lowercased().hasPrefix("sec-websocket-accept:") }?
            .split(separator: ":", maxSplits: 1).last?
            .trimmingCharacters(in: .whitespaces)
        guard accept == expected else {
            throw TransportError.websocketHandshake("Sec-WebSocket-Accept 不匹配")
        }
    }

    private func respondToClientHandshake(_ head: Data) throws {
        guard let text = String(data: head, encoding: .isoLatin1) else {
            throw TransportError.websocketHandshake("请求不是文本")
        }
        let lines = text.components(separatedBy: "\r\n")
        guard let requestLine = lines.first,
              requestLine.split(separator: " ").first == "GET" else {
            throw TransportError.websocketHandshake("不是 WebSocket Upgrade 请求")
        }
        let keyText = lines.first { $0.lowercased().hasPrefix("sec-websocket-key:") }?
            .split(separator: ":", maxSplits: 1).last?
            .trimmingCharacters(in: .whitespaces) ?? ""
        guard let keyData = Data(base64Encoded: keyText) else {
            throw TransportError.websocketHandshake("Sec-WebSocket-Key 无效")
        }
        var response = "HTTP/1.1 101 Switching Protocols\r\n"
        response += "Upgrade: websocket\r\n"
        response += "Connection: Upgrade\r\n"
        response += "Sec-WebSocket-Accept: \(Self.acceptValue(for: keyData))\r\n\r\n"
        connection.send(content: Data(response.utf8), completion: .contentProcessed { _ in })
    }

    static func acceptValue(for key: Data) -> String {
        let digest = Insecure.SHA1.hash(data: key + Data(WebSocketTransport.guid.utf8))
        return Data(digest).base64EncodedString()
    }

    // MARK: - 帧

    func send(frame: CoreFrame) async throws {
        let payload = try FrameCodec.encode(frame)
        let data = Self.encodeFrame(payload: payload, mask: masksOutbound)
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            connection.send(content: data, completion: .contentProcessed { error in
                if let error {
                    continuation.resume(throwing: error)
                } else {
                    continuation.resume(returning: ())
                }
            })
        }
    }

    private func drainFrames() {
        while true {
            guard let parsed = Self.decodeFrame(buffer) else { return }
            buffer.removeSubrange(buffer.startIndex..<(buffer.startIndex + parsed.consumed))
            buffer = Data(buffer)
            switch parsed.opcode {
            case 0x0, 0x1, 0x2:
                if let frame = try? FrameCodec.decode(parsed.payload) {
                    onFrame?(frame)
                }
            case 0x8:
                close()
                return
            case 0x9:
                sendControl(opcode: 0xA, payload: parsed.payload)
            default:
                break
            }
        }
    }

    private func sendControl(opcode: UInt8, payload: Data) {
        let data = Self.encodeFrame(payload: payload, mask: masksOutbound, opcode: opcode)
        connection.send(content: data, completion: .contentProcessed { _ in })
    }

    func close() {
        guard !closing else { return }
        closing = true
        let pendingHandshake = handshakeContinuation
        handshakeContinuation = nil
        connection.close()
        pendingHandshake?.resume(throwing: TransportError.connectionUnavailable)
        onClose?()
    }

    private func finish(with error: Error) {
        handshakeContinuation?.resume(throwing: error)
        handshakeContinuation = nil
        close()
    }

    static func encodeFrame(payload: Data, mask: Bool, opcode: UInt8 = 0x2) -> Data {
        var frame = Data()
        frame.append(0x80 | opcode)
        let maskBit: UInt8 = mask ? 0x80 : 0
        if payload.count < 126 {
            frame.append(maskBit | UInt8(payload.count))
        } else if payload.count <= Int(UInt16.max) {
            frame.append(maskBit | 126)
            frame.appendUInt16(UInt16(payload.count))
        } else {
            frame.append(maskBit | 127)
            frame.appendUInt64(UInt64(payload.count))
        }
        if mask {
            let maskKey = Data((0..<4).map { _ in UInt8.random(in: 0...255) })
            frame.append(maskKey)
            let bytes = [UInt8](payload)
            let keyBytes = [UInt8](maskKey)
            frame.append(contentsOf: bytes.enumerated().map { $0.element ^ keyBytes[$0.offset % 4] })
        } else {
            frame.append(payload)
        }
        return frame
    }

    struct ParsedFrame {
        var opcode: UInt8
        var payload: Data
        var consumed: Int
    }

    /// 返回 nil 表示数据还不完整（或长度非法）。
    static func decodeFrame(_ data: Data) -> ParsedFrame? {
        guard data.count >= 2 else { return nil }
        let first = data[data.startIndex]
        let second = data[data.startIndex + 1]
        let opcode = first & 0x0F
        let masked = second & 0x80 != 0
        var length = Int(second & 0x7F)
        var offset = 2
        if length == 126 {
            guard data.count >= offset + 2 else { return nil }
            length = Int(data.readUInt16(at: offset))
            offset += 2
        } else if length == 127 {
            guard data.count >= offset + 8 else { return nil }
            length = Int(data.readUInt64(at: offset))
            offset += 8
        }
        guard length >= 0, length <= FrameCodec.maximumFrameLength else { return nil }
        var maskKey: [UInt8] = []
        if masked {
            guard data.count >= offset + 4 else { return nil }
            maskKey = (0..<4).map { data[data.startIndex + offset + $0] }
            offset += 4
        }
        guard data.count >= offset + length else { return nil }
        var payload = data.subdata(
            in: (data.startIndex + offset)..<(data.startIndex + offset + length)
        )
        if masked, !maskKey.isEmpty {
            let bytes = [UInt8](payload)
            payload = Data(bytes.enumerated().map { $0.element ^ maskKey[$0.offset % 4] })
        }
        return ParsedFrame(opcode: opcode, payload: payload, consumed: offset + length)
    }
}
