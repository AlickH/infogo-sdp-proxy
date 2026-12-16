import Foundation

/// EasyTier `quic://` 传输。
///
/// 官方 v2.6.4 用的是 `quinn-plaintext 0.3.0`，不是 TLS QUIC：没有 ALPN、
/// CRYPTO 里是裸 transport parameters、载荷不加密、包尾 8 字节 SeaHash tag、
/// 不做头保护。这里复用 `SwiftQUICConnection(plaintext: true)`，在一条双向
/// 流上承载与 TCP 相同的 4 字节小端长度 + ZCPacket 帧。
final class ETQUICTunnel: ETWireTunnel, @unchecked Sendable {
    /// 官方 `FramedReader` 的 max_packet_size：服务端 2000、客户端 4500；
    /// ZCPacket 实际受 MTU 限制，取两者都可接受的上限。
    static let maximumFrameLength = 4500

    var tunnelType: String { "quic" }

    let remoteDescription: String
    private let connection: SwiftQUICConnection
    private let stream: SwiftQUICStream
    private let condition = NSCondition()
    private var buffer = Data()
    private var readError: Error?
    private var eof = false
    private var closed = false
    private var receiving = false

    init(connection: SwiftQUICConnection, stream: SwiftQUICStream,
         remoteDescription: String) {
        self.connection = connection
        self.stream = stream
        self.remoteDescription = remoteDescription
        stream.onFailure = { [weak self] error in
            self?.fail(error)
        }
        startReceiving()
    }

    // MARK: - 拨号

    static func connect(host: String, port: UInt16,
                        timeout: TimeInterval = 8) throws -> ETQUICTunnel {
        let configuration = plaintextConfiguration(handshakeTimeout: timeout)
        let connection = SwiftQUICConnection(host: host, port: port,
                                             configuration: configuration)
        let box = StartResultBox()
        connection.start { result in
            box.result = result
            box.semaphore.signal()
        }
        guard box.semaphore.wait(timeout: .now() + timeout + 2) == .success else {
            connection.close()
            throw ETWireError.socketFailure("QUIC 握手超时（\(host):\(port)）")
        }
        if case .failure(let error) = box.result {
            connection.close()
            throw ETWireError.socketFailure(
                "QUIC 握手失败（\(host):\(port)）：\(error.localizedDescription)")
        }
        let stream = connection.openStream()
        return ETQUICTunnel(connection: connection, stream: stream,
                            remoteDescription: "quic://\(host):\(port)")
    }

    /// 服务端监听器接受的连接：双向流由对端发起。
    static func accept(connection: SwiftQUICConnection, stream: SwiftQUICStream,
                       remoteDescription: String) -> ETQUICTunnel {
        ETQUICTunnel(connection: connection, stream: stream,
                     remoteDescription: remoteDescription)
    }

    static func plaintextConfiguration(
        handshakeTimeout: TimeInterval = 8
    ) -> SwiftQUICConnection.Configuration {
        var configuration = SwiftQUICConnection.Configuration(alpn: [])
        configuration.plaintext = true
        configuration.serverName = nil
        configuration.idleTimeout = 30
        configuration.handshakeTimeout = handshakeTimeout
        configuration.maxDatagramSize = 1200
        // 官方 transport_config 的 keep_alive_interval=5s。
        configuration.keepAliveInterval = 5
        if let path = ProcessInfo.processInfo.environment["ET_WIRE_QUIC_QLOG"] {
            configuration.qlogPath = path
        }
        return configuration
    }

    // MARK: - ETWireTunnel

    func readPacket() throws -> ETPacket {
        let header = try readExactly(4)
        let bodyLength = Int(header[header.startIndex])
            | Int(header[header.startIndex + 1]) << 8
            | Int(header[header.startIndex + 2]) << 16
            | Int(header[header.startIndex + 3]) << 24
        guard bodyLength > 0, bodyLength <= Self.maximumFrameLength else {
            throw ETWireError.malformedPacket("QUIC 帧长度非法：\(bodyLength)")
        }
        return try ETPacket.decode(try readExactly(bodyLength))
    }

    func writePacket(_ packet: ETPacket) throws {
        let body = packet.encode()
        guard body.count <= Self.maximumFrameLength else {
            throw ETWireError.malformedPacket("QUIC 帧过大：\(body.count)")
        }
        var frame = Data(capacity: body.count + 4)
        let length = UInt32(body.count)
        frame.append(UInt8(length & 0xff))
        frame.append(UInt8((length >> 8) & 0xff))
        frame.append(UInt8((length >> 16) & 0xff))
        frame.append(UInt8((length >> 24) & 0xff))
        frame.append(body)

        let box = SendResultBox()
        stream.send(frame) { error in
            box.error = error
            box.semaphore.signal()
        }
        guard box.semaphore.wait(timeout: .now() + 5) == .success else {
            throw ETWireError.socketFailure("QUIC 发送超时")
        }
        if let error = box.error {
            throw ETWireError.socketFailure(
                "QUIC 发送失败：\(error.localizedDescription)")
        }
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
        stream.cancel()
        connection.close()
    }

    // MARK: - 接收

    private func startReceiving() {
        condition.lock()
        guard !receiving else {
            condition.unlock()
            return
        }
        receiving = true
        condition.unlock()
        receiveNext()
    }

    private func receiveNext() {
        stream.receive(maximumLength: 64 * 1024) { [weak self] data, eof, error in
            guard let self else { return }
            self.condition.lock()
            if let data, !data.isEmpty {
                self.buffer.append(data)
            }
            if let error {
                self.readError = error
            }
            if eof {
                self.eof = true
            }
            self.condition.broadcast()
            let finished = self.closed || self.eof || self.readError != nil
            self.condition.unlock()
            if !finished {
                self.receiveNext()
            }
        }
    }

    private func fail(_ error: Error) {
        condition.lock()
        if readError == nil {
            readError = error
        }
        condition.broadcast()
        condition.unlock()
    }

    /// 阻塞读到恰好 `count` 字节。连接关闭 / 对端 FIN 时抛错。
    private func readExactly(_ count: Int) throws -> Data {
        condition.lock()
        defer { condition.unlock() }
        while buffer.count < count {
            if let error = readError {
                throw ETWireError.socketFailure(
                    "QUIC 接收失败：\(error.localizedDescription)")
            }
            if eof {
                throw ETWireError.connectionClosed
            }
            if closed {
                throw ETWireError.connectionClosed
            }
            condition.wait(until: Date().addingTimeInterval(1))
            // 定时醒来重查状态：连接半死时 readPacket 不会永久挂住。
            if let error = readError {
                throw ETWireError.socketFailure(
                    "QUIC 接收失败：\(error.localizedDescription)")
            }
            if eof || closed {
                throw ETWireError.connectionClosed
            }
        }
        let result = buffer.prefix(count)
        buffer.removeFirst(count)
        return Data(result)
    }
}

/// quic:// 监听器：底层 QUICPlaintextServer（quinn-plaintext 0.3.0 服务端）。
final class ETQUICListener: @unchecked Sendable {
    let scheme = "quic"
    private let server: QUICPlaintextServer

    var localPort: UInt16 { server.localPort }

    init(host: String, port: UInt16) throws {
        var configuration = ETQUICTunnel.plaintextConfiguration(handshakeTimeout: 10)
        // 服务端不主动发 keep-alive；客户端每 5s 发一个。
        configuration.keepAliveInterval = 0
        server = QUICPlaintextServer(host: host, port: port,
                                     configuration: configuration)
        try server.start()
    }

    func accept() throws -> ETQUICTunnel {
        let accepted = try server.accept()
        return ETQUICTunnel.accept(connection: accepted.connection,
                                   stream: accepted.stream,
                                   remoteDescription: accepted.remoteDescription)
    }

    func close() {
        server.close()
    }
}

/// 跨线程传握手结果；回调在连接内部队列执行。
private final class StartResultBox: @unchecked Sendable {
    let semaphore = DispatchSemaphore(value: 0)
    var result: Result<Void, Error> = .failure(ETWireError.connectionClosed)
}

private final class SendResultBox: @unchecked Sendable {
    let semaphore = DispatchSemaphore(value: 0)
    var error: Error?
}
