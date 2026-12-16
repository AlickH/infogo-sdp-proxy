import CryptoKit
import Foundation

/// EasyTier 的字节流抽象：WebSocket 只关心「有界读写 + 关闭」，底层可以是
/// 裸 TCP（`ws://`）或 TLS（`wss://`，见 `ETTLSStream.swift`）。
protocol ETByteStream: AnyObject {
    var localPort: UInt16 { get }
    var remoteDescription: String { get }
    /// 阻塞读最多 `maximum` 字节；对端关闭返回空 Data。
    func readSome(maximum: Int) throws -> Data
    func write(_ data: Data) throws
    func close()
}

extension ETTCPSocket: ETByteStream {
    var remoteDescription: String { "tcp" }
}

/// 官方 `tunnel/websocket.rs` 的轻量复刻：HTTP/1.1 Upgrade + 二进制帧承载
/// ZCPacket（整个 16 字节 peer header + payload，没有 4 字节长度前缀）。
///
/// 刻意不依赖 NE 的 `ProxyStream`：EasyTierWire 只依赖 `ETByteStream`，这样
/// 同一个实现既能接裸 TCP，也能接 TLS。
final class ETWebSocketTunnel: ETWireTunnel, @unchecked Sendable {
    static let guid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
    /// 单条 WS 消息的上限。官方没有长度上限，但 ZCPacket 本身受 MTU 约束；
    /// 给一个宽松上限防止异常对端把内存撑爆。
    static let maximumMessageLength = 256 * 1024

    let stream: ETByteStream
    let scheme: String
    let isClient: Bool
    let remoteDescription: String
    var tunnelType: String { scheme }

    private let writeLock = NSLock()
    private var buffer: Data
    private var closed = false
    private var fragmentPayload = Data()

    init(
        stream: ETByteStream,
        scheme: String,
        isClient: Bool,
        remoteDescription: String,
        leftover: Data = Data()
    ) {
        self.stream = stream
        self.scheme = scheme
        self.isClient = isClient
        self.remoteDescription = remoteDescription
        self.buffer = leftover
    }

    // MARK: - 拨号 / 接入

    static func connect(
        host: String,
        port: UInt16,
        secure: Bool,
        path: String,
        timeout: TimeInterval = 5
    ) throws -> ETWebSocketTunnel {
        let scheme = secure ? "wss" : "ws"
        let stream: ETByteStream = secure
            ? try ETTLSStream.connect(host: host, port: port, timeout: timeout)
            : try ETTCPSocket.connect(host: host, port: port, timeout: timeout)
        do {
            let key = Data((0..<16).map { _ in UInt8.random(in: 0...255) })
                .base64EncodedString()
            let requestPath = path.isEmpty ? "/" : path
            var request = "GET \(requestPath) HTTP/1.1\r\n"
            request += "Host: \(host):\(port)\r\n"
            request += "Upgrade: websocket\r\n"
            request += "Connection: Upgrade\r\n"
            request += "Sec-WebSocket-Key: \(key)\r\n"
            request += "Sec-WebSocket-Version: 13\r\n"
            request += "\r\n"
            try stream.write(Data(request.utf8))

            var inbox = Data()
            let head = try readHTTPHead(stream: stream, buffer: &inbox)
            try validateHandshake(head: head, key: key)
            return ETWebSocketTunnel(
                stream: stream,
                scheme: scheme,
                isClient: true,
                remoteDescription: "\(scheme)://\(host):\(port)",
                leftover: inbox
            )
        } catch {
            stream.close()
            throw error
        }
    }

    /// 服务端：读完 HTTP 请求后回 101，剩余字节留给帧解析。
    static func accept(
        stream: ETByteStream,
        secure: Bool
    ) throws -> ETWebSocketTunnel {
        let scheme = secure ? "wss" : "ws"
        do {
            var inbox = Data()
            let head = try readHTTPHead(stream: stream, buffer: &inbox)
            let key = try serverAcceptKey(head: head)
            var response = "HTTP/1.1 101 Switching Protocols\r\n"
            response += "Upgrade: websocket\r\n"
            response += "Connection: Upgrade\r\n"
            response += "Sec-WebSocket-Accept: \(key)\r\n"
            response += "\r\n"
            try stream.write(Data(response.utf8))
            return ETWebSocketTunnel(
                stream: stream,
                scheme: scheme,
                isClient: false,
                remoteDescription: "\(scheme) (inbound)",
                leftover: inbox
            )
        } catch {
            stream.close()
            throw error
        }
    }

    // MARK: - ETWireTunnel

    func readPacket() throws -> ETPacket {
        while true {
            if let message = try nextMessage() {
                return try ETPacket.decode(message)
            }
        }
    }

    func writePacket(_ packet: ETPacket) throws {
        let body = packet.encode()
        let opcode: UInt8 = 0x2
        try sendFrame(opcode: opcode, payload: body)
    }

    func close() {
        writeLock.lock()
        if closed {
            writeLock.unlock()
            return
        }
        closed = true
        writeLock.unlock()
        stream.close()
    }

    // MARK: - 帧解析

    /// 返回一条完整的二进制消息；控制帧在内部处理，返回 nil 表示还要继续读。
    private func nextMessage() throws -> Data? {
        while true {
            try fill(2)
            let first = try readByte()
            let second = try readByte()
            let fin = first & 0x80 != 0
            let opcode = first & 0x0F
            let masked = second & 0x80 != 0
            var length = UInt64(second & 0x7F)
            if length == 126 {
                length = UInt64(try readUInt16BE())
            } else if length == 127 {
                length = try readUInt64BE()
            }
            guard length <= UInt64(Self.maximumMessageLength) else {
                throw ETWireError.malformedPacket("WS 消息 \(length) 超过上限")
            }
            let maskKey = masked ? try readExactly(4) : Data()
            let payload = try readExactly(Int(length))
            let decoded = masked ? Self.unmask(payload, key: maskKey) : payload

            switch opcode {
            case 0x0:
                guard !fragmentPayload.isEmpty else {
                    throw ETWireError.malformedPacket("WS 收到没有起始帧的续帧")
                }
                fragmentPayload.append(decoded)
                guard fragmentPayload.count <= Self.maximumMessageLength else {
                    throw ETWireError.malformedPacket("WS 分片消息超过上限")
                }
                if fin {
                    let message = fragmentPayload
                    fragmentPayload = Data()
                    return message
                }
            case 0x1, 0x2:
                if fin {
                    // 文本帧官方不会发，但按二进制处理即可（帧内仍是 ZCPacket）。
                    return decoded
                }
                fragmentPayload = decoded
            case 0x8:
                // 回一个 close 然后断开。
                try? sendFrame(opcode: 0x8, payload: decoded.prefix(2))
                throw ETWireError.connectionClosed
            case 0x9:
                try sendFrame(opcode: 0xA, payload: decoded)
            case 0xA:
                break
            default:
                throw ETWireError.malformedPacket("WS 未知 opcode \(opcode)")
            }
        }
    }

    private func sendFrame(opcode: UInt8, payload: Data) throws {
        guard payload.count <= Self.maximumMessageLength else {
            throw ETWireError.malformedPacket("WS 发送消息 \(payload.count) 超过上限")
        }
        var frame = Data()
        frame.append(0x80 | opcode)
        let maskBit: UInt8 = isClient ? 0x80 : 0
        if payload.count < 126 {
            frame.append(maskBit | UInt8(payload.count))
        } else if payload.count <= 0xFFFF {
            frame.append(maskBit | 126)
            frame.append(UInt8((payload.count >> 8) & 0xFF))
            frame.append(UInt8(payload.count & 0xFF))
        } else {
            frame.append(maskBit | 127)
            let length = UInt64(payload.count)
            for shift in stride(from: 56, through: 0, by: -8) {
                frame.append(UInt8((length >> UInt64(shift)) & 0xFF))
            }
        }
        if isClient {
            let key = Data((0..<4).map { _ in UInt8.random(in: 0...255) })
            frame.append(key)
            frame.append(Self.unmask(payload, key: key))
        } else {
            frame.append(payload)
        }
        writeLock.lock()
        defer { writeLock.unlock() }
        guard !closed else { throw ETWireError.connectionClosed }
        try stream.write(frame)
    }

    private static func unmask(_ payload: Data, key: Data) -> Data {
        guard !key.isEmpty else { return payload }
        var output = Data(payload)
        for index in 0..<output.count {
            output[index] ^= key[index % 4]
        }
        return output
    }

    // MARK: - 缓冲读

    private func fill(_ count: Int) throws {
        while buffer.count < count {
            let chunk = try stream.readSome(maximum: 64 * 1024)
            if chunk.isEmpty { throw ETWireError.connectionClosed }
            buffer.append(chunk)
        }
    }

    private func readByte() throws -> UInt8 {
        try fill(1)
        let value = buffer[buffer.startIndex]
        buffer.removeFirst()
        return value
    }

    private func readUInt16BE() throws -> UInt16 {
        let data = try readExactly(2)
        return UInt16(data.etReadBE16(at: 0))
    }

    private func readUInt64BE() throws -> UInt64 {
        let data = try readExactly(8)
        return data.etReadBE64(at: 0)
    }

    private func readExactly(_ count: Int) throws -> Data {
        try fill(count)
        let value = Data(buffer.prefix(count))
        buffer.removeFirst(count)
        return value
    }

    // MARK: - HTTP Upgrade

    private static func readHTTPHead(
        stream: ETByteStream,
        buffer: inout Data
    ) throws -> String {
        let marker = Data("\r\n\r\n".utf8)
        while true {
            if let range = buffer.range(of: marker) {
                let head = buffer.subdata(in: buffer.startIndex..<range.lowerBound)
                buffer.removeSubrange(buffer.startIndex..<range.upperBound)
                guard let text = String(data: head, encoding: .isoLatin1) else {
                    throw ETWireError.handshakeRejected("WS HTTP 头不是文本")
                }
                return text
            }
            if buffer.count > 32 * 1024 {
                throw ETWireError.handshakeRejected("WS HTTP 头过大")
            }
            let chunk = try stream.readSome(maximum: 4096)
            if chunk.isEmpty {
                throw ETWireError.connectionClosed
            }
            buffer.append(chunk)
        }
    }

    private static func validateHandshake(head: String, key: String) throws {
        let lines = head.components(separatedBy: "\r\n")
        guard let statusLine = lines.first else {
            throw ETWireError.handshakeRejected("WS 响应为空")
        }
        let parts = statusLine.split(separator: " ")
        guard parts.count >= 2, parts[0].hasPrefix("HTTP/"), Int(parts[1]) == 101 else {
            throw ETWireError.handshakeRejected("WS 握手失败：\(statusLine)")
        }
        var accept: String?
        for line in lines.dropFirst() {
            let pair = line.split(separator: ":", maxSplits: 1)
            guard pair.count == 2 else { continue }
            if pair[0].trimmingCharacters(in: .whitespaces).lowercased()
                == "sec-websocket-accept" {
                accept = pair[1].trimmingCharacters(in: .whitespaces)
            }
        }
        let digest = Data(Insecure.SHA1.hash(data: Data((key + guid).utf8)))
        guard accept == digest.base64EncodedString() else {
            throw ETWireError.handshakeRejected("WS Sec-WebSocket-Accept 不匹配")
        }
    }

    private static func serverAcceptKey(head: String) throws -> String {
        let lines = head.components(separatedBy: "\r\n")
        guard let requestLine = lines.first else {
            throw ETWireError.handshakeRejected("WS 请求为空")
        }
        let parts = requestLine.split(separator: " ")
        guard parts.count >= 3, parts[0] == "GET", parts[2].hasPrefix("HTTP/") else {
            throw ETWireError.handshakeRejected("WS 请求行非法：\(requestLine)")
        }
        var key: String?
        var upgraded = false
        for line in lines.dropFirst() {
            let pair = line.split(separator: ":", maxSplits: 1)
            guard pair.count == 2 else { continue }
            let name = pair[0].trimmingCharacters(in: .whitespaces).lowercased()
            let value = pair[1].trimmingCharacters(in: .whitespaces)
            switch name {
            case "sec-websocket-key": key = value
            case "upgrade": upgraded = value.lowercased().contains("websocket")
            default: break
            }
        }
        guard upgraded, let key, !key.isEmpty else {
            throw ETWireError.handshakeRejected("WS 请求缺少 Upgrade / Sec-WebSocket-Key")
        }
        let digest = Data(Insecure.SHA1.hash(data: Data((key + guid).utf8)))
        return digest.base64EncodedString()
    }
}

/// 监听 `ws://` / `wss://`。每次 `accept()` 完成 HTTP Upgrade 后返回一条隧道。
final class ETWebSocketListener: @unchecked Sendable {
    let scheme: String
    private let tcp: ETTCPSocket?
    private let tls: ETTLSListener?

    var localPort: UInt16 {
        if let tls { return tls.localPort }
        return tcp?.localPort ?? 0
    }

    init(host: String, port: UInt16, secure: Bool) throws {
        scheme = secure ? "wss" : "ws"
        if secure {
            tcp = nil
            tls = try ETTLSListener(host: host, port: port)
        } else {
            tcp = try ETTCPSocket.listen(host: host, port: port)
            tls = nil
        }
    }

    func accept() throws -> ETWebSocketTunnel {
        if let tls {
            let stream = try tls.accept()
            return try ETWebSocketTunnel.accept(stream: stream, secure: true)
        }
        guard let tcp else {
            throw ETWireError.socketFailure("WS listener 未初始化")
        }
        let stream = try tcp.accept()
        return try ETWebSocketTunnel.accept(stream: stream, secure: false)
    }

    func close() {
        tcp?.close()
        tls?.close()
    }
}

extension Data {
    func etReadBE16(at offset: Int) -> UInt16 {
        let index = startIndex + offset
        return (UInt16(self[index]) << 8) | UInt16(self[index + 1])
    }
}
