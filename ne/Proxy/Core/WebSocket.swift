import CryptoKit
import Foundation

/// WebSocket 传输层（RFC 6455），给 trojan / vless / vmess 的 `network: ws` 用。
///
/// 客户端只做「二进制帧 + 掩码」，服务器帧不掩码；控制帧只处理 ping/pong/close。
/// 握手是标准 HTTP Upgrade，校验 `101` 与 `Sec-WebSocket-Accept`（RFC 里明确要求，
/// 不校验等于放弃对中间盒/错端口的区分能力）。
enum WebSocket {
    static let guid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

    /// 在已就绪的字节流上做 Upgrade，成功后返回字节流。
    ///
    /// `conn` 是下层传输：系统 TLS 时是 NWConnectionStream，REALITY 时是
    /// RealityTLSProxyStream——两者都满足 ProxyStream，所以 ws 不关心 TLS 是谁实现的。
    static func open(conn: ProxyStream, path: String, host: String,
                     queue: DispatchQueue,
                     completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        let keyBytes = SSRandom.bytes(16)
        let key = keyBytes.base64EncodedString()
        var request = "GET \(path.isEmpty ? "/" : path) HTTP/1.1\r\n"
        request += "Host: \(host)\r\n"
        request += "Upgrade: websocket\r\n"
        request += "Connection: Upgrade\r\n"
        request += "Sec-WebSocket-Key: \(key)\r\n"
        request += "Sec-WebSocket-Version: 13\r\n"
        request += "User-Agent: SDP\r\n\r\n"

        conn.send(Data(request.utf8)) { err in
            if let err { completion(.failure(err)); return }
            StreamRead.until(stream: conn, marker: Data("\r\n\r\n".utf8),
                             limit: 32 * 1024) { result in
                switch result {
                case .failure(let e):
                    completion(.failure(e))
                case .success(let (head, leftover)):
                    do {
                        try validateHandshake(head: head, key: key)
                        let stream = WebSocketStream(inner: conn, prefix: leftover, queue: queue)
                        completion(.success(stream))
                    } catch {
                        completion(.failure(error))
                    }
                }
            }
        }
    }

    static func validateHandshake(head: Data, key: String) throws {
        guard let text = String(data: head, encoding: .isoLatin1) else {
            throw DialerError.transport("websocket 响应不是文本")
        }
        let lines = text.components(separatedBy: "\r\n")
        guard let statusLine = lines.first else {
            throw DialerError.transport("websocket 响应为空")
        }
        let parts = statusLine.split(separator: " ")
        guard parts.count >= 2, parts[0].hasPrefix("HTTP/"), Int(parts[1]) == 101 else {
            throw DialerError.rejected("websocket 握手失败：\(statusLine)")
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
        let expected = digest.base64EncodedString()
        guard accept == expected else {
            throw DialerError.rejected("websocket Sec-WebSocket-Accept 不匹配")
        }
    }
}

/// 一条 WebSocket 连接上的字节流。
final class WebSocketStream: ProxyStream, @unchecked Sendable {
    private let inner: ProxyStream
    private let queue: DispatchQueue

    /// 未解析的帧字节（握手后可能已经有第一批）
    private var raw: Data
    /// 已解析、待交付的数据帧载荷
    private var inflow = Data()

    private var pendingReceive: ((Data?, Bool, Error?) -> Void)?
    private var pendingMaximum = 0
    private var eof = false
    private var failure: Error?
    private var closed = false
    private var reading = false

    private static let highWatermark = 256 * 1024
    private static let readChunk = 64 * 1024

    var onFailure: ((Error) -> Void)?

    init(inner: ProxyStream, prefix: Data, queue: DispatchQueue) {
        self.inner = inner
        self.queue = queue
        self.raw = prefix
        inner.onFailure = { [weak self] error in self?.fail(error) }
    }

    // MARK: - ProxyStream

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        if let failure { completion(failure); return }
        if closed || eof { completion(DialerError.transport("websocket 已关闭")); return }
        guard !data.isEmpty else { completion(nil); return }
        var out = Data()
        var rest = data
        while !rest.isEmpty {
            let n = min(rest.count, 32 * 1024)
            out.append(Self.frame(rest.prefix(n)))
            rest.removeFirst(n)
        }
        inner.send(out) { err in
            completion(err.map { DialerError.transport("websocket 发送失败：\($0)") })
        }
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        if let failure { completion(nil, false, failure); return }
        if !inflow.isEmpty {
            let n = min(inflow.count, maximumLength)
            let chunk = Data(inflow.prefix(n))
            inflow.removeFirst(n)
            completion(chunk, false, nil)
            pump()
            return
        }
        if eof {
            completion(nil, true, nil)
            return
        }
        pendingReceive = completion
        pendingMaximum = maximumLength
        pump()
    }

    func finishSend() {
        guard !closed else { return }
        // 先发 close 帧，再 FIN（ProxyStream 的发送保序）
        inner.send(Self.frame(Data(), opcode: 0x8)) { _ in }
        inner.finishSend()
    }

    func cancel() {
        closed = true
        inner.cancel()
    }

    // MARK: - 收帧

    private func pump() {
        guard !closed, failure == nil, !eof else { return }
        if pendingReceive == nil && inflow.count >= Self.highWatermark { return }
        if reading { return }
        reading = true
        parseLoop()
    }

    private func parseLoop() {
        while true {
            guard !closed, failure == nil else { return }
            let start = raw.startIndex
            guard raw.count >= 2 else { return readMore() }
            let b0 = raw[start]
            let b1 = raw[start + 1]
            let opcode = b0 & 0x0f
            let masked = (b1 & 0x80) != 0
            var length = Int(b1 & 0x7f)
            var headerLength = 2
            if length == 126 {
                guard raw.count >= headerLength + 2 else { return readMore() }
                length = Int(raw[start + 2]) << 8 | Int(raw[start + 3])
                headerLength += 2
            } else if length == 127 {
                guard raw.count >= headerLength + 8 else { return readMore() }
                var value: UInt64 = 0
                for i in 0..<8 {
                    value = value << 8 | UInt64(raw[start + 2 + i])
                }
                guard value <= 16 * 1024 * 1024 else {
                    fail(DialerError.transport("websocket 帧过大：\(value)"))
                    return
                }
                length = Int(value)
                headerLength += 8
            }
            var maskKey: [UInt8] = []
            if masked {
                guard raw.count >= headerLength + 4 else { return readMore() }
                maskKey = (0..<4).map { raw[start + headerLength + $0] }
                headerLength += 4
            }
            guard raw.count >= headerLength + length else { return readMore() }
            var payload = Data(raw[(start + headerLength)..<(start + headerLength + length)])
            raw.removeFirst(headerLength + length)
            if masked { payload = Self.unmask(payload, key: maskKey) }

            switch opcode {
            case 0x8:                       // close
                eof = true
                reading = false
                deliver()
                return
            case 0x9:                       // ping → pong
                sendControl(opcode: 0xA, payload: payload)
            case 0xA:                       // pong
                break
            default:                        // text/binary/continuation
                inflow.append(payload)
                deliver()
                if pendingReceive == nil && inflow.count >= Self.highWatermark {
                    reading = false
                    return
                }
            }
        }
    }

    private func readMore() {
        inner.receive(maximumLength: Self.readChunk) { [weak self] data, isDone, err in
            guard let self else { return }
            if let err {
                self.fail(DialerError.transport("\(err)"))
                return
            }
            if let data, !data.isEmpty {
                self.raw.append(data)
                self.parseLoop()
                return
            }
            if isDone {
                self.eof = true
                self.reading = false
                self.deliver()
            } else {
                self.parseLoop()
            }
        }
    }

    private func deliver() {
        guard let completion = pendingReceive else { return }
        if !inflow.isEmpty {
            let n = min(inflow.count, max(1, pendingMaximum))
            let chunk = Data(inflow.prefix(n))
            inflow.removeFirst(n)
            pendingReceive = nil
            completion(chunk, false, nil)
        } else if eof {
            pendingReceive = nil
            completion(nil, true, nil)
        }
    }

    private func fail(_ error: Error) {
        guard failure == nil, !closed else { return }
        failure = error
        reading = false
        let pending = pendingReceive
        pendingReceive = nil
        pending?(nil, false, error)
        onFailure?(error)
    }

    // MARK: - 帧编解码

    private static func frame(_ data: Data, opcode: UInt8 = 0x2) -> Data {
        var out = Data()
        out.append(0x80 | opcode)          // FIN + opcode
        let n = data.count
        if n <= 125 {
            out.append(0x80 | UInt8(n))    // MASK + 长度
        } else if n <= 65535 {
            out.append(0x80 | 126)
            out.append(UInt8(n >> 8))
            out.append(UInt8(n & 0xff))
        } else {
            out.append(0x80 | 127)
            for shift in stride(from: 56, through: 0, by: -8) {
                out.append(UInt8((UInt64(n) >> UInt64(shift)) & 0xff))
            }
        }
        let mask = [UInt8](SSRandom.bytes(4))
        out.append(contentsOf: mask)
        var masked = [UInt8](repeating: 0, count: n)
        let bytes = [UInt8](data)
        for i in 0..<n { masked[i] = bytes[i] ^ mask[i & 3] }
        out.append(contentsOf: masked)
        return out
    }

    private static func unmask(_ data: Data, key: [UInt8]) -> Data {
        var out = [UInt8](repeating: 0, count: data.count)
        let bytes = [UInt8](data)
        for i in 0..<bytes.count { out[i] = bytes[i] ^ key[i & 3] }
        return Data(out)
    }

    private func sendControl(opcode: UInt8, payload: Data) {
        guard !closed, !eof else { return }
        inner.send(Self.frame(payload, opcode: opcode)) { _ in }
    }
}

/// `network: ws` 的 path / Host。
struct WebSocketOptions {
    let path: String
    let host: String

    static func make(config: [String: String], maps: [String: [String: String]],
                     server: String, sni: String) -> WebSocketOptions {
        let ws = maps["ws-opts"] ?? [:]
        var path = ws["path"] ?? config["ws-path"] ?? "/"
        if path.isEmpty { path = "/" }
        var host = config["ws-host"] ?? ""
        if host.isEmpty { host = sni.isEmpty ? server : sni }
        return WebSocketOptions(path: path, host: host)
    }
}
