import Foundation
import CryptoKit
import Network

/// Sudoku 底层字节通道：普通 TCP，或 HTTP 伪装隧道（stream/poll/ws）。
///
/// `SudokuSession` 只依赖这层抽象，因此 KIP/AEAD/obfs 在直连与隧道模式下
/// 完全复用同一套代码。
protocol SudokuByteStream: AnyObject {
    func send(_ data: Data) throws
    /// 读取最多 max 字节；返回 nil 表示对端已关闭。
    func readSome(max: Int) throws -> Data?
    func finishSend()
    func cancel()
}

enum SudokuHTTPMaskMode: String {
    case legacy
    case stream
    case poll
    case auto
    case ws

    init?(_ raw: String) {
        let v = raw.trimmingCharacters(in: .whitespaces).lowercased()
        switch v {
        case "": self = .legacy
        case "legacy": self = .legacy
        case "stream": self = .stream
        case "poll": self = .poll
        case "auto": self = .auto
        case "ws": self = .ws
        default: return nil
        }
    }

    var usesHTTPTunnel: Bool {
        switch self {
        case .legacy: return false
        case .stream, .poll, .auto, .ws: return true
        }
    }
}

struct SudokuTunnelOptions {
    var host: String
    var port: UInt16
    var tls: Bool
    /// TLS SNI（优先 http-mask-host 剥离端口后的主机名，回退 host）
    var serverName: String
    /// HTTP Host 头 / WS 握手里的 host[:port]
    var hostHeader: String
    /// 一级路径前缀，空表示不加（如 "/aabbcc"）
    var pathRoot: String
    var mode: SudokuHTTPMaskMode
    /// WebSocket 的 HMAC 密钥：ClientAEADSeed(key)
    var authKey: String
    var timeout: TimeInterval = 15
}

// MARK: - HTTP 响应解析

private struct SudokuHTTPHead {
    let status: Int
    let headers: [String: String]
}

private final class SudokuHTTPReader {
    private let conn: SudokuByteStream
    private var buffer: [UInt8] = []
    private var offset = 0

    init(_ conn: SudokuByteStream) { self.conn = conn }

    private var available: Int { buffer.count - offset }

    private func compact() {
        if offset == buffer.count {
            buffer.removeAll(keepingCapacity: true)
            offset = 0
        } else if offset > 64 * 1024 {
            buffer.removeFirst(offset)
            offset = 0
        }
    }

    func readLine() throws -> String {
        while true {
            if let nl = buffer[offset...].firstIndex(of: 0x0A) {
                let end = nl
                var line = Array(buffer[offset..<end])
                if line.last == 0x0D { line.removeLast() }
                offset = end + 1
                compact()
                return String(decoding: line, as: UTF8.self)
            }
            guard let part = try conn.readSome(max: 32 * 1024), !part.isEmpty else {
                throw SudokuCoreError.eof
            }
            buffer.append(contentsOf: part)
        }
    }

    func readExactly(_ n: Int) throws -> Data {
        guard n > 0 else { return Data() }
        while available < n {
            guard let part = try conn.readSome(max: max(32 * 1024, n - available)),
                  !part.isEmpty else {
                throw SudokuCoreError.eof
            }
            buffer.append(contentsOf: part)
        }
        let out = Data(buffer[offset..<(offset + n)])
        offset += n
        compact()
        return out
    }

    func readHead() throws -> SudokuHTTPHead {
        let statusLine = try readLine()
        let parts = statusLine.split(separator: " ", maxSplits: 2)
        guard parts.count >= 2, let status = Int(parts[1]) else {
            throw SudokuCoreError.message("bad http status line \(statusLine)")
        }
        var headers: [String: String] = [:]
        while true {
            let line = try readLine()
            if line.isEmpty { break }
            guard let colon = line.firstIndex(of: ":") else { continue }
            let name = line[..<colon].trimmingCharacters(in: .whitespaces).lowercased()
            let value = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
            if headers[name] == nil { headers[name] = value }
        }
        return SudokuHTTPHead(status: status, headers: headers)
    }

    /// Content-Length 限定的响应体（authorize / 控制请求用）。
    func readBody(head: SudokuHTTPHead) throws -> Data {
        if let raw = head.headers["content-length"], let n = Int(raw), n > 0 {
            return try readExactly(n)
        }
        var out = Data()
        while let part = try conn.readSome(max: 32 * 1024) {
            if part.isEmpty { break }
            out.append(part)
        }
        return out
    }
}

// MARK: - stream / poll 隧道

/// HTTP 伪装隧道（stream：单连接分块双向；poll：base64 长轮询）。
///
/// 协议（与 mihomo transport/sudoku/obfs/httpmask 一致）：
///
///   GET  /session                     → token=<b64url> / cap=upload-seq
///   POST /api/v1/upload?token&seq=N   → 上行批次（stream 原始字节 / poll base64 行）
///   GET  /stream?token                → 下行 chunked 长轮询，0 块结束
///   POST /api/v1/upload?token&fin=1   → 半关闭上行
///   POST /api/v1/upload?token&close=1 → 关闭会话
final class SudokuTunnelConn: SudokuByteStream, @unchecked Sendable {
    enum Kind { case stream, poll }

    private let opts: SudokuTunnelOptions
    private let kind: Kind

    private let sendLock = NSLock()
    private var sequence: UInt64 = 1
    private var token = ""

    private let state = NSCondition()
    private var inbox: [UInt8] = []
    private var inboxOffset = 0
    private var remoteEOF = false
    private var closed = false
    private var failure: Error?
    private var pullConn: ByteTCP?

    private init(opts: SudokuTunnelOptions, kind: Kind, token: String) {
        self.opts = opts
        self.kind = kind
        self.token = token
    }

    static func dial(_ opts: SudokuTunnelOptions) throws -> SudokuTunnelConn {
        switch opts.mode {
        case .ws:
            throw SudokuCoreError.message("ws 模式不是 split 隧道")
        case .auto:
            do {
                return try dialSplit(opts, kind: .stream)
            } catch {
                return try dialSplit(opts, kind: .poll)
            }
        case .stream:
            return try dialSplit(opts, kind: .stream)
        case .poll:
            return try dialSplit(opts, kind: .poll)
        case .legacy:
            throw SudokuCoreError.message("legacy 模式不使用 HTTP 隧道")
        }
    }

    private static func dialSplit(_ opts: SudokuTunnelOptions,
                                  kind: Kind) throws -> SudokuTunnelConn {
        let token = try authorize(opts, kind: kind)
        let conn = SudokuTunnelConn(opts: opts, kind: kind, token: token)
        conn.startPullLoop()
        return conn
    }

    // MARK: 请求构造

    private var hostHeader: String { opts.hostHeader }

    private func path(_ base: String) -> String {
        opts.pathRoot.isEmpty ? base : opts.pathRoot + base
    }

    private var tunnelModeValue: String { kind == .stream ? "stream" : "poll" }

    private func baseHeaders(extra: [String: String]) -> [String: String] {
        var h: [String: String] = [
            "Host": hostHeader,
            "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Version/17.2 Safari/605.1.15",
            "Accept": "*/*",
            "Accept-Language": "en-US,en;q=0.9",
            "Cache-Control": "no-cache",
            "Pragma": "no-cache",
            "Connection": "keep-alive",
            "X-Sudoku-Tunnel": tunnelModeValue,
        ]
        for (k, v) in extra { h[k] = v }
        return h
    }

    private func makeRequest(method: String, path: String,
                             headers: [String: String], body: Data) -> Data {
        var text = "\(method) \(path) HTTP/1.1\r\n"
        // Host 放最前，其余按字典序，保持可读
        if let host = headers["Host"] { text += "Host: \(host)\r\n" }
        for key in headers.keys.sorted() where key != "Host" {
            text += "\(key): \(headers[key]!)\r\n"
        }
        if !body.isEmpty || method == "POST" {
            text += "Content-Length: \(body.count)\r\n"
        }
        text += "\r\n"
        var out = Data(text.utf8)
        out.append(body)
        return out
    }

    private func openTCP(timeout: TimeInterval) throws -> ByteTCP {
        let tcp = try ByteTCP(host: opts.host, port: opts.port,
                              tls: opts.tls, serverName: opts.tls ? opts.serverName : nil)
        try tcp.start(timeout: timeout)
        return tcp
    }

    private static func authorize(_ opts: SudokuTunnelOptions, kind: Kind) throws -> String {
        let tcp = try ByteTCP(host: opts.host, port: opts.port,
                              tls: opts.tls, serverName: opts.tls ? opts.serverName : nil)
        try tcp.start(timeout: opts.timeout)
        defer { tcp.cancel() }
        let path = opts.pathRoot.isEmpty ? "/session" : opts.pathRoot + "/session"
        let headers: [String: String] = [
            "Host": opts.hostHeader,
            "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Version/17.2 Safari/605.1.15",
            "Accept": "*/*",
            "Accept-Language": "en-US,en;q=0.9",
            "Cache-Control": "no-cache",
            "Pragma": "no-cache",
            "Connection": "keep-alive",
            "X-Sudoku-Tunnel": kind == .stream ? "stream" : "poll",
        ]
        var text = "GET \(path) HTTP/1.1\r\n"
        for key in headers.keys.sorted() where key != "Host" {
            text += "\(key): \(headers[key]!)\r\n"
        }
        text += "Host: \(opts.hostHeader)\r\n\r\n"
        try tcp.send(Data(text.utf8))
        let reader = SudokuHTTPReader(tcp)
        let head = try reader.readHead()
        guard head.status == 200 else {
            throw SudokuCoreError.message("http tunnel authorize status \(head.status)")
        }
        let body = try reader.readBody(head: head)
        let text2 = String(decoding: body, as: UTF8.self)
        var token: String?
        var hasCap = false
        for line in text2.split(whereSeparator: { $0 == "\n" || $0 == "\r" }) {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.hasPrefix("token=") {
                token = String(trimmed.dropFirst("token=".count))
            } else if trimmed == "cap=upload-seq" {
                hasCap = true
            }
        }
        guard let token, !token.isEmpty else {
            throw SudokuCoreError.message("http tunnel authorize 缺少 token")
        }
        guard hasCap else {
            throw SudokuCoreError.message("服务端不支持 HTTPMask v0.5 上传序号")
        }
        return token
    }

    // MARK: 上行

    private func encodeUpload(_ data: Data) -> Data {
        switch kind {
        case .stream:
            return data
        case .poll:
            var out = Data()
            var rest = data[...]
            let maxLine = 16 * 1024
            while !rest.isEmpty {
                let n = min(maxLine, rest.count)
                let piece = Data(rest.prefix(n))
                rest = rest.dropFirst(n)
                out.append(Data(piece.base64EncodedString().utf8))
                out.append(0x0A)
            }
            return out
        }
    }

    private func postUpload(_ body: Data) throws {
        let tcp = try openTCP(timeout: 20)
        defer { tcp.cancel() }
        let url = "\(path("/api/v1/upload"))?token=\(token)&seq=\(sequence)"
        var headers = baseHeaders(extra: [
            "Content-Type": kind == .stream ? "application/octet-stream" : "text/plain",
            "Connection": "close",
        ])
        headers["Content-Length"] = String(body.count)
        try tcp.send(makeRequest(method: "POST", path: url, headers: headers, body: body))
        let head = try SudokuHTTPReader(tcp).readHead()
        guard head.status == 200 else {
            throw SudokuHTTPError.status(head.status)
        }
    }

    func send(_ data: Data) throws {
        guard !data.isEmpty else { return }
        let body = encodeUpload(data)
        sendLock.lock()
        defer { sendLock.unlock() }
        var lastError: Error?
        var delay: useconds_t = 20_000
        for attempt in 0..<4 {
            if isClosed { throw SudokuCoreError.message("http tunnel 已关闭") }
            do {
                try postUpload(body)
                sequence += 1
                return
            } catch let error as SudokuHTTPError {
                if case .status(let code) = error, code == 403 || code == 410 {
                    throw SudokuCoreError.message("http tunnel 会话已失效（\(code)）")
                }
                lastError = error
            } catch {
                lastError = error
            }
            if attempt < 3 { usleep(delay); delay = min(delay * 2, 250_000) }
        }
        throw lastError ?? SudokuCoreError.message("http tunnel 上传失败")
    }

    func postControl(_ query: String) {
        let tcp = try? openTCP(timeout: 5)
        guard let tcp else { return }
        defer { tcp.cancel() }
        let url = "\(path("/api/v1/upload"))?token=\(token)&\(query)"
        var headers = baseHeaders(extra: ["Connection": "close"])
        headers["Content-Length"] = "0"
        let request = makeRequest(method: "POST", path: url, headers: headers, body: Data())
        try? tcp.send(request)
        _ = try? SudokuHTTPReader(tcp).readHead()
    }

    // MARK: 下行

    private func startPullLoop() {
        let queue = DispatchQueue(label: "sudoku.tunnel.pull")
        queue.async { [self] in pullLoop() }
    }

    private var isClosed: Bool {
        state.lock(); defer { state.unlock() }
        return closed
    }

    private func setPullConn(_ conn: ByteTCP?) {
        state.lock()
        pullConn = conn
        let alreadyClosed = closed
        state.unlock()
        if alreadyClosed { conn?.cancel() }
    }

    private func deliver(_ bytes: [UInt8]) {
        guard !bytes.isEmpty else { return }
        state.lock()
        if !closed {
            inbox.append(contentsOf: bytes)
            state.broadcast()
        }
        state.unlock()
    }

    private func markRemoteEOF() {
        state.lock()
        remoteEOF = true
        state.broadcast()
        state.unlock()
    }

    private func markFailure(_ error: Error) {
        state.lock()
        if failure == nil { failure = error }
        state.broadcast()
        state.unlock()
    }

    private func pullLoop() {
        var backoff: useconds_t = 10_000
        while !isClosed {
            do {
                let gotAny = try pullOnce()
                if isClosed { return }
                if remoteEOF { return }
                backoff = 10_000
                if !gotAny { usleep(25_000) }
            } catch SudokuHTTPError.status(let code) where code == 403 || code == 404 {
                markFailure(SudokuCoreError.message("http tunnel 下行会话已失效（\(code)）"))
                return
            } catch SudokuCoreError.eof {
                if isClosed { return }
                usleep(backoff)
                backoff = min(backoff * 2, 250_000)
            } catch {
                if isClosed { return }
                usleep(backoff)
                backoff = min(backoff * 2, 250_000)
            }
        }
    }

    /// 执行一次长轮询；返回本次是否收到过数据。
    private func pullOnce() throws -> Bool {
        let tcp = try openTCP(timeout: 20)
        setPullConn(tcp)
        defer {
            tcp.cancel()
            setPullConn(nil)
        }
        let url = "\(path("/stream"))?token=\(token)"
        var headers = baseHeaders(extra: ["Connection": "keep-alive"])
        headers.removeValue(forKey: "Content-Length")
        let request = makeRequest(method: "GET", path: url, headers: headers, body: Data())
        try tcp.send(request)

        let reader = SudokuHTTPReader(tcp)
        let head = try reader.readHead()
        guard head.status == 200 else {
            throw SudokuHTTPError.status(head.status)
        }
        var gotAny = false
        let isChunked = (head.headers["transfer-encoding"] ?? "")
            .lowercased().contains("chunked")

        func deliverPollLines(_ raw: Data, flushRemainder: Bool, pending: inout Data) throws {
            pending.append(raw)
            while let nl = pending.firstIndex(of: 0x0A) {
                var line = Data(pending[pending.startIndex..<nl])
                pending.removeSubrange(pending.startIndex...nl)
                if line.last == 0x0D { line.removeLast() }
                if line.isEmpty { continue }
                guard let decoded = Data(base64Encoded: line) else {
                    throw SudokuCoreError.message("poll 下行 base64 解码失败")
                }
                if !decoded.isEmpty {
                    gotAny = true
                    deliver([UInt8](decoded))
                }
            }
            if flushRemainder && !pending.isEmpty {
                var line = pending
                pending.removeAll(keepingCapacity: false)
                if line.last == 0x0D { line.removeLast() }
                if !line.isEmpty {
                    guard let decoded = Data(base64Encoded: line) else {
                        throw SudokuCoreError.message("poll 下行 base64 解码失败")
                    }
                    if !decoded.isEmpty {
                        gotAny = true
                        deliver([UInt8](decoded))
                    }
                }
            }
        }

        if !isChunked {
            let body = try reader.readBody(head: head)
            if !body.isEmpty {
                switch kind {
                case .stream:
                    gotAny = true
                    deliver([UInt8](body))
                case .poll:
                    var pending = Data()
                    try deliverPollLines(body, flushRemainder: true, pending: &pending)
                }
            }
            if (head.headers["x-sudoku-stream-eof"] ?? "").lowercased().contains("1") {
                markRemoteEOF()
            }
            return gotAny
        }

        var pollPending = Data()
        while true {
            let sizeLine = try reader.readLine()
            let hexPart = sizeLine.split(separator: ";", maxSplits: 1).first.map(String.init) ?? sizeLine
            guard let size = Int(hexPart.trimmingCharacters(in: .whitespaces), radix: 16),
                  size >= 0, size <= 16 * 1024 * 1024 else {
                throw SudokuCoreError.message("bad chunk size \(sizeLine)")
            }
            if size == 0 {
                if kind == .poll {
                    try deliverPollLines(Data(), flushRemainder: true, pending: &pollPending)
                }
                var eof = (head.headers["x-sudoku-stream-eof"] ?? "").lowercased().contains("1")
                while true {
                    let line = try reader.readLine()
                    if line.isEmpty { break }
                    if line.lowercased().hasPrefix("x-sudoku-stream-eof:") {
                        eof = line.lowercased().contains("1")
                    }
                }
                if eof { markRemoteEOF() }
                return gotAny
            }
            let payload = try reader.readExactly(size)
            _ = try reader.readExactly(2) // CRLF
            switch kind {
            case .stream:
                if !payload.isEmpty {
                    gotAny = true
                    deliver([UInt8](payload))
                }
            case .poll:
                try deliverPollLines(payload, flushRemainder: false, pending: &pollPending)
            }
        }
    }

    func readSome(max: Int) throws -> Data? {
        guard max > 0 else { return Data() }
        let deadline = Date().addingTimeInterval(180)
        state.lock()
        while inbox.count - inboxOffset == 0 && !remoteEOF && failure == nil && !closed {
            if !state.wait(until: deadline) {
                state.unlock()
                throw SudokuCoreError.message("http tunnel 下行超时")
            }
        }
        if inbox.count > inboxOffset {
            let n = min(max, inbox.count - inboxOffset)
            let out = Data(inbox[inboxOffset..<(inboxOffset + n)])
            inboxOffset += n
            if inboxOffset == inbox.count {
                inbox.removeAll(keepingCapacity: true)
                inboxOffset = 0
            }
            state.unlock()
            return out
        }
        if let failure {
            state.unlock()
            throw failure
        }
        state.unlock()
        return nil
    }

    func finishSend() {
        postControl("fin=1")
    }

    func cancel() {
        state.lock()
        if closed {
            state.unlock()
            return
        }
        closed = true
        let conn = pullConn
        pullConn = nil
        state.broadcast()
        state.unlock()
        conn?.cancel()
        postControl("close=1")
    }
}

private enum SudokuHTTPError: Error {
    case status(Int)
}

// MARK: - WebSocket 隧道

/// WebSocket 隧道：标准 RFC 6455 upgrade，二进制帧承载 Sudoku 字节流。
final class SudokuWSConn: SudokuByteStream, @unchecked Sendable {
    private let conn: ByteTCP
    private let opts: SudokuTunnelOptions
    private let reader: SudokuHTTPReader
    private let sendLock = NSLock()

    private let state = NSCondition()
    private var inbox: [UInt8] = []
    private var inboxOffset = 0
    private var remoteEOF = false
    private var closed = false
    private var failure: Error?

    private init(conn: ByteTCP, opts: SudokuTunnelOptions) {
        self.conn = conn
        self.opts = opts
        self.reader = SudokuHTTPReader(conn)
    }

    static func dial(_ opts: SudokuTunnelOptions) throws -> SudokuWSConn {
        let tcp = try ByteTCP(host: opts.host, port: opts.port,
                              tls: opts.tls, serverName: opts.tls ? opts.serverName : nil)
        try tcp.start(timeout: opts.timeout)
        let conn = SudokuWSConn(conn: tcp, opts: opts)

        var rng = SystemRandomNumberGenerator()
        var keyBytes = Data()
        for _ in 0..<16 { keyBytes.append(UInt8.random(in: .min ... .max, using: &rng)) }
        let key = keyBytes.base64EncodedString()
        let token = conn.authToken()
        let wsPath = opts.pathRoot.isEmpty ? "/ws" : opts.pathRoot + "/ws"
        let url = "\(wsPath)?auth=\(token.addingPercentEncoding(withAllowedCharacters: .alphanumerics) ?? token)"
        var headers: [String: String] = [
            "Host": opts.hostHeader,
            "Upgrade": "websocket",
            "Connection": "Upgrade",
            "Sec-WebSocket-Key": key,
            "Sec-WebSocket-Version": "13",
            "Authorization": "Bearer \(token)",
            "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Version/17.2 Safari/605.1.15",
            "Accept": "*/*",
            "Accept-Language": "en-US,en;q=0.9",
            "Accept-Encoding": "gzip, deflate",
            "Cache-Control": "no-cache",
            "Pragma": "no-cache",
            "X-Sudoku-Tunnel": "ws",
            "X-Sudoku-Version": "1",
        ]
        headers.removeValue(forKey: "Sec-WebSocket-Extensions")
        var text = "GET \(url) HTTP/1.1\r\n"
        for name in headers.keys.sorted() where name != "Host" {
            text += "\(name): \(headers[name]!)\r\n"
        }
        text += "Host: \(opts.hostHeader)\r\n\r\n"
        do {
            try tcp.send(Data(text.utf8))
            let head = try conn.reader.readHead()
            guard head.status == 101 else {
                throw SudokuCoreError.message("ws upgrade status \(head.status)")
            }
            guard let accept = head.headers["sec-websocket-accept"] else {
                throw SudokuCoreError.message("ws upgrade 缺少 Sec-WebSocket-Accept")
            }
            let expected = Data(Insecure.SHA1.hash(data: Data((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").utf8)))
                .base64EncodedString()
            guard accept == expected else {
                throw SudokuCoreError.message("ws Sec-WebSocket-Accept 不匹配")
            }
        } catch {
            tcp.cancel()
            throw error
        }
        conn.startReadLoop()
        return conn
    }

    /// HMAC-SHA256(ts || mode || method || path || ts)，与 mihomo ws_auth 一致。
    private func authToken() -> String {
        let keyMaterial = SudokuCrypto.sha256(Data("sudoku-httpmask-auth-v1:".utf8) + Data(opts.authKey.utf8))
        let ts = Int64(Date().timeIntervalSince1970)
        var tsBE = ts.bigEndian
        let tsData = withUnsafeBytes(of: &tsBE) { Data($0) }
        let signingKey = SymmetricKey(data: keyMaterial)
        var message = Data("ws".utf8)
        message.append(0)
        message.append(Data("GET".utf8))
        message.append(0)
        message.append(Data("/ws".utf8))
        message.append(0)
        message.append(tsData)
        let mac = HMAC<SHA256>.authenticationCode(for: message, using: signingKey)
        var raw = tsData
        raw.append(contentsOf: mac.prefix(16))
        return raw.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    private func startReadLoop() {
        let queue = DispatchQueue(label: "sudoku.ws.read")
        queue.async { [self] in readLoop() }
    }

    private func deliver(_ bytes: [UInt8]) {
        guard !bytes.isEmpty else { return }
        state.lock()
        if !closed {
            inbox.append(contentsOf: bytes)
            state.broadcast()
        }
        state.unlock()
    }

    private func readLoop() {
        var fragmented: [UInt8] = []
        var fragmentOpcode: UInt8 = 0
        while !isClosed {
            do {
                let b0 = try reader.readExactly(1)[0]
                let b1 = try reader.readExactly(1)[0]
                let fin = b0 & 0x80 != 0
                let opcode = b0 & 0x0F
                let masked = b1 & 0x80 != 0
                var length = Int(b1 & 0x7F)
                if length == 126 {
                    let ext = try reader.readExactly(2)
                    length = Int(ext[0]) << 8 | Int(ext[1])
                } else if length == 127 {
                    let ext = try reader.readExactly(8)
                    var v: UInt64 = 0
                    for byte in ext { v = (v << 8) | UInt64(byte) }
                    guard v <= 1 << 24 else {
                        throw SudokuCoreError.message("ws 帧过大 \(v)")
                    }
                    length = Int(v)
                }
                var mask: [UInt8] = []
                if masked { mask = [UInt8](try reader.readExactly(4)) }
                var payload = [UInt8](try reader.readExactly(length))
                if masked {
                    for i in 0..<payload.count { payload[i] ^= mask[i % 4] }
                }
                switch opcode {
                case 0x0: // continuation
                    guard !fragmented.isEmpty else { continue }
                    fragmented.append(contentsOf: payload)
                    if fin {
                        deliver(fragmented)
                        fragmented = []
                    }
                case 0x1, 0x2: // text / binary
                    if fin {
                        deliver(payload)
                    } else {
                        fragmented = payload
                        fragmentOpcode = opcode
                    }
                    _ = fragmentOpcode
                case 0x8: // close
                    state.lock(); remoteEOF = true; state.broadcast(); state.unlock()
                    return
                case 0x9: // ping
                    try writeFrame(opcode: 0xA, payload: Data(payload))
                case 0xA: // pong
                    continue
                default:
                    continue
                }
            } catch {
                if isClosed { return }
                state.lock()
                if !remoteEOF { failure = error }
                state.broadcast()
                state.unlock()
                return
            }
        }
    }

    private func writeFrame(opcode: UInt8, payload: Data) throws {
        sendLock.lock()
        defer { sendLock.unlock() }
        var header = Data([0x80 | opcode])
        let n = payload.count
        if n < 126 {
            header.append(UInt8(0x80 | n))
        } else if n <= 0xFFFF {
            header.append(0x80 | 126)
            header.append(UInt8((n >> 8) & 0xFF))
            header.append(UInt8(n & 0xFF))
        } else {
            header.append(0x80 | 127)
            var v = UInt64(n).bigEndian
            withUnsafeBytes(of: &v) { header.append(contentsOf: $0) }
        }
        var rng = SystemRandomNumberGenerator()
        var mask = Data()
        for _ in 0..<4 { mask.append(UInt8.random(in: .min ... .max, using: &rng)) }
        header.append(mask)
        var masked = payload
        for i in 0..<masked.count { masked[i] ^= mask[i % 4] }
        try conn.send(header + masked)
    }

    func send(_ data: Data) throws {
        guard !data.isEmpty else { return }
        guard !isClosed else { throw SudokuCoreError.message("ws 已关闭") }
        try writeFrame(opcode: 0x2, payload: data)
    }

    private var isClosed: Bool {
        state.lock(); defer { state.unlock() }
        return closed
    }

    func readSome(max: Int) throws -> Data? {
        guard max > 0 else { return Data() }
        let deadline = Date().addingTimeInterval(180)
        state.lock()
        while inbox.count - inboxOffset == 0 && !remoteEOF && failure == nil && !closed {
            if !state.wait(until: deadline) {
                state.unlock()
                throw SudokuCoreError.message("ws 下行超时")
            }
        }
        if inbox.count > inboxOffset {
            let n = min(max, inbox.count - inboxOffset)
            let out = Data(inbox[inboxOffset..<(inboxOffset + n)])
            inboxOffset += n
            if inboxOffset == inbox.count {
                inbox.removeAll(keepingCapacity: true)
                inboxOffset = 0
            }
            state.unlock()
            return out
        }
        if let failure {
            state.unlock()
            throw failure
        }
        state.unlock()
        return nil
    }

    func finishSend() {
        // 半关闭不发 WS Close (0x8) 帧，保留对端下行继续读完（遵循 C-2）。
    }

    func cancel() {
        state.lock()
        if closed {
            state.unlock()
            return
        }
        closed = true
        state.broadcast()
        state.unlock()
        conn.cancel()
    }
}

/// 解析 sudoku 的 HTTP 隧道相关配置（兼容扁平字段与 `httpmask:` 嵌套映射）。
struct SudokuHTTPMaskConfig {
    var enabled: Bool
    var mode: SudokuHTTPMaskMode
    var validMode: Bool
    var tls: Bool
    var host: String
    var pathRoot: String
    var multiplex: String

    init(config: [String: String], maps: [String: [String: String]]) {
        let nested = maps["httpmask"] ?? [:]
        func value(_ nestedKey: String, _ flatKey: String) -> String? {
            if let v = nested[nestedKey] {
                let t = v.trimmingCharacters(in: .whitespaces)
                if !t.isEmpty { return t }
            }
            if let v = config[flatKey] {
                let t = v.trimmingCharacters(in: .whitespaces)
                if !t.isEmpty { return t }
            }
            return nil
        }
        func flag(_ key: String) -> Bool {
            ["true", "1", "yes"].contains((value(key, "http-mask-\(key)") ?? "").lowercased())
        }

        if let disable = value("disable", "http-mask-disable") {
            enabled = !["true", "1", "yes"].contains(disable.lowercased())
        } else if let flat = value("", "http-mask") {
            enabled = !["false", "0", "no"].contains(flat.lowercased())
        } else {
            enabled = true
        }

        let rawMode = value("mode", "http-mask-mode") ?? ""
        if let parsed = SudokuHTTPMaskMode(rawMode) {
            mode = parsed
            validMode = true
        } else {
            mode = .legacy
            validMode = false
        }
        tls = flag("tls")
        host = value("host", "http-mask-host") ?? ""
        var root = value("path-root", "path-root")
            ?? (config["http-mask-path-root"]?.trimmingCharacters(in: .whitespaces) ?? "")
        root = root.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        pathRoot = root.isEmpty ? "" : "/" + root
        // httpmask.multiplex 优先于顶层 http-mask-multiplex，再回退顶层 multiplex。
        let nestedMux = (nested["multiplex"] ?? "").trimmingCharacters(in: .whitespaces)
        let flatMaskMux = (config["http-mask-multiplex"] ?? "").trimmingCharacters(in: .whitespaces)
        let flatMux = (config["multiplex"] ?? "").trimmingCharacters(in: .whitespaces)
        if !nestedMux.isEmpty {
            multiplex = nestedMux.lowercased()
        } else if !flatMaskMux.isEmpty {
            multiplex = flatMaskMux.lowercased()
        } else if !flatMux.isEmpty {
            multiplex = flatMux.lowercased()
        } else {
            multiplex = "off"
        }
    }

    /// 服务端只接受单个 [A-Za-z0-9_-] 路径段。
    var validPathRoot: Bool {
        let segment = pathRoot.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        if segment.isEmpty { return true }
        for scalar in segment.unicodeScalars {
            switch scalar {
            case "a"..."z", "A"..."Z", "0"..."9", "_", "-":
                continue
            default:
                return false
            }
        }
        return true
    }
}

/// 剥离 host[:port] 或 [ipv6]:port 中的端口，用于 TLS SNI。
func sudokuStripPort(_ raw: String) -> String {
    let trimmed = raw.trimmingCharacters(in: .whitespaces)
    if trimmed.hasPrefix("[") {
        if let end = trimmed.firstIndex(of: "]") {
            return String(trimmed[trimmed.index(after: trimmed.startIndex)..<end])
        }
        return trimmed
    }
    if IPv6Address(trimmed) != nil {
        return trimmed
    }
    if let colon = trimmed.lastIndex(of: ":"),
       trimmed.firstIndex(of: ":") == colon,
       UInt16(trimmed[trimmed.index(after: colon)...]) != nil {
        return String(trimmed[..<colon])
    }
    return trimmed
}

/// HTTP Host 头使用的 host[:port]；默认端口省略，仅对合法 IPv6 字面量加方括号。
func sudokuCanonicalHost(_ host: String, port: UInt16, tls: Bool) -> String {
    let trimmed = host.trimmingCharacters(in: .whitespaces)
    let defaultPort: UInt16 = tls ? 443 : 80
    // 已有方括号 [ipv6] 或 [ipv6]:port
    if trimmed.hasPrefix("["), let end = trimmed.firstIndex(of: "]") {
        let bracketed = String(trimmed[...end])
        let rest = trimmed[trimmed.index(after: end)...]
        if rest.hasPrefix(":"), let explicit = UInt16(rest.dropFirst()) {
            return explicit == defaultPort ? bracketed : "\(bracketed):\(explicit)"
        }
        return port == defaultPort ? bracketed : "\(bracketed):\(port)"
    }
    // 裸 IPv6 字面量
    if IPv6Address(trimmed) != nil {
        let bracketed = "[\(trimmed)]"
        return port == defaultPort ? bracketed : "\(bracketed):\(port)"
    }
    // 显式 domain:port / ipv4:port（恰好一个冒号且后缀是合法端口）
    if let colon = trimmed.lastIndex(of: ":"),
       trimmed.firstIndex(of: ":") == colon,
       let explicit = UInt16(trimmed[trimmed.index(after: colon)...]) {
        let hostPart = String(trimmed[..<colon])
        return explicit == defaultPort ? hostPart : "\(hostPart):\(explicit)"
    }
    return port == defaultPort ? trimmed : "\(trimmed):\(port)"
}
