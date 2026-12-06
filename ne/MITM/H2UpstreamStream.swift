import Foundation

/// 把 `HTTP1Engine` 的 h1 请求/响应适配到上游 HTTP/2。
///
/// 引擎仍按 h1 收发（改写、抓包、body 替换都只认 h1），这一层负责：
///   - 解析 h1 请求头 → h2 伪头 + 普通头；
///   - 请求体：content-length 直接转发，chunked 先解帧；
///   - 响应：h2 HEADERS/DATA/END_STREAM → h1 头 + content-length/chunked body；
///   - trailers：chunked 响应尾部。
///
/// 一条实例只对应一条 h2 请求；连接复用（池）是后续步骤。
final class H2UpstreamStream: @unchecked Sendable {
    private let client: HTTP2Client
    private let authority: String
    private let scheme: String
    private let log: (String) -> Void
    private let onRelease: (() -> Void)?
    private let lock = NSLock()
    private var released = false

    private var requestBuffer = Data()
    private var parsed: HTTP1Request?
    private var opened = false
    private var endedWithHeaders = false
    private var endStreamSent = false
    private var request: HTTP2Request?
    private var bodyMode: BodyMode = .none
    private var remainingBody = 0
    private var chunkDecoder = ChunkedBodyDecoder()
    private var pendingBody: [Data] = []
    private var sendFinished = false

    private var responseBuffer = Data()
    private var responseOffset = 0
    private var responseFinished = false
    private var responseError: Error?
    private var waiters: [CheckedContinuation<Data?, Error>] = []
    private var headersSeen = 0
    private var responseChunked = false
    private var bodyForbidden = false
    /// 响应声明了 content-length 时剩余的字节数；用于识别短/超长 body。
    private var responseRemaining: Int?
    private var trailers: [HTTP1Field] = []

    private enum BodyMode: Equatable {
        case none
        case contentLength(Int)
        case chunked
    }

    init(client: HTTP2Client, authority: String, scheme: String,
         log: @escaping (String) -> Void,
         onRelease: (() -> Void)? = nil) {
        self.client = client
        self.authority = authority
        self.scheme = scheme
        self.log = log
        self.onRelease = onRelease
    }

    deinit {
        releaseOnce()
    }

    /// 归还池引用；只执行一次（正常结束、取消、deinit 三条路都汇到这里）。
    private func releaseOnce() {
        lock.lock()
        if released { lock.unlock(); return }
        released = true
        let callback = onRelease
        lock.unlock()
        callback?()
    }

    // MARK: - 发送（h1 → h2）

    func send(_ data: Data) async throws {
        let (chunks, bodyComplete) = try prepareSend(data)
        for chunk in chunks { sendBody(chunk) }
        if bodyComplete {
            // 请求体按 Content-Length 或 chunked 0 块收齐后立即发 END_STREAM，
            // 不必等 HTTP1Engine.closeWrite()（H2 下游需挂起等待响应）。
            if let req = claimFinishSend() {
                req.finishSend()
            }
        }
    }

    /// 同步关键段：锁只在同步函数里用，Swift 6 才不会报「锁不可用于 async」。
    private func prepareSend(_ data: Data) throws -> ([Data], Bool) {
        lock.lock()
        defer { lock.unlock() }
        if let error = responseError { throw error }
        if opened {
            let chunks = try collectBody(data)
            let complete = isBodyCompleteLocked()
            if complete { sendFinished = true }
            return (chunks, complete)
        }
        requestBuffer.append(data)
        switch HTTP1HeadParser.parseRequest(requestBuffer) {
        case .needMore:
            return ([], false)
        case .malformed(let reason):
            throw DialerError.transport("h2 上游请求头无效：\(reason)")
        case .request(let req):
            parsed = req
            let body = requestBuffer.suffix(from: requestBuffer.startIndex + req.headLength)
            try parseBodyMode(req)
            let chunks = try collectBody(Data(body))
            let complete = isBodyCompleteLocked()
            if complete { sendFinished = true }
            openIfNeededLocked()
            return (chunks, complete)
        }
    }

    private func isBodyCompleteLocked() -> Bool {
        switch bodyMode {
        case .none:
            return false
        case .contentLength:
            return remainingBody == 0
        case .chunked:
            return chunkDecoder.done
        }
    }

    /// 原子认领一次 finishSend 机会，确保绝不对同一条流发送重复 END_STREAM。
    private func claimFinishSend() -> HTTP2Request? {
        lock.lock()
        defer { lock.unlock() }
        sendFinished = true
        guard !endedWithHeaders, !endStreamSent, let req = request else { return nil }
        endStreamSent = true
        return req
    }

    func closeWrite() async {
        let req = markSendFinished()
        req?.finishSend()
    }

    private func markSendFinished() -> HTTP2Request? {
        lock.lock()
        defer { lock.unlock() }
        if bodyMode == .chunked && !chunkDecoder.done {
            log("h2 上游 chunked 请求体不完整")
        }
        sendFinished = true
        // HEADERS 已带 END_STREAM 或此前请求体收齐时已发过 END_STREAM，不能重发，
        // 否则服务端回 RST_STREAM(5)。
        guard !endedWithHeaders, !endStreamSent, let req = request else { return nil }
        endStreamSent = true
        return req
    }

    func cancel() {
        lock.lock()
        let req = request
        let waiters = self.waiters
        self.waiters = []
        responseFinished = true
        let error = DialerError.transport("h2 上游已取消")
        if responseError == nil { responseError = error }
        lock.unlock()
        req?.cancel()
        for waiter in waiters { waiter.resume(throwing: error) }
        releaseOnce()
    }

    private func parseBodyMode(_ req: HTTP1Request) throws {
        if req.value("Transfer-Encoding")?.lowercased().contains("chunked") == true {
            bodyMode = .chunked
            return
        }
        if let text = req.value("Content-Length"), let n = Int(text) {
            guard n >= 0 else { throw DialerError.transport("h2 上游 Content-Length 无效") }
            bodyMode = n == 0 ? .none : .contentLength(n)
            remainingBody = n
            return
        }
        bodyMode = .none
    }

    private func collectBody(_ data: Data) throws -> [Data] {
        switch bodyMode {
        case .none:
            guard data.isEmpty else {
                throw DialerError.transport("h2 上游请求没有 body 却收到了数据")
            }
            return []
        case .contentLength:
            var out: [Data] = []
            var rest = data
            while !rest.isEmpty {
                if remainingBody == 0 {
                    throw DialerError.transport("h2 上游 body 超过 Content-Length")
                }
                let take = min(remainingBody, rest.count)
                out.append(Data(rest.prefix(take)))
                rest = rest.dropFirst(take)
                remainingBody -= take
            }
            return out
        case .chunked:
            let (chunks, error) = chunkDecoder.feed(data)
            if let error {
                throw DialerError.transport("h2 上游 chunked 解析失败：\(error)")
            }
            return chunks
        }
    }

    private func h2Headers(_ req: HTTP1Request) -> [(String, String)] {
        let h2Path: String
        if req.target == "*" || req.target.hasPrefix("/") {
            h2Path = req.target
        } else if let schemeRange = req.target.range(of: "://") {
            let rest = req.target[schemeRange.upperBound...]
            h2Path = rest.firstIndex(of: "/").map { String(rest[$0...]) } ?? "/"
        } else {
            h2Path = "/" + req.target
        }
        var headers: [(String, String)] = [
            (":method", req.method),
            (":path", h2Path),
            (":scheme", scheme),
            (":authority", req.value("Host")?.trimmingCharacters(in: .whitespaces)
                .isEmpty == false ? req.value("Host")! : authority),
        ]
        let drop: Set<String> = ["host", "connection", "proxy-connection",
                                 "keep-alive", "transfer-encoding", "upgrade",
                                 "te", "trailer"]
        for field in req.headers {
            if drop.contains(field.name.lowercased()) { continue }
            headers.append((field.name.lowercased(), field.value))
        }
        return headers
    }

    /// 调用方持锁；openRequest 的回调在客户端队列异步执行。
    private func openIfNeededLocked() {
        guard !opened, let req = parsed else { return }
        opened = true
        let headers = h2Headers(req)
        let endStream = bodyMode == .none
        endedWithHeaders = endStream
        if endStream { endStreamSent = true }
        client.openRequest(headers: headers, endStream: endStream) { [weak self] result in
            guard let self else { return }
            switch result {
            case .failure(let error):
                self.fail(error)
            case .success(let request):
                self.lock.lock()
                self.request = request
                let pending = self.pendingBody
                self.pendingBody = []
                let shouldFinish = self.sendFinished && !self.endedWithHeaders && !self.endStreamSent
                if shouldFinish { self.endStreamSent = true }
                self.lock.unlock()
                request.install(onHeaders: { [weak self] fields in
                    self?.receiveHeaders(fields)
                }, onBody: { [weak self] data in
                    self?.receiveBody(data)
                }, onFailure: { [weak self] error in
                    self?.fail(error)
                }, onFinish: { [weak self] in
                    self?.receiveFinish()
                })
                for chunk in pending {
                    request.sendBody(chunk) { [weak self] error in
                        if let error { self?.fail(error) }
                    }
                }
                if shouldFinish { request.finishSend() }
            }
        }
    }

    private func sendBody(_ data: Data) {
        guard !data.isEmpty else { return }
        lock.lock()
        guard let request else {
            pendingBody.append(data)
            lock.unlock()
            return
        }
        lock.unlock()
        request.sendBody(data) { [weak self] error in
            if let error { self?.fail(error) }
        }
    }

    // MARK: - 接收（h2 → h1）

    private enum ReceiveStep {
        case data(Data)
        case eof
        case wait
        case error(Error)
    }

    func receive(max: Int) async throws -> Data? {
        switch try take(max) {
        case .data(let data): return data
        case .eof: return nil
        case .error(let error): throw error
        case .wait: break
        }
        return try await withCheckedThrowingContinuation { continuation in
            switch enqueue(continuation, max: max) {
            case .data(let data): continuation.resume(returning: data)
            case .eof: continuation.resume(returning: nil)
            case .error(let error): continuation.resume(throwing: error)
            case .wait: break
            }
        }
    }

    /// 同步取缓冲区（O(1) 游标推进，消除大响应每块 `removeFirst` 的 O(N) 内存搬移）。
    private func take(_ max: Int) throws -> ReceiveStep {
        lock.lock()
        defer { lock.unlock() }
        if let error = responseError { throw error }
        let unread = responseBuffer.count - responseOffset
        if unread > 0 {
            if max >= unread && responseOffset == 0 {
                let out = responseBuffer
                responseBuffer.removeAll(keepingCapacity: responseBuffer.count <= 64 * 1024)
                return .data(out)
            }
            let take = min(max, unread)
            let start = responseBuffer.startIndex + responseOffset
            let out = Data(responseBuffer[start..<(start + take)])
            responseOffset += take
            compactResponseLocked()
            return .data(out)
        }
        return responseFinished ? .eof : .wait
    }

    /// 同步登记等待者；如果期间已有数据/EOF/错误，直接返回结果。
    private func enqueue(_ continuation: CheckedContinuation<Data?, Error>, max: Int) -> ReceiveStep {
        lock.lock()
        defer { lock.unlock() }
        if let error = responseError { return .error(error) }
        let unread = responseBuffer.count - responseOffset
        if unread > 0 {
            if max >= unread && responseOffset == 0 {
                let out = responseBuffer
                responseBuffer.removeAll(keepingCapacity: responseBuffer.count <= 64 * 1024)
                return .data(out)
            }
            let take = min(max, unread)
            let start = responseBuffer.startIndex + responseOffset
            let out = Data(responseBuffer[start..<(start + take)])
            responseOffset += take
            compactResponseLocked()
            return .data(out)
        }
        if responseFinished { return .eof }
        waiters.append(continuation)
        return .wait
    }

    @inline(__always)
    private func compactResponseLocked() {
        let unread = responseBuffer.count - responseOffset
        if unread == 0 {
            responseBuffer.removeAll(keepingCapacity: responseBuffer.count <= 64 * 1024)
            responseOffset = 0
        } else if responseOffset >= 64 * 1024 && responseOffset * 2 >= responseBuffer.count {
            responseBuffer = Data(responseBuffer[(responseBuffer.startIndex + responseOffset)...])
            responseOffset = 0
        }
    }

    private func receiveHeaders(_ fields: [(String, String)]) {
        lock.lock()
        headersSeen += 1
        if headersSeen > 1 {
            trailers = fields.filter { !$0.0.hasPrefix(":") }
                .map { HTTP1Field(name: $0.0, value: $0.1) }
            lock.unlock()
            return
        }
        let status = Int(fields.first { $0.0 == ":status" }?.1 ?? "502") ?? 502
        if status >= 100 && status < 200 {
            // 1xx 是临时响应，后面还有最终 HEADERS。h1 引擎只吃一个响应头，
            // 这里丢弃 Early Hints（记录一下），不把它当成最终状态。
            headersSeen -= 1
            lock.unlock()
            log("h2 上游忽略临时响应 \(status)")
            return
        }
        bodyForbidden = status == 204 || status == 304
            || parsed?.method.uppercased() == "HEAD"
        var headers: [HTTP1Field] = fields.filter { !$0.0.hasPrefix(":") }
            .filter { !["connection", "keep-alive", "transfer-encoding",
                        "trailer", "upgrade"].contains($0.0.lowercased()) }
            .map { HTTP1Field(name: $0.0, value: $0.1) }
        let hasLength = headers.contains { $0.name.lowercased() == "content-length" }
        if !bodyForbidden && !hasLength {
            responseChunked = true
            headers.append(HTTP1Field(name: "Transfer-Encoding", value: "chunked"))
        } else if let text = headers.first(where: {
            $0.name.lowercased() == "content-length"
        })?.value, let n = Int(text), n >= 0 {
            responseRemaining = n
        }
        let head = HTTP1ResponseHead(status: status, version: "HTTP/1.1",
                                     headers: headers, headLength: 0)
        let out = head.serialized()
        lock.unlock()
        deliver(out)
        if bodyForbidden { receiveFinish() }
    }

    private static let crlfBytes: [UInt8] = [0x0D, 0x0A]

    private func receiveBody(_ data: Data) {
        guard !data.isEmpty else { return }
        lock.lock()
        if responseFinished || bodyForbidden {
            lock.unlock()
            return
        }
        var payload = data
        if let remaining = responseRemaining {
            if remaining <= 0 {
                lock.unlock()
                log("h2 上游 body 超过 Content-Length，丢弃多余 \(data.count)B")
                return
            }
            if data.count > remaining {
                log("h2 上游 body 超过 Content-Length，截断 \(data.count - remaining)B")
                payload = Data(data.prefix(remaining))
            }
            responseRemaining = remaining - payload.count
        }
        let framed: Data
        if responseChunked {
            let hex = String(payload.count, radix: 16)
            var out = Data(capacity: hex.utf8.count + 4 + payload.count)
            out.append(contentsOf: hex.utf8)
            out.append(contentsOf: Self.crlfBytes)
            out.append(payload)
            out.append(contentsOf: Self.crlfBytes)
            framed = out
        } else {
            framed = payload
        }
        lock.unlock()
        deliver(framed)
    }

    private func receiveFinish() {
        lock.lock()
        guard !responseFinished else { lock.unlock(); return }
        if let remaining = responseRemaining, remaining > 0 {
            log("h2 上游 body 短于 Content-Length（少 \(remaining)B）")
        }
        var tail = Data()
        if responseChunked {
            tail.append(Data("0\r\n".utf8))
            for trailer in trailers {
                tail.append(Data("\(trailer.name): \(trailer.value)\r\n".utf8))
            }
            tail.append(Data("\r\n".utf8))
        }
        responseFinished = true
        let waiters = self.waiters
        self.waiters = []
        if !tail.isEmpty {
            if responseBuffer.count == responseOffset {
                responseBuffer = tail
                responseOffset = 0
            } else {
                responseBuffer.append(tail)
            }
        }
        lock.unlock()
        // 先把手上的缓冲区发给等待者，剩下的按 EOF 结束。
        var index = 0
        while index < waiters.count {
            lock.lock()
            let unread = responseBuffer.count - responseOffset
            if unread > 0 {
                let waiter = waiters[index]
                let data: Data
                if responseOffset == 0 {
                    data = responseBuffer
                } else {
                    data = Data(responseBuffer[(responseBuffer.startIndex + responseOffset)...])
                }
                responseBuffer.removeAll(keepingCapacity: responseBuffer.count <= 64 * 1024)
                responseOffset = 0
                lock.unlock()
                waiter.resume(returning: data)
            } else {
                let waiter = waiters[index]
                lock.unlock()
                waiter.resume(returning: nil)
            }
            index += 1
        }
        releaseOnce()
    }

    private func fail(_ error: Error) {
        lock.lock()
        if responseError == nil { responseError = error }
        responseFinished = true
        let waiters = self.waiters
        self.waiters = []
        lock.unlock()
        for waiter in waiters { waiter.resume(throwing: error) }
        log("h2 上游失败：\(error.localizedDescription)")
        releaseOnce()
    }

    private func deliver(_ data: Data) {
        guard !data.isEmpty else { return }
        var waiter: CheckedContinuation<Data?, Error>?
        lock.lock()
        if !waiters.isEmpty {
            waiter = waiters.removeFirst()
        } else if responseBuffer.count == responseOffset {
            responseBuffer = data
            responseOffset = 0
        } else {
            responseBuffer.append(data)
        }
        lock.unlock()
        waiter?.resume(returning: data)
    }
}

/// h1 chunked 请求体解码（O(1) 游标推进，支持扩展，结束块后要求有 trailers 的终止空行）。
private struct ChunkedBodyDecoder {
    private static let crlf = Data([13, 10])
    private static let crlf2 = Data([13, 10, 13, 10])

    private var buffer = Data()
    private var offset = 0
    private var readingTrailers = false
    private(set) var done = false

    mutating func feed(_ data: Data) -> ([Data], String?) {
        if !data.isEmpty {
            if buffer.count == offset {
                buffer = data
                offset = 0
            } else {
                buffer.append(data)
            }
        }
        var chunks: [Data] = []
        while !done {
            let start = buffer.startIndex + offset
            let slice = buffer[start..<buffer.endIndex]
            if readingTrailers {
                if slice.count >= 2 && slice[slice.startIndex] == 13 && slice[slice.startIndex + 1] == 10 {
                    offset = buffer.count
                    done = true
                } else if let endRange = slice.range(of: Self.crlf2) {
                    offset = buffer.distance(from: buffer.startIndex, to: endRange.upperBound)
                    done = true
                }
                break
            }
            guard let lineEnd = slice.range(of: Self.crlf) else { break }
            let line = String(decoding: slice[..<lineEnd.lowerBound], as: UTF8.self)
            let sizePart = line.split(separator: ";").first ?? ""
            guard let size = Int(sizePart.trimmingCharacters(in: .whitespaces), radix: 16),
                  size >= 0
            else { return (chunks, "chunk size") }
            let afterHeader = buffer.distance(from: buffer.startIndex, to: lineEnd.upperBound)
            if size == 0 {
                offset = afterHeader
                readingTrailers = true
                continue
            }
            guard buffer.count - afterHeader >= size + 2 else { break }
            let bodyStart = buffer.startIndex + afterHeader
            let bodyEnd = bodyStart + size
            guard buffer[bodyEnd] == 13 && buffer[bodyEnd + 1] == 10 else {
                return (chunks, "chunk CRLF")
            }
            chunks.append(Data(buffer[bodyStart..<bodyEnd]))
            offset = afterHeader + size + 2
        }
        if offset == buffer.count {
            buffer.removeAll(keepingCapacity: buffer.count <= 64 * 1024)
            offset = 0
        } else if offset >= 64 * 1024 && offset * 2 >= buffer.count {
            buffer = Data(buffer[(buffer.startIndex + offset)...])
            offset = 0
        }
        return (chunks, nil)
    }
}
