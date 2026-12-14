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
    /// 未分发完的发送组：开流前积压与分发期间新到的 send 都先进这里，按 FIFO 分发。
    private var pendingChunks: [PendingSend] = []
    /// 已有 dispatchPending 在排空 pendingChunks；为 true 时新 send 只追加不直发。
    private var dispatching = false
    /// 当前正在等 sendBody completion 的组；终止时用它唤醒挂起的等待。
    private var inFlightSend: PendingSend?
    private var sendFinished = false

    private struct ResponseChunk {
        var data: Data
        var offset: Int
        /// 该块对应的真实 H2 DATA 流控字节数（合成的 HTTP/1.1 头、chunked 帧头/尾为 0），
        /// 确保 WINDOW_UPDATE 严格匹配真实 DATA 消费量，不在复用 H2 连接上漂移。
        var flowBytes: Int
    }

    private var responseQueue: [ResponseChunk] = []
    private var responseHead = 0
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

    /// 一次 send 调用产生的一组待分发分片；resumed 与在途分片等待均受外层 lock 保护。
    private final class PendingSend {
        let chunks: [Data]
        let continuation: CheckedContinuation<Void, Error>
        var resumed = false
        var activeChunkContinuation: CheckedContinuation<Void, Error>?
        var activeChunkToken: UUID?

        init(chunks: [Data], continuation: CheckedContinuation<Void, Error>) {
            self.chunks = chunks
            self.continuation = continuation
        }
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

    /// 入队结果：queued 的 continuation 已存入 pendingChunks 等待分发；
    /// immediate 表示本次没有可分发分片，调用方立即成功返回。
    private enum EnqueueOutcome {
        case queued(HTTP2Request?)
        case immediate(HTTP2Request?)
        case failure(Error)
    }

    func send(_ data: Data) async throws {
        // 等待本组所有分片的 sendBody completion 后才返回，直发路径不存在，
        // 故开流完成与 finishSend 不会越过尚未分发的分片。
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            do {
                switch try enqueuePrepared(data, continuation: continuation) {
                case .queued(let request):
                    if let request { spawnDispatch(request) }
                case .immediate(let request):
                    continuation.resume(returning: ())
                    if let request { spawnDispatch(request) }
                case .failure(let error):
                    log("h2 上游拒绝含 Upgrade 头的请求（经 h2 不可达）")
                    fail(error)
                    continuation.resume(throwing: error)
                }
            } catch {
                continuation.resume(throwing: error)
            }
        }
    }

    /// 同步关键段：解析与入队在同一把锁内完成，并发 send 的分片顺序与入队顺序一致。
    private func enqueuePrepared(_ data: Data,
                                 continuation: CheckedContinuation<Void, Error>)
        throws -> EnqueueOutcome {
        lock.lock()
        defer { lock.unlock() }
        if let error = responseError { throw error }
        let chunks: [Data]
        if opened {
            chunks = try collectBody(data)
            if isBodyCompleteLocked() { sendFinished = true }
        } else {
            requestBuffer.append(data)
            switch HTTP1HeadParser.parseRequest(requestBuffer) {
            case .needMore:
                return .immediate(nil)
            case .malformed(let reason):
                throw DialerError.transport("h2 上游请求头无效：\(reason)")
            case .request(let req):
                parsed = req
                let body = requestBuffer.suffix(
                    from: requestBuffer.startIndex + req.headLength)
                try parseBodyMode(req)
                chunks = try collectBody(Data(body))
                if isBodyCompleteLocked() { sendFinished = true }
                do {
                    try openIfNeededLocked()
                } catch {
                    return .failure(error)
                }
            }
        }
        if chunks.isEmpty {
            // 无可分发分片（如 chunked 终止块）：body 已收齐时才需踢分发发 END_STREAM。
            return .immediate(sendFinished ? kickDispatchLocked() : nil)
        }
        pendingChunks.append(PendingSend(chunks: chunks, continuation: continuation))
        return .queued(kickDispatchLocked())
    }

    /// 调用方持锁；返回非 nil 表示已认领分发权，调用方解锁后须启动 dispatchPending。
    private func kickDispatchLocked() -> HTTP2Request? {
        guard !dispatching, let request else { return nil }
        dispatching = true
        return request
    }

    private func kickDispatch() {
        lock.lock()
        let request = kickDispatchLocked()
        lock.unlock()
        if let request { spawnDispatch(request) }
    }

    private func spawnDispatch(_ request: HTTP2Request) {
        Task { [weak self] in
            await self?.dispatchPending(request)
        }
    }

    private func locked<T>(_ body: () -> T) -> T {
        lock.lock()
        defer { lock.unlock() }
        return body()
    }

    private enum DispatchStep {
        case done(shouldFinish: Bool)
        case batch([PendingSend])
    }

    /// FIFO 排空 pendingChunks：锁内取走整批，锁外逐块等 completion 分发；
    /// 分发期间新到的组留在 pendingChunks 里，整批完成后再取下一批。
    private func dispatchPending(_ request: HTTP2Request) async {
        while true {
            let step: DispatchStep = locked {
                if pendingChunks.isEmpty {
                    dispatching = false
                    // 请求体收齐后在此发 END_STREAM，而不是在分发前抢发，避免写侧提前关闭。
                    let shouldFinish = sendFinished && !endedWithHeaders && !endStreamSent
                    if shouldFinish { endStreamSent = true }
                    return .done(shouldFinish: shouldFinish)
                }
                let batch = pendingChunks
                pendingChunks = []
                return .batch(batch)
            }
            switch step {
            case .done(let shouldFinish):
                if shouldFinish { request.finishSend() }
                return
            case .batch(let batch):
                var batchError: Error?
                batchLoop: for (index, group) in batch.enumerated() {
                    locked { inFlightSend = group }
                    do {
                        for chunk in group.chunks where !chunk.isEmpty {
                            try await sendChunkAndWait(chunk, request: request, group: group)
                        }
                        resumeGroup(group, with: .success(()))
                    } catch {
                        batchError = error
                        resumeGroup(group, with: .failure(error))
                        locked { if inFlightSend === group { inFlightSend = nil } }
                        for remaining in batch[(index + 1)...] {
                            resumeGroup(remaining, with: .failure(error))
                        }
                        break batchLoop
                    }
                    locked { if inFlightSend === group { inFlightSend = nil } }
                }
                if let batchError {
                    fail(batchError)
                    locked { dispatching = false }
                    return
                }
            }
        }
    }

    private func sendChunkAndWait(_ chunk: Data, request: HTTP2Request,
                                  group: PendingSend) async throws {
        let token = UUID()
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            lock.lock()
            group.activeChunkContinuation = continuation
            group.activeChunkToken = token
            lock.unlock()
            request.sendBody(chunk) { [weak self] error in
                self?.completeChunk(group: group, token: token,
                                    continuation: continuation, error: error)
            }
        }
    }

    private func completeChunk(group: PendingSend, token: UUID,
                               continuation: CheckedContinuation<Void, Error>,
                               error: Error?) {
        lock.lock()
        guard group.activeChunkToken == token else {
            // 已被终止路径唤醒，本次 completion 只须丢弃，不得重复 resume。
            lock.unlock()
            return
        }
        group.activeChunkToken = nil
        group.activeChunkContinuation = nil
        lock.unlock()
        if let error {
            continuation.resume(throwing: error)
        } else {
            continuation.resume(returning: ())
        }
    }

    private func resumeGroup(_ group: PendingSend, with result: Result<Void, Error>) {
        lock.lock()
        if group.resumed {
            lock.unlock()
            return
        }
        group.resumed = true
        lock.unlock()
        group.continuation.resume(with: result)
    }

    /// 调用方持锁；把积压组与在途组摘出，供终止路径统一唤醒其等待者。
    private func extractPendingSendsLocked()
        -> (groups: [PendingSend], chunkContinuation: CheckedContinuation<Void, Error>?) {
        var groups = pendingChunks
        pendingChunks.removeAll()
        var chunkContinuation: CheckedContinuation<Void, Error>?
        if let flight = inFlightSend {
            groups.append(flight)
            chunkContinuation = flight.activeChunkContinuation
            flight.activeChunkContinuation = nil
            flight.activeChunkToken = nil
            inFlightSend = nil
        }
        return (groups, chunkContinuation)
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

    func closeWrite() async {
        let requestToKick = locked { () -> HTTP2Request? in
            if bodyMode == .chunked && !chunkDecoder.done {
                log("h2 上游 chunked 请求体不完整")
            }
            sendFinished = true
            return kickDispatchLocked()
        }
        // body 收齐后由分发循环在排空后发 END_STREAM；开流未就绪时开流回调负责踢出。
        if let requestToKick { spawnDispatch(requestToKick) }
    }

    func cancel() {
        lock.lock()
        let req = request
        let waiters = self.waiters
        self.waiters = []
        responseFinished = true
        let error = DialerError.transport("h2 上游已取消")
        if responseError == nil { responseError = error }
        let (groups, chunkContinuation) = extractPendingSendsLocked()
        let unconsumedFlow = drainAllResponseFlowLocked()
        lock.unlock()
        if unconsumedFlow > 0 {
            req?.acknowledgeConsumed(unconsumedFlow)
        }
        req?.cancel()
        if let chunkContinuation {
            chunkContinuation.resume(throwing: error)
        }
        for group in groups { resumeGroup(group, with: .failure(error)) }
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

    private func h2Headers(_ req: HTTP1Request) throws -> [(String, String)] {
        // Upgrade 在 h2 无对应语义，剥头继续发会把升级请求变成普通请求，必须显式失败。
        if req.headers.contains(where: { $0.name.lowercased() == "upgrade" }) {
            throw DialerError.transport("h2 上游请求含 Upgrade 头")
        }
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
        var drop = HTTP1HeadParser.hopByHopHeaderNames(connection: req.value("Connection"))
        drop.insert("host")
        for field in req.headers {
            if drop.contains(field.name.lowercased()) { continue }
            headers.append((field.name.lowercased(), field.value))
        }
        return headers
    }

    /// 调用方持锁；openRequest 的回调在客户端队列异步执行。
    private func openIfNeededLocked() throws {
        guard !opened, let req = parsed else { return }
        opened = true
        let headers = try h2Headers(req)
        let endStream = bodyMode == .none
        endedWithHeaders = endStream
        if endStream { endStreamSent = true }
        // 手动窗口：不开自动回补，改由 receive 交付字节时回补，约束本端缓冲。
        client.openRequest(headers: headers, endStream: endStream,
                           manualReceiveWindow: true) { [weak self] result in
            guard let self else { return }
            switch result {
            case .failure(let error):
                self.fail(error)
            case .success(let request):
                self.lock.lock()
                self.request = request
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
                self.kickDispatch()
            }
        }
    }

    // MARK: - 接收（h2 → h1）

    private enum ReceiveStep {
        case data(Data, Int)
        case eof
        case wait
        case error(Error)
    }

    func receive(max: Int) async throws -> Data? {
        switch try take(max) {
        case .data(let data, let flow):
            acknowledgeDelivered(flow)
            return data
        case .eof: return nil
        case .error(let error): throw error
        case .wait: break
        }
        return try await withCheckedThrowingContinuation { continuation in
            switch enqueue(continuation, max: max) {
            case .data(let data, let flow):
                acknowledgeDelivered(flow)
                continuation.resume(returning: data)
            case .eof: continuation.resume(returning: nil)
            case .error(let error): continuation.resume(throwing: error)
            case .wait: break
            }
        }
    }

    private func popResponseLocked(max: Int) -> (Data, Int)? {
        while responseHead < responseQueue.count {
            let chunk = responseQueue[responseHead]
            let unread = chunk.data.count - chunk.offset
            if unread <= 0 {
                responseHead += 1
                compactResponseLocked()
                continue
            }
            if max >= unread {
                let out: Data
                if chunk.offset == 0 {
                    out = chunk.data
                } else {
                    out = Data(chunk.data[(chunk.data.startIndex + chunk.offset)...])
                }
                let flow = chunk.flowBytes
                responseQueue[responseHead] = ResponseChunk(data: Data(), offset: 0, flowBytes: 0)
                responseHead += 1
                compactResponseLocked()
                return (out, flow)
            }
            let take = max
            let start = chunk.data.startIndex + chunk.offset
            let out = Data(chunk.data[start..<(start + take)])
            let flowShare = chunk.flowBytes > 0 ? min(chunk.flowBytes, take) : 0
            responseQueue[responseHead].offset += take
            responseQueue[responseHead].flowBytes -= flowShare
            return (out, flowShare)
        }
        return nil
    }

    private func drainAllResponseFlowLocked() -> Int {
        var total = 0
        while responseHead < responseQueue.count {
            total += responseQueue[responseHead].flowBytes
            responseHead += 1
        }
        responseQueue.removeAll(keepingCapacity: false)
        responseHead = 0
        return total
    }

    /// 同步取缓冲区（O(1) 游标推进，严格按每块真实 DATA flowBytes 回补流控窗口）。
    private func take(_ max: Int) throws -> ReceiveStep {
        lock.lock()
        defer { lock.unlock() }
        if let error = responseError { throw error }
        if let (out, flow) = popResponseLocked(max: max) {
            return .data(out, flow)
        }
        return responseFinished ? .eof : .wait
    }

    /// 同步登记等待者；如果期间已有数据/EOF/错误，直接返回结果。
    private func enqueue(_ continuation: CheckedContinuation<Data?, Error>, max: Int) -> ReceiveStep {
        lock.lock()
        defer { lock.unlock() }
        if let error = responseError { return .error(error) }
        if let (out, flow) = popResponseLocked(max: max) {
            return .data(out, flow)
        }
        if responseFinished { return .eof }
        waiters.append(continuation)
        return .wait
    }

    @inline(__always)
    private func compactResponseLocked() {
        if responseHead >= responseQueue.count {
            responseQueue.removeAll(keepingCapacity: responseQueue.count <= 64)
            responseHead = 0
        } else if responseHead >= 32 && responseHead * 2 >= responseQueue.count {
            responseQueue.removeFirst(responseHead)
            responseHead = 0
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
        if status == 101 {
            // 101 依赖 Upgrade 切换协议，h2 上游不可达，当临时响应等待只会挂死。
            lock.unlock()
            log("h2 上游响应 101 Switching Protocols，已拒绝")
            fail(DialerError.transport("h2 上游响应 101 不支持"))
            return
        }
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
        let responseDrop = HTTP1HeadParser.hopByHopHeaderNames(
            connectionValues: fields.filter { $0.0.lowercased() == "connection" }.map { $0.1 })
        var headers: [HTTP1Field] = fields.filter { !$0.0.hasPrefix(":") }
            .filter { !responseDrop.contains($0.0.lowercased()) }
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
        deliver(out, flowBytes: 0)
        if bodyForbidden { receiveFinish() }
    }

    private static let crlfBytes: [UInt8] = [0x0D, 0x0A]

    private func receiveBody(_ data: Data) {
        guard !data.isEmpty else { return }
        lock.lock()
        if responseFinished || bodyForbidden {
            lock.unlock()
            acknowledgeDelivered(data.count)
            return
        }
        var payload = data
        var discardedBytes = 0
        if let remaining = responseRemaining {
            if remaining <= 0 {
                lock.unlock()
                log("h2 上游 body 超过 Content-Length，丢弃多余 \(data.count)B")
                acknowledgeDelivered(data.count)
                return
            }
            if data.count > remaining {
                discardedBytes = data.count - remaining
                log("h2 上游 body 超过 Content-Length，截断 \(discardedBytes)B")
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
        if discardedBytes > 0 {
            acknowledgeDelivered(discardedBytes)
        }
        deliver(framed, flowBytes: payload.count)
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
            responseQueue.append(ResponseChunk(data: tail, offset: 0, flowBytes: 0))
        }
        lock.unlock()
        // 先把手上的缓冲区发给等待者，剩下的按 EOF 结束。
        var index = 0
        while index < waiters.count {
            lock.lock()
            let popped = popResponseLocked(max: Int.max)
            let waiter = waiters[index]
            lock.unlock()
            if let (data, flow) = popped {
                acknowledgeDelivered(flow)
                waiter.resume(returning: data)
            } else {
                waiter.resume(returning: nil)
            }
            index += 1
        }
        releaseOnce()
    }

    private func fail(_ error: Error) {
        lock.lock()
        let firstFailure = responseError == nil
        if firstFailure { responseError = error }
        responseFinished = true
        let waiters = self.waiters
        self.waiters = []
        let (groups, chunkContinuation) = extractPendingSendsLocked()
        let unconsumedFlow = drainAllResponseFlowLocked()
        lock.unlock()
        if unconsumedFlow > 0 {
            acknowledgeDelivered(unconsumedFlow)
        }
        if let chunkContinuation {
            chunkContinuation.resume(throwing: error)
        }
        for group in groups { resumeGroup(group, with: .failure(error)) }
        for waiter in waiters { waiter.resume(throwing: error) }
        if firstFailure {
            log("h2 上游失败：\(error.localizedDescription)")
        }
        releaseOnce()
    }

    /// 手动窗口回补点：字节真正交给引擎时才按真实 H2 DATA 字节数回补流级与连接级窗口。
    private func acknowledgeDelivered(_ count: Int) {
        guard count > 0 else { return }
        lock.lock()
        let req = request
        lock.unlock()
        req?.acknowledgeConsumed(count)
    }

    private func deliver(_ data: Data, flowBytes: Int) {
        guard !data.isEmpty else { return }
        var waiter: CheckedContinuation<Data?, Error>?
        lock.lock()
        if !waiters.isEmpty {
            waiter = waiters.removeFirst()
        } else {
            responseQueue.append(ResponseChunk(data: data, offset: 0, flowBytes: flowBytes))
        }
        lock.unlock()
        if let waiter {
            acknowledgeDelivered(flowBytes)
            waiter.resume(returning: data)
        }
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
