import Foundation

/// 一条 MITM 连接上的 HTTP/1.1 事务循环。
///
/// ## 首期语义：一条连接一个事务
///
/// HTTP/1.1 允许 keep-alive，但真正做对需要处理请求/响应边界、body 分帧、
/// `Connection` 头、`101 Upgrade`。首期只做「首个请求决定整条连接」：读到
/// 一个请求头、按它选出口、把这条连接剩下的字节双向转发。这足以支撑
/// 「最近请求列表 + URL/UA 规则 + 抓包」的核心价值，也不会给后续 h2 留下
/// 错误的抽象——事务模型在 `HTTP1Engine` 之上，不在这里。
///
/// ## 为什么用闭包而不是绑定 ByteStream
///
/// 上游可能是 DIRECT 的 NWConnection，也可能是代理协议的帧封装流。引擎只
/// 需要「收、发、半关闭、取消」四件事，用 `Stream` 结构体装四个闭包表达即可：
/// 生产的 `ByteStream` 和自检里的裸 socket / TLS 流都能直接适配，不必为了
/// 让引擎可测去引入一层协议 conformance。
///
/// ## 错误处理
///
/// 解析失败回 400 并关闭；上游连接失败回 502；规则拒绝回 403。都不重试——
/// HTTP 的重试语义由请求方法决定（POST 不能自动重试），首期不做。
enum HTTP1Engine {
    /// 引擎需要的最小流能力。四个闭包对应 ByteStream 的四个方法。
    struct Stream {
        let receive: @Sendable (_ max: Int) async throws -> Data?
        let send: @Sendable (_ data: Data) async throws -> Void
        let closeWrite: @Sendable () async -> Void
        let cancel: @Sendable () -> Void
    }

    /// 上游拨号。测试里可以指向本地源站，生产里接 DirectEgress / DialerRegistry。
    typealias UpstreamFactory = @Sendable (_ host: String, _ port: UInt16) async throws -> Stream

    struct Options {
        /// 规则为 nil 表示没有 HTTP 规则，全部按连接默认出口。
        var rules: HTTPRuleEngine.Compiled?
        /// 客户端连进来时用的 scheme（MITM 之后是 https，明文入口是 http）。
        var scheme: String
        /// 客户端没带 Host 时用连接的目标兜底。
        var defaultHost: String
        var defaultPort: UInt16
        /// 事务记录用的连接 id（与连接级记录关联）。
        var connectionID: UUID
        /// 最近事务存储；nil 表示不记录（自检里可以只验证转发）。
        var store: TransactionStore?
        /// body 抓取；nil 表示不抓 body。开启后引擎会在内存里缓冲到单条
        /// 上限再落盘，因此默认关闭。
        var bodyStore: BodyStore?
        /// 头存储（含敏感头脱敏）；nil 表示不存头。
        var headerStore: HeaderStore?
        /// 磁盘抓包会话；nil 表示只留内存最近事务。事务结束（含 body/头落盘）
        /// 之后整条记录交给它，由它决定过滤、限额与落盘。
        var capture: CaptureRecorder?
        var log: @Sendable (String) -> Void
    }

    /// 处理一条连接，直到任一侧结束。
    ///
    /// - Parameters:
    ///   - client: 已完成 TLS（或明文）的客户端字节流。
    ///   - options: 规则与默认值。
    ///   - upstream: 上游拨号工厂。
    static func run(client: Stream,
                    options: Options,
                    upstream: UpstreamFactory) async {
        var buffer = Data()
        var request: HTTP1Request?

        // 1. 读满请求头。分段到达是常态，不能假设一次 receive 就够。
        while request == nil {
            let chunk: Data?
            do {
                chunk = try await client.receive(16 * 1024)
            } catch {
                options.log("读请求失败：\(error)")
                client.cancel()
                return
            }
            guard let chunk else {
                client.cancel()
                return
            }
            buffer.append(chunk)
            switch HTTP1HeadParser.parseRequest(buffer) {
            case .needMore:
                continue
            case .malformed(let reason):
                options.log("请求头非法：\(reason)")
                _ = try? await client.send(Data("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".utf8))
                client.cancel()
                return
            case .request(let parsed):
                request = parsed
            }
        }
        guard let head = request else { return }

        let host = head.host ?? options.defaultHost
        let port = HostPort.port(of: head) ?? options.defaultPort
        let url = head.fullURL(scheme: options.scheme)

        // 事务记录从请求头解析完成开始。响应、耗时、字节在后面补。
        let requestSnapshot = HTTPTransaction.Request(
            method: head.method,
            scheme: options.scheme,
            host: host,
            port: port,
            path: Self.path(of: head),
            userAgent: head.userAgent,
            declaredBodyLength: head.value("Content-Length").flatMap(Int.init))
        let transactionID = options.store?.begin(connectionID: options.connectionID,
                                                 sequence: 0,
                                                 request: requestSnapshot)
        let requestBodyBuffer = options.bodyStore.map {
            BodyCaptureBuffer(limit: $0.singleBodyLimit)
        }
        let responseBodyBuffer = options.bodyStore.map {
            BodyCaptureBuffer(limit: $0.singleBodyLimit)
        }

        // 2. HTTP 规则：命中 REJECT 就不建上游连接。
        if let hit = options.rules?.match(url: url, userAgent: head.userAgent) {
            options.log("命中规则 \(hit.source)")
            if let transactionID {
                options.store?.update(transactionID) {
                    $0.rule = hit.source
                    $0.policy = hit.policy
                }
            }
            if hit.policy.uppercased() == "REJECT" {
                _ = try? await client.send(Data("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".utf8))
                if let transactionID {
                    // 403 是我们自己生成的响应，不把头当源站响应存；只留请求头，
                    // 用来判断「客户端到底发了什么请求被拦」。
                    storeHeaders(transactionID: transactionID,
                                 store: options.store,
                                 headerStore: options.headerStore,
                                 request: head.headers.map { (name: $0.name, value: $0.value) },
                                 response: [])
                    options.store?.finish(transactionID,
                                          response: .init(status: 403, contentType: nil,
                                                          declaredLength: 0, isChunked: false),
                                          bytesUp: 0, bytesDown: 0,
                                          error: "被规则拒绝")
                    storeCapture(transactionID: transactionID, store: options.store,
                                 capture: options.capture, log: options.log)
                }
                client.cancel()
                return
            }
            // 首期只把规则当「阻断/放行」用。按请求换出口需要 EgressResolver
            // 接进 DialerRegistry，等接入阶段再做，先明确不假装支持。
            if hit.policy.uppercased() != "DIRECT" {
                options.log("规则策略 \(hit.policy) 暂不支持请求级换出口，按连接默认出口继续")
            }
        }

        // 3. 建上游连接。
        let server: Stream
        do {
            server = try await upstream(host, port)
        } catch {
            options.log("上游连接失败 \(host):\(port)：\(error)")
            _ = try? await client.send(Data("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".utf8))
            if let transactionID {
                storeHeaders(transactionID: transactionID,
                             store: options.store,
                             headerStore: options.headerStore,
                             request: head.headers.map { (name: $0.name, value: $0.value) },
                             response: [])
                options.store?.finish(transactionID, response: nil,
                                      bytesUp: 0, bytesDown: 0,
                                      error: "上游连接失败：\(error)")
            }
            client.cancel()
            return
        }

        // 4. 转发请求头；紧跟头部的 body 字节（同一次 receive 里到的）不能丢。
        var earlyBody = Data()
        if buffer.count > head.headLength {
            earlyBody = buffer.subdata(in: head.headLength..<buffer.count)
        }
        // 首期强制单事务：告诉上游请求完就关，避免 keep-alive 下第二个请求
        // 被我们当成「同一条连接的剩余字节」无脑转发。
        let requestHeadBytes = UInt64(head.serializedWithConnectionClose().count)
        let earlyBodyBytes = UInt64(earlyBody.count)
        let requestBytesUp = requestHeadBytes
        if let requestBodyBuffer, !earlyBody.isEmpty {
            requestBodyBuffer.append(earlyBody)
        }
        do {
            try await server.send(head.serializedWithConnectionClose())
            if !earlyBody.isEmpty {
                try await server.send(earlyBody)
            }
        } catch {
            options.log("转发请求失败：\(error)")
            server.cancel(); client.cancel()
            return
        }

        // 5. 先读响应头：最近请求列表要状态码/Content-Type，body 策略也要
        // 知道长度。转发仍然是原始字节——首期不做 body 改写，不需要重新分帧。
        let (responseHead, headBytesDown, responseBodyPrefix) = await readAndForwardResponseHead(
            client: client, server: server,
            onFirstByte: {
                if let transactionID { options.store?.markFirstByte(transactionID) }
            },
            log: options.log)

        if let responseBodyBuffer, !responseBodyPrefix.isEmpty {
            responseBodyBuffer.append(responseBodyPrefix)
        }

        // 6. 双向搬运剩余字节（客户端可能还在发 POST body）。
        let (bytesUp, bytesDown) = await relayBoth(
            client: client, server: server,
            onUp: { data in requestBodyBuffer?.append(data) },
            onDown: { data in responseBodyBuffer?.append(data) },
            log: options.log)
        if let transactionID {
            let snapshot = responseHead.map {
                HTTPTransaction.Response(status: $0.status,
                                         contentType: $0.contentType,
                                         declaredLength: $0.declaredLength,
                                         isChunked: $0.isChunked)
            }
            // 已经先转发出去的请求头/提前到的 body、响应头/同包的 body 也算
            // 事务字节；只统计 relay 阶段会把「一个包就传完的响应」记成 0。
            options.store?.finish(transactionID, response: snapshot,
                                  bytesUp: requestBytesUp + earlyBodyBytes + bytesUp,
                                  bytesDown: headBytesDown + bytesDown)
            storeHeaders(transactionID: transactionID,
                         store: options.store,
                         headerStore: options.headerStore,
                         request: head.headers.map { (name: $0.name, value: $0.value) },
                         response: (responseHead?.headers ?? []).map {
                             (name: $0.name, value: $0.value)
                         })
            storeBodies(transactionID: transactionID,
                        store: options.store,
                        bodyStore: options.bodyStore,
                        request: requestBodyBuffer,
                        response: responseBodyBuffer,
                        requestContentType: head.value("Content-Type"),
                        requestContentEncoding: head.value("Content-Encoding"),
                        responseContentType: responseHead?.contentType,
                        responseContentEncoding: responseHead?.value("Content-Encoding"))
            storeCapture(transactionID: transactionID, store: options.store,
                         capture: options.capture, log: options.log)
        }
    }

    /// 读响应头、记日志、原样转给客户端。
    ///
    /// 在双向搬运之前做，是为了让「响应状态」先于 body 出现在日志和后续的
    /// 事务记录里；同时避免把头部和 body 切开时丢字节。
    private static func readAndForwardResponseHead(
        client: Stream, server: Stream,
        onFirstByte: @escaping @Sendable () -> Void,
        log: @escaping @Sendable (String) -> Void)
        async -> (head: HTTP1ResponseHead?, bytesDown: UInt64, bodyPrefix: Data) {
        var buffer = Data()
        while true {
            let chunk: Data?
            do {
                chunk = try await server.receive(16 * 1024)
            } catch {
                log("读响应头失败：\(error)")
                return (nil, 0, Data())
            }
            guard let chunk else {
                // 上游没发任何响应就关了：把已有字节（通常是空）转出去即可。
                if !buffer.isEmpty {
                    try? await client.send(buffer)
                    return (nil, UInt64(buffer.count), Data())
                }
                return (nil, 0, Data())
            }
            if buffer.isEmpty { onFirstByte() }
            buffer.append(chunk)
            switch HTTP1HeadParser.parseResponseHead(buffer) {
            case .needMore:
                continue
            case .malformed(let reason):
                log("响应头非法：\(reason)")
                try? await client.send(buffer)
                return (nil, UInt64(buffer.count), Data())
            case .response(let head):
                let type = head.contentType ?? "-"
                let length = head.declaredLength.map(String.init)
                    ?? (head.isChunked ? "chunked" : "-")
                log("响应 \(head.status) type=\(type) len=\(length)")
                do {
                    try await client.send(buffer)
                    // 头之后的部分属于 body，交给抓包缓冲
                    let bodyPrefix = buffer.count > head.headLength
                        ? buffer.subdata(in: head.headLength..<buffer.count)
                        : Data()
                    return (head, UInt64(buffer.count), bodyPrefix)
                } catch {
                    log("转发响应头失败：\(error)")
                    return (head, 0, Data())
                }
            }
        }
    }

    /// 双向转发，直到两侧都结束。任一侧结束时通知另一侧半关闭，而不是
    /// 立刻 cancel——响应可能还在路上。
    private static func relayBoth(client: Stream, server: Stream,
                                  onUp: @escaping @Sendable (Data) -> Void = { _ in },
                                  onDown: @escaping @Sendable (Data) -> Void = { _ in },
                                  log: @escaping @Sendable (String) -> Void) async -> (up: UInt64, down: UInt64) {
        let counter = ByteCounter()
        await withTaskGroup(of: Void.self) { group in
            group.addTask {
                do {
                    while let data = try await client.receive(64 * 1024) {
                        try await server.send(data)
                        counter.addUp(UInt64(data.count))
                        onUp(data)
                    }
                } catch {
                    log("客户端→上游中断：\(error)")
                }
                await server.closeWrite()
            }
            group.addTask {
                do {
                    while let data = try await server.receive(64 * 1024) {
                        try await client.send(data)
                        counter.addDown(UInt64(data.count))
                        onDown(data)
                    }
                } catch {
                    log("上游→客户端中断：\(error)")
                }
                await client.closeWrite()
            }
            // 两个方向都结束后再统一收尾
            await group.waitForAll()
        }
        server.cancel()
        client.cancel()
        return counter.totals()
    }

    /// 事务收尾后交给磁盘抓包会话。
    ///
    /// 必须放在 body/头落盘**之后**：记录里带的是它们的引用，先写记录会得到
    /// 指向不存在文件的 key。
    private static func storeCapture(transactionID: UUID,
                                     store: TransactionStore?,
                                     capture: CaptureRecorder?,
                                     log: @escaping @Sendable (String) -> Void) {
        guard let capture, let store, let transaction = store.transaction(transactionID)
        else { return }
        switch capture.append(transaction) {
        case .ended(let reason):
            log("抓包会话结束：\(reason.rawValue)")
        case .recorded, .filtered, .inactive:
            break
        }
    }

    /// 把头落盘并挂到事务上。超限/未启用时什么都不做，不留空引用——
    /// UI 据此区分「没存头」和「头是空的」。
    private static func storeHeaders(transactionID: UUID,
                                     store: TransactionStore?,
                                     headerStore: HeaderStore?,
                                     request: [(name: String, value: String)],
                                     response: [(name: String, value: String)]) {
        guard let headerStore, headerStore.isEnabled, let store else { return }
        guard let ref = headerStore.store(request: request, response: response) else {
            store.update(transactionID) { $0.notes.append("头未保存（超限或写入失败）") }
            return
        }
        store.update(transactionID) { $0.headers = ref }
    }

    /// 把缓冲下来的 body 落盘并挂到事务上。
    ///
    /// 落盘失败/额度满时写进事务备注：UI 必须能区分「没有 body」和
    /// 「有 body 但没存下来」。
    private static func storeBodies(transactionID: UUID,
                                    store: TransactionStore?,
                                    bodyStore: BodyStore?,
                                    request: BodyCaptureBuffer?,
                                    response: BodyCaptureBuffer?,
                                    requestContentType: String?,
                                    requestContentEncoding: String?,
                                    responseContentType: String?,
                                    responseContentEncoding: String?) {
        guard let bodyStore, bodyStore.isEnabled, let store else { return }
        var notes: [String] = []

        var requestRef: BodyRef?
        if let request, request.bytesSeen > 0 {
            requestRef = bodyStore.store(request.data,
                                         contentType: requestContentType,
                                         contentEncoding: requestContentEncoding,
                                         originalSize: request.bytesSeen)
            if requestRef == nil { notes.append("请求 body 未保存（额度或写入失败）") }
        }
        var responseRef: BodyRef?
        if let response, response.bytesSeen > 0 {
            responseRef = bodyStore.store(response.data,
                                          contentType: responseContentType,
                                          contentEncoding: responseContentEncoding,
                                          originalSize: response.bytesSeen)
            if responseRef == nil { notes.append("响应 body 未保存（额度或写入失败）") }
        }
        store.update(transactionID) {
            $0.requestBody = requestRef
            $0.responseBody = responseRef
            if !notes.isEmpty { $0.notes.append(contentsOf: notes) }
        }
    }

    /// body 抓包的内存缓冲：只留到单条上限，超出后继续计数但不再囤字节。
    private final class BodyCaptureBuffer: @unchecked Sendable {
        private let limit: Int
        private let lock = NSLock()
        private var buffer = Data()
        private var seen = 0

        init(limit: Int) {
            self.limit = max(1, limit)
        }

        func append(_ data: Data) {
            lock.lock(); defer { lock.unlock() }
            // 记录真实字节数（限额判断用），但只保留前 limit 字节。
            seen += data.count
            let room = limit - buffer.count
            if room > 0 {
                buffer.append(data.prefix(room))
            }
        }

        var data: Data {
            lock.lock(); defer { lock.unlock() }
            return buffer
        }

        var bytesSeen: Int {
            lock.lock(); defer { lock.unlock() }
            return seen
        }
    }

    /// 双向字节计数。两个 Task 并发累加，用锁而不是 var。
    private final class ByteCounter: @unchecked Sendable {
        private let lock = NSLock()
        private var up: UInt64 = 0
        private var down: UInt64 = 0
        func addUp(_ n: UInt64) { lock.lock(); up += n; lock.unlock() }
        func addDown(_ n: UInt64) { lock.lock(); down += n; lock.unlock() }
        func totals() -> (up: UInt64, down: UInt64) {
            lock.lock(); defer { lock.unlock() }
            return (up, down)
        }
    }
}

extension HTTP1Engine {
    /// 从请求行目标里取 path+query。
    ///
    /// absolute-form（`http://host/x`）要剥掉 scheme 和 authority；
    /// origin-form 直接用。
    static func path(of request: HTTP1Request) -> String {
        if let schemeRange = request.target.range(of: "://") {
            let rest = request.target[schemeRange.upperBound...]
            if let slash = rest.firstIndex(of: "/") {
                return String(rest[slash...])
            }
            return "/"
        }
        return request.target
    }
}

/// Host 头解析的小工具。放在这里而不是 HTTP1Request 里，是因为「Host 里
/// 带端口」这一个细节同时被 URL 还原和上游拨号需要。
enum HostPort {
    /// 从 Host 头取端口；没有端口时返回 nil（由调用方按 scheme 兜底）。
    static func port(of request: HTTP1Request) -> UInt16? {
        guard let raw = request.value("Host") else { return nil }
        let (_, port) = MITMHostList.splitPort(raw)
        return port
    }
}

extension HTTP1Request {
    /// 序列化时把 `Connection` 强制改成 close。
    func serializedWithConnectionClose() -> Data {
        var out = "\(method) \(target) \(version)\r\n"
        for field in headers {
            if field.name.lowercased() == "connection" { continue }
            if field.name.lowercased() == "keep-alive" { continue }
            out += "\(field.name): \(field.value)\r\n"
        }
        out += "Connection: close\r\n\r\n"
        return Data(out.utf8)
    }
}
