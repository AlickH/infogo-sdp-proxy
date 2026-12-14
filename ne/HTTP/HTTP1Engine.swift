import Foundation
import FlameShared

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
    /// 上游工厂。第三个参数是**请求级出口覆盖**（来自 URL/UA 规则命中的策略）：
    /// nil 表示按连接级默认出口；"DIRECT" 表示强制直连；其它值是代理名。
    ///
    /// 为什么不在引擎里直接拨号：MITM 的上游可能要走任意代理协议，
    /// 而引擎只认识「给 host/port 拿一条字节流」。
    typealias UpstreamFactory = @Sendable (_ host: String, _ port: UInt16,
                                          _ egressOverride: String?) async throws -> Stream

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
        /// 同一连接内的事务序号。HTTP/1.1 恒为 0；HTTP/2 每个 stream 递增。
        var sequence: Int = 0
        /// HTTP/2 下游 stream ID（HTTP/1.1 为 nil）。
        var streamID: UInt32? = nil
        /// 连接级来源/远端/归属地/默认策略元数据（用于详情页展示完整响应链路）。
        var localAddress: String? = nil
        var remoteAddress: String? = nil
        var country: String? = nil
        var connectionRule: String? = nil
        var connectionGroup: String? = nil
        var connectionPolicy: String? = nil
        /// 发起进程快照（连接级，建连时反查）；nil 表示未知，不展示归因。
        var processName: String? = nil
        var processPath: String? = nil
        var processPID: Int32? = nil
        /// 最近事务存储；nil 表示不记录（自检里可以只验证转发）。
        var store: TransactionStore?
        /// body 抓取；nil 表示不抓 body。开启后引擎会在内存里缓冲到单条
        /// 上限再落盘，因此默认关闭。
        var bodyStore: BodyStore?
        /// 头存储（含敏感头脱敏）；nil 表示不存头。
        var headerStore: HeaderStore?
        /// 内存预览的敏感头脱敏策略（默认开启脱敏）。
        var previewHeaderPolicy: HeaderPolicy = HeaderPolicy(enabled: true, maskSensitive: true)
        /// 磁盘抓包会话；nil 表示只留内存最近事务。事务结束（含 body/头落盘）
        /// 之后整条记录交给它，由它决定过滤、限额与落盘。
        var capture: CaptureRecorder?
        /// 改写规则（URL / 请求头 / 响应头 / Map Local）；nil 表示不改写。
        var rewrites: RewriteRuleSet?
        /// MITM 脚本（QuickJS）；nil 表示不跑脚本。
        var script: MITMScriptEngine?
        /// 交互式断点规则；nil 表示不挂起。
        var breakpoints: BreakpointRuleSet? = nil
        /// 明文（非 TLS）上游工厂；Map Remote 拉取 http:// 远程 URL 时用，
        /// 与 `upstream`（已跑 TLS 的工厂）共用同一拨号出口。nil 时回退 upstream。
        var plainUpstream: UpstreamFactory? = nil
        /// 事务建好后回调一次（主要给 h2 下游记 trailers 之类的流级备注用）。
        var onTransactionBegin: (@Sendable (UUID) -> Void)?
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
        guard var head = request else {
            options.log("未收到完整请求头（连接提前结束）")
            return
        }
        options.log("请求 \(head.method) \(head.target)")

        // SNI 一致性比较用事务开始前的 Host 头；absolute-form 的 authority
        // 会覆盖拨号与记录主机，两者不能混用。
        let headHostForSNI = head.host
        let absoluteURL = ParsedURL(head.target)
        let host = absoluteURL.map { MITMHostList.normalize($0.host) }
            ?? head.host ?? options.defaultHost
        let port = absoluteURL?.port ?? HostPort.port(of: head) ?? options.defaultPort
        if let absoluteURL {
            head = head.settingHeader("Host", absoluteURL.authority)
        }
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
                                                 streamID: options.streamID,
                                                 sequence: options.sequence,
                                                 request: requestSnapshot)
        if let transactionID {
            options.onTransactionBegin?(transactionID)
            let connLocal = options.localAddress
            let connRemote = options.remoteAddress
            let connCountry = options.country
            let connRule = options.connectionRule
            let connGroup = options.connectionGroup
            let connPolicy = options.connectionPolicy
            let connProcessName = options.processName
            let connProcessPath = options.processPath
            let connProcessPID = options.processPID
            if connLocal != nil || connRemote != nil || connCountry != nil
                || connRule != nil || connGroup != nil || connPolicy != nil
                || connProcessName != nil {
                options.store?.update(transactionID) {
                    $0.localAddress = connLocal
                    $0.remoteAddress = connRemote
                    $0.country = connCountry
                    $0.processName = connProcessName
                    $0.processPath = connProcessPath
                    $0.processPid = connProcessPID
                    if $0.rule == nil { $0.rule = connRule }
                    if $0.group == nil { $0.group = connGroup }
                    if $0.policy == nil { $0.policy = connPolicy }
                }
            }
        }
        // 即使未开启磁盘落盘，也保留前 128 KiB body 预览给内存 TransactionStore。
        let previewBodyLimit: Int?
        if let bodyStore = options.bodyStore {
            previewBodyLimit = max(bodyStore.singleBodyLimit, TransactionStore.defaultPreviewSingleBodyLimit)
        } else if options.store != nil {
            previewBodyLimit = TransactionStore.defaultPreviewSingleBodyLimit
        } else {
            previewBodyLimit = nil
        }
        let requestBodyBuffer = previewBodyLimit.map { BodyCaptureBuffer(limit: $0) }
        let responseBodyBuffer = previewBodyLimit.map { BodyCaptureBuffer(limit: $0) }

        // SNI（defaultHost）与 Host 头不一致说明这条 TLS 连接上的请求被送错了
        // 目标，继续拨号会把明文请求线索记到错误的站点名下。
        if options.scheme == "https", let headHostForSNI {
            let (defaultRawHost, defaultRawPort) =
                MITMHostList.splitPort(options.defaultHost)
            let defaultHostOnly = MITMHostList.normalize(defaultRawHost)
            let defaultIsIPLiteral = IPPrefix.parseIP(defaultHostOnly) != nil
                || defaultHostOnly.contains(":")
            if !defaultHostOnly.isEmpty, !defaultIsIPLiteral {
                // `headHostForSNI` 已由 `head.host` 剥离端口，统一仅比较规范主机名，
                // 避免非 443 端口的 HTTP/2 MITM（defaultHost 含 `:port`）恒误判 502。
                if headHostForSNI != defaultHostOnly {
                    let reason = "Host 与 SNI 不一致：Host=\(headHostForSNI)，SNI=\(defaultHostOnly)"
                    options.log(reason)
                    _ = try? await client.send(Data("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".utf8))
                    if let transactionID {
                        options.store?.update(transactionID) { $0.notes.append(reason) }
                        let reqHeaders = head.headers.map { (name: $0.name, value: $0.value) }
                        storeHeaders(transactionID: transactionID,
                                     store: options.store,
                                     headerStore: options.headerStore,
                                     request: reqHeaders,
                                     response: [])
                        options.store?.storePreview(
                            transactionID,
                            requestHeaders: reqHeaders,
                            responseHeaders: [],
                            headerPolicy: options.previewHeaderPolicy
                        )
                        options.store?.finish(transactionID, response: nil,
                                              bytesUp: 0, bytesDown: 0,
                                              error: reason)
                        storeCapture(transactionID: transactionID, store: options.store,
                                     capture: options.capture, log: options.log)
                    }
                    client.cancel()
                    return
                }
            }
        }

        // 2. HTTP 规则：命中 REJECT 就不建上游连接。
        var egressOverride: String?
        if let hit = options.rules?.match(url: url, userAgent: head.userAgent) {
            options.log("命中规则 \(hit.source)")
            if let transactionID {
                options.store?.update(transactionID) {
                    $0.rule = hit.source
                    $0.policy = hit.policy
                }
            }
            if let rejectPolicy = RejectPolicy.parse(hit.policy) {
                let effective = RejectAutoDropTracker.shared.effectiveMode(for: rejectPolicy, host: host)
                if let transactionID {
                    options.store?.update(transactionID) {
                        $0.policy = effective.rawValue
                    }
                }
                switch effective {
                case .drop:
                    if let transactionID {
                        let reqHeaders = head.headers.map { (name: $0.name, value: $0.value) }
                        storeHeaders(transactionID: transactionID,
                                     store: options.store,
                                     headerStore: options.headerStore,
                                     request: reqHeaders,
                                     response: [])
                        options.store?.storePreview(
                            transactionID,
                            requestHeaders: reqHeaders,
                            responseHeaders: [],
                            headerPolicy: options.previewHeaderPolicy
                        )
                        options.store?.finish(transactionID,
                                              response: nil,
                                              bytesUp: 0, bytesDown: 0,
                                              error: "被规则静默丢弃（\(effective.rawValue)）")
                        storeCapture(transactionID: transactionID, store: options.store,
                                     capture: options.capture, log: options.log)
                    }
                    // 静默丢弃：不回 HTTP 响应，等待客户端超时或断开（上限 30 秒）
                    try? await Task.sleep(nanoseconds: 30_000_000_000)
                    client.cancel()
                    return
                case .tinygif:
                    let payload = RejectResponder.tinyGIFHTTPResponse
                    _ = try? await client.send(payload)
                    if let transactionID {
                        let reqHeaders = head.headers.map { (name: $0.name, value: $0.value) }
                        storeHeaders(transactionID: transactionID,
                                     store: options.store,
                                     headerStore: options.headerStore,
                                     request: reqHeaders,
                                     response: [])
                        options.store?.storePreview(
                            transactionID,
                            requestHeaders: reqHeaders,
                            responseHeaders: [(name: "Content-Type", value: "image/gif")],
                            responseBody: RejectResponder.tinyGIFBytes,
                            responseBodyOriginalSize: RejectResponder.tinyGIFBytes.count,
                            responseContentType: "image/gif",
                            headerPolicy: options.previewHeaderPolicy
                        )
                        options.store?.finish(transactionID,
                                              response: .init(status: 200, contentType: "image/gif",
                                                              declaredLength: RejectResponder.tinyGIFBytes.count,
                                                              isChunked: false),
                                              bytesUp: 0, bytesDown: UInt64(payload.count),
                                              error: nil)
                        storeCapture(transactionID: transactionID, store: options.store,
                                     capture: options.capture, log: options.log)
                    }
                    client.cancel()
                    return
                case .reject, .noDrop:
                    let rejectHost = head.headers.first { $0.name.caseInsensitiveCompare("Host") == .orderedSame }?.value ?? ""
                    _ = try? await client.send(RejectResponder.httpRejectResponse(host: rejectHost))
                    if let transactionID {
                        let reqHeaders = head.headers.map { (name: $0.name, value: $0.value) }
                        // 403 是我们自己生成的响应，不把头当源站响应存；只留请求头，
                        // 用来判断「客户端到底发了什么请求被拦」。
                        storeHeaders(transactionID: transactionID,
                                     store: options.store,
                                     headerStore: options.headerStore,
                                     request: reqHeaders,
                                     response: [])
                        options.store?.storePreview(
                            transactionID,
                            requestHeaders: reqHeaders,
                            responseHeaders: [],
                            headerPolicy: options.previewHeaderPolicy
                        )
                        options.store?.finish(transactionID,
                                              response: .init(status: 403, contentType: nil,
                                                              declaredLength: 0, isChunked: false),
                                              bytesUp: 0, bytesDown: 0,
                                              error: "被规则拒绝（\(effective.rawValue)）")
                        storeCapture(transactionID: transactionID, store: options.store,
                                     capture: options.capture, log: options.log)
                    }
                    client.cancel()
                    return
                }
            }
            // 规则策略作为请求级出口覆盖传给上游工厂：DIRECT 强制直连，
            // 代理名由工厂按 DialerRegistry 解析；解析不到时工厂回退连接默认
            // 出口并记日志——不在这里假装支持。
            egressOverride = hit.policy.uppercased()
        }

        // 2.5 改写：Map Local → URL 改写 → 请求头改写。
        // 顺序是固定的：Map Local 命中就不再请求上游；URL 改写会改变拨号目标，
        // 必须发生在建连之前；请求头改写跟着最终 target 走。
        var requestHead = head
        var dialHost = host
        var dialPort = port
        var responseHeaderRules: [RewriteRule] = []
        var requestBodyRule: RewriteRule?
        var responseBodyRule: RewriteRule?
        var finalScheme = options.scheme
        if let rewrites = options.rewrites, !rewrites.isEmpty, let requestURL = url {
            let outcome = Self.applyRewrites(rewrites: rewrites, url: requestURL,
                                             head: head, host: host, port: port,
                                             log: options.log)
            requestHead = outcome.request
            dialHost = outcome.dialHost
            dialPort = outcome.dialPort
            responseHeaderRules = outcome.responseHeaders
            requestBodyRule = outcome.requestBody
            responseBodyRule = outcome.responseBody
            if let rewrittenScheme = outcome.finalScheme {
                finalScheme = rewrittenScheme
            }
            if let transactionID, !outcome.notes.isEmpty {
                // 事务记录要反映**实际发出去**的请求：URL 改写后记录里还是旧 URL
                // 的话，抓包里看到的和源站收到的不一致，排查会被带偏。
                options.store?.update(transactionID) { transaction in
                    transaction.notes += outcome.notes
                    if let rewrittenPath = outcome.rewrittenPath {
                        transaction.request = HTTPTransaction.Request(
                            method: transaction.request.method,
                            scheme: transaction.request.scheme,
                            host: outcome.dialHost,
                            port: outcome.dialPort,
                            path: rewrittenPath,
                            userAgent: transaction.request.userAgent,
                            declaredBodyLength: transaction.request.declaredBodyLength)
                    }
                }
            }
            if let local = outcome.mapLocal {
                let body = local.body
                let hasCustomContentType = local.headers.contains {
                    $0.name.caseInsensitiveCompare("Content-Type") == .orderedSame
                }
                let effectiveContentType = local.headers.first {
                    $0.name.caseInsensitiveCompare("Content-Type") == .orderedSame
                }?.value ?? local.contentType
                // Map Local 的响应头：显式给 Content-Length，连接随后关闭。
                var headerLines = [
                    "HTTP/1.1 \(local.status) \(HTTP1HeadParser.statusText(local.status))",
                ]
                var respHeaders: [(name: String, value: String)] = []
                if !hasCustomContentType {
                    headerLines.append("Content-Type: \(local.contentType)")
                    respHeaders.append((name: "Content-Type", value: local.contentType))
                }
                for h in local.headers {
                    if h.name.caseInsensitiveCompare("Content-Length") == .orderedSame
                        || h.name.caseInsensitiveCompare("Connection") == .orderedSame {
                        continue
                    }
                    headerLines.append("\(h.name): \(h.value)")
                    respHeaders.append((name: h.name, value: h.value))
                }
                headerLines.append("Content-Length: \(body.count)")
                headerLines.append("Connection: close")
                headerLines.append("")
                headerLines.append("")
                respHeaders.append((name: "Content-Length", value: "\(body.count)"))
                respHeaders.append((name: "Connection", value: "close"))
                let headData = Data(headerLines.joined(separator: "\r\n").utf8)
                try? await client.send(headData + body)
                if let transactionID {
                    let reqHeaders = requestHead.headers.map { (name: $0.name, value: $0.value) }
                    storeHeaders(transactionID: transactionID, store: options.store,
                                 headerStore: options.headerStore,
                                 request: reqHeaders,
                                 response: respHeaders)
                    options.store?.storePreview(
                        transactionID,
                        requestHeaders: reqHeaders,
                        responseHeaders: respHeaders,
                        responseBody: body,
                        responseBodyOriginalSize: body.count,
                        responseContentType: effectiveContentType,
                        headerPolicy: options.previewHeaderPolicy
                    )
                    options.store?.finish(
                        transactionID,
                        response: .init(status: local.status,
                                        contentType: effectiveContentType,
                                        declaredLength: body.count, isChunked: false),
                        bytesUp: UInt64(requestHead.headLength),
                        bytesDown: UInt64(headData.count + body.count))
                    storeCapture(transactionID: transactionID, store: options.store,
                                 capture: options.capture, log: options.log)
                }
                client.cancel()
                return
            }
            if let remote = outcome.mapRemote {
                let fetched = await Self.fetchMapRemote(
                    url: remote.url, requestURL: requestURL,
                    userAgent: requestHead.userAgent,
                    upstream: upstream, plainUpstream: options.plainUpstream,
                    log: options.log)
                let status = remote.statusCode ?? fetched?.status ?? 502
                var respHeaders = fetched?.headers ?? []
                for override in remote.headers {
                    respHeaders.removeAll {
                        $0.name.caseInsensitiveCompare(override.name) == .orderedSame
                    }
                    if !override.value.isEmpty {
                        respHeaders.append((name: override.name, value: override.value))
                    }
                }
                let body = fetched?.body ?? Data("Bad Gateway\n".utf8)
                if let transactionID {
                    if fetched == nil {
                        let reason = "map-remote 获取失败：\(remote.url)"
                        options.store?.update(transactionID) { $0.notes.append(reason) }
                        options.log(reason)
                    }
                }
                var headerLines = [
                    "HTTP/1.1 \(status) \(HTTP1HeadParser.statusText(status))",
                ]
                var storedRespHeaders: [(name: String, value: String)] = []
                if fetched == nil, !respHeaders.contains(where: {
                    $0.name.caseInsensitiveCompare("Content-Type") == .orderedSame
                }) {
                    headerLines.append("Content-Type: text/plain; charset=utf-8")
                    storedRespHeaders.append((name: "Content-Type", value: "text/plain; charset=utf-8"))
                }
                for h in respHeaders {
                    if h.name.caseInsensitiveCompare("Content-Length") == .orderedSame
                        || h.name.caseInsensitiveCompare("Connection") == .orderedSame {
                        continue
                    }
                    headerLines.append("\(h.name): \(h.value)")
                    storedRespHeaders.append((name: h.name, value: h.value))
                }
                headerLines.append("Content-Length: \(body.count)")
                headerLines.append("Connection: close")
                headerLines.append("")
                headerLines.append("")
                storedRespHeaders.append((name: "Content-Length", value: "\(body.count)"))
                storedRespHeaders.append((name: "Connection", value: "close"))
                let effectiveContentType = storedRespHeaders.first {
                    $0.name.caseInsensitiveCompare("Content-Type") == .orderedSame
                }?.value
                let headData = Data(headerLines.joined(separator: "\r\n").utf8)
                try? await client.send(headData + body)
                if let transactionID {
                    let reqHeaders = requestHead.headers.map { (name: $0.name, value: $0.value) }
                    storeHeaders(transactionID: transactionID, store: options.store,
                                 headerStore: options.headerStore,
                                 request: reqHeaders,
                                 response: storedRespHeaders)
                    options.store?.storePreview(
                        transactionID,
                        requestHeaders: reqHeaders,
                        responseHeaders: storedRespHeaders,
                        responseBody: body,
                        responseBodyOriginalSize: body.count,
                        responseContentType: effectiveContentType,
                        headerPolicy: options.previewHeaderPolicy
                    )
                    options.store?.finish(
                        transactionID,
                        response: .init(status: status,
                                        contentType: effectiveContentType,
                                        declaredLength: body.count, isChunked: false),
                        bytesUp: UInt64(requestHead.headLength),
                        bytesDown: UInt64(headData.count + body.count))
                    storeCapture(transactionID: transactionID, store: options.store,
                                 capture: options.capture, log: options.log)
                }
                client.cancel()
                return
            }
        }

        // 紧跟头部的 body 字节（同一次 receive 里到的）不能丢（零拷贝切片）。
        var earlyBody: Data = buffer.count > head.headLength
            ? buffer[buffer.index(buffer.startIndex, offsetBy: head.headLength)...]
            : Data()
        var rewrittenRequestBody: Data?

        // 2.6 请求体改写（支持 ≤ 4 MiB 的 chunked 与 gzip/deflate/br 自动解码）与 QuickJS 脚本（文本类 ≤ 512 KiB 开放 ctx.body 读写）。
        let hasReqScript = options.script?.hasRequestScript == true
        // 限定 operation 的改写规则要求正文就绪后才能匹配，先算出是否需要为提取而缓冲。
        let graphqlProbeWanted: Bool = {
            guard let rewrites = options.rewrites, !rewrites.isEmpty, let requestURL = url else {
                return false
            }
            return rewrites.hasOperationScopedMatch(url: requestURL, host: host)
        }()
        let requestBreakpointRule: BreakpointRule? = {
            guard let breakpoints = options.breakpoints, let requestURL = url else { return nil }
            return breakpoints.matchedRequest(url: requestURL, host: host)
        }()
        let needsReqBodyInspection = (requestBodyRule != nil) || hasReqScript || graphqlProbeWanted
            || requestBreakpointRule != nil
        if needsReqBodyInspection {
            let reqTE = requestHead.value("Transfer-Encoding")
            let reqCE = requestHead.value("Content-Encoding")
            let isReqChunked = reqTE?.lowercased().contains("chunked") == true
            let declaredLen = requestHead.value("Content-Length").flatMap(Int.init)
            let isScriptableReqCT = Self.isScriptableBodyContentType(requestHead.value("Content-Type"))
            let hasExplicitReqCE = !(reqCE ?? "").trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            let scriptReqLimit = hasExplicitReqCE ? Self.bodyRewriteLimit : MITMScriptEngine.maxBodyBytes
            let shouldBufferReqBody: Bool = {
                if requestBreakpointRule != nil {
                    return isReqChunked || (declaredLen != nil && declaredLen! >= 0 && declaredLen! <= Self.bodyRewriteLimit)
                }
                if requestBodyRule != nil {
                    return isReqChunked || (declaredLen != nil && declaredLen! >= 0 && declaredLen! <= Self.bodyRewriteLimit)
                }
                if graphqlProbeWanted {
                    return isReqChunked || (declaredLen != nil && declaredLen! >= 0 && declaredLen! <= Self.bodyRewriteLimit)
                }
                guard hasReqScript, isScriptableReqCT else { return false }
                return isReqChunked || (declaredLen != nil && declaredLen! >= 0 && declaredLen! <= scriptReqLimit)
            }()

            var decodedReqBody: Data? = nil
            var bufferedWireBody: Data? = nil
            var bodyModified = false
            var expectAnswered = false
            var scriptApplied = false

            if shouldBufferReqBody && (isReqChunked || (declaredLen ?? 0) > 0) {
                if (requestHead.value("Expect") ?? "").lowercased().contains("100-continue") {
                    try? await client.send(Self.http100Continue)
                    expectAnswered = true
                }
                if isReqChunked {
                    let readLimit = (requestBodyRule != nil || graphqlProbeWanted) ? Self.bodyRewriteLimit : scriptReqLimit
                    let (wire, chunkOutcome) = await readChunked(
                        client, prefix: earlyBody, limit: readLimit,
                        label: "请求体", log: options.log)
                    if chunkOutcome == .complete {
                        bufferedWireBody = wire
                        if requestBodyRule != nil && !hasReqScript && !graphqlProbeWanted {
                            decodedReqBody = Data()
                        } else {
                            let decoded = HTTPBodyDecoder.decodePayload(
                                wire, transferEncoding: reqTE, contentEncoding: reqCE,
                                isChunkedHint: true, maxOutputBytes: Self.bodyRewriteLimit,
                                strictDecompression: true)
                            if !decoded.decompressionFailed && !decoded.decompressionIncomplete
                                && !decoded.sizeLimitExceeded && decoded.chunkedComplete {
                                decodedReqBody = decoded.data
                            } else {
                                options.log("请求体解码跳过（chunked/压缩失败或超 4MiB）：\(decoded.note ?? "")")
                            }
                        }
                    } else {
                        earlyBody = wire
                        if expectAnswered { requestHead = requestHead.removingHeader("Expect") }
                    }
                } else if let declared = declaredLen {
                    let (wire, complete) = await readExactly(
                        client, count: declared, prefix: earlyBody, label: "请求体",
                        log: options.log)
                    if complete {
                        bufferedWireBody = wire
                        if requestBodyRule != nil && !hasReqScript && !graphqlProbeWanted {
                            decodedReqBody = Data()
                        } else {
                            let decoded = HTTPBodyDecoder.decodePayload(
                                wire, transferEncoding: reqTE, contentEncoding: reqCE,
                                maxOutputBytes: Self.bodyRewriteLimit,
                                strictDecompression: true)
                            if !decoded.decompressionFailed && !decoded.decompressionIncomplete
                                && !decoded.sizeLimitExceeded {
                                decodedReqBody = decoded.data
                            } else {
                                options.log("请求体解压跳过：\(decoded.note ?? "")")
                            }
                        }
                    } else if requestBodyRule != nil {
                        options.log("请求体不完整，无法替换（\(requestBodyRule!.id)）")
                        _ = try? await client.send(Data(
                            "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".utf8))
                        if let transactionID {
                            options.store?.finish(transactionID, response: nil,
                                                  bytesUp: UInt64(wire.count), bytesDown: 0,
                                                  error: "请求体不完整，无法替换（\(requestBodyRule!.id)）")
                            storeCapture(transactionID: transactionID, store: options.store,
                                         capture: options.capture, log: options.log)
                        }
                        client.cancel()
                        return
                    } else {
                        earlyBody = wire
                        if expectAnswered { requestHead = requestHead.removingHeader("Expect") }
                    }
                }
            } else if shouldBufferReqBody, declaredLen == 0 {
                decodedReqBody = Data()
                bufferedWireBody = Data()
            }

            // 正文已解码：先提取 GraphQL operation（原始请求），再按 operation
            // 重新匹配限定规则，补齐请求体/响应头/响应体三类规则。
            if let decodedReqBody,
               let operation = HTTPBodyDecoder.graphqlOperation(
                   body: decodedReqBody, contentType: requestHead.value("Content-Type")) {
                if let transactionID {
                    options.store?.update(transactionID) { $0.graphqlOperation = operation }
                }
                if let rewrites = options.rewrites, let requestURL = url {
                    let opMatched = rewrites.matched(url: requestURL, host: host,
                                                     graphqlOperation: operation)
                    if requestBodyRule == nil {
                        requestBodyRule = opMatched.first { $0.kind == .requestBody && $0.enabled }
                    }
                    if responseBodyRule == nil {
                        responseBodyRule = opMatched.first { $0.kind == .responseBody && $0.enabled }
                    }
                    for rule in opMatched where rule.kind == .responseHeader
                        && !responseHeaderRules.contains(where: { $0.id == rule.id }) {
                        responseHeaderRules.append(rule)
                    }
                }
            }

            // 应用 body-request 替换规则
            if let rule = requestBodyRule, let currentDecoded = decodedReqBody,
               let payload = loadLocalPayload(rule.replace, log: options.log) {
                let oldSize = currentDecoded.count
                decodedReqBody = payload.body
                bodyModified = true
                options.log("请求体已替换（\(rule.id)）：\(oldSize)B → \(payload.body.count)B")
            }

            // 应用 QuickJS 请求脚本（含文本类 ctx.body 读写）
            if let script = options.script, script.hasRequestScript {
                let hostHeader = requestHead.value("Host") ?? dialHost
                let currentURL = "\(options.scheme)://\(hostHeader)\(requestHead.target)"
                var headers: [String: String] = [:]
                for field in requestHead.headers { headers[field.name] = field.value }
                let inputBodyText: String? = decodedReqBody.flatMap {
                    MITMScriptEngine.scriptableTextBody(from: $0, contentType: requestHead.value("Content-Type"))
                }
                if let updated = await script.processRequestAsync(.init(
                    url: currentURL, method: requestHead.method, headers: headers, body: inputBodyText)) {
                    scriptApplied = true
                    let mergedHeaders = Self.sanitizeScriptHeaders(
                        original: requestHead.headers, sent: headers, returned: updated.headers)
                    let safeMethod = HTTP1HeadParser.isToken(updated.method) ? updated.method : requestHead.method
                    if let parsed = ParsedURL(updated.url),
                       Self.isSafeHeaderValue(parsed.pathAndQuery),
                       Self.isSafeHeaderValue(parsed.authority) {
                        var newHead = HTTP1Request(
                            method: safeMethod, target: parsed.pathAndQuery,
                            version: requestHead.version,
                            headers: mergedHeaders,
                            headLength: requestHead.headLength)
                        if newHead.value("Host") == nil {
                            newHead = newHead.settingHeader("Host", parsed.authority)
                        }
                        requestHead = newHead
                        finalScheme = parsed.scheme
                        if let scriptHost = requestHead.value("Host")?
                            .trimmingCharacters(in: .whitespaces), !scriptHost.isEmpty {
                            let (scriptHostName, scriptHostPort) =
                                MITMHostList.splitPort(scriptHost)
                            dialHost = MITMHostList.normalize(scriptHostName)
                            dialPort = scriptHostPort ?? parsed.port
                        } else {
                            dialHost = parsed.host
                            dialPort = parsed.port
                        }
                        options.log("MITM 脚本改写请求：\(safeMethod) \(updated.url)")
                    } else {
                        requestHead = HTTP1Request(
                            method: safeMethod, target: requestHead.target,
                            version: requestHead.version,
                            headers: mergedHeaders,
                            headLength: requestHead.headLength)
                        if let scriptHost = requestHead.value("Host")?
                            .trimmingCharacters(in: .whitespaces), !scriptHost.isEmpty {
                            let (scriptHostName, scriptHostPort) =
                                MITMHostList.splitPort(scriptHost)
                            dialHost = MITMHostList.normalize(scriptHostName)
                            dialPort = scriptHostPort ?? dialPort
                        }
                        options.log("MITM 脚本返回的 URL 非法，仅应用安全头改动：\(updated.url)")
                    }
                    if let newBodyText = updated.body, newBodyText != inputBodyText {
                        decodedReqBody = Data(newBodyText.utf8)
                        bodyModified = true
                        options.log("MITM 脚本改写请求正文：\(decodedReqBody?.count ?? 0)B")
                    }
                }
            }

            if bodyModified, let finalBody = decodedReqBody {
                rewrittenRequestBody = finalBody
                requestHead = requestHead
                    .settingHeader("Content-Length", "\(finalBody.count)")
                    .removingHeader("Transfer-Encoding")
                    .removingHeader("Content-Encoding")
                    .removingHeader("Content-MD5")
                    .removingHeader("Digest")
                    .removingHeader("Expect")
                earlyBody = Data()
            } else if let wire = bufferedWireBody {
                rewrittenRequestBody = wire
                if scriptApplied {
                    // 脚本头合并已剥掉 CL/TE；正文未改时按原分帧恢复：
                    // chunked 的 wire 仍是分块编码，保留 chunked；定长 wire 按实际长度重算。
                    if isReqChunked {
                        requestHead = requestHead.settingHeader("Transfer-Encoding", "chunked")
                    } else {
                        requestHead = requestHead
                            .settingHeader("Content-Length", "\(wire.count)")
                            .removingHeader("Transfer-Encoding")
                    }
                }
                if expectAnswered { requestHead = requestHead.removingHeader("Expect") }
                earlyBody = Data()
            } else if scriptApplied {
                // 流式未缓冲且正文未改：原始字节流仍按原分帧到达，恢复对应头。
                if isReqChunked {
                    requestHead = requestHead.settingHeader("Transfer-Encoding", "chunked")
                } else if let declaredLen {
                    requestHead = requestHead.settingHeader("Content-Length", "\(declaredLen)")
                }
            }
        }

        // 交互式断点（请求阶段）：拨号前挂起，等待 App 编辑/放行/中止。
        if let rule = requestBreakpointRule {
            let displayBody: Data? = rewrittenRequestBody.map { wire in
                HTTPBodyDecoder.decodePayload(
                    wire,
                    transferEncoding: requestHead.value("Transfer-Encoding"),
                    contentEncoding: requestHead.value("Content-Encoding"),
                    maxOutputBytes: Self.bodyRewriteLimit).data
            }
            let pendingID = transactionID?.uuidString ?? UUID().uuidString
            let info = BreakpointPendingInfo(
                id: pendingID, kind: "request", ruleID: rule.id,
                url: "\(options.scheme)://\(requestHead.value("Host") ?? dialHost)\(requestHead.target)",
                method: requestHead.method, status: nil,
                headers: requestHead.headers.map { BreakpointHeader(name: $0.name, value: $0.value) },
                bodyBase64: displayBody?.base64EncodedString(),
                headersOnly: displayBody == nil,
                startedAt: Date().timeIntervalSince1970)
            let (release, decision) = await BreakpointCoordinator.shared.suspend(
                info: info, timeoutSeconds: rule.timeoutSeconds)
            if let transactionID {
                switch release {
                case .timeout:
                    options.store?.update(transactionID) { $0.notes.append("breakpoint 超时自动放行（\(rule.id)）") }
                case .heartbeat:
                    options.store?.update(transactionID) { $0.notes.append("breakpoint 心跳超时自动放行（\(rule.id)）") }
                case .released:
                    options.store?.update(transactionID) { $0.notes.append("breakpoint 隧道停止自动放行（\(rule.id)）") }
                case .overLimit:
                    options.store?.update(transactionID) { $0.notes.append("breakpoint 并发超限直接放行（\(rule.id)）") }
                case .decided:
                    break
                }
            }
            if let decision, decision.action == "abort" {
                let reason = "breakpoint 用户中止（\(rule.id)）"
                options.log(reason)
                if let transactionID {
                    options.store?.update(transactionID) { $0.notes.append(reason) }
                    let reqHeaders = requestHead.headers.map { (name: $0.name, value: $0.value) }
                    storeHeaders(transactionID: transactionID, store: options.store,
                                 headerStore: options.headerStore,
                                 request: reqHeaders, response: [])
                    options.store?.storePreview(
                        transactionID, requestHeaders: reqHeaders, responseHeaders: [],
                        headerPolicy: options.previewHeaderPolicy)
                    options.store?.finish(transactionID, response: nil,
                                          bytesUp: UInt64(requestHead.headLength),
                                          bytesDown: 0, error: reason)
                    storeCapture(transactionID: transactionID, store: options.store,
                                 capture: options.capture, log: options.log)
                }
                client.cancel()
                return
            }
            if let decision, decision.action == "pass" {
                var edited = false
                let originalHost = requestHead.value("Host")
                if let newMethod = decision.method,
                   HTTP1HeadParser.isToken(newMethod), newMethod != requestHead.method {
                    requestHead = HTTP1Request(
                        method: newMethod, target: requestHead.target,
                        version: requestHead.version, headers: requestHead.headers,
                        headLength: requestHead.headLength)
                    edited = true
                }
                var editedHeadersHost: String?
                if let newHeaders = decision.headers {
                    let fields = newHeaders.compactMap { header -> HTTP1Field? in
                        guard HTTP1HeadParser.isToken(header.name),
                              Self.isSafeHeaderValue(header.value) else { return nil }
                        return HTTP1Field(name: header.name, value: header.value)
                    }
                    editedHeadersHost = fields.first {
                        $0.name.caseInsensitiveCompare("Host") == .orderedSame
                    }?.value
                    requestHead = HTTP1Request(
                        method: requestHead.method, target: requestHead.target,
                        version: requestHead.version, headers: fields,
                        headLength: requestHead.headLength)
                    edited = true
                }
                if let newURL = decision.url, let parsed = ParsedURL(newURL) {
                    requestHead = requestHead.replacingTarget(parsed.pathAndQuery)
                    // URL 换主机时同步 Host，除非用户在头表单中显式改写了 Host。
                    let userRewroteHost = editedHeadersHost != nil
                        && editedHeadersHost != originalHost
                    if !userRewroteHost {
                        requestHead = requestHead.settingHeader("Host", parsed.authority)
                    }
                    dialHost = parsed.host
                    dialPort = parsed.port
                    finalScheme = parsed.scheme
                    edited = true
                }
                if requestHead.value("Host") == nil {
                    let defaultPort: UInt16 = finalScheme == "https" ? 443 : 80
                    let displayHost = dialHost.contains(":") ? "[\(dialHost)]" : dialHost
                    let authority = dialPort == defaultPort
                        ? displayHost : "\(displayHost):\(dialPort)"
                    requestHead = requestHead.settingHeader("Host", authority)
                }
                if let bodyBase64 = decision.bodyBase64,
                   rewrittenRequestBody != nil,
                   let newBody = Data(base64Encoded: bodyBase64) {
                    rewrittenRequestBody = newBody
                    requestHead = requestHead
                        .settingHeader("Content-Length", "\(newBody.count)")
                        .removingHeader("Transfer-Encoding")
                        .removingHeader("Content-Encoding")
                        .removingHeader("Expect")
                    earlyBody = Data()
                    edited = true
                }
                if edited {
                    options.log("断点编辑已应用（\(rule.id)）：\(requestHead.method) \(dialHost):\(dialPort)\(requestHead.target)")
                    if let transactionID {
                        options.store?.update(transactionID) {
                            $0.notes.append("breakpoint-edited:\(rule.id)")
                            $0.request = HTTPTransaction.Request(
                                method: requestHead.method,
                                scheme: $0.request.scheme,
                                host: dialHost, port: dialPort,
                                path: Self.path(of: requestHead),
                                userAgent: $0.request.userAgent,
                                declaredBodyLength: $0.request.declaredBodyLength)
                        }
                    }
                }
            }
        }

        // URL/请求脚本已应用完。https 引擎改写到 http 目标若继续拨号，会把 TLS
        // 发往明文端口，直接中止并回 502。
        if options.scheme == "https", finalScheme == "http" {
            let reason = "改写后的目标 scheme 为 http，https 引擎拒绝拨号"
            options.log(reason)
            _ = try? await client.send(Data("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".utf8))
            if let transactionID {
                options.store?.update(transactionID) { $0.notes.append(reason) }
                let reqHeaders = requestHead.headers.map { (name: $0.name, value: $0.value) }
                storeHeaders(transactionID: transactionID,
                             store: options.store,
                             headerStore: options.headerStore,
                             request: reqHeaders,
                             response: [])
                options.store?.storePreview(
                    transactionID,
                    requestHeaders: reqHeaders,
                    responseHeaders: [],
                    headerPolicy: options.previewHeaderPolicy
                )
                options.store?.finish(transactionID, response: nil,
                                      bytesUp: 0, bytesDown: 0,
                                      error: reason)
                storeCapture(transactionID: transactionID, store: options.store,
                             capture: options.capture, log: options.log)
            }
            client.cancel()
            return
        }

        // 3. 建上游连接。
        let server: Stream
        do {
            server = try await upstream(dialHost, dialPort, egressOverride)
        } catch {
            options.log("上游连接失败 \(dialHost):\(dialPort)：\(error)")
            _ = try? await client.send(Data("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".utf8))
            if let transactionID {
                let reqHeaders = requestHead.headers.map { (name: $0.name, value: $0.value) }
                storeHeaders(transactionID: transactionID,
                             store: options.store,
                             headerStore: options.headerStore,
                             request: reqHeaders,
                             response: [])
                options.store?.storePreview(
                    transactionID,
                    requestHeaders: reqHeaders,
                    responseHeaders: [],
                    headerPolicy: options.previewHeaderPolicy
                )
                options.store?.finish(transactionID, response: nil,
                                      bytesUp: 0, bytesDown: 0,
                                      error: "上游连接失败：\(error)")
                storeCapture(transactionID: transactionID, store: options.store,
                             capture: options.capture, log: options.log)
            }
            client.cancel()
            return
        }

        // 首期强制单事务：告诉上游请求完就关，避免 keep-alive 下第二个请求
        // 被我们当成「同一条连接的剩余字节」无脑转发。
        let serializedHead = requestHead.serializedWithConnectionClose()
        let requestHeadBytes = UInt64(serializedHead.count)
        let declaredStreamingLength: Int? = {
            if requestHead.value("Transfer-Encoding")?.lowercased().contains("chunked") == true {
                return nil
            }
            return requestHead.value("Content-Length").flatMap(Int.init)
        }()
        // 同包到的多余字节属于下一请求（或超限正文），只按声明长度转发前缀，
        // 计数之外的字节绝不向上游发送。
        let cappedEarlyBody: Data = declaredStreamingLength.map {
            Data(earlyBody.prefix(max(0, $0)))
        } ?? earlyBody
        let earlyBodyBytes = UInt64(cappedEarlyBody.count)
        let requestBytesUp = requestHeadBytes
        if let requestBodyBuffer, !cappedEarlyBody.isEmpty {
            requestBodyBuffer.append(cappedEarlyBody)
        }
        do {
            try await server.send(serializedHead)
            if !cappedEarlyBody.isEmpty {
                try await server.send(cappedEarlyBody)
            }
        } catch {
            options.log("转发请求失败：\(error)")
            if let transactionID {
                options.store?.finish(transactionID, response: nil,
                                      bytesUp: requestBytesUp, bytesDown: 0,
                                      error: "转发请求失败：\(error)")
                storeCapture(transactionID: transactionID, store: options.store,
                             capture: options.capture, log: options.log)
            }
            server.cancel(); client.cancel()
            return
        }

        // 5. 请求体和响应头必须**并发**推进。
        //
        // 大 body 或 `Expect: 100-continue` 时：客户端要等上游的 100 才发 body，
        // 上游要等 body 才回最终响应。先读完响应头再搬 body 会互相卡死
        // （VM 里表现为 POST 300KB 收到 Empty reply）。
        let uploadCounter = ByteCounter()
        let framingErrorBox = FramingErrorBox()
        // WebSocket 升级旁路记录：仅抓包开启时建 tap（抓包关时不保留帧）。
        let isWebSocketRequest = (requestHead.value("Upgrade")?.lowercased().contains("websocket") == true)
            && (requestHead.value("Connection")?.lowercased().contains("upgrade") == true)
        let wsTap: WSFrameTap? = (isWebSocketRequest && options.capture != nil)
            ? WSFrameTap(startedAt: Date(),
                         permessageDeflate: requestHead.value("Sec-WebSocket-Extensions")?
                            .lowercased().contains("permessage-deflate") == true)
            : nil
        // 用 let 快照再进 Task：Swift 6 不允许并发闭包捕获后面还可能被改的 var。
        let finalRequestBody = rewrittenRequestBody
        let pumpDeclaredLength = declaredStreamingLength
        let pumpEarlyCount = cappedEarlyBody.count
        let uploadPump = Task { () -> Void in
            if let finalRequestBody {
                // body 已在建连前读完并替换；不要再读客户端（多余字节属于
                // 下一个请求，本引擎是单事务，直接丢弃）。
                do {
                    try await server.send(finalRequestBody)
                    uploadCounter.addUp(UInt64(finalRequestBody.count))
                    requestBodyBuffer?.append(finalRequestBody)
                } catch {
                    options.log("发送替换后的请求体失败：\(error)")
                }
                await server.closeWrite()
                return
            }
            var remaining: Int? = pumpDeclaredLength.map { max(0, $0 - pumpEarlyCount) }
            var received = pumpEarlyCount
            var stopped = false
            do {
                while !stopped {
                    if !isWebSocketRequest, let remaining, remaining == 0 { break }
                    let want = remaining.map { min(64 * 1024, $0) } ?? 64 * 1024
                    guard let data = try await client.receive(want) else {
                        if let declared = pumpDeclaredLength, received < declared {
                            framingErrorBox.set("请求体提前结束：声明 \(declared) 字节，实际收到 \(received) 字节")
                            server.cancel()
                        }
                        break
                    }
                    if data.isEmpty { continue }
                    var piece = data
                    if let remainingCount = remaining {
                        if data.count > remainingCount {
                            framingErrorBox.set("请求体超过声明长度：声明 \(pumpDeclaredLength ?? 0) 字节")
                            piece = Data(data.prefix(remainingCount))
                        }
                        received += piece.count
                        remaining = remainingCount - piece.count
                    } else {
                        received += data.count
                    }
                    if !piece.isEmpty {
                        try await server.send(piece)
                        uploadCounter.addUp(UInt64(piece.count))
                        requestBodyBuffer?.append(piece)
                        if isWebSocketRequest { wsTap?.feed(.up, piece) }
                    }
                    if framingErrorBox.value != nil {
                        server.cancel()
                        stopped = true
                    }
                }
            } catch {
                options.log("客户端→上游中断：\(error)")
                if let declared = pumpDeclaredLength, received < declared {
                    framingErrorBox.set("请求体中断：声明 \(declared) 字节，实际收到 \(received) 字节")
                }
            }
            if framingErrorBox.value != nil {
                server.cancel()
            } else {
                await server.closeWrite()
            }
        }

        let responseTrailerTap = ResponseTrailerTap()
        let (responseHead, headBytesDown, responseBodyPrefix, bodyHandled)
            = await readAndForwardResponseHead(
            client: client, server: server, rewrites: responseHeaderRules,
            bodyRewrite: responseBodyRule,
            script: options.script,
            isHeadRequest: requestHead.method.uppercased() == "HEAD",
            onFirstByte: {
                if let transactionID { options.store?.markFirstByte(transactionID) }
            },
            onResponseTrailers: { trailers in
                responseTrailerTap.setCallbackTrailers(trailers)
            },
            wsTap: wsTap,
            breakpoints: options.breakpoints,
            breakpointURL: url ?? "",
            breakpointHost: host,
            breakpointTransactionID: transactionID?.uuidString,
            onBreakpointNote: { note in
                if let transactionID {
                    options.store?.update(transactionID) { $0.notes.append(note) }
                }
            },
            log: options.log)

        if responseHead == nil {
            options.log("上游没有响应（连接被关闭或 TLS 未完成）")
        }
        if let responseHead,
           HTTPBodyDecoder.primaryMIME(from: responseHead.contentType) == "text/event-stream",
           let transactionID {
            options.store?.update(transactionID) {
                $0.notes.append("响应为 text/event-stream，未缓冲正文")
            }
        }
        if responseHead?.status == 101 {
            requestBodyBuffer?.stop()
            responseBodyBuffer?.stop()
        } else if let responseBodyBuffer, !responseBodyPrefix.isEmpty {
            responseBodyBuffer.append(responseBodyPrefix)
        }
        // 流式 chunked 响应：把头同包的正文前缀喂给 trailers 旁路（字节已转发给客户端）。
        let responseIsChunked = responseHead?.isChunked == true
        if responseIsChunked, !bodyHandled, !responseBodyPrefix.isEmpty {
            responseTrailerTap.feed(responseBodyPrefix)
        }

        // 6. 上游→客户端。请求方向由 uploadPump 并行推进。
        // 响应体被替换时头+body 已经全部发出（`bodyHandled`），不能再读上游；
        // 否则会把替换后的 body 后面再拼一段原始流。
        let downloadCounter = ByteCounter()
        let isWebSocketUpgrade = (responseHead?.status == 101)
        if !bodyHandled {
            do {
                while let data = try await server.receive(64 * 1024) {
                    try await client.send(data)
                    downloadCounter.addDown(UInt64(data.count))
                    if isWebSocketUpgrade { wsTap?.feed(.down, data) }
                    if !isWebSocketUpgrade {
                        responseBodyBuffer?.append(data)
                        if responseIsChunked {
                            responseTrailerTap.feed(data)
                        }
                    }
                }
            } catch {
                options.log("上游→客户端中断：\(error)")
            }
        }
        await client.closeWrite()
        // 响应已发完，先关客户端让 uploadPump 的 receive 立刻返回，再等它收尾，
        // 这样事务里的请求字节/body 不会漏记（竞态）。
        client.cancel()
        uploadPump.cancel()
        _ = await uploadPump.value
        server.cancel()
        let bytesUp = uploadCounter.totals().up
        let bytesDown = downloadCounter.totals().down

        if let transactionID {
            let snapshot = responseHead.map {
                HTTPTransaction.Response(status: $0.status,
                                         contentType: $0.contentType,
                                         declaredLength: $0.declaredLength,
                                         isChunked: $0.isChunked)
            }
            let reqHeaders = requestHead.headers.map { (name: $0.name, value: $0.value) }
            let respHeaders = (responseHead?.headers ?? []).map { (name: $0.name, value: $0.value) }
            let reqChunked = requestHead.value("Transfer-Encoding")?.lowercased().contains("chunked") == true
            // trailers：旁路解析结果优先；h2 下游可能已先写同批字段，空时沿用事务现有值。
            let extractedTrailers = responseTrailerTap.trailers
            if !extractedTrailers.isEmpty {
                let fields = extractedTrailers.map { HeaderField(name: $0.name, value: $0.value) }
                options.store?.update(transactionID) { $0.responseTrailers = fields }
            }
            // GraphQL：流式路径正文未在转发前缓冲，从预览缓冲兜底提取（落盘过滤前完成）。
            if options.store?.transaction(transactionID)?.graphqlOperation == nil,
               let requestBodyBuffer, requestBodyBuffer.bytesSeen > 0 {
                let decoded = HTTPBodyDecoder.decodePayload(
                    requestBodyBuffer.data,
                    transferEncoding: requestHead.value("Transfer-Encoding"),
                    contentEncoding: requestHead.value("Content-Encoding"),
                    isChunkedHint: reqChunked, maxOutputBytes: Self.bodyRewriteLimit)
                if let operation = HTTPBodyDecoder.graphqlOperation(
                    body: decoded.data, contentType: requestHead.value("Content-Type")) {
                    options.store?.update(transactionID) { $0.graphqlOperation = operation }
                }
            }
            if let wsTap {
                let frames = wsTap.frames
                let messages = wsTap.messages
                if !frames.isEmpty || !messages.isEmpty {
                    options.store?.update(transactionID) {
                        $0.wsFrames = frames
                        $0.wsMessages = messages
                    }
                }
            }
            let txTrailers = options.store?.transaction(transactionID)
            let reqTrailerTuples = (txTrailers?.requestTrailers ?? []).map { (name: $0.name, value: $0.value) }
            let respTrailerTuples = (txTrailers?.responseTrailers ?? []).map { (name: $0.name, value: $0.value) }
            // 先写入内存预览再 finish，避免已完成的事务短暂出现 hasPreview == false 竞态。
            options.store?.storePreview(
                transactionID,
                requestHeaders: reqHeaders,
                responseHeaders: respHeaders,
                requestTrailers: reqTrailerTuples,
                responseTrailers: respTrailerTuples,
                requestBody: (requestBodyBuffer?.bytesSeen ?? 0) > 0 ? requestBodyBuffer?.data : nil,
                requestBodyOriginalSize: requestBodyBuffer?.bytesSeen ?? 0,
                requestContentType: requestHead.value("Content-Type"),
                requestContentEncoding: requestHead.value("Content-Encoding"),
                requestChunked: reqChunked,
                responseBody: (responseBodyBuffer?.bytesSeen ?? 0) > 0 ? responseBodyBuffer?.data : nil,
                responseBodyOriginalSize: responseBodyBuffer?.bytesSeen ?? 0,
                responseContentType: responseHead?.contentType,
                responseContentEncoding: responseHead?.value("Content-Encoding"),
                responseChunked: responseHead?.isChunked ?? false,
                wsFrames: wsTap?.frames ?? [],
                wsMessages: wsTap?.messages ?? [],
                headerPolicy: options.previewHeaderPolicy
            )
            // 已经先转发出去的请求头/提前到的 body、响应头/同包的 body 也算
            // 事务字节；只统计 relay 阶段会把「一个包就传完的响应」记成 0。
            options.store?.finish(transactionID, response: snapshot,
                                  bytesUp: requestBytesUp + earlyBodyBytes + bytesUp,
                                  bytesDown: headBytesDown + bytesDown,
                                  error: framingErrorBox.value)
            storeHeaders(transactionID: transactionID,
                         store: options.store,
                         headerStore: options.headerStore,
                         request: reqHeaders,
                         response: respHeaders,
                         requestTrailers: reqTrailerTuples,
                         responseTrailers: respTrailerTuples)
            storeBodies(transactionID: transactionID,
                        store: options.store,
                        bodyStore: options.bodyStore,
                        request: requestBodyBuffer,
                        response: responseBodyBuffer,
                        requestContentType: requestHead.value("Content-Type"),
                        requestContentEncoding: requestHead.value("Content-Encoding"),
                        responseContentType: responseHead?.contentType,
                        responseContentEncoding: responseHead?.value("Content-Encoding"))
            storeCapture(transactionID: transactionID, store: options.store,
                         capture: options.capture, log: options.log)
        }
    }

    /// 读响应头、应用头改写、按需替换响应体，然后把响应交给客户端。
    ///
    /// 在双向搬运之前做，是为了让「响应状态」先于 body 出现在日志和后续的
    /// 事务记录里；同时避免把头部和 body 切开时丢字节。
    ///
    /// `bodyRewrite` 只在「长度已知、不超过上限、未压缩、非 HEAD/204/304」
    /// 时生效；其它情况原样流式转发。宁可不改写，也不能把半截 body 换掉。
    ///
    /// 返回的 `bodyHandled == true` 表示响应头 + body 已全部发给客户端，
    /// 调用方不要再读上游 body。
    private static func readAndForwardResponseHead(
        client: Stream, server: Stream,
        rewrites: [RewriteRule] = [],
        bodyRewrite: RewriteRule? = nil,
        script: MITMScriptEngine? = nil,
        isHeadRequest: Bool = false,
        onFirstByte: @escaping @Sendable () -> Void,
        onResponseTrailers: (@Sendable ([(name: String, value: String)]) -> Void)? = nil,
        wsTap: WSFrameTap? = nil,
        breakpoints: BreakpointRuleSet? = nil,
        breakpointURL: String = "",
        breakpointHost: String = "",
        breakpointTransactionID: String? = nil,
        onBreakpointNote: (@Sendable (String) -> Void)? = nil,
        log: @escaping @Sendable (String) -> Void)
        async -> (head: HTTP1ResponseHead?, bytesDown: UInt64,
                  bodyPrefix: Data, bodyHandled: Bool) {
        var buffer = Data()
        var firstByteReported = false
        // 已转发给客户端的临时响应字节（1xx），最终返回时要算进 bytesDown。
        var forwardedBytes: UInt64 = 0
        while true {
            if buffer.isEmpty {
                let chunk: Data?
                do {
                    chunk = try await server.receive(16 * 1024)
                } catch {
                    log("读响应头失败：\(error)")
                    return (nil, forwardedBytes, Data(), false)
                }
                guard let chunk else {
                    return (nil, forwardedBytes, Data(), false)
                }
                if !firstByteReported {
                    firstByteReported = true
                    onFirstByte()
                }
                buffer.append(chunk)
            }
            switch HTTP1HeadParser.parseResponseHead(buffer) {
            case .needMore:
                let chunk: Data?
                do {
                    chunk = try await server.receive(16 * 1024)
                } catch {
                    log("读响应头失败：\(error)")
                    return (nil, forwardedBytes, Data(), false)
                }
                guard let chunk else {
                    if !buffer.isEmpty {
                        try? await client.send(buffer)
                        return (nil, forwardedBytes + UInt64(buffer.count), Data(), false)
                    }
                    return (nil, forwardedBytes, Data(), false)
                }
                buffer.append(chunk)
                continue
            case .malformed(let reason):
                log("响应头非法：\(reason)")
                try? await client.send(buffer)
                return (nil, forwardedBytes + UInt64(buffer.count), Data(), false)
            case .response(let head):
                // 1xx 是**临时响应**，不是最终响应（如 100 Continue / 103 Early Hints）。
                // 必须仅切出 head.headLength 字节转发，保留同包紧跟的最终响应头继续解析。
                // 101 例外：Switching Protocols 是最终响应（WebSocket 升级）。
                if head.status >= 100 && head.status < 200 && head.status != 101 {
                    let splitIdx = buffer.index(buffer.startIndex, offsetBy: head.headLength)
                    let interim = Data(buffer[..<splitIdx])
                    buffer = splitIdx < buffer.endIndex ? Data(buffer[splitIdx...]) : Data()
                    do {
                        try await client.send(interim)
                        forwardedBytes += UInt64(interim.count)
                    } catch {
                        log("转发临时响应失败：\(error)")
                        return (nil, forwardedBytes, Data(), false)
                    }
                    continue
                }
                let bodyPrefix: Data = buffer.count > head.headLength
                    ? buffer[buffer.index(buffer.startIndex, offsetBy: head.headLength)...]
                    : Data()
                if head.status == 101, !bodyPrefix.isEmpty {
                    wsTap?.feed(.down, bodyPrefix)
                }

                // 响应头改写：改了头就必须重新编码，不能再转发原始字节。
                var finalHead = head
                var rewritten = false
                for rule in rewrites where rule.enabled {
                    guard let pair = headerPair(from: rule.replace) else {
                        log("响应头规则 \(rule.id) 的 replace 不是 Name: Value，已跳过")
                        continue
                    }
                    finalHead = pair.value.isEmpty
                        ? finalHead.removingHeader(pair.name)
                        : finalHead.settingHeader(pair.name, pair.value)
                    rewritten = true
                }
                let hasRespScript = script?.hasResponseScript == true
                let hasRespBodyRule = (bodyRewrite?.enabled == true)
                let origIsChunked = head.isChunked
                let origDeclaredLen = head.declaredLength
                let origTE = head.value("Transfer-Encoding")
                let origCE = head.value("Content-Encoding")
                let hasExplicitRespCE = !(origCE ?? "").trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                let isScriptableRespCT = Self.isScriptableBodyContentType(head.contentType)
                let scriptRespLimit = hasExplicitRespCE ? Self.bodyRewriteLimit : MITMScriptEngine.maxBodyBytes
                let hasResponseBodySlot = !isHeadRequest && head.status != 204 && head.status != 304 && head.status != 101
                // 交互式断点（响应阶段）：回写客户端前挂起。
                // 定长 ≤4 MiB 响应可编辑完整正文；chunked/超限降级为仅编辑状态码与头。
                if let breakpoints, !breakpointURL.isEmpty, head.status != 101,
                   let bpRule = breakpoints.matchedResponse(url: breakpointURL, host: breakpointHost) {
                    let knownLength = head.declaredLength
                    let fullBodyMode = !origIsChunked && !isHeadRequest
                        && head.status != 204 && head.status != 304
                        && knownLength != nil && knownLength! >= 0
                        && knownLength! <= Self.bodyRewriteLimit
                    var bpWire: Data?
                    var bpDisplayBody: Data?
                    var bpDecodedClean = false
                    var bpConsumedPrefix: Data?
                    if fullBodyMode, let declared = knownLength {
                        let (wire, complete) = await readExactly(
                            server, count: declared, prefix: bodyPrefix,
                            label: "断点响应体", log: log)
                        if complete {
                            bpWire = wire
                            let dec = HTTPBodyDecoder.decodePayload(
                                wire, transferEncoding: origTE, contentEncoding: origCE,
                                maxOutputBytes: Self.bodyRewriteLimit,
                                strictDecompression: true)
                            if dec.decompressionFailed {
                                bpDisplayBody = wire
                            } else {
                                bpDisplayBody = dec.data
                                bpDecodedClean = true
                            }
                        } else {
                            bpConsumedPrefix = wire
                            onBreakpointNote?("breakpoint 响应体读取不完整，降级为仅编辑响应头（\(bpRule.id)）")
                        }
                    } else if origIsChunked || (knownLength ?? 0) > Self.bodyRewriteLimit {
                        onBreakpointNote?("breakpoint 响应体降级为仅编辑响应头（\(bpRule.id)）")
                    }
                    let headersOnly = bpDisplayBody == nil
                    let info = BreakpointPendingInfo(
                        id: breakpointTransactionID ?? UUID().uuidString,
                        kind: "response", ruleID: bpRule.id,
                        url: breakpointURL, method: "",
                        status: finalHead.status,
                        headers: finalHead.headers.map { BreakpointHeader(name: $0.name, value: $0.value) },
                        bodyBase64: bpDisplayBody?.base64EncodedString(),
                        headersOnly: headersOnly,
                        startedAt: Date().timeIntervalSince1970)
                    let (release, decision) = await BreakpointCoordinator.shared.suspend(
                        info: info, timeoutSeconds: bpRule.timeoutSeconds)
                    switch release {
                    case .timeout:
                        onBreakpointNote?("breakpoint 响应超时自动放行（\(bpRule.id)）")
                    case .heartbeat:
                        onBreakpointNote?("breakpoint 响应心跳超时自动放行（\(bpRule.id)）")
                    case .released:
                        onBreakpointNote?("breakpoint 响应隧道停止自动放行（\(bpRule.id)）")
                    case .overLimit:
                        onBreakpointNote?("breakpoint 响应并发超限直接放行（\(bpRule.id)）")
                    case .decided:
                        break
                    }
                    if let decision, decision.action == "abort" {
                        onBreakpointNote?("breakpoint 响应用户中止（\(bpRule.id)）")
                        log("breakpoint 响应中止（\(bpRule.id)）")
                        return (finalHead, forwardedBytes, Data(), true)
                    }
                    var bpEdited = false
                    if let decision, decision.action == "pass" {
                        if let newStatus = decision.status,
                           (100...599).contains(newStatus), newStatus != finalHead.status {
                            finalHead = HTTP1ResponseHead(
                                status: newStatus, version: finalHead.version,
                                headers: finalHead.headers, headLength: finalHead.headLength)
                            rewritten = true
                            bpEdited = true
                        }
                        if let newHeaders = decision.headers {
                            let fields = newHeaders.compactMap { header -> HTTP1Field? in
                                guard HTTP1HeadParser.isToken(header.name),
                                      Self.isSafeHeaderValue(header.value) else { return nil }
                                return HTTP1Field(name: header.name, value: header.value)
                            }
                            finalHead = HTTP1ResponseHead(
                                status: finalHead.status, version: finalHead.version,
                                headers: fields, headLength: finalHead.headLength)
                            rewritten = true
                            bpEdited = true
                        }
                        if decision.bodyBase64 != nil, bpDisplayBody != nil,
                           decision.bodyBase64.flatMap({ Data(base64Encoded: $0) }) != nil {
                            bpEdited = true
                        }
                        if bpEdited {
                            onBreakpointNote?("breakpoint-response-edited:\(bpRule.id)")
                        }
                    }
                    if let wire = bpWire, let displayBody = bpDisplayBody {
                        let editedBody: Data? = decision?.bodyBase64.flatMap { Data(base64Encoded: $0) }
                        let bodyToSend = editedBody ?? displayBody
                        var sendHead = finalHead
                        if editedBody != nil || bpDecodedClean {
                            if bpDecodedClean || editedBody != nil {
                                sendHead = sendHead
                                    .removingHeader("Content-Encoding")
                                    .removingHeader("Transfer-Encoding")
                            }
                        }
                        sendHead = sendHead.settingHeader("Content-Length", "\(bodyToSend.count)")
                        let headData = sendHead.serialized()
                        do {
                            try await client.send(headData + bodyToSend)
                        } catch {
                            log("发送断点响应失败：\(error)")
                        }
                        // bodyHandled 为真时外层不再读上游；正文经返回的 bodyPrefix
                        // 回填预览/落盘缓冲，否则响应正文在记录里全空。
                        return (sendHead, forwardedBytes + UInt64(headData.count + bodyToSend.count), bodyToSend, true)
                    }
                    if let consumed = bpConsumedPrefix {
                        let headData = finalHead.serialized()
                        do {
                            try await client.send(headData + consumed)
                        } catch {
                            log("发送降级断点响应头失败：\(error)")
                            return (finalHead, forwardedBytes, Data(), true)
                        }
                        return (finalHead, forwardedBytes + UInt64(headData.count + consumed.count), consumed, false)
                    }
                    // headersOnly 且未消费正文：继续下方原有流程（finalHead 已就地编辑）。
                }
                let isEventStream = HTTPBodyDecoder.primaryMIME(from: head.contentType) == "text/event-stream"
                if isEventStream, hasRespBodyRule || hasRespScript {
                    log("响应为 text/event-stream，不缓冲正文，流式透传")
                }
                let canBufferResponse: Bool = {
                    guard hasResponseBodySlot, !isEventStream else { return false }
                    if hasRespBodyRule {
                        return origIsChunked || (origDeclaredLen != nil && origDeclaredLen! >= 0 && origDeclaredLen! <= Self.bodyRewriteLimit)
                    }
                    guard hasRespScript, isScriptableRespCT else { return false }
                    return origIsChunked || (origDeclaredLen != nil && origDeclaredLen! >= 0 && origDeclaredLen! <= scriptRespLimit)
                }()

                if canBufferResponse {
                    let wireBody: Data
                    let complete: Bool
                    let bodyFullyDone: Bool
                    if origIsChunked {
                        let readLimit = hasRespBodyRule ? Self.bodyRewriteLimit : scriptRespLimit
                        let (wire, chunkOutcome) = await readChunked(
                            server, prefix: bodyPrefix, limit: readLimit,
                            label: "响应体", log: log)
                        wireBody = wire
                        complete = (chunkOutcome == .complete)
                        // malformed / exceeded 时流尚未 EOF，不能把 bodyHandled 标 true 截断剩余字节
                        bodyFullyDone = (chunkOutcome == .complete || chunkOutcome == .eof)
                    } else {
                        let declared = origDeclaredLen ?? 0
                        let (readData, ok) = await readExactly(
                            server, count: declared, prefix: bodyPrefix,
                            label: "响应体", log: log)
                        wireBody = readData
                        complete = ok
                        bodyFullyDone = true
                    }

                    if complete {
                        // 完整缓冲的 chunked wire 里含终止块 trailers，解析一次交给调用方落事务。
                        if origIsChunked {
                            onResponseTrailers?(HTTPBodyDecoder.chunkedTrailers(in: wireBody))
                        }
                        var workingBody = Data()
                        var bodyModified = false
                        var decodeOK = false
                        if hasRespBodyRule && !hasRespScript,
                           let rule = bodyRewrite, rule.enabled,
                           let payload = loadLocalPayload(rule.replace, log: log) {
                            workingBody = payload.body
                            bodyModified = true
                            log("响应体已替换（\(rule.id)）：wire=\(wireBody.count)B → \(payload.body.count)B")
                        } else {
                            let decoded = HTTPBodyDecoder.decodePayload(
                                wireBody, transferEncoding: origTE, contentEncoding: origCE,
                                isChunkedHint: origIsChunked, maxOutputBytes: Self.bodyRewriteLimit,
                                strictDecompression: true)
                            workingBody = decoded.data
                            decodeOK = !decoded.decompressionFailed && !decoded.decompressionIncomplete
                                && !decoded.sizeLimitExceeded
                                && (!decoded.wasChunked || decoded.chunkedComplete)

                            if decodeOK, let rule = bodyRewrite, rule.enabled,
                               let payload = loadLocalPayload(rule.replace, log: log) {
                                let oldCount = workingBody.count
                                workingBody = payload.body
                                bodyModified = true
                                log("响应体已替换（\(rule.id)）：\(oldCount)B → \(payload.body.count)B")
                            }
                        }

                        var respScriptApplied = false
                        if let script, script.hasResponseScript {
                            var headers: [String: String] = [:]
                            for field in finalHead.headers { headers[field.name] = field.value }
                            let inputBodyText: String? = decodeOK
                                ? MITMScriptEngine.scriptableTextBody(from: workingBody, contentType: finalHead.contentType)
                                : nil
                            if let updated = await script.processResponseAsync(.init(
                                status: finalHead.status, headers: headers, body: inputBodyText)) {
                                respScriptApplied = true
                                let merged = Self.sanitizeScriptHeaders(
                                    original: finalHead.headers, sent: headers, returned: updated.headers)
                                finalHead = HTTP1ResponseHead(
                                    status: updated.status, version: finalHead.version,
                                    headers: merged,
                                    headLength: finalHead.headLength)
                                rewritten = true
                                log("MITM 脚本改写响应：status=\(updated.status)")
                                if let newBodyText = updated.body, newBodyText != inputBodyText {
                                    workingBody = Data(newBodyText.utf8)
                                    bodyModified = true
                                    log("MITM 脚本改写响应正文：\(workingBody.count)B")
                                }
                            }
                        }

                        if bodyModified {
                            let newHead = finalHead
                                .settingHeader("Content-Length", "\(workingBody.count)")
                                .removingHeader("Transfer-Encoding")
                                .removingHeader("Content-Encoding")
                                .removingHeader("ETag")
                                .removingHeader("Content-MD5")
                                .removingHeader("Accept-Ranges")
                            let headData = newHead.serialized()
                            do {
                                try await client.send(headData)
                                if !workingBody.isEmpty { try await client.send(workingBody) }
                                return (newHead,
                                        forwardedBytes + UInt64(headData.count + workingBody.count),
                                        workingBody, true)
                            } catch {
                                log("转发改写后的响应失败：\(error)")
                                return (newHead, 0, Data(), true)
                            }
                        }

                        // 未改动正文（例如脚本仅改头或原样放行）：已完整读完响应体，原样转发并标记 bodyHandled=true。
                        if respScriptApplied {
                            finalHead = Self.restoringResponseFraming(
                                finalHead, chunked: origIsChunked,
                                declared: origDeclaredLen, bufferedCount: wireBody.count)
                        }
                        let headData = finalHead.serialized()
                        do {
                            try await client.send(headData)
                            if !wireBody.isEmpty { try await client.send(wireBody) }
                            return (finalHead,
                                    forwardedBytes + UInt64(headData.count + wireBody.count),
                                    wireBody, true)
                        } catch {
                            log("转发响应失败：\(error)")
                            return (finalHead, 0, Data(), true)
                        }
                    } else {
                        // 超出上限或流提前结束：脚本仅作用于响应头，剩余字节继续流式透传。
                        var respScriptApplied = false
                        if let script, script.hasResponseScript {
                            var headers: [String: String] = [:]
                            for field in finalHead.headers { headers[field.name] = field.value }
                            if let updated = await script.processResponseAsync(.init(
                                status: finalHead.status, headers: headers)) {
                                respScriptApplied = true
                                let merged = Self.sanitizeScriptHeaders(
                                    original: finalHead.headers, sent: headers, returned: updated.headers)
                                finalHead = HTTP1ResponseHead(
                                    status: updated.status, version: finalHead.version,
                                    headers: merged,
                                    headLength: finalHead.headLength)
                                rewritten = true
                                log("MITM 脚本改写响应（正文超限仅改头）：status=\(updated.status)")
                            }
                        }
                        if respScriptApplied {
                            finalHead = Self.restoringResponseFraming(
                                finalHead, chunked: origIsChunked,
                                declared: origDeclaredLen, bufferedCount: nil)
                        }
                        let headData = finalHead.serialized()
                        do {
                            try await client.send(headData)
                            if !wireBody.isEmpty { try await client.send(wireBody) }
                            return (finalHead,
                                    forwardedBytes + UInt64(headData.count + wireBody.count),
                                    wireBody, bodyFullyDone)
                        } catch {
                            log("转发响应失败：\(error)")
                            return (finalHead, 0, Data(), bodyFullyDone)
                        }
                    }
                }

                var respScriptApplied = false
                if let script, script.hasResponseScript {
                    var headers: [String: String] = [:]
                    for field in finalHead.headers { headers[field.name] = field.value }
                    if let updated = await script.processResponseAsync(.init(
                        status: finalHead.status, headers: headers)) {
                        respScriptApplied = true
                        let merged = Self.sanitizeScriptHeaders(
                            original: finalHead.headers, sent: headers, returned: updated.headers)
                        finalHead = HTTP1ResponseHead(
                            status: updated.status, version: finalHead.version,
                            headers: merged,
                            headLength: finalHead.headLength)
                        rewritten = true
                        log("MITM 脚本改写响应：status=\(updated.status)")
                    }
                }
                if respScriptApplied {
                    finalHead = Self.restoringResponseFraming(
                        finalHead, chunked: origIsChunked,
                        declared: origDeclaredLen, bufferedCount: nil)
                }
                let type = finalHead.contentType ?? "-"
                let length = finalHead.declaredLength.map(String.init)
                    ?? (finalHead.isChunked ? "chunked" : "-")
                log("响应 \(finalHead.status) type=\(type) len=\(length)"
                    + (rewritten ? "（头已改写）" : ""))

                do {
                    if rewritten {
                        let headData = finalHead.serialized()
                        try await client.send(headData)
                        if !bodyPrefix.isEmpty { try await client.send(bodyPrefix) }
                        return (finalHead,
                                forwardedBytes + UInt64(headData.count + bodyPrefix.count),
                                bodyPrefix, false)
                    }
                    try await client.send(buffer)
                    return (finalHead, forwardedBytes + UInt64(buffer.count),
                            bodyPrefix, false)
                } catch {
                    log("转发响应头失败：\(error)")
                    return (finalHead, 0, Data(), false)
                }
            }
        }
    }

    /// 响应/请求的缓冲上限（4 MiB）。超过就继续流式转发，不改写，避免慢 peer 把内存堆在中间。
    static let bodyRewriteLimit = 4 * 1024 * 1024
    private static let http100Continue = Data("HTTP/1.1 100 Continue\r\n\r\n".utf8)

    /// 从流读满 `count` 字节（`prefix` 是头部同包读到的部分）。
    /// 失败/提前 EOF 返回已读部分与 `complete=false`。
    private static func readExactly(_ stream: Stream, count: Int, prefix: Data,
                                    label: String,
                                    log: @escaping @Sendable (String) -> Void)
        async -> (Data, Bool) {
        var body = prefix
        if body.count > count { body = Data(body.prefix(count)) }
        while body.count < count {
            do {
                guard let chunk = try await stream.receive(
                    min(64 * 1024, count - body.count)) else {
                    return (body, false)
                }
                body.append(chunk)
            } catch {
                log("读\(label)失败：\(error)")
                return (body, false)
            }
        }
        return (body, true)
    }

    private enum ChunkedReadOutcome {
        case complete
        case exceeded
        case eof
        case malformed
    }

    /// 增量式读取完整 HTTP/1.1 chunked 编码正文（至终止块 `0\r\n...\r\n`），O(N) 线性时间，带 `limit` 字节上限保护。
    private static func readChunked(_ stream: Stream, prefix: Data, limit: Int,
                                    label: String,
                                    log: @escaping @Sendable (String) -> Void)
        async -> (wire: Data, outcome: ChunkedReadOutcome) {
        var wire = prefix
        var parser = HTTPBodyDecoder.ChunkedStreamParser()
        switch parser.feed(prefix) {
        case .complete:
            return (wire, .complete)
        case .malformed:
            return (wire, .malformed)
        case .needMore:
            break
        }
        while true {
            if wire.count >= limit {
                return (wire, .exceeded)
            }
            do {
                guard let chunk = try await stream.receive(min(64 * 1024, limit - wire.count)) else {
                    return (wire, .eof)
                }
                if chunk.isEmpty { continue }
                wire.append(chunk)
                switch parser.feed(chunk) {
                case .complete:
                    return (wire, .complete)
                case .malformed:
                    return (wire, .malformed)
                case .needMore:
                    continue
                }
            } catch {
                log("读 chunked \(label)失败：\(error)")
                return (wire, .eof)
            }
        }
    }

    private static func isSafeHeaderValue(_ value: String) -> Bool {
        for b in value.utf8 {
            if b == 0x0D || b == 0x0A || b == 0x00 { return false }
        }
        return true
    }

    private static func isScriptableBodyContentType(_ contentType: String?) -> Bool {
        guard let mime = HTTPBodyDecoder.primaryMIME(from: contentType) else { return true }
        if mime == "text/event-stream" || mime == "multipart/x-mixed-replace" { return false }
        if mime.hasPrefix("text/") { return true }
        let tokens = ["json", "xml", "javascript", "ecmascript", "x-www-form-urlencoded", "graphql", "yaml", "csv"]
        return tokens.contains { mime.contains($0) }
    }

    /// 脚本头合并剥掉了 Content-Length 与 Transfer-Encoding；正文未改且走已缓冲
    /// 路径时按实际 wire 长度重算 CL，流式路径恢复原分帧头（原始字节仍按原分帧到达）。
    private static func restoringResponseFraming(
        _ head: HTTP1ResponseHead, chunked: Bool, declared: Int?, bufferedCount: Int?
    ) -> HTTP1ResponseHead {
        if chunked {
            return head.settingHeader("Transfer-Encoding", "chunked")
        }
        if let bufferedCount {
            return head.settingHeader("Content-Length", "\(bufferedCount)")
        }
        if let declared {
            return head.settingHeader("Content-Length", "\(declared)")
        }
        return head
    }

    /// 合并 QuickJS 返回的头字典，保留未改动的多值头（如多条 Set-Cookie）并拦截 CRLF 注入。
    private static func sanitizeScriptHeaders(
        original: [HTTP1Field],
        sent: [String: String],
        returned: [String: String]
    ) -> [HTTP1Field] {
        var sentLower: [String: String] = [:]
        sentLower.reserveCapacity(sent.count)
        for (k, v) in sent { sentLower[k.lowercased()] = v }

        var retLower: [String: (name: String, value: String)] = [:]
        retLower.reserveCapacity(returned.count)
        for (k, v) in returned {
            guard HTTP1HeadParser.isToken(k), isSafeHeaderValue(v) else { continue }
            let lower = k.lowercased()
            // 分帧头由引擎按采纳的正文重新决定，脚本无权设定。
            if lower == "content-length" || lower == "transfer-encoding" { continue }
            retLower[lower] = (k, v)
        }

        var out: [HTTP1Field] = []
        out.reserveCapacity(max(original.count, retLower.count))
        var handledKeys = Set<String>()

        for field in original {
            let lower = field.name.lowercased()
            if lower == "content-length" || lower == "transfer-encoding" { continue }
            guard let ret = retLower[lower] else { continue }
            if let sentVal = sentLower[lower], ret.value == sentVal {
                out.append(field)
                handledKeys.insert(lower)
            } else if !handledKeys.contains(lower) {
                out.append(HTTP1Field(name: ret.name, value: ret.value))
                handledKeys.insert(lower)
            }
        }
        for (lower, pair) in retLower where !handledKeys.contains(lower) {
            out.append(HTTP1Field(name: pair.name, value: pair.value))
        }
        return out
    }


    // MARK: - 改写

    struct RewriteOutcome {
        var request: HTTP1Request
        var dialHost: String
        var dialPort: UInt16
        var responseHeaders: [RewriteRule]
        /// 请求体替换规则（命中时第一条生效）；nil 表示不改写请求 body。
        var requestBody: RewriteRule?
        /// 响应体替换规则（命中时第一条生效）；nil 表示不改写响应 body。
        var responseBody: RewriteRule?
        var notes: [String]
        /// URL 改写后的 path（含 query）；nil 表示没有改写。
        var rewrittenPath: String?
        /// URL 改写后的最终 scheme；nil 表示没有 URL 改写。
        var finalScheme: String? = nil
        var mapLocal: (status: Int, body: Data, contentType: String, headers: [(name: String, value: String)], rule: String)?
        /// Map Remote 命中：已按模板展开的远程 URL，状态码/头覆盖取自规则。
        var mapRemote: (url: String, statusCode: Int?, headers: [(name: String, value: String)], rule: String)?
    }

    /// 按固定阶段应用改写：Map Local → URL → 请求头。
    ///
    /// Map Local 命中就返回，不再请求上游；URL 改写会改变拨号目标，必须在建连
    /// 之前；响应头规则只收集，等响应到达时再应用。
    static func applyRewrites(rewrites: RewriteRuleSet, url: String,
                              head: HTTP1Request, host: String, port: UInt16,
                              log: @escaping @Sendable (String) -> Void) -> RewriteOutcome {
        var outcome = RewriteOutcome(request: head, dialHost: host, dialPort: port,
                                     responseHeaders: [], requestBody: nil,
                                     responseBody: nil, notes: [], mapLocal: nil,
                                     mapRemote: nil)
        let matched = rewrites.matched(url: url, host: host)

        // 1. Map Local
        for rule in matched where rule.kind == .mapLocal {
            guard let payload = loadLocalPayload(rule.replace, log: log) else {
                log("Map Local 规则 \(rule.id) 读取失败：\(rule.replace)")
                continue
            }
            let customHeaders = rule.responseHeaders.compactMap { headerPair(from: $0) }
            outcome.mapLocal = (status: rule.statusCode ?? 200, body: payload.body,
                                contentType: payload.contentType,
                                headers: customHeaders, rule: rule.id)
            outcome.notes.append("map-local:\(rule.id)")
            return outcome
        }

        // 1b. Map Remote：与 Map Local 同级，命中即不再请求原上游。
        for rule in matched where rule.kind == .mapRemote {
            guard let resolved = rewrites.replacing(rule, in: url),
                  ParsedURL(resolved) != nil else {
                log("Map Remote 规则 \(rule.id) 未产生合法远程 URL（\(rule.replace)），已跳过")
                continue
            }
            let customHeaders = rule.responseHeaders.compactMap { headerPair(from: $0) }
            outcome.mapRemote = (url: resolved, statusCode: rule.statusCode,
                                 headers: customHeaders, rule: rule.id)
            outcome.notes.append("map-remote:\(rule.id)")
            return outcome
        }

        // 2. URL 改写（可能多条依次生效）
        var currentURL = url
        for rule in matched where rule.kind == .url {
            guard let replaced = rewrites.replacing(rule, in: currentURL),
                  let parsed = ParsedURL(replaced) else {
                log("URL 改写规则 \(rule.id) 未产生合法 URL，已跳过")
                continue
            }
            currentURL = replaced
            outcome.request = outcome.request
                .replacingTarget(parsed.pathAndQuery)
                .settingHeader("Host", parsed.authority)
            outcome.dialHost = parsed.host
            outcome.dialPort = parsed.port
            outcome.finalScheme = parsed.scheme
            outcome.rewrittenPath = parsed.pathAndQuery
            outcome.notes.append("url-rewrite:\(rule.id)")
        }

        // 3. 请求头改写
        var touchedHost = false
        for rule in matched where rule.kind == .requestHeader {
            guard let pair = headerPair(from: rule.replace) else {
                log("请求头规则 \(rule.id) 的 replace 不是 Name: Value，已跳过")
                continue
            }
            // 值为空表示删除该头（`X-Tracking:`）。这比造一个
            // `delete-header` 类型少一层配置，且与 Surge 的 header 语法
            // 自然对应。
            outcome.request = pair.value.isEmpty
                ? outcome.request.removingHeader(pair.name)
                : outcome.request.settingHeader(pair.name, pair.value)
            if HTTP1HeadParser.asciiCaseInsensitiveEquals(pair.name, "host") {
                touchedHost = true
            }
            outcome.notes.append("header-rewrite:\(rule.id)")
        }
        if touchedHost {
            // Host 被增删后拨号目标以改写后的头列表（删除时以改写后的 URL）为准。
            if let hostValue = outcome.request.value("Host")?
                .trimmingCharacters(in: .whitespaces), !hostValue.isEmpty {
                let (hostName, hostPort) = MITMHostList.splitPort(hostValue)
                outcome.dialHost = MITMHostList.normalize(hostName)
                outcome.dialPort = hostPort ?? ParsedURL(currentURL)?.port ?? port
            } else if let rewrittenURL = ParsedURL(currentURL) {
                outcome.dialHost = rewrittenURL.host
                outcome.dialPort = rewrittenURL.port
            }
        }

        outcome.responseHeaders = matched.filter { $0.kind == .responseHeader }
        outcome.requestBody = matched.first { $0.kind == .requestBody && $0.enabled }
        outcome.responseBody = matched.first { $0.kind == .responseBody && $0.enabled }
        return outcome
    }

    /// `Name: Value` → 字段对。响应/请求头改写共用同一套语法；
    /// Value 为空（`Name:`）表示删除该头。
    static func headerPair(from text: String) -> (name: String, value: String)? {
        guard let colon = text.firstIndex(of: ":") else { return nil }
        let name = String(text[..<colon]).trimmingCharacters(in: .whitespaces)
        let value = String(text[text.index(after: colon)...])
            .trimmingCharacters(in: .whitespaces)
        guard HTTP1HeadParser.isToken(name) else { return nil }
        for byte in value.utf8 where byte < 0x20 && byte != 0x09 { return nil }
        return (name, value)
    }

    /// Map Remote 远程内容上限（缓冲后整体回给客户端；超出回 502）。
    static let mapRemoteBodyLimit = 16 * 1024 * 1024

    /// 拉取远程 URL 并解析完整响应（头 + 解码后的正文）。
    ///
    /// 走 `upstream` 工厂直拨（明文经 `plainUpstream`），不经 MITM 拦截层、
    /// 也不再进入引擎，不存在递归命中 Map Remote 的路径；目标与原请求
    /// 完全相同时直接失败，避免以原请求内容充当伪造响应自环。
    /// 失败返回 nil，调用方回 502 并记 notes。远程响应原样透传重定向等状态码。
    private static func fetchMapRemote(url urlString: String, requestURL: String,
                                       userAgent: String?,
                                       upstream: UpstreamFactory,
                                       plainUpstream: UpstreamFactory?,
                                       log: @escaping @Sendable (String) -> Void) async
        -> (status: Int, headers: [(name: String, value: String)], body: Data)? {
        if let fetched = await fetchMapRemoteOnce(url: urlString, requestURL: requestURL,
                                                  userAgent: userAgent, upstream: upstream,
                                                  plainUpstream: plainUpstream,
                                                  egressOverride: nil, log: log) {
            return fetched
        }
        // 远程目标指向本机回环/内网地址时经代理出口不可达，直连重试一次。
        log("Map Remote 经连接出口获取失败，直连重试：\(urlString)")
        return await fetchMapRemoteOnce(url: urlString, requestURL: requestURL,
                                        userAgent: userAgent, upstream: upstream,
                                        plainUpstream: plainUpstream,
                                        egressOverride: "DIRECT", log: log)
    }

    private static func fetchMapRemoteOnce(url urlString: String, requestURL: String,
                                           userAgent: String?,
                                           upstream: UpstreamFactory,
                                           plainUpstream: UpstreamFactory?,
                                           egressOverride: String?,
                                           log: @escaping @Sendable (String) -> Void) async
        -> (status: Int, headers: [(name: String, value: String)], body: Data)? {
        guard let parsed = ParsedURL(urlString) else {
            log("Map Remote 目标不是合法 http(s) URL：\(urlString)")
            return nil
        }
        if let original = ParsedURL(requestURL),
           original.host == parsed.host, original.port == parsed.port,
           original.pathAndQuery == parsed.pathAndQuery {
            log("Map Remote 目标与原请求相同，已跳过以防自环：\(urlString)")
            return nil
        }
        let stream: Stream
        do {
            if parsed.scheme == "https" {
                stream = try await upstream(parsed.host, parsed.port, egressOverride)
            } else if let plainUpstream {
                stream = try await plainUpstream(parsed.host, parsed.port, egressOverride)
            } else {
                stream = try await upstream(parsed.host, parsed.port, egressOverride)
            }
        } catch {
            log("Map Remote 拨号失败 \(parsed.authority)：\(error)")
            return nil
        }
        defer { stream.cancel() }
        let requestText = [
            "GET \(parsed.pathAndQuery) HTTP/1.1",
            "Host: \(parsed.authority)",
            "User-Agent: \(userAgent ?? "Flame MapRemote")",
            "Accept: */*",
            "Connection: close",
            "",
            "",
        ].joined(separator: "\r\n")
        do {
            try await stream.send(Data(requestText.utf8))
        } catch {
            log("Map Remote 发送请求失败：\(error)")
            return nil
        }
        var buffer = Data()
        var remoteHead: HTTP1ResponseHead?
        while remoteHead == nil {
            switch HTTP1HeadParser.parseResponseHead(buffer) {
            case .needMore:
                do {
                    guard let chunk = try await stream.receive(16 * 1024), !chunk.isEmpty else {
                        log("Map Remote 远程响应头未完整到达")
                        return nil
                    }
                    buffer.append(chunk)
                    if buffer.count > 64 * 1024 {
                        log("Map Remote 响应头过大")
                        return nil
                    }
                } catch {
                    log("Map Remote 读取响应头失败：\(error)")
                    return nil
                }
            case .malformed(let reason):
                log("Map Remote 响应头非法：\(reason)")
                return nil
            case .response(let head):
                if (100..<200).contains(head.status), head.status != 101 {
                    buffer.removeFirst(head.headLength)
                    continue
                }
                remoteHead = head
            }
        }
        guard let head = remoteHead else { return nil }
        let bodyPrefix = buffer.count > head.headLength
            ? Data(buffer[buffer.index(buffer.startIndex, offsetBy: head.headLength)...])
            : Data()
        let transferEncoding = head.value("Transfer-Encoding")
        let contentEncoding = head.value("Content-Encoding")
        let isChunked = transferEncoding?.lowercased().contains("chunked") == true
        let body: Data
        if head.status == 204 || head.status == 304 {
            body = Data()
        } else if isChunked {
            let (wire, chunkOutcome) = await readChunked(
                stream, prefix: bodyPrefix, limit: Self.mapRemoteBodyLimit,
                label: "Map Remote 响应体", log: log)
            guard chunkOutcome == .complete else {
                log("Map Remote chunked 响应体不完整或超限")
                return nil
            }
            let decoded = HTTPBodyDecoder.decodePayload(
                wire, transferEncoding: transferEncoding, contentEncoding: contentEncoding,
                isChunkedHint: true, maxOutputBytes: Self.mapRemoteBodyLimit,
                strictDecompression: true)
            guard !decoded.decompressionFailed, !decoded.decompressionIncomplete,
                  !decoded.sizeLimitExceeded, decoded.chunkedComplete else {
                log("Map Remote 响应体解码失败")
                return nil
            }
            body = decoded.data
        } else if let declared = head.value("Content-Length").flatMap(Int.init) {
            guard declared >= 0, declared <= Self.mapRemoteBodyLimit else {
                log("Map Remote 响应体超限（\(declared) 字节）")
                return nil
            }
            let (wire, complete) = await readExactly(
                stream, count: declared, prefix: bodyPrefix,
                label: "Map Remote 响应体", log: log)
            guard complete else {
                log("Map Remote 响应体不完整")
                return nil
            }
            let decoded = HTTPBodyDecoder.decodePayload(
                wire, transferEncoding: transferEncoding, contentEncoding: contentEncoding,
                isChunkedHint: false, maxOutputBytes: Self.mapRemoteBodyLimit,
                strictDecompression: true)
            guard !decoded.decompressionFailed, !decoded.decompressionIncomplete,
                  !decoded.sizeLimitExceeded else {
                log("Map Remote 响应体解码失败")
                return nil
            }
            body = decoded.data
        } else {
            var wire = bodyPrefix
            while true {
                do {
                    guard let chunk = try await stream.receive(64 * 1024), !chunk.isEmpty else { break }
                    wire.append(chunk)
                    if wire.count > Self.mapRemoteBodyLimit {
                        log("Map Remote 响应体超限")
                        return nil
                    }
                } catch {
                    log("Map Remote 读取响应体失败：\(error)")
                    return nil
                }
            }
            let decoded = HTTPBodyDecoder.decodePayload(
                wire, transferEncoding: transferEncoding, contentEncoding: contentEncoding,
                isChunkedHint: false, maxOutputBytes: Self.mapRemoteBodyLimit,
                strictDecompression: true)
            guard !decoded.decompressionFailed, !decoded.decompressionIncomplete,
                  !decoded.sizeLimitExceeded else {
                log("Map Remote 响应体解码失败")
                return nil
            }
            body = decoded.data
        }
        let stripped: Set<String> = ["content-length", "connection", "transfer-encoding", "content-encoding"]
        let headers = head.headers.compactMap { field -> (name: String, value: String)? in
            stripped.contains(field.name.lowercased()) ? nil : (field.name, field.value)
        }
        return (head.status, headers, body)
    }

    /// Map Local 的内容：支持 `tinygif:`、`base64:`、`inline:` 与 `file:` / 本地路径。
    static func loadLocalPayload(_ spec: String,
                                 log: @escaping @Sendable (String) -> Void)
        -> (body: Data, contentType: String)? {
        if spec.hasPrefix("tinygif:") {
            return (RejectResponder.tinyGIFBytes, "image/gif")
        }
        if spec.hasPrefix("base64:") {
            let b64 = String(spec.dropFirst("base64:".count))
                .components(separatedBy: .whitespacesAndNewlines)
                .joined()
            guard let data = Data(base64Encoded: b64) else { return nil }
            return (data, "application/octet-stream")
        }
        if spec.hasPrefix("inline:") {
            let text = String(spec.dropFirst("inline:".count))
            let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
            let ct = (trimmed.hasPrefix("{") || trimmed.hasPrefix("["))
                ? "application/json; charset=utf-8"
                : "text/plain; charset=utf-8"
            return (Data(text.utf8), ct)
        }
        let path = spec.hasPrefix("file:") ? String(spec.dropFirst(5)) : spec
        guard let data = try? Data(contentsOf: URL(fileURLWithPath: path)) else {
            return nil
        }
        return (data, contentType(for: path))
    }

    static func contentType(for path: String) -> String {
        switch (path as NSString).pathExtension.lowercased() {
        case "html", "htm": return "text/html; charset=utf-8"
        case "json": return "application/json"
        case "js": return "application/javascript"
        case "css": return "text/css"
        case "txt": return "text/plain; charset=utf-8"
        case "png": return "image/png"
        case "jpg", "jpeg": return "image/jpeg"
        case "svg": return "image/svg+xml"
        default: return "application/octet-stream"
        }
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
                                     response: [(name: String, value: String)],
                                     requestTrailers: [(name: String, value: String)] = [],
                                     responseTrailers: [(name: String, value: String)] = []) {
        guard let headerStore, headerStore.isEnabled, let store else { return }
        guard let ref = headerStore.store(request: request, response: response,
                                          requestTrailers: requestTrailers,
                                          responseTrailers: responseTrailers) else {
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
        private var stopped = false

        init(limit: Int) {
            self.limit = max(1, limit)
        }

        func stop() {
            lock.lock()
            stopped = true
            lock.unlock()
        }

        func append(_ data: Data) {
            lock.lock(); defer { lock.unlock() }
            guard !stopped else { return }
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

    /// 响应 chunked 字节的旁路解析：字节原样转发，只额外收集终止块后的 trailers。
    /// 缓冲路径由 `readAndForwardResponseHead` 回调整段 wire 的解析结果，优先于旁路增量解析。
    private final class ResponseTrailerTap: @unchecked Sendable {
        private let lock = NSLock()
        private var parser = HTTPBodyDecoder.ChunkedStreamParser()
        private var completed = false
        private var callbackTrailers: [(name: String, value: String)]?

        func feed(_ data: Data) {
            guard !data.isEmpty else { return }
            lock.lock(); defer { lock.unlock() }
            if parser.feed(data) == .complete { completed = true }
        }

        func setCallbackTrailers(_ trailers: [(name: String, value: String)]) {
            lock.lock(); defer { lock.unlock() }
            callbackTrailers = trailers
        }

        var trailers: [(name: String, value: String)] {
            lock.lock(); defer { lock.unlock() }
            if let callbackTrailers { return callbackTrailers }
            return completed ? parser.trailers : []
        }
    }

    /// 上传泵与主流程之间的分帧错误传递。只记第一条错误。
    private final class FramingErrorBox: @unchecked Sendable {
        private let lock = NSLock()
        private var message: String?
        func set(_ text: String) {
            lock.lock(); defer { lock.unlock() }
            if message == nil { message = text }
        }
        var value: String? {
            lock.lock(); defer { lock.unlock() }
            return message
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

/// 绝对 URL 的最小解析：`scheme://[userinfo@]host[:port]/path?query`。
///
/// 只服务于改写：拿到 scheme/host/port/path 四件事就够。fragment 直接忽略
/// （HTTP 请求里本来也不带）。
struct ParsedURL: Equatable {
    let scheme: String
    let host: String
    let port: UInt16
    /// 以 `/` 开头，含 query。
    let pathAndQuery: String

    /// authority 的规范形态：默认端口省略，IPv6 带方括号。
    var authority: String {
        let defaultPort: UInt16 = scheme == "https" ? 443 : 80
        let displayHost = host.contains(":") ? "[\(host)]" : host
        return port == defaultPort ? displayHost : "\(displayHost):\(port)"
    }

    init?(_ url: String) {
        guard let schemeRange = url.range(of: "://") else { return nil }
        let scheme = String(url[url.startIndex..<schemeRange.lowerBound]).lowercased()
        guard scheme == "http" || scheme == "https" else { return nil }
        let rest = url[schemeRange.upperBound...]
        let authorityEnd = rest.firstIndex(of: "/") ?? rest.endIndex
        var authority = String(rest[rest.startIndex..<authorityEnd])
        let path = authorityEnd < rest.endIndex ? String(rest[authorityEnd...]) : "/"

        // 去掉 userinfo（改写场景里没有意义，也不该出现在 Host 头里）。
        if let at = authority.lastIndex(of: "@") {
            authority = String(authority[authority.index(after: at)...])
        }
        let hostPart: String
        let portPart: String?
        if authority.hasPrefix("[") {
            guard let close = authority.firstIndex(of: "]") else { return nil }
            hostPart = String(authority[authority.index(after: authority.startIndex)..<close])
            let after = authority[authority.index(after: close)...]
            portPart = after.hasPrefix(":") ? String(after.dropFirst()) : nil
        } else if let colon = authority.lastIndex(of: ":") {
            hostPart = String(authority[..<colon])
            portPart = String(authority[authority.index(after: colon)...])
        } else {
            hostPart = authority
            portPart = nil
        }
        guard !hostPart.isEmpty else { return nil }
        let defaultPort: UInt16 = scheme == "https" ? 443 : 80
        let port: UInt16
        if let portPart {
            guard let parsed = UInt16(portPart) else { return nil }
            port = parsed
        } else {
            port = defaultPort
        }
        self.scheme = scheme
        self.host = hostPart.lowercased()
        self.port = port
        self.pathAndQuery = path.hasPrefix("/") ? path : "/" + path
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
    /// 序列化发给上游的请求头。
    ///
    /// 默认把 `Connection` 强制改成 close：首期引擎只做一个事务，不复用上游连接。
    /// **升级请求（WebSocket 等）例外**：它必须保留客户端原始的
    /// `Connection: Upgrade` + `Upgrade:` 头，否则上游不会切协议（nginx 这类
    /// 严格实现直接忽略 Upgrade）。
    func serializedWithConnectionClose() -> Data {
        var isUpgrade = false
        var estimated = method.utf8.count + target.utf8.count + version.utf8.count + 24
        for field in headers {
            estimated += field.name.utf8.count + field.value.utf8.count + 4
            if !isUpgrade && !field.value.isEmpty
                && HTTP1HeadParser.asciiCaseInsensitiveEquals(field.name, "upgrade") {
                isUpgrade = true
            }
        }
        var out = Data(capacity: estimated)
        out.append(contentsOf: method.utf8)
        out.append(0x20)
        out.append(contentsOf: target.utf8)
        out.append(0x20)
        out.append(contentsOf: version.utf8)
        out.append(0x0D); out.append(0x0A)
        let connectionValues = headers
            .filter { HTTP1HeadParser.asciiCaseInsensitiveEquals($0.name, "connection") }
            .map(\.value)
        var hopByHop = HTTP1HeadParser.hopByHopHeaderNames(
            connectionValues: connectionValues, isUpgrade: isUpgrade)
        if isUpgrade {
            // 升级协商的 Connection/Upgrade 是端到端语义，必须原样发往上游。
            hopByHop.remove("connection")
            hopByHop.remove("upgrade")
        }
        for field in headers {
            if hopByHop.contains(field.name.lowercased()) {
                continue
            }
            out.append(contentsOf: field.name.utf8)
            out.append(0x3A); out.append(0x20)
            out.append(contentsOf: field.value.utf8)
            out.append(0x0D); out.append(0x0A)
        }
        if !isUpgrade {
            out.append(contentsOf: "Connection: close\r\n".utf8)
        }
        out.append(0x0D); out.append(0x0A)
        return out
    }
}
