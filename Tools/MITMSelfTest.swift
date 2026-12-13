import Foundation

/// MITM 纯逻辑层的自检：ClientHello 解析 / MITM host list / HTTP 头解析 / HTTP 规则。
///
/// 这些模块都**不依赖 NE、不依赖 BoringSSL 会话、不依赖 project.yml**，
/// 所以可以用 `swiftc` 直接编译运行，不需要启动 VPN，也不需要签名的扩展。
///
/// 用法：`./scripts/run-mitm-selftest.sh`
/// 退出码：0 = 全部通过；1 = 有失败。
@main
@MainActor
struct MITMSelfTest {
    private static var passed = 0
    private static var failed = 0

    static func check(_ name: String, _ ok: Bool, _ detail: @autoclosure () -> String = "") {
        if ok {
            passed += 1
            print("  PASS  \(name)")
        } else {
            failed += 1
            let extra = detail()
            print("  FAIL  \(name)" + (extra.isEmpty ? "" : "  — \(extra)"))
        }
    }

    static func main() {
        print("== ClientHello ==")
        testClientHello()
        print("== MITM host list ==")
        testHostList()
        print("== HTTP/1 头 ==")
        testHTTP1Head()
        print("== HTTP 规则 ==")
        testHTTPRules()
        print("== 事务与抓包过滤 ==")
        testTransactionsAndFilter()
        print("== 抓包会话与 HAR ==")
        testCaptureSession()
        print("== body 存储与保留期 ==")
        testBodyStore()
        print("== 头存储与脱敏 ==")
        testHeaderStore()
        print("== 配置解析 ==")
        testConfigParsing()
        print("== HTTPBodyDecoder 解码与格式化 ==")
        testHTTPBodyDecoder()
        print("== TransactionStore 预览缓存与 FIFO 淘汰 ==")
        testTransactionPreviewEviction()
        print("== cURL 生成与 chunked/gzip 正文改写 ==")
        testCURLAndBodyRewrite()
        print("")
        print(failed == 0 ? "全部通过（\(passed)）" : "失败 \(failed) / 通过 \(passed)")
        exit(failed == 0 ? 0 : 1)
    }

    // MARK: - ClientHello

    private static func testClientHello() {
        // 1. 正常：SNI + ALPN + supported_versions
        let hello = buildClientHello(sni: "example.com",
                                     alpn: ["h2", "http/1.1"],
                                     supportedVersions: [0x0304, 0x0303])
        if case .hello(let info) = ClientHelloParser.parse(hello) {
            check("解析 SNI", info.serverName == "example.com", "\(info.serverName ?? "nil")")
            check("解析 ALPN", info.alpn == ["h2", "http/1.1"], "\(info.alpn)")
            check("解析 supported_versions", info.supportedVersions == [0x0304, 0x0303],
                  "\(info.supportedVersions)")
            check("没有 ECH", !info.hasECH)
            check("支持 h1.1", info.supportsHTTP11)
            check("支持 h2", info.supportsH2)
        } else {
            check("解析正常 ClientHello", false, "结果不是 .hello")
        }

        // 2. 截断：只给前 12 字节，必须明确要更多，而不是猜或崩
        let truncated = Data(hello.prefix(12))
        check("截断返回 needMore", ClientHelloParser.parse(truncated) == .needMore)

        // 3. 不是 TLS：以 "G" 开头的明文 HTTP
        check("非 TLS 返回 notClientHello",
              ClientHelloParser.parse(Data("GET / HTTP/1.1\r\n".utf8)) == .notClientHello)

        // 4. 握手消息跨两个 TLS record —— 大 ClientHello 在后量子 key share 下很常见
        let split = buildClientHello(sni: "split.example", alpn: ["http/1.1"],
                                     supportedVersions: [0x0303], splitAcrossRecords: true)
        if case .hello(let info) = ClientHelloParser.parse(split) {
            check("跨 record 拼接", info.serverName == "split.example", "\(info.serverName ?? "nil")")
        } else {
            check("跨 record 拼接", false, "解析失败")
        }

        // 5. ECH：拿不到真实 SNI，只能 bypass
        let ech = buildClientHello(sni: nil, alpn: ["http/1.1"],
                                   supportedVersions: [0x0304], ech: true)
        if case .hello(let info) = ClientHelloParser.parse(ech) {
            check("识别 ECH", info.hasECH)
            check("ECH 时没有 SNI", info.serverName == nil, "\(info.serverName ?? "nil")")
        } else {
            check("识别 ECH", false, "解析失败")
        }

        // 6. 只有 h2 的客户端：首期不能 MITM
        let h2only = buildClientHello(sni: "grpc.example", alpn: ["h2"],
                                      supportedVersions: [0x0304])
        if case .hello(let info) = ClientHelloParser.parse(h2only) {
            check("仅 h2 时不支持 h1.1", !info.supportsHTTP11)
        } else {
            check("仅 h2 时不支持 h1.1", false, "解析失败")
        }

        // 7. SNI 规范化：大写 + 尾点
        let upper = buildClientHello(sni: "API.Example.COM.", alpn: [],
                                     supportedVersions: [0x0303])
        if case .hello(let info) = ClientHelloParser.parse(upper) {
            check("SNI 归一化", info.serverName == "api.example.com", "\(info.serverName ?? "nil")")
            check("无 ALPN 视为 h1.1", info.supportsHTTP11)
        } else {
            check("SNI 归一化", false, "解析失败")
        }
    }

    // MARK: - host list

    private static func testHostList() {
        let list = MITMHostList(lines: [
            "-*.apple.com",
            "*.example.com",
            "portonly.example.io:8443",
            "any.example.net:0",
            "plain.example.org",
        ])
        check("非法条目为空", list.invalid.isEmpty, "\(list.invalid)")

        check("裸主机命中 443",
              list.shouldIntercept(host: "plain.example.org", port: 443))
        check("裸主机不命中 8443",
              !list.shouldIntercept(host: "plain.example.org", port: 8443))
        check("通配符命中子域",
              list.shouldIntercept(host: "a.b.example.com", port: 443))
        check("通配符 *.example.com 同步命中根域",
              list.shouldIntercept(host: "example.com", port: 443))
        check("通配符 *.example.com 不误匹配后缀相近域",
              !list.shouldIntercept(host: "notexample.com", port: 443))
        check("排除通配符 -*.apple.com 同步排除根域",
              !list.shouldIntercept(host: "apple.com", port: 443))
        check("显式端口命中",
              list.shouldIntercept(host: "portonly.example.io", port: 8443))
        check("显式端口不命中 443",
              !list.shouldIntercept(host: "portonly.example.io", port: 443))
        check(":0 命中任意端口",
              list.shouldIntercept(host: "any.example.net", port: 9999))
        check("排除项生效",
              !list.shouldIntercept(host: "x.apple.com", port: 443))
        check("排除项不影响其它域",
              list.shouldIntercept(host: "x.example.com", port: 443))

        // 顺序敏感：通配符写在排除前面时，先命中通配符——这是 Surge 的语义，
        // 要让排除生效必须把它写在前面。
        let orderSensitive = MITMHostList(lines: ["*", "-secret.example.com"])
        check("通配符在前时排除失效",
              orderSensitive.shouldIntercept(host: "secret.example.com", port: 443))

        let bad = MITMHostList(lines: ["ok.example.com", "bad host!"])
        check("非法条目被报告", bad.invalid == ["bad host!"], "\(bad.invalid)")
        check("非法条目不影响合法条目",
              bad.shouldIntercept(host: "ok.example.com", port: 443))

        check("大小写不敏感",
              list.shouldIntercept(host: "PLAIN.EXAMPLE.ORG", port: 443))
        check("尾点归一化",
              list.shouldIntercept(host: "plain.example.org.", port: 443))
    }

    // MARK: - HTTP/1

    private static func testHTTP1Head() {
        let raw = "GET /path?a=1 HTTP/1.1\r\nHost: example.com\r\nUser-Agent: Test/1.0\r\n\r\nBODY"
        guard case .request(let req) = HTTP1HeadParser.parseRequest(Data(raw.utf8)) else {
            check("解析 GET", false, "解析失败")
            return
        }
        check("解析 GET", req.method == "GET" && req.target == "/path?a=1")
        check("header 大小写不敏感查找", req.value("user-agent") == "Test/1.0")
        check("headLength 切在头之后", req.headLength == raw.utf8.count - 4,
              "\(req.headLength)")
        check("组出完整 URL",
              req.fullURL(scheme: "https") == "https://example.com/path?a=1",
              req.fullURL(scheme: "https") ?? "nil")

        // 只有半个头
        check("缺结束空行返回 needMore",
              HTTP1HeadParser.parseRequest(Data("GET / HTTP/1.1\r\nHost: a\r\n".utf8)) == .needMore)

        // obs-fold：以空格开头的续行，明确拒绝
        let folded = "GET / HTTP/1.1\r\nHost: a\r\n continuation\r\n\r\n"
        if case .malformed = HTTP1HeadParser.parseRequest(Data(folded.utf8)) {
            check("拒绝 obs-fold", true)
        } else {
            check("拒绝 obs-fold", false)
        }

        // 非默认端口要保留，默认端口要省略
        let withPort = "GET /x HTTP/1.1\r\nHost: example.com:8443\r\n\r\n"
        if case .request(let r) = HTTP1HeadParser.parseRequest(Data(withPort.utf8)) {
            check("非默认端口保留",
                  r.fullURL(scheme: "https") == "https://example.com:8443/x",
                  r.fullURL(scheme: "https") ?? "nil")
        } else {
            check("非默认端口保留", false)
        }
        let defaultPort = "GET /x HTTP/1.1\r\nHost: example.com:443\r\n\r\n"
        if case .request(let r) = HTTP1HeadParser.parseRequest(Data(defaultPort.utf8)) {
            check("默认端口省略",
                  r.fullURL(scheme: "https") == "https://example.com/x",
                  r.fullURL(scheme: "https") ?? "nil")
        } else {
            check("默认端口省略", false)
        }

        // absolute-form（代理请求）
        let absolute = "GET http://example.com/a HTTP/1.1\r\nHost: example.com\r\n\r\n"
        if case .request(let r) = HTTP1HeadParser.parseRequest(Data(absolute.utf8)) {
            check("absolute-form 原样保留",
                  r.fullURL(scheme: "http") == "http://example.com/a")
        } else {
            check("absolute-form 原样保留", false)
        }

        // 状态码
        check("解析状态码", HTTP1HeadParser.parseStatusCode("HTTP/1.1 304 Not Modified") == 304)
        check("非法状态码返回 nil", HTTP1HeadParser.parseStatusCode("HTTP/1.1 abc") == nil)

        // 响应头
        let resp = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 12\r\n\r\nhello"
        if case .response(let head) = HTTP1HeadParser.parseResponseHead(Data(resp.utf8)) {
            check("响应状态码", head.status == 200)
            check("响应 Content-Type", head.contentType == "text/html")
            check("响应 Content-Length", head.declaredLength == 12)
            check("响应不是 chunked", !head.isChunked)
            check("响应 headLength 正确", head.headLength == resp.utf8.count - 5,
                  "\(head.headLength)")
        } else {
            check("解析响应头", false)
        }
        let chunked = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
        if case .response(let head) = HTTP1HeadParser.parseResponseHead(Data(chunked.utf8)) {
            check("识别 chunked 响应", head.isChunked && head.declaredLength == nil)
        } else {
            check("识别 chunked 响应", false)
        }
        check("响应头不完整返回 needMore",
              HTTP1HeadParser.parseResponseHead(Data("HTTP/1.1 200 OK\r\n".utf8)) == .needMore)
    }

    // MARK: - 规则

    private static func testHTTPRules() {
        let (compiled, errors) = HTTPRuleEngine.compile(lines: [
            "DOMAIN-SUFFIX,example.com,PROXY",          // 连接级规则，这里应忽略
            "USER-AGENT,MyApp/*,DIRECT",
            "URL-REGEX,^https://api\\.example\\.com/v1/(a,b),REJECT",
            "URL-REGEX,^https://old\\.example\\.com/,ProxyGroup",
            "URL-REGEX,[unclosed,DIRECT",               // 正则非法，必须报错
        ])
        check("忽略连接级规则", compiled.match(url: "https://x.com/", userAgent: nil) == nil)
        check("非法正则被报告", errors.count == 1, "\(errors)")

        let uaHit = compiled.match(url: nil, userAgent: "MyApp/1.2 (iOS)")
        check("UA 规则命中", uaHit?.policy == "DIRECT", "\(String(describing: uaHit?.policy))")

        let uaMiss = compiled.match(url: nil, userAgent: "myapp/1.2")
        check("UA 规则大小写敏感", uaMiss == nil, "\(String(describing: uaMiss))")

        let commaPattern = compiled.match(url: "https://api.example.com/v1/a,b", userAgent: nil)
        check("正则里的逗号不被切断", commaPattern?.policy == "REJECT",
              "\(String(describing: commaPattern?.policy))")

        let group = compiled.match(url: "https://old.example.com/x", userAgent: nil)
        check("策略名解析为最后一段", group?.policy == "ProxyGroup",
              "\(String(describing: group?.policy))")

        // 顺序：UA 规则在前，同一请求同时命中 UA 与 URL 时取 UA
        let both = compiled.match(url: "https://api.example.com/v1/a,b",
                                  userAgent: "MyApp/2.0")
        check("按书写顺序首条命中", both?.kind == .userAgent,
              "\(String(describing: both?.kind))")

        // 缺失 UA 时 UA 规则不命中，继续看 URL 规则
        let noUA = compiled.match(url: "https://api.example.com/v1/a,b", userAgent: nil)
        check("缺失 UA 时继续匹配 URL", noUA?.kind == .urlRegex)
    }

    // MARK: - 事务与抓包过滤

    private static func makeRequest(host: String, path: String = "/",
                                    method: String = "GET",
                                    scheme: String = "https",
                                    port: UInt16 = 443,
                                    userAgent: String? = nil)
        -> HTTPTransaction.Request {
        HTTPTransaction.Request(method: method, scheme: scheme, host: host,
                                port: port, path: path,
                                userAgent: userAgent, declaredBodyLength: nil)
    }

    private static func testTransactionsAndFilter() {
        let store = TransactionStore(capacity: 3)
        let conn = UUID()
        let id1 = store.begin(connectionID: conn, sequence: 0,
                              request: makeRequest(host: "a.example.com", path: "/1"))
        let id2 = store.begin(connectionID: conn, sequence: 1,
                              request: makeRequest(host: "b.example.com", path: "/2"))
        store.begin(connectionID: conn, sequence: 2,
                    request: makeRequest(host: "c.example.com", path: "/3"))
        check("事务计数", store.totalCount == 3)
        check("全部进行中", store.active().count == 3)

        store.markFirstByte(id1)
        store.finish(id1, response: .init(status: 200, contentType: "text/html",
                                          declaredLength: 9, isChunked: false),
                     bytesUp: 10, bytesDown: 100)
        store.finish(id2, response: .init(status: 403, contentType: nil,
                                          declaredLength: 0, isChunked: false),
                     bytesUp: 5, bytesDown: 0, error: "被规则拒绝")
        check("进行中只剩 1 条", store.active().count == 1, "\(store.active().count)")

        let snapshot = store.snapshot()
        check("快照条数", snapshot.count == 3, "\(snapshot.count)")
        if let first = snapshot.first {
            check("快照有状态码", first["status"] as? Int == 200)
            check("快照有耗时", first["durationMs"] is Int)
            check("快照有 URL 组成部分",
                  first["host"] as? String == "a.example.com"
                    && first["path"] as? String == "/1")
        } else {
            check("快照有状态码", false)
        }
        if snapshot.count > 1 {
            check("错误被记录", snapshot[1]["error"] as? String == "被规则拒绝")
        }

        // 环形淘汰：容量 3，再进一条就覆盖最旧的
        store.begin(connectionID: conn, sequence: 3,
                    request: makeRequest(host: "d.example.com", path: "/4"))
        check("容量满后仍为 3", store.totalCount == 3, "\(store.totalCount)")
        check("淘汰的是最旧一条",
              !store.all().contains { $0.request.host == "a.example.com" })
        check("新事务在末尾",
              store.all().last?.request.host == "d.example.com")

        // 被淘汰的 id 再更新不应崩、不应复活
        store.finish(id1, response: nil, bytesUp: 0, bytesDown: 0)
        check("更新已淘汰事务是空操作", store.totalCount == 3)

        // 过滤
        let apple = HTTPTransaction(id: UUID(), connectionID: conn, streamID: nil,
                                    sequence: 0, request: makeRequest(host: "gsp.apple.com"),
                                    response: nil, startedAt: Date())
        var appleFilter = CaptureFilter()          // 不设关键词，只看 Apple 规则
        check("默认隐藏 Apple 域名", !appleFilter.matches(apple))
        appleFilter.hideApple = false
        check("关掉后 Apple 域名可见", appleFilter.matches(apple))

        var keywordFilter = CaptureFilter()
        keywordFilter.keywords = ["api.example.com"]
        let hit = HTTPTransaction(id: UUID(), connectionID: conn, streamID: nil,
                                  sequence: 0,
                                  request: makeRequest(host: "api.example.com"),
                                  response: nil, startedAt: Date())
        let miss = HTTPTransaction(id: UUID(), connectionID: conn, streamID: nil,
                                   sequence: 0,
                                   request: makeRequest(host: "other.org"),
                                   response: nil, startedAt: Date())
        check("关键词命中", keywordFilter.matches(hit))
        check("关键词不命中", !keywordFilter.matches(miss))

        var crash = CaptureFilter()
        let sentry = HTTPTransaction(id: UUID(), connectionID: conn, streamID: nil,
                                     sequence: 0,
                                     request: makeRequest(host: "o123.sentry.io"),
                                     response: nil, startedAt: Date())
        check("默认隐藏崩溃上报", !crash.matches(sentry))

        var byMethod = CaptureFilter()
        byMethod.methods = ["POST"]
        let get = HTTPTransaction(id: UUID(), connectionID: conn, streamID: nil,
                                  sequence: 0, request: makeRequest(host: "x.example.com"),
                                  response: nil, startedAt: Date())
        check("方法过滤", !byMethod.matches(get))

        var byStatus = CaptureFilter()
        byStatus.statuses = [200]
        var ok = HTTPTransaction(id: UUID(), connectionID: conn, streamID: nil,
                                 sequence: 0, request: makeRequest(host: "x.example.com"),
                                 response: nil, startedAt: Date())
        check("响应未到时状态过滤不排除", byStatus.matches(ok))
        ok.response = .init(status: 500, contentType: nil, declaredLength: nil, isChunked: false)
        check("有响应后状态过滤生效", !byStatus.matches(ok))

        var byPattern = CaptureFilter()
        byPattern.pattern = "*/api/*"
        check("通配符过滤命中",
              byPattern.matchesURL("https://x.example.com/api/v1"))
        check("通配符过滤不命中", !byPattern.matchesURL("https://x.example.com/index"))
    }

    /// 可推进的测试时钟。不能直接捕获可变 var：CameraRecorder 的 clock 是
    /// @Sendable 闭包，Swift 6 会拒绝捕获可变局部变量。
    final class TestClock: @unchecked Sendable {
        private let lock = NSLock()
        private var now = Date()
        var value: Date { lock.lock(); defer { lock.unlock() }; return now }
        func advance(_ seconds: TimeInterval) {
            lock.lock(); now = now.addingTimeInterval(seconds); lock.unlock()
        }
    }

    // MARK: - 抓包会话与 HAR

    private static func testCaptureSession() {
        let root = URL(fileURLWithPath: NSTemporaryDirectory())
            .appendingPathComponent("mitm-capture-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let clock = TestClock()
        let recorder = CaptureRecorder(root: root,
                                       filter: CaptureFilter(),
                                       clock: { clock.value })
        do {
            let meta = try recorder.start(limits: CaptureLimits(seconds: 60, requests: 2, bytes: 0))
            check("会话创建", meta.requestCount == 0 && meta.endedAt == nil)
            check("会话目录存在",
                  FileManager.default.fileExists(
                    atPath: root.appendingPathComponent(meta.name).path))
        } catch {
            check("会话创建", false, "\(error)")
            return
        }
        let name = recorder.current?.name ?? ""
        let dir = root.appendingPathComponent(name)

        // 一条正常事务
        var transaction = HTTPTransaction(id: UUID(), connectionID: UUID(),
                                          streamID: nil, sequence: 0,
                                          request: makeRequest(host: "api.example.com",
                                                               path: "/v1?x=1"),
                                          response: .init(status: 200, contentType: "application/json",
                                                          declaredLength: 9, isChunked: false),
                                          startedAt: clock.value)
        transaction.endedAt = clock.value.addingTimeInterval(0.05)
        transaction.firstByteAt = clock.value.addingTimeInterval(0.01)
        transaction.bytesUp = 100
        transaction.bytesDown = 200
        transaction.rule = "DOMAIN-SUFFIX,example.com,PROXY"
        transaction.policy = "PROXY"

        let first = recorder.append(transaction)
        check("首条写入", first == .recorded, "\(first)")

        // 被过滤的（Apple 域名）
        var apple = transaction
        apple.request = makeRequest(host: "gsp.apple.com")
        let appleOutcome = recorder.append(apple)
        check("过滤不落盘", appleOutcome == .filtered)
        check("过滤计数", recorder.current?.filteredCount == 1,
              "\(String(describing: recorder.current?.filteredCount))")

        // 第二条达到请求数上限 → 会话结束
        var second = transaction
        second.request = makeRequest(host: "api.example.com", path: "/v1/second")
        let secondOutcome = recorder.append(second)
        check("达到请求数上限后结束",
              secondOutcome == .ended(.requestLimit), "\(secondOutcome)")
        check("结束后没有进行中的会话", recorder.current == nil)

        // meta.json 落盘且记录了结束原因
        let metaURL = dir.appendingPathComponent("meta.json")
        if let data = try? Data(contentsOf: metaURL),
           let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
            check("meta 落盘", json["endReason"] as? String == "request-count-limit",
                  "\(String(describing: json["endReason"]))")
            check("meta 请求数", json["requestCount"] as? Int == 2,
                  "\(String(describing: json["requestCount"]))")
        } else {
            check("meta 落盘", false)
        }

        // 记录文件数量 = 写入的 2 条（被过滤的不算）
        let files = (try? FileManager.default.contentsOfDirectory(atPath: dir.path)) ?? []
        let records = files.filter { $0.hasSuffix(".json") && $0 != "meta.json" }
        check("落盘记录数", records.count == 2, "\(records)")

        // 读侧：把一条带头/body 引用的记录写进去再读回来
        let readerRoot = URL(fileURLWithPath: NSTemporaryDirectory())
            .appendingPathComponent("mitm-reader-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: readerRoot) }
        let readerRecorder = CaptureRecorder(root: readerRoot, clock: { clock.value })
        if let meta = try? readerRecorder.start(limits: .unlimited) {
            let sessionDir = readerRoot.appendingPathComponent(meta.name)
            let headerStore = HeaderStore(root: sessionDir.appendingPathComponent("headers"),
                                          policy: HeaderPolicy(enabled: true))
            let bodyStore = BodyStore(root: sessionDir.appendingPathComponent("bodies"),
                                      limits: BodyLimits(singleBody: 1024, sessionTotal: 4096))
            var withHeaders = HTTPTransaction(id: UUID(), connectionID: UUID(),
                                              streamID: nil, sequence: 0,
                                              request: makeRequest(host: "api.example.com",
                                                                   path: "/detail"),
                                              response: .init(status: 200,
                                                              contentType: "text/plain",
                                                              declaredLength: 9,
                                                              isChunked: false),
                                              startedAt: clock.value)
            withHeaders.endedAt = clock.value.addingTimeInterval(0.02)
            withHeaders.firstByteAt = clock.value.addingTimeInterval(0.01)
            withHeaders.headers = headerStore.store(
                request: [("Host", "api.example.com"), ("Authorization", "Bearer X")],
                response: [("Content-Type", "text/plain")])
            withHeaders.responseBody = bodyStore.store(Data("ORIGIN-OK".utf8),
                                                       contentType: "text/plain")
            _ = readerRecorder.append(withHeaders)
            _ = readerRecorder.stop()

            let records = CaptureReader.records(in: sessionDir)
            check("读回记录数", records.count == 1, "\(records.count)")
            if let record = records.first {
                check("记录 URL 还原", record.url == "https://api.example.com/detail",
                      record.url)
                let detail = CaptureReader.detail(of: record, in: sessionDir)
                check("详情含头且已脱敏",
                      detail.headers?.requestValue("Authorization") == "***",
                      "\(String(describing: detail.headers?.requestValue("Authorization")))")
                check("详情含响应 body",
                      detail.responseBodyText == "ORIGIN-OK",
                      "\(String(describing: detail.responseBodyText))")
                check("详情标注脱敏字段",
                      detail.headers?.redactedNames.contains("authorization") == true)

                // HAR 导出使用脱敏后的头，且不出现明文
                let har = HARExport.export([withHeaders],
                                           headerLookup: { headerStore.load($0) })
                if let data = try? JSONSerialization.jsonObject(with: har) as? [String: Any],
                   let log = data["log"] as? [String: Any],
                   let entry = (log["entries"] as? [[String: Any]])?.first,
                   let request = entry["request"] as? [String: Any] {
                    let headers = request["headers"] as? [[String: String]] ?? []
                    let auth = headers.first { $0["name"]?.lowercased() == "authorization" }
                    check("HAR 含脱敏头", auth?["value"] == "***",
                          "\(String(describing: auth))")
                    check("HAR 标注脱敏字段",
                          (entry["_redactedHeaders"] as? [String])?.contains("authorization") == true)
                    let text = String(data: har, encoding: .utf8) ?? ""
                    check("HAR 不含明文凭证", !text.contains("Bearer X"))
                } else {
                    check("HAR 含脱敏头", false)
                }
            }
        }

        // 时间限额：注入时钟
        let timedClock = TestClock()
        let timed = CaptureRecorder(root: root, clock: { timedClock.value })
        _ = try? timed.start(limits: CaptureLimits(seconds: 5, requests: 0, bytes: 0))
        timedClock.advance(10)
        timed.checkTimeLimit()
        check("时间限额结束会话", timed.current == nil)

        // HAR：结构合法、字段齐全
        let har = HARExport.export([transaction])
        guard let root = try? JSONSerialization.jsonObject(with: har) as? [String: Any],
              let log = root["log"] as? [String: Any],
              let entries = log["entries"] as? [[String: Any]] else {
            check("HAR 可解析", false)
            return
        }
        check("HAR 版本", log["version"] as? String == "1.2")
        check("HAR 条目数", entries.count == 1)
        if let entry = entries.first {
            let entryTime = entry["time"] as? Int
            check("HAR 耗时", entryTime == 50, "\(String(describing: entryTime))")
            let request = entry["request"] as? [String: Any]
            check("HAR URL",
                  request?["url"] as? String == "https://api.example.com/v1?x=1",
                  "\(String(describing: request?["url"]))")
            let query = request?["queryString"] as? [[String: String]]
            check("HAR query", query?.first?["name"] == "x" && query?.first?["value"] == "1",
                  "\(String(describing: query))")
            let response = entry["response"] as? [String: Any]
            check("HAR 状态码", response?["status"] as? Int == 200)
            check("HAR 自定义规则字段", entry["_rule"] as? String != nil)
            let timings = entry["timings"] as? [String: Any]
            check("HAR timings wait=TTFB",
                  timings?["wait"] as? Int == 10, "\(String(describing: timings))")
        }
    }

    // MARK: - body 存储与保留期

    private static func testBodyStore() {
        let root = URL(fileURLWithPath: NSTemporaryDirectory())
            .appendingPathComponent("mitm-bodies-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }

        // 正常落盘
        let store = BodyStore(root: root,
                              limits: BodyLimits(singleBody: 10, sessionTotal: 15))
        guard let first = store.store(Data("hello".utf8), contentType: "text/plain") else {
            check("body 落盘", false)
            return
        }
        check("body 落盘", first.size == 5 && !first.truncated)
        check("body 文本判定", first.isText)
        check("body 回读", store.loadText(first) == "hello")
        check("已用字节", store.usedBytes == 5, "\(store.usedBytes)")

        // 超过单条上限 → 截断
        let big = Data(repeating: 0x61, count: 20)
        guard let truncated = store.store(big, contentType: "application/json") else {
            check("超限截断", false)
            return
        }
        check("超限截断", truncated.truncated && truncated.size == 10
                && truncated.originalSize == 20,
              "size=\(truncated.size) orig=\(truncated.originalSize)")

        // 会话总额只剩 0（5 + 10 = 15）→ 再存储失败
        check("会话额度用尽返回 nil",
              store.store(Data("x".utf8), contentType: "text/plain") == nil)

        // 重建 store 能恢复已用量（进程重启场景）
        let reopened = BodyStore(root: root,
                                 limits: BodyLimits(singleBody: 10, sessionTotal: 15))
        check("重建恢复已用量", reopened.usedBytes == 15, "\(reopened.usedBytes)")

        // 二进制不进文本预览
        let binaryRoot = root.appendingPathComponent("bin")
        let binaryStore = BodyStore(root: binaryRoot,
                                    limits: BodyLimits(singleBody: 100, sessionTotal: 1000))
        if let binary = binaryStore.store(Data([0x00, 0x01, 0x02]),
                                          contentType: "application/octet-stream") {
            check("二进制不判为文本", !binary.isText)
            check("二进制不返回文本", binaryStore.loadText(binary) == nil)
        } else {
            check("二进制不判为文本", false)
        }

        // 未启用时什么都不存
        let off = BodyStore(root: root, limits: .disabled)
        check("未启用时不落盘", off.store(Data("x".utf8)) == nil)

        // 会话列表与保留期
        let sessionRoot = URL(fileURLWithPath: NSTemporaryDirectory())
            .appendingPathComponent("mitm-sessions-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: sessionRoot) }
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.dateFormat = "yyyy-MM-dd-HHmmss"
        let oldName = formatter.string(from: Date().addingTimeInterval(-40 * 86_400))
        let newName = formatter.string(from: Date())
        for name in [oldName, newName] {
            try? FileManager.default.createDirectory(
                at: sessionRoot.appendingPathComponent(name),
                withIntermediateDirectories: true)
        }
        let removed = CaptureRecorder.purgeOldSessions(root: sessionRoot, keepingDays: 7)
        check("删除过期会话", removed == 1, "removed=\(removed)")
        let left = (try? FileManager.default.contentsOfDirectory(atPath: sessionRoot.path)) ?? []
        check("保留期内的会话还在", left == [newName], "\(left)")
        check("不误删非会话目录",
              CaptureRecorder.sessionDate(from: "not-a-session") == nil)
    }

    // MARK: - 头存储与脱敏

    private static func testHeaderStore() {
        let root = URL(fileURLWithPath: NSTemporaryDirectory())
            .appendingPathComponent("mitm-headers-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let store = HeaderStore(root: root, policy: HeaderPolicy(enabled: true))
        guard let ref = store.store(
            request: [("Host", "api.example.com"),
                      ("Authorization", "Bearer SECRET"),
                      ("cookie", "sid=1"),
                      ("X-Custom-Auth", "plain")],
            response: [("Set-Cookie", "a=b"), ("Content-Type", "text/plain")]) else {
            check("头落盘", false)
            return
        }
        check("头落盘", ref.requestCount == 4 && ref.responseCount == 2,
              "req=\(ref.requestCount) resp=\(ref.responseCount)")
        guard let loaded = store.load(ref) else {
            check("头回读", false)
            return
        }
        check("大小写不敏感脱敏",
              loaded.requestValue("authorization") == "***"
                && loaded.requestValue("COOKIE") == "***")
        check("响应 Set-Cookie 脱敏", loaded.responseValue("set-cookie") == "***")
        check("非敏感头保留", loaded.requestValue("Host") == "api.example.com")
        check("自定义头默认不脱敏", loaded.requestValue("X-Custom-Auth") == "plain")
        check("脱敏名记录", Set(ref.redactedNames) == ["authorization", "cookie", "set-cookie"],
              "\(ref.redactedNames)")

        // 自定义敏感字段
        var custom = HeaderPolicy(enabled: true)
        custom.sensitiveNames.insert("x-custom-auth")
        let customStore = HeaderStore(root: root.appendingPathComponent("custom"),
                                      policy: custom)
        if let customRef = customStore.store(request: [("X-Custom-Auth", "plain")],
                                             response: []),
           let customLoaded = customStore.load(customRef) {
            check("自定义敏感字段脱敏",
                  customLoaded.requestValue("X-Custom-Auth") == "***")
        } else {
            check("自定义敏感字段脱敏", false)
        }

        // 关闭脱敏：值原样保留（危险，但必须是显式选择）
        var plain = HeaderPolicy(enabled: true)
        plain.maskSensitive = false
        let plainStore = HeaderStore(root: root.appendingPathComponent("plain"),
                                     policy: plain)
        if let plainRef = plainStore.store(request: [("Authorization", "Bearer X")],
                                           response: []),
           let plainLoaded = plainStore.load(plainRef) {
            check("关闭脱敏后保留原值",
                  plainLoaded.requestValue("Authorization") == "Bearer X")
            check("关闭脱敏时不标注", plainRef.redactedNames.isEmpty)
        } else {
            check("关闭脱敏后保留原值", false)
        }

        // 超限：整侧不存
        var small = HeaderPolicy(enabled: true)
        small.maxBytes = 20
        let smallStore = HeaderStore(root: root.appendingPathComponent("small"),
                                     policy: small)
        check("超限时整侧不存",
              smallStore.store(request: [("X-Big", String(repeating: "a", count: 100))],
                               response: []) == nil)

        // 未启用
        let off = HeaderStore(root: root, policy: HeaderPolicy())
        check("未启用时不存头",
              off.store(request: [("Host", "a")], response: []) == nil)
    }

    // MARK: - 配置解析

    private static func testConfigParsing() {
        // MITM
        let (mitm, mitmIssues) = MITMConfig.parse([
            "enabled": true,
            "hostname": ["-*.apple.com", "*.example.com", "api.example.com:8443"],
            "h2": true,
            "auto-quic-block": false,
        ])
        check("MITM 解析开关", mitm.enabled && !mitm.autoQUICBlock)
        check("MITM 解析 host", mitm.hostname.count == 3, "\(mitm.hostname)")
        check("MITM 解析无误", mitmIssues.filter { $0.severity == .error }.isEmpty,
              "\(mitmIssues)")
        check("MITM 命中解密", mitm.shouldIntercept(host: "a.example.com", port: 443))
        check("MITM 排除生效", !mitm.shouldIntercept(host: "x.apple.com", port: 443))
        check("MITM 关闭时不解密",
              !MITMConfig.parse(["enabled": false, "hostname": ["*"]]).config
                .shouldIntercept(host: "a.com", port: 443))

        let (emptyHosts, emptyIssues) = MITMConfig.parse(["enabled": true])
        check("空 hostname 给出警告",
              emptyIssues.contains { $0.path == "mitm.hostname" },
              "\(emptyHosts.hostname)")
        let (_, badIssues) = MITMConfig.parse(["hostname": ["bad host!"]])
        check("非法 host 条目报错", badIssues.contains { $0.path.contains("hostname") })
        let (typed, typeIssues) = MITMConfig.parse(["enabled": "not-a-bool"])
        check("类型错误回退默认", !typed.enabled && typeIssues.contains { $0.path == "mitm.enabled" })

        // Capture
        let (capture, captureIssues) = CaptureConfig.parse([
            "enabled": true,
            "filter": ["keywords": ["api.example.com"], "methods": ["post", "GET"]],
            "limits": ["seconds": 60, "requests": 50, "bytes": 1048576],
            "bodies": ["enabled": true, "single-body": 65536, "session-total": 524288],
            "headers": ["enabled": true, "mask-sensitive": true,
                        "sensitive-names": ["x-gw-token"]],
            "retention-days": 3,
        ])
        check("capture 解析过滤", capture.filter.keywords == ["api.example.com"]
                && capture.filter.methods == ["POST", "GET"],
              "\(capture.filter.methods)")
        check("capture 解析限额", capture.limits.requests == 50
                && capture.limits.seconds == 60)
        check("capture 解析 body", capture.bodyLimits.isEnabled
                && capture.bodyLimits.singleBody == 65536)
        check("capture 解析头", capture.headerPolicy.enabled
                && capture.headerPolicy.sensitiveNames.contains("x-gw-token"))
        check("capture 解析保留期", capture.retentionDays == 3)
        check("capture 无错误", captureIssues.filter { $0.severity == .error }.isEmpty,
              "\(captureIssues)")

        // body 总量大于会话字节上限 → 警告
        let (_, contradictory) = CaptureConfig.parse([
            "enabled": true,
            "limits": ["bytes": 1000],
            "bodies": ["enabled": true, "single-body": 500, "session-total": 5000],
        ])
        check("矛盾限额给出警告",
              contradictory.contains { $0.path == "capture.bodies.session-total" },
              "\(contradictory)")

        // Rewrite
        let (rewrite, rewriteIssues) = RewriteConfig.parse([
            ["id": "a", "type": "url", "match": "^https://old\\.example\\.com/(.*)$",
             "replace": "https://new.example.com/$1", "hosts": ["old.example.com"]],
            ["id": "b", "kind": "header-request", "match": "^https://example\\.com/",
             "replace": "X-Test: 1"],
            ["id": "a", "type": "url", "match": "^x", "replace": "y"],   // 重复 id
            ["id": "c", "type": "url", "match": "[unclosed", "replace": "y"], // 坏正则
            ["id": "d", "type": "unknown", "match": "x", "replace": "y"],
            // 这个 host 不在 MITM 名单里 → 规则配了也不会生效
            ["id": "e", "type": "url", "match": "^https://blocked\\.other\\.org/",
             "replace": "x", "hosts": ["blocked.other.org"]],
        ] as [[String: Any]])
        check("rewrite 解析条数", rewrite.rules.count == 3, "\(rewrite.rules.map(\.id))")
        check("rewrite 报重复 id", rewriteIssues.contains { $0.message.contains("重复") })
        check("rewrite 报坏正则", rewriteIssues.contains {
            $0.path.hasSuffix(".match") && $0.message.contains("正则")
        })
        check("rewrite 报未知类型", rewriteIssues.contains { $0.message.contains("未知的改写类型") })

        // 编译后匹配
        let compiled = rewrite.compiled()
        let hits = compiled.matched(url: "https://old.example.com/x", host: "old.example.com")
        check("rewrite 命中", hits.map(\.id) == ["a"], "\(hits.map(\.id))")
        check("rewrite host 不匹配则不命中",
              compiled.matched(url: "https://other.com/x", host: "other.com").isEmpty)
        check("rewrite 未覆盖 host 的规则被判不可达",
              rewrite.unreachable(mitm: mitm).map(\.id) == ["e"],
              "\(rewrite.unreachable(mitm: mitm).map(\.id))")
    }

    // MARK: - 构造 ClientHello

    /// 手搓一个合法 ClientHello。测试不依赖任何外部库，也方便构造边界情况。
    private static func buildClientHello(sni: String?,
                                         alpn: [String],
                                         supportedVersions: [UInt16],
                                         ech: Bool = false,
                                         splitAcrossRecords: Bool = false) -> Data {
        var extensions = Data()

        if let sni {
            var entry = Data([0x00])                     // host_name
            let name = Data(sni.utf8)
            entry.append(contentsOf: [UInt8(name.count >> 8), UInt8(name.count & 0xff)])
            entry.append(name)
            var ext = Data([UInt8(entry.count >> 8), UInt8(entry.count & 0xff)])
            ext.append(entry)
            extensions.append(tlsExtension(type: 0x0000, body: ext))
        }

        if !alpn.isEmpty {
            var list = Data()
            for proto in alpn {
                let bytes = Data(proto.utf8)
                list.append(UInt8(bytes.count))
                list.append(bytes)
            }
            var ext = Data([UInt8(list.count >> 8), UInt8(list.count & 0xff)])
            ext.append(list)
            extensions.append(tlsExtension(type: 0x0010, body: ext))
        }

        if !supportedVersions.isEmpty {
            var ext = Data([UInt8(supportedVersions.count * 2)])
            for v in supportedVersions {
                ext.append(contentsOf: [UInt8(v >> 8), UInt8(v & 0xff)])
            }
            extensions.append(tlsExtension(type: 0x002b, body: ext))
        }

        if ech {
            extensions.append(tlsExtension(type: 0xfe0d, body: Data(repeating: 0x00, count: 8)))
        }

        var body = Data([0x03, 0x03])                     // legacy_version = TLS 1.2
        body.append(Data(repeating: 0x00, count: 32))     // random
        body.append(0x00)                                 // session_id 长度
        body.append(contentsOf: [0x00, 0x02, 0x13, 0x01]) // cipher_suites
        body.append(contentsOf: [0x01, 0x00])             // compression_methods
        body.append(contentsOf: [UInt8(extensions.count >> 8),
                                 UInt8(extensions.count & 0xff)])
        body.append(extensions)

        var handshake = Data([0x01])
        let length = body.count
        handshake.append(contentsOf: [UInt8((length >> 16) & 0xff),
                                      UInt8((length >> 8) & 0xff),
                                      UInt8(length & 0xff)])
        handshake.append(body)

        guard splitAcrossRecords, handshake.count > 20 else {
            return record(payload: handshake)
        }
        // 故意在握手消息中间切开，验证跨 record 拼接
        let split = 20
        return record(payload: handshake.prefix(split))
             + record(payload: handshake.suffix(from: split))
    }

    private static func tlsExtension(type: UInt16, body: Data) -> Data {
        var out = Data([UInt8(type >> 8), UInt8(type & 0xff),
                        UInt8(body.count >> 8), UInt8(body.count & 0xff)])
        out.append(body)
        return out
    }

    private static func record(payload: Data) -> Data {
        var out = Data([0x16, 0x03, 0x01,
                        UInt8(payload.count >> 8), UInt8(payload.count & 0xff)])
        out.append(payload)
        return out
    }
}
