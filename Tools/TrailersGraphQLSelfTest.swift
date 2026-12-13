import Foundation

/// trailers 与 GraphQL operation 单元自检（NE 层纯逻辑，不起网络）。
///
/// 覆盖：GraphQL 提取（JSON / 纯 graphql / 批次 / 非 GraphQL 门控）、
/// chunked trailers 解析、HeaderStore 落盘与旧文件兼容、TransactionStore
/// 预览快照、CaptureFilter / RewriteConfig / CaptureConfig 匹配、CaptureReader 旧记录兼容。
///
/// 用法：`./scripts/run-trailers-graphql-selftest.sh`
@main
struct TrailersGraphQLSelfTest {
    nonisolated(unsafe) private static var passed = 0
    nonisolated(unsafe) private static var failed = 0

    private static func check(_ name: String, _ ok: Bool,
                              _ detail: @autoclosure () -> String = "") {
        if ok {
            passed += 1
            print("  PASS  \(name)")
        } else {
            failed += 1
            let extra = detail()
            print("  FAIL  \(name)" + (extra.isEmpty ? "" : "  — \(extra)"))
        }
    }

    private static func operation(_ body: String, _ contentType: String?) -> String? {
        HTTPBodyDecoder.graphqlOperation(body: Data(body.utf8), contentType: contentType)
    }

    static func main() {
        print("== GraphQL operation 提取 ==")
        check("JSON operationName 优先",
              operation(#"{"operationName":"GetUser","query":"query Other { a }"}"#, "application/json") == "GetUser")
        check("JSON 缺 operationName 时从 query 解析 query",
              operation(#"{"query":"query GetUser($id: ID!) { user(id: $id) { name } }"}"#, "application/json") == "GetUser")
        check("JSON query 解析 mutation",
              operation(#"{"query":"mutation UpdateProfile($x: Int) { update(x: $x) { ok } }"}"#, "application/json") == "UpdateProfile")
        check("JSON query 解析 subscription",
              operation(#"{"query":"subscription OnEvent { event { id } }"}"#, "application/json") == "OnEvent")
        check("JSON operationName 空串回落 query 解析",
              operation(#"{"operationName":"  ","query":"query Fallback { a }"}"#, "application/json") == "Fallback")
        check("JSON 匿名 query 不误标",
              operation(#"{"query":"query ($id: ID!) { user(id: $id) { name } }"}"#, "application/json") == nil)
        check("JSON shorthand 不误标",
              operation(#"{"query":"{ user { name } }"}"#, "application/json") == nil)
        check("JSON 非 GraphQL 正文不误标",
              operation(#"{"hello":"world"}"#, "application/json") == nil)
        check("JSON 解析失败返回 nil",
              operation("{not json", "application/json") == nil)
        check("纯 application/graphql 解析命名 operation",
              operation("query GetUser { user { name } }", "application/graphql") == "GetUser")
        check("纯 application/graphql 匿名不标",
              operation("{ user { name } }", "application/graphql") == nil)
        check("纯 graphql fragment 名不算 operation",
              operation("fragment GetUser on User { name }", "application/graphql") == nil)
        check("纯 graphql 带注释与字符集参数",
              operation("# 备注\nmutation DoThing { x }", "application/graphql; charset=utf-8") == "DoThing")
        check("回归：注释里的 query 不抢占真 operation",
              operation("# This query fetches user\nquery GetUser { user { name } }",
                        "application/graphql") == "GetUser")
        check("回归：注释含 query Fake/引号/花括号/圆括号不污染解析",
              operation("# query Fake \" { ( mutation AlsoFake\nmutation RealThing { x }",
                        "application/graphql") == "RealThing")
        check("回归：JSON query 文本前导注释同样跳过",
              operation(##"{"query":"# query Fake \" { (\nquery RealThing { x }"}"##,
                        "application/json") == "RealThing")
        check("回归：仅注释含 query 且正文为匿名 shorthand 时不误标",
              operation("# query Fake { x }\n{ user { name } }",
                        "application/graphql") == nil)
        check("批次去重逗号拼接",
              operation(#"[{"operationName":"GetUser"},{"query":"mutation UpdateProfile { x }"},{"operationName":"GetUser"}]"#,
                        "application/json") == "GetUser,UpdateProfile")
        check("批次全匿名返回 nil",
              operation(#"[{"query":"{ a }"},{"query":"{ b }"}]"#, "application/json") == nil)
        check("text/plain 正文带 query 字样不误标",
              operation("query GetUser { user { name } }", "text/plain") == nil)
        check("无 Content-Type 不误标",
              operation(#"{"operationName":"GetUser"}"#, nil) == nil)
        check("+json 内容类型可识别",
              operation(#"{"operationName":"GetUser"}"#, "application/graphql-response+json") == "GetUser")
        check(" selection 集内字符串中的 query 不抢先",
              operation(#"{"query":"query Real { f(arg: \"query Fake\") }"}"#, "application/json") == "Real")
        check("变量默认值字符串中的 mutation 不抢先",
              operation(#"{"query":"query ($q: String = \"mutation Fake\") { a }"}"#, "application/json") == nil)

        print("== chunked trailers 解析 ==")
        let wire = Data("5\r\nhello\r\n0\r\nGrpc-Status: 0\r\ngrpc-message: ok\r\n\r\n".utf8)
        let trailers = HTTPBodyDecoder.chunkedTrailers(in: wire)
        check("chunkedTrailers 提取 grpc-status",
              trailers.count == 2 && trailers[0].name == "Grpc-Status" && trailers[0].value == "0"
                && trailers[1].name == "grpc-message" && trailers[1].value == "ok",
              "\(trailers)")
        check("无 trailers 的终止块为空",
              HTTPBodyDecoder.chunkedTrailers(in: Data("5\r\nhello\r\n0\r\n\r\n".utf8)).isEmpty)
        var incremental = HTTPBodyDecoder.ChunkedStreamParser()
        var status: HTTPBodyDecoder.ChunkedStreamParser.Status = .needMore
        for byte in wire {
            status = incremental.feed(Data([byte]))
            if status == .malformed { break }
        }
        check("ChunkedStreamParser 逐字节收集 trailers",
              status == .complete && incremental.trailers.count == 2
                && incremental.trailers.first?.value == "0",
              "status=\(status) trailers=\(incremental.trailers)")

        print("== HeaderStore 落盘与旧格式兼容 ==")
        let tmp = URL(fileURLWithPath: NSTemporaryDirectory())
            .appendingPathComponent("trailers-gql-\(UUID().uuidString)", isDirectory: true)
        try? FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmp) }
        let ref = HeaderRef(key: UUID().uuidString, requestCount: 1, responseCount: 1,
                            redactedNames: [])
        check("HeaderRef 旧构造器兼容（trailer 计数默认 0）",
              ref.requestTrailerCount == 0 && ref.responseTrailerCount == 0)
        let headerStore = HeaderStore(
            root: tmp,
            policy: HeaderPolicy(enabled: true, maskSensitive: true))
        let storedRef = headerStore.store(
            request: [(name: "Host", value: "example.com")],
            response: [(name: "Content-Type", value: "application/grpc")],
            requestTrailers: [(name: "X-Req-Trailer", value: "r1")],
            responseTrailers: [(name: "grpc-status", value: "0"),
                               (name: "x-token-secret", value: "hide-me")])
        check("HeaderStore 返回含 trailer 计数的引用",
              storedRef?.requestTrailerCount == 1 && storedRef?.responseTrailerCount == 2,
              "\(String(describing: storedRef))")
        if let storedRef, let loaded = headerStore.load(storedRef) {
            check("落盘 trailers 可读回",
                  loaded.requestTrailers.first?.value == "r1"
                    && loaded.responseTrailers.first?.value == "0")
            check("敏感 trailer 落盘已脱敏",
                  loaded.responseTrailers.last?.value == "***"
                    && loaded.redactedNames.contains("x-token-secret"),
                  "\(loaded.responseTrailers) \(loaded.redactedNames)")
        } else {
            check("落盘 trailers 可读回", false, "load 失败")
        }
        // 旧格式文件：只有 request/response/redactedNames 三键。
        let oldKey = UUID().uuidString
        let oldJSON = #"{"redactedNames":[],"request":[{"name":"Host","value":"example.com"}],"response":[]}"#
        try? Data(oldJSON.utf8).write(to: tmp.appendingPathComponent("\(oldKey).json"))
        let oldLoaded = HeaderStore.load(key: oldKey, root: tmp)
        check("旧格式头文件兼容解码（trailers 为空）",
              oldLoaded != nil && oldLoaded?.requestTrailers.isEmpty == true
                && oldLoaded?.responseTrailers.isEmpty == true,
              "\(String(describing: oldLoaded))")

        print("== TransactionStore 快照 ==")
        let store = TransactionStore()
        let txID = store.begin(
            connectionID: UUID(), streamID: 1, sequence: 0,
            request: HTTPTransaction.Request(
                method: "POST", scheme: "https", host: "api.example.com", port: 443,
                path: "/graphql", userAgent: "test", declaredBodyLength: nil))
        store.update(txID) {
            $0.graphqlOperation = "GetUser,UpdateProfile"
            $0.requestTrailers = [HeaderField(name: "x-req-trailer", value: "r1")]
            $0.responseTrailers = [HeaderField(name: "grpc-status", value: "0"),
                                   HeaderField(name: "cookie", value: "session=abc")]
        }
        let summary = store.snapshot(limit: 10).first ?? [:]
        check("摘要快照含 graphqlOperation 与 trailer 计数",
              summary["graphqlOperation"] as? String == "GetUser,UpdateProfile"
                && summary["requestTrailerCount"] as? Int == 1
                && summary["responseTrailerCount"] as? Int == 2,
              "\(summary)")
        // 无预览时详情兜底脱敏。
        let bareDetail = store.detailSnapshot(txID) ?? [:]
        let bareResp = bareDetail["responseTrailers"] as? [[String: String]]
        check("无预览详情兜底输出脱敏 trailers",
              bareResp?.first?["value"] == "0" && bareResp?.last?["value"] == "***",
              "\(bareDetail)")
        store.storePreview(
            txID,
            requestHeaders: [(name: "Host", value: "api.example.com")],
            responseHeaders: [(name: "Content-Type", value: "application/grpc")],
            requestTrailers: [(name: "x-req-trailer", value: "r1")],
            responseTrailers: [(name: "grpc-status", value: "0"),
                               (name: "cookie", value: "session=abc")],
            headerPolicy: HeaderPolicy(enabled: true, maskSensitive: true))
        let detail = store.detailSnapshot(txID) ?? [:]
        let detailResp = detail["responseTrailers"] as? [[String: String]]
        let detailReq = detail["requestTrailers"] as? [[String: String]]
        check("详情快照含两侧 trailers 且脱敏",
              detailReq?.first?["value"] == "r1"
                && detailResp?.first?["name"] == "grpc-status"
                && detailResp?.last?["value"] == "***"
                && (detail["redactedNames"] as? [String])?.contains("cookie") == true,
              "\(detail)")

        print("== CaptureFilter / RewriteConfig / 配置解析 ==")
        let tx = store.transaction(txID)
        var graphqlFilter = CaptureFilter()
        graphqlFilter.hideApple = false
        graphqlFilter.hideCrashReporters = false
        graphqlFilter.graphqlOperations = ["UpdateProfile"]
        var otherFilter = graphqlFilter
        otherFilter.graphqlOperations = ["OtherOp"]
        var emptyFilter = graphqlFilter
        emptyFilter.graphqlOperations = []
        check("CaptureFilter 按 operation 命中（批次分量）",
              tx != nil && graphqlFilter.matches(tx!))
        check("CaptureFilter operation 未命中不保留",
              tx != nil && !otherFilter.matches(tx!))
        check("CaptureFilter 空 operation 过滤不限制",
              tx != nil && emptyFilter.matches(tx!))
        let bareTxID = store.begin(
            connectionID: UUID(), sequence: 1,
            request: HTTPTransaction.Request(
                method: "GET", scheme: "https", host: "api.example.com", port: 443,
                path: "/plain", userAgent: nil, declaredBodyLength: nil))
        check("CaptureFilter 无 operation 时被 operation 过滤排除",
              store.transaction(bareTxID).map { !graphqlFilter.matches($0) } == true)

        let (captureConfig, _) = CaptureConfig.parse([
            "enabled": true,
            "filter": ["graphql-operations": ["GetUser", " UpdateProfile "]],
        ])
        check("CaptureConfig 解析 graphql-operations",
              captureConfig.filter.graphqlOperations == ["GetUser", "UpdateProfile"],
              "\(captureConfig.filter.graphqlOperations)")

        let (rewriteConfig, rewriteIssues) = RewriteConfig.parse([
            ["id": "gql-body", "type": "body-request", "match": "^https://api\\.example\\.com/graphql$",
             "replace": "inline:REWRITTEN", "hosts": ["api.example.com"],
             "graphql-operations": ["GetUser"]],
            ["id": "plain-hdr", "type": "header-request", "match": "^https://api\\.example\\.com/",
             "replace": "X-A: 1", "hosts": ["api.example.com"]],
        ] as [Any])
        check("RewriteConfig 解析 graphql-operations 无错误", rewriteIssues.isEmpty,
              "\(rewriteIssues)")
        let ruleSet = rewriteConfig.compiled()
        let noOp = ruleSet.matched(url: "https://api.example.com/graphql", host: "api.example.com")
        check("未就绪正文时 operation 限定规则不命中",
              !noOp.contains { $0.id == "gql-body" } && noOp.contains { $0.id == "plain-hdr" },
              "\(noOp.map(\.id))")
        let withOp = ruleSet.matched(url: "https://api.example.com/graphql", host: "api.example.com",
                                     graphqlOperation: "GetUser,Other")
        check("operation 命中时限定规则生效（批次分量）",
              withOp.contains { $0.id == "gql-body" }, "\(withOp.map(\.id))")
        let wrongOp = ruleSet.matched(url: "https://api.example.com/graphql", host: "api.example.com",
                                      graphqlOperation: "DeleteUser")
        check("operation 不命中时限定规则不生效",
              !wrongOp.contains { $0.id == "gql-body" }, "\(wrongOp.map(\.id))")
        check("hasOperationScopedMatch 按 URL/host 判定",
              ruleSet.hasOperationScopedMatch(url: "https://api.example.com/graphql", host: "api.example.com")
                && !ruleSet.hasOperationScopedMatch(url: "https://other.example.com/graphql", host: "other.example.com"))

        print("== CaptureReader 旧/新记录兼容 ==")
        let oldRecordJSON = """
        {"sequence":1,"method":"GET","scheme":"https","host":"api.example.com","port":443,\
        "path":"/plain","startedAt":"2026-01-01T00:00:00Z","bytesUp":10,"bytesDown":20}
        """
        let isoDecoder = JSONDecoder()
        isoDecoder.dateDecodingStrategy = .iso8601
        let oldRecord = try? isoDecoder.decode(CaptureRecord.self, from: Data(oldRecordJSON.utf8))
        check("旧会话记录兼容（graphqlOperation 为 nil）",
              oldRecord != nil && oldRecord?.graphqlOperation == nil,
              "\(String(describing: oldRecord))")
        let newRecordJSON = """
        {"sequence":2,"method":"POST","scheme":"https","host":"api.example.com","port":443,\
        "path":"/graphql","startedAt":"2026-01-01T00:00:00Z","bytesUp":10,"bytesDown":20,\
        "graphqlOperation":"GetUser",\
        "headers":{"requestCount":1,"responseCount":1,"redactedNames":[],\
        "requestTrailerCount":1,"responseTrailerCount":2}}
        """
        let newRecord = try? isoDecoder.decode(CaptureRecord.self, from: Data(newRecordJSON.utf8))
        check("新会话记录读出 graphqlOperation 与 trailer 计数",
              newRecord?.graphqlOperation == "GetUser"
                && newRecord?.headers?.requestTrailerCount == 1
                && newRecord?.headers?.responseTrailerCount == 2,
              "\(String(describing: newRecord))")

        // 写入侧往返：Recorder 落盘后 Reader 读回 operation。
        let captureRoot = tmp.appendingPathComponent("sessions", isDirectory: true)
        let recorder = CaptureRecorder(root: captureRoot)
        _ = try? recorder.start(limits: CaptureLimits(seconds: 0, requests: 0, bytes: 0))
        let outcome = recorder.append(store.transaction(txID)!)
        let records = CaptureReader.records(in: captureRoot.appendingPathComponent(
            recorder.current?.name ?? ""))
        check("Recorder 落盘记录含 graphqlOperation",
              outcome == .recorded
                && records.first?.graphqlOperation == "GetUser,UpdateProfile",
              "outcome=\(outcome) records=\(records.map { $0.graphqlOperation ?? "nil" })")
        recorder.stop()

        print("== CaptureFilter 多维表达式 ==")
        var probe = CaptureFilterProbe()
        probe.url = "https://api.example.com/users?id=42"
        probe.host = "api.example.com"
        probe.query = "id=42"
        probe.method = "GET"
        probe.scheme = "https"
        probe.status = 200
        probe.durationMs = 1500
        probe.responseBodySize = 2048
        probe.requestBodySize = 0
        probe.processName = "curl"
        probe.responseHeaders = ["Content-Type: application/json", "Authorization: Bearer token-123"]

        var byResponseHeader = CaptureFilter()
        byResponseHeader.hideApple = false
        byResponseHeader.hideCrashReporters = false
        byResponseHeader.responseHeaderContains = "bearer token"
        check("按响应头包含命中", byResponseHeader.matches(probe: probe))
        byResponseHeader.responseHeaderContains = "x-missing"
        check("按响应头包含未命中排除", !byResponseHeader.matches(probe: probe))

        var byDuration = CaptureFilter()
        byDuration.hideApple = false
        byDuration.hideCrashReporters = false
        byDuration.minDurationMs = 1000
        check("按时长大于阈值命中", byDuration.matches(probe: probe))
        byDuration.minDurationMs = 2000
        check("按时长大于阈值未命中排除", !byDuration.matches(probe: probe))

        var bySize = CaptureFilter()
        bySize.hideApple = false
        bySize.hideCrashReporters = false
        bySize.minResponseBodyBytes = 1024
        bySize.maxResponseBodyBytes = 4096
        check("按正文大小区间命中", bySize.matches(probe: probe))
        bySize.maxResponseBodyBytes = 1024
        check("按正文大小区间未命中排除", !bySize.matches(probe: probe))

        var orFilter = CaptureFilter()
        orFilter.hideApple = false
        orFilter.hideCrashReporters = false
        orFilter.logic = .or
        orFilter.hostContains = "other.example.com"
        orFilter.minDurationMs = 1000
        check("OR 组合任一维度命中即保留", orFilter.matches(probe: probe))
        orFilter.minDurationMs = 5000
        check("OR 组合全未命中排除", !orFilter.matches(probe: probe))

        var byProcess = CaptureFilter()
        byProcess.hideApple = false
        byProcess.hideCrashReporters = false
        byProcess.processNameContains = "CURL"
        check("按发起应用包含命中", byProcess.matches(probe: probe))
        byProcess.processNameContains = "safari"
        check("按发起应用包含未命中排除", !byProcess.matches(probe: probe))

        var byClass = CaptureFilter()
        byClass.hideApple = false
        byClass.hideCrashReporters = false
        byClass.statusClass = "2xx"
        check("按状态码段命中", byClass.matches(probe: probe))
        byClass.statusClass = "5xx"
        check("按状态码段未命中排除", !byClass.matches(probe: probe))

        // 保存过滤器 Codable 往返
        var savedFilter = CaptureFilter()
        savedFilter.logic = .or
        savedFilter.minDurationMs = 1000
        savedFilter.responseHeaderContains = "token"
        let saved = SavedCaptureFilter(name: "慢请求", filter: savedFilter)
        if let data = try? JSONEncoder().encode([saved]),
           let decoded = try? JSONDecoder().decode([SavedCaptureFilter].self, from: data) {
            check("保存过滤器往返", decoded.first == saved)
        } else {
            check("保存过滤器往返", false)
        }

        print("")
        print(failed == 0 ? "全部通过（\(passed)）" : "失败 \(failed) / 通过 \(passed)")
        exit(failed == 0 ? 0 : 1)
    }
}
