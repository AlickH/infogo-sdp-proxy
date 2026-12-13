import Foundation
import Darwin

/// MITM 数据路径自检：**客户端 TLS → MITM → 上游 TLS → 源站** 全链路。
///
/// 用真实的两段 TLS 验证 `MITMInterceptor`：
///
/// ```text
/// Python 客户端 ──TLS(信任测试 CA)──▶ MITM 拦截器 ──TLS(信任源站 CA)──▶ Python HTTPS 源站
/// ```
///
/// 与 `run-mitm-proxy-selftest.sh` 的区别：那个测的是「TLS 服务端 + HTTP 引擎 +
/// 明文上游」；这个测的是**上游也重新做了 TLS**——只有这样才能和真实 HTTPS
/// 源站通信。两段 TLS 都成功，才说明数据路径可用。
///
/// 用法：`./scripts/run-mitm-datapath-selftest.sh`
@main
struct MITMDataPathSelfTest {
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

    static func main() {
        setvbuf(stdout, nil, _IONBF, 0)   // 崩在中间时也要能看到已打印的步骤
        print("== 准备 ==")
        guard let workspace = Workspace.prepare() else {
            print("  FAIL  准备工作目录/证书"); exit(1)
        }
        defer { workspace.cleanup() }

        guard let ca = MITMTLSGenerateCA(nil) as? [String: Data],
              let caCert = ca["certDER"], let caKey = ca["keyDER"],
              let caPEM = ca["certPEM"] else {
            print("  FAIL  生成 MITM CA"); exit(1)
        }
        let trustPath = workspace.root.appendingPathComponent("mitm-ca.pem").path
        let keyPEMPath = workspace.root.appendingPathComponent("mitm-ca-key.pem").path
        try? caPEM.write(to: URL(fileURLWithPath: trustPath))
        // i2d_PrivateKey 对 EC 私钥输出 SEC1，PEM 标签必须匹配。
        if let keyDER = ca["keyDER"] {
            let base64 = keyDER.base64EncodedString(options: [.lineLength64Characters,
                                                              .endLineWithLineFeed])
            let pem = Data("-----BEGIN EC PRIVATE KEY-----\n\(base64)\n-----END EC PRIVATE KEY-----\n".utf8)
            try? pem.write(to: URL(fileURLWithPath: keyPEMPath))
        }
        check("MITM CA 就绪", true)

        guard let origin = workspace.startOrigin(port: 0) else {
            print("  FAIL  启动 HTTPS 源站"); exit(1)
        }
        defer { origin.stop() }
        check("HTTPS 源站就绪 :\(origin.port)", true)

        let h2Origin = workspace.startH2Origin()
        defer { h2Origin?.stop() }
        check("TLS h2 源站就绪", h2Origin != nil,
              h2Origin.map { ":\($0.port)" } ?? "H2_ORIGIN_BIN 未设置/启动失败")

        // 走 MITMRuntime（而不是直接调拦截器）：这样同时覆盖配置解析、CA 加载、
        // 抓包会话创建与注入。
        let captureRoot = workspace.root.appendingPathComponent("capture", isDirectory: true)
        let cfg: [String: Any] = [
            "mitm": [
                "enabled": true,
                "ca-trusted": true,
                "hostname": ["spike.example.com"],
                "ca-cert-path": trustPath,
                "ca-key-path": keyPEMPath,
                // 源站是自签证书：显式信任它作为上游根（不 skip-verify），
                // 这条同时覆盖 upstream-ca-path 的实现。
                "upstream-ca-path": workspace.root
                    .appendingPathComponent("origin.pem").path,
                "script-request": "function processRequest(ctx) { ctx.headers['X-Script'] = 'yes'; return ctx; }",
                "script-response": "function processResponse(ctx) { ctx.headers['X-Script-Resp'] = 'yes'; return ctx; }",
            ],
            "rewrite": [
                ["id": "url1", "type": "url",
                 "match": "^https://spike\\.example\\.com/orig$",
                 "replace": "https://spike.example.com/index.html",
                 "hosts": ["spike.example.com"]],
                ["id": "url2", "type": "url",
                 "match": "^https://spike\\.example\\.com/other$",
                 "replace": "https://other.example.com/other-path",
                 "hosts": ["spike.example.com"]],
                ["id": "hdr1", "type": "header-request",
                 "match": "^https://spike\\.example\\.com/",
                 "replace": "X-Mitm-Test: 1", "hosts": ["spike.example.com"]],
                ["id": "rh1", "type": "header-response",
                 "match": "^https://spike\\.example\\.com/",
                 "replace": "X-Rewritten: yes", "hosts": ["spike.example.com"]],
                // 值为空 = 删除头：请求侧删 User-Agent，响应侧删源站的 X-Origin
                ["id": "hdr-del", "type": "header-request",
                 "match": "^https://spike\\.example\\.com/",
                 "replace": "User-Agent:", "hosts": ["spike.example.com"]],
                ["id": "rh-del", "type": "header-response",
                 "match": "^https://spike\\.example\\.com/",
                 "replace": "X-Origin:", "hosts": ["spike.example.com"]],
                ["id": "br1", "type": "body-response",
                 "match": "^https://spike\\.example\\.com/rewrite-body$",
                 "replace": "inline:REWRITTEN-BODY",
                 "hosts": ["spike.example.com"]],
                ["id": "bq1", "type": "body-request",
                 "match": "^https://spike\\.example\\.com/rewrite-request$",
                 "replace": "inline:REWRITTEN-REQUEST",
                 "hosts": ["spike.example.com"]],
                ["id": "gql1", "type": "body-request",
                 "match": "^https://spike\\.example\\.com/graphql$",
                 "replace": "inline:GQL-REWRITTEN",
                 "hosts": ["spike.example.com"],
                 "graphql-operations": ["GetUser"]],
                ["id": "local1", "type": "map-local",
                 "match": "^https://spike\\.example\\.com/local$",
                 "replace": "inline:LOCAL-OK", "hosts": ["spike.example.com"]],
            ],
            "capture": [
                "enabled": true,
                "limits": ["seconds": 60, "requests": 10, "bytes": 1048576],
                "bodies": ["enabled": true, "single-body": 65536,
                           "session-total": 262144],
                "headers": ["enabled": true],
                "retention-days": 1,
            ],
        ]
        // 请求级出口覆盖：这条规则命中后，上游工厂必须收到 "DIRECT"。
        let ruleLines = ["URL-REGEX,^https://spike\\.example\\.com/orig$,DIRECT"]
        let runtime = MITMRuntime(cfg: cfg, ruleLines: ruleLines, sessionsRoot: captureRoot,
                                  skipUpstreamVerify: false,
                                  log: { message in print("    [mitm] \(message)") })
        check("运行时可用", runtime.isActive,
              "\(runtime.issues.map(\.description))")
        guard runtime.isActive else { exit(1) }
        check("抓包会话目录已创建", runtime.captureSessionDirectory != nil)

        guard let listener = Listener() else {
            print("  FAIL  监听回环端口"); exit(1)
        }
        defer { listener.close() }
        check("拦截器监听就绪 :\(listener.port)", true)

        let upstreamCount = Counter()
        let serverResults = ResultsList()
        let egressOverrides = StringList()
        let dialedHosts = StringList()

        /// 服务端接一条连接并跑 MITM；返回 Python 客户端的 JSON。
        func serveOnce(path: String, postBody: String? = nil,
                       originPort: UInt16? = nil,
                       host: String = "spike.example.com") -> [String: Any]? {
            let sem = DispatchSemaphore(value: 0)
            let box = ResultBox()
            DispatchQueue.global().async {
                defer { sem.signal() }
                var addr = sockaddr()
                var length = socklen_t(MemoryLayout<sockaddr>.size)
                let clientFD = accept(listener.fd, &addr, &length)
                guard clientFD >= 0 else { return }
                defer { close(clientFD) }
                let inner = DispatchSemaphore(value: 0)
                Task {
                    let ok = await runtime.intercept(
                        clientFD: clientFD, host: host, port: 443, poolEgressID: "DIRECT",
                        dialUpstream: { upstreamHost, _, override in
                            upstreamCount.increment()
                            dialedHosts.append(upstreamHost)
                            egressOverrides.append(override ?? "-")
                            return try TestTCPProxyStream.connect(
                                host: "127.0.0.1",
                                port: originPort ?? origin.port)
                        })
                    box.set(ok)
                    inner.signal()
                }
                inner.wait()
            }
            let client: [String: Any]?
            if let postBody {
                client = workspace.runClientPost(
                    port: listener.port, trustPath: trustPath,
                    serverName: host, path: path, body: postBody)
            } else {
                client = workspace.runClient(
                    port: listener.port, trustPath: trustPath,
                    serverName: host, path: path)
            }
            sem.wait()
            serverResults.append(box.value)
            return client
        }

        /// POST 指定 Content-Type 与正文（GraphQL/trailers 用例共用）。
        func serveOnceGraphQL(path: String, body: String, contentType: String,
                              originPort: UInt16? = nil,
                              host: String = "spike.example.com") -> [String: Any]? {
            let sem = DispatchSemaphore(value: 0)
            let box = ResultBox()
            DispatchQueue.global().async {
                defer { sem.signal() }
                var addr = sockaddr()
                var length = socklen_t(MemoryLayout<sockaddr>.size)
                let clientFD = accept(listener.fd, &addr, &length)
                guard clientFD >= 0 else { return }
                defer { close(clientFD) }
                let inner = DispatchSemaphore(value: 0)
                Task {
                    let ok = await runtime.intercept(
                        clientFD: clientFD, host: host, port: 443, poolEgressID: "DIRECT",
                        dialUpstream: { _, _, _ in
                            try TestTCPProxyStream.connect(
                                host: "127.0.0.1",
                                port: originPort ?? origin.port)
                        })
                    box.set(ok)
                    inner.signal()
                }
                inner.wait()
            }
            let client = workspace.runGraphQLClient(
                port: listener.port, trustPath: trustPath,
                serverName: host, path: path, body: body, contentType: contentType)
            sem.wait()
            serverResults.append(box.value)
            return client
        }

        func lastTransaction(path: String) -> HTTPTransaction? {
            runtime.transactions.all().last { $0.request.path == path }
        }

        print("== 两段 TLS 全链路 + 改写 ==")
        let first = serveOnce(path: "/orig")
        check("客户端拿到源站响应",
              first?["ok"] as? Bool == true
                && (first?["body"] as? String)?.contains("ORIGIN-OK") == true,
              "\(String(describing: first))")
        check("客户端看到的证书由 MITM CA 签发",
              (first?["issuer"] as? String)?.contains("SDP MITM") == true,
              "\(String(describing: first?["issuer"]))")
        check("拦截器报告成功", serverResults.values.first == true,
              "\(serverResults.values)")

        // URL 改写：/orig → /index.html，源站侧应看到改写后的路径
        check("URL 改写生效",
              (first?["body"] as? String)?.contains("path=/index.html") == true,
              "\(String(describing: first?["body"]))")
        // 请求头改写：源站应收到 X-Mitm-Test: 1
        check("请求头改写生效",
              (first?["body"] as? String)?.contains("hdr=1") == true,
              "\(String(describing: first?["body"]))")
        // 响应头改写：客户端应看到 X-Rewritten
        let headers = first?["headers"] as? [String: String]
        check("响应头改写生效", headers?["x-rewritten"] == "yes",
              "\(String(describing: headers))")
        check("QuickJS 请求脚本生效",
              (first?["body"] as? String)?.contains("script=yes") == true,
              "\(String(describing: first?["body"]))")
        check("QuickJS 响应脚本生效",
              headers?["x-script-resp"] == "yes",
              "\(String(describing: headers))")
        // 值为空的头改写 = 删除：请求头在源站侧消失，响应头在客户端侧消失
        check("请求头删除生效",
              (first?["body"] as? String)?.contains("ua=-") == true,
              "\(String(describing: first?["body"]))")
        check("响应头删除生效", headers?["x-origin"] == nil,
              "\(String(describing: headers))")

        let firstUpstreamCount = upstreamCount.value
        check("放行的请求走了上游", firstUpstreamCount == 1,
              "count=\(firstUpstreamCount)")
        check("URL 规则的 DIRECT 策略传到上游工厂",
              egressOverrides.values.first == "DIRECT",
              "\(egressOverrides.values)")

        // Map Local：不建上游连接，直接回本地内容
        let second = serveOnce(path: "/local")
        check("Map Local 返回本地内容",
              (second?["body"] as? String) == "LOCAL-OK",
              "\(String(describing: second?["body"]))")
        check("Map Local 不建立上游连接",
              upstreamCount.value == firstUpstreamCount,
              "count=\(upstreamCount.value)")

        // 跨域 URL 改写：上游必须拨到改写后的域名（而不是连接时的 SNI）
        let third = serveOnce(path: "/other")
        check("跨域改写后源站收到新路径",
              (third?["body"] as? String)?.contains("path=/other-path") == true,
              "\(String(describing: third?["body"]))")
        check("跨域改写后拨号目标是新域名",
              dialedHosts.values.last == "other.example.com",
              "\(dialedHosts.values)")

        let transactions = runtime.transactions.all()
        check("事务已记录", transactions.count == 3, "count=\(transactions.count)")
        if let transaction = transactions.first {
            check("事务状态码 200", transaction.response?.status == 200,
                  "\(String(describing: transaction.response?.status))")
            check("事务字节非零", transaction.bytesDown > 0 && transaction.bytesUp > 0,
                  "up=\(transaction.bytesUp) down=\(transaction.bytesDown)")
            check("事务记录改写备注",
                  transaction.notes.contains { $0.hasPrefix("url-rewrite:url1") }
                    && transaction.notes.contains { $0.hasPrefix("header-rewrite:hdr1") },
                  "\(transaction.notes)")
        }

        // 磁盘会话：通过读侧把记录/body/头读回来——写入→读回的完整闭环
        if let sessionDir = runtime.captureSessionDirectory {
            let records = CaptureReader.records(in: sessionDir)
            check("会话落盘三条记录", records.count == 3, "count=\(records.count)")
            let upstreamRecord = records.first { $0.url.contains("/index.html") }
            if let record = upstreamRecord {
                let detail = CaptureReader.detail(of: record, in: sessionDir)
                check("记录状态码 200", record.status == 200,
                      "\(String(describing: record.status))")
                check("落盘 body 可回读",
                      detail.responseBodyText?.contains("ORIGIN-OK") == true,
                      "\(String(describing: detail.responseBodyText))")
                check("落盘请求头可回读",
                      detail.headers?.requestValue("Host") == "spike.example.com",
                      "\(String(describing: detail.headers?.requestValue("Host")))")
            } else {
                check("记录状态码 200", false, "找不到 /index.html 的记录")
            }
            let files = (try? FileManager.default.contentsOfDirectory(atPath: sessionDir.path)) ?? []
            check("会话目录含 meta.json", files.contains("meta.json"), "\(files)")

            // HAR 导出走读侧 API（主 App 的抓包页用的就是这条路），
            // 顺带确认 body 也进了 HAR。
            let details = CaptureReader.details(in: sessionDir)
            let har = HARExport.export(details: details)
            let harJSON = (try? JSONSerialization.jsonObject(with: har)) as? [String: Any]
            let entries = (harJSON?["log"] as? [String: Any])?["entries"] as? [[String: Any]]
            check("HAR 导出行数", entries?.count == 3, "count=\(entries?.count ?? -1)")
            let hasBody = entries?.contains { entry in
                ((entry["response"] as? [String: Any])?["content"] as? [String: Any])?["text"]
                    != nil
            } ?? false
            check("HAR 含响应 body", hasBody)
        }

        // 响应体替换：长度已知、未压缩的正文被替换，Content-Length 同步更新
        let bodyRewrite = serveOnce(path: "/rewrite-body")
        check("响应体替换生效",
              bodyRewrite?["body"] as? String == "REWRITTEN-BODY",
              "\(String(describing: bodyRewrite?["body"]))")
        let bodyHeaders = bodyRewrite?["headers"] as? [String: String]
        check("替换后 Content-Length 更新",
              bodyHeaders?["content-length"] == "14",
              "\(String(describing: bodyHeaders?["content-length"]))")

        // 请求体替换：POST + Expect: 100-continue，body 必须被替换后发给上游
        let reqRewrite = serveOnce(path: "/rewrite-request",
                                   postBody: "ORIGINAL-REQUEST")
        check("请求体替换生效",
              (reqRewrite?["body"] as? String)?.contains("body=REWRITTEN-REQUEST") == true,
              "\(String(describing: reqRewrite?["body"]))")
        check("请求体替换后长度一致",
              (reqRewrite?["body"] as? String)?.contains("len=17") == true,
              "\(String(describing: reqRewrite?["body"]))")
        check("Expect 100 由引擎先回",
              (reqRewrite?["interim"] as? String)?.contains("100 Continue") == true,
              "\(String(describing: reqRewrite?["interim"]))")

        print("== GraphQL operation（h1 POST） ==")
        let gqlHit = serveOnceGraphQL(
            path: "/graphql",
            body: #"{"operationName":"GetUser","query":"query X { a }"}"#,
            contentType: "application/json")
        check("GraphQL operation 命中改写规则（GetUser 正文被替换）",
              (gqlHit?["body"] as? String)?.contains("GQL-REWRITTEN") == true,
              "\(String(describing: gqlHit?["body"]))")
        check("事务记录 graphqlOperation=GetUser",
              lastTransaction(path: "/graphql")?.graphqlOperation == "GetUser",
              "\(String(describing: lastTransaction(path: "/graphql")?.graphqlOperation))")

        let gqlMiss = serveOnceGraphQL(
            path: "/graphql",
            body: #"{"query":"mutation UpdateProfile { update { ok } }"}"#,
            contentType: "application/json")
        check("operation 不命中时改写规则不生效（原正文送达源站）",
              (gqlMiss?["body"] as? String)?.contains("UpdateProfile") == true,
              "\(String(describing: gqlMiss?["body"]))")
        check("事务记录 graphqlOperation=UpdateProfile（query 解析）",
              lastTransaction(path: "/graphql")?.graphqlOperation == "UpdateProfile",
              "\(String(describing: lastTransaction(path: "/graphql")?.graphqlOperation))")

        _ = serveOnceGraphQL(
            path: "/gql-text",
            body: "subscription OnEvent { event { id } }",
            contentType: "application/graphql")
        check("纯 application/graphql 提取 subscription",
              lastTransaction(path: "/gql-text")?.graphqlOperation == "OnEvent",
              "\(String(describing: lastTransaction(path: "/gql-text")?.graphqlOperation))")

        _ = serveOnceGraphQL(
            path: "/gql-batch",
            body: #"[{"operationName":"Alpha"},{"query":"query Beta { b }"},{"operationName":"Alpha"}]"#,
            contentType: "application/json")
        check("JSON 批次提取去重拼接",
              lastTransaction(path: "/gql-batch")?.graphqlOperation == "Alpha,Beta",
              "\(String(describing: lastTransaction(path: "/gql-batch")?.graphqlOperation))")

        _ = serveOnceGraphQL(
            path: "/gql-none",
            body: #"{"hello":"world"}"#,
            contentType: "application/json")
        check("非 GraphQL JSON 不误标",
              lastTransaction(path: "/gql-none")?.graphqlOperation == nil,
              "\(String(describing: lastTransaction(path: "/gql-none")?.graphqlOperation))")

        _ = serveOnceGraphQL(
            path: "/gql-plain",
            body: "query GetUser { user { name } }",
            contentType: "text/plain")
        check("text/plain 带 query 字样不误标",
              lastTransaction(path: "/gql-plain")?.graphqlOperation == nil,
              "\(String(describing: lastTransaction(path: "/gql-plain")?.graphqlOperation))")

        print("== chunked 响应 trailers（h1 上游） ==")
        let chunkedResp = serveOnce(path: "/chunked-trailers")
        check("客户端仍收到原始 chunked 流（含 trailers 行）",
              (chunkedResp?["body"] as? String)?.contains("X-Resp-Trailer: yes") == true,
              "\(String(describing: chunkedResp?["body"]))")
        let chunkedTx = lastTransaction(path: "/chunked-trailers")
        check("事务记录 responseTrailers",
              chunkedTx?.responseTrailers.contains {
                  $0.name.lowercased() == "x-resp-trailer" && $0.value == "yes"
              } == true,
              "\(String(describing: chunkedTx?.responseTrailers))")

        // BoringTLS 的「自定义上游根」单独验一次：这条路径不走 MITM，
        // 出问题时能直接定位到 TLS 层（VM 验收里它报过 verify context 错误）。
        print("== HTTP/2 下游 ==")
        let h2Result = testHTTP2(runtime: runtime, listener: listener,
                                 originPort: origin.port,
                                 trustPath: trustPath,
                                 host: "spike.example.com")
        check("h2: 200 且响应体正确", h2Result.ok, h2Result.detail)

        print("== HTTP/2（curl/nghttp2）==")
        let curlH2 = testHTTP2WithCurl(runtime: runtime, listener: listener,
                                       originPort: origin.port,
                                       trustPath: trustPath,
                                       host: "spike.example.com")
        check("h2 curl 200 + 响应体", curlH2.ok, curlH2.detail)

        let h2Large = testHTTP2WithCurl(runtime: runtime, listener: listener,
                                        originPort: origin.port,
                                        trustPath: trustPath,
                                        host: "spike.example.com",
                                        path: "/large")
        check("h2 大 body 完整性", h2Large.ok, h2Large.detail)
        let h2Stream = testHTTP2WithCurl(runtime: runtime, listener: listener,
                                         originPort: origin.port,
                                         trustPath: trustPath,
                                         host: "spike.example.com",
                                         path: "/stream")
        check("h2 chunked 流式", h2Stream.detail.contains("EVENT-2"),
              h2Stream.detail)

        print("== HTTP/2 全流式请求体与消费驱动背压 ==")
        // 3 MiB > 单流 2 MiB 初始接收窗口：强制触发消费驱动 WINDOW_UPDATE 背压循环
        let h2Upload3M = testHTTP2StreamingUpload(runtime: runtime, listener: listener,
                                                  originPort: origin.port,
                                                  trustPath: trustPath,
                                                  host: "spike.example.com",
                                                  path: "/upload-sha",
                                                  byteCount: 3 * 1024 * 1024,
                                                  omitContentLength: false)
        check("h2 3MiB 超窗口流式上传（消费驱动背压）", h2Upload3M.ok, h2Upload3M.detail)

        // 无 Content-Length 流式上传（H2 → HTTP1Engine chunked 注入 → H2 上游解 chunked + 即时 END_STREAM）
        if let h2Origin {
            let h2ToH2Post = testHTTP2StreamingUpload(runtime: runtime, listener: listener,
                                                      originPort: h2Origin.port,
                                                      trustPath: trustPath,
                                                      host: "spike.example.com",
                                                      path: "/echo",
                                                      byteCount: 256 * 1024,
                                                      omitContentLength: false)
            check("h2→h2 带 Content-Length POST 即时 END_STREAM", h2ToH2Post.ok, h2ToH2Post.detail)

            let h2ToH2Chunked = testHTTP2StreamingUpload(runtime: runtime, listener: listener,
                                                         originPort: h2Origin.port,
                                                         trustPath: trustPath,
                                                         host: "spike.example.com",
                                                         path: "/echo",
                                                         byteCount: 256 * 1024,
                                                         omitContentLength: true)
            check("h2→h2 无 Content-Length chunked 流式上传", h2ToH2Chunked.ok, h2ToH2Chunked.detail)
        }

        print("== 上游根证书 ==")
        if let originPEM = try? Data(contentsOf: workspace.root
            .appendingPathComponent("origin.pem")),
           let originCA = MITMTLSCertificateDERFromPEM(originPEM, nil) {
            let options = BoringTLSOptions()
            options.serverName = "spike.example.com"
            options.alpn = ["http/1.1"]
            options.rootCADER = originCA
            let semaphore = DispatchSemaphore(value: 0)
            let connected = ResultBox()
            let base = try? TestTCPProxyStream.connect(host: "127.0.0.1",
                                                        port: origin.port)
            if let base {
                BoringTLSStream.connect(base: base, options: options,
                                        queue: .global()) { result in
                    if case .success = result { connected.set(true) }
                    semaphore.signal()
                }
                semaphore.wait()
            }
            check("BoringTLS 用自定义根握手成功", connected.value)
        } else {
            check("BoringTLS 用自定义根握手成功", false, "origin.pem 读取失败")
        }

        print("== 上游 HTTP/2（TLS/ALPN） ==")
        if let h2Origin {
            let h2a = serveOnce(path: "/mitm-h2", originPort: h2Origin.port)
            let bodyA = h2a?["body"] as? String ?? ""
            check("上游 h2 响应", bodyA.contains("H2-ORIGIN-OK")
                  && bodyA.contains("proto=HTTP/2.0"), bodyA)
            check("上游 h2 请求头改写", bodyA.contains("hdr=1"), bodyA)
            let h2b = serveOnce(path: "/mitm-h2", originPort: h2Origin.port)
            let bodyB = h2b?["body"] as? String ?? ""
            let remoteA = bodyA.split(separator: " ").first { $0.hasPrefix("remote=") }
            let remoteB = bodyB.split(separator: " ").first { $0.hasPrefix("remote=") }
            check("上游 h2 连接复用", remoteA != nil && remoteA == remoteB,
                  "\(remoteA ?? "nil") vs \(remoteB ?? "nil")")
        } else {
            check("上游 h2 响应", false, "无 h2 源站")
        }

        print("== HTTP/2 trailers 全链路 ==")
        if let h2Origin {
            let trailersResult = testHTTP2Trailers(
                runtime: runtime, listener: listener, originPort: h2Origin.port,
                trustPath: trustPath, host: "spike.example.com")
            check("下游收到 trailing HEADERS 且含 grpc-status=0",
                  trailersResult.ok, trailersResult.detail)
            let grpcTx = lastTransaction(path: "/grpc")
            check("事务记录请求 trailers",
                  grpcTx?.requestTrailers.contains {
                      $0.name == "x-request-trailer" && $0.value == "req-yes"
                  } == true,
                  "\(String(describing: grpcTx?.requestTrailers))")
            check("事务记录响应 trailers（grpc-status）",
                  grpcTx?.responseTrailers.contains {
                      $0.name.lowercased() == "grpc-status" && $0.value == "0"
                  } == true,
                  "\(String(describing: grpcTx?.responseTrailers))")
            if let grpcTx {
                let detail = runtime.transactions.detailSnapshot(grpcTx.id) ?? [:]
                let respTrailers = detail["responseTrailers"] as? [[String: String]]
                check("详情 IPC 含 responseTrailers",
                      respTrailers?.contains {
                          $0["name"]?.lowercased() == "grpc-status" && $0["value"] == "0"
                      } == true,
                      "\(String(describing: detail["responseTrailers"]))")
            }
        } else {
            check("下游收到 trailing HEADERS 且含 grpc-status=0", false, "无 h2 源站")
        }

        print("== 接管裁决（MSG_PEEK，不消费字节） ==")
        testDecision(workspace: workspace, certPath: trustPath, keyPath: keyPEMPath)
        testCABootstrap(workspace: workspace)
        testCaptureLifecycle(workspace: workspace)

        print("")
        print(failed == 0 ? "全部通过（\(passed)）" : "失败 \(failed) / 通过 \(passed)")
        exit(failed == 0 ? 0 : 1)
    }

    // MARK: - 工作目录：CSV/证书/进程

    /// 准备证书、启动 HTTPS 源站、跑 Python 客户端。
    final class Workspace: @unchecked Sendable {
        let root: URL
        private var processes: [Process] = []

        private init(root: URL) { self.root = root }

        static func prepare() -> Workspace? {
            let root = URL(fileURLWithPath: NSTemporaryDirectory())
                .appendingPathComponent("mitm-datapath-\(UUID().uuidString)", isDirectory: true)
            try? FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
            let workspace = Workspace(root: root)
            guard workspace.generateOriginCertificate() else { return nil }
            return workspace
        }

        /// 源站自签证书（客户端侧 BoringTLS 用 skipVerify，所以只需要能用）。
        private func generateOriginCertificate() -> Bool {
            let cert = root.appendingPathComponent("origin.pem").path
            let key = root.appendingPathComponent("origin-key.pem").path
            let process = Process()
            process.executableURL = URL(fileURLWithPath: "/usr/bin/env")
            process.arguments = [
                "openssl", "req", "-x509", "-newkey", "rsa:2048",
                "-keyout", key, "-out", cert, "-days", "1", "-nodes",
                "-subj", "/O=SDP Test/CN=origin.example.com",
                // 跨域改写测试会拨 other.example.com，SAN 里要能验过。
                "-addext", "subjectAltName=DNS:spike.example.com,DNS:other.example.com",
            ]
            process.standardOutput = Pipe()
            process.standardError = Pipe()
            do { try process.run() } catch { return false }
            process.waitUntilExit()
            return process.terminationStatus == 0
        }

        struct Origin {
            let port: UInt16
            let process: Process
            func stop() { process.terminate() }
        }

        static let originScript = """
import gzip, hashlib, http.server, ssl, sys, time
cert, key, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        hdr = self.headers.get('X-Mitm-Test') or '-'
        if self.path.startswith('/large'):
            size = 200_000
            body = (b'0123456789abcdef' * (size // 16 + 1))[:size]
            self.send_response(200)
            self.send_header('Content-Type', 'application/octet-stream')
            self.send_header('X-Sha256', hashlib.sha256(body).hexdigest())
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path == '/gzip':
            body = gzip.compress(b'GZIP-OK ' * 2000)
            self.send_response(200)
            self.send_header('Content-Type', 'text/plain')
            self.send_header('Content-Encoding', 'gzip')
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path == '/rewrite-body':
            body = b'ORIGINAL-BODY'
            self.send_response(200)
            self.send_header('Content-Type', 'text/plain; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path == '/chunked-trailers':
            payload = b'chunked-body'
            self.send_response(200)
            self.send_header('Content-Type', 'text/plain; charset=utf-8')
            self.send_header('Transfer-Encoding', 'chunked')
            self.end_headers()
            crlf = bytes([13, 10])
            self.wfile.write((b'%x' % len(payload)) + crlf + payload + crlf)
            self.wfile.write(b'0' + crlf + b'X-Resp-Trailer: yes' + crlf + crlf)
            self.wfile.flush()
            return
        if self.path == '/stream':
            self.send_response(200)
            self.send_header('Content-Type', 'text/event-stream')
            self.send_header('Transfer-Encoding', 'chunked')
            self.end_headers()
            for index in range(3):
                payload = ('data: EVENT-%d' % index).encode() + bytes([10, 10])
                crlf = bytes([13, 10])
                self.wfile.write((b'%x' % len(payload)) + crlf + payload + crlf)
                self.wfile.flush()
                time.sleep(0.05)
            self.wfile.write(b'0' + bytes([13, 10, 13, 10]))
            self.wfile.flush()
            return
        ua = self.headers.get('User-Agent') or '-'
        script = self.headers.get('X-Script') or '-'
        body = ('ORIGIN-OK path=' + self.path + ' hdr=' + hdr
                + ' script=' + script + ' ua=' + ua).encode()
        self.send_response(200)
        self.send_header('Content-Type', 'text/plain; charset=utf-8')
        self.send_header('X-Origin', 'yes')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def do_POST(self):
        length = int(self.headers.get('Content-Length') or 0)
        raw = self.rfile.read(length)
        if self.path == '/upload-sha':
            digest = hashlib.sha256(raw).hexdigest()
            out = ('UPLOAD-OK len=%d sha256=%s' % (len(raw), digest)).encode()
        else:
            body = raw.decode('utf-8', 'replace')
            out = ('POST-ECHO len=%d body=%s' % (len(body), body)).encode()
        self.send_response(200)
        self.send_header('Content-Type', 'text/plain; charset=utf-8')
        self.send_header('Content-Length', str(len(out)))
        self.end_headers()
        self.wfile.write(out)
    def log_message(self, *args): pass
srv = http.server.ThreadingHTTPServer(('127.0.0.1', port), H)
srv.request_queue_size = 128
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(cert, key)
ctx.maximum_version = ssl.TLSVersion.TLSv1_2
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
print(srv.server_address[1], flush=True)
srv.serve_forever()
"""

        func startOrigin(port: UInt16) -> Origin? {
            let cert = root.appendingPathComponent("origin.pem").path
            let key = root.appendingPathComponent("origin-key.pem").path
            let process = Process()
            process.executableURL = URL(fileURLWithPath: "/usr/bin/env")
            process.arguments = ["python3", "-u", "-c", Workspace.originScript,
                                 cert, key, String(port)]
            let pipe = Pipe()
            process.standardOutput = pipe
            process.standardError = Pipe()
            do { try process.run() } catch { return nil }

            let deadline = Date().addingTimeInterval(5)
            var buffer = Data()
            while Date() < deadline {
                let chunk = pipe.fileHandleForReading.availableData
                if chunk.isEmpty { break }
                buffer.append(chunk)
                if let newline = buffer.firstIndex(of: 0x0A),
                   let text = String(data: buffer[..<newline], encoding: .utf8),
                   let actual = UInt16(text.trimmingCharacters(in: .whitespaces)) {
                    return Origin(port: actual, process: process)
                }
            }
            process.terminate()
            return nil
        }

        /// 启动 Go 写的 TLS+ALPN h2 源站（二进制路径由自检脚本传入）。
        func startH2Origin() -> Origin? {
            guard let bin = ProcessInfo.processInfo.environment["H2_ORIGIN_BIN"],
                  !bin.isEmpty else { return nil }
            let cert = root.appendingPathComponent("origin.pem").path
            let key = root.appendingPathComponent("origin-key.pem").path
            let process = Process()
            process.executableURL = URL(fileURLWithPath: bin)
            process.arguments = ["-port", "0", "-cert", cert, "-key", key]
            let pipe = Pipe()
            process.standardOutput = pipe
            process.standardError = Pipe()
            do { try process.run() } catch { return nil }
            let deadline = Date().addingTimeInterval(5)
            var buffer = Data()
            while Date() < deadline {
                let chunk = pipe.fileHandleForReading.availableData
                if chunk.isEmpty { break }
                buffer.append(chunk)
                if let newline = buffer.firstIndex(of: 0x0A),
                   let line = String(data: buffer[..<newline], encoding: .utf8),
                   line.hasPrefix("READY ") {
                    let text = line.dropFirst("READY ".count)
                        .trimmingCharacters(in: .whitespaces)
                    if let actual = UInt16(text) {
                        return Origin(port: actual, process: process)
                    }
                }
            }
            process.terminate()
            return nil
        }

        static let clientScript = """
import ssl, socket, sys, json
port = int(sys.argv[1]); cafile = sys.argv[2]
server = sys.argv[3]; path = sys.argv[4]
out = {}
try:
    ctx = ssl.create_default_context(cafile=cafile)
    raw = socket.create_connection(('127.0.0.1', port), timeout=15)
    s = ctx.wrap_socket(raw, server_hostname=server)
    cert = s.getpeercert()
    out['issuer'] = ' / '.join('='.join(pair)
                               for group in cert.get('issuer', ()) for pair in group)
    out['subject'] = ' / '.join('='.join(pair)
                                for group in cert.get('subject', ()) for pair in group)
    s.sendall(('GET ' + path + ' HTTP/1.1\\r\\nHost: ' + server
               + '\\r\\nUser-Agent: MITMDataPath/1.0\\r\\n\\r\\n').encode())
    chunks = []
    while True:
        data = s.recv(8192)
        if not data: break
        chunks.append(data)
    raw_response = b''.join(chunks).decode('utf-8', 'replace')
    head, _, body = raw_response.partition('\\r\\n\\r\\n')
    lines = head.split('\\r\\n')
    out['status'] = int(lines[0].split(' ')[1]) if lines and ' ' in lines[0] else 0
    headers = {}
    for line in lines[1:]:
        if ':' in line:
            key, _, value = line.partition(':')
            headers[key.strip().lower()] = value.strip()
    out['headers'] = headers
    out['body'] = body
    s.close()
    out['ok'] = True
except Exception as e:
    out['ok'] = False
    out['error'] = type(e).__name__ + ': ' + str(e)
print(json.dumps(out))
"""

        /// POST + Expect: 100-continue：先等 100，再发 body，最后读最终响应。
        static let postClientScript = """
import ssl, socket, sys, json
port = int(sys.argv[1]); cafile = sys.argv[2]
server = sys.argv[3]; path = sys.argv[4]; body = sys.argv[5].encode()
out = {}
try:
    ctx = ssl.create_default_context(cafile=cafile)
    raw = socket.create_connection(('127.0.0.1', port), timeout=15)
    s = ctx.wrap_socket(raw, server_hostname=server)
    head = ('POST ' + path + ' HTTP/1.1\\r\\nHost: ' + server
            + '\\r\\nExpect: 100-continue\\r\\nContent-Type: text/plain'
            + '\\r\\nContent-Length: ' + str(len(body)) + '\\r\\n\\r\\n')
    s.sendall(head.encode())
    interim = b''
    while b'\\r\\n\\r\\n' not in interim:
        data = s.recv(1)
        if not data: break
        interim += data
    out['interim'] = interim.decode('utf-8', 'replace')
    s.sendall(body)
    chunks = []
    while True:
        data = s.recv(8192)
        if not data: break
        chunks.append(data)
    raw_response = b''.join(chunks).decode('utf-8', 'replace')
    head_part, _, resp_body = raw_response.partition('\\r\\n\\r\\n')
    out['status'] = int(head_part.split(' ')[1]) if head_part and ' ' in head_part else 0
    out['body'] = resp_body
    s.close()
    out['ok'] = True
except Exception as e:
    out['ok'] = False
    out['error'] = type(e).__name__ + ': ' + str(e)
print(json.dumps(out))
"""

        func runClientPost(port: UInt16, trustPath: String,
                           serverName: String, path: String,
                           body: String) -> [String: Any]? {
            let process = Process()
            process.executableURL = URL(fileURLWithPath: "/usr/bin/env")
            process.arguments = ["python3", "-c", Workspace.postClientScript,
                                 String(port), trustPath, serverName, path, body]
            let pipe = Pipe()
            process.standardOutput = pipe
            process.standardError = FileHandle.nullDevice
            do { try process.run() } catch { return nil }
            let data = pipe.fileHandleForReading.readDataToEndOfFile()
            process.waitUntilExit()
            return (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
        }

        /// POST 自定义 Content-Type：发正文后读到 EOF，回显状态/头/正文。
        static let graphqlClientScript = """
        import ssl, socket, sys, json
        port = int(sys.argv[1]); cafile = sys.argv[2]
        server = sys.argv[3]; path = sys.argv[4]
        body = sys.argv[5].encode(); ctype = sys.argv[6]
        out = {}
        try:
            ctx = ssl.create_default_context(cafile=cafile)
            raw = socket.create_connection(('127.0.0.1', port), timeout=15)
            s = ctx.wrap_socket(raw, server_hostname=server)
            head = ('POST ' + path + ' HTTP/1.1\\r\\nHost: ' + server
                    + '\\r\\nContent-Type: ' + ctype
                    + '\\r\\nContent-Length: ' + str(len(body)) + '\\r\\n\\r\\n')
            s.sendall(head.encode() + body)
            chunks = []
            while True:
                data = s.recv(8192)
                if not data: break
                chunks.append(data)
            raw_response = b''.join(chunks).decode('utf-8', 'replace')
            head_part, _, resp_body = raw_response.partition('\\r\\n\\r\\n')
            out['status'] = int(head_part.split(' ')[1]) if head_part and ' ' in head_part else 0
            out['body'] = resp_body
            s.close()
            out['ok'] = True
        except Exception as e:
            out['ok'] = False
            out['error'] = type(e).__name__ + ': ' + str(e)
        print(json.dumps(out))
        """

        func runGraphQLClient(port: UInt16, trustPath: String,
                              serverName: String, path: String,
                              body: String, contentType: String) -> [String: Any]? {
            let process = Process()
            process.executableURL = URL(fileURLWithPath: "/usr/bin/env")
            process.arguments = ["python3", "-c", Workspace.graphqlClientScript,
                                 String(port), trustPath, serverName, path, body, contentType]
            let pipe = Pipe()
            process.standardOutput = pipe
            process.standardError = FileHandle.nullDevice
            do { try process.run() } catch { return nil }
            let data = pipe.fileHandleForReading.readDataToEndOfFile()
            process.waitUntilExit()
            return (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
        }

        func runClient(port: UInt16, trustPath: String,
                       serverName: String, path: String) -> [String: Any]? {
            let process = Process()
            process.executableURL = URL(fileURLWithPath: "/usr/bin/env")
            process.arguments = ["python3", "-c", Workspace.clientScript,
                                 String(port), trustPath, serverName, path]
            let pipe = Pipe()
            process.standardOutput = pipe
            process.standardError = Pipe()
            do { try process.run() } catch { return nil }
            let data = pipe.fileHandleForReading.readDataToEndOfFile()
            process.waitUntilExit()
            return (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
        }

        func cleanup() {
            for process in processes { process.terminate() }
            try? FileManager.default.removeItem(at: root)
        }
    }

    // MARK: - 接管裁决

    /// 用 socketpair 模拟「客户端已发首包」：写进去，再对读端做裁决。
    /// 裁决必须只读不消费——否则透传时连接会被削掉开头一段。
    // MARK: - HTTP/2 探针

    /// 用一条真实 TLS（ALPN=h2）连接验证下游 h2：发一个 GET，收 HEADERS+DATA。
    private static func testHTTP2(runtime: MITMRuntime, listener: Listener,
                                  originPort: UInt16, trustPath: String,
                                  host: String) -> (ok: Bool, detail: String) {
        let serverServed = DispatchSemaphore(value: 0)
        DispatchQueue.global().async {
            var addr = sockaddr()
            var length = socklen_t(MemoryLayout<sockaddr>.size)
            let clientFD = accept(listener.fd, &addr, &length)
            guard clientFD >= 0 else { serverServed.signal(); return }
            defer { close(clientFD) }
            let inner = DispatchSemaphore(value: 0)
            Task {
                _ = await runtime.intercept(clientFD: clientFD, host: host,
                                            port: 443, poolEgressID: "DIRECT",
                                            dialUpstream: { _, _, _ in
                    try TestTCPProxyStream.connect(host: "127.0.0.1", port: originPort)
                })
                inner.signal()
            }
            inner.wait()
            serverServed.signal()
        }

        guard let mitmCA = try? Data(contentsOf: URL(fileURLWithPath: trustPath)),
              let caDER = MITMTLSCertificateDERFromPEM(mitmCA, nil) else {
            return (false, "MITM CA 读取失败")
        }
        let options = BoringTLSOptions()
        options.serverName = host
        options.alpn = ["h2"]
        options.rootCADER = caDER
        let connectSem = DispatchSemaphore(value: 0)
        let streamBox = MITMBoxForTest<BoringTLSStream>()
        guard let base = try? TestTCPProxyStream.connect(host: "127.0.0.1",
                                                          port: listener.port) else {
            return (false, "TCP 连接 listener 失败")
        }
        BoringTLSStream.connect(base: base, options: options, queue: .global()) { result in
            if case .success(let stream) = result { streamBox.value = stream }
            connectSem.signal()
        }
        connectSem.wait()
        guard let tls = streamBox.value else { return (false, "TLS 握手失败") }

        let engineStream = tls.asEngineStream()
        let resultBox = MITMBoxForTest<(Bool, String)>()
        let done = DispatchSemaphore(value: 0)
        Task.detached {
            resultBox.value = await h2Exchange(stream: engineStream, host: host,
                                               path: "/h2test")
            done.signal()
        }
        done.wait()
        serverServed.wait()
        return resultBox.value ?? (false, "h2 无结果")
    }

    /// 用真实 curl（nghttp2）打一条 h2 请求，覆盖真实客户端的帧形态
    /// （带 SETTINGS 参数、WINDOW_UPDATE、动态表等，自写探针覆盖不到）。
    private static func testHTTP2WithCurl(runtime: MITMRuntime, listener: Listener,
                                          originPort: UInt16, trustPath: String,
                                          host: String,
                                          path: String = "/curlh2") -> (ok: Bool, detail: String) {
        let serverServed = DispatchSemaphore(value: 0)
        DispatchQueue.global().async {
            var addr = sockaddr()
            var length = socklen_t(MemoryLayout<sockaddr>.size)
            let clientFD = accept(listener.fd, &addr, &length)
            guard clientFD >= 0 else { serverServed.signal(); return }
            defer { close(clientFD) }
            let inner = DispatchSemaphore(value: 0)
            Task {
                _ = await runtime.intercept(clientFD: clientFD, host: host,
                                            port: 443, poolEgressID: "DIRECT",
                                            dialUpstream: { _, _, _ in
                    try TestTCPProxyStream.connect(host: "127.0.0.1", port: originPort)
                })
                inner.signal()
            }
            inner.wait()
            serverServed.signal()
        }

        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/curl")
        process.arguments = [
            "--http2", "--max-time", "20", "-sS",
            "--cacert", trustPath,
            "--connect-to", "\(host):443:127.0.0.1:\(listener.port)",
            "https://\(host):443\(path)",
        ]
        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = Pipe()
        do { try process.run() } catch {
            return (false, "curl 启动失败：\(error)")
        }
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        serverServed.wait()
        let body = String(decoding: data, as: UTF8.self)
        var ok = process.terminationStatus == 0
        if path == "/large" {
            ok = ok && data.count == 200_000
            ok = ok && (0..<data.count).allSatisfy { data[data.startIndex + $0]
                == Array("0123456789abcdef".utf8)[$0 % 16] }
        } else if path == "/stream" {
            ok = ok && body.contains("EVENT-2")
        } else {
            ok = ok && body.contains("ORIGIN-OK")
        }
        return (ok, "rc=\(process.terminationStatus) bytes=\(data.count) body=\(body.prefix(60))")
    }

    /// 用真实 curl（nghttp2）测试 H2 流式 POST 上传（含超过单流窗口的大包体与无 Content-Length 流式场景）。
    private static func testHTTP2StreamingUpload(runtime: MITMRuntime, listener: Listener,
                                                 originPort: UInt16, trustPath: String,
                                                 host: String, path: String,
                                                 byteCount: Int,
                                                 omitContentLength: Bool) -> (ok: Bool, detail: String) {
        let serverServed = DispatchSemaphore(value: 0)
        DispatchQueue.global().async {
            var addr = sockaddr()
            var length = socklen_t(MemoryLayout<sockaddr>.size)
            let clientFD = accept(listener.fd, &addr, &length)
            guard clientFD >= 0 else { serverServed.signal(); return }
            defer { close(clientFD) }
            let inner = DispatchSemaphore(value: 0)
            Task {
                _ = await runtime.intercept(clientFD: clientFD, host: host,
                                            port: 443, poolEgressID: "DIRECT",
                                            dialUpstream: { _, _, _ in
                    try TestTCPProxyStream.connect(host: "127.0.0.1", port: originPort)
                })
                inner.signal()
            }
            inner.wait()
            serverServed.signal()
        }

        var payload = Data(count: byteCount)
        let pattern = Array("0123456789abcdef".utf8)
        payload.withUnsafeMutableBytes { raw in
            for i in 0..<byteCount { raw[i] = pattern[i & 15] }
        }

        var tempFile: URL?
        defer { if let tempFile { try? FileManager.default.removeItem(at: tempFile) } }

        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/curl")
        var args = [
            "--http2", "--max-time", "25", "-sS",
            "--cacert", trustPath,
            "--connect-to", "\(host):443:127.0.0.1:\(listener.port)",
            "-X", "POST",
        ]
        if omitContentLength {
            // 通过 stdin 管道传输并不带 Content-Length，触发 H2 无 Content-Length 流式上传
            args += ["--data-binary", "@-"]
        } else {
            let tmp = URL(fileURLWithPath: NSTemporaryDirectory())
                .appendingPathComponent("h2-upload-\(UUID().uuidString).bin")
            try? payload.write(to: tmp)
            tempFile = tmp
            args += ["--data-binary", "@\(tmp.path)"]
        }
        args.append("https://\(host):443\(path)")
        process.arguments = args

        let stdoutPipe = Pipe()
        let stderrPipe = Pipe()
        process.standardOutput = stdoutPipe
        process.standardError = stderrPipe
        var stdinPipe: Pipe?
        if omitContentLength {
            let p = Pipe()
            process.standardInput = p
            stdinPipe = p
        }
        do { try process.run() } catch {
            return (false, "curl 启动失败：\(error)")
        }
        if let stdinPipe {
            let uploadData = payload
            DispatchQueue.global().async {
                let handle = stdinPipe.fileHandleForWriting
                var off = 0
                while off < uploadData.count {
                    let end = min(off + 32 * 1024, uploadData.count)
                    try? handle.write(contentsOf: uploadData[off..<end])
                    off = end
                }
                try? handle.close()
            }
        }
        let data = stdoutPipe.fileHandleForReading.readDataToEndOfFile()
        let errData = stderrPipe.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        serverServed.wait()
        let body = String(decoding: data, as: UTF8.self)
        let errText = String(decoding: errData, as: UTF8.self)
        if path == "/echo" {
            let ok = process.terminationStatus == 0 && data == payload
            return (ok, "rc=\(process.terminationStatus) echoBytes=\(data.count)/\(payload.count) err=\(errText.prefix(80))")
        } else {
            let ok = process.terminationStatus == 0 && body.contains("UPLOAD-OK len=\(byteCount)")
            return (ok, "rc=\(process.terminationStatus) body=\(body.prefix(80)) err=\(errText.prefix(80))")
        }
    }

    /// h2 下游 trailers 全链路：请求 trailing HEADERS 落事务、响应 grpc trailers
    /// 经 H2UpstreamStream → HTTP1Engine → HTTP2MITM 以 trailing HEADERS 回到客户端。
    private static func testHTTP2Trailers(runtime: MITMRuntime, listener: Listener,
                                          originPort: UInt16, trustPath: String,
                                          host: String) -> (ok: Bool, detail: String) {
        let serverServed = DispatchSemaphore(value: 0)
        DispatchQueue.global().async {
            var addr = sockaddr()
            var length = socklen_t(MemoryLayout<sockaddr>.size)
            let clientFD = accept(listener.fd, &addr, &length)
            guard clientFD >= 0 else { serverServed.signal(); return }
            defer { close(clientFD) }
            let inner = DispatchSemaphore(value: 0)
            Task {
                _ = await runtime.intercept(clientFD: clientFD, host: host,
                                            port: 443, poolEgressID: "DIRECT",
                                            dialUpstream: { _, _, _ in
                    try TestTCPProxyStream.connect(host: "127.0.0.1", port: originPort)
                })
                inner.signal()
            }
            inner.wait()
            serverServed.signal()
        }

        guard let mitmCA = try? Data(contentsOf: URL(fileURLWithPath: trustPath)),
              let caDER = MITMTLSCertificateDERFromPEM(mitmCA, nil) else {
            return (false, "MITM CA 读取失败")
        }
        let options = BoringTLSOptions()
        options.serverName = host
        options.alpn = ["h2"]
        options.rootCADER = caDER
        let connectSem = DispatchSemaphore(value: 0)
        let streamBox = MITMBoxForTest<BoringTLSStream>()
        guard let base = try? TestTCPProxyStream.connect(host: "127.0.0.1",
                                                         port: listener.port) else {
            return (false, "TCP 连接 listener 失败")
        }
        BoringTLSStream.connect(base: base, options: options, queue: .global()) { result in
            if case .success(let stream) = result { streamBox.value = stream }
            connectSem.signal()
        }
        connectSem.wait()
        guard let tls = streamBox.value else { return (false, "TLS 握手失败") }

        let engineStream = tls.asEngineStream()
        let resultBox = MITMBoxForTest<(Bool, String)>()
        let done = DispatchSemaphore(value: 0)
        Task.detached {
            resultBox.value = await h2TrailersExchange(stream: engineStream, host: host,
                                                       path: "/grpc")
            done.signal()
        }
        done.wait()
        serverServed.wait()
        return resultBox.value ?? (false, "h2 trailers 无结果")
    }

    /// 发请求 HEADERS + trailing HEADERS（END_STREAM），收响应并校验 trailing HEADERS。
    private static func h2TrailersExchange(stream: HTTP1Engine.Stream, host: String,
                                           path: String) async -> (Bool, String) {
        var out = Data("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".utf8)
        out.append(h2Frame(type: 0x4, flags: 0, stream: 0, payload: Data()))
        let headers = HPACKEncoder.encode([
            (":method", "GET"), (":path", path), (":scheme", "https"),
            (":authority", host),
        ])
        out.append(h2Frame(type: 0x1, flags: 0x4, stream: 1, payload: headers))
        let trailers = HPACKEncoder.encode([("x-request-trailer", "req-yes")])
        out.append(h2Frame(type: 0x1, flags: 0x5, stream: 1, payload: trailers))
        do {
            try await stream.send(out)
        } catch {
            return (false, "发送失败：\(error)")
        }

        var status: String?
        var body = Data()
        var trailingFields: [(String, String)] = []
        var trailingEndStream = false
        var decoder = HPACKDecoder()
        var buffer = Data()
        let deadline = Date().addingTimeInterval(25)
        while Date() < deadline {
            guard let data = try? await stream.receive(64 * 1024) else { break }
            buffer.append(data)
            while buffer.count >= 9 {
                let header = [UInt8](buffer.prefix(9))
                let length = (Int(header[0]) << 16) | (Int(header[1]) << 8) | Int(header[2])
                guard buffer.count >= 9 + length else { break }
                let type = header[3]
                let flags = header[4]
                let streamID = (UInt32(header[5] & 0x7f) << 24)
                    | (UInt32(header[6]) << 16) | (UInt32(header[7]) << 8)
                    | UInt32(header[8])
                let start = buffer.startIndex + 9
                let payload = Data(buffer[start..<(start + length)])
                buffer.removeFirst(9 + length)
                if type == 0x4 && (flags & 0x1) == 0 {
                    try? await stream.send(h2Frame(type: 0x4, flags: 0x1, stream: 0,
                                                   payload: Data()))
                } else if type == 0x1 && streamID == 1 {
                    if let fields = try? decoder.decode(payload) {
                        if status == nil {
                            status = fields.first { $0.0 == ":status" }?.1
                        } else {
                            trailingFields = fields
                            trailingEndStream = (flags & 0x1) != 0
                        }
                    }
                } else if type == 0x0 && streamID == 1 {
                    body.append(payload)
                    if (flags & 0x1) != 0 {
                        trailingEndStream = false
                    }
                }
                if streamID == 1 && type == 0x1 && trailingEndStream {
                    let text = String(decoding: body, as: UTF8.self)
                    let grpcStatus = trailingFields.first { $0.0 == "grpc-status" }?.1
                    let ok = status == "200" && text == "grpc-body" && grpcStatus == "0"
                    return (ok, "status=\(status ?? "nil") body=\(text) grpc-status=\(grpcStatus ?? "nil") trailing=\(trailingFields)")
                }
            }
        }
        return (false, "超时 status=\(status ?? "nil") trailing=\(trailingFields)")
    }

    /// 最小 h2 客户端交互：preface → SETTINGS → HEADERS → 读响应。
    private static func h2Exchange(stream: HTTP1Engine.Stream, host: String,
                                   path: String) async -> (Bool, String) {
        var out = Data("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".utf8)
        out.append(h2Frame(type: 0x4, flags: 0, stream: 0, payload: Data()))
        let headers = HPACKEncoder.encode([
            (":method", "GET"), (":path", path), (":scheme", "https"),
            (":authority", host),
        ])
        out.append(h2Frame(type: 0x1, flags: 0x5, stream: 1, payload: headers))
        do {
            try await stream.send(out)
        } catch {
            return (false, "发送失败：\(error)")
        }

        var status: String?
        var body = Data()
        var decoder = HPACKDecoder()
        var buffer = Data()
        let deadline = Date().addingTimeInterval(20)
        while Date() < deadline {
            guard let data = try? await stream.receive(64 * 1024) else {
                break
            }
            buffer.append(data)
            while buffer.count >= 9 {
                let header = [UInt8](buffer.prefix(9))
                let length = (Int(header[0]) << 16) | (Int(header[1]) << 8) | Int(header[2])
                guard buffer.count >= 9 + length else { break }
                let type = header[3]
                let flags = header[4]
                let streamID = (UInt32(header[5] & 0x7f) << 24)
                    | (UInt32(header[6]) << 16) | (UInt32(header[7]) << 8)
                    | UInt32(header[8])
                let start = buffer.startIndex + 9
                let payload = Data(buffer[start..<(start + length)])
                buffer.removeFirst(9 + length)
                if type == 0x4 && (flags & 0x1) == 0 {
                    try? await stream.send(h2Frame(type: 0x4, flags: 0x1, stream: 0,
                                                   payload: Data()))
                } else if type == 0x1 && streamID == 1 {
                    if let fields = try? decoder.decode(payload) {
                        status = fields.first { $0.0 == ":status" }?.1
                    }
                } else if type == 0x0 && streamID == 1 {
                    body.append(payload)
                }
                if streamID == 1 && type == 0x0 && (flags & 0x1) != 0 {
                    let text = String(decoding: body, as: UTF8.self)
                    let ok = status == "200" && text.contains("ORIGIN-OK")
                    return (ok, "status=\(status ?? "nil") body=\(text.prefix(60))")
                }
            }
        }
        return (false, "超时 status=\(status ?? "nil")")
    }

    static func h2Frame(type: UInt8, flags: UInt8, stream: UInt32,
                        payload: Data) -> Data {
        var out = Data()
        let length = UInt32(payload.count)
        out.append(UInt8((length >> 16) & 0xff))
        out.append(UInt8((length >> 8) & 0xff))
        out.append(UInt8(length & 0xff))
        out.append(type)
        out.append(flags)
        out.append(UInt8((stream >> 24) & 0x7f))
        out.append(UInt8((stream >> 16) & 0xff))
        out.append(UInt8((stream >> 8) & 0xff))
        out.append(UInt8(stream & 0xff))
        out.append(payload)
        return out
    }

    // MARK: - CA 自举

    /// NE 侧 CA 自举：证书落盘、私钥进 Keychain、旧文件迁移、半缺失重生成。
    /// 这一条覆盖「用户启用 MITM 后不用手动准备证书」的路径。
    private static func testCABootstrap(workspace: Workspace) {
        print("== CA 自举 ==")
        let dir = workspace.root.appendingPathComponent("ca-bootstrap", isDirectory: true)
        try? FileManager.default.removeItem(at: dir)
        let cfg: [String: Any] = ["mitm": ["enabled": true, "ca-trusted": true,
                                           "hostname": ["spike.example.com"]]]
        let certURL = dir.appendingPathComponent("ca-cert.pem")
        let keyURL = dir.appendingPathComponent("ca-key.pem")
        let account = MITMRuntimeCAKeychain.account(forCertificate: certURL)
        MITMRuntimeCAKeychain.delete(account: account)

        let first = MITMRuntime(cfg: cfg, ruleLines: [], sessionsRoot: nil,
                                caDirectory: dir, log: { _ in })
        check("CA 缺失时自动生成并可用", first.isActive,
              "\(first.issues.map(\.description))")
        check("证书已落盘", FileManager.default.fileExists(atPath: certURL.path))
        check("私钥不落盘", !FileManager.default.fileExists(atPath: keyURL.path))
        let keyBefore = (try? MITMRuntimeCAKeychain.load(account: account).get()) ?? nil
        check("私钥已进 Keychain", keyBefore?.isEmpty == false)
        let certBefore = try? Data(contentsOf: certURL)

        // 二次启动：直接复用，不重新生成（否则用户装好的信任会失效）
        let second = MITMRuntime(cfg: cfg, ruleLines: [], sessionsRoot: nil,
                                 caDirectory: dir, log: { _ in })
        let keyAgain = (try? MITMRuntimeCAKeychain.load(account: account).get()) ?? nil
        check("二次启动复用已有 CA",
              second.isActive && (try? Data(contentsOf: certURL)) == certBefore)
        check("二次启动复用同一把私钥", keyAgain == keyBefore)

        // Keychain 私钥丢失：不能拿旧证书配新私钥，必须整对重生成
        MITMRuntimeCAKeychain.delete(account: account)
        let third = MITMRuntime(cfg: cfg, ruleLines: [], sessionsRoot: nil,
                                caDirectory: dir, log: { _ in })
        check("私钥缺失时整对重新生成",
              third.isActive && (try? Data(contentsOf: certURL)) != certBefore)
        check("重新生成后私钥回到 Keychain",
              ((try? MITMRuntimeCAKeychain.load(account: account).get()) ?? nil)?.isEmpty == false)
        check("重新生成后私钥仍不落盘",
              !FileManager.default.fileExists(atPath: keyURL.path))

        // 旧版本升级：私钥在文件里 → 迁进 Keychain 并删文件，CA 不变
        let certMigrated = try? Data(contentsOf: certURL)
        let keyPEM = (try? MITMRuntimeCAKeychain.load(account: account).get()) ?? nil
        if let keyPEM {
            try? keyPEM.write(to: keyURL)
        }
        MITMRuntimeCAKeychain.delete(account: account)
        let fourth = MITMRuntime(cfg: cfg, ruleLines: [], sessionsRoot: nil,
                                 caDirectory: dir, log: { _ in })
        check("旧私钥文件迁移后 CA 不变",
              fourth.isActive && (try? Data(contentsOf: certURL)) == certMigrated)
        check("迁移后私钥文件已删除",
              !FileManager.default.fileExists(atPath: keyURL.path))
        check("迁移后私钥在 Keychain",
              ((try? MITMRuntimeCAKeychain.load(account: account).get()) ?? nil) == keyPEM)

        MITMRuntimeCAKeychain.delete(account: account)
    }

    // MARK: - 抓包会话启停

    /// 抓包不再只能「随隧道启动自动开始」：运行时可以显式开/停，且同秒内
    /// 再次开始不会覆盖上一个会话的 meta。
    private static func testCaptureLifecycle(workspace: Workspace) {
        print("== 抓包会话运行时启停 ==")
        let root = workspace.root
            .appendingPathComponent("capture-lifecycle/sessions", isDirectory: true)
        try? FileManager.default.removeItem(at: root.deletingLastPathComponent())
        let cfg: [String: Any] = [
            "mitm": ["enabled": false],
            "capture": [
                "enabled": true,
                "limits": ["seconds": 60, "requests": 5, "bytes": 1_048_576],
                "bodies": ["enabled": true, "single-body": 4096,
                           "session-total": 32768],
                "headers": ["enabled": true],
                "retention-days": 1,
            ],
        ]
        let runtime = MITMRuntime(cfg: cfg, ruleLines: [], sessionsRoot: root,
                                  caDirectory: nil, log: { _ in })
        let first = runtime.activeCaptureSession
        let firstDir = runtime.captureSessionDirectory
        check("启动时自动开会话", first != nil)
        check("会话目录存在", firstDir != nil)
        guard let first else { return }

        check("重复开始是幂等的", runtime.startCaptureSession() == first)
        check("停止返回会话名", runtime.stopCaptureSession() == first)
        check("停止后无活动会话", runtime.activeCaptureSession == nil)
        check("停止后目录字段清空", runtime.captureSessionDirectory == nil)
        check("停止后 meta 有结束原因", metaEnded(firstDir))

        // 同秒内再开：名字必须不同，不能覆盖上一个会话。
        let second = runtime.startCaptureSession()
        check("再次开始新会话", second != nil && second != first)
        check("新会话目录不同", runtime.captureSessionDirectory != firstDir)
        if let second {
            check("新会话目录存在", FileManager.default.fileExists(
                atPath: root.appendingPathComponent(second).path))
            check("旧会话 meta 未被覆盖", metaEnded(firstDir))
        }
        _ = runtime.stopCaptureSession()
    }

    private static func metaEnded(_ dir: URL?) -> Bool {
        guard let dir,
              let data = try? Data(contentsOf: dir.appendingPathComponent("meta.json")),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
        else { return false }
        return obj["endedAt"] != nil && obj["endReason"] != nil
    }

    private static func testDecision(workspace: Workspace,
                                     certPath: String, keyPath: String) {
        let cfg: [String: Any] = [
            "mitm": [
                "enabled": true,
                "ca-trusted": true,
                "hostname": ["spike.example.com"],
                "ca-cert-path": certPath,
                "ca-key-path": keyPath,
            ],
        ]
        let runtime = MITMRuntime(cfg: cfg, ruleLines: [], sessionsRoot: nil,
                                  log: { _ in })
        check("裁决运行时可用", runtime.isActive,
              "\(runtime.issues.map(\.description))")
        guard runtime.isActive else { return }

        func decide(_ bytes: Data, host: String = "spike.example.com",
                    expectConserved: Bool = true) -> MITMRuntime.Decision? {
            var fds: [Int32] = [-1, -1]
            guard socketpair(AF_UNIX, SOCK_STREAM, 0, &fds) == 0 else { return nil }
            defer { close(fds[0]); close(fds[1]) }
            _ = bytes.withUnsafeBytes { raw in
                send(fds[0], raw.baseAddress, bytes.count, 0)
            }
            let decision = runtime.decideInterception(clientFD: fds[1],
                                                      host: host, port: 443,
                                                      timeout: 0.2)
            if expectConserved, !bytes.isEmpty {
                var buffer = [UInt8](repeating: 0, count: bytes.count)
                let got = recv(fds[1], &buffer, buffer.count, 0)
                check("裁决不消费字节", got == bytes.count
                        && Data(buffer[0..<max(0, got)]) == bytes)
            }
            return decision
        }

        // h1.1 → 接管
        let h11 = buildClientHello(sni: "spike.example.com", alpn: ["http/1.1"])
        if let decision = decide(h11) {
            check("h1.1 客户端被接管", decision.isIntercept, "\(decision)")
        } else {
            check("h1.1 客户端被接管", false)
        }

        // 只给 h2 → 也要接管（h2 走 HTTP2MITM）
        let h2 = buildClientHello(sni: "spike.example.com", alpn: ["h2"])
        if let decision = decide(h2) {
            check("仅 h2 客户端被接管", decision.isIntercept, "\(decision)")
        } else {
            check("仅 h2 客户端被接管", false)
        }

        // ECH → 透传（看不到真实 SNI）
        let ech = buildClientHello(sni: nil, alpn: ["http/1.1"], ech: true)
        if let decision = decide(ech), case .passthrough(let reason) = decision {
            check("ECH 客户端透传", reason.contains("ECH"), reason)
        } else {
            check("ECH 客户端透传", false)
        }

        // 没有 SNI → 透传
        let noSNI = buildClientHello(sni: nil, alpn: ["http/1.1"])
        if let decision = decide(noSNI), case .passthrough(let reason) = decision {
            check("无 SNI 客户端透传", reason.contains("SNI"), reason)
        } else {
            check("无 SNI 客户端透传", false)
        }

        // SNI 不在名单 → 透传（目标域名可能来自 fake-IP，SNI 才是真的）
        let otherSNI = buildClientHello(sni: "other.example.com", alpn: ["http/1.1"])
        if let decision = decide(otherSNI), case .passthrough(let reason) = decision {
            check("SNI 不在名单时透传", reason.contains("解密名单"), reason)
        } else {
            check("SNI 不在名单时透传", false)
        }

        // 明文 HTTP → 透传
        let plain = Data("GET / HTTP/1.1\r\nHost: spike.example.com\r\n\r\n".utf8)
        if let decision = decide(plain, expectConserved: true),
           case .passthrough(let reason) = decision {
            check("非 TLS 连接透传", reason.contains("不是 TLS"), reason)
        } else {
            check("非 TLS 连接透传", false)
        }

        // 没数据 → 超时后透传
        if let decision = decide(Data(), expectConserved: false),
           case .passthrough(let reason) = decision {
            check("无首包超时透传", reason.contains("未收到"), reason)
        } else {
            check("无首包超时透传", false)
        }
    }

    /// 手搓 ClientHello（与 run-mitm-selftest 里的构造器同形，测试专用）。
    private static func buildClientHello(sni: String?, alpn: [String],
                                         ech: Bool = false) -> Data {
        var extensions = Data()
        func tlsExtension(type: UInt16, body: Data) -> Data {
            var out = Data([UInt8(type >> 8), UInt8(type & 0xff),
                            UInt8(body.count >> 8), UInt8(body.count & 0xff)])
            out.append(body)
            return out
        }
        if let sni {
            var entry = Data([0x00])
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
        if ech {
            extensions.append(tlsExtension(type: 0xfe0d,
                                           body: Data(repeating: 0, count: 8)))
        }
        var body = Data([0x03, 0x03])
        body.append(Data(repeating: 0, count: 32))
        body.append(0x00)
        body.append(contentsOf: [0x00, 0x02, 0x13, 0x01])
        body.append(contentsOf: [0x01, 0x00])
        body.append(contentsOf: [UInt8(extensions.count >> 8),
                                 UInt8(extensions.count & 0xff)])
        body.append(extensions)
        var handshake = Data([0x01])
        handshake.append(contentsOf: [UInt8((body.count >> 16) & 0xff),
                                      UInt8((body.count >> 8) & 0xff),
                                      UInt8(body.count & 0xff)])
        handshake.append(body)
        var record = Data([0x16, 0x03, 0x01,
                           UInt8(handshake.count >> 8),
                           UInt8(handshake.count & 0xff)])
        record.append(handshake)
        return record
    }

    // MARK: - 测试辅助

    final class ResultsList: @unchecked Sendable {
        private let lock = NSLock()
        private var storage: [Bool] = []
        var values: [Bool] { lock.lock(); defer { lock.unlock() }; return storage }
        func append(_ value: Bool) { lock.lock(); storage.append(value); lock.unlock() }
    }

    final class StringList: @unchecked Sendable {
        private let lock = NSLock()
        private var storage: [String] = []
        var values: [String] { lock.lock(); defer { lock.unlock() }; return storage }
        func append(_ value: String) { lock.lock(); storage.append(value); lock.unlock() }
    }

    final class Counter: @unchecked Sendable {
        private let lock = NSLock()
        private var count = 0
        var value: Int { lock.lock(); defer { lock.unlock() }; return count }
        func increment() { lock.lock(); count += 1; lock.unlock() }
    }

    final class MITMBoxForTest<T>: @unchecked Sendable {
        var value: T?
    }

    final class ResultBox: @unchecked Sendable {
        private let lock = NSLock()
        private var stored = false
        var value: Bool { lock.lock(); defer { lock.unlock() }; return stored }
        func set(_ value: Bool) { lock.lock(); stored = value; lock.unlock() }
    }

    final class Listener {
        let fd: Int32
        let port: UInt16

        init?() {
            let sock = socket(AF_INET, SOCK_STREAM, 0)
            guard sock >= 0 else { return nil }
            var one: Int32 = 1
            setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, &one,
                       socklen_t(MemoryLayout<Int32>.size))
            var addr = sockaddr_in()
            addr.sin_family = sa_family_t(AF_INET)
            addr.sin_addr.s_addr = inet_addr("127.0.0.1")
            addr.sin_port = 0
            let bound = withUnsafePointer(to: &addr) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    bind(sock, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
            guard bound == 0, listen(sock, 4) == 0 else { Darwin.close(sock); return nil }
            var actual = sockaddr_in()
            var length = socklen_t(MemoryLayout<sockaddr_in>.size)
            guard withUnsafeMutablePointer(to: &actual, {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    getsockname(sock, $0, &length)
                }
            }) == 0 else { Darwin.close(sock); return nil }
            self.fd = sock
            self.port = UInt16(bigEndian: actual.sin_port)
        }

        func close() { Darwin.close(fd) }
    }

    /// 最简 POSIX TCP 流，满足 `ProxyStream` 的约定（单接收/串行发送）。
    final class TestTCPProxyStream: ProxyStream, @unchecked Sendable {
        private let fd: Int32
        private let queue = DispatchQueue(label: "mitm.test.stream", attributes: .concurrent)
        var onFailure: ((Error) -> Void)?

        private init(fd: Int32) { self.fd = fd }

        static func connect(host: String, port: UInt16) throws -> TestTCPProxyStream {
            let fd = socket(AF_INET, SOCK_STREAM, 0)
            guard fd >= 0 else { throw MITMStreamError.tls("socket 失败") }
            var one: Int32 = 1
            setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one,
                       socklen_t(MemoryLayout<Int32>.size))
            var addr = sockaddr_in()
            addr.sin_family = sa_family_t(AF_INET)
            addr.sin_port = port.bigEndian
            guard inet_pton(AF_INET, host, &addr.sin_addr) == 1 else {
                close(fd)
                throw MITMStreamError.tls("地址无效 \(host)")
            }
            let rc = withUnsafePointer(to: &addr) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
            guard rc == 0 else {
                close(fd)
                throw MITMStreamError.tls("连接 \(host):\(port) 失败：\(String(cString: strerror(errno)))")
            }
            return TestTCPProxyStream(fd: fd)
        }

        func send(_ data: Data, completion: @escaping (Error?) -> Void) {
            queue.async {
                var offset = 0
                let bytes = [UInt8](data)
                while offset < bytes.count {
                    let written = bytes.withUnsafeBytes { raw -> Int in
                        Darwin.send(self.fd, raw.baseAddress!.advanced(by: offset),
                                    bytes.count - offset, 0)
                    }
                    if written <= 0 {
                        completion(MITMStreamError.tls("写失败"))
                        return
                    }
                    offset += written
                }
                completion(nil)
            }
        }

        func receive(maximumLength: Int,
                     completion: @escaping (Data?, Bool, Error?) -> Void) {
            queue.async {
                var buffer = [UInt8](repeating: 0, count: maximumLength)
                let got = recv(self.fd, &buffer, buffer.count, 0)
                if got > 0 {
                    completion(Data(buffer[0..<got]), false, nil)
                } else if got == 0 {
                    completion(nil, true, nil)
                } else {
                    completion(nil, true, MITMStreamError.tls("读失败"))
                }
            }
        }

        func finishSend() { shutdown(fd, SHUT_WR) }
        func cancel() { close(fd) }
    }
}
