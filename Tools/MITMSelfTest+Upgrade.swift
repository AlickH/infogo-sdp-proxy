import Foundation

extension MITMSelfTest {
    static func testHTTPBodyDecoder() {
        // 1. chunked 反分块（含 chunk extension）
        let chunkedRaw = Data("5;ext=1\r\nHello\r\n6\r\n World\r\n0\r\n\r\n".utf8)
        let dechunked = HTTPBodyDecoder.dechunk(chunkedRaw)
        check("chunked 反分块成功", dechunked.validPrefix && dechunked.complete
                && String(data: dechunked.data, encoding: .utf8) == "Hello World",
              "\(String(data: dechunked.data, encoding: .utf8) ?? "nil")")

        // 2. 不完整 chunked 尽力还原
        let partialChunk = Data("5\r\nHello\r\n6\r\nWor".utf8)
        let partialRes = HTTPBodyDecoder.dechunk(partialChunk)
        check("截断 chunked 保留已收前缀", partialRes.validPrefix && !partialRes.complete
                && String(data: partialRes.data, encoding: .utf8) == "HelloWor")

        // 3. gzip / deflate / br 解压
        let jsonPlain = Data("{\"b\":2,\"a\":1,\"url\":\"https://a.com/x\"}".utf8)
        if let gz = HTTPBodyDecoder.compressGzip(jsonPlain) {
            let formatted = HTTPBodyDecoder.format(gz, contentType: "application/json",
                                                   contentEncoding: "gzip")
            check("gzip 自动解压 + JSON 美化",
                  formatted.kind == .json && formatted.appliedEncodings == ["gzip"]
                    && formatted.decodedData == jsonPlain
                    && (formatted.formattedText?.contains("\n") == true))
        } else {
            check("gzip 压缩辅助", false)
        }
        if let def = HTTPBodyDecoder.compressDeflate(jsonPlain) {
            let dec = HTTPBodyDecoder.decodePayload(def, contentEncoding: "deflate")
            check("deflate 自动解压", dec.data == jsonPlain && dec.appliedEncodings == ["deflate"])
        } else {
            check("deflate 压缩辅助", false)
        }
        if let br = HTTPBodyDecoder.compressBrotli(jsonPlain) {
            let dec = HTTPBodyDecoder.decodePayload(br, contentEncoding: "br")
            check("br 自动解压", dec.data == jsonPlain && dec.appliedEncodings == ["br"])
        } else {
            check("br 压缩辅助", false)
        }

        // 4. chunked + gzip 组合
        if let gz = HTTPBodyDecoder.compressGzip(jsonPlain) {
            let hexLen = String(gz.count, radix: 16)
            var combined = Data("\(hexLen)\r\n".utf8)
            combined.append(gz)
            combined.append(Data("\r\n0\r\n\r\n".utf8))
            let dec = HTTPBodyDecoder.decodePayload(combined, transferEncoding: "chunked",
                                                    contentEncoding: "gzip")
            check("chunked + gzip 组合解码", dec.wasChunked && dec.chunkedComplete && dec.data == jsonPlain)
        }

        // 5. 解压膨胀保护
        let largePlain = Data(repeating: 0x41, count: 128 * 1024)
        if let gzLarge = HTTPBodyDecoder.compressGzip(largePlain) {
            let limited = HTTPBodyDecoder.decodePayload(gzLarge, contentEncoding: "gzip",
                                                        maxOutputBytes: 16 * 1024)
            check("解压膨胀保护触发", limited.sizeLimitExceeded && limited.data.count == 16 * 1024,
                  "exceeded=\(limited.sizeLimitExceeded) count=\(limited.data.count)")
        }

        // 6. Form & Query 解析
        let form = HTTPBodyDecoder.format(Data("a=1&msg=hello+world%21".utf8),
                                          contentType: "application/x-www-form-urlencoded")
        check("Form 表单解析", form.kind == .form && form.formItems.count == 2
                && form.formItems[1].value == "hello world!")
        let q = HTTPBodyDecoder.parseQuery(fromURLString: "https://example.com/api?k=v&x=1+2#frag")
        check("Query 参数解析", q.count == 2 && q[0].name == "k" && q[1].value == "1 2")

        // 7. 图片识别与二进制 Hex 预览
        let pngHeader = Data([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00])
        let img = HTTPBodyDecoder.format(pngHeader, contentType: nil)
        check("魔数识别 PNG 图片", img.kind == .image(format: "PNG"))
        let bin = HTTPBodyDecoder.format(Data([0x00, 0x01, 0x02, 0x41, 0x42, 0x00]),
                                         contentType: "application/octet-stream")
        check("二进制 Hex 预览", bin.kind == .binary && (bin.hexPreview?.contains("00 01 02 41 42 00") == true))
    }

    static func testTransactionPreviewEviction() {
        let store = TransactionStore(capacity: 20,
                                     previewMaxEntries: 3,
                                     previewSingleBodyLimit: 16,
                                     previewMaxTotalBytes: 256)
        store.previewBodyEnabled = true
        let conn = UUID()
        let req1 = HTTPTransaction.Request(method: "POST", scheme: "https", host: "a.test",
                                           port: 443, path: "/1", userAgent: nil, declaredBodyLength: 40)
        let id1 = store.begin(connectionID: conn, sequence: 0, request: req1)
        store.storePreview(
            id1,
            requestHeaders: [("Host", "a.test"), ("Authorization", "sample-value"), ("Cookie", "sid=1")],
            responseHeaders: [("Set-Cookie", "s=2"), ("Content-Type", "application/json")],
            requestBody: Data(repeating: 0x61, count: 40),
            requestBodyOriginalSize: 40,
            responseBody: Data("{\"ok\":true}".utf8),
            responseBodyOriginalSize: 11,
            responseContentType: "application/json"
        )
        if let detail = store.detailSnapshot(id1) {
            let reqHeaders = detail["requestHeaders"] as? [[String: String]] ?? []
            let auth = reqHeaders.first { $0["name"] == "Authorization" }?["value"]
            let redacted = Set(detail["redactedNames"] as? [String] ?? [])
            check("detailSnapshot 敏感头脱敏", auth == "***" && redacted.contains("authorization") && redacted.contains("cookie") && redacted.contains("set-cookie"))
            check("单条 body 预览截断至上限", (detail["requestBodySize"] as? Int) == 16 && (detail["requestBodyTruncated"] as? Bool) == true)
        } else {
            check("detailSnapshot 返回成功", false)
        }

        let req2 = HTTPTransaction.Request(method: "GET", scheme: "https", host: "b.test",
                                           port: 443, path: "/2", userAgent: nil, declaredBodyLength: nil)
        let id2 = store.begin(connectionID: conn, sequence: 1, request: req2)
        let id3 = store.begin(connectionID: conn, sequence: 2, request: req2)
        let id4 = store.begin(connectionID: conn, sequence: 3, request: req2)
        for id in [id2, id3, id4] {
            store.storePreview(id, requestHeaders: [("Host", "x")], responseHeaders: [])
        }
        check("预览条数不超过上限", store.previewCount == 3, "count=\(store.previewCount)")
        check("FIFO 淘汰最旧预览 id1", store.preview(id1) == nil && store.preview(id4) != nil)

        let budgetStore = TransactionStore(capacity: 20,
                                           previewMaxEntries: 10,
                                           previewSingleBodyLimit: 64,
                                           previewMaxTotalBytes: 100)
        budgetStore.previewBodyEnabled = true
        let b1 = budgetStore.begin(connectionID: conn, sequence: 0, request: req2)
        let b2 = budgetStore.begin(connectionID: conn, sequence: 1, request: req2)
        let b3 = budgetStore.begin(connectionID: conn, sequence: 2, request: req2)
        budgetStore.storePreview(b1, requestHeaders: [], responseHeaders: [], responseBody: Data(repeating: 0x41, count: 40))
        budgetStore.storePreview(b2, requestHeaders: [], responseHeaders: [], responseBody: Data(repeating: 0x42, count: 40))
        budgetStore.storePreview(b3, requestHeaders: [], responseHeaders: [], responseBody: Data(repeating: 0x43, count: 40))
        check("总预览内存不超过预算", budgetStore.previewMemoryBytes <= 100,
              "bytes=\(budgetStore.previewMemoryBytes)")
        check("预算淘汰最旧条目 b1", budgetStore.preview(b1) == nil && budgetStore.preview(b3) != nil)
    }
}

extension MITMSelfTest {
    static func testCURLAndBodyRewrite() {
        // 1. POSIX 安全转义（单引号、$VAR、反引号、换行）
        let quoted = HTTPBodyDecoder.posixShellQuote("a'b$HOME`id`")
        check("POSIX 单引号安全转义", quoted == "'a'\\''b$HOME`id`'", quoted)

        let curl = HTTPBodyDecoder.buildCURL(
            method: "POST",
            url: "https://api.example.com/v1/items?q=a'b",
            headers: [
                ("Host", "api.example.com"),
                ("Content-Length", "99"),
                ("Accept-Encoding", "gzip, br"),
                ("Content-Type", "application/json"),
                ("X-Note", "it's $ok"),
            ],
            body: Data("{\"msg\":\"hi'there\"}".utf8)
        )
        check("cURL 包含方法与转义 URL",
              curl.contains("-X 'POST'") && curl.contains("'https://api.example.com/v1/items?q=a'\\''b'"),
              curl)
        check("cURL 跳过 Host/Content-Length 并带 --compressed",
              !curl.contains("Host:") && !curl.contains("Content-Length:") && curl.contains("--compressed"))
        check("cURL 转义 header 与 data-raw",
              curl.contains("-H 'X-Note: it'\\''s $ok'") && curl.contains("--data-raw '{\"msg\":\"hi'\\''there\"}'"))

        // 2. chunked + gzip 正文自动解码改写并重算 Content-Length、清理 Transfer-Encoding / Content-Encoding
        let orig = Data("{\"status\":\"old\"}".utf8)
        if let gz = HTTPBodyDecoder.compressGzip(orig) {
            let hex = String(gz.count, radix: 16)
            var chunkedWire = Data("\(hex)\r\n".utf8)
            chunkedWire.append(gz)
            chunkedWire.append(Data("\r\n0\r\n\r\n".utf8))
            let headers: [(name: String, value: String)] = [
                ("Content-Type", "application/json"),
                ("Transfer-Encoding", "chunked"),
                ("Content-Encoding", "gzip"),
            ]
            let rewritten = HTTPBodyDecoder.rewriteEncodedBody(rawBody: chunkedWire, headers: headers) { decoded in
                guard let text = String(data: decoded, encoding: .utf8) else { return nil }
                return Data(text.replacingOccurrences(of: "old", with: "new-value").utf8)
            }
            if let rewritten {
                let expected = Data("{\"status\":\"new-value\"}".utf8)
                let names = Set(rewritten.headers.map { $0.name.lowercased() })
                let cl = rewritten.headers.first { $0.name.lowercased() == "content-length" }?.value
                check("chunked + gzip 改写成功", rewritten.body == expected && rewritten.originalDecodedSize == orig.count)
                check("改写后重算 Content-Length 并清理失效编码头",
                      cl == "\(expected.count)" && !names.contains("transfer-encoding") && !names.contains("content-encoding"),
                      "cl=\(cl ?? "nil") names=\(names)")
            } else {
                check("chunked + gzip 改写成功", false)
            }
        }

        // 3. brotli 压缩正文改写
        if let br = HTTPBodyDecoder.compressBrotli(orig) {
            let headers: [(name: String, value: String)] = [
                ("Content-Type", "application/json"),
                ("Content-Encoding", "br"),
                ("Content-Length", "\(br.count)"),
            ]
            let rewritten = HTTPBodyDecoder.rewriteEncodedBody(rawBody: br, headers: headers) { _ in
                Data("{\"ok\":1}".utf8)
            }
            check("br 正文解码改写并重算 Content-Length",
                  rewritten?.body == Data("{\"ok\":1}".utf8)
                    && rewritten?.headers.first(where: { $0.name.lowercased() == "content-length" })?.value == "8")
        }

        // 4. 严格 dechunk & ChunkedStreamParser（负数、符号、未终止空行、trailer）
        let negChunk = HTTPBodyDecoder.dechunk(Data("-1\r\nabc\r\n0\r\n\r\n".utf8))
        check("dechunk 拒绝负数 chunk 长度", !negChunk.validPrefix && !negChunk.complete)
        let plusChunk = HTTPBodyDecoder.dechunk(Data("+5\r\nHello\r\n0\r\n\r\n".utf8))
        check("dechunk 拒绝 + 前缀", !plusChunk.validPrefix && !plusChunk.complete)
        let noEndBlank = HTTPBodyDecoder.dechunk(Data("5\r\nHello\r\n0\r\n".utf8))
        check("dechunk 缺少 0\\r\\n 后尾空行不算 complete", noEndBlank.validPrefix && !noEndBlank.complete)
        let incompleteTrailer = HTTPBodyDecoder.dechunk(Data("5\r\nHello\r\n0\r\nX-T: 1\r\n".utf8))
        check("dechunk 缺少 trailer 终结空行不算 complete", incompleteTrailer.validPrefix && !incompleteTrailer.complete)
        let fullTrailer = HTTPBodyDecoder.dechunk(Data("5\r\nHello\r\n0\r\nX-T: 1\r\n\r\n".utf8))
        check("dechunk 完整 trailer 标记 complete", fullTrailer.validPrefix && fullTrailer.complete
                && String(data: fullTrailer.data, encoding: .utf8) == "Hello")

        var incParser = HTTPBodyDecoder.ChunkedStreamParser()
        let wireBytes = Data("5;ext=1\r\nHello\r\n6\r\n World\r\n0\r\nX-End: 1\r\n\r\n".utf8)
        var lastStatus: HTTPBodyDecoder.ChunkedStreamParser.Status = .needMore
        for idx in wireBytes.indices {
            lastStatus = incParser.feed(Data([wireBytes[idx]]))
        }
        check("ChunkedStreamParser 逐字节增量解析完成", lastStatus == .complete)
        var negParser = HTTPBodyDecoder.ChunkedStreamParser()
        check("ChunkedStreamParser 拒绝负数长度", negParser.feed(Data("-2\r\n".utf8)) == .malformed)

        // 5. 截断 gzip（预览尽力还原 vs 严格改写拒绝）与多 member gzip
        var bigBytes = [UInt8](repeating: 0, count: 8192)
        for i in 0..<8192 {
            let v = (i &* 37 + (i >> 3) &* 19 + (i &* i) % 97) % 26
            bigBytes[i] = UInt8(65 + v)
        }
        let bigText = Data(bigBytes)
        if let gzBig = HTTPBodyDecoder.compressGzip(bigText) {
            let truncatedGZ = gzBig.prefix(max(32, gzBig.count / 2))
            let previewDec = HTTPBodyDecoder.decodePayload(truncatedGZ, contentEncoding: "gzip", strictDecompression: false)
            check("截断 gzip 预览模式标记 decompressionIncomplete 并尽量还原前缀",
                  previewDec.decompressionIncomplete && !previewDec.decompressionFailed && !previewDec.data.isEmpty,
                  "gz=\(gzBig.count) trunc=\(truncatedGZ.count) inc=\(previewDec.decompressionIncomplete) fail=\(previewDec.decompressionFailed) out=\(previewDec.data.count)")
            let strictDec = HTTPBodyDecoder.decodePayload(truncatedGZ, contentEncoding: "gzip", strictDecompression: true)
            check("截断 gzip 严格模式标记 decompressionFailed", strictDec.decompressionFailed)
        }
        if let gz1 = HTTPBodyDecoder.compressGzip(Data("Part1-".utf8)),
           let gz2 = HTTPBodyDecoder.compressGzip(Data("Part2".utf8)) {
            let multiGZ = gz1 + gz2
            let decMulti = HTTPBodyDecoder.decodePayload(multiGZ, contentEncoding: "gzip")
            check("多 member 串联 gzip 解压完整",
                  !decMulti.decompressionFailed && String(data: decMulti.data, encoding: .utf8) == "Part1-Part2")
        }

        // 6. SVG 不当作位图，而是按文本格式化
        let svgData = Data("<svg xmlns=\"http://www.w3.org/2000/svg\"></svg>".utf8)
        let svgFmt = HTTPBodyDecoder.format(svgData, contentType: "image/svg+xml")
        check("SVG 识别为文本而非位图", svgFmt.kind == .text && svgFmt.formattedText?.contains("<svg") == true)

        // 7. cURL 生成细节：HEAD -I、[] 加 -g、gzip 剥离 Content-Encoding、二进制用 base64 -d 管道
        let headCURL = HTTPBodyDecoder.buildCURL(method: "HEAD", url: "https://example.com/a[1]", headers: [])
        check("HEAD 请求生成 -I 且 [] URL 自动带 -g",
              headCURL.contains("-I") && headCURL.contains("-g") && !headCURL.contains("-X 'HEAD'"),
              headCURL)
        if let gzReq = HTTPBodyDecoder.compressGzip(Data("{\"q\":1}".utf8)) {
            let gzCURL = HTTPBodyDecoder.buildCURL(
                method: "POST",
                url: "https://example.com/p",
                headers: [("Content-Type", "application/json"), ("Content-Encoding", "gzip")],
                body: gzReq,
                contentEncoding: "gzip"
            )
            check("解压后的 cURL 自动剥离失效 Content-Encoding",
                  !gzCURL.contains("Content-Encoding:") && gzCURL.contains("--data-raw '{\"q\":1}'"),
                  gzCURL)
        }
        let binCURL = HTTPBodyDecoder.buildCURL(
            method: "POST",
            url: "https://example.com/bin",
            headers: [],
            body: Data([0x00, 0xFF, 0x01, 0x02])
        )
        check("二进制 cURL 使用 POSIX base64 -d 管道",
              binCURL.contains("base64 -d | curl") && binCURL.contains("--data-binary @-") && !binCURL.contains("base64:"),
              binCURL)

        // 8. TransactionStore revision / snapshotJSONData / maskSensitive:false / 单条超预算降级
        let revStore = TransactionStore(capacity: 10, previewMaxEntries: 10, previewSingleBodyLimit: 64, previewMaxTotalBytes: 128)
        revStore.previewBodyEnabled = true
        let conn = UUID()
        let req = HTTPTransaction.Request(method: "GET", scheme: "https", host: "rev.test", port: 443, path: "/", userAgent: nil, declaredBodyLength: nil)
        let tid = revStore.begin(connectionID: conn, sequence: 0, request: req)
        revStore.storePreview(
            tid,
            requestHeaders: [("Authorization", "secret-token"), ("X-Keep", "yes")],
            responseHeaders: [],
            headerPolicy: HeaderPolicy(enabled: true, maskSensitive: false)
        )
        let detailUnmasked = revStore.detailSnapshot(tid)
        let authVal = (detailUnmasked?["requestHeaders"] as? [[String: String]])?.first { $0["name"] == "Authorization" }?["value"]
        check("maskSensitive=false 时保留明文敏感头", authVal == "secret-token")
        let snap1 = revStore.snapshotJSONData(limit: 50, sinceRevision: nil)
        let env1 = try? JSONSerialization.jsonObject(with: snap1) as? [String: Any]
        let rev1 = env1?["revision"] as? UInt64
        check("snapshotJSONData 返回带 revision 的 items",
              rev1 != nil && (env1?["items"] as? [[String: Any]])?.count == 1)
        if let rev1 {
            let snap2 = revStore.snapshotJSONData(limit: 50, sinceRevision: rev1)
            let env2 = try? JSONSerialization.jsonObject(with: snap2) as? [String: Any]
            check("snapshotJSONData(sinceRevision:) 未变更时返回 unchanged: true",
                  env2?["unchanged"] as? Bool == true)
        }
        let tid2 = revStore.begin(connectionID: conn, sequence: 1, request: req)
        revStore.storePreview(
            tid2,
            requestHeaders: [("Host", "big.test")],
            responseHeaders: [],
            responseBody: Data(repeating: 0x41, count: 64),
            responseBodyOriginalSize: 64
        )
        let hugeHead = String(repeating: "h", count: 200)
        let tid3 = revStore.begin(connectionID: conn, sequence: 2, request: req)
        revStore.storePreview(
            tid3,
            requestHeaders: [("X-Huge", hugeHead)],
            responseHeaders: [],
            responseBody: Data(repeating: 0x42, count: 64),
            responseBodyOriginalSize: 64
        )
        check("单条预览超总预算时降级且不撑破预算",
              revStore.previewMemoryBytes <= 128 && revStore.preview(tid2) != nil)

        // 9. CaptureReader.CapturedEndReason & HARExport.export(details:)
        check("CaptureReader 正确映射真实 endReason",
              CaptureReader.CapturedEndReason.decode("request-count-limit") == "达到条数上限"
                && CaptureReader.CapturedEndReason.decode("size-limit") == "达到体积上限"
                && CaptureReader.CapturedEndReason.decode("time-limit") == "达到时长上限"
                && CaptureReader.CapturedEndReason.decode("error") == "写入出错")

        if let respGZ = HTTPBodyDecoder.compressGzip(Data("{\"har\":true}".utf8)) {
            let rec = CaptureRecord(
                sequence: 1, method: "POST", scheme: "https", host: "har.test", port: 8443, path: "/v1",
                startedAt: Date(), bytesUp: 10, bytesDown: 20, userAgent: nil, status: 200,
                contentType: "application/json", contentLength: respGZ.count, chunked: false,
                durationMs: 12, ttfbMs: 5, rule: nil, policy: nil, error: nil, notes: nil,
                headersKey: nil,
                headers: .init(requestCount: 1, responseCount: 1, redactedNames: ["authorization"]),
                requestBody: .init(key: "r", size: 7, originalSize: 7, truncated: false, isText: true,
                                   contentType: "application/x-www-form-urlencoded", contentEncoding: nil),
                responseBody: .init(key: "s", size: respGZ.count, originalSize: respGZ.count, truncated: false, isText: false,
                                    contentType: "application/json", contentEncoding: "gzip")
            )
            let capDetail = CaptureDetail(
                record: rec,
                headers: StoredHeaders(
                    request: [HeaderField(name: "Authorization", value: "***")],
                    response: [HeaderField(name: "Content-Type", value: "application/json")],
                    redactedNames: ["authorization"]
                ),
                requestBody: Data("a=1&b=2".utf8),
                responseBody: respGZ
            )
            let harData = HARExport.export(details: [capDetail])
            if let harObj = try? JSONSerialization.jsonObject(with: harData) as? [String: Any],
               let logObj = harObj["log"] as? [String: Any],
               let entries = logObj["entries"] as? [[String: Any]],
               let first = entries.first,
               let reqObj = first["request"] as? [String: Any],
               let postData = reqObj["postData"] as? [String: Any],
               let respObj = first["response"] as? [String: Any],
               let contentObj = respObj["content"] as? [String: Any] {
                check("HARExport(details:) 保留非默认端口与请求 postData.mimeType",
                      (reqObj["url"] as? String) == "https://har.test:8443/v1"
                        && (postData["mimeType"] as? String) == "application/x-www-form-urlencoded")
                check("HARExport(details:) 自动解压响应正文并输出 _redactedHeaders",
                      (contentObj["text"] as? String) == "{\"har\":true}"
                        && (first["_redactedHeaders"] as? [String]) == ["authorization"])
            } else {
                check("HARExport(details:) JSON 解析", false)
            }
        }

        // 10. PlainHTTPPreviewTap：明文 HTTP 抓取 + TLS 快速拒绝 + Content-Length keep-alive 边界
        final class TapBox: @unchecked Sendable {
            private let lock = NSLock()
            var txID: String?
            var method: String?
            var url: String?
            var status: Int?
            func update(txID: String, method: String, url: String, status: Int?) {
                lock.lock()
                self.txID = txID
                self.method = method
                self.url = url
                if let status { self.status = status }
                lock.unlock()
            }
        }
        let tapStore = TransactionStore(capacity: 10, previewMaxEntries: 10, previewSingleBodyLimit: 1024, previewMaxTotalBytes: 65536)
        tapStore.previewBodyEnabled = true
        let tlsTap = PlainHTTPPreviewTap(store: tapStore, host: "tls.test", port: 443, bodyPreviewEnabled: true) { _, _, _, _, _ in }
        let tlsKeep = tlsTap.feedClient(Data([0x16, 0x03, 0x01, 0x00, 0x05, 0x01, 0x00]))
        check("PlainHTTPPreviewTap 快速拒绝 TLS ClientHello", !tlsKeep && tlsTap.isAborted && tapStore.totalCount == 0)

        let box = TapBox()
        let httpTap = PlainHTTPPreviewTap(
            store: tapStore,
            host: "plain.test",
            port: 80,
            rule: "DOMAIN,plain.test,DIRECT",
            group: "Auto",
            policy: "DIRECT",
            localAddress: "127.0.0.1:50000",
            remoteAddress: "1.2.3.4",
            country: "US",
            headerPolicy: HeaderPolicy(enabled: true, maskSensitive: true),
            bodyPreviewEnabled: true,
            onHTTPInfo: { txID, method, url, status, _ in
                box.update(txID: txID, method: method, url: url, status: status)
            }
        )
        let reqWire = Data("POST /api/login HTTP/1.1\r\nHost: plain.test\r\nAuthorization: Bearer topsecret\r\nContent-Type: application/json\r\nContent-Length: 9\r\n\r\n{\"a\":123}GET /second HTTP/1.1\r\nHost: plain.test\r\n\r\n".utf8)
        let keepClient = httpTap.feedClient(reqWire)
        check("PlainHTTPPreviewTap 按 Content-Length 截断 keep-alive 第二请求", !keepClient)
        if let gzBody = HTTPBodyDecoder.compressGzip(Data("{\"ok\":true}".utf8)) {
            var respWire = Data("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\nContent-Length: \(gzBody.count)\r\n\r\n".utf8)
            respWire.append(gzBody)
            _ = httpTap.feedServer(respWire)
            httpTap.finish(bytesUp: 100, bytesDown: UInt64(respWire.count))
            check("PlainHTTPPreviewTap 回调提取 method/url/status",
                  box.method == "POST" && box.url == "http://plain.test/api/login" && box.status == 200)
            if let txStr = box.txID, let uuid = UUID(uuidString: txStr),
               let detail = tapStore.detailSnapshot(uuid) {
                let reqH = detail["requestHeaders"] as? [[String: String]] ?? []
                let auth = reqH.first { $0["name"] == "Authorization" }?["value"]
                let reqB = (detail["requestBodyBase64"] as? String).flatMap { Data(base64Encoded: $0) }
                let respB = (detail["responseBodyBase64"] as? String).flatMap { Data(base64Encoded: $0) }
                check("PlainHTTPPreviewTap 写入脱敏头、精确请求体与响应体",
                      auth == "***"
                        && reqB == Data("{\"a\":123}".utf8)
                        && respB == gzBody
                        && (detail["remoteAddress"] as? String) == "1.2.3.4"
                        && (detail["country"] as? String) == "US")
            } else {
                check("PlainHTTPPreviewTap detailSnapshot 可读取", false)
            }
        }
    }
}
