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
    }
}
