import Foundation

/// 把最近事务导出成 HAR 1.2。
///
/// ## 为什么用 HAR
///
/// 它是浏览器、代理、抓包工具之间事实上的交换格式：用户可以直接拖进
/// Chrome DevTools 或第三方分析工具，不需要我们做一套自定义格式再写解析器。
///
/// ## 首期能导出什么，不能导出什么
///
/// `HTTPTransaction` 刻意不保留原始请求头/响应头（头里常有 Cookie、Token，
/// 默认不该进内存）。所以首期导出的 entry 里：
///
/// - **有**：URL、method、状态码、字节数、耗时、TTFB、命中的规则与策略；
/// - **没有**：原始 headers、queryString（可从 URL 还原）、body。
///
/// 头与 body 属于抓包会话的能力（落盘、脱敏、限额另行设计）。这里不伪造
/// 空头数组冒充「已经导出完整」——需要完整 HAR 时，调用方应该传入带原始头
/// 的记录类型，而不是让 HAR 看起来比实际更全。
enum HARExport {
    /// - Parameter headerLookup: 事务带头引用时用它取出已脱敏的头快照。
    ///   导出的永远是**脱敏后**的内容——真实值从未离开 `HeaderStore`。
    static func export(_ transactions: [HTTPTransaction],
                       headerLookup: ((HeaderRef) -> StoredHeaders?)? = nil,
                       creatorName: String = "SDP",
                       creatorVersion: String = "1.0") -> Data {
        let entries = transactions.map { entry($0, headerLookup: headerLookup) }
        let log: [String: Any] = [
            "version": "1.2",
            "creator": ["name": creatorName, "version": creatorVersion],
            "entries": entries,
        ]
        let root: [String: Any] = ["log": log]
        // sortedKeys 让导出的文件在 diff 里稳定，便于比对两次抓包。
        return (try? JSONSerialization.data(withJSONObject: root,
                                            options: [.prettyPrinted, .sortedKeys]))
            ?? Data("{\"log\":{\"version\":\"1.2\",\"entries\":[]}}".utf8)
    }

    /// 从磁盘会话导出 HAR（主 App 的抓包页用）。
    ///
    /// 与 `export(_ transactions:)` 的区别：这条路的数据源是落盘记录，
    /// 头/body 通过 `CaptureReader` 读回，所以导出的依旧是**脱敏后**的内容。
    static func export(details: [CaptureDetail],
                       creatorName: String = "SDP",
                       creatorVersion: String = "1.0") -> Data {
        let entries = details.map { self.entry($0) }
        let log: [String: Any] = [
            "version": "1.2",
            "creator": ["name": creatorName, "version": creatorVersion],
            "entries": entries,
        ]
        let root: [String: Any] = ["log": log]
        return (try? JSONSerialization.data(withJSONObject: root,
                                            options: [.prettyPrinted, .sortedKeys]))
            ?? Data("{\"log\":{\"version\":\"1.2\",\"entries\":[]}}".utf8)
    }

    private static func entry(_ detail: CaptureDetail) -> [String: Any] {
        let record = detail.record
        let url = SensitiveData.maskedURLPath(record.url)
        var request: [String: Any] = [
            "method": record.method,
            "url": url,
            "httpVersion": "HTTP/1.1",
            "cookies": requestCookies(detail.headers?.request ?? []),
            "headers": detail.headers?.request.map {
                ["name": $0.name, "value": $0.value]
            } ?? [],
            "queryString": queryItems(url),
            "headersSize": -1,
            "bodySize": record.requestBody?.size ?? 0,
        ]
        if let rawReq = detail.requestBody, !rawReq.isEmpty {
            let decReq = HTTPBodyDecoder.decodePayload(
                rawReq,
                transferEncoding: detail.headers?.requestValue("Transfer-Encoding"),
                contentEncoding: record.requestBody?.contentEncoding ?? detail.headers?.requestValue("Content-Encoding")
            )
            let reqMime = record.requestBody?.contentType
                ?? detail.headers?.requestValue("Content-Type")
                ?? "application/octet-stream"
            var postData: [String: Any] = ["mimeType": reqMime]
            if let text = String(data: decReq.data, encoding: .utf8) {
                postData["text"] = text
            } else {
                postData["text"] = decReq.data.base64EncodedString()
                postData["encoding"] = "base64"
            }
            if record.requestBody?.truncated == true {
                postData["_truncated"] = true
                postData["_originalSize"] = record.requestBody?.originalSize ?? decReq.data.count
            }
            request["postData"] = postData
        }
        var content: [String: Any] = [
            "size": record.responseBody?.size ?? 0,
            "mimeType": record.contentType ?? "",
        ]
        if let rawResp = detail.responseBody, !rawResp.isEmpty {
            let decResp = HTTPBodyDecoder.decodePayload(
                rawResp,
                transferEncoding: detail.headers?.responseValue("Transfer-Encoding"),
                contentEncoding: record.responseBody?.contentEncoding ?? detail.headers?.responseValue("Content-Encoding"),
                isChunkedHint: record.chunked == true
            )
            content["size"] = decResp.data.count
            if let text = String(data: decResp.data, encoding: .utf8) {
                content["text"] = text
            } else {
                content["text"] = decResp.data.base64EncodedString()
                content["encoding"] = "base64"
            }
        }
        if record.responseBody?.truncated == true {
            content["_truncated"] = true
            content["_originalSize"] = record.responseBody?.originalSize ?? 0
        }
        let redirect = detail.headers?.responseValue("Location") ?? ""
        let response: [String: Any] = [
            "status": record.status ?? 0,
            "statusText": statusText(record.status),
            "httpVersion": "HTTP/1.1",
            "cookies": responseCookies(detail.headers?.response ?? []),
            "headers": detail.headers?.response.map {
                ["name": $0.name, "value": $0.value]
            } ?? [],
            "content": content,
            "redirectURL": SensitiveData.maskedURLPath(redirect),
            "headersSize": -1,
            "bodySize": record.responseBody?.size ?? 0,
        ]
        let duration = record.durationMs ?? 0
        let wait = record.ttfbMs ?? -1
        var entry: [String: Any] = [
            "startedDateTime": iso8601(record.startedAt, fractional: false),
            "time": duration,
            "request": request,
            "response": response,
            "cache": [:],
            "timings": [
                "send": 0,
                "wait": wait,
                "receive": max(0, duration - max(wait, 0)),
            ],
        ]
        if let rule = record.rule { entry["_rule"] = rule }
        if let error = record.error { entry["_error"] = error }
        if let redacted = detail.headers?.redactedNames, !redacted.isEmpty {
            entry["_redactedHeaders"] = redacted
        }
        return entry
    }

    // MARK: - 单条

    private static func entry(_ transaction: HTTPTransaction,
                              headerLookup: ((HeaderRef) -> StoredHeaders?)?) -> [String: Any] {
        let request = transaction.request
        let uri = SensitiveData.maskedURLPath(request.url)

        var requestObject: [String: Any] = [
            "method": request.method,
            "url": uri,
            "httpVersion": "HTTP/1.1",
            // 首期不保存原始头；保留空数组是 HAR 的合法形态，不是占位欺骗。
            "headers": [],
            "cookies": [],
            "queryString": queryItems(uri),
            "headersSize": -1,
            "bodySize": request.declaredBodyLength ?? 0,
        ]
        if let ua = request.userAgent {
            requestObject["headers"] = [["name": "User-Agent", "value": ua]]
        }
        // 有头快照时用脱敏后的完整头覆盖（比只有 UA 更完整）；值已经过
        // HeaderStore 脱敏，导出文件里不会出现明文凭证。
        var storedHeaders: StoredHeaders?
        if let ref = transaction.headers, let lookup = headerLookup {
            storedHeaders = lookup(ref)
        }
        if let stored = storedHeaders {
            requestObject["headers"] = stored.request.map {
                ["name": $0.name, "value": $0.value]
            }
            requestObject["cookies"] = requestCookies(stored.request)
        }

        var responseObject: [String: Any] = [
            "status": transaction.response?.status ?? 0,
            "statusText": statusText(transaction.response?.status),
            "httpVersion": "HTTP/1.1",
            "headers": [],
            "cookies": [],
            "content": content(of: transaction),
            "redirectURL": "",
            "headersSize": -1,
            "bodySize": Int(transaction.bytesDown),
        ]

        if let stored = storedHeaders {
            responseObject["headers"] = stored.response.map {
                ["name": $0.name, "value": $0.value]
            }
            responseObject["cookies"] = responseCookies(stored.response)
            responseObject["redirectURL"] = SensitiveData.maskedURLPath(
                stored.responseValue("Location") ?? "")
        }

        var entry: [String: Any] = [
            "startedDateTime": iso8601(transaction.startedAt),
            "time": transaction.durationMs ?? 0,
            "request": requestObject,
            "response": responseObject,
            "cache": [:],
            "timings": timings(transaction),
            // 自定义字段按 HAR 约定用下划线开头，不会与标准字段冲突。
            "_connectionID": transaction.connectionID.uuidString,
            "_sequence": transaction.sequence,
            "_bytesUp": Int(transaction.bytesUp),
            "_bytesDown": Int(transaction.bytesDown),
        ]
        if let stream = transaction.streamID { entry["_streamID"] = Int(stream) }
        if let rule = transaction.rule { entry["_rule"] = rule }
        if let policy = transaction.policy { entry["_policy"] = policy }
        if let error = transaction.error { entry["_error"] = error }
        if !transaction.notes.isEmpty { entry["_notes"] = transaction.notes }
        if let stored = storedHeaders, !stored.redactedNames.isEmpty {
            entry["_redactedHeaders"] = stored.redactedNames
        }
        return entry
    }

    /// HAR 的 `content` 块。body 没有保存，`size` 只表达「传了多少」。
    private static func content(of transaction: HTTPTransaction) -> [String: Any] {
        var content: [String: Any] = [
            "size": Int(transaction.bytesDown),
            "mimeType": transaction.response?.contentType ?? "application/octet-stream",
        ]
        // 文本且已知长度时可以给出 content 的文本形态；首期不存 body，
        // 这里不构造假 body。
        if transaction.response?.isChunked == true {
            content["_chunked"] = true
        }
        return content
    }

    /// HAR timings：send 未知、wait = TTFB、receive = 总耗时 - TTFB。
    ///
    /// -1 是 HAR 规定的「未知」，比填 0 更诚实：0 会被工具当成真的零耗时。
    private static func timings(_ transaction: HTTPTransaction) -> [String: Any] {
        guard let duration = transaction.durationMs else {
            return ["send": -1, "wait": -1, "receive": -1]
        }
        let ttfb = transaction.ttfbMs ?? duration
        return [
            "send": -1,
            "wait": ttfb,
            "receive": max(0, duration - ttfb),
        ]
    }

    // MARK: - Cookie

    /// 请求 `Cookie` 头里的每一对 `name=value`。已脱敏的值（`***`）原样保留。
    private static func requestCookies(_ fields: [HeaderField]) -> [[String: String]] {
        var out: [[String: String]] = []
        for field in fields where field.name.lowercased() == "cookie" {
            for segment in field.value.split(separator: ";") {
                if let cookie = cookiePair(String(segment)) { out.append(cookie) }
            }
        }
        return out
    }

    /// 每个 `Set-Cookie` 头只有第一段是 cookie，后面是 Path/HttpOnly 等属性。
    private static func responseCookies(_ fields: [HeaderField]) -> [[String: String]] {
        var out: [[String: String]] = []
        for field in fields where field.name.lowercased() == "set-cookie" {
            let first = field.value.split(separator: ";", maxSplits: 1).first ?? ""
            if let cookie = cookiePair(String(first)) { out.append(cookie) }
        }
        return out
    }

    private static func cookiePair(_ segment: String) -> [String: String]? {
        let trimmed = segment.trimmingCharacters(in: .whitespaces)
        guard let eq = trimmed.firstIndex(of: "=") else { return nil }
        let name = String(trimmed[..<eq]).trimmingCharacters(in: .whitespaces)
        guard !name.isEmpty else { return nil }
        let value = String(trimmed[trimmed.index(after: eq)...])
            .trimmingCharacters(in: .whitespaces)
        return ["name": name, "value": value]
    }

    // MARK: - URL 工具

    /// 从完整 URL 里拆 query 参数。HAR 要求的是键值对数组。
    static func queryItems(_ url: String) -> [[String: String]] {
        guard let mark = url.firstIndex(of: "?") else { return [] }
        var query = url[url.index(after: mark)...]
        if let hash = query.firstIndex(of: "#") {
            query = query[..<hash]
        }
        return query.split(separator: "&").compactMap { pair in
            let parts = pair.split(separator: "=", maxSplits: 1,
                                   omittingEmptySubsequences: false)
            guard let name = parts.first, !name.isEmpty else { return nil }
            let rawName = String(name)
            let rawValue = parts.count == 2 ? String(parts[1]) : ""
            return [
                "name": rawName.removingPercentEncoding ?? rawName,
                "value": rawValue.removingPercentEncoding ?? rawValue,
            ]
        }
    }

    private static func statusText(_ status: Int?) -> String {
        switch status {
        case 200: return "OK"
        case 204: return "No Content"
        case 301: return "Moved Permanently"
        case 302: return "Found"
        case 304: return "Not Modified"
        case 400: return "Bad Request"
        case 403: return "Forbidden"
        case 404: return "Not Found"
        case 502: return "Bad Gateway"
        case 503: return "Service Unavailable"
        case 504: return "Gateway Timeout"
        default: return status.map { "Status \($0)" } ?? ""
        }
    }

    /// 零 formatter 分配的线程安全 UTC ISO-8601 格式化，避免大批量 HAR 导出每条新建 ISO8601DateFormatter。
    private static func iso8601(_ date: Date, fractional: Bool = true) -> String {
        let ti = date.timeIntervalSince1970
        let secFloor = floor(ti)
        var sec = time_t(secFloor)
        var utc = tm()
        gmtime_r(&sec, &utc)
        let y = Int(utc.tm_year) + 1900
        let m = Int(utc.tm_mon) + 1
        let d = Int(utc.tm_mday)
        let H = Int(utc.tm_hour)
        let M = Int(utc.tm_min)
        let S = Int(utc.tm_sec)
        if fractional {
            let ms = max(0, min(999, Int(((ti - secFloor) * 1000.0).rounded(.down))))
            var buf = [UInt8](repeating: 0, count: 24)
            buf[0] = UInt8(48 + (y / 1000) % 10)
            buf[1] = UInt8(48 + (y / 100) % 10)
            buf[2] = UInt8(48 + (y / 10) % 10)
            buf[3] = UInt8(48 + y % 10)
            buf[4] = 45
            buf[5] = UInt8(48 + m / 10)
            buf[6] = UInt8(48 + m % 10)
            buf[7] = 45
            buf[8] = UInt8(48 + d / 10)
            buf[9] = UInt8(48 + d % 10)
            buf[10] = 84
            buf[11] = UInt8(48 + H / 10)
            buf[12] = UInt8(48 + H % 10)
            buf[13] = 58
            buf[14] = UInt8(48 + M / 10)
            buf[15] = UInt8(48 + M % 10)
            buf[16] = 58
            buf[17] = UInt8(48 + S / 10)
            buf[18] = UInt8(48 + S % 10)
            buf[19] = 46 // '.'
            buf[20] = UInt8(48 + (ms / 100) % 10)
            buf[21] = UInt8(48 + (ms / 10) % 10)
            buf[22] = UInt8(48 + ms % 10)
            buf[23] = 90 // 'Z'
            return String(decoding: buf, as: UTF8.self)
        }
        var buf = [UInt8](repeating: 0, count: 20)
        buf[0] = UInt8(48 + (y / 1000) % 10)
        buf[1] = UInt8(48 + (y / 100) % 10)
        buf[2] = UInt8(48 + (y / 10) % 10)
        buf[3] = UInt8(48 + y % 10)
        buf[4] = 45
        buf[5] = UInt8(48 + m / 10)
        buf[6] = UInt8(48 + m % 10)
        buf[7] = 45
        buf[8] = UInt8(48 + d / 10)
        buf[9] = UInt8(48 + d % 10)
        buf[10] = 84
        buf[11] = UInt8(48 + H / 10)
        buf[12] = UInt8(48 + H % 10)
        buf[13] = 58
        buf[14] = UInt8(48 + M / 10)
        buf[15] = UInt8(48 + M % 10)
        buf[16] = 58
        buf[17] = UInt8(48 + S / 10)
        buf[18] = UInt8(48 + S % 10)
        buf[19] = 90
        return String(decoding: buf, as: UTF8.self)
    }
}
