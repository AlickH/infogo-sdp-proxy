import Foundation

/// 抓包记录范围的过滤器。
///
/// ## 范围分离
///
/// 它只决定「这条事务要不要进最近列表 / 要不要落盘」，**不决定解密**。
/// 解密范围由 MITM host list 决定。把两者混在一起，会出现「用户以为限制了
/// 抓包范围，实际仍然在解密全部流量」这种误导。
///
/// ## 语义与默认值
///
/// 默认排除 Apple / iCloud / 崩溃上报这些「噪声但大量」的目标：它们占请求
/// 数的绝大多数，对排查没有帮助，还会让真正关心的请求被挤掉。用户可以关掉。
struct CaptureFilter: Equatable, Codable {
    /// 表达式维度的组合方式。噪声隐藏（hideApple 等）始终按 AND 生效，不受此影响。
    enum Logic: String, Equatable, Codable, Sendable {
        case and
        case or
    }

    /// 隐藏 Apple / iCloud / App Store 相关域名。
    var hideApple = true
    /// 隐藏崩溃上报与统计域名。
    var hideCrashReporters = true
    /// 只保留 URL 里含任一关键词的事务；空表示不限制。
    var keywords: [String] = []
    /// 只保留 URL 匹配该通配符模式的事务（`*` / `?`）；nil 表示不限制。
    var pattern: String?
    /// 只保留这些方法；空表示不限制。
    var methods: Set<String> = []
    /// 只保留这些状态码；空表示不限制。
    var statuses: Set<Int> = []
    /// 只保留 GraphQL operation 名命中任一项的事务；空表示不限制。
    /// 批次事务的 operation 为逗号拼接，任一分量命中即可保留。
    var graphqlOperations: Set<String> = []
    /// 维度组合逻辑，默认 AND。
    var logic: Logic = .and
    /// Host 包含（不区分大小写子串）；空表示不限制。
    var hostContains: String = ""
    /// Query 串包含（不区分大小写子串）；空表示不限制。
    var queryContains: String = ""
    /// 协议（http/https）；nil 表示不限制。
    var scheme: String?
    /// 状态码段（2xx/3xx/4xx/5xx）；nil 表示不限制，与 statuses 可叠加。
    var statusClass: String?
    /// 请求头行子串（`Name: Value` 拼接后不区分大小写匹配）；空表示不限制。
    var requestHeaderContains: String = ""
    /// 响应头行子串；空表示不限制。
    var responseHeaderContains: String = ""
    /// 时长下限（毫秒，含端点）；nil 表示不限制。
    var minDurationMs: Int?
    /// 时长上限（毫秒，含端点）；nil 表示不限制。
    var maxDurationMs: Int?
    /// 响应正文大小下限（字节，含端点）；nil 表示不限制。
    var minResponseBodyBytes: Int?
    /// 响应正文大小上限（字节，含端点）；nil 表示不限制。
    var maxResponseBodyBytes: Int?
    /// 发起进程名包含（不区分大小写子串）；空表示不限制。
    var processNameContains: String = ""

    /// 是否设置了任一表达式维度（UI 判断「表达式是否生效」用）。
    var hasActiveExpression: Bool {
        !keywords.isEmpty || pattern != nil || !methods.isEmpty || !statuses.isEmpty
            || !graphqlOperations.isEmpty || !hostContains.isEmpty
            || !queryContains.isEmpty || scheme != nil || statusClass != nil
            || !requestHeaderContains.isEmpty || !responseHeaderContains.isEmpty
            || minDurationMs != nil || maxDurationMs != nil
            || minResponseBodyBytes != nil || maxResponseBodyBytes != nil
            || !processNameContains.isEmpty
    }

    /// 判断一条事务是否应该被记录（不带头信息时头维度放行）。
    func matches(_ transaction: HTTPTransaction) -> Bool {
        matches(transaction, headers: nil)
    }

    /// 判断一条事务是否应该被记录。头维度需要 `headers` 才判定；
    /// 落盘路径在事务完成阶段传入，界面路径由调用方按可用数据构造探针。
    func matches(_ transaction: HTTPTransaction, headers: StoredHeaders?) -> Bool {
        var probe = CaptureFilterProbe()
        probe.url = transaction.request.url
        probe.host = transaction.request.host
        probe.query = Self.query(of: transaction.request.path)
        probe.method = transaction.request.method
        probe.scheme = transaction.request.scheme
        probe.status = transaction.response?.status
        probe.durationMs = transaction.durationMs
        probe.requestBodySize = transaction.requestBody?.originalSize
        probe.responseBodySize = transaction.responseBody?.originalSize
        probe.graphqlOperation = transaction.graphqlOperation
        probe.processName = transaction.processName
        if let headers {
            probe.requestHeaders = headers.request.map { "\($0.name): \($0.value)" }
            probe.responseHeaders = headers.response.map { "\($0.name): \($0.value)" }
        }
        return matches(probe: probe)
    }

    /// 探针评估：落盘过滤与 UI 过滤共用同一口径。
    ///
    /// 响应未到达（status/duration/bodySize 为 nil）时对应维度放行——进行中
    /// 的事务不能因响应维度过滤而从列表消失。头维度同理：lines 为 nil 表示
    /// 调用方没有头数据，放行；空数组表示已加载且无头，不匹配。
    func matches(probe: CaptureFilterProbe) -> Bool {
        if hideApple, Self.isAppleHost(probe.host) { return false }
        if hideCrashReporters, Self.isCrashReporter(probe.host) { return false }
        var dims: [Bool] = []
        if !keywords.isEmpty {
            dims.append(Self.containsAnyKeyword(probe.url, keywords: keywords))
        }
        if let pattern {
            dims.append(WildcardMatch.matches(pattern, probe.url, caseSensitive: false))
        }
        if !methods.isEmpty {
            dims.append(methods.contains(probe.method)
                || methods.contains(probe.method.uppercased()))
        }
        if !statuses.isEmpty {
            dims.append(probe.status.map { statuses.contains($0) } ?? true)
        }
        if let statusClass, let range = Self.statusClassRange(statusClass) {
            dims.append(probe.status.map { range.contains($0) } ?? true)
        }
        if !hostContains.isEmpty {
            dims.append(probe.host.lowercased().contains(hostContains.lowercased()))
        }
        if !queryContains.isEmpty {
            dims.append(probe.query.lowercased().contains(queryContains.lowercased()))
        }
        if let scheme {
            dims.append(probe.scheme.lowercased() == scheme.lowercased())
        }
        if !graphqlOperations.isEmpty {
            if let operation = probe.graphqlOperation, !operation.isEmpty {
                let parts = operation.split(separator: ",")
                    .map { $0.trimmingCharacters(in: .whitespaces) }
                dims.append(parts.contains(where: { graphqlOperations.contains($0) }))
            } else {
                dims.append(false)
            }
        }
        if !requestHeaderContains.isEmpty {
            dims.append(Self.headerLinesContain(probe.requestHeaders,
                                                needle: requestHeaderContains))
        }
        if !responseHeaderContains.isEmpty {
            dims.append(Self.headerLinesContain(probe.responseHeaders,
                                                needle: responseHeaderContains))
        }
        if let minDurationMs {
            dims.append(probe.durationMs.map { $0 >= minDurationMs } ?? true)
        }
        if let maxDurationMs {
            dims.append(probe.durationMs.map { $0 <= maxDurationMs } ?? true)
        }
        if let minResponseBodyBytes {
            dims.append(probe.responseBodySize.map { $0 >= minResponseBodyBytes } ?? true)
        }
        if let maxResponseBodyBytes {
            dims.append(probe.responseBodySize.map { $0 <= maxResponseBodyBytes } ?? true)
        }
        if !processNameContains.isEmpty {
            dims.append(probe.processName?.lowercased()
                .contains(processNameContains.lowercased()) ?? false)
        }
        guard !dims.isEmpty else { return true }
        return logic == .or ? dims.contains(true) : dims.allSatisfy { $0 }
    }

    private static func query(of path: String) -> String {
        guard let question = path.firstIndex(of: "?") else { return "" }
        return String(path[path.index(after: question)...])
    }

    private static func statusClassRange(_ text: String) -> Range<Int>? {
        switch text.lowercased().trimmingCharacters(in: .whitespaces) {
        case "1xx": return 100..<200
        case "2xx": return 200..<300
        case "3xx": return 300..<400
        case "4xx": return 400..<500
        case "5xx": return 500..<600
        default: return nil
        }
    }

    /// 头行子串匹配：lines 为 nil（无数据）放行；needle 自己先小写化一次。
    private static func headerLinesContain(_ lines: [String]?,
                                           needle: String) -> Bool {
        guard let lines else { return true }
        let lowered = needle.lowercased()
        return lines.contains { $0.lowercased().contains(lowered) }
    }

    /// 关键词过滤对 URL 生效；这里单独暴露给「输入关键词时实时过滤 UI 列表」。
    func matchesURL(_ url: String) -> Bool {
        if !keywords.isEmpty {
            guard Self.containsAnyKeyword(url, keywords: keywords) else {
                return false
            }
        }
        if let pattern, !WildcardMatch.matches(pattern, url, caseSensitive: false) {
            return false
        }
        return true
    }

    // MARK: - 噪声域名

    private static let appleSuffixes = [
        ".apple.com", ".icloud.com", ".mzstatic.com", ".apple-cloudkit.com",
        ".cdn-apple.com", ".aaplimg.com",
    ]

    private static let crashReporterSuffixes = [
        ".crashlytics.com", ".sentry.io", ".bugly.qq.com",
        ".umeng.com", ".google-analytics.com", ".doubleclick.net",
        ".bugsnag.com", ".app-measurement.com", ".app-analytics-services.com",
        ".appcenter.ms", ".rollbar.com", ".raygun.io", ".instabug.com",
    ]

    private static let crashReporterHosts = [
        "crashlytics.com",
        "sentry.io",
        "bugsnag.com",
        "app-measurement.com",
        "app-analytics-services.com",
        "crashlyticsreports-pa.googleapis.com",
        "firebaselogging.googleapis.com",
        "firebaselogging-pa.googleapis.com",
        "firebaseinstallations.googleapis.com",
    ]

    /// Apple 系统服务的域名。它们数量大、内容固定，默认不记录。
    static func isAppleHost(_ host: String) -> Bool {
        if asciiEqualsLower(host, "apple.com") || asciiEqualsLower(host, "icloud.com") {
            return true
        }
        for suffix in appleSuffixes {
            if asciiHasSuffixLower(host, suffix) { return true }
        }
        return false
    }

    /// 崩溃上报与统计。系统或 SDK 自己发的，不是用户行为。
    static func isCrashReporter(_ host: String) -> Bool {
        if asciiHasSuffixLower(host, ".apple.com") && asciiContainsLower(host, "metrics") {
            return true
        }
        for exact in crashReporterHosts {
            if asciiEqualsLower(host, exact) { return true }
        }
        for suffix in crashReporterSuffixes {
            if asciiHasSuffixLower(host, suffix) { return true }
        }
        return false
    }

    private static func containsAnyKeyword(_ url: String, keywords: [String]) -> Bool {
        var isAllASCII = true
        for b in url.utf8 where b >= 0x80 { isAllASCII = false; break }
        if isAllASCII {
            for kw in keywords {
                var kwASCII = true
                for b in kw.utf8 where b >= 0x80 { kwASCII = false; break }
                if kwASCII {
                    if asciiContainsCaseInsensitive(url, kw) { return true }
                } else {
                    if url.lowercased().contains(kw.lowercased()) { return true }
                }
            }
            return false
        }
        let lower = url.lowercased()
        return keywords.contains { lower.contains($0.lowercased()) }
    }

    @inline(__always)
    private static func asciiLower(_ b: UInt8) -> UInt8 {
        (b >= 65 && b <= 90) ? (b &+ 32) : b
    }

    @inline(__always)
    private static func asciiEqualsLower(_ s: String, _ lowerLiteral: String) -> Bool {
        let a = s.utf8
        let b = lowerLiteral.utf8
        guard a.count == b.count else { return false }
        var ia = a.startIndex
        var ib = b.startIndex
        while ia < a.endIndex {
            if asciiLower(a[ia]) != b[ib] { return false }
            ia = a.index(after: ia)
            ib = b.index(after: ib)
        }
        return true
    }

    @inline(__always)
    private static func asciiHasSuffixLower(_ s: String, _ lowerSuffix: String) -> Bool {
        let a = s.utf8
        let b = lowerSuffix.utf8
        guard a.count >= b.count else { return false }
        var ia = a.index(a.endIndex, offsetBy: -b.count)
        var ib = b.startIndex
        while ib < b.endIndex {
            if asciiLower(a[ia]) != b[ib] { return false }
            ia = a.index(after: ia)
            ib = b.index(after: ib)
        }
        return true
    }

    @inline(__always)
    private static func asciiContainsLower(_ s: String, _ lowerNeedle: String) -> Bool {
        let a = s.utf8
        let b = lowerNeedle.utf8
        let nCount = b.count
        guard nCount > 0 else { return true }
        guard a.count >= nCount else { return false }
        let first = b[b.startIndex]
        let limit = a.index(a.endIndex, offsetBy: -nCount)
        var start = a.startIndex
        while start <= limit {
            if asciiLower(a[start]) == first {
                var ia = a.index(after: start)
                var ib = b.index(after: b.startIndex)
                var matched = true
                while ib < b.endIndex {
                    if asciiLower(a[ia]) != b[ib] { matched = false; break }
                    ia = a.index(after: ia)
                    ib = b.index(after: ib)
                }
                if matched { return true }
            }
            if start == limit { break }
            start = a.index(after: start)
        }
        return false
    }

    @inline(__always)
    private static func asciiContainsCaseInsensitive(_ haystack: String, _ needle: String) -> Bool {
        let a = haystack.utf8
        let b = needle.utf8
        let nCount = b.count
        guard nCount > 0 else { return true }
        guard a.count >= nCount else { return false }
        let first = asciiLower(b[b.startIndex])
        let limit = a.index(a.endIndex, offsetBy: -nCount)
        var start = a.startIndex
        while start <= limit {
            if asciiLower(a[start]) == first {
                var ia = a.index(after: start)
                var ib = b.index(after: b.startIndex)
                var matched = true
                while ib < b.endIndex {
                    if asciiLower(a[ia]) != asciiLower(b[ib]) { matched = false; break }
                    ia = a.index(after: ia)
                    ib = b.index(after: ib)
                }
                if matched { return true }
            }
            if start == limit { break }
            start = a.index(after: start)
        }
        return false
    }
}

/// 供 UI 列表（请求行 / 会话记录）构造的归一化过滤输入。
/// NE 事务、macapp 行模型、落盘记录都投影到这一份，判定口径一致。
struct CaptureFilterProbe {
    var url: String = ""
    var host: String = ""
    var query: String = ""
    var method: String = ""
    var scheme: String = ""
    var status: Int?
    var durationMs: Int?
    var requestBodySize: Int?
    var responseBodySize: Int?
    var graphqlOperation: String?
    var processName: String?
    /// `Name: Value` 行；nil = 无数据（头维度放行），空数组 = 已加载无头。
    var requestHeaders: [String]?
    var responseHeaders: [String]?
}

/// 一条保存的命名过滤器（UserDefaults 持久化，重启保留）。
struct SavedCaptureFilter: Codable, Equatable, Identifiable, Sendable {
    var id: String = UUID().uuidString
    var name: String
    var filter: CaptureFilter
}
