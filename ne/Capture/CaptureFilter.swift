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
struct CaptureFilter: Equatable {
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

    /// 判断一条事务是否应该被记录。
    ///
    /// - Parameter transaction: 已填充请求信息的事务（响应可能还没到）。
    func matches(_ transaction: HTTPTransaction) -> Bool {
        let url = transaction.request.url

        if !methods.isEmpty {
            let m = transaction.request.method
            if !methods.contains(m) && !methods.contains(m.uppercased()) {
                return false
            }
        }
        if !statuses.isEmpty {
            // 响应还没到的请求不能断言状态，先保留——否则「进行中」列表会
            // 因为状态过滤而空白，用户看不到正在发生的请求。
            if let status = transaction.response?.status, !statuses.contains(status) {
                return false
            }
        }
        if !graphqlOperations.isEmpty {
            guard let operation = transaction.graphqlOperation, !operation.isEmpty else {
                return false
            }
            let parts = operation.split(separator: ",")
                .map { $0.trimmingCharacters(in: .whitespaces) }
            guard parts.contains(where: { graphqlOperations.contains($0) }) else {
                return false
            }
        }
        if hideApple, Self.isAppleHost(transaction.request.host) { return false }
        if hideCrashReporters, Self.isCrashReporter(transaction.request.host) { return false }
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
