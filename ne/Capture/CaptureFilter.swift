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
    /// 只保留 HTTP/HTTPS 事务（关掉则连 raw TCP 连接也记录）。
    var httpOnly = true
    /// 隐藏 Apple / iCloud / App Store 相关域名。
    var hideApple = true
    /// 隐藏崩溃上报与统计域名。
    var hideCrashReporters = true
    /// 隐藏 UDP 会话记录。
    var hideUDP = false
    /// 只保留 URL 里含任一关键词的事务；空表示不限制。
    var keywords: [String] = []
    /// 只保留 URL 匹配该通配符模式的事务（`*` / `?`）；nil 表示不限制。
    var pattern: String?
    /// 只保留这些方法；空表示不限制。
    var methods: Set<String> = []
    /// 只保留这些状态码；空表示不限制。
    var statuses: Set<Int> = []

    /// 判断一条事务是否应该被记录。
    ///
    /// - Parameter transaction: 已填充请求信息的事务（响应可能还没到）。
    func matches(_ transaction: HTTPTransaction) -> Bool {
        let url = transaction.request.url

        if !methods.isEmpty, !methods.contains(transaction.request.method.uppercased()) {
            return false
        }
        if !statuses.isEmpty {
            // 响应还没到的请求不能断言状态，先保留——否则「进行中」列表会
            // 因为状态过滤而空白，用户看不到正在发生的请求。
            if let status = transaction.response?.status, !statuses.contains(status) {
                return false
            }
        }
        if hideApple, Self.isAppleHost(transaction.request.host) { return false }
        if hideCrashReporters, Self.isCrashReporter(transaction.request.host) { return false }
        if !keywords.isEmpty {
            let lower = url.lowercased()
            guard keywords.contains(where: { lower.contains($0.lowercased()) }) else {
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
            let lower = url.lowercased()
            guard keywords.contains(where: { lower.contains($0.lowercased()) }) else {
                return false
            }
        }
        if let pattern, !WildcardMatch.matches(pattern, url, caseSensitive: false) {
            return false
        }
        return true
    }

    // MARK: - 噪声域名

    /// Apple 系统服务的域名。它们数量大、内容固定，默认不记录。
    static func isAppleHost(_ host: String) -> Bool {
        let h = host.lowercased()
        let suffixes = [
            ".apple.com", ".icloud.com", ".mzstatic.com", ".apple-cloudkit.com",
            ".cdn-apple.com", ".aaplimg.com",
        ]
        if h == "apple.com" || h == "icloud.com" { return true }
        return suffixes.contains { h.hasSuffix($0) }
    }

    /// 崩溃上报与统计。系统或 SDK 自己发的，不是用户行为。
    static func isCrashReporter(_ host: String) -> Bool {
        let h = host.lowercased()
        let suffixes = [
            ".crashlytics.com", ".sentry.io", ".bugly.qq.com",
            ".umeng.com", ".google-analytics.com", ".doubleclick.net",
        ]
        if h.hasSuffix(".apple.com") && h.contains("metrics") { return true }
        return suffixes.contains { h.hasSuffix($0) }
    }
}
