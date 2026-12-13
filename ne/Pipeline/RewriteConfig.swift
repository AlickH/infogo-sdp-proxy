import Foundation

/// 一条 HTTP 改写规则。
///
/// ## 为什么和路由规则分开
///
/// 路由规则决定「这条流量走哪个出口」，改写规则决定「这条请求/响应长什么样」。
/// 混在一个列表里会出现「URL-REGEX 命中 REJECT 和 URL 改写谁先」这种没有意义
/// 的顺序问题：它们作用在不同的阶段，不能互相覆盖。
struct RewriteRule: Identifiable, Equatable {
    enum Kind: String, Equatable {
        /// 改写请求 URL（可重定向到别的 host/路径）。
        case url
        /// 改写请求头。
        case requestHeader = "header-request"
        /// 改写响应头。
        case responseHeader = "header-response"
        /// 替换请求体（长度已知、≤4MB、未压缩时生效；替换内容用
        /// `inline:`/`file:` 前缀）。
        case requestBody = "body-request"
        /// 替换响应体（长度已知、≤4MB、未压缩时生效；替换内容用
        /// `inline:`/`file:` 前缀）。
        case responseBody = "body-response"
        /// 命中后直接返回本地内容，不再请求上游。
        case mapLocal = "map-local"
        /// 命中后以远程 URL 的响应充当响应（状态码/头可覆盖），不再请求原上游。
        /// replace 是远程 URL 模板（支持 `$1`）；获取走引擎上游工厂直拨，
        /// 不经 MITM，也不递归命中改写规则。
        case mapRemote = "map-remote"
    }

    /// 稳定标识，用于日志、UI 开关与命中统计。重复 id 会让「哪条规则生效」
    /// 无法解释，所以解析时拒绝重复。
    let id: String
    let kind: Kind
    /// 匹配用的正则（对完整 URL）。
    let match: String
    /// 替换目标：URL 重写是替换模板（支持 `$1`），header 改写成 `Name: Value`，
    /// **Value 为空（`Name:`）表示删除该头**；map-local 是本地文件路径或
    /// `inline:` 前缀的内联内容；map-remote 是远程 URL 模板（支持 `$1`）。
    let replace: String
    /// 只对这些 host 生效；空表示全部。空 hosts 需要 MITM 覆盖才能生效。
    let hosts: [String]
    let enabled: Bool
    /// Mock（map-local / map-remote）自定义状态码；map-local 的 nil 表示默认 200，
    /// map-remote 的 nil 表示沿用远程响应状态码。
    let statusCode: Int?
    /// Mock（map-local / map-remote）自定义响应头（每项 `Name: Value`，
    /// 空值表示删除该头；map-remote 时覆盖远程响应头）。
    let responseHeaders: [String]
    /// 规则注释（仅用于 UI 展示）。
    let comment: String
    /// GraphQL operation 名限定；空表示不限 operation。
    /// 非空时仅当请求正文提取的 operation 命中任一项才生效。
    let graphqlOperations: [String]

    init(id: String, kind: Kind, match: String, replace: String,
         hosts: [String], enabled: Bool,
         statusCode: Int? = nil, responseHeaders: [String] = [], comment: String = "",
         graphqlOperations: [String] = []) {
        self.id = id
        self.kind = kind
        self.match = match
        self.replace = replace
        self.hosts = hosts
        self.enabled = enabled
        self.statusCode = statusCode
        self.responseHeaders = responseHeaders
        self.comment = comment
        self.graphqlOperations = graphqlOperations
    }
}

/// 改写规则集合（`ne-config.json` 的 `rewrite` 数组）。
struct RewriteConfig: Equatable {
    var rules: [RewriteRule] = []

    func compiled() -> RewriteRuleSet {
        RewriteRuleSet(rules: rules)
    }

    // MARK: - 解析

    static func parse(_ raw: Any?) -> (config: RewriteConfig, issues: [ConfigIssue]) {
        var config = RewriteConfig()
        var issues: [ConfigIssue] = []
        guard let raw else { return (config, issues) }
        guard let list = raw as? [[String: Any]] else {
            issues.append(.error("rewrite", "期望对象数组，得到 \(type(of: raw))；已忽略"))
            return (config, issues)
        }

        var seenIDs = Set<String>()
        for (index, item) in list.enumerated() {
            let path = "rewrite[\(index)]"
            guard let kindRaw = item["kind"] as? String
                    ?? item["type"] as? String,
                  let kind = RewriteRule.Kind(rawValue: kindRaw.lowercased()) else {
                issues.append(.error(path + ".kind",
                                     "未知的改写类型「\(item["kind"] ?? item["type"] ?? "")」；已跳过"))
                continue
            }
            guard let id = (item["id"] as? String)?.trimmingCharacters(in: .whitespaces),
                  !id.isEmpty else {
                issues.append(.error(path + ".id", "缺少 id；已跳过"))
                continue
            }
            guard seenIDs.insert(id).inserted else {
                issues.append(.error(path + ".id", "id「\(id)」重复；已跳过"))
                continue
            }
            guard let match = item["match"] as? String, !match.isEmpty else {
                issues.append(.error(path + ".match", "缺少 match 正则；已跳过"))
                continue
            }
            guard let replace = item["replace"] as? String, !replace.isEmpty else {
                issues.append(.error(path + ".replace", "缺少 replace；已跳过"))
                continue
            }
            // 正则必须在加载时编译：否则运行时每条请求都要处理一次失败，
            // 用户也看不到「这条规则其实写错了」。
            do {
                _ = try NSRegularExpression(pattern: match)
            } catch {
                issues.append(.error(path + ".match",
                                     "正则无法编译：\(error.localizedDescription)；已跳过"))
                continue
            }
            let hosts = (item["hosts"] as? [String])?
                .map { $0.trimmingCharacters(in: .whitespaces).lowercased() }
                .filter { !$0.isEmpty } ?? []
            let enabled = (item["enabled"] as? Bool) ?? true
            let rawStatus = (item["status-code"] as? Int)
                ?? (item["status-code"] as? NSNumber)?.intValue
                ?? (item["status-code"] as? String).flatMap(Int.init)
            let statusCode = rawStatus.flatMap { (100...599).contains($0) ? $0 : nil }
            let responseHeaders = (item["response-headers"] as? [String])?
                .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                .filter { !$0.isEmpty } ?? []
            let comment = (item["comment"] as? String)?
                .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            var rawOperations: [String] = []
            if let list = item["graphql-operations"] as? [String] {
                rawOperations = list
            } else if let single = item["graphql-operation"] as? String {
                rawOperations = [single]
            } else if let value = item["graphql-operations"] ?? item["graphql-operation"] {
                issues.append(.error(path + ".graphql-operations",
                                     "期望字符串数组，得到 \(type(of: value))；已忽略"))
            }
            var seenOperations = Set<String>()
            let graphqlOperations = rawOperations
                .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                .filter { !$0.isEmpty && seenOperations.insert($0).inserted }
            if kind == .url, replace.lowercased().hasPrefix("http://") {
                issues.append(.error(path + ".replace",
                                     "URL 改写目标为 http 绝对 URL；https 引擎命中后回 502"))
            }
            if kind == .mapRemote, !replace.contains("://"), !replace.contains("$") {
                issues.append(.error(path + ".replace",
                                     "远程 URL 必须是 http(s) 绝对 URL 或含 $引用的模板；已跳过"))
                continue
            }
            config.rules.append(RewriteRule(id: id, kind: kind, match: match,
                                            replace: replace, hosts: hosts,
                                            enabled: enabled, statusCode: statusCode,
                                            responseHeaders: responseHeaders, comment: comment,
                                            graphqlOperations: graphqlOperations))
        }
        return (config, issues)
    }

    /// 找出「配了但永远不会生效」的规则：启用了，但 hosts 都不在 MITM 解密
    /// 名单里。没有 MITM 就拿不到明文 URL，改写无从谈起。
    func unreachable(mitm: MITMConfig) -> [RewriteRule] {
        let hostList = mitm.hostList
        return rules.filter { rule in
            guard rule.enabled, !rule.hosts.isEmpty else { return false }
            return !rule.hosts.contains { hostList.shouldIntercept(host: $0, port: 443) }
        }
    }
}

/// 一条交互式断点规则：命中 URL 在转发前挂起，等待 App 编辑/放行。
struct BreakpointRule: Identifiable, Equatable {
    let id: String
    /// 匹配完整 URL 的正则。
    let match: String
    /// 只对这些 host 生效；空表示全部。
    let hosts: [String]
    let enabled: Bool
    let onRequest: Bool
    let onResponse: Bool
    /// 单条断点等待秒数，超时自动放行并记 notes。
    let timeoutSeconds: Int
    let comment: String

    init(id: String, match: String, hosts: [String] = [], enabled: Bool = true,
         onRequest: Bool = true, onResponse: Bool = false,
         timeoutSeconds: Int = 45, comment: String = "") {
        self.id = id
        self.match = match
        self.hosts = hosts
        self.enabled = enabled
        self.onRequest = onRequest
        self.onResponse = onResponse
        self.timeoutSeconds = timeoutSeconds
        self.comment = comment
    }
}

/// 断点规则集合（`ne-config.json` 的 `breakpoints` 数组）。
struct BreakpointConfig: Equatable {
    var rules: [BreakpointRule] = []

    func compiled() -> BreakpointRuleSet {
        BreakpointRuleSet(rules: rules)
    }

    static func parse(_ raw: Any?) -> (config: BreakpointConfig, issues: [ConfigIssue]) {
        var config = BreakpointConfig()
        var issues: [ConfigIssue] = []
        guard let raw else { return (config, issues) }
        guard let list = raw as? [[String: Any]] else {
            issues.append(.error("breakpoints", "期望对象数组，得到 \(type(of: raw))；已忽略"))
            return (config, issues)
        }
        var seenIDs = Set<String>()
        for (index, item) in list.enumerated() {
            let path = "breakpoints[\(index)]"
            guard let id = (item["id"] as? String)?.trimmingCharacters(in: .whitespaces),
                  !id.isEmpty else {
                issues.append(.error(path + ".id", "缺少 id；已跳过"))
                continue
            }
            guard seenIDs.insert(id).inserted else {
                issues.append(.error(path + ".id", "id「\(id)」重复；已跳过"))
                continue
            }
            guard let match = item["match"] as? String, !match.isEmpty else {
                issues.append(.error(path + ".match", "缺少 match 正则；已跳过"))
                continue
            }
            do {
                _ = try NSRegularExpression(pattern: match)
            } catch {
                issues.append(.error(path + ".match",
                                     "正则无法编译：\(error.localizedDescription)；已跳过"))
                continue
            }
            let hosts = (item["hosts"] as? [String])?
                .map { $0.trimmingCharacters(in: .whitespaces).lowercased() }
                .filter { !$0.isEmpty } ?? []
            let onRequest = (item["on-request"] as? Bool) ?? true
            let onResponse = (item["on-response"] as? Bool) ?? false
            guard onRequest || onResponse else {
                issues.append(.error(path, "on-request 与 on-response 至少启用一项；已跳过"))
                continue
            }
            let rawTimeout = (item["timeout-seconds"] as? Int)
                ?? (item["timeout-seconds"] as? NSNumber)?.intValue
                ?? (item["timeout-seconds"] as? String).flatMap(Int.init)
            let timeout = min(600, max(5, rawTimeout ?? 45))
            let comment = (item["comment"] as? String)?
                .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            config.rules.append(BreakpointRule(
                id: id, match: match, hosts: hosts,
                enabled: (item["enabled"] as? Bool) ?? true,
                onRequest: onRequest, onResponse: onResponse,
                timeoutSeconds: timeout, comment: comment))
        }
        return (config, issues)
    }
}

/// 编译后断点规则集：正则只编译一次，匹配逻辑与改写规则一致。
struct BreakpointRuleSet {
    struct Compiled {
        let rule: BreakpointRule
        let regex: NSRegularExpression?
        let exactHosts: Set<String>
        let suffixHosts: [String]
        let hasHostFilter: Bool
    }

    private let items: [Compiled]

    init(rules: [BreakpointRule]) {
        var compiledItems: [Compiled] = []
        compiledItems.reserveCapacity(rules.count)
        for rule in rules {
            let regex = try? NSRegularExpression(pattern: rule.match)
            var exact: Set<String> = []
            var suffixes: [String] = []
            for pattern in rule.hosts {
                if pattern.hasPrefix("*.") {
                    suffixes.append(String(pattern.dropFirst(1)))
                } else {
                    exact.insert(pattern)
                }
            }
            compiledItems.append(Compiled(
                rule: rule, regex: regex, exactHosts: exact,
                suffixHosts: suffixes, hasHostFilter: !rule.hosts.isEmpty))
        }
        self.items = compiledItems
    }

    var isEmpty: Bool { items.isEmpty }

    /// 命中该 URL/host 且启用了请求阶段的第一条规则。
    func matchedRequest(url: String, host: String) -> BreakpointRule? {
        firstMatch(url: url, host: host) { $0.onRequest }
    }

    /// 命中该 URL/host 且启用了响应阶段的第一条规则。
    func matchedResponse(url: String, host: String) -> BreakpointRule? {
        firstMatch(url: url, host: host) { $0.onResponse }
    }

    private func firstMatch(url: String, host: String,
                            stage: (BreakpointRule) -> Bool) -> BreakpointRule? {
        guard !items.isEmpty else { return nil }
        let lowerHost = host.lowercased()
        let urlRange = NSRange(location: 0, length: url.utf16.count)
        for item in items {
            guard item.rule.enabled, stage(item.rule) else { continue }
            if item.hasHostFilter {
                var allowed = item.exactHosts.contains(lowerHost)
                if !allowed {
                    for suffix in item.suffixHosts {
                        if lowerHost.hasSuffix(suffix) { allowed = true; break }
                    }
                }
                guard allowed else { continue }
            }
            guard let regex = item.regex else { continue }
            if regex.firstMatch(in: url, options: [], range: urlRange) != nil {
                return item.rule
            }
        }
        return nil
    }
}

/// 编译后的改写规则集：正则只编译一次。
struct RewriteRuleSet {
    struct Compiled {
        let rule: RewriteRule
        let regex: NSRegularExpression?
        let exactHosts: Set<String>
        let suffixHosts: [String] // 带前导 '.'，例如 ".example.com"
        let hasHostFilter: Bool
    }

    private let items: [Compiled]
    private let regexes: [String: NSRegularExpression]

    init(rules: [RewriteRule]) {
        var regexMap: [String: NSRegularExpression] = [:]
        regexMap.reserveCapacity(rules.count)
        var compiledItems: [Compiled] = []
        compiledItems.reserveCapacity(rules.count)
        for rule in rules {
            // 每条规则只编译一次正则，避免同时给 regexes 和 items 重复编译。
            let regex = try? NSRegularExpression(pattern: rule.match)
            if let regex { regexMap[rule.id] = regex }
            var exact: Set<String> = []
            var suffixes: [String] = []
            for pattern in rule.hosts {
                if pattern.hasPrefix("*.") {
                    suffixes.append(String(pattern.dropFirst(1)))
                } else {
                    exact.insert(pattern)
                }
            }
            compiledItems.append(Compiled(
                rule: rule,
                regex: regex,
                exactHosts: exact,
                suffixHosts: suffixes,
                hasHostFilter: !rule.hosts.isEmpty))
        }
        self.regexes = regexMap
        self.items = compiledItems
    }

    var isEmpty: Bool { items.isEmpty }

    /// 用规则的正则把 URL 替换成新 URL；规则没命中返回 nil。
    ///
    /// 用 `stringByReplacingMatches` 而不是手工拼：`$1` 这类模板语法交给
    /// `NSRegularExpression`，和用户从其它工具迁移过来的写法一致。
    func replacing(_ rule: RewriteRule, in url: String) -> String? {
        guard let regex = regexes[rule.id] else { return nil }
        let range = NSRange(location: 0, length: url.utf16.count)
        guard regex.firstMatch(in: url, options: [], range: range) != nil else {
            return nil
        }
        return regex.stringByReplacingMatches(in: url, options: [], range: range,
                                              withTemplate: rule.replace)
    }

    /// operation 维度是否命中：规则未限定 operation 时恒真；限定了则正文必须
    /// 提取出 operation 且任一分量在限定列表内（批次的逗号拼接逐项比对）。
    static func operationMatches(rule: RewriteRule, operation: String?) -> Bool {
        guard !rule.graphqlOperations.isEmpty else { return true }
        guard let operation, !operation.isEmpty else { return false }
        let allowed = Set(rule.graphqlOperations)
        return operation.split(separator: ",")
            .contains { allowed.contains(String($0).trimmingCharacters(in: .whitespaces)) }
    }

    /// 找出对某个 URL/host 生效的规则，按书写顺序。
    ///
    /// 返回多条而不是一条：URL 重写与 header 改写可以同时命中，顺序由调用方
    /// 按 `RewriteRule.Kind` 的固定阶段执行（见 docs/MITM.md 的改写顺序）。
    /// `graphqlOperation` 为 nil 时限定 operation 的规则不命中（正文未就绪阶段）；
    /// 正文就绪后调用方带 operation 重新匹配。
    func matched(url: String, host: String, graphqlOperation: String? = nil) -> [RewriteRule] {
        guard !items.isEmpty else { return [] }
        var needsLower = false
        for b in host.utf8 {
            if (b >= 65 && b <= 90) || b >= 0x80 { needsLower = true; break }
        }
        let lowerHost = needsLower ? host.lowercased() : host
        let urlRange = NSRange(location: 0, length: url.utf16.count)
        var out: [RewriteRule] = []
        for item in items {
            guard item.rule.enabled else { continue }
            guard Self.operationMatches(rule: item.rule, operation: graphqlOperation) else { continue }
            if item.hasHostFilter {
                var allowed = item.exactHosts.contains(lowerHost)
                if !allowed {
                    for suffix in item.suffixHosts {
                        if lowerHost.hasSuffix(suffix) { allowed = true; break }
                    }
                }
                guard allowed else { continue }
            }
            guard let regex = item.regex else { continue }
            if regex.firstMatch(in: url, options: [], range: urlRange) != nil {
                out.append(item.rule)
            }
        }
        return out
    }

    /// 是否存在 URL/host 命中且限定了 operation 的启用规则。
    /// 引擎据此决定要不要为了提取 operation 而缓冲请求正文。
    func hasOperationScopedMatch(url: String, host: String) -> Bool {
        guard !items.isEmpty else { return false }
        let lowerHost = host.lowercased()
        let urlRange = NSRange(location: 0, length: url.utf16.count)
        for item in items where item.rule.enabled && !item.rule.graphqlOperations.isEmpty {
            if item.hasHostFilter {
                var allowed = item.exactHosts.contains(lowerHost)
                if !allowed {
                    for suffix in item.suffixHosts {
                        if lowerHost.hasSuffix(suffix) { allowed = true; break }
                    }
                }
                guard allowed else { continue }
            }
            guard let regex = item.regex else { continue }
            if regex.firstMatch(in: url, options: [], range: urlRange) != nil { return true }
        }
        return false
    }
}
