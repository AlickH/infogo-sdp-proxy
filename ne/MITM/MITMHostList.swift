import Foundation

/// MITM 解密范围：Surge 风格的 host list。
///
/// ## 语义
///
/// ```text
/// -*.apple.com      前缀 - 表示排除
/// *.example.com     通配符，* / ? 可用，* 可以跨点
/// api.example.com   裸主机名，默认只匹配 443
/// api.example.com:8443
/// example.com:0     0 表示任意端口
/// ```
///
/// **顺序敏感、首条命中**：排除项必须写在前面，否则后面的通配规则会先把
/// 它命中掉。这不是实现细节，而是 Surge 用户已经习惯的写法——照抄语义，
/// 不发明「排除永远优先」的规则。
///
/// ## 为什么单独一个类型
///
/// 「要不要 MITM 这条连接」在数据面是每个连接一次的热路径，需要 O(条目数)
/// 的顺序比对；同时它又是用户配置，必须能报出是哪一条命中的（排查时用户
/// 问的第一个问题就是「我明明排除了，为什么还在解密」）。
struct MITMHostList {
    struct Entry: Equatable {
        /// 原始写法，用于日志与 UI 回显。
        let raw: String
        /// 去掉 `-` 与端口后的模式。
        let pattern: String
        /// nil = 裸主机名（默认 443）；0 = 任意端口；其它 = 精确端口。
        let port: UInt16?
        let excluded: Bool
    }

    /// 按书写顺序保存。匹配时逐条比对，命中即返回。
    let entries: [Entry]

    /// 内置系统证书固定域：macOS trustd 对这些域名有 root AnchorSHA256
    /// 固定策略，MITM 现场签发的证书必被拒连（-9807）。默认排除解密。
    ///
    /// 用户对具体主机写了精确规则（无通配符、端口匹配）时以用户规则为准；
    /// 用户的宽通配（如 `*.itunes.apple.com`）不算精确规则，不得盖过本默认
    /// 排除——正是这类通配把 App Store 链路打成了白屏。
    static let builtinPinnedHosts: Set<String> = [
        "bag.itunes.apple.com",
        "init.itunes.apple.com",
        "sandbox.itunes.apple.com",
    ]

    /// 精确命中某主机的第一条用户规则（端口口径与 decision() 一致；
    /// port 为 nil 表示端口无关判定）。仅对内置固定域的覆盖裁决使用。
    private func firstExactEntry(host name: String, port: UInt16?) -> Entry? {
        for entry in entries where entry.pattern == name {
            if let port {
                if entry.port == nil {
                    if port != 443 { continue }
                } else if entry.port != 0, entry.port != port {
                    continue
                }
            }
            return entry
        }
        return nil
    }

    /// 编译失败的行。**不静默丢弃**：一条写错的正则/通配符会让用户的排除
    /// 失效，而这正是最危险的方向（本来不想解密的域名被解密）。
    let invalid: [String]

    init(lines: [String]) {
        var parsed: [Entry] = []
        var bad: [String] = []
        for line in lines {
            for piece in line.split(separator: ",", omittingEmptySubsequences: true) {
                let item = piece.trimmingCharacters(in: .whitespaces)
                guard !item.isEmpty else { continue }
                if let entry = Self.parseEntry(item) {
                    parsed.append(entry)
                } else {
                    bad.append(item)
                }
            }
        }
        self.entries = parsed
        self.invalid = bad
    }

    /// 该主机是否要被 MITM 解密。
    ///
    /// - Parameters:
    ///   - host: SNI，已小写、无尾点。
    ///   - port: 连接的目标端口。
    func shouldIntercept(host: String, port: UInt16) -> Bool {
        decision(host: host, port: port)?.excluded == false
    }

    /// 端口无关判定：裸条目、`:0` 与显式端口条目一律按端口无关匹配。
    ///
    /// 顺序敏感、首条命中（含排除条目）的语义与 `shouldIntercept` 一致，只是
    /// 不再过滤端口/DNS 阶段没有端口信息：域名在 DNS 层就要决定是否分配
    /// 假 IP、是否剥 ECH，端口在 TLS 建连时才知道。
    func shouldInterceptAnyPort(host: String) -> Bool {
        let name = Self.normalize(host)
        if Self.builtinPinnedHosts.contains(name) {
            guard let exact = firstExactEntry(host: name, port: nil) else { return false }
            return !exact.excluded
        }
        for entry in entries {
            if Self.patternMatches(entry.pattern, host: name) {
                return !entry.excluded
            }
        }
        return false
    }

    /// 命中的那一条；用于日志。`nil` 表示没有命中任何条目。
    func decision(host: String, port: UInt16) -> Entry? {
        let name = Self.normalize(host)
        if Self.builtinPinnedHosts.contains(name) {
            if let exact = firstExactEntry(host: name, port: port) {
                return exact
            }
            return Entry(raw: "-\(name)", pattern: name, port: nil, excluded: true)
        }
        for entry in entries {
            guard let entryPort = entry.port else {
                // 裸主机名默认只作用于 443。其它端口要显式写出来：TLS 在
                // 非标准端口上如果也按 443 处理，会把一堆本不该解密的
                // 自定义协议当成 HTTPS。
                if port != 443 { continue }
                if Self.patternMatches(entry.pattern, host: name) {
                    return entry
                }
                continue
            }
            if entryPort != 0, entryPort != port { continue }
            if Self.patternMatches(entry.pattern, host: name) {
                return entry
            }
        }
        return nil
    }

    /// 主机名通配匹配：支持 `*` / `?`，同时按 Surge MITM 习惯让 `*.example.com`
    /// 一并匹配根域名 `example.com`（不会误匹配 `evil-example.com`）。
    private static func patternMatches(_ pattern: String, host: String) -> Bool {
        if WildcardMatch.matches(pattern, host, caseSensitive: true) {
            return true
        }
        if pattern.hasPrefix("*."), pattern.count > 2 {
            let apex = String(pattern.dropFirst(2))
            if WildcardMatch.matches(apex, host, caseSensitive: true) {
                return true
            }
        }
        return false
    }

    // MARK: - 解析

    /// 单条解析。非法返回 nil（由调用方汇总到 `invalid`）。
    ///
    /// 一个条目长这样：`[-]pattern[:port]`
    static func parseEntry(_ raw: String) -> Entry? {
        var body = raw
        let excluded = body.hasPrefix("-")
        if excluded { body.removeFirst() }
        body = body.trimmingCharacters(in: .whitespaces)
        guard !body.isEmpty else { return nil }

        guard let (rawPattern, port) = splitPortStrict(body) else { return nil }
        let pattern = normalize(rawPattern)
        guard isValidPattern(pattern) else { return nil }
        return Entry(raw: raw, pattern: pattern, port: port, excluded: excluded)
    }

    /// 严格拆出端口（供 host list 解析用）：非法端口或畸形 IPv6 括号后缀直接返回 nil。
    private static func splitPortStrict(_ body: String) -> (pattern: String, port: UInt16?)? {
        if body.hasPrefix("[") {
            guard let close = body.firstIndex(of: "]") else { return nil }
            let host = String(body[body.index(after: body.startIndex)..<close])
            guard !host.isEmpty else { return nil }
            let rest = body[body.index(after: close)...]
            if rest.isEmpty { return (host, nil) }
            guard rest.hasPrefix(":") else { return nil }
            let digits = rest.dropFirst()
            guard !digits.isEmpty, digits.allSatisfy(\.isNumber),
                  let port = UInt16(digits) else { return nil }
            return (host, port)
        }
        guard let colon = body.lastIndex(of: ":") else { return (body, nil) }
        // 含多个冒号：按裸 IPv6 字面量处理（不含端口）。
        if body[body.startIndex..<colon].contains(":") {
            return (body, nil)
        }
        let digits = body[body.index(after: colon)...]
        guard !digits.isEmpty, digits.allSatisfy(\.isNumber),
              let port = UInt16(digits) else {
            // 单个冒号后不是合法 UInt16 端口（如 example.com:99999 或 example.com:abc）→ 明确判非法。
            return nil
        }
        return (String(body[..<colon]), port)
    }

    /// 拆出端口。只有**最后一个**冒号且其后面全是数字才算端口，
    /// 这样 IPv6 字面量（`[::1]:443`）不会被误拆。
    static func splitPort(_ body: String) -> (pattern: String, port: UInt16?) {
        if body.hasPrefix("[") {
            // [v6]:port
            guard let close = body.firstIndex(of: "]") else { return (body, nil) }
            let host = String(body[body.index(after: body.startIndex)..<close])
            let rest = body[body.index(after: close)...]
            guard rest.hasPrefix(":") else { return (host, nil) }
            let digits = rest.dropFirst()
            return (host, UInt16(digits))
        }
        guard let colon = body.lastIndex(of: ":"),
              !body[body.startIndex..<colon].contains(":")
        else { return (body, nil) }
        let digits = body[body.index(after: colon)...]
        guard !digits.isEmpty, digits.allSatisfy(\.isNumber),
              let port = UInt16(digits) else {
            return (body, nil)
        }
        return (String(body[..<colon]), port)
    }

    private static let allowedPatternChars = CharacterSet(charactersIn:
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-_*?:")

    /// 通配符之外不允许出现正则元字符——写错时当作非法条目报出来，
    /// 而不是变成「永远不匹配」的静默黑洞。
    static func isValidPattern(_ pattern: String) -> Bool {
        guard !pattern.isEmpty, pattern.utf8.count <= 255 else { return false }
        return pattern.unicodeScalars.allSatisfy { allowedPatternChars.contains($0) }
    }

    static func normalize(_ host: String) -> String {
        let utf8 = host.utf8
        guard let last = utf8.last else { return host }
        if last != 0x2E { // '.'
            var clean = true
            for b in utf8 {
                if b >= 0x80 || (b >= 0x41 && b <= 0x5A) {
                    clean = false
                    break
                }
            }
            if clean { return host }
        }
        var h = host.lowercased()
        if h.hasSuffix(".") { h.removeLast() }
        return h
    }
}
