import Foundation

/// HTTP 层规则：`USER-AGENT` 与 `URL-REGEX`。
///
/// ## 与连接级 RuleEngine 的关系
///
/// 连接建立时还没有 URL、也没有请求头，所以这两类规则**不可能**在连接层判定。
/// 它们只在 HTTP 引擎接住请求之后才能生效：
///
/// - 明文 HTTP：不需要 MITM，请求头本来就是明文；
/// - HTTPS：需要先把该 host 放进解密名单（MITM），否则拿到的是密文。
///
/// ## 为什么单独编译
///
/// 规则原文是 Surge 风格的逗号分隔行，和连接规则混在同一个 `rules` 列表里。
/// 加载时按 kind 分流：连接规则进 `RuleEngine`，这两类进这里。这样两边都
/// 只处理自己认识的类型，不会出现「连接层悄悄丢弃 UA 规则，用户以为规则
/// 生效了」——那正是当前实现的状态。
///
/// ## 优先级
///
/// 两类规则在**同一个列表里按书写顺序**首条命中，不与连接层规则混排：
/// 连接层规则决定「默认出口」和「要不要解密」，HTTP 规则在请求到达后
/// **覆盖**出口或阻断。把两层混排会让「URL 规则把已经直连的连接改成代理」
/// 这种无法实现的情况变成配置里的潜在陷阱。
struct HTTPRuleEngine {
    enum Kind: String, Equatable {
        case userAgent = "USER-AGENT"
        case urlRegex = "URL-REGEX"
    }

    /// 编译后的一条规则。
    struct Rule: Equatable {
        let kind: Kind
        /// 原始模式（UA 的通配符串 / URL 的正则源串）。
        let pattern: String
        /// 命中的目标策略名：`DIRECT` / `REJECT` / 代理名 / 策略组名。
        /// 这里只保存名字，解析成 Outbound 由调用方做——和连接规则一致。
        let policy: String
        /// 规则原文，用于日志与 UI 回显。
        let source: String
    }

    struct CompileError: Error, Equatable, CustomStringConvertible {
        let source: String
        let reason: String
        var description: String { "\(source)：\(reason)" }
    }

    /// 一次成功编译的规则集合。
    struct Compiled {
        /// 按书写顺序。正则已经在编译期编译好，热路径不再解析。
        fileprivate let items: [Item]

        struct Item {
            let rule: Rule
            /// 仅 `.urlRegex` 有值。
            let regex: NSRegularExpression?
        }

        var isEmpty: Bool { items.isEmpty }

        /// 在请求上匹配，返回首条命中的规则。
        ///
        /// - Parameters:
        ///   - url: 完整 URL（`scheme://host[:port]/path?query`）。
        ///   - userAgent: 请求头里的 UA；缺失时 UA 规则一律不命中。
        func match(url: String?, userAgent: String?) -> Rule? {
            for item in items {
                switch item.rule.kind {
                case .userAgent:
                    guard let ua = userAgent, !ua.isEmpty else { continue }
                    if WildcardMatch.matches(item.rule.pattern, ua, caseSensitive: true) {
                        return item.rule
                    }
                case .urlRegex:
                    guard let url, let regex = item.regex else { continue }
                    let range = NSRange(url.startIndex..<url.endIndex, in: url)
                    if regex.firstMatch(in: url, options: [], range: range) != nil {
                        return item.rule
                    }
                }
            }
            return nil
        }
    }

    // MARK: - 编译

    /// 从规则原文列表里筛出 HTTP 规则。
    ///
    /// 非法规则**不静默跳过**：一条写错的 `URL-REGEX` 如果不报出来，用户会
    /// 以为广告被拦住了，实际什么都没发生。调用方必须把错误展示到 UI。
    static func compile(lines: [String]) -> (compiled: Compiled, errors: [CompileError]) {
        var items: [Compiled.Item] = []
        var errors: [CompileError] = []

        for line in lines {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            guard !trimmed.isEmpty, !trimmed.hasPrefix("#") else { continue }
            let parts = trimmed.split(separator: ",", omittingEmptySubsequences: false)
                .map { $0.trimmingCharacters(in: .whitespaces) }
            guard let head = parts.first,
                  let kind = Kind(rawValue: head.uppercased()) else { continue }

            // 模式里允许出现逗号（URL 正则经常带逗号），所以只切第一个和
            // 最后一个：中间全部还原子模式，最后一段是策略名。
            guard parts.count >= 3 else {
                errors.append(CompileError(source: trimmed,
                                           reason: "至少需要 类型,模式,策略 三段"))
                continue
            }
            let pattern = parts[1..<(parts.count - 1)].joined(separator: ",")
            let policy = parts[parts.count - 1]
            guard !pattern.isEmpty else {
                errors.append(CompileError(source: trimmed, reason: "模式为空"))
                continue
            }
            guard !policy.isEmpty else {
                errors.append(CompileError(source: trimmed, reason: "策略为空"))
                continue
            }

            switch kind {
            case .userAgent:
                items.append(Compiled.Item(
                    rule: Rule(kind: .userAgent, pattern: pattern,
                               policy: policy, source: trimmed), regex: nil))
            case .urlRegex:
                do {
                    // 大小写敏感是默认；需要时用 `(?i)` 内联修饰。
                    let regex = try NSRegularExpression(pattern: pattern)
                    items.append(Compiled.Item(
                        rule: Rule(kind: .urlRegex, pattern: pattern,
                                   policy: policy, source: trimmed), regex: regex))
                } catch {
                    errors.append(CompileError(
                        source: trimmed,
                        reason: "正则无法编译：\(error.localizedDescription)"))
                }
            }
        }
        return (Compiled(items: items), errors)
    }
}
