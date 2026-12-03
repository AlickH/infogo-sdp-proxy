import Foundation
import FlameShared

/// 显式 HTTP 代理路径上的 USER-AGENT 判定。
///
/// ## 为什么要有这个类，而不是直接用 NE 的 RuleEngine
///
/// `RuleEngine` 属于扩展 target，App 侧拿不到。而 USER-AGENT 的判据——
/// 客户端在 CONNECT 请求里带的那行头——**只有本地 HTTP 代理能读到**：
/// 扩展拿到的是裸 IP 包，HTTPS 里全是密文。
///
/// ## 能做什么，不能做什么
///
/// 能：决定这条连接是直连还是交给隧道。这正是 `ProxyServer.openUpstream`
/// 需要回答的问题。
///
/// 不能：决定走哪一条隧道。隧道选择由扩展里的规则引擎按目的地址完成，
/// App 侧看不到节点→引擎的映射，也不该看到。
///
/// 也因此，`USER-AGENT` 规则只影响「进不进隧道」，不会让同一条连接选中
/// 某个特定节点。
enum UserAgentRules {
    /// 命中后要走哪种处置。
    enum Action {
        case direct
        /// 交由隧道继续处理（代理名 / 策略组名）：具体走哪条由扩展按目的地址决定
        case tunnel
        /// 直接拒绝：按具体 REJECT 策略处置（403 / 透明 GIF / 静默丢弃）
        case reject(RejectPolicy)
    }

    /// 一条已解析的 UA 规则。
    struct Rule {
        let pattern: String
        let action: Action
    }

    /// 从配置的规则原文里筛出 USER-AGENT 规则，保持书写顺序。
    ///
    /// 只取「直连 / 走隧道」二选一的信息：策略是 DIRECT 的记为直连，
    /// 其它（代理名、策略组名、REJECT）都算「进隧道」。
    static func compile(from lines: [String]) -> [Rule] {
        var rules: [Rule] = []
        for line in lines {
            guard let r = ProfileRule.parse(line), r.kind == .userAgent else { continue }
            let policy = r.policy.uppercased()
            let action: Action
            if policy == "DIRECT" {
                action = .direct
            } else if let rejectPolicy = RejectPolicy.parse(policy) {
                action = .reject(rejectPolicy)
            } else {
                action = .tunnel          // 代理名 / 策略组名
            }
            rules.append(Rule(pattern: r.value, action: action))
        }
        return rules
    }

    /// 按书写顺序匹配 UA，返回命中规则的处置。
    ///
    /// 返回 nil 表示没有任何 UA 规则命中——调用方应回落到原有的
    /// 资源表判定，而不是自己猜一个。
    static func decision(_ rules: [Rule], userAgent: String?) -> Action? {
        guard let ua = userAgent, !ua.isEmpty else { return nil }
        for r in rules where wildcardMatch(pattern: r.pattern, text: ua) {
            return r.action
        }
        return nil
    }

    /// 通配符匹配：`*` 任意多字符、`?` 单字符。
    ///
    /// 与 Surge 一致的部分：大小写**敏感**（官方文档明确 USER-AGENT 匹配
    /// 区分大小写），`*` 与 `?` 是唯一支持的元字符。
    /// 不用正则：UA 规则通常只有一两条，逐字符比对足够且没有编译开销。
    static func wildcardMatch(pattern: String, text: String) -> Bool {
        WildcardMatch.matches(pattern, text, caseSensitive: true)
    }
}
