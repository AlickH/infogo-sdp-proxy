import Foundation

/// 通配符匹配：`*` 任意多字符、`?` 单字符。
///
/// ## 为什么单独成一个文件
///
/// 三处地方要用同一套语义，但彼此的匹配对象不同：
///
/// - `USER-AGENT` 规则匹配请求头里的 UA；
/// - MITM host list 匹配 SNI 主机名；
/// - 规则集里的 `DOMAIN-WILDCARD` 匹配域名。
///
/// 它们的差别只在「大小写敏感」这一项，算法完全一样。分开写会得到三份逐渐
/// 走样的实现——本项目已有的 `UserAgentRules.wildcardMatch` 就是这样长出来的。
/// 这里收敛成一份，后续把那处改成调用本文件。
///
/// ## 为什么不用正则
///
/// 通配符表达式只有两个元字符，逐字符回溯就够了；把它翻译成正则要处理转义，
/// 还可能因为用户写了危险模式而引入回溯爆炸。规则是**每个请求**都要跑的
/// 热路径，这里不能有编译开销。
enum WildcardMatch {
    /// 匹配整个文本（不是子串匹配）。
    ///
    /// - Parameters:
    ///   - pattern: 含 `*` / `?` 的模式。
    ///   - text: 被匹配的文本。
    ///   - caseSensitive: `USER-AGENT` 规则区分大小写（与 Surge 一致），
    ///     主机名不区分。
    static func matches(_ pattern: String, _ text: String,
                        caseSensitive: Bool = true) -> Bool {
        let p = Array(caseSensitive ? pattern : pattern.lowercased())
        let t = Array(caseSensitive ? text : text.lowercased())
        return match(p, t)
    }

    /// 回溯算法：记住最后一个 `*` 的位置，失配时让那个 `*` 多吃一个字符。
    ///
    /// 复杂度最坏 O(n·m)，不构造正则、不递归，栈深度恒定。
    private static func match(_ p: [Character], _ t: [Character]) -> Bool {
        var pi = 0, ti = 0
        var starIndex = -1, starMatch = 0

        while ti < t.count {
            if pi < p.count, p[pi] == "*" {
                starIndex = pi
                starMatch = ti
                pi += 1
                continue
            }
            if pi < p.count, p[pi] == "?" || p[pi] == t[ti] {
                pi += 1
                ti += 1
                continue
            }
            if starIndex >= 0 {
                // 回到上一个 *，让它多覆盖一个字符再试
                pi = starIndex + 1
                starMatch += 1
                ti = starMatch
                continue
            }
            return false
        }
        // 文本已走完，模式里剩下的必须全是 *
        while pi < p.count, p[pi] == "*" { pi += 1 }
        return pi == p.count
    }
}
