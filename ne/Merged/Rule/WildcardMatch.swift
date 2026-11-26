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
        if isASCII(pattern) && isASCII(text) {
            return matchASCII(pattern, text, caseSensitive: caseSensitive)
        }
        let p = Array(caseSensitive ? pattern : pattern.lowercased())
        let t = Array(caseSensitive ? text : text.lowercased())
        return match(p, t)
    }

    @inline(__always)
    private static func isASCII(_ s: String) -> Bool {
        for b in s.utf8 where b >= 0x80 { return false }
        return true
    }

    @inline(__always)
    private static func foldASCII(_ b: UInt8) -> UInt8 {
        (b >= 0x41 && b <= 0x5A) ? (b | 0x20) : b
    }

    /// 纯 ASCII 热路径：直接在 UTF-8 视图上回溯匹配，0 次堆分配。
    private static func matchASCII(_ pattern: String, _ text: String,
                                   caseSensitive: Bool) -> Bool {
        let pUTF8 = pattern.utf8
        let tUTF8 = text.utf8
        if let res = pUTF8.withContiguousStorageIfAvailable({ pBuf -> Bool? in
            tUTF8.withContiguousStorageIfAvailable { tBuf in
                matchASCIIBuffers(pBuf, tBuf, caseSensitive: caseSensitive)
            }
        }), let matched = res {
            return matched
        }
        // 非连续存储回退：仍直接在 UTF8View 上迭代，无 Array 分配。
        var pi = pUTF8.startIndex
        var ti = tUTF8.startIndex
        var starIndex: String.UTF8View.Index?
        var starMatch = ti
        let pEnd = pUTF8.endIndex
        let tEnd = tUTF8.endIndex

        while ti < tEnd {
            if pi < pEnd, pUTF8[pi] == 0x2A { // '*'
                starIndex = pi
                starMatch = ti
                pi = pUTF8.index(after: pi)
                continue
            }
            if pi < pEnd {
                let pb = pUTF8[pi]
                if pb == 0x3F || (caseSensitive ? pb == tUTF8[ti] : foldASCII(pb) == foldASCII(tUTF8[ti])) {
                    pi = pUTF8.index(after: pi)
                    ti = tUTF8.index(after: ti)
                    continue
                }
            }
            if let si = starIndex {
                pi = pUTF8.index(after: si)
                starMatch = tUTF8.index(after: starMatch)
                ti = starMatch
                continue
            }
            return false
        }
        while pi < pEnd, pUTF8[pi] == 0x2A {
            pi = pUTF8.index(after: pi)
        }
        return pi == pEnd
    }

    private static func matchASCIIBuffers(_ p: UnsafeBufferPointer<UInt8>,
                                          _ t: UnsafeBufferPointer<UInt8>,
                                          caseSensitive: Bool) -> Bool {
        var pi = 0, ti = 0
        var starIndex = -1, starMatch = 0
        let pCount = p.count
        let tCount = t.count

        while ti < tCount {
            if pi < pCount, p[pi] == 0x2A { // '*'
                starIndex = pi
                starMatch = ti
                pi += 1
                continue
            }
            if pi < pCount {
                let pb = p[pi]
                if pb == 0x3F || (caseSensitive ? pb == t[ti] : foldASCII(pb) == foldASCII(t[ti])) {
                    pi += 1
                    ti += 1
                    continue
                }
            }
            if starIndex >= 0 {
                pi = starIndex + 1
                starMatch += 1
                ti = starMatch
                continue
            }
            return false
        }
        while pi < pCount, p[pi] == 0x2A { pi += 1 }
        return pi == pCount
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
