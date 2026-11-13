import Foundation

/// 一条分流规则。
///
/// 与 `RouteTable`（纯前缀树）的区别：RouteTable 只能按目的 IP 匹配，
/// 而规则需要按优先级顺序逐条尝试，并且支持将来加入域名、端口等条件。
///
/// 当前支持的匹配条件：
/// - `ipCIDR`  目的 IPv4 落在该网段
/// - `final`   兜底（无条件命中）
///
/// 后续扩展点：`domainSuffix` / `geoIP` / `port` 等，只需在 `matches` 里
/// 增加分支，`RuleEngine` 的调度逻辑不必改动。
struct RoutingRule {
    enum Match {
        /// 目的 IPv4 落在该网段
        case ipCIDR(IPPrefix)
        /// 兜底：永远命中（只能出现在最后）
        case final
    }

    let match: Match
    let outbound: Outbound
    /// 规则原文，用于日志与界面展示
    let source: String

    func matches(destination: UInt32) -> Bool {
        switch match {
        case .ipCIDR(let prefix): return prefix.contains(destination)
        case .final: return true
        }
    }
}

/// 规则引擎：按顺序匹配，第一条命中的决定出站。
///
/// 顺序语义与 Surge 一致：**从上到下，第一条命中即生效**。
/// 因此 `final` 必须放最后；构造时会确保它在末尾。
///
/// 为什么不用前缀树：规则要按用户书写的顺序生效（例如「先拒绝
/// 10.0.0.0/8 里的某段，再让整段走隧道」），前缀树按最长前缀匹配，
/// 无法表达这种顺序语义。规则数量通常在几十到几百，线性扫描足够，
/// 且可以按首次命中提前退出。
final class RuleEngine {
    private let rules: [RoutingRule]
    /// 没有 final 规则时的默认出站
    private let defaultOutbound: Outbound?

    /// 命中次数统计（诊断用，仅记录前若干条规则）
    private let hitLock = NSLock()
    private var hits: [Int] = []

    init(rules: [RoutingRule], defaultOutbound: Outbound?) {
        self.rules = rules
        self.defaultOutbound = defaultOutbound
        self.hits = Array(repeating: 0, count: rules.count)
    }

    /// 按规则顺序匹配出站。没有命中任何规则时返回默认出站。
    func outbound(for destination: UInt32) -> Outbound? {
        for (i, rule) in rules.enumerated() where rule.matches(destination: destination) {
            noteHit(i)
            return rule.outbound
        }
        return defaultOutbound
    }

    /// 统计用：只在采样时加锁，避免热路径上付出同步代价。
    private var hitCounter = 0
    private func noteHit(_ index: Int) {
        hitCounter &+= 1
        guard hitCounter % 256 == 0 || hitCounter <= 16 else { return }
        hitLock.lock(); defer { hitLock.unlock() }
        if index < hits.count { hits[index] += 1 }
    }

    func dump() -> String {
        hitLock.lock(); defer { hitLock.unlock() }
        return rules.enumerated().map { i, r in
            "\(i):\(r.source)->\(r.outbound.displayName)(\(hits[i]))"
        }.joined(separator: " ")
    }

    // MARK: - 从配置构建

    /// 从 `providerConfiguration["rules"]` 构建规则表。
    ///
    /// 配置格式（数组，按顺序生效）：
    /// ```json
    /// [
    ///   {"type": "ip-cidr", "value": "192.168.1.0/24", "outbound": "direct"},
    ///   {"type": "ip-cidr", "value": "10.8.0.0/16",    "outbound": "wg"},
    ///   {"type": "final",                              "outbound": "sdp"}
    /// ]
    /// ```
    /// `outbound` 可取值：`direct` / `reject` / 引擎名（sdp / wg / ts）。
    static func build(cfg: [String: Any],
                      engines: [TunnelEngine],
                      defaultOutbound: Outbound?) -> RuleEngine? {
        let raw = (cfg["rules"] as? [[String: Any]]) ?? []
        guard !raw.isEmpty else { return nil }

        let byName = Dictionary(uniqueKeysWithValues: engines.map { ($0.name, $0) })
        var rules: [RoutingRule] = []
        var finals: [RoutingRule] = []

        for item in raw {
            let type = (item["type"] as? String)?.lowercased() ?? ""
            let value = item["value"] as? String ?? ""
            let outName = (item["outbound"] as? String)?.lowercased() ?? ""

            let outbound: Outbound?
            switch outName {
            case "direct": outbound = .direct
            case "reject": outbound = .reject
            default:
                if let e = byName[outName] { outbound = .tunnel(e) } else { outbound = nil }
            }
            guard let outbound else {
                Diag.log("rule", "忽略规则(未知出站 \(outName)): \(type) \(value)")
                continue
            }

            switch type {
            case "ip-cidr":
                guard let prefix = IPPrefix(cidr: value) else {
                    Diag.log("rule", "忽略规则(非法 CIDR): \(value)")
                    continue
                }
                rules.append(RoutingRule(match: .ipCIDR(prefix),
                                         outbound: outbound,
                                         source: "IP-CIDR,\(value)"))
            case "final":
                finals.append(RoutingRule(match: .final,
                                          outbound: outbound,
                                          source: "FINAL"))
            default:
                Diag.log("rule", "忽略规则(未知类型 \(type)): \(value)")
            }
        }

        // final 必须排在最后：它在语义上是「其余所有流量」
        rules.append(contentsOf: finals)
        guard !rules.isEmpty else { return nil }
        Diag.log("rule", "规则 \(rules.count) 条: " +
                 rules.map(\.source).joined(separator: " | "))
        return RuleEngine(rules: rules, defaultOutbound: defaultOutbound)
    }
}
