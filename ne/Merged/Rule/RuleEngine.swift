import Foundation

/// 一次匹配请求带来的全部可用条件。
///
/// 域名只有在包的目的地址是假 IP 时才拿得到（反查 FakeIPPool）；
/// 普通 IP 流量下为 nil，此时域名类规则一律不命中——这符合事实，
/// 不该拿 IP 去猜域名。
struct MatchContext {
    let destination: UInt32
    /// 目的 IPv6 地址（网络序 16 字节）。只有 IPv6 流量才有。
    var destination6: [UInt8]? = nil
    /// 目的端口，解析不到时为 nil
    let port: UInt16?
    /// 反查得到的域名，小写、无尾点
    let domain: String?
    /// 传输层协议号（6 = TCP，17 = UDP），解析不到时为 nil
    var ipProtocol: UInt8? = nil
    /// 连接级协议识别结果（HTTP / HTTPS / QUIC / STUN / TCP / UDP / DNS）。
    /// 由 `ProtocolSniffer` 看首包 payload 得出并在连接表里缓存；
    /// 拿不到时退回按传输层判断。
    var sniffedProtocol: String? = nil
    /// 假 IP 反查出的真实 IPv4 地址。nil 表示没有（直连 IP、或域名还没解析）。
    ///
    /// IP-CIDR / GEOIP 规则必须用它而不是 `destination`：假 IP 流量下
    /// `destination` 是 198.18.x.x，拿它查国家或网段只会得到错误结果。
    var realIP: UInt32? = nil

    /// 供 PROTOCOL 规则使用的协议名。
    var protocolName: String? {
        if let sniffedProtocol { return sniffedProtocol }
        guard let ipProtocol else { return nil }
        switch ipProtocol {
        case 6: return "TCP"
        case 17: return port == 53 ? "DNS" : "UDP"
        default: return nil
        }
    }
}

/// 端口条件。支持 Surge 的三种写法：精确值、区间 `100-200`、比较符 `>=50000`。
struct PortCondition: Equatable {
    enum Op: Equatable {
        case equal
        case greater, greaterOrEqual
        case less, lessOrEqual
    }
    let op: Op
    let port: UInt16
    /// 区间上限（仅 `100-200` 形式有值）
    var upper: UInt16? = nil

    /// 解析一个端口条件表达式。无法解析返回 nil。
    static func parse(_ raw: String) -> PortCondition? {
        let v = raw.trimmingCharacters(in: .whitespaces)
        guard !v.isEmpty else { return nil }

        for (prefix, op) in [(">=", Op.greaterOrEqual), ("<=", .lessOrEqual),
                             (">", .greater), ("<", .less)] where v.hasPrefix(prefix) {
            guard let n = UInt16(v.dropFirst(prefix.count).trimmingCharacters(in: .whitespaces))
            else { return nil }
            return PortCondition(op: op, port: n)
        }

        if v.contains("-") {
            let parts = v.split(separator: "-", maxSplits: 1)
            guard parts.count == 2,
                  let lo = UInt16(parts[0].trimmingCharacters(in: .whitespaces)),
                  let hi = UInt16(parts[1].trimmingCharacters(in: .whitespaces)),
                  lo <= hi else { return nil }
            return PortCondition(op: .equal, port: lo, upper: hi)
        }

        guard let n = UInt16(v) else { return nil }
        return PortCondition(op: .equal, port: n)
    }

    func matches(_ p: UInt16?) -> Bool {
        guard let p else { return false }
        if let upper { return p >= port && p <= upper }
        switch op {
        case .equal: return p == port
        case .greater: return p > port
        case .greaterOrEqual: return p >= port
        case .less: return p < port
        case .lessOrEqual: return p <= port
        }
    }
}

/// 把 Surge 的通配符模式编译成正则。
///
/// 语义（与 Surge 一致）：
/// - `*` 任意数量字符，**可以跨点**（`*.example.com` 能命中 `a.b.example.com`）
/// - `?` 恰好一个字符
/// - `[...]` 字符类，原样透传
/// - 其余字符按字面匹配（必须转义）
///
/// 整个主机名必须符合模式，所以两端锚定。编译失败返回 nil——宁可这条
/// 规则不生效并记日志，也不要静默按别的规则走。
enum WildcardPattern {
    static func compile(_ pattern: String) -> NSRegularExpression? {
        guard pattern.count <= 512 else { return nil }
        var out = "^"
        var inClass = false
        for ch in pattern.lowercased() {
            if inClass {
                out.append(ch)
                if ch == "]" { inClass = false }
                continue
            }
            switch ch {
            case "*": out += ".*"
            case "?": out += "."
            case "[": inClass = true; out.append(ch)
            default:
                out += NSRegularExpression.escapedPattern(for: String(ch))
            }
        }
        if inClass { out += "]" }   // 未闭合的字符类当普通内容收尾
        out += "$"
        return try? NSRegularExpression(pattern: out, options: [.caseInsensitive])
    }
}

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
        /// 域名完全相同
        case domain(String)
        /// 域名后缀匹配（`google.com` 命中 `www.google.com`，也命中它自己）
        case domainSuffix(String)
        /// 域名包含该子串（`goog` 命中 `www.google.com`）
        case domainKeyword(String)
        /// IP 属于该国家（如 "CN"）
        case geoip(String)
        /// 按端口匹配（TCP/UDP 目的端口），带比较运算符
        case port(PortCondition)
        /// 目的 IPv6 落在该网段
        case ipCIDR6(IPv6Prefix)
        /// 域名匹配通配符模式（构建时预编译成正则）
        case domainWildcard(NSRegularExpression, pattern: String)
        /// 连接协议（TCP / UDP / DNS）
        case `protocol`(String)
        /// 兜底：永远命中（只能出现在最后）
        case final
    }

    let match: Match
    /// 构建时解析出的出站。**策略组会变化**，所以命中后还要用 policy
    /// 重新解析一次；这里保留构建时结果作为兜底（解析失败时用它）。
    let outbound: Outbound
    /// 规则原文，用于日志与界面展示
    let source: String
    /// 第三段写的策略名。DIRECT/REJECT 不需要重解析；策略组需要在每次
    /// 命中时重新解析，才能让成员状态、故障冷却立刻生效。
    let policy: String?

    init(match: Match, outbound: Outbound, source: String, policy: String? = nil) {
        self.match = match
        self.outbound = outbound
        self.source = source
        self.policy = policy
    }

    func matches(_ ctx: MatchContext) -> Bool {
        switch match {
        case .ipCIDR(let prefix):
            // 有真实 IP 时按真实 IP 匹配：假 IP 段没有任何 IP 规则语义。
            return prefix.contains(ctx.realIP ?? ctx.destination)
        case .domain(let d):
            guard let host = ctx.domain else { return false }
            return host == d
        case .domainSuffix(let suffix):
            guard let host = ctx.domain else { return false }
            // 后缀匹配必须落在标签边界上：`evilgoogle.com` 不该命中
            // `google.com`。所以要求完全相等，或前面紧邻一个点。
            return host == suffix || host.hasSuffix("." + suffix)
        case .domainKeyword(let keyword):
            guard let host = ctx.domain else { return false }
            // 关键字是**故意**不做边界约束的：它的用途就是模糊匹配
            // （比如一条 `goog` 覆盖所有 Google 域名）。要精确匹配
            // 请用 DOMAIN 或 DOMAIN-SUFFIX。
            return host.contains(keyword)
        case .geoip(let code):
            // GEOIP 只能对真实 IP 判定。假 IP 属于 198.18.0.0/16，
            // 拿它查国家只会一律落到「不属于任何国家」。
            return GeoIPStore.shared.contains(code, ip: ctx.realIP ?? ctx.destination)
        case .port(let cond):
            return cond.matches(ctx.port)
        case .ipCIDR6(let prefix):
            guard let v6 = ctx.destination6 else { return false }
            return prefix.contains(v6)
        case .domainWildcard(let regex, _):
            guard let host = ctx.domain else { return false }
            let range = NSRange(host.startIndex..<host.endIndex, in: host)
            return regex.firstMatch(in: host, options: [], range: range) != nil
        case .protocol(let name):
            guard let actual = ctx.protocolName?.uppercased() else { return false }
            let want = name.uppercased()
            // 与 Surge 一致的总括语义：TCP 覆盖所有跑在 TCP 上的协议，
            // UDP 覆盖 QUIC / STUN 等 UDP 承载的协议。没有这层，用户写
            // 一条 `PROTOCOL,TCP` 反而漏掉最该抓的 HTTPS。
            switch want {
            case "TCP":
                return ["TCP", "HTTP", "HTTPS", "DNS"].contains(actual)
            case "UDP":
                return ["UDP", "QUIC", "STUN", "DNS"].contains(actual)
            default:
                return actual == want
            }
        case .final:
            return true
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
    /// FINAL：**所有用户规则都未命中**、且引擎自带路由也没有覆盖时的
    /// 兜底出站。
    ///
    /// 单独存放而不是混进 rules 数组，是因为它的语义层级不同：
    /// 引擎自带路由（WG 的 allowedIPs、TS 的网段）代表「这条隧道本来
    /// 就负责这些地址」，不该被 FINAL 抢走。若把 FINAL 当普通规则，
    /// 它会无条件命中并短路掉引擎路由——实测表现为 WG 的对端地址被判
    /// 成 DIRECT，包写回 flow 后又被送回 utun，死循环。
    private let finalRule: RoutingRule?
    /// 没有 final 规则时的默认出站
    private let defaultOutbound: Outbound?

    /// 策略名 → 出站。每次命中重新解析，让策略组的成员变化/故障冷却生效。
    private let resolvePolicy: (String) -> Outbound?
    /// 这些策略每次命中都重新解析，不走 3 秒短缓存（load-balance 需要
    /// 每条新连接轮询；连接内的包已由 PacketDispatcher 的五元组钉住）。
    private let dynamicPolicies: Set<String>
    /// 解析结果短缓存：包级热路径上不必每包都遍历策略组。
    private let resolveLock = NSLock()
    private var resolveCache: [String: (Outbound, Date)] = [:]
    private static let resolveCacheTTL: TimeInterval = 3

    init(rules: [RoutingRule], defaultOutbound: Outbound?,
         resolvePolicy: @escaping (String) -> Outbound? = { _ in nil },
         dynamicPolicies: Set<String> = []) {
        self.rules = rules.filter { if case .final = $0.match { return false } else { return true } }
        self.finalRule = rules.first { if case .final = $0.match { return true } else { return false } }
        self.defaultOutbound = defaultOutbound
        self.resolvePolicy = resolvePolicy
        self.dynamicPolicies = dynamicPolicies
    }

    /// 规则里是否有需要真实 IP 的类型（IP-CIDR / GEOIP）。
    /// 本地代理入口没有假 IP；只有确实存在这类规则时才值得做一次 DNS。
    var needsResolvedIP: Bool {
        rules.contains { rule in
            switch rule.match {
            case .ipCIDR, .geoip: return true
            default: return false
            }
        }
    }

    /// 命中规则后按策略名重新解析；解析不到就退回构建时的结果。
    private func resolved(_ rule: RoutingRule) -> Outbound {
        guard let policy = rule.policy else { return rule.outbound }
        let key = policy.lowercased()
        if key == "direct" || key == "reject" { return rule.outbound }
        if dynamicPolicies.contains(key) {
            return resolvePolicy(policy) ?? rule.outbound
        }

        resolveLock.lock()
        if let c = resolveCache[key],
           Date().timeIntervalSince(c.1) < Self.resolveCacheTTL {
            resolveLock.unlock()
            return c.0
        }
        resolveLock.unlock()

        let out = resolvePolicy(policy) ?? rule.outbound
        resolveLock.lock()
        resolveCache[key] = (out, Date())
        resolveLock.unlock()
        return out
    }

    /// 按规则顺序匹配出的**规则**，不做计数。
    ///
    /// 计数必须按连接而不是按包，而「哪条连接」只有调用方知道（要用
    /// 五元组），所以这里只负责匹配，命中记在哪条规则由调用方拿去
    /// `RuleHitStore` 记账。
    func matchedRule(for ctx: MatchContext) -> RoutingRule? {
        rules.first { $0.matches(ctx) }
    }

    /// 兼容旧调用：只要出站，不要命中信息。
    func outbound(for ctx: MatchContext) -> Outbound? {
        guard let rule = matchedRule(for: ctx) else { return defaultOutbound }
        return resolved(rule)
    }

    /// FINAL 规则本体（可能为 nil，表示用户没配）。
    var finalRuleSource: String? { finalRule?.source }

    /// FINAL 的出站。计数由调用方按连接记账。
    var finalOutbound: Outbound? {
        guard let finalRule else { return nil }
        return resolved(finalRule)
    }

    /// 某条命中规则对应的出站（含策略组重解析）。
    /// 供调用方「先拿到是哪条规则命中、再取出站」时用。
    func outbound(for rule: RoutingRule) -> Outbound {
        resolved(rule)
    }

    var hasFinal: Bool { finalRule != nil }

    /// 规则表的稳定指纹：用于判断重建结果是否与当前生效的一致。
    /// 只取「规则内容 → 出站」的映射，命中计数不参与。
    func signature() -> String {
        // **只算规则内容，不算出站。**
        //
        // 策略组的当前出口随时在变（url-test 每次测速都可能换），而出站
        // 解析本来就发生在每次命中时（见 `resolved`）。把出站算进签名会让
        // 每次组切换都判定为「规则表变了」，触发全表重建——3 万条规则、
        // 每 2 秒一次，CPU 直接打满、网络卡死（实测症状就是 VPN 卡住）。
        //
        // 规则内容变化（改了配置、订阅刷新）才需要重建。
        var parts: [String] = []
        parts.reserveCapacity(rules.count + 1)
        for r in rules { parts.append(r.source) }
        if let f = finalRule { parts.append("FINAL:" + f.source) }
        return parts.joined(separator: "|")
    }

    // MARK: - 从配置档案构建

    /// 从配置档案的规则列表构建。
    ///
    /// 规则形如 `DOMAIN-SUFFIX,google.com,SDP`，第三段是**策略名**：
    /// 代理名、策略组名，或 DIRECT / REJECT。策略名到实际出站的映射
    /// 由调用方给出——这样加新的代理类型不用改这里。
    ///
    /// 规则按书写顺序生效，首条命中即决定出站。`MATCH` 是兜底。
    static func build(ruleLines: [String],
                      engines: [TunnelEngine],
                      providers: [String: RuleProvider] = [:],
                      resolvePolicy: @escaping (String) -> Outbound?,
                      dynamicPolicies: Set<String> = []) -> RuleEngine? {
        var rules: [RoutingRule] = []
        var finalRule: RoutingRule?

        for line in ruleLines {
            guard let r = ProfileRule.parse(line) else {
                Diag.log("rule", "忽略无法解析的规则: \(line)")
                continue
            }
            guard let outbound = resolvePolicy(r.policy) else {
                Diag.log("rule", "忽略规则(未知策略 \(r.policy)): \(line)")
                continue
            }

            // MATCH 是兜底：单独存放，不参与常规匹配
            if r.kind == .match {
                finalRule = RoutingRule(match: .final, outbound: outbound,
                                        source: line, policy: r.policy)
                continue
            }

            // 规则集：把外部列表展开成普通规则，策略取引用处写的那一个
            if r.kind == .ruleSet {
                let p = providers[r.value]
                let entries = RuleSetLoader.cached(source: p?.url ?? r.value,
                                                   behavior: p?.behavior ?? "classical")
                if entries.isEmpty {
                    Diag.log("rule", "规则集「\(r.value)」为空或加载失败: \(line)")
                    continue
                }
                var expanded = 0
                for entry in entries {
                    guard let sub = ProfileRule.parse(entry + "," + r.policy) else { continue }
                    if let rule = makeRule(sub, outbound: outbound, policy: r.policy,
                                           source: "\(entry),\(r.policy)") {
                        rules.append(rule)
                        expanded += 1
                    }
                }
                Diag.log("rule", "规则集「\(r.value)」展开 \(expanded) 条 → \(r.policy)")
                continue
            }

            // 单条解析与规则集展开共用 makeRule，避免两处逻辑分叉
            // ——之前两条路径各写一套 switch，加类型时必须同时改两处，
            // 漏一处该类型就静默失效。
            if let rule = makeRule(r, outbound: outbound, policy: r.policy, source: line) {
                rules.append(rule)
            } else {
                Diag.log("rule", "忽略无效规则: \(line)")
            }
        }

        // 引擎自带路由排在用户规则之后、MATCH 之前。
        //
        // 它们的含义是「这条隧道负责哪些网段」（SDP 的企业内网、WG 的
        // allowedIPs、TS 的 CGNAT 段）。少了这一段，那 112 条企业网段
        // 就完全没人认领——包会一路落到 MATCH 被判直连，隧道等于白连。
        //
        // 终结型引擎（共享流式引擎）不在这里生成：它没有「按网段转发」
        // 的 L3 能力，routes 只表示这些网段要进隧道；具体走哪个上游由
        // MergedProvider 生成的 `IP-CIDR,<网段>,<节点名>` 规则决定。
        var engineRules: [RoutingRule] = []
        for engine in engines where !engine.terminatesFlows {
            for cidr in engine.routes {
                guard let prefix = IPPrefix(cidr: cidr) else { continue }
                engineRules.append(RoutingRule(match: .ipCIDR(prefix),
                                               outbound: .tunnel(engine),
                                               source: "\(engine.name):\(cidr)"))
            }
        }

        let all = rules + engineRules + (finalRule.map { [$0] } ?? [])
        guard !all.isEmpty else { return nil }
        Diag.log("rule", "规则 \(all.count) 条（用户 \(rules.count) / 引擎 \(engineRules.count)）: " +
                 all.prefix(12).map(\.source).joined(separator: " | ")
                 + (all.count > 12 ? " …" : ""))
        return RuleEngine(rules: all, defaultOutbound: nil,
                          resolvePolicy: resolvePolicy,
                          dynamicPolicies: dynamicPolicies)
    }

    /// PROTOCOL 支持的取值。
    ///
    /// 不含 DOH / DOH3 / DOQ / DOT：它们与普通 HTTPS/QUIC 在流量层没有
    /// 区别，只能靠 SNI 猜，误判会让规则时灵时不灵。</br>
    /// 不含 MTProto：Surge 指的是它自建 MTProto 代理服务器接收的连接，
    /// 我们不是代理服务器，无从判断。
    static let supportedProtocols: [String] = [
        "TCP", "UDP", "HTTP", "HTTPS", "QUIC", "STUN", "DNS",
    ]

    /// 把一条解析好的规则转成 RoutingRule。
    /// 单条解析与规则集展开共用，避免两处逻辑分叉。
    private static func makeRule(_ r: ProfileRule, outbound: Outbound,
                                 policy: String? = nil,
                                 source: String) -> RoutingRule? {
        switch r.kind {
        case .domain:
            return RoutingRule(match: .domain(r.value.lowercased()),
                               outbound: outbound, source: source, policy: policy)
        case .domainSuffix:
            let v = r.value.lowercased().hasPrefix(".")
                ? String(r.value.lowercased().dropFirst()) : r.value.lowercased()
            return RoutingRule(match: .domainSuffix(v), outbound: outbound, source: source, policy: policy)
        case .domainKeyword:
            guard !r.value.isEmpty else { return nil }
            return RoutingRule(match: .domainKeyword(r.value.lowercased()),
                               outbound: outbound, source: source, policy: policy)
        case .ipCIDR:
            guard let prefix = IPPrefix(cidr: r.value) else { return nil }
            return RoutingRule(match: .ipCIDR(prefix), outbound: outbound, source: source, policy: policy)
        case .port:
            guard let cond = PortCondition.parse(r.value) else { return nil }
            return RoutingRule(match: .port(cond), outbound: outbound, source: source, policy: policy)
        case .geoip:
            let code = r.value.uppercased()
            guard !code.isEmpty else { return nil }
            return RoutingRule(match: .geoip(code), outbound: outbound, source: source, policy: policy)
        case .domainWildcard:
            let pattern = r.value.lowercased()
            guard !pattern.isEmpty,
                  let regex = WildcardPattern.compile(pattern) else {
                Diag.log("rule", "通配符模式无效：\(r.value)")
                return nil
            }
            return RoutingRule(match: .domainWildcard(regex, pattern: pattern),
                               outbound: outbound, source: source, policy: policy)
        case .ipCIDR6:
            guard let prefix = IPv6Prefix(cidr: r.value) else { return nil }
            return RoutingRule(match: .ipCIDR6(prefix), outbound: outbound, source: source, policy: policy)
        case .protocol:
            let name = r.value.uppercased()
            // 应用层协议（HTTP/HTTPS/MTProto 等）需要解析流量才能判断，
            // 我们在裸包层做不到。构建时就明确拒绝，而不是让它永远不命中。
            guard Self.supportedProtocols.contains(name) else {
                Diag.log("rule", "PROTOCOL 不支持 \(r.value)（支持："
                         + Self.supportedProtocols.joined(separator: "/") + "）")
                return nil
            }
            return RoutingRule(match: .protocol(name), outbound: outbound, source: source, policy: policy)
        case .userAgent:
            // UA 只能由本地 HTTP 代理判定（CONNECT 里的明文头）。TUN 路径
            // 拿到的是裸 IP 包，HTTPS 是密文，这里明确跳过而不是当成别的类型。
            // 判定在 LocalProxyServer 里，用同一份 ProfileRule 解析。
            return nil
        case .ruleSet, .match:
            return nil
        }
    }

    /// 取规则集内容。VALUE 是 URL 就直接用，是名称就查 rule-providers。
    private static func ruleSetEntries(for value: String,
                                       providers: [String: RuleProvider]) -> [String] {
        let p = providers[value]
        let source = p?.url ?? value
        return RuleSetLoader.load(source: source, behavior: p?.behavior ?? "classical")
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

        var byName: [String: TunnelEngine] = [:]
        for engine in engines { byName[engine.name] = engine }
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
            case "domain":
                guard !value.isEmpty else { continue }
                rules.append(RoutingRule(match: .domain(value.lowercased()),
                                         outbound: outbound,
                                         source: "DOMAIN,\(value)"))
            case "domain-suffix":
                guard !value.isEmpty else { continue }
                // 去掉可能写上的前导点，避免 "..google.com" 这类误配
                let suffix = value.lowercased().hasPrefix(".")
                    ? String(value.lowercased().dropFirst()) : value.lowercased()
                rules.append(RoutingRule(match: .domainSuffix(suffix),
                                         outbound: outbound,
                                         source: "DOMAIN-SUFFIX,\(value)"))
            case "port":
                guard let cond = PortCondition.parse(value) else {
                    Diag.log("rule", "忽略规则(非法端口): \(value)")
                    continue
                }
                rules.append(RoutingRule(match: .port(cond),
                                         outbound: outbound,
                                         source: "PORT,\(value)"))
            case "final":
                finals.append(RoutingRule(match: .final,
                                          outbound: outbound,
                                          source: "FINAL"))
            default:
                Diag.log("rule", "忽略规则(未知类型 \(type)): \(value)")
            }
        }

        // FINAL 追加在末尾，由 init 单独摘出来。
        rules.append(contentsOf: finals)

        // 引擎自带路由也进同一张表，排在用户规则**之后**：
        // 用户显式写下的规则优先，没写到的地方由「这条隧道负责哪些
        // 网段」兜住。两套系统合并成一张有序列表后，就不存在
        // 「谁抢先命中」的隐性顺序问题。
        var engineRules: [RoutingRule] = []
        for engine in engines where !engine.terminatesFlows {
            for cidr in engine.routes {
                guard let prefix = IPPrefix(cidr: cidr) else { continue }
                engineRules.append(RoutingRule(match: .ipCIDR(prefix),
                                               outbound: .tunnel(engine),
                                               source: "\(engine.name):\(cidr)"))
            }
        }

        // 顺序：用户规则 → 引擎路由 → FINAL
        let finalRule = rules.first { if case .final = $0.match { return true } else { return false } }
        let userRules = rules.filter { if case .final = $0.match { return false } else { return true } }
        let merged = userRules + engineRules + (finalRule.map { [$0] } ?? [])

        guard !merged.isEmpty else { return nil }
        Diag.log("rule", "规则 \(merged.count) 条（用户 \(userRules.count) / 引擎 \(engineRules.count)）: " +
                 merged.map(\.source).joined(separator: " | "))
        return RuleEngine(rules: merged, defaultOutbound: defaultOutbound)
    }
}
