import Foundation
import FlameShared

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
    /// 源 IPv4（SRC-IP-CIDR）。系统代理入口是 127.0.0.1；TUN 是内核选中的
    /// 源地址，不一定是应用真实地址（合并隧道下无法还原）。
    var source: UInt32 = 0
    /// 源 IPv6（网络序 16 字节）。
    var source6: [UInt8]? = nil
    /// 入站类型：TUN / HTTP / SOCKS5 / MITM（mihomo IN-TYPE）。
    var inType: String? = nil
    /// 入站端口：本地代理监听端口；TUN 没有端口，保持 nil。
    var inPort: UInt16? = nil
    /// 连接级协议识别结果（HTTP / HTTPS / QUIC / STUN / TCP / UDP / DNS）。
    /// 由 `ProtocolSniffer` 看首包 payload 得出并在连接表里缓存；
    /// 拿不到时退回按传输层判断。
    var sniffedProtocol: String? = nil
    /// 假 IP 反查出的真实 IPv4 地址。nil 表示没有（直连 IP、或域名还没解析）。
    ///
    /// IP-CIDR / GEOIP 规则必须用它而不是 `destination`：假 IP 流量下
    /// `destination` 是 198.18.x.x，拿它查国家或网段只会得到错误结果。
    var realIP: UInt32? = nil
    /// rematch 出站写入的 `rematch-name`（mihomo metadata.RematchName）。
    /// 只有 REMATCH-NAME 规则读它；普通规则不关心。
    var rematchName: String? = nil
    /// rematch 出站写入的子规则名（mihomo metadata.SpecialRules）。
    /// 非 nil 时，匹配列表切换成顶层 `sub-rules` 里同名的那张表。
    var specialRules: String? = nil
    /// 来源进程名（仅 macOS + FlameHelper 且规则包含 PROCESS-* 时按需反查）。
    var processName: String? = nil
    /// 来源进程完整路径（仅 macOS + FlameHelper 且规则包含 PROCESS-* 时按需反查）。
    var processPath: String? = nil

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

/// mihomo `rematch` 出站的配置（adapter/outbound/rematch.go）。
///
/// rematch **不是真的出站**：mihomo 的 DialContext / ListenPacketContext 只把
/// 两个值写进 metadata 后返回 nop 连接，由 tunnel 的规则匹配循环重新匹配。
/// 这里同样只保存「命中后要写进匹配上下文的两个值」，由 `RuleEngine` 完成
/// 重匹配——没有连接、没有拨号器，TCP/UDP 走同一条规则判定路径。
struct RematchTarget: Equatable, Sendable {
    /// 配置里的出站名（规则第三段引用它）
    let proxyName: String
    /// `target-rematch-name`：写入 RematchName，供 REMATCH-NAME 规则匹配
    let rematchName: String?
    /// `target-sub-rule`：写入 SpecialRules，切换要匹配的子规则列表
    let subRule: String?

    static let typeName = "rematch"

    /// 从配置档案的 proxies 抽出全部 rematch 出站。
    /// 键用小写出站名：与本仓库「策略名不区分大小写」的匹配口径一致。
    static func table(from proxies: [Profile.Proxy]) -> [String: RematchTarget] {
        var out: [String: RematchTarget] = [:]
        for proxy in proxies where proxy.type.lowercased() == typeName {
            out[proxy.name.lowercased()] = RematchTarget(
                proxyName: proxy.name,
                rematchName: value(proxy.fields["target-rematch-name"]),
                subRule: value(proxy.fields["target-sub-rule"]))
        }
        return out
    }

    /// 空值按「未配置」处理：mihomo 用 *string 区分 nil / ""，而后者的语义
    /// 是「写一个空名字」——没有任何规则能匹配空串，等于静默失效。这里把
    /// 空串归一成 nil，再由校验拒绝「两个都没有」的配置。
    static func value(_ raw: String?) -> String? {
        let v = raw?.trimmingCharacters(in: .whitespaces) ?? ""
        return v.isEmpty ? nil : v
    }
}

extension RematchTarget {
    /// rematch 配置的加载期校验（返回 nil = 合法）。
    ///
    /// 这些错误必须在启动阶段暴露：静默丢弃一条规则会让流量落到下一条
    /// （通常是 MATCH/DIRECT），用户完全看不出「rematch 没生效」。
    ///
    /// 规则来自 mihomo 源码与任务要求：
    /// 1. 每个 rematch 出站至少要有 target-rematch-name / target-sub-rule 之一
    ///    （adapter/outbound/rematch.go: NewRematch）；
    /// 2. target-sub-rule 引用的名字必须存在（mihomo 运行期会回退主规则，
    ///    那是错误配置被吞掉；这里按任务要求明确报错）；
    /// 3. REMATCH-NAME 的名字必须由某个 rematch 出站的 target-rematch-name
    ///    产生，否则这条规则永远不可能命中；
    /// 4. rematch 出站重名会让规则引用无法确定指向哪一个。
    static func validationError(proxies: [Profile.Proxy], rules: [String],
                                subRules: [String: [String]]) -> String? {
        var seen = Set<String>()
        var produced = Set<String>()
        for proxy in proxies where proxy.type.lowercased() == typeName {
            guard seen.insert(proxy.name.lowercased()).inserted else {
                return "rematch 出站重名：「\(proxy.name)」，规则第三段引用它时无法确定指向哪一个"
            }
            let rematchName = value(proxy.fields["target-rematch-name"])
            let subRule = value(proxy.fields["target-sub-rule"])
            if rematchName == nil, subRule == nil {
                return "rematch 出站「\(proxy.name)」的 target-rematch-name 与 "
                    + "target-sub-rule 都为空（mihomo 要求至少配置一个）"
            }
            if let subRule, subRules[subRule] == nil {
                return "rematch 出站「\(proxy.name)」的 target-sub-rule=\(subRule) "
                    + "在顶层 sub-rules 里不存在（已声明："
                    + "\(subRules.keys.sorted().joined(separator: "/"))）"
            }
            if let rematchName { produced.insert(rematchName) }
        }

        var lists: [(label: String, lines: [String])] = [("rules", rules)]
        for name in subRules.keys.sorted() {
            lists.append(("sub-rules[\(name)]", subRules[name] ?? []))
        }
        for (label, lines) in lists {
            for line in lines {
                let trimmed = line.trimmingCharacters(in: .whitespaces)
                guard trimmed.uppercased().hasPrefix("REMATCH-NAME") else { continue }
                guard let r = ProfileRule.parse(trimmed), r.kind == .rematchName else {
                    return "\(label) 里的 REMATCH-NAME 规则格式非法：\(line)"
                }
                let names = ProfileRule.rematchNames(r.value)
                // 多个名字用 `/` 分隔：只要有一个名字可能被产生，这条规则就
                // 有意义（其余名字永远不命中是用户自己的配置冗余）。全部
                // 都不可达时才是真正配错。
                guard names.allSatisfy({ !produced.contains($0) }) else { continue }
                return "\(label) 里的 REMATCH-NAME 规则引用的名字「"
                    + "\(names.joined(separator: "/"))」不会被任何 rematch 出站的 "
                    + "target-rematch-name 产生"
                    + "（已声明：\(produced.sorted().joined(separator: "/"))）"
            }
        }
        return nil
    }
}

// MARK: - 规则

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
    /// 逻辑组合的操作符（mihomo AND/OR/NOT）。
    enum LogicalOp: Equatable {
        case and, or, not
    }

    enum Match {
        /// 目的 IPv4 落在该网段
        case ipCIDR(IPPrefix)
        /// 域名完全相同
        case domain(String)
        /// 域名后缀匹配（`google.com` 命中 `www.google.com`，也命中它自己）
        case domainSuffix(String)
        /// `RULE-SET` / `DOMAIN-SET` 的预处理索引（见 `RuleSetIndex`）
        case domainSet(RuleSetIndex)
        /// 域名包含该子串（`goog` 命中 `www.google.com`）
        case domainKeyword(String)
        /// IP 属于该国家（如 "CN"）
        case geoip(String)
        /// 目的 IP 所属自治系统（AS 号）。
        case ipASN(UInt64)
        /// 域名属于 geosite 分类（如 cn / gfw）。
        case geosite(String)
        /// 按端口匹配（TCP/UDP 目的端口），带比较运算符
        case port(PortCondition)
        /// 目的 IPv6 落在该网段
        case ipCIDR6(IPv6Prefix)
        /// 域名匹配通配符模式（构建时预编译成正则）
        case domainWildcard(NSRegularExpression, pattern: String)
        /// 连接协议（TCP / UDP / DNS）
        case `protocol`(String)
        /// 按 rematch 出站写入的 metadata.RematchName 匹配（mihomo REMATCH-NAME）
        case rematchName([String])
        /// 传输层协议：TCP / UDP（mihomo NETWORK）。
        case network(String)
        /// 目的 IPv4 的后缀（mihomo IP-SUFFIX，如 `1.2.3.4` 命中
        /// `10.0.1.2.3.4` 这种按点边界比较的地址）。
        case ipSuffix(String)
        /// 源 IPv4 落在该网段（mihomo SRC-IP-CIDR）。
        case sourceCIDR(IPPrefix)
        /// 源 IPv6 落在该网段。
        case sourceCIDR6(IPv6Prefix)
        /// 入站类型（TUN / HTTP / SOCKS5 / MITM）。
        case inType(String)
        /// 入站端口（本地代理监听端口；TUN 没有）。
        case inPort(PortCondition)
        /// 来源进程名（仅 macOS + FlameHelper 生效；小写模式，支持 `*`/`?` 通配符）。
        case processName(String)
        /// 来源进程完整路径（仅 macOS + FlameHelper 生效；小写模式，支持 `*`/`?` 通配符）。
        case processPath(String)
        /// 逻辑组合：AND/OR/NOT，子条件递归求值。
        case logical(LogicalOp, [Match])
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
    /// 预计算的小写策略键，避免热路径 `resolved()` 每次 `lowercased()` 分配。
    let policyKey: String?
    /// DIRECT / REJECT 静态策略标记：命中时直接零锁返回 `outbound`。
    let isStaticDirectOrReject: Bool
    /// 该规则的目标是 rematch 出站时非 nil：命中后不建连，只更新匹配上下文
    /// 并让规则列表**从头重新匹配**（mihomo tunnel.go 的 match 循环）。
    /// 此时 `outbound` 只是占位，永远不会被投递。
    let rematch: RematchTarget?
    /// `no-resolve` 选项：为 true 时遇到域名请求跳过本地 DNS 预解析。
    let noResolve: Bool
    /// 预计算：该规则条件是否依赖目的真实 IP（IP-CIDR / GEOIP / IP-ASN / IP-SUFFIX）。
    let needsIP: Bool
    /// 预计算：该规则条件是否依赖来源进程信息（PROCESS-NAME / PROCESS-PATH）。
    let needsProcess: Bool
    /// 预计算：该规则条件是否依赖协议嗅探结果（PROTOCOL）。
    let needsProtocol: Bool

    init(match: Match, outbound: Outbound, source: String, policy: String? = nil,
         rematch: RematchTarget? = nil, noResolve: Bool = false) {
        self.match = match
        self.outbound = outbound
        self.source = source
        self.policy = policy
        let key = policy?.lowercased()
        self.policyKey = key
        self.isStaticDirectOrReject = RejectPolicy.isBuiltinPolicy(key)
        self.rematch = rematch
        self.noResolve = noResolve
        self.needsIP = Self.matchNeedsIP(match)
        self.needsProcess = Self.matchNeedsProcess(match)
        self.needsProtocol = Self.matchNeedsProtocol(match)
    }

    static func matchNeedsIP(_ match: Match) -> Bool {
        switch match {
        case .ipCIDR, .geoip, .ipASN, .ipSuffix:
            return true
        case .logical(_, let children):
            return children.contains(where: matchNeedsIP)
        default:
            return false
        }
    }

    static func matchNeedsProcess(_ match: Match) -> Bool {
        switch match {
        case .processName, .processPath:
            return true
        case .logical(_, let children):
            return children.contains(where: matchNeedsProcess)
        default:
            return false
        }
    }

    static func matchNeedsProtocol(_ match: Match) -> Bool {
        switch match {
        case .protocol:
            return true
        case .logical(_, let children):
            return children.contains(where: matchNeedsProtocol)
        default:
            return false
        }
    }

    func matches(_ ctx: MatchContext) -> Bool { match.matches(ctx) }
}

extension RoutingRule.Match {
    /// 零分配判断 `host` 是否等于 `suffix` 或以 `.` + `suffix` 结尾。
    @inline(__always)
    static func domainHasSuffix(_ host: String, suffix: String) -> Bool {
        let h = host.utf8
        let s = suffix.utf8
        let hCount = h.count
        let sCount = s.count
        guard hCount >= sCount else { return false }
        var hi = h.endIndex
        var si = s.endIndex
        while si > s.startIndex {
            hi = h.index(before: hi)
            si = s.index(before: si)
            if h[hi] != s[si] { return false }
        }
        if hCount == sCount { return true }
        return h[h.index(before: hi)] == 0x2E // '.'
    }

    /// 零分配 ASCII 大小写不敏感比较（`upper` 须已是大写 ASCII）。
    @inline(__always)
    private static func asciiEqualsUpper(_ raw: String, _ upper: String) -> Bool {
        let a = raw.utf8
        let b = upper.utf8
        guard a.count == b.count else { return false }
        var ia = a.startIndex
        var ib = b.startIndex
        while ia < a.endIndex {
            var ca = a[ia]
            if ca >= 0x61 && ca <= 0x7A { ca &-= 32 }
            if ca != b[ib] { return false }
            ia = a.index(after: ia)
            ib = b.index(after: ib)
        }
        return true
    }

    /// 零分配 ASCII 大小写不敏感相等比较。
    @inline(__always)
    private static func asciiCaseInsensitiveEquals(_ lhs: String, _ rhs: String) -> Bool {
        let a = lhs.utf8
        let b = rhs.utf8
        guard a.count == b.count else { return false }
        var ia = a.startIndex
        var ib = b.startIndex
        while ia < a.endIndex {
            var ca = a[ia]
            var cb = b[ib]
            if ca >= 0x61 && ca <= 0x7A { ca &-= 32 }
            if cb >= 0x61 && cb <= 0x7A { cb &-= 32 }
            if ca != cb { return false }
            ia = a.index(after: ia)
            ib = b.index(after: ib)
        }
        return true
    }

    /// 单个匹配条件的求值。抽成 `Match` 的方法，逻辑规则（AND/OR/NOT）
    /// 才能递归求值子条件；`RoutingRule` 只做一层转发。
    func matches(_ ctx: MatchContext) -> Bool {
        switch self {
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
            return Self.domainHasSuffix(host, suffix: suffix)
        case .domainSet(let set):
            guard let host = ctx.domain else { return false }
            return set.contains(host)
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
        case .geosite(let code):
            guard let host = ctx.domain else { return false }
            return GeoSiteStore.shared.matches(code, domain: host)
        case .ipASN(let want):
            guard let asn = GeoIPStore.shared
                .autonomousSystem(of: ctx.realIP ?? ctx.destination)?.number
            else { return false }
            return asn == want
        case .port(let cond):
            return cond.matches(ctx.port)
        case .ipCIDR6(let prefix):
            guard let v6 = ctx.destination6 else { return false }
            return prefix.contains(v6)
        case .domainWildcard(let regex, let pattern):
            guard let host = ctx.domain else { return false }
            if !pattern.contains("[") {
                return WildcardMatch.matches(pattern, host, caseSensitive: false)
            }
            let range = NSRange(host.startIndex..<host.endIndex, in: host)
            return regex.firstMatch(in: host, options: [], range: range) != nil
        case .protocol(let name):
            guard let actual = ctx.protocolName else { return false }
            // 与 Surge 一致的总括语义：TCP 覆盖所有跑在 TCP 上的协议，
            // UDP 覆盖 QUIC / STUN 等 UDP 承载的协议。没有这层，用户写
            // 一条 `PROTOCOL,TCP` 反而漏掉最该抓的 HTTPS。
            if Self.asciiEqualsUpper(name, "TCP") {
                return Self.asciiEqualsUpper(actual, "TCP")
                    || Self.asciiEqualsUpper(actual, "HTTP")
                    || Self.asciiEqualsUpper(actual, "HTTPS")
                    || Self.asciiEqualsUpper(actual, "DNS")
            }
            if Self.asciiEqualsUpper(name, "UDP") {
                return Self.asciiEqualsUpper(actual, "UDP")
                    || Self.asciiEqualsUpper(actual, "QUIC")
                    || Self.asciiEqualsUpper(actual, "STUN")
                    || Self.asciiEqualsUpper(actual, "DNS")
            }
            return Self.asciiCaseInsensitiveEquals(actual, name)
        case .rematchName(let names):
            guard let current = ctx.rematchName else { return false }
            // mihomo 是精确字符串比较（RematchName == name），不做大小写归一。
            return names.contains(current)
        case .network(let name):
            guard let proto = ctx.ipProtocol else { return false }
            if Self.asciiEqualsUpper(name, "TCP") { return proto == 6 }
            if Self.asciiEqualsUpper(name, "UDP") { return proto == 17 }
            return false
        case .ipSuffix(let suffix):
            let ip = ctx.realIP ?? ctx.destination
            guard ip != 0 else { return false }
            // parseIP / 包解析都是网络字节序；用 IPPrefix.string 转点分，
            // 不能直接移位（小端机上会读反）。
            let text = IPPrefix.string(ip)
            return Self.domainHasSuffix(text, suffix: suffix)
        case .sourceCIDR(let prefix):
            return ctx.source != 0 && prefix.contains(ctx.source)
        case .sourceCIDR6(let prefix):
            guard let v6 = ctx.source6 else { return false }
            return prefix.contains(v6)
        case .inType(let want):
            guard let actual = ctx.inType else { return false }
            // SOCKS 是 SOCKS5 的常见别名；HTTP 不区分 CONNECT/明文。
            if Self.asciiEqualsUpper(want, "SOCKS") {
                return Self.asciiEqualsUpper(actual, "SOCKS5")
            }
            return Self.asciiCaseInsensitiveEquals(actual, want)
        case .inPort(let cond):
            return cond.matches(ctx.inPort)
        case .processName(let pattern):
            #if os(macOS)
            guard let actual = ctx.processName, !actual.isEmpty else { return false }
            if pattern.contains("*") || pattern.contains("?") {
                return WildcardMatch.matches(pattern, actual, caseSensitive: false)
            }
            return actual.lowercased() == pattern
            #else
            return false
            #endif
        case .processPath(let pattern):
            #if os(macOS)
            guard let actual = ctx.processPath, !actual.isEmpty else { return false }
            if pattern.contains("*") || pattern.contains("?") {
                return WildcardMatch.matches(pattern, actual, caseSensitive: false)
            }
            return actual.lowercased() == pattern
            #else
            return false
            #endif
        case .logical(let op, let children):
            switch op {
            case .and:
                return children.allSatisfy { $0.matches(ctx) }
            case .or:
                return children.contains { $0.matches(ctx) }
            case .not:
                // NOT 在解析期就保证恰好一个子条件；这里再兜一层，
                // 空列表按「不命中」处理，避免构造出恒真规则。
                guard let child = children.first else { return false }
                return !child.matches(ctx)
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
/// 连续的纯域名规则（`DOMAIN` / `DOMAIN-SUFFIX`，尤其是 RULE-SET 展开后的数千条规则）
/// 在初始化时按区间建立「域名/后缀 → 最小规则索引」哈希索引，查询时 O(labels) 找出
/// 段内最靠前的命中项，严格保持「从上到下首条命中」语义不变。
final class RuleEngine {
    /// 一张规则列表。主 rules 与每张 sub-rules 表各是一个实例：
    /// mihomo 的 MATCH 是**列表内部**的最后一条规则，不是引擎全局状态，
    /// 所以子规则列表必须有自己的兜底（没有兜底时该列表耗尽即直连）。
    private struct RuleList {
        /// 将规则列表切分为有序段：连续 >= 4 条纯域名/后缀规则建哈希索引段，其余保持线性段。
        /// 段与段之间严格按原始顺序执行，段内取最小规则索引，与逐条线性扫描 100% 等价。
        private enum Segment {
            case domainBlock(exact: [String: Int], suffix: [String: Int])
            case linear(Range<Int>)
        }

        /// 子规则表的名字；nil 表示主规则列表
        let name: String?
        let rules: [RoutingRule]
        let finalRule: RoutingRule?
        /// 预计算：该列表里是否有需要真实 IP 的规则（IP-CIDR / GEOIP / IP-ASN / IP-SUFFIX）。
        let needsResolvedIP: Bool
        /// 预计算：该列表里是否有需要来源进程信息的规则（PROCESS-NAME / PROCESS-PATH）。
        let needsProcess: Bool
        /// 预计算：该列表里是否有需要协议嗅探的规则（PROTOCOL）。
        let needsProtocol: Bool
        private let segments: [Segment]

        var isSubRule: Bool { name != nil }

        init(name: String?, rules: [RoutingRule], finalRule: RoutingRule?) {
            self.name = name
            self.rules = rules
            self.finalRule = finalRule

            self.needsResolvedIP = rules.contains { $0.needsIP && !$0.noResolve }
                || (finalRule.map { $0.needsIP && !$0.noResolve } ?? false)
            self.needsProcess = rules.contains { $0.needsProcess }
                || (finalRule?.needsProcess ?? false)
            self.needsProtocol = rules.contains { $0.needsProtocol }
                || (finalRule?.needsProtocol ?? false)
            self.segments = Self.compileSegments(rules)
        }

        private static func isIndexableDomainRule(_ match: RoutingRule.Match) -> Bool {
            switch match {
            case .domain, .domainSuffix: return true
            default: return false
            }
        }

        private static func compileSegments(_ rules: [RoutingRule]) -> [Segment] {
            var segs: [Segment] = []
            let n = rules.count
            var i = 0
            while i < n {
                if isIndexableDomainRule(rules[i].match) {
                    var j = i + 1
                    while j < n && isIndexableDomainRule(rules[j].match) { j += 1 }
                    if j - i >= 4 {
                        var exact: [String: Int] = [:]
                        var suffix: [String: Int] = [:]
                        for k in i..<j {
                            switch rules[k].match {
                            case .domain(let d):
                                if exact[d] == nil { exact[d] = k }
                            case .domainSuffix(let s):
                                if suffix[s] == nil { suffix[s] = k }
                            default:
                                break
                            }
                        }
                        segs.append(.domainBlock(exact: exact, suffix: suffix))
                    } else {
                        segs.append(.linear(i..<j))
                    }
                    i = j
                } else {
                    var j = i + 1
                    while j < n && !isIndexableDomainRule(rules[j].match) { j += 1 }
                    segs.append(.linear(i..<j))
                    i = j
                }
            }
            return segs
        }

        /// 按段查找首条命中的规则，严格等价于 `rules.first { $0.matches(ctx) }`。
        func firstMatch(for ctx: MatchContext) -> RoutingRule? {
            for seg in segments {
                switch seg {
                case .linear(let range):
                    for idx in range {
                        if rules[idx].matches(ctx) { return rules[idx] }
                    }
                case .domainBlock(let exact, let suffix):
                    guard let host = ctx.domain else { continue }
                    var best = exact[host] ?? Int.max
                    if !suffix.isEmpty {
                        if let idx = suffix[host], idx < best { best = idx }
                        let utf8 = host.utf8
                        var pos = utf8.startIndex
                        let end = utf8.endIndex
                        while pos < end {
                            if utf8[pos] == 0x2E { // '.'
                                let next = utf8.index(after: pos)
                                if next < end,
                                   let idx = suffix[String(host[next...])],
                                   idx < best {
                                    best = idx
                                }
                            }
                            pos = utf8.index(after: pos)
                        }
                    }
                    if best != Int.max { return rules[best] }
                }
            }
            return nil
        }

        /// 带按需 DNS 解析的首条命中查找（供异步代理入口使用，对齐 Surge / mihomo 语义）：
        /// 仅在走到未标记 `no-resolve` 的 IP 类规则且上下文无可用 IP 时才触发一次 `resolveIP()`；
        /// 标记了 `no-resolve` 的 IP 类规则在无可用 IP 时直接跳过且不触发 DNS。
        func firstMatchResolvingIP(
            for ctx: inout MatchContext,
            didResolve: inout Bool,
            resolveIP: () async -> UInt32?
        ) async -> RoutingRule? {
            for seg in segments {
                switch seg {
                case .linear(let range):
                    for idx in range {
                        let rule = rules[idx]
                        if rule.needsIP && ctx.destination == 0 && ctx.realIP == nil {
                            if rule.noResolve { continue }
                            if !didResolve {
                                didResolve = true
                                if let ip = await resolveIP() {
                                    ctx.realIP = ip
                                }
                            }
                            if ctx.destination == 0 && ctx.realIP == nil { continue }
                        }
                        if rule.matches(ctx) { return rule }
                    }
                case .domainBlock(let exact, let suffix):
                    guard let host = ctx.domain else { continue }
                    var best = exact[host] ?? Int.max
                    if !suffix.isEmpty {
                        if let idx = suffix[host], idx < best { best = idx }
                        let utf8 = host.utf8
                        var pos = utf8.startIndex
                        let end = utf8.endIndex
                        while pos < end {
                            if utf8[pos] == 0x2E { // '.'
                                let next = utf8.index(after: pos)
                                if next < end,
                                   let idx = suffix[String(host[next...])],
                                   idx < best {
                                    best = idx
                                }
                            }
                            pos = utf8.index(after: pos)
                        }
                    }
                    if best != Int.max { return rules[best] }
                }
            }
            return nil
        }
    }

    private let mainList: RuleList
    /// 子规则表：名字 → 规则列表（配置名是精确字符串，不做大小写归一）。
    private let subRuleTables: [String: RuleList]
    /// rematch 出站表：小写出站名 → 目标。
    private let rematchTargets: [String: RematchTarget]
    /// 没有 final 规则时的默认出站
    private let defaultOutbound: Outbound?
    /// 规则里是否有需要真实 IP 的类型（IP-CIDR / GEOIP）。
    /// 本地代理入口没有假 IP；只有确实存在这类规则时才值得做一次 DNS。
    let needsResolvedIP: Bool
    /// 规则里是否有需要来源进程的类型（PROCESS-NAME / PROCESS-PATH，默认仅 macOS 生效）。
    let needsProcess: Bool
    /// 规则里是否有需要协议嗅探的类型（PROTOCOL）。
    let needsProtocol: Bool

    /// 策略名 → 出站。每次命中重新解析，让策略组的成员变化/故障冷却生效。
    private let resolvePolicy: (String) -> Outbound?
    /// 带连接上下文的动态策略解析（供 smart 组按目标域名/ASN 选点）。
    private let resolvePolicyWithContext: ((String, MatchContext) -> Outbound?)?
    /// 这些策略每次命中都重新解析，不走 3 秒短缓存（load-balance / smart 需要
    /// 按连接独立选点；连接内的包已由 PacketDispatcher 的五元组钉住）。
    private let dynamicPolicies: Set<String>
    /// 解析结果短缓存：包级热路径上不必每包都遍历策略组（使用单调时钟纳秒避免 Date 开销）。
    private let resolveLock = NSLock()
    private var resolveCache: [String: (Outbound, UInt64)] = [:]
    private static let resolveCacheTTLNs: UInt64 = 3_000_000_000

    /// 构造引擎。`rules` 里的 MATCH 会被摘成该列表的兜底；`subRules` 的每一项
    /// 是「子规则名 → 规则原文」，与主 rules 用同一套解析/策略解析。
    init(rules: [RoutingRule], defaultOutbound: Outbound?,
         subRules: [String: [RoutingRule]] = [:],
         subRuleFinals: [String: RoutingRule] = [:],
         rematchTargets: [String: RematchTarget] = [:],
         resolvePolicy: @escaping (String) -> Outbound? = { _ in nil },
         resolvePolicyWithContext: ((String, MatchContext) -> Outbound?)? = nil,
         dynamicPolicies: Set<String> = []) {
        let main = RuleList(
            name: nil,
            rules: rules.filter { if case .final = $0.match { return false } else { return true } },
            finalRule: rules.first { if case .final = $0.match { return true } else { return false } })
        var tables: [String: RuleList] = [:]
        for (name, list) in subRules {
            tables[name] = RuleList(name: name, rules: list,
                                    finalRule: subRuleFinals[name])
        }
        self.mainList = main
        self.subRuleTables = tables
        self.rematchTargets = rematchTargets
        self.defaultOutbound = defaultOutbound
        self.needsResolvedIP = main.needsResolvedIP
            || tables.values.contains(where: { $0.needsResolvedIP })
        self.needsProcess = main.needsProcess
            || tables.values.contains(where: { $0.needsProcess })
        self.needsProtocol = main.needsProtocol
            || tables.values.contains(where: { $0.needsProtocol })
        self.resolvePolicy = resolvePolicy
        self.resolvePolicyWithContext = resolvePolicyWithContext
        self.dynamicPolicies = dynamicPolicies
        var cidrs: [String] = []
        var seenCIDRs = Set<String>()
        for rule in main.rules {
            guard case .ipCIDR(let prefix) = rule.match,
                  case .tunnel = rule.outbound else { continue }
            let cidr = "\(IPPrefix.string(prefix.address))/\(prefix.prefixLength)"
            if seenCIDRs.insert(cidr).inserted { cidrs.append(cidr) }
        }
        self.tunnelIPv4RuleCIDRs = cidrs
    }

    /// 主规则列表的 FINAL 规则（可能为 nil，表示用户没配）。
    private var finalRule: RoutingRule? { mainList.finalRule }

    /// 命中规则后按策略名重新解析；解析不到就退回构建时的结果。
    private func resolved(_ rule: RoutingRule, context: MatchContext? = nil) -> Outbound {
        if rule.isStaticDirectOrReject { return rule.outbound }
        guard let policy = rule.policy, let key = rule.policyKey else { return rule.outbound }
        if dynamicPolicies.contains(key) {
            if let context, let fn = resolvePolicyWithContext, let out = fn(policy, context) {
                return out
            }
            return resolvePolicy(policy) ?? rule.outbound
        }

        let nowNs = DispatchTime.now().uptimeNanoseconds
        resolveLock.lock()
        if let c = resolveCache[key],
           nowNs &- c.1 < Self.resolveCacheTTLNs {
            resolveLock.unlock()
            return c.0
        }
        resolveLock.unlock()

        let out = resolvePolicy(policy) ?? rule.outbound
        resolveLock.lock()
        resolveCache[key] = (out, nowNs)
        resolveLock.unlock()
        return out
    }

    /// 匹配一条连接/数据报，完成 mihomo 的 rematch 重匹配循环后返回
    /// **最终**命中的规则。
    ///
    /// 与 mihomo `tunnel/tunnel.go` 的 `match()` 对齐：
    /// - 命中 rematch 出站：把 target-rematch-name / target-sub-rule 写进
    ///   匹配上下文，然后**从规则列表开头重新匹配**；
    /// - 每次重匹配按当前 `specialRules` 选列表（子规则表优先，名字不存在
    ///   回退主规则——与 mihomo `getRules` 一致，配置期错误由
    ///   `RematchTarget.validationError` 拦截）；
    /// - rematch 链成环时停止并明确记录，兜底为 REJECT（mihomo 返回 nop
    ///   适配器，效果是连接立即关闭；这里选择显式拒绝而不是静默直连）；
    /// - 子规则列表耗尽且自身没有 MATCH 时按 mihomo 语义直连。
    ///
    /// 没经过 rematch 且没有任何规则命中时返回 nil：调用方保持原有
    /// 「FINAL / 引擎路由 / 默认出站」的兜底顺序。经过 rematch 之后 FINAL
    /// 必须参与判定（mihomo 的 MATCH 就在规则列表里）。
    ///
    /// 计数必须按连接而不是按包，「哪条连接」只有调用方知道，所以这里
    /// 只负责匹配，命中记在哪条规则由调用方拿去 `RuleHitStore` 记账。
    func matchedRule(for ctx: MatchContext) -> RoutingRule? {
        // 常见快路径：未指定 sub-rule 且首轮未命中 rematch 时零额外状态直接返回。
        if ctx.specialRules == nil {
            if let first = mainList.firstMatch(for: ctx) {
                if first.rematch == nil { return first }
            } else if let final = mainList.finalRule, final.rematch != nil {
                // FINAL 自己就是 rematch：落入下方完整 rematch 循环。
            } else {
                return nil
            }
        }

        var context = ctx
        var chain: [String] = []
        /// rematch 链在日志里显示配置原名（键是小写名）。
        var displayNames: [String: String] = [:]
        while true {
            let list = ruleList(for: context.specialRules)
            let first = list.firstMatch(for: context)
            // 普通 FINAL 在「没经过 rematch 的主列表」里不在这里判定：
            // 调用方的兜底顺序（如 IPv6 路径里引擎路由先于 FINAL）要保持。
            let finalCandidate: RoutingRule?
            if list.isSubRule || !chain.isEmpty {
                finalCandidate = list.finalRule
            } else if let final = list.finalRule, final.rematch != nil {
                // FINAL 自己就是 rematch：必须先应用 metadata 再重匹配。
                finalCandidate = final
            } else {
                finalCandidate = nil
            }
            if let rule = first ?? finalCandidate {
                guard let target = rule.rematch else { return rule }
                let key = target.proxyName.lowercased()
                if chain.contains(key) {
                    let path = (chain + [key]).map { displayNames[$0] ?? $0 }
                        .joined(separator: " → ")
                    Diag.log("rule", "[REMATCH] 环检测：\(path)；按兜底拒绝"
                             + "（mihomo 返回 nop 适配器，效果同样是连接立即关闭）")
                    return RoutingRule(match: .final, outbound: .reject(.reject),
                                       source: "REMATCH-CYCLE(\(path))")
                }
                chain.append(key)
                displayNames[key] = target.proxyName
                // mihomo 的指针语义：选项为 nil 时保留上一轮的值，
                // 只有显式配置了才覆盖。
                if let name = target.rematchName { context.rematchName = name }
                if let sub = target.subRule { context.specialRules = sub }
                Diag.log("rule", "[REMATCH] \(target.proxyName) → rematch-name="
                         + "\(context.rematchName ?? "-") sub-rule="
                         + "\(context.specialRules ?? "-")，从头重新匹配")
                continue
            }
            if list.isSubRule {
                return RoutingRule(match: .final, outbound: .direct,
                                   source: "SUB-RULE[\(list.name ?? "?")]:列表无命中→DIRECT")
            }
            return nil
        }
    }

    /// 异步入口专用的按需 DNS 规则匹配（`LocalProxyServer` 使用）：
    /// - 命中前置域名/端口等规则时零 DNS 查询；
    /// - 遇到带 `no-resolve` 的 IP 类规则且当前无可用 IP 时跳过，不查 DNS；
    /// - 遇到未带 `no-resolve` 的 IP 类规则且当前无可用 IP 时按需调用 `resolveIP` 一次，并把结果返回给调用方。
    func matchedRuleResolvingIP(
        for ctx: MatchContext,
        resolveIP: () async -> UInt32?
    ) async -> (rule: RoutingRule?, resolvedIP: UInt32?) {
        var context = ctx
        var didResolve = false

        if context.specialRules == nil {
            if let first = await mainList.firstMatchResolvingIP(
                for: &context, didResolve: &didResolve, resolveIP: resolveIP
            ) {
                if first.rematch == nil { return (first, context.realIP) }
            } else if let final = mainList.finalRule, final.rematch != nil {
                // FINAL 自己就是 rematch：落入下方完整 rematch 循环。
            } else {
                return (nil, context.realIP)
            }
        }

        context = ctx
        didResolve = false
        var chain: [String] = []
        var displayNames: [String: String] = [:]
        while true {
            let list = ruleList(for: context.specialRules)
            let first = await list.firstMatchResolvingIP(
                for: &context, didResolve: &didResolve, resolveIP: resolveIP
            )
            let finalCandidate: RoutingRule?
            if list.isSubRule || !chain.isEmpty {
                finalCandidate = list.finalRule
            } else if let final = list.finalRule, final.rematch != nil {
                finalCandidate = final
            } else {
                finalCandidate = nil
            }
            if let rule = first ?? finalCandidate {
                guard let target = rule.rematch else { return (rule, context.realIP) }
                let key = target.proxyName.lowercased()
                if chain.contains(key) {
                    let path = (chain + [key]).map { displayNames[$0] ?? $0 }
                        .joined(separator: " → ")
                    Diag.log("rule", "[REMATCH] 环检测：\(path)；按兜底拒绝"
                             + "（mihomo 返回 nop 适配器，效果同样是连接立即关闭）")
                    return (RoutingRule(match: .final, outbound: .reject(.reject),
                                        source: "REMATCH-CYCLE(\(path))"), context.realIP)
                }
                chain.append(key)
                displayNames[key] = target.proxyName
                if let name = target.rematchName { context.rematchName = name }
                if let sub = target.subRule { context.specialRules = sub }
                Diag.log("rule", "[REMATCH] \(target.proxyName) → rematch-name="
                         + "\(context.rematchName ?? "-") sub-rule="
                         + "\(context.specialRules ?? "-")，从头重新匹配")
                continue
            }
            if list.isSubRule {
                return (RoutingRule(match: .final, outbound: .direct,
                                    source: "SUB-RULE[\(list.name ?? "?")]:列表无命中→DIRECT"),
                        context.realIP)
            }
            return (nil, context.realIP)
        }
    }

    /// 按当前 `specialRules` 选规则列表：子规则表优先，名字不存在回退主规则。
    private func ruleList(for specialRules: String?) -> RuleList {
        guard let specialRules, !specialRules.isEmpty else { return mainList }
        if let list = subRuleTables[specialRules] { return list }
        // 配置期校验已拦截「引用了不存在的 sub-rule」；运行期仍按 mihomo
        // getRules 的语义回退主规则，而不是把流量丢进不存在的表。
        Diag.log("rule", "[REMATCH] sub-rule「\(specialRules)」不存在，回退主规则")
        return mainList
    }

    /// 兼容旧调用：只要出站，不要命中信息。
    func outbound(for ctx: MatchContext) -> Outbound? {
        guard let rule = matchedRule(for: ctx) else { return defaultOutbound }
        return resolved(rule, context: ctx)
    }

    /// FINAL 规则本体（可能为 nil，表示用户没配）。
    var finalRuleSource: String? { finalRule?.source }

    /// FINAL 的出站。计数由调用方按连接记账。
    var finalOutbound: Outbound? {
        guard let finalRule else { return nil }
        return resolved(finalRule)
    }

    /// 带连接上下文解析 FINAL 的出站（供 MATCH 指向 smart 组时按域名/ASN 选点）。
    func finalOutbound(for ctx: MatchContext) -> Outbound? {
        guard let finalRule else { return nil }
        return resolved(finalRule, context: ctx)
    }

    /// 某条命中规则对应的出站（含策略组重解析）。
    /// 供调用方「先拿到是哪条规则命中、再取出站」时用。
    func outbound(for rule: RoutingRule) -> Outbound {
        resolved(rule)
    }

    /// 带连接上下文解析命中规则对应的出站（供 smart 组按目标域名/ASN 选点）。
    func outbound(for rule: RoutingRule, context: MatchContext) -> Outbound {
        resolved(rule, context: context)
    }

    var hasFinal: Bool { finalRule != nil }

    /// 用户规则里显式指向 L3 隧道引擎（WG / Tailscale / OpenVPN 等）的 IPv4 CIDR 列表。
    /// 在 standard 接管模式下，这些网段必须并入 utun 的 includedRoutes，
    /// 否则内核不会把发往这些网段的包送进隧道，规则永远没有机会命中。
    ///
    /// 建立规则表时算一次：主规则列表是十万级（规则集展开后），而
    /// `buildSettings` 与网络指纹每次都要读它，不能每次重扫。
    private(set) var tunnelIPv4RuleCIDRs: [String] = []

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
        parts.reserveCapacity(mainList.rules.count + 1)
        for r in mainList.rules { parts.append(Self.signaturePart(r)) }
        if let f = finalRule { parts.append("FINAL:" + Self.signaturePart(f)) }
        // 子规则表与 rematch 出站同样影响匹配结果，必须进签名：否则改了
        // sub-rules / target 之后规则表不会重建，热更新看起来「没生效」。
        for name in subRuleTables.keys.sorted() {
            guard let list = subRuleTables[name] else { continue }
            parts.append("SUB[\(name)]")
            for r in list.rules { parts.append(Self.signaturePart(r)) }
            if let f = list.finalRule { parts.append("FINAL:" + Self.signaturePart(f)) }
        }
        for key in rematchTargets.keys.sorted() {
            guard let t = rematchTargets[key] else { continue }
            parts.append("REMATCH:\(key)=\(t.rematchName ?? "-")/\(t.subRule ?? "-")")
        }
        return parts.joined(separator: "|")
    }

    /// 规则集在签名里要带内容指纹：`RULE-SET` 原文不变、缓存文件刷新时，
    /// 签名必须跟着变，否则规则表不会重建。
    private static func signaturePart(_ rule: RoutingRule) -> String {
        if case .domainSet(let set) = rule.match {
            // 源码行带上 URL 与策略；内容指纹覆盖「原文不变、缓存刷新」。
            return "\(rule.source)#SET:\(set.count):\(set.fingerprint)"
        }
        return rule.source
    }

    // MARK: - 从配置档案构建

    /// 从配置档案的规则列表构建。
    ///
    /// 规则形如 `DOMAIN-SUFFIX,google.com,SDP`，第三段是**策略名**：
    /// 代理名、策略组名、rematch 出站名，或 DIRECT / REJECT。策略名到实际
    /// 出站的映射由调用方给出——这样加新的代理类型不用改这里。
    ///
    /// 规则按书写顺序生效，首条命中即决定出站。`MATCH` 是兜底。
    /// `sub-rules` 的每一项是一张独立的规则表（可被 rematch 的
    /// `target-sub-rule` 切换进去），用同一套解析与策略解析。
    static func build(ruleLines: [String],
                      engines: [TunnelEngine],
                      providers: [String: RuleProvider] = [:],
                      subRules: [String: [String]] = [:],
                      rematchProxies: [String: RematchTarget] = [:],
                      resolvePolicy: @escaping (String) -> Outbound?,
                      resolvePolicyWithContext: ((String, MatchContext) -> Outbound?)? = nil,
                      dynamicPolicies: Set<String> = []) -> RuleEngine? {
        let main = buildList(name: nil, lines: ruleLines, engines: engines,
                             providers: providers, rematchProxies: rematchProxies,
                             resolvePolicy: resolvePolicy)
        // 子规则表：同一套解析，但没有引擎路由；空表也是合法配置
        // （mihomo 允许 `sub1: []`，命中后列表耗尽即直连）。
        var subTables: [String: [RoutingRule]] = [:]
        var subFinals: [String: RoutingRule] = [:]
        for (name, lines) in subRules {
            let list = buildList(name: name, lines: lines, engines: [],
                                 providers: providers, rematchProxies: rematchProxies,
                                 resolvePolicy: resolvePolicy)
            subTables[name] = list.list.rules
            if let final = list.list.finalRule { subFinals[name] = final }
        }

        let all = main.list.rules + (main.list.finalRule.map { [$0] } ?? [])
        guard !all.isEmpty else { return nil }
        Diag.log("rule", "规则 \(all.count) 条（用户 \(all.count - main.engineCount)"
                 + " / 引擎 \(main.engineCount)）: "
                 + all.prefix(12).map(\.source).joined(separator: " | ")
                 + (all.count > 12 ? " …" : ""))
        if !subTables.isEmpty {
            Diag.log("rule", "子规则表 " + subTables.keys.sorted()
                .map { "\($0)(\(subTables[$0]?.count ?? 0)条)" }
                .joined(separator: " "))
        }
        if !rematchProxies.isEmpty {
            Diag.log("rule", "rematch 出站 " + rematchProxies.keys.sorted()
                .map { "\($0)→(\(rematchProxies[$0]?.rematchName ?? "-")/"
                    + "\(rematchProxies[$0]?.subRule ?? "-"))" }
                .joined(separator: " "))
        }
        return RuleEngine(rules: all, defaultOutbound: nil,
                          subRules: subTables, subRuleFinals: subFinals,
                          rematchTargets: rematchProxies,
                          resolvePolicy: resolvePolicy,
                          resolvePolicyWithContext: resolvePolicyWithContext,
                          dynamicPolicies: dynamicPolicies)
    }

    /// 把一批规则原文编译成一张规则列表。
    ///
    /// MATCH 单独摘出来作为该列表自己的兜底（mihomo 里它就是列表最后一条）；
    /// RULE-SET 在这里展开；策略解析与 rematch 出站识别共用一条路径。
    private static func buildList(name: String?, lines: [String],
                                  engines: [TunnelEngine],
                                  providers: [String: RuleProvider],
                                  rematchProxies: [String: RematchTarget],
                                  resolvePolicy: (String) -> Outbound?)
        -> (list: RuleList, engineCount: Int) {
        var rules: [RoutingRule] = []
        var finalRule: RoutingRule?

        for line in lines {
            if ProfileRule.isDisabledLine(line) {
                continue
            }
            guard let r = ProfileRule.parse(line) else {
                Diag.log("rule", "忽略无法解析的规则: \(line)")
                continue
            }
            // rematch 出站没有 Outbound：命中后不建连，只改匹配上下文。
            let rematch = rematchProxies[r.policy.lowercased()]
            let outbound = resolvePolicy(r.policy)
            if outbound == nil, rematch == nil {
                Diag.log("rule", "忽略规则(未知策略 \(r.policy)): \(line)")
                continue
            }

            // 规则集：读预处理索引（域名二分查找），不再逐条展开成 RoutingRule。
            // 索引由下载/刷新时构建并落盘，见 RuleSetLoader.cachedIndex。
            if r.kind == .ruleSet || r.kind == .domainSet {
                let p = providers[r.value]
                let behavior = p?.behavior ?? ((r.kind == .domainSet) ? "domain" : "classical")
                guard let index = RuleSetLoader.cachedIndex(source: p?.url ?? r.value,
                                                            behavior: behavior) else {
                    Diag.log("rule", "规则集「\(r.value)」为空或加载失败: \(line)")
                    continue
                }
                let setSource = "\(r.kind.rawValue),\(r.value),\(r.policy)"
                var extras = 0
                for extra in index.extras {
                    guard let sub = ProfileRule.parse(extra + "," + r.policy) else { continue }
                    if let rule = makeRule(sub, outbound: outbound, rematch: rematch,
                                           policy: r.policy,
                                           source: "\(extra),\(r.policy)") {
                        rules.append(rule)
                        extras += 1
                    }
                }
                if index.count > 0 {
                    if let rematch {
                        rules.append(RoutingRule(match: .domainSet(index), outbound: .direct,
                                                 source: setSource, rematch: rematch))
                    } else if let outbound {
                        rules.append(RoutingRule(match: .domainSet(index), outbound: outbound,
                                                 source: setSource, policy: r.policy))
                    }
                }
                let total = index.count + extras
                if total == 0 {
                    Diag.log("rule", "规则集「\(r.value)」没有可用规则: \(line)")
                    continue
                }
                Diag.log("rule", "规则集「\(r.value)」展开 \(total) 条 → \(r.policy)"
                         + (index.count > 0 ? "（域名 \(index.count) 条索引）" : "")
                         + (extras > 0 ? "（其它 \(extras) 条单独建规则）" : ""))
                continue
            }

            // 单条解析与规则集展开共用 makeRule，避免两处逻辑分叉
            // ——之前两条路径各写一套 switch，加类型时必须同时改两处，
            // 漏一处该类型就静默失效。
            if let rule = makeRule(r, outbound: outbound, rematch: rematch,
                                   policy: r.policy, source: line) {
                if case .final = rule.match {
                    finalRule = rule
                } else {
                    rules.append(rule)
                }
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
        return (RuleList(name: name,
                         rules: rules + engineRules,
                         finalRule: finalRule),
                engineRules.count)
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
    ///
    /// `outbound` 与 `rematch` 至少一个非 nil：rematch 出站不建连，命中后
    /// 只更新匹配上下文，所以没有真实 Outbound（`outbound` 只是占位）。
    private static func makeRule(_ r: ProfileRule, outbound: Outbound?,
                                 rematch: RematchTarget? = nil,
                                 policy: String? = nil,
                                 source: String) -> RoutingRule? {
        guard let match = matchCondition(r) else { return nil }
        if let rematch {
            return RoutingRule(match: match, outbound: .direct,
                               source: source, rematch: rematch,
                               noResolve: r.noResolve)
        }
        guard let outbound else { return nil }
        return RoutingRule(match: match, outbound: outbound,
                           source: source, policy: policy,
                           noResolve: r.noResolve)
    }

    /// 编译规则的匹配条件（与出站无关）。nil 表示该规则无法在连接层判定。
    private static func matchCondition(_ r: ProfileRule) -> RoutingRule.Match? {
        switch r.kind {
        case .domain:
            return .domain(r.value.lowercased())
        case .domainSuffix:
            let v = r.value.lowercased().hasPrefix(".")
                ? String(r.value.lowercased().dropFirst()) : r.value.lowercased()
            return .domainSuffix(v)
        case .domainKeyword:
            guard !r.value.isEmpty else { return nil }
            return .domainKeyword(r.value.lowercased())
        case .ipCIDR:
            guard let prefix = IPPrefix(cidr: r.value) else { return nil }
            return .ipCIDR(prefix)
        case .port:
            guard let cond = PortCondition.parse(r.value) else { return nil }
            return .port(cond)
        case .geoip:
            let code = r.value.uppercased()
            guard !code.isEmpty else { return nil }
            return .geoip(code)
        case .geosite:
            let code = r.value.lowercased().trimmingCharacters(in: .whitespaces)
            guard !code.isEmpty else { return nil }
            if !GeoSiteStore.shared.has(code) {
                Diag.log("rule", "GEOSITE 分类「\(code)」不在已载入数据里"
                         + "（geosite.dat 未安装或版本不同），规则不会命中")
            }
            return .geosite(code)
        case .ipASN:
            let raw = r.value.uppercased().trimmingCharacters(in: .whitespaces)
            let digits = raw.hasPrefix("AS") ? String(raw.dropFirst(2)) : raw
            guard let asn = UInt64(digits), asn > 0 else {
                Diag.log("rule", "IP-ASN 无效：\(r.value)（写 AS13335 或 13335）")
                return nil
            }
            return .ipASN(asn)
        case .domainWildcard:
            let pattern = r.value.lowercased()
            guard !pattern.isEmpty,
                  let regex = WildcardPattern.compile(pattern) else {
                Diag.log("rule", "通配符模式无效：\(r.value)")
                return nil
            }
            return .domainWildcard(regex, pattern: pattern)
        case .ipCIDR6:
            guard let prefix = IPv6Prefix(cidr: r.value) else { return nil }
            return .ipCIDR6(prefix)
        case .protocol:
            let name = r.value.uppercased()
            // 应用层协议（HTTP/HTTPS/MTProto 等）需要解析流量才能判断，
            // 我们在裸包层做不到。构建时就明确拒绝，而不是让它永远不命中。
            guard Self.supportedProtocols.contains(name) else {
                Diag.log("rule", "PROTOCOL 不支持 \(r.value)（支持："
                         + Self.supportedProtocols.joined(separator: "/") + "）")
                return nil
            }
            return .protocol(name)
        case .network:
            let name = r.value.uppercased()
            guard name == "TCP" || name == "UDP" else {
                Diag.log("rule", "NETWORK 只支持 TCP/UDP（收到 \(r.value)）")
                return nil
            }
            return .network(name)
        case .ipSuffix:
            let suffix = r.value.trimmingCharacters(in: .whitespaces).lowercased()
            guard IPPrefix.parseIP(suffix) != 0 else {
                Diag.log("rule", "IP-SUFFIX 不是合法 IPv4：\(r.value)")
                return nil
            }
            return .ipSuffix(suffix)
        case .srcIPCIDR:
            guard let prefix = IPPrefix(cidr: r.value) else {
                Diag.log("rule", "SRC-IP-CIDR 网段无效：\(r.value)")
                return nil
            }
            return .sourceCIDR(prefix)
        case .srcIPCIDR6:
            guard let prefix = IPv6Prefix(cidr: r.value) else {
                Diag.log("rule", "SRC-IP-CIDR6 网段无效：\(r.value)")
                return nil
            }
            return .sourceCIDR6(prefix)
        case .inType:
            let name = r.value.uppercased()
            let allowed = ["TUN", "HTTP", "SOCKS5", "SOCKS", "MITM"]
            guard allowed.contains(name) else {
                Diag.log("rule", "IN-TYPE 只支持 \(allowed.joined(separator: "/"))"
                         + "（收到 \(r.value)）")
                return nil
            }
            return .inType(name)
        case .inPort:
            guard let cond = PortCondition.parse(r.value) else {
                Diag.log("rule", "IN-PORT 端口无效：\(r.value)")
                return nil
            }
            return .inPort(cond)
        case .processName:
            let pattern = r.value.trimmingCharacters(in: .whitespaces).lowercased()
            guard !pattern.isEmpty else { return nil }
            return .processName(pattern)
        case .processPath:
            let pattern = r.value.trimmingCharacters(in: .whitespaces).lowercased()
            guard !pattern.isEmpty else { return nil }
            return .processPath(pattern)
        case .rematchName:
            let names = ProfileRule.rematchNames(r.value)
            guard !names.isEmpty else {
                Diag.log("rule", "REMATCH-NAME 规则缺少名字：\(r.value)")
                return nil
            }
            return .rematchName(names)
        case .and, .or, .not:
            let op: RoutingRule.LogicalOp
            switch r.kind {
            case .and: op = .and
            case .or: op = .or
            default: op = .not
            }
            var children: [RoutingRule.Match] = []
            for child in r.children {
                guard let match = matchCondition(child) else {
                    Diag.log("rule", "逻辑规则的子条件无法在连接层判定："
                             + "\(child.kind.rawValue),\(child.value)")
                    return nil
                }
                children.append(match)
            }
            if r.kind == .not, children.count != 1 {
                Diag.log("rule", "NOT 规则必须恰好一个子条件：\(r.value)")
                return nil
            }
            guard !children.isEmpty else {
                Diag.log("rule", "逻辑规则没有子条件：\(r.value)")
                return nil
            }
            return .logical(op, children)
        case .match:
            return .final
        case .userAgent:
            // UA 只能由本地 HTTP 代理判定（CONNECT 里的明文头）。TUN 路径
            // 拿到的是裸 IP 包，HTTPS 是密文，这里明确跳过而不是当成别的类型。
            // 判定在 LocalProxyServer 里，用同一份 ProfileRule 解析。
            return nil
        case .ruleSet, .domainSet:
            return nil
        }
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
            if outName == "direct" {
                outbound = .direct
            } else if let rejectPolicy = RejectPolicy.parse(outName) {
                outbound = .reject(rejectPolicy)
            } else if let e = byName[outName] {
                outbound = .tunnel(e)
            } else {
                outbound = nil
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

    /// 从规则原文提取策略名（兼容 `FINAL`/`MATCH`、`AND/OR/NOT` 括号逗号及尾部 `no-resolve` 标志）。
    ///
    /// 放在 `RuleEngine` 中供 TUN 与本地代理共用，避免 `LocalProxyServer` 反向依赖 `StreamProxyEngine`。
    static func groupName(fromRule rule: String?) -> String? {
        guard let rule else { return nil }
        // 按顶层逗号切分（忽略括号内的逗号，兼容 AND/OR/NOT 逻辑规则）
        var parts: [String] = []
        var depth = 0
        var start = rule.startIndex
        var i = start
        while i < rule.endIndex {
            let ch = rule[i]
            if ch == "(" { depth += 1 }
            else if ch == ")" { depth = max(0, depth - 1) }
            else if ch == "," && depth == 0 {
                parts.append(rule[start..<i].trimmingCharacters(in: .whitespaces))
                start = rule.index(after: i)
            }
            i = rule.index(after: i)
        }
        parts.append(rule[start..<rule.endIndex].trimmingCharacters(in: .whitespaces))
        guard let head = parts.first?.uppercased(), !head.isEmpty else { return nil }
        // FINAL,PROXY 或 MATCH,PROXY（2 段式终局规则）
        if head == "FINAL" || head == "MATCH" {
            return parts.count >= 2 && !parts[1].isEmpty ? parts[1] : nil
        }
        // 规则可能带有尾部选项（如 `no-resolve`），从后往前跳过已知标志取真正的策略名
        let flags: Set<String> = ["no-resolve", "src"]
        var idx = parts.count - 1
        while idx >= 2, flags.contains(parts[idx].lowercased()) {
            idx -= 1
        }
        guard idx >= 2, !parts[idx].isEmpty else { return nil }
        return parts[idx]
    }
}
