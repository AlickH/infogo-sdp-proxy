import Foundation
import NetworkExtension

/// 单条 packet flow 上的「包分类器」。
///
/// 合并前：三条隧道各有一个 utun，内核按目的前缀把包送到不同接口。
/// 合并后：只有一条 utun，内核把包交给这里，再由 `PacketDispatcher`
/// 按目的地址分给对应的引擎；引擎回吐的包统一写回同一个 flow。
///
/// 关键约束：
/// - 三条隧道声明的网段互不重叠，所以「最长前缀匹配」不会二义
/// - 每个引擎的 `onOutbound` 回调可能来自不同线程，写 flow 前不加锁也可以
///   （NEPacketTunnelFlow.writePackets 允许并发调用）
final class PacketDispatcher {
    private let flow: NEPacketTunnelFlow
    private let lock = NSLock()
    private var engines: [TunnelEngine] = []
    /// 路由表：radix trie，查找代价与表大小无关。
    /// 用 @unchecked 包装是因为它在 register/swap 时整体替换、之后只读，
    /// 读取方拿到的是一致的快照引用。
    private var table: RouteTable?
    /// IPv6 路由表。与 IPv4 分表，查找只按目的地址（规则引擎目前是
    /// IPv4-only，IPv6 流量按「引擎路由 → FINAL」分流）。
    private var table6: RouteTable6?
    private var running = false

    /// Surge/mihomo 语义：已建立连接保持创建时的出口；删除节点只影响新连接。
    private var pinnedFlows: [RuleHitStore.ConnKey: (outbound: Outbound, expires: Date)] = [:]
    private let pinnedLock = NSLock()

    /// 未按任何前缀命中时的兜底引擎（目前是 SDP 的规则兜底）

    /// 用户规则引擎（按顺序首条命中），优先级高于引擎自带路由
    private var ruleEngine: RuleEngine?

    /// 假 IP 池与 DNS 代理。域名规则的全部基础。
    let fakeIPPool = FakeIPPool()
    private var dnsProxy: DnsProxy?
    /// pcap 写入点。由 MergedProvider 在 start 之前注入；start 之后不再替换，
    /// 因此不需要每包加锁。录制开关在 PcapSink 内部处理。
    private var pcapSink: PcapSink?
    /// MITM 解密名单判定。DNS 代理可能在它之前创建，所以这里先存一份，
    /// startDNS 建好代理后立即下发。
    private var echStripPredicate: ((String) -> Bool)?
    /// 域名分流 DNS；同样可能在 DNS 代理创建前就下发。
    private var dnsPolicy: DNSPolicy?
    /// fallback 上游与污染过滤；同样可能在 DNS 代理创建前下发。
    private var dnsFallbackServers: [String] = []
    private var dnsFallbackFilter = DNSFallbackFilter()
    private var dnsGeoIPCheck: ((String) -> Bool)?
    /// 上游 DNS。启动时由引擎配置决定，之后可被界面覆盖。
    private var dnsUpstreams: [String] = []
    /// 用户在设置里指定的 DNS 上游（可含 tls:// / https://）；非空时覆盖引擎默认。
    private var customDNSUpstreams: [String] = []
    /// system / custom / mixed，与界面「DNS 服务器」三选一对应。
    private var dnsMode = "system"
    /// 跳过代理的域名/网段（来自通用设置）。域名项用于 DNS 阶段判定。
    private var skipProxy: [String] = []
    /// 代理服务器自身域名：必须解析成真实 IP，绝不能分配 fake-IP。
    /// 否则 NWConnection 按系统 DNS 连到 198.18.x.x，被自己的 TUN 吞掉。
    private var outboundDomains: Set<String> = []
    /// DNS 代理地址的整数形式，用于热路径比较
    private let dnsAddrU32 = IPPrefix.parseIP(FakeIPPool.dnsAddress) ?? 0
    /// 规则未命中时的默认出站
    private var defaultOutbound: Outbound?

    /// DIRECT 的出口引擎。
    ///
    /// 单 utun 架构里「把包写回 packetFlow」不是出口：写回去的包是隧道
    /// 入站包，内核不会转发；目的地址又在 includedRoutes 里，选路只会再选回
    /// utun。所以 DIRECT 必须由引擎终结连接后再拨号（见 DirectEgress）。
    /// 这里持有共享的流式代理引擎——它已经有 hev（用户态 TCP 栈）。
    private weak var directEngine: TunnelEngine?

    /// 额外排除出隧道的网段。
    ///
    /// 由 `MergedProvider` 注入：三个引擎自己外联目标的解析结果（SDP 网关、
    /// WG endpoint、TS controlplane）。这些流量由扩展进程自己发起，必须走
    /// 物理网卡，否则会被自己的 utun 吸回去、永远收不到回包。
    private var extraExcludes: [String] = []

    /// 全接管（`.full`）时额外必须排除的网段。
    ///
    /// ## 只排除「本机不在隧道里也到不了的对端」
    ///
    /// SDP 是**自描述**的：它自己在 `routes` 里声明了 112 条精确网段
    /// （`10.240.0.0/12`、`172.30.0.0/16` 里的一批 /24-/32），所以企业资源
    /// 走的是「节点声明的路由 + 规则表」，跟本机的家用/办公局域网无关。
    /// 这里**绝不能笼统排除私有地址空间**——那会把企业内网整段挤出隧道。
    ///
    /// 真正必须留在物理口的是本机所在局域网（打印机、文件共享、HomeKit
    /// 这类同网段互投）和链路本地/组播。网段由 `PhysicalPath.localSubnet()`
    /// 按当前物理网卡实际取值，不写死。
    ///
    /// 不含 `127.0.0.0/8`——回环地址作为路由目的地会被 NE 判为非法，
    /// 整份网络设置被丢弃（见下方 excludes 过滤处的说明）。
    private static let fullTakeoverExcludes: [String] = [
        "169.254.0.0/16",     // 链路本地（IPv4），与任何内网不重叠
        "224.0.0.0/4",        // 组播：mDNS 224.0.0.251、SSDP 239.255.255.250
        "255.255.255.255/32", // 受限广播
    ]

    /// 透传型引擎当前的地址（引擎名 → 点分十进制）。
    ///
    /// **不能缓存**：Tailscale 启动时只有占位地址 100.64.0.254，登录后才换成真实的
    /// 100.x。若在 register() 时求值一次，之后所有回包的源地址都会被改写成那个
    /// 已经不存在的占位地址，内核直接丢弃——表现为「隧道连着、status 显示 Running、
    /// 但内网一个包都通不了」。所以每次改写都读引擎的实时 addresses。

    /// 诊断计数，便于在 App 侧确认包确实流经了分类器
    private(set) var inboundCount: UInt64 = 0
    private let counters = DispatchQueue(label: "sdp.dispatcher.counters", attributes: .concurrent)

    /// 引擎 → 系统的写回合并器（把逐包 `writePackets` 合并成批量调用）。
    ///
    /// `writePackets` 本身支持数组，但原先每个包调一次、还构造单元素数组：
    /// 每包一次跨进程桥接 + 一次分配。引擎回吐是逐包回调，合并后同一批包
    /// 只调一次（见文件末尾 `FlowWriteback` 的说明）。
    private let writeback: FlowWriteback
    /// 上次诊断打印时的写回统计，用于只打增量。
    private var reportedWritePackets = 0
    private var reportedWriteCalls = 0
    private var reportedWriteFailed = 0
    private var reportedWriteFailedByEngine: [String: Int] = [:]

    init(flow: NEPacketTunnelFlow) {
        self.flow = flow
        self.writeback = FlowWriteback { packets, afs in
            flow.writePackets(packets, withProtocols: afs)
        }
    }

    /// 运行中替换引擎集合（热更新）。
    ///
    /// 与 `register` 的区别：这个方法在隧道已经在跑时调用，只换引擎和
    /// 路由表，不动 packetFlow、不重建接口。被移除的引擎会被 stop()，
    /// 新加入的引擎由调用方负责 start()。
    /// 返回被移除的引擎列表，供调用方清理。
    func swapEngines(_ newEngines: [TunnelEngine]) -> [TunnelEngine] {
        lock.lock()
        let removed = engines.filter { old in
            !newEngines.contains { $0.name == old.name }
        }
        engines = newEngines
        table = Self.makeTable(newEngines)
        table6 = Self.makeTable6(newEngines)
        lock.unlock()
        let removedNames = Set(removed.map(\.name))
        if !removedNames.isEmpty {
            pinnedLock.lock()
            let until = Date().addingTimeInterval(30)
            for (key, flow) in pinnedFlows {
                if let name = flow.outbound.engine?.name, removedNames.contains(name) {
                    pinnedFlows[key] = (flow.outbound, until)
                }
            }
            pinnedLock.unlock()
        }
        return removed
    }

    /// 注册引擎并建立路由表。start() 之前调用。
    func register(_ engines: [TunnelEngine]) {
        lock.lock(); defer { lock.unlock() }
        self.engines = engines
        self.table = Self.makeTable(engines)
        self.table6 = Self.makeTable6(engines)
    }

    /// 引擎的 routes 可能在运行中才确定（ZeroTier 的 managed routes 要等
    /// 控制面下发）。重新 prepare 之后必须重建路由表，否则 includedRoutes
    /// 已经把这些网段吸进隧道，分类器却还不知道该交给谁。
    func refreshRoutes() {
        lock.lock(); defer { lock.unlock() }
        table = Self.makeTable(engines)
        table6 = Self.makeTable6(engines)
    }

    private static func makeTable(_ engines: [TunnelEngine]) -> RouteTable {
        var entries: [(IPPrefix, Outbound)] = []
        for engine in engines {
            // 终结型引擎（共享流式引擎）按连接拨号，不能当 L3 路由的出口：
            // 它的 routes 只表示「这些网段要进隧道」，具体走哪个上游由
            // 规则里的 IP-CIDR（带策略名）决定。写进路由表会退化成
            // .tunnel(stream) 且丢失策略名，选错上游。
            guard !engine.terminatesFlows else { continue }
            for cidr in engine.routes {
                guard let prefix = IPPrefix(cidr: cidr) else { continue }
                entries.append((prefix, .tunnel(engine)))
            }
        }
        return RouteTable(entries: entries)
    }

    private static func makeTable6(_ engines: [TunnelEngine]) -> RouteTable6 {
        var entries: [(IPv6Prefix, Outbound)] = []
        for engine in engines {
            guard !engine.terminatesFlows else { continue }
            for cidr in engine.routes {
                guard let prefix = IPv6Prefix(cidr: cidr) else { continue }
                entries.append((prefix, .tunnel(engine)))
            }
        }
        return RouteTable6(entries: entries)
    }

    /// 当前规则表的指纹，供判断重建结果是否真的变了
    func currentRuleSignature() -> String? {
        lock.withLock { ruleEngine?.signature() }
    }

    /// 用户规则：规则的匹配结果（DIRECT / REJECT / 指定隧道）覆盖在
    /// 引擎自带路由之上。由 MergedProvider 在启动/热更新时注入。
    func setRuleEngine(_ engine: RuleEngine?) {
        lock.lock(); defer { lock.unlock() }
        ruleEngine = engine
    }

    /// 规则的兜底出站（FINAL）。为 nil 时未命中流量一律 DIRECT。
    func setDefaultOutbound(_ outbound: Outbound?) {
        lock.lock(); defer { lock.unlock() }
        defaultOutbound = outbound
    }

    /// 注入 DIRECT 出口引擎（必须在引擎启动前调用）
    func setDirectEngine(_ engine: TunnelEngine?) {
        lock.lock(); defer { lock.unlock() }
        directEngine = engine
    }

    /// 各引擎最近一次出向时，**内核实际选择**的源地址（如 198.19.0.1）。
    ///
    /// 回向必须还原成它，而不是引擎的隧道地址：内核只认得自己当初写进
    /// 连接的那个地址，还原成别的值会被判定为「不属于任何连接」并回 RST。
    private var kernelSources: [String: UInt32] = [:]
    /// IPv6 版的 kernelSources：两个协议族的源地址互不相同。
    private var kernelSources6: [String: String] = [:]

    /// 记录内核为某引擎选用的源地址。
    ///
    /// 同一个引擎的源地址在一次会话里几乎不变（单 utun 只有一个隧道地址），
    /// 但这个方法原先在**每个包**上都会加锁写入。先用无锁读挡掉重复写入，
    /// 只有真的变了才去拿锁。
    private func setKernelSource(_ engine: String, _ addr: UInt32) {
        lock.lock(); defer { lock.unlock() }
        kernelSources[engine] = addr
    }

    private func kernelSource(for engine: String) -> UInt32? {
        lock.withLock { kernelSources[engine] }
    }

    private func setKernelSource6(_ engine: String, _ addr: String) {
        lock.lock(); defer { lock.unlock() }
        kernelSources6[engine] = addr
    }

    private func kernelSource6(for engine: String) -> String? {
        lock.withLock { kernelSources6[engine] }
    }

    /// 注入引擎外联目标的排除网段（必须在 buildSettings() 之前调用）
    /// 注入跳过代理列表。域名项用于 DNS 阶段判定，CIDR 项用于路由排除。
    func setOutboundDomains(_ domains: [String]) {
        lock.lock()
        outboundDomains = Set(domains.map { $0.lowercased() })
        lock.unlock()
        if !domains.isEmpty {
            Diag.log("dns", "代理服务器域名直连解析 \(domains.count) 个")
        }
    }

    func setSkipProxy(_ list: [String]) {
        lock.lock(); defer { lock.unlock() }
        skipProxy = list
    }

    func setExtraExcludes(_ cidrs: [String]) {
        lock.lock(); defer { lock.unlock() }
        extraExcludes = cidrs
    }

    /// 把所有启用引擎的路由/地址/DNS 合并成一份网络设置。
    /// 网络设置的「内容指纹」：地址 / 包含路由 / 排除路由 / DNS / MTU。
    ///
    /// 用途：`setTunnelNetworkSettings` 会重建整条隧道的网络栈，正在跑的
    /// 其它引擎（如 WG 的数据面）也会被波及。只在内容真的变了才值得重建，
    /// 否则一次 TS 登录拿地址就会让用户感觉「WG 也跟着重启了」。
    func settingsFingerprint() -> String {
        let list = lock.withLock { engines }
        var parts: [String] = []
        parts.append("a:" + list.flatMap(\.addresses).sorted().joined(separator: ","))
        parts.append("r:" + list.flatMap(\.routes).sorted().joined(separator: ","))
        let merged = list.flatMap(\.excludeRoutes) + lock.withLock { extraExcludes }
        parts.append("x:" + merged.sorted().joined(separator: ","))
        parts.append("d:" + list.flatMap(\.dnsServers).joined(separator: ","))
        parts.append("m:" + list.map(\.dnsMatchDomain).filter { !$0.isEmpty }.joined(separator: ","))
        let l3MTUs = list.filter { !$0.terminatesFlows }.map(\.mtu)
        let chosenMTU = l3MTUs.min() ?? (list.map(\.mtu).max() ?? 1280)
        parts.append("t:" + String(chosenMTU))
        return parts.joined(separator: "|")
    }

    /// 本地代理做 IP-CIDR/GEOIP 匹配时按需解析真实 IP。
    func resolveDirectIPv4(_ host: String) -> UInt32? {
        dnsProxy?.resolveDirectIPv4(host)
    }

    func dnsMetrics() -> [String: Any] {
        dnsProxy?.metrics() ?? [:]
    }

    /// 供 state.json 暴露的运行时指标；不参与数据面判定。
    func metrics() -> [String: Any] {
        lock.lock()
        let upstreams = dnsUpstreams
        let inSeq = inboundSeq
        lock.unlock()
        let outSeq = UInt64(writeback.stats().totalPackets)
        fakeNATLock.lock()
        let natCount = fakeNAT.count
        let flowNatCount = fakeFlowNAT.count
        fakeNATLock.unlock()
        return [
            "dnsUpstreams": upstreams,
            "fakeIPCount": fakeIPPool.count,
            "fakeNATCount": natCount,
            "fakeFlowNATCount": flowNatCount,
            "inboundPackets": inSeq,
            "outboundPackets": outSeq,
        ]
    }

    func buildSettings(takeover: TakeoverMode = .standard,
                       tunnelRemoteAddress: String = "127.0.0.1") -> NEPacketTunnelNetworkSettings {
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: tunnelRemoteAddress)
        let list = lock.withLock { engines }

        // 先把上游 DNS 登记并排除出隧道，再构造路由——顺序不能反：
        // 排除路由在下面一次性生成，之后追加不会生效。
        //
        // 为什么要排除：我们自己向上解析时，查询若又进了 utun 会被
        // interceptDNS 再抓一次，形成死循环（表现为「上游无响应」）。
        // 上游 DNS 优先级：
        //   1. 引擎配置里的（WG/TS 声明的，用户明确指定过）
        //   2. 系统原始 DNS（进程启动时快照的）
        //   3. 公共 DNS 作为最后手段
        //
        // 必须有确定的结果：上游为空就不能接管系统 DNS，否则整机断网。
        let (custom, mode) = lock.withLock { (customDNSUpstreams, dnsMode) }
        let declared = list.flatMap(\.dnsServers).filter { !$0.isEmpty }
        var upstream: [String]
        switch mode {
        case "custom":
            // 只用用户列表；空列表时退回系统，避免整机断网。
            upstream = custom
            if upstream.isEmpty { upstream = declared.isEmpty ? SystemDNS.snapshot() : declared }
        case "mixed":
            upstream = custom + declared
            if upstream.isEmpty { upstream = SystemDNS.snapshot() }
        default:
            upstream = declared
            if upstream.isEmpty { upstream = SystemDNS.snapshot() }
        }
        // 系统/混合模式补一个国内公共 DNS 作为备用；纯自定义模式不污染
        // 用户列表。
        if mode != "custom" && !upstream.contains("223.5.5.5") {
            upstream.append("223.5.5.5")
        }
        if upstream.isEmpty { upstream = ["223.5.5.5", "8.8.8.8"] }
        lock.lock()
        dnsUpstreams = upstream
        for ip in dnsUpstreams where IPPrefix.parseIP(ip) != nil
            && !extraExcludes.contains(ip + "/32") {
            extraExcludes.append(ip + "/32")
        }
        lock.unlock()
        // 引擎/配置变更后，已存在的 DnsProxy 必须同步上游，否则新配置
        // 只在下次冷启动才生效（DoT/DoH 与自定义 DNS 都受影响）。
        dnsProxy?.setUpstreams(upstream)

        var addrs = list.flatMap(\.addresses).filter { !$0.contains(":") }
        // DNS 地址必须作为**本机地址**挂在 utun 上，否则系统把它标成
        // Not Reachable，永远不会把查询投给这个 resolver。
        //
        // 之前担心的回环其实不成立：回程包的目的地址是应用自己的真实
        // 地址，不是 198.18.0.2。真正导致回环的是「只挂地址、却把假 IP
        // 段排除在 includedRoutes 之外」那种不一致——两处现在都对了。
        let dnsCIDR = FakeIPPool.dnsAddress + "/32"
        if !addrs.contains(dnsCIDR) { addrs.append(dnsCIDR) }
        if !addrs.isEmpty {
            let ipv4 = NEIPv4Settings(addresses: addrs.map { cidrHost($0) },
                                      subnetMasks: addrs.map { cidrMask($0) })
            var routes: [NEIPv4Route] = []
            if takeover.installsDefaultRoute {
                // 全接管。用 0/1 + 128/1 两条**更具体**的路由，而不是
                // 0.0.0.0/0：两条 /1 覆盖整个 IPv4 地址空间，按最长前缀
                // 必定胜出，不依赖系统如何处理重复的默认路由。
                //
                // macOS 允许物理网卡与 utun 各持一条 default（实测并存），
                // 但「隧道有 default」不等于「流量会进隧道」——下发 /0 时
                // 最终落到哪条依赖系统选路实现，本项目没有实测过。用 /1
                // 分割是确定行为，不引入这种不确定性。
                routes.append(NEIPv4Route(destinationAddress: "0.0.0.0",
                                          subnetMask: "128.0.0.0"))
                routes.append(NEIPv4Route(destinationAddress: "128.0.0.0",
                                          subnetMask: "128.0.0.0"))
            } else {
                // 非默认路由：只接管引擎声明的网段。直连真实 IP 的公网
                // 流量不进隧道，靠 DNS 假 IP 把域名流量拉进来。
                for engine in list {
                    for cidr in engine.routes where !cidr.contains(":") {
                        routes.append(NEIPv4Route(destinationAddress: cidrHost(cidr),
                                                  subnetMask: cidrMask(cidr)))
                    }
                }
            }
            // 假 IP 段必须整段进隧道：应用发往 198.18.x.x 的包要能被
            // 分类器接住，才能反查域名。DNS 地址 198.18.0.2 也在这段里，
            // 因此它的查询同样会进来——这正是我们要的。
            // 之前只把 DNS 地址挂成本机 /32 地址、没加这段路由，
            // 结果 DNS 回程写回 flow 后又被送回 utun，形成回环。
            // 两种模式都需要：全接管下它被 /1 覆盖，但显式写出来能避免
            // 将来改路由策略时把它漏掉。
            routes.append(NEIPv4Route(destinationAddress: "198.18.0.0",
                                      subnetMask: "255.255.0.0"))
            ipv4.includedRoutes = routes
            let declared = list.flatMap(\.excludeRoutes)
            var merged = declared + lock.withLock { extraExcludes }
            if takeover.installsDefaultRoute {
                // 全接管下如果漏掉任何一个必须直连的目标，NE 自己的出站
                // 会被自己的 utun 吸回去 → 整机断网。这里补上局域网与组播。
                // 局域网取**本机实际所在网段**，不能笼统排除私有段：
                // SDP 企业内网就在 10.240/12、172.30/16 里。
                var extra = Self.fullTakeoverExcludes
                if let lan = PhysicalPath.localSubnet() {
                    extra.append(lan)
                } else {
                    Diag.log("merged", "全接管：取不到本机局域网网段，局域网访问可能异常")
                }
                for cidr in extra where !merged.contains(cidr) {
                    merged.append(cidr)
                }
            }
            let excludes = merged.compactMap { cidr -> NEIPv4Route? in
                guard !cidr.contains(":"), let pfx = IPPrefix(cidr: cidr) else { return nil }
                // 回环地址永远不进 utun，把它作为 route 目的地会被 NE 判为非法：
                // "IPv4 routes are invalid: IPv4Route Destination address is loopback"，
                // 整份网络设置会被丢弃（隧道显示已连接但一个包都不走）。
                guard pfx.address != IPPrefix.parseIP("127.0.0.1") else { return nil }
                let bits = pfx.mask.byteSwapped
                let mask = "\((bits >> 24) & 255).\((bits >> 16) & 255).\((bits >> 8) & 255).\(bits & 255)"
                return NEIPv4Route(destinationAddress: cidrHost(cidr), subnetMask: mask)
            }
            if !excludes.isEmpty { ipv4.excludedRoutes = excludes }
            settings.ipv4Settings = ipv4
        }

        // IPv6：地址/前缀来自 CONNECT-IP 的 ADDRESS_ASSIGN，路由来自
        // ROUTE_ADVERTISEMENT（区间已在 C 层展开成 CIDR）。汇编逻辑放在
        // EngineProtocol.makeIPv6Settings，便于不启 VPN 单独自检。
        if let ipv6 = makeIPv6Settings(engines: list,
                                       extraExcludes: lock.withLock { extraExcludes }) {
            settings.ipv6Settings = ipv6
        }

        // 系统 DNS 指向我们自己的代理：只有查询经过这里，才能建立
        // 「域名 ↔ 假 IP」映射，域名规则才生效。
        //
        // 原来直接把配置里的 DNS（如 8.8.8.8）给系统用——那条路径下
        // 我们永远看不到查询，也就无法反查域名。
        let d = NEDNSSettings(servers: [FakeIPPool.dnsAddress])
        // 空字符串 = 默认域名，所有查询先走我们（Apple 文档 matchDomains:
        // "If matchDomains contains the empty string it becomes the
        // default domain"）。这是建立「域名 ↔ 假 IP」映射的前提。
        //
        // 安全性由两道闸保证，缺一不可：
        //   1. decideProxy —— 只有确定要走隧道的域名才分配假 IP；
        //      直连的域名返回真实地址，完全不进隧道（DIRECT 的回程由
        //      内核直接收发，我们改不到源地址，给假 IP 必然 RST）。
        //   2. 兜底为 DIRECT —— 规则没命中时放行，而不是塞给某个引擎。
        //
        // 早期版本缺这两道闸就接管全部 DNS，导致整机断网，教训记在此处。
        // **只有确认代理能工作才接管 DNS**。
        //
        // 上游为空时绝不接管：系统会把所有查询发到这个地址，而没人应答
        // → 整机解析失败、彻底断网。这是必须前置检查的条件，不是事后
        // 兜底（事后已经没有救回来的机会）。
        // 默认**不接管**：接管 DNS 需要整套数据面正确（假 IP 反查、
        // 地址还原、各引擎转发、回程 NAT），任何一环出错都会整机断网。
        // 该能力由一个显式开关控制，默认关闭，确认链路无误后再打开。
        // 没有全局接管时，至少把引擎自己的 MagicDNS zone 交给引擎解析：
        // 只影响 zone 内的名字，其余查询保持系统 DNS——这是「按域接管」，
        // 出错面远小于全局接管。
        let magicZones = list.flatMap(\.magicDNSZones).filter { !$0.isEmpty }
        let magicResolver = list.compactMap(\.magicDNSResolver).first
        if !Self.takeoverDNS {
            if let magicResolver, !magicZones.isEmpty {
                let d = NEDNSSettings(servers: [magicResolver])
                d.matchDomains = magicZones
                settings.dnsSettings = d
                Diag.log("dns", "MagicDNS 按域接管 \(magicZones.joined(separator: ",")) → \(magicResolver)")
            } else {
                Diag.log("dns", "DNS 接管未启用，使用引擎自带的 DNS 设置")
            }
        } else if dnsUpstreams.isEmpty {
            Diag.log("dns", "无上游 DNS，保持系统 DNS 不变（不接管）")
        } else {
            var domains = list.map(\.dnsMatchDomain).filter { !$0.isEmpty }
            domains.append("")
            d.matchDomains = domains
            settings.dnsSettings = d
        }

        let l3MTUs = list.filter { !$0.terminatesFlows }.map(\.mtu)
        let chosenMTU = l3MTUs.min() ?? (list.map(\.mtu).max() ?? 1280)
        settings.mtu = NSNumber(value: chosenMTU)
        return settings
    }

    /// 准备 DNS 代理。它不 bind 端口——DNS 包会随 utun 进入 pump()，
    /// 由那里识别目的地址后交给代理处理。
    func startDNS() {
        lock.lock()
        let upstreams = dnsUpstreams
        lock.unlock()
        guard !upstreams.isEmpty else {
            Diag.log("dns", "无上游 DNS，跳过代理")
            return
        }
        if dnsProxy == nil {
            let proxy = DnsProxy(pool: fakeIPPool, upstreams: upstreams)
            // 判定这个域名要不要走隧道。判 true 才给它分配假 IP。
            //
            // 直连的域名必须拿真实 IP：假 IP 只对「用户态重建连接」的
            // 出口可行，DIRECT 的回程由内核直接收发、我们改不到源地址，
            // 应用会因回包来源不符而 RST。
            proxy.decide = { [weak self] domain, port in
                guard let self else { return .pass }
                // skip-proxy 优先：它是显式的「永远直连」清单
                if self.isSkipped(domain) { return .pass }
                return self.decideDNS(domain: domain, port: port)
            }
            // 上游连续失败只记录健康事件，**不要在运行时偷偷关闭 DNS 接管**。
            // 那会改变用户的 DNS 隐私/分流策略，并让已缓存的 fake-IP 与
            // 新解析进入两种状态。真正的恢复靠上游冷却/半开探测；查询本身
            // 由 DnsProxy 超时后回 SERVFAIL。
            proxy.onCircuitBreak = { reason in
                Diag.log("dns", "上游连续失败：\(reason)（保持接管，不做自动回落）")
            }
            proxy.magicAnswer = { [weak self] query in
                self?.answerMagicDNS(query)
            }
            lock.lock()
            let strip = echStripPredicate
            let policy = dnsPolicy
            lock.unlock()
            proxy.setECHStripPredicate(strip)
            proxy.setPolicy(policy)
            lock.lock()
            let fbServers = dnsFallbackServers
            let fbFilter = dnsFallbackFilter
            let fbGeo = dnsGeoIPCheck
            lock.unlock()
            proxy.setFallback(servers: fbServers, filter: fbFilter,
                              geoipIsCN: fbGeo)
            dnsProxy = proxy
            Diag.log("dns", "DNS 代理就绪 @ \(FakeIPPool.dnsAddress):53 上游=\(upstreams.joined(separator: ","))")
            // 自检：立刻解析一个域名，确认「假IP ↔ 真实IP」双向映射建立，
            // 并且反查能拿回来。系统 DNS 未接管时，这是唯一能验证链路的路径。
            if let proxy = dnsProxy {
                let q = Self.buildQuery("bip.cscec5b.com.cn")
                _ = proxy.handle(query: q) { [weak self] resp in
                    guard let self, let resp else {
                        Diag.log("dns", "自检失败：无响应")
                        return
                    }
                    let ips = DnsMessage.parseAnswers(resp).map(\.ip)
                    Diag.log("dns", "自检解析 = \(ips.joined(separator: ","))")
                    guard let fake = ips.first else { return }
                    if let back = self.fakeIPPool.lookup(fakeIP: fake) {
                        Diag.log("dns", "自检反查 \(fake) → \(back.domain) 真实=\(back.realIPs.joined(separator: ","))")
                    } else {
                        Diag.log("dns", "自检反查 \(fake) 失败（表中无此地址）")
                    }
                }
            }
        }
    }

    func stopDNS() {
        dnsProxy = nil
    }

    /// 问所有引擎的 MagicDNS：谁认领这个 zone 谁回答。
    private func answerMagicDNS(_ query: Data) -> Data? {
        let list = lock.withLock { engines }
        for engine in list {
            guard !engine.magicDNSZones.isEmpty else { continue }
            if let answer = engine.resolveMagicDNS(query) {
                return answer
            }
        }
        return nil
    }

    /// 让每个支持探测的引擎测一次延迟。
    ///
    /// SDP 不参与——它是内部服务，且它自己就是「要不要走」的判定者，
    /// 测它的延迟没有调度意义。
    func probeLatencies() {
        let list = lock.withLock { engines }
        for engine in list {
            // SDP 跳过
            guard engine.name.lowercased() != "sdp" else { continue }
            // 终结型引擎（共享流式引擎）不在这里测：它的延迟是「每个上游
            // 各自拨一次」的耗时，由 StreamProxyEngine.probeAll 按策略名
            // 逐个上报；整引擎只有一个 probeLatency 回调，测出来没有意义。
            guard !engine.terminatesFlows else { continue }
            let healthy = engine.health()
            guard healthy != false else {
                Diag.log("latency", "\(engine.name) 状态不健康，跳过")
                continue
            }
            Diag.log("latency", "\(engine.name) 开始探测")
            engine.probeLatency { value in
                LatencyStore.shared.report(engine: engine.name, rtt: value)
                if let v = value {
                    Diag.log("latency", "\(engine.name) \(Int(v * 1000))ms")
                } else {
                    Diag.log("latency", "\(engine.name) 这次测不了")
                }
            }
        }
    }

    /// 回收过期的假 IP 映射。由诊断定时器周期性调用——
    /// 否则这张表只增不减，扩展长期运行会越占越多。
    func sweepFakeIPs() {
        sweepFakeFlows()
        let before = fakeIPPool.count
        fakeIPPool.evictExpired()
        let after = fakeIPPool.count
        if before != after {
            Diag.log("dns", "假 IP 表回收 \(before - after) 条，剩 \(after)")
        }
    }

    /// 上游 DNS 变更（界面可改）
    /// 路径变化时清空 DNS 上游冷却；由 MergedProvider 调用。
    func resetDNSUpstreamHealth() {
        lock.lock(); let proxy = dnsProxy; lock.unlock()
        proxy?.resetUpstreamHealth()
    }

    func setDNSFallbackPhysical(_ enabled: Bool) {
        lock.lock(); let proxy = dnsProxy; lock.unlock()
        proxy?.setFallbackPhysical(enabled, servers: SystemDNS.snapshot())
    }

    func setDNSTiming(deadline: TimeInterval?, cooldown: TimeInterval?) {
        lock.lock(); let proxy = dnsProxy; lock.unlock()
        proxy?.setTiming(deadline: deadline, cooldown: cooldown)
    }

    func setDNSMode(_ mode: String) {
        lock.lock(); dnsMode = mode; lock.unlock()
    }

    func setCustomDNSUpstreams(_ list: [String]) {
        lock.lock(); customDNSUpstreams = list; lock.unlock()
    }

    func setUpstreamDNS(_ list: [String]) {
        guard !list.isEmpty else { return }
        lock.lock(); dnsUpstreams = list; lock.unlock()
        dnsProxy?.setUpstreams(list)
    }

    /// 在 start 之前注入 pcap 写入点。
    func setPcapSink(_ sink: PcapSink?) {
        pcapSink = sink
    }

    /// 由 MergedProvider 在冷启动/热更新时下发 fallback DNS。
    func setDNSFallback(servers: [String], geoip: Bool, cidrs: [String],
                        domains: [String]) {
        var useGeoIP = geoip
        var geoCheck: ((String) -> Bool)?
        if geoip {
            if GeoIPStore.shared.hasCountryDB {
                geoCheck = { ip in
                    guard let v = IPPrefix.parseIP(ip) else { return true }
                    return GeoIPStore.shared.contains("CN", ip: v)
                }
            } else {
                useGeoIP = false
                Diag.log("dns", "fallback-filter.geoip 已配置但 GeoIP 库未加载，该规则关闭")
            }
        }
        let (filter, issues) = DNSFallbackFilter.make(
            geoip: useGeoIP, cidrs: cidrs, domains: domains)
        for issue in issues { Diag.log("dns", issue) }
        lock.lock()
        dnsFallbackServers = servers
        dnsFallbackFilter = filter
        dnsGeoIPCheck = geoCheck
        let proxy = dnsProxy
        lock.unlock()
        proxy?.setFallback(servers: servers, filter: filter, geoipIsCN: geoCheck)
        if !servers.isEmpty {
            Diag.log("dns", "fallback DNS " + servers.joined(separator: ",")
                     + (filter.geoip ? "（GEOIP 污染检测）" : "")
                     + (filter.cidrs.isEmpty ? "" : "（\(filter.cidrs.count) 个 CIDR）"))
        }
    }

    /// 由 MergedProvider 在冷启动/热更新时下发域名分流 DNS。
    func setDNSPolicy(_ lines: [String]) {
        let (parsed, issues) = DNSPolicy.parse(lines)
        for issue in issues { Diag.log("dns", issue) }
        lock.lock()
        dnsPolicy = parsed.isEmpty ? nil : parsed
        let proxy = dnsProxy
        lock.unlock()
        proxy?.setPolicy(parsed.isEmpty ? nil : parsed)
        if !parsed.isEmpty {
            Diag.log("dns", "域名分流策略 " + parsed.rules
                .map { "\($0.suffix)→\($0.servers.joined(separator: ","))" }
                .joined(separator: "；"))
        }
    }

    /// 由 MergedProvider 在 MITM 运行时创建/热更新后下发：解密名单内的域名
    /// 不再返回 HTTPS RR 的 ECHConfig（否则 ECH 会让 MITM 只能透传）。
    func setECHStripPredicate(_ predicate: ((String) -> Bool)?) {
        lock.lock()
        echStripPredicate = predicate
        let proxy = dnsProxy
        lock.unlock()
        proxy?.setECHStripPredicate(predicate)
    }

    /// 给一个引擎安装统一的出向 handler：地址还原 → fake NAT → 写回 flow。
    /// 冷启动和热更新新增引擎必须走同一份，否则热加的节点会漏掉还原。
    func installOutboundHandler(for engine: TunnelEngine) {
        let name = engine.name
        // 流键里用对象标识而不是引擎名：避免每包对 String 做哈希。
        let engineID = ObjectIdentifier(engine)
        let terminates = engine.terminatesFlows
        engine.onOutbound { [weak self] packet in
            guard let self = self else { return }
            let version = (packet.first ?? 0) >> 4
            var restored: Data
            if terminates {
                // 终结型引擎（StreamProxyEngine / hev）不经过源地址 NAT 也不经过 fake-IP 改写：
                // hev 直接用内核地址和假 IP 作为回程源/目的，零锁直通写回。
                restored = packet
            } else if version == 6 {
                // 引擎 → OS：把 NAT 过的目的地址还原成内核认得的隧道地址
                if let kernelSrc = self.kernelSource6(for: name) {
                    restored = SourceRewriter.rewriteIPv6(packet, destination: kernelSrc)
                        ?? packet
                } else {
                    restored = packet
                }
            } else {
                let flowSrc = self.flowKey(packet: packet, engineID: engineID, outbound: false)
                    .flatMap { self.flowKernelSource($0) }
                if let kernelSrc = flowSrc ?? self.kernelSource(for: name) {
                    // 预解析地址：每包 inet_pton 实测 56ns，热路径上省掉。
                    restored = SourceRewriter.rewrite(packet, destinationAddress: kernelSrc)
                        ?? packet
                } else {
                    restored = packet
                }
                // 假 IP 回程：源地址是真实 IP，但应用只认识它当初拿到的
                // 假 IP。不改回去，内核会认为这是个陌生来源并回 RST。
                // 假 IP 池是 IPv4-only，所以这段只在 v4 分支。
                if let src = IPPrefix.source(of: restored).map(IPPrefix.string) {
                    let flowFake = self.fakeFlowKey(restored, outbound: true)
                        .flatMap { self.fakeFlowLookup($0) }
                    if let fake = flowFake ?? self.fakeNATLookup(realIP: src),
                       let fixed = SourceRewriter.rewrite(restored, source: fake) {
                        restored = fixed
                    }
                }
            }
            let af: NSNumber = version == 6 ? 30 : 2
            // 交给合并器：同一批包只调一次 writePackets。序号复用它已经拿的锁，
            // 不再每包抢一次主锁；写回失败由 FlowWriteback 按引擎计数，
            // 周期诊断里打增量（失败是冷路径，不在热路径上做逐包日志）。
            self.pcapSink?.append(restored, outbound: true)
            let seq = self.writeback.enqueue(restored, af: af, engine: name)
            if UInt64(seq) <= Self.logSampleFirst || UInt64(seq) % Self.logSampleEvery == 0 {
                Diag.log("outbound", "#\(seq) \(name) \(packet.count)B -> flow")
            }
        }
    }

    /// 周期诊断：写回合并比与失败包数，只打印自上次以来的增量。
    ///
    /// 合并比（packets/calls）直接说明批量写回是否生效：等于 1 表示
    /// 每个包仍各写一次，>1 表示同一批被合并。
    func logWriteFailures() {
        let stats = writeback.stats()
        let packets = stats.totalPackets - reportedWritePackets
        let calls = stats.totalCalls - reportedWriteCalls
        let failed = stats.failedPackets - reportedWriteFailed
        reportedWritePackets = stats.totalPackets
        reportedWriteCalls = stats.totalCalls
        reportedWriteFailed = stats.failedPackets
        if packets > 0 {
            let ratio = calls == 0 ? 0 : Double(packets) / Double(calls)
            Diag.log("flow", "写回 \(packets) 包 / \(calls) 次调用（合并比 "
                    + String(format: "%.1f", ratio) + "）失败 \(failed) 包")
        }
        for (engine, total) in stats.failedByEngine {
            let seen = reportedWriteFailedByEngine[engine] ?? 0
            if total > seen {
                Diag.log("flow", "writePackets 被系统拒收 engine=\(engine) +\(total - seen)")
            }
            reportedWriteFailedByEngine[engine] = total
        }
    }

    /// 启动所有引擎并开始搬包。
    func start(configs: [String: [String: Any]], completion: @escaping (Error?) -> Void) {
        let list = lock.withLock { engines }
        guard !list.isEmpty else { completion(MergedError.noEngine); return }

        for engine in list {
            installOutboundHandler(for: engine)
        }

        let group = DispatchGroup()
        var firstError: Error?
        let errLock = NSLock()
        for engine in list {
            group.enter()
            engine.start(config: configs[engine.name] ?? [:]) { err in
                if let err = err {
                    errLock.lock()
                    if firstError == nil { firstError = err }
                    errLock.unlock()
                }
                group.leave()
            }
        }
        group.notify(queue: .global(qos: .userInitiated)) { [weak self] in
            guard let self = self else { completion(nil); return }
            if let err = firstError { completion(err); return }
            self.running = true
            self.pump()
            completion(nil)
        }
    }

    func stop() {
        running = false
        let list = lock.withLock { engines }
        for e in list { e.stop() }
    }

    /// 熔断：放弃 DNS 接管，恢复系统 DNS。
    ///
    /// 做法是清掉 dnsProxy 并把网络设置重新下发一次（不带 dnsSettings
    /// 的 matchDomains=[""]）。这样系统回到用引擎自带的 DNS，
    /// 域名规则失效但网络可用。
    private func breakDNS(reason: String) {
        lock.lock()
        let hadProxy = dnsProxy != nil
        dnsProxy = nil
        lock.unlock()
        guard hadProxy else { return }

        Diag.log("dns", "已停止 DNS 代理，正在恢复系统 DNS")
        // 重新下发网络设置：buildSettings 会因为 dnsUpstreams 存在而
        // 仍然接管，所以先把上游清空——它同时是「不接管」的判据。
        lock.lock()
        dnsUpstreams = []
        lock.unlock()
        onSettingsDirty?("DNS 熔断：\(reason)")
    }

    /// 请求重新下发网络设置（由 MergedProvider 注入）
    var onSettingsDirty: ((String) -> Void)?

    /// 域名是否命中 skip-proxy 列表。
    /// 列表项可以是精确域名、后缀（`.corp`）或 CIDR（对域名查询不适用）。
    private func isSkipped(_ domain: String) -> Bool {
        let host = domain.lowercased()
        lock.lock()
        let list = skipProxy
        lock.unlock()
        for entry in list {
            // 只按域名判断：CIDR 项留给数据面的路由排除处理
            if entry.contains("/") { continue }
            let e = entry.lowercased()
            if e.hasPrefix(".") {
                if host.hasSuffix(e) { return true }
            } else if host == e || host.hasSuffix("." + e) {
                return true
            }
        }
        return false
    }

    /// 不分配 fake-IP 的默认域名：NTP/STUN/门户探测/本地域。
    /// 它们返回真实 IP，应用按真实地址直连；不依赖隧道是否已建立。
    private static func isDefaultFakeIPBypass(_ domain: String) -> Bool {
        let host = domain.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: "."))
        if host == "localhost" || host.hasSuffix(".local") || host.hasSuffix(".lan")
            || host.hasSuffix(".home.arpa") || host.hasSuffix(".in-addr.arpa")
            || host.hasSuffix(".ip6.arpa") { return true }
        if host == "time.apple.com" || host == "time-ios.apple.com"
            || host == "time.mac.apple.com" || host == "time.nist.gov"
            || host == "time.cloudflare.com" || host.hasSuffix(".ntp.org") { return true }
        if host.hasPrefix("stun.") || host.contains(".stun.") { return true }
        if host == "captive.apple.com" || host == "connectivitycheck.gstatic.com"
            || host == "www.msftconnecttest.com" || host == "detectportal.firefox.com"
            || host == "connectivitycheck.android.com" { return true }
        return false
    }

    /// 规则判定：这个域名该不该走隧道。
    ///
    /// 用假 IP 段里一个「代表地址」当目的地址交给规则引擎——域名规则
    /// 只看 domain 字段，IP 规则不会命中 198.18.x.x（没有用户会这么配），
    /// 因此结果等价于「按域名判定」。
    private func decideDNS(domain: String, port: UInt16?) -> DnsProxy.Decision {
        // 这些域名必须拿真实 IP：它们在「隧道还没通」时就要工作，
        // 或者根本不该被用户态代理伪造（NTP/STUN/门户探测）。
        if lock.withLock({ outboundDomains.contains(domain.lowercased()) }) {
            Diag.log("dns", "判定 \(domain)：代理服务器域名 → 真实 IP")
            return .pass
        }
        if Self.isDefaultFakeIPBypass(domain) {
            Diag.log("dns", "判定 \(domain)：默认 fake-IP 过滤 → 直连")
            return .pass
        }
        guard let rules = lock.withLock({ ruleEngine }) else {
            Diag.log("dns", "判定 \(domain)：无规则引擎 → 直连")
            return .pass
        }
        // 用假 IP 段里的一个代表地址作为目的地址探测：域名规则只看
        // domain 字段，IP 规则不会命中 198.18.x.x（没有用户会这么配），
        // 因此结果等价于「纯按域名判定」。
        let probe = IPPrefix.parseIP(FakeIPPool.dnsAddress) ?? 0
        let ctx = MatchContext(destination: probe, port: port, domain: domain)

        // 与数据面完全相同的判定顺序：用户规则 → MATCH → 引擎路由。
        //
        // 少了 MATCH 这一段，配了 `DOMAIN,x.com,SDP` 之外的域名会一律
        // 判成直连，即使 MATCH 写的是某个代理——文件和实际行为不一致。
        // 这里只取判定结果，**不计数**：DNS 阶段还没有连接身份
        // （五元组尚未产生），真正的命中在数据面按连接记一次。
        // 两处都记会让同一条连接被算两次。
        let result = rules.outbound(for: ctx) ?? rules.finalOutbound
        Diag.log("dns", "判定 \(domain)：\(result?.displayName ?? "无命中")")
        switch result {
        case .tunnel, .stream:
            return .proxy
        case .reject:
            // 拦截：回 0.0.0.0，应用立刻连不上。
            // 给真实 IP 再在数据面拦是补救，连接已经建立起来了。
            return .reject
        case .direct:
            // 直连：返回真实地址，完全不进隧道。
            // 给假 IP 会因回程改不到源地址而 RST（DIRECT 的回程由内核
            // 直接收发，不经过我们）。
            return .pass
        case nil:
            // 规则与引擎路由都没有覆盖：同样按直连处理。
            return .pass
        }
    }

    /// 构造一个 A 查询报文（仅测试用）
    static func buildQuery(_ domain: String) -> Data {
        var d = Data([0x12,0x34, 0x01,0x00, 0x00,0x01, 0x00,0x00, 0x00,0x00, 0x00,0x00])
        for label in domain.split(separator: ".") {
            d.append(UInt8(label.count))
            d.append(contentsOf: Array(label.utf8))
        }
        d.append(0)
        d.append(contentsOf: [0x00,0x01, 0x00,0x01])
        return d
    }

    /// 取这条连接识别到的协议（首次遇到时用首包 payload 判断并缓存）。
    ///
    /// 协议特征只在连接首个带数据的包里出现，所以按五元组缓存：后续包直接
    /// 复用，同一条连接不会前面算 HTTPS、后面算 TCP。
    private func protocolHint(packet: Data, dst: UInt32) -> (proto: String?, host: String?) {
        guard let src = IPPrefix.source(of: packet),
              let srcPort = IPPrefix.sourcePort(of: packet),
              let dstPort = IPPrefix.destinationPort(of: packet),
              let proto = IPPrefix.ipProtocol(of: packet) else { return (nil, nil) }

        let key = RuleHitStore.ConnKey(
            src: IPPrefix.string(src),
            srcPort: srcPort,
            dst: IPPrefix.string(dst),
            dstPort: dstPort,
            proto: proto
        )

        if let cached = ProtocolSniffer.shared.cached(key) {
            return (cached, ProtocolSniffer.shared.cachedHost(key) ?? nil)
        }
        let name = ProtocolSniffer.shared.identify(
            key: key,
            payload: IPPrefix.payload(of: packet) ?? Data(),
            isTCP: proto == 6,
            isSYN: IPPrefix.isSYNOnly(of: packet)
        )
        return (name, ProtocolSniffer.shared.cachedHost(key) ?? nil)
    }

    private func flowKey4(_ packet: Data, dst: UInt32) -> RuleHitStore.ConnKey? {
        guard let src = IPPrefix.source(of: packet),
              let srcPort = IPPrefix.sourcePort(of: packet),
              let dstPort = IPPrefix.destinationPort(of: packet),
              let proto = IPPrefix.ipProtocol(of: packet) else { return nil }
        return RuleHitStore.ConnKey(src: IPPrefix.string(src), srcPort: srcPort,
                                    dst: IPPrefix.string(dst), dstPort: dstPort, proto: proto)
    }

    private func flowKey6(_ packet: Data) -> RuleHitStore.ConnKey? {
        guard let src = IPv6Prefix.source(of: packet),
              let dst = IPv6Prefix.destination(of: packet),
              let dstPort = IPv6Prefix.destinationPort(of: packet),
              let proto = IPv6Prefix.ipProtocol(of: packet),
              packet.count >= 44 else { return nil }
        let srcPort = (UInt16(packet[40]) << 8) | UInt16(packet[41])
        return RuleHitStore.ConnKey(src: IPv6Prefix.string(src), srcPort: srcPort,
                                    dst: IPv6Prefix.string(dst), dstPort: dstPort, proto: proto)
    }

    private func pinnedOutbound(_ key: RuleHitStore.ConnKey) -> Outbound? {
        pinnedLock.lock(); defer { pinnedLock.unlock() }
        guard let flow = pinnedFlows[key] else { return nil }
        if flow.expires < Date() { pinnedFlows.removeValue(forKey: key); return nil }
        return flow.outbound
    }

    private func rememberFlow(_ key: RuleHitStore.ConnKey, _ outbound: Outbound) {
        pinnedLock.lock(); defer { pinnedLock.unlock() }
        if pinnedFlows[key] == nil {
            pinnedFlows[key] = (outbound, Date().addingTimeInterval(300))
        }
        if pinnedFlows.count > 20_000 {
            let now = Date(); pinnedFlows = pinnedFlows.filter { $0.value.expires > now }
        }
    }

    private func closeFlow(_ key: RuleHitStore.ConnKey) {
        pinnedLock.lock(); pinnedFlows.removeValue(forKey: key); pinnedLock.unlock()
    }

    /// 按连接记一次规则命中。
    ///
    /// 五元组 = 源 IP + 源端口 + 目的 IP + 目的端口 + 协议。同一连接的后续
    /// 包反复调用不会重复计数；连接结束（FIN/RST）后摘表，之后同源端口
    /// 再出现就是新连接，会重新计一次。
    ///
    /// 源端口是关键：同一目标发起新请求时系统会分配新的源端口，因此
    /// 「同一链接发起新请求」自然表现为新的一条记录。
    private func noteRuleConnection(packet: Data, dst: UInt32, rule: String) {
        guard let src = IPPrefix.source(of: packet),
              let srcPort = IPPrefix.sourcePort(of: packet),
              let dstPort = IPPrefix.destinationPort(of: packet),
              let proto = IPPrefix.ipProtocol(of: packet) else { return }

        let key = RuleHitStore.ConnKey(
            src: IPPrefix.string(src),
            srcPort: srcPort,
            dst: IPPrefix.string(dst),
            dstPort: dstPort,
            proto: proto
        )

        RuleHitStore.shared.noteConnection(key, rule: rule)

        // TCP 的 FIN/RST 表示连接结束：立刻摘表，让下一次同端口复用
        // 能算作新连接。
        if IPPrefix.isConnectionEnd(of: packet) {
            RuleHitStore.shared.closeConnection(key)
        }
    }

    /// 若这个包是发往我们 DNS 地址的查询，就地处理并返回 true。
    ///
    /// 注意扩展**不能**自己 bind 53：沙箱进程绑特权端口会 EACCES。
    /// 正确路径是把 utun 上的 DNS 包接住、解析、再把响应包写回 flow——
    /// 对应用来说与真实 DNS 服务器无异。
    private func interceptDNS(_ packet: Data, dst: UInt32) -> Bool {
        // 凡是发往 DNS 地址的包，**一律**在这里处理掉，绝不返回 false
        // 让它们继续流转。
        //
        // 原因：198.18.0.2 在 includedRoutes 里，任何被放行后走 DIRECT
        // 的包都会被写回 flow、又被内核送回 utun，形成无限循环（CPU
        // 打满、隧道卡死）。TCP DNS、非 53 端口、畸形包都属此列——
        // 它们不该有第二种归宿，直接丢弃最安全（应用会自己重试）。
        guard dst == dnsAddrU32 else { return false }

        guard packet.count > 28, packet[9] == 17 else { return true }

        let ihl = Int(packet[0] & 0x0F) * 4
        guard packet.count > ihl + 8 else { return true }
        let dstPort = (UInt16(packet[ihl + 2]) << 8) | UInt16(packet[ihl + 3])
        guard dstPort == 53 else { return true }

        let payload = packet[(ihl + 8)...]
        guard !payload.isEmpty else { return true }

        guard let proxy = lock.withLock({ dnsProxy }) else {
            // 没有代理时不能静默丢包：回 SERVFAIL，应用可以立即重试，
            // 而不是等十几秒超时。DNS 接管状态由显式配置控制，不在这里改。
            if let body = DnsMessage.servfail(query: Data(payload)),
               let reply = Self.buildUDPReply(query: packet, payload: body) {
                flow.writePackets([reply], withProtocols: [NSNumber(value: AF_INET)])
            }
            return true
        }

        // 异步解析；别的包继续转发，不阻塞数据面
        proxy.handle(query: Data(payload)) { [weak self] response in
            guard let self, self.running else { return }
            // 上游失败时必须回一个 SERVFAIL，不能什么都不发：
            // 应用会一直等自己那套超时（十几秒），期间所有连接卡住不动。
            let body = response ?? DnsMessage.servfail(query: Data(payload))
            guard let body else { return }
            if let reply = Self.buildUDPReply(query: packet, payload: body) {
                self.flow.writePackets([reply], withProtocols: [NSNumber(value: AF_INET)])
            }
        }
        return true
    }

    /// 把 DNS 响应包成一个回程 UDP 包（交换源/目的地址与端口）。
    private static func buildUDPReply(query: Data, payload: Data) -> Data? {
        guard query.count >= 28, query[9] == 17 else { return nil }
        let ihl = Int(query[0] & 0x0F) * 4
        guard query.count >= ihl + 8 else { return nil }

        let srcIP = Array(query[12..<16])       // 原源地址 → 新目的地址
        let dstIP = Array(query[16..<20])       // 原目的地址 → 新源地址
        let srcPort = Array(query[ihl..<(ihl + 2)])
        let dstPort = Array(query[(ihl + 2)..<(ihl + 4)])

        let udpLen = 8 + payload.count
        let totalLen = 20 + udpLen

        var out = [UInt8]()
        out.reserveCapacity(totalLen)
        out.append(0x45)                        // IPv4, IHL=5
        out.append(0x00)
        out.append(contentsOf: [UInt8(totalLen >> 8), UInt8(totalLen & 0xFF)])
        out.append(contentsOf: [0x00, 0x00])    // ID
        out.append(0x00)                        // flags
        out.append(0x00)
        out.append(64)                          // TTL
        out.append(17)                          // UDP
        out.append(contentsOf: [0x00, 0x00])    // checksum 占位
        out.append(contentsOf: dstIP)           // 源 = 原目的（我们的 DNS 地址）
        out.append(contentsOf: srcIP)           // 目的 = 原源
        // UDP 头
        out.append(contentsOf: dstPort)
        out.append(contentsOf: srcPort)
        out.append(contentsOf: [UInt8(udpLen >> 8), UInt8(udpLen & 0xFF)])
        out.append(contentsOf: [0x00, 0x00])    // UDP checksum = 0（v4 允许）
        out.append(contentsOf: payload)

        // IP 头校验和
        var sum: UInt32 = 0
        for i in stride(from: 0, to: 20, by: 2) {
            sum += UInt32(out[i]) << 8 | UInt32(out[i + 1])
        }
        while sum >> 16 != 0 { sum = (sum & 0xFFFF) + (sum >> 16) }
        let cksum = UInt16(~sum & 0xFFFF)
        out[10] = UInt8(cksum >> 8)
        out[11] = UInt8(cksum & 0xFF)
        return Data(out)
    }

    /// 控制消息路由：约定首行是 `wg:` / `ts:` / `sdp:` 前缀
    func handleMessage(_ data: Data, completion: @escaping (Data?) -> Void) {
        // 临时测试入口：`dns:<域名>` 主动走一次解析，返回分配的假 IP。
        // 用于在系统 DNS 未接管的情况下验证假 IP 链路。
        if let text = String(data: data, encoding: .utf8), text.hasPrefix("dns:") {
            let domain = String(text.dropFirst(4)).trimmingCharacters(in: .whitespaces)
            guard !domain.isEmpty, let proxy = lock.withLock({ dnsProxy }) else {
                completion("no-proxy".data(using: .utf8)); return
            }
            let q = Self.buildQuery(domain)
            _ = proxy.handle(query: q) { resp in
                guard let resp else { completion(nil); return }
                let answers = DnsMessage.parseAnswers(resp)
                let text = answers.map(\.ip).joined(separator: ",")
                completion(text.data(using: .utf8))
            }
            return
        }
        let list = lock.withLock { engines }
        // 延迟探测/读取：App 的「测速」按钮用。必须放在引擎前缀分发之前，
        // 否则会被当成发给某个引擎的普通命令。
        if let text = String(data: data, encoding: .utf8),
           text == "probe" || text == "latency" {
            guard let stream = list.compactMap({ $0 as? StreamProxyEngine }).first else {
                completion(nil); return
            }
            if text == "probe" {
                stream.probeAll { completion(stream.latencyJSON().data(using: .utf8)) }
            } else {
                completion(stream.latencyJSON().data(using: .utf8))
            }
            return
        }
        // 规则命中计数：查询与重置。放在引擎前缀分发之前——它不属于任何
        // 引擎，是全局统计。
        if let text = String(data: data, encoding: .utf8) {
            if text == "rule-hits" {
                completion(RuleHitStore.shared.json().data(using: .utf8))
                return
            }
            if text == "rule-hits-reset" {
                RuleHitStore.shared.reset()
                Diag.log("rule", "规则匹配计数已重置")
                completion("{}".data(using: .utf8))
                return
            }
        }
        // 命令前缀是「引擎名:」。节点名大小写在配置里可被用户改（Tailscale /
        // tailscale），这里按不区分大小写匹配，否则命令会被静默丢弃——
        // 表现就是点了「登录授权」扩展完全没反应。
        guard let text = String(data: data, encoding: .utf8),
              let target = list.first(where: {
                  text.lowercased().hasPrefix($0.name.lowercased() + ":")
              }),
              let colon = text.firstIndex(of: ":") else {
            // 没有「引擎名:」前缀时广播给所有引擎，取第一个非空回复。
            // 节点名由用户随便改，调用方不一定知道当前引擎叫什么。
            var reply: Data?
            for e in list {
                e.handleMessage(data) { r in
                    if reply == nil, let r { reply = r }
                }
            }
            completion(reply)
            return
        }
        let body = String(text[text.index(after: colon)...])
        target.handleMessage(Data(body.utf8), completion: completion)
    }

    // MARK: - 搬运

    /// 每个包最多记一条采样日志（每 N 个包），避免热路径上频繁写盘。
    ///
    /// 原来 `engine?.name != "sdp"` 会让**所有 WG/TS 的包**逐条落盘：
    /// 每条都要新建 ISO8601 格式化器、开/关一次文件句柄，大流量下这块
    /// 开销比转发本身还高。诊断改用「首次若干条 + 千分之一采样」。
    /// DNS 接管开关。默认关闭。
    ///
    /// 打开后系统全部 DNS 查询都会经过本进程（matchDomains 含空字符串），
    /// 我们据此建立「域名 ↔ 假 IP」映射，域名规则才能生效。但这条链路
    /// 上任何一环出错（上游不可达、假 IP 还原失败、回程 NAT 缺失）都会
    /// 让整机解析失败。因此它不是默认行为，而是需要显式启用的能力。
    static let takeoverDNS = true

    private static let logSampleFirst: UInt64 = 12
    private static let logSampleEvery: UInt64 = 2000

    private func shouldLogPacket(_ seq: UInt64) -> Bool {
        seq <= Self.logSampleFirst || seq % Self.logSampleEvery == 0
    }

    private func pump() {
        guard running else { return }
        flow.readPackets { [weak self] packets, _ in
            guard let self = self, self.running else { return }
            if !packets.isEmpty {
                self.counters.async(flags: .barrier) {
                    self.inboundCount += UInt64(packets.count)
                }
            }
            // 路由表与兜底引擎在两类回调之外只整体替换，这里取一次引用，
            // 整批包共用——原来每个包都要加锁并复制一次数组。
            let table = self.lock.withLock { self.table }
            let table6 = self.lock.withLock { self.table6 }
            let rules = self.lock.withLock { self.ruleEngine }
            let defaultOut = self.lock.withLock { self.defaultOutbound }
            let directEngine = self.lock.withLock { self.directEngine }
            // 同引擎批量投递：一次 readPackets 回调里的包按引擎攒起来，
            // 回调结束前每个引擎投一次，把逐包跨语言调用摊薄。只有 L3 透传
            // 引擎支持（WG 的内存 TUN 一次 cgo 送多包）；流式引擎按连接处理，
            // 必须逐包，domain/policy/rule 也只在逐包路径上有意义。
            // 回程 NAT 的映射也攒到批次末尾一次加锁提交：原先每个包都要拿
            // flowSourceLock / 主锁。这里把「投递」也推迟到批次末尾（见下面
            // deliverTo 的 flush），所以提交发生在任何包交给引擎之前，
            // 不存在「先投递、后登记」的可见性空窗。
            var pendingFlowOps: [FlowOp] = []
            var pendingKernelSources: [(String, UInt32)] = []
            var pendingKernelSources6: [(String, String)] = []
            var batchEngines: [TunnelEngine] = []
            var batchPackets: [[Data]] = []
            var batchIndex: [ObjectIdentifier: Int] = [:]
            func deliverTo(_ engine: TunnelEngine, _ packet: Data,
                           domain: String?, policy: String?,
                           rule: String?, realIP: String?) {
                guard engine.supportsBatchedDeliver else {
                    engine.deliver(packet, domain: domain, policy: policy,
                                   rule: rule, realIP: realIP)
                    return
                }
                let id = ObjectIdentifier(engine)
                if let idx = batchIndex[id] {
                    batchPackets[idx].append(packet)
                } else {
                    batchIndex[id] = batchEngines.count
                    batchEngines.append(engine)
                    batchPackets.append([packet])
                }
            }
            // 序号在本地累加，整批只写回一次锁：
            // 原来每包一次 lock/unlock，小包高 PPS 时是很实在的开销。
            var seq = self.inboundSeq
            for packet in packets {
                self.pcapSink?.append(packet, outbound: false)
                // ── IPv6 ───────────────────────────────────────────────
                // IPv6 不参与域名/假 IP（那套是 IPv4-only），但 IP-CIDR6 /
                // PROTOCOL 这类与地址族无关的规则照常匹配；分流顺序与
                // IPv4 的「规则 → 引擎路由 → FINAL」一致。
                if (packet.first ?? 0) >> 4 == 6 {
                    guard let dst6 = IPv6Prefix.destination(of: packet) else { continue }
                    seq &+= 1
                    let outbound6: Outbound?
                    let connKey6 = self.flowKey6(packet)
                    if let connKey6, let pinned = self.pinnedOutbound(connKey6) {
                        outbound6 = pinned
                    } else {
                    // IPv6 也走用户规则：IP-CIDR6 / PROTOCOL 这类与地址族
                    // 无关的规则必须能命中，否则它们等于永远不生效。
                    //
                    // 域名类规则在这里不可能命中——IPv6 没有假 IP 反查，
                    // ctx.domain 始终为 nil。
                    let ctx6 = MatchContext(
                        destination: 0,
                        destination6: dst6,
                        port: IPv6Prefix.destinationPort(of: packet),
                        domain: nil,
                        ipProtocol: IPv6Prefix.ipProtocol(of: packet),
                        source6: IPv6Prefix.source(of: packet),
                        inType: "TUN"
                    )
                    if let matched = rules?.matchedRule(for: ctx6), let engine = rules {
                        outbound6 = engine.outbound(for: matched)
                    } else if let engine = table6?.match(dst6)?.engine {
                        outbound6 = .tunnel(engine)
                    } else if let final = rules?.finalOutbound {
                        outbound6 = final
                    } else if let d = defaultOut {
                        outbound6 = d
                    } else {
                        outbound6 = .direct
                    }
                    }
                    if let connKey6, let outbound6 { self.rememberFlow(connKey6, outbound6) }
                    if self.shouldLogPacket(seq) {
                        let src = IPv6Prefix.source(of: packet).map(IPv6Prefix.string) ?? "?"
                        Diag.log("pump", "#\(seq) \(src) -> "
                            + "\(IPv6Prefix.string(dst6)) \(packet.count)B -> "
                            + "\(outbound6?.displayName ?? "无出站,丢弃")")
                    }
                    guard let outbound6 else { continue }
                    // 与 IPv4 同一条策略：代理域的 QUIC（UDP 443）回 ICMPv6
                    // unreachable，让客户端立刻回退 TCP，别等 QUIC 超时。
                    if case .stream = outbound6,
                       IPv6Prefix.ipProtocol(of: packet) == 17,
                       IPv6Prefix.destinationPort(of: packet) == 443 {
                        if let reply = RejectResponder.response(for: packet) {
                            self.writeToFlow(reply)
                        }
                        Diag.log("quic", "阻断代理域 QUICv6 "
                                 + "\(IPv6Prefix.string(dst6)):443")
                        continue
                    }
                    switch outbound6 {
                    case .reject:
                        // IPv4/IPv6 都回 RST / ICMP，客户端立刻断开，
                        // 不会一直重试到自己的超时。
                        if let reply = RejectResponder.response(for: packet) {
                            self.writeToFlow(reply)
                        }
                    case .direct:
                        // 与 IPv4 同理：写回 flow 不是出口。IPv6 直连交给
                        // 共享流式引擎终结后再从物理网卡拨号（DirectEgress）。
                        guard let directEngine else {
                            Diag.log("direct", "无直连出口，丢弃 #\(seq) -> "
                                     + IPv6Prefix.string(dst6))
                            continue
                        }
                        directEngine.deliver(packet, domain: nil,
                                             policy: StreamProxyEngine.directPolicy)
                    case .tunnel(let engine), .stream(let engine, _):
                        let policyName = outbound6.policyName
                        if let tunnelAddr = engine.tunnelSourceAddress6 {
                            if let kernelSrc = IPv6Prefix.source(of: packet)
                                .map(IPv6Prefix.string) {
                                pendingKernelSources6.append((engine.name, kernelSrc))
                            }
                            if let fixed = SourceRewriter.rewriteIPv6(packet,
                                                                      source: tunnelAddr) {
                                deliverTo(engine, fixed, domain: nil, policy: policyName,
                                          rule: nil, realIP: nil)
                            } else {
                                deliverTo(engine, packet, domain: nil, policy: policyName,
                                          rule: nil, realIP: nil)
                            }
                        } else {
                            deliverTo(engine, packet, domain: nil, policy: policyName,
                                      rule: nil, realIP: nil)
                        }
                    }
                    continue
                }
                guard let dst = IPPrefix.destination(of: packet) else { continue }
                seq &+= 1

                // DNS 查询拦截。系统 DNS 指向 198.18.0.2，发往它的包会
                // 随 utun 进到这里。必须在规则之前处理：这些包不该被
                // 当成普通流量分给某个引擎（会绕一圈回到自己）。
                if self.interceptDNS(packet, dst: dst) { continue }

                // 出站解析顺序：用户规则 → 引擎自带路由 → 默认出站。
                // 规则优先，这样「IP-CIDR,...,DIRECT」能盖过某条隧道
                // 自带的同名网段（例如 WG 声明了 10.0.0.0/24，用户仍可
                // 把其中一段改成直连）。
                let connKey = self.flowKey4(packet, dst: dst)
                let outbound: Outbound?
                var matchedRuleSource: String?
                var hit: (domain: String, realIPs: [String])?
                var domain: String?
                // 假 IP 反查必须在 pinned 分支之外做：连接钉住的是出站，
                // 但每个包仍然需要把假 IP 还原成真实 IP，否则流式引擎会
                // 收到 198.18.x.x，请求记录也显示假地址。
                hit = self.fakeIPPool.lookup(fakeIP: IPPrefix.string(dst))
                domain = hit?.domain
                // 规则匹配和流式交接都要真实 IP；钉住的流也不能省——
                // 引擎的 SOCKS/DIRECT 分支仍靠它决定实际拨号地址。
                let realIPString = hit?.realIPs.first
                let realIP = realIPString.flatMap { IPPrefix.parseIP($0) }
                if let connKey, let pinned = self.pinnedOutbound(connKey) {
                    outbound = pinned
                } else {
                    let sniff = self.protocolHint(packet: packet, dst: dst)
                    // 没有 fake-IP 的直连 IP 也尽量用 TLS SNI / HTTP Host 恢复域名，
                    // 这样 DOMAIN 规则对“应用自带 DNS / 直接 IP”仍然生效。
                    domain = hit?.domain ?? sniff.host
                    let ctx = MatchContext(
                        destination: dst,
                        port: IPPrefix.destinationPort(of: packet),
                        domain: domain,
                        ipProtocol: IPPrefix.ipProtocol(of: packet),
                        source: IPPrefix.source(of: packet) ?? 0,
                        inType: "TUN",
                        sniffedProtocol: sniff.proto,
                        realIP: realIP
                    )
                    let matched = rules?.matchedRule(for: ctx)
                    if let matched, let engine = rules {
                        outbound = engine.outbound(for: matched)
                        matchedRuleSource = matched.source
                    } else if let finalSource = rules?.finalRuleSource,
                              let final = rules?.finalOutbound {
                        outbound = final
                        matchedRuleSource = finalSource
                    } else if let engine = table?.match(dst)?.engine {
                        outbound = .tunnel(engine)
                    } else if let d = defaultOut {
                        outbound = d
                    } else {
                        if !self.warnedMissingFinal {
                            self.warnedMissingFinal = true
                            Diag.log("rule", "警告：规则中没有 FINAL，未命中的流量一律直连。"
                                    + "请在「规则」页设置「其余流量」的出栈策略。")
                        }
                        outbound = .direct
                    }
                }
                if let connKey, let outbound { self.rememberFlow(connKey, outbound) }

                if self.shouldLogPacket(seq) {
                    let src = IPPrefix.source(of: packet).map(IPPrefix.string) ?? "?"
                    Diag.log("pump", "#\(seq) \(src) -> \(IPPrefix.string(dst)) \(packet.count)B -> \(outbound?.displayName ?? "无出站,丢弃") 域名=\(hit?.domain ?? "-")")
                }

                guard let outbound else { continue }

                // 假 IP 的还原只属于三层隧道：它们要拿真实目的地址去选路。
                // 流式/DIRECT 出口**故意保留假 IP**，让 hev 的 SOCKS 交接能
                // 按假地址 1:1 反查域名和真实 IP；回程由 hev 直接以假 IP
                // 作为源地址，不再需要 realIP→fakeIP 的反向表。
                // REJECT 也用原包（假地址）构造 RST/ICMP，客户端才认。
                var outgoing = packet
                if case .tunnel = outbound, let hit {
                    guard let firstReal = hit.realIPs.first,
                          let restored = SourceRewriter.rewrite(packet, destination: firstReal) else {
                        // DNS 响应还没解析完（或该域名上游无 A 记录）就来
                        // 了连接：没有真实地址可用。丢弃比死循环好。
                        Diag.log("fake", "假IP \(IPPrefix.string(dst)) 无真实地址，丢弃（域名=\(hit.domain)）")
                        continue
                    }
                    outgoing = restored
                    // 记住「真实IP → 假IP」，回程把源地址改回去。
                    guard self.noteFakeNAT(realIPs: hit.realIPs, fakeIP: IPPrefix.string(dst)) else {
                        // 表满：明确拒绝新连接，不破坏已有连接的回程映射。
                        continue
                    }
                    // 同一真实 IP 可能被多个域名共享，单靠 realIP→fakeIP
                    // 的首次映射不足以区分连接。这里按「客户端 + 真实服务端」
                    // 登记回程键：回程包（源为真实 IP）能算出同一个键。
                    if let flowKey = self.fakeFlowKey(outgoing, outbound: false) {
                        self.noteFakeFlow(flowKey, fakeIP: IPPrefix.string(dst))
                    }
                }

                // 记规则命中：L3 用还原后的真实地址；流式/DIRECT 保留假地址
                // （域名/真实 IP 由引擎的 hint 携带，不依赖这个 key）。
                if let ruleSource = matchedRuleSource {
                    self.noteRuleConnection(
                        packet: outgoing,
                        dst: IPPrefix.destination(of: outgoing) ?? dst,
                        rule: ruleSource)
                }

                // 代理域的 QUIC（UDP 443）直接回 ICMP unreachable。
                //
                // 浏览器拿到 A/AAAA + alt-svc 后会先试 HTTP/3；QUIC 走 UDP，
                // 经代理的 UDP 转发一旦慢/不可用，页面就要等 QUIC 超时才
                // 回退 TCP，表现就是预览图、元素卡几秒。Surge 默认 block
                // QUIC，让客户端立刻走 TCP。这里对 stream 出口做同样的事；
                // DIRECT 的 QUIC 不受影响。
                if case .stream = outbound,
                   IPPrefix.ipProtocol(of: outgoing) == 17,
                   IPPrefix.destinationPort(of: outgoing) == 443 {
                    if let reply = RejectResponder.response(for: outgoing) {
                        self.writeToFlow(reply)
                    }
                    Diag.log("quic", "阻断代理域 QUIC \(IPPrefix.string(dst)):443")
                    continue
                }

                // DIRECT / REJECT 不走引擎：它们直接决定这个包的归宿。
                switch outbound {
                case .reject:
                    // 回 RST / ICMP 而不是静默丢弃。
                    //
                    // 只丢包时客户端会一直重试到自己超时（十几秒），
                    // 界面卡着不动、用户以为死机。明确的拒绝能立刻断开，
                    // 与「目标不可达」的行为一致。
                    if let reply = RejectResponder.response(for: outgoing) {
                        self.writeToFlow(reply)
                    }
                    continue
                case .direct:
                    // DIRECT = 终结连接后从物理网卡拨号。
                    //
                    // 不能写回 flow：写回的是「隧道入站包」，内核不转发；
                    // 而且目的地址在 includedRoutes 里，选路只会再回到 utun。
                    // 交给引擎后，hev 会重建 TCP/UDP 流，DirectEgress 用
                    // requiredInterface 绑物理网卡拨出去。
                    guard let directEngine else {
                        Diag.log("direct", "无直连出口，丢弃 #\(seq) -> \(IPPrefix.string(dst))")
                        continue
                    }
                    directEngine.deliver(outgoing, domain: domain,
                                         policy: StreamProxyEngine.directPolicy,
                                         rule: matchedRuleSource,
                                         realIP: realIPString)
                    continue
                case .tunnel(let engine), .stream(let engine, _):
                    // 三层隧道（WG）做双向地址转换，详见 SourceRewriter 的说明：
                    //   OS → 引擎：源 198.19.0.1 → 10.0.0.3（对端才认）
                    //   引擎 → OS：目的 10.0.0.3 → 198.19.0.1（内核才认，否则回 RST）
                    // 终结型引擎（SDP/TS/流式代理）不改，它们在用户态重建连接，
                    // 源地址不参与对端回包决策。
                    //
                    // policy 随包一起下发：流式代理引擎内部承载着很多上游配置，
                    // 需要知道这一条连接该用哪个。
                    let policyName = outbound.policyName
                    let tunnelAddrText = engine.tunnelSourceAddress
                    let tunnelAddrV4 = engine.tunnelSourceV4
                    if tunnelAddrV4 != nil || tunnelAddrText != nil {
                        if let kernelSrc = IPPrefix.source(of: packet) {
                            pendingKernelSources.append((engine.name, kernelSrc))
                            if let key = flowKey(packet: outgoing,
                                                 engineID: ObjectIdentifier(engine),
                                                 outbound: true) {
                                if IPPrefix.isConnectionEnd(of: packet) {
                                    pendingFlowOps.append(.remove(key))
                                } else {
                                    pendingFlowOps.append(.set(key, kernelSrc))
                                }
                            }
                        }
                        let rewritten: Data?
                        if let v4 = tunnelAddrV4 {
                            rewritten = SourceRewriter.rewrite(outgoing, sourceAddress: v4)
                        } else if let text = tunnelAddrText {
                            rewritten = SourceRewriter.rewrite(outgoing, source: text)
                        } else {
                            rewritten = nil
                        }
                        if let fixed = rewritten {
                            deliverTo(engine, fixed, domain: domain, policy: policyName,
                                      rule: matchedRuleSource, realIP: realIPString)
                        } else {
                            deliverTo(engine, outgoing, domain: domain, policy: policyName,
                                      rule: matchedRuleSource, realIP: realIPString)
                        }
                    } else {
                        deliverTo(engine, outgoing, domain: domain, policy: policyName,
                                  rule: matchedRuleSource, realIP: realIPString)
                    }
                }
            }
            if !pendingKernelSources.isEmpty {
                self.lock.lock()
                for (name, src) in pendingKernelSources { kernelSources[name] = src }
                self.lock.unlock()
            }
            if !pendingKernelSources6.isEmpty {
                self.lock.lock()
                for (name, src) in pendingKernelSources6 { kernelSources6[name] = src }
                self.lock.unlock()
            }
            if !pendingFlowOps.isEmpty {
                flowSourceLock.lock()
                for op in pendingFlowOps {
                    switch op {
                    case .set(let key, let src): flowKernelSources[key] = src
                    case .remove(let key): flowKernelSources.removeValue(forKey: key)
                    }
                }
                flowSourceLock.unlock()
            }
            for idx in batchEngines.indices where !batchPackets[idx].isEmpty {
                batchEngines[idx].deliverBatch(batchPackets[idx])
            }
            self.lock.lock()
            if seq > self.inboundSeq { self.inboundSeq = seq }
            self.lock.unlock()
            self.pump()
        }
    }

    /// 把一个包原样写回 packetFlow。
    ///
    /// 只用于 REJECT 的回应（RST/ICMP）：那本来就是「从隧道回到应用」的包。
    /// DIRECT 不能走这里——写回的包内核不会转发（见 setDirectEngine）。
    // MARK: - 假 IP 回程 NAT

    /// 真实IP → 假IP 的反向映射。
    ///
    /// 去程把假 IP 换成真实 IP 才能连出去，回程就必须再换回来：
    /// 应用只认识它 DNS 拿到的那个假地址。表按真实 IP 索引，
    /// 因为回程包里只有真实 IP。
    ///
    /// **用独立锁**：这张表在热路径上（每个假 IP 包的去程与回程都要访问），
    /// 与主锁共用会让它与路由表、引擎列表的更新互相阻塞。
    private var fakeNAT: [String: String] = [:]
    private struct FlowNAT {
        let fakeIP: String
        var lastSeen: Date
    }
    private var fakeFlowNAT: [String: FlowNAT] = [:]
    private let fakeNATLock = NSLock()

    /// 按连接记录内核为 L3 引擎选择的源地址。
    /// 只按引擎记一个槽时，WG 内网 10.0.0.3 与公网 198.19.0.1 并发会互相覆盖。
    /// L3 隧道回程 NAT 的流键。
    ///
    /// 原先每包拼 `"engine|proto|localPort|remoteIP|remotePort"` 再查表：
    /// 每包 2–3 个 String 分配 + 哈希。改成定长结构后零分配，哈希只算小整数。
    /// `engine` 用 `ObjectIdentifier`：引擎对象在隧道生命周期内稳定，且不必给
    /// 每个引擎类型加字段（TunnelEngine 有很多实现）——只用于区分引擎，
    /// 不参与生命周期管理。
    /// 批次内累积的 flow 映射操作（末尾一次加锁提交）。
    enum FlowOp {
        case set(FlowKey, UInt32)
        case remove(FlowKey)
    }

    struct FlowKey: Hashable {
        let engine: ObjectIdentifier
        let proto: UInt8
        let localPort: UInt16
        let remoteIP: UInt32
        let remotePort: UInt16
    }

    private var flowKernelSources: [FlowKey: UInt32] = [:]
    private let flowSourceLock = NSLock()

    /// 表容量上限。CDN 一个域名常返回十几个真实 IP，几百个域名就能
    /// 顶到几千条；不设上限会一直增长到进程结束。
    private static let fakeNATLimit = 8192
    private var warnedFakeNATFull = false

    private func noteFakeNAT(realIPs: [String], fakeIP: String) -> Bool {
        guard !realIPs.isEmpty else { return true }
        fakeNATLock.lock(); defer { fakeNATLock.unlock() }
        let additions = realIPs.filter { fakeNAT[$0] == nil }.count
        guard fakeNAT.count + additions <= Self.fakeNATLimit else {
            if !warnedFakeNATFull {
                warnedFakeNATFull = true
                Diag.log("fake", "回程 NAT 表已满，拒绝新连接（保留已有映射）")
            }
            return false
        }
        for real in realIPs {
            // 同一个真实 IP 被多个域名共享时保留**先建立**的映射：
            // 覆盖会让已有连接的回程源地址被改成另一个假 IP，直接 RST。
            if fakeNAT[real] == nil { fakeNAT[real] = fakeIP }
        }
        return true
    }

    private func fakeNATLookup(realIP: String) -> String? {
        fakeNATLock.lock(); defer { fakeNATLock.unlock() }
        return fakeNAT[realIP]
    }

    /// 连接五元组归一化：客户端 IP/端口 + 服务器 IP/端口 + 协议。
    /// 去程（app→fakeIP）和回程（realIP→app）都能算出同一个键，
    /// 用来解决多个域名共享真实 IP 时按 realIP 索引会互相覆盖的问题。
    private func fakeFlowKey(_ packet: Data, outbound: Bool) -> String? {
        guard let src = IPPrefix.source(of: packet),
              let dst = IPPrefix.destination(of: packet),
              let srcPort = IPPrefix.sourcePort(of: packet),
              let dstPort = IPPrefix.destinationPort(of: packet),
              let proto = IPPrefix.ipProtocol(of: packet) else { return nil }
        let clientIP = outbound ? IPPrefix.string(dst) : IPPrefix.string(src)
        let serverIP = outbound ? IPPrefix.string(src) : IPPrefix.string(dst)
        let clientPort = outbound ? dstPort : srcPort
        let serverPort = outbound ? srcPort : dstPort
        return "\(proto)|\(clientIP)|\(clientPort)|\(serverIP)|\(serverPort)"
    }

    private func noteFakeFlow(_ key: String, fakeIP: String) {
        fakeNATLock.lock(); defer { fakeNATLock.unlock() }
        if fakeFlowNAT[key] == nil, fakeFlowNAT.count >= Self.fakeNATLimit { return }
        fakeFlowNAT[key] = FlowNAT(fakeIP: fakeIP, lastSeen: Date())
    }

    private func fakeFlowLookup(_ key: String) -> String? {
        fakeNATLock.lock(); defer { fakeNATLock.unlock() }
        guard var entry = fakeFlowNAT[key] else { return nil }
        entry.lastSeen = Date()
        fakeFlowNAT[key] = entry
        return entry.fakeIP
    }

    /// 清理 10 分钟没有回程的 flow 映射。活跃连接每个回程包都会刷新
    /// lastSeen，不会被误删；fakeNAT 的 realIP 表仍按原规则保留。
    private func sweepFakeFlows() {
        fakeNATLock.lock(); defer { fakeNATLock.unlock() }
        let cutoff = Date().addingTimeInterval(-600)
        let before = fakeFlowNAT.count
        fakeFlowNAT = fakeFlowNAT.filter { $0.value.lastSeen >= cutoff }
        let removed = before - fakeFlowNAT.count
        if removed > 0 { Diag.log("fake", "flow NAT 回收 \(removed) 条，剩 \(fakeFlowNAT.count)") }
    }

    private func flowKey(packet: Data, engineID: ObjectIdentifier,
                         outbound: Bool) -> FlowKey? {
        guard let src = IPPrefix.source(of: packet),
              let srcPort = IPPrefix.sourcePort(of: packet),
              let dstPort = IPPrefix.destinationPort(of: packet),
              let proto = IPPrefix.ipProtocol(of: packet),
              let dst = IPPrefix.destination(of: packet) else { return nil }
        return FlowKey(engine: engineID, proto: proto,
                       localPort: outbound ? srcPort : dstPort,
                       remoteIP: outbound ? dst : src,
                       remotePort: outbound ? dstPort : srcPort)
    }

    private func setFlowKernelSource(_ key: FlowKey, _ src: UInt32) {
        flowSourceLock.lock(); defer { flowSourceLock.unlock() }
        flowKernelSources[key] = src
    }

    private func flowKernelSource(_ key: FlowKey) -> UInt32? {
        flowSourceLock.lock(); defer { flowSourceLock.unlock() }
        return flowKernelSources[key]
    }

    private func removeFlowKernelSource(_ key: FlowKey) {
        flowSourceLock.lock(); defer { flowSourceLock.unlock() }
        flowKernelSources.removeValue(forKey: key)
    }

    private func writeToFlow(_ packet: Data) {
        pcapSink?.append(packet, outbound: true)
        let version = (packet.first ?? 0) >> 4
        let af: NSNumber = version == 6 ? 30 : 2
        let ok = flow.writePackets([packet], withProtocols: [af])
        if !ok {
            Diag.log("direct", "写回被拒 \(packet.count)B")
        }
    }

    /// 只警告一次，避免每个包都写日志
    private var warnedMissingFinal = false
    private var inboundSeq: UInt64 = 0

    // MARK: - 工具

    private func cidrHost(_ cidr: String) -> String {
        cidr.split(separator: "/").first.map(String.init) ?? cidr
    }

    private func cidrMask(_ cidr: String) -> String {
        let parts = cidr.split(separator: "/")
        let prefix = parts.count > 1 ? (Int(parts[1]) ?? 32) : 32
        let p = max(0, min(prefix, 32))
        let bits: UInt32 = p == 0 ? 0 : UInt32.max << (32 - p)
        return "\((bits >> 24) & 255).\((bits >> 16) & 255).\((bits >> 8) & 255).\(bits & 255)"
    }

    enum MergedError: LocalizedError {
        case noEngine
        var errorDescription: String? { "没有启用任何隧道功能" }
    }
}

private extension NSLock {
    func withLock<T>(_ body: () -> T) -> T {
        lock(); defer { unlock() }
        return body()
    }
}

// MARK: - 写回合并器

/// 引擎 → 系统的写回合并器。
///
/// 为什么需要：`NEPacketTunnelFlow.writePackets` 本身接受数组，但
/// `installOutboundHandler` 原先每个包调一次，还要构造单元素数组/协议数组。
/// 引擎回吐是逐包回调，逐包写回就变成「每包一次跨进程桥接 + 一次分配」。
///
/// 设计要点：
/// - **不用定时器**：第一个包触发写线程，写线程把当前已攒的全部包取走写一次。
///   攒包期间不引入固定延迟——这与「定时 flush」有本质区别（后者拿延迟换吞吐）。
/// - 单写者：`scheduled` 标志保证同一时刻只有一个 drain 在跑；drain 一轮写完后
///   继续循环，把写期间新攒的包一起带走。
/// - 统计在锁内累加（不在热路径做 dispatch/log），周期诊断只读快照。
final class FlowWriteback {
    typealias Writer = (_ packets: [Data], _ protocols: [NSNumber]) -> Bool

    struct Stats {
        var totalPackets = 0
        var totalCalls = 0
        var failedPackets = 0
        var failedByEngine: [String: Int] = [:]
    }

    /// 单次 writePackets 的包数上限。
    static let maxChunk = 64

    private let write: Writer
    private let lock = NSLock()
    private let queue = DispatchQueue(label: "com.alick.sdp.flow.writeback", qos: .userInitiated)
    private var pending: [Data] = []
    private var pendingAF: [NSNumber] = []
    private var pendingEngine: [String] = []
    private var scheduled = false
    private var counters = Stats()

    init(write: @escaping Writer) {
        self.write = write
    }

    /// 入队一个包。第一个包负责调度写线程；其余只做追加。
    ///
    /// 返回该包的出向序号（从 1 开始）。序号本来由 dispatcher 用主锁维护，
    /// 现在复用这里已经在拿的锁，省掉每包一次主锁获取。
    @discardableResult
    func enqueue(_ packet: Data, af: NSNumber, engine: String) -> Int {
        lock.lock()
        pending.append(packet)
        pendingAF.append(af)
        pendingEngine.append(engine)
        counters.totalPackets += 1
        let seq = counters.totalPackets
        let needSchedule = !scheduled
        if needSchedule { scheduled = true }
        lock.unlock()
        if needSchedule {
            queue.async { [weak self] in self?.drain() }
        }
        return seq
    }

    private func drain() {
        while true {
            lock.lock()
            if pending.isEmpty {
                scheduled = false
                lock.unlock()
                return
            }
            let packets = pending
            let afs = pendingAF
            let engines = pendingEngine
            pending.removeAll(keepingCapacity: true)
            pendingAF.removeAll(keepingCapacity: true)
            pendingEngine.removeAll(keepingCapacity: true)
            lock.unlock()

            // 分块写：单次调用上限 64。写线程若被调度延迟，pending 可能积到
            // 几百个；分块能把单次桥接参数数组的大小与写回失败的影响面都限住。
            var offset = 0
            while offset < packets.count {
                let end = min(offset + Self.maxChunk, packets.count)
                let slice = Array(packets[offset..<end])
                let afSlice = Array(afs[offset..<end])
                lock.lock(); counters.totalCalls += 1; lock.unlock()
                if !write(slice, afSlice) {
                    lock.lock()
                    counters.failedPackets += slice.count
                    for i in offset..<end {
                        counters.failedByEngine[engines[i], default: 0] += 1
                    }
                    lock.unlock()
                }
                offset = end
            }
        }
    }

    func stats() -> Stats {
        lock.lock(); defer { lock.unlock() }
        return counters
    }
}
