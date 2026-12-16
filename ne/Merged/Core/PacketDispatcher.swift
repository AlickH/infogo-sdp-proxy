import Foundation
import FlameShared
import Synchronization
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
final class PacketDispatcher: @unchecked Sendable {
    let flow: NEPacketTunnelFlow
    let lock = NSLock()
    var engines: [TunnelEngine] = []
    /// 路由表：radix trie，查找代价与表大小无关。
    /// 用 @unchecked 包装是因为它在 register/swap 时整体替换、之后只读，
    /// 读取方拿到的是一致的快照引用。
    var table: RouteTable?
    /// IPv6 路由表。与 IPv4 分表，查找只按目的地址（规则引擎目前是
    /// IPv4-only，IPv6 流量按「引擎路由 → FINAL」分流）。
    var table6: RouteTable6?
    private let _running = Atomic<Bool>(false)
    var running: Bool {
        get { _running.load(ordering: .acquiring) }
        set { _running.store(newValue, ordering: .releasing) }
    }

    /// IPv4 热路径定长连接键（零 String 分配）。
    struct PinnedKey4: Hashable {
        let src: UInt32
        let dst: UInt32
        let srcPort: UInt16
        let dstPort: UInt16
        let proto: UInt8
    }

    /// IPv6 热路径定长连接键（与 `PinnedKey4` 同构，零 String/数组分配）。
    struct PinnedKey6: Hashable {
        let src: IPv6Addr
        let dst: IPv6Addr
        let srcPort: UInt16
        let dstPort: UInt16
        let proto: UInt8
    }

    /// Surge/mihomo 语义：已建立连接保持创建时的出口；删除节点只影响新连接。
    var pinnedFlows4: [PinnedKey4: (outbound: Outbound, rule: String?, expires: Date)] = [:]
    var pinnedFlows6: [PinnedKey6: (outbound: Outbound, rule: String?, expires: Date)] = [:]
    let pinnedLock = NSLock()
    /// 直接映射的 pinned 查询缓存，只在 pumpQueue 上读写；16 项足够覆盖
    /// 同一批包里交错的常见 flow，命中时省掉 pinnedLock。
    struct PinnedCacheEntry4 {
        let key: PinnedKey4
        let outbound: Outbound
        let rule: String?
        let expires: Date
        let epoch: UInt64
    }
    struct PinnedCacheEntry6 {
        let key: PinnedKey6
        let outbound: Outbound
        let rule: String?
        let expires: Date
        let epoch: UInt64
    }
    var pinnedCache4: [PinnedCacheEntry4?] = Array(repeating: nil, count: 16)
    var pinnedCache6: [PinnedCacheEntry6?] = Array(repeating: nil, count: 16)
    /// 缓存代际：swapEngines/clearPinnedFlows 只做原子自增，pumpQueue 上的缓存
    /// 条目带着旧代数自然失效，不需要跨队列 sync。
    private let pinnedCacheEpoch = Atomic<UInt64>(0)

    /// pump 的串行处理队列。`readPackets` 回调、PROCESS 查询结果的回放都在这条
    /// 队列上执行，保证同一 flow 的包不会被并发分类，也让挂起表无需额外加锁。
    let pumpQueue = DispatchQueue(label: "com.alick.flame.pump", qos: .userInitiated)

    /// 等待 PROCESS 查询结果的 flow。只在 pumpQueue 上访问。
    enum PendingProcessKey: Hashable {
        case v4(PinnedKey4)
        case v6(PinnedKey6)
    }
    var pendingProcessBatches: [PendingProcessKey: [Data]] = [:]
    var pendingProcessTimers: [PendingProcessKey: DispatchWorkItem] = [:]
    var pendingProcessBytes = 0
    var pendingProcessDropped: UInt64 = 0
    static let maxPendingProcessFlows = 256
    static let maxPendingProcessPacketsPerFlow = 32
    static let maxPendingProcessBytesPerFlow = 64 * 1024
    static let maxPendingProcessBytes = 8 * 1024 * 1024
    static let pendingProcessTimeout = DispatchTimeInterval.milliseconds(120)

    /// 未按任何前缀命中时的兜底引擎（目前是 SDP 的规则兜底）

    /// 用户规则引擎（按顺序首条命中），优先级高于引擎自带路由
    var ruleEngine: RuleEngine?

    /// 假 IP 池与 DNS 代理。域名规则的全部基础。
    let fakeIPPool = FakeIPPool()
    /// 三层隧道的连接级请求记录。流式引擎在 hev 桥里自己写 RequestLog，
    /// 三层引擎只搬裸 IP 包，必须由分类器按四元组补上。
    let tunnelRequests = TunnelRequestLog()
    var dnsProxy: DnsProxy?
    /// pcap 写入点。由 MergedProvider 在 start 之前注入；start 之后不再替换，
    /// 因此不需要每包加锁。录制开关在 PcapSink 内部处理。
    var pcapSink: PcapSink?
    /// MITM 解密名单判定。DNS 代理可能在它之前创建，所以这里先存一份，
    /// startDNS 建好代理后立即下发。
    var echStripPredicate: ((String) -> Bool)?
    /// MITM 命中域 QUIC 自动屏蔽判定（含直连流量），迫使客户端回退 HTTP/2 或 HTTP/1.1。
    var quicBlockPredicate: ((String, UInt16) -> Bool)?
    /// 域名分流 DNS；同样可能在 DNS 代理创建前就下发。
    var dnsPolicy: DNSPolicy?
    /// fallback 上游与污染过滤；同样可能在 DNS 代理创建前下发。
    var dnsFallbackServers: [String] = []
    var dnsFallbackFilter = DNSFallbackFilter()
    var dnsGeoIPCheck: ((String) -> Bool)?
    /// 上游 DNS。启动时由引擎配置决定，之后可被界面覆盖。
    var dnsUpstreams: [String] = []
    /// 用户在设置里指定的 DNS 上游（可含 tls:// / https://）；非空时覆盖引擎默认。
    var customDNSUpstreams: [String] = []
    /// system / custom / mixed，与界面「DNS 服务器」三选一对应。
    var dnsMode = "system"
    /// 跳过代理的域名/网段（来自通用设置）。域名项用于 DNS 阶段判定。
    var skipProxy: [String] = []
    /// Surge `[Host]` 与 `read-etc-hosts`。
    var hostsEntries: [(host: String, value: String)] = []
    var readEtcHosts: Bool = false
    /// Surge `exclude-simple-hostnames`。
    var excludeSimpleHostnames: Bool = false
    /// Surge `hijack-dns`。
    var hijackDNSFilter = HijackDNSFilter.empty
    /// 是否启用 IPv6 Fake-IP（fdfe:dcba:9876::/64）；默认关闭。
    var fakeIPv6Enabled: Bool = false
    /// 代理服务器自身域名：必须解析成真实 IP，绝不能分配 fake-IP。
    /// 否则 NWConnection 按系统 DNS 连到 198.18.x.x，被自己的 TUN 吞掉。
    var outboundDomains: Set<String> = []
    /// DNS 代理地址的整数形式，用于热路径比较
    let dnsAddrU32 = IPPrefix.parseIP(FakeIPPool.dnsAddress) ?? 0
    /// utun 主地址（`198.19.0.1/24`，终结型引擎的接口地址）整数形式。
    ///
    /// L3 直通模式下对端可能先入站：本机尚未主动发包时既没有流映射、
    /// 也没有该引擎的内核源地址记录（`kernelSrc == nil`）。回包目的地址
    /// 必须还原成内核认得的 utun 地址，否则原始虚拟 IP 被写回 flow 会
    /// 再次被送进 utun 形成回环——这里以主地址兜底。
    static let primaryVIFv4: UInt32? = IPPrefix.parseIP("198.19.0.1")
    /// 规则未命中时的默认出站
    var defaultOutbound: Outbound?

    /// DIRECT 的出口引擎。
    ///
    /// 单 utun 架构里「把包写回 packetFlow」不是出口：写回去的包是隧道
    /// 入站包，内核不会转发；目的地址又在 includedRoutes 里，选路只会再选回
    /// utun。所以 DIRECT 必须由引擎终结连接后再拨号（见 DirectEgress）。
    /// 这里持有共享的流式代理引擎——它已经有 hev（用户态 TCP 栈）。
    weak var directEngine: TunnelEngine?
    /// 当前是否安装了全局 TUN 路由（`TUN 模式` / `系统代理优先`）。
    /// 为 true 时 DIRECT 流量也会进入 utun 并由 hev+DirectEgress 转发，
    /// 因此 DNS 阶段同样为其分配假 IP，保留域名信息并避免请求记录全变裸 IP。
    var installsDefaultRoute: Bool = false

    /// 额外排除出隧道的网段。
    ///
    /// 由 `MergedProvider` 注入：三个引擎自己外联目标的解析结果（SDP 网关、
    /// WG endpoint、TS controlplane）。这些流量由扩展进程自己发起，必须走
    /// 物理网卡，否则会被自己的 utun 吸回去、永远收不到回包。
    var extraExcludes: [String] = []
    var extraIncludes: [String] = []
    var alwaysRealIPPatterns: [String] = []
    var ipv6Explicit: Bool? = nil
    var ipv6VIFMode: String = ""
    var allowDNSSVCB: Bool = false
    var icmpForwardingEnabled: Bool = true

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
    static let fullTakeoverExcludes: [String] = [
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
    var inboundCount: UInt64 = 0
    /// L3 透传隧道（WireGuard / Tailscale 等）累计流量字节数。
    let l3BytesUp = Atomic<UInt64>(0)
    let l3BytesDown = Atomic<UInt64>(0)

    func l3TrafficBytes() -> (up: UInt64, down: UInt64) {
        (l3BytesUp.load(ordering: .relaxed), l3BytesDown.load(ordering: .relaxed))
    }

    /// 引擎 → 系统的写回合并器（把逐包 `writePackets` 合并成批量调用）。
    ///
    /// `writePackets` 本身支持数组，但原先每个包调一次、还构造单元素数组：
    /// 每包一次跨进程桥接 + 一次分配。引擎回吐是逐包回调，合并后同一批包
    /// 只调一次（见文件末尾 `FlowWriteback` 的说明）。
    let writeback: FlowWriteback
    /// 上次诊断打印时的写回统计，用于只打增量。
    var reportedWritePackets = 0
    var reportedWriteCalls = 0
    var reportedWriteFailed = 0
    var reportedWriteFailedByEngine: [String: Int] = [:]

    // 假 IP 回程 NAT 与 L3 流源地址表（由 PacketDispatcher+Pump 访问，全部采用定长整型键零 String 分配）
    var fakeNAT: [UInt32: (fakeIP: UInt32, lastSeenNs: UInt64)] = [:]
    var fakeFlowNAT: [FakeFlowKey: FlowNAT] = [:]
    let fakeNATLock = NSLock()
    var flowKernelSources: [FlowKey: (src: UInt32, lastSeenNs: UInt64)] = [:]
    let flowSourceLock = NSLock()
    var warnedFakeNATFull = false
    var warnedMissingFinal = false
    var inboundSeq: UInt64 = 0

    deinit {
        setMITMHostPredicate(nil)
    }

    init(flow: NEPacketTunnelFlow) {
        self.flow = flow
        self.writeback = FlowWriteback { packets, afs in
            flow.writePackets(packets, withProtocols: afs)
        }
        self.fakeIPPool.isIPInUse = { [weak self] ipU32 in
            self?.isFakeIPv4InUse(ipU32) ?? false
        }
        self.fakeIPPool.isIPv6InUse = { [weak self] bytes in
            self?.isFakeIPv6InUse(bytes) ?? false
        }
    }

    /// 供 FakeIPPool 满池 LRU 淘汰时跳过当前仍有活跃连接的 Fake-IPv4（网络序 UInt32）。
    func isFakeIPv4InUse(_ ipU32: UInt32) -> Bool {
        let now = Date()
        pinnedLock.lock()
        let inPinned = pinnedFlows4.contains { $0.key.dst == ipU32 && $0.value.expires > now }
        pinnedLock.unlock()
        if inPinned { return true }
        let nowNs = DispatchTime.now().uptimeNanoseconds
        fakeNATLock.lock()
        let inFlowNAT = fakeFlowNAT.values.contains {
            $0.fakeIP == ipU32 && nowNs &- $0.lastSeenNs < Self.fakeFlowIdleNs
        } || fakeNAT.values.contains {
            $0.fakeIP == ipU32 && nowNs &- $0.lastSeenNs < Self.fakeFlowIdleNs
        }
        fakeNATLock.unlock()
        return inFlowNAT
    }

    /// 供 FakeIPPool 满池 LRU 淘汰时跳过当前仍有活跃连接的 Fake-IPv6。
    func isFakeIPv6InUse(_ bytes: [UInt8]) -> Bool {
        guard let addr = IPv6Addr(bytes: bytes) else { return false }
        let now = Date()
        pinnedLock.lock()
        let inPinned = pinnedFlows6.contains { $0.key.dst == addr && $0.value.expires > now }
        pinnedLock.unlock()
        return inPinned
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
            for (key, flow) in pinnedFlows4 {
                if let name = flow.outbound.engine?.name, removedNames.contains(name) {
                    pinnedFlows4[key] = (flow.outbound, flow.rule, until)
                }
            }
            for (key, flow) in pinnedFlows6 {
                if let name = flow.outbound.engine?.name, removedNames.contains(name) {
                    pinnedFlows6[key] = (flow.outbound, flow.rule, until)
                }
            }
            pinnedLock.unlock()
            // 缓存里的旧条目还带着原来的 300 秒过期时间，不清理会绕开上面
            // 刚收紧到 30 秒的失效策略；用代数失效，避免跨队列 sync。
            pinnedCacheEpoch.add(1, ordering: .releasing)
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

    static func makeTable(_ engines: [TunnelEngine]) -> RouteTable {
        var entries: [(IPPrefix, Outbound)] = []
        let streamEngine = engines.first { $0 is StreamProxyEngine }
        for engine in engines {
            // 终结型引擎（共享流式引擎）按连接拨号，不能当 L3 路由的出口：
            // 它的 routes 只表示「这些网段要进隧道」，具体走哪个上游由
            // 规则里的 IP-CIDR（带策略名）决定。写进路由表会退化成
            // .tunnel(stream) 且丢失策略名，选错上游。
            guard !engine.terminatesFlows else { continue }
            if engine.operatesAsL4Tunnel {
                // 四层模式：网段仍是路由表项（保证流量进隧道且可被规则覆盖），
                // 但出口改为共享流式引擎 + 本节点策略名，由其拨号器终结。
                // 没有流式引擎时不写表项——流量不会被误送进无数据面的引擎。
                guard let streamEngine else { continue }
                for cidr in engine.routes {
                    guard let prefix = IPPrefix(cidr: cidr) else { continue }
                    entries.append((prefix, .stream(streamEngine, policy: engine.name)))
                }
                continue
            }
            for cidr in engine.routes {
                guard let prefix = IPPrefix(cidr: cidr) else { continue }
                entries.append((prefix, .tunnel(engine)))
            }
        }
        return RouteTable(entries: entries)
    }

    static func makeTable6(_ engines: [TunnelEngine]) -> RouteTable6 {
        var entries: [(IPv6Prefix, Outbound)] = []
        for engine in engines {
            guard !engine.terminatesFlows else { continue }
            // 四层协议栈一期只覆盖 IPv4（见 UNIFIED-L4-ENGINE-PLAN §3.2 注）：
            // 四层模式引擎的 IPv6 路由不进表，避免把包送进无 IPv6 数据面的拨号器。
            guard !engine.operatesAsL4Tunnel else { continue }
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

    /// 规则里显式指向 L3 隧道的 IPv4 网段。标准接管下这些网段要并入
    /// includedRoutes，同时不能被 skip-proxy 的 excludedRoutes 盖掉。
    func ruleTunnelIPv4CIDRs() -> [String] {
        lock.withLock { ruleEngine?.tunnelIPv4RuleCIDRs ?? [] }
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
        if let streamEngine = engine as? StreamProxyEngine {
            let pool = fakeIPPool
            streamEngine.setFakeIPAllocator { domain in
                guard let fake = pool.allocate(domain: domain) else { return nil }
                return UDPPacket.parseIPBytes(fake)
            }
        }
    }

    /// 各引擎最近一次出向时，**内核实际选择**的源地址（如 198.19.0.1）。
    ///
    /// 回向必须还原成它，而不是引擎的隧道地址：内核只认得自己当初写进
    /// 连接的那个地址，还原成别的值会被判定为「不属于任何连接」并回 RST。
    var kernelSources: [String: UInt32] = [:]
    /// IPv6 版的 kernelSources：两个协议族的源地址互不相同。
    var kernelSources6: [String: IPv6Addr] = [:]

    func kernelSource(for engine: String) -> UInt32? {
        lock.withLock { kernelSources[engine] }
    }

    func kernelSource6(for engine: String) -> IPv6Addr? {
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

    func setHosts(_ entries: [(host: String, value: String)], readEtcHosts: Bool) {
        lock.lock()
        self.hostsEntries = entries
        self.readEtcHosts = readEtcHosts
        let proxy = dnsProxy
        lock.unlock()
        proxy?.setHosts(entries, readEtcHosts: readEtcHosts)
    }

    func setExcludeSimpleHostnames(_ enabled: Bool) {
        lock.lock(); defer { lock.unlock() }
        excludeSimpleHostnames = enabled
    }

    func setHijackDNS(_ entries: [String]) {
        let compiled = HijackDNSFilter(entries: entries)
        lock.lock(); defer { lock.unlock() }
        hijackDNSFilter = compiled
    }

    func setExtraExcludes(_ cidrs: [String]) {
        lock.lock(); defer { lock.unlock() }
        extraExcludes = cidrs
    }

    func setExtraIncludes(_ cidrs: [String]) {
        lock.lock(); defer { lock.unlock() }
        extraIncludes = cidrs
    }

    func setAlwaysRealIP(_ patterns: [String]) {
        lock.lock()
        alwaysRealIPPatterns = patterns
        let proxy = dnsProxy
        lock.unlock()
        proxy?.setAlwaysRealIP(patterns)
    }

    func setIPv6Options(enabled: Bool?, vifMode: String) {
        lock.lock()
        ipv6Explicit = enabled
        ipv6VIFMode = vifMode.lowercased()
        let proxy = dnsProxy
        lock.unlock()
        proxy?.setIPv6Explicit(enabled)
    }

    func setAllowDNSSVCB(_ allow: Bool) {
        lock.lock()
        allowDNSSVCB = allow
        let proxy = dnsProxy
        lock.unlock()
        proxy?.setAllowDNSSVCB(allow)
    }

    func setICMPForwarding(_ enabled: Bool) {
        lock.lock()
        icmpForwardingEnabled = enabled
        lock.unlock()
    }

    /// 把所有启用引擎的路由/地址/DNS 合并成一份网络设置。
    /// 网络设置的「内容指纹」：地址 / 包含路由 / 排除路由 / DNS / MTU。
    ///
    /// 用途：`setTunnelNetworkSettings` 会重建整条隧道的网络栈，正在跑的
    /// 其它引擎（如 WG 的数据面）也会被波及。只在内容真的变了才值得重建，
    /// 否则一次 TS 登录拿地址就会让用户感觉「WG 也跟着重启了」。
    func settingsFingerprint() -> String {
        let (list, ruleTunnelCIDRs) = lock.withLock { (engines, ruleEngine?.tunnelIPv4RuleCIDRs ?? []) }
        var parts: [String] = []
        parts.append("a:" + list.flatMap(\.addresses).sorted().joined(separator: ","))
        parts.append("r:" + list.flatMap(\.routes).sorted().joined(separator: ","))
        parts.append("rr:" + ruleTunnelCIDRs.sorted().joined(separator: ","))
        var merged = list.flatMap(\.excludeRoutes) + lock.withLock { extraExcludes }
        for lan in PhysicalPath.allLocalSubnets() where !merged.contains(lan) {
            merged.append(lan)
        }
        parts.append("x:" + merged.sorted().joined(separator: ","))
        parts.append("d:" + list.flatMap(\.dnsServers).joined(separator: ","))
        parts.append("m:" + list.map(\.dnsMatchDomain).filter { !$0.isEmpty }.joined(separator: ","))
        let l3MTUs = list.filter { !$0.terminatesFlows }.map(\.mtu)
        let chosenMTU = l3MTUs.min() ?? (list.map(\.mtu).max() ?? 1280)
        parts.append("t:" + String(chosenMTU))
        parts.append("v6fake:" + (lock.withLock { fakeIPv6Enabled } ? "1" : "0"))
        parts.append("v6vif:" + lock.withLock { ipv6VIFMode })
        parts.append("inc:" + lock.withLock { extraIncludes }.sorted().joined(separator: ","))
        return parts.joined(separator: "|")
    }

    /// 本地代理做 IP-CIDR/GEOIP 匹配时按需解析真实 IP。
    func resolveDirectIPv4(_ host: String) -> UInt32? {
        let proxy = lock.withLock { dnsProxy }
        return proxy?.resolveDirectIPv4(host)
    }

    func dnsMetrics() -> [String: Any] {
        let proxy = lock.withLock { dnsProxy }
        return proxy?.metrics() ?? [:]
    }

    /// 供 state.json 暴露的运行时指标；不参与数据面判定。
    func metrics() -> [String: Any] {
        lock.lock()
        let upstreams = dnsUpstreams
        let inSeq = inboundSeq
        lock.unlock()
        let wbStats = writeback.stats()
        let outSeq = UInt64(wbStats.totalPackets)
        let tunnelLogStats = tunnelRequests.stats()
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
            "writeCalls": wbStats.totalCalls,
            "writeMergeRatio": wbStats.totalCalls > 0
                ? Double(wbStats.totalPackets) / Double(wbStats.totalCalls) : 0,
            "writeFailedPackets": wbStats.failedPackets,
            "writeLockAcquisitions": wbStats.lockAcquisitions,
            "requestLogLockAcquisitions": tunnelLogStats.lockAcquisitions,
            "requestLogFlows": tunnelLogStats.flows,
        ]
    }

    func buildSettings(takeover: TakeoverMode = .full,
                       tunnelRemoteAddress: String = "127.0.0.1") -> NEPacketTunnelNetworkSettings {
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: tunnelRemoteAddress)
        let list = lock.withLock {
            installsDefaultRoute = takeover.installsDefaultRoute
            return engines
        }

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
        let existingDNSProxy = dnsProxy
        lock.unlock()
        // 引擎/配置变更后，已存在的 DnsProxy 必须同步上游，否则新配置
        // 只在下次冷启动才生效（DoT/DoH 与自定义 DNS 都受影响）。
        existingDNSProxy?.setUpstreams(upstream)

        // utun 的 addresses 第 0 项会被内核当作主源地址。终结型引擎的
        // 198.19.0.1/24 必须先于 WG/Tailnet 的 L3 标识地址（10.0.0.3 等），
        // 否则全机默认源地址会变成 L3 地址；L3 隧道重载撤掉该地址时，
        // 绑在它上面的普通连接会被系统一并打断。
        let primaryAddrs = list.filter { $0.terminatesFlows }.flatMap(\.addresses)
        let l3Addrs = list.filter { !$0.terminatesFlows }.flatMap(\.addresses)
        var addrs = (primaryAddrs + l3Addrs).filter { !$0.contains(":") }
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
            // 规则网段每处都要用，只取一次；RuleEngine 里已缓存，不必重扫规则表。
            let ruleTunnelCIDRs = lock.withLock { ruleEngine?.tunnelIPv4RuleCIDRs ?? [] }
            let l3TunnelCIDRs = list.filter { !$0.terminatesFlows }.flatMap(\.routes) + ruleTunnelCIDRs
            var routes: [NEIPv4Route] = []
            var seenIncluded = Set<String>()
            if takeover.installsDefaultRoute {
                // 全接管：必须使用标准默认路由 NEIPv4Route.default()（0.0.0.0/0），不能用 0/1 + 128/1。
                // macOS 只有在 utun 声明 0.0.0.0/0 时，才会把物理网卡（en0）的原默认路由降级为
                // scoped 路由（UGScIg en0）；若改为 0/1 + 128/1，en0 只保留 unscoped default
                // （UGScg），所有绑定物理网卡（IP_BOUND_IF = en0）的直连与外联 socket 查表会
                // 返回 not in table（ENETUNREACH / Network is unreachable）。
                routes.append(NEIPv4Route.default())
                // 同时把 L3 隧道（WG/Tailnet 等）的精细网段与规则网段放进 includedRoutes，
                // 确保按最长前缀匹配优先于 excludedRoutes 里更宽泛的 /8、/16 私网段。
                for cidr in l3TunnelCIDRs where !cidr.contains(":") {
                    if let pfx = IPPrefix(cidr: cidr), (UInt32(bigEndian: pfx.address) >> 24) == 127 { continue }
                    guard seenIncluded.insert(cidr).inserted else { continue }
                    routes.append(NEIPv4Route(destinationAddress: cidrHost(cidr),
                                              subnetMask: cidrMask(cidr)))
                }
            } else {
                // 非默认路由：接管引擎声明的网段 + 用户规则里显式指向 L3 隧道的 IP-CIDR 网段。
                // 直连真实 IP 的公网流量不进隧道，靠 DNS 假 IP 把域名流量拉进来。
                for cidr in list.flatMap(\.routes) + ruleTunnelCIDRs where !cidr.contains(":") {
                    if let pfx = IPPrefix(cidr: cidr), (UInt32(bigEndian: pfx.address) >> 24) == 127 { continue }
                    guard seenIncluded.insert(cidr).inserted else { continue }
                    routes.append(NEIPv4Route(destinationAddress: cidrHost(cidr),
                                              subnetMask: cidrMask(cidr)))
                }
            }
            // 假 IP 段必须整段进隧道：应用发往 198.18.x.x 的包要能被
            // 分类器接住，才能反查域名。DNS 地址 198.18.0.2 也在这段里，
            // 因此它的查询同样会进来——这正是我们要的。
            // 之前只把 DNS 地址挂成本机 /32 地址、没加这段路由，
            // 结果 DNS 回程写回 flow 后又被送回 utun，形成回环。
            // 两种模式都需要：全接管下它被 /1 覆盖，但显式写出来能避免
            // 将来改路由策略时把它漏掉。
            for cidr in lock.withLock({ extraIncludes }) where !cidr.contains(":") {
                guard let pfx = IPPrefix(cidr: cidr),
                      (UInt32(bigEndian: pfx.address) >> 24) != 127,
                      seenIncluded.insert(cidr).inserted else { continue }
                routes.append(NEIPv4Route(destinationAddress: cidrHost(cidr),
                                          subnetMask: cidrMask(cidr)))
            }
            routes.append(NEIPv4Route(destinationAddress: "198.18.0.0",
                                      subnetMask: "255.255.0.0"))
            ipv4.includedRoutes = routes
            let claimedTunnelCIDRs = Set(list.filter { !$0.terminatesFlows }.flatMap(\.routes) + ruleTunnelCIDRs)
            let declared = list.flatMap(\.excludeRoutes)
            var merged = declared + lock.withLock { extraExcludes }
            // 始终保留当前活跃物理局域网网段（含主网卡与次级网卡）在 excludedRoutes 中：
            // 既保障本机局域网直连，也避免旁路由网关模式下写回 utun 的回程包（dst = 局域网设备 IP）被再次吸回 utun 形成环路。
            for lan in PhysicalPath.allLocalSubnets() where !merged.contains(lan) {
                merged.append(lan)
            }
            if takeover.installsDefaultRoute {
                // 全接管下如果漏掉任何一个必须直连的目标，NE 自己的出站
                // 会被自己的 utun 吸回去 → 整机断网。这里补上链路本地与组播。
                for cidr in Self.fullTakeoverExcludes where !merged.contains(cidr) {
                    merged.append(cidr)
                }
            }
            let excludes = merged.compactMap { cidr -> NEIPv4Route? in
                guard !cidr.contains(":"), let pfx = IPPrefix(cidr: cidr) else { return nil }
                // 显式指向 L3 隧道（WG/Tailnet）的网段不能被 skip-proxy 盖掉：
                // macOS 上同前缀的 excludedRoutes 永远优先于 includedRoutes。
                if claimedTunnelCIDRs.contains(cidr) { return nil }
                // 回环地址永远不进 utun，把它作为 route 目的地会被 NE 判为非法：
                // "IPv4 routes are invalid: IPv4Route Destination address is loopback"，
                // 整份网络设置会被丢弃（隧道显示已连接但一个包都不走）。
                guard (UInt32(bigEndian: pfx.address) >> 24) != 127 else { return nil }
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
        let (v6Fake, v6VIF) = lock.withLock { (fakeIPv6Enabled, ipv6VIFMode) }
        let effectiveFakeV6 = v6Fake || v6VIF == "always"
        if v6VIF != "disabled" || list.contains(where: { $0.addresses.contains { $0.contains(":") } }) {
            if let ipv6 = makeIPv6Settings(engines: list,
                                           extraExcludes: lock.withLock { extraExcludes },
                                           fakeIPv6: effectiveFakeV6) {
                settings.ipv6Settings = ipv6
            }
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
        for engine in list {
            if let stream = engine as? StreamProxyEngine {
                stream.syncTunnelMTU(chosenMTU)
            }
        }
        settings.mtu = NSNumber(value: chosenMTU)
        return settings
    }

    /// 准备 DNS 代理。它不 bind 端口——DNS 包会随 utun 进入 pump()，
    /// 由那里识别目的地址后交给代理处理。
    func startDNS() {
        lock.lock()
        let upstreams = dnsUpstreams
        let alreadyExists = (dnsProxy != nil)
        let strip = echStripPredicate
        let policy = dnsPolicy
        let hosts = hostsEntries
        let readEtc = readEtcHosts
        let fbServers = dnsFallbackServers
        let fbFilter = dnsFallbackFilter
        let fbGeo = dnsGeoIPCheck
        let fakeV6 = fakeIPv6Enabled
        let realIPs = alwaysRealIPPatterns
        let v6Exp = ipv6Explicit
        let svcb = allowDNSSVCB
        lock.unlock()
        guard !alreadyExists else { return }
        guard !upstreams.isEmpty else {
            Diag.log("dns", "无上游 DNS，跳过代理")
            return
        }
        let proxy = DnsProxy(pool: fakeIPPool, upstreams: upstreams)
        // 判定这个域名要不要走隧道。判 true 才给它分配假 IP。
        //
        // 直连的域名必须拿真实 IP：假 IP 只对「用户态重建连接」的
        // 出口可行，DIRECT 的回程由内核直接收发、我们改不到源地址，
        // 应用会因回包来源不符而 RST。
        proxy.decide = { [weak self] domain, port in
            guard let self else { return .pass }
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
        proxy.setECHStripPredicate(strip)
        proxy.setPolicy(policy)
        proxy.setHosts(hosts, readEtcHosts: readEtc)
        proxy.setFallback(servers: fbServers, filter: fbFilter,
                          geoipIsCN: fbGeo)
        proxy.setFakeIPv6Enabled(fakeV6)
        proxy.setAlwaysRealIP(realIPs)
        proxy.setIPv6Explicit(v6Exp)
        proxy.setAllowDNSSVCB(svcb)
        let installed = lock.withLock { () -> Bool in
            guard dnsProxy == nil else { return false }
            dnsProxy = proxy
            return true
        }
        if installed {
            Diag.log("dns", "DNS 代理就绪 @ \(FakeIPPool.dnsAddress):53 上游=\(upstreams.joined(separator: ","))")
        }
    }

    func stopDNS() {
        let proxy = lock.withLock { () -> DnsProxy? in
            let p = dnsProxy
            dnsProxy = nil
            return p
        }
        proxy?.resetForNetworkChange()
    }

    /// 问所有引擎的 MagicDNS：谁认领这个 zone 谁回答。
    func answerMagicDNS(_ query: Data) -> Data? {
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

    /// 回收过期的流映射与三层隧道请求记录。由诊断定时器周期性调用。
    func sweepFakeIPs() {
        sweepFakeFlows()
        tunnelRequests.sweep()
        let now = Date()
        pinnedLock.lock()
        if !pinnedFlows4.isEmpty {
            pinnedFlows4 = pinnedFlows4.filter { $0.value.expires > now }
        }
        if !pinnedFlows6.isEmpty {
            pinnedFlows6 = pinnedFlows6.filter { $0.value.expires > now }
        }
        pinnedLock.unlock()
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

    func setDNSServeStale(_ enabled: Bool) {
        lock.lock(); let proxy = dnsProxy; lock.unlock()
        proxy?.setServeStale(enabled)
    }

    func setFakeIPv6Enabled(_ enabled: Bool) {
        lock.lock()
        fakeIPv6Enabled = enabled
        let proxy = dnsProxy
        lock.unlock()
        proxy?.setFakeIPv6Enabled(enabled)
    }

    func resetDNSForNetworkChange() {
        lock.lock(); let proxy = dnsProxy; lock.unlock()
        proxy?.resetForNetworkChange()
    }

    func setDNSMode(_ mode: String) {
        lock.lock(); dnsMode = mode; lock.unlock()
    }

    func setCustomDNSUpstreams(_ list: [String]) {
        lock.lock(); customDNSUpstreams = list; lock.unlock()
    }

    func setUpstreamDNS(_ list: [String]) {
        guard !list.isEmpty else { return }
        lock.lock()
        dnsUpstreams = list
        let proxy = dnsProxy
        lock.unlock()
        proxy?.setUpstreams(list)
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

    /// 由 MergedProvider 在 MITM 运行时创建/热更新后下发：命中解密名单且开启
    /// 自动屏蔽 QUIC 时阻断 UDP QUIC，迫使客户端回退 TCP 以接受 MITM。
    func setQUICBlockPredicate(_ predicate: ((String, UInt16) -> Bool)?) {
        lock.lock()
        quicBlockPredicate = predicate
        lock.unlock()
    }

    /// 给一个引擎安装统一的出向 handler：地址还原 → fake NAT → 写回 flow。
    /// 冷启动和热更新新增引擎必须走同一份，否则热加的节点会漏掉还原。
    func installOutboundHandler(for engine: TunnelEngine) {
        let name = engine.name
        // 流键里用对象标识而不是引擎名：避免每包对 String 做哈希。
        let engineID = ObjectIdentifier(engine)
        let terminates = engine.terminatesFlows
        if let streamEngine = engine as? StreamProxyEngine {
            let af4 = NSNumber(value: 2)
            let af6 = NSNumber(value: 30)
            streamEngine.onOutboundBatch { [weak self] batch in
                guard let self else { return }
                var afs: [NSNumber] = []
                afs.reserveCapacity(batch.count)
                let sink = self.pcapSink
                for pkt in batch {
                    if let sink { sink.append(pkt, outbound: true) }
                    afs.append(((pkt.first ?? 0) >> 4) == 6 ? af6 : af4)
                }
                let seq = self.writeback.enqueueBatch(batch, afs: afs, engine: name)
                if UInt64(seq) <= Self.logSampleFirst || UInt64(seq) % Self.logSampleEvery == 0 {
                    Diag.log("outbound", "#\(seq) \(name) batch=\(batch.count) -> flow")
                }
            }
        }
        engine.onOutbound { [weak self] packet in
            guard let self = self else { return }
            let version = (packet.first ?? 0) >> 4
            var restored: Data
            if !terminates {
                self.l3BytesDown.add(UInt64(packet.count), ordering: .relaxed)
            }
            if terminates {
                // 终结型引擎（StreamProxyEngine / hev）不经过源地址 NAT 也不经过 fake-IP 改写：
                // hev 直接用内核地址和假 IP 作为回程源/目的，零锁直通写回。
                restored = packet
            } else if version == 6 {
                // 引擎 → OS：把 NAT 过的目的地址还原成内核认得的隧道地址
                if let kernelSrc = self.kernelSource6(for: name) {
                    restored = SourceRewriter.rewriteIPv6(packet, destinationAddress: kernelSrc)
                        ?? packet
                } else {
                    restored = packet
                }
            } else {
                let flowKey = self.flowKey(packet: packet, engineID: engineID, outbound: false)
                let flowSrc = flowKey.flatMap { self.flowKernelSource($0) }
                if let kernelSrc = flowSrc ?? self.kernelSource(for: name) ?? Self.primaryVIFv4 {
                    // 预解析地址：每包 inet_pton 实测 56ns，热路径上省掉。
                    restored = SourceRewriter.rewrite(packet, destinationAddress: kernelSrc)
                        ?? packet
                } else {
                    restored = packet
                }
                // 假 IP 回程：源地址是真实 IP，但应用只认识它当初拿到的
                // 假 IP。不改回去，内核会认为这是个陌生来源并回 RST。
                // 假 IP 池是 IPv4-only，所以这段只在 v4 分支。
                // 单锁 + 零 String 分配：无假 IP 映射时立刻早退，命中时直接用预解析 UInt32 改写。
                if let srcU32 = IPPrefix.source(of: restored),
                   let fakeU32 = self.lookupFakeReturnIP(restored, src: srcU32),
                   let fixed = SourceRewriter.rewrite(restored, sourceAddress: fakeU32) {
                    restored = fixed
                }
                // 请求记录的入向字节与结束信号。用还原前的包算键：
                // 源/目的与出向记录的四元组一一对应。
                if let flowKey, flowKey.proto == 6 {
                    self.tunnelRequests.noteInbound(
                        flowKey, bytes: packet.count,
                        end: IPPrefix.isConnectionEnd(of: packet),
                        now: DispatchTime.now().uptimeNanoseconds)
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
            let level: Diag.Level = failed > 0 ? .error : .verbose
            Diag.log(level, "flow", "写回 \(packets) 包 / \(calls) 次调用（合并比 "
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

        // 必须先启动 packetFlow 读循环再并行启动引擎：
        // setTunnelNetworkSettings 此时已把系统 DNS 指向 198.18.0.2:53，
        // 若等到所有引擎 start() 完成才调 pump()，引擎启动阶段（如 WG 解析 endpoint 域名）
        // 发往 198.18.0.2:53 的 DNS 查询会无人消费，形成 30 秒死锁并让 UI 卡在「正在连接…」。
        self.running = true
        self.pump()

        let group = DispatchGroup()
        var firstError: Error?
        var succeededCount = 0
        let errLock = NSLock()
        for engine in list {
            group.enter()
            engine.start(config: configs[engine.name] ?? [:]) { err in
                errLock.lock()
                if let err = err {
                    Diag.log("merged", "引擎 \(engine.name) 启动失败，跳过该引擎：\(err.localizedDescription)")
                    if firstError == nil { firstError = err }
                } else {
                    succeededCount += 1
                }
                errLock.unlock()
                group.leave()
            }
        }
        group.notify(queue: .global(qos: .userInitiated)) { [weak self] in
            guard let self = self else { completion(nil); return }
            let (okCount, err) = errLock.withLock { (succeededCount, firstError) }
            if okCount == 0, let err {
                self.running = false
                completion(err)
                return
            }
            completion(nil)
        }
    }

    func stop() {
        running = false
        setMITMHostPredicate(nil)
        pumpQueue.async { [weak self] in
            self?.clearPendingProcessFlows()
        }
        let list = lock.withLock { engines }
        for e in list { e.stop() }
    }


    /// 请求重新下发网络设置（由 MergedProvider 注入）
    var onSettingsDirty: ((String) -> Void)?

    /// 域名是否命中 skip-proxy 列表。
    /// 列表项可以是精确域名、后缀（`.corp`）或 CIDR（对域名查询不适用）。
    /// 与 LocalProxyServer.SkipMatcher 保持一致：支持 `*.example.com`、`.example.com`、`example.com`。
    func isSkipped(_ domain: String) -> Bool {
        let host = domain.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: "."))
        lock.lock()
        let list = skipProxy
        lock.unlock()
        for entry in list {
            if entry.contains("/") { continue }
            let raw = entry.trimmingCharacters(in: .whitespaces).lowercased()
            guard !raw.isEmpty else { continue }
            if raw.hasPrefix("*.") {
                let tail = String(raw.dropFirst(2))
                if !tail.isEmpty, host.hasSuffix("." + tail) { return true }
            } else if raw.hasPrefix(".") {
                let tail = String(raw.dropFirst(1))
                if !tail.isEmpty, host.hasSuffix("." + tail) { return true }
            } else if host == raw || host.hasSuffix("." + raw) {
                return true
            }
        }
        return false
    }

    /// 不分配 fake-IP 的默认域名：NTP/STUN/门户探测/本地域。
    /// 它们返回真实 IP，应用按真实地址直连；不依赖隧道是否已建立。
    static func isDefaultFakeIPBypass(_ domain: String) -> Bool {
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
    func decideDNS(domain: String, port: UInt16?) -> DnsProxy.Decision {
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
        if lock.withLock({ excludeSimpleHostnames }),
           Profile.GeneralSettings.isSimpleHostname(domain) {
            Diag.log("dns", "判定 \(domain)：单标签主机名（exclude-simple-hostnames）→ 直连")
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
        let matched = rules.matchedRule(for: ctx)
        let result = matched.map { rules.outbound(for: $0, context: ctx) } ?? rules.finalOutbound
        // skip-proxy 域名仅在未命中专用隧道/SDP 节点时放行，避免 `*.cn` 截胡企业 SDP 域名。
        if isSkipped(domain) {
            let isDedicated: Bool = {
                switch result {
                case .tunnel: return true
                case .stream(_, let policy):
                    return DialerRegistry.shared.type(of: policy) == "sdp"
                case .direct, .reject, nil: return false
                }
            }()
            if !isDedicated {
                let fakeForDirect = lock.withLock { installsDefaultRoute && directEngine != nil }
                return fakeForDirect ? .proxy : .pass
            }
        }
        Diag.log("dns", "判定 \(domain)：\(result?.displayName ?? "无命中")")
        switch result {
        case .tunnel:
            return .proxy
        case .stream(_, let policy):
            // SDP 必须拿到域名查 resid，不能被 always-real-ip 退化成裸 IP。
            if matched != nil, DialerRegistry.shared.type(of: policy) == "sdp" {
                return .proxyForceFake
            }
            // 显式命中域名规则且落入非 DIRECT 流式代理时，数据面直接按域名拨号，
            // 无需在 DNS 阶段阻塞等待上游真实 IP。
            return matched != nil ? .proxyFast : .proxy
        case .reject(let mode):
            // REJECT-DROP（或高频自动升级为 DROP 的主机）需要把连接拉进 TUN 后在数据面静默丢弃，
            // 不能在 DNS 层回 0.0.0.0（否则客户端立即收到连接失败并触发激进重试风暴）。
            let shouldDrop = mode == .drop
                || ((mode == .reject || mode == .tinygif)
                    && RejectAutoDropTracker.shared.isAutoDropped(host: domain))
            if shouldDrop {
                return .proxy
            }
            // 拦截：回 0.0.0.0，应用立刻连不上。
            return .reject
        case .direct, nil:
            // 全局 TUN 接管且存在直连终结引擎时，DIRECT 流量同样经 utun → hev → DirectEgress，
            // 分配假 IP 可在数据面与请求记录中完整保留域名（本地域/代理服务器域名已在上方 .pass 放行）。
            // 非默认路由下不接管公网 IP，必须返回真实 IP 让流量直接走物理网卡。
            let fakeForDirect = lock.withLock { installsDefaultRoute && directEngine != nil }
            return fakeForDirect ? .proxy : .pass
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
    func protocolHint(packet: Data, header: IPPrefix.HeaderInfo) -> (proto: String?, host: String?) {
        guard let srcPort = header.srcPort,
              let dstPort = header.dstPort else { return (nil, nil) }

        let key = RuleHitStore.ConnKey(
            src: header.src,
            srcPort: srcPort,
            dst: header.dst,
            dstPort: dstPort,
            proto: header.proto
        )

        if let cached = ProtocolSniffer.shared.cachedInfo(key) {
            return cached
        }
        return ProtocolSniffer.shared.identifyInfo(
            key: key,
            payload: IPPrefix.payloadSlice(of: packet) ?? Data(),
            isTCP: header.proto == 6,
            isSYN: header.isSYNOnly
        )
    }


    func pinnedOutbound4(_ key: PinnedKey4, now: Date,
                         lookup: inout PerfMetrics.PinnedLookup) -> (outbound: Outbound, rule: String?)? {
        let slot = key.hashValue & 15
        let epoch = pinnedCacheEpoch.load(ordering: .acquiring)
        if let cached = pinnedCache4[slot], cached.epoch == epoch,
           cached.key == key, cached.expires > now {
            if cached.expires.timeIntervalSince(now) < 150 {
                let renewed = now.addingTimeInterval(300)
                pinnedLock.lock()
                if let existing = pinnedFlows4[key] {
                    pinnedFlows4[key] = (existing.outbound, existing.rule, renewed)
                }
                pinnedLock.unlock()
                pinnedCache4[slot] = PinnedCacheEntry4(
                    key: key, outbound: cached.outbound, rule: cached.rule,
                    expires: renewed, epoch: epoch)
            }
            lookup.hits += 1
            return (cached.outbound, cached.rule)
        }
        pinnedLock.lock()
        guard let flow = pinnedFlows4[key] else {
            pinnedLock.unlock()
            lookup.misses += 1
            return nil
        }
        if flow.expires <= now {
            pinnedFlows4.removeValue(forKey: key)
            pinnedLock.unlock()
            lookup.misses += 1
            return nil
        }
        var expires = flow.expires
        if expires.timeIntervalSince(now) < 150 {
            expires = now.addingTimeInterval(300)
            pinnedFlows4[key] = (flow.outbound, flow.rule, expires)
        }
        pinnedLock.unlock()
        lookup.misses += 1
        pinnedCache4[slot] = PinnedCacheEntry4(key: key, outbound: flow.outbound,
                                               rule: flow.rule,
                                               expires: expires, epoch: epoch)
        return (flow.outbound, flow.rule)
    }

    func rememberFlow4(_ key: PinnedKey4, _ outbound: Outbound, rule: String? = nil, now: Date) {
        let epoch = pinnedCacheEpoch.load(ordering: .acquiring)
        let expires: Date
        let storedRule: String?
        pinnedLock.lock()
        if let existing = pinnedFlows4[key] {
            expires = existing.expires
            storedRule = rule ?? existing.rule
            pinnedFlows4[key] = (outbound, storedRule, expires)
        } else {
            expires = now.addingTimeInterval(300)
            storedRule = rule
            pinnedFlows4[key] = (outbound, storedRule, expires)
        }
        if pinnedFlows4.count > 20_000 {
            pinnedFlows4 = pinnedFlows4.filter { $0.value.expires > now }
            if pinnedFlows4.count > 20_000 {
                let keep = pinnedFlows4
                    .sorted { $0.value.expires > $1.value.expires }
                    .prefix(10_000)
                pinnedFlows4 = Dictionary(uniqueKeysWithValues: keep.map { ($0.key, $0.value) })
            }
        }
        pinnedLock.unlock()
        pinnedCache4[key.hashValue & 15] = PinnedCacheEntry4(
            key: key, outbound: outbound, rule: storedRule, expires: expires, epoch: epoch)
    }

    func clearPinnedFlows() {
        pinnedLock.lock()
        pinnedFlows4.removeAll()
        pinnedFlows6.removeAll()
        pinnedLock.unlock()
        pinnedCacheEpoch.add(1, ordering: .releasing)
    }

    func pinnedOutbound6(_ key: PinnedKey6, now: Date,
                         lookup: inout PerfMetrics.PinnedLookup) -> (outbound: Outbound, rule: String?)? {
        let slot = key.hashValue & 15
        let epoch = pinnedCacheEpoch.load(ordering: .acquiring)
        if let cached = pinnedCache6[slot], cached.epoch == epoch,
           cached.key == key, cached.expires > now {
            if cached.expires.timeIntervalSince(now) < 150 {
                let renewed = now.addingTimeInterval(300)
                pinnedLock.lock()
                if let existing = pinnedFlows6[key] {
                    pinnedFlows6[key] = (existing.outbound, existing.rule, renewed)
                }
                pinnedLock.unlock()
                pinnedCache6[slot] = PinnedCacheEntry6(
                    key: key, outbound: cached.outbound, rule: cached.rule,
                    expires: renewed, epoch: epoch)
            }
            lookup.hits += 1
            return (cached.outbound, cached.rule)
        }
        pinnedLock.lock()
        guard let flow = pinnedFlows6[key] else {
            pinnedLock.unlock()
            lookup.misses += 1
            return nil
        }
        if flow.expires <= now {
            pinnedFlows6.removeValue(forKey: key)
            pinnedLock.unlock()
            lookup.misses += 1
            return nil
        }
        var expires = flow.expires
        if expires.timeIntervalSince(now) < 150 {
            expires = now.addingTimeInterval(300)
            pinnedFlows6[key] = (flow.outbound, flow.rule, expires)
        }
        pinnedLock.unlock()
        lookup.misses += 1
        pinnedCache6[slot] = PinnedCacheEntry6(key: key, outbound: flow.outbound,
                                               rule: flow.rule,
                                               expires: expires, epoch: epoch)
        return (flow.outbound, flow.rule)
    }

    func rememberFlow6(_ key: PinnedKey6, _ outbound: Outbound, rule: String? = nil, now: Date) {
        let epoch = pinnedCacheEpoch.load(ordering: .acquiring)
        let expires: Date
        let storedRule: String?
        pinnedLock.lock()
        if let existing = pinnedFlows6[key] {
            expires = existing.expires
            storedRule = rule ?? existing.rule
            pinnedFlows6[key] = (outbound, storedRule, expires)
        } else {
            expires = now.addingTimeInterval(300)
            storedRule = rule
            pinnedFlows6[key] = (outbound, storedRule, expires)
        }
        if pinnedFlows6.count > 20_000 {
            pinnedFlows6 = pinnedFlows6.filter { $0.value.expires > now }
            if pinnedFlows6.count > 20_000 {
                let keep = pinnedFlows6
                    .sorted { $0.value.expires > $1.value.expires }
                    .prefix(10_000)
                pinnedFlows6 = Dictionary(uniqueKeysWithValues: keep.map { ($0.key, $0.value) })
            }
        }
        pinnedLock.unlock()
        pinnedCache6[key.hashValue & 15] = PinnedCacheEntry6(
            key: key, outbound: outbound, rule: storedRule, expires: expires, epoch: epoch)
    }


    /// 按连接记一次规则命中（复用已解析的 IPv4 首部，避免重复解析）。
    func noteRuleConnection(header: IPPrefix.HeaderInfo, dst: UInt32, rule: String) {
        guard let srcPort = header.srcPort,
              let dstPort = header.dstPort else { return }

        let key = RuleHitStore.ConnKey(
            src: header.src,
            srcPort: srcPort,
            dst: dst,
            dstPort: dstPort,
            proto: header.proto
        )

        RuleHitStore.shared.noteConnection(key, rule: rule)

        if header.isConnectionEnd {
            RuleHitStore.shared.closeConnection(key)
        }
    }


    /// 若这个包是发往我们 DNS 地址的查询，就地处理并返回 true。
    ///
    /// 注意扩展**不能**自己 bind 53：沙箱进程绑特权端口会 EACCES。
    /// 正确路径是把 utun 上的 DNS 包接住、解析、再把响应包写回 flow——
    /// 对应用来说与真实 DNS 服务器无异。
    func interceptDNS(_ packet: Data, dst: UInt32, hijackFilter: HijackDNSFilter? = nil) -> Bool {
        let isLocalDNS = (dst == dnsAddrU32)
        if isLocalDNS {
            guard packet.count >= 20 else { return true }
            let ihl = Int(packet[0] & 0x0F) * 4
            guard ihl >= 20, packet.count >= ihl + 4 else { return true }
            let dstPort = (UInt16(packet[ihl + 2]) << 8) | UInt16(packet[ihl + 3])
            if packet[9] == 6 {
                if dstPort == 53, IPPrefix.isSYNOnly(of: packet),
                   let rst = RejectResponder.response(for: packet) {
                    self.writeToFlow(rst)
                }
                return true
            }
            guard packet[9] == 17, packet.count > ihl + 8, dstPort == 53 else { return true }
        } else {
            let filter = hijackFilter ?? lock.withLock { hijackDNSFilter }
            guard !filter.isEmpty else { return false }
            guard packet.count > 28, packet[9] == 17 else { return false }
            let ihl = Int(packet[0] & 0x0F) * 4
            guard ihl >= 20, packet.count > ihl + 8 else { return false }
            let dstPort = (UInt16(packet[ihl + 2]) << 8) | UInt16(packet[ihl + 3])
            guard filter.shouldHijack(dst: dst, port: dstPort) else { return false }
        }

        let ihl = Int(packet[0] & 0x0F) * 4
        let payload = packet[(ihl + 8)...]
        guard !payload.isEmpty else { return isLocalDNS }
        if !isLocalDNS, DnsMessage.parseQuestion(Data(payload)) == nil {
            return false
        }

        guard let proxy = lock.withLock({ dnsProxy }) else {
            // 没有代理时不能静默丢包：回 SERVFAIL，应用可以立即重试，
            // 而不是等十几秒超时。DNS 接管状态由显式配置控制，不在这里改。
            if let body = DnsMessage.servfail(query: Data(payload)),
               let reply = Self.buildUDPReply(query: packet, payload: body) {
                self.pcapSink?.append(reply, outbound: true)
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
                self.pcapSink?.append(reply, outbound: true)
                self.flow.writePackets([reply], withProtocols: [NSNumber(value: AF_INET)])
            }
        }
        return true
    }

    /// 把 DNS 响应包成一个回程 UDP 包（交换源/目的地址与端口）。
    /// 单次分配 `Data(count: totalLen)` + 原地写头与校验和，消除原先 6 次临时数组分配。
    static func buildUDPReply(query: Data, payload: Data) -> Data? {
        guard query.count >= 28 else { return nil }
        let udpLen = 8 + payload.count
        let totalLen = 20 + udpLen
        guard totalLen <= 65535 else { return nil }

        var out = Data(count: totalLen)
        let ok = query.withUnsafeBytes { qRaw -> Bool in
            guard qRaw.count >= 28, qRaw[9] == 17 else { return false }
            let ihl = Int(qRaw[0] & 0x0F) * 4
            guard ihl >= 20, qRaw.count >= ihl + 8 else { return false }

            out.withUnsafeMutableBytes { oRaw in
                guard let dst = oRaw.baseAddress?.assumingMemoryBound(to: UInt8.self),
                      let src = qRaw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
                // IPv4 首部 (20B)
                dst[0] = 0x45
                dst[1] = 0x00
                dst[2] = UInt8(totalLen >> 8)
                dst[3] = UInt8(totalLen & 0xFF)
                dst[4] = 0x00
                dst[5] = 0x00
                dst[6] = 0x00
                dst[7] = 0x00
                dst[8] = 64
                dst[9] = 17
                dst[10] = 0x00
                dst[11] = 0x00
                // 源 = 原目的 (16..<20)，目的 = 原源 (12..<16)
                dst[12] = src[16]; dst[13] = src[17]; dst[14] = src[18]; dst[15] = src[19]
                dst[16] = src[12]; dst[17] = src[13]; dst[18] = src[14]; dst[19] = src[15]

                // IP 头校验和
                var sum: UInt32 = 0
                var i = 0
                while i < 20 {
                    sum &+= (UInt32(dst[i]) << 8) | UInt32(dst[i + 1])
                    i += 2
                }
                while (sum >> 16) != 0 { sum = (sum & 0xFFFF) &+ (sum >> 16) }
                let cksum = UInt16(~sum & 0xFFFF)
                dst[10] = UInt8(cksum >> 8)
                dst[11] = UInt8(cksum & 0xFF)

                // UDP 首部 (8B)：交换源/目的端口，checksum = 0（IPv4 允许）
                dst[20] = src[ihl + 2]; dst[21] = src[ihl + 3]
                dst[22] = src[ihl];     dst[23] = src[ihl + 1]
                dst[24] = UInt8(udpLen >> 8)
                dst[25] = UInt8(udpLen & 0xFF)
                dst[26] = 0x00
                dst[27] = 0x00

                if !payload.isEmpty {
                    payload.withUnsafeBytes { pRaw in
                        if let pBase = pRaw.baseAddress {
                            memcpy(dst.advanced(by: 28), pBase, payload.count)
                        }
                    }
                }
            }
            return true
        }
        return ok ? out : nil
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
            nonisolated(unsafe) let cb = completion
            _ = proxy.handle(query: q) { resp in
                guard let resp else { cb(nil); return }
                let answers = DnsMessage.parseAnswers(resp)
                let text = answers.map(\.ip).joined(separator: ",")
                cb(text.data(using: .utf8))
            }
            return
        }
        let list = lock.withLock { engines }
        // 延迟探测/读取：App 的「测速」按钮用。必须放在引擎前缀分发之前，
        // 否则会被当成发给某个引擎的普通命令。
        if let text = String(data: data, encoding: .utf8),
           text == "probe" || text == "latency" || text.hasPrefix("probe-nodes:") {
            guard let stream = list.compactMap({ $0 as? StreamProxyEngine }).first else {
                completion(nil); return
            }
            if text == "probe" {
                LatencyStore.shared.clearDisplayLatencies()
                stream.probeAll { completion(stream.latencyJSON().data(using: .utf8)) }
            } else if text.hasPrefix("probe-nodes:") {
                let payload = String(text.dropFirst("probe-nodes:".count))
                let names = (try? JSONDecoder().decode([String].self, from: Data(payload.utf8))) ?? []
                if names.isEmpty {
                    // 显式空列表或解码失败：只回当前快照，不能回退成全量测速。
                    completion(stream.latencyJSON().data(using: .utf8))
                } else {
                    LatencyStore.shared.clearDisplayLatencies(for: names)
                    stream.probeAll(autoGroupMembers: Set(names)) {
                        completion(stream.latencyJSON().data(using: .utf8))
                    }
                }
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
                if let hitsURL = SharedStore.ruleHitsURL {
                    RuleHitStore.shared.save(to: hitsURL, force: true)
                }
                Diag.log("rule", "规则命中计数已重置")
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
            let group = DispatchGroup()
            let replyLock = NSLock()
            nonisolated(unsafe) var reply: Data?
            for e in list {
                group.enter()
                e.handleMessage(data) { r in
                    if let r {
                        replyLock.lock()
                        if reply == nil { reply = r }
                        replyLock.unlock()
                    }
                    group.leave()
                }
            }
            nonisolated(unsafe) let cb = completion
            group.notify(queue: .global(qos: .userInitiated)) {
                let finalReply = replyLock.withLock { reply }
                cb(finalReply)
            }
            return
        }
        let body = String(text[text.index(after: colon)...])
        target.handleMessage(Data(body.utf8), completion: completion)
    }

}
