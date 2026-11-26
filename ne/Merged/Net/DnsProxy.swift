import Foundation
import Network

/// 假 IP 与域名的双向映射。
///
/// 为什么需要这张表：分类器只拿到 IP 包，包里没有域名。假 IP 让域名
/// 与地址**一对一**绑定（不像真实 IP 会被多个域名共享），因此反查是
/// 精确的——这是不做 SNI 嗅探也能做域名规则的前提。
///
/// 分配策略：从 `198.18.0.0/16` 里顺序取，跳过首尾与 DNS 自身地址。
/// 同一域名复用同一个假 IP，保证连接复用场景下反查结果稳定。
final class FakeIPPool: @unchecked Sendable {
    /// 假 IP 段。用 198.18.0.0/16（RFC 2544 基准测试保留段）——
    /// Surge / Clash / mihomo 都用这里，是事实标准。
    static let networkPrefix = "198.18."
    /// DNS 服务器自己占用的地址，不参与分配
    static let dnsAddress = "198.18.0.2"
    /// 从 198.18.3.0 起分配，避开 .0（网络地址）、.1（网关占位）、
    /// .2（DNS 自己）。可用空间 198.18.3.0 ~ 198.18.255.255。
    private static let baseOffset: UInt32 = 0x0300
    static let capacity: UInt32 = 0x10000 - baseOffset

    private let lock = NSLock()
    /// 域名 → 假 IP
    private var byDomain: [String: String] = [:]
    /// 假 IP → (域名, 真实 IP)。真实 IP 可能为空（还没拿到上游响应）
    private var byFakeIP: [String: (domain: String, realIPs: [String], expires: Date)] = [:]
    /// 网络字节序 IPv4 → (域名, 真实 IP 列表, 首个预解析真实 IPv4)：供 TUN 热路径零字符串分配反查。
    private var byFakeIPv4: [UInt32: (domain: String, realIPs: [String], firstRealU32: UInt32?)] = [:]

    /// 分配游标。用「下一个未占用」而非自增计数：扩容与回收后
    /// 不会因为归零而把仍在用的地址分给别人。
    private var cursor: UInt32 = 0

    /// 地址有效期。只作为诊断/持久化字段保留；**不再按 TTL 回收**。
    /// 长连接（IMAP/WebSocket）可能空闲几十分钟，应用还会缓存 A 记录；
    /// 过期就删会让域名规则失效、回程源地址无法还原。
    private let ttl: TimeInterval = 300

    /// 持久化文件：扩展重启后仍能识别应用缓存的假 IP。
    private let fileURL: URL? = SharedStore.dataDirectory?
        .appendingPathComponent("fakeip.json")
    private let saveQueue = DispatchQueue(label: "com.alick.sdp.fakeip.save")
    private var saveScheduled = false
    private var dirty = false
    /// 用量告警只记一次，避免池接近满时每条查询都写盘。
    private var warnedUsage = false

    init() {
        loadFromDisk()
    }

    // MARK: - 分配

    /// 为域名分配（或复用）假 IP。
    ///
    /// 分配策略是「找第一个未被占用的地址」，而不是自增计数。
    /// 自增计数在扩展重启后会归零，把仍在用的地址重新分给别的域名；
    /// 此时应用侧的 DNS 缓存还记着旧映射，连过去就落到错误目标上。
    ///
    /// 池满时返回 nil，由 DnsProxy 回 SERVFAIL。**不回收仍可能被
    /// 长连接使用的旧地址**——那会把活跃连接的回程改到别的域名。
    func allocate(domain: String) -> String? {
        let key = domain.lowercased()
        lock.lock(); defer { lock.unlock() }

        if let existing = byDomain[key] { return existing }

        let base = Self.baseOffset
        let capacity = Self.capacity
        var assignedU32: UInt32?
        var assigned: String?
        for i in 0..<capacity {
            let idx = (cursor &+ i) % capacity
            let ipLow16 = base &+ idx
            let netOrder = (0xC612_0000 | ipLow16).bigEndian
            if byFakeIPv4[netOrder] == nil {
                cursor = (idx &+ 1) % capacity
                assignedU32 = netOrder
                assigned = "198.18.\((ipLow16 >> 8) & 0xFF).\(ipLow16 & 0xFF)"
                break
            }
        }
        guard let assigned, let assignedU32 else {
            Diag.log("dns", "假 IP 池已满，拒绝为 \(key) 分配（不回收活跃地址）")
            return nil
        }

        byDomain[key] = assigned
        byFakeIP[assigned] = (key, [], Date().addingTimeInterval(ttl))
        byFakeIPv4[assignedU32] = (key, [], nil)
        // 80% 时提前告警：池满后新域名只能 SERVFAIL，用户会看到「部分站点
        // 打不开」，日志里必须有一条可追溯的记录。
        if !warnedUsage, byFakeIP.count * 5 >= Int(Self.capacity) * 4 {
            warnedUsage = true
            let used = byFakeIP.count
            Diag.log("dns", "假 IP 池用量 \(used)/\(Self.capacity)（≥80%）；"
                     + "池满后新域名会返回 SERVFAIL，已分配的映射不会回收")
        }
        markDirtyLocked()
        return assigned
    }

    /// 记录假 IP 对应的真实 IP（拿到上游响应后调用）。
    func setRealIPs(domain: String, ips: [String]) {
        let key = domain.lowercased()
        lock.lock(); defer { lock.unlock() }
        guard let fake = byDomain[key], var entry = byFakeIP[fake] else { return }
        entry.realIPs = ips
        byFakeIP[fake] = entry
        if let u32 = IPPrefix.parseIP(fake) {
            let firstRealU32 = ips.first.flatMap { IPPrefix.parseIP($0) }
            byFakeIPv4[u32] = (entry.domain, ips, firstRealU32)
        }
        markDirtyLocked()
    }

    // MARK: - 反查

    /// 分类器用：给定目的 IP，返回域名与真实 IP。
    /// 非假 IP 段返回 nil（调用方按普通 IP 处理）。
    ///
    /// **不检查 TTL**。TTL 的含义是「这个假地址可以回收给别的域名了」，
    /// 与「现存连接还能不能识别」是两件事：应用拿到 A 记录后会缓存，
    /// 长连接（IMAP、WebSocket）能活几十分钟。到期就查不到域名，会让
    /// 域名规则全部失效、流量退化成按 IP 匹配假地址，最终落到 FINAL——
    /// 表现就是「明明配了规则，某些站点却走了兜底策略」。
    ///
    /// 当前**不做任何回收**：池满时 `allocate` 返回 nil（DNS 回 SERVFAIL），
    /// 也不会把旧地址分给新域名。这是刻意取舍——64k 地址正常使用到不了满，
    /// 而错误回收会直接破坏活跃连接。`evictExpired` 只保留为诊断入口。
    func lookup(fakeIP: String) -> (domain: String, realIPs: [String])? {
        guard fakeIP.hasPrefix(Self.networkPrefix) else { return nil }
        lock.lock(); defer { lock.unlock() }
        guard let entry = byFakeIP[fakeIP] else { return nil }
        return (entry.domain, entry.realIPs)
    }

    /// 热路径零分配反查：输入网络字节序 IPv4；非 198.18.0.0/16 直接返回 nil（不加锁、不分配 String）。
    @inline(__always)
    static func isFakeIPv4(_ netOrder: UInt32) -> Bool {
        (UInt32(bigEndian: netOrder) >> 16) == 0xC612
    }

    func lookup(fakeIPv4 netOrder: UInt32) -> (domain: String, realIPs: [String], firstRealU32: UInt32?)? {
        guard Self.isFakeIPv4(netOrder) else { return nil }
        lock.lock(); defer { lock.unlock() }
        return byFakeIPv4[netOrder]
    }

    /// 是否为假 IP 段
    func isFake(_ ip: String) -> Bool { ip.hasPrefix(Self.networkPrefix) }

    // MARK: - 回收

    /// 清理过期表项。
    ///
    /// **只在表接近容量上限时才真正执行**。过期只说明「这个地址可以让位给
    /// 新域名了」，不说明「现存连接不再需要识别」——应用会缓存 A 记录，
    /// 长连接能活几十分钟。定时无条件清理会让这些连接的域名查不到，规则
    /// 随之失效（见 lookup 的注释）。
    ///
    /// 池子有 65532 个地址，正常使用远达不到；留 1/8 余量作为触发阈值。
    func evictExpired() {
        // 故意不做 TTL 回收：池子是 64768 个地址，正常使用到不了满；
        // 一旦按 TTL 删除，空闲的 IMAP/WebSocket 长连接会失去反查，
        // 应用缓存的假 IP 也没有回程还原。池满时 allocate 返回 nil，
        // 由 DNS 层回 SERVFAIL，而不是牺牲已有连接。
    }

    private func markDirtyLocked() {
        dirty = true
        guard !saveScheduled else { return }
        saveScheduled = true
        // 每次都写整张表：1 秒防抖在连续浏览时等于每秒重写几 MB。10 秒把
        // 写放大压下去，代价是最多丢 10 秒的新映射（应用侧 DNS 缓存本来
        // 也有 TTL，重启后丢少量映射是可接受的）。
        saveQueue.asyncAfter(deadline: .now() + 10) { [weak self] in
            guard let self else { return }
            self.lock.lock()
            self.saveScheduled = false
            guard self.dirty else { self.lock.unlock(); return }
            self.dirty = false
            let entries: [[String: Any]] = self.byFakeIP.map { fake, value in
                [
                    "domain": value.domain,
                    "fake": fake,
                    "realIPs": value.realIPs,
                    "expires": value.expires.timeIntervalSince1970,
                ]
            }
            self.lock.unlock()
            self.writeToDisk(entries)
        }
    }

    private func writeToDisk(_ entries: [[String: Any]]) {
        guard let fileURL else { return }
        let payload: [String: Any] = ["version": 1, "entries": entries]
        guard let data = try? JSONSerialization.data(withJSONObject: payload,
                                                     options: [.sortedKeys]) else { return }
        do {
            try data.write(to: fileURL, options: .atomic)
        } catch {
            Diag.log("dns", "fake-ip 持久化失败: \(error.localizedDescription)")
        }
    }

    private func loadFromDisk() {
        guard let fileURL,
              let data = try? Data(contentsOf: fileURL),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let entries = obj["entries"] as? [[String: Any]] else { return }
        var loaded = 0
        for e in entries {
            // 文件是持久化输入：损坏/手工放大的条目不能把内存撑过池容量。
            if byFakeIP.count >= Int(Self.capacity) {
                Diag.log("dns", "fake-ip 文件条目超过池容量 \(Self.capacity)，"
                         + "只载入前 \(byFakeIP.count) 条")
                break
            }
            guard let domain = e["domain"] as? String, !domain.isEmpty,
                  let fake = e["fake"] as? String, fake.hasPrefix(Self.networkPrefix),
                  let realIPs = e["realIPs"] as? [String] else { continue }
            let expires = (e["expires"] as? Double).map(Date.init(timeIntervalSince1970:))
                ?? Date().addingTimeInterval(ttl)
            byDomain[domain] = fake
            byFakeIP[fake] = (domain, realIPs, expires)
            if let u32 = IPPrefix.parseIP(fake) {
                let firstRealU32 = realIPs.first.flatMap { IPPrefix.parseIP($0) }
                byFakeIPv4[u32] = (domain, realIPs, firstRealU32)
            }
            loaded += 1
        }
        if loaded > 0 {
            Diag.log("dns", "fake-ip 持久化恢复 \(loaded) 条")
        }
    }

    /// 供日志/诊断
    var count: Int {
        lock.lock(); defer { lock.unlock() }
        return byFakeIP.count
    }
}

/// mihomo `fallback-filter` 的轻量版：判断一个上游应答是否像被污染。
///
/// 只处理 A 记录（和 DnsMessage 的解析范围一致）：
///   - `domain` 命中：直接认为需要 fallback；
///   - `ipcidr` 命中：应答里有地址落在这些网段 → 需要 fallback；
///   - `geoip`：应答里有非 CN 地址 → 需要 fallback（`geoipIsCN` 由
///     PacketDispatcher 注入 GeoIPStore；数据库不可用时该规则关闭）。
struct DNSFallbackFilter: Sendable {
    var domains: [String] = []
    private var domainSet: Set<String> = []
    var cidrs: [IPPrefix] = []
    var geoip: Bool = false

    private static let dotSet = CharacterSet(charactersIn: ".")

    static func make(geoip: Bool, cidrs: [String], domains: [String])
        -> (filter: DNSFallbackFilter, issues: [String]) {
        var filter = DNSFallbackFilter()
        var issues: [String] = []
        filter.geoip = geoip
        filter.domains = domains.map {
            $0.lowercased().trimmingCharacters(in: dotSet)
        }.filter { !$0.isEmpty }
        filter.domainSet = Set(filter.domains)
        for raw in cidrs {
            let text = raw.trimmingCharacters(in: .whitespaces)
            guard let prefix = IPPrefix(cidr: text) else {
                issues.append("fallback-filter ipcidr 无效：\(text)")
                continue
            }
            filter.cidrs.append(prefix)
        }
        return (filter, issues)
    }

    func matchesDomain(_ domain: String) -> Bool {
        guard !domainSet.isEmpty else { return false }
        let name = Self.normalizeDomain(domain)
        if domainSet.contains(name) { return true }
        let utf8 = name.utf8
        var idx = utf8.startIndex
        let end = utf8.endIndex
        while idx < end {
            if utf8[idx] == 0x2E { // '.'
                let next = utf8.index(after: idx)
                if next < end, domainSet.contains(String(name[next...])) {
                    return true
                }
            }
            idx = utf8.index(after: idx)
        }
        return false
    }

    func contains(ip: String) -> Bool {
        guard let value = IPPrefix.parseIP(ip) else { return false }
        return cidrs.contains { $0.contains(value) }
    }

    fileprivate static func normalizeDomain(_ domain: String) -> String {
        let utf8 = domain.utf8
        guard let first = utf8.first, let last = utf8.last else { return domain }
        if first != 0x2E && last != 0x2E {
            var clean = true
            for b in utf8 {
                if b >= 0x80 || (b >= 0x41 && b <= 0x5A) {
                    clean = false
                    break
                }
            }
            if clean { return domain }
        }
        return domain.lowercased().trimmingCharacters(in: dotSet)
    }
}

/// 域名分流 DNS（mihomo `nameserver-policy` 的轻量版）。
///
/// 一行一条：`<域名后缀> <上游>[,<上游>...]`，例如
/// `corp.example.com tls://10.0.0.53`。最长后缀优先；`#` 开头忽略。
/// 只做域名分流，不做 geosite/fallback 过滤。
struct DNSPolicy: Sendable {
    struct Rule: Sendable {
        let suffix: String
        let servers: [String]
    }

    let rules: [Rule]
    private let bySuffix: [String: [String]]

    static func parse(_ lines: [String]) -> (policy: DNSPolicy, issues: [String]) {
        var merged: [String: [String]] = [:]
        var issues: [String] = []
        let dotSet = CharacterSet(charactersIn: ".")
        for raw in lines {
            let line = raw.trimmingCharacters(in: .whitespaces)
            guard !line.isEmpty, !line.hasPrefix("#") else { continue }
            // 只按第一个空白切：上游列表里允许逗号后带空格。
            guard let split = line.firstIndex(where: { $0 == " " || $0 == "\t" })
            else {
                issues.append("策略行格式应为「域名后缀 上游[,上游]」：\(line)")
                continue
            }
            let suffix = String(line[..<split]).lowercased()
                .trimmingCharacters(in: dotSet)
            guard !suffix.isEmpty else {
                issues.append("策略域名后缀为空：\(line)")
                continue
            }
            let serverList = String(line[line.index(after: split)...])
            let servers = serverList.split(separator: ",")
                .map { $0.trimmingCharacters(in: .whitespaces) }
                .filter { !$0.isEmpty }
            guard !servers.isEmpty else {
                issues.append("策略没有上游：\(line)")
                continue
            }
            // 同一后缀多行按书写顺序合并，先写的优先尝试。
            merged[suffix, default: []].append(contentsOf: servers)
        }
        let rules = merged.map { Rule(suffix: $0.key, servers: $0.value) }
            .sorted { $0.suffix.count > $1.suffix.count }
        return (DNSPolicy(rules: rules, bySuffix: merged), issues)
    }

    /// 最长后缀命中；没有命中返回 nil（调用方用默认上游）。
    /// 从完整域名起逐级剥离最左标签查哈希表，首次命中即为最长后缀（O(labels)）。
    func servers(for domain: String) -> [String]? {
        guard !bySuffix.isEmpty else { return nil }
        let name = DNSFallbackFilter.normalizeDomain(domain)
        if let hit = bySuffix[name] { return hit }
        let utf8 = name.utf8
        var idx = utf8.startIndex
        let end = utf8.endIndex
        while idx < end {
            if utf8[idx] == 0x2E { // '.'
                let next = utf8.index(after: idx)
                if next < end, let hit = bySuffix[String(name[next...])] {
                    return hit
                }
            }
            idx = utf8.index(after: idx)
        }
        return nil
    }

    var isEmpty: Bool { rules.isEmpty }
}

/// DNS 代理逻辑：处理一个 DNS 查询报文，返回要回给应用的响应。
///
/// **不是**自己 bind 53 端口——扩展是沙箱进程，绑定特权的 <1024 端口
/// 会 EACCES（实测 errno=13）。而 198.18.0.2 挂在 utun 上，发往它的
/// DNS 包会自然进入 packetFlow，由分类器识别后交给这里处理、再把响应
/// 包写回 flow。这是 packet tunnel 里接管 DNS 的唯一正确路径。
final class DnsProxy {
    private let pool: FakeIPPool
    private let hostsResolver = HostsResolver()
    /// 上游 DNS 地址（配置里的，或系统快照）
    /// MagicDNS：由隧道引擎自己回答的 zone。返回 nil 表示不属于任何引擎。
    /// 命中时返回真实虚拟地址，**不分配假 IP**——否则应用连到假 IP，
    /// mesh 里的虚拟地址永远用不上。
    var magicAnswer: ((Data) -> Data?)?

    private var upstreams: [String]
    /// 上游列表与健康缓存由并发 DNS 查询和 UI 消息同时访问，必须加锁。
    private let upstreamsLock = NSLock()
    private let healthQueue = DispatchQueue(label: "dns.upstream.health", qos: .utility)
    private var healthRefreshScheduled = false
    private let workQueue = DispatchQueue(label: "dns.proxy", qos: .userInitiated, attributes: .concurrent)

    /// 判定「这个域名该不该走隧道」。返回 true 才分配假 IP。
    ///
    /// 为什么必须在 DNS 阶段判定：假 IP 只对「在用户态重建连接」的
    /// 出口可行（SDP / TS / WG）。DIRECT 的回程由内核直接收发，我们
    /// 改不到源地址，应用会因为「回包来源与自己连的地址不符」而 RST。
    /// 所以直连的域名必须返回真实 IP，让它根本不进隧道。
    /// DNS 阶段的处置决定
    enum Decision {
        /// 分配假 IP，走隧道
        case proxy
        /// 返回 0.0.0.0，应用直接连不上
        case reject
        /// 返回真实 IP，由数据面按 IP 规则处理
        case pass
    }

    var decide: ((_ domain: String, _ port: UInt16?) -> Decision)?

    /// MITM 解密名单判定：true 表示这个域名会被 MITM 解密。
    /// 命中时对 HTTPS(65) 查询回 NODATA，剥掉 ECHConfig——否则客户端用
    /// ECH 加密 SNI，MITM 解不开，只能透传。只影响解密名单内的域名。
    private var echStripPredicate: ((String) -> Bool)?
    private let echLock = NSLock()

    /// 域名分流策略（最长后缀优先）；nil/空表示全部用默认上游。
    private var policy: DNSPolicy?
    private let policyLock = NSLock()

    /// fallback 上游与污染判定；空/关闭时不影响原路径。
    private var fallbackServers: [String] = []
    private var fallbackFilter = DNSFallbackFilter()
    private var geoipIsCN: ((String) -> Bool)?
    private let fallbackLock = NSLock()

    func setFallback(servers: [String], filter: DNSFallbackFilter,
                     geoipIsCN: ((String) -> Bool)?) {
        fallbackLock.lock()
        fallbackServers = servers
        fallbackFilter = filter
        self.geoipIsCN = geoipIsCN
        fallbackLock.unlock()
    }

    private func fallbackSnapshot()
        -> (servers: [String], filter: DNSFallbackFilter,
            geoipIsCN: ((String) -> Bool)?) {
        fallbackLock.lock(); defer { fallbackLock.unlock() }
        return (fallbackServers, fallbackFilter, geoipIsCN)
    }

    /// 应答是否像被污染；调用方只在没有命中 nameserver-policy 时调用。
    private func shouldFallback(domain: String, response: Data) -> Bool {
        let snapshot = fallbackSnapshot()
        guard !snapshot.servers.isEmpty else { return false }
        if snapshot.filter.matchesDomain(domain) { return true }
        let answers = DnsMessage.parseAnswers(response)
        guard !answers.isEmpty else { return false }
        if answers.contains(where: { snapshot.filter.contains(ip: $0.ip) }) {
            return true
        }
        if snapshot.filter.geoip, let isCN = snapshot.geoipIsCN {
            return answers.contains { !isCN($0.ip) }
        }
        return false
    }

    /// 依次问 fallback 上游；全失败返回 nil，调用方保留主应答。
    private func askFallback(query: Data, domain: String) -> Data? {
        let servers = fallbackSnapshot().servers
        for server in servers {
            guard let data = Self.ask(server: server, query: query,
                                      timeout: max(1, Int(ceil(queryDeadline))))
            else {
                noteUpstream(server, success: false, domain: domain)
                continue
            }
            noteUpstream(server, success: true, domain: domain)
            if Self.containsFakeAddress(data) { continue }
            Diag.log("dns", "污染判定命中，改用 fallback \(server)（域名 \(domain)）")
            return data
        }
        Diag.log("dns", "fallback 全部失败，保留主应答（域名 \(domain)）")
        return nil
    }

    func setPolicy(_ policy: DNSPolicy?) {
        policyLock.lock(); self.policy = policy; policyLock.unlock()
    }

    private func policyServers(for domain: String) -> [String]? {
        policyLock.lock()
        let snapshot = policy
        policyLock.unlock()
        return snapshot?.servers(for: domain)
    }

    func setECHStripPredicate(_ predicate: ((String) -> Bool)?) {
        echLock.lock(); echStripPredicate = predicate; echLock.unlock()
    }

    private func shouldStripECH(_ domain: String) -> Bool {
        echLock.lock()
        let predicate = echStripPredicate
        echLock.unlock()
        return predicate?(domain) ?? false
    }

    /// 连续失败次数达到这个值就熔断。
    /// 取值偏小：宁可误熔断（退回系统 DNS，用户还能上网），
    /// 也不要让整机解析长时间不可用。
    private static let failureThreshold = 5

    /// 连续上游失败计数
    private var consecutiveFailures = 0
    private let failureLock = NSLock()
    /// 单次查询整体 deadline（秒），由运行配置覆盖。
    private var queryDeadline: TimeInterval = 2
    /// 单上游失败后的冷却时长（秒）。
    private var upstreamCooldownSeconds: TimeInterval = 30
    /// 是否允许在没有任何可用上游时回落物理 DNS。默认关闭：
    /// 回落会改变 DNS 隐私边界，必须由用户显式开启。
    private var fallbackPhysical = false
    private var physicalUpstreams: [String] = []
    /// 单上游冷却：失败后 30 秒内不再使用；到期后半开重试。
    /// 不再用“连续 N 次失败关闭整个 DNS 接管”的全局策略。
    private var upstreamCooldown: [String: (failures: Int, until: Date)] = [:]
    private let cooldownLock = NSLock()

    /// 熔断回调：由 PacketDispatcher 注入，用于把 DNS 退回系统设置。
    /// 触发后本对象应被视为不可用，调用方负责重建。
    var onCircuitBreak: ((_ reason: String) -> Void)?

    /// 记录一次成功/失败，必要时熔断。
    private func noteResult(success: Bool, domain: String) {
        failureLock.lock()
        if success {
            consecutiveFailures = 0
            failureLock.unlock()
            return
        }
        consecutiveFailures += 1
        let n = consecutiveFailures
        failureLock.unlock()

        if n >= Self.failureThreshold {
            // 只触发一次：把计数清零，避免反复回调
            failureLock.lock(); consecutiveFailures = 0; failureLock.unlock()
            Diag.log("dns", "连续 \(n) 次上游失败，熔断：退回系统 DNS")
            onCircuitBreak?("连续 \(n) 次上游失败（最后域名 \(domain)）")
        }
    }

    init(pool: FakeIPPool, upstreams: [String]) {
        self.pool = pool
        self.upstreams = upstreams
    }

    /// 网络路径变化后清空上游冷却/失败计数：旧路径上的失败对新路径无效。
    func resetUpstreamHealth() {
        cooldownLock.lock(); upstreamCooldown.removeAll(); cooldownLock.unlock()
        failureLock.lock(); consecutiveFailures = 0; failureLock.unlock()
        Diag.log("dns", "网络路径变化，清空上游冷却")
    }

    func setHosts(_ entries: [(host: String, value: String)], readEtcHosts: Bool) {
        hostsResolver.configure(entries: entries, readEtcHosts: readEtcHosts)
    }

    func setUpstreams(_ list: [String]) {
        guard !list.isEmpty else { return }
        upstreamsLock.lock()
        upstreams = list
        usableUpstreams = nil
        upstreamsCheckedAt = nil
        healthRefreshScheduled = false
        upstreamsLock.unlock()
        Diag.log("dns", "上游改为 \(list.joined(separator: ","))")
    }

    /// 处理一个 DNS 查询，结果通过 completion 回传（可能在后台线程）。
    /// 返回 nil 表示这个查询我们不管，交给调用方按普通流量处理。
    func handle(query: Data, completion: @escaping (Data?) -> Void) -> Bool {
        guard let (domain, qtype) = DnsMessage.parseQuestion(query) else { return false }

        // MagicDNS 优先：名字属于某个引擎的 zone 时由引擎回答真实地址。
        if let magicAnswer, let answer = magicAnswer(query) {
            Diag.log("dns", "MagicDNS 命中 \(domain)")
            completion(answer)
            return true
        }

        // MITM 解密名单里的域名：HTTPS(65) 查询直接回 NODATA。客户端拿不到
        // ECHConfig 就不会用 ECH，TLS 握手里的 SNI 保持明文，MITM 才能解密。
        // 其它 SvcParam（h3 提示等）一并丢掉——MITM 本来就会阻断 QUIC。
        if qtype == 65, shouldStripECH(domain),
           let nodata = DnsMessage.noDataResponse(query) {
            Diag.log("dns", "\(domain) HTTPS → NODATA（MITM 解密名单，剥离 ECH）")
            completion(nodata)
            return true
        }

        // 静态 [Host] 与 /etc/hosts 优先于上游查询。
        let hostHit = hostsResolver.lookup(domain)
        let decision = decide?(domain, nil) ?? .pass

        if case .ipv4(let ips) = hostHit, let firstIP = ips.first {
            if qtype == 28, let nodata = DnsMessage.noDataResponse(query) {
                Diag.log("dns", "\(domain) AAAA → NODATA（Hosts 仅 IPv4）")
                completion(nodata)
                return true
            }
            if qtype == 1 {
                if decision == .reject,
                   let null = DnsMessage.rewriteARecord(query, ip: "0.0.0.0", ttl: 10) {
                    Diag.log("dns", "\(domain) ⇒ 已拦截（0.0.0.0）")
                    completion(null)
                    return true
                }
                if decision == .proxy, let fake = pool.allocate(domain: domain) {
                    pool.setRealIPs(domain: domain, ips: ips)
                    if let fakeResp = DnsMessage.rewriteARecord(query, ip: fake) {
                        Diag.log("dns", "Hosts 命中 \(domain) ⇒ 假IP \(fake) (真实 \(firstIP))")
                        completion(fakeResp)
                        return true
                    }
                }
                if let resp = DnsMessage.rewriteARecord(query, ip: firstIP, ttl: 60) {
                    Diag.log("dns", "Hosts 命中 \(domain) → \(ips.joined(separator: ","))")
                    completion(resp)
                    return true
                }
            }
        }

        // 只伪造 A 记录。AAAA 原样转发：伪造 IPv6 会让应用优先走 v6，
        // 而假 IP 池只有 v4，等于绕过规则。
        //
        // 是否伪造还要看规则：直连的域名返回真实 IP，让它完全不进隧道。
        // 端口在 DNS 阶段拿不到（DNS 不携带端口），按 nil 判定——规则里
        // 带 PORT 条件的会被跳过，由分类器在数据面再判一次。
        // 三态决策：走隧道（分配假 IP）、拦截（回 0.0.0.0）、放行（真实 IP）。
        //
        // 拦截必须在 DNS 层做：如果把真实 IP 交给应用，数据面再按 IP 拦
        // 就已经晚了一步——连接会先建立起来，回 RST 只能算补救。直接给
        // 0.0.0.0 让应用连不上，是最干脆的拒绝。
        // 代理域只有 IPv4 fake-IP。AAAA 若返回真实 IPv6，应用会优先走 v6，
        // 既绕过 fake-IP 规则，又可能在 TUN 里干等超时才回退 IPv4。
        // 直接返回 NODATA，让应用使用 A 记录。
        if qtype == 28, decision == .proxy,
           let nodata = DnsMessage.noDataResponse(query) {
            Diag.log("dns", "\(domain) AAAA → NODATA（代理域仅 IPv4 fake-IP）")
            completion(nodata)
            return true
        }
        let wantsFake = (qtype == 1) && (decision == .proxy)
        // 直连域名拿到的地址必须是真的：假 IP 段里的地址是不可路由的本机
        // 标记，应用连过去只会进我们自己的 utun，而 DIRECT 无法从隧道里
        // 发出去（这正是「直连超时」的根因）。上游若返回假 IP 段地址
        // （典型：上游本身是另一套 fake-IP DNS），这条应答不能用。
        let rejectFakeAnswers = (decision == .pass)

        let overrideServers: [String]?
        if case .upstream(let customServer) = hostHit {
            overrideServers = [customServer]
        } else {
            overrideServers = nil
        }

        // 单次查询的硬超时。
        //
        // 由 queryUpstream 用一次性令牌保证只回调一次：上游可能并发返回
        // 多个结果，超时后也可能有迟到者。没有这个令牌，completion 会被
        // 调用多次，或者干脆一次都不调用（应用侧干等十几秒）。
        let once = Once()

        // 兜底计时器：无论上游发生什么，2 秒后必有结果回给应用。
        // 回 nil 让调用方构造 SERVFAIL —— 明确失败远好过无限等待。
        let timer = DispatchWorkItem { [weak self] in
            guard once.claim() else { return }
            Diag.log("dns", "查询超时 \(domain)")
            self?.noteResult(success: false, domain: domain)
            completion(nil)
        }
        workQueue.asyncAfter(deadline: .now() + queryDeadline, execute: timer)

        queryUpstream(query, domain: domain, rejectFakeAnswers: rejectFakeAnswers,
                      overrideServers: overrideServers) { [weak self] response in
            guard let self else { return }
            guard once.claim() else { return }
            timer.cancel()

            guard let response else {
                Diag.log("dns", "上游无响应 \(domain)")
                self.noteResult(success: false, domain: domain)
                completion(nil)
                return
            }
            self.noteResult(success: true, domain: domain)
            if decision == .reject {
                if let null = DnsMessage.rewriteARecord(query, ip: "0.0.0.0", ttl: 10) {
                    Diag.log("dns", "\(domain) ⇒ 已拦截（0.0.0.0）")
                    completion(null)
                    return
                }
            }
            let answers = DnsMessage.parseAnswers(response)
            let realIPs = answers.map(\.ip)
            if !realIPs.isEmpty {
                Diag.log("dns", "\(domain) → \(realIPs.joined(separator: ","))")
            }
            if wantsFake, !realIPs.isEmpty {
                guard let fake = self.pool.allocate(domain: domain) else {
                    // 池满：明确失败，不回收活跃地址。
                    completion(nil)
                    return
                }
                self.pool.setRealIPs(domain: domain, ips: realIPs)
                if let fakeResp = DnsMessage.rewriteARecord(query, ip: fake) {
                    Diag.log("dns", "\(domain) ⇒ 假IP \(fake) (真实 \(realIPs.first ?? "?"))")
                    completion(fakeResp)
                    return
                }
                Diag.log("dns", "\(domain) 改写失败，回原始响应")
            }
            completion(response)
        }
        return true
    }

    /// 给本地代理的规则匹配用：按配置的上游解析一个 A 记录，返回网络序 IPv4。
    ///
    /// 这条路径不走假 IP（本地代理拿到的是域名，不是 DNS 客户端），
    /// 也不写 DNS 缓存；调用方（LocalProxyServer）自己做短缓存。
    /// 上游查询复用 `ask`，UDP/TCP 都绑物理网卡，DoH/DoT/DoQ 也走
    /// requiredInterface，避免规则解析被自己的 utun 吸回。
    func resolveDirectIPv4(_ host: String, timeout: Int = 1) -> UInt32? {
        guard !host.isEmpty else { return nil }
        let hostHit = hostsResolver.lookup(host)
        let overrideServers: [String]?
        switch hostHit {
        case .ipv4(let ips):
            if let first = ips.first, let ip = IPPrefix.parseIP(first) {
                return ip
            }
            overrideServers = nil
        case .upstream(let srv):
            overrideServers = [srv]
        case .none:
            overrideServers = nil
        }
        let servers = overrideServers ?? policyServers(for: host) ?? activeUpstreams()
        guard !servers.isEmpty else { return nil }
        let query = DnsMessage.buildQuery(host)
        let deadline = Date().addingTimeInterval(1.5)
        for server in servers {
            if Date() >= deadline { break }
            guard let response = Self.ask(server: server, query: query, timeout: timeout)
            else { continue }
            for answer in DnsMessage.parseAnswers(response) {
                // 上游如果本身也是 fake-IP DNS，不能把假地址当规则输入。
                if answer.ip.hasPrefix(FakeIPPool.networkPrefix) { continue }
                if let ip = IPPrefix.parseIP(answer.ip) { return ip }
            }
        }
        return nil
    }

    func metrics() -> [String: Any] {
        upstreamsLock.lock()
        let all = upstreams
        let healthy = usableUpstreams ?? []
        let checked = upstreamsCheckedAt?.timeIntervalSince1970 ?? 0
        let refreshing = healthRefreshScheduled
        upstreamsLock.unlock()
        var cooling: [[String: Any]] = []
        cooldownLock.lock()
        let now = Date()
        for (server, entry) in upstreamCooldown where entry.until > now {
            cooling.append([
                "server": server,
                "failures": entry.failures,
                "retryIn": Int(entry.until.timeIntervalSince(now).rounded(.up)),
            ])
        }
        cooldownLock.unlock()
        cooling.sort { (($0["server"] as? String) ?? "") < (($1["server"] as? String) ?? "") }
        return ["upstreams": all, "healthy": healthy,
                "checkedAt": checked, "refreshing": refreshing,
                "fakeIPCount": pool.count,
                "fakeIPCapacity": FakeIPPool.capacity,
                "cooling": cooling]
    }

    /// 向配置的上游发查询。必须走物理网卡——若查询自己又进隧道会死循环。
    /// 探测哪些上游当前可用。
    ///
    /// 背景：Tailscale 的 MagicDNS（100.100.100.100）只在 TS 隧道连通时
    /// 可用。TS 没启用时它是个黑洞——并发查询虽不会被它拖住，但它每次
    /// 都占用一个 socket 和 2 秒超时，白白消耗资源。
    ///
    /// 结果缓存 60 秒，避免每次查询都探测。
    private var usableUpstreams: [String]?
    private var upstreamsCheckedAt: Date?

    private func activeUpstreams() -> [String] {
        upstreamsLock.lock()
        let snapshot = upstreams
        let cached = usableUpstreams
        let at = upstreamsCheckedAt
        let needsRefresh = at == nil || Date().timeIntervalSince(at!) >= 60
        let shouldSchedule = needsRefresh && !healthRefreshScheduled
        if shouldSchedule { healthRefreshScheduled = true }
        upstreamsLock.unlock()

        if shouldSchedule {
            scheduleHealthRefresh(snapshot)
        }
        // 有健康缓存就优先用；没有/过期时**立即返回全部上游**，把探测
        // 放到 healthQueue，绝不能在 pump/readPackets 线程上阻塞 1–N 秒。
        if let cached, !cached.isEmpty { return cached }
        return snapshot
    }

    private func scheduleHealthRefresh(_ servers: [String]) {
        healthQueue.async { [weak self] in
            var good: [String] = []
            for server in servers {
                if let probe = Self.ask(server: server, query: Self.probeQuery(), timeout: 1) {
                    _ = probe
                    good.append(server)
                }
            }
            guard let self else { return }
            self.upstreamsLock.lock()
            self.usableUpstreams = good
            self.upstreamsCheckedAt = Date()
            self.healthRefreshScheduled = false
            let current = self.upstreams
            self.upstreamsLock.unlock()
            if good.isEmpty {
                Diag.log("dns", "上游全部不可达，暂用原列表")
            } else if good.count != current.count {
                Diag.log("dns", "可用上游: \(good.joined(separator: ","))")
            }
        }
    }

    /// 探测用查询报文：查一个必定存在的域名
    private static func probeQuery() -> Data {
        DnsMessage.buildQuery("www.apple.com")
    }

    /// 向上游发查询，**完全异步**。
    ///
    /// 上一版用 DispatchGroup.wait 在串行队列里阻塞等结果——队列被占住，
    /// 迟到的回复回调要排到它后面，于是永远等不到。表现就是接管 DNS
    /// 之后全系统解析超时。
    ///
    /// 这一版不阻塞任何队列：每个上游一个 global 任务，谁先回来用谁，
    /// 用过的令牌保证只回调一次。
    func setFallbackPhysical(_ enabled: Bool, servers: [String]) {
        fallbackPhysical = enabled
        physicalUpstreams = servers.filter { !$0.hasPrefix("198.18.") }
        Diag.log("dns", "物理 DNS 回落 \(enabled ? "开启" : "关闭")（\(physicalUpstreams.count) 个服务器）")
    }

    func setTiming(deadline: TimeInterval?, cooldown: TimeInterval?) {
        if let deadline, deadline > 0.2 { queryDeadline = deadline }
        if let cooldown, cooldown > 1 { upstreamCooldownSeconds = cooldown }
        Diag.log("dns", "DNS 时间参数 deadline=\(queryDeadline)s cooldown=\(upstreamCooldownSeconds)s")
    }

    private func upstreamAllowed(_ server: String) -> Bool {
        cooldownLock.lock(); defer { cooldownLock.unlock() }
        guard let entry = upstreamCooldown[server] else { return true }
        return Date() >= entry.until
    }

    private func noteUpstream(_ server: String, success: Bool, domain: String) {
        cooldownLock.lock()
        if success {
            upstreamCooldown.removeValue(forKey: server)
            cooldownLock.unlock()
        } else {
            let failures = (upstreamCooldown[server]?.failures ?? 0) + 1
            let until = Date().addingTimeInterval(upstreamCooldownSeconds)
            upstreamCooldown[server] = (failures, until)
            cooldownLock.unlock()
            Diag.log("dns", "上游 \(server) 失败 \(failures) 次，冷却 \(Int(upstreamCooldownSeconds))s（域名 \(domain)）")
        }
    }

    private func queryUpstream(_ query: Data, domain: String,
                               rejectFakeAnswers: Bool,
                               overrideServers: [String]? = nil,
                               completion: @escaping (Data?) -> Void) {
        // 域名分流：[Host] server: 优先，其次 nameserver-policy，最后默认上游。
        let policyTargets = overrideServers ?? policyServers(for: domain)
        let policyMatched = policyTargets != nil
        let all = policyTargets ?? activeUpstreams()
        let cooled = all.filter { upstreamAllowed($0) }
        // 全部在冷却中时只放一个“最早到期”的上游做半开探测，避免每次
        // 查询都把整组冷却中的上游全部重试。
        var targets = cooled
        if targets.isEmpty {
            let probe = all.min {
                let a = upstreamCooldown[$0]?.until ?? .distantPast
                let b = upstreamCooldown[$1]?.until ?? .distantPast
                return a < b
            }
            if let probe {
                targets = [probe]
                Diag.log("dns", "全部上游冷却中，半开探测 \(probe)（域名 \(domain)）")
            }
        }
        if targets.isEmpty, fallbackPhysical, !physicalUpstreams.isEmpty {
            targets = physicalUpstreams
            Diag.log("dns", "无可用加密上游，回落物理 DNS（域名 \(domain)）")
        }
        guard !targets.isEmpty else { completion(nil); return }

        let once = Once()
        for server in targets {
            DispatchQueue.global(qos: .userInitiated).async {
                guard let data = Self.ask(server: server, query: query,
                                          timeout: max(1, Int(ceil(self.queryDeadline)))) else {
                    self.noteUpstream(server, success: false, domain: domain)
                    return
                }
                self.noteUpstream(server, success: true, domain: domain)
                if rejectFakeAnswers, Self.containsFakeAddress(data) {
                    Diag.log("dns", "上游 \(server) 对 \(domain) 返回假 IP 段地址，丢弃")
                    return
                }
                if !policyMatched,
                   self.shouldFallback(domain: domain, response: data) {
                    let fallback = self.askFallback(query: query, domain: domain)
                    guard once.claim() else { return }
                    completion(fallback ?? data)
                    return
                }
                guard once.claim() else { return }
                completion(data)
                _ = domain
            }
        }
        // 所有上游都失败时也要回调一次，否则调用方只能等超时计时器
        DispatchQueue.global().asyncAfter(deadline: .now() + queryDeadline + 1) {
            guard once.claim() else { return }
            completion(nil)
        }
    }

    /// 应答里是否含本机假 IP 池的地址（198.18.0.0/16，零 String 分配）。
    private static func containsFakeAddress(_ response: Data) -> Bool {
        DnsMessage.containsFakeIPv4Answer(response)
    }

    private final class DoHState: @unchecked Sendable {
        let lock = NSLock(); let sem = DispatchSemaphore(value: 0)
        var sent = false, finished = false
        var buffer = Data(); var result: Data?
        func finish(_ d: Data?) {
            lock.lock(); if finished { lock.unlock(); return }
            finished = true; result = d; lock.unlock(); sem.signal()
        }
        func parseHTTP() -> Data? {
            lock.lock(); defer { lock.unlock() }
            let sep = Data([13,10,13,10])
            guard let r = buffer.range(of: sep) else { return nil }
            let head = String(data: buffer[..<r.lowerBound], encoding: .utf8) ?? ""
            guard head.hasPrefix("HTTP/1.1 200") || head.hasPrefix("HTTP/1.0 200") else { return nil }
            var body = Data(buffer[r.upperBound...])
            var len: Int?
            for line in head.components(separatedBy: "\r\n") {
                if line.lowercased().hasPrefix("content-length:") {
                    len = Int(line.split(separator: ":")[1].trimmingCharacters(in: .whitespaces))
                }
            }
            if let n = len, body.count >= n { return Data(body.prefix(n)) }
            return nil
        }
    }

    private static func askDoH(server: String, query: Data, timeout: Int) -> Data? {
        guard let url = URL(string: server), let host = url.host, !host.isEmpty,
              let iface = PhysicalPath.shared.interface else { return nil }
        let path = url.path.isEmpty ? "/dns-query" : url.path
        let tls = NWProtocolTLS.Options()
        sec_protocol_options_set_tls_server_name(tls.securityProtocolOptions, host)
        let tcp = NWProtocolTCP.Options(); tcp.noDelay = true
        let params = NWParameters(tls: tls, tcp: tcp)
        params.requiredInterface = iface
        let port = NWEndpoint.Port(rawValue: UInt16(url.port ?? 443)) ?? 443
        let conn = NWConnection(host: NWEndpoint.Host(host), port: port, using: params)
        let state = DoHState()
        conn.stateUpdateHandler = { st in
            switch st {
            case .ready:
                state.lock.lock(); if state.sent { state.lock.unlock(); return }
                state.sent = true; state.lock.unlock()
                var req = "POST \(path) HTTP/1.1\r\nHost: \(host)\r\n"
                req += "Content-Type: application/dns-message\r\n"
                req += "Accept: application/dns-message\r\n"
                req += "Content-Length: \(query.count)\r\nConnection: close\r\n\r\n"
                var data = Data(req.utf8); data.append(query)
                conn.send(content: data, completion: .contentProcessed { error in
                    if error != nil { state.finish(nil); conn.cancel(); return }
                    func readOnce() {
                        conn.receive(minimumIncompleteLength: 1, maximumLength: 65535) {
                            d, _, complete, _ in
                            if let d { state.lock.lock(); state.buffer.append(d); state.lock.unlock() }
                            if let body = state.parseHTTP() { state.finish(body); conn.cancel(); return }
                            if complete { state.finish(nil); conn.cancel(); return }
                            readOnce()
                        }
                    }
                    readOnce()
                })
            case .failed(let e):
                Diag.log("dns", "DoH 连接失败 \(host): \(e)")
                state.finish(nil); conn.cancel()
            default: break
            }
        }
        conn.start(queue: .global(qos: .utility))
        _ = state.sem.wait(timeout: .now() + TimeInterval(timeout + 1))
        conn.cancel()
        guard let r = state.result, validResponse(r, query: query) else { return nil }
        return r
    }

    /// 向 DoT 上游发一次查询。
    ///
    /// 真正的连接复用、事务 ID 重映射与流水线在 `DoTConnectionPool`：这里
    /// 只解析上游串并做最后的响应校验。保持同步返回，调用方（健康探测、
    /// 直连解析、查询分流）语义不变。
    ///
    /// 可见性从 private 放宽到 internal 是**测试 seam**：自检直接编译本文件
    /// 后调用同一条生产路径，不另写一份 DoT 客户端。生产语义不变。
    static func askDoT(server: String, query: Data, timeout: Int) -> Data? {
        guard let endpoint = DoTEndpoint.parse(server) else { return nil }
        let result = DoTConnectionPool.shared.query(
            endpoint: endpoint, query: query,
            timeout: TimeInterval(max(1, timeout)))
        guard let result, validResponse(result, query: query) else {
            Diag.log("dns", "DoT 无有效响应 \(endpoint.label)")
            return nil
        }
        return result
    }

    // MARK: - DoQ（DNS over QUIC，RFC 9250）

    /// DoQ 的同步等待盒：async 交换任务与同步的 `ask` 调用方之间传结果。
    ///
    /// `ask` 的契约是同步返回（DoT/DoH 用 semaphore 等回调），而
    /// Network.framework 的 QUIC 只有 async 接口，两边用这个盒子对接。
    private final class DoQWait: @unchecked Sendable {
        private let lock = NSLock()
        private let sem = DispatchSemaphore(value: 0)
        private var result: Data?
        private var finished = false

        func finish(_ data: Data?) {
            lock.lock()
            if finished { lock.unlock(); return }
            finished = true
            result = data
            lock.unlock()
            sem.signal()
        }

        /// 等交换结果。返回 `(是否在时限内完成, 结果)`：超时和「完成但失败」
        /// 要分开，否则日志里分不清是没等到还是服务端回了错。
        func wait(_ seconds: TimeInterval) -> (completed: Bool, data: Data?) {
            guard sem.wait(timeout: .now() + seconds) == .success else {
                return (false, nil)
            }
            lock.lock(); defer { lock.unlock() }
            return (true, result)
        }
    }

    /// DoQ 查询：一条 QUIC 连接、一条双向流，流里是「2 字节大端长度 + 报文」。
    ///
    /// 上游格式 `quic://host[:port]`（默认 853）。ALPN 固定 `doq`：
    /// RFC 9250 只定义了这一个，错用 `h3` 服务端会直接拒绝握手。
    ///
    /// 同步返回：外层用信号量等 async 交换，硬超时 `timeout + 1` 秒，
    /// 保证这一步不会把 DNS 查询线程卡超过预算。
    static func askDoQ(server: String, query: Data, timeout: Int) -> Data? {
        guard let url = URL(string: server), let host = url.host, !host.isEmpty else {
            Diag.log("dns", "DoQ 地址无效: \(server)")
            return nil
        }
        // 端口越界（如 `quic://host:70000`）时 UInt16(...) 会直接 trap，
        // 必须用 exact 转换后按「非法地址」失败。
        guard let portNumber = UInt16(exactly: url.port ?? 853),
              let port = NWEndpoint.Port(rawValue: portNumber) else {
            Diag.log("dns", "DoQ 端口无效: \(server)")
            return nil
        }
        guard let iface = PhysicalPath.shared.interface else {
            Diag.log("dns", "DoQ 无物理接口: \(server)")
            return nil
        }

        // 上游域名不能交给 NE 自己的 DNS 解析：fake-IP 会把上游解析成
        // 198.18.x.x，QUIC 连过去直接被隧道吞掉。这里用直连 UDP DNS
        // bootstrap 出真实 IPv4，再用该 IP 建 QUIC；TLS SNI 仍用域名。
        guard let address = resolveDoQBootstrap(host: host, iface: iface,
                                                timeout: max(2, timeout)) else {
            Diag.log("dns", "DoQ bootstrap 解析失败 \(host)")
            return nil
        }
        guard let data = askDoQSync(host: host, address: address, port: port,
                                    iface: iface, query: query, timeout: timeout),
              validDoQResponse(data, query: query) else {
            Diag.log("dns", "DoQ 无有效响应 \(host):\(port.rawValue)")
            return nil
        }
        return data
    }

    /// 直连 UDP DNS 解析 DoQ 上游域名，跳过 NE 自己的 fake-IP 路径。
    private static func resolveDoQBootstrap(host: String, iface: NWInterface,
                                            timeout: Int) -> String? {
        if IPv4Address(host) != nil { return host }
        let query = DnsMessage.buildQuery(host)
        let state = DoQBootstrapState()
        let params = NWParameters.udp
        params.requiredInterface = iface
        let conn = NWConnection(host: NWEndpoint.Host("223.5.5.5"),
                                port: 53, using: params)
        state.conn = conn
        conn.stateUpdateHandler = { st in
            switch st {
            case .ready:
                conn.send(content: query, completion: .contentProcessed { error in
                    if error != nil { state.finish(nil); return }
                    conn.receive(minimumIncompleteLength: 1, maximumLength: 4096) {
                        data, _, _, _ in
                        state.finish(data)
                    }
                })
            case .failed:
                state.finish(nil)
            default:
                break
            }
        }
        conn.start(queue: .global(qos: .utility))
        _ = state.sem.wait(timeout: .now() + TimeInterval(timeout))
        conn.cancel()
        guard let response = state.result else { return nil }
        let answers = DnsMessage.parseAnswers(response)
        return answers.first(where: { IPv4Address($0.ip) != nil })?.ip
    }

    private final class DoQBootstrapState: @unchecked Sendable {
        let sem = DispatchSemaphore(value: 0)
        let lock = NSLock()
        var result: Data?
        var finished = false
        weak var conn: NWConnection?
        func finish(_ data: Data?) {
            lock.lock(); if finished { lock.unlock(); return }
            finished = true; result = data; lock.unlock(); sem.signal()
        }
    }

    /// 旧 NWProtocolQUIC：一条 NWConnection 就是一条双向流，正好够 DoQ。
    /// 新 NetworkConnection<QUIC> 无法指定 TLS SNI，连 bootstrap IP 时证书
    /// 校验会按 IP 做，所以必须用旧 API 的 securityProtocolOptions。
    private static func askDoQSync(host: String, address: String,
                                   port: NWEndpoint.Port, iface: NWInterface,
                                   query: Data, timeout: Int) -> Data? {
        guard query.count <= 0xFFFF else { return nil }
        let options = NWProtocolQUIC.Options(alpn: ["doq"])
        options.idleTimeout = max(2_000, timeout * 1_000)
        sec_protocol_options_set_tls_server_name(
            options.securityProtocolOptions, host)
        let params = NWParameters(quic: options)
        params.requiredInterface = iface
        let conn = NWConnection(host: NWEndpoint.Host(address),
                                port: port, using: params)
        let state = DoQStreamState()
        state.conn = conn
        conn.stateUpdateHandler = { st in
            switch st {
            case .ready:
                var framed = Data([UInt8(query.count >> 8), UInt8(query.count & 0xFF)])
                framed.append(query)
                conn.send(content: framed, contentContext: .finalMessage,
                          isComplete: true, completion: .contentProcessed { error in
                    if error != nil { state.finish(nil); return }
                    conn.receive(minimumIncompleteLength: 2, maximumLength: 2) {
                        head, _, _, _ in
                        guard let head, head.count == 2 else { state.finish(nil); return }
                        let length = Int(head[0]) << 8 | Int(head[1])
                        guard length >= 12 else { state.finish(nil); return }
                        conn.receive(minimumIncompleteLength: length,
                                     maximumLength: length) { body, _, _, _ in
                            state.finish(body)
                        }
                    }
                })
            case .failed:
                state.finish(nil)
            default:
                break
            }
        }
        conn.start(queue: .global(qos: .utility))
        _ = state.sem.wait(timeout: .now() + TimeInterval(timeout))
        conn.cancel()
        return state.result
    }

    private final class DoQStreamState: @unchecked Sendable {
        let sem = DispatchSemaphore(value: 0)
        let lock = NSLock()
        var result: Data?
        var finished = false
        weak var conn: NWConnection?
        func finish(_ data: Data?) {
            lock.lock(); if finished { lock.unlock(); return }
            finished = true; result = data; lock.unlock(); sem.signal()
        }
    }

    /// DoQ 响应校验：事务 ID、QR 位之外，问题区也要与查询一致。
    ///
    /// 一条流只承载一次查询，理论上不会串包；但服务端仍可能回错误报文，
    /// 对不上的应答不能交给应用——那是别人查询的答案。
    private static func validDoQResponse(_ data: Data, query: Data) -> Bool {
        guard validResponse(data, query: query) else { return false }
        guard let answered = DnsMessage.parseQuestion(data),
              let asked = DnsMessage.parseQuestion(query) else { return false }
        return answered.name.lowercased() == asked.name.lowercased()
            && answered.qtype == asked.qtype
    }

    /// 向单个上游发一次查询（同步、带 socket 超时）。
    /// internal 是测试 seam：自检直接驱动同一条生产路径，不复制实现。
    static func ask(server: String, query: Data, timeout: Int = 2) -> Data? {
        if server.hasPrefix("tls://") {
            return askDoT(server: server, query: query, timeout: timeout)
        }
        if server.hasPrefix("https://") {
            return askDoH(server: server, query: query, timeout: timeout)
        }
        if server.hasPrefix("quic://") {
            return askDoQ(server: server, query: query, timeout: timeout)
        }
        let fd = socket(AF_INET, SOCK_DGRAM, 0)
        guard fd >= 0 else { return nil }
        defer { close(fd) }

        // 上游查询必须从物理网卡出去。虽然 buildSettings 已经把每个上游
        // 加进 excludedRoutes，但接口绑定是更强的保证：即使隧道将来接管
        // 了默认路由，这条查询也不会被自己的 utun 吸回来。
        PhysicalPath.bind(fd)

        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = in_port_t(53).bigEndian
        guard inet_pton(AF_INET, server, &addr.sin_addr) == 1 else { return nil }

        var tv = timeval(tv_sec: timeout, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        let sent = withUnsafePointer(to: &addr) { p in
            p.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                query.withUnsafeBytes { buf in
                    sendto(fd, buf.baseAddress, buf.count, 0, sa,
                           socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
        }
        guard sent == query.count else { return nil }

        var resp = [UInt8](repeating: 0, count: 4096)
        let n = recv(fd, &resp, resp.count, 0)
        guard n >= 12 else { return nil }
        let data = Data(resp[0..<n])
        guard validResponse(data, query: query) else { return nil }
        // TC=1：UDP 应答被截断，按 RFC 1035 用 TCP 重试。
        if data[2] & 0x02 != 0 {
            return askTCP(server: server, query: query, timeout: timeout)
        }
        return data
    }

    /// 校验 transaction ID 与 QR 位；不匹配的迟到/串包直接丢弃。
    private static func validResponse(_ data: Data, query: Data) -> Bool {
        guard data.count >= 12, query.count >= 2 else { return false }
        guard data[0] == query[0], data[1] == query[1] else { return false }
        return data[2] & 0x80 != 0
    }

    /// TCP DNS：2 字节长度前缀 + 报文。用于 TC=1 截断回退。
    static func askTCP(server: String, query: Data, timeout: Int) -> Data? {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return nil }
        defer { close(fd) }
        PhysicalPath.bind(fd)
        var one: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one,
                   socklen_t(MemoryLayout<Int32>.size))
        var tv = timeval(tv_sec: timeout, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = in_port_t(53).bigEndian
        guard inet_pton(AF_INET, server, &addr.sin_addr) == 1 else { return nil }
        let rc = withUnsafePointer(to: &addr) { p in
            p.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard rc == 0 else { return nil }

        var length = UInt16(query.count).bigEndian
        var framed = Data(bytes: &length, count: 2)
        framed.append(query)
        let sent = framed.withUnsafeBytes { buf -> Int in
            var off = 0
            while off < buf.count {
                let n = send(fd, buf.baseAddress!.advanced(by: off),
                             buf.count - off, 0)
                if n <= 0 { return off }
                off += n
            }
            return off
        }
        guard sent == framed.count else { return nil }

        func readN(_ n: Int) -> Data? {
            var out = Data()
            var buf = [UInt8](repeating: 0, count: n)
            while out.count < n {
                let r = recv(fd, &buf, n - out.count, 0)
                guard r > 0 else { return nil }
                out.append(contentsOf: buf[0..<r])
            }
            return out
        }
        guard let lenData = readN(2) else { return nil }
        let respLen = Int(lenData[0]) << 8 | Int(lenData[1])
        guard respLen >= 12, respLen <= 65535, let resp = readN(respLen) else { return nil }
        guard validResponse(resp, query: query) else { return nil }
        return resp
    }
}

/// 一次性令牌：保证 completion 只被调用一次。
///
/// DNS 查询会遇到「多个上游并发返回」和「超时后仍有迟到者」两种情况，
/// 没有这个令牌，completion 可能被调用多次（写回重复包）或一次都不
/// 被调用（应用干等）。两者都是必须避免的。
final class Once {
    private var done = false
    private let lock = NSLock()

    /// 抢占执行权；返回 true 表示本次调用是第一个，应该继续执行。
    func claim() -> Bool {
        lock.lock(); defer { lock.unlock() }
        if done { return false }
        done = true
        return true
    }
}
