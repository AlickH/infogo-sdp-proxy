import Foundation
import FlameShared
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
    /// 假 IPv6 网段（与 mihomo / sing-box 一致的业界事实标准）。
    static let fakeIPv6CIDR = "fdfe:dcba:9876::/64"
    static let fakeIPv6LocalAddress = "fdfe:dcba:9876::1/64"
    /// 前 64 位的数值形式，供热路径与 `IPv6Addr` 比较。
    static let fakeIPv6PrefixHi: UInt64 = 0xFDFE_DCBA_9876_0000
    /// DNS 服务器自己占用的地址，不参与分配
    static let dnsAddress = "198.18.0.2"
    /// 从 198.18.3.0 起分配，避开 .0（网络地址）、.1（网关占位）、
    /// .2（DNS 自己）。可用空间 198.18.3.0 ~ 198.18.255.255。
    private static let baseOffset: UInt32 = 0x0300
    static let capacity: UInt32 = 0x10000 - baseOffset
    /// 假 IPv6 低 32 位偏移起点（跳过 ::0 与 ::1），默认容量 65,536。
    private static let baseOffset6: UInt32 = 2
    static let capacity6: UInt32 = 65_536
    /// 池满时从链表尾向前扫描的最大步数（跳过活跃连接占用的假 IP）。
    private static let maxEvictScanSteps = 64

    private final class FakeIPNode {
        var domain: String
        let ip: String
        let ipU32: UInt32
        var realIPs: [String]
        var firstRealU32: UInt32?
        var expires: Date
        var lastUsedAt: TimeInterval
        var prev: FakeIPNode?
        weak var next: FakeIPNode?

        init(domain: String, ip: String, ipU32: UInt32, realIPs: [String],
             firstRealU32: UInt32?, expires: Date, lastUsedAt: TimeInterval) {
            self.domain = domain
            self.ip = ip
            self.ipU32 = ipU32
            self.realIPs = realIPs
            self.firstRealU32 = firstRealU32
            self.expires = expires
            self.lastUsedAt = lastUsedAt
        }
    }

    private final class FakeIPv6Node {
        var domain: String
        let offset: UInt32
        let ip6: [UInt8]
        var realIPs6: [String]
        var prev: FakeIPv6Node?
        weak var next: FakeIPv6Node?

        init(domain: String, offset: UInt32, ip6: [UInt8], realIPs6: [String] = []) {
            self.domain = domain
            self.offset = offset
            self.ip6 = ip6
            self.realIPs6 = realIPs6
        }
    }

    let poolCapacity: UInt32
    let poolCapacity6: UInt32
    private let lock = NSLock()
    /// 域名 → 假 IP 节点
    private var byDomain: [String: FakeIPNode] = [:]
    /// 假 IP → 假 IP 节点
    /// 网络字节序 IPv4 → 假 IP 节点：供 TUN 热路径零字符串分配反查。
    private var byFakeIPv4: [UInt32: FakeIPNode] = [:]
    private var head: FakeIPNode?
    private var tail: FakeIPNode?
    private var evictions: Int = 0

    // IPv6 假 IP 池（独立 O(1) LRU，与 IPv4 同构）
    private var byDomain6: [String: FakeIPv6Node] = [:]
    private var byOffset6: [UInt32: FakeIPv6Node] = [:]
    private var head6: FakeIPv6Node?
    private var tail6: FakeIPv6Node?
    private var cursor6: UInt32 = 0
    private var evictions6: Int = 0

    /// 可选活跃连接检查回调：返回 true 表示该网络序 IPv4 正被活跃流钉住，淘汰时跳过。
    var isIPInUse: ((UInt32) -> Bool)?
    /// 可选活跃 IPv6 连接检查回调：返回 true 表示该 16 字节假 IPv6 正被活跃流钉住，淘汰时跳过。
    var isIPv6InUse: (([UInt8]) -> Bool)?

    /// 分配游标。用「下一个未占用」而非自增计数：扩容与回收后
    /// 不会因为归零而把仍在用的地址分给别人。
    private var cursor: UInt32 = 0

    /// 地址有效期。只作为诊断/持久化字段保留。
    private let ttl: TimeInterval = 300

    /// 持久化文件：扩展重启后仍能识别应用缓存的假 IP。
    private let fileURL: URL?
    private let saveQueue = DispatchQueue(label: "com.alick.flame.fakeip.save")
    private var saveScheduled = false
    private var dirty = false
    /// 用量告警只记一次，避免池接近满时每条查询都写盘。
    private var warnedUsage = false

    init(capacity: UInt32 = FakeIPPool.capacity,
         capacity6: UInt32 = FakeIPPool.capacity6,
         fileURL: URL? = SharedStore.dataDirectory?.appendingPathComponent("fakeip.json")) {
        self.poolCapacity = max(1, min(capacity, Self.capacity))
        self.poolCapacity6 = max(1, min(capacity6, Self.capacity6))
        self.fileURL = fileURL
        loadFromDisk()
    }

    // MARK: - 双向链表（持 lock 调用，O(1) 零分配）

    @inline(__always)
    private func insertAtHeadLocked(_ node: FakeIPNode) {
        node.prev = nil
        node.next = head
        head?.prev = node
        head = node
        if tail == nil { tail = node }
    }

    @inline(__always)
    private func removeNodeLocked(_ node: FakeIPNode) {
        let p = node.prev
        let n = node.next
        if let p { p.next = n } else { head = n }
        if let n { n.prev = p } else { tail = p }
        node.prev = nil
        node.next = nil
    }

    @inline(__always)
    private func moveToHeadLocked(_ node: FakeIPNode) {
        guard head !== node else { return }
        removeNodeLocked(node)
        insertAtHeadLocked(node)
    }

    // MARK: - 分配

    /// 为域名分配（或复用）假 IP。
    ///
    /// 未满时顺序分配未占用槽位；池满时从 LRU 链表尾向前扫描（最多 64 步），
    /// 跳过活跃流占用的假 IP，淘汰最久未用的空闲地址复用，防止 65k 耗尽后永久 SERVFAIL。
    func allocate(domain: String) -> String? {
        let key = domain.lowercased()
        lock.lock(); defer { lock.unlock() }

        let now = Date()
        let nowTS = now.timeIntervalSince1970
        if let existing = byDomain[key] {
            existing.lastUsedAt = nowTS
            moveToHeadLocked(existing)
            return existing.ip
        }

        if byFakeIPv4.count < Int(poolCapacity) {
            let base = Self.baseOffset
            let cap = poolCapacity
            var assignedU32: UInt32?
            var assigned: String?
            for i in 0..<cap {
                let idx = (cursor &+ i) % cap
                let ipLow16 = base &+ idx
                let netOrder = (0xC612_0000 | ipLow16).bigEndian
                if byFakeIPv4[netOrder] == nil {
                    cursor = (idx &+ 1) % cap
                    assignedU32 = netOrder
                    assigned = "198.18.\((ipLow16 >> 8) & 0xFF).\(ipLow16 & 0xFF)"
                    break
                }
            }
            if let assigned, let assignedU32 {
                let node = FakeIPNode(
                    domain: key, ip: assigned, ipU32: assignedU32,
                    realIPs: [], firstRealU32: nil,
                    expires: now.addingTimeInterval(ttl), lastUsedAt: nowTS
                )
                byDomain[key] = node
                byFakeIPv4[assignedU32] = node
                insertAtHeadLocked(node)
                if !warnedUsage, byFakeIPv4.count * 5 >= Int(poolCapacity) * 4 {
                    warnedUsage = true
                    let used = byFakeIPv4.count
                    let msg = "假 IP 池用量 \(used)/\(poolCapacity)（≥80%）；池满后将启用 O(1) LRU 淘汰"
                    Diag.log(.warning, "dns", msg)
                    EventLog.record(category: "dns", severity: "warning", title: "Fake-IP 池高水位", detail: msg)
                }
                markDirtyLocked()
                return assigned
            }
        }

        // 池满：从 LRU 尾部向前扫描最多 64 步，淘汰首个非活跃节点并复用其假 IP。
        var scan = tail
        var steps = 0
        while let candidate = scan, steps < Self.maxEvictScanSteps {
            steps += 1
            if let inUse = isIPInUse, inUse(candidate.ipU32) {
                scan = candidate.prev
                continue
            }
            // 摘除旧域名映射，复用原 IP 与节点槽位
            byDomain.removeValue(forKey: candidate.domain)
            byFakeIPv4.removeValue(forKey: candidate.ipU32)
            removeNodeLocked(candidate)

            let reused = FakeIPNode(
                domain: key, ip: candidate.ip, ipU32: candidate.ipU32,
                realIPs: [], firstRealU32: nil,
                expires: now.addingTimeInterval(ttl), lastUsedAt: nowTS
            )
            byDomain[key] = reused
            byFakeIPv4[reused.ipU32] = reused
            insertAtHeadLocked(reused)
            evictions += 1
            markDirtyLocked()
            return reused.ip
        }

        Diag.logRateLimited(.warning, "dns", key: "fakeip-full-v4", window: 30,
                            "假 IP 池已满且尾部 \(steps) 个地址均在活跃使用，拒绝为 \(key) 分配")
        EventLog.record(category: "dns", severity: "error", title: "Fake-IP 池耗尽",
                        detail: "尾部 \(steps) 个地址均在活跃使用")
        return nil
    }

    /// 记录假 IP 对应的真实 IP（拿到上游响应后调用）。
    func setRealIPs(domain: String, ips: [String]) {
        let key = domain.lowercased()
        lock.lock(); defer { lock.unlock() }
        guard let node = byDomain[key] else { return }
        node.realIPs = ips
        node.firstRealU32 = ips.first.flatMap { IPPrefix.parseIP($0) }
        markDirtyLocked()
    }

    // MARK: - 反查

    /// 分类器用：给定目的 IP，返回域名与真实 IP；命中时 O(1) 移至 LRU 头部（锁内不调 Date()）。
    func lookup(fakeIP: String) -> (domain: String, realIPs: [String])? {
        // 复用数值索引，不再维护字符串 key 的第二份节点表（满池约省 3 MiB）。
        guard let netOrder = IPPrefix.parseIP(fakeIP) else { return nil }
        return lookup(fakeIPv4: netOrder).map { ($0.domain, $0.realIPs) }
    }

    /// 热路径零分配反查：输入网络字节序 IPv4；非 198.18.0.0/16 直接返回 nil（不加锁、不分配 String、不调 Date()）。
    @inline(__always)
    static func isFakeIPv4(_ netOrder: UInt32) -> Bool {
        (UInt32(bigEndian: netOrder) >> 16) == 0xC612
    }

    func lookup(fakeIPv4 netOrder: UInt32) -> (domain: String, realIPs: [String], firstRealU32: UInt32?)? {
        guard Self.isFakeIPv4(netOrder) else { return nil }
        lock.lock(); defer { lock.unlock() }
        guard let node = byFakeIPv4[netOrder] else { return nil }
        moveToHeadLocked(node)
        return (node.domain, node.realIPs, node.firstRealU32)
    }


    // MARK: - IPv6 假 IP 池（fdfe:dcba:9876::/64，O(1) LRU）

    @inline(__always)
    static func isFakeIPv6(_ bytes: [UInt8]) -> Bool {
        guard bytes.count == 16 else { return false }
        return bytes[0] == 0xFD && bytes[1] == 0xFE
            && bytes[2] == 0xDC && bytes[3] == 0xBA
            && bytes[4] == 0x98 && bytes[5] == 0x76
            && bytes[6] == 0x00 && bytes[7] == 0x00
    }

    @inline(__always)
    static func isFakeIPv6(_ addr: IPv6Addr) -> Bool {
        addr.hi == fakeIPv6PrefixHi && (addr.lo >> 32) == 0
    }

    static func isFakeIPv6String(_ s: String) -> Bool {
        guard let bytes = IPv6Prefix.parseIP(s) else { return false }
        return isFakeIPv6(bytes)
    }

    @inline(__always)
    private static func makeFakeIPv6Bytes(offset: UInt32) -> [UInt8] {
        [0xFD, 0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x00, 0x00,
         0x00, 0x00, 0x00, 0x00,
         UInt8((offset >> 24) & 0xFF), UInt8((offset >> 16) & 0xFF),
         UInt8((offset >> 8) & 0xFF), UInt8(offset & 0xFF)]
    }

    @inline(__always)
    private static func extractFakeIPv6Offset(_ bytes: [UInt8]) -> UInt32? {
        guard isFakeIPv6(bytes),
              bytes[8] == 0, bytes[9] == 0, bytes[10] == 0, bytes[11] == 0 else { return nil }
        return (UInt32(bytes[12]) << 24) | (UInt32(bytes[13]) << 16)
            | (UInt32(bytes[14]) << 8) | UInt32(bytes[15])
    }

    @inline(__always)
    private func insertAtHead6Locked(_ node: FakeIPv6Node) {
        node.prev = nil
        node.next = head6
        head6?.prev = node
        head6 = node
        if tail6 == nil { tail6 = node }
    }

    @inline(__always)
    private func removeNode6Locked(_ node: FakeIPv6Node) {
        let p = node.prev
        let n = node.next
        if let p { p.next = n } else { head6 = n }
        if let n { n.prev = p } else { tail6 = p }
        node.prev = nil
        node.next = nil
    }

    @inline(__always)
    private func moveToHead6Locked(_ node: FakeIPv6Node) {
        guard head6 !== node else { return }
        removeNode6Locked(node)
        insertAtHead6Locked(node)
    }

    func allocateIPv6(domain: String) -> [UInt8]? {
        let key = domain.lowercased()
        lock.lock(); defer { lock.unlock() }

        if let existing = byDomain6[key] {
            moveToHead6Locked(existing)
            return existing.ip6
        }

        if byOffset6.count < Int(poolCapacity6) {
            let base = Self.baseOffset6
            let cap = poolCapacity6
            for i in 0..<cap {
                let idx = (cursor6 &+ i) % cap
                let offset = base &+ idx
                if byOffset6[offset] == nil {
                    cursor6 = (idx &+ 1) % cap
                    let ip6 = Self.makeFakeIPv6Bytes(offset: offset)
                    let node = FakeIPv6Node(domain: key, offset: offset, ip6: ip6)
                    byDomain6[key] = node
                    byOffset6[offset] = node
                    insertAtHead6Locked(node)
                    return ip6
                }
            }
        }

        var scan = tail6
        var steps = 0
        while let candidate = scan, steps < Self.maxEvictScanSteps {
            steps += 1
            if let inUse = isIPv6InUse, inUse(candidate.ip6) {
                scan = candidate.prev
                continue
            }
            byDomain6.removeValue(forKey: candidate.domain)
            byOffset6.removeValue(forKey: candidate.offset)
            removeNode6Locked(candidate)

            let reused = FakeIPv6Node(domain: key, offset: candidate.offset, ip6: candidate.ip6)
            byDomain6[key] = reused
            byOffset6[reused.offset] = reused
            insertAtHead6Locked(reused)
            evictions6 += 1
            return reused.ip6
        }
        Diag.log("dns", "假 IPv6 池已满且尾部 \(steps) 个地址均在活跃使用，拒绝为 \(key) 分配")
        return nil
    }

    func lookup(fakeIPv6 bytes: [UInt8]) -> (domain: String, realIPs6: [String])? {
        guard let offset = Self.extractFakeIPv6Offset(bytes) else { return nil }
        return lookup(fakeIPv6Offset: offset)
    }

    /// 热路径零分配反查：输入数值地址；非 fdfe:dcba:9876::/64 直接返回 nil
    /// （不加锁、不分配 String/数组）。
    func lookup(fakeIPv6 addr: IPv6Addr) -> (domain: String, realIPs6: [String])? {
        guard Self.isFakeIPv6(addr) else { return nil }
        return lookup(fakeIPv6Offset: UInt32(truncatingIfNeeded: addr.lo))
    }

    private func lookup(fakeIPv6Offset offset: UInt32) -> (domain: String, realIPs6: [String])? {
        lock.lock(); defer { lock.unlock() }
        guard let node = byOffset6[offset] else { return nil }
        moveToHead6Locked(node)
        return (node.domain, node.realIPs6)
    }

    func setRealIPv6s(domain: String, ips: [String]) {
        let key = domain.lowercased()
        lock.lock(); defer { lock.unlock() }
        guard let node = byDomain6[key] else { return }
        node.realIPs6 = ips
    }

    var count6: Int {
        lock.lock(); defer { lock.unlock() }
        return byOffset6.count
    }

    var evictionCount6: Int {
        lock.lock(); defer { lock.unlock() }
        return evictions6
    }


    private func snapshotEntriesLocked() -> [[String: Any]] {
        // 按链表顺序（head=最新 → tail=最旧）赋予递增顺序，确保重载后保留精确 LRU 序。
        var out: [[String: Any]] = []
        out.reserveCapacity(byFakeIPv4.count)
        var node = head
        var order = Double(byFakeIPv4.count)
        while let cur = node {
            out.append([
                "domain": cur.domain,
                "fake": cur.ip,
                "realIPs": cur.realIPs,
                "expires": cur.expires.timeIntervalSince1970,
                "lastUsed": max(cur.lastUsedAt, order),
                "lruRank": order,
            ])
            order -= 1
            node = cur.next
        }
        return out
    }

    private func markDirtyLocked() {
        dirty = true
        guard !saveScheduled else { return }
        saveScheduled = true
        // 满池时整表 JSON 约 12 MiB；10 秒一次的全量重写会持续占用 CPU/磁盘。
        // 映射只用于 NE 重启后识别客户端缓存的假 IP，60 秒窗口的丢失可接受。
        saveQueue.asyncAfter(deadline: .now() + 60) { [weak self] in
            guard let self else { return }
            self.lock.lock()
            self.saveScheduled = false
            guard self.dirty else { self.lock.unlock(); return }
            self.dirty = false
            let entries = self.snapshotEntriesLocked()
            self.lock.unlock()
            self.writeToDisk(entries)
        }
    }

    /// 同步落盘（供单元测试验证持久化与 LRU 顺序恢复）。
    func flushToDiskForTesting() {
        lock.lock()
        dirty = false
        let entries = snapshotEntriesLocked()
        lock.unlock()
        writeToDisk(entries)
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
        // 兼容旧文件（无 lastUsed / lruRank 时按加载顺序）；按活跃度从旧到新依次插头，最新在 head。
        let indexed = entries.enumerated().map { idx, e -> (rank: Double, entry: [String: Any]) in
            let rank = (e["lruRank"] as? Double) ?? (e["lastUsed"] as? Double) ?? Double(idx)
            return (rank, e)
        }.sorted { $0.rank < $1.rank }

        var loaded = 0
        for item in indexed {
            if byFakeIPv4.count >= Int(poolCapacity) {
                Diag.log("dns", "fake-ip 文件条目超过池容量 \(poolCapacity)，只载入前 \(byFakeIPv4.count) 条")
                break
            }
            let e = item.entry
            guard let domain = e["domain"] as? String, !domain.isEmpty,
                  let fake = e["fake"] as? String, fake.hasPrefix(Self.networkPrefix),
                  let u32 = IPPrefix.parseIP(fake),
                  let realIPs = e["realIPs"] as? [String] else { continue }
            let expires = (e["expires"] as? Double).map(Date.init(timeIntervalSince1970:))
                ?? Date().addingTimeInterval(ttl)
            let lastUsed = (e["lastUsed"] as? Double) ?? item.rank
            let firstRealU32 = realIPs.first.flatMap { IPPrefix.parseIP($0) }
            let node = FakeIPNode(
                domain: domain, ip: fake, ipU32: u32,
                realIPs: realIPs, firstRealU32: firstRealU32,
                expires: expires, lastUsedAt: lastUsed
            )
            byDomain[domain] = node
            byFakeIPv4[u32] = node
            insertAtHeadLocked(node)
            loaded += 1
        }
        if loaded > 0 {
            Diag.log("dns", "fake-ip 持久化恢复 \(loaded) 条")
        }
    }

    /// 供日志/诊断
    var count: Int {
        lock.lock(); defer { lock.unlock() }
        return byFakeIPv4.count
    }

    var evictionCount: Int {
        lock.lock(); defer { lock.unlock() }
        return evictions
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
final class DnsProxy: @unchecked Sendable {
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
    /// 异步上游查询（BSD socket）固定共享的 I/O 队列：所有 fd 事件、定时器与关闭都在
    /// 这一条串行队列上完成，禁止按查询新建 DispatchQueue。结果回调走独立的共享队列，
    /// 避免上层解析/日志阻塞其它查询的 socket 事件。
    private static let dnsIOQueue = DispatchQueue(label: "com.alick.flame.dns.socket.io", qos: .userInitiated)
    private static let dnsResultQueue = DispatchQueue(label: "com.alick.flame.dns.socket.result",
                                                      qos: .userInitiated, attributes: .concurrent)

    /// 判定「这个域名该不该走隧道」。返回 true 才分配假 IP。
    ///
    /// 为什么必须在 DNS 阶段判定：假 IP 只对「在用户态重建连接」的
    /// 出口可行（SDP / TS / WG）。DIRECT 的回程由内核直接收发，我们
    /// 改不到源地址，应用会因为「回包来源与自己连的地址不符」而 RST。
    /// 所以直连的域名必须返回真实 IP，让它根本不进隧道。
    /// DNS 阶段的处置决定
    enum Decision {
        /// 分配假 IP，走隧道（需查询上游以保留 realIP 供 GEOIP/IP-CIDR/DIRECT 使用）
        case proxy
        /// 显式命中非 DIRECT 流式代理域名规则：直接分配假 IP，不阻塞等上游真实 DNS
        case proxyFast
        /// 显式命中按域名路由的专用代理（如 SDP）：强制直发假 IP，不受 always-real-ip 影响
        case proxyForceFake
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

    typealias DoHHTTP2Factory = @Sendable (
        _ host: String,
        _ port: UInt16,
        _ iface: NWInterface,
        _ onClose: @escaping @Sendable () -> Void
    ) -> DoHHTTP2Session

    nonisolated(unsafe) static var dohH2Factory: DoHHTTP2Factory?

    static func installDoHH2Factory(_ factory: @escaping DoHHTTP2Factory) {
        dohH2Factory = factory
    }

    private let responseCache = DNSResponseCache()
    private var inflight: [String: [(txID: UInt16, rejectFake: Bool, completion: @Sendable (Data?) -> Void)]] = [:]
    /// 后台刷新单独记在集合里，不能复用 inflight：前台查询看到空的 waiter
    /// 数组会加入等待，而后台刷新完成只删 inflight、不唤醒 waiter，导致前台
    /// 查询空等到 2 秒超时并 SERVFAIL。
    private var backgroundRefreshing: Set<String> = []
    private let inflightLock = NSLock()
    private var inflightMergedCount = 0
    var testUpstreamOverride: ((_ query: Data, _ domain: String, _ completion: @escaping @Sendable (Data?) -> Void) -> Void)?

    /// 是否为代理域 AAAA 查询分配假 IPv6（fdfe:dcba:9876::/64）；默认关闭。
    private var _fakeIPv6Enabled = false
    private let fakeIPv6Lock = NSLock()

    var isFakeIPv6Enabled: Bool {
        fakeIPv6Lock.lock(); defer { fakeIPv6Lock.unlock() }
        return _fakeIPv6Enabled
    }

    func setFakeIPv6Enabled(_ enabled: Bool) {
        fakeIPv6Lock.lock()
        _fakeIPv6Enabled = enabled
        fakeIPv6Lock.unlock()
    }

    private static let encryptedDNSTLSLock = NSLock()
    private nonisolated(unsafe) static var _encryptedDNSSkipCertVerification: Bool = false
    private nonisolated(unsafe) static var _encryptedDNSFollowOutboundMode: Bool = false
    /// 可选代理加密 DNS 处理器：返回 true 表示已接管并通过代理发送 DoH/DoT 查询；
    /// 返回 false 表示继续走物理网卡直连（如直连模式、防回环域名或规则命中 DIRECT）。
    typealias ProxiedEncryptedDNSHandler = @Sendable (
        _ server: String,
        _ query: Data,
        _ timeout: TimeInterval,
        _ completion: @escaping @Sendable (Data?) -> Void
    ) -> Bool
    private nonisolated(unsafe) static var _proxiedEncryptedDNSHandler: ProxiedEncryptedDNSHandler?

    static func setEncryptedDNSSkipCertVerification(_ skip: Bool) {
        encryptedDNSTLSLock.lock()
        _encryptedDNSSkipCertVerification = skip
        encryptedDNSTLSLock.unlock()
    }

    static var encryptedDNSSkipCertVerification: Bool {
        encryptedDNSTLSLock.lock(); defer { encryptedDNSTLSLock.unlock() }
        return _encryptedDNSSkipCertVerification
    }

    static func setEncryptedDNSFollowOutboundMode(_ follow: Bool) {
        encryptedDNSTLSLock.lock()
        _encryptedDNSFollowOutboundMode = follow
        encryptedDNSTLSLock.unlock()
    }

    static var encryptedDNSFollowOutboundMode: Bool {
        encryptedDNSTLSLock.lock(); defer { encryptedDNSTLSLock.unlock() }
        return _encryptedDNSFollowOutboundMode
    }

    static func setProxiedEncryptedDNSHandler(_ handler: ProxiedEncryptedDNSHandler?) {
        encryptedDNSTLSLock.lock()
        _proxiedEncryptedDNSHandler = handler
        encryptedDNSTLSLock.unlock()
    }

    static var proxiedEncryptedDNSHandler: ProxiedEncryptedDNSHandler? {
        encryptedDNSTLSLock.lock(); defer { encryptedDNSTLSLock.unlock() }
        return _proxiedEncryptedDNSHandler
    }

    private var _alwaysRealIPPatterns: [String] = []
    private var _ipv6Explicit: Bool? = nil
    private var _allowDNSSVCB: Bool = false

    func setAllowDNSSVCB(_ allow: Bool) {
        fakeIPv6Lock.lock()
        _allowDNSSVCB = allow
        fakeIPv6Lock.unlock()
    }

    private var isAllowDNSSVCB: Bool {
        fakeIPv6Lock.lock(); defer { fakeIPv6Lock.unlock() }
        return _allowDNSSVCB
    }

    func setAlwaysRealIP(_ patterns: [String]) {
        fakeIPv6Lock.lock()
        _alwaysRealIPPatterns = patterns
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
            .filter { !$0.isEmpty }
        fakeIPv6Lock.unlock()
    }

    func setIPv6Explicit(_ enabled: Bool?) {
        fakeIPv6Lock.lock()
        _ipv6Explicit = enabled
        fakeIPv6Lock.unlock()
    }

    private func isAlwaysRealIP(_ domain: String) -> Bool {
        fakeIPv6Lock.lock()
        let list = _alwaysRealIPPatterns
        fakeIPv6Lock.unlock()
        guard !list.isEmpty else { return false }
        let d = domain.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: "."))
        for pat in list {
            if pat == "*" { return true }
            if pat.hasPrefix("*.") {
                let suffix = String(pat.dropFirst(2))
                if d == suffix || d.hasSuffix("." + suffix) { return true }
            } else if pat.hasPrefix(".") {
                let suffix = String(pat.dropFirst())
                if d == suffix || d.hasSuffix("." + suffix) { return true }
            } else if pat.contains("*") {
                let escaped = NSRegularExpression.escapedPattern(for: pat).replacingOccurrences(of: "\\*", with: ".*")
                if d.range(of: "^\(escaped)$", options: .regularExpression) != nil { return true }
            } else if d == pat {
                return true
            }
        }
        return false
    }

    private var isIPv6ExplicitlyDisabled: Bool {
        fakeIPv6Lock.lock(); defer { fakeIPv6Lock.unlock() }
        return _ipv6Explicit == false
    }

    func setServeStale(_ enabled: Bool) {
        responseCache.setServeStale(enabled)
    }

    func resetForNetworkChange() {
        responseCache.clear()
        resetUpstreamHealth()
        DoTConnectionPool.shared.closeAll()
        DoHConnectionPool.shared.closeAll()
        DoQConnectionPool.shared.closeAll()
    }

    private static func rejectResponse(for query: Data, qtype: UInt16) -> Data? {
        if qtype == 1 {
            return DnsMessage.rewriteARecord(query, ip: "0.0.0.0", ttl: 10)
        }
        return DnsMessage.noDataResponse(query)
    }

    private func deliverUpstreamResponse(_ response: Data,
                                         query: Data,
                                         domain: String,
                                         decision: Decision,
                                         wantsFake: Bool,
                                         completion: @escaping @Sendable (Data?) -> Void) {
        noteResult(success: true, domain: domain)
        if decision == .reject {
            let qt = DnsMessage.parseQuestion(query)?.qtype ?? 1
            if let null = Self.rejectResponse(for: query, qtype: qt) {
                Diag.log(.verbose, "dns", "\(domain) ⇒ 已拦截（0.0.0.0）")
                completion(null)
                return
            }
        }
        let answers = DnsMessage.parseAnswers(response)
        let realIPs = answers.map(\.ip)
        if !realIPs.isEmpty {
            Diag.log(.verbose, "dns", "\(domain) → \(realIPs.joined(separator: ","))")
        }
        if wantsFake, !realIPs.isEmpty {
            guard let fake = pool.allocate(domain: domain) else {
                completion(nil)
                return
            }
            pool.setRealIPs(domain: domain, ips: realIPs)
            if let fakeResp = DnsMessage.rewriteARecord(query, ip: fake) {
                Diag.log(.verbose, "dns", "\(domain) ⇒ 假IP \(fake) (真实 \(realIPs.first ?? "?"))")
                completion(fakeResp)
                return
            }
            Diag.log(.warning, "dns", "\(domain) 改写失败，回原始响应")
        }
        completion(response)
    }

    private func fetchUpstreamSingleflight(cacheKey: String,
                                           query: Data,
                                           txID: UInt16,
                                           domain: String,
                                           rejectFakeAnswers: Bool,
                                           overrideServers: [String]?,
                                           completion: @escaping @Sendable (Data?) -> Void) {
        inflightLock.lock()
        if var waiters = inflight[cacheKey] {
            waiters.append((txID: txID, rejectFake: rejectFakeAnswers, completion: completion))
            inflight[cacheKey] = waiters
            inflightMergedCount += 1
            inflightLock.unlock()
            return
        }
        inflight[cacheKey] = [(txID: txID, rejectFake: rejectFakeAnswers, completion: completion)]
        inflightLock.unlock()

        queryUpstream(query, domain: domain, rejectFakeAnswers: rejectFakeAnswers,
                      overrideServers: overrideServers) { [weak self] response in
            guard let self else { return }
            if let response, !(rejectFakeAnswers && Self.containsFakeAddress(response)) {
                self.responseCache.insert(key: cacheKey, response: response)
            }
            self.inflightLock.lock()
            let waiters = self.inflight.removeValue(forKey: cacheKey) ?? []
            self.inflightLock.unlock()
            for w in waiters {
                guard let response else {
                    w.completion(nil)
                    continue
                }
                if w.rejectFake && Self.containsFakeAddress(response) {
                    w.completion(nil)
                    continue
                }
                if w.txID == txID {
                    w.completion(response)
                } else {
                    w.completion(DnsMessage.rewriteIDAndDecrementTTL(response, txID: w.txID, elapsedSeconds: 0))
                }
            }
        }
    }

    private func triggerBackgroundRefresh(cacheKey: String,
                                          query: Data,
                                          domain: String,
                                          rejectFakeAnswers: Bool,
                                          overrideServers: [String]?) {
        inflightLock.lock()
        guard backgroundRefreshing.insert(cacheKey).inserted else {
            inflightLock.unlock()
            return
        }
        inflightLock.unlock()

        queryUpstream(query, domain: domain, rejectFakeAnswers: rejectFakeAnswers,
                      overrideServers: overrideServers) { [weak self] response in
            guard let self else { return }
            if let response, !(rejectFakeAnswers && Self.containsFakeAddress(response)) {
                self.responseCache.insert(key: cacheKey, response: response)
            }
            self.inflightLock.lock()
            self.backgroundRefreshing.remove(cacheKey)
            self.inflightLock.unlock()
        }
    }

    func setFallback(servers: [String], filter: DNSFallbackFilter,
                     geoipIsCN: ((String) -> Bool)?) {
        fallbackLock.lock()
        fallbackServers = servers
        fallbackFilter = filter
        self.geoipIsCN = geoipIsCN
        fallbackLock.unlock()
        responseCache.clear()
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

    /// 依次问 fallback 上游（异步，不阻塞线程）；全失败回调 nil，调用方保留主应答。
    private func askFallbackAsync(query: Data, domain: String,
                                  completion: @escaping @Sendable (Data?) -> Void) {
        let servers = fallbackSnapshot().servers
        guard !servers.isEmpty else { completion(nil); return }
        upstreamsLock.lock()
        let deadlineSec = queryDeadline
        upstreamsLock.unlock()
        let deadline = max(1, Int(ceil(deadlineSec)))
        @Sendable func tryIndex(_ idx: Int) {
            guard idx < servers.count else {
                Diag.log("dns", "fallback 全部失败，保留主应答（域名 \(domain)）")
                completion(nil)
                return
            }
            let server = servers[idx]
            Self.askAsync(server: server, query: query, timeout: deadline) { data in
                guard let data else {
                    self.noteUpstream(server, success: false, domain: domain)
                    tryIndex(idx + 1)
                    return
                }
                self.noteUpstream(server, success: true, domain: domain)
                if Self.containsFakeAddress(data) {
                    tryIndex(idx + 1)
                    return
                }
                Diag.log("dns", "污染判定命中，改用 fallback \(server)（域名 \(domain)）")
                completion(data)
            }
        }
        tryIndex(0)
    }

    func setPolicy(_ policy: DNSPolicy?) {
        policyLock.lock(); self.policy = policy; policyLock.unlock()
        responseCache.clear()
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

    /// 是否在 MITM 解密名单内（端口无关）。与 ECH 剥离共用同一份谓词：
    /// 谓词由 `installECHStrip` 以 `shouldInterceptAnyPort` 安装，所以 DNS
    /// 阶段（没有端口信息）对名单的判定与 TLS 阶段以任意端口一致。
    private func isMITMListed(_ domain: String) -> Bool {
        shouldStripECH(domain)
    }

    /// 连续失败次数达到这个值就熔断。
    /// 取值偏小：宁可误熔断（退回系统 DNS，用户还能上网），
    /// 也不要让整机解析长时间不可用。
    private static let failureThreshold = 5

    /// 连续上游失败计数
    private var consecutiveFailures = 0
    private let failureLock = NSLock()
    /// 单次查询整体 deadline（秒），由运行配置覆盖。
    /// 给 UDP 丢包重传（800ms）与冷缓存 CNAME 链留出余量，仍低于 mDNSResponder 的 5s 超时。
    private var queryDeadline: TimeInterval = 3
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
            let msg = "连续 \(n) 次上游失败，熔断：退回系统 DNS（最后域名 \(domain)）"
            Diag.log(.warning, "dns", msg)
            EventLog.record(category: "dns", severity: "warning", title: "DNS 上游熔断", detail: msg)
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
        responseCache.clear()
    }

    func setUpstreams(_ list: [String]) {
        guard !list.isEmpty else { return }
        upstreamsLock.lock()
        let changed = (upstreams != list)
        upstreams = list
        usableUpstreams = nil
        upstreamsCheckedAt = nil
        healthRefreshScheduled = false
        upstreamsLock.unlock()
        if changed {
            responseCache.clear()
        }
        Diag.log("dns", "上游改为 \(list.joined(separator: ","))")
    }

    /// 处理一个 DNS 查询，结果通过 completion 回传（可能在后台线程）。
    /// 返回 nil 表示这个查询我们不管，交给调用方按普通流量处理。
    func handle(query: Data, completion: @escaping @Sendable (Data?) -> Void) -> Bool {
        guard let (domain, qtype) = DnsMessage.parseQuestion(query) else { return false }

        // MagicDNS 优先：名字属于某个引擎的 zone 时由引擎回答真实地址。
        if let magicAnswer, let answer = magicAnswer(query) {
            Diag.log(.verbose, "dns", "MagicDNS 命中 \(domain)")
            completion(answer)
            return true
        }

        // MITM 解密名单里的域名：HTTPS(65) 查询直接回 NODATA。客户端拿不到
        // ECHConfig 就不会用 ECH，TLS 握手里的 SNI 保持明文，MITM 才能解密。
        // 其它 SvcParam（h3 提示等）一并丢掉——MITM 本来就会阻断 QUIC。
        if qtype == 65, shouldStripECH(domain),
           let nodata = DnsMessage.noDataResponse(query) {
            Diag.log(.verbose, "dns", "\(domain) HTTPS → NODATA（MITM 解密名单，剥离 ECH）")
            completion(nodata)
            return true
        }

        // 静态 [Host] 与 /etc/hosts 优先于上游查询。
        let hostHit = hostsResolver.lookup(domain)
        let decision = decide?(domain, nil) ?? .pass

        if decision == .reject,
           let rejected = Self.rejectResponse(for: query, qtype: qtype) {
            Diag.log(.verbose, "dns", "\(domain) (qtype=\(qtype)) ⇒ 已拦截")
            completion(rejected)
            return true
        }

        let forceRealIP = (decision != .proxyForceFake) && isAlwaysRealIP(domain)
        let mitmListed = isMITMListed(domain)
        let isProxyDecision = (decision == .proxy || decision == .proxyFast || decision == .proxyForceFake)

        if case .ipv4(let ips) = hostHit, let firstIP = ips.first {
            if qtype == 28, let nodata = DnsMessage.noDataResponse(query) {
                Diag.log(.verbose, "dns", "\(domain) AAAA → NODATA（Hosts 仅 IPv4）")
                completion(nodata)
                return true
            }
            if qtype == 1 {
                if decision == .reject,
                   let null = DnsMessage.rewriteARecord(query, ip: "0.0.0.0", ttl: 10) {
                    Diag.log(.verbose, "dns", "\(domain) ⇒ 已拦截（0.0.0.0）")
                    completion(null)
                    return true
                }
                if decision != .reject, (isProxyDecision || mitmListed),
                   !forceRealIP, let fake = pool.allocate(domain: domain) {
                    pool.setRealIPs(domain: domain, ips: ips)
                    if let fakeResp = DnsMessage.rewriteARecord(query, ip: fake) {
                        Diag.log(.verbose, "dns", "Hosts 命中 \(domain) ⇒ 假IP \(fake) (真实 \(firstIP))")
                        completion(fakeResp)
                        return true
                    }
                }
                if let resp = DnsMessage.rewriteARecord(query, ip: firstIP, ttl: 60) {
                    Diag.log(.verbose, "dns", "Hosts 命中 \(domain) → \(ips.joined(separator: ","))")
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
        // 代理域的 HTTPS(65) 记录若原样返回，其中的 ipv4hint/ipv6hint 会让浏览器直接连真实 IP
        // 绕过 fake-IP（且在本地 DNS 污染时拿到错误 IP 导致证书异常），alpn=h3 也会强推 QUIC。
        // 统一回 NODATA，让客户端严格走 A 记录的 fake-IP。
        // MITM 名单内的 AAAA 直接回 NODATA（decision 为 .pass 亦然，且在
        // 下方代理域 AAAA 分支之前）：真实 IPv6 会让应用绕过假 IP 与隧道，
        // 名单内的连接必须走 A 记录的假 IP 进隧道再判出口、再解密。
        if qtype == 28, mitmListed,
           let nodata = DnsMessage.noDataResponse(query) {
            Diag.log(.verbose, "dns", "\(domain) AAAA → NODATA（MITM 解密名单）")
            completion(nodata)
            return true
        }
        if qtype == 28, isIPv6ExplicitlyDisabled,
           let nodata = DnsMessage.noDataResponse(query) {
            Diag.log(.verbose, "dns", "\(domain) AAAA → NODATA（ipv6=false）")
            completion(nodata)
            return true
        }
        if (qtype == 64 || qtype == 65), !isAllowDNSSVCB, isProxyDecision, !forceRealIP,
           let nodata = DnsMessage.noDataResponse(query) {
            Diag.log(.verbose, "dns", "\(domain) TYPE\(qtype) → NODATA（代理域避免 ipv4hint/ipv6hint 绕过 fake-IP）")
            completion(nodata)
            return true
        }
        if qtype == 28, isProxyDecision, !forceRealIP {
            if isFakeIPv6Enabled {
                // 策略性伪造的 AAAA 响应不进入 DNSResponseCache。
                guard let fake6 = pool.allocateIPv6(domain: domain),
                      let fakeResp = DnsMessage.rewriteAAAARecord(query, ip6: fake6) else {
                    completion(nil)
                    return true
                }
                Diag.log(.verbose, "dns", "\(domain) AAAA ⇒ 假IPv6 \(IPv6Prefix.string(fake6))")
                completion(fakeResp)
                return true
            }
            if let nodata = DnsMessage.noDataResponse(query) {
                Diag.log(.verbose, "dns", "\(domain) AAAA → NODATA（代理域仅 IPv4 fake-IP）")
                completion(nodata)
                return true
            }
        }
        // 显式命中非 DIRECT 流式代理域名规则：直接分配假 IP，不等待上游 DNS（避免国内上游慢/丢包/污染导致首开失败）。
        if qtype == 1, (decision == .proxyFast || decision == .proxyForceFake), !forceRealIP {
            guard let fake = pool.allocate(domain: domain),
                  let fakeResp = DnsMessage.rewriteARecord(query, ip: fake) else {
                completion(nil)
                return true
            }
            Diag.log(.verbose, "dns", "\(domain) ⇒ 假IP \(fake) (直发，跳过上游)")
            completion(fakeResp)
            return true
        }
        // 名单内的 A 记录即使 decision 为 .pass 也分配假 IP：连接必经隧道，
        // 由规则引擎在数据面再判出口（与 MITM 解密名单的连接同路）。
        // .reject 仍由 deliverUpstreamResponse 回 0.0.0.0，这里显式排除。
        let wantsFake = (qtype == 1) && !forceRealIP && decision != .reject
            && (isProxyDecision || mitmListed)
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

        let qFull = DnsMessage.parseQuestionFull(query)
        let qclass = qFull?.qclass ?? 1
        let txID = DnsMessage.be16(query, 0)
        let cacheKey = "\(domain.lowercased())|\(qtype)|\(qclass)"

        switch responseCache.lookup(key: cacheKey, txID: txID) {
        case .hit(let cached):
            if !(rejectFakeAnswers && Self.containsFakeAddress(cached)) {
                deliverUpstreamResponse(cached, query: query, domain: domain,
                                        decision: decision, wantsFake: wantsFake,
                                        completion: completion)
                return true
            }
        case .stale(let staleData):
            if !(rejectFakeAnswers && Self.containsFakeAddress(staleData)) {
                deliverUpstreamResponse(staleData, query: query, domain: domain,
                                        decision: decision, wantsFake: wantsFake,
                                        completion: completion)
                triggerBackgroundRefresh(cacheKey: cacheKey, query: query,
                                         domain: domain, rejectFakeAnswers: rejectFakeAnswers,
                                         overrideServers: overrideServers)
                return true
            }
        case .miss:
            break
        }

        // 单次查询的硬超时。
        //
        // 由 queryUpstream 用一次性令牌保证只回调一次：上游可能并发返回
        // 多个结果，超时后也可能有迟到者。没有这个令牌，completion 会被
        // 调用多次，或者干脆一次都不调用（应用侧干等十几秒）。
        let once = Once()

        // 兜底计时器：无论上游发生什么，2 秒后必有结果回给应用。
        // 回 nil 让调用方构造 SERVFAIL —— 明确失败远好过无限等待。
        let timer = DispatchSource.makeTimerSource(queue: workQueue)
        upstreamsLock.lock()
        let deadlineSec = queryDeadline
        upstreamsLock.unlock()
        timer.schedule(deadline: .now() + deadlineSec)
        timer.setEventHandler { [weak self] in
            guard once.claim() else { return }
            Diag.log("dns", "查询超时 \(domain)")
            self?.noteResult(success: false, domain: domain)
            completion(nil)
        }
        timer.resume()

        fetchUpstreamSingleflight(cacheKey: cacheKey, query: query, txID: txID,
                                  domain: domain, rejectFakeAnswers: rejectFakeAnswers,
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
            self.deliverUpstreamResponse(response, query: query, domain: domain,
                                         decision: decision, wantsFake: wantsFake,
                                         completion: completion)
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
        let cacheStats = responseCache.stats()
        inflightLock.lock()
        let merged = inflightMergedCount
        inflightLock.unlock()
        return ["upstreams": all, "healthy": healthy,
                "checkedAt": checked, "refreshing": refreshing,
                "fakeIPCount": pool.count,
                "fakeIPUsed": pool.count,
                "fakeIPCapacity": pool.poolCapacity,
                "fakeIPEvictions": pool.evictionCount,
                "fakeIPv6Enabled": isFakeIPv6Enabled,
                "fakeIPv6Count": pool.count6,
                "fakeIPv6Evictions": pool.evictionCount6,
                "cooling": cooling,
                "cacheHits": cacheStats.hits,
                "cacheMisses": cacheStats.misses,
                "staleServed": cacheStats.staleServed,
                "cacheCount": cacheStats.count,
                "inflightMerged": merged,
                "dohReuseCount": DoHConnectionPool.shared.totalReuseCount]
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
        let filtered = servers.filter { !$0.hasPrefix("198.18.") }
        upstreamsLock.lock()
        fallbackPhysical = enabled
        physicalUpstreams = filtered
        upstreamsLock.unlock()
        Diag.log("dns", "物理 DNS 回落 \(enabled ? "开启" : "关闭")（\(filtered.count) 个服务器）")
    }

    func setTiming(deadline: TimeInterval?, cooldown: TimeInterval?) {
        upstreamsLock.lock()
        if let deadline, deadline > 0.2 { queryDeadline = deadline }
        if let cooldown, cooldown > 1 { upstreamCooldownSeconds = cooldown }
        let d = queryDeadline
        let c = upstreamCooldownSeconds
        upstreamsLock.unlock()
        Diag.log("dns", "DNS 时间参数 deadline=\(d)s cooldown=\(c)s")
    }

    private func upstreamAllowed(_ server: String) -> Bool {
        cooldownLock.lock(); defer { cooldownLock.unlock() }
        guard let entry = upstreamCooldown[server] else { return true }
        return Date() >= entry.until
    }

    private func noteUpstream(_ server: String, success: Bool, domain: String) {
        upstreamsLock.lock()
        let cooldownSec = upstreamCooldownSeconds
        upstreamsLock.unlock()
        cooldownLock.lock()
        if success {
            upstreamCooldown.removeValue(forKey: server)
            cooldownLock.unlock()
        } else {
            let failures = (upstreamCooldown[server]?.failures ?? 0) + 1
            // 单次偶发超时/丢包（常见于 Wi-Fi 或热点抖动）不立即进入 30s 冷却，
            // 避免把两个健康上游同时打入冷却引发连锁断流；连续失败 ≥2 次再冷却。
            if failures >= 2 {
                let until = Date().addingTimeInterval(cooldownSec)
                upstreamCooldown[server] = (failures, until)
                cooldownLock.unlock()
                Diag.log("dns", "上游 \(server) 失败 \(failures) 次，冷却 \(Int(cooldownSec))s（域名 \(domain)）")
            } else {
                upstreamCooldown[server] = (failures, .distantPast)
                cooldownLock.unlock()
                Diag.log("dns", "上游 \(server) 失败 \(failures) 次（域名 \(domain)）")
            }
        }
    }

    private func queryUpstream(_ query: Data, domain: String,
                               rejectFakeAnswers: Bool,
                               overrideServers: [String]? = nil,
                               completion: @escaping @Sendable (Data?) -> Void) {
        if let testOverride = testUpstreamOverride {
            testOverride(query, domain, completion)
            return
        }
        // 域名分流：[Host] server: 优先，其次 nameserver-policy，最后默认上游。
        let policyTargets = overrideServers ?? policyServers(for: domain)
        let policyMatched = policyTargets != nil
        let all = policyTargets ?? activeUpstreams()
        let cooled = all.filter { upstreamAllowed($0) }
        // 全部在冷却中时只放一个“最早到期”的上游做半开探测，避免每次
        // 查询都把整组冷却中的上游全部重试。
        var targets = cooled
        if targets.isEmpty {
            cooldownLock.lock()
            let probe = all.min {
                let a = upstreamCooldown[$0]?.until ?? .distantPast
                let b = upstreamCooldown[$1]?.until ?? .distantPast
                return a < b
            }
            cooldownLock.unlock()
            if let probe {
                targets = [probe]
                Diag.log("dns", "全部上游冷却中，半开探测 \(probe)（域名 \(domain)）")
            }
        }
        if targets.isEmpty {
            upstreamsLock.lock()
            let usePhysical = fallbackPhysical
            let phys = physicalUpstreams
            upstreamsLock.unlock()
            if usePhysical, !phys.isEmpty {
                targets = phys
                Diag.log("dns", "无可用加密上游，回落物理 DNS（域名 \(domain)）")
            }
        }
        guard !targets.isEmpty else { completion(nil); return }

        final class PendingCounter: @unchecked Sendable {
            private let lock = NSLock()
            private var remaining: Int
            init(_ count: Int) { self.remaining = count }
            func decrementAndIsZero() -> Bool {
                lock.lock(); defer { lock.unlock() }
                remaining -= 1
                return remaining <= 0
            }
        }
        let once = Once()
        upstreamsLock.lock()
        let deadlineSec = queryDeadline
        upstreamsLock.unlock()
        let timeoutSec = max(1, Int(ceil(deadlineSec)))
        let pending = PendingCounter(targets.count)
        let markOneFailed: @Sendable () -> Void = {
            if pending.decrementAndIsZero(), once.claim() {
                completion(nil)
            }
        }
        for server in targets {
            Self.askAsync(server: server, query: query, timeout: timeoutSec) { data in
                guard let data else {
                    self.noteUpstream(server, success: false, domain: domain)
                    markOneFailed()
                    return
                }
                self.noteUpstream(server, success: true, domain: domain)
                if rejectFakeAnswers, Self.containsFakeAddress(data) {
                    Diag.log("dns", "上游 \(server) 对 \(domain) 返回假 IP 段地址，丢弃")
                    markOneFailed()
                    return
                }
                if !policyMatched,
                   self.shouldFallback(domain: domain, response: data) {
                    self.askFallbackAsync(query: query, domain: domain) { fallback in
                        guard once.claim() else { return }
                        completion(fallback ?? data)
                    }
                    return
                }
                guard once.claim() else { return }
                completion(data)
            }
        }
        // 兜底：若某个上游回调异常未触发，仍保证最终结束 singleflight
        DispatchQueue.global().asyncAfter(deadline: .now() + deadlineSec + 0.5) {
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
            let body = Data(buffer[r.upperBound...])
            var len: Int?
            for line in head.components(separatedBy: "\r\n") {
                if line.lowercased().hasPrefix("content-length:") {
                    let parts = line.split(separator: ":", maxSplits: 1, omittingEmptySubsequences: false)
                    if parts.count == 2,
                       let parsed = Int(parts[1].trimmingCharacters(in: .whitespaces)),
                       parsed >= 0, parsed <= 131_072 {
                        len = parsed
                    }
                }
            }
            if let n = len, body.count >= n { return Data(body.prefix(n)) }
            return nil
        }
    }

    private static func askDoH(server: String, query: Data, timeout: Int) -> Data? {
        guard let url = URL(string: server), let host = url.host, !host.isEmpty,
              let rawPort = UInt16(exactly: url.port ?? 443),
              let port = NWEndpoint.Port(rawValue: rawPort),
              let iface = PhysicalPath.shared.interface else { return nil }
        let path = url.path.isEmpty ? "/dns-query" : url.path
        let tls = NWProtocolTLS.Options()
        sec_protocol_options_set_tls_server_name(tls.securityProtocolOptions, host)
        if Self.encryptedDNSSkipCertVerification {
            sec_protocol_options_set_verify_block(
                tls.securityProtocolOptions,
                { _, _, complete in complete(true) },
                DispatchQueue.global(qos: .utility)
            )
        }
        let tcp = NWProtocolTCP.Options(); tcp.noDelay = true
        let params = NWParameters(tls: tls, tcp: tcp)
        params.requiredInterface = iface
        let conn = ManagedNWConnection(host: NWEndpoint.Host(host), port: port, using: params)
        let state = DoHState()
        conn.stateUpdateHandler = { [weak conn] st in
            guard let conn else { return }
            switch st {
            case .ready:
                state.lock.lock(); if state.sent { state.lock.unlock(); return }
                state.sent = true; state.lock.unlock()
                var req = "POST \(path) HTTP/1.1\r\nHost: \(host)\r\n"
                req += "Content-Type: application/dns-message\r\n"
                req += "Accept: application/dns-message\r\n"
                req += "Content-Length: \(query.count)\r\nConnection: close\r\n\r\n"
                var data = Data(req.utf8); data.append(query)
                conn.send(content: data, completion: .contentProcessed { [weak conn] error in
                    guard let conn else { return }
                    if error != nil { state.finish(nil); conn.close(); return }
                    @Sendable func readOnce() {
                        conn.receive(minimumIncompleteLength: 1, maximumLength: 65535) {
                            [weak conn] d, _, complete, _ in
                            guard let conn else { return }
                            if let d {
                                state.lock.lock()
                                let overflow = state.buffer.count + d.count > 131_072
                                if !overflow { state.buffer.append(d) }
                                state.lock.unlock()
                                if overflow { state.finish(nil); conn.close(); return }
                            }
                            if let body = state.parseHTTP() { state.finish(body); conn.close(); return }
                            if complete { state.finish(nil); conn.close(); return }
                            readOnce()
                        }
                    }
                    readOnce()
                })
            case .failed(let e):
                Diag.log("dns", "DoH 连接失败 \(host): \(e)")
                state.finish(nil); conn.close()
            case .cancelled:
                state.finish(nil)
            default: break
            }
        }
        conn.start(queue: .global(qos: .utility))
        _ = state.sem.wait(timeout: .now() + TimeInterval(timeout + 1))
        conn.close()
        state.lock.lock()
        let result = state.result
        state.lock.unlock()
        guard let r = result, validResponse(r, query: query) else { return nil }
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
        let conn = ManagedNWConnection(host: NWEndpoint.Host("223.5.5.5"),
                                       port: 53, using: params)
        conn.stateUpdateHandler = { [weak conn] st in
            guard let conn else { return }
            switch st {
            case .ready:
                conn.send(content: query, completion: .contentProcessed { [weak conn] error in
                    guard let conn else { return }
                    if error != nil { state.finish(nil); conn.close(); return }
                    conn.receive(minimumIncompleteLength: 1, maximumLength: 4096) {
                        [weak conn] data, _, _, _ in
                        state.finish(data)
                        conn?.close()
                    }
                })
            case .failed:
                state.finish(nil)
                conn.close()
            case .cancelled:
                state.finish(nil)
            default:
                break
            }
        }
        conn.start(queue: .global(qos: .utility))
        _ = state.sem.wait(timeout: .now() + TimeInterval(timeout))
        conn.close()
        state.lock.lock()
        let result = state.result
        state.lock.unlock()
        guard let response = result, validResponse(response, query: query) else { return nil }
        let answers = DnsMessage.parseAnswers(response)
        return answers.first(where: { IPv4Address($0.ip) != nil })?.ip
    }

    private final class DoQBootstrapState: @unchecked Sendable {
        let sem = DispatchSemaphore(value: 0)
        let lock = NSLock()
        var result: Data?
        var finished = false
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
        if DnsProxy.encryptedDNSSkipCertVerification {
            sec_protocol_options_set_verify_block(
                options.securityProtocolOptions,
                { _, _, complete in complete(true) },
                DispatchQueue.global(qos: .utility)
            )
        }
        let params = NWParameters(quic: options)
        params.requiredInterface = iface
        let conn = ManagedNWConnection(host: NWEndpoint.Host(address),
                                       port: port, using: params)
        let state = DoQStreamState()
        conn.stateUpdateHandler = { [weak conn] st in
            guard let conn else { return }
            switch st {
            case .ready:
                var framed = Data([UInt8(query.count >> 8), UInt8(query.count & 0xFF)])
                framed.append(query)
                conn.send(content: framed, contentContext: .finalMessage,
                          isComplete: true, completion: .contentProcessed { [weak conn] error in
                    guard let conn else { return }
                    if error != nil { state.finish(nil); conn.close(); return }
                    conn.receive(minimumIncompleteLength: 2, maximumLength: 2) {
                        [weak conn] head, _, _, _ in
                        guard let head, head.count == 2 else {
                            state.finish(nil)
                            conn?.close()
                            return
                        }
                        let length = Int(head[0]) << 8 | Int(head[1])
                        guard length >= 12 else {
                            state.finish(nil)
                            conn?.close()
                            return
                        }
                        conn?.receive(minimumIncompleteLength: length,
                                      maximumLength: length) { [weak conn] body, _, _, _ in
                            state.finish(body)
                            conn?.close()
                        }
                    }
                })
            case .failed:
                state.finish(nil)
                conn.close()
            case .cancelled:
                state.finish(nil)
            default:
                break
            }
        }
        conn.start(queue: .global(qos: .utility))
        _ = state.sem.wait(timeout: .now() + TimeInterval(timeout))
        conn.close()
        state.lock.lock()
        let result = state.result
        state.lock.unlock()
        return result
    }

    private final class DoQStreamState: @unchecked Sendable {
        let sem = DispatchSemaphore(value: 0)
        let lock = NSLock()
        var result: Data?
        var finished = false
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

    /// 向单个上游发一次异步查询（回调式，不阻塞调用线程）。
    static func askAsync(server: String, query: Data, timeout: Int = 2,
                         completion: @escaping @Sendable (Data?) -> Void) {
        let t = TimeInterval(max(1, timeout))
        if Self.encryptedDNSFollowOutboundMode,
           (server.hasPrefix("https://") || server.hasPrefix("tls://")),
           let handler = Self.proxiedEncryptedDNSHandler,
           handler(server, query, t, { result in
               guard let result, validResponse(result, query: query) else {
                   completion(nil)
                   return
               }
               completion(result)
           }) {
            return
        }
        if server.hasPrefix("tls://") {
            guard let endpoint = DoTEndpoint.parse(server) else {
                completion(nil)
                return
            }
            DoTConnectionPool.shared.queryAsync(endpoint: endpoint, query: query, timeout: t) { result in
                guard let result, validResponse(result, query: query) else {
                    completion(nil)
                    return
                }
                completion(result)
            }
            return
        }
        if server.hasPrefix("https://") {
            DoHConnectionPool.shared.queryAsync(server: server, query: query, timeout: t) { result in
                guard let result, validResponse(result, query: query) else {
                    completion(nil)
                    return
                }
                completion(result)
            }
            return
        }
        if server.hasPrefix("quic://") {
            DoQConnectionPool.shared.queryAsync(server: server, query: query, timeout: t) { result in
                guard let result, validDoQResponse(result, query: query) else {
                    completion(nil)
                    return
                }
                completion(result)
            }
            return
        }
        askUDPAsync(server: server, query: query, timeout: t, completion: completion)
    }

    private static func askUDPAsync(server: String, query: Data, timeout: TimeInterval,
                                    completion: @escaping @Sendable (Data?) -> Void) {
        let exchange = DNSAsyncUDPQuery(ioQueue: dnsIOQueue, server: server, query: query,
                                        timeout: timeout) { data in
            guard let data else {
                dnsResultQueue.async { completion(nil) }
                return
            }
            // TC=1：UDP 应答被截断，按 RFC 1035 用 TCP 重试。
            if data[2] & 0x02 != 0 {
                askTCPAsync(server: server, query: query, timeout: timeout, completion: completion)
                return
            }
            dnsResultQueue.async { completion(data) }
        }
        exchange.start()
    }

    private static func askTCPAsync(server: String, query: Data, timeout: TimeInterval,
                                    completion: @escaping @Sendable (Data?) -> Void) {
        let exchange = DNSAsyncTCPQuery(ioQueue: dnsIOQueue, server: server, query: query,
                                        timeout: timeout) { data in
            dnsResultQueue.async { completion(data) }
        }
        exchange.start()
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
    fileprivate static func validResponse(_ data: Data, query: Data) -> Bool {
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

// MARK: - 异步 DNS 上游查询（非阻塞 BSD socket）

/// 上游 DNS 地址（IPv4 / IPv6 字面量，允许 `[v6]` 写法）。
private struct DNSAsyncAddress: Sendable {
    enum Storage: Sendable {
        case ipv4(sockaddr_in)
        case ipv6(sockaddr_in6)
    }

    let storage: Storage

    var family: Int32 {
        switch storage {
        case .ipv4: return AF_INET
        case .ipv6: return AF_INET6
        }
    }

    init?(server: String, port: UInt16) {
        let host = server.hasPrefix("[") && server.hasSuffix("]")
            ? String(server.dropFirst().dropLast()) : server
        var v4 = sockaddr_in()
        v4.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        v4.sin_family = sa_family_t(AF_INET)
        v4.sin_port = port.bigEndian
        if inet_pton(AF_INET, host, &v4.sin_addr) == 1 {
            storage = .ipv4(v4)
            return
        }
        var v6 = sockaddr_in6()
        v6.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
        v6.sin6_family = sa_family_t(AF_INET6)
        v6.sin6_port = port.bigEndian
        if inet_pton(AF_INET6, host, &v6.sin6_addr) == 1 {
            storage = .ipv6(v6)
            return
        }
        return nil
    }

    func withSockaddr<R>(_ body: (UnsafePointer<sockaddr>, socklen_t) -> R) -> R {
        switch storage {
        case .ipv4(var addr):
            return withUnsafePointer(to: &addr) { pointer in
                pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    body($0, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
        case .ipv6(var addr):
            return withUnsafePointer(to: &addr) { pointer in
                pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    body($0, socklen_t(MemoryLayout<sockaddr_in6>.size))
                }
            }
        }
    }
}

/// 一次异步 DNS 上游查询的公共 socket 工具。所有 fd 生命周期操作都必须在共享 I/O 队列上。
private enum DNSAsyncSocket {
    static func open(family: Int32, type: Int32) -> Int32? {
        let fd = socket(family, type, 0)
        guard fd >= 0 else { return nil }
        let flags = fcntl(fd, F_GETFL, 0)
        guard flags >= 0, fcntl(fd, F_SETFL, flags | O_NONBLOCK) >= 0 else {
            close(fd)
            return nil
        }
        if type == SOCK_STREAM {
            var one: Int32 = 1
            setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
        }
        return fd
    }

    static func sendUDP(fd: Int32, data: Data, to address: DNSAsyncAddress) -> Bool {
        let sent = address.withSockaddr { sockaddr, length -> Int in
            data.withUnsafeBytes { raw -> Int in
                guard let base = raw.baseAddress else { return 0 }
                return sendto(fd, base, raw.count, 0, sockaddr, length)
            }
        }
        return sent == data.count
    }
}

/// 非阻塞 UDP 单次查询：发送 + 800ms 重发一次 + 超时。事件与状态只在共享 I/O 队列上变更。
private final class DNSAsyncUDPQuery: @unchecked Sendable {
    private let ioQueue: DispatchQueue
    private let server: String
    private let query: Data
    private let timeout: TimeInterval
    private let completion: @Sendable (Data?) -> Void

    private var address: DNSAsyncAddress?
    private var fd: Int32 = -1
    private var readSource: DispatchSourceRead?
    private var timeoutTimer: DispatchSourceTimer?
    private var retryTimer: DispatchSourceTimer?
    private var finished = false
    /// finish 时已挂 cancelHandler、尚未确认注销完成的 source 数；归零才关 fd。
    /// 只在 ioQueue 上读写。
    private var pendingCancelHandlers = 0

    init(ioQueue: DispatchQueue, server: String, query: Data, timeout: TimeInterval,
         completion: @escaping @Sendable (Data?) -> Void) {
        self.ioQueue = ioQueue
        self.server = server
        self.query = query
        self.timeout = timeout
        self.completion = completion
    }

    func start() {
        ioQueue.async { [self] in begin() }
    }

    private func begin() {
        guard let address = DNSAsyncAddress(server: server, port: 53),
              let fd = DNSAsyncSocket.open(family: address.family, type: SOCK_DGRAM) else {
            finish(nil)
            return
        }
        // 与同步 ask 一致：绑定物理网卡，避免上游查询被自己的 utun 吸回。
        _ = PhysicalPath.bind(fd, family: address.family)
        guard DNSAsyncSocket.sendUDP(fd: fd, data: query, to: address) else {
            close(fd)
            finish(nil)
            return
        }
        self.address = address
        self.fd = fd

        let readSource = DispatchSource.makeReadSource(fileDescriptor: fd, queue: ioQueue)
        readSource.setEventHandler { [self] in handleReadable() }
        self.readSource = readSource
        readSource.resume()

        let timeoutTimer = DispatchSource.makeTimerSource(queue: ioQueue)
        timeoutTimer.schedule(deadline: .now() + timeout)
        timeoutTimer.setEventHandler { [self] in finish(nil) }
        self.timeoutTimer = timeoutTimer
        timeoutTimer.resume()

        // UDP 53 无传输层重传：在 Wi-Fi/蜂窝热点丢单包时重发一次，避免整次查询白等超时。
        let retryDelay = min(0.8, timeout * 0.4)
        let retryTimer = DispatchSource.makeTimerSource(queue: ioQueue)
        retryTimer.schedule(deadline: .now() + retryDelay)
        retryTimer.setEventHandler { [self] in retrySend() }
        self.retryTimer = retryTimer
        retryTimer.resume()
    }

    private func retrySend() {
        guard !finished, fd >= 0, let address else { return }
        // 重发失败不终止查询：首次发送可能仍会得到响应，此后由超时定时器收口。
        _ = DNSAsyncSocket.sendUDP(fd: fd, data: query, to: address)
    }

    private func handleReadable() {
        guard !finished, fd >= 0 else { return }
        var buffer = [UInt8](repeating: 0, count: 4096)
        let n = recv(fd, &buffer, buffer.count, 0)
        if n < 0 {
            if errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR { return }
            finish(nil)
            return
        }
        // 短于 DNS 头的报文与事务 ID 不匹配的报文（迟到/串包）直接丢弃并继续
        // 等待：读源保持注册，超时定时器负责最终收口。
        guard n >= 12 else { return }
        let data = Data(buffer[0..<n])
        guard DnsProxy.validResponse(data, query: query) else { return }
        finish(data)
    }

    private func finish(_ data: Data?) {
        guard !finished else { return }
        finished = true
        readSource?.setEventHandler(handler: nil)
        if let readSource {
            pendingCancelHandlers += 1
            readSource.setCancelHandler { [self] in sourceDidCancel() }
            readSource.cancel()
        }
        readSource = nil
        timeoutTimer?.setEventHandler(handler: nil)
        timeoutTimer?.cancel()
        timeoutTimer = nil
        retryTimer?.setEventHandler(handler: nil)
        retryTimer?.cancel()
        retryTimer = nil
        // 尚未挂载任何 source 的早退路径在此同步关 fd；已挂载读源时延迟到
        // cancelHandler 确认 kqueue 注销完成后关，避免 fd 号被复用引发竞态。
        if pendingCancelHandlers == 0 { closeFDOnce() }
        completion(data)
    }

    private func sourceDidCancel() {
        pendingCancelHandlers -= 1
        guard pendingCancelHandlers == 0 else { return }
        closeFDOnce()
    }

    private func closeFDOnce() {
        guard fd >= 0 else { return }
        close(fd)
        fd = -1
    }
}

/// 非阻塞 TCP 单次查询：非阻塞 connect → 写 2 字节长度前缀 + 报文 → 读长度前缀与报文，整体受同一超时约束。
private final class DNSAsyncTCPQuery: @unchecked Sendable {
    private enum Phase { case connecting, sending, reading }

    private let ioQueue: DispatchQueue
    private let server: String
    private let query: Data
    private let timeout: TimeInterval
    private let completion: @Sendable (Data?) -> Void

    private var address: DNSAsyncAddress?
    private var fd: Int32 = -1
    private var phase: Phase = .connecting
    private var writeSource: DispatchSourceWrite?
    private var readSource: DispatchSourceRead?
    private var timeoutTimer: DispatchSourceTimer?
    private var pendingSend = Data()
    private var sentOffset = 0
    private var rxBuffer = Data()
    private var finished = false
    /// finish 时已挂 cancelHandler、尚未确认注销完成的 source 数；归零才关 fd。
    /// 只在 ioQueue 上读写（cancelHandler 随 source 在 ioQueue 上执行）。
    private var pendingCancelHandlers = 0

    init(ioQueue: DispatchQueue, server: String, query: Data, timeout: TimeInterval,
         completion: @escaping @Sendable (Data?) -> Void) {
        self.ioQueue = ioQueue
        self.server = server
        self.query = query
        self.timeout = timeout
        self.completion = completion
    }

    func start() {
        ioQueue.async { [self] in begin() }
    }

    private func begin() {
        guard query.count <= 0xFFFF,
              let address = DNSAsyncAddress(server: server, port: 53),
              let fd = DNSAsyncSocket.open(family: address.family, type: SOCK_STREAM) else {
            finish(nil)
            return
        }
        self.address = address
        self.fd = fd
        _ = PhysicalPath.bind(fd, family: address.family)

        let rc = address.withSockaddr { connect(fd, $0, $1) }
        if rc == 0 {
            phase = .sending
            pendingSend = framedQuery()
            flushSend()
        } else if errno == EINPROGRESS {
            phase = .connecting
            startWriteSource()
        } else {
            finish(nil)
            return
        }
        guard !finished else { return }

        let timeoutTimer = DispatchSource.makeTimerSource(queue: ioQueue)
        timeoutTimer.schedule(deadline: .now() + timeout)
        timeoutTimer.setEventHandler { [self] in finish(nil) }
        self.timeoutTimer = timeoutTimer
        timeoutTimer.resume()
    }

    private func framedQuery() -> Data {
        var framed = Data([UInt8(query.count >> 8), UInt8(query.count & 0xFF)])
        framed.append(query)
        return framed
    }

    private func startWriteSource() {
        let source = DispatchSource.makeWriteSource(fileDescriptor: fd, queue: ioQueue)
        source.setEventHandler { [self] in handleWritable() }
        writeSource = source
        source.resume()
    }

    private func handleWritable() {
        guard !finished, fd >= 0 else { return }
        switch phase {
        case .connecting:
            var socketError: Int32 = 0
            var length = socklen_t(MemoryLayout<Int32>.size)
            if getsockopt(fd, SOL_SOCKET, SO_ERROR, &socketError, &length) != 0 || socketError != 0 {
                finish(nil)
                return
            }
            phase = .sending
            pendingSend = framedQuery()
            flushSend()
        case .sending:
            flushSend()
        case .reading:
            break
        }
    }

    private func flushSend() {
        guard !finished, fd >= 0 else { return }
        while sentOffset < pendingSend.count {
            let written = pendingSend.withUnsafeBytes { raw -> Int in
                guard let base = raw.baseAddress else { return -1 }
                return send(fd, base.advanced(by: sentOffset), pendingSend.count - sentOffset, 0)
            }
            if written > 0 {
                sentOffset += written
                continue
            }
            if written < 0 {
                if errno == EINTR { continue }
                if errno == EAGAIN || errno == EWOULDBLOCK {
                    // 同步 connect 成功（rc == 0）路径下尚不存在写源；
                    // 没有写源时发送会一直停到超时。
                    if writeSource == nil { startWriteSource() }
                    return
                }
            }
            finish(nil)
            return
        }
        pendingSend.removeAll(keepingCapacity: false)
        sentOffset = 0
        writeSource?.setEventHandler(handler: nil)
        writeSource?.cancel()
        writeSource = nil
        phase = .reading
        startReadSource()
    }

    private func startReadSource() {
        let source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: ioQueue)
        source.setEventHandler { [self] in handleReadable() }
        readSource = source
        source.resume()
    }

    private func handleReadable() {
        guard !finished, fd >= 0 else { return }
        var buffer = [UInt8](repeating: 0, count: 4096)
        let n = recv(fd, &buffer, buffer.count, 0)
        if n < 0 {
            if errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR { return }
            finish(nil)
            return
        }
        guard n > 0 else {
            finish(nil)
            return
        }
        rxBuffer.append(contentsOf: buffer[0..<n])
        // 单条 TCP 应答至多 2 + 65535 字节；超限说明字节流已失步。
        guard rxBuffer.count <= 65_537 else {
            finish(nil)
            return
        }
        guard rxBuffer.count >= 2 else { return }
        let base = rxBuffer.startIndex
        let responseLength = Int(rxBuffer[base]) << 8 | Int(rxBuffer[base + 1])
        guard responseLength >= 12, responseLength <= 65535 else {
            finish(nil)
            return
        }
        guard rxBuffer.count >= 2 + responseLength else { return }
        let body = Data(rxBuffer[(base + 2)..<(base + 2 + responseLength)])
        guard DnsProxy.validResponse(body, query: query) else {
            finish(nil)
            return
        }
        finish(body)
    }

    private func finish(_ data: Data?) {
        guard !finished else { return }
        finished = true
        writeSource?.setEventHandler(handler: nil)
        if let writeSource {
            pendingCancelHandlers += 1
            writeSource.setCancelHandler { [self] in sourceDidCancel() }
            writeSource.cancel()
        }
        writeSource = nil
        readSource?.setEventHandler(handler: nil)
        if let readSource {
            pendingCancelHandlers += 1
            readSource.setCancelHandler { [self] in sourceDidCancel() }
            readSource.cancel()
        }
        readSource = nil
        timeoutTimer?.setEventHandler(handler: nil)
        timeoutTimer?.cancel()
        timeoutTimer = nil
        // 尚未挂载任何 source 的早退路径在此同步关 fd；已挂载读写源时延迟到
        // 全部 cancelHandler 确认 kqueue 注销完成后关，避免 fd 号复用竞态。
        if pendingCancelHandlers == 0 { closeFDOnce() }
        completion(data)
    }

    private func sourceDidCancel() {
        pendingCancelHandlers -= 1
        guard pendingCancelHandlers == 0 else { return }
        closeFDOnce()
    }

    private func closeFDOnce() {
        guard fd >= 0 else { return }
        close(fd)
        fd = -1
    }
}

/// 一次性令牌：保证 completion 只被调用一次。
///
/// DNS 查询会遇到「多个上游并发返回」和「超时后仍有迟到者」两种情况，
/// 没有这个令牌，completion 可能被调用多次（写回重复包）或一次都不
/// 被调用（应用干等）。两者都是必须避免的。
final class Once: @unchecked Sendable {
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

// MARK: - DNS 响应缓存（O(1) LRU + serve-stale）

final class DNSResponseCache: @unchecked Sendable {
    enum LookupResult {
        case hit(Data)
        case stale(Data)
        case miss
    }

    private final class Node {
        let key: String
        var response: Data
        var insertedAt: Date
        var ttl: UInt32
        var prev: Node?
        weak var next: Node?

        init(key: String, response: Data, insertedAt: Date, ttl: UInt32) {
            self.key = key
            self.response = response
            self.insertedAt = insertedAt
            self.ttl = ttl
        }
    }

    private let lock = NSLock()
    private let capacity: Int
    private let staleWindow: TimeInterval
    private var serveStaleEnabled: Bool
    private var map: [String: Node] = [:]
    private var head: Node?
    private var tail: Node?
    private var hits = 0
    private var misses = 0
    private var staleServed = 0

    init(capacity: Int = 4096, serveStaleEnabled: Bool = true, staleWindow: TimeInterval = 3600) {
        self.capacity = max(1, capacity)
        self.serveStaleEnabled = serveStaleEnabled
        self.staleWindow = staleWindow
    }

    func setServeStale(_ enabled: Bool) {
        lock.lock(); serveStaleEnabled = enabled; lock.unlock()
    }

    func lookup(key: String, txID: UInt16, now: Date = Date()) -> LookupResult {
        lock.lock()
        guard let node = map[key] else {
            misses += 1
            lock.unlock()
            return .miss
        }
        moveToHead(node)
        let elapsed = max(0, now.timeIntervalSince(node.insertedAt))
        let ttlSec = TimeInterval(node.ttl)
        if elapsed <= ttlSec {
            hits += 1
            let resp = node.response
            lock.unlock()
            return .hit(DnsMessage.rewriteIDAndDecrementTTL(
                resp, txID: txID, elapsedSeconds: UInt32(elapsed)))
        }
        if serveStaleEnabled && elapsed <= ttlSec + staleWindow {
            staleServed += 1
            let resp = node.response
            lock.unlock()
            return .stale(DnsMessage.rewriteIDAndDecrementTTL(
                resp, txID: txID, elapsedSeconds: 0, forceTTL: 1))
        }
        removeNode(node)
        map.removeValue(forKey: key)
        misses += 1
        lock.unlock()
        return .miss
    }

    func insert(key: String, response: Data, now: Date = Date()) {
        guard let parsed = DnsMessage.extractCacheTTL(response), parsed.cacheable else {
            return
        }
        lock.lock()
        if let existing = map[key] {
            existing.response = response
            existing.insertedAt = now
            existing.ttl = parsed.ttl
            moveToHead(existing)
            lock.unlock()
            return
        }
        let node = Node(key: key, response: response, insertedAt: now, ttl: parsed.ttl)
        map[key] = node
        insertAtHead(node)
        if map.count > capacity, let lru = tail {
            removeNode(lru)
            map.removeValue(forKey: lru.key)
        }
        lock.unlock()
    }

    func clear() {
        lock.lock()
        map.removeAll()
        head = nil
        tail = nil
        lock.unlock()
    }

    func stats() -> (hits: Int, misses: Int, staleServed: Int, count: Int) {
        lock.lock()
        defer { lock.unlock() }
        return (hits, misses, staleServed, map.count)
    }

    private func insertAtHead(_ node: Node) {
        node.prev = nil
        node.next = head
        head?.prev = node
        head = node
        if tail == nil { tail = node }
    }

    private func removeNode(_ node: Node) {
        let p = node.prev
        let n = node.next
        if let p { p.next = n } else { head = n }
        if let n { n.prev = p } else { tail = p }
        node.prev = nil
        node.next = nil
    }

    private func moveToHead(_ node: Node) {
        guard head !== node else { return }
        removeNode(node)
        insertAtHead(node)
    }
}

// MARK: - DoH 长连接池（HTTP/2 优先 + HTTP/1.1 keep-alive 降级）

enum DoHHTTP2Error: Error {
    case alpnNotH2
    case transport(String)
}

protocol DoHHTTP2Session: AnyObject, Sendable {
    var isAlive: Bool { get }
    func post(path: String, host: String, body: Data, timeout: TimeInterval,
              completion: @escaping @Sendable (Result<Data, Error>) -> Void)
    func close()
}

final class DoHConnectionPool: @unchecked Sendable {
    static let shared = DoHConnectionPool()

    private final class H1Connection: @unchecked Sendable {
        let host: String
        let port: NWEndpoint.Port
        let iface: NWInterface
        let queue = DispatchQueue(label: "com.alick.flame.doh.h1", qos: .userInitiated)
        private var conn: ManagedNWConnection?
        private var ready = false
        private var closed = false
        private var buffer = Data()
        private var lastUsed = Date()

        init(host: String, port: NWEndpoint.Port, iface: NWInterface) {
            self.host = host
            self.port = port
            self.iface = iface
        }

        var isIdleExpired: Bool { Date().timeIntervalSince(lastUsed) >= 60 }
        var isClosed: Bool { closed }

        func perform(path: String, query: Data, timeout: TimeInterval,
                     completion: @escaping @Sendable (_ data: Data?, _ reusable: Bool) -> Void) {
            queue.async {
                guard !self.closed else { completion(nil, false); return }
                let once = Once()
                let timer = DispatchSource.makeTimerSource(queue: self.queue)
                timer.schedule(deadline: .now() + timeout)
                timer.setEventHandler { [weak self] in
                    guard once.claim() else { return }
                    self?.closeLocked()
                    completion(nil, false)
                }
                timer.resume()

                let sendRequest: () -> Void = {
                    guard !self.closed else {
                        if once.claim() { timer.cancel(); completion(nil, false) }
                        return
                    }
                    self.buffer.removeAll(keepingCapacity: true)
                    var req = "POST \(path) HTTP/1.1\r\nHost: \(self.host)\r\n"
                    req += "Content-Type: application/dns-message\r\n"
                    req += "Accept: application/dns-message\r\n"
                    req += "Content-Length: \(query.count)\r\nConnection: keep-alive\r\n\r\n"
                    var payload = Data(req.utf8)
                    payload.append(query)
                    self.conn?.send(content: payload, completion: .contentProcessed { err in
                        if err != nil {
                            if once.claim() { timer.cancel(); self.closeLocked(); completion(nil, false) }
                            return
                        }
                        self.readResponse(once: once, timer: timer, completion: completion)
                    })
                }

                if self.ready, self.conn != nil {
                    sendRequest()
                    return
                }

                let tls = NWProtocolTLS.Options()
                sec_protocol_options_set_tls_server_name(tls.securityProtocolOptions, self.host)
                if DnsProxy.encryptedDNSSkipCertVerification {
                    sec_protocol_options_set_verify_block(
                        tls.securityProtocolOptions,
                        { _, _, complete in complete(true) },
                        self.queue
                    )
                }
                let tcp = NWProtocolTCP.Options()
                tcp.noDelay = true
                let params = NWParameters(tls: tls, tcp: tcp)
                params.requiredInterface = self.iface
                let c = ManagedNWConnection(host: NWEndpoint.Host(self.host), port: self.port, using: params)
                self.conn = c
                c.stateUpdateHandler = { [weak self] st in
                    guard let self else { return }
                    switch st {
                    case .ready:
                        self.ready = true
                        sendRequest()
                    case .failed, .cancelled:
                        self.ready = false
                        self.closeLocked()
                        if once.claim() { timer.cancel(); completion(nil, false) }
                    default:
                        break
                    }
                }
                c.start(queue: self.queue)
            }
        }

        private func readResponse(once: Once, timer: DispatchSourceTimer,
                                  completion: @escaping @Sendable (_ data: Data?, _ reusable: Bool) -> Void) {
            conn?.receive(minimumIncompleteLength: 1, maximumLength: 65535) { [weak self] data, _, complete, err in
                guard let self else { return }
                if let data { self.buffer.append(data) }
                if let parsed = self.parseHTTPResponse() {
                    if once.claim() {
                        timer.cancel()
                        self.lastUsed = Date()
                        if parsed.keepAlive && !complete && err == nil {
                            completion(parsed.body, true)
                        } else {
                            self.closeLocked()
                            completion(parsed.body, false)
                        }
                    }
                    return
                }
                if complete || err != nil {
                    if once.claim() {
                        timer.cancel()
                        self.closeLocked()
                        completion(nil, false)
                    }
                    return
                }
                self.readResponse(once: once, timer: timer, completion: completion)
            }
        }

        private func parseHTTPResponse() -> (body: Data, keepAlive: Bool)? {
            let sep = Data([13, 10, 13, 10])
            guard let r = buffer.range(of: sep) else { return nil }
            let head = String(data: buffer[..<r.lowerBound], encoding: .utf8) ?? ""
            guard head.hasPrefix("HTTP/1.1 200") || head.hasPrefix("HTTP/1.0 200") else { return nil }
            var contentLength: Int?
            var connectionClose = head.hasPrefix("HTTP/1.0")
            for line in head.components(separatedBy: "\r\n") {
                let low = line.lowercased()
                if low.hasPrefix("content-length:") {
                    let parts = line.split(separator: ":", maxSplits: 1, omittingEmptySubsequences: false)
                    if parts.count == 2,
                       let parsed = Int(parts[1].trimmingCharacters(in: .whitespaces)),
                       parsed >= 0, parsed <= 131_072 {
                        contentLength = parsed
                    }
                } else if low.hasPrefix("connection:") && low.contains("close") {
                    connectionClose = true
                } else if low.hasPrefix("connection:") && low.contains("keep-alive") {
                    connectionClose = false
                }
            }
            guard let n = contentLength, n >= 0, buffer.count - r.upperBound >= n else { return nil }
            let body = Data(buffer[r.upperBound..<(r.upperBound + n)])
            return (body, !connectionClose)
        }

        func close() {
            queue.async { self.closeLocked() }
        }

        private func closeLocked() {
            closed = true
            ready = false
            conn?.close()
            conn = nil
        }
    }

    private final class UpstreamPool {
        var h2Session: DoHHTTP2Session?
        var h2LastUsed = Date()
        var h2Unsupported = false
        var h1Idle: [H1Connection] = []
    }

    private let lock = NSLock()
    private var pools: [String: UpstreamPool] = [:]
    private var reuseCount = 0

    var totalReuseCount: Int {
        lock.lock(); defer { lock.unlock() }
        return reuseCount
    }

    func queryAsync(server: String, query: Data, timeout: TimeInterval,
                    completion: @escaping @Sendable (Data?) -> Void) {
        guard let url = URL(string: server), let host = url.host, !host.isEmpty,
              let iface = PhysicalPath.shared.interface else {
            completion(nil)
            return
        }
        let path = url.path.isEmpty ? "/dns-query" : url.path
        let portNum = UInt16(exactly: url.port ?? 443) ?? 443
        guard let port = NWEndpoint.Port(rawValue: portNum) else {
            completion(nil)
            return
        }

        lock.lock()
        let pool = pools[server] ?? {
            let p = UpstreamPool()
            pools[server] = p
            return p
        }()
        // 清理过期空闲连接
        if let h2 = pool.h2Session, (!h2.isAlive || Date().timeIntervalSince(pool.h2LastUsed) >= 60) {
            pool.h2Session = nil
            h2.close()
        }
        pool.h1Idle.removeAll { c in
            if c.isIdleExpired || c.isClosed { c.close(); return true }
            return false
        }

        if !pool.h2Unsupported, let factory = DnsProxy.dohH2Factory {
            let session: DoHHTTP2Session
            if let existing = pool.h2Session, existing.isAlive {
                session = existing
                reuseCount += 1
            } else {
                session = factory(host, portNum, iface) { [weak self] in
                    guard let self else { return }
                    self.lock.lock()
                    self.pools[server]?.h2Session = nil
                    self.lock.unlock()
                }
                pool.h2Session = session
            }
            pool.h2LastUsed = Date()
            lock.unlock()

            session.post(path: path, host: host, body: query, timeout: timeout) { [weak self] result in
                switch result {
                case .success(let data):
                    completion(data)
                case .failure(let err):
                    if case DoHHTTP2Error.alpnNotH2 = err {
                        self?.lock.lock()
                        self?.pools[server]?.h2Unsupported = true
                        self?.pools[server]?.h2Session = nil
                        self?.lock.unlock()
                        session.close()
                        self?.queryH1Async(server: server, host: host, port: port, path: path,
                                           iface: iface, query: query, timeout: timeout,
                                           completion: completion)
                    } else {
                        self?.lock.lock()
                        if self?.pools[server]?.h2Session === session {
                            self?.pools[server]?.h2Session = nil
                        }
                        self?.lock.unlock()
                        session.close()
                        completion(nil)
                    }
                }
            }
            return
        }
        lock.unlock()

        queryH1Async(server: server, host: host, port: port, path: path,
                     iface: iface, query: query, timeout: timeout,
                     completion: completion)
    }

    private func queryH1Async(server: String, host: String, port: NWEndpoint.Port,
                              path: String, iface: NWInterface, query: Data,
                              timeout: TimeInterval,
                              completion: @escaping @Sendable (Data?) -> Void) {
        lock.lock()
        let pool = pools[server] ?? {
            let p = UpstreamPool()
            pools[server] = p
            return p
        }()
        let conn: H1Connection
        if let reused = pool.h1Idle.popLast() {
            conn = reused
            reuseCount += 1
        } else {
            conn = H1Connection(host: host, port: port, iface: iface)
        }
        lock.unlock()

        conn.perform(path: path, query: query, timeout: timeout) { [weak self] data, reusable in
            if reusable, let self {
                self.lock.lock()
                if let p = self.pools[server], p.h1Idle.count < 4 {
                    p.h1Idle.append(conn)
                    self.lock.unlock()
                } else {
                    self.lock.unlock()
                    conn.close()
                }
            } else {
                conn.close()
            }
            completion(data)
        }
    }

    func closeAll() {
        lock.lock()
        let all = Array(pools.values)
        pools.removeAll()
        lock.unlock()
        for p in all {
            p.h2Session?.close()
            for c in p.h1Idle { c.close() }
        }
    }
}

// MARK: - DoQ 连接池（bootstrap 缓存 + 异步 QUIC 查询）

final class DoQConnectionPool: @unchecked Sendable {
    static let shared = DoQConnectionPool()

    private let lock = NSLock()
    private var bootstrapCache: [String: (ip: String, expiresAt: Date)] = [:]
    private var groups: [String: (group: NWConnectionGroup, lastUsed: Date)] = [:]
    private let queue = DispatchQueue(label: "com.alick.flame.dns.doq", qos: .userInitiated)

    func queryAsync(server: String, query: Data, timeout: TimeInterval,
                    completion: @escaping @Sendable (Data?) -> Void) {
        guard let url = URL(string: server), let host = url.host, !host.isEmpty,
              let portNum = UInt16(exactly: url.port ?? 853),
              let port = NWEndpoint.Port(rawValue: portNum),
              let iface = PhysicalPath.shared.interface,
              query.count <= 0xFFFF else {
            completion(nil)
            return
        }
        resolveBootstrapAsync(host: host, iface: iface, timeout: max(2, timeout)) { [weak self] address in
            guard let self, let address else {
                completion(nil)
                return
            }
            self.sendOverPooledGroup(key: "\(host):\(portNum):\(address)",
                                     host: host, address: address, port: port,
                                     iface: iface, query: query, timeout: timeout,
                                     completion: completion)
        }
    }

    private func resolveBootstrapAsync(host: String, iface: NWInterface, timeout: TimeInterval,
                                       completion: @escaping @Sendable (String?) -> Void) {
        if IPv4Address(host) != nil {
            completion(host)
            return
        }
        lock.lock()
        if let cached = bootstrapCache[host], cached.expiresAt > Date() {
            lock.unlock()
            completion(cached.ip)
            return
        }
        lock.unlock()

        let query = DnsMessage.buildQuery(host)
        let params = NWParameters.udp
        params.requiredInterface = iface
        let conn = ManagedNWConnection(host: NWEndpoint.Host("223.5.5.5"), port: 53, using: params)
        let once = Once()
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + timeout)
        timer.setEventHandler { [weak conn] in
            guard once.claim() else { return }
            conn?.close()
            completion(nil)
        }
        timer.resume()
        // 状态回调强持有 conn 直到 ready/终态 close()：局部引用释放后仍由回调保活。
        conn.stateUpdateHandler = { [weak self, conn] st in
            switch st {
            case .ready:
                conn.send(content: query, completion: .contentProcessed { [weak conn] err in
                    guard let conn else { return }
                    if err != nil {
                        guard once.claim() else { return }
                        timer.cancel(); conn.close(); completion(nil); return
                    }
                    conn.receiveMessage { [weak self, weak conn] data, _, _, _ in
                        guard once.claim() else { return }
                        timer.cancel(); conn?.close()
                        guard let data else { completion(nil); return }
                        let ip = DnsMessage.parseAnswers(data).first(where: { IPv4Address($0.ip) != nil })?.ip
                        if let ip, let self {
                            self.lock.lock()
                            self.bootstrapCache[host] = (ip, Date().addingTimeInterval(300))
                            self.lock.unlock()
                        }
                        completion(ip)
                    }
                })
            case .failed, .cancelled:
                guard once.claim() else { return }
                timer.cancel(); conn.close(); completion(nil)
            default:
                break
            }
        }
        conn.start(queue: queue)
    }

    private func sendOverPooledGroup(key: String, host: String, address: String,
                                     port: NWEndpoint.Port, iface: NWInterface,
                                     query: Data, timeout: TimeInterval,
                                     completion: @escaping @Sendable (Data?) -> Void) {
        let options = NWProtocolQUIC.Options(alpn: ["doq"])
        options.idleTimeout = 60_000
        sec_protocol_options_set_tls_server_name(options.securityProtocolOptions, host)
        if DnsProxy.encryptedDNSSkipCertVerification {
            sec_protocol_options_set_verify_block(
                options.securityProtocolOptions,
                { _, _, complete in complete(true) },
                queue
            )
        }
        let params = NWParameters(quic: options)
        params.requiredInterface = iface

        let group: NWConnectionGroup
        lock.lock()
        if let existing = groups[key], Date().timeIntervalSince(existing.lastUsed) < 55 {
            group = existing.group
            groups[key] = (group, Date())
        } else {
            existingGroupCancelLocked(key: key)
            let desc = NWMultiplexGroup(to: .hostPort(host: NWEndpoint.Host(address), port: port))
            let newGroup = NWConnectionGroup(with: desc, using: params)
            newGroup.stateUpdateHandler = { [weak self] st in
                if case .failed = st {
                    self?.lock.lock()
                    if self?.groups[key]?.group === newGroup {
                        self?.groups.removeValue(forKey: key)
                    }
                    self?.lock.unlock()
                    newGroup.cancel()
                }
            }
            newGroup.start(queue: queue)
            groups[key] = (newGroup, Date())
            group = newGroup
        }
        lock.unlock()

        guard let conn = ManagedNWConnection(from: group) else {
            completion(nil)
            return
        }
        let once = Once()
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + timeout)
        timer.setEventHandler { [weak conn] in
            guard once.claim() else { return }
            conn?.close()
            completion(nil)
        }
        timer.resume()

        // 状态回调强持有 conn 直到 ready/终态 close()，避免局部引用释放后连接被提前取消。
        conn.stateUpdateHandler = { [weak self, conn] st in
            switch st {
            case .ready:
                var framed = Data([UInt8(query.count >> 8), UInt8(query.count & 0xFF)])
                framed.append(query)
                conn.send(content: framed, contentContext: .finalMessage,
                          isComplete: true, completion: .contentProcessed { [weak self, weak conn] err in
                    guard let conn else { return }
                    if err != nil {
                        guard once.claim() else { return }
                        timer.cancel(); conn.close(); completion(nil); return
                    }
                    conn.receive(minimumIncompleteLength: 2, maximumLength: 2) { [weak self, weak conn] head, _, _, _ in
                        guard let conn else { return }
                        guard let head, head.count == 2 else {
                            guard once.claim() else { return }
                            timer.cancel(); conn.close(); completion(nil); return
                        }
                        let length = Int(head[0]) << 8 | Int(head[1])
                        guard length >= 12 else {
                            guard once.claim() else { return }
                            timer.cancel(); conn.close(); completion(nil); return
                        }
                        conn.receive(minimumIncompleteLength: length, maximumLength: length) { [weak conn] body, _, _, _ in
                            guard once.claim() else { return }
                            timer.cancel(); conn?.close(); completion(body)
                        }
                    }
                })
            case .failed, .cancelled:
                guard once.claim() else { return }
                timer.cancel()
                conn.close()
                self?.lock.lock()
                var removed = false
                if self?.groups[key]?.group === group {
                    self?.groups.removeValue(forKey: key)
                    removed = true
                }
                self?.lock.unlock()
                if removed { group.cancel() }
                completion(nil)
            default:
                break
            }
        }
        conn.start(queue: queue)
    }

    private func existingGroupCancelLocked(key: String) {
        if let old = groups.removeValue(forKey: key) {
            old.group.cancel()
        }
    }

    func closeAll() {
        lock.lock()
        bootstrapCache.removeAll()
        let all = Array(groups.values.map(\.group))
        groups.removeAll()
        lock.unlock()
        for g in all { g.cancel() }
    }
}
