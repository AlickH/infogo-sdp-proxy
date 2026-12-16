import Foundation
import Darwin

/// 局域网网关（旁路由）接入的外部设备追踪器。
/// 统计经内核 IP 转发进入 `utun` 的非本机局域网设备（排除本机所有网卡 IP 与 `LocalProxyServer` 代理流量）。
final class LANGatewayClientTracker: @unchecked Sendable {
    static let shared = LANGatewayClientTracker()

    struct ClientRecord {
        let ip: String
        let firstSeen: TimeInterval
        var lastSeen: TimeInterval
        var activeConnections: Int
        var totalConnections: Int
        var bytesIn: UInt64
        var bytesOut: UInt64
        var protocols: Set<String>
    }

    private let lock = NSLock()
    private var clients: [String: ClientRecord] = [:]
    private var cachedSelfIPs: Set<String> = []
    private var lastSelfIPsRefresh: TimeInterval = 0

    private static let maxClients = 64
    private static let onlineWindow: TimeInterval = 30
    private static let selfIPCacheTTL: TimeInterval = 5

    private init() {}

    /// 从 `localAddress`（如 `192.168.1.50:54321`）提取外部局域网网关设备 IPv4；本机或非私网地址返回 nil。
    func externalGatewayIP(from localAddress: String?) -> String? {
        guard let localAddress, !localAddress.isEmpty else { return nil }
        var ip = localAddress
        if ip.hasPrefix("["), let close = ip.firstIndex(of: "]") {
            ip = String(ip[ip.index(after: ip.startIndex)..<close])
        } else if let colon = ip.lastIndex(of: ":") {
            ip = String(ip[..<colon])
        }
        if let pct = ip.firstIndex(of: "%") {
            ip = String(ip[..<pct])
        }
        if ip.lowercased().hasPrefix("::ffff:") {
            ip = String(ip.dropFirst(7))
        }
        guard !ip.isEmpty, Self.isPrivateLANIPv4(ip) else { return nil }
        if ip.hasPrefix("198.18.") || ip.hasPrefix("198.19.") || ip.hasPrefix("127.") || ip.hasPrefix("169.254.") {
            return nil
        }
        if selfInterfaceIPs().contains(ip) {
            return nil
        }
        return ip
    }

    private func selfInterfaceIPs() -> Set<String> {
        let now = Date().timeIntervalSince1970
        lock.lock()
        if now - lastSelfIPsRefresh < Self.selfIPCacheTTL, !cachedSelfIPs.isEmpty {
            let snap = cachedSelfIPs
            lock.unlock()
            return snap
        }
        lock.unlock()

        var fresh = Set<String>()
        var ifap: UnsafeMutablePointer<ifaddrs>?
        if getifaddrs(&ifap) == 0, let first = ifap {
            defer { freeifaddrs(first) }
            var ptr: UnsafeMutablePointer<ifaddrs>? = first
            while let cur = ptr {
                if let addr = cur.pointee.ifa_addr, Int32(addr.pointee.sa_family) == AF_INET {
                    var sin = addr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee }
                    var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
                    if inet_ntop(AF_INET, &sin.sin_addr, &buf, socklen_t(INET_ADDRSTRLEN)) != nil {
                        let ip = String(cString: buf)
                        if !ip.isEmpty { fresh.insert(ip) }
                    }
                }
                ptr = cur.pointee.ifa_next
            }
        }

        lock.lock()
        cachedSelfIPs = fresh
        lastSelfIPsRefresh = now
        lock.unlock()
        return fresh
    }

    private static func isPrivateLANIPv4(_ ip: String) -> Bool {
        var addr = in_addr()
        guard ip.withCString({ inet_pton(AF_INET, $0, &addr) }) == 1 else { return false }
        let h = UInt32(bigEndian: addr.s_addr)
        let b0 = (h >> 24) & 0xFF
        let b1 = (h >> 16) & 0xFF
        if b0 == 10 { return true }
        if b0 == 172 && (16...31).contains(b1) { return true }
        if b0 == 192 && b1 == 168 { return true }
        return false
    }

    func recordConnect(ip: String, proto: String?) {
        let now = Date().timeIntervalSince1970
        let normalizedProto = Self.normalizeProto(proto)
        lock.lock()
        if var rec = clients[ip] {
            rec.lastSeen = now
            rec.activeConnections += 1
            rec.totalConnections += 1
            if let normalizedProto { rec.protocols.insert(normalizedProto) }
            clients[ip] = rec
        } else {
            evictIfNeededLocked()
            var protos = Set<String>()
            if let normalizedProto { protos.insert(normalizedProto) }
            clients[ip] = ClientRecord(
                ip: ip,
                firstSeen: now,
                lastSeen: now,
                activeConnections: 1,
                totalConnections: 1,
                bytesIn: 0,
                bytesOut: 0,
                protocols: protos
            )
        }
        lock.unlock()
    }

    func recordTrafficDelta(ip: String, bytesIn: UInt64, bytesOut: UInt64) {
        guard bytesIn > 0 || bytesOut > 0 else { return }
        let now = Date().timeIntervalSince1970
        lock.lock()
        if var rec = clients[ip] {
            rec.lastSeen = now
            rec.bytesIn &+= bytesIn
            rec.bytesOut &+= bytesOut
            clients[ip] = rec
        }
        lock.unlock()
    }

    func recordDisconnect(ip: String, bytesInDelta: UInt64, bytesOutDelta: UInt64) {
        let now = Date().timeIntervalSince1970
        lock.lock()
        if var rec = clients[ip] {
            rec.lastSeen = now
            rec.activeConnections = max(0, rec.activeConnections - 1)
            rec.bytesIn &+= bytesInDelta
            rec.bytesOut &+= bytesOutDelta
            clients[ip] = rec
        }
        lock.unlock()
    }

    func recordTerminal(ip: String, proto: String?) {
        let now = Date().timeIntervalSince1970
        let normalizedProto = Self.normalizeProto(proto)
        lock.lock()
        if var rec = clients[ip] {
            rec.lastSeen = now
            rec.totalConnections += 1
            if let normalizedProto { rec.protocols.insert(normalizedProto) }
            clients[ip] = rec
        } else {
            evictIfNeededLocked()
            var protos = Set<String>()
            if let normalizedProto { protos.insert(normalizedProto) }
            clients[ip] = ClientRecord(
                ip: ip,
                firstSeen: now,
                lastSeen: now,
                activeConnections: 0,
                totalConnections: 1,
                bytesIn: 0,
                bytesOut: 0,
                protocols: protos
            )
        }
        lock.unlock()
    }

    func snapshot() -> [[String: Any]] {
        let now = Date().timeIntervalSince1970
        lock.lock()
        let records = Array(clients.values)
        lock.unlock()
        let sorted = records.sorted { lhs, rhs in
            let lOnline = (now - lhs.lastSeen) < Self.onlineWindow || lhs.activeConnections > 0
            let rOnline = (now - rhs.lastSeen) < Self.onlineWindow || rhs.activeConnections > 0
            if lOnline != rOnline { return lOnline }
            return lhs.ip.localizedStandardCompare(rhs.ip) == .orderedAscending
        }
        return sorted.map { rec in
            let online = (now - rec.lastSeen) < Self.onlineWindow || rec.activeConnections > 0
            return [
                "ip": rec.ip,
                "firstSeen": rec.firstSeen,
                "lastSeen": rec.lastSeen,
                "activeConnections": rec.activeConnections,
                "totalConnections": rec.totalConnections,
                "bytesIn": rec.bytesIn,
                "bytesOut": rec.bytesOut,
                "protocols": rec.protocols.sorted(),
                "online": online,
            ]
        }
    }

    func clearOffline() {
        let now = Date().timeIntervalSince1970
        lock.lock()
        clients = clients.filter { _, rec in
            (now - rec.lastSeen) < Self.onlineWindow || rec.activeConnections > 0
        }
        lock.unlock()
    }

    func remove(ip: String) {
        lock.lock()
        clients.removeValue(forKey: ip)
        lock.unlock()
    }

    private func evictIfNeededLocked() {
        if clients.count >= Self.maxClients,
           let victim = clients.values
            .filter({ $0.activeConnections == 0 })
            .min(by: { $0.lastSeen < $1.lastSeen }) {
            clients.removeValue(forKey: victim.ip)
        }
    }

    private static func normalizeProto(_ raw: String?) -> String? {
        guard let raw else { return nil }
        let upper = raw.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        guard !upper.isEmpty else { return nil }
        if upper.hasPrefix("HTTP") { return "HTTP" }
        if upper.hasPrefix("TLS") || upper == "HTTPS" { return "HTTPS" }
        if upper == "QUIC" { return "QUIC" }
        if upper == "UDP" { return "UDP" }
        if upper == "TCP" { return "TCP" }
        return upper
    }
}

/// 最近请求记录。
///
/// ## 与日志的区别
///
/// 日志是给人读的排查材料：一行一条，混杂各模块的中间状态，写完就不该再被
/// 程序消费。请求记录是**结构化数据**，回答「刚才这些连接分别去了哪」：
/// 目标、命中哪条规则、进了哪个策略组、最终是哪个节点、花了多少流量。
///
/// 两者混在一起的后果是都被拖累：日志为了塞进结构化字段变得难读，界面为了
/// 从中抽取字段而反复解析上万行文本。分开之后各司其职。
///
/// ## 为什么按连接而不是按包
///
/// 一个网页会拆成几十上百个 IP 包。按包记等于在数分片，对排查没有意义；
/// 按连接记才对应「用户发起了一次访问」。
final class RequestLog: @unchecked Sendable {
    static let shared = RequestLog()

    /// 保留条数。Surge iOS 是 50，这里放宽些——桌面端内存不紧张，
    /// 而且排查「刚才那个页面为什么没打开」时往往要往前翻。
    /// 默认保留条数；用户可在设置里改，改完通过共享配置热应用。
    static let defaultLimit = 200
    /// 允许的范围。下限保证列表还有排查价值，上限挡住离谱输入。
    static let limitRange = 50...5000

    struct Event: Sendable {
        let offsetMs: Int
        let category: String
        let message: String
    }

    struct EventSeed {
        let kind: String
        let localAddress: String?
        let remoteAddress: String?
        let host: String
        let port: UInt16
        let rule: String?
        let policy: String?
    }

    struct Entry {
        /// 稳定身份。流量更新要靠它定位，不能从数组下标推断（数组会因
        /// 容量淘汰而整体前移）。
        let id: UUID
        /// 目标主机名（域名优先；纯 IP 访问时为 IP）
        let host: String
        let port: UInt16
        /// 源地址（本地 IP:端口）。排查「是不是某台设备的流量」时要用。
        let localAddress: String?
        /// 远端真实 IP。假 IP 已还原，这里是最终拨号的地址。
        var remoteAddress: String?
        /// 远端 IP 的国家/地区代码（CN / US …），来自 GeoIP。
        var country: String?
        /// 建连时按源端口快照的本地进程；建连后 helper 异步回填。
        var processPid: Int32?
        var processName: String?
        var processPath: String?
        /// 命中的规则原文，如 `DOMAIN-SUFFIX,google.com,PROXY`
        let rule: String?
        /// 规则指向的策略组名（规则第三段就是它）
        let group: String?
        /// 策略组解析后的最终节点
        let policy: String?
        /// 出站类型：stream / direct / reject / tunnel
        let kind: String
        /// 连接层协议：TCP / UDP / HTTP / HTTPS / QUIC / STUN / DNS。
        /// 首包特征出现后才能升级，识别不出来时保留传输层结论。
        var proto: String?
        /// 承载这条连接的 relay id（App 侧"打断连接"用）。三层隧道没有
        /// 连接对象，路由不到 relay，所以可能为空。
        var relayID: String?
        let startedAt: Date
        /// 代理拨号完成耗时（毫秒，从连接建立开始算）。
        var connectMs: Int?
        /// 首字节到达耗时（毫秒，从连接建立开始算）。
        var firstByteMs: Int?
        /// 代理连接建立 + 协议头发送完成耗时（毫秒）。
        var proxyMs: Int?
        var bytes: (in: UInt64, out: UInt64)
        /// nil 表示仍在进行
        var endedAt: Date?
        var error: String?
        /// 明文 HTTP 识别后的事务预览引用与摘要（非 HTTP 连接为 nil）。
        var httpTransactionID: String? = nil
        var httpMethod: String? = nil
        var httpURL: String? = nil
        var httpStatus: Int? = nil
        var httpContentType: String? = nil
        /// 连接生命周期事件时间线（按相对耗时递增，供详情页按需拉取）。
        var events: [Event] = []
        /// 建连时的初始事件模板。详情页没打开时不生成字符串，首次追加/读取时再物化。
        var eventsSeed: EventSeed? = nil
        /// 若为局域网网关接入设备（非本机、非 LocalProxy），记录其源 IP 以便同步统计。
        var gatewayClientIP: String? = nil
        /// Entry 状态版本。任何进入 `liveSnapshot` 字典的字段变化时递增，
        /// `jsonCache` 据此判断该条目能否复用上次构造的字典。
        var revision: UInt64 = 0
    }

    /// 一条 entry 的 `liveSnapshot` 字典缓存：版本与瞬时速率都没变时整条复用。
    private struct CachedJSON {
        let revision: UInt64
        let rateIn: Double?
        let rateOut: Double?
        let object: [String: Any]
    }

    private let lock = NSLock()
    /// 定长环形缓冲 + `UUID → 槽位下标` 索引：
    /// 消除满载后每次 `begin` 的 O(N) 数组前移，以及 `updateTraffic`/`finish` 的 O(N) 线性扫描。
    /// 上一次 `liveSnapshot()` 时每条连接的字节数，用来算瞬时速率。
    private var lastSample: [UUID: (at: Date, bytesIn: UInt64, bytesOut: UInt64)] = [:]
    /// 最近一次 `liveSnapshot()` 构造的条目字典，键与 `lastSample` 同生命周期。
    private var jsonCache: [UUID: CachedJSON] = [:]
    /// 最近被拒绝的目标 → 时间，用于合并同一目标的重复拒绝记录。
    private var rejectDedupe: [String: Date] = [:]
    /// 最近失败连接独立环形缓冲（不被正常流量冲刷，供诊断包与诊断面板排查协议/节点缺陷）。
    private struct FailureRecord {
        let ts: Double
        let target: String
        let policy: String
        let proto: String
        let kind: String
        let bytesIn: UInt64
        let bytesOut: UInt64
        let error: String
    }
    private static let maxRecentFailures = 100
    private var recentFailures: [FailureRecord] = []

    private var capacity: Int = RequestLog.defaultLimit
    private var ring: [Entry?] = Array(repeating: nil, count: RequestLog.defaultLimit)
    private var ringHead = 0      // 下一个写入槽位（满载时即最旧槽位）
    private var ringCount = 0
    private var indexByID: [UUID: Int] = [:]

    private init() {
        indexByID.reserveCapacity(Self.defaultLimit)
    }

    // MARK: - 写入

    /// 把建连模板物化成事件列表。只在详情页读取或首次追加事件时调用。
    private static func seededEvents(_ seed: EventSeed) -> [Event] {
        var seeded: [Event] = []
        let connMsg = seed.kind == "tunnel"
            ? "Handled by L3 Tunnel" + (seed.localAddress.map { " · \($0)" } ?? "")
            : "Handled by VIF" + (seed.localAddress.map { " · \($0)" } ?? "")
        seeded.append(Event(offsetMs: 0, category: "Connection", message: connMsg))
        if let rule = seed.rule, !rule.isEmpty {
            seeded.append(Event(offsetMs: 0, category: "Rule", message: "Rule matched: \(rule)"))
        } else if let policy = seed.policy, !policy.isEmpty {
            seeded.append(Event(offsetMs: 0, category: "Rule", message: "Policy selected: \(policy)"))
        }
        let targetAddr = seed.remoteAddress ?? seed.host
        seeded.append(Event(offsetMs: 0, category: "Socket",
                            message: "Connecting with address: \(targetAddr):\(seed.port)"))
        return seeded
    }

    /// 记录一条新连接，返回它的稳定句柄（用于后续 O(1) 更新流量）。
    func begin(host: String, port: UInt16, rule: String?,
               group: String?, policy: String?, kind: String,
               proto: String? = nil,
               localAddress: String? = nil, remoteAddress: String? = nil,
               country: String? = nil,
               initialEvents: [(String, String)] = [],
               isLocalProxy: Bool = false) -> UUID {
        let id = UUID()
        let gwIP = isLocalProxy ? nil : LANGatewayClientTracker.shared.externalGatewayIP(from: localAddress)
        var entry = Entry(id: id, host: host, port: port,
                          localAddress: localAddress,
                          remoteAddress: remoteAddress, country: country,
                          rule: rule, group: group,
                          policy: policy, kind: kind, proto: proto, relayID: nil,
                          startedAt: Date(),
                          connectMs: nil, firstByteMs: nil, proxyMs: nil,
                          bytes: (0, 0), endedAt: nil, error: nil,
                          gatewayClientIP: gwIP)
        if !initialEvents.isEmpty {
            entry.events = initialEvents.prefix(24).map { Event(offsetMs: 0, category: $0.0, message: $0.1) }
        } else {
            entry.eventsSeed = EventSeed(kind: kind, localAddress: localAddress,
                                         remoteAddress: remoteAddress, host: host, port: port,
                                         rule: rule, policy: policy)
        }
        lock.lock()
        insertLocked(entry)
        lock.unlock()
        if let gwIP {
            LANGatewayClientTracker.shared.recordConnect(ip: gwIP, proto: proto)
        }
        if let localAddress, let port = Self.port(of: localAddress) {
            let ipProto = Self.ipProto(from: proto)
            Self.pushPortToHelper(port, proto: ipProto)
            Self.snapshotProcess(id: id, sourcePort: port, proto: ipProto, allowLazyBackfill: true)
        }
        return id
    }

    private func insertLocked(_ entry: Entry) {
        if let evicted = ring[ringHead] {
            indexByID.removeValue(forKey: evicted.id)
            jsonCache.removeValue(forKey: evicted.id)
        }
        ring[ringHead] = entry
        indexByID[entry.id] = ringHead
        ringHead = (ringHead + 1) % capacity
        if ringCount < capacity { ringCount += 1 }
    }

    private func bumpRevisionLocked(_ i: Int) {
        ring[i]?.revision &+= 1
    }

    /// 被规则拒绝（REJECT / REJECT-TINYGIF / REJECT-DROP / REJECT-NO-DROP）的连接。
    func noteRejected(host: String, port: UInt16, rule: String?,
                      group: String? = nil, policy: String = "REJECT",
                      proto: String? = nil,
                      localAddress: String? = nil, remoteAddress: String? = nil,
                      country: String? = nil,
                      isLocalProxy: Bool = false) {
        noteTerminal(host: host, port: port, rule: rule, group: group,
                     policy: policy, kind: "reject", proto: proto,
                     localAddress: localAddress, remoteAddress: remoteAddress,
                     country: country, isLocalProxy: isLocalProxy)
    }

    /// 被主动阻断的连接（如 QUIC 阻断）。Surge 的会话列表里同样有这类条目。
    func noteBlocked(host: String, port: UInt16, policy: String,
                     proto: String? = nil, rule: String? = nil,
                     localAddress: String? = nil,
                     remoteAddress: String? = nil, country: String? = nil,
                     isLocalProxy: Bool = false) {
        noteTerminal(host: host, port: port, rule: rule, group: nil,
                     policy: policy, kind: "block", proto: proto,
                     localAddress: localAddress, remoteAddress: remoteAddress,
                     country: country, isLocalProxy: isLocalProxy)
    }

    /// 拒绝 / 阻断这类"没有连接就结束"的记录。
    ///
    /// 它们发生在数据面，没有连接对象可挂，所以直接写一条已结束的记录。
    /// 同一目标、同一类型 2 秒内的重复（客户端重连/重传）只记一次，否则
    /// 一次被拦的页面刷新就能把列表刷满。
    private func noteTerminal(host: String, port: UInt16, rule: String?,
                              group: String?, policy: String, kind: String,
                              proto: String?, localAddress: String?,
                              remoteAddress: String?, country: String?,
                              isLocalProxy: Bool) {
        let now = Date()
        let key = "\(kind)|\(host):\(port)"
        let gwIP = isLocalProxy ? nil : LANGatewayClientTracker.shared.externalGatewayIP(from: localAddress)
        let entryID = UUID()
        lock.lock()
        if let last = rejectDedupe[key], now.timeIntervalSince(last) < 2 {
            lock.unlock()
            return
        }
        if rejectDedupe.count > 512 {
            rejectDedupe = rejectDedupe.filter { now.timeIntervalSince($0.value) < 2 }
        }
        rejectDedupe[key] = now
        var seeded: [Event] = [
            Event(offsetMs: 0, category: "Connection", message: "Handled by VIF" + (localAddress.map { " · \($0)" } ?? "")),
        ]
        if let rule, !rule.isEmpty {
            seeded.append(Event(offsetMs: 0, category: "Rule", message: "Rule matched: \(rule) → \(policy)"))
        } else {
            seeded.append(Event(offsetMs: 0, category: "Rule", message: "Policy selected: \(policy)"))
        }
        seeded.append(Event(offsetMs: 0, category: "Finish", message: kind == "block" ? "Blocked (\(policy))" : "Rejected (\(policy))"))
        insertLocked(Entry(id: entryID, host: host, port: port,
                           localAddress: localAddress,
                           remoteAddress: remoteAddress, country: country,
                           rule: rule, group: group,
                           policy: policy, kind: kind, proto: proto, relayID: nil,
                           startedAt: now, connectMs: nil, firstByteMs: nil, proxyMs: nil,
                           bytes: (0, 0), endedAt: now, error: nil, events: seeded,
                           gatewayClientIP: gwIP))
        lock.unlock()
        if let gwIP {
            LANGatewayClientTracker.shared.recordTerminal(ip: gwIP, proto: proto)
        }
        if let localAddress, let port = Self.port(of: localAddress), port > 0 {
            let ipProto = Self.ipProto(from: proto)
            Self.pushPortToHelper(port, proto: ipProto)
            Self.snapshotProcess(id: entryID, sourcePort: port, proto: ipProto, terminalBackfill: true)
        }
    }

    /// 刷新进行中连接的流量。
    ///
    /// 长连接（IMAP、WebSocket、HTTP keep-alive）可能几分钟都不结束，
    /// 只等 `finish` 会让界面一直是 0。这里单独提供「更新但不算结束」的入口。
    func updateTraffic(_ id: UUID, bytesIn: UInt64, bytesOut: UInt64) {
        let delta: (policy: String, dIn: UInt64, dOut: UInt64, gwIP: String?)?
        lock.lock()
        if let i = indexByID[id], let entry = ring[i] {
            let dIn = bytesIn >= entry.bytes.in ? (bytesIn - entry.bytes.in) : 0
            let dOut = bytesOut >= entry.bytes.out ? (bytesOut - entry.bytes.out) : 0
            ring[i]?.bytes = (bytesIn, bytesOut)
            bumpRevisionLocked(i)
            delta = (dIn > 0 || dOut > 0) ? (Self.statsPolicyName(for: entry), dIn, dOut, entry.gatewayClientIP) : nil
        } else {
            delta = nil
        }
        lock.unlock()
        if let delta {
            TrafficStatsStore.shared.recordPolicyDelta(policy: delta.policy, deltaIn: delta.dIn, deltaOut: delta.dOut)
            if let gwIP = delta.gwIP {
                LANGatewayClientTracker.shared.recordTrafficDelta(ip: gwIP, bytesIn: delta.dIn, bytesOut: delta.dOut)
            }
        }
    }

    /// 追加一条连接事件（限制单条最多 24 条，去重连续重复项）。
    func appendEvent(_ id: UUID, category: String, message: String, offsetMs: Int? = nil) {
        lock.lock(); defer { lock.unlock() }
        guard let i = indexByID[id] else { return }
        appendEventLocked(i, category: category, message: message, offsetMs: offsetMs)
        bumpRevisionLocked(i)
    }

    private func appendEventLocked(_ i: Int, category: String, message: String, offsetMs: Int? = nil) {
        guard var entry = ring[i] else { return }
        if entry.events.isEmpty, let seed = entry.eventsSeed {
            entry.events = Self.seededEvents(seed)
            entry.eventsSeed = nil
        }
        guard entry.events.count < 24 else { return }
        if let last = entry.events.last, last.category == category, last.message == message {
            return
        }
        let ms = offsetMs ?? max(0, Int(Date().timeIntervalSince(entry.startedAt) * 1000))
        entry.events.append(Event(offsetMs: ms, category: category, message: message))
        ring[i] = entry
    }

    /// 代理/直连拨号完成。
    func markConnected(_ id: UUID, milliseconds: Int) {
        lock.lock(); defer { lock.unlock() }
        guard let i = indexByID[id], let entry = ring[i] else { return }
        ring[i]?.connectMs = milliseconds
        let targetAddr = entry.remoteAddress ?? entry.host
        appendEventLocked(i, category: "Socket",
                          message: "Connected to \(targetAddr):\(entry.port) (\(milliseconds) ms)",
                          offsetMs: milliseconds)
        bumpRevisionLocked(i)
    }

    /// 代理连接 + 协议头发送完成。
    func markProxyReady(_ id: UUID, milliseconds: Int) {
        lock.lock(); defer { lock.unlock() }
        guard let i = indexByID[id] else { return }
        ring[i]?.proxyMs = milliseconds
        appendEventLocked(i, category: "Proxy",
                          message: "Proxy handshake completed (\(milliseconds) ms)",
                          offsetMs: milliseconds)
        bumpRevisionLocked(i)
    }

    /// 首字节到达。
    func markFirstByte(_ id: UUID, milliseconds: Int) {
        lock.lock(); defer { lock.unlock() }
        guard let i = indexByID[id] else { return }
        ring[i]?.firstByteMs = milliseconds
        appendEventLocked(i, category: "Socket",
                          message: "First response byte received (\(milliseconds) ms)",
                          offsetMs: milliseconds)
        bumpRevisionLocked(i)
    }

    /// 首包特征出现后升级协议名（TCP → HTTPS / HTTP，UDP → QUIC / STUN / DNS）。
    /// 记录承载连接的 relay id，供界面"打断连接"。
    func setRelayID(_ id: UUID, _ relayID: String) {
        lock.lock(); defer { lock.unlock() }
        guard let i = indexByID[id] else { return }
        ring[i]?.relayID = relayID
        bumpRevisionLocked(i)
    }

    func setProtocol(_ id: UUID, _ proto: String?) {
        guard let proto else { return }
        lock.lock(); defer { lock.unlock() }
        guard let i = indexByID[id] else { return }
        ring[i]?.proto = proto
        bumpRevisionLocked(i)
    }

    /// 异步解析完真实 IP 后回填远端地址与 GeoIP 国家代码（用于本地代理未预先解析 DNS 的连接）。
    func setRemoteInfo(_ id: UUID, remoteAddress: String?, country: String?) {
        lock.lock(); defer { lock.unlock() }
        guard let i = indexByID[id] else { return }
        if let remoteAddress, !remoteAddress.isEmpty { ring[i]?.remoteAddress = remoteAddress }
        if let country, !country.isEmpty { ring[i]?.country = country }
        bumpRevisionLocked(i)
    }

    /// 补充明文 HTTP 事务摘要与预览引用（供 UI 统一展示详情与请求/响应内容）。
    func setHTTPInfo(_ id: UUID, transactionID: String, method: String, url: String,
                     status: Int? = nil, contentType: String? = nil) {
        lock.lock(); defer { lock.unlock() }
        guard let i = indexByID[id], let entry = ring[i] else { return }
        let isFirstHTTP = (entry.httpTransactionID == nil)
        let prevStatus = entry.httpStatus
        ring[i]?.httpTransactionID = transactionID
        ring[i]?.httpMethod = method
        ring[i]?.httpURL = url
        if let status { ring[i]?.httpStatus = status }
        if let contentType { ring[i]?.httpContentType = contentType }
        if ring[i]?.proto == nil || ring[i]?.proto == "TCP" {
            ring[i]?.proto = "HTTP"
        }
        if isFirstHTTP {
            appendEventLocked(i, category: "HTTP", message: "\(method) \(url)")
        }
        if let status, prevStatus != status {
            let ct = contentType.map { " (\($0))" } ?? ""
            appendEventLocked(i, category: "HTTP", message: "HTTP \(status)\(ct)")
        }
        bumpRevisionLocked(i)
    }

    /// 更新流量与结束状态。
    func finish(_ id: UUID, bytesIn: UInt64, bytesOut: UInt64, error: String?) {
        let delta: (policy: String, dIn: UInt64, dOut: UInt64)?
        let gwFinish: (ip: String, dIn: UInt64, dOut: UInt64)?
        lock.lock()
        // 记录可能已被容量挤掉，找不到就直接返回——请求记录是诊断用的，
        // 不该为了它给转发路径增加失败分支。
        if let i = indexByID[id], let entry = ring[i] {
            let dIn = bytesIn >= entry.bytes.in ? (bytesIn - entry.bytes.in) : 0
            let dOut = bytesOut >= entry.bytes.out ? (bytesOut - entry.bytes.out) : 0
            ring[i]?.bytes = (bytesIn, bytesOut)
            ring[i]?.endedAt = Date()
            ring[i]?.error = error
            if let error, !error.isEmpty {
                appendEventLocked(i, category: "Error", message: "Connection failed: \(error)")
                let rec = FailureRecord(
                    ts: Date().timeIntervalSince1970,
                    target: "\(entry.host):\(entry.port)",
                    policy: entry.policy ?? entry.kind,
                    proto: entry.proto ?? "-",
                    kind: entry.kind,
                    bytesIn: bytesIn,
                    bytesOut: bytesOut,
                    error: error.count > 240 ? String(error.prefix(240)) + "…" : error
                )
                recentFailures.append(rec)
                if recentFailures.count > Self.maxRecentFailures {
                    recentFailures.removeFirst(recentFailures.count - Self.maxRecentFailures)
                }
            } else {
                appendEventLocked(i, category: "Finish",
                                  message: "Connection completed (↑ \(Self.formatBytes(bytesOut)) · ↓ \(Self.formatBytes(bytesIn)))")
            }
            bumpRevisionLocked(i)
            delta = (dIn > 0 || dOut > 0) ? (Self.statsPolicyName(for: entry), dIn, dOut) : nil
            gwFinish = entry.gatewayClientIP.map { ($0, dIn, dOut) }
        } else {
            delta = nil
            gwFinish = nil
        }
        lock.unlock()
        if let delta {
            TrafficStatsStore.shared.recordPolicyDelta(policy: delta.policy, deltaIn: delta.dIn, deltaOut: delta.dOut)
        }
        if let gwFinish {
            LANGatewayClientTracker.shared.recordDisconnect(ip: gwFinish.ip, bytesInDelta: gwFinish.dIn, bytesOutDelta: gwFinish.dOut)
        }
    }

    private static func formatBytes(_ n: UInt64) -> String {
        if n < 1024 { return "\(n) B" }
        let kb = Double(n) / 1024.0
        if kb < 1024 { return String(format: "%.1f KB", kb) }
        let mb = kb / 1024.0
        if mb < 1024 { return String(format: "%.1f MB", mb) }
        return String(format: "%.2f GB", mb / 1024.0)
    }

    /// 最近失败连接快照（按时间倒序，最新在前），供 `state.json["recentFailures"]` 导出。
    func recentFailuresSnapshot(limit: Int = 40) -> [[String: Any]] {
        lock.lock()
        let items = Array(recentFailures.suffix(max(1, limit)).reversed())
        lock.unlock()
        return items.map { rec in
            [
                "ts": rec.ts,
                "target": rec.target,
                "policy": rec.policy,
                "protocol": rec.proto,
                "kind": rec.kind,
                "bytesIn": rec.bytesIn,
                "bytesOut": rec.bytesOut,
                "error": rec.error,
            ]
        }
    }

    /// 按需读取单条连接的详细事件时间线（不放进 1Hz liveSnapshot，避免轮询膨胀）。
    func eventsSnapshot(id: UUID) -> [[String: Any]]? {
        lock.lock(); defer { lock.unlock() }
        guard let i = indexByID[id], let entry = ring[i] else { return nil }
        let events = entry.events.isEmpty
            ? entry.eventsSeed.map(Self.seededEvents) ?? []
            : entry.events
        return events.map { ev in
            ["offsetMs": ev.offsetMs, "category": ev.category, "message": ev.message]
        }
    }

    private static func statsPolicyName(for entry: Entry) -> String {
        if let p = entry.policy?.trimmingCharacters(in: .whitespacesAndNewlines), !p.isEmpty {
            return p
        }
        if entry.kind.lowercased() == "direct" { return "DIRECT" }
        if let g = entry.group?.trimmingCharacters(in: .whitespacesAndNewlines), !g.isEmpty {
            return g
        }
        return entry.kind.uppercased()
    }

    // MARK: - 容量

    /// 改保留条数：保留最新的 N 条，多出来的从尾部丢弃。
    ///
    /// 环形缓冲按容量定长，改容量必须重建；条目本身是值类型，重建只是搬数组。
    func setLimit(_ limit: Int) {
        let target = min(RequestLog.limitRange.upperBound,
                         max(RequestLog.limitRange.lowerBound, limit))
        lock.lock(); defer { lock.unlock() }
        guard target != capacity else { return }
        var newestFirst: [Entry] = []
        newestFirst.reserveCapacity(ringCount)
        var idx = (ringHead + capacity - 1) % capacity
        for _ in 0..<ringCount {
            if let e = ring[idx] { newestFirst.append(e) }
            idx = (idx + capacity - 1) % capacity
        }
        capacity = target
        ring = Array(repeating: nil, count: capacity)
        ringHead = 0
        ringCount = 0
        indexByID.removeAll(keepingCapacity: true)
        lastSample.removeAll(keepingCapacity: true)
        jsonCache.removeAll(keepingCapacity: true)
        for entry in newestFirst.prefix(capacity).reversed() {
            insertLocked(entry)
        }
    }

    // MARK: - 进程快照

    /// 从请求协议标签推导 IP 传输层协议号（TCP=6 / UDP=17 / 未知=0）。
    private static func ipProto(from proto: String?) -> UInt8 {
        guard let raw = proto?.trimmingCharacters(in: .whitespacesAndNewlines), !raw.isEmpty else {
            return 0
        }
        switch raw.uppercased() {
        case "UDP", "QUIC", "STUN", "DNS":
            return 17
        case "TCP", "HTTP", "HTTPS", "TLS", "WS", "WSS", "SSH":
            return 6
        default:
            return 0
        }
    }

    /// 建连时按源端口向 helper 查一次并写进 entry，界面不再用当前端口反查。
    /// helper 的 UDP 推送在 `begin` 已发出，这里只做异步读取；失败保持为空，
    /// 不阻塞数据面，也不影响后续 helper 映射回退。
    private static func snapshotProcess(id: UUID, sourcePort: UInt16, proto: UInt8 = 0,
                                        allowLazyBackfill: Bool = false,
                                        terminalBackfill: Bool = false) {
        guard sourcePort > 0 else { return }
        if let info = HelperProcessLookup.cached(sourcePort: sourcePort, proto: proto) {
            RequestLog.shared.applyProcessInfo(id, info: info)
            return
        }
        HelperProcessLookup.request(sourcePort: sourcePort, proto: proto) { info in
            if let info {
                RequestLog.shared.applyProcessInfo(id, info: info)
                return
            }
            if terminalBackfill {
                // 被瞬间阻断/拒绝的短连接（QUIC-BLOCK / REJECT）：即便客户端已关闭 socket，
                // Helper 内核 pktap 仍会把抓到的首包进程归属保留在表中；阶梯补查（80→400→1200ms）
                // 覆盖重连突发时查询排队与 iptap 排空的滞后，已命中的条目零开销跳过。
                Self.retryTerminalBackfill(id: id, sourcePort: sourcePort, proto: proto, delayMs: 80)
                return
            }
            guard allowLazyBackfill else { return }
            // 启动瞬间或并发高峰时 Helper 扫描可能滞后；对存活连接 350ms 后补查一次，
            // 若仍未命中则在 1500ms 后做最后一次轻量补查（已命中或已写出的条目零开销跳过）。
            DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + .milliseconds(350)) {
                guard RequestLog.shared.needsProcessBackfill(id) else { return }
                HelperProcessLookup.request(sourcePort: sourcePort, proto: proto) { lateInfo in
                    if let lateInfo {
                        RequestLog.shared.applyProcessInfo(id, info: lateInfo)
                        return
                    }
                    DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + .milliseconds(1150)) {
                        guard RequestLog.shared.needsProcessBackfill(id) else { return }
                        HelperProcessLookup.request(sourcePort: sourcePort, proto: proto) { finalInfo in
                            guard let finalInfo else { return }
                            RequestLog.shared.applyProcessInfo(id, info: finalInfo)
                        }
                    }
                }
            }
        }
    }

    private static func retryTerminalBackfill(id: UUID, sourcePort: UInt16, proto: UInt8, delayMs: Int) {
        DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + .milliseconds(delayMs)) {
            guard RequestLog.shared.needsProcessBackfill(id) else { return }
            HelperProcessLookup.request(sourcePort: sourcePort, proto: proto) { lateInfo in
                if let lateInfo {
                    RequestLog.shared.applyProcessInfo(id, info: lateInfo)
                    return
                }
                let nextDelayMs: Int? = delayMs == 80 ? 400 : (delayMs == 400 ? 1200 : nil)
                guard let nextDelayMs else { return }
                retryTerminalBackfill(id: id, sourcePort: sourcePort, proto: proto, delayMs: nextDelayMs)
            }
        }
    }

    private func needsProcessBackfill(_ id: UUID) -> Bool {
        lock.lock(); defer { lock.unlock() }
        guard let i = indexByID[id], let entry = ring[i] else { return false }
        return entry.processName == nil && entry.processPath == nil
    }

    private func applyProcessInfo(_ id: UUID, info: HelperProcessLookup.ProcessInfo) {
        lock.lock(); defer { lock.unlock() }
        guard let i = indexByID[id] else { return }
        ring[i]?.processPid = info.pid
        ring[i]?.processName = info.name
        ring[i]?.processPath = info.path
        bumpRevisionLocked(i)
    }

    // MARK: - 归属推送

    /// 把这个源端口推给 helper，让它在连接还开着的时候立刻定位到进程。
    /// 轮询扫描会漏掉短连接，建立时推送是唯一可靠的时机。
    private static let pushLock = NSLock()
    nonisolated(unsafe) private static var pushFD: Int32 = -1
    nonisolated(unsafe) private static var findProcessMode: String = "strict"

    static func setFindProcessMode(_ mode: String) {
        let normalized = mode.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let valid = ["strict", "always", "off"].contains(normalized) ? normalized : "strict"
        pushLock.lock()
        findProcessMode = valid
        pushLock.unlock()
    }

    static var isFindProcessEnabled: Bool {
        pushLock.lock()
        let mode = findProcessMode
        pushLock.unlock()
        return mode != "off"
    }

    static func pushSourcePort(_ port: UInt16, proto: UInt8 = 0) {
        guard port > 0 else { return }
        pushLock.lock()
        let mode = findProcessMode
        pushLock.unlock()
        guard mode != "off" else { return }
        pushPortToHelper(port, proto: proto)
    }

    private static func pushPortToHelper(_ port: UInt16, proto: UInt8 = 0) {
        pushLock.lock(); defer { pushLock.unlock() }
        if pushFD < 0 { pushFD = socket(AF_INET, SOCK_DGRAM, 0) }
        guard pushFD >= 0 else { return }
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = UInt16(19518).bigEndian
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")
        let text: String
        if proto == 6 {
            text = "\(port):tcp"
        } else if proto == 17 {
            text = "\(port):udp"
        } else {
            text = "\(port)"
        }
        _ = withUnsafePointer(to: &addr) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockaddrPointer in
                sendto(pushFD, text, text.utf8.count, 0, sockaddrPointer,
                       socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
    }

    /// `10.0.0.3:54321` / `[fd00::1]:54321` → 54321。
    private static func port(of address: String) -> UInt16? {
        guard let colon = address.lastIndex(of: ":") else { return nil }
        return UInt16(address[address.index(after: colon)...])
    }

    // MARK: - 读取

    var count: Int {
        lock.lock(); defer { lock.unlock() }
        return ringCount
    }

    var activeCount: Int {
        lock.lock(); defer { lock.unlock() }
        var n = 0
        var idx = (ringHead + capacity - 1) % capacity
        for _ in 0..<ringCount {
            if let e = ring[idx], e.endedAt == nil { n += 1 }
            idx = (idx + capacity - 1) % capacity
        }
        return n
    }

    /// 最近的记录，最新的在前；每条另带瞬时上下行速率。
    ///
    /// 速率由「本次字节数 − 上次调用时的字节数」除以时间差得到，所以调用方
    /// 需要按固定节奏查询（界面每秒一次）。第一次查询没有上一个采样点，
    /// 不下发速率，界面自己退回平均值。
    func liveSnapshot() -> [[String: Any]] {
        lock.lock(); defer { lock.unlock() }
        let now = Date()
        var fresh: [UUID: (at: Date, bytesIn: UInt64, bytesOut: UInt64)] = [:]
        fresh.reserveCapacity(indexByID.count)
        var out: [[String: Any]] = []
        out.reserveCapacity(ringCount)
        var idx = (ringHead + capacity - 1) % capacity
        for _ in 0..<ringCount {
            if let e = ring[idx] {
                let rate = Self.rate(for: e, since: lastSample[e.id], now: now)
                out.append(Self.jsonObjectCached(e, rate: rate, cache: &jsonCache))
                fresh[e.id] = (now, e.bytes.in, e.bytes.out)
            }
            idx = (idx + capacity - 1) % capacity
        }
        lastSample = fresh
        return out
    }

    private static func rate(for e: Entry,
                             since prev: (at: Date, bytesIn: UInt64, bytesOut: UInt64)?,
                             now: Date) -> (in: Double, out: Double)? {
        guard let prev else { return nil }
        let dt = now.timeIntervalSince(prev.at)
        guard dt > 0.05 else { return nil }
        let inBytes = e.bytes.in >= prev.bytesIn ? e.bytes.in - prev.bytesIn : 0
        let outBytes = e.bytes.out >= prev.bytesOut ? e.bytes.out - prev.bytesOut : 0
        return (Double(inBytes) / dt, Double(outBytes) / dt)
    }

    /// 版本与瞬时速率都没变的条目直接复用上次的字典；否则重建并替换缓存。
    private static func jsonObjectCached(_ e: Entry, rate: (in: Double, out: Double)?,
                                         cache: inout [UUID: CachedJSON]) -> [String: Any] {
        if let hit = cache[e.id], hit.revision == e.revision,
           hit.rateIn == rate?.in, hit.rateOut == rate?.out {
            return hit.object
        }
        var d = Self.jsonObject(e)
        if let rate {
            d["rateIn"] = rate.in
            d["rateOut"] = rate.out
        }
        cache[e.id] = CachedJSON(revision: e.revision, rateIn: rate?.in,
                                 rateOut: rate?.out, object: d)
        return d
    }

    private static func jsonObject(_ e: Entry) -> [String: Any] {
        var d: [String: Any] = [
            "id": e.id.uuidString,
            "host": e.host,
            "port": Int(e.port),
            "kind": e.kind,
            "proto": e.proto ?? "",
            "relayID": e.relayID ?? "",
            "startedAt": e.startedAt.timeIntervalSince1970,
            "bytesIn": e.bytes.in,
            "bytesOut": e.bytes.out,
        ]
        if let v = e.localAddress { d["localAddress"] = v }
        if let v = e.remoteAddress { d["remoteAddress"] = v }
        if let v = e.country { d["country"] = v }
        if let v = e.processPid { d["processPid"] = Int(v) }
        if let v = e.processName, !v.isEmpty { d["processName"] = v }
        if let v = e.processPath, !v.isEmpty { d["processPath"] = v }
        if let rule = e.rule { d["rule"] = rule }
        if let group = e.group { d["group"] = group }
        if let policy = e.policy { d["policy"] = policy }
        if let end = e.endedAt { d["endedAt"] = end.timeIntervalSince1970 }
        if let v = e.connectMs { d["connectMs"] = v }
        if let v = e.firstByteMs { d["firstByteMs"] = v }
        if let v = e.proxyMs { d["proxyMs"] = v }
        if let error = e.error { d["error"] = error }
        if let v = e.httpTransactionID { d["httpTransactionID"] = v }
        if let v = e.httpMethod { d["httpMethod"] = v }
        if let v = e.httpURL { d["httpURL"] = v }
        if let v = e.httpStatus { d["httpStatus"] = v }
        if let v = e.httpContentType { d["httpContentType"] = v }
        return d
    }

    func clear() {
        lock.lock(); defer { lock.unlock() }
        for i in 0..<capacity { ring[i] = nil }
        ringHead = 0
        ringCount = 0
        indexByID.removeAll(keepingCapacity: true)
        lastSample.removeAll(keepingCapacity: true)
        jsonCache.removeAll(keepingCapacity: true)
        rejectDedupe.removeAll(keepingCapacity: true)
    }
}

/// 供 NE 规则引擎按源端口反查本地进程（`PROCESS-NAME` / `PROCESS-PATH`）。
///
/// 仅在 macOS 且规则集实际包含进程规则（`RuleEngine.needsProcess == true`）时调用；
/// 无进程规则时零开销。未安装或未运行 `FlameHelper` 时自动进入 5 秒退避，不阻塞数据面。
enum HelperProcessLookup {
    struct ProcessInfo: Sendable {
        let pid: Int32
        let name: String
        let path: String
    }

    #if os(macOS)
    /// 协议 + 端口复合缓存键（6=TCP, 17=UDP, 0=任意），避免 TCP 与 UDP 同端口互相串写。
    private struct PortKey: Hashable, Sendable {
        let proto: UInt8
        let port: UInt16

        init(proto: UInt8, port: UInt16) {
            self.proto = (proto == 6 || proto == 17) ? proto : 0
            self.port = port
        }

        var queryProto: String? {
            switch proto {
            case 6: return "tcp"
            case 17: return "udp"
            default: return nil
            }
        }
    }

    private struct CacheEntry {
        let info: ProcessInfo
        let updatedAtNs: UInt64
    }

    private struct PortPayload: Decodable {
        let port: Int
        let pid: Int?
        let name: String
        let path: String
    }

    private static let lock = NSLock()
    nonisolated(unsafe) private static var cache: [PortKey: CacheEntry] = [:]
    /// 自检注入的 helper 端口；生产为 nil，走固定 19517。
    nonisolated(unsafe) static var helperPortOverride: UInt16?
    nonisolated(unsafe) private static var helperUnavailableUntilNs: UInt64 = 0
    nonisolated(unsafe) private static var consecutiveFailures: Int = 0
    /// 受控并发查询队列（上限 8 路并发）：消除连接风暴时单条冷端口查询造成的队头阻塞，
    /// 同时限制回环 HTTP 并发连接数，避免耗尽 FD。
    private static let lookupQueue: OperationQueue = {
        let q = OperationQueue()
        q.name = "com.alick.flame.process-lookup"
        q.qualityOfService = .utility
        q.maxConcurrentOperationCount = 8
        return q
    }()
    private static let retryTimerQueue = DispatchQueue(label: "com.alick.flame.process-lookup.timer", qos: .utility)
    private typealias ProcessWaiter = @Sendable (ProcessInfo?) -> Void
    /// 同一 (协议, 源端口) 的并发查询合并，避免连接风暴时重复查询。
    nonisolated(unsafe) private static var portWaiters: [PortKey: [ProcessWaiter]] = [:]

    private static let entryTTLNs: UInt64 = 2_000_000_000        // 2s 端口缓存，降低临时端口复用错配窗口
    private static let shortCooldownNs: UInt64 = 500_000_000     // 连续失败 2-3 次短退避 500ms
    private static let unavailableCooldownNs: UInt64 = 5_000_000_000 // 连续失败 >=4 次退避 5s

    /// 同步只读缓存：pump 热路径用。未命中、缓存过期或 helper 离线都返回 nil，不做任何 IO。
    static func cached(sourcePort: UInt16, proto: UInt8 = 0) -> ProcessInfo? {
        guard sourcePort > 0, RequestLog.isFindProcessEnabled else { return nil }
        let key = PortKey(proto: proto, port: sourcePort)
        let nowNs = DispatchTime.now().uptimeNanoseconds
        lock.lock(); defer { lock.unlock() }
        if let hit = cache[key], nowNs &- hit.updatedAtNs < entryTTLNs {
            PerfMetrics.bumpProcessCacheHit()
            return hit.info
        }
        if key.proto == 0 {
            let tcpHit = cache[PortKey(proto: 6, port: sourcePort)].flatMap {
                nowNs &- $0.updatedAtNs < entryTTLNs ? $0 : nil
            }
            let udpHit = cache[PortKey(proto: 17, port: sourcePort)].flatMap {
                nowNs &- $0.updatedAtNs < entryTTLNs ? $0 : nil
            }
            if let best = [tcpHit, udpHit].compactMap({ $0 }).max(by: { $0.updatedAtNs < $1.updatedAtNs }) {
                PerfMetrics.bumpProcessCacheHit()
                return best.info
            }
        }
        return nil
    }

    /// PROCESS 查询是否走异步挂起路径。默认开启；设置环境变量
    /// `FLAME_PROCESS_LOOKUP=sync` 可回退到原来的同步查询（仅用于对照排查）。
    static let usesAsyncLookup: Bool = Foundation.ProcessInfo.processInfo.environment["FLAME_PROCESS_LOOKUP"] != "sync"

    /// helper 当前是否可达（离线退避期内返回 false）。pump 据此决定是否值得挂起首包。
    static var helperAvailable: Bool {
        guard RequestLog.isFindProcessEnabled else { return false }
        lock.lock(); defer { lock.unlock() }
        return DispatchTime.now().uptimeNanoseconds >= helperUnavailableUntilNs
    }

    /// 异步查询：缓存命中立即回调；未命中在受控并发 lookupQueue 上拉取，回调可在任意线程。
    /// 同一 (协议, 端口) 的并发查询合并为一次拉取。
    static func request(sourcePort: UInt16,
                        proto: UInt8 = 0,
                        completion: @escaping @Sendable (ProcessInfo?) -> Void) {
        guard sourcePort > 0, RequestLog.isFindProcessEnabled else { completion(nil); return }
        PerfMetrics.bumpProcessRequest()
        if let hit = cached(sourcePort: sourcePort, proto: proto) {
            completion(hit)
            return
        }
        let key = PortKey(proto: proto, port: sourcePort)
        lock.lock()
        if DispatchTime.now().uptimeNanoseconds < helperUnavailableUntilNs {
            lock.unlock()
            completion(nil)
            return
        }
        if portWaiters[key] != nil {
            portWaiters[key]?.append(completion)
            lock.unlock()
            return
        }
        portWaiters[key] = [completion]
        lock.unlock()

        lookupQueue.addOperation {
            // 前一次拉取可能已把该端口写进缓存，先再查一次，避免重复请求。
            if let hit = cached(sourcePort: sourcePort, proto: key.proto) {
                finishRequest(key: key, info: hit)
                return
            }
            RequestLog.pushSourcePort(sourcePort, proto: key.proto)
            if let info = fetchPortAndLookup(sourcePort: sourcePort, proto: key.proto) {
                finishRequest(key: key, info: info)
                return
            }
            let nowNs = DispatchTime.now().uptimeNanoseconds
            lock.lock()
            let unavailable = nowNs < helperUnavailableUntilNs
            lock.unlock()
            guard !unavailable else {
                finishRequest(key: key, info: nil)
                return
            }
            // 新建连接首包可能领先于 Helper 的 pktap/扫描。用 timer + 并发队列延后重试，
            // 避免阻塞当前工作线程。
            retryTimerQueue.asyncAfter(deadline: .now() + .milliseconds(18)) {
                lookupQueue.addOperation {
                    if let hit = cached(sourcePort: sourcePort, proto: key.proto) {
                        finishRequest(key: key, info: hit)
                        return
                    }
                    if let info = fetchPortAndLookup(sourcePort: sourcePort, proto: key.proto) {
                        finishRequest(key: key, info: info)
                        return
                    }
                    retryTimerQueue.asyncAfter(deadline: .now() + .milliseconds(25)) {
                        lookupQueue.addOperation {
                            if let hit = cached(sourcePort: sourcePort, proto: key.proto) {
                                finishRequest(key: key, info: hit)
                                return
                            }
                            if let info = fetchPortAndLookup(sourcePort: sourcePort, proto: key.proto) {
                                finishRequest(key: key, info: info)
                                return
                            }
                            retryTimerQueue.asyncAfter(deadline: .now() + .milliseconds(45)) {
                                lookupQueue.addOperation {
                                    if let hit = cached(sourcePort: sourcePort, proto: key.proto) {
                                        finishRequest(key: key, info: hit)
                                        return
                                    }
                                    finishRequest(key: key,
                                                  info: fetchPortAndLookup(sourcePort: sourcePort, proto: key.proto))
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    /// 延迟发送拒绝/阻断回包（TCP RST / ICMP），先留出极短窗口让 FlameHelper
    /// 在客户端 socket 被 RST 销毁前扫出源端口对应的进程。
    ///
    /// 命中缓存、未启用进程归因或 Helper 离线时零延迟立即执行 `send`；
    /// 否则在拿到进程信息或超时（默认 100ms）时仅执行一次 `send`。
    static func deferRejectReply(sourcePort: UInt16?,
                                 proto: UInt8 = 0,
                                 timeoutMs: Int = 100,
                                 send: @escaping @Sendable () -> Void) {
        guard let port = sourcePort, port > 0,
              helperAvailable,
              cached(sourcePort: port, proto: proto) == nil else {
            send()
            return
        }
        final class OnceBox: @unchecked Sendable {
            private let lock = NSLock()
            private var fired = false
            private let send: @Sendable () -> Void
            init(_ send: @escaping @Sendable () -> Void) { self.send = send }
            func fire() {
                lock.lock()
                if fired { lock.unlock(); return }
                fired = true
                lock.unlock()
                send()
            }
        }
        let once = OnceBox(send)
        request(sourcePort: port, proto: proto) { _ in
            once.fire()
        }
        DispatchQueue.global(qos: .userInteractive).asyncAfter(
            deadline: .now() + .milliseconds(max(10, timeoutMs))
        ) {
            once.fire()
        }
    }

    /// 异步反查并等待结果，超时返回 nil。供 MITM 拦截前取进程快照与
    /// 本地代理路由规划使用：helper 不可达时 `request` 立即回 nil，
    /// 正常命中通常在数十毫秒内返回，不阻塞数据面泵。
    static func lookupAsync(sourcePort: UInt16, proto: UInt8 = 0, timeoutMilliseconds: Int = 250) async -> ProcessInfo? {
        guard sourcePort > 0, RequestLog.isFindProcessEnabled else { return nil }
        if let hit = cached(sourcePort: sourcePort, proto: proto) { return hit }
        let box = LookupRaceBox()
        return await withCheckedContinuation { (continuation: CheckedContinuation<ProcessInfo?, Never>) in
            box.continuation = continuation
            let timeoutTask = Task {
                try? await Task.sleep(nanoseconds: UInt64(max(1, timeoutMilliseconds)) * 1_000_000)
                box.resume(with: nil)
            }
            box.setTimeoutTask(timeoutTask)
            request(sourcePort: sourcePort, proto: proto) { info in
                box.resume(with: info)
            }
        }
    }

    private final class LookupRaceBox: @unchecked Sendable {
        private let lock = NSLock()
        private var resumed = false
        private var timeoutTask: Task<Void, Never>?
        var continuation: CheckedContinuation<ProcessInfo?, Never>?

        func setTimeoutTask(_ task: Task<Void, Never>) {
            lock.lock()
            if resumed {
                lock.unlock()
                task.cancel()
                return
            }
            timeoutTask = task
            lock.unlock()
        }

        func resume(with info: ProcessInfo?) {
            lock.lock()
            guard !resumed, let continuation else {
                lock.unlock()
                return
            }
            resumed = true
            self.continuation = nil
            let task = timeoutTask
            timeoutTask = nil
            lock.unlock()
            task?.cancel()
            continuation.resume(returning: info)
        }
    }

    private static func finishRequest(key: PortKey, info: ProcessInfo?) {
        lock.lock()
        let waiters = portWaiters.removeValue(forKey: key) ?? []
        lock.unlock()
        for waiter in waiters { waiter(info) }
    }

    static func lookup(sourcePort: UInt16, proto: UInt8 = 0) -> ProcessInfo? {
        guard sourcePort > 0, RequestLog.isFindProcessEnabled else { return nil }
        PerfMetrics.bumpProcessRequest()
        if let hit = cached(sourcePort: sourcePort, proto: proto) {
            return hit
        }
        let nowNs = DispatchTime.now().uptimeNanoseconds

        lock.lock()
        if nowNs < helperUnavailableUntilNs {
            lock.unlock()
            return nil
        }
        lock.unlock()

        // 推送源端口触发 FlameHelper 立即扫描（短连接刚建立时最关键）。
        RequestLog.pushSourcePort(sourcePort, proto: proto)

        if let info = fetchPortAndLookup(sourcePort: sourcePort, proto: proto) {
            return info
        }
        // 新建连接首包可能领先于 FlameHelper 的扫描约 10-20ms：
        // 仅在 Helper 可达时做一次短暂重试（后续包已由 flow 钉住，不再进入规则匹配）。
        let afterFirstNs = DispatchTime.now().uptimeNanoseconds
        lock.lock()
        let unavailable = afterFirstNs < helperUnavailableUntilNs
        lock.unlock()
        guard !unavailable else { return nil }

        usleep(18_000)
        return fetchPortAndLookup(sourcePort: sourcePort, proto: proto)
    }

    /// 按 (协议, 源端口) 查询 Helper。只取一条记录，不再每冷端口拉 98 KiB 全表并解码。
    private static func fetchPortAndLookup(sourcePort: UInt16, proto: UInt8 = 0) -> ProcessInfo? {
        let startNs = DispatchTime.now().uptimeNanoseconds
        defer { PerfMetrics.recordProcessLookup(DispatchTime.now().uptimeNanoseconds &- startNs) }
        let key = PortKey(proto: proto, port: sourcePort)
        let queryPath = key.queryProto.map { "/mapping?port=\(sourcePort)&proto=\($0)" }
            ?? "/mapping?port=\(sourcePort)"
        guard let body = fetchHelperHTTP(path: queryPath) else {
            lock.lock()
            consecutiveFailures &+= 1
            let failures = consecutiveFailures
            if failures >= 4 {
                helperUnavailableUntilNs = DispatchTime.now().uptimeNanoseconds &+ unavailableCooldownNs
            } else if failures >= 2 {
                helperUnavailableUntilNs = DispatchTime.now().uptimeNanoseconds &+ shortCooldownNs
            }
            lock.unlock()
            return nil
        }
        lock.lock()
        consecutiveFailures = 0
        helperUnavailableUntilNs = 0
        lock.unlock()
        let payload: PortPayload
        if let single = try? JSONDecoder().decode(PortPayload.self, from: body),
           single.port == Int(sourcePort), !single.name.isEmpty {
            payload = single
        } else if let legacy = Self.fullMappingPort(body, sourcePort: sourcePort) {
            // 旧版 FlameHelper 不解析 query，会整表返回；再解析一次保证升级
            // 主 App 之后、后台服务尚未更新时 PROCESS 规则仍然可用。
            payload = legacy
        } else {
            return nil
        }
        let info = ProcessInfo(pid: Int32(payload.pid ?? 0), name: payload.name, path: payload.path)
        let ts = DispatchTime.now().uptimeNanoseconds
        lock.lock()
        cache[key] = CacheEntry(info: info, updatedAtNs: ts)
        if cache.count > 4096 {
            cache = cache.filter { ts &- $0.value.updatedAtNs < entryTTLNs }
        }
        lock.unlock()
        return info
    }

    /// 兼容尚未支持 `/mapping?port=` 的后台服务：从整表 JSON 里取一条。
    private static func fullMappingPort(_ body: Data, sourcePort: UInt16) -> PortPayload? {
        guard let object = try? JSONSerialization.jsonObject(with: body) as? [String: Any],
              let ports = object["ports"] as? [String: Any],
              let entry = ports["\(sourcePort)"] as? [String: Any],
              let name = entry["name"] as? String, !name.isEmpty,
              let port = Int("\(sourcePort)") else { return nil }
        return PortPayload(port: port, pid: entry["pid"] as? Int,
                           name: name, path: entry["path"] as? String ?? "")
    }

    private static func fetchHelperHTTP(path: String) -> Data? {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return nil }
        defer { close(fd) }

        var tv = timeval(tv_sec: 0, tv_usec: 150_000) // 150ms 超时，避免启动突发误判离线
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        let port = helperPortOverride ?? 19517
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")

        let connected = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                connect(fd, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard connected == 0 else { return nil }

        let req = "GET \(path) HTTP/1.1\r\nHost: 127.0.0.1:\(port)\r\nConnection: close\r\n\r\n"
        let reqBytes = Array(req.utf8)
        let sent = reqBytes.withUnsafeBytes { raw -> Int in
            guard let base = raw.baseAddress else { return -1 }
            return send(fd, base, raw.count, 0)
        }
        guard sent == reqBytes.count else { return nil }

        var response = Data()
        response.reserveCapacity(16 * 1024)
        var buf = [UInt8](repeating: 0, count: 8192)
        while response.count < 4 * 1024 * 1024 {
            let n = recv(fd, &buf, buf.count, 0)
            if n > 0 {
                response.append(contentsOf: buf[0..<n])
            } else if n == 0 {
                break
            } else if errno == EINTR {
                continue
            } else {
                return nil
            }
        }

        let sep = Data([0x0D, 0x0A, 0x0D, 0x0A])
        guard let range = response.range(of: sep) else { return nil }
        guard let head = String(data: response[..<range.lowerBound], encoding: .utf8),
              let statusLine = head.components(separatedBy: "\r\n").first else { return nil }
        let statusParts = statusLine.split(separator: " ", omittingEmptySubsequences: true)
        guard statusParts.count >= 2, statusParts[0].hasPrefix("HTTP/"), statusParts[1] == "200" else {
            return nil
        }
        return Data(response[range.upperBound...])
    }
    #else
    static func lookup(sourcePort: UInt16, proto: UInt8 = 0) -> ProcessInfo? { nil }
    static func lookupAsync(sourcePort: UInt16, proto: UInt8 = 0, timeoutMilliseconds: Int = 250) async -> ProcessInfo? { nil }
    static func deferRejectReply(sourcePort: UInt16?,
                                 proto: UInt8 = 0,
                                 timeoutMs: Int = 100,
                                 send: @escaping @Sendable () -> Void) {
        send()
    }
    #endif
}
