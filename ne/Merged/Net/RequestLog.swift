import Foundation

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
    private static let capacity = 200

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
        let remoteAddress: String?
        /// 远端 IP 的国家/地区代码（CN / US …），来自 GeoIP。
        let country: String?
        /// 命中的规则原文，如 `DOMAIN-SUFFIX,google.com,PROXY`
        let rule: String?
        /// 规则指向的策略组名（规则第三段就是它）
        let group: String?
        /// 策略组解析后的最终节点
        let policy: String?
        /// 出站类型：stream / direct / reject / tunnel
        let kind: String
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
    }

    private let lock = NSLock()
    /// 定长环形缓冲 + `UUID → 槽位下标` 索引：
    /// 消除满载后每次 `begin` 的 O(N) 数组前移，以及 `updateTraffic`/`finish` 的 O(N) 线性扫描。
    private var ring: [Entry?] = Array(repeating: nil, count: RequestLog.capacity)
    private var ringHead = 0      // 下一个写入槽位（满载时即最旧槽位）
    private var ringCount = 0
    private var indexByID: [UUID: Int] = [:]

    private init() {
        indexByID.reserveCapacity(Self.capacity)
    }

    // MARK: - 写入

    /// 记录一条新连接，返回它的稳定句柄（用于后续 O(1) 更新流量）。
    func begin(host: String, port: UInt16, rule: String?,
               group: String?, policy: String?, kind: String,
               localAddress: String? = nil, remoteAddress: String? = nil,
               country: String? = nil) -> UUID {
        let id = UUID()
        let entry = Entry(id: id, host: host, port: port,
                          localAddress: localAddress,
                          remoteAddress: remoteAddress, country: country,
                          rule: rule, group: group,
                          policy: policy, kind: kind, startedAt: Date(),
                          connectMs: nil, firstByteMs: nil, proxyMs: nil,
                          bytes: (0, 0), endedAt: nil, error: nil)
        lock.lock(); defer { lock.unlock() }
        if let evicted = ring[ringHead] {
            indexByID.removeValue(forKey: evicted.id)
        }
        ring[ringHead] = entry
        indexByID[id] = ringHead
        ringHead = (ringHead + 1) % Self.capacity
        if ringCount < Self.capacity { ringCount += 1 }
        return id
    }

    /// 刷新进行中连接的流量。
    ///
    /// 长连接（IMAP、WebSocket、HTTP keep-alive）可能几分钟都不结束，
    /// 只等 `finish` 会让界面一直是 0。这里单独提供「更新但不算结束」的入口。
    func updateTraffic(_ id: UUID, bytesIn: UInt64, bytesOut: UInt64) {
        lock.lock(); defer { lock.unlock() }
        guard let i = indexByID[id] else { return }
        ring[i]?.bytes = (bytesIn, bytesOut)
    }

    /// 代理/直连拨号完成。
    func markConnected(_ id: UUID, milliseconds: Int) {
        lock.lock(); defer { lock.unlock() }
        guard let i = indexByID[id] else { return }
        ring[i]?.connectMs = milliseconds
    }

    /// 代理连接 + 协议头发送完成。
    func markProxyReady(_ id: UUID, milliseconds: Int) {
        lock.lock(); defer { lock.unlock() }
        guard let i = indexByID[id] else { return }
        ring[i]?.proxyMs = milliseconds
    }

    /// 首字节到达。
    func markFirstByte(_ id: UUID, milliseconds: Int) {
        lock.lock(); defer { lock.unlock() }
        guard let i = indexByID[id] else { return }
        ring[i]?.firstByteMs = milliseconds
    }

    /// 更新流量与结束状态。
    func finish(_ id: UUID, bytesIn: UInt64, bytesOut: UInt64, error: String?) {
        lock.lock(); defer { lock.unlock() }
        // 记录可能已被容量挤掉，找不到就直接返回——请求记录是诊断用的，
        // 不该为了它给转发路径增加失败分支。
        guard let i = indexByID[id] else { return }
        ring[i]?.bytes = (bytesIn, bytesOut)
        ring[i]?.endedAt = Date()
        ring[i]?.error = error
    }

    // MARK: - 读取

    var count: Int {
        lock.lock(); defer { lock.unlock() }
        return ringCount
    }

    /// 最近的记录，最新的在前。
    func snapshot() -> [[String: Any]] {
        lock.lock(); defer { lock.unlock() }
        var out: [[String: Any]] = []
        out.reserveCapacity(ringCount)
        var idx = (ringHead + Self.capacity - 1) % Self.capacity
        for _ in 0..<ringCount {
            if let e = ring[idx] {
                var d: [String: Any] = [
                    "host": e.host,
                    "port": Int(e.port),
                    "kind": e.kind,
                    "startedAt": e.startedAt.timeIntervalSince1970,
                    "bytesIn": e.bytes.in,
                    "bytesOut": e.bytes.out,
                ]
                if let v = e.localAddress { d["localAddress"] = v }
                if let v = e.remoteAddress { d["remoteAddress"] = v }
                if let v = e.country { d["country"] = v }
                if let rule = e.rule { d["rule"] = rule }
                if let group = e.group { d["group"] = group }
                if let policy = e.policy { d["policy"] = policy }
                if let end = e.endedAt { d["endedAt"] = end.timeIntervalSince1970 }
                if let v = e.connectMs { d["connectMs"] = v }
                if let v = e.firstByteMs { d["firstByteMs"] = v }
                if let v = e.proxyMs { d["proxyMs"] = v }
                if let error = e.error { d["error"] = error }
                out.append(d)
            }
            idx = (idx + Self.capacity - 1) % Self.capacity
        }
        return out
    }

    func clear() {
        lock.lock(); defer { lock.unlock() }
        for i in 0..<Self.capacity { ring[i] = nil }
        ringHead = 0
        ringCount = 0
        indexByID.removeAll(keepingCapacity: true)
    }
}
