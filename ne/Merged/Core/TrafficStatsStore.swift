import Foundation
import Network
import SystemConfiguration

/// NE 侧实时流量统计（运行期内存聚合，零磁盘 IO）：
/// - 记录隧道启动时间、全局实时/峰值速率；
/// - 按物理网络接口（Wi-Fi / Ethernet、蜂窝网络等）统计总量、实时速率、峰值速率与 24 小时分时柱状图；
/// - 按最终出站策略统计总量、实时速率、峰值速率与 24 小时分时柱状图。
final class TrafficStatsStore: @unchecked Sendable {
    static let shared = TrafficStatsStore()

    private struct Counter {
        var totalIn: UInt64 = 0
        var totalOut: UInt64 = 0
        var lastTickIn: UInt64 = 0
        var lastTickOut: UInt64 = 0
        var rateIn: Double = 0
        var rateOut: Double = 0
        var peakIn: Double = 0
        var peakOut: Double = 0
    }

    private struct HourlyCounter {
        var stats = Counter()
        /// 当天 24 小时（0...23）每小时总流量字节数（上行 + 下行）。
        var hourly: [UInt64] = Array(repeating: 0, count: 24)
        var dayOrdinal: Int = 0
    }

    private let lock = NSLock()
    private var startedAt: Date = Date()
    private var globalTotalIn: UInt64 = 0
    private var globalTotalOut: UInt64 = 0
    private var lastGlobalIn: UInt64 = 0
    private var lastGlobalOut: UInt64 = 0
    private var globalRateIn: Double = 0
    private var globalRateOut: Double = 0
    private var globalPeakIn: Double = 0
    private var globalPeakOut: Double = 0
    private var lastTickAt: Date?

    private var interfaces: [String: HourlyCounter] = [:]
    private var interfaceMeta: [String: (bsdName: String, kind: String, ssid: String)] = [:]
    private var activeInterfaceKey: String = "Wi-Fi / Ethernet"
    private var currentWiFiSSID: String = ""
    private var policies: [String: HourlyCounter] = [:]

    private init() {}

    /// 隧道启动时间戳（供 `live-metrics` 与 `traffic-stats` 统一口径）。
    var startedAtTimestamp: TimeInterval {
        lock.lock(); defer { lock.unlock() }
        return startedAt.timeIntervalSince1970
    }

    /// 由主 App 上报当前 Wi-Fi SSID：按不同 SSID 拆分 Wi-Fi 统计，切换 Wi-Fi 时保留历史记录。
    func setWiFiSSID(_ rawSSID: String, now: Date = Date()) {
        let cleaned = rawSSID.trimmingCharacters(in: .whitespacesAndNewlines)
        let (today, _) = Self.dayAndHour(for: now)
        lock.lock(); defer { lock.unlock() }
        guard currentWiFiSSID != cleaned else { return }
        currentWiFiSSID = cleaned

        let iface = Self.currentInterface(wifiSSID: cleaned)
        guard iface.kind == "wifi" else { return }
        let newKey = iface.label
        let fallbackKey = "Wi-Fi (\(iface.bsdName))"

        // 刚启动尚未收到 SSID 时，数据先落在 `Wi-Fi (en0)`；首次拿到 SSID 直接原地更名，避免出现空白幽灵卡。
        if !cleaned.isEmpty,
           activeInterfaceKey == fallbackKey,
           interfaces[newKey] == nil,
           let existing = interfaces.removeValue(forKey: fallbackKey) {
            interfaceMeta.removeValue(forKey: fallbackKey)
            interfaces[newKey] = existing
            interfaceMeta[newKey] = (iface.bsdName, iface.kind, iface.ssid)
            activeInterfaceKey = newKey
            return
        }

        if newKey != activeInterfaceKey {
            if var prev = interfaces[activeInterfaceKey] {
                prev.stats.rateIn = 0
                prev.stats.rateOut = 0
                interfaces[activeInterfaceKey] = prev
            }
            activeInterfaceKey = newKey
            interfaceMeta[newKey] = (iface.bsdName, iface.kind, iface.ssid)
            if interfaces[newKey] == nil {
                interfaces[newKey] = HourlyCounter(
                    stats: Counter(),
                    hourly: Array(repeating: 0, count: 24),
                    dayOrdinal: today
                )
            }
        }
    }

    /// 隧道启动时重置全部统计。
    func reset(startedAt: Date = Date()) {
        let (today, _) = Self.dayAndHour(for: startedAt)
        lock.lock(); defer { lock.unlock() }
        self.startedAt = startedAt
        globalTotalIn = 0
        globalTotalOut = 0
        lastGlobalIn = 0
        lastGlobalOut = 0
        globalRateIn = 0
        globalRateOut = 0
        globalPeakIn = 0
        globalPeakOut = 0
        lastTickAt = nil
        interfaces.removeAll(keepingCapacity: true)
        interfaceMeta.removeAll(keepingCapacity: true)
        policies.removeAll(keepingCapacity: true)
        let iface = Self.currentInterface(wifiSSID: currentWiFiSSID)
        activeInterfaceKey = iface.label
        interfaceMeta[iface.label] = (iface.bsdName, iface.kind, iface.ssid)
        interfaces[activeInterfaceKey] = HourlyCounter(
            stats: Counter(),
            hourly: Array(repeating: 0, count: 24),
            dayOrdinal: today
        )
    }

    /// 由 `RequestLog` 在单条连接流量增长时增量上报（O(1)）。
    func recordPolicyDelta(policy: String, deltaIn: UInt64, deltaOut: UInt64, now: Date = Date()) {
        guard deltaIn > 0 || deltaOut > 0 else { return }
        let name: String
        if let first = policy.utf8.first, let last = policy.utf8.last,
           first > 0x20, last > 0x20 {
            name = policy
        } else {
            name = policy.trimmingCharacters(in: .whitespacesAndNewlines)
        }
        guard !name.isEmpty else { return }
        let (day, hour) = Self.dayAndHour(for: now)

        lock.lock(); defer { lock.unlock() }
        var entry = policies[name] ?? HourlyCounter(stats: Counter(), hourly: Array(repeating: 0, count: 24), dayOrdinal: day)
        if entry.dayOrdinal != day {
            entry.hourly = Array(repeating: 0, count: 24)
            entry.dayOrdinal = day
        }
        entry.stats.totalIn &+= deltaIn
        entry.stats.totalOut &+= deltaOut
        entry.hourly[hour] &+= (deltaIn &+ deltaOut)
        policies[name] = entry
    }

    /// 每秒由 `MergedProvider.diagTimer` 调用一次：更新全局、各网络接口及各策略的瞬时速率与峰值。
    func tick(globalUp: UInt64, globalDown: UInt64, now: Date = Date()) {
        let (day, hour) = Self.dayAndHour(for: now)
        lock.lock(); defer { lock.unlock() }
        let iface = Self.currentInterface(wifiSSID: currentWiFiSSID)
        let ifaceKey = iface.label

        let dt: Double
        if let prev = lastTickAt {
            dt = max(0.25, now.timeIntervalSince(prev))
        } else {
            dt = 1.0
        }
        lastTickAt = now
        activeInterfaceKey = ifaceKey
        interfaceMeta[ifaceKey] = (iface.bsdName, iface.kind, iface.ssid)

        // 1. 全局与活跃网络接口增量
        let dIn = globalDown >= lastGlobalIn ? (globalDown - lastGlobalIn) : 0
        let dOut = globalUp >= lastGlobalOut ? (globalUp - lastGlobalOut) : 0
        lastGlobalIn = globalDown
        lastGlobalOut = globalUp
        globalTotalIn = globalDown
        globalTotalOut = globalUp

        globalRateIn = Double(dIn) / dt
        globalRateOut = Double(dOut) / dt
        if globalRateIn > globalPeakIn { globalPeakIn = globalRateIn }
        if globalRateOut > globalPeakOut { globalPeakOut = globalRateOut }

        if interfaces[ifaceKey] == nil {
            interfaces[ifaceKey] = HourlyCounter(stats: Counter(), hourly: Array(repeating: 0, count: 24), dayOrdinal: day)
        }
        for key in interfaces.keys {
            guard var entry = interfaces[key] else { continue }
            if entry.dayOrdinal != day {
                entry.hourly = Array(repeating: 0, count: 24)
                entry.dayOrdinal = day
            }
            if key == ifaceKey {
                entry.stats.totalIn &+= dIn
                entry.stats.totalOut &+= dOut
                entry.hourly[hour] &+= (dIn &+ dOut)
                entry.stats.rateIn = Double(dIn) / dt
                entry.stats.rateOut = Double(dOut) / dt
                if entry.stats.rateIn > entry.stats.peakIn { entry.stats.peakIn = entry.stats.rateIn }
                if entry.stats.rateOut > entry.stats.peakOut { entry.stats.peakOut = entry.stats.rateOut }
            } else {
                entry.stats.rateIn = 0
                entry.stats.rateOut = 0
            }
            interfaces[key] = entry
        }

        // 2. 各策略瞬时速率与峰值
        for key in policies.keys {
            guard var p = policies[key] else { continue }
            let pIn = p.stats.totalIn >= p.stats.lastTickIn ? (p.stats.totalIn - p.stats.lastTickIn) : 0
            let pOut = p.stats.totalOut >= p.stats.lastTickOut ? (p.stats.totalOut - p.stats.lastTickOut) : 0
            p.stats.lastTickIn = p.stats.totalIn
            p.stats.lastTickOut = p.stats.totalOut
            p.stats.rateIn = Double(pIn) / dt
            p.stats.rateOut = Double(pOut) / dt
            if p.stats.rateIn > p.stats.peakIn { p.stats.peakIn = p.stats.rateIn }
            if p.stats.rateOut > p.stats.peakOut { p.stats.peakOut = p.stats.rateOut }
            policies[key] = p
        }
    }

    /// 导出给 `handleAppMessage("traffic-stats")` 的 JSON 字典。
    func snapshot(now: Date = Date()) -> [String: Any] {
        let (today, currentHour) = Self.dayAndHour(for: now)
        lock.lock(); defer { lock.unlock() }

        let sortedIfaces = interfaces.keys.sorted { a, b in
            let aActive = (a == activeInterfaceKey)
            let bActive = (b == activeInterfaceKey)
            if aActive != bActive { return aActive }
            let aTotal = (interfaces[a]?.stats.totalIn ?? 0) &+ (interfaces[a]?.stats.totalOut ?? 0)
            let bTotal = (interfaces[b]?.stats.totalIn ?? 0) &+ (interfaces[b]?.stats.totalOut ?? 0)
            if aTotal != bTotal { return aTotal > bTotal }
            return a < b
        }
        let ifaceList: [[String: Any]] = sortedIfaces.compactMap { key in
            guard let entry = interfaces[key] else { return nil }
            let hourly = (entry.dayOrdinal == today) ? entry.hourly : Array(repeating: UInt64(0), count: 24)
            let meta = interfaceMeta[key]
            return [
                "name": key,
                "bsdName": meta?.bsdName ?? "",
                "kind": meta?.kind ?? "other",
                "ssid": meta?.ssid ?? "",
                "active": key == activeInterfaceKey,
                "totalIn": entry.stats.totalIn,
                "totalOut": entry.stats.totalOut,
                "rateIn": entry.stats.rateIn,
                "rateOut": entry.stats.rateOut,
                "peakIn": entry.stats.peakIn,
                "peakOut": entry.stats.peakOut,
                "hourly": hourly,
            ]
        }

        let policyList: [[String: Any]] = policies.compactMap { name, entry in
            let total = entry.stats.totalIn &+ entry.stats.totalOut
            guard total > 0 else { return nil }
            let hourly = (entry.dayOrdinal == today) ? entry.hourly : Array(repeating: UInt64(0), count: 24)
            return [
                "name": name,
                "totalIn": entry.stats.totalIn,
                "totalOut": entry.stats.totalOut,
                "rateIn": entry.stats.rateIn,
                "rateOut": entry.stats.rateOut,
                "peakIn": entry.stats.peakIn,
                "peakOut": entry.stats.peakOut,
                "hourly": hourly,
            ]
        }
        .sorted { lhs, rhs in
            let lt = ((lhs["totalIn"] as? UInt64) ?? 0) &+ ((lhs["totalOut"] as? UInt64) ?? 0)
            let rt = ((rhs["totalIn"] as? UInt64) ?? 0) &+ ((rhs["totalOut"] as? UInt64) ?? 0)
            if lt != rt { return lt > rt }
            return ((lhs["name"] as? String) ?? "") < ((rhs["name"] as? String) ?? "")
        }

        return [
            "startedAt": startedAt.timeIntervalSince1970,
            "now": now.timeIntervalSince1970,
            "currentHour": currentHour,
            "totalIn": globalTotalIn,
            "totalOut": globalTotalOut,
            "rateIn": globalRateIn,
            "rateOut": globalRateOut,
            "peakIn": globalPeakIn,
            "peakOut": globalPeakOut,
            "interfaces": ifaceList,
            "policies": policyList,
        ]
    }

    private static let cacheLock = NSLock()
    nonisolated(unsafe) private static var cachedHourWindow: (start: TimeInterval, end: TimeInterval, day: Int, hour: Int) = (0, 0, 0, 0)
    nonisolated(unsafe) private static var cachedDisplayNames: [String: String] = [:]

    /// 当前物理出口接口：展示名（同时作为统计聚合 key）、BSD 名、类别与 Wi-Fi SSID。
    ///
    /// 类别只按系统可见信息判定：`bridge*` 是本机开热点后的共享桥，
    /// 有线口里显示名带 iPhone/USB 的是 iPhone 个人热点，其余为普通以太网。
    static func currentInterface(wifiSSID: String = "") -> (label: String, bsdName: String, kind: String, ssid: String) {
        guard let iface = PhysicalPath.shared.interface else {
            return ("其他接口", "", "other", "")
        }
        let bsd = iface.name
        switch iface.type {
        case .wifi:
            if !wifiSSID.isEmpty {
                return ("Wi-Fi · \(wifiSSID)", bsd, "wifi", wifiSSID)
            }
            return ("Wi-Fi (\(bsd))", bsd, "wifi", "")
        case .cellular:
            return ("蜂窝网络 (\(bsd))", bsd, "cellular", "")
        case .wiredEthernet:
            if bsd.hasPrefix("bridge") {
                return ("热点共享 (\(bsd))", bsd, "hotspot", "")
            }
            let display = Self.cachedInterfaceDisplayName(for: bsd)
            if display.localizedCaseInsensitiveContains("iPhone")
                || display.localizedCaseInsensitiveContains("USB") {
                return ("个人热点 (\(bsd))", bsd, "hotspot", "")
            }
            return ("以太网 (\(bsd))", bsd, "ethernet", "")
        default:
            return ("其他接口 (\(bsd))", bsd, "other", "")
        }
    }

    private static func cachedInterfaceDisplayName(for bsd: String) -> String {
        cacheLock.lock()
        if let hit = cachedDisplayNames[bsd] {
            cacheLock.unlock()
            return hit
        }
        cacheLock.unlock()

        var names: [String: String] = [:]
        if let list = SCNetworkInterfaceCopyAll() as? [SCNetworkInterface] {
            for item in list {
                guard let name = SCNetworkInterfaceGetBSDName(item) as String? else { continue }
                names[name] = SCNetworkInterfaceGetLocalizedDisplayName(item) as String? ?? ""
            }
        }
        let resolved = names[bsd] ?? ""
        names[bsd] = resolved
        cacheLock.lock()
        cachedDisplayNames = names
        cacheLock.unlock()
        return resolved
    }

    /// 按整点窗口缓存 `(day, hour)`，每小时仅调用一次 `Calendar.current`，避免每条流量更新触发 ICU 日历开销。
    private static func dayAndHour(for date: Date) -> (day: Int, hour: Int) {
        let ts = date.timeIntervalSince1970
        cacheLock.lock()
        let w = cachedHourWindow
        if ts >= w.start && ts < w.end {
            cacheLock.unlock()
            return (w.day, w.hour)
        }
        cacheLock.unlock()

        let cal = Calendar.current
        let comps = cal.dateComponents([.year, .month, .day, .hour], from: date)
        let day = (comps.year ?? 0) * 10000 + (comps.month ?? 0) * 100 + (comps.day ?? 0)
        let hour = min(23, max(0, comps.hour ?? 0))
        let start = cal.date(from: comps)?.timeIntervalSince1970 ?? (floor(ts / 3600) * 3600)
        let end = start + 3600
        cacheLock.lock()
        cachedHourWindow = (start, end, day, hour)
        cacheLock.unlock()
        return (day, hour)
    }
}
