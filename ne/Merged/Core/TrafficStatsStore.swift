import Foundation
import Network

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
    private var activeInterfaceKey: String = "Wi-Fi / Ethernet"
    private var policies: [String: HourlyCounter] = [:]

    private init() {}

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
        policies.removeAll(keepingCapacity: true)
        activeInterfaceKey = Self.currentInterfaceLabel()
        interfaces[activeInterfaceKey] = HourlyCounter(
            stats: Counter(),
            hourly: Array(repeating: 0, count: 24),
            dayOrdinal: today
        )
    }

    /// 由 `RequestLog` 在单条连接流量增长时增量上报（O(1)）。
    func recordPolicyDelta(policy: String, deltaIn: UInt64, deltaOut: UInt64, now: Date = Date()) {
        guard deltaIn > 0 || deltaOut > 0 else { return }
        let name = policy.trimmingCharacters(in: .whitespacesAndNewlines)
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
        let ifaceKey = Self.currentInterfaceLabel()
        let (day, hour) = Self.dayAndHour(for: now)
        lock.lock(); defer { lock.unlock() }

        let dt: Double
        if let prev = lastTickAt {
            dt = max(0.25, now.timeIntervalSince(prev))
        } else {
            dt = 1.0
        }
        lastTickAt = now
        activeInterfaceKey = ifaceKey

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
        for key in Array(interfaces.keys) {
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
        for key in Array(policies.keys) {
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

        let ifaceOrder = ["Wi-Fi / Ethernet", "蜂窝网络", "其他接口"]
        let sortedIfaces = interfaces.keys.sorted { a, b in
            let ia = ifaceOrder.firstIndex(of: a) ?? ifaceOrder.count
            let ib = ifaceOrder.firstIndex(of: b) ?? ifaceOrder.count
            if ia != ib { return ia < ib }
            return a < b
        }
        let ifaceList: [[String: Any]] = sortedIfaces.compactMap { key in
            guard let entry = interfaces[key] else { return nil }
            let hourly = (entry.dayOrdinal == today) ? entry.hourly : Array(repeating: UInt64(0), count: 24)
            return [
                "name": key,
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

    private static func currentInterfaceLabel() -> String {
        guard let iface = PhysicalPath.shared.interface else {
            return "Wi-Fi / Ethernet"
        }
        switch iface.type {
        case .wifi, .wiredEthernet:
            return "Wi-Fi / Ethernet"
        case .cellular:
            return "蜂窝网络"
        default:
            return "其他接口"
        }
    }

    private static func dayAndHour(for date: Date) -> (day: Int, hour: Int) {
        let cal = Calendar.current
        let comps = cal.dateComponents([.year, .month, .day, .hour], from: date)
        let day = (comps.year ?? 0) * 10000 + (comps.month ?? 0) * 100 + (comps.day ?? 0)
        let hour = min(23, max(0, comps.hour ?? 0))
        return (day, hour)
    }
}
