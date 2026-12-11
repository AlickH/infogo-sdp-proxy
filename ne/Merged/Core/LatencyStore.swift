import Foundation
import Synchronization

/// 各引擎自报的延迟。
///
/// **为什么由引擎自己上报，而不是从外部测**：试过四种外部方案都失败——
/// 探测包会被引擎按网段丢弃、WireGuard 会话有效期内不重握手、对端不保证
/// 开 ICMP、终结型引擎（SDP/TS）在用户态重建连接、看不到应用发出的原始
/// TCP 握手。共同的结论是：**延迟只有引擎自己知道**。
///
/// 各引擎测的东西不同，这一点必须明确：
///   - Tailscale：tsnet 拨号到目标地址的耗时
///   - WireGuard：握手往返（协议层唯一能测的量）
///
/// 因此**只在同类型节点之间比较**。跨类型比「谁更快」没有意义，
/// 那是把「拨号耗时」和「握手耗时」放在一起比。
final class LatencyStore: @unchecked Sendable {
    static let shared = LatencyStore()

    /// 健康状态版本：失败/恢复/粘性选择变化时递增，供 Smart/load-balance 组解析
    /// 缓存做显式失效，不必等 1 秒 TTL。成功样本的 EWMA 更新不递增，否则每条
    /// 连接成功都会清空缓存。
    private let healthEpoch = Atomic<UInt64>(0)
    static var healthEpochValue: UInt64 { shared.healthEpoch.load(ordering: .relaxed) }
    private func bumpHealthEpoch() { healthEpoch.add(1, ordering: .relaxed) }

    private var urlTestSelected: [String: String] = [:]
    private var groupHits: [String: Date] = [:]
    private var reprobeLastAt: [String: Date] = [:]
    var onReprobeRequested: (@Sendable (String) -> Void)?
    var reprobeDelaySeconds: TimeInterval = 5
    var reprobeRateLimitSeconds: TimeInterval = 30
    var reprobeFailureThreshold: Int = 2

    private struct Sample {
        let rtt: Double
        let atNs: UInt64
    }

    private struct FailureState {
        var consecutive: Int
        var atNs: UInt64
        var cooldownNs: UInt64
    }

    /// 单节点 / 站点 / ASN 维度的真实流量 EWMA 统计（可持久化）。
    struct SmartMetric: Codable, Equatable, Sendable {
        /// 真实连接/首字节延迟 EWMA（秒）；nil 表示尚无延迟样本。
        var ewmaLatency: Double?
        /// 近期成功率 EWMA（0...1）。
        var successRate: Double
        /// 吞吐与稳定性加分（0...0.08 秒等值减免）。
        var throughputBonus: Double
        var samples: Int
        var updatedAt: TimeInterval

        init(ewmaLatency: Double? = nil,
             successRate: Double = 1.0,
             throughputBonus: Double = 0,
             samples: Int = 0,
             updatedAt: TimeInterval = Date().timeIntervalSince1970) {
            self.ewmaLatency = ewmaLatency
            self.successRate = successRate
            self.throughputBonus = throughputBonus
            self.samples = samples
            self.updatedAt = updatedAt
        }
    }

    private struct SiteNodeKey: Hashable, Codable {
        let site: String
        let node: String
    }

    private struct ASNNodeKey: Hashable, Codable {
        let asn: UInt64
        let node: String
    }

    private struct StickySelection {
        let member: String
        let score: Double
        let updatedAt: TimeInterval
    }

    private struct PersistedSnapshot: Codable {
        let version: Int
        let savedAt: TimeInterval
        let nodeStats: [String: SmartMetric]
        let siteStats: [PersistedSiteEntry]
        let asnStats: [PersistedASNEntry]
        let udpNodeStats: [String: SmartMetric]?

        struct PersistedSiteEntry: Codable {
            let site: String
            let node: String
            let metric: SmartMetric
        }

        struct PersistedASNEntry: Codable {
            let asn: UInt64
            let node: String
            let metric: SmartMetric
        }
    }

    private var samples: [String: Sample] = [:]
    /// 最近一次展示用测速结果（毫秒；-1 表示最近一次探测超时/失败），超过选路过期窗口后不再下发。
    private var displayLatencies: [String: Int] = [:]
    /// 展示结果写入时间（单调时钟纳秒），与 `displayLatencies` 同步维护。
    private var displayLatenciesTs: [String: UInt64] = [:]
    /// 最近一次拨号失败的节点与分阶段退避状态（单调时钟纳秒），TCP/UDP 独立记录。
    private var failures: [String: FailureState] = [:]
    private var udpFailures: [String: FailureState] = [:]
    /// 最近一次真实拨号成功的时间。Smart 组用它区分「样本旧了但一直能用」
    /// 和「从未成功过」的节点。
    private var lastSuccess: [String: Date] = [:]
    private var udpLastSuccess: [String: Date] = [:]
    /// 真实流量多维 EWMA 统计：全局节点 / 站点(eTLD+1) / 目标 ASN（TCP 与 UDP 独立）。
    private var nodeStats: [String: SmartMetric] = [:]
    private var siteStats: [SiteNodeKey: SmartMetric] = [:]
    private var asnStats: [ASNNodeKey: SmartMetric] = [:]
    private var udpNodeStats: [String: SmartMetric] = [:]
    private var udpSiteStats: [SiteNodeKey: SmartMetric] = [:]
    private var udpASNStats: [ASNNodeKey: SmartMetric] = [:]
    /// 跨规则表重建保留的 Smart 粘性选中记录（key = group|proto|site/asn）。
    private var stickySelections: [String: StickySelection] = [:]
    private var dirty = false
    private let lock = NSLock()

    /// 首次失败冷却期（秒）；连续失败按分阶段指数退避：45s → 120s → 300s → 600s → 1800s。
    static let failureInterval: TimeInterval = 45
    /// 流式探测连续失败达到该阈值才清除样本并判不可用；单次失败保留旧样本，容忍探测目标抖动。
    static let streamProbeFailureThreshold = 2
    private static let failureStagesNs: [UInt64] = [
        45_000_000_000,
        120_000_000_000,
        300_000_000_000,
        600_000_000_000,
        1_800_000_000_000,
    ]

    /// 样本超过这个时间就不再可信（网络状况会变；下限 600s，随组测速间隔动态放宽，见 `updateStaleWindow`）
    static let staleInterval: TimeInterval = 600
    private static let staleIntervalNs: UInt64 = 600_000_000_000
    /// 实际生效的过期窗口（纳秒，`lock` 保护；由自动组最大测速间隔推导：`max(600s, 间隔×2)`）。
    private var staleIntervalNsValue: UInt64 = LatencyStore.staleIntervalNs

    /// 按自动组最大测速间隔放宽选路样本过期窗口，避免间隔大于固定窗口时样本先于下轮探测过期、选优塌陷为首成员。
    func updateStaleWindow(maxGroupIntervalSec: TimeInterval) {
        guard maxGroupIntervalSec.isFinite else { return }
        let clampedSec = min(max(maxGroupIntervalSec * 2, 600), 7 * 24 * 3600)
        let ns = UInt64(clampedSec * 1_000_000_000)
        lock.lock(); defer { lock.unlock() }
        staleIntervalNsValue = ns
    }

    /// 持久化保留期（14 天，对齐 vernesong/mihomo）。
    static let retentionInterval: TimeInterval = 14 * 24 * 3600
    private static let maxSiteEntries = 2048
    private static let maxASNEntries = 1024
    private static let maxStickyEntries = 4096

    private init() {}

    /// 取某引擎的延迟。过期或未测过返回 nil。
    func latency(for engine: String) -> Double? {
        let now = DispatchTime.now().uptimeNanoseconds
        lock.lock(); defer { lock.unlock() }
        guard let s = samples[engine] else { return nil }
        if now &- s.atNs > staleIntervalNsValue { return nil }
        return s.rtt
    }

    /// 引擎上报一次延迟测量结果。
    ///
    /// **失败时保留旧样本**（直到它自然过期），不清零。理由与 Surge 的
    /// url-test 一致：测速本来就是定时重试、允许单次失败的事。WireGuard
    /// 在会话有效期内根本不重握手，大部分探测都会「这次测不到」——
    /// 若每次都清零，那个数字会一直在有和没有之间跳，比不显示更糟。
    ///
    /// 真正「节点挂了」由 health() 判断，不由测速失败推断。
    func report(engine: String, rtt: Double?) {
        guard let rtt else { return }
        let now = DispatchTime.now().uptimeNanoseconds
        lock.lock(); defer { lock.unlock() }
        samples[engine] = Sample(rtt: rtt, atNs: now)
        displayLatencies[engine] = max(0, Int((rtt * 1000).rounded()))
        displayLatenciesTs[engine] = now
        failures.removeValue(forKey: engine)
    }

    /// 流式代理探测上报：与 L3 引擎不同，流式节点每次测速都是真实端到端探测。
    /// 单次失败保留旧样本与展示值（容忍探测目标抖动），连续失败达到阈值才清除样本、
    /// 记录展示超时（-1），以便 fallback / url-test / smart / load-balance / persistent 感知不可用。
    func reportStreamProbe(policy: String, rtt: Double?) {
        if let rtt {
            let now = DispatchTime.now().uptimeNanoseconds
            lock.lock(); defer { lock.unlock() }
            samples[policy] = Sample(rtt: rtt, atNs: now)
            displayLatencies[policy] = max(0, Int((rtt * 1000).rounded()))
            displayLatenciesTs[policy] = now
            failures.removeValue(forKey: policy)
            return
        }
        recordFailure(policy)
        let consecutive: Int = {
            lock.lock(); defer { lock.unlock() }
            return failures[policy]?.consecutive ?? 1
        }()
        guard consecutive >= Self.streamProbeFailureThreshold else { return }
        lock.lock()
        samples.removeValue(forKey: policy)
        displayLatencies[policy] = -1
        displayLatenciesTs[policy] = DispatchTime.now().uptimeNanoseconds
        lock.unlock()
    }

    /// 拨号失败时记一笔，连续失败按分阶段指数拉长冷却期，同时拉低节点与站点/ASN 成功率，
    /// 并立即清除该节点对应的粘性选中缓存，确保下一条连接立刻重新选优。
    func recordFailure(_ engine: String,
                       host: String? = nil,
                       asn: UInt64? = nil,
                       isUDP: Bool = false) {
        guard !engine.isEmpty else { return }
        bumpHealthEpoch()
        let nowNs = DispatchTime.now().uptimeNanoseconds
        let nowTs = Date().timeIntervalSince1970
        let site = SmartGroupRanking.siteKey(for: host)
        lock.lock()
        if isUDP {
            let prevCount: Int
            if let prev = udpFailures[engine], nowNs &- prev.atNs < prev.cooldownNs &* 2 {
                prevCount = prev.consecutive
            } else {
                prevCount = 0
            }
            let nextCount = prevCount + 1
            let stageIdx = min(nextCount - 1, Self.failureStagesNs.count - 1)
            udpFailures[engine] = FailureState(
                consecutive: nextCount,
                atNs: nowNs,
                cooldownNs: Self.failureStagesNs[stageIdx])
            Self.applyFailureLocked(to: &udpNodeStats[engine], nowTs: nowTs)
            if let site {
                let key = SiteNodeKey(site: site, node: engine)
                Self.applyFailureLocked(to: &udpSiteStats[key], nowTs: nowTs)
                Self.trimIfNeeded(&udpSiteStats, limit: Self.maxSiteEntries)
            }
            if let asn, asn > 0 {
                let key = ASNNodeKey(asn: asn, node: engine)
                Self.applyFailureLocked(to: &udpASNStats[key], nowTs: nowTs)
                Self.trimIfNeeded(&udpASNStats, limit: Self.maxASNEntries)
            }
            stickySelections = stickySelections.filter {
                !($0.value.member == engine && $0.key.contains("|udp|"))
            }
        } else {
            let prevCount: Int
            if let prev = failures[engine], nowNs &- prev.atNs < prev.cooldownNs &* 2 {
                prevCount = prev.consecutive
            } else {
                prevCount = 0
            }
            let nextCount = prevCount + 1
            let stageIdx = min(nextCount - 1, Self.failureStagesNs.count - 1)
            failures[engine] = FailureState(
                consecutive: nextCount,
                atNs: nowNs,
                cooldownNs: Self.failureStagesNs[stageIdx])
            Self.applyFailureLocked(to: &nodeStats[engine], nowTs: nowTs)
            if let site {
                let key = SiteNodeKey(site: site, node: engine)
                Self.applyFailureLocked(to: &siteStats[key], nowTs: nowTs)
                Self.trimIfNeeded(&siteStats, limit: Self.maxSiteEntries)
            }
            if let asn, asn > 0 {
                let key = ASNNodeKey(asn: asn, node: engine)
                Self.applyFailureLocked(to: &asnStats[key], nowTs: nowTs)
                Self.trimIfNeeded(&asnStats, limit: Self.maxASNEntries)
            }
            stickySelections = stickySelections.filter {
                !($0.value.member == engine && !$0.key.contains("|udp|"))
            }
        }
        dirty = true
        let reprobeCallback = onReprobeRequested
        let threshold = reprobeFailureThreshold
        let delay = reprobeDelaySeconds
        let rateLimit = reprobeRateLimitSeconds
        var shouldTriggerReprobe = false
        if reprobeCallback != nil {
            let count = isUDP ? (udpFailures[engine]?.consecutive ?? 0) : (failures[engine]?.consecutive ?? 0)
            if count >= threshold {
                let now = Date()
                if let last = reprobeLastAt[engine], now.timeIntervalSince(last) < rateLimit {
                    shouldTriggerReprobe = false
                } else {
                    reprobeLastAt[engine] = now
                    shouldTriggerReprobe = true
                }
            }
        }
        lock.unlock()
        if shouldTriggerReprobe, let reprobeCallback {
            DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + delay) {
                reprobeCallback(engine)
            }
        }
    }

    /// 拨号成功时清掉失败冷却并更新真实连接延迟与成功率 EWMA。
    func recordSuccess(_ engine: String,
                       connectMs: Int? = nil,
                       firstByteMs: Int? = nil,
                       host: String? = nil,
                       asn: UInt64? = nil,
                       isUDP: Bool = false) {
        guard !engine.isEmpty else { return }
        let now = Date()
        let nowTs = now.timeIntervalSince1970
        // 忽略 <5ms 的本地 0-RTT 多路复用开流耗时（如 HY2/TUIC/Smux），避免压低评分；
        // 单次样本封顶 3 秒，防止偶发慢连接污染节点 EWMA。
        let observedSec: Double? = {
            if let fb = firstByteMs, fb >= 5 { return min(Double(fb) / 1000.0, 3.0) }
            if let cm = connectMs, cm >= 5 { return min(Double(cm) / 1000.0, 3.0) }
            return nil
        }()
        let site = SmartGroupRanking.siteKey(for: host)
        lock.lock(); defer { lock.unlock() }
        var recovered = false
        if isUDP {
            if udpFailures.removeValue(forKey: engine) != nil { recovered = true }
            udpLastSuccess[engine] = now
            Self.applySuccessLocked(to: &udpNodeStats[engine], latencySec: observedSec, nowTs: nowTs)
            if let site {
                let key = SiteNodeKey(site: site, node: engine)
                Self.applySuccessLocked(to: &udpSiteStats[key], latencySec: observedSec, nowTs: nowTs)
                Self.trimIfNeeded(&udpSiteStats, limit: Self.maxSiteEntries)
            }
            if let asn, asn > 0 {
                let key = ASNNodeKey(asn: asn, node: engine)
                Self.applySuccessLocked(to: &udpASNStats[key], latencySec: observedSec, nowTs: nowTs)
                Self.trimIfNeeded(&udpASNStats, limit: Self.maxASNEntries)
            }
        } else {
            if failures.removeValue(forKey: engine) != nil { recovered = true }
            if displayLatencies[engine] == -1 {
                displayLatencies.removeValue(forKey: engine)
                displayLatenciesTs.removeValue(forKey: engine)
            }
            lastSuccess[engine] = now
            Self.applySuccessLocked(to: &nodeStats[engine], latencySec: observedSec, nowTs: nowTs)
            if let site {
                let key = SiteNodeKey(site: site, node: engine)
                Self.applySuccessLocked(to: &siteStats[key], latencySec: observedSec, nowTs: nowTs)
                Self.trimIfNeeded(&siteStats, limit: Self.maxSiteEntries)
            }
            if let asn, asn > 0 {
                let key = ASNNodeKey(asn: asn, node: engine)
                Self.applySuccessLocked(to: &asnStats[key], latencySec: observedSec, nowTs: nowTs)
                Self.trimIfNeeded(&asnStats, limit: Self.maxASNEntries)
            }
        }
        if recovered { bumpHealthEpoch() }
        dirty = true
    }

    /// 收到首字节时补充更贴近实际体验的 TTFB 延迟信号。
    func recordFirstByte(_ engine: String,
                         firstByteMs: Int,
                         host: String? = nil,
                         asn: UInt64? = nil,
                         isUDP: Bool = false) {
        guard !engine.isEmpty, firstByteMs > 0 else { return }
        let sec = min(Double(firstByteMs) / 1000.0, 10.0)
        let nowTs = Date().timeIntervalSince1970
        let site = SmartGroupRanking.siteKey(for: host)
        lock.lock(); defer { lock.unlock() }
        if isUDP {
            Self.blendLatencyLocked(to: &udpNodeStats[engine], latencySec: sec, nowTs: nowTs)
            if let site {
                let key = SiteNodeKey(site: site, node: engine)
                Self.blendLatencyLocked(to: &udpSiteStats[key], latencySec: sec, nowTs: nowTs)
                Self.trimIfNeeded(&udpSiteStats, limit: Self.maxSiteEntries)
            }
            if let asn, asn > 0 {
                let key = ASNNodeKey(asn: asn, node: engine)
                Self.blendLatencyLocked(to: &udpASNStats[key], latencySec: sec, nowTs: nowTs)
                Self.trimIfNeeded(&udpASNStats, limit: Self.maxASNEntries)
            }
        } else {
            Self.blendLatencyLocked(to: &nodeStats[engine], latencySec: sec, nowTs: nowTs)
            if let site {
                let key = SiteNodeKey(site: site, node: engine)
                Self.blendLatencyLocked(to: &siteStats[key], latencySec: sec, nowTs: nowTs)
                Self.trimIfNeeded(&siteStats, limit: Self.maxSiteEntries)
            }
            if let asn, asn > 0 {
                let key = ASNNodeKey(asn: asn, node: engine)
                Self.blendLatencyLocked(to: &asnStats[key], latencySec: sec, nowTs: nowTs)
                Self.trimIfNeeded(&asnStats, limit: Self.maxASNEntries)
            }
        }
        dirty = true
    }

    /// 连接结束时回喂吞吐与稳定性信号：大流量稳定传输给予小幅奖励，0 字节瞬断轻度降分。
    func recordTransfer(_ engine: String,
                        bytesIn: UInt64,
                        bytesOut: UInt64,
                        durationSec: Double,
                        host: String? = nil,
                        asn: UInt64? = nil,
                        isUDP: Bool = false) {
        guard !engine.isEmpty else { return }
        let total = bytesIn &+ bytesOut
        let nowTs = Date().timeIntervalSince1970
        let site = SmartGroupRanking.siteKey(for: host)
        // 计算本次传输的吞吐奖励（0...0.08s）：>= 512KB/s 或稳定传输 >= 64KB 获得加成。
        let bonus: Double
        if total >= 64 * 1024 && durationSec > 0.05 {
            let kbps = Double(total) / durationSec / 1024.0
            bonus = min(0.08, max(0.01, (kbps / 1024.0) * 0.04))
        } else if total == 0 && durationSec < 1.0 {
            bonus = -0.02
        } else {
            return
        }
        lock.lock(); defer { lock.unlock() }
        if isUDP {
            Self.blendThroughputLocked(to: &udpNodeStats[engine], bonus: bonus, nowTs: nowTs)
            if let site {
                let key = SiteNodeKey(site: site, node: engine)
                Self.blendThroughputLocked(to: &udpSiteStats[key], bonus: bonus, nowTs: nowTs)
            }
            if let asn, asn > 0 {
                let key = ASNNodeKey(asn: asn, node: engine)
                Self.blendThroughputLocked(to: &udpASNStats[key], bonus: bonus, nowTs: nowTs)
            }
        } else {
            Self.blendThroughputLocked(to: &nodeStats[engine], bonus: bonus, nowTs: nowTs)
            if let site {
                let key = SiteNodeKey(site: site, node: engine)
                Self.blendThroughputLocked(to: &siteStats[key], bonus: bonus, nowTs: nowTs)
            }
            if let asn, asn > 0 {
                let key = ASNNodeKey(asn: asn, node: engine)
                Self.blendThroughputLocked(to: &asnStats[key], bonus: bonus, nowTs: nowTs)
            }
        }
        dirty = true
    }

    /// 最近一次真实拨号成功的时间；nil 表示从未成功过。
    func lastSuccess(for engine: String, isUDP: Bool = false) -> Date? {
        lock.lock(); defer { lock.unlock() }
        return isUDP ? udpLastSuccess[engine] : lastSuccess[engine]
    }

    /// 最近一次活跃时间戳（秒，0 表示尚无记录），用于探索策略判定闲置时长。
    func lastActivityTimestamp(for engine: String, isUDP: Bool = false) -> TimeInterval {
        lock.lock(); defer { lock.unlock() }
        let okTs = (isUDP ? udpLastSuccess[engine] : lastSuccess[engine])?.timeIntervalSince1970 ?? 0
        let statTs = (isUDP ? udpNodeStats[engine] : nodeStats[engine])?.updatedAt ?? 0
        return max(okTs, statTs)
    }

    /// 当前所有未过期样本的快照（策略名 → 秒）。
    func snapshot() -> [String: Double] {
        let now = DispatchTime.now().uptimeNanoseconds
        lock.lock(); defer { lock.unlock() }
        var out: [String: Double] = [:]
        out.reserveCapacity(samples.count)
        for (k, v) in samples where now &- v.atNs <= staleIntervalNsValue {
            out[k] = v.rtt
        }
        return out
    }

    /// 供 UI 展示的最新测速结果快照（策略名 → 毫秒；-1 表示最近一次探测超时/失败），
    /// 超过选路过期窗口的值不再下发，避免陈旧值冒充新结果。
    func displaySnapshot() -> [String: Int] {
        let now = DispatchTime.now().uptimeNanoseconds
        lock.lock(); defer { lock.unlock() }
        var out: [String: Int] = [:]
        out.reserveCapacity(displayLatencies.count)
        for (k, v) in displayLatencies {
            if let ts = displayLatenciesTs[k], now &- ts <= staleIntervalNsValue {
                out[k] = v
            }
        }
        return out
    }

    /// 手动新一轮测速开始前清空本轮目标的展示延迟（不动选路用 `samples`），
    /// 让前端轮询能准确识别「测完一个、显示一个」，不会把上一轮旧值误当成新结果。
    func clearDisplayLatencies(for policies: [String]? = nil) {
        lock.lock(); defer { lock.unlock() }
        if let policies {
            for p in policies {
                displayLatencies.removeValue(forKey: p)
                displayLatenciesTs.removeValue(forKey: p)
            }
        } else {
            displayLatencies.removeAll(keepingCapacity: true)
            displayLatenciesTs.removeAll(keepingCapacity: true)
        }
    }

    /// 该节点是否在失败冷却期内（连续失败次数需达到 `maxFailedTimes`）。
    func isFailing(_ engine: String, isUDP: Bool = false, maxFailedTimes: Int = 2) -> Bool {
        let now = DispatchTime.now().uptimeNanoseconds
        lock.lock(); defer { lock.unlock() }
        guard let st = (isUDP ? udpFailures[engine] : failures[engine]) else { return false }
        guard st.consecutive >= max(1, maxFailedTimes) else { return false }
        return now &- st.atNs < st.cooldownNs
    }

    /// 当前失败冷却剩余秒数（未冷却返回 0）。
    func failureCooldownRemaining(for engine: String, isUDP: Bool = false) -> Int {
        let now = DispatchTime.now().uptimeNanoseconds
        lock.lock(); defer { lock.unlock() }
        guard let st = (isUDP ? udpFailures[engine] : failures[engine]) else { return 0 }
        let elapsed = now &- st.atNs
        guard elapsed < st.cooldownNs else { return 0 }
        return Int((st.cooldownNs - elapsed) / 1_000_000_000) + 1
    }

    /// 当前连续失败次数（未处于失败状态返回 0）。
    func consecutiveFailures(for engine: String, isUDP: Bool = false) -> Int {
        let now = DispatchTime.now().uptimeNanoseconds
        lock.lock(); defer { lock.unlock() }
        guard let st = (isUDP ? udpFailures[engine] : failures[engine]),
              now &- st.atNs < st.cooldownNs else { return 0 }
        return st.consecutive
    }

    /// 估算节点预期建连耗时（秒），供慢握手切换计算动态阈值（历史均值 × 1.5）。
    func expectedConnectLatency(for engine: String) -> Double? {
        let nowNs = DispatchTime.now().uptimeNanoseconds
        lock.lock()
        defer { lock.unlock() }
        if let ewma = nodeStats[engine]?.ewmaLatency, ewma > 0 {
            return ewma
        }
        if let s = samples[engine], nowNs &- s.atNs <= staleIntervalNsValue, s.rtt > 0 {
            return s.rtt
        }
        return nil
    }

    /// 计算 Smart 组中某节点针对特定（站点、ASN、协议）的综合评分（越小越好）。
    func smartScore(for engine: String,
                    site: String?,
                    asn: UInt64?,
                    preferASN: Bool,
                    priorityFactor: Double = 1.0,
                    isUDP: Bool = false,
                    now: Date = Date()) -> Double {
        let nowNs = DispatchTime.now().uptimeNanoseconds
        lock.lock()
        let probe: Double?
        if let s = samples[engine], nowNs &- s.atNs <= staleIntervalNsValue {
            probe = s.rtt
        } else {
            probe = nil
        }
        let lastOk: Date?
        let globalM: SmartMetric?
        let siteM: SmartMetric?
        let asnM: SmartMetric?
        if isUDP {
            lastOk = udpLastSuccess[engine] ?? lastSuccess[engine]
            globalM = udpNodeStats[engine] ?? nodeStats[engine]
            siteM = site.flatMap { udpSiteStats[SiteNodeKey(site: $0, node: engine)] }
            asnM = (asn ?? 0) > 0 ? udpASNStats[ASNNodeKey(asn: asn!, node: engine)] : nil
        } else {
            lastOk = lastSuccess[engine]
            globalM = nodeStats[engine]
            siteM = site.flatMap { siteStats[SiteNodeKey(site: $0, node: engine)] }
            asnM = (asn ?? 0) > 0 ? asnStats[ASNNodeKey(asn: asn!, node: engine)] : nil
        }
        lock.unlock()
        return SmartGroupRanking.compositeScore(
            probeLatency: probe,
            lastSuccess: lastOk,
            nodeMetric: globalM,
            siteMetric: siteM,
            asnMetric: asnM,
            preferASN: preferASN,
            priorityFactor: priorityFactor,
            now: now)
    }

    /// 读取跨规则表重建保留的 Smart 粘性选中节点（兼容旧接口）。
    func smartSelectedMember(for key: String) -> String? {
        lock.lock(); defer { lock.unlock() }
        return stickySelections[key]?.member
    }

    /// 读取粘性选中节点及其上次选中时的综合评分（用于检测 >30% 权重骤降）。
    func smartStickySelection(for key: String) -> (member: String, score: Double)? {
        lock.lock(); defer { lock.unlock() }
        guard let entry = stickySelections[key] else { return nil }
        return (entry.member, entry.score)
    }

    /// 记录 Smart 粘性选中节点与当时评分（带容量上限）。
    func setSmartSelectedMember(_ member: String, score: Double = 0, for key: String) {
        bumpHealthEpoch()
        let nowTs = Date().timeIntervalSince1970
        lock.lock(); defer { lock.unlock() }
        stickySelections[key] = StickySelection(member: member, score: score, updatedAt: nowTs)
        if stickySelections.count > Self.maxStickyEntries {
            let cutoff = nowTs - 1800
            stickySelections = stickySelections.filter { $0.value.updatedAt >= cutoff }
            if stickySelections.count > Self.maxStickyEntries {
                let keep = stickySelections.sorted { $0.value.updatedAt > $1.value.updatedAt }
                    .prefix(Self.maxStickyEntries / 2)
                stickySelections = Dictionary(uniqueKeysWithValues: keep.map { ($0.key, $0.value) })
            }
        }
    }

    /// 供 state.json 与 UI 面板读取的 Smart 节点可观测性快照。
    func smartSnapshot(now: Date = Date()) -> [String: [String: Any]] {
        let nowNs = DispatchTime.now().uptimeNanoseconds
        lock.lock()
        var names = Set<String>()
        names.formUnion(samples.keys)
        names.formUnion(nodeStats.keys)
        names.formUnion(udpNodeStats.keys)
        names.formUnion(failures.keys)
        names.formUnion(udpFailures.keys)
        let samplesCopy = samples
        let nodeCopy = nodeStats
        let udpNodeCopy = udpNodeStats
        let lastOkCopy = lastSuccess
        let failCopy = failures
        let staleNsCopy = staleIntervalNsValue
        lock.unlock()

        var out: [String: [String: Any]] = [:]
        out.reserveCapacity(names.count)
        for name in names {
            let probe: Double? = samplesCopy[name].flatMap {
                nowNs &- $0.atNs <= staleNsCopy ? $0.rtt : nil
            }
            let metric = nodeCopy[name]
            let udpMetric = udpNodeCopy[name]
            let scoreSec = SmartGroupRanking.compositeScore(
                probeLatency: probe,
                lastSuccess: lastOkCopy[name],
                nodeMetric: metric,
                siteMetric: nil,
                asnMetric: nil,
                preferASN: false,
                priorityFactor: 1.0,
                now: now)
            var cooldownSec = 0
            var consecutive = 0
            if let st = failCopy[name], nowNs &- st.atNs < st.cooldownNs {
                cooldownSec = Int((st.cooldownNs - (nowNs &- st.atNs)) / 1_000_000_000) + 1
                consecutive = st.consecutive
            }
            var entry: [String: Any] = [
                "scoreMs": Int((scoreSec * 1000).rounded()),
                "successRate": Int(((metric?.successRate ?? 1.0) * 100).rounded()),
                "samples": metric?.samples ?? 0,
                "cooldownSec": cooldownSec,
                "consecutiveFailures": consecutive,
            ]
            if let ewma = metric?.ewmaLatency {
                entry["ewmaMs"] = Int((ewma * 1000).rounded())
            }
            if let udpM = udpMetric, udpM.samples > 0 {
                entry["udpSuccessRate"] = Int((udpM.successRate * 100).rounded())
                entry["udpSamples"] = udpM.samples
            }
            out[name] = entry
        }
        return out
    }

    /// 清空全部 Smart 统计、冷却状态与粘性缓存（不清除基础测速探针）。
    func resetSmartStats() {
        bumpHealthEpoch()
        lock.lock(); defer { lock.unlock() }
        failures.removeAll()
        udpFailures.removeAll()
        lastSuccess.removeAll()
        udpLastSuccess.removeAll()
        nodeStats.removeAll()
        siteStats.removeAll()
        asnStats.removeAll()
        udpNodeStats.removeAll()
        udpSiteStats.removeAll()
        udpASNStats.removeAll()
        stickySelections.removeAll()
        dirty = true
    }

    /// 从 App Group 持久化文件加载历史 Smart 统计（丢弃超过 14 天的过期条目）。
    func loadSmartSnapshot(from url: URL) {
        guard let data = try? Data(contentsOf: url),
              let snap = try? JSONDecoder().decode(PersistedSnapshot.self, from: data),
              snap.version == 3 else { return }
        let cutoff = Date().timeIntervalSince1970 - Self.retentionInterval
        lock.lock(); defer { lock.unlock() }
        for (node, metric) in snap.nodeStats where metric.updatedAt >= cutoff {
            if nodeStats[node] == nil { nodeStats[node] = metric }
        }
        for entry in snap.siteStats where entry.metric.updatedAt >= cutoff {
            let key = SiteNodeKey(site: entry.site, node: entry.node)
            if siteStats[key] == nil { siteStats[key] = entry.metric }
        }
        for entry in snap.asnStats where entry.metric.updatedAt >= cutoff {
            let key = ASNNodeKey(asn: entry.asn, node: entry.node)
            if asnStats[key] == nil { asnStats[key] = entry.metric }
        }
        if let udpNodes = snap.udpNodeStats {
            for (node, metric) in udpNodes where metric.updatedAt >= cutoff {
                if udpNodeStats[node] == nil { udpNodeStats[node] = metric }
            }
        }
    }

    /// 将 Smart 统计快照低频落盘到 App Group（仅在有变更时写入）。
    @discardableResult
    func saveSmartSnapshot(to url: URL, force: Bool = false) -> Bool {
        let nowTs = Date().timeIntervalSince1970
        let cutoff = nowTs - Self.retentionInterval
        lock.lock()
        guard force || dirty else {
            lock.unlock()
            return false
        }
        let nodes = nodeStats.filter { $0.value.updatedAt >= cutoff }
        let udpNodes = udpNodeStats.filter { $0.value.updatedAt >= cutoff }
        let sites = siteStats
            .filter { $0.value.updatedAt >= cutoff }
            .sorted { $0.value.updatedAt > $1.value.updatedAt }
            .prefix(512)
            .map { PersistedSnapshot.PersistedSiteEntry(site: $0.key.site, node: $0.key.node, metric: $0.value) }
        let asns = asnStats
            .filter { $0.value.updatedAt >= cutoff }
            .sorted { $0.value.updatedAt > $1.value.updatedAt }
            .prefix(256)
            .map { PersistedSnapshot.PersistedASNEntry(asn: $0.key.asn, node: $0.key.node, metric: $0.value) }
        dirty = false
        lock.unlock()

        let snap = PersistedSnapshot(
            version: 3,
            savedAt: nowTs,
            nodeStats: nodes,
            siteStats: Array(sites),
            asnStats: Array(asns),
            udpNodeStats: udpNodes.isEmpty ? nil : udpNodes)
        guard let data = try? JSONEncoder().encode(snap) else { return false }
        try? FileManager.default.createDirectory(
            at: url.deletingLastPathComponent(),
            withIntermediateDirectories: true)
        return (try? data.write(to: url, options: .atomic)) != nil
    }

    /// 引擎被移除时清掉它的样本与历史统计。
    func forget(engine: String) {
        lock.lock(); defer { lock.unlock() }
        samples.removeValue(forKey: engine)
        displayLatencies.removeValue(forKey: engine)
        displayLatenciesTs.removeValue(forKey: engine)
        failures.removeValue(forKey: engine)
        udpFailures.removeValue(forKey: engine)
        lastSuccess.removeValue(forKey: engine)
        udpLastSuccess.removeValue(forKey: engine)
        nodeStats.removeValue(forKey: engine)
        siteStats = siteStats.filter { $0.key.node != engine }
        asnStats = asnStats.filter { $0.key.node != engine }
        udpNodeStats.removeValue(forKey: engine)
        udpSiteStats = udpSiteStats.filter { $0.key.node != engine }
        udpASNStats = udpASNStats.filter { $0.key.node != engine }
        stickySelections = stickySelections.filter { $0.value.member != engine }
        dirty = true
    }

    // MARK: - EWMA 更新辅助（持锁调用）

    private static func applySuccessLocked(to metric: inout SmartMetric?,
                                           latencySec: Double?,
                                           nowTs: TimeInterval) {
        var m = metric ?? SmartMetric(updatedAt: nowTs)
        let alpha = 0.3
        m.successRate = m.samples == 0 ? 1.0 : (m.successRate * (1 - alpha) + alpha)
        if let lat = latencySec {
            m.ewmaLatency = m.ewmaLatency.map { $0 * (1 - alpha) + lat * alpha } ?? lat
        }
        m.samples = min(m.samples + 1, 100_000)
        m.updatedAt = nowTs
        metric = m
    }

    private static func applyFailureLocked(to metric: inout SmartMetric?,
                                           nowTs: TimeInterval) {
        var m = metric ?? SmartMetric(successRate: 0.5, updatedAt: nowTs)
        // 近期失败权重更高（0.4），让连续故障迅速拉低得分。
        let alpha = 0.4
        m.successRate = m.samples == 0 ? 0.4 : (m.successRate * (1 - alpha))
        m.throughputBonus = max(0, m.throughputBonus * 0.5)
        m.samples = min(m.samples + 1, 100_000)
        m.updatedAt = nowTs
        metric = m
    }

    private static func blendLatencyLocked(to metric: inout SmartMetric?,
                                           latencySec: Double,
                                           nowTs: TimeInterval) {
        var m = metric ?? SmartMetric(updatedAt: nowTs)
        let alpha = 0.25
        m.ewmaLatency = m.ewmaLatency.map { $0 * (1 - alpha) + latencySec * alpha } ?? latencySec
        m.updatedAt = nowTs
        metric = m
    }

    private static func blendThroughputLocked(to metric: inout SmartMetric?,
                                              bonus: Double,
                                              nowTs: TimeInterval) {
        var m = metric ?? SmartMetric(updatedAt: nowTs)
        let alpha = 0.2
        m.throughputBonus = min(0.08, max(-0.04, m.throughputBonus * (1 - alpha) + bonus * alpha))
        m.updatedAt = nowTs
        metric = m
    }

    private static func trimIfNeeded<K: Hashable>(_ dict: inout [K: SmartMetric], limit: Int) {
        guard dict.count > limit else { return }
        let keep = dict.sorted { $0.value.updatedAt > $1.value.updatedAt }.prefix(limit * 3 / 4)
        dict = Dictionary(uniqueKeysWithValues: keep.map { ($0.key, $0.value) })
    }
}

/// 解析与评估 Smart 策略组的 `policy-priority`（如 `"HK:0.8;JP:0.9;US:1.3"`）。
///
/// 语义对齐 vernesong/mihomo：`< 1` 提高优先级（降低评分），`> 1` 降低优先级（提高评分）。
struct SmartPriority: Sendable {
    private struct Rule: @unchecked Sendable {
        let regex: NSRegularExpression
        let factor: Double
    }

    private let rules: [Rule]

    var isEmpty: Bool { rules.isEmpty }

    init(_ raw: String) {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            self.rules = []
            return
        }
        var compiled: [Rule] = []
        for entry in trimmed.split(separator: ";") {
            let item = entry.trimmingCharacters(in: .whitespaces)
            guard let colon = item.lastIndex(of: ":") else { continue }
            let pattern = String(item[..<colon]).trimmingCharacters(in: .whitespaces)
            let factorText = String(item[item.index(after: colon)...]).trimmingCharacters(in: .whitespaces)
            guard !pattern.isEmpty,
                  let factor = Double(factorText),
                  factor.isFinite, factor > 0,
                  let regex = try? NSRegularExpression(pattern: pattern, options: [.caseInsensitive]) else {
                continue
            }
            compiled.append(Rule(regex: regex, factor: min(max(factor, 0.1), 10.0)))
        }
        self.rules = compiled
    }

    /// 返回首个命中的系数；无命中返回 1.0。
    func multiplier(for nodeName: String) -> Double {
        guard !rules.isEmpty else { return 1.0 }
        let range = NSRange(nodeName.startIndex..<nodeName.endIndex, in: nodeName)
        for rule in rules {
            if rule.regex.firstMatch(in: nodeName, options: [], range: range) != nil {
                return rule.factor
            }
        }
        return 1.0
    }
}

/// Smart 策略组的打分与防抖。
///
/// 参考 vernesong/mihomo Smart Core 的分层思路，结合「主域名 → 目标 ASN → 全局节点」
/// 三级真实流量 EWMA、时间衰减、成功率惩罚、吞吐奖励与 `policy-priority` 加权，
/// 并用防抖避免延迟抖动导致来回切换。
enum SmartGroupRanking {
    /// 没有任何延迟样本时的默认值（秒）。比正常节点差，但保留参与排序的
    /// 资格，否则新节点/懒测速的节点永远没机会。
    static let untestedLatency: Double = 0.8
    /// 从未成功拨号过的节点额外惩罚（秒）。
    static let neverSucceededPenalty: Double = 0.15
    /// 距离上次成功超过这个时间，认为样本可能已经失效（秒）。
    static let staleSuccessInterval: TimeInterval = 300
    static let stalePenalty: Double = 0.1

    private static let twoLabelSuffixes: Set<String> = [
        "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn",
        "co.uk", "org.uk", "ac.uk",
        "co.jp", "ne.jp", "or.jp",
        "com.hk", "com.tw", "com.au", "com.sg", "co.kr",
    ]

    /// 将域名归一化为站点级键（eTLD+1），IP 字面量或非法输入返回 nil。
    static func siteKey(for rawHost: String?) -> String? {
        guard let rawHost else { return nil }
        var host = rawHost.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        while host.hasSuffix(".") { host.removeLast() }
        guard !host.isEmpty, !host.contains(":") else { return nil }
        // 跳过 IPv4 字面量
        if host.allSatisfy({ $0.isNumber || $0 == "." }) { return nil }
        let labels = host.split(separator: ".")
        guard labels.count >= 2 else { return host }
        let lastTwo = "\(labels[labels.count - 2]).\(labels[labels.count - 1])"
        if labels.count >= 3, twoLabelSuffixes.contains(lastTwo) {
            return "\(labels[labels.count - 3]).\(lastTwo)"
        }
        return lastTwo
    }

    /// 兼容旧版基础评分（越小越好）。`lastSuccess` 为 nil 表示从未成功。
    static func score(latency: Double?, lastSuccess: Date?, now: Date) -> Double {
        var score = latency ?? untestedLatency
        if let lastSuccess {
            if now.timeIntervalSince(lastSuccess) > staleSuccessInterval {
                score += stalePenalty
            }
        } else {
            score += neverSucceededPenalty
        }
        return score
    }

    /// 三级综合评分（越小越好）：主域名 > 目标 ASN > 节点全局 + 探针 RTT + 成功率 + 时间衰减 + 策略优先级。
    static func compositeScore(probeLatency: Double?,
                               lastSuccess: Date?,
                               nodeMetric: LatencyStore.SmartMetric?,
                               siteMetric: LatencyStore.SmartMetric?,
                               asnMetric: LatencyStore.SmartMetric?,
                               preferASN: Bool = false,
                               priorityFactor: Double = 1.0,
                               now: Date = Date()) -> Double {
        let nowTs = now.timeIntervalSince1970

        // 1. 选出最具体且新鲜的局部指标（主域名优先，其次 ASN；preferASN 开启时提升 ASN 权重）
        let primaryMetric: LatencyStore.SmartMetric?
        if preferASN, let asnM = asnMetric, asnM.samples > 0 {
            primaryMetric = asnM
        } else if let siteM = siteMetric, siteM.samples > 0 {
            primaryMetric = siteM
        } else if let asnM = asnMetric, asnM.samples > 0 {
            primaryMetric = asnM
        } else {
            primaryMetric = nodeMetric
        }

        // 2. 延迟基准：融合真实流 EWMA 与探针 RTT
        let realLatency = primaryMetric?.ewmaLatency ?? nodeMetric?.ewmaLatency
        var baseLatency: Double
        switch (realLatency, probeLatency) {
        case (let real?, let probe?):
            baseLatency = real * 0.50 + probe * 0.50
        case (let real?, nil):
            baseLatency = real
        case (nil, let probe?):
            baseLatency = probe
        case (nil, nil):
            baseLatency = untestedLatency
        }

        // 3. 成功率惩罚（成功率越低惩罚越大，最高 +0.60s）
        let sr = primaryMetric?.successRate ?? nodeMetric?.successRate ?? 1.0
        if sr < 0.99 {
            baseLatency += (1.0 - max(0, min(1, sr))) * 0.60
        }

        // 4. 吞吐稳定性奖励（最多减免 80ms）
        let bonus = primaryMetric?.throughputBonus ?? nodeMetric?.throughputBonus ?? 0
        baseLatency = max(0.005, baseLatency - bonus)

        // 5. 时间衰减与历史成功检查
        let latestActivity = max(lastSuccess?.timeIntervalSince1970 ?? 0,
                                 primaryMetric?.updatedAt ?? 0,
                                 nodeMetric?.updatedAt ?? 0)
        if latestActivity > 0 {
            let age = nowTs - latestActivity
            if age > staleSuccessInterval {
                // 随闲置时间温和衰减，封顶 +0.18s
                baseLatency += min(0.18, stalePenalty + (age - staleSuccessInterval) / 3600.0 * 0.02)
            }
        } else if probeLatency == nil {
            // 有新鲜探针样本即已证明连通，不再按"从未成功"罚分。此处不回写 lastSuccess：
            // 定时探活会持续刷新活跃时间，架空探索机制的闲置判定。
            baseLatency += neverSucceededPenalty
        }

        // 6. 应用 policy-priority 系数（<1 提高优先级，>1 降低优先级）
        return max(0.001, baseLatency * priorityFactor)
    }

    /// 防抖：新候选要比当前快 15%，且至少快 toleranceSec（默认 10ms），两个条件都满足才切换。
    static func shouldSwitch(current: Double, candidate: Double,
                             toleranceSec: Double = 0.01) -> Bool {
        let minDelta = max(0.01, toleranceSec)
        return candidate < current * 0.85 && candidate < current - minDelta
    }

    /// 权重骤降判定（对齐 vernesong/mihomo）：当前评分较上次选中时恶化超过 30%，
    /// 立即失效粘性缓存并允许直接切换。
    static func isSharpDegradation(previousScore: Double, currentScore: Double) -> Bool {
        previousScore > 0 && currentScore > previousScore * 1.30
    }

    /// 探索闲置阈值（30 分钟）：长时间未活跃的健康候选节点有机会被低频探索。
    static let explorationIdleInterval: TimeInterval = 1800

    /// 低比例探索（默认 5%）：从非当前选中且闲置超过 30 分钟的健康候选中选最久未活跃的一个。
    /// `roll` 仅用于单元测试确定性注入（0 表示命中探索）。
    static func pickExplorationCandidate(
        candidates: [(member: String, score: Double, lastActivity: TimeInterval)],
        excluding current: String,
        now: Date = Date(),
        roll: Int? = nil
    ) -> String? {
        let cutoff = now.timeIntervalSince1970 - explorationIdleInterval
        let idle = candidates.filter { $0.member != current && $0.lastActivity < cutoff }
        guard !idle.isEmpty else { return nil }
        let dice = roll ?? Int.random(in: 0..<20) // 1/20 = 5%
        guard dice == 0 else { return nil }
        return idle.min(by: { $0.lastActivity < $1.lastActivity })?.member
    }
}

extension LatencyStore {
    func recordGroupHit(_ group: String, now: Date = Date()) {
        guard !group.isEmpty else { return }
        lock.lock()
        groupHits[group] = now
        lock.unlock()
    }

    func lastGroupHitTimestamp(_ group: String) -> Date? {
        lock.lock()
        defer { lock.unlock() }
        return groupHits[group]
    }

    /// url-test 策略组选择：过滤 failing 节点，带 tolerance 容差防抖；全 failing 时退回最低 RTT。
    func selectURLTest(group: String, members: [String], toleranceMs: Int = 50,
                       maxFailedTimes: Int = 2) -> String? {
        guard !members.isEmpty else { return nil }
        let nowNs = DispatchTime.now().uptimeNanoseconds
        lock.lock()
        defer { lock.unlock() }

        func rttMs(_ m: String) -> Double? {
            guard let sample = samples[m] else { return nil }
            guard nowNs >= sample.atNs, (nowNs - sample.atNs) <= staleIntervalNsValue else { return nil }
            return sample.rtt * 1000.0
        }

        func failing(_ m: String) -> Bool {
            guard let f = failures[m] else { return false }
            guard f.consecutive >= max(1, maxFailedTimes) else { return false }
            return nowNs >= f.atNs && (nowNs - f.atNs) < f.cooldownNs
        }

        let healthy = members.filter { !failing($0) }
        let pool = healthy.isEmpty ? members : healthy
        let best = pool.compactMap { m -> (String, Double)? in
            guard let ms = rttMs(m) else { return nil }
            return (m, ms)
        }.min { $0.1 < $1.1 }

        if !healthy.isEmpty,
           let current = urlTestSelected[group],
           pool.contains(current),
           let currentMs = rttMs(current) {
            if let best, best.1 < currentMs - Double(max(0, toleranceMs)) {
                urlTestSelected[group] = best.0
                return best.0
            }
            return current
        }

        let chosen = best?.0 ?? pool.first
        if let chosen { urlTestSelected[group] = chosen }
        return chosen
    }
}

/// 分组健康检查调度器：按组级 `interval` 与 `lazy`（无命中跳过）调度，跨组按节点名去重。
final class GroupProbeScheduler: @unchecked Sendable {
    struct GroupSpec: Sendable {
        let name: String
        let type: String
        let members: [String]
        let interval: TimeInterval
        let lazy: Bool
    }

    private let lock = NSLock()
    private var lastProbeAt: [String: Date] = [:]

    func dueNodes(groups: [GroupSpec],
                  defaultInterval: TimeInterval = 300,
                  now: Date = Date(),
                  hitTimestamp: (String) -> Date?) -> [String] {
        var seen = Set<String>()
        var buckets: [[String]] = []
        lock.lock()
        defer { lock.unlock() }

        for g in groups {
            let t = g.type.lowercased()
            guard t == "url-test" || t == "fallback" || t == "smart" || t == "load-balance" else { continue }
            let interval = g.interval > 0 ? g.interval : defaultInterval
            let isDue: Bool
            if let last = lastProbeAt[g.name] {
                guard now.timeIntervalSince(last) >= interval else { continue }
                if g.lazy {
                    if let hit = hitTimestamp(g.name), now.timeIntervalSince(hit) <= interval {
                        isDue = true
                    } else {
                        isDue = false
                    }
                } else {
                    isDue = true
                }
            } else {
                // 冷启动首轮探测
                isDue = true
            }
            guard isDue else { continue }
            lastProbeAt[g.name] = now
            let members = g.members.filter { !$0.isEmpty }
            if !members.isEmpty {
                buckets.append(members)
            }
        }
        var result: [String] = []
        let maxLen = buckets.map(\.count).max() ?? 0
        for idx in 0..<maxLen {
            for bucket in buckets where idx < bucket.count {
                let m = bucket[idx]
                if seen.insert(m).inserted {
                    result.append(m)
                }
            }
        }
        return result
    }

    func reset() {
        lock.lock()
        lastProbeAt.removeAll()
        lock.unlock()
    }
}
