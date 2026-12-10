import Foundation

/// 拥塞控制算法选择。配置字符串与 Hysteria2 一致：`cc=newreno` / `cc=brutal`。
enum QUICCongestionControlKind: String {
    case newReno = "newreno"
    case brutal = "brutal"
    /// RFC 9438 CUBIC。比 NewReno 在高 BDP 链路上更激进，丢包反应更温和。
    case cubic = "cubic"
    /// BBRv1：按投递速率与最小 RTT 建模 BDP，pacing 发送。
    case bbr = "bbr"
}

/// QUIC 拥塞控制接口。
///
/// 连接层只负责统计在途字节并调用这些事件；窗口大小、丢包反应与 pacing
/// 全部由实现决定，这样 NewReno 与 Brutal 可以互换而不改发送路径。
protocol QUICCongestionControl: AnyObject {
    var name: String { get }
    var congestionWindow: Int { get }
    /// 固定 pacing 速率（字节/秒）；0 表示不做 pacing。
    var pacingRate: Double { get }
    /// ackRate 补偿系数（Brutal）；1 表示无补偿。
    var ackRate: Double { get }

    /// 下一次允许发送的绝对时间（uptime 秒）；0 或 <= now 表示立即可发。
    func nextSendTime(now: Double) -> Double
    func onPacketSent(bytes: Int, now: Double)
    func onPacketsAcked(ackedBytes: Int, packets: Int, now: Double)
    /// delivery-rate 样本（BBR 用）：一次 ACK 批次里按被确认包的在途快照
    /// 算出的最大投递速率（字节/秒）。默认不响应（批量 ACK 计数已够的
    /// 丢包型算法）；BBR 以它替代「50ms 窗口 ACK 计数」的近似采样。
    func onDeliveryRateSample(rate: Double, now: Double)
    /// 一次丢包检测批次结束时调用（可能包含多个包）。
    func onPacketsLost(bytes: Int, packets: Int, now: Double)
    func onRTTUpdate(smoothedRTT: Double)
    /// PTO 到期。NewReno 会减窗，Brutal 保持固定速率。
    func onPTO(now: Double)
    /// RFC 9002 §7.6 持续拥塞：调用方确认持续拥塞区间成立后调用。
    /// 丢包型算法应把窗口压到最小窗口（2×MSS）；Brutal/BBR 不响应。
    func onPersistentCongestion(now: Double)
}

extension QUICCongestionControl {
    func onDeliveryRateSample(rate: Double, now: Double) {}
}

/// quic-go `internal/congestion` 的 pacer 令牌桶模型（pacer.go）：
/// 预算按 pacing 速率随时间补充并封顶在 maxBurst，发送时扣减；
/// maxBurst = max(4ms×rate, 10×MSS)，与本文件 Brutal/BBR 的既有口径一致
/// （quic-go 原式为 max(rate×(1ms+TimerGranularity), 10×MSS)）。
/// 速率由各算法按 cwnd/smoothedRTT 推导：慢启动 ×2、拥塞避免 ×5/4。
struct QUICWindowPacer {
    private var budget = 0.0
    private var lastBudgetTime = -1.0

    mutating func nextSendTime(now: Double, rate: Double, mss: Int) -> Double {
        guard rate > 0 else { return 0 }
        let maxBurst = max(4 * 0.001 * rate, Double(10 * mss))
        if lastBudgetTime < 0 {
            // 未发送前预算视为满額（quic-go pacer 在 lastSentTime 为零时
            // 返回 maxBurstSize），避免首窗被无谓地延迟一个 pacing 间隔。
            lastBudgetTime = now
            budget = maxBurst
        }
        let elapsed = max(0, now - lastBudgetTime)
        budget = min(budget + elapsed * rate, maxBurst)
        lastBudgetTime = now
        guard budget < Double(mss) else { return 0 }
        return now + (Double(mss) - budget) / rate
    }

    mutating func onSent(bytes: Int, now: Double) {
        if lastBudgetTime >= 0 { budget -= Double(bytes) }
    }
}

/// RFC 9002 的 NewReno。行为与阶段 1 相同：慢启动 + 拥塞避免，丢包减半。
final class QUICNewRenoCongestionControl: QUICCongestionControl {
    let name = "newreno"
    let ackRate: Double = 1

    private let maximumSegmentSize = 1200
    private let maximumWindow = 16 * 1024 * 1024
    private var window: Int
    private var slowStartThreshold = Int.max
    private var smoothedRTT = 0.1
    private var lastReduction = -Double.infinity
    private var pacer = QUICWindowPacer()

    /// quic-go renoSender.pacingRate()：带宽估计为 cwnd/smoothedRTT，
    /// 慢启动取 ×2（允许每 RTT 翻倍），拥塞避免取 ×5/4。
    var pacingRate: Double {
        guard smoothedRTT > 0 else { return 0 }
        let estimate = Double(window) / smoothedRTT
        return window < slowStartThreshold ? estimate * 2 : estimate * 5 / 4
    }

    /// - Parameter initialCongestionWindow: 初始拥塞窗口（字节）。0 表示用
    ///   RFC 9002 的默认初始窗口（10×MSS = 12000B），与之前的行为完全一致；
    ///   非 0 时按配置值起窗（不低于 2×MSS，RFC 9002 的最小窗口）。
    ///   不跟随 quic-go 的 32×MSS：32×1200B 首窗在 Wi-Fi/蜂窝上行更易突发
    ///   丢包，且慢启动 ×2 pacing 下约 1.7 个 RTT 即可达到该量级。
    init(initialCongestionWindow: Int = 0) {
        if initialCongestionWindow > 0 {
            window = max(initialCongestionWindow, 2 * 1200)
        } else {
            window = 12_000
        }
    }

    var congestionWindow: Int { window }

    func nextSendTime(now: Double) -> Double {
        pacer.nextSendTime(now: now, rate: pacingRate, mss: maximumSegmentSize)
    }

    func onPacketSent(bytes: Int, now: Double) {
        pacer.onSent(bytes: bytes, now: now)
    }

    func onPacketsAcked(ackedBytes: Int, packets: Int, now: Double) {
        guard ackedBytes > 0 else { return }
        if window < slowStartThreshold {
            window += ackedBytes
        } else {
            window += max(1, maximumSegmentSize * ackedBytes / window)
        }
        window = min(window, maximumWindow)
    }

    func onPacketsLost(bytes: Int, packets: Int, now: Double) {
        guard packets > 0 else { return }
        // 一次拥塞事件只减一次窗：同一 RTT 内的多个丢包不重复减半。
        guard now - lastReduction >= max(smoothedRTT, 0.001) else { return }
        reduceWindow(now: now)
    }

    func onRTTUpdate(smoothedRTT: Double) {
        guard smoothedRTT > 0 else { return }
        self.smoothedRTT = smoothedRTT
    }

    func onPTO(now: Double) {
        guard now - lastReduction >= max(smoothedRTT, 0.001) else { return }
        reduceWindow(now: now)
    }

    func onPersistentCongestion(now: Double) {
        // RFC 9002 §7.6：持续拥塞后窗口降到最小窗口（2×MSS）。
        lastReduction = now
        window = 2 * maximumSegmentSize
        slowStartThreshold = window
    }

    private func reduceWindow(now: Double) {
        lastReduction = now
        slowStartThreshold = max(window / 2, 2 * maximumSegmentSize)
        window = max(window / 2, 2 * maximumSegmentSize)
    }
}

/// Hysteria2 的 Brutal：按固定速率 pacing，窗口取 2×BDP。
///
/// 丢包不改变发送速率与窗口，只通过 5 秒 ackRate 补偿来估计链路真实
/// 投递能力：ackRate = ack / (ack + loss)，低于 0.8 时钳在 0.8，
/// 实际 pacing 速率 = txRate / ackRate。
final class QUICBrutalCongestionControl: QUICCongestionControl {
    let name = "brutal"

    private static let minimumAckRate = 0.8
    private static let minimumSampleCount = 50
    private static let slotCount = 5
    private static let minimumPacingDelay = 0.001
    private static let maximumBurstPackets = 10

    private var bytesPerSecond: Double
    private let maximumSegmentSize = 1200
    /// 配置的初始拥塞窗口（字节）；0 表示只用 BDP 推导。
    private let initialCongestionWindow: Int
    private var smoothedRTT = 0.1
    private var currentAckRate = 1.0

    private struct Slot {
        var timestamp: Int64 = .min
        var acknowledged = 0
        var lost = 0
    }
    private var slots = [Slot](repeating: Slot(), count: slotCount)
    private var burstBudget = Double(maximumBurstPackets * 1200)
    private var lastSentTime = 0.0
    private var hasSent = false

    /// - Parameter initialCongestionWindow: 初始拥塞窗口下限（字节）。0 表示
    ///   完全按 2×BDP 推导；Brutal 的窗口本来由速率与 RTT 决定，配置值只作为
    ///   起窗下限，之后仍按 BDP 变化（不改变 Brutal 的丢包/速率行为）。
    init(bytesPerSecond: Double, initialCongestionWindow: Int = 0) {
        self.bytesPerSecond = max(1, bytesPerSecond)
        self.initialCongestionWindow = max(0, initialCongestionWindow)
    }

    var pacingRate: Double { bytesPerSecond / currentAckRate }
    var ackRate: Double { currentAckRate }

    /// Hysteria v1 控制流协商后调整固定发送速率。只在连接队列上调用。
    func updateRate(bytesPerSecond: Double) {
        self.bytesPerSecond = max(1, bytesPerSecond)
    }

    var congestionWindow: Int {
        guard smoothedRTT > 0 else {
            return max(initialCongestionWindow, 10_240)
        }
        let window = bytesPerSecond * smoothedRTT * 2 / currentAckRate
        return max(max(initialCongestionWindow, maximumSegmentSize), Int(window))
    }

    func nextSendTime(now: Double) -> Double {
        let available = budget(now: now)
        if available >= Double(maximumSegmentSize) { return 0 }
        let missing = Double(maximumSegmentSize) - available
        let delay = max(Self.minimumPacingDelay, missing / pacingRate)
        return lastSentTime + delay
    }

    func onPacketSent(bytes: Int, now: Double) {
        let available = budget(now: now)
        burstBudget = max(0, available - Double(bytes))
        lastSentTime = now
        hasSent = true
    }

    func onPacketsAcked(ackedBytes: Int, packets: Int, now: Double) {
        record(acknowledged: packets, lost: 0, now: now)
    }

    func onPacketsLost(bytes: Int, packets: Int, now: Double) {
        record(acknowledged: 0, lost: packets, now: now)
    }

    func onRTTUpdate(smoothedRTT: Double) {
        guard smoothedRTT > 0 else { return }
        self.smoothedRTT = smoothedRTT
    }

    func onPTO(now: Double) {
        // 固定速率：PTO 不减窗、不降速。
    }

    func onPersistentCongestion(now: Double) {
        // Brutal 按固定速率 pacing、窗口由 2×BDP 推导，不响应持续拥塞。
    }

    // MARK: - Pacer（token bucket）

    private func maximumBurst() -> Double {
        max(4 * Self.minimumPacingDelay * pacingRate,
            Double(Self.maximumBurstPackets * maximumSegmentSize))
    }

    private func budget(now: Double) -> Double {
        guard hasSent else { return maximumBurst() }
        let elapsed = max(0, now - lastSentTime)
        return min(maximumBurst(), burstBudget + pacingRate * elapsed)
    }

    // MARK: - ackRate（5 个 1 秒槽位，至少 50 个包样本）

    private func record(acknowledged: Int, lost: Int, now: Double) {
        guard acknowledged + lost > 0 else { return }
        let second = Int64(now)
        let index = Int((second % Int64(Self.slotCount) + Int64(Self.slotCount))
            % Int64(Self.slotCount))
        if slots[index].timestamp == second {
            slots[index].acknowledged += acknowledged
            slots[index].lost += lost
        } else {
            slots[index] = Slot(timestamp: second, acknowledged: acknowledged,
                                lost: lost)
        }
        updateAckRate(second: second)
    }

    private func updateAckRate(second: Int64) {
        let oldest = second - Int64(Self.slotCount)
        var acknowledged = 0
        var lost = 0
        for slot in slots where slot.timestamp >= oldest {
            acknowledged += slot.acknowledged
            lost += slot.lost
        }
        guard acknowledged + lost >= Self.minimumSampleCount else {
            currentAckRate = 1
            return
        }
        let rate = Double(acknowledged) / Double(acknowledged + lost)
        currentAckRate = max(Self.minimumAckRate, rate)
    }
}


/// RFC 9438 的 CUBIC。
///
/// 慢启动阶段与 NewReno 相同（每个 ACK 窗口 +acked）；进入拥塞避免后按
/// 三次函数 `W(t) = C·MSS·(t-K)^3 + W_max` 增长，同时维护一条 Reno 友好
/// 的线性估计 `W_est`，取两者较大值——这样在低 BDP 链路上不会比 Reno 差。
///
/// 参数：C=0.4、beta=0.7（丢包后窗口乘 0.7，比 NewReno 的 0.5 温和）。
/// pacing 与 NewReno 同口径（QUICWindowPacer，速率 = cwnd/smoothedRTT，
/// 慢启动 ×2、拥塞避免 ×5/4）；quic-go 上游只有 RenoSender，此为按其
/// pacer 模型移植到 Cubic 的速率推导。
final class QUICCubicCongestionControl: QUICCongestionControl {
    let name = "cubic"
    let ackRate: Double = 1

    private let maximumSegmentSize = 1200
    private let maximumWindow = 16 * 1024 * 1024
    private static let beta = 0.7
    private static let c = 0.4

    private var window: Int
    private var slowStartThreshold = Int.max
    private var smoothedRTT = 0.1
    /// 上一次丢包前的窗口（字节），CUBIC 三次曲线的平台。
    private var windowMax: Double = 0
    /// 曲线从 windowMax 回落到当前窗口所需的时间（秒）。
    private var k: Double = 0
    private var epochStart: Double?
    /// Reno 友好估计（字节）。
    private var windowEstimate: Double = 0
    private var lastReduction = -Double.infinity
    private var pacer = QUICWindowPacer()

    var pacingRate: Double {
        guard smoothedRTT > 0 else { return 0 }
        let estimate = Double(window) / smoothedRTT
        return window < slowStartThreshold ? estimate * 2 : estimate * 5 / 4
    }

    init(initialCongestionWindow: Int = 0) {
        if initialCongestionWindow > 0 {
            window = max(initialCongestionWindow, 2 * 1200)
        } else {
            window = 12_000
        }
    }

    var congestionWindow: Int { window }

    func nextSendTime(now: Double) -> Double {
        pacer.nextSendTime(now: now, rate: pacingRate, mss: maximumSegmentSize)
    }

    func onPacketSent(bytes: Int, now: Double) {
        pacer.onSent(bytes: bytes, now: now)
    }

    func onPacketsAcked(ackedBytes: Int, packets: Int, now: Double) {
        guard ackedBytes > 0 else { return }
        // 慢启动：与 RFC 9002 NewReno 相同。
        guard window >= slowStartThreshold else {
            window = min(window + ackedBytes, maximumWindow)
            return
        }
        if epochStart == nil {
            epochStart = now
            windowMax = max(windowMax, Double(window))
            k = cubeRoot(max(0, (windowMax - Double(window))
                             / (Self.c * Double(maximumSegmentSize))))
            windowEstimate = Double(window)
        }
        let elapsed = now - (epochStart ?? now) + smoothedRTT
        let dt = elapsed - k
        let cubicTarget = Self.c * Double(maximumSegmentSize) * (dt * dt * dt) + windowMax

        // Reno 友好区：alpha = 3(1-beta)/(1+beta)，保证不劣于 Reno。
        let alpha = 3 * (1 - Self.beta) / (1 + Self.beta)
        windowEstimate += alpha * Double(maximumSegmentSize)
            * Double(ackedBytes) / Double(max(window, maximumSegmentSize))
        windowEstimate = min(max(windowEstimate, Double(window)),
                             Double(maximumWindow))

        let desired = max(cubicTarget, windowEstimate)
        let increment = max(1, Int((desired - Double(window))
                                   * Double(ackedBytes) / Double(max(window, maximumSegmentSize))))
        window = min(window + increment, maximumWindow)
    }

    func onPacketsLost(bytes: Int, packets: Int, now: Double) {
        guard packets > 0 else { return }
        // 一个 RTT 内只减一次窗，避免同一拥塞事件重复惩罚。
        guard now - lastReduction >= max(smoothedRTT, 0.001) else { return }
        reduceWindow(now: now)
    }

    func onRTTUpdate(smoothedRTT: Double) {
        guard smoothedRTT > 0 else { return }
        self.smoothedRTT = smoothedRTT
    }

    func onPTO(now: Double) {
        guard now - lastReduction >= max(smoothedRTT, 0.001) else { return }
        reduceWindow(now: now)
    }

    func onPersistentCongestion(now: Double) {
        // RFC 9002 §7.6：持续拥塞后窗口降到最小窗口（2×MSS），三次曲线重置。
        lastReduction = now
        window = 2 * maximumSegmentSize
        slowStartThreshold = window
        windowMax = Double(window)
        windowEstimate = Double(window)
        epochStart = now
        k = 0
    }

    private func reduceWindow(now: Double) {
        lastReduction = now
        if Double(window) < windowMax {
            windowMax = Double(window) * (1 + Self.beta) / 2
        } else {
            windowMax = Double(window)
        }
        window = max(Int(Double(window) * Self.beta), 2 * maximumSegmentSize)
        slowStartThreshold = window
        windowEstimate = Double(window)
        epochStart = now
        k = cubeRoot(max(0, (windowMax - Double(window))
                         / (Self.c * Double(maximumSegmentSize))))
    }

    private func cubeRoot(_ value: Double) -> Double {
        value <= 0 ? 0 : pow(value, 1.0 / 3.0)
    }
}

/// BBRv1（draft-cardwell-iccrg-bbr-congestion-control）的 Swift 实现。
///
/// 与 NewReno/CUBIC 的区别：不看丢包，靠**投递速率**与**最小 RTT** 建模
/// 带宽时延积（BDP），用 pacing 控制发送节奏。状态机：
/// Startup（2.885 增益）→ Drain（排空排队）→ ProbeBW（1.25/0.75/1… 轮转）
/// → 每 10s 一次 ProbeRTT（200ms 低窗测真实 RTT）。
///
/// 已知边界：没有 ECN、没有 BBRv2 的 loss/ECN 响应。丢包时不减窗——
/// 这是 BBR 的设计，不是遗漏。
///
/// 投递速率采样（对照 BBR draft / Linux tcp_rate 的等价式）：连接层给
/// 每个在途包记下发送时的投递快照（deliveredAtSend + sentTime +
/// deliveredTimeAtSend），ACK 到达时按
///   rate = (deliveredNow - deliveredAtSend)
///        / max(now - deliveredTimeAtSend, now - sentTime)
/// 算样本（一次 ACK 批次取被确认包样本的最大值喂进来）。样本以 500ms
/// 桶聚合进 10s 窗口后取 max，与本类 minRTT 桶窗同一形态—— max 滤波
/// 只在乎窗口最大值，桶内取 max 不丢信息（边缘桶多保留≤500ms）。
/// 丢包/虚假丢失的包记录随标记删除、永不进入样本，delivered 计数只在
/// ACK 时推进，因此快照不会双重计数。
final class QUICBBRCongestionControl: QUICCongestionControl {
    let name = "bbr"
    let ackRate: Double = 1

    private let mss = 1200
    private let maxWindow = 16 * 1024 * 1024
    private let highGain = 2.885
    private let drainGain = 1.0 / 2.885
    private let cwndGain = 2.0
    private static let probeBWGains: [Double] = [1.25, 0.75, 1, 1, 1, 1, 1, 1]
    private static let window10s = 10.0
    private static let probeRTTInterval = 10.0
    private static let probeRTTDuration = 0.2

    private enum State: String {
        case startup, drain, probeBW, probeRTT
    }

    private var window: Int
    private(set) var pacingRate: Double = 0

    private var state: State = .startup
    private var pacingGain = 2.885
    private var currentCwndGain = 2.0
    private var maxBandwidth: Double = 0
    /// 500ms 桶聚合的 delivery-rate 样本（桶内取 max），10s 窗口外淘汰。
    private var bandwidthSamples: [(time: Double, value: Double)] = []
    private var minRTT: Double = .infinity
    private var minRTTSamples: [(time: Double, value: Double)] = []
    private var delivered: Int = 0
    private var inflight: Int = 0
    private var roundTarget: Int = 0
    private var bandwidthAtRoundStart: Double = 0
    private var roundsWithoutGrowth = 0
    private var probeBWIndex = 0
    private var lastPhaseTime: Double = 0
    private var probeRTTUntil: Double = 0
    private var lastProbeRTT: Double = -1
    private var pacingBudget: Double = 0
    private var lastBudgetTime: Double = -1
    private var nowRef: Double = 0

    init(initialCongestionWindow: Int = 0) {
        window = initialCongestionWindow > 0
            ? max(initialCongestionWindow, 4 * 1200) : 10 * 1200
        roundTarget = window
    }

    /// 自检/诊断用；生产路径不读。
    var debugState: String { state.rawValue }
    var debugPacingGain: Double { pacingGain }
    var debugMaxBandwidth: Double { maxBandwidth }
    var debugMinRTT: Double { minRTT }

    var congestionWindow: Int { window }

    func nextSendTime(now: Double) -> Double {
        guard pacingRate > 0 else { return 0 }
        if lastBudgetTime < 0 { lastBudgetTime = now }
        let elapsed = max(0, now - lastBudgetTime)
        let maxBurst = max(4 * 0.001 * pacingRate, Double(10 * mss))
        pacingBudget = min(pacingBudget + elapsed * pacingRate, maxBurst)
        lastBudgetTime = now
        guard pacingBudget < Double(mss) else { return 0 }
        return now + (Double(mss) - pacingBudget) / pacingRate
    }

    func onPacketSent(bytes: Int, now: Double) {
        nowRef = now
        inflight += bytes
        if lastBudgetTime >= 0 { pacingBudget -= Double(bytes) }
    }

    func onDeliveryRateSample(rate: Double, now: Double) {
        guard rate > 0, rate.isFinite else { return }
        nowRef = now
        // 按 500ms 桶聚合（10s 最多 20 个桶），桶内保留最大值；窗口内
        // 过期桶整桶淘汰，maxBandwidth 是窗口桶最大值——与原 50ms 采样
        // 的「10s 窗口 max」滤波形态一致，只是样本来源换成了真实的
        // per-packet 投递快照而非 ACK 计数近似。
        let bucketTime = floor(now * 2.0) / 2.0
        if let lastIdx = bandwidthSamples.indices.last,
           bandwidthSamples[lastIdx].time == bucketTime {
            if rate > bandwidthSamples[lastIdx].value {
                bandwidthSamples[lastIdx].value = rate
            }
        } else {
            bandwidthSamples.append((bucketTime, rate))
            let cutoff = bucketTime - Self.window10s
            if let firstValid = bandwidthSamples.firstIndex(where: { $0.time >= cutoff }),
               firstValid > 0 {
                bandwidthSamples.removeFirst(firstValid)
            }
        }
        var best = 0.0
        for s in bandwidthSamples where s.value > best { best = s.value }
        maxBandwidth = best
    }

    func onPacketsAcked(ackedBytes: Int, packets: Int, now: Double) {
        guard ackedBytes > 0 else { return }
        nowRef = now
        delivered += ackedBytes
        inflight = max(0, inflight - ackedBytes)

        if delivered >= roundTarget {
            roundTarget = delivered + max(window, 4 * mss)
            onRoundStart(now)
        }
        maybeProbeRTT(now)
        updateModel(now)
    }

    func onPacketsLost(bytes: Int, packets: Int, now: Double) {
        // BBRv1 不用丢包定义拥塞，但必须从 inflight 扣减丢失字节，否则可能永久卡在 Drain。
        nowRef = now
        inflight = max(0, inflight - bytes)
        _ = packets
    }

    func onRTTUpdate(smoothedRTT: Double) {
        guard smoothedRTT > 0, smoothedRTT.isFinite else { return }
        if nowRef > 0 {
            // 按 500ms 桶聚合（10s 最多 20 个桶），避免每包 ACK 触发 O(N) 扫描。
            let bucketTime = floor(nowRef * 2.0) / 2.0
            if let lastIdx = minRTTSamples.indices.last,
               minRTTSamples[lastIdx].time == bucketTime {
                if smoothedRTT < minRTTSamples[lastIdx].value {
                    minRTTSamples[lastIdx].value = smoothedRTT
                    if smoothedRTT < minRTT { minRTT = smoothedRTT }
                }
                return
            }
            minRTTSamples.append((bucketTime, smoothedRTT))
            let cutoff = bucketTime - Self.window10s
            if let firstValid = minRTTSamples.firstIndex(where: { $0.time >= cutoff }),
               firstValid > 0 {
                minRTTSamples.removeFirst(firstValid)
            }
            var best = smoothedRTT
            for s in minRTTSamples where s.value < best { best = s.value }
            minRTT = best
        } else {
            minRTT = min(minRTT, smoothedRTT)
        }
    }

    func onPTO(now: Double) {
        // BBR 保持 pacing/window；PTO 由连接层重传。
        _ = now
    }

    func onPersistentCongestion(now: Double) {
        // BBRv1 不以丢包信号调整窗口（模型驱动），持续拥塞不改变其状态机。
    }

    private func bdp() -> Int {
        guard maxBandwidth > 0, minRTT.isFinite, minRTT > 0 else { return 4 * mss }
        return max(Int(maxBandwidth * minRTT), 4 * mss)
    }

    private func onRoundStart(_ now: Double) {
        switch state {
        case .startup:
            if bandwidthAtRoundStart == 0 {
                bandwidthAtRoundStart = maxBandwidth
                return
            }
            if maxBandwidth > bandwidthAtRoundStart * 1.25 {
                bandwidthAtRoundStart = maxBandwidth
                roundsWithoutGrowth = 0
            } else {
                roundsWithoutGrowth += 1
            }
            if roundsWithoutGrowth >= 3 {
                state = .drain
                pacingGain = drainGain
                currentCwndGain = highGain
            }
        case .drain:
            if inflight <= bdp() {
                state = .probeBW
                probeBWIndex = 0
                lastPhaseTime = now
                pacingGain = Self.probeBWGains[0]
                currentCwndGain = cwndGain
            }
        case .probeBW:
            advanceProbeBW(now)
        case .probeRTT:
            break
        }
    }

    private func advanceProbeBW(_ now: Double) {
        probeBWIndex = (probeBWIndex + 1) % Self.probeBWGains.count
        lastPhaseTime = now
        pacingGain = Self.probeBWGains[probeBWIndex]
        currentCwndGain = cwndGain
    }

    private func maybeProbeRTT(_ now: Double) {
        if state != .probeRTT {
            if lastProbeRTT < 0 {
                lastProbeRTT = now
                return
            }
            if now - lastProbeRTT >= Self.probeRTTInterval, minRTT.isFinite {
                state = .probeRTT
                probeRTTUntil = now + Self.probeRTTDuration
                lastProbeRTT = now
                window = 4 * mss
                pacingGain = 1
            }
            return
        }
        if now >= probeRTTUntil {
            state = .probeBW
            probeBWIndex = 0
            lastPhaseTime = now
            pacingGain = Self.probeBWGains[0]
            currentCwndGain = cwndGain
        }
    }

    private func updateModel(_ now: Double) {
        if state == .probeBW, now - lastPhaseTime >= max(minRTT, 0.02) {
            advanceProbeBW(now)
        }
        if state == .drain, inflight <= bdp() {
            state = .probeBW
            probeBWIndex = 0
            lastPhaseTime = now
            pacingGain = Self.probeBWGains[0]
            currentCwndGain = cwndGain
        }
        let target = min(max(Int(Double(bdp()) * currentCwndGain), 4 * mss), maxWindow)
        switch state {
        case .startup:
            window = min(max(window, target), maxWindow)
        case .drain:
            window = min(max(4 * mss, min(target, window)), maxWindow)
        case .probeBW:
            window = min(max(4 * mss, target), maxWindow)
        case .probeRTT:
            // ProbeRTT 期间窗口固定压到 4×MSS，用来量到真实最小 RTT。
            window = 4 * mss
        }
        // 纯下载等 application-limited 场景下，极小的控制包 ACK 样本不应把
        // pacingRate 拉低到近乎 0（否则会阻塞后续流控帧与发包）。
        let rtt = (minRTT.isFinite && minRTT > 0) ? minRTT : 0.1
        let floorRate = Double(4 * mss) / rtt
        pacingRate = max(maxBandwidth * pacingGain, floorRate)
        _ = now
    }
}
