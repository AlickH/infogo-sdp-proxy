import Foundation

/// 拥塞控制算法选择。配置字符串与 Hysteria2 一致：`cc=newreno` / `cc=brutal`。
enum QUICCongestionControlKind: String {
    case newReno = "newreno"
    case brutal = "brutal"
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
    /// 一次丢包检测批次结束时调用（可能包含多个包）。
    func onPacketsLost(bytes: Int, packets: Int, now: Double)
    func onRTTUpdate(smoothedRTT: Double)
    /// PTO 到期。NewReno 会减窗，Brutal 保持固定速率。
    func onPTO(now: Double)
}

/// RFC 9002 的 NewReno。行为与阶段 1 相同：慢启动 + 拥塞避免，丢包减半。
final class QUICNewRenoCongestionControl: QUICCongestionControl {
    let name = "newreno"
    let pacingRate: Double = 0
    let ackRate: Double = 1

    private let maximumSegmentSize = 1200
    private let maximumWindow = 16 * 1024 * 1024
    private var window: Int
    private var slowStartThreshold = Int.max
    private var smoothedRTT = 0.1
    private var lastReduction = -Double.infinity

    /// - Parameter initialCongestionWindow: 初始拥塞窗口（字节）。0 表示用
    ///   RFC 9002 的默认初始窗口（10×MSS = 12000B），与之前的行为完全一致；
    ///   非 0 时按配置值起窗（不低于 2×MSS，RFC 9002 的最小窗口）。
    init(initialCongestionWindow: Int = 0) {
        if initialCongestionWindow > 0 {
            window = max(initialCongestionWindow, 2 * 1200)
        } else {
            window = 12_000
        }
    }

    var congestionWindow: Int { window }

    func nextSendTime(now: Double) -> Double { 0 }

    func onPacketSent(bytes: Int, now: Double) {}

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
