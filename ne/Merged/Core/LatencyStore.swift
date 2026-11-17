import Foundation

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

    private struct Sample {
        let rtt: Double
        let at: Date
    }

    private var samples: [String: Sample] = [:]
    /// 最近一次拨号失败的节点与时间。自动选择组要跳过这些成员，
    /// 否则冷启动选中一个挂掉的节点后，后续请求会一直撞同一个。
    private var failures: [String: Date] = [:]
    private let lock = NSLock()

    /// 失败标记的有效期：网络恢复后应尽快让节点重新参与选择。
    static let failureInterval: TimeInterval = 45

    /// 样本超过这个时间就不再可信（网络状况会变）
    static let staleInterval: TimeInterval = 120

    private init() {}

    /// 取某引擎的延迟。过期或未测过返回 nil。
    func latency(for engine: String) -> Double? {
        lock.lock(); defer { lock.unlock() }
        guard let s = samples[engine] else { return nil }
        if Date().timeIntervalSince(s.at) > Self.staleInterval { return nil }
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
        lock.lock(); defer { lock.unlock() }
        samples[engine] = Sample(rtt: rtt, at: Date())
        failures.removeValue(forKey: engine)
    }

    /// 拨号失败时记一笔，供自动选择组跳过。
    func recordFailure(_ engine: String) {
        guard !engine.isEmpty else { return }
        lock.lock(); defer { lock.unlock() }
        failures[engine] = Date()
    }

    /// 拨号成功时清掉失败标记（真实流量通了，比测速更有说服力）。
    func recordSuccess(_ engine: String) {
        guard !engine.isEmpty else { return }
        lock.lock(); defer { lock.unlock() }
        failures.removeValue(forKey: engine)
    }

    /// 当前所有未过期样本的快照（策略名 → 秒）。
    func snapshot() -> [String: Double] {
        lock.lock(); defer { lock.unlock() }
        let now = Date()
        var out: [String: Double] = [:]
        for (k, v) in samples where now.timeIntervalSince(v.at) <= Self.staleInterval {
            out[k] = v.rtt
        }
        return out
    }

    /// 该节点是否在失败冷却期内。
    func isFailing(_ engine: String) -> Bool {
        lock.lock(); defer { lock.unlock() }
        guard let at = failures[engine] else { return false }
        return Date().timeIntervalSince(at) < Self.failureInterval
    }

    /// 引擎被移除时清掉它的样本
    func forget(engine: String) {
        lock.lock(); defer { lock.unlock() }
        samples.removeValue(forKey: engine)
        failures.removeValue(forKey: engine)
    }
}
