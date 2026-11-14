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
    private let lock = NSLock()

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

    /// 引擎上报一次延迟测量结果。失败时传 nil，会清除旧样本——
    /// 与「保留旧值」相比，这里选择清掉：引擎主动报告失败说明当前
    /// 确实不通，不该继续用过期数字误导选择。
    func report(engine: String, rtt: Double?) {
        lock.lock(); defer { lock.unlock() }
        if let rtt {
            samples[engine] = Sample(rtt: rtt, at: Date())
        } else {
            samples.removeValue(forKey: engine)
        }
    }

    /// 引擎被移除时清掉它的样本
    func forget(engine: String) {
        lock.lock(); defer { lock.unlock() }
        samples.removeValue(forKey: engine)
    }
}
