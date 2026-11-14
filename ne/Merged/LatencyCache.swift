import Foundation

/// 各引擎最近一次主动探测得到的延迟。
///
/// 探测有成本（要触发握手、等几百毫秒），所以不能让规则求值路径直接调它。
/// 由诊断定时器周期性探测，结果放这里；规则求值时只读缓存。
final class LatencyCache: @unchecked Sendable {
    static let shared = LatencyCache()

    private var rtt: [String: Double] = [:]
    private var probing: Set<String> = []
    private let lock = NSLock()

    private init() {}

    func latency(for engine: String) -> Double? {
        lock.lock(); defer { lock.unlock() }
        return rtt[engine]
    }

    /// 标记开始探测；返回 false 表示已在探测中，跳过这次。
    func beginProbe(_ engine: String) -> Bool {
        lock.lock(); defer { lock.unlock() }
        if probing.contains(engine) { return false }
        probing.insert(engine)
        return true
    }

    func finishProbe(_ engine: String, rtt value: Double?) {
        lock.lock(); defer { lock.unlock() }
        probing.remove(engine)
        // 探测失败保留上一次的成功值：一次失败不代表节点变慢，
        // 频繁清零会让 url-test 来回跳。
        if let value { rtt[engine] = value }
    }
}
