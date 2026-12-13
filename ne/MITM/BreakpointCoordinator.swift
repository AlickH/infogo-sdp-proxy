import Foundation

/// 断点挂起项的头字段（双向通道共用）。
struct BreakpointHeader: Codable, Equatable, Sendable {
    var name: String
    var value: String
}

/// 一条挂起中的断点（NE → App 列表）。
struct BreakpointPendingInfo: Codable, Equatable, Sendable, Identifiable {
    var id: String
    /// request / response
    var kind: String
    var ruleID: String
    var url: String
    var method: String
    var status: Int?
    var headers: [BreakpointHeader]
    /// 完整正文的 base64；不可编辑（降级）时为 nil。
    var bodyBase64: String?
    var headersOnly: Bool
    var startedAt: Double
}

/// App 回传的编辑决策。
struct BreakpointDecisionPayload: Codable, Equatable, Sendable {
    var id: String
    /// pass / abort
    var action: String
    var method: String?
    var url: String?
    var status: Int?
    var headers: [BreakpointHeader]?
    var bodyBase64: String?
}

/// 挂起释放原因：引擎据此记 notes。
enum BreakpointRelease: String, Sendable {
    case decided
    case timeout
    case heartbeat
    case released
    case overLimit
}

/// 交互式断点协调器（NE 进程单例）。
///
/// 引擎在转发前调用 `suspend` 挂起当前事务协程，App 轮询 `pendingList`
/// （每次轮询兼作心跳）后回传决策，或协调器在超时 / 心跳过期 / 隧道停止 /
/// 并发超限时自动以「原样放行」释放。等待期间不占用任何上游/客户端字节。
final class BreakpointCoordinator: @unchecked Sendable {
    static let shared = BreakpointCoordinator()

    /// 同时挂起上限：保护 NE 内存（每条挂起都可能持有至多 4 MiB 正文）。
    static let maxConcurrent = 16
    /// App 心跳过期阈值：轮询端点每次访问都刷新，超过此间隔视为 App 已退出。
    static let heartbeatTimeoutSeconds: TimeInterval = 10

    private final class PendingEntry: @unchecked Sendable {
        let info: BreakpointPendingInfo
        var continuation: CheckedContinuation<(BreakpointRelease, BreakpointDecisionPayload?), Never>?
        var resumed = false
        init(info: BreakpointPendingInfo) { self.info = info }
    }

    private let lock = NSLock()
    private var pending: [String: PendingEntry] = [:]
    private var order: [String] = []
    private var lastHeartbeatAt: Date = .distantPast

    private init() {}

    var pendingCount: Int {
        lock.lock(); defer { lock.unlock() }
        return pending.count
    }

    /// App 每次拉取列表都调用：刷新心跳并返回当前挂起项（按命中顺序）。
    func pendingList() -> [BreakpointPendingInfo] {
        lock.lock(); defer { lock.unlock() }
        lastHeartbeatAt = Date()
        return order.compactMap { pending[$0]?.info }
    }

    func heartbeatAgeSeconds() -> TimeInterval {
        lock.lock(); defer { lock.unlock() }
        return Date().timeIntervalSince(lastHeartbeatAt)
    }

    /// 挂起当前协程直至决策或自动释放。
    func suspend(info: BreakpointPendingInfo,
                 timeoutSeconds: Int) async -> (BreakpointRelease, BreakpointDecisionPayload?) {
        let entry = PendingEntry(info: info)
        let registered = lock.withLock { () -> Bool in
            guard pending.count < Self.maxConcurrent else { return false }
            pending[info.id] = entry
            order.append(info.id)
            return true
        }
        guard registered else { return (.overLimit, nil) }

        let result = await withCheckedContinuation {
            (continuation: CheckedContinuation<(BreakpointRelease, BreakpointDecisionPayload?), Never>) in
            lock.lock()
            if entry.resumed || pending[info.id] !== entry {
                lock.unlock()
                continuation.resume(returning: (.released, nil))
                return
            }
            entry.continuation = continuation
            lock.unlock()
            Task { [weak self] in
                try? await Task.sleep(nanoseconds: UInt64(max(1, timeoutSeconds)) * 1_000_000_000)
                self?.release(id: info.id, reason: .timeout, decision: nil)
            }
            Task { [weak self] in
                while true {
                    try? await Task.sleep(nanoseconds: 1_000_000_000)
                    guard let self else { return }
                    let alive: Bool = {
                        self.lock.lock(); defer { self.lock.unlock() }
                        return self.pending[info.id] === entry
                    }()
                    guard alive else { return }
                    let age = self.heartbeatAgeSeconds()
                    // App 从未轮询过（lastHeartbeatAt 为远古）同样视为无心跳：
                    // 给一个轮询周期宽限（挂起后 10s 内首次轮询即建立心跳）。
                    let elapsed = Date().timeIntervalSince1970 - info.startedAt
                    if age > Self.heartbeatTimeoutSeconds, elapsed > Self.heartbeatTimeoutSeconds {
                        self.release(id: info.id, reason: .heartbeat, decision: nil)
                        return
                    }
                }
            }
        }
        lock.withLock {
            if pending[info.id] === entry {
                pending.removeValue(forKey: info.id)
                order.removeAll { $0 == info.id }
            }
        }
        return result
    }

    /// App 回传决策。命中挂起项返回 true。
    @discardableResult
    func resolve(_ decision: BreakpointDecisionPayload) -> Bool {
        release(id: decision.id, reason: .decided, decision: decision)
    }

    /// 隧道停止时释放全部挂起（原样放行）。
    func releaseAll() {
        lock.lock()
        let ids = order
        lock.unlock()
        for id in ids {
            release(id: id, reason: .released, decision: nil)
        }
    }

    private func release(id: String, reason: BreakpointRelease,
                         decision: BreakpointDecisionPayload?) -> Bool {
        lock.lock()
        guard let entry = pending[id], !entry.resumed, let continuation = entry.continuation else {
            lock.unlock()
            return false
        }
        entry.resumed = true
        entry.continuation = nil
        pending.removeValue(forKey: id)
        order.removeAll { $0 == id }
        lock.unlock()
        continuation.resume(returning: (reason, decision))
        return true
    }
}
