import Foundation

/// 一次性闩：保证 continuation 只被 resume 一次。
/// 供 `NWConnection` 的 @Sendable 回调（stateUpdateHandler / asyncAfter）共享，
/// 避免在并发上下文中捕获非 Sendable 的可变局部状态。
public final class ResumeOnce: @unchecked Sendable {
    private let lock = NSLock()
    private var done = false

    public init() {}

    public func run(_ body: () -> Void) {
        lock.lock()
        if done { lock.unlock(); return }
        done = true
        lock.unlock()
        // 锁外 resume，避免持锁回调到 continuation 的恢复逻辑
        body()
    }
}
