import Foundation

/// `RefresherScheduler` 的纯逻辑自检（不需要 NE / 签名 / 网络）。
///
/// 覆盖调度器统一接管后必须成立的行为：
/// - 多个任务按各自的间隔/首次延迟独立触发，互不干扰；
/// - 阻塞型任务（模拟 GeoIP 下载最长 ~130s）不推迟其它任务；
/// - 重复 `start()` 不会产生双份 timer；
/// - `stop()` 真的取消 timer，之后不再触发；再 `start()` 能恢复；
/// - 任务抛错不影响其它任务，且错误必须出现在日志里；
/// - 释放调度器会走统一停止路径取消 timer，不残留泄漏。
///
/// 用短间隔（几十毫秒）+ 宽松的上下界断言，避免依赖系统负载。
/// 退出码 0 = 全过。

// MARK: - 线程安全的记录器

/// timer 事件在全局队列上执行，观测数据必须自己加锁。
final class Recorder: @unchecked Sendable {
    struct LogLine {
        let tag: String
        let message: String
    }

    private let lock = NSLock()
    private var lines: [LogLine] = []
    private var fires: [String: Int] = [:]
    private var firstFire: [String: Date] = [:]
    private var blocking = false

    func log(_ tag: String, _ message: String) {
        lock.lock(); defer { lock.unlock() }
        lines.append(LogLine(tag: tag, message: message))
    }

    func noteFire(_ name: String) {
        lock.lock(); defer { lock.unlock() }
        fires[name, default: 0] += 1
        if firstFire[name] == nil { firstFire[name] = Date() }
    }

    /// 标记「阻塞型任务已经开始执行」，用来判断互不干扰的观测窗口是否成立。
    func noteBlockingBegan() {
        lock.lock(); defer { lock.unlock() }
        blocking = true
    }

    var isBlocking: Bool {
        lock.lock(); defer { lock.unlock() }
        return blocking
    }

    func fireCount(_ name: String) -> Int {
        lock.lock(); defer { lock.unlock() }
        return fires[name] ?? 0
    }

    /// 第一次触发距 `origin` 的秒数；没触发过返回 nil。
    func firstFireDelay(_ name: String, since origin: Date) -> TimeInterval? {
        lock.lock(); defer { lock.unlock() }
        return firstFire[name]?.timeIntervalSince(origin)
    }

    func logCount(tag: String, containing text: String) -> Int {
        lock.lock(); defer { lock.unlock() }
        return lines.filter { $0.tag == tag && $0.message.contains(text) }.count
    }

    func matchedLogs(tag: String, containing text: String) -> [String] {
        lock.lock(); defer { lock.unlock() }
        return lines.filter { $0.tag == tag && $0.message.contains(text) }.map(\.message)
    }
}

// MARK: - 自检

final class RefresherSchedulerSelfTest {
    private var passed = 0
    private var failed = 0

    private func check(_ name: String, _ ok: Bool,
                       _ detail: @autoclosure () -> String = "") {
        if ok {
            passed += 1
            print("  PASS  \(name)")
        } else {
            failed += 1
            let extra = detail()
            print("  FAIL  \(name)\(extra.isEmpty ? "" : "：\(extra)")")
        }
    }

    func run() {
        print("== RefresherScheduler 自检 ==")
        testPeriodicTasks()
        testBlockingTaskDoesNotDelayOthers()
        testDuplicateStart()
        testStopAndRestart()
        testThrowingTask()
        testReleaseCancelsTimers()
        print("通过 \(passed) 项，失败 \(failed) 项")
        exit(failed == 0 ? 0 : 1)
    }

    // MARK: 多任务各按周期触发、互不干扰

    private func testPeriodicTasks() {
        print("-- 多任务各自按周期触发")
        let recorder = Recorder()
        let scheduler = RefresherScheduler(logger: recorder.log)

        // a：20ms 后首次，之后每 60ms
        scheduler.register(name: "a", tag: "a", label: "A",
                           interval: 0.06, firstDelay: 0.02) {
            recorder.noteFire("a")
        }
        // b：50ms 后首次，之后每 100ms
        scheduler.register(name: "b", tag: "b", label: "B",
                           interval: 0.10, firstDelay: 0.05) {
            recorder.noteFire("b")
        }
        // c：立即首次，之后每 150ms
        scheduler.register(name: "c", tag: "c", label: "C",
                           interval: 0.15, firstDelay: 0) {
            recorder.noteFire("c")
        }

        let origin = Date()
        scheduler.start()
        Thread.sleep(forTimeInterval: 0.62)
        scheduler.stop()

        let a = recorder.fireCount("a")
        let b = recorder.fireCount("b")
        let c = recorder.fireCount("c")
        // 0.62s 内理论次数：a≈10、b≈6、c≈5。上下界放宽，但足以区分
        // 「没触发」「双份触发」「某个任务被另一个拖住」。
        check("a 按 60ms 周期触发", (4...16).contains(a), "实际 \(a)")
        check("b 按 100ms 周期触发", (3...9).contains(b), "实际 \(b)")
        check("c 按 150ms 周期触发", (2...8).contains(c), "实际 \(c)")
        check("三个任务都在触发（互不干扰）", a > 0 && b > 0 && c > 0,
              "a=\(a) b=\(b) c=\(c)")

        // 首次延迟各按各的：20ms / 50ms / 0
        if let delay = recorder.firstFireDelay("a", since: origin) {
            check("a 首次延迟不早于 20ms", delay >= 0.015, "实际 \(delay)")
        } else {
            check("a 有首次触发", false)
        }
        if let delay = recorder.firstFireDelay("b", since: origin) {
            check("b 首次延迟不早于 50ms", delay >= 0.04, "实际 \(delay)")
        } else {
            check("b 有首次触发", false)
        }
        if let delay = recorder.firstFireDelay("c", since: origin) {
            check("c 首次延迟接近 0", delay <= 0.05, "实际 \(delay)")
        } else {
            check("c 有首次触发", false)
        }

        check("启动日志带各自 tag",
              recorder.logCount(tag: "a", containing: "A定时器已启动") == 1
              && recorder.logCount(tag: "b", containing: "B定时器已启动") == 1
              && recorder.logCount(tag: "c", containing: "C定时器已启动") == 1)
        check("停止日志出现一次",
              recorder.logCount(tag: "refresher", containing: "定时刷新已停止") == 1)
        check("停止后没有残留 timer", scheduler.activeTaskCount == 0,
              "active=\(scheduler.activeTaskCount)")
    }

    // MARK: 阻塞任务不推迟其它任务

    private func testBlockingTaskDoesNotDelayOthers() {
        print("-- 阻塞任务不影响其它任务")
        let recorder = Recorder()
        let scheduler = RefresherScheduler(logger: recorder.log)
        // 模拟 GeoIP 下载：slow 的 handler 一直阻塞到测试放行。
        // 用信号量而不是固定 sleep：机器繁忙时线程恢复可能明显晚于预期，
        // 固定窗口会让「快任务触发次数」变得不可靠；这里改成等快任务
        // 真的在阻塞期间触发了 N 次，证明两者不共用一个串行执行队列。
        let gate = DispatchSemaphore(value: 0)
        scheduler.register(name: "slow", tag: "slow", label: "慢任务",
                           interval: 5, firstDelay: 0.005) {
            recorder.noteBlockingBegan()
            _ = gate.wait(timeout: .now() + 5)
            recorder.noteFire("slow")
        }
        scheduler.register(name: "fast", tag: "fast", label: "快任务",
                           interval: 0.03, firstDelay: 0.02) {
            recorder.noteFire("fast")
        }
        scheduler.start()
        // utility QoS 的全局队列在机器繁忙时可能晚一点才派发阻塞任务，
        // 先等它真正开始阻塞，再观测这段时间里快任务是否照常触发。
        let beginDeadline = Date().addingTimeInterval(2.0)
        while !recorder.isBlocking && Date() < beginDeadline {
            Thread.sleep(forTimeInterval: 0.005)
        }
        check("慢任务已进入阻塞执行", recorder.isBlocking)

        let fastBefore = recorder.fireCount("fast")
        let fastDeadline = Date().addingTimeInterval(2.0)
        while recorder.fireCount("fast") < fastBefore + 3 && Date() < fastDeadline {
            Thread.sleep(forTimeInterval: 0.005)
        }
        let fastDuring = recorder.fireCount("fast") - fastBefore
        check("慢任务阻塞期间快任务仍按周期触发", fastDuring >= 3,
              "阻塞期间 \(fastDuring) 次")

        gate.signal()
        let slowDeadline = Date().addingTimeInterval(2.0)
        while recorder.fireCount("slow") == 0 && Date() < slowDeadline {
            Thread.sleep(forTimeInterval: 0.005)
        }
        check("慢任务阻塞结束后完成本轮", recorder.fireCount("slow") == 1,
              "实际 \(recorder.fireCount("slow"))")
        scheduler.stop()
    }

    // MARK: 重复 start 不双份

    private func testDuplicateStart() {
        print("-- 重复 start 不双份")
        let recorder = Recorder()
        let scheduler = RefresherScheduler(logger: recorder.log)
        for _ in 0..<2 {
            scheduler.register(name: "dup", tag: "dup", label: "重复",
                               interval: 0.05, firstDelay: 0) {
                recorder.noteFire("dup")
            }
        }
        scheduler.start()
        scheduler.start()
        scheduler.start()

        check("运行中", scheduler.isRunning)
        check("重复 start 后只有一个 timer", scheduler.activeTaskCount == 1,
              "active=\(scheduler.activeTaskCount)")
        Thread.sleep(forTimeInterval: 0.28)
        scheduler.stop()

        let n = recorder.fireCount("dup")
        // 单份 timer 280ms / 50ms ≈ 6 次；双份会到 11+ 次。
        check("重复 start 不会双份触发", (3...9).contains(n), "实际 \(n)")
        check("重复注册只打一条启动日志",
              recorder.logCount(tag: "dup", containing: "重复定时器已启动") == 1,
              "实际 \(recorder.logCount(tag: "dup", containing: "重复定时器已启动"))")
    }

    // MARK: stop 后不再触发，重新 start 恢复

    private func testStopAndRestart() {
        print("-- stop 后不再触发 / 重新 start 恢复")
        let recorder = Recorder()
        let scheduler = RefresherScheduler(logger: recorder.log)
        scheduler.register(name: "stop", tag: "stop", label: "停止",
                           interval: 0.04, firstDelay: 0) {
            recorder.noteFire("stop")
        }
        scheduler.start()
        Thread.sleep(forTimeInterval: 0.15)
        scheduler.stop()

        check("stop 置为非运行", !scheduler.isRunning)
        check("stop 清空 timer", scheduler.activeTaskCount == 0,
              "active=\(scheduler.activeTaskCount)")

        let afterStop = recorder.fireCount("stop")
        check("stop 前已触发", afterStop >= 1, "实际 \(afterStop)")
        Thread.sleep(forTimeInterval: 0.2)
        let settled = recorder.fireCount("stop")
        // 允许 stop 瞬间已入队的 1 次事件，但不能再有新的周期触发。
        check("stop 后不再周期性触发", settled <= afterStop + 1,
              "stop 时 \(afterStop)，200ms 后 \(settled)")
        Thread.sleep(forTimeInterval: 0.15)
        check("stop 稳定后计数不再增长", recorder.fireCount("stop") == settled,
              "\(settled) -> \(recorder.fireCount("stop"))")

        scheduler.start()
        check("重新 start 后恢复运行", scheduler.isRunning && scheduler.activeTaskCount == 1,
              "running=\(scheduler.isRunning) active=\(scheduler.activeTaskCount)")
        Thread.sleep(forTimeInterval: 0.15)
        scheduler.stop()
        check("重新 start 后继续触发", recorder.fireCount("stop") > settled,
              "\(settled) -> \(recorder.fireCount("stop"))")
    }

    // MARK: 任务抛错不影响其它任务且错误可见

    private enum TestError: LocalizedError {
        case boom
        var errorDescription: String? { "自检用错误" }
    }

    private func testThrowingTask() {
        print("-- 任务抛错：不互相影响、错误可见")
        let recorder = Recorder()
        let scheduler = RefresherScheduler(logger: recorder.log)
        scheduler.register(name: "boom", tag: "boom", label: "抛错任务",
                           interval: 0.04, firstDelay: 0) {
            throw TestError.boom
        }
        scheduler.register(name: "ok", tag: "ok", label: "正常任务",
                           interval: 0.04, firstDelay: 0) {
            recorder.noteFire("ok")
        }
        scheduler.start()
        Thread.sleep(forTimeInterval: 0.22)
        check("抛错后调度器仍在运行", scheduler.isRunning)
        scheduler.stop()

        check("抛错不影响其它任务", recorder.fireCount("ok") >= 3,
              "实际 \(recorder.fireCount("ok"))")
        let errorLogs = recorder.matchedLogs(tag: "boom", containing: "执行失败")
        check("错误写入日志（不是静默吞掉）", errorLogs.count >= 2,
              "命中 \(errorLogs.count) 条")
        check("日志带上错误原因",
              errorLogs.first?.contains("自检用错误") == true,
              errorLogs.first ?? "无日志")
        check("其它任务没有错误日志",
              recorder.logCount(tag: "ok", containing: "执行失败") == 0)
    }

    // MARK: 释放后不泄漏 timer

    private func testReleaseCancelsTimers() {
        print("-- 释放调度器：deinit 取消 timer")
        let recorder = Recorder()
        var scheduler: RefresherScheduler? = RefresherScheduler(logger: recorder.log)
        scheduler?.register(name: "leak", tag: "leak", label: "释放测试",
                            interval: 0.03, firstDelay: 0) {
            recorder.noteFire("leak")
        }
        scheduler?.start()
        Thread.sleep(forTimeInterval: 0.12)
        let before = recorder.fireCount("leak")
        check("释放前在触发", before >= 1, "实际 \(before)")

        weak let weakScheduler = scheduler
        scheduler = nil
        // 极小概率有事件正在执行（fire 期间短暂持有 self），轮询等它结束。
        let deadline = Date().addingTimeInterval(0.5)
        while weakScheduler != nil && Date() < deadline {
            Thread.sleep(forTimeInterval: 0.005)
        }
        check("释放后调度器已析构（handler 弱引用，无循环引用）", weakScheduler == nil)
        Thread.sleep(forTimeInterval: 0.05)
        check("deinit 走了统一停止路径取消 timer",
              recorder.logCount(tag: "refresher", containing: "定时刷新已停止") == 1,
              "命中 \(recorder.logCount(tag: "refresher", containing: "定时刷新已停止")) 条")

        let afterRelease = recorder.fireCount("leak")
        Thread.sleep(forTimeInterval: 0.15)
        check("释放后不再触发任何任务",
              recorder.fireCount("leak") == afterRelease,
              "\(afterRelease) -> \(recorder.fireCount("leak"))")
    }
}

RefresherSchedulerSelfTest().run()
