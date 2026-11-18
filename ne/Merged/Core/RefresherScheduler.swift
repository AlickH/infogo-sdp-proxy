import Foundation

/// 四个定时刷新器（订阅/规则集、SDP token、企业资源表、GeoIP）的共享调度器。
///
/// 改造前四个 Refresher 各自维护一份 `DispatchSourceTimer` + `started` 标志 +
/// 启动/停止日志，重复的调度代码有四份；MergedProvider 也必须逐个 start/stop，
/// 漏掉一个就会出现「隧道已停、刷新器还在跑」。
///
/// 这里只接管**调度**：timer 的创建、首次延迟、周期、取消、重复 start 防护、
/// 日志前缀与失败上报。业务逻辑（拉取/解析/落盘）仍留在各自的 Refresher 里，
/// 通过 `register(...)` 把 tick 交进来。调度器不认识它们的类型，自检可以用
/// 任意任务替换。
///
/// ## 每个任务一个 timer，事件跑在全局 utility 队列
///
/// 没有做成「一个 timer 轮询所有任务」：GeoIP 更新最长会阻塞 ~130 秒
/// （`URLSession` 串行等待），放进同一个串行队列会推迟 token 续期（60 秒）
/// 和资源表刷新（600 秒）。每个任务独立 timer、事件在全局并发队列执行，
/// 任务之间互不阻塞，与改造前四个 timer 各自 `queue: .global(qos: .utility)`
/// 的执行语义一致。
final class RefresherScheduler: @unchecked Sendable {
    /// 日志出口。NE 里传 `Diag.log`，自检可注入收集器验证「错误可见」。
    typealias Logger = (_ tag: String, _ message: String) -> Void
    /// 一个周期任务体。抛出的错误由调度器记录后继续下一轮，不影响其它任务。
    typealias Handler = () throws -> Void

    /// 注册项。间隔/首次延迟在注册时固定，重复注册以第一次为准。
    private struct Job {
        let tag: String
        let label: String
        let interval: TimeInterval
        let firstDelay: TimeInterval
        let handler: Handler
    }

    private let logger: Logger
    private let lock = NSLock()
    private var jobs: [String: Job] = [:]
    private var timers: [String: DispatchSourceTimer] = [:]
    private var running = false
    /// 每次 start/stop 自增。迟到的旧 timer 事件凭它丢弃，避免 stop→start 后
    /// 上一代 timer 已经入队的事件在新一代里再触发一次。
    private var generation: UInt64 = 0

    init(logger: @escaping Logger) {
        self.logger = logger
    }

    deinit {
        // 调用方忘了 stop() 也要取消：未 cancel 的 DispatchSourceTimer 会一直
        // 留在系统里，实例都释放了事件还可能继续触发。
        stop()
    }

    // MARK: - 注册

    /// 注册一个周期任务（同名重复注册被忽略，幂等）。
    ///
    /// 间隔/首次延迟以第一次注册为准：四个刷新器是单例、参数是常量，
    /// 重复注册只可能来自重复初始化，不需要覆盖。
    func register(name: String, tag: String, label: String,
                  interval: TimeInterval, firstDelay: TimeInterval,
                  handler: @escaping Handler) {
        lock.lock()
        guard jobs[name] == nil else { lock.unlock(); return }
        let job = Job(tag: tag, label: label, interval: interval,
                      firstDelay: firstDelay, handler: handler)
        jobs[name] = job
        guard running else { lock.unlock(); return }
        // 运行中注册：按同样的首次延迟/周期立即起表，不需要再调 start()。
        timers[name] = makeTimer(name: name, job: job, generation: generation)
        lock.unlock()

        logger(tag, startedMessage(job))
    }

    // MARK: - 启停

    /// 启动所有已注册任务。重复调用是幂等的：不会出现双份 timer。
    func start() {
        lock.lock()
        guard !running else { lock.unlock(); return }
        running = true
        generation &+= 1
        let timerGeneration = generation
        let names = jobs.keys.sorted()
        for name in names {
            guard let job = jobs[name] else { continue }
            timers[name] = makeTimer(name: name, job: job, generation: timerGeneration)
        }
        let started = names.compactMap { jobs[$0] }
        lock.unlock()

        // 日志放在锁外：Diag 会排队写盘，不应该在锁里做。
        for job in started { logger(job.tag, startedMessage(job)) }
    }

    /// 停止所有任务并取消 timer。重复调用无副作用。
    func stop() {
        lock.lock()
        guard running else { lock.unlock(); return }
        running = false
        generation &+= 1
        let active = timers
        timers = [:]
        lock.unlock()

        for (_, timer) in active { timer.cancel() }
        logger("refresher", "定时刷新已停止（\(active.count) 个任务）")
    }

    // MARK: - 自检 / 诊断

    /// 当前是否处于运行状态（重复 start、stop 之后由自检断言）。
    var isRunning: Bool {
        lock.lock(); defer { lock.unlock() }
        return running
    }

    /// 当前在跑的 timer 数（重复 start 不应让它翻倍）。
    var activeTaskCount: Int {
        lock.lock(); defer { lock.unlock() }
        return timers.count
    }

    // MARK: - 内部

    private func makeTimer(name: String, job: Job,
                           generation: UInt64) -> DispatchSourceTimer {
        let timer = DispatchSource.makeTimerSource(queue: .global(qos: .utility))
        timer.schedule(deadline: .now() + job.firstDelay, repeating: job.interval)
        timer.setEventHandler { [weak self] in
            self?.fire(name: name, generation: generation)
        }
        timer.resume()
        return timer
    }

    private func fire(name: String, generation eventGeneration: UInt64) {
        lock.lock()
        guard running, eventGeneration == generation, let job = jobs[name] else {
            lock.unlock()
            return
        }
        lock.unlock()

        do {
            try job.handler()
        } catch {
            // 一个任务失败不影响其它任务，也不立即重排：下一轮照常触发，
            // 错误必须落到日志里（不静默吞）。
            logger(job.tag, "\(job.label)执行失败：\(error.localizedDescription)")
        }
    }

    private func startedMessage(_ job: Job) -> String {
        "\(job.label)定时器已启动（首次 \(Self.describe(job.firstDelay)) 后，之后每 \(Self.describe(job.interval))）"
    }

    /// 日志里的间隔描述：6h / 10m / 60s / 50ms。
    private static func describe(_ seconds: TimeInterval) -> String {
        if seconds >= 3600, seconds.truncatingRemainder(dividingBy: 3600) == 0 {
            return "\(Int(seconds / 3600))h"
        }
        if seconds >= 60, seconds.truncatingRemainder(dividingBy: 60) == 0 {
            return "\(Int(seconds / 60))m"
        }
        if seconds >= 1 {
            return "\(Int(seconds))s"
        }
        return "\(Int((seconds * 1000).rounded()))ms"
    }
}
