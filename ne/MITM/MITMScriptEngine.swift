import Foundation
import JavaScriptCore

/// MITM 脚本引擎（系统 JavaScriptCore）的 Swift 封装。
///
/// 请求/响应脚本各用一个独立 `JSVirtualMachine` + `JSContext`：脚本之间不共享全局状态，互不污染。
/// 所有调用走各自串行队列；初始化失败/脚本报错时返回 nil，调用方保持原请求/响应不变（fail-open，
/// 但会记一条日志，不做静默）。
/// 已接受残余风险：公开 JSC API 无法终止同步死循环、也无堆上限。看门狗只能释放调用方，
/// 确定性死循环（或顶层死循环）后的 JS 执行仍在队列线程运行，该方向脚本永久停用并泄漏
/// 线程与 VM，需重启 NE 进程恢复；30 秒冷却恢复仅适用于超时后最终返回的慢脚本。
final class MITMScriptEngine: @unchecked Sendable {
    /// 脚本可读写的文本正文上限：512 KiB（UTF-8）。
    static let maxBodyBytes = 512 * 1024
    /// 单段脚本源码大小上限：512 KiB（UTF-8），防止超大脚本拖垮初始化或占用过多内存。
    static let maxSourceBytes = 512 * 1024
    /// 单次调用返回 JSON 字符串的字节上限：2 MiB（与原 QuickJS 桥一致）。
    private static let maxOutputBytes = 2 * 1024 * 1024
    /// 等待执行的请求/响应队列总 body 字节上限：16 MiB，超额时直接 fail-open 防止高并发大响应撑高 NE 内存。
    private static let maxQueuedBodyBytes = 16 * 1024 * 1024
    /// 单次脚本执行看门狗超时（毫秒）：在进入串行队列开始执行时才启动计时。
    private static let asyncWatchdogTimeoutMs: Int = 250
    /// 顶层脚本加载（evaluateScript）超时（毫秒）：到期仅释放等待加载的调用方。
    /// 顶层死循环仍占住加载队列线程与 VM，需重启 NE 进程恢复（1s 兼顾较大源码冷编译）。
    private static let initWatchdogTimeoutMs: Int = 1000
    /// 排队等待兜底超时（毫秒）：仅在队列被前序死循环占死时放行已排队请求，不计入脚本超时熔断。
    private static let queueWaitTimeoutMs: Int = 5_000
    /// 连续超时达到此次数后进入冷却熔断。
    private static let consecutiveTimeoutThreshold: Int = 3
    /// 冷却熔断时长（秒），到期后自动恢复。
    /// 注意：冷却只对“超时后最终返回”的慢脚本生效；确定性死循环使 stuckExecutions 永不归零、永不进冷却，该方向永久停用，需重启 NE 进程恢复。
    private static let cooldownDurationSeconds: TimeInterval = 30
    /// 定期触发 JSC 垃圾回收的调用间隔。
    private static let gcIntervalCalls: UInt64 = 256

    struct Request {
        var url: String
        var method: String
        var headers: [String: String]
        /// 仅文本类、≤ 512 KiB 且为合法 UTF-8 时开放读写；nil 表示未提供或未改动。
        var body: String? = nil
    }

    struct Response {
        var status: Int
        var headers: [String: String]
        /// 仅文本类、≤ 512 KiB 且为合法 UTF-8 时开放读写；nil 表示未提供或未改动。
        var body: String? = nil
    }

    private final class JSRuntimeBox: @unchecked Sendable {
        let vm: JSVirtualMachine
        let context: JSContext
        private let jsonObj: JSValue
        private let jsonParseFn: JSValue
        private let jsonStringifyFn: JSValue
        private let isFunctionCheck: JSValue
        private var lastException: String?
        private var callCount: UInt64 = 0
        private let stateLock = NSLock()
        private var consecutiveTimeouts: Int = 0
        private var cooldownUntil: Date? = nil
        private var stuckExecutions: Int = 0

        /// 当前是否允许接受新调用：若处于冷却熔断期或有前序超时调用仍占着串行队列，则返回 false。
        func canAcceptCall() -> Bool {
            stateLock.lock()
            defer { stateLock.unlock() }
            if stuckExecutions > 0 {
                return false
            }
            if let until = cooldownUntil {
                if Date() < until {
                    return false
                }
                // 冷却期结束，自动恢复并清零连续超时计数。
                cooldownUntil = nil
                consecutiveTimeouts = 0
            }
            return true
        }

        /// 正常在超时阈值内完成执行：清零连续超时计数。
        func recordSuccess() {
            stateLock.lock()
            consecutiveTimeouts = 0
            cooldownUntil = nil
            stateLock.unlock()
        }

        /// 记录一次执行超时；连续达到阈值后进入冷却熔断。
        func recordTimeout() -> (consecutive: Int, enteredCooldown: Bool) {
            stateLock.lock()
            defer { stateLock.unlock() }
            stuckExecutions += 1
            consecutiveTimeouts += 1
            if consecutiveTimeouts >= MITMScriptEngine.consecutiveTimeoutThreshold {
                cooldownUntil = Date().addingTimeInterval(MITMScriptEngine.cooldownDurationSeconds)
                return (consecutiveTimeouts, true)
            }
            return (consecutiveTimeouts, false)
        }

        /// 慢脚本在看门狗触发后最终返回，释放 stuckExecutions 占用。
        func markTimedOutExecutionFinished() {
            stateLock.lock()
            stuckExecutions = max(0, stuckExecutions - 1)
            stateLock.unlock()
        }

        init?(source: String, name: String, log: (String) -> Void) {
            guard let vm = JSVirtualMachine(),
                  let ctx = JSContext(virtualMachine: vm) else {
                log("MITM \(name)脚本加载失败：无法创建 JSContext")
                return nil
            }
            // 在执行用户脚本前缓存原生 JSON.parse / JSON.stringify 与类型判断函数，防止全局对象被脚本篡改
            guard let jsonObj = ctx.objectForKeyedSubscript("JSON"),
                  !jsonObj.isUndefined,
                  let parseFn = jsonObj.objectForKeyedSubscript("parse"),
                  !parseFn.isUndefined,
                  let stringifyFn = jsonObj.objectForKeyedSubscript("stringify"),
                  !stringifyFn.isUndefined,
                  let isFn = ctx.evaluateScript("(function(f){return typeof f==='function';})"),
                  !isFn.isUndefined else {
                log("MITM \(name)脚本加载失败：无法初始化原生 JSON 运行时")
                return nil
            }
            self.vm = vm
            self.context = ctx
            self.jsonObj = jsonObj
            self.jsonParseFn = parseFn
            self.jsonStringifyFn = stringifyFn
            self.isFunctionCheck = isFn
            ctx.exceptionHandler = { [weak self] _, value in
                self?.lastException = value?.toString() ?? "JS exception"
            }
            self.lastException = nil
            _ = ctx.evaluateScript(source)
            if let exc = self.lastException {
                log("MITM \(name)脚本加载失败：\(exc)")
                return nil
            }
        }

        enum CallResult {
            case ok(String)
            case error(String)
        }

        func callJSON(function: String, json: String) -> CallResult {
            guard canAcceptCall() else {
                return .error("脚本正处于超时冷却熔断期")
            }
            lastException = nil
            defer {
                callCount &+= 1
                if callCount % MITMScriptEngine.gcIntervalCalls == 0 {
                    JSGarbageCollect(context.jsGlobalContextRef)
                }
            }
            guard let arg = jsonParseFn.call(withArguments: [json]),
                  lastException == nil else {
                return .error(lastException ?? "参数不是合法 JSON")
            }
            guard let fn = context.objectForKeyedSubscript(function),
                  !fn.isUndefined, !fn.isNull else {
                return .error("脚本没有定义函数")
            }
            let isFunction = isFunctionCheck.call(withArguments: [fn])?.toBool() ?? false
            guard isFunction, lastException == nil else {
                return .error(lastException ?? "脚本没有定义函数")
            }
            guard let result = fn.call(withArguments: [arg]),
                  lastException == nil else {
                return .error(lastException ?? "脚本执行失败")
            }
            guard !result.isUndefined, !result.isNull else {
                return .error("脚本必须返回对象")
            }
            guard let stringified = jsonStringifyFn.call(withArguments: [result]),
                  lastException == nil else {
                return .error(lastException ?? "返回值不能序列化为 JSON")
            }
            guard !stringified.isUndefined, let output = stringified.toString() else {
                return .error("脚本必须返回对象")
            }
            if output.utf8.count > MITMScriptEngine.maxOutputBytes {
                return .error("脚本返回值超过大小上限")
            }
            return .ok(output)
        }
    }

    private final class QueuedBodyBudget: @unchecked Sendable {
        private let lock = NSLock()
        private let limit: Int
        private var current: Int = 0

        init(limit: Int) {
            self.limit = limit
        }

        func tryReserve(_ bytes: Int) -> Bool {
            guard bytes > 0 else { return true }
            lock.lock()
            defer { lock.unlock() }
            if current + bytes > limit {
                return false
            }
            current += bytes
            return true
        }

        func release(_ bytes: Int) {
            guard bytes > 0 else { return }
            lock.lock()
            current = max(0, current - bytes)
            lock.unlock()
        }
    }

    private final class ResultBox<T>: @unchecked Sendable {
        private let lock = NSLock()
        private var storage: T?

        func set(_ value: T?) {
            lock.lock()
            storage = value
            lock.unlock()
        }

        func get() -> T? {
            lock.lock()
            defer { lock.unlock() }
            return storage
        }
    }

    /// 异步加载脚本的槽位：顶层 `evaluateScript` 在执行队列上异步执行并受超时保护，
    /// 超时仅释放等待方（含 `MITMRuntime` 初始化线程），不终止已进入的 JS；
    /// 顶层死循环会永久占用队列线程与 VM，需重启 NE 进程恢复。
    private final class ScriptSlot: @unchecked Sendable {
        private enum LoadState {
            case loading
            case ready(JSRuntimeBox)
            case failed
        }

        private let lock = NSLock()
        private var state: LoadState = .loading
        private let loadGroup = DispatchGroup()

        init(source: String, name: String, queue: DispatchQueue,
             log: @escaping @Sendable (String) -> Void) {
            loadGroup.enter()
            let gate = WatchdogGate()
            queue.async { [self] in
                let timer = DispatchSource.makeTimerSource(queue: DispatchQueue.global(qos: .userInitiated))
                timer.schedule(deadline: .now() + .milliseconds(MITMScriptEngine.initWatchdogTimeoutMs))
                timer.setEventHandler {
                    if gate.claim() {
                        self.finishLoad(.failed)
                        log("MITM \(name)脚本加载超过 \(MITMScriptEngine.initWatchdogTimeoutMs)ms，已中止加载（顶层死循环无法被公开 JSC API 终止，该方向脚本需重启 NE 进程恢复）")
                    }
                    timer.cancel()
                }
                timer.resume()

                let box = JSRuntimeBox(source: source, name: name, log: log)
                timer.cancel()
                if gate.claim() {
                    if let box {
                        self.finishLoad(.ready(box))
                    } else {
                        self.finishLoad(.failed)
                    }
                }
            }
        }

        private func finishLoad(_ next: LoadState) {
            lock.lock()
            state = next
            lock.unlock()
            loadGroup.leave()
        }

        private func peekRuntime() -> (done: Bool, runtime: JSRuntimeBox?) {
            lock.lock()
            defer { lock.unlock() }
            switch state {
            case .ready(let box): return (true, box)
            case .failed: return (true, nil)
            case .loading: return (false, nil)
            }
        }

        func waitForRuntime() -> JSRuntimeBox? {
            let snap = peekRuntime()
            if snap.done { return snap.runtime }
            _ = loadGroup.wait(timeout: .now() + .milliseconds(MITMScriptEngine.initWatchdogTimeoutMs + 100))
            return peekRuntime().runtime
        }

        func awaitRuntime() async -> JSRuntimeBox? {
            let snap = peekRuntime()
            if snap.done { return snap.runtime }
            return await withCheckedContinuation { continuation in
                loadGroup.notify(queue: DispatchQueue.global(qos: .userInitiated)) {
                    continuation.resume(returning: self.peekRuntime().runtime)
                }
            }
        }
    }

    private let requestQueue = DispatchQueue(label: "com.alick.flame.mitm.script.req")
    private let responseQueue = DispatchQueue(label: "com.alick.flame.mitm.script.resp")
    private let requestSlot: ScriptSlot?
    private let responseSlot: ScriptSlot?
    private let queuedBodyBudget = QueuedBodyBudget(limit: MITMScriptEngine.maxQueuedBodyBytes)
    private let log: @Sendable (String) -> Void

    init(requestSource: String, responseSource: String,
         log: @escaping @Sendable (String) -> Void) {
        self.log = log
        if !requestSource.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            if requestSource.utf8.count > Self.maxSourceBytes {
                log("MITM 请求脚本源码超过大小上限（\(Self.maxSourceBytes / 1024) KiB），拒绝加载")
                requestSlot = nil
            } else {
                requestSlot = ScriptSlot(source: requestSource, name: "请求",
                                         queue: requestQueue, log: log)
            }
        } else {
            requestSlot = nil
        }
        if !responseSource.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            if responseSource.utf8.count > Self.maxSourceBytes {
                log("MITM 响应脚本源码超过大小上限（\(Self.maxSourceBytes / 1024) KiB），拒绝加载")
                responseSlot = nil
            } else {
                responseSlot = ScriptSlot(source: responseSource, name: "响应",
                                          queue: responseQueue, log: log)
            }
        } else {
            responseSlot = nil
        }
    }

    var isActive: Bool {
        hasRequestScript || hasResponseScript
    }

    var hasRequestScript: Bool { requestSlot?.waitForRuntime() != nil }
    var hasResponseScript: Bool { responseSlot?.waitForRuntime() != nil }

    /// 判断解码后的正文是否符合脚本 `ctx.body` 读写条件（文本类、≤ 512 KiB、合法 UTF-8）。
    static func scriptableTextBody(from data: Data, contentType: String?) -> String? {
        guard data.count <= maxBodyBytes else { return nil }
        if let ct = contentType, !ct.isEmpty {
            let mime = ct.split(separator: ";", maxSplits: 1).first?
                .trimmingCharacters(in: .whitespacesAndNewlines).lowercased() ?? ""
            let textual = mime.hasPrefix("text/")
                || mime.contains("json")
                || mime.contains("xml")
                || mime.contains("javascript")
                || mime.contains("ecmascript")
                || mime.contains("x-www-form-urlencoded")
                || mime.contains("graphql")
                || mime.contains("yaml")
                || mime.contains("csv")
            guard textual else { return nil }
        } else if !data.isEmpty {
            // 无 Content-Type 时拒绝含 NUL 字节的二进制载荷
            if data.prefix(512).contains(0) { return nil }
        }
        return String(data: data, encoding: .utf8)
    }

    private final class WatchdogGate: @unchecked Sendable {
        private let lock = NSLock()
        private var done = false

        var isClaimed: Bool {
            lock.lock()
            defer { lock.unlock() }
            return done
        }

        func claim() -> Bool {
            lock.lock()
            defer { lock.unlock() }
            if done { return false }
            done = true
            return true
        }
    }

    private static func containsCRLFOrNUL(_ s: String) -> Bool {
        s.utf8.contains { $0 == 0x0D || $0 == 0x0A || $0 == 0x00 }
    }

    /// 单次调用的原子状态机：排队等待、执行、执行超时与完成在同一临界区判定，
    /// budget 释放与 stuckExecutions 增减随状态转移一并原子完成，竞态下恰好一个转移胜出。
    /// 锁顺序固定为 状态机锁 -> runtime 状态锁 / budget 锁，不存在反向获取。
    private final class CallStateMachine: @unchecked Sendable {
        private enum State {
            case queued
            case running
            case execTimedOut
            case queueTimedOut
            case finished
            case lateFinished
        }

        enum FinishOutcome {
            case deliver
            case late
            case alreadyHandled
        }

        private let lock = NSLock()
        private var state: State = .queued
        private var budgetReleased = false
        private let budgetBytes: Int
        private let budget: QueuedBodyBudget

        init(budgetBytes: Int, budget: QueuedBodyBudget) {
            self.budgetBytes = budgetBytes
            self.budget = budget
        }

        private func releaseBudgetLocked() {
            guard !budgetReleased else { return }
            budgetReleased = true
            if budgetBytes > 0 {
                budget.release(budgetBytes)
            }
        }

        /// queued -> queueTimedOut（原子释放 budget）。只有完成转移的调用方负责交付 fail-open。
        func queueTimedOut() -> Bool {
            lock.lock()
            defer { lock.unlock() }
            guard state == .queued else { return false }
            state = .queueTimedOut
            releaseBudgetLocked()
            return true
        }

        /// queued -> running。返回 false 表示已被排队超时终结，队列闭包不得再执行脚本。
        func beginRunning() -> Bool {
            lock.lock()
            defer { lock.unlock() }
            guard state == .queued else { return false }
            state = .running
            return true
        }

        /// running -> execTimedOut，同步记录 runtime 超时计数（stuckExecutions 原子递增）。
        func execTimedOut(runtime: JSRuntimeBox) -> (consecutive: Int, enteredCooldown: Bool)? {
            lock.lock()
            defer { lock.unlock() }
            guard state == .running else { return nil }
            state = .execTimedOut
            return runtime.recordTimeout()
        }

        /// running -> finished（交付结果，recordSuccess 清零连续超时）；
        /// execTimedOut -> lateFinished（超时脚本最终返回，原子递减 stuckExecutions，不清零连续超时）。
        func finish(runtime: JSRuntimeBox) -> FinishOutcome {
            lock.lock()
            defer { lock.unlock() }
            switch state {
            case .running:
                state = .finished
                runtime.recordSuccess()
                releaseBudgetLocked()
                return .deliver
            case .execTimedOut:
                state = .lateFinished
                runtime.markTimedOutExecutionFinished()
                releaseBudgetLocked()
                return .late
            default:
                return .alreadyHandled
            }
        }
    }

    /// 四入口（同步/异步 × 请求/响应）共用的排队与执行路径，保证交付恰好一次。
    /// `deliver(nil)` 表示 fail-open（保持原请求/响应）：排队超时、执行超时与脚本自身返回 nil 共用此语义。
    private func executeOnScriptQueue<T: Sendable>(
        runtime: JSRuntimeBox,
        queue: DispatchQueue,
        kind: String,
        bodyBytes: Int,
        run: @escaping @Sendable (JSRuntimeBox) -> T?,
        deliver: @escaping @Sendable (T?) -> Void
    ) {
        let machine = CallStateMachine(budgetBytes: bodyBytes, budget: queuedBodyBudget)
        let logger = log

        let queueWaitTimer = DispatchSource.makeTimerSource(queue: DispatchQueue.global(qos: .userInitiated))
        queueWaitTimer.schedule(deadline: .now() + .milliseconds(Self.queueWaitTimeoutMs))
        queueWaitTimer.setEventHandler {
            if machine.queueTimedOut() {
                logger("MITM \(kind)脚本排队等待超过 \(Self.queueWaitTimeoutMs)ms，本次放行原\(kind)")
                deliver(nil)
            }
            queueWaitTimer.cancel()
        }
        queueWaitTimer.resume()

        queue.async {
            queueWaitTimer.cancel()
            guard runtime.canAcceptCall() else {
                if machine.queueTimedOut() {
                    deliver(nil)
                }
                return
            }
            guard machine.beginRunning() else { return }

            // 在串行队列内紧邻实际执行前启动看门狗，确保排队时间不会误触发超时。
            let execTimer = DispatchSource.makeTimerSource(queue: DispatchQueue.global(qos: .userInitiated))
            execTimer.schedule(deadline: .now() + .milliseconds(Self.asyncWatchdogTimeoutMs))
            execTimer.setEventHandler {
                if let (count, enteredCooldown) = machine.execTimedOut(runtime: runtime) {
                    if enteredCooldown {
                        logger("MITM \(kind)脚本连续超时 \(count) 次（单次 > \(Self.asyncWatchdogTimeoutMs)ms），进入 \(Int(Self.cooldownDurationSeconds))s 冷却熔断并放行原\(kind)")
                    } else {
                        logger("MITM \(kind)脚本执行超过 \(Self.asyncWatchdogTimeoutMs)ms，本次放行原\(kind)（连续超时 \(count)/\(Self.consecutiveTimeoutThreshold)）；确定性死循环无法被公开 JSC API 终止，需重启 NE 进程恢复")
                    }
                    deliver(nil)
                }
                execTimer.cancel()
            }
            execTimer.resume()

            let res = run(runtime)
            execTimer.cancel()
            if machine.finish(runtime: runtime) == .deliver {
                deliver(res)
            }
        }
    }

    /// 同步入口（主要供单测/自检调用）：与异步入口共用同一状态机与看门狗保护。
    func processRequest(_ context: Request) -> Request? {
        guard let runtime = requestSlot?.waitForRuntime(), runtime.canAcceptCall() else { return nil }
        let bodyBytes = context.body?.utf8.count ?? 0
        guard queuedBodyBudget.tryReserve(bodyBytes) else {
            log("MITM 请求脚本排队 body 总字节超过上限（\(Self.maxQueuedBodyBytes / (1024 * 1024)) MiB），本次放行原请求")
            return nil
        }
        let logger = log
        let sem = DispatchSemaphore(value: 0)
        let resultBox = ResultBox<Request>()
        executeOnScriptQueue(runtime: runtime, queue: requestQueue, kind: "请求", bodyBytes: bodyBytes,
                             run: { Self.runRequestSync(runtime: $0, context: context, log: logger) }) { res in
            if let res {
                resultBox.set(res)
            }
            sem.signal()
        }
        sem.wait()
        return resultBox.get()
    }

    func processRequestAsync(_ context: Request) async -> Request? {
        guard let slot = requestSlot,
              let runtime = await slot.awaitRuntime(),
              runtime.canAcceptCall() else { return nil }
        let bodyBytes = context.body?.utf8.count ?? 0
        guard queuedBodyBudget.tryReserve(bodyBytes) else {
            log("MITM 请求脚本排队 body 总字节超过上限（\(Self.maxQueuedBodyBytes / (1024 * 1024)) MiB），本次放行原请求")
            return nil
        }
        let logger = log
        return await withCheckedContinuation { continuation in
            executeOnScriptQueue(runtime: runtime, queue: requestQueue, kind: "请求", bodyBytes: bodyBytes,
                                 run: { Self.runRequestSync(runtime: $0, context: context, log: logger) }) { res in
                continuation.resume(returning: res)
            }
        }
    }

    /// 同步入口（主要供单测/自检调用）：与异步入口共用同一状态机与看门狗保护。
    func processResponse(_ context: Response) -> Response? {
        guard let runtime = responseSlot?.waitForRuntime(), runtime.canAcceptCall() else { return nil }
        let bodyBytes = context.body?.utf8.count ?? 0
        guard queuedBodyBudget.tryReserve(bodyBytes) else {
            log("MITM 响应脚本排队 body 总字节超过上限（\(Self.maxQueuedBodyBytes / (1024 * 1024)) MiB），本次放行原响应")
            return nil
        }
        let logger = log
        let sem = DispatchSemaphore(value: 0)
        let resultBox = ResultBox<Response>()
        executeOnScriptQueue(runtime: runtime, queue: responseQueue, kind: "响应", bodyBytes: bodyBytes,
                             run: { Self.runResponseSync(runtime: $0, context: context, log: logger) }) { res in
            if let res {
                resultBox.set(res)
            }
            sem.signal()
        }
        sem.wait()
        return resultBox.get()
    }

    func processResponseAsync(_ context: Response) async -> Response? {
        guard let slot = responseSlot,
              let runtime = await slot.awaitRuntime(),
              runtime.canAcceptCall() else { return nil }
        let bodyBytes = context.body?.utf8.count ?? 0
        guard queuedBodyBudget.tryReserve(bodyBytes) else {
            log("MITM 响应脚本排队 body 总字节超过上限（\(Self.maxQueuedBodyBytes / (1024 * 1024)) MiB），本次放行原响应")
            return nil
        }
        let logger = log
        return await withCheckedContinuation { continuation in
            executeOnScriptQueue(runtime: runtime, queue: responseQueue, kind: "响应", bodyBytes: bodyBytes,
                                 run: { Self.runResponseSync(runtime: $0, context: context, log: logger) }) { res in
                continuation.resume(returning: res)
            }
        }
    }

    private static func runRequestSync(runtime: JSRuntimeBox, context: Request,
                                       log: (String) -> Void) -> Request? {
        var payload: [String: Any] = [
            "url": context.url,
            "method": context.method,
            "headers": context.headers,
        ]
        if let body = context.body {
            payload["body"] = body
        }
        guard let obj = Self.call(runtime, "processRequest",
                                  object: payload, log: log) else { return nil }
        guard let url = obj["url"] as? String,
              let method = obj["method"] as? String,
              let headers = obj["headers"] as? [String: Any] else {
            log("MITM 脚本 processRequest 返回的对象字段不完整，忽略")
            return nil
        }
        guard !Self.containsCRLFOrNUL(url), !Self.containsCRLFOrNUL(method), !method.isEmpty else {
            log("MITM 脚本 processRequest 返回的 url/method 包含非法控制字符，丢弃该脚本结果")
            return nil
        }
        var normalized: [String: String] = [:]
        for (key, value) in headers {
            guard let text = value as? String else {
                log("MITM 脚本 header「\(key)」不是字符串，忽略该脚本结果")
                return nil
            }
            guard !key.isEmpty, !Self.containsCRLFOrNUL(key), !Self.containsCRLFOrNUL(text) else {
                log("MITM 脚本 header「\(key)」包含非法 CR/LF/NUL 字符，丢弃该脚本结果")
                return nil
            }
            normalized[key] = text
        }
        var outBody: String? = nil
        if let returnedBody = obj["body"] as? String {
            if returnedBody.utf8.count <= Self.maxBodyBytes {
                outBody = returnedBody
            } else {
                log("MITM 脚本 processRequest 返回的 body 超过 512 KiB，丢弃该脚本结果")
                return nil
            }
        }
        return Request(url: url, method: method, headers: normalized, body: outBody)
    }

    private static func runResponseSync(runtime: JSRuntimeBox, context: Response,
                                        log: (String) -> Void) -> Response? {
        var payload: [String: Any] = [
            "status": context.status,
            "headers": context.headers,
        ]
        if let body = context.body {
            payload["body"] = body
        }
        guard let obj = Self.call(runtime, "processResponse",
                                  object: payload, log: log) else { return nil }
        guard let status = obj["status"] as? Int,
              let headers = obj["headers"] as? [String: Any] else {
            log("MITM 脚本 processResponse 返回的对象字段不完整，忽略")
            return nil
        }
        guard (100...599).contains(status) else {
            log("MITM 脚本响应 status \(status) 越界，丢弃该脚本结果")
            return nil
        }
        var normalized: [String: String] = [:]
        for (key, value) in headers {
            guard let text = value as? String else {
                log("MITM 脚本响应头「\(key)」不是字符串，忽略该脚本结果")
                return nil
            }
            guard !key.isEmpty, !Self.containsCRLFOrNUL(key), !Self.containsCRLFOrNUL(text) else {
                log("MITM 脚本响应头「\(key)」包含非法 CR/LF/NUL 字符，丢弃该脚本结果")
                return nil
            }
            normalized[key] = text
        }
        var outBody: String? = nil
        if let returnedBody = obj["body"] as? String {
            if returnedBody.utf8.count <= Self.maxBodyBytes {
                outBody = returnedBody
            } else {
                log("MITM 脚本 processResponse 返回的 body 超过 512 KiB，丢弃该脚本结果")
                return nil
            }
        }
        return Response(status: status, headers: normalized, body: outBody)
    }

    private static func call(_ runtime: JSRuntimeBox, _ function: String,
                             object: [String: Any],
                             log: (String) -> Void) -> [String: Any]? {
        guard let json = try? JSONSerialization.data(withJSONObject: object,
                                                     options: []),
              let text = String(data: json, encoding: .utf8) else {
            log("MITM 脚本参数编码失败")
            return nil
        }
        let output: String
        switch runtime.callJSON(function: function, json: text) {
        case .ok(let value):
            output = value
        case .error(let message):
            log("MITM 脚本 \(function) 执行失败：\(message)")
            return nil
        }
        guard let data = output.data(using: .utf8),
              let parsed = try? JSONSerialization.jsonObject(with: data)
                as? [String: Any] else {
            log("MITM 脚本 \(function) 返回值不是 JSON 对象")
            return nil
        }
        return parsed
    }
}
