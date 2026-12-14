import Foundation

/// 统一的双 `ProxyStream` 回调驱动中继（事件驱动、零每包 Task/Continuation 分配）。
///
/// 供 `LocalProxyServer` 等入口在握手完成后直接搬运 `NWConnectionStream ↔ ProxyStream`，
/// 避免把 `ProxyStream` 包装成 `ByteStream` 再走 `async/await` 通道造成的每块
/// continuation 分配与跨 Task 切换开销，同时与 `NativeRelay` 保持一致的有界背压
/// （`maxInFlight = 384 KiB`）和双向半关闭语义（`finishSend`）。
final class ProxyStreamRelay: @unchecked Sendable {
    private static let chunk = 64 * 1024
    private static let maxInFlight = 384 * 1024

    private final class Direction: @unchecked Sendable {
        let from: ProxyStream
        let to: ProxyStream
        var inFlight = 0
        var eof = false
        var sendFinished = false
        var receivePaused = false
        /// `receive` 调用正在进行（完成回调可能在其内部同步到达）。
        var receiving = false
        /// 完成回调同步到达后又请求收下一块：由 `pumpReceive` 的循环继续，而不是递归。
        var receiveAgain = false

        init(from: ProxyStream, to: ProxyStream) {
            self.from = from
            self.to = to
        }
    }

    private let a: ProxyStream
    private let b: ProxyStream
    private let ab: Direction
    private let ba: Direction
    private let queue: DispatchQueue
    private let callbacks: CallbackDispatcher
    private var closed = false
    private var onComplete: (@Sendable () -> Void)?
    private let activityLock = NSLock()
    private var lastActivityNs: UInt64 = DispatchTime.now().uptimeNanoseconds
    private var markedEvicted = false
    let id = UUID()
    let startedAt = Date()
    let isProxy: Bool
    let groupName: String?
    let policyName: String?
    private let noDataTimeoutSeconds: TimeInterval
    private var onFirstByte: (@Sendable () -> Void)?
    private var onNoDataTimeout: (@Sendable () -> Void)?
    private var onZeroReplyClose: (@Sendable () -> Void)?
    private var onClientPayload: (@Sendable (Data) -> Void)?
    private var onServerPayload: (@Sendable (Data) -> Void)?
    private var onFinish: (@Sendable (_ down: UInt64, _ up: UInt64) -> Void)?
    private var firstUpSeen = false
    private var firstDownSeen = false
    private var noDataTimer: DispatchWorkItem?
    private var noDataTimeoutFired = false
    static let defaultHalfCloseIdleTimeout: TimeInterval = 10.0
    var halfCloseIdleTimeout: TimeInterval = ProxyStreamRelay.defaultHalfCloseIdleTimeout
    private var halfCloseTimer: DispatchWorkItem?
    private(set) var bytesUp: UInt64 = 0
    private(set) var bytesDown: UInt64 = 0
    /// 首个触发异常关闭的阶段与错误描述（正常 EOF 关闭为 nil）。
    private var _terminalFailure: (stage: String, error: String)?
    /// 仅在发生异常关闭时于 `onFinish` 之前触发一次，用于暴露协议数据面错误。
    var onErrorClose: ((_ stage: String, _ error: String, _ down: UInt64, _ up: UInt64) -> Void)?

    var terminalFailure: (stage: String, error: String)? {
        activityLock.lock(); defer { activityLock.unlock() }
        return _terminalFailure
    }

    private func recordFailure(stage: String, error: Error) {
        let text = error.localizedDescription
        activityLock.lock()
        if _terminalFailure == nil {
            _terminalFailure = (stage: stage, error: text)
        }
        activityLock.unlock()
    }
    /// 已经计入进程级累计的字节数与上次计入的 uptime，只在 relay 队列上读写。
    private var publishedBytesUp: UInt64 = 0
    private var publishedBytesDown: UInt64 = 0
    private var lastTrafficPublishNs: UInt64 = 0

    nonisolated(unsafe) private static var active: [ObjectIdentifier: ProxyStreamRelay] = [:]
    private static let activeLock = NSLock()
    /// 进程级累计流量。中继在收包路径上按 0.5 秒节流把增量计入这里，关闭时补齐剩余部分，
    /// 于是 `totalTrafficBytes()` 是 O(1) 读取，不再遍历 `active`；不做每 chunk 原子操作。
    private static let trafficLock = NSLock()
    nonisolated(unsafe) private static var totalBytesUp: UInt64 = 0
    nonisolated(unsafe) private static var totalBytesDown: UInt64 = 0
    private static let trafficPublishIntervalNs: UInt64 = 500_000_000

    struct ActiveSnapshot: Sendable {
        let id: String
        let chains: [String]
        let upload: UInt64
        let download: UInt64
        let startedAt: Date
    }

    static func activeSnapshots() -> [ActiveSnapshot] {
        activeLock.lock()
        let list = Array(active.values)
        activeLock.unlock()
        return list.map { r in
            var chains: [String] = []
            if let p = r.policyName, !p.isEmpty { chains.append(p) }
            if let g = r.groupName, !g.isEmpty, g != r.policyName { chains.append(g) }
            if chains.isEmpty { chains.append(r.isProxy ? "PROXY" : "DIRECT") }
            r.activityLock.lock()
            let up = r.bytesUp
            let down = r.bytesDown
            r.activityLock.unlock()
            return ActiveSnapshot(
                id: r.id.uuidString,
                chains: chains,
                upload: up,
                download: down,
                startedAt: r.startedAt
            )
        }
    }

    static func totalTrafficBytes() -> (up: UInt64, down: UInt64) {
        trafficLock.lock()
        let up = totalBytesUp
        let down = totalBytesDown
        trafficLock.unlock()
        return (up, down)
    }

    private static func addTraffic(up: UInt64, down: UInt64) {
        guard up > 0 || down > 0 else { return }
        trafficLock.lock()
        totalBytesUp &+= up
        totalBytesDown &+= down
        trafficLock.unlock()
    }

    @discardableResult
    static func cancelRelay(id: String) -> Bool {
        activeLock.lock()
        let target = active.values.first { $0.id.uuidString.caseInsensitiveCompare(id) == .orderedSame }
        activeLock.unlock()
        guard let target else { return false }
        target.cancel()
        return true
    }

    @discardableResult
    static func cancelAllRelays() -> Int {
        activeLock.lock()
        let victims = Array(active.values)
        activeLock.unlock()
        for r in victims { r.cancel() }
        return victims.count
    }

    /// 驱逐空闲时间最长且达到 `minIdleSeconds` 的活跃中继（异步投递 cancel 到其队列）。
    static func evictMostIdle(minIdleSeconds: TimeInterval = 10) -> Bool {
        let now = DispatchTime.now().uptimeNanoseconds
        let minIdleNs = UInt64(max(0, minIdleSeconds) * 1_000_000_000.0)
        var candidate: ProxyStreamRelay?
        var maxIdle: UInt64 = 0
        activeLock.lock()
        for relay in active.values {
            relay.activityLock.lock()
            let evicted = relay.markedEvicted
            let last = relay.lastActivityNs
            relay.activityLock.unlock()
            if evicted { continue }
            let idle = now >= last ? (now - last) : 0
            if idle >= minIdleNs && idle >= maxIdle {
                maxIdle = idle
                candidate = relay
            }
        }
        if let victim = candidate {
            victim.activityLock.lock()
            if victim.markedEvicted {
                victim.activityLock.unlock()
                candidate = nil
            } else {
                victim.markedEvicted = true
                victim.activityLock.unlock()
            }
        }
        activeLock.unlock()
        guard let victim = candidate else { return false }
        victim.cancel()
        return true
    }

    init(_ a: ProxyStream, _ b: ProxyStream,
         isProxy: Bool = true, groupName: String? = nil, policyName: String? = nil,
         noDataTimeoutSeconds: TimeInterval = 0,
         onFirstByte: (@Sendable () -> Void)? = nil,
         onNoDataTimeout: (@Sendable () -> Void)? = nil,
         onZeroReplyClose: (@Sendable () -> Void)? = nil,
         onClientPayload: (@Sendable (Data) -> Void)? = nil,
         onServerPayload: (@Sendable (Data) -> Void)? = nil,
         onFinish: (@Sendable (_ down: UInt64, _ up: UInt64) -> Void)? = nil,
         queue: DispatchQueue = DispatchQueue(label: "com.alick.flame.stream.relay",
                                              qos: .userInitiated)) {
        self.a = a
        self.b = b
        self.ab = Direction(from: a, to: b)
        self.ba = Direction(from: b, to: a)
        self.isProxy = isProxy
        self.groupName = groupName
        self.policyName = policyName
        self.noDataTimeoutSeconds = noDataTimeoutSeconds
        self.onFirstByte = onFirstByte
        self.onNoDataTimeout = onNoDataTimeout
        self.onZeroReplyClose = onZeroReplyClose
        self.onClientPayload = onClientPayload
        self.onServerPayload = onServerPayload
        self.onFinish = onFinish
        self.queue = queue
        self.callbacks = CallbackDispatcher(queue: queue)
    }

    /// 异步等待双向转发结束（两端正常半关闭或任一端出错）。
    static func run(_ a: ProxyStream, _ b: ProxyStream,
                    isProxy: Bool = true, groupName: String? = nil, policyName: String? = nil,
                    noDataTimeoutSeconds: TimeInterval = 0,
                    onFirstByte: (@Sendable () -> Void)? = nil,
                    onNoDataTimeout: (@Sendable () -> Void)? = nil,
                    onZeroReplyClose: (@Sendable () -> Void)? = nil,
                    onClientPayload: (@Sendable (Data) -> Void)? = nil,
                    onServerPayload: (@Sendable (Data) -> Void)? = nil,
                    onErrorClose: (@Sendable (_ stage: String, _ error: String, _ down: UInt64, _ up: UInt64) -> Void)? = nil,
                    onFinish: (@Sendable (_ down: UInt64, _ up: UInt64) -> Void)? = nil) async {
        let relay = ProxyStreamRelay(
            a, b, isProxy: isProxy, groupName: groupName, policyName: policyName,
            noDataTimeoutSeconds: noDataTimeoutSeconds,
            onFirstByte: onFirstByte,
            onNoDataTimeout: onNoDataTimeout,
            onZeroReplyClose: onZeroReplyClose,
            onClientPayload: onClientPayload,
            onServerPayload: onServerPayload,
            onFinish: onFinish)
        relay.onErrorClose = onErrorClose
        await withCheckedContinuation { (cont: CheckedContinuation<Void, Never>) in
            let once = OnceFlag()
            relay.start {
                if once.fire() {
                    cont.resume()
                }
            }
        }
    }

    func cancel() {
        queue.async { [weak self] in self?.close() }
    }

    @discardableResult
    static func cancelAllProxyRelays() -> Int {
        activeLock.lock()
        let victims = active.values.filter { $0.isProxy }
        activeLock.unlock()
        for r in victims { r.cancel() }
        return victims.count
    }

    @discardableResult
    static func cancelRelays(inGroups groups: Set<String>) -> Int {
        guard !groups.isEmpty else { return 0 }
        let lower = Set(groups.map { $0.lowercased() })
        activeLock.lock()
        let victims = active.values.filter {
            guard let g = $0.groupName?.lowercased() else { return false }
            return lower.contains(g)
        }
        activeLock.unlock()
        for r in victims { r.cancel() }
        return victims.count
    }

    func start(onComplete: @escaping @Sendable () -> Void) {
        let now = DispatchTime.now().uptimeNanoseconds
        activityLock.lock()
        lastActivityNs = now
        activityLock.unlock()
        queue.async { [self] in
            if self.closed {
                onComplete()
                return
            }
            self.onComplete = onComplete
            Self.activeLock.lock()
            Self.active[ObjectIdentifier(self)] = self
            Self.activeLock.unlock()
            self.a.onFailure = { [weak self] err in
                guard let relay = self else { return }
                relay.queue.async {
                    relay.recordFailure(stage: "client_failure", error: err)
                    relay.close()
                }
            }
            self.b.onFailure = { [weak self] err in
                guard let relay = self else { return }
                relay.queue.async {
                    relay.recordFailure(stage: "upstream_failure", error: err)
                    relay.close()
                }
            }
            self.pumpReceive(self.ab)
            self.pumpReceive(self.ba)
        }
    }

    private func pumpReceive(_ dir: Direction) {
        guard !closed, !dir.receivePaused, !dir.eof else { return }
        if dir.receiving {
            dir.receiveAgain = true
            return
        }
        dir.receiving = true
        repeat {
            dir.receiveAgain = false
            dir.from.receive(maximumLength: Self.chunk) { [weak self] data, isDone, err in
                guard let relay = self else { return }
                relay.callbacks.run {
                    relay.handleReceived(dir, data: data, isDone: isDone, error: err)
                }
            }
        } while dir.receiveAgain && !closed && !dir.receivePaused && !dir.eof
        dir.receiving = false
    }

    private func handleReceived(_ dir: Direction, data: Data?, isDone: Bool, error: Error?) {
        guard !closed else { return }
        if let error {
            recordFailure(stage: dir === ab ? "client_read" : "upstream_read", error: error)
            close()
            return
        }
        if let data, !data.isEmpty {
            let now = DispatchTime.now().uptimeNanoseconds
            activityLock.lock()
            lastActivityNs = now
            if dir === ab {
                bytesUp &+= UInt64(data.count)
            } else {
                bytesDown &+= UInt64(data.count)
            }
            activityLock.unlock()
            if dir === ab {
                onClientPayload?(data)
                if !firstUpSeen {
                    firstUpSeen = true
                    armNoDataTimerIfNeeded()
                }
            } else {
                onServerPayload?(data)
                if !firstDownSeen {
                    firstDownSeen = true
                    cancelNoDataTimer()
                    let cb = onFirstByte
                    onFirstByte = nil
                    cb?()
                }
            }
            sendChunk(data, on: dir)
            publishTrafficIfDue(now)
        }
        if isDone {
            dir.eof = true
            maybeFinishDirection(dir)
            if !closed && ab.eof != ba.eof {
                armHalfCloseTimerIfNeeded()
            }
        } else if dir.inFlight >= Self.maxInFlight {
            dir.receivePaused = true
        } else {
            pumpReceive(dir)
        }
    }

    private func sendChunk(_ data: Data, on dir: Direction) {
        let len = data.count
        dir.inFlight += len
        dir.to.send(data) { [weak self] sendErr in
            guard let relay = self else { return }
            relay.callbacks.run {
                relay.handleSent(dir, length: len, error: sendErr)
            }
        }
    }

    private func handleSent(_ dir: Direction, length len: Int, error sendErr: Error?) {
        guard !closed else { return }
        dir.inFlight -= len
        if let sendErr {
            recordFailure(stage: dir === ab ? "upstream_write" : "client_write", error: sendErr)
            close()
            return
        }
        if dir.receivePaused && !dir.eof && dir.inFlight < Self.maxInFlight / 2 {
            dir.receivePaused = false
            pumpReceive(dir)
        }
        maybeFinishDirection(dir)
    }

    /// 收包路径上的节流上报：最多每 0.5 秒把新增字节计入进程级累计。
    private func publishTrafficIfDue(_ now: UInt64) {
        guard now &- lastTrafficPublishNs >= Self.trafficPublishIntervalNs else { return }
        lastTrafficPublishNs = now
        publishPendingTraffic()
    }

    /// 把上次计入进程累计之后新增的字节数交出去。
    private func publishPendingTraffic() {
        let up = bytesUp &- publishedBytesUp
        let down = bytesDown &- publishedBytesDown
        guard up > 0 || down > 0 else { return }
        publishedBytesUp = bytesUp
        publishedBytesDown = bytesDown
        Self.addTraffic(up: up, down: down)
    }

    private func maybeFinishDirection(_ dir: Direction) {
        guard dir.eof, dir.inFlight == 0, !dir.sendFinished, !closed else { return }
        dir.sendFinished = true
        dir.to.finishSend()
        if ab.sendFinished && ba.sendFinished {
            // 两端均已收到 EOF 且在途数据全部送出：立刻结束 await，给最后一个 FIN 50ms 排空窗口再 cancel。
            closed = true
            cancelNoDataTimer()
            cancelHalfCloseTimer()
            fireZeroReplyCloseIfNeeded()
            onFirstByte = nil
            onNoDataTimeout = nil
            onZeroReplyClose = nil
            onClientPayload = nil
            onServerPayload = nil
            onErrorClose = nil
            let finishCB = onFinish
            onFinish = nil
            finishCB?(bytesDown, bytesUp)
            publishPendingTraffic()
            Self.activeLock.lock()
            Self.active.removeValue(forKey: ObjectIdentifier(self))
            Self.activeLock.unlock()
            a.onFailure = nil
            b.onFailure = nil
            let cb = onComplete
            onComplete = nil
            cb?()
            let sa = a, sb = b
            queue.asyncAfter(deadline: .now() + 0.05) {
                sa.cancel()
                sb.cancel()
            }
        }
    }

    private func armNoDataTimerIfNeeded() {
        guard noDataTimeoutSeconds > 0,
              onNoDataTimeout != nil,
              !firstDownSeen,
              !closed,
              noDataTimer == nil,
              !noDataTimeoutFired else { return }
        let work = DispatchWorkItem { [weak self] in
            guard let self,
                  !self.closed,
                  !self.firstDownSeen,
                  !self.noDataTimeoutFired else { return }
            self.noDataTimeoutFired = true
            self.noDataTimer = nil
            let cb = self.onNoDataTimeout
            self.onNoDataTimeout = nil
            cb?()
        }
        noDataTimer = work
        queue.asyncAfter(deadline: .now() + noDataTimeoutSeconds, execute: work)
    }

    private func cancelNoDataTimer() {
        noDataTimer?.cancel()
        noDataTimer = nil
    }

    private var idleSeconds: TimeInterval {
        let now = DispatchTime.now().uptimeNanoseconds
        activityLock.lock()
        let elapsed = now >= lastActivityNs ? (now - lastActivityNs) : 0
        activityLock.unlock()
        return Double(elapsed) / 1_000_000_000.0
    }

    private func armHalfCloseTimerIfNeeded() {
        guard !closed,
              ab.eof != ba.eof,
              halfCloseIdleTimeout > 0,
              halfCloseTimer == nil else { return }
        scheduleHalfCloseCheck(delay: halfCloseIdleTimeout)
    }

    private func scheduleHalfCloseCheck(delay: TimeInterval) {
        let work = DispatchWorkItem { [weak self] in
            guard let self, !self.closed, self.ab.eof != self.ba.eof else { return }
            self.halfCloseTimer = nil
            let idle = self.idleSeconds
            if idle >= self.halfCloseIdleTimeout {
                self.close()
            } else {
                self.scheduleHalfCloseCheck(delay: max(0.2, self.halfCloseIdleTimeout - idle))
            }
        }
        halfCloseTimer = work
        queue.asyncAfter(deadline: .now() + delay, execute: work)
    }

    private func cancelHalfCloseTimer() {
        halfCloseTimer?.cancel()
        halfCloseTimer = nil
    }

    private func fireZeroReplyCloseIfNeeded() {
        guard bytesUp > 0, bytesDown == 0, !noDataTimeoutFired else { return }
        let cb = onZeroReplyClose
        onZeroReplyClose = nil
        cb?()
    }

    private func close() {
        guard !closed else { return }
        closed = true
        cancelNoDataTimer()
        cancelHalfCloseTimer()
        fireZeroReplyCloseIfNeeded()
        onFirstByte = nil
        onNoDataTimeout = nil
        onZeroReplyClose = nil
        onClientPayload = nil
        onServerPayload = nil
        let errCB = onErrorClose
        onErrorClose = nil
        if let fail = terminalFailure {
            errCB?(fail.stage, fail.error, bytesDown, bytesUp)
        }
        let finishCB = onFinish
        onFinish = nil
        finishCB?(bytesDown, bytesUp)
        publishPendingTraffic()
        Self.activeLock.lock()
        Self.active.removeValue(forKey: ObjectIdentifier(self))
        Self.activeLock.unlock()
        a.onFailure = nil
        b.onFailure = nil
        a.cancel()
        b.cancel()
        let cb = onComplete
        onComplete = nil
        cb?()
    }
}
