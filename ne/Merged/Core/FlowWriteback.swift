import Foundation

// MARK: - 写回合并器

/// 引擎 → 系统的写回合并器。
///
/// 为什么需要：`NEPacketTunnelFlow.writePackets` 本身接受数组，但
/// `installOutboundHandler` 原先每个包调一次，还要构造单元素数组/协议数组。
/// 引擎回吐是逐包回调，逐包写回就变成「每包一次跨进程桥接 + 一次分配」。
///
/// 设计要点：
/// - **不用定时器**：第一个包触发写线程，写线程把当前已攒的全部包取走写一次。
///   攒包期间不引入固定延迟——这与「定时 flush」有本质区别（后者拿延迟换吞吐）。
/// - 单写者：`scheduled` 标志保证同一时刻只有一个 drain 在跑；drain 一轮写完后
///   继续循环，把写期间新攒的包一起带走。
/// - 统计在锁内累加（不在热路径做 dispatch/log），周期诊断只读快照。
final class FlowWriteback {
    typealias Writer = (_ packets: [Data], _ protocols: [NSNumber]) -> Bool

    struct Stats {
        var totalPackets = 0
        var totalCalls = 0
        var failedPackets = 0
        var failedByEngine: [String: Int] = [:]
    }

    /// 单次 writePackets 的包数上限。
    static let maxChunk = 64

    private let write: Writer
    private let lock = NSLock()
    private let queue = DispatchQueue(label: "com.alick.sdp.flow.writeback", qos: .userInitiated)
    private var pending: [Data] = []
    private var pendingAF: [NSNumber] = []
    private var pendingEngine: [String] = []
    private var scheduled = false
    private var counters = Stats()

    init(write: @escaping Writer) {
        self.write = write
    }

    /// 入队一个包。第一个包负责调度写线程；其余只做追加。
    ///
    /// 返回该包的出向序号（从 1 开始）。序号本来由 dispatcher 用主锁维护，
    /// 现在复用这里已经在拿的锁，省掉每包一次主锁获取。
    @discardableResult
    func enqueue(_ packet: Data, af: NSNumber, engine: String) -> Int {
        lock.lock()
        pending.append(packet)
        pendingAF.append(af)
        pendingEngine.append(engine)
        counters.totalPackets += 1
        let seq = counters.totalPackets
        let needSchedule = !scheduled
        if needSchedule { scheduled = true }
        lock.unlock()
        if needSchedule {
            queue.async { [weak self] in self?.drain() }
        }
        return seq
    }

    /// 批量入队一批包：一次加锁、一次调度，把高频回程包（如 hev 桥接）的锁争用降低 16–64 倍。
    @discardableResult
    func enqueueBatch(_ packets: [Data], afs: [NSNumber], engine: String) -> Int {
        guard !packets.isEmpty else { return 0 }
        lock.lock()
        pending.append(contentsOf: packets)
        pendingAF.append(contentsOf: afs)
        for _ in 0..<packets.count { pendingEngine.append(engine) }
        counters.totalPackets += packets.count
        let seq = counters.totalPackets
        let needSchedule = !scheduled
        if needSchedule { scheduled = true }
        lock.unlock()
        if needSchedule {
            queue.async { [weak self] in self?.drain() }
        }
        return seq
    }

    private func drain() {
        while true {
            lock.lock()
            if pending.isEmpty {
                scheduled = false
                lock.unlock()
                return
            }
            let packets = pending
            let afs = pendingAF
            let engines = pendingEngine
            pending.removeAll(keepingCapacity: true)
            pendingAF.removeAll(keepingCapacity: true)
            pendingEngine.removeAll(keepingCapacity: true)
            lock.unlock()

            // 分块写：单次调用上限 64。常见情况（<= 64 包）直接零拷贝透传，
            // 避免每批多构造两个 Array；totalCalls 累加合并到批次末尾单次加锁。
            var calls = 0
            if packets.count <= Self.maxChunk {
                calls = 1
                if !write(packets, afs) {
                    lock.lock()
                    counters.totalCalls += 1
                    counters.failedPackets += packets.count
                    for eng in engines {
                        counters.failedByEngine[eng, default: 0] += 1
                    }
                    lock.unlock()
                    calls = 0
                }
            } else {
                var offset = 0
                while offset < packets.count {
                    let end = min(offset + Self.maxChunk, packets.count)
                    let slice = Array(packets[offset..<end])
                    let afSlice = Array(afs[offset..<end])
                    calls += 1
                    if !write(slice, afSlice) {
                        lock.lock()
                        counters.failedPackets += slice.count
                        for i in offset..<end {
                            counters.failedByEngine[engines[i], default: 0] += 1
                        }
                        lock.unlock()
                    }
                    offset = end
                }
            }
            if calls > 0 {
                lock.lock()
                counters.totalCalls += calls
                lock.unlock()
            }
        }
    }

    func stats() -> Stats {
        lock.lock(); defer { lock.unlock() }
        return counters
    }
}
