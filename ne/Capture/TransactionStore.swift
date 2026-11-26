import Foundation

/// 最近事务的内存环形缓冲。
///
/// ## 为什么不是数组 + removeFirst
///
/// 高并发下一个页面就能产生上百条事务，`removeFirst` 是 O(n) 搬移；用固定
/// 容量的环形数组，淘汰是 O(1)。界面每 2 秒快照一次，不能因为淘汰开销抖动。
///
/// ## 为什么要区分「已完成」和「进行中」
///
/// 排查「现在为什么打不开页面」看的是进行中的事务；排查「刚才那个请求返回了
/// 什么」看的是已完成的。混在一起会让最近的几十条都被已完成的历史挤掉。
final class TransactionStore: @unchecked Sendable {
    static let shared = TransactionStore()

    /// 容量上限。事务比连接多一个数量级（一个页面几十个请求），但内存里
    /// 只留最近这些，够界面翻看即可；完整历史属于抓包会话（落盘）。
    private static let defaultCapacity = 1_000

    private let capacity: Int
    private let lock = NSLock()
    /// 固定长度数组，`count` 之前是有效项；淘汰用写指针覆盖。
    private var ring: [HTTPTransaction?]
    private var head = 0        // 最旧一条的位置
    private var count = 0
    /// id → 环形下标。更新状态时不必线性扫描。
    private var index: [UUID: Int] = [:]

    init(capacity: Int = TransactionStore.defaultCapacity) {
        self.capacity = max(1, capacity)
        self.ring = Array(repeating: nil, count: self.capacity)
        self.index.reserveCapacity(self.capacity)
    }

    // MARK: - 写入

    /// 记录一个新事务，返回它的 id（后续更新用）。
    @discardableResult
    func begin(connectionID: UUID, streamID: UInt32? = nil, sequence: Int,
               request: HTTPTransaction.Request) -> UUID {
        let transaction = HTTPTransaction(id: UUID(),
                                          connectionID: connectionID,
                                          streamID: streamID,
                                          sequence: sequence,
                                          request: request,
                                          response: nil,
                                          startedAt: Date())
        lock.lock(); defer { lock.unlock() }
        let slot: Int
        if count < capacity {
            slot = (head + count) % capacity
            count += 1
        } else {
            // 满了：覆盖最旧的一条，并把它的 id 从索引里摘掉
            slot = head
            if let evicted = ring[slot] { index.removeValue(forKey: evicted.id) }
            head = (head + 1) % capacity
        }
        ring[slot] = transaction
        index[transaction.id] = slot
        return transaction.id
    }

    /// 按 id 修改一条事务。已被淘汰时静默忽略——晚到的状态更新不该
    /// 让数据面报错。
    func update(_ id: UUID, _ body: (inout HTTPTransaction) -> Void) {
        lock.lock(); defer { lock.unlock() }
        guard let slot = index[id], var transaction = ring[slot] else { return }
        body(&transaction)
        ring[slot] = transaction
    }

    /// 标记响应到达（首字节时刻）。
    func markFirstByte(_ id: UUID) {
        let now = Date()
        update(id) { if $0.firstByteAt == nil { $0.firstByteAt = now } }
    }

    /// 结束事务。
    func finish(_ id: UUID, response: HTTPTransaction.Response?,
                bytesUp: UInt64, bytesDown: UInt64, error: String? = nil) {
        let now = Date()
        update(id) {
            if let response { $0.response = response }
            $0.bytesUp = bytesUp
            $0.bytesDown = bytesDown
            $0.error = error
            $0.endedAt = now
        }
    }

    // MARK: - 读取

    var totalCount: Int {
        lock.lock(); defer { lock.unlock() }
        return count
    }

    /// 按时间顺序（旧→新）取出全部事务的快照。
    func all() -> [HTTPTransaction] {
        lock.lock(); defer { lock.unlock() }
        var out: [HTTPTransaction] = []
        out.reserveCapacity(count)
        for i in 0..<count {
            if let transaction = ring[(head + i) % capacity] {
                out.append(transaction)
            }
        }
        return out
    }

    /// 只取进行中的（未结束）事务（直接在锁内筛选，避免拷贝整个环形数组）。
    func active() -> [HTTPTransaction] {
        lock.lock(); defer { lock.unlock() }
        var out: [HTTPTransaction] = []
        for i in 0..<count {
            if let transaction = ring[(head + i) % capacity], !transaction.isComplete {
                out.append(transaction)
            }
        }
        return out
    }

    /// 按 id 取一条事务。抓包落盘时要把「已完成」的事务交给 CaptureRecorder，
    /// 而引擎手里只有 id。
    func transaction(_ id: UUID) -> HTTPTransaction? {
        lock.lock(); defer { lock.unlock() }
        guard let slot = index[id] else { return nil }
        return ring[slot]
    }

    func reset() {
        lock.lock(); defer { lock.unlock() }
        ring = Array(repeating: nil, count: capacity)
        index.removeAll(keepingCapacity: true)
        head = 0
        count = 0
    }

    /// 按时间顺序只取最近 `limit` 条事务，避免 UI 快照拷贝整张 1000 条环形表。
    private func recent(limit: Int) -> [HTTPTransaction] {
        let takeLimit = max(1, limit)
        lock.lock(); defer { lock.unlock() }
        let take = min(count, takeLimit)
        let startOffset = count - take
        var out: [HTTPTransaction] = []
        out.reserveCapacity(take)
        for i in startOffset..<count {
            if let transaction = ring[(head + i) % capacity] {
                out.append(transaction)
            }
        }
        return out
    }

    // MARK: - 交给界面的字典形式

    /// 转换成 `state.json` 能直接编码的结构。
    ///
    /// 时间统一用 Unix 秒（Double），而不是格式化字符串：界面需要自己算
    /// 「距今多久」，字符串要么重复解析、要么时区出错。
    func snapshot(limit: Int = 300) -> [[String: Any]] {
        let transactions = recent(limit: limit)
        return transactions.map { transaction in
            var dict: [String: Any] = [
                "id": transaction.id.uuidString,
                "connectionID": transaction.connectionID.uuidString,
                "sequence": transaction.sequence,
                "method": transaction.request.method,
                "scheme": transaction.request.scheme,
                "host": transaction.request.host,
                "port": Int(transaction.request.port),
                "path": transaction.request.path,
                "startedAt": transaction.startedAt.timeIntervalSince1970,
                "bytesUp": Int(transaction.bytesUp),
                "bytesDown": Int(transaction.bytesDown),
            ]
            if let streamID = transaction.streamID { dict["streamID"] = Int(streamID) }
            if let ua = transaction.request.userAgent { dict["userAgent"] = ua }
            if let ended = transaction.endedAt { dict["endedAt"] = ended.timeIntervalSince1970 }
            if let duration = transaction.durationMs { dict["durationMs"] = duration }
            if let ttfb = transaction.ttfbMs { dict["ttfbMs"] = ttfb }
            if let rule = transaction.rule { dict["rule"] = rule }
            if let policy = transaction.policy { dict["policy"] = policy }
            if let error = transaction.error { dict["error"] = error }
            if let response = transaction.response {
                dict["status"] = response.status
                if let type = response.contentType { dict["contentType"] = type }
                if let length = response.declaredLength { dict["contentLength"] = length }
                dict["chunked"] = response.isChunked
            }
            if !transaction.notes.isEmpty { dict["notes"] = transaction.notes }
            return dict
        }
    }
}
