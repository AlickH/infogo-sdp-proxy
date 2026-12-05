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

    /// 内存预览预算：最近 200 条、单条 body ≤ 128 KiB、总预览 ≤ 8 MiB、FIFO 淘汰。
    static let defaultPreviewMaxEntries = 200
    static let defaultPreviewSingleBodyLimit = 128 * 1024
    static let defaultPreviewMaxTotalBytes = 8 * 1024 * 1024

    struct PreviewEntry: Equatable {
        let requestHeaders: [HeaderField]
        let responseHeaders: [HeaderField]
        let redactedNames: [String]
        let requestBody: Data?
        let requestBodyOriginalSize: Int
        let requestBodyTruncated: Bool
        let requestContentType: String?
        let requestContentEncoding: String?
        let requestChunked: Bool
        let responseBody: Data?
        let responseBodyOriginalSize: Int
        let responseBodyTruncated: Bool
        let responseContentType: String?
        let responseContentEncoding: String?
        let responseChunked: Bool
        /// 计入内存预算的估算字节数（头 + body）。
        let estimatedBytes: Int
    }

    private let capacity: Int
    private let previewMaxEntries: Int
    private let previewSingleBodyLimit: Int
    private let previewMaxTotalBytes: Int
    private let lock = NSLock()
    /// 固定长度数组，`count` 之前是有效项；淘汰用写指针覆盖。
    private var ring: [HTTPTransaction?]
    private var head = 0        // 最旧一条的位置
    private var count = 0
    /// id → 环形下标。更新状态时不必线性扫描。
    private var index: [UUID: Int] = [:]

    /// 轻量预览缓存（受条数与总字节预算保护，FIFO 淘汰）。
    private var previews: [UUID: PreviewEntry] = [:]
    private var previewOrder: [UUID] = []
    private var previewTotalBytes = 0

    init(capacity: Int = TransactionStore.defaultCapacity,
         previewMaxEntries: Int = TransactionStore.defaultPreviewMaxEntries,
         previewSingleBodyLimit: Int = TransactionStore.defaultPreviewSingleBodyLimit,
         previewMaxTotalBytes: Int = TransactionStore.defaultPreviewMaxTotalBytes) {
        self.capacity = max(1, capacity)
        self.previewMaxEntries = max(1, previewMaxEntries)
        self.previewSingleBodyLimit = max(1, previewSingleBodyLimit)
        self.previewMaxTotalBytes = max(1, previewMaxTotalBytes)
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
            // 满了：覆盖最旧的一条，并把它的 id 从索引与预览缓存里摘掉
            slot = head
            if let evicted = ring[slot] {
                index.removeValue(forKey: evicted.id)
                removePreviewLocked(evicted.id)
            }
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

    /// 写入内存轻量预览（请求/响应头 + 前 128 KiB body）。
    ///
    /// 即使未开启磁盘抓包也会调用，以便主 App「最近请求」页实时点选查看。
    /// Header 复用 `HeaderPolicy` 的敏感头脱敏策略；超过 200 条或总预算 8 MiB 时按 FIFO 淘汰。
    func storePreview(
        _ id: UUID,
        requestHeaders: [(name: String, value: String)],
        responseHeaders: [(name: String, value: String)],
        requestBody: Data? = nil,
        requestBodyOriginalSize: Int = 0,
        requestContentType: String? = nil,
        requestContentEncoding: String? = nil,
        requestChunked: Bool = false,
        responseBody: Data? = nil,
        responseBodyOriginalSize: Int = 0,
        responseContentType: String? = nil,
        responseContentEncoding: String? = nil,
        responseChunked: Bool = false,
        headerPolicy: HeaderPolicy = HeaderPolicy(enabled: true, maskSensitive: true)
    ) {
        var redactedSet: Set<String> = []
        let sanitizedReq = Self.sanitizeHeaders(requestHeaders, policy: headerPolicy, redacted: &redactedSet)
        let sanitizedResp = Self.sanitizeHeaders(responseHeaders, policy: headerPolicy, redacted: &redactedSet)

        let bodyLimit = previewSingleBodyLimit
        let reqBodySlice: Data?
        let reqOrig: Int
        let reqTrunc: Bool
        if let rb = requestBody, !rb.isEmpty {
            reqOrig = max(rb.count, requestBodyOriginalSize)
            if rb.count > bodyLimit {
                reqBodySlice = Data(rb.prefix(bodyLimit))
                reqTrunc = true
            } else {
                reqBodySlice = rb
                reqTrunc = reqOrig > rb.count
            }
        } else {
            reqBodySlice = nil
            reqOrig = requestBodyOriginalSize
            reqTrunc = false
        }

        let respBodySlice: Data?
        let respOrig: Int
        let respTrunc: Bool
        if let sb = responseBody, !sb.isEmpty {
            respOrig = max(sb.count, responseBodyOriginalSize)
            if sb.count > bodyLimit {
                respBodySlice = Data(sb.prefix(bodyLimit))
                respTrunc = true
            } else {
                respBodySlice = sb
                respTrunc = respOrig > sb.count
            }
        } else {
            respBodySlice = nil
            respOrig = responseBodyOriginalSize
            respTrunc = false
        }

        let headerBytes = sanitizedReq.reduce(0) { $0 + $1.name.utf8.count + $1.value.utf8.count + 4 }
            + sanitizedResp.reduce(0) { $0 + $1.name.utf8.count + $1.value.utf8.count + 4 }
        let estimated = headerBytes + (reqBodySlice?.count ?? 0) + (respBodySlice?.count ?? 0)

        let entry = PreviewEntry(
            requestHeaders: sanitizedReq,
            responseHeaders: sanitizedResp,
            redactedNames: Array(redactedSet).sorted(),
            requestBody: reqBodySlice,
            requestBodyOriginalSize: reqOrig,
            requestBodyTruncated: reqTrunc,
            requestContentType: requestContentType,
            requestContentEncoding: requestContentEncoding,
            requestChunked: requestChunked,
            responseBody: respBodySlice,
            responseBodyOriginalSize: respOrig,
            responseBodyTruncated: respTrunc,
            responseContentType: responseContentType,
            responseContentEncoding: responseContentEncoding,
            responseChunked: responseChunked,
            estimatedBytes: max(1, estimated)
        )

        lock.lock(); defer { lock.unlock() }
        guard index[id] != nil else { return }
        if previews[id] != nil {
            removePreviewLocked(id)
        }
        // 单条本身就超过总预算时，清掉旧缓存后仅保留头（不撑破预算）
        previews[id] = entry
        previewOrder.append(id)
        previewTotalBytes += entry.estimatedBytes
        evictPreviewsIfNeededLocked()
    }

    private func evictPreviewsIfNeededLocked() {
        while previewOrder.count > previewMaxEntries || previewTotalBytes > previewMaxTotalBytes {
            guard !previewOrder.isEmpty else { break }
            // 若只剩 1 条且单条超过总预算，也允许弹出以严格守住预算上限
            let oldest = previewOrder.removeFirst()
            if let removed = previews.removeValue(forKey: oldest) {
                previewTotalBytes = max(0, previewTotalBytes - removed.estimatedBytes)
            }
        }
    }

    private func removePreviewLocked(_ id: UUID) {
        guard let removed = previews.removeValue(forKey: id) else { return }
        previewTotalBytes = max(0, previewTotalBytes - removed.estimatedBytes)
        if let pos = previewOrder.firstIndex(of: id) {
            previewOrder.remove(at: pos)
        }
    }

    private static func sanitizeHeaders(
        _ fields: [(name: String, value: String)],
        policy: HeaderPolicy,
        redacted: inout Set<String>
    ) -> [HeaderField] {
        var total = 0
        var out: [HeaderField] = []
        out.reserveCapacity(fields.count)
        for field in fields {
            total += field.name.utf8.count + field.value.utf8.count + 4
            if total > policy.maxBytes { break }
            if policy.maskSensitive {
                let lower = field.name.lowercased()
                if policy.sensitiveNames.contains(lower) {
                    out.append(HeaderField(name: field.name, value: "***"))
                    redacted.insert(lower)
                    continue
                }
            }
            out.append(HeaderField(name: field.name, value: field.value))
        }
        return out
    }

    // MARK: - 读取

    var totalCount: Int {
        lock.lock(); defer { lock.unlock() }
        return count
    }

    /// 当前预览缓存条目数（供自检与监控）。
    var previewCount: Int {
        lock.lock(); defer { lock.unlock() }
        return previews.count
    }

    /// 当前预览缓存占用总字节（供自检与监控）。
    var previewMemoryBytes: Int {
        lock.lock(); defer { lock.unlock() }
        return previewTotalBytes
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

    /// 按 id 取内存预览条目。
    func preview(_ id: UUID) -> PreviewEntry? {
        lock.lock(); defer { lock.unlock() }
        return previews[id]
    }

    func reset() {
        lock.lock(); defer { lock.unlock() }
        ring = Array(repeating: nil, count: capacity)
        index.removeAll(keepingCapacity: true)
        previews.removeAll(keepingCapacity: true)
        previewOrder.removeAll(keepingCapacity: true)
        previewTotalBytes = 0
        head = 0
        count = 0
    }

    /// 按时间顺序只取最近 `limit` 条事务，避免 UI 快照拷贝整张 1000 条环形表。
    private func recent(limit: Int) -> [(HTTPTransaction, Bool)] {
        let takeLimit = max(1, limit)
        lock.lock(); defer { lock.unlock() }
        let take = min(count, takeLimit)
        let startOffset = count - take
        var out: [(HTTPTransaction, Bool)] = []
        out.reserveCapacity(take)
        for i in startOffset..<count {
            if let transaction = ring[(head + i) % capacity] {
                out.append((transaction, previews[transaction.id] != nil))
            }
        }
        return out
    }

    // MARK: - 交给界面的字典形式

    /// 转换成 `state.json` / IPC 能直接编码的结构。
    ///
    /// 时间统一用 Unix 秒（Double），而不是格式化字符串：界面需要自己算
    /// 「距今多久」，字符串要么重复解析、要么时区出错。
    func snapshot(limit: Int = 300) -> [[String: Any]] {
        let items = recent(limit: limit)
        return items.map { (transaction, hasPreview) in
            var dict = Self.baseDict(for: transaction)
            dict["hasPreview"] = hasPreview
            return dict
        }
    }

    /// 按需返回单条事务的完整详情（含脱敏请求/响应头与 base64 预览正文）。
    func detailSnapshot(_ id: UUID) -> [String: Any]? {
        lock.lock()
        guard let slot = index[id], let transaction = ring[slot] else {
            lock.unlock()
            return nil
        }
        let entry = previews[id]
        lock.unlock()

        var dict = Self.baseDict(for: transaction)
        dict["hasPreview"] = (entry != nil)
        if let entry {
            dict["requestHeaders"] = entry.requestHeaders.map { ["name": $0.name, "value": $0.value] }
            dict["responseHeaders"] = entry.responseHeaders.map { ["name": $0.name, "value": $0.value] }
            dict["redactedNames"] = entry.redactedNames
            if let rb = entry.requestBody {
                dict["requestBodyBase64"] = rb.base64EncodedString()
                dict["requestBodySize"] = rb.count
            }
            dict["requestBodyOriginalSize"] = entry.requestBodyOriginalSize
            dict["requestBodyTruncated"] = entry.requestBodyTruncated
            if let ct = entry.requestContentType { dict["requestContentType"] = ct }
            if let ce = entry.requestContentEncoding { dict["requestContentEncoding"] = ce }
            dict["requestChunked"] = entry.requestChunked

            if let sb = entry.responseBody {
                dict["responseBodyBase64"] = sb.base64EncodedString()
                dict["responseBodySize"] = sb.count
            }
            dict["responseBodyOriginalSize"] = entry.responseBodyOriginalSize
            dict["responseBodyTruncated"] = entry.responseBodyTruncated
            if let ct = entry.responseContentType { dict["responseContentType"] = ct }
            if let ce = entry.responseContentEncoding { dict["responseContentEncoding"] = ce }
            dict["responseChunked"] = entry.responseChunked
        }
        return dict
    }

    private static func baseDict(for transaction: HTTPTransaction) -> [String: Any] {
        var dict: [String: Any] = [
            "id": transaction.id.uuidString,
            "connectionID": transaction.connectionID.uuidString,
            "sequence": transaction.sequence,
            "method": transaction.request.method,
            "scheme": transaction.request.scheme,
            "host": transaction.request.host,
            "port": Int(transaction.request.port),
            "path": transaction.request.path,
            "url": transaction.request.url,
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
