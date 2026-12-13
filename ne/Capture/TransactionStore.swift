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

    /// 是否把正文存进内存预览。关闭时 `storePreview` 只存头，正文置 nil，
    /// 但原始大小仍照入参记录。
    var previewBodyEnabled: Bool = false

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
        /// 请求/响应 trailers（已脱敏）。旧调用点不传时为空数组。
        var requestTrailers: [HeaderField] = []
        var responseTrailers: [HeaderField] = []
        /// WebSocket 帧与消息旁路记录。旧调用点不传时为空数组。
        var wsFrames: [WSFrameRecord] = []
        var wsMessages: [WSMessageRecord] = []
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
    ///
    /// 首次 `begin` 才分配：`HTTPTransaction` 内联 552 字节，1000 项固定占
    /// 约 0.5 MiB。MITM 未启用时的运行时事务表、没有明文 HTTP 预览的共享表
    /// 都可能整个生命周期不写入，不该为容量预占这份内存。空表时 `count == 0`，
    /// 所有读取路径都只按 `count` / `index` 取值，不会访问 `ring`。
    private var ring: [HTTPTransaction?] = []
    private var head = 0        // 最旧一条的位置
    private var count = 0
    /// id → 环形下标。更新状态时不必线性扫描。
    private var index: [UUID: Int] = [:]

    /// 轻量预览缓存（受条数与总字节预算保护，FIFO 淘汰）。
    private var previews: [UUID: PreviewEntry] = [:]
    private var previewOrder: [UUID] = []
    private var previewOrderHead = 0
    private var previewTotalBytes = 0

    /// 每次写入/更新自增版本号，供 `snapshotJSONData` 缓存与 App 侧增量跳过。
    private var revision: UInt64 = 0
    private var cachedSnapshotRev: UInt64 = 0
    private var cachedSnapshotLimit = 0
    private var cachedSnapshotData: Data?

    init(capacity: Int = TransactionStore.defaultCapacity,
         previewMaxEntries: Int = TransactionStore.defaultPreviewMaxEntries,
         previewSingleBodyLimit: Int = TransactionStore.defaultPreviewSingleBodyLimit,
         previewMaxTotalBytes: Int = TransactionStore.defaultPreviewMaxTotalBytes) {
        self.capacity = max(1, capacity)
        self.previewMaxEntries = max(1, previewMaxEntries)
        self.previewSingleBodyLimit = max(1, previewSingleBodyLimit)
        self.previewMaxTotalBytes = max(1, previewMaxTotalBytes)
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
        if ring.isEmpty {
            ring = Array(repeating: nil, count: capacity)
            index.reserveCapacity(capacity)
        }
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
        revision &+= 1
        return transaction.id
    }

    /// 按 id 修改一条事务。已被淘汰时静默忽略——晚到的状态更新不该
    /// 让数据面报错。
    func update(_ id: UUID, _ body: (inout HTTPTransaction) -> Void) {
        lock.lock(); defer { lock.unlock() }
        guard let slot = index[id], var transaction = ring[slot] else { return }
        body(&transaction)
        ring[slot] = transaction
        revision &+= 1
    }

    /// 标记响应到达（首字节时刻）。
    func markFirstByte(_ id: UUID) {
        let now = Date()
        update(id) { if $0.firstByteAt == nil { $0.firstByteAt = now } }
    }

    /// 结束事务。`endedAt` 可选，供明文 HTTP 嗅探器在响应体完整接收时提前定格结束时刻，避免把 Keep-Alive 空闲保活计入事务耗时。
    func finish(_ id: UUID, response: HTTPTransaction.Response?,
                bytesUp: UInt64, bytesDown: UInt64, error: String? = nil,
                endedAt: Date? = nil) {
        let now = endedAt ?? Date()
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
        requestTrailers: [(name: String, value: String)] = [],
        responseTrailers: [(name: String, value: String)] = [],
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
        wsFrames: [WSFrameRecord] = [],
        wsMessages: [WSMessageRecord] = [],
        headerPolicy: HeaderPolicy = HeaderPolicy(enabled: true, maskSensitive: true)
    ) {
        var redactedSet: Set<String> = []
        let sanitizedReq = Self.sanitizeHeaders(requestHeaders, policy: headerPolicy, redacted: &redactedSet)
        let sanitizedResp = Self.sanitizeHeaders(responseHeaders, policy: headerPolicy, redacted: &redactedSet)
        let sanitizedReqTrailers = Self.sanitizeHeaders(requestTrailers, policy: headerPolicy, redacted: &redactedSet)
        let sanitizedRespTrailers = Self.sanitizeHeaders(responseTrailers, policy: headerPolicy, redacted: &redactedSet)

        let bodyEnabled = previewBodyEnabled
        let bodyLimit = previewSingleBodyLimit
        var reqBodySlice: Data?
        let reqOrig: Int
        var reqTrunc: Bool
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
        if !bodyEnabled {
            reqBodySlice = nil
            reqTrunc = reqOrig > 0
        }

        var respBodySlice: Data?
        let respOrig: Int
        var respTrunc: Bool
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
        if !bodyEnabled {
            respBodySlice = nil
            respTrunc = respOrig > 0
        }

        let headerBytes = sanitizedReq.reduce(0) { $0 + $1.name.utf8.count + $1.value.utf8.count + 4 }
            + sanitizedResp.reduce(0) { $0 + $1.name.utf8.count + $1.value.utf8.count + 4 }
            + sanitizedReqTrailers.reduce(0) { $0 + $1.name.utf8.count + $1.value.utf8.count + 4 }
            + sanitizedRespTrailers.reduce(0) { $0 + $1.name.utf8.count + $1.value.utf8.count + 4 }
        let wsBytes = wsFrames.reduce(0) { $0 + $1.payload.count + 32 }
            + wsMessages.reduce(0) { $0 + $1.payload.count + 32 }
        let estimated = headerBytes + (reqBodySlice?.count ?? 0) + (respBodySlice?.count ?? 0) + wsBytes

        var entry = PreviewEntry(
            requestHeaders: sanitizedReq,
            responseHeaders: sanitizedResp,
            requestTrailers: sanitizedReqTrailers,
            responseTrailers: sanitizedRespTrailers,
            wsFrames: wsFrames,
            wsMessages: wsMessages,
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
        // 单条本身就超过总预算时，降级为仅保留头（若连头都超预算则放弃缓存，避免清空旧缓存）。
        if entry.estimatedBytes > previewMaxTotalBytes {
            let headerOnlyBytes = max(1, headerBytes)
            if headerOnlyBytes > previewMaxTotalBytes {
                return
            }
            entry = PreviewEntry(
                requestHeaders: sanitizedReq,
                responseHeaders: sanitizedResp,
                requestTrailers: sanitizedReqTrailers,
                responseTrailers: sanitizedRespTrailers,
                redactedNames: entry.redactedNames,
                requestBody: nil,
                requestBodyOriginalSize: reqOrig,
                requestBodyTruncated: reqOrig > 0,
                requestContentType: requestContentType,
                requestContentEncoding: requestContentEncoding,
                requestChunked: requestChunked,
                responseBody: nil,
                responseBodyOriginalSize: respOrig,
                responseBodyTruncated: respOrig > 0,
                responseContentType: responseContentType,
                responseContentEncoding: responseContentEncoding,
                responseChunked: responseChunked,
                estimatedBytes: headerOnlyBytes
            )
        }
        previews[id] = entry
        previewOrder.append(id)
        previewTotalBytes += entry.estimatedBytes
        evictPreviewsIfNeededLocked()
        revision &+= 1
    }

    private func evictPreviewsIfNeededLocked() {
        while (previewOrder.count - previewOrderHead) > previewMaxEntries || previewTotalBytes > previewMaxTotalBytes {
            guard previewOrderHead < previewOrder.count else { break }
            let oldest = previewOrder[previewOrderHead]
            previewOrderHead += 1
            if let removed = previews.removeValue(forKey: oldest) {
                previewTotalBytes = max(0, previewTotalBytes - removed.estimatedBytes)
            }
        }
        compactPreviewOrderIfNeededLocked()
    }

    private func removePreviewLocked(_ id: UUID) {
        guard let removed = previews.removeValue(forKey: id) else { return }
        previewTotalBytes = max(0, previewTotalBytes - removed.estimatedBytes)
        if let pos = previewOrder[previewOrderHead...].firstIndex(of: id) {
            previewOrder.remove(at: pos)
        }
    }

    private func compactPreviewOrderIfNeededLocked() {
        if previewOrderHead >= previewOrder.count {
            previewOrder.removeAll(keepingCapacity: true)
            previewOrderHead = 0
        } else if previewOrderHead >= 64 && previewOrderHead * 2 >= previewOrder.count {
            previewOrder.removeFirst(previewOrderHead)
            previewOrderHead = 0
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
            let lower = field.name.lowercased()
            let shouldMask = policy.maskSensitive && policy.isSensitive(name: field.name)
            let storedValue = shouldMask ? "***" : field.value
            total += field.name.utf8.count + storedValue.utf8.count + 4
            if total > policy.maxBytes { break }
            if shouldMask {
                redacted.insert(lower)
            }
            out.append(HeaderField(name: field.name, value: storedValue))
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
        ring = []
        index.removeAll(keepingCapacity: true)
        previews.removeAll(keepingCapacity: true)
        previewOrder.removeAll(keepingCapacity: true)
        previewOrderHead = 0
        previewTotalBytes = 0
        head = 0
        count = 0
        revision &+= 1
        cachedSnapshotRev = 0
        cachedSnapshotData = nil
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

    /// 返回带版本号的实时事务快照 JSON（支持 `sinceRevision` 零拷贝跳过未变更响应，并按 revision 缓存序列化字节）。
    func snapshotJSONData(limit: Int = 200, sinceRevision: UInt64? = nil) -> Data {
        let takeLimit = max(1, limit)
        lock.lock()
        let rev = revision
        if let sinceRevision, sinceRevision == rev {
            lock.unlock()
            return Data("{\"unchanged\":true,\"revision\":\(rev)}".utf8)
        }
        if cachedSnapshotRev == rev && cachedSnapshotLimit == takeLimit, let cached = cachedSnapshotData {
            lock.unlock()
            return cached
        }
        let take = min(count, takeLimit)
        let startOffset = count - take
        var items: [[String: Any]] = []
        items.reserveCapacity(take)
        for i in startOffset..<count {
            if let transaction = ring[(head + i) % capacity] {
                var dict = Self.baseDict(for: transaction)
                dict["hasPreview"] = (previews[transaction.id] != nil)
                items.append(dict)
            }
        }
        lock.unlock()

        let envelope: [String: Any] = ["revision": rev, "items": items]
        let data = (try? JSONSerialization.data(withJSONObject: envelope))
            ?? Data("{\"revision\":\(rev),\"items\":[]}".utf8)

        lock.lock()
        if revision == rev {
            cachedSnapshotRev = rev
            cachedSnapshotLimit = takeLimit
            cachedSnapshotData = data
        }
        lock.unlock()
        return data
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
            dict["requestTrailers"] = entry.requestTrailers.map { ["name": $0.name, "value": $0.value] }
            dict["responseTrailers"] = entry.responseTrailers.map { ["name": $0.name, "value": $0.value] }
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
            if !entry.wsFrames.isEmpty {
                dict["wsFrames"] = Self.wsFrameDicts(entry.wsFrames)
            }
            if !entry.wsMessages.isEmpty {
                dict["wsMessages"] = Self.wsMessageDicts(entry.wsMessages)
            }
        } else if !transaction.wsFrames.isEmpty || !transaction.wsMessages.isEmpty {
            dict["wsFrames"] = Self.wsFrameDicts(transaction.wsFrames)
            dict["wsMessages"] = Self.wsMessageDicts(transaction.wsMessages)
        }
        if entry == nil, !transaction.requestTrailers.isEmpty || !transaction.responseTrailers.isEmpty {
            // 预览未落时（如响应 trailers 先于引擎收尾到达）直接脱敏事务字段，
            // 避免详情页暂时看不到 trailers。
            var redacted: Set<String> = []
            let policy = HeaderPolicy(enabled: true, maskSensitive: true)
            let reqT = Self.sanitizeHeaders(
                transaction.requestTrailers.map { (name: $0.name, value: $0.value) },
                policy: policy, redacted: &redacted)
            let respT = Self.sanitizeHeaders(
                transaction.responseTrailers.map { (name: $0.name, value: $0.value) },
                policy: policy, redacted: &redacted)
            dict["requestTrailers"] = reqT.map { ["name": $0.name, "value": $0.value] }
            dict["responseTrailers"] = respT.map { ["name": $0.name, "value": $0.value] }
            dict["redactedNames"] = Array(redacted).sorted()
        }
        return dict
    }

    static func wsFrameDicts(_ frames: [WSFrameRecord]) -> [[String: Any]] {
        frames.map { frame in
            [
                "direction": frame.direction.rawValue,
                "offsetMs": frame.offsetMs,
                "opcode": frame.opcode,
                "fin": frame.fin,
                "rsv1": frame.rsv1,
                "payloadBase64": frame.payload.base64EncodedString(),
                "payloadSize": frame.originalSize,
                "truncated": frame.truncated,
            ]
        }
    }

    static func wsMessageDicts(_ messages: [WSMessageRecord]) -> [[String: Any]] {
        messages.map { message in
            [
                "direction": message.direction.rawValue,
                "offsetMs": message.offsetMs,
                "opcode": message.opcode,
                "payloadBase64": message.payload.base64EncodedString(),
                "payloadSize": message.originalSize,
                "compressed": message.compressed,
                "truncated": message.truncated,
            ]
        }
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
            "path": SensitiveData.maskedURLPath(transaction.request.path),
            "url": SensitiveData.maskedURLPath(transaction.request.url),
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
        if let group = transaction.group { dict["group"] = group }
        if let policy = transaction.policy { dict["policy"] = policy }
        if let localAddress = transaction.localAddress { dict["localAddress"] = localAddress }
        if let remoteAddress = transaction.remoteAddress { dict["remoteAddress"] = remoteAddress }
        if let country = transaction.country { dict["country"] = country }
        if let error = transaction.error { dict["error"] = error }
        if let response = transaction.response {
            dict["status"] = response.status
            if let type = response.contentType { dict["contentType"] = type }
            if let length = response.declaredLength { dict["contentLength"] = length }
            dict["chunked"] = response.isChunked
        }
        if !transaction.notes.isEmpty { dict["notes"] = transaction.notes }
        if let operation = transaction.graphqlOperation { dict["graphqlOperation"] = operation }
        if let processName = transaction.processName { dict["processName"] = processName }
        if let processPath = transaction.processPath { dict["processPath"] = processPath }
        if let processPid = transaction.processPid { dict["processPid"] = Int(processPid) }
        if !transaction.requestTrailers.isEmpty {
            dict["requestTrailerCount"] = transaction.requestTrailers.count
        }
        if !transaction.responseTrailers.isEmpty {
            dict["responseTrailerCount"] = transaction.responseTrailers.count
        }
        return dict
    }
}

/// 明文 HTTP/1.x 连接的零侵入被动旁路解析器：
/// 对 L4 直连/代理连接的首个 HTTP/1.x 请求与响应头 + 前 128 KiB 正文做轻量预览抓取，
/// 写入 `TransactionStore`，遇到 TLS (`0x16 0x03`) 或非 HTTP 字节流在 O(1) 内快速退出。
final class PlainHTTPPreviewTap: @unchecked Sendable {
    typealias HTTPInfoCallback = @Sendable (
        _ txID: String,
        _ method: String,
        _ url: String,
        _ status: Int?,
        _ contentType: String?
    ) -> Void

    private let store: TransactionStore
    private let connectionID: UUID
    private let defaultHost: String
    private let defaultPort: UInt16
    private let rule: String?
    private let group: String?
    private let policy: String?
    private let localAddress: String?
    private let remoteAddress: String?
    private let country: String?
    private let headerPolicy: HeaderPolicy
    private let bodyPreviewEnabled: Bool
    private let onHTTPInfo: HTTPInfoCallback

    private let lock = NSLock()
    private var aborted = false
    private var reqDone = false
    private var respDone = false

    private var reqHeadBuf = Data()
    private var reqHead: HTTP1Request?
    private var reqBodyBuf = Data()
    private var reqBodySeen = 0
    private var reqBodyLimit: Int?

    private var respHeadBuf = Data()
    private var respHead: HTTP1ResponseHead?
    private var respBodyBuf = Data()
    private var respBodySeen = 0
    private var respBodyLimit: Int?
    /// HTTP 响应体真正收完的时刻（区别于底层 TCP Keep-Alive 断开的时刻）。
    private var respCompletedAt: Date?

    private var transactionID: UUID?

    private static let bodyPreviewCap = TransactionStore.defaultPreviewSingleBodyLimit

    init(
        store: TransactionStore = .shared,
        connectionID: UUID = UUID(),
        host: String,
        port: UInt16,
        rule: String? = nil,
        group: String? = nil,
        policy: String? = nil,
        localAddress: String? = nil,
        remoteAddress: String? = nil,
        country: String? = nil,
        headerPolicy: HeaderPolicy = HeaderPolicy(enabled: true, maskSensitive: true),
        bodyPreviewEnabled: Bool,
        onHTTPInfo: @escaping HTTPInfoCallback
    ) {
        self.store = store
        self.connectionID = connectionID
        self.defaultHost = host
        self.defaultPort = port
        self.rule = rule
        self.group = group
        self.policy = policy
        self.localAddress = localAddress
        self.remoteAddress = remoteAddress
        self.country = country
        self.headerPolicy = headerPolicy
        self.bodyPreviewEnabled = bodyPreviewEnabled
        self.onHTTPInfo = onHTTPInfo
    }

    var isAborted: Bool {
        lock.lock(); defer { lock.unlock() }
        return aborted
    }

    /// 喂入客户端→服务端载荷。返回 false 表示无需继续投递客户端数据。
    @discardableResult
    func feedClient(_ data: Data) -> Bool {
        guard !data.isEmpty else { return true }
        var callbackInfo: (String, String, String)?
        var shouldContinue = true

        lock.lock()
        if aborted || reqDone {
            shouldContinue = false
            lock.unlock()
            return shouldContinue
        }

        if reqHead == nil {
            if reqHeadBuf.isEmpty {
                // 快速剔除 TLS ClientHello (0x16 0x03) 或明显二进制首包
                let first = data[data.startIndex]
                if first == 0x16 || first < 0x41 || first > 0x5A {
                    aborted = true
                    lock.unlock()
                    return false
                }
            }
            reqHeadBuf.append(data)
            switch HTTP1HeadParser.parseRequest(reqHeadBuf) {
            case .needMore:
                lock.unlock()
                return true
            case .malformed:
                aborted = true
                reqHeadBuf.removeAll(keepingCapacity: false)
                lock.unlock()
                return false
            case .request(let head):
                reqHead = head
                let declared = head.value("Content-Length").flatMap(Int.init)
                if let declared, declared >= 0 {
                    reqBodyLimit = declared
                }
                let trailing: Data = reqHeadBuf.count > head.headLength
                    ? Data(reqHeadBuf[reqHeadBuf.index(reqHeadBuf.startIndex, offsetBy: head.headLength)...])
                    : Data()
                reqHeadBuf.removeAll(keepingCapacity: false)

                let reqHost = head.host ?? defaultHost
                let reqPort: UInt16 = {
                    if let raw = head.value("Host") {
                        let parts = raw.split(separator: ":", maxSplits: 1)
                        if parts.count == 2, let p = UInt16(parts[1]) { return p }
                    }
                    return defaultPort
                }()
                let reqPath: String = {
                    if let r = head.target.range(of: "://") {
                        let rest = head.target[r.upperBound...]
                        if let slash = rest.firstIndex(of: "/") { return String(rest[slash...]) }
                        return "/"
                    }
                    return head.target
                }()
                let snapshot = HTTPTransaction.Request(
                    method: head.method,
                    scheme: "http",
                    host: reqHost,
                    port: reqPort,
                    path: reqPath,
                    userAgent: head.userAgent,
                    declaredBodyLength: declared
                )
                let txID = store.begin(connectionID: connectionID, sequence: 0, request: snapshot)
                transactionID = txID
                let connRule = rule
                let connGroup = group
                let connPolicy = policy
                let connLocal = localAddress
                let connRemote = remoteAddress
                let connCountry = country
                store.update(txID) {
                    $0.rule = connRule
                    $0.group = connGroup
                    $0.policy = connPolicy
                    $0.localAddress = connLocal
                    $0.remoteAddress = connRemote
                    $0.country = connCountry
                }
                if !trailing.isEmpty {
                    appendRequestBodyLocked(trailing)
                } else if declared == 0 {
                    reqDone = true
                }
                let reqHeaders = head.headers.map { (name: $0.name, value: $0.value) }
                store.storePreview(
                    txID,
                    requestHeaders: reqHeaders,
                    responseHeaders: [],
                    requestBody: bodyPreviewEnabled && reqBodySeen > 0 ? reqBodyBuf : nil,
                    requestBodyOriginalSize: reqBodySeen,
                    requestContentType: head.value("Content-Type"),
                    requestContentEncoding: head.value("Content-Encoding"),
                    requestChunked: head.value("Transfer-Encoding")?.lowercased().contains("chunked") == true,
                    headerPolicy: headerPolicy
                )
                callbackInfo = (txID.uuidString, head.method, snapshot.url)
                shouldContinue = !reqDone
            }
        } else {
            appendRequestBodyLocked(data)
            if reqDone, let txID = transactionID, let head = reqHead {
                storePreviewLocked(txID: txID, reqHead: head)
            }
            shouldContinue = !reqDone
        }
        lock.unlock()

        if let (txStr, method, url) = callbackInfo {
            onHTTPInfo(txStr, method, url, nil, nil)
        }
        return shouldContinue
    }

    /// 喂入服务端→客户端载荷。返回 false 表示无需继续投递服务端数据。
    @discardableResult
    func feedServer(_ data: Data) -> Bool {
        guard !data.isEmpty else { return true }
        var callbackInfo: (String, String, String, Int, String?)?
        var markFirstByteID: UUID?
        var earlyFinish: (txID: UUID, response: HTTPTransaction.Response, endedAt: Date)?
        var shouldContinue = true

        lock.lock()
        if aborted || respDone {
            lock.unlock()
            return false
        }

        if respHead == nil {
            respHeadBuf.append(data)
            parsingLoop: while true {
                switch HTTP1HeadParser.parseResponseHead(respHeadBuf) {
                case .needMore:
                    lock.unlock()
                    return true
                case .malformed:
                    respDone = true
                    respHeadBuf.removeAll(keepingCapacity: false)
                    lock.unlock()
                    return false
                case .response(let head):
                    if head.status >= 100 && head.status < 200 && head.status != 101 {
                        let split = respHeadBuf.index(respHeadBuf.startIndex, offsetBy: head.headLength)
                        respHeadBuf = split < respHeadBuf.endIndex ? Data(respHeadBuf[split...]) : Data()
                        continue parsingLoop
                    }
                    respHead = head
                    if let len = head.declaredLength, len >= 0 {
                        respBodyLimit = len
                    }
                    let trailing: Data = respHeadBuf.count > head.headLength
                        ? Data(respHeadBuf[respHeadBuf.index(respHeadBuf.startIndex, offsetBy: head.headLength)...])
                        : Data()
                    respHeadBuf.removeAll(keepingCapacity: false)

                    if let txID = transactionID {
                        markFirstByteID = txID
                    }
                    let isBodylessResponse = head.status == 204
                        || head.status == 304
                        || reqHead?.method.uppercased() == "HEAD"
                        || head.declaredLength == 0
                    if head.status == 101 || isBodylessResponse {
                        respDone = true
                        if isBodylessResponse && respCompletedAt == nil {
                            respCompletedAt = Date()
                        }
                    } else if !trailing.isEmpty {
                        appendResponseBodyLocked(trailing)
                    }
                    if let txID = transactionID, let reqHead {
                        storePreviewLocked(txID: txID, reqHead: reqHead)
                        let url = reqHead.fullURL(scheme: "http") ?? "http://\(defaultHost)"
                        callbackInfo = (txID.uuidString, reqHead.method, url, head.status, head.contentType)
                        if let completedAt = respCompletedAt {
                            earlyFinish = (
                                txID,
                                HTTPTransaction.Response(
                                    status: head.status,
                                    contentType: head.contentType,
                                    declaredLength: head.declaredLength,
                                    isChunked: head.isChunked
                                ),
                                completedAt
                            )
                        }
                    }
                    shouldContinue = !respDone
                    break parsingLoop
                }
            }
        } else {
            appendResponseBodyLocked(data)
            if respDone, let txID = transactionID, let reqHead {
                storePreviewLocked(txID: txID, reqHead: reqHead)
                if let completedAt = respCompletedAt, let head = respHead {
                    earlyFinish = (
                        txID,
                        HTTPTransaction.Response(
                            status: head.status,
                            contentType: head.contentType,
                            declaredLength: head.declaredLength,
                            isChunked: head.isChunked
                        ),
                        completedAt
                    )
                }
            }
            shouldContinue = !respDone
        }
        lock.unlock()

        if let txID = markFirstByteID {
            store.markFirstByte(txID)
        }
        if let ef = earlyFinish {
            store.update(ef.txID) {
                $0.response = ef.response
                if $0.endedAt == nil {
                    $0.endedAt = ef.endedAt
                }
            }
        }
        if let (txStr, method, url, status, ct) = callbackInfo {
            onHTTPInfo(txStr, method, url, status, ct)
        }
        return shouldContinue
    }

    func finish(bytesUp: UInt64, bytesDown: UInt64, error: String? = nil) {
        lock.lock()
        guard !aborted, let txID = transactionID, let reqHead else {
            lock.unlock()
            return
        }
        storePreviewLocked(txID: txID, reqHead: reqHead)
        let responseSnap = respHead.map {
            HTTPTransaction.Response(
                status: $0.status,
                contentType: $0.contentType,
                declaredLength: $0.declaredLength,
                isChunked: $0.isChunked
            )
        }
        let completedAt = respCompletedAt
        lock.unlock()

        store.finish(txID, response: responseSnap, bytesUp: bytesUp, bytesDown: bytesDown,
                     error: error, endedAt: completedAt)
    }

    private func appendRequestBodyLocked(_ data: Data) {
        var slice = data
        if let limit = reqBodyLimit {
            let remaining = max(0, limit - reqBodySeen)
            if slice.count > remaining {
                slice = Data(slice.prefix(remaining))
            }
            if reqBodySeen + slice.count >= limit {
                reqDone = true
            }
        }
        reqBodySeen += slice.count
        // 正文预览关闭时只计数不缓冲，originalSize 仍按 seen 报告。
        if bodyPreviewEnabled {
            let room = Self.bodyPreviewCap - reqBodyBuf.count
            if room > 0 && !slice.isEmpty {
                reqBodyBuf.append(slice.prefix(room))
            }
            if reqBodyBuf.count >= Self.bodyPreviewCap {
                reqDone = true
            }
        }
    }

    private func appendResponseBodyLocked(_ data: Data) {
        var slice = data
        if let limit = respBodyLimit {
            let remaining = max(0, limit - respBodySeen)
            if slice.count > remaining {
                slice = Data(slice.prefix(remaining))
            }
            if respBodySeen + slice.count >= limit {
                respDone = true
                if respCompletedAt == nil {
                    respCompletedAt = Date()
                }
            }
        }
        respBodySeen += slice.count
        if bodyPreviewEnabled {
            let room = Self.bodyPreviewCap - respBodyBuf.count
            if room > 0 && !slice.isEmpty {
                respBodyBuf.append(slice.prefix(room))
            }
            if respBodyBuf.count >= Self.bodyPreviewCap {
                respDone = true
            }
        }
    }

    private func storePreviewLocked(txID: UUID, reqHead: HTTP1Request) {
        let reqHeaders = reqHead.headers.map { (name: $0.name, value: $0.value) }
        let respHeaders = (respHead?.headers ?? []).map { (name: $0.name, value: $0.value) }
        store.storePreview(
            txID,
            requestHeaders: reqHeaders,
            responseHeaders: respHeaders,
            requestBody: bodyPreviewEnabled && reqBodySeen > 0 ? reqBodyBuf : nil,
            requestBodyOriginalSize: reqBodySeen,
            requestContentType: reqHead.value("Content-Type"),
            requestContentEncoding: reqHead.value("Content-Encoding"),
            requestChunked: reqHead.value("Transfer-Encoding")?.lowercased().contains("chunked") == true,
            responseBody: bodyPreviewEnabled && respBodySeen > 0 ? respBodyBuf : nil,
            responseBodyOriginalSize: respBodySeen,
            responseContentType: respHead?.contentType,
            responseContentEncoding: respHead?.value("Content-Encoding"),
            responseChunked: respHead?.isChunked ?? false,
            headerPolicy: headerPolicy
        )
    }
}
