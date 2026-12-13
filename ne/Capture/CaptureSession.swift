import Foundation

/// 一次 HTTP 抓包会话的限额。
///
/// 三项都是硬上限：到任一项就结束会话。0 表示不限。
///
/// 默认值参照 Surge 的会话默认（3 分钟 / 100 请求 / 50 MB）：抓包是排查工具，
/// 不是常开功能；不设上限的会话会把磁盘和内存都吃满，而用户往往忘了停。
struct CaptureLimits: Codable, Equatable {
    /// 时长上限（秒）。
    var seconds: TimeInterval = 180
    /// 请求条数上限。
    var requests: Int = 100
    /// 落盘字节上限。
    var bytes: UInt64 = 50 * 1024 * 1024

    static let unlimited = CaptureLimits(seconds: 0, requests: 0, bytes: 0)

    /// 三项都为 0 时才是不限。
    var isUnlimited: Bool { seconds == 0 && requests == 0 && bytes == 0 }

    /// 校验：负数没有意义，读配置时直接报错而不是悄悄当成 0。
    func validated() -> CaptureLimits? {
        guard seconds >= 0, requests >= 0 else { return nil }
        return self
    }
}

/// 会话结束原因。写进 meta.json，界面据此显示「为什么停了」。
enum CaptureEndReason: String, Codable, Equatable {
    case stopped
    case timeLimit = "time-limit"
    case requestLimit = "request-count-limit"
    case sizeLimit = "size-limit"
    case error
}

/// 会话元数据。落盘成 `meta.json`，进程重启后仍能列出历史会话。
struct CaptureSessionMeta: Codable, Equatable {
    let name: String
    let startedAt: Date
    var endedAt: Date?
    var endReason: CaptureEndReason?
    let limits: CaptureLimits
    var requestCount: Int = 0
    var bytes: UInt64 = 0
    /// 被过滤器排除、没有落盘的条数。界面要能看到「抓了 100 条，另外滤掉 900 条」。
    var filteredCount: Int = 0
}

/// 磁盘抓包会话：开一个目录，按条写 transaction 记录，到限额自动收尾。
///
/// ## 与「最近事务」的分工
///
/// `TransactionStore` 是内存环形缓冲，进程重启就没了；本类是**显式开始/结束**
/// 的落盘会话，用户可以事后翻阅、导出。两者共用 `CaptureFilter` 的语义，
/// 但各自维护自己的过滤结果。
///
/// ## 为什么写入是同步的
///
/// 抓包只在进行中才写，且每条是一次小文件写入；同步写让「写入失败」能被
/// 立刻看到并计入 `droppedCount`，而不是藏在异步队列里悄悄丢。真到高并发
/// 抓包成为瓶颈时再改成批量写——那时需要的是批量，不是异步。
///
/// ## 磁盘布局
///
/// ```text
/// <root>/2026-11-18-235012/
///   meta.json              会话元数据（结束时补 endedAt/endReason）
///   00000001.json          按到达顺序的 transaction 记录
///   ...
/// ```
final class CaptureRecorder: @unchecked Sendable {
    enum AppendOutcome: Equatable {
        /// 已写入。
        case recorded
        /// 被过滤器排除。
        case filtered
        /// 没有进行中的会话。
        case inactive
        /// 本条触发限额，会话已结束。
        case ended(CaptureEndReason)
    }

    private let root: URL
    private let clock: @Sendable () -> Date
    private let filter: CaptureFilter
    private let lock = NSLock()
    private var meta: CaptureSessionMeta?
    private var sequence = 0
    private var directory: URL?

    init(root: URL,
         filter: CaptureFilter = CaptureFilter(),
         clock: @escaping @Sendable () -> Date = Date.init) {
        self.root = root
        self.filter = filter
        self.clock = clock
    }

    /// 当前会话元数据；没有进行中的会话时为 nil。
    var current: CaptureSessionMeta? {
        lock.lock(); defer { lock.unlock() }
        return meta
    }

    /// 开始一个新会话。已有会话时会先按 `stopped` 收尾。
    @discardableResult
    func start(limits: CaptureLimits = CaptureLimits()) throws -> CaptureSessionMeta {
        guard let valid = limits.validated() else { throw CaptureError.invalidLimits }
        // 先收尾当前活动会话，再把上次崩溃遗留的未结束会话补成 error：
        // 顺序反过来会把正在写的会话误判为孤儿。
        stop()
        Self.closeOrphanedSessions(root: root)
        let now = clock()
        // 会话名精确到秒。手动「停止 → 开始」或配置热更新可能在同一秒内
        // 再开一个；直接复用同名目录会把上一次的 meta 覆盖掉，所以这里
        // 加序号后缀，时间前缀仍供 purgeOldSessions 解析。
        let base = Self.sessionName(now)
        var name = base
        var dir = root.appendingPathComponent(name, isDirectory: true)
        var suffix = 2
        while FileManager.default.fileExists(atPath: dir.path) {
            name = "\(base)-\(suffix)"
            dir = root.appendingPathComponent(name, isDirectory: true)
            suffix += 1
        }
        try FileManager.default.createDirectory(
            at: dir, withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700])

        let session = CaptureSessionMeta(name: name, startedAt: now, limits: valid)
        let data = try Self.encodeMeta(session)
        let metaURL = dir.appendingPathComponent("meta.json")
        try data.write(to: metaURL, options: .atomic)
        try? FileManager.default.setAttributes([.posixPermissions: 0o600],
                                               ofItemAtPath: metaURL.path)

        lock.lock()
        meta = session
        sequence = 0
        directory = dir
        lock.unlock()
        return session
    }

    /// 追加一条事务。
    ///
    /// 过滤在写入前做：被滤掉的只累加 `filteredCount`，不落盘。
    @discardableResult
    func append(_ transaction: HTTPTransaction) -> AppendOutcome {
        lock.lock()
        guard var session = meta, let dir = directory else {
            lock.unlock()
            return .inactive
        }
        let storedHeaders: StoredHeaders?
        if (!filter.requestHeaderContains.isEmpty || !filter.responseHeaderContains.isEmpty),
           let headersRef = transaction.headers {
            storedHeaders = HeaderStore.load(
                key: headersRef.key,
                root: dir.appendingPathComponent("headers", isDirectory: true))
        } else {
            storedHeaders = nil
        }
        if !filter.matches(transaction, headers: storedHeaders) {
            session.filteredCount += 1
            meta = session
            lock.unlock()
            return .filtered
        }
        // 时间限额在写入前检查：已经超时的会话不该再写新文件。
        if let reason = Self.timeLimitReached(session, now: clock()) {
            meta = session
            lock.unlock()
            finish(reason: reason)
            return .ended(reason)
        }
        // 请求数限额在写入前**预留**：多个连接并发调用 append 时，如果等
        // 写盘完成后再加 requestCount，都会通过检查并各自写出文件，实际
        // 条数可能超过限额。失败的写入在下面回滚这次预留。
        if session.limits.requests > 0,
           session.requestCount >= session.limits.requests {
            meta = session
            lock.unlock()
            finish(reason: .requestLimit)
            return .ended(.requestLimit)
        }
        sequence += 1
        let seq = sequence
        session.requestCount += 1
        meta = session
        let filename = String(format: "%08d.json", seq)
        lock.unlock()

        let record = Self.record(transaction, sequence: seq)
        var written: UInt64 = 0
        var failed = false
        do {
            let data = try JSONSerialization.data(withJSONObject: record,
                                                  options: [.sortedKeys])
            let recordURL = dir.appendingPathComponent(filename)
            try data.write(to: recordURL, options: .atomic)
            try? FileManager.default.setAttributes([.posixPermissions: 0o600],
                                                   ofItemAtPath: recordURL.path)
            // 会话字节除记录 JSON 外还含正文与头文件：正文以 ref 尺寸为准，
            // 头文件以实际落盘大小为准（取不到按 0）。
            var extra: UInt64 = 0
            if let body = transaction.requestBody {
                extra += UInt64(max(0, body.size))
            }
            if let body = transaction.responseBody {
                extra += UInt64(max(0, body.size))
            }
            if let headers = transaction.headers,
               let headerURL = CapturePathGuard.fileURL(
                   key: headers.key,
                   root: dir.appendingPathComponent("headers", isDirectory: true),
                   suffix: ".json"),
               let attrs = try? FileManager.default.attributesOfItem(atPath: headerURL.path),
               let size = attrs[.size] as? NSNumber {
                extra += size.uint64Value
            }
            written = UInt64(data.count) + extra
        } catch {
            failed = true
        }

        lock.lock()
        guard var updated = meta else {
            lock.unlock()
            return .inactive
        }
        if failed {
            // 回滚写入前的请求数预留。
            updated.requestCount = updated.requestCount > 0 ? updated.requestCount - 1 : 0
        } else {
            updated.bytes += written
        }
        meta = updated
        let reason = Self.limitReached(updated)
        // 每 50 条把计数落盘一次，崩溃后 meta 才不停留在旧值。
        let shouldFlushMeta = !failed && seq % 50 == 0
        let metaSnapshot = updated
        lock.unlock()

        if let reason {
            finish(reason: reason)
            return .ended(reason)
        }
        if shouldFlushMeta {
            do {
                let metaURL = dir.appendingPathComponent("meta.json")
                try Self.encodeMeta(metaSnapshot).write(to: metaURL, options: .atomic)
                try? FileManager.default.setAttributes([.posixPermissions: 0o600],
                                                       ofItemAtPath: metaURL.path)
            } catch {
                NSLog("抓包会话 \(metaSnapshot.name) 的 meta.json 周期写入失败：\(error)")
            }
        }
        return failed ? .filtered : .recorded
    }

    /// 主动检查时间限额。没有新请求时也要能按时收尾，靠界面/定时器调它。
    func checkTimeLimit() {
        lock.lock()
        guard let session = meta else { lock.unlock(); return }
        let reason = Self.timeLimitReached(session, now: clock())
        lock.unlock()
        if let reason { finish(reason: reason) }
    }

    /// 结束会话并写最终 meta。返回结束后的元数据。
    @discardableResult
    func stop(reason: CaptureEndReason = .stopped) -> CaptureSessionMeta? {
        let session = finish(reason: reason)
        return session
    }

    // MARK: - 内部

    private func finish(reason: CaptureEndReason) -> CaptureSessionMeta? {
        lock.lock()
        guard var session = meta, let dir = directory else {
            lock.unlock()
            return nil
        }
        session.endedAt = clock()
        session.endReason = reason
        meta = nil
        directory = nil
        lock.unlock()

        // 最终 meta 写失败不该让调用方崩，但必须留痕——它决定界面能不能
        // 看到会话已经结束。
        do {
            let data = try Self.encodeMeta(session)
            let metaURL = dir.appendingPathComponent("meta.json")
            try data.write(to: metaURL, options: .atomic)
            try? FileManager.default.setAttributes([.posixPermissions: 0o600],
                                                   ofItemAtPath: metaURL.path)
        } catch {
            NSLog("抓包会话 \(session.name) 的 meta.json 写入失败：\(error)")
        }
        return session
    }

    private static func limitReached(_ session: CaptureSessionMeta) -> CaptureEndReason? {
        if session.limits.requests > 0, session.requestCount >= session.limits.requests {
            return .requestLimit
        }
        if session.limits.bytes > 0, session.bytes >= session.limits.bytes {
            return .sizeLimit
        }
        return nil
    }

    private static func timeLimitReached(_ session: CaptureSessionMeta,
                                         now: Date) -> CaptureEndReason? {
        guard session.limits.seconds > 0 else { return nil }
        return now.timeIntervalSince(session.startedAt) >= session.limits.seconds
            ? .timeLimit : nil
    }

    /// 会话目录名：`yyyy-MM-dd-HHmmss`（本机时区），按名字排序即按时间排序。
    static func sessionName(_ date: Date) -> String {
        var sec = time_t(floor(date.timeIntervalSince1970))
        var local = tm()
        localtime_r(&sec, &local)
        let y = Int(local.tm_year) + 1900
        let m = Int(local.tm_mon) + 1
        let d = Int(local.tm_mday)
        let H = Int(local.tm_hour)
        let M = Int(local.tm_min)
        let S = Int(local.tm_sec)
        var buf = [UInt8](repeating: 0, count: 17)
        buf[0] = UInt8(48 + (y / 1000) % 10)
        buf[1] = UInt8(48 + (y / 100) % 10)
        buf[2] = UInt8(48 + (y / 10) % 10)
        buf[3] = UInt8(48 + y % 10)
        buf[4] = 45
        buf[5] = UInt8(48 + m / 10)
        buf[6] = UInt8(48 + m % 10)
        buf[7] = 45
        buf[8] = UInt8(48 + d / 10)
        buf[9] = UInt8(48 + d % 10)
        buf[10] = 45
        buf[11] = UInt8(48 + H / 10)
        buf[12] = UInt8(48 + H % 10)
        buf[13] = UInt8(48 + M / 10)
        buf[14] = UInt8(48 + M % 10)
        buf[15] = UInt8(48 + S / 10)
        buf[16] = UInt8(48 + S % 10)
        return String(decoding: buf, as: UTF8.self)
    }

    private static func encodeMeta(_ meta: CaptureSessionMeta) throws -> Data {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        return try encoder.encode(meta)
    }

    /// transaction → 可落盘的 JSON。
    ///
    /// 首期不写头与 body：头里常有 Cookie/Token，body 需要单独的脱敏与大小
    /// 策略（见文档的 BodyStore）。先把会话生命周期、限额、过滤做对。
    /// body 引用 → 记录里的字典。读回时按 key 去取文件。
    private static func bodyRecord(_ body: BodyRef) -> [String: Any] {
        var dict: [String: Any] = [
            "key": body.key,
            "size": body.size,
            "originalSize": body.originalSize,
            "truncated": body.truncated,
            "isText": body.isText,
        ]
        if let type = body.contentType { dict["contentType"] = type }
        if let encoding = body.contentEncoding { dict["contentEncoding"] = encoding }
        return dict
    }

    /// 零 formatter 分配的线程安全 UTC ISO-8601 格式化（YYYY-MM-DDTHH:MM:SSZ）。
    private static func formatISO8601(_ date: Date) -> String {
        var sec = time_t(floor(date.timeIntervalSince1970))
        var utc = tm()
        gmtime_r(&sec, &utc)
        let y = Int(utc.tm_year) + 1900
        let m = Int(utc.tm_mon) + 1
        let d = Int(utc.tm_mday)
        let H = Int(utc.tm_hour)
        let M = Int(utc.tm_min)
        let S = Int(utc.tm_sec)
        var buf = [UInt8](repeating: 0, count: 20)
        buf[0] = UInt8(48 + (y / 1000) % 10)
        buf[1] = UInt8(48 + (y / 100) % 10)
        buf[2] = UInt8(48 + (y / 10) % 10)
        buf[3] = UInt8(48 + y % 10)
        buf[4] = 45 // '-'
        buf[5] = UInt8(48 + m / 10)
        buf[6] = UInt8(48 + m % 10)
        buf[7] = 45 // '-'
        buf[8] = UInt8(48 + d / 10)
        buf[9] = UInt8(48 + d % 10)
        buf[10] = 84 // 'T'
        buf[11] = UInt8(48 + H / 10)
        buf[12] = UInt8(48 + H % 10)
        buf[13] = 58 // ':'
        buf[14] = UInt8(48 + M / 10)
        buf[15] = UInt8(48 + M % 10)
        buf[16] = 58 // ':'
        buf[17] = UInt8(48 + S / 10)
        buf[18] = UInt8(48 + S % 10)
        buf[19] = 90 // 'Z'
        return String(decoding: buf, as: UTF8.self)
    }

    private static func record(_ transaction: HTTPTransaction,
                               sequence: Int) -> [String: Any] {
        var record: [String: Any] = [
            "sequence": sequence,
            "method": transaction.request.method,
            "scheme": transaction.request.scheme,
            "host": transaction.request.host,
            "port": Int(transaction.request.port),
            "path": SensitiveData.maskedURLPath(transaction.request.path),
            "startedAt": Self.formatISO8601(transaction.startedAt),
            "bytesUp": Int(transaction.bytesUp),
            "bytesDown": Int(transaction.bytesDown),
        ]
        if let ua = transaction.request.userAgent { record["userAgent"] = ua }
        if let response = transaction.response {
            record["status"] = response.status
            if let type = response.contentType { record["contentType"] = type }
            if let length = response.declaredLength { record["contentLength"] = length }
            record["chunked"] = response.isChunked
        }
        if let duration = transaction.durationMs { record["durationMs"] = duration }
        if let ttfb = transaction.ttfbMs { record["ttfbMs"] = ttfb }
        if let rule = transaction.rule { record["rule"] = rule }
        if let policy = transaction.policy { record["policy"] = policy }
        if let error = transaction.error { record["error"] = error }
        if !transaction.notes.isEmpty { record["notes"] = transaction.notes }
        // 头与 body 的真实内容在各自的 store 里；记录里只放 key 与元数据，
        // 读回时按 key 去取，避免把大块内容塞进按条读取的记录文件。
        if let operation = transaction.graphqlOperation {
            record["graphqlOperation"] = operation
        }
        if let processName = transaction.processName {
            record["processName"] = processName
        }
        if let processPath = transaction.processPath {
            record["processPath"] = processPath
        }
        if let processPid = transaction.processPid {
            record["processPid"] = Int(processPid)
        }
        if !transaction.wsFrames.isEmpty {
            record["wsFrames"] = TransactionStore.wsFrameDicts(transaction.wsFrames)
        }
        if !transaction.wsMessages.isEmpty {
            record["wsMessages"] = TransactionStore.wsMessageDicts(transaction.wsMessages)
        }
        if let headers = transaction.headers {
            record["headersKey"] = headers.key
            record["headers"] = [
                "requestCount": headers.requestCount,
                "responseCount": headers.responseCount,
                "redactedNames": headers.redactedNames,
                "requestTrailerCount": headers.requestTrailerCount,
                "responseTrailerCount": headers.responseTrailerCount,
            ]
        }
        if let body = transaction.requestBody { record["requestBody"] = Self.bodyRecord(body) }
        if let body = transaction.responseBody { record["responseBody"] = Self.bodyRecord(body) }
        return record
    }
}

enum CaptureError: LocalizedError {
    case invalidLimits

    var errorDescription: String? {
        switch self {
        case .invalidLimits: return "抓包限额无效（负数）"
        }
    }
}

// MARK: - 历史会话

extension CaptureRecorder {
    /// 列出 root 下的历史会话，按开始时间新→旧。
    ///
    /// 会话名就是时间戳，所以排序不依赖文件 mtime——拷贝/解压后 mtime 会变，
    /// 名字不会。
    static func listSessions(root: URL) -> [CaptureSessionMeta] {
        let entries = (try? FileManager.default.contentsOfDirectory(atPath: root.path)) ?? []
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        var sessions: [CaptureSessionMeta] = []
        for name in entries {
            // 会话名只接受本工具生成的时间戳形状，根目录里的其它条目不碰。
            guard CapturePathGuard.isValidSessionName(name) else { continue }
            let metaURL = root.appendingPathComponent(name).appendingPathComponent("meta.json")
            guard let data = try? Data(contentsOf: metaURL),
                  let meta = try? decoder.decode(CaptureSessionMeta.self, from: data) else {
                continue
            }
            sessions.append(meta)
        }
        return sessions.sorted { $0.startedAt > $1.startedAt }
    }

    /// 把遗留会话补写结束：`endedAt == nil` 且不在本次运行的活动会话里，
    /// 只在 `start(limits:)` 开头（已收尾活动会话、新会话未建）调用。
    /// 结束时间取会话目录内最后一个记录文件的修改时间，没有则用 startedAt。
    static func closeOrphanedSessions(root: URL, now: Date = Date()) {
        _ = now // 结束时间以遗留文件为准，不以调用时刻为准。
        for original in listSessions(root: root) where original.endedAt == nil {
            guard CapturePathGuard.isValidSessionName(original.name) else { continue }
            let dir = root.appendingPathComponent(original.name, isDirectory: true)
            let files = (try? FileManager.default.contentsOfDirectory(atPath: dir.path)) ?? []
            var latest: Date?
            for name in files where name.hasSuffix(".json") && name != "meta.json" {
                if let attrs = try? FileManager.default.attributesOfItem(
                    atPath: dir.appendingPathComponent(name).path),
                   let mtime = attrs[.modificationDate] as? Date {
                    latest = max(latest ?? mtime, mtime)
                }
            }
            var meta = original
            meta.endedAt = latest ?? meta.startedAt
            meta.endReason = .error
            do {
                let metaURL = dir.appendingPathComponent("meta.json")
                try encodeMeta(meta).write(to: metaURL, options: .atomic)
                try? FileManager.default.setAttributes([.posixPermissions: 0o600],
                                                       ofItemAtPath: metaURL.path)
            } catch {
                NSLog("抓包孤儿会话 \(meta.name) 的 meta.json 补写失败：\(error)")
            }
        }
    }

    /// 删除超过保留期的会话目录，返回删除数量。
    ///
    /// 判断依据是**会话名里的时间**而不是目录 mtime：用户把目录从别的机器
    /// 拷过来时 mtime 可能是今天，但内容还是上个月的。
    @discardableResult
    static func purgeOldSessions(root: URL, keepingDays: Int,
                                 now: Date = Date()) -> Int {
        guard keepingDays > 0 else { return 0 }
        let cutoff = now.addingTimeInterval(-Double(keepingDays) * 86_400)
        let entries = (try? FileManager.default.contentsOfDirectory(atPath: root.path)) ?? []
        var removed = 0
        for name in entries {
            guard let date = sessionDate(from: name), date < cutoff else { continue }
            let path = root.appendingPathComponent(name).path
            if (try? FileManager.default.removeItem(atPath: path)) != nil {
                removed += 1
            }
        }
        return removed
    }

    /// 从会话名解析开始时间；不是合法会话名返回 nil（不碰用户其它目录）。
    static func sessionDate(from name: String) -> Date? {
        // 基本名是 `yyyy-MM-dd-HHmmss`（17 字节 ASCII），可能带 `-2` 后缀。
        let u = name.utf8
        guard u.count >= 17 else { return nil }
        var bytes = [UInt8](repeating: 0, count: 17)
        var idx = u.startIndex
        for i in 0..<17 {
            bytes[i] = u[idx]
            idx = u.index(after: idx)
        }
        guard bytes[4] == 45 && bytes[7] == 45 && bytes[10] == 45 else { return nil }
        @inline(__always)
        func digit(_ b: UInt8) -> Int? {
            (b >= 48 && b <= 57) ? Int(b - 48) : nil
        }
        guard let y0 = digit(bytes[0]), let y1 = digit(bytes[1]),
              let y2 = digit(bytes[2]), let y3 = digit(bytes[3]),
              let m0 = digit(bytes[5]), let m1 = digit(bytes[6]),
              let d0 = digit(bytes[8]), let d1 = digit(bytes[9]),
              let h0 = digit(bytes[11]), let h1 = digit(bytes[12]),
              let min0 = digit(bytes[13]), let min1 = digit(bytes[14]),
              let s0 = digit(bytes[15]), let s1 = digit(bytes[16]) else { return nil }
        let year = y0 * 1000 + y1 * 100 + y2 * 10 + y3
        let month = m0 * 10 + m1
        let day = d0 * 10 + d1
        let hour = h0 * 10 + h1
        let minute = min0 * 10 + min1
        let second = s0 * 10 + s1
        guard (1...12).contains(month), (1...31).contains(day),
              (0...23).contains(hour), (0...59).contains(minute),
              (0...60).contains(second) else { return nil }
        var t = tm()
        t.tm_year = Int32(year - 1900)
        t.tm_mon = Int32(month - 1)
        t.tm_mday = Int32(day)
        t.tm_hour = Int32(hour)
        t.tm_min = Int32(minute)
        t.tm_sec = Int32(second)
        t.tm_isdst = -1
        let epoch = mktime(&t)
        guard epoch != -1,
              Int(t.tm_year) + 1900 == year,
              Int(t.tm_mon) + 1 == month,
              Int(t.tm_mday) == day else { return nil }
        return Date(timeIntervalSince1970: TimeInterval(epoch))
    }
}
