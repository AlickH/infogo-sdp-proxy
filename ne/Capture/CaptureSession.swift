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
        stop()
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
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)

        let session = CaptureSessionMeta(name: name, startedAt: now, limits: valid)
        let data = try Self.encodeMeta(session)
        try data.write(to: dir.appendingPathComponent("meta.json"), options: .atomic)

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
        if !filter.matches(transaction) {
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
        sequence += 1
        let filename = String(format: "%08d.json", sequence)
        lock.unlock()

        let record = Self.record(transaction, sequence: sequence)
        var written: UInt64 = 0
        var failed = false
        do {
            let data = try JSONSerialization.data(withJSONObject: record,
                                                  options: [.sortedKeys])
            try data.write(to: dir.appendingPathComponent(filename), options: .atomic)
            written = UInt64(data.count)
        } catch {
            failed = true
        }

        lock.lock()
        guard var updated = meta else {
            lock.unlock()
            return .inactive
        }
        if !failed {
            updated.requestCount += 1
            updated.bytes += written
        }
        meta = updated
        let reason = Self.limitReached(updated)
        lock.unlock()

        if let reason {
            finish(reason: reason)
            return .ended(reason)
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
            try data.write(to: dir.appendingPathComponent("meta.json"), options: .atomic)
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

    /// 会话目录名：`yyyy-MM-dd-HHmmss`，按名字排序即按时间排序。
    static func sessionName(_ date: Date) -> String {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.dateFormat = "yyyy-MM-dd-HHmmss"
        return formatter.string(from: date)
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
            "path": transaction.request.path,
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
        if let headers = transaction.headers {
            record["headersKey"] = headers.key
            record["headers"] = [
                "requestCount": headers.requestCount,
                "responseCount": headers.responseCount,
                "redactedNames": headers.redactedNames,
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
            let metaURL = root.appendingPathComponent(name).appendingPathComponent("meta.json")
            guard let data = try? Data(contentsOf: metaURL),
                  let meta = try? decoder.decode(CaptureSessionMeta.self, from: data) else {
                continue
            }
            sessions.append(meta)
        }
        return sessions.sorted { $0.startedAt > $1.startedAt }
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
        // 基本名是 `yyyy-MM-dd-HHmmss`（17 字符），可能带 `-2` 后缀
        // （同秒内多次开始）；只取时间前缀。
        guard name.count >= 17 else { return nil }
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.dateFormat = "yyyy-MM-dd-HHmmss"
        // 会话目录名不带时区，按本机时区解析——与创建时用的是同一套。
        formatter.timeZone = TimeZone.current
        return formatter.date(from: String(name.prefix(17)))
    }
}
