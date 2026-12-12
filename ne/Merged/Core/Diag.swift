import Foundation
import os
import Synchronization

/// 扩展侧的诊断日志。
///
/// 合并后三路流量走同一条 flow，出问题时 unified log 里几乎看不到 NSLog
/// （NE 会把扩展进程的输出私有化），所以留一个落盘通道。
/// 只做计数采样，不会把每个包都写进来。
///
/// 载体换成 .appex 后扩展是**沙箱进程**，`/tmp` 不再可写，必须落到 App Group
/// 容器里：这是沙箱进程与宿主 App 都能访问的固定位置。
/// 路径：~/Library/Group Containers/<app-group>/sdpne.log
///
/// 日志调用线程只做 `os_log` + `queue.async`，**不格式化、不拿锁、不碰文件**；
/// 所有格式化与批量写盘都在串行 utility 队列上完成。
enum Diag {
    enum Level: Int, Comparable, Sendable {
        case verbose = 0
        case info = 1
        case notify = 2
        case warning = 3
        case error = 4

        static func < (lhs: Level, rhs: Level) -> Bool {
            lhs.rawValue < rhs.rawValue
        }

        static func parse(_ raw: String?) -> Level? {
            guard let raw else { return nil }
            switch raw.trimmingCharacters(in: .whitespaces).lowercased() {
            case "verbose": return .verbose
            case "info": return .info
            case "notify": return .notify
            case "warning", "warn": return .warning
            case "error": return .error
            default: return nil
            }
        }
    }

    /// 只由 `queue` 访问。
    nonisolated(unsafe) private static let formatter = ISO8601DateFormatter()
    nonisolated(unsafe) private static var buffer: [String] = []
    nonisolated(unsafe) private static var flushLines: [String] = []
    nonisolated(unsafe) private static var flushScheduled = false
    nonisolated(unsafe) private static var wroteSinceSizeCheck = 0
    private static let levelLock = NSLock()
    #if DEBUG
    nonisolated(unsafe) private static var _minLevel: Level = .verbose
    #else
    /// release 默认只落 info 及以上：verbose 的连接级日志在短连接密集时是固定写盘税。
    nonisolated(unsafe) private static var _minLevel: Level = .info
    #endif
    nonisolated(unsafe) private static var osLogCache: [String: OSLog] = [:]

    static var currentLogLevel: Level {
        levelLock.lock(); defer { levelLock.unlock() }
        return _minLevel
    }

    /// 级别判断：调用点需要在拼装昂贵字符串前先判级别时使用。
    static func isLogging(_ level: Level) -> Bool {
        levelLock.lock(); defer { levelLock.unlock() }
        return level >= _minLevel
    }

    static func setLogLevel(_ level: Level) {
        levelLock.lock()
        _minLevel = level
        levelLock.unlock()
    }

    static func setLogLevel(_ raw: String?) {
        setLogLevel(Level.parse(raw) ?? .verbose)
    }

    static func inferredLevel(tag: String, message: String) -> Level {
        let lower = message.lowercased()
        if lower.contains("失败") || lower.contains("错误") || lower.contains("崩溃")
            || lower.contains("异常") || lower.contains("无效") || lower.contains("拒绝")
            || lower.contains("error") || lower.contains("failed") {
            return .error
        }
        if lower.contains("警告") || lower.contains("超时") || lower.contains("熔断")
            || lower.contains("已满") || lower.contains("冷却") || lower.contains("丢失")
            || lower.contains("丢弃") || lower.contains("阻断") || lower.contains("warn")
            || lower.contains("timeout") {
            return .warning
        }
        switch tag.lowercased() {
        case "pump", "outbound", "timing", "flow", "latency", "fake":
            return .verbose
        case "lifecycle", "merged", "rule":
            return .notify
        default:
            return .info
        }
    }

    private static let queue = DispatchQueue(label: "com.alick.sdp.diag.write",
                                             qos: .utility)
    private static let flushDelay: TimeInterval = 0.5
    private static let maxBufferedLines = 512
    private static let sizeCheckInterval = 4096
    private static let maxLogSize = 4 * 1024 * 1024

    /// 自检/诊断注入点：非 nil 时每条日志额外投递给它（生产恒为 nil）。
    ///
    /// 只由自检（Tools/ 下的探针）设置，用来断言「rematch 环检测」这类
    /// 只出现在日志里的结论；生产路径不设置，等于零开销。
    nonisolated(unsafe) static var sink: (@Sendable (String, String) -> Void)?

    /// 外部控制面 `/logs` WebSocket 实时日志订阅回调（无订阅者时为 nil，零开销）。
    nonisolated(unsafe) private static var _streamHandler: (@Sendable (Level, String, String) -> Void)?

    static func setStreamHandler(_ handler: (@Sendable (Level, String, String) -> Void)?) {
        levelLock.lock()
        _streamHandler = handler
        levelLock.unlock()
    }

    /// App Group 容器内的日志文件（进程级缓存，避免每次落盘重复查容器目录）。
    private static let cachedPath: String? = {
        guard let base = FileManager.default
            .containerURL(forSecurityApplicationGroupIdentifier: "KLU8GF65GP.com.alick.flame")
        else { return nil }
        return base.appendingPathComponent("sdpne.log").path
    }()

    static var path: String? { cachedPath }

    static func log(_ tag: String, _ message: String) {
        log(inferredLevel(tag: tag, message: message), tag, message)
    }

    /// 显式级别日志。级别低于当前阈值时 `message` 不求值，调用点写在里面的
    /// 字符串插值也一并跳过——热点路径不需要先拼字符串再被过滤。
    static func log(_ level: Level, _ tag: String, _ message: @autoclosure () -> String) {
        // 单次加锁同时检查级别、取缓存 OSLog 与流式订阅者。
        levelLock.lock()
        guard level >= _minLevel else {
            levelLock.unlock()
            return
        }
        let osLog: OSLog
        if let cached = osLogCache[tag] {
            osLog = cached
        } else {
            let created = OSLog(subsystem: "com.alick.flame.tunnel", category: tag)
            osLogCache[tag] = created
            osLog = created
        }
        let streamHandler = _streamHandler
        levelLock.unlock()

        let text = message()
        let osType: OSLogType
        switch level {
        case .error: osType = .error
        case .verbose: osType = .debug
        default: osType = .default
        }
        // 统一日志是异步排队的，先写；它不依赖文件队列。
        os_log("%{public}@", log: osLog, type: osType, text)
        // 自检探针：同步投递一份原文（生产为 nil）。
        if let sink { sink(tag, text) }
        if let streamHandler { streamHandler(level, tag, text) }

        queue.async {
            let line = "\(formatter.string(from: Date())) [\(tag)] \(text)\n"
            buffer.append(line)
            if buffer.count >= maxBufferedLines {
                flushLocked()
                return
            }
            guard !flushScheduled else { return }
            flushScheduled = true
            queue.asyncAfter(deadline: .now() + flushDelay) {
                flushLocked()
            }
        }
    }

    /// 把当前缓冲同步写盘。退出/停止隧道前可以调用，避免最后几行丢失。
    static func flush() {
        queue.sync { flushLocked() }
    }

    /// 只允许在 `queue` 上调用。
    private static func flushLocked() {
        flushScheduled = false
        guard !buffer.isEmpty else { return }
        swap(&buffer, &flushLines)
        defer { flushLines.removeAll(keepingCapacity: true) }

        guard let path = cachedPath else { return }
        let fm = FileManager.default

        wroteSinceSizeCheck += flushLines.count
        if wroteSinceSizeCheck >= sizeCheckInterval {
            wroteSinceSizeCheck = 0
            if let n = (try? fm.attributesOfItem(atPath: path))?[.size] as? Int,
               n > maxLogSize {
                try? fm.removeItem(atPath: path)
            }
        }

        var totalBytes = 0
        for line in flushLines { totalBytes += line.utf8.count }
        guard totalBytes > 0 else { return }
        var data = Data()
        data.reserveCapacity(totalBytes)
        for line in flushLines { data.append(contentsOf: line.utf8) }
        if let h = FileHandle(forWritingAtPath: path) {
            h.seekToEndOfFile(); h.write(data); h.closeFile()
        } else {
            try? data.write(to: URL(fileURLWithPath: path))
        }
    }
}

/// 数据面热点计数：只做 relaxed 原子累加，不参与控制逻辑；由
/// `publishState` 低频导出到 state.json 的 `perf` 字段，供验收统计
/// PROCESS 缓存命中率、组解析缓存命中率和挂起超时次数。
enum PerfMetrics {
    private static let processRequests = Atomic<UInt64>(0)
    private static let processCacheHits = Atomic<UInt64>(0)
    private static let processParked = Atomic<UInt64>(0)
    private static let processParkTimeouts = Atomic<UInt64>(0)
    private static let groupCacheHits = Atomic<UInt64>(0)
    private static let groupCacheMisses = Atomic<UInt64>(0)
    private static let pinnedCacheHits = Atomic<UInt64>(0)
    private static let pinnedCacheMisses = Atomic<UInt64>(0)
    private static let pumpBatchCount = Atomic<UInt64>(0)
    private static let pumpBatchTotalNs = Atomic<UInt64>(0)
    private static let processLookupCount = Atomic<UInt64>(0)
    private static let processLookupTotalNs = Atomic<UInt64>(0)

    /// pump 批次内用普通整数累加，批次结束只做一次原子累加，避免每包原子操作。
    struct PinnedLookup {
        var hits = 0
        var misses = 0
    }

    static func bumpProcessRequest() { processRequests.add(1, ordering: .relaxed) }
    static func bumpProcessCacheHit() { processCacheHits.add(1, ordering: .relaxed) }
    static func bumpProcessParked() { processParked.add(1, ordering: .relaxed) }
    static func bumpProcessParkTimeout() { processParkTimeouts.add(1, ordering: .relaxed) }
    static func bumpGroupCacheHit() { groupCacheHits.add(1, ordering: .relaxed) }
    static func bumpGroupCacheMiss() { groupCacheMisses.add(1, ordering: .relaxed) }
    static func bumpPinnedCache(_ lookup: PinnedLookup) {
        if lookup.hits > 0 { pinnedCacheHits.add(UInt64(lookup.hits), ordering: .relaxed) }
        if lookup.misses > 0 { pinnedCacheMisses.add(UInt64(lookup.misses), ordering: .relaxed) }
    }
    static func recordPumpBatch(_ durationNs: UInt64) {
        pumpBatchCount.add(1, ordering: .relaxed)
        pumpBatchTotalNs.add(durationNs, ordering: .relaxed)
    }
    static func recordProcessLookup(_ durationNs: UInt64) {
        processLookupCount.add(1, ordering: .relaxed)
        processLookupTotalNs.add(durationNs, ordering: .relaxed)
    }

    static func snapshot() -> [String: Any] {
        let pumpN = pumpBatchCount.load(ordering: .relaxed)
        let pumpTotal = pumpBatchTotalNs.load(ordering: .relaxed)
        let lookupN = processLookupCount.load(ordering: .relaxed)
        let lookupTotal = processLookupTotalNs.load(ordering: .relaxed)
        return [
            "processRequests": Int(processRequests.load(ordering: .relaxed)),
            "processCacheHits": Int(processCacheHits.load(ordering: .relaxed)),
            "processParked": Int(processParked.load(ordering: .relaxed)),
            "processParkTimeouts": Int(processParkTimeouts.load(ordering: .relaxed)),
            "groupCacheHits": Int(groupCacheHits.load(ordering: .relaxed)),
            "groupCacheMisses": Int(groupCacheMisses.load(ordering: .relaxed)),
            "pinnedCacheHits": Int(pinnedCacheHits.load(ordering: .relaxed)),
            "pinnedCacheMisses": Int(pinnedCacheMisses.load(ordering: .relaxed)),
            "pumpBatches": Int(pumpN),
            "pumpBatchAvgUs": pumpN > 0 ? Double(pumpTotal) / Double(pumpN) / 1000.0 : 0,
            "processLookups": Int(lookupN),
            "processLookupAvgUs": lookupN > 0 ? Double(lookupTotal) / Double(lookupN) / 1000.0 : 0,
        ]
    }
}

extension Notification.Name {
    /// 订阅源 / 规则集缓存已被刷新，规则表需要重算。
    static let neProvidersRefreshed = Notification.Name("ne.providers.refreshed")
}
