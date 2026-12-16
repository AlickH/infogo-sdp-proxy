import Foundation
import os
import Synchronization
import Darwin

/// 单个协议模块的链路快照，由模块维护线程安全计数、Diag 周期读取。
struct ProtocolLinkMetrics: Sendable {
    var activeConnections: Int = 0
    var reconnectCount: Int = 0
    var inFlight: Int = 0
    var consecutiveFailures: Int = 0

    static let zero = ProtocolLinkMetrics()
}

/// 进程 FD 健康快照（`proc_pidinfo` 一次取列表，仅对 socket fd 读 socket 状态）。
struct ProcessFDHealth: Sendable {
    let openFDs: Int
    let tcpSockets: Int
    let closeWaitSockets: Int
    /// socket 类型 fd 总数（proc_pidfdinfo 查询基数）。
    let socketFDs: Int
    /// proc_pidfdinfo 查询失败数；等于 socketFDs 时 CLOSE_WAIT 统计无效。
    let socketInfoFailures: Int
}

/// 扩展侧的诊断日志。
///
/// 合并后三路流量走同一条 flow，出问题时 unified log 里几乎看不到 NSLog
/// （NE 会把扩展进程的输出私有化），所以留一个落盘通道。
/// 只做计数采样，不会把每个包都写进来。
///
/// 载体换成 .appex 后扩展是**沙箱进程**，`/tmp` 不再可写，必须落到 App Group
/// 容器里：这是沙箱进程与宿主 App 都能访问的固定位置。
/// 路径：~/Library/Group Containers/<app-group>/flame-ne.log（超过 4MB 滚动到 flame-ne.log.1）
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

        var code: String {
            switch self {
            case .verbose: return "V"
            case .info: return "I"
            case .notify: return "N"
            case .warning: return "W"
            case .error: return "E"
            }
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

    #if DEBUG
    static let defaultLevel: Level = .verbose
    #else
    /// release 默认只落 info 及以上：verbose 的连接级日志在短连接密集时是固定写盘税。
    static let defaultLevel: Level = .info
    #endif

    private static let processID: Int32 = getpid()

    /// 只由 `queue` 访问。
    nonisolated(unsafe) private static let formatter: ISO8601DateFormatter = {
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return f
    }()
    nonisolated(unsafe) private static var buffer: [String] = []
    nonisolated(unsafe) private static var flushLines: [String] = []
    nonisolated(unsafe) private static var flushScheduled = false
    nonisolated(unsafe) private static var wroteSinceSizeCheck = 0
    private static let levelLock = NSLock()
    nonisolated(unsafe) private static var _minLevel: Level = defaultLevel
    nonisolated(unsafe) private static var osLogCache: [String: OSLog] = [:]

    /// 高频同类日志限流状态：按 key 折叠窗口内重复消息，放行时附带折叠条数。
    private struct RateBucket {
        var lastLoggedNs: UInt64
        var suppressed: Int
    }
    private static let rateLock = NSLock()
    nonisolated(unsafe) private static var rateBuckets: [String: RateBucket] = [:]
    private static let maxRateBuckets = 256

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
        setLogLevel(Level.parse(raw) ?? defaultLevel)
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

    private static let queue = DispatchQueue(label: "com.alick.flame.diag.write",
                                             qos: .utility)
    private static let flushDelay: TimeInterval = 0.5
    private static let maxBufferedLines = 512
    private static let sizeCheckInterval = 1024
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

    /// App Group 容器根目录（进程级缓存，避免重复进 containermanager XPC）。
    static let containerURL: URL? = FileManager.default
        .containerURL(forSecurityApplicationGroupIdentifier: "KLU8GF65GP.com.alick.flame")

    /// App Group 容器内的日志文件。
    private static let cachedPath: String? = containerURL?.appendingPathComponent("flame-ne.log").path

    static var path: String? { cachedPath }

    static func log(_ tag: String, _ message: String) {
        log(inferredLevel(tag: tag, message: message), tag, message)
    }

    /// 高频限流日志：同一 `key` 在 `window` 秒内只放行首条，后续仅递增折叠计数；
    /// 窗口过后再次放行时附带 `(已折叠 N 条同类日志)`，避免断网/故障循环把日志现场冲空。
    static func logRateLimited(_ level: Level, _ tag: String, key: String,
                               window: TimeInterval = 10,
                               _ message: @autoclosure () -> String) {
        guard isLogging(level) else { return }
        let nowNs = DispatchTime.now().uptimeNanoseconds
        let windowNs = UInt64(max(0.1, window) * 1_000_000_000)

        rateLock.lock()
        let suppressedToReport: Int
        if var bucket = rateBuckets[key] {
            if nowNs &- bucket.lastLoggedNs < windowNs {
                bucket.suppressed += 1
                rateBuckets[key] = bucket
                rateLock.unlock()
                return
            }
            suppressedToReport = bucket.suppressed
            bucket.lastLoggedNs = nowNs
            bucket.suppressed = 0
            rateBuckets[key] = bucket
        } else {
            if rateBuckets.count >= maxRateBuckets {
                // 清理超过 2 个窗口的旧键；若仍满则删最旧的一半
                let staleCutoff = windowNs &* 2
                rateBuckets = rateBuckets.filter { nowNs &- $0.value.lastLoggedNs < staleCutoff }
                if rateBuckets.count >= maxRateBuckets {
                    let drop = rateBuckets.sorted { $0.value.lastLoggedNs < $1.value.lastLoggedNs }
                        .prefix(maxRateBuckets / 2)
                    for item in drop { rateBuckets.removeValue(forKey: item.key) }
                }
            }
            suppressedToReport = 0
            rateBuckets[key] = RateBucket(lastLoggedNs: nowNs, suppressed: 0)
        }
        rateLock.unlock()

        let text = message()
        if suppressedToReport > 0 {
            log(level, tag, "\(text) (已折叠 \(suppressedToReport) 条同类日志)")
        } else {
            log(level, tag, text)
        }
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

        let now = Date()
        let code = level.code
        let pid = processID
        queue.async {
            let line = "\(formatter.string(from: now)) [\(code)] [pid=\(pid)] [\(tag)] \(text)\n"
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

    // MARK: - 分协议链路指标

    private static let linkMetricsLock = NSLock()
    nonisolated(unsafe) private static var linkMetricsSources: [String: @Sendable () -> ProtocolLinkMetrics] = [:]

    /// 协议模块注册自己的线程安全计数读取器；周期采样只读取快照，不进入协议内部。
    static func registerLinkMetricsSource(_ name: String,
                                          _ provider: @escaping @Sendable () -> ProtocolLinkMetrics) {
        linkMetricsLock.lock()
        linkMetricsSources[name] = provider
        linkMetricsLock.unlock()
    }

    static func linkMetricsSnapshot() -> [String: ProtocolLinkMetrics] {
        linkMetricsLock.lock()
        let sources = linkMetricsSources
        linkMetricsLock.unlock()
        var snapshot: [String: ProtocolLinkMetrics] = [:]
        for (name, provider) in sources {
            snapshot[name] = provider()
        }
        return snapshot
    }

    /// 统计当前进程打开的 FD 数量（供 state.json 长期监测 FD 泄漏，沙箱安全、无文件系统访问）。
    static func openFDCount() -> Int {
        var rl = rlimit()
        var limit = 4096
        if getrlimit(RLIMIT_NOFILE, &rl) == 0 {
            let cur = Int(min(rl.rlim_cur, UInt64(8192)))
            if cur > 0 { limit = cur }
        }
        var count = 0
        for fd in 0..<Int32(limit) {
            if fcntl(fd, F_GETFD) != -1 {
                count += 1
            }
        }
        return count
    }

    // MARK: - 进程 FD 与分协议链路周期采样

    private static let healthQueue = DispatchQueue(label: "com.alick.flame.diag.health", qos: .utility)
    private static let resourceSampleInterval: TimeInterval = 15
    private static let closeWaitWarnThreshold = 16
    private static let fdAbsoluteWarnThreshold = 1024
    private static let fdGrowthWarnThreshold = 512
    private static let protocolReconnectWarnPerMinute = 30.0
    private static let protocolFailureWarnThreshold = 8

    private static let healthLock = NSLock()
    nonisolated(unsafe) private static var lastResourceHealth: [String: Any]?

    // 以下状态只在 healthQueue 上读写。
    nonisolated(unsafe) private static var resourceMonitor: DispatchSourceTimer?
    nonisolated(unsafe) private static var healthBaselineFDs: Int?
    nonisolated(unsafe) private static var healthLastSampleAt: Date?
    nonisolated(unsafe) private static var healthLastReconnects: [String: Int] = [:]
    nonisolated(unsafe) private static var healthTickCount = 0
    nonisolated(unsafe) private static var healthFDAlert = false
    nonisolated(unsafe) private static var healthCloseWaitAlert = false
    nonisolated(unsafe) private static var healthFDInfoAlert = false
    nonisolated(unsafe) private static var healthReconnectAlert: Set<String> = []
    nonisolated(unsafe) private static var healthFailureAlert: Set<String> = []

    /// 拉起周期采样（幂等）。调用点是隧道启动阶段的一次性入口 `PhysicalPath.start()`。
    static func startResourceMonitor() {
        healthLock.lock()
        if resourceMonitor != nil {
            healthLock.unlock()
            return
        }
        let timer = DispatchSource.makeTimerSource(queue: healthQueue)
        timer.schedule(deadline: .now() + resourceSampleInterval,
                       repeating: resourceSampleInterval, leeway: .seconds(2))
        timer.setEventHandler { sampleResourceHealth() }
        resourceMonitor = timer
        healthLock.unlock()
        timer.resume()
    }

    /// 最近一次采样的结构化快照（供诊断面板/自检读取）。
    static func resourceHealthSnapshot() -> [String: Any]? {
        healthLock.lock(); defer { healthLock.unlock() }
        return lastResourceHealth
    }

    private static func sampleResourceHealth() {
        let now = Date()
        let fdHealth = sampleProcessFDs()
        let protocolMetrics = linkMetricsSnapshot()
        let previousSampleAt = healthLastSampleAt
        let interval = max(1.0, now.timeIntervalSince(previousSampleAt ?? now.addingTimeInterval(-resourceSampleInterval)))
        healthLastSampleAt = now
        healthTickCount += 1

        let baseline = healthBaselineFDs ?? fdHealth?.openFDs
        healthBaselineFDs = baseline

        var reconnectRates: [String: Double] = [:]
        for (name, metrics) in protocolMetrics {
            let previous = healthLastReconnects[name] ?? metrics.reconnectCount
            let delta = max(0, metrics.reconnectCount - previous)
            reconnectRates[name] = Double(delta) * 60.0 / interval
            healthLastReconnects[name] = metrics.reconnectCount
        }
        healthLastReconnects = healthLastReconnects.filter { protocolMetrics[$0.key] != nil }

        var snapshot: [String: Any] = [
            "sampledAt": now.timeIntervalSince1970,
            "openFDs": fdHealth?.openFDs ?? -1,
            "tcpSockets": fdHealth?.tcpSockets ?? -1,
            "closeWait": fdHealth?.closeWaitSockets ?? -1,
            "socketFDs": fdHealth?.socketFDs ?? -1,
            "socketInfoFailures": fdHealth?.socketInfoFailures ?? -1,
            "baselineFDs": baseline ?? -1,
        ]
        var protocols: [String: [String: Any]] = [:]
        for (name, metrics) in protocolMetrics {
            protocols[name] = [
                "active": metrics.activeConnections,
                "reconnectsPerMinute": reconnectRates[name] ?? 0,
                "inFlight": metrics.inFlight,
                "consecutiveFailures": metrics.consecutiveFailures,
            ]
        }
        snapshot["protocols"] = protocols
        healthLock.lock()
        lastResourceHealth = snapshot
        healthLock.unlock()

        evaluateFDAlerts(fdHealth: fdHealth, baseline: baseline)
        evaluateProtocolAlerts(protocolMetrics: protocolMetrics, rates: reconnectRates)

        if healthTickCount % 4 == 0 {
            var parts = ["health_snapshot"]
            if let fdHealth {
                parts.append("open_fds=\(fdHealth.openFDs)")
                parts.append("tcp_sockets=\(fdHealth.tcpSockets)")
                parts.append("close_wait=\(fdHealth.closeWaitSockets)")
                if fdHealth.socketInfoFailures > 0 {
                    parts.append("fdinfo_failures=\(fdHealth.socketInfoFailures)/\(fdHealth.socketFDs)")
                }
            } else {
                parts.append("proc_fd_unavailable=1")
            }
            let protoSummary = protocolMetrics.keys.sorted().map { name -> String in
                let m = protocolMetrics[name] ?? .zero
                let rate = reconnectRates[name] ?? 0
                return "\(name):active=\(m.activeConnections),reconnect_per_min=\(String(format: "%.1f", rate)),"
                    + "in_flight=\(m.inFlight),failures=\(m.consecutiveFailures)"
            }
            if !protoSummary.isEmpty {
                parts.append("protocols=[" + protoSummary.joined(separator: "; ") + "]")
            }
            Diag.log(.info, "health", parts.joined(separator: " "))
        }
    }

    private static func evaluateFDAlerts(fdHealth: ProcessFDHealth?, baseline: Int?) {
        guard let fdHealth else { return }
        // proc_pidfdinfo 全部失败时 tcp/close_wait 统计为假零，必须显式告警，
        // 不能呈现为「无 CLOSE_WAIT」的健康状态。
        let fdInfoDegraded = fdHealth.socketFDs > 0
            && fdHealth.socketInfoFailures == fdHealth.socketFDs
        if fdInfoDegraded {
            let message = "resource_alert kind=fdinfo_unavailable socket_fds=\(fdHealth.socketFDs)"
                + " open_fds=\(fdHealth.openFDs)"
            if !healthFDInfoAlert {
                EventLog.record(category: "health", severity: "warning",
                                title: "FD socket 状态采样失效", detail: message)
            }
            healthFDInfoAlert = true
            Diag.logRateLimited(.warning, "health", key: "health.fdinfo", window: 60, message)
        } else if healthFDInfoAlert {
            healthFDInfoAlert = false
            Diag.log(.notify, "health", "resource_recovered kind=fdinfo_unavailable"
                     + " socket_fds=\(fdHealth.socketFDs)"
                     + " fdinfo_failures=\(fdHealth.socketInfoFailures)")
        }
        let fdThreshold = max(fdAbsoluteWarnThreshold, (baseline ?? 0) + fdGrowthWarnThreshold)
        if fdHealth.openFDs > fdThreshold {
            let message = "resource_alert kind=fd open_fds=\(fdHealth.openFDs) threshold=\(fdThreshold)"
                + " baseline=\(baseline ?? 0) tcp_sockets=\(fdHealth.tcpSockets)"
                + " close_wait=\(fdHealth.closeWaitSockets)"
            if !healthFDAlert {
                EventLog.record(category: "health", severity: "warning", title: "进程 FD 数超阈值", detail: message)
            }
            healthFDAlert = true
            Diag.logRateLimited(.warning, "health", key: "health.fd", window: 60, message)
        } else if healthFDAlert {
            healthFDAlert = false
            Diag.log(.notify, "health", "resource_recovered kind=fd open_fds=\(fdHealth.openFDs) threshold=\(fdThreshold)")
        }

        if fdHealth.closeWaitSockets > closeWaitWarnThreshold {
            let message = "resource_alert kind=close_wait close_wait=\(fdHealth.closeWaitSockets)"
                + " threshold=\(closeWaitWarnThreshold) open_fds=\(fdHealth.openFDs)"
                + " tcp_sockets=\(fdHealth.tcpSockets)"
            if !healthCloseWaitAlert {
                EventLog.record(category: "health", severity: "warning", title: "CLOSE_WAIT 连接数超阈值", detail: message)
            }
            healthCloseWaitAlert = true
            Diag.logRateLimited(.warning, "health", key: "health.close_wait", window: 60, message)
        } else if healthCloseWaitAlert {
            healthCloseWaitAlert = false
            Diag.log(.notify, "health", "resource_recovered kind=close_wait close_wait=\(fdHealth.closeWaitSockets)")
        }
    }

    private static func evaluateProtocolAlerts(protocolMetrics: [String: ProtocolLinkMetrics],
                                               rates: [String: Double]) {
        for (name, metrics) in protocolMetrics {
            let rate = rates[name] ?? 0
            if rate >= protocolReconnectWarnPerMinute {
                let message = "protocol_alert protocol=\(name) kind=reconnect active=\(metrics.activeConnections)"
                    + " reconnect_per_min=\(String(format: "%.1f", rate)) in_flight=\(metrics.inFlight)"
                    + " consecutive_failures=\(metrics.consecutiveFailures)"
                if healthReconnectAlert.insert(name).inserted {
                    EventLog.record(category: "health", severity: "warning",
                                    title: "协议重连频率超阈值", detail: message)
                }
                Diag.logRateLimited(.warning, "health", key: "health.reconnect.\(name)", window: 60, message)
            } else if healthReconnectAlert.remove(name) != nil {
                Diag.log(.notify, "health", "protocol_recovered protocol=\(name) kind=reconnect"
                         + " reconnect_per_min=\(String(format: "%.1f", rate))")
            }

            if metrics.consecutiveFailures >= protocolFailureWarnThreshold {
                let message = "protocol_alert protocol=\(name) kind=failures active=\(metrics.activeConnections)"
                    + " consecutive_failures=\(metrics.consecutiveFailures) in_flight=\(metrics.inFlight)"
                if healthFailureAlert.insert(name).inserted {
                    EventLog.record(category: "health", severity: "warning",
                                    title: "协议连续失败次数超阈值", detail: message)
                }
                Diag.logRateLimited(.warning, "health", key: "health.failures.\(name)", window: 60, message)
            } else if healthFailureAlert.remove(name) != nil {
                Diag.log(.notify, "health", "protocol_recovered protocol=\(name) kind=failures"
                         + " consecutive_failures=\(metrics.consecutiveFailures)")
            }
        }
        let present = Set(protocolMetrics.keys)
        healthReconnectAlert.formIntersection(present)
        healthFailureAlert.formIntersection(present)
    }

    /// 一次 `proc_pidinfo` 取 FD 列表；只对 socket 类型 fd 查 `PROC_PIDFDSOCKETINFO` 统计 TCP 状态。
    private static func sampleProcessFDs() -> ProcessFDHealth? {
        let pid = getpid()
        let listSize = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, nil, 0)
        guard listSize > 0 else { return nil }
        let capacity = Int(listSize) / MemoryLayout<proc_fdinfo>.stride + 8
        var infos = [proc_fdinfo](repeating: proc_fdinfo(), count: capacity)
        let filled = infos.withUnsafeMutableBytes { raw -> Int32 in
            proc_pidinfo(pid, PROC_PIDLISTFDS, 0, raw.baseAddress, Int32(raw.count))
        }
        guard filled > 0 else { return nil }
        let count = min(capacity, Int(filled) / MemoryLayout<proc_fdinfo>.stride)
        var tcpSockets = 0
        var closeWait = 0
        var socketFDs = 0
        var socketInfoFailures = 0
        for index in 0..<count {
            let fdInfo = infos[index]
            guard fdInfo.proc_fdtype == UInt32(PROX_FDTYPE_SOCKET) else { continue }
            socketFDs += 1
            var socketInfo = socket_fdinfo()
            let size = withUnsafeMutablePointer(to: &socketInfo) { pointer in
                proc_pidfdinfo(pid, fdInfo.proc_fd, PROC_PIDFDSOCKETINFO, pointer,
                               Int32(MemoryLayout<socket_fdinfo>.size))
            }
            guard size > 0 else {
                socketInfoFailures += 1
                continue
            }
            guard socketInfo.psi.soi_kind == SOCKINFO_TCP else { continue }
            tcpSockets += 1
            if socketInfo.psi.soi_proto.pri_tcp.tcpsi_state == TSI_S__CLOSE_WAIT {
                closeWait += 1
            }
        }
        return ProcessFDHealth(openFDs: count, tcpSockets: tcpSockets,
                               closeWaitSockets: closeWait,
                               socketFDs: socketFDs,
                               socketInfoFailures: socketInfoFailures)
    }

    /// 启动时检测上次进程是否未走正常 `stopTunnel`（疑似崩溃/SIGKILL/Jetsam），并写入本次运行标记。
    static func checkAndMarkProcessStart() -> String? {
        guard let dir = containerURL?.appendingPathComponent("data", isDirectory: true) else {
            return nil
        }
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let markerURL = dir.appendingPathComponent("flame-ne-running.pid")
        var previousDirty: String?
        if let existing = try? String(contentsOf: markerURL, encoding: .utf8)
            .trimmingCharacters(in: .whitespacesAndNewlines),
           !existing.isEmpty {
            previousDirty = "上次扩展未正常 stopTunnel（疑似崩溃/SIGKILL/Jetsam），残留标记：\(existing)"
        }
        let stamp = ISO8601DateFormatter().string(from: Date())
        let current = "pid=\(processID) startedAt=\(stamp)\n"
        try? current.write(to: markerURL, atomically: true, encoding: .utf8)
        return previousDirty
    }

    /// 正常 `stopTunnel` 完成前清除运行标记，下次启动据此判断是否异常退出。
    static func markCleanShutdown() {
        guard let url = containerURL?
            .appendingPathComponent("data", isDirectory: true)
            .appendingPathComponent("flame-ne-running.pid") else {
            return
        }
        try? FileManager.default.removeItem(at: url)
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
                let backup = path + ".1"
                _ = backup.withCString { b in
                    path.withCString { p in
                        rename(p, b)
                    }
                }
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

/// Surge 风格低频状态变迁事件流（独立落盘于 `data/flame-events.jsonl`，1MB 滚 `.1`）。
///
/// 与高频调试日志隔离：仅记录启停、热更新、模式切换、策略组实际切换、网络变化/复位、
/// DNS 熔断/恢复、配置告警、鉴权/MITM 降级与异常退出检测，确保排错关键事件永不被刷屏冲掉。
enum EventLog {
    private static let queue = DispatchQueue(label: "com.alick.flame.event.write", qos: .utility)
    private static let maxFileSize = 1 * 1024 * 1024
    private static let processID: Int32 = getpid()

    private static let cachedPath: String? = {
        guard let dir = Diag.containerURL?.appendingPathComponent("data", isDirectory: true) else {
            return nil
        }
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir.appendingPathComponent("flame-events.jsonl").path
    }()

    static func record(category: String, severity: String = "notify",
                       title: String, detail: String = "") {
        guard let path = cachedPath else { return }
        let ts = Date().timeIntervalSince1970
        let pid = Int(processID)
        queue.async {
            let payload: [String: Any] = [
                "ts": ts,
                "pid": pid,
                "category": category,
                "severity": severity,
                "title": title,
                "detail": detail,
            ]
            guard var data = try? JSONSerialization.data(withJSONObject: payload, options: [.sortedKeys]) else {
                return
            }
            data.append(0x0A)
            let fm = FileManager.default
            if let size = (try? fm.attributesOfItem(atPath: path))?[.size] as? Int,
               size > maxFileSize {
                let backup = path + ".1"
                _ = backup.withCString { b in
                    path.withCString { p in
                        rename(p, b)
                    }
                }
            }
            if let h = FileHandle(forWritingAtPath: path) {
                h.seekToEndOfFile()
                h.write(data)
                h.closeFile()
            } else {
                try? data.write(to: URL(fileURLWithPath: path))
            }
        }
    }

    static func flush() {
        queue.sync {}
    }
}

/// 按「协议 × 阶段」聚合的运行时异常计数器，导出到 `state.json["protocolErrors"]`。
///
/// 即使日志文件翻页，也能在诊断包里一眼看出具体哪个协议在哪个阶段（dial / first_byte_timeout /
/// relay_read / relay_write / quic_close / h2_goaway / mux_error / udp_send 等）批量出缺陷。
enum ProtocolErrorMetrics {
    private struct ProtoBucket {
        var total: Int = 0
        var stages: [String: Int] = [:]
        var lastError: String = ""
        var lastStage: String = ""
        var lastAt: Double = 0
    }

    private static let lock = NSLock()
    nonisolated(unsafe) private static var buckets: [String: ProtoBucket] = [:]
    private static let maxProtocols = 64
    private static let maxStagesPerProtocol = 16

    static func record(protocol proto: String, stage: String, error: String) {
        let p = proto.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let key = p.isEmpty ? "unknown" : p
        let s = stage.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let stageKey = s.isEmpty ? "other" : s
        let truncatedError = error.count > 240 ? String(error.prefix(240)) + "…" : error
        let now = Date().timeIntervalSince1970

        lock.lock()
        var bucket = buckets[key] ?? ProtoBucket()
        if buckets[key] == nil, buckets.count >= maxProtocols {
            lock.unlock()
            return
        }
        bucket.total += 1
        if bucket.stages[stageKey] != nil || bucket.stages.count < maxStagesPerProtocol {
            bucket.stages[stageKey, default: 0] += 1
        }
        bucket.lastError = truncatedError
        bucket.lastStage = stageKey
        bucket.lastAt = now
        buckets[key] = bucket
        lock.unlock()
    }

    static func reset() {
        lock.lock()
        buckets.removeAll(keepingCapacity: false)
        lock.unlock()
    }

    static func snapshot() -> [String: Any] {
        lock.lock()
        let copy = buckets
        lock.unlock()
        var out: [String: Any] = [:]
        out.reserveCapacity(copy.count)
        for (proto, b) in copy {
            out[proto] = [
                "total": b.total,
                "stages": b.stages,
                "lastStage": b.lastStage,
                "lastError": b.lastError,
                "lastAt": b.lastAt,
            ]
        }
        return out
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
