import Foundation
import AppKit
import UniformTypeIdentifiers
import SystemConfiguration
import Darwin
import FlameShared
import Combine

/// 三端统一日志级别（`V`=详细调试、`I`=常规信息、`N`=重要通知、`W`=警告、`E`=错误）。
enum LogLevel: Int, Comparable, CaseIterable, Sendable {
    case verbose = 0
    case info = 1
    case notice = 2
    case warning = 3
    case error = 4

    static func < (lhs: LogLevel, rhs: LogLevel) -> Bool {
        lhs.rawValue < rhs.rawValue
    }

    var code: String {
        switch self {
        case .verbose: return "V"
        case .info: return "I"
        case .notice: return "N"
        case .warning: return "W"
        case .error: return "E"
        }
    }

    var title: String {
        switch self {
        case .verbose: return "详细"
        case .info: return "信息"
        case .notice: return "通知"
        case .warning: return "警告"
        case .error: return "错误"
        }
    }

    var symbol: String {
        switch self {
        case .verbose: return "ellipsis.circle"
        case .info: return "info.circle"
        case .notice: return "bell.circle.fill"
        case .warning: return "exclamationmark.triangle.fill"
        case .error: return "xmark.octagon.fill"
        }
    }

    init?(code: Substring) {
        switch code {
        case "V": self = .verbose
        case "I": self = .info
        case "N": self = .notice
        case "W": self = .warning
        case "E": self = .error
        default: return nil
        }
    }

    init?(eventSeverity: String) {
        switch eventSeverity.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
        case "v", "verbose", "debug": self = .verbose
        case "i", "info": self = .info
        case "n", "notice", "notify": self = .notice
        case "w", "warn", "warning": self = .warning
        case "e", "err", "error", "critical", "fatal": self = .error
        default: return nil
        }
    }
}

/// 主 App 统一诊断日志落盘器（写 `SharedStore.appLogURL`，5MB 原子滚动至 `.1`）。
enum AppDiagLog {
    private static let maxFileBytes: off_t = 5 * 1024 * 1024
    private static let queue = DispatchQueue(label: "com.alick.flame.app.diaglog", qos: .utility)
    private static let pid = getpid()

    static func log(_ level: LogLevel, _ tag: String, _ message: String) {
        let ts = formatTimestampUTC()
        let cleanTag = tag.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanMsg = message
            .replacingOccurrences(of: "\r\n", with: " ")
            .replacingOccurrences(of: "\n", with: " ")
            .replacingOccurrences(of: "\r", with: " ")
        let line = "\(ts) [\(level.code)] [pid=\(pid)] [\(cleanTag)] \(cleanMsg)\n"
        queue.async {
            writeLineLocked(line)
        }
    }

    static func notify(_ tag: String, _ message: String) {
        log(.notice, tag, message)
    }

    static func flush() {
        queue.sync {}
    }

    private static func formatTimestampUTC() -> String {
        var tv = timeval()
        gettimeofday(&tv, nil)
        var t = tv.tv_sec
        var cal = tm()
        gmtime_r(&t, &cal)
        let ms = Int(tv.tv_usec / 1000)
        return String(
            format: "%04d-%02d-%02dT%02d:%02d:%02d.%03dZ",
            cal.tm_year + 1900, cal.tm_mon + 1, cal.tm_mday,
            cal.tm_hour, cal.tm_min, cal.tm_sec, ms
        )
    }

    private static func writeLineLocked(_ line: String) {
        guard let url = SharedStore.appLogURL else { return }
        let path = url.path
        var st = stat()
        if stat(path, &st) == 0 && st.st_size >= maxFileBytes,
           let backupURL = SharedStore.appLogBackupURL {
            _ = Darwin.rename(path, backupURL.path)
        }
        let fd = open(path, O_WRONLY | O_CREAT | O_APPEND, 0o644)
        guard fd >= 0 else { return }
        defer { close(fd) }
        let bytes = Array(line.utf8)
        bytes.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return }
            var written = 0
            while written < raw.count {
                let w = write(fd, base.advanced(by: written), raw.count - written)
                if w < 0 {
                    if errno == EINTR { continue }
                    break
                }
                if w == 0 { break }
                written += w
            }
        }
    }
}

/// 统一日志条目。
struct LogEntry: Identifiable, Equatable {
    /// 由「来源 + 原始行 + 同内容出现序号」决定：内容不变时行 id 不变。
    let id: String
    /// 日志分级：详细 / 信息 / 通知 / 警告 / 错误
    let level: LogLevel
    /// 来源：ne / app / event / ts
    let source: String
    /// 扩展或应用日志里的 [tag] / 事件 category
    let tag: String
    /// 剥离出的进程 PID
    let pid: Int?
    /// 去掉时间戳、级别、PID 与 tag 的正文
    let text: String
    /// 时间列排序键（epoch 秒）。解析不出时间时为 0，降序时排在最后。
    let sortTime: TimeInterval
    /// 时间列的展示文本（本地时区 `HH:mm:ss`）；解析不出时间时为 "—"
    let timeText: String
    /// 原始行，用于生成稳定的行 id 与复制整行
    let raw: String

    var displaySource: String {
        switch source {
        case "sdp": return "SDP"
        case "ts": return "Tailscale"
        case "ne": return "隧道核心"
        case "app": return "应用"
        case "event": return "事件"
        default: return source
        }
    }
}

/// 聚合 App 侧日志、低频事件流与扩展落盘日志，供日志页筛选与搜索。
final class LogStore: ObservableObject, @unchecked Sendable {
    static let shared = LogStore()

    @Published private(set) var entries: [LogEntry] = []
    @Published private(set) var sources: [String] = ["app", "event", "ts", "ne"]

    private func rebuildSources() {
        var exts = Set<String>()
        var present = Set<String>()
        for e in entries {
            present.insert(e.source)
            if e.source == "ne", !e.tag.isEmpty {
                exts.insert(e.tag)
            }
        }
        var list = ["app", "event", "ts", "ne"].filter {
            $0 == "ne" || $0 == "app" || $0 == "event" || present.contains($0)
        }
        list.append(contentsOf: exts.sorted().map { "ne:\($0)" })
        if list != sources {
            sources = list
        }
    }

    private var cancellables = Set<AnyCancellable>()
    private var reloadScheduled = false
    private var pollTimer: Timer?
    private weak var engineRef: Engine?
    private weak var tsRef: TSManager?
    private let ioQueue = DispatchQueue(label: "com.alick.flame.logstore.io", qos: .utility)
    private let parser = LogLineParser()
    private var lastNESig: FileSignature?
    private var lastAppSig: FileSignature?
    private var lastEventsSig: FileSignature?
    private var lastTSCount = -1
    private var lastTSLine: String?

    private struct FileSignature: Equatable {
        let ino: UInt64
        let size: Int64
        let mtimeSec: Int
        let mtimeNsec: Int
    }

    var isVisible = false {
        didSet {
            guard isVisible != oldValue else { return }
            if isVisible {
                reload()
                startPolling()
            } else {
                stopPolling()
            }
        }
    }

    private func startPolling() {
        guard pollTimer == nil else { return }
        let timer = Timer(timeInterval: 1.5, repeats: true) { [weak self] _ in
            self?.reload()
        }
        RunLoop.main.add(timer, forMode: .default)
        pollTimer = timer
    }

    private func stopPolling() {
        pollTimer?.invalidate()
        pollTimer = nil
    }

    func clearMemoryCache() {
        guard !isVisible else { return }
        if !entries.isEmpty { entries.removeAll() }
        ioQueue.async { [weak self] in
            self?.lastNESig = nil
            self?.lastAppSig = nil
            self?.lastEventsSig = nil
            self?.lastTSCount = -1
            self?.lastTSLine = nil
        }
    }

    private init() {}

    func attach(engine: Engine, ts: TSManager) {
        engineRef = engine
        tsRef = ts
        engine.logChanged
            .receive(on: RunLoop.main)
            .sink { [weak self] _ in self?.scheduleReload() }
            .store(in: &cancellables)
        ts.objectWillChange
            .receive(on: RunLoop.main)
            .sink { [weak self] _ in self?.scheduleReload() }
            .store(in: &cancellables)
        scheduleReload()
    }

    func scheduleReload() {
        guard isVisible else { return }
        guard !reloadScheduled else { return }
        reloadScheduled = true
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.3) { [weak self] in
            self?.reloadScheduled = false
            self?.reload()
        }
    }

    func reload() {
        guard isVisible else { return }

        let tsLines = tsRef?.logs ?? []
        let tsTail = tsLines.last

        ioQueue.async { [weak self] in
            guard let self else { return }
            let neSig = Self.fileSignature(for: SharedStore.neLogURL)
            let appSig = Self.fileSignature(for: SharedStore.appLogURL)
            let eventsSig = Self.fileSignature(for: SharedStore.eventsLogURL)
            if neSig == self.lastNESig
                && appSig == self.lastAppSig
                && eventsSig == self.lastEventsSig
                && tsLines.count == self.lastTSCount
                && tsTail == self.lastTSLine {
                return
            }
            self.lastNESig = neSig
            self.lastAppSig = appSig
            self.lastEventsSig = eventsSig
            self.lastTSCount = tsLines.count
            self.lastTSLine = tsTail

            self.parser.resetOccurrences()
            var out: [LogEntry] = []
            out.append(contentsOf: self.parser.unifiedEntries(Self.readExtensionLog(), source: "ne"))
            out.append(contentsOf: self.parser.unifiedEntries(
                Self.readTailLines(from: SharedStore.appLogURL, tailLines: 800),
                source: "app"
            ))
            out.append(contentsOf: self.parser.eventEntries(
                Self.readTailLines(from: SharedStore.eventsLogURL, tailLines: 800)
            ))
            out.append(contentsOf: self.parser.managerEntries(tsLines, source: "ts"))
            self.publish(out)
        }
    }

    private func publish(_ out: [LogEntry]) {
        DispatchQueue.main.async { [weak self] in
            guard let self else { return }
            guard self.isVisible else { return }
            guard out != self.entries else { return }
            self.entries = out
            self.rebuildSources()
        }
    }

    // MARK: - 日志文件读取

    private static func fileSignature(for url: URL?) -> FileSignature? {
        guard let url else { return nil }
        var st = stat()
        guard stat(url.path, &st) == 0 else { return nil }
        return FileSignature(
            ino: UInt64(st.st_ino),
            size: Int64(st.st_size),
            mtimeSec: st.st_mtimespec.tv_sec,
            mtimeNsec: st.st_mtimespec.tv_nsec
        )
    }

    static func readTailLines(from url: URL?, tailLines: Int = 800) -> [String] {
        guard let url, let fh = FileHandle(forReadingAtPath: url.path) else { return [] }
        defer { try? fh.close() }

        let size = (try? fh.seekToEnd()) ?? 0
        guard size > 0 else { return [] }
        let maxRead = UInt64(max(1, tailLines) * 240)
        let readBytes = min(size, maxRead)
        let truncated = readBytes < size
        try? fh.seek(toOffset: size - readBytes)
        guard var data = try? fh.readToEnd(), !data.isEmpty else { return [] }
        if truncated, let nlIndex = data.firstIndex(of: 0x0A) {
            data = data[data.index(after: nlIndex)...]
        }
        let text = String(decoding: data, as: UTF8.self)
        return text
            .split(separator: "\n", omittingEmptySubsequences: true)
            .map { $0.hasSuffix("\r") ? String($0.dropLast()) : String($0) }
    }

    /// 读扩展落盘日志尾部（`flame-ne.log`，默认末尾 800 行）。
    static func readExtensionLog(tailLines: Int = 800) -> [String] {
        readTailLines(from: SharedStore.neLogURL, tailLines: tailLines)
    }
}

/// 把统一新格式日志、`flame-events.jsonl` 与 TSManager 内存日志解析成 `LogEntry`。
private final class LogLineParser {
    private struct RawEventLine: Decodable {
        let ts: Double?
        let pid: Int?
        let category: String?
        let severity: String?
        let title: String?
        let detail: String?
    }

    private var occurrences: [String: Int] = [:]
    private let jsonDecoder = JSONDecoder()

    func resetOccurrences() {
        occurrences.removeAll(keepingCapacity: true)
    }

    private let calendar: Calendar = {
        var c = Calendar(identifier: .gregorian)
        c.timeZone = .current
        return c
    }()

    private let isoMillisFormatter: ISO8601DateFormatter = {
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return f
    }()

    private let isoFormatter: ISO8601DateFormatter = {
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime]
        return f
    }()

    private let clockFormatter: DateFormatter = {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.timeZone = .current
        f.dateFormat = "HH:mm:ss"
        return f
    }()

    /// 解析统一新格式：`2026-12-14T10:55:01.234Z [V|I|N|W|E] [pid=1234] [tag] 正文`
    func unifiedEntries(_ lines: [String], source: String) -> [LogEntry] {
        var out: [LogEntry] = []
        out.reserveCapacity(lines.count)
        for line in lines {
            let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else { continue }
            let (stamp, afterStamp) = splitFirst(line[...])
            let timestamp = parseISO8601(stamp)

            var cursor = afterStamp.drop(while: { $0 == " " })
            var level: LogLevel = .info
            if cursor.first == "[" {
                let afterOpen = cursor.index(after: cursor.startIndex)
                if afterOpen < cursor.endIndex,
                   let close = cursor[afterOpen...].firstIndex(of: "]"),
                   let parsedLevel = LogLevel(code: cursor[afterOpen..<close]) {
                    level = parsedLevel
                    cursor = cursor[cursor.index(after: close)...].drop(while: { $0 == " " })
                }
            }

            var pid: Int? = nil
            if cursor.hasPrefix("[pid="), let close = cursor.firstIndex(of: "]") {
                let numStart = cursor.index(cursor.startIndex, offsetBy: 5)
                if numStart < close {
                    pid = Int(cursor[numStart..<close])
                }
                cursor = cursor[cursor.index(after: close)...].drop(while: { $0 == " " })
            }

            let (tag, text) = splitTag(cursor)
            out.append(entry(
                source: source,
                level: level,
                pid: pid,
                timestamp: timestamp,
                tag: tag,
                text: text,
                raw: line
            ))
        }
        return out
    }

    /// 解析低频事件流 `flame-events.jsonl`。
    func eventEntries(_ lines: [String]) -> [LogEntry] {
        var out: [LogEntry] = []
        out.reserveCapacity(lines.count)
        for line in lines {
            let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty,
                  let data = trimmed.data(using: .utf8),
                  let ev = try? jsonDecoder.decode(RawEventLine.self, from: data) else {
                continue
            }
            let ts = ev.ts ?? 0
            let timestamp = ts > 0 ? Date(timeIntervalSince1970: ts) : nil
            let level = LogLevel(eventSeverity: ev.severity ?? "") ?? .info
            let tag = (ev.category ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            let title = (ev.title ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            let detail = (ev.detail ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            let body = detail.isEmpty ? title : "\(title) — \(detail)"
            out.append(entry(
                source: "event",
                level: level,
                pid: ev.pid,
                timestamp: timestamp,
                tag: tag,
                text: body,
                raw: line
            ))
        }
        return out
    }

    /// `TSManager` 内存日志（`HH:mm:ss [tag] 正文`）。
    func managerEntries(_ lines: [String], source: String) -> [LogEntry] {
        var entries: [LogEntry] = []
        var dayOffset: TimeInterval = 0
        var laterSeconds: Int?
        let startOfToday = calendar.startOfDay(for: Date())

        for line in lines.reversed() {
            var rest = line[...]
            var timestamp: Date?

            let (stamp, afterStamp) = splitFirst(rest)
            if let seconds = Self.secondsOfDay(stamp) {
                if let later = laterSeconds, seconds > later { dayOffset -= 86_400 }
                laterSeconds = seconds
                timestamp = startOfToday.addingTimeInterval(TimeInterval(seconds) + dayOffset)
                rest = afterStamp
            }

            let (tag, text) = splitTag(rest)
            entries.append(entry(
                source: source,
                level: .info,
                pid: nil,
                timestamp: timestamp,
                tag: tag,
                text: text,
                raw: line
            ))
        }
        return entries.reversed()
    }

    private func parseISO8601(_ token: Substring) -> Date? {
        guard !token.isEmpty else { return nil }
        let s = String(token)
        return isoMillisFormatter.date(from: s) ?? isoFormatter.date(from: s)
    }

    private func entry(
        source: String,
        level: LogLevel,
        pid: Int?,
        timestamp: Date?,
        tag: String,
        text: String,
        raw: String
    ) -> LogEntry {
        let base = "\(source)|\(raw)"
        let occurrence = occurrences[base, default: 0]
        occurrences[base] = occurrence + 1
        return LogEntry(
            id: "\(base)#\(occurrence)",
            level: level,
            source: source,
            tag: tag,
            pid: pid,
            text: text,
            sortTime: timestamp?.timeIntervalSince1970 ?? 0,
            timeText: timestamp.map { clockFormatter.string(from: $0) } ?? "—",
            raw: raw
        )
    }

    private func splitFirst(_ s: Substring) -> (Substring, Substring) {
        guard let space = s.firstIndex(of: " ") else { return ("", s) }
        return (s[..<space], s[s.index(after: space)...])
    }

    private func splitTag(_ body: Substring) -> (tag: String, text: String) {
        let trimmed = body.trimmingCharacters(in: .whitespaces)
        guard trimmed.first == "[", let close = trimmed.firstIndex(of: "]") else {
            return ("", trimmed)
        }
        let tag = trimmed[trimmed.index(after: trimmed.startIndex)..<close]
        let text = trimmed[trimmed.index(after: close)...]
            .trimmingCharacters(in: .whitespaces)
        return (String(tag), text)
    }

    private static func secondsOfDay(_ token: Substring) -> Int? {
        let parts = token.split(separator: ":")
        guard parts.count == 3,
              let hour = Int(parts[0]), let minute = Int(parts[1]), let second = Int(parts[2]),
              (0..<24).contains(hour), (0..<60).contains(minute), (0..<60).contains(second)
        else { return nil }
        return hour * 3_600 + minute * 60 + second
    }
}

// MARK: - 一键导出脱敏诊断包（沙箱原生实现）

enum DiagnosticBundleExporter {
    struct Options: Sendable {
        var redactDomainsAndIPs: Bool = false
    }

    struct ProfileSummary: Sendable {
        let proxyCount: Int
        let proxyGroupCount: Int
        let ruleCount: Int
        let routingMode: String
        let takeoverMode: String
        let logLevelPreference: String
    }

    private final class HelperFetchResultBox: @unchecked Sendable {
        private let lock = NSLock()
        private var data: Data?
        private var statusCode: Int?
        private var error: Error?

        func set(data: Data?, statusCode: Int?, error: Error?) {
            lock.lock()
            self.data = data
            self.statusCode = statusCode
            self.error = error
            lock.unlock()
        }

        func get() -> (Data?, Int?, Error?) {
            lock.lock()
            defer { lock.unlock() }
            return (data, statusCode, error)
        }
    }

    private static let exportQueue = DispatchQueue(label: "com.alick.flame.diagnostics.export", qos: .utility)

    @MainActor
    static func captureProfileSummary() -> ProfileSummary {
        let effective = ProfileStore.shared.effectiveProfile()
        return ProfileSummary(
            proxyCount: effective.proxies.count,
            proxyGroupCount: effective.proxyGroups.count,
            ruleCount: effective.rules.count,
            routingMode: MergedVPN.shared.routingMode.rawValue,
            takeoverMode: MergedVPN.shared.takeoverMode.rawValue,
            logLevelPreference: LogLevelPreference.value
        )
    }

    @MainActor
    static func defaultFilename() -> String {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.dateFormat = "yyyyMMdd-HHmmss"
        return "Flame-Diagnostics-\(f.string(from: Date())).zip"
    }

    /// 弹出原生 `NSSavePanel`（含「脱敏域名与公网 IP」勾选开关），导出完成后提示并支持在 Finder 中显示。
    @MainActor
    static func presentSavePanelAndExport(
        onStart: (@MainActor () -> Void)? = nil,
        onFinish: (@MainActor (Result<URL, Error>) -> Void)? = nil
    ) {
        let panel = NSSavePanel()
        panel.title = "导出诊断包"
        panel.message = "导出环境信息、三端日志、运行状态与强制脱敏配置（绝不包含密钥或私钥）。"
        panel.nameFieldStringValue = defaultFilename()
        panel.allowedContentTypes = [.zip]
        panel.canCreateDirectories = true

        let checkbox = NSButton(checkboxWithTitle: "脱敏域名与公网 IP", target: nil, action: nil)
        checkbox.state = .off
        checkbox.toolTip = "勾选后将日志、事件、状态和配置中的域名及公网 IP 替换为脱敏占位符"
        let hint = NSTextField(labelWithString: "密码、令牌、私钥与 CA 密钥始终自动脱敏，绝不导出 secrets.json。")
        hint.font = .systemFont(ofSize: 11)
        hint.textColor = .secondaryLabelColor
        let stack = NSStackView(views: [checkbox, hint])
        stack.orientation = .vertical
        stack.alignment = .leading
        stack.spacing = 4
        stack.edgeInsets = NSEdgeInsets(top: 8, left: 12, bottom: 8, right: 12)
        stack.frame = NSRect(x: 0, y: 0, width: 420, height: 50)
        panel.accessoryView = stack

        guard panel.runModal() == .OK, let destinationURL = panel.url else { return }
        let options = Options(redactDomainsAndIPs: checkbox.state == .on)
        let summary = captureProfileSummary()
        onStart?()
        export(to: destinationURL, options: options, summary: summary) { result in
            onFinish?(result)
            presentResultAlert(result: result)
        }
    }

    @MainActor
    private static func presentResultAlert(result: Result<URL, Error>) {
        let alert = NSAlert()
        switch result {
        case .success(let url):
            alert.alertStyle = .informational
            alert.messageText = "诊断包导出完成"
            alert.informativeText = "已保存到：\(url.path)"
            alert.addButton(withTitle: "在 Finder 中显示")
            alert.addButton(withTitle: "好")
            if alert.runModal() == .alertFirstButtonReturn {
                NSWorkspace.shared.activateFileViewerSelecting([url])
            }
        case .failure(let error):
            alert.alertStyle = .warning
            alert.messageText = "诊断包导出失败"
            alert.informativeText = error.localizedDescription
            alert.addButton(withTitle: "好")
            alert.runModal()
        }
    }

    static func export(
        to destinationURL: URL,
        options: Options,
        summary: ProfileSummary,
        completion: @escaping @MainActor @Sendable (Result<URL, Error>) -> Void
    ) {
        exportQueue.async {
            let result = Result<URL, Error> {
                try performExportSync(to: destinationURL, options: options, summary: summary)
                return destinationURL
            }
            if case .success = result {
                AppDiagLog.notify("diag", "诊断包已导出: \(destinationURL.lastPathComponent) redactDomainsAndIPs=\(options.redactDomainsAndIPs)")
            } else if case .failure(let err) = result {
                AppDiagLog.log(.error, "diag", "诊断包导出失败: \(err.localizedDescription)")
            }
            Task { @MainActor in
                completion(result)
            }
        }
    }

    private static func performExportSync(
        to destinationURL: URL,
        options: Options,
        summary: ProfileSummary
    ) throws {
        AppDiagLog.flush()
        let fm = FileManager.default
        let stagingRoot = fm.temporaryDirectory
            .appendingPathComponent("flame-diag-\(UUID().uuidString)", isDirectory: true)
        let bundleName = destinationURL.deletingPathExtension().lastPathComponent
        let safeDirName = bundleName.isEmpty ? "Flame-Diagnostics" : bundleName
        let tempDir = stagingRoot.appendingPathComponent(safeDirName, isDirectory: true)
        try fm.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: stagingRoot) }

        var manifest: [String] = []

        // 1. env.json
        let envData = buildEnvJSON(summary: summary)
        try envData.write(to: tempDir.appendingPathComponent("env.json"), options: .atomic)
        manifest.append("env.json")

        // 2. state.json
        if let stateURL = SharedStore.stateURL, let rawState = try? Data(contentsOf: stateURL) {
            let outData = maybeRedactData(rawState, redactDomainsAndIPs: options.redactDomainsAndIPs)
            try outData.write(to: tempDir.appendingPathComponent("state.json"), options: .atomic)
            manifest.append("state.json")
        } else {
            manifest.append("state.json (缺失)")
        }

        // 3. flame-events.jsonl & .1
        for (url, name) in [
            (SharedStore.eventsLogURL, "flame-events.jsonl"),
            (SharedStore.eventsLogBackupURL, "flame-events.jsonl.1"),
        ] {
            if let url, let raw = try? Data(contentsOf: url) {
                let outData = maybeRedactData(raw, redactDomainsAndIPs: options.redactDomainsAndIPs)
                try outData.write(to: tempDir.appendingPathComponent(name), options: .atomic)
                manifest.append(name)
            }
        }

        // 4. flame-ne.log & .1（单文件截取末尾最多 4MB）
        for (url, name) in [
            (SharedStore.neLogURL, "flame-ne.log"),
            (SharedStore.neLogBackupURL, "flame-ne.log.1"),
        ] {
            if let url, let raw = readTrailingData(url: url, maxBytes: 4 * 1024 * 1024) {
                let outData = maybeRedactData(raw, redactDomainsAndIPs: options.redactDomainsAndIPs)
                try outData.write(to: tempDir.appendingPathComponent(name), options: .atomic)
                manifest.append(name)
            }
        }

        // 5. flame-app.log & .1（单文件截取末尾最多 2MB）
        for (url, name) in [
            (SharedStore.appLogURL, "flame-app.log"),
            (SharedStore.appLogBackupURL, "flame-app.log.1"),
        ] {
            if let url, let raw = readTrailingData(url: url, maxBytes: 2 * 1024 * 1024) {
                let outData = maybeRedactData(raw, redactDomainsAndIPs: options.redactDomainsAndIPs)
                try outData.write(to: tempDir.appendingPathComponent(name), options: .atomic)
                manifest.append(name)
            }
        }

        // 6. flame-helper.log（通过 loopback HTTP 获取，2 秒超时）
        let helperRaw = fetchHelperLogs()
        let helperOut = options.redactDomainsAndIPs ? redactDomainsAndIPs(in: helperRaw) : helperRaw
        try Data(helperOut.utf8).write(to: tempDir.appendingPathComponent("flame-helper.log"), options: .atomic)
        manifest.append("flame-helper.log")

        // 7. system-network.json（SystemConfiguration 原生 API）
        let sysNetData = maybeRedactData(buildSystemNetworkSnapshot(), redactDomainsAndIPs: options.redactDomainsAndIPs)
        try sysNetData.write(to: tempDir.appendingPathComponent("system-network.json"), options: .atomic)
        manifest.append("system-network.json")

        // 8. profile-sanitized.yaml（强制脱敏，绝不打包 secrets.json）
        if let profileURL = SharedStore.fileURL("profile.yaml"),
           let rawProfile = try? String(contentsOf: profileURL, encoding: .utf8) {
            var sanitized = sanitizeProfileText(rawProfile)
            if options.redactDomainsAndIPs {
                sanitized = redactDomainsAndIPs(in: sanitized)
            }
            try Data(sanitized.utf8).write(to: tempDir.appendingPathComponent("profile-sanitized.yaml"), options: .atomic)
            manifest.append("profile-sanitized.yaml")
        } else {
            manifest.append("profile-sanitized.yaml (缺失)")
        }

        // 9. README.txt
        let readme = buildReadme(manifest: manifest, options: options, summary: summary)
        try Data(readme.utf8).write(to: tempDir.appendingPathComponent("README.txt"), options: .atomic)

        // 使用沙箱原生 NSFileCoordinator(.forUploading) 打包为 zip
        var coordError: NSError?
        var copyError: Error?
        NSFileCoordinator().coordinate(
            readingItemAt: tempDir,
            options: .forUploading,
            error: &coordError
        ) { zipURL in
            do {
                if fm.fileExists(atPath: destinationURL.path) {
                    try fm.removeItem(at: destinationURL)
                }
                try fm.copyItem(at: zipURL, to: destinationURL)
            } catch {
                copyError = error
            }
        }
        if let copyError { throw copyError }
        if let coordError { throw coordError }
    }

    private static func buildEnvJSON(summary: ProfileSummary) -> Data {
        let info = Bundle.main.infoDictionary
        let version = (info?["CFBundleShortVersionString"] as? String) ?? "unknown"
        let build = (info?["CFBundleVersion"] as? String) ?? "unknown"
        let arch: String = {
            #if arch(arm64)
            return "arm64"
            #elseif arch(x86_64)
            return "x86_64"
            #else
            return "unknown"
            #endif
        }()
        let iso = ISO8601DateFormatter()
        iso.formatOptions = [.withInternetDateTime, .withFractionalSeconds]

        let payload: [String: Any] = [
            "appVersion": version,
            "appBuild": build,
            "osVersion": ProcessInfo.processInfo.operatingSystemVersionString,
            "architecture": arch,
            "exportedAt": iso.string(from: Date()),
            "logLevelPreference": summary.logLevelPreference.isEmpty ? "default" : summary.logLevelPreference,
            "profileSummary": [
                "proxyCount": summary.proxyCount,
                "proxyGroupCount": summary.proxyGroupCount,
                "ruleCount": summary.ruleCount,
                "routingMode": summary.routingMode,
                "takeoverMode": summary.takeoverMode,
            ],
        ]
        return (try? JSONSerialization.data(withJSONObject: payload, options: [.prettyPrinted, .sortedKeys]))
            ?? Data("{}".utf8)
    }

    private static func buildSystemNetworkSnapshot() -> Data {
        let store = SCDynamicStoreCreate(nil, "com.alick.flame.diagnostics" as CFString, nil, nil)
        let proxies = (SCDynamicStoreCopyProxies(store) as? [String: Any]) ?? [:]
        let globalDNS = store.flatMap {
            SCDynamicStoreCopyValue($0, "State:/Network/Global/DNS" as CFString) as? [String: Any]
        } ?? [:]
        let payload: [String: Any] = [
            "proxies": sanitizeJSONValue(proxies),
            "globalDNS": sanitizeJSONValue(globalDNS),
        ]
        return (try? JSONSerialization.data(withJSONObject: payload, options: [.prettyPrinted, .sortedKeys]))
            ?? Data("{}".utf8)
    }

    private static func sanitizeJSONValue(_ value: Any) -> Any {
        if let dict = value as? [String: Any] {
            var out: [String: Any] = [:]
            for (k, v) in dict { out[k] = sanitizeJSONValue(v) }
            return out
        }
        if let arr = value as? [Any] {
            return arr.map { sanitizeJSONValue($0) }
        }
        if value is String || value is NSNumber || value is Bool || value is NSNull {
            return value
        }
        if let date = value as? Date {
            return ISO8601DateFormatter().string(from: date)
        }
        if let data = value as? Data {
            return "<Data \(data.count) bytes>"
        }
        return String(describing: value)
    }

    private static func fetchHelperLogs() -> String {
        guard let url = URL(string: "http://\(FlameHelperConstants.httpHost):\(FlameHelperConstants.httpPort)/logs") else {
            return "FlameHelper 日志地址无效\n"
        }
        var req = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalAndRemoteCacheData, timeoutInterval: 2.0)
        req.httpMethod = "GET"
        req.setValue("\(FlameHelperConstants.httpHost):\(FlameHelperConstants.httpPort)", forHTTPHeaderField: "Host")
        req.setValue("close", forHTTPHeaderField: "Connection")

        let cfg = URLSessionConfiguration.ephemeral
        cfg.timeoutIntervalForRequest = 2.0
        cfg.timeoutIntervalForResource = 2.0
        let session = URLSession(configuration: cfg)
        defer { session.invalidateAndCancel() }

        let box = HelperFetchResultBox()
        let sem = DispatchSemaphore(value: 0)
        session.dataTask(with: req) { data, resp, error in
            box.set(data: data, statusCode: (resp as? HTTPURLResponse)?.statusCode, error: error)
            sem.signal()
        }.resume()

        if sem.wait(timeout: .now() + 2.2) == .timedOut {
            return "FlameHelper 未运行或请求超时（2 秒，127.0.0.1:\(FlameHelperConstants.httpPort)/logs）\n"
        }
        let (data, statusCode, error) = box.get()
        if let error {
            return "FlameHelper 不可达或未运行：\(error.localizedDescription)\n"
        }
        guard let statusCode, statusCode == 200 else {
            return "FlameHelper /logs 返回状态码 \(statusCode.map(String.init) ?? "unknown")\n"
        }
        guard let data, !data.isEmpty else {
            return "FlameHelper 当前无日志内容\n"
        }
        return String(decoding: data, as: UTF8.self)
    }

    private static func readTrailingData(url: URL, maxBytes: UInt64) -> Data? {
        guard let fh = FileHandle(forReadingAtPath: url.path) else { return nil }
        defer { try? fh.close() }
        let size = (try? fh.seekToEnd()) ?? 0
        let toRead = min(size, maxBytes)
        let truncated = toRead < size
        try? fh.seek(toOffset: size - toRead)
        guard var data = try? fh.readToEnd() else { return nil }
        if truncated, let nl = data.firstIndex(of: 0x0A) {
            data = data[data.index(after: nl)...]
        }
        return data
    }

    private static func maybeRedactData(_ data: Data, redactDomainsAndIPs: Bool) -> Data {
        var text = String(decoding: data, as: UTF8.self)
        text = sanitizeLogSecrets(text)
        if redactDomainsAndIPs {
            text = Self.redactDomainsAndIPs(in: text)
        }
        return Data(text.utf8)
    }

    /// 对日志与状态文本强制脱敏 URL 凭据/查询令牌及 PEM 私钥（无论是否勾选域名脱敏均执行）。
    private static func sanitizeLogSecrets(_ raw: String) -> String {
        var text = pemPrivateKeyRegex.stringByReplacingMatches(
            in: raw,
            range: NSRange(raw.startIndex..., in: raw),
            withTemplate: "<REDACTED_PRIVATE_KEY>"
        )
        text = urlUserInfoRegex.stringByReplacingMatches(
            in: text,
            range: NSRange(text.startIndex..., in: text),
            withTemplate: "$1<REDACTED>@"
        )
        text = urlQueryTokenRegex.stringByReplacingMatches(
            in: text,
            range: NSRange(text.startIndex..., in: text),
            withTemplate: "$1<REDACTED>"
        )
        return text
    }

    private static func buildReadme(manifest: [String], options: Options, summary: ProfileSummary) -> String {
        let iso = ISO8601DateFormatter().string(from: Date())
        let domainStatus = options.redactDomainsAndIPs ? "已开启（域名与公网 IP 已替换为占位符）" : "未开启（保留域名与 IP）"
        return """
Flame 诊断包说明
==============
导出时间: \(iso)
路由/接管模式: \(summary.routingMode) / \(summary.takeoverMode)
配置摘要: 节点 \(summary.proxyCount) · 策略组 \(summary.proxyGroupCount) · 规则 \(summary.ruleCount)

脱敏状态:
- 敏感凭据脱敏: 已强制开启（password/uuid/token/secret/private-key/preshared-key/auth/cookie/username/URL userinfo 等已替换为 <REDACTED>；绝不包含 secrets.json 或私钥/CA 密钥）
- 域名与公网 IP 脱敏: \(domainStatus)

包含清单:
\(manifest.map { "- \($0)" }.joined(separator: "\n"))
"""
    }

    // MARK: - 脱敏规则

    private static let sensitiveKeyNames: Set<String> = [
        "password", "passwd", "pwd", "uuid", "token", "access-token", "access_token",
        "refresh-token", "refresh_token", "secret", "client-secret", "client_secret",
        "secret-key", "secret_key", "private-key", "privatekey", "private_key",
        "preshared-key", "presharedkey", "preshared_key", "psk",
        "auth", "authentication", "authorization", "cookie",
        "obfs-password", "obfs_password", "cipher-key", "cipher_key",
        "public-key", "publickey", "public_key", "short-id", "shortid", "short_id",
        "username", "ca-passphrase", "ca_passphrase", "ca-p12", "ca_p12",
        "auth-key", "auth_key", "auth-str", "auth_str", "passphrase",
        "tls-key", "tls_key", "client-key", "client_key",
        "encryption-key", "encryption_key",
    ]

    private static let inlineSensitiveRegex = try! NSRegularExpression(
        pattern: #"(?i)(^|[\s,{])(['"]?(?:password|passwd|pwd|uuid|token|access[-_]?token|refresh[-_]?token|secret(?:[-_]?key)?|client[-_]?secret|private[-_]?key|preshared[-_]?key|psk|auth(?:orization|entication|[-_]?key|[-_]?str)?|cookie|obfs[-_]?password|cipher[-_]?key|public[-_]?key|short[-_]?id|username|ca[-_]?passphrase|ca[-_]?p12|passphrase|tls[-_]?key|client[-_]?key|encryption[-_]?key)['"]?\s*[:=]\s*)(?![{\[])([^,}\]\r\n#]+)"#
    )
    private static let pemPrivateKeyRegex = try! NSRegularExpression(
        pattern: #"-----BEGIN [^-]*PRIVATE KEY-----[\s\S]*?-----END [^-]*PRIVATE KEY-----"#
    )
    private static let urlUserInfoRegex = try! NSRegularExpression(
        pattern: #"([a-zA-Z][a-zA-Z0-9+.-]*://)([^/\s"'@]+)@"#
    )
    private static let urlQueryTokenRegex = try! NSRegularExpression(
        pattern: #"(?i)([?&](?:token|secret|key|auth|password|pwd|access_token|refresh_token|sig|signature|cookie)=)([^&#\s"']+)"#
    )
    private static let ipv4Regex = try! NSRegularExpression(
        pattern: #"(?<![0-9.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![0-9.])"#
    )
    private static let ipv6Regex = try! NSRegularExpression(
        pattern: #"(?<![0-9a-fA-F:])(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(?![0-9a-fA-F:])"#
    )
    private static let domainRegex = try! NSRegularExpression(
        pattern: #"(?<![a-zA-Z0-9._-])((?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,24})(?![a-zA-Z0-9._-])"#
    )

    private static let preservedFileExtensions: Set<String> = [
        "log", "json", "jsonl", "yaml", "yml", "txt", "conf", "ini", "pid", "zip",
        "plist", "xml", "csv", "db", "sqlite", "crt", "pem", "p12", "key",
        "swift", "go", "py", "sh", "md", "bak", "prev", "tmp", "lock", "mmdb",
        "dat", "bin", "dylib", "app", "xpc", "framework", "local", "localhost",
        "arpa", "internal",
    ]

    static func sanitizeProfileText(_ raw: String) -> String {
        var text = pemPrivateKeyRegex.stringByReplacingMatches(
            in: raw,
            range: NSRange(raw.startIndex..., in: raw),
            withTemplate: "<REDACTED_PRIVATE_KEY>"
        )

        // 逐行处理 YAML 块标量与常规键值，再对单行做内联键/URL 脱敏
        let lines = text.components(separatedBy: "\n")
        var resultLines: [String] = []
        resultLines.reserveCapacity(lines.count)
        var blockScalarIndent: Int? = nil

        for line in lines {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            let indent = line.prefix(while: { $0 == " " || $0 == "\t" }).count

            if let blockIndent = blockScalarIndent {
                if !trimmed.isEmpty && indent > blockIndent {
                    resultLines.append(String(repeating: " ", count: indent) + "<REDACTED>")
                    continue
                } else if !trimmed.isEmpty {
                    blockScalarIndent = nil
                }
            }

            if !trimmed.hasPrefix("#"),
               let colon = trimmed.firstIndex(of: ":") {
                var keyPart = trimmed[..<colon].trimmingCharacters(in: .whitespaces)
                if keyPart.hasPrefix("- ") {
                    keyPart = keyPart.dropFirst(2).trimmingCharacters(in: .whitespaces)
                }
                keyPart = keyPart.trimmingCharacters(in: CharacterSet(charactersIn: "\"'")).lowercased()
                let afterColon = trimmed[trimmed.index(after: colon)...].trimmingCharacters(in: .whitespaces)
                if sensitiveKeyNames.contains(keyPart),
                   afterColon == "|" || afterColon == "|-" || afterColon == "|+" || afterColon == ">" || afterColon == ">-" || afterColon == ">+" {
                    blockScalarIndent = indent
                    resultLines.append(line)
                    continue
                }
            }

            var updated = inlineSensitiveRegex.stringByReplacingMatches(
                in: line,
                range: NSRange(line.startIndex..., in: line),
                withTemplate: "$1$2<REDACTED>"
            )
            updated = urlUserInfoRegex.stringByReplacingMatches(
                in: updated,
                range: NSRange(updated.startIndex..., in: updated),
                withTemplate: "$1<REDACTED>@"
            )
            updated = urlQueryTokenRegex.stringByReplacingMatches(
                in: updated,
                range: NSRange(updated.startIndex..., in: updated),
                withTemplate: "$1<REDACTED>"
            )
            resultLines.append(updated)
        }
        text = resultLines.joined(separator: "\n")
        return text
    }

    static func redactDomainsAndIPs(in text: String) -> String {
        var out = replaceMatches(in: text, regex: ipv4Regex) { match, nsText in
            guard match.numberOfRanges == 5,
                  let a = Int(nsText.substring(with: match.range(at: 1))),
                  let b = Int(nsText.substring(with: match.range(at: 2))),
                  let c = Int(nsText.substring(with: match.range(at: 3))),
                  let d = Int(nsText.substring(with: match.range(at: 4))),
                  (0...255).contains(a), (0...255).contains(b),
                  (0...255).contains(c), (0...255).contains(d) else {
                return nil
            }
            if isPrivateOrSpecialIPv4(a, b, c, d) { return nil }
            return "<REDACTED_IP>"
        }

        out = replaceMatches(in: out, regex: ipv6Regex) { match, nsText in
            let token = nsText.substring(with: match.range)
            var addr6 = in6_addr()
            guard token.withCString({ inet_pton(AF_INET6, $0, &addr6) }) == 1 else {
                return nil
            }
            if isPrivateOrSpecialIPv6(addr6) { return nil }
            return "<REDACTED_IPv6>"
        }

        out = replaceMatches(in: out, regex: domainRegex) { match, nsText in
            let host = nsText.substring(with: match.range(at: 1))
            let lower = host.lowercased()
            if lower == "localhost"
                || lower.hasPrefix("com.alick.flame")
                || lower.hasPrefix("com.apple.") {
                return nil
            }
            if let lastDot = lower.lastIndex(of: ".") {
                let tld = String(lower[lower.index(after: lastDot)...])
                if preservedFileExtensions.contains(tld) {
                    return nil
                }
            }
            return "<REDACTED_DOMAIN>"
        }
        return out
    }

    private static func replaceMatches(
        in text: String,
        regex: NSRegularExpression,
        transform: (NSTextCheckingResult, NSString) -> String?
    ) -> String {
        let nsText = text as NSString
        let matches = regex.matches(in: text, range: NSRange(location: 0, length: nsText.length))
        guard !matches.isEmpty else { return text }
        let mutable = NSMutableString(string: text)
        for match in matches.reversed() {
            if let replacement = transform(match, nsText) {
                mutable.replaceCharacters(in: match.range, with: replacement)
            }
        }
        return mutable as String
    }

    private static func isPrivateOrSpecialIPv4(_ a: Int, _ b: Int, _ c: Int, _ d: Int) -> Bool {
        if a == 0 || a == 10 || a == 127 || a >= 224 { return true }
        if a == 169 && b == 254 { return true }
        if a == 172 && (16...31).contains(b) { return true }
        if a == 192 && b == 168 { return true }
        if a == 100 && (64...127).contains(b) { return true }
        if a == 198 && (b == 18 || b == 19) { return true }
        return false
    }

    private static func isPrivateOrSpecialIPv6(_ addr: in6_addr) -> Bool {
        let bytes = withUnsafeBytes(of: addr) { Array($0) }
        guard bytes.count == 16 else { return true }
        let allZeroExceptLast = bytes[0..<15].allSatisfy { $0 == 0 }
        if allZeroExceptLast && (bytes[15] == 0 || bytes[15] == 1) { return true } // :: or ::1
        if bytes[0] == 0xFE && (bytes[1] & 0xC0) == 0x80 { return true } // fe80::/10
        if (bytes[0] & 0xFE) == 0xFC { return true } // fc00::/7
        if bytes[0] == 0xFF { return true } // multicast
        return false
    }
}
