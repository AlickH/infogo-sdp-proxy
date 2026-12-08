import Foundation
import FlameShared
import Combine

/// 日志严重级别（与 NE 扩展 `Diag.inferredLevel` 口径对齐）。
enum LogLevel: Int, Comparable, CaseIterable, Sendable {
    case info = 0
    case warning = 1
    case error = 2

    static func < (lhs: LogLevel, rhs: LogLevel) -> Bool {
        lhs.rawValue < rhs.rawValue
    }

    var title: String {
        switch self {
        case .info: return "信息"
        case .warning: return "警告"
        case .error: return "错误"
        }
    }

    var symbol: String {
        switch self {
        case .info: return "info.circle"
        case .warning: return "exclamationmark.triangle.fill"
        case .error: return "xmark.octagon.fill"
        }
    }
}

/// 统一日志条目。
///
/// 两个 App 侧来源的原始格式不同（engine 是 `yyyy/MM/dd HH:mm:ss`，Tailscale
/// 是 `HH:mm:ss`；扩展侧是 `ISO8601 [tag] 文本`），这里统一成「时间 + 级别 + 来源 +
/// 类型 + 正文」，界面按列展示、按级别页签与来源菜单过滤、按文本搜索。
struct LogEntry: Identifiable, Equatable {
    /// 由「来源 + 原始行 + 同内容出现序号」决定：内容不变时行 id 不变，
    /// 追加日志不会让整张表所有行都变成新行。
    let id: String
    /// 日志分级：信息 / 警告 / 错误
    let level: LogLevel
    /// 来源：sdp / ts / ne
    let source: String
    /// 扩展日志里的 [tag]，没有则为空
    let tag: String
    /// 去掉时间戳与 tag 的正文
    let text: String
    /// 时间列排序键（epoch 秒）。解析不出时间时为 0，降序时排在最后。
    let sortTime: TimeInterval
    /// 时间列的展示文本（本地时区 `HH:mm:ss`）；解析不出时间时为 "—"
    let timeText: String
    /// 原始行，用于生成稳定的行 id
    let raw: String

    var displaySource: String {
        switch source {
        case "sdp": return "SDP"
        case "ts": return "Tailscale"
        case "ne": return "隧道核心"
        default: return source
        }
    }
}

/// 聚合 App 侧日志与扩展落盘日志，供日志页筛选与搜索。
///
/// 为什么不在各 Manager 里直接做：日志页要能跨来源统一看，
/// 而各 Manager 只维护自己那一份（且都截断到 300 行）。这里在每次
/// 刷新时把三份拼起来，按来源打标，并额外读扩展落盘的日志——
/// 那份信息最全（带 [tag]），也是排查数据面问题的唯一来源。
/// `@unchecked Sendable`：entries 只在主线程写（reload 由主队列调度），
/// 读取方是 SwiftUI。
final class LogStore: ObservableObject, @unchecked Sendable {
    static let shared = LogStore()

    @Published private(set) var entries: [LogEntry] = []

    /// 筛选器列出的来源。
    ///
    /// **动态收集**，不再写死 `["sdp","ts","ne"]`：扩展日志里有
    /// rule / proxy / pump / dns / hysteria / token 等十来种 tag，写死四类
    /// 会让 UI 只看到 3% 的日志（实测 rule 有 2.8 万行、proxy 2.8 千行，
    /// 全在筛选器外，排查时根本看不到）。
    ///
    /// 每项形如 `ne`（整个扩展）或 `ne:rule`（扩展里的某一类）。
    @Published private(set) var sources: [String] = ["sdp", "ts", "ne"]

    /// 按当前 entries 重算可筛选来源。保持稳定顺序，避免界面跳动。
    private func rebuildSources() {
        var exts = Set<String>()
        var managers = Set<String>()
        for e in entries {
            if e.source == "ne" {
                if !e.tag.isEmpty { exts.insert(e.tag) }
            } else {
                managers.insert(e.source)
            }
        }
        let order = ["sdp", "ts"]
        var list = order.filter { managers.contains($0) }
        list.append("ne")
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
    private let ioQueue = DispatchQueue(label: "com.infogo.sdp.logstore.io", qos: .utility)
    private let parser = LogLineParser()
    private var lastExtSignature: ExtFileSignature?
    private var lastSDPCount = -1
    private var lastTSCount = -1

    private struct ExtFileSignature: Equatable {
        let ino: UInt64
        let size: Int64
        let mtimeSec: Int
        let mtimeNsec: Int
    }

    /// 日志页是否可见。不可见时完全不读文件、不解析、不轮询；
    /// 可见时开启 1.5 秒轻量 stat() 轮询（仅挂在 RunLoop .default 模式，不打断滚动），
    /// 让扩展侧写入 sdpne.log 的新日志自动浮现，不再需要手动刷新按钮。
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
            self?.lastExtSignature = nil
            self?.lastSDPCount = -1
            self?.lastTSCount = -1
        }
    }

    private init() {}

    /// 供 AppModel 在初始化时接上两个 Manager
    func attach(engine: Engine, ts: TSManager) {
        engineRef = engine
        tsRef = ts
        // 任一来源变化就重载；节流避免高频写日志时反复拼接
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

        // 在主线程取一份内存日志快照：TSManager 的 logs 数组在主线程写，
        // Engine 的 logsSnapshot 内部自带锁。
        let sdpLines = engineRef?.logsSnapshot() ?? []
        let tsLines = tsRef?.logs ?? []
        let snapshot: [(String, [String])] = [
            ("sdp", sdpLines),
            ("ts", tsLines),
        ]

        // stat() 与读文件 + 解析全部放到串行后台队列。
        ioQueue.async { [weak self] in
            guard let self else { return }
            let extSig = Self.extensionLogSignature()
            if extSig == self.lastExtSignature
                && sdpLines.count == self.lastSDPCount
                && tsLines.count == self.lastTSCount {
                return
            }
            self.lastExtSignature = extSig
            self.lastSDPCount = sdpLines.count
            self.lastTSCount = tsLines.count

            self.parser.resetOccurrences()
            var out: [LogEntry] = []
            out.append(contentsOf: self.parser.extensionEntries(Self.readExtensionLog()))
            for (source, lines) in snapshot {
                out.append(contentsOf: self.parser.managerEntries(lines, source: source))
            }
            self.publish(out)
        }
    }

    private func publish(_ out: [LogEntry]) {
        // 回主线程赋值：@Published 必须在主线程更新。
        // 内容一致时不赋值，否则 SwiftUI 会白重绘一轮。
        DispatchQueue.main.async { [weak self] in
            guard let self else { return }
            guard self.isVisible else { return }
            guard out != self.entries else { return }
            self.entries = out
            self.rebuildSources()
        }
    }

    // MARK: - 扩展日志文件

    private static func extensionLogSignature() -> ExtFileSignature? {
        guard let base = SharedStore.directory else { return nil }
        let path = base.appendingPathComponent("sdpne.log").path
        var st = stat()
        guard stat(path, &st) == 0 else { return nil }
        return ExtFileSignature(
            ino: UInt64(st.st_ino),
            size: Int64(st.st_size),
            mtimeSec: st.st_mtimespec.tv_sec,
            mtimeNsec: st.st_mtimespec.tv_nsec
        )
    }

    /// 读扩展落盘的日志尾部。整份可能有几 MB，只取末尾若干行。
    static func readExtensionLog(tailLines: Int = 200) -> [String] {
        guard let base = SharedStore.directory else { return [] }
        let path = base.appendingPathComponent("sdpne.log").path
        guard let fh = FileHandle(forReadingAtPath: path) else { return [] }
        defer { try? fh.close() }

        let size = (try? fh.seekToEnd()) ?? 0
        // 每行约 150 字节，多读一些保证够 tailLines 行
        let readBytes = UInt64(min(size, UInt64(tailLines * 200)))
        try? fh.seek(toOffset: size - readBytes)
        guard let data = try? fh.readToEnd(), !data.isEmpty else { return [] }
        var text = String(decoding: data, as: UTF8.self)
        // 从第一行截断，避免半行
        if let nl = text.firstIndex(of: "\n") { text = String(text[text.index(after: nl)...]) }
        return text.split(separator: "\n").map(String.init)
    }
}

/// 把各来源的原始行解析成 `LogEntry`。
///
/// 解析在后台一次完成、实例只在这一次解析里使用，因此内部的 formatter
/// 与去重表不需要加锁。
private final class LogLineParser {
    /// 同一条原始行可能在一秒内重复出现，后缀序号保证 id 唯一且顺序稳定。
    private var occurrences: [String: Int] = [:]

    func resetOccurrences() {
        occurrences.removeAll(keepingCapacity: true)
    }

    private let calendar: Calendar = {
        var c = Calendar(identifier: .gregorian)
        c.timeZone = .current
        return c
    }()

    private let isoFormatter = ISO8601DateFormatter()

    private let clockFormatter: DateFormatter = {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.timeZone = .current
        f.dateFormat = "HH:mm:ss"
        return f
    }()

    /// 扩展落盘日志：`2026-11-13T14:01:35Z [wg] 正文`
    func extensionEntries(_ lines: [String]) -> [LogEntry] {
        lines.map { line in
            let (stamp, rest) = splitFirst(line[...])
            let timestamp = stamp.isEmpty ? nil : isoFormatter.date(from: String(stamp))
            let (tag, text) = splitTag(rest)
            return entry(source: "ne", timestamp: timestamp, tag: tag, text: text, raw: line)
        }
    }

    /// 管理进程日志。
    ///
    /// SDP 引擎带完整日期；WireGuard / Tailscale 只有时分秒，日期按当天推算。
    func managerEntries(_ lines: [String], source: String) -> [LogEntry] {
        var entries: [LogEntry] = []
        var dayOffset: TimeInterval = 0
        var laterSeconds: Int?
        let startOfToday = calendar.startOfDay(for: Date())

        // 倒着走：行是按时间追加的，相邻两行的时间倒退说明跨过了午夜，
        // 把更早的行往前挪一天，排序后「昨天 23:59」才排在「今天 00:01」之前。
        for line in lines.reversed() {
            var rest = line[...]
            var timestamp: Date?

            let (stamp, afterStamp) = splitFirst(rest)
            if stamp.contains("/") {
                let (clock, afterClock) = splitFirst(afterStamp)
                timestamp = fullDate(stamp, clock: clock)
                if timestamp != nil { rest = afterClock }
            } else if let seconds = Self.secondsOfDay(stamp) {
                if let later = laterSeconds, seconds > later { dayOffset -= 86_400 }
                laterSeconds = seconds
                timestamp = startOfToday.addingTimeInterval(TimeInterval(seconds) + dayOffset)
                rest = afterStamp
            }

            let (tag, text) = splitTag(rest)
            entries.append(entry(source: source, timestamp: timestamp,
                                 tag: tag, text: text, raw: line))
        }
        return entries.reversed()
    }

    private func entry(source: String, timestamp: Date?, tag: String,
                       text: String, raw: String) -> LogEntry {
        let base = "\(source)|\(raw)"
        let occurrence = occurrences[base, default: 0]
        occurrences[base] = occurrence + 1
        return LogEntry(
            id: "\(base)#\(occurrence)",
            level: Self.inferLevel(tag: tag, text: text),
            source: source,
            tag: tag,
            text: text,
            sortTime: timestamp?.timeIntervalSince1970 ?? 0,
            timeText: timestamp.map { clockFormatter.string(from: $0) } ?? "—",
            raw: raw
        )
    }

    private static func inferLevel(tag: String, text: String) -> LogLevel {
        let lower = text.lowercased()
        if lower.contains("失败") || lower.contains("错误") || lower.contains("崩溃")
            || lower.contains("异常") || lower.contains("无效") || lower.contains("拒绝")
            || lower.contains("error") || lower.contains("failed") || lower.contains("panic")
            || lower.contains("fatal") || lower.contains("err=") {
            return .error
        }
        if lower.contains("警告") || lower.contains("超时") || lower.contains("熔断")
            || lower.contains("已满") || lower.contains("冷却") || lower.contains("丢失")
            || lower.contains("丢弃") || lower.contains("阻断") || lower.contains("降级")
            || lower.contains("重试") || lower.contains("warn") || lower.contains("timeout") {
            return .warning
        }
        return .info
    }

    /// 去掉行首的时间戳，返回（时间戳, 剩余内容）。
    private func splitFirst(_ s: Substring) -> (Substring, Substring) {
        guard let space = s.firstIndex(of: " ") else { return ("", s) }
        return (s[..<space], s[s.index(after: space)...])
    }

    /// 正文开头的 `[tag]` 拆出来；没有 tag 时整段都是正文。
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

    /// `yyyy/MM/dd` + `HH:mm:ss`
    private func fullDate(_ dateToken: Substring, clock: Substring) -> Date? {
        let date = dateToken.split(separator: "/").compactMap { Int($0) }
        let time = clock.split(separator: ":").compactMap { Int($0) }
        guard date.count == 3, time.count == 3 else { return nil }
        return calendar.date(from: DateComponents(year: date[0], month: date[1], day: date[2],
                                                  hour: time[0], minute: time[1],
                                                  second: time[2]))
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
