import Foundation
import Combine

/// 统一日志条目。
///
/// 三个来源各自的原始格式不同（engine/wg/ts 是 `HH:mm:ss 文本`，
/// 扩展侧是 `ISO8601 [tag] 文本`），这里统一成「时间 + 来源 + 正文」，
/// 界面只按来源过滤与按文本搜索，不再关心原始格式。
struct LogEntry: Identifiable, Equatable {
    let id = UUID()
    /// 来源：sdp / wg / ts / ne
    let source: String
    /// 扩展日志里的 [tag]，没有则为空
    let tag: String
    let text: String
    /// 原始行，用于展示
    let raw: String

    var displaySource: String {
        switch source {
        case "sdp": return "SDP"
        case "wg": return "WireGuard"
        case "ts": return "Tailscale"
        case "ne": return "扩展"
        default: return source
        }
    }
}

/// 聚合三个来源的日志，供日志页筛选与搜索。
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

    /// 各来源的展示名，供筛选器列出
    let sources = ["sdp", "wg", "ts", "ne"]

    private var cancellables = Set<AnyCancellable>()
    private var reloadScheduled = false
    private weak var engineRef: Engine?
    private weak var wgRef: WGManager?
    private weak var tsRef: TSManager?

    /// 日志页是否可见。不可见时完全不读文件、不解析——
    /// 原先任何来源变化（引擎每秒都在动）都会触发一次「读 3000 行 +
    /// 解析 + 重建 UUID + 刷新界面」，即使日志页根本没打开。
    var isVisible = false {
        didSet {
            guard isVisible != oldValue else { return }
            if isVisible { reload() }
        }
    }

    /// 上次统计到的各来源行数，用来判断是否真的需要重建
    private var lastCounts: [String: Int] = [:]

    private init() {}

    /// 供 AppModel 在初始化时接上三个 Manager
    func attach(engine: Engine, wg: WGManager, ts: TSManager) {
        engineRef = engine
        wgRef = wg
        tsRef = ts
        // 任一来源变化就重载；节流避免高频写日志时反复拼接
        for obj in [engine.objectWillChange, wg.objectWillChange, ts.objectWillChange] {
            obj
                .receive(on: RunLoop.main)
                .sink { [weak self] _ in self?.scheduleReload() }
                .store(in: &cancellables)
        }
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

        // 三份内存日志的行数 + 文件大小都没变时，没必要重建整个数组：
        // 重建会给每行生成新的 UUID，等于让 SwiftUI 全量重绘。
        let counts: [String: Int] = [
            "sdp": engineRef?.logs.count ?? 0,
            "wg": wgRef?.logs.count ?? 0,
            "ts": tsRef?.logs.count ?? 0,
            "ne": Self.extensionLogSize(),
        ]
        guard counts != lastCounts else { return }
        lastCounts = counts

        var out: [LogEntry] = []

        // 扩展日志：信息最全，放最前（最新优先由界面处理）
        for line in Self.readExtensionLog() {
            out.append(Self.parseExtensionLine(line))
        }

        // 三份 Manager 日志：`HH:mm:ss 文本`
        for (src, lines) in [
            ("sdp", engineRef?.logs ?? []),
            ("wg", wgRef?.logs ?? []),
            ("ts", tsRef?.logs ?? []),
        ] {
            for line in lines {
                out.append(Self.parseManagerLine(line, source: src))
            }
        }
        // 内容完全一致时不赋值：@Published 的 setter 会无条件通知，
        // 哪怕新旧数组相等也会触发界面重算。
        if out.count != entries.count || !out.enumerated().allSatisfy({ i, e in
            entries[i].raw == e.raw && entries[i].source == e.source
        }) {
            entries = out
        }
    }

    // MARK: - 解析

    /// 扩展日志行：`2026-11-13T14:01:35Z [wg] 解密产出=38`
    static func parseExtensionLine(_ line: String) -> LogEntry {
        var tag = ""
        if let r = line.range(of: "\\[[^\\]]+\\]", options: .regularExpression) {
            tag = String(line[r]).trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
        }
        return LogEntry(source: "ne", tag: tag, text: line, raw: line)
    }

    /// Manager 日志行：`14:01:35 [扫尾] ...` 或 `14:01:35 文本`
    static func parseManagerLine(_ line: String, source: String) -> LogEntry {
        var tag = ""
        var body = line
        // 尝试提取紧跟时间之后的 [tag]
        let pattern = "^\\d{2}:\\d{2}:\\d{2} \\[([^\\]]+)\\]"
        if let r = line.range(of: pattern, options: .regularExpression) {
            let matched = String(line[r])
            if let lb = matched.firstIndex(of: "["), let rb = matched.firstIndex(of: "]") {
                tag = String(matched[matched.index(after: lb)..<rb])
            }
            if let sp = matched.lastIndex(of: "]") {
                body = String(line[line.index(after: sp)...]).trimmingCharacters(in: .whitespaces)
            }
        } else if line.count > 9 {
            // 去掉 "HH:mm:ss " 前缀
            body = String(line.dropFirst(9))
        }
        return LogEntry(source: source, tag: tag, text: body, raw: line)
    }

    // MARK: - 扩展日志文件

    /// 扩展日志文件的字节数，用于判断是否需要重读。
    static func extensionLogSize() -> Int {
        guard let base = FileManager.default.containerURL(
            forSecurityApplicationGroupIdentifier: SharedStore.groupID) else { return 0 }
        let path = base.appendingPathComponent("sdpne.log").path
        let attrs = try? FileManager.default.attributesOfItem(atPath: path)
        return (attrs?[.size] as? Int) ?? 0
    }

    /// 读扩展落盘的日志尾部。整份可能有几 MB，只取末尾若干行。
    static func readExtensionLog(tailLines: Int = 500) -> [String] {
        guard let base = FileManager.default.containerURL(
            forSecurityApplicationGroupIdentifier: SharedStore.groupID) else { return [] }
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
