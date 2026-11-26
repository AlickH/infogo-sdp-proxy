import Foundation

/// 配置档案的一条记录。
struct ProfileEntry: Codable, Identifiable, Equatable {
    /// 稳定 id，同时用作文件名（<id>.yaml）
    var id: String
    /// 显示名，用户可改
    var name: String
    /// text = 本地编写；subscription = 从订阅链接拉取
    var mode: Mode
    /// 订阅模式下保存来源，便于更新
    var url: String
    var updatedAt: Date

    enum Mode: String, Codable {
        case text
        case subscription
    }

    /// 订阅配置每次更新都会被覆盖，所以不允许在文本模式里改
    var editableAsText: Bool { mode == .text }
}

/// 多配置档案的磁盘布局。
///
/// ```
/// data/
///   profile.yaml          ← 当前生效的配置（扩展读这个，格式不变）
///   profiles/
///     default.yaml        ← 每个配置一份
///     work.yaml
///   profiles.json         ← 目录：条目列表 + 当前 activeID
/// ```
///
/// **为什么保留 `profile.yaml`**：扩展是沙箱进程，只能读固定路径；让它
/// 去解析「当前是哪个配置」等于把目录逻辑搬进扩展。这里在切换时把选中
/// 的那份写过去，扩展看到的始终是同一个文件。
enum ProfileCatalog {
    static var dir: URL? {
        guard let base = SharedStore.dataDirectory else { return nil }
        let d = base.appendingPathComponent("profiles", isDirectory: true)
        try? FileManager.default.createDirectory(at: d, withIntermediateDirectories: true)
        return d
    }

    static var indexFile: URL? {
        SharedStore.fileURL("profiles.json")
    }

    static func fileURL(for id: String) -> URL? {
        dir?.appendingPathComponent("\(id).yaml")
    }

    /// 当前生效的路径（扩展读的那个）
    static var activeFile: URL? {
        SharedStore.fileURL("profile.yaml")
    }

    // MARK: - 读写

    static func read(_ id: String) -> String? {
        guard let url = fileURL(for: id) else { return nil }
        return try? String(contentsOf: url, encoding: .utf8)
    }

    @discardableResult
    static func write(_ id: String, text: String) -> Bool {
        guard let url = fileURL(for: id) else { return false }
        let ok = (try? text.write(to: url, atomically: true, encoding: .utf8)) != nil
        if ok { SharedStore.secure(url) }
        return ok
    }

    static func remove(_ id: String) {
        guard let url = fileURL(for: id) else { return }
        try? FileManager.default.removeItem(at: url)
    }

    /// 把某份配置写到「当前生效」的位置，扩展据此运行
    @discardableResult
    static func activate(_ id: String) -> Bool {
        guard let text = read(id), let dst = activeFile else { return false }
        let ok = (try? text.write(to: dst, atomically: true, encoding: .utf8)) != nil
        if ok { SharedStore.secure(dst) }
        return ok
    }

    // MARK: - 目录

    struct Index: Codable {
        var entries: [ProfileEntry]
        var activeID: String
    }

    static func loadIndex() -> Index? {
        guard let url = indexFile,
              let data = try? Data(contentsOf: url),
              let idx = try? JSONDecoder().decode(Index.self, from: data) else { return nil }
        return idx
    }

    static func saveIndex(_ idx: Index) {
        guard let url = indexFile,
              let data = try? JSONEncoder().encode(idx) else { return }
        try? data.write(to: url, options: .atomic)
        SharedStore.secure(url)
    }

    /// 首次运行 / 老版本升级：把现有的 profile.yaml 收编为 default 配置。
    static func migrateIfNeeded() -> Index {
        if let idx = loadIndex(), !idx.entries.isEmpty { return idx }

        let text = (try? String(contentsOf: activeFile ?? URL(fileURLWithPath: "/dev/null"),
                                encoding: .utf8)) ?? ""
        let id = "default"
        write(id, text: text.isEmpty ? Self.blankTemplate : text)
        let entry = ProfileEntry(id: id, name: "默认配置", mode: .text,
                                 url: "", updatedAt: Date())
        let idx = Index(entries: [entry], activeID: id)
        saveIndex(idx)
        return idx
    }

    /// 没有配置时的默认内容：Surge 风格分段模板，一条直连规则保证「能开机」
    static let blankTemplate = """
    [General]
    skip-proxy = 127.0.0.1, 192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12, localhost, *.local

    [Proxy]

    [Proxy Group]

    [Rule]
    FINAL,DIRECT
    """

    /// 生成一个不与现有条目冲突的 id
    static func newID(basedOn name: String, existing: [ProfileEntry]) -> String {
        let base = name.lowercased()
            .replacingOccurrences(of: " ", with: "-")
            .filter { $0.isLetter || $0.isNumber || $0 == "-" }
        let stem = base.isEmpty ? "profile" : base
        var candidate = stem
        var n = 1
        while existing.contains(where: { $0.id == candidate }) {
            n += 1
            candidate = "\(stem)-\(n)"
        }
        return candidate
    }
}
