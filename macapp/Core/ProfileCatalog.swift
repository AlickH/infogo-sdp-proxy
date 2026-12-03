import Foundation
import FlameShared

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
///     default.flm         ← 每个配置一份（分段语法，不是 YAML）
///     work.flm
///     work.add            ← 叠加在该配置之上的 Addon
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

    /// 档案文件的扩展名。
    ///
    /// 用我们自己的 `.flm` 而不是 `.yaml`：档案里存的是分段语法
    /// （`[General]` / `[Proxy]` …），并不是 YAML，叫 `.yaml` 名不副实，
    /// 用户在 Finder 里双击也会被别的编辑器当 YAML 打开。
    static let profileExtension = "flm"

    /// Addon 的扩展名。同样是完整配置，只是叠加在主配置之上。
    static let addonExtension = "add"

    static func fileURL(for id: String) -> URL? {
        dir?.appendingPathComponent("\(id).\(profileExtension)")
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

    // MARK: - Addon（扩展）

    /// Addon 是挂在**全局**的完整配置，优先级高于主配置：同名节点、同名
    /// 策略组、同名规则集以 Addon 为准，其余内容追加。
    ///
    /// 与主配置解耦，而不是「每份主配置一套扩展」：用户装扩展的动机是
    /// 「我这台机器要额外加几条规则/节点」，与当前用哪份配置无关。换配置时
    /// 扩展继续生效，比跟着配置走更符合直觉。
    ///
    /// 每个扩展一个文件：`addons/<id>.add`。启用状态记在索引里。
    static var addonDir: URL? {
        guard let base = SharedStore.dataDirectory else { return nil }
        let d = base.appendingPathComponent("addons", isDirectory: true)
        try? FileManager.default.createDirectory(at: d, withIntermediateDirectories: true)
        return d
    }

    static func addonURL(for id: String) -> URL? {
        addonDir?.appendingPathComponent("\(id).\(addonExtension)")
    }

    static func readAddon(_ id: String) -> String? {
        guard let url = addonURL(for: id) else { return nil }
        return try? String(contentsOf: url, encoding: .utf8)
    }

    @discardableResult
    static func writeAddon(_ id: String, text: String) -> Bool {
        guard let url = addonURL(for: id) else { return false }
        let ok = (try? text.write(to: url, atomically: true, encoding: .utf8)) != nil
        if ok { SharedStore.secure(url) }
        return ok
    }

    static func removeAddon(_ id: String) {
        guard let url = addonURL(for: id) else { return }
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
        /// 扩展（Addon）。老版本的索引里没有这一项，必须可选解码——
        /// 用 `= []` 的默认值不够：合成解码器对缺失的非可选字段会抛错，
        /// 整个索引随之被判无效，用户的配置列表就被重建了。
        var addons: [AddonEntry] = []

        enum CodingKeys: String, CodingKey {
            case entries, activeID, addons
        }

        init(entries: [ProfileEntry], activeID: String,
             addons: [AddonEntry] = []) {
            self.entries = entries
            self.activeID = activeID
            self.addons = addons
        }

        init(from decoder: Decoder) throws {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            entries = try c.decode([ProfileEntry].self, forKey: .entries)
            activeID = try c.decode(String.self, forKey: .activeID)
            addons = try c.decodeIfPresent([AddonEntry].self, forKey: .addons) ?? []
        }
    }

    /// 一个扩展：一份完整配置，叠加在主配置之上。
    struct AddonEntry: Codable, Identifiable, Equatable {
        /// 未分组的分组名。空白也归到这里，免得界面上出现无名分组。
        static let ungroupedName = "未分组"

        var id: String
        var name: String
        /// 关掉的扩展仍留在列表里，只是不参与合并。
        var enabled: Bool = true
        /// 所属分组，按它在页面上分块展示。
        var group: String = AddonEntry.ungroupedName
        var updatedAt: Date = Date()

        /// 归一化的分组名：空白一律算未分组。
        var effectiveGroup: String {
            let trimmed = group.trimmingCharacters(in: .whitespaces)
            return trimmed.isEmpty ? Self.ungroupedName : trimmed
        }

        enum CodingKeys: String, CodingKey {
            case id, name, enabled, group, updatedAt
        }

        init(id: String, name: String, enabled: Bool = true,
             group: String = AddonEntry.ungroupedName,
             updatedAt: Date = Date()) {
            self.id = id
            self.name = name
            self.enabled = enabled
            self.group = group
            self.updatedAt = updatedAt
        }

        init(from decoder: Decoder) throws {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            id = try c.decode(String.self, forKey: .id)
            name = try c.decode(String.self, forKey: .name)
            enabled = try c.decodeIfPresent(Bool.self, forKey: .enabled) ?? true
            group = try c.decodeIfPresent(String.self, forKey: .group) ?? Self.ungroupedName
            updatedAt = try c.decodeIfPresent(Date.self, forKey: .updatedAt) ?? Date()
        }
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

    /// 老版本的档案文件是 `<id>.yaml`，改用 `.flm` 之后要搬一次。
    ///
    /// 只搬「同名 .flm 还不存在」的那些：已经存在的以新文件为准，不覆盖。
    static func migrateProfileExtensions(_ idx: Index) {
        guard let dir else { return }
        for entry in idx.entries {
            let old = dir.appendingPathComponent("\(entry.id).yaml")
            let new = dir.appendingPathComponent("\(entry.id).\(profileExtension)")
            guard FileManager.default.fileExists(atPath: old.path),
                  !FileManager.default.fileExists(atPath: new.path) else { continue }
            try? FileManager.default.moveItem(at: old, to: new)
        }
    }

    /// 从 `profiles/` 里实际存在的文件重建索引。
    ///
    /// 索引是缓存，档案文件才是数据。索引读不出来时（格式变更、写到一半
    /// 损坏）应当按文件名重建，而不是当成「首次运行」去建一份空默认配置——
    /// 那样用户的配置在列表里直接消失，看起来像被删了。
    static func rebuildIndexFromFiles() -> Index? {
        guard let dir else { return nil }
        let files = (try? FileManager.default.contentsOfDirectory(atPath: dir.path)) ?? []
        let marker = "#!SUBSCRIBED-CONFIG"
        var rebuilt: [ProfileEntry] = []
        for name in files.sorted() where name.hasSuffix(".\(profileExtension)") {
            let id = String(name.dropLast(profileExtension.count + 1))
            // 迁移时留下的空壳不恢复
            if id == "default" { continue }
            let url = dir.appendingPathComponent(name)
            let text = (try? String(contentsOf: url, encoding: .utf8)) ?? ""
            let isSubscription = text.hasPrefix(marker)
            let source = text.hasPrefix(marker)
                ? text.split(whereSeparator: \.isNewline).first?
                    .split(separator: " ").dropFirst().first.map(String.init) ?? ""
                : ""
            let mtime = (try? FileManager.default
                .attributesOfItem(atPath: url.path)[.modificationDate] as? Date) ?? Date()
            rebuilt.append(ProfileEntry(id: id, name: id,
                                        mode: isSubscription ? .subscription : .text,
                                        url: source, updatedAt: mtime))
        }
        guard !rebuilt.isEmpty else { return nil }
        let idx = Index(entries: rebuilt, activeID: rebuilt[0].id, addons: [])
        saveIndex(idx)
        return idx
    }

    /// 首次运行 / 老版本升级：把现有的 profile.yaml 收编为 default 配置。
    static func migrateIfNeeded() -> Index {
        if let idx = loadIndex(), !idx.entries.isEmpty {
            migrateProfileExtensions(idx)
            return idx
        }
        // 索引读不出来但档案文件还在：按文件重建，不要当成首次运行。
        if let rebuilt = rebuildIndexFromFiles() {
            migrateProfileExtensions(rebuilt)
            return rebuilt
        }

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
