import Foundation
import FlameShared
import Combine
#if canImport(AppKit)
import AppKit
#endif

/// iCloud Drive 原生配置同步引擎（纯文件层，便于单元测试）。
///
/// 布局（Finder 中可见为 `iCloud Drive/Flame/`）：
/// ```
/// Documents/
///   默认配置.conf           ← Surge .conf 或 Clash .yaml 原文（含完整节点与证书，不脱敏）
///   Work.yaml
///   .flame-sync-index.json ← 隐藏索引：记录 id ↔ fileName / mode / url / updatedAt
/// ```
///
/// 设计原则：
/// 1. 完整保留配置原文（含密码、私钥、MITM 证书等），不做脱敏；
/// 2. 支持用户直接在 Finder / 编辑器中向 `iCloud Drive/Flame/` 放入或修改 `.conf`/`.yaml` 文件；
/// 3. 冲突按修改时间 Last-Writer-Wins（1 秒容差避免回声循环），首次开启同步只做双向合并、不误删本地已有配置。
enum ICloudProfileSyncEngine {
    static let indexFileName = ".flame-sync-index.json"
    static let supportedExtensions: Set<String> = ["conf", "yaml", "yml"]

    struct SyncRecord: Codable, Equatable, Sendable {
        var id: String
        var name: String
        var fileName: String
        var mode: ProfileEntry.Mode
        var url: String
        var updatedAt: Date
    }

    struct SyncIndex: Codable, Equatable, Sendable {
        var version: Int = 1
        var records: [String: SyncRecord] = [:]
    }

    struct RemoteProfile: Equatable, Sendable {
        var id: String
        var name: String
        var fileName: String
        var mode: ProfileEntry.Mode
        var url: String
        var updatedAt: Date
        var content: String
        var isNewFromFolder: Bool
    }

    struct SyncPlan: Sendable {
        var toPull: [RemoteProfile]
        var toPush: [(entry: ProfileEntry, text: String)]
    }

    // MARK: - 文件名与协调读写

    /// 生成可读且安全的文件名：Surge 配置用 `.conf`，YAML 配置用 `.yaml`。
    static func safeBaseName(_ raw: String, fallbackID: String) -> String {
        let forbidden = CharacterSet(charactersIn: "/:\\\0\r\n")
        var cleaned = raw.components(separatedBy: forbidden).joined(separator: "-")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        while cleaned.hasPrefix(".") {
            cleaned.removeFirst()
        }
        return cleaned.isEmpty ? fallbackID : cleaned
    }

    static func fileExtension(for content: String) -> String {
        ProfileCodec.detectFormat(content) == .yaml ? "yaml" : "conf"
    }

    static func preferredFileName(for entry: ProfileEntry,
                                  content: String,
                                  existingIndex: SyncIndex) -> String {
        let ext = fileExtension(for: content)
        let base = safeBaseName(entry.name, fallbackID: entry.id)
        let candidate = "\(base).\(ext)"
        let ownedByOther = existingIndex.records.values.contains {
            $0.id != entry.id && $0.fileName.lowercased() == candidate.lowercased()
        }
        if ownedByOther {
            return "\(base)-\(entry.id).\(ext)"
        }
        return candidate
    }

    static func ensureDocumentsDirectory(_ url: URL) throws {
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
    }

    static func coordinatedRead(at url: URL) -> Data? {
        var result: Data?
        var invoked = false
        var coordErr: NSError?
        let coordinator = NSFileCoordinator(filePresenter: nil)
        coordinator.coordinate(readingItemAt: url, options: [], error: &coordErr) { actualURL in
            invoked = true
            result = try? Data(contentsOf: actualURL)
        }
        if !invoked {
            result = try? Data(contentsOf: url)
        }
        return result
    }

    @discardableResult
    static func coordinatedWrite(_ data: Data, to url: URL, modificationDate: Date? = nil) -> Bool {
        var ok = false
        var invoked = false
        var coordErr: NSError?
        let coordinator = NSFileCoordinator(filePresenter: nil)
        coordinator.coordinate(writingItemAt: url, options: .forReplacing, error: &coordErr) { actualURL in
            invoked = true
            do {
                try data.write(to: actualURL, options: .atomic)
                if let mod = modificationDate {
                    try? FileManager.default.setAttributes([.modificationDate: mod], ofItemAtPath: actualURL.path)
                }
                ok = true
            } catch {
                NSLog("[icloud] %@", "写入失败 \(actualURL.lastPathComponent): \(error.localizedDescription)")
            }
        }
        if !invoked {
            do {
                try data.write(to: url, options: .atomic)
                if let mod = modificationDate {
                    try? FileManager.default.setAttributes([.modificationDate: mod], ofItemAtPath: url.path)
                }
                ok = true
            } catch {
                NSLog("[icloud] %@", "回退写入失败 \(url.lastPathComponent): \(error.localizedDescription)")
            }
        }
        return ok
    }

    static func coordinatedDelete(at url: URL) {
        guard FileManager.default.fileExists(atPath: url.path) else { return }
        var invoked = false
        var coordErr: NSError?
        let coordinator = NSFileCoordinator(filePresenter: nil)
        coordinator.coordinate(writingItemAt: url, options: .forDeleting, error: &coordErr) { actualURL in
            invoked = true
            try? FileManager.default.removeItem(at: actualURL)
        }
        if !invoked {
            try? FileManager.default.removeItem(at: url)
        }
    }

    // MARK: - 索引读写

    static func loadIndex(in documentsURL: URL) -> SyncIndex {
        let url = documentsURL.appendingPathComponent(indexFileName)
        guard let data = coordinatedRead(at: url),
              let idx = try? JSONDecoder().decode(SyncIndex.self, from: data) else {
            return SyncIndex()
        }
        return idx
    }

    @discardableResult
    static func saveIndex(_ index: SyncIndex, in documentsURL: URL) -> Bool {
        let url = documentsURL.appendingPathComponent(indexFileName)
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        guard let data = try? encoder.encode(index) else { return false }
        return coordinatedWrite(data, to: url)
    }

    // MARK: - 单条推送与删除

    @discardableResult
    static func writeProfile(entry: ProfileEntry,
                             text: String,
                             in documentsURL: URL) -> Bool {
        do {
            try ensureDocumentsDirectory(documentsURL)
        } catch {
            return false
        }
        var index = loadIndex(in: documentsURL)
        let oldFileName = index.records[entry.id]?.fileName
        let newFileName = preferredFileName(for: entry, content: text, existingIndex: index)

        let targetURL = documentsURL.appendingPathComponent(newFileName)
        guard coordinatedWrite(Data(text.utf8), to: targetURL, modificationDate: entry.updatedAt) else {
            return false
        }

        if let old = oldFileName, old != newFileName {
            coordinatedDelete(at: documentsURL.appendingPathComponent(old))
        }

        index.records[entry.id] = SyncRecord(
            id: entry.id,
            name: entry.name,
            fileName: newFileName,
            mode: entry.mode,
            url: entry.url,
            updatedAt: entry.updatedAt
        )
        return saveIndex(index, in: documentsURL)
    }

    @discardableResult
    static func writeProfiles(_ items: [(entry: ProfileEntry, text: String)],
                              in documentsURL: URL) -> Bool {
        guard !items.isEmpty else { return true }
        do {
            try ensureDocumentsDirectory(documentsURL)
        } catch {
            return false
        }
        var index = loadIndex(in: documentsURL)
        var anyWritten = false
        for (entry, text) in items {
            let oldFileName = index.records[entry.id]?.fileName
            let newFileName = preferredFileName(for: entry, content: text, existingIndex: index)
            let targetURL = documentsURL.appendingPathComponent(newFileName)
            guard coordinatedWrite(Data(text.utf8), to: targetURL, modificationDate: entry.updatedAt) else {
                continue
            }
            if let old = oldFileName, old != newFileName {
                coordinatedDelete(at: documentsURL.appendingPathComponent(old))
            }
            index.records[entry.id] = SyncRecord(
                id: entry.id,
                name: entry.name,
                fileName: newFileName,
                mode: entry.mode,
                url: entry.url,
                updatedAt: entry.updatedAt
            )
            anyWritten = true
        }
        return anyWritten ? saveIndex(index, in: documentsURL) : true
    }

    static func deleteProfile(id: String, name: String, in documentsURL: URL) {
        var index = loadIndex(in: documentsURL)
        if let rec = index.records.removeValue(forKey: id) {
            coordinatedDelete(at: documentsURL.appendingPathComponent(rec.fileName))
            _ = saveIndex(index, in: documentsURL)
            return
        }
        // 兜底：若索引中无记录，按常规文件名尝试清理
        let base = safeBaseName(name, fallbackID: id)
        for ext in ["conf", "yaml", "yml"] {
            coordinatedDelete(at: documentsURL.appendingPathComponent("\(base).\(ext)"))
        }
    }

    // MARK: - 扫描与双向对账

    /// 扫描云端目录中的所有有效配置（含索引记录 + 用户手动放入的 `.conf`/`.yaml`）。
    static func scanRemote(in documentsURL: URL,
                           existingLocalEntries: [ProfileEntry]) -> [RemoteProfile] {
        guard let urls = try? FileManager.default.contentsOfDirectory(
            at: documentsURL,
            includingPropertiesForKeys: [
                .contentModificationDateKey,
                .isRegularFileKey,
                .ubiquitousItemDownloadingStatusKey,
            ],
            options: []
        ) else {
            return []
        }

        let index = loadIndex(in: documentsURL)
        var recordByFile: [String: SyncRecord] = [:]
        for rec in index.records.values {
            recordByFile[rec.fileName.lowercased()] = rec
        }

        var results: [RemoteProfile] = []
        var usedIDs = Set(existingLocalEntries.map(\.id))

        for url in urls.sorted(by: { $0.lastPathComponent < $1.lastPathComponent }) {
            let fileName = url.lastPathComponent
            // iCloud 未下载的占位文件（.<name>.icloud）：触发后台下载，等下一次更新再读
            if fileName.hasPrefix(".") && fileName.hasSuffix(".icloud") {
                try? FileManager.default.startDownloadingUbiquitousItem(at: url)
                continue
            }
            if fileName.hasPrefix(".") { continue }

            let ext = url.pathExtension.lowercased()
            guard supportedExtensions.contains(ext) else { continue }

            let vals = try? url.resourceValues(forKeys: [
                .isRegularFileKey,
                .contentModificationDateKey,
                .ubiquitousItemDownloadingStatusKey,
            ])
            if vals?.isRegularFile == false { continue }

            if let dlStatus = vals?.ubiquitousItemDownloadingStatus,
               dlStatus == .notDownloaded {
                try? FileManager.default.startDownloadingUbiquitousItem(at: url)
                continue
            }

            guard let data = coordinatedRead(at: url),
                  let content = String(data: data, encoding: .utf8),
                  !content.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
                continue
            }

            let fileMtime = vals?.contentModificationDate ?? Date()

            if let rec = recordByFile[fileName.lowercased()] {
                // 若用户在 Finder / 外部编辑器改了文件，fileMtime 会比索引记录更新
                let effectiveDate = max(rec.updatedAt, fileMtime)
                usedIDs.insert(rec.id)
                results.append(RemoteProfile(
                    id: rec.id,
                    name: rec.name,
                    fileName: fileName,
                    mode: rec.mode,
                    url: rec.url,
                    updatedAt: effectiveDate,
                    content: content,
                    isNewFromFolder: false
                ))
            } else {
                // 用户直接放入 iCloud Drive/Flame/ 的新文件
                let baseName = url.deletingPathExtension().lastPathComponent
                let matchedLocal = existingLocalEntries.first {
                    safeBaseName($0.name, fallbackID: $0.id).lowercased() == baseName.lowercased()
                }
                let id: String
                if let matched = matchedLocal {
                    id = matched.id
                } else {
                    let tempEntries = usedIDs.map {
                        ProfileEntry(id: $0, name: $0, mode: .text, url: "", updatedAt: Date())
                    }
                    id = ProfileCatalog.newID(basedOn: baseName, existing: tempEntries)
                    usedIDs.insert(id)
                }
                results.append(RemoteProfile(
                    id: id,
                    name: matchedLocal?.name ?? baseName,
                    fileName: fileName,
                    mode: matchedLocal?.mode ?? .text,
                    url: matchedLocal?.url ?? "",
                    updatedAt: fileMtime,
                    content: content,
                    isNewFromFolder: matchedLocal == nil
                ))
            }
        }
        return results
    }

    /// 计算双向同步计划（Last-Writer-Wins，1 秒时间容差避免回声循环）。
    static func reconcile(localEntries: [ProfileEntry],
                          readLocal: (String) -> String?,
                          documentsURL: URL) -> SyncPlan {
        let remotes = scanRemote(in: documentsURL, existingLocalEntries: localEntries)
        let remoteByID = Dictionary(uniqueKeysWithValues: remotes.map { ($0.id, $0) })
        let localByID = Dictionary(uniqueKeysWithValues: localEntries.map { ($0.id, $0) })

        var toPull: [RemoteProfile] = []
        var pulledIDs = Set<String>()
        var toPush: [(entry: ProfileEntry, text: String)] = []
        var localTextByID: [String: String] = [:]

        // 1. 检查云端条目：本地没有 → 拉取；云端更新且内容不同 → 拉取
        for remote in remotes {
            guard let local = localByID[remote.id] else {
                toPull.append(remote)
                pulledIDs.insert(remote.id)
                continue
            }
            let localText = localTextByID[local.id] ?? {
                let t = readLocal(local.id) ?? ""
                localTextByID[local.id] = t
                return t
            }()
            if localText == remote.content && local.name == remote.name {
                continue
            }
            if remote.updatedAt.timeIntervalSince(local.updatedAt) > 1.0 {
                toPull.append(remote)
                pulledIDs.insert(remote.id)
            }
        }

        // 2. 检查本地条目：云端没有 → 推送；本地更新且内容不同 → 推送
        for local in localEntries {
            let localText = localTextByID[local.id] ?? {
                let t = readLocal(local.id) ?? ""
                localTextByID[local.id] = t
                return t
            }()
            guard !localText.isEmpty else { continue }
            guard let remote = remoteByID[local.id] else {
                toPush.append((local, localText))
                continue
            }
            if localText == remote.content && local.name == remote.name {
                continue
            }
            if local.updatedAt.timeIntervalSince(remote.updatedAt) >= -1.0
                && !pulledIDs.contains(local.id) {
                toPush.append((local, localText))
            }
        }

        return SyncPlan(toPull: toPull, toPush: toPush)
    }
}

#if !ICLOUD_SYNC_SELFTEST
/// iCloud Drive 配置同步管理器（宿主 App 侧）。
///
/// 负责解析 `iCloud.com.alick.flame` 容器路径、通过 `NSMetadataQuery` 监听云端变更、
/// 与 `ProfileStore` 双向合并，并在当前生效配置更新时通知 NE 热加载。
final class ICloudProfileSync: ObservableObject, @unchecked Sendable {
    static let shared = ICloudProfileSync()
    static let containerIdentifier = "iCloud.com.alick.flame"
    private static let enabledKey = "profile.icloud.enabled"

    enum Status: Equatable {
        case disabled
        case unavailable(String)
        case syncing
        case idle(count: Int, lastSync: Date?)
        case error(String)

        private static let summaryTimeFormatter: DateFormatter = {
            let f = DateFormatter()
            f.dateFormat = "HH:mm:ss"
            return f
        }()

        var summary: String {
            switch self {
            case .disabled:
                return "未开启"
            case .unavailable(let reason):
                return reason
            case .syncing:
                return "正在同步…"
            case .idle(let count, let date):
                if let date {
                    return "已同步 \(count) 份 · \(Self.summaryTimeFormatter.string(from: date))"
                }
                return "已开启 · \(count) 份"
            case .error(let msg):
                return "同步失败：\(msg)"
            }
        }
    }

    @Published private(set) var isEnabled: Bool
    @Published private(set) var status: Status = .disabled
    @Published private(set) var folderURL: URL?

    private let ioQueue = DispatchQueue(label: "com.alick.flame.icloud-sync", qos: .utility)
    private var metadataQuery: NSMetadataQuery?
    private var debounceWork: DispatchWorkItem?
    private var isSyncingNow = false
    private var identityObserver: NSObjectProtocol?

    private init() {
        self.isEnabled = UserDefaults.standard.bool(forKey: Self.enabledKey)
        if !self.isEnabled {
            self.status = .disabled
        }
        identityObserver = NotificationCenter.default.addObserver(
            forName: .NSUbiquityIdentityDidChange,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            guard let self, self.isEnabled else { return }
            self.resolveContainerAndSync()
        }
    }

    /// App 启动时调用（在 `ProfileStore.shared.load()` 之后）。
    func startIfEnabled() {
        guard isEnabled else { return }
        resolveContainerAndSync()
    }

    /// 开启或关闭 iCloud Drive 同步。
    func setEnabled(_ enabled: Bool) {
        UserDefaults.standard.set(enabled, forKey: Self.enabledKey)
        DispatchQueue.main.async {
            self.isEnabled = enabled
            if enabled {
                self.status = .syncing
                self.resolveContainerAndSync()
            } else {
                self.stopMetadataQuery()
                self.folderURL = nil
                self.status = .disabled
            }
        }
    }

    /// 立即执行一次双向同步。
    func syncNow() {
        guard isEnabled else { return }
        if let docs = folderURL {
            runSync(documentsURL: docs)
        } else {
            resolveContainerAndSync()
        }
    }

    /// 本地新建/编辑/刷新订阅后推送到 iCloud。
    func push(entry: ProfileEntry, text: String) {
        guard isEnabled else { return }
        ioQueue.async {
            guard let docs = self.resolveDocumentsURLSync() else { return }
            let ok = ICloudProfileSyncEngine.writeProfile(entry: entry, text: text, in: docs)
            if ok {
                let count = ProfileStore.shared.entries.count
                DispatchQueue.main.async {
                    self.folderURL = docs
                    self.status = .idle(count: count, lastSync: Date())
                }
            }
        }
    }

    /// 本地删除配置后同步删除云端对应文件。
    func delete(entry: ProfileEntry) {
        guard isEnabled else { return }
        ioQueue.async {
            guard let docs = self.resolveDocumentsURLSync() else { return }
            ICloudProfileSyncEngine.deleteProfile(id: entry.id, name: entry.name, in: docs)
            let count = ProfileStore.shared.entries.count
            DispatchQueue.main.async {
                self.folderURL = docs
                self.status = .idle(count: count, lastSync: Date())
            }
        }
    }

    /// 在 Finder 中打开 `iCloud Drive/Flame` 目录。
    func openInFinder() {
        #if canImport(AppKit)
        ioQueue.async {
            guard let docs = self.resolveDocumentsURLSync() else { return }
            try? ICloudProfileSyncEngine.ensureDocumentsDirectory(docs)
            DispatchQueue.main.async {
                NSWorkspace.shared.open(docs)
            }
        }
        #endif
    }

    // MARK: - 内部实现

    private func resolveContainerAndSync() {
        DispatchQueue.main.async {
            self.status = .syncing
        }
        ioQueue.async {
            guard FileManager.default.ubiquityIdentityToken != nil else {
                DispatchQueue.main.async {
                    self.folderURL = nil
                    self.status = .unavailable("系统未登录 iCloud 或未开启 iCloud Drive")
                }
                return
            }
            guard let docs = self.resolveDocumentsURLSync() else {
                DispatchQueue.main.async {
                    self.folderURL = nil
                    self.status = .unavailable("iCloud 容器不可用（需在签名描述文件中启用 iCloud）")
                }
                return
            }
            try? ICloudProfileSyncEngine.ensureDocumentsDirectory(docs)
            DispatchQueue.main.async {
                self.folderURL = docs
                self.startMetadataQueryIfNeeded()
            }
            self.runSync(documentsURL: docs)
        }
    }

    private func resolveDocumentsURLSync() -> URL? {
        guard let root = FileManager.default.url(forUbiquityContainerIdentifier: Self.containerIdentifier) else {
            return nil
        }
        return root.appendingPathComponent("Documents", isDirectory: true)
    }

    private func runSync(documentsURL: URL) {
        ioQueue.async {
            guard !self.isSyncingNow else { return }
            self.isSyncingNow = true
            defer { self.isSyncingNow = false }

            DispatchQueue.main.async {
                if self.isEnabled { self.status = .syncing }
            }

            let localEntries = ProfileStore.shared.entries
            let plan = ICloudProfileSyncEngine.reconcile(
                localEntries: localEntries,
                readLocal: { id in ProfileStore.shared.exportText(id) },
                documentsURL: documentsURL
            )

            // 1. 先推送本地较新或新增的档案到 iCloud（批量写索引）
            if !plan.toPush.isEmpty {
                _ = ICloudProfileSyncEngine.writeProfiles(plan.toPush, in: documentsURL)
            }

            // 2. 再把云端较新或新增的档案合入本地 ProfileStore
            let pullList = plan.toPull
            if !pullList.isEmpty {
                DispatchQueue.main.async {
                    let activeChanged = ProfileStore.shared.applySyncedProfiles(pullList)
                    // 把新发现的（用户直接拖进 Finder 的）文件补记进索引，后续改名/删除才能追踪
                    let newOnes = pullList.filter(\.isNewFromFolder)
                    if !newOnes.isEmpty {
                        self.ioQueue.async {
                            var idx = ICloudProfileSyncEngine.loadIndex(in: documentsURL)
                            for item in newOnes {
                                idx.records[item.id] = .init(
                                    id: item.id,
                                    name: item.name,
                                    fileName: item.fileName,
                                    mode: item.mode,
                                    url: item.url,
                                    updatedAt: item.updatedAt
                                )
                            }
                            _ = ICloudProfileSyncEngine.saveIndex(idx, in: documentsURL)
                        }
                    }
                    if activeChanged {
                        AppModel.shared?.applyProfileChange()
                    }
                    self.status = .idle(count: ProfileStore.shared.entries.count, lastSync: Date())
                }
            } else {
                let count = ProfileStore.shared.entries.count
                DispatchQueue.main.async {
                    self.status = .idle(count: count, lastSync: Date())
                }
            }
        }
    }

    private func startMetadataQueryIfNeeded() {
        guard metadataQuery == nil else { return }
        let query = NSMetadataQuery()
        query.searchScopes = [NSMetadataQueryUbiquitousDocumentsScope]
        query.predicate = NSPredicate(
            format: "%K LIKE '*.conf' OR %K LIKE '*.yaml' OR %K LIKE '*.yml' OR %K == %@",
            NSMetadataItemFSNameKey,
            NSMetadataItemFSNameKey,
            NSMetadataItemFSNameKey,
            NSMetadataItemFSNameKey,
            ICloudProfileSyncEngine.indexFileName
        )

        let nc = NotificationCenter.default
        nc.addObserver(self, selector: #selector(handleQueryNotification(_:)),
                       name: .NSMetadataQueryDidFinishGathering, object: query)
        nc.addObserver(self, selector: #selector(handleQueryNotification(_:)),
                       name: .NSMetadataQueryDidUpdate, object: query)
        query.start()
        metadataQuery = query
    }

    private func stopMetadataQuery() {
        debounceWork?.cancel()
        debounceWork = nil
        if let q = metadataQuery {
            q.stop()
            NotificationCenter.default.removeObserver(self, name: .NSMetadataQueryDidFinishGathering, object: q)
            NotificationCenter.default.removeObserver(self, name: .NSMetadataQueryDidUpdate, object: q)
            metadataQuery = nil
        }
    }

    @objc private func handleQueryNotification(_ note: Notification) {
        guard isEnabled else { return }
        debounceWork?.cancel()
        let work = DispatchWorkItem { [weak self] in
            self?.syncNow()
        }
        debounceWork = work
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.6, execute: work)
    }
}
#endif
