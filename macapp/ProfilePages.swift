import SwiftUI
import AppKit

/// 主窗口内的二级页面。
///
/// 之前配置列表和编辑器都是 sheet。macOS 的 sheet 没有标题栏，按钮只能塞
/// 到底部；而 push 进 `NavigationStack` 之后，标题、返回按钮、工具栏都由
/// 系统窗口提供——也就是带液态玻璃的那套，不用自己画。
enum ProfileRoute: Hashable {
    case list
    case editor(String)
    case dns
    /// GeoIP 数据库设置：更新、自定义来源、自动刷新。
    case geoip
    /// HTTPS 解密（MITM）二级设置页。
    case mitm
    /// 解密抓包：浏览 MITM 落盘会话、导出 HAR。
    case capture
}

/// 主窗口的导航栈。设置页与列表页都要往里 push，所以放到环境里。
@MainActor
final class Navigation: ObservableObject {
    /// 已进入的二级页面。
    ///
    /// 用 `[ProfileRoute]` 而不是 `NavigationPath`：工具栏的返回/前进胶囊
    /// 要判断当前在第几层，`NavigationPath` 读不出这个信息。
    @Published var path: [ProfileRoute] = []
    /// 返回时弹出的页面。重新前进时按后进先出取回。
    @Published var forward: [ProfileRoute] = []

    func push(_ route: ProfileRoute) {
        // 新的跳转会覆盖旧的前进历史，否则前进会跑到一条已经作废的路径上。
        forward.removeAll()
        path.append(route)
    }

    /// 返回上一级：被弹出的页面记入前进栈。
    func back() {
        guard let last = path.popLast() else { return }
        forward.append(last)
    }

    /// 重新进入刚返回的页面。
    func forwardStep() {
        guard let next = forward.popLast() else { return }
        path.append(next)
    }

    /// 离开当前导航语境（切换侧边栏等）时调用：旧的前进历史已经没有意义。
    func clearForward() { forward.removeAll() }

    func popToRoot() {
        path = []
        forward.removeAll()
    }
}

// MARK: - 配置列表

struct ProfileListView: View {
    @ObservedObject var model: AppModel
    @ObservedObject var store = ProfileStore.shared
    /// 显式传入：`navigationDestination` 里拿不到外层挂的
    /// EnvironmentObject（实测会崩在 `EnvironmentObject.error()`）
    @ObservedObject var nav: Navigation
    @ObservedObject private var icloudSync = ICloudProfileSync.shared

    @State private var renaming: String?
    @State private var renameText = ""
    @State private var showRename = false
    @State private var showNew = false
    @State private var showSubscribe = false
    @State private var newName = ""
    @State private var newURL = ""
    @State private var importPreview: ImportPreview?

    var body: some View {
        Form {
            Section {
                ForEach(store.entries) { e in
                    row(e)
                }
            } footer: {
                Text("点击左侧圆点切换为当前配置；点击其它位置进入编辑。右键更多操作。")
            }
        }
        .formStyle(.grouped)
        .sheet(item: $importPreview) { preview in
            ImportPreviewSheet(preview: preview) {
                if let e = store.importProfile(text: preview.original,
                                               name: preview.name,
                                               convertedText: preview.result.text) {
                    store.switchTo(e.id)
                    model.applyProfileChange()
                    nav.push(.editor(e.id))
                }
            }
        }
        .navigationTitle("配置列表")
        .toolbar {
            if icloudSync.isEnabled {
                ToolbarItem(placement: .primaryAction) {
                    Button {
                        icloudSync.syncNow()
                    } label: {
                        Image(systemName: "arrow.triangle.2.circlepath.icloud")
                    }
                    .help("立即同步 iCloud Drive 配置（\(icloudSync.status.summary)）")
                    .disabled(icloudSync.status == .syncing)
                }
            }
            ToolbarItem(placement: .primaryAction) {
                Menu {
                    Button("新建配置", systemImage: "plus") {
                        newName = ""; showNew = true
                    }
                    Button("订阅配置", systemImage: "link") {
                        newName = ""; newURL = ""; showSubscribe = true
                    }
                    Divider()
                    Button("导入配置", systemImage: "square.and.arrow.down") {
                        importFile()
                    }
                } label: {
                    Label("添加", systemImage: "plus")
                }
            }
        }
        .sheet(isPresented: $showRename) { renameSheet }
        .sheet(isPresented: $showNew) { newSheet }
        .sheet(isPresented: $showSubscribe) { subscribeSheet }
    }

    /// 一行两个可点区域，职责分开：
    ///   左侧勾  → 切换为当前配置（不改导航）
    ///   其它位置 → 进入编辑页
    /// 合成一个按钮的话，一次点击既切换又跳转，用户分不清自己触发了哪个。
    private func row(_ e: ProfileEntry) -> some View {
        HStack(spacing: 10) {
            Button {
                if store.switchTo(e.id) { model.applyProfileChange() }
            } label: {
                Image(systemName: e.id == store.activeID
                      ? "checkmark.circle.fill" : "circle")
                    .foregroundStyle(e.id == store.activeID ? Color.accentColor : .secondary)
                    .frame(width: 18)
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .help(e.id == store.activeID ? "当前生效" : "切换为当前配置")

            Button {
                nav.push(.editor(e.id))
            } label: {
                HStack(spacing: 10) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(e.name).font(.system(size: 12))
                        Text(subtitle(e))
                            .font(.system(size: 10)).foregroundStyle(.secondary)
                    }
                    Spacer()
                    if e.mode == .subscription {
                        Text("订阅").font(.system(size: 9))
                            .padding(.horizontal, 5).padding(.vertical, 1)
                            .background(Color.secondary.opacity(0.12))
                            .clipShape(RoundedRectangle(cornerRadius: 3))
                    }
                    Image(systemName: "chevron.right")
                        .font(.system(size: 10, weight: .semibold))
                        .foregroundStyle(.tertiary)
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
        }
        .padding(.vertical, 2)
        .contextMenu {
            Button("重命名", systemImage: "pencil") {
                renaming = e.id; renameText = e.name; showRename = true
            }
            Button(store.canEditAsText(e) ? "文本模式编辑" : "文本模式查看",
                   systemImage: store.canEditAsText(e) ? "square.and.pencil" : "eye") {
                nav.push(.editor(e.id))
            }
            Button("创建副本", systemImage: "doc.on.doc") {
                _ = store.duplicateProfile(e.id)
            }
            if e.mode == .subscription {
                Button("更新订阅", systemImage: "arrow.clockwise") {
                    store.fetchSubscription(id: e.id) { _ in
                        DispatchQueue.main.async { model.applyProfileChange() }
                    }
                }
            }
            Divider()
            Button("导出配置", systemImage: "square.and.arrow.up") { export(e) }
            Button("删除", systemImage: "trash", role: .destructive) {
                store.deleteProfile(e.id)
                model.applyProfileChange()
            }
            .disabled(store.entries.count <= 1)
        }
    }

    private static let updatedAtFormatter: DateFormatter = {
        let f = DateFormatter()
        f.dateFormat = "yyyy-MM-dd HH:mm"
        return f
    }()

    private func subtitle(_ e: ProfileEntry) -> String {
        var parts = [Self.updatedAtFormatter.string(from: e.updatedAt)]
        if e.mode == .subscription, !e.url.isEmpty { parts.append("订阅源") }
        if e.id == store.activeID { parts.append("当前生效") }
        return parts.joined(separator: " · ")
    }

    // MARK: 小 sheet（命名/新建/订阅仍用 sheet，都是一两个字段）

    private var renameSheet: some View {
        Form {
            TextField("名称", text: $renameText).font(.system(size: 12))
        }
        .formStyle(.grouped)
        .sheetChrome(confirmTitle: "保存",
                     onCancel: { showRename = false },
                     onConfirm: {
                         if let id = renaming {
                             store.renameProfile(id, to: renameText)
                         }
                         showRename = false
                     })
        .frame(width: 420, height: 200)
    }

    private var newSheet: some View {
        Form {
            TextField("名称", text: $newName).font(.system(size: 12))
        }
        .formStyle(.grouped)
        .sheetChrome(confirmTitle: "创建",
                     onCancel: { showNew = false },
                     onConfirm: {
                         let name = newName.isEmpty ? "新配置" : newName
                         if let e = store.createProfile(name: name) {
                             if store.switchTo(e.id) { model.applyProfileChange() }
                             showNew = false
                             nav.push(.editor(e.id))
                         } else {
                             showNew = false
                         }
                     })
        .frame(width: 420, height: 200)
    }

    private var subscribeSheet: some View {
        Form {
            Section {
                TextField("名称", text: $newName).font(.system(size: 12))
                TextField("订阅链接", text: $newURL)
                    .font(.system(size: 11, design: .monospaced))
            } footer: {
                Text("订阅配置由远端维护，不能直接用文本编辑；要改动请先「创建副本」。")
                    .font(.system(size: 10)).foregroundStyle(.secondary)
            }
        }
        .formStyle(.grouped)
        .sheetChrome(confirmTitle: "创建",
                     onCancel: { showSubscribe = false },
                     onConfirm: {
                         let name = newName.isEmpty ? "订阅配置" : newName
                         if let e = store.createProfile(name: name, mode: .subscription,
                                                        url: newURL) {
                             store.switchTo(e.id)
                             model.applyProfileChange()
                             showSubscribe = false
                             nav.push(.editor(e.id))
                             store.fetchSubscription(id: e.id) { _ in
                                 DispatchQueue.main.async { model.applyProfileChange() }
                             }
                         } else {
                             showSubscribe = false
                         }
                     })
        .frame(width: 480, height: 260)
    }

    /// 选文件后先转成本项目样式，再弹预览确认。
    ///
    /// 直接存原文的话，编辑器里看到的是别人家的格式，而 App 实际只认自有
    /// 样式——用户改哪一份、改完是否生效都说不清。转换有损的部分（模型表达
    /// 不了的段）必须在预览里点出来，否则第一次导入就悄悄丢配置。
    private func importFile() {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [.plainText, .yaml, .data]
        panel.allowsMultipleSelection = false
        panel.message = "选择要导入的配置（Surge .conf 或 Clash YAML，导入后转换为本 App 的样式）"
        guard panel.runModal() == .OK, let url = panel.url,
              let raw = try? String(contentsOf: url, encoding: .utf8) else { return }
        importPreview = ImportPreview(
            name: url.deletingPathExtension().lastPathComponent,
            original: raw,
            result: ProfileImporter.convert(raw))
    }

    private func export(_ e: ProfileEntry) {
        guard let text = store.exportText(e.id) else { return }
        let isSurge = ProfileCodec.detectFormat(text) == .surge
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "\(e.name).\(isSurge ? "conf" : "yaml")"
        panel.allowedContentTypes = []
        guard panel.runModal() == .OK, let url = panel.url else { return }
        try? text.write(to: url, atomically: true, encoding: .utf8)
    }
}

// MARK: - 导入预览

/// 待确认的导入：原文 + 转换结果。
struct ImportPreview: Identifiable {
    let id = UUID()
    let name: String
    let original: String
    let result: ProfileImportResult
}

/// 导入预览：左原文、右转换结果，底部列出会丢失的内容。
///
/// 生成即预览，不提供「编辑后再转换」——要改就导入后在编辑器里改自有样式，
/// 那样只有一种文本需要维护。
struct ImportPreviewSheet: View {
    let preview: ImportPreview
    let onConfirm: () -> Void
    @Environment(\.dismiss) private var dismiss

    private var formatLabel: String {
        preview.result.sourceFormat == .surge ? "Surge 配置" : "Clash / mihomo YAML"
    }

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 6) {
                Image(systemName: "arrow.right.doc.on.clipboard")
                    .foregroundStyle(.secondary)
                Text("识别为\(formatLabel)，保存时将转换为本 App 的样式")
                    .font(.system(size: 11))
                Spacer()
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 8)

            Divider()

            HSplitView {
                VStack(alignment: .leading, spacing: 0) {
                    header("原文", systemImage: "doc.text")
                    YAMLEditor(text: .constant(preview.original), isEditable: false, topInset: 0)
                }
                .frame(minWidth: 260)

                VStack(alignment: .leading, spacing: 0) {
                    header("转换后（将保存为这份）", systemImage: "doc.text.fill")
                    YAMLEditor(text: .constant(preview.result.text), isEditable: false, topInset: 0)
                }
                .frame(minWidth: 260)
            }

            if preview.result.hasLosses {
                Divider()
                lossBanner
            }
        }
        .frame(width: 900, height: 620)
        .sheetChrome(confirmTitle: "导入",
                     onCancel: { dismiss() },
                     onConfirm: {
                         onConfirm()
                         dismiss()
                     })
    }

    private func header(_ title: String, systemImage: String) -> some View {
        HStack(spacing: 5) {
            Image(systemName: systemImage)
                .font(.system(size: 10))
            Text(title)
                .font(.system(size: 11, weight: .semibold))
            Spacer()
        }
        .foregroundStyle(.secondary)
        .padding(.horizontal, 12)
        .padding(.vertical, 6)
    }

    /// 丢失项要明确写出来：转换有损却不说，用户会以为导入是无损的。
    private var lossBanner: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(spacing: 5) {
                Image(systemName: "exclamationmark.triangle.fill")
                Text("以下内容无法转换，导入后会丢失")
                    .font(.system(size: 11, weight: .semibold))
            }
            .foregroundStyle(.orange)
            ForEach(preview.result.losses, id: \.self) { loss in
                Text("· \(loss)")
                    .font(.system(size: 10))
                    .foregroundStyle(.secondary)
                    .textSelection(.enabled)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
    }
}

// MARK: - 配置编辑

struct ProfileEditorPage: View {
    let entryID: String
    @ObservedObject var model: AppModel
    @ObservedObject var store = ProfileStore.shared
    @Environment(\.dismiss) private var dismiss

    @State private var text = ""
    @State private var problems: [String] = []
    @State private var fetching = false

    private var entry: ProfileEntry? { store.entries.first { $0.id == entryID } }
    /// 可编辑 = 本地档案 **且** 文本里没有订阅标记。
    ///
    /// 后一条是独立的硬约束：订阅配置即使 mode 被误标成 text，也不该让人在
    /// 编辑器里改——下次拉取就覆盖掉，用户会以为改动没生效。
    private var editable: Bool {
        guard let entry else { return false }
        if ProfileStore.hasSubscriptionMarker(text) { return false }
        return entry.editableAsText
    }

    var body: some View {
        VStack(spacing: 0) {
            if !problems.isEmpty {
                HStack(spacing: 4) {
                    Image(systemName: "exclamationmark.triangle.fill")
                    Text(problems.first ?? "").lineLimit(1)
                    Spacer()
                }
                .font(.system(size: 10))
                .foregroundStyle(.orange)
                .padding(.horizontal, 16).padding(.vertical, 6)
                Divider()
            }
            YAMLEditor(text: $text, isEditable: editable, topInset: 44)
                .onChange(of: text) { _, _ in problems = store.validate(text) }
                // 铺到标题栏下面：滚动时内容从系统标题栏底下滑过，
                // 由窗口标题栏的材质去模糊，这才是系统效果
                .ignoresSafeArea(edges: .top)
        }
        .navigationTitle(entry?.name ?? "配置")
        .toolbar {
            if editable, ProfileCodec.detectFormat(text) == .yaml {
                ToolbarItem(placement: .primaryAction) {
                    Button("转为 Surge 格式") {
                        let parsed = ProfileCodec.parse(text)
                        text = ProfileCodec.serialize(parsed, format: .surge)
                        problems = store.validate(text)
                    }
                    .help("将当前 YAML 配置转换为简洁的 Surge .conf 格式")
                }
            }
            ToolbarItem(placement: .primaryAction) {
                // 工具栏用图标而不是文字：和系统工具栏里其它按钮一致
                Button {
                    save()
                } label: {
                    Image(systemName: "checkmark")
                }
                .help("保存")
                .disabled(!editable)
                .keyboardShortcut("s", modifiers: .command)
            }
            if entry?.mode == .subscription {
                ToolbarItem(placement: .primaryAction) {
                    Button {
                        refresh()
                    } label: {
                        Label(fetching ? "更新中…" : "更新订阅",
                              systemImage: "arrow.clockwise")
                    }
                    .disabled(fetching)
                }
            }
        }
        .onAppear {
            text = store.exportText(entryID) ?? ""
            problems = store.validate(text)
        }
        // 订阅在后台拉完会改写档案内容，打开着的编辑器要跟着换，
        // 否则看到的是创建时那份空模板。
        .onReceive(NotificationCenter.default.publisher(for: .profileContentChanged)) { note in
            guard let id = note.userInfo?["id"] as? String, id == entryID else { return }
            text = store.exportText(entryID) ?? text
            problems = store.validate(text)
        }
    }

    private func save() {
        guard editable else { return }
        _ = store.replace(text: text, profileID: entryID)
        if entryID == store.activeID { model.applyProfileChange() }
    }

    private func refresh() {
        fetching = true
        store.fetchSubscription(id: entryID) { _ in
            fetching = false
            text = store.exportText(entryID) ?? text
            problems = store.validate(text)
            if entryID == store.activeID { model.applyProfileChange() }
        }
    }
}
