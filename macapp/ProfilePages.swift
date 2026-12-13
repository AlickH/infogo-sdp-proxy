import SwiftUI
import FlameShared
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
    /// HTTPS 解密（MITM）细分二级页（解密范围、服务器证书、各类重写/Mock、脚本）。
    case mitmSubpage(MITMSubpage)
    /// 解密抓包：浏览 MITM 落盘会话、导出 HAR。
    case capture
    /// 密钥库：卡片式管理 MITM / OpenVPN / SSH 等证书与密钥。
    case keystore
    /// `[General]` 单项二级页面
    case generalItem(GeneralItemKind)
}

enum MITMSubpage: Hashable {
    case scope
    case serverCerts
    case rewrite(MITMSettings.RewriteCategory)
    case scripts
}

enum GeneralItemKind: String, Hashable, CaseIterable {
    case httpListen
    case socks5Listen
    case skipProxy
    case tunExcludedRoutes
    case tunIncludedRoutes
    case httpAPI
    case encryptedDNSServers
    case alwaysRealIP
    case hijackDNS
    case proxyTestURL
    case proxyTestUDP
    case internetTestURL
    case testTimeout
    case ipv6VIF
    case keepAliveInterval
    case udpNotSupportedBehaviour
    case blockQUIC
    case forceHTTPEngineHosts
    case alwaysRawTCPHosts
    case alwaysRawTCPKeywords
    case interfaceName
    case globalClientFingerprint
    case logLevel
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

    /// 离开当前导航语境（切换侧边栏等）时调用：旧的前进历史已经没有意义。
    func clearForward() { forward.removeAll() }
}

// MARK: - 配置列表

struct ProfileListView: View {
    let model: AppModel
    @ObservedObject var store = ProfileStore.shared
    /// 显式传入：`navigationDestination` 里拿不到外层挂的
    /// EnvironmentObject（实测会崩在 `EnvironmentObject.error()`）
    let nav: Navigation
    @ObservedObject private var icloudSync = ICloudProfileSync.shared

    @State private var renaming: String?
    @State private var renameText = ""
    @State private var showRename = false
    @State private var showNew = false
    @State private var showSubscribe = false
    @State private var showQuickImport = false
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
                    Button("从链接或配置导入节点…", systemImage: "doc.badge.plus") {
                        DispatchQueue.main.async { showQuickImport = true }
                    }
                    .disabled(store.activeIsSubscription)
                } label: {
                    Label("添加", systemImage: "plus")
                }
            }
        }
        .sheet(isPresented: $showRename) { renameSheet }
        .sheet(isPresented: $showNew) { newSheet }
        .sheet(isPresented: $showSubscribe) { subscribeSheet }
        .sheet(isPresented: $showQuickImport) {
            ProxyQuickImportSheet(
                onImport: { proxies in
                    guard !store.activeIsSubscription else {
                        return "当前是订阅配置，无法直接写入节点；请先切换到本地配置"
                    }
                    for p in proxies {
                        _ = store.upsertProxy(p)
                    }
                    model.applyProfileChange()
                    return nil
                },
                onCancel: { showQuickImport = false }
            )
        }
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
                         let url = newURL
                         if let e = store.createProfile(name: name, mode: .subscription,
                                                        url: url) {
                             store.switchTo(e.id)
                             model.applyProfileChange()
                             showSubscribe = false
                             // 拉取完成后弹「转换对比」：机场返回什么格式、转换成
                             // 什么、丢了什么，都在这时候一次说清楚。订阅没有
                             // 导入时的原文可预览，因为内容要到拉取才拿到。
                             store.fetchSubscription(id: e.id) { ok in
                                 DispatchQueue.main.async {
                                     model.applyProfileChange()
                                     guard ok,
                                           let fetched = store.exportText(e.id),
                                           let raw = store.lastFetchedRaw(for: e.id) else {
                                         nav.push(.editor(e.id))
                                         return
                                     }
                                     importPreview = ImportPreview(
                                         name: e.name,
                                         original: raw,
                                         result: ProfileImporter.convert(
                                             fetched,
                                             subscribeURL: url),
                                         isSubscription: true)
                                 }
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
        panel.message = "选择要导入的配置（Surge .conf 或 Clash YAML，导入后将转为 Flame 配置格式）"
        guard panel.runModal() == .OK, let url = panel.url,
              let raw = try? String(contentsOf: url, encoding: .utf8) else { return }
        importPreview = ImportPreview(
            name: url.deletingPathExtension().lastPathComponent,
            original: raw,
            result: ProfileImporter.convert(raw))
    }

    private func export(_ e: ProfileEntry) {
        guard let text = store.exportText(e.id) else { return }
        let isSurge = ProfileCodec.detectFormat(text) != .yaml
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
    /// 来自订阅拉取而非本地文件导入：确认只关闭预览，不再新建档案。
    var isSubscription = false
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
                Text("识别为\(formatLabel)，保存时将转换为 Flame 配置格式")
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
        .sheetChrome(confirmTitle: preview.isSubscription ? "完成" : "导入",
                     onCancel: { dismiss() },
                     onConfirm: {
                         if !preview.isSubscription { onConfirm() }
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
    let model: AppModel
    /// 显式传入：返回要拦下来做「有未保存改动」确认，`navigationDestination`
    /// 里拿不到外层挂的 EnvironmentObject。
    let nav: Navigation
    @ObservedObject var store = ProfileStore.shared

    @State private var text = ""
    @State private var problems: [String] = []
    @State private var isSurgeFormat = true
    @State private var validateTask: Task<Void, Never>?
    @State private var fetching = false
    /// 打开（或上次保存）时的文本，用来判断是否有未保存改动。
    @State private var savedText = ""
    /// 返回时若存在未保存改动，弹这个确认框。
    @State private var confirmingDiscard = false
    @State private var showQuickImport = false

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

    /// 编辑器内容是否与已保存的一致。
    private var hasUnsavedChanges: Bool { editable && text != savedText }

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
            YAMLEditor(text: $text, isEditable: editable, topInset: problems.isEmpty ? 44 : 0)
                .onChange(of: text) { _, newText in
                    validateTask?.cancel()
                    validateTask = Task {
                        try? await Task.sleep(for: .milliseconds(250))
                        guard !Task.isCancelled else { return }
                        problems = store.validate(newText)
                        isSurgeFormat = ProfileCodec.detectFormat(newText) == .surge
                    }
                }
                // 无告警条时铺到标题栏下方，滚动时内容穿过液态玻璃工具栏底部
                .ignoresSafeArea(edges: problems.isEmpty ? .top : [])
        }
        // 有未保存改动时标题旁加一个圆点：切走前能看见「还有东西没存」。
        .navigationTitle(hasUnsavedChanges
                         ? "\(entry?.name ?? "配置") •"
                         : (entry?.name ?? "配置"))
        // 隐藏系统返回按钮，换成自己的：系统按钮直接改导航栈，够不到
        // 「有未保存改动」这个状态，没法在返回前问一句。
        .navigationBarBackButtonHidden(true)
        .toolbar {
            ToolbarItem(placement: .navigation) {
                Button {
                    if hasUnsavedChanges { confirmingDiscard = true } else { nav.back() }
                } label: {
                    Image(systemName: "chevron.backward")
                }
                .help("返回")
            }
            if editable {
                ToolbarItem(placement: .primaryAction) {
                    Button {
                        showQuickImport = true
                    } label: {
                        Label("导入节点", systemImage: "doc.badge.plus")
                    }
                    .help("从分享链接、Surge 节点行、.ovpn、WireGuard 或 EasyTier 配置导入节点到当前文本")
                }
            }
            if editable, !isSurgeFormat {
                ToolbarItem(placement: .primaryAction) {
                    Button("转为 Flame 格式") {
                        let parsed = ProfileCodec.parse(text)
                        text = ProfileCodec.serialize(parsed, format: .surge)
                        problems = store.validate(text)
                        isSurgeFormat = true
                    }
                    .help("转换格式后再点保存才会生效")
                }
            }
            // 订阅配置由远端维护，没有「保存」这回事——按周期拉取就覆盖了。
            // 只有本地档案才显示这个按钮。
            if editable {
                ToolbarItem(placement: .primaryAction) {
                    Button {
                        save()
                    } label: {
                        Image(systemName: "checkmark")
                    }
                    // 高亮的是按钮**背景**，不是图标：图标染色会变成
                    // 「一个彩色的勾贴在灰胶囊上」，看着像状态标记而不是
                    // 可点的保存按钮。
                    //
                    // 颜色用 `controlAccentColor` 而不是 `Color.blue`：
                    // 后者是 SwiftUI 的固定亮蓝，比系统控件用的颜色饱和度
                    // 高得多，放在工具栏里显得刺眼。前者正是 macOS 默认
                    // 按钮（对话框里那颗蓝按钮）用的颜色。
                    .buttonStyle(.borderedProminent)
                    .tint(Color(nsColor: .controlAccentColor))
                    // 禁用时连背景一起去掉：只把勾变淡的话，玻璃胶囊还在，
                    // 看上去仍然可以按。
                    .backgroundStyle(.quaternary)
                    .help(hasUnsavedChanges ? "保存（⌘S）" : "没有未保存的改动")
                    .disabled(!hasUnsavedChanges)
                    .keyboardShortcut("s", modifiers: .command)
                    .opacity(hasUnsavedChanges ? 1 : 0.45)
                }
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
            savedText = text
            problems = store.validate(text)
            isSurgeFormat = ProfileCodec.detectFormat(text) == .surge
        }
        .onDisappear {
            validateTask?.cancel()
        }
        // 订阅在后台拉完会改写档案内容，打开着的编辑器要跟着换，
        // 否则看到的是创建时那份空模板。
        .onReceive(NotificationCenter.default.publisher(for: .profileContentChanged)) { note in
            guard let id = note.userInfo?["id"] as? String, id == entryID else { return }
            text = store.exportText(entryID) ?? text
            savedText = text
            problems = store.validate(text)
            isSurgeFormat = ProfileCodec.detectFormat(text) == .surge
        }
        // 有未保存改动时离开要确认：改动只在文本框里，退出即丢。
        .confirmationDialog("有未保存的改动", isPresented: $confirmingDiscard) {
            Button("保存并返回") {
                save()
                nav.back()
            }
            Button("丢弃改动", role: .destructive) { nav.back() }
            Button("取消", role: .cancel) {}
        } message: {
            Text("返回后这些改动会丢失。")
        }
        .sheet(isPresented: $showQuickImport) {
            ProxyQuickImportSheet(
                onImport: { proxies in
                    var profile = ProfileCodec.parse(text)
                    for p in proxies {
                        if let i = profile.proxies.firstIndex(where: { $0.name == p.name }) {
                            profile.proxies[i] = p
                        } else {
                            profile.proxies.append(p)
                        }
                    }
                    text = ProfileCodec.serialize(profile, format: .surge)
                    problems = store.validate(text)
                    isSurgeFormat = true
                    return nil
                },
                onCancel: { showQuickImport = false }
            )
        }
    }

    private func save() {
        guard editable else { return }
        _ = store.replace(text: text, profileID: entryID)
        savedText = text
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

/// 概览页卡片菜单唤起的配置内容编辑/查看弹窗。
struct ProfileEditorSheet: View {
    let entryID: String
    let model: AppModel
    @ObservedObject var store = ProfileStore.shared
    @Environment(\.dismiss) private var dismiss

    @State private var text = ""
    @State private var problems: [String] = []
    @State private var isSurgeFormat = true
    @State private var validateTask: Task<Void, Never>?
    @State private var fetching = false
    @State private var savedText = ""
    @State private var confirmingDiscard = false

    private var entry: ProfileEntry? { store.entries.first { $0.id == entryID } }
    private var editable: Bool {
        guard let entry else { return false }
        if ProfileStore.hasSubscriptionMarker(text) { return false }
        return entry.editableAsText
    }
    private var hasUnsavedChanges: Bool { editable && text != savedText }

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 8) {
                Image(systemName: "doc.text")
                    .font(.system(size: 13, weight: .semibold))
                    .foregroundStyle(.secondary)
                Text(hasUnsavedChanges
                     ? "\(entry?.name ?? "配置") •"
                     : (entry?.name ?? "配置"))
                    .font(.headline)
                    .lineLimit(1)
                if !editable {
                    Text("只读")
                        .font(.system(size: 10, weight: .medium))
                        .foregroundStyle(.secondary)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(Color.secondary.opacity(0.12), in: Capsule())
                }
                Spacer()
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 10)

            Divider()

            if !problems.isEmpty {
                HStack(spacing: 4) {
                    Image(systemName: "exclamationmark.triangle.fill")
                    Text(problems.first ?? "").lineLimit(1)
                    Spacer()
                }
                .font(.system(size: 10))
                .foregroundStyle(.orange)
                .padding(.horizontal, 16)
                .padding(.vertical, 6)
                Divider()
            }

            YAMLEditor(text: $text, isEditable: editable, topInset: 0)
                .onChange(of: text) { _, newText in
                    validateTask?.cancel()
                    validateTask = Task {
                        try? await Task.sleep(for: .milliseconds(250))
                        guard !Task.isCancelled else { return }
                        problems = store.validate(newText)
                        isSurgeFormat = ProfileCodec.detectFormat(newText) == .surge
                    }
                }

            Divider()

            HStack(spacing: 8) {
                Button("关闭") {
                    if hasUnsavedChanges { confirmingDiscard = true } else { dismiss() }
                }
                .keyboardShortcut(.cancelAction)

                Spacer()

                if editable, !isSurgeFormat {
                    Button("转为 Flame 格式") {
                        let parsed = ProfileCodec.parse(text)
                        text = ProfileCodec.serialize(parsed, format: .surge)
                        problems = store.validate(text)
                        isSurgeFormat = true
                    }
                }

                if entry?.mode == .subscription {
                    Button {
                        refresh()
                    } label: {
                        Label(fetching ? "更新中…" : "更新订阅",
                              systemImage: "arrow.clockwise")
                    }
                    .disabled(fetching)
                }

                if editable {
                    Button("保存") {
                        save()
                        dismiss()
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(!hasUnsavedChanges)
                    .keyboardShortcut("s", modifiers: .command)
                }
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 12)
        }
        .frame(width: 780, height: 580)
        .onAppear {
            text = store.exportText(entryID) ?? ""
            savedText = text
            problems = store.validate(text)
            isSurgeFormat = ProfileCodec.detectFormat(text) == .surge
        }
        .onDisappear {
            validateTask?.cancel()
        }
        .onReceive(NotificationCenter.default.publisher(for: .profileContentChanged)) { note in
            guard let id = note.userInfo?["id"] as? String, id == entryID else { return }
            text = store.exportText(entryID) ?? text
            savedText = text
            problems = store.validate(text)
            isSurgeFormat = ProfileCodec.detectFormat(text) == .surge
        }
        .confirmationDialog("有未保存的改动", isPresented: $confirmingDiscard) {
            Button("保存并关闭") {
                save()
                dismiss()
            }
            Button("丢弃改动", role: .destructive) { dismiss() }
            Button("取消", role: .cancel) {}
        } message: {
            Text("关闭后这些改动会丢失。")
        }
    }

    private func save() {
        guard editable else { return }
        _ = store.replace(text: text, profileID: entryID)
        savedText = text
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
