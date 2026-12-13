import SwiftUI
import FlameShared
import AppKit
import LocalAuthentication

/// 设置页：与「通用」「代理」「解密」一致的分组卡片网格，二级页面统一以 Sheet 弹出。
struct SettingsPane: View {
    private enum SettingsSheet: Identifiable {
        case profileEditor(String)
        case keystore
        case requestLimit
        case logLevel
        case agentSkill
        case helperService

        var id: String {
            switch self {
            case .profileEditor(let id): return "profileEditor-\(id)"
            case .keystore: return "keystore"
            case .requestLimit: return "requestLimit"
            case .logLevel: return "logLevel"
            case .agentSkill: return "agentSkill"
            case .helperService: return "helperService"
            }
        }
    }

    let model: AppModel
    @ObservedObject var store = ProfileStore.shared
    let nav: Navigation
    @ObservedObject private var tour = SnapshotTour.shared
    @ObservedObject private var icloudSync = ICloudProfileSync.shared
    @ObservedObject private var policyNotifier = PolicySwitchNotifier.shared
    @ObservedObject private var helperStore = HelperGatewayStore.shared
    @ObservedObject private var keystore = KeystoreStore.shared
    @ObservedObject private var skillManager = FlameAgentSkillManager.shared
    /// 最近请求保留条数：存在 UserDefaults，写进共享配置后由 NE 热应用。
    @State private var requestLimit = RequestsLimit.value
    /// 本机日志级别：应用级偏好，不随配置切换变化。
    @State private var logLevel = LogLevelPreference.value
    @State private var foldedSections: Set<String> = []
    @State private var activeSheet: SettingsSheet?

    // 配置新建 / 重命名 / 订阅 / 导入 Sheet 状态
    @State private var renaming: String?
    @State private var renameText = ""
    @State private var showRename = false
    @State private var showNew = false
    @State private var showSubscribe = false
    @State private var showQuickImport = false
    @State private var newName = ""
    @State private var newURL = ""
    @State private var importPreview: ImportPreview?

    private let minimumCardWidth: CGFloat = 210

    private static let updatedAtFormatter: DateFormatter = {
        let f = DateFormatter()
        f.dateFormat = "yyyy-MM-dd HH:mm"
        return f
    }()

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 24) {
                profilesSection
                keystoreAndSyncSection
                preferencesAndLogSection
                aiAndHelperSection
            }
            .padding(.vertical, 16)
            .padding(.horizontal, AppPageLayout.horizontalPadding)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .scrollClipDisabled()
        .onAppear {
            policyNotifier.refreshAuthorizationStatus()
        }
        .sheet(item: $activeSheet) { sheet in
            switch sheet {
            case .profileEditor(let entryID):
                ProfileEditorSheet(entryID: entryID, model: model)
            case .keystore:
                KeystorePage(nav: nav, onDismiss: { activeSheet = nil })
                    .frame(width: 680, height: 520)
            case .requestLimit:
                SettingsRequestLimitSheet(requestLimit: $requestLimit, onDismiss: { activeSheet = nil })
                    .frame(width: 440, height: 230)
            case .logLevel:
                SettingsLogLevelSheet(logLevel: $logLevel, onDismiss: { activeSheet = nil })
                    .frame(width: 440, height: 340)
            case .agentSkill:
                AgentSkillSettingsSheet(onDismiss: { activeSheet = nil })
                    .frame(width: 560, height: 540)
            case .helperService:
                HelperServiceSheet(onClose: { activeSheet = nil })
            }
        }
        .sheet(item: $importPreview) { preview in
            ImportPreviewSheet(preview: preview) {
                if let e = store.importProfile(text: preview.original,
                                               name: preview.name,
                                               convertedText: preview.result.text) {
                    store.switchTo(e.id)
                    model.applyProfileChange()
                    activeSheet = .profileEditor(e.id)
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
        .onChange(of: requestLimit) { _, value in
            RequestsLimit.value = value
            // 写进共享配置；NE 在下一轮配置检查里热应用，不用重连。
            MergedTunnel.shared.syncSharedConfig()
        }
        .onChange(of: logLevel) { _, value in
            LogLevelPreference.value = value
            MergedTunnel.shared.syncSharedConfig()
        }
        // 调试快照：由 SnapshotTour 打开配置列表
        .onReceive(tour.$showProfileList) { want in
            if want { nav.push(.list) }
        }
    }

    // MARK: - 卡片区块

    private func tileSection<Accessory: View, Content: View>(
        title: String,
        count: Int?,
        key: String,
        @ViewBuilder extraAccessory: @escaping () -> Accessory = { EmptyView() },
        @ViewBuilder content: @escaping () -> Content
    ) -> some View {
        let folded = foldedSections.contains(key)
        return VStack(alignment: .leading, spacing: 12) {
            TileSectionHeader(title: title, count: count) {
                HStack(spacing: 6) {
                    extraAccessory()
                    TileFoldButton(folded: folded) {
                        withAnimation(.easeInOut(duration: 0.2)) {
                            if folded { foldedSections.remove(key) } else { foldedSections.insert(key) }
                        }
                    }
                }
            }
            TileFlow(minimumCardWidth: minimumCardWidth, folded: folded) {
                content()
            }
        }
    }

    private var profilesSection: some View {
        tileSection(
            title: "配置",
            count: store.entries.count,
            key: "profiles",
            extraAccessory: {
                Menu {
                    Button("新建配置", systemImage: "plus") {
                        newName = ""
                        showNew = true
                    }
                    Button("订阅配置", systemImage: "link") {
                        newName = ""
                        newURL = ""
                        showSubscribe = true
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
                    Image(systemName: "plus")
                        .font(.system(size: 11, weight: .semibold))
                        .foregroundStyle(.secondary)
                        .frame(width: 24, height: 22)
                        .background(
                            RoundedRectangle(cornerRadius: 6, style: .continuous)
                                .fill(Color.secondary.opacity(0.12))
                        )
                }
                .menuStyle(.borderlessButton)
                .menuIndicator(.hidden)
                .fixedSize()
                .help("新建或导入配置")
            }
        ) {
            ForEach(store.entries) { e in
                profileCard(e)
            }
        }
    }

    private func profileCard(_ e: ProfileEntry) -> some View {
        let isActive = e.id == store.activeID
        return MetricTileCard(
            icon: e.mode == .subscription ? "link.circle.fill" : "doc.text.fill",
            gradient: isActive ? MetricTileGradient.green : MetricTileGradient.slate,
            title: e.name,
            topTrailing: {
                if isActive {
                    Image(systemName: "checkmark.circle.fill")
                        .font(.system(size: 15, weight: .semibold))
                        .foregroundStyle(.white)
                } else {
                    MetricTileUnitText(text: e.mode == .subscription ? "订阅 · 切换" : "点击切换")
                }
            },
            bottomLeading: {
                MetricTileCaptionText(text: profileSubtitle(e, isActive: isActive))
            },
            bottomTrailing: {
                Button {
                    activeSheet = .profileEditor(e.id)
                } label: {
                    HStack(spacing: 2) {
                        Text(store.canEditAsText(e) ? "编辑" : "查看")
                            .font(.system(size: 10.5, weight: .medium))
                        Image(systemName: "chevron.right")
                            .font(.system(size: 9, weight: .semibold))
                    }
                    .foregroundStyle(.white.opacity(0.9))
                    .padding(.horizontal, 6)
                    .padding(.vertical, 2)
                    .background(Color.white.opacity(0.16), in: Capsule())
                }
                .buttonStyle(.plain)
                .help(store.canEditAsText(e) ? "编辑配置文本" : "查看配置文本")
            }
        )
        .opacity(isActive ? 1 : 0.78)
        .contentShape(RoundedRectangle(cornerRadius: AppCornerRadius.tile, style: .continuous))
        .onTapGesture {
            if isActive {
                activeSheet = .profileEditor(e.id)
            } else if store.switchTo(e.id) {
                model.applyProfileChange()
            }
        }
        .contextMenu {
            if !isActive {
                Button("设为当前配置", systemImage: "checkmark.circle") {
                    if store.switchTo(e.id) { model.applyProfileChange() }
                }
            }
            Button(store.canEditAsText(e) ? "文本模式编辑" : "文本模式查看",
                   systemImage: store.canEditAsText(e) ? "square.and.pencil" : "eye") {
                activeSheet = .profileEditor(e.id)
            }
            Button("重命名", systemImage: "pencil") {
                renaming = e.id
                renameText = e.name
                showRename = true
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

    private func profileSubtitle(_ e: ProfileEntry, isActive: Bool) -> String {
        var parts: [String] = []
        if isActive { parts.append("当前生效") }
        if e.mode == .subscription { parts.append("订阅") }
        parts.append(Self.updatedAtFormatter.string(from: e.updatedAt))
        return parts.joined(separator: " · ")
    }

    private var keystoreAndSyncSection: some View {
        let localCount = keystore.localItems.count
        let profileCount = store.profile.keystoreItems.count
        let totalCount = localCount + profileCount
        return tileSection(title: "密钥与同步", count: 3, key: "keystore-sync") {
            settingsNavCard(
                icon: "key.viewfinder",
                gradient: MetricTileGradient.blue,
                title: "密钥库",
                summary: totalCount > 0 ? "\(totalCount) 项" : "未配置",
                subtitle: "密钥库 \(localCount) · 配置文件 \(profileCount)"
            ) {
                activeSheet = .keystore
            }
            MetricTileCard(
                icon: "icloud",
                gradient: icloudSync.isEnabled ? MetricTileGradient.green : MetricTileGradient.slate,
                title: "iCloud Drive 同步",
                topTrailing: {
                    Toggle("", isOn: Binding(
                        get: { icloudSync.isEnabled },
                        set: { icloudSync.setEnabled($0) }
                    ))
                    .labelsHidden()
                    .toggleStyle(.switch)
                    .controlSize(.mini)
                },
                bottomLeading: {
                    MetricTileCaptionText(text: icloudSync.isEnabled ? icloudSync.status.summary : "跨设备同步配置档案")
                },
                bottomTrailing: {
                    if icloudSync.isEnabled {
                        HStack(spacing: 4) {
                            Button {
                                icloudSync.syncNow()
                            } label: {
                                Image(systemName: "arrow.clockwise")
                                    .font(.system(size: 10, weight: .semibold))
                                    .foregroundStyle(.white.opacity(0.92))
                                    .frame(width: 20, height: 18)
                                    .background(Color.white.opacity(0.16), in: Capsule())
                            }
                            .buttonStyle(.plain)
                            .disabled(icloudSync.status == .syncing)
                            .help("立即同步")

                            if icloudSync.folderURL != nil {
                                Button {
                                    icloudSync.openInFinder()
                                } label: {
                                    Image(systemName: "folder")
                                        .font(.system(size: 10, weight: .semibold))
                                        .foregroundStyle(.white.opacity(0.92))
                                        .frame(width: 20, height: 18)
                                        .background(Color.white.opacity(0.16), in: Capsule())
                                }
                                .buttonStyle(.plain)
                                .help("在 Finder 中打开")
                            }
                        }
                    } else {
                        EmptyView()
                    }
                }
            )
            .opacity(icloudSync.isEnabled ? 1 : 0.72)
            .contextMenu {
                if icloudSync.isEnabled {
                    Button("立即同步", systemImage: "arrow.clockwise") {
                        icloudSync.syncNow()
                    }
                    .disabled(icloudSync.status == .syncing)
                    Button("在 Finder 中打开", systemImage: "folder") {
                        icloudSync.openInFinder()
                    }
                    .disabled(icloudSync.folderURL == nil)
                }
            }

            MetricTileCard(
                icon: "key.icloud",
                gradient: keystore.isICloudSyncEnabled ? MetricTileGradient.green : MetricTileGradient.slate,
                title: "钥匙串同步密钥库",
                topTrailing: {
                    Toggle("", isOn: Binding(
                        get: { keystore.isICloudSyncEnabled },
                        set: { keystore.setICloudSyncEnabled($0) }
                    ))
                    .labelsHidden()
                    .toggleStyle(.switch)
                    .controlSize(.mini)
                },
                bottomLeading: {
                    MetricTileCaptionText(
                        text: (keystore.syncErrorMessage?.isEmpty == false)
                            ? (keystore.syncErrorMessage ?? "")
                            : "通过 iCloud 钥匙串同步证书与私钥"
                    )
                },
                bottomTrailing: {
                    EmptyView()
                }
            )
            .opacity(keystore.isICloudSyncEnabled ? 1 : 0.72)
        }
    }

    private var preferencesAndLogSection: some View {
        tileSection(title: "偏好与日志", count: 3, key: "prefs-log") {
            let notifDenied = policyNotifier.isEnabled && policyNotifier.authorizationStatus == .denied
            let notifColor: LinearGradient = !policyNotifier.isEnabled
                ? MetricTileGradient.slate
                : (notifDenied ? MetricTileGradient.orange : MetricTileGradient.green)
            MetricTileCard(
                icon: policyNotifier.isEnabled ? "bell.badge" : "bell",
                gradient: notifColor,
                title: "策略切换通知",
                topTrailing: {
                    Toggle("", isOn: Binding(
                        get: { policyNotifier.isEnabled },
                        set: { policyNotifier.setEnabled($0) }
                    ))
                    .labelsHidden()
                    .toggleStyle(.switch)
                    .controlSize(.mini)
                },
                bottomLeading: {
                    MetricTileCaptionText(
                        text: notifDenied
                            ? "系统通知权限已关闭"
                            : "策略组自动切换时发送系统通知"
                    )
                },
                bottomTrailing: {
                    if notifDenied {
                        Button {
                            if let url = URL(string: "x-apple.systempreferences:com.apple.Notifications-Settings.extension") {
                                NSWorkspace.shared.open(url)
                            }
                        } label: {
                            Text("去设置")
                                .font(.system(size: 10, weight: .medium))
                                .foregroundStyle(.white.opacity(0.95))
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(Color.white.opacity(0.2), in: Capsule())
                        }
                        .buttonStyle(.plain)
                        .help("打开系统通知设置")
                    } else {
                        EmptyView()
                    }
                }
            )
            .opacity(policyNotifier.isEnabled ? 1 : 0.72)
            settingsNavCard(
                icon: "list.number",
                gradient: MetricTileGradient.teal,
                title: "最近请求保留条数",
                summary: "\(requestLimit) 条",
                subtitle: "控制最近请求列表与内存上限"
            ) {
                activeSheet = .requestLimit
            }
            settingsNavCard(
                icon: "doc.text.magnifyingglass",
                gradient: MetricTileGradient.orange,
                title: "日志级别",
                summary: logLevelSummary(logLevel),
                subtitle: "本机应用与扩展日志过滤级别"
            ) {
                activeSheet = .logLevel
            }
        }
    }

    private var aiAndHelperSection: some View {
        tileSection(title: "AI 与增强服务", count: 2, key: "ai-helper") {
            settingsNavCard(
                icon: "sparkles",
                gradient: skillManager.installedPaths.isEmpty ? MetricTileGradient.blue : MetricTileGradient.green,
                title: "AI Agent 集成",
                summary: skillManager.installedPaths.isEmpty
                    ? "未安装"
                    : "已同步 \(skillManager.installedPaths.count) 个",
                subtitle: "Skill 自动同步与 MCP 服务"
            ) {
                activeSheet = .agentSkill
            }
            settingsNavCard(
                icon: helperStore.helperNeedsUpdate ? "exclamationmark.shield.fill" : "bolt.shield",
                gradient: helperStore.helperNeedsUpdate
                    ? MetricTileGradient.orange
                    : (helperStore.isHelperRunning ? MetricTileGradient.green : MetricTileGradient.slate),
                title: "本地后台服务",
                summary: helperServiceSummary,
                subtitle: "守护进程状态、安装与权限管理"
            ) {
                activeSheet = .helperService
            }
        }
    }

    private func settingsNavCard(
        icon: String,
        gradient: LinearGradient,
        title: String,
        summary: String,
        subtitle: String,
        action: @escaping () -> Void
    ) -> some View {
        MetricTileCard(
            icon: icon,
            gradient: gradient,
            title: title,
            topTrailing: {
                MetricTileUnitText(text: summary)
            },
            bottomLeading: {
                MetricTileCaptionText(text: subtitle)
            },
            bottomTrailing: {
                TileDisclosureArrow()
            }
        )
        .contentShape(RoundedRectangle(cornerRadius: AppCornerRadius.tile, style: .continuous))
        .onTapGesture(perform: action)
    }

    private func logLevelSummary(_ raw: String) -> String {
        switch raw {
        case "verbose": return "详细调试"
        case "info": return "常规信息"
        case "notify": return "重要通知"
        case "warning": return "警告与错误"
        case "error": return "仅错误"
        default: return "跟随配置"
        }
    }

    private var helperServiceSummary: String {
        if helperStore.helperNeedsUpdate {
            return "需更新 v\(helperStore.helperVersion)"
        }
        if helperStore.isHelperRunning {
            return "运行中 v\(helperStore.helperVersion)"
        }
        return "未运行"
    }

    // MARK: - 配置新建 / 重命名 / 订阅 / 导入导出

    private var renameSheet: some View {
        Form {
            TextField("名称", text: $renameText).font(.system(size: 12))
        }
        .formStyle(.grouped)
        .sheetChrome(
            confirmTitle: "保存",
            onCancel: { showRename = false },
            onConfirm: {
                if let id = renaming {
                    store.renameProfile(id, to: renameText)
                }
                showRename = false
            }
        )
        .frame(width: 420, height: 200)
    }

    private var newSheet: some View {
        Form {
            TextField("名称", text: $newName).font(.system(size: 12))
        }
        .formStyle(.grouped)
        .sheetChrome(
            confirmTitle: "创建",
            onCancel: { showNew = false },
            onConfirm: {
                let name = newName.isEmpty ? "新配置" : newName
                if let e = store.createProfile(name: name) {
                    if store.switchTo(e.id) { model.applyProfileChange() }
                    showNew = false
                    activeSheet = .profileEditor(e.id)
                } else {
                    showNew = false
                }
            }
        )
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
        .sheetChrome(
            confirmTitle: "创建",
            onCancel: { showSubscribe = false },
            onConfirm: {
                let name = newName.isEmpty ? "订阅配置" : newName
                let url = newURL
                if let e = store.createProfile(name: name, mode: .subscription, url: url) {
                    store.switchTo(e.id)
                    model.applyProfileChange()
                    showSubscribe = false
                    store.fetchSubscription(id: e.id) { ok in
                        DispatchQueue.main.async {
                            model.applyProfileChange()
                            guard ok,
                                  let fetched = store.exportText(e.id),
                                  let raw = store.lastFetchedRaw(for: e.id) else {
                                activeSheet = .profileEditor(e.id)
                                return
                            }
                            importPreview = ImportPreview(
                                name: e.name,
                                original: raw,
                                result: ProfileImporter.convert(fetched, subscribeURL: url),
                                isSubscription: true
                            )
                        }
                    }
                } else {
                    showSubscribe = false
                }
            }
        )
        .frame(width: 480, height: 260)
    }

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
            result: ProfileImporter.convert(raw)
        )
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

// MARK: - 设置二级 Sheet 页面

private struct SettingsRequestLimitSheet: View {
    @Binding var requestLimit: Int
    let onDismiss: () -> Void

    var body: some View {
        Form {
            Section {
                HStack(spacing: 12) {
                    Text("最近请求保留条数")
                        .font(.system(size: 12))
                    Spacer()
                    Text("\(requestLimit)")
                        .font(.system(size: 12))
                        .monospacedDigit()
                        .foregroundStyle(.secondary)
                    Stepper("", value: $requestLimit, in: RequestsLimit.range, step: 50)
                        .labelsHidden()
                }
            } footer: {
                Text("调整最近请求列表在内存中保留的最大条数，修改后立即热应用。")
                    .font(.system(size: 10))
                    .foregroundStyle(.secondary)
            }
        }
        .formStyle(.grouped)
        .sheetChrome(onCancel: onDismiss, cancelTitle: "关闭")
    }
}

private struct SettingsLogLevelSheet: View {
    @Binding var logLevel: String
    let onDismiss: () -> Void

    private let options: [(tag: String, title: String, subtitle: String)] = [
        ("", "默认（跟随配置）", "使用当前配置中的 loglevel 设置"),
        ("verbose", "详细调试", "输出完整请求与调试日志"),
        ("info", "常规信息", "输出常规连接与策略日志"),
        ("notify", "重要通知", "仅输出关键状态变化"),
        ("warning", "警告与错误", "仅输出异常警告与错误"),
        ("error", "仅错误", "仅输出严重错误信息")
    ]

    var body: some View {
        Form {
            Section {
                ForEach(options, id: \.tag) { opt in
                    Button {
                        logLevel = opt.tag
                    } label: {
                        HStack(spacing: 10) {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(opt.title)
                                    .font(.system(size: 12))
                                    .foregroundStyle(.primary)
                                Text(opt.subtitle)
                                    .font(.system(size: 10))
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            if logLevel == opt.tag {
                                Image(systemName: "checkmark")
                                    .font(.system(size: 12, weight: .semibold))
                                    .foregroundStyle(Color.accentColor)
                            }
                        }
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                }
            } footer: {
                Text("应用级偏好设置，不随配置切换变化，修改后立即生效。")
                    .font(.system(size: 10))
                    .foregroundStyle(.secondary)
            }
        }
        .formStyle(.grouped)
        .sheetChrome(onCancel: onDismiss, cancelTitle: "关闭")
    }
}


/// MITM 实时持久化入口：任意开关或二级页增删改均立即落盘并热下发给 NE，无需手动保存。
@MainActor
private enum MITMLiveStore {
    static func save(
        enabled: Bool = MITMSettings.isEnabled,
        hostnameEntries: [MITMSettings.HostnameEntry] = MITMSettings.hostnameEntries,
        capture: Bool = MITMSettings.isCaptureEnabled,
        rewriteEntries: [MITMSettings.RewriteEntry] = MITMSettings.rewriteEntries,
        upstreamCAPath: String = MITMSettings.upstreamCAPath,
        scriptRequest: String = MITMSettings.scriptRequestText,
        scriptResponse: String = MITMSettings.scriptResponseText,
        skipServerCertVerify: Bool = MITMSettings.skipServerCertVerify,
        h2: Bool = MITMSettings.isH2Enabled,
        autoQUICBlock: Bool = MITMSettings.isAutoQUICBlockEnabled,
        serverCertificates: [MITMSettings.ServerCertificate] = MITMSettings.serverCertificates,
        maskSensitiveHeaders: Bool = MITMSettings.maskSensitiveHeaders
    ) {
        let activeHostText = hostnameEntries
            .filter(\.enabled)
            .map(\.pattern)
            .joined(separator: "\n")
        let encodedRewrites = MITMSettings.encodeRewrites(rewriteEntries)
        MITMSettings.save(
            enabled: enabled,
            hostnameText: activeHostText,
            capture: capture,
            rewriteText: encodedRewrites,
            upstreamCAPath: upstreamCAPath,
            scriptRequest: scriptRequest,
            scriptResponse: scriptResponse,
            skipServerCertVerify: skipServerCertVerify,
            h2: h2,
            autoQUICBlock: autoQUICBlock,
            serverCertificates: serverCertificates,
            maskSensitiveHeaders: maskSensitiveHeaders,
            hostnameEntries: hostnameEntries
        )
        MergedTunnel.shared.refreshMITMConfig()
    }
}

/// HTTPS 解密（MITM）页面（与代理页一致的卡片样式；二级页面以 Sheet 呈现，所有修改实时生效）。
struct MITMSettingsPage: View {
    private enum MITMSheet: Identifiable {
        case caCert
        case scope
        case serverCerts
        case rewrite(MITMSettings.RewriteCategory)
        case scripts
        case breakpoints

        var id: String {
            switch self {
            case .caCert: return "caCert"
            case .scope: return "scope"
            case .serverCerts: return "serverCerts"
            case .rewrite(let cat): return "rewrite-\(cat.rawValue)"
            case .scripts: return "scripts"
            case .breakpoints: return "breakpoints"
            }
        }
    }

    @ObservedObject var nav: Navigation
    var isStandaloneTab: Bool = false

    @State private var caStatus: MITMCA.Status = .notGenerated
    @State private var caStatusGeneration = 0
    @State private var caBusy = false
    @State private var caError: String?
    @State private var caNotice: String?
    @State private var mitmEnabled = MITMSettings.isEnabled
    @State private var mitmSkipServerCertVerify = MITMSettings.skipServerCertVerify
    @State private var mitmH2 = MITMSettings.isH2Enabled
    @State private var mitmAutoQUICBlock = MITMSettings.isAutoQUICBlockEnabled
    @State private var mitmCapture = MITMSettings.isCaptureEnabled
    @State private var mitmMaskSensitiveHeaders = MITMSettings.maskSensitiveHeaders
    @State private var mitmHostEntries = MITMSettings.hostnameEntries
    @State private var mitmUpstreamCA = MITMSettings.upstreamCAPath
    @State private var mitmServerCerts = MITMSettings.serverCertificates
    @State private var rewriteEntries = MITMSettings.rewriteEntries
    @State private var breakpointEntries = MITMSettings.breakpointEntries
    @State private var mitmScriptRequest = MITMSettings.scriptRequestText
    @State private var mitmScriptResponse = MITMSettings.scriptResponseText
    @State private var showP12Export = false
    @State private var p12Password = ""
    @State private var p12Busy = false
    @State private var showRegenerateConfirm = false
    @State private var foldedSections: Set<String> = []
    @State private var activeSheet: MITMSheet?

    private let minimumCardWidth: CGFloat = 210

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 24) {
                certAndScopeSection
                optionsSection
                rewriteAndScriptSection
            }
            .padding(.vertical, 16)
            .padding(.horizontal, AppPageLayout.horizontalPadding)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .scrollClipDisabled()
        .navigationTitle(isStandaloneTab ? "解密" : "HTTPS 解密（MITM）")
        .navigationBarBackButtonHidden(!isStandaloneTab)
        .toolbar {
            if !isStandaloneTab {
                ToolbarItem(placement: .navigation) {
                    Button {
                        nav.back()
                    } label: {
                        Image(systemName: "chevron.backward")
                    }
                    .help("返回")
                }
            }
        }
        .onAppear { reloadState() }
        .sheet(item: $activeSheet, onDismiss: { reloadState() }) { sheet in
            switch sheet {
            case .caCert:
                caCertificateSheet
            case .scope:
                MITMScopePage(nav: nav, isSheet: true)
                    .sheetChrome(onCancel: { activeSheet = nil }, cancelTitle: "关闭")
                    .frame(width: 560, height: 480)
            case .serverCerts:
                MITMServerCertsPage(nav: nav, isSheet: true)
                    .sheetChrome(onCancel: { activeSheet = nil }, cancelTitle: "关闭")
                    .frame(width: 560, height: 440)
            case .rewrite(let category):
                MITMRewriteCategoryPage(category: category, nav: nav, isSheet: true)
                    .sheetChrome(onCancel: { activeSheet = nil }, cancelTitle: "关闭")
                    .frame(width: 580, height: 460)
            case .scripts:
                MITMScriptsPage(nav: nav, isSheet: true)
                    .sheetChrome(onCancel: { activeSheet = nil }, cancelTitle: "关闭")
                    .frame(width: 600, height: 500)
            case .breakpoints:
                MITMBreakpointsPage(nav: nav, isSheet: true)
                    .sheetChrome(onCancel: { activeSheet = nil }, cancelTitle: "关闭")
                    .frame(width: 620, height: 480)
            }
        }
        .sheet(isPresented: $showP12Export) { p12ExportSheet }
        .alert("重新生成 CA 证书？", isPresented: $showRegenerateConfirm) {
            Button("取消", role: .cancel) {}
            Button("重新生成", role: .destructive) { generateNewCA() }
        } message: {
            Text("重新生成将覆盖现有根证书和私钥，此前在本机或其他设备上信任的旧证书将失效，需要重新安装并信任。")
        }
    }

    // MARK: - 卡片区块

    private func tileSection<Content: View>(
        title: String,
        count: Int?,
        key: String,
        @ViewBuilder content: @escaping () -> Content
    ) -> some View {
        let folded = foldedSections.contains(key)
        return VStack(alignment: .leading, spacing: 12) {
            TileSectionHeader(title: title, count: count) {
                TileFoldButton(folded: folded) {
                    withAnimation(.easeInOut(duration: 0.2)) {
                        if folded { foldedSections.remove(key) } else { foldedSections.insert(key) }
                    }
                }
            }
            TileFlow(minimumCardWidth: minimumCardWidth, folded: folded) {
                content()
            }
        }
    }

    private var certAndScopeSection: some View {
        tileSection(title: "证书与范围", count: 3, key: "cert-scope") {
            MetricTileCard(
                icon: caStatus.isTrusted ? "checkmark.seal.fill" : "exclamationmark.shield",
                gradient: MetricTileGradient.green,
                title: "MITM 根证书",
                topTrailing: {
                    MetricTileUnitText(text: caStatus.title)
                },
                bottomLeading: {
                    MetricTileCaptionText(text: "HTTPS 解密根证书与导出")
                },
                bottomTrailing: {
                    TileDisclosureArrow()
                }
            )
            .contentShape(RoundedRectangle(cornerRadius: AppCornerRadius.tile, style: .continuous))
            .onTapGesture { activeSheet = .caCert }
            .contextMenu {
                Button("管理 CA 证书…") { activeSheet = .caCert }
                if caStatus.isTrusted {
                    Button("移除信任") { removeTrust() }
                        .disabled(caBusy)
                } else {
                    Button("安装证书") { installCertificate() }
                        .disabled(caBusy || caStatus == .notGenerated)
                }
                Divider()
                Button("导出 .crt…") { exportCRT() }
                    .disabled(caStatus == .notGenerated)
                Button("导出 .p12…") {
                    p12Password = ""
                    showP12Export = true
                }
                .disabled(caStatus == .notGenerated || p12Busy)
                Divider()
                Button("重新生成 CA 证书…", role: .destructive) {
                    if caStatus == .notGenerated {
                        generateNewCA()
                    } else {
                        showRegenerateConfirm = true
                    }
                }
                .disabled(caBusy || p12Busy)
            }

            MetricTileCard(
                icon: "scope",
                gradient: MetricTileGradient.green,
                title: "解密范围",
                topTrailing: {
                    MetricTileUnitText(text: countSummary(enabled: mitmHostEntries.filter(\.enabled).count,
                                                          total: mitmHostEntries.count,
                                                          unit: "项"))
                },
                bottomLeading: {
                    MetricTileCaptionText(text: upstreamCASubtitle)
                },
                bottomTrailing: {
                    TileDisclosureArrow()
                }
            )
            .contentShape(RoundedRectangle(cornerRadius: AppCornerRadius.tile, style: .continuous))
            .onTapGesture { activeSheet = .scope }

            MetricTileCard(
                icon: "rosette",
                gradient: MetricTileGradient.green,
                title: "服务器证书",
                topTrailing: {
                    MetricTileUnitText(text: mitmServerCerts.isEmpty ? "未配置" : "\(mitmServerCerts.count) 项")
                },
                bottomLeading: {
                    MetricTileCaptionText(text: "自定义主机证书与私钥")
                },
                bottomTrailing: {
                    TileDisclosureArrow()
                }
            )
            .contentShape(RoundedRectangle(cornerRadius: AppCornerRadius.tile, style: .continuous))
            .onTapGesture { activeSheet = .serverCerts }
        }
    }

    private var optionsSection: some View {
        tileSection(title: "选项", count: 6, key: "options") {
            mitmToggleCard(
                icon: "lock.shield",
                title: "启用 HTTPS 解密",
                subtitle: "解密名单内 HTTPS 流量",
                helpText: "开启后对解密范围命中的 HTTPS 连接执行中间人解密。",
                isOn: Binding(
                    get: { mitmEnabled },
                    set: { newValue in
                        mitmEnabled = newValue
                        MITMLiveStore.save(enabled: newValue)
                        refreshCAStatusAsync()
                    }
                )
            )
            mitmToggleCard(
                icon: "bolt.horizontal",
                title: "HTTP/2 解密",
                subtitle: "高并发下优化 HTTPS 性能",
                helpText: "使用 HTTP/2 协议进行 HTTPS 解密，可在高并发下优化性能。",
                isOn: Binding(
                    get: { mitmH2 },
                    set: { newValue in
                        mitmH2 = newValue
                        MITMLiveStore.save(h2: newValue)
                    }
                )
            )
            mitmToggleCard(
                icon: "network.slash",
                title: "自动屏蔽 QUIC",
                subtitle: "回退至 HTTP/2 或 HTTP/1.1",
                helpText: "当 QUIC 连接（即 HTTP/3）命中解密名单时，自动阻止该连接，使其回退至 HTTP/2 或 HTTP/1.1 以便解密。",
                isOn: Binding(
                    get: { mitmAutoQUICBlock },
                    set: { newValue in
                        mitmAutoQUICBlock = newValue
                        MITMLiveStore.save(autoQUICBlock: newValue)
                    }
                )
            )
            mitmToggleCard(
                icon: "square.stack.3d.down.right",
                title: "落盘保存抓包",
                subtitle: "保存请求与响应内容到本地",
                helpText: "落盘保存解密后的 HTTP 请求与响应内容，便于回看与导出。",
                isOn: Binding(
                    get: { mitmCapture },
                    set: { newValue in
                        mitmCapture = newValue
                        MITMLiveStore.save(capture: newValue)
                    }
                )
            )
            mitmToggleCard(
                icon: "eye.slash",
                title: "抓包头脱敏",
                subtitle: "隐藏敏感凭证请求/响应头",
                helpText: "默认开启，同时作用于实时请求预览与落盘抓包；关闭后将保留原始明文请求/响应头。",
                isOn: Binding(
                    get: { mitmMaskSensitiveHeaders },
                    set: { newValue in
                        mitmMaskSensitiveHeaders = newValue
                        MITMLiveStore.save(maskSensitiveHeaders: newValue)
                    }
                )
            )
            mitmToggleCard(
                icon: "shield.slash",
                title: "跳过服务端验证",
                subtitle: "允许自签名或异常上游证书",
                helpText: "允许连接自签名或证书异常的上游站点，会降低安全性，仅建议调试时开启。",
                isOn: Binding(
                    get: { mitmSkipServerCertVerify },
                    set: { newValue in
                        mitmSkipServerCertVerify = newValue
                        MITMLiveStore.save(skipServerCertVerify: newValue)
                    }
                )
            )
        }
    }

    private var rewriteAndScriptSection: some View {
        tileSection(title: "重写、Mock 与脚本", count: MITMSettings.RewriteCategory.allCases.count + 1, key: "rewrite-scripts") {
            ForEach(MITMSettings.RewriteCategory.allCases) { category in
                let rules = rewriteEntries.filter { $0.category == category }
                MetricTileCard(
                    icon: categoryIcon(category),
                    gradient: MetricTileGradient.teal,
                    title: category.title,
                    topTrailing: {
                        MetricTileUnitText(text: countSummary(enabled: rules.filter(\.enabled).count,
                                                              total: rules.count,
                                                              unit: "条"))
                    },
                    bottomLeading: {
                        MetricTileCaptionText(text: categorySubtitle(category))
                    },
                    bottomTrailing: {
                        TileDisclosureArrow()
                    }
                )
                .contentShape(RoundedRectangle(cornerRadius: AppCornerRadius.tile, style: .continuous))
                .onTapGesture { activeSheet = .rewrite(category) }
            }

            MetricTileCard(
                icon: "octagon",
                gradient: MetricTileGradient.teal,
                title: "交互式断点",
                topTrailing: {
                    MetricTileUnitText(text: countSummary(enabled: breakpointEntries.filter(\.enabled).count,
                                                          total: breakpointEntries.count,
                                                          unit: "条"))
                },
                bottomLeading: {
                    MetricTileCaptionText(text: "命中后挂起请求/响应，可编辑放行或中止")
                },
                bottomTrailing: {
                    TileDisclosureArrow()
                }
            )
            .contentShape(RoundedRectangle(cornerRadius: AppCornerRadius.tile, style: .continuous))
            .onTapGesture { activeSheet = .breakpoints }

            MetricTileCard(
                icon: "chevron.left.forwardslash.chevron.right",
                gradient: MetricTileGradient.teal,
                title: "脚本（QuickJS）",
                topTrailing: {
                    MetricTileUnitText(text: scriptSummary)
                },
                bottomLeading: {
                    MetricTileCaptionText(text: "自定义请求与响应处理脚本")
                },
                bottomTrailing: {
                    TileDisclosureArrow()
                }
            )
            .contentShape(RoundedRectangle(cornerRadius: AppCornerRadius.tile, style: .continuous))
            .onTapGesture { activeSheet = .scripts }
        }
    }

    private func mitmToggleCard(
        icon: String,
        title: String,
        subtitle: String,
        helpText: String,
        isOn: Binding<Bool>
    ) -> some View {
        let active = isOn.wrappedValue
        return MetricTileCard(
            icon: icon,
            gradient: active ? MetricTileGradient.blue : MetricTileGradient.slate,
            title: title,
            topTrailing: {
                Toggle("", isOn: isOn)
                    .labelsHidden()
                    .toggleStyle(.switch)
                    .controlSize(.mini)
            },
            bottomLeading: {
                MetricTileCaptionText(text: subtitle)
            },
            bottomTrailing: {
                EmptyView()
            }
        )
        .opacity(active ? 1 : 0.72)
        .help(helpText)
    }

    private var caCertificateSheet: some View {
        Form {
            Section {
                HStack(spacing: 12) {
                    Image(systemName: caStatus.isTrusted
                            ? "checkmark.seal.fill" : "exclamationmark.shield")
                        .frame(width: 20)
                        .foregroundStyle(caStatus.isTrusted ? Color.green : Color.orange)
                    VStack(alignment: .leading, spacing: 2) {
                        Text("MITM 根证书")
                            .font(.system(size: 12))
                        Text(caStatus.title)
                            .font(.system(size: 10))
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    if caStatus.isTrusted {
                        Button("移除信任") { removeTrust() }
                            .disabled(caBusy)
                    } else {
                        Button("安装证书") { installCertificate() }
                            .disabled(caBusy || caStatus == .notGenerated)
                    }
                }
                if let caNotice {
                    Text(caNotice)
                        .font(.system(size: 10))
                        .foregroundStyle(.secondary)
                }
                if let caError {
                    Text(caError)
                        .font(.system(size: 10))
                        .foregroundStyle(.red)
                }
            } footer: {
                VStack(alignment: .leading, spacing: 10) {
                    Text(caStatus.isTrusted
                         ? "CA 证书已安装且已被信任，不需要再次进行安装。"
                         : "只有安装并信任根证书后，解密名单中的 HTTPS 流量才能被解密（用于抓包、URL 改写与 USER-AGENT 规则）。开启 HTTPS 解密并连接隧道后会自动生成根证书。")
                        .font(.system(size: 10))
                        .foregroundStyle(.secondary)
                    HStack(spacing: 8) {
                        Spacer()
                        Button(caBusy ? "正在生成…" : (caStatus == .notGenerated ? "生成新的 CA 证书" : "重新生成 CA 证书…")) {
                            if caStatus == .notGenerated {
                                generateNewCA()
                            } else {
                                showRegenerateConfirm = true
                            }
                        }
                        .controlSize(.small)
                        .disabled(caBusy || p12Busy)
                        Button("导出 .crt") { exportCRT() }
                            .controlSize(.small)
                            .disabled(caStatus == .notGenerated)
                        Button(p12Busy ? "正在导出 .p12…" : "导出 .p12") {
                            p12Password = ""
                            showP12Export = true
                        }
                        .controlSize(.small)
                        .disabled(caStatus == .notGenerated || p12Busy)
                    }
                }
            }
        }
        .formStyle(.grouped)
        .sheetChrome(onCancel: { activeSheet = nil }, cancelTitle: "关闭")
        .frame(width: 500, height: 240)
        .sheet(isPresented: $showP12Export) { p12ExportSheet }
        .alert("重新生成 CA 证书？", isPresented: $showRegenerateConfirm) {
            Button("取消", role: .cancel) {}
            Button("重新生成", role: .destructive) { generateNewCA() }
        } message: {
            Text("重新生成将覆盖现有根证书和私钥，此前在本机或其他设备上信任的旧证书将失效，需要重新安装并信任。")
        }
    }

    private var upstreamCASubtitle: String {
        let trimmed = mitmUpstreamCA.trimmingCharacters(in: .whitespacesAndNewlines)
        if let refName = KeystoreReference.parseName(trimmed) {
            return "上游根：\(refName)"
        }
        if !trimmed.isEmpty {
            return "已配置上游信任根"
        }
        return "主机名单与上游信任根"
    }

    private func categoryGradient(_ category: MITMSettings.RewriteCategory) -> LinearGradient {
        switch category {
        case .url: return MetricTileGradient.blue
        case .header: return MetricTileGradient.teal
        case .body: return MetricTileGradient.blue
        case .mock: return MetricTileGradient.orange
        }
    }

    private func categorySubtitle(_ category: MITMSettings.RewriteCategory) -> String {
        switch category {
        case .url: return "正则匹配并重定向 URL"
        case .header: return "修改或删除请求/响应头"
        case .body: return "替换请求体或响应体内容"
        case .mock: return "直接返回本地模拟响应"
        }
    }

    private func countSummary(enabled: Int, total: Int, unit: String) -> String {
        guard total > 0 else { return "未配置" }
        if enabled == total { return "\(total) \(unit)" }
        return "已启用 \(enabled) / \(total) \(unit)"
    }

    private var scriptSummary: String {
        let hasReq = !mitmScriptRequest.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        let hasResp = !mitmScriptResponse.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        switch (hasReq, hasResp) {
        case (true, true): return "请求与响应"
        case (true, false): return "请求脚本"
        case (false, true): return "响应脚本"
        case (false, false): return "未配置"
        }
    }

    private func categoryIcon(_ category: MITMSettings.RewriteCategory) -> String {
        switch category {
        case .url: return "arrow.triangle.swap"
        case .header: return "rectangle.topthird.inset.filled"
        case .body: return "rectangle.bottomhalf.inset.filled"
        case .mock: return "sparkles.rectangle.stack"
        }
    }

    private func refreshCAStatusAsync() {
        caStatusGeneration += 1
        let gen = caStatusGeneration
        DispatchQueue.global(qos: .userInitiated).async {
            let latest = MITMCA.status()
            DispatchQueue.main.async {
                guard gen == caStatusGeneration else { return }
                caStatus = latest
            }
        }
    }

    private func reloadState() {
        refreshCAStatusAsync()
        mitmEnabled = MITMSettings.isEnabled
        mitmSkipServerCertVerify = MITMSettings.skipServerCertVerify
        mitmH2 = MITMSettings.isH2Enabled
        mitmAutoQUICBlock = MITMSettings.isAutoQUICBlockEnabled
        mitmServerCerts = MITMSettings.serverCertificates
        mitmHostEntries = MITMSettings.hostnameEntries
        mitmUpstreamCA = MITMSettings.upstreamCAPath
        mitmCapture = MITMSettings.isCaptureEnabled
        mitmMaskSensitiveHeaders = MITMSettings.maskSensitiveHeaders
        rewriteEntries = MITMSettings.rewriteEntries
        breakpointEntries = MITMSettings.breakpointEntries
        mitmScriptRequest = MITMSettings.scriptRequestText
        mitmScriptResponse = MITMSettings.scriptResponseText
    }

    private func exportCRT() {
        caError = nil
        caNotice = nil
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "Flame-MITM-CA.crt"
        panel.allowedContentTypes = []
        panel.canCreateDirectories = true
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            try MITMCA.exportCRT(to: url)
            caNotice = "已导出 .crt：\(url.lastPathComponent)"
        } catch {
            caError = "导出 .crt 失败：\(error.localizedDescription)"
        }
    }

    private func runExportP12() {
        let password = p12Password
        showP12Export = false
        caError = nil
        caNotice = nil
        // 等密码输入 sheet 收起后再打开保存面板，避免同步 runModal 与关闭中的 sheet 争抢焦点层级。
        DispatchQueue.main.async {
            let panel = NSSavePanel()
            panel.nameFieldStringValue = "Flame-MITM-CA.p12"
            panel.allowedContentTypes = []
            panel.canCreateDirectories = true
            panel.begin { response in
                guard response == .OK, let url = panel.url else { return }
                p12Busy = true
                MergedTunnel.exportMITMPKCS12(password: password) { result in
                    p12Busy = false
                    switch result {
                    case .success(let data):
                        do {
                            try data.write(to: url, options: .atomic)
                            caNotice = "已导出 .p12：\(url.lastPathComponent)"
                        } catch {
                            caError = "写入 .p12 失败：\(error.localizedDescription)"
                        }
                    case .failure(let error):
                        caError = "导出 .p12 失败：\(error.localizedDescription)"
                    }
                }
            }
        }
    }

    private var p12ExportSheet: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("导出 .p12 证书")
                .font(.headline)
            Text("请输入 .p12 导出密码（可留空），随后选择保存路径。需要隧道处于连接状态以读取 CA 私钥。")
                .font(.caption)
                .foregroundStyle(.secondary)
            SecureField("导出密码（可选）", text: $p12Password)
                .textFieldStyle(.roundedBorder)
            HStack {
                Spacer()
                Button("取消") { showP12Export = false }
                Button("下一步…") { runExportP12() }
                    .keyboardShortcut(.defaultAction)
            }
        }
        .padding(18)
        .frame(width: 360)
    }

    /// 请求 NE 生成（或覆盖重新生成）MITM 根证书。
    private func generateNewCA() {
        caBusy = true
        caError = nil
        caNotice = nil
        MergedTunnel.generateMITMCA { result in
            caBusy = false
            refreshCAStatusAsync()
            switch result {
            case .success:
                caNotice = "已生成新的 CA 证书，请点击「安装证书」以在本机信任。"
            case .failure(let error):
                caError = error.localizedDescription
            }
        }
    }

    /// 安装/移除根证书都在后台跑：`security` 会弹系统确认，阻塞主线程会卡住界面。
    private func installCertificate() {
        caBusy = true
        caError = nil
        DispatchQueue.global(qos: .userInitiated).async {
            var failure: String?
            var canceled = false
            do {
                try MITMCA.install()
            } catch MITMCAError.userCanceled {
                canceled = true
            } catch {
                failure = error.localizedDescription
            }
            let latest = MITMCA.status()
            DispatchQueue.main.async {
                caError = failure
                caBusy = false
                caStatus = latest
                // 信任状态变了要立刻下发：`ca-trusted` 随 mitmPayload 写进 ne-config.json，
                // 不刷新则 NE 继续按旧信任状态解密（或拒绝解密）。
                if !canceled && failure == nil {
                    MergedTunnel.shared.refreshMITMConfig()
                }
            }
        }
    }

    private func removeTrust() {
        caBusy = true
        caError = nil
        DispatchQueue.global(qos: .userInitiated).async {
            var failure: String?
            var canceled = false
            do {
                try MITMCA.removeTrust()
            } catch MITMCAError.userCanceled {
                canceled = true
            } catch {
                failure = error.localizedDescription
            }
            let latest = MITMCA.status()
            DispatchQueue.main.async {
                caError = failure
                caBusy = false
                caStatus = latest
                if !canceled && failure == nil {
                    MergedTunnel.shared.refreshMITMConfig()
                }
            }
        }
    }
}

// MARK: - MITM 二级配置页

private extension View {
    @ViewBuilder
    func `if`<Content: View>(_ condition: Bool, transform: (Self) -> Content) -> some View {
        if condition {
            transform(self)
        } else {
            self
        }
    }
}

struct MITMSubpageView: View {
    let subpage: MITMSubpage
    @ObservedObject var nav: Navigation

    var body: some View {
        switch subpage {
        case .scope:
            MITMScopePage(nav: nav)
        case .serverCerts:
            MITMServerCertsPage(nav: nav)
        case .rewrite(let category):
            MITMRewriteCategoryPage(category: category, nav: nav)
        case .scripts:
            MITMScriptsPage(nav: nav)
        }
    }
}

/// 复用的密钥库选择菜单（MITM 上游信任根 / 自定义服务器证书共用）。
private struct MITMKeystorePickerMenu: View {
    let title: String
    let currentValue: String
    let preferredKind: KeystoreKind
    let defaultName: String
    let onSelectReference: (String) -> Void
    let onCreateNew: (KeystoreEditorDraft) -> Void
    var onClear: (() -> Void)? = nil

    @ObservedObject private var keystore = KeystoreStore.shared

    var body: some View {
        let all = keystore.allItems
        let preferred = all.filter { $0.kind == preferredKind }
        let others = all.filter { $0.kind != preferredKind }
        let currentRef = KeystoreReference.parseName(currentValue)

        Menu {
            if !preferred.isEmpty {
                ForEach(preferred) { item in
                    Button {
                        onSelectReference(KeystoreReference.make(item.name))
                    } label: {
                        if let currentRef, currentRef.caseInsensitiveCompare(item.name) == .orderedSame {
                            Label("\(item.name)（\(item.storage.title)）", systemImage: "checkmark")
                        } else {
                            Text("\(item.name)（\(item.storage.title)）")
                        }
                    }
                }
            }
            if !others.isEmpty {
                Menu("其他类型条目") {
                    ForEach(others) { item in
                        Button {
                            onSelectReference(KeystoreReference.make(item.name))
                        } label: {
                            Text("\(item.name) · \(item.kind.title)")
                        }
                    }
                }
            }
            if preferred.isEmpty && others.isEmpty {
                Text("密钥库暂无条目")
            }
            Divider()
            Button {
                let draft = KeystoreEditorDraft(
                    existing: nil,
                    initial: KeystoreItem(
                        name: defaultName,
                        kind: preferredKind,
                        storage: .keystore,
                        value: KeystoreReference.isReference(currentValue) ? "" : currentValue
                    )
                )
                onCreateNew(draft)
            } label: {
                Label("新建并保存到密钥库…", systemImage: "plus.circle")
            }
            if let onClear, !currentValue.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                Divider()
                Button(role: .destructive) {
                    onClear()
                } label: {
                    Label("清除引用", systemImage: "xmark.circle")
                }
            }
        } label: {
            Label(title, systemImage: "key.fill")
                .font(.system(size: 11))
        }
        .menuStyle(.borderlessButton)
        .fixedSize()
    }
}

/// 展示已绑定的 `keystore:<name>` 标签，并标示条目是否存在于密钥库中。
private struct MITMKeystoreRefBadge: View {
    let reference: String
    @ObservedObject private var keystore = KeystoreStore.shared

    var body: some View {
        let name = KeystoreReference.parseName(reference) ?? reference
        let exists = keystore.resolveValue(reference) != nil
        HStack(spacing: 4) {
            Image(systemName: exists ? "key.fill" : "exclamationmark.triangle.fill")
                .font(.system(size: 10))
            Text(name)
                .font(.system(size: 11, design: .monospaced))
                .lineLimit(1)
            if !exists {
                Text("未找到")
                    .font(.system(size: 9, weight: .medium))
            }
        }
        .padding(.horizontal, 7)
        .padding(.vertical, 3)
        .background((exists ? Color.accentColor : Color.red).opacity(0.12))
        .foregroundStyle(exists ? Color.accentColor : Color.red)
        .clipShape(Capsule())
    }
}

/// 二级页：解密范围（主机名单 + 上游信任根），所有修改实时生效。
private struct MITMScopePage: View {
    @ObservedObject var nav: Navigation
    var isSheet: Bool = false
    @Environment(\.dismiss) private var dismiss
    @ObservedObject private var keystore = KeystoreStore.shared

    @State private var hostEntries = MITMSettings.hostnameEntries
    @State private var upstreamCAPath = MITMSettings.upstreamCAPath
    @State private var showHostEditor = false
    @State private var editingHostID: String?
    @State private var hostDraft = ""
    @State private var hostDraftError: String?
    @State private var keystoreEditorDraft: KeystoreEditorDraft?
    @State private var upstreamCAError: String?

    var body: some View {
        Form {
            Section {
                if hostEntries.isEmpty {
                    Text(isSheet ? "暂无解密主机，点击右下角「添加」按钮新增。" : "暂无解密主机，点击右上角「+」添加。")
                        .font(.system(size: 11))
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(hostEntries) { entry in
                        HStack(spacing: 8) {
                            Toggle("", isOn: Binding(
                                get: { entry.enabled },
                                set: { newValue in
                                    if let idx = hostEntries.firstIndex(where: { $0.id == entry.id }) {
                                        hostEntries[idx].enabled = newValue
                                        MITMLiveStore.save(hostnameEntries: hostEntries)
                                    }
                                }
                            ))
                            .toggleStyle(.switch)
                            .controlSize(.mini)
                            .labelsHidden()
                            .help(entry.enabled ? "禁用此解密主机" : "启用此解密主机")

                            Button {
                                editingHostID = entry.id
                                hostDraft = entry.pattern
                                hostDraftError = nil
                                showHostEditor = true
                            } label: {
                                HStack(spacing: 6) {
                                    Text(entry.pattern)
                                        .font(.system(size: 12, design: .monospaced))
                                        .foregroundStyle(entry.enabled ? .primary : .secondary)
                                        .strikethrough(!entry.enabled)
                                        .lineLimit(1)
                                    if entry.pattern.hasPrefix("-") {
                                        Text("排除")
                                            .font(.system(size: 9, weight: .medium))
                                            .padding(.horizontal, 5)
                                            .padding(.vertical, 1)
                                            .background(Color.orange.opacity(0.15))
                                            .foregroundStyle(.orange)
                                            .clipShape(RoundedRectangle(cornerRadius: 3))
                                    }
                                    if !entry.enabled {
                                        Text("已禁用")
                                            .font(.system(size: 9))
                                            .padding(.horizontal, 5)
                                            .padding(.vertical, 1)
                                            .background(Color.secondary.opacity(0.12))
                                            .foregroundStyle(.secondary)
                                            .clipShape(RoundedRectangle(cornerRadius: 3))
                                    }
                                    Spacer()
                                }
                                .contentShape(Rectangle())
                            }
                            .buttonStyle(.plain)

                            Button {
                                hostEntries.removeAll { $0.id == entry.id }
                                MITMLiveStore.save(hostnameEntries: hostEntries)
                            } label: {
                                Image(systemName: "minus.circle.fill")
                                    .foregroundStyle(.red)
                                    .font(.system(size: 13))
                            }
                            .buttonStyle(.borderless)
                            .help("删除")
                        }
                        .contextMenu {
                            Button("编辑", systemImage: "pencil") {
                                editingHostID = entry.id
                                hostDraft = entry.pattern
                                hostDraftError = nil
                                showHostEditor = true
                            }
                            Button(entry.enabled ? "禁用" : "启用",
                                   systemImage: entry.enabled ? "pause.circle" : "play.circle") {
                                if let idx = hostEntries.firstIndex(where: { $0.id == entry.id }) {
                                    hostEntries[idx].enabled.toggle()
                                    MITMLiveStore.save(hostnameEntries: hostEntries)
                                }
                            }
                            Divider()
                            Button("删除", systemImage: "trash", role: .destructive) {
                                hostEntries.removeAll { $0.id == entry.id }
                                MITMLiveStore.save(hostnameEntries: hostEntries)
                            }
                        }
                    }
                }
            } header: {
                Text("解密主机")
            } footer: {
                HStack(alignment: .top, spacing: 12) {
                    Text("支持域名、* 通配符、- 前缀排除与 :端口 后缀；关闭开关可临时禁用。只解密名单命中的站点，修改后实时生效。")
                        .font(.system(size: 10))
                        .foregroundStyle(.secondary)
                        .frame(maxWidth: .infinity, alignment: .leading)
                    if isSheet {
                        Button {
                            editingHostID = nil
                            hostDraft = ""
                            hostDraftError = nil
                            showHostEditor = true
                        } label: {
                            Label("添加主机", systemImage: "plus")
                        }
                        .controlSize(.small)
                    }
                }
            }

            Section {
                VStack(alignment: .leading, spacing: 8) {
                    HStack(spacing: 8) {
                        let trimmed = upstreamCAPath.trimmingCharacters(in: .whitespacesAndNewlines)
                        if trimmed.isEmpty {
                            Text("未设置（使用系统默认根证书）")
                                .font(.system(size: 12))
                                .foregroundStyle(.secondary)
                        } else if KeystoreReference.isReference(trimmed) {
                            MITMKeystoreRefBadge(reference: trimmed)
                        } else if trimmed.contains("BEGIN CERTIFICATE") {
                            Label("已内联 PEM 证书", systemImage: "doc.text")
                                .font(.system(size: 11))
                                .foregroundStyle(.secondary)
                        } else {
                            Label("本地路径：\(trimmed)", systemImage: "folder")
                                .font(.system(size: 11, design: .monospaced))
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                                .truncationMode(.middle)
                        }

                        Spacer()

                        MITMKeystorePickerMenu(
                            title: trimmed.isEmpty ? "从密钥库选择" : "更换",
                            currentValue: trimmed,
                            preferredKind: .certificate,
                            defaultName: "upstream-root-ca",
                            onSelectReference: { ref in
                                upstreamCAError = nil
                                upstreamCAPath = ref
                                MITMLiveStore.save(upstreamCAPath: ref)
                            },
                            onCreateNew: { draft in
                                upstreamCAError = nil
                                keystoreEditorDraft = draft
                            },
                            onClear: {
                                upstreamCAError = nil
                                upstreamCAPath = ""
                                MITMLiveStore.save(upstreamCAPath: "")
                            }
                        )

                        Button("导入文件…") {
                            importUpstreamCAFileToKeystore()
                        }
                        .controlSize(.small)
                    }

                    if let upstreamCAError {
                        Text(upstreamCAError)
                            .font(.system(size: 10))
                            .foregroundStyle(.red)
                    }
                }
            } header: {
                Text("上游信任根")
            } footer: {
                Text("上游使用自签或内网证书时，从密钥库选择额外信任的根证书（CA），无需开启「跳过服务端证书验证」。")
                    .font(.system(size: 10))
                    .foregroundStyle(.secondary)
            }
        }
        .formStyle(.grouped)
        .if(!isSheet) { view in
            view
                .navigationTitle("解密范围")
                .navigationBarBackButtonHidden(true)
                .toolbar {
                    ToolbarItem(placement: .navigation) {
                        Button { nav.back() } label: {
                            Image(systemName: "chevron.backward")
                        }
                        .help("返回")
                    }
                    ToolbarItem(placement: .primaryAction) {
                        Button {
                            editingHostID = nil
                            hostDraft = ""
                            hostDraftError = nil
                            showHostEditor = true
                        } label: {
                            Image(systemName: "plus")
                        }
                        .help("添加解密主机")
                    }
                }
        }
        .onAppear {
            hostEntries = MITMSettings.hostnameEntries
            upstreamCAPath = MITMSettings.upstreamCAPath
        }
        .sheet(isPresented: $showHostEditor) {
            VStack(alignment: .leading, spacing: 12) {
                Text(editingHostID == nil ? "添加解密主机" : "编辑解密主机")
                    .font(.headline)
                Text("支持域名、* 通配符、- 前缀排除与 :端口 后缀；新增时可用逗号或换行一次添加多条。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                TextField("例如 *.example.com 或 -*.apple.com", text: $hostDraft)
                    .textFieldStyle(.roundedBorder)
                    .font(.system(size: 12, design: .monospaced))
                    .onSubmit { saveHostDraft() }
                if let hostDraftError {
                    Text(hostDraftError)
                        .font(.system(size: 10))
                        .foregroundStyle(.red)
                }
                HStack {
                    Spacer()
                    Button("取消") { showHostEditor = false }
                    Button(editingHostID == nil ? "添加" : "保存") { saveHostDraft() }
                        .keyboardShortcut(.defaultAction)
                }
            }
            .padding(18)
            .frame(width: 400)
        }
        .sheet(item: $keystoreEditorDraft) { draft in
            KeystoreEditorSheet(draft: draft) { saved in
                let ref = KeystoreReference.make(saved.name)
                upstreamCAError = nil
                upstreamCAPath = ref
                MITMLiveStore.save(upstreamCAPath: ref)
            }
        }
    }

    private func importUpstreamCAFileToKeystore() {
        let panel = NSOpenPanel()
        panel.title = "选择上游根证书（.pem / .crt / .cer）"
        panel.allowsMultipleSelection = false
        panel.canChooseDirectories = false
        guard panel.runModal() == .OK, let url = panel.url else { return }
        guard let text = try? String(contentsOf: url, encoding: .utf8)
            .trimmingCharacters(in: .whitespacesAndNewlines),
              text.contains("BEGIN CERTIFICATE") else {
            upstreamCAError = "所选文件不是有效的 PEM 证书（缺少 BEGIN CERTIFICATE）"
            return
        }
        let stem = url.deletingPathExtension().lastPathComponent
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let baseName = stem.isEmpty ? "upstream-root-ca" : stem
        var candidate = baseName
        let existingNames = Set(keystore.allItems.map { $0.name.lowercased() })
        var suffix = 2
        while existingNames.contains(candidate.lowercased()) {
            candidate = "\(baseName)-\(suffix)"
            suffix += 1
        }
        let item = KeystoreItem(
            name: candidate,
            kind: .certificate,
            storage: .keystore,
            value: text,
            note: "MITM 上游信任根（导入自 \(url.lastPathComponent)）"
        )
        if let err = keystore.upsert(item) {
            upstreamCAError = err
            return
        }
        let ref = KeystoreReference.make(candidate)
        upstreamCAError = nil
        upstreamCAPath = ref
        MITMLiveStore.save(upstreamCAPath: ref)
    }

    private func saveHostDraft() {
        let items = MITMSettings.parseHostnameLines(hostDraft)
        guard !items.isEmpty else {
            hostDraftError = "请输入至少一个主机模式"
            return
        }
        if let editingID = editingHostID {
            guard items.count == 1 else {
                hostDraftError = "编辑单条记录时只能填写一个主机模式"
                return
            }
            let pattern = items[0]
            if hostEntries.contains(where: { $0.id != editingID && $0.pattern.lowercased() == pattern.lowercased() }) {
                hostDraftError = "主机已存在：\(pattern)"
                return
            }
            if let idx = hostEntries.firstIndex(where: { $0.id == editingID }) {
                hostEntries[idx].pattern = pattern
            }
        } else {
            var added = 0
            for pattern in items {
                if !hostEntries.contains(where: { $0.pattern.lowercased() == pattern.lowercased() }) {
                    hostEntries.append(MITMSettings.HostnameEntry(pattern: pattern, enabled: true))
                    added += 1
                }
            }
            if added == 0 {
                hostDraftError = "输入的主机均已在列表中"
                return
            }
        }
        hostDraftError = nil
        showHostEditor = false
        MITMLiveStore.save(hostnameEntries: hostEntries)
    }
}

/// 二级页：自定义服务器证书，增删实时生效。
private struct MITMServerCertsPage: View {
    private enum CertFieldTarget { case cert, key }

    @ObservedObject var nav: Navigation
    var isSheet: Bool = false
    @Environment(\.dismiss) private var dismiss
    @ObservedObject private var keystore = KeystoreStore.shared

    @State private var serverCerts = MITMSettings.serverCertificates
    @State private var showAddServerCert = false
    @State private var newCertHost = ""
    @State private var newCertPEM = ""
    @State private var newKeyPEM = ""
    @State private var newCertError: String?
    @State private var keystoreEditorDraft: KeystoreEditorDraft?
    @State private var keystoreEditorTarget: CertFieldTarget?

    var body: some View {
        Form {
            Section {
                if serverCerts.isEmpty {
                    Text(isSheet ? "未配置自定义服务器证书，点击右下角「添加」按钮新增。" : "未配置自定义服务器证书，点击右上角「+」添加。")
                        .font(.system(size: 11))
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(serverCerts) { cert in
                        HStack(spacing: 8) {
                            VStack(alignment: .leading, spacing: 3) {
                                Text(cert.hostname)
                                    .font(.system(size: 12, design: .monospaced))
                                    .lineLimit(1)
                                if KeystoreReference.isReference(cert.certPEM) || KeystoreReference.isReference(cert.keyPEM) {
                                    HStack(spacing: 6) {
                                        if KeystoreReference.isReference(cert.certPEM) {
                                            MITMKeystoreRefBadge(reference: cert.certPEM)
                                        }
                                        if KeystoreReference.isReference(cert.keyPEM) {
                                            MITMKeystoreRefBadge(reference: cert.keyPEM)
                                        }
                                    }
                                }
                            }
                            Spacer()
                            Button {
                                serverCerts.removeAll { $0.id == cert.id }
                                MITMLiveStore.save(serverCertificates: serverCerts)
                            } label: {
                                Image(systemName: "minus.circle.fill")
                                    .foregroundStyle(.red)
                                    .font(.system(size: 13))
                            }
                            .buttonStyle(.borderless)
                            .help("删除")
                        }
                    }
                }
            } footer: {
                HStack(alignment: .top, spacing: 12) {
                    Text("为匹配的主机名出示你自己的证书，而不是由 CA 签发的证书，例如用于调试固定了证书的应用。使用第一个匹配的条目，且主机名也必须在解密名单中。")
                        .font(.system(size: 10))
                        .foregroundStyle(.secondary)
                        .frame(maxWidth: .infinity, alignment: .leading)
                    if isSheet {
                        Button {
                            newCertHost = ""
                            newCertPEM = ""
                            newKeyPEM = ""
                            newCertError = nil
                            showAddServerCert = true
                        } label: {
                            Label("添加证书", systemImage: "plus")
                        }
                        .controlSize(.small)
                    }
                }
            }
        }
        .formStyle(.grouped)
        .if(!isSheet) { view in
            view
                .navigationTitle("服务器证书")
                .navigationBarBackButtonHidden(true)
                .toolbar {
                    ToolbarItem(placement: .navigation) {
                        Button { nav.back() } label: {
                            Image(systemName: "chevron.backward")
                        }
                        .help("返回")
                    }
                    ToolbarItem(placement: .primaryAction) {
                        Button {
                            newCertHost = ""
                            newCertPEM = ""
                            newKeyPEM = ""
                            newCertError = nil
                            showAddServerCert = true
                        } label: {
                            Image(systemName: "plus")
                        }
                        .help("添加服务器证书")
                    }
                }
        }
        .onAppear {
            serverCerts = MITMSettings.serverCertificates
        }
        .sheet(isPresented: $showAddServerCert) {
            let hostSlug = newCertHost
                .trimmingCharacters(in: .whitespacesAndNewlines)
                .replacingOccurrences(of: "*", with: "wildcard")
                .replacingOccurrences(of: ":", with: "-")
            VStack(alignment: .leading, spacing: 10) {
                Text("添加服务器证书")
                    .font(.headline)
                TextField("主机名（如 api.example.com 或 *.example.com）", text: $newCertHost)
                    .textFieldStyle(.roundedBorder)
                    .font(.system(size: 11, design: .monospaced))

                HStack(spacing: 8) {
                    Text("证书（PEM）").font(.system(size: 11, weight: .medium))
                    Spacer()
                    MITMKeystorePickerMenu(
                        title: "密钥库",
                        currentValue: newCertPEM,
                        preferredKind: .certificate,
                        defaultName: hostSlug.isEmpty ? "server-cert" : "\(hostSlug)-cert",
                        onSelectReference: { newCertPEM = $0 },
                        onCreateNew: { draft in
                            keystoreEditorTarget = .cert
                            keystoreEditorDraft = draft
                        },
                        onClear: KeystoreReference.isReference(newCertPEM) ? { newCertPEM = "" } : nil
                    )
                    Button("从文件导入…") {
                        if let text = pickPEMFile(title: "选择服务器证书（.crt / .pem）") {
                            newCertPEM = text
                        }
                    }
                    .controlSize(.small)
                }
                if KeystoreReference.isReference(newCertPEM) {
                    HStack(spacing: 8) {
                        MITMKeystoreRefBadge(reference: newCertPEM)
                        Spacer()
                        Button("改用手动输入") {
                            newCertPEM = ""
                        }
                        .buttonStyle(.link)
                        .font(.system(size: 11))
                    }
                    .padding(.horizontal, 10)
                    .padding(.vertical, 8)
                    .background(Color.secondary.opacity(0.06))
                    .clipShape(RoundedRectangle(cornerRadius: 6))
                } else {
                    TextEditor(text: $newCertPEM)
                        .font(.system(size: 10, design: .monospaced))
                        .frame(minHeight: 80)
                        .overlay(RoundedRectangle(cornerRadius: 6).stroke(Color.secondary.opacity(0.25)))
                }

                HStack(spacing: 8) {
                    Text("私钥（PEM）").font(.system(size: 11, weight: .medium))
                    Spacer()
                    MITMKeystorePickerMenu(
                        title: "密钥库",
                        currentValue: newKeyPEM,
                        preferredKind: .privateKey,
                        defaultName: hostSlug.isEmpty ? "server-key" : "\(hostSlug)-key",
                        onSelectReference: { newKeyPEM = $0 },
                        onCreateNew: { draft in
                            keystoreEditorTarget = .key
                            keystoreEditorDraft = draft
                        },
                        onClear: KeystoreReference.isReference(newKeyPEM) ? { newKeyPEM = "" } : nil
                    )
                    Button("从文件导入…") {
                        if let text = pickPEMFile(title: "选择服务器私钥（.key / .pem）") {
                            newKeyPEM = text
                        }
                    }
                    .controlSize(.small)
                }
                if KeystoreReference.isReference(newKeyPEM) {
                    HStack(spacing: 8) {
                        MITMKeystoreRefBadge(reference: newKeyPEM)
                        Spacer()
                        Button("改用手动输入") {
                            newKeyPEM = ""
                        }
                        .buttonStyle(.link)
                        .font(.system(size: 11))
                    }
                    .padding(.horizontal, 10)
                    .padding(.vertical, 8)
                    .background(Color.secondary.opacity(0.06))
                    .clipShape(RoundedRectangle(cornerRadius: 6))
                } else {
                    TextEditor(text: $newKeyPEM)
                        .font(.system(size: 10, design: .monospaced))
                        .frame(minHeight: 80)
                        .overlay(RoundedRectangle(cornerRadius: 6).stroke(Color.secondary.opacity(0.25)))
                }

                if let newCertError {
                    Text(newCertError)
                        .font(.system(size: 10))
                        .foregroundStyle(.red)
                }
                HStack {
                    Spacer()
                    Button("取消") { showAddServerCert = false }
                    Button("添加") { saveNewServerCert() }
                        .keyboardShortcut(.defaultAction)
                }
            }
            .padding(18)
            .frame(width: 500)
            .sheet(item: $keystoreEditorDraft) { draft in
                KeystoreEditorSheet(draft: draft) { saved in
                    let ref = KeystoreReference.make(saved.name)
                    switch keystoreEditorTarget {
                    case .cert: newCertPEM = ref
                    case .key: newKeyPEM = ref
                    case nil: break
                    }
                }
            }
        }
    }

    private func pickPEMFile(title: String) -> String? {
        let panel = NSOpenPanel()
        panel.title = title
        panel.allowsMultipleSelection = false
        panel.canChooseDirectories = false
        guard panel.runModal() == .OK, let url = panel.url else { return nil }
        return try? String(contentsOf: url, encoding: .utf8)
    }

    private func saveNewServerCert() {
        let host = newCertHost.trimmingCharacters(in: .whitespacesAndNewlines)
        let cert = newCertPEM.trimmingCharacters(in: .whitespacesAndNewlines)
        let key = newKeyPEM.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !host.isEmpty else {
            newCertError = "请填写主机名"
            return
        }
        guard let resolvedCert = keystore.resolveValue(cert)?.trimmingCharacters(in: .whitespacesAndNewlines) else {
            newCertError = "密钥库中未找到证书条目：\(KeystoreReference.parseName(cert) ?? cert)"
            return
        }
        guard resolvedCert.contains("BEGIN CERTIFICATE") else {
            newCertError = "证书内容不是有效的 PEM（缺少 BEGIN CERTIFICATE）"
            return
        }
        guard let resolvedKey = keystore.resolveValue(key)?.trimmingCharacters(in: .whitespacesAndNewlines) else {
            newCertError = "密钥库中未找到私钥条目：\(KeystoreReference.parseName(key) ?? key)"
            return
        }
        guard resolvedKey.contains("PRIVATE KEY") else {
            newCertError = "私钥内容不是有效的 PEM（缺少 PRIVATE KEY）"
            return
        }
        newCertError = nil
        serverCerts.append(.init(hostname: host, certPEM: cert, keyPEM: key))
        showAddServerCert = false
        MITMLiveStore.save(serverCertificates: serverCerts)
    }
}

/// 二级页：按分类管理 URL 重写 / Header 重写 / Body 重写 / Mock，增删改与开关实时生效。
/// 交互式断点规则配置页：行内编辑匹配正则、阶段与超时，改动即时下发。
private struct MITMBreakpointsPage: View {
    @ObservedObject var nav: Navigation
    var isSheet: Bool = false

    @State private var entries = MITMSettings.breakpointEntries

    private func persist() {
        MITMSettings.setBreakpointEntries(entries)
        MergedTunnel.shared.refreshMITMConfig()
    }

    private func stageBinding(_ entry: MITMSettings.BreakpointEntry) -> Binding<String> {
        Binding(
            get: {
                switch (entry.onRequest, entry.onResponse) {
                case (true, true): return "both"
                case (false, true): return "response"
                default: return "request"
                }
            },
            set: { value in
                guard let idx = entries.firstIndex(where: { $0.id == entry.id }) else { return }
                entries[idx].onRequest = value == "request" || value == "both"
                entries[idx].onResponse = value == "response" || value == "both"
                persist()
            }
        )
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 8) {
                Image(systemName: "octagon")
                    .foregroundStyle(.orange)
                Text("交互式断点")
                    .font(.system(size: 13, weight: .semibold))
                Spacer()
                Button("添加规则") {
                    entries.append(MITMSettings.BreakpointEntry())
                    persist()
                }
                .buttonStyle(.borderless)
                .font(.system(size: 11))
            }
            Text("命中的请求/响应在转发前挂起：请求页顶部「断点」面板可编辑方法、URL、头、正文或状态码，支持放行与中止。无规则时不挂起任何流量。响应正文超过 4 MiB 时仅可编辑状态码与响应头。")
                .font(.system(size: 10.5))
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            Divider()
            if entries.isEmpty {
                Text("暂无断点规则。点击右上角「添加规则」新建。")
                    .font(.system(size: 11))
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, alignment: .leading)
            } else {
                ScrollView {
                    VStack(alignment: .leading, spacing: 8) {
                        ForEach($entries) { $entry in
                            HStack(spacing: 8) {
                                Toggle("", isOn: $entry.enabled)
                                    .labelsHidden()
                                    .toggleStyle(.switch)
                                    .controlSize(.small)
                                    .onChange(of: entry.enabled) { _, _ in persist() }
                                TextField("", text: $entry.match, prompt: Text("^https://example\\.com/"))
                                    .textFieldStyle(.roundedBorder)
                                    .font(.system(size: 10.5, design: .monospaced))
                                    .onSubmit { persist() }
                                    .help("匹配完整 URL 的正则")
                                Picker("", selection: stageBinding(entry)) {
                                    Text("请求").tag("request")
                                    Text("响应").tag("response")
                                    Text("双向").tag("both")
                                }
                                .labelsHidden()
                                .pickerStyle(.segmented)
                                .frame(width: 150)
                                .help("挂起阶段")
                                TextField("", text: Binding(
                                    get: { String(entry.timeoutSeconds) },
                                    set: { text in
                                        entry.timeoutSeconds = Int(text) ?? 45
                                    }), prompt: Text("45"))
                                    .textFieldStyle(.roundedBorder)
                                    .font(.system(size: 10.5, design: .monospaced))
                                    .frame(width: 52)
                                    .onSubmit { persist() }
                                    .help("等待秒数（超时自动放行）")
                                Text("秒")
                                    .font(.system(size: 10))
                                    .foregroundStyle(.secondary)
                                Button {
                                    entries.removeAll { $0.id == entry.id }
                                    persist()
                                } label: {
                                    Image(systemName: "trash")
                                }
                                .buttonStyle(.borderless)
                                .help("删除此规则")
                            }
                            .padding(8)
                            .background(Color.primary.opacity(0.04), in: RoundedRectangle(cornerRadius: 6))
                        }
                    }
                }
            }
        }
        .padding(16)
    }
}

private struct MITMRewriteCategoryPage: View {
    let category: MITMSettings.RewriteCategory
    @ObservedObject var nav: Navigation
    var isSheet: Bool = false
    @Environment(\.dismiss) private var dismiss

    @State private var allEntries = MITMSettings.rewriteEntries
    @State private var rewriteEditorDraft: MITMSettings.RewriteEntry?

    private var categoryRules: [MITMSettings.RewriteEntry] {
        allEntries.filter { $0.category == category }
    }

    var body: some View {
        Form {
            Section {
                if categoryRules.isEmpty {
                    Text(isSheet ? "暂无\(category.title)规则，点击右下角「添加」按钮新增。" : "暂无\(category.title)规则，点击右上角「+」添加。")
                        .font(.system(size: 11))
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(categoryRules) { rule in
                        rewriteRuleRow(rule)
                    }
                }
            } footer: {
                HStack(alignment: .top, spacing: 12) {
                    Text(category.footer)
                        .font(.system(size: 10))
                        .foregroundStyle(.secondary)
                        .frame(maxWidth: .infinity, alignment: .leading)
                    if isSheet {
                        Button {
                            rewriteEditorDraft = MITMSettings.RewriteEntry(
                                category: category,
                                direction: category == .body ? .response : .request,
                                mockDataType: .text,
                                match: "",
                                replace: ""
                            )
                        } label: {
                            Label("添加规则", systemImage: "plus")
                        }
                        .controlSize(.small)
                    }
                }
            }
        }
        .formStyle(.grouped)
        .if(!isSheet) { view in
            view
                .navigationTitle(category.title)
                .navigationBarBackButtonHidden(true)
                .toolbar {
                    ToolbarItem(placement: .navigation) {
                        Button { nav.back() } label: {
                            Image(systemName: "chevron.backward")
                        }
                        .help("返回")
                    }
                    ToolbarItem(placement: .primaryAction) {
                        Button {
                            rewriteEditorDraft = MITMSettings.RewriteEntry(
                                category: category,
                                direction: category == .body ? .response : .request,
                                mockDataType: .text,
                                match: "",
                                replace: ""
                            )
                        } label: {
                            Image(systemName: "plus")
                        }
                        .help("添加\(category.title)")
                    }
                }
        }
        .onAppear {
            allEntries = MITMSettings.rewriteEntries
        }
        .sheet(item: $rewriteEditorDraft) { draft in
            MITMRewriteEditorSheet(initial: draft) { saved in
                if let idx = allEntries.firstIndex(where: { $0.id == saved.id }) {
                    allEntries[idx] = saved
                } else {
                    allEntries.append(saved)
                }
                rewriteEditorDraft = nil
                MITMLiveStore.save(rewriteEntries: allEntries)
            } onCancel: {
                rewriteEditorDraft = nil
            }
        }
    }

    private func rewriteRuleRow(_ rule: MITMSettings.RewriteEntry) -> some View {
        HStack(spacing: 8) {
            Toggle("", isOn: Binding(
                get: { rule.enabled },
                set: { newValue in
                    if let idx = allEntries.firstIndex(where: { $0.id == rule.id }) {
                        allEntries[idx].enabled = newValue
                        MITMLiveStore.save(rewriteEntries: allEntries)
                    }
                }
            ))
            .toggleStyle(.switch)
            .controlSize(.mini)
            .labelsHidden()
            .help(rule.enabled ? "禁用此改写规则" : "启用此改写规则")

            Button {
                rewriteEditorDraft = rule
            } label: {
                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 6) {
                        Text(rule.comment.isEmpty ? rule.match : rule.comment)
                            .font(rule.comment.isEmpty
                                  ? .system(size: 12, design: .monospaced)
                                  : .system(size: 12))
                            .foregroundStyle(rule.enabled ? .primary : .secondary)
                            .strikethrough(!rule.enabled)
                            .lineLimit(1)
                        if let badge = rewriteBadge(for: rule) {
                            Text(badge)
                                .font(.system(size: 9, weight: .medium))
                                .padding(.horizontal, 5)
                                .padding(.vertical, 1)
                                .background(Color.accentColor.opacity(0.12))
                                .foregroundStyle(Color.accentColor)
                                .clipShape(RoundedRectangle(cornerRadius: 3))
                        }
                        if !rule.enabled {
                            Text("已禁用")
                                .font(.system(size: 9))
                                .padding(.horizontal, 5)
                                .padding(.vertical, 1)
                                .background(Color.secondary.opacity(0.12))
                                .foregroundStyle(.secondary)
                                .clipShape(RoundedRectangle(cornerRadius: 3))
                        }
                        Spacer()
                    }
                    Text(rewriteSubtitle(for: rule))
                        .font(.system(size: 10, design: .monospaced))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)

            Button {
                allEntries.removeAll { $0.id == rule.id }
                MITMLiveStore.save(rewriteEntries: allEntries)
            } label: {
                Image(systemName: "minus.circle.fill")
                    .foregroundStyle(.red)
                    .font(.system(size: 13))
            }
            .buttonStyle(.borderless)
            .help("删除")
        }
        .contextMenu {
            Button("编辑", systemImage: "pencil") {
                rewriteEditorDraft = rule
            }
            Button(rule.enabled ? "禁用" : "启用",
                   systemImage: rule.enabled ? "pause.circle" : "play.circle") {
                if let idx = allEntries.firstIndex(where: { $0.id == rule.id }) {
                    allEntries[idx].enabled.toggle()
                    MITMLiveStore.save(rewriteEntries: allEntries)
                }
            }
            Divider()
            Button("删除", systemImage: "trash", role: .destructive) {
                allEntries.removeAll { $0.id == rule.id }
                MITMLiveStore.save(rewriteEntries: allEntries)
            }
        }
    }

    private func rewriteBadge(for rule: MITMSettings.RewriteEntry) -> String? {
        switch rule.category {
        case .url:
            return nil
        case .header:
            return rule.direction == .request ? "请求头" : "响应头"
        case .body:
            return rule.direction == .request ? "请求体" : "响应体"
        case .mock:
            if rule.mockDataType == .remote {
                return rule.statusCode > 0
                    ? "\(rule.mockDataType.title) · \(rule.statusCode)"
                    : "\(rule.mockDataType.title) · 跟随远程状态码"
            }
            return "\(rule.mockDataType.title) · \(rule.statusCode)"
        }
    }

    private func rewriteSubtitle(for rule: MITMSettings.RewriteEntry) -> String {
        var parts: [String] = []
        if !rule.comment.isEmpty {
            parts.append(rule.match)
        }
        switch rule.category {
        case .url:
            parts.append("→ \(rule.replace)")
        case .header:
            parts.append(rule.replace)
        case .body:
            parts.append(rule.bodyIsFile ? "文件: \(rule.replace)" : rule.replace)
        case .mock:
            if rule.mockDataType == .tinygif {
                parts.append("1×1 透明 GIF")
            } else {
                parts.append(rule.replace.isEmpty ? "（空响应体）" : rule.replace)
            }
        }
        if !rule.hosts.isEmpty {
            parts.append("主机: \(rule.hosts.joined(separator: ", "))")
        }
        return parts.joined(separator: " · ")
    }
}

/// 二级页：QuickJS 请求/响应脚本，编辑后实时生效。
private struct MITMScriptsPage: View {
    @ObservedObject var nav: Navigation
    var isSheet: Bool = false
    @Environment(\.dismiss) private var dismiss

    @State private var scriptRequest = MITMSettings.scriptRequestText
    @State private var scriptResponse = MITMSettings.scriptResponseText

    var body: some View {
        Form {
            Section {
                TextEditor(text: $scriptRequest)
                    .font(.system(size: 11, design: .monospaced))
                    .frame(minHeight: 120)
                    .overlay(RoundedRectangle(cornerRadius: 6)
                        .stroke(Color.secondary.opacity(0.25)))
                    .onChange(of: scriptRequest) { _, newValue in
                        MITMLiveStore.save(scriptRequest: newValue, scriptResponse: scriptResponse)
                    }
            } header: {
                Text("请求脚本（QuickJS）")
            } footer: {
                Text(#"function processRequest(ctx) { ctx.headers["X-Foo"]="1"; return ctx; }"#)
                    .font(.system(size: 10, design: .monospaced))
                    .foregroundStyle(.secondary)
            }

            Section {
                TextEditor(text: $scriptResponse)
                    .font(.system(size: 11, design: .monospaced))
                    .frame(minHeight: 120)
                    .overlay(RoundedRectangle(cornerRadius: 6)
                        .stroke(Color.secondary.opacity(0.25)))
                    .onChange(of: scriptResponse) { _, newValue in
                        MITMLiveStore.save(scriptRequest: scriptRequest, scriptResponse: newValue)
                    }
            } header: {
                Text("响应脚本（QuickJS）")
            } footer: {
                VStack(alignment: .leading, spacing: 4) {
                    Text(#"function processResponse(ctx) { ctx.status=201; ctx.body=(ctx.body||"").replace("a","b"); return ctx; }"#)
                        .font(.system(size: 10, design: .monospaced))
                        .foregroundStyle(.secondary)
                    Text("支持修改 URL/方法/请求头/状态码/响应头，以及文本类请求/响应正文 ctx.body（≤ 512 KiB、合法 UTF-8，自动解码 chunked 与 gzip/deflate/br 并重算 Content-Length）。脚本有 8MiB 内存与 100ms/次 CPU 上限。")
                        .font(.system(size: 10))
                        .foregroundStyle(.secondary)
                }
            }
        }
        .formStyle(.grouped)
        .if(!isSheet) { view in
            view
                .navigationTitle("脚本（QuickJS）")
                .navigationBarBackButtonHidden(true)
                .toolbar {
                    ToolbarItem(placement: .navigation) {
                        Button { nav.back() } label: {
                            Image(systemName: "chevron.backward")
                        }
                        .help("返回")
                    }
                }
        }
        .onAppear {
            scriptRequest = MITMSettings.scriptRequestText
            scriptResponse = MITMSettings.scriptResponseText
        }
    }
}


/// 改写规则新增/编辑面板（支持 URL 重写 / Header 重写 / Body 重写 / Mock 四类）。
private struct MITMRewriteEditorSheet: View {
    private struct HeaderRow: Identifiable, Equatable {
        let id = UUID().uuidString
        var name: String
        var value: String
    }

    let initial: MITMSettings.RewriteEntry
    let onSave: (MITMSettings.RewriteEntry) -> Void
    let onCancel: () -> Void

    @State private var direction: MITMSettings.RewriteDirection
    @State private var mockDataType: MITMSettings.MockDataType
    @State private var match: String
    @State private var replace: String
    @State private var bodyIsFile: Bool
    @State private var hostsText: String
    @State private var statusCodeText: String
    @State private var responseHeaders: [HeaderRow]
    @State private var comment: String
    @State private var enabled: Bool
    @State private var errorMessage: String?

    init(initial: MITMSettings.RewriteEntry,
         onSave: @escaping (MITMSettings.RewriteEntry) -> Void,
         onCancel: @escaping () -> Void) {
        self.initial = initial
        self.onSave = onSave
        self.onCancel = onCancel
        _direction = State(initialValue: initial.direction)
        _mockDataType = State(initialValue: initial.mockDataType)
        _match = State(initialValue: initial.match)
        _replace = State(initialValue: initial.replace)
        _bodyIsFile = State(initialValue: initial.bodyIsFile)
        _hostsText = State(initialValue: initial.hosts.joined(separator: ", "))
        _statusCodeText = State(initialValue: initial.statusCode > 0 ? String(initial.statusCode) : "")
        let parsedHeaders: [HeaderRow] = initial.responseHeaders.compactMap { line in
            guard let colon = line.firstIndex(of: ":") else {
                let trimmed = line.trimmingCharacters(in: .whitespaces)
                return trimmed.isEmpty ? nil : HeaderRow(name: trimmed, value: "")
            }
            let name = String(line[..<colon]).trimmingCharacters(in: .whitespaces)
            let value = String(line[line.index(after: colon)...]).trimmingCharacters(in: .whitespaces)
            return name.isEmpty ? nil : HeaderRow(name: name, value: value)
        }
        _responseHeaders = State(initialValue: parsedHeaders)
        _comment = State(initialValue: initial.comment)
        _enabled = State(initialValue: initial.enabled)
    }

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                Text(initial.match.isEmpty ? "添加\(initial.category.title)" : "编辑\(initial.category.title)")
                    .font(.headline)
                Spacer()
                Toggle("启用", isOn: $enabled)
                    .toggleStyle(.switch)
                    .controlSize(.small)
            }
            .padding(.horizontal, 18)
            .padding(.top, 16)
            .padding(.bottom, 8)

            Form {
                if initial.category == .mock {
                    Section {
                        Picker("数据类型", selection: $mockDataType) {
                            ForEach(MITMSettings.MockDataType.allCases) { kind in
                                Text(kind.title).tag(kind)
                            }
                        }
                    } header: {
                        Text("数据类型")
                    }
                } else if initial.category == .header || initial.category == .body {
                    Section {
                        Picker("作用阶段", selection: $direction) {
                            Text(initial.category == .header ? "请求头" : "请求体")
                                .tag(MITMSettings.RewriteDirection.request)
                            Text(initial.category == .header ? "响应头" : "响应体")
                                .tag(MITMSettings.RewriteDirection.response)
                        }
                        .pickerStyle(.segmented)
                        if initial.category == .body {
                            Picker("内容来源", selection: $bodyIsFile) {
                                Text("内联文本").tag(false)
                                Text("本地文件").tag(true)
                            }
                            .pickerStyle(.segmented)
                        }
                    }
                }

                Section {
                    TextField("", text: $match, prompt: Text("^https://example\\.com/api$"))
                        .labelsHidden()
                        .font(.system(size: 11, design: .monospaced))
                    TextField("生效主机", text: $hostsText, prompt: Text("可选，逗号分隔，如 api.example.com"))
                        .font(.system(size: 11, design: .monospaced))
                } header: {
                    Text("URL 正则表达式")
                }

                switch initial.category {
                case .url:
                    Section {
                        TextField("", text: $replace, prompt: Text("支持 $1，如 https://new.example.com/$1"))
                            .labelsHidden()
                            .font(.system(size: 11, design: .monospaced))
                    } header: {
                        Text("替换目标")
                    }

                case .header:
                    Section {
                        TextField("", text: $replace, prompt: Text("Name: Value（留空值如 User-Agent: 表示删除该头）"))
                            .labelsHidden()
                            .font(.system(size: 11, design: .monospaced))
                    } header: {
                        Text("Header 内容")
                    }

                case .body:
                    Section {
                        if bodyIsFile {
                            HStack(spacing: 8) {
                                TextField("", text: $replace, prompt: Text("/path/to/body.json"))
                                    .labelsHidden()
                                    .font(.system(size: 11, design: .monospaced))
                                Button("选择文件…") { pickLocalFile() }
                            }
                        } else {
                            TextEditor(text: $replace)
                                .font(.system(size: 11, design: .monospaced))
                                .frame(minHeight: 84)
                        }
                    } header: {
                        Text("替换 Body")
                    }

                case .mock:
                    Section {
                        switch mockDataType {
                        case .file:
                            HStack(spacing: 8) {
                                TextField("", text: $replace, prompt: Text("选择已有文件或新建空文件…"))
                                    .labelsHidden()
                                    .font(.system(size: 11, design: .monospaced))
                                Menu("文件") {
                                    Section("新建空文件") {
                                        Button("JSON", systemImage: "curlybraces") {
                                            createMockFile(defaultName: "mock.json", template: "{\n}\n")
                                        }
                                        Button("纯文本", systemImage: "doc.text") {
                                            createMockFile(defaultName: "mock.txt", template: "")
                                        }
                                        Button("HTML", systemImage: "chevron.left.forwardslash.chevron.right") {
                                            createMockFile(defaultName: "mock.html",
                                                           template: "<!doctype html>\n<html>\n<body></body>\n</html>\n")
                                        }
                                    }
                                    Divider()
                                    Button("选择或导入…", systemImage: "folder") {
                                        pickLocalFile()
                                    }
                                }
                                .fixedSize()
                                let trimmedPath = replace.trimmingCharacters(in: .whitespacesAndNewlines)
                                if !trimmedPath.isEmpty, FileManager.default.fileExists(atPath: trimmedPath) {
                                    Button("打开") {
                                        NSWorkspace.shared.open(URL(fileURLWithPath: trimmedPath))
                                    }
                                    .fixedSize()
                                }
                            }
                        case .text:
                            TextEditor(text: $replace)
                                .font(.system(size: 11, design: .monospaced))
                                .frame(minHeight: 84)
                        case .base64:
                            TextEditor(text: $replace)
                                .font(.system(size: 11, design: .monospaced))
                                .frame(minHeight: 72)
                        case .tinygif:
                            Text("命中后直接返回 1×1 透明 GIF 图像，无需填写正文。")
                                .font(.system(size: 11))
                                .foregroundStyle(.secondary)
                        case .remote:
                            TextField("", text: $replace, prompt: Text("远程 URL，支持 $1，如 https://mock.example.com/$1"))
                                .labelsHidden()
                                .font(.system(size: 11, design: .monospaced))
                            Text("命中后以该远程 URL 的响应（状态码、响应头与正文）充当响应，可用下方字段覆盖；获取失败回 502。目标与原请求相同时跳过以防自环。")
                                .font(.system(size: 10))
                                .foregroundStyle(.secondary)
                        }
                    } header: {
                        Text("响应 Body")
                    }

                    Section {
                        LabeledContent("自定义状态码") {
                            TextField("", text: $statusCodeText, prompt: Text(mockDataType == .remote ? "留空跟随远程" : "200"))
                                .labelsHidden()
                                .multilineTextAlignment(.trailing)
                                .frame(width: 72)
                                .font(.system(size: 11, design: .monospaced))
                        }
                    } header: {
                        Text("状态码")
                    }

                    Section {
                        if responseHeaders.isEmpty {
                            Text("暂无自定义响应 Header")
                                .font(.system(size: 11))
                                .foregroundStyle(.secondary)
                        } else {
                            ForEach($responseHeaders) { $row in
                                HStack(spacing: 6) {
                                    TextField("", text: $row.name, prompt: Text("Header 名称"))
                                        .labelsHidden()
                                        .font(.system(size: 11, design: .monospaced))
                                        .frame(maxWidth: 160)
                                    Text(":")
                                        .foregroundStyle(.secondary)
                                    TextField("", text: $row.value, prompt: Text("值"))
                                        .labelsHidden()
                                        .font(.system(size: 11, design: .monospaced))
                                    Button {
                                        responseHeaders.removeAll { $0.id == row.id }
                                    } label: {
                                        Image(systemName: "minus.circle.fill")
                                            .foregroundStyle(.red)
                                            .font(.system(size: 13))
                                    }
                                    .buttonStyle(.borderless)
                                    .help("删除")
                                }
                            }
                        }
                    } header: {
                        Text("自定义响应 Header")
                    } footer: {
                        HStack(alignment: .top, spacing: 12) {
                            Text("覆盖或追加模拟响应的 HTTP 头，例如 Content-Type: application/json。")
                                .font(.system(size: 10))
                                .foregroundStyle(.secondary)
                            Spacer()
                            Button {
                                responseHeaders.append(HeaderRow(name: "", value: ""))
                            } label: {
                                Image(systemName: "plus")
                            }
                            .fixedSize()
                            .help("添加自定义响应 Header")
                        }
                    }
                }

                Section {
                    TextField("", text: $comment, prompt: Text("可选"))
                        .labelsHidden()
                        .font(.system(size: 12))
                } header: {
                    Text("注释")
                }

                if let errorMessage {
                    Section {
                        Text(errorMessage)
                            .font(.system(size: 11))
                            .foregroundStyle(.red)
                    }
                }
            }
            .formStyle(.grouped)

            Divider()
            HStack {
                Spacer()
                Button("取消") { onCancel() }
                    .keyboardShortcut(.cancelAction)
                Button("保存") { commit() }
                    .keyboardShortcut(.defaultAction)
            }
            .padding(.horizontal, 18)
            .padding(.vertical, 12)
        }
        .frame(width: 520, height: initial.category == .mock ? 590 : 440)
    }

    private func pickLocalFile() {
        let panel = NSOpenPanel()
        panel.title = "选择本地文件"
        panel.allowsMultipleSelection = false
        panel.canChooseDirectories = false
        if panel.runModal() == .OK, let url = panel.url {
            replace = url.path
        }
    }

    private func createMockFile(defaultName: String, template: String) {
        let panel = NSSavePanel()
        panel.title = "新建 Mock 文件"
        panel.nameFieldStringValue = defaultName
        panel.canCreateDirectories = true
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            try Data(template.utf8).write(to: url, options: .atomic)
            replace = url.path
            errorMessage = nil
        } catch {
            errorMessage = "创建文件失败：\(error.localizedDescription)"
        }
    }

    private func commit() {
        let trimmedMatch = match.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedMatch.isEmpty else {
            errorMessage = "请填写 URL 正则表达式"
            return
        }
        do {
            _ = try NSRegularExpression(pattern: trimmedMatch)
        } catch {
            errorMessage = "URL 正则表达式无效：\(error.localizedDescription)"
            return
        }

        let trimmedReplace = replace.trimmingCharacters(in: .whitespacesAndNewlines)
        var statusCode = 200
        switch initial.category {
        case .url:
            guard !trimmedReplace.isEmpty else {
                errorMessage = "请填写替换目标 URL"
                return
            }
        case .header:
            guard let colon = trimmedReplace.firstIndex(of: ":"),
                  !trimmedReplace[..<colon].trimmingCharacters(in: .whitespaces).isEmpty else {
                errorMessage = "Header 格式应为 Name: Value（删除头请写 Name:）"
                return
            }
        case .body:
            if bodyIsFile && trimmedReplace.isEmpty {
                errorMessage = "请选择或填写本地文件路径"
                return
            }
        case .mock:
            let trimmedStatus = statusCodeText.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmedStatus.isEmpty {
                statusCode = mockDataType == .remote ? 0 : 200
            } else {
                guard let parsedStatus = Int(trimmedStatus), (100...599).contains(parsedStatus) else {
                    errorMessage = "自定义状态码应为 100–599 之间的整数"
                    return
                }
                statusCode = parsedStatus
            }
            if mockDataType == .remote {
                guard !trimmedReplace.isEmpty else {
                    errorMessage = "请填写远程 URL"
                    return
                }
                guard trimmedReplace.contains("://") || trimmedReplace.contains("$") else {
                    errorMessage = "远程 URL 必须是 http(s) 绝对 URL 或含 $引用的模板"
                    return
                }
            }
            if mockDataType == .file && trimmedReplace.isEmpty {
                errorMessage = "请选择或新建本地文件"
                return
            }
            if mockDataType == .base64 {
                let compact = trimmedReplace.components(separatedBy: .whitespacesAndNewlines).joined()
                guard !compact.isEmpty, Data(base64Encoded: compact) != nil else {
                    errorMessage = "请输入有效的 Base64 二进制内容"
                    return
                }
            }
        }

        let hosts = hostsText
            .split(whereSeparator: { $0 == "," || $0.isNewline })
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }

        let encodedResponseHeaders: [String] = responseHeaders.compactMap { row in
            let name = row.name.trimmingCharacters(in: .whitespacesAndNewlines)
            let value = row.value.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !name.isEmpty else { return nil }
            return "\(name): \(value)"
        }

        let saved = MITMSettings.RewriteEntry(
            id: initial.id,
            category: initial.category,
            direction: direction,
            mockDataType: mockDataType,
            match: trimmedMatch,
            replace: initial.category == .body && !bodyIsFile ? replace : (initial.category == .mock && mockDataType == .text ? replace : trimmedReplace),
            bodyIsFile: bodyIsFile,
            hosts: hosts,
            statusCode: statusCode,
            responseHeaders: encodedResponseHeaders,
            comment: comment.trimmingCharacters(in: .whitespacesAndNewlines),
            enabled: enabled
        )
        errorMessage = nil
        onSave(saved)
    }
}

/// DNS 二级设置页。
///
/// 上游服务器一行一个：直接编辑列表，避免把多个地址挤在一个
/// 逗号分隔的 TextField 里；超时/冷却也用独立的 LabeledContent。
struct DnsSettingsPage: View {
    @ObservedObject var nav: Navigation
    var onDismiss: (() -> Void)? = nil
    @State private var mode = MergedTunnel.shared.dnsMode
    @State private var plain: [String] = MergedTunnel.shared.dnsServers
    @State private var encrypted: [String] = MergedTunnel.shared.dnsEncryptedServers
    @State private var deadline = String(MergedTunnel.shared.dnsDeadline)
    @State private var cooldown = String(MergedTunnel.shared.dnsCooldown)
    @State private var fallbackPhysical = MergedTunnel.shared.dnsFallbackPhysical
    @State private var policy: [String] = MergedTunnel.shared.dnsPolicy
    @State private var fallback = MergedTunnel.shared.dnsFallbackConfig.servers
    @State private var fallbackGeoIP = MergedTunnel.shared.dnsFallbackConfig.geoip
    @State private var fallbackDomains: [String] = MergedTunnel.shared.dnsFallbackConfig.domains
    @State private var fallbackCIDRs: [String] = MergedTunnel.shared.dnsFallbackConfig.cidrs
    @State private var confirmingDiscard = false
    @State private var savedSnapshot = ""

    private var currentSnapshot: String {
        [
            mode,
            plain.joined(separator: "\n"),
            encrypted.joined(separator: "\n"),
            deadline,
            cooldown,
            String(fallbackPhysical),
            policy.joined(separator: "\n"),
            fallback.joined(separator: "\n"),
            String(fallbackGeoIP),
            fallbackDomains.joined(separator: "\n"),
            fallbackCIDRs.joined(separator: "\n")
        ].joined(separator: "\u{1e}")
    }

    private var hasUnsavedChanges: Bool {
        !savedSnapshot.isEmpty && currentSnapshot != savedSnapshot
    }

    private var canApply: Bool {
        hasUnsavedChanges
            && !plain.contains { $0.trimmingCharacters(in: .whitespaces).isEmpty }
            && !encrypted.contains { $0.trimmingCharacters(in: .whitespaces).isEmpty }
    }

    var body: some View {
        Form {
            Section {
                Picker("DNS 服务器", selection: $mode) {
                    Text("使用系统 DNS").tag("system")
                    Text("使用自定义 DNS").tag("custom")
                    Text("混合系统和自定义").tag("mixed")
                }
                .pickerStyle(.inline)
            } header: {
                Text("DNS 服务器")
            } footer: {
                Text("系统：沿用引擎/系统 DNS；自定义：只用下面的列表；混合：系统 DNS 与自定义列表一起用。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }

            GeneralListEditorSection(
                header: "自定义 DNS 服务器",
                title: "自定义 DNS 服务器",
                footer: "明文 DNS（IP 地址），如 223.5.5.5。",
                placeholder: "如 223.5.5.5",
                items: plain,
                readOnly: false,
                onAdd: { item in plain.append(item) },
                onRemove: { item in plain.removeAll { $0 == item } }
            )

            GeneralListEditorSection(
                header: "加密 DNS",
                title: "加密 DNS",
                footer: "支持 tls://（DoT）、https://（DoH）、quic://（DoQ）。配置后传统 DNS 只用于连通性测试和解析服务器域名。",
                placeholder: "如 https://dns.alidns.com/dns-query",
                items: encrypted,
                readOnly: false,
                onAdd: { item in encrypted.append(item) },
                onRemove: { item in encrypted.removeAll { $0 == item } }
            )

            GeneralListEditorSection(
                header: "域名分流 DNS",
                title: "域名分流 DNS",
                footer: "格式：<域名后缀> <上游>，多个上游用逗号分隔，最长后缀优先。命中的域名只问这里列的上游，适合企业内网域名。",
                placeholder: "如 corp.example.com tls://10.0.0.53",
                items: policy,
                readOnly: false,
                onAdd: { item in policy.append(item) },
                onRemove: { item in policy.removeAll { $0 == item } }
            )

            GeneralListEditorSection(
                header: "备用 DNS / 污染过滤",
                title: "备用 DNS",
                footer: "主上游的应答疑似被污染时才请求备用 DNS；备用 DNS 全部失败时会保留主应答。",
                placeholder: "如 tls://1.1.1.1",
                items: fallback,
                readOnly: false,
                onAdd: { item in fallback.append(item) },
                onRemove: { item in fallback.removeAll { $0 == item } }
            )

            Section {
                Toggle("GEOIP 污染检测（应答里出现非 CN 地址时改用备用 DNS）",
                       isOn: $fallbackGeoIP)
            } footer: {
                Text("触发条件（可组合）：下方域名后缀命中、应答 IP 落在下方 CIDR、或 GEOIP 检测到非 CN。")
                    .font(.system(size: 10))
                    .foregroundStyle(.secondary)
            }

            GeneralListEditorSection(
                header: "触发备用 DNS 的域名后缀",
                title: "触发备用 DNS 的域名后缀",
                footer: "命中这些域名后缀时改用备用 DNS 解析（可留空）。",
                placeholder: "如 google.com",
                items: fallbackDomains,
                readOnly: false,
                onAdd: { item in fallbackDomains.append(item) },
                onRemove: { item in fallbackDomains.removeAll { $0 == item } }
            )

            GeneralListEditorSection(
                header: "触发备用 DNS 的 IP 网段",
                title: "触发备用 DNS 的 IP 网段",
                footer: "主上游应答 IP 落在这些网段时改用备用 DNS 解析（可留空）。",
                placeholder: "如 203.0.113.0/24",
                items: fallbackCIDRs,
                readOnly: false,
                validate: { Profile.GeneralSettings.isValidIPv4CIDR($0) ? nil : "请输入有效的 IPv4 CIDR（如 203.0.113.0/24）" },
                onAdd: { item in fallbackCIDRs.append(item) },
                onRemove: { item in fallbackCIDRs.removeAll { $0 == item } }
            )

            Section {
                LabeledContent("查询超时") {
                    HStack(spacing: 6) {
                        TextField("", text: $deadline, prompt: Text("2.0"))
                            .labelsHidden()
                            .frame(width: 70)
                            .multilineTextAlignment(.trailing)
                        Text("秒").foregroundStyle(.secondary)
                    }
                }
                LabeledContent("上游冷却") {
                    HStack(spacing: 6) {
                        TextField("", text: $cooldown, prompt: Text("30"))
                            .labelsHidden()
                            .frame(width: 70)
                            .multilineTextAlignment(.trailing)
                        Text("秒").foregroundStyle(.secondary)
                    }
                }
            } header: {
                Text("超时与冷却")
            }

            Section {
                Toggle("加密上游全部失败时回落物理 DNS", isOn: $fallbackPhysical)
            } header: {
                Text("回落")
            } footer: {
                Text("默认关闭。开启后只有所有加密上游都不可用时才使用系统/物理 DNS。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
        .formStyle(.grouped)
        .modifier(DnsPageChromeModifier(
            isSheet: onDismiss != nil,
            hasUnsavedChanges: hasUnsavedChanges,
            canApply: canApply,
            onBackOrCancel: {
                if hasUnsavedChanges { confirmingDiscard = true } else { closePage() }
            },
            onApply: {
                apply()
                if onDismiss != nil { closePage() }
            }
        ))
        .onAppear {
            if savedSnapshot.isEmpty {
                savedSnapshot = currentSnapshot
            }
        }
        .confirmationDialog("有未保存的改动", isPresented: $confirmingDiscard) {
            Button(onDismiss != nil ? "保存并关闭" : "保存并返回") {
                apply()
                closePage()
            }
            Button("丢弃改动", role: .destructive) { closePage() }
            Button("取消", role: .cancel) {}
        } message: {
            Text(onDismiss != nil ? "关闭后这些改动会丢失。" : "返回后这些改动会丢失。")
        }
    }

    private func closePage() {
        if let onDismiss {
            onDismiss()
        } else {
            nav.back()
        }
    }

    private func apply() {
        let p = plain.map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
        let e = encrypted.map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
        MergedTunnel.shared.setDNSConfig(mode: mode, servers: p, encrypted: e)
        MergedTunnel.shared.setDNSTiming(deadline: Double(deadline) ?? 2,
                                         cooldown: Double(cooldown) ?? 30)
        MergedTunnel.shared.setDNSFallbackPhysical(fallbackPhysical)
        let cleanedPolicy = policy.map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
        MergedTunnel.shared.setDNSPolicy(cleanedPolicy)
        MergedTunnel.shared.setDNSFallback(.init(
            servers: fallback.map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty },
            geoip: fallbackGeoIP,
            cidrs: fallbackCIDRs.map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty },
            domains: fallbackDomains.map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }))
        if !ProfileStore.shared.activeIsSubscription {
            var profile = ProfileStore.shared.profile
            profile.general.dnsServers = (mode == "system") ? [] : p
            profile.general.encryptedDNSServers = (mode == "system") ? [] : e
            profile.general.dnsFallbackSystem = fallbackPhysical
            _ = ProfileStore.shared.replace(
                text: ProfileCodec.serialize(profile, matching: ProfileStore.shared.text)
            )
            MergedVPN.shared.applyConfigLive()
        }
        savedSnapshot = currentSnapshot
    }
}

private struct DnsPageChromeModifier: ViewModifier {
    let isSheet: Bool
    let hasUnsavedChanges: Bool
    let canApply: Bool
    let onBackOrCancel: () -> Void
    let onApply: () -> Void

    func body(content: Content) -> some View {
        if isSheet {
            content.sheetChrome(
                confirmTitle: "保存",
                onCancel: onBackOrCancel,
                cancelTitle: hasUnsavedChanges ? "取消" : "关闭",
                onConfirm: canApply ? onApply : nil
            )
        } else {
            content
                .navigationTitle(hasUnsavedChanges ? "DNS •" : "DNS")
                .navigationBarBackButtonHidden(true)
                .toolbar {
                    ToolbarItem(placement: .navigation) {
                        Button(action: onBackOrCancel) {
                            Image(systemName: "chevron.backward")
                        }
                        .help("返回")
                    }
                    ToolbarItem(placement: .primaryAction) {
                        Button(action: onApply) {
                            Image(systemName: "checkmark")
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(Color(nsColor: .controlAccentColor))
                        .backgroundStyle(.quaternary)
                        .help(canApply ? "应用 DNS 设置（⌘S）" : "没有未保存的改动")
                        .disabled(!canApply)
                        .keyboardShortcut("s", modifiers: .command)
                        .opacity(canApply ? 1 : 0.45)
                    }
                }
        }
    }
}

// MARK: - 密钥库（KeystorePage）

/// 与代理 / 策略页一致的分组卡片式密钥库页面：
/// 按类型（MITM CA / 证书 / 私钥 / 通用密钥）分组展示，搜索栏置于工具栏，
/// 进入时通过系统触控 ID / 面容或登录密码验证身份。
struct KeystorePage: View {
    let nav: Navigation
    var onDismiss: (() -> Void)? = nil
    @ObservedObject private var keystore = KeystoreStore.shared
    @ObservedObject private var store = ProfileStore.shared

    @State private var searchText = ""
    @State private var searchOpen = false
    @State private var foldedSections: Set<String> = []
    @State private var isUnlocked = false
    @State private var isAuthenticating = false
    @State private var hasAttemptedInitialAuth = false
    @State private var authError: String? = nil

    @State private var editorDraft: KeystoreEditorDraft? = nil
    @State private var batchImportDraft: KeystoreBatchImportDraft? = nil
    @State private var showMITMImport = false
    @State private var pendingDelete: KeystoreItem? = nil
    @StateObject private var toastModel = KeystoreToastModel()

    private let minimumCardWidth: CGFloat = 210

    private var allItems: [KeystoreItem] { keystore.allItems }

    private var filteredItems: [KeystoreItem] {
        let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !q.isEmpty else { return allItems }
        return allItems.filter { item in
            item.name.lowercased().contains(q)
                || item.note.lowercased().contains(q)
                || item.kind.title.lowercased().contains(q)
                || item.storage.title.lowercased().contains(q)
        }
    }

    private var groupedByKind: [(kind: KeystoreKind, items: [KeystoreItem])] {
        var buckets: [KeystoreKind: [KeystoreItem]] = [:]
        for item in filteredItems {
            buckets[item.kind, default: []].append(item)
        }
        return KeystoreKind.allCases.compactMap { kind in
            guard let list = buckets[kind], !list.isEmpty else { return nil }
            return (kind, list)
        }
    }

    var body: some View {
        let content = Group {
            if isUnlocked {
                VStack(spacing: 0) {
                    if onDismiss != nil {
                        HStack(spacing: 10) {
                            Text("密钥库")
                                .font(.system(size: 14, weight: .semibold))
                            TextField("搜索名称 / 类型 / 备注", text: $searchText)
                                .textFieldStyle(.roundedBorder)
                                .font(.system(size: 12))
                                .frame(maxWidth: 240)
                            Spacer()
                            Button {
                                isUnlocked = false
                                authError = nil
                            } label: {
                                Image(systemName: "lock")
                            }
                            .help("立即锁定密钥库")
                            Menu {
                                Button {
                                    editorDraft = KeystoreEditorDraft(
                                        existing: nil,
                                        initial: KeystoreItem(name: "", kind: .certificate, storage: .keystore, value: "")
                                    )
                                } label: {
                                    Label("新建密钥 / 证书", systemImage: "square.and.pencil")
                                }
                                Button {
                                    pickFilesForImport()
                                } label: {
                                    Label("从文件导入…", systemImage: "doc.badge.plus")
                                }
                                Divider()
                                Button {
                                    showMITMImport = true
                                } label: {
                                    Label("导入当前 MITM CA", systemImage: "checkmark.shield")
                                }
                            } label: {
                                Image(systemName: "plus")
                            }
                            .menuStyle(.borderlessButton)
                            .fixedSize()
                            .help("添加密钥或证书")
                        }
                        .padding(.horizontal, 16)
                        .padding(.vertical, 10)
                        Divider()
                    }
                    unlockedContent
                }
            } else {
                lockedView
            }
        }
        .onAppear {
            keystore.reloadFromKeychain()
            if !isUnlocked && !hasAttemptedInitialAuth {
                hasAttemptedInitialAuth = true
                authenticate()
            }
        }
        .onDisappear {
            toastModel.cancel()
        }
        .overlay(alignment: .top) {
            KeystoreToastOverlay(model: toastModel)
        }
        .sheet(item: $editorDraft) { draft in
            KeystoreEditorSheet(draft: draft) { saved in
                showBanner("已保存「\(saved.name)」到\(saved.storage.title)")
            }
        }
        .sheet(item: $batchImportDraft) { draft in
            KeystoreBatchImportSheet(draft: draft) { count, storage in
                showBanner("已导入 \(count) 条密钥到\(storage.title)")
            }
        }
        .sheet(isPresented: $showMITMImport) {
            MITMCAImportSheet { saved in
                showBanner("已导出 MITM CA 并保存到\(saved.storage.title)（\(saved.reference)）")
            }
        }
        .confirmationDialog(
            "删除「\(pendingDelete?.name ?? "")」？",
            isPresented: Binding(
                get: { pendingDelete != nil },
                set: { if !$0 { pendingDelete = nil } }
            ),
            titleVisibility: .visible
        ) {
            Button("删除", role: .destructive) {
                if let item = pendingDelete {
                    keystore.delete(item)
                    showBanner("已删除「\(item.name)」")
                }
                pendingDelete = nil
            }
            Button("取消", role: .cancel) {
                pendingDelete = nil
            }
        } message: {
            Text("删除后，配置中引用该条目的 keystore: 占位符将无法解析。")
        }

        if let onDismiss {
            content
                .sheetChrome(onCancel: onDismiss, cancelTitle: "关闭")
        } else {
            content
                .navigationTitle("密钥库")
                .navigationBarBackButtonHidden(true)
                .searchable(text: $searchText,
                            isPresented: $searchOpen,
                            placement: .toolbar,
                            prompt: Text("搜索名称 / 类型 / 备注"))
                .toolbar {
                    ToolbarItem(placement: .navigation) {
                        Button {
                            nav.back()
                        } label: {
                            Image(systemName: "chevron.backward")
                        }
                        .help("返回")
                    }
                    if isUnlocked {
                        ToolbarItem(placement: .automatic) {
                            Button {
                                isUnlocked = false
                                authError = nil
                            } label: {
                                Image(systemName: "lock")
                            }
                            .help("立即锁定密钥库")
                        }
                        ToolbarItem(placement: .primaryAction) {
                            Menu {
                                Button {
                                    editorDraft = KeystoreEditorDraft(
                                        existing: nil,
                                        initial: KeystoreItem(name: "", kind: .certificate, storage: .keystore, value: "")
                                    )
                                } label: {
                                    Label("新建密钥 / 证书", systemImage: "square.and.pencil")
                                }
                                Button {
                                    pickFilesForImport()
                                } label: {
                                    Label("从文件导入…", systemImage: "doc.badge.plus")
                                }
                                Divider()
                                Button {
                                    showMITMImport = true
                                } label: {
                                    Label("导入当前 MITM CA", systemImage: "checkmark.shield")
                                }
                            } label: {
                                Image(systemName: "plus")
                            }
                            .help("添加密钥或证书")
                        }
                    }
                }
        }
    }

    // MARK: - 锁定态（触控 ID / 面容 / 系统密码）

    private var lockedView: some View {
        VStack(spacing: 16) {
            Spacer()
            Image(systemName: "lock.shield.fill")
                .font(.system(size: 42, weight: .light))
                .foregroundStyle(.secondary)
            Text("密钥库已锁定")
                .font(.system(size: 16, weight: .semibold))
            Text("请使用触控 ID、面容或系统登录密码验证身份，以查看和管理证书与私钥。")
                .font(.system(size: 12))
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .frame(maxWidth: 340)

            if let authError, !authError.isEmpty {
                Text(authError)
                    .font(.system(size: 11))
                    .foregroundStyle(.orange)
                    .multilineTextAlignment(.center)
                    .frame(maxWidth: 340)
            }

            HStack(spacing: 10) {
                Button {
                    authenticate()
                } label: {
                    if isAuthenticating {
                        ProgressView().controlSize(.small)
                    } else {
                        Label("解锁密钥库", systemImage: "touchid")
                    }
                }
                .buttonStyle(.borderedProminent)
                .disabled(isAuthenticating)

                Button(onDismiss != nil ? "关闭" : "返回") {
                    if let onDismiss {
                        onDismiss()
                    } else {
                        nav.back()
                    }
                }
                .buttonStyle(.bordered)
            }
            Spacer()
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .padding(24)
    }

    private func authenticate() {
        guard !isAuthenticating else { return }
        isAuthenticating = true
        authError = nil

        let context = LAContext()
        context.localizedFallbackTitle = "使用密码"
        var error: NSError?
        let policy: LAPolicy = .deviceOwnerAuthentication

        guard context.canEvaluatePolicy(policy, error: &error) else {
            isAuthenticating = false
            authError = error?.localizedDescription ?? "当前设备无法进行身份验证"
            return
        }

        context.evaluatePolicy(policy, localizedReason: "验证身份以查看和管理 Flame 密钥库") { success, evalError in
            DispatchQueue.main.async {
                isAuthenticating = false
                if success {
                    isUnlocked = true
                    authError = nil
                } else if let laErr = evalError as? LAError,
                          laErr.code == .userCancel || laErr.code == .appCancel || laErr.code == .systemCancel {
                    authError = "已取消验证，点击下方按钮重试。"
                } else {
                    authError = evalError?.localizedDescription ?? "身份验证未通过"
                }
            }
        }
    }

    // MARK: - 已解锁内容（对齐代理 / 策略页卡片与分组）

    private var unlockedContent: some View {
        Group {
            if filteredItems.isEmpty {
                emptyState
            } else {
                ScrollView {
                    VStack(alignment: .leading, spacing: 24) {
                        ForEach(groupedByKind, id: \.kind) { bucket in
                            let key = "keystore-\(bucket.kind.rawValue)"
                            let folded = foldedSections.contains(key)
                            VStack(alignment: .leading, spacing: 12) {
                                TileSectionHeader(title: bucket.kind.title, count: bucket.items.count) {
                                    TileFoldButton(folded: folded) {
                                        withAnimation(.easeInOut(duration: 0.2)) {
                                            if folded { foldedSections.remove(key) } else { foldedSections.insert(key) }
                                        }
                                    }
                                }
                                TileFlow(minimumCardWidth: minimumCardWidth, folded: folded) {
                                    ForEach(bucket.items) { item in
                                        keystoreTileCard(item)
                                    }
                                }
                            }
                        }
                    }
                    .padding(.vertical, 16)
                    .padding(.horizontal, AppPageLayout.horizontalPadding)
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
                .scrollClipDisabled()
            }
        }
    }

    private func gradient(for kind: KeystoreKind) -> LinearGradient {
        switch kind {
        case .mitmCA: return MetricTileGradient.blue
        case .certificate: return MetricTileGradient.teal
        case .privateKey: return MetricTileGradient.orange
        case .secret: return MetricTileGradient.coral
        }
    }

    private func keystoreTileCard(_ item: KeystoreItem) -> some View {
        MetricTileCard(
            icon: item.kind.symbol,
            gradient: gradient(for: item.kind),
            title: item.name,
            topTrailing: {
                MetricTileUnitText(text: item.storage.title)
            },
            bottomLeading: {
                MetricTileCaptionText(text: item.note.isEmpty ? item.contentSummary : item.note)
            },
            bottomTrailing: {
                TileDisclosureArrow()
            }
        )
        .contentShape(RoundedRectangle(cornerRadius: AppCornerRadius.tile, style: .continuous))
        .onTapGesture {
            editorDraft = KeystoreEditorDraft(existing: item, initial: item)
        }
        .contextMenu {
            Button("编辑…") {
                editorDraft = KeystoreEditorDraft(existing: item, initial: item)
            }
            Button("复制引用（\(item.reference)）") {
                copyToPasteboard(item.reference)
                showBanner("已复制引用：\(item.reference)")
            }
            Divider()
            if item.storage == .keystore {
                Button("移动到配置文件") {
                    if let err = keystore.moveStorage(item, to: .profile) {
                        showBanner(err, isError: true)
                    } else {
                        showBanner("已将「\(item.name)」移动到配置文件")
                    }
                }
                .disabled(store.activeIsSubscription)
            } else {
                Button("移动到密钥库") {
                    if let err = keystore.moveStorage(item, to: .keystore) {
                        showBanner(err, isError: true)
                    } else {
                        showBanner("已将「\(item.name)」移动到密钥库")
                    }
                }
            }
            Divider()
            Button("删除", role: .destructive) {
                pendingDelete = item
            }
        }
    }

    private var emptyState: some View {
        VStack(spacing: 14) {
            Spacer()
            Image(systemName: "key.viewfinder")
                .font(.system(size: 38, weight: .light))
                .foregroundStyle(.secondary)
            Text(allItems.isEmpty ? "密钥库为空" : "没有匹配的密钥条目")
                .font(.system(size: 14, weight: .semibold))
            Text(allItems.isEmpty
                 ? "可将 MITM CA、OpenVPN 证书、SSH 私钥或口令以卡片形式保存，并按条目选择保存在密钥库或配置文件中。"
                 : "请尝试调整工具栏搜索关键词。")
                .font(.system(size: 11))
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .frame(maxWidth: 380)

            if allItems.isEmpty {
                HStack(spacing: 10) {
                    Button {
                        pickFilesForImport()
                    } label: {
                        Label("从文件导入…", systemImage: "doc.badge.plus")
                    }
                    .buttonStyle(.borderedProminent)

                    Button {
                        editorDraft = KeystoreEditorDraft(
                            existing: nil,
                            initial: KeystoreItem(name: "", kind: .certificate, storage: .keystore, value: "")
                        )
                    } label: {
                        Label("手动编辑添加", systemImage: "square.and.pencil")
                    }
                    .buttonStyle(.bordered)

                    Button {
                        showMITMImport = true
                    } label: {
                        Label("导入当前 MITM CA", systemImage: "checkmark.shield")
                    }
                    .buttonStyle(.bordered)
                }
            }
            Spacer()
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .padding(24)
    }

    private func pickFilesForImport() {
        let panel = NSOpenPanel()
        panel.title = "导入证书或密钥文件"
        panel.message = "支持 .p12 / .pfx / .ovpn / .pem / .crt / .key / SSH 私钥等"
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = true
        guard panel.runModal() == .OK else { return }

        var imported: [KeystoreItem] = []
        for url in panel.urls {
            guard let data = try? Data(contentsOf: url) else { continue }
            let items = KeystoreFileImporter.importFile(data: data, fileName: url.lastPathComponent, storage: .keystore)
            imported.append(contentsOf: items)
        }

        if imported.isEmpty {
            showBanner("未从所选文件中解析到有效证书或密钥内容", isError: true)
        } else if imported.count == 1 {
            editorDraft = KeystoreEditorDraft(existing: nil, initial: imported[0])
        } else {
            batchImportDraft = KeystoreBatchImportDraft(items: imported)
        }
    }

    private func showBanner(_ message: String, isError: Bool = false) {
        toastModel.show(succeeded: !isError, message: message)
    }

    private func copyToPasteboard(_ text: String) {
        let pb = NSPasteboard.general
        pb.clearContents()
        pb.setString(text, forType: .string)
    }
}

@MainActor
private final class KeystoreToastModel: ObservableObject {
    struct Toast: Equatable, Identifiable {
        let id = UUID()
        let succeeded: Bool
        let message: String
    }

    @Published var toast: Toast?
    private var dismissWork: DispatchWorkItem?

    func show(succeeded: Bool, message: String) {
        dismissWork?.cancel()
        let next = Toast(succeeded: succeeded, message: message)
        toast = next
        let work = DispatchWorkItem { [weak self] in
            guard let self, self.toast?.id == next.id else { return }
            self.toast = nil
        }
        dismissWork = work
        DispatchQueue.main.asyncAfter(deadline: .now() + (succeeded ? 2.6 : 4.0), execute: work)
    }

    func cancel() {
        dismissWork?.cancel()
        dismissWork = nil
    }
}

private struct KeystoreToastOverlay: View {
    @ObservedObject var model: KeystoreToastModel

    var body: some View {
        Group {
            if let toast = model.toast {
                HStack(spacing: 8) {
                    Image(systemName: toast.succeeded ? "checkmark.circle.fill" : "xmark.circle.fill")
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundStyle(toast.succeeded ? .green : .red)
                    Text(toast.message)
                        .font(.system(size: 12, weight: .medium))
                        .foregroundStyle(.primary)
                        .lineLimit(1)
                        .truncationMode(.tail)
                }
                .padding(.horizontal, 14)
                .padding(.vertical, 8)
                .glassEffect(.regular, in: Capsule())
                .shadow(color: .black.opacity(0.12), radius: 10, y: 4)
                .padding(.top, 10)
                .padding(.horizontal, 20)
                .transition(.move(edge: .top).combined(with: .opacity))
            }
        }
        .animation(.spring(duration: 0.32, bounce: 0.15), value: model.toast)
        .allowsHitTesting(false)
    }
}

struct KeystoreEditorDraft: Identifiable {
    let id = UUID()
    let existing: KeystoreItem?
    let initial: KeystoreItem
}

private struct KeystoreBatchImportDraft: Identifiable {
    let id = UUID()
    let items: [KeystoreItem]
}

struct KeystoreEditorSheet: View {
    let draft: KeystoreEditorDraft
    let onSaved: (KeystoreItem) -> Void

    @Environment(\.dismiss) private var dismiss
    @ObservedObject private var store = ProfileStore.shared

    @State private var name: String
    @State private var kind: KeystoreKind
    @State private var storage: KeystoreStorage
    @State private var value: String
    @State private var passphrase: String
    @State private var note: String
    @State private var errorMessage = ""

    init(draft: KeystoreEditorDraft, onSaved: @escaping (KeystoreItem) -> Void) {
        self.draft = draft
        self.onSaved = onSaved
        _name = State(initialValue: draft.initial.name)
        _kind = State(initialValue: draft.initial.kind)
        _storage = State(initialValue: draft.initial.storage)
        _value = State(initialValue: draft.initial.value)
        _passphrase = State(initialValue: draft.initial.passphrase)
        _note = State(initialValue: draft.initial.note)
    }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    TextField("名称", text: $name, prompt: Text("如 mitm-ca、ovpn-ca、ssh-main"))
                        .font(.system(size: 12, design: .monospaced))
                    Picker("类型", selection: $kind) {
                        ForEach(KeystoreKind.allCases, id: \.self) { k in
                            Label(k.title, systemImage: k.symbol).tag(k)
                        }
                    }
                    .pickerStyle(.menu)

                    Picker("保存位置", selection: $storage) {
                        ForEach(KeystoreStorage.allCases, id: \.self) { s in
                            Label(s.title, systemImage: s == .keystore ? "lock.shield" : "doc.text").tag(s)
                        }
                    }
                    .pickerStyle(.menu)
                } header: {
                    Text("基本信息")
                } footer: {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(storage.detail)
                        if storage == .profile && store.activeIsSubscription {
                            Text("当前激活的是订阅配置，无法写入配置文件，请改选「密钥库」。")
                                .foregroundStyle(.orange)
                        }
                    }
                    .font(.system(size: 10))
                    .foregroundStyle(.secondary)
                }

                Section {
                    HStack(spacing: 8) {
                        Button {
                            loadFromFile()
                        } label: {
                            Label("从文件读取…", systemImage: "folder")
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)

                        Button {
                            if let str = NSPasteboard.general.string(forType: .string), !str.isEmpty {
                                value = str
                            }
                        } label: {
                            Label("从剪贴板粘贴", systemImage: "doc.on.clipboard")
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)

                        Spacer()
                        Text("\(value.count) 字符")
                            .font(.system(size: 10))
                            .foregroundStyle(.secondary)
                    }

                    TextEditor(text: $value)
                        .font(.system(size: 11, design: .monospaced))
                        .frame(minHeight: 150)
                        .overlay(
                            RoundedRectangle(cornerRadius: 6)
                                .stroke(Color.secondary.opacity(0.25))
                        )

                    if kind.supportsPassphrase {
                        SecureField("口令", text: $passphrase, prompt: Text("可选，如 .p12 或加密 SSH 私钥密码"))
                            .font(.system(size: 12))
                    }

                    TextField("备注", text: $note, prompt: Text("可选"))
                        .font(.system(size: 12))
                } header: {
                    Text(kind == .mitmCA ? "PKCS#12 内容（Base64）" : "证书 / 密钥内容")
                }

                if !errorMessage.isEmpty {
                    Text(errorMessage)
                        .font(.system(size: 11))
                        .foregroundStyle(.red)
                }
            }
            .formStyle(.grouped)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("保存") {
                        save()
                    }
                    .keyboardShortcut(.defaultAction)
                    .disabled(storage == .profile && store.activeIsSubscription)
                }
            }
        }
        .frame(width: 520, height: 500)
    }

    private func loadFromFile() {
        let panel = NSOpenPanel()
        panel.title = "选择证书或密钥文件"
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        guard panel.runModal() == .OK, let url = panel.url,
              let data = try? Data(contentsOf: url) else { return }
        let items = KeystoreFileImporter.importFile(data: data, fileName: url.lastPathComponent, storage: storage)
        if let first = items.first {
            if name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                name = first.name
            }
            kind = first.kind
            value = first.value
            if note.isEmpty { note = first.note }
        }
    }

    private func save() {
        let item = KeystoreItem(
            name: name,
            kind: kind,
            storage: storage,
            value: value.trimmingCharacters(in: .whitespacesAndNewlines),
            passphrase: kind.supportsPassphrase ? passphrase : "",
            note: note.trimmingCharacters(in: .whitespacesAndNewlines)
        )
        if let err = KeystoreStore.shared.upsert(item, replacing: draft.existing) {
            errorMessage = err
            return
        }
        onSaved(item)
        dismiss()
    }
}

private struct KeystoreBatchImportSheet: View {
    let draft: KeystoreBatchImportDraft
    let onImported: (Int, KeystoreStorage) -> Void

    @Environment(\.dismiss) private var dismiss
    @ObservedObject private var store = ProfileStore.shared
    @State private var storage: KeystoreStorage = .keystore
    @State private var selectedIDs: Set<String>
    @State private var errorMessage = ""

    init(draft: KeystoreBatchImportDraft, onImported: @escaping (Int, KeystoreStorage) -> Void) {
        self.draft = draft
        self.onImported = onImported
        _selectedIDs = State(initialValue: Set(draft.items.map(\.name)))
    }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    Picker("保存位置", selection: $storage) {
                        ForEach(KeystoreStorage.allCases, id: \.self) { s in
                            Label(s.title, systemImage: s == .keystore ? "lock.shield" : "doc.text").tag(s)
                        }
                    }
                    .pickerStyle(.menu)
                } header: {
                    Text("批量导入（\(draft.items.count) 条）")
                } footer: {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(storage.detail)
                        if storage == .profile && store.activeIsSubscription {
                            Text("当前激活的是订阅配置，无法写入配置文件，请改选「密钥库」。")
                                .foregroundStyle(.orange)
                        }
                    }
                    .font(.system(size: 10))
                    .foregroundStyle(.secondary)
                }

                Section("识别到的条目") {
                    ForEach(draft.items, id: \.name) { item in
                        Toggle(isOn: Binding(
                            get: { selectedIDs.contains(item.name) },
                            set: { checked in
                                if checked { selectedIDs.insert(item.name) }
                                else { selectedIDs.remove(item.name) }
                            }
                        )) {
                            VStack(alignment: .leading, spacing: 2) {
                                HStack(spacing: 6) {
                                    Text(item.name)
                                        .font(.system(size: 12, weight: .medium, design: .monospaced))
                                    Text(item.kind.title)
                                        .font(.system(size: 10))
                                        .foregroundStyle(.secondary)
                                }
                                Text("\(item.contentSummary) · \(item.note)")
                                    .font(.system(size: 10))
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }
                }

                if !errorMessage.isEmpty {
                    Text(errorMessage)
                        .font(.system(size: 11))
                        .foregroundStyle(.red)
                }
            }
            .formStyle(.grouped)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("导入所选 (\(selectedIDs.count))") {
                        importSelected()
                    }
                    .keyboardShortcut(.defaultAction)
                    .disabled(selectedIDs.isEmpty || (storage == .profile && store.activeIsSubscription))
                }
            }
        }
        .frame(width: 500, height: 420)
    }

    private func importSelected() {
        var saved = 0
        for item in draft.items where selectedIDs.contains(item.name) {
            var copy = item
            copy.storage = storage
            if let err = KeystoreStore.shared.upsert(copy) {
                errorMessage = err
                return
            }
            saved += 1
        }
        onImported(saved, storage)
        dismiss()
    }
}

private struct MITMCAImportSheet: View {
    let onSaved: (KeystoreItem) -> Void

    @Environment(\.dismiss) private var dismiss
    @ObservedObject private var store = ProfileStore.shared
    @State private var name = "flame-mitm-ca"
    @State private var storage: KeystoreStorage = .keystore
    @State private var password = "flame"
    @State private var note = "Flame MITM 根证书（PKCS#12）"
    @State private var isExporting = false
    @State private var errorMessage = ""

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    TextField("名称", text: $name, prompt: Text("如 flame-mitm-ca"))
                        .font(.system(size: 12, design: .monospaced))
                    SecureField("保护密码", text: $password, prompt: Text("PKCS#12 导出密码"))
                        .font(.system(size: 12))
                    Picker("保存位置", selection: $storage) {
                        ForEach(KeystoreStorage.allCases, id: \.self) { s in
                            Label(s.title, systemImage: s == .keystore ? "lock.shield" : "doc.text").tag(s)
                        }
                    }
                    .pickerStyle(.menu)
                    TextField("备注", text: $note, prompt: Text("可选"))
                        .font(.system(size: 12))
                } header: {
                    Text("导出当前 MITM CA")
                } footer: {
                    Text(storage.detail)
                        .font(.system(size: 10))
                        .foregroundStyle(.secondary)
                }

                if !errorMessage.isEmpty {
                    Text(errorMessage)
                        .font(.system(size: 11))
                        .foregroundStyle(.red)
                }
            }
            .formStyle(.grouped)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button {
                        exportAndSave()
                    } label: {
                        if isExporting {
                            ProgressView().controlSize(.small)
                        } else {
                            Text("导出并保存")
                        }
                    }
                    .keyboardShortcut(.defaultAction)
                    .disabled(isExporting || name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || password.isEmpty || (storage == .profile && store.activeIsSubscription))
                }
            }
        }
        .frame(width: 440, height: 340)
    }

    private func exportAndSave() {
        isExporting = true
        errorMessage = ""
        MergedTunnel.exportMITMPKCS12(password: password) { result in
            DispatchQueue.main.async {
                isExporting = false
                switch result {
                case .success(let data):
                    let item = KeystoreItem(
                        name: name.trimmingCharacters(in: .whitespacesAndNewlines),
                        kind: .mitmCA,
                        storage: storage,
                        value: data.base64EncodedString(),
                        passphrase: password,
                        note: note.trimmingCharacters(in: .whitespacesAndNewlines)
                    )
                    if let err = KeystoreStore.shared.upsert(item) {
                        errorMessage = err
                        return
                    }
                    onSaved(item)
                    dismiss()
                case .failure(let err):
                    errorMessage = "导出 MITM CA 失败：\(err.localizedDescription)（请先连接隧道并确保已生成 CA）"
                }
            }
        }
    }
}
