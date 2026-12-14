import SwiftUI
import FlameShared

extension Notification.Name {
    /// 工具栏「+」请求新建扩展，由扩展页弹表单。
    static let addonCreateRequested = Notification.Name("flame.addon.createRequested")
}

/// 「扩展」页：管理叠加在主配置之上的 Addon。
///
/// 为什么需要扩展：订阅档案不能改（改了下次拉取就覆盖），但用户仍要加
/// 自己的节点和规则。扩展独立成文件（`addons/<id>.add`），与主配置解耦，
/// 换配置时继续生效。
///
/// 页面按分组分块展示，卡片尺寸与代理页一致（同一套 `TileFlow`）。
struct AddonsPane: View {
    let model: AppModel
    @ObservedObject var store = ProfileStore.shared

    @State private var editing: String?
    @State private var creating = false
    @State private var renaming: String?
    @State private var renameText = ""
    @State private var deleting: ProfileCatalog.AddonEntry?
    @State private var summaryCache: [String: (updatedAt: Date, summary: String)] = [:]
    @State private var summaryVersion: UInt64 = 0

    /// 与代理页取同一个宽度：两页的卡片大小要能对齐。
    private let minimumCardWidth: CGFloat = 210

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 24) {
                if store.addons.isEmpty {
                    TileSectionHeader(title: "扩展", count: 0) { EmptyView() }
                    Text("还没有扩展。扩展是一份叠加在主配置之上的配置："
                         + "同名的节点、策略组以它为准，其余内容追加。"
                         + "订阅配置不能直接改，用扩展来加自己的东西。")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(.vertical, 8)
                } else {
                    ForEach(groupedAddons, id: \.name) { section in
                        VStack(alignment: .leading, spacing: 12) {
                            TileSectionHeader(title: section.name,
                                              count: section.addons.count) {
                                EmptyView()
                            }
                            TileFlow(minimumCardWidth: minimumCardWidth,
                                     folded: false) {
                                ForEach(section.addons) { addon in
                                    card(addon)
                                }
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
        // 工具栏「+」通过通知进来：那边只负责按钮，状态归页面管。
        .onReceive(NotificationCenter.default.publisher(for: .addonCreateRequested)) { _ in
            creating = true
        }
        .sheet(isPresented: $creating) {
            AddonCreateSheet { name, group, content in
                if let entry = store.createAddon(name: name, group: group, content: content) {
                    store.setAddonEnabled(entry.id, true)
                    model.applyProfileChange()
                    creating = false
                    // 建完直接进编辑器，接着改细节。
                    editing = entry.id
                }
            } onCancel: {
                creating = false
            }
        }
        .sheet(item: Binding(
            get: { editing.map(NameBox.init) },
            set: { editing = $0?.name }
        )) { box in
            AddonEditorPage(addonID: box.name, model: model)
        }
        .sheet(item: Binding(
            get: { renaming.map(NameBox.init) },
            set: { renaming = $0?.name }
        )) { box in
            renameSheet(box.name)
        }
        .alert("删除扩展？",
               isPresented: Binding(
                   get: { deleting != nil },
                   set: { if !$0 { deleting = nil } }
               ),
               presenting: deleting) { addon in
            Button("删除", role: .destructive) {
                store.deleteAddon(addon.id)
                deleting = nil
            }
            Button("取消", role: .cancel) { deleting = nil }
        } message: { addon in
            Text("「\(addon.name)」的文件会被删除，无法撤销。")
        }
        .onAppear {
            refreshSummaries()
        }
        .onChange(of: store.addons) { _, _ in
            refreshSummaries()
        }
    }

    // MARK: - 分组

    /// 分组块。名字不叫 `Section`：那会遮蔽 SwiftUI 的 `Section`，
    /// 同一文件里 `Form { Section { … } }` 会被解析成这个类型。
    private struct GroupBlock {
        let name: String
        let addons: [ProfileCatalog.AddonEntry]
    }

    /// 按分组分块。「未分组」固定排最前，其余按名字排，顺序稳定。
    private var groupedAddons: [GroupBlock] {
        var buckets: [String: [ProfileCatalog.AddonEntry]] = [:]
        for addon in store.addons {
            buckets[addon.effectiveGroup, default: []].append(addon)
        }
        var names = buckets.keys.sorted()
        if let i = names.firstIndex(of: ProfileCatalog.AddonEntry.ungroupedName) {
            names.insert(names.remove(at: i), at: 0)
        }
        return names.map { GroupBlock(name: $0, addons: buckets[$0] ?? []) }
    }

    // MARK: - 卡片

    private func card(_ addon: ProfileCatalog.AddonEntry) -> some View {
        let summary = summaryCache[addon.id]?.summary ?? ""
        return MetricTileCard(
            icon: "puzzlepiece.extension",
            gradient: addon.enabled ? MetricTileGradient.teal : MetricTileGradient.orange,
            title: addon.name,
            topTrailing: {
                MetricTileUnitText(text: addon.enabled ? "已启用" : "已禁用")
            },
            bottomLeading: {
                MetricTileCaptionText(text: summary)
            },
            bottomTrailing: {
                Toggle("", isOn: Binding(
                    get: { addon.enabled },
                    set: { store.setAddonEnabled(addon.id, $0) }
                ))
                .labelsHidden()
                .toggleStyle(.switch)
                .controlSize(.mini)
            }
        )
        // 禁用的整张卡淡下去：一眼分出生效与否，而不是只靠一个小开关。
        .opacity(addon.enabled ? 1 : 0.55)
        .contentShape(RoundedRectangle(cornerRadius: AppCornerRadius.tile, style: .continuous))
        .onTapGesture { editing = addon.id }
        .contextMenu {
            Button("编辑…") { editing = addon.id }
            Button(addon.enabled ? "禁用" : "启用") {
                store.setAddonEnabled(addon.id, !addon.enabled)
            }
            Button("重命名…") {
                renameText = addon.name
                renaming = addon.id
            }
            moveMenu(addon)
            Divider()
            Button("删除", role: .destructive) { deleting = addon }
        }
    }

    /// 改分组。现有的组列出来，也可以直接输入新组名。
    private func moveMenu(_ addon: ProfileCatalog.AddonEntry) -> some View {
        Menu("移动到分组") {
            ForEach(store.addonGroups, id: \.self) { name in
                Button {
                    store.setAddonGroup(addon.id, name)
                } label: {
                    if name == addon.effectiveGroup {
                        Label(name, systemImage: "checkmark")
                    } else {
                        Text(name)
                    }
                }
            }
        }
    }

    private func renameSheet(_ id: String) -> some View {
        VStack(spacing: 0) {
            Form(content: {
                Section(content: {
                    TextField("名称", text: $renameText)
                        .font(.system(size: 12))
                    Text("仅修改显示名称，不影响配置内容。")
                        .font(.system(size: 10))
                        .foregroundStyle(.secondary)
                })
            })
            .formStyle(.grouped)
        }
        .sheetChrome(confirmTitle: "重命名",
                     onCancel: { renaming = nil },
                     onConfirm: {
                         store.renameAddon(id, to: renameText)
                         renaming = nil
                     })
        .frame(width: 400, height: 200)
    }

    /// 卡片上的内容摘要：节点 / 组 / 规则各几条。
    private static func summarize(_ text: String) -> String {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return "空扩展" }
        let p = ProfileCodec.parse(trimmed)
        var parts: [String] = []
        if !p.proxies.isEmpty { parts.append("\(p.proxies.count) 节点") }
        if !p.proxyGroups.isEmpty { parts.append("\(p.proxyGroups.count) 策略组") }
        if !p.rules.isEmpty { parts.append("\(p.rules.count) 规则") }
        return parts.isEmpty ? "空扩展" : parts.joined(separator: " · ")
    }

    private func refreshSummaries() {
        let addons = store.addons
        let stale = addons.filter { entry in
            summaryCache[entry.id]?.updatedAt != entry.updatedAt
        }
        guard !stale.isEmpty else { return }
        summaryVersion &+= 1
        let version = summaryVersion
        DispatchQueue.global(qos: .utility).async {
            var updates: [(String, Date, String)] = []
            updates.reserveCapacity(stale.count)
            for entry in stale {
                let text = ProfileCatalog.readAddon(entry.id) ?? ""
                updates.append((entry.id, entry.updatedAt, Self.summarize(text)))
            }
            DispatchQueue.main.async {
                guard summaryVersion == version else { return }
                for (id, updatedAt, summary) in updates {
                    summaryCache[id] = (updatedAt, summary)
                }
            }
        }
    }

    private struct NameBox: Identifiable {
        let name: String
        var id: String { name }
    }
}

// MARK: - 新建扩展

/// 新建扩展的表单：填名称、选分组、写内容。
///
/// **保存后才出现在列表里**：在此之前不落盘，取消就什么都不留。之前是
/// 点了「+」直接建一份空扩展再进编辑器，导致取消后列表里留一堆空壳。
struct AddonCreateSheet: View {
    let onSave: (String, String, String) -> Void
    let onCancel: () -> Void

    @State private var name = "新扩展"
    @State private var group = ProfileCatalog.AddonEntry.ungroupedName
    @State private var text = ""
    @State private var customGroup = ""
    @State private var problems: [String] = []
    @State private var isSurgeFormat = true
    @State private var validateTask: Task<Void, Never>?

    @ObservedObject private var store = ProfileStore.shared

    private var resolvedGroup: String {
        let trimmed = customGroup.trimmingCharacters(in: .whitespaces)
        return trimmed.isEmpty ? group : trimmed
    }

    var body: some View {
        VStack(spacing: 0) {
            Form {
                Section {
                    TextField("名称", text: $name)
                        .font(.system(size: 12))
                }
                Section {
                    Picker("分组", selection: $group) {
                        ForEach(store.addonGroups, id: \.self) { Text($0).tag($0) }
                    }
                    TextField("新建分组（留空则用上面的）", text: $customGroup)
                        .font(.system(size: 12))
                }
                if !problems.isEmpty {
                    Section {
                        Text(problems.first ?? "")
                            .font(.system(size: 10))
                            .foregroundStyle(.orange)
                    }
                }
            }
            .formStyle(.grouped)
            .frame(height: 200)

            Divider()

            VStack(alignment: .leading, spacing: 0) {
                HStack(spacing: 5) {
                    Image(systemName: "doc.text")
                        .font(.system(size: 10))
                    Text("内容（\(isSurgeFormat ? "Flame 配置格式" : "保存时将自动转换")）")
                        .font(.system(size: 11, weight: .semibold))
                    Spacer()
                }
                .foregroundStyle(.secondary)
                .padding(.horizontal, 12)
                .padding(.vertical, 6)
                YAMLEditor(text: $text, isEditable: true, topInset: 0)
                    .onChange(of: text) { _, newText in
                        validateTask?.cancel()
                        validateTask = Task {
                            try? await Task.sleep(for: .milliseconds(250))
                            guard !Task.isCancelled else { return }
                            let nextProblems = store.validate(newText)
                            let nextSurge = ProfileCodec.detectFormat(newText) == .surge
                            problems = nextProblems
                            isSurgeFormat = nextSurge
                        }
                    }
            }
        }
        .sheetChrome(confirmTitle: "创建",
                     onCancel: onCancel,
                     onConfirm: {
                         onSave(name, resolvedGroup, text)
                     })
        .frame(width: 720, height: 620)
        .onAppear {
            text = ProfileCodec.serialize(Profile(), format: .surge)
            isSurgeFormat = true
        }
        .onDisappear {
            validateTask?.cancel()
        }
    }
}

// MARK: - 扩展编辑器

/// 扩展的编辑器。与主配置共用同一个 `YAMLEditor`，只换数据源。
struct AddonEditorPage: View {
    let addonID: String
    let model: AppModel
    @ObservedObject var store = ProfileStore.shared
    @Environment(\.dismiss) private var dismiss

    @State private var text = ""
    @State private var savedText = ""
    @State private var problems: [String] = []
    @State private var confirmingDiscard = false
    @State private var validateTask: Task<Void, Never>?

    private var hasUnsavedChanges: Bool { text != savedText }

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
                .padding(.horizontal, 16)
                .padding(.vertical, 6)
                Divider()
            }
            YAMLEditor(text: $text, isEditable: true, topInset: problems.isEmpty ? 44 : 0)
                .onChange(of: text) { _, newText in
                    validateTask?.cancel()
                    validateTask = Task {
                        try? await Task.sleep(for: .milliseconds(250))
                        guard !Task.isCancelled else { return }
                        problems = store.validate(newText)
                    }
                }
                .ignoresSafeArea(edges: problems.isEmpty ? .top : [])
        }
        .navigationTitle(addonName + (hasUnsavedChanges ? " •" : ""))
        .navigationBarBackButtonHidden(true)
        .toolbar {
            ToolbarItem(placement: .navigation) {
                Button {
                    if hasUnsavedChanges { confirmingDiscard = true } else { dismiss() }
                } label: {
                    Image(systemName: "chevron.backward")
                }
                .help("返回")
            }
            ToolbarItem(placement: .primaryAction) {
                Button {
                    store.saveAddonText(addonID, text: text)
                    savedText = text
                    model.applyProfileChange()
                } label: {
                    Image(systemName: "checkmark")
                }
                .buttonStyle(.borderedProminent)
                .tint(Color(nsColor: .controlAccentColor))
                .backgroundStyle(.quaternary)
                .help(hasUnsavedChanges ? "保存（⌘S）" : "没有未保存的改动")
                .disabled(!hasUnsavedChanges)
                .keyboardShortcut("s", modifiers: .command)
                .opacity(hasUnsavedChanges ? 1 : 0.45)
            }
        }
        .onAppear {
            text = store.addonText(addonID)
            savedText = text
            problems = store.validate(text)
        }
        .onDisappear {
            validateTask?.cancel()
        }
        .confirmationDialog("有未保存的改动", isPresented: $confirmingDiscard) {
            Button("保存并返回") {
                store.saveAddonText(addonID, text: text)
                model.applyProfileChange()
                dismiss()
            }
            Button("丢弃改动", role: .destructive) { dismiss() }
            Button("取消", role: .cancel) {}
        } message: {
            Text("返回后这些改动会丢失。")
        }
    }

    private var addonName: String {
        store.addons.first { $0.id == addonID }?.name ?? "扩展"
    }
}
