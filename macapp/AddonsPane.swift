import SwiftUI

/// 「扩展」页：管理叠加在主配置之上的 Addon。
///
/// 为什么需要扩展：订阅档案不能改（改了下次拉取就覆盖），但用户仍要加
/// 自己的节点和规则。扩展独立成文件（`addons/<id>.add`），与主配置解耦，
/// 换配置时继续生效。
///
/// 页面上只做管理：新建、启用/禁用、改名、删除、进入编辑器。内容编辑在
/// `AddonEditorPage` 里，与主配置共用同一个分段语法。
struct AddonsPane: View {
    @ObservedObject var model: AppModel
    @ObservedObject var store = ProfileStore.shared

    @State private var editing: String?
    @State private var renaming: String?
    @State private var renameText = ""
    @State private var deleting: ProfileCatalog.AddonEntry?

    private let minimumCardWidth: CGFloat = 300

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                TileSectionHeader(title: "扩展", count: store.addons.count) {
                    EmptyView()
                }

                if store.addons.isEmpty {
                    Text("还没有扩展。扩展是一份叠加在主配置之上的配置："
                         + "同名的节点、策略组以它为准，其余内容追加。"
                         + "订阅配置不能直接改，用扩展来加自己的东西。")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(.vertical, 8)
                } else {
                    TileFlow(minimumCardWidth: minimumCardWidth, folded: false) {
                        ForEach(store.addons) { addon in
                            card(addon)
                        }
                    }
                }
            }
            .padding(.vertical, 16)
            .padding(.horizontal, AppPageLayout.horizontalPadding)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .scrollClipDisabled()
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
    }

    private func card(_ addon: ProfileCatalog.AddonEntry) -> some View {
        // 内容摘要：让用户不用点进去就知道这个扩展里有什么。
        let summary = Self.summarize(store.addonText(addon.id))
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
        // 禁用的扩展整张卡淡下去：一眼能分出生效与否，而不是只靠一个小开关。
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
            Divider()
            Button("删除", role: .destructive) { deleting = addon }
        }
    }

    private func renameSheet(_ id: String) -> some View {
        Form {
            Section {
                TextField("名称", text: $renameText)
                    .font(.system(size: 12))
            } footer: {
                Text("只改显示名，文件名（\(id).add）不变。")
                    .font(.system(size: 10))
                    .foregroundStyle(.secondary)
            }
        }
        .formStyle(.grouped)
        .sheetChrome(confirmTitle: "重命名",
                     onCancel: { renaming = nil },
                     onConfirm: {
                         store.renameAddon(id, to: renameText)
                         renaming = nil
                     })
        .frame(width: 400, height: 180)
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

    private struct NameBox: Identifiable {
        let name: String
        var id: String { name }
    }
}

/// 扩展的编辑器。与主配置共用同一个 `YAMLEditor`，只换数据源。
struct AddonEditorPage: View {
    let addonID: String
    @ObservedObject var model: AppModel
    @ObservedObject var store = ProfileStore.shared
    @ObservedObject var nav: Navigation = Navigation()
    @Environment(\.dismiss) private var dismiss

    @State private var text = ""
    @State private var savedText = ""
    @State private var problems: [String] = []
    @State private var confirmingDiscard = false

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
            YAMLEditor(text: $text, isEditable: true, topInset: 44)
                .onChange(of: text) { _, _ in problems = store.validate(text) }
                .ignoresSafeArea(edges: .top)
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
