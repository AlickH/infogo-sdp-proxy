import SwiftUI
import AppKit

/// 配置列表：多份配置档案的切换与管理。
///
/// 交互对齐「系统设置」：
/// - 单击某行切换为当前配置
/// - 右键：重命名 / 在文本模式中编辑 / 创建副本 / 导出
/// - 右上角：新建 / 订阅 / 导入
struct ProfileListSheet: View {
    @ObservedObject var model: AppModel
    @ObservedObject var store = ProfileStore.shared
    @Environment(\.dismiss) private var dismiss

    @State private var renaming: String?
    @State private var renameText = ""
    @State private var showRename = false
    @State private var showNew = false
    @State private var showSubscribe = false
    @State private var newName = ""
    @State private var newURL = ""
    @State private var editingID: String?

    var body: some View {
        VStack(spacing: 0) {
            header
            Form {
                Section {
                    ForEach(store.entries) { e in
                        row(e)
                    }
                } footer: {
                    Text("单击切换为当前配置。右键更多操作。")
                }
            }
            .formStyle(.grouped)
        }
        .frame(width: 560, height: 480)        .sheet(isPresented: $showRename) { renameSheet }
        .sheet(isPresented: $showNew) { newSheet }
        .sheet(isPresented: $showSubscribe) { subscribeSheet }
        .sheet(item: Binding(
            get: { editingID.map(NameBox.init) },
            set: { editingID = $0?.name }
        )) { box in
            // 复用已有的配置面板：订阅配置 / 最终配置 两页 YAML
            ProfileSheet(model: model, entryID: box.name)
        }
    }

    private struct NameBox: Identifiable {
        let name: String
        var id: String { name }
    }

    /// 标题栏：左关闭 / 中标题 / 右上角一个「+」菜单。
    /// 三个入口收进菜单——摊平成一排按钮既占地方，也不像系统做法。
    private var header: some View {
        // 注意：必须显式写 onConfirm: nil 并用具名 trailing 参数。
        // 用尾随闭包写法时，Swift 会把闭包绑到 onConfirm（单表达式闭包
        // 可隐式丢弃返回值转成 Void），于是渲染出对号而不是「+」菜单。
        sheetHeader("配置列表",
                    onCancel: { dismiss() },
                    onConfirm: nil,
                    trailing: {
                        glassCircleMenu("plus", help: "添加配置") {
                            Button {
                                newName = ""; showNew = true
                            } label: {
                                Label("新建配置", systemImage: "plus")
                                    .labelStyle(.titleAndIcon)
                            }
                            Button {
                                newName = ""; newURL = ""; showSubscribe = true
                            } label: {
                                Label("订阅配置", systemImage: "link")
                                    .labelStyle(.titleAndIcon)
                            }
                            Divider()
                            Button {
                                importFile()
                            } label: {
                                Label("导入配置", systemImage: "square.and.arrow.down")
                                    .labelStyle(.titleAndIcon)
                            }
                        }
                    })
    }

    // MARK: - 行

    private func row(_ e: ProfileEntry) -> some View {
        Button {
            if store.switchTo(e.id) {
                model.applyProfileChange()
            }
        } label: {
            HStack(spacing: 10) {
                Image(systemName: e.id == store.activeID
                      ? "checkmark.circle.fill" : "circle")
                    .foregroundStyle(e.id == store.activeID ? Color.accentColor : .secondary)
                    .frame(width: 18)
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
            }
            .contentShape(Rectangle())
            .padding(.vertical, 2)
        }
        .buttonStyle(.plain)
        .contextMenu {
            // 用带 systemImage 的 Button 重载：Label 在 contextMenu 里
            // 会被降级成纯文本，菜单项前面的图标会丢。
            Button("重命名", systemImage: "pencil") {
                renaming = e.id
                renameText = e.name
                showRename = true
            }
            // 订阅配置每次更新都会被远端覆盖，改了也白改，所以只能查看
            Button(e.editableAsText ? "文本模式编辑" : "文本模式查看",
                   systemImage: e.editableAsText ? "square.and.pencil" : "eye") {
                editingID = e.id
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

    private func subtitle(_ e: ProfileEntry) -> String {
        let f = DateFormatter()
        f.dateFormat = "yyyy-MM-dd HH:mm"
        var parts = [f.string(from: e.updatedAt)]
        if e.mode == .subscription, !e.url.isEmpty { parts.append("订阅源") }
        if e.id == store.activeID { parts.append("当前生效") }
        return parts.joined(separator: " · ")
    }

    // MARK: - 重命名

    private var renameSheet: some View {
        VStack(spacing: 0) {
            sheetHeader("重命名配置", onCancel: { showRename = false },
                        onConfirm: {
                            if let id = renaming {
                                store.renameProfile(id, to: renameText)
                            }
                            showRename = false
                        })
            Form {
                TextField("名称", text: $renameText)
                    .font(.system(size: 12))
            }
            .formStyle(.grouped)
        }
        .frame(width: 420, height: 200)
    }

    // MARK: - 新建

    private var newSheet: some View {
        VStack(spacing: 0) {
            sheetHeader("新建配置", onCancel: { showNew = false },
                        onConfirm: {
                            let name = newName.isEmpty ? "新配置" : newName
                            if let e = store.createProfile(name: name) {
                                if store.switchTo(e.id) { model.applyProfileChange() }
                                // 建完直接进编辑器：新建的配置下一步必然要写字
                                editingID = e.id
                            }
                            showNew = false
                        })
            Form {
                TextField("名称", text: $newName)
                    .font(.system(size: 12))
            }
            .formStyle(.grouped)
        }
        .frame(width: 420, height: 200)
    }

    // MARK: - 订阅

    private var subscribeSheet: some View {
        VStack(spacing: 0) {
            sheetHeader("订阅配置", onCancel: { showSubscribe = false },
                        onConfirm: {
                            let name = newName.isEmpty ? "订阅配置" : newName
                            if let e = store.createProfile(name: name, mode: .subscription,
                                                           url: newURL) {
                                if store.switchTo(e.id) { model.applyProfileChange() }
                                // 立刻拉一次：空配置没有任何意义
                                store.fetchSubscription(id: e.id) { _ in
                                    DispatchQueue.main.async { model.applyProfileChange() }
                                }
                            }
                            showSubscribe = false
                        })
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
        }
        .frame(width: 480, height: 260)
    }

    // MARK: - 导入 / 导出

    private func importFile() {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [.yaml, .plainText, .data]
        panel.allowsMultipleSelection = false
        panel.message = "选择要导入的配置（YAML）"
        guard panel.runModal() == .OK, let url = panel.url,
              let raw = try? String(contentsOf: url, encoding: .utf8) else { return }
        let name = url.deletingPathExtension().lastPathComponent
        if let e = store.importProfile(text: raw, name: name) {
            if store.switchTo(e.id) { model.applyProfileChange() }
        }
    }

    private func export(_ e: ProfileEntry) {
        guard let text = store.exportText(e.id) else { return }
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "\(e.name).yaml"
        panel.allowedContentTypes = [.yaml]
        guard panel.runModal() == .OK, let url = panel.url else { return }
        try? text.write(to: url, atomically: true, encoding: .utf8)
    }
}
