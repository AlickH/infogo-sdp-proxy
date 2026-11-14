import SwiftUI

/// 配置编辑：一份配置就是一段 YAML。
///
/// 不再分「订阅配置 / 最终配置」两个 tab——那是把「我写的」和「合并后
/// 生效的」摆在一起对照用的，但每份配置本身就是一段文本，编辑时只需要
/// 一个编辑器。合并结果在概览页的配置面板里看。
///
/// 文本模式的配置可编辑；订阅模式的只读（每次更新都会被远端覆盖，
/// 允许改只会让人白改一遍），要改先「创建副本」。
struct ProfileSheet: View {
    @ObservedObject var model: AppModel
    @ObservedObject var store = ProfileStore.shared
    /// 要编辑的配置 id；nil 表示当前生效的那份
    var entryID: String? = nil
    @Environment(\.dismiss) private var dismiss

    @State private var text = ""
    @State private var problems: [String] = []
    @State private var fetching = false

    private var id: String { entryID ?? store.activeID }

    private var entry: ProfileEntry? {
        store.entries.first { $0.id == id }
    }

    private var editable: Bool { entry?.editableAsText ?? true }


    var body: some View {
        // macOS 的 sheet 没有标题栏：内容铺满，按钮交给系统放底部
        // （`.toolbar` 在 sheet 上由系统渲染到底部）。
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

            YAMLEditor(text: $text, isEditable: editable)
                .onChange(of: text) { _, _ in problems = store.validate(text) }
        }
        .sheetChrome(confirmTitle: editable ? "保存" : "完成",
                     onCancel: { dismiss() },
                     onConfirm: { save() },
                     actions: {
            if entry?.mode == .subscription {
                Button {
                    refresh()
                } label: {
                    Label(fetching ? "更新中…" : "更新订阅", systemImage: "arrow.clockwise")
                }
                .disabled(fetching)
            }
        })
        .frame(width: 780, height: 620)
        .onAppear {
            text = store.exportText(id) ?? ""
            problems = store.validate(text)
        }
    }

    private var titleText: String {
        let name = entry?.name ?? "配置"
        return entry?.mode == .subscription ? "\(name)（订阅）" : name
    }

    private func save() {
        guard editable else { dismiss(); return }
        _ = store.replace(text: text, profileID: id)
        if id == store.activeID { model.applyProfileChange() }
        dismiss()
    }

    private func refresh() {
        guard let e = entry else { return }
        fetching = true
        ProfileStore.shared.fetchSubscription(id: id) { ok in
            fetching = false
            guard ok else { return }
            text = ProfileStore.shared.exportText(id) ?? text
            problems = ProfileStore.shared.validate(text)
            if id == store.activeID { model.applyProfileChange() }
            _ = e
        }
    }
}
