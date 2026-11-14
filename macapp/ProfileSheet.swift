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

    /// 悬浮标题栏占用的高度（含问题提示行），内容据此内缩
    private var headerHeight: CGFloat {
        52 + (problems.isEmpty ? 0 : 22)
    }

    var body: some View {
        // 标题栏悬浮在编辑器之上：内容向上滚动时会从它下面滑过，
        // 配合半透明材质就是 macOS 那个「滚动遮罩」效果。
        // 用 VStack 上下分栏的话，内容永远滑不到标题栏下面，没有这层遮罩。
        ZStack(alignment: .top) {
            YAMLEditor(text: $text, isEditable: editable, topInset: headerHeight)
                .onChange(of: text) { _, _ in problems = store.validate(text) }

            VStack(spacing: 0) {
                sheetHeader(titleText, onCancel: { dismiss() }, onConfirm: { save() }) {
                    if entry?.mode == .subscription {
                        glassCircleButton("arrow.clockwise",
                                          help: fetching ? "更新中…" : "更新订阅") {
                            refresh()
                        }
                        .disabled(fetching)
                    }
                }
                .background {
                    if SnapshotMode.on {
                        // 出图模式：材质由窗口服务器合成，进程内渲染拿不到
                        Color(nsColor: .windowBackgroundColor)
                    } else {
                        VisualEffectBackground(material: .headerView)
                    }
                }

                if !problems.isEmpty {
                    HStack(spacing: 4) {
                        Image(systemName: "exclamationmark.triangle.fill")
                        Text(problems.first ?? "").lineLimit(1)
                        Spacer()
                    }
                    .font(.system(size: 10))
                    .foregroundStyle(.orange)
                    .padding(.horizontal, 16).padding(.vertical, 4)
                    .background {
                        if SnapshotMode.on { Color(nsColor: .windowBackgroundColor) }
                        else { VisualEffectBackground(material: .headerView) }
                    }
                }
                Spacer(minLength: 0)
            }
        }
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
