import SwiftUI

/// 配置面板：以表单形式展示并编辑配置档案。
///
/// 不做「纯文本框」——那样用户既看不到每个代理有哪些字段，也不知道
/// 规则实际指向谁。这里把配置渲染成结构化界面：
///   - 代理：每个节点一张卡片，按类型列出全部字段
///   - 规则：按顺序列出，可增删改
/// 底部提供「原始 YAML」用于高级编辑与导入导出。
struct ProfileSheet: View {
    @ObservedObject var model: AppModel
    @ObservedObject var store = ProfileStore.shared
    /// 要编辑的配置 id；nil 表示当前生效的那份
    var entryID: String? = nil
    @Environment(\.dismiss) private var dismiss

    @State private var tab = Tab.subscription
    @State private var rawText = ""
    @State private var problems: [String] = []

    /// 两个 tab 都是 YAML 源文件样式：
    /// - 订阅配置：配置文件原文，可编辑
    /// - 最终配置：叠加订阅节点与本地追加后的结果，只读
    private enum Tab: String, CaseIterable {
        case subscription = "订阅配置"
        case effective = "最终配置"
    }

    var body: some View {
        VStack(spacing: 0) {
            header

            Picker("", selection: $tab) {
                ForEach(Tab.allCases, id: \.self) { Text($0.rawValue).tag($0) }
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .padding(.horizontal, 16).padding(.bottom, 8)

            if !problems.isEmpty {
                problemsBanner
            }

            switch tab {
            case .subscription:
                // 可编辑：它就是配置文件本身
                sourceEditor
            case .effective:
                // 只读：订阅展开 + 本地追加之后的最终结果
                effectiveView
            }
        }
        .frame(width: 620, height: 620)
        .onAppear {
            rawText = store.exportText(entryID ?? store.activeID) ?? store.text
            problems = store.validate(rawText)
        }
    }

    private var header: some View {
        HStack {
            Button { dismiss() } label: {
                Image(systemName: "xmark")
                    .font(.system(size: 12, weight: .semibold))
                    .frame(width: 26, height: 26)
                    .background(Color.secondary.opacity(0.15))
                    .clipShape(Circle())
            }
            .buttonStyle(.borderless)

            Spacer()
            Text("配置").font(.system(size: 13, weight: .semibold))
            Spacer()

            Button { save() } label: {
                Image(systemName: "checkmark")
                    .font(.system(size: 12, weight: .semibold))
                    .foregroundColor(.white)
                    .frame(width: 26, height: 26)
                    .background(Color.accentColor)
                    .clipShape(Circle())
            }
            .buttonStyle(.borderless)
        }
        .padding(.horizontal, 14).padding(.vertical, 10)
    }

    private var problemsBanner: some View {
        VStack(alignment: .leading, spacing: 3) {
            ForEach(problems.prefix(4), id: \.self) { p in
                HStack(alignment: .top, spacing: 5) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .font(.system(size: 9)).foregroundColor(.orange)
                    Text(p).font(.system(size: 10))
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
        }
        .padding(8)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color.orange.opacity(0.1))
        .padding(.horizontal, 16).padding(.bottom, 8)
    }

    // MARK: - YAML

    /// 订阅配置：可编辑的源文件
    private var sourceEditor: some View {
        TextEditor(text: $rawText)
            .font(.system(size: 11, design: .monospaced))
            .scrollContentBackground(.hidden)
            .background(Color(nsColor: .textBackgroundColor))
            .padding(.horizontal, 16)
            .onChange(of: rawText) { _, _ in problems = store.validate(rawText) }
    }

    /// 最终配置：订阅展开 + 本地追加后的结果，只读。
    /// 直接给 YAML 文本——用户想看的是「最终生效的配置长什么样」，
    /// 而不是再一层结构化渲染。
    private var effectiveView: some View {
        ScrollView {
            Text(ProfileYAML.serialize(store.effective))
                .font(.system(size: 11, design: .monospaced))
                .textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(16)
        }
        .background(Color(nsColor: .textBackgroundColor))
        .padding(.horizontal, 16)
    }

    // MARK: - 保存

    private func save() {
        // 「最终配置」是只读的派生结果，不回写
        guard tab == .subscription else { dismiss(); return }
        let ok = store.replace(text: rawText, profileID: entryID ?? store.activeID)
        guard ok else { return }
        model.applyProfileChange()
        dismiss()
    }
}
