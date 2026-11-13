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
    @Environment(\.dismiss) private var dismiss

    @State private var tab = Tab.structured
    @State private var draft = Profile()
    @State private var rawText = ""
    @State private var problems: [String] = []

    private enum Tab: String, CaseIterable {
        case structured = "表单"
        case raw = "YAML"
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

            if tab == .structured {
                structuredView
            } else {
                rawView
            }
        }
        .frame(width: 620, height: 620)
        .onAppear {
            draft = store.mergedProfile()
            rawText = store.text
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

    // MARK: - 结构化

    private var structuredView: some View {
        Form {
            Section {
                ForEach($draft.proxies) { $proxy in
                    proxyCard($proxy)
                }
            } header: {
                Text("代理")
            } footer: {
                Text("每个代理对应一个出口。规则里用名字引用。")
                    .foregroundStyle(.secondary)
            }

            Section {
                ForEach(Array(draft.rules.enumerated()), id: \.offset) { idx, rule in
                    HStack(spacing: 8) {
                        Text("\(idx + 1).")
                            .font(.system(size: 10)).foregroundStyle(.secondary)
                            .frame(width: 20, alignment: .trailing)
                        TextField("", text: Binding(
                            get: { rule },
                            set: { draft.rules[idx] = $0 }
                        ))
                        .font(.system(size: 11, design: .monospaced))
                        .textFieldStyle(.plain)
                        Button {
                            draft.rules.remove(at: idx)
                        } label: {
                            Image(systemName: "minus.circle")
                        }
                        .buttonStyle(.borderless)
                    }
                }
                Button {
                    draft.rules.insert("DOMAIN-SUFFIX,example.com,DIRECT", at: 0)
                } label: {
                    Label("添加规则", systemImage: "plus")
                }
            } header: {
                Text("规则")
            } footer: {
                Text("按顺序匹配，首条命中。格式：TYPE,值,策略。MATCH 是兜底。")
                    .foregroundStyle(.secondary)
            }
        }
        .formStyle(.grouped)
        .scrollContentBackground(.hidden)
    }

    private func proxyCard(_ proxy: Binding<Profile.Proxy>) -> some View {
        let schema = Profile.Proxy.schema(for: proxy.wrappedValue.type)
        return VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 6) {
                Text(proxy.wrappedValue.name)
                    .font(.system(size: 12, weight: .medium))
                Text(proxy.wrappedValue.type)
                    .font(.system(size: 9)).foregroundStyle(.secondary)
                    .padding(.horizontal, 5).padding(.vertical, 1)
                    .background(Color.secondary.opacity(0.12))
                    .clipShape(RoundedRectangle(cornerRadius: 3))
                Spacer()
            }
            ForEach(schema) { field in
                HStack(spacing: 8) {
                    Text(field.label)
                        .font(.system(size: 10)).foregroundStyle(.secondary)
                        .frame(width: 72, alignment: .leading)
                    TextField(field.hint, text: Binding(
                        get: { proxy.wrappedValue.fields[field.key] ?? "" },
                        set: { proxy.wrappedValue.fields[field.key] = $0 }
                    ))
                    .font(.system(size: 11, design: .monospaced))
                    .textFieldStyle(.roundedBorder)
                }
            }
        }
        .padding(.vertical, 4)
    }

    // MARK: - YAML

    private var rawView: some View {
        TextEditor(text: $rawText)
            .font(.system(size: 11, design: .monospaced))
            .scrollContentBackground(.hidden)
            .background(Color(nsColor: .textBackgroundColor))
            .padding(.horizontal, 16)
            .onChange(of: rawText) { _, _ in problems = store.validate(rawText) }
    }

    // MARK: - 保存

    private func save() {
        let text: String
        if tab == .structured {
            // 只把**用户在表单里改过**的字段写回配置文件。
            //
            // draft 是合并了运行时值的副本（endpoint、112 条网段、
            // 密钥都在里面）。若整个写回，配置文件会被运行时状态灌满，
            // 之后服务端下发的东西变了、文件里还留着旧值，反而更难排查。
            // 这些字段本来就该由各自的流程维护。
            let original = store.profile
            var out = draft
            for i in out.proxies.indices {
                let name = out.proxies[i].name
                let before = original.proxies.first { $0.name == name }?.fields ?? [:]
                var fields: [String: String] = [:]
                for (k, v) in out.proxies[i].fields where before[k] != v {
                    fields[k] = v
                }
                out.proxies[i].fields = fields
            }
            text = ProfileYAML.serialize(out)
        } else {
            text = rawText
        }
        store.replace(text: text)
        model.applyProfileChange()
        dismiss()
    }
}
