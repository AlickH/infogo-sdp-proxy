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
    /// 编辑用的副本：**只含配置文件的原始字段**，不含运行时值。
    /// 保存时直接序列化它——不需要再和什么对比。
    @State private var draft = Profile()
    /// 显示用的合并视图：字段值可能来自运行时（endpoint、密钥等）。
    /// 只读，用于告诉用户「实际生效的是什么」。
    @State private var merged = Profile()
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
            // draft 只放配置文件里的内容；merged 负责展示实际生效值。
            // 混在一起的后果很实际：运行时注入的 privateKey 在保存时
            // 会被当成「用户新填的字段」写进配置文件，把服务端下发的
            // 值固化下来，之后轮换密钥就失效了。
            draft = store.profile
            merged = store.mergedProfile()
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
                // 新增入口。类型按协议族分组，与 Profile.Proxy.typeGroups
                // 一致；那里也是 MergedProvider.engineKind 的展示镜像。
                Menu {
                    ForEach(Profile.Proxy.typeGroups, id: \.0) { group in
                        Section(group.0) {
                            ForEach(group.1, id: \.0) { item in
                                Button(item.1) { addProxy(type: item.0, label: item.1) }
                            }
                        }
                    }
                } label: {
                    Label("添加代理", systemImage: "plus")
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

    /// 新增一个代理。名字自动取成不重复的，用户改字段即可。
    private func addProxy(type: String, label: String) {
        var base = label
        var n = 1
        while draft.proxies.contains(where: { $0.name == base }) {
            n += 1
            base = "\(label) \(n)"
        }
        // 预填常用默认值，减少手工输入。端口按协议给常见值。
        var fields: [String: String] = [:]
        switch type {
        case "socks5", "socks5-tls": fields["port"] = "1080"
        case "http":                 fields["port"] = "8080"
        case "https", "trojan", "vmess", "vless", "tuic",
             "hysteria", "hysteria2", "anytls", "masque": fields["port"] = "443"
        case "ss", "shadowsocks":    fields["port"] = "8388"
        case "ssh":                  fields["port"] = "22"
        default:                     break
        }
        draft.proxies.append(Profile.Proxy(name: base, type: type, fields: fields))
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
                Button {
                    draft.proxies.removeAll { $0.id == proxy.wrappedValue.id }
                } label: {
                    Image(systemName: "minus.circle")
                }
                .buttonStyle(.borderless)
                .help("删除这个代理")
            }
            ForEach(schema) { field in
                let runtimeValue = merged.proxies
                    .first { $0.name == proxy.wrappedValue.name }?
                    .fields[field.key] ?? ""
                HStack(spacing: 8) {
                    Text(field.label)
                        .font(.system(size: 10)).foregroundStyle(.secondary)
                        .frame(width: 72, alignment: .leading)
                    // 显示：用户填过就用用户的，否则显示运行时值（灰字提示）。
                    // 编辑：写入 draft，只有用户真的改了才会进配置文件。
                    TextField(runtimeValue.isEmpty ? field.hint : runtimeValue,
                              text: Binding(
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
            // draft 从一开始就只含配置文件的内容，直接序列化即可。
            // 不再需要「与原始值对比」——那个做法无法区分「原本没有这个
            // 字段」和「用户新填了它」，会把运行时注入的值一并写进文件。
            text = ProfileYAML.serialize(draft)
        } else {
            text = rawText
        }
        store.replace(text: text)
        model.applyProfileChange()
        dismiss()
    }
}
