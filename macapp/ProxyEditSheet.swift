import SwiftUI

/// 代理节点的参数表单。
///
/// 结构参考 Surge：名称 / 代理类型 / 服务器信息 / 选项，四段分开。
/// 字段由 `Profile.Proxy.schema(for:)` 决定，placeholder 只提示「必填/可选」
/// 或该字段的格式；布尔项一律用开关，不让用户手打 true / false。
struct ProxyEditSheet: View {
    let type: String
    var existingName: String?

    @ObservedObject var store = ProfileStore.shared
    @Environment(\.dismiss) private var dismiss

    @State private var name = ""

    @State private var fields: [String: String] = [:]
    @State private var error = ""

    private var schema: [Profile.Proxy.Field] { Profile.Proxy.schema(for: type) }
    private var required: Set<String> { Profile.Proxy.requiredKeys(for: type) }
    private var serverInfo: [Profile.Proxy.Field] {
        schema.filter { Profile.Proxy.serverInfoKeys.contains($0.key) }
    }
    private var options: [Profile.Proxy.Field] {
        schema.filter { !Profile.Proxy.serverInfoKeys.contains($0.key) }
    }

    var body: some View {
        Form {
            Section {
                TextField("名称", text: $name, prompt: Text("必填"))
                    .font(.system(size: 12))
            } header: {
                Text("名称")
            }


            Section {
                ForEach(serverInfo) { f in
                    fieldView(f)
                }
            } header: {
                Text("服务器信息")
            }

            if !options.isEmpty {
                Section {
                    ForEach(options) { f in
                        fieldView(f)
                    }
                } header: {
                    Text("选项")
                }
            }

            if !error.isEmpty {
                Section {
                    Text(error).foregroundStyle(.red).font(.system(size: 11))
                }
            }
        }
        .formStyle(.grouped)
        .sheetChrome(confirmTitle: "保存",
                     onCancel: { dismiss() },
                     onConfirm: { save() })
        .frame(width: 480, height: 460)
        .onAppear(perform: load)
    }

    // MARK: - 字段渲染

    @ViewBuilder
    private func fieldView(_ f: Profile.Proxy.Field) -> some View {
        if Profile.Proxy.booleanKeys.contains(f.key) {
            Toggle(f.label, isOn: boolBinding(f.key))
                .font(.system(size: 12))
        } else {
            TextField(f.label, text: binding(f.key), prompt: Text(placeholder(f)))
                .font(.system(size: 12, design: .monospaced))
        }
    }

    private func placeholder(_ f: Profile.Proxy.Field) -> String {
        if !f.hint.isEmpty { return f.hint }
        return required.contains(f.key) ? "必填" : "可选"
    }

    private func boolBinding(_ key: String) -> Binding<Bool> {
        Binding(get: { (fields[key] ?? "").lowercased() == "true" },
                set: { fields[key] = $0 ? "true" : "" })
    }

    private func binding(_ key: String) -> Binding<String> {
        Binding(get: { fields[key] ?? "" },
                set: { fields[key] = $0.trimmingCharacters(in: .whitespaces) })
    }

    private func load() {
        if let existingName,
           let p = store.profile.proxies.first(where: { $0.name == existingName }) {
            name = p.name
            fields = p.fields
        } else {
            name = NativeProxyTypes.entry(for: type)?.title ?? type
        }
    }

    private func save() {
        let trimmed = name.trimmingCharacters(in: .whitespaces)
        guard !trimmed.isEmpty else { error = "名称不能为空"; return }

        for key in required where (fields[key] ?? "").isEmpty {
            let label = schema.first { $0.key == key }?.label ?? key
            error = "\(label)不能为空"
            return
        }

        var profile = store.profile
        var cleaned = fields
        cleaned.removeValue(forKey: "name")
        cleaned.removeValue(forKey: "type")
        for k in Profile.Proxy.booleanKeys where cleaned[k]?.isEmpty == true {
            cleaned.removeValue(forKey: k)
        }

        if let existingName,
           let idx = profile.proxies.firstIndex(where: { $0.name == existingName }) {
            profile.proxies[idx].name = trimmed
            profile.proxies[idx].fields = cleaned
        } else {
            var final = trimmed
            var n = 1
            while profile.proxies.contains(where: { $0.name == final }) {
                n += 1
                final = "\(trimmed) \(n)"
            }
            profile.proxies.append(.init(name: final, type: type, fields: cleaned))
        }

        _ = store.replace(text: ProfileYAML.serialize(profile))
        dismiss()
    }
}
