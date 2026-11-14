import SwiftUI

/// 代理节点的参数表单。
///
/// 新建时由「代理」页右上角的「+」菜单带类型进来；编辑时点列表里的节点进来。
/// 字段由 `Profile.Proxy.schema(for:)` 决定，placeholder 只提示「必填/可选」
/// 或该字段的格式，不写长篇说明。
struct ProxyEditSheet: View {
    /// 节点类型（Clash 类型名）
    let type: String
    /// 要编辑的节点名；nil 表示新建
    var existingName: String?

    @ObservedObject var store = ProfileStore.shared
    @Environment(\.dismiss) private var dismiss

    @State private var name = ""
    @State private var fields: [String: String] = [:]
    @State private var error = ""

    private var schema: [Profile.Proxy.Field] { Profile.Proxy.schema(for: type) }
    private var required: Set<String> { Profile.Proxy.requiredKeys(for: type) }
    private var isNew: Bool { existingName == nil }

    var body: some View {
        Form {
            Section {
                TextField("名称", text: $name, prompt: Text("必填"))
                    .font(.system(size: 12))
                LabeledContent("类型") {
                    Text(type).font(.system(size: 12, design: .monospaced))
                        .foregroundStyle(.secondary)
                }
            } footer: {
                if !error.isEmpty {
                    Text(error).foregroundStyle(.red)
                }
            }

            Section {
                ForEach(schema) { f in
                    TextField(f.label, text: binding(f.key),
                              prompt: Text(placeholder(f)))
                        .font(.system(size: 12, design: .monospaced))
                }
            }
        }
        .formStyle(.grouped)
        .sheetChrome(confirmTitle: "保存",
                     onCancel: { dismiss() },
                     onConfirm: { save() })
        .frame(width: 480, height: 420)
        .onAppear(perform: load)
    }

    private func placeholder(_ f: Profile.Proxy.Field) -> String {
        if !f.hint.isEmpty { return f.hint }
        return required.contains(f.key) ? "必填" : "可选"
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

        if let existingName,
           let idx = profile.proxies.firstIndex(where: { $0.name == existingName }) {
            profile.proxies[idx].name = trimmed
            profile.proxies[idx].fields = cleaned
        } else {
            // 重名加后缀，避免覆盖已有节点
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
