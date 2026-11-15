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
        if type.lowercased() == "sdp" {
            if let app = AppModel.shared {
                SDPAuthSheet(app: app,
                             hasNode: store.profile.proxies.contains {
                                 $0.type.lowercased() == "sdp"
                             })
            } else {
                Text("SDP 登录不可用").frame(width: 360, height: 200)
            }
        } else {
            formBody
        }
    }

    private var formBody: some View {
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
                     onConfirm: { save() }) {
            if type.lowercased() == "tailscale", let app = AppModel.shared {
                Button("Tailscale 登录") { app.loginTS() }
            }
        }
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


/// SDP 的「添加」不是填表，而是走 SDP 登录（扫码）流程。
/// 登录成功后把 gateway/serverName/token 写成 profile 里的本地 sdp 节点。
struct SDPAuthSheet: View {
    @ObservedObject var app: AppModel
    let hasNode: Bool
    @Environment(\.dismiss) private var dismiss
    @State private var error = ""

    var body: some View {
        VStack(spacing: 12) {
            if app.state == "scanning" || app.state == "checking" {
                VStack(spacing: 12) {
                    if app.state == "checking" {
                        ProgressView()
                        Text("认证中…").font(.caption)
                    } else if !app.qrURL.isEmpty {
                        QRContainer(url: app.qrURL, onScanned: {})
                            .frame(width: 300, height: 352)
                    } else {
                        ProgressView()
                        Text("正在获取二维码…").font(.caption)
                    }
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .center)
            } else if hasNode {
                Form {
                    Section("状态") {
                        LabeledContent("状态", value: stateText)
                        LabeledContent("账号", value: app.username.isEmpty ? "-" : app.username)
                        LabeledContent("会话", value: app.sessionOK ? "正常" : "异常")
                    }
                    Section("可用资源 \(app.resources.count)") {
                        ForEach(app.resources) { r in
                            HStack(spacing: 10) {
                                Text(r.domain)
                                    .font(.system(size: 11, design: .monospaced))
                                    .lineLimit(1)
                                    .truncationMode(.middle)
                                Spacer(minLength: 8)
                                Text(r.ports.isEmpty ? "全部端口" : r.ports)
                                    .font(.system(size: 10))
                                    .foregroundStyle(.secondary)
                                    .lineLimit(1)
                                Text("resid \(r.resid)")
                                    .font(.system(size: 10))
                                    .foregroundStyle(.secondary)
                                    .lineLimit(1)
                                    .frame(width: 72, alignment: .trailing)
                            }
                        }
                    }
                }
                .formStyle(.grouped)
                .frame(maxWidth: .infinity)
            } else if app.engine.token != nil && app.state != "scanning" {
                Text("已登录 SDP").font(.headline)
                Text(app.engine.cfg.serverName).font(.caption).foregroundStyle(.secondary)
                Button("创建 SDP 节点") { create() }
                    .keyboardShortcut(.defaultAction)
            } else if !app.qrURL.isEmpty {
                QRContainer(url: app.qrURL, onScanned: {})
                    .frame(width: 300, height: 352)
                Text("用 SDP App 扫码登录").font(.caption)
            } else {
                ProgressView()
                Text(app.state).font(.caption)
            }
            if !app.loginError.isEmpty {
                Text(app.loginError).foregroundStyle(.red).font(.system(size: 11))
            }
            if !error.isEmpty {
                Text(error).foregroundStyle(.red).font(.system(size: 11))
            }
        }
        .frame(width: 480, height: 460)
        .sheetChrome(confirmTitle: isScanning ? "刷新" : (hasNode ? "重新登录" : "创建"),
                     onCancel: { dismiss() },
                     onConfirm: {
                         if isScanning { app.refreshQR() }
                         else if hasNode { app.relogin() }
                         else { create() }
                     })
        .onAppear {
            if app.engine.token == nil { app.relogin() }
        }
    }

    private var isScanning: Bool {
        app.state == "scanning" || app.state == "checking"
    }

    private var stateText: String {
        switch app.state {
        case "connected": return "已连接"
        case "scanning": return "等待扫码"
        case "checking": return "认证中"
        case "offline": return "已断开"
        default: return "未登录"
        }
    }

    private func create() {
        guard let token = app.engine.token, !token.isEmpty else {
            error = "请先用 SDP App 扫码登录"
            return
        }
        let gateway = app.engine.cfg.gateway
            .split(separator: ",").first.map(String.init) ?? ""
        let fields = [
            "gateway": gateway,
            "serverName": app.engine.cfg.serverName,
            "token": token,
        ]
        ProfileStore.shared.upsertLocalProxy(
            Profile.Proxy(name: "sdp", type: "sdp", fields: fields))
        dismiss()
    }
}
