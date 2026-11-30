import SwiftUI
import AppKit

/// 代理节点的参数表单。
///
/// 结构参考 Surge：名称单独一段，其余按 `Field.section` 分卡片（服务器 /
/// 传输 / 路由 / 选项…），每段标题来自 schema，顺序按首次出现排。
/// 字段由 `Profile.Proxy.schema(for:)` 决定：布尔项是开关，有 `options`
/// 的是下拉，其余是文本框；`help` 显示在控件下方。
struct ProxyEditSheet: View {
    let type: String
    var existingName: String?
    /// 订阅节点只读：字段不可改，底栏只有「关闭」。
    var readOnly: Bool = false

    @ObservedObject var store = ProfileStore.shared
    @Environment(\.dismiss) private var dismiss

    @State private var name = ""

    @State private var fields: [String: String] = [:]
    @State private var error = ""
    @State private var showWGImport = false

    private var schema: [Profile.Proxy.Field] { Profile.Proxy.schema(for: type) }
    private var required: Set<String> { Profile.Proxy.requiredKeys(for: type) }
    /// 开关字段：保存时把空值删掉，别写一条 "" 覆盖 dialer 的默认值。
    private var toggleKeys: Set<String> { Set(schema.filter(\.toggle).map(\.key)) }

    private struct FieldSection: Identifiable {
        let title: String
        let fields: [Profile.Proxy.Field]
        var id: String { title }
    }

    /// 按 section 首次出现的顺序分组；没写 section 的归入最后的「选项」。
    private var sections: [FieldSection] {
        var titles: [String] = []
        var buckets: [String: [Profile.Proxy.Field]] = [:]
        for f in schema {
            let title = f.section ?? Profile.Proxy.defaultSection
            if buckets[title] == nil { titles.append(title) }
            buckets[title, default: []].append(f)
        }
        // 兜底段固定在最后，不管它在 schema 里第一次出现在哪。
        let fallback = Profile.Proxy.defaultSection
        if let i = titles.firstIndex(of: fallback) {
            titles.append(titles.remove(at: i))
        }
        return titles.map { FieldSection(title: $0, fields: buckets[$0] ?? []) }
    }

    var body: some View {
        if type.lowercased() == "sdp" {
            if let app = AppModel.shared {
                SDPAuthSheet(app: app,
                             hasNode: store.mergedProxies.contains {
                                 $0.type.lowercased() == "sdp"
                             })
            } else {
                Text("SDP 登录不可用").frame(width: 360, height: 200)
            }
        } else {
            formBody
        }
    }

    private var isTailscale: Bool { type.lowercased() == "tailscale" }

    /// 表单本体（各类型共用）。
    private var formFields: some View {
        Form {
            Section {
                TextField("名称", text: $name, prompt: Text("必填"))
                    .font(.system(size: 12))
            } header: {
                Text("名称")
            }

            if type.lowercased() == "wireguard", !readOnly {
                Section {
                    Button {
                        showWGImport = true
                    } label: {
                        Label("从 .conf 粘贴导入", systemImage: "doc.on.clipboard")
                    }
                } footer: {
                    Text("支持 wg-quick 的 [Interface] / [Peer] 两段；导入会覆盖下方 WireGuard 字段。")
                        .font(.system(size: 10))
                }
            }

            ForEach(sections) { section in
                Section {
                    ForEach(section.fields) { f in
                        fieldView(f)
                    }
                } header: {
                    Text(section.title)
                }
            }

            if type.lowercased() == "tailscale", let app = AppModel.shared {
                TailscaleAuthSection(app: app, ts: app.ts, buildConfig: buildTailscaleConfig)
            }

            if !error.isEmpty {
                Section {
                    Text(error).foregroundStyle(.red).font(.system(size: 11))
                }
            }
        }
        .formStyle(.grouped)
    }

    private var formBody: some View {
        // 统一用系统 sheetChrome：面板高度、底栏、边距都由系统决定，
        // 与其它面板（WireGuard 等）完全一致。Tailscale 的登录入口放在
        // 表单的「登录授权」段里——sheet 的 `.primaryAction` 在 macOS 上
        // 没有渲染位置，第三个按钮放不进底栏。
        formFields
            .sheetChrome(confirmTitle: readOnly ? "完成" : "保存",
                         onCancel: { dismiss() },
                         onConfirm: { if !readOnly { save() } })
            .frame(width: 480, height: 460)
            .sheet(isPresented: $showWGImport) {
                WireGuardImportSheet(
                    onImport: importWireGuard,
                    onCancel: { showWGImport = false }
                )
            }
            .onAppear(perform: load)
    }

    /// 把 wg-quick 文本解析进表单；返回非 nil 表示有错误要显示在导入面板里。
    private func importWireGuard(_ text: String) -> String? {
        guard let cfg = WGQuickConfig.parse(text) else {
            return "缺少 PrivateKey、PublicKey 或 Endpoint，无法识别为 WireGuard 配置"
        }
        // 导入等于替换整份配置：先清掉本类型的所有字段，再写入解析出的项。
        for field in schema { fields.removeValue(forKey: field.key) }
        fields.merge(cfg.fields) { _, new in new }
        return nil
    }

    // MARK: - 字段渲染

    @ViewBuilder
    private func fieldView(_ f: Profile.Proxy.Field) -> some View {
        fieldControl(f).disabled(readOnly)
    }

    private func fieldControl(_ f: Profile.Proxy.Field) -> some View {
        row(f) {
            if f.toggle {
                Toggle(f.label, isOn: boolBinding(f))
                    .font(.system(size: 12))
                    .toggleStyle(.switch)
            } else if !f.options.isEmpty {
                Picker(f.label, selection: binding(f.key)) {
                    ForEach(pickerOptions(f), id: \.self) { value in
                        Text(value.isEmpty ? "默认" : value).tag(value)
                    }
                }
                .pickerStyle(.menu)
                .font(.system(size: 12))
            } else {
                TextField(f.label, text: binding(f.key), prompt: Text(placeholder(f)))
                    .font(.system(size: 12, design: .monospaced))
            }
        }
    }

    /// 控件 + 可选的灰色说明。
    private func row<Content: View>(_ f: Profile.Proxy.Field,
                                    @ViewBuilder content: () -> Content) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            content()
            if let help = f.help {
                Text(help)
                    .font(.system(size: 10))
                    .foregroundStyle(.secondary)
            }
        }
    }

    /// 已有节点的值可能不在下拉列表里（原生不支持的值仍会原样保留在配置里），
    /// 把它补进选项，避免下拉显示成空白。
    private func pickerOptions(_ f: Profile.Proxy.Field) -> [String] {
        let current = fields[f.key] ?? ""
        if !current.isEmpty, !f.options.contains(current) {
            return f.options + [current]
        }
        return f.options
    }

    private func placeholder(_ f: Profile.Proxy.Field) -> String {
        if !f.hint.isEmpty { return f.hint }
        return required.contains(f.key) ? "必填" : "可选"
    }

    /// 与 ne 侧 `bool(_:)` 一致：true / 1 / yes 都算开。
    private static func isOn(_ raw: String) -> Bool {
        ["true", "1", "yes"].contains(raw.lowercased())
    }

    private func boolBinding(_ f: Profile.Proxy.Field) -> Binding<Bool> {
        Binding(get: {
            let raw = (fields[f.key] ?? "").trimmingCharacters(in: .whitespaces)
            return raw.isEmpty ? f.defaultOn : Self.isOn(raw)
        }, set: { on in
            // 默认打开的字段：开保持空（走 dialer 默认），关必须显式写 false。
            if f.defaultOn {
                fields[f.key] = on ? "" : "false"
            } else {
                fields[f.key] = on ? "true" : ""
            }
        })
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

        var cleaned = fields
        cleaned.removeValue(forKey: "name")
        cleaned.removeValue(forKey: "type")
        for k in toggleKeys where cleaned[k]?.isEmpty == true {
            cleaned.removeValue(forKey: k)
        }

        // 原生节点（sdp / wireguard / tailscale / zerotier / easytier / openvpn）
        // 一律记为「本地节点」：它们由 App 生成和维护，订阅刷新不该覆盖，
        // 界面上也要显示「本地」而不是「订阅」。
        // 订阅档案里新建的节点也属于本地：订阅文件只允许远端拉取覆盖，
        // 任何本地修改都必须落在 localProxies，由 App 拼接成运行缓存。
        if NativeProxyTypes.entry(for: type) != nil || store.activeIsSubscription {
            if let existingName, existingName != trimmed {
                store.removeProxy(name: existingName)
            }
            store.upsertLocalProxy(.init(name: trimmed, type: type, fields: cleaned))
            dismiss()
            return
        }

        var profile = store.profile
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

        _ = store.replace(text: ProfileCodec.serialize(profile, matching: store.text))
        dismiss()
    }

    /// 按当前表单内容构造 Tailscale 登录配置，供未保存旧版 `TSConfig` 时直接发起交互式登录。
    private func buildTailscaleConfig() -> TSConfig {
        var cfg = TSConfig()
        let trimmedName = name.trimmingCharacters(in: .whitespaces)
        cfg.name = trimmedName.isEmpty ? "Tailscale" : trimmedName
        if let c = fields["controlURL"] ?? fields["control-url"], !c.isEmpty {
            cfg.controlURL = c
        }
        if let h = fields["hostname"], !h.isEmpty { cfg.hostname = h }
        if let r = fields["routes"], !r.isEmpty { cfg.routes = r }
        if let m = fields["mtu"], !m.isEmpty { cfg.mtu = m }
        return cfg
    }
}

/// Tailscale 节点编辑页里的「登录授权」段：显式观察 TSManager，
/// 及时刷新授权链接状态、进度文案与错误信息。
private struct TailscaleAuthSection: View {
    let app: AppModel
    @ObservedObject var ts: TSManager
    let buildConfig: () -> TSConfig

    var body: some View {
        Section {
            if ts.loggedIn {
                Button("退出 Tailscale 登录", role: .destructive) {
                    app.logoutTS()
                }
            } else {
                Button {
                    if ts.loginURL.isEmpty {
                        app.loginTS(config: buildConfig())
                    } else {
                        app.openTSLogin()
                    }
                } label: {
                    Label(ts.loginURL.isEmpty
                          ? "登录 Tailscale（生成授权链接）"
                          : "打开 Tailscale 登录链接",
                          systemImage: "person.badge.key")
                }
            }
            if !ts.error.isEmpty {
                Text(ts.error)
                    .font(.system(size: 11))
                    .foregroundStyle(.red)
            } else if !ts.loggedIn && !ts.statusText.isEmpty && ts.statusText != "未启用" && ts.statusText != "已关闭" {
                Text(ts.statusText)
                    .font(.system(size: 11))
                    .foregroundStyle(.secondary)
            }
        } header: {
            Text("登录授权")
        } footer: {
            Text(ts.loggedIn
                 ? "本机已保存 Tailscale 身份，退出后才能重新授权。"
                 : "与上面手填 Auth Key 二选一；授权链接由 Tailscale 控制面下发。")
                .font(.system(size: 10))
                .foregroundStyle(.secondary)
        }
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
                     // 状态/资源面板不编辑任何内容，左侧按钮的语义是「完成」而不是
                     // 「取消」；扫码流程里才是取消。
                     cancelTitle: (hasNode && !isScanning) ? "完成" : "取消",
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

/// WG 节点编辑页里的 .conf 导入面板。
private struct WireGuardImportSheet: View {
    /// 返回错误文案；nil 表示导入成功（由调用方关闭面板）。
    let onImport: (String) -> String?
    let onCancel: () -> Void

    @State private var text = ""
    @State private var error = ""

    private static let placeholder = """
    [Interface]
    PrivateKey = ...
    Address = 10.0.0.3/32
    DNS = 8.8.8.8
    MTU = 1280

    [Peer]
    PublicKey = ...
    AllowedIPs = 10.0.0.0/24
    Endpoint = example.com:44444
    PersistentKeepalive = 25
    """

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("从文本导入").font(.system(size: 13, weight: .semibold))
            Text("粘贴 wg-quick 配置全文（[Interface] / [Peer] 两段）")
                .font(.system(size: 10)).foregroundStyle(.secondary)

            TextEditor(text: $text)
                .font(.system(size: 11, design: .monospaced))
                .frame(height: 240)
                .overlay(
                    Group {
                        if text.isEmpty {
                            Text(Self.placeholder)
                                .font(.system(size: 11, design: .monospaced))
                                .foregroundStyle(.secondary.opacity(0.6))
                                .padding(8)
                                .allowsHitTesting(false)
                        }
                    },
                    alignment: .topLeading
                )
                .overlay(RoundedRectangle(cornerRadius: 6)
                    .stroke(Color.secondary.opacity(0.25), lineWidth: 1))

            if !error.isEmpty {
                HStack(alignment: .top, spacing: 5) {
                    Image(systemName: "exclamationmark.circle.fill")
                        .font(.system(size: 10)).foregroundStyle(.red)
                    Text(error).font(.system(size: 10)).foregroundStyle(.red)
                        .lineLimit(2)
                }
            }

            HStack {
                Button("从剪贴板粘贴") {
                    if let s = NSPasteboard.general.string(forType: .string) { text = s }
                }
                .buttonStyle(.borderless)
                Spacer()
            }
        }
        .padding(16)
        .sheetChrome(confirmTitle: "导入", onCancel: onCancel, onConfirm: submit)
        .frame(width: 480, height: 380)
    }

    private func submit() {
        if let message = onImport(text) {
            error = message
        } else {
            onCancel()
        }
    }
}
