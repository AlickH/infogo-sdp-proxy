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

    /// Tailscale 是否已登录，用来决定 sheet 要不要给节点列表留高度。
    ///
    /// 观察 `TSManager` 本身而不是外层 `AppModel`：`AppModel` 每秒都在发布
    /// 状态，观察它会让整个表单跟着重绘；这里只关心登录态这一项。
    @ObservedObject private var tsObserver = AppModel.shared?.ts ?? TSManager()

    /// 表单本体（各类型共用）。
    private var formFields: some View {
        Form {
            Section {
                TextField("名称", text: $name, prompt: Text("必填"))
                    .font(.system(size: 12))

                if type.lowercased() == "wireguard", !readOnly {
                    actionRow {
                        Button {
                            showWGImport = true
                        } label: {
                            Label("从 .conf 粘贴导入", systemImage: "doc.on.clipboard")
                        }
                        .help("支持 wg-quick 的 [Interface] / [Peer] 两段；导入会覆盖下方 WireGuard 字段。")
                    }
                }

                if isTailscale, let app = AppModel.shared {
                    TailscaleAuthRow(app: app, ts: app.ts, buildConfig: buildTailscaleConfig)
                }
            } header: {
                Text("名称")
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

            if !error.isEmpty {
                Section {
                    Text(error).foregroundStyle(.red).font(.system(size: 11))
                }
            }
        }
        .formStyle(.grouped)
    }

    private var formBody: some View {
        // 统一用系统 sheetChrome：面板高度、底栏、边距都由系统决定。
        // Tailscale 的节点列表是运行时状态，放在表单外面，不跟配置字段一起
        // 套一层卡片。
        VStack(spacing: 0) {
            formFields
            if isTailscale, let app = AppModel.shared {
                TailnetPeerList(ts: app.ts)
            }
        }
        .sheetChrome(confirmTitle: readOnly ? "完成" : "保存",
                     onCancel: { dismiss() },
                     onConfirm: { if !readOnly { save() } })
        // 高度只在 Tailscale **已登录**时才加：那块是节点列表，未登录时
        // 它不渲染，固定加高只会留一片空白，看着比其它节点卡片长一截。
        .frame(width: 480, height: isTailscale && tsObserver.loggedIn ? 560 : 460)
        .sheet(isPresented: $showWGImport) {
            WireGuardImportSheet(
                onImport: importWireGuard,
                onCancel: { showWGImport = false }
            )
        }
        .onAppear(perform: load)
    }

    /// 名称下方的操作按钮：靠右对齐，不单独占一段。
    private func actionRow<Content: View>(@ViewBuilder content: () -> Content) -> some View {
        HStack(spacing: 8) {
            Spacer(minLength: 0)
            content()
        }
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

    /// 可选的出口节点：tailnet 里 `exitNodeOption` 为真的对端。
    ///
    /// 官方客户端的「Exit Nodes」菜单就是这个列表——只要 tailnet 里存在
    /// 出口节点，选项就会出现，不需要提前配置。所以这里做成下拉而不是
    /// 自由输入：用户不必知道节点名或 IP。
    private var exitNodeChoices: [(value: String, label: String)] {
        let ts = AppModel.shared?.ts
        let peers = ts?.peers.filter(\.exitNodeOption) ?? []
        var items: [(String, String)] = [("", "不使用")]
        for peer in peers {
            let name = peer.name.isEmpty ? peer.ip : peer.name
            items.append((peer.ip.isEmpty ? peer.name : peer.ip,
                          peer.online ? "\(name)（在线）" : name))
        }
        if let current = fields["exit-node"], !current.isEmpty,
           !items.contains(where: { $0.0 == current }) {
            // 当前值不在列表里（节点离线、或手填过）：仍然列出来，
            // 否则 Picker 没有匹配项会把值清空。
            items.append((current, "\(current)（当前）"))
        }
        return items
    }

    private func fieldControl(_ f: Profile.Proxy.Field) -> some View {
        row(f) {
            if f.key == "exit-node" {
                Picker(f.label, selection: binding(f.key)) {
                    ForEach(exitNodeChoices, id: \.value) { item in
                        Text(item.label).tag(item.value)
                    }
                }
                .pickerStyle(.menu)
                .font(.system(size: 12))
            } else if f.toggle {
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
        // 用 mergedProxies：本地节点只存在 UserDefaults 的 localProxies 里，
        // 保存后不会立刻回写 profile.proxies；查 profile 会读到空表单。
        if let existingName,
           let p = store.mergedProxies.first(where: { $0.name == existingName }) {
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

        // 订阅档案不允许从界面改：内容来自远端，下次拉取就覆盖。
        // 要加自己的东西请用「扩展」页，那是独立文件，不会被订阅刷新动到。
        guard !store.activeIsSubscription else {
            error = "这是订阅配置，不能直接修改。请到「扩展」页添加节点。"
            return
        }

        // 本地档案：直接改主配置并写回 .flm 文件。用户看到的就是文件内容，
        // 不会出现「界面上有、文件里没有」。
        var updated = Profile.Proxy(name: trimmed, type: type, fields: cleaned)
        if let existingName, existingName != trimmed {
            store.deleteProxy(existingName)
        }
        _ = store.upsertProxy(updated)
        // Tailscale 已登录时改设备名要立刻推到控制面：只写配置文件的话，
        // 界面显示新名字、实际节点名还是旧的，用户会以为改了。
        if isTailscale, let hostname = cleaned["hostname"], !hostname.isEmpty {
            AppModel.shared?.ts.applyHostnameLive(hostname)
        }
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

/// 名称下方的 Tailscale 登录/退出按钮，靠右显示登录状态与错误。
///
/// 登录分两步是 Tailscale 的固有流程：先让引擎向控制面申请授权链接，再打开
/// 浏览器。申请要等扩展回话（几百毫秒到几秒），期间 `loginURL` 还是空的。
///
/// 之前那版在这段时间里按钮文字纹丝不动，用户以为没点上就再点一次——第二次
/// 时链接已经有了，于是「第二次才生效」。现在点击后立刻进入「正在申请」态，
/// 按钮禁用，用户能看出正在处理。
private struct TailscaleAuthRow: View {
    let app: AppModel
    @ObservedObject var ts: TSManager
    let buildConfig: () -> TSConfig

    /// 已点过登录、还在等扩展回授权链接。
    @State private var requestingLink = false

    var body: some View {
        VStack(alignment: .trailing, spacing: 4) {
            HStack(spacing: 8) {
                Spacer(minLength: 0)
                if ts.loggedIn {
                    Button("退出 Tailscale 登录", role: .destructive) {
                        app.logoutTS()
                    }
                } else {
                    Button {
                        if ts.loginURL.isEmpty {
                            requestingLink = true
                            app.loginTS(config: buildConfig())
                            // 兜底：申请链路任何一环没回来都不能把按钮永久
                            // 锁在「正在申请」。8 秒后无论结果如何都放开，
                            // 用户至少能再点一次，而不是看着一个死按钮。
                            DispatchQueue.main.asyncAfter(deadline: .now() + 8) {
                                requestingLink = false
                            }
                        } else {
                            app.openTSLogin()
                        }
                    } label: {
                        Label(buttonTitle, systemImage: "person.badge.key")
                    }
                    .disabled(requestingLink)
                }
            }
            if !ts.error.isEmpty {
                Text(ts.error)
                    .font(.system(size: 10))
                    .foregroundStyle(.red)
                    .multilineTextAlignment(.trailing)
            } else if !ts.loggedIn && !ts.statusText.isEmpty
                        && ts.statusText != "未启用" && ts.statusText != "已关闭" {
                Text(ts.statusText)
                    .font(.system(size: 10))
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.trailing)
            } else if !ts.loggedIn {
                Text("与上方 Auth Key 二选一；授权链接由 Tailscale 控制面下发。")
                    .font(.system(size: 10))
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.trailing)
            }
        }
        .frame(maxWidth: .infinity, alignment: .trailing)
        // 打开面板就开始拉状态：已登录用户的 peers 只存在于 NE 的运行时快照里。
        .onAppear {
            ts.startPolling()
            ts.refresh()
        }
        // 链接就绪或出错就退出「申请中」：这两个都是本轮申请有结果的信号。
        .onChange(of: ts.loginURL) { _, url in
            if !url.isEmpty { requestingLink = false }
        }
        .onChange(of: ts.error) { _, newValue in
            if !newValue.isEmpty { requestingLink = false }
        }
        // 有登录链接时不该一直卡在申请中（比如切回面板时链接早就有了）。
        .onChange(of: ts.loggedIn) { _, loggedIn in
            if loggedIn { requestingLink = false }
        }
    }

    private var buttonTitle: String {
        if !ts.loginURL.isEmpty { return "打开 Tailscale 登录链接" }
        return requestingLink ? "正在申请授权链接…" : "登录 Tailscale"
    }
}

/// 已登录后的 Tailnet 节点列表。
///
/// 不放进 Form 的 Section：它是运行时状态，不该再套一层配置卡片的包裹。
private struct TailnetPeerList: View {
    @ObservedObject var ts: TSManager
    @State private var expanded = true

    var body: some View {
        if ts.loggedIn {
            VStack(spacing: 0) {
                Divider()
                VStack(alignment: .leading, spacing: 8) {
                    HStack(spacing: 8) {
                        Text("Tailnet 节点 \(ts.peers.count)")
                            .font(.system(size: 11, weight: .semibold))
                            .foregroundStyle(.secondary)
                        Spacer(minLength: 8)
                        if !ts.tailnet.isEmpty {
                            Text(ts.tailnet)
                                .font(.system(size: 10))
                                .foregroundStyle(.tertiary)
                        }
                        Button {
                            withAnimation(.snappy(duration: 0.2)) {
                                expanded.toggle()
                            }
                        } label: {
                            Image(systemName: expanded ? "chevron.up" : "chevron.down")
                                .font(.system(size: 10, weight: .semibold))
                                .foregroundStyle(.secondary)
                                .frame(width: 20, height: 20)
                                .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .help(expanded ? "收起节点列表" : "展开节点列表")
                    }
                    if expanded {
                        if ts.peers.isEmpty {
                            Text("隧道连接后会在这里列出 Tailnet 节点")
                                .font(.system(size: 11))
                                .foregroundStyle(.secondary)
                        } else {
                            ScrollView {
                                VStack(spacing: 0) {
                                    ForEach(ts.peers) { p in
                                        peerRow(p)
                                        if p.id != ts.peers.last?.id { Divider() }
                                    }
                                }
                            }
                            .frame(height: min(CGFloat(ts.peers.count) * 30, 210))
                        }
                    }
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 10)
            }
        }
    }

    /// 节点行：在线状态、名称、系统、IP 与直连/中继。
    private func peerRow(_ p: TSPeer) -> some View {
        HStack(spacing: 8) {
            Circle()
                .fill(p.online ? Color.green : Color.secondary.opacity(0.35))
                .frame(width: 6, height: 6)
            Text(p.name.isEmpty ? p.ip : p.name)
                .font(.system(size: 11))
                .lineLimit(1)
            if !p.os.isEmpty {
                Text(p.os)
                    .font(.system(size: 9))
                    .foregroundStyle(.secondary)
                    .padding(.horizontal, 4).padding(.vertical, 1)
                    .background(Color.secondary.opacity(0.12))
                    .clipShape(RoundedRectangle(cornerRadius: 3))
            }
            Spacer(minLength: 8)
            Text(p.ip)
                .font(.system(size: 10, design: .monospaced))
                .foregroundStyle(.secondary)
                .lineLimit(1)
                .textSelection(.enabled)
            // 一键复制节点 IP：手抄 100.x 地址很容易错
            Button {
                NSPasteboard.general.clearContents()
                NSPasteboard.general.setString(p.ip, forType: .string)
            } label: {
                Image(systemName: "doc.on.doc").font(.system(size: 9))
            }
            .buttonStyle(.borderless)
            .help("复制 IP：\(p.ip)")
            .disabled(p.ip.isEmpty)
            Text(p.direct ? "直连" : (p.online ? "中继" : "离线"))
                .font(.system(size: 10))
                .foregroundStyle(p.direct ? .green : .secondary)
        }
        .frame(height: 30)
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
