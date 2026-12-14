import SwiftUI
import FlameShared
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
    /// SDP 节点打开时直接进入重新扫码登录流程。
    var forceRelogin: Bool = false

    @ObservedObject var store = ProfileStore.shared
    @ObservedObject private var keystore = KeystoreStore.shared
    @Environment(\.dismiss) private var dismiss

    @State private var name: String
    @State private var fields: [String: String]
    @State private var maps: [String: [String: String]]
    @State private var error = ""
    @State private var showWGImport = false
    @State private var showETImport = false
    @State private var showOVPNImport = false
    @State private var showAdvanced = false
    @State private var keystoreCreateTarget: KeystoreCreateTarget? = nil
    private let cachedProxyNames: [String]
    private let cachedGroupNames: [String]

    init(type: String, existingName: String? = nil, readOnly: Bool = false, forceRelogin: Bool = false) {
        self.type = type
        self.existingName = existingName
        self.readOnly = readOnly
        self.forceRelogin = forceRelogin
        let store = ProfileStore.shared
        let merged = store.mergedProxies
        self.cachedProxyNames = merged.map(\.name)
        self.cachedGroupNames = store.effective.proxyGroups.map(\.name)
        if let existingName,
           let p = merged.first(where: { $0.name == existingName }) {
            _name = State(initialValue: p.name)
            _fields = State(initialValue: p.fields)
            _maps = State(initialValue: p.maps)
        } else {
            _name = State(initialValue: NativeProxyTypes.entry(for: type)?.title ?? type)
            _fields = State(initialValue: [:])
            _maps = State(initialValue: [:])
        }
    }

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
                let targetName = existingName
                    ?? store.mergedProxies.first(where: { $0.type.lowercased() == "sdp" })?.name
                    ?? "sdp"
                let existingToken = store.mergedProxies
                    .first(where: { $0.name == targetName })?
                    .fields["token"] ?? ""
                let hasAuth = !existingToken.isEmpty && app.engine.token != nil && !forceRelogin
                SDPAuthSheet(app: app, nodeName: targetName, hasAuth: hasAuth, forceRelogin: forceRelogin)
            } else {
                Text("SDP 登录不可用").frame(width: 360, height: 200)
            }
        } else {
            formBody
        }
    }

    private var isTailscale: Bool { type.lowercased() == "tailscale" }
    private var lowerType: String { type.lowercased() }

    private var supportsNetOptions: Bool {
        ["http", "https", "socks5", "socks5-tls", "trojan", "anytls", "openvpn"].contains(lowerType)
    }

    private var supportsProbeOverride: Bool {
        !["wireguard", "tailscale", "sdp", "zerotier", "easytier", "openvpn", "masque"].contains(lowerType)
    }

    private var supportsChaining: Bool {
        ["http", "https", "socks5", "socks5-tls", "ss", "shadowsocks",
         "trojan", "vmess", "vless", "anytls", "snell", "gost"].contains(lowerType)
    }

    private var supportsHTTPHeaders: Bool {
        lowerType == "http" || lowerType == "https"
    }

    private var supportsAdvancedTLS: Bool {
        ["https", "socks5-tls", "trojan", "vmess", "vless", "anytls", "trusttunnel"].contains(lowerType)
            || (lowerType == "socks5" && Self.isOn(fields["tls"] ?? ""))
    }

    private var supportsAmneziaWG: Bool {
        lowerType == "wireguard" || lowerType == "wg"
    }

    private var hasAdvancedSection: Bool {
        supportsHTTPHeaders || supportsAdvancedTLS || supportsAmneziaWG
    }

    private var hasUnderlyingProxy: Bool {
        !(fields["underlying-proxy"] ?? "").trimmingCharacters(in: .whitespaces).isEmpty
    }

    private var schemaHasALPN: Bool {
        schema.contains(where: { $0.key == "alpn" })
    }

    private var advancedConfiguredCount: Int {
        var count = 0
        if supportsHTTPHeaders {
            count += (maps["headers"] ?? [:]).filter { !$0.key.isEmpty && !$0.value.isEmpty }.count
        }
        if supportsAdvancedTLS {
            for key in ["fingerprint", "certificate", "name-cert-verify"] {
                if !(fields[key] ?? "").trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                    count += 1
                }
            }
            if !schemaHasALPN,
               !(fields["alpn"] ?? "").trimmingCharacters(in: .whitespaces).isEmpty {
                count += 1
            }
        }
        if supportsAmneziaWG {
            count += (maps["amnezia-wg-option"] ?? [:]).filter { !$0.key.isEmpty && !$0.value.isEmpty }.count
        }
        return count
    }

    private var underlyingProxyChoices: [(value: String, label: String)] {
        let currentSelf = name.trimmingCharacters(in: .whitespaces)
        var items: [(String, String)] = [("", "不使用")]
        for pName in cachedProxyNames {
            if pName == currentSelf || pName == existingName { continue }
            items.append((pName, pName))
        }
        for gName in cachedGroupNames {
            if gName == currentSelf || gName == existingName { continue }
            items.append((gName, "\(gName)（策略组）"))
        }
        let current = (fields["underlying-proxy"] ?? "").trimmingCharacters(in: .whitespaces)
        if !current.isEmpty, !items.contains(where: { $0.0 == current }) {
            items.append((current, "\(current)（当前）"))
        }
        return items
    }

    /// 表单本体（各类型共用）。
    private var formFields: some View {
        Form {
            Section {
                TextField("名称", text: $name, prompt: Text("必填"))
                    .font(.system(size: 12))
                    .disabled(readOnly)
            } header: {
                Text("名称")
            } footer: {
                if type.lowercased() == "wireguard", !readOnly {
                    actionRow {
                        Button {
                            showWGImport = true
                        } label: {
                            Label("从 .conf 粘贴导入", systemImage: "doc.on.clipboard")
                        }
                        .buttonStyle(.bordered)
                        .help("支持 wg-quick 的 [Interface] / [Peer] 两段；导入会覆盖下方 WireGuard 字段。")
                    }
                } else if (type.lowercased() == "easytier" || type.lowercased() == "et"), !readOnly {
                    actionRow {
                        Button {
                            showETImport = true
                        } label: {
                            Label("从配置导入", systemImage: "doc.on.clipboard")
                        }
                        .buttonStyle(.bordered)
                        .help("支持 EasyTier 官方 .toml 配置文件或 easytier-core 启动命令；导入会覆盖下方 EasyTier 字段。")
                    }
                } else if type.lowercased() == "openvpn", !readOnly {
                    actionRow {
                        Button {
                            showOVPNImport = true
                        } label: {
                            Label("从 .ovpn 导入", systemImage: "doc.on.clipboard")
                        }
                        .buttonStyle(.bordered)
                        .help("支持 OpenVPN 客户端 .ovpn 文件或全文粘贴（含内联 <ca>/<cert>/<key>/<tls-crypt>）；导入会覆盖下方 OpenVPN 字段。")
                    }
                } else if type.lowercased() == "zerotier" || type.lowercased() == "zt" {
                    ZeroTierStatusRow(proxyName: existingName ?? name)
                } else if isTailscale, let app = AppModel.shared {
                    TailscaleAuthRow(app: app, ts: app.ts, buildConfig: buildTailscaleConfig)
                        .disabled(readOnly)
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

            if supportsNetOptions {
                Section {
                    VStack(alignment: .leading, spacing: 2) {
                        Picker("IPv4 & IPv6", selection: binding("ip-version")) {
                            Text("双栈").tag("")
                            Text("仅 IPv4").tag("ipv4")
                            Text("仅 IPv6").tag("ipv6")
                            Text("IPv4 优先").tag("ipv4-prefer")
                            Text("IPv6 优先").tag("ipv6-prefer")
                        }
                        .pickerStyle(.menu)
                        .font(.system(size: 12))
                        Text("该选项仅影响和代理服务器间的连接，仅当服务器主机名为域名时有意义。若配置了跳板代理，由于在跳板远端进行 DNS 解析，该选项无效。")
                            .font(.system(size: 10))
                            .foregroundStyle(.secondary)
                    }
                    .disabled(readOnly || hasUnderlyingProxy)

                    TextField("出站网卡", text: binding("interface-name"), prompt: Text("默认（自动，如 en0）"))
                        .font(.system(size: 12, design: .monospaced))
                        .disabled(readOnly || hasUnderlyingProxy)
                } header: {
                    Text("出口控制")
                }
            }

            if supportsProbeOverride {
                Section {
                    TextField("覆盖全局测试 URL", text: binding("test-url"), prompt: Text("http(s)://"))
                        .font(.system(size: 12, design: .monospaced))
                        .disabled(readOnly)
                    TextField("测试超时", text: binding("test-timeout"), prompt: Text("默认，秒"))
                        .font(.system(size: 12, design: .monospaced))
                        .disabled(readOnly)
                } header: {
                    Text("测试设置")
                }
            }

            if supportsChaining {
                Section {
                    VStack(alignment: .leading, spacing: 2) {
                        Picker("前置代理", selection: binding("underlying-proxy")) {
                            ForEach(underlyingProxyChoices, id: \.value) { item in
                                Text(item.label).tag(item.value)
                            }
                        }
                        .pickerStyle(.menu)
                        .font(.system(size: 12))
                        Text("通过所选前置代理中转连接此节点（代理链）。")
                            .font(.system(size: 10))
                            .foregroundStyle(.secondary)
                    }
                    .disabled(readOnly)
                } header: {
                    Text("前置代理（代理链）")
                }
            }

            Section {
                VStack(alignment: .leading, spacing: 2) {
                    Toggle("不提示错误", isOn: Binding(
                        get: { Self.isOn(fields["no-error-alert"] ?? "") },
                        set: { fields["no-error-alert"] = $0 ? "true" : "" }
                    ))
                    .font(.system(size: 12))
                    .toggleStyle(.switch)
                    Text("遇到错误时不显示通知")
                        .font(.system(size: 10))
                        .foregroundStyle(.secondary)
                }
                .disabled(readOnly)

                VStack(alignment: .leading, spacing: 2) {
                    Toggle("允许 UDP 转发", isOn: Binding(
                        get: {
                            let raw = (fields["udp"] ?? "").trimmingCharacters(in: .whitespaces).lowercased()
                            return !["false", "0", "no", "off"].contains(raw)
                        },
                        set: { fields["udp"] = $0 ? "" : "false" }
                    ))
                    .font(.system(size: 12))
                    .toggleStyle(.switch)
                    Text("关闭后该代理的 UDP 流量将按全局「UDP 回退行为」处理。")
                        .font(.system(size: 10))
                        .foregroundStyle(.secondary)
                }
                .disabled(readOnly)

                VStack(alignment: .leading, spacing: 2) {
                    Toggle("阻止 QUIC", isOn: Binding(
                        get: { Self.isOn(fields["block-quic"] ?? "") },
                        set: { fields["block-quic"] = $0 ? "true" : "" }
                    ))
                    .font(.system(size: 12))
                    .toggleStyle(.switch)
                    Text("全局 QUIC 屏蔽模式为「按代理设置」时，阻止经由此代理的 QUIC 流量。")
                        .font(.system(size: 10))
                        .foregroundStyle(.secondary)
                }
                .disabled(readOnly)
            }

            if hasAdvancedSection {
                Section {
                    Button {
                        showAdvanced = true
                    } label: {
                        HStack {
                            Text("高级")
                                .font(.system(size: 12))
                                .foregroundStyle(.primary)
                            Spacer()
                            if advancedConfiguredCount > 0 {
                                Text("已配置 \(advancedConfiguredCount) 项")
                                    .font(.system(size: 11))
                                    .foregroundStyle(.secondary)
                            }
                            Image(systemName: "chevron.right")
                                .font(.system(size: 11, weight: .semibold))
                                .foregroundStyle(.tertiary)
                        }
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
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
        .sheet(isPresented: $showETImport) {
            EasyTierImportSheet(
                onImport: importEasyTier,
                onCancel: { showETImport = false }
            )
        }
        .sheet(isPresented: $showOVPNImport) {
            OpenVPNImportSheet(
                onImport: importOpenVPN,
                onCancel: { showOVPNImport = false }
            )
        }
        .sheet(item: $keystoreCreateTarget) { target in
            KeystoreEditorSheet(draft: target.draft) { saved in
                fields[target.fieldKey] = saved.reference
            }
        }
        .sheet(isPresented: $showAdvanced) {
            ProxyAdvancedSheet(
                fields: $fields,
                maps: $maps,
                showHTTPHeaders: supportsHTTPHeaders,
                showTLS: supportsAdvancedTLS,
                showALPN: supportsAdvancedTLS && !schemaHasALPN,
                showAmneziaWG: supportsAmneziaWG,
                readOnly: readOnly
            )
        }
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

    /// 把 EasyTier `.toml` 配置或 `easytier-core` 命令行解析进表单；返回非 nil 表示错误。
    private func importEasyTier(_ text: String) -> String? {
        guard let parsed = EasyTierConfigParser.parse(text) else {
            return "未识别到有效的 EasyTier 配置（请粘贴 .toml 内容或 easytier-core 命令行）"
        }
        for field in schema { fields.removeValue(forKey: field.key) }
        fields.merge(parsed) { _, new in new }
        return nil
    }

    /// 把 `.ovpn` 客户端配置解析进表单；返回非 nil 表示错误。
    private func importOpenVPN(_ text: String, fileName: String?) -> String? {
        guard let parsed = OVPNConfigParser.parse(text) else {
            return "未识别到有效的 OpenVPN 配置（至少需要 remote 服务器地址）"
        }
        for field in schema { fields.removeValue(forKey: field.key) }
        fields.merge(parsed) { _, new in new }
        if existingName == nil {
            let defaultTitle = NativeProxyTypes.entry(for: type)?.title ?? type
            if name.trimmingCharacters(in: .whitespaces).isEmpty || name == defaultTitle {
                name = OVPNConfigParser.suggestedName(from: text, fileName: fileName)
            }
        }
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
        var items: [(String, String)] = [
            ("", "不使用"),
            ("auto:any", "自动选择（最优出口）"),
        ]
        for peer in peers {
            let name = peer.name.isEmpty ? peer.ip : peer.name
            items.append((peer.ip.isEmpty ? peer.name : peer.ip,
                          peer.online ? "\(name)（在线）" : name))
        }
        if let current = fields["exit-node"], !current.isEmpty,
           !items.contains(where: { $0.0 == current }) {
            // 当前值不在列表里（节点离线、或手填过如 auto:us）：仍然列出来，
            // 否则 Picker 没有匹配项会把值清空。
            items.append((current, "\(current)（当前）"))
        }
        return items
    }

    private func fieldControl(_ f: Profile.Proxy.Field) -> some View {
        row(f) {
            if isTailscale && f.key == "exit-node" {
                Picker(f.label, selection: binding(f.key)) {
                    ForEach(exitNodeChoices, id: \.value) { item in
                        Text(item.label).tag(item.value)
                    }
                }
                .pickerStyle(.menu)
                .font(.system(size: 12))
            } else if type.lowercased() == "openvpn" && f.key == "data-ciphers" {
                openVPNDataCiphersControl(f)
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
            } else if f.secret && !readOnly {
                HStack(spacing: 6) {
                    TextField(f.label, text: binding(f.key), prompt: Text(placeholder(f)))
                        .font(.system(size: 12, design: .monospaced))
                    keystorePickerMenu(for: f)
                }
            } else {
                TextField(f.label, text: binding(f.key), prompt: Text(placeholder(f)))
                    .font(.system(size: 12, design: .monospaced))
            }
        }
    }

    private static let openVPNDataCipherOptions = [
        "AES-256-GCM",
        "CHACHA20-POLY1305",
        "AES-128-GCM",
        "AES-192-GCM",
        "AES-256-CBC",
        "AES-192-CBC",
        "AES-128-CBC",
    ]

    private func selectedOpenVPNDataCiphers() -> [String] {
        (fields["data-ciphers"] ?? "")
            .split(separator: ":")
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
    }

    private func toggleOpenVPNDataCipher(_ cipher: String) {
        var list = selectedOpenVPNDataCiphers()
        if let idx = list.firstIndex(where: { $0.caseInsensitiveCompare(cipher) == .orderedSame }) {
            list.remove(at: idx)
        } else {
            list.append(cipher)
        }
        fields["data-ciphers"] = list.joined(separator: ":")
    }

    private func openVPNDataCiphersControl(_ f: Profile.Proxy.Field) -> some View {
        let selected = selectedOpenVPNDataCiphers()
        let summary = selected.isEmpty ? "默认" : selected.joined(separator: ":")
        let extraCustom = selected.filter { cur in
            !Self.openVPNDataCipherOptions.contains { $0.caseInsensitiveCompare(cur) == .orderedSame }
        }
        let allOptions = Self.openVPNDataCipherOptions + extraCustom
        return LabeledContent(f.label) {
            Menu {
                ForEach(allOptions, id: \.self) { cipher in
                    let isOn = selected.contains { $0.caseInsensitiveCompare(cipher) == .orderedSame }
                    Button {
                        toggleOpenVPNDataCipher(cipher)
                    } label: {
                        if isOn {
                            Label(cipher, systemImage: "checkmark")
                        } else {
                            Text(cipher)
                        }
                    }
                }
                Divider()
                Button("推荐组合（GCM + ChaCha20）") {
                    fields["data-ciphers"] = "AES-256-GCM:CHACHA20-POLY1305:AES-128-GCM"
                }
                if !selected.isEmpty {
                    Button("恢复默认（清空）") {
                        fields["data-ciphers"] = ""
                    }
                }
            } label: {
                Text(summary)
                    .font(.system(size: 12, design: selected.isEmpty ? .default : .monospaced))
                    .lineLimit(1)
                    .truncationMode(.tail)
            }
            .menuStyle(.borderlessButton)
            .fixedSize(horizontal: false, vertical: true)
            .disabled(readOnly)
        }
        .font(.system(size: 12))
    }

    private struct KeystoreCreateTarget: Identifiable {
        let id = UUID()
        let fieldKey: String
        let draft: KeystoreEditorDraft
    }

    private func keystorePickerMenu(for f: Profile.Proxy.Field) -> some View {
        let current = fields[f.key] ?? ""
        let isRef = KeystoreReference.isReference(current)
        let items = keystore.allItems
        return Menu {
            Button {
                openKeystoreCreateSheet(for: f, currentValue: isRef ? "" : current)
            } label: {
                Label("添加证书…", systemImage: "plus.circle")
            }

            if !current.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty && !isRef {
                Button {
                    saveFieldToKeystore(f, value: current, storage: .keystore)
                } label: {
                    Label("保存到密钥库并引用", systemImage: "lock.shield")
                }
                if !store.activeIsSubscription {
                    Button {
                        saveFieldToKeystore(f, value: current, storage: .profile)
                    } label: {
                        Label("保存到配置文件并引用", systemImage: "doc.text")
                    }
                }
            }

            Divider()

            if items.isEmpty {
                Text("密钥库暂无条目")
            } else {
                ForEach(items) { item in
                    Button {
                        fields[f.key] = item.reference
                    } label: {
                        Text("\(item.name)（\(item.kind.title) · \(item.storage.title)）")
                    }
                }
            }

            if isRef {
                Divider()
                Button(role: .destructive) {
                    fields[f.key] = ""
                } label: {
                    Label("清除引用", systemImage: "xmark.circle")
                }
            }
        } label: {
            Image(systemName: isRef ? "key.fill" : "key")
                .font(.system(size: 11))
                .foregroundStyle(isRef ? Color.accentColor : Color.secondary)
        }
        .menuStyle(.borderlessButton)
        .fixedSize()
        .help(isRef ? "已引用密钥库条目：\(current)" : "从密钥库选择或添加证书 / 密钥")
    }

    private func inferredKeystoreKind(for fieldKey: String) -> KeystoreKind {
        if fieldKey == "ca" || fieldKey == "cert" {
            return .certificate
        } else if fieldKey.contains("key") || fieldKey.contains("tls-") {
            return .privateKey
        } else {
            return .secret
        }
    }

    private func openKeystoreCreateSheet(for f: Profile.Proxy.Field, currentValue: String) {
        let cleanProxy = name.trimmingCharacters(in: .whitespacesAndNewlines)
        let prefix = cleanProxy.isEmpty ? type : cleanProxy
        let item = KeystoreItem(
            name: "\(prefix)-\(f.key)",
            kind: inferredKeystoreKind(for: f.key),
            storage: .keystore,
            value: currentValue.trimmingCharacters(in: .whitespacesAndNewlines),
            note: "来自节点「\(prefix)」的 \(f.label)"
        )
        keystoreCreateTarget = KeystoreCreateTarget(
            fieldKey: f.key,
            draft: KeystoreEditorDraft(existing: nil, initial: item)
        )
    }

    private func saveFieldToKeystore(_ f: Profile.Proxy.Field, value: String, storage: KeystoreStorage) {
        let cleanProxy = name.trimmingCharacters(in: .whitespacesAndNewlines)
        let prefix = cleanProxy.isEmpty ? type : cleanProxy
        let itemName = "\(prefix)-\(f.key)"
        let item = KeystoreItem(
            name: itemName,
            kind: inferredKeystoreKind(for: f.key),
            storage: storage,
            value: value.trimmingCharacters(in: .whitespacesAndNewlines),
            note: "来自节点「\(prefix)」的 \(f.label)"
        )
        if KeystoreStore.shared.upsert(item) == nil {
            fields[f.key] = item.reference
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
            maps = p.maps
        } else {
            name = NativeProxyTypes.entry(for: type)?.title ?? type
            maps = [:]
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
        let lowerType = type.lowercased()
        if lowerType == "mieru",
           (fields["port"] ?? "").isEmpty,
           (fields["port-range"] ?? "").isEmpty {
            error = "端口或端口范围至少填一项"
            return
        }
        if (lowerType == "hysteria2" || lowerType == "hy2"),
           (fields["port"] ?? "").isEmpty,
           (fields["ports"] ?? "").isEmpty {
            error = "端口或端口跳跃至少填一项"
            return
        }

        var cleaned = fields
        cleaned.removeValue(forKey: "name")
        cleaned.removeValue(forKey: "type")
        for k in toggleKeys where cleaned[k]?.isEmpty == true {
            cleaned.removeValue(forKey: k)
        }

        let commonOptionalKeys = [
            "ip-version", "interface-name", "test-url", "test-timeout",
            "underlying-proxy", "no-error-alert",
            "fingerprint", "certificate", "private-key", "name-cert-verify", "alpn"
        ]
        for k in commonOptionalKeys {
            let v = (cleaned[k] ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            if v.isEmpty {
                cleaned.removeValue(forKey: k)
            } else {
                cleaned[k] = v
            }
        }

        if let testURL = cleaned["test-url"] {
            guard let parsed = URL(string: testURL),
                  let scheme = parsed.scheme?.lowercased(),
                  scheme == "http" || scheme == "https",
                  let host = parsed.host, !host.isEmpty else {
                error = "测试 URL 必须以 http:// 或 https:// 开头"
                return
            }
        }
        if let rawTimeout = cleaned["test-timeout"] {
            guard let timeout = Double(rawTimeout), timeout > 0 else {
                error = "测试超时必须是大于 0 的数字"
                return
            }
        }
        if (cleaned["certificate"] == nil) != (cleaned["private-key"] == nil) {
            error = "TLS 客户端证书与私钥必须成对填写"
            return
        }
        if let rawFP = cleaned["fingerprint"] {
            let normalized = rawFP.replacingOccurrences(of: ":", with: "").lowercased()
            guard normalized.count == 64, normalized.allSatisfy({ $0.isHexDigit }) else {
                error = "证书固定指纹必须是 64 位十六进制 SHA-256"
                return
            }
        }

        if cleaned["underlying-proxy"] != nil {
            cleaned.removeValue(forKey: "ip-version")
            cleaned.removeValue(forKey: "interface-name")
        }
        if lowerType == "http" {
            cleaned.removeValue(forKey: "fingerprint")
            cleaned.removeValue(forKey: "certificate")
            cleaned.removeValue(forKey: "private-key")
            cleaned.removeValue(forKey: "name-cert-verify")
        }

        var cleanedMaps: [String: [String: String]] = [:]
        for (k, sub) in maps {
            let filtered = sub.filter { !$0.key.trimmingCharacters(in: .whitespaces).isEmpty && !$0.value.isEmpty }
            if !filtered.isEmpty {
                cleanedMaps[k] = filtered
            }
        }

        // 订阅档案不允许从界面改：内容来自远端，下次拉取就覆盖。
        // 要加自己的东西请用「扩展」页，那是独立文件，不会被订阅刷新动到。
        guard !store.activeIsSubscription else {
            error = "这是订阅配置，不能直接修改。请到「扩展」页添加节点。"
            return
        }

        // 本地档案：直接改主配置并写回 .flm 文件。用户看到的就是文件内容，
        // 不会出现「界面上有、文件里没有」。
        let updated = Profile.Proxy(name: trimmed, type: type, fields: cleaned, maps: cleanedMaps)
        if let existingName {
            _ = store.renameProxy(from: existingName, to: updated)
            if existingName != trimmed {
                MergedTunnel.shared.clearRuntimeConfig(existingName)
                MergedTunnel.shared.renameSelectionReference(from: existingName, to: trimmed)
            }
        } else {
            _ = store.upsertProxy(updated)
        }
        MergedTunnel.shared.clearRuntimeConfig(trimmed)
        MergedVPN.shared.applyConfigLive()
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
        if let a = fields["authKey"] ?? fields["auth-key"], !a.isEmpty {
            cfg.authKey = a
        }
        if let h = fields["hostname"], !h.isEmpty { cfg.hostname = h }
        if let r = fields["routes"], !r.isEmpty { cfg.routes = r }
        if let d = fields["accept-dns"], !d.isEmpty { cfg.acceptDNS = Self.isOn(d) }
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
                    .buttonStyle(.bordered)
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
                    .buttonStyle(.bordered)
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
                Text("与下方 Auth Key 二选一；授权链接由 Tailscale 控制面下发。")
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

/// ZeroTier 名称下方的本机节点状态行。ZeroTier 没有账号登录与授权链接流程：
/// 节点以身份地址加入网络，是否授权、分配哪些地址由网络控制器决定，节点侧
/// 能展示的是本机节点地址（授权时管理员需要它）与已分配地址。
private struct ZeroTierStatusRow: View {
    let proxyName: String
    @State private var snapshot: ZeroTierStatusSnapshot?

    var body: some View {
        VStack(alignment: .trailing, spacing: 4) {
            if let snap = snapshot {
                HStack(spacing: 8) {
                    Spacer(minLength: 0)
                    Text("节点地址")
                        .font(.system(size: 11))
                        .foregroundStyle(.secondary)
                    Text(snap.address)
                        .font(.system(size: 11, design: .monospaced))
                        .textSelection(.enabled)
                    Button {
                        NSPasteboard.general.clearContents()
                        NSPasteboard.general.setString(snap.address, forType: .string)
                    } label: {
                        Image(systemName: "doc.on.doc").font(.system(size: 10))
                    }
                    .buttonStyle(.borderless)
                    .help("复制节点地址")
                }
                Text(snap.assigned.isEmpty
                     ? "尚未分配本机地址（等待网络控制器批准并下发地址）"
                     : "本机地址 \(snap.primaryIPv4 ?? snap.assigned.joined(separator: "、"))")
                    .font(.system(size: 10))
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.trailing)
            } else {
                Text("隧道连接后显示本机节点地址")
                    .font(.system(size: 10))
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, alignment: .trailing)
            }
        }
        .frame(maxWidth: .infinity, alignment: .trailing)
        .onAppear {
            MergedTunnel.fetchZeroTierStatus(engineName: proxyName) { data in
                guard let data, !data.isEmpty else { return }
                DispatchQueue.main.async {
                    snapshot = ZeroTierStatusSnapshot.parse(data)
                }
            }
        }
    }
}

/// 已登录后的 Tailnet 节点列表。
///
/// 不放进 Form 的 Section：它是运行时状态，不该再套一层配置卡片的包裹。
/// Tailnet 节点列表独立弹窗：由 Tailscale 卡片按钮触发。
struct TailnetPeersSheet: View {
    @ObservedObject var ts: TSManager
    @Environment(\.dismiss) private var dismiss

    private let refreshTimer = Timer.publish(every: 3, on: .main, in: .common).autoconnect()

    var body: some View {
        Form {
            Section {
                if !ts.loggedIn {
                    Text("请先在 Tailscale 配置中完成登录")
                        .font(.system(size: 12))
                        .foregroundStyle(.secondary)
                } else {
                    localNodeRow
                }
            } header: {
                HStack {
                    Text("本机节点")
                    Spacer()
                    Button {
                        ts.refresh()
                    } label: {
                        Label("刷新", systemImage: "arrow.clockwise")
                            .font(.system(size: 11))
                    }
                    .buttonStyle(.borderless)
                }
            }

            Section {
                if !ts.loggedIn {
                    Text("请先在 Tailscale 配置中完成登录")
                        .font(.system(size: 12))
                        .foregroundStyle(.secondary)
                } else if ts.peers.isEmpty {
                    Text("隧道连接后会在这里列出 Tailnet 节点")
                        .font(.system(size: 12))
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(ts.peers) { p in
                        peerRow(p)
                    }
                }
            } header: {
                HStack {
                    Text("Tailnet 节点（\(ts.peers.count)）")
                    Spacer()
                    if !ts.peers.isEmpty {
                        let onlineCount = ts.peers.filter(\.online).count
                        let directCount = ts.peers.filter(\.direct).count
                        Text("在线 \(onlineCount) · 直连 \(directCount)")
                            .font(.system(size: 11))
                            .foregroundStyle(.secondary)
                    }
                }
            }
        }
        .formStyle(.grouped)
        .sheetChrome(confirmTitle: "完成", onCancel: { dismiss() }, onConfirm: { dismiss() })
        .frame(width: 560, height: 520)
        .onAppear {
            ts.refresh()
        }
        .onReceive(refreshTimer) { _ in
            ts.refresh()
        }
    }

    private var localNodeRow: some View {
        VStack(alignment: .leading, spacing: 5) {
            HStack(spacing: 8) {
                Circle()
                    .fill(ts.backendState == "Running" ? Color.green : Color.orange)
                    .frame(width: 6, height: 6)
                Text("Tailnet")
                    .font(.system(size: 11))
                    .foregroundStyle(.secondary)
                Text(ts.tailnet.isEmpty ? "—" : ts.tailnet)
                    .font(.system(size: 12, weight: .medium, design: .monospaced))
                    .textSelection(.enabled)
                if !ts.tailnet.isEmpty {
                    copyButton(ts.tailnet, help: "复制 Tailnet 域名")
                }
                Spacer(minLength: 8)
                if ts.rxBytes + ts.txBytes > 0 {
                    Text("↓ \(formatBytes(ts.rxBytes))  ↑ \(formatBytes(ts.txBytes))")
                        .font(.system(size: 10, design: .monospaced))
                        .foregroundStyle(.secondary)
                }
            }
            ForEach(ts.selfIPs, id: \.self) { ip in
                HStack(spacing: 6) {
                    Text(ip.contains(":") ? "IPv6" : "IPv4")
                        .font(.system(size: 10))
                        .foregroundStyle(.tertiary)
                        .frame(width: 30, alignment: .leading)
                    Text(ip)
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundStyle(.secondary)
                        .textSelection(.enabled)
                    copyButton(ip, help: "复制 \(ip)")
                    Spacer(minLength: 0)
                }
                .padding(.leading, 14)
            }
        }
        .padding(.vertical, 2)
    }

    /// 节点行：分行展示域名/连接状态、标签/流量、IPv4、IPv6、直连端点与子网路由，避免信息截断。
    private func peerRow(_ p: TSPeer) -> some View {
        let displayName = p.name.isEmpty ? p.ip : p.name
        let hasTags = !p.os.isEmpty || p.exitNodeActive || p.exitNodeOption || p.hybridPQ
        let hasTraffic = p.rxBytes + p.txBytes > 0
        return VStack(alignment: .leading, spacing: 4) {
            HStack(spacing: 6) {
                Circle()
                    .fill(p.online ? Color.green : Color.secondary.opacity(0.35))
                    .frame(width: 6, height: 6)
                Text(displayName)
                    .font(.system(size: 12, weight: .medium))
                    .textSelection(.enabled)
                if !p.name.isEmpty {
                    copyButton(p.name, help: "复制域名：\(p.name)")
                }
                Spacer(minLength: 8)
                if let ms = p.latencyMs, ms > 0 {
                    Text("\(ms) ms")
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundStyle(.secondary)
                }
                Text(connectionLabel(p))
                    .font(.system(size: 11))
                    .foregroundStyle(p.direct ? .green : .secondary)
                    .fixedSize()
            }

            if hasTags || hasTraffic {
                HStack(spacing: 6) {
                    if !p.os.isEmpty {
                        Text(p.os)
                            .font(.system(size: 9))
                            .foregroundStyle(.secondary)
                            .padding(.horizontal, 4).padding(.vertical, 1)
                            .background(Color.secondary.opacity(0.12))
                            .clipShape(RoundedRectangle(cornerRadius: 3))
                    }
                    if p.exitNodeActive {
                        Text("出口·使用中")
                            .font(.system(size: 9, weight: .medium))
                            .foregroundStyle(.green)
                            .padding(.horizontal, 4).padding(.vertical, 1)
                            .background(Color.green.opacity(0.14))
                            .clipShape(RoundedRectangle(cornerRadius: 3))
                    } else if p.exitNodeOption {
                        Text("出口")
                            .font(.system(size: 9, weight: .medium))
                            .foregroundStyle(.orange)
                            .padding(.horizontal, 4).padding(.vertical, 1)
                            .background(Color.orange.opacity(0.14))
                            .clipShape(RoundedRectangle(cornerRadius: 3))
                    }
                    if p.hybridPQ {
                        Text("PQ")
                            .font(.system(size: 9, weight: .medium))
                            .foregroundStyle(.indigo)
                            .padding(.horizontal, 4).padding(.vertical, 1)
                            .background(Color.indigo.opacity(0.12))
                            .clipShape(RoundedRectangle(cornerRadius: 3))
                    }
                    Spacer(minLength: 4)
                    if hasTraffic {
                        Text("↓\(formatBytes(p.rxBytes))  ↑\(formatBytes(p.txBytes))")
                            .font(.system(size: 10, design: .monospaced))
                            .foregroundStyle(.secondary)
                    }
                }
                .padding(.leading, 12)
            }

            if !p.ip.isEmpty {
                detailLine(label: "IPv4", value: p.ip, copyHelp: "复制 IP：\(p.ip)")
            }
            if !p.ipv6.isEmpty {
                detailLine(label: "IPv6", value: p.ipv6, copyHelp: "复制 IPv6：\(p.ipv6)")
            }
            if !p.endpoint.isEmpty {
                detailLine(label: "端点", value: p.endpoint, copyHelp: "复制端点：\(p.endpoint)")
            }
            if !p.routes.isEmpty {
                HStack(alignment: .top, spacing: 6) {
                    Text("子网")
                        .font(.system(size: 10))
                        .foregroundStyle(.tertiary)
                        .frame(width: 28, alignment: .leading)
                    Text(p.routes.joined(separator: "、"))
                        .font(.system(size: 10, design: .monospaced))
                        .foregroundStyle(.secondary)
                        .textSelection(.enabled)
                    Spacer(minLength: 0)
                }
                .padding(.leading, 12)
            }
        }
        .padding(.vertical, 3)
    }

    private func detailLine(label: String, value: String, copyHelp: String) -> some View {
        HStack(spacing: 6) {
            Text(label)
                .font(.system(size: 10))
                .foregroundStyle(.tertiary)
                .frame(width: 28, alignment: .leading)
            Text(value)
                .font(.system(size: 11, design: .monospaced))
                .foregroundStyle(.secondary)
                .textSelection(.enabled)
            copyButton(value, help: copyHelp)
            Spacer(minLength: 0)
        }
        .padding(.leading, 12)
    }

    private func connectionLabel(_ p: TSPeer) -> String {
        if p.direct { return "直连" }
        if p.online {
            return p.relay.isEmpty ? "中继" : "中继 · \(p.relay)"
        }
        return "离线"
    }

    private func copyButton(_ value: String, help: String) -> some View {
        Button {
            NSPasteboard.general.clearContents()
            NSPasteboard.general.setString(value, forType: .string)
        } label: {
            Image(systemName: "doc.on.doc").font(.system(size: 10))
        }
        .buttonStyle(.borderless)
        .help(help)
        .disabled(value.isEmpty)
    }

    private func formatBytes(_ bytes: Int64) -> String {
        let b = Double(max(0, bytes))
        if b < 1024 { return "\(Int(b))B" }
        if b < 1024 * 1024 { return String(format: "%.1fK", b / 1024) }
        if b < 1024 * 1024 * 1024 { return String(format: "%.1fM", b / (1024 * 1024)) }
        return String(format: "%.2fG", b / (1024 * 1024 * 1024))
    }
}

/// EasyTier 网段节点与连接状态弹窗：由 EasyTier 卡片按钮触发。
struct EasyTierPeersSheet: View {
    let proxyName: String
    @Environment(\.dismiss) private var dismiss

    @State private var loading = true
    @State private var refreshing = false
    @State private var snapshot: EasyTierStatusSnapshot?
    @State private var errorMessage: String?
    @State private var totalSpeed: (rx: Double, tx: Double) = (0, 0)
    @State private var peerSpeeds: [Int: (rx: Double, tx: Double)] = [:]
    @State private var lastSample: (date: Date, totalRx: Int64, totalTx: Int64, peers: [Int: (rx: Int64, tx: Int64)])?

    private let refreshTimer = Timer.publish(every: 1, on: .main, in: .common).autoconnect()

    var body: some View {
        Form {
            Section {
                if loading && snapshot == nil {
                    HStack(spacing: 8) {
                        ProgressView().controlSize(.small)
                        Text("正在获取 EasyTier 节点状态…")
                            .font(.system(size: 12))
                            .foregroundStyle(.secondary)
                    }
                    .frame(height: 24)
                } else if let errorMessage, snapshot == nil {
                    Text(errorMessage)
                        .font(.system(size: 12))
                        .foregroundStyle(.secondary)
                } else if let snap = snapshot {
                    localNodeRow(snap)
                    if let err = snap.errorMsg, !err.isEmpty {
                        HStack(alignment: .top, spacing: 6) {
                            Image(systemName: "exclamationmark.triangle.fill")
                                .font(.system(size: 11))
                                .foregroundStyle(.orange)
                            Text(err)
                                .font(.system(size: 11))
                                .foregroundStyle(.orange)
                                .textSelection(.enabled)
                        }
                    }
                }
            } header: {
                HStack {
                    Text("本机节点（\(proxyName)）")
                    Spacer()
                    Button {
                        refresh(silent: false)
                    } label: {
                        Label("刷新", systemImage: "arrow.clockwise")
                            .font(.system(size: 11))
                    }
                    .buttonStyle(.borderless)
                    .disabled(loading)
                }
            }

            Section {
                if let snap = snapshot {
                    if snap.peers.isEmpty {
                        Text(snap.running ? "当前网段暂无其他在线节点" : "EasyTier 引擎未运行")
                            .font(.system(size: 12))
                            .foregroundStyle(.secondary)
                    } else {
                        ForEach(snap.peers) { peer in
                            peerRow(peer)
                        }
                    }
                } else if !loading {
                    Text("隧道连接并启动 EasyTier 后会在这里列出网段内的所有节点")
                        .font(.system(size: 12))
                        .foregroundStyle(.secondary)
                }
            } header: {
                HStack {
                    Text("网段节点（\(snapshot?.peers.count ?? 0)）")
                    Spacer()
                    if let snap = snapshot {
                        let directCount = snap.peers.filter(\.isDirect).count
                        if !snap.peers.isEmpty {
                            Text("直连 \(directCount) / 中继 \(snap.peers.count - directCount)")
                                .font(.system(size: 11))
                                .foregroundStyle(.secondary)
                        }
                    }
                }
            }
        }
        .formStyle(.grouped)
        .sheetChrome(confirmTitle: "完成", onCancel: { dismiss() }, onConfirm: { dismiss() })
        .frame(width: 540, height: 500)
        .onAppear {
            refresh(silent: false)
        }
        .onReceive(refreshTimer) { _ in
            if !refreshing {
                refresh(silent: true)
            }
        }
    }

    private func refresh(silent: Bool) {
        guard !refreshing else { return }
        refreshing = true
        if !silent {
            loading = true
            errorMessage = nil
        }
        MergedTunnel.fetchEasyTierStatus(engineName: proxyName) { data in
            DispatchQueue.main.async {
                refreshing = false
                loading = false
                guard let data, !data.isEmpty else {
                    if !silent || snapshot == nil {
                        snapshot = nil
                        errorMessage = "隧道未连接，或 EasyTier 节点「\(proxyName)」尚未启动"
                    }
                    return
                }
                if let parsed = EasyTierStatusSnapshot.parse(data) {
                    let now = Date()
                    if let prev = lastSample {
                        let dt = now.timeIntervalSince(prev.date)
                        if dt >= 0.2 {
                            totalSpeed = (
                                rx: Double(max(0, parsed.totalRxBytes - prev.totalRx)) / dt,
                                tx: Double(max(0, parsed.totalTxBytes - prev.totalTx)) / dt
                            )
                            var nextSpeeds: [Int: (rx: Double, tx: Double)] = [:]
                            for peer in parsed.peers {
                                if let old = prev.peers[peer.id] {
                                    nextSpeeds[peer.id] = (
                                        rx: Double(max(0, peer.rxBytes - old.rx)) / dt,
                                        tx: Double(max(0, peer.txBytes - old.tx)) / dt
                                    )
                                } else {
                                    nextSpeeds[peer.id] = (0, 0)
                                }
                            }
                            peerSpeeds = nextSpeeds
                        }
                    }
                    lastSample = (
                        date: now,
                        totalRx: parsed.totalRxBytes,
                        totalTx: parsed.totalTxBytes,
                        peers: Dictionary(uniqueKeysWithValues: parsed.peers.map { ($0.id, ($0.rxBytes, $0.txBytes)) })
                    )
                    snapshot = parsed
                    errorMessage = nil
                } else if !silent || snapshot == nil {
                    snapshot = nil
                    errorMessage = "无法解析 EasyTier 状态响应"
                }
            }
        }
    }

    private func localNodeRow(_ snap: EasyTierStatusSnapshot) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(spacing: 8) {
                Circle()
                    .fill(snap.running ? Color.green : Color.orange)
                    .frame(width: 6, height: 6)
                Text(snap.localHostname.isEmpty ? proxyName : snap.localHostname)
                    .font(.system(size: 12, weight: .medium))
                    .lineLimit(1)
                Text("本机")
                    .font(.system(size: 9))
                    .foregroundStyle(.secondary)
                    .padding(.horizontal, 4).padding(.vertical, 1)
                    .background(Color.secondary.opacity(0.12))
                    .clipShape(RoundedRectangle(cornerRadius: 3))
                Spacer(minLength: 8)
                if !snap.localIPv4.isEmpty {
                    Text(snap.localIPv4)
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .textSelection(.enabled)
                    copyIPButton(snap.localIPv4)
                }
                Text(snap.running ? "运行中" : "未运行")
                    .font(.system(size: 11))
                    .foregroundStyle(snap.running ? .green : .secondary)
            }
            Text(
                "速率 ↓\(EasyTierPeerEntry.formatSpeed(totalSpeed.rx)) ↑\(EasyTierPeerEntry.formatSpeed(totalSpeed.tx))"
                + "  ·  总计 ↓\(EasyTierPeerEntry.formatBytes(snap.totalRxBytes)) ↑\(EasyTierPeerEntry.formatBytes(snap.totalTxBytes))"
            )
            .font(.system(size: 10, design: .monospaced))
            .foregroundStyle(.secondary)
            .lineLimit(1)
            .padding(.leading, 14)
        }
        .padding(.vertical, 2)
    }

    private func peerRow(_ p: EasyTierPeerEntry) -> some View {
        let speed = peerSpeeds[p.id] ?? (0, 0)
        return VStack(alignment: .leading, spacing: 3) {
            HStack(spacing: 8) {
                Circle()
                    .fill(p.isDirect ? Color.green : Color.blue.opacity(0.8))
                    .frame(width: 6, height: 6)
                Text(p.displayName)
                    .font(.system(size: 12))
                    .lineLimit(1)
                if !p.protocolBadge.isEmpty {
                    Text(p.protocolBadge)
                        .font(.system(size: 9, weight: .medium))
                        .foregroundStyle(.secondary)
                        .padding(.horizontal, 4).padding(.vertical, 1)
                        .background(Color.secondary.opacity(0.12))
                        .clipShape(RoundedRectangle(cornerRadius: 3))
                }
                Spacer(minLength: 8)
                if !p.ipv4.isEmpty {
                    Text(p.ipv4)
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .textSelection(.enabled)
                    copyIPButton(p.ipv4)
                }
                Text(p.connectionSummary)
                    .font(.system(size: 11))
                    .foregroundStyle(p.isDirect ? .green : .secondary)
                    .lineLimit(1)
            }
            if !p.linkDetail.isEmpty {
                Text(p.linkDetail)
                    .font(.system(size: 10, design: .monospaced))
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .padding(.leading, 14)
            }
            Text(
                "速率 ↓\(EasyTierPeerEntry.formatSpeed(speed.rx)) ↑\(EasyTierPeerEntry.formatSpeed(speed.tx))"
                + "  ·  总计 ↓\(EasyTierPeerEntry.formatBytes(p.rxBytes)) ↑\(EasyTierPeerEntry.formatBytes(p.txBytes))"
            )
            .font(.system(size: 10, design: .monospaced))
            .foregroundStyle(.secondary)
            .lineLimit(1)
            .padding(.leading, 14)
        }
        .padding(.vertical, 2)
    }

    private func copyIPButton(_ ip: String) -> some View {
        let plainIP = ip.split(separator: "/").first.map(String.init) ?? ip
        return Button {
            NSPasteboard.general.clearContents()
            NSPasteboard.general.setString(plainIP, forType: .string)
        } label: {
            Image(systemName: "doc.on.doc").font(.system(size: 10))
        }
        .buttonStyle(.borderless)
        .help("复制 IP：\(plainIP)")
    }
}

struct EasyTierPeerEntry: Identifiable {
    let id: Int
    let hostname: String
    let ipv4: String
    let cost: Int
    let latencyMs: Int?
    let tunnelType: String
    let remoteURL: String
    let nextHopLabel: String
    let proxyCIDRs: [String]
    let rxBytes: Int64
    let txBytes: Int64

    var isDirect: Bool { cost <= 1 }

    var displayName: String {
        if !hostname.isEmpty { return hostname }
        if !ipv4.isEmpty { return ipv4 }
        return "Peer #\(id)"
    }

    var protocolBadge: String {
        if !tunnelType.isEmpty { return tunnelType.uppercased() }
        if cost > 1 { return "\(cost) 跳" }
        return ""
    }

    var connectionSummary: String {
        let mode = isDirect ? "直连" : "中继"
        if let ms = latencyMs, ms > 0 {
            return "\(mode) · \(ms) ms"
        }
        return mode
    }

    var linkDetail: String {
        var parts: [String] = []
        if !remoteURL.isEmpty {
            parts.append(remoteURL)
        } else if !nextHopLabel.isEmpty {
            parts.append(nextHopLabel)
        }
        if !proxyCIDRs.isEmpty {
            parts.append("子网: " + proxyCIDRs.joined(separator: ", "))
        }
        return parts.joined(separator: "  ·  ")
    }

    static func formatBytes(_ n: Int64) -> String {
        if n < 1024 {
            return "\(max(0, n)) B"
        }
        let formatter = ByteCountFormatter()
        formatter.allowedUnits = [.useKB, .useMB, .useGB]
        formatter.countStyle = .binary
        return formatter.string(fromByteCount: n)
    }

    static func formatSpeed(_ bytesPerSec: Double) -> String {
        let rounded = Int64(max(0, bytesPerSec).rounded())
        return "\(formatBytes(rounded))/s"
    }
}

struct EasyTierStatusSnapshot {
    let running: Bool
    let localHostname: String
    let localIPv4: String
    let totalRxBytes: Int64
    let totalTxBytes: Int64
    let errorMsg: String?
    let peers: [EasyTierPeerEntry]

    static func parse(_ data: Data) -> EasyTierStatusSnapshot? {
        guard let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return nil
        }
        let running = (root["running"] as? Bool) ?? false
        let errorMsg = root["error_msg"] as? String
        let myNode = root["my_node_info"] as? [String: Any] ?? [:]
        let localHostname = (myNode["hostname"] as? String) ?? (root["dev_name"] as? String) ?? ""
        let localIPv4 = Self.extractIPv4(from: myNode["virtual_ipv4"] as? [String: Any], includeMask: true) ?? ""

        // 先收集直连链路表（peers），按 peer_id 建索引，便于和 routes 合并。
        struct DirectLinkInfo {
            let hostname: String
            let tunnelType: String
            let remoteURL: String
            let latencyMs: Int?
            let rxBytes: Int64
            let txBytes: Int64
        }
        var linkByPeerID: [Int: DirectLinkInfo] = [:]
        if let rawPeers = root["peers"] as? [[String: Any]] {
            for item in rawPeers {
                guard let pid = Self.intValue(item["peer_id"]) else { continue }
                let host = (item["hostname"] as? String) ?? ""
                let conns = item["conns"] as? [[String: Any]] ?? []
                let activeConn = conns.first(where: { ($0["is_closed"] as? Bool) != true }) ?? conns.first
                let tunnel = activeConn?["tunnel"] as? [String: Any]
                let tunnelType = (tunnel?["tunnel_type"] as? String) ?? ""
                let remoteAddr = tunnel?["remote_addr"] as? [String: Any]
                let remoteURL = (remoteAddr?["url"] as? String) ?? ""
                let stats = activeConn?["stats"] as? [String: Any]
                let latencyUs = Self.intValue(stats?["latency_us"]) ?? 0
                let latencyMs = latencyUs > 0 ? max(1, latencyUs / 1000) : nil
                let rx = Self.int64Value(stats?["rx_bytes"]) ?? 0
                let tx = Self.int64Value(stats?["tx_bytes"]) ?? 0
                linkByPeerID[pid] = DirectLinkInfo(
                    hostname: host,
                    tunnelType: tunnelType,
                    remoteURL: remoteURL,
                    latencyMs: latencyMs,
                    rxBytes: rx,
                    txBytes: tx
                )
            }
        }

        // 先建立 peer_id -> (hostname, ipv4) 索引，便于为中继节点解析“经由哪一跳”。
        let rawRoutes = root["routes"] as? [[String: Any]] ?? []
        var routeMetaByPeerID: [Int: (hostname: String, ipv4: String)] = [:]
        for route in rawRoutes {
            guard let pid = Self.intValue(route["peer_id"]) else { continue }
            let host = (route["hostname"] as? String) ?? ""
            let ip = Self.extractIPv4(from: route["ipv4_addr"] as? [String: Any], includeMask: false) ?? ""
            routeMetaByPeerID[pid] = (host, ip)
        }

        var entries: [EasyTierPeerEntry] = []
        var seenPeerIDs = Set<Int>()
        for route in rawRoutes {
            guard let pid = Self.intValue(route["peer_id"]) else { continue }
            seenPeerIDs.insert(pid)
            let link = linkByPeerID[pid]
            let routeHost = (route["hostname"] as? String) ?? ""
            let ipv4 = Self.extractIPv4(from: route["ipv4_addr"] as? [String: Any], includeMask: false) ?? ""
            let cost = Self.intValue(route["cost"]) ?? (link != nil ? 1 : 2)
            let effectiveCost = link != nil ? 1 : max(1, cost)
            let routeLatency = Self.intValue(route["path_latency"])
            let effectiveLatency: Int? = {
                if let l = link?.latencyMs, l > 0 { return l }
                if let r = routeLatency, r > 0 { return r }
                return nil
            }()
            let cidrs = route["proxy_cidrs"] as? [String] ?? []
            let routeRx = Self.int64Value(route["rx_bytes"]) ?? 0
            let routeTx = Self.int64Value(route["tx_bytes"]) ?? 0

            var nextHopLabel = ""
            if effectiveCost > 1,
               let hopID = Self.intValue(route["next_hop_peer_id"]),
               hopID != pid {
                let hopLink = linkByPeerID[hopID]
                let hopMeta = routeMetaByPeerID[hopID]
                let hopName: String = {
                    if let h = hopMeta?.hostname, !h.isEmpty { return h }
                    if let h = hopLink?.hostname, !h.isEmpty { return h }
                    if let ip = hopMeta?.ipv4, !ip.isEmpty { return ip }
                    return "Peer #\(hopID)"
                }()
                if let hopURL = hopLink?.remoteURL, !hopURL.isEmpty {
                    nextHopLabel = "经由 \(hopName) (\(hopURL))"
                } else if let hopIP = hopMeta?.ipv4, !hopIP.isEmpty, hopIP != hopName {
                    nextHopLabel = "经由 \(hopName) (\(hopIP))"
                } else {
                    nextHopLabel = "经由 \(hopName)"
                }
            }

            entries.append(EasyTierPeerEntry(
                id: pid,
                hostname: routeHost.isEmpty ? (link?.hostname ?? "") : routeHost,
                ipv4: ipv4,
                cost: effectiveCost,
                latencyMs: effectiveLatency,
                tunnelType: link?.tunnelType ?? "",
                remoteURL: link?.remoteURL ?? "",
                nextHopLabel: nextHopLabel,
                proxyCIDRs: cidrs,
                rxBytes: link?.rxBytes ?? routeRx,
                txBytes: link?.txBytes ?? routeTx
            ))
        }

        // 兜底：已在直连表里但尚未同步路由的节点也显示出来。
        for (pid, link) in linkByPeerID where !seenPeerIDs.contains(pid) {
            entries.append(EasyTierPeerEntry(
                id: pid,
                hostname: link.hostname,
                ipv4: "",
                cost: 1,
                latencyMs: link.latencyMs,
                tunnelType: link.tunnelType,
                remoteURL: link.remoteURL,
                nextHopLabel: "",
                proxyCIDRs: [],
                rxBytes: link.rxBytes,
                txBytes: link.txBytes
            ))
        }

        entries.sort { lhs, rhs in
            if lhs.isDirect != rhs.isDirect { return lhs.isDirect }
            return lhs.displayName.localizedCaseInsensitiveCompare(rhs.displayName) == .orderedAscending
        }

        let fallbackTotalRx = linkByPeerID.values.reduce(Int64(0)) { $0 + $1.rxBytes }
        let fallbackTotalTx = linkByPeerID.values.reduce(Int64(0)) { $0 + $1.txBytes }
        let totalRxBytes = Self.int64Value(myNode["rx_bytes"]) ?? fallbackTotalRx
        let totalTxBytes = Self.int64Value(myNode["tx_bytes"]) ?? fallbackTotalTx

        return EasyTierStatusSnapshot(
            running: running,
            localHostname: localHostname,
            localIPv4: localIPv4,
            totalRxBytes: totalRxBytes,
            totalTxBytes: totalTxBytes,
            errorMsg: errorMsg,
            peers: entries
        )
    }

    private static func extractIPv4(from dict: [String: Any]?, includeMask: Bool) -> String? {
        guard let dict,
              let addrObj = dict["address"] as? [String: Any],
              let raw = intValue(addrObj["addr"]) else { return nil }
        let v = UInt32(truncatingIfNeeded: raw)
        let ip = "\((v >> 24) & 0xFF).\((v >> 16) & 0xFF).\((v >> 8) & 0xFF).\(v & 0xFF)"
        if includeMask, let len = intValue(dict["network_length"]), len > 0 && len <= 32 {
            return "\(ip)/\(len)"
        }
        return ip
    }

    private static func intValue(_ any: Any?) -> Int? {
        if let v = any as? Int { return v }
        if let v = any as? NSNumber { return v.intValue }
        return nil
    }

    private static func int64Value(_ any: Any?) -> Int64? {
        if let v = any as? Int64 { return v }
        if let v = any as? Int { return Int64(v) }
        if let v = any as? NSNumber { return v.int64Value }
        return nil
    }
}

struct ZeroTierPeerEntry: Identifiable {
    let address: String
    let role: String
    let direct: Bool
    let latencyMs: Int?
    let endpoint: String?
    let ips: [String]

    var id: String { address }
    var isMoon: Bool { role == "MOON" }
    var isPlanet: Bool { role == "PLANET" }
    var isRoot: Bool { isMoon || isPlanet }
}

/// ZeroTier 运行时状态（对应 ZTNode.statusSnapshot 的 JSON）。
struct ZeroTierStatusSnapshot {
    let address: String
    let network: String
    let online: Bool
    let assigned: [String]
    let routes: [String]
    let peers: [ZeroTierPeerEntry]

    var primaryIPv4: String? {
        guard let first = assigned.first(where: { !$0.contains(":") }) else { return nil }
        if let slash = first.firstIndex(of: "/") {
            return String(first[..<slash])
        }
        return first
    }

    static func parse(_ data: Data) -> ZeroTierStatusSnapshot? {
        guard let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let address = root["address"] as? String, !address.isEmpty else {
            return nil
        }
        let rawPeers = root["peers"] as? [[String: Any]] ?? []
        var peers: [ZeroTierPeerEntry] = []
        for item in rawPeers {
            guard let addr = item["address"] as? String, !addr.isEmpty else { continue }
            let latency = (item["latencyMs"] as? Int) ?? (item["latencyMs"] as? NSNumber)?.intValue
            let ep = (item["endpoint"] as? String).flatMap { $0.isEmpty ? nil : $0 }
            let ips = (item["ips"] as? [String]) ?? []
            peers.append(ZeroTierPeerEntry(
                address: addr,
                role: (item["role"] as? String) ?? "",
                direct: (item["direct"] as? Bool) ?? false,
                latencyMs: latency,
                endpoint: ep,
                ips: ips
            ))
        }
        peers.sort { lhs, rhs in
            if lhs.isMoon != rhs.isMoon { return lhs.isMoon }
            if lhs.isRoot != rhs.isRoot { return lhs.isRoot }
            if lhs.ips.isEmpty != rhs.ips.isEmpty { return !lhs.ips.isEmpty }
            if lhs.direct != rhs.direct { return lhs.direct }
            return lhs.address < rhs.address
        }
        return ZeroTierStatusSnapshot(
            address: address,
            network: (root["network"] as? String) ?? "",
            online: (root["online"] as? Bool) ?? false,
            assigned: (root["assigned"] as? [String]) ?? [],
            routes: (root["routes"] as? [String]) ?? [],
            peers: peers
        )
    }
}

/// ZeroTier 节点与连接状态弹窗：由 ZeroTier 卡片按钮触发。
struct ZeroTierPeersSheet: View {
    let proxyName: String
    @Environment(\.dismiss) private var dismiss

    @State private var loading = true
    @State private var refreshing = false
    @State private var snapshot: ZeroTierStatusSnapshot?
    @State private var errorMessage: String?

    private let refreshTimer = Timer.publish(every: 3, on: .main, in: .common).autoconnect()

    var body: some View {
        Form {
            Section {
                if loading && snapshot == nil {
                    HStack(spacing: 8) {
                        ProgressView().controlSize(.small)
                        Text("正在获取 ZeroTier 节点状态…")
                            .font(.system(size: 12))
                            .foregroundStyle(.secondary)
                    }
                    .frame(height: 24)
                } else if let errorMessage, snapshot == nil {
                    Text(errorMessage)
                        .font(.system(size: 12))
                        .foregroundStyle(.secondary)
                } else if let snap = snapshot {
                    localNodeRow(snap)
                }
            } header: {
                HStack {
                    Text("本机节点（\(proxyName)）")
                    Spacer()
                    Button {
                        refresh(silent: false)
                    } label: {
                        Label("刷新", systemImage: "arrow.clockwise")
                            .font(.system(size: 11))
                    }
                    .buttonStyle(.borderless)
                    .disabled(loading)
                }
            }

            Section {
                if let snap = snapshot {
                    if snap.peers.isEmpty {
                        Text("暂无对等节点记录。与网络成员建立通信后会在这里列出。")
                            .font(.system(size: 12))
                            .foregroundStyle(.secondary)
                    } else {
                        ForEach(snap.peers) { peer in
                            peerRow(peer)
                        }
                    }
                } else if !loading {
                    Text("隧道连接并启动 ZeroTier 后会在这里列出对等节点")
                        .font(.system(size: 12))
                        .foregroundStyle(.secondary)
                }
            } header: {
                Text("对等节点与根服务器（\(snapshot?.peers.count ?? 0)）")
            } footer: {
                Text("这里列出本机实际通信过的对等节点与根服务器；虚拟 IP 在发生通信（ARP）后自动识别，ZeroTier 协议本身不下发控制台节点名称。")
                    .font(.system(size: 10))
            }
        }
        .formStyle(.grouped)
        .sheetChrome(confirmTitle: "完成", onCancel: { dismiss() }, onConfirm: { dismiss() })
        .frame(width: 540, height: 500)
        .onAppear {
            refresh(silent: false)
        }
        .onReceive(refreshTimer) { _ in
            if !refreshing {
                refresh(silent: true)
            }
        }
    }

    private func refresh(silent: Bool) {
        guard !refreshing else { return }
        refreshing = true
        if !silent {
            loading = true
            errorMessage = nil
        }
        MergedTunnel.fetchZeroTierStatus(engineName: proxyName) { data in
            DispatchQueue.main.async {
                refreshing = false
                loading = false
                guard let data, !data.isEmpty else {
                    if !silent || snapshot == nil {
                        snapshot = nil
                        errorMessage = "隧道未连接，或 ZeroTier 节点「\(proxyName)」尚未启动"
                    }
                    return
                }
                if let parsed = ZeroTierStatusSnapshot.parse(data) {
                    snapshot = parsed
                    errorMessage = nil
                } else if !silent || snapshot == nil {
                    snapshot = nil
                    errorMessage = "无法解析 ZeroTier 状态响应"
                }
            }
        }
    }

    private func localNodeRow(_ snap: ZeroTierStatusSnapshot) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(spacing: 8) {
                Circle()
                    .fill(snap.online ? Color.green : Color.orange)
                    .frame(width: 6, height: 6)
                Text("节点地址")
                    .font(.system(size: 12))
                    .foregroundStyle(.secondary)
                Text(snap.address)
                    .font(.system(size: 12, weight: .medium, design: .monospaced))
                    .textSelection(.enabled)
                copyButton(snap.address, help: "复制节点地址")
                Spacer(minLength: 8)
                Text(snap.online ? "在线" : "离线")
                    .font(.system(size: 11))
                    .foregroundStyle(snap.online ? .green : .secondary)
            }
            HStack(spacing: 8) {
                Text("网络")
                    .font(.system(size: 11))
                    .foregroundStyle(.secondary)
                Text(snap.network)
                    .font(.system(size: 11, design: .monospaced))
                    .foregroundStyle(.secondary)
                    .textSelection(.enabled)
            }
            HStack(spacing: 8) {
                Text("本机地址")
                    .font(.system(size: 11))
                    .foregroundStyle(.secondary)
                if snap.assigned.isEmpty {
                    Text("尚未分配（等待网络控制器批准并下发地址）")
                        .font(.system(size: 11))
                        .foregroundStyle(.secondary)
                } else {
                    Text(snap.assigned.joined(separator: "、"))
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundStyle(.secondary)
                        .textSelection(.enabled)
                }
            }
        }
    }

    private func peerRow(_ peer: ZeroTierPeerEntry) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            HStack(spacing: 8) {
                Circle()
                    .fill(peer.direct ? Color.green : Color.secondary.opacity(0.35))
                    .frame(width: 6, height: 6)
                Text(peer.address)
                    .font(.system(size: 12, design: .monospaced))
                    .lineLimit(1)
                    .textSelection(.enabled)
                copyButton(peer.address, help: "复制节点地址")
                if peer.isMoon {
                    Text("Moon")
                        .font(.system(size: 9, weight: .medium))
                        .foregroundStyle(.blue)
                        .padding(.horizontal, 4).padding(.vertical, 1)
                        .background(Color.blue.opacity(0.12))
                        .clipShape(RoundedRectangle(cornerRadius: 3))
                } else if peer.isPlanet {
                    Text("根服务器")
                        .font(.system(size: 9))
                        .foregroundStyle(.secondary)
                        .padding(.horizontal, 4).padding(.vertical, 1)
                        .background(Color.secondary.opacity(0.12))
                        .clipShape(RoundedRectangle(cornerRadius: 3))
                }
                Spacer(minLength: 8)
                if let latencyMs = peer.latencyMs {
                    Text("\(latencyMs) ms")
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundStyle(.secondary)
                }
                Text(peer.direct ? "直连" : "中继")
                    .font(.system(size: 11))
                    .foregroundStyle(peer.direct ? .green : .secondary)
            }
            if !peer.ips.isEmpty {
                HStack(spacing: 6) {
                    Text("虚拟 IP")
                        .font(.system(size: 10))
                        .foregroundStyle(.tertiary)
                        .frame(width: 40, alignment: .leading)
                    Text(peer.ips.joined(separator: "、"))
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundStyle(.primary.opacity(0.85))
                        .textSelection(.enabled)
                    copyButton(peer.ips[0], help: "复制虚拟 IP")
                    Spacer(minLength: 0)
                }
                .padding(.leading, 14)
            }
            if let ep = peer.endpoint {
                HStack(spacing: 6) {
                    Text("端点")
                        .font(.system(size: 10))
                        .foregroundStyle(.tertiary)
                        .frame(width: 40, alignment: .leading)
                    Text(ep)
                        .font(.system(size: 10, design: .monospaced))
                        .foregroundStyle(.secondary)
                        .textSelection(.enabled)
                    copyButton(ep, help: "复制端点")
                    Spacer(minLength: 0)
                }
                .padding(.leading, 14)
            }
        }
        .padding(.vertical, 2)
    }

    private func copyButton(_ value: String, help: String) -> some View {
        Button {
            NSPasteboard.general.clearContents()
            NSPasteboard.general.setString(value, forType: .string)
        } label: {
            Image(systemName: "doc.on.doc").font(.system(size: 10))
        }
        .buttonStyle(.borderless)
        .help(help)
        .disabled(value.isEmpty)
    }
}

// MARK: - WireGuard 状态面板

struct WireGuardPeerEntry: Identifiable, Equatable {
    let publicKey: String
    let hasPresharedKey: Bool
    let endpoint: String
    let lastHandshake: Int64
    let rxBytes: UInt64
    let txBytes: UInt64
    let keepalive: Int
    let allowedIPs: [String]

    var id: String { publicKey }

    /// 3 分钟内有握手视为活跃（WireGuard REJECT_AFTER_TIME = 180s）。
    var isActive: Bool {
        guard lastHandshake > 0 else { return false }
        return Date().timeIntervalSince1970 - TimeInterval(lastHandshake) < 180
    }
}

struct WireGuardStatusSnapshot: Equatable {
    let engine: String
    let addresses: [String]
    let routes: [String]
    let dns: [String]
    let mtu: Int
    let peers: [WireGuardPeerEntry]

    static func parse(_ data: Data) -> WireGuardStatusSnapshot? {
        guard let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let type = root["type"] as? String, type == "wireguard" else {
            return nil
        }
        let rawPeers = root["peers"] as? [[String: Any]] ?? []
        let peers: [WireGuardPeerEntry] = rawPeers.compactMap { item in
            guard let pub = item["publicKey"] as? String, !pub.isEmpty else { return nil }
            let hs = (item["lastHandshake"] as? NSNumber)?.int64Value ?? 0
            let rx = (item["rxBytes"] as? NSNumber)?.uint64Value ?? 0
            let tx = (item["txBytes"] as? NSNumber)?.uint64Value ?? 0
            let ka = (item["keepalive"] as? NSNumber)?.intValue ?? 0
            return WireGuardPeerEntry(
                publicKey: pub,
                hasPresharedKey: (item["hasPresharedKey"] as? Bool) ?? false,
                endpoint: (item["endpoint"] as? String) ?? "",
                lastHandshake: hs,
                rxBytes: rx,
                txBytes: tx,
                keepalive: ka,
                allowedIPs: (item["allowedIPs"] as? [String]) ?? []
            )
        }
        return WireGuardStatusSnapshot(
            engine: (root["engine"] as? String) ?? "",
            addresses: (root["addresses"] as? [String]) ?? [],
            routes: (root["routes"] as? [String]) ?? [],
            dns: (root["dns"] as? [String]) ?? [],
            mtu: (root["mtu"] as? NSNumber)?.intValue ?? 1280,
            peers: peers
        )
    }
}

/// WireGuard 运行状态弹窗：由 WireGuard 卡片按钮触发。
struct WireGuardStatusSheet: View {
    let proxyName: String
    @Environment(\.dismiss) private var dismiss

    @State private var loading = true
    @State private var refreshing = false
    @State private var snapshot: WireGuardStatusSnapshot?
    @State private var errorMessage: String?

    private let refreshTimer = Timer.publish(every: 3, on: .main, in: .common).autoconnect()

    var body: some View {
        Form {
            Section {
                if loading && snapshot == nil {
                    HStack(spacing: 8) {
                        ProgressView().controlSize(.small)
                        Text("正在获取 WireGuard 状态…")
                            .font(.system(size: 12))
                            .foregroundStyle(.secondary)
                    }
                    .frame(height: 24)
                } else if let errorMessage, snapshot == nil {
                    Text(errorMessage)
                        .font(.system(size: 12))
                        .foregroundStyle(.secondary)
                } else if let snap = snapshot {
                    localInterfaceRow(snap)
                }
            } header: {
                HStack {
                    Text("本机接口（\(proxyName)）")
                    Spacer()
                    Button {
                        refresh(silent: false)
                    } label: {
                        Label("刷新", systemImage: "arrow.clockwise")
                            .font(.system(size: 11))
                    }
                    .buttonStyle(.borderless)
                    .disabled(loading)
                }
            }

            Section {
                if let snap = snapshot {
                    if snap.peers.isEmpty {
                        Text("暂无已配置的对端（Peer）。")
                            .font(.system(size: 12))
                            .foregroundStyle(.secondary)
                    } else {
                        ForEach(snap.peers) { peer in
                            peerRow(peer)
                        }
                    }
                } else if !loading {
                    Text("隧道连接并启动 WireGuard 后会在这里列出对端握手与流量状态")
                        .font(.system(size: 12))
                        .foregroundStyle(.secondary)
                }
            } header: {
                Text("对端节点（\(snapshot?.peers.count ?? 0)）")
            }
        }
        .formStyle(.grouped)
        .sheetChrome(confirmTitle: "完成", onCancel: { dismiss() }, onConfirm: { dismiss() })
        .frame(width: 560, height: 520)
        .onAppear {
            refresh(silent: false)
        }
        .onReceive(refreshTimer) { _ in
            if !refreshing {
                refresh(silent: true)
            }
        }
    }

    private func refresh(silent: Bool) {
        guard !refreshing else { return }
        refreshing = true
        if !silent {
            loading = true
            errorMessage = nil
        }
        MergedTunnel.fetchWireGuardStatus(engineName: proxyName) { data in
            DispatchQueue.main.async {
                refreshing = false
                loading = false
                guard let data, !data.isEmpty else {
                    if !silent || snapshot == nil {
                        snapshot = nil
                        errorMessage = "隧道未连接，或 WireGuard 节点「\(proxyName)」尚未启动"
                    }
                    return
                }
                if let parsed = WireGuardStatusSnapshot.parse(data) {
                    snapshot = parsed
                    errorMessage = nil
                } else if !silent || snapshot == nil {
                    snapshot = nil
                    errorMessage = "无法解析 WireGuard 状态响应"
                }
            }
        }
    }

    private func localInterfaceRow(_ snap: WireGuardStatusSnapshot) -> some View {
        let anyActive = snap.peers.contains(where: \.isActive)
        return VStack(alignment: .leading, spacing: 5) {
            HStack(spacing: 8) {
                Circle()
                    .fill(anyActive ? Color.green : Color.orange)
                    .frame(width: 6, height: 6)
                Text(proxyName)
                    .font(.system(size: 12, weight: .medium))
                Text("MTU \(snap.mtu)")
                    .font(.system(size: 10, design: .monospaced))
                    .foregroundStyle(.secondary)
                    .padding(.horizontal, 5).padding(.vertical, 1)
                    .background(Color.secondary.opacity(0.12))
                    .clipShape(RoundedRectangle(cornerRadius: 3))
                Spacer(minLength: 8)
                Text(anyActive ? "已握手" : "待握手")
                    .font(.system(size: 11))
                    .foregroundStyle(anyActive ? .green : .secondary)
            }
            if !snap.addresses.isEmpty {
                detailLine(label: "本机地址", value: snap.addresses.joined(separator: "、"), copyValue: snap.addresses[0], copyHelp: "复制本机地址")
            }
            if !snap.dns.isEmpty {
                detailLine(label: "DNS", value: snap.dns.joined(separator: "、"), copyValue: snap.dns[0], copyHelp: "复制 DNS")
            }
            if !snap.routes.isEmpty {
                detailLine(label: "路由", value: snap.routes.joined(separator: "、"), copyValue: snap.routes.joined(separator: ", "), copyHelp: "复制路由列表")
            }
        }
        .padding(.vertical, 2)
    }

    private func peerRow(_ peer: WireGuardPeerEntry) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(spacing: 8) {
                Circle()
                    .fill(peer.isActive ? Color.green : Color.secondary.opacity(0.35))
                    .frame(width: 6, height: 6)
                Text(peer.endpoint.isEmpty ? "未指定端点" : peer.endpoint)
                    .font(.system(size: 12, weight: .medium, design: .monospaced))
                    .textSelection(.enabled)
                if !peer.endpoint.isEmpty {
                    copyButton(peer.endpoint, help: "复制端点")
                }
                if peer.hasPresharedKey {
                    Text("PSK")
                        .font(.system(size: 9, weight: .medium))
                        .foregroundStyle(.purple)
                        .padding(.horizontal, 4).padding(.vertical, 1)
                        .background(Color.purple.opacity(0.12))
                        .clipShape(RoundedRectangle(cornerRadius: 3))
                }
                Spacer(minLength: 8)
                Text(Self.formatRelativeTime(peer.lastHandshake, emptyLabel: "未握手"))
                    .font(.system(size: 11))
                    .foregroundStyle(peer.isActive ? .green : .secondary)
            }
            detailLine(label: "公钥", value: peer.publicKey, copyValue: peer.publicKey, copyHelp: "复制公钥")
            if !peer.allowedIPs.isEmpty {
                detailLine(label: "允许网段", value: peer.allowedIPs.joined(separator: "、"), copyValue: peer.allowedIPs.joined(separator: ", "), copyHelp: "复制允许网段")
            }
            HStack(spacing: 6) {
                Text("流量")
                    .font(.system(size: 10))
                    .foregroundStyle(.tertiary)
                    .frame(width: 48, alignment: .leading)
                Text("↓ \(Self.formatBytes(peer.rxBytes))   ↑ \(Self.formatBytes(peer.txBytes))")
                    .font(.system(size: 11, design: .monospaced))
                    .foregroundStyle(.secondary)
                if peer.keepalive > 0 {
                    Text("· 保活 \(peer.keepalive)s")
                        .font(.system(size: 10))
                        .foregroundStyle(.tertiary)
                }
                Spacer(minLength: 0)
            }
            .padding(.leading, 14)
        }
        .padding(.vertical, 3)
    }

    private func detailLine(label: String, value: String, copyValue: String? = nil, copyHelp: String = "") -> some View {
        HStack(alignment: .top, spacing: 6) {
            Text(label)
                .font(.system(size: 10))
                .foregroundStyle(.tertiary)
                .frame(width: 48, alignment: .leading)
                .padding(.top, 1)
            Text(value)
                .font(.system(size: 11, design: .monospaced))
                .foregroundStyle(.primary.opacity(0.85))
                .textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
            if let copyValue, !copyValue.isEmpty {
                copyButton(copyValue, help: copyHelp)
            }
            Spacer(minLength: 0)
        }
        .padding(.leading, 14)
    }

    private func copyButton(_ value: String, help: String) -> some View {
        Button {
            NSPasteboard.general.clearContents()
            NSPasteboard.general.setString(value, forType: .string)
        } label: {
            Image(systemName: "doc.on.doc").font(.system(size: 10))
        }
        .buttonStyle(.borderless)
        .help(help)
        .disabled(value.isEmpty)
    }

    static func formatBytes(_ bytes: UInt64) -> String {
        if bytes < 1024 { return "\(bytes) B" }
        let kb = Double(bytes) / 1024.0
        if kb < 1024 { return String(format: "%.1f KB", kb) }
        let mb = kb / 1024.0
        if mb < 1024 { return String(format: "%.1f MB", mb) }
        return String(format: "%.2f GB", mb / 1024.0)
    }

    static func formatRelativeTime(_ unixSec: Int64, emptyLabel: String) -> String {
        guard unixSec > 0 else { return emptyLabel }
        let delta = max(0, Int(Date().timeIntervalSince1970) - Int(unixSec))
        if delta < 5 { return "刚刚" }
        if delta < 60 { return "\(delta) 秒前" }
        if delta < 3600 { return "\(delta / 60) 分钟前" }
        if delta < 86400 { return "\(delta / 3600) 小时前" }
        return "\(delta / 86400) 天前"
    }
}

// MARK: - OpenVPN 状态面板

struct OpenVPNStatusSnapshot: Equatable {
    let engine: String
    let connected: Bool
    let server: String
    let proto: String
    let localIP: String
    let assigned: [String]
    let gateway: String
    let routes: [String]
    let dns: [String]
    let mtu: Int
    let cipher: String
    let tlsVersion: String
    let tlsCipher: String
    let peerID: Int
    let keyID: Int
    let outKeyID: Int
    let rxPackets: UInt64
    let txPackets: UInt64
    let rxBytes: UInt64
    let txBytes: UInt64
    let lastReceive: Int64
    let error: String

    static func parse(_ data: Data) -> OpenVPNStatusSnapshot? {
        guard let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let type = root["type"] as? String, type == "openvpn" else {
            return nil
        }
        let state = (root["state"] as? String) ?? ""
        return OpenVPNStatusSnapshot(
            engine: (root["engine"] as? String) ?? "",
            connected: state == "connected",
            server: (root["server"] as? String) ?? "",
            proto: (root["proto"] as? String) ?? "",
            localIP: (root["localIP"] as? String) ?? "",
            assigned: (root["assigned"] as? [String]) ?? [],
            gateway: (root["gateway"] as? String) ?? "",
            routes: (root["routes"] as? [String]) ?? [],
            dns: (root["dns"] as? [String]) ?? [],
            mtu: (root["mtu"] as? NSNumber)?.intValue ?? 1500,
            cipher: (root["cipher"] as? String) ?? "",
            tlsVersion: (root["tlsVersion"] as? String) ?? "",
            tlsCipher: (root["tlsCipher"] as? String) ?? "",
            peerID: (root["peerID"] as? NSNumber)?.intValue ?? -1,
            keyID: (root["keyID"] as? NSNumber)?.intValue ?? 0,
            outKeyID: (root["outKeyID"] as? NSNumber)?.intValue ?? 0,
            rxPackets: (root["rxPackets"] as? NSNumber)?.uint64Value ?? 0,
            txPackets: (root["txPackets"] as? NSNumber)?.uint64Value ?? 0,
            rxBytes: (root["rxBytes"] as? NSNumber)?.uint64Value ?? 0,
            txBytes: (root["txBytes"] as? NSNumber)?.uint64Value ?? 0,
            lastReceive: (root["lastReceive"] as? NSNumber)?.int64Value ?? 0,
            error: (root["error"] as? String) ?? ""
        )
    }
}

/// OpenVPN 运行状态弹窗：由 OpenVPN 卡片按钮触发。
struct OpenVPNStatusSheet: View {
    let proxyName: String
    @Environment(\.dismiss) private var dismiss

    @State private var loading = true
    @State private var refreshing = false
    @State private var snapshot: OpenVPNStatusSnapshot?
    @State private var errorMessage: String?

    private let refreshTimer = Timer.publish(every: 3, on: .main, in: .common).autoconnect()

    var body: some View {
        Form {
            Section {
                if loading && snapshot == nil {
                    HStack(spacing: 8) {
                        ProgressView().controlSize(.small)
                        Text("正在获取 OpenVPN 状态…")
                            .font(.system(size: 12))
                            .foregroundStyle(.secondary)
                    }
                    .frame(height: 24)
                } else if let errorMessage, snapshot == nil {
                    Text(errorMessage)
                        .font(.system(size: 12))
                        .foregroundStyle(.secondary)
                } else if let snap = snapshot {
                    connectionSection(snap)
                }
            } header: {
                HStack {
                    Text("连接状态（\(proxyName)）")
                    Spacer()
                    Button {
                        refresh(silent: false)
                    } label: {
                        Label("刷新", systemImage: "arrow.clockwise")
                            .font(.system(size: 11))
                    }
                    .buttonStyle(.borderless)
                    .disabled(loading)
                }
            }

            if let snap = snapshot {
                Section("加密与会话") {
                    cryptoSection(snap)
                }

                Section("网络与路由") {
                    networkSection(snap)
                }
            }
        }
        .formStyle(.grouped)
        .sheetChrome(confirmTitle: "完成", onCancel: { dismiss() }, onConfirm: { dismiss() })
        .frame(width: 560, height: 520)
        .onAppear {
            refresh(silent: false)
        }
        .onReceive(refreshTimer) { _ in
            if !refreshing {
                refresh(silent: true)
            }
        }
    }

    private func refresh(silent: Bool) {
        guard !refreshing else { return }
        refreshing = true
        if !silent {
            loading = true
            errorMessage = nil
        }
        MergedTunnel.fetchOpenVPNStatus(engineName: proxyName) { data in
            DispatchQueue.main.async {
                refreshing = false
                loading = false
                guard let data, !data.isEmpty else {
                    if !silent || snapshot == nil {
                        snapshot = nil
                        errorMessage = "隧道未连接，或 OpenVPN 节点「\(proxyName)」尚未启动"
                    }
                    return
                }
                if let parsed = OpenVPNStatusSnapshot.parse(data) {
                    snapshot = parsed
                    errorMessage = nil
                } else if !silent || snapshot == nil {
                    snapshot = nil
                    errorMessage = "无法解析 OpenVPN 状态响应"
                }
            }
        }
    }

    private func connectionSection(_ snap: OpenVPNStatusSnapshot) -> some View {
        VStack(alignment: .leading, spacing: 5) {
            HStack(spacing: 8) {
                Circle()
                    .fill(snap.connected ? Color.green : Color.orange)
                    .frame(width: 6, height: 6)
                Text(snap.server.isEmpty ? proxyName : snap.server)
                    .font(.system(size: 12, weight: .medium, design: .monospaced))
                    .textSelection(.enabled)
                if !snap.server.isEmpty {
                    copyButton(snap.server, help: "复制服务器地址")
                }
                if !snap.proto.isEmpty {
                    Text(snap.proto)
                        .font(.system(size: 9, weight: .medium))
                        .foregroundStyle(.blue)
                        .padding(.horizontal, 4).padding(.vertical, 1)
                        .background(Color.blue.opacity(0.12))
                        .clipShape(RoundedRectangle(cornerRadius: 3))
                }
                Spacer(minLength: 8)
                Text(snap.connected ? "已连接" : "未连接")
                    .font(.system(size: 11))
                    .foregroundStyle(snap.connected ? .green : .secondary)
            }
            HStack(spacing: 6) {
                Text("流量")
                    .font(.system(size: 10))
                    .foregroundStyle(.tertiary)
                    .frame(width: 56, alignment: .leading)
                Text("↓ \(WireGuardStatusSheet.formatBytes(snap.rxBytes)) (\(snap.rxPackets) 包)   ↑ \(WireGuardStatusSheet.formatBytes(snap.txBytes)) (\(snap.txPackets) 包)")
                    .font(.system(size: 11, design: .monospaced))
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                Spacer(minLength: 0)
            }
            .padding(.leading, 14)
            if snap.lastReceive > 0 {
                detailLine(label: "最近收包", value: WireGuardStatusSheet.formatRelativeTime(snap.lastReceive, emptyLabel: "—"))
            }
            if !snap.error.isEmpty {
                HStack(alignment: .top, spacing: 6) {
                    Text("错误")
                        .font(.system(size: 10))
                        .foregroundStyle(.red)
                        .frame(width: 56, alignment: .leading)
                        .padding(.top, 1)
                    Text(snap.error)
                        .font(.system(size: 11))
                        .foregroundStyle(.red)
                        .textSelection(.enabled)
                        .fixedSize(horizontal: false, vertical: true)
                    Spacer(minLength: 0)
                }
                .padding(.leading, 14)
            }
        }
        .padding(.vertical, 2)
    }

    private func cryptoSection(_ snap: OpenVPNStatusSnapshot) -> some View {
        VStack(alignment: .leading, spacing: 5) {
            detailLine(label: "数据加密", value: snap.cipher.isEmpty ? "—" : snap.cipher)
            if !snap.tlsVersion.isEmpty || !snap.tlsCipher.isEmpty {
                let tlsSummary = [snap.tlsVersion, snap.tlsCipher].filter { !$0.isEmpty }.joined(separator: " / ")
                detailLine(label: "控制通道", value: tlsSummary)
            }
            let sessionInfo: String = {
                var parts: [String] = []
                if snap.peerID >= 0 {
                    parts.append("P_DATA_V2 (peer-id \(snap.peerID))")
                } else {
                    parts.append("P_DATA_V1")
                }
                parts.append("key-id in:\(snap.keyID) out:\(snap.outKeyID)")
                return parts.joined(separator: " · ")
            }()
            detailLine(label: "会话参数", value: sessionInfo)
        }
        .padding(.vertical, 2)
    }

    private func networkSection(_ snap: OpenVPNStatusSnapshot) -> some View {
        let localAddrs = snap.assigned.isEmpty ? (snap.localIP.isEmpty ? [] : [snap.localIP]) : snap.assigned
        return VStack(alignment: .leading, spacing: 5) {
            if !localAddrs.isEmpty {
                detailLine(label: "本机地址", value: localAddrs.joined(separator: "、"), copyValue: localAddrs[0], copyHelp: "复制本机地址")
            } else {
                detailLine(label: "本机地址", value: "尚未分配")
            }
            if !snap.gateway.isEmpty {
                detailLine(label: "网关", value: snap.gateway, copyValue: snap.gateway, copyHelp: "复制网关")
            }
            detailLine(label: "MTU", value: "\(snap.mtu)")
            if !snap.dns.isEmpty {
                detailLine(label: "DNS", value: snap.dns.joined(separator: "、"), copyValue: snap.dns[0], copyHelp: "复制 DNS")
            }
            if !snap.routes.isEmpty {
                detailLine(label: "下发路由", value: snap.routes.joined(separator: "、"), copyValue: snap.routes.joined(separator: ", "), copyHelp: "复制路由列表")
            }
        }
        .padding(.vertical, 2)
    }

    private func detailLine(label: String, value: String, copyValue: String? = nil, copyHelp: String = "") -> some View {
        HStack(alignment: .top, spacing: 6) {
            Text(label)
                .font(.system(size: 10))
                .foregroundStyle(.tertiary)
                .frame(width: 56, alignment: .leading)
                .padding(.top, 1)
            Text(value)
                .font(.system(size: 11, design: .monospaced))
                .foregroundStyle(.primary.opacity(0.85))
                .textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
            if let copyValue, !copyValue.isEmpty {
                copyButton(copyValue, help: copyHelp)
            }
            Spacer(minLength: 0)
        }
        .padding(.leading, 14)
    }

    private func copyButton(_ value: String, help: String) -> some View {
        Button {
            NSPasteboard.general.clearContents()
            NSPasteboard.general.setString(value, forType: .string)
        } label: {
            Image(systemName: "doc.on.doc").font(.system(size: 10))
        }
        .buttonStyle(.borderless)
        .help(help)
        .disabled(value.isEmpty)
    }
}

/// SDP 节点的扫码认证与状态面板。
/// 仅在配置文件中存在 `XXX = sdp` 条目时展示；点击节点卡打开后，若尚未认证则
/// 自动进入扫码流程，认证成功后把 gateway/serverName/token 回写到节点 `nodeName`。
struct SDPAuthSheet: View {
    @ObservedObject var app: AppModel
    let nodeName: String
    let hasAuth: Bool
    var forceRelogin: Bool = false
    @Environment(\.dismiss) private var dismiss
    @State private var error = ""
    @State private var awaitingWriteBack = false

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
            } else if hasAuth || (app.engine.token != nil && app.state == "connected") {
                Form {
                    Section("状态") {
                        LabeledContent("节点", value: nodeName)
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
                                Text("资源 ID：\(r.resid)")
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
        .sheetChrome(confirmTitle: isScanning ? "刷新" : (hasAuth ? "重新登录" : "写回配置"),
                     onCancel: { dismiss() },
                     // 状态/资源面板不编辑任何内容，左侧按钮的语义是「完成」而不是
                     // 「取消」；扫码流程里才是取消。
                     cancelTitle: (hasAuth && !isScanning) ? "完成" : "取消",
                     onConfirm: {
                         if isScanning {
                             app.refreshQR()
                         } else if hasAuth {
                             awaitingWriteBack = true
                             app.relogin()
                         } else {
                             writeBackAuth()
                             dismiss()
                         }
                     })
        .onAppear {
            if forceRelogin {
                awaitingWriteBack = true
                if !isScanning {
                    app.relogin()
                }
            } else if !hasAuth {
                if app.engine.token != nil && app.state == "connected" {
                    writeBackAuth()
                } else {
                    awaitingWriteBack = true
                    if !isScanning {
                        app.relogin()
                    }
                }
            }
        }
        .onChange(of: app.state) { _, newState in
            if awaitingWriteBack, newState == "connected",
               let token = app.engine.token, !token.isEmpty {
                awaitingWriteBack = false
                writeBackAuth()
            }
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

    private func writeBackAuth() {
        guard let token = app.engine.token, !token.isEmpty else {
            error = "请先用 SDP App 扫码登录"
            return
        }
        let gateway = app.engine.cfg.gateway
            .split(separator: ",").first.map(String.init) ?? ""
        var mergedFields = ProfileStore.shared.mergedProxies
            .first(where: { $0.name == nodeName })?.fields ?? [:]
        for runtimeKey in ["routes", "excludeRoutes", "gateways", "mtu", "token", "rules", "directDomains"] {
            mergedFields.removeValue(forKey: runtimeKey)
        }
        if !gateway.isEmpty { mergedFields["gateway"] = gateway }
        if !app.engine.cfg.serverName.isEmpty {
            mergedFields["serverName"] = app.engine.cfg.serverName
        }
        ProfileStore.shared.upsertLocalProxy(
            Profile.Proxy(name: nodeName, type: "sdp", fields: mergedFields))
        MergedTunnel.shared.setNodeConfig(nodeName, config: app.buildNEConfig())
        MergedVPN.shared.applyConfigLive()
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

/// EasyTier 节点编辑页里的配置导入面板：支持官方 `.toml` 配置文件与 `easytier-core` 命令行参数。
private struct EasyTierImportSheet: View {
    let onImport: (String) -> String?
    let onCancel: () -> Void

    @State private var text = ""
    @State private var error = ""

    private static let placeholder = """
    instance_name = "my-node"
    ipv4 = "10.144.0.3/24"
    dhcp = false

    [network_identity]
    network_name = "my-network"
    network_secret = "my-secret"

    [[peer]]
    uri = "tcp://101.132.140.150:11010"

    [flags]
    private_mode = true
    """

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("从 EasyTier 配置导入").font(.system(size: 13, weight: .semibold))
            Text("粘贴官方 .toml 配置全文或 easytier-core 启动命令行，也可直接选择 .toml 文件")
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

            HStack(spacing: 12) {
                Button("从剪贴板粘贴") {
                    if let s = NSPasteboard.general.string(forType: .string) { text = s }
                }
                .buttonStyle(.borderless)
                Button("选择 .toml 文件…") {
                    pickFile()
                }
                .buttonStyle(.borderless)
                Spacer()
            }
        }
        .padding(16)
        .sheetChrome(confirmTitle: "导入", onCancel: onCancel, onConfirm: submit)
        .frame(width: 480, height: 390)
    }

    private func pickFile() {
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        panel.message = "选择 EasyTier 配置文件（.toml / .conf / .txt）"
        if panel.runModal() == .OK, let url = panel.url,
           let content = try? String(contentsOf: url, encoding: .utf8) {
            text = content
            error = ""
        }
    }

    private func submit() {
        if let message = onImport(text) {
            error = message
        } else {
            onCancel()
        }
    }
}

/// OpenVPN 节点编辑页里的 `.ovpn` 导入面板：支持文本粘贴与选择 `.ovpn` 文件。
private struct OpenVPNImportSheet: View {
    let onImport: (String, String?) -> String?
    let onCancel: () -> Void

    @State private var text = ""
    @State private var pickedFileName: String?
    @State private var error = ""

    private static let placeholder = """
    client
    dev tun
    proto udp
    remote vpn.example.com 1194
    <ca>
    -----BEGIN CERTIFICATE-----
    ...
    -----END CERTIFICATE-----
    </ca>
    """

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("从 .ovpn 导入").font(.system(size: 13, weight: .semibold))
            Text("粘贴 OpenVPN 客户端 .ovpn 配置全文（支持内联 <ca>/<cert>/<key>/<tls-crypt>），或直接选择 .ovpn 文件")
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

            HStack(spacing: 12) {
                Button("从剪贴板粘贴") {
                    if let s = NSPasteboard.general.string(forType: .string) {
                        text = s
                        pickedFileName = nil
                        error = ""
                    }
                }
                .buttonStyle(.borderless)
                Button("选择 .ovpn 文件…") {
                    pickFile()
                }
                .buttonStyle(.borderless)
                Spacer()
            }
        }
        .padding(16)
        .sheetChrome(confirmTitle: "导入", onCancel: onCancel, onConfirm: submit)
        .frame(width: 480, height: 390)
    }

    private func pickFile() {
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        panel.message = "选择 OpenVPN 客户端配置文件（.ovpn / .conf / .txt）"
        if panel.runModal() == .OK, let url = panel.url,
           let content = try? String(contentsOf: url, encoding: .utf8) {
            text = content
            pickedFileName = url.lastPathComponent
            error = ""
        }
    }

    private func submit() {
        if let message = onImport(text, pickedFileName) {
            error = message
        } else {
            onCancel()
        }
    }
}

/// 代理页 / 配置页通用的单条或多条节点快速导入面板：
/// 支持分享链接（vless/hy2/trojan/ss/vmess/tuic/anytls）、Surge `[Proxy]` 行、`.ovpn`、WireGuard `.conf` 与 EasyTier 配置。
struct ProxyQuickImportSheet: View {
    let onImport: ([Profile.Proxy]) -> String?
    let onCancel: () -> Void

    @State private var text = ""
    @State private var customName = ""
    @State private var pickedFileName: String?
    @State private var error = ""

    private static let placeholder = """
    支持以下任意格式（单条或多条）：
    • 分享链接：vless://...  hy2://...  trojan://...  ss://...
    • Surge 节点行：zt = zerotier, network-id=..., allow-inbound=true
    • OpenVPN：直接粘贴或选择 .ovpn 文件
    • WireGuard / EasyTier：.conf / .toml / easytier-core 命令
    """

    private var parsedPreview: [Profile.Proxy] {
        ProxyLinkImporter.parse(
            text,
            defaultName: customName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? nil : customName,
            fileName: pickedFileName
        )
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("从链接或配置导入").font(.system(size: 13, weight: .semibold))
            Text("粘贴单条 Surge 节点行、分享链接，或选择 .ovpn / .conf / .toml 配置文件")
                .font(.system(size: 10)).foregroundStyle(.secondary)

            TextEditor(text: $text)
                .font(.system(size: 11, design: .monospaced))
                .frame(height: 210)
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

            HStack(spacing: 8) {
                Text("节点名称")
                    .font(.system(size: 11))
                    .foregroundStyle(.secondary)
                TextField("可选（单节点无名称或需覆盖时生效）", text: $customName)
                    .textFieldStyle(.roundedBorder)
                    .font(.system(size: 11))
            }

            if !parsedPreview.isEmpty {
                let previewText = parsedPreview.prefix(3)
                    .map { "\($0.name) (\($0.type))" }
                    .joined(separator: "、")
                let suffix = parsedPreview.count > 3 ? " 等 \(parsedPreview.count) 个节点" : ""
                HStack(spacing: 5) {
                    Image(systemName: "checkmark.circle.fill")
                        .font(.system(size: 10)).foregroundStyle(.green)
                    Text("已识别 \(parsedPreview.count) 个节点：\(previewText)\(suffix)")
                        .font(.system(size: 10)).foregroundStyle(.secondary)
                        .lineLimit(1)
                }
            }

            if !error.isEmpty {
                HStack(alignment: .top, spacing: 5) {
                    Image(systemName: "exclamationmark.circle.fill")
                        .font(.system(size: 10)).foregroundStyle(.red)
                    Text(error).font(.system(size: 10)).foregroundStyle(.red)
                        .lineLimit(2)
                }
            }

            HStack(spacing: 12) {
                Button("从剪贴板粘贴") {
                    if let s = NSPasteboard.general.string(forType: .string) {
                        text = s
                        pickedFileName = nil
                        error = ""
                    }
                }
                .buttonStyle(.borderless)
                Button("选择文件…") {
                    pickFile()
                }
                .buttonStyle(.borderless)
                Spacer()
            }
        }
        .padding(16)
        .sheetChrome(confirmTitle: "导入", onCancel: onCancel, onConfirm: submit)
        .frame(width: 500, height: 430)
    }

    private func pickFile() {
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        panel.message = "选择节点配置文件（.ovpn / .conf / .toml / .txt）"
        if panel.runModal() == .OK, let url = panel.url,
           let content = try? String(contentsOf: url, encoding: .utf8) {
            text = content
            pickedFileName = url.lastPathComponent
            error = ""
        }
    }

    private func submit() {
        let proxies = parsedPreview
        guard !proxies.isEmpty else {
            error = "未识别到有效的节点链接或配置（支持分享链接、Surge [Proxy] 行、.ovpn、WireGuard .conf 与 EasyTier 配置）"
            return
        }
        if let message = onImport(proxies) {
            error = message
        } else {
            onCancel()
        }
    }
}

/// 代理高级设置（HTTPS Header 与 TLS 证书/校验/ALPN）。
private struct ProxyAdvancedSheet: View {
    @Binding var fields: [String: String]
    @Binding var maps: [String: [String: String]]
    let showHTTPHeaders: Bool
    let showTLS: Bool
    let showALPN: Bool
    let showAmneziaWG: Bool
    let readOnly: Bool

    @Environment(\.dismiss) private var dismiss
    @State private var headerRows: [HeaderRow] = []

    private struct HeaderRow: Identifiable, Equatable {
        let id = UUID()
        var key: String
        var value: String
    }

    var body: some View {
        Form {
            if showHTTPHeaders {
                Section {
                    if headerRows.isEmpty {
                        Text("暂无自定义 HTTP Header")
                            .font(.system(size: 11))
                            .foregroundStyle(.secondary)
                    } else {
                        ForEach($headerRows) { $row in
                            HStack(spacing: 6) {
                                TextField("Header 名称", text: $row.key, prompt: Text("如 User-Agent"))
                                    .font(.system(size: 12, design: .monospaced))
                                    .frame(width: 140)
                                    .disabled(readOnly)
                                TextField("值", text: $row.value, prompt: Text("Header 值"))
                                    .font(.system(size: 12, design: .monospaced))
                                    .disabled(readOnly)
                                if !readOnly {
                                    Button {
                                        headerRows.removeAll { $0.id == row.id }
                                    } label: {
                                        Image(systemName: "trash")
                                            .font(.system(size: 11))
                                            .foregroundStyle(.secondary)
                                    }
                                    .buttonStyle(.borderless)
                                }
                            }
                        }
                    }
                    if !readOnly {
                        Button {
                            headerRows.append(HeaderRow(key: "", value: ""))
                        } label: {
                            Label("添加 HTTP Header", systemImage: "plus")
                                .font(.system(size: 12))
                        }
                        .buttonStyle(.borderless)
                    }
                } header: {
                    Text("HTTPS")
                }
            }

            if showTLS {
                Section {
                    VStack(alignment: .leading, spacing: 2) {
                        TextField("证书固定", text: trimmedBinding("fingerprint"),
                                  prompt: Text("SHA256 指纹（64 位十六进制）"))
                            .font(.system(size: 12, design: .monospaced))
                            .disabled(readOnly)
                        Text("可选的 HEX 值，只接受特定的服务器证书（DER SHA-256），替代标准的 X.509 验证。")
                            .font(.system(size: 10))
                            .foregroundStyle(.secondary)
                    }

                    TextField("TLS 客户端证书", text: rawBinding("certificate"),
                              prompt: Text("PEM 内容或证书文件路径（可选）"))
                        .font(.system(size: 12, design: .monospaced))
                        .disabled(readOnly)

                    VStack(alignment: .leading, spacing: 2) {
                        TextField("TLS 客户端私钥", text: rawBinding("private-key"),
                                  prompt: Text("PEM 内容或私钥文件路径（可选）"))
                            .font(.system(size: 12, design: .monospaced))
                            .disabled(readOnly)
                        Text("mTLS 客户端证书与私钥必须成对填写。")
                            .font(.system(size: 10))
                            .foregroundStyle(.secondary)
                    }

                    VStack(alignment: .leading, spacing: 2) {
                        TextField("证书验证主机名", text: trimmedBinding("name-cert-verify"),
                                  prompt: Text("与 SNI 相同"))
                            .font(.system(size: 12, design: .monospaced))
                            .disabled(readOnly)
                        Text("使用此主机名而非 SNI 验证服务器证书。")
                            .font(.system(size: 10))
                            .foregroundStyle(.secondary)
                    }

                    if showALPN {
                        VStack(alignment: .leading, spacing: 2) {
                            TextField("ALPN", text: trimmedBinding("alpn"),
                                      prompt: Text("可选，以逗号分隔（如 h2,http/1.1）"))
                                .font(.system(size: 12, design: .monospaced))
                                .disabled(readOnly)
                            Text("以逗号分隔，必须与服务器支持的协议一致。")
                                .font(.system(size: 10))
                                .foregroundStyle(.secondary)
                        }
                    }
                } header: {
                    Text("TLS")
                }
            }

            if showAmneziaWG {
                Section {
                    HStack(spacing: 8) {
                        TextField("Jc", text: amneziaBinding("jc"), prompt: Text("垃圾包数"))
                        TextField("Jmin", text: amneziaBinding("jmin"), prompt: Text("最小字节"))
                        TextField("Jmax", text: amneziaBinding("jmax"), prompt: Text("最大字节"))
                    }
                    .font(.system(size: 12, design: .monospaced))
                    .disabled(readOnly)

                    HStack(spacing: 8) {
                        TextField("S1", text: amneziaBinding("s1"), prompt: Text("初始化填充"))
                        TextField("S2", text: amneziaBinding("s2"), prompt: Text("响应填充"))
                        TextField("S3", text: amneziaBinding("s3"), prompt: Text("Cookie填充"))
                        TextField("S4", text: amneziaBinding("s4"), prompt: Text("传输填充"))
                    }
                    .font(.system(size: 12, design: .monospaced))
                    .disabled(readOnly)

                    HStack(spacing: 8) {
                        TextField("H1", text: amneziaBinding("h1"), prompt: Text("1 或区间"))
                        TextField("H2", text: amneziaBinding("h2"), prompt: Text("2 或区间"))
                    }
                    .font(.system(size: 12, design: .monospaced))
                    .disabled(readOnly)

                    HStack(spacing: 8) {
                        TextField("H3", text: amneziaBinding("h3"), prompt: Text("3 或区间"))
                        TextField("H4", text: amneziaBinding("h4"), prompt: Text("4 或区间"))
                    }
                    .font(.system(size: 12, design: .monospaced))
                    .disabled(readOnly)

                    TextField("头部保护密钥", text: amneziaBinding("header_protection_key"),
                              prompt: Text("32 字节 Base64（需 s1..s4 >= 12）"))
                        .font(.system(size: 12, design: .monospaced))
                        .disabled(readOnly)

                    TextField("内容额外填充", text: amneziaBinding("content_padding_addition"),
                              prompt: Text("字节数或区间，如 0-64"))
                        .font(.system(size: 12, design: .monospaced))
                        .disabled(readOnly)

                    TextField("前导包 I1", text: amneziaBinding("i1"),
                              prompt: Text("可选，如 <b 0x...><r 16>"))
                        .font(.system(size: 12, design: .monospaced))
                        .disabled(readOnly)

                    Toggle("禁用 Cookie 校验", isOn: amneziaBoolBinding("disable_cookies"))
                        .font(.system(size: 12))
                        .toggleStyle(.switch)
                        .disabled(readOnly)
                } header: {
                    Text("AmneziaWG v3 混淆")
                } footer: {
                    Text("全部留空则使用标准 WireGuard 协议；填写后自动写入 amnezia-wg-option。")
                        .font(.system(size: 10))
                        .foregroundStyle(.secondary)
                }
            }
        }
        .formStyle(.grouped)
        .sheetChrome(confirmTitle: "完成",
                     onCancel: { dismiss() },
                     onConfirm: {
                         if !readOnly { syncHeadersToMaps() }
                         dismiss()
                     })
        .frame(width: 480, height: 460)
        .onAppear {
            let current = maps["headers"] ?? [:]
            headerRows = current.keys.sorted().map { HeaderRow(key: $0, value: current[$0] ?? "") }
        }
        .onChange(of: headerRows) { _, _ in
            if !readOnly { syncHeadersToMaps() }
        }
    }

    private func amneziaBinding(_ key: String) -> Binding<String> {
        Binding(
            get: { maps["amnezia-wg-option"]?[key] ?? "" },
            set: {
                let v = $0.trimmingCharacters(in: .whitespaces)
                var sub = maps["amnezia-wg-option"] ?? [:]
                if v.isEmpty {
                    sub.removeValue(forKey: key)
                } else {
                    sub[key] = v
                }
                if sub.isEmpty {
                    maps.removeValue(forKey: "amnezia-wg-option")
                } else {
                    maps["amnezia-wg-option"] = sub
                }
            }
        )
    }

    private func amneziaBoolBinding(_ key: String) -> Binding<Bool> {
        Binding(
            get: {
                let raw = (maps["amnezia-wg-option"]?[key] ?? "").lowercased()
                return raw == "true" || raw == "1"
            },
            set: {
                var sub = maps["amnezia-wg-option"] ?? [:]
                if $0 {
                    sub[key] = "true"
                } else {
                    sub.removeValue(forKey: key)
                }
                if sub.isEmpty {
                    maps.removeValue(forKey: "amnezia-wg-option")
                } else {
                    maps["amnezia-wg-option"] = sub
                }
            }
        )
    }

    private func trimmedBinding(_ key: String) -> Binding<String> {
        Binding(get: { fields[key] ?? "" },
                set: { fields[key] = $0.trimmingCharacters(in: .whitespaces) })
    }

    private func rawBinding(_ key: String) -> Binding<String> {
        Binding(get: { fields[key] ?? "" },
                set: { fields[key] = $0 })
    }

    private func syncHeadersToMaps() {
        var next: [String: String] = [:]
        for row in headerRows {
            let k = row.key.trimmingCharacters(in: .whitespaces)
            let v = row.value.trimmingCharacters(in: .whitespaces)
            if !k.isEmpty, !v.isEmpty {
                next[k] = v
            }
        }
        if next.isEmpty {
            maps.removeValue(forKey: "headers")
        } else {
            maps["headers"] = next
        }
    }
}
