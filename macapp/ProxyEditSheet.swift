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
    @Environment(\.dismiss) private var dismiss

    @State private var name: String
    @State private var fields: [String: String]
    @State private var maps: [String: [String: String]]
    @State private var error = ""
    @State private var showWGImport = false
    @State private var showAdvanced = false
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

/// 已登录后的 Tailnet 节点列表。
///
/// 不放进 Form 的 Section：它是运行时状态，不该再套一层配置卡片的包裹。
/// Tailnet 节点列表独立弹窗：由 Tailscale 卡片按钮触发。
struct TailnetPeersSheet: View {
    @ObservedObject var ts: TSManager
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        Form {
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
                    if !ts.tailnet.isEmpty {
                        Text(ts.tailnet)
                            .font(.system(size: 11))
                            .foregroundStyle(.secondary)
                    }
                }
            }
        }
        .formStyle(.grouped)
        .sheetChrome(confirmTitle: "完成", onCancel: { dismiss() }, onConfirm: { dismiss() })
        .frame(width: 480, height: 460)
        .onAppear {
            ts.refresh()
        }
    }

    /// 节点行：在线状态、名称、系统、IP 与直连/中继。
    private func peerRow(_ p: TSPeer) -> some View {
        HStack(spacing: 8) {
            Circle()
                .fill(p.online ? Color.green : Color.secondary.opacity(0.35))
                .frame(width: 6, height: 6)
            Text(p.name.isEmpty ? p.ip : p.name)
                .font(.system(size: 12))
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
                .font(.system(size: 11, design: .monospaced))
                .foregroundStyle(.secondary)
                .lineLimit(1)
                .textSelection(.enabled)
            // 一键复制节点 IP：手抄 100.x 地址很容易错
            Button {
                NSPasteboard.general.clearContents()
                NSPasteboard.general.setString(p.ip, forType: .string)
            } label: {
                Image(systemName: "doc.on.doc").font(.system(size: 10))
            }
            .buttonStyle(.borderless)
            .help("复制 IP：\(p.ip)")
            .disabled(p.ip.isEmpty)
            Text(p.direct ? "直连" : (p.online ? "中继" : "离线"))
                .font(.system(size: 11))
                .foregroundStyle(p.direct ? .green : .secondary)
        }
        .frame(height: 24)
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
        mergedFields["gateway"] = gateway
        mergedFields["serverName"] = app.engine.cfg.serverName
        mergedFields["token"] = token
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
