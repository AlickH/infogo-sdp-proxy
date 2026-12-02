import SwiftUI

/// 通用设置：与单条隧道/节点无关的全局项。
///
/// 目前只有「跳过代理」——相当于 Surge 的 skip-proxy。
/// 命中的地址永远走物理网卡，不进隧道。
struct GeneralSettingsSheet: View {
    @ObservedObject var model: AppModel
    @Environment(\.dismiss) private var dismiss

    @State private var newEntry = ""
    @State private var error = ""

    var body: some View {
        VStack(spacing: 0) {

            Form {
                Section {
                    ForEach(model.skipProxy, id: \.self) { entry in
                        HStack {
                            Text(entry)
                                .font(.system(size: 12, design: .monospaced))
                            Spacer()
                            Button {
                                model.removeSkipProxy(entry)
                            } label: {
                                Image(systemName: "minus.circle")
                            }
                            .buttonStyle(.borderless)
                        }
                    }
                    if model.skipProxy.isEmpty {
                        Text("暂无条目")
                            .font(.system(size: 11))
                            .foregroundStyle(.secondary)
                    }
                } header: {
                    Text("跳过代理")
                } footer: {
                    Text("这些地址永远直连，不进入隧道。可填 IP（8.8.8.8）或网段（192.168.0.0/16）。"
                         + "用于保护本地服务、内网地址，或万一规则都不命中时保住关键连通性。")
                        .foregroundStyle(.secondary)
                }

                Section {
                    HStack {
                        TextField("IP 或网段", text: $newEntry)
                            .font(.system(size: 12, design: .monospaced))
                            .onSubmit { addEntry() }
                        Button("添加") { addEntry() }
                            .disabled(newEntry.trimmingCharacters(in: .whitespaces).isEmpty)
                    }
                    if !error.isEmpty {
                        Text(error).font(.system(size: 11)).foregroundStyle(.red)
                    }
                }
            }
            .formStyle(.grouped)
            .scrollContentBackground(.hidden)
        }
        .sheetChrome(onCancel: { dismiss() }, onConfirm: { dismiss() })
        .frame(width: 480, height: 420)
    }

    private func addEntry() {
        let v = newEntry.trimmingCharacters(in: .whitespaces)
        guard !v.isEmpty else { return }
        // 允许裸 IP 或 CIDR；裸 IP 补成 /32
        let cidr = v.contains("/") ? v : v + "/32"
        let parts = cidr.split(separator: "/")
        guard parts.count == 2,
              let len = Int(parts[1]), (0...32).contains(len),
              PublicDNS.isIPv4(String(parts[0])) else {
            error = "格式无效，需要 IPv4 或 CIDR（如 192.168.0.0/16）"
            return
        }
        guard !model.skipProxy.contains(cidr) else {
            error = "已存在"
            return
        }
        model.addSkipProxy(cidr)
        newEntry = ""
        error = ""
    }
}

// MARK: - 通用页与 [General] 二级页面

@MainActor
private func updateGeneral(_ mutate: (inout Profile.GeneralSettings) -> Void) {
    let store = ProfileStore.shared
    guard !store.activeIsSubscription else { return }
    var profile = store.profile
    mutate(&profile.general)
    _ = store.replace(text: ProfileCodec.serialize(profile, matching: store.text))
    MergedVPN.shared.applyConfigLive()
}

/// 侧边栏「通用」一级页：按 Surge `[General]` 区块的各项功能组织，
/// 单项开关/选择直接展示，多项或列表类配置点击进入二级页面。
struct GeneralPane: View {
    @ObservedObject var store = ProfileStore.shared
    @ObservedObject var nav: Navigation

    private var g: Profile.GeneralSettings { store.profile.general }
    private var readOnly: Bool { store.activeIsSubscription }

    var body: some View {
        Form {
            if readOnly {
                Section {
                    Text("当前为订阅配置，仅支持查看；如需修改，请切换到本地配置。")
                        .font(.system(size: 11))
                        .foregroundStyle(.secondary)
                }
            }

            Section("DNS 与主机名") {
                navRow(
                    symbol: "network",
                    title: "DNS 服务器",
                    subtitle: dnsSummary
                ) { nav.push(.dns) }

                navRow(
                    symbol: "eye.slash",
                    title: "真实 IP 与劫持 DNS",
                    subtitle: "always-real-ip \(g.alwaysRealIP.count) 条 · hijack-dns \(g.hijackDNS.count) 条"
                ) { nav.push(.generalFakeIP) }

                Toggle("跳过单标签主机名（exclude-simple-hostnames）", isOn: Binding(
                    get: { g.excludeSimpleHostnames ?? false },
                    set: { val in updateGeneral { $0.excludeSimpleHostnames = val } }
                ))
                .disabled(readOnly)

                Toggle("代理使用本地 Host 映射（use-local-host-item-for-proxy）", isOn: Binding(
                    get: { g.useLocalHostItemForProxy ?? false },
                    set: { val in updateGeneral { $0.useLocalHostItemForProxy = val } }
                ))
                .disabled(readOnly)

                Toggle("读取系统 /etc/hosts（read-etc-hosts）", isOn: Binding(
                    get: { g.readEtcHosts ?? false },
                    set: { val in updateGeneral { $0.readEtcHosts = val } }
                ))
                .disabled(readOnly)
            }

            Section("跳过代理与路由") {
                navRow(
                    symbol: "arrow.uturn.right.circle",
                    title: "跳过代理与 TUN 排除路由",
                    subtitle: "跳过代理 \(g.skipProxy.count) 条 · 路由排除 \(g.tunExcludedRoutes.count) 条"
                ) { nav.push(.generalBypass) }
            }

            Section("本地代理与局域网共享") {
                navRow(
                    symbol: "point.3.connected.trianglepath.dotted",
                    title: "本地代理端口与认证",
                    subtitle: localProxySummary
                ) { nav.push(.generalLocalProxy) }

                Toggle("允许 Wi-Fi 访问（allow-wifi-access）", isOn: Binding(
                    get: { g.allowWiFiAccess ?? false },
                    set: { val in updateGeneral { $0.allowWiFiAccess = val } }
                ))
                .disabled(readOnly)

                Toggle("允许热点访问（allow-hotspot-access）", isOn: Binding(
                    get: { g.allowHotspotAccess ?? false },
                    set: { val in updateGeneral { $0.allowHotspotAccess = val } }
                ))
                .disabled(readOnly)
            }

            Section("测速与连通性") {
                navRow(
                    symbol: "speedometer",
                    title: "测速地址与超时",
                    subtitle: testingSummary
                ) { nav.push(.generalTesting) }
            }

            Section("IPv6 与多网络") {
                Toggle("启用 IPv6（ipv6）", isOn: Binding(
                    get: { g.ipv6 ?? false },
                    set: { val in updateGeneral { $0.ipv6 = val } }
                ))
                .disabled(readOnly)

                Picker("IPv6 虚拟网卡模式（ipv6-vif）", selection: Binding(
                    get: { g.ipv6VIF ?? "" },
                    set: { val in updateGeneral { $0.ipv6VIF = val.isEmpty ? nil : val } }
                )) {
                    Text("默认").tag("")
                    Text("disabled").tag("disabled")
                    Text("auto").tag("auto")
                    Text("always").tag("always")
                }
                .pickerStyle(.menu)
                .disabled(readOnly)

                Toggle("Wi-Fi 助理（wifi-assist）", isOn: Binding(
                    get: { g.wifiAssist ?? false },
                    set: { val in updateGeneral { $0.wifiAssist = val } }
                ))
                .disabled(readOnly)

                Toggle("混合网络（all-hybrid）", isOn: Binding(
                    get: { g.allHybrid ?? false },
                    set: { val in updateGeneral { $0.allHybrid = val } }
                ))
                .disabled(readOnly)
            }

            Section("UDP、QUIC 与协议") {
                Picker("UDP 回退行为（udp-policy-not-supported-behaviour）", selection: Binding(
                    get: { (g.udpPolicyNotSupportedBehaviour ?? "REJECT").uppercased() == "DIRECT" ? "DIRECT" : "REJECT" },
                    set: { val in updateGeneral { $0.udpPolicyNotSupportedBehaviour = val } }
                )) {
                    Text("直连（DIRECT）").tag("DIRECT")
                    Text("阻止（REJECT）").tag("REJECT")
                }
                .pickerStyle(.menu)
                .disabled(readOnly)

                Toggle("UDP 优先（udp-priority）", isOn: Binding(
                    get: { g.udpPriority ?? false },
                    set: { val in updateGeneral { $0.udpPriority = val } }
                ))
                .disabled(readOnly)

                Picker("QUIC 屏蔽模式（block-quic）", selection: Binding(
                    get: {
                        let raw = (g.blockQUICMode ?? "per-policy").lowercased()
                        return ["per-policy", "all-proxy", "all"].contains(raw) ? raw : "per-policy"
                    },
                    set: { val in updateGeneral { $0.blockQUICMode = val } }
                )) {
                    Text("按代理设置（per-policy）").tag("per-policy")
                    Text("所有代理（all-proxy）").tag("all-proxy")
                    Text("全部（all）").tag("all")
                }
                .pickerStyle(.menu)
                .disabled(readOnly)

                navRow(
                    symbol: "server.rack",
                    title: "HTTP 引擎与原始 TCP",
                    subtitle: "强制 HTTP \(g.forceHTTPEngineHosts.count) 条 · 原始 TCP \(g.rawTCPHosts.count) 条"
                ) { nav.push(.generalHTTPMisc) }
            }

            Section("GeoIP 与日志") {
                navRow(
                    symbol: "globe.asia.australia",
                    title: "GeoIP 数据库",
                    subtitle: geoIPSummary
                ) { nav.push(.geoip) }

                Picker("日志级别（loglevel）", selection: Binding(
                    get: { g.logLevel ?? "" },
                    set: { val in updateGeneral { $0.logLevel = val.isEmpty ? nil : val } }
                )) {
                    Text("默认").tag("")
                    Text("verbose").tag("verbose")
                    Text("info").tag("info")
                    Text("notify").tag("notify")
                    Text("warning").tag("warning")
                    Text("error").tag("error")
                }
                .pickerStyle(.menu)
                .disabled(readOnly)
            }
        }
        .formStyle(.grouped)
    }

    private func navRow(symbol: String, title: String, subtitle: String,
                        action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack(spacing: 12) {
                Image(systemName: symbol)
                    .frame(width: 20)
                    .foregroundStyle(.secondary)
                VStack(alignment: .leading, spacing: 2) {
                    Text(title).font(.system(size: 12))
                    Text(subtitle)
                        .font(.system(size: 10))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                }
                Spacer()
                Image(systemName: "chevron.right")
                    .font(.system(size: 10, weight: .semibold))
                    .foregroundStyle(.tertiary)
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }

    private var dnsSummary: String {
        let mode = MergedTunnel.shared.dnsMode
        let count = MergedTunnel.shared.dnsServers.count
            + MergedTunnel.shared.dnsEncryptedServers.count
        switch mode {
        case "system": return "使用系统 DNS"
        case "mixed": return "系统 + 自定义 · \(count) 个"
        default: return count == 0 ? "自定义 DNS" : "自定义 · \(count) 个"
        }
    }

    private var localProxySummary: String {
        let cfg = MergedTunnel.shared.localProxyConfig
        let lan = cfg.allowLAN ? "允许局域网" : "仅本机"
        return "HTTP :\(cfg.httpPort) · SOCKS5 :\(cfg.socksPort) · \(lan)"
    }

    private var testingSummary: String {
        let url = (g.proxyTestURL?.isEmpty == false) ? g.proxyTestURL! : "默认测速地址"
        let timeout = g.testTimeout.map { "\($0)s" } ?? "默认超时"
        return "\(url) · 超时 \(timeout)"
    }

    private var geoIPSummary: String {
        if let custom = g.geoipMaxmindURL, !custom.isEmpty {
            return custom
        }
        return "\(GeoIPSource.activeSourceText) · \(GeoIPUpdater.lastUpdateText())"
    }
}

/// 通用字符串列表编辑器（供跳过代理、路由排除、always-real-ip 等二级页复用）。
private struct GeneralStringListSection: View {
    let title: String
    let footer: String
    let placeholder: String
    let items: [String]
    let readOnly: Bool
    let onAdd: (String) -> Void
    let onRemove: (String) -> Void

    @State private var draft = ""

    var body: some View {
        Section {
            if items.isEmpty {
                Text("暂无条目")
                    .font(.system(size: 11))
                    .foregroundStyle(.secondary)
            } else {
                ForEach(items, id: \.self) { item in
                    HStack {
                        Text(item)
                            .font(.system(size: 12, design: .monospaced))
                        Spacer()
                        if !readOnly {
                            Button {
                                onRemove(item)
                            } label: {
                                Image(systemName: "minus.circle.fill")
                                    .foregroundStyle(.red)
                            }
                            .buttonStyle(.borderless)
                        }
                    }
                }
            }
            if !readOnly {
                HStack {
                    TextField(placeholder, text: $draft)
                        .font(.system(size: 12, design: .monospaced))
                        .onSubmit { commit() }
                    Button("添加") { commit() }
                        .disabled(draft.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
            }
        } header: {
            Text(title)
        } footer: {
            Text(footer)
                .font(.system(size: 10))
                .foregroundStyle(.secondary)
        }
    }

    private func commit() {
        let trimmed = draft.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !items.contains(trimmed) else { return }
        onAdd(trimmed)
        draft = ""
    }
}

struct GeneralBypassPage: View {
    @ObservedObject private var store = ProfileStore.shared
    private var g: Profile.GeneralSettings { store.profile.general }
    private var readOnly: Bool { store.activeIsSubscription }

    var body: some View {
        Form {
            GeneralStringListSection(
                title: "跳过代理（skip-proxy）",
                footer: "命中的 IP、网段或域名通配符直接走物理网卡，不进入代理隧道。",
                placeholder: "如 192.168.0.0/16 或 *.local",
                items: g.skipProxy,
                readOnly: readOnly,
                onAdd: { item in updateGeneral { $0.skipProxy.append(item) } },
                onRemove: { item in updateGeneral { $0.skipProxy.removeAll { $0 == item } } }
            )

            GeneralStringListSection(
                title: "TUN 排除路由（tun-excluded-routes）",
                footer: "不进入虚拟网卡路由表接管的 CIDR 网段。",
                placeholder: "如 10.0.0.0/8",
                items: g.tunExcludedRoutes,
                readOnly: readOnly,
                onAdd: { item in updateGeneral { $0.tunExcludedRoutes.append(item) } },
                onRemove: { item in updateGeneral { $0.tunExcludedRoutes.removeAll { $0 == item } } }
            )
        }
        .formStyle(.grouped)
        .navigationTitle("跳过代理与 TUN 排除路由")
    }
}

struct GeneralFakeIPPage: View {
    @ObservedObject private var store = ProfileStore.shared
    private var g: Profile.GeneralSettings { store.profile.general }
    private var readOnly: Bool { store.activeIsSubscription }

    var body: some View {
        Form {
            GeneralStringListSection(
                title: "总是返回真实 IP（always-real-ip）",
                footer: "这些域名在 Fake-IP 模式下跳过虚地址分配，直接返回真实解析 IP。",
                placeholder: "如 *.apple.com",
                items: g.alwaysRealIP,
                readOnly: readOnly,
                onAdd: { item in updateGeneral { $0.alwaysRealIP.append(item) } },
                onRemove: { item in updateGeneral { $0.alwaysRealIP.removeAll { $0 == item } } }
            )

            GeneralStringListSection(
                title: "劫持 DNS（hijack-dns）",
                footer: "拦截发往指定 DNS 地址（IP 或 IP:端口）的流量由内置 DNS 引擎处理。",
                placeholder: "如 8.8.8.8:53 或 *:53",
                items: g.hijackDNS,
                readOnly: readOnly,
                onAdd: { item in updateGeneral { $0.hijackDNS.append(item) } },
                onRemove: { item in updateGeneral { $0.hijackDNS.removeAll { $0 == item } } }
            )
        }
        .formStyle(.grouped)
        .navigationTitle("真实 IP 与劫持 DNS")
    }
}

struct GeneralLocalProxyPage: View {
    @ObservedObject private var store = ProfileStore.shared
    @State private var localHTTPPort = String(MergedTunnel.shared.localProxyConfig.httpPort)
    @State private var localSOCKSPort = String(MergedTunnel.shared.localProxyConfig.socksPort)
    @State private var localAllowLAN = MergedTunnel.shared.localProxyConfig.allowLAN
    @State private var localUser = MergedTunnel.shared.localProxyConfig.username
    @State private var localPass = MergedTunnel.shared.localProxyConfig.password
    @State private var localProxyError: String?

    var body: some View {
        Form {
            Section {
                LabeledContent("HTTP 端口") {
                    TextField("11096", text: $localHTTPPort)
                        .frame(width: 72)
                        .multilineTextAlignment(.trailing)
                }
                LabeledContent("SOCKS5 端口") {
                    TextField("11095", text: $localSOCKSPort)
                        .frame(width: 72)
                        .multilineTextAlignment(.trailing)
                }
                Toggle("允许局域网连接", isOn: $localAllowLAN)
                if localAllowLAN {
                    LabeledContent("用户名") {
                        TextField("user", text: $localUser)
                            .frame(width: 150)
                    }
                    LabeledContent("密码") {
                        TextField("password", text: $localPass)
                            .frame(width: 150)
                    }
                }
                if let localProxyError {
                    Text(localProxyError)
                        .font(.system(size: 10))
                        .foregroundStyle(.red)
                }
                Button("应用本地代理设置") { applyLocalProxy() }
            } footer: {
                Text("系统代理指向本机 HTTP 端口。允许局域网时必须设置用户名/密码（HTTP Basic / SOCKS5 username-password），否则会退回仅回环。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .formStyle(.grouped)
        .navigationTitle("本地代理端口与认证")
    }

    private func applyLocalProxy() {
        guard let http = Int(localHTTPPort.trimmingCharacters(in: .whitespaces)),
              (1024...65535).contains(http),
              let socks = Int(localSOCKSPort.trimmingCharacters(in: .whitespaces)),
              (1024...65535).contains(socks) else {
            localProxyError = "端口必须是 1024...65535 的整数"
            return
        }
        guard http != socks else {
            localProxyError = "HTTP 与 SOCKS5 端口不能相同"
            return
        }
        let user = localUser.trimmingCharacters(in: .whitespaces)
        if localAllowLAN && user.isEmpty {
            localProxyError = "允许局域网连接时必须设置用户名/密码"
            return
        }
        localProxyError = nil
        MergedTunnel.shared.setLocalProxyConfig(.init(
            httpPort: http, socksPort: socks, allowLAN: localAllowLAN,
            username: user, password: localPass))
        if !store.activeIsSubscription {
            let host = localAllowLAN ? "0.0.0.0" : "127.0.0.1"
            updateGeneral { general in
                general.httpListen = "\(host):\(http)"
                general.socks5Listen = "\(host):\(socks)"
                general.allowWiFiAccess = localAllowLAN
                general.localProxyUser = user
                general.localProxyPassword = localPass
            }
        }
    }
}

struct GeneralTestingPage: View {
    @ObservedObject private var store = ProfileStore.shared
    private var readOnly: Bool { store.activeIsSubscription }

    @State private var internetTestURL = ""
    @State private var proxyTestURL = ""
    @State private var testTimeoutText = ""

    var body: some View {
        Form {
            Section {
                TextField("互联网测试 URL（internet-test-url）", text: $internetTestURL, prompt: Text("可选"))
                    .font(.system(size: 11, design: .monospaced))
                    .disabled(readOnly)
                TextField("代理测速 URL（proxy-test-url）", text: $proxyTestURL, prompt: Text("如 http://www.gstatic.com/generate_204"))
                    .font(.system(size: 11, design: .monospaced))
                    .disabled(readOnly)
                TextField("测速超时秒数（test-timeout）", text: $testTimeoutText, prompt: Text("默认 5"))
                    .font(.system(size: 11, design: .monospaced))
                    .disabled(readOnly)
            } footer: {
                Text("全局默认测速参数；代理组或节点自身配置的测速参数优先级更高。")
                    .font(.system(size: 10))
                    .foregroundStyle(.secondary)
            }

            if !readOnly {
                Section {
                    Button("保存") {
                        updateGeneral { general in
                            let i = internetTestURL.trimmingCharacters(in: .whitespacesAndNewlines)
                            let p = proxyTestURL.trimmingCharacters(in: .whitespacesAndNewlines)
                            let t = Int(testTimeoutText.trimmingCharacters(in: .whitespacesAndNewlines))
                            general.internetTestURL = i.isEmpty ? nil : i
                            general.proxyTestURL = p.isEmpty ? nil : p
                            general.testTimeout = (t != nil && t! > 0) ? t : nil
                        }
                    }
                }
            }
        }
        .formStyle(.grouped)
        .navigationTitle("测速与健康检查")
        .onAppear {
            let g = store.profile.general
            internetTestURL = g.internetTestURL ?? ""
            proxyTestURL = g.proxyTestURL ?? ""
            testTimeoutText = g.testTimeout.map(String.init) ?? ""
        }
    }
}

struct GeneralHTTPMiscPage: View {
    @ObservedObject private var store = ProfileStore.shared
    private var g: Profile.GeneralSettings { store.profile.general }
    private var readOnly: Bool { store.activeIsSubscription }

    var body: some View {
        Form {
            GeneralStringListSection(
                title: "强制使用 HTTP 引擎（force-http-engine-hosts）",
                footer: "命中域名或端口强制经由 HTTP 引擎处理，以便 MITM 解密、改写与脚本生效。",
                placeholder: "如 *.example.com:8080",
                items: g.forceHTTPEngineHosts,
                readOnly: readOnly,
                onAdd: { item in updateGeneral { $0.forceHTTPEngineHosts.append(item) } },
                onRemove: { item in updateGeneral { $0.forceHTTPEngineHosts.removeAll { $0 == item } } }
            )

            GeneralStringListSection(
                title: "跳过协议嗅探（skip-sniff / raw-tcp）",
                footer: "命中主机跳过 HTTP/TLS 协议嗅探，保持原始 TCP 透传。",
                placeholder: "如 *.internal.corp",
                items: g.rawTCPHosts,
                readOnly: readOnly,
                onAdd: { item in updateGeneral { $0.rawTCPHosts.append(item) } },
                onRemove: { item in updateGeneral { $0.rawTCPHosts.removeAll { $0 == item } } }
            )
        }
        .formStyle(.grouped)
        .navigationTitle("HTTP 引擎与原始 TCP")
    }
}
