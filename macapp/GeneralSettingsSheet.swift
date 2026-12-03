import SwiftUI
import FlameShared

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

/// 侧边栏「通用」一级页：每一行一一对应配置 `[General]` 中的一个配置项。
/// 纯布尔项直接以开关呈现，其余项（列表、单选、端口/URL/数值等）点击进入二级页面编辑。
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

            Section("网络与代理监听") {
                navRow("HTTP 代理监听", key: "http-listen", summary: httpListenSummary) {
                    nav.push(.generalItem(.httpListen))
                }
                navRow("SOCKS5 代理监听", key: "socks5-listen", summary: socks5ListenSummary) {
                    nav.push(.generalItem(.socks5Listen))
                }
                boolRow("允许 Wi-Fi 访问", key: "allow-wifi-access",
                        isOn: g.allowWiFiAccess ?? false) { val in
                    updateGeneral { $0.allowWiFiAccess = val }
                }
                boolRow("允许热点访问", key: "allow-hotspot-access",
                        isOn: g.allowHotspotAccess ?? false) { val in
                    updateGeneral { $0.allowHotspotAccess = val }
                }
                navRow("跳过代理", key: "skip-proxy", summary: "\(g.skipProxy.count) 条") {
                    nav.push(.generalItem(.skipProxy))
                }
                navRow("TUN 排除路由", key: "tun-excluded-routes", summary: "\(g.tunExcludedRoutes.count) 条") {
                    nav.push(.generalItem(.tunExcludedRoutes))
                }
                navRow("TUN 包含路由", key: "tun-included-routes", summary: "\(g.tunIncludedRoutes.count) 条") {
                    nav.push(.generalItem(.tunIncludedRoutes))
                }
                navRow("HTTP API 控制", key: "http-api", summary: (g.httpAPI?.isEmpty == false) ? g.httpAPI! : "未开启") {
                    nav.push(.generalItem(.httpAPI))
                }
                boolRow("HTTP API Web 控制台", key: "http-api-web-dashboard",
                        isOn: g.httpAPIWebDashboard ?? false) { val in
                    updateGeneral { $0.httpAPIWebDashboard = val }
                }
            }

            Section("DNS 与主机名") {
                navRow("上游 DNS 服务器", key: "dns-server", summary: dnsSummary) {
                    nav.push(.dns)
                }
                navRow("加密 DNS 服务器", key: "encrypted-dns-server", summary: "\(g.encryptedDNSServers.count) 条") {
                    nav.push(.generalItem(.encryptedDNSServers))
                }
                boolRow("DNS 回退系统", key: "dns-fallback-system",
                        isOn: g.dnsFallbackSystem ?? false) { val in
                    updateGeneral { $0.dnsFallbackSystem = val }
                }
                navRow("总是返回真实 IP", key: "always-real-ip", summary: "\(g.alwaysRealIP.count) 条") {
                    nav.push(.generalItem(.alwaysRealIP))
                }
                navRow("劫持 DNS", key: "hijack-dns", summary: "\(g.hijackDNS.count) 条") {
                    nav.push(.generalItem(.hijackDNS))
                }
                boolRow("跳过单标签主机名", key: "exclude-simple-hostnames",
                        isOn: g.excludeSimpleHostnames ?? false) { val in
                    updateGeneral { $0.excludeSimpleHostnames = val }
                }
                boolRow("代理使用本地 Host 映射", key: "use-local-host-item-for-proxy",
                        isOn: g.useLocalHostItemForProxy ?? false) { val in
                    updateGeneral { $0.useLocalHostItemForProxy = val }
                }
                boolRow("读取 /etc/hosts", key: "read-etc-hosts",
                        isOn: g.readEtcHosts ?? false) { val in
                    updateGeneral { $0.readEtcHosts = val }
                }
            }

            Section("测速与连通性") {
                navRow("代理测速地址", key: "proxy-test-url",
                       summary: (g.proxyTestURL?.isEmpty == false) ? g.proxyTestURL! : "默认") {
                    nav.push(.generalItem(.proxyTestURL))
                }
                navRow("互联网连通性测试地址", key: "internet-test-url",
                       summary: (g.internetTestURL?.isEmpty == false) ? g.internetTestURL! : "默认") {
                    nav.push(.generalItem(.internetTestURL))
                }
                navRow("测速超时", key: "test-timeout",
                       summary: g.testTimeout.map { "\($0) 秒" } ?? "默认") {
                    nav.push(.generalItem(.testTimeout))
                }
                boolRow("统一端到端测速（mihomo）", key: "unified-delay",
                        isOn: g.unifiedDelay ?? true) { val in
                    updateGeneral { $0.unifiedDelay = val }
                }
            }

            Section("IPv6 与多网络") {
                boolRow("启用 IPv6", key: "ipv6",
                        isOn: g.ipv6 ?? false) { val in
                    updateGeneral { $0.ipv6 = val }
                }
                navRow("IPv6 虚拟网卡模式", key: "ipv6-vif",
                       summary: (g.ipv6VIF?.isEmpty == false) ? g.ipv6VIF! : "默认") {
                    nav.push(.generalItem(.ipv6VIF))
                }
                boolRow("Wi-Fi 助理", key: "wifi-assist",
                        isOn: g.wifiAssist ?? false) { val in
                    updateGeneral { $0.wifiAssist = val }
                }
                boolRow("混合网络", key: "all-hybrid",
                        isOn: g.allHybrid ?? false) { val in
                    updateGeneral { $0.allHybrid = val }
                }
                boolRow("TCP 并发竞速（mihomo）", key: "tcp-concurrent",
                        isOn: g.tcpConcurrent ?? false) { val in
                    updateGeneral { $0.tcpConcurrent = val }
                }
                navRow("TCP 保活间隔（mihomo）", key: "keep-alive-interval",
                       summary: g.keepAliveInterval.map { "\($0) 秒" } ?? "默认") {
                    nav.push(.generalItem(.keepAliveInterval))
                }
            }

            Section("UDP、QUIC 与协议") {
                navRow("UDP 回退行为", key: "udp-policy-not-supported-behaviour",
                       summary: (g.udpPolicyNotSupportedBehaviour?.uppercased() == "DIRECT") ? "直连（DIRECT）" : "阻止（REJECT）") {
                    nav.push(.generalItem(.udpNotSupportedBehaviour))
                }
                boolRow("UDP 优先", key: "udp-priority",
                        isOn: g.udpPriority ?? false) { val in
                    updateGeneral { $0.udpPriority = val }
                }
                navRow("QUIC 屏蔽模式", key: "block-quic", summary: blockQUICSummary) {
                    nav.push(.generalItem(.blockQUIC))
                }
                boolRow("REJECT 返回错误页", key: "show-error-page-for-reject",
                        isOn: g.showErrorPageForReject ?? false) { val in
                    updateGeneral { $0.showErrorPageForReject = val }
                }
                navRow("强制 HTTP 引擎域名", key: "force-http-engine-hosts",
                       summary: "\(g.forceHTTPEngineHosts.count) 条") {
                    nav.push(.generalItem(.forceHTTPEngineHosts))
                }
                navRow("强制原始 TCP 域名", key: "always-raw-tcp-hosts",
                       summary: "\(g.rawTCPHosts.count) 条") {
                    nav.push(.generalItem(.alwaysRawTCPHosts))
                }
                navRow("全局 TLS 指纹（mihomo）", key: "global-client-fingerprint",
                       summary: (g.globalClientFingerprint?.isEmpty == false) ? g.globalClientFingerprint! : "默认") {
                    nav.push(.generalItem(.globalClientFingerprint))
                }
            }

            Section("进程、GeoIP 与日志") {
                navRow("进程匹配模式（mihomo）", key: "find-process-mode",
                       summary: (g.findProcessMode?.isEmpty == false) ? g.findProcessMode! : "strict") {
                    nav.push(.generalItem(.findProcessMode))
                }
                boolRow("GeoData 模式（mihomo）", key: "geodata-mode",
                        isOn: g.geodataMode ?? false) { val in
                    updateGeneral { $0.geodataMode = val }
                }
                navRow("GeoIP 数据库地址", key: "geoip-maxmind-url", summary: geoIPSummary) {
                    nav.push(.geoip)
                }
                navRow("日志级别", key: "loglevel",
                       summary: (g.logLevel?.isEmpty == false) ? g.logLevel! : "默认") {
                    nav.push(.generalItem(.logLevel))
                }
            }
        }
        .formStyle(.grouped)
    }

    private func boolRow(_ title: String, key: String, isOn: Bool,
                         onChange: @escaping (Bool) -> Void) -> some View {
        Toggle(isOn: Binding(get: { isOn }, set: onChange)) {
            VStack(alignment: .leading, spacing: 2) {
                Text(title).font(.system(size: 12))
                Text(key)
                    .font(.system(size: 10, design: .monospaced))
                    .foregroundStyle(.secondary)
            }
        }
        .disabled(readOnly)
    }

    private func navRow(_ title: String, key: String, summary: String,
                        action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack(spacing: 10) {
                VStack(alignment: .leading, spacing: 2) {
                    Text(title).font(.system(size: 12))
                    Text(key)
                        .font(.system(size: 10, design: .monospaced))
                        .foregroundStyle(.secondary)
                }
                Spacer(minLength: 8)
                Text(summary)
                    .font(.system(size: 11))
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
                Image(systemName: "chevron.right")
                    .font(.system(size: 10, weight: .semibold))
                    .foregroundStyle(.tertiary)
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }

    private var httpListenSummary: String {
        if let v = g.httpListen, !v.isEmpty { return v }
        let cfg = MergedTunnel.shared.localProxyConfig
        return "\(cfg.allowLAN ? "0.0.0.0" : "127.0.0.1"):\(cfg.httpPort)"
    }

    private var socks5ListenSummary: String {
        if let v = g.socks5Listen, !v.isEmpty { return v }
        let cfg = MergedTunnel.shared.localProxyConfig
        return "\(cfg.allowLAN ? "0.0.0.0" : "127.0.0.1"):\(cfg.socksPort)"
    }

    private var dnsSummary: String {
        let mode = MergedTunnel.shared.dnsMode
        let count = MergedTunnel.shared.dnsServers.count + MergedTunnel.shared.dnsEncryptedServers.count
        switch mode {
        case "system": return "系统 DNS"
        case "mixed": return "系统 + 自定义 · \(count) 个"
        default: return "\(count) 条"
        }
    }

    private var blockQUICSummary: String {
        switch g.blockQUICMode?.lowercased() {
        case "all-proxy": return "所有代理（all-proxy）"
        case "all": return "全部（all）"
        default: return "按代理设置（per-policy）"
        }
    }

    private var geoIPSummary: String {
        if let custom = g.geoipMaxmindURL, !custom.isEmpty { return custom }
        return "\(GeoIPSource.activeSourceText) · \(GeoIPUpdater.lastUpdateText())"
    }
}

// MARK: - 单项二级详情页分发

struct GeneralItemDetailPage: View {
    let kind: GeneralItemKind
    @ObservedObject private var store = ProfileStore.shared

    private var g: Profile.GeneralSettings { store.profile.general }
    private var readOnly: Bool { store.activeIsSubscription }

    var body: some View {
        switch kind {
        case .httpListen:
            GeneralListenDetailPage(isHTTP: true)
        case .socks5Listen:
            GeneralListenDetailPage(isHTTP: false)
        case .skipProxy:
            GeneralListDetailPage(
                title: "跳过代理",
                key: "skip-proxy",
                footer: "命中的 IP、网段或域名通配符直接走物理网卡，不进入代理隧道。",
                placeholder: "如 192.168.0.0/16 或 *.local",
                items: g.skipProxy,
                readOnly: readOnly,
                onAdd: { item in updateGeneral { $0.skipProxy.append(item) } },
                onRemove: { item in updateGeneral { $0.skipProxy.removeAll { $0 == item } } }
            )
        case .tunExcludedRoutes:
            GeneralListDetailPage(
                title: "TUN 排除路由",
                key: "tun-excluded-routes",
                footer: "不进入虚拟网卡路由表接管的 IPv4 CIDR 网段。",
                placeholder: "如 10.0.0.0/8",
                items: g.tunExcludedRoutes,
                readOnly: readOnly,
                validate: { Profile.GeneralSettings.isValidIPv4CIDR($0) ? nil : "请输入有效的 IPv4 CIDR（如 10.0.0.0/8）" },
                onAdd: { item in updateGeneral { $0.tunExcludedRoutes.append(item) } },
                onRemove: { item in updateGeneral { $0.tunExcludedRoutes.removeAll { $0 == item } } }
            )
        case .tunIncludedRoutes:
            GeneralListDetailPage(
                title: "TUN 包含路由",
                key: "tun-included-routes",
                footer: "强制由虚拟网卡接管的细分 CIDR 网段，优先级高于物理网卡直连路由。",
                placeholder: "如 192.168.1.0/24",
                items: g.tunIncludedRoutes,
                readOnly: readOnly,
                validate: { Profile.GeneralSettings.isValidIPv4CIDR($0) ? nil : "请输入有效的 IPv4 CIDR（如 192.168.1.0/24）" },
                onAdd: { item in updateGeneral { $0.tunIncludedRoutes.append(item) } },
                onRemove: { item in updateGeneral { $0.tunIncludedRoutes.removeAll { $0 == item } } }
            )
        case .encryptedDNSServers:
            GeneralListDetailPage(
                title: "加密 DNS 服务器",
                key: "encrypted-dns-server",
                footer: "支持 DoH（https://）、DoT（tls://）或 DoQ（quic://）上游地址。",
                placeholder: "如 https://dns.alidns.com/dns-query",
                items: g.encryptedDNSServers,
                readOnly: readOnly,
                onAdd: { item in updateGeneral { $0.encryptedDNSServers.append(item) } },
                onRemove: { item in updateGeneral { $0.encryptedDNSServers.removeAll { $0 == item } } }
            )
        case .alwaysRealIP:
            GeneralListDetailPage(
                title: "总是返回真实 IP",
                key: "always-real-ip",
                footer: "这些域名在 Fake-IP 模式下跳过虚地址分配，直接返回真实解析 IP。",
                placeholder: "如 *.apple.com",
                items: g.alwaysRealIP,
                readOnly: readOnly,
                onAdd: { item in updateGeneral { $0.alwaysRealIP.append(item) } },
                onRemove: { item in updateGeneral { $0.alwaysRealIP.removeAll { $0 == item } } }
            )
        case .hijackDNS:
            GeneralListDetailPage(
                title: "劫持 DNS",
                key: "hijack-dns",
                footer: "拦截发往指定 DNS 地址（IP 或 IP:端口，支持 *:53）的请求交由内置 DNS 处理。",
                placeholder: "如 8.8.8.8:53 或 *:53",
                items: g.hijackDNS,
                readOnly: readOnly,
                validate: { Profile.GeneralSettings.isValidHijackDNSEntry($0) ? nil : "格式应为 IP、* 或 IP:端口（如 *:53）" },
                onAdd: { item in updateGeneral { $0.hijackDNS.append(item) } },
                onRemove: { item in updateGeneral { $0.hijackDNS.removeAll { $0 == item } } }
            )
        case .forceHTTPEngineHosts:
            GeneralListDetailPage(
                title: "强制 HTTP 引擎域名",
                key: "force-http-engine-hosts",
                footer: "命中域名或端口强制经由 HTTP 引擎处理，以便 MITM 解密、改写与脚本生效。",
                placeholder: "如 *.example.com:8080",
                items: g.forceHTTPEngineHosts,
                readOnly: readOnly,
                onAdd: { item in updateGeneral { $0.forceHTTPEngineHosts.append(item) } },
                onRemove: { item in updateGeneral { $0.forceHTTPEngineHosts.removeAll { $0 == item } } }
            )
        case .alwaysRawTCPHosts:
            GeneralListDetailPage(
                title: "强制原始 TCP 域名",
                key: "always-raw-tcp-hosts",
                footer: "命中主机跳过 HTTP/TLS 协议嗅探，保持原始 TCP 透传。",
                placeholder: "如 *.internal.corp",
                items: g.rawTCPHosts,
                readOnly: readOnly,
                onAdd: { item in updateGeneral { $0.rawTCPHosts.append(item) } },
                onRemove: { item in updateGeneral { $0.rawTCPHosts.removeAll { $0 == item } } }
            )
        case .httpAPI:
            GeneralTextDetailPage(
                title: "HTTP API 控制",
                key: "http-api",
                placeholder: "secret@127.0.0.1:6171",
                footer: "用于外部脚本或仪表盘控制接口，格式为 密钥@监听地址:端口（或仅 地址:端口）。",
                initialValue: g.httpAPI ?? "",
                readOnly: readOnly,
                onSave: { val in
                    updateGeneral { $0.httpAPI = val.isEmpty ? nil : val }
                    return nil
                }
            )
        case .proxyTestURL:
            GeneralTextDetailPage(
                title: "代理测速地址",
                key: "proxy-test-url",
                placeholder: "http://www.gstatic.com/generate_204",
                footer: "全局默认代理测速 URL；策略组或节点自身设置的测速 URL 优先级更高。",
                initialValue: g.proxyTestURL ?? "",
                readOnly: readOnly,
                onSave: { val in
                    if !val.isEmpty && !Profile.GeneralSettings.isValidHTTPURL(val) {
                        return "请输入有效的 http:// 或 https:// 地址"
                    }
                    updateGeneral { $0.proxyTestURL = val.isEmpty ? nil : val }
                    return nil
                }
            )
        case .internetTestURL:
            GeneralTextDetailPage(
                title: "互联网连通性测试地址",
                key: "internet-test-url",
                placeholder: "http://wifi.vivo.com.cn/generate_204",
                footer: "用于直连检测互联网可达性的测试 URL。",
                initialValue: g.internetTestURL ?? "",
                readOnly: readOnly,
                onSave: { val in
                    if !val.isEmpty && !Profile.GeneralSettings.isValidHTTPURL(val) {
                        return "请输入有效的 http:// 或 https:// 地址"
                    }
                    updateGeneral { $0.internetTestURL = val.isEmpty ? nil : val }
                    return nil
                }
            )
        case .testTimeout:
            GeneralTextDetailPage(
                title: "测速超时",
                key: "test-timeout",
                placeholder: "5",
                footer: "全局测速超时时间（秒），留空则使用默认值。",
                initialValue: g.testTimeout.map(String.init) ?? "",
                readOnly: readOnly,
                onSave: { val in
                    if val.isEmpty {
                        updateGeneral { $0.testTimeout = nil }
                        return nil
                    }
                    guard let n = Int(val), n > 0, n <= 120 else {
                        return "请输入 1 到 120 之间的整数秒数"
                    }
                    updateGeneral { $0.testTimeout = n }
                    return nil
                }
            )
        case .keepAliveInterval:
            GeneralTextDetailPage(
                title: "TCP 保活间隔（mihomo）",
                key: "keep-alive-interval",
                placeholder: "30",
                footer: "定期发送 TCP Keep-Alive 探测包的间隔（秒），避免长连接被网关静默断开。",
                initialValue: g.keepAliveInterval.map(String.init) ?? "",
                readOnly: readOnly,
                onSave: { val in
                    if val.isEmpty {
                        updateGeneral { $0.keepAliveInterval = nil }
                        return nil
                    }
                    guard let n = Int(val), n > 0, n <= 3600 else {
                        return "请输入 1 到 3600 之间的整数秒数"
                    }
                    updateGeneral { $0.keepAliveInterval = n }
                    return nil
                }
            )
        case .ipv6VIF:
            GeneralChoiceDetailPage(
                title: "IPv6 虚拟网卡模式",
                key: "ipv6-vif",
                footer: "控制虚拟网卡（VIF）如何接管系统 IPv6 路由。",
                selection: g.ipv6VIF ?? "",
                readOnly: readOnly,
                options: [
                    ("", "默认", "未显式指定，由运行环境决定。"),
                    ("disabled", "disabled", "禁用虚拟网卡的 IPv6 接管。"),
                    ("auto", "auto", "仅当主物理网卡存在公网 IPv6 地址时启用。"),
                    ("always", "always", "始终启用虚拟网卡的 IPv6 接管。")
                ],
                onSelect: { val in updateGeneral { $0.ipv6VIF = val.isEmpty ? nil : val } }
            )
        case .udpNotSupportedBehaviour:
            GeneralChoiceDetailPage(
                title: "UDP 回退行为",
                key: "udp-policy-not-supported-behaviour",
                footer: "当所选代理节点不支持 UDP 转发时如何处理 UDP 流量。",
                selection: (g.udpPolicyNotSupportedBehaviour ?? "REJECT").uppercased() == "DIRECT" ? "DIRECT" : "REJECT",
                readOnly: readOnly,
                options: [
                    ("REJECT", "阻止（REJECT）", "直接拒绝不支持的 UDP 转发请求，避免真实 IP 泄漏。"),
                    ("DIRECT", "直连（DIRECT）", "回退为走物理网卡直连发送。")
                ],
                onSelect: { val in updateGeneral { $0.udpPolicyNotSupportedBehaviour = val } }
            )
        case .blockQUIC:
            GeneralChoiceDetailPage(
                title: "QUIC 屏蔽模式",
                key: "block-quic",
                footer: "屏蔽 UDP 443（QUIC）流量以促使客户端回退为更可控的 HTTPS/TCP。",
                selection: {
                    let raw = (g.blockQUICMode ?? "per-policy").lowercased()
                    return ["per-policy", "all-proxy", "all"].contains(raw) ? raw : "per-policy"
                }(),
                readOnly: readOnly,
                options: [
                    ("per-policy", "按代理设置（per-policy）", "仅对开启屏蔽 QUIC 的代理节点生效。"),
                    ("all-proxy", "所有代理（all-proxy）", "所有走代理的流量一律屏蔽 QUIC。"),
                    ("all", "全部（all）", "含直连在内的全部流量均屏蔽 QUIC。")
                ],
                onSelect: { val in updateGeneral { $0.blockQUICMode = val } }
            )
        case .globalClientFingerprint:
            GeneralChoiceDetailPage(
                title: "全局 TLS 指纹（mihomo）",
                key: "global-client-fingerprint",
                footer: "为支持 TLS 指纹伪装的出站协议提供全局默认 ClientHello 指纹。",
                selection: g.globalClientFingerprint ?? "",
                readOnly: readOnly,
                options: [
                    ("", "默认", "使用节点自身配置，不全局覆盖。"),
                    ("chrome", "chrome", "模拟 Chrome 浏览器 TLS 指纹。"),
                    ("firefox", "firefox", "模拟 Firefox 浏览器 TLS 指纹。"),
                    ("safari", "safari", "模拟 Safari 浏览器 TLS 指纹。"),
                    ("ios", "ios", "模拟 iOS 系统 TLS 指纹。"),
                    ("android", "android", "模拟 Android 系统 TLS 指纹。"),
                    ("edge", "edge", "模拟 Edge 浏览器 TLS 指纹。"),
                    ("random", "random", "每次握手随机挑选常见指纹。"),
                    ("none", "none", "禁用 TLS 指纹伪装。")
                ],
                onSelect: { val in updateGeneral { $0.globalClientFingerprint = val.isEmpty ? nil : val } }
            )
        case .findProcessMode:
            GeneralChoiceDetailPage(
                title: "进程匹配模式（mihomo）",
                key: "find-process-mode",
                footer: "控制 PROCESS-NAME / PROCESS-PATH 规则匹配本地进程的策略。",
                selection: g.findProcessMode ?? "strict",
                readOnly: readOnly,
                options: [
                    ("strict", "strict（推荐）", "仅在配置存在进程规则或需要时查询进程信息。"),
                    ("always", "always", "为每条连接始终查询来源进程。"),
                    ("off", "off", "完全关闭进程匹配以减少系统调用开销。")
                ],
                onSelect: { val in updateGeneral { $0.findProcessMode = val } }
            )
        case .logLevel:
            GeneralChoiceDetailPage(
                title: "日志级别",
                key: "loglevel",
                footer: "控制核心引擎与网络事件日志的详细程度。",
                selection: g.logLevel ?? "",
                readOnly: readOnly,
                options: [
                    ("", "默认", "由运行环境默认级别决定。"),
                    ("verbose", "verbose", "输出最详细的调试诊断信息。"),
                    ("info", "info", "输出常规运行与连接信息。"),
                    ("notify", "notify", "仅输出重要通知事件。"),
                    ("warning", "warning", "仅输出警告与错误。"),
                    ("error", "error", "仅输出错误信息。")
                ],
                onSelect: { val in updateGeneral { $0.logLevel = val.isEmpty ? nil : val } }
            )
        }
    }
}

// MARK: - 列表类二级页（样式对齐代理组编辑面板的策略列表）

private struct GeneralListDetailPage: View {
    let title: String
    let key: String
    let footer: String
    let placeholder: String
    let items: [String]
    let readOnly: Bool
    var validate: ((String) -> String?)? = nil
    let onAdd: (String) -> Void
    let onRemove: (String) -> Void

    @State private var showAddAlert = false
    @State private var draft = ""
    @State private var error = ""

    var body: some View {
        Form {
            Section {
                if items.isEmpty {
                    Text("暂无条目")
                        .font(.system(size: 11))
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(items, id: \.self) { item in
                        HStack(spacing: 6) {
                            Text(item)
                                .font(.system(size: 12, design: .monospaced))
                            Spacer()
                            if !readOnly {
                                Button {
                                    onRemove(item)
                                } label: {
                                    Image(systemName: "minus.circle.fill")
                                        .foregroundStyle(.red)
                                        .font(.system(size: 13))
                                }
                                .buttonStyle(.borderless)
                            }
                        }
                    }
                }
                if !error.isEmpty {
                    Text(error)
                        .font(.system(size: 11))
                        .foregroundStyle(.red)
                }
            } header: {
                Text("\(title)（\(key)）")
            } footer: {
                HStack(alignment: .top, spacing: 12) {
                    Text(footer)
                        .font(.system(size: 10))
                        .foregroundStyle(.secondary)
                    Spacer()
                    if !readOnly {
                        Button {
                            draft = ""
                            error = ""
                            showAddAlert = true
                        } label: {
                            Image(systemName: "plus")
                        }
                        .fixedSize()
                        .help("添加\(title)")
                    }
                }
            }
        }
        .formStyle(.grouped)
        .navigationTitle(title)
        .alert("添加\(title)", isPresented: $showAddAlert) {
            TextField(placeholder, text: $draft)
            Button("取消", role: .cancel) {}
            Button("添加") { commit() }
        } message: {
            Text(footer)
        }
    }

    private func commit() {
        let trimmed = draft.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        if let msg = validate?(trimmed) {
            error = msg
            return
        }
        guard !items.contains(trimmed) else {
            error = "条目已存在：\(trimmed)"
            return
        }
        error = ""
        onAdd(trimmed)
    }
}

// MARK: - 单选类二级页

private struct GeneralChoiceDetailPage: View {
    let title: String
    let key: String
    let footer: String
    let selection: String
    let readOnly: Bool
    let options: [(value: String, title: String, subtitle: String)]
    let onSelect: (String) -> Void

    var body: some View {
        Form {
            Section {
                ForEach(options, id: \.value) { opt in
                    Button {
                        guard !readOnly else { return }
                        onSelect(opt.value)
                    } label: {
                        HStack(spacing: 10) {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(opt.title)
                                    .font(.system(size: 12))
                                    .foregroundStyle(.primary)
                                Text(opt.subtitle)
                                    .font(.system(size: 10))
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            if selection.caseInsensitiveCompare(opt.value) == .orderedSame {
                                Image(systemName: "checkmark")
                                    .font(.system(size: 12, weight: .semibold))
                                    .foregroundStyle(Color.accentColor)
                            }
                        }
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .disabled(readOnly)
                }
            } header: {
                Text("\(title)（\(key)）")
            } footer: {
                Text(footer)
                    .font(.system(size: 10))
                    .foregroundStyle(.secondary)
            }
        }
        .formStyle(.grouped)
        .navigationTitle(title)
    }
}

// MARK: - 文本/数值类二级页

private struct GeneralTextDetailPage: View {
    let title: String
    let key: String
    let placeholder: String
    let footer: String
    let initialValue: String
    let readOnly: Bool
    let onSave: (String) -> String?

    @State private var text = ""
    @State private var error = ""
    @State private var savedTip = false

    var body: some View {
        Form {
            Section {
                TextField(key, text: $text, prompt: Text(placeholder))
                    .font(.system(size: 12, design: .monospaced))
                    .disabled(readOnly)
                    .onSubmit { commit(text) }
                if !error.isEmpty {
                    Text(error)
                        .font(.system(size: 11))
                        .foregroundStyle(.red)
                }
            } header: {
                Text("\(title)（\(key)）")
            } footer: {
                Text(footer)
                    .font(.system(size: 10))
                    .foregroundStyle(.secondary)
            }

            if !readOnly {
                Section {
                    HStack {
                        Button("保存") { commit(text) }
                        if !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                            Button("清除（恢复默认）") {
                                text = ""
                                commit("")
                            }
                            .foregroundStyle(.secondary)
                        }
                        if savedTip {
                            Spacer()
                            Text("已保存")
                                .font(.system(size: 11))
                                .foregroundStyle(.green)
                        }
                    }
                }
            }
        }
        .formStyle(.grouped)
        .navigationTitle(title)
        .onAppear { text = initialValue }
    }

    private func commit(_ raw: String) {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if let msg = onSave(trimmed) {
            error = msg
            savedTip = false
        } else {
            error = ""
            savedTip = true
        }
    }
}

// MARK: - 本地代理监听端口与认证二级页

private struct GeneralListenDetailPage: View {
    let isHTTP: Bool
    @ObservedObject private var store = ProfileStore.shared

    @State private var portText = ""
    @State private var allowLAN = MergedTunnel.shared.localProxyConfig.allowLAN
    @State private var user = MergedTunnel.shared.localProxyConfig.username
    @State private var pass = MergedTunnel.shared.localProxyConfig.password
    @State private var error = ""
    @State private var savedTip = false

    private var readOnly: Bool { store.activeIsSubscription }

    var body: some View {
        Form {
            Section {
                LabeledContent(isHTTP ? "HTTP 端口" : "SOCKS5 端口") {
                    TextField(isHTTP ? "11096" : "11095", text: $portText)
                        .frame(width: 84)
                        .multilineTextAlignment(.trailing)
                        .font(.system(size: 12, design: .monospaced))
                        .disabled(readOnly)
                }
                Toggle("允许局域网连接", isOn: $allowLAN)
                    .disabled(readOnly)
                if allowLAN {
                    LabeledContent("用户名") {
                        TextField("user", text: $user)
                            .frame(width: 160)
                            .disabled(readOnly)
                    }
                    LabeledContent("密码") {
                        TextField("password", text: $pass)
                            .frame(width: 160)
                            .disabled(readOnly)
                    }
                }
                if !error.isEmpty {
                    Text(error)
                        .font(.system(size: 11))
                        .foregroundStyle(.red)
                }
                if !readOnly {
                    HStack {
                        Button("应用设置") { apply() }
                        if savedTip {
                            Spacer()
                            Text("已应用")
                                .font(.system(size: 11))
                                .foregroundStyle(.green)
                        }
                    }
                }
            } header: {
                Text(isHTTP ? "HTTP 代理监听（http-listen）" : "SOCKS5 代理监听（socks5-listen）")
            } footer: {
                Text("系统代理指向本机 HTTP 端口。允许局域网连接时必须设置用户名/密码，否则会退回仅回环监听。")
                    .font(.system(size: 10))
                    .foregroundStyle(.secondary)
            }
        }
        .formStyle(.grouped)
        .navigationTitle(isHTTP ? "HTTP 代理监听" : "SOCKS5 代理监听")
        .onAppear {
            let cfg = MergedTunnel.shared.localProxyConfig
            let rawListen = isHTTP ? store.profile.general.httpListen : store.profile.general.socks5Listen
            if let rawListen, let parsed = Profile.GeneralSettings.parseListenAddress(rawListen) {
                portText = String(parsed.port)
                allowLAN = parsed.isWildcard || cfg.allowLAN
            } else {
                portText = String(isHTTP ? cfg.httpPort : cfg.socksPort)
                allowLAN = cfg.allowLAN
            }
            user = cfg.username
            pass = cfg.password
        }
    }

    private func apply() {
        let cfg = MergedTunnel.shared.localProxyConfig
        guard let port = Int(portText.trimmingCharacters(in: .whitespaces)),
              (1024...65535).contains(port) else {
            error = "端口必须是 1024...65535 的整数"
            savedTip = false
            return
        }
        let httpPort = isHTTP ? port : cfg.httpPort
        let socksPort = isHTTP ? cfg.socksPort : port
        guard httpPort != socksPort else {
            error = "HTTP 与 SOCKS5 端口不能相同"
            savedTip = false
            return
        }
        let trimmedUser = user.trimmingCharacters(in: .whitespaces)
        if allowLAN && trimmedUser.isEmpty {
            error = "允许局域网连接时必须设置用户名/密码"
            savedTip = false
            return
        }
        error = ""
        MergedTunnel.shared.setLocalProxyConfig(.init(
            httpPort: httpPort,
            socksPort: socksPort,
            allowLAN: allowLAN,
            username: trimmedUser,
            password: pass
        ))
        let host = allowLAN ? "0.0.0.0" : "127.0.0.1"
        updateGeneral { general in
            if isHTTP {
                general.httpListen = "\(host):\(httpPort)"
            } else {
                general.socks5Listen = "\(host):\(socksPort)"
            }
            general.allowWiFiAccess = allowLAN
            general.localProxyUser = trimmedUser
            general.localProxyPassword = pass
        }
        savedTip = true
    }
}
