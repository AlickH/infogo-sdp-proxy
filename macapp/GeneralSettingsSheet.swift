import SwiftUI
import FlameShared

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
    let nav: Navigation
    @ObservedObject private var vpn = MergedVPN.shared
    @State private var geoIPLastUpdated = ""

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

            Section {
                Picker("接管模式", selection: Binding(
                    get: { vpn.takeoverMode },
                    set: { vpn.setTakeoverMode($0) }
                )) {
                    ForEach(TakeoverMode.allCases, id: \.self) { mode in
                        Text(mode.title).tag(mode)
                    }
                }
                .pickerStyle(.menu)
            } header: {
                Text("接管模式")
            } footer: {
                VStack(alignment: .leading, spacing: 6) {
                    Text(vpn.takeoverMode.explanation)
                    if let caveat = vpn.takeoverMode.caveat {
                        Text(caveat)
                    }
                }
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            }

            Section("网络与代理监听") {
                navRow("HTTP 代理监听", summary: httpListenSummary) {
                    nav.push(.generalItem(.httpListen))
                }
                navRow("SOCKS5 代理监听", summary: socks5ListenSummary) {
                    nav.push(.generalItem(.socks5Listen))
                }
                #if os(macOS)
                boolRow("同时设置系统 SOCKS 代理",
                        subtitle: "系统代理模式下同步配置 macOS 系统 SOCKS 代理，需启用后台增强助手。",
                        isOn: g.setSystemSocksProxy ?? false) { val in
                    updateGeneral { $0.setSystemSocksProxy = val }
                }
                #endif
                boolRow("允许 Wi-Fi 访问",
                        subtitle: "允许同 Wi-Fi 下的局域网设备接入本机代理端口。",
                        isOn: g.allowWiFiAccess ?? false) { val in
                    updateGeneral { $0.allowWiFiAccess = val }
                }
                #if os(iOS)
                boolRow("允许热点访问",
                        subtitle: "允许连接本机个人热点的设备接入本机代理端口。",
                        isOn: g.allowHotspotAccess ?? false) { val in
                    updateGeneral { $0.allowHotspotAccess = val }
                }
                #endif
                navRow("跳过代理", summary: "\(g.skipProxy.count) 条") {
                    nav.push(.generalItem(.skipProxy))
                }
                navRow("TUN 排除路由", summary: "\(g.tunExcludedRoutes.count) 条") {
                    nav.push(.generalItem(.tunExcludedRoutes))
                }
                navRow("TUN 包含路由", summary: "\(g.tunIncludedRoutes.count) 条") {
                    nav.push(.generalItem(.tunIncludedRoutes))
                }
                navRow("HTTP API 控制", summary: (g.httpAPI?.isEmpty == false) ? g.httpAPI! : "未开启") {
                    nav.push(.generalItem(.httpAPI))
                }
                boolRow("HTTP API Web 控制台",
                        subtitle: "通过浏览器访问内置控制面板，需先启用 HTTP API 控制。",
                        isOn: g.httpAPIWebDashboard ?? false) { val in
                    updateGeneral { $0.httpAPIWebDashboard = val }
                }
                boolRow("HTTP API 启用 HTTPS",
                        subtitle: "复用本机 MITM 根证书为控制面签发 TLS 证书，访问时需使用 https://。",
                        isOn: g.httpAPITLS ?? false) { val in
                    updateGeneral { $0.httpAPITLS = val }
                }
                if (g.httpAPIWebDashboard ?? false), let url = webDashboardURL {
                    Button {
                        NSWorkspace.shared.open(url)
                    } label: {
                        HStack {
                            Label("在浏览器中打开 Web 控制台", systemImage: "safari")
                                .font(.system(size: 12))
                            Spacer()
                            Text(url.absoluteString)
                                .font(.system(size: 10, design: .monospaced))
                                .foregroundStyle(.secondary)
                        }
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                }
            }

            Section("DNS 与主机名") {
                navRow("上游 DNS 服务器", summary: dnsSummary) {
                    nav.push(.dns)
                }
                navRow("加密 DNS 服务器", summary: "\(g.encryptedDNSServers.count) 条") {
                    nav.push(.generalItem(.encryptedDNSServers))
                }
                boolRow("DNS 回退系统",
                        subtitle: "自定义/加密 DNS 全部解析失败时，自动回退到系统物理 DNS。",
                        isOn: g.dnsFallbackSystem ?? MergedTunnel.shared.dnsFallbackPhysical) { val in
                    MergedTunnel.shared.setDNSFallbackPhysical(val)
                    updateGeneral { $0.dnsFallbackSystem = val }
                }
                navRow("总是返回真实 IP", summary: "\(g.alwaysRealIP.count) 条") {
                    nav.push(.generalItem(.alwaysRealIP))
                }
                navRow("劫持 DNS", summary: "\(g.hijackDNS.count) 条") {
                    nav.push(.generalItem(.hijackDNS))
                }
                boolRow("直连局域网短主机名",
                        subtitle: "不含点号的主机名（如 nas、printer）不经过代理。",
                        isOn: g.excludeSimpleHostnames ?? false) { val in
                    updateGeneral { $0.excludeSimpleHostnames = val }
                }
                boolRow("代理使用本地 Host 映射",
                        subtitle: "走代理时优先采用本地 /etc/hosts 解析出的 IP 连接目标。",
                        isOn: g.useLocalHostItemForProxy ?? false) { val in
                    updateGeneral { $0.useLocalHostItemForProxy = val }
                }
                boolRow("读取 /etc/hosts",
                        subtitle: "解析域名时自动读取系统 /etc/hosts 中的映射记录。",
                        isOn: g.readEtcHosts ?? false) { val in
                    updateGeneral { $0.readEtcHosts = val }
                }
                boolRow("允许 DNS SVCB/HTTPS 查询",
                        subtitle: "放行 TYPE 64/65 记录；默认屏蔽以防止浏览器通过 ipv4hint 绕过 Fake-IP。",
                        isOn: g.allowDNSSVCB ?? false) { val in
                    updateGeneral { $0.allowDNSSVCB = val }
                }
                boolRow("加密 DNS 跟随出站模式",
                        subtitle: "开启后 DoH / DoT 查询按当前出站模式（规则/全局）走代理，代理服务器自身域名仍保持直连。",
                        isOn: g.encryptedDNSFollowOutboundMode ?? false) { val in
                    updateGeneral { $0.encryptedDNSFollowOutboundMode = val }
                }
                boolRow("加密 DNS 跳过证书校验",
                        subtitle: "允许连接自签名证书的 DoH / DoT / DoQ 服务器（适用于内网自建加密 DNS）。",
                        isOn: g.encryptedDNSSkipCertVerification ?? false) { val in
                    updateGeneral { $0.encryptedDNSSkipCertVerification = val }
                }
            }

            Section("测速与连通性") {
                navRow("代理测速地址",
                       summary: (g.proxyTestURL?.isEmpty == false) ? g.proxyTestURL! : "默认") {
                    nav.push(.generalItem(.proxyTestURL))
                }
                navRow("UDP 连通性测试",
                       summary: (g.proxyTestUDP?.isEmpty == false) ? g.proxyTestUDP! : "默认") {
                    nav.push(.generalItem(.proxyTestUDP))
                }
                navRow("互联网连通性测试地址",
                       summary: (g.internetTestURL?.isEmpty == false) ? g.internetTestURL! : "默认") {
                    nav.push(.generalItem(.internetTestURL))
                }
                navRow("测速超时",
                       summary: g.testTimeout.map { "\($0) 秒" } ?? "默认") {
                    nav.push(.generalItem(.testTimeout))
                }
                boolRow("统一延迟测速",
                        subtitle: "扣除握手耗时，仅统计端到端往返延迟以更公平地对比节点。",
                        isOn: g.unifiedDelay ?? true) { val in
                    updateGeneral { $0.unifiedDelay = val }
                }
            }

            Section("IPv6 与多网络") {
                boolRow("启用 IPv6",
                        subtitle: "允许解析与转发 IPv6 流量；网络环境无 IPv6 时保持关闭即可。",
                        isOn: g.ipv6 ?? false) { val in
                    updateGeneral { $0.ipv6 = val }
                }
                navRow("IPv6 虚拟网卡模式",
                       summary: ipv6VIFSummary) {
                    nav.push(.generalItem(.ipv6VIF))
                }
                #if os(iOS)
                boolRow("Wi-Fi 助理",
                        subtitle: "Wi-Fi 信号差或不可用时自动切换至其他可用网络接口。",
                        isOn: g.wifiAssist ?? false) { val in
                    updateGeneral { $0.wifiAssist = val }
                }
                boolRow("混合网络",
                        subtitle: "同时通过多个可用网络接口发起连接以提升弱网稳定性。",
                        isOn: g.allHybrid ?? false) { val in
                    updateGeneral { $0.allHybrid = val }
                }
                #endif
                boolRow("多 IP 并发连接",
                        subtitle: "域名解析出多个 IP 时同时尝试建连，择优使用最快响应。",
                        isOn: g.tcpConcurrent ?? false) { val in
                    updateGeneral { $0.tcpConcurrent = val }
                }
                navRow("TCP 保活间隔",
                       summary: g.keepAliveInterval.map { "\($0) 秒" } ?? "默认") {
                    nav.push(.generalItem(.keepAliveInterval))
                }
                navRow("默认出站网卡",
                       summary: (g.interfaceName?.isEmpty == false) ? g.interfaceName! : "自动") {
                    nav.push(.generalItem(.interfaceName))
                }
            }

            Section("UDP、QUIC 与协议") {
                navRow("UDP 回退行为",
                       summary: (g.udpPolicyNotSupportedBehaviour?.uppercased() == "DIRECT") ? "直连" : "阻止") {
                    nav.push(.generalItem(.udpNotSupportedBehaviour))
                }
                boolRow("UDP 优先",
                        subtitle: "高负载时优先调度 UDP 流量，适合游戏与音视频通话。",
                        isOn: g.udpPriority ?? false) { val in
                    updateGeneral { $0.udpPriority = val }
                }
                navRow("QUIC 屏蔽模式", summary: blockQUICSummary) {
                    nav.push(.generalItem(.blockQUIC))
                }
                boolRow("拒绝连接时返回错误页",
                        subtitle: "浏览器访问被拒绝的 HTTP 页面时显示拦截提示页，而非直接断开。",
                        isOn: g.showErrorPageForReject ?? false) { val in
                    updateGeneral { $0.showErrorPageForReject = val }
                }
                navRow("强制 HTTP 引擎域名",
                       summary: "\(g.forceHTTPEngineHosts.count) 条") {
                    nav.push(.generalItem(.forceHTTPEngineHosts))
                }
                boolRow("增强模式 ICMP 转发",
                        subtitle: "关闭后将丢弃进入虚拟网卡的 ICMP 数据包（如 ping），用于高隐私场景。",
                        isOn: g.icmpForwarding ?? true) { val in
                    updateGeneral { $0.icmpForwarding = val }
                }
                navRow("强制原始 TCP 域名",
                       summary: "\(g.rawTCPHosts.count) 条") {
                    nav.push(.generalItem(.alwaysRawTCPHosts))
                }
                navRow("强制原始 TCP 关键词",
                       summary: "\(g.rawTCPKeywords.count) 条") {
                    nav.push(.generalItem(.alwaysRawTCPKeywords))
                }
                navRow("全局 TLS 指纹",
                       summary: fingerprintSummary) {
                    nav.push(.generalItem(.globalClientFingerprint))
                }
            }

            Section("进程、GeoIP 与日志") {
                navRow("进程匹配模式",
                       summary: findProcessModeSummary) {
                    nav.push(.generalItem(.findProcessMode))
                }
                boolRow("GeoData 模式",
                        subtitle: "使用 .dat 规则库替代 .mmdb，开启后支持 GeoSite 分类匹配。",
                        isOn: g.geodataMode ?? false) { val in
                    updateGeneral { $0.geodataMode = val }
                }
                navRow("GeoIP 数据库地址", summary: geoIPSummary) {
                    nav.push(.geoip)
                }
                navRow("日志级别",
                       summary: logLevelSummary) {
                    nav.push(.generalItem(.logLevel))
                }
            }
        }
        .formStyle(.grouped)
        .onAppear { refreshGeoIPSummary() }
        .onReceive(NotificationCenter.default.publisher(for: .geoIPUpdated)) { _ in
            refreshGeoIPSummary()
        }
    }

    private func refreshGeoIPSummary() {
        DispatchQueue.global(qos: .utility).async {
            let text = GeoIPUpdater.lastUpdateText()
            DispatchQueue.main.async {
                geoIPLastUpdated = text
            }
        }
    }

    private func boolRow(_ title: String, subtitle: String, isOn: Bool,
                         onChange: @escaping (Bool) -> Void) -> some View {
        Toggle(isOn: Binding(get: { isOn }, set: onChange)) {
            VStack(alignment: .leading, spacing: 2) {
                Text(title).font(.system(size: 12))
                Text(subtitle)
                    .font(.system(size: 10))
                    .foregroundStyle(.secondary)
            }
        }
        .disabled(readOnly)
    }

    private func navRow(_ title: String, summary: String,
                        action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack(spacing: 10) {
                Text(title).font(.system(size: 12))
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

    private var ipv6VIFSummary: String {
        switch (g.ipv6VIF ?? "").lowercased() {
        case "disabled": return "禁用"
        case "auto": return "自动"
        case "always": return "始终启用"
        default: return "默认"
        }
    }

    private var fingerprintSummary: String {
        switch (g.globalClientFingerprint ?? "").lowercased() {
        case "chrome": return "Chrome"
        case "firefox": return "Firefox"
        case "safari": return "Safari"
        case "ios": return "iOS"
        case "android": return "Android"
        case "edge": return "Edge"
        case "random": return "随机"
        case "none": return "禁用"
        default: return "默认"
        }
    }

    private var findProcessModeSummary: String {
        switch (g.findProcessMode ?? "strict").lowercased() {
        case "always": return "始终匹配"
        case "off": return "关闭"
        default: return "按需匹配"
        }
    }

    private var logLevelSummary: String {
        switch (g.logLevel ?? "").lowercased() {
        case "verbose": return "详细调试"
        case "info": return "常规信息"
        case "notify": return "重要通知"
        case "warning": return "警告与错误"
        case "error": return "仅错误"
        default: return "默认"
        }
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
        case "all-proxy": return "所有代理"
        case "all": return "全部（含直连）"
        case "always-allow": return "始终放行"
        default: return "按代理设置"
        }
    }

    private var webDashboardURL: URL? {
        let addr = MergedTunnel.parseHTTPAPI(g.httpAPI).address
        guard !addr.isEmpty else { return nil }
        let host: String
        let portStr: String
        if addr.hasPrefix("["), let close = addr.firstIndex(of: "]") {
            let h = String(addr[addr.index(after: addr.startIndex)..<close])
            let rest = addr[addr.index(after: close)...]
            guard rest.hasPrefix(":") else { return nil }
            host = (h == "::" || h.isEmpty) ? "127.0.0.1" : "[\(h)]"
            portStr = String(rest.dropFirst())
        } else if addr.hasPrefix(":") {
            host = "127.0.0.1"
            portStr = String(addr.dropFirst())
        } else if let colon = addr.lastIndex(of: ":") {
            let h = String(addr[..<colon]).trimmingCharacters(in: .whitespaces)
            host = (h.isEmpty || h == "0.0.0.0") ? "127.0.0.1" : h
            portStr = String(addr[addr.index(after: colon)...])
        } else {
            return nil
        }
        guard let port = Int(portStr), (1...65535).contains(port) else { return nil }
        let scheme = (g.httpAPITLS ?? false) ? "https" : "http"
        return URL(string: "\(scheme)://\(host):\(port)/")
    }

    private var geoIPSummary: String {
        if let custom = g.geoipMaxmindURL, !custom.isEmpty { return custom }
        if geoIPLastUpdated.isEmpty { return GeoIPSource.activeSourceText }
        return "\(GeoIPSource.activeSourceText) · \(geoIPLastUpdated)"
    }
}

// MARK: - 单项二级详情页分发

struct GeneralItemDetailPage: View {
    let kind: GeneralItemKind
    @ObservedObject var nav: Navigation
    @ObservedObject private var store = ProfileStore.shared

    private var g: Profile.GeneralSettings { store.profile.general }
    private var readOnly: Bool { store.activeIsSubscription }

    var body: some View {
        switch kind {
        case .httpListen:
            GeneralListenDetailPage(isHTTP: true, nav: nav)
        case .socks5Listen:
            GeneralListenDetailPage(isHTTP: false, nav: nav)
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
        case .alwaysRawTCPKeywords:
            GeneralListDetailPage(
                title: "强制原始 TCP 关键词",
                key: "always-raw-tcp-keywords",
                footer: "主机名包含任一关键词时跳过 HTTP/TLS 协议嗅探，保持原始 TCP 透传。",
                placeholder: "如 internal 或 ssh",
                items: g.rawTCPKeywords,
                readOnly: readOnly,
                onAdd: { item in updateGeneral { $0.rawTCPKeywords.append(item) } },
                onRemove: { item in updateGeneral { $0.rawTCPKeywords.removeAll { $0 == item } } }
            )
        case .interfaceName:
            GeneralTextDetailPage(
                title: "默认出站网卡",
                key: "interface-name",
                placeholder: "如 en0（留空自动选择）",
                footer: "指定全局默认直连与代理出站绑定的物理网卡名称；节点自身设置优先级更高。",
                initialValue: g.interfaceName ?? "",
                readOnly: readOnly,
                nav: nav,
                onSave: { val in
                    updateGeneral { $0.interfaceName = val.isEmpty ? nil : val }
                    return nil
                }
            )
        case .httpAPI:
            GeneralTextDetailPage(
                title: "HTTP API 控制",
                key: "http-api",
                placeholder: "secret@127.0.0.1:6171",
                footer: "用于外部脚本或仪表盘控制接口，格式为 密钥@监听地址:端口（或仅 地址:端口）。",
                initialValue: g.httpAPI ?? "",
                readOnly: readOnly,
                nav: nav,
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
                nav: nav,
                onSave: { val in
                    if !val.isEmpty && !Profile.GeneralSettings.isValidHTTPURL(val) {
                        return "请输入有效的 http:// 或 https:// 地址"
                    }
                    updateGeneral { $0.proxyTestURL = val.isEmpty ? nil : val }
                    return nil
                }
            )
        case .proxyTestUDP:
            GeneralTextDetailPage(
                title: "UDP 连通性测试",
                key: "proxy-test-udp",
                placeholder: "google.com@1.1.1.1",
                footer: "用于检测节点 UDP 转发可用性的 DNS 探测参数，格式为 域名@DNS服务器IPv4（如 google.com@1.1.1.1）。",
                initialValue: g.proxyTestUDP ?? "",
                readOnly: readOnly,
                nav: nav,
                onSave: { val in
                    if !val.isEmpty && Profile.GeneralSettings.parseProxyTestUDP(val) == nil {
                        return "格式应为 域名@IPv4（例如 google.com@1.1.1.1）"
                    }
                    updateGeneral { $0.proxyTestUDP = val.isEmpty ? nil : val }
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
                nav: nav,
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
                nav: nav,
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
                title: "TCP 保活间隔",
                key: "keep-alive-interval",
                placeholder: "30",
                footer: "定期发送 TCP Keep-Alive 探测包的间隔（秒），避免长连接被网关静默断开。",
                initialValue: g.keepAliveInterval.map(String.init) ?? "",
                readOnly: readOnly,
                nav: nav,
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
                    ("disabled", "禁用", "禁用虚拟网卡的 IPv6 接管。"),
                    ("auto", "自动", "仅当主物理网卡存在公网 IPv6 地址时启用。"),
                    ("always", "始终启用", "始终启用虚拟网卡的 IPv6 接管。")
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
                    ("REJECT", "阻止", "直接拒绝不支持的 UDP 转发请求，避免真实 IP 泄漏。"),
                    ("DIRECT", "直连", "回退为走物理网卡直连发送。")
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
                    return ["per-policy", "all-proxy", "all", "always-allow"].contains(raw) ? raw : "per-policy"
                }(),
                readOnly: readOnly,
                options: [
                    ("per-policy", "按代理设置", "仅对开启屏蔽 QUIC 的代理节点生效。"),
                    ("all-proxy", "所有代理", "所有走代理的流量一律屏蔽 QUIC。"),
                    ("all", "全部（含直连）", "含直连在内的全部流量均屏蔽 QUIC。"),
                    ("always-allow", "始终放行", "忽略单节点的阻止 QUIC 设置，放行全部 QUIC 流量。")
                ],
                onSelect: { val in updateGeneral { $0.blockQUICMode = val } }
            )
        case .globalClientFingerprint:
            GeneralChoiceDetailPage(
                title: "全局 TLS 指纹",
                key: "global-client-fingerprint",
                footer: "为支持 TLS 指纹伪装的出站协议提供全局默认 ClientHello 指纹。",
                selection: g.globalClientFingerprint ?? "",
                readOnly: readOnly,
                options: [
                    ("", "默认", "使用节点自身配置，不全局覆盖。"),
                    ("chrome", "Chrome", "模拟 Chrome 浏览器 TLS 指纹。"),
                    ("firefox", "Firefox", "模拟 Firefox 浏览器 TLS 指纹。"),
                    ("safari", "Safari", "模拟 Safari 浏览器 TLS 指纹。"),
                    ("ios", "iOS", "模拟 iOS 系统 TLS 指纹。"),
                    ("android", "Android", "模拟 Android 系统 TLS 指纹。"),
                    ("edge", "Edge", "模拟 Edge 浏览器 TLS 指纹。"),
                    ("random", "随机", "每次握手随机挑选常见指纹。"),
                    ("none", "禁用", "禁用 TLS 指纹伪装。")
                ],
                onSelect: { val in updateGeneral { $0.globalClientFingerprint = val.isEmpty ? nil : val } }
            )
        case .findProcessMode:
            GeneralChoiceDetailPage(
                title: "进程匹配模式",
                key: "find-process-mode",
                footer: "控制 PROCESS-NAME / PROCESS-PATH 规则匹配本地进程的策略。",
                selection: g.findProcessMode ?? "strict",
                readOnly: readOnly,
                options: [
                    ("strict", "按需匹配（推荐）", "仅在配置存在进程规则或需要时查询进程信息。"),
                    ("always", "始终匹配", "为每条连接始终查询来源进程。"),
                    ("off", "关闭", "完全关闭进程匹配以减少系统调用开销。")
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
                    ("verbose", "详细调试", "输出最详细的调试诊断信息。"),
                    ("info", "常规信息", "输出常规运行与连接信息。"),
                    ("notify", "重要通知", "仅输出重要通知事件。"),
                    ("warning", "警告与错误", "仅输出警告与错误。"),
                    ("error", "仅错误", "仅输出错误信息。")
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
                Text(title)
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
                Text(title)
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
    @ObservedObject var nav: Navigation
    let onSave: (String) -> String?

    @State private var text = ""
    @State private var savedValue = ""
    @State private var error = ""
    @State private var confirmingDiscard = false

    private var hasUnsavedChanges: Bool {
        !readOnly && text.trimmingCharacters(in: .whitespacesAndNewlines) != savedValue.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    var body: some View {
        Form {
            Section {
                TextField("", text: $text, prompt: Text(placeholder))
                    .labelsHidden()
                    .font(.system(size: 12, design: .monospaced))
                    .disabled(readOnly)
                    .onSubmit { _ = commit(text) }
                if !error.isEmpty {
                    Text(error)
                        .font(.system(size: 11))
                        .foregroundStyle(.red)
                }
            } header: {
                Text(title)
            } footer: {
                Text(footer)
                    .font(.system(size: 10))
                    .foregroundStyle(.secondary)
            }

            if !readOnly && !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                Section {
                    Button("清除（恢复默认）") {
                        text = ""
                        _ = commit("")
                    }
                    .foregroundStyle(.secondary)
                }
            }
        }
        .formStyle(.grouped)
        .navigationTitle(hasUnsavedChanges ? "\(title) •" : title)
        .navigationBarBackButtonHidden(true)
        .toolbar {
            ToolbarItem(placement: .navigation) {
                Button {
                    if hasUnsavedChanges { confirmingDiscard = true } else { nav.back() }
                } label: {
                    Image(systemName: "chevron.backward")
                }
                .help("返回")
            }
            if !readOnly {
                ToolbarItem(placement: .primaryAction) {
                    Button {
                        _ = commit(text)
                    } label: {
                        Image(systemName: "checkmark")
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(Color(nsColor: .controlAccentColor))
                    .backgroundStyle(.quaternary)
                    .help(hasUnsavedChanges ? "保存（⌘S）" : "没有未保存的改动")
                    .disabled(!hasUnsavedChanges)
                    .keyboardShortcut("s", modifiers: .command)
                    .opacity(hasUnsavedChanges ? 1 : 0.45)
                }
            }
        }
        .onAppear {
            text = initialValue
            savedValue = initialValue
        }
        .confirmationDialog("有未保存的改动", isPresented: $confirmingDiscard) {
            Button("保存并返回") {
                if commit(text) { nav.back() }
            }
            Button("丢弃改动", role: .destructive) { nav.back() }
            Button("取消", role: .cancel) {}
        } message: {
            Text("返回后这些改动会丢失。")
        }
    }

    @discardableResult
    private func commit(_ raw: String) -> Bool {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if let msg = onSave(trimmed) {
            error = msg
            return false
        } else {
            error = ""
            text = trimmed
            savedValue = trimmed
            return true
        }
    }
}

// MARK: - 本地代理监听端口与认证二级页

private struct GeneralListenDetailPage: View {
    let isHTTP: Bool
    @ObservedObject var nav: Navigation
    @ObservedObject private var store = ProfileStore.shared

    @State private var portText = ""
    @State private var bindHost = ""
    @State private var allowLAN = MergedTunnel.shared.localProxyConfig.allowLAN
    @State private var restrictedToLAN = MergedTunnel.shared.localProxyConfig.restrictedToLAN
    @State private var user = MergedTunnel.shared.localProxyConfig.username
    @State private var pass = MergedTunnel.shared.localProxyConfig.password
    @State private var savedPortText = ""
    @State private var savedBindHost = ""
    @State private var savedAllowLAN = false
    @State private var savedRestrictedToLAN = true
    @State private var savedUser = ""
    @State private var savedPass = ""
    @State private var error = ""
    @State private var confirmingDiscard = false

    private var readOnly: Bool { store.activeIsSubscription }
    private var pageTitle: String { isHTTP ? "HTTP 代理监听" : "SOCKS5 代理监听" }
    private var hasUnsavedChanges: Bool {
        !readOnly && (
            portText.trimmingCharacters(in: .whitespacesAndNewlines) != savedPortText ||
            bindHost.trimmingCharacters(in: .whitespacesAndNewlines) != savedBindHost ||
            allowLAN != savedAllowLAN ||
            restrictedToLAN != savedRestrictedToLAN ||
            user.trimmingCharacters(in: .whitespaces) != savedUser ||
            pass != savedPass
        )
    }

    var body: some View {
        Form {
            Section {
                LabeledContent("监听地址") {
                    TextField("", text: $bindHost, prompt: Text(allowLAN ? "0.0.0.0" : "127.0.0.1"))
                        .labelsHidden()
                        .frame(width: 150)
                        .multilineTextAlignment(.trailing)
                        .font(.system(size: 12, design: .monospaced))
                        .disabled(readOnly)
                        .onSubmit { _ = apply() }
                }
                LabeledContent(isHTTP ? "HTTP 端口" : "SOCKS5 端口") {
                    TextField("", text: $portText, prompt: Text(isHTTP ? "11096" : "11095"))
                        .labelsHidden()
                        .frame(width: 96)
                        .multilineTextAlignment(.trailing)
                        .font(.system(size: 12, design: .monospaced))
                        .disabled(readOnly)
                        .onSubmit { _ = apply() }
                }
                Toggle("允许局域网连接", isOn: Binding(
                    get: { allowLAN },
                    set: { on in
                        allowLAN = on
                        let cur = bindHost.trimmingCharacters(in: .whitespacesAndNewlines)
                        if on && (cur.isEmpty || cur == "127.0.0.1" || cur == "::1") {
                            bindHost = "0.0.0.0"
                        } else if !on && (cur == "0.0.0.0" || cur == "::" || cur == "*") {
                            bindHost = "127.0.0.1"
                        }
                    }
                ))
                    .disabled(readOnly)
                if allowLAN || (!bindHost.isEmpty && bindHost != "127.0.0.1" && bindHost != "::1") {
                    Toggle("仅限局域网访问", isOn: $restrictedToLAN)
                        .disabled(readOnly)
                    LabeledContent("用户名") {
                        TextField("", text: $user, prompt: Text("可选"))
                            .labelsHidden()
                            .frame(width: 180)
                            .multilineTextAlignment(.trailing)
                            .disabled(readOnly)
                    }
                    LabeledContent("密码") {
                        TextField("", text: $pass, prompt: Text("可选"))
                            .labelsHidden()
                            .frame(width: 180)
                            .multilineTextAlignment(.trailing)
                            .disabled(readOnly)
                    }
                }
                if !error.isEmpty {
                    Text(error)
                        .font(.system(size: 11))
                        .foregroundStyle(.red)
                }
            } header: {
                Text(pageTitle)
            } footer: {
                Text("系统代理指向本机 HTTP 端口。允许局域网连接时用户名与密码为可选项，留空则免认证连接。")
                    .font(.system(size: 10))
                    .foregroundStyle(.secondary)
            }
        }
        .formStyle(.grouped)
        .navigationTitle(hasUnsavedChanges ? "\(pageTitle) •" : pageTitle)
        .navigationBarBackButtonHidden(true)
        .toolbar {
            ToolbarItem(placement: .navigation) {
                Button {
                    if hasUnsavedChanges { confirmingDiscard = true } else { nav.back() }
                } label: {
                    Image(systemName: "chevron.backward")
                }
                .help("返回")
            }
            if !readOnly {
                ToolbarItem(placement: .primaryAction) {
                    Button {
                        _ = apply()
                    } label: {
                        Image(systemName: "checkmark")
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(Color(nsColor: .controlAccentColor))
                    .backgroundStyle(.quaternary)
                    .help(hasUnsavedChanges ? "应用设置（⌘S）" : "没有未保存的改动")
                    .disabled(!hasUnsavedChanges)
                    .keyboardShortcut("s", modifiers: .command)
                    .opacity(hasUnsavedChanges ? 1 : 0.45)
                }
            }
        }
        .onAppear {
            let cfg = MergedTunnel.shared.localProxyConfig
            let rawListen = isHTTP ? store.profile.general.httpListen : store.profile.general.socks5Listen
            if let rawListen, let parsed = Profile.GeneralSettings.parseListenAddress(rawListen) {
                portText = String(parsed.port)
                bindHost = parsed.host
                allowLAN = parsed.isWildcard || cfg.allowLAN
            } else {
                portText = String(isHTTP ? cfg.httpPort : cfg.socksPort)
                let savedHost = isHTTP ? cfg.httpBindHost : cfg.socksBindHost
                bindHost = savedHost.isEmpty ? (cfg.allowLAN ? "0.0.0.0" : "127.0.0.1") : savedHost
                allowLAN = cfg.allowLAN
            }
            restrictedToLAN = cfg.restrictedToLAN
            user = cfg.username
            pass = cfg.password
            savedPortText = portText
            savedBindHost = bindHost
            savedAllowLAN = allowLAN
            savedRestrictedToLAN = restrictedToLAN
            savedUser = user.trimmingCharacters(in: .whitespaces)
            savedPass = pass
        }
        .confirmationDialog("有未保存的改动", isPresented: $confirmingDiscard) {
            Button("保存并返回") {
                if apply() { nav.back() }
            }
            Button("丢弃改动", role: .destructive) { nav.back() }
            Button("取消", role: .cancel) {}
        } message: {
            Text("返回后这些改动会丢失。")
        }
    }

    @discardableResult
    private func apply() -> Bool {
        let cfg = MergedTunnel.shared.localProxyConfig
        guard let port = Int(portText.trimmingCharacters(in: .whitespaces)),
              (1024...65535).contains(port) else {
            error = "端口必须是 1024...65535 的整数"
            return false
        }
        let httpPort = isHTTP ? port : cfg.httpPort
        let socksPort = isHTTP ? cfg.socksPort : port
        guard httpPort != socksPort else {
            error = "HTTP 与 SOCKS5 端口不能相同"
            return false
        }
        let trimmedHost = bindHost.trimmingCharacters(in: .whitespacesAndNewlines)
        let host = trimmedHost.isEmpty ? (allowLAN ? "0.0.0.0" : "127.0.0.1") : trimmedHost
        let trimmedUser = user.trimmingCharacters(in: .whitespaces)
        error = ""
        MergedTunnel.shared.setLocalProxyConfig(.init(
            httpPort: httpPort,
            socksPort: socksPort,
            httpBindHost: isHTTP ? host : cfg.httpBindHost,
            socksBindHost: isHTTP ? cfg.socksBindHost : host,
            allowLAN: allowLAN,
            restrictedToLAN: restrictedToLAN,
            mitmExternal: cfg.mitmExternal,
            username: trimmedUser,
            password: pass
        ))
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
        portText = String(port)
        bindHost = host
        user = trimmedUser
        savedPortText = portText
        savedBindHost = host
        savedAllowLAN = allowLAN
        savedRestrictedToLAN = restrictedToLAN
        savedUser = trimmedUser
        savedPass = pass
        return true
    }
}
