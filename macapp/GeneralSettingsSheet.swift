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

private func generalWebDashboardURL(for g: Profile.GeneralSettings) -> URL? {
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

/// 侧边栏「通用」一级页：采用与代理/解密页一致的分组 `MetricTileCard` 网格 + 分组 Sheet 二级编辑页。
struct GeneralPane: View {
    private enum GeneralSheet: Identifiable {
        case item(GeneralItemKind)
        case localProxy
        case routingLists
        case httpAPI
        case dns
        case encryptedDNS
        case hostsAndDNS
        case fakeIPAndHijack
        case speedTest
        case ipv6
        case connection
        case protocolSettings
        case sniffBypass
        case geoip

        var id: String {
            switch self {
            case .item(let kind): return "item-\(kind)"
            case .localProxy: return "localProxy"
            case .routingLists: return "routingLists"
            case .httpAPI: return "httpAPI"
            case .dns: return "dns"
            case .encryptedDNS: return "encryptedDNS"
            case .hostsAndDNS: return "hostsAndDNS"
            case .fakeIPAndHijack: return "fakeIPAndHijack"
            case .speedTest: return "speedTest"
            case .ipv6: return "ipv6"
            case .connection: return "connection"
            case .protocolSettings: return "protocolSettings"
            case .sniffBypass: return "sniffBypass"
            case .geoip: return "geoip"
            }
        }
    }

    @ObservedObject var store = ProfileStore.shared
    let nav: Navigation
    @ObservedObject private var vpn = MergedVPN.shared
    @State private var geoIPLastUpdated = ""
    @State private var foldedSections: Set<String> = []
    @State private var activeSheet: GeneralSheet?

    private let minimumCardWidth: CGFloat = 210

    private var g: Profile.GeneralSettings { store.profile.general }
    private var readOnly: Bool { store.activeIsSubscription }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 24) {
                if readOnly {
                    HStack(spacing: 8) {
                        Image(systemName: "info.circle")
                            .font(.system(size: 12))
                            .foregroundStyle(.secondary)
                        Text("当前为订阅配置，仅支持查看；如需修改，请切换到本地配置。")
                            .font(.system(size: 11))
                            .foregroundStyle(.secondary)
                    }
                    .padding(.horizontal, 12)
                    .padding(.vertical, 8)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(
                        RoundedRectangle(cornerRadius: AppCornerRadius.card, style: .continuous)
                            .fill(Color.secondary.opacity(0.1))
                    )
                }

                takeoverSection
                networkAndListenSection
                dnsAndHostSection
                speedTestSection
                ipv6AndMultiNetSection
                protocolSection
                geoIPSection
            }
            .padding(.vertical, 16)
            .padding(.horizontal, AppPageLayout.horizontalPadding)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .scrollClipDisabled()
        .onAppear { refreshGeoIPSummary() }
        .onReceive(NotificationCenter.default.publisher(for: .geoIPUpdated)) { _ in
            refreshGeoIPSummary()
        }
        .sheet(item: $activeSheet, onDismiss: { refreshGeoIPSummary() }) { sheet in
            switch sheet {
            case .localProxy:
                GeneralLocalProxySheet(onDismiss: { activeSheet = nil })
                    .frame(width: 480, height: 420)
            case .routingLists:
                GeneralRoutingListsSheet(onDismiss: { activeSheet = nil })
                    .frame(width: 520, height: 440)
            case .httpAPI:
                GeneralHTTPAPIDetailPage(nav: nav, onDismiss: { activeSheet = nil })
                    .frame(width: 500, height: 370)
            case .dns:
                DnsSettingsPage(nav: nav, onDismiss: { activeSheet = nil })
                    .frame(width: 560, height: 540)
            case .encryptedDNS:
                GeneralEncryptedDNSSheet(onDismiss: { activeSheet = nil })
                    .frame(width: 520, height: 440)
            case .hostsAndDNS:
                GeneralHostsAndDNSSheet(onDismiss: { activeSheet = nil })
                    .frame(width: 480, height: 370)
            case .fakeIPAndHijack:
                GeneralFakeIPAndHijackSheet(onDismiss: { activeSheet = nil })
                    .frame(width: 520, height: 440)
            case .speedTest:
                GeneralSpeedTestSheet(onDismiss: { activeSheet = nil })
                    .frame(width: 500, height: 350)
            case .ipv6:
                GeneralIPv6Sheet(onDismiss: { activeSheet = nil })
                    .frame(width: 460, height: 240)
            case .connection:
                GeneralConnectionSheet(onDismiss: { activeSheet = nil })
                    .frame(width: 480, height: 300)
            case .protocolSettings:
                GeneralProtocolSheet(onDismiss: { activeSheet = nil })
                    .frame(width: 480, height: 390)
            case .sniffBypass:
                GeneralSniffBypassSheet(onDismiss: { activeSheet = nil })
                    .frame(width: 520, height: 440)
            case .geoip:
                GeoIPSettingsPage(nav: nav)
                    .sheetChrome(confirmTitle: "完成", onCancel: { activeSheet = nil }, onConfirm: { activeSheet = nil })
                    .frame(width: 520, height: 480)
            case .item(let kind):
                GeneralItemDetailPage(kind: kind, nav: nav, onDismiss: { activeSheet = nil })
                    .frame(width: sheetWidth(for: kind), height: sheetHeight(for: kind))
            }
        }
    }

    // MARK: - 卡片区块

    private func tileSection<Content: View>(
        title: String,
        count: Int?,
        key: String,
        @ViewBuilder content: @escaping () -> Content
    ) -> some View {
        let folded = foldedSections.contains(key)
        return VStack(alignment: .leading, spacing: 12) {
            TileSectionHeader(title: title, count: count) {
                TileFoldButton(folded: folded) {
                    withAnimation(.easeInOut(duration: 0.2)) {
                        if folded { foldedSections.remove(key) } else { foldedSections.insert(key) }
                    }
                }
            }
            TileFlow(minimumCardWidth: minimumCardWidth, folded: folded) {
                content()
            }
        }
    }

    private var takeoverSection: some View {
        tileSection(title: "接管模式", count: TakeoverMode.allCases.count, key: "takeover") {
            ForEach(TakeoverMode.allCases, id: \.self) { mode in
                let selected = vpn.takeoverMode == mode
                let helpText = [mode.explanation, mode.caveat].compactMap { $0 }.joined(separator: "\n")
                MetricTileCard(
                    icon: takeoverIcon(mode),
                    gradient: selected ? MetricTileGradient.green : MetricTileGradient.slate,
                    title: mode.title,
                    topTrailing: {
                        if selected {
                            Image(systemName: "checkmark.circle.fill")
                                .font(.system(size: 15, weight: .semibold))
                                .foregroundStyle(.white)
                        } else {
                            MetricTileUnitText(text: "点击切换")
                        }
                    },
                    bottomLeading: {
                        MetricTileCaptionText(text: takeoverSubtitle(mode))
                    },
                    bottomTrailing: {
                        EmptyView()
                    }
                )
                .opacity(selected ? 1 : 0.72)
                .contentShape(RoundedRectangle(cornerRadius: AppCornerRadius.tile, style: .continuous))
                .onTapGesture {
                    guard !readOnly, !selected else { return }
                    vpn.setTakeoverMode(mode)
                    updateGeneral { $0.takeoverMode = mode.rawValue }
                }
                .help(helpText)
            }
        }
    }

    private var networkAndListenSection: some View {
        tileSection(title: "网络与代理监听", count: 3, key: "network-listen") {
            generalNavCard(
                icon: "network",
                gradient: MetricTileGradient.blue,
                title: "本地代理监听",
                summary: localProxySummary,
                subtitle: "HTTP / SOCKS5 端口、局域网与认证"
            ) {
                activeSheet = .localProxy
            }
            generalNavCard(
                icon: "arrow.uturn.forward",
                gradient: MetricTileGradient.blue,
                title: "路由与跳过代理",
                summary: listCountSummary(g.skipProxy.count + g.tunExcludedRoutes.count + g.tunIncludedRoutes.count),
                subtitle: "跳过代理、TUN 排除与包含路由"
            ) {
                activeSheet = .routingLists
            }
            generalNavCard(
                icon: "terminal",
                gradient: MetricTileGradient.blue,
                title: "HTTP API 控制",
                summary: httpAPISummary,
                subtitle: httpAPISubtitle
            ) {
                activeSheet = .httpAPI
            }
        }
    }

    private var dnsAndHostSection: some View {
        tileSection(title: "DNS 与主机名", count: 4, key: "dns-hosts") {
            generalNavCard(
                icon: "server.rack",
                gradient: MetricTileGradient.teal,
                title: "上游 DNS 服务器",
                summary: dnsSummary,
                subtitle: "DNS 模式、上游与回落策略"
            ) {
                activeSheet = .dns
            }
            generalNavCard(
                icon: "lock.icloud",
                gradient: MetricTileGradient.teal,
                title: "加密 DNS",
                summary: listCountSummary(g.encryptedDNSServers.count),
                subtitle: "DoH / DoT / DoQ 上游与解析策略"
            ) {
                activeSheet = .encryptedDNS
            }
            generalNavCard(
                icon: "doc.text",
                gradient: MetricTileGradient.teal,
                title: "本地主机与解析",
                summary: hostsAndDNSSummary,
                subtitle: "系统回退、SVCB 与 /etc/hosts"
            ) {
                activeSheet = .hostsAndDNS
            }
            generalNavCard(
                icon: "mappin.and.ellipse",
                gradient: MetricTileGradient.teal,
                title: "真实 IP 与 DNS 劫持",
                summary: listCountSummary(g.alwaysRealIP.count + g.hijackDNS.count),
                subtitle: "Fake-IP 跳过与指定 DNS 拦截"
            ) {
                activeSheet = .fakeIPAndHijack
            }
        }
    }

    private var speedTestSection: some View {
        tileSection(title: "测速与连通性", count: 1, key: "speed-test") {
            generalNavCard(
                icon: "speedometer",
                gradient: MetricTileGradient.orange,
                title: "测速与连通性",
                summary: speedTestSummary,
                subtitle: "测速地址、UDP 探测、超时与延迟模式"
            ) {
                activeSheet = .speedTest
            }
        }
    }

    private var ipv6AndMultiNetSection: some View {
        tileSection(title: "IPv6 与连接", count: 2, key: "ipv6-multinet") {
            generalNavCard(
                icon: "6.circle",
                gradient: MetricTileGradient.blue,
                title: "IPv6",
                summary: ipv6Summary,
                subtitle: "IPv6 解析转发与虚拟网卡模式"
            ) {
                activeSheet = .ipv6
            }
            generalNavCard(
                icon: "cable.connector",
                gradient: MetricTileGradient.blue,
                title: "连接与出站网卡",
                summary: connectionSummary,
                subtitle: "并发建连、TCP 保活与默认网卡"
            ) {
                activeSheet = .connection
            }
        }
    }

    private var protocolSection: some View {
        tileSection(title: "UDP、QUIC 与协议", count: 2, key: "udp-quic-proto") {
            generalNavCard(
                icon: "hand.raised",
                gradient: MetricTileGradient.coral,
                title: "UDP / QUIC 与协议",
                summary: protocolSummary,
                subtitle: "UDP 策略、QUIC 屏蔽、ICMP 与 TLS 指纹"
            ) {
                activeSheet = .protocolSettings
            }
            generalNavCard(
                icon: "cpu",
                gradient: MetricTileGradient.coral,
                title: "协议嗅探与透传",
                summary: listCountSummary(g.forceHTTPEngineHosts.count + g.rawTCPHosts.count + g.rawTCPKeywords.count),
                subtitle: "强制 HTTP 引擎与原始 TCP 透传"
            ) {
                activeSheet = .sniffBypass
            }
        }
    }

    private var geoIPSection: some View {
        tileSection(title: "GeoIP", count: 1, key: "geoip") {
            generalNavCard(
                icon: "globe.asia.australia",
                gradient: MetricTileGradient.green,
                title: "GeoIP 数据库",
                summary: geoIPSummary,
                subtitle: (g.geodataMode ?? false) ? "GeoData 模式已开启 · 数据源与更新" : "数据源、GeoData 模式与自动更新"
            ) {
                activeSheet = .geoip
            }
        }
    }

    // MARK: - 卡片模板与辅助

    private func generalNavCard(
        icon: String,
        gradient: LinearGradient,
        title: String,
        summary: String,
        subtitle: String,
        action: @escaping () -> Void
    ) -> some View {
        MetricTileCard(
            icon: icon,
            gradient: gradient,
            title: title,
            topTrailing: {
                MetricTileUnitText(text: summary)
            },
            bottomLeading: {
                MetricTileCaptionText(text: subtitle)
            },
            bottomTrailing: {
                TileDisclosureArrow()
            }
        )
        .contentShape(RoundedRectangle(cornerRadius: AppCornerRadius.tile, style: .continuous))
        .onTapGesture(perform: action)
    }

    private func listCountSummary(_ count: Int) -> String {
        count == 0 ? "未配置" : "\(count) 条"
    }

    private func takeoverIcon(_ mode: TakeoverMode) -> String {
        switch mode {
        case .full: return "shield.checkered"
        case .proxyFirst: return "macwindow.on.rectangle"
        case .standard: return "point.3.connected.trianglepath.dotted"
        }
    }

    private func takeoverSubtitle(_ mode: TakeoverMode) -> String {
        switch mode {
        case .full: return "TUN 全流量接管，默认推荐"
        case .proxyFirst: return "系统代理叠加 TUN 兜底"
        case .standard: return "非默认路由，仅接管必要网段"
        }
    }

    private func sheetWidth(for kind: GeneralItemKind) -> CGFloat {
        switch kind {
        case .skipProxy, .tunExcludedRoutes, .tunIncludedRoutes,
             .encryptedDNSServers, .alwaysRealIP, .hijackDNS,
             .forceHTTPEngineHosts, .alwaysRawTCPHosts, .alwaysRawTCPKeywords:
            return 520
        default:
            return 480
        }
    }

    private func sheetHeight(for kind: GeneralItemKind) -> CGFloat {
        switch kind {
        case .skipProxy, .tunExcludedRoutes, .tunIncludedRoutes,
             .encryptedDNSServers, .alwaysRealIP, .hijackDNS,
             .forceHTTPEngineHosts, .alwaysRawTCPHosts, .alwaysRawTCPKeywords:
            return 400
        case .httpListen, .socks5Listen:
            return 340
        case .globalClientFingerprint:
            return 460
        case .ipv6VIF, .udpNotSupportedBehaviour, .blockQUIC, .logLevel:
            return 320
        case .interfaceName, .httpAPI, .proxyTestURL, .proxyTestUDP,
             .internetTestURL, .testTimeout, .keepAliveInterval:
            return 240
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

    private var localProxySummary: String {
        let cfg = MergedTunnel.shared.localProxyConfig
        let hp = g.httpListen.flatMap { Profile.GeneralSettings.parseListenAddress($0)?.port } ?? cfg.httpPort
        let sp = g.socks5Listen.flatMap { Profile.GeneralSettings.parseListenAddress($0)?.port } ?? cfg.socksPort
        return ":\(hp) / :\(sp)"
    }

    private var httpAPISummary: String {
        let ec = MergedTunnel.parseHTTPAPI(g.httpAPI)
        guard !ec.address.isEmpty else { return "未开启" }
        return ec.address
    }

    private var httpAPISubtitle: String {
        if (g.httpAPIWebDashboard ?? false), let url = generalWebDashboardURL(for: g) {
            return "Web 控制台 · \(url.absoluteString)"
        }
        return "外部脚本、MCP 与 Web 控制台"
    }

    private var hostsAndDNSSummary: String {
        let enabledCount = [
            g.dnsFallbackSystem ?? MergedTunnel.shared.dnsFallbackPhysical,
            g.allowDNSSVCB ?? false,
            g.readEtcHosts ?? false,
            g.useLocalHostItemForProxy ?? false,
            g.excludeSimpleHostnames ?? false
        ].filter { $0 }.count
        return enabledCount == 0 ? "全部关闭" : "已开 \(enabledCount) 项"
    }

    private var speedTestSummary: String {
        let timeoutPart = g.testTimeout.map { "\($0) 秒" } ?? "默认超时"
        return (g.unifiedDelay ?? true) ? "统一延迟 · \(timeoutPart)" : timeoutPart
    }

    private var ipv6Summary: String {
        (g.ipv6 ?? false) ? "已开启 · \(ipv6VIFSummary)" : "已关闭"
    }

    private var connectionSummary: String {
        if let iface = g.interfaceName, !iface.isEmpty { return iface }
        if g.tcpConcurrent == true { return "多 IP 并发" }
        if let ka = g.keepAliveInterval { return "保活 \(ka) 秒" }
        return "自动"
    }

    private var protocolSummary: String {
        blockQUICSummary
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
    var onDismiss: (() -> Void)? = nil
    @ObservedObject private var store = ProfileStore.shared

    private var g: Profile.GeneralSettings { store.profile.general }
    private var readOnly: Bool { store.activeIsSubscription }

    var body: some View {
        switch kind {
        case .httpListen:
            GeneralListenDetailPage(isHTTP: true, nav: nav, onDismiss: onDismiss)
        case .socks5Listen:
            GeneralListenDetailPage(isHTTP: false, nav: nav, onDismiss: onDismiss)
        case .skipProxy:
            GeneralListDetailPage(
                title: "跳过代理",
                key: "skip-proxy",
                footer: "命中的 IP、网段或域名通配符直接走物理网卡，不进入代理隧道。",
                placeholder: "如 192.168.0.0/16 或 *.local",
                items: g.skipProxy,
                readOnly: readOnly,
                onDismiss: onDismiss,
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
                onDismiss: onDismiss,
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
                onDismiss: onDismiss,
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
                onDismiss: onDismiss,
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
                onDismiss: onDismiss,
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
                onDismiss: onDismiss,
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
                onDismiss: onDismiss,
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
                onDismiss: onDismiss,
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
                onDismiss: onDismiss,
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
                onDismiss: onDismiss,
                onSave: { val in
                    updateGeneral { $0.interfaceName = val.isEmpty ? nil : val }
                    return nil
                }
            )
        case .httpAPI:
            GeneralHTTPAPIDetailPage(nav: nav, onDismiss: onDismiss)
        case .proxyTestURL:
            GeneralTextDetailPage(
                title: "代理测速地址",
                key: "proxy-test-url",
                placeholder: "http://www.gstatic.com/generate_204",
                footer: "全局默认代理测速 URL；策略组或节点自身设置的测速 URL 优先级更高。",
                initialValue: g.proxyTestURL ?? "",
                readOnly: readOnly,
                nav: nav,
                onDismiss: onDismiss,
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
                onDismiss: onDismiss,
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
                onDismiss: onDismiss,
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
                onDismiss: onDismiss,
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
                onDismiss: onDismiss,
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
                onDismiss: onDismiss,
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
                onDismiss: onDismiss,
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
                onDismiss: onDismiss,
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
                onDismiss: onDismiss,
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
        case .logLevel:
            GeneralChoiceDetailPage(
                title: "日志级别",
                key: "loglevel",
                footer: "控制核心引擎与网络事件日志的详细程度。",
                selection: g.logLevel ?? "",
                readOnly: readOnly,
                onDismiss: onDismiss,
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
    var onDismiss: (() -> Void)? = nil
    var validate: ((String) -> String?)? = nil
    let onAdd: (String) -> Void
    let onRemove: (String) -> Void

    @State private var showAddAlert = false
    @State private var draft = ""
    @State private var error = ""

    var body: some View {
        let form = Form {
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
        .alert("添加\(title)", isPresented: $showAddAlert) {
            TextField(placeholder, text: $draft)
            Button("取消", role: .cancel) {}
            Button("添加") { commit() }
        } message: {
            Text(footer)
        }

        if let onDismiss {
            form.sheetChrome(confirmTitle: "完成", onCancel: onDismiss, onConfirm: onDismiss)
        } else {
            form.navigationTitle(title)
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
    var onDismiss: (() -> Void)? = nil
    let options: [(value: String, title: String, subtitle: String)]
    let onSelect: (String) -> Void

    var body: some View {
        let form = Form {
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
            } footer: {
                Text(footer)
                    .font(.system(size: 10))
                    .foregroundStyle(.secondary)
            }
        }
        .formStyle(.grouped)

        if let onDismiss {
            form.sheetChrome(confirmTitle: "完成", onCancel: onDismiss, onConfirm: onDismiss)
        } else {
            form.navigationTitle(title)
        }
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
    var onDismiss: (() -> Void)? = nil
    let onSave: (String) -> String?

    @State private var text = ""
    @State private var savedValue = ""
    @State private var error = ""
    @State private var confirmingDiscard = false

    private var hasUnsavedChanges: Bool {
        !readOnly && text.trimmingCharacters(in: .whitespacesAndNewlines) != savedValue.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private func closePage() {
        if let onDismiss {
            onDismiss()
        } else {
            nav.back()
        }
    }

    var body: some View {
        let form = Form {
            Section {
                TextField("", text: $text, prompt: Text(placeholder))
                    .labelsHidden()
                    .font(.system(size: 12, design: .monospaced))
                    .disabled(readOnly)
                    .onSubmit {
                        if commit(text), onDismiss != nil {
                            closePage()
                        }
                    }
                if !error.isEmpty {
                    Text(error)
                        .font(.system(size: 11))
                        .foregroundStyle(.red)
                }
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
        .onAppear {
            text = initialValue
            savedValue = initialValue
        }
        .confirmationDialog("有未保存的改动", isPresented: $confirmingDiscard) {
            Button(onDismiss != nil ? "保存并关闭" : "保存并返回") {
                if commit(text) { closePage() }
            }
            Button("丢弃改动", role: .destructive) { closePage() }
            Button("取消", role: .cancel) {}
        } message: {
            Text(onDismiss != nil ? "关闭后这些改动会丢失。" : "返回后这些改动会丢失。")
        }

        if let onDismiss {
            form.sheetChrome(
                confirmTitle: "保存",
                onCancel: {
                    if hasUnsavedChanges { confirmingDiscard = true } else { onDismiss() }
                },
                cancelTitle: hasUnsavedChanges ? "取消" : "关闭",
                onConfirm: hasUnsavedChanges ? {
                    if commit(text) { onDismiss() }
                } : nil
            )
        } else {
            form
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
    var onDismiss: (() -> Void)? = nil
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

    private func closePage() {
        if let onDismiss {
            onDismiss()
        } else {
            nav.back()
        }
    }

    var body: some View {
        let form = Form {
            Section {
                LabeledContent("监听地址") {
                    TextField("", text: $bindHost, prompt: Text(allowLAN ? "0.0.0.0" : "127.0.0.1"))
                        .labelsHidden()
                        .frame(width: 150)
                        .multilineTextAlignment(.trailing)
                        .font(.system(size: 12, design: .monospaced))
                        .disabled(readOnly)
                        .onSubmit {
                            if apply(), onDismiss != nil { closePage() }
                        }
                }
                LabeledContent(isHTTP ? "HTTP 端口" : "SOCKS5 端口") {
                    TextField("", text: $portText, prompt: Text(isHTTP ? "11096" : "11095"))
                        .labelsHidden()
                        .frame(width: 96)
                        .multilineTextAlignment(.trailing)
                        .font(.system(size: 12, design: .monospaced))
                        .disabled(readOnly)
                        .onSubmit {
                            if apply(), onDismiss != nil { closePage() }
                        }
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
                if allowLAN {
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
            } footer: {
                Text("系统代理指向本机 HTTP 端口。允许局域网连接时用户名与密码为可选项，留空则免认证连接。")
                    .font(.system(size: 10))
                    .foregroundStyle(.secondary)
            }
        }
        .formStyle(.grouped)
        .onAppear {
            let cfg = MergedTunnel.shared.localProxyConfig
            let rawListen = isHTTP ? store.profile.general.httpListen : store.profile.general.socks5Listen
            if let rawListen, let parsed = Profile.GeneralSettings.parseListenAddress(rawListen) {
                portText = String(parsed.port)
                bindHost = parsed.host
                allowLAN = cfg.allowLAN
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
            Button(onDismiss != nil ? "保存并关闭" : "保存并返回") {
                if apply() { closePage() }
            }
            Button("丢弃改动", role: .destructive) { closePage() }
            Button("取消", role: .cancel) {}
        } message: {
            Text(onDismiss != nil ? "关闭后这些改动会丢失。" : "返回后这些改动会丢失。")
        }

        if let onDismiss {
            form.sheetChrome(
                confirmTitle: "保存",
                onCancel: {
                    if hasUnsavedChanges { confirmingDiscard = true } else { onDismiss() }
                },
                cancelTitle: hasUnsavedChanges ? "取消" : "关闭",
                onConfirm: hasUnsavedChanges ? {
                    if apply() { onDismiss() }
                } : nil
            )
        } else {
            form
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

// MARK: - HTTP API 控制分条目二级页

private struct GeneralHTTPAPIDetailPage: View {
    @ObservedObject var nav: Navigation
    var onDismiss: (() -> Void)? = nil
    @ObservedObject private var store = ProfileStore.shared

    @State private var host = ""
    @State private var portText = ""
    @State private var secret = ""
    @State private var savedHost = ""
    @State private var savedPortText = ""
    @State private var savedSecret = ""
    @State private var error = ""
    @State private var confirmingDiscard = false

    private var readOnly: Bool { store.activeIsSubscription }
    private let pageTitle = "HTTP API 控制"

    private var hasUnsavedChanges: Bool {
        !readOnly && (
            host.trimmingCharacters(in: .whitespacesAndNewlines) != savedHost ||
            portText.trimmingCharacters(in: .whitespacesAndNewlines) != savedPortText ||
            secret.trimmingCharacters(in: .whitespacesAndNewlines) != savedSecret
        )
    }

    private var hasAnyValue: Bool {
        !host.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ||
        !portText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ||
        !secret.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ||
        !savedHost.isEmpty || !savedPortText.isEmpty || !savedSecret.isEmpty
    }

    private func closePage() {
        if let onDismiss {
            onDismiss()
        } else {
            nav.back()
        }
    }

    var body: some View {
        let form = Form {
            Section {
                LabeledContent("监听地址") {
                    TextField("", text: $host, prompt: Text("127.0.0.1"))
                        .labelsHidden()
                        .frame(width: 150)
                        .multilineTextAlignment(.trailing)
                        .font(.system(size: 12, design: .monospaced))
                        .disabled(readOnly)
                        .onSubmit {
                            if apply(), onDismiss != nil { closePage() }
                        }
                }
                LabeledContent("端口") {
                    TextField("", text: $portText, prompt: Text("9090"))
                        .labelsHidden()
                        .frame(width: 96)
                        .multilineTextAlignment(.trailing)
                        .font(.system(size: 12, design: .monospaced))
                        .disabled(readOnly)
                        .onSubmit {
                            if apply(), onDismiss != nil { closePage() }
                        }
                }
                LabeledContent("密钥") {
                    TextField("", text: $secret, prompt: Text("可选"))
                        .labelsHidden()
                        .frame(width: 180)
                        .multilineTextAlignment(.trailing)
                        .font(.system(size: 12, design: .monospaced))
                        .disabled(readOnly)
                        .onSubmit {
                            if apply(), onDismiss != nil { closePage() }
                        }
                }
                if !error.isEmpty {
                    Text(error)
                        .font(.system(size: 11))
                        .foregroundStyle(.red)
                }
            } footer: {
                HStack(alignment: .top, spacing: 12) {
                    Text("用于外部脚本、MCP 或仪表盘控制接口。监听地址与端口均留空即关闭，密钥留空则免认证。")
                        .font(.system(size: 10))
                        .foregroundStyle(.secondary)
                    Spacer(minLength: 8)
                    if !readOnly && hasAnyValue {
                        Button("清除（恢复默认）") {
                            host = ""
                            portText = ""
                            secret = ""
                            _ = apply()
                        }
                        .buttonStyle(.borderless)
                        .controlSize(.small)
                        .font(.system(size: 11))
                        .foregroundStyle(.secondary)
                    }
                }
            }

            Section {
                Toggle("Web 控制台", isOn: Binding(
                    get: { store.profile.general.httpAPIWebDashboard ?? false },
                    set: { val in updateGeneral { $0.httpAPIWebDashboard = val } }
                ))
                .disabled(readOnly)
                Toggle("启用 HTTPS", isOn: Binding(
                    get: { store.profile.general.httpAPITLS ?? false },
                    set: { val in
                        updateGeneral { $0.httpAPITLS = val }
                        FlameAgentSkillManager.shared.syncInstalledRuntimeConfigs(force: true)
                    }
                ))
                .disabled(readOnly)
                if (store.profile.general.httpAPIWebDashboard ?? false),
                   let url = generalWebDashboardURL(for: store.profile.general) {
                    LabeledContent("控制台地址") {
                        HStack(spacing: 8) {
                            Text(url.absoluteString)
                                .font(.system(size: 11, design: .monospaced))
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                            Button("在浏览器打开") {
                                NSWorkspace.shared.open(url)
                            }
                            .controlSize(.small)
                        }
                    }
                }
            } header: {
                Text("Web 控制台与安全")
            } footer: {
                Text("开启 Web 控制台后可通过浏览器访问内置控制面板；启用 HTTPS 将复用本机 MITM 根证书签发 TLS。")
                    .font(.system(size: 10))
                    .foregroundStyle(.secondary)
            }
        }
        .formStyle(.grouped)
        .onAppear {
            let parsed = Self.splitHTTPAPI(store.profile.general.httpAPI)
            host = parsed.host
            portText = parsed.port
            secret = parsed.secret
            savedHost = parsed.host
            savedPortText = parsed.port
            savedSecret = parsed.secret
        }
        .confirmationDialog("有未保存的改动", isPresented: $confirmingDiscard) {
            Button(onDismiss != nil ? "保存并关闭" : "保存并返回") {
                if apply() { closePage() }
            }
            Button("丢弃改动", role: .destructive) { closePage() }
            Button("取消", role: .cancel) {}
        } message: {
            Text(onDismiss != nil ? "关闭后这些改动会丢失。" : "返回后这些改动会丢失。")
        }

        if let onDismiss {
            form.sheetChrome(
                confirmTitle: "保存",
                onCancel: {
                    if hasUnsavedChanges { confirmingDiscard = true } else { onDismiss() }
                },
                cancelTitle: hasUnsavedChanges ? "取消" : "关闭",
                onConfirm: hasUnsavedChanges ? {
                    if apply() { onDismiss() }
                } : nil
            )
        } else {
            form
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
                            .help(hasUnsavedChanges ? "保存（⌘S）" : "没有未保存的改动")
                            .disabled(!hasUnsavedChanges)
                            .keyboardShortcut("s", modifiers: .command)
                            .opacity(hasUnsavedChanges ? 1 : 0.45)
                        }
                    }
                }
        }
    }

    private static func splitHTTPAPI(_ raw: String?) -> (host: String, port: String, secret: String) {
        let ec = MergedTunnel.parseHTTPAPI(raw)
        let addr = ec.address
        guard !addr.isEmpty else { return ("", "", ec.secret) }
        if addr.hasPrefix("["), let closeBracket = addr.firstIndex(of: "]") {
            let h = String(addr[addr.index(after: addr.startIndex)..<closeBracket])
            let after = addr.index(after: closeBracket)
            if after < addr.endIndex, addr[after] == ":" {
                let p = String(addr[addr.index(after: after)...])
                return (h, p, ec.secret)
            }
            return (h, "", ec.secret)
        }
        if let colon = addr.lastIndex(of: ":") {
            let h = String(addr[..<colon])
            let p = String(addr[addr.index(after: colon)...])
            return (h, p, ec.secret)
        }
        return (addr, "", ec.secret)
    }

    @discardableResult
    private func apply() -> Bool {
        let trimmedHost = host.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedPort = portText.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedSecret = secret.trimmingCharacters(in: .whitespacesAndNewlines)

        if trimmedHost.isEmpty && trimmedPort.isEmpty {
            error = ""
            updateGeneral { $0.httpAPI = nil }
            host = ""
            portText = ""
            secret = ""
            savedHost = ""
            savedPortText = ""
            savedSecret = ""
            FlameAgentSkillManager.shared.syncInstalledRuntimeConfigs(force: true)
            return true
        }

        if trimmedHost.contains("@") || trimmedHost.rangeOfCharacter(from: .whitespacesAndNewlines) != nil {
            error = "监听地址格式无效"
            return false
        }
        if trimmedSecret.contains("@") {
            error = "密钥不能包含 @ 字符"
            return false
        }
        guard let port = Int(trimmedPort), (1...65535).contains(port) else {
            error = "端口必须是 1...65535 的整数"
            return false
        }

        let finalHost = trimmedHost.isEmpty ? "127.0.0.1" : trimmedHost
        let formattedHost = (finalHost.contains(":") && !finalHost.hasPrefix("["))
            ? "[\(finalHost)]"
            : finalHost
        let combined = trimmedSecret.isEmpty
            ? "\(formattedHost):\(port)"
            : "\(trimmedSecret)@\(formattedHost):\(port)"

        error = ""
        updateGeneral { $0.httpAPI = combined }
        host = finalHost
        portText = String(port)
        secret = trimmedSecret
        savedHost = finalHost
        savedPortText = String(port)
        savedSecret = trimmedSecret
        FlameAgentSkillManager.shared.syncInstalledRuntimeConfigs(force: true)
        return true
    }
}

// MARK: - 通用可复用内嵌列表区块（供多 Tab / 组合 Sheet 使用）

struct GeneralListEditorSection: View {
    var header: String? = nil
    let title: String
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
            if let header {
                Text(header)
            }
        } footer: {
            HStack(alignment: .top, spacing: 12) {
                Text(footer)
                    .font(.system(size: 10))
                    .foregroundStyle(.secondary)
                Spacer(minLength: 8)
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

// MARK: - 合并 Sheet：本地代理监听（HTTP + SOCKS5 + 系统 SOCKS + 局域网/认证）

private struct GeneralLocalProxySheet: View {
    let onDismiss: () -> Void
    @ObservedObject private var store = ProfileStore.shared

    @State private var bindHost = ""
    @State private var httpPortText = ""
    @State private var socksPortText = ""
    @State private var allowLAN = MergedTunnel.shared.localProxyConfig.allowLAN
    @State private var restrictedToLAN = MergedTunnel.shared.localProxyConfig.restrictedToLAN
    @State private var user = MergedTunnel.shared.localProxyConfig.username
    @State private var pass = MergedTunnel.shared.localProxyConfig.password

    @State private var savedBindHost = ""
    @State private var savedHTTPPortText = ""
    @State private var savedSocksPortText = ""
    @State private var savedAllowLAN = false
    @State private var savedRestrictedToLAN = true
    @State private var savedUser = ""
    @State private var savedPass = ""
    @State private var error = ""
    @State private var confirmingDiscard = false

    private var readOnly: Bool { store.activeIsSubscription }
    private var g: Profile.GeneralSettings { store.profile.general }

    private var hasUnsavedChanges: Bool {
        !readOnly && (
            bindHost.trimmingCharacters(in: .whitespacesAndNewlines) != savedBindHost ||
            httpPortText.trimmingCharacters(in: .whitespacesAndNewlines) != savedHTTPPortText ||
            socksPortText.trimmingCharacters(in: .whitespacesAndNewlines) != savedSocksPortText ||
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
                        .onSubmit { if apply() { onDismiss() } }
                }
                LabeledContent("HTTP 端口") {
                    TextField("", text: $httpPortText, prompt: Text("11096"))
                        .labelsHidden()
                        .frame(width: 96)
                        .multilineTextAlignment(.trailing)
                        .font(.system(size: 12, design: .monospaced))
                        .disabled(readOnly)
                        .onSubmit { if apply() { onDismiss() } }
                }
                LabeledContent("SOCKS5 端口") {
                    TextField("", text: $socksPortText, prompt: Text("11095"))
                        .labelsHidden()
                        .frame(width: 96)
                        .multilineTextAlignment(.trailing)
                        .font(.system(size: 12, design: .monospaced))
                        .disabled(readOnly)
                        .onSubmit { if apply() { onDismiss() } }
                }
                #if os(macOS)
                Toggle("系统 SOCKS 代理", isOn: Binding(
                    get: { g.setSystemSocksProxy ?? false },
                    set: { val in updateGeneral { $0.setSystemSocksProxy = val } }
                ))
                .disabled(readOnly)
                #endif
                if !error.isEmpty {
                    Text(error)
                        .font(.system(size: 11))
                        .foregroundStyle(.red)
                }
            } header: {
                Text("本地监听端口")
            } footer: {
                Text("系统代理指向本机 HTTP 端口；开启「系统 SOCKS 代理」后，系统代理模式将同步配置 macOS 系统 SOCKS。")
                    .font(.system(size: 10))
                    .foregroundStyle(.secondary)
            }

            Section {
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
                if allowLAN {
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
                #if os(iOS)
                Toggle("允许热点访问", isOn: Binding(
                    get: { g.allowHotspotAccess ?? false },
                    set: { val in updateGeneral { $0.allowHotspotAccess = val } }
                ))
                .disabled(readOnly)
                #endif
            } header: {
                Text("局域网与认证")
            } footer: {
                Text("允许局域网连接时用户名与密码为可选项，留空则免认证连接。")
                    .font(.system(size: 10))
                    .foregroundStyle(.secondary)
            }
        }
        .formStyle(.grouped)
        .onAppear { loadState() }
        .confirmationDialog("有未保存的改动", isPresented: $confirmingDiscard) {
            Button("保存并关闭") { if apply() { onDismiss() } }
            Button("丢弃改动", role: .destructive) { onDismiss() }
            Button("取消", role: .cancel) {}
        } message: {
            Text("关闭后这些改动会丢失。")
        }
        .sheetChrome(
            confirmTitle: "保存",
            onCancel: {
                if hasUnsavedChanges { confirmingDiscard = true } else { onDismiss() }
            },
            cancelTitle: hasUnsavedChanges ? "取消" : "关闭",
            onConfirm: hasUnsavedChanges ? {
                if apply() { onDismiss() }
            } : nil
        )
    }

    private func loadState() {
        let cfg = MergedTunnel.shared.localProxyConfig
        if let raw = g.httpListen, let parsed = Profile.GeneralSettings.parseListenAddress(raw) {
            httpPortText = String(parsed.port)
            bindHost = parsed.host
        } else {
            httpPortText = String(cfg.httpPort)
            bindHost = cfg.httpBindHost.isEmpty ? (cfg.allowLAN ? "0.0.0.0" : "127.0.0.1") : cfg.httpBindHost
        }
        if let raw = g.socks5Listen, let parsed = Profile.GeneralSettings.parseListenAddress(raw) {
            socksPortText = String(parsed.port)
        } else {
            socksPortText = String(cfg.socksPort)
        }
        allowLAN = cfg.allowLAN
        restrictedToLAN = cfg.restrictedToLAN
        user = cfg.username
        pass = cfg.password

        savedBindHost = bindHost
        savedHTTPPortText = httpPortText
        savedSocksPortText = socksPortText
        savedAllowLAN = allowLAN
        savedRestrictedToLAN = restrictedToLAN
        savedUser = user.trimmingCharacters(in: .whitespaces)
        savedPass = pass
    }

    @discardableResult
    private func apply() -> Bool {
        let cfg = MergedTunnel.shared.localProxyConfig
        guard let httpPort = Int(httpPortText.trimmingCharacters(in: .whitespaces)),
              (1024...65535).contains(httpPort),
              let socksPort = Int(socksPortText.trimmingCharacters(in: .whitespaces)),
              (1024...65535).contains(socksPort) else {
            error = "端口必须是 1024...65535 的整数"
            return false
        }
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
            httpBindHost: host,
            socksBindHost: host,
            allowLAN: allowLAN,
            restrictedToLAN: restrictedToLAN,
            mitmExternal: cfg.mitmExternal,
            username: trimmedUser,
            password: pass
        ))
        updateGeneral { general in
            general.httpListen = "\(host):\(httpPort)"
            general.socks5Listen = "\(host):\(socksPort)"
            general.allowWiFiAccess = allowLAN
            general.localProxyUser = trimmedUser
            general.localProxyPassword = pass
        }
        httpPortText = String(httpPort)
        socksPortText = String(socksPort)
        bindHost = host
        user = trimmedUser
        savedBindHost = host
        savedHTTPPortText = httpPortText
        savedSocksPortText = socksPortText
        savedAllowLAN = allowLAN
        savedRestrictedToLAN = restrictedToLAN
        savedUser = trimmedUser
        savedPass = pass
        return true
    }
}

// MARK: - 合并 Sheet：路由与跳过代理（skip-proxy / tun-excluded-routes / tun-included-routes）

private struct GeneralRoutingListsSheet: View {
    private enum Tab: String, CaseIterable, Identifiable {
        case skipProxy = "跳过代理"
        case tunExcluded = "TUN 排除"
        case tunIncluded = "TUN 包含"
        var id: String { rawValue }
    }

    let onDismiss: () -> Void
    @ObservedObject private var store = ProfileStore.shared
    @State private var tab: Tab = .skipProxy

    private var g: Profile.GeneralSettings { store.profile.general }
    private var readOnly: Bool { store.activeIsSubscription }

    var body: some View {
        VStack(spacing: 0) {
            Picker("", selection: $tab) {
                ForEach(Tab.allCases) { t in
                    Text("\(t.rawValue) (\(count(for: t)))").tag(t)
                }
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .padding(.horizontal, 16)
            .padding(.top, 14)
            .padding(.bottom, 4)

            Form {
                switch tab {
                case .skipProxy:
                    GeneralListEditorSection(
                        title: "跳过代理",
                        footer: "命中的 IP、网段或域名通配符直接走物理网卡，不进入代理隧道。",
                        placeholder: "如 192.168.0.0/16 或 *.local",
                        items: g.skipProxy,
                        readOnly: readOnly,
                        onAdd: { item in updateGeneral { $0.skipProxy.append(item) } },
                        onRemove: { item in updateGeneral { $0.skipProxy.removeAll { $0 == item } } }
                    )
                    .id("skipProxy")
                case .tunExcluded:
                    GeneralListEditorSection(
                        title: "TUN 排除路由",
                        footer: "不进入虚拟网卡路由表接管的 IPv4 CIDR 网段。",
                        placeholder: "如 10.0.0.0/8",
                        items: g.tunExcludedRoutes,
                        readOnly: readOnly,
                        validate: { Profile.GeneralSettings.isValidIPv4CIDR($0) ? nil : "请输入有效的 IPv4 CIDR（如 10.0.0.0/8）" },
                        onAdd: { item in updateGeneral { $0.tunExcludedRoutes.append(item) } },
                        onRemove: { item in updateGeneral { $0.tunExcludedRoutes.removeAll { $0 == item } } }
                    )
                    .id("tunExcluded")
                case .tunIncluded:
                    GeneralListEditorSection(
                        title: "TUN 包含路由",
                        footer: "强制由虚拟网卡接管的细分 CIDR 网段，优先级高于物理网卡直连路由。",
                        placeholder: "如 192.168.1.0/24",
                        items: g.tunIncludedRoutes,
                        readOnly: readOnly,
                        validate: { Profile.GeneralSettings.isValidIPv4CIDR($0) ? nil : "请输入有效的 IPv4 CIDR（如 192.168.1.0/24）" },
                        onAdd: { item in updateGeneral { $0.tunIncludedRoutes.append(item) } },
                        onRemove: { item in updateGeneral { $0.tunIncludedRoutes.removeAll { $0 == item } } }
                    )
                    .id("tunIncluded")
                }
            }
            .formStyle(.grouped)
        }
        .sheetChrome(confirmTitle: "完成", onCancel: onDismiss, onConfirm: onDismiss)
    }

    private func count(for t: Tab) -> Int {
        switch t {
        case .skipProxy: return g.skipProxy.count
        case .tunExcluded: return g.tunExcludedRoutes.count
        case .tunIncluded: return g.tunIncludedRoutes.count
        }
    }
}

// MARK: - 合并 Sheet：加密 DNS（服务器列表 + 跟随出站 + 跳过证书校验）

private struct GeneralEncryptedDNSSheet: View {
    let onDismiss: () -> Void
    @ObservedObject private var store = ProfileStore.shared

    private var g: Profile.GeneralSettings { store.profile.general }
    private var readOnly: Bool { store.activeIsSubscription }

    var body: some View {
        Form {
            GeneralListEditorSection(
                title: "加密 DNS 服务器",
                footer: "支持 DoH（https://）、DoT（tls://）或 DoQ（quic://）上游地址。",
                placeholder: "如 https://dns.alidns.com/dns-query",
                items: g.encryptedDNSServers,
                readOnly: readOnly,
                onAdd: { item in updateGeneral { $0.encryptedDNSServers.append(item) } },
                onRemove: { item in updateGeneral { $0.encryptedDNSServers.removeAll { $0 == item } } }
            )

            Section {
                Toggle("跟随出站模式", isOn: Binding(
                    get: { g.encryptedDNSFollowOutboundMode ?? false },
                    set: { val in updateGeneral { $0.encryptedDNSFollowOutboundMode = val } }
                ))
                .disabled(readOnly)
                Toggle("跳过证书校验", isOn: Binding(
                    get: { g.encryptedDNSSkipCertVerification ?? false },
                    set: { val in updateGeneral { $0.encryptedDNSSkipCertVerification = val } }
                ))
                .disabled(readOnly)
            } header: {
                Text("解析策略")
            } footer: {
                Text("跟随出站模式：DoH/DoT 按当前规则或全局走代理（代理服务器自身域名保持直连）。跳过证书校验：允许连接自签名证书的内网加密 DNS。")
                    .font(.system(size: 10))
                    .foregroundStyle(.secondary)
            }
        }
        .formStyle(.grouped)
        .sheetChrome(confirmTitle: "完成", onCancel: onDismiss, onConfirm: onDismiss)
    }
}

// MARK: - 合并 Sheet：本地主机与解析选项

private struct GeneralHostsAndDNSSheet: View {
    let onDismiss: () -> Void
    @ObservedObject private var store = ProfileStore.shared

    private var g: Profile.GeneralSettings { store.profile.general }
    private var readOnly: Bool { store.activeIsSubscription }

    var body: some View {
        Form {
            Section {
                Toggle("DNS 回退系统", isOn: Binding(
                    get: { g.dnsFallbackSystem ?? MergedTunnel.shared.dnsFallbackPhysical },
                    set: { val in
                        MergedTunnel.shared.setDNSFallbackPhysical(val)
                        updateGeneral { $0.dnsFallbackSystem = val }
                    }
                ))
                .disabled(readOnly)
                Toggle("允许 DNS SVCB/HTTPS 查询", isOn: Binding(
                    get: { g.allowDNSSVCB ?? false },
                    set: { val in updateGeneral { $0.allowDNSSVCB = val } }
                ))
                .disabled(readOnly)
            } header: {
                Text("DNS 解析选项")
            } footer: {
                Text("DNS 回退系统：自定义/加密 DNS 全部失败时自动回退物理 DNS。SVCB/HTTPS 默认屏蔽以防止浏览器通过 ipv4hint 绕过 Fake-IP。")
                    .font(.system(size: 10))
                    .foregroundStyle(.secondary)
            }

            Section {
                Toggle("读取 /etc/hosts", isOn: Binding(
                    get: { g.readEtcHosts ?? false },
                    set: { val in updateGeneral { $0.readEtcHosts = val } }
                ))
                .disabled(readOnly)
                Toggle("代理使用本地 Host 映射", isOn: Binding(
                    get: { g.useLocalHostItemForProxy ?? false },
                    set: { val in updateGeneral { $0.useLocalHostItemForProxy = val } }
                ))
                .disabled(readOnly)
                Toggle("直连局域网短主机名", isOn: Binding(
                    get: { g.excludeSimpleHostnames ?? false },
                    set: { val in updateGeneral { $0.excludeSimpleHostnames = val } }
                ))
                .disabled(readOnly)
            } header: {
                Text("本地主机名与 Hosts")
            } footer: {
                Text("控制 /etc/hosts 映射读取及不含点号的局域网短主机名（如 nas、printer）是否直连。")
                    .font(.system(size: 10))
                    .foregroundStyle(.secondary)
            }
        }
        .formStyle(.grouped)
        .sheetChrome(confirmTitle: "完成", onCancel: onDismiss, onConfirm: onDismiss)
    }
}

// MARK: - 合并 Sheet：真实 IP 与 DNS 劫持

private struct GeneralFakeIPAndHijackSheet: View {
    private enum Tab: String, CaseIterable, Identifiable {
        case alwaysRealIP = "总是返回真实 IP"
        case hijackDNS = "劫持 DNS"
        var id: String { rawValue }
    }

    let onDismiss: () -> Void
    @ObservedObject private var store = ProfileStore.shared
    @State private var tab: Tab = .alwaysRealIP

    private var g: Profile.GeneralSettings { store.profile.general }
    private var readOnly: Bool { store.activeIsSubscription }

    var body: some View {
        VStack(spacing: 0) {
            Picker("", selection: $tab) {
                Text("总是返回真实 IP (\(g.alwaysRealIP.count))").tag(Tab.alwaysRealIP)
                Text("劫持 DNS (\(g.hijackDNS.count))").tag(Tab.hijackDNS)
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .padding(.horizontal, 16)
            .padding(.top, 14)
            .padding(.bottom, 4)

            Form {
                switch tab {
                case .alwaysRealIP:
                    GeneralListEditorSection(
                        title: "总是返回真实 IP",
                        footer: "这些域名在 Fake-IP 模式下跳过虚地址分配，直接返回真实解析 IP。",
                        placeholder: "如 *.apple.com",
                        items: g.alwaysRealIP,
                        readOnly: readOnly,
                        onAdd: { item in updateGeneral { $0.alwaysRealIP.append(item) } },
                        onRemove: { item in updateGeneral { $0.alwaysRealIP.removeAll { $0 == item } } }
                    )
                    .id("alwaysRealIP")
                case .hijackDNS:
                    GeneralListEditorSection(
                        title: "劫持 DNS",
                        footer: "拦截发往指定 DNS 地址（IP 或 IP:端口，支持 *:53）的请求交由内置 DNS 处理。",
                        placeholder: "如 8.8.8.8:53 或 *:53",
                        items: g.hijackDNS,
                        readOnly: readOnly,
                        validate: { Profile.GeneralSettings.isValidHijackDNSEntry($0) ? nil : "格式应为 IP、* 或 IP:端口（如 *:53）" },
                        onAdd: { item in updateGeneral { $0.hijackDNS.append(item) } },
                        onRemove: { item in updateGeneral { $0.hijackDNS.removeAll { $0 == item } } }
                    )
                    .id("hijackDNS")
                }
            }
            .formStyle(.grouped)
        }
        .sheetChrome(confirmTitle: "完成", onCancel: onDismiss, onConfirm: onDismiss)
    }
}

// MARK: - 合并 Sheet：测速与连通性

private struct GeneralSpeedTestSheet: View {
    let onDismiss: () -> Void
    @ObservedObject private var store = ProfileStore.shared

    @State private var proxyTestURL = ""
    @State private var proxyTestUDP = ""
    @State private var internetTestURL = ""
    @State private var timeoutText = ""

    @State private var savedProxyTestURL = ""
    @State private var savedProxyTestUDP = ""
    @State private var savedInternetTestURL = ""
    @State private var savedTimeoutText = ""
    @State private var error = ""
    @State private var confirmingDiscard = false

    private var g: Profile.GeneralSettings { store.profile.general }
    private var readOnly: Bool { store.activeIsSubscription }

    private var hasUnsavedChanges: Bool {
        !readOnly && (
            proxyTestURL.trimmingCharacters(in: .whitespacesAndNewlines) != savedProxyTestURL ||
            proxyTestUDP.trimmingCharacters(in: .whitespacesAndNewlines) != savedProxyTestUDP ||
            internetTestURL.trimmingCharacters(in: .whitespacesAndNewlines) != savedInternetTestURL ||
            timeoutText.trimmingCharacters(in: .whitespacesAndNewlines) != savedTimeoutText
        )
    }

    private var hasAnyValue: Bool {
        !proxyTestURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ||
        !proxyTestUDP.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ||
        !internetTestURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ||
        !timeoutText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ||
        !savedProxyTestURL.isEmpty || !savedProxyTestUDP.isEmpty ||
        !savedInternetTestURL.isEmpty || !savedTimeoutText.isEmpty
    }

    var body: some View {
        Form {
            Section {
                LabeledContent("代理测速地址") {
                    TextField("", text: $proxyTestURL, prompt: Text("http://www.gstatic.com/generate_204"))
                        .labelsHidden()
                        .frame(width: 240)
                        .multilineTextAlignment(.trailing)
                        .font(.system(size: 11, design: .monospaced))
                        .disabled(readOnly)
                        .onSubmit { if apply() { onDismiss() } }
                }
                LabeledContent("UDP 连通性测试") {
                    TextField("", text: $proxyTestUDP, prompt: Text("google.com@1.1.1.1"))
                        .labelsHidden()
                        .frame(width: 200)
                        .multilineTextAlignment(.trailing)
                        .font(.system(size: 11, design: .monospaced))
                        .disabled(readOnly)
                        .onSubmit { if apply() { onDismiss() } }
                }
                LabeledContent("互联网连通性测试") {
                    TextField("", text: $internetTestURL, prompt: Text("http://wifi.vivo.com.cn/generate_204"))
                        .labelsHidden()
                        .frame(width: 240)
                        .multilineTextAlignment(.trailing)
                        .font(.system(size: 11, design: .monospaced))
                        .disabled(readOnly)
                        .onSubmit { if apply() { onDismiss() } }
                }
                LabeledContent("测速超时（秒）") {
                    TextField("", text: $timeoutText, prompt: Text("5"))
                        .labelsHidden()
                        .frame(width: 80)
                        .multilineTextAlignment(.trailing)
                        .font(.system(size: 12, design: .monospaced))
                        .disabled(readOnly)
                        .onSubmit { if apply() { onDismiss() } }
                }
                Toggle("统一延迟测速", isOn: Binding(
                    get: { g.unifiedDelay ?? true },
                    set: { val in updateGeneral { $0.unifiedDelay = val } }
                ))
                .disabled(readOnly)
                if !error.isEmpty {
                    Text(error)
                        .font(.system(size: 11))
                        .foregroundStyle(.red)
                }
            } footer: {
                HStack(alignment: .top, spacing: 12) {
                    Text("全局测速地址、UDP 探测与超时设置（留空使用默认值）。统一延迟测速会扣除握手耗时以更公平对比节点。")
                        .font(.system(size: 10))
                        .foregroundStyle(.secondary)
                    Spacer(minLength: 8)
                    if !readOnly && hasAnyValue {
                        Button("清除（恢复默认）") {
                            proxyTestURL = ""
                            proxyTestUDP = ""
                            internetTestURL = ""
                            timeoutText = ""
                            _ = apply()
                        }
                        .buttonStyle(.borderless)
                        .controlSize(.small)
                        .font(.system(size: 11))
                        .foregroundStyle(.secondary)
                    }
                }
            }
        }
        .formStyle(.grouped)
        .onAppear {
            proxyTestURL = g.proxyTestURL ?? ""
            proxyTestUDP = g.proxyTestUDP ?? ""
            internetTestURL = g.internetTestURL ?? ""
            timeoutText = g.testTimeout.map(String.init) ?? ""
            savedProxyTestURL = proxyTestURL
            savedProxyTestUDP = proxyTestUDP
            savedInternetTestURL = internetTestURL
            savedTimeoutText = timeoutText
        }
        .confirmationDialog("有未保存的改动", isPresented: $confirmingDiscard) {
            Button("保存并关闭") { if apply() { onDismiss() } }
            Button("丢弃改动", role: .destructive) { onDismiss() }
            Button("取消", role: .cancel) {}
        } message: {
            Text("关闭后这些改动会丢失。")
        }
        .sheetChrome(
            confirmTitle: "保存",
            onCancel: {
                if hasUnsavedChanges { confirmingDiscard = true } else { onDismiss() }
            },
            cancelTitle: hasUnsavedChanges ? "取消" : "关闭",
            onConfirm: hasUnsavedChanges ? {
                if apply() { onDismiss() }
            } : nil
        )
    }

    @discardableResult
    private func apply() -> Bool {
        let pURL = proxyTestURL.trimmingCharacters(in: .whitespacesAndNewlines)
        let pUDP = proxyTestUDP.trimmingCharacters(in: .whitespacesAndNewlines)
        let iURL = internetTestURL.trimmingCharacters(in: .whitespacesAndNewlines)
        let tStr = timeoutText.trimmingCharacters(in: .whitespacesAndNewlines)

        if !pURL.isEmpty && !Profile.GeneralSettings.isValidHTTPURL(pURL) {
            error = "代理测速地址需为有效的 http:// 或 https:// 地址"
            return false
        }
        if !pUDP.isEmpty && Profile.GeneralSettings.parseProxyTestUDP(pUDP) == nil {
            error = "UDP 探测格式应为 域名@IPv4（如 google.com@1.1.1.1）"
            return false
        }
        if !iURL.isEmpty && !Profile.GeneralSettings.isValidHTTPURL(iURL) {
            error = "互联网连通性测试地址需为有效的 http:// 或 https:// 地址"
            return false
        }
        var timeoutVal: Int? = nil
        if !tStr.isEmpty {
            guard let n = Int(tStr), (1...120).contains(n) else {
                error = "测速超时请输入 1 到 120 之间的整数秒数"
                return false
            }
            timeoutVal = n
        }

        error = ""
        updateGeneral { general in
            general.proxyTestURL = pURL.isEmpty ? nil : pURL
            general.proxyTestUDP = pUDP.isEmpty ? nil : pUDP
            general.internetTestURL = iURL.isEmpty ? nil : iURL
            general.testTimeout = timeoutVal
        }
        proxyTestURL = pURL
        proxyTestUDP = pUDP
        internetTestURL = iURL
        timeoutText = timeoutVal.map(String.init) ?? ""
        savedProxyTestURL = proxyTestURL
        savedProxyTestUDP = proxyTestUDP
        savedInternetTestURL = internetTestURL
        savedTimeoutText = timeoutText
        return true
    }
}

// MARK: - 合并 Sheet：IPv6

private struct GeneralIPv6Sheet: View {
    let onDismiss: () -> Void
    @ObservedObject private var store = ProfileStore.shared

    private var g: Profile.GeneralSettings { store.profile.general }
    private var readOnly: Bool { store.activeIsSubscription }

    var body: some View {
        Form {
            Section {
                Toggle("启用 IPv6", isOn: Binding(
                    get: { g.ipv6 ?? false },
                    set: { val in updateGeneral { $0.ipv6 = val } }
                ))
                .disabled(readOnly)
                Picker("IPv6 虚拟网卡模式", selection: Binding(
                    get: { (g.ipv6VIF ?? "").lowercased() },
                    set: { val in updateGeneral { $0.ipv6VIF = val.isEmpty ? nil : val } }
                )) {
                    Text("默认").tag("")
                    Text("禁用").tag("disabled")
                    Text("自动（仅公网 IPv6）").tag("auto")
                    Text("始终启用").tag("always")
                }
                .disabled(readOnly)
            } footer: {
                Text("允许解析与转发 IPv6 流量，并控制虚拟网卡（VIF）如何接管系统 IPv6 路由；网络环境无 IPv6 时保持关闭即可。")
                    .font(.system(size: 10))
                    .foregroundStyle(.secondary)
            }
        }
        .formStyle(.grouped)
        .sheetChrome(confirmTitle: "完成", onCancel: onDismiss, onConfirm: onDismiss)
    }
}

// MARK: - 合并 Sheet：连接与出站网卡

private struct GeneralConnectionSheet: View {
    let onDismiss: () -> Void
    @ObservedObject private var store = ProfileStore.shared

    @State private var keepAliveText = ""
    @State private var interfaceName = ""
    @State private var savedKeepAliveText = ""
    @State private var savedInterfaceName = ""
    @State private var error = ""
    @State private var confirmingDiscard = false

    private var g: Profile.GeneralSettings { store.profile.general }
    private var readOnly: Bool { store.activeIsSubscription }

    private var hasUnsavedChanges: Bool {
        !readOnly && (
            keepAliveText.trimmingCharacters(in: .whitespacesAndNewlines) != savedKeepAliveText ||
            interfaceName.trimmingCharacters(in: .whitespacesAndNewlines) != savedInterfaceName
        )
    }

    private var hasAnyValue: Bool {
        !keepAliveText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ||
        !interfaceName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ||
        !savedKeepAliveText.isEmpty || !savedInterfaceName.isEmpty
    }

    var body: some View {
        Form {
            Section {
                Toggle("多 IP 并发连接", isOn: Binding(
                    get: { g.tcpConcurrent ?? false },
                    set: { val in updateGeneral { $0.tcpConcurrent = val } }
                ))
                .disabled(readOnly)
                #if os(iOS)
                Toggle("Wi-Fi 助理", isOn: Binding(
                    get: { g.wifiAssist ?? false },
                    set: { val in updateGeneral { $0.wifiAssist = val } }
                ))
                .disabled(readOnly)
                Toggle("混合网络", isOn: Binding(
                    get: { g.allHybrid ?? false },
                    set: { val in updateGeneral { $0.allHybrid = val } }
                ))
                .disabled(readOnly)
                #endif
                LabeledContent("TCP 保活间隔（秒）") {
                    TextField("", text: $keepAliveText, prompt: Text("30"))
                        .labelsHidden()
                        .frame(width: 96)
                        .multilineTextAlignment(.trailing)
                        .font(.system(size: 12, design: .monospaced))
                        .disabled(readOnly)
                        .onSubmit { if apply() { onDismiss() } }
                }
                LabeledContent("默认出站网卡") {
                    TextField("", text: $interfaceName, prompt: Text("如 en0（留空自动）"))
                        .labelsHidden()
                        .frame(width: 170)
                        .multilineTextAlignment(.trailing)
                        .font(.system(size: 12, design: .monospaced))
                        .disabled(readOnly)
                        .onSubmit { if apply() { onDismiss() } }
                }
                if !error.isEmpty {
                    Text(error)
                        .font(.system(size: 11))
                        .foregroundStyle(.red)
                }
            } footer: {
                HStack(alignment: .top, spacing: 12) {
                    Text("多 IP 并发连接在域名解析出多个 IP 时择优建连；TCP 保活防止长连接被网关静默断开；默认出站网卡优先级低于单节点设置。")
                        .font(.system(size: 10))
                        .foregroundStyle(.secondary)
                    Spacer(minLength: 8)
                    if !readOnly && hasAnyValue {
                        Button("清除（恢复默认）") {
                            keepAliveText = ""
                            interfaceName = ""
                            _ = apply()
                        }
                        .buttonStyle(.borderless)
                        .controlSize(.small)
                        .font(.system(size: 11))
                        .foregroundStyle(.secondary)
                    }
                }
            }
        }
        .formStyle(.grouped)
        .onAppear {
            keepAliveText = g.keepAliveInterval.map(String.init) ?? ""
            interfaceName = g.interfaceName ?? ""
            savedKeepAliveText = keepAliveText
            savedInterfaceName = interfaceName
        }
        .confirmationDialog("有未保存的改动", isPresented: $confirmingDiscard) {
            Button("保存并关闭") { if apply() { onDismiss() } }
            Button("丢弃改动", role: .destructive) { onDismiss() }
            Button("取消", role: .cancel) {}
        } message: {
            Text("关闭后这些改动会丢失。")
        }
        .sheetChrome(
            confirmTitle: "保存",
            onCancel: {
                if hasUnsavedChanges { confirmingDiscard = true } else { onDismiss() }
            },
            cancelTitle: hasUnsavedChanges ? "取消" : "关闭",
            onConfirm: hasUnsavedChanges ? {
                if apply() { onDismiss() }
            } : nil
        )
    }

    @discardableResult
    private func apply() -> Bool {
        let kaStr = keepAliveText.trimmingCharacters(in: .whitespacesAndNewlines)
        let iface = interfaceName.trimmingCharacters(in: .whitespacesAndNewlines)
        var kaVal: Int? = nil
        if !kaStr.isEmpty {
            guard let n = Int(kaStr), (1...3600).contains(n) else {
                error = "TCP 保活间隔请输入 1 到 3600 之间的整数秒数"
                return false
            }
            kaVal = n
        }
        error = ""
        updateGeneral { general in
            general.keepAliveInterval = kaVal
            general.interfaceName = iface.isEmpty ? nil : iface
        }
        keepAliveText = kaVal.map(String.init) ?? ""
        interfaceName = iface
        savedKeepAliveText = keepAliveText
        savedInterfaceName = interfaceName
        return true
    }
}

// MARK: - 合并 Sheet：UDP / QUIC 与协议

private struct GeneralProtocolSheet: View {
    let onDismiss: () -> Void
    @ObservedObject private var store = ProfileStore.shared

    private var g: Profile.GeneralSettings { store.profile.general }
    private var readOnly: Bool { store.activeIsSubscription }

    var body: some View {
        Form {
            Section {
                Picker("UDP 回退行为", selection: Binding(
                    get: { (g.udpPolicyNotSupportedBehaviour ?? "REJECT").uppercased() == "DIRECT" ? "DIRECT" : "REJECT" },
                    set: { val in updateGeneral { $0.udpPolicyNotSupportedBehaviour = val } }
                )) {
                    Text("阻止（避免泄漏）").tag("REJECT")
                    Text("直连").tag("DIRECT")
                }
                .disabled(readOnly)

                Toggle("UDP 优先", isOn: Binding(
                    get: { g.udpPriority ?? false },
                    set: { val in updateGeneral { $0.udpPriority = val } }
                ))
                .disabled(readOnly)

                Picker("QUIC 屏蔽模式", selection: Binding(
                    get: {
                        let raw = (g.blockQUICMode ?? "per-policy").lowercased()
                        return ["per-policy", "all-proxy", "all", "always-allow"].contains(raw) ? raw : "per-policy"
                    },
                    set: { val in updateGeneral { $0.blockQUICMode = val } }
                )) {
                    Text("按代理设置").tag("per-policy")
                    Text("所有代理").tag("all-proxy")
                    Text("全部（含直连）").tag("all")
                    Text("始终放行").tag("always-allow")
                }
                .disabled(readOnly)
            } header: {
                Text("UDP 与 QUIC")
            } footer: {
                Text("控制节点不支持 UDP 时的回退策略、高负载 UDP 优先调度及 UDP 443 QUIC 屏蔽范围。")
                    .font(.system(size: 10))
                    .foregroundStyle(.secondary)
            }

            Section {
                Picker("全局 TLS 指纹", selection: Binding(
                    get: { (g.globalClientFingerprint ?? "").lowercased() },
                    set: { val in updateGeneral { $0.globalClientFingerprint = val.isEmpty ? nil : val } }
                )) {
                    Text("默认（按节点配置）").tag("")
                    Text("Chrome").tag("chrome")
                    Text("Firefox").tag("firefox")
                    Text("Safari").tag("safari")
                    Text("iOS").tag("ios")
                    Text("Android").tag("android")
                    Text("Edge").tag("edge")
                    Text("随机").tag("random")
                    Text("禁用").tag("none")
                }
                .disabled(readOnly)

                Toggle("增强模式 ICMP 转发", isOn: Binding(
                    get: { g.icmpForwarding ?? true },
                    set: { val in updateGeneral { $0.icmpForwarding = val } }
                ))
                .disabled(readOnly)

                Toggle("拒绝连接返回错误页", isOn: Binding(
                    get: { g.showErrorPageForReject ?? false },
                    set: { val in updateGeneral { $0.showErrorPageForReject = val } }
                ))
                .disabled(readOnly)
            } header: {
                Text("协议与指纹")
            } footer: {
                Text("控制全局默认出站 ClientHello 指纹、虚拟网卡 ICMP 转发以及拦截 HTTP 页面时是否展示错误提示页。")
                    .font(.system(size: 10))
                    .foregroundStyle(.secondary)
            }
        }
        .formStyle(.grouped)
        .sheetChrome(confirmTitle: "完成", onCancel: onDismiss, onConfirm: onDismiss)
    }
}

// MARK: - 合并 Sheet：协议嗅探与透传

private struct GeneralSniffBypassSheet: View {
    private enum Tab: String, CaseIterable, Identifiable {
        case forceHTTP = "强制 HTTP 引擎"
        case rawTCPHosts = "原始 TCP 域名"
        case rawTCPKeywords = "原始 TCP 关键词"
        var id: String { rawValue }
    }

    let onDismiss: () -> Void
    @ObservedObject private var store = ProfileStore.shared
    @State private var tab: Tab = .forceHTTP

    private var g: Profile.GeneralSettings { store.profile.general }
    private var readOnly: Bool { store.activeIsSubscription }

    var body: some View {
        VStack(spacing: 0) {
            Picker("", selection: $tab) {
                ForEach(Tab.allCases) { t in
                    Text("\(t.rawValue) (\(count(for: t)))").tag(t)
                }
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .padding(.horizontal, 16)
            .padding(.top, 14)
            .padding(.bottom, 4)

            Form {
                switch tab {
                case .forceHTTP:
                    GeneralListEditorSection(
                        title: "强制 HTTP 引擎域名",
                        footer: "命中域名或端口强制经由 HTTP 引擎处理，以便 MITM 解密、改写与脚本生效。",
                        placeholder: "如 *.example.com:8080",
                        items: g.forceHTTPEngineHosts,
                        readOnly: readOnly,
                        onAdd: { item in updateGeneral { $0.forceHTTPEngineHosts.append(item) } },
                        onRemove: { item in updateGeneral { $0.forceHTTPEngineHosts.removeAll { $0 == item } } }
                    )
                    .id("forceHTTP")
                case .rawTCPHosts:
                    GeneralListEditorSection(
                        title: "强制原始 TCP 域名",
                        footer: "命中主机跳过 HTTP/TLS 协议嗅探，保持原始 TCP 透传。",
                        placeholder: "如 *.internal.corp",
                        items: g.rawTCPHosts,
                        readOnly: readOnly,
                        onAdd: { item in updateGeneral { $0.rawTCPHosts.append(item) } },
                        onRemove: { item in updateGeneral { $0.rawTCPHosts.removeAll { $0 == item } } }
                    )
                    .id("rawTCPHosts")
                case .rawTCPKeywords:
                    GeneralListEditorSection(
                        title: "强制原始 TCP 关键词",
                        footer: "主机名包含任一关键词时跳过 HTTP/TLS 协议嗅探，保持原始 TCP 透传。",
                        placeholder: "如 internal 或 ssh",
                        items: g.rawTCPKeywords,
                        readOnly: readOnly,
                        onAdd: { item in updateGeneral { $0.rawTCPKeywords.append(item) } },
                        onRemove: { item in updateGeneral { $0.rawTCPKeywords.removeAll { $0 == item } } }
                    )
                    .id("rawTCPKeywords")
                }
            }
            .formStyle(.grouped)
        }
        .sheetChrome(confirmTitle: "完成", onCancel: onDismiss, onConfirm: onDismiss)
    }

    private func count(for t: Tab) -> Int {
        switch t {
        case .forceHTTP: return g.forceHTTPEngineHosts.count
        case .rawTCPHosts: return g.rawTCPHosts.count
        case .rawTCPKeywords: return g.rawTCPKeywords.count
        }
    }
}

// MARK: - Agent Skill 管理器（动态运行时同步 + 一键安装 + 引导）

@MainActor
final class FlameAgentSkillManager: ObservableObject {
    struct AgentPreset: Identifiable {
        let id: String
        let name: String
        let relativePath: String
        var displayPath: String { "~/\(relativePath)" }
    }

    static let shared = FlameAgentSkillManager()

    static let presets: [AgentPreset] = [
        AgentPreset(id: "claude", name: "Claude Code", relativePath: ".claude/skills"),
        AgentPreset(id: "codex", name: "Codex", relativePath: ".codex/skills"),
        AgentPreset(id: "dsh", name: "DSH", relativePath: ".dsh/skills"),
        AgentPreset(id: "cursor", name: "Cursor", relativePath: ".cursor/skills"),
        AgentPreset(id: "gemini", name: "Gemini CLI", relativePath: ".gemini/skills"),
        AgentPreset(id: "agents", name: "通用 Agents", relativePath: ".agents/skills"),
        AgentPreset(id: "opencode", name: "OpenCode", relativePath: ".config/opencode/skills"),
    ]

    private let bookmarksKey = "flame.agentSkill.bookmarks.v1"
    private var lastSyncedSignature = ""

    @Published private(set) var installedPaths: [String] = []

    private init() {
        refreshInstalledPaths()
    }

    /// 供沙箱外真实用户主目录路径展示与默认定位（sandbox 下 `NSHomeDirectory()` 会指向容器目录）。
    private static func realUserHomeURL() -> URL {
        if let pw = getpwuid(getuid()), let dir = pw.pointee.pw_dir {
            return URL(fileURLWithPath: String(cString: dir), isDirectory: true)
        }
        return URL(fileURLWithPath: NSHomeDirectory(), isDirectory: true)
    }

    struct RuntimePayload {
        let enabled: Bool
        let apiURL: String
        let appAPIURL: String
        let secret: String
        let tls: Bool

        var signature: String {
            "\(enabled)|\(apiURL)|\(appAPIURL)|\(secret)|\(tls)"
        }

        func jsonData() -> Data {
            let formatter = ISO8601DateFormatter()
            let dict: [String: Any] = [
                "enabled": enabled,
                "api_url": apiURL,
                "app_api_url": appAPIURL,
                "secret": secret,
                "tls": tls,
                "updated_at": formatter.string(from: Date()),
            ]
            return (try? JSONSerialization.data(withJSONObject: dict, options: [.prettyPrinted, .sortedKeys])) ?? Data()
        }
    }

    func currentRuntimePayload() -> RuntimePayload {
        let g = ProfileStore.shared.profile.general
        let ec = MergedTunnel.parseHTTPAPI(g.httpAPI)
        let addr = ec.address.trimmingCharacters(in: .whitespacesAndNewlines)
        let tls = g.httpAPITLS ?? false
        guard !addr.isEmpty else {
            return RuntimePayload(enabled: false, apiURL: "", appAPIURL: "", secret: "", tls: tls)
        }
        let host: String
        let portStr: String
        if addr.hasPrefix("["), let close = addr.firstIndex(of: "]") {
            let h = String(addr[addr.index(after: addr.startIndex)..<close])
            let rest = addr[addr.index(after: close)...]
            host = (h == "::" || h.isEmpty) ? "127.0.0.1" : "[\(h)]"
            portStr = rest.hasPrefix(":") ? String(rest.dropFirst()) : ""
        } else if addr.hasPrefix(":") {
            host = "127.0.0.1"
            portStr = String(addr.dropFirst())
        } else if let colon = addr.lastIndex(of: ":") {
            let h = String(addr[..<colon]).trimmingCharacters(in: .whitespaces)
            host = (h.isEmpty || h == "0.0.0.0") ? "127.0.0.1" : h
            portStr = String(addr[addr.index(after: colon)...])
        } else {
            return RuntimePayload(enabled: false, apiURL: "", appAPIURL: "", secret: "", tls: tls)
        }
        guard let nePort = Int(portStr), (1...65534).contains(nePort) else {
            return RuntimePayload(enabled: false, apiURL: "", appAPIURL: "", secret: "", tls: tls)
        }
        let scheme = tls ? "https" : "http"
        return RuntimePayload(
            enabled: true,
            apiURL: "\(scheme)://\(host):\(nePort)",
            appAPIURL: "http://127.0.0.1:\(nePort + 1)",
            secret: ec.secret,
            tls: tls
        )
    }

    /// 通过原生目录选择器一键安装 Skill 到用户指定的 Agent skills 目录，并保存安全作用域书签以自动同步配置。
    @discardableResult
    func installViaOpenPanel(preset: AgentPreset?) -> String? {
        let panel = NSOpenPanel()
        panel.canChooseFiles = false
        panel.canChooseDirectories = true
        panel.canCreateDirectories = true
        panel.allowsMultipleSelection = false
        panel.showsHiddenFiles = true
        panel.prompt = "安装到此处"
        if let preset {
            panel.message = "选择 \(preset.name) 的 skills 目录（推荐 \(preset.displayPath)），Flame 将写入 flame-control 并自动实时同步接口与密钥。"
            let candidate = Self.realUserHomeURL().appendingPathComponent(preset.relativePath, isDirectory: true)
            let parent = candidate.deletingLastPathComponent()
            panel.directoryURL = FileManager.default.fileExists(atPath: candidate.path)
                ? candidate
                : (FileManager.default.fileExists(atPath: parent.path) ? parent : Self.realUserHomeURL())
        } else {
            panel.message = "选择任意 Agent 的 skills 目录，Flame 将在其中创建 flame-control 并在接口变更时自动同步。"
            panel.directoryURL = Self.realUserHomeURL()
        }

        guard panel.runModal() == .OK, let selectedURL = panel.url else {
            return nil
        }

        let targetDir: URL
        if selectedURL.lastPathComponent == "flame-control" {
            targetDir = selectedURL
        } else {
            targetDir = selectedURL.appendingPathComponent("flame-control", isDirectory: true)
        }

        do {
            try writeSkillBundle(to: targetDir, payload: currentRuntimePayload())
            saveBookmark(for: selectedURL)
            refreshInstalledPaths()
            return "已安装到 \(targetDir.path)（后续改端口/密钥将自动同步）"
        } catch {
            return "安装失败：\(error.localizedDescription)"
        }
    }

    func removeInstalledPath(_ path: String) {
        var stored = loadBookmarks()
        stored.removeValue(forKey: path)
        UserDefaults.standard.set(stored, forKey: bookmarksKey)
        refreshInstalledPaths()
    }

    /// 将当前 HTTP API 监听地址、端口、密钥与 HTTPS 状态自动同步到所有已授权安装的 Skill 目录。
    func syncInstalledRuntimeConfigs(force: Bool = false) {
        let payload = currentRuntimePayload()
        if !force && payload.signature == lastSyncedSignature {
            return
        }
        let stored = loadBookmarks()
        guard !stored.isEmpty else {
            lastSyncedSignature = payload.signature
            return
        }
        let data = payload.jsonData()
        var updatedBookmarks = stored
        var mutated = false
        for (key, bookmarkData) in stored {
            var isStale = false
            guard let baseURL = try? URL(
                resolvingBookmarkData: bookmarkData,
                options: .withSecurityScope,
                relativeTo: nil,
                bookmarkDataIsStale: &isStale
            ) else { continue }
            guard baseURL.startAccessingSecurityScopedResource() else { continue }
            defer { baseURL.stopAccessingSecurityScopedResource() }

            let skillDir = baseURL.lastPathComponent == "flame-control"
                ? baseURL
                : baseURL.appendingPathComponent("flame-control", isDirectory: true)
            guard FileManager.default.fileExists(atPath: skillDir.path) else {
                updatedBookmarks.removeValue(forKey: key)
                mutated = true
                continue
            }
            let runtimeURL = skillDir.appendingPathComponent("runtime.json")
            try? data.write(to: runtimeURL, options: .atomic)
            try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: runtimeURL.path)

            if isStale, let refreshed = try? baseURL.bookmarkData(
                options: .withSecurityScope,
                includingResourceValuesForKeys: nil,
                relativeTo: nil
            ) {
                updatedBookmarks[key] = refreshed
                mutated = true
            }
        }
        if mutated {
            UserDefaults.standard.set(updatedBookmarks, forKey: bookmarksKey)
            refreshInstalledPaths()
        }
        lastSyncedSignature = payload.signature
    }

    /// 生成单行终端自动检测安装命令：自动检测本机已安装的所有主流 Agent 目录并一次性写入 `flame-control`。
    func oneLineInstallCommand() -> String {
        let skillB64 = Data(Self.skillMarkdown.utf8).base64EncodedString()
        let scriptB64 = Data(Self.flameCtlScript.utf8).base64EncodedString()
        let runtimeB64 = currentRuntimePayload().jsonData().base64EncodedString()
        return """
        bash -c '
        set -e
        mkdir -p "$HOME/.config/flame"
        printf "%s" "\(runtimeB64)" | base64 -d > "$HOME/.config/flame/runtime.json"
        chmod 600 "$HOME/.config/flame/runtime.json"
        TARGETS=()
        for pair in "$HOME/.claude:$HOME/.claude/skills" "$HOME/.codex:$HOME/.codex/skills" "$HOME/.dsh:$HOME/.dsh/skills" "$HOME/.cursor:$HOME/.cursor/skills" "$HOME/.gemini:$HOME/.gemini/skills" "$HOME/.agents:$HOME/.agents/skills" "$HOME/.config/opencode:$HOME/.config/opencode/skills"; do
          root="${pair%%:*}"; dest="${pair##*:}"
          if [ -d "$root" ]; then TARGETS+=("$dest"); fi
        done
        if [ ${#TARGETS[@]} -eq 0 ]; then TARGETS+=("$HOME/.agents/skills"); fi
        for dir in "${TARGETS[@]}"; do
          mkdir -p "$dir/flame-control/scripts"
          printf "%s" "\(skillB64)" | base64 -d > "$dir/flame-control/SKILL.md"
          printf "%s" "\(scriptB64)" | base64 -d > "$dir/flame-control/scripts/flame-ctl"
          chmod 755 "$dir/flame-control/scripts/flame-ctl"
          cp "$HOME/.config/flame/runtime.json" "$dir/flame-control/runtime.json"
          chmod 600 "$dir/flame-control/runtime.json"
          echo "Installed: $dir/flame-control"
        done
        '
        """
    }

    private func writeSkillBundle(to skillDir: URL, payload: RuntimePayload) throws {
        let scriptsDir = skillDir.appendingPathComponent("scripts", isDirectory: true)
        try FileManager.default.createDirectory(at: scriptsDir, withIntermediateDirectories: true)

        let skillURL = skillDir.appendingPathComponent("SKILL.md")
        try Self.skillMarkdown.write(to: skillURL, atomically: true, encoding: .utf8)

        let scriptURL = scriptsDir.appendingPathComponent("flame-ctl")
        try Self.flameCtlScript.write(to: scriptURL, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: scriptURL.path)

        let runtimeURL = skillDir.appendingPathComponent("runtime.json")
        try payload.jsonData().write(to: runtimeURL, options: .atomic)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: runtimeURL.path)
    }

    private func loadBookmarks() -> [String: Data] {
        (UserDefaults.standard.dictionary(forKey: bookmarksKey) as? [String: Data]) ?? [:]
    }

    private func saveBookmark(for url: URL) {
        guard let data = try? url.bookmarkData(
            options: .withSecurityScope,
            includingResourceValuesForKeys: nil,
            relativeTo: nil
        ) else { return }
        var stored = loadBookmarks()
        stored[url.path] = data
        UserDefaults.standard.set(stored, forKey: bookmarksKey)
    }

    private func refreshInstalledPaths() {
        installedPaths = loadBookmarks().keys.sorted()
    }

    // MARK: - 内置 Skill 模板（无硬编码密钥/端口）

    static let skillMarkdown = """
    ---
    name: flame-control
    description: Control Flame proxy on macOS — inspect live traffic/MITM captures, switch proxy mode/groups/nodes, test latency, toggle tunnel, manage profiles/subscriptions, edit routing rules, and update general settings via Flame's local HTTP API.
    ---
    # Flame Control

    Use the bundled executable `scripts/flame-ctl` (relative to this skill directory) to inspect and control Flame on macOS.

    ## Dynamic Configuration
    - `scripts/flame-ctl` automatically reads `runtime.json` next to this `SKILL.md` (auto-synced live by Flame whenever host, port, secret, or HTTPS changes), with fallback to `~/.config/flame/runtime.json` and optional overrides `FLAME_API_URL`, `FLAME_APP_API_URL`, `FLAME_API_SECRET`.
    - Never hardcode ports or secrets; always invoke `scripts/flame-ctl`.

    ## Common Commands
    ```bash
    # Status & tunnel
    scripts/flame-ctl status
    scripts/flame-ctl tunnel start|stop|restart|status
    scripts/flame-ctl mode [rule|global|direct]

    # Proxies & latency
    scripts/flame-ctl proxies [name]
    scripts/flame-ctl select <group> <node>
    scripts/flame-ctl delay <node_or_group> [--url URL] [--timeout MS] [--udp]

    # Profiles & subscriptions
    scripts/flame-ctl profiles
    scripts/flame-ctl profile-switch <name_or_id>
    scripts/flame-ctl profile-update [--providers]

    # Routing rules
    scripts/flame-ctl rules [--search KEYWORD] [--limit 100]
    scripts/flame-ctl app-rules
    scripts/flame-ctl rule-add '<RULE>' [--position top|bottom]
    scripts/flame-ctl rule-delete <index>
    scripts/flame-ctl rule-toggle <index> <on|off>

    # General settings
    scripts/flame-ctl general
    scripts/flame-ctl general-set '{"ipv6": true}'

    # Live traffic, connections & MITM capture
    scripts/flame-ctl connections
    scripts/flame-ctl connection-close <id|--all>
    scripts/flame-ctl transactions [--limit 50] [--host HOST] [--status 4xx|5xx|200]
    scripts/flame-ctl transaction <id>
    scripts/flame-ctl capture <start|stop> [--session NAME]

    # Raw escape hatch (ne = 9090, app = 9091)
    scripts/flame-ctl raw ne GET /configs
    scripts/flame-ctl raw app GET /app/tunnel
    ```
    """

    static let flameCtlScript = """
    #!/usr/bin/env python3
    import json
    import os
    import ssl
    import sys
    import urllib.error
    import urllib.parse
    import urllib.request

    def load_config():
        skill_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        candidates = [
            os.path.join(skill_dir, "runtime.json"),
            os.path.expanduser("~/.config/flame/runtime.json"),
        ]
        cfg = {}
        for path in candidates:
            if os.path.isfile(path):
                try:
                    with open(path, "r", encoding="utf-8") as f:
                        cfg = json.load(f)
                    break
                except Exception:
                    pass
        api_url = os.environ.get("FLAME_API_URL") or cfg.get("api_url") or ""
        app_url = os.environ.get("FLAME_APP_API_URL") or cfg.get("app_api_url") or ""
        secret = os.environ.get("FLAME_API_SECRET")
        if secret is None:
            secret = cfg.get("secret") or ""
        tls = bool(cfg.get("tls")) or api_url.startswith("https://")
        return api_url.rstrip("/"), app_url.rstrip("/"), secret, tls

    def request_json(base_url, secret, tls, method, path, query=None, body=None):
        if not base_url:
            raise RuntimeError("Flame HTTP API 未配置或未开启，请在 Flame「通用 → HTTP API 控制」中开启并保存。")
        url = base_url + path
        if query:
            qs = urllib.parse.urlencode({k: v for k, v in query.items() if v is not None and v != ""})
            if qs:
                url += "?" + qs
        headers = {"Accept": "application/json"}
        if secret:
            headers["Authorization"] = f"Bearer {secret}"
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        ctx = ssl._create_unverified_context() if (tls and url.startswith("https://")) else None
        try:
            with urllib.request.urlopen(req, timeout=15, context=ctx) as resp:
                raw = resp.read().decode("utf-8", errors="replace").strip()
                if not raw:
                    return {"ok": True, "status": resp.status}
                try:
                    return json.loads(raw)
                except Exception:
                    return {"status": resp.status, "text": raw}
        except urllib.error.HTTPError as e:
            err_body = e.read().decode("utf-8", errors="replace").strip()
            raise RuntimeError(f"HTTP {e.code}: {err_body or e.reason}")
        except urllib.error.URLError as e:
            raise RuntimeError(f"无法连接 {base_url}: {e.reason}")

    def parse_flags(args):
        pos, flags = [], {}
        i = 0
        while i < len(args):
            a = args[i]
            if a.startswith("--"):
                key = a[2:]
                if i + 1 < len(args) and not args[i + 1].startswith("--"):
                    flags[key] = args[i + 1]
                    i += 2
                else:
                    flags[key] = True
                    i += 1
            else:
                pos.append(a)
                i += 1
        return pos, flags

    def main():
        if len(sys.argv) < 2 or sys.argv[1] in ("-h", "--help"):
            print("Usage: flame-ctl <status|tunnel|mode|proxies|select|delay|profiles|profile-switch|profile-update|rules|app-rules|rule-add|rule-delete|rule-toggle|general|general-set|connections|connection-close|transactions|transaction|capture|raw> [args...]")
            sys.exit(0)

        api_url, app_url, secret, tls = load_config()
        cmd = sys.argv[1]
        pos, flags = parse_flags(sys.argv[2:])
        ne = lambda m, p, q=None, b=None: request_json(api_url, secret, tls, m, p, q, b)
        app = lambda m, p, q=None, b=None: request_json(app_url, secret, False, m, p, q, b)

        if cmd == "status":
            out = {}
            try:
                out["tunnel"] = app("GET", "/app/tunnel")
            except Exception as e:
                out["tunnel_error"] = str(e)
            try:
                out["configs"] = ne("GET", "/configs")
            except Exception as e:
                out["configs_error"] = str(e)
            try:
                out["mitm"] = ne("GET", "/mitm/status")
            except Exception as e:
                out["mitm_error"] = str(e)
            print(json.dumps(out, ensure_ascii=False, indent=2))
        elif cmd == "tunnel":
            act = (pos[0] if pos else "status").lower()
            res = app("GET", "/app/tunnel") if act == "status" else app("POST", "/app/tunnel", b={"action": act})
            print(json.dumps(res, ensure_ascii=False, indent=2))
        elif cmd == "mode":
            if pos:
                ne("PATCH", "/configs", b={"mode": pos[0]})
            print(json.dumps(ne("GET", "/configs"), ensure_ascii=False, indent=2))
        elif cmd == "proxies":
            path = "/proxies/" + urllib.parse.quote(pos[0], safe="") if pos else "/proxies"
            print(json.dumps(ne("GET", path), ensure_ascii=False, indent=2))
        elif cmd == "select":
            if len(pos) < 2:
                raise RuntimeError("Usage: flame-ctl select <group> <node>")
            path = "/proxies/" + urllib.parse.quote(pos[0], safe="")
            print(json.dumps(ne("PUT", path, b={"name": pos[1]}), ensure_ascii=False, indent=2))
        elif cmd == "delay":
            if not pos:
                raise RuntimeError("Usage: flame-ctl delay <node_or_group> [--url URL] [--timeout MS] [--udp]")
            path = "/proxies/" + urllib.parse.quote(pos[0], safe="") + "/delay"
            q = {"url": flags.get("url"), "timeout": flags.get("timeout"), "udp": "true" if flags.get("udp") else None}
            print(json.dumps(ne("GET", path, q=q), ensure_ascii=False, indent=2))
        elif cmd == "profiles":
            print(json.dumps(app("GET", "/app/profiles"), ensure_ascii=False, indent=2))
        elif cmd == "profile-switch":
            if not pos:
                raise RuntimeError("Usage: flame-ctl profile-switch <name_or_id>")
            print(json.dumps(app("POST", "/app/profiles/switch", b={"name": pos[0], "id": pos[0]}), ensure_ascii=False, indent=2))
        elif cmd == "profile-update":
            body = {"refresh_providers": bool(flags.get("providers"))}
            if pos:
                body["id"] = pos[0]
            print(json.dumps(app("POST", "/app/profiles/update-subscription", b=body), ensure_ascii=False, indent=2))
        elif cmd == "rules":
            res = ne("GET", "/rules")
            rules = res.get("rules") or []
            kw = str(flags.get("search") or "").lower()
            if kw:
                rules = [r for r in rules if kw in json.dumps(r, ensure_ascii=False).lower()]
            limit = int(flags.get("limit") or 100)
            print(json.dumps({"total": len(res.get("rules") or []), "returned": min(len(rules), limit), "rules": rules[:limit]}, ensure_ascii=False, indent=2))
        elif cmd == "app-rules":
            print(json.dumps(app("GET", "/app/rules"), ensure_ascii=False, indent=2))
        elif cmd == "rule-add":
            if not pos:
                raise RuntimeError("Usage: flame-ctl rule-add '<RULE>' [--position top|bottom]")
            body = {"action": "add", "rule": pos[0]}
            if flags.get("position"):
                body["position"] = flags["position"]
            print(json.dumps(app("POST", "/app/rules", b=body), ensure_ascii=False, indent=2))
        elif cmd == "rule-delete":
            if not pos:
                raise RuntimeError("Usage: flame-ctl rule-delete <index>")
            print(json.dumps(app("POST", "/app/rules", b={"action": "delete", "index": int(pos[0])}), ensure_ascii=False, indent=2))
        elif cmd == "rule-toggle":
            if len(pos) < 2:
                raise RuntimeError("Usage: flame-ctl rule-toggle <index> <on|off>")
            enabled = pos[1].lower() in ("on", "true", "1")
            print(json.dumps(app("POST", "/app/rules", b={"action": "toggle", "index": int(pos[0]), "enabled": enabled}), ensure_ascii=False, indent=2))
        elif cmd == "general":
            print(json.dumps(app("GET", "/app/general"), ensure_ascii=False, indent=2))
        elif cmd == "general-set":
            if not pos:
                raise RuntimeError("Usage: flame-ctl general-set '<json>'")
            print(json.dumps(app("POST", "/app/general", b={"settings": json.loads(pos[0])}), ensure_ascii=False, indent=2))
        elif cmd == "connections":
            print(json.dumps(ne("GET", "/connections"), ensure_ascii=False, indent=2))
        elif cmd == "connection-close":
            if flags.get("all"):
                print(json.dumps(ne("DELETE", "/connections"), ensure_ascii=False, indent=2))
            elif pos:
                print(json.dumps(ne("DELETE", "/connections/" + urllib.parse.quote(pos[0], safe="")), ensure_ascii=False, indent=2))
            else:
                raise RuntimeError("Usage: flame-ctl connection-close <id|--all>")
        elif cmd == "transactions":
            q = {"limit": flags.get("limit") or "50", "host": flags.get("host"), "status": flags.get("status")}
            print(json.dumps(ne("GET", "/mitm/transactions", q=q), ensure_ascii=False, indent=2))
        elif cmd == "transaction":
            if not pos:
                raise RuntimeError("Usage: flame-ctl transaction <id>")
            print(json.dumps(ne("GET", "/mitm/transactions/" + urllib.parse.quote(pos[0], safe="")), ensure_ascii=False, indent=2))
        elif cmd == "capture":
            if not pos or pos[0] not in ("start", "stop"):
                raise RuntimeError("Usage: flame-ctl capture <start|stop> [--session NAME]")
            if pos[0] == "start":
                body = {"session": flags["session"]} if flags.get("session") else {}
                print(json.dumps(ne("POST", "/mitm/capture/start", b=body), ensure_ascii=False, indent=2))
            else:
                print(json.dumps(ne("POST", "/mitm/capture/stop", b={}), ensure_ascii=False, indent=2))
        elif cmd == "raw":
            if len(pos) < 3:
                raise RuntimeError("Usage: flame-ctl raw <ne|app> <METHOD> <path> [json_body]")
            target, method, path = pos[0].lower(), pos[1].upper(), pos[2]
            body = json.loads(pos[3]) if len(pos) > 3 else None
            res = ne(method, path, b=body) if target == "ne" else app(method, path, b=body)
            print(json.dumps(res, ensure_ascii=False, indent=2))
        else:
            raise RuntimeError(f"Unknown command: {cmd}")

    if __name__ == "__main__":
        try:
            main()
        except Exception as exc:
            print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False, indent=2), file=sys.stderr)
            sys.exit(1)
    """
}

// MARK: - AI Agent 集成（Skill / MCP）Sheet

struct AgentSkillSettingsSheet: View {
    let onDismiss: () -> Void
    @ObservedObject private var skillManager = FlameAgentSkillManager.shared
    @ObservedObject private var store = ProfileStore.shared
    @State private var copiedInstallCmd = false
    @State private var skillFeedback = ""

    private var runtime: FlameAgentSkillManager.RuntimePayload {
        skillManager.currentRuntimePayload()
    }

    var body: some View {
        Form {
            Section {
                if runtime.enabled {
                    LabeledContent("NE 控制接口") {
                        Text(runtime.apiURL)
                            .font(.system(size: 11, design: .monospaced))
                            .foregroundStyle(.secondary)
                    }
                    LabeledContent("App 控制接口") {
                        Text(runtime.appAPIURL)
                            .font(.system(size: 11, design: .monospaced))
                            .foregroundStyle(.secondary)
                    }
                    LabeledContent("鉴权与传输") {
                        Text("\(runtime.secret.isEmpty ? "免密钥" : "已配置密钥") · \(runtime.tls ? "HTTPS" : "HTTP")")
                            .font(.system(size: 11))
                            .foregroundStyle(.secondary)
                    }
                } else {
                    HStack(spacing: 8) {
                        Image(systemName: "exclamationmark.triangle.fill")
                            .foregroundStyle(.orange)
                        Text("当前配置尚未开启 HTTP API 控制，请先前往「通用 → HTTP API 控制」设置监听地址与端口。")
                            .font(.system(size: 11))
                            .foregroundStyle(.secondary)
                    }
                }
            } header: {
                Text("当前 API 状态")
            }

            Section {
                LabeledContent("一键安装 Skill") {
                    HStack(spacing: 8) {
                        Menu("安装到 Agent 目录…") {
                            ForEach(FlameAgentSkillManager.presets) { preset in
                                Button("安装到 \(preset.name)（\(preset.displayPath)）") {
                                    if let msg = skillManager.installViaOpenPanel(preset: preset) {
                                        skillFeedback = msg
                                    }
                                }
                            }
                            Divider()
                            Button("选择自定义目录…") {
                                if let msg = skillManager.installViaOpenPanel(preset: nil) {
                                    skillFeedback = msg
                                }
                            }
                        }
                        .controlSize(.small)

                        Button(copiedInstallCmd ? "已复制命令" : "复制终端命令") {
                            NSPasteboard.general.clearContents()
                            NSPasteboard.general.setString(skillManager.oneLineInstallCommand(), forType: .string)
                            copiedInstallCmd = true
                            skillFeedback = "已复制自动检测安装命令，可在终端粘贴运行"
                            DispatchQueue.main.asyncAfter(deadline: .now() + 2) {
                                copiedInstallCmd = false
                            }
                        }
                        .controlSize(.small)
                    }
                }

                if !skillFeedback.isEmpty {
                    Text(skillFeedback)
                        .font(.system(size: 10))
                        .foregroundStyle(.secondary)
                }

                if skillManager.installedPaths.isEmpty {
                    Text("尚未授权自动同步目录")
                        .font(.system(size: 11))
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(skillManager.installedPaths, id: \.self) { path in
                        HStack(spacing: 8) {
                            Text(path)
                                .font(.system(size: 11, design: .monospaced))
                                .lineLimit(1)
                                .truncationMode(.middle)
                            Spacer()
                            Button {
                                skillManager.removeInstalledPath(path)
                            } label: {
                                Image(systemName: "minus.circle.fill")
                                    .foregroundStyle(.red)
                                    .font(.system(size: 13))
                            }
                            .buttonStyle(.borderless)
                            .help("取消自动同步")
                        }
                    }
                }
            } header: {
                Text("Agent Skill（命令行 Agent 推荐）")
            } footer: {
                Text("适用于 Claude Code、Codex、DSH、Cursor、Gemini CLI 等可运行终端命令的 Agent。通过应用内授权的目录会在切换配置或修改端口/密钥/HTTPS 时自动同步 runtime.json（0600），无需重装。")
                    .font(.system(size: 10))
                    .foregroundStyle(.secondary)
            }

            Section {
                LabeledContent("MCP 二进制") {
                    Text("~/.local/bin/flame-mcp")
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundStyle(.secondary)
                }
                Text("仅不支持本地 Shell 的客户端需要挂载 MCP；支持 Skill 的 Agent 安装上方 `flame-control` Skill 即可直接调用。")
                    .font(.system(size: 11))
                    .foregroundStyle(.secondary)
            } header: {
                Text("MCP 服务")
            }

            Section {
                Text("直接对 Agent 说：「查看 Flame 最近失败的请求」「测速香港组并切到最快节点」「给微信加一条直连规则」")
                    .font(.system(size: 11))
                    .foregroundStyle(.secondary)
                ForEach(FlameAgentSkillManager.presets) { preset in
                    LabeledContent(preset.name) {
                        Text(preset.displayPath)
                            .font(.system(size: 11, design: .monospaced))
                            .foregroundStyle(.secondary)
                    }
                }
            } header: {
                Text("使用示例与支持目录")
            }
        }
        .formStyle(.grouped)
        .sheetChrome(confirmTitle: "完成", onCancel: onDismiss, onConfirm: onDismiss)
        .id(store.activeID)
    }
}
