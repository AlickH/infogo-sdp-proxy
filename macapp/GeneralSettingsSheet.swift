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

/// 侧边栏「通用」一级页：采用与代理/解密页一致的分组 `MetricTileCard` 网格 + Sheet 二级编辑页。
/// 纯布尔项在卡片右上角直接提供开关，其余项（列表、单选、端口/URL/数值等）点击弹出 Sheet 编辑。
struct GeneralPane: View {
    private enum GeneralSheet: Identifiable {
        case item(GeneralItemKind)
        case dns
        case geoip

        var id: String {
            switch self {
            case .item(let kind): return "item-\(kind)"
            case .dns: return "dns"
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
            case .dns:
                DnsSettingsPage(nav: nav, onDismiss: { activeSheet = nil })
                    .frame(width: 560, height: 540)
            case .geoip:
                GeoIPSettingsPage(nav: nav)
                    .sheetChrome(onCancel: { activeSheet = nil }, cancelTitle: "关闭")
                    .frame(width: 520, height: 400)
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
        let hasWebDashboard = (g.httpAPIWebDashboard ?? false) && webDashboardURL != nil
        #if os(macOS)
        let cardCount = 9 + (hasWebDashboard ? 1 : 0)
        #else
        let cardCount = 10 + (hasWebDashboard ? 1 : 0)
        #endif
        return tileSection(title: "网络与代理监听", count: cardCount, key: "network-listen") {
            generalNavCard(
                icon: "network",
                gradient: MetricTileGradient.blue,
                title: "HTTP 代理监听",
                summary: httpListenSummary,
                subtitle: "本地 HTTP 监听与认证"
            ) {
                activeSheet = .item(.httpListen)
            }
            generalNavCard(
                icon: "point.topleft.down.to.point.bottomright.curvepath",
                gradient: MetricTileGradient.blue,
                title: "SOCKS5 代理监听",
                summary: socks5ListenSummary,
                subtitle: "本地 SOCKS5 监听与认证"
            ) {
                activeSheet = .item(.socks5Listen)
            }
            #if os(macOS)
            generalToggleCard(
                icon: "desktopcomputer",
                gradient: MetricTileGradient.blue,
                title: "系统 SOCKS 代理",
                subtitle: "系统代理模式同步配置 SOCKS",
                helpText: "系统代理模式下同步配置 macOS 系统 SOCKS 代理，需启用后台增强助手。",
                isOn: Binding(
                    get: { g.setSystemSocksProxy ?? false },
                    set: { val in updateGeneral { $0.setSystemSocksProxy = val } }
                )
            )
            #endif
            #if os(iOS)
            generalToggleCard(
                icon: "wifi.router",
                gradient: MetricTileGradient.blue,
                title: "允许 Wi-Fi 访问",
                subtitle: "局域网设备接入本机代理端口",
                helpText: "允许同 Wi-Fi 下的局域网设备接入本机代理端口。",
                isOn: Binding(
                    get: { g.allowWiFiAccess ?? false },
                    set: { val in updateGeneral { $0.allowWiFiAccess = val } }
                )
            )
            generalToggleCard(
                icon: "personalhotspot",
                gradient: MetricTileGradient.blue,
                title: "允许热点访问",
                subtitle: "热点设备接入本机代理端口",
                helpText: "允许连接本机个人热点的设备接入本机代理端口。",
                isOn: Binding(
                    get: { g.allowHotspotAccess ?? false },
                    set: { val in updateGeneral { $0.allowHotspotAccess = val } }
                )
            )
            #endif
            generalNavCard(
                icon: "arrow.uturn.forward",
                gradient: MetricTileGradient.blue,
                title: "跳过代理",
                summary: listCountSummary(g.skipProxy.count),
                subtitle: "直连物理网卡的网段与域名"
            ) {
                activeSheet = .item(.skipProxy)
            }
            generalNavCard(
                icon: "minus.circle",
                gradient: MetricTileGradient.blue,
                title: "TUN 排除路由",
                summary: listCountSummary(g.tunExcludedRoutes.count),
                subtitle: "不进虚拟网卡的 IPv4 CIDR"
            ) {
                activeSheet = .item(.tunExcludedRoutes)
            }
            generalNavCard(
                icon: "plus.circle",
                gradient: MetricTileGradient.blue,
                title: "TUN 包含路由",
                summary: listCountSummary(g.tunIncludedRoutes.count),
                subtitle: "强制虚拟网卡接管的 CIDR"
            ) {
                activeSheet = .item(.tunIncludedRoutes)
            }
            generalNavCard(
                icon: "terminal",
                gradient: MetricTileGradient.blue,
                title: "HTTP API 控制",
                summary: (g.httpAPI?.isEmpty == false) ? g.httpAPI! : "未开启",
                subtitle: "外部脚本与控制面监听地址"
            ) {
                activeSheet = .item(.httpAPI)
            }
            generalToggleCard(
                icon: "safari",
                gradient: MetricTileGradient.blue,
                title: "HTTP API Web 控制台",
                subtitle: "通过浏览器访问内置控制面板",
                helpText: "通过浏览器访问内置控制面板，需先启用 HTTP API 控制。",
                isOn: Binding(
                    get: { g.httpAPIWebDashboard ?? false },
                    set: { val in updateGeneral { $0.httpAPIWebDashboard = val } }
                )
            )
            generalToggleCard(
                icon: "lock.rectangle",
                gradient: MetricTileGradient.blue,
                title: "HTTP API 启用 HTTPS",
                subtitle: "复用 MITM 根证书签发 TLS",
                helpText: "复用本机 MITM 根证书为控制面签发 TLS 证书，访问时需使用 https://。",
                isOn: Binding(
                    get: { g.httpAPITLS ?? false },
                    set: { val in updateGeneral { $0.httpAPITLS = val } }
                )
            )
            if (g.httpAPIWebDashboard ?? false), let url = webDashboardURL {
                generalNavCard(
                    icon: "arrow.up.right.square",
                    gradient: MetricTileGradient.blue,
                    title: "打开 Web 控制台",
                    summary: "浏览器",
                    subtitle: url.absoluteString
                ) {
                    NSWorkspace.shared.open(url)
                }
            }
        }
    }

    private var dnsAndHostSection: some View {
        tileSection(title: "DNS 与主机名", count: 11, key: "dns-hosts") {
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
                title: "加密 DNS 服务器",
                summary: listCountSummary(g.encryptedDNSServers.count),
                subtitle: "DoH / DoT / DoQ 加密上游"
            ) {
                activeSheet = .item(.encryptedDNSServers)
            }
            generalToggleCard(
                icon: "arrow.counterclockwise.circle",
                gradient: MetricTileGradient.teal,
                title: "DNS 回退系统",
                subtitle: "自定义 DNS 失败时回退系统",
                helpText: "自定义/加密 DNS 全部解析失败时，自动回退到系统物理 DNS。",
                isOn: Binding(
                    get: { g.dnsFallbackSystem ?? MergedTunnel.shared.dnsFallbackPhysical },
                    set: { val in
                        MergedTunnel.shared.setDNSFallbackPhysical(val)
                        updateGeneral { $0.dnsFallbackSystem = val }
                    }
                )
            )
            generalNavCard(
                icon: "mappin.and.ellipse",
                gradient: MetricTileGradient.teal,
                title: "总是返回真实 IP",
                summary: listCountSummary(g.alwaysRealIP.count),
                subtitle: "Fake-IP 下跳过虚地址的域名"
            ) {
                activeSheet = .item(.alwaysRealIP)
            }
            generalNavCard(
                icon: "arrow.triangle.branch",
                gradient: MetricTileGradient.teal,
                title: "劫持 DNS",
                summary: listCountSummary(g.hijackDNS.count),
                subtitle: "拦截指定 DNS 请求至内置解析"
            ) {
                activeSheet = .item(.hijackDNS)
            }
            generalToggleCard(
                icon: "house",
                gradient: MetricTileGradient.teal,
                title: "直连局域网短主机名",
                subtitle: "无点号主机名不经过代理",
                helpText: "不含点号的主机名（如 nas、printer）不经过代理。",
                isOn: Binding(
                    get: { g.excludeSimpleHostnames ?? false },
                    set: { val in updateGeneral { $0.excludeSimpleHostnames = val } }
                )
            )
            generalToggleCard(
                icon: "list.bullet.rectangle",
                gradient: MetricTileGradient.teal,
                title: "代理使用本地 Host 映射",
                subtitle: "代理优先采用 /etc/hosts IP",
                helpText: "走代理时优先采用本地 /etc/hosts 解析出的 IP 连接目标。",
                isOn: Binding(
                    get: { g.useLocalHostItemForProxy ?? false },
                    set: { val in updateGeneral { $0.useLocalHostItemForProxy = val } }
                )
            )
            generalToggleCard(
                icon: "doc.text",
                gradient: MetricTileGradient.teal,
                title: "读取 /etc/hosts",
                subtitle: "域名解析自动读取系统 hosts",
                helpText: "解析域名时自动读取系统 /etc/hosts 中的映射记录。",
                isOn: Binding(
                    get: { g.readEtcHosts ?? false },
                    set: { val in updateGeneral { $0.readEtcHosts = val } }
                )
            )
            generalToggleCard(
                icon: "checkmark.shield",
                gradient: MetricTileGradient.teal,
                title: "允许 DNS SVCB/HTTPS 查询",
                subtitle: "放行 TYPE 64/65 解析记录",
                helpText: "放行 TYPE 64/65 记录；默认屏蔽以防止浏览器通过 ipv4hint 绕过 Fake-IP。",
                isOn: Binding(
                    get: { g.allowDNSSVCB ?? false },
                    set: { val in updateGeneral { $0.allowDNSSVCB = val } }
                )
            )
            generalToggleCard(
                icon: "arrow.triangle.turn.up.right.diamond",
                gradient: MetricTileGradient.teal,
                title: "加密 DNS 跟随出站模式",
                subtitle: "DoH/DoT 按规则或全局走代理",
                helpText: "开启后 DoH / DoT 查询按当前出站模式（规则/全局）走代理，代理服务器自身域名仍保持直连。",
                isOn: Binding(
                    get: { g.encryptedDNSFollowOutboundMode ?? false },
                    set: { val in updateGeneral { $0.encryptedDNSFollowOutboundMode = val } }
                )
            )
            generalToggleCard(
                icon: "exclamationmark.triangle",
                gradient: MetricTileGradient.teal,
                title: "加密 DNS 跳过证书校验",
                subtitle: "允许自签名证书的加密 DNS",
                helpText: "允许连接自签名证书的 DoH / DoT / DoQ 服务器（适用于内网自建加密 DNS）。",
                isOn: Binding(
                    get: { g.encryptedDNSSkipCertVerification ?? false },
                    set: { val in updateGeneral { $0.encryptedDNSSkipCertVerification = val } }
                )
            )
        }
    }

    private var speedTestSection: some View {
        tileSection(title: "测速与连通性", count: 5, key: "speed-test") {
            generalNavCard(
                icon: "speedometer",
                gradient: MetricTileGradient.orange,
                title: "代理测速地址",
                summary: (g.proxyTestURL?.isEmpty == false) ? g.proxyTestURL! : "默认",
                subtitle: "全局默认节点测速 URL"
            ) {
                activeSheet = .item(.proxyTestURL)
            }
            generalNavCard(
                icon: "waveform.path.ecg",
                gradient: MetricTileGradient.orange,
                title: "UDP 连通性测试",
                summary: (g.proxyTestUDP?.isEmpty == false) ? g.proxyTestUDP! : "默认",
                subtitle: "检测 UDP 转发的 DNS 探测"
            ) {
                activeSheet = .item(.proxyTestUDP)
            }
            generalNavCard(
                icon: "wifi",
                gradient: MetricTileGradient.orange,
                title: "互联网连通性测试",
                summary: (g.internetTestURL?.isEmpty == false) ? g.internetTestURL! : "默认",
                subtitle: "直连检测互联网可达性 URL"
            ) {
                activeSheet = .item(.internetTestURL)
            }
            generalNavCard(
                icon: "timer",
                gradient: MetricTileGradient.orange,
                title: "测速超时",
                summary: g.testTimeout.map { "\($0) 秒" } ?? "默认",
                subtitle: "全局测速等待超时时间"
            ) {
                activeSheet = .item(.testTimeout)
            }
            generalToggleCard(
                icon: "gauge.with.dots.needle.67percent",
                gradient: MetricTileGradient.orange,
                title: "统一延迟测速",
                subtitle: "扣除握手耗时对比往返延迟",
                helpText: "扣除握手耗时，仅统计端到端往返延迟以更公平地对比节点。",
                isOn: Binding(
                    get: { g.unifiedDelay ?? true },
                    set: { val in updateGeneral { $0.unifiedDelay = val } }
                )
            )
        }
    }

    private var ipv6AndMultiNetSection: some View {
        #if os(iOS)
        let cardCount = 7
        #else
        let cardCount = 5
        #endif
        return tileSection(title: "IPv6 与多网络", count: cardCount, key: "ipv6-multinet") {
            generalToggleCard(
                icon: "6.circle",
                gradient: MetricTileGradient.blue,
                title: "启用 IPv6",
                subtitle: "允许解析与转发 IPv6 流量",
                helpText: "允许解析与转发 IPv6 流量；网络环境无 IPv6 时保持关闭即可。",
                isOn: Binding(
                    get: { g.ipv6 ?? false },
                    set: { val in updateGeneral { $0.ipv6 = val } }
                )
            )
            generalNavCard(
                icon: "rectangle.connected.to.line.below",
                gradient: MetricTileGradient.blue,
                title: "IPv6 虚拟网卡模式",
                summary: ipv6VIFSummary,
                subtitle: "控制 VIF 接管 IPv6 路由"
            ) {
                activeSheet = .item(.ipv6VIF)
            }
            #if os(iOS)
            generalToggleCard(
                icon: "antenna.radiowaves.left.and.right",
                gradient: MetricTileGradient.blue,
                title: "Wi-Fi 助理",
                subtitle: "弱网时自动切换可用网络接口",
                helpText: "Wi-Fi 信号差或不可用时自动切换至其他可用网络接口。",
                isOn: Binding(
                    get: { g.wifiAssist ?? false },
                    set: { val in updateGeneral { $0.wifiAssist = val } }
                )
            )
            generalToggleCard(
                icon: "arrow.triangle.2.circlepath",
                gradient: MetricTileGradient.blue,
                title: "混合网络",
                subtitle: "多网络接口并发提升弱网稳定",
                helpText: "同时通过多个可用网络接口发起连接以提升弱网稳定性。",
                isOn: Binding(
                    get: { g.allHybrid ?? false },
                    set: { val in updateGeneral { $0.allHybrid = val } }
                )
            )
            #endif
            generalToggleCard(
                icon: "arrow.triangle.merge",
                gradient: MetricTileGradient.blue,
                title: "多 IP 并发连接",
                subtitle: "多 IP 同时建连择优使用",
                helpText: "域名解析出多个 IP 时同时尝试建连，择优使用最快响应。",
                isOn: Binding(
                    get: { g.tcpConcurrent ?? false },
                    set: { val in updateGeneral { $0.tcpConcurrent = val } }
                )
            )
            generalNavCard(
                icon: "heart.text.square",
                gradient: MetricTileGradient.blue,
                title: "TCP 保活间隔",
                summary: g.keepAliveInterval.map { "\($0) 秒" } ?? "默认",
                subtitle: "定期发送 TCP Keep-Alive"
            ) {
                activeSheet = .item(.keepAliveInterval)
            }
            generalNavCard(
                icon: "cable.connector",
                gradient: MetricTileGradient.blue,
                title: "默认出站网卡",
                summary: (g.interfaceName?.isEmpty == false) ? g.interfaceName! : "自动",
                subtitle: "指定全局默认绑定的物理网卡"
            ) {
                activeSheet = .item(.interfaceName)
            }
        }
    }

    private var protocolSection: some View {
        tileSection(title: "UDP、QUIC 与协议", count: 9, key: "udp-quic-proto") {
            generalNavCard(
                icon: "arrow.uturn.backward.circle",
                gradient: MetricTileGradient.coral,
                title: "UDP 回退行为",
                summary: (g.udpPolicyNotSupportedBehaviour?.uppercased() == "DIRECT") ? "直连" : "阻止",
                subtitle: "节点不支持 UDP 时的处理"
            ) {
                activeSheet = .item(.udpNotSupportedBehaviour)
            }
            generalToggleCard(
                icon: "bolt.circle",
                gradient: MetricTileGradient.coral,
                title: "UDP 优先",
                subtitle: "高负载时优先调度 UDP 流量",
                helpText: "高负载时优先调度 UDP 流量，适合游戏与音视频通话。",
                isOn: Binding(
                    get: { g.udpPriority ?? false },
                    set: { val in updateGeneral { $0.udpPriority = val } }
                )
            )
            generalNavCard(
                icon: "hand.raised",
                gradient: MetricTileGradient.coral,
                title: "QUIC 屏蔽模式",
                summary: blockQUICSummary,
                subtitle: "控制 UDP 443 QUIC 流量策略"
            ) {
                activeSheet = .item(.blockQUIC)
            }
            generalToggleCard(
                icon: "exclamationmark.bubble",
                gradient: MetricTileGradient.coral,
                title: "拒绝连接返回错误页",
                subtitle: "拦截 HTTP 时显示错误提示页",
                helpText: "浏览器访问被拒绝的 HTTP 页面时显示拦截提示页，而非直接断开。",
                isOn: Binding(
                    get: { g.showErrorPageForReject ?? false },
                    set: { val in updateGeneral { $0.showErrorPageForReject = val } }
                )
            )
            generalNavCard(
                icon: "cpu",
                gradient: MetricTileGradient.coral,
                title: "强制 HTTP 引擎域名",
                summary: listCountSummary(g.forceHTTPEngineHosts.count),
                subtitle: "强制交由 HTTP 引擎处理"
            ) {
                activeSheet = .item(.forceHTTPEngineHosts)
            }
            generalToggleCard(
                icon: "dot.radiowaves.left.and.right",
                gradient: MetricTileGradient.coral,
                title: "增强模式 ICMP 转发",
                subtitle: "控制虚拟网卡 ICMP 数据包",
                helpText: "关闭后将丢弃进入虚拟网卡的 ICMP 数据包（如 ping），用于高隐私场景。",
                isOn: Binding(
                    get: { g.icmpForwarding ?? true },
                    set: { val in updateGeneral { $0.icmpForwarding = val } }
                )
            )
            generalNavCard(
                icon: "line.3.horizontal.decrease.circle",
                gradient: MetricTileGradient.coral,
                title: "强制原始 TCP 域名",
                summary: listCountSummary(g.rawTCPHosts.count),
                subtitle: "跳过嗅探保持原始 TCP 透传"
            ) {
                activeSheet = .item(.alwaysRawTCPHosts)
            }
            generalNavCard(
                icon: "text.magnifyingglass",
                gradient: MetricTileGradient.coral,
                title: "强制原始 TCP 关键词",
                summary: listCountSummary(g.rawTCPKeywords.count),
                subtitle: "按关键词保持原始 TCP 透传"
            ) {
                activeSheet = .item(.alwaysRawTCPKeywords)
            }
            generalNavCard(
                icon: "touchid",
                gradient: MetricTileGradient.coral,
                title: "全局 TLS 指纹",
                summary: fingerprintSummary,
                subtitle: "默认出站 ClientHello 指纹"
            ) {
                activeSheet = .item(.globalClientFingerprint)
            }
        }
    }

    private var geoIPSection: some View {
        tileSection(title: "GeoIP", count: 2, key: "geoip") {
            generalToggleCard(
                icon: "map",
                gradient: MetricTileGradient.green,
                title: "GeoData 模式",
                subtitle: "使用 .dat 规则库支持 GeoSite",
                helpText: "使用 .dat 规则库替代 .mmdb，开启后支持 GeoSite 分类匹配。",
                isOn: Binding(
                    get: { g.geodataMode ?? false },
                    set: { val in updateGeneral { $0.geodataMode = val } }
                )
            )
            generalNavCard(
                icon: "globe.asia.australia",
                gradient: MetricTileGradient.green,
                title: "GeoIP 数据库地址",
                summary: geoIPSummary,
                subtitle: "数据源、自动更新与立即更新"
            ) {
                activeSheet = .geoip
            }
        }
    }

    // MARK: - 卡片模板与辅助

    private func generalToggleCard(
        icon: String,
        gradient: LinearGradient,
        title: String,
        subtitle: String,
        helpText: String,
        isOn: Binding<Bool>
    ) -> some View {
        let active = isOn.wrappedValue
        return MetricTileCard(
            icon: icon,
            gradient: active ? gradient : MetricTileGradient.slate,
            title: title,
            topTrailing: {
                Toggle("", isOn: isOn)
                    .labelsHidden()
                    .toggleStyle(.switch)
                    .controlSize(.mini)
                    .disabled(readOnly)
            },
            bottomLeading: {
                MetricTileCaptionText(text: subtitle)
            },
            bottomTrailing: {
                EmptyView()
            }
        )
        .opacity(active ? 1 : 0.72)
        .help(helpText)
    }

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
            form.sheetChrome(onCancel: onDismiss, cancelTitle: "关闭")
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
            form.sheetChrome(onCancel: onDismiss, cancelTitle: "关闭")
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
        return true
    }
}
