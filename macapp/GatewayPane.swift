import SwiftUI
import AppKit
import CoreImage
import Darwin
import FlameShared

/// 局域网网关（旁路由）与 DHCP 设置页。
/// 仅在探测到外挂 `FlameHelper` 运行且支持 `gateway` 能力时于侧边栏显示。
/// 视觉语言与「代理」「策略」页保持一致：分组标题 + 折叠按钮 + `MetricTileCard` 网格 + 配置详情 Sheet。
struct GatewayPane: View {
    @ObservedObject private var store = HelperGatewayStore.shared
    @ObservedObject private var lanDiscovery = LANProxyDeviceDiscovery.shared
    @ObservedObject private var deviceIconStore = GatewayDeviceIconStore.shared
    @State private var selectedInterface: String = ""
    @State private var dnsEnabled: Bool = true

    // DHCP 配置编辑态
    @State private var dhcpMode: DHCPMode = .whitelist
    @State private var poolStart: String = ""
    @State private var poolEnd: String = ""
    @State private var leaseMinutesText: String = "30"
    @State private var minLeaseMinutesText: String = "5"
    @State private var maxLeaseMinutesText: String = "1440"
    @State private var oneLeasePerClient: Bool = true
    @State private var pingCheck: Bool = true
    @State private var showDHCPGuidePopover: Bool = false

    // 页面折叠与弹窗态
    @State private var foldedSections: Set<String> = []
    @State private var activeSheet: ActiveSheet?
    @State private var customizingIconKey: String?
    @State private var lanProxyRefreshTick: Int = 0
    @State private var lanProxyClients: [MergedTunnel.LANProxyClient] = []
    @State private var lanGatewayClients: [MergedTunnel.LANGatewayClient] = []
    @State private var lanProxyAliases: [String: String] = Self.loadLANProxyAliases()
    @State private var renamingDevice: DHCPLeaseInfo?
    @State private var renamingLANProxyClient: MergedTunnel.LANProxyClient?
    @State private var renamingLANGatewayClient: MergedTunnel.LANGatewayClient?
    @State private var aliasDraft: String = ""
    @State private var lastAlertKey: String = ""
    @ObservedObject private var toastModel = GatewayToastModel.shared

    private let minimumCardWidth: CGFloat = 210
    static let lanProxyAliasesKey = "flame.lanProxy.deviceAliases"

    private enum ActiveSheet: Identifiable {
        case gatewaySettings
        case dhcpSettings
        case lanProxySettings
        case helperService
        case deviceDetail(String) // mac
        case lanProxyClientDetail(String) // ip
        case lanGatewayClientDetail(String) // ip

        var id: String {
            switch self {
            case .gatewaySettings: return "gatewaySettings"
            case .dhcpSettings: return "dhcpSettings"
            case .lanProxySettings: return "lanProxySettings"
            case .helperService: return "helperService"
            case .deviceDetail(let mac): return "device:\(mac)"
            case .lanProxyClientDetail(let ip): return "lanProxyClient:\(ip)"
            case .lanGatewayClientDetail(let ip): return "lanGatewayClient:\(ip)"
            }
        }
    }

    private var status: GatewayStatusPayload { store.gatewayStatus }
    private var dhcp: DHCPLeasesPayload { store.dhcpLeases }

    private var effectiveInterfaceName: String {
        if !selectedInterface.isEmpty { return selectedInterface }
        if !status.interfaceName.isEmpty { return status.interfaceName }
        return status.availableInterfaces.first(where: \.isPrimary)?.name
            ?? status.availableInterfaces.first?.name
            ?? ""
    }

    private static func ipv4SortKey(_ ip: String) -> UInt32 {
        let parts = ip.split(separator: ".")
        guard parts.count == 4 else { return UInt32.max }
        var val: UInt32 = 0
        for p in parts {
            guard let b = UInt32(p), b <= 255 else { return UInt32.max }
            val = (val << 8) | b
        }
        return val
    }

    private var allDevices: [DHCPLeaseInfo] {
        var seen = Set<String>()
        var merged: [DHCPLeaseInfo] = []
        for item in dhcp.leases + dhcp.discoveredDevices {
            if seen.insert(item.mac).inserted {
                merged.append(item)
            }
        }
        return merged.sorted {
            let lhsIP = Self.ipv4SortKey($0.ip)
            let rhsIP = Self.ipv4SortKey($1.ip)
            if lhsIP != rhsIP { return lhsIP < rhsIP }
            return $0.mac < $1.mac
        }
    }

    private var managedDevices: [DHCPLeaseInfo] {
        allDevices.filter(\.allowed).sorted {
            if $0.online != $1.online { return $0.online }
            let lhsIP = Self.ipv4SortKey($0.ip)
            let rhsIP = Self.ipv4SortKey($1.ip)
            if lhsIP != rhsIP { return lhsIP < rhsIP }
            return $0.mac < $1.mac
        }
    }

    private var lanDevices: [DHCPLeaseInfo] {
        allDevices.filter { !$0.allowed && $0.online }
    }

    private var currentAlert: (key: String, icon: String, tint: Color, message: String)? {
        if let err = [store.lastActionError, status.lastError, dhcp.lastError]
            .compactMap({ $0?.trimmingCharacters(in: .whitespacesAndNewlines) })
            .first(where: { !$0.isEmpty }) {
            return ("err:\(err)", "exclamationmark.triangle.fill", .red, err)
        }
        if dhcp.conflictDetected {
            let msg = "检测到局域网内已有其他 DHCP 服务器（\(dhcp.conflictServerIP ?? "未知")）。白名单模式下可与之共存；若使用全局接管模式，请先关闭主路由器的 DHCP 服务。"
            return ("conflict:\(dhcp.conflictServerIP ?? "")", "exclamationmark.triangle.fill", .orange, msg)
        }
        return nil
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 24) {
                if store.helperNeedsUpdate {
                    helperUpdateBanner
                }
                servicesSection
                if MergedTunnel.shared.localProxyConfig.allowLAN || !lanProxyClients.isEmpty {
                    lanProxyDevicesSection
                }
                if status.gatewayActive || !lanGatewayClients.isEmpty {
                    lanGatewayDevicesSection
                }
                if store.supportsDHCP {
                    managedDevicesSection
                    devicesSection(
                        title: "局域网设备",
                        key: "lan",
                        devices: lanDevices,
                        showEmptyHint: lanDevices.isEmpty
                    )
                }
            }
            .padding(.vertical, 16)
            .padding(.horizontal, AppPageLayout.horizontalPadding)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .scrollClipDisabled()
        .overlay(alignment: .top) {
            GatewayToastOverlay(model: toastModel)
        }
        .navigationTitle("网关")
        .alert("备注设备名称", isPresented: Binding(
            get: { renamingDevice != nil || renamingLANProxyClient != nil || renamingLANGatewayClient != nil },
            set: {
                if !$0 {
                    renamingDevice = nil
                    renamingLANProxyClient = nil
                    renamingLANGatewayClient = nil
                }
            }
        )) {
            TextField("设备名称", text: $aliasDraft, prompt: Text("留空恢复自动识别"))
            Button("取消", role: .cancel) {
                renamingDevice = nil
                renamingLANProxyClient = nil
                renamingLANGatewayClient = nil
            }
            Button("保存") {
                if let dev = renamingDevice {
                    store.setDeviceAlias(mac: dev.mac, alias: aliasDraft)
                } else if let client = renamingLANProxyClient {
                    setLANProxyAlias(ip: client.ip, alias: aliasDraft)
                } else if let gwClient = renamingLANGatewayClient {
                    setLANProxyAlias(ip: gwClient.ip, alias: aliasDraft)
                }
                renamingDevice = nil
                renamingLANProxyClient = nil
                renamingLANGatewayClient = nil
            }
        } message: {
            if let dev = renamingDevice {
                Text("\(dev.ip.isEmpty ? "未分配 IP" : dev.ip) · \(dev.mac)")
            } else if let client = renamingLANProxyClient {
                Text(client.ip)
            } else if let gwClient = renamingLANGatewayClient {
                Text(gwClient.ip)
            }
        }
        .sheet(item: $activeSheet) { sheet in
            switch sheet {
            case .gatewaySettings:
                gatewaySettingsSheet
            case .dhcpSettings:
                dhcpSettingsSheet
            case .lanProxySettings:
                GatewayLANProxySettingsSheet(
                    lanAddresses: Self.detectAllLANIPv4s(),
                    onSaved: {
                        lanProxyRefreshTick &+= 1
                        Task { await refreshLANProxyClients() }
                    },
                    onClose: { activeSheet = nil }
                )
            case .helperService:
                HelperServiceSheet(onClose: { activeSheet = nil })
            case .deviceDetail(let mac):
                GatewayDeviceDetailSheet(
                    mac: mac,
                    store: store,
                    onClose: { activeSheet = nil }
                )
            case .lanProxyClientDetail(let ip):
                GatewayLANProxyClientDetailSheet(
                    ip: ip,
                    clients: lanProxyClients,
                    alias: lanProxyAliases[ip] ?? "",
                    discoveredInfo: lanDiscovery.infoByIP[ip],
                    helperDevice: allDevices.first(where: { $0.ip == ip }),
                    helperStore: store,
                    onSaveAlias: { newAlias in
                        setLANProxyAlias(ip: ip, alias: newAlias)
                    },
                    onClose: { activeSheet = nil }
                )
            case .lanGatewayClientDetail(let ip):
                GatewayLANGatewayClientDetailSheet(
                    ip: ip,
                    clients: lanGatewayClients,
                    alias: lanProxyAliases[ip] ?? "",
                    discoveredInfo: lanDiscovery.infoByIP[ip],
                    helperDevice: allDevices.first(where: { $0.ip == ip }),
                    helperStore: store,
                    onSaveAlias: { newAlias in
                        setLANProxyAlias(ip: ip, alias: newAlias)
                    },
                    onClose: { activeSheet = nil }
                )
            }
        }
        .toolbar {
            ToolbarItem(placement: .primaryAction) {
                Button {
                    activeSheet = .helperService
                } label: {
                    Label(
                        "后台服务",
                        systemImage: store.helperNeedsUpdate ? "exclamationmark.shield.fill" : "bolt.shield"
                    )
                }
                .help(store.helperNeedsUpdate ? "本地后台服务需要更新" : "查看与管理本地后台服务")
                .transaction { $0.animation = nil }
            }
            ToolbarItem(placement: .primaryAction) {
                Button {
                    store.rescanAll()
                    let allKnownIPs = Array(Set(lanProxyClients.map(\.ip) + lanGatewayClients.map(\.ip)))
                    lanDiscovery.rescan(ips: allKnownIPs)
                    Task {
                        await refreshLANProxyClients()
                        await refreshLANGatewayClients()
                    }
                } label: {
                    if store.isRescanning {
                        ProgressView()
                            .controlSize(.small)
                            .frame(width: 16, height: 16)
                    } else {
                        Label("刷新", systemImage: "arrow.clockwise")
                    }
                }
                .disabled(store.isRescanning)
                .help("重新扫描局域网设备与网关状态")
                .transaction { $0.animation = nil }
            }
        }
        .onAppear {
            store.addDetailObserver()
            if MergedTunnel.shared.localProxyConfig.allowLAN || !lanProxyClients.isEmpty || status.gatewayActive || !lanGatewayClients.isEmpty {
                lanDiscovery.start()
            }
            syncInitialFields()
            presentAlertToastIfNeeded()
        }
        .task {
            while !Task.isCancelled {
                let needProxyPoll = MergedTunnel.shared.localProxyConfig.allowLAN || !lanProxyClients.isEmpty
                let needGatewayPoll = status.gatewayActive || !lanGatewayClients.isEmpty
                if needProxyPoll || needGatewayPoll {
                    lanDiscovery.start()
                }
                if needProxyPoll {
                    await refreshLANProxyClients()
                }
                if needGatewayPoll {
                    await refreshLANGatewayClients()
                }
                try? await Task.sleep(nanoseconds: 3_000_000_000)
            }
        }
        .onDisappear {
            store.removeDetailObserver()
            lanDiscovery.stop()
            toastModel.cancel()
        }
        .onChange(of: currentAlert?.key ?? "") { _, _ in
            presentAlertToastIfNeeded()
        }
        .onChange(of: status.interfaceName) { _, newName in
            if selectedInterface.isEmpty && !newName.isEmpty {
                selectedInterface = newName
            }
            prefillDefaultPoolIfNeeded()
        }
        .onChange(of: status.dnsActive) { _, newActive in
            if status.gatewayActive {
                dnsEnabled = newActive
            }
        }
        .onChange(of: dhcp.running) { _, _ in
            syncDHCPFieldsFromServer()
        }
    }

    // MARK: - 顶部告警悬浮提示

    private func presentAlertToastIfNeeded() {
        guard let alert = currentAlert else {
            lastAlertKey = ""
            return
        }
        guard alert.key != lastAlertKey else { return }
        lastAlertKey = alert.key
        toastModel.show(icon: alert.icon, tint: alert.tint, message: alert.message, duration: 5.0)
    }

    // MARK: - 局域网代理共享卡片（纯沙盒可用）

    private var lanProxyCard: some View {
        let _ = lanProxyRefreshTick
        let proxyCfg = MergedTunnel.shared.localProxyConfig
        let allAddrs = Self.detectAllLANIPv4s()
        let primaryIP = allAddrs.first?.ip ?? ""
        let displayHost = primaryIP.isEmpty ? "已开启" : primaryIP
        let readOnly = ProfileStore.shared.activeIsSubscription

        return GatewayServiceTileCard(
            icon: "antenna.radiowaves.left.and.right",
            headerTitle: "局域网代理",
            gradient: proxyCfg.allowLAN ? MetricTileGradient.teal : MetricTileGradient.slate,
            title: proxyCfg.allowLAN ? displayHost : "已停用",
            subtitle: proxyCfg.allowLAN
                ? "HTTP :\(proxyCfg.httpPort) · SOCKS5 :\(proxyCfg.socksPort)"
                : "点击配置 HTTP / SOCKS5 代理共享",
            isOn: Binding(
                get: { proxyCfg.allowLAN },
                set: { wantOn in
                    toggleLANProxy(wantOn)
                }
            ),
            toggleDisabled: readOnly,
            toggleTint: Color(red: 0.04, green: 0.52, blue: 1.0)
        )
        .contentShape(RoundedRectangle(cornerRadius: AppCornerRadius.tile, style: .continuous))
        .onTapGesture {
            activeSheet = .lanProxySettings
        }
        .contextMenu {
            Button(proxyCfg.allowLAN ? "停用局域网代理" : "启用局域网代理") {
                toggleLANProxy(!proxyCfg.allowLAN)
            }
            .disabled(readOnly)
            Button("局域网代理设置…") {
                activeSheet = .lanProxySettings
            }
            if !primaryIP.isEmpty {
                Divider()
                Button("复制本机局域网 IP") {
                    copyToPasteboard(primaryIP)
                    toastModel.show(
                        icon: "checkmark.circle.fill",
                        tint: .green,
                        message: "已复制局域网 IP：\(primaryIP)",
                        duration: 2.5
                    )
                }
            }
        }
    }

    private func toggleLANProxy(_ wantOn: Bool) {
        guard !ProfileStore.shared.activeIsSubscription else { return }
        var cfg = MergedTunnel.shared.localProxyConfig
        cfg.allowLAN = wantOn
        MergedTunnel.shared.setLocalProxyConfig(cfg)
        var profile = ProfileStore.shared.profile
        profile.general.allowWiFiAccess = wantOn
        _ = ProfileStore.shared.replace(text: ProfileCodec.serialize(profile, matching: ProfileStore.shared.text))
        MergedVPN.shared.applyConfigLive()
        lanProxyRefreshTick &+= 1
    }

    static func detectAllLANIPv4s() -> [(interface: String, ip: String)] {
        var addrs: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&addrs) == 0, let first = addrs else { return [] }
        defer { freeifaddrs(addrs) }
        var results: [(interface: String, ip: String)] = []
        var seenIPs = Set<String>()
        var ptr: UnsafeMutablePointer<ifaddrs>? = first
        while let cur = ptr {
            defer { ptr = cur.pointee.ifa_next }
            guard let sa = cur.pointee.ifa_addr, sa.pointee.sa_family == UInt8(AF_INET) else { continue }
            let flags = Int32(cur.pointee.ifa_flags)
            guard (flags & IFF_UP) != 0, (flags & IFF_LOOPBACK) == 0 else { continue }
            let name = String(cString: cur.pointee.ifa_name)
            guard name.hasPrefix("en") else { continue }
            var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            if getnameinfo(sa, socklen_t(sa.pointee.sa_len), &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST) == 0 {
                let ip = String(cString: host)
                if !ip.hasPrefix("169.254."), seenIPs.insert(ip).inserted {
                    results.append((name, ip))
                }
            }
        }
        return results.sorted { lhs, rhs in
            if lhs.interface == "en0" { return true }
            if rhs.interface == "en0" { return false }
            return lhs.interface < rhs.interface
        }
    }

    // MARK: - 增强助手更新提示

    private var helperUpdateBanner: some View {
        HStack(alignment: .center, spacing: 12) {
            Image(systemName: "arrow.down.circle.fill")
                .font(.system(size: 20, weight: .semibold))
                .foregroundStyle(.orange)

            VStack(alignment: .leading, spacing: 2) {
                Text("本地后台服务需要更新")
                    .font(.subheadline.weight(.semibold))
                Text("当前后台服务版本（v\(store.helperVersion)）落后于主程序期望版本（v\(FlameHelperConstants.helperBuildVersion)），请运行新版安装包覆盖更新。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }

            Spacer(minLength: 8)

            Button("查看服务") {
                activeSheet = .helperService
            }
            .buttonStyle(.borderedProminent)
            .tint(.orange)
            .controlSize(.small)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 11)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(
            Color.orange.opacity(0.10),
            in: RoundedRectangle(cornerRadius: 16, style: .continuous)
        )
        .overlay {
            RoundedRectangle(cornerRadius: 16, style: .continuous)
                .stroke(Color.orange.opacity(0.28), lineWidth: 0.8)
        }
    }

    // MARK: - 第一区：网关与服务卡片

    private var servicesSection: some View {
        VStack(alignment: .leading, spacing: 12) {
            TileSectionHeader(title: "网关与服务", count: nil) {}
            TileFlow(minimumCardWidth: minimumCardWidth, folded: false) {
                lanProxyCard
                gatewayCard
                dhcpCard
            }
        }
    }

    private var gatewayCard: some View {
        let hasHelper = store.supportsGateway
        let gradient: LinearGradient = {
            guard hasHelper else { return MetricTileGradient.slate }
            if !status.gatewayActive { return MetricTileGradient.slate }
            if status.degradedToDirect || !status.neHealthy { return MetricTileGradient.orange }
            return MetricTileGradient.green
        }()
        let title: String = {
            guard hasHelper else { return "未启用" }
            return status.gatewayActive
                ? (status.lanIP.isEmpty ? "正常代理" : status.lanIP)
                : "已停用"
        }()
        let subtitle: String = {
            guard hasHelper else { return "需要本地后台服务" }
            if status.gatewayActive {
                if status.degradedToDirect { return "已降级直连 · 防断网保护" }
                if !status.neHealthy { return "等待 VPN 连接" }
                if status.dnsActive { return "正常代理 · DNS 代理已开启" }
                return "正常代理"
            }
            return "点击配置旁路由参数"
        }()

        return GatewayServiceTileCard(
            icon: "rectangle.connected.to.line.below",
            headerTitle: "局域网网关",
            gradient: gradient,
            title: title,
            subtitle: subtitle,
            isOn: Binding(
                get: { hasHelper && status.gatewayActive },
                set: { wantOn in
                    guard hasHelper else { return }
                    toggleGateway(wantOn)
                }
            ),
            toggleDisabled: !hasHelper || store.isApplying,
            toggleTint: Color(red: 0.04, green: 0.52, blue: 1.0)
        )
        .contentShape(RoundedRectangle(cornerRadius: AppCornerRadius.tile, style: .continuous))
        .onTapGesture {
            activeSheet = hasHelper ? .gatewaySettings : .helperService
        }
        .contextMenu {
            if hasHelper {
                Button(status.gatewayActive ? "停用局域网网关" : "启用局域网网关") {
                    toggleGateway(!status.gatewayActive)
                }
                .disabled(store.isApplying)
                Button("网关设置…") {
                    activeSheet = .gatewaySettings
                }
                if !status.lanIP.isEmpty {
                    Divider()
                    Button("复制局域网 IP") {
                        copyToPasteboard(status.lanIP)
                    }
                }
            } else {
                Button("查看本地后台服务…") {
                    activeSheet = .helperService
                }
            }
        }
    }

    private var dhcpCard: some View {
        let hasHelper = store.supportsDHCP
        let gradient: LinearGradient = {
            guard hasHelper else { return MetricTileGradient.slate }
            if !dhcp.running { return MetricTileGradient.slate }
            if dhcp.conflictDetected && dhcp.mode == .global { return MetricTileGradient.orange }
            return MetricTileGradient.blue
        }()
        let modeShortTitle: String = {
            switch dhcp.mode {
            case .whitelist: return "白名单接管"
            case .blacklist: return "排除名单"
            case .global: return "全局接管"
            }
        }()
        let title: String = {
            guard hasHelper else { return "未启用" }
            return dhcp.running ? modeShortTitle : "已停用"
        }()
        let subtitle: String = {
            guard hasHelper else { return "需要本地后台服务" }
            if dhcp.running {
                let endTail = dhcp.poolEnd.split(separator: ".").last.map(String.init) ?? dhcp.poolEnd
                let mins = Int(max(1, dhcp.leaseSeconds / 60))
                if !dhcp.poolStart.isEmpty && !endTail.isEmpty {
                    return "\(dhcp.poolStart)–\(endTail) · \(mins) 分钟"
                }
                return "租约 \(mins) 分钟"
            }
            return status.gatewayActive ? "点击配置地址池与接管模式" : "需先启用局域网网关"
        }()

        return GatewayServiceTileCard(
            icon: "wifi.router",
            headerTitle: "DHCP 服务",
            gradient: gradient,
            title: title,
            subtitle: subtitle,
            isOn: Binding(
                get: { hasHelper && dhcp.running },
                set: { wantOn in
                    guard hasHelper else { return }
                    if wantOn {
                        applyCurrentDHCPConfig(enabled: true)
                    } else {
                        store.stopDHCP()
                    }
                }
            ),
            toggleDisabled: !hasHelper || store.isApplying || (!dhcp.running && !status.gatewayActive),
            toggleTint: Color(red: 0.19, green: 0.82, blue: 0.35)
        )
        .contentShape(RoundedRectangle(cornerRadius: AppCornerRadius.tile, style: .continuous))
        .onTapGesture {
            activeSheet = hasHelper ? .dhcpSettings : .helperService
        }
        .contextMenu {
            if hasHelper {
                Button(dhcp.running ? "停用 DHCP" : "启用 DHCP") {
                    if dhcp.running {
                        store.stopDHCP()
                    } else {
                        applyCurrentDHCPConfig(enabled: true)
                    }
                }
                .disabled(store.isApplying || (!dhcp.running && !status.gatewayActive))
                Button("DHCP 设置…") {
                    activeSheet = .dhcpSettings
                }
            } else {
                Button("查看本地后台服务…") {
                    activeSheet = .helperService
                }
            }
        }
    }

    // MARK: - 局域网代理设备分组（纯沙盒可用）

    private var visibleLANProxyClients: [MergedTunnel.LANProxyClient] {
        deduplicateClients(
            lanProxyClients,
            ip: \.ip,
            online: \.online,
            displayName: { lanProxyClientDisplayName($0) }
        )
    }

    private var visibleLANGatewayClients: [MergedTunnel.LANGatewayClient] {
        deduplicateClients(
            lanGatewayClients,
            ip: \.ip,
            online: \.online,
            displayName: { lanGatewayClientDisplayName($0) }
        )
    }

    /// 当同一台设备切换 IP（例如从主路由 IP 切到 DHCP 分配 IP）时，NE 按 IP 建表会短暂残留旧 IP 记录。
    /// 结合 Helper 在线 ARP 表（或在线态）自动隐藏已失效的同设备旧 IP，但若两个 IP 同时在 ARP 在线则保留。
    private func deduplicateClients<T>(
        _ clients: [T],
        ip: KeyPath<T, String>,
        online: KeyPath<T, Bool>,
        displayName: (T) -> String
    ) -> [T] {
        guard clients.count > 1 else { return clients }
        let onlineARPIPs = Set(allDevices.filter { $0.online && !$0.ip.isEmpty }.map(\.ip))
        var groupedIndices: [String: [Int]] = [:]
        for (idx, item) in clients.enumerated() {
            let name = displayName(item).trimmingCharacters(in: .whitespacesAndNewlines)
            guard !name.isEmpty,
                  name != item[keyPath: ip],
                  !Self.isGenericDeviceLabel(name),
                  name != "未命名设备",
                  name != "隐私地址设备" else {
                continue
            }
            let key = LANProxyDeviceDiscovery.normalizedHostKey(name)
            guard !key.isEmpty else { continue }
            groupedIndices[key, default: []].append(idx)
        }
        var hidden = Set<Int>()
        for indices in groupedIndices.values where indices.count > 1 {
            if !onlineARPIPs.isEmpty {
                let activeInARP = indices.filter { onlineARPIPs.contains(clients[$0][keyPath: ip]) }
                if !activeInARP.isEmpty {
                    for idx in indices where !onlineARPIPs.contains(clients[idx][keyPath: ip]) {
                        hidden.insert(idx)
                    }
                    continue
                }
            }
            let activeOnline = indices.filter { clients[$0][keyPath: online] }
            if !activeOnline.isEmpty {
                for idx in indices where !clients[idx][keyPath: online] {
                    hidden.insert(idx)
                }
            }
        }
        guard !hidden.isEmpty else { return clients }
        return clients.enumerated().compactMap { hidden.contains($0.offset) ? nil : $0.element }
    }

    private var lanProxyDevicesSection: some View {
        let folded = isFolded("lanProxyDevices")
        let displayed = visibleLANProxyClients
        let hasOffline = lanProxyClients.contains { !$0.online }
        return VStack(alignment: .leading, spacing: 12) {
            TileSectionHeader(title: "局域网代理设备", count: displayed.count) {
                HStack(spacing: 4) {
                    if hasOffline {
                        Button {
                            Task {
                                await MergedTunnel.clearOfflineLANProxyClients()
                                await refreshLANProxyClients()
                            }
                        } label: {
                            Image(systemName: "trash")
                                .font(.system(size: 12, weight: .medium))
                                .foregroundStyle(.secondary)
                                .frame(width: 22, height: 22)
                                .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .help("清除离线设备记录")
                    }
                    if !displayed.isEmpty {
                        TileFoldButton(folded: folded) {
                            withAnimation(.easeInOut(duration: 0.2)) {
                                if folded {
                                    foldedSections.remove("lanProxyDevices")
                                } else {
                                    foldedSections.insert("lanProxyDevices")
                                }
                            }
                        }
                    }
                }
            }

            if displayed.isEmpty {
                Text("暂未检测到通过局域网代理连接的设备。其他设备配置代理并发起请求后将自动显示。")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                    .padding(.vertical, 8)
            } else {
                TileFlow(minimumCardWidth: minimumCardWidth, folded: folded) {
                    ForEach(displayed) { client in
                        lanProxyClientCard(client)
                    }
                }
            }
        }
    }

    static func isGenericDeviceLabel(_ label: String) -> Bool {
        label == "iPhone / iPad" || label == "Apple 设备"
    }

    /// 在手动备注、Helper 设备名与主进程 Bonjour 发现名之间择优：
    /// 手动备注始终优先；自动识别名过滤 UUID 等内部标识符，并保留带点/空格/中文的 Bonjour 富显示名（如 `A.Phone` 优于 `.local` 简化名 `APhone`）。
    @MainActor
    static func preferAutoDeviceName(
        helperDev: DHCPLeaseInfo?,
        helperStore: HelperGatewayStore,
        discovered: LANProxyDeviceDiscovery.Info?,
        fallbackIP: String
    ) -> String {
        if let helperDev,
           let macAlias = helperStore.deviceAliases[helperDev.mac.lowercased()]?.trimmingCharacters(in: .whitespacesAndNewlines),
           !macAlias.isEmpty {
            return macAlias
        }
        let dName: String? = discovered?.name.flatMap { raw in
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty, !LANProxyDeviceDiscovery.isOpaqueIdentifierName(trimmed) else { return nil }
            return trimmed
        }
        let helperName: String? = helperDev.flatMap { dev in
            let name = helperStore.displayName(for: dev).trimmingCharacters(in: .whitespacesAndNewlines)
            guard !name.isEmpty, name != fallbackIP, !LANProxyDeviceDiscovery.isOpaqueIdentifierName(name) else { return nil }
            return name
        }
        let helperIsGeneric = helperName == "未命名设备" || helperName == "隐私地址设备"
        if let dName, !dName.isEmpty {
            if let helperName, !helperIsGeneric {
                let sameLogicalName = LANProxyDeviceDiscovery.normalizedHostKey(dName) == LANProxyDeviceDiscovery.normalizedHostKey(helperName)
                if sameLogicalName {
                    return LANProxyDeviceDiscovery.nameRichness(dName) >= LANProxyDeviceDiscovery.nameRichness(helperName) ? dName : helperName
                }
                return dName
            }
            return dName
        }
        if let helperName { return helperName }
        if let dModel = discovered?.model, !dModel.isEmpty { return dModel }
        return fallbackIP
    }

    /// 统一解析外部局域网设备（含局域网代理与旁路由/DHCP）的展示名称与 SF Symbol 图标（供请求页复用）。
    @MainActor
    static func resolveExternalDeviceDisplay(forIP ip: String) -> (name: String, symbol: String) {
        let aliases = (UserDefaults.standard.dictionary(forKey: lanProxyAliasesKey) as? [String: String]) ?? [:]
        let customAlias = aliases[ip]?.trimmingCharacters(in: .whitespacesAndNewlines)
        let helperDev = HelperGatewayStore.shared.deviceByIP[ip]
        let discovered = LANProxyDeviceDiscovery.shared.infoByIP[ip]

        let name: String = {
            if let customAlias, !customAlias.isEmpty { return customAlias }
            return preferAutoDeviceName(
                helperDev: helperDev,
                helperStore: HelperGatewayStore.shared,
                discovered: discovered,
                fallbackIP: ip
            )
        }()

        let symbol: String = {
            let iconStore = GatewayDeviceIconStore.shared
            if let custom = iconStore.icon(forKey: GatewayDeviceIconStore.ipKey(ip)), !custom.isEmpty {
                return custom
            }
            if let helperDev,
               let macCustom = iconStore.icon(forKey: GatewayDeviceIconStore.macKey(helperDev.mac)), !macCustom.isEmpty {
                return macCustom
            }
            if let helperDev {
                return deviceSymbol(for: helperDev)
            }
            let specificModel = discovered?.model.flatMap { isGenericDeviceLabel($0) ? nil : $0 }
            let combined = [customAlias, discovered?.name, specificModel, discovered?.osHint]
                .compactMap { $0 }
                .joined(separator: " ")
                .lowercased()
            if combined.contains("ipad") || combined.contains(".pad") || combined.contains("apad") { return "ipad" }
            if combined.contains("iphone") || combined.contains(".phone") || combined.contains("aphone") || combined.contains("ios") || combined.contains("android") || combined.contains("harmony") { return "iphone" }
            if combined.contains("homepod") { return "homepodmini" }
            if combined.contains("apple tv") || combined.contains("appletv") || combined.contains("cast") { return "appletv" }
            if combined.contains("watch") { return "applewatch" }
            if combined.contains("printer") { return "printer" }
            if combined.contains("macbook") || combined.contains("mbp") { return "laptopcomputer" }
            if combined.contains("mac") || combined.contains("imac") { return "desktopcomputer" }
            if combined.contains("playstation") || combined.contains("nintendo") { return "gamecontroller" }
            return "desktopcomputer"
        }()

        return (name, symbol)
    }

    private func lanProxyClientDisplayName(_ client: MergedTunnel.LANProxyClient) -> String {
        if let custom = lanProxyAliases[client.ip]?.trimmingCharacters(in: .whitespacesAndNewlines), !custom.isEmpty {
            return custom
        }
        return Self.preferAutoDeviceName(
            helperDev: allDevices.first(where: { $0.ip == client.ip }),
            helperStore: store,
            discovered: lanDiscovery.infoByIP[client.ip],
            fallbackIP: client.ip
        )
    }

    private func lanProxyClientDefaultSymbol(_ client: MergedTunnel.LANProxyClient) -> String {
        if let dev = allDevices.first(where: { $0.ip == client.ip }) {
            return Self.deviceSymbol(for: dev)
        }
        let discovered = lanDiscovery.infoByIP[client.ip]
        let specificModel = discovered?.model.flatMap { Self.isGenericDeviceLabel($0) ? nil : $0 }
        let combined = [lanProxyAliases[client.ip], discovered?.name, specificModel, discovered?.osHint]
            .compactMap { $0 }
            .joined(separator: " ")
            .lowercased()
        if combined.contains("ipad") || combined.contains(".pad") || combined.contains("apad") { return "ipad" }
        if combined.contains("iphone") || combined.contains(".phone") || combined.contains("aphone") || combined.contains("ios") || combined.contains("android") || combined.contains("harmony") { return "iphone" }
        if combined.contains("homepod") { return "homepodmini" }
        if combined.contains("apple tv") || combined.contains("appletv") || combined.contains("cast") { return "appletv" }
        if combined.contains("watch") { return "applewatch" }
        if combined.contains("printer") { return "printer" }
        if combined.contains("macbook") || combined.contains("mbp") { return "laptopcomputer" }
        if combined.contains("mac") || combined.contains("imac") { return "desktopcomputer" }
        if combined.contains("windows") || combined.contains("linux") { return "desktopcomputer" }
        if combined.contains("playstation") || combined.contains("nintendo") { return "gamecontroller" }
        return "desktopcomputer"
    }

    private func lanProxyClientSymbol(_ client: MergedTunnel.LANProxyClient) -> String {
        let key = GatewayDeviceIconStore.ipKey(client.ip)
        if let custom = deviceIconStore.icon(forKey: key), !custom.isEmpty {
            return custom
        }
        if let dev = allDevices.first(where: { $0.ip == client.ip }),
           let macCustom = deviceIconStore.icon(forKey: GatewayDeviceIconStore.macKey(dev.mac)), !macCustom.isEmpty {
            return macCustom
        }
        return lanProxyClientDefaultSymbol(client)
    }

    private func lanProxyClientCard(_ client: MergedTunnel.LANProxyClient) -> some View {
        let title = lanProxyClientDisplayName(client)
        let protoText = client.protocols.isEmpty ? "HTTP" : client.protocols.joined(separator: " · ")
        let bottomLeft = (title == client.ip) ? protoText : client.ip
        let trafficText: String? = client.totalBytes > 0 ? Self.formatCompactBytes(client.totalBytes) : nil
        let gradient: LinearGradient = client.online ? MetricTileGradient.teal : MetricTileGradient.slate
        let iconKey = GatewayDeviceIconStore.ipKey(client.ip)
        let defaultSym = lanProxyClientDefaultSymbol(client)

        return MetricTileCard(
            icon: lanProxyClientSymbol(client),
            gradient: gradient,
            title: title,
            titleLineLimit: 1,
            topTrailing: {
                HStack(spacing: 4) {
                    Circle()
                        .fill(client.online ? Color(red: 0.36, green: 0.96, blue: 0.54) : Color.white.opacity(0.55))
                        .frame(width: 6, height: 6)
                    Text(client.online ? (client.activeConnections > 0 ? "在线 · \(client.activeConnections)" : "在线") : "离线")
                        .font(.system(size: 10, weight: .semibold))
                        .foregroundStyle(.white)
                        .lineLimit(1)
                }
                .padding(.horizontal, 6)
                .padding(.vertical, 2)
                .background(.white.opacity(0.22), in: Capsule())
            },
            bottomLeading: {
                MetricTileCaptionText(text: bottomLeft)
            },
            bottomTrailing: {
                if let trafficText {
                    MetricTileUnitText(text: trafficText)
                } else {
                    TileDisclosureArrow()
                }
            }
        )
        .contentShape(RoundedRectangle(cornerRadius: AppCornerRadius.tile, style: .continuous))
        .onTapGesture {
            activeSheet = .lanProxyClientDetail(client.ip)
        }
        .contextMenu {
            Button("设备详情…") {
                activeSheet = .lanProxyClientDetail(client.ip)
            }
            Button("备注设备名称…") {
                aliasDraft = lanProxyAliases[client.ip] ?? ""
                renamingLANProxyClient = client
            }
            Button("自定义图标…") {
                customizingIconKey = iconKey
            }
            Divider()
            Button("复制 IP 地址") {
                copyToPasteboard(client.ip)
            }
            Divider()
            Button("移除记录", role: .destructive) {
                Task {
                    await MergedTunnel.removeLANProxyClient(ip: client.ip)
                    await refreshLANProxyClients()
                }
            }
            if !client.online {
                Button("清除全部离线记录") {
                    Task {
                        await MergedTunnel.clearOfflineLANProxyClients()
                        await refreshLANProxyClients()
                    }
                }
            }
        }
        .popover(
            isPresented: Binding(
                get: { customizingIconKey == iconKey },
                set: { if !$0 && customizingIconKey == iconKey { customizingIconKey = nil } }
            ),
            arrowEdge: .trailing
        ) {
            DeviceIconPickerPopover(deviceKey: iconKey, defaultIcon: defaultSym)
        }
    }

    @MainActor
    private func refreshLANProxyClients() async {
        let latest = await MergedTunnel.fetchLANProxyClients().sorted { lhs, rhs in
            if lhs.online != rhs.online { return lhs.online }
            let lhsIP = Self.ipv4SortKey(lhs.ip)
            let rhsIP = Self.ipv4SortKey(rhs.ip)
            if lhsIP != rhsIP { return lhsIP < rhsIP }
            return lhs.ip < rhs.ip
        }
        if latest != lanProxyClients {
            lanProxyClients = latest
        }
        for client in latest {
            lanDiscovery.probeIfNeeded(ip: client.ip)
            if client.online {
                lanDiscovery.refreshReverseDNS(ip: client.ip)
            }
        }
    }

    // MARK: - 局域网网关设备分组

    private var lanGatewayDevicesSection: some View {
        let folded = isFolded("lanGatewayDevices")
        let displayed = visibleLANGatewayClients
        let hasOffline = lanGatewayClients.contains { !$0.online }
        return VStack(alignment: .leading, spacing: 12) {
            TileSectionHeader(title: "局域网网关设备", count: displayed.count) {
                HStack(spacing: 4) {
                    if hasOffline {
                        Button {
                            Task {
                                await MergedTunnel.clearOfflineLANGatewayClients()
                                await refreshLANGatewayClients()
                            }
                        } label: {
                            Image(systemName: "trash")
                                .font(.system(size: 12, weight: .medium))
                                .foregroundStyle(.secondary)
                                .frame(width: 22, height: 22)
                                .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .help("清除离线设备记录")
                    }
                    if !displayed.isEmpty {
                        TileFoldButton(folded: folded) {
                            withAnimation(.easeInOut(duration: 0.2)) {
                                if folded {
                                    foldedSections.remove("lanGatewayDevices")
                                } else {
                                    foldedSections.insert("lanGatewayDevices")
                                }
                            }
                        }
                    }
                }
            }

            if displayed.isEmpty {
                Text("暂未检测到通过局域网网关连接的设备。其他设备将网关设为本机 IP 并发起流量后将自动显示。")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                    .padding(.vertical, 8)
            } else {
                TileFlow(minimumCardWidth: minimumCardWidth, folded: folded) {
                    ForEach(displayed) { client in
                        lanGatewayClientCard(client)
                    }
                }
            }
        }
    }

    private func lanGatewayClientDisplayName(_ client: MergedTunnel.LANGatewayClient) -> String {
        if let custom = lanProxyAliases[client.ip]?.trimmingCharacters(in: .whitespacesAndNewlines), !custom.isEmpty {
            return custom
        }
        return Self.preferAutoDeviceName(
            helperDev: allDevices.first(where: { $0.ip == client.ip }),
            helperStore: store,
            discovered: lanDiscovery.infoByIP[client.ip],
            fallbackIP: client.ip
        )
    }

    private func lanGatewayClientDefaultSymbol(_ client: MergedTunnel.LANGatewayClient) -> String {
        if let dev = allDevices.first(where: { $0.ip == client.ip }) {
            return Self.deviceSymbol(for: dev)
        }
        let discovered = lanDiscovery.infoByIP[client.ip]
        let specificModel = discovered?.model.flatMap { Self.isGenericDeviceLabel($0) ? nil : $0 }
        let combined = [lanProxyAliases[client.ip], discovered?.name, specificModel, discovered?.osHint]
            .compactMap { $0 }
            .joined(separator: " ")
            .lowercased()
        if combined.contains("ipad") || combined.contains(".pad") || combined.contains("apad") { return "ipad" }
        if combined.contains("iphone") || combined.contains(".phone") || combined.contains("aphone") || combined.contains("ios") || combined.contains("android") || combined.contains("harmony") { return "iphone" }
        if combined.contains("homepod") { return "homepodmini" }
        if combined.contains("apple tv") || combined.contains("appletv") || combined.contains("cast") { return "appletv" }
        if combined.contains("watch") { return "applewatch" }
        if combined.contains("printer") { return "printer" }
        if combined.contains("macbook") || combined.contains("mbp") { return "laptopcomputer" }
        if combined.contains("mac") || combined.contains("imac") { return "desktopcomputer" }
        if combined.contains("windows") || combined.contains("linux") { return "desktopcomputer" }
        if combined.contains("playstation") || combined.contains("nintendo") { return "gamecontroller" }
        return "desktopcomputer"
    }

    private func lanGatewayClientSymbol(_ client: MergedTunnel.LANGatewayClient) -> String {
        let key = GatewayDeviceIconStore.ipKey(client.ip)
        if let custom = deviceIconStore.icon(forKey: key), !custom.isEmpty {
            return custom
        }
        if let dev = allDevices.first(where: { $0.ip == client.ip }),
           let macCustom = deviceIconStore.icon(forKey: GatewayDeviceIconStore.macKey(dev.mac)), !macCustom.isEmpty {
            return macCustom
        }
        return lanGatewayClientDefaultSymbol(client)
    }

    private func lanGatewayClientCard(_ client: MergedTunnel.LANGatewayClient) -> some View {
        let title = lanGatewayClientDisplayName(client)
        let protoText = client.protocols.isEmpty ? "网关" : client.protocols.joined(separator: " · ")
        let bottomLeft = (title == client.ip) ? protoText : client.ip
        let trafficText: String? = client.totalBytes > 0 ? Self.formatCompactBytes(client.totalBytes) : nil
        let gradient: LinearGradient = client.online ? MetricTileGradient.green : MetricTileGradient.slate
        let iconKey = GatewayDeviceIconStore.ipKey(client.ip)
        let defaultSym = lanGatewayClientDefaultSymbol(client)

        return MetricTileCard(
            icon: lanGatewayClientSymbol(client),
            gradient: gradient,
            title: title,
            titleLineLimit: 1,
            topTrailing: {
                HStack(spacing: 4) {
                    Circle()
                        .fill(client.online ? Color(red: 0.36, green: 0.96, blue: 0.54) : Color.white.opacity(0.55))
                        .frame(width: 6, height: 6)
                    Text(client.online ? (client.activeConnections > 0 ? "在线 · \(client.activeConnections)" : "在线") : "离线")
                        .font(.system(size: 10, weight: .semibold))
                        .foregroundStyle(.white)
                        .lineLimit(1)
                }
                .padding(.horizontal, 6)
                .padding(.vertical, 2)
                .background(.white.opacity(0.22), in: Capsule())
            },
            bottomLeading: {
                MetricTileCaptionText(text: bottomLeft)
            },
            bottomTrailing: {
                if let trafficText {
                    MetricTileUnitText(text: trafficText)
                } else {
                    TileDisclosureArrow()
                }
            }
        )
        .contentShape(RoundedRectangle(cornerRadius: AppCornerRadius.tile, style: .continuous))
        .onTapGesture {
            activeSheet = .lanGatewayClientDetail(client.ip)
        }
        .contextMenu {
            Button("设备详情…") {
                activeSheet = .lanGatewayClientDetail(client.ip)
            }
            Button("备注设备名称…") {
                aliasDraft = lanProxyAliases[client.ip] ?? ""
                renamingLANGatewayClient = client
            }
            Button("自定义图标…") {
                customizingIconKey = iconKey
            }
            Divider()
            Button("复制 IP 地址") {
                copyToPasteboard(client.ip)
            }
            Divider()
            Button("移除记录", role: .destructive) {
                Task {
                    await MergedTunnel.removeLANGatewayClient(ip: client.ip)
                    await refreshLANGatewayClients()
                }
            }
            if !client.online {
                Button("清除全部离线记录") {
                    Task {
                        await MergedTunnel.clearOfflineLANGatewayClients()
                        await refreshLANGatewayClients()
                    }
                }
            }
        }
        .popover(
            isPresented: Binding(
                get: { customizingIconKey == iconKey },
                set: { if !$0 && customizingIconKey == iconKey { customizingIconKey = nil } }
            ),
            arrowEdge: .trailing
        ) {
            DeviceIconPickerPopover(deviceKey: iconKey, defaultIcon: defaultSym)
        }
    }

    @MainActor
    private func refreshLANGatewayClients() async {
        let latest = await MergedTunnel.fetchLANGatewayClients().sorted { lhs, rhs in
            if lhs.online != rhs.online { return lhs.online }
            let lhsIP = Self.ipv4SortKey(lhs.ip)
            let rhsIP = Self.ipv4SortKey(rhs.ip)
            if lhsIP != rhsIP { return lhsIP < rhsIP }
            return lhs.ip < rhs.ip
        }
        if latest != lanGatewayClients {
            lanGatewayClients = latest
        }
        for client in latest {
            lanDiscovery.probeIfNeeded(ip: client.ip)
            if client.online {
                lanDiscovery.refreshReverseDNS(ip: client.ip)
            }
        }
    }

    private static func loadLANProxyAliases() -> [String: String] {
        (UserDefaults.standard.dictionary(forKey: lanProxyAliasesKey) as? [String: String]) ?? [:]
    }

    private func setLANProxyAlias(ip: String, alias: String) {
        let trimmed = alias.trimmingCharacters(in: .whitespacesAndNewlines)
        var next = lanProxyAliases
        if trimmed.isEmpty {
            next.removeValue(forKey: ip)
        } else {
            next[ip] = trimmed
        }
        lanProxyAliases = next
        UserDefaults.standard.set(next, forKey: Self.lanProxyAliasesKey)
    }

    fileprivate static func formatCompactBytes(_ bytes: UInt64) -> String {
        let d = Double(bytes)
        if d < 1024 { return "\(bytes) B" }
        if d < 1024 * 1024 { return String(format: "%.1f KB", d / 1024) }
        if d < 1024 * 1024 * 1024 { return String(format: "%.1f MB", d / (1024 * 1024)) }
        return String(format: "%.2f GB", d / (1024 * 1024 * 1024))
    }

    // MARK: - 第二 / 三 / 四区：DHCP 接管设备与局域网设备卡片

    private var managedDevicesSection: some View {
        let folded = isFolded("managed")
        return VStack(alignment: .leading, spacing: 12) {
            TileSectionHeader(title: "DHCP 接管设备", count: managedDevices.count) {
                HStack(spacing: 4) {
                    if !lanDevices.isEmpty {
                        Menu {
                            ForEach(lanDevices) { dev in
                                let name = store.displayName(for: dev)
                                let detail = dev.ip.isEmpty ? dev.mac : dev.ip
                                Button {
                                    store.setDevicePolicy(
                                        mac: dev.mac,
                                        allowed: true,
                                        staticIP: dev.staticIP
                                    )
                                    toastModel.show(
                                        icon: "checkmark.circle.fill",
                                        tint: .green,
                                        message: "已将「\(name)」添加到 DHCP 接管设备",
                                        duration: 3.0
                                    )
                                } label: {
                                    Text("\(name) (\(detail))")
                                }
                            }
                        } label: {
                            Image(systemName: "plus")
                                .font(.system(size: 13, weight: .medium))
                                .foregroundStyle(.secondary)
                                .frame(width: 22, height: 22)
                                .contentShape(Rectangle())
                        }
                        .menuStyle(.borderlessButton)
                        .menuIndicator(.hidden)
                        .fixedSize()
                        .help("从局域网设备添加到 DHCP 接管设备")
                    }

                    if !managedDevices.isEmpty {
                        TileFoldButton(folded: folded) {
                            withAnimation(.easeInOut(duration: 0.2)) {
                                if folded {
                                    foldedSections.remove("managed")
                                } else {
                                    foldedSections.insert("managed")
                                }
                            }
                        }
                    }
                }
            }

            if managedDevices.isEmpty {
                Text("暂未添加 DHCP 接管设备。可点击右上角「+」或下方设备卡片上的「+」按钮添加。")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                    .padding(.vertical, 8)
            } else {
                TileFlow(minimumCardWidth: minimumCardWidth, folded: folded) {
                    ForEach(managedDevices) { dev in
                        deviceCard(dev)
                    }
                }
            }
        }
    }

    private func devicesSection(
        title: String,
        key: String,
        devices: [DHCPLeaseInfo],
        showEmptyHint: Bool = false
    ) -> some View {
        let folded = isFolded(key)
        return VStack(alignment: .leading, spacing: 12) {
            TileSectionHeader(title: title, count: devices.count) {
                TileFoldButton(folded: folded) {
                    withAnimation(.easeInOut(duration: 0.2)) {
                        if folded {
                            foldedSections.remove(key)
                        } else {
                            foldedSections.insert(key)
                        }
                    }
                }
            }

            if showEmptyHint {
                Text("暂未发现局域网设备。点击右上角刷新扫描局域网，或启用 DHCP 后在设备接入时自动发现。")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                    .padding(.vertical, 8)
            } else {
                TileFlow(minimumCardWidth: minimumCardWidth, folded: folded) {
                    ForEach(devices) { dev in
                        deviceCard(dev)
                    }
                }
            }
        }
    }

    private static let onlineDeviceIndigoGradient = LinearGradient(
        colors: [
            Color(red: 0.34, green: 0.43, blue: 0.82),
            Color(red: 0.22, green: 0.29, blue: 0.68),
        ],
        startPoint: .top,
        endPoint: .bottom
    )

    private func deviceCard(_ dev: DHCPLeaseInfo) -> some View {
        let title = Self.preferAutoDeviceName(
            helperDev: dev,
            helperStore: store,
            discovered: dev.ip.isEmpty ? nil : lanDiscovery.infoByIP[dev.ip],
            fallbackIP: dev.ip.isEmpty ? dev.mac : dev.ip
        )
        let secondaryTag = deviceSecondaryTag(dev, title: title)
        let gradient: LinearGradient = {
            if dev.allowed {
                return dev.online ? MetricTileGradient.teal : MetricTileGradient.slate
            }
            if dev.isRouter == true { return MetricTileGradient.orange }
            if dev.online { return Self.onlineDeviceIndigoGradient }
            return MetricTileGradient.slate
        }()

        let iconKey = GatewayDeviceIconStore.macKey(dev.mac)
        let defaultSym = Self.deviceSymbol(for: dev)
        let activeIcon = deviceIconStore.icon(forKey: iconKey)
            ?? (!dev.ip.isEmpty ? deviceIconStore.icon(forKey: GatewayDeviceIconStore.ipKey(dev.ip)) : nil)
            ?? defaultSym

        return MetricTileCard(
            icon: activeIcon,
            gradient: gradient,
            title: title,
            titleLineLimit: 1,
            topTrailing: {
                if dev.allowed {
                    HStack(spacing: 4) {
                        Circle()
                            .fill(dev.online ? Color(red: 0.36, green: 0.96, blue: 0.54) : Color.white.opacity(0.55))
                            .frame(width: 6, height: 6)
                        Text(dev.online ? (dev.staticBound ? "在线 · 静态" : "在线") : "离线")
                            .font(.system(size: 10, weight: .semibold))
                            .foregroundStyle(.white)
                            .lineLimit(1)
                    }
                    .padding(.horizontal, 6)
                    .padding(.vertical, 2)
                    .background(.white.opacity(0.22), in: Capsule())
                } else if dev.isRouter == true {
                    TileCaptionTag(text: "主路由器")
                } else if let secondaryTag {
                    MetricTileUnitText(text: secondaryTag)
                }
            },
            bottomLeading: {
                MetricTileCaptionText(text: dev.ip.isEmpty ? dev.mac : dev.ip)
            },
            bottomTrailing: {
                if !dev.allowed {
                    Button {
                        store.setDevicePolicy(
                            mac: dev.mac,
                            allowed: true,
                            staticIP: dev.staticIP
                        )
                        toastModel.show(
                            icon: "checkmark.circle.fill",
                            tint: .green,
                            message: "已将「\(title)」添加到 DHCP 接管设备",
                            duration: 3.0
                        )
                    } label: {
                        Image(systemName: "plus.circle.fill")
                            .font(.system(size: 16, weight: .semibold))
                            .foregroundStyle(.white.opacity(0.92))
                            .frame(width: 18, height: 18)
                            .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .help("添加到 DHCP 接管设备")
                } else if dhcp.mode != .global {
                    Button {
                        store.setDevicePolicy(
                            mac: dev.mac,
                            allowed: false,
                            staticIP: dev.staticIP
                        )
                        toastModel.show(
                            icon: "minus.circle.fill",
                            tint: .secondary,
                            message: "已将「\(title)」移出 DHCP 接管设备",
                            duration: 3.0
                        )
                    } label: {
                        Image(systemName: "minus.circle.fill")
                            .font(.system(size: 16, weight: .semibold))
                            .foregroundStyle(.white.opacity(0.85))
                            .frame(width: 18, height: 18)
                            .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .help("移出 DHCP 接管设备")
                } else {
                    TileDisclosureArrow()
                }
            }
        )
        .contentShape(RoundedRectangle(cornerRadius: AppCornerRadius.tile, style: .continuous))
        .onTapGesture {
            activeSheet = .deviceDetail(dev.mac)
        }
        .contextMenu {
            Button(dev.allowed ? "移出 DHCP 接管设备" : "添加到 DHCP 接管设备") {
                store.setDevicePolicy(
                    mac: dev.mac,
                    allowed: !dev.allowed,
                    staticIP: dev.staticIP
                )
            }
            Button("设备详情与设置…") {
                activeSheet = .deviceDetail(dev.mac)
            }
            Button("备注设备名称…") {
                aliasDraft = store.deviceAliases[dev.mac.lowercased()] ?? ""
                renamingDevice = dev
            }
            Button("自定义图标…") {
                customizingIconKey = iconKey
            }
            Divider()
            if !dev.ip.isEmpty {
                Button("复制 IP 地址") {
                    copyToPasteboard(dev.ip)
                }
            }
            Button("复制 MAC 地址") {
                copyToPasteboard(dev.mac)
            }
        }
        .popover(
            isPresented: Binding(
                get: { customizingIconKey == iconKey },
                set: { if !$0 && customizingIconKey == iconKey { customizingIconKey = nil } }
            ),
            arrowEdge: .trailing
        ) {
            DeviceIconPickerPopover(deviceKey: iconKey, defaultIcon: defaultSym)
        }
    }

    private func deviceSecondaryTag(_ dev: DHCPLeaseInfo, title: String) -> String? {
        if let model = dev.model, !model.isEmpty, model != title {
            return model
        }
        if let vendor = dev.vendor, !vendor.isEmpty, !title.contains(vendor) {
            return vendor
        }
        if let os = dev.osHint, !os.isEmpty, !title.contains(os) {
            return os
        }
        if dev.isPrivateMAC == true && dev.hostname.isEmpty && (dev.model?.isEmpty ?? true) {
            return "隐私 MAC"
        }
        return nil
    }

    private func isFolded(_ key: String) -> Bool {
        foldedSections.contains(key)
    }

    // MARK: - 配置与详情 Sheet

    private var gatewaySettingsSheet: some View {
        VStack(spacing: 0) {
            Form {
                Section {
                    Toggle(isOn: Binding(
                        get: { status.gatewayActive },
                        set: { toggleGateway($0) }
                    )) {
                        HStack(spacing: 8) {
                            Text("启用局域网网关（旁路由）")
                            gatewayStatusBadge
                        }
                    }
                    .disabled(store.isApplying)

                    if !status.availableInterfaces.isEmpty {
                        Picker("物理网卡", selection: Binding(
                            get: { effectiveInterfaceName },
                            set: { newIface in
                                guard newIface != selectedInterface else { return }
                                selectedInterface = newIface
                                guard status.gatewayActive, !newIface.isEmpty else { return }
                                let cfg = GatewayConfigPayload(
                                    enabled: true,
                                    interfaceName: newIface,
                                    dnsEnabled: dnsEnabled
                                )
                                store.applyGatewayConfig(cfg)
                            }
                        )) {
                            ForEach(status.availableInterfaces) { iface in
                                Text(iface.isPrimary ? "\(iface.displayName) · 推荐" : iface.displayName)
                                    .tag(iface.name)
                            }
                        }
                        .disabled(store.isApplying)
                    }

                    Toggle(isOn: Binding(
                        get: { dnsEnabled },
                        set: { newVal in
                            guard newVal != dnsEnabled else { return }
                            dnsEnabled = newVal
                            guard status.gatewayActive else { return }
                            let cfg = GatewayConfigPayload(
                                enabled: true,
                                interfaceName: effectiveInterfaceName,
                                dnsEnabled: newVal
                            )
                            store.applyGatewayConfig(cfg)
                        }
                    )) {
                        HStack(spacing: 8) {
                            Text("局域网 DNS 代理")
                            if status.dnsActive && status.degradedToDirect {
                                Text("已降级直连")
                                    .font(.system(size: 10.5, weight: .medium))
                                    .foregroundStyle(.orange)
                                    .padding(.horizontal, 7)
                                    .padding(.vertical, 2)
                                    .background(Color.orange.opacity(0.14), in: Capsule())
                            }
                        }
                    }
                    .disabled(store.isApplying)

                    LabeledContent("局域网网段") {
                        Text(status.subnetCIDR.isEmpty ? "—" : status.subnetCIDR)
                            .font(.system(.body, design: .monospaced))
                            .textSelection(.enabled)
                    }

                    if let err = store.lastActionError ?? status.lastError, !err.isEmpty {
                        HStack(spacing: 6) {
                            Image(systemName: "exclamationmark.triangle.fill")
                                .foregroundStyle(.red)
                            Text(err)
                                .font(.caption)
                                .foregroundStyle(.red)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }
                } header: {
                    Text("局域网网关")
                } footer: {
                    Text("开启后，同局域网设备可将网关设为本机以共享代理；Flame 断开或 Mac 休眠时自动降级直连，避免断网。")
                }

                let ipText = status.lanIP.isEmpty ? "<本机局域网 IP>" : status.lanIP
                Section {
                    Text("未开启 DHCP 时，也可在 iPhone / iPad / 电视的 Wi-Fi 设置中将 IPv4 改为手动并填写：")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                    LabeledContent("路由器 / 网关") {
                        Text(ipText)
                            .font(.system(.callout, design: .monospaced))
                            .textSelection(.enabled)
                    }
                    LabeledContent("DNS 服务器") {
                        Text(ipText)
                            .font(.system(.callout, design: .monospaced))
                            .textSelection(.enabled)
                    }
                    LabeledContent("子网掩码") {
                        Text(status.subnetMask.isEmpty ? "255.255.255.0" : status.subnetMask)
                            .font(.system(.callout, design: .monospaced))
                    }
                } header: {
                    Text("其他设备手动配置指引")
                } footer: {
                    Text("提示：若主路由器开启了 IPv6，设备可能优先走 IPv6 绕过 IPv4 旁路由；如需全部流量经 Flame 代理，建议在主路由器关闭局域网 IPv6。")
                }
            }
            .formStyle(.grouped)

            Divider()

            HStack {
                if !status.lanIP.isEmpty {
                    Button("复制本机 IP") {
                        copyToPasteboard(status.lanIP)
                    }
                }
                Spacer()
                Button("完成") {
                    activeSheet = nil
                }
                .keyboardShortcut(.defaultAction)
                .buttonStyle(.borderedProminent)
            }
            .padding(14)
        }
        .frame(width: 480, height: 490)
    }

    private var dhcpSettingsSheet: some View {
        VStack(spacing: 0) {
            HStack(spacing: 8) {
                Text("DHCP 设置")
                    .font(.headline)
                Spacer()
                Button {
                    showDHCPGuidePopover.toggle()
                } label: {
                    Image(systemName: "exclamationmark.circle")
                        .font(.system(size: 16, weight: .medium))
                        .foregroundStyle(.secondary)
                }
                .buttonStyle(.plain)
                .help("配置方法与注意事项")
                .popover(isPresented: $showDHCPGuidePopover, arrowEdge: .bottom) {
                    dhcpGuidePopoverContent
                }
            }
            .padding(.horizontal, 18)
            .padding(.top, 14)
            .padding(.bottom, 10)

            Divider()

            Form {
                Section {
                    Toggle(isOn: Binding(
                        get: { dhcp.running },
                        set: { wantOn in
                            if wantOn {
                                applyCurrentDHCPConfig(enabled: true)
                            } else {
                                store.stopDHCP()
                            }
                        }
                    )) {
                        HStack(spacing: 8) {
                            Text("启用 DHCP 服务器")
                            if dhcp.running {
                                Text("运行中")
                                    .font(.system(size: 10.5, weight: .medium))
                                    .foregroundStyle(.green)
                                    .padding(.horizontal, 7)
                                    .padding(.vertical, 2)
                                    .background(Color.green.opacity(0.14), in: Capsule())
                            }
                        }
                    }
                    .disabled(store.isApplying || !status.gatewayActive)

                    Picker("设备接管模式", selection: $dhcpMode) {
                        ForEach(DHCPMode.allCases, id: \.self) { m in
                            Text(m.title).tag(m)
                        }
                    }

                    TextField("起始 IP", text: $poolStart, prompt: Text("如 192.168.77.201"))
                        .font(.system(.body, design: .monospaced))

                    TextField("结束 IP", text: $poolEnd, prompt: Text("如 192.168.77.250"))
                        .font(.system(.body, design: .monospaced))

                    HStack(spacing: 8) {
                        TextField("默认租约时长", text: $leaseMinutesText, prompt: Text("默认 30"))
                            .font(.system(.body, design: .monospaced))
                        Text("分钟")
                            .foregroundStyle(.secondary)
                        Stepper("", value: Binding(
                            get: { parsedLeaseMinutes },
                            set: { leaseMinutesText = "\($0)" }
                        ), in: parsedMinLeaseMinutes...parsedMaxLeaseMinutes, step: 5)
                        .labelsHidden()
                    }

                    if dhcp.conflictDetected {
                        HStack(alignment: .top, spacing: 6) {
                            Image(systemName: "exclamationmark.triangle.fill")
                                .foregroundStyle(.orange)
                            Text("检测到局域网内已有其他 DHCP 服务器（\(dhcp.conflictServerIP ?? "未知")）。白名单模式下可与之共存；若使用全局接管模式，请先关闭主路由器的 DHCP 服务。")
                                .font(.caption)
                                .foregroundStyle(.orange)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }

                    if let dhcpErr = dhcp.lastError, !dhcpErr.isEmpty {
                        Text(dhcpErr)
                            .font(.caption)
                            .foregroundStyle(.red)
                    }
                } header: {
                    Text("DHCP 服务器")
                } footer: {
                    Text("已分配静态 IP 的设备会自动从动态池排除；建议双 DHCP 场景设 15–30 分钟，单 DHCP 常驻可设 720 分钟（12 小时）。")
                }

                Section {
                    HStack(spacing: 8) {
                        TextField("最短租约时长", text: $minLeaseMinutesText, prompt: Text("默认 5"))
                            .font(.system(.body, design: .monospaced))
                        Text("分钟")
                            .foregroundStyle(.secondary)
                        Stepper("", value: Binding(
                            get: { parsedMinLeaseMinutes },
                            set: { minLeaseMinutesText = "\($0)" }
                        ), in: 1...1440, step: 5)
                        .labelsHidden()
                    }

                    HStack(spacing: 8) {
                        TextField("最长租约时长", text: $maxLeaseMinutesText, prompt: Text("默认 1440"))
                            .font(.system(.body, design: .monospaced))
                        Text("分钟")
                            .foregroundStyle(.secondary)
                        Stepper("", value: Binding(
                            get: { parsedMaxLeaseMinutes },
                            set: { maxLeaseMinutesText = "\($0)" }
                        ), in: parsedMinLeaseMinutes...10080, step: 60)
                        .labelsHidden()
                    }

                    Toggle("单客户端仅保留一条租约", isOn: $oneLeasePerClient)
                    Toggle("分配前检测 IP 冲突", isOn: $pingCheck)
                } header: {
                    Text("高级租约与冲突检测")
                } footer: {
                    Text("设备主动申请租期时，会自动限制在最短与最长租约之间；冲突检测直接比对本机 ARP 表，不影响分配速度。")
                }

                Section("接管模式说明") {
                    modeGuideRow(
                        title: "白名单模式（推荐）",
                        detail: "默认不接管新设备，仅接管手动添加到「DHCP 接管设备」的设备，可与主路由 DHCP 安全共存。"
                    )
                    modeGuideRow(
                        title: "排除名单模式",
                        detail: "默认接管除已排除外的全部设备；若主路由未关闭 DHCP，可能与主路由抢答。"
                    )
                    modeGuideRow(
                        title: "全局接管模式",
                        detail: "接管局域网内所有设备（无视单台设备开关），开启前请先关闭主路由器的 DHCP 服务。"
                    )
                }
            }
            .formStyle(.grouped)

            Divider()

            HStack {
                Spacer()
                if dhcp.running {
                    Button("关闭") {
                        activeSheet = nil
                    }
                    .keyboardShortcut(.cancelAction)

                    Button("应用配置") {
                        applyCurrentDHCPConfig(enabled: true)
                        activeSheet = nil
                    }
                    .keyboardShortcut(.defaultAction)
                    .buttonStyle(.borderedProminent)
                    .disabled(store.isApplying)
                } else {
                    Button("完成") {
                        activeSheet = nil
                    }
                    .keyboardShortcut(.defaultAction)
                    .buttonStyle(.borderedProminent)
                }
            }
            .padding(14)
        }
        .frame(width: 520, height: 600)
    }

    private var dhcpGuidePopoverContent: some View {
        let lanIP = status.lanIP.isEmpty ? "192.168.1.2" : status.lanIP
        let samplePrefix: String = {
            let parts = lanIP.split(separator: ".")
            return parts.count == 4 ? "\(parts[0]).\(parts[1]).\(parts[2])" : "192.168.1"
        }()
        return ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                VStack(alignment: .leading, spacing: 6) {
                    Text("1. 前置准备")
                        .font(.subheadline.weight(.semibold))
                    guideBullet(title: "有线连接", body: "建议 Mac 通过网线连接主路由 LAN 口，避免 Wi-Fi 波动影响网关稳定性。")
                    guideBullet(title: "静态 IP", body: "给 Mac 配置同网段静态 IP（例如主路由 \(samplePrefix).1，Mac 设为 \(lanIP)），避免地址变动。")
                    guideBullet(title: "关闭主路由 DHCP（推荐）", body: "登录主路由后台关闭 LAN 口 DHCP 服务（保留 Wi-Fi 与上网功能），防止同一网段出现多个 DHCP 服务器冲突。")
                }

                Divider()

                VStack(alignment: .leading, spacing: 6) {
                    Text("2. 开启 Flame DHCP 与网关模式")
                        .font(.subheadline.weight(.semibold))
                    guideStep(1, "先在「局域网网关」中开启旁路由网关与局域网 DNS 代理，选择 Mac 对应的物理网卡。")
                    guideStep(2, "打开「DHCP 设置」，启用 DHCP 服务器并填写动态 IP 地址池范围（例如 \(samplePrefix).201 到 \(samplePrefix).250）；已分配的静态 IP 会自动排除。")
                    guideStep(3, "按需选择接管模式：单 DHCP 环境可选「排除名单 / 全局接管」；保留主路由 DHCP 时选「白名单模式」，并在设备列表中添加需要接管的设备。")
                }

                Divider()

                VStack(alignment: .leading, spacing: 6) {
                    Text("3. 常见注意事项与局限性")
                        .font(.subheadline.weight(.semibold))
                    guideBullet(title: "主路由未关 DHCP 的局限", body: "双 DHCP 共存时，设备重连或续租阶段主路由仍可能抢先响应，把网关和 DNS 改回主路由；且服务器无法主动推送改配。若无法修改主路由，建议把主路由池与 Flame 错开，或干脆关闭 DHCP，仅用网关模式在目标设备手动填一次路由器/DNS（\(lanIP)）。")
                    guideBullet(title: "IPv6 旁路", body: "若主路由开启了 IPv6，手机/电脑可能优先走 IPv6 绕过 IPv4 旁路由；如需全部流量经 Flame 代理，建议在主路由关闭局域网 IPv6。")
                    guideBullet(title: "DNS 指向", body: "被接管设备通常无需手动改 DNS；Flame 网关会自动把局域网 \(lanIP):53 转发至内置 Fake-IP DNS（198.18.0.2）。")
                    guideBullet(title: "退出 / 休眠影响", body: "Mac 休眠、关机或退出 Flame 后，若关闭了主路由 DHCP，新接入设备将无法获取 IP；已接管设备在 Flame 断开时会由看门狗自动降级直连防断网。")
                }
            }
            .padding(16)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .frame(width: 440, height: 460)
    }

    private func guideBullet(title: String, body: String) -> some View {
        HStack(alignment: .top, spacing: 6) {
            Text("•")
                .font(.caption.weight(.bold))
                .foregroundStyle(.secondary)
            (Text(title + "：").font(.caption.weight(.semibold)) + Text(body).font(.caption).foregroundStyle(.secondary))
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    private func guideStep(_ index: Int, _ body: String) -> some View {
        HStack(alignment: .top, spacing: 6) {
            Text("\(index).")
                .font(.caption.weight(.semibold))
                .foregroundStyle(.secondary)
                .frame(width: 14, alignment: .trailing)
            Text(body)
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    private func modeGuideRow(title: String, detail: String) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(title)
                .font(.callout.weight(.medium))
            Text(detail)
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
        .padding(.vertical, 2)
    }

    private var gatewayStatusBadge: some View {
        let (title, color): (String, Color) = {
            if !status.gatewayActive { return ("已停用", .secondary) }
            if status.degradedToDirect { return ("已降级直连", .orange) }
            if status.neHealthy { return ("正常代理", .green) }
            return ("等待 VPN", .orange)
        }()
        return HStack(spacing: 4) {
            Circle().fill(color).frame(width: 6, height: 6)
            Text(title)
                .font(.system(size: 10.5, weight: .medium))
                .foregroundStyle(color == .secondary ? .secondary : color)
        }
        .padding(.horizontal, 7)
        .padding(.vertical, 2)
        .background(color.opacity(0.14), in: Capsule())
    }

    // MARK: - 状态同步与操作

    private func syncInitialFields() {
        if selectedInterface.isEmpty {
            if !status.interfaceName.isEmpty {
                selectedInterface = status.interfaceName
            } else if let first = status.availableInterfaces.first(where: \.isPrimary)?.name
                        ?? status.availableInterfaces.first?.name {
                selectedInterface = first
            }
        }
        if status.gatewayActive {
            dnsEnabled = status.dnsActive
        }
        syncDHCPFieldsFromServer()
        prefillDefaultPoolIfNeeded()
    }

    private var parsedMinLeaseMinutes: Int {
        let raw = Int(minLeaseMinutesText.trimmingCharacters(in: .whitespacesAndNewlines)) ?? 5
        return max(1, min(1440, raw))
    }

    private var parsedMaxLeaseMinutes: Int {
        let raw = Int(maxLeaseMinutesText.trimmingCharacters(in: .whitespacesAndNewlines)) ?? 1440
        return max(parsedMinLeaseMinutes, min(10080, raw))
    }

    private var parsedLeaseMinutes: Int {
        let raw = Int(leaseMinutesText.trimmingCharacters(in: .whitespacesAndNewlines)) ?? 30
        return max(parsedMinLeaseMinutes, min(parsedMaxLeaseMinutes, raw))
    }

    private func syncDHCPFieldsFromServer() {
        if dhcp.running {
            dhcpMode = dhcp.mode
            if !dhcp.poolStart.isEmpty { poolStart = dhcp.poolStart }
            if !dhcp.poolEnd.isEmpty { poolEnd = dhcp.poolEnd }
            if let minSecs = dhcp.minLeaseSeconds, minSecs >= 60 {
                minLeaseMinutesText = "\(max(1, min(1440, Int(minSecs / 60))))"
            }
            if let maxSecs = dhcp.maxLeaseSeconds, maxSecs >= 60 {
                maxLeaseMinutesText = "\(max(1, min(10080, Int(maxSecs / 60))))"
            }
            if dhcp.leaseSeconds >= 60 {
                leaseMinutesText = "\(max(1, min(10080, Int(dhcp.leaseSeconds / 60))))"
            }
            if let oneLease = dhcp.oneLeasePerClient {
                oneLeasePerClient = oneLease
            }
            if let pingChk = dhcp.pingCheck {
                pingCheck = pingChk
            }
        }
    }

    private func prefillDefaultPoolIfNeeded() {
        guard poolStart.isEmpty || poolEnd.isEmpty else { return }
        let ip = status.lanIP
        let parts = ip.split(separator: ".")
        guard parts.count == 4 else { return }
        let prefix = "\(parts[0]).\(parts[1]).\(parts[2])"
        if poolStart.isEmpty { poolStart = "\(prefix).201" }
        if poolEnd.isEmpty { poolEnd = "\(prefix).250" }
    }

    private func toggleGateway(_ wantOn: Bool) {
        if wantOn {
            let cfg = GatewayConfigPayload(
                enabled: true,
                interfaceName: effectiveInterfaceName,
                dnsEnabled: dnsEnabled
            )
            store.applyGatewayConfig(cfg)
        } else {
            store.stopGateway()
        }
    }

    private func applyCurrentDHCPConfig(enabled: Bool) {
        prefillDefaultPoolIfNeeded()
        let minMins = parsedMinLeaseMinutes
        let maxMins = max(minMins, parsedMaxLeaseMinutes)
        let defMins = max(minMins, min(maxMins, parsedLeaseMinutes))
        let cfg = DHCPConfigPayload(
            enabled: enabled,
            interfaceName: effectiveInterfaceName,
            mode: dhcpMode,
            poolStart: poolStart.trimmingCharacters(in: .whitespacesAndNewlines),
            poolEnd: poolEnd.trimmingCharacters(in: .whitespacesAndNewlines),
            leaseSeconds: UInt32(defMins * 60),
            minLeaseSeconds: UInt32(minMins * 60),
            maxLeaseSeconds: UInt32(maxMins * 60),
            oneLeasePerClient: oneLeasePerClient,
            pingCheck: pingCheck
        )
        store.applyDHCPConfig(cfg)
    }

    private func copyToPasteboard(_ text: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
    }

    // MARK: - 设备图标映射（供请求页等外部调用复用）

    static func deviceSymbol(for dev: DHCPLeaseInfo) -> String {
        if dev.isRouter == true { return "wifi.router" }
        let specificModel = dev.model.flatMap { isGenericDeviceLabel($0) ? nil : $0 }
        let combined = [specificModel, dev.hostname, dev.osHint, dev.vendor]
            .compactMap { $0 }
            .joined(separator: " ")
            .lowercased()
        if combined.contains("ipad") { return "ipad" }
        if combined.contains("iphone") || combined.contains("ios") || combined.contains("aphone") { return "iphone" }
        if combined.contains("macbook") || combined.contains("mbp") { return "laptopcomputer" }
        if combined.contains("mac") || combined.contains("imac") { return "desktopcomputer" }
        if combined.contains("apple tv") || combined.contains("appletv") || combined.contains("tv") || combined.contains("cast") {
            return "appletv"
        }
        if combined.contains("homepod") { return "homepodmini" }
        if combined.contains("watch") { return "applewatch" }
        if combined.contains("printer") { return "printer" }
        if combined.contains("synology") || combined.contains("qnap") || combined.contains("nas") {
            return "externaldrive.connected.to.line.below"
        }
        if combined.contains("android") || combined.contains("harmony") || combined.contains("pixel") || combined.contains("小米") ||
            combined.contains("华为") || combined.contains("oppo") || combined.contains("oneplus") ||
            combined.contains("vivo") || combined.contains("三星") || combined.contains("xiaomi") ||
            combined.contains("huawei") || combined.contains("iqoo") || combined.contains("aln-") {
            return "iphone"
        }
        if combined.contains("apple") { return "iphone" }
        if dev.isPrivateMAC == true { return "iphone.gen3" }
        return "desktopcomputer"
    }

    static func deviceSymbol(for hostname: String) -> String {
        let lower = hostname.lowercased()
        if lower.contains("iphone") { return "iphone" }
        if lower.contains("ipad") { return "ipad" }
        if lower.contains("mac") || lower.contains("imac") || lower.contains("mbp") { return "laptopcomputer" }
        if lower.contains("apple-tv") || lower.contains("appletv") || lower.contains("tv") { return "appletv" }
        if lower.contains("watch") { return "applewatch" }
        if lower.contains("android") || lower.contains("pixel") || lower.contains("xiaomi") || lower.contains("huawei") {
            return "smartphone"
        }
        return "desktopcomputer"
    }
}

// MARK: - 液态玻璃悬浮提示

@MainActor
private final class GatewayToastModel: ObservableObject {
    static let shared = GatewayToastModel()

    struct Toast: Equatable {
        let id = UUID()
        let icon: String
        let tint: Color
        let message: String
    }

    @Published var toast: Toast?
    private var dismissWork: DispatchWorkItem?

    func show(icon: String, tint: Color, message: String, duration: TimeInterval = 5.0) {
        dismissWork?.cancel()
        let next = Toast(icon: icon, tint: tint, message: message)
        toast = next
        let work = DispatchWorkItem { [weak self] in
            guard let self, self.toast?.id == next.id else { return }
            self.toast = nil
        }
        dismissWork = work
        DispatchQueue.main.asyncAfter(deadline: .now() + duration, execute: work)
    }

    func cancel() {
        dismissWork?.cancel()
        dismissWork = nil
    }
}

private struct GatewayToastOverlay: View {
    @ObservedObject var model: GatewayToastModel

    var body: some View {
        Group {
            if let toast = model.toast {
                HStack(alignment: .center, spacing: 8) {
                    Image(systemName: toast.icon)
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundStyle(toast.tint)
                    Text(toast.message)
                        .font(.system(size: 12, weight: .medium))
                        .foregroundStyle(.primary)
                        .lineLimit(2)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .padding(.horizontal, 14)
                .padding(.vertical, 9)
                .glassEffect(.regular, in: RoundedRectangle(cornerRadius: 16, style: .continuous))
                .shadow(color: .black.opacity(0.12), radius: 10, y: 4)
                .padding(.top, 10)
                .padding(.horizontal, 20)
                .transition(.move(edge: .top).combined(with: .opacity))
            }
        }
        .animation(.spring(duration: 0.32, bounce: 0.15), value: model.toast)
        .allowsHitTesting(false)
    }
}

// MARK: - 网关与 DHCP 带开关控制卡片

private struct GatewayServiceTileCard: View {
    let icon: String
    let headerTitle: String
    let gradient: LinearGradient
    let title: String
    let subtitle: String
    @Binding var isOn: Bool
    let toggleDisabled: Bool
    let toggleTint: Color

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(alignment: .center, spacing: 6) {
                Image(systemName: icon)
                    .font(.system(size: 18, weight: .semibold))
                    .foregroundStyle(.white)
                    .frame(width: 22, height: 22)

                Text(headerTitle)
                    .font(.system(size: 13, weight: .semibold))
                    .foregroundStyle(.white.opacity(0.92))
                    .lineLimit(1)

                Spacer(minLength: 6)

                Toggle("", isOn: $isOn)
                    .labelsHidden()
                    .toggleStyle(.switch)
                    .controlSize(.small)
                    .tint(toggleTint)
                    .disabled(toggleDisabled)
                    .opacity(toggleDisabled ? 0.45 : 1.0)
            }
            .frame(height: 22)

            Spacer(minLength: 12)

            Text(title)
                .font(.system(size: 17, weight: .bold))
                .foregroundStyle(.white)
                .lineLimit(2)
                .truncationMode(.tail)
                .frame(maxWidth: .infinity, alignment: .leading)

            HStack(spacing: 6) {
                MetricTileCaptionText(text: subtitle)
                    .frame(maxWidth: .infinity, alignment: .leading)
                TileDisclosureArrow()
                    .fixedSize()
            }
            .frame(height: 16)
            .padding(.top, 4)
        }
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .environment(\.colorScheme, .dark)
        .background {
            RoundedRectangle(cornerRadius: AppCornerRadius.tile, style: .continuous)
                .fill(gradient)
        }
    }
}

// MARK: - 设备详情与接管 Sheet

private struct GatewayDeviceDetailSheet: View {
    let mac: String
    @ObservedObject var store: HelperGatewayStore
    let onClose: () -> Void

    @ObservedObject private var deviceIconStore = GatewayDeviceIconStore.shared
    @State private var aliasDraft: String = ""
    @State private var staticIPDraft: String = ""
    @State private var showIconPicker: Bool = false

    private var device: DHCPLeaseInfo? {
        let target = mac.lowercased()
        return (store.dhcpLeases.leases + store.dhcpLeases.discoveredDevices)
            .first { $0.mac.lowercased() == target }
    }

    var body: some View {
        VStack(spacing: 0) {
            if let dev = device {
                let iconKey = GatewayDeviceIconStore.macKey(dev.mac)
                let defaultSym = GatewayPane.deviceSymbol(for: dev)
                let activeIcon = deviceIconStore.icon(forKey: iconKey) ?? defaultSym
                Form {
                    Section {
                        HStack(spacing: 12) {
                            Button {
                                showIconPicker = true
                            } label: {
                                Image(systemName: activeIcon)
                                    .font(.system(size: 24, weight: .semibold))
                                    .foregroundStyle(dev.allowed ? Color.green : Color.accentColor)
                                    .frame(width: 34, height: 34)
                                    .contentShape(Rectangle())
                            }
                            .buttonStyle(.plain)
                            .help("点击自定义设备图标")
                            VStack(alignment: .leading, spacing: 3) {
                                Text(store.displayName(for: dev))
                                    .font(.headline)
                                Text("\(dev.ip.isEmpty ? "未分配 IP" : dev.ip) · \(dev.mac)")
                                    .font(.system(.caption, design: .monospaced))
                                    .foregroundStyle(.secondary)
                                    .textSelection(.enabled)
                            }
                            Spacer()
                        }
                        .padding(.vertical, 4)

                        Toggle("接管此设备流量", isOn: Binding(
                            get: { dev.allowed },
                            set: { newAllowed in
                                store.setDevicePolicy(
                                    mac: dev.mac,
                                    allowed: newAllowed,
                                    staticIP: dev.staticIP
                                )
                            }
                        ))
                        .disabled(store.isApplying)
                    }

                    Section("识别信息") {
                        if dev.allowed {
                            LabeledContent("状态") {
                                Text(dev.online ? "在线" : "离线")
                                    .foregroundStyle(dev.online ? .green : .secondary)
                            }
                        }
                        if !dev.hostname.isEmpty {
                            LabeledContent("主机名", value: dev.hostname)
                        }
                        if let model = dev.model, !model.isEmpty {
                            LabeledContent("设备型号", value: model)
                        }
                        if let vendor = dev.vendor, !vendor.isEmpty {
                            LabeledContent("厂商", value: vendor)
                        }
                        if let os = dev.osHint, !os.isEmpty {
                            LabeledContent("系统", value: os)
                        }
                        if dev.isPrivateMAC == true {
                            LabeledContent("MAC 类型", value: "隐私随机 MAC")
                        }
                    }

                    Section("自定义设置") {
                        LabeledContent("设备图标") {
                            HStack(spacing: 8) {
                                Image(systemName: activeIcon)
                                    .font(.system(size: 16, weight: .medium))
                                    .foregroundStyle(.primary)
                                    .frame(width: 22, height: 22)
                                Button("选择图标…") {
                                    showIconPicker = true
                                }
                                .popover(isPresented: $showIconPicker, arrowEdge: .trailing) {
                                    DeviceIconPickerPopover(deviceKey: iconKey, defaultIcon: defaultSym)
                                }
                            }
                        }

                        HStack {
                            TextField("备注名称", text: $aliasDraft, prompt: Text("留空恢复自动识别"))
                            Button("保存") {
                                store.setDeviceAlias(mac: dev.mac, alias: aliasDraft)
                            }
                        }

                        HStack {
                            TextField("静态 IP", text: $staticIPDraft, prompt: Text("可选，如 192.168.77.88"))
                                .font(.system(.body, design: .monospaced))
                            Button("应用") {
                                let trimmed = staticIPDraft.trimmingCharacters(in: .whitespacesAndNewlines)
                                store.setDevicePolicy(
                                    mac: dev.mac,
                                    allowed: dev.allowed,
                                    staticIP: trimmed.isEmpty ? nil : trimmed
                                )
                            }
                            .disabled(store.isApplying)
                        }
                    }
                }
                .formStyle(.grouped)
                .onAppear {
                    aliasDraft = store.deviceAliases[dev.mac.lowercased()] ?? ""
                    staticIPDraft = dev.staticIP ?? ""
                }
            } else {
                Text("设备信息已过期")
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            }

            Divider()

            HStack {
                Spacer()
                Button("完成", action: onClose)
                    .keyboardShortcut(.defaultAction)
                    .buttonStyle(.borderedProminent)
            }
            .padding(14)
        }
        .frame(width: 440, height: 420)
    }
}

// MARK: - 局域网代理共享设置 Sheet（纯沙盒可用）

private struct GatewayLANProxySettingsSheet: View {
    let lanAddresses: [(interface: String, ip: String)]
    let onSaved: () -> Void
    let onClose: () -> Void

    @ObservedObject private var profileStore = ProfileStore.shared
    @State private var allowLAN = MergedTunnel.shared.localProxyConfig.allowLAN
    @State private var mitmExternal = MergedTunnel.shared.localProxyConfig.mitmExternal
    @State private var httpPortText = String(MergedTunnel.shared.localProxyConfig.httpPort)
    @State private var socksPortText = String(MergedTunnel.shared.localProxyConfig.socksPort)
    @State private var username = MergedTunnel.shared.localProxyConfig.username
    @State private var password = MergedTunnel.shared.localProxyConfig.password
    @State private var error: String? = nil
    @State private var copiedIP: String? = nil
    @State private var showCAQR = false

    private var readOnly: Bool { profileStore.activeIsSubscription }

    var body: some View {
        VStack(spacing: 0) {
            Form {
                Section {
                    Toggle("允许局域网设备连接", isOn: $allowLAN)
                        .disabled(readOnly)

                    if lanAddresses.isEmpty {
                        LabeledContent("本机局域网 IP") {
                            Text("未获取到")
                                .foregroundStyle(.secondary)
                        }
                    } else {
                        ForEach(lanAddresses, id: \.ip) { item in
                            LabeledContent(lanAddresses.count == 1 ? "本机局域网 IP" : "局域网 IP (\(item.interface))") {
                                HStack(spacing: 6) {
                                    Text(item.ip)
                                        .font(.system(.body, design: .monospaced))
                                        .textSelection(.enabled)
                                    Button {
                                        NSPasteboard.general.clearContents()
                                        NSPasteboard.general.setString(item.ip, forType: .string)
                                        copiedIP = item.ip
                                        DispatchQueue.main.asyncAfter(deadline: .now() + 2.0) {
                                            if copiedIP == item.ip { copiedIP = nil }
                                        }
                                    } label: {
                                        Image(systemName: copiedIP == item.ip ? "checkmark" : "doc.on.doc")
                                            .font(.system(size: 11, weight: .semibold))
                                            .foregroundStyle(copiedIP == item.ip ? Color.green : Color.secondary)
                                    }
                                    .buttonStyle(.plain)
                                    .help("复制 \(item.ip)")
                                }
                            }
                        }
                    }

                    TextField("HTTP 代理端口", text: $httpPortText, prompt: Text("如 6152"))
                        .font(.system(.body, design: .monospaced))
                        .disabled(readOnly)

                    TextField("SOCKS5 代理端口", text: $socksPortText, prompt: Text("如 6153"))
                        .font(.system(.body, design: .monospaced))
                        .disabled(readOnly)

                    if allowLAN {
                        TextField("用户名", text: $username, prompt: Text("可选"))
                            .disabled(readOnly)

                        SecureField("密码", text: $password, prompt: Text("可选"))
                            .disabled(readOnly)
                    }

                    if readOnly {
                        Text("当前为订阅配置（只读），如需修改请切换到本地配置。")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    if let error, !error.isEmpty {
                        Text(error)
                            .font(.caption)
                            .foregroundStyle(.red)
                    }
                } header: {
                    Text("局域网代理")
                } footer: {
                    Text("其他设备在 Wi-Fi 代理中填入本机局域网 IP 和端口即可共享代理；用户名与密码可留空。")
                }

                Section {
                    Toggle("MITM 外部流量", isOn: $mitmExternal)
                        .disabled(readOnly)
                    if mitmExternal, allowLAN, !lanAddresses.isEmpty {
                        Button {
                            showCAQR = true
                        } label: {
                            Label("扫码下载 CA 证书", systemImage: "qrcode")
                        }
                        .help("生成二维码，手机扫码后下载并安装 MITM 根证书")
                    }
                } header: {
                    Text("MITM 选项")
                } footer: {
                    Text("开启后，对其他设备发来的匹配请求进行 HTTPS 解密。对应设备须安装并信任 Flame 的 MITM 根证书。")
                }
            }
            .formStyle(.grouped)

            Divider()

            HStack {
                Spacer()
                Button("取消", action: onClose)
                    .keyboardShortcut(.cancelAction)
                Button("保存并应用") {
                    apply()
                }
                .keyboardShortcut(.defaultAction)
                .buttonStyle(.borderedProminent)
                .disabled(readOnly)
            }
            .padding(14)
        }
        .frame(width: 450, height: 470)
        .sheet(isPresented: $showCAQR) {
            caQRContent
        }
    }

    /// 开关/端口与已保存配置不一致即视为未保存（端点以已保存配置为准）。
    private var hasUnsavedLANChanges: Bool {
        let saved = MergedTunnel.shared.localProxyConfig
        let port = Int(httpPortText.trimmingCharacters(in: .whitespaces))
        return allowLAN != saved.allowLAN
            || mitmExternal != saved.mitmExternal
            || port != saved.httpPort
    }

    private var caDownloadURL: String? {
        guard let firstIP = lanAddresses.first,
              let port = Int(httpPortText.trimmingCharacters(in: .whitespaces)),
              (1024...65535).contains(port) else { return nil }
        return "http://\(firstIP.ip):\(port)/ca.cer"
    }

    @ViewBuilder
    private var caQRContent: some View {
        VStack(alignment: .center, spacing: 12) {
            Text("扫码下载 CA 证书")
                .font(.system(size: 13, weight: .semibold))
            if let urlText = caDownloadURL, let qrImage = Self.qrImage(for: urlText) {
                Image(nsImage: qrImage)
                    .interpolation(.none)
                    .resizable()
                    .scaledToFit()
                    .frame(width: 220, height: 220)
                Text(urlText)
                    .font(.system(size: 11, design: .monospaced))
                    .textSelection(.enabled)
                if hasUnsavedLANChanges {
                    Text("当前开关或端口尚未保存：需先保存局域网代理设置使 /ca.cer 端点生效，保存前扫码的地址不可达。")
                        .font(.system(size: 11, weight: .semibold))
                        .foregroundStyle(.orange)
                        .fixedSize(horizontal: false, vertical: true)
                }
                Text("用手机扫码下载 flame-ca.cer，安装后在系统设置中信任 Flame 根证书，再将该设备 Wi-Fi 代理指向本机局域网 IP 与端口。")
                    .font(.system(size: 11))
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            } else {
                Text("当前局域网地址不可用，无法生成下载二维码。")
                    .font(.system(size: 11))
                    .foregroundStyle(.secondary)
            }
            Button("关闭") {
                showCAQR = false
            }
            .keyboardShortcut(.cancelAction)
        }
        .padding(20)
        .frame(width: 320)
    }

    private static func qrImage(for text: String) -> NSImage? {
        guard let filter = CIFilter(name: "CIQRCodeGenerator") else { return nil }
        filter.setValue(Data(text.utf8), forKey: "inputMessage")
        filter.setValue("M", forKey: "inputCorrectionLevel")
        guard let output = filter.outputImage else { return nil }
        let scaled = output.transformed(by: CGAffineTransform(scaleX: 12, y: 12))
        let rep = NSCIImageRep(ciImage: scaled)
        let image = NSImage(size: rep.size)
        image.addRepresentation(rep)
        return image
    }

    private func apply() {
        guard let httpPort = Int(httpPortText.trimmingCharacters(in: .whitespaces)),
              (1024...65535).contains(httpPort),
              let socksPort = Int(socksPortText.trimmingCharacters(in: .whitespaces)),
              (1024...65535).contains(socksPort) else {
            error = "端口必须是 1024–65535 之间的整数"
            return
        }
        guard httpPort != socksPort else {
            error = "HTTP 与 SOCKS5 端口不能相同"
            return
        }
        let existing = MergedTunnel.shared.localProxyConfig
        let trimmedUser = username.trimmingCharacters(in: .whitespaces)
        error = nil
        MergedTunnel.shared.setLocalProxyConfig(.init(
            httpPort: httpPort,
            socksPort: socksPort,
            httpBindHost: existing.httpBindHost,
            socksBindHost: existing.socksBindHost,
            allowLAN: allowLAN,
            restrictedToLAN: existing.restrictedToLAN,
            mitmExternal: mitmExternal,
            username: trimmedUser,
            password: password
        ))
        if !profileStore.activeIsSubscription {
            var profile = profileStore.profile
            if let rawHTTP = profile.general.httpListen,
               let parsedHTTP = Profile.GeneralSettings.parseListenAddress(rawHTTP) {
                profile.general.httpListen = "\(parsedHTTP.host):\(httpPort)"
            } else if httpPort != existing.httpPort {
                let host = existing.httpBindHost.isEmpty ? "127.0.0.1" : existing.httpBindHost
                profile.general.httpListen = "\(host):\(httpPort)"
            }
            if let rawSOCKS = profile.general.socks5Listen,
               let parsedSOCKS = Profile.GeneralSettings.parseListenAddress(rawSOCKS) {
                profile.general.socks5Listen = "\(parsedSOCKS.host):\(socksPort)"
            } else if socksPort != existing.socksPort {
                let host = existing.socksBindHost.isEmpty ? "127.0.0.1" : existing.socksBindHost
                profile.general.socks5Listen = "\(host):\(socksPort)"
            }
            profile.general.allowWiFiAccess = allowLAN
            profile.general.localProxyUser = trimmedUser
            profile.general.localProxyPassword = password
            _ = profileStore.replace(text: ProfileCodec.serialize(profile, matching: profileStore.text))
        }
        MergedVPN.shared.applyConfigLive()
        onSaved()
        onClose()
    }
}

// MARK: - 局域网代理设备详情 Sheet

private struct GatewayLANProxyClientDetailSheet: View {
    let ip: String
    let clients: [MergedTunnel.LANProxyClient]
    let alias: String
    let discoveredInfo: LANProxyDeviceDiscovery.Info?
    let helperDevice: DHCPLeaseInfo?
    @ObservedObject var helperStore: HelperGatewayStore
    let onSaveAlias: (String) -> Void
    let onClose: () -> Void

    @ObservedObject private var deviceIconStore = GatewayDeviceIconStore.shared
    @State private var aliasDraft: String = ""
    @State private var showIconPicker: Bool = false

    private var client: MergedTunnel.LANProxyClient? {
        clients.first { $0.ip == ip }
    }

    private static let timeFormatter: DateFormatter = {
        let f = DateFormatter()
        f.dateFormat = "HH:mm:ss"
        return f
    }()

    var body: some View {
        VStack(spacing: 0) {
            if let client {
                let iconKey = GatewayDeviceIconStore.ipKey(ip)
                let defaultSym = defaultSymbolName(for: client)
                let activeIcon = deviceIconStore.icon(forKey: iconKey)
                    ?? helperDevice.flatMap { deviceIconStore.icon(forKey: GatewayDeviceIconStore.macKey($0.mac)) }
                    ?? defaultSym
                Form {
                    Section {
                        HStack(spacing: 12) {
                            Button {
                                showIconPicker = true
                            } label: {
                                Image(systemName: activeIcon)
                                    .font(.system(size: 24, weight: .semibold))
                                    .foregroundStyle(client.online ? Color.teal : Color.secondary)
                                    .frame(width: 34, height: 34)
                                    .contentShape(Rectangle())
                            }
                            .buttonStyle(.plain)
                            .help("点击自定义设备图标")
                            VStack(alignment: .leading, spacing: 3) {
                                Text(displayTitle(for: client))
                                    .font(.headline)
                                Text(client.ip)
                                    .font(.system(.caption, design: .monospaced))
                                    .foregroundStyle(.secondary)
                                    .textSelection(.enabled)
                            }
                            Spacer()
                        }
                        .padding(.vertical, 4)

                        LabeledContent("状态") {
                            Text(client.online ? "在线" : "离线")
                                .foregroundStyle(client.online ? .green : .secondary)
                        }

                        if !client.protocols.isEmpty {
                            LabeledContent("代理协议", value: client.protocols.joined(separator: " / "))
                        }

                        if let host = resolvedHostname, !host.isEmpty {
                            LabeledContent("设备名 / 主机名", value: host)
                        }

                        if let model = resolvedModel, !model.isEmpty {
                            LabeledContent("设备型号", value: model)
                        }

                        if let os = resolvedOS, !os.isEmpty {
                            LabeledContent("系统", value: os)
                        }
                    }

                    Section("连接与流量") {
                        LabeledContent("活跃连接", value: "\(client.activeConnections)")
                        LabeledContent("累计连接", value: "\(client.totalConnections)")
                        LabeledContent("下行流量", value: GatewayPane.formatCompactBytes(client.bytesIn))
                        LabeledContent("上行流量", value: GatewayPane.formatCompactBytes(client.bytesOut))
                        LabeledContent("最近活跃", value: Self.timeFormatter.string(from: client.lastSeen))
                    }

                    if let ua = client.lastUserAgent, !ua.isEmpty {
                        Section("最近 User-Agent") {
                            Text(ua)
                                .font(.system(.caption, design: .monospaced))
                                .foregroundStyle(.secondary)
                                .textSelection(.enabled)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }

                    Section("自定义设置") {
                        LabeledContent("设备图标") {
                            HStack(spacing: 8) {
                                Image(systemName: activeIcon)
                                    .font(.system(size: 16, weight: .medium))
                                    .foregroundStyle(.primary)
                                    .frame(width: 22, height: 22)
                                Button("选择图标…") {
                                    showIconPicker = true
                                }
                                .popover(isPresented: $showIconPicker, arrowEdge: .trailing) {
                                    DeviceIconPickerPopover(deviceKey: iconKey, defaultIcon: defaultSym)
                                }
                            }
                        }

                        HStack {
                            TextField("备注名称", text: $aliasDraft, prompt: Text("留空恢复自动识别"))
                            Button("保存") {
                                onSaveAlias(aliasDraft)
                            }
                        }
                    }
                }
                .formStyle(.grouped)
                .onAppear {
                    aliasDraft = alias
                }
            } else {
                Text("设备记录已清除")
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            }

            Divider()

            HStack {
                Button("复制 IP") {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(ip, forType: .string)
                }
                Spacer()
                Button("完成", action: onClose)
                    .keyboardShortcut(.defaultAction)
                    .buttonStyle(.borderedProminent)
            }
            .padding(14)
        }
        .frame(width: 440, height: 500)
    }

    private var resolvedHostname: String? {
        let hName = helperDevice?.hostname.trimmingCharacters(in: .whitespacesAndNewlines)
        let dName = discoveredInfo?.name?.trimmingCharacters(in: .whitespacesAndNewlines)
        if let dName, !dName.isEmpty {
            if let hName, !hName.isEmpty {
                return LANProxyDeviceDiscovery.nameRichness(dName) > LANProxyDeviceDiscovery.nameRichness(hName) ? dName : hName
            }
            return dName
        }
        if let hName, !hName.isEmpty { return hName }
        return nil
    }

    private var resolvedModel: String? {
        if let dev = helperDevice, let m = dev.model, !m.isEmpty { return m }
        if let m = discoveredInfo?.model, !m.isEmpty { return m }
        return nil
    }

    private var resolvedOS: String? {
        if let dev = helperDevice, let os = dev.osHint, !os.isEmpty { return os }
        if let os = discoveredInfo?.osHint, !os.isEmpty { return os }
        return nil
    }

    private func displayTitle(for client: MergedTunnel.LANProxyClient) -> String {
        let trimmed = alias.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmed.isEmpty { return trimmed }
        return GatewayPane.preferAutoDeviceName(
            helperDev: helperDevice,
            helperStore: helperStore,
            discovered: discoveredInfo,
            fallbackIP: client.ip
        )
    }

    private func defaultSymbolName(for client: MergedTunnel.LANProxyClient) -> String {
        if let dev = helperDevice { return GatewayPane.deviceSymbol(for: dev) }
        let specificModel = discoveredInfo?.model.flatMap { GatewayPane.isGenericDeviceLabel($0) ? nil : $0 }
        let combined = [alias, discoveredInfo?.name, specificModel, discoveredInfo?.osHint]
            .compactMap { $0 }
            .joined(separator: " ")
            .lowercased()
        if combined.contains("ipad") || combined.contains(".pad") || combined.contains("apad") { return "ipad" }
        if combined.contains("iphone") || combined.contains(".phone") || combined.contains("aphone") || combined.contains("ios") || combined.contains("android") || combined.contains("harmony") { return "iphone" }
        if combined.contains("homepod") { return "homepodmini" }
        if combined.contains("apple tv") || combined.contains("appletv") || combined.contains("cast") { return "appletv" }
        if combined.contains("watch") { return "applewatch" }
        if combined.contains("printer") { return "printer" }
        if combined.contains("macbook") || combined.contains("mbp") { return "laptopcomputer" }
        if combined.contains("mac") || combined.contains("imac") { return "desktopcomputer" }
        if combined.contains("playstation") || combined.contains("nintendo") { return "gamecontroller" }
        return "desktopcomputer"
    }
}

// MARK: - 局域网网关设备详情 Sheet

private struct GatewayLANGatewayClientDetailSheet: View {
    let ip: String
    let clients: [MergedTunnel.LANGatewayClient]
    let alias: String
    let discoveredInfo: LANProxyDeviceDiscovery.Info?
    let helperDevice: DHCPLeaseInfo?
    @ObservedObject var helperStore: HelperGatewayStore
    let onSaveAlias: (String) -> Void
    let onClose: () -> Void

    @ObservedObject private var deviceIconStore = GatewayDeviceIconStore.shared
    @State private var aliasDraft: String = ""
    @State private var showIconPicker: Bool = false

    private var client: MergedTunnel.LANGatewayClient? {
        clients.first { $0.ip == ip }
    }

    private static let timeFormatter: DateFormatter = {
        let f = DateFormatter()
        f.dateFormat = "HH:mm:ss"
        return f
    }()

    var body: some View {
        VStack(spacing: 0) {
            if let client {
                let iconKey = GatewayDeviceIconStore.ipKey(ip)
                let defaultSym = defaultSymbolName(for: client)
                let activeIcon = deviceIconStore.icon(forKey: iconKey)
                    ?? helperDevice.flatMap { deviceIconStore.icon(forKey: GatewayDeviceIconStore.macKey($0.mac)) }
                    ?? defaultSym
                Form {
                    Section {
                        HStack(spacing: 12) {
                            Button {
                                showIconPicker = true
                            } label: {
                                Image(systemName: activeIcon)
                                    .font(.system(size: 24, weight: .semibold))
                                    .foregroundStyle(client.online ? Color.green : Color.secondary)
                                    .frame(width: 34, height: 34)
                                    .contentShape(Rectangle())
                            }
                            .buttonStyle(.plain)
                            .help("点击自定义设备图标")
                            VStack(alignment: .leading, spacing: 3) {
                                Text(displayTitle(for: client))
                                    .font(.headline)
                                Text(client.ip)
                                    .font(.system(.caption, design: .monospaced))
                                    .foregroundStyle(.secondary)
                                    .textSelection(.enabled)
                            }
                            Spacer()
                        }
                        .padding(.vertical, 4)

                        LabeledContent("状态") {
                            Text(client.online ? "在线" : "离线")
                                .foregroundStyle(client.online ? .green : .secondary)
                        }

                        if !client.protocols.isEmpty {
                            LabeledContent("协议", value: client.protocols.joined(separator: " / "))
                        }

                        if let host = resolvedHostname, !host.isEmpty {
                            LabeledContent("设备名 / 主机名", value: host)
                        }

                        if let model = resolvedModel, !model.isEmpty {
                            LabeledContent("设备型号", value: model)
                        }

                        if let os = resolvedOS, !os.isEmpty {
                            LabeledContent("系统", value: os)
                        }
                    }

                    Section("连接与流量") {
                        LabeledContent("活跃连接", value: "\(client.activeConnections)")
                        LabeledContent("累计连接", value: "\(client.totalConnections)")
                        LabeledContent("下行流量", value: GatewayPane.formatCompactBytes(client.bytesIn))
                        LabeledContent("上行流量", value: GatewayPane.formatCompactBytes(client.bytesOut))
                        LabeledContent("最近活跃", value: Self.timeFormatter.string(from: client.lastSeen))
                    }

                    Section("自定义设置") {
                        LabeledContent("设备图标") {
                            HStack(spacing: 8) {
                                Image(systemName: activeIcon)
                                    .font(.system(size: 16, weight: .medium))
                                    .foregroundStyle(.primary)
                                    .frame(width: 22, height: 22)
                                Button("选择图标…") {
                                    showIconPicker = true
                                }
                                .popover(isPresented: $showIconPicker, arrowEdge: .trailing) {
                                    DeviceIconPickerPopover(deviceKey: iconKey, defaultIcon: defaultSym)
                                }
                            }
                        }

                        HStack {
                            TextField("备注名称", text: $aliasDraft, prompt: Text("留空恢复自动识别"))
                            Button("保存") {
                                onSaveAlias(aliasDraft)
                            }
                        }
                    }
                }
                .formStyle(.grouped)
                .onAppear {
                    aliasDraft = alias
                }
            } else {
                Text("设备记录已清除")
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            }

            Divider()

            HStack {
                Button("复制 IP") {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(ip, forType: .string)
                }
                Spacer()
                Button("完成", action: onClose)
                    .keyboardShortcut(.defaultAction)
                    .buttonStyle(.borderedProminent)
            }
            .padding(14)
        }
        .frame(width: 440, height: 470)
    }

    private var resolvedHostname: String? {
        let hName = helperDevice?.hostname.trimmingCharacters(in: .whitespacesAndNewlines)
        let dName = discoveredInfo?.name?.trimmingCharacters(in: .whitespacesAndNewlines)
        if let dName, !dName.isEmpty {
            if let hName, !hName.isEmpty {
                return LANProxyDeviceDiscovery.nameRichness(dName) > LANProxyDeviceDiscovery.nameRichness(hName) ? dName : hName
            }
            return dName
        }
        if let hName, !hName.isEmpty { return hName }
        return nil
    }

    private var resolvedModel: String? {
        if let dev = helperDevice, let m = dev.model, !m.isEmpty { return m }
        if let m = discoveredInfo?.model, !m.isEmpty { return m }
        return nil
    }

    private var resolvedOS: String? {
        if let dev = helperDevice, let os = dev.osHint, !os.isEmpty { return os }
        if let os = discoveredInfo?.osHint, !os.isEmpty { return os }
        return nil
    }

    private func displayTitle(for client: MergedTunnel.LANGatewayClient) -> String {
        let trimmed = alias.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmed.isEmpty { return trimmed }
        return GatewayPane.preferAutoDeviceName(
            helperDev: helperDevice,
            helperStore: helperStore,
            discovered: discoveredInfo,
            fallbackIP: client.ip
        )
    }

    private func defaultSymbolName(for client: MergedTunnel.LANGatewayClient) -> String {
        if let dev = helperDevice { return GatewayPane.deviceSymbol(for: dev) }
        let specificModel = discoveredInfo?.model.flatMap { GatewayPane.isGenericDeviceLabel($0) ? nil : $0 }
        let combined = [alias, discoveredInfo?.name, specificModel, discoveredInfo?.osHint]
            .compactMap { $0 }
            .joined(separator: " ")
            .lowercased()
        if combined.contains("ipad") || combined.contains(".pad") || combined.contains("apad") { return "ipad" }
        if combined.contains("iphone") || combined.contains(".phone") || combined.contains("aphone") || combined.contains("ios") || combined.contains("android") || combined.contains("harmony") { return "iphone" }
        if combined.contains("homepod") { return "homepodmini" }
        if combined.contains("apple tv") || combined.contains("appletv") || combined.contains("cast") { return "appletv" }
        if combined.contains("watch") { return "applewatch" }
        if combined.contains("printer") { return "printer" }
        if combined.contains("macbook") || combined.contains("mbp") { return "laptopcomputer" }
        if combined.contains("mac") || combined.contains("imac") { return "desktopcomputer" }
        if combined.contains("playstation") || combined.contains("nintendo") { return "gamecontroller" }
        return "desktopcomputer"
    }
}

// MARK: - 设备自定义 SF Symbol 图标存储与选择器

@MainActor
final class GatewayDeviceIconStore: ObservableObject {
    static let shared = GatewayDeviceIconStore()
    private static let storageKey = "flame.gateway.deviceIcons"

    @Published private(set) var icons: [String: String] = [:]

    private init() {
        icons = (UserDefaults.standard.dictionary(forKey: Self.storageKey) as? [String: String]) ?? [:]
    }

    static func ipKey(_ ip: String) -> String { "ip:\(ip)" }
    static func macKey(_ mac: String) -> String { "mac:\(mac.lowercased())" }

    func icon(forKey key: String) -> String? {
        icons[key]
    }

    func setIcon(_ symbol: String?, forKey key: String) {
        var next = icons
        if let symbol, !symbol.isEmpty {
            next[key] = symbol
        } else {
            next.removeValue(forKey: key)
        }
        icons = next
        UserDefaults.standard.set(next, forKey: Self.storageKey)
    }
}

private struct DeviceIconPickerPopover: View {
    let deviceKey: String
    let defaultIcon: String

    @ObservedObject private var iconStore = GatewayDeviceIconStore.shared
    @ObservedObject private var symbolCatalog = SFSymbolCatalog.shared
    @State private var searchText = ""
    @State private var filteredCategories: [PolicyCardSymbolCategory] = []

    private var activeIcon: String {
        iconStore.icon(forKey: deviceKey) ?? defaultIcon
    }

    private var isCustomized: Bool {
        iconStore.icon(forKey: deviceKey) != nil
    }

    private static let deviceCategories: [(id: String, title: String, symbols: [String], keywords: [String])] = [
        (
            "__dev_computers__",
            "电脑与主机",
            [
                "pc", "desktopcomputer", "laptopcomputer", "macbook", "macbook.gen1", "macbook.gen2",
                "macmini", "macmini.fill", "macstudio", "macpro.gen1", "macpro.gen2", "macpro.gen3",
                "macpro.gen3.server", "xserve", "display", "display.2",
            ],
            ["pc", "windows", "linux", "mac", "电脑", "主机", "台式机", "笔记本", "显示器", "工作站"]
        ),
        (
            "__dev_mobile__",
            "手机与平板",
            [
                "iphone", "iphone.gen1", "iphone.gen2", "iphone.gen3",
                "ipad", "ipad.gen1", "ipad.gen2", "ipad.landscape",
                "ipad.and.iphone", "ipod", "smartphone", "flipphone",
            ],
            ["iphone", "ipad", "android", "phone", "tablet", "手机", "平板", "移动设备"]
        ),
        (
            "__dev_wearables_audio__",
            "穿戴与影音",
            [
                "applewatch", "applewatch.watchface", "visionpro",
                "airpods", "airpodspro", "airpodsmax", "beats.headphones", "headphones", "earbuds",
                "homepod", "homepodmini", "homepod.2", "hifispeaker", "hifispeaker.2",
                "appletv", "appletvremote.gen4", "tv", "tv.inset.filled", "4k.tv",
            ],
            ["watch", "tv", "audio", "speaker", "headphone", "airpods", "homepod", "vision", "手表", "耳机", "音箱", "电视", "盒子", "投影"]
        ),
        (
            "__dev_gaming_peripherals__",
            "游戏与外设",
            [
                "gamecontroller", "gamecontroller.fill", "playstation.logo", "xbox.logo", "arcade.stick.console",
                "keyboard", "computermouse", "magicmouse", "trackpad",
                "printer", "scanner", "faxmachine", "applepencil",
            ],
            ["game", "ps", "ps5", "xbox", "switch", "console", "printer", "游戏", "手柄", "主机", "键盘", "鼠标", "打印机", "扫描仪"]
        ),
        (
            "__dev_network_storage__",
            "网络与存储",
            [
                "wifi.router", "wifi.router.fill", "airport.extreme", "airport.extreme.tower", "airport.express",
                "server.rack", "externaldrive", "externaldrive.connected.to.line.below", "internaldrive", "opticaldisc",
                "cpu", "memorychip", "network", "antenna.radiowaves.left.and.right",
            ],
            ["router", "nas", "server", "storage", "disk", "wifi", "路由", "服务器", "存储", "硬盘", "群晖", "网卡", "芯片"]
        ),
        (
            "__dev_smarthome__",
            "相机与智能家居",
            [
                "camera", "web.camera", "video", "video.doorbell",
                "lightbulb", "lamp.desk", "air.conditioner.horizontal", "fan",
                "washer", "refrigerator", "microwave", "lock",
                "house", "car", "scooter", "bicycle",
            ],
            ["camera", "iot", "smart", "home", "car", "相机", "摄像头", "监控", "门铃", "智能家居", "灯", "空调", "家电", "汽车"]
        ),
    ]

    /// 过滤出当前 macOS 系统实际存在的 SF Symbol，避免出现空白占位格。
    private static let availableDeviceCategories: [(category: PolicyCardSymbolCategory, keywords: [String])] = {
        deviceCategories.compactMap { entry in
            let valid = entry.symbols.filter { NSImage(systemSymbolName: $0, accessibilityDescription: nil) != nil }
            guard !valid.isEmpty else { return nil }
            return (PolicyCardSymbolCategory(id: entry.id, title: entry.title, symbols: valid), entry.keywords)
        }
    }()

    private func updateFilteredCategories() {
        let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if q.isEmpty {
            var list = Self.availableDeviceCategories.map(\.category)
            list.append(contentsOf: symbolCatalog.categories)
            filteredCategories = list
            return
        }
        var seen = Set<String>()
        var results: [PolicyCardSymbolCategory] = []
        for item in Self.availableDeviceCategories {
            let categoryMatches = item.category.title.lowercased().contains(q)
                || item.keywords.contains(where: { $0.contains(q) })
            let matched = item.category.symbols.filter { symbol in
                if categoryMatches || symbol.lowercased().contains(q) {
                    return seen.insert(symbol).inserted
                }
                if symbolCatalog.searchKeywords[symbol]?.contains(where: { $0.contains(q) }) == true {
                    return seen.insert(symbol).inserted
                }
                return false
            }
            if !matched.isEmpty {
                results.append(PolicyCardSymbolCategory(id: item.category.id, title: item.category.title, symbols: matched))
            }
        }
        for cat in symbolCatalog.categories {
            let matched = cat.symbols.filter { symbol in
                guard !seen.contains(symbol) else { return false }
                if symbol.lowercased().contains(q) {
                    return seen.insert(symbol).inserted
                }
                if symbolCatalog.searchKeywords[symbol]?.contains(where: { $0.contains(q) }) == true {
                    return seen.insert(symbol).inserted
                }
                return false
            }
            if !matched.isEmpty {
                results.append(PolicyCardSymbolCategory(id: cat.id, title: cat.title, symbols: matched))
            }
        }
        filteredCategories = results
    }

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 6) {
                Image(systemName: "magnifyingglass")
                    .font(.system(size: 12.5))
                    .foregroundStyle(.secondary)
                TextField("搜索 SF Symbol", text: $searchText)
                    .textFieldStyle(.plain)
                    .font(.system(size: 13))
                if !searchText.isEmpty {
                    Button {
                        searchText = ""
                    } label: {
                        Image(systemName: "xmark.circle.fill")
                            .font(.system(size: 12))
                            .foregroundStyle(.secondary)
                    }
                    .buttonStyle(.plain)
                }
                if isCustomized {
                    Button("恢复默认") {
                        iconStore.setIcon(nil, forKey: deviceKey)
                    }
                    .font(.system(size: 11))
                    .buttonStyle(.link)
                }
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 6)
            .background {
                Capsule()
                    .fill(Color(nsColor: .textBackgroundColor))
            }
            .overlay {
                Capsule()
                    .strokeBorder(Color.accentColor.opacity(0.65), lineWidth: 1.5)
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 10)

            Divider()

            ScrollView {
                LazyVStack(alignment: .leading, spacing: 0) {
                    if filteredCategories.isEmpty {
                        Text("没有匹配的图标")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                            .frame(maxWidth: .infinity, alignment: .center)
                            .padding(.vertical, 24)
                    } else {
                        ForEach(filteredCategories) { cat in
                            Text(cat.title)
                                .font(.system(size: 11, weight: .medium))
                                .foregroundStyle(.secondary)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .padding(.horizontal, 14)
                                .padding(.vertical, 5)
                                .background(Color.primary.opacity(0.04))

                            LazyVGrid(
                                columns: Array(repeating: GridItem(.flexible(), spacing: 4), count: 8),
                                spacing: 6
                            ) {
                                ForEach(cat.symbols, id: \.self) { symbol in
                                    let selected = activeIcon == symbol
                                    Button {
                                        iconStore.setIcon(symbol, forKey: deviceKey)
                                    } label: {
                                        Image(systemName: symbol)
                                            .font(.system(size: 16))
                                            .foregroundStyle(selected ? Color.accentColor : Color.primary.opacity(0.78))
                                            .frame(width: 32, height: 32)
                                            .background {
                                                if selected {
                                                    RoundedRectangle(cornerRadius: 7, style: .continuous)
                                                        .fill(Color.accentColor.opacity(0.16))
                                                }
                                            }
                                    }
                                    .buttonStyle(.plain)
                                }
                            }
                            .padding(.horizontal, 12)
                            .padding(.vertical, 8)
                        }
                    }
                }
            }
            .frame(height: 280)
        }
        .frame(width: 332)
        .onAppear {
            symbolCatalog.loadIfNeeded()
            updateFilteredCategories()
        }
        .onChange(of: searchText) { _, _ in
            updateFilteredCategories()
        }
        .onDisappear {
            symbolCatalog.unloadIfUnused()
        }
    }
}
