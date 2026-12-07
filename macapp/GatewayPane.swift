import SwiftUI
import AppKit
import FlameShared

/// 局域网网关（旁路由）与 DHCP 设置页。
/// 仅在探测到外挂 `FlameHelper` 运行且支持 `gateway` 能力时于侧边栏显示。
/// 视觉语言与「代理」「策略」页保持一致：分组标题 + 折叠按钮 + `MetricTileCard` 网格 + 配置详情 Sheet。
struct GatewayPane: View {
    @ObservedObject private var store = HelperGatewayStore.shared
    @State private var selectedInterface: String = ""
    @State private var dnsEnabled: Bool = true

    // DHCP 配置编辑态
    @State private var dhcpMode: DHCPMode = .whitelist
    @State private var poolStart: String = ""
    @State private var poolEnd: String = ""
    @State private var leaseMinutesText: String = "30"

    // 页面折叠与弹窗态
    @State private var foldedSections: Set<String> = []
    @State private var activeSheet: ActiveSheet?
    @State private var renamingDevice: DHCPLeaseInfo?
    @State private var aliasDraft: String = ""

    private let minimumCardWidth: CGFloat = 210

    private enum ActiveSheet: Identifiable {
        case gatewaySettings
        case dhcpSettings
        case manualGuide
        case deviceDetail(String) // mac

        var id: String {
            switch self {
            case .gatewaySettings: return "gatewaySettings"
            case .dhcpSettings: return "dhcpSettings"
            case .manualGuide: return "manualGuide"
            case .deviceDetail(let mac): return "device:\(mac)"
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

    private var allDevices: [DHCPLeaseInfo] {
        var seen = Set<String>()
        var merged: [DHCPLeaseInfo] = []
        for item in dhcp.leases + dhcp.discoveredDevices {
            if seen.insert(item.mac).inserted {
                merged.append(item)
            }
        }
        return merged.sorted {
            if $0.allowed != $1.allowed { return $0.allowed }
            if ($0.isRouter == true) != ($1.isRouter == true) { return $0.isRouter == true }
            let lhsNamed = !$0.hostname.isEmpty || !($0.model?.isEmpty ?? true) || !($0.vendor?.isEmpty ?? true)
            let rhsNamed = !$1.hostname.isEmpty || !($1.model?.isEmpty ?? true) || !($1.vendor?.isEmpty ?? true)
            if lhsNamed != rhsNamed { return lhsNamed }
            if $0.online != $1.online { return $0.online }
            return $0.lastSeen > $1.lastSeen
        }
    }

    private var managedDevices: [DHCPLeaseInfo] {
        allDevices.filter(\.allowed)
    }

    private var otherDevices: [DHCPLeaseInfo] {
        allDevices.filter { !$0.allowed }
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 24) {
                alertsBanner
                servicesSection
                if store.supportsDHCP {
                    if !managedDevices.isEmpty {
                        devicesSection(
                            title: "已接管设备",
                            key: "managed",
                            devices: managedDevices
                        )
                    }
                    devicesSection(
                        title: managedDevices.isEmpty ? "局域网设备" : "其他局域网设备",
                        key: "discovered",
                        devices: otherDevices,
                        showEmptyHint: allDevices.isEmpty
                    )
                }
            }
            .padding(.vertical, 16)
            .padding(.horizontal, AppPageLayout.horizontalPadding)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .scrollClipDisabled()
        .navigationTitle("网关")
        .alert("备注设备名称", isPresented: Binding(
            get: { renamingDevice != nil },
            set: { if !$0 { renamingDevice = nil } }
        )) {
            TextField("设备名称", text: $aliasDraft, prompt: Text("留空恢复自动识别"))
            Button("取消", role: .cancel) { renamingDevice = nil }
            Button("保存") {
                if let dev = renamingDevice {
                    store.setDeviceAlias(mac: dev.mac, alias: aliasDraft)
                }
                renamingDevice = nil
            }
        } message: {
            if let dev = renamingDevice {
                Text("\(dev.ip.isEmpty ? "未分配 IP" : dev.ip) · \(dev.mac)")
            }
        }
        .sheet(item: $activeSheet) { sheet in
            switch sheet {
            case .gatewaySettings:
                gatewaySettingsSheet
            case .dhcpSettings:
                dhcpSettingsSheet
            case .manualGuide:
                manualGuideSheet
            case .deviceDetail(let mac):
                GatewayDeviceDetailSheet(
                    mac: mac,
                    store: store,
                    onClose: { activeSheet = nil }
                )
            }
        }
        .toolbar {
            ToolbarItem(placement: .primaryAction) {
                Button {
                    store.rescanAll()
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
            syncInitialFields()
        }
        .onDisappear {
            store.removeDetailObserver()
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

    // MARK: - 顶部告警条

    @ViewBuilder
    private var alertsBanner: some View {
        let errorText = [store.lastActionError, status.lastError, dhcp.lastError]
            .compactMap { $0?.trimmingCharacters(in: .whitespacesAndNewlines) }
            .first { !$0.isEmpty }
        let conflictText: String? = dhcp.conflictDetected
            ? "检测到局域网内已有其他 DHCP 服务器（\(dhcp.conflictServerIP ?? "未知")）。白名单模式下可与之共存；若使用全局接管模式，请先关闭主路由器的 DHCP 服务。"
            : nil

        if errorText != nil || conflictText != nil {
            VStack(alignment: .leading, spacing: 8) {
                if let errorText {
                    bannerRow(icon: "exclamationmark.triangle.fill", text: errorText, tint: .red)
                }
                if let conflictText {
                    bannerRow(icon: "exclamationmark.triangle.fill", text: conflictText, tint: .orange)
                }
            }
        }
    }

    private func bannerRow(icon: String, text: String, tint: Color) -> some View {
        HStack(alignment: .top, spacing: 8) {
            Image(systemName: icon)
                .font(.caption)
                .foregroundStyle(tint)
                .padding(.top, 1)
            Text(text)
                .font(.caption)
                .foregroundStyle(tint)
                .fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 0)
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
        .background(tint.opacity(0.10), in: RoundedRectangle(cornerRadius: AppCornerRadius.card, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: AppCornerRadius.card, style: .continuous)
                .strokeBorder(tint.opacity(0.22), lineWidth: 0.5)
        )
    }

    // MARK: - 第一区：网关与服务卡片

    private var servicesSection: some View {
        VStack(alignment: .leading, spacing: 12) {
            TileSectionHeader(title: "网关与服务", count: nil) {}
            TileFlow(minimumCardWidth: minimumCardWidth, folded: false) {
                gatewayCard
                if store.supportsDHCP {
                    dhcpCard
                }
                manualGuideCard
            }
        }
    }

    private var gatewayCard: some View {
        let gradient: LinearGradient = {
            if !status.gatewayActive { return MetricTileGradient.slate }
            if status.degradedToDirect || !status.neHealthy { return MetricTileGradient.orange }
            return MetricTileGradient.green
        }()
        let title = status.gatewayActive
            ? (status.lanIP.isEmpty ? "正常代理" : status.lanIP)
            : "已停用"
        let subtitle: String = {
            if status.gatewayActive {
                if status.degradedToDirect { return "已降级直连 · 防断网保护" }
                if !status.neHealthy { return "等待 VPN 连接" }
                if status.dnsActive { return "正常代理 · DNS 代理已开启" }
                return "正常代理"
            }
            return "点击配置旁路由参数"
        }()

        return GatewayServiceTileCard(
            icon: "network",
            headerTitle: "局域网网关",
            gradient: gradient,
            title: title,
            subtitle: subtitle,
            isOn: Binding(
                get: { status.gatewayActive },
                set: { toggleGateway($0) }
            ),
            toggleDisabled: store.isApplying,
            toggleTint: Color(red: 0.04, green: 0.52, blue: 1.0)
        )
        .contentShape(RoundedRectangle(cornerRadius: AppCornerRadius.tile, style: .continuous))
        .onTapGesture {
            activeSheet = .gatewaySettings
        }
        .contextMenu {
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
        }
    }

    private var dhcpCard: some View {
        let gradient: LinearGradient = {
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
        let title = dhcp.running ? modeShortTitle : "已停用"
        let subtitle: String = {
            if dhcp.running {
                let endTail = dhcp.poolEnd.split(separator: ".").last.map(String.init) ?? dhcp.poolEnd
                let mins = Int(max(1, dhcp.leaseSeconds / 60))
                if !dhcp.poolStart.isEmpty && !endTail.isEmpty {
                    return "\(dhcp.poolStart)–\(endTail) · \(mins) 分钟"
                }
                return "租约 \(mins) 分钟"
            }
            return status.gatewayActive ? "点击配置地址池与接管模式" : "请先打开网关"
        }()

        return GatewayServiceTileCard(
            icon: "wifi.router",
            headerTitle: "DHCP 服务",
            gradient: gradient,
            title: title,
            subtitle: subtitle,
            isOn: Binding(
                get: { dhcp.running },
                set: { wantOn in
                    if wantOn {
                        applyCurrentDHCPConfig(enabled: true)
                    } else {
                        store.stopDHCP()
                    }
                }
            ),
            toggleDisabled: store.isApplying || (!dhcp.running && !status.gatewayActive),
            toggleTint: Color(red: 0.19, green: 0.82, blue: 0.35)
        )
        .contentShape(RoundedRectangle(cornerRadius: AppCornerRadius.tile, style: .continuous))
        .onTapGesture {
            activeSheet = .dhcpSettings
        }
        .contextMenu {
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
        }
    }

    private var manualGuideCard: some View {
        MetricTileCard(
            icon: "slider.horizontal.3",
            gradient: MetricTileGradient.teal,
            title: status.lanIP.isEmpty ? "手动配置" : status.lanIP,
            topTrailing: {
                MetricTileUnitText(text: "手动指引")
            },
            bottomLeading: {
                MetricTileCaptionText(text: "网关与 DNS 填本机 IP")
            },
            bottomTrailing: {
                TileDisclosureArrow()
            }
        )
        .contentShape(RoundedRectangle(cornerRadius: AppCornerRadius.tile, style: .continuous))
        .onTapGesture {
            activeSheet = .manualGuide
        }
        .contextMenu {
            Button("查看手动配置与 IPv6 提示…") {
                activeSheet = .manualGuide
            }
            if !status.lanIP.isEmpty {
                Divider()
                Button("复制本机 IP") {
                    copyToPasteboard(status.lanIP)
                }
            }
        }
    }

    // MARK: - 第二 / 三区：局域网设备卡片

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

    private func deviceCard(_ dev: DHCPLeaseInfo) -> some View {
        let title = store.displayName(for: dev)
        let secondaryTag = deviceSecondaryTag(dev, title: title)
        let gradient: LinearGradient = {
            if dev.allowed { return MetricTileGradient.green }
            if dev.isRouter == true { return MetricTileGradient.teal }
            return MetricTileGradient.slate
        }()

        return MetricTileCard(
            icon: Self.deviceSymbol(for: dev),
            gradient: gradient,
            title: title,
            topTrailing: {
                if dev.allowed {
                    TileCaptionTag(text: dev.staticBound ? "静态接管" : "已接管")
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
                if dev.allowed, let secondaryTag {
                    TileCaptionTag(text: secondaryTag)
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
            Button(dev.allowed ? "取消接管" : "启用接管") {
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

                    Toggle("局域网 DNS 代理（:53）", isOn: Binding(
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
                    ))
                    .disabled(store.isApplying)

                    LabeledContent("本机局域网 IP") {
                        Text(status.lanIP.isEmpty ? "—" : status.lanIP)
                            .font(.system(.body, design: .monospaced))
                            .textSelection(.enabled)
                    }

                    LabeledContent("局域网网段") {
                        Text(status.subnetCIDR.isEmpty ? "—" : status.subnetCIDR)
                            .font(.system(.body, design: .monospaced))
                            .textSelection(.enabled)
                    }

                    LabeledContent("DNS 转发状态") {
                        if !status.dnsActive {
                            Text("未运行").foregroundStyle(.secondary)
                        } else if status.degradedToDirect {
                            Text("已降级直连上游（防断网保护）").foregroundStyle(.orange)
                        } else {
                            Text("正常经 FlameNE 代理（198.18.0.2:53）").foregroundStyle(.green)
                        }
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
                    Text("开启后，FlameHelper 将启用内核三层转发、关闭 ICMP 重定向并挂载独立 pf 规则，在 FlameNE 断开或 Mac 休眠时自动降级直连，避免局域网设备断网。")
                }
            }
            .formStyle(.grouped)

            Divider()

            HStack {
                Spacer()
                Button("完成") {
                    activeSheet = nil
                }
                .keyboardShortcut(.defaultAction)
                .buttonStyle(.borderedProminent)
            }
            .padding(14)
        }
        .frame(width: 480, height: 420)
    }

    private var dhcpSettingsSheet: some View {
        VStack(spacing: 0) {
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
                            Text("启用 DHCP 服务器（BPF）")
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

                    TextField("起始 IP", text: $poolStart, prompt: Text("如 192.168.77.50"))
                        .font(.system(.body, design: .monospaced))

                    TextField("结束 IP", text: $poolEnd, prompt: Text("如 192.168.77.200"))
                        .font(.system(.body, design: .monospaced))

                    HStack(spacing: 8) {
                        TextField("租约时长", text: $leaseMinutesText, prompt: Text("5–1440"))
                            .font(.system(.body, design: .monospaced))
                        Text("分钟")
                            .foregroundStyle(.secondary)
                        Stepper("", value: Binding(
                            get: { parsedLeaseMinutes },
                            set: { leaseMinutesText = "\($0)" }
                        ), in: 5...1440, step: 5)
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
                    Text("支持 5–1440 分钟租约（默认 30 分钟；建议 15–30 分钟，Mac 离线时可更快回退主路由）。白名单模式下仅向已授权设备分配 IP、网关和 DNS。")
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
        .frame(width: 480, height: 420)
    }

    private var manualGuideSheet: some View {
        let ipText = status.lanIP.isEmpty ? "<本机局域网 IP>" : status.lanIP
        return VStack(spacing: 0) {
            Form {
                Section("其他设备手动配置指引") {
                    Text("未开启 DHCP 时，也可在 iPhone / iPad / 电视的 Wi-Fi 设置中将 IPv4 改为手动并填写：")
                        .font(.callout)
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
                }

                Section {
                    HStack(alignment: .top, spacing: 8) {
                        Image(systemName: "info.circle.fill")
                            .foregroundStyle(.orange)
                            .padding(.top, 1)
                        Text("局域网 IPv6 逃逸提示：若主路由器同时下发了 IPv6（SLAAC / DHCPv6），iPhone 等设备可能优先走 IPv6 直连外网从而绕过 IPv4 旁路由。如需 100% 流量经 Flame 代理，建议在主路由器中关闭局域网 IPv6。")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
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
        .frame(width: 460, height: 340)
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

    private var parsedLeaseMinutes: Int {
        let raw = Int(leaseMinutesText.trimmingCharacters(in: .whitespacesAndNewlines)) ?? 30
        return max(5, min(1440, raw))
    }

    private func syncDHCPFieldsFromServer() {
        if dhcp.running {
            dhcpMode = dhcp.mode
            if !dhcp.poolStart.isEmpty { poolStart = dhcp.poolStart }
            if !dhcp.poolEnd.isEmpty { poolEnd = dhcp.poolEnd }
            if dhcp.leaseSeconds >= 300 {
                leaseMinutesText = "\(max(5, min(1440, Int(dhcp.leaseSeconds / 60))))"
            }
        }
    }

    private func prefillDefaultPoolIfNeeded() {
        guard poolStart.isEmpty || poolEnd.isEmpty else { return }
        let ip = status.lanIP
        let parts = ip.split(separator: ".")
        guard parts.count == 4 else { return }
        let prefix = "\(parts[0]).\(parts[1]).\(parts[2])"
        if poolStart.isEmpty { poolStart = "\(prefix).50" }
        if poolEnd.isEmpty { poolEnd = "\(prefix).200" }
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
        let cfg = DHCPConfigPayload(
            enabled: enabled,
            interfaceName: effectiveInterfaceName,
            mode: dhcpMode,
            poolStart: poolStart.trimmingCharacters(in: .whitespacesAndNewlines),
            poolEnd: poolEnd.trimmingCharacters(in: .whitespacesAndNewlines),
            leaseSeconds: UInt32(parsedLeaseMinutes * 60)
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
        let combined = [dev.model, dev.hostname, dev.osHint, dev.vendor]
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

    @State private var aliasDraft: String = ""
    @State private var staticIPDraft: String = ""

    private var device: DHCPLeaseInfo? {
        let target = mac.lowercased()
        return (store.dhcpLeases.leases + store.dhcpLeases.discoveredDevices)
            .first { $0.mac.lowercased() == target }
    }

    var body: some View {
        VStack(spacing: 0) {
            if let dev = device {
                Form {
                    Section {
                        HStack(spacing: 12) {
                            Image(systemName: GatewayPane.deviceSymbol(for: dev))
                                .font(.system(size: 24, weight: .semibold))
                                .foregroundStyle(dev.allowed ? Color.green : Color.accentColor)
                                .frame(width: 34, height: 34)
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
