import SwiftUI
import FlameShared

/// 局域网网关（旁路由）与 DHCP 设置页。
/// 仅在探测到外挂 `FlameHelper` 运行且支持 `gateway` 能力时于侧边栏显示。
struct GatewayPane: View {
    @ObservedObject private var store = HelperGatewayStore.shared
    @State private var selectedInterface: String = ""
    @State private var dnsEnabled: Bool = true

    // DHCP 配置编辑态
    @State private var dhcpMode: DHCPMode = .whitelist
    @State private var poolStart: String = ""
    @State private var poolEnd: String = ""
    @State private var leaseMinutes: Double = 30
    @State private var staticIPDrafts: [String: String] = [:]
    @State private var renamingDevice: DHCPLeaseInfo?
    @State private var aliasDraft: String = ""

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

    var body: some View {
        Form {
            gatewaySection
            if store.supportsDHCP {
                dhcpSection
                devicesSection
            }
            manualGuideSection
            ipv6WarningSection
        }
        .formStyle(.grouped)
        .navigationTitle("网关")
        .alert("备注设备名称", isPresented: Binding(
            get: { renamingDevice != nil },
            set: { if !$0 { renamingDevice = nil } }
        )) {
            TextField("输入设备名称（留空恢复自动识别）", text: $aliasDraft)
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

    private func syncDHCPFieldsFromServer() {
        if dhcp.running {
            dhcpMode = dhcp.mode
            if !dhcp.poolStart.isEmpty { poolStart = dhcp.poolStart }
            if !dhcp.poolEnd.isEmpty { poolEnd = dhcp.poolEnd }
            if dhcp.leaseSeconds >= 900 {
                leaseMinutes = min(30, max(15, Double(dhcp.leaseSeconds) / 60.0))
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

    // MARK: - 网关卡片

    private var gatewaySection: some View {
        Section {
            Toggle(isOn: Binding(
                get: { status.gatewayActive },
                set: { wantOn in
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

    // MARK: - DHCP 卡片

    private var dhcpSection: some View {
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

            HStack {
                TextField("起始 IP", text: $poolStart)
                    .font(.system(.body, design: .monospaced))
                Text("至").foregroundStyle(.secondary)
                TextField("结束 IP", text: $poolEnd)
                    .font(.system(.body, design: .monospaced))
            }

            HStack {
                Text("租约时长")
                Slider(value: $leaseMinutes, in: 15...30, step: 5)
                Text("\(Int(leaseMinutes)) 分钟")
                    .font(.system(.callout, design: .monospaced))
                    .foregroundStyle(.secondary)
                    .frame(width: 60, alignment: .trailing)
            }

            if dhcp.running {
                HStack {
                    Spacer()
                    Button("应用 DHCP 配置") {
                        applyCurrentDHCPConfig(enabled: true)
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                    .disabled(store.isApplying)
                }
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
            Text("默认采用白名单模式与短租约（15–30 分钟）：仅向下方已勾选授权的设备分配 IP、网关和 DNS，其余设备仍由主路由器正常服务。")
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
            leaseSeconds: UInt32(Int(leaseMinutes) * 60)
        )
        store.applyDHCPConfig(cfg)
    }

    // MARK: - 局域网设备列表卡片

    private var devicesSection: some View {
        Section {
            if allDevices.isEmpty {
                Text("暂未发现局域网设备。启用 DHCP 后，局域网设备发起 DHCP 请求时将自动出现在此处，白名单模式下勾选即可接管。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            } else {
                ForEach(allDevices) { dev in
                    let title = store.displayName(for: dev)
                    HStack(spacing: 10) {
                        Image(systemName: Self.deviceSymbol(for: dev))
                            .foregroundStyle(dev.online ? Color.accentColor : Color.secondary)
                            .frame(width: 18)

                        VStack(alignment: .leading, spacing: 2) {
                            HStack(spacing: 6) {
                                Text(title)
                                    .font(.callout.weight(.medium))
                                if dev.online {
                                    Circle().fill(Color.green).frame(width: 6, height: 6)
                                }
                                if dev.isRouter == true {
                                    deviceTag("主路由器", tint: .blue)
                                }
                                if let model = dev.model, !model.isEmpty, model != title {
                                    deviceTag(model, tint: .purple)
                                }
                                if let vendor = dev.vendor, !vendor.isEmpty, !title.contains(vendor) {
                                    deviceTag(vendor, tint: .secondary)
                                } else if let os = dev.osHint, !os.isEmpty, !title.contains(os) {
                                    deviceTag(os, tint: .secondary)
                                } else if dev.isPrivateMAC == true && dev.hostname.isEmpty && (dev.model?.isEmpty ?? true) {
                                    deviceTag("隐私 MAC", tint: .orange)
                                }
                                if dev.staticBound {
                                    deviceTag("静态", tint: .accentColor)
                                }
                            }
                            Text("\(dev.ip.isEmpty ? "未分配 IP" : dev.ip) · \(dev.mac)")
                                .font(.system(size: 11, design: .monospaced))
                                .foregroundStyle(.secondary)
                        }

                        Spacer()

                        Button {
                            aliasDraft = store.deviceAliases[dev.mac.lowercased()] ?? ""
                            renamingDevice = dev
                        } label: {
                            Image(systemName: "pencil")
                                .font(.system(size: 11))
                                .foregroundStyle(.secondary)
                        }
                        .buttonStyle(.borderless)
                        .help("备注设备名称")

                        Toggle("", isOn: Binding(
                            get: { dev.allowed },
                            set: { newAllowed in
                                store.setDevicePolicy(
                                    mac: dev.mac,
                                    allowed: newAllowed,
                                    staticIP: dev.staticIP
                                )
                            }
                        ))
                        .labelsHidden()
                        .help(dhcpMode == .whitelist ? "勾选后向该设备分配旁路由 IP/网关/DNS" : "允许或排除该设备")
                    }
                    .padding(.vertical, 2)
                }
            }
        } header: {
            Text("局域网设备（\(allDevices.count)）")
        }
    }

    @ViewBuilder
    private func deviceTag(_ text: String, tint: Color) -> some View {
        Text(text)
            .font(.caption2)
            .foregroundStyle(tint)
            .padding(.horizontal, 5)
            .padding(.vertical, 1)
            .background(tint.opacity(0.14), in: Capsule())
    }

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

    // MARK: - 手动配置与 IPv6 提示

    private var manualGuideSection: some View {
        Section("其他设备手动配置指引") {
            let ipText = status.lanIP.isEmpty ? "<本机局域网 IP>" : status.lanIP
            VStack(alignment: .leading, spacing: 6) {
                Text("未开启 DHCP 时，也可在 iPhone / iPad / 电视的 Wi-Fi 设置中将 IPv4 改为手动并填写：")
                    .font(.callout)
                Grid(alignment: .leading, horizontalSpacing: 14, verticalSpacing: 4) {
                    GridRow {
                        Text("路由器 / 网关").foregroundStyle(.secondary)
                        Text(ipText).font(.system(.callout, design: .monospaced)).textSelection(.enabled)
                    }
                    GridRow {
                        Text("DNS 服务器").foregroundStyle(.secondary)
                        Text(ipText).font(.system(.callout, design: .monospaced)).textSelection(.enabled)
                    }
                    GridRow {
                        Text("子网掩码").foregroundStyle(.secondary)
                        Text(status.subnetMask.isEmpty ? "255.255.255.0" : status.subnetMask)
                            .font(.system(.callout, design: .monospaced))
                    }
                }
                .padding(.top, 2)
            }
            .padding(.vertical, 2)
        }
    }

    private var ipv6WarningSection: some View {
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
}
