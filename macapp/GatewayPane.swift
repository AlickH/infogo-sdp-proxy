import SwiftUI
import FlameShared

/// 局域网网关（旁路由）与 DHCP 设置页。
/// 仅在探测到外挂 `FlameHelper` 运行且支持 `gateway` 能力时于侧边栏显示。
struct GatewayPane: View {
    @ObservedObject private var store = HelperGatewayStore.shared
    @State private var selectedInterface: String = ""
    @State private var dnsEnabled: Bool = true

    private var status: GatewayStatusPayload { store.gatewayStatus }

    private var effectiveInterfaceName: String {
        if !selectedInterface.isEmpty { return selectedInterface }
        if !status.interfaceName.isEmpty { return status.interfaceName }
        return status.availableInterfaces.first(where: \.isPrimary)?.name
            ?? status.availableInterfaces.first?.name
            ?? ""
    }

    var body: some View {
        Form {
            gatewaySection
            manualGuideSection
            ipv6WarningSection
        }
        .formStyle(.grouped)
        .navigationTitle("网关")
        .onAppear {
            store.addDetailObserver()
            if selectedInterface.isEmpty && !status.interfaceName.isEmpty {
                selectedInterface = status.interfaceName
            }
        }
        .onDisappear {
            store.removeDetailObserver()
        }
        .onChange(of: status.interfaceName) { _, newName in
            if selectedInterface.isEmpty && !newName.isEmpty {
                selectedInterface = newName
            }
        }
    }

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
                Picker("物理网卡", selection: $selectedInterface) {
                    ForEach(status.availableInterfaces) { iface in
                        Text(iface.isPrimary ? "\(iface.displayName) · 推荐" : iface.displayName)
                            .tag(iface.name)
                    }
                }
                .onChange(of: selectedInterface) { _, newIface in
                    guard status.gatewayActive, !newIface.isEmpty else { return }
                    let cfg = GatewayConfigPayload(
                        enabled: true,
                        interfaceName: newIface,
                        dnsEnabled: dnsEnabled
                    )
                    store.applyGatewayConfig(cfg)
                }
            }

            Toggle("局域网 DNS 代理（:53）", isOn: $dnsEnabled)
                .onChange(of: dnsEnabled) { _, newVal in
                    guard status.gatewayActive else { return }
                    let cfg = GatewayConfigPayload(
                        enabled: true,
                        interfaceName: effectiveInterfaceName,
                        dnsEnabled: newVal
                    )
                    store.applyGatewayConfig(cfg)
                }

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

    private var manualGuideSection: some View {
        Section("其他设备手动配置指引") {
            let ipText = status.lanIP.isEmpty ? "<本机局域网 IP>" : status.lanIP
            VStack(alignment: .leading, spacing: 6) {
                Text("在 iPhone / iPad / 电视等局域网设备的 Wi-Fi 设置中，将 IPv4 改为手动并填写：")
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
