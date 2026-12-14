import SwiftUI
import AppKit
import FlameShared

/// 内嵌于 Flame 主程序中的「本地后台服务」一体化管理 Sheet。
/// 替代原独立 `FlameHelper.app` 窗口：仅与已通过 `.pkg` 安装的本地 `FlameHelper` 守护进程通信，
/// 支持查看运行状态、一键重启、安全卸载与按需唤醒，不内置任何外部下载或提权安装器。
struct HelperServiceSheet: View {
    let onClose: () -> Void

    @ObservedObject private var store = HelperGatewayStore.shared
    @ObservedObject private var attribution = AppAttributionStore.shared

    @State private var busy = false
    @State private var notice: String?
    @State private var errorMessage: String?
    @State private var showUninstallConfirm = false
    @State private var noticeDismissWork: DispatchWorkItem?

    private static let heroGradient = LinearGradient(
        colors: [
            Color(red: 0.11, green: 0.13, blue: 0.17).opacity(0.92),
            Color(red: 0.02, green: 0.02, blue: 0.03).opacity(0.96),
        ],
        startPoint: .top,
        endPoint: .bottom
    )

    private var appCount: Int {
        Set(attribution.ports.values.map(\.displayName).filter { !$0.isEmpty }).count
    }

    private var deviceCount: Int {
        Set((store.dhcpLeases.leases + store.dhcpLeases.discoveredDevices).map { $0.mac.lowercased() }).count
    }

    private var leaseCount: Int {
        store.dhcpLeases.leases.count
    }

    var body: some View {
        ScrollView {
            VStack(spacing: 12) {
                heroCard

                HStack(alignment: .top, spacing: 12) {
                    appRecognitionCard
                    lanDevicesCard
                }
                .fixedSize(horizontal: false, vertical: true)

                gatewayCard

                if store.isHelperRunning && store.helperPID > 0 {
                    HStack {
                        Text("PID \(store.helperPID) · v\(store.helperVersion)")
                            .font(.caption)
                            .monospacedDigit()
                            .foregroundStyle(.secondary)
                        Spacer()
                    }
                    .padding(.top, 2)
                }
            }
            .padding(16)
        }
        .sheetChrome(confirmTitle: "完成", onCancel: onClose, onConfirm: onClose)
        .standardSheetFrame()
        .onAppear {
            store.addDetailObserver()
            attribution.addObserver()
            store.refreshAll()
        }
        .onDisappear {
            noticeDismissWork?.cancel()
            store.removeDetailObserver()
            attribution.removeObserver()
        }
        .alert("卸载本地后台服务？", isPresented: $showUninstallConfirm) {
            Button("取消", role: .cancel) {}
            Button("卸载", role: .destructive) { performUninstall() }
        } message: {
            Text("将立即停止局域网网关与 DHCP 服务、恢复系统网络配置，并移除本地后台守护进程。")
        }
    }

    // MARK: - 顶部主卡片

    private var heroCard: some View {
        VStack(spacing: 0) {
            HStack(alignment: .center, spacing: 8) {
                Image(nsImage: NSApp.applicationIconImage)
                    .resizable()
                    .frame(width: 28, height: 28)
                    .clipShape(RoundedRectangle(cornerRadius: 7, style: .continuous))

                Text("本地后台服务")
                    .font(.headline.weight(.bold))
                    .foregroundStyle(.white)
                    .lineLimit(1)

                Spacer(minLength: 4)

                heroStatusChip

                Button {
                    store.refreshAll()
                    attribution.reload()
                } label: {
                    Image(systemName: "arrow.clockwise")
                        .font(.system(size: 11, weight: .bold))
                        .foregroundStyle(.white)
                        .frame(width: 24, height: 24)
                        .background(Color.white.opacity(0.22), in: Circle())
                        .overlay {
                            Circle()
                                .stroke(Color.white.opacity(0.28), lineWidth: 0.8)
                        }
                }
                .buttonStyle(.plain)
                .disabled(busy)
                .help("刷新状态")
            }
            .frame(maxWidth: .infinity, minHeight: 28, alignment: .leading)
            .padding(.horizontal, 14)
            .padding(.top, 14)
            .padding(.bottom, 10)

            Rectangle()
                .fill(Color.white.opacity(0.20))
                .frame(height: 0.5)

            VStack(alignment: .leading, spacing: 8) {
                Text(heroSummary)
                    .font(.subheadline)
                    .foregroundStyle(.white.opacity(0.84))
                    .fixedSize(horizontal: false, vertical: true)

                if store.helperNeedsUpdate && errorMessage == nil {
                    HStack(spacing: 6) {
                        Image(systemName: "arrow.down.circle.fill")
                            .font(.caption)
                            .foregroundStyle(Color(red: 1.0, green: 0.78, blue: 0.28))
                        Text("当前后台服务版本（v\(store.helperVersion)）低于主程序期望版本（v\(FlameHelperConstants.helperBuildVersion)），请运行新版安装包覆盖更新。")
                            .font(.caption)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    .foregroundStyle(.white)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 6)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(
                        Color.orange.opacity(0.28),
                        in: RoundedRectangle(cornerRadius: 10, style: .continuous)
                    )
                }

                if let err = errorMessage {
                    feedbackPill(err, isError: true)
                } else if let notice {
                    feedbackPill(notice, isError: false)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.horizontal, 14)
            .padding(.vertical, 12)

            Rectangle()
                .fill(Color.white.opacity(0.20))
                .frame(height: 0.5)

            HStack(alignment: .center, spacing: 8) {
                if store.isHelperRunning {
                    Button {
                        showUninstallConfirm = true
                    } label: {
                        Text("卸载服务")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(Color(red: 1.0, green: 0.64, blue: 0.64))
                            .padding(.horizontal, 12)
                            .frame(height: 28)
                            .background(Color.white.opacity(0.14), in: Capsule())
                            .overlay {
                                Capsule()
                                    .stroke(Color.white.opacity(0.22), lineWidth: 0.8)
                            }
                    }
                    .buttonStyle(.plain)
                    .disabled(busy)
                } else {
                    Text("可选组件，不影响核心代理使用")
                        .font(.caption)
                        .foregroundStyle(.white.opacity(0.62))
                }

                Spacer(minLength: 8)

                if store.isHelperRunning {
                    Button {
                        performRestart()
                    } label: {
                        HStack(spacing: 6) {
                            if busy {
                                ProgressView()
                                    .controlSize(.small)
                                    .tint(.black)
                            }
                            Text(busy ? "处理中" : "重启")
                                .font(.caption.weight(.semibold))
                        }
                        .foregroundStyle(Color.black.opacity(0.88))
                        .padding(.horizontal, 14)
                        .frame(height: 28)
                        .background(Color.white, in: Capsule())
                    }
                    .buttonStyle(.plain)
                    .disabled(busy)
                } else {
                    Button {
                        performWakeUp()
                    } label: {
                        HStack(spacing: 6) {
                            if busy {
                                ProgressView()
                                    .controlSize(.small)
                                    .tint(.black)
                            }
                            Text(busy ? "连接中" : "尝试连接")
                                .font(.caption.weight(.semibold))
                        }
                        .foregroundStyle(Color.black.opacity(0.88))
                        .padding(.horizontal, 14)
                        .frame(height: 28)
                        .background(Color.white, in: Capsule())
                    }
                    .buttonStyle(.plain)
                    .disabled(busy)
                }
            }
            .padding(.horizontal, 14)
            .padding(.top, 10)
            .padding(.bottom, 12)
        }
        .foregroundStyle(.white)
        .environment(\.colorScheme, .dark)
        .frame(maxWidth: .infinity, alignment: .topLeading)
        .clipShape(RoundedRectangle(cornerRadius: 24, style: .continuous))
        .background {
            let shape = RoundedRectangle(cornerRadius: 24, style: .continuous)
            shape
                .fill(Self.heroGradient)
                .glassEffect(.clear, in: shape)
                .allowsHitTesting(false)
        }
    }

    private var heroStatusChip: some View {
        let (title, dotColor): (String, Color) = {
            if store.helperNeedsUpdate { return ("需更新", .orange) }
            if store.isHelperRunning { return ("运行中", .green) }
            return ("未连接", Color.white.opacity(0.55))
        }()
        return SheetStatusChip(title: title, dotColor: dotColor)
    }

    private var heroSummary: String {
        if store.isHelperRunning {
            return "本地后台服务运行正常，已启用应用识别、透明旁路由与 DHCP 接管能力。"
        }
        return "未检测到正在运行的本地后台服务。若已安装，可点击下方「尝试连接」按需唤醒。"
    }

    private func feedbackPill(_ text: String, isError: Bool) -> some View {
        HStack(spacing: 6) {
            Image(systemName: isError ? "exclamationmark.triangle.fill" : "checkmark.circle.fill")
                .font(.caption)
            Text(text)
                .font(.caption)
                .fixedSize(horizontal: false, vertical: true)
        }
        .foregroundStyle(.white)
        .padding(.horizontal, 10)
        .padding(.vertical, 6)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(
            (isError ? Color.red : Color.green).opacity(0.24),
            in: RoundedRectangle(cornerRadius: 10, style: .continuous)
        )
    }

    // MARK: - 能力指标卡片

    private var appRecognitionCard: some View {
        SheetGlassCard(
            title: "应用识别",
            systemImage: "app.badge.checkmark",
            gradient: store.isHelperRunning ? .blue : .slate
        ) {
            VStack(alignment: .leading, spacing: 6) {
                if store.isHelperRunning {
                    HStack(alignment: .firstTextBaseline, spacing: 4) {
                        Text("\(appCount)")
                            .font(.system(size: 26, weight: .bold))
                            .monospacedDigit()
                            .foregroundStyle(.white)
                        Text("个应用")
                            .font(.subheadline.weight(.medium))
                            .foregroundStyle(.white.opacity(0.84))
                    }
                    Text("在请求页展示来源应用")
                        .font(.caption)
                        .foregroundStyle(.white.opacity(0.78))
                } else {
                    Text("未启用")
                        .font(.title3.weight(.semibold))
                        .foregroundStyle(.white)
                    Text("连接后自动识别请求来源")
                        .font(.caption)
                        .foregroundStyle(.white.opacity(0.78))
                }
            }
            .frame(maxHeight: .infinity, alignment: .topLeading)
        }
    }

    private var lanDevicesCard: some View {
        let isActive = store.isHelperRunning && (store.dhcpRunning || deviceCount > 0)
        return SheetGlassCard(
            title: "局域网设备",
            systemImage: "wifi.router",
            gradient: isActive ? .teal : .slate
        ) {
            VStack(alignment: .leading, spacing: 6) {
                if store.isHelperRunning {
                    HStack(alignment: .firstTextBaseline, spacing: 4) {
                        Text("\(deviceCount)")
                            .font(.system(size: 26, weight: .bold))
                            .monospacedDigit()
                            .foregroundStyle(.white)
                        Text("台设备")
                            .font(.subheadline.weight(.medium))
                            .foregroundStyle(.white.opacity(0.84))
                    }
                    Text(store.dhcpRunning ? "已开启接管 · \(leaseCount) 台在线" : "自动发现局域网设备")
                        .font(.caption)
                        .foregroundStyle(.white.opacity(0.78))
                } else {
                    Text("未启用")
                        .font(.title3.weight(.semibold))
                        .foregroundStyle(.white)
                    Text("自动发现与按设备接管")
                        .font(.caption)
                        .foregroundStyle(.white.opacity(0.78))
                }
            }
            .frame(maxHeight: .infinity, alignment: .topLeading)
        }
    }

    private var gatewayCard: some View {
        let gw = store.gatewayStatus
        let gradient: SheetCardGradient = {
            if store.isHelperRunning && store.gatewayRunning {
                return gw.degradedToDirect ? .orange : .green
            }
            return .slate
        }()
        let chipTitle: String = {
            if !store.isHelperRunning { return "未启用" }
            if store.gatewayRunning { return gw.degradedToDirect ? "已降级" : "运行中" }
            return "待机"
        }()

        return SheetGlassCard(
            title: "局域网网关",
            systemImage: "rectangle.connected.to.line.below",
            gradient: gradient
        ) {
            SheetStatusChip(title: chipTitle)
        } content: {
            VStack(alignment: .leading, spacing: 6) {
                if store.isHelperRunning && store.gatewayRunning {
                    HStack(alignment: .firstTextBaseline, spacing: 8) {
                        Text(gw.lanIP.isEmpty ? "已开启" : gw.lanIP)
                            .font(.title2.weight(.semibold))
                            .monospacedDigit()
                            .foregroundStyle(.white)

                        Spacer(minLength: 8)

                        if gw.dnsActive && !gw.degradedToDirect {
                            Text("DNS 代理已开启")
                                .font(.caption2.weight(.semibold))
                                .foregroundStyle(.white)
                                .padding(.horizontal, 8)
                                .padding(.vertical, 3)
                                .background(Color.white.opacity(0.22), in: Capsule())
                        }
                    }

                    Text(gw.degradedToDirect
                         ? "已自动降级为直连，避免局域网断网"
                         : "同局域网设备可将网关设为该地址以共享代理")
                        .font(.caption)
                        .foregroundStyle(.white.opacity(0.80))
                } else if store.isHelperRunning {
                    Text("待机中")
                        .font(.title3.weight(.semibold))
                        .foregroundStyle(.white)
                    Text("可在侧边栏「网关」页一键开启旁路由")
                        .font(.caption)
                        .foregroundStyle(.white.opacity(0.78))
                } else {
                    Text("未启用")
                        .font(.title3.weight(.semibold))
                        .foregroundStyle(.white)
                    Text("让同局域网的其他设备共享 Flame 代理")
                        .font(.caption)
                        .foregroundStyle(.white.opacity(0.78))
                }
            }
        }
    }

    // MARK: - 动作

    private func showNotice(_ text: String, duration: TimeInterval = 4.0) {
        noticeDismissWork?.cancel()
        notice = text
        let work = DispatchWorkItem {
            if self.notice == text {
                self.notice = nil
            }
        }
        noticeDismissWork = work
        DispatchQueue.main.asyncAfter(deadline: .now() + duration, execute: work)
    }

    private func performRestart() {
        guard !busy else { return }
        busy = true
        errorMessage = nil
        notice = nil
        store.restartHelper { result in
            busy = false
            switch result {
            case .success:
                showNotice("已重启本地后台服务")
            case .failure(let error):
                errorMessage = "重启失败：\(error.localizedDescription)"
            }
        }
    }

    private func performUninstall() {
        guard !busy else { return }
        busy = true
        errorMessage = nil
        notice = nil
        store.uninstallHelper { result in
            busy = false
            switch result {
            case .success:
                showNotice("已停止并卸载本地后台服务")
            case .failure(let error):
                errorMessage = "卸载失败：\(error.localizedDescription)"
            }
        }
    }

    private func performWakeUp() {
        guard !busy else { return }
        busy = true
        errorMessage = nil
        notice = nil
        store.wakeHelperIfInstalled { ok in
            busy = false
            if ok {
                showNotice("已连接本地后台服务")
            } else {
                errorMessage = "未检测到已安装的本地后台服务"
            }
        }
    }
}

// MARK: - Sheet 内部液态玻璃卡片组件

private struct SheetCardGradient: Equatable {
    let top: Color
    let bottom: Color

    var linearGradient: LinearGradient {
        LinearGradient(colors: [top, bottom], startPoint: .top, endPoint: .bottom)
    }

    static let blue = SheetCardGradient(
        top: Color(red: 0.16, green: 0.63, blue: 1.00),
        bottom: Color(red: 0.04, green: 0.45, blue: 0.96)
    )
    static let green = SheetCardGradient(
        top: Color(red: 0.22, green: 0.80, blue: 0.43),
        bottom: Color(red: 0.13, green: 0.66, blue: 0.33)
    )
    static let teal = SheetCardGradient(
        top: Color(red: 0.08, green: 0.78, blue: 0.72),
        bottom: Color(red: 0.02, green: 0.60, blue: 0.58)
    )
    static let orange = SheetCardGradient(
        top: Color(red: 1.00, green: 0.62, blue: 0.16),
        bottom: Color(red: 0.94, green: 0.44, blue: 0.08)
    )
    static let slate = SheetCardGradient(
        top: Color(red: 0.31, green: 0.37, blue: 0.48),
        bottom: Color(red: 0.20, green: 0.25, blue: 0.35)
    )
}

private struct SheetStatusChip: View {
    let title: String
    var dotColor: Color? = nil

    var body: some View {
        HStack(spacing: 5) {
            if let dotColor {
                Circle()
                    .fill(dotColor)
                    .frame(width: 6, height: 6)
            }
            Text(title)
                .font(.caption.weight(.semibold))
                .lineLimit(1)
        }
        .fixedSize(horizontal: true, vertical: false)
        .foregroundStyle(.white)
        .padding(.horizontal, 9)
        .frame(height: 24)
        .background(Color.white.opacity(0.22), in: Capsule())
        .overlay {
            Capsule()
                .stroke(Color.white.opacity(0.28), lineWidth: 0.8)
        }
    }
}

private struct SheetGlassCard<Accessory: View, Content: View>: View {
    let title: String
    let systemImage: String
    let gradient: SheetCardGradient
    @ViewBuilder let accessory: () -> Accessory
    @ViewBuilder let content: () -> Content

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(alignment: .center, spacing: 8) {
                Circle()
                    .fill(Color.white.opacity(0.22))
                    .frame(width: 28, height: 28)
                    .overlay {
                        Image(systemName: systemImage)
                            .font(.system(size: 14, weight: .bold))
                            .foregroundStyle(.white)
                    }
                Text(title)
                    .font(.headline.weight(.bold))
                    .foregroundStyle(.white)
                    .lineLimit(1)
                Spacer(minLength: 4)
                accessory()
                    .layoutPriority(1)
            }
            .frame(maxWidth: .infinity, minHeight: 28, alignment: .leading)
            .padding(.horizontal, 14)
            .padding(.top, 14)
            .padding(.bottom, 10)

            Rectangle()
                .fill(Color.white.opacity(0.20))
                .frame(height: 0.5)

            content()
                .padding(.top, 12)
                .padding(.horizontal, 14)
                .padding(.bottom, 14)
                .frame(maxWidth: .infinity, alignment: .topLeading)
        }
        .foregroundStyle(.white)
        .environment(\.colorScheme, .dark)
        .frame(maxWidth: .infinity, alignment: .topLeading)
        .clipShape(RoundedRectangle(cornerRadius: 24, style: .continuous))
        .background {
            let shape = RoundedRectangle(cornerRadius: 24, style: .continuous)
            shape
                .fill(gradient.linearGradient.opacity(0.76))
                .glassEffect(.clear, in: shape)
                .allowsHitTesting(false)
        }
    }
}

private extension SheetGlassCard where Accessory == EmptyView {
    init(
        title: String,
        systemImage: String,
        gradient: SheetCardGradient,
        @ViewBuilder content: @escaping () -> Content
    ) {
        self.init(
            title: title,
            systemImage: systemImage,
            gradient: gradient,
            accessory: { EmptyView() },
            content: content
        )
    }
}
