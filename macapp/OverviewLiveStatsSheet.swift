import SwiftUI
import FlameShared

// MARK: - 网络活动「实时统计」Sheet
// - 顶部：4 张代理风格小卡片（空心图标 + 首页同款 OverviewNumericText 数字/单位样式与滚动动画）
// - 网络接口 & 策略：统一采用「网络活动」三段式布局（上标题 | 中 24h 图表 | 下速度与总量统计）

struct OverviewLiveStatsSheet: View {
    @Environment(\.dismiss) private var dismiss

    private enum PolicySort: String, CaseIterable, Identifiable {
        case traffic = "按总流量"
        case rate = "按实时速率"
        case name = "按名称"

        var id: String { rawValue }
    }

    @State private var stats: MergedTunnel.LiveTrafficStats?
    @State private var sortMode: PolicySort = .traffic
    @State private var isLoading = true
    @State private var showWiFiPrompt = false
    private let scrollState = LiveStatsScrollState()

    private var activeInterfaceBSD: String {
        stats?.interfaces.first(where: { $0.active })?.bsdName ?? ""
    }

    private var sortedPolicies: [MergedTunnel.PolicyTrafficStat] {
        guard let list = stats?.policies else { return [] }
        switch sortMode {
        case .traffic:
            return list.sorted { lhs, rhs in
                if lhs.totalBytes != rhs.totalBytes { return lhs.totalBytes > rhs.totalBytes }
                return lhs.name.localizedStandardCompare(rhs.name) == .orderedAscending
            }
        case .rate:
            return list.sorted { lhs, rhs in
                if lhs.totalRate != rhs.totalRate { return lhs.totalRate > rhs.totalRate }
                if lhs.totalBytes != rhs.totalBytes { return lhs.totalBytes > rhs.totalBytes }
                return lhs.name.localizedStandardCompare(rhs.name) == .orderedAscending
            }
        case .name:
            return list.sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
        }
    }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 20) {
                    if let stats {
                        summaryCards(stats)
                        interfacesSection(stats.interfaces, now: stats.now)
                        policiesSection(sortedPolicies, now: stats.now)
                    } else if isLoading {
                        ProgressView("正在读取实时统计…")
                            .frame(maxWidth: .infinity, minHeight: 280)
                    } else {
                        ContentUnavailableView(
                            "隧道未连接",
                            systemImage: "waveform.path.ecg",
                            description: Text("连接隧道后将在此显示运行时长、网络接口与各策略实时统计。")
                        )
                        .frame(maxWidth: .infinity, minHeight: 320)
                    }
                }
                .padding(16)
            }
            .onScrollPhaseChange { _, newPhase in
                scrollState.isScrolling = newPhase.isScrolling
            }
            .toolbar {
                ToolbarItem(placement: .principal) {
                    HStack(spacing: 6) {
                        Image(systemName: "waveform.path.ecg")
                            .font(.system(size: 13.5, weight: .semibold))
                            .foregroundStyle(.secondary)
                        Text("实时统计")
                            .font(.headline)
                    }
                }
                ToolbarItem(placement: .cancellationAction) {
                    Button("关闭") { dismiss() }
                }
            }
        }
        .frame(width: 480, height: 460)
        .onExitCommand { dismiss() }
        .onAppear { WiFiName.shared.refresh(forceReport: true) }
        .onChange(of: activeInterfaceBSD) { WiFiName.shared.refresh(forceReport: true) }
        .alert("显示 Wi-Fi 名称需要定位权限", isPresented: $showWiFiPrompt) {
            if WiFiName.shared.isAuthorized {
                Button("好", role: .cancel) {}
            } else if WiFiName.shared.status == .denied || WiFiName.shared.status == .restricted {
                Button("打开系统设置") {
                    if let url = URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_LocationServices") {
                        NSWorkspace.shared.open(url)
                    }
                }
                Button("取消", role: .cancel) {}
            } else {
                Button("允许") { WiFiName.shared.requestAccess() }
                Button("不允许", role: .cancel) {}
            }
        } message: {
            Text("macOS 把 Wi-Fi 名称当作位置信息，读取当前网络名需要定位权限。权限只用于在本机显示名称，不获取坐标、也不上传。")
        }
        .task {
            await pollLoop()
        }
    }

    private func pollLoop() async {
        while !Task.isCancelled {
            let canPoll = await MainActor.run { AppWindowVisibility.shared.isVisible }
            if canPoll && (!scrollState.isScrolling || stats == nil) {
                let latest = await MergedTunnel.fetchTrafficStats()
                await MainActor.run {
                    if !scrollState.isScrolling || self.stats == nil {
                        self.stats = latest
                        self.isLoading = false
                    }
                }
            }
            try? await Task.sleep(for: .seconds(1))
        }
    }

    // MARK: - 1. 顶部 4 张代理风格小卡片（2×2 网格，空心图标 + 首页同款数字/单位滚动动画）

    private func summaryCards(_ stats: MergedTunnel.LiveTrafficStats) -> some View {
        let elapsed = max(0, stats.now.timeIntervalSince(stats.startedAt))
        let startMeta = LiveStatsFormat.startTimeParts(stats.startedAt, now: stats.now)
        let totalFmt = OverviewFormat.splitBytes(stats.totalBytes)
        let downTotalFmt = OverviewFormat.splitBytes(stats.totalIn)
        let upTotalFmt = OverviewFormat.splitBytes(stats.totalOut)
        let downRateFmt = OverviewFormat.splitRate(stats.rateIn)
        let upRateFmt = OverviewFormat.splitRate(stats.rateOut)
        let downPeakFmt = OverviewFormat.splitRate(stats.peakIn)
        let upPeakFmt = OverviewFormat.splitRate(stats.peakOut)

        let columns = [
            GridItem(.flexible(), spacing: 12),
            GridItem(.flexible(), spacing: 12),
        ]
        return LazyVGrid(columns: columns, spacing: 12) {
            // 1. 运行时长
            LiveStatsSummaryTile(
                icon: "clock",
                gradient: MetricTileGradient.blue,
                topTrailingText: "运行时长"
            ) {
                OverviewNumericText(
                    text: LiveStatsFormat.duration(elapsed),
                    font: .system(size: 18, weight: .bold),
                    color: .white
                )
                .equatable()
                .lineLimit(1)
            } bottom: {
                MetricTileCaptionText(text: "隧道运行中")
            }

            // 2. 开始时间
            LiveStatsSummaryTile(
                icon: "calendar.badge.clock",
                gradient: MetricTileGradient.teal,
                topTrailingText: "开始时间"
            ) {
                OverviewNumericText(
                    text: startMeta.clock,
                    font: .system(size: 18, weight: .bold),
                    color: .white
                )
                .equatable()
                .lineLimit(1)
            } bottom: {
                MetricTileCaptionText(text: startMeta.dayLabel)
            }

            // 3. 流量
            LiveStatsSummaryTile(
                icon: "arrow.up.arrow.down.circle",
                gradient: MetricTileGradient.green,
                topTrailingText: "流量"
            ) {
                animatedValueUnit(
                    value: totalFmt.value,
                    unit: totalFmt.unit,
                    valueFont: .system(size: 18, weight: .bold),
                    unitFont: .subheadline.weight(.light),
                    valueColor: .white,
                    unitColor: .white.opacity(0.80)
                )
            } bottom: {
                HStack(spacing: 10) {
                    inlineDirectionalMetric(
                        arrow: "↓",
                        value: downTotalFmt.value,
                        unit: downTotalFmt.unit,
                        valueFont: .caption.weight(.semibold),
                        unitFont: .caption2.weight(.light),
                        valueColor: .white.opacity(0.92),
                        unitColor: .white.opacity(0.76)
                    )
                    inlineDirectionalMetric(
                        arrow: "↑",
                        value: upTotalFmt.value,
                        unit: upTotalFmt.unit,
                        valueFont: .caption.weight(.semibold),
                        unitFont: .caption2.weight(.light),
                        valueColor: .white.opacity(0.92),
                        unitColor: .white.opacity(0.76)
                    )
                }
            }

            // 4. 速度（同一行下载 + 上传，底部峰值用无圈箭头 + 白色「峰值」tag 置于速度之后）
            LiveStatsSummaryTile(
                icon: "speedometer",
                gradient: MetricTileGradient.orange,
                topTrailingText: "速度"
            ) {
                HStack(spacing: 10) {
                    inlineSymbolDirectionalMetric(
                        systemImage: "arrow.down.circle",
                        value: downRateFmt.value,
                        unit: downRateFmt.unit,
                        iconFont: .system(size: 15, weight: .bold),
                        valueFont: .system(size: 18, weight: .bold),
                        unitFont: .caption.weight(.light),
                        valueColor: .white,
                        unitColor: .white.opacity(0.80)
                    )
                    inlineSymbolDirectionalMetric(
                        systemImage: "arrow.up.circle",
                        value: upRateFmt.value,
                        unit: upRateFmt.unit,
                        iconFont: .system(size: 15, weight: .bold),
                        valueFont: .system(size: 18, weight: .bold),
                        unitFont: .caption.weight(.light),
                        valueColor: .white,
                        unitColor: .white.opacity(0.80)
                    )
                }
            } bottom: {
                HStack(spacing: 6) {
                    inlineDirectionalMetric(
                        arrow: "↓",
                        value: downPeakFmt.value,
                        unit: downPeakFmt.unit,
                        valueFont: .caption.weight(.semibold),
                        unitFont: .caption2.weight(.light),
                        valueColor: .white.opacity(0.92),
                        unitColor: .white.opacity(0.76)
                    )
                    inlineDirectionalMetric(
                        arrow: "↑",
                        value: upPeakFmt.value,
                        unit: upPeakFmt.unit,
                        valueFont: .caption.weight(.semibold),
                        unitFont: .caption2.weight(.light),
                        valueColor: .white.opacity(0.92),
                        unitColor: .white.opacity(0.76)
                    )
                    Text("峰值")
                        .font(.system(size: 8.5, weight: .light))
                        .foregroundStyle(.white.opacity(0.92))
                        .padding(.horizontal, 4)
                        .frame(height: 12)
                        .background(.white.opacity(0.22), in: RoundedRectangle(cornerRadius: 3.5, style: .continuous))
                        .lineLimit(1)
                }
            }
        }
    }

    private func animatedValueUnit(
        value: String,
        unit: String,
        valueFont: Font,
        unitFont: Font,
        valueColor: Color,
        unitColor: Color
    ) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 2) {
            OverviewNumericText(text: value, font: valueFont, color: valueColor)
                .equatable()
            OverviewNumericText(text: unit, font: unitFont, color: unitColor)
                .equatable()
        }
        .lineLimit(1)
    }

    private func inlineDirectionalMetric(
        arrow: String,
        value: String,
        unit: String,
        valueFont: Font,
        unitFont: Font,
        valueColor: Color,
        unitColor: Color
    ) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 2) {
            Text(arrow)
                .font(unitFont)
                .foregroundStyle(unitColor)
            OverviewNumericText(text: value, font: valueFont, color: valueColor)
                .equatable()
            OverviewNumericText(text: unit, font: unitFont, color: unitColor)
                .equatable()
        }
        .lineLimit(1)
    }

    private func inlineSymbolDirectionalMetric(
        systemImage: String,
        value: String,
        unit: String,
        iconFont: Font,
        valueFont: Font,
        unitFont: Font,
        valueColor: Color,
        unitColor: Color
    ) -> some View {
        HStack(alignment: .center, spacing: 3) {
            Image(systemName: systemImage)
                .font(iconFont)
                .foregroundStyle(valueColor)
            HStack(alignment: .firstTextBaseline, spacing: 2) {
                OverviewNumericText(text: value, font: valueFont, color: valueColor)
                    .equatable()
                OverviewNumericText(text: unit, font: unitFont, color: unitColor)
                    .equatable()
            }
        }
        .lineLimit(1)
    }

    // MARK: - 2. 网络接口区块（三段式：上标题 | 中图表 | 下速度与统计）

    private func interfacesSection(_ interfaces: [MergedTunnel.InterfaceTrafficStat], now: Date) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            TileSectionHeader(title: "网络接口", count: interfaces.count) {}

            if interfaces.isEmpty {
                LiveStatsAdaptiveCard {
                    Text("暂无接口流量数据")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(14)
                }
            } else {
                LazyVStack(spacing: 12) {
                    ForEach(interfaces) { iface in
                        // NE 已按 SSID 拆分时直接使用 iface.name（Wi-Fi · <SSID>）；
                        // 仅当 NE 尚未携带 SSID 且为当前活跃 Wi-Fi 时才回退用前端 WiFiName 拼接，避免覆盖历史 Wi-Fi 名称。
                        let fallbackSSID: String? = (iface.kind == "wifi" && iface.ssid == nil && iface.active)
                            ? WiFiName.shared.ssid
                            : nil
                        let showNamePrompt = (iface.kind == "wifi" && iface.active && iface.ssid == nil && WiFiName.shared.ssid == nil)
                        LiveStatsActivityCard(
                            title: iface.name,
                            systemImage: iface.kind == "cellular" ? "antenna.radiowaves.left.and.right" : "wifi",
                            kind: iface.kind,
                            ssid: fallbackSSID,
                            onRequestWiFiName: showNamePrompt ? { showWiFiPrompt = true } : nil,
                            badgeText: iface.active ? "活跃" : "空闲",
                            badgeActive: iface.active,
                            totalBytes: iface.totalBytes,
                            totalIn: iface.totalIn,
                            totalOut: iface.totalOut,
                            rateIn: iface.rateIn,
                            rateOut: iface.rateOut,
                            peakIn: iface.peakIn,
                            peakOut: iface.peakOut,
                            hourlyBytes: iface.hourly,
                            currentHour: Calendar.current.component(.hour, from: now),
                            barTint: Color(red: 0.16, green: 0.62, blue: 1.0)
                        )
                    }
                }
            }
        }
    }

    // MARK: - 3. 策略区块（三段式：上标题 | 中图表 | 下速度与统计）

    private func policiesSection(_ policies: [MergedTunnel.PolicyTrafficStat], now: Date) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            TileSectionHeader(title: "策略", count: policies.count) {
                Menu {
                    ForEach(PolicySort.allCases) { option in
                        Button {
                            sortMode = option
                        } label: {
                            if sortMode == option {
                                Label(option.rawValue, systemImage: "checkmark")
                            } else {
                                Text(option.rawValue)
                            }
                        }
                    }
                } label: {
                    HStack(spacing: 4) {
                        Image(systemName: "line.3.horizontal.decrease.circle.fill")
                            .font(.system(size: 14, weight: .semibold))
                        Text(sortMode.rawValue)
                            .font(.caption.weight(.medium))
                    }
                    .foregroundStyle(Color.accentColor)
                    .contentShape(Rectangle())
                }
                .menuStyle(.borderlessButton)
                .fixedSize()
                .help("排序策略列表")
            }

            if policies.isEmpty {
                LiveStatsAdaptiveCard {
                    Text("当前会话尚未产生策略流量")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(14)
                }
            } else {
                LazyVStack(spacing: 12) {
                    ForEach(policies) { policy in
                        LiveStatsActivityCard(
                            title: policy.name,
                            systemImage: policyIcon(for: policy.name),
                            badgeText: policy.isIdle ? "空闲" : nil,
                            badgeActive: !policy.isIdle,
                            totalBytes: policy.totalBytes,
                            totalIn: policy.totalIn,
                            totalOut: policy.totalOut,
                            rateIn: policy.rateIn,
                            rateOut: policy.rateOut,
                            peakIn: policy.peakIn,
                            peakOut: policy.peakOut,
                            hourlyBytes: policy.hourly,
                            currentHour: Calendar.current.component(.hour, from: now),
                            barTint: Color(red: 0.16, green: 0.62, blue: 1.0)
                        )
                    }
                }
            }
        }
    }

    private func policyIcon(for name: String) -> String {
        let upper = name.uppercased()
        if upper == "DIRECT" { return "arrow.up.right.circle" }
        if upper.hasPrefix("REJECT") { return "hand.raised" }
        return "network"
    }
}

// MARK: - 顶部代理风格小卡片（与 MetricTileCard 参数一致，支持自定义动态数字内容）

private struct LiveStatsSummaryTile<Primary: View, Bottom: View>: View {
    let icon: String
    let gradient: LinearGradient
    let topTrailingText: String
    @ViewBuilder let primary: () -> Primary
    @ViewBuilder let bottom: () -> Bottom

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(alignment: .top, spacing: 8) {
                Image(systemName: icon)
                    .font(.system(size: 20, weight: .semibold))
                    .foregroundStyle(.white)
                    .frame(width: 22, height: 22)

                Spacer(minLength: 0)

                MetricTileUnitText(text: topTrailingText)
            }
            .frame(height: 22)

            Spacer(minLength: 10)

            primary()
                .frame(maxWidth: .infinity, alignment: .leading)

            bottom()
                .frame(maxWidth: .infinity, minHeight: 16, alignment: .leading)
                .padding(.top, 4)
        }
        .padding(14)
        .frame(maxWidth: .infinity, minHeight: 108, maxHeight: 108, alignment: .leading)
        .background {
            RoundedRectangle(cornerRadius: AppCornerRadius.tile, style: .continuous)
                .fill(gradient)
        }
    }
}

// MARK: - 网络活动风格三段式统计卡（上标题 | 中 24h 图表 | 下左速度 + 右占比环与统计）

private struct LiveStatsActivityCard: View {
    let title: String
    let systemImage: String
    var kind: String = "other"
    var ssid: String?
    var onRequestWiFiName: (() -> Void)?
    let badgeText: String?
    let badgeActive: Bool
    let totalBytes: UInt64
    let totalIn: UInt64
    let totalOut: UInt64
    let rateIn: Double
    let rateOut: Double
    let peakIn: Double
    let peakOut: Double
    let hourlyBytes: [UInt64]
    let currentHour: Int
    let barTint: Color

    private static let uploadTint = Color(red: 0.44, green: 0.84, blue: 1.0)
    private static let downloadTint = Color(red: 1.0, green: 0.80, blue: 0.32)
    private static let activeBadgeTint = Color(red: 0.45, green: 0.96, blue: 0.58)

    private var upRatioPermille: Double {
        let sum = Double(totalIn) + Double(totalOut)
        guard sum > 0 else { return 500 }
        return (Double(totalOut) / sum * 1000.0).rounded()
    }

    var body: some View {
        let totalFmt = OverviewFormat.splitBytes(totalBytes)
        let upRateFmt = OverviewFormat.splitRate(rateOut)
        let downRateFmt = OverviewFormat.splitRate(rateIn)
        let upTotalFmt = OverviewFormat.splitBytes(totalOut)
        let downTotalFmt = OverviewFormat.splitBytes(totalIn)
        let downPeakFmt = OverviewFormat.splitRate(peakIn)
        let upPeakFmt = OverviewFormat.splitRate(peakOut)

        LiveStatsAdaptiveCard {
            VStack(spacing: 0) {
                // 1. 顶部标题栏
                HStack(alignment: .center, spacing: 8) {
                    Circle()
                        .fill(Color.white.opacity(0.20))
                        .frame(width: 26, height: 26)
                        .overlay {
                            Image(systemName: systemImage)
                                .font(.system(size: 12.5, weight: .semibold))
                                .foregroundStyle(.white)
                        }

                    Text(ssid.map { "Wi-Fi · \($0)" } ?? title)
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(.white)
                        .lineLimit(1)
                        .truncationMode(.tail)

                    if let badgeText {
                        Text(badgeText)
                            .font(.system(size: 10, weight: .medium))
                            .foregroundStyle(badgeActive ? Self.activeBadgeTint : Color.white.opacity(0.78))
                            .padding(.horizontal, 6)
                            .padding(.vertical, 2)
                            .background(
                                (badgeActive ? Self.activeBadgeTint : Color.white).opacity(0.18),
                                in: Capsule()
                            )
                    }

                    if kind == "wifi", ssid == nil, let onRequestWiFiName {
                        Button(action: onRequestWiFiName) {
                            HStack(spacing: 3) {
                                Image(systemName: "wifi")
                                    .font(.system(size: 9, weight: .semibold))
                                Text("名称")
                                    .font(.system(size: 10, weight: .medium))
                            }
                            .foregroundStyle(.white.opacity(0.88))
                            .padding(.horizontal, 6)
                            .padding(.vertical, 2)
                            .background(Color.white.opacity(0.14), in: Capsule())
                        }
                        .buttonStyle(.plain)
                        .help("显示当前 Wi-Fi 名称需要定位权限")
                    }

                    Spacer(minLength: 8)

                    HStack(alignment: .firstTextBaseline, spacing: 2) {
                        Text(totalFmt.value)
                            .font(.subheadline.weight(.bold))
                            .monospacedDigit()
                            .foregroundStyle(.white)
                        Text(totalFmt.unit)
                            .font(.caption.weight(.light))
                            .foregroundStyle(.white.opacity(0.78))
                    }
                    .lineLimit(1)
                }
                .padding(.horizontal, 14)
                .padding(.vertical, 11)

                Rectangle()
                    .fill(Color.white.opacity(0.18))
                    .frame(height: 0.5)

                // 2. 中间 24 小时分时柱状图
                PolicyHourlyBarChart(hourlyBytes: hourlyBytes, currentHour: currentHour, barTint: Self.uploadTint)
                    .equatable()
                    .padding(.horizontal, 14)
                    .padding(.top, 12)
                    .padding(.bottom, 10)

                Rectangle()
                    .fill(Color.white.opacity(0.18))
                    .frame(height: 0.5)

                // 3. 底部：实时 + 峰值 + 占比环（与网络活动同尺寸）+ 合计，上方带列标题行（与数字左对齐，右侧区块居右）
                HStack(alignment: .bottom, spacing: 10) {
                    HStack(alignment: .bottom, spacing: 12) {
                        metricColumn(title: "实时") {
                            animatedMetricRow(
                                systemImage: "arrow.up.circle",
                                tint: Self.uploadTint,
                                value: upRateFmt.value,
                                unit: upRateFmt.unit
                            )
                            animatedMetricRow(
                                systemImage: "arrow.down.circle",
                                tint: Self.downloadTint,
                                value: downRateFmt.value,
                                unit: downRateFmt.unit
                            )
                        }
                        .frame(minWidth: 96, alignment: .leading)

                        metricColumn(title: "峰值") {
                            animatedMetricRow(
                                systemImage: "arrow.up.circle",
                                tint: Self.uploadTint,
                                value: upPeakFmt.value,
                                unit: upPeakFmt.unit
                            )
                            animatedMetricRow(
                                systemImage: "arrow.down.circle",
                                tint: Self.downloadTint,
                                value: downPeakFmt.value,
                                unit: downPeakFmt.unit
                            )
                        }
                    }

                    Spacer(minLength: 8)

                    HStack(alignment: .bottom, spacing: 12) {
                        OverviewRatioRing(
                            segments: [
                                (upRatioPermille, Self.uploadTint),
                                (max(0, 1000 - upRatioPermille), Self.downloadTint),
                            ]
                        )
                        .equatable()

                        metricColumn(title: "合计") {
                            animatedMetricRow(
                                systemImage: "arrow.up.circle.fill",
                                tint: Self.uploadTint,
                                value: upTotalFmt.value,
                                unit: upTotalFmt.unit
                            )
                            animatedMetricRow(
                                systemImage: "arrow.down.circle.fill",
                                tint: Self.downloadTint,
                                value: downTotalFmt.value,
                                unit: downTotalFmt.unit
                            )
                        }
                    }
                    .fixedSize(horizontal: true, vertical: false)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.horizontal, 14)
                .padding(.vertical, 11)
            }
        }
    }

    private static let metricIconWidth: CGFloat = 16
    private static let metricIconSpacing: CGFloat = 5

    private func metricColumn<Rows: View>(title: String, @ViewBuilder rows: () -> Rows) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(title)
                .font(.caption2.weight(.medium))
                .foregroundStyle(.white.opacity(0.72))
                .padding(.leading, Self.metricIconWidth + Self.metricIconSpacing)
            VStack(alignment: .leading, spacing: 8) {
                rows()
            }
            .frame(minHeight: 46, alignment: .center)
        }
    }

    private func animatedMetricRow(systemImage: String, tint: Color, value: String, unit: String) -> some View {
        HStack(spacing: Self.metricIconSpacing) {
            Image(systemName: systemImage)
                .font(.system(size: 14, weight: .bold))
                .foregroundStyle(tint)
                .frame(width: Self.metricIconWidth, alignment: .center)
            HStack(alignment: .firstTextBaseline, spacing: 2) {
                Text(value)
                    .font(.subheadline.weight(.semibold))
                    .monospacedDigit()
                    .foregroundStyle(.white)
                Text(unit)
                    .font(.caption.weight(.light))
                    .foregroundStyle(.white.opacity(0.78))
            }
            .lineLimit(1)
        }
    }
}

// MARK: - 网络接口与策略卡片表面（基于 #7D8795 的灰蓝渐变，与节点卡片一致）

private struct LiveStatsAdaptiveCard<Content: View>: View {
    @ViewBuilder let content: () -> Content

    var body: some View {
        let shape = RoundedRectangle(cornerRadius: 16, style: .continuous)

        content()
            .environment(\.colorScheme, .dark)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background {
                shape.fill(MetricTileGradient.slate)
            }
    }
}

/// 非可观察滚动状态盒：滚动期间跳过 1Hz 全表刷新，且切换时不触发 SwiftUI 视图树重算。
@MainActor
private final class LiveStatsScrollState {
    var isScrolling = false
}

// MARK: - 24 小时分时圆圈折线图（单 Canvas 绘制，零 GeometryReader 与离屏 compositingGroup）

private struct PolicyHourlyBarChart: View, Equatable {
    let hourlyBytes: [UInt64]
    let currentHour: Int
    var barTint: Color = Color(red: 0.44, green: 0.84, blue: 1.0)

    nonisolated static func == (lhs: Self, rhs: Self) -> Bool {
        lhs.hourlyBytes == rhs.hourlyBytes && lhs.currentHour == rhs.currentHour
    }

    private var ceilingBytes: UInt64 {
        hourlyBytes.max() ?? 0
    }

    var body: some View {
        let ceiling = ceilingBytes
        let chartHeight: CGFloat = 56
        let ringDiameter: CGFloat = 5
        let ringRadius: CGFloat = ringDiameter / 2
        let ringStroke: CGFloat = 1.4
        let lineWidth: CGFloat = 1.8
        let topLabel = ceiling > 0 ? LiveStatsFormat.shortBytes(ceiling) : " "
        let midLabel = ceiling > 0 ? LiveStatsFormat.shortBytes(ceiling / 2) : " "

        VStack(alignment: .leading, spacing: 5) {
            HStack(alignment: .top, spacing: 4) {
                Canvas { ctx, size in
                    let width = size.width
                    let height = size.height
                    let horizontalInset = ringRadius + 1
                    let verticalInset = ringRadius + 2
                    let usableW = max(1, width - horizontalInset * 2)
                    let usableH = max(1, height - verticalInset * 2)
                    let points: [CGPoint] = (0..<24).map { hour in
                        let value = hour < hourlyBytes.count ? hourlyBytes[hour] : 0
                        let ratio: CGFloat = ceiling > 0 ? CGFloat(value) / CGFloat(ceiling) : 0
                        let x = horizontalInset + usableW * CGFloat(hour) / 23.0
                        let y = (height - verticalInset) - ratio * usableH
                        return CGPoint(x: x, y: y)
                    }
                    let strokeTint = ceiling > 0 ? barTint : barTint.opacity(0.42)
                    let elapsedHour = min(max(currentHour, 0), 23)

                    // 1. 水平参考虚线（顶部 / 中间）
                    var hGuide = Path()
                    hGuide.move(to: CGPoint(x: 0, y: 0.5))
                    hGuide.addLine(to: CGPoint(x: width, y: 0.5))
                    hGuide.move(to: CGPoint(x: 0, y: height * 0.5))
                    hGuide.addLine(to: CGPoint(x: width, y: height * 0.5))
                    ctx.stroke(hGuide, with: .color(.white.opacity(0.24)),
                               style: StrokeStyle(lineWidth: 0.6, dash: [2, 3]))

                    // 2. 垂直参考虚线（0 / 6 / 12 / 18 时）
                    var vGuide = Path()
                    for hour in [0, 6, 12, 18] {
                        let x = horizontalInset + usableW * CGFloat(hour) / 23.0
                        vGuide.move(to: CGPoint(x: x, y: 0))
                        vGuide.addLine(to: CGPoint(x: x, y: height))
                    }
                    ctx.stroke(vGuide, with: .color(.white.opacity(0.16)),
                               style: StrokeStyle(lineWidth: 0.6, dash: [2, 3]))

                    // 3. 折线段（两端各缩进圆点半径，自然留出空心圆心，无需离屏 compositingGroup）
                    func addTrimmedSegment(to path: inout Path, from a: CGPoint, to b: CGPoint) {
                        let dx = b.x - a.x
                        let dy = b.y - a.y
                        let dist = hypot(dx, dy)
                        let trim = ringRadius + ringStroke * 0.25
                        guard dist > trim * 2 else { return }
                        let ux = dx / dist
                        let uy = dy / dist
                        path.move(to: CGPoint(x: a.x + ux * trim, y: a.y + uy * trim))
                        path.addLine(to: CGPoint(x: b.x - ux * trim, y: b.y - uy * trim))
                    }

                    var actualLine = Path()
                    if elapsedHour > 0 {
                        for i in 0..<elapsedHour {
                            addTrimmedSegment(to: &actualLine, from: points[i], to: points[i + 1])
                        }
                    }
                    ctx.stroke(actualLine, with: .color(strokeTint),
                               style: StrokeStyle(lineWidth: lineWidth, lineCap: .round, lineJoin: .round))

                    if elapsedHour < 23 {
                        var futureLine = Path()
                        for i in elapsedHour..<23 {
                            addTrimmedSegment(to: &futureLine, from: points[i], to: points[i + 1])
                        }
                        ctx.stroke(futureLine, with: .color(.white.opacity(0.22)),
                                   style: StrokeStyle(lineWidth: lineWidth, lineCap: .round, lineJoin: .round))
                    }

                    // 4. 空心圆点
                    var actualCircles = Path()
                    for i in 0...elapsedHour {
                        let pt = points[i]
                        actualCircles.addEllipse(in: CGRect(x: pt.x - ringRadius, y: pt.y - ringRadius, width: ringDiameter, height: ringDiameter))
                    }
                    ctx.stroke(actualCircles, with: .color(strokeTint), lineWidth: ringStroke)

                    if elapsedHour < 23 {
                        var futureCircles = Path()
                        for i in (elapsedHour + 1)...23 {
                            let pt = points[i]
                            futureCircles.addEllipse(in: CGRect(x: pt.x - ringRadius, y: pt.y - ringRadius, width: ringDiameter, height: ringDiameter))
                        }
                        ctx.stroke(futureCircles, with: .color(.white.opacity(0.22)), lineWidth: ringStroke)
                    }
                }
                .frame(height: chartHeight)

                VStack(alignment: .trailing, spacing: 0) {
                    Text(topLabel)
                        .font(.system(size: 9.5).monospacedDigit())
                        .foregroundStyle(.white.opacity(0.72))
                        .lineLimit(1)
                    Spacer(minLength: 0)
                    Text(midLabel)
                        .font(.system(size: 9.5).monospacedDigit())
                        .foregroundStyle(.white.opacity(0.72))
                        .lineLimit(1)
                    Spacer(minLength: 0)
                }
                .frame(width: 42, height: chartHeight, alignment: .trailing)
            }

            HStack(spacing: 0) {
                ForEach([0, 6, 12, 18], id: \.self) { h in
                    Text("\(h)时")
                        .font(.system(size: 9.5).monospacedDigit())
                        .foregroundStyle(.white.opacity(0.72))
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
            }
            .padding(.trailing, 46)
        }
    }
}

// MARK: - 格式化工具

private enum LiveStatsFormat {
    private static let clockFormatter: DateFormatter = {
        let df = DateFormatter()
        df.dateFormat = "HH:mm"
        return df
    }()

    private static let monthDayFormatter: DateFormatter = {
        let df = DateFormatter()
        df.dateFormat = "M月d日"
        return df
    }()

    static func duration(_ seconds: TimeInterval) -> String {
        let total = max(0, Int(seconds))
        let days = total / 86400
        let hours = (total % 86400) / 3600
        let minutes = (total % 3600) / 60
        let secs = total % 60
        if days > 0 {
            return "\(days) 天 \(hours) 小时 \(minutes) 分钟"
        }
        if hours > 0 {
            return "\(hours) 小时 \(minutes) 分钟 \(secs) 秒"
        }
        if minutes > 0 {
            return "\(minutes) 分钟 \(secs) 秒"
        }
        return "\(secs) 秒"
    }

    static func startTimeParts(_ start: Date, now: Date) -> (clock: String, dayLabel: String) {
        let clock = clockFormatter.string(from: start)

        let cal = Calendar.current
        let startDay = cal.startOfDay(for: start)
        let nowDay = cal.startOfDay(for: now)
        let diff = cal.dateComponents([.day], from: startDay, to: nowDay).day ?? 0
        let dayLabel: String
        switch diff {
        case 0: dayLabel = "今天"
        case 1: dayLabel = "昨天"
        case 2: dayLabel = "前天"
        default:
            dayLabel = monthDayFormatter.string(from: start)
        }
        return (clock, dayLabel)
    }

    static func shortBytes(_ value: UInt64) -> String {
        let units = ["B", "KB", "MB", "GB", "TB"]
        var v = Double(value)
        var idx = 0
        while v >= 1024 && idx < units.count - 1 {
            v /= 1024
            idx += 1
        }
        if v >= 10 || idx == 0 {
            return String(format: "%.0f %@", v, units[idx])
        }
        return String(format: "%.1f %@", v, units[idx])
    }
}
