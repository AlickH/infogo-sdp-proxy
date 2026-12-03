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
                        interfacesSection(stats.interfaces)
                        policiesSection(sortedPolicies)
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
                .padding(18)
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
        .frame(width: 600, height: 660)
        .onExitCommand { dismiss() }
        .task {
            await pollLoop()
        }
    }

    private func pollLoop() async {
        while !Task.isCancelled {
            let latest = await MergedTunnel.fetchTrafficStats()
            await MainActor.run {
                self.stats = latest
                self.isLoading = false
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
                    font: .system(size: 17, weight: .bold),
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

            // 4. 速度（同一行下载 + 上传，底部峰值下载 + 上传）
            LiveStatsSummaryTile(
                icon: "speedometer",
                gradient: MetricTileGradient.orange,
                topTrailingText: "速度"
            ) {
                HStack(spacing: 12) {
                    inlineDirectionalMetric(
                        arrow: "↓",
                        value: downRateFmt.value,
                        unit: downRateFmt.unit,
                        valueFont: .system(size: 15, weight: .bold),
                        unitFont: .caption.weight(.light),
                        valueColor: .white,
                        unitColor: .white.opacity(0.80)
                    )
                    inlineDirectionalMetric(
                        arrow: "↑",
                        value: upRateFmt.value,
                        unit: upRateFmt.unit,
                        valueFont: .system(size: 15, weight: .bold),
                        unitFont: .caption.weight(.light),
                        valueColor: .white,
                        unitColor: .white.opacity(0.80)
                    )
                }
            } bottom: {
                HStack(spacing: 8) {
                    Text("峰值")
                        .font(.caption2.weight(.medium))
                        .foregroundStyle(.white.opacity(0.74))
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

    // MARK: - 2. 网络接口区块（三段式：上标题 | 中图表 | 下速度与统计）

    private func interfacesSection(_ interfaces: [MergedTunnel.InterfaceTrafficStat]) -> some View {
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
                        LiveStatsActivityCard(
                            title: iface.name,
                            systemImage: iface.name.contains("蜂窝") ? "antenna.radiowaves.left.and.right" : "wifi",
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
                            barTint: Color(red: 0.16, green: 0.62, blue: 1.0)
                        )
                    }
                }
            }
        }
    }

    // MARK: - 3. 策略区块（三段式：上标题 | 中图表 | 下速度与统计）

    private func policiesSection(_ policies: [MergedTunnel.PolicyTrafficStat]) -> some View {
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
    let barTint: Color

    private static let uploadTint = Color(red: 0.24, green: 0.68, blue: 1.0)
    private static let downloadTint = Color(red: 1.0, green: 0.68, blue: 0.20)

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
                        .fill(barTint.opacity(0.16))
                        .frame(width: 26, height: 26)
                        .overlay {
                            Image(systemName: systemImage)
                                .font(.system(size: 12.5, weight: .semibold))
                                .foregroundStyle(barTint)
                        }

                    Text(title)
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(.primary)
                        .lineLimit(1)
                        .truncationMode(.tail)

                    if let badgeText {
                        Text(badgeText)
                            .font(.system(size: 10, weight: .medium))
                            .foregroundStyle(badgeActive ? Color.green : Color.secondary)
                            .padding(.horizontal, 6)
                            .padding(.vertical, 2)
                            .background(
                                (badgeActive ? Color.green : Color.secondary).opacity(0.14),
                                in: Capsule()
                            )
                    }

                    Spacer(minLength: 8)

                    HStack(alignment: .firstTextBaseline, spacing: 2) {
                        OverviewNumericText(
                            text: totalFmt.value,
                            font: .subheadline.weight(.bold),
                            color: .primary
                        )
                        .equatable()
                        OverviewNumericText(
                            text: totalFmt.unit,
                            font: .caption.weight(.light),
                            color: .secondary
                        )
                        .equatable()
                    }
                    .lineLimit(1)
                }
                .padding(.horizontal, 14)
                .padding(.vertical, 11)

                Divider()
                    .opacity(0.55)

                // 2. 中间 24 小时分时柱状图
                PolicyHourlyBarChart(hourlyBytes: hourlyBytes, barTint: barTint)
                    .padding(.horizontal, 14)
                    .padding(.top, 12)
                    .padding(.bottom, 10)

                Divider()
                    .opacity(0.55)

                // 3. 底部：左侧实时速度（↑/↓）+ 右侧占比环与总量（↑/↓），底部附峰值
                VStack(alignment: .leading, spacing: 8) {
                    HStack(alignment: .center, spacing: 12) {
                        VStack(alignment: .leading, spacing: 6) {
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

                        Spacer(minLength: 8)

                        HStack(alignment: .center, spacing: 12) {
                            OverviewRatioRing(
                                segments: [
                                    (upRatioPermille, Self.uploadTint),
                                    (max(0, 1000 - upRatioPermille), Self.downloadTint),
                                ],
                                size: 36
                            )
                            .equatable()

                            VStack(alignment: .leading, spacing: 6) {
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
                    }

                    HStack(alignment: .firstTextBaseline, spacing: 8) {
                        Text("峰值")
                            .font(.caption2)
                            .foregroundStyle(.tertiary)
                        HStack(alignment: .firstTextBaseline, spacing: 2) {
                            Text("↓")
                                .font(.caption2.weight(.light))
                                .foregroundStyle(.tertiary)
                            OverviewNumericText(
                                text: downPeakFmt.value,
                                font: .caption2.weight(.semibold),
                                color: .secondary
                            )
                            .equatable()
                            OverviewNumericText(
                                text: downPeakFmt.unit,
                                font: .caption2.weight(.light),
                                color: .secondary.opacity(0.80)
                            )
                            .equatable()
                        }
                        HStack(alignment: .firstTextBaseline, spacing: 2) {
                            Text("↑")
                                .font(.caption2.weight(.light))
                                .foregroundStyle(.tertiary)
                            OverviewNumericText(
                                text: upPeakFmt.value,
                                font: .caption2.weight(.semibold),
                                color: .secondary
                            )
                            .equatable()
                            OverviewNumericText(
                                text: upPeakFmt.unit,
                                font: .caption2.weight(.light),
                                color: .secondary.opacity(0.80)
                            )
                            .equatable()
                        }
                        Spacer(minLength: 0)
                    }
                    .lineLimit(1)
                }
                .padding(.horizontal, 14)
                .padding(.vertical, 11)
            }
        }
    }

    private func animatedMetricRow(systemImage: String, tint: Color, value: String, unit: String) -> some View {
        HStack(spacing: 5) {
            Image(systemName: systemImage)
                .font(.system(size: 14, weight: .bold))
                .foregroundStyle(tint)
            HStack(alignment: .firstTextBaseline, spacing: 2) {
                OverviewNumericText(
                    text: value,
                    font: .subheadline.weight(.semibold),
                    color: .primary
                )
                .equatable()
                OverviewNumericText(
                    text: unit,
                    font: .caption.weight(.light),
                    color: .secondary
                )
                .equatable()
            }
            .lineLimit(1)
        }
    }
}

// MARK: - 代理卡片同款自适应表面（与 MetricTileCard adaptive 一致）

private struct LiveStatsAdaptiveCard<Content: View>: View {
    @Environment(\.colorScheme) private var colorScheme
    @ViewBuilder let content: () -> Content

    var body: some View {
        let isDark = (colorScheme == .dark)
        let shape = RoundedRectangle(cornerRadius: 16, style: .continuous)
        let fillGradient = isDark
            ? LinearGradient(
                colors: [Color(white: 0.22), Color(white: 0.155)],
                startPoint: .top,
                endPoint: .bottom
            )
            : LinearGradient(
                colors: [
                    Color(red: 0.965, green: 0.970, blue: 0.980),
                    Color(red: 0.922, green: 0.932, blue: 0.952),
                ],
                startPoint: .top,
                endPoint: .bottom
            )
        let borderColor: Color = isDark ? Color.white.opacity(0.11) : Color.black.opacity(0.08)
        let shadowColor: Color = isDark ? Color.black.opacity(0.22) : Color.black.opacity(0.05)

        content()
            .frame(maxWidth: .infinity, alignment: .leading)
            .background {
                shape
                    .fill(fillGradient)
                    .overlay {
                        shape.strokeBorder(borderColor, lineWidth: 0.75)
                    }
                    .shadow(color: shadowColor, radius: 2, y: 1)
            }
    }
}

// MARK: - 24 小时分时柱状图（0 时 / 6 时 / 12 时 / 18 时 + 右侧最大值与半值参考线）

private struct PolicyHourlyBarChart: View {
    let hourlyBytes: [UInt64]
    var barTint: Color = Color(red: 0.16, green: 0.62, blue: 1.0)

    private var ceilingBytes: UInt64 {
        hourlyBytes.max() ?? 0
    }

    var body: some View {
        let ceiling = ceilingBytes
        let chartHeight: CGFloat = 56

        VStack(alignment: .leading, spacing: 5) {
            ZStack(alignment: .bottom) {
                VStack(spacing: 0) {
                    dashedGuideLine(label: ceiling > 0 ? LiveStatsFormat.shortBytes(ceiling) : nil)
                    Spacer(minLength: 0)
                    dashedGuideLine(label: ceiling > 0 ? LiveStatsFormat.shortBytes(ceiling / 2) : nil)
                    Spacer(minLength: 0)
                }
                .frame(height: chartHeight)

                HStack(alignment: .bottom, spacing: 0) {
                    ForEach(0..<24, id: \.self) { hour in
                        let value = hour < hourlyBytes.count ? hourlyBytes[hour] : 0
                        let ratio: CGFloat = ceiling > 0 ? CGFloat(value) / CGFloat(ceiling) : 0
                        let barH = max(4.5, ratio * (chartHeight - 4))
                        Capsule(style: .continuous)
                            .fill(value > 0 ? barTint : barTint.opacity(0.35))
                            .frame(width: 5, height: barH)
                            .frame(maxWidth: .infinity, maxHeight: chartHeight, alignment: .bottom)
                    }
                }
                .padding(.trailing, 46)
            }
            .frame(height: chartHeight)

            HStack(spacing: 0) {
                ForEach([0, 6, 12, 18], id: \.self) { h in
                    Text("\(h)时")
                        .font(.system(size: 9.5).monospacedDigit())
                        .foregroundStyle(.tertiary)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
            }
            .padding(.trailing, 46)
        }
    }

    private func dashedGuideLine(label: String?) -> some View {
        HStack(spacing: 6) {
            GeometryReader { geo in
                Path { path in
                    path.move(to: CGPoint(x: 0, y: 0.5))
                    path.addLine(to: CGPoint(x: geo.size.width, y: 0.5))
                }
                .stroke(
                    Color.secondary.opacity(0.24),
                    style: StrokeStyle(lineWidth: 0.6, dash: [2, 3])
                )
            }
            .frame(height: 1)

            Text(label ?? " ")
                .font(.system(size: 9.5).monospacedDigit())
                .foregroundStyle(.tertiary)
                .frame(width: 42, alignment: .trailing)
                .lineLimit(1)
        }
    }
}

// MARK: - 格式化工具

private enum LiveStatsFormat {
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
            return "\(hours) 小时 \(minutes) 分钟"
        }
        if minutes > 0 {
            return "\(minutes) 分钟 \(secs) 秒"
        }
        return "\(secs) 秒"
    }

    static func startTimeParts(_ start: Date, now: Date) -> (clock: String, dayLabel: String) {
        let clockFormatter = DateFormatter()
        clockFormatter.dateFormat = "HH:mm"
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
            let df = DateFormatter()
            df.dateFormat = "M月d日"
            dayLabel = df.string(from: start)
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
