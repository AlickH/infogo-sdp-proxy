import SwiftUI

// MARK: - 1. 网络活动 (Network Activity)

struct OverviewNetworkActivityCard: View {
    var onNavigate: ((MainSection) -> Void)?
    @State private var showingLiveStats = false

    var body: some View {
        OverviewGlassCard(
            title: "网络活动",
            systemImage: "waveform.path.ecg.rectangle",
            gradient: .blue,
            contentHorizontalPadding: 0,
            contentTopPadding: 0
        ) {
            OverviewGlassCapsuleButton(title: "实时统计") {
                showingLiveStats = true
            }
        } content: {
            NetworkActivityContent()
        }
        .sheet(isPresented: $showingLiveStats) {
            OverviewLiveStatsSheet()
        }
    }
}

/// 卡片内容壳：本身不读 store，由 4 个细粒度叶视图各自观察自己的字段，
/// 速率变化不再牵连总量文本与 Swift Charts 圆环重算，全部动画保持原样。
private struct NetworkActivityContent: View {
    var body: some View {
        VStack(spacing: 12) {
            VStack(spacing: 0) {
                NetworkActivityDumbbellLeaf()
                Rectangle()
                    .fill(Color.white.opacity(0.20))
                    .frame(height: 0.5)
            }

            HStack(alignment: .center, spacing: 12) {
                NetworkActivityRatesLeaf()

                Spacer(minLength: 8)

                HStack(alignment: .center, spacing: 12) {
                    NetworkActivityRatioRingLeaf()
                    NetworkActivityTotalsLeaf()
                }
            }
            .padding(.horizontal, 14)
        }
    }
}

private struct NetworkActivityDumbbellLeaf: View {
    private let traffic = OverviewTrafficStore.shared

    var body: some View {
        OverviewTrafficDumbbellChart(
            samples: traffic.trafficSamples,
            isActive: traffic.isVPNActive,
            uploadTint: .white,
            downloadTint: Color(red: 1.0, green: 0.88, blue: 0.45),
            minimumScale: 1024,
            height: 84
        )
        .equatable()
    }
}

private struct NetworkActivityRatesLeaf: View {
    private let traffic = OverviewTrafficStore.shared

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            OverviewCardHelpers.metricPair(systemImage: "arrow.up.circle", tint: .white,
                                           value: traffic.upRateValue, unit: traffic.upRateUnit)
            OverviewCardHelpers.metricPair(systemImage: "arrow.down.circle",
                                           tint: Color(red: 1.0, green: 0.88, blue: 0.45),
                                           value: traffic.downRateValue, unit: traffic.downRateUnit)
        }
    }
}

private struct NetworkActivityRatioRingLeaf: View {
    private let traffic = OverviewTrafficStore.shared

    var body: some View {
        let up = Double(traffic.ratioUpPermille)
        let down = Double(max(0, 1000 - traffic.ratioUpPermille))
        OverviewRatioRing(
            segments: [
                (up, .white),
                (down, Color(red: 1.0, green: 0.88, blue: 0.45)),
            ]
        )
        .equatable()
    }
}

private struct NetworkActivityTotalsLeaf: View {
    private let traffic = OverviewTrafficStore.shared

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            OverviewCardHelpers.metricPair(systemImage: "arrow.up.circle.fill", tint: .white,
                                           value: traffic.totalUpValue, unit: traffic.totalUpUnit)
            OverviewCardHelpers.metricPair(systemImage: "arrow.down.circle.fill",
                                           tint: Color(red: 1.0, green: 0.88, blue: 0.45),
                                           value: traffic.totalDownValue, unit: traffic.totalDownUnit)
        }
    }
}

// MARK: - 2. 最近请求 (Recent Requests)

struct OverviewRecentRequestsCard: View {
    var onNavigate: ((MainSection) -> Void)?

    var body: some View {
        OverviewGlassCard(
            title: "最近请求",
            systemImage: "text.badge.checkmark",
            gradient: .green,
            contentHorizontalPadding: 0,
            contentTopPadding: 0,
            clipsContent: false
        ) {
            HStack(spacing: 4) {
                OverviewGlassCapsuleButton(title: "请求") {
                    onNavigate?(.requests)
                }
                OverviewGlassCapsuleButton(title: "日志") {
                    onNavigate?(.logs)
                }
            }
        } content: {
            RecentRequestsContent()
        }
    }
}

/// 卡片内容壳：折线图、连接/内存双行指标与请求状态环形图拆为独立叶视图，
/// sparklineFrameID 每秒推进时不会牵连未变化的连接数、内存与环形图重算。
private struct RecentRequestsContent: View {
    var body: some View {
        VStack(spacing: 12) {
            VStack(spacing: 0) {
                RecentRequestsSparklineLeaf()
                    .zIndex(1)
                Rectangle()
                    .fill(Color.white.opacity(0.20))
                    .frame(height: 0.5)
                    .zIndex(0)
            }

            HStack(alignment: .center, spacing: 12) {
                RecentRequestsLeftMetricsLeaf()

                Spacer(minLength: 8)

                RecentRequestsStatusLeaf()
            }
            .padding(.horizontal, 14)
        }
    }
}

private struct RecentRequestsSparklineLeaf: View {
    private let traffic = OverviewTrafficStore.shared

    var body: some View {
        OverviewSparklineChart(
            primarySamples: traffic.connectionCounts,
            primaryTint: .white,
            pulseTint: Color(red: 1.0, green: 0.88, blue: 0.45),
            scaleStyle: .count,
            minimumScale: 10,
            height: 84,
            frameID: traffic.sparklineFrameID,
            sampleInterval: traffic.sparklineSampleInterval,
            isPaused: !traffic.isVPNActive
        )
        .equatable()
    }
}

private struct RecentRequestsLeftMetricsLeaf: View {
    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            RecentRequestsActiveConnectionsLeaf()
            RecentRequestsMemoryLeaf()
        }
    }
}

/// 与右侧「活跃」统一使用 RequestsStore 中 state == .active 的口径，
/// 保证卡片左右数字一致，也与点进「请求 → 活跃」列表严格对齐。
private struct RecentRequestsActiveConnectionsLeaf: View {
    @State private var activeCount = 0

    var body: some View {
        OverviewCardHelpers.metricPair(
            systemImage: "arrow.left.arrow.right.circle",
            tint: .white,
            value: "\(activeCount)",
            unit: "连接"
        )
        .onAppear {
            RequestsStore.shared.addObserver()
            refreshActiveCount()
        }
        .onDisappear {
            RequestsStore.shared.removeObserver()
        }
        .onReceive(RequestsStore.shared.$revision) { _ in
            guard !OverviewScrollCoordinator.shared.isScrolling else { return }
            refreshActiveCount()
        }
    }

    private func refreshActiveCount() {
        let next = RequestsStore.shared.activeCount
        if next != activeCount { activeCount = next }
    }
}

private struct RecentRequestsMemoryLeaf: View {
    private let traffic = OverviewTrafficStore.shared

    var body: some View {
        OverviewCardHelpers.metricPair(
            systemImage: "memorychip",
            tint: .white,
            value: traffic.memoryValue,
            unit: traffic.memoryUnit
        )
    }
}

private struct RecentRequestsStatusLeaf: View {
    private struct StatusCounts: Equatable {
        var active: Int = 0
        var completed: Int = 0
        var blocked: Int = 0
        var failed: Int = 0

        var total: Int { active + completed + blocked + failed }

        static func compute(from rows: [RequestRow]) -> StatusCounts {
            var c = StatusCounts()
            for row in rows {
                switch row.state {
                case .active: c.active += 1
                case .completed: c.completed += 1
                case .rejected, .blocked: c.blocked += 1
                case .failed: c.failed += 1
                }
            }
            return c
        }
    }

    private static let activeColor = Color(red: 0.45, green: 0.94, blue: 1.0)
    private static let completedColor = Color.white
    private static let blockedColor = Color(red: 1.0, green: 0.86, blue: 0.40)
    private static let failedColor = Color(red: 1.0, green: 0.50, blue: 0.50)

    @State private var counts = StatusCounts()

    var body: some View {
        let segments: [(value: Double, color: Color)] = counts.total > 0
            ? [
                (Double(counts.active), Self.activeColor),
                (Double(counts.completed), Self.completedColor),
                (Double(counts.blocked), Self.blockedColor),
                (Double(counts.failed), Self.failedColor),
            ]
            : [(1, Color.white.opacity(0.28))]

        HStack(alignment: .center, spacing: 10) {
            OverviewRatioRing(segments: segments)
                .equatable()

            Grid(alignment: .leading, horizontalSpacing: 10, verticalSpacing: 8) {
                GridRow {
                    statusItem(label: "活跃", count: counts.active, tint: Self.activeColor)
                    statusItem(label: "完成", count: counts.completed, tint: Self.completedColor)
                }
                GridRow {
                    statusItem(label: "拦截", count: counts.blocked, tint: Self.blockedColor)
                    statusItem(label: "失败", count: counts.failed, tint: Self.failedColor)
                }
            }
        }
        .onAppear {
            RequestsStore.shared.addObserver()
            refreshCounts()
        }
        .onDisappear {
            RequestsStore.shared.removeObserver()
        }
        .onReceive(RequestsStore.shared.$revision) { _ in
            guard !OverviewScrollCoordinator.shared.isScrolling else { return }
            refreshCounts()
        }
    }

    private func refreshCounts() {
        let next = StatusCounts.compute(from: RequestsStore.shared.rows)
        if next != counts { counts = next }
    }

    private func statusItem(label: String, count: Int, tint: Color) -> some View {
        HStack(alignment: .center, spacing: 4) {
            Circle()
                .fill(tint)
                .frame(width: 6, height: 6)
            Text(label)
                .font(.system(size: 10.5, weight: .medium))
                .foregroundStyle(.white.opacity(0.80))
                .lineLimit(1)
            OverviewNumericText(
                text: "\(count)",
                font: .system(size: 11.5, weight: .semibold),
                color: .white
            )
            .equatable()
            .lineLimit(1)
        }
        .fixedSize(horizontal: true, vertical: false)
    }
}

// MARK: - 3. 能力开关 (Capabilities)

struct OverviewCapabilitiesCard: View {
    @ObservedObject private var vpn = MergedVPN.shared
    @State private var mitmEnabled = MITMSettings.isEnabled
    @State private var captureEnabled = MITMSettings.isCaptureEnabled
    var onNavigate: ((MainSection) -> Void)?
    var onOpenRoute: ((ProfileRoute) -> Void)?

    var body: some View {
        OverviewGlassCard(
            title: "能力开关",
            systemImage: "switch.2",
            gradient: .purple,
            contentHorizontalPadding: 0,
            contentTopPadding: 0,
            contentBottomPadding: 4
        ) {
            OverviewGlassCapsuleButton(title: "规则") {
                onNavigate?(.rules)
            }
        } content: {
            VStack(spacing: 0) {
                capabilityRow(
                    title: "MITM 解密",
                    systemImage: "lock.shield",
                    toggle: Binding(
                        get: { mitmEnabled },
                        set: { val in
                            mitmEnabled = val
                            MITMSettings.setEnabled(val)
                            MergedTunnel.shared.refreshMITMConfig()
                        }
                    ),
                    onTap: { onOpenRoute?(.mitm) }
                )
                capabilityDivider
                capabilityRow(
                    title: "流量抓包",
                    systemImage: "square.stack.3d.down.right",
                    toggle: Binding(
                        get: { captureEnabled },
                        set: { val in
                            captureEnabled = val
                            MITMSettings.setCaptureEnabled(val)
                            MergedTunnel.shared.refreshMITMConfig()
                        }
                    ),
                    onTap: { onOpenRoute?(.capture) }
                )
                capabilityDivider
                capabilityRow(
                    title: "系统代理",
                    systemImage: "network.badge.shield.half.filled",
                    toggle: Binding(
                        get: { vpn.takeoverMode.appliesSystemProxy },
                        set: { on in vpn.setTakeoverMode(on ? .proxyFirst : .full) }
                    )
                )
                capabilityDivider
                capabilityRow(
                    title: "增强模式（全接管）",
                    systemImage: "globe.badge.chevron.backward",
                    toggle: Binding(
                        get: { vpn.takeoverMode.installsDefaultRoute },
                        set: { on in vpn.setTakeoverMode(on ? .full : .standard) }
                    )
                )
                capabilityDivider
                capabilityRow(
                    title: "DNS 设置",
                    systemImage: "network",
                    detailText: dnsCapabilitySummary,
                    onTap: { onOpenRoute?(.dns) }
                )
                capabilityDivider
                capabilityRow(
                    title: "GeoIP 数据库",
                    systemImage: "globe.asia.australia",
                    detailText: GeoIPSource.activeSourceText,
                    onTap: { onOpenRoute?(.geoip) }
                )
            }
        }
        .onAppear {
            mitmEnabled = MITMSettings.isEnabled
            captureEnabled = MITMSettings.isCaptureEnabled
        }
    }

    private var capabilityDivider: some View {
        Rectangle()
            .fill(Color.white.opacity(0.18))
            .frame(height: 0.5)
            .padding(.horizontal, 14)
    }

    private func capabilityRow(
        title: String,
        systemImage: String,
        detailText: String? = nil,
        toggle: Binding<Bool>? = nil,
        onTap: (() -> Void)? = nil
    ) -> some View {
        HStack(spacing: 10) {
            Group {
                if let onTap {
                    Button(action: onTap) {
                        capabilityRowLabel(title: title, systemImage: systemImage, detailText: detailText)
                    }
                    .buttonStyle(.plain)
                } else {
                    capabilityRowLabel(title: title, systemImage: systemImage, detailText: detailText)
                }
            }

            if let toggle {
                Toggle("", isOn: toggle)
                    .labelsHidden()
                    .toggleStyle(.switch)
                    .controlSize(.small)
            }

            // 统一保留固定宽度箭头槽位，保证所有行的 Toggle 纵向对齐
            Group {
                if let onTap {
                    Button(action: onTap) {
                        Image(systemName: "chevron.right")
                            .font(.caption.weight(.bold))
                            .foregroundStyle(.white.opacity(0.82))
                    }
                    .buttonStyle(.plain)
                } else {
                    Color.clear
                }
            }
            .frame(width: 14, height: 14)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
    }

    private func capabilityRowLabel(
        title: String,
        systemImage: String,
        detailText: String?
    ) -> some View {
        HStack(spacing: 8) {
            Image(systemName: systemImage)
                .font(.system(size: 16, weight: .semibold))
                .foregroundStyle(.white)
                .frame(width: 22)
            Text(title)
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(.white)
                .lineLimit(1)
            Spacer(minLength: 4)
            if let detailText {
                Text(detailText)
                    .font(.caption)
                    .foregroundStyle(.white.opacity(0.78))
                    .lineLimit(1)
            }
        }
        .contentShape(Rectangle())
    }

    private var dnsCapabilitySummary: String {
        let count = MergedTunnel.shared.dnsServers.count + MergedTunnel.shared.dnsEncryptedServers.count
        switch MergedTunnel.shared.dnsMode {
        case "system": return "系统"
        case "mixed": return "混合 · \(count)"
        default: return count == 0 ? "自定义" : "自定义 · \(count)"
        }
    }
}

// MARK: - 4. 延迟 (Latency)

struct OverviewLatencyCard: View {
    @State private var latencyTooltip: OverviewLatencyTooltipState?
    @State private var showingLatencyDetail = false

    var body: some View {
        OverviewGlassCard(
            title: "延迟",
            systemImage: "speedometer",
            gradient: .teal,
            clipsContent: false
        ) {
            HStack(spacing: 4) {
                OverviewGlassCapsuleButton(title: "刷新", systemImage: "tachometer") {
                    latencyTooltip = nil
                    OverviewProbeStore.shared.refreshLatencies()
                }
                OverviewGlassCapsuleButton(title: "详情") {
                    showingLatencyDetail = true
                }
            }
        } content: {
            LatencyCardContent(latencyTooltip: $latencyTooltip)
        }
        .sheet(isPresented: $showingLatencyDetail) {
            OverviewLatencyDetailSheet(probes: OverviewProbeStore.shared)
        }
    }
}

/// 卡片内容叶：测速期间逐轮采样只在这里刷新，玻璃外壳不参与重算。
private struct LatencyCardContent: View {
    private let probes = OverviewProbeStore.shared
    @Binding var latencyTooltip: OverviewLatencyTooltipState?

    var body: some View {
        let items = probes.selectedLatencyItems
        if items.isEmpty {
            Text("未选择延迟目标")
                .font(.caption)
                .foregroundStyle(.white.opacity(0.70))
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.vertical, 12)
        }
        ZStack(alignment: .topLeading) {
            VStack(spacing: 0) {
                ForEach(Array(items.enumerated()), id: \.element.id) { index, item in
                    HStack(alignment: .center, spacing: 10) {
                        HStack(spacing: 6) {
                            OverviewServiceAssetIcon(assetName: item.assetName)
                            Text(item.name)
                                .font(.caption.weight(.medium))
                                .foregroundStyle(.white)
                                .lineLimit(1)
                        }
                        .frame(width: 82, alignment: .leading)

                        OverviewCardHelpers.latencyBoundText(item.statistics?.min)

                        OverviewLatencyRangeBar(
                            statistics: item.statistics,
                            itemID: item.id,
                            coordinateSpaceName: "overviewLatencyCard",
                            onHoverAverage: { id, next in
                                if OverviewScrollCoordinator.shared.isScrolling {
                                    if latencyTooltip != nil { latencyTooltip = nil }
                                    return
                                }
                                if let next {
                                    latencyTooltip = next
                                } else if latencyTooltip?.id == id {
                                    latencyTooltip = nil
                                }
                            }
                        )
                        .frame(maxWidth: .infinity)

                        OverviewCardHelpers.latencyBoundText(item.statistics?.max)
                    }
                    .frame(height: 22)
                    if index < items.count - 1 {
                        Rectangle()
                            .fill(Color.white.opacity(0.18))
                            .frame(height: 0.5)
                            .padding(.vertical, 8)
                    }
                }
            }

            if let tip = latencyTooltip {
                OverviewLatencyTooltipView(value: tip.value)
                    .fixedSize()
                    .position(x: tip.position.x, y: tip.position.y)
                    .allowsHitTesting(false)
                    .zIndex(20)
            }
        }
        .coordinateSpace(name: "overviewLatencyCard")
    }
}

// MARK: - 5. 可用性 (Availability)

struct OverviewAvailabilityCard: View {
    private let probes = OverviewProbeStore.shared
    @State private var showingAvailabilityDetail = false

    var body: some View {
        OverviewGlassCard(
            title: "可用性",
            systemImage: "checkmark.seal",
            gradient: .rose
        ) {
            HStack(spacing: 4) {
                OverviewGlassCapsuleButton(title: "刷新", systemImage: "tachometer") {
                    probes.refreshAvailabilities()
                }
                OverviewGlassCapsuleButton(title: "详情") {
                    showingAvailabilityDetail = true
                }
            }
        } content: {
            AvailabilityContent()
        }
        .sheet(isPresented: $showingAvailabilityDetail) {
            OverviewAvailabilityDetailSheet(probes: probes)
        }
    }

}

private struct AvailabilityContent: View {
    private let probes = OverviewProbeStore.shared

    var body: some View {
            if probes.selectedAvailabilityItems.isEmpty {
                Text("未选择可用性目标")
                    .font(.caption)
                    .foregroundStyle(.white.opacity(0.70))
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.vertical, 12)
            }
            VStack(spacing: 0) {
                ForEach(Array(probes.selectedAvailabilityItems.enumerated()), id: \.element.id) { index, item in
                    HStack(alignment: .center, spacing: 8) {
                        HStack(spacing: 6) {
                            OverviewServiceAssetIcon(assetName: item.assetName)
                            Text(item.name)
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(.white)
                                .lineLimit(1)
                        }
                        // 名字列吃掉剩余宽度：每行列宽相同、逐行对齐，空间充足时
                        // 名称完整显示，只有整行真的放不下才出现省略号。
                        .frame(maxWidth: .infinity, alignment: .leading)

                        HStack(spacing: 6) {
                            Image(systemName: overviewAvailabilitySymbol(item.status))
                                .font(.system(size: 11.5, weight: .semibold))
                                .foregroundStyle(overviewAvailabilityCardTint(item.status))
                                .frame(width: 14, height: 14)
                            if item.testing {
                                OverviewAvailabilityTestingText(
                                    font: .subheadline.weight(.semibold),
                                    color: overviewAvailabilityCardTint(item.status)
                                )
                            } else {
                                Text(overviewAvailabilityLabel(item.status))
                                    .font(.subheadline.weight(.semibold))
                                    .foregroundStyle(overviewAvailabilityCardTint(item.status))
                                    .lineLimit(1)
                            }
                        }
                        .frame(width: 78, alignment: .leading)

                        Text(overviewRegionFlag(item.regionCode))
                            .font(.callout)
                            .frame(width: 24)

                        OverviewCardHelpers.latencyBoundText(item.ms)
                    }
                    .frame(height: 22)
                    if index < probes.selectedAvailabilityItems.count - 1 {
                        Rectangle()
                            .fill(Color.white.opacity(0.18))
                            .frame(height: 0.5)
                            .padding(.vertical, 8)
                    }
                }
            }
        
    }
}


// MARK: - 6. 代理流量 (Proxy Traffic)

struct OverviewProxyTrafficCard: View {
    var onNavigate: ((MainSection) -> Void)?

    var body: some View {
        OverviewGlassCard(
            title: "代理流量",
            systemImage: "paperplane",
            gradient: .orange
        ) {
            HStack(spacing: 4) {
                OverviewGlassCapsuleButton(title: "刷新", systemImage: "tachometer") {
                    let sources = OverviewSubscriptionHelper.sources(from: ProfileStore.shared)
                    OverviewProbeStore.shared.refreshProviderTraffics(sources: sources, force: true)
                }
                OverviewGlassCapsuleButton(title: "代理") {
                    onNavigate?(.proxies)
                }
            }
        } content: {
            ProxyTrafficCardContent()
        }
    }
}

/// 卡片内容叶：订阅流量与配置切换的观察收敛于此，玻璃外壳不参与重算。
private struct ProxyTrafficCardContent: View {
    private let probes = OverviewProbeStore.shared
    @ObservedObject private var profileStore = ProfileStore.shared
    @State private var providerDetailsExpanded = true

    private var subscriptionSources: [(name: String, url: String)] {
        OverviewSubscriptionHelper.sources(from: profileStore)
    }

    var body: some View {
        let totalUsed = probes.providerTraffics.reduce(Int64(0)) { $0 + $1.used }
        let totalRemaining = probes.providerTraffics.reduce(Int64(0)) { $0 + $1.remaining }
        let totalBytes = probes.providerTraffics.reduce(Int64(0)) { $0 + $1.total }
        let totalPercentage: Double = totalBytes > 0
            ? (Double(totalUsed) / Double(totalBytes) * 10_000).rounded() / 100
            : 0
        let totalFmt = OverviewFormat.splitBytes(UInt64(max(0, totalBytes)))
        let usedFmt = OverviewFormat.splitBytes(UInt64(max(0, totalUsed)))
        let remFmt = OverviewFormat.splitBytes(UInt64(max(0, totalRemaining)))
        let usedTint: Color = .white

        VStack(alignment: .leading, spacing: 12) {
            VStack(alignment: .leading, spacing: 6) {
                HStack(alignment: .top) {
                    VStack(alignment: .leading, spacing: 3) {
                        HStack(alignment: .firstTextBaseline, spacing: 6) {
                            Text("总流量")
                                .font(.caption)
                                .foregroundStyle(.white.opacity(0.76))
                            OverviewNumericText(
                                text: totalFmt.value,
                                font: .title2.weight(.semibold),
                                color: .white
                            )
                            .equatable()
                            OverviewNumericText(
                                text: totalFmt.unit,
                                font: .subheadline.weight(.light),
                                color: .white.opacity(0.80)
                            )
                            .equatable()
                        }
                        OverviewNumericText(
                            text: String(format: "%.2f%% 已用", totalPercentage),
                            font: .caption.weight(.medium),
                            color: usedTint
                        )
                        .equatable()
                    }

                    Spacer(minLength: 12)

                    VStack(alignment: .trailing, spacing: 6) {
                        HStack(alignment: .firstTextBaseline, spacing: 5) {
                            Circle().fill(usedTint).frame(width: 7, height: 7)
                            OverviewNumericText(
                                text: usedFmt.value,
                                font: .subheadline.weight(.semibold),
                                color: .white
                            )
                            .equatable()
                            OverviewNumericText(
                                text: usedFmt.unit,
                                font: .caption.weight(.light),
                                color: .white.opacity(0.80)
                            )
                            .equatable()
                        }
                        HStack(alignment: .firstTextBaseline, spacing: 5) {
                            Circle().fill(Color.white.opacity(0.45)).frame(width: 7, height: 7)
                            OverviewNumericText(
                                text: remFmt.value,
                                font: .subheadline.weight(.semibold),
                                color: .white
                            )
                            .equatable()
                            OverviewNumericText(
                                text: remFmt.unit,
                                font: .caption.weight(.light),
                                color: .white.opacity(0.80)
                            )
                            .equatable()
                        }
                    }
                }

                OverviewPercentageUsageGrid(
                    percentage: totalPercentage,
                    unitPercentage: 1,
                    rows: 5,
                    usedTint: usedTint
                )
                .equatable()
            }
            .contentShape(Rectangle())
            .onTapGesture {
                guard !probes.providerTraffics.isEmpty else { return }
                withAnimation(.smooth(duration: 0.35)) {
                    providerDetailsExpanded.toggle()
                }
            }

            if providerDetailsExpanded && !probes.providerTraffics.isEmpty {
                Rectangle()
                    .fill(Color.white.opacity(0.20))
                    .frame(height: 0.5)

                ForEach(probes.providerTraffics) { summary in
                    let sUsed = OverviewFormat.splitBytes(UInt64(max(0, summary.used)))
                    let sRem = OverviewFormat.splitBytes(UInt64(max(0, summary.remaining)))
                    VStack(alignment: .leading, spacing: 4) {
                        HStack(alignment: .firstTextBaseline) {
                            Text(summary.name)
                                .font(.subheadline.weight(.medium))
                                .foregroundStyle(.white)
                                .lineLimit(1)
                                .truncationMode(.tail)

                            Spacer(minLength: 8)

                            HStack(alignment: .firstTextBaseline, spacing: 5) {
                                HStack(alignment: .firstTextBaseline, spacing: 2) {
                                    OverviewNumericText(
                                        text: sUsed.value,
                                        font: .subheadline.weight(.medium),
                                        color: .white
                                    )
                                    .equatable()
                                    OverviewNumericText(
                                        text: sUsed.unit,
                                        font: .caption2.weight(.light),
                                        color: .white.opacity(0.78)
                                    )
                                    .equatable()
                                }

                                Text("/")
                                    .font(.footnote)
                                    .foregroundStyle(.white.opacity(0.65))

                                HStack(alignment: .firstTextBaseline, spacing: 2) {
                                    OverviewNumericText(
                                        text: sRem.value,
                                        font: .subheadline.weight(.medium),
                                        color: .white
                                    )
                                    .equatable()
                                    OverviewNumericText(
                                        text: sRem.unit,
                                        font: .caption2.weight(.light),
                                        color: .white.opacity(0.78)
                                    )
                                    .equatable()
                                }
                            }
                            .fixedSize(horizontal: true, vertical: false)
                        }

                        OverviewPercentageUsageGrid(
                            percentage: summary.percentage,
                            unitPercentage: 5,
                            rows: 1,
                            usedTint: usedTint
                        )
                        .equatable()
                    }
                }
            } else if probes.providerTraffics.isEmpty {
                Text(
                    probes.refreshingProviders
                        ? "正在获取订阅流量…"
                        : (subscriptionSources.isEmpty ? "当前配置暂无订阅链接" : "订阅未返回流量信息，点击刷新重试")
                )
                .font(.caption)
                .foregroundStyle(.white.opacity(0.76))
            }
        }
        .onChange(of: profileStore.activeID) { _, _ in
            let sources = subscriptionSources
            probes.loadCachedProviderTraffics(sources: sources)
            if !sources.isEmpty {
                probes.refreshProviderTraffics(sources: sources)
            }
        }
    }
}

// MARK: - 7. 网络信息 (Network Info)

struct OverviewNetworkInfoCard: View {
    private let probes = OverviewProbeStore.shared
    @State private var hidePrivateIP = false

    var body: some View {
        OverviewGlassCard(
            title: "网络信息",
            systemImage: "network",
            gradient: .indigo
        ) {
            HStack(spacing: 4) {
                OverviewGlassCapsuleButton(
                    title: hidePrivateIP ? "显示" : "隐藏",
                    systemImage: hidePrivateIP ? "eye" : "eye.slash"
                ) {
                    hidePrivateIP.toggle()
                }
                OverviewGlassCapsuleButton(title: "刷新", systemImage: "tachometer") {
                    probes.refreshNetworkInfo()
                }
            }
        } content: {
            NetworkInfoContent(hidePrivateIP: hidePrivateIP)
        }
    }
}

/// 卡片内容叶：网络信息只在这里刷新。
private struct NetworkInfoContent: View {
    let hidePrivateIP: Bool
    private let probes = OverviewProbeStore.shared

    var body: some View {
        let infos = probes.networkInfos
            VStack(alignment: .leading, spacing: 0) {
                ForEach(Array(infos.enumerated()), id: \.element.id) { index, info in
                    VStack(alignment: .leading, spacing: 6) {
                        HStack(spacing: 8) {
                            Image(systemName: info.symbolName)
                                .font(.system(size: 14, weight: .semibold))
                                .foregroundStyle(.white)
                            Menu {
                                if info.id == "domestic" {
                                    ForEach(OverviewProbeStore.DomesticIPSource.allCases) { src in
                                        Button {
                                            probes.selectDomesticIPSource(src)
                                        } label: {
                                            if probes.domesticIPSource == src {
                                                Label(src.displayName, systemImage: "checkmark")
                                            } else {
                                                Text(src.displayName)
                                            }
                                        }
                                    }
                                } else {
                                    ForEach(OverviewProbeStore.GlobalIPSource.allCases) { src in
                                        Button {
                                            probes.selectGlobalIPSource(src)
                                        } label: {
                                            if probes.globalIPSource == src {
                                                Label(src.displayName, systemImage: "checkmark")
                                            } else {
                                                Text(src.displayName)
                                            }
                                        }
                                    }
                                }
                            } label: {
                                HStack(spacing: 4) {
                                    Text(info.source)
                                        .font(.subheadline.weight(.semibold))
                                        .lineLimit(1)
                                    Image(systemName: "chevron.down")
                                        .font(.system(size: 10, weight: .semibold))
                                        .foregroundStyle(.white.opacity(0.75))
                                }
                                .foregroundStyle(.white)
                                .contentShape(Rectangle())
                            }
                            .menuStyle(.button)
                            .buttonStyle(.plain)
                            .menuIndicator(.hidden)
                            .fixedSize()
                            Spacer(minLength: 8)
                            Text(info.title)
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(.white)
                                .frame(height: 22)
                                .overviewOutlinedCapsuleTag(tint: Color.white.opacity(0.82))
                        }

                        if info.loading {
                            Text("查询中…")
                                .font(.title3.weight(.bold))
                                .foregroundStyle(.white.opacity(0.75))
                        } else if info.failed || info.ip.isEmpty {
                            Text("获取失败")
                                .font(.title3.weight(.bold))
                                .foregroundStyle(.white.opacity(0.75))
                        } else {
                            Text(hidePrivateIP ? "•••.•••.•••.•••" : info.ip)
                                .font(.title3.weight(.bold))
                                .foregroundStyle(.white)
                                .monospacedDigit()
                                .lineLimit(1)
                                .minimumScaleFactor(0.75)
                                .textSelection(.enabled)
                        }

                        Text(info.location.isEmpty ? " " : info.location)
                            .font(.caption)
                            .foregroundStyle(.white.opacity(0.78))
                            .lineLimit(1)
                    }
                    if index < infos.count - 1 {
                        Rectangle()
                            .fill(Color.white.opacity(0.18))
                            .frame(height: 0.5)
                            .padding(.vertical, 12)
                    }
                }
            }
    }
}

// MARK: - 8. 连接流向 (Connection Flows)

struct OverviewRouteFlowsCard: View {
    @State private var flowsPaused = false
    @State private var showingTopologyFullScreen = false

    var body: some View {
        OverviewGlassCard(
            title: "连接流向",
            systemImage: "water.waves",
            gradient: .slate,
            contentHorizontalPadding: 1,
            contentTopPadding: 0,
            contentBottomPadding: 1,
            clipsContent: true
        ) {
            HStack(spacing: 4) {
                OverviewGlassCapsuleButton(
                    title: flowsPaused ? "继续" : "暂停",
                    systemImage: flowsPaused ? "play.fill" : "pause.fill"
                ) {
                    flowsPaused.toggle()
                }
                OverviewGlassCapsuleButton(
                    title: "全屏",
                    systemImage: "arrow.up.left.and.arrow.down.right"
                ) {
                    showingTopologyFullScreen = true
                }
            }
        } content: {
            RouteFlowsContent(paused: flowsPaused)
        }
        .sheet(isPresented: $showingTopologyFullScreen) {
            RouteFlowsFullScreenSheet(onClose: { showingTopologyFullScreen = false })
        }
    }

    /// 内容叶：请求流每秒变化，重算只发生在这里，玻璃外壳与头部不参与。
    private struct RouteFlowsContent: View {
        let paused: Bool
        @State private var cachedTopologyFlows: [OverviewRouteFlow] = []
        @State private var lastFlowsUpdatedAt: Date = .distantPast
        private let minRefreshInterval: TimeInterval = 1.5

        var body: some View {
            Group {
                if cachedTopologyFlows.isEmpty {
                    VStack(spacing: 8) {
                        Image(systemName: "apple.meditate")
                            .font(.title2)
                        Text("暂无连接流向数据，请稍候…")
                            .font(.footnote)
                    }
                    .foregroundStyle(.white.opacity(0.80))
                    .frame(maxWidth: .infinity, minHeight: 200)
                } else {
                    OverviewTopologyChart(flows: cachedTopologyFlows)
                        .equatable()
                        .frame(maxWidth: .infinity, minHeight: 220, maxHeight: 260)
                        .clipShape(
                            UnevenRoundedRectangle(
                                topLeadingRadius: 0,
                                bottomLeadingRadius: OverviewCardStyle.cornerRadius - 1,
                                bottomTrailingRadius: OverviewCardStyle.cornerRadius - 1,
                                topTrailingRadius: 0,
                                style: .continuous
                            )
                        )
                }
            }
            .onAppear {
                RequestsStore.shared.addObserver()
                refreshIfChanged(force: true)
            }
            .onDisappear {
                RequestsStore.shared.removeObserver()
            }
            .onReceive(RequestsStore.shared.$revision) { _ in
                guard !paused, !OverviewScrollCoordinator.shared.isScrolling else { return }
                refreshIfChanged(force: false)
            }
            .onChange(of: paused) { _, isPaused in
                if !isPaused { refreshIfChanged(force: true) }
            }
        }

        private func refreshIfChanged(force: Bool) {
            guard !paused else { return }
            let now = Date()
            if !force, now.timeIntervalSince(lastFlowsUpdatedAt) < minRefreshInterval { return }
            lastFlowsUpdatedAt = now
            let rows = RequestsStore.shared.rows
            DispatchQueue.global(qos: .utility).async {
                let next = OverviewCardHelpers.buildTopologyFlows(from: rows)
                DispatchQueue.main.async {
                    if next != cachedTopologyFlows { cachedTopologyFlows = next }
                }
            }
        }
    }

    private struct RouteFlowsFullScreenSheet: View {
        var onClose: () -> Void
        @State private var flows: [OverviewRouteFlow] = []

        var body: some View {
            VStack(spacing: 12) {
                HStack {
                    Text("连接流向拓扑")
                        .font(.headline)
                    Spacer()
                    Button("关闭", action: onClose)
                }
                if flows.isEmpty {
                    Text("暂无连接流向数据")
                        .foregroundStyle(.secondary)
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                } else {
                    OverviewTopologyChart(
                        flows: flows,
                        exitLabelWidthRatio: 0.16,
                        labelFontSize: 8.5,
                        labelFontWeight: .regular,
                        usePrimaryLabelColor: true
                    )
                    .equatable()
                    .padding(4)
                }
            }
            .padding(18)
            .frame(minWidth: 1020, idealWidth: 1120, minHeight: 680, idealHeight: 740)
            .onAppear {
                flows = OverviewCardHelpers.buildTopologyFlows(from: RequestsStore.shared.rows)
            }
            .onReceive(RequestsStore.shared.$revision) { _ in
                let next = OverviewCardHelpers.buildTopologyFlows(from: RequestsStore.shared.rows)
                if next != flows { flows = next }
            }
        }
    }
}
