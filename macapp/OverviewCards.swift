import SwiftUI
import FlameShared

// MARK: - 1. 网络活动 (Network Activity)

struct OverviewNetworkActivityCard: View {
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
            let next = RequestsStore.shared.statusCounts.active
            if next != activeCount { activeCount = next }
        }
        .onDisappear {
            RequestsStore.shared.removeObserver()
        }
        .onReceive(RequestsStore.shared.$statusCounts) { counts in
            guard !OverviewScrollCoordinator.shared.isScrolling else { return }
            if counts.active != activeCount { activeCount = counts.active }
        }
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
    private static let activeColor = Color(red: 0.45, green: 0.94, blue: 1.0)
    private static let completedColor = Color.white
    private static let blockedColor = Color(red: 1.0, green: 0.86, blue: 0.40)
    private static let failedColor = Color(red: 1.0, green: 0.50, blue: 0.50)

    @State private var counts = RequestStatusCounts()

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
            let next = RequestsStore.shared.statusCounts
            if next != counts { counts = next }
        }
        .onDisappear {
            RequestsStore.shared.removeObserver()
        }
        .onReceive(RequestsStore.shared.$statusCounts) { next in
            guard !OverviewScrollCoordinator.shared.isScrolling else { return }
            if next != counts { counts = next }
        }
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
    @State private var takeoverMode = MergedVPN.shared.takeoverMode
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
                    onTap: { onNavigate?(.mitm) }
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
                        get: { takeoverMode.appliesSystemProxy },
                        set: { on in
                            takeoverMode = on ? .proxyFirst : .full
                            MergedVPN.shared.setTakeoverMode(on ? .proxyFirst : .full)
                        }
                    )
                )
                capabilityDivider
                capabilityRow(
                    title: "全局接管（TUN）",
                    systemImage: "globe.badge.chevron.backward",
                    toggle: Binding(
                        get: { takeoverMode.installsDefaultRoute },
                        set: { on in
                            takeoverMode = on ? .full : .standard
                            MergedVPN.shared.setTakeoverMode(on ? .full : .standard)
                        }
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
            takeoverMode = MergedVPN.shared.takeoverMode
            mitmEnabled = MITMSettings.isEnabled
            captureEnabled = MITMSettings.isCaptureEnabled
        }
        .onReceive(MergedVPN.shared.$takeoverMode.removeDuplicates()) { mode in
            takeoverMode = mode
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
                    let stats = item.statistics
                    HStack(alignment: .center, spacing: 10) {
                        HStack(spacing: 6) {
                            OverviewServiceAssetIcon(assetName: item.assetName)
                            Text(item.name)
                                .font(.caption.weight(.medium))
                                .foregroundStyle(.white)
                                .lineLimit(1)
                        }
                        .frame(width: 82, alignment: .leading)

                        OverviewCardHelpers.latencyBoundText(stats?.min)

                        OverviewLatencyRangeBar(
                            statistics: stats,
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

                        OverviewCardHelpers.latencyBoundText(stats?.max)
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
            let items = probes.selectedAvailabilityItems
            if items.isEmpty {
                Text("未选择可用性目标")
                    .font(.caption)
                    .foregroundStyle(.white.opacity(0.70))
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.vertical, 12)
            }
            VStack(spacing: 0) {
                ForEach(Array(items.enumerated()), id: \.element.id) { index, item in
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
                    if index < items.count - 1 {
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
        let (totalUsed, totalRemaining, totalBytes): (Int64, Int64, Int64) = {
            var u: Int64 = 0
            var r: Int64 = 0
            var b: Int64 = 0
            for p in probes.providerTraffics {
                u += p.used
                r += p.remaining
                b += p.total
            }
            return (u, r, b)
        }()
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
            gradient: .indigo,
            contentHorizontalPadding: 0,
            contentBottomPadding: 0
        ) {
            HStack(spacing: 4) {
                OverviewGlassCapsuleButton(
                    title: hidePrivateIP ? "显示 IP" : "隐藏 IP",
                    systemImage: hidePrivateIP ? "eye" : "eye.slash"
                ) {
                    hidePrivateIP.toggle()
                }
                OverviewGlassCapsuleButton(title: "刷新", systemImage: "tachometer") {
                    probes.refreshNetworkInfo(force: true)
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
        let local = probes.localNetworkInfo
        let infos = probes.networkInfos

        VStack(alignment: .leading, spacing: 0) {
            VStack(alignment: .leading, spacing: 0) {
                // 1. 内网（本机物理网卡 IPv4 / IPv6）
                localInfoSection(
                    symbol: "laptopcomputer",
                    badge: "内网",
                    ipv4: local.lanIPv4,
                    ipv6: local.lanIPv6
                ) {
                    LocalInterfaceTitleLeaf(
                        interfaceName: local.interfaceName,
                        isWiFi: local.isWiFi
                    )
                }

                sectionDivider

                // 2. 网关（默认路由 IPv4 / IPv6）
                localInfoSection(
                    symbol: "wifi.router",
                    badge: "网关",
                    ipv4: local.gatewayIPv4,
                    ipv6: local.gatewayIPv6
                ) {
                    GatewayTitleLeaf(interfaceName: local.interfaceName)
                }

                sectionDivider

                // 3 & 4. 国内 / 海外公网 IPv4 + IPv6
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

                        // IPv4 行
                        HStack(alignment: .center, spacing: 6) {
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
                            ipVersionTag("IPv4", active: !info.loading && !info.failed && !info.ip.isEmpty)
                            Spacer(minLength: 0)
                        }

                        // IPv6 行
                        HStack(alignment: .center, spacing: 6) {
                            if info.ipv6Loading {
                                Text("探测中…")
                                    .font(.system(size: 12.5, weight: .semibold, design: .monospaced))
                                    .foregroundStyle(.white.opacity(0.68))
                            } else if info.ipv6Failed || info.ipv6.isEmpty {
                                Text("未检测到 IPv6")
                                    .font(.system(size: 12, weight: .medium))
                                    .foregroundStyle(.white.opacity(0.58))
                            } else {
                                Text(hidePrivateIP ? "••••:••••:••••:••••" : info.ipv6)
                                    .font(.system(size: 12.5, weight: .semibold, design: .monospaced))
                                    .foregroundStyle(.white.opacity(0.92))
                                    .lineLimit(1)
                                    .minimumScaleFactor(0.72)
                                    .truncationMode(.middle)
                                    .textSelection(.enabled)
                            }
                            ipVersionTag("IPv6", active: !info.ipv6Loading && !info.ipv6Failed && !info.ipv6.isEmpty)
                            Spacer(minLength: 0)
                        }

                        Text(info.location.isEmpty ? " " : info.location)
                            .font(.caption)
                            .foregroundStyle(.white.opacity(0.78))
                            .lineLimit(1)
                    }
                    if index < infos.count - 1 {
                        sectionDivider
                    }
                }
            }
            .padding(.horizontal, OverviewCardStyle.contentHorizontalPadding)
            .padding(.bottom, 12)

            // 通栏分割线 + 底部 NAT 类型栏（对齐启动卡片底栏样式）
            Rectangle()
                .fill(Color.white.opacity(0.20))
                .frame(height: 0.5)

            natFooterBar
        }
        .onAppear {
            probes.refreshLocalNetworkInfo()
            if probes.natType == nil && !probes.natProbing {
                probes.refreshNATType()
            }
        }
    }

    private var natFooterBar: some View {
        HStack(alignment: .center, spacing: 8) {
            HStack(spacing: 7) {
                Image(systemName: "network.badge.shield.half.filled")
                    .font(.system(size: 15, weight: .semibold))
                    .foregroundStyle(.white)
                Text("NAT 类型")
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(.white)
                    .lineLimit(1)
            }

            Spacer(minLength: 8)

            if probes.natProbing {
                Text("探测中…")
                    .font(.caption.weight(.medium))
                    .foregroundStyle(.white.opacity(0.72))
            } else if let nat = probes.natType {
                HStack(spacing: 5) {
                    Circle()
                        .fill(natDotColor(nat))
                        .frame(width: 6, height: 6)
                    Text(nat.shortTitle)
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.white)
                        .lineLimit(1)
                }
                .frame(height: 22)
                .overviewOutlinedCapsuleTag(tint: Color.white.opacity(0.82))
                .help(nat.detailHint)
            } else {
                Text("未探测")
                    .font(.caption.weight(.regular))
                    .foregroundStyle(.white.opacity(0.62))
            }
        }
        .frame(minHeight: 20)
        .padding(.horizontal, OverviewCardStyle.contentHorizontalPadding)
        .padding(.top, 11)
        .padding(.bottom, OverviewCardStyle.contentBottomPadding)
    }

    private func natDotColor(_ nat: OverviewProbeStore.NATType) -> Color {
        switch nat {
        case .openInternet, .fullCone:
            return Color(red: 0.36, green: 0.96, blue: 0.54)
        case .restrictedCone:
            return Color(red: 0.45, green: 0.92, blue: 1.0)
        case .portRestrictedCone:
            return Color(red: 1.0, green: 0.86, blue: 0.40)
        case .symmetric, .udpBlocked:
            return Color(red: 1.0, green: 0.52, blue: 0.52)
        }
    }

    private var sectionDivider: some View {
        Rectangle()
            .fill(Color.white.opacity(0.18))
            .frame(height: 0.5)
            .padding(.vertical, 10)
    }

    private func localInfoSection<TitleView: View>(
        symbol: String,
        badge: String,
        ipv4: String,
        ipv6: String,
        @ViewBuilder title: () -> TitleView
    ) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 8) {
                Image(systemName: symbol)
                    .font(.system(size: 14, weight: .semibold))
                    .foregroundStyle(.white)
                title()
                Spacer(minLength: 8)
                Text(badge)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.white)
                    .frame(height: 22)
                    .overviewOutlinedCapsuleTag(tint: Color.white.opacity(0.82))
            }

            HStack(alignment: .center, spacing: 6) {
                if ipv4.isEmpty {
                    Text("未获取")
                        .font(.title3.weight(.bold))
                        .foregroundStyle(.white.opacity(0.68))
                } else {
                    Text(hidePrivateIP ? "•••.•••.•••.•••" : ipv4)
                        .font(.title3.weight(.bold))
                        .foregroundStyle(.white)
                        .monospacedDigit()
                        .lineLimit(1)
                        .minimumScaleFactor(0.75)
                        .textSelection(.enabled)
                }
                ipVersionTag("IPv4", active: !ipv4.isEmpty)
                Spacer(minLength: 0)
            }

            HStack(alignment: .center, spacing: 6) {
                if ipv6.isEmpty {
                    Text("未检测到 IPv6")
                        .font(.system(size: 12, weight: .medium))
                        .foregroundStyle(.white.opacity(0.58))
                } else {
                    Text(hidePrivateIP ? "••••:••••:••••:••••" : ipv6)
                        .font(.system(size: 12.5, weight: .semibold, design: .monospaced))
                        .foregroundStyle(.white.opacity(0.92))
                        .lineLimit(1)
                        .minimumScaleFactor(0.72)
                        .truncationMode(.middle)
                        .textSelection(.enabled)
                }
                ipVersionTag("IPv6", active: !ipv6.isEmpty)
                Spacer(minLength: 0)
            }
        }
    }

    private func ipVersionTag(_ label: String, active: Bool) -> some View {
        Text(label)
            .font(.system(size: 9.5, weight: .regular, design: .monospaced))
            .foregroundStyle(.white.opacity(active ? 0.94 : 0.52))
            .padding(.horizontal, 5)
            .padding(.vertical, 1.5)
            .background(Color.white.opacity(active ? 0.22 : 0.10), in: Capsule())
            .fixedSize()
    }
}

/// 内网接口标题叶：仅在 Wi-Fi 接口时订阅 WiFiName.shared.ssid，避免 SSID 变化触发整张网络信息卡重绘。
private struct LocalInterfaceTitleLeaf: View {
    let interfaceName: String
    let isWiFi: Bool
    private let wifi = WiFiName.shared

    var body: some View {
        let baseTitle = interfaceName.isEmpty ? "本机接口" : interfaceName
        let ssid = isWiFi ? wifi.ssid : nil
        let displayTitle: String = {
            guard let ssid, !ssid.isEmpty else { return baseTitle }
            return interfaceName.isEmpty ? ssid : "\(ssid) · \(interfaceName)"
        }()
        Text(displayTitle)
            .font(.subheadline.weight(.semibold))
            .foregroundStyle(.white)
            .lineLimit(1)
    }
}

/// 网关标题叶：单独订阅探测到的路由器型号/厂商，避免异步探测回包触发整张网络信息卡重绘。
private struct GatewayTitleLeaf: View {
    let interfaceName: String
    private let probes = OverviewProbeStore.shared

    var body: some View {
        let model = probes.gatewayDeviceName
        let displayTitle: String = {
            if !model.isEmpty {
                return interfaceName.isEmpty ? model : "\(model) · \(interfaceName)"
            }
            return interfaceName.isEmpty ? "默认路由" : "默认路由 · \(interfaceName)"
        }()
        Text(displayTitle)
            .font(.subheadline.weight(.semibold))
            .foregroundStyle(.white)
            .lineLimit(1)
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
        private let contentHeight: CGFloat = 220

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
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                } else {
                    OverviewTopologyChart(flows: cachedTopologyFlows)
                        .equatable()
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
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
            .frame(maxWidth: .infinity)
            .frame(height: contentHeight)
            .onAppear {
                RequestsStore.shared.addObserver()
                refreshIfChanged(force: true)
            }
            .onDisappear {
                RequestsStore.shared.removeObserver()
            }
            .onReceive(RequestsStore.shared.$topologyRevision) { _ in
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
                refreshFlowsAsync()
            }
            .onReceive(RequestsStore.shared.$topologyRevision) { _ in
                refreshFlowsAsync()
            }
        }

        private func refreshFlowsAsync() {
            let rows = RequestsStore.shared.rows
            DispatchQueue.global(qos: .utility).async {
                let next = OverviewCardHelpers.buildTopologyFlows(from: rows)
                DispatchQueue.main.async {
                    if next != flows { flows = next }
                }
            }
        }
    }
}

// MARK: - 9. 局域网代理 (LAN Proxy)

struct OverviewLANProxyCard: View {
    var onNavigate: ((MainSection) -> Void)?
    @State private var allowLAN = MergedTunnel.shared.localProxyConfig.allowLAN

    var body: some View {
        OverviewGlassCard(
            title: "局域网代理",
            systemImage: "antenna.radiowaves.left.and.right",
            gradient: allowLAN ? .teal : .slate,
            contentHorizontalPadding: 0,
            contentBottomPadding: 0
        ) {
            OverviewGlassCapsuleButton(title: "网关") {
                onNavigate?(.gateway)
            }
        } content: {
            OverviewLANProxyContent(allowLAN: $allowLAN)
        }
    }
}

private struct OverviewLANProxyContent: View {
    @Binding var allowLAN: Bool
    @State private var clients: [MergedTunnel.LANProxyClient] = []
    @State private var lanIP: String = GatewayPane.detectAllLANIPv4s().first?.ip ?? ""
    @ObservedObject private var lanDiscovery = LANProxyDeviceDiscovery.shared

    private var proxyCfg: MergedTunnel.LocalProxyConfig {
        MergedTunnel.shared.localProxyConfig
    }

    private var readOnly: Bool {
        ProfileStore.shared.activeIsSubscription
    }

    var body: some View {
        let sorted = clients.sorted { lhs, rhs in
            if lhs.online != rhs.online { return lhs.online }
            return lhs.totalBytes > rhs.totalBytes
        }
        let onlineCount = sorted.filter(\.online).count
        let displayed = Array(sorted.prefix(5))

        VStack(alignment: .leading, spacing: 0) {
            VStack(alignment: .leading, spacing: 0) {
                VStack(alignment: .leading, spacing: 3) {
                    Text(allowLAN ? (lanIP.isEmpty ? "已开启" : lanIP) : "已停用")
                        .font(.title3.weight(.bold))
                        .foregroundStyle(.white)
                        .monospacedDigit()
                        .lineLimit(1)
                        .textSelection(.enabled)
                    Text(allowLAN
                         ? "HTTP :\(proxyCfg.httpPort) · SOCKS5 :\(proxyCfg.socksPort)"
                         : "开启后允许同局域网设备通过代理接入")
                        .font(.caption)
                        .foregroundStyle(.white.opacity(0.78))
                        .lineLimit(1)
                }

                OverviewGatewayInsetDivider()

                if displayed.isEmpty {
                    Text(allowLAN ? "暂未检测到通过局域网代理连接的设备" : "局域网代理未启用")
                        .font(.caption)
                        .foregroundStyle(.white.opacity(0.70))
                        .padding(.vertical, 4)
                } else {
                    VStack(spacing: 7) {
                        ForEach(displayed) { client in
                            let resolved = GatewayPane.resolveExternalDeviceDisplay(forIP: client.ip)
                            let bytesFmt = OverviewFormat.splitBytes(client.totalBytes)
                            OverviewGatewayDeviceRow(
                                symbol: resolved.symbol,
                                name: resolved.name,
                                subtitle: resolved.name == client.ip ? (client.protocols.first ?? "HTTP") : client.ip,
                                online: client.online,
                                statusText: client.online
                                    ? (client.activeConnections > 0 ? "在线 · \(client.activeConnections)" : "在线")
                                    : "离线",
                                trailingMetric: client.totalBytes > 0 ? "\(bytesFmt.value)\(bytesFmt.unit)" : nil
                            )
                        }
                        if sorted.count > displayed.count {
                            Text("还有 \(sorted.count - displayed.count) 台设备，点击右上角查看全部")
                                .font(.caption2)
                                .foregroundStyle(.white.opacity(0.68))
                        }
                    }
                }
            }
            .padding(.horizontal, OverviewCardStyle.contentHorizontalPadding)
            .padding(.bottom, 12)

            Rectangle()
                .fill(Color.white.opacity(0.20))
                .frame(height: 0.5)

            OverviewGatewayServiceFooterBar(
                onlineCount: onlineCount,
                totalCount: sorted.count,
                isOn: Binding(
                    get: { allowLAN },
                    set: { toggleLANProxy($0) }
                ),
                toggleDisabled: readOnly
            )
        }
        .onAppear {
            allowLAN = MergedTunnel.shared.localProxyConfig.allowLAN
            lanIP = GatewayPane.detectAllLANIPv4s().first?.ip ?? ""
            if allowLAN || !clients.isEmpty {
                lanDiscovery.start()
            }
        }
        .task {
            while !Task.isCancelled {
                if !OverviewScrollCoordinator.shared.isScrolling {
                    let currentAllow = MergedTunnel.shared.localProxyConfig.allowLAN
                    if allowLAN != currentAllow { allowLAN = currentAllow }
                    let latestIP = GatewayPane.detectAllLANIPv4s().first?.ip ?? ""
                    if lanIP != latestIP { lanIP = latestIP }
                    if currentAllow || !clients.isEmpty {
                        let latest = await MergedTunnel.fetchLANProxyClients()
                        if latest != clients { clients = latest }
                        for c in latest where c.online {
                            lanDiscovery.probeIfNeeded(ip: c.ip)
                        }
                    }
                }
                try? await Task.sleep(for: .seconds(4))
            }
        }
    }

    private func toggleLANProxy(_ wantOn: Bool) {
        guard !readOnly else { return }
        allowLAN = wantOn
        var cfg = MergedTunnel.shared.localProxyConfig
        cfg.allowLAN = wantOn
        MergedTunnel.shared.setLocalProxyConfig(cfg)
        let host = wantOn ? "0.0.0.0" : "127.0.0.1"
        var profile = ProfileStore.shared.profile
        profile.general.httpListen = "\(host):\(cfg.httpPort)"
        profile.general.socks5Listen = "\(host):\(cfg.socksPort)"
        profile.general.allowWiFiAccess = wantOn
        _ = ProfileStore.shared.replace(text: ProfileCodec.serialize(profile, matching: ProfileStore.shared.text))
        MergedVPN.shared.applyConfigLive()
    }
}

// MARK: - 10. 局域网网关 (LAN Gateway，仅在 Helper 可用时显示)

struct OverviewLANGatewayCard: View {
    var onNavigate: ((MainSection) -> Void)?
    @ObservedObject private var store = HelperGatewayStore.shared

    private var gradient: OverviewCardGradient {
        let st = store.gatewayStatus
        if !st.gatewayActive { return .slate }
        if st.degradedToDirect || !st.neHealthy { return .orange }
        return .green
    }

    var body: some View {
        OverviewGlassCard(
            title: "局域网网关",
            systemImage: "rectangle.connected.to.line.below",
            gradient: gradient,
            contentHorizontalPadding: 0,
            contentBottomPadding: 0
        ) {
            OverviewGlassCapsuleButton(title: "网关") {
                onNavigate?(.gateway)
            }
        } content: {
            OverviewLANGatewayContent()
        }
    }
}

private struct OverviewLANGatewayContent: View {
    @ObservedObject private var store = HelperGatewayStore.shared
    @ObservedObject private var lanDiscovery = LANProxyDeviceDiscovery.shared
    @State private var clients: [MergedTunnel.LANGatewayClient] = []

    private var status: GatewayStatusPayload { store.gatewayStatus }

    private var statusSubtitle: String {
        guard status.gatewayActive else { return "开启后可作为局域网旁路由接管流量" }
        if status.degradedToDirect { return "已降级直连 · 防断网保护" }
        if !status.neHealthy { return "等待 VPN 连接" }
        let dnsText = status.dnsActive ? "DNS 代理已开启" : "仅转发"
        if !status.subnetCIDR.isEmpty {
            return "\(dnsText) · \(status.subnetCIDR)"
        }
        return dnsText
    }

    var body: some View {
        let sorted = clients.sorted { lhs, rhs in
            if lhs.online != rhs.online { return lhs.online }
            return lhs.totalBytes > rhs.totalBytes
        }
        let onlineCount = sorted.filter(\.online).count
        let displayed = Array(sorted.prefix(5))

        VStack(alignment: .leading, spacing: 0) {
            VStack(alignment: .leading, spacing: 0) {
                VStack(alignment: .leading, spacing: 3) {
                    Text(status.gatewayActive ? (status.lanIP.isEmpty ? "正常代理" : status.lanIP) : "已停用")
                        .font(.title3.weight(.bold))
                        .foregroundStyle(.white)
                        .monospacedDigit()
                        .lineLimit(1)
                        .textSelection(.enabled)
                    Text(statusSubtitle)
                        .font(.caption)
                        .foregroundStyle(.white.opacity(0.78))
                        .lineLimit(1)
                }

                OverviewGatewayInsetDivider()

                if displayed.isEmpty {
                    Text(status.gatewayActive ? "暂未检测到通过网关接入的设备" : "局域网网关未启用")
                        .font(.caption)
                        .foregroundStyle(.white.opacity(0.70))
                        .padding(.vertical, 4)
                } else {
                    VStack(spacing: 7) {
                        ForEach(displayed) { client in
                            let resolved = GatewayPane.resolveExternalDeviceDisplay(forIP: client.ip)
                            let bytesFmt = OverviewFormat.splitBytes(client.totalBytes)
                            OverviewGatewayDeviceRow(
                                symbol: resolved.symbol,
                                name: resolved.name,
                                subtitle: resolved.name == client.ip ? (client.protocols.first ?? "网关") : client.ip,
                                online: client.online,
                                statusText: client.online
                                    ? (client.activeConnections > 0 ? "在线 · \(client.activeConnections)" : "在线")
                                    : "离线",
                                trailingMetric: client.totalBytes > 0 ? "\(bytesFmt.value)\(bytesFmt.unit)" : nil
                            )
                        }
                        if sorted.count > displayed.count {
                            Text("还有 \(sorted.count - displayed.count) 台设备，点击右上角查看全部")
                                .font(.caption2)
                                .foregroundStyle(.white.opacity(0.68))
                        }
                    }
                }
            }
            .padding(.horizontal, OverviewCardStyle.contentHorizontalPadding)
            .padding(.bottom, 12)

            Rectangle()
                .fill(Color.white.opacity(0.20))
                .frame(height: 0.5)

            OverviewGatewayServiceFooterBar(
                onlineCount: onlineCount,
                totalCount: sorted.count,
                isOn: Binding(
                    get: { status.gatewayActive },
                    set: { wantOn in
                        if wantOn {
                            let iface = !status.interfaceName.isEmpty
                                ? status.interfaceName
                                : (status.availableInterfaces.first(where: \.isPrimary)?.name ?? "")
                            store.applyGatewayConfig(GatewayConfigPayload(
                                enabled: true,
                                interfaceName: iface,
                                dnsEnabled: true
                            ))
                        } else {
                            store.stopGateway()
                        }
                    }
                ),
                toggleDisabled: store.isApplying
            )
        }
        .onAppear {
            store.addDetailObserver()
            if status.gatewayActive || !clients.isEmpty {
                lanDiscovery.start()
            }
        }
        .onDisappear {
            store.removeDetailObserver()
        }
        .task {
            while !Task.isCancelled {
                if !OverviewScrollCoordinator.shared.isScrolling {
                    if status.gatewayActive || !clients.isEmpty {
                        let latest = await MergedTunnel.fetchLANGatewayClients()
                        if latest != clients { clients = latest }
                        for c in latest where c.online {
                            lanDiscovery.probeIfNeeded(ip: c.ip)
                        }
                    }
                }
                try? await Task.sleep(for: .seconds(4))
            }
        }
    }
}

// MARK: - 11. DHCP 服务 (DHCP Server，仅在 Helper 可用时显示)

struct OverviewDHCPCard: View {
    var onNavigate: ((MainSection) -> Void)?
    @ObservedObject private var store = HelperGatewayStore.shared

    private var gradient: OverviewCardGradient {
        let dhcp = store.dhcpLeases
        if !dhcp.running { return .slate }
        if dhcp.conflictDetected && dhcp.mode == .global { return .orange }
        return .blue
    }

    var body: some View {
        OverviewGlassCard(
            title: "DHCP 服务",
            systemImage: "wifi.router",
            gradient: gradient,
            contentHorizontalPadding: 0,
            contentBottomPadding: 0
        ) {
            OverviewGlassCapsuleButton(title: "网关") {
                onNavigate?(.gateway)
            }
        } content: {
            OverviewDHCPContent()
        }
    }
}

private struct OverviewDHCPContent: View {
    @ObservedObject private var store = HelperGatewayStore.shared

    private var status: GatewayStatusPayload { store.gatewayStatus }
    private var dhcp: DHCPLeasesPayload { store.dhcpLeases }

    private var modeTitle: String {
        guard dhcp.running else { return "已停用" }
        switch dhcp.mode {
        case .whitelist: return "白名单接管"
        case .blacklist: return "排除名单"
        case .global: return "全局接管"
        }
    }

    private var poolSubtitle: String {
        guard dhcp.running else {
            return status.gatewayActive ? "开启后自动下发旁路由网关与 DNS" : "需先启用局域网网关"
        }
        let endTail = dhcp.poolEnd.split(separator: ".").last.map(String.init) ?? dhcp.poolEnd
        let mins = Int(max(1, dhcp.leaseSeconds / 60))
        if !dhcp.poolStart.isEmpty && !endTail.isEmpty {
            return "\(dhcp.poolStart)–\(endTail) · \(mins) 分钟"
        }
        return "租约 \(mins) 分钟"
    }

    private var managedDevices: [DHCPLeaseInfo] {
        var seen = Set<String>()
        var merged: [DHCPLeaseInfo] = []
        for item in dhcp.leases + dhcp.discoveredDevices where item.allowed {
            if seen.insert(item.mac).inserted {
                merged.append(item)
            }
        }
        return merged.sorted {
            if $0.online != $1.online { return $0.online }
            if $0.ip != $1.ip { return $0.ip < $1.ip }
            return $0.mac < $1.mac
        }
    }

    var body: some View {
        let managed = managedDevices
        let onlineCount = managed.filter(\.online).count
        let displayed = Array(managed.prefix(5))

        VStack(alignment: .leading, spacing: 0) {
            VStack(alignment: .leading, spacing: 0) {
                VStack(alignment: .leading, spacing: 3) {
                    Text(modeTitle)
                        .font(.title3.weight(.bold))
                        .foregroundStyle(.white)
                        .lineLimit(1)
                    Text(poolSubtitle)
                        .font(.caption)
                        .foregroundStyle(.white.opacity(0.78))
                        .monospacedDigit()
                        .lineLimit(1)
                }

                OverviewGatewayInsetDivider()

                if displayed.isEmpty {
                    Text(dhcp.running ? "暂未添加 DHCP 接管设备" : "DHCP 服务未启用")
                        .font(.caption)
                        .foregroundStyle(.white.opacity(0.70))
                        .padding(.vertical, 4)
                } else {
                    VStack(spacing: 7) {
                        ForEach(displayed) { dev in
                            let name = store.displayName(for: dev)
                            OverviewGatewayDeviceRow(
                                symbol: GatewayPane.deviceSymbol(for: dev),
                                name: name,
                                subtitle: dev.ip.isEmpty ? dev.mac : dev.ip,
                                online: dev.online,
                                statusText: dev.online ? (dev.staticBound ? "在线 · 静态" : "在线") : "离线",
                                trailingMetric: nil
                            )
                        }
                        if managed.count > displayed.count {
                            Text("还有 \(managed.count - displayed.count) 台设备，点击右上角查看全部")
                                .font(.caption2)
                                .foregroundStyle(.white.opacity(0.68))
                        }
                    }
                }
            }
            .padding(.horizontal, OverviewCardStyle.contentHorizontalPadding)
            .padding(.bottom, 12)

            Rectangle()
                .fill(Color.white.opacity(0.20))
                .frame(height: 0.5)

            OverviewGatewayServiceFooterBar(
                onlineCount: onlineCount,
                totalCount: managed.count,
                isOn: Binding(
                    get: { dhcp.running },
                    set: { wantOn in
                        if wantOn {
                            let iface = !status.interfaceName.isEmpty
                                ? status.interfaceName
                                : (status.availableInterfaces.first(where: \.isPrimary)?.name ?? "")
                            store.applyDHCPConfig(DHCPConfigPayload(
                                enabled: true,
                                interfaceName: iface,
                                mode: dhcp.mode,
                                poolStart: dhcp.poolStart,
                                poolEnd: dhcp.poolEnd,
                                leaseSeconds: dhcp.leaseSeconds == 0 ? 1800 : dhcp.leaseSeconds,
                                minLeaseSeconds: dhcp.minLeaseSeconds,
                                maxLeaseSeconds: dhcp.maxLeaseSeconds,
                                oneLeasePerClient: dhcp.oneLeasePerClient,
                                pingCheck: dhcp.pingCheck
                            ))
                        } else {
                            store.stopDHCP()
                        }
                    }
                ),
                toggleDisabled: store.isApplying || (!dhcp.running && !status.gatewayActive)
            )
        }
        .onAppear {
            store.addDetailObserver()
        }
        .onDisappear {
            store.removeDetailObserver()
        }
    }
}

/// 网关类服务卡片内部区块间的不通栏分割线（与网络信息卡片 `sectionDivider` 一致）。
private struct OverviewGatewayInsetDivider: View {
    var body: some View {
        Rectangle()
            .fill(Color.white.opacity(0.18))
            .frame(height: 0.5)
            .padding(.vertical, 10)
    }
}

/// 网关类服务卡片底栏：左下角展示接管设备数量，右下角放置启停开关（对齐网络信息与启动卡片底栏样式）。
private struct OverviewGatewayServiceFooterBar: View {
    let onlineCount: Int
    let totalCount: Int
    @Binding var isOn: Bool
    let toggleDisabled: Bool

    var body: some View {
        HStack(alignment: .center, spacing: 8) {
            HStack(spacing: 6) {
                Image(systemName: "laptopcomputer.and.iphone")
                    .font(.system(size: 14, weight: .semibold))
                    .foregroundStyle(.white)
                Text("接管设备")
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(.white)
                    .lineLimit(1)
                Text(onlineCount > 0 ? "\(onlineCount)/\(totalCount)" : "\(totalCount) 台")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.white.opacity(0.92))
                    .monospacedDigit()
                    .lineLimit(1)
                    .padding(.horizontal, 6)
                    .padding(.vertical, 2)
                    .background(Color.white.opacity(0.18), in: Capsule())
            }

            Spacer(minLength: 8)

            Toggle("", isOn: $isOn)
                .labelsHidden()
                .toggleStyle(.switch)
                .controlSize(.small)
                .disabled(toggleDisabled)
                .opacity(toggleDisabled ? 0.45 : 1.0)
        }
        .frame(minHeight: 20)
        .padding(.horizontal, OverviewCardStyle.contentHorizontalPadding)
        .padding(.top, 11)
        .padding(.bottom, OverviewCardStyle.contentBottomPadding)
    }
}

private struct OverviewGatewayDeviceRow: View {
    let symbol: String
    let name: String
    let subtitle: String
    let online: Bool
    let statusText: String
    let trailingMetric: String?

    var body: some View {
        HStack(alignment: .center, spacing: 8) {
            Image(systemName: symbol)
                .font(.system(size: 13, weight: .semibold))
                .foregroundStyle(.white)
                .frame(width: 18, height: 18)

            VStack(alignment: .leading, spacing: 1) {
                Text(name)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.white)
                    .lineLimit(1)
                    .truncationMode(.tail)
                Text(subtitle)
                    .font(.system(size: 10.5, design: .monospaced))
                    .foregroundStyle(.white.opacity(0.74))
                    .lineLimit(1)
            }
            .frame(maxWidth: .infinity, alignment: .leading)

            if let trailingMetric {
                Text(trailingMetric)
                    .font(.caption2.weight(.medium))
                    .foregroundStyle(.white.opacity(0.84))
                    .monospacedDigit()
                    .lineLimit(1)
            }

            HStack(spacing: 4) {
                Circle()
                    .fill(online ? Color(red: 0.36, green: 0.96, blue: 0.54) : Color.white.opacity(0.50))
                    .frame(width: 5.5, height: 5.5)
                Text(statusText)
                    .font(.system(size: 10, weight: .semibold))
                    .foregroundStyle(.white)
                    .lineLimit(1)
            }
            .padding(.horizontal, 6)
            .padding(.vertical, 2)
            .background(Color.white.opacity(0.18), in: Capsule())
        }
    }
}
