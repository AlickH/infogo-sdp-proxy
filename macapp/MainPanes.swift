import SwiftUI

/// 概览页：纯布局壳视图，不观察 NEStateStore 或高频流量 store，
/// 仅协调生命周期与瀑布流列数；各卡片拆为独立子视图分别订阅自身数据源。
struct OverviewPane: View {
    let model: AppModel
    var onNavigate: ((MainSection) -> Void)? = nil
    var onOpenRoute: ((ProfileRoute) -> Void)? = nil
    private let cardLayout = OverviewCardLayoutStore.shared
    @State private var hasGatewayHelper = HelperGatewayStore.shared.supportsGateway
    @State private var hasDHCPHelper = HelperGatewayStore.shared.supportsDHCP

    var body: some View {
        let visible = cardLayout.visibleCards.filter { id in
            switch id {
            case .lanGateway: return hasGatewayHelper
            case .dhcpServer: return hasDHCPHelper
            default: return true
            }
        }
        GeometryReader { proxy in
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    OverviewMasonryLayout(columnCount: columnCount(for: proxy.size.width), spacing: 16) {
                        OverviewConnectionCard(model: model)
                        ForEach(visible) { id in
                            cardView(for: id)
                        }
                    }
                }
                .padding(.horizontal, AppPageLayout.horizontalPadding)
                .padding(.vertical, 16)
            }
            .onScrollPhaseChange { _, newPhase in
                OverviewScrollCoordinator.shared.isScrolling = newPhase.isScrolling
            }
        }
        .onAppear {
            let sources = OverviewSubscriptionHelper.sources(from: ProfileStore.shared)
            OverviewProbeStore.shared.refreshInitialIfNeeded(subscriptionSources: sources)
            syncHelperAvailability()
        }
        .onDisappear {
            OverviewScrollCoordinator.shared.isScrolling = false
        }
        .onReceive(
            HelperGatewayStore.shared.$isHelperRunning
                .combineLatest(HelperGatewayStore.shared.$features)
                .map { running, features in
                    (running && features.contains("gateway"), running && features.contains("dhcp"))
                }
                .removeDuplicates { $0 == $1 }
        ) { gw, dhcp in
            if hasGatewayHelper != gw { hasGatewayHelper = gw }
            if hasDHCPHelper != dhcp { hasDHCPHelper = dhcp }
        }
    }

    private func syncHelperAvailability() {
        let gw = HelperGatewayStore.shared.supportsGateway
        let dhcp = HelperGatewayStore.shared.supportsDHCP
        if hasGatewayHelper != gw { hasGatewayHelper = gw }
        if hasDHCPHelper != dhcp { hasDHCPHelper = dhcp }
    }

    @ViewBuilder
    private func cardView(for id: OverviewCardID) -> some View {
        switch id {
        case .networkActivity:
            OverviewNetworkActivityCard()
        case .recentRequests:
            OverviewRecentRequestsCard(onNavigate: onNavigate)
        case .capabilities:
            OverviewCapabilitiesCard(onNavigate: onNavigate, onOpenRoute: onOpenRoute)
        case .lanProxy:
            OverviewLANProxyCard(onNavigate: onNavigate)
        case .lanGateway:
            OverviewLANGatewayCard(onNavigate: onNavigate)
        case .dhcpServer:
            OverviewDHCPCard(onNavigate: onNavigate)
        case .latency:
            OverviewLatencyCard()
        case .availability:
            OverviewAvailabilityCard()
        case .proxyTraffic:
            OverviewProxyTrafficCard(onNavigate: onNavigate)
        case .networkInfo:
            OverviewNetworkInfoCard()
        case .routeFlows:
            OverviewRouteFlowsCard()
        }
    }

    private func columnCount(for width: CGFloat) -> Int {
        if width < 660 { return 1 }
        if width <= 1080 { return 2 }
        return 3
    }
}

// MARK: - 概览共用辅助

enum OverviewSubscriptionHelper {
    @MainActor
    static func sources(from profileStore: ProfileStore) -> [(name: String, url: String)] {
        var out: [(name: String, url: String)] = []
        var seen = Set<String>()
        if let entry = profileStore.entries.first(where: { $0.id == profileStore.activeID }),
           entry.mode == .subscription {
            let u = entry.url.trimmingCharacters(in: .whitespacesAndNewlines)
            if !u.isEmpty, seen.insert(u).inserted {
                out.append((name: entry.name, url: u))
            }
        }
        for (name, provider) in profileStore.profile.proxyProviders.sorted(by: { $0.key < $1.key }) {
            let u = provider.url.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !u.isEmpty, seen.insert(u).inserted else { continue }
            let displayName = name.hasPrefix("surge-") ? String(name.dropFirst(6)) : name
            out.append((name: displayName, url: u))
        }
        return out
    }
}

enum OverviewCardHelpers {
    @ViewBuilder
    static func latencyBoundText(_ value: Int?) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 1) {
            if let value {
                OverviewNumericText(
                    text: "\(value)",
                    font: .caption.weight(.semibold),
                    color: .white
                )
                .equatable()
            } else {
                Text("--")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.white.opacity(0.60))
            }
            Text("ms")
                .font(.caption2)
                .foregroundStyle(.white.opacity(0.70))
        }
        .frame(width: 52, alignment: .trailing)
        .lineLimit(1)
    }

    @ViewBuilder
    static func metricPair(
        systemImage: String,
        tint: Color,
        value: String,
        unit: String
    ) -> some View {
        HStack(spacing: 5) {
            Image(systemName: systemImage)
                .font(.system(size: 14, weight: .bold))
                .foregroundStyle(tint)
            HStack(alignment: .firstTextBaseline, spacing: 2) {
                OverviewNumericText(
                    text: value,
                    font: .subheadline.weight(.semibold),
                    color: .white
                )
                .equatable()
                OverviewNumericText(
                    text: unit,
                    font: .caption.weight(.light),
                    color: .white.opacity(0.80)
                )
                .equatable()
            }
            .lineLimit(1)
        }
    }

    nonisolated static func buildTopologyFlows(from requests: [RequestRow]) -> [OverviewRouteFlow] {
        var counts: [String: (source: String, rule: String, chain: String, exit: String, count: Int)] = [:]
        for r in requests {
            let localRaw = r.localAddress ?? "127.0.0.1"
            let source = localRaw.split(separator: ":").first.map(String.init) ?? localRaw
            let ruleRaw = r.rule ?? "MATCH"
            let ruleParts = ruleRaw.split(separator: ",", maxSplits: 2)
            let ruleLabel: String
            if ruleParts.count >= 2 {
                let kind = ruleParts[0].trimmingCharacters(in: .whitespaces)
                var val = ruleParts[1].trimmingCharacters(in: .whitespaces)
                if val.hasPrefix("http://") || val.hasPrefix("https://") {
                    if let url = URL(string: val), !url.lastPathComponent.isEmpty, url.lastPathComponent != "/" {
                        val = url.lastPathComponent
                    } else if let last = val.split(separator: "/").last, !last.isEmpty {
                        val = String(last)
                    }
                }
                ruleLabel = "\(kind): \(val)"
            } else {
                ruleLabel = ruleRaw
            }
            let chain = r.group ?? ""
            let exit = r.exit
            let key = "\(source)|\(ruleLabel)|\(chain)|\(exit)"
            var cur = counts[key] ?? (source, ruleLabel, chain, exit, 0)
            cur.count += 1
            counts[key] = cur
        }
        return counts
            .map { OverviewRouteFlow(id: $0.key, source: $0.value.source, rule: $0.value.rule,
                                     chainEntry: $0.value.chain, chainExit: $0.value.exit, count: $0.value.count) }
            .sorted { $0.count > $1.count }
            .prefix(24)
            .map { $0 }
    }
}

