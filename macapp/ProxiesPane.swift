import SwiftUI
import FlameShared
import Combine

/// 代理页：两类内容，上下两个区块排列。
///
/// - **代理**：自己在配置里写的单个节点
/// - **代理组**：订阅源（proxy-providers）。点进去是该订阅的节点列表，
///   标题用订阅名，不暴露链接；右键可以改链接、过滤规则、更新周期。
///
/// PROXY / US / AI 这类**策略组**不在这里——它们属于「策略」页。
/// 两者概念不同：订阅组是「一批节点」，策略组是「规则引用时走哪个」。
///
/// 「代理」区块内部再按协议分档拆成标准代理 / 社区代理 / VPN：同一档的
/// 卡片共用一套图标和颜色，代理变多时能一眼分出协议类别。
///
/// 每个区块各有折叠按钮：展开时卡片在页面内换行排布，折叠后收成单行、
/// 由横向滚动查看，给下面的区块让出高度。
struct ProxiesPane: View {
    @ObservedObject var store = ProfileStore.shared
    /// Tailscale 节点卡只展示本机在 tailnet 里的 IP。
    /// 不直接 `@ObservedObject` 订阅整个 `TSManager` 或 `AppModel`，避免后台每秒/每 2 秒
    /// 状态轮询把整页重绘并卡住刷新图标动画；改为仅监听 `selfIPs` 变化。
    private let ts = AppModel.shared?.ts
    @State private var tailscaleIP: String? = ProxiesPane.extractTailscaleIP(AppModel.shared?.ts.selfIPs ?? [])
    @State private var easytierIPs: [String: String] = [:]
    @State private var zerotierIPs: [String: String] = [:]
    @State private var sdpNeedsRelogin: Bool = ProxiesPane.computeSDPNeedsRelogin()

    /// 折叠态按「区块 + 协议档」分别记：只折叠 VPN 那一块，不该把标准代理
    /// 一起收起来。
    @State private var foldedSections: Set<String> = []
    @State private var sheet: Sheet?
    @State private var blockedDelete: BlockedDelete?
    @State private var providerNodeCounts: [String: Int] = [:]

    private let minimumCardWidth: CGFloat = 210

    var body: some View {
        let allGroupNames = Set(store.effective.proxyGroups.map(\.name))
        let groupItems = proxyGroupItems
        ScrollView {
            VStack(alignment: .leading, spacing: 24) {
                nodeSections
                if !groupItems.isEmpty {
                    providerSection(groupItems, allGroupNames: allGroupNames)
                }
            }
            .padding(.vertical, 16)
            .padding(.horizontal, AppPageLayout.horizontalPadding)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        // ScrollView 默认把内容裁到边界，玻璃卡片自带的光晕和阴影
        // 一超出卡片就被切掉，看着像「阴影被削了一半」。
        .scrollClipDisabled()
        .overlay(alignment: .top) {
            ProviderRefreshToastOverlay()
        }
        .onDisappear {
            ProviderRefreshToastModel.shared.cancel()
        }
        // 调试快照：由 SnapshotTour 统一切换所有区块的折叠态
        .onReceive(SnapshotTour.shared.$proxiesFold) { want in
            guard let want else { return }
            foldedSections = want ? Set(allSectionKeys) : []
        }
        .onReceive(ts?.$selfIPs.removeDuplicates().eraseToAnyPublisher() ?? Empty().eraseToAnyPublisher()) { ips in
            tailscaleIP = Self.extractTailscaleIP(ips)
        }
        .onReceive(sdpReloginPublisher) { needs in
            sdpNeedsRelogin = needs
        }
        .onReceive(MergedVPN.shared.$on.removeDuplicates()) { isOn in
            if isOn {
                refreshEasyTierIPs()
                refreshZeroTierIPs()
                DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) {
                    refreshEasyTierIPs()
                    refreshZeroTierIPs()
                }
            } else {
                if !easytierIPs.isEmpty { easytierIPs = [:] }
                if !zerotierIPs.isEmpty { zerotierIPs = [:] }
            }
        }
        .onAppear {
            sdpNeedsRelogin = Self.computeSDPNeedsRelogin()
            refreshProviderNodeCounts()
            refreshEasyTierIPs()
            refreshZeroTierIPs()
            if let ts {
                tailscaleIP = Self.extractTailscaleIP(ts.selfIPs)
                if store.mergedProxies.contains(where: {
                    let t = $0.type.lowercased()
                    return t == "tailscale" || t == "ts"
                }), ts.selfIPs.isEmpty {
                    ts.refresh()
                }
            }
        }
        .onChange(of: store.effective.proxies.count) { _, _ in
            refreshProviderNodeCounts()
            refreshEasyTierIPs()
            refreshZeroTierIPs()
        }
        .onChange(of: store.activeID) { _, _ in
            refreshProviderNodeCounts()
            refreshEasyTierIPs()
            refreshZeroTierIPs()
        }
        .sheet(item: $sheet) { sheet in
            switch sheet {
            case .editProxy(let name):
                ProxyEditSheet(type: typeOfProxy(name), existingName: name)
            case .reloginSDP(let name):
                ProxyEditSheet(type: "sdp", existingName: name, forceRelogin: true)
            case .viewProxy(let name):
                ProxyEditSheet(type: typeOfProxy(name), existingName: name, readOnly: true)
            case .viewProvider(let name):
                ProviderNodesSheet(name: name)
            case .editGroup(let name):
                ProxyGroupEditSheet(existingName: name)
            case .policyGroup(let name):
                if let group = store.effective.proxyGroups.first(where: { $0.name == name }) {
                    PolicyGroupSheet(
                        group: group,
                        onForce: { member in AppModel.shared?.setGroupSelection(group.name, member) },
                        onClear: {
                            MergedTunnel.shared.setSelection(group: group.name, member: nil)
                            AppModel.shared?.applyProfileChange()
                        },
                        onClose: { self.sheet = nil }
                    )
                }
            case .tailnetPeers:
                if let app = AppModel.shared {
                    TailnetPeersSheet(ts: app.ts)
                }
            case .easytierPeers(let name):
                EasyTierPeersSheet(proxyName: name)
            case .zerotierPeers(let name):
                ZeroTierPeersSheet(proxyName: name)
            case .wireguardStatus(let name):
                WireGuardStatusSheet(proxyName: name)
            case .openvpnStatus(let name):
                OpenVPNStatusSheet(proxyName: name)
            }
        }
        .alert("无法删除", isPresented: Binding(
            get: { blockedDelete != nil },
            set: { if !$0 { blockedDelete = nil } }
        ), presenting: blockedDelete) { blocked in
            Button("知道了", role: .cancel) { blockedDelete = nil }
        } message: { blocked in
            Text("「\(blocked.name)」仍被以下引用，删除会使引用失效，请先解除引用：\n"
                 + blocked.references.joined(separator: "\n"))
        }
    }

    // MARK: - 区块

    @ViewBuilder
    private var nodeSections: some View {
        if store.mergedProxies.isEmpty {
            section(folded: false, title: "代理", count: 0, key: "nodes") {
                Text("还没有节点。用右上角「+」添加，或在配置文件里写 proxies。")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                    .padding(.vertical, 8)
            }
        } else {
            let grouped = groupedProxiesByFamily
            ForEach(grouped, id: \.family) { bucket in
                section(folded: isFolded("nodes-\(bucket.family.id)"),
                        title: bucket.family.title,
                        count: bucket.family == .other ? nil : bucket.proxies.count,
                        key: "nodes-\(bucket.family.id)") {
                    // 只列 **配置文件里显式写的** 节点。订阅展开的几百个节点
                    // 属于各自的订阅源，挂在「代理组」里，不该混进这里。
                    TileFlow(minimumCardWidth: minimumCardWidth,
                             folded: isFolded("nodes-\(bucket.family.id)")) {
                        ForEach(bucket.proxies) { p in
                            nodeCard(p)
                        }
                    }
                }
            }
        }
    }

    private func providerSection(_ items: [ProxyGroupItem], allGroupNames: Set<String>) -> some View {
        section(folded: isFolded("providers"),
                title: "代理组",
                count: items.count,
                key: "providers") {
            TileFlow(minimumCardWidth: minimumCardWidth, folded: isFolded("providers")) {
                ForEach(items) { item in
                    switch item {
                    case .provider(let p, let group):
                        providerCard(p, group: group, allGroupNames: allGroupNames)
                    case .policyGroup(let group):
                        policyGroupCard(group, allGroupNames: allGroupNames)
                    }
                }
            }
        }
    }

    /// 区块外壳：标题行 + 折叠按钮 + 内容。
    private func section<Content: View>(folded: Bool,
                                        title: String,
                                        count: Int?,
                                        key: String,
                                        @ViewBuilder content: () -> Content) -> some View {
        VStack(alignment: .leading, spacing: 12) {
            TileSectionHeader(title: title, count: count) {
                TileFoldButton(folded: folded) {
                    withAnimation(.easeInOut(duration: 0.2)) {
                        if folded { foldedSections.remove(key) } else { foldedSections.insert(key) }
                    }
                }
            }
            content()
        }
    }

    private func isFolded(_ key: String) -> Bool { foldedSections.contains(key) }

    /// 所有可能出现的区块 key，供快照巡览一次性全折叠。
    private var allSectionKeys: [String] {
        groupedProxiesByFamily.map { "nodes-\($0.family.id)" } + ["nodes", "providers"]
    }

    // MARK: - 分档

    private var groupedProxiesByFamily: [(family: ProxyFamily, proxies: [Profile.Proxy])] {
        var buckets: [ProxyFamily: [Profile.Proxy]] = [:]
        for p in store.mergedProxies {
            buckets[ProxyFamily.of(p.type), default: []].append(p)
        }
        return ProxyFamily.allCases.compactMap { family in
            guard let list = buckets[family], !list.isEmpty else { return nil }
            return (family, list)
        }
    }

    // MARK: - 卡片

    private func nodeCard(_ p: Profile.Proxy) -> some View {
        let fromAddon = store.addonProxyNames.contains(p.name)
        let fromSubscription = store.isSubscriptionProxy(p.name)
        let subtitle = proxySubtitle(p)
        let family = ProxyFamily.of(p.type)
        let lowerType = p.type.lowercased()
        let isTS = lowerType == "tailscale" || lowerType == "ts"
        let isET = lowerType == "easytier" || lowerType == "et"
        let isZT = lowerType == "zerotier" || lowerType == "zt"
        let isWG = lowerType == "wireguard" || lowerType == "wg"
        let isOV = lowerType == "openvpn" || lowerType == "ovpn"
        let isSDP = lowerType == "sdp"
        return MetricTileCard(
            icon: family.icon,
            gradient: family.gradient,
            title: p.name,
            topTrailing: {
                MetricTileUnitText(text: p.type.uppercased())
            },
            bottomLeading: {
                if isSDP && sdpNeedsRelogin {
                    MetricTileCaptionText(text: "需要重新登录")
                } else {
                    HStack(spacing: 6) {
                        MetricTileCaptionText(text: subtitle.isEmpty ? "—" : subtitle)
                        // 本地配置不加标签：那是默认状态，标出来只是噪声。
                        if fromAddon {
                            TileCaptionTag(text: "扩展")
                        } else if fromSubscription {
                            TileCaptionTag(text: "订阅")
                        }
                    }
                }
            },
            bottomTrailing: {
                if isTS {
                    Button {
                        sheet = .tailnetPeers
                    } label: {
                        Image(systemName: "list.bullet")
                            .font(.system(size: 13, weight: .medium))
                            .foregroundStyle(.white.opacity(0.9))
                            .frame(width: 16, height: 16)
                            .contentShape(Rectangle())
                    }
                    .buttonStyle(.borderless)
                    .help("查看 Tailnet 节点列表")
                } else if isET {
                    Button {
                        sheet = .easytierPeers(p.name)
                    } label: {
                        Image(systemName: "list.bullet")
                            .font(.system(size: 13, weight: .medium))
                            .foregroundStyle(.white.opacity(0.9))
                            .frame(width: 16, height: 16)
                            .contentShape(Rectangle())
                    }
                    .buttonStyle(.borderless)
                    .help("查看 EasyTier 网段节点与连接状态")
                } else if isZT {
                    Button {
                        sheet = .zerotierPeers(p.name)
                    } label: {
                        Image(systemName: "list.bullet")
                            .font(.system(size: 13, weight: .medium))
                            .foregroundStyle(.white.opacity(0.9))
                            .frame(width: 16, height: 16)
                            .contentShape(Rectangle())
                    }
                    .buttonStyle(.borderless)
                    .help("查看 ZeroTier 节点与连接状态")
                } else if isWG {
                    Button {
                        sheet = .wireguardStatus(p.name)
                    } label: {
                        Image(systemName: "list.bullet")
                            .font(.system(size: 13, weight: .medium))
                            .foregroundStyle(.white.opacity(0.9))
                            .frame(width: 16, height: 16)
                            .contentShape(Rectangle())
                    }
                    .buttonStyle(.borderless)
                    .help("查看 WireGuard 隧道与对端状态")
                } else if isOV {
                    Button {
                        sheet = .openvpnStatus(p.name)
                    } label: {
                        Image(systemName: "list.bullet")
                            .font(.system(size: 13, weight: .medium))
                            .foregroundStyle(.white.opacity(0.9))
                            .frame(width: 16, height: 16)
                            .contentShape(Rectangle())
                    }
                    .buttonStyle(.borderless)
                    .help("查看 OpenVPN 连接与加密状态")
                } else {
                    TileDisclosureArrow()
                }
            }
        )
        .contentShape(RoundedRectangle(cornerRadius: AppCornerRadius.tile, style: .continuous))
        .onTapGesture {
            sheet = isSubscriptionNode(p.name) ? .viewProxy(p.name) : .editProxy(p.name)
        }
        .contextMenu {
            if isTS {
                Button("查看 Tailnet 节点…") { sheet = .tailnetPeers }
            }
            if isET {
                Button("查看 EasyTier 节点…") { sheet = .easytierPeers(p.name) }
            }
            if isZT {
                Button("查看 ZeroTier 节点…") { sheet = .zerotierPeers(p.name) }
            }
            if isWG {
                Button("查看 WireGuard 状态…") { sheet = .wireguardStatus(p.name) }
            }
            if isOV {
                Button("查看 OpenVPN 状态…") { sheet = .openvpnStatus(p.name) }
            }
            if isSDP {
                Button("重新登录…") { sheet = .reloginSDP(p.name) }
            }
            if isSubscriptionNode(p.name) {
                Button("查看订阅节点…") { sheet = .viewProxy(p.name) }
            } else {
                Button("编辑…") { sheet = .editProxy(p.name) }
                Button("删除", role: .destructive) { deleteProxy(p.name) }
            }
        }
    }

    private func providerCard(_ p: ProviderRow, group: Profile.ProxyGroup?, allGroupNames: Set<String>) -> some View {
        let editTarget = group?.name ?? p.name
        let cardIcon = (group?.icon.isEmpty == false) ? group!.icon : "arrow.down.circle"
        return MetricTileCard(
            icon: cardIcon,
            gradient: MetricTileGradient.orange,
            title: p.name,
            topTrailing: {
                MetricTileUnitText(text: proxyGroupCountLabel(group: group, fallbackNodeCount: p.count, allGroupNames: allGroupNames))
            },
            bottomLeading: {
                MetricTileCaptionText(text: group.map { groupTypeTitle($0.type) } ?? "外部订阅")
            },
            bottomTrailing: {
                // 底部箭头换成刷新按钮：订阅卡最常做的是重新拉取。
                ProviderRefreshButton(name: p.name).equatable()
            }
        )
        .contentShape(RoundedRectangle(cornerRadius: AppCornerRadius.tile, style: .continuous))
        .onTapGesture { sheet = .editGroup(editTarget) }
        .contextMenu {
            Button("编辑代理组…") { sheet = .editGroup(editTarget) }
            Button("查看订阅节点…") { sheet = .viewProvider(p.name) }
            if let group {
                Button("成员与测速…") { sheet = .policyGroup(group.name) }
            }
            Button("立即更新") { ProviderRefreshCoordinator.shared.refresh(p.name) }
            if !store.activeIsSubscription {
                Divider()
                Button("删除", role: .destructive) { deleteGroup(name: editTarget, providerName: p.name) }
            }
        }
    }

    private func policyGroupCard(_ group: Profile.ProxyGroup, allGroupNames: Set<String>) -> some View {
        MetricTileCard(
            icon: group.icon.isEmpty ? "arrow.down.circle" : group.icon,
            gradient: MetricTileGradient.orange,
            title: group.name,
            topTrailing: {
                MetricTileUnitText(text: proxyGroupCountLabel(group: group, fallbackNodeCount: group.proxies.count, allGroupNames: allGroupNames))
            },
            bottomLeading: {
                MetricTileCaptionText(text: groupTypeTitle(group.type))
            },
            bottomTrailing: {
                TileDisclosureArrow()
            }
        )
        .contentShape(RoundedRectangle(cornerRadius: AppCornerRadius.tile, style: .continuous))
        .onTapGesture { sheet = .editGroup(group.name) }
        .contextMenu {
            Button("编辑代理组…") { sheet = .editGroup(group.name) }
            Button("成员与测速…") { sheet = .policyGroup(group.name) }
            if !store.activeIsSubscription {
                Divider()
                Button("删除", role: .destructive) { deleteGroup(name: group.name, providerName: nil) }
            }
        }
    }

    private func deleteGroup(name: String, providerName: String?) {
        guard !store.activeIsSubscription else { return }
        let blocking = store.profile.references(to: name)
            .filter(\.blocksDeletion).map(\.location)
        guard blocking.isEmpty else {
            blockedDelete = BlockedDelete(name: name, references: blocking)
            return
        }
        var profile = store.profile
        let removed = profile.proxyGroups.first { $0.name == name }
        profile.proxyGroups.removeAll { $0.name == name }
        profile.removeOutboundMembership(of: name)
        if let providerName {
            let stillReferenced = profile.proxyGroups.contains { $0.use.contains(providerName) }
            if !stillReferenced {
                profile.proxyProviders.removeValue(forKey: providerName)
            }
        } else if let removed {
            for pName in removed.use where !profile.proxyGroups.contains(where: { $0.use.contains(pName) }) {
                profile.proxyProviders.removeValue(forKey: pName)
            }
        }
        _ = store.replace(text: ProfileCodec.serialize(profile, matching: store.text))
        MergedTunnel.shared.clearSelectionReferences(to: name)
        MergedVPN.shared.applyConfigLive()
    }

    private func proxyGroupCountLabel(group: Profile.ProxyGroup?, fallbackNodeCount: Int, allGroupNames: Set<String>) -> String {
        guard let group else { return "\(fallbackNodeCount) 个节点" }
        let groupCount = group.proxies.filter { allGroupNames.contains($0) }.count
        let nodeCount = group.proxies.count - groupCount
        if groupCount > 0 && nodeCount > 0 {
            return "\(groupCount) 个代理组 · \(nodeCount) 个节点"
        } else if groupCount > 0 {
            return "\(groupCount) 个代理组"
        } else {
            return "\(nodeCount) 个节点"
        }
    }

    private struct BlockedDelete: Identifiable {
        let name: String
        let references: [String]
        var id: String { name }
    }

    /// 弹窗枚举：同时只会有一张打开。
    private enum Sheet: Identifiable {
        case editProxy(String)
        case reloginSDP(String)
        case viewProxy(String)
        case viewProvider(String)
        case editGroup(String)
        case policyGroup(String)
        case tailnetPeers
        case easytierPeers(String)
        case zerotierPeers(String)
        case wireguardStatus(String)
        case openvpnStatus(String)

        var id: String {
            switch self {
            case .editProxy(let name): return "editProxy:\(name)"
            case .reloginSDP(let name): return "reloginSDP:\(name)"
            case .viewProxy(let name): return "viewProxy:\(name)"
            case .viewProvider(let name): return "viewProvider:\(name)"
            case .editGroup(let name): return "editGroup:\(name)"
            case .policyGroup(let name): return "policyGroup:\(name)"
            case .tailnetPeers: return "tailnetPeers"
            case .easytierPeers(let name): return "easytierPeers:\(name)"
            case .zerotierPeers(let name): return "zerotierPeers:\(name)"
            case .wireguardStatus(let name): return "wireguardStatus:\(name)"
            case .openvpnStatus(let name): return "openvpnStatus:\(name)"
            }
        }
    }

    private var sdpReloginPublisher: AnyPublisher<Bool, Never> {
        guard let app = AppModel.shared else {
            return Empty().eraseToAnyPublisher()
        }
        return app.$state
            .combineLatest(app.$sessionOK)
            .map { state, sessionOK in
                Self.evaluateSDPNeedsRelogin(state: state, sessionOK: sessionOK)
            }
            .removeDuplicates()
            .eraseToAnyPublisher()
    }

    private static func computeSDPNeedsRelogin() -> Bool {
        guard let app = AppModel.shared else { return SharedToken.isExpired() }
        return evaluateSDPNeedsRelogin(state: app.state, sessionOK: app.sessionOK)
    }

    private static func evaluateSDPNeedsRelogin(state: String, sessionOK: Bool) -> Bool {
        if SharedToken.isExpired() { return true }
        return !sessionOK
    }

    private func typeOfProxy(_ name: String) -> String {
        store.mergedProxies.first { $0.name == name }?.type ?? ""
    }

    // MARK: - 数据

    private enum ProxyGroupItem: Identifiable {
        case provider(ProviderRow, group: Profile.ProxyGroup?)
        case policyGroup(Profile.ProxyGroup)

        var id: String {
            switch self {
            case .provider(let row, _): return "provider:\(row.name)"
            case .policyGroup(let group): return "group:\(group.name)"
            }
        }
    }

    private var proxyGroupItems: [ProxyGroupItem] {
        let providerByName = Dictionary(uniqueKeysWithValues: providers.map { ($0.name, $0) })
        var matchedProviders = Set<String>()
        var items: [ProxyGroupItem] = []

        for group in store.effective.proxyGroups {
            let matched = providerByName[group.name]
                ?? (group.use.count == 1 ? providerByName[group.use[0]] : nil)
            if let p = matched, matchedProviders.insert(p.name).inserted {
                items.append(.provider(p, group: group))
            } else {
                items.append(.policyGroup(group))
            }
        }
        for p in providers where !matchedProviders.contains(p.name) {
            items.append(.provider(p, group: nil))
        }
        return items
    }

    private struct ProviderRow {
        let name: String
        let url: String
        let filter: String
        let interval: Int
        let count: Int
    }

    private var providers: [ProviderRow] {
        store.profile.proxyProviders.sorted { $0.key < $1.key }.map { name, p in
            ProviderRow(name: name, url: p.url, filter: p.filter,
                        interval: p.interval, count: providerNodeCounts[name] ?? 0)
        }
    }

    private func refreshProviderNodeCounts() {
        let snapshot = store.profile.proxyProviders
        guard !snapshot.isEmpty else {
            if !providerNodeCounts.isEmpty { providerNodeCounts = [:] }
            return
        }
        DispatchQueue.global(qos: .utility).async {
            var next: [String: Int] = [:]
            next.reserveCapacity(snapshot.count)
            for (name, p) in snapshot {
                let nodes = Profile.applyFilter(ProxyProviderLoader.cached(url: p.url), filter: p.filter)
                next[name] = nodes.count
            }
            DispatchQueue.main.async {
                if providerNodeCounts != next {
                    providerNodeCounts = next
                }
            }
        }
    }

    private func groupTypeTitle(_ type: String) -> String {
        switch type.lowercased() {
        case "select": return "手动选择"
        case "url-test": return "自动测速"
        case "fallback": return "故障转移"
        case "smart": return "智能选优"
        case "load-balance": return "负载均衡"
        default: return type.uppercased()
        }
    }

    private func proxySubtitle(_ p: Profile.Proxy) -> String {
        let lower = p.type.lowercased()
        // Tailscale 节点没有 server/port 这类配置字段，它在本机 tailnet 里的
        // 地址是登录后由控制面分配的运行时状态。配置里取不到，只能读运行时。
        if (lower == "tailscale" || lower == "ts"), let ip = tailscaleIP {
            return ip
        }
        // WireGuard 卡片左下角优先展示本机虚拟 IP（与 Tailscale 保持一致），未填时退回 endpoint。
        if lower == "wireguard" || lower == "wg" {
            let rawAddress = p.fields["address"] ?? p.fields["ip"] ?? p.fields["ipv4"] ?? ""
            if let virtualIP = Self.extractPrimaryIP(from: rawAddress) {
                return virtualIP
            }
            if let endpoint = p.fields["endpoint"], !endpoint.isEmpty { return endpoint }
            return ""
        }
        // ZeroTier 卡片左下角优先展示控制器下发的本机地址（运行时 assigned），
        // 未拿到时退回配置里的网络 ID。
        if lower == "zerotier" || lower == "zt" {
            if let runtimeIP = zerotierIPs[p.name], !runtimeIP.isEmpty {
                return runtimeIP
            }
            if let net = p.fields["network"] ?? p.fields["network-id"], !net.isEmpty {
                return net
            }
            return ""
        }
        // EasyTier 卡片左下角优先展示运行时分配的组网虚拟 IP（含 DHCP），
        // 隧道未连或未拿到时退回配置的 virtual-ipv4 / 网络名 / 首个对等节点。
        if lower == "easytier" || lower == "et" {
            if let runtimeIP = easytierIPs[p.name], !runtimeIP.isEmpty {
                return runtimeIP
            }
            if let ipv4 = Self.extractPrimaryIP(from: p.fields["virtual-ipv4"] ?? "") {
                return ipv4
            }
            if let net = p.fields["network-name"], !net.isEmpty { return net }
            if let peers = p.fields["peers"] {
                let firstPeer = peers
                    .split(whereSeparator: { $0 == "," || $0 == "\n" || $0 == " " || $0 == "\t" })
                    .map { String($0).trimmingCharacters(in: .whitespacesAndNewlines) }
                    .first { !$0.isEmpty }
                if let firstPeer { return firstPeer }
            }
            return ""
        }
        if let server = p.fields["server"], let port = p.fields["port"] {
            return "\(server):\(port)"
        }
        if let endpoint = p.fields["endpoint"] { return endpoint }
        if let gateway = p.fields["gateway"] { return gateway }
        if let control = p.fields["controlURL"] { return control }
        return ""
    }

    /// 本机在 tailnet 里的 IPv4 地址。
    ///
    /// `TSManager.selfIPs` 里通常同时有 v4 与 v6（100.x / fd7a:…），卡片上
    /// 只显示 v4——v6 那一长串会把副标题撑爆。
    private static func extractTailscaleIP(_ ips: [String]) -> String? {
        ips.first { !$0.contains(":") } ?? ips.first
    }

    /// 从逗号/空白分隔的 IP/CIDR 列表里提取主虚拟 IP（优先 IPv4，去掉 `/掩码` 后缀）。
    private static func extractPrimaryIP(from raw: String) -> String? {
        let items = raw
            .split(whereSeparator: { $0 == "," || $0 == "\n" || $0 == " " || $0 == "\t" })
            .map { part -> String in
                let trimmed = String(part).trimmingCharacters(in: .whitespacesAndNewlines)
                if let slash = trimmed.firstIndex(of: "/") {
                    return String(trimmed[..<slash])
                }
                return trimmed
            }
            .filter { !$0.isEmpty }
        return items.first { !$0.contains(":") } ?? items.first
    }

    private func refreshEasyTierIPs() {
        let etNames = store.mergedProxies
            .filter {
                let t = $0.type.lowercased()
                return t == "easytier" || t == "et"
            }
            .map(\.name)
        guard !etNames.isEmpty else {
            if !easytierIPs.isEmpty { easytierIPs = [:] }
            return
        }
        for name in etNames {
            MergedTunnel.fetchEasyTierStatus(engineName: name) { data in
                guard let data,
                      let snap = EasyTierStatusSnapshot.parse(data),
                      let ip = Self.extractPrimaryIP(from: snap.localIPv4) else { return }
                DispatchQueue.main.async {
                    if easytierIPs[name] != ip {
                        easytierIPs[name] = ip
                    }
                }
            }
        }
    }

    private func refreshZeroTierIPs() {
        let ztNames = store.mergedProxies
            .filter {
                let t = $0.type.lowercased()
                return t == "zerotier" || t == "zt"
            }
            .map(\.name)
        guard !ztNames.isEmpty else {
            if !zerotierIPs.isEmpty { zerotierIPs = [:] }
            return
        }
        for name in ztNames {
            MergedTunnel.fetchZeroTierStatus(engineName: name) { data in
                guard let data,
                      let snap = ZeroTierStatusSnapshot.parse(data),
                      let ip = snap.primaryIPv4, !ip.isEmpty else { return }
                DispatchQueue.main.async {
                    if zerotierIPs[name] != ip {
                        zerotierIPs[name] = ip
                    }
                }
            }
        }
    }

    /// 只能查看、不能在这里改的节点。
    ///
    /// 两种都不可编辑，但原因不同：
    /// - 来自远端订阅：改了下次拉取就覆盖；
    /// - 来自扩展：它属于扩展那份文件，得去「扩展」页改，不能就地写进主配置
    ///   （写进去就会被订阅刷新冲掉，或者与扩展的副本打架）。
    ///
    /// 本地档案里用户自己写的节点才算可编辑。
    private func isSubscriptionNode(_ name: String) -> Bool {
        if store.addonProxyNames.contains(name) { return true }
        return store.isSubscriptionProxy(name)
    }

    /// 删除节点。还有规则或前置链按名引用时不删，弹窗列明引用位置；
    /// 仅代理组成员等列表引用时由 store 层在删除时一并摘除。
    private func deleteProxy(_ name: String) {
        let blocking = store.profile.references(to: name)
            .filter(\.blocksDeletion).map(\.location)
        guard blocking.isEmpty else {
            blockedDelete = BlockedDelete(name: name, references: blocking)
            return
        }
        store.removeProxy(name: name)
        MergedTunnel.shared.clearSelectionReferences(to: name)
        MergedVPN.shared.applyConfigLive()
    }
}

@MainActor
final class ProviderRefreshCoordinator: ObservableObject {
    static let shared = ProviderRefreshCoordinator()

    @Published private(set) var refreshing: Set<String> = []

    func refreshStaleProviders() {
        for name in ProfileStore.shared.profile.proxyProviders.keys.sorted() {
            refresh(name, force: false, showToast: false)
        }
    }

    func refresh(_ name: String, force: Bool = true, showToast: Bool = true) {
        guard !refreshing.contains(name),
              let p = ProfileStore.shared.profile.proxyProviders[name] else { return }
        if !force, !ProxyProviderLoader.isStale(url: p.url, interval: p.interval) {
            return
        }
        refreshing.insert(name)
        DispatchQueue.global(qos: .utility).async {
            let result = ProxyProviderLoader.refreshWithStatus(
                name: name, url: p.url,
                filter: p.filter
            )
            DispatchQueue.main.async {
                self.refreshing.remove(name)
                if result.succeeded {
                    ProfileStore.shared.rebuildEffectivePublic()
                    MergedVPN.shared.applyConfigLive()
                    if showToast {
                        ProviderRefreshToastModel.shared.show(
                            succeeded: true,
                            message: "\(name) 已更新（\(result.proxies.count) 个节点）"
                        )
                    }
                } else if showToast {
                    ProviderRefreshToastModel.shared.show(
                        succeeded: false,
                        message: "\(name) 更新失败：\(result.errorMessage ?? "请检查网络或订阅链接")"
                    )
                }
            }
        }
    }
}

private struct ProviderRefreshButton: View, Equatable {
    let name: String
    @ObservedObject private var coordinator = ProviderRefreshCoordinator.shared
    @State private var turns: Double = 0
    @State private var isSpinning = false

    nonisolated static func == (lhs: Self, rhs: Self) -> Bool {
        lhs.name == rhs.name
    }

    private var isRefreshing: Bool { coordinator.refreshing.contains(name) }

    var body: some View {
        Button {
            coordinator.refresh(name)
        } label: {
            Image(systemName: "arrow.trianglehead.2.clockwise.rotate.90")
                .font(.system(size: 13, weight: .medium))
                .foregroundStyle(.white.opacity(0.9))
                .frame(width: 16, height: 16)
                .rotationEffect(.degrees(turns * 360))
                .contentShape(Rectangle())
        }
        .buttonStyle(.borderless)
        .allowsHitTesting(!(isRefreshing || isSpinning))
        .help(isRefreshing || isSpinning ? "正在更新订阅…" : "立即更新该订阅")
        .onAppear {
            if isRefreshing && !isSpinning {
                startSpin()
            }
        }
        .onChange(of: isRefreshing) { _, active in
            if active && !isSpinning {
                startSpin()
            }
        }
    }

    private func startSpin() {
        isSpinning = true
        withAnimation(.timingCurve(0.4, 0, 1, 1, duration: 0.80)) {
            turns += 0.5
        } completion: {
            if ProviderRefreshCoordinator.shared.refreshing.contains(name) {
                cruiseSpin()
            } else {
                finishSpin()
            }
        }
    }

    private func cruiseSpin() {
        withAnimation(.linear(duration: 1.15)) {
            turns += 1.0
        } completion: {
            if ProviderRefreshCoordinator.shared.refreshing.contains(name) {
                cruiseSpin()
            } else {
                finishSpin()
            }
        }
    }

    private func finishSpin() {
        withAnimation(.timingCurve(0, 0, 0.6, 1, duration: 0.80)) {
            turns += 0.5
        } completion: {
            if ProviderRefreshCoordinator.shared.refreshing.contains(name) {
                startSpin()
            } else {
                isSpinning = false
            }
        }
    }
}

@MainActor
private final class ProviderRefreshToastModel: ObservableObject {
    static let shared = ProviderRefreshToastModel()

    struct Toast: Equatable {
        let id = UUID()
        let succeeded: Bool
        let message: String
    }

    @Published var toast: Toast?
    private var dismissWork: DispatchWorkItem?

    func show(succeeded: Bool, message: String) {
        dismissWork?.cancel()
        let next = Toast(succeeded: succeeded, message: message)
        toast = next
        let work = DispatchWorkItem { [weak self] in
            guard let self, self.toast?.id == next.id else { return }
            self.toast = nil
        }
        dismissWork = work
        DispatchQueue.main.asyncAfter(deadline: .now() + (succeeded ? 2.6 : 4.0), execute: work)
    }

    func cancel() {
        dismissWork?.cancel()
        dismissWork = nil
    }
}

private struct ProviderRefreshToastOverlay: View {
    @ObservedObject private var model = ProviderRefreshToastModel.shared

    var body: some View {
        Group {
            if let toast = model.toast {
                HStack(spacing: 8) {
                    Image(systemName: toast.succeeded ? "checkmark.circle.fill" : "xmark.circle.fill")
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundStyle(toast.succeeded ? .green : .red)
                    Text(toast.message)
                        .font(.system(size: 12, weight: .medium))
                        .foregroundStyle(.primary)
                        .lineLimit(1)
                        .truncationMode(.tail)
                }
                .padding(.horizontal, 14)
                .padding(.vertical, 8)
                .glassEffect(.regular, in: Capsule())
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

// MARK: - 订阅里的节点

/// 一个订阅源的最终节点列表。
///
/// 列表 = 订阅远端节点 + 本机追加节点。追加是「取用这份订阅，再叠上
/// 自己的节点」，最终生效的就是合并后的这一份。
struct ProviderNodesSheet: View {
    let name: String
    @Environment(\.dismiss) private var dismiss

    private let nodes: [Profile.Proxy]
    private let localProxies: [Profile.Proxy]
    @State private var appended: Set<String>

    init(name: String) {
        self.name = name
        let store = ProfileStore.shared
        self.localProxies = store.profile.proxies
        if let p = store.profile.proxyProviders[name] {
            self.nodes = Profile.applyFilter(ProxyProviderLoader.cached(url: p.url), filter: p.filter)
            _appended = State(initialValue: Set(p.append))
        } else {
            self.nodes = []
            _appended = State(initialValue: [])
        }
    }

    var body: some View {
        VStack(spacing: 0) {
            Form {
                Section {
                    if nodes.isEmpty {
                        Text("缓存里没有节点，右键订阅「立即更新」重新拉取。")
                            .font(.system(size: 11)).foregroundStyle(.secondary)
                    }
                    ForEach(nodes) { n in
                        HStack(spacing: 8) {
                            Text(n.name).font(.system(size: 11))
                            Spacer()
                            Text(n.type).font(.system(size: 9)).foregroundStyle(.secondary)
                        }
                    }
                } header: {
                    Text("订阅节点（\(nodes.count)）")
                }

                Section {
                    if localProxies.isEmpty {
                        Text("还没有本机节点。先在配置里添加节点，再来这里追加。")
                            .font(.system(size: 11)).foregroundStyle(.secondary)
                    }
                    ForEach(localProxies) { p in
                        Toggle(isOn: Binding(
                            get: { appended.contains(p.name) },
                            set: { on in
                                if on { appended.insert(p.name) }
                                else { appended.remove(p.name) }
                                save()
                            }
                        )) {
                            HStack(spacing: 6) {
                                Text(p.name).font(.system(size: 11))
                                Text(p.type)
                                    .font(.system(size: 9)).foregroundStyle(.secondary)
                            }
                        }
                    }
                } header: {
                    Text("本机节点（追加到列表末尾）")
                } footer: {
                    Text("勾选的节点会成为这个订阅的成员，与远端节点一起参与策略组选择。")
                }
            }
            .formStyle(.grouped)
        }
        .sheetChrome(onCancel: { dismiss() }, onConfirm: { dismiss() })
        .frame(width: 560, height: 620)
    }

    private func save() {
        var profile = ProfileStore.shared.profile
        guard var p = profile.proxyProviders[name] else { return }
        // 保持显式顺序：按本机节点在配置里的先后，而不是 Set 的随机序
        p.append = localProxies.map(\.name).filter { appended.contains($0) }
        profile.proxyProviders[name] = p
        _ = ProfileStore.shared.replace(text: ProfileCodec.serialize(profile, matching: ProfileStore.shared.text))
    }
}

/// 策略组编辑弹窗：对标 Surge 策略组编辑页（名称 / 类型 / 策略成员 / 同时包含 / 选项）。
struct ProxyGroupEditSheet: View {
    var existingName: String? = nil
    @ObservedObject private var store = ProfileStore.shared
    @Environment(\.dismiss) private var dismiss

    @State private var groupName: String
    @State private var groupType: String
    @State private var members: [String]
    @State private var includeAllProxies: Bool
    @State private var includeOtherGroups: [String]
    @State private var useExternalList: Bool
    @State private var externalURL: String
    @State private var filter: String
    @State private var intervalMinutes: Int
    @State private var underlyingProxy: String
    @State private var hidden: Bool
    @State private var noAlert: Bool
    @State private var category: String
    @State private var showNewCategoryAlert = false
    @State private var newCategoryDraft = ""
    @State private var policyPriority: String
    @State private var showPolicyPriority = false
    @State private var testURL: String
    @State private var intervalSeconds: Int
    @State private var timeoutSeconds: Int
    @State private var hasExplicitTimeout: Bool
    @State private var tolerance: Int
    @State private var lazy: Bool
    @State private var preferASN: Bool
    @State private var smartRoundRobin: Bool
    @State private var strategy: String
    @State private var expectedStatus: String
    @State private var maxFailedTimes: Int
    @State private var icon: String
    @State private var overridePrefix: String
    @State private var overrideSuffix: String
    @State private var overrideUDPMode: String
    @State private var overrideBlockQUICMode: String
    @State private var overrideDialerProxy: String
    @State private var showProviderOverride = false
    @State private var error = ""
    @State private var showIncludeGroups = false

    init(existingName: String? = nil) {
        self.existingName = existingName
        let profile = ProfileStore.shared.profile
        var initGroupName = ""
        var initGroupType = "select"
        var initMembers: [String] = []
        var initIncludeAllProxies = false
        var initIncludeOtherGroups: [String] = []
        var initUseExternalList = false
        var initExternalURL = ""
        var initFilter = ""
        var initIntervalMinutes = 60
        var initUnderlyingProxy = ""
        var initHidden = false
        var initNoAlert = false
        var initCategory = ""
        var initPolicyPriority = ""
        var initTestURL = ""
        var initIntervalSeconds = 300
        var initTimeoutSeconds = 5
        var initHasExplicitTimeout = false
        var initTolerance = 0
        var initLazy = true
        var initPreferASN = false
        var initSmartRoundRobin = false
        var initStrategy = "round-robin"
        var initExpectedStatus = ""
        var initMaxFailedTimes = 0
        var initIcon = ""
        var initOverridePrefix = ""
        var initOverrideSuffix = ""
        var initOverrideUDPMode = "default"
        var initOverrideBlockQUICMode = "default"
        var initOverrideDialerProxy = ""

        if let existingName {
            if let g = profile.proxyGroups.first(where: { $0.name == existingName }) {
                initGroupName = g.name
                initGroupType = ["select", "url-test", "fallback", "smart", "load-balance"].contains(g.type.lowercased())
                    ? g.type.lowercased() : "select"
                initIncludeAllProxies = g.includeAllProxies
                if g.includeAllProxies {
                    let proxyNames = Set(profile.proxies.map(\.name))
                    initMembers = g.proxies.filter { !proxyNames.contains($0) }
                } else {
                    initMembers = g.proxies
                }
                initIncludeOtherGroups = g.includeOtherGroups
                initUnderlyingProxy = g.underlyingProxy
                initHidden = g.hidden
                initNoAlert = g.noAlert
                initCategory = g.category
                initPolicyPriority = g.policyPriority
                initTestURL = g.testURL
                initIntervalSeconds = max(10, g.interval)
                initTimeoutSeconds = max(1, g.timeout)
                initHasExplicitTimeout = g.hasExplicitTimeout
                initTolerance = max(0, g.tolerance)
                initLazy = g.lazy
                initPreferASN = g.preferASN
                initSmartRoundRobin = (g.type.lowercased() == "smart" && g.strategy.lowercased() == "round-robin")
                initStrategy = g.strategy.isEmpty ? "round-robin" : g.strategy.lowercased()
                initExpectedStatus = g.expectedStatus
                initMaxFailedTimes = max(0, g.maxFailedTimes)
                initIcon = g.icon
                initFilter = g.filter

                let providerKey = g.use.first ?? (profile.proxyProviders[g.name] != nil ? g.name : nil)
                if let providerKey, let p = profile.proxyProviders[providerKey] {
                    initUseExternalList = true
                    initExternalURL = p.url
                    if initFilter.isEmpty { initFilter = p.filter }
                    initIntervalMinutes = max(1, p.interval / 60)
                    initOverridePrefix = p.overridePrefix
                    initOverrideSuffix = p.overrideSuffix
                    initOverrideUDPMode = p.overrideUDP.map { $0 ? "true" : "false" } ?? "default"
                    initOverrideBlockQUICMode = p.overrideBlockQUIC.map { $0 ? "true" : "false" } ?? "default"
                    initOverrideDialerProxy = p.overrideDialerProxy
                }
            } else if let p = profile.proxyProviders[existingName] {
                initGroupName = p.name
                initGroupType = "select"
                initUseExternalList = true
                initExternalURL = p.url
                initFilter = p.filter
                initIntervalMinutes = max(1, p.interval / 60)
                initOverridePrefix = p.overridePrefix
                initOverrideSuffix = p.overrideSuffix
                initOverrideUDPMode = p.overrideUDP.map { $0 ? "true" : "false" } ?? "default"
                initOverrideBlockQUICMode = p.overrideBlockQUIC.map { $0 ? "true" : "false" } ?? "default"
                initOverrideDialerProxy = p.overrideDialerProxy
            }
        }

        _groupName = State(initialValue: initGroupName)
        _groupType = State(initialValue: initGroupType)
        _members = State(initialValue: initMembers)
        _includeAllProxies = State(initialValue: initIncludeAllProxies)
        _includeOtherGroups = State(initialValue: initIncludeOtherGroups)
        _useExternalList = State(initialValue: initUseExternalList)
        _externalURL = State(initialValue: initExternalURL)
        _filter = State(initialValue: initFilter)
        _intervalMinutes = State(initialValue: initIntervalMinutes)
        _underlyingProxy = State(initialValue: initUnderlyingProxy)
        _hidden = State(initialValue: initHidden)
        _noAlert = State(initialValue: initNoAlert)
        _category = State(initialValue: initCategory)
        _policyPriority = State(initialValue: initPolicyPriority)
        _testURL = State(initialValue: initTestURL)
        _intervalSeconds = State(initialValue: initIntervalSeconds)
        _timeoutSeconds = State(initialValue: initTimeoutSeconds)
        _hasExplicitTimeout = State(initialValue: initHasExplicitTimeout)
        _tolerance = State(initialValue: initTolerance)
        _lazy = State(initialValue: initLazy)
        _preferASN = State(initialValue: initPreferASN)
        _smartRoundRobin = State(initialValue: initSmartRoundRobin)
        _strategy = State(initialValue: initStrategy)
        _expectedStatus = State(initialValue: initExpectedStatus)
        _maxFailedTimes = State(initialValue: initMaxFailedTimes)
        _icon = State(initialValue: initIcon)
        _overridePrefix = State(initialValue: initOverridePrefix)
        _overrideSuffix = State(initialValue: initOverrideSuffix)
        _overrideUDPMode = State(initialValue: initOverrideUDPMode)
        _overrideBlockQUICMode = State(initialValue: initOverrideBlockQUICMode)
        _overrideDialerProxy = State(initialValue: initOverrideDialerProxy)
    }

    private var readOnly: Bool { store.activeIsSubscription }

    private var allGroupNames: Set<String> {
        Set(store.effective.proxyGroups.map(\.name)).union(store.profile.proxyProviders.keys)
    }

    private var groupTypeDescription: String {
        switch groupType.lowercased() {
        case "select": return "可在界面上方便地切换使用代理。"
        case "url-test": return "定期测速并自动选择延迟最低的可用代理。"
        case "fallback": return "按顺序探测并自动选用第一个健康的代理。"
        case "smart": return "结合延迟与实际流量表现智能选择最优代理。"
        case "load-balance": return "按均衡策略分发连接请求到多个成员。"
        default: return "配置代理组的成员选择方式。"
        }
    }

    private var candidatePolicies: [(value: String, label: String)] {
        let currentSet = Set(members)
        let selfName = groupName.trimmingCharacters(in: .whitespaces)
        var items: [(String, String)] = []
        for builtin in (["DIRECT"] + RejectPolicy.allNames) where !currentSet.contains(builtin) {
            items.append((builtin, builtin))
        }
        for p in store.mergedProxies where !currentSet.contains(p.name) {
            items.append((p.name, p.name))
        }
        for g in store.profile.proxyGroups where g.name != selfName && g.name != existingName && !currentSet.contains(g.name) {
            items.append((g.name, "\(g.name)（代理组）"))
        }
        return items
    }

    private var otherGroupNames: [String] {
        let selfName = groupName.trimmingCharacters(in: .whitespaces)
        return store.profile.proxyGroups
            .map(\.name)
            .filter { $0 != selfName && $0 != existingName }
    }

    private var policyPriorityRuleCount: Int {
        policyPriority
            .split(separator: ";")
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty && $0.contains(":") }
            .count
    }

    private var providerOverrideConfiguredCount: Int {
        var count = 0
        if !overridePrefix.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty { count += 1 }
        if !overrideSuffix.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty { count += 1 }
        if overrideUDPMode != "default" { count += 1 }
        if overrideBlockQUICMode != "default" { count += 1 }
        if !overrideDialerProxy.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty { count += 1 }
        return count
    }

    private var previewCandidateNodes: [String] {
        var result: [String] = []
        var seen = Set<String>()

        func append(_ name: String) {
            guard !RejectPolicy.isBuiltinPolicy(name), !Profile.isInfoNode(name) else { return }
            if seen.insert(name).inserted {
                result.append(name)
            }
        }

        for m in members {
            append(m)
        }
        if includeAllProxies {
            for p in store.profile.proxies {
                append(p.name)
            }
        }
        for refName in includeOtherGroups {
            if let target = store.effective.proxyGroups.first(where: {
                $0.name.caseInsensitiveCompare(refName) == .orderedSame
            }) {
                for m in target.proxies {
                    append(m)
                }
            }
        }
        let trimmedURL = externalURL.trimmingCharacters(in: .whitespacesAndNewlines)
        if useExternalList, !trimmedURL.isEmpty {
            for p in ProxyProviderLoader.cached(url: trimmedURL) {
                append(p.name)
            }
        }
        let trimmedFilter = filter.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmedFilter.isEmpty,
           let re = try? NSRegularExpression(pattern: trimmedFilter) {
            result = result.filter { name in
                re.firstMatch(in: name, range: NSRange(name.startIndex..., in: name)) != nil
            }
        }
        return result
    }

    private var existingCategories: [String] {
        var result: [String] = []
        var seen = Set<String>()
        for g in store.profile.proxyGroups {
            let trimmed = g.category.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmed.isEmpty, seen.insert(trimmed).inserted {
                result.append(trimmed)
            }
        }
        let current = category.trimmingCharacters(in: .whitespacesAndNewlines)
        if !current.isEmpty, seen.insert(current).inserted {
            result.append(current)
        }
        return result
    }

    private var underlyingChoices: [(value: String, label: String)] {
        let selfName = groupName.trimmingCharacters(in: .whitespaces)
        var items: [(String, String)] = [("", "不使用")]
        for p in store.mergedProxies {
            items.append((p.name, p.name))
        }
        for g in store.profile.proxyGroups where g.name != selfName && g.name != existingName {
            items.append((g.name, "\(g.name)（代理组）"))
        }
        if !underlyingProxy.isEmpty, !items.contains(where: { $0.0 == underlyingProxy }) {
            items.append((underlyingProxy, "\(underlyingProxy)（当前）"))
        }
        return items
    }

    var body: some View {
        Form {
            Section {
                TextField("组名称", text: $groupName, prompt: Text("必填"))
                    .font(.system(size: 12))
                    .disabled(readOnly)

                VStack(alignment: .leading, spacing: 2) {
                    Picker("组类型", selection: $groupType) {
                        Text("手动选择").tag("select")
                        Text("自动测速").tag("url-test")
                        Text("故障转移").tag("fallback")
                        Text("智能选优").tag("smart")
                        Text("负载均衡").tag("load-balance")
                    }
                    .pickerStyle(.menu)
                    .font(.system(size: 12))
                    .disabled(readOnly)
                    Text(groupTypeDescription)
                        .font(.system(size: 10))
                        .foregroundStyle(.secondary)
                }

                if groupType == "load-balance" {
                    Picker("均衡策略", selection: $strategy) {
                        Text("轮询 (round-robin)").tag("round-robin")
                        Text("一致性哈希 (consistent-hashing)").tag("consistent-hashing")
                        Text("粘性会话 (sticky-sessions)").tag("sticky-sessions")
                    }
                    .pickerStyle(.menu)
                    .font(.system(size: 12))
                    .disabled(readOnly)
                }

                Picker("图标", selection: $icon) {
                    Text("默认").tag("")
                    Divider()
                    Label("AI / 星火", systemImage: "sparkles").tag("sparkles")
                    Label("流媒体", systemImage: "play.tv").tag("play.tv")
                    Label("全球 / 节点", systemImage: "globe").tag("globe")
                    Label("工作 / 办公", systemImage: "briefcase").tag("briefcase")
                    Label("极速", systemImage: "bolt.fill").tag("bolt.fill")
                    Label("游戏", systemImage: "gamecontroller").tag("gamecontroller")
                    Label("社交 / 消息", systemImage: "message").tag("message")
                    Label("安全 / 盾牌", systemImage: "shield").tag("shield")
                    Label("云服务", systemImage: "cloud").tag("cloud")
                    Label("音乐", systemImage: "music.note").tag("music.note")
                    Label("Telegram", systemImage: "paperplane").tag("paperplane")
                    Label("开发 / 技术", systemImage: "cpu").tag("cpu")
                }
                .pickerStyle(.menu)
                .font(.system(size: 12))
                .disabled(readOnly)
            }

            Section {
                if members.isEmpty {
                    Text("暂无策略成员")
                        .font(.system(size: 12))
                        .foregroundStyle(.secondary)
                } else {
                    let groupNames = allGroupNames
                    ForEach(members, id: \.self) { member in
                        HStack(spacing: 6) {
                            Text(member)
                                .font(.system(size: 12))
                            if groupNames.contains(member) {
                                Text("代理组")
                                    .font(.system(size: 9, weight: .medium))
                                    .foregroundStyle(.white)
                                    .padding(.horizontal, 4)
                                    .padding(.vertical, 1)
                                    .background(Color.orange, in: RoundedRectangle(cornerRadius: 3, style: .continuous))
                            }
                            Spacer()
                            if !readOnly {
                                Button {
                                    members.removeAll { $0 == member }
                                } label: {
                                    Image(systemName: "minus.circle.fill")
                                        .foregroundStyle(.red)
                                        .font(.system(size: 13))
                                }
                                .buttonStyle(.borderless)
                            }
                        }
                    }
                }
            } header: {
                Text("策略")
            } footer: {
                if !readOnly {
                    HStack {
                        Spacer()
                        Menu {
                            let items = candidatePolicies
                            if items.isEmpty {
                                Text("没有可添加的策略")
                            } else {
                                ForEach(items, id: \.value) { item in
                                    Button(item.label) {
                                        if !members.contains(item.value) {
                                            members.append(item.value)
                                        }
                                    }
                                }
                            }
                        } label: {
                            Image(systemName: "plus")
                        }
                        .fixedSize()
                        .help("添加策略")
                    }
                }
            }

            Section("同时包含") {
                VStack(alignment: .leading, spacing: 2) {
                    Toggle("包含所有代理", isOn: $includeAllProxies)
                        .font(.system(size: 12))
                        .toggleStyle(.switch)
                        .disabled(readOnly)
                    Text("配置中定义的所有代理都加入此代理组。")
                        .font(.system(size: 10))
                        .foregroundStyle(.secondary)
                }

                Button {
                    showIncludeGroups = true
                } label: {
                    VStack(alignment: .leading, spacing: 2) {
                        HStack {
                            Text("包含其他代理组")
                                .font(.system(size: 12))
                                .foregroundStyle(.primary)
                            Spacer()
                            if !includeOtherGroups.isEmpty {
                                Text("已选 \(includeOtherGroups.count) 个")
                                    .font(.system(size: 11))
                                    .foregroundStyle(.secondary)
                            }
                            Image(systemName: "chevron.right")
                                .font(.system(size: 11, weight: .semibold))
                                .foregroundStyle(.tertiary)
                        }
                        Text("所选代理组的成员也会加入此代理组。")
                            .font(.system(size: 10))
                            .foregroundStyle(.secondary)
                    }
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .disabled(readOnly && includeOtherGroups.isEmpty)

                VStack(alignment: .leading, spacing: 2) {
                    Toggle("使用外部代理列表", isOn: $useExternalList)
                        .font(.system(size: 12))
                        .toggleStyle(.switch)
                        .disabled(readOnly)
                    Text("使用由代理服务商提供的代理列表，列表文件为一个纯文本，每一行包含一个代理声明。")
                        .font(.system(size: 10))
                        .foregroundStyle(.secondary)
                }

                if useExternalList {
                    TextField("订阅链接", text: $externalURL, prompt: Text("https://"))
                        .font(.system(size: 11, design: .monospaced))
                        .disabled(readOnly)
                    TextField("节点过滤（正则）", text: $filter, prompt: Text("可选"))
                        .font(.system(size: 11, design: .monospaced))
                        .disabled(readOnly)
                    HStack {
                        Text("更新周期")
                            .font(.system(size: 12))
                        Spacer()
                        TextField("", value: $intervalMinutes, format: .number)
                            .frame(width: 60)
                            .multilineTextAlignment(.trailing)
                            .disabled(readOnly)
                        Text("分钟")
                            .font(.system(size: 12))
                            .foregroundStyle(.secondary)
                    }

                    Button {
                        showProviderOverride = true
                    } label: {
                        HStack(spacing: 8) {
                            VStack(alignment: .leading, spacing: 2) {
                                Text("节点批量覆写")
                                    .font(.system(size: 12))
                                    .foregroundStyle(.primary)
                                Text("统一为订阅节点加前缀/后缀、覆写 UDP/QUIC 或前置代理。")
                                    .font(.system(size: 10))
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            if providerOverrideConfiguredCount > 0 {
                                Text("\(providerOverrideConfiguredCount) 项")
                                    .font(.system(size: 11))
                                    .foregroundStyle(.secondary)
                            }
                            Image(systemName: "chevron.right")
                                .font(.system(size: 10, weight: .semibold))
                                .foregroundStyle(.tertiary)
                        }
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                }
            }

            if ["url-test", "fallback", "smart", "load-balance"].contains(groupType) {
                Section("测速与健康检查") {
                    TextField("测速 URL", text: $testURL, prompt: Text("默认"))
                        .font(.system(size: 11, design: .monospaced))
                        .disabled(readOnly)

                    HStack {
                        Text("测速间隔")
                            .font(.system(size: 12))
                        Spacer()
                        TextField("", value: $intervalSeconds, format: .number)
                            .frame(width: 60)
                            .multilineTextAlignment(.trailing)
                            .disabled(readOnly)
                        Text("秒")
                            .font(.system(size: 12))
                            .foregroundStyle(.secondary)
                    }

                    HStack {
                        Text("测速超时")
                            .font(.system(size: 12))
                        Spacer()
                        TextField("", value: $timeoutSeconds, format: .number)
                            .frame(width: 60)
                            .multilineTextAlignment(.trailing)
                            .disabled(readOnly)
                        Text("秒")
                            .font(.system(size: 12))
                            .foregroundStyle(.secondary)
                    }

                    TextField("期望状态码", text: $expectedStatus, prompt: Text("如 204 或 200/302"))
                        .font(.system(size: 11, design: .monospaced))
                        .disabled(readOnly)

                    HStack {
                        Text("失败次数阈值")
                            .font(.system(size: 12))
                        Spacer()
                        TextField("", value: $maxFailedTimes, format: .number)
                            .frame(width: 60)
                            .multilineTextAlignment(.trailing)
                            .disabled(readOnly)
                        Text("次（0=默认 2）")
                            .font(.system(size: 11))
                            .foregroundStyle(.secondary)
                    }

                    if groupType == "url-test" || groupType == "smart" {
                        HStack {
                            Text("切换容差")
                                .font(.system(size: 12))
                            Spacer()
                            TextField("", value: $tolerance, format: .number)
                                .frame(width: 60)
                                .multilineTextAlignment(.trailing)
                                .disabled(readOnly)
                            Text("ms（0 表示默认）")
                                .font(.system(size: 11))
                                .foregroundStyle(.secondary)
                        }
                    }

                    VStack(alignment: .leading, spacing: 2) {
                        Toggle("按需测速", isOn: $lazy)
                            .font(.system(size: 12))
                            .toggleStyle(.switch)
                            .disabled(readOnly)
                        Text("组内无流量命中时跳过后台定时测速。")
                            .font(.system(size: 10))
                            .foregroundStyle(.secondary)
                    }

                    if groupType == "smart" {
                        VStack(alignment: .leading, spacing: 2) {
                            Toggle("按目标运营商（ASN）优先选优", isOn: $preferASN)
                                .font(.system(size: 12))
                                .toggleStyle(.switch)
                                .disabled(readOnly)
                            Text("优先参考节点访问同一运营商/机房（ASN）的历史表现。")
                                .font(.system(size: 10))
                                .foregroundStyle(.secondary)
                        }

                        VStack(alignment: .leading, spacing: 2) {
                            Toggle("启用轮询模式（Round-Robin）", isOn: $smartRoundRobin)
                                .font(.system(size: 12))
                                .toggleStyle(.switch)
                                .disabled(readOnly)
                            Text("关闭时默认粘性会话（同站点固定最优节点）；开启后在高分健康节点间按连接轮询分发，适合多线程下载、批量请求等场景。注意：银行/支付、AI 服务、流媒体、游戏等对出口 IP 变化敏感的场景不建议开启，容易触发风控验证或掉登录态。")
                                .font(.system(size: 10))
                                .foregroundStyle(.secondary)
                        }
                    }
                }
            }

            Section("选项") {
                VStack(alignment: .leading, spacing: 2) {
                    Picker("前置代理（代理链）", selection: $underlyingProxy) {
                        ForEach(underlyingChoices, id: \.value) { item in
                            Text(item.label).tag(item.value)
                        }
                    }
                    .pickerStyle(.menu)
                    .font(.system(size: 12))
                    .disabled(readOnly)
                    Text("该代理组中的所有代理将通过所选的代理建立连接，即代理链。")
                        .font(.system(size: 10))
                        .foregroundStyle(.secondary)
                }

                VStack(alignment: .leading, spacing: 2) {
                    Toggle("在策略选择列表中隐藏", isOn: $hidden)
                        .font(.system(size: 12))
                        .toggleStyle(.switch)
                        .disabled(readOnly)
                    Text("代理组仍然生效，但不在策略选择列表中显示。")
                        .font(.system(size: 10))
                        .foregroundStyle(.secondary)
                }

                HStack(alignment: .center, spacing: 12) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("分组")
                            .font(.system(size: 12))
                        Text("相同分组的代理组将在策略页面中归为一组显示。")
                            .font(.system(size: 10))
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    Menu {
                        Button {
                            category = ""
                        } label: {
                            if category.isEmpty {
                                Label("无", systemImage: "checkmark")
                            } else {
                                Text("无")
                            }
                        }

                        if !existingCategories.isEmpty {
                            Divider()
                            ForEach(existingCategories, id: \.self) { cat in
                                Button {
                                    category = cat
                                } label: {
                                    if category == cat {
                                        Label(cat, systemImage: "checkmark")
                                    } else {
                                        Text(cat)
                                    }
                                }
                            }
                        }

                        Divider()
                        Button {
                            newCategoryDraft = ""
                            showNewCategoryAlert = true
                        } label: {
                            Label("新建分组…", systemImage: "plus")
                        }
                    } label: {
                        HStack(spacing: 4) {
                            Text(category.isEmpty ? "无" : category)
                                .font(.system(size: 12))
                                .foregroundStyle(category.isEmpty ? .secondary : .primary)
                            Image(systemName: "chevron.up.chevron.down")
                                .font(.system(size: 9, weight: .medium))
                                .foregroundStyle(.secondary)
                        }
                    }
                    .menuStyle(.borderlessButton)
                    .fixedSize()
                    .disabled(readOnly)
                }

                if groupType == "smart" {
                    Button {
                        showPolicyPriority = true
                    } label: {
                        HStack(spacing: 8) {
                            VStack(alignment: .leading, spacing: 2) {
                                Text("策略优先级")
                                    .font(.system(size: 12))
                                    .foregroundStyle(.primary)
                                Text("按顺序用正则匹配节点名并乘以延迟系数（< 1 提高优先级，> 1 降低优先级）。")
                                    .font(.system(size: 10))
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            if policyPriorityRuleCount > 0 {
                                Text("\(policyPriorityRuleCount) 条")
                                    .font(.system(size: 11))
                                    .foregroundStyle(.secondary)
                            }
                            Image(systemName: "chevron.right")
                                .font(.system(size: 10, weight: .semibold))
                                .foregroundStyle(.tertiary)
                        }
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                }

                if ["url-test", "fallback", "smart"].contains(groupType) {
                    VStack(alignment: .leading, spacing: 2) {
                        Toggle("不提示切换通知", isOn: $noAlert)
                            .font(.system(size: 12))
                            .toggleStyle(.switch)
                            .disabled(readOnly)
                        Text("自动切换节点时不发送系统通知。")
                            .font(.system(size: 10))
                            .foregroundStyle(.secondary)
                    }
                }
            }

            if !error.isEmpty {
                Section {
                    Text(error).foregroundStyle(.red).font(.system(size: 11))
                }
            }
        }
        .formStyle(.grouped)
        .sheetChrome(confirmTitle: readOnly ? "完成" : "保存",
                     onCancel: { dismiss() },
                     onConfirm: {
                         if readOnly { dismiss() } else { save() }
                     })
        .frame(width: 480, height: 460)
        .sheet(isPresented: $showIncludeGroups) {
            IncludeOtherGroupsSheet(
                availableGroups: otherGroupNames,
                selected: $includeOtherGroups,
                readOnly: readOnly
            )
        }
        .sheet(isPresented: $showPolicyPriority) {
            PolicyPrioritySheet(
                rawPriority: $policyPriority,
                candidateNodes: previewCandidateNodes,
                readOnly: readOnly
            )
        }
        .sheet(isPresented: $showProviderOverride) {
            ProviderOverrideSheet(
                prefix: $overridePrefix,
                suffix: $overrideSuffix,
                udpMode: $overrideUDPMode,
                blockQUICMode: $overrideBlockQUICMode,
                dialerProxy: $overrideDialerProxy,
                dialerChoices: underlyingChoices,
                readOnly: readOnly
            )
        }
        .alert("新建分组", isPresented: $showNewCategoryAlert) {
            TextField("分组名称", text: $newCategoryDraft)
            Button("取消", role: .cancel) {}
            Button("确定") {
                let trimmed = newCategoryDraft.trimmingCharacters(in: .whitespacesAndNewlines)
                if !trimmed.isEmpty {
                    category = trimmed
                }
            }
        } message: {
            Text("输入用于策略页面归类的分组名称。")
        }
    }

    private func load() {
        let profile = store.profile
        guard let existingName else { return }
        if let g = profile.proxyGroups.first(where: { $0.name == existingName }) {
            groupName = g.name
            groupType = ["select", "url-test", "fallback", "smart", "load-balance"].contains(g.type.lowercased())
                ? g.type.lowercased() : "select"
            includeAllProxies = g.includeAllProxies
            if g.includeAllProxies {
                let proxyNames = Set(profile.proxies.map(\.name))
                members = g.proxies.filter { !proxyNames.contains($0) }
            } else {
                members = g.proxies
            }
            includeOtherGroups = g.includeOtherGroups
            underlyingProxy = g.underlyingProxy
            hidden = g.hidden
            noAlert = g.noAlert
            category = g.category
            policyPriority = g.policyPriority
            testURL = g.testURL
            intervalSeconds = max(10, g.interval)
            timeoutSeconds = max(1, g.timeout)
            hasExplicitTimeout = g.hasExplicitTimeout
            tolerance = max(0, g.tolerance)
            lazy = g.lazy
            preferASN = g.preferASN
            smartRoundRobin = (g.type.lowercased() == "smart" && g.strategy.lowercased() == "round-robin")
            strategy = g.strategy.isEmpty ? "round-robin" : g.strategy.lowercased()
            expectedStatus = g.expectedStatus
            maxFailedTimes = max(0, g.maxFailedTimes)
            icon = g.icon
            filter = g.filter

            let providerKey = g.use.first ?? (profile.proxyProviders[g.name] != nil ? g.name : nil)
            if let providerKey, let p = profile.proxyProviders[providerKey] {
                useExternalList = true
                externalURL = p.url
                if filter.isEmpty { filter = p.filter }
                intervalMinutes = max(1, p.interval / 60)
                overridePrefix = p.overridePrefix
                overrideSuffix = p.overrideSuffix
                overrideUDPMode = p.overrideUDP.map { $0 ? "true" : "false" } ?? "default"
                overrideBlockQUICMode = p.overrideBlockQUIC.map { $0 ? "true" : "false" } ?? "default"
                overrideDialerProxy = p.overrideDialerProxy
            }
        } else if let p = profile.proxyProviders[existingName] {
            groupName = p.name
            groupType = "select"
            useExternalList = true
            externalURL = p.url
            filter = p.filter
            intervalMinutes = max(1, p.interval / 60)
            overridePrefix = p.overridePrefix
            overrideSuffix = p.overrideSuffix
            overrideUDPMode = p.overrideUDP.map { $0 ? "true" : "false" } ?? "default"
            overrideBlockQUICMode = p.overrideBlockQUIC.map { $0 ? "true" : "false" } ?? "default"
            overrideDialerProxy = p.overrideDialerProxy
        }
    }

    private func save() {
        let targetName = groupName.trimmingCharacters(in: .whitespaces)
        guard !targetName.isEmpty else {
            error = "组名称不能为空"
            return
        }
        guard !store.activeIsSubscription else {
            error = "这是订阅配置，不能直接修改。"
            return
        }

        let trimmedURL = externalURL.trimmingCharacters(in: .whitespaces)
        if useExternalList {
            guard let parsed = URL(string: trimmedURL),
                  let scheme = parsed.scheme?.lowercased(),
                  scheme == "http" || scheme == "https",
                  let host = parsed.host, !host.isEmpty else {
                error = "外部代理列表链接必须以 http:// 或 https:// 开头"
                return
            }
        }

        var profile = store.profile
        let isRenaming = existingName != nil && existingName != targetName
        if (existingName == nil || isRenaming),
           profile.proxyGroups.contains(where: { $0.name == targetName }) {
            error = "已存在同名代理组"
            return
        }

        let existingGroup = existingName.flatMap { old in
            profile.proxyGroups.first { $0.name == old }
        }
        var updated = existingGroup ?? Profile.ProxyGroup(name: targetName, type: groupType)
        updated.name = targetName
        updated.type = groupType
        updated.proxies = members
        updated.includeAllProxies = includeAllProxies
        updated.includeOtherGroups = includeOtherGroups
        updated.underlyingProxy = underlyingProxy.trimmingCharacters(in: .whitespaces)
        updated.hidden = hidden
        updated.noAlert = noAlert
        updated.category = category.trimmingCharacters(in: .whitespacesAndNewlines)
        updated.policyPriority = policyPriority.trimmingCharacters(in: .whitespacesAndNewlines)
        updated.testURL = testURL.trimmingCharacters(in: .whitespacesAndNewlines)
        updated.interval = max(10, intervalSeconds)
        updated.hasExplicitInterval = true
        let clampedTimeout = max(1, timeoutSeconds)
        if clampedTimeout != 5 || hasExplicitTimeout {
            updated.timeout = clampedTimeout
            updated.hasExplicitTimeout = true
        }
        updated.tolerance = max(0, tolerance)
        updated.lazy = lazy
        updated.preferASN = preferASN
        if groupType == "smart" {
            updated.strategy = smartRoundRobin ? "round-robin" : ""
        } else if groupType == "load-balance" && strategy != "round-robin" {
            updated.strategy = strategy
        } else {
            updated.strategy = ""
        }
        updated.expectedStatus = expectedStatus.trimmingCharacters(in: .whitespacesAndNewlines)
        updated.maxFailedTimes = max(0, maxFailedTimes)
        updated.icon = icon.trimmingCharacters(in: .whitespacesAndNewlines)
        updated.filter = filter

        let parsedOverrideUDP: Bool? = overrideUDPMode == "default" ? nil : (overrideUDPMode == "true")
        let parsedOverrideQUIC: Bool? = overrideBlockQUICMode == "default" ? nil : (overrideBlockQUICMode == "true")

        var refreshTarget: String?
        if useExternalList {
            let oldProviderKey = existingGroup?.use.first
                ?? existingName.flatMap { profile.proxyProviders[$0] != nil ? $0 : nil }
            let providerKey = (oldProviderKey != nil && !isRenaming) ? oldProviderKey! : targetName
            let existingProvider = oldProviderKey.flatMap { profile.proxyProviders[$0] }
                ?? profile.proxyProviders[providerKey]
            if let oldProviderKey, oldProviderKey != providerKey {
                profile.proxyProviders.removeValue(forKey: oldProviderKey)
                for i in profile.proxyGroups.indices
                where profile.proxyGroups[i].name != existingName {
                    profile.proxyGroups[i].use = profile.proxyGroups[i].use.map {
                        $0 == oldProviderKey ? providerKey : $0
                    }
                }
            }
            profile.proxyProviders[providerKey] = Profile.ProxyProvider(
                name: providerKey,
                url: trimmedURL,
                filter: filter,
                interval: max(60, intervalMinutes * 60),
                append: existingProvider?.append ?? [],
                overridePrefix: overridePrefix.trimmingCharacters(in: .whitespacesAndNewlines),
                overrideSuffix: overrideSuffix.trimmingCharacters(in: .whitespacesAndNewlines),
                overrideUDP: parsedOverrideUDP,
                overrideBlockQUIC: parsedOverrideQUIC,
                overrideDialerProxy: overrideDialerProxy.trimmingCharacters(in: .whitespacesAndNewlines)
            )
            updated.use = [providerKey]
            refreshTarget = providerKey
        } else {
            if let oldProviderKey = existingGroup?.use.first {
                updated.use.removeAll { $0 == oldProviderKey }
                if !profile.proxyGroups.contains(where: { $0.name != existingName && $0.use.contains(oldProviderKey) }) {
                    profile.proxyProviders.removeValue(forKey: oldProviderKey)
                }
            }
            updated.use = []
        }

        if let existingName, let idx = profile.proxyGroups.firstIndex(where: { $0.name == existingName }) {
            profile.proxyGroups[idx] = updated
        } else {
            profile.proxyGroups.append(updated)
        }
        if isRenaming, let existingName {
            profile.renameOutboundReference(from: existingName, to: targetName)
        }

        _ = store.replace(text: ProfileCodec.serialize(profile, matching: store.text))
        if isRenaming, let existingName {
            MergedTunnel.shared.renameSelectionReference(from: existingName, to: targetName)
        }
        MergedVPN.shared.applyConfigLive()
        if let refreshTarget {
            ProviderRefreshCoordinator.shared.refresh(refreshTarget, force: true, showToast: true)
        }
        dismiss()
    }
}

private struct IncludeOtherGroupsSheet: View {
    let availableGroups: [String]
    @Binding var selected: [String]
    let readOnly: Bool
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        Form {
            Section("包含其他代理组") {
                if availableGroups.isEmpty {
                    Text("没有其他代理组可选")
                        .font(.system(size: 12))
                        .foregroundStyle(.secondary)
                } else {
                    let selectedSet = Set(selected)
                    ForEach(availableGroups, id: \.self) { name in
                        let isSelected = selectedSet.contains(name)
                        Button {
                            guard !readOnly else { return }
                            if isSelected {
                                selected.removeAll { $0 == name }
                            } else {
                                selected.append(name)
                            }
                        } label: {
                            HStack {
                                Text(name)
                                    .font(.system(size: 12))
                                    .foregroundStyle(.primary)
                                Spacer()
                                if isSelected {
                                    Image(systemName: "checkmark")
                                        .font(.system(size: 12, weight: .semibold))
                                        .foregroundStyle(.tint)
                                }
                            }
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                    }
                }
            }
        }
        .formStyle(.grouped)
        .sheetChrome(confirmTitle: "完成", onCancel: { dismiss() }, onConfirm: { dismiss() })
        .frame(width: 380, height: 360)
    }
}

private struct PolicyPrioritySheet: View {
    @Binding var rawPriority: String
    let candidateNodes: [String]
    let readOnly: Bool
    @Environment(\.dismiss) private var dismiss

    private struct RuleItem: Identifiable {
        let id = UUID()
        var pattern: String
        var factorText: String
    }

    @State private var rules: [RuleItem] = []
    @State private var editingRule: RuleItem?
    @State private var isAddingNew = false

    var body: some View {
        Form {
            Section {
                Text("规则按顺序计算，每个策略采用第一条匹配规则的系数。策略的实测延迟将乘以该系数：系数小于 1 时提高其优先级，大于 1 时降低其优先级（范围 0.1～10.0）。")
                    .font(.system(size: 11))
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }

            Section {
                if rules.isEmpty {
                    Text("暂无优先级规则")
                        .font(.system(size: 12))
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(rules.indices, id: \.self) { idx in
                        let rule = rules[idx]
                        let matchCount = matchedNodeCount(for: rule.pattern)
                        HStack(spacing: 8) {
                            Button {
                                isAddingNew = false
                                editingRule = rule
                            } label: {
                                HStack(spacing: 8) {
                                    Text(rule.pattern)
                                        .font(.system(size: 11, design: .monospaced))
                                        .foregroundStyle(.primary)
                                        .lineLimit(1)
                                        .truncationMode(.middle)
                                    Text("× \(rule.factorText)")
                                        .font(.system(size: 10, design: .monospaced))
                                        .padding(.horizontal, 6)
                                        .padding(.vertical, 2)
                                        .background(Color.accentColor.opacity(0.12))
                                        .foregroundStyle(Color.accentColor)
                                        .clipShape(RoundedRectangle(cornerRadius: 4, style: .continuous))
                                    Spacer()
                                    if !candidateNodes.isEmpty {
                                        Text("\(matchCount) 节点")
                                            .font(.system(size: 10))
                                            .foregroundStyle(.secondary)
                                    }
                                }
                                .contentShape(Rectangle())
                            }
                            .buttonStyle(.plain)

                            if !readOnly {
                                Button {
                                    guard idx > 0 else { return }
                                    rules.swapAt(idx, idx - 1)
                                } label: {
                                    Image(systemName: "chevron.up")
                                        .font(.system(size: 10, weight: .semibold))
                                }
                                .buttonStyle(.borderless)
                                .disabled(idx == 0)

                                Button {
                                    guard idx + 1 < rules.count else { return }
                                    rules.swapAt(idx, idx + 1)
                                } label: {
                                    Image(systemName: "chevron.down")
                                        .font(.system(size: 10, weight: .semibold))
                                }
                                .buttonStyle(.borderless)
                                .disabled(idx + 1 >= rules.count)

                                Button {
                                    rules.remove(at: idx)
                                } label: {
                                    Image(systemName: "minus.circle.fill")
                                        .foregroundStyle(.red)
                                }
                                .buttonStyle(.borderless)
                            }
                        }
                    }
                }
            } header: {
                Text("策略优先级")
            } footer: {
                if !readOnly {
                    HStack {
                        Spacer()
                        Button {
                            isAddingNew = true
                            editingRule = RuleItem(pattern: "", factorText: "0.5")
                        } label: {
                            Image(systemName: "plus")
                        }
                        .fixedSize()
                        .help("增加新规则")
                    }
                }
            }
        }
        .formStyle(.grouped)
        .sheetChrome(
            confirmTitle: readOnly ? "完成" : "确定",
            onCancel: { dismiss() },
            onConfirm: {
                if readOnly { dismiss() } else { commit() }
            }
        )
        .frame(width: 480, height: 420)
        .sheet(item: $editingRule) { item in
            PolicyPriorityRuleEditorSheet(
                initialPattern: item.pattern,
                initialFactor: item.factorText,
                candidateNodes: candidateNodes,
                readOnly: readOnly
            ) { newPattern, newFactor in
                if isAddingNew {
                    rules.append(RuleItem(pattern: newPattern, factorText: newFactor))
                } else if let idx = rules.firstIndex(where: { $0.id == item.id }) {
                    rules[idx].pattern = newPattern
                    rules[idx].factorText = newFactor
                }
            }
        }
        .onAppear(perform: load)
    }

    private func matchedNodeCount(for pattern: String) -> Int {
        guard !pattern.isEmpty,
              let re = try? NSRegularExpression(pattern: pattern, options: [.caseInsensitive]) else {
            return 0
        }
        return candidateNodes.reduce(into: 0) { count, name in
            if re.firstMatch(in: name, range: NSRange(name.startIndex..., in: name)) != nil {
                count += 1
            }
        }
    }

    private func load() {
        let trimmed = rawPriority.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            rules = []
            return
        }
        rules = trimmed.split(separator: ";").compactMap { entry in
            let item = entry.trimmingCharacters(in: .whitespaces)
            guard let colon = item.lastIndex(of: ":") else { return nil }
            let pattern = String(item[..<colon]).trimmingCharacters(in: .whitespaces)
            let factor = String(item[item.index(after: colon)...]).trimmingCharacters(in: .whitespaces)
            guard !pattern.isEmpty, !factor.isEmpty else { return nil }
            return RuleItem(pattern: pattern, factorText: factor)
        }
    }

    private func commit() {
        rawPriority = rules
            .map { "\($0.pattern):\($0.factorText)" }
            .joined(separator: ";")
        dismiss()
    }
}

private struct PolicyPriorityRuleEditorSheet: View {
    let initialPattern: String
    let initialFactor: String
    let candidateNodes: [String]
    let readOnly: Bool
    var onSave: (String, String) -> Void

    @Environment(\.dismiss) private var dismiss
    @State private var pattern = ""
    @State private var factorText = ""
    @State private var error = ""
    @State private var preview: (matched: Set<String>, isInvalidRegex: Bool) = ([], false)

    private func updatePreview() {
        let trimmed = pattern.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            preview = ([], false)
            return
        }
        guard let re = try? NSRegularExpression(pattern: trimmed, options: [.caseInsensitive]) else {
            preview = ([], true)
            return
        }
        var set = Set<String>()
        for name in candidateNodes {
            if re.firstMatch(in: name, range: NSRange(name.startIndex..., in: name)) != nil {
                set.insert(name)
            }
        }
        preview = (set, false)
    }

    var body: some View {
        Form {
            Section {
                TextField("正则表达式", text: $pattern, prompt: Text("必填"))
                    .font(.system(size: 12, design: .monospaced))
                    .disabled(readOnly)
                TextField("优先级系数", text: $factorText, prompt: Text("0.5"))
                    .font(.system(size: 12, design: .monospaced))
                    .disabled(readOnly)
            } footer: {
                Text("匹配策略的实测延迟将乘以该系数：系数小于 1 时提高其优先级，大于 1 时降低其优先级（范围 0.1～10.0）。")
                    .font(.system(size: 10))
                    .foregroundStyle(.secondary)
            }

            if !error.isEmpty {
                Section {
                    Text(error)
                        .font(.system(size: 11))
                        .foregroundStyle(.red)
                }
            }

            Section {
                if candidateNodes.isEmpty {
                    Text("当前代理组暂无可预览的节点（请先添加节点或保存订阅后刷新）")
                        .font(.system(size: 11))
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(candidateNodes, id: \.self) { name in
                        let isMatched = preview.matched.contains(name)
                        HStack(spacing: 8) {
                            Text(name)
                                .font(.system(size: 12))
                                .foregroundStyle(isMatched ? Color.primary : Color.secondary.opacity(0.6))
                                .lineLimit(1)
                                .truncationMode(.middle)
                            Spacer()
                            if isMatched {
                                Image(systemName: "checkmark.circle.fill")
                                    .font(.system(size: 12))
                                    .foregroundStyle(.green)
                            }
                        }
                    }
                }
            } header: {
                HStack(spacing: 8) {
                    Text("匹配预览 (\(preview.matched.count)/\(candidateNodes.count))")
                    if preview.isInvalidRegex {
                        Text("正则表达式无效")
                            .font(.system(size: 10))
                            .foregroundStyle(.red)
                    }
                }
            }
        }
        .formStyle(.grouped)
        .sheetChrome(
            confirmTitle: readOnly ? "完成" : "确定",
            onCancel: { dismiss() },
            onConfirm: {
                if readOnly { dismiss() } else { save() }
            }
        )
        .frame(width: 460, height: 500)
        .onAppear {
            pattern = initialPattern
            factorText = initialFactor.isEmpty ? "0.5" : initialFactor
            updatePreview()
        }
        .onChange(of: pattern) { _, _ in
            updatePreview()
        }
    }

    private func save() {
        error = ""
        let trimmedPattern = pattern.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedFactor = factorText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedPattern.isEmpty else {
            error = "正则表达式不能为空"
            return
        }
        guard !trimmedPattern.contains(";") else {
            error = "正则表达式不能包含分号 `;`"
            return
        }
        guard (try? NSRegularExpression(pattern: trimmedPattern, options: [.caseInsensitive])) != nil else {
            error = "正则表达式无效"
            return
        }
        guard let factor = Double(trimmedFactor), factor.isFinite, factor >= 0.1, factor <= 10.0 else {
            error = "优先级系数必须在 0.1 到 10.0 之间"
            return
        }
        onSave(trimmedPattern, trimmedFactor)
        dismiss()
    }
}

private struct ProviderOverrideSheet: View {
    @Binding var prefix: String
    @Binding var suffix: String
    @Binding var udpMode: String
    @Binding var blockQUICMode: String
    @Binding var dialerProxy: String
    let dialerChoices: [(value: String, label: String)]
    let readOnly: Bool
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        Form {
            Section {
                TextField("名称前缀", text: $prefix, prompt: Text("可选，如 [机场A] "))
                    .font(.system(size: 12))
                    .disabled(readOnly)
                TextField("名称后缀", text: $suffix, prompt: Text("可选，如 -倍率1x"))
                    .font(.system(size: 12))
                    .disabled(readOnly)
            } header: {
                Text("节点重命名")
            } footer: {
                Text("用于区分多个外部订阅源中重名的节点。")
                    .font(.system(size: 10))
                    .foregroundStyle(.secondary)
            }

            Section {
                Picker("UDP 转发", selection: $udpMode) {
                    Text("保持订阅原样").tag("default")
                    Text("强制开启").tag("true")
                    Text("强制关闭").tag("false")
                }
                .pickerStyle(.menu)
                .font(.system(size: 12))
                .disabled(readOnly)

                Picker("阻止 QUIC", selection: $blockQUICMode) {
                    Text("保持订阅原样").tag("default")
                    Text("强制开启").tag("true")
                    Text("强制关闭").tag("false")
                }
                .pickerStyle(.menu)
                .font(.system(size: 12))
                .disabled(readOnly)

                Picker("前置代理（代理链）", selection: $dialerProxy) {
                    ForEach(dialerChoices, id: \.value) { item in
                        Text(item.label).tag(item.value)
                    }
                }
                .pickerStyle(.menu)
                .font(.system(size: 12))
                .disabled(readOnly)
            } header: {
                Text("参数覆写")
            }
        }
        .formStyle(.grouped)
        .sheetChrome(confirmTitle: "完成", onCancel: { dismiss() }, onConfirm: { dismiss() })
        .frame(width: 440, height: 360)
    }
}
