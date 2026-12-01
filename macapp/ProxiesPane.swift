import SwiftUI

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
    @ObservedObject var model: AppModel
    @ObservedObject var store = ProfileStore.shared
    /// Tailscale 节点卡要显示本机在 tailnet 里的 IP，那是运行时状态。
    /// 单独观察 TSManager 而不是靠外层 AppModel：后者每秒发布一次，会让
    /// 整页跟着重绘。
    @ObservedObject private var ts = AppModel.shared?.ts ?? TSManager()

    /// 折叠态按「区块 + 协议档」分别记：只折叠 VPN 那一块，不该把标准代理
    /// 一起收起来。
    @State private var foldedSections: Set<String> = []
    @State private var sheet: Sheet?

    private let minimumCardWidth: CGFloat = 210

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 24) {
                nodeSections
                if !providers.isEmpty {
                    providerSection
                }
            }
            .padding(.vertical, 16)
            .padding(.horizontal, AppPageLayout.horizontalPadding)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        // ScrollView 默认把内容裁到边界，玻璃卡片自带的光晕和阴影
        // 一超出卡片就被切掉，看着像「阴影被削了一半」。
        .scrollClipDisabled()
        // 调试快照：由 SnapshotTour 统一切换所有区块的折叠态
        .onReceive(SnapshotTour.shared.$proxiesFold) { want in
            guard let want else { return }
            foldedSections = want ? Set(allSectionKeys) : []
        }
        .sheet(item: $sheet) { sheet in
            switch sheet {
            case .editProxy(let name):
                ProxyEditSheet(type: typeOfProxy(name), existingName: name)
            case .viewProxy(let name):
                ProxyEditSheet(type: typeOfProxy(name), existingName: name, readOnly: true)
            case .viewProvider(let name):
                ProviderNodesSheet(name: name)
            case .editProvider(let name):
                ProviderEditSheet(name: name)
            }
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
            ForEach(families, id: \.self) { family in
                section(folded: isFolded("nodes-\(family.id)"),
                        title: family.title,
                        count: family == .other ? nil : proxies(in: family).count,
                        key: "nodes-\(family.id)") {
                    // 只列 **配置文件里显式写的** 节点。订阅展开的几百个节点
                    // 属于各自的订阅源，挂在「代理组」里，不该混进这里。
                    TileFlow(minimumCardWidth: minimumCardWidth,
                             folded: isFolded("nodes-\(family.id)")) {
                        ForEach(proxies(in: family)) { p in
                            nodeCard(p)
                        }
                    }
                }
            }
        }
    }

    private var providerSection: some View {
        section(folded: isFolded("providers"),
                title: "代理组",
                count: providers.count,
                key: "providers") {
            TileFlow(minimumCardWidth: minimumCardWidth, folded: isFolded("providers")) {
                ForEach(providers, id: \.name) { p in
                    providerCard(p)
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
        families.map { "nodes-\($0.id)" } + ["nodes", "providers"]
    }

    // MARK: - 分档

    /// 实际出现的协议档，按固定顺序排：标准 → 社区 → VPN → 其他。
    /// 空档不显示，避免页面上挂一堆只有标题的空区块。
    private var families: [ProxyFamily] {
        ProxyFamily.allCases.filter { !proxies(in: $0).isEmpty }
    }

    private func proxies(in family: ProxyFamily) -> [Profile.Proxy] {
        store.mergedProxies.filter { ProxyFamily.of($0.type) == family }
    }

    // MARK: - 卡片

    private func nodeCard(_ p: Profile.Proxy) -> some View {
        let fromAddon = store.addonProxyNames.contains(p.name)
        let fromSubscription = store.isSubscriptionProxy(p.name)
        let subtitle = proxySubtitle(p)
        let family = ProxyFamily.of(p.type)
        return MetricTileCard(
            icon: family.icon,
            gradient: family.gradient,
            title: p.name,
            topTrailing: {
                MetricTileUnitText(text: p.type.uppercased())
            },
            bottomLeading: {
                HStack(spacing: 6) {
                    MetricTileCaptionText(text: subtitle.isEmpty ? "—" : subtitle)
                    // 本地配置不加标签：那是默认状态，标出来只是噪声。
                    if fromAddon {
                        TileCaptionTag(text: "扩展")
                    } else if fromSubscription {
                        TileCaptionTag(text: "订阅")
                    }
                }
            },
            bottomTrailing: {
                TileDisclosureArrow()
            }
        )
        .contentShape(RoundedRectangle(cornerRadius: AppCornerRadius.tile, style: .continuous))
        .onTapGesture {
            sheet = isSubscriptionNode(p.name) ? .viewProxy(p.name) : .editProxy(p.name)
        }
        .contextMenu {
            if isSubscriptionNode(p.name) {
                Button("查看订阅节点…") { sheet = .viewProxy(p.name) }
            } else {
                Button("编辑…") { sheet = .editProxy(p.name) }
                Button("删除", role: .destructive) { deleteProxy(p.name) }
            }
        }
    }

    private func providerCard(_ p: ProviderRow) -> some View {
        MetricTileCard(
            icon: "arrow.down.circle",
            gradient: MetricTileGradient.orange,
            title: p.name,
            topTrailing: {
                MetricTileUnitText(text: "\(p.count) 个节点")
            },
            bottomLeading: {
                MetricTileCaptionText(text: providerSubtitle(p))
            },
            bottomTrailing: {
                // 底部箭头换成刷新按钮：订阅卡最常做的是重新拉取。
                Button {
                    refresh(p.name)
                } label: {
                    Image(systemName: "arrow.clockwise")
                        .font(.system(size: 13, weight: .medium))
                        .foregroundStyle(.white.opacity(0.85))
                        .frame(width: 22, height: 22)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.borderless)
                .help("立即更新该订阅")
            }
        )
        .contentShape(RoundedRectangle(cornerRadius: AppCornerRadius.tile, style: .continuous))
        .onTapGesture { sheet = .viewProvider(p.name) }
        .contextMenu {
            Button("查看节点…") { sheet = .viewProvider(p.name) }
            Button("编辑订阅…") { sheet = .editProvider(p.name) }
            Button("立即更新") { refresh(p.name) }
        }
    }

    /// 四张 sheet 合成一个枚举：同时只会有一张打开，用四个独立的 item
    /// 绑定既啰嗦，也让 body 的类型检查慢到超时。
    private enum Sheet: Identifiable {
        case editProxy(String)
        case viewProxy(String)
        case viewProvider(String)
        case editProvider(String)

        var id: String {
            switch self {
            case .editProxy(let name): return "editProxy:\(name)"
            case .viewProxy(let name): return "viewProxy:\(name)"
            case .viewProvider(let name): return "viewProvider:\(name)"
            case .editProvider(let name): return "editProvider:\(name)"
            }
        }
    }

    private func typeOfProxy(_ name: String) -> String {
        store.mergedProxies.first { $0.name == name }?.type ?? ""
    }

    // MARK: - 数据

    private struct ProviderRow {
        let name: String
        let url: String
        let filter: String
        let excludeFilter: String
        let interval: Int
        let count: Int
    }

    private var providers: [ProviderRow] {
        store.profile.proxyProviders.sorted { $0.key < $1.key }.map { name, p in
            let nodes = Profile.applyFilters(ProxyProviderLoader.cached(url: p.url),
                                             filter: p.filter,
                                             excludeFilter: p.excludeFilter)
            return ProviderRow(name: name, url: p.url, filter: p.filter,
                               excludeFilter: p.excludeFilter,
                               interval: p.interval, count: nodes.count)
        }
    }

    /// 副标题只显示过滤信息，不显示链接——链接在编辑面板里
    private func providerSubtitle(_ p: ProviderRow) -> String {
        var parts: [String] = ["每 \(max(1, p.interval / 60)) 分钟更新"]
        if !p.filter.isEmpty { parts.append("保留 /\(p.filter)/") }
        if !p.excludeFilter.isEmpty { parts.append("排除 /\(p.excludeFilter)/") }
        return parts.joined(separator: " · ")
    }

    private func proxySubtitle(_ p: Profile.Proxy) -> String {
        // Tailscale 节点没有 server/port 这类配置字段，它在本机 tailnet 里的
        // 地址是登录后由控制面分配的运行时状态。配置里取不到，只能读运行时。
        if p.type.lowercased() == "tailscale", let ip = tailscaleIP {
            return ip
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
    private var tailscaleIP: String? {
        ts.selfIPs.first { !$0.contains(":") } ?? ts.selfIPs.first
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

    /// 删除节点。订阅节点删掉后会被下次订阅刷新重新拉回来，提示一下。
    private func deleteProxy(_ name: String) {
        store.removeProxy(name: name)
        MergedVPN.shared.applyConfigLive()
    }

    private func refresh(_ name: String) {
        guard let p = store.profile.proxyProviders[name] else { return }
        DispatchQueue.global(qos: .utility).async {
            _ = ProxyProviderLoader.refresh(name: name, url: p.url,
                                            filter: p.filter, excludeFilter: p.excludeFilter)
            DispatchQueue.main.async {
                store.rebuildEffectivePublic()
            }
        }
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

    @State private var nodes: [Profile.Proxy] = []
    @State private var localProxies: [Profile.Proxy] = []
    @State private var appended: Set<String> = []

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
        .onAppear(perform: load)
    }

    private func load() {
        let store = ProfileStore.shared
        localProxies = store.profile.proxies
        guard let p = store.profile.proxyProviders[name] else { return }
        nodes = Profile.applyFilters(ProxyProviderLoader.cached(url: p.url),
                                     filter: p.filter, excludeFilter: p.excludeFilter)
        appended = Set(p.append)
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

// MARK: - 编辑订阅

/// 订阅源的链接、过滤规则、更新周期。
struct ProviderEditSheet: View {
    let name: String
    @Environment(\.dismiss) private var dismiss

    @State private var url = ""
    @State private var filter = ""
    @State private var excludeFilter = ""
    @State private var intervalMinutes = 60
    @State private var saved = false

    var body: some View {
        VStack(spacing: 0) {
            Form {
                Section {
                    TextField("订阅链接", text: $url)
                        .font(.system(size: 11, design: .monospaced))
                    TextField("只保留匹配的节点（正则，可留空）", text: $filter)
                        .font(.system(size: 11, design: .monospaced))
                    TextField("排除匹配的节点（正则）", text: $excludeFilter)
                        .font(.system(size: 11, design: .monospaced))
                    HStack {
                        Text("更新周期")
                        Spacer()
                        TextField("", value: $intervalMinutes, format: .number)
                            .frame(width: 60)
                            .multilineTextAlignment(.trailing)
                        Text("分钟").foregroundStyle(.secondary)
                    }
                } footer: {
                    Text("过滤用的是正则，机场常塞「剩余流量」这类假节点，排除掉可以避免自动组选中它们。")
                }
                Section {
                    Button("保存") { save() }
                    if saved {
                        Text("已保存。重新连接隧道后生效。")
                            .font(.system(size: 10)).foregroundStyle(.secondary)
                    }
                }
            }
            .formStyle(.grouped)
        }
        .sheetChrome(onCancel: { dismiss() }, onConfirm: { dismiss() })
        .frame(width: 560, height: 420)
        .onAppear {
            guard let p = ProfileStore.shared.profile.proxyProviders[name] else { return }
            url = p.url
            filter = p.filter
            excludeFilter = p.excludeFilter
            intervalMinutes = max(1, p.interval / 60)
        }
    }

    private func save() {
        var profile = ProfileStore.shared.profile
        guard var p = profile.proxyProviders[name] else { return }
        p.url = url.trimmingCharacters(in: .whitespaces)
        p.filter = filter
        p.excludeFilter = excludeFilter
        p.interval = max(60, intervalMinutes * 60)
        profile.proxyProviders[name] = p
        _ = ProfileStore.shared.replace(text: ProfileCodec.serialize(profile, matching: ProfileStore.shared.text))
        saved = true
    }
}
