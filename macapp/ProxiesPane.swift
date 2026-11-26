import SwiftUI

/// 代理页：两类内容，用顶部分段切换。
///
/// - **代理**：自己在配置里写的单个节点
/// - **代理组**：订阅源（proxy-providers）。点进去是该订阅的节点列表，
///   标题用订阅名，不暴露链接；右键可以改链接、过滤规则、更新周期。
///
/// PROXY / US / AI 这类**策略组**不在这里——它们属于「策略」页。
/// 两者概念不同：订阅组是「一批节点」，策略组是「规则引用时走哪个」。
///
/// 布局与 Mipa 的代理页同一套：`ProxyCardGrid` + `glassSurfaceCard()`，
/// 卡片分「标题 / 分隔线 / 元数据」三段。
struct ProxiesPane: View {
    @ObservedObject var model: AppModel
    @ObservedObject var store = ProfileStore.shared

    /// 代理页的两个作用域。没有订阅源时不显示切换器，直接列节点。
    private enum Scope: Hashable {
        case nodes
        case providers
    }

    @State private var scope: Scope = .nodes
    @State private var editingProxy: String?
    /// 订阅节点的只读查看。
    @State private var viewingProxy: String?
    @State private var viewingProvider: String?
    @State private var editingProvider: String?

    private let minimumCardWidth: CGFloat = 300

    var body: some View {
        VStack(spacing: 0) {
            if !providers.isEmpty {
                scopePicker
            }
            GeometryReader { proxy in
                ScrollView {
                    let contentWidth = max(0, proxy.size.width - AppPageLayout.horizontalPadding * 2)
                    if scope == .nodes {
                        nodeGrid(availableWidth: contentWidth)
                    } else {
                        providerGrid(availableWidth: contentWidth)
                    }
                }
                // ScrollView 默认把内容裁到边界，玻璃卡片自带的光晕和阴影
                // 一超出卡片就被切掉，看着像「阴影被削了一半」。Mipa 的
                // 两个列表页同样关掉了这个裁剪。
                .scrollClipDisabled()
            }
        }
        // 调试快照：由 SnapshotTour 切到「代理组」那一屏
        .onReceive(SnapshotTour.shared.$proxiesScope) { want in
            switch want {
            case "providers": scope = .providers
            case "nodes": scope = .nodes
            default: break
            }
        }
        .sheet(item: Binding(
            get: { editingProxy.map(ProxyEditBox.init) },
            set: { editingProxy = $0?.name }
        )) { box in
            ProxyEditSheet(type: store.mergedProxies
                            .first { $0.name == box.name }?.type ?? "",
                           existingName: box.name)
        }
        .sheet(item: Binding(
            get: { viewingProxy.map(ProxyEditBox.init) },
            set: { viewingProxy = $0?.name }
        )) { box in
            ProxyEditSheet(type: store.mergedProxies
                            .first { $0.name == box.name }?.type ?? "",
                           existingName: box.name,
                           readOnly: true)
        }
        .sheet(item: Binding(
            get: { viewingProvider.map(NameBox.init) },
            set: { viewingProvider = $0?.name }
        )) { box in
            ProviderNodesSheet(name: box.name)
        }
        .sheet(item: Binding(
            get: { editingProvider.map(NameBox.init) },
            set: { editingProvider = $0?.name }
        )) { box in
            ProviderEditSheet(name: box.name)
        }
    }

    // MARK: - 作用域

    private var scopePicker: some View {
        Picker("", selection: $scope) {
            Text("代理 (\(store.mergedProxies.count))").tag(Scope.nodes)
            Text("代理组 (\(providers.count))").tag(Scope.providers)
        }
        .pickerStyle(.segmented)
        .labelsHidden()
        .padding(.horizontal, AppPageLayout.horizontalPadding)
        .padding(.top, 12)
        .padding(.bottom, 12)
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    // MARK: - 网格

    @ViewBuilder
    private func nodeGrid(availableWidth: CGFloat) -> some View {
        if store.mergedProxies.isEmpty {
            VStack(alignment: .leading) {
                Text("还没有节点。用右上角「+」添加，或在配置文件里写 proxies。")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.vertical, 16)
            .padding(.horizontal, AppPageLayout.horizontalPadding)
        } else {
            // 只列 **配置文件里显式写的** 节点。订阅展开的几百个节点
            // 属于各自的订阅源，挂在「代理组」里，不该混进这里。
            ProxyCardGrid(
                availableWidth: availableWidth,
                minimumCardWidth: minimumCardWidth,
                itemCount: store.mergedProxies.count,
                contentHorizontalPadding: AppPageLayout.horizontalPadding
            ) {
                ForEach(store.mergedProxies) { p in
                    nodeCard(p)
                }
            }
        }
    }

    private func providerGrid(availableWidth: CGFloat) -> some View {
        ProxyCardGrid(
            availableWidth: availableWidth,
            minimumCardWidth: minimumCardWidth,
            itemCount: providers.count,
            contentHorizontalPadding: AppPageLayout.horizontalPadding
        ) {
            ForEach(providers, id: \.name) { p in
                providerCard(p)
            }
        }
    }

    // MARK: - 卡片

    private func nodeCard(_ p: Profile.Proxy) -> some View {
        let local = store.isLocalProxy(p.name)
        let subtitle = proxySubtitle(p)
        return VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 8) {
                Image(systemName: icon(for: p.type))
                    .font(.system(size: 16, weight: .semibold))
                    .foregroundStyle(GlassCardTintPalette.proxyTrafficOrange)
                    .frame(width: 16, height: 16)

                Text(p.name)
                    .font(.headline)
                    .foregroundStyle(.primary)
                    .lineLimit(1)
                    .truncationMode(.tail)

                Spacer(minLength: 0)

                SourceBadge(local: local)

                Image(systemName: "chevron.right")
                    .font(.caption.weight(.bold))
                    .foregroundStyle(GlassCardTintPalette.proxyTrafficOrange)
            }
            .padding(12)

            OverviewCardSeparator()

            HStack(spacing: 8) {
                Text(subtitle.isEmpty ? "—" : subtitle)
                    .font(.caption.monospaced())
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.middle)

                Spacer(minLength: 8)

                ProxyMetadataTag(text: p.type.uppercased(),
                                 backgroundColor: GlassCardTintPalette.networkActivityBlue)
            }
            .padding(12)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .glassSurfaceCard()
        .contentShape(RoundedRectangle(cornerRadius: AppCornerRadius.card, style: .continuous))
        .onTapGesture {
            if isSubscriptionNode(p.name) { viewingProxy = p.name }
            else { editingProxy = p.name }
        }
        .contextMenu {
            if isSubscriptionNode(p.name) {
                Button("查看订阅节点…") { viewingProxy = p.name }
            } else {
                Button("编辑…") { editingProxy = p.name }
                Button("删除", role: .destructive) { deleteProxy(p.name) }
            }
        }
    }

    private func providerCard(_ p: ProviderRow) -> some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 8) {
                Image(systemName: "arrow.down.circle")
                    .font(.system(size: 16, weight: .semibold))
                    .foregroundStyle(GlassCardTintPalette.proxyTrafficOrange)
                    .frame(width: 16, height: 16)

                Text(p.name)
                    .font(.headline)
                    .foregroundStyle(.primary)
                    .lineLimit(1)
                    .truncationMode(.tail)

                Spacer(minLength: 0)

                Button {
                    refresh(p.name)
                } label: {
                    Image(systemName: "arrow.clockwise")
                        .font(.caption)
                }
                .buttonStyle(.borderless)
                .help("立即更新该订阅")

                Image(systemName: "chevron.right")
                    .font(.caption.weight(.bold))
                    .foregroundStyle(GlassCardTintPalette.proxyTrafficOrange)
            }
            .padding(12)

            OverviewCardSeparator()

            HStack(spacing: 8) {
                Text(providerSubtitle(p))
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.tail)

                Spacer(minLength: 8)

                ProxyMetadataTag(text: "\(p.count) 个节点",
                                 backgroundColor: GlassCardTintPalette.proxyTrafficOrange,
                                 monospacedDigits: true)
            }
            .padding(12)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .glassSurfaceCard()
        .contentShape(RoundedRectangle(cornerRadius: AppCornerRadius.card, style: .continuous))
        .onTapGesture { viewingProvider = p.name }
        .contextMenu {
            Button("查看节点…") { viewingProvider = p.name }
            Button("编辑订阅…") { editingProvider = p.name }
            Button("立即更新") { refresh(p.name) }
        }
    }

    /// sheet(item:) 需要一个 Identifiable，String 不满足
    private struct ProxyEditBox: Identifiable {
        let name: String
        var id: String { name }
    }

    private struct NameBox: Identifiable {
        let name: String
        var id: String { name }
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
        if let server = p.fields["server"], let port = p.fields["port"] {
            return "\(server):\(port)"
        }
        if let endpoint = p.fields["endpoint"] { return endpoint }
        if let gateway = p.fields["gateway"] { return gateway }
        if let control = p.fields["controlURL"] { return control }
        return ""
    }

    private func icon(for type: String) -> String {
        switch type.lowercased() {
        case "sdp": return "shield.lefthalf.filled"
        case "wireguard", "wg": return "lock.shield"
        case "openvpn": return "lock.shield.fill"
        case "tailscale", "ts": return "network"
        default: return "globe"
        }
    }

    /// 订阅档案里、且不在本地节点表中的节点：内容来自订阅，刷新会覆盖，
    /// 因此不可编辑/删除，只能查看。
    private func isSubscriptionNode(_ name: String) -> Bool {
        store.activeIsSubscription && !store.isLocalProxy(name)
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
