import SwiftUI

/// 代理页：两类内容，代理在上、代理组在下。
///
/// - **代理**：自己在配置里写的单个节点
/// - **代理组**：订阅源（proxy-providers）。点进去是该订阅的节点列表，
///   标题用订阅名，不暴露链接；右键可以改链接、过滤规则、更新周期。
///
/// PROXY / US / AI 这类**策略组**不在这里——它们属于「策略」页。
/// 两者概念不同：订阅组是「一批节点」，策略组是「规则引用时走哪个」。
struct ProxiesPane: View {
    @ObservedObject var model: AppModel
    @ObservedObject var store = ProfileStore.shared

    @State private var editingProxy: String?
    /// 订阅节点的只读查看。
    @State private var viewingProxy: String?
    @State private var viewingProvider: String?
    @State private var editingProvider: String?

    var body: some View {
        Form {
            Section {
                if store.profile.proxies.isEmpty {
                    Text("还没有节点。用配置面板添加，或在配置文件里写 proxies。")
                        .font(.system(size: 11)).foregroundStyle(.secondary)
                }
                // 只列 **配置文件里显式写的** 节点。订阅展开的几百个节点
                // 属于各自的订阅源，挂在下面的「代理组」里，不该混进这里。
                ForEach(store.profile.proxies) { p in
                    Button {
                        guard !isSubscriptionNode(p.name) else { return }
                        editingProxy = p.name
                    } label: {
                        row(title: p.name,
                            subtitle: proxySubtitle(p),
                            trailing: p.type,
                            icon: icon(for: p.type),
                            local: store.isLocalProxy(p.name))
                    }
                    .buttonStyle(.plain)
                    .contextMenu {
                        if isSubscriptionNode(p.name) {
                            Button("查看订阅节点…") { viewingProxy = p.name }
                        } else {
                            Button("编辑…") { editingProxy = p.name }
                            Button("删除", role: .destructive) { deleteProxy(p.name) }
                        }
                    }
                }
            } header: {
                Text("代理")
            } footer: {
                Text("每个节点是一个出口。规则里可以直接写节点名。")
            }

            Section {
                if providers.isEmpty {
                    Text("没有订阅。在配置文件里声明 proxy-providers，或用配置面板导入。")
                        .font(.system(size: 11)).foregroundStyle(.secondary)
                }
                ForEach(providers, id: \.name) { p in
                    Button {
                        viewingProvider = p.name
                    } label: {
                        row(title: p.name,
                            subtitle: providerSubtitle(p),
                            trailing: "\(p.count) 个节点",
                            icon: "arrow.down.circle",
                            local: false)
                    }
                    .buttonStyle(.plain)
                    .contextMenu {
                        Button("编辑订阅…") { editingProvider = p.name }
                        Button("立即更新") { refresh(p.name) }
                    }
                }
            } header: {
                Text("代理组")
            } footer: {
                Text("订阅源是远端节点列表。右键可以修改链接、过滤规则与更新周期。")
            }
        }
        .formStyle(.grouped)
        .sheet(item: Binding(
            get: { editingProxy.map(ProxyEditBox.init) },
            set: { editingProxy = $0?.name }
        )) { box in
            ProxyEditSheet(type: store.profile.proxies
                            .first { $0.name == box.name }?.type ?? "",
                           existingName: box.name)
        }
        .sheet(item: Binding(
            get: { viewingProxy.map(ProxyEditBox.init) },
            set: { viewingProxy = $0?.name }
        )) { box in
            ProxyEditSheet(type: store.profile.proxies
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

    /// sheet(item:) 需要一个 Identifiable，String 不满足
    private struct ProxyEditBox: Identifiable {
        let name: String
        var id: String { name }
    }

    private struct NameBox: Identifiable {
        let name: String
        var id: String { name }
    }

    // MARK: - 行

    private func row(title: String, subtitle: String, trailing: String,
                     icon: String, local: Bool? = nil) -> some View {
        HStack(spacing: 10) {
            Image(systemName: icon)
                .font(.system(size: 13))
                .foregroundStyle(.secondary)
                .frame(width: 18)
            VStack(alignment: .leading, spacing: 2) {
                Text(title).font(.system(size: 12))
                if !subtitle.isEmpty {
                    Text(subtitle)
                        .font(.system(size: 10, design: .monospaced))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                }
            }
            Spacer()
            if let local { SourceBadge(local: local) }
            Text(trailing).font(.system(size: 10)).foregroundStyle(.secondary)
            Image(systemName: "chevron.right")
                .font(.system(size: 9, weight: .semibold))
                .foregroundStyle(.tertiary)
        }
        .contentShape(Rectangle())
        .padding(.vertical, 2)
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

    /// 副标题只显示过滤信息，不显示链接——链接在右键的编辑里
    private func providerSubtitle(_ p: ProviderRow) -> String {
        var parts: [String] = ["每 \(p.interval / 60) 分钟更新"]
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
        let subscribed = store.entries.first { $0.id == store.activeID }?.mode == .subscription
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

    private var provider: Profile.ProxyProvider? {
        ProfileStore.shared.profile.proxyProviders[name]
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
        _ = ProfileStore.shared.replace(text: ProfileYAML.serialize(profile))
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
        _ = ProfileStore.shared.replace(text: ProfileYAML.serialize(profile))
        saved = true
    }
}
