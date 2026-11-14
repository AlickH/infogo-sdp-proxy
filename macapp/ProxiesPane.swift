import SwiftUI

/// 代理页：一个列表，两类内容。
///
/// - **代理组**：订阅源（proxy-providers）与自编排的策略组
/// - **代理**：自己在配置里写的单个节点
///
/// 订阅里的几百个节点不在这里平铺——它们挂在各自的订阅源下，点开才展开。
/// 平铺的话列表会长到没法用，而且机场节点用户基本不会逐个去改。
struct ProxiesPane: View {
    @ObservedObject var model: AppModel
    @ObservedObject var store = ProfileStore.shared

    /// 正在查看/编辑的对象
    @State private var editing: EditTarget?

    private enum EditTarget: Identifiable {
        case subscription(String, String)          // 名称, URL
        case group(String)                         // 组名
        case proxy(String)                         // 代理名
        var id: String {
            switch self {
            case .subscription(let n, _): return "sub:\(n)"
            case .group(let n): return "group:\(n)"
            case .proxy(let n): return "proxy:\(n)"
            }
        }
    }

    var body: some View {
        // 用 Form + .formStyle(.grouped)：这就是 macOS「系统设置」的组件，
        // 自带灰底白卡的层次与亮暗适配。手写 background/listRowBackground
        // 只会和系统色打架——之前正是这么写才在亮色下糊成一片。
        Form {
            Section {
                if subscriptions.isEmpty {
                    Text("没有订阅源。在配置文件的 proxy-providers 里声明，或用配置面板导入。")
                        .font(.system(size: 11)).foregroundStyle(.secondary)
                }
                ForEach(subscriptions, id: \.name) { sub in
                    Button {
                        editing = .subscription(sub.name, sub.url)
                    } label: {
                        row(title: sub.name,
                            subtitle: sub.url,
                            trailing: "\(sub.count) 个节点",
                            icon: "arrow.down.circle")
                    }
                    .buttonStyle(.plain)
                }

                ForEach(store.effective.proxyGroups) { g in
                    Button {
                        editing = .group(g.name)
                    } label: {
                        row(title: g.name,
                            subtitle: groupSubtitle(g),
                            trailing: "\(g.proxies.count) 个成员",
                            icon: "point.3.connected.trianglepath.dotted")
                    }
                    .buttonStyle(.plain)
                }
            } header: {
                Text("代理组")
            } footer: {
                Text("订阅源是远端节点列表；策略组决定规则引用时走哪个成员。")
                    .font(.system(size: 10)).foregroundStyle(.secondary)
            }

            Section {
                if store.effective.proxies.isEmpty {
                    Text("还没有节点。用配置面板添加，或配置文件里写 proxies。")
                        .font(.system(size: 11)).foregroundStyle(.secondary)
                }
                ForEach(store.effective.proxies) { p in
                    Button {
                        editing = .proxy(p.name)
                    } label: {
                        row(title: p.name,
                            subtitle: proxySubtitle(p),
                            trailing: p.type,
                            icon: icon(for: p.type))
                    }
                    .buttonStyle(.plain)
                }
            } header: {
                Text("代理")
            } footer: {
                Text("每个节点是一个出口。规则里直接写节点名也可以。")
                    .font(.system(size: 10)).foregroundStyle(.secondary)
            }
        }
        .formStyle(.grouped)
        .sheet(item: $editing) { target in
            switch target {
            case .subscription(let name, let url):
                SubscriptionSheet(name: name, url: url)
            case .group(let name):
                GroupSheet(model: model, name: name)
            case .proxy(let name):
                ProxyDetailSheet(model: model, name: name)
            }
        }
    }

    // MARK: - 行

    private func row(title: String, subtitle: String, trailing: String,
                     icon: String) -> some View {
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
            Text(trailing)
                .font(.system(size: 10))
                .foregroundStyle(.secondary)
            Image(systemName: "chevron.right")
                .font(.system(size: 9, weight: .semibold))
                .foregroundStyle(.tertiary)
        }
        .contentShape(Rectangle())
        .padding(.vertical, 2)
    }

    // MARK: - 数据

    private struct Subscription {
        let name: String
        let url: String
        let count: Int
    }

    private var subscriptions: [Subscription] {
        store.profile.proxyProviders
            .sorted { $0.key < $1.key }
            .map { name, url in
                Subscription(name: name, url: url,
                             count: ProxyProviderLoader.cached(url: url).count)
            }
    }

    private func groupSubtitle(_ g: Profile.ProxyGroup) -> String {
        var parts = [g.type]
        if !g.use.isEmpty { parts.append("订阅 " + g.use.joined(separator: "、")) }
        if !g.filter.isEmpty { parts.append("保留 /\(g.filter)/") }
        if !g.excludeFilter.isEmpty { parts.append("排除 /\(g.excludeFilter)/") }
        return parts.joined(separator: " · ")
    }

    private func proxySubtitle(_ p: Profile.Proxy) -> String {
        // 隧道类显示关键连接信息，流式代理显示 server:port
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
        case "tailscale", "ts": return "network"
        default: return "globe"
        }
    }
}

// MARK: - 订阅源详情

/// 订阅源：显示地址与展开后的节点，可手动刷新。
struct SubscriptionSheet: View {
    let name: String
    let url: String
    @Environment(\.dismiss) private var dismiss
    @State private var nodes: [Profile.Proxy] = []
    @State private var refreshing = false

    var body: some View {
        VStack(spacing: 0) {
            sheetHeader("订阅源", onCancel: { dismiss() }, onConfirm: { dismiss() })
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    labeled("名称", name)
                    labeled("地址", url)
                    Divider()
                    Text("节点（\(nodes.count)）")
                        .font(.system(size: 11, weight: .medium))
                    if nodes.isEmpty {
                        Text("缓存里没有节点。点下方「刷新」重新拉取。")
                            .font(.system(size: 11)).foregroundStyle(.secondary)
                    }
                    ForEach(nodes) { n in
                        HStack {
                            Text(n.name).font(.system(size: 11))
                            Spacer()
                            Text(n.type)
                                .font(.system(size: 9))
                                .foregroundStyle(.secondary)
                        }
                    }
                    Button {
                        refreshing = true
                        DispatchQueue.global(qos: .utility).async {
                            let fresh = ProxyProviderLoader.refresh(name: name, url: url)
                            DispatchQueue.main.async {
                                nodes = fresh
                                refreshing = false
                            }
                        }
                    } label: {
                        Label(refreshing ? "拉取中…" : "刷新", systemImage: "arrow.clockwise")
                    }
                    .disabled(refreshing)
                }
                .padding(16)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
        .frame(width: 520, height: 520)
        .onAppear { nodes = ProxyProviderLoader.cached(url: url) }
    }

    private func labeled(_ l: String, _ v: String) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(l).font(.system(size: 10)).foregroundStyle(.secondary)
            Text(v).font(.system(size: 11, design: .monospaced))
                .textSelection(.enabled)
        }
    }
}

// MARK: - 策略组详情

/// 策略组：列出成员，select 组可以直接切换出口。
struct GroupSheet: View {
    @ObservedObject var model: AppModel
    let name: String
    @Environment(\.dismiss) private var dismiss

    private var group: Profile.ProxyGroup? {
        ProfileStore.shared.effective.proxyGroups.first { $0.name == name }
    }

    var body: some View {
        VStack(spacing: 0) {
            sheetHeader("策略组", onCancel: { dismiss() }, onConfirm: { dismiss() })
            if let g = group {
                ScrollView {
                    VStack(alignment: .leading, spacing: 12) {
                        HStack(spacing: 8) {
                            Text(g.name).font(.system(size: 13, weight: .medium))
                            Text(g.type)
                                .font(.system(size: 9))
                                .padding(.horizontal, 5).padding(.vertical, 1)
                                .background(Color.secondary.opacity(0.12))
                                .clipShape(RoundedRectangle(cornerRadius: 3))
                        }
                        if g.type.lowercased() == "select" {
                            Picker("当前出口", selection: Binding(
                                get: { MergedTunnel.shared.selection(for: g.name)
                                       ?? g.proxies.first ?? "" },
                                set: { model.setGroupSelection(g.name, $0) }
                            )) {
                                ForEach(g.proxies, id: \.self) { Text($0).tag($0) }
                            }
                        } else {
                            Text(g.isAutoSelect ? "自动选择延迟最低的成员"
                                                : "按顺序取第一个可用成员")
                                .font(.system(size: 10)).foregroundStyle(.secondary)
                        }
                        Divider()
                        Text("成员（\(g.proxies.count)）")
                            .font(.system(size: 11, weight: .medium))
                        ForEach(Array(g.proxies.enumerated()), id: \.offset) { i, m in
                            HStack(spacing: 6) {
                                Text("\(i + 1).")
                                    .font(.system(size: 9)).foregroundStyle(.secondary)
                                    .frame(width: 22, alignment: .trailing)
                                Text(m).font(.system(size: 11))
                                Spacer()
                            }
                        }
                    }
                    .padding(16)
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
            } else {
                Text("这个组已不存在").padding(16)
            }
        }
        .frame(width: 520, height: 520)
    }
}

// MARK: - 单个代理

/// 单个节点：隧道类复用原有专属配置页，其余类型用通用字段表单。
struct ProxyDetailSheet: View {
    @ObservedObject var model: AppModel
    let name: String
    @Environment(\.dismiss) private var dismiss

    private var proxy: Profile.Proxy? {
        ProfileStore.shared.effective.proxies.first { $0.name == name }
    }

    var body: some View {
        VStack(spacing: 0) {
            sheetHeader("代理", onCancel: { dismiss() }, onConfirm: { dismiss() })
            if let p = proxy {
                switch p.type.lowercased() {
                case "sdp":                  SDPPane(model: model)
                case "wireguard", "wg":      WireGuardPane(model: model, showSheet: .constant(false))
                case "tailscale", "ts":      TailscalePane(model: model, showSheet: .constant(false))
                default:                     GenericProxyEditor(proxy: p)
                }
            } else {
                Text("这个代理已不存在").padding(16)
            }
        }
        .frame(width: 620, height: 600)
    }
}

/// 流式代理的通用字段编辑。字段来自 Profile.Proxy.schema(for:)，
/// 所以新增协议只要补 schema，这里不用动。
struct GenericProxyEditor: View {
    let proxy: Profile.Proxy
    @State private var draft: [String: String] = [:]
    @State private var saved = false
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        let schema = Profile.Proxy.schema(for: proxy.type)
        ScrollView {
            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 8) {
                    Text(proxy.name).font(.system(size: 13, weight: .medium))
                    Text(proxy.type)
                        .font(.system(size: 9))
                        .padding(.horizontal, 5).padding(.vertical, 1)
                        .background(Color.secondary.opacity(0.12))
                        .clipShape(RoundedRectangle(cornerRadius: 3))
                    Spacer()
                }
                ForEach(schema) { field in
                    HStack(spacing: 8) {
                        Text(field.label)
                            .font(.system(size: 10)).foregroundStyle(.secondary)
                            .frame(width: 90, alignment: .leading)
                        TextField(field.hint,
                                  text: Binding(
                                    get: { draft[field.key] ?? proxy.fields[field.key] ?? "" },
                                    set: { draft[field.key] = $0 }
                                  ))
                        .font(.system(size: 11, design: .monospaced))
                        .textFieldStyle(.roundedBorder)
                    }
                }
                HStack {
                    Spacer()
                    Button("保存") { save() }
                        .disabled(draft.isEmpty)
                    if saved {
                        Text("已保存，重启隧道后生效")
                            .font(.system(size: 10)).foregroundStyle(.secondary)
                    }
                }
                .padding(.top, 6)
            }
            .padding(16)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    private func save() {
        var text = ProfileStore.shared.text
        var profile = ProfileYAML.parse(text)
        guard let i = profile.proxies.firstIndex(where: { $0.name == proxy.name }) else { return }
        for (k, v) in draft {
            if v.isEmpty { profile.proxies[i].fields.removeValue(forKey: k) }
            else { profile.proxies[i].fields[k] = v }
        }
        text = ProfileYAML.serialize(profile)
        _ = ProfileStore.shared.replace(text: text)
        draft = [:]
        saved = true
    }
}
