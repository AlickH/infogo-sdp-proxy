import SwiftUI

/// 策略页：先列组名，点进 sheet 再选具体节点。
///
/// 之前每个组把成员直接铺在页面上，组一多就是一大片；而且 select 组的
/// 当前出口混在卡片里，既不好找也不好点。现在一级只显示组名 + 当前出口，
/// 点名称进 sheet 选节点，和「代理」页的列表/详情结构一致。
struct PolicyPane: View {
    @ObservedObject var model: AppModel
    @ObservedObject var store = ProfileStore.shared

    @State private var editing: Profile.ProxyGroup?

    var body: some View {
        Form {
            Section {
                if store.effective.proxyGroups.isEmpty {
                    Text("还没有策略组。在配置文件的 proxy-groups 里定义，或用配置面板导入。")
                        .font(.system(size: 11)).foregroundStyle(.secondary)
                } else {
                    ForEach(store.effective.proxyGroups) { group in
                        Button {
                            editing = group
                        } label: {
                            groupRow(group)
                        }
                        .buttonStyle(.plain)
                    }
                }
            } header: {
                Text("策略组")
            } footer: {
                Text("规则引用组名；点名称进入后切换该组的出口节点。")
            }
        }
        .formStyle(.grouped)
        .sheet(item: $editing) { group in
            PolicyGroupSheet(
                group: group,
                onForce: { member in model.setGroupSelection(group.name, member) },
                onClear: {
                    MergedTunnel.shared.setSelection(group: group.name, member: nil)
                    model.applyProfileChange()
                },
                onClose: { editing = nil }
            )
        }
    }

    private func groupRow(_ group: Profile.ProxyGroup) -> some View {
        HStack(spacing: 8) {
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 6) {
                    Text(group.name).font(.system(size: 12, weight: .medium))
                    Text(group.type)
                        .font(.system(size: 9)).foregroundColor(.secondary)
                        .padding(.horizontal, 5).padding(.vertical, 1)
                        .background(Color.secondary.opacity(0.12))
                        .clipShape(RoundedRectangle(cornerRadius: 3))
                }
                Text(currentExit(group))
                    .font(.system(size: 10))
                    .foregroundColor(.secondary)
                    .lineLimit(1)
            }
            Spacer(minLength: 8)
            Image(systemName: "chevron.right")
                .font(.system(size: 10, weight: .semibold))
                .foregroundColor(.secondary)
        }
        .contentShape(Rectangle())
        .padding(.vertical, 2)
    }

    private func currentExit(_ group: Profile.ProxyGroup) -> String {
        if let forced = MergedTunnel.shared.selection(for: group.name), !forced.isEmpty {
            return "强制：\(forced)"
        }
        if group.type.lowercased() == "select" {
            let picked = MergedTunnel.shared.selection(for: group.name)
                ?? group.proxies.first ?? ""
            return picked.isEmpty ? "没有成员" : "当前出口：\(picked)"
        }
        if group.proxies.isEmpty { return "没有成员" }
        return "\(group.proxies.count) 个成员 · \(group.type.lowercased() == "fallback" ? "按顺序取第一个健康" : "按延迟自动选")"
    }
}

/// 单个策略组的详情：成员列表，select 组的当前项打勾。
struct PolicyGroupSheet: View {
    // 不观察 AppModel：它每秒都在发布状态变化，观测会让整张 154 行的
    // 列表跟着重绘，滚动明显发卡。这里只要两个动作闭包。
    let group: Profile.ProxyGroup
    var onForce: (String) -> Void
    var onClear: () -> Void
    var onClose: () -> Void

    @State private var latency: [String: Int] = [:]
    @State private var probing = false
    @State private var probed = false
    /// 缓存当前强制选择：每行都去 MergedTunnel 取锁会让滚动变卡。
    @State private var forced: String = ""

    private var isSelect: Bool { group.type.lowercased() == "select" }

    /// 自动组（url-test / fallback）实际会选谁：有测速结果时取最快的一个。
    private var autoBest: String? {
        guard !isSelect else { return nil }
        if group.type.lowercased() == "fallback" { return group.proxies.first }
        return group.proxies
            .compactMap { m in latency[m].map { (m, $0) } }
            .min { $0.1 < $1.1 }?.0
    }
    private var selection: String {
        forced.isEmpty ? (group.proxies.first ?? "") : forced
    }

    private func probe() {
        probing = true
        MergedTunnel.probeLatencies(measure: true) { result in
            latency = result
            probing = false
            probed = true
        }
    }

    private func loadSelection() {
        forced = MergedTunnel.shared.selection(for: group.name) ?? ""
    }

    private func memberRow(_ member: String) -> some View {
        HStack(spacing: 8) {
            Text(member).font(.system(size: 12))
            Spacer()
            if let ms = latency[member] {
                Text("\(ms) ms")
                    .font(.system(size: 10, design: .monospaced))
                    .foregroundColor(.secondary)
            } else if probed {
                Text("—")
                    .font(.system(size: 10, design: .monospaced))
                    .foregroundColor(.secondary)
            }
            if (isSelect && member == selection) || member == autoBest {
                Image(systemName: "checkmark")
                    .font(.system(size: 11, weight: .semibold))
                    .foregroundColor(.accentColor)
            }
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 7)
        .contentShape(Rectangle())
        .onTapGesture {
            guard isSelect else { return }
            onForce(member)
            forced = member
        }
        .contextMenu {
            if member != selection {
                Button("强制使用「\(member)」") {
                    onForce(member)
                    forced = member
                }
            }
            if !selection.isEmpty {
                Button("取消强制选择") {
                    onClear()
                    forced = ""
                }
            }
        }
    }

    private func loadCached() {
        MergedTunnel.probeLatencies(measure: false) { result in
            if !result.isEmpty { latency = result }
        }
    }

    var body: some View {
        // ScrollView + LazyVStack：只渲染可见行（154 个成员也不卡），
        // 同时保留 Form(.grouped) 那种圆角白卡外观。
        ScrollView {
            VStack(alignment: .leading, spacing: 8) {
                Text("\(group.name) · \(group.proxies.count) 个成员")
                    .font(.system(size: 11, weight: .semibold))
                    .foregroundColor(.secondary)
                    .padding(.horizontal, 4)

                LazyVStack(spacing: 0) {
                    ForEach(Array(group.proxies.enumerated()), id: \.element) { idx, member in
                        memberRow(member)
                        if idx != group.proxies.count - 1 {
                            Divider().padding(.leading, 12)
                        }
                    }
                }
                .background(Color(nsColor: .controlBackgroundColor))
                .clipShape(RoundedRectangle(cornerRadius: 10))

                Text(isSelect
                     ? "点一个成员把它设为该组当前出口；右键可强制或取消强制。"
                     : "\(group.type) 组默认自动选择出口；右键可强制指定某个节点。")
                    .font(.system(size: 10))
                    .foregroundColor(.secondary)
                    .padding(.horizontal, 4)
            }
            .padding(14)
        }
        .sheetChrome(confirmTitle: probing ? "测速中…" : "测速",
                     onCancel: onClose,
                     cancelTitle: "关闭",
                     onConfirm: { probe() })
        .onAppear {
            loadSelection()
            loadCached()
        }
        .frame(width: 460, height: 480)
    }
}
