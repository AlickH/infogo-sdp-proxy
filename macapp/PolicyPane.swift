import SwiftUI

/// 策略页：先列策略组，点进 sheet 再选具体节点。
///
/// 之前每个组把成员直接铺在页面上，组一多就是一大片；而且 select 组的
/// 当前出口混在卡片里，既不好找也不好点。现在一级只显示组卡片 + 当前出口，
/// 点进去选节点，和「代理」页的卡片 → 详情结构一致。
struct PolicyPane: View {
    @ObservedObject var model: AppModel
    @ObservedObject var store = ProfileStore.shared

    @State private var editing: Profile.ProxyGroup?

    var body: some View {
        ScrollView {
            if store.effective.proxyGroups.isEmpty {
                EmptyCardHint(text: "还没有策略组。在配置文件的 proxy-groups 里定义，或用配置面板导入。")
                    .padding(.horizontal, CardMetrics.pageHorizontalPadding)
                    .padding(.vertical, CardMetrics.pageVerticalPadding)
            } else {
                LazyVGrid(columns: cardGridColumns(), spacing: CardMetrics.gridSpacing) {
                    ForEach(store.effective.proxyGroups) { group in
                        groupCard(group)
                    }
                }
                .padding(.horizontal, CardMetrics.pageHorizontalPadding)
                .padding(.vertical, CardMetrics.pageVerticalPadding)
            }
        }
        // 调试快照：由 SnapshotTour 指定要打开的策略组
        .onReceive(SnapshotTour.shared.$policyGroup) { want in
            guard let want else { return }
            editing = store.effective.proxyGroups.first { $0.name == want }
        }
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

    private func groupCard(_ group: Profile.ProxyGroup) -> some View {
        let exit = currentExit(group)
        return SurfaceCard(tint: CardTint.policy) {
            VStack(spacing: 0) {
                HStack(spacing: 8) {
                    Text(group.name)
                        .font(.system(size: 12, weight: .semibold))
                        .lineLimit(1)
                        .truncationMode(.tail)

                    MetadataTag(text: group.type.uppercased(), tint: CardTint.policy)

                    Spacer(minLength: 6)

                    CardChevron(tint: CardTint.policy)
                }
                .padding(CardMetrics.cardPadding)

                CardSeparator()

                HStack(spacing: 8) {
                    Image(systemName: "arrow.right.circle")
                        .font(.system(size: 11))
                        .foregroundStyle(.secondary)

                    Text(exit)
                        .font(.system(size: 11, weight: .medium))
                        .lineLimit(1)
                        .truncationMode(.middle)

                    Spacer(minLength: 6)

                    Text("\(group.proxies.count) 个成员")
                        .font(.system(size: 10))
                        .foregroundStyle(.secondary)
                }
                .padding(CardMetrics.cardPadding)
            }
        }
        .cardInteraction(onTap: { editing = group }, menu: {
            Button("打开…") { editing = group }
        })
    }

    private func currentExit(_ group: Profile.ProxyGroup) -> String {
        if let forced = MergedTunnel.shared.selection(for: group.name), !forced.isEmpty {
            return "强制：\(forced)"
        }
        if group.type.lowercased() == "select" {
            let picked = group.proxies.first ?? ""
            return picked.isEmpty ? "没有成员" : picked
        }
        if group.proxies.isEmpty { return "没有成员" }
        return group.type.lowercased() == "fallback" ? "按顺序取第一个健康" : "按延迟自动选"
    }
}

/// 单个策略组的详情：成员卡片网格，select 组的当前项打勾。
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

    private func loadCached() {
        MergedTunnel.probeLatencies(measure: false) { result in
            if !result.isEmpty { latency = result }
        }
    }

    private func isCurrent(_ member: String) -> Bool {
        (isSelect && member == selection) || member == autoBest
    }

    @State private var types: [String: String] = [:]

    private func memberCard(_ member: String, types: [String: String]) -> some View {
        let current = isCurrent(member)
        return SurfaceCard(tint: CardTint.policy,
                           highlighted: current) {
            VStack(spacing: 0) {
                HStack(spacing: 6) {
                    Text(member)
                        .font(.system(size: 12, weight: .medium))
                        .lineLimit(2)
                        .truncationMode(.tail)

                    Spacer(minLength: 4)

                    if current {
                        Image(systemName: "checkmark.circle.fill")
                            .font(.system(size: 12))
                            .foregroundStyle(Color.accentColor)
                    }
                }
                .padding(CardMetrics.cardPadding)

                CardSeparator()

                HStack(spacing: 6) {
                    if let type = types[member] {
                        MetadataTag(text: type.uppercased(), tint: CardTint.protocolTag)
                    }
                    Spacer(minLength: 4)
                    latencyTag(member)
                }
                .padding(CardMetrics.cardPadding)
            }
        }
        .cardInteraction(onTap: {
            guard isSelect else { return }
            onForce(member)
            forced = member
        }, menu: {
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
        })
    }

    @ViewBuilder
    private func latencyTag(_ member: String) -> some View {
        if let ms = latency[member] {
            MetadataTag(text: "\(ms) ms", tint: latencyTint(ms))
        } else if probed {
            MetadataTag(text: "—")
        }
    }

    private func latencyTint(_ ms: Int) -> Color {
        if ms < 100 { return .green }
        if ms < 300 { return .orange }
        return .red
    }

    var body: some View {
        VStack(spacing: 0) {
            ScrollView {
                VStack(alignment: .leading, spacing: 12) {
                    Text(subtitle)
                        .font(.system(size: 11, weight: .semibold))
                        .foregroundColor(.secondary)

                    LazyVGrid(columns: cardGridColumns(minimumWidth: 220),
                              spacing: CardMetrics.gridSpacing) {
                        ForEach(Array(group.proxies.enumerated()), id: \.element) { _, member in
                            memberCard(member, types: types)
                        }
                    }

                    Text(isSelect
                         ? "点一个成员把它设为该组当前出口；右键可强制或取消强制。"
                         : "\(group.type) 组默认自动选择出口；右键可强制指定某个节点。")
                        .font(.system(size: 10))
                        .foregroundColor(.secondary)
                }
                .padding(CardMetrics.pageVerticalPadding)
                .padding(.horizontal, CardMetrics.pageHorizontalPadding)
            }
        }
        .sheetChrome(confirmTitle: probing ? "测速中…" : "测速",
                     onCancel: onClose,
                     cancelTitle: "关闭",
                     onConfirm: { probe() })
        .onAppear {
            loadSelection()
            loadCached()
            // 成员的协议类型来自展开后的配置；建一次表给整张网格用，
            // 不能每张卡自己遍历一遍全量节点。
            var map: [String: String] = [:]
            for p in ProfileStore.shared.effective.proxies {
                map[p.name] = p.type
            }
            types = map
        }
        .frame(width: 640, height: 560)
    }

    private var subtitle: String {
        var parts = ["\(group.type.uppercased()) · \(group.proxies.count) 个成员"]
        if let forced = MergedTunnel.shared.selection(for: group.name), !forced.isEmpty {
            parts.append("强制：\(forced)")
        } else if isSelect, !selection.isEmpty {
            parts.append("当前：\(selection)")
        }
        return parts.joined(separator: " · ")
    }
}
