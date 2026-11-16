import SwiftUI

/// 策略页：先列策略组，点进 sheet 再选具体节点。
///
/// 之前每个组把成员直接铺在页面上，组一多就是一大片；而且 select 组的
/// 当前出口混在卡片里，既不好找也不好点。现在一级只显示组卡片 + 当前出口，
/// 点进去选节点，和「代理」页的卡片 → 详情结构一致。
///
/// 卡片造型与 Mipa 的代理组卡片同一套（`proxySurfaceCard()`），强调色用
/// `networkActivityBlue`：策略组是「规则引用时走哪个」，与代理的橙色区分开。
struct PolicyPane: View {
    @ObservedObject var model: AppModel
    @ObservedObject var store = ProfileStore.shared

    @State private var editing: Profile.ProxyGroup?

    private let minimumCardWidth: CGFloat = 300

    var body: some View {
        GeometryReader { proxy in
            ScrollView {
                let contentWidth = max(0, proxy.size.width - AppPageLayout.horizontalPadding * 2)
                if store.effective.proxyGroups.isEmpty {
                    Text("还没有策略组。在配置文件的 proxy-groups 里定义，或用配置面板导入。")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(.vertical, 16)
                        .padding(.horizontal, AppPageLayout.horizontalPadding)
                } else {
                    ProxyCardGrid(
                        availableWidth: contentWidth,
                        minimumCardWidth: minimumCardWidth,
                        itemCount: store.effective.proxyGroups.count,
                        contentHorizontalPadding: AppPageLayout.horizontalPadding
                    ) {
                        ForEach(store.effective.proxyGroups) { group in
                            groupCard(group)
                        }
                    }
                }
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
        return VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 8) {
                Text(group.name)
                    .font(.headline)
                    .foregroundStyle(.primary)
                    .lineLimit(1)
                    .truncationMode(.tail)

                ProxyMetadataTag(text: group.type.uppercased(),
                                 backgroundColor: GlassCardTintPalette.networkActivityBlue)

                Spacer(minLength: 0)

                Image(systemName: "chevron.right")
                    .font(.caption.weight(.bold))
                    .foregroundStyle(GlassCardTintPalette.networkActivityBlue)
            }
            .padding(12)

            OverviewCardSeparator()

            VStack(alignment: .leading, spacing: 6) {
                HStack(spacing: 4) {
                    Image(systemName: "arrow.right.circle")
                        .foregroundStyle(.secondary)
                    Text(exit)
                        .font(.subheadline.weight(.medium))
                        .foregroundStyle(.primary)
                        .lineLimit(1)
                        .truncationMode(.tail)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }

                HStack {
                    Spacer(minLength: 0)
                    Text("\(group.proxies.count) 个成员")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
            .padding(12)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .proxySurfaceCard()
        .contentShape(RoundedRectangle(cornerRadius: AppCornerRadius.card, style: .continuous))
        .onTapGesture { editing = group }
        .contextMenu {
            Button("打开…") { editing = group }
        }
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
    /// 成员协议类型：建一次表给整张网格用，不能每张卡自己遍历全量节点。
    @State private var types: [String: String] = [:]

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

    /// 成员卡：复用代理选项卡的尺寸（嵌套圆角 18），选中态换描边色。
    private func memberCard(_ member: String) -> some View {
        let current = isCurrent(member)
        let shape = RoundedRectangle(cornerRadius: AppCornerRadius.nestedCard, style: .continuous)
        return VStack(alignment: .leading, spacing: 0) {
            HStack(alignment: .top, spacing: 6) {
                Text(member)
                    .font(.subheadline.weight(.medium))
                    .foregroundStyle(.primary)
                    .lineLimit(2)
                    .truncationMode(.tail)
                    .frame(maxWidth: .infinity, alignment: .leading)

                if current {
                    Image(systemName: "checkmark.circle.fill")
                        .font(.subheadline)
                        .foregroundStyle(Color.accentColor)
                }
            }
            .frame(minHeight: 40, alignment: .topLeading)
            .padding(6)

            OverviewCardSeparator()

            HStack(spacing: 6) {
                if let type = types[member] {
                    ProxyMetadataTag(text: type.uppercased(),
                                     backgroundColor: GlassCardTintPalette.networkActivityBlue)
                }
                Spacer(minLength: 0)
                latencyTag(member)
            }
            .padding(6)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .background {
            Color.clear
                .appGlassCardBackgroundTint(GlassCardTintPalette.networkActivityBlue, in: shape)
        }
        .overlay {
            shape.strokeBorder(current ? Color.accentColor.opacity(0.65) : Color.white.opacity(0.12),
                               lineWidth: current ? 1.5 : 1)
        }
        .clipShape(shape)
        .contentShape(shape)
        .onTapGesture {
            guard isSelect else { return }
            onForce(member)
            forced = member
        }
        // 每次重绘都要层叠嵌套表格里的玻璃，逐个视图建 modifier 是一致的；
        // 数量多时由网格的惰性容器负责，不会一次全建。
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

    @ViewBuilder
    private func latencyTag(_ member: String) -> some View {
        if let ms = latency[member] {
            ProxyMetadataTag(text: "\(ms) ms",
                             backgroundColor: latencyTint(ms),
                             monospacedDigits: true)
        } else if probed {
            ProxyMetadataTag(text: "—", backgroundColor: GlassCardTintPalette.gray)
        }
    }

    private func latencyTint(_ ms: Int) -> Color {
        if ms < 100 { return GlassCardTintPalette.connectionGreen }
        if ms < 300 { return GlassCardTintPalette.orange }
        return GlassCardTintPalette.red
    }

    var body: some View {
        VStack(spacing: 0) {
            ScrollView {
                GeometryReader { proxy in
                    let contentWidth = max(0, proxy.size.width - 32)
                    VStack(alignment: .leading, spacing: 12) {
                        Text(subtitle)
                            .font(.subheadline)
                            .foregroundColor(.secondary)

                        ProxyCardGrid(
                            availableWidth: contentWidth,
                            minimumCardWidth: 220,
                            itemCount: group.proxies.count,
                            contentHorizontalPadding: 0
                        ) {
                            ForEach(Array(group.proxies.enumerated()), id: \.element) { _, member in
                                memberCard(member)
                            }
                        }
                        .padding(.vertical, -16)

                        Text(isSelect
                             ? "点一个成员把它设为该组当前出口；右键可强制或取消强制。"
                             : "\(group.type) 组默认自动选择出口；右键可强制指定某个节点。")
                            .font(.footnote)
                            .foregroundColor(.secondary)
                    }
                    .padding(.vertical, 16)
                    .padding(.horizontal, 16)
                }
            }
        }
        .sheetChrome(confirmTitle: probing ? "测速中…" : "测速",
                     onCancel: onClose,
                     cancelTitle: "关闭",
                     onConfirm: { probe() })
        .onAppear {
            loadSelection()
            loadCached()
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
