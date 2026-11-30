import SwiftUI

/// 策略页：先列策略组，点进 sheet 再选具体节点。
///
/// 之前每个组把成员直接铺在页面上，组一多就是一大片；而且 select 组的
/// 当前出口混在卡片里，既不好找也不好点。现在一级只显示组卡片 + 当前出口，
/// 点进去选节点，和「代理」页的卡片 → 详情结构一致。
///
/// 卡片造型与 Mipa 的代理组卡片同一套（`glassSurfaceCard()`）。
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
            // 同代理页：玻璃卡片的光晕不能被 ScrollView 边界裁掉。
            .scrollClipDisabled()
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
            // 与 Mipa 的组卡标题行一致：组名 + 「· 类型 · 成员数」小字，
            // 类型不是实心标签。
            HStack(spacing: 8) {
                Text(group.name)
                    .font(.headline)
                    .foregroundStyle(.primary)
                    .lineLimit(1)
                    .truncationMode(.tail)

                Text("· \(group.typeLabel) · \(group.proxies.count)")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.tail)

                Spacer(minLength: 0)

                Image(systemName: "chevron.right")
                    .font(.caption.weight(.bold))
                    .foregroundStyle(GlassCardTintPalette.networkActivityBlue)
            }
            .padding(12)

            OverviewCardSeparator()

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
            .padding(12)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .glassSurfaceCard()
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
        switch group.type.lowercased() {
        case "select":
            let picked = group.proxies.first ?? ""
            return picked.isEmpty ? "没有成员" : picked
        case "fallback":
            return group.proxies.isEmpty ? "没有成员" : "按顺序取第一个健康"
        case "smart":
            return group.proxies.isEmpty ? "没有成员" : "按智能评分自动选"
        default:
            return group.proxies.isEmpty ? "没有成员" : "按延迟自动选"
        }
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
    @State private var smartStats: [String: MergedTunnel.SmartNodeStat] = [:]
    @State private var resettingSmart = false
    @State private var probing = false
    @State private var probed = false
    @State private var pollTimer: Timer?
    /// 缓存当前强制选择：每行都去 MergedTunnel 取锁会让滚动变卡。
    @State private var forced: String = ""
    /// 成员协议类型：建一次表给整张网格用，不能每张卡自己遍历全量节点。
    @State private var types: [String: String] = [:]
    /// 供 ProxyCardGrid 计算列数用的可用宽度。
    @State private var contentWidth: CGFloat = 0

    private var isSelect: Bool { group.type.lowercased() == "select" }
    private var isSmart: Bool { group.type.lowercased() == "smart" }

    /// 自动组（url-test / fallback / smart）实际会选谁。
    private var autoBest: String? {
        guard !isSelect else { return nil }
        if group.type.lowercased() == "fallback" { return group.proxies.first }
        if isSmart, !smartStats.isEmpty {
            let healthy = group.proxies.compactMap { m -> (String, Int)? in
                guard let st = smartStats[m], st.cooldownSec == 0 else { return nil }
                return (m, st.scoreMs)
            }
            if let best = healthy.min(by: { $0.1 < $1.1 })?.0 { return best }
        }
        return group.proxies
            .compactMap { m in latency[m].map { (m, $0) } }
            .min { $0.1 < $1.1 }?.0
    }

    private var selection: String {
        forced.isEmpty ? (group.proxies.first ?? "") : forced
    }

    private func probe() {
        probing = true
        probed = true
        // NE 的 probe 消息只会在全部测完后回一次；测速过程中轮询 latency
        // 快照，让成员卡片一个一个出现结果，而不是最后一次性刷出来。
        pollTimer?.invalidate()
        pollTimer = Timer.scheduledTimer(withTimeInterval: 0.5, repeats: true) { _ in
            MergedTunnel.probeLatencies(measure: false) { partial in
                if !partial.isEmpty { latency = partial }
            }
        }
        MergedTunnel.probeLatencies(measure: true) { result in
            pollTimer?.invalidate()
            pollTimer = nil
            if !result.isEmpty { latency = result }
            if isSmart { loadSmartStats() }
            probing = false
        }
    }

    private func loadSelection() {
        forced = MergedTunnel.shared.selection(for: group.name) ?? ""
    }

    private func loadCached() {
        MergedTunnel.probeLatencies(measure: false) { result in
            if !result.isEmpty { latency = result }
        }
        if isSmart { loadSmartStats() }
    }

    private func loadSmartStats() {
        MergedTunnel.fetchSmartStats { stats in
            smartStats = stats
        }
    }

    private func resetSmartStats() {
        resettingSmart = true
        MergedTunnel.resetSmartStats { _ in
            resettingSmart = false
            loadSmartStats()
        }
    }

    private func isCurrent(_ member: String) -> Bool {
        // 强制选择优先于 select 的第一个成员/url-test 的自动最优；
        // 之前非 select 组只比较 autoBest，导致强制选中后勾仍停在自动节点。
        if !forced.isEmpty { return member == forced }
        return (isSelect && member == selection) || member == autoBest
    }

    /// 成员卡：与代理卡片同一套写法，玻璃直接加在卡片内容上。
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
                if isSmart, let st = smartStats[member] {
                    smartTags(st)
                }
                Spacer(minLength: 0)
                latencyTag(member)
            }
            .padding(6)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        // 选中项单独描一圈强调色：这是「当前出口」的语义标记，不是玻璃的
        // 装饰，材质本身不提供这个信息。其余描边交给玻璃。
        .overlay {
            if current {
                shape.strokeBorder(Color.accentColor.opacity(0.65), lineWidth: 1.5)
            }
        }
        .glassSurfaceCard(cornerRadius: AppCornerRadius.nestedCard)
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

    /// 将内部等效延迟成本（scoreMs，越低越好）换算为直观的 0–100 评分（越高越好）。
    private func displaySmartScore(_ scoreMs: Int) -> Int {
        let clamped = max(0, scoreMs)
        let raw = 100.0 / (1.0 + Double(clamped) / 250.0)
        return min(100, max(0, Int(raw.rounded())))
    }

    private func smartScoreTint(_ score: Int) -> Color {
        if score >= 70 { return GlassCardTintPalette.connectionGreen }
        if score >= 45 { return GlassCardTintPalette.orange }
        return GlassCardTintPalette.red
    }

    @ViewBuilder
    private func smartTags(_ st: MergedTunnel.SmartNodeStat) -> some View {
        if st.cooldownSec > 0 {
            ProxyMetadataTag(text: "冷却 \(st.cooldownSec)s",
                             backgroundColor: GlassCardTintPalette.red,
                             monospacedDigits: true)
        } else if st.samples > 0 {
            let rateTint: Color = st.successRate >= 90
                ? GlassCardTintPalette.connectionGreen
                : (st.successRate >= 70 ? GlassCardTintPalette.orange : GlassCardTintPalette.red)
            let score = displaySmartScore(st.scoreMs)
            ProxyMetadataTag(text: "\(st.successRate)%",
                             backgroundColor: rateTint,
                             monospacedDigits: true)
            ProxyMetadataTag(text: "评分 \(score)",
                             backgroundColor: smartScoreTint(score),
                             monospacedDigits: true)
        }
    }

    var body: some View {
        VStack(spacing: 0) {
            // 不要在这里套 GeometryReader：它会撑满可用空间且不按内容定高，
            // ScrollView 因此拿不到内容总高度，表现就是「滚不动」。
            // 宽度改用 onGeometryChange 读取，布局仍由 VStack 正常撑开。
            ScrollView {
                VStack(alignment: .leading, spacing: 12) {
                    HStack(spacing: 8) {
                        Text(subtitle)
                            .font(.subheadline)
                            .foregroundColor(.secondary)
                        Spacer(minLength: 0)
                        if isSmart {
                            Button(resettingSmart ? "重置中…" : "重置智能统计") {
                                resetSmartStats()
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                            .disabled(resettingSmart)
                        }
                    }

                    ProxyCardGrid(
                        availableWidth: max(0, contentWidth - 32),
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
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .onGeometryChange(for: CGFloat.self) { proxy in
                proxy.size.width
            } action: { width in
                contentWidth = width
            }
            .scrollClipDisabled()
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
        .onDisappear {
            pollTimer?.invalidate()
            pollTimer = nil
        }
        .frame(width: 640, height: 560)
    }

    private var subtitle: String {
        var parts = ["\(group.typeLabel) · \(group.proxies.count) 个成员"]
        if let forced = MergedTunnel.shared.selection(for: group.name), !forced.isEmpty {
            parts.append("强制：\(forced)")
        } else if isSelect, !selection.isEmpty {
            parts.append("当前：\(selection)")
        }
        return parts.joined(separator: " · ")
    }
}
