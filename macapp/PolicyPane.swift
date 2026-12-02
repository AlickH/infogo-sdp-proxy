import SwiftUI

/// 策略页：先列策略组，点进 sheet 再选具体节点。
///
/// 之前每个组把成员直接铺在页面上，组一多就是一大片；而且 select 组的
/// 当前出口混在卡片里，既不好找也不好点。现在一级只显示组卡片 + 当前出口，
/// 点进去选节点，和「代理」页的卡片 → 详情结构一致。
///
/// 卡片造型与代理页同一套（`MetricTileCard`）：当前出口是卡片的主标题，
/// 组类型与成员数在右上角，组名放在底部说明行。
struct PolicyPane: View {
    @ObservedObject var model: AppModel
    @ObservedObject var store = ProfileStore.shared

    @State private var editing: Profile.ProxyGroup?
    @State private var foldedSections: Set<String> = []
    @State private var latency: [String: Int] = [:]
    @State private var smartStats: [String: MergedTunnel.SmartNodeStat] = [:]

    private let minimumCardWidth: CGFloat = 210

    private struct GroupSection: Identifiable {
        let id: String
        let title: String
        let groups: [Profile.ProxyGroup]
    }

    private func groupSections(from groups: [Profile.ProxyGroup]) -> [GroupSection] {
        let hasCategories = groups.contains { !$0.category.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }
        if !hasCategories {
            return [GroupSection(id: "__default__", title: "策略组", groups: groups)]
        }
        var out: [GroupSection] = []
        let uncategorized = groups.filter { $0.category.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }
        if !uncategorized.isEmpty {
            out.append(GroupSection(id: "__default__", title: "策略组", groups: uncategorized))
        }
        var seen = Set<String>()
        for g in groups {
            let cat = g.category.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !cat.isEmpty, seen.insert(cat).inserted else { continue }
            let members = groups.filter { $0.category.trimmingCharacters(in: .whitespacesAndNewlines) == cat }
            out.append(GroupSection(id: cat, title: cat, groups: members))
        }
        return out
    }

    var body: some View {
        let visibleGroups = store.effective.proxyGroups.filter { !$0.hidden }
        let sections = groupSections(from: visibleGroups)
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                if visibleGroups.isEmpty {
                    VStack(alignment: .leading, spacing: 12) {
                        TileSectionHeader(title: "策略组", count: 0) {}
                        Text("还没有策略组。在配置文件的 proxy-groups 里定义，或用配置面板导入。")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                            .padding(.vertical, 8)
                    }
                } else {
                    ForEach(sections) { section in
                        let isFolded = foldedSections.contains(section.id)
                        VStack(alignment: .leading, spacing: 12) {
                            TileSectionHeader(title: section.title, count: section.groups.count) {
                                TileFoldButton(folded: isFolded) {
                                    withAnimation(.easeInOut(duration: 0.2)) {
                                        if isFolded {
                                            foldedSections.remove(section.id)
                                        } else {
                                            foldedSections.insert(section.id)
                                        }
                                    }
                                }
                            }

                            TileFlow(minimumCardWidth: minimumCardWidth, folded: isFolded) {
                                ForEach(section.groups) { group in
                                    groupCard(group)
                                }
                            }
                        }
                    }
                }
            }
            .padding(.vertical, 16)
            .padding(.horizontal, AppPageLayout.horizontalPadding)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        // 同代理页：玻璃卡片的光晕不能被 ScrollView 边界裁掉。
        .scrollClipDisabled()
        // 调试快照：由 SnapshotTour 指定要打开的策略组
        .onReceive(SnapshotTour.shared.$policyGroup) { want in
            guard let want else { return }
            editing = store.effective.proxyGroups.first { $0.name == want }
        }
        // 调试快照：折叠态
        .onReceive(SnapshotTour.shared.$policyFold) { want in
            guard let want else { return }
            if want {
                foldedSections = Set(sections.map(\.id))
            } else {
                foldedSections.removeAll()
            }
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
        .onAppear {
            refreshStats()
        }
        .onChange(of: editing?.name) { _, newValue in
            if newValue == nil {
                refreshStats()
            }
        }
    }

    private func refreshStats() {
        MergedTunnel.probeLatencies(measure: false) { result in
            if !result.isEmpty { latency = result }
        }
        MergedTunnel.fetchSmartStats { stats in
            smartStats = stats
        }
    }

    private func groupCard(_ group: Profile.ProxyGroup) -> some View {
        let exit = currentExit(group)
        return MetricTileCard(
            icon: iconFor(group),
            gradient: gradientFor(group),
            title: group.name,
            topTrailing: {
                MetricTileUnitText(text: "\(groupTypeTitle(group.type)) · \(group.proxies.count)")
            },
            bottomLeading: {
                MetricTileCaptionText(text: exit)
            },
            bottomTrailing: {
                TileDisclosureArrow()
            }
        )
        .contentShape(RoundedRectangle(cornerRadius: AppCornerRadius.tile, style: .continuous))
        .onTapGesture { editing = group }
        .contextMenu {
            Button("打开…") { editing = group }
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

    private func iconFor(_ group: Profile.ProxyGroup) -> String {
        if !group.icon.isEmpty { return group.icon }
        switch group.type.lowercased() {
        case "select": return "hand.tap"
        case "url-test": return "bolt.fill"
        case "fallback": return "arrow.down.forward.circle"
        case "smart": return "sparkles"
        case "load-balance": return "arrow.left.arrow.right"
        default: return "arrow.triangle.branch"
        }
    }

    /// 组类型决定卡片颜色：select 蓝、url-test 绿、fallback 橙、smart 青、load-balance 蓝。
    private func gradientFor(_ group: Profile.ProxyGroup) -> LinearGradient {
        switch group.type.lowercased() {
        case "select": return MetricTileGradient.blue
        case "url-test": return MetricTileGradient.green
        case "fallback": return MetricTileGradient.orange
        case "smart": return MetricTileGradient.teal
        default: return MetricTileGradient.blue
        }
    }

    private func currentExit(_ group: Profile.ProxyGroup) -> String {
        let isForcedNonSelect = (group.type.lowercased() != "select")
            && !(MergedTunnel.shared.selection(for: group.name) ?? "").isEmpty
        guard let picked = rawSelectedMember(of: group) else { return "没有成员" }
        let leaf = resolveLeafNode(startingFrom: picked, visited: [group.name.lowercased()])
        let label = leaf.map { "\(picked) · \($0)" } ?? picked
        return isForcedNonSelect ? "强制：\(label)" : label
    }

    private func rawSelectedMember(of group: Profile.ProxyGroup) -> String? {
        if let forced = MergedTunnel.shared.selection(for: group.name), !forced.isEmpty {
            return forced
        }
        guard !group.proxies.isEmpty else { return nil }
        switch group.type.lowercased() {
        case "select":
            return group.proxies.first
        case "fallback":
            let healthy = group.proxies.first { m in
                (smartStats[m]?.cooldownSec ?? 0) == 0
            }
            return healthy ?? group.proxies.first
        case "smart":
            if !smartStats.isEmpty {
                let healthy = group.proxies.compactMap { m -> (String, Int)? in
                    guard let st = smartStats[m], st.cooldownSec == 0 else { return nil }
                    return (m, st.scoreMs)
                }
                if let best = healthy.min(by: { $0.1 < $1.1 })?.0 {
                    return best
                }
            }
            if let bestByLat = group.proxies
                .compactMap({ m in latency[m].map { (m, $0) } })
                .min(by: { $0.1 < $1.1 })?.0 {
                return bestByLat
            }
            return group.proxies.first
        case "url-test":
            if let best = group.proxies
                .compactMap({ m in latency[m].map { (m, $0) } })
                .min(by: { $0.1 < $1.1 })?.0 {
                return best
            }
            return group.proxies.first
        default:
            return group.proxies.first
        }
    }

    private func resolveLeafNode(startingFrom member: String, visited: Set<String>) -> String? {
        let key = member.lowercased()
        guard !visited.contains(key),
              let subGroup = store.effective.proxyGroups.first(where: {
                  $0.name.caseInsensitiveCompare(member) == .orderedSame
              }),
              let next = rawSelectedMember(of: subGroup) else {
            return nil
        }
        return resolveLeafNode(startingFrom: next, visited: visited.union([key])) ?? next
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
    @State private var subGroupNames: Set<String> = []
    @State private var sortByLatency = false
    @State private var hideUnavailable = false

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

    private var displayedMembers: [String] {
        var list = group.proxies
        if hideUnavailable {
            list = list.filter { member in
                if isCurrent(member) { return true }
                if member == "DIRECT" || member == "REJECT" { return true }
                return latency[member] != nil
            }
        }
        if sortByLatency {
            list.sort { a, b in
                let la = latency[a] ?? Int.max
                let lb = latency[b] ?? Int.max
                if la != lb { return la < lb }
                return false
            }
        }
        return list
    }

    private var probeTargetPolicies: [String] {
        let groupsByName = Dictionary(
            ProfileStore.shared.effective.proxyGroups.map { ($0.name.lowercased(), $0) },
            uniquingKeysWith: { first, _ in first }
        )
        var visited = Set<String>()
        var result: [String] = []
        var seenLeaf = Set<String>()

        func collect(_ members: [String]) {
            for m in members {
                let upper = m.uppercased()
                if upper == "DIRECT" || upper == "REJECT" { continue }
                let key = m.lowercased()
                if let sub = groupsByName[key] {
                    if visited.insert(key).inserted {
                        collect(sub.proxies)
                    }
                } else if seenLeaf.insert(m).inserted {
                    result.append(m)
                }
            }
        }
        visited.insert(group.name.lowercased())
        collect(group.proxies)
        return result
    }

    private func probe() {
        let previous = latency
        latency.removeAll()
        probing = true
        probed = true
        // NE 的 probe 消息只会在全部测完后回一次；测速过程中轮询 latency
        // 快照，让成员卡片一个一个出现结果，而不是最后一次性刷出来。
        pollTimer?.invalidate()
        pollTimer = Timer.scheduledTimer(withTimeInterval: 0.5, repeats: true) { _ in
            MergedTunnel.probeLatencies(measure: false) { partial in
                let changed = partial.filter { previous[$0.key] != $0.value }
                if !changed.isEmpty {
                    for (k, v) in changed {
                        latency[k] = v
                    }
                }
            }
        }
        MergedTunnel.probeLatencies(measure: true, policies: probeTargetPolicies) { result in
            pollTimer?.invalidate()
            pollTimer = nil
            latency = result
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

    /// 成员卡：与代理页/策略页一致的渐变色瓦片样式。
    private func memberCard(_ member: String) -> some View {
        let current = isCurrent(member)
        let shape = RoundedRectangle(cornerRadius: AppCornerRadius.tile, style: .continuous)
        return MetricTileCard(
            icon: memberIcon(member),
            gradient: memberGradient(member, selected: current),
            title: member,
            topTrailing: {
                if let ms = latency[member] {
                    MetricTileUnitText(text: "\(ms) ms")
                } else if probing {
                    ProbingDotsText()
                } else if probed {
                    MetricTileUnitText(text: "—")
                }
            },
            bottomLeading: {
                MetricTileCaptionText(text: memberSubtitle(member))
            },
            bottomTrailing: {
                if current {
                    Image(systemName: "checkmark.circle.fill")
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundStyle(.white)
                }
            }
        )
        .overlay {
            if current {
                shape.strokeBorder(.white.opacity(0.65), lineWidth: 1.5)
            }
        }
        .contentShape(shape)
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

    private func memberIcon(_ member: String) -> String {
        switch member.uppercased() {
        case "DIRECT": return "arrow.up.right.circle"
        case "REJECT": return "hand.raised"
        default:
            return subGroupNames.contains(member) ? "arrow.down.circle" : "network"
        }
    }

    private func memberGradient(_ member: String, selected: Bool) -> LinearGradient {
        let kind: ProxyFamily?
        switch member.uppercased() {
        case "DIRECT":
            kind = .vpn
        case "REJECT":
            kind = .other
        default:
            if subGroupNames.contains(member) {
                kind = .other
            } else if let type = types[member] {
                kind = ProxyFamily.of(type)
            } else {
                kind = .standard
            }
        }
        switch kind {
        case .standard, .none:
            return selected
                ? LinearGradient(colors: [Color(red: 0.07, green: 0.40, blue: 0.78),
                                          Color(red: 0.02, green: 0.28, blue: 0.68)],
                                 startPoint: .top, endPoint: .bottom)
                : MetricTileGradient.blue
        case .community:
            return selected
                ? LinearGradient(colors: [Color(red: 0.07, green: 0.48, blue: 0.50),
                                          Color(red: 0.02, green: 0.36, blue: 0.40)],
                                 startPoint: .top, endPoint: .bottom)
                : MetricTileGradient.teal
        case .vpn:
            return selected
                ? LinearGradient(colors: [Color(red: 0.14, green: 0.54, blue: 0.26),
                                          Color(red: 0.07, green: 0.42, blue: 0.16)],
                                 startPoint: .top, endPoint: .bottom)
                : MetricTileGradient.green
        case .other:
            return selected
                ? LinearGradient(colors: [Color(red: 0.78, green: 0.42, blue: 0.10),
                                          Color(red: 0.68, green: 0.28, blue: 0.03)],
                                 startPoint: .top, endPoint: .bottom)
                : MetricTileGradient.orange
        }
    }

    private func memberSubtitle(_ member: String) -> String {
        var parts: [String] = []
        switch member.uppercased() {
        case "DIRECT": parts.append("直连")
        case "REJECT": parts.append("拒绝")
        default:
            if subGroupNames.contains(member) {
                parts.append("代理组")
            } else if let type = types[member] {
                parts.append(type.uppercased())
            } else {
                parts.append("节点")
            }
        }
        if isSmart, let st = smartStats[member] {
            if st.cooldownSec > 0 {
                parts.append("冷却 \(st.cooldownSec)s")
            } else if st.samples > 0 {
                let score = displaySmartScore(st.scoreMs)
                parts.append("\(st.successRate)% · 评分 \(score)")
            }
        }
        return parts.joined(separator: " · ")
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
            VStack(alignment: .leading, spacing: 8) {
                HStack(alignment: .firstTextBaseline, spacing: 8) {
                    Text(group.name)
                        .font(.headline)
                        .lineLimit(1)
                    Spacer(minLength: 0)
                    Text("\(groupTypeChinese) · \(group.proxies.count) 个成员")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }

                HStack(spacing: 8) {
                    Button {
                        sortByLatency.toggle()
                    } label: {
                        Label("按延迟排序", systemImage: "arrow.up.arrow.down")
                    }
                    .buttonStyle(.bordered)
                    .tint(sortByLatency ? .accentColor : nil)
                    .controlSize(.small)

                    Button {
                        hideUnavailable.toggle()
                    } label: {
                        Label("仅显示可用", systemImage: "line.3.horizontal.decrease.circle")
                    }
                    .buttonStyle(.bordered)
                    .tint(hideUnavailable ? .accentColor : nil)
                    .controlSize(.small)

                    Spacer(minLength: 0)

                    if isSmart {
                        Button {
                            resetSmartStats()
                        } label: {
                            Label(resettingSmart ? "重置中…" : "重置智能统计",
                                  systemImage: "arrow.counterclockwise")
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                        .disabled(resettingSmart)
                    }
                }
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 10)

            Divider()

            // 不要在这里套 GeometryReader：它会撑满可用空间且不按内容定高，
            // ScrollView 因此拿不到内容总高度，表现就是「滚不动」。
            ScrollView {
                VStack(alignment: .leading, spacing: 12) {
                    let visibleMembers = displayedMembers
                    TileFlow(minimumCardWidth: 200, folded: false) {
                        ForEach(Array(visibleMembers.enumerated()), id: \.element) { _, member in
                            memberCard(member)
                        }
                    }

                    Text(isSelect
                         ? "点一个成员把它设为该组当前出口；右键可强制或取消强制。"
                         : "\(groupTypeChinese)组默认自动选择出口；右键可强制指定某个节点。")
                        .font(.footnote)
                        .foregroundColor(.secondary)
                }
                .padding(.vertical, 16)
                .padding(.horizontal, 16)
                .frame(maxWidth: .infinity, alignment: .leading)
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
            subGroupNames = Set(ProfileStore.shared.effective.proxyGroups.map(\.name))
        }
        .onDisappear {
            pollTimer?.invalidate()
            pollTimer = nil
        }
        .frame(width: 480, height: 460)
    }

    private var groupTypeChinese: String {
        switch group.type.lowercased() {
        case "select": return "手动选择"
        case "url-test": return "自动测速"
        case "fallback": return "故障转移"
        case "smart": return "智能选优"
        case "load-balance": return "负载均衡"
        default: return group.type.uppercased()
        }
    }
}

private struct ProbingDotsText: View {
    var body: some View {
        TimelineView(.periodic(from: .now, by: 0.35)) { context in
            let step = Int(context.date.timeIntervalSinceReferenceDate / 0.35) % 3 + 1
            MetricTileUnitText(text: String(repeating: ".", count: step))
        }
    }
}
