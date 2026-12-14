import SwiftUI
import FlameShared
import AppKit

/// 规则页：分流规则的列表与编辑。
///
/// 数据直接读写配置档案的 `rules`（Clash 格式的 `TYPE,值,策略`），
/// 与「配置」面板是同一份数据——不存在两套独立的规则存储。
///
/// 与「最近请求」同一种形态：整页由 `Table` 承载，列头、行复用、列的显隐
/// 与顺序都交给系统表格。订阅规则可能上百条，两段式卡片一行占两行高度，
/// 扫读「类型 / 策略 / 命中」时不如按列对齐来得快。
struct RulesPane: View {
    @ObservedObject var store = ProfileStore.shared
    /// 只观察「出站模式」这项状态。用 `MergedVPN` 而不是整个 `AppModel`：
    /// `AppModel` 被 WireGuard / Tailscale 的 2 秒轮询无条件转发，规则页
    /// 若观察它，表格会按那个节奏整页重建。`MergedVPN` 只在值真变时发布。
    @ObservedObject private var vpn = MergedVPN.shared
    // 命中计数不在这里持有：它是 `RuleHitCounter.shared`，只有显示计数的
    // 单元格观察它。页面若在 body 里读到计数对象，3 秒一次的刷新就会把
    // 整张表重建。

    @State private var search = ""
    @State private var searchOpen = false
    @State private var editing: RuleDraft?
    /// 订阅配置里的规则：刷新会被整份覆盖，只能查看不能改。
    @State private var viewing: String?
    @State private var ruleSelection = Set<RuleRow.ID>()
    @State private var cachedRows: [RuleRow] = []
    @State private var cachedDisplayedRows: [RuleRow] = []
    @State private var rowsVersion: UInt64 = 0
    /// 列的显示与顺序，持久化到 UserDefaults（关窗重开与重启均保留）。
    private static let ruleColumnsKey = "flame.rules.columnCustomization"
    @State private var ruleColumns = TableCustomizationStorage.load(
        RuleRow.self, key: RulesPane.ruleColumnsKey
    )

    private var ruleColumnsBinding: Binding<TableColumnCustomization<RuleRow>> {
        Binding(
            get: { ruleColumns },
            set: { newValue in
                ruleColumns = newValue
                TableCustomizationStorage.save(newValue, key: Self.ruleColumnsKey)
            }
        )
    }

    /// 判断一条规则能不能就地编辑：订阅档案里的规则由远端维护；扩展来的
    /// 规则要改请去「扩展」页，不在这里改写主配置。
    private func isEditableRule(_ line: String) -> Bool {
        !store.activeIsSubscription && !store.isAddonRule(line)
    }

    private var rules: [String] { store.mergedRules }

    private var rulePolicyChoices: RulePolicyChoices {
        RulePolicyChoices.current(from: store)
    }

    /// 全局模式当前生效出口，口径与 `AppModel.effectiveGlobalProxyTarget` 相同。
    private var effectiveGlobalProxyTarget: String? {
        let explicit = vpn.globalProxy.trimmingCharacters(in: .whitespaces)
        if let resolved = store.effective.resolvedOutbound(named: explicit) {
            return resolved
        }
        return store.effective.defaultGlobalProxyTarget
    }

    var body: some View {
        VStack(spacing: 0) {
            if vpn.routingMode != .rule {
                routingModeBanner
            }
            rulesTable
            footer
        }
        .searchable(text: $search,
                    isPresented: $searchOpen,
                    placement: .toolbar,
                    prompt: Text("搜索规则 / 类型 / 策略"))
        // 计数存在 NE 里，页面上要能看到它在涨：进页面拉一次，之后每 3 秒
        // 刷新一次。刷新只写 RuleHitCounter，不重建本视图。
        .onAppear {
            RuleHitCounter.shared.start()
            rebuildRows()
        }
        .onChange(of: store.mergedRules) { _, _ in rebuildRows() }
        .onChange(of: store.activeID) { _, _ in rebuildRows() }
        .onChange(of: search) { _, _ in updateDisplayedRows() }
        .onDisappear {
            RuleHitCounter.shared.stop()
            search = ""
            searchOpen = false
        }
        // 收起搜索就清空关键字，否则框收起了过滤还在悄悄生效。
        .onChange(of: searchOpen) { _, open in
            if !open { search = "" }
        }
        .onReceive(NotificationCenter.default.publisher(for: .ruleResetHits)) { _ in
            RuleHitCounter.shared.reset()
        }
        .onReceive(NotificationCenter.default.publisher(for: .ruleAdd)) { _ in
            var d = RuleDraft()
            d.type = "DOMAIN-SUFFIX"
            d.policy = rulePolicyChoices.builtins.first ?? "DIRECT"
            editing = d
        }
        .sheet(item: Binding(
            get: { viewing.map(RuleViewBox.init) },
            set: { viewing = $0?.line }
        )) { box in
            Form {
                Section("订阅内容") {
                    Text(box.line)
                        .font(.system(size: 11, design: .monospaced))
                        .textSelection(.enabled)
                }
                Section {
                    Text("这条规则来自订阅配置，刷新订阅会整份覆盖，因此不能在这里编辑或删除。要改请改订阅源，或切换到本地配置。")
                        .font(.system(size: 10))
                        .foregroundStyle(.secondary)
                }
            }
            .formStyle(.grouped)
            .sheetChrome(confirmTitle: "完成",
                         onCancel: { viewing = nil },
                         cancelTitle: "关闭")
            .frame(width: 460, height: 260)
        }
        .sheet(item: $editing) { draft in
            RuleEditSheet(
                draft: draft,
                policyChoices: rulePolicyChoices,
                onSave: { saved in
                    apply(saved, at: draft.index)
                    editing = nil
                },
                onCancel: { editing = nil }
            )
        }
    }

    // MARK: - 顶部

    /// 非规则模式下，表格里的规则不参与分流——顶栏说明现状并给一键切回。
    private var routingModeBanner: some View {
        HStack(spacing: 10) {
            Image(systemName: vpn.routingMode.symbol)
                .foregroundStyle(.orange)
            Text(vpn.routingMode == .direct
                 ? "当前为直接连接模式，以下分流规则暂不生效"
                 : "当前为全局代理模式（\(effectiveGlobalProxyTarget ?? "自动")），以下分流规则暂不生效")
                .font(.system(size: 11))
                .foregroundStyle(.secondary)
            Spacer(minLength: 8)
            Button("切回规则模式") {
                vpn.setRoutingMode(.rule)
            }
            .controlSize(.small)
        }
        .padding(.horizontal, 20)
        .padding(.vertical, 8)
        .background(Color(nsColor: .underPageBackgroundColor))
    }

    /// 表格底部的一行说明。规则表不提供按列排序：匹配顺序就是优先级，
    /// 重排展示会让人误以为规则也跟着换序；顺序只能靠拖动本地规则来改。
    private var footer: some View {
        HStack(spacing: 0) {
            Text("按顺序匹配，首条命中。拖动本地规则可调整优先级；MATCH 是兜底。")
                .font(.footnote)
                .foregroundStyle(.secondary)
            Spacer(minLength: 0)
        }
        .padding(.horizontal, 20)
        .padding(.vertical, 8)
    }

    private func emptyState(title: String, detail: String) -> some View {
        VStack(spacing: 8) {
            Spacer()
            Image(systemName: "list.bullet.rectangle")
                .font(.system(size: 28))
                .foregroundStyle(.tertiary)
            Text(title)
                .font(.callout)
                .foregroundStyle(.secondary)
            Text(detail)
                .font(.caption)
                .foregroundStyle(.tertiary)
            Spacer()
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    // MARK: - 规则表

    @ViewBuilder
    private var rulesTable: some View {
        let rows = cachedDisplayedRows
        if rows.isEmpty {
            emptyState(title: search.isEmpty ? "暂无规则" : "没有匹配的规则",
                       detail: search.isEmpty ? "当前没有分流规则，所有流量将按默认出口处理"
                                              : "换个关键字再试")
        } else {
            Table(of: RuleRow.self,
                  selection: $ruleSelection,
                  columnCustomization: ruleColumnsBinding) {
                TableColumn("启用") { row in
                    Toggle("", isOn: Binding(
                        get: { row.isEnabled },
                        set: { setRuleEnabled($0, at: row.id) }
                    ))
                    .toggleStyle(.switch)
                    .controlSize(.mini)
                    .labelsHidden()
                    .disabled(!row.isLocal || row.isMatch)
                    .frame(maxWidth: .infinity, alignment: .center)
                }
                .width(min: 42, ideal: 48, max: 56).customizationID(RulesColumn.enabled.rawValue)

                TableColumn("规则") { row in
                    HStack(spacing: 6) {
                        IconTile(symbol: row.category.symbol,
                                 swatch: row.category.swatch,
                                 isSelected: ruleSelection.contains(row.id))
                        Text(row.value)
                            .font(.system(size: 12, weight: .medium, design: .monospaced))
                            .lineLimit(1)
                            .truncationMode(.middle)
                    }
                    .saturation(row.isEnabled ? 1 : 0)
                    .opacity(row.isEnabled ? 1 : 0.45)
                }
                .width(min: 150, ideal: 230).customizationID(RulesColumn.value.rawValue)

                TableColumn("类型") { row in
                    Text(row.type)
                        .lineLimit(1)
                        .appSolidTag(
                            tint: row.category.tagColor,
                            font: .system(size: 10, weight: .semibold, design: .monospaced),
                            cornerRadius: 5,
                            horizontalPadding: 6,
                            verticalPadding: 2
                        )
                        .saturation(row.isEnabled ? 1 : 0)
                        .opacity(row.isEnabled ? 1 : 0.45)
                }
                .width(min: 96, ideal: 124).customizationID(RulesColumn.type.rawValue)

                TableColumn("策略") { row in
                    Text(row.policy)
                        .font(.system(size: 11))
                        .lineLimit(1)
                        .truncationMode(.tail)
                        .opacity(row.isEnabled ? 1 : 0.45)
                }
                .width(min: 80, ideal: 118).customizationID(RulesColumn.policy.rawValue)

                TableColumn("注释") { row in
                    Text(row.comment)
                        .font(.system(size: 11))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.tail)
                        .opacity(row.isEnabled ? 1 : 0.45)
                        .help(row.comment)
                }
                .width(min: 70, ideal: 130).customizationID(RulesColumn.comment.rawValue)

                TableColumn("来源") { row in
                    Text(row.isLocal ? "本地" : "订阅")
                        .font(.system(size: 11))
                        .lineLimit(1)
                        .opacity(row.isEnabled ? 1 : 0.45)
                }
                .width(min: 46, ideal: 56).customizationID(RulesColumn.source.rawValue)

                TableColumn("条数") { row in
                    numberCell(row.setCount.map(String.init) ?? "",
                               tint: !row.isEnabled ? .secondary : (row.setCount == 0 ? .red : .primary))
                        .opacity(row.isEnabled ? 1 : 0.45)
                }
                .width(min: 46, ideal: 56).customizationID(RulesColumn.setCount.rawValue)

                TableColumn("命中次数") { row in
                    RuleHitBadge(line: row.activeLine)
                        .opacity(row.isEnabled ? 1 : 0.45)
                }
                .width(min: 56, ideal: 68).customizationID(RulesColumn.hits.rawValue)
            } rows: {
                ForEach(rows) { row in
                    // 订阅规则和 MATCH 不参与重排：前者由订阅覆盖，后者必须垫底。
                    if canReorderRules, row.isLocal, !row.isMatch {
                        TableRow(row).draggable(RuleDragItem(index: row.id))
                    } else {
                        TableRow(row)
                    }
                }
                .dropDestination(for: RuleDragItem.self) { offset, items in
                    moveLocalRules(items, to: offset)
                }
            }
            .contextMenu(forSelectionType: RuleRow.ID.self) { ids in
                ruleMenu(ids)
            } primaryAction: { ids in
                openRule(ids)
            }
        }
    }

    /// 数值列右对齐，个位/十位对齐后上下扫读更快。
    private func numberCell(_ text: String, tint: Color = .primary) -> some View {
        Text(text)
            .font(.system(size: 11))
            .monospacedDigit()
            .foregroundStyle(tint)
            .lineLimit(1)
            .frame(maxWidth: .infinity, alignment: .trailing)
    }

    private func makeRuleRow(index: Int, line: String, isLocal: Bool, setCount: Int? = nil) -> RuleRow {
        let isEnabled = !ProfileRule.isDisabledLine(line)
        let activeLine = ProfileRule.activeRuleLine(line)
        let parsed = ProfileRule.parse(activeLine)
        return RuleRow(
            id: index,
            line: line,
            activeLine: activeLine,
            value: parsed.map { displayValue(for: $0) } ?? activeLine,
            type: parsed?.kind.rawValue ?? "?",
            policy: parsed?.policy ?? "-",
            comment: parsed?.comment ?? "",
            category: RuleTypeCategory(parsed?.kind.rawValue ?? "?"),
            isEnabled: isEnabled,
            isLocal: isLocal,
            isMatch: parsed?.kind == .match,
            setCount: setCount
        )
    }

    private func ruleRow(at index: Int) -> RuleRow? {
        if cachedRows.indices.contains(index) { return cachedRows[index] }
        guard rules.indices.contains(index) else { return nil }
        return makeRuleRow(index: index, line: rules[index],
                           isLocal: isEditableRule(rules[index]))
    }

    private func rebuildRows() {
        let currentRules = store.mergedRules
        let isSub = store.activeIsSubscription
        let addonRules = store.addonRules
        let ruleProviders = store.profile.ruleProviders

        var built: [RuleRow] = []
        built.reserveCapacity(currentRules.count)
        var setQueries: [(index: Int, source: String, behavior: String)] = []

        for (index, line) in currentRules.enumerated() {
            let isLocal = !isSub && !addonRules.contains(line)
            let row = makeRuleRow(index: index, line: line, isLocal: isLocal)
            built.append(row)
            let activeLine = row.activeLine
            if let parsed = ProfileRule.parse(activeLine),
               parsed.kind == .ruleSet || parsed.kind == .domainSet {
                if let p = ruleProviders[parsed.value] {
                    setQueries.append((index, p.url, p.behavior))
                } else {
                    let behavior = (parsed.kind == .domainSet) ? "domain" : "classical"
                    setQueries.append((index, parsed.value, behavior))
                }
            }
        }
        cachedRows = built
        updateDisplayedRows()

        guard !setQueries.isEmpty else { return }
        rowsVersion &+= 1
        let version = rowsVersion
        DispatchQueue.global(qos: .utility).async {
            var counts: [(Int, Int)] = []
            counts.reserveCapacity(setQueries.count)
            for q in setQueries {
                let c = RuleSetLoader.cached(source: q.source, behavior: q.behavior).count
                counts.append((q.index, c))
            }
            DispatchQueue.main.async {
                guard rowsVersion == version else { return }
                var changed = false
                for (idx, c) in counts where cachedRows.indices.contains(idx) && cachedRows[idx].setCount != c {
                    let old = cachedRows[idx]
                    cachedRows[idx] = RuleRow(
                        id: old.id, line: old.line, activeLine: old.activeLine,
                        value: old.value, type: old.type, policy: old.policy,
                        comment: old.comment,
                        category: old.category, isEnabled: old.isEnabled,
                        isLocal: old.isLocal, isMatch: old.isMatch, setCount: c
                    )
                    changed = true
                }
                if changed { updateDisplayedRows() }
            }
        }
    }

    private func updateDisplayedRows() {
        let q = search.trimmingCharacters(in: .whitespaces).lowercased()
        guard !q.isEmpty else {
            cachedDisplayedRows = cachedRows
            return
        }
        cachedDisplayedRows = cachedRows.filter { row in
            row.value.lowercased().contains(q)
                || row.line.lowercased().contains(q)
                || row.type.lowercased().contains(q)
                || row.policy.lowercased().contains(q)
                || (row.isLocal ? "本地" : "订阅").contains(q)
        }
    }

    /// MATCH 没有值，显示兜底说明；RULE-SET / DOMAIN-SET 若为 URL 或路径，
    /// 仅展示最后的文件名与扩展名。
    private func displayValue(for parsed: ProfileRule) -> String {
        if parsed.kind == .match { return "其余全部流量" }
        if parsed.kind == .ruleSet || parsed.kind == .domainSet {
            let raw = parsed.value.trimmingCharacters(in: .whitespaces)
            if let url = URL(string: raw), url.scheme != nil {
                let last = url.lastPathComponent
                if !last.isEmpty && last != "/" { return last }
            }
            if raw.contains("/"), let last = raw.split(separator: "/").last, !last.isEmpty {
                let clean = last.split(separator: "?", maxSplits: 1).first.map(String.init) ?? String(last)
                if !clean.isEmpty { return clean }
            }
        }
        return parsed.value
    }

    // MARK: - 规则行操作

    /// 菜单只列当前这条规则真正具备的动作：本地规则可编辑/删除，订阅规则
    /// 只能查看（订阅刷新会覆盖它）。
    @ViewBuilder
    private func ruleMenu(_ ids: Set<RuleRow.ID>) -> some View {
        if let id = ids.first, let row = ruleRow(at: id) {
            if row.isLocal {
                Button("编辑") { editing = RuleDraft(from: row.line, index: row.id) }
                if !row.isMatch {
                    Button(row.isEnabled ? "禁用" : "启用") { setRuleEnabled(!row.isEnabled, at: row.id) }
                    Button("删除", role: .destructive) { remove(at: row.id) }
                }
            } else {
                Button("查看订阅内容") { viewing = row.line }
            }
        }
    }

    /// 双击（或回车）打开当前选中的规则，和卡片式列表里的「点一行」同一个动作。
    private func openRule(_ ids: Set<RuleRow.ID>) {
        guard let id = ids.first, let row = ruleRow(at: id) else { return }
        if row.isLocal {
            editing = RuleDraft(from: row.line, index: row.id)
        } else {
            viewing = row.line
        }
    }

    /// 搜索过滤后行列表只是子集，插入位置无法映射回本地规则的真实位置，
    /// 因此过滤期间不允许拖动重排。
    private var canReorderRules: Bool {
        search.trimmingCharacters(in: .whitespaces).isEmpty
    }

    /// 把拖动的本地规则移到目标位置，并写回本地规则表。
    ///
    /// `offset` 是相对当前行列表的插入位置；订阅段在合并规则里排在本地段之后，
    /// 落在订阅段上的拖放一律收拢到本地段末尾。
    private func moveLocalRules(_ items: [RuleDragItem], to offset: Int) {
        guard canReorderRules, let item = items.first else { return }
        var list = store.profile.rules
        guard list.indices.contains(item.index) else { return }
        let destination = min(offset, list.count)
        let target = destination > item.index ? destination - 1 : destination
        guard target != item.index else { return }
        let line = list.remove(at: item.index)
        list.insert(line, at: min(target, list.count))
        store.setRules(list)
        MergedVPN.shared.applyConfigLive()
        ruleSelection = []
    }



    // MARK: - 变更

    /// 就地修改或新增一条规则。
    ///
    /// 用整表读改写：`profile.rules` 是唯一的规则表（订阅展开后也在里面），
    /// 不再有「本地段 / 订阅段」两个来源需要拼接。
    private func apply(_ draft: RuleDraft, at index: Int?) {
        guard !store.activeIsSubscription else { return }
        var list = store.profile.rules
        let line = draft.asRuleLine()
        if let i = index, list.indices.contains(i), isEditableRule(list[i]) {
            list[i] = line
        } else {
            // 新规则插在最前面：规则按顺序匹配，用户手动加的那条优先级最高。
            list.insert(line, at: 0)
        }
        store.setRules(list)
        MergedVPN.shared.applyConfigLive()
    }

    private func remove(at index: Int) {
        guard rules.indices.contains(index),
              isEditableRule(rules[index]) else { return }
        var list = store.profile.rules
        guard list.indices.contains(index) else { return }
        list.remove(at: index)
        store.setRules(list)
        MergedVPN.shared.applyConfigLive()
    }

    private func setRuleEnabled(_ enabled: Bool, at index: Int) {
        guard rules.indices.contains(index),
              isEditableRule(rules[index]) else { return }
        var list = store.profile.rules
        guard list.indices.contains(index) else { return }
        let updated = ProfileRule.setDisabled(!enabled, on: list[index])
        guard updated != list[index] else { return }
        list[index] = updated
        store.setRules(list)
        MergedVPN.shared.applyConfigLive()
    }
}

// MARK: - 行模型

/// 规则类型的归类：同一类匹配方式共用一个图标色块，扫一眼就能分出域名、
/// IP、规则集、端口协议等。类型列仍然写全名，图标只是快捷标识。
enum RuleTypeCategory {
    case domain, ip, geo, ruleSet, logic, transport, userAgent, process, match, other

    init(_ type: String) {
        switch type.uppercased() {
        case "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-WILDCARD":
            self = .domain
        case "IP-CIDR", "IP-CIDR6", "IP-SUFFIX", "SRC-IP-CIDR", "SRC-IP-CIDR6", "IP-ASN":
            self = .ip
        case "GEOIP", "GEOSITE":
            self = .geo
        case "RULE-SET", "RULESET", "DOMAIN-SET":
            self = .ruleSet
        case "AND", "OR", "NOT":
            self = .logic
        case "PORT", "DST-PORT", "DEST-PORT", "IN-PORT", "NETWORK", "PROTOCOL", "IN-TYPE":
            self = .transport
        case "USER-AGENT":
            self = .userAgent
        case "PROCESS-NAME", "PROCESS-PATH":
            self = .process
        case "MATCH", "FINAL":
            self = .match
        default:
            self = .other
        }
    }

    var symbol: String {
        switch self {
        case .domain: return "globe"
        case .ip: return "network"
        case .geo: return "map"
        case .ruleSet: return "square.stack.3d.up"
        case .logic: return "arrow.triangle.branch"
        case .transport: return "cable.connector"
        case .userAgent: return "person.text.rectangle"
        case .process: return "app.badge"
        case .match: return "flag.checkered"
        case .other: return "questionmark.circle"
        }
    }

    /// 色块的 HSB 基色。与侧边栏同一套构造：明暗两档渐变和符号色都由它推导。
    var swatch: (hue: Double, saturation: Double, brightness: Double) {
        switch self {
        case .domain: return (0.375, 0.74, 0.78)
        case .ip: return (0.777, 0.63, 0.87)
        case .geo: return (0.097, 0.95, 0.98)
        case .ruleSet: return (0.553, 0.78, 0.90)
        case .logic: return (0.47, 0.55, 0.80)
        case .transport: return (0.64, 0.50, 0.80)
        case .userAgent: return (0.91, 0.50, 0.90)
        case .process: return (0.84, 0.56, 0.86)
        case .match: return (0.01, 0.75, 0.95)
        case .other: return (0.667, 0.05, 0.58)
        }
    }

    var tagColor: Color {
        Color(hue: swatch.hue, saturation: swatch.saturation, brightness: swatch.brightness)
    }
}

/// 一条分流规则在表格里的样子。
///
/// `id` 同时是它在合并规则表里的位置：规则按顺序匹配，位置就是优先级，
/// 不能像请求表那样按列重排（`Table` 因此不绑定 `sortOrder`）。
struct RuleRow: Identifiable {
    let id: Int
    let line: String
    let activeLine: String
    /// 展示用的规则值：MATCH 换成说明，规则集 URL 只留文件名
    let value: String
    let type: String
    let policy: String
    let comment: String
    let category: RuleTypeCategory
    let isEnabled: Bool
    let isLocal: Bool
    let isMatch: Bool
    /// RULE-SET / DOMAIN-SET 展开出的条数；其它规则为 nil
    let setCount: Int?
}

/// 拖动中的规则行。载荷只带合并规则表里的位置：本地规则排在合并列表最前，
/// 这个位置同时就是 `localRules` 的下标。
///
/// 用带前缀的字符串做载荷，外部拖进来的普通文本解析不出前缀，不会被误认成行。
struct RuleDragItem: Transferable {
    let index: Int

    private static let prefix = "flame-rule:"

    private var token: String { "\(Self.prefix)\(index)" }

    private enum ImportError: Error { case invalidToken }

    static var transferRepresentation: some TransferRepresentation {
        ProxyRepresentation(exporting: \.token)
        ProxyRepresentation(importing: { (token: String) in
            guard token.hasPrefix(Self.prefix),
                  let index = Int(token.dropFirst(Self.prefix.count)) else {
                throw ImportError.invalidToken
            }
            return RuleDragItem(index: index)
        })
    }
}

/// 列的稳定标识：`TableColumnCustomization` 靠它把用户调整过的顺序/可见性
/// 对应回具体列，改了名字等于丢配置。
enum RulesColumn: String, CaseIterable {
    case enabled, value, type, policy, comment, source, setCount, hits
}

// MARK: - 命中计数

/// 规则命中次数（规则原文 → 次数），来自 NE 的累计值。
///
/// 单独成一个对象而不是页面上的 `@State`：计数每 3 秒刷新一次，若放进
/// `RulesPane` 的状态，每次刷新都会把整张规则列表的 body 重建一遍。
/// 现在只有观察它的 `RuleHitBadge` 会更新。
@MainActor
final class RuleHitCounter: ObservableObject {
    /// 计数是 NE 里的全局统计，跨页面只有一份；页面不读它，只有计数列观察它。
    static let shared = RuleHitCounter()

    /// 隧道没连时回调空字典，此时保留已有数字——断开只是问不到，不代表没用过。
    @Published private(set) var counts: [String: Int] = [:]
    /// 首次拿到之前不显示 0，避免让人以为「没被用过」。
    @Published private(set) var loaded = false

    private var timer: Timer?

    /// 进页面拉一次，之后每 3 秒刷新。
    ///
    /// 计时器放 `.default` 模式：滚动是靠 event tracking 模式跑的，
    /// 挂在 `.common` 上会在滚动过程中插进主线程工作。
    func start() {
        guard timer == nil else { return }
        refresh()
        let timer = Timer(timeInterval: 3, repeats: true) { [weak self] _ in
            MainActor.assumeIsolated { self?.refresh() }
        }
        RunLoop.main.add(timer, forMode: .default)
        self.timer = timer
    }

    func stop() {
        timer?.invalidate()
        timer = nil
    }

    func refresh() {
        MergedTunnel.fetchRuleHits { [weak self] counts in
            guard let self else { return }
            // 值没变就不写：写回同一个字典也会让计数列重建。
            if self.loaded, counts == self.counts { return }
            if !counts.isEmpty || !self.loaded {
                self.counts = counts
            }
            if !self.loaded { self.loaded = true }
        }
    }

    func reset() {
        MergedTunnel.resetRuleHits { [weak self] in
            self?.counts = [:]
            self?.loaded = true
        }
    }
}

/// 一行的命中次数。只观察计数对象，3 秒一次的刷新不会波及整张表。
/// 首次拿到数据之前留白，避免先显示 0 让人以为「没被用过」。
private struct RuleHitBadge: View {
    @ObservedObject private var hits = RuleHitCounter.shared
    let line: String

    var body: some View {
        if hits.loaded {
            Text("\(hits.counts[line] ?? 0)")
                .font(.system(size: 11))
                .monospacedDigit()
                .lineLimit(1)
                .frame(maxWidth: .infinity, alignment: .trailing)
        } else {
            Color.clear
        }
    }
}

// MARK: - 规则草稿

/// 编辑中的规则。用独立结构而不是直接改字符串，好处是取消时不会污染原数据。
struct RuleDraft: Identifiable {
    let id = UUID()
    /// 编辑已有序号；nil 表示新增
    var index: Int?

    var type = "IP-CIDR"
    var value = ""
    var policy = "DIRECT"
    var comment = ""
    var noResolve = false
    var isDisabled = false

    static let noResolveTypes: Set<String> = [
        "IP-CIDR", "IP-CIDR6", "IP-SUFFIX", "GEOIP", "IP-ASN"
    ]

    var supportsNoResolve: Bool {
        Self.noResolveTypes.contains(type.uppercased())
    }

    init() {}

    init(from line: String, index: Int) {
        self.index = index
        self.isDisabled = ProfileRule.isDisabledLine(line)
        guard let r = ProfileRule.parse(ProfileRule.activeRuleLine(line)) else { return }
        self.type = r.kind.rawValue
        self.value = r.value
        self.policy = r.policy
        self.comment = r.comment
        self.noResolve = r.noResolve
    }

    /// 序列化成规则行
    func asRuleLine() -> String {
        let base: String
        if type.uppercased() == "MATCH" {
            base = "MATCH,\(policy)"
        } else if supportsNoResolve && noResolve {
            base = "\(type),\(value),\(policy),no-resolve"
        } else {
            base = "\(type),\(value),\(policy)"
        }
        let trimmedComment = comment.trimmingCharacters(in: .whitespacesAndNewlines)
        let withComment = trimmedComment.isEmpty ? base : "\(base) // \(trimmedComment)"
        return ProfileRule.setDisabled(isDisabled, on: withComment)
    }
}

// MARK: - 规则编辑面板

private struct RuleViewBox: Identifiable {
    let line: String
    var id: String { line }
}

struct RulePolicyChoices {
    let builtins: [String]
    let groups: [String]
    let proxies: [String]

    func contains(_ policy: String) -> Bool {
        builtins.contains(policy) || groups.contains(policy) || proxies.contains(policy)
    }

    @MainActor
    static func current(from store: ProfileStore = .shared) -> RulePolicyChoices {
        let builtins = ["DIRECT"] + RejectPolicy.allNames
        var seen = Set(builtins)
        var groups: [String] = []
        for g in store.effective.proxyGroups where seen.insert(g.name).inserted {
            groups.append(g.name)
        }
        var proxies: [String] = []
        // 规则里不列出远端订阅展开的节点（节点随时可能被机场增删导致规则失效），
        // 仅保留当前配置显式定义的本地代理与扩展代理。
        if !store.activeIsSubscription {
            for p in store.profile.proxies where seen.insert(p.name).inserted {
                proxies.append(p.name)
            }
        }
        for p in store.effective.proxies
        where store.addonProxyNames.contains(p.name) && seen.insert(p.name).inserted {
            proxies.append(p.name)
        }
        return RulePolicyChoices(builtins: builtins, groups: groups, proxies: proxies)
    }
}

struct RuleEditSheet: View {
    @State var draft: RuleDraft
    let policyChoices: RulePolicyChoices
    var onSave: (RuleDraft) -> Void
    var onCancel: () -> Void

    @ObservedObject private var helperStore = HelperGatewayStore.shared
    @State private var error = ""

    private static let baseTypes: [String] = [
        "DOMAIN",
        "DOMAIN-SUFFIX",
        "DOMAIN-KEYWORD",
        "DOMAIN-WILDCARD",
        "IP-CIDR",
        "IP-CIDR6",
        "IP-SUFFIX",
        "SRC-IP-CIDR",
        "SRC-IP-CIDR6",
        "NETWORK",
        "IN-TYPE",
        "IN-PORT",
        "GEOIP",
        "IP-ASN",
        "GEOSITE",
        "PORT",
        "PROTOCOL",
        "USER-AGENT",
        "RULE-SET",
        "DOMAIN-SET",
        "AND",
        "OR",
        "NOT",
        "MATCH",
    ]

    private static let processTypes: [String] = [
        "PROCESS-NAME",
        "PROCESS-PATH",
    ]

    /// 进程规则仅在 macOS 且 FlameHelper 运行中时展示（编辑既有进程规则时也保留对应选项避免下拉空选）。
    private var availableTypes: [String] {
        var list = Self.baseTypes
        #if os(macOS)
        let currentUpper = draft.type.uppercased()
        let showProcess = helperStore.isHelperRunning || Self.processTypes.contains(currentUpper)
        if showProcess, let idx = list.firstIndex(of: "USER-AGENT") {
            list.insert(contentsOf: Self.processTypes, at: idx + 1)
        }
        #endif
        return list
    }

    /// PROTOCOL 的合法取值。用下拉选，避免手打错大小写——这套取值是
    /// 大小写敏感的。
    private static let protocols = ["TCP", "UDP", "HTTP", "HTTPS", "QUIC", "STUN", "DNS"]

    private var isMatch: Bool { draft.type.uppercased() == "MATCH" }

    /// rule-providers 里声明过的规则集名，供 RULE-SET 直接挑选。
    private var ruleSetNames: [String] {
        ProfileStore.shared.profile.ruleProviders.keys.sorted()
    }

    var body: some View {
        VStack(spacing: 0) {

            Form {
                Section {
                    Picker("类型", selection: $draft.type) {
                        ForEach(availableTypes, id: \.self) { t in
                            Text(t).tag(t)
                        }
                    }
                    // 切到 PROTOCOL 时把旧值（可能是网段、域名）换成合法协议名，
                    // 否则下拉会显示为空选项，保存也会失败。
                    .onChange(of: draft.type) { _, newType in
                        if newType == "PROTOCOL",
                           !Self.protocols.contains(draft.value.uppercased()) {
                            draft.value = Self.protocols[0]
                        }
                        if !RuleDraft.noResolveTypes.contains(newType.uppercased()) {
                            draft.noResolve = false
                        }
                    }
                } footer: {
                    Text(typeHint).foregroundStyle(.secondary)
                }

                if !isMatch {
                    Section {
                        if draft.type == "PROTOCOL" {
                            // 取值固定且大小写敏感，用下拉避免手打错。
                            Picker("协议", selection: $draft.value) {
                                ForEach(Self.protocols, id: \.self) { p in
                                    Text(p).tag(p)
                                }
                            }
                        } else {
                        HStack(spacing: 8) {
                            TextField("值", text: $draft.value, prompt: Text(valueHint))
                                .font(.system(size: 12, design: .monospaced))
                                .onSubmit { save() }
                            if draft.type.uppercased() == "RULE-SET", !ruleSetNames.isEmpty {
                                Menu {
                                    ForEach(ruleSetNames, id: \.self) { name in
                                        Button(name) { draft.value = name }
                                    }
                                } label: {
                                    Image(systemName: "list.bullet")
                                }
                                .menuStyle(.borderlessButton)
                                .frame(width: 24)
                                .help("从 rule-providers 里选择")
                            }
                        }
                        }
                    }
                }

                Section {
                    Picker("策略", selection: $draft.policy) {
                        if !draft.policy.isEmpty && !policyChoices.contains(draft.policy) {
                            Section("当前") {
                                Text(draft.policy).tag(draft.policy)
                            }
                        }
                        Section("内置策略") {
                            ForEach(policyChoices.builtins, id: \.self) { o in
                                Text(o).tag(o)
                            }
                        }
                        if !policyChoices.groups.isEmpty {
                            Section("策略组") {
                                ForEach(policyChoices.groups, id: \.self) { o in
                                    Text(o).tag(o)
                                }
                            }
                        }
                        if !policyChoices.proxies.isEmpty {
                            Section("代理节点") {
                                ForEach(policyChoices.proxies, id: \.self) { o in
                                    Text(o).tag(o)
                                }
                            }
                        }
                    }
                } footer: {
                    Text("可选择内置策略、策略组或本地代理节点")
                        .foregroundStyle(.secondary)
                }

                if draft.supportsNoResolve {
                    Section {
                        Toggle("跳过域名解析（no-resolve）", isOn: $draft.noResolve)
                    } footer: {
                        Text("开启后仅匹配纯 IP 或已解析的连接，遇到域名请求时不会为了匹配本规则而主动发起本地 DNS 解析。")
                            .foregroundStyle(.secondary)
                    }
                }

                Section {
                    TextField("注释", text: $draft.comment, prompt: Text("可选，例如：公司内网接口"))
                        .onSubmit { save() }
                } footer: {
                    Text("默认以 // 附加在规则行尾，同时兼容解析 # 注释。")
                        .foregroundStyle(.secondary)
                }

                if !error.isEmpty {
                    Section {
                        Label(error, systemImage: "exclamationmark.triangle.fill")
                            .foregroundStyle(.red).font(.system(size: 11))
                    }
                }
            }
            .formStyle(.grouped)
            .scrollContentBackground(.hidden)
        }
        .sheetChrome(confirmTitle: "保存",
                     onCancel: onCancel,
                     onConfirm: { save() })
        .frame(width: 460, height: 500)
        .onAppear {
            helperStore.pollStatus()
        }
    }

    private var typeHint: String {
        switch draft.type {
        case "DOMAIN": return "域名完全相同才命中"
        case "DOMAIN-SUFFIX": return "域名后缀匹配，如 google.com 命中 www.google.com"
        case "DOMAIN-KEYWORD": return "域名包含该子串即命中，如 goog 命中 www.google.com"
        case "IP-CIDR": return "目的 IP 落在该网段时命中"
        case "GEOIP": return "目的 IP 属于该国家/地区时命中，如 CN"
        case "IP-ASN": return "目的 IP 属于该自治系统时命中，如 AS13335（需要 MaxMind ASN 库）"
        case "GEOSITE": return "域名属于该 geosite 分类时命中，如 cn / gfw（需要 geosite.dat）"
        case "PORT", "DEST-PORT": return "目的端口匹配时命中；支持 8080、100-200、>=50000"
        case "IP-CIDR6": return "目的 IPv6 地址落在该网段时命中"
        case "IP-SUFFIX": return "目的 IPv4 后缀匹配，如 0.0.0.4/8 命中末段为 .4 的地址"
        case "SRC-IP-CIDR": return "源 IPv4 落在该网段时命中（TUN 源地址/系统代理 127.0.0.1）"
        case "SRC-IP-CIDR6": return "源 IPv6 落在该网段时命中"
        case "NETWORK": return "按传输层协议匹配，仅 TCP / UDP"
        case "IN-TYPE": return "按入站类型匹配：TUN / HTTP / SOCKS5 / MITM"
        case "IN-PORT": return "按入站端口匹配（本地代理监听端口；TUN 没有端口）"
        case "PROTOCOL": return "按连接协议匹配，仅 TCP / UDP / DNS"
        case "USER-AGENT": return "按 User-Agent 匹配（大小写敏感，支持 * 和 ?）。仅对走系统代理的流量生效"
        case "PROCESS-NAME": return "按来源进程名匹配（仅 macOS 生效，大小写不敏感，支持 * 和 ? 通配符，需运行后台服务）"
        case "PROCESS-PATH": return "按来源进程可执行文件路径匹配（仅 macOS 生效，大小写不敏感，支持 * 和 ? 通配符，需运行后台服务）"
        case "DOMAIN-WILDCARD": return "主机名整串匹配通配符：* 任意多字符、? 单字符、[abc] 字符类"
        case "RULE-SET": return "引用 rule-providers 里的规则集，值填名称或规则集 URL"
        case "AND": return "所有子条件都命中才命中，如 ((DOMAIN-SUFFIX,a.com),(PROTOCOL,TCP))"
        case "OR": return "任一子条件命中即命中，如 ((DOMAIN,a.com),(DOMAIN,b.com))"
        case "NOT": return "子条件不命中时命中（恰好一个子条件），如 ((DOMAIN,ads.com))"
        case "MATCH": return "兜底：其余全部流量都走它，始终排在最后"
        default: return ""
        }
    }

    private var valueHint: String {
        switch draft.type {
        case "DOMAIN": return "www.example.com"
        case "DOMAIN-SUFFIX": return "example.com"
        case "DOMAIN-KEYWORD": return "goog"
        case "IP-CIDR": return "192.168.1.0/24"
        case "GEOIP": return "CN"
        case "IP-ASN": return "AS13335"
        case "GEOSITE": return "cn"
        case "PORT", "DEST-PORT": return "8080 或 100-200 或 >=50000"
        case "IP-CIDR6": return "2001:db8::/32"
        case "IP-SUFFIX": return "1.2.3.4"
        case "SRC-IP-CIDR": return "192.168.0.0/16"
        case "SRC-IP-CIDR6": return "fd00::/8"
        case "NETWORK": return "TCP"
        case "IN-TYPE": return "SOCKS5"
        case "IN-PORT": return "11095"
        case "PROTOCOL": return "TCP"
        case "USER-AGENT": return "Instagram*"
        case "PROCESS-NAME": return "curl 或 Google Chrome*"
        case "PROCESS-PATH": return "/Applications/Safari.app/*"
        case "DOMAIN-WILDCARD": return "api-*.example.com"
        case "RULE-SET": return "规则集名称，或 https://…/rules.yaml"
        case "AND", "OR": return "((DOMAIN-SUFFIX,example.com),(PROTOCOL,TCP))"
        case "NOT": return "((DOMAIN,ads.example.com))"
        default: return ""
        }
    }

    /// 端口写法：精确值、区间 `100-200`、比较符 `>=50000`。
    /// 校验在 UI 侧独立实现——NE 的 PortCondition 不在 App target 里。
    private static func isValidPortSpec(_ v: String) -> Bool {
        let s = v.trimmingCharacters(in: .whitespaces)
        for prefix in [">=", "<=", ">", "<"] where s.hasPrefix(prefix) {
            return UInt16(s.dropFirst(prefix.count)) != nil
        }
        if s.contains("-") {
            let parts = s.split(separator: "-", maxSplits: 1)
            guard parts.count == 2,
                  let lo = UInt16(parts[0]), let hi = UInt16(parts[1]) else { return false }
            return lo <= hi
        }
        return UInt16(s) != nil
    }

    /// IPv6 CIDR：地址部分能解析、前缀长度在 0...128。
    private static func isValidIPv6CIDR(_ v: String) -> Bool {
        let parts = v.split(separator: "/")
        guard parts.count == 2,
              let len = Int(parts[1]), (0...128).contains(len) else { return false }
        var addr = in6_addr()
        return parts[0].withCString { inet_pton(AF_INET6, $0, &addr) } == 1
    }

    private func save() {
        if !isMatch {
            let v = draft.value.trimmingCharacters(in: .whitespaces)
            guard !v.isEmpty else { error = "请填写值"; return }
            if draft.type == "IP-CIDR" {
                let parts = v.split(separator: "/")
                guard parts.count == 2, let len = Int(parts[1]), (0...32).contains(len),
                      PublicDNS.isIPv4(String(parts[0])) else {
                    error = "CIDR 格式无效，如 192.168.1.0/24"
                    return
                }
            }
            if draft.type == "PORT" || draft.type == "DEST-PORT" {
                // 支持精确值、区间 100-200、比较符 >=50000
                guard Self.isValidPortSpec(v) else {
                    error = "端口可写 8080、100-200 或 >=50000"
                    return
                }
            }
            if draft.type == "IP-CIDR6" {
                guard Self.isValidIPv6CIDR(v) else {
                    error = "IPv6 网段格式无效，如 2001:db8::/32"
                    return
                }
            }
            if draft.type == "IP-SUFFIX" {
                guard PublicDNS.isIPv4(v) else {
                    error = "IP-SUFFIX 需要合法 IPv4，如 1.2.3.4"
                    return
                }
            }
            if draft.type == "SRC-IP-CIDR" {
                let parts = v.split(separator: "/")
                guard parts.count == 2, let len = Int(parts[1]), (0...32).contains(len),
                      PublicDNS.isIPv4(String(parts[0])) else {
                    error = "源 CIDR 格式无效，如 192.168.0.0/16"
                    return
                }
            }
            if draft.type == "SRC-IP-CIDR6" {
                guard Self.isValidIPv6CIDR(v) else {
                    error = "源 IPv6 网段格式无效，如 fd00::/8"
                    return
                }
            }
            if draft.type == "IP-ASN" {
                let raw = v.uppercased()
                let digits = raw.hasPrefix("AS") ? String(raw.dropFirst(2)) : raw
                guard UInt64(digits) != nil else {
                    error = "IP-ASN 写成 AS13335 或 13335"
                    return
                }
            }
            if draft.type == "NETWORK",
               !["TCP", "UDP"].contains(v.uppercased()) {
                error = "NETWORK 只支持 TCP / UDP"
                return
            }
            if draft.type == "IN-TYPE",
               !["TUN", "HTTP", "SOCKS5", "SOCKS", "MITM"].contains(v.uppercased()) {
                error = "IN-TYPE 只支持 TUN / HTTP / SOCKS5 / MITM"
                return
            }
            if draft.type == "IN-PORT", !Self.isValidPortSpec(v) {
                error = "端口可写 11095、100-200 或 >=1024"
                return
            }
            if draft.type == "PROTOCOL",
               !["TCP", "UDP", "DNS"].contains(v.uppercased()) {
                error = "只支持 TCP / UDP / DNS（其它协议需要解析流量）"
                return
            }
            if ["AND", "OR", "NOT"].contains(draft.type.uppercased()),
               ProfileRule.parse(draft.asRuleLine()) == nil {
                error = "逻辑规则格式无效，例：((DOMAIN-SUFFIX,a.com),(PROTOCOL,TCP))"
                return
            }
            draft.value = v
        }
        draft.comment = draft.comment.trimmingCharacters(in: .whitespacesAndNewlines)
        onSave(draft)
    }
}
