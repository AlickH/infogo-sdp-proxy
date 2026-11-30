import SwiftUI
import AppKit

/// 规则页：分流规则的列表与编辑。
///
/// 数据直接读写配置档案的 `rules`（Clash 格式的 `TYPE,值,策略`），
/// 与「配置」面板是同一份数据——不存在两套独立的规则存储。
///
/// 用 `List(.inset)` 承载整页：macOS 上它背后是 NSTableView，滚动只移动
/// 已经画好的行；`Form(.grouped)` 则是一份由 SwiftUI 绘制的文档，滚动时
/// 每帧重画。分组卡的圆角与底色由 `.ruleCard` 自己补，观感与其它页一致。
/// 每行内部是两段式——规则值在上、类型/策略/来源的元数据在下。
struct RulesPane: View {
    @ObservedObject var store = ProfileStore.shared
    /// 只观察「出站模式」这项状态。用 `MergedVPN` 而不是整个 `AppModel`：
    /// `AppModel` 被 WireGuard / Tailscale 的 2 秒轮询无条件转发，规则页
    /// 若观察它，列表会按那个节奏整页重建。`MergedVPN` 只在值真变时发布。
    @ObservedObject private var vpn = MergedVPN.shared
    // 命中计数不在这里持有：它是 `RuleHitCounter.shared`，只有显示计数的
    // 子视图观察它。页面若在 body 里读到计数对象，3 秒一次的刷新就会把
    // 整张列表重建——这正是原先的问题。

    private enum Scope: Hashable {
        case rules
        case providers
    }

    @State private var scope: Scope = .rules
    @State private var editing: RuleDraft?
    /// 订阅配置里的规则：刷新会被整份覆盖，只能查看不能改。
    @State private var viewing: String?
    /// 规则集刷新中的名字（按钮转圈用）
    @State private var refreshingProviders: Set<String> = []
    /// 图例是否已被用户关掉。持久化：关过一次就不再出现。
    @AppStorage("sdp.rules.legendHidden") private var legendHidden = false

    /// 计数列固定宽度。数字可能到四五位（长跑之后），留 44 足够，
    /// 右对齐让个位/十位的右边缘齐平。
    private static let hitColumnWidth: CGFloat = 44

    private var rules: [String] { store.mergedRules }
    /// 前 localCount 条是本地规则，其余来自订阅。
    private var localCount: Int { store.localRules.count }

    private func isLocalRule(_ idx: Int) -> Bool { idx < localCount }

    private var outboundChoices: [String] { store.effective.outboundChoices }

    /// 全局模式当前生效出口，口径与 `AppModel.effectiveGlobalProxyTarget` 相同。
    private var effectiveGlobalProxyTarget: String? {
        let explicit = vpn.globalProxy.trimmingCharacters(in: .whitespaces)
        if let resolved = store.effective.resolvedOutbound(named: explicit) {
            return resolved
        }
        return store.effective.defaultGlobalProxyTarget
    }

    private var ruleProviders: [(name: String, provider: RuleProvider)] {
        store.profile.ruleProviders
            .sorted { $0.key < $1.key }
            .map { (name: $0.key, provider: $0.value) }
    }

    var body: some View {
        // 用 `List` 而不是 `Form(.grouped)`：macOS 上 Form 是「一个 ScrollView
        // + SwiftUI 自己画的文档」，滚动时每帧都要重画内容；List 背后是
        // NSTableView，滚动只是移动已经画好的行，和「系统设置」同一种做法。
        // 系统没有 macOS 的 grouped 列表样式，卡片的圆角与内边距由
        // `.ruleCard` 自己补。
        List {
            if vpn.routingMode != .rule {
                Section {
                    HStack(spacing: 10) {
                        Image(systemName: vpn.routingMode.symbol)
                            .foregroundStyle(.orange)
                        Text(vpn.routingMode == .direct
                             ? "当前为直接连接模式，以下分流规则暂不生效"
                             : "当前为全局代理模式（\(effectiveGlobalProxyTarget ?? "自动")），以下分流规则暂不生效")
                            .font(.system(size: 11))
                            .foregroundStyle(.secondary)
                        Spacer()
                        Button("切回规则模式") {
                            vpn.setRoutingMode(.rule)
                        }
                        .controlSize(.small)
                    }
                    .ruleCard()
                }
            }

            if !ruleProviders.isEmpty {
                Section {
                    scopePicker
                        .padding(.horizontal, 20)
                        .listRowInsets(EdgeInsets())
                        .listRowBackground(Color.clear)
                        .listRowSeparator(.hidden)
                }
            }

            Section {
                if scope == .rules {
                    ruleRows
                } else {
                    providerRows
                }
            } header: {
                if scope == .providers {
                    Text("规则集")
                }
            } footer: {
                Text(scope == .rules
                     ? "按顺序匹配，首条命中。MATCH 是兜底。"
                     : "规则集从远端拉取，更新后立即生效。")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                    .padding(.horizontal, 20)
                    .padding(.top, 2)
            }

            // 图例放列表之后：它是「看不懂时再看」的说明，先于内容出现
            // 会顶掉首屏的规则。
            if scope == .rules && !legendHidden {
                Section {
                    RuleLegendCard(onDismiss: { legendHidden = true })
                        .ruleCard()
                }
            }
        }
        .listStyle(.inset)
        .scrollContentBackground(.hidden)
        // 计数存在 NE 里，页面上要能看到它在涨：进页面拉一次，之后每 3 秒
        // 刷新一次。刷新只写 RuleHitCounter，不重建本视图。
        .onAppear { RuleHitCounter.shared.start() }
        .onDisappear { RuleHitCounter.shared.stop() }
        // 调试快照：由 SnapshotTour 切到「规则集」那一屏
        .onReceive(SnapshotTour.shared.$rulesScope) { want in
            switch want {
            case "providers": scope = .providers
            case "rules": scope = .rules
            default: break
            }
        }
        .onReceive(NotificationCenter.default.publisher(for: .ruleResetHits)) { _ in
            RuleHitCounter.shared.reset()
        }
        .onReceive(NotificationCenter.default.publisher(for: .ruleAdd)) { _ in
            var d = RuleDraft()
            d.type = "DOMAIN-SUFFIX"
            d.policy = outboundChoices.first ?? "DIRECT"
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
                outboundChoices: outboundChoices,
                onSave: { saved in
                    apply(saved, at: draft.index)
                    editing = nil
                },
                onCancel: { editing = nil }
            )
        }
    }

    // MARK: - 作用域

    private var scopePicker: some View {
        Picker("", selection: $scope) {
            Text("规则 (\(rules.count))").tag(Scope.rules)
            Text("规则集 (\(ruleProviders.count))").tag(Scope.providers)
        }
        .pickerStyle(.segmented)
        .labelsHidden()
        .padding(.vertical, 8)
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    // MARK: - 规则

    @ViewBuilder
    private var ruleRows: some View {
        if rules.isEmpty {
            Text("暂无规则，所有引擎路由都走默认出口。")
                .font(.footnote)
                .foregroundStyle(.secondary)
                .frame(maxWidth: .infinity, alignment: .leading)
                .ruleCard()
        } else {
            ForEach(Array(rules.enumerated()), id: \.offset) { idx, line in
                VStack(spacing: 0) {
                    ruleRow(idx: idx, line: line)
                    if idx != rules.count - 1 {
                        Divider().padding(.top, 8)
                    }
                }
                .ruleCard(isFirst: idx == 0, isLast: idx == rules.count - 1)
            }
        }
    }

    private func ruleRow(idx: Int, line: String) -> some View {
        let parsed = ProfileRule.parse(line)
        let isMatch = parsed?.kind == .match
        let local = isLocalRule(idx)
        let type = parsed?.kind.rawValue ?? "?"
        let policy = parsed?.policy ?? "-"
        let setCount = ruleProviderCount(for: parsed)
        // 行内保持两段式：规则值在上、元数据在下。中间不再画分隔线——
        // Form 的行本身已经由系统分隔，再叠一条会有两条线。
        return VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .center, spacing: 8) {
                Image(systemName: "arrow.trianglehead.turn.up.right.circle")
                    .font(.system(size: 16, weight: .semibold))
                    .foregroundStyle(GlassCardTintPalette.topologySource)
                    .frame(width: 16, height: 16)

                Text(ruleValueText(parsed, fallback: line))
                    .font(.headline)
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .foregroundStyle(.primary)

                // 规则集条数紧跟名称：它是「这条规则引用的集合展开了多少
                // 条」，属于名称的补充，不该丢到下面和类型混在一起。
                if let setCount {
                    RuleMetadataItemView(item: RuleMetadataItem(
                        id: "set-count",
                        text: "\(setCount) 条",
                        systemImage: "number",
                        symbolTint: GlassCardTintPalette.blue
                    ))
                }

                Spacer(minLength: 12)

                Image(systemName: "chevron.right")
                    .font(.caption.weight(.bold))
                    .foregroundStyle(GlassCardTintPalette.topologySource)
            }

            // 类型 / 策略 / 计数三列均分剩余宽度、各自左对齐；来源固定
            // 宽度贴最右。计数不再参与均分——它只有一两个字符，占三分之一
            // 宽度会在右侧留出一大块空白，看起来和来源之间隔得很远。
            HStack(spacing: 8) {
                RuleMetadataItemView(item: RuleMetadataItem(
                    id: "type",
                    text: type,
                    systemImage: "arrow.left.arrow.right",
                    symbolTint: ruleTypeTint(type)
                ))
                .frame(maxWidth: .infinity, alignment: .leading)

                RuleMetadataItemView(item: RuleMetadataItem(
                    id: "policy",
                    text: policy,
                    systemImage: "arrow.trianglehead.branch",
                    symbolTint: policyTint(policy)
                ))
                .frame(maxWidth: .infinity, alignment: .leading)

                // 来源：本地 / 订阅。放第三列，紧跟策略。
                //
                // 用青色 / 灰紫，而不是绿 / 橙——那两个已经属于「策略」
                // 和规则集的匹配方式，同一行里再出现同色会分不清哪一列
                // 是哪个语义。
                RuleMetadataItemView(item: RuleMetadataItem(
                    id: "source",
                    text: local ? "本地" : "订阅",
                    systemImage: local ? "internaldrive" : "icloud.and.arrow.down",
                    symbolTint: local ? GlassCardTintPalette.teal
                                      : GlassCardTintPalette.topologySource
                ))
                .frame(maxWidth: .infinity, alignment: .leading)

                // 计数放最后、贴右：它是一列数字，右对齐后个位数与十位数
                // 的右边缘齐平，读起来稳定；也不会在它和来源之间留空格。
                //
                // 拿到数据之前用等宽占位，避免整行左右跳动。
                RuleHitBadge(line: line)
                    .frame(width: Self.hitColumnWidth, alignment: .trailing)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.vertical, 4)
        .contentShape(Rectangle())
        .onTapGesture {
            if local { editing = RuleDraft(from: line, index: idx) }
            else { viewing = line }
        }
        .contextMenu {
            if local {
                Button("编辑") { editing = RuleDraft(from: line, index: idx) }
                if !isMatch {
                    Button("删除", role: .destructive) { remove(at: idx) }
                }
            } else {
                Button("查看订阅内容") { viewing = line }
            }
        }
    }

    /// MATCH 没有值，显示兜底说明；RULE-SET / DOMAIN-SET 若为 URL 或路径，仅展示最后的文件名与扩展名。
    private func ruleValueText(_ parsed: ProfileRule?, fallback: String) -> String {
        guard let parsed else { return fallback }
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

    /// RULE-SET / DOMAIN-SET 引用的规则集：取缓存里实际展开出的条数，能立刻看出
    /// 这个集合是不是空的（下载失败时是 0）。同时支持 rule-providers 名称与内联 URL / LAN。
    private func ruleProviderCount(for parsed: ProfileRule?) -> Int? {
        guard let parsed, parsed.kind == .ruleSet || parsed.kind == .domainSet else { return nil }
        if let p = store.profile.ruleProviders[parsed.value] {
            return RuleSetLoader.cached(source: p.url, behavior: p.behavior).count
        }
        let behavior = (parsed.kind == .domainSet) ? "domain" : "classical"
        return RuleSetLoader.cached(source: parsed.value, behavior: behavior).count
    }

    /// 规则类型着色，与 Mipa 的 `ruleTypeTint` 同一套映射。
    private func ruleTypeTint(_ type: String) -> Color {
        switch type.uppercased() {
        case "RULE-SET", "RULESET", "DOMAIN-SET": return GlassCardTintPalette.blue
        case "AND", "OR", "NOT": return GlassCardTintPalette.teal
        case "IP-CIDR", "IP-CIDR6": return GlassCardTintPalette.purple
        case "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD": return GlassCardTintPalette.green
        case "PORT", "DST-PORT": return GlassCardTintPalette.indigo
        case "GEOIP", "GEOSITE": return GlassCardTintPalette.orange
        case "MATCH", "FINAL": return GlassCardTintPalette.red
        default: return GlassCardTintPalette.gray
        }
    }

    private func policyTint(_ policy: String) -> Color {
        switch policy.uppercased() {
        case "DIRECT": return GlassCardTintPalette.connectionGreen
        case "REJECT": return GlassCardTintPalette.red
        default:
            return store.profile.proxyGroups.contains { $0.name == policy }
                ? GlassCardTintPalette.networkActivityBlue
                : GlassCardTintPalette.proxyTrafficOrange
        }
    }

    // MARK: - 规则集

    @ViewBuilder
    private var providerRows: some View {
        let providers = ruleProviders
        ForEach(Array(providers.enumerated()), id: \.element.name) { idx, entry in
            VStack(spacing: 0) {
                providerRow(name: entry.name, provider: entry.provider)
                if idx != providers.count - 1 {
                    Divider().padding(.top, 8)
                }
            }
            .ruleCard(isFirst: idx == 0, isLast: idx == providers.count - 1)
        }
    }

    private func providerRow(name: String, provider: RuleProvider) -> some View {
        let count = RuleSetLoader.cached(source: provider.url, behavior: provider.behavior).count
        let refreshing = refreshingProviders.contains(name)
        return VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 8) {
                Image(systemName: "arrow.trianglehead.turn.up.right.circle")
                    .font(.system(size: 16, weight: .semibold))
                    .foregroundStyle(GlassCardTintPalette.topologySource)
                    .frame(width: 16, height: 16)

                Text(name)
                    .font(.headline)
                    .foregroundStyle(.primary)
                    .lineLimit(1)
                    .truncationMode(.middle)

                Spacer(minLength: 8)

                Button {
                    refreshProvider(name: name)
                } label: {
                    if refreshing {
                        ProgressView().controlSize(.mini)
                    } else {
                        Image(systemName: "arrow.clockwise").font(.caption)
                    }
                }
                .buttonStyle(.borderless)
                .disabled(refreshing)
                .help("立即更新规则集")
            }

            // 与规则行同一套下段：图标 + 文字的元数据，Spacer 均分。
            HStack(spacing: 0) {
                RuleMetadataItemView(item: RuleMetadataItem(
                    id: "behavior",
                    text: provider.behavior,
                    systemImage: "arrow.trianglehead.branch",
                    symbolTint: behaviorTint(provider.behavior)
                ))

                Spacer(minLength: 0)

                RuleMetadataItemView(item: RuleMetadataItem(
                    id: "count",
                    text: "\(count) 条",
                    systemImage: "number",
                    symbolTint: count == 0 ? GlassCardTintPalette.red
                                           : GlassCardTintPalette.purple
                ))

                Spacer(minLength: 0)

                RuleMetadataItemView(item: RuleMetadataItem(
                    id: "interval",
                    text: "每 \(max(1, provider.interval / 3600)) 小时",
                    systemImage: "clock.arrow.circlepath",
                    symbolTint: GlassCardTintPalette.orange
                ))
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.vertical, 4)
        .contentShape(Rectangle())
        .onTapGesture { refreshProvider(name: name) }
        .contextMenu {
            Button("立即更新") { refreshProvider(name: name) }
            Button("复制链接") {
                NSPasteboard.general.clearContents()
                NSPasteboard.general.setString(provider.url, forType: .string)
            }
        }
    }

    /// 规则集的匹配方式：domain / ipcidr / classical 各自一色，和规则行
    /// 的类型着色同一套语义。
    private func behaviorTint(_ behavior: String) -> Color {
        switch behavior.uppercased() {
        case "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD": return GlassCardTintPalette.green
        case "IPCIDR", "IP-CIDR": return GlassCardTintPalette.purple
        case "CLASSICAL": return GlassCardTintPalette.orange
        default: return GlassCardTintPalette.gray
        }
    }

    private func refreshProvider(name: String) {
        guard let p = store.profile.ruleProviders[name] else { return }
        refreshingProviders.insert(name)
        DispatchQueue.global(qos: .utility).async {
            _ = RuleSetLoader.load(source: p.url, behavior: p.behavior)
            DispatchQueue.main.async { refreshingProviders.remove(name) }
        }
    }

    // MARK: - 变更

    private func apply(_ draft: RuleDraft, at index: Int?) {
        var list = store.localRules
        let line = draft.asRuleLine()
        if let i = index, isLocalRule(i), i < list.count {
            list[i] = line
        } else {
            // 新规则插在本地段最前面，优先级高于订阅规则；MATCH 仍在末尾。
            list.insert(line, at: 0)
        }
        store.setLocalRules(list)
        MergedVPN.shared.applyConfigLive()
    }

    private func remove(at index: Int) {
        guard isLocalRule(index) else { return }
        var list = store.localRules
        guard list.indices.contains(index) else { return }
        list.remove(at: index)
        store.setLocalRules(list)
        MergedVPN.shared.applyConfigLive()
    }
}

// MARK: - 分组卡

private extension View {
    /// List 里的分组卡：同一组的第一行给上圆角、最后一行给下圆角，
    /// 拼起来是一张卡（macOS 没有 grouped 列表样式，只能自己画）。
    func ruleCard(isFirst: Bool = true, isLast: Bool = true) -> some View {
        self
            .padding(.horizontal, 14)
            .padding(.vertical, 6)
            .background {
                UnevenRoundedRectangle(
                    topLeadingRadius: isFirst ? 10 : 0,
                    bottomLeadingRadius: isLast ? 10 : 0,
                    bottomTrailingRadius: isLast ? 10 : 0,
                    topTrailingRadius: isFirst ? 10 : 0
                )
                .fill(Color(nsColor: .underPageBackgroundColor))
            }
            .listRowInsets(EdgeInsets(top: 0, leading: 20, bottom: 0, trailing: 20))
            .listRowSeparator(.hidden)
    }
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
            self.loaded = true
        }
    }

    func reset() {
        MergedTunnel.resetRuleHits { [weak self] in
            self?.counts = [:]
            self?.loaded = true
        }
    }
}

/// 一行末尾的命中次数。只观察计数对象，3 秒一次的刷新不会波及整行。
private struct RuleHitBadge: View {
    @ObservedObject private var hits = RuleHitCounter.shared
    let line: String

    var body: some View {
        if hits.loaded {
            RuleMetadataItemView(item: RuleMetadataItem(
                id: "hits",
                text: "\(hits.counts[line] ?? 0)",
                systemImage: "sum",
                symbolTint: GlassCardTintPalette.networkActivityPink
            ))
        } else {
            Color.clear
        }
    }
}

// MARK: - 图例

/// 规则行里各个图标/颜色分别代表什么。
///
/// 造型参照 Mipa 的 `SmartProxyColorLegendCard`：右上角一个圆圈里的叉，
/// 点掉即隐藏并记住（`legendHidden`），之后不再出现。
struct RuleLegendCard: View {
    let onDismiss: () -> Void

    private struct Entry: Identifiable {
        let id = UUID()
        let systemImage: String
        let tint: Color
        let title: String
        let detail: String
    }

    private var entries: [Entry] {
        [
            .init(systemImage: "arrow.left.arrow.right", tint: GlassCardTintPalette.purple,
                  title: "规则类型", detail: "IP-CIDR / PORT / DOMAIN-SUFFIX / RULE-SET 等"),
            .init(systemImage: "number", tint: GlassCardTintPalette.blue,
                  title: "条数", detail: "RULE-SET 名称后：该规则集展开的子规则数"),
            .init(systemImage: "arrow.trianglehead.branch", tint: GlassCardTintPalette.connectionGreen,
                  title: "策略", detail: "这条规则命中的出口：代理名、策略组名，或 DIRECT / REJECT"),
            .init(systemImage: "sum", tint: GlassCardTintPalette.networkActivityPink,
                  title: "命中次数", detail: "自上次重置以来命中这条规则的连接数"),
            .init(systemImage: "internaldrive", tint: GlassCardTintPalette.teal,
                  title: "本地", detail: "规则写在本地，订阅刷新不会覆盖"),
            .init(systemImage: "icloud.and.arrow.down", tint: GlassCardTintPalette.topologySource,
                  title: "订阅", detail: "规则来自订阅配置，刷新会被整份覆盖，只能查看"),
        ]
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .top, spacing: 12) {
                VStack(alignment: .leading, spacing: 4) {
                    Text("图标说明")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(.primary)
                    Text("规则行下方每一列的含义。")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
                Spacer(minLength: 0)
                Button(action: onDismiss) {
                    Image(systemName: "xmark")
                        .font(.footnote.weight(.semibold))
                        .foregroundStyle(.secondary)
                        .frame(width: 28, height: 28)
                        .background(Color.secondary.opacity(0.12), in: Circle())
                }
                .buttonStyle(.plain)
                .help("不再显示这条说明")
            }

            VStack(alignment: .leading, spacing: 8) {
                ForEach(entries) { e in
                    HStack(alignment: .firstTextBaseline, spacing: 8) {
                        HStack(spacing: 4) {
                            Image(systemName: e.systemImage)
                                .foregroundStyle(e.tint)
                            Text(e.title)
                                .foregroundStyle(.primary)
                        }
                        .font(.caption.weight(.medium))
                        .frame(width: 110, alignment: .leading)

                        Text(e.detail)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        // 直接用 Section 自带的背景分组：再套一层玻璃卡会在系统卡片里
        // 多出一层边框，两层描边叠在一起。
        .padding(.vertical, 4)
    }
}

// MARK: - 元数据条目

/// 规则卡下段的一项：图标 + 文字，可选一个尾部数字/标记。
///
/// 与 Mipa 的 `RuleMetadataItem` 同构：颜色与图标由调用方给，字号统一
/// `.caption.weight(.light)`——下段是辅助信息，不能和上段的规则值争。
struct RuleMetadataItem: Identifiable {
    let id: String
    let text: String
    let systemImage: String
    let symbolTint: Color
    var trailingText: String? = nil
    var trailingSystemImage: String? = nil
    var trailingSymbolTint: Color = .primary
}

struct RuleMetadataItemView: View {
    let item: RuleMetadataItem

    var body: some View {
        HStack(spacing: 8) {
            HStack(spacing: 4) {
                Image(systemName: item.systemImage)
                    .foregroundStyle(item.symbolTint)
                Text(item.text.uppercased())
            }

            if let trailingText = item.trailingText,
               let trailingSystemImage = item.trailingSystemImage {
                HStack(spacing: 4) {
                    Image(systemName: trailingSystemImage)
                        .foregroundStyle(item.trailingSymbolTint)
                    Text(trailingText)
                }
            }
        }
        .font(.caption.weight(.regular))
        .foregroundStyle(.primary)
        .lineLimit(1)
        .truncationMode(.tail)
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

    init() {}

    init(from line: String, index: Int) {
        self.index = index
        guard let r = ProfileRule.parse(line) else { return }
        self.type = r.kind.rawValue
        self.value = r.value
        self.policy = r.policy
    }

    /// 序列化成 Clash 规则行
    func asRuleLine() -> String {
        if type.uppercased() == "MATCH" {
            return "MATCH,\(policy)"
        }
        return "\(type),\(value),\(policy)"
    }
}

// MARK: - 规则编辑面板

private struct RuleViewBox: Identifiable {
    let line: String
    var id: String { line }
}

struct RuleEditSheet: View {
    @State var draft: RuleDraft
    let outboundChoices: [String]
    var onSave: (RuleDraft) -> Void
    var onCancel: () -> Void

    @State private var error = ""

    private static let types: [String] = [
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
                        ForEach(Self.types, id: \.self) { t in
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
                        ForEach(outboundChoices, id: \.self) { o in
                            Text(o).tag(o)
                        }
                    }
                } footer: {
                    Text("可以是代理名、策略组名，或 DIRECT / REJECT")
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
        .frame(width: 460, height: 440)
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
        case "IP-SUFFIX": return "目的 IPv4 的后缀匹配，如 1.2.3.4 命中 10.0.1.2.3.4"
        case "SRC-IP-CIDR": return "源 IPv4 落在该网段时命中（TUN 源地址/系统代理 127.0.0.1）"
        case "SRC-IP-CIDR6": return "源 IPv6 落在该网段时命中"
        case "NETWORK": return "按传输层协议匹配，仅 TCP / UDP"
        case "IN-TYPE": return "按入站类型匹配：TUN / HTTP / SOCKS5 / MITM"
        case "IN-PORT": return "按入站端口匹配（本地代理监听端口；TUN 没有端口）"
        case "PROTOCOL": return "按连接协议匹配，仅 TCP / UDP / DNS"
        case "USER-AGENT": return "按 User-Agent 匹配（大小写敏感，支持 * 和 ?）。仅对走系统代理的流量生效"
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
        onSave(draft)
    }
}
