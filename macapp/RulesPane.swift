import SwiftUI
import AppKit

/// 规则页：分流规则的列表与编辑。
///
/// 数据直接读写配置档案的 `rules`（Clash 格式的 `TYPE,值,策略`），
/// 与「配置」面板是同一份数据——不存在两套独立的规则存储。
///
/// 布局参照 Mipa 的规则页：顶部「规则 / 规则集」分段，下面一张卡一条规则。
/// 卡片分两段——上段是类型、策略、来源这些能一眼分类的标签，下段是规则
/// 本身的值；值长短不一，放下面才不会被标签挤成省略号。
struct RulesPane: View {
    @ObservedObject var model: AppModel
    @ObservedObject var store = ProfileStore.shared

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

    private var rules: [String] { store.mergedRules }
    /// 前 localCount 条是本地规则，其余来自订阅。
    private var localCount: Int { store.localRules.count }

    private func isLocalRule(_ idx: Int) -> Bool { idx < localCount }

    private var ruleProviders: [(name: String, provider: RuleProvider)] {
        store.profile.ruleProviders
            .sorted { $0.key < $1.key }
            .map { (name: $0.key, provider: $0.value) }
    }

    var body: some View {
        VStack(spacing: 0) {
            if !ruleProviders.isEmpty {
                scopePicker
            }
            ScrollView {
                if scope == .rules { ruleGrid } else { providerGrid }
            }
        }
        // 调试快照：由 SnapshotTour 切到「规则集」那一屏
        .onReceive(SnapshotTour.shared.$rulesScope) { want in
            switch want {
            case "providers": scope = .providers
            case "rules": scope = .rules
            default: break
            }
        }
        .onReceive(NotificationCenter.default.publisher(for: .ruleAdd)) { _ in
            var d = RuleDraft()
            d.type = "DOMAIN-SUFFIX"
            d.policy = model.outboundChoices.first ?? "DIRECT"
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
                outboundChoices: model.outboundChoices,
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
        .padding(.horizontal, CardMetrics.pageHorizontalPadding)
        .padding(.top, 12)
        .padding(.bottom, 4)
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    // MARK: - 规则

    @ViewBuilder
    private var ruleGrid: some View {
        if rules.isEmpty {
            EmptyCardHint(text: "暂无规则，所有流量按引擎路由走。")
                .padding(.horizontal, CardMetrics.pageHorizontalPadding)
                .padding(.vertical, CardMetrics.pageVerticalPadding)
        } else {
            // 单列：规则是「按顺序匹配」，序号必须顺着读下来；分栏会把
            // 顺序切成左右两列，扫的时候容易跳行。Mipa 的规则页也是单列。
            LazyVStack(spacing: CardMetrics.gridSpacing) {
                ForEach(Array(rules.enumerated()), id: \.offset) { idx, line in
                    ruleCard(idx: idx, line: line)
                }
            }
            .frame(maxWidth: CardMetrics.maxSingleColumnWidth, alignment: .leading)
            .padding(.horizontal, CardMetrics.pageHorizontalPadding)
            .padding(.vertical, CardMetrics.pageVerticalPadding)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    private func ruleCard(idx: Int, line: String) -> some View {
        let parsed = ProfileRule.parse(line)
        let isMatch = parsed?.kind == .match
        let local = isLocalRule(idx)
        let type = parsed?.kind.rawValue ?? "?"
        let policy = parsed?.policy ?? "-"
        let setCount = ruleProviderCount(for: parsed)
        return SurfaceCard(tint: CardTint.rule) {
            VStack(spacing: 0) {
                HStack(spacing: 6) {
                    Text("\(idx + 1)")
                        .font(.system(size: 10, design: .monospaced))
                        .foregroundStyle(.tertiary)
                        .frame(width: 18, alignment: .leading)

                    MetadataTag(text: type, tint: CardTint.forRuleType(type))

                    Spacer(minLength: 6)

                    SourceBadge(local: local)
                    CardChevron(tint: CardTint.rule)
                }
                .padding(CardMetrics.cardPadding)

                CardSeparator()

                HStack(spacing: 8) {
                    Text(ruleValueText(parsed, fallback: line))
                        .font(.system(size: 11, design: .monospaced))
                        .lineLimit(1)
                        .truncationMode(.middle)

                    Spacer(minLength: 6)

                    // 规则集已按名字展开过：条数直接标出来，空集合一眼能看出
                    if let setCount {
                        MetadataTag(text: "\(setCount) 条", tint: CardTint.ruleProvider)
                    }

                    MetadataTag(text: policy, tint: policyTint(policy))
                }
                .padding(CardMetrics.cardPadding)
            }
        }
        .cardInteraction(onTap: {
            if local { editing = RuleDraft(from: line, index: idx) }
            else { viewing = line }
        }, menu: {
            if local {
                Button("编辑") { editing = RuleDraft(from: line, index: idx) }
                if !isMatch {
                    Button("删除", role: .destructive) { remove(at: idx) }
                }
            } else {
                Button("查看订阅内容") { viewing = line }
            }
        })
    }

    /// MATCH 没有值，显示兜底说明更有意义。
    private func ruleValueText(_ parsed: ProfileRule?, fallback: String) -> String {
        if parsed?.kind == .match { return "其余全部流量" }
        return parsed?.value ?? fallback
    }

    /// RULE-SET 引用的是规则集名字：取缓存里实际展开出的条数，能立刻看出
    /// 这个集合是不是空的（下载失败时是 0）。
    private func ruleProviderCount(for parsed: ProfileRule?) -> Int? {
        guard let parsed, parsed.kind == .ruleSet,
              let p = store.profile.ruleProviders[parsed.value] else { return nil }
        return RuleSetLoader.cached(source: p.url, behavior: p.behavior).count
    }

    private func policyTint(_ policy: String) -> Color {
        switch policy.uppercased() {
        case "DIRECT": return .green
        case "REJECT": return .red
        default:
            return store.profile.proxyGroups.contains { $0.name == policy }
                ? CardTint.policy : CardTint.proxy
        }
    }

    // MARK: - 规则集

    private var providerGrid: some View {
        LazyVStack(spacing: CardMetrics.gridSpacing) {
            ForEach(ruleProviders, id: \.name) { entry in
                providerCard(name: entry.name, provider: entry.provider)
            }
        }
        .frame(maxWidth: CardMetrics.maxSingleColumnWidth, alignment: .leading)
        .padding(.horizontal, CardMetrics.pageHorizontalPadding)
        .padding(.vertical, CardMetrics.pageVerticalPadding)
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private func providerCard(name: String, provider: RuleProvider) -> some View {
        let count = RuleSetLoader.cached(source: provider.url, behavior: provider.behavior).count
        let refreshing = refreshingProviders.contains(name)
        return SurfaceCard(tint: CardTint.ruleProvider) {
            VStack(spacing: 0) {
                HStack(spacing: 8) {
                    Image(systemName: "list.bullet.rectangle")
                        .font(.system(size: 12, weight: .medium))
                        .foregroundStyle(CardTint.ruleProvider)
                        .frame(width: 16)

                    Text(name)
                        .font(.system(size: 12, weight: .semibold))
                        .lineLimit(1)
                        .truncationMode(.tail)

                    Spacer(minLength: 6)

                    Button {
                        refreshProvider(name: name)
                    } label: {
                        if refreshing {
                            ProgressView().controlSize(.mini)
                        } else {
                            Image(systemName: "arrow.clockwise").font(.system(size: 11))
                        }
                    }
                    .buttonStyle(.borderless)
                    .disabled(refreshing)
                    .help("立即更新规则集")
                }
                .padding(CardMetrics.cardPadding)

                CardSeparator()

                HStack(spacing: 8) {
                    Text("每 \(max(1, provider.interval / 3600)) 小时更新")
                        .font(.system(size: 10))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)

                    Spacer(minLength: 6)

                    MetadataTag(text: provider.behavior, tint: behaviorTint(provider.behavior))
                    MetadataTag(text: "\(count) 条", tint: CardTint.ruleProvider)
                }
                .padding(CardMetrics.cardPadding)
            }
        }
        .cardInteraction(onTap: { refreshProvider(name: name) }, menu: {
            Button("立即更新") { refreshProvider(name: name) }
            Button("复制链接") {
                NSPasteboard.general.clearContents()
                NSPasteboard.general.setString(provider.url, forType: .string)
            }
        })
    }

    /// 规则集的匹配方式：domain / ipcidr / classical 各自一色，和规则卡片
    /// 的类型着色同一套语义。
    private func behaviorTint(_ behavior: String) -> Color {
        switch behavior.uppercased() {
        case "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD": return .mint
        case "IPCIDR", "IP-CIDR": return .purple
        case "CLASSICAL": return .orange
        default: return .secondary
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
        model.applyProfileChange()
    }

    private func remove(at index: Int) {
        guard isLocalRule(index) else { return }
        var list = store.localRules
        guard list.indices.contains(index) else { return }
        list.remove(at: index)
        store.setLocalRules(list)
        model.applyProfileChange()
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

    private static let types: [(String, String)] = [
        ("DOMAIN", "DOMAIN"),
        ("DOMAIN-SUFFIX", "DOMAIN-SUFFIX"),
        ("DOMAIN-KEYWORD", "DOMAIN-KEYWORD"),
        ("IP-CIDR", "IP-CIDR"),
        ("GEOIP", "GEOIP"),
        ("PORT", "PORT"),
        ("RULE-SET", "RULE-SET（规则集）"),
        ("MATCH", "MATCH（兜底）"),
    ]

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
                        ForEach(Self.types, id: \.0) { t in
                            Text(t.1).tag(t.0)
                        }
                    }
                } footer: {
                    Text(typeHint).foregroundStyle(.secondary)
                }

                if !isMatch {
                    Section {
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
        case "PORT": return "目的端口等于该值时命中"
        case "RULE-SET": return "引用 rule-providers 里的规则集，值填名称或规则集 URL"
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
        case "PORT": return "8080"
        case "RULE-SET": return "规则集名称，或 https://…/rules.yaml"
        default: return ""
        }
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
            if draft.type == "PORT", UInt16(v) == nil {
                error = "端口必须是 1-65535 的数字"
                return
            }
            draft.value = v
        }
        onSave(draft)
    }
}
