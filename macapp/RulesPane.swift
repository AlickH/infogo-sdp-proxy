import SwiftUI

/// 规则页：分流规则的列表与编辑。
///
/// 数据直接读写配置档案的 `rules`（Clash 格式的 `TYPE,值,策略`），
/// 与「配置」面板是同一份数据——不存在两套独立的规则存储。
struct RulesPane: View {
    @ObservedObject var model: AppModel
    @ObservedObject var store = ProfileStore.shared

    @State private var editing: RuleDraft?
    /// 订阅配置里的规则：刷新会被整份覆盖，只能查看不能改。
    @State private var viewing: String?
    private var isSubscribed: Bool {
        store.entries.first { $0.id == store.activeID }?.mode == .subscription
    }

    private var rules: [String] { store.mergedRules }
    /// 前 localCount 条是本地规则，其余来自订阅。
    private var localCount: Int { store.localRules.count }

    private func isLocalRule(_ idx: Int) -> Bool { idx < localCount }

    /// 把合并列表还原成本地规则（只取本地段）。
    private func applyLocal(_ list: [String]) {
        store.setLocalRules(Array(list.prefix(localCount)))
        model.applyProfileChange()
    }

    var body: some View {
        // 与代理/设置页同一套：Form(.grouped)。灰底白卡、内边距、圆角、
        // 亮暗适配全部由系统给，不用手写 SectionBlock 的边距去凑。
        Form {
            Section {
                if rules.isEmpty {
                    Text("暂无规则，所有流量按引擎路由走")
                        .font(.system(size: 11)).foregroundColor(.secondary)
                } else {
                    ForEach(Array(rules.enumerated()), id: \.offset) { idx, line in
                        ruleRow(idx: idx, line: line)
                    }
                }
            } header: {
                Text("分流规则")
            } footer: {
                Text("按顺序匹配，首条命中。MATCH 是兜底。")
            }
        }
        .formStyle(.grouped)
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

    private var header: some View {
        VStack(alignment: .leading, spacing: 2) {
            Text("分流规则").font(.system(size: 15, weight: .semibold))
            Text("按顺序匹配，首条命中。MATCH 是兜底。")
                .font(.system(size: 11)).foregroundColor(.secondary)
        }
    }

    private func ruleRow(idx: Int, line: String) -> some View {
        let parsed = ProfileRule.parse(line)
        let isMatch = parsed?.kind == .match
        return HStack(spacing: 10) {
            Text("\(idx + 1).")
                .font(.system(size: 10)).foregroundColor(.secondary)
                .frame(width: 20, alignment: .trailing)

            Text(parsed?.kind.rawValue ?? "?")
                .font(.system(size: 9)).foregroundColor(.secondary)
                // 类型标签必须单行：DOMAIN-KEYWORD 这类长标签在固定宽度里
                // 会被折成两行，把整行高度撑乱。先固定尺寸再给最小宽度，
                // 保证对齐的同时不换行。
                .lineLimit(1)
                .fixedSize(horizontal: true, vertical: false)
                .padding(.horizontal, 5).padding(.vertical, 1)
                .background(Color.secondary.opacity(0.12))
                .clipShape(RoundedRectangle(cornerRadius: 3))
                .frame(width: 104, alignment: .leading)

            Text(parsed?.value ?? line)
                .font(.system(size: 11, design: .monospaced))
                .lineLimit(1)

            Spacer()

            SourceBadge(local: isLocalRule(idx))

            Text(parsed?.policy ?? "-")
                .font(.system(size: 10, weight: .medium))
                .foregroundColor(.accentColor)

            Image(systemName: "chevron.right")
                .font(.system(size: 9, weight: .semibold))
                .foregroundColor(.secondary)
                .opacity(0.5)
        }
        .padding(.vertical, 6)
        .contentShape(Rectangle())
        .onTapGesture {
            if isLocalRule(idx) { editing = RuleDraft(from: line, index: idx) }
            else { viewing = line }
        }
        .contextMenu {
            if isLocalRule(idx) {
                Button("编辑") { editing = RuleDraft(from: line, index: idx) }
                if !isMatch {
                    Button("删除", role: .destructive) { remove(at: idx) }
                }
            } else {
                Button("查看订阅内容") { viewing = line }
            }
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

    private func save(_ list: [String]) {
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
