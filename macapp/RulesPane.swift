import SwiftUI

/// 规则页：分流规则的列表与编辑。
///
/// 编辑方式参照 Surge：一个独立的编辑面板，字段包括
/// 启用 / 类型 / 值 / 策略（出站）/ 备注。
/// 规则按顺序生效、首条命中，因此列表上的顺序即优先级。
struct RulesPane: View {
    @ObservedObject var model: AppModel
    /// 由标题栏的「添加规则」按下时置 true，这里据此弹出编辑面板。
    @Binding var showEditor: Bool

    @State private var editing: RuleDraft?

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            header

            SectionBlock(title: "分流规则") {
                if model.routingRules.isEmpty {
                    Text("暂无规则，所有流量按隧道路由走")
                        .font(.system(size: 11)).foregroundColor(.secondary)
                        .frame(maxWidth: .infinity, alignment: .leading)
                } else {
                    VStack(spacing: 0) {
                        ForEach(Array(model.routingRules.enumerated()), id: \.offset) { idx, rule in
                            ruleRow(idx: idx, rule: rule)
                            if idx != model.routingRules.count - 1 { Divider() }
                        }
                    }
                }
            }

            // 兜底：不写 FINAL 时由引擎路由决定
            SectionBlock(title: "其余流量") {
                HStack(spacing: 8) {
                    Text("未命中任何规则时")
                        .font(.system(size: 11)).foregroundColor(.secondary)
                    Spacer()
                    Picker("", selection: Binding(
                        get: { model.routingRules.first { $0["type"] == "final" }?["outbound"] ?? "" },
                        set: { model.setFinalRule(outbound: $0.isEmpty ? nil : $0) }
                    )) {
                        Text("跟随引擎路由").tag("")
                        ForEach(model.outboundChoices, id: \.self) { o in
                            Text(outboundLabel(o)).tag(o)
                        }
                    }
                    .labelsHidden()
                    .frame(width: 140)
                    .font(.system(size: 11))
                }
            }
        }
        .onChange(of: showEditor) { _, pressed in
            guard pressed else { return }
            editing = RuleDraft.newRule(
                defaultOutbound: model.outboundChoices.first { $0 != "direct" && $0 != "reject" } ?? "direct")
            showEditor = false
        }
        .sheet(item: $editing) { draft in
            RuleEditSheet(
                draft: draft,
                outboundChoices: model.outboundChoices,
                onSave: { saved in
                    model.upsertRoutingRule(saved.asRule(), at: draft.index)
                    editing = nil
                },
                onCancel: { editing = nil }
            )
        }
    }

    private var header: some View {
        VStack(alignment: .leading, spacing: 2) {
            Text("分流规则").font(.system(size: 15, weight: .semibold))
            Text("按顺序匹配，首条命中决定流量走哪条隧道")
                .font(.system(size: 11)).foregroundColor(.secondary)
        }
    }

    private func ruleRow(idx: Int, rule: [String: String]) -> some View {
        let enabled = (rule["enabled"] ?? "true") != "false"
        return HStack(spacing: 10) {
            Toggle("", isOn: Binding(
                get: { enabled },
                set: { v in
                    var r = rule
                    r["enabled"] = v ? "true" : "false"
                    model.upsertRoutingRule(r, at: idx)
                }
            ))
            .labelsHidden().toggleStyle(.checkbox).controlSize(.mini)

            Text("\(idx + 1).")
                .font(.system(size: 10)).foregroundColor(.secondary)
                .frame(width: 18, alignment: .trailing)

            Text(typeLabel(rule["type"] ?? ""))
                .font(.system(size: 9)).foregroundColor(.secondary)
                .padding(.horizontal, 5).padding(.vertical, 1)
                .background(Color.secondary.opacity(0.12))
                .clipShape(RoundedRectangle(cornerRadius: 3))
                .frame(width: 76, alignment: .leading)

            Text(rule["value"] ?? "")
                .font(.system(size: 11, design: .monospaced))
                .foregroundColor(enabled ? .primary : .secondary)
                .lineLimit(1)

            Spacer()

            Text(outboundLabel(rule["outbound"] ?? ""))
                .font(.system(size: 10, weight: .medium))
                .foregroundColor(.accentColor)

            Button {
                editing = RuleDraft(from: rule, index: idx)
            } label: {
                Image(systemName: "pencil").font(.system(size: 11))
            }
            .buttonStyle(.borderless).help("编辑规则")

            Button {
                model.removeRoutingRule(at: idx)
            } label: {
                Image(systemName: "trash").font(.system(size: 11))
            }
            .buttonStyle(.borderless).help("删除规则")
        }
        .padding(.vertical, 6)
        .contentShape(Rectangle())
        .onTapGesture { editing = RuleDraft(from: rule, index: idx) }
    }

    private func typeLabel(_ t: String) -> String {
        switch t {
        case "ip-cidr": return "IP CIDR"
        case "final": return "FINAL"
        case "domain": return "DOMAIN"
        case "domain-suffix": return "域后缀"
        default: return t.uppercased()
        }
    }

    private func outboundLabel(_ name: String) -> String {
        switch name {
        case "direct": return "直连"
        case "reject": return "拒绝"
        case "sdp": return "SDP"
        case "wg": return "WireGuard"
        case "ts": return "Tailscale"
        default: return name
        }
    }
}

// MARK: - 规则草稿

/// 编辑中的规则。用独立结构而不是直接改字典，好处是取消时不会污染原数据。
struct RuleDraft: Identifiable {
    let id = UUID()
    /// 编辑已有序号；nil 表示新增
    var index: Int?

    var enabled = true
    var type = "ip-cidr"
    var value = ""
    var outbound = "direct"
    var comment = ""
    /// 参考图里 Surge 的「扩展匹配」：同时看 SNI 与 Host。
    /// 当前引擎只做 IP 层，先保留字段，等域名匹配落地后生效。
    var extendedMatching = false

    static func newRule(defaultOutbound: String) -> RuleDraft {
        var d = RuleDraft()
        d.outbound = defaultOutbound
        return d
    }

    init() {}

    init(from rule: [String: String], index: Int) {
        self.index = index
        self.enabled = (rule["enabled"] ?? "true") != "false"
        self.type = rule["type"] ?? "ip-cidr"
        self.value = rule["value"] ?? ""
        self.outbound = rule["outbound"] ?? "direct"
        self.comment = rule["comment"] ?? ""
        self.extendedMatching = (rule["extended"] ?? "false") == "true"
    }

    func asRule() -> [String: String] {
        [
            "type": type,
            "value": value.trimmingCharacters(in: .whitespaces),
            "outbound": outbound,
            "enabled": enabled ? "true" : "false",
            "comment": comment,
            "extended": extendedMatching ? "true" : "false",
        ]
    }
}

// MARK: - 规则编辑面板

struct RuleEditSheet: View {
    @State var draft: RuleDraft
    let outboundChoices: [String]
    var onSave: (RuleDraft) -> Void
    var onCancel: () -> Void

    @State private var error = ""

    private static let types: [(String, String)] = [
        ("ip-cidr", "IP CIDR"),
        ("final", "FINAL"),
    ]

    private var isFinal: Bool { draft.type == "final" }

    var body: some View {
        // 用系统 Form 的 grouped 样式：分组行、右对齐控件、行间分隔线
        // 全部由系统绘制，与 macOS 的偏好设置面板一致。
        VStack(spacing: 0) {
            sheetHeader("规则", onCancel: onCancel, onConfirm: save)

            Form {
                Section {
                    Toggle("启用", isOn: $draft.enabled)

                    Picker("类型", selection: $draft.type) {
                        ForEach(Self.types, id: \.0) { t in
                            Text(t.1).tag(t.0)
                        }
                    }
                } footer: {
                    Text(typeHint).foregroundStyle(.secondary)
                }

                if !isFinal {
                    Section {
                        TextField("值", text: $draft.value, prompt: Text(valuePlaceholder))
                            .font(.system(size: 12, design: .monospaced))
                            .onSubmit { save() }
                    }
                }

                if !isFinal {
                    Section {
                        Toggle("扩展匹配", isOn: $draft.extendedMatching)
                    } footer: {
                        Text("同时匹配 HTTPS 的 SNI 与 HTTP 的 Host。当前引擎只做 IP 层匹配，该选项暂不生效。")
                            .foregroundStyle(.secondary)
                    }
                }

                Section {
                    Picker("策略", selection: $draft.outbound) {
                        ForEach(outboundChoices, id: \.self) { o in
                            Text(label(o)).tag(o)
                        }
                    }

                    TextField("备注", text: $draft.comment, prompt: Text("可选"))
                }

                if !error.isEmpty {
                    Section {
                        Label(error, systemImage: "exclamationmark.triangle.fill")
                            .foregroundStyle(.red)
                            .font(.system(size: 11))
                    }
                }
            }
            .formStyle(.grouped)
            .scrollContentBackground(.hidden)
        }
        .frame(width: 460, height: 520)
    }

    private var typeHint: String {
        switch draft.type {
        case "ip-cidr": return "目的 IP 落在该网段时命中，如 192.168.1.0/24"
        case "final": return "兜底规则：其余所有流量都走它，始终排在最后"
        default: return ""
        }
    }

    private var valuePlaceholder: String {
        draft.type == "ip-cidr" ? "192.168.1.0/24" : ""
    }

    private func label(_ o: String) -> String {
        switch o {
        case "direct": return "直连"
        case "reject": return "拒绝"
        case "sdp": return "SDP"
        case "wg": return "WireGuard"
        case "ts": return "Tailscale"
        default: return o
        }
    }

    private func save() {
        if !isFinal {
            let v = draft.value.trimmingCharacters(in: .whitespaces)
            guard !v.isEmpty else {
                error = "请填写值"
                return
            }
            if draft.type == "ip-cidr" && !isValidCIDR(v) {
                error = "CIDR 格式无效，需要 IPv4，如 192.168.1.0/24"
                return
            }
            draft.value = v
        } else {
            draft.value = ""
        }
        onSave(draft)
    }

    private func isValidCIDR(_ s: String) -> Bool {
        let parts = s.split(separator: "/")
        guard parts.count == 2, let len = Int(parts[1]), (0...32).contains(len) else { return false }
        return PublicDNS.isIPv4(String(parts[0]))
    }
}

/// 面板顶栏：✕ / 标题 / ✓。规则与节点两个面板共用，保证形制一致。
@ViewBuilder
func sheetHeader(_ title: String,
                 onCancel: @escaping () -> Void,
                 onConfirm: @escaping () -> Void) -> some View {
    VStack(spacing: 0) {
        HStack {
            Button(action: onCancel) {
                Image(systemName: "xmark")
                    .font(.system(size: 12, weight: .semibold))
                    .frame(width: 28, height: 28)
                    .background(Color.secondary.opacity(0.15))
                    .clipShape(Circle())
            }
            .buttonStyle(.borderless)

            Spacer()
            Text(title).font(.system(size: 13, weight: .semibold))
            Spacer()

            Button(action: onConfirm) {
                Image(systemName: "checkmark")
                    .font(.system(size: 12, weight: .semibold))
                    .foregroundColor(.white)
                    .frame(width: 28, height: 28)
                    .background(Color.accentColor)
                    .clipShape(Circle())
            }
            .buttonStyle(.borderless)
        }
        .padding(.horizontal, 14).padding(.vertical, 10)
        Divider()
    }
}
