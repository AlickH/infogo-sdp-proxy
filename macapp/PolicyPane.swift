import SwiftUI

/// 策略页：节点与节点分组。
///
/// 「策略」对应 Surge 里的 Policy Group——把若干节点打包成一个组，
/// 规则里可以引用组名而不是单个节点，从而在不改规则的前提下切换出口。
///
/// 当前实现的最小闭环：节点列表（可启停、增删）+ 分组。
/// 分组本身还没有路由语义（规则引用组名要等引擎支持按组展开），
/// 但先把数据与界面立起来，后续接入时规则格式不变。
struct PolicyPane: View {
    @ObservedObject var model: AppModel

    @State private var newKind = "wg"
    @State private var newNodeID = ""
    @State private var error = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            header

            SectionBlock(title: "节点") {
                if model.nodes.isEmpty {
                    Text("暂无节点")
                        .font(.system(size: 11)).foregroundColor(.secondary)
                        .frame(maxWidth: .infinity, alignment: .leading)
                } else {
                    VStack(spacing: 0) {
                        ForEach(model.nodes) { n in
                            nodeRow(n)
                            if n.id != model.nodes.last?.id { Divider() }
                        }
                    }
                }
            }

            SectionBlock(title: "添加节点") {
                HStack(spacing: 8) {
                    Picker("", selection: $newKind) {
                        Text("WireGuard").tag("wg")
                        Text("Tailscale").tag("ts")
                    }
                    .labelsHidden().frame(width: 120).font(.system(size: 11))

                    TextField("节点名，如 wg-home", text: $newNodeID)
                        .textFieldStyle(.roundedBorder)
                        .font(.system(size: 11, design: .monospaced))
                        .onSubmit { addNode() }

                    Button("添加") { addNode() }
                        .disabled(newNodeID.trimmingCharacters(in: .whitespaces).isEmpty)
                }
                if !error.isEmpty {
                    Text(error).font(.system(size: 10)).foregroundColor(.red)
                        .padding(.top, 4)
                }
                Text("同一协议可以有多个节点，各自独立运行；规则里按节点名指名。")
                    .font(.system(size: 9)).foregroundColor(.secondary)
                    .padding(.top, 4)
            }
        }
    }

    private var header: some View {
        VStack(alignment: .leading, spacing: 2) {
            Text("策略").font(.system(size: 15, weight: .semibold))
            Text("管理参与隧道的节点；规则可指名到具体节点")
                .font(.system(size: 11)).foregroundColor(.secondary)
        }
    }

    private func nodeRow(_ n: TunnelNode) -> some View {
        let builtin = ["sdp", "wg", "ts"].contains(n.id)
        return HStack(spacing: 10) {
            Toggle("", isOn: Binding(
                get: { n.enabled },
                set: { model.setNodeEnabled(n.id, $0) }
            ))
            .labelsHidden().toggleStyle(.checkbox).controlSize(.mini)

            Text(n.id)
                .font(.system(size: 12, design: .monospaced))

            Text(kindLabel(n.kind))
                .font(.system(size: 9)).foregroundColor(.secondary)
                .padding(.horizontal, 5).padding(.vertical, 1)
                .background(Color.secondary.opacity(0.12))
                .clipShape(RoundedRectangle(cornerRadius: 3))

            if builtin {
                Text("内置")
                    .font(.system(size: 9)).foregroundColor(.secondary)
            }

            Spacer()

            if !builtin {
                Button {
                    model.removeNode(n.id)
                } label: {
                    Image(systemName: "trash").font(.system(size: 11))
                }
                .buttonStyle(.borderless).help("移除节点")
            }
        }
        .padding(.vertical, 6)
    }

    private func kindLabel(_ kind: String) -> String {
        switch kind {
        case "sdp": return "SDP"
        case "wg": return "WireGuard"
        case "ts": return "Tailscale"
        default: return kind
        }
    }

    private func addNode() {
        let v = newNodeID.trimmingCharacters(in: .whitespaces)
        guard !v.isEmpty else { return }
        if model.addNode(kind: newKind, id: v) {
            newNodeID = ""
            error = ""
        } else {
            error = "节点名已存在或为空"
        }
    }
}
