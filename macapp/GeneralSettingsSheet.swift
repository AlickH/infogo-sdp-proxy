import SwiftUI

/// 通用设置：与单条隧道/节点无关的全局项。
///
/// 目前只有「跳过代理」——相当于 Surge 的 skip-proxy。
/// 命中的地址永远走物理网卡，不进隧道。
struct GeneralSettingsSheet: View {
    @ObservedObject var model: AppModel
    @Environment(\.dismiss) private var dismiss

    @State private var newEntry = ""
    @State private var error = ""

    var body: some View {
        VStack(spacing: 0) {
            sheetHeader("通用设置", onCancel: { dismiss() }, onConfirm: { dismiss() })

            Form {
                Section {
                    ForEach(model.skipProxy, id: \.self) { entry in
                        HStack {
                            Text(entry)
                                .font(.system(size: 12, design: .monospaced))
                            Spacer()
                            Button {
                                model.removeSkipProxy(entry)
                            } label: {
                                Image(systemName: "minus.circle")
                            }
                            .buttonStyle(.borderless)
                        }
                    }
                    if model.skipProxy.isEmpty {
                        Text("暂无条目")
                            .font(.system(size: 11))
                            .foregroundStyle(.secondary)
                    }
                } header: {
                    Text("跳过代理")
                } footer: {
                    Text("这些地址永远直连，不进入隧道。可填 IP（8.8.8.8）或网段（192.168.0.0/16）。"
                         + "用于保护本地服务、内网地址，或万一规则都不命中时保住关键连通性。")
                        .foregroundStyle(.secondary)
                }

                Section {
                    HStack {
                        TextField("IP 或网段", text: $newEntry)
                            .font(.system(size: 12, design: .monospaced))
                            .onSubmit { addEntry() }
                        Button("添加") { addEntry() }
                            .disabled(newEntry.trimmingCharacters(in: .whitespaces).isEmpty)
                    }
                    if !error.isEmpty {
                        Text(error).font(.system(size: 11)).foregroundStyle(.red)
                    }
                }
            }
            .formStyle(.grouped)
            .scrollContentBackground(.hidden)
        }
        .frame(width: 480, height: 420)
    }

    private func addEntry() {
        let v = newEntry.trimmingCharacters(in: .whitespaces)
        guard !v.isEmpty else { return }
        // 允许裸 IP 或 CIDR；裸 IP 补成 /32
        let cidr = v.contains("/") ? v : v + "/32"
        let parts = cidr.split(separator: "/")
        guard parts.count == 2,
              let len = Int(parts[1]), (0...32).contains(len),
              PublicDNS.isIPv4(String(parts[0])) else {
            error = "格式无效，需要 IPv4 或 CIDR（如 192.168.0.0/16）"
            return
        }
        guard !model.skipProxy.contains(cidr) else {
            error = "已存在"
            return
        }
        model.addSkipProxy(cidr)
        newEntry = ""
        error = ""
    }
}
