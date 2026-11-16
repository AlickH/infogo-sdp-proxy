import SwiftUI
import AppKit

/// 设置页。
///
/// 目前只有「配置列表」——多份配置档案的入口。以后有更多全局项
/// （更新、外观等）也放这里，保持「系统设置」那种一列条目的形态。
struct SettingsPane: View {
    @ObservedObject var model: AppModel
    @ObservedObject var store = ProfileStore.shared
    @ObservedObject var nav: Navigation
    @ObservedObject private var tour = SnapshotTour.shared

    var body: some View {
        Form {
            Section {
                Button {
                    nav.push(.list)
                } label: {
                    HStack(spacing: 12) {
                        Image(systemName: "doc.on.doc")
                            .frame(width: 20)
                            .foregroundStyle(.secondary)
                        VStack(alignment: .leading, spacing: 2) {
                            Text("配置列表").font(.system(size: 12))
                            Text("\(store.entries.count) 份 · 当前「\(activeName)」")
                                .font(.system(size: 10)).foregroundStyle(.secondary)
                        }
                        Spacer()
                        Image(systemName: "chevron.right")
                            .font(.system(size: 10, weight: .semibold))
                            .foregroundStyle(.tertiary)
                    }
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
            } header: {
                Text("配置")
            } footer: {
                Text("每份配置是一套完整的代理、策略组与规则。切换后立即生效。")
            }

            Section {
                Toggle(isOn: Binding(
                    get: { MergedVPN.shared.proxyTakeover },
                    set: { MergedVPN.shared.setProxyTakeover($0) }
                )) {
                    Text("代理接管优先")
                }
            } header: {
                Text("接管模式")
            } footer: {
                Text("""
                默认只用 TUN 接管全局流量。打开后，在 TUN 之外同时把系统代理指向本地 "\(MergedVPN.localProxyPort)" 端口：                认系统代理的 App 直接走代理，省掉「数据包重组再解析」的开销，                USER-AGENT 这类需要读取请求头的规则也才有作用。

                不认系统代理的 App（命令行工具、UDP 流量等）仍由 TUN 兜底，                所以是叠加而不是替代。少数 App 可能拒绝在代理模式下工作。
                """)
                    .foregroundStyle(.secondary)
            }
        }
        .formStyle(.grouped)
        // 调试快照：由 SnapshotTour 打开配置列表
        .onReceive(tour.$showProfileList) { want in
            if want { nav.push(.list) }
        }
    }

    private var activeName: String {
        store.entries.first { $0.id == store.activeID }?.name ?? "默认配置"
    }
}
