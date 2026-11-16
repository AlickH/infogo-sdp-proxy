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
                // 多行字符串里每行开头的缩进会被保留，正文中间也不能有
                // 额外的连续空格——那会把一句话拆成左右两列。这里用单行
                // 分段，靠 VStack 控制行距。
                VStack(alignment: .leading, spacing: 6) {
                    Text("默认仅用 TUN 接管全局流量。开启后，同时把系统代理指向本机 \(String(MergedVPN.localProxyPort)) 端口，认代理的 App 直接走代理，省去数据包重组与解析的开销，USER-AGENT 等需要读取请求头的规则也才可用。")
                    Text("不认代理的 App 与 UDP 流量仍由 TUN 接管，因此是叠加而非替代。少数 App 可能在代理模式下无法正常工作。")
                }
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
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
