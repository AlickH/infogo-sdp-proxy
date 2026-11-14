import SwiftUI

/// 策略页：策略组（proxy-groups）。
///
/// 一个组包含若干代理，规则引用组名而不是单个代理。这样切换出口
/// 只改组内的选择，不用改规则。
///
/// 数据直接读写配置档案——组是配置的一部分，与代理、规则同源，
/// 不存在另一套需要同步的节点列表。
struct PolicyPane: View {
    @ObservedObject var model: AppModel
    @ObservedObject var store = ProfileStore.shared

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            header

            if store.profile.proxyGroups.isEmpty {
                emptyState
            } else {
                ForEach(Array(store.profile.proxyGroups.enumerated()), id: \.element.id) { idx, group in
                    groupCard(index: idx, group: group)
                }
            }
        }
    }

    private var header: some View {
        VStack(alignment: .leading, spacing: 2) {
            Text("策略组").font(.system(size: 15, weight: .semibold))
            Text("规则可以引用组名；切换出口只需改组内成员，不用改规则")
                .font(.system(size: 11)).foregroundColor(.secondary)
        }
    }

    private var emptyState: some View {
        VStack(spacing: 8) {
            Text("还没有策略组")
                .font(.system(size: 12)).foregroundColor(.secondary)
            Text("在「配置」里用 proxy-groups 添加，例如：")
                .font(.system(size: 10)).foregroundColor(.secondary)
            Text("""
            proxy-groups:
              - name: 自动
                type: select
                proxies: [wg-home, wg-office]
            """)
            .font(.system(size: 10, design: .monospaced))
            .padding(8)
            .background(Color.secondary.opacity(0.08))
            .clipShape(RoundedRectangle(cornerRadius: 6))
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private func groupCard(index: Int, group: Profile.ProxyGroup) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 6) {
                Text(group.name).font(.system(size: 12, weight: .medium))
                Text(group.type)
                    .font(.system(size: 9)).foregroundColor(.secondary)
                    .padding(.horizontal, 5).padding(.vertical, 1)
                    .background(Color.secondary.opacity(0.12))
                    .clipShape(RoundedRectangle(cornerRadius: 3))
                Spacer()
            }
            if group.proxies.isEmpty {
                Text("没有成员").font(.system(size: 10)).foregroundColor(.secondary)
            } else if group.type.lowercased() == "select" {
                // select 组由用户手选；没选过时显示第一个成员作为实际生效值
                HStack(spacing: 8) {
                    Text("当前出口").font(.system(size: 10)).foregroundColor(.secondary)
                    Picker("", selection: Binding(
                        get: { MergedTunnel.shared.selection(for: group.name)
                               ?? group.proxies.first ?? "" },
                        set: { model.setGroupSelection(group.name, $0) }
                    )) {
                        ForEach(group.proxies, id: \.self) { m in
                            Text(m).tag(m)
                        }
                    }
                    .labelsHidden().frame(width: 160).font(.system(size: 11))
                    Spacer()
                }
            } else {
                Text(group.proxies.joined(separator: " → "))
                    .font(.system(size: 10, design: .monospaced))
                    .foregroundColor(.secondary)
                if group.type.lowercased() == "fallback" {
                    Text("（按顺序取第一个健康的成员）")
                        .font(.system(size: 9)).foregroundColor(.secondary)
                } else if group.type.lowercased() == "url-test" {
                    Text("（按隧道活跃度排序；不是真实延迟——WireGuard 无法主动测 RTT）")
                        .font(.system(size: 9)).foregroundColor(.secondary)
                }
            }
        }
        .padding(10)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color.secondary.opacity(0.06))
        .clipShape(RoundedRectangle(cornerRadius: 8))
    }
}
