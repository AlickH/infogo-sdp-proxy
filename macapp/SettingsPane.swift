import SwiftUI
import AppKit

/// 设置页。
///
/// 目前只有「配置列表」——多份配置档案的入口。以后有更多全局项
/// （更新、外观等）也放这里，保持「系统设置」那种一列条目的形态。
struct SettingsPane: View {
    @ObservedObject var model: AppModel
    @ObservedObject var store = ProfileStore.shared
    @State private var showProfiles = false
    @ObservedObject private var tour = SnapshotTour.shared

    var body: some View {
        Form {
            Section {
                Button {
                    showProfiles = true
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
        }
        .formStyle(.grouped)
        .sheet(isPresented: $showProfiles) {
            ProfileListSheet(model: model)
        }
        // 调试快照：由 SnapshotTour 打开配置列表
        .onReceive(tour.$showProfileList) { want in
            showProfiles = want
        }
    }

    private var activeName: String {
        store.entries.first { $0.id == store.activeID }?.name ?? "默认配置"
    }
}
