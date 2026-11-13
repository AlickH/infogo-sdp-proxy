import SwiftUI
import AppKit

/// 主窗口的侧边栏条目。
enum MainSection: String, CaseIterable, Identifiable {
    case overview
    case sdp
    case wireguard
    case tailscale

    var id: String { rawValue }

    var title: String {
        switch self {
        case .overview: return "概览"
        case .sdp: return "SDP 代理"
        case .wireguard: return "WireGuard"
        case .tailscale: return "Tailscale"
        }
    }

    var symbol: String {
        switch self {
        case .overview: return "gauge.with.dots.needle.33percent"
        case .sdp: return "shield.lefthalf.filled"
        case .wireguard: return "lock.shield"
        case .tailscale: return "network"
        }
    }

    /// 页面标题下方的一句话说明
    var subtitle: String {
        switch self {
        case .overview: return "总开关与三个功能的启用状态"
        case .sdp: return "透明代理：接管内网网段，按规则转发"
        case .wireguard: return "三层隧道：对端按明文包源地址回包"
        case .tailscale: return "tsnet 用户态数据面：支持 DERP 中继与直连"
        }
    }
}

/// 每个页面左上角的标题 + 图标
struct PageHeader: View {
    let section: MainSection

    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: section.symbol)
                .font(.system(size: 22, weight: .medium))
                .foregroundColor(.accentColor)
                .frame(width: 30)
            VStack(alignment: .leading, spacing: 2) {
                Text(section.title)
                    .font(.system(size: 18, weight: .semibold))
                Text(section.subtitle)
                    .font(.system(size: 11))
                    .foregroundColor(.secondary)
            }
            Spacer()
        }
    }
}

/// 主窗口：左侧导航 + 右侧内容（Surge 那种形态）。
struct MainWindowView: View {
    @ObservedObject var model: AppModel
    @State private var selection: MainSection = .overview

    var body: some View {
        NavigationSplitView {
            List(MainSection.allCases, selection: $selection) { section in
                Label(section.title, systemImage: section.symbol)
                    .tag(section)
            }
            .navigationSplitViewColumnWidth(min: 170, ideal: 190, max: 230)
            .listStyle(.sidebar)
        } detail: {
            ScrollView {
                VStack(alignment: .leading, spacing: 20) {
                    PageHeader(section: selection)
                    detail
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(24)
            }
            // NavigationSplitView 的窗口标题靠它建立；去掉会导致 Window 场景
            // 创建不出可见窗口。这里固定为 App 名，页面标题由 PageHeader 呈现。
            .navigationTitle("SDP 代理")
        }
        .frame(minWidth: 760, minHeight: 560)
    }

    @ViewBuilder
    private var detail: some View {
        switch selection {
        case .overview: OverviewPane(model: model)
        case .sdp: SDPPane(model: model)
        case .wireguard: WireGuardPane(model: model)
        case .tailscale: TailscalePane(model: model)
        }
    }
}
