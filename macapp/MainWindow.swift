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

/// 主窗口：左侧导航 + 右侧内容（Surge 那种形态）。
struct MainWindowView: View {
    @ObservedObject var model: AppModel
    @State private var selection: MainSection = .overview
    /// 编辑表单的显示状态提升到这里：页面右上角的「新建」和页内的
    /// 「编辑」都要能弹出同一个表单。
    @State private var showWGSheet = false
    @State private var showTSSheet = false
    @State private var showResources = false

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
                    detail
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(24)
            }
            // 大标题 + 小标题交给系统标题栏渲染（macOS 的 large title 形态），
            // 按钮放在工具栏里，位置与外观都由系统负责。
            .navigationTitle(selection.title)
            .navigationSubtitle(selection.subtitle)
            .toolbarTitleDisplayMode(.inlineLarge)
            .toolbar { toolbarContent }
        }
        .frame(minWidth: 760, minHeight: 560)
    }

    /// 每页专属的右上角按钮：直接放进系统工具栏
    @ToolbarContentBuilder
    private var toolbarContent: some ToolbarContent {
        switch selection {
        case .overview:
            ToolbarItem(placement: .primaryAction) {
                Button {
                    model.showLogs.toggle()
                    if model.showLogs { model.syncLogsForCurrentTab() }
                } label: {
                    Label("日志", systemImage: "doc.text")
                }
                .help("日志")
            }
            ToolbarItem(placement: .primaryAction) {
                Button { model.quit() } label: {
                    Label("退出", systemImage: "power")
                }
                .help("退出")
            }

        case .sdp:
            if !model.resources.isEmpty {
                ToolbarItem(placement: .primaryAction) {
                    Button {
                        showResources.toggle()
                    } label: {
                        Label("可用资源", systemImage: "list.bullet.rectangle")
                    }
                    .help("可用资源")
                }
            }
            if model.state == "scanning" || model.state == "login_required" {
                ToolbarItem(placement: .primaryAction) {
                    Button { model.refreshQR() } label: {
                        Label("刷新二维码", systemImage: "arrow.clockwise")
                    }
                    .help("刷新二维码")
                }
            }
            if model.state == "connected" || model.state == "offline" {
                ToolbarItem(placement: .primaryAction) {
                    Button { model.relogin() } label: {
                        Label("重新登录", systemImage: "arrow.triangle.2.circlepath")
                    }
                    .help("重新登录")
                }
            }
            ToolbarItem(placement: .primaryAction) {
                Button { model.quit() } label: {
                    Label("退出", systemImage: "power")
                }
                .help("退出")
            }

        case .wireguard:
            ToolbarItem(placement: .primaryAction) {
                Button { WireGuardPane.importPanel(model) } label: {
                    Label("导入 .conf", systemImage: "square.and.arrow.down")
                }
                .help("导入 .conf 配置文件")
            }
            ToolbarItem(placement: .primaryAction) {
                Button {
                    model.newWGConfigDraft()
                    showWGSheet = true
                } label: {
                    Label("新建配置", systemImage: "plus")
                }
                .help("新建配置")
            }
            ToolbarItem(placement: .primaryAction) {
                Button { model.quit() } label: {
                    Label("退出", systemImage: "power")
                }
                .help("退出")
            }

        case .tailscale:
            if !model.tsNeedsRelocation,
               model.tsBackendState == "NeedsLogin" || !model.tsLoginURL.isEmpty {
                ToolbarItem(placement: .primaryAction) {
                    Button {
                        if model.tsLoginURL.isEmpty { model.loginTS() } else { model.openTSLogin() }
                    } label: {
                        Label(model.tsLoginURL.isEmpty ? "登录 Tailscale" : "打开登录链接",
                              systemImage: model.tsLoginURL.isEmpty ? "person.badge.key" : "safari")
                    }
                    .help(model.tsLoginURL.isEmpty ? "登录 Tailscale" : "打开登录链接")
                }
            }
            ToolbarItem(placement: .primaryAction) {
                Button {
                    if let id = model.tsActiveID { model.editTSDraft(id) }
                    else { model.newTSConfigDraft() }
                    showTSSheet = true
                } label: {
                    Label("高级设置", systemImage: "gearshape")
                }
                .help("高级设置")
            }
            ToolbarItem(placement: .primaryAction) {
                Button { model.quit() } label: {
                    Label("退出", systemImage: "power")
                }
                .help("退出")
            }
        }
    }

    @ViewBuilder
    private var detail: some View {
        switch selection {
        case .overview: OverviewPane(model: model)
        case .sdp: SDPPane(model: model, showResources: $showResources)
        case .wireguard: WireGuardPane(model: model, showSheet: $showWGSheet)
        case .tailscale: TailscalePane(model: model, showSheet: $showTSSheet)
        }
    }
}
