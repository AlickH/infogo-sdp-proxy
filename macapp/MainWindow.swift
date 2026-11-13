import SwiftUI
import AppKit

/// 主窗口的侧边栏条目。
enum MainSection: String, CaseIterable, Identifiable {
    case overview
    case rules
    case policy
    case logs
    case sdp
    case wireguard
    case tailscale

    var id: String { rawValue }

    var title: String {
        switch self {
        case .overview: return "概览"
        case .rules: return "规则"
        case .policy: return "策略"
        case .logs: return "日志"
        case .sdp: return "SDP 代理"
        case .wireguard: return "WireGuard"
        case .tailscale: return "Tailscale"
        }
    }

    var symbol: String {
        switch self {
        case .overview: return "gauge.with.dots.needle.33percent"
        case .rules: return "list.bullet.rectangle"
        case .policy: return "point.3.connected.trianglepath.dotted"
        case .logs: return "text.alignleft"
        case .sdp: return "shield.lefthalf.filled"
        case .wireguard: return "lock.shield"
        case .tailscale: return "network"
        }
    }

    /// 侧边栏分组：nil 表示顶层（不带标题）
    var group: String? {
        switch self {
        case .overview, .rules, .policy, .logs: return nil
        case .sdp, .wireguard, .tailscale: return "代理"
        }
    }

    /// 顶层入口（按显示顺序）
    static let topLevel: [MainSection] = [.overview, .rules, .policy, .logs]
    /// 归入「代理」分组的入口
    static let proxied: [MainSection] = [.sdp, .wireguard, .tailscale]
}

/// 主窗口：左侧导航 + 右侧内容（Surge 那种形态）。
struct MainWindowView: View {
    @ObservedObject var model: AppModel
    @State private var selection: MainSection = .overview
    /// 编辑表单的显示状态提升到这里：页面右上角的「新建」和页内的
    /// 「编辑」都要能弹出同一个表单。
    @State private var showWGSheet = false
    @State private var showWGTextImport = false
    @State private var wgImportText = ""
    @State private var showTSSheet = false
    /// 规则页的编辑面板状态提升到窗口层：工具栏按钮要能打开它
    @State private var showRuleEditor = false
    /// 配置面板（代理详情 + 规则）
    @State private var showProfile = false
    /// 通用设置面板（跳过代理列表）
    @State private var showGeneralSettings = false
    /// 日志页的搜索词。提到窗口层是因为 .searchable 挂在标题栏上，
    /// 由系统渲染搜索框，页面本身不再自己画。
    @State private var logSearch = ""
    /// 搜索框是否展开。系统 .searchable 在工具栏上不会自动收起，
    /// 所以自建一个图标按钮控制展开/收起。
    @State private var logSearchOpen = false
    /// 节点添加面板
    @State private var showNodeSheet = false
    @State private var newNodeID = ""

    var body: some View {
        NavigationSplitView {
            List(selection: $selection) {
                ForEach(MainSection.topLevel) { section in
                    Label(section.title, systemImage: section.symbol)
                        .tag(section)
                }
                // 三个协议实现放进同一个分组：它们是同一条隧道的参与者，
                // 不是三条独立的隧道，平铺在顶层会让人误以为各管各的。
                Section("代理") {
                    ForEach(MainSection.proxied) { section in
                        Label(section.title, systemImage: section.symbol)
                            .tag(section)
                    }
                }
            }
            .navigationSplitViewColumnWidth(min: 170, ideal: 190, max: 230)
            .listStyle(.sidebar)
        } detail: {
            // 所有页面都放进同一个 ScrollView：滚动时标题栏才会呈现
            // 系统的透明/毛玻璃效果。概览页用 GeometryReader 撑到可视高度，
            // 好让开关居中、卡片贴底。
            // 概览页需要撑满可视高度（开关居中、卡片贴底），其余页面自然高度。
            // 外层 GeometryReader 拿到的就是内容区真实可视尺寸，比估算屏幕高度可靠。
            GeometryReader { outer in
                Group {
                    if selection == .overview {
                        // 概览页自己撑满，开关居中、卡片贴底
                        OverviewPane(model: model)
                            .frame(width: outer.size.width - 48,
                                   height: outer.size.height - 32)
                            .padding(.horizontal, 24)
                            .padding(.vertical, 16)
                    } else if selection == .logs {
                        // 日志页自己管滚动：套在外层 ScrollView 里的话，
                        // 日志框会跟着页面一起滚，筛选栏也会被推走。
                        //
                        // searchable 只挂在日志页上：挂在根视图会让所有页面
                        // 的标题栏都出现搜索框（日志搜索对其它页没有意义）。
                        LogsPane(model: model, search: $logSearch)
                            // 系统搜索组件（macOS 14+）：isPresented 控制
                            // 展开/收起——未展开时工具栏只显示搜索图标，
                            // 点击图标后系统自己接管展开与聚焦。
                            .searchable(
                                text: $logSearch,
                                isPresented: $logSearchOpen,
                                placement: .toolbar,
                                prompt: "搜索日志"
                            )
                            // 收起搜索或离开日志页时清空关键字：
                            // 否则框虽然收起了，过滤还在悄悄生效。
                            .onChange(of: logSearchOpen) { _, open in
                                if !open { logSearch = "" }
                            }
                            .onDisappear { logSearch = ""; logSearchOpen = false }
                            .padding(.horizontal, 24)
                            .padding(.vertical, 16)
                    } else {
                        ScrollView {
                            detail
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .padding(.horizontal, 24)
                                .padding(.vertical, 16)
                        }
                    }
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
            }
            // 标题栏只显示主标题（当前页名），按钮由系统工具栏承载
            .navigationTitle(selection.title)
            .toolbarTitleDisplayMode(.inlineLarge)
            .toolbar { toolbarContent }
            .sheet(isPresented: $showGeneralSettings) {
                GeneralSettingsSheet(model: model)
            }
            .sheet(isPresented: $showProfile) {
                ProfileSheet(model: model)
            }
            .sheet(isPresented: $showWGTextImport) {
                WGTextImportSheet(
                    text: $wgImportText,
                    onImport: { raw in
                        let ok = model.importWG(text: raw, name: "粘贴导入")
                        if ok { showWGTextImport = false }
                        return ok
                    },
                    onCancel: { showWGTextImport = false }
                )
            }
        }
        .frame(minWidth: 760, minHeight: 560)
    }

    /// 概览页内容：不放在 ScrollView 里，才能让开关居中、卡片贴底
    /// 每页专属的右上角按钮：直接放进系统工具栏
    @ToolbarContentBuilder
    private var toolbarContent: some ToolbarContent {
        switch selection {
        case .overview:
            ToolbarItem(placement: .primaryAction) {
                Button {
                    showGeneralSettings = true
                } label: {
                    Label("通用设置", systemImage: "gearshape")
                }
                .help("跳过代理列表等全局设置")
            }
            // 按需连接放在概览页右上角：它是隧道级别的全局设置，
            // 与页面中央的总开关同属一类，不该散落在各功能页里。
            ToolbarItem(placement: .primaryAction) {
                Toggle(isOn: Binding(
                    get: { model.vpnOnDemand },
                    set: { model.setVPNonDemand($0) }
                )) {
                    Label("按需连接", systemImage: "bolt.horizontal.circle")
                }
                .toggleStyle(.button)
                .help("按需连接：联网时由系统自动建立隧道")
            }

        case .rules:
            // 页面级主按钮统一放标题栏：与「导入 / 新建」等其它页面一致，
            // 避免按钮在页面里到处飘。
            ToolbarItem(placement: .primaryAction) {
                Button {
                    showRuleEditor = true
                } label: {
                    Label("添加规则", systemImage: "plus")
                }
                .help("添加分流规则")
            }

        case .logs:
            ToolbarItem(placement: .primaryAction) {
                Button {
                    LogStore.shared.scheduleReload()
                } label: {
                    Label("刷新", systemImage: "arrow.clockwise")
                }
                .help("重新读取日志")
            }

        case .policy:
            ToolbarItem(placement: .primaryAction) {
                Button {
                    newNodeID = ""
                    showNodeSheet = true
                } label: {
                    Label("添加节点", systemImage: "plus")
                }
                .help("添加 WireGuard / Tailscale 节点")
            }

        case .sdp:
            ToolbarItem(placement: .primaryAction) {
                Button { model.relogin() } label: {
                    Label("重新登录", systemImage: "arrow.triangle.2.circlepath")
                }
                .help("重新登录")
            }

        case .wireguard:
            ToolbarItem(placement: .primaryAction) {
                Button { WireGuardPane.importPanel(model) } label: {
                    Label("导入", systemImage: "square.and.arrow.down")
                }
                .help("导入 .conf 配置文件")
            }
            ToolbarItem(placement: .primaryAction) {
                Button {
                    wgImportText = ""
                    showWGTextImport = true
                } label: {
                    Label("文本导入", systemImage: "doc.on.clipboard")
                }
                .help("从文本粘贴导入（wg-quick 格式）")
            }
            ToolbarItem(placement: .primaryAction) {
                Button {
                    model.newWGConfigDraft()
                    showWGSheet = true
                } label: {
                    Label("新建", systemImage: "plus")
                }
                .help("新建配置")
            }

        case .tailscale:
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
        }
    }

    @ViewBuilder
    private var detail: some View {
        switch selection {
        case .overview: OverviewPane(model: model)
        case .rules: RulesPane(model: model, showEditor: $showRuleEditor)
        // 日志页由外层单独渲染（不套 ScrollView），这里不会被走到
        case .logs: EmptyView()
        case .policy: PolicyPane(model: model,
                                 showSheet: $showNodeSheet,
                                 newNodeID: $newNodeID)
        case .sdp: SDPPane(model: model)
        case .wireguard: WireGuardPane(model: model, showSheet: $showWGSheet)
        case .tailscale: TailscalePane(model: model, showSheet: $showTSSheet)
        }
    }
}
