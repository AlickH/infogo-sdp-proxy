import SwiftUI
import AppKit

/// 主窗口的侧边栏条目。
enum MainSection: String, CaseIterable, Identifiable {
    case overview
    case rules
    case policy
    case requests
    case diagnostics
    case logs
    case proxies
    case settings

    var id: String { rawValue }

    var title: String {
        switch self {
        case .overview: return "概览"
        case .rules: return "规则"
        case .policy: return "策略"
        case .requests: return "请求"
        case .diagnostics: return "诊断"
        case .logs: return "日志"
        case .proxies: return "代理"
        case .settings: return "设置"
        }
    }

    var symbol: String {
        switch self {
        case .overview: return "gauge.with.dots.needle.33percent"
        case .rules: return "list.bullet.rectangle"
        case .policy: return "point.3.connected.trianglepath.dotted"
        case .requests: return "arrow.up.arrow.down.circle"
        case .diagnostics: return "waveform.path.ecg"
        case .logs: return "text.alignleft"
        case .proxies: return "server.rack"
        case .settings: return "gearshape"
        }
    }

    /// 顶层入口（按显示顺序）
    ///
    /// 「代理」只有一个入口。之前是 SDP / WireGuard / Tailscale 三条硬编码
    /// 的固定项，与配置文件里的实际代理无关——订阅配置加载后侧边栏仍显示
    /// 这三个，而它们在该配置里根本不存在。
    static let topLevel: [MainSection] = [
        .overview, .rules, .policy, .requests, .diagnostics, .logs, .proxies, .settings,
    ]
}

/// 主窗口：左侧导航 + 右侧内容（Surge 那种形态）。
struct MainWindowView: View {
    @ObservedObject var model: AppModel
    @State private var selection: MainSection = .overview
    /// 正在新建的代理类型（nil 表示不显示表单）
    @State private var newProxyType: String?
    @StateObject private var nav = Navigation()
    /// 换页时的淡入（NavigationStack 在 macOS 上默认没有过渡动画）。
    @State private var pageFade: Double = 1
    @ObservedObject private var tour = SnapshotTour.shared
    /// 编辑表单的显示状态提升到这里：页面右上角的「新建」和页内的
    /// 「编辑」都要能弹出同一个表单。
    @State private var showWGSheet = false
    @State private var showWGTextImport = false
    @State private var wgImportText = ""
    @State private var showTSSheet = false
    /// 规则页的编辑面板状态提升到窗口层：工具栏按钮要能打开它
    /// 配置面板（代理详情 + 规则）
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
            }
            .navigationSplitViewColumnWidth(min: 170, ideal: 190, max: 230)
            .listStyle(.sidebar)
        } detail: {
            NavigationStack(path: $nav.path) {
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
                    } else if selection == .proxies || selection == .rules
                                || selection == .policy || selection == .settings
                                || selection == .requests {
                        // 这四页都是 Form(.grouped)：自己管滚动、背景与
                        // 内边距。套在外层 ScrollView 里会没有固有高度，
                        // 内容区整个空白；再加 24/16 的 padding 也会和
                        // Form 自带的内边距叠加，各页边距不一致。
                        detail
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
            .navigationDestination(for: ProfileRoute.self) { route in
                switch route {
                case .list:
                    ProfileListView(model: model, nav: nav)
                case .editor(let id):
                    ProfileEditorPage(entryID: id, model: model)
                case .dns:
                    DnsSettingsPage(nav: nav)
                case .geoip:
                    GeoIPSettingsPage(nav: nav)
                case .mitm:
                    MITMSettingsPage(nav: nav)
                case .capture:
                    CapturePane()
                }
            }
            .toolbarTitleDisplayMode(.inlineLarge)
            .toolbar { toolbarContent }
            // NavigationStack 在 macOS 上换页是瞬切，没有过渡；这里给内容一次
            // 很短的淡入，进出二级页面时有「换页」的感知，不改变布局。
            .opacity(pageFade)
            .onChange(of: nav.path) {
                pageFade = 0.55
                withAnimation(.easeOut(duration: 0.22)) { pageFade = 1 }
            }
            // 切换侧边栏等于换了一个导航语境，之前返回留下的前进历史作废。
            .onChange(of: selection) { _, _ in nav.clearForward() }
            .sheet(item: Binding(
                get: { newProxyType.map(ProxyTypeBox.init) },
                set: { newProxyType = $0?.type }
            )) { box in
                ProxyEditSheet(type: box.type)
            }
            .sheet(isPresented: $showGeneralSettings) {
                GeneralSettingsSheet(model: model)
            }
            // 调试快照：由 SnapshotTour 驱动页面切换与 sheet 开合
            .onReceive(tour.$section) { target in
                if let target { selection = target }
            }
            .onReceive(tour.$showProfileEditor) { want in
                if want { nav.push(.editor(ProfileStore.shared.activeID)) }
            }
            .onReceive(tour.$captureRoute) { want in
                if want {
                    if nav.path.last != .capture { nav.push(.capture) }
                } else if nav.path.last == .capture {
                    nav.back()
                }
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
        }
        .frame(minWidth: 760, minHeight: 560)
    }

    private struct ProxyTypeBox: Identifiable {
        let type: String
        var id: String { type }
    }

    /// 概览页内容：不放在 ScrollView 里，才能让开关居中、卡片贴底
    /// 每页专属的右上角按钮：直接放进系统工具栏
    @ToolbarContentBuilder
    private var toolbarContent: some ToolbarContent {
        switch selection {
        case .overview:
            ToolbarItem(placement: .primaryAction) {
                Button {
                    nav.push(.editor(ProfileStore.shared.activeID))
                } label: {
                    Label("配置", systemImage: "slider.horizontal.3")
                }
                .help("代理详情与分流规则")
            }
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
                    NotificationCenter.default.post(name: .ruleAdd, object: nil)
                } label: {
                    Label("添加规则", systemImage: "plus")
                }
                .help("添加分流规则")
            }
            // 「更多」：不常用但作用于整页的操作收在这里，避免标题栏堆图标。
            ToolbarItem(placement: .primaryAction) {
                Menu {
                    Button {
                        NotificationCenter.default.post(name: .ruleResetHits, object: nil)
                    } label: {
                        Label("重置规则匹配计数", systemImage: "arrow.counterclockwise")
                    }
                    // 菜单项默认可能只渲染标题，显式要求图标 + 文字。
                    .labelStyle(.titleAndIcon)
                    .help("把每条规则的命中次数清零；NE 重启时也会自动清零")
                } label: {
                    // 不带圈：标题栏上的圆形底会与系统工具栏图标的样式打架。
                    Label("更多", systemImage: "ellipsis")
                }
                .menuIndicator(.hidden)
            }

        case .requests:
            ToolbarItem(placement: .primaryAction) {
                Button {
                    // 请求页每 2 秒自己读状态文件，这里只是给一个手动入口。
                    NotificationCenter.default.post(name: .reloadRequests, object: nil)
                } label: {
                    Label("刷新", systemImage: "arrow.clockwise")
                }
                .help("刷新请求列表")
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
            // 策略组由配置文件定义（proxy-groups），页面只读展示；
            // 新增/修改走「配置」面板，避免两处入口。
            ToolbarItem(placement: .primaryAction) { EmptyView() }

        case .proxies:
            // 「+」：新建节点。菜单项来自「已迁移到原生实现」的类型清单，
            // 迁移一个协议就多一个选项，没有原生实现的类型不出现在这里。
            ToolbarItem(placement: .primaryAction) {
                Menu {
                    ForEach(NativeProxyTypes.all, id: \.type) { e in
                        Button(e.title) {
                            // 菜单还在关闭动画里时立刻弹 sheet 会被吞掉，
                            // 放到下一个 runloop 再设
                            DispatchQueue.main.async { newProxyType = e.type }
                        }
                    }
                } label: {
                    Label("添加代理", systemImage: "plus")
                }
                .menuIndicator(.hidden)
                .help("添加代理节点")
            }

        case .settings, .diagnostics:
            ToolbarItem(placement: .primaryAction) { EmptyView() }
        }
    }

    @ViewBuilder
    private var detail: some View {
        switch selection {
        case .overview: OverviewPane(model: model)
        case .rules: RulesPane(model: model)
        // 日志页由外层单独渲染（不套 ScrollView），这里不会被走到
        case .logs: EmptyView()
        case .requests: RequestsPane(model: model)
        case .diagnostics: DiagnosticsPane()
        case .policy: PolicyPane(model: model)
        case .proxies: ProxiesPane(model: model)
        case .settings: SettingsPane(model: model, nav: nav)
        }
    }
}
