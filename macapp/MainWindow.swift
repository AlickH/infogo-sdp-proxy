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

    /// 侧边栏图标的基色（HSB）。亮暗两套渐变和符号色都由它推导，
    /// 用系统色的话同一个 Color 会随环境解析出两套值，推不出稳定的明暗梯度。
    var swatch: (hue: Double, saturation: Double, brightness: Double) {
        switch self {
        case .overview: return (0.587, 1.00, 1.00)
        case .proxies: return (0.097, 1.00, 1.00)
        case .policy: return (0.777, 0.63, 0.87)
        case .rules: return (0.375, 0.74, 0.78)
        case .requests: return (0.553, 0.78, 0.90)
        case .diagnostics: return (0.009, 0.81, 1.00)
        case .logs: return (0.669, 0.60, 0.84)
        case .settings: return (0.667, 0.03, 0.58)
        }
    }

    /// 顶层入口（按显示顺序）
    ///
    /// 「代理」只有一个入口。之前是 SDP / WireGuard / Tailscale 三条硬编码
    /// 的固定项，与配置文件里的实际代理无关——订阅配置加载后侧边栏仍显示
    /// 这三个，而它们在该配置里根本不存在。
    static let topLevel: [MainSection] = [
        .overview, .proxies, .policy, .rules, .requests, .diagnostics, .logs, .settings,
    ]
}

/// 侧边栏条目图标：仿系统设置的圆角色块。
///
/// 亮色是基色的轻微渐变块 + 白符号；暗色是系统暗色图标的近黑渐变块
/// （中性灰，不带走色）+ 彩色符号。块的立体感只靠一条顶部亮边和一点投影，
/// 再重就会盖过图标本身。
private struct SidebarIconTile: View {
    let symbol: String
    let swatch: (hue: Double, saturation: Double, brightness: Double)
    /// 选中行的底色是强调色，暗色样式的深色块和彩色符号在那儿都读不出来，
    /// 所以选中时一律用亮色样式。
    let isSelected: Bool

    @Environment(\.colorScheme) private var colorScheme

    private static let size: CGFloat = 20
    private static let cornerRadius: CGFloat = 6

    var body: some View {
        Image(systemName: symbol)
            .font(.system(size: 11, weight: .semibold))
            .foregroundStyle(glyph)
            .frame(width: Self.size, height: Self.size)
            .background {
                let shape = RoundedRectangle(cornerRadius: Self.cornerRadius,
                                             style: .continuous)
                shape
                    .fill(LinearGradient(colors: base, startPoint: .top, endPoint: .bottom))
                    .overlay {
                        shape.fill(LinearGradient(
                            colors: [.white.opacity(glossOpacity), .clear],
                            startPoint: .top,
                            endPoint: .bottom
                        ))
                    }
                    .overlay {
                        shape.strokeBorder(
                            LinearGradient(
                                colors: [.white.opacity(rimTop), .white.opacity(rimBottom)],
                                startPoint: .top,
                                endPoint: .bottom
                            ),
                            lineWidth: 0.5
                        )
                    }
                    .shadow(color: .black.opacity(usesDarkStyle ? 0.30 : 0.12),
                            radius: 1, y: 0.6)
            }
    }

    private var usesDarkStyle: Bool {
        colorScheme == .dark && !isSelected
    }

    private var glyph: Color {
        if usesDarkStyle {
            return shade(saturation: swatch.saturation,
                         brightness: min(1, swatch.brightness * 1.10))
        }
        return .white
    }

    /// 亮色是这块基色的轻微渐变；暗色按系统暗色图标用中性近黑渐变。
    private var base: [Color] {
        if usesDarkStyle {
            return [Color(white: 0.13), Color(white: 0.06)]
        }
        return [
            shade(saturation: swatch.saturation * 0.94,
                  brightness: min(1, swatch.brightness * 1.06)),
            shade(saturation: swatch.saturation,
                  brightness: swatch.brightness * 0.92),
        ]
    }

    private var glossOpacity: Double {
        usesDarkStyle ? 0.06 : 0.10
    }

    private var rimTop: Double {
        usesDarkStyle ? 0.16 : 0.32
    }

    private var rimBottom: Double {
        usesDarkStyle ? 0.02 : 0.04
    }

    private func shade(saturation: Double, brightness: Double) -> Color {
        Color(hue: swatch.hue, saturation: saturation, brightness: brightness)
    }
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
                    HStack(spacing: 7) {
                        SidebarIconTile(symbol: section.symbol,
                                        swatch: section.swatch,
                                        isSelected: selection == section)
                        Text(section.title)
                    }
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
                        OverviewPane(
                            model: model,
                            onNavigate: { selection = $0 },
                            onOpenRoute: { nav.push($0) }
                        )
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
                                || selection == .requests || selection == .diagnostics {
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
        ToolbarItem(placement: .primaryAction) {
            ToolbarConnectionCapsule(model: model) {
                nav.push(.list)
            }
        }
        if selection == .overview || selection == .rules || selection == .requests || selection == .logs || selection == .proxies {
            ToolbarSpacer(.fixed, placement: .primaryAction)
        }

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
        case .overview:
            OverviewPane(
                model: model,
                onNavigate: { selection = $0 },
                onOpenRoute: { nav.push($0) }
            )
        case .rules: RulesPane()
        // 日志页由外层单独渲染（不套 ScrollView），这里不会被走到
        case .logs: EmptyView()
        case .requests: RequestsPane()
        case .diagnostics: DiagnosticsPane()
        case .policy: PolicyPane(model: model)
        case .proxies: ProxiesPane(model: model)
        case .settings: SettingsPane(model: model, nav: nav)
        }
    }
}

private struct ToolbarConnectionCapsule: View {
    @ObservedObject var model: AppModel
    @ObservedObject private var profileStore = ProfileStore.shared
    var onOpenProfileList: () -> Void

    var body: some View {
        HStack(spacing: 8) {
            Button {
                model.setVPNWanted(!model.vpnOn)
            } label: {
                HStack(spacing: 6) {
                    Image(systemName: model.vpnOn
                        ? "point.topleft.down.to.point.bottomright.curvepath.fill"
                        : "point.topleft.down.to.point.bottomright.curvepath")
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundStyle(model.vpnOn ? Color.green : Color.secondary)
                        .contentTransition(.symbolEffect(.replace))
                        .symbolEffect(.pulse, isActive: model.vpnOn)
                        .animation(.default, value: model.vpnOn)

                    if model.vpnOn, let connectedDate = model.vpnConnectedDate {
                        TimelineView(.periodic(from: .now, by: 1.0)) { context in
                            Text(formattedDuration(from: connectedDate, to: context.date))
                                .font(.system(size: 12, weight: .medium))
                                .monospacedDigit()
                                .contentTransition(.numericText())
                                .foregroundStyle(.primary)
                        }
                    } else {
                        Text(model.vpnStatus)
                            .font(.system(size: 12, weight: .medium))
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }
                }
                .padding(.leading, 6)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .help(model.vpnOn ? "点击断开代理连接" : "点击开启代理连接")

            Rectangle()
                .fill(Color.primary.opacity(0.16))
                .frame(width: 1, height: 14)

            Menu {
                Picker("连接形式", selection: Binding(
                    get: { model.routingMode },
                    set: { model.setRoutingMode($0) }
                )) {
                    ForEach(RoutingMode.allCases) { mode in
                        Label(mode.menuTitle, systemImage: mode.symbol)
                            .labelStyle(.titleAndIcon)
                            .tag(mode)
                    }
                }
                .pickerStyle(.inline)

                if model.routingMode == .global && !model.globalProxyChoices.isEmpty {
                    Divider()
                    Menu {
                        Picker("全局出口", selection: globalProxyBinding) {
                            Label("自动（\(model.defaultGlobalProxyTarget ?? "无")）", systemImage: "bolt.horizontal")
                                .labelStyle(.titleAndIcon)
                                .tag("")
                            ForEach(model.globalProxyChoices, id: \.self) { name in
                                Label(name, systemImage: "server.rack")
                                    .labelStyle(.titleAndIcon)
                                    .tag(name)
                            }
                        }
                        .pickerStyle(.inline)
                    } label: {
                        Label("全局出口", systemImage: "point.3.connected.trianglepath.dotted")
                    }
                }

                Divider()
                Menu {
                    Picker("配置文件", selection: Binding(
                        get: { profileStore.activeID },
                        set: { newID in
                            if ProfileStore.shared.switchTo(newID) {
                                model.applyProfileChange()
                            }
                        }
                    )) {
                        ForEach(profileStore.entries) { entry in
                            Label(entry.name, systemImage: "doc.text")
                                .labelStyle(.titleAndIcon)
                                .tag(entry.id)
                        }
                    }
                    .pickerStyle(.inline)
                    Divider()
                    Button {
                        onOpenProfileList()
                    } label: {
                        Label("管理配置…", systemImage: "doc.on.doc")
                    }
                } label: {
                    Label(activeProfileName, systemImage: "folder")
                }
            } label: {
                HStack(spacing: 4) {
                    Image(systemName: model.routingMode.symbol)
                        .font(.system(size: 11, weight: .semibold))
                    Text(model.routingMode.title)
                        .font(.system(size: 12, weight: .medium))
                        .lineLimit(1)
                }
                .foregroundStyle(.primary)
                .contentShape(Rectangle())
            }
            .menuStyle(.borderlessButton)
            .menuIndicator(.hidden)
            .fixedSize()
            .padding(.trailing, 8)
            .help("切换连接形式")
        }
        .fixedSize()
    }

    private var activeProfileName: String {
        profileStore.entries.first { $0.id == profileStore.activeID }?.name ?? "默认配置"
    }

    private var globalProxyBinding: Binding<String> {
        let choices = model.globalProxyChoices
        return Binding(
            get: {
                let current = model.globalProxy
                if current.isEmpty { return "" }
                return choices.first { $0.caseInsensitiveCompare(current) == .orderedSame } ?? ""
            },
            set: { model.setGlobalProxy($0) }
        )
    }

    private func formattedDuration(from start: Date, to now: Date) -> String {
        let total = max(0, Int(now.timeIntervalSince(start)))
        let hours = total / 3600
        let minutes = (total % 3600) / 60
        let seconds = total % 60
        return String(format: "%02d:%02d:%02d", hours, minutes, seconds)
    }
}
