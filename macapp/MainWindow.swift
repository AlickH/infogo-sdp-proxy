import SwiftUI
import AppKit

/// 主窗口的侧边栏条目。
enum MainSection: String, CaseIterable, Identifiable {
    case overview
    case rules
    case general
    case policy
    case requests
    case diagnostics
    case logs
    case proxies
    /// 扩展（Addon）：一份叠加在主配置之上的配置，可启用/禁用。
    case addons
    case settings

    var id: String { rawValue }

    var title: String {
        switch self {
        case .overview: return "概览"
        case .rules: return "规则"
        case .general: return "通用"
        case .policy: return "策略"
        case .requests: return "请求"
        case .diagnostics: return "诊断"
        case .logs: return "日志"
        case .proxies: return "代理"
        case .addons: return "扩展"
        case .settings: return "设置"
        }
    }

    var symbol: String {
        switch self {
        case .overview: return "gauge.with.dots.needle.33percent"
        case .rules: return "list.bullet.rectangle"
        case .general: return "switch.2"
        case .policy: return "point.3.connected.trianglepath.dotted"
        case .requests: return "arrow.up.arrow.down.circle"
        case .diagnostics: return "waveform.path.ecg"
        case .logs: return "text.alignleft"
        case .proxies: return "target"
        case .addons: return "puzzlepiece.extension"
        case .settings: return "gearshape"
        }
    }

    /// 侧边栏图标的基色（HSB）。亮暗两套渐变和符号色都由它推导，
    /// 用系统色的话同一个 Color 会随环境解析出两套值，推不出稳定的明暗梯度。
    var swatch: (hue: Double, saturation: Double, brightness: Double) {
        switch self {
        case .overview: return (0.587, 1.00, 1.00)
        case .proxies: return (0.097, 1.00, 1.00)
        case .addons: return (0.935, 0.72, 0.95)
        case .policy: return (0.777, 0.63, 0.87)
        case .rules: return (0.375, 0.74, 0.78)
        case .general: return (0.580, 0.55, 0.90)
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
        .overview, .proxies, .policy, .rules, .general, .addons, .requests, .diagnostics, .logs, .settings,
    ]
}

/// 主窗口：左侧导航 + 右侧内容（Surge 那种形态）。
/// 不在窗口根部观察 AppModel，避免任意状态变化牵连整个分栏与内容页重建。
struct MainWindowView: View {
    let model: AppModel
    @State private var selection: MainSection = .overview
    /// 正在新建的代理类型（nil 表示不显示表单）
    @State private var newProxyType: String?
    /// 是否正在新建代理组（订阅源）
    @State private var showNewProvider = false
    /// 代理页右上角 UDP / QUIC 选项弹窗
    @State private var showProxyOptionsPopover = false
    @StateObject private var nav = Navigation()
    /// 换页时的淡入（NavigationStack 在 macOS 上默认没有过渡动画）。
    @State private var pageFade: Double = 1
    @ObservedObject private var tour = SnapshotTour.shared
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

    var body: some View {
        NavigationSplitView {
            List(selection: $selection) {
                ForEach(MainSection.topLevel) { section in
                    HStack(spacing: 7) {
                        IconTile(symbol: section.symbol,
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
                        LogsPane(search: $logSearch)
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
                    } else if selection == .proxies || selection == .rules || selection == .general
                                || selection == .policy || selection == .settings
                                || selection == .addons
                                || selection == .requests || selection == .diagnostics {
                        // 这几页自己管滚动（Form / List / Table）：套在外层
                        // ScrollView 里会没有固有高度，内容区整个空白；再加
                        // 24/16 的 padding 也会和它们自带的内边距叠加，各页
                        // 边距不一致。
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
                    ProfileEditorPage(entryID: id, model: model, nav: nav)
                case .dns:
                    DnsSettingsPage(nav: nav)
                case .geoip:
                    GeoIPSettingsPage(nav: nav)
                case .mitm:
                    MITMSettingsPage(nav: nav)
                case .capture:
                    CapturePane()
                case .generalLocalProxy:
                    GeneralLocalProxyPage()
                case .generalBypass:
                    GeneralBypassPage()
                case .generalFakeIP:
                    GeneralFakeIPPage()
                case .generalTesting:
                    GeneralTestingPage()
                case .generalHTTPMisc:
                    GeneralHTTPMiscPage()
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
            .sheet(isPresented: $showNewProvider) {
                ProxyGroupEditSheet(existingName: nil)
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
            }
        }
        .frame(minWidth: 760, minHeight: 560)
        .onAppear {
            NEStateStore.shared.addObserver()
            OverviewTrafficStore.shared.startObserving(vpnOn: model.vpnOn)
        }
        .onDisappear {
            OverviewTrafficStore.shared.stopObserving()
            NEStateStore.shared.removeObserver()
        }
        .onReceive(model.$vpnOn.removeDuplicates()) { on in
            OverviewTrafficStore.shared.updateVPNState(on)
        }
        .onReceive(model.$vpnConnectedDate.removeDuplicates()) { connectedDate in
            if connectedDate != nil {
                OverviewProbeStore.shared.scheduleRefreshAfterVPNConnect()
            }
        }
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
                ToolbarOnDemandToggle(model: model)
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
                        Label("重置规则命中计数", systemImage: "arrow.counterclockwise")
                    }
                    // 菜单项默认可能只渲染标题，显式要求图标 + 文字。
                    .labelStyle(.titleAndIcon)
                    .help("把每条规则的命中次数清零")
                } label: {
                    // 不带圈：标题栏上的圆形底会与系统工具栏图标的样式打架。
                    Label("更多", systemImage: "ellipsis")
                }
                .menuIndicator(.hidden)
            }

        case .requests:
            // 请求页一秒一次向扩展取实时数据，不需要手动刷新入口。
            ToolbarItem(placement: .primaryAction) { EmptyView() }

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
            //
            // 按协议档分组，与代理页卡片的分区同一套口径：菜单里二十多个
            // 平铺项看不出谁归哪类，分组后能直接对上页面上的颜色。
            // 组内按显示名排序：`NativeProxyTypes.all` 的声明顺序是「先做完
            // 的在前」的迁移历史，对用户没有意义。
            ToolbarItem(placement: .primaryAction) {
                // 订阅档案不能从界面加节点（下次拉取就覆盖），置灰并说明去路。
                Menu {
                    Menu {
                        ForEach(ProxyFamily.allCases) { family in
                            let entries = NativeProxyTypes.all
                                .filter { $0.type != "sdp" && ProxyFamily.of($0.type) == family }
                                .sorted { $0.title.localizedStandardCompare($1.title) == .orderedAscending }
                            if !entries.isEmpty {
                                Section(family.title) {
                                    ForEach(entries, id: \.type) { e in
                                        Button(e.title) {
                                            // 菜单还在关闭动画里时立刻弹 sheet 会被吞掉，
                                            // 放到下一个 runloop 再设
                                            DispatchQueue.main.async { newProxyType = e.type }
                                        }
                                    }
                                }
                            }
                        }
                    } label: {
                        Label("代理", systemImage: "target")
                            .labelStyle(.titleAndIcon)
                    }
                    .labelStyle(.titleAndIcon)
                    Button {
                        DispatchQueue.main.async { showNewProvider = true }
                    } label: {
                        Label("代理组", systemImage: "arrow.down.circle")
                            .labelStyle(.titleAndIcon)
                    }
                    .labelStyle(.titleAndIcon)
                } label: {
                    Label("添加", systemImage: "plus")
                }
                .menuIndicator(.hidden)
                .disabled(ProfileStore.shared.activeIsSubscription)
                .help(ProfileStore.shared.activeIsSubscription
                      ? "订阅配置不能直接添加节点，请到「扩展」页添加"
                      : "添加代理或代理组")
            }

            ToolbarItem(placement: .primaryAction) {
                Button {
                    showProxyOptionsPopover.toggle()
                } label: {
                    Label("代理选项", systemImage: "ellipsis.circle")
                }
                .help("UDP 回退行为与 QUIC 屏蔽模式")
                .popover(isPresented: $showProxyOptionsPopover, arrowEdge: .bottom) {
                    ProxyOptionsPopover()
                }
            }

        case .addons:
            ToolbarItem(placement: .primaryAction) {
                Button {
                    // 交给扩展页弹新建表单：那边保存后才落盘，取消不留空壳。
                    NotificationCenter.default.post(name: .addonCreateRequested, object: nil)
                } label: {
                    Label("新建扩展", systemImage: "plus")
                }
                .help("新建一个扩展")
            }

        case .settings, .diagnostics, .general:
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
        case .general: GeneralPane(nav: nav)
        // 日志页由外层单独渲染（不套 ScrollView），这里不会被走到
        case .logs: EmptyView()
        case .requests: RequestsPane()
        case .diagnostics: DiagnosticsPane()
        case .policy: PolicyPane(model: model)
        case .proxies: ProxiesPane()
        case .addons: AddonsPane(model: model)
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
                    ToolbarPulsingSymbolView(isActive: model.vpnOn)
                        .frame(width: 16, height: 16)

                    if model.vpnOn, let connectedDate = model.vpnConnectedDate {
                        ToolbarDurationText(connectedDate: connectedDate)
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

}

/// 独立的按需连接按钮叶：仅订阅 AppModel 的开关状态，避免 MainWindowView 根视图订阅整个 model。
private struct ToolbarOnDemandToggle: View {
    @ObservedObject var model: AppModel

    var body: some View {
        Toggle(isOn: Binding(
            get: { model.vpnOnDemand },
            set: { model.setVPNonDemand($0) }
        )) {
            Label("按需连接", systemImage: "bolt.horizontal.circle")
        }
        .toggleStyle(.button)
        .help("按需连接：联网时由系统自动建立隧道")
    }
}

/// 独立的连接时长叶：用 GlyphixTextFx + 1s 定时器替代 TimelineView + SwiftUI numericText。
private struct ToolbarDurationText: View {
    let connectedDate: Date
    @State private var durationText: String = "00:00:00"

    private static let durationFont = NSFont.monospacedDigitSystemFont(ofSize: 12, weight: .medium)

    var body: some View {
        Text(durationText)
            .font(.system(size: 12, weight: .medium))
            .monospacedDigit()
            .hidden()
            .overlay(alignment: .leading) {
                GlyphixNumericLabelRepresentable(
                    text: durationText,
                    nsFont: Self.durationFont,
                    nsColor: .labelColor
                )
                .allowsHitTesting(false)
            }
            .onAppear {
                durationText = Self.formattedDuration(from: connectedDate, to: Date())
            }
            .task(id: connectedDate) {
                while !Task.isCancelled {
                    let next = Self.formattedDuration(from: connectedDate, to: Date())
                    if next != durationText { durationText = next }
                    try? await Task.sleep(for: .seconds(1))
                }
            }
    }

    private static func formattedDuration(from start: Date, to now: Date) -> String {
        let total = max(0, Int(now.timeIntervalSince(start)))
        let hours = total / 3600
        let minutes = (total % 3600) / 60
        let seconds = total % 60
        return String(format: "%02d:%02d:%02d", hours, minutes, seconds)
    }
}

/// 纯 Core Animation 呼吸状态图标：视觉与 `.symbolEffect(.pulse)` 一致，
/// 但动画完全交由 WindowServer 在 Render Server 侧插值，避免每帧唤醒主线程 UpdateCycle。
private struct ToolbarPulsingSymbolView: NSViewRepresentable {
    let isActive: Bool

    func makeNSView(context: Context) -> ToolbarPulsingSymbolNSView {
        let view = ToolbarPulsingSymbolNSView()
        view.apply(isActive: isActive)
        return view
    }

    func updateNSView(_ nsView: ToolbarPulsingSymbolNSView, context: Context) {
        nsView.apply(isActive: isActive)
    }
}

private final class ToolbarPulsingSymbolNSView: NSView {
    private let imageView = NSImageView()
    private var currentActive: Bool?

    override init(frame frameRect: NSRect) {
        super.init(frame: frameRect)
        wantsLayer = true
        imageView.wantsLayer = true
        imageView.imageScaling = .scaleProportionallyDown
        imageView.translatesAutoresizingMaskIntoConstraints = false
        addSubview(imageView)
        NSLayoutConstraint.activate([
            imageView.centerXAnchor.constraint(equalTo: centerXAnchor),
            imageView.centerYAnchor.constraint(equalTo: centerYAnchor),
            imageView.widthAnchor.constraint(lessThanOrEqualTo: widthAnchor),
            imageView.heightAnchor.constraint(lessThanOrEqualTo: heightAnchor),
        ])
    }

    required init?(coder: NSCoder) {
        fatalError("init(coder:) has not been implemented")
    }

    func apply(isActive: Bool) {
        guard currentActive != isActive else { return }
        currentActive = isActive

        let symbolName = isActive
            ? "point.topleft.down.to.point.bottomright.curvepath.fill"
            : "point.topleft.down.to.point.bottomright.curvepath"
        let config = NSImage.SymbolConfiguration(pointSize: 13, weight: .semibold)
        imageView.image = NSImage(systemSymbolName: symbolName, accessibilityDescription: nil)?
            .withSymbolConfiguration(config)
        imageView.contentTintColor = isActive ? .systemGreen : .secondaryLabelColor

        guard let iconLayer = imageView.layer else { return }
        iconLayer.removeAnimation(forKey: "caPulse")
        if isActive {
            let anim = CABasicAnimation(keyPath: "opacity")
            anim.fromValue = 1.0
            anim.toValue = 0.35
            anim.duration = 0.9
            anim.autoreverses = true
            anim.repeatCount = .infinity
            anim.timingFunction = CAMediaTimingFunction(name: .easeInEaseOut)
            iconLayer.add(anim, forKey: "caPulse")
        } else {
            iconLayer.opacity = 1.0
        }
    }
}

private struct ProxyOptionsPopover: View {
    @ObservedObject private var store = ProfileStore.shared

    private var readOnly: Bool { store.activeIsSubscription }

    private var udpBehaviourBinding: Binding<String> {
        Binding(
            get: {
                let raw = (store.profile.general.udpPolicyNotSupportedBehaviour ?? "REJECT").uppercased()
                return raw == "DIRECT" ? "DIRECT" : "REJECT"
            },
            set: { newValue in
                guard !readOnly else { return }
                var profile = store.profile
                profile.general.udpPolicyNotSupportedBehaviour = newValue
                _ = store.replace(text: ProfileCodec.serialize(profile, matching: store.text))
                MergedVPN.shared.applyConfigLive()
            }
        )
    }

    private var quicModeBinding: Binding<String> {
        Binding(
            get: {
                let raw = (store.profile.general.blockQUICMode ?? "per-policy").lowercased()
                return ["per-policy", "all-proxy", "all"].contains(raw) ? raw : "per-policy"
            },
            set: { newValue in
                guard !readOnly else { return }
                var profile = store.profile
                profile.general.blockQUICMode = newValue
                _ = store.replace(text: ProfileCodec.serialize(profile, matching: store.text))
                MergedVPN.shared.applyConfigLive()
            }
        )
    }

    var body: some View {
        Form {
            Section {
                Picker("UDP 回退行为", selection: udpBehaviourBinding) {
                    Text("直连").tag("DIRECT")
                    Text("阻止").tag("REJECT")
                }
                .pickerStyle(.menu)
                .font(.system(size: 12))
                .disabled(readOnly)
            } footer: {
                Text("并非所有代理服务器都支持 UDP 转发，当一个 UDP 会话尝试使用一个不支持 UDP 转发的代理服务器时，默认回退至阻止或直连。")
                    .font(.system(size: 10))
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }

            Section {
                Picker("QUIC 屏蔽模式", selection: quicModeBinding) {
                    Text("按代理设置").tag("per-policy")
                    Text("所有代理").tag("all-proxy")
                    Text("全部（含直连）").tag("all")
                }
                .pickerStyle(.menu)
                .font(.system(size: 12))
                .disabled(readOnly)
            } footer: {
                Text("全局调整是否阻止 QUIC 流量：\n· 按代理设置：由各代理的「阻止 QUIC」选项决定，此为默认值。\n· 所有代理：阻止所有经由代理的 QUIC 流量。\n· 全部（含直连）：阻止所有 QUIC 流量，包括直连。")
                    .font(.system(size: 10))
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }

            if readOnly {
                Section {
                    Text("订阅配置为只读，无法直接修改。")
                        .font(.system(size: 10))
                        .foregroundStyle(.secondary)
                }
            }
        }
        .formStyle(.grouped)
        .frame(width: 340)
        .fixedSize(horizontal: false, vertical: true)
    }
}
