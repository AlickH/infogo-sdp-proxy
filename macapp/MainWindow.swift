import SwiftUI
import FlameShared
import AppKit
import Combine

/// 主窗口的侧边栏条目。
enum MainSection: String, CaseIterable, Identifiable {
    case overview
    case rules
    case general
    case policy
    case requests
    /// 流量抓包（L7 MITM）与原始数据包抓取（L3 PCAP）。
    case capture
    case gateway
    case diagnostics
    case logs
    case proxies
    /// 扩展（Addon）：一份叠加在主配置之上的配置，可启用/禁用。
    case addons
    /// HTTPS 解密（MITM）、改写与脚本。
    case mitm
    case settings

    var id: String { rawValue }

    var title: String {
        switch self {
        case .overview: return "概览"
        case .rules: return "规则"
        case .general: return "通用"
        case .policy: return "策略"
        case .requests: return "请求"
        case .capture: return "抓包"
        case .gateway: return "网关"
        case .diagnostics: return "诊断"
        case .logs: return "日志"
        case .proxies: return "代理"
        case .addons: return "扩展"
        case .mitm: return "解密"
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
        case .capture: return "square.stack.3d.down.right"
        case .gateway: return "rectangle.connected.to.line.below"
        case .diagnostics: return "waveform.path.ecg"
        case .logs: return "text.alignleft"
        case .proxies: return "target"
        case .addons: return "puzzlepiece.extension"
        case .mitm: return "lock.shield"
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
        case .mitm: return (0.440, 0.72, 0.82)
        case .policy: return (0.777, 0.63, 0.87)
        case .rules: return (0.375, 0.74, 0.78)
        case .general: return (0.580, 0.55, 0.90)
        case .requests: return (0.553, 0.78, 0.90)
        case .capture: return (0.840, 0.62, 0.90)
        case .gateway: return (0.485, 0.78, 0.84)
        case .diagnostics: return (0.009, 0.81, 1.00)
        case .logs: return (0.669, 0.60, 0.84)
        case .settings: return (0.667, 0.03, 0.58)
        }
    }

    /// 侧边栏与菜单栏「前往页面」共用的分组结构，保持两处完全对齐。
    struct SidebarGroup: Identifiable {
        let title: String
        let sections: [MainSection]
        var id: String { title }
    }

    static let groups: [SidebarGroup] = [
        SidebarGroup(title: "核心", sections: [.overview, .proxies, .policy, .rules]),
        SidebarGroup(title: "监控与能力", sections: [.requests, .capture, .mitm, .gateway, .addons]),
        SidebarGroup(title: "系统", sections: [.diagnostics, .logs, .general, .settings]),
    ]

    /// 默认顶层入口（按显示顺序）。`gateway` 常驻显示：未连接 Helper 时展示纯沙盒局域网代理与服务状态，连接后自动点亮透明旁路由与 DHCP。
    static let topLevel: [MainSection] = groups.flatMap(\.sections)

    static func visibleTopLevel(showGateway: Bool) -> [MainSection] {
        topLevel
    }
}

/// 主窗口共享导航状态：由 AppKit `MainSplitViewController` 持有，
/// 左侧侧边栏与右侧详情区各自通过 `NSHostingController` 独立观察，互不牵连重建。
@MainActor
final class MainWindowState: ObservableObject {
    @Published var selection: MainSection = .overview
    @Published var isSidebarCollapsed: Bool = false
}

/// 主窗口控制器：纯 AppKit `NSWindow` + `NSSplitViewController`，
/// 由 AppKit 原生接管分栏动画与实时尺寸同步，避免 SwiftUI `NavigationSplitView`
/// 在窄窗口展开侧边栏时延迟下发 ProposedViewSize 导致卡片先被挤出右边缘再回弹。
@MainActor
final class MainWindowController: NSWindowController {
    let splitViewController: MainSplitViewController

    init(model: AppModel) {
        let splitVC = MainSplitViewController(model: model)
        self.splitViewController = splitVC

        let window = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 1020, height: 680),
            styleMask: [.titled, .closable, .miniaturizable, .resizable, .fullSizeContentView],
            backing: .buffered,
            defer: false
        )
        window.title = "Flame"
        window.minSize = NSSize(width: 900, height: 560)
        window.toolbarStyle = .unified
        window.titlebarAppearsTransparent = false
        window.isReleasedWhenClosed = false
        window.center()
        window.setFrameAutosaveName("FlameMainWindow")
        window.contentViewController = splitVC

        super.init(window: window)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) has not been implemented")
    }
}

/// 主窗口分栏控制器：AppKit 原生 `NSSplitViewController`。
/// 左侧为侧边栏 `NSHostingController`（关闭 sceneBridgingOptions 避免抢占标题栏），
/// 右侧为详情区 `NSHostingController`（保留 `.all` 桥接各业务页的 `.navigationTitle` / `.toolbar` / `.searchable`）。
@MainActor
final class MainSplitViewController: NSSplitViewController, NSToolbarDelegate {
    let state = MainWindowState()
    private let sidebarHostingVC: NSHostingController<SidebarRootView>
    private let detailHostingVC: NSHostingController<MainDetailView>
    private var didSetInitialSidebarWidth = false
    private var toolbarKVO: NSKeyValueObservation?
    private var toolbarCancellables = Set<AnyCancellable>()
    private var windowCancellables = Set<AnyCancellable>()
    private var selectionCancellable: AnyCancellable?
    private nonisolated(unsafe) var preCommitObserver: CFRunLoopObserver?
    private var needsSidebarToolbarSync = false
    private var isUpdatingToolbarItems = false
    private var sidebarToggleHostView: NSHostingView<SidebarTitlebarToggleButton>?
    private lazy var fallbackToolbar: NSToolbar = {
        let tb = NSToolbar(identifier: "FlameFallbackToolbar")
        tb.delegate = self
        tb.displayMode = .iconOnly
        tb.allowsUserCustomization = false
        tb.autosavesConfiguration = false
        return tb
    }()

    init(model: AppModel) {
        self.sidebarHostingVC = NSHostingController(rootView: SidebarRootView(state: state))
        self.detailHostingVC = NSHostingController(rootView: MainDetailView(model: model, state: state))
        super.init(nibName: nil, bundle: nil)

        // 禁用 NSHostingController 的 intrinsic/minSize 反向约束：
        // 让 NSSplitView 在侧边栏展开/收起动画的每一帧都直接驱动详情区宽度，
        // 彻底消除卡片被挤出右边缘再弹回的视觉抖动。
        sidebarHostingVC.sizingOptions = []
        sidebarHostingVC.sceneBridgingOptions = []

        detailHostingVC.sizingOptions = []
        detailHostingVC.sceneBridgingOptions = .all
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) has not been implemented")
    }

    deinit {
        if let observer = preCommitObserver {
            CFRunLoopRemoveObserver(CFRunLoopGetMain(), observer, .commonModes)
        }
    }

    override func viewDidLoad() {
        super.viewDidLoad()

        splitView.isVertical = true
        splitView.dividerStyle = .thin
        splitView.autosaveName = "FlameMainSplitView"

        let sidebarItem = NSSplitViewItem(sidebarWithViewController: sidebarHostingVC)
        sidebarItem.minimumThickness = 196
        sidebarItem.maximumThickness = 240
        sidebarItem.canCollapse = true
        sidebarItem.canCollapseFromWindowResize = true
        sidebarItem.collapseBehavior = .preferResizingSiblingsWithFixedSplitView
        sidebarItem.allowsFullHeightLayout = true
        sidebarItem.holdingPriority = NSLayoutConstraint.Priority(rawValue: 260)

        let detailItem = NSSplitViewItem(viewController: detailHostingVC)
        detailItem.minimumThickness = 600
        detailItem.canCollapse = false
        detailItem.allowsFullHeightLayout = true
        detailItem.holdingPriority = .defaultLow
        detailHostingVC.view.clipsToBounds = true

        addSplitViewItem(sidebarItem)
        addSplitViewItem(detailItem)

        // 窗口最小宽度为 900，240 + 600 = 840 <= 900，保证所有合法窗口宽度下侧边栏均内联平滑缩放详情区。
        minimumThicknessForInlineSidebars = 760
    }

    override func viewDidAppear() {
        super.viewDidAppear()
        if !didSetInitialSidebarWidth {
            didSetInitialSidebarWidth = true
            let currentWidth = splitView.arrangedSubviews.first?.frame.width ?? 0
            if currentWidth < 196 || currentWidth > 240 {
                splitView.setPosition(210, ofDividerAt: 0)
            }
            installToolbarTracking()
            installTitlebarSidebarToggleButton()
        }
        ensureSidebarToolbarItems()
        updateSidebarToggleButtonPosition()
    }

    override func viewDidLayout() {
        super.viewDidLayout()
        updateSidebarToggleButtonPosition()
    }

    override func splitViewDidResizeSubviews(_ notification: Notification) {
        super.splitViewDidResizeSubviews(notification)
        updateSidebarToggleButtonPosition()
    }

    /// 将侧边栏切换按钮直接挂在系统标题栏容器（`NSTitlebarView`）里，脱离 SwiftUI `HostingToolbar` 管理：
    /// 切到带 `.searchable` 的表格页（规则 / 请求 / 日志）时，SwiftUI 重建工具栏不会移除或重建该按钮，
    /// 彻底消除切页时的闪动与 Liquid Glass 图标缩放动画。
    private func installTitlebarSidebarToggleButton() {
        guard sidebarToggleHostView == nil,
              let window = view.window,
              let closeButton = window.standardWindowButton(.closeButton),
              let titlebarView = closeButton.superview else { return }

        let host = NSHostingView(rootView: SidebarTitlebarToggleButton { [weak self] in
            self?.toggleSidebar(nil)
        })
        host.translatesAutoresizingMaskIntoConstraints = true
        host.autoresizingMask = []
        titlebarView.addSubview(host)
        sidebarToggleHostView = host
        updateSidebarToggleButtonPosition()
    }

    private func updateSidebarToggleButtonPosition(fullScreenOverride: Bool? = nil) {
        guard let host = sidebarToggleHostView,
              let window = view.window,
              let closeButton = window.standardWindowButton(.closeButton),
              let zoomButton = window.standardWindowButton(.zoomButton),
              let titlebarView = closeButton.superview else { return }

        let isCollapsed = splitViewItems.first?.isCollapsed ?? false
        if state.isSidebarCollapsed != isCollapsed {
            state.isSidebarCollapsed = isCollapsed
        }

        let isFullScreen = fullScreenOverride ?? window.styleMask.contains(.fullScreen)
        let buttonSize: CGFloat = 38
        let minX: CGFloat = isFullScreen ? 12 : (zoomButton.frame.maxX + 10)
        let targetX: CGFloat
        if isCollapsed {
            // 全屏状态下红绿灯不在工具栏左侧占位，工具栏的 40pt 透明 `.navigation` 占位从最左端开始；
            // 若继续按 `zoomButton.frame.maxX + 12` 定位，按钮会右偏并覆盖页面标题。
            targetX = isFullScreen ? 12 : (zoomButton.frame.maxX + 12)
        } else {
            let sidebarWidth = splitView.arrangedSubviews.first?.frame.width ?? 210
            targetX = max(minX, sidebarWidth - buttonSize - 8)
        }
        let targetY: CGFloat
        if isFullScreen && titlebarView.bounds.height > 0 {
            targetY = round(titlebarView.bounds.midY - buttonSize / 2)
        } else {
            targetY = round(closeButton.frame.midY - buttonSize / 2)
        }
        let newFrame = NSRect(x: round(targetX), y: targetY, width: buttonSize, height: buttonSize)
        if host.frame != newFrame {
            host.frame = newFrame
        }
        if host.superview !== titlebarView {
            titlebarView.addSubview(host)
        }
    }

    /// 监听窗口 `toolbar` 的创建与项变更：
    /// 右侧 `detailHostingVC` 会通过 SwiftUI `HostingToolbar` 自动接管 `window.toolbar`，
    /// 这里确保原生 `.toggleSidebar` 与 `.sidebarTrackingSeparator` 始终钉在最左侧（分割线左边），
    /// 让侧边栏按钮停靠在系统原生的红绿灯右侧位置，同时完整保留所有业务页的 `.toolbar` / `.searchable`。
    private func installToolbarTracking() {
        guard let window = view.window else { return }

        // 在 CoreAnimation 提交（order = 2_000_000）之前的同一帧末尾同步工具栏项：
        // SwiftUI HostingToolbar 在切页时会差量移除/插入项，如果在下一个 RunLoop 才补回，
        // 按钮会先消失 1 帧再弹出并触发 Liquid Glass 图标缩放动画；
        // 在同一帧 BeforeWaiting(1_999_000) 内禁动画补齐，可做到零闪动、零缩放。
        if preCommitObserver == nil {
            let observer = CFRunLoopObserverCreateWithHandler(
                kCFAllocatorDefault,
                CFRunLoopActivity.beforeWaiting.rawValue,
                true,
                1_999_000
            ) { [weak self] _, _ in
                MainActor.assumeIsolated {
                    guard let self, self.needsSidebarToolbarSync else { return }
                    self.needsSidebarToolbarSync = false
                    self.ensureSidebarToolbarItems()
                }
            }
            if let observer {
                CFRunLoopAddObserver(CFRunLoopGetMain(), observer, .commonModes)
                preCommitObserver = observer
            }
        }

        toolbarKVO = window.observe(\.toolbar, options: [.initial, .new]) { [weak self] _, _ in
            if Thread.isMainThread {
                MainActor.assumeIsolated {
                    self?.rebindToolbarNotifications()
                    self?.scheduleSidebarToolbarSync()
                }
            } else {
                DispatchQueue.main.async {
                    self?.rebindToolbarNotifications()
                    self?.scheduleSidebarToolbarSync()
                }
            }
        }

        selectionCancellable = state.$selection
            .sink { [weak self] _ in
                self?.scheduleSidebarToolbarSync()
            }

        windowCancellables.removeAll()
        NotificationCenter.default.publisher(for: NSWindow.willEnterFullScreenNotification, object: window)
            .sink { [weak self] _ in
                self?.updateSidebarToggleButtonPosition(fullScreenOverride: true)
            }
            .store(in: &windowCancellables)

        NotificationCenter.default.publisher(for: NSWindow.didEnterFullScreenNotification, object: window)
            .sink { [weak self] _ in
                self?.updateSidebarToggleButtonPosition(fullScreenOverride: true)
                DispatchQueue.main.async { [weak self] in
                    self?.updateSidebarToggleButtonPosition()
                }
            }
            .store(in: &windowCancellables)

        NotificationCenter.default.publisher(for: NSWindow.willExitFullScreenNotification, object: window)
            .sink { [weak self] _ in
                self?.updateSidebarToggleButtonPosition(fullScreenOverride: false)
            }
            .store(in: &windowCancellables)

        NotificationCenter.default.publisher(for: NSWindow.didExitFullScreenNotification, object: window)
            .sink { [weak self] _ in
                self?.updateSidebarToggleButtonPosition(fullScreenOverride: false)
                DispatchQueue.main.async { [weak self] in
                    self?.updateSidebarToggleButtonPosition()
                }
            }
            .store(in: &windowCancellables)
    }

    private func scheduleSidebarToolbarSync() {
        guard !isUpdatingToolbarItems else { return }
        needsSidebarToolbarSync = true
    }

    private func rebindToolbarNotifications() {
        toolbarCancellables.removeAll()

        guard let toolbar = view.window?.toolbar else { return }
        NotificationCenter.default.publisher(for: NSToolbar.didRemoveItemNotification, object: toolbar)
            .sink { [weak self] _ in
                self?.scheduleSidebarToolbarSync()
            }
            .store(in: &toolbarCancellables)

        NotificationCenter.default.publisher(for: NSToolbar.willAddItemNotification, object: toolbar)
            .sink { [weak self] _ in
                self?.scheduleSidebarToolbarSync()
            }
            .store(in: &toolbarCancellables)
    }

    private func ensureSidebarToolbarItems() {
        guard !isUpdatingToolbarItems, let window = view.window else { return }

        // 当当前业务页（如 解密/诊断/通用/设置）没有声明 SwiftUI `.toolbar` 时，
        // SwiftUI 的 HostingToolbar 会把 `window.toolbar` 置为 nil，导致窗口退化成细标题栏并丢失侧边栏按钮。
        // 此时挂回兜底的原生 NSToolbar，保持所有页面的统一大标题栏高度与左侧边栏按钮一致。
        if window.toolbar == nil {
            isUpdatingToolbarItems = true
            NSAnimationContext.runAnimationGroup { ctx in
                ctx.duration = 0
                ctx.allowsImplicitAnimation = false
                CATransaction.begin()
                CATransaction.setDisableActions(true)
                defer { CATransaction.commit() }
                window.toolbar = fallbackToolbar
                window.toolbarStyle = .unified
            }
            isUpdatingToolbarItems = false
            return
        }

        guard let toolbar = window.toolbar else { return }
        let ids = toolbar.items.map(\.itemIdentifier)
        if ids.first == .sidebarTrackingSeparator && !ids.contains(.toggleSidebar) {
            return
        }

        isUpdatingToolbarItems = true
        defer { isUpdatingToolbarItems = false }

        // 侧边栏切换按钮已独立挂载在标题栏容器，工具栏只需在 0 位保留不可见的
        // `.sidebarTrackingSeparator`，让系统把右侧标题栏与分割线精确对齐。
        NSAnimationContext.runAnimationGroup { ctx in
            ctx.duration = 0
            ctx.allowsImplicitAnimation = false
            CATransaction.begin()
            CATransaction.setDisableActions(true)
            defer { CATransaction.commit() }

            let existingSepIdx = toolbar.items.firstIndex { $0.itemIdentifier == .sidebarTrackingSeparator }
            for idx in toolbar.items.indices.reversed() {
                let id = toolbar.items[idx].itemIdentifier
                let isSidebarFlex = (id == .flexibleSpace) && (existingSepIdx.map { idx < $0 } ?? false)
                if id == .toggleSidebar || id == .sidebarTrackingSeparator || isSidebarFlex {
                    toolbar.removeItem(at: idx)
                }
            }
            toolbar.insertItem(withItemIdentifier: .sidebarTrackingSeparator, at: 0)
        }
    }

    // MARK: - NSToolbarDelegate（无 SwiftUI .toolbar 页面的兜底工具栏）

    func toolbarDefaultItemIdentifiers(_ toolbar: NSToolbar) -> [NSToolbarItem.Identifier] {
        [.sidebarTrackingSeparator]
    }

    func toolbarAllowedItemIdentifiers(_ toolbar: NSToolbar) -> [NSToolbarItem.Identifier] {
        [.sidebarTrackingSeparator]
    }

    func toolbar(
        _ toolbar: NSToolbar,
        itemForItemIdentifier itemIdentifier: NSToolbarItem.Identifier,
        willBeInsertedIntoToolbar flag: Bool
    ) -> NSToolbarItem? {
        if itemIdentifier == .sidebarTrackingSeparator {
            return NSTrackingSeparatorToolbarItem(
                identifier: .sidebarTrackingSeparator,
                splitView: splitView,
                dividerIndex: 0
            )
        }
        return nil
    }
}

/// 独立挂载在系统标题栏容器中的侧边栏切换按钮：外观与原生 Liquid Glass 圆形工具栏按钮一致，
/// 且完全不受 SwiftUI `HostingToolbar` 切页重建影响。
private struct SidebarTitlebarToggleButton: View {
    let action: () -> Void

    var body: some View {
        if #available(macOS 26.0, *) {
            Button(action: action) {
                Image(systemName: "sidebar.left")
                    .font(.system(size: 16, weight: .regular))
                    .foregroundStyle(.primary)
                    .frame(width: 36, height: 36)
                    .contentShape(Circle())
            }
            .buttonStyle(.plain)
            .glassEffect(.regular.interactive(), in: .circle)
            .frame(width: 36, height: 36)
            .help("显示或隐藏边栏")
        } else {
            Button(action: action) {
                Image(systemName: "sidebar.left")
                    .font(.system(size: 16, weight: .regular))
                    .frame(width: 32, height: 32)
            }
            .buttonStyle(.borderless)
            .help("显示或隐藏边栏")
        }
    }
}

/// 侧边栏根视图：仅观察 `MainWindowState`，与主内容区完全隔离。
private struct SidebarRootView: View {
    @ObservedObject var state: MainWindowState

    var body: some View {
        SidebarSectionsList(selection: $state.selection)
    }
}

/// 主窗口右侧内容区（由 AppKit `MainSplitViewController` 托管）。
/// 不在窗口根部观察 AppModel，避免任意状态变化牵连整个分栏与内容页重建。
struct MainDetailView: View {
    let model: AppModel
    @ObservedObject var state: MainWindowState
    /// 正在新建的代理类型（nil 表示不显示表单）
    @State private var newProxyType: String?
    /// 是否正在新建代理组（订阅源）
    @State private var showNewProvider = false
    /// 从链接或配置快速导入节点
    @State private var showQuickImport = false
    /// 代理页右上角 UDP / QUIC 选项弹窗
    @State private var showProxyOptionsPopover = false
    @StateObject private var nav = Navigation()
    /// 换页时的淡入（NavigationStack 在 macOS 上默认没有过渡动画）。
    @State private var pageFade: Double = 1
    @State private var showWiFiLocationPrompt = false
    private let tour = SnapshotTour.shared
    @State private var showOverviewCardLayoutPopover = false
    /// 日志页的搜索词。提到窗口层是因为 .searchable 挂在标题栏上，
    /// 由系统渲染搜索框，页面本身不再自己画。
    @State private var logSearch = ""
    /// 搜索框是否展开。系统 .searchable 在工具栏上不会自动收起，
    /// 所以自建一个图标按钮控制展开/收起。
    @State private var logSearchOpen = false

    private var selection: MainSection { state.selection }

    var body: some View {
        NavigationStack(path: $nav.path) {
            // 内容区直接挂载在 NavigationStack 根视图上，不再包一层未使用的
            // GeometryReader：避免窗口首次打开时等 GeometryReader 两阶段布局
            // 完成后才把 .toolbar 同步进 NSToolbar，导致按钮内图标晚半拍单独动画。
            Group {
                if selection == .overview {
                    OverviewPane(
                        model: model,
                        onNavigate: { state.selection = $0 },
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
                } else {
                    // 其余页自己管滚动（Form / List / Table）：不套外层 ScrollView。
                    detail
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
            // NavigationStack 在 macOS 上换页是瞬切，没有过渡；这里给内容一次
            // 很短的淡入，进出二级页面时有「换页」的感知，不改变布局。
            // 挂在 .toolbar 之前，避免内容透明度事务波及工具栏项。
            .opacity(pageFade)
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
                case .mitmSubpage(let sub):
                    MITMSubpageView(subpage: sub, nav: nav)
                case .capture:
                    CaptureHubPane()
                case .keystore:
                    KeystorePage(nav: nav)
                case .generalItem(let kind):
                    GeneralItemDetailPage(kind: kind, nav: nav)
                }
            }
            .toolbarTitleDisplayMode(.inlineLarge)
            .toolbar { toolbarContent }
            .onChange(of: nav.path) {
                pageFade = 0.55
                withAnimation(.easeOut(duration: 0.22)) { pageFade = 1 }
            }
            // 切换侧边栏等于换了一个导航语境，之前返回留下的前进历史作废。
            .onChange(of: state.selection) { _, _ in nav.clearForward() }
            .sheet(item: Binding(
                get: { newProxyType.map(ProxyTypeBox.init) },
                set: { newProxyType = $0?.type }
            )) { box in
                ProxyEditSheet(type: box.type)
            }
            .sheet(isPresented: $showNewProvider) {
                ProxyGroupEditSheet(existingName: nil)
            }
            .sheet(isPresented: $showQuickImport) {
                ProxyQuickImportSheet(
                    onImport: { proxies in
                        let store = ProfileStore.shared
                        guard !store.activeIsSubscription else {
                            return "当前是订阅配置，无法直接写入节点；请先切换到本地配置"
                        }
                        for p in proxies {
                            _ = store.upsertProxy(p)
                        }
                        AppModel.shared?.applyProfileChange()
                        return nil
                    },
                    onCancel: { showQuickImport = false }
                )
            }
            // 调试快照：由 SnapshotTour 驱动页面切换与 sheet 开合
            .onReceive(tour.$section) { target in
                if let target { state.selection = target }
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
        .onAppear {
            if let raw = MenuBarProcessLauncher.consumePendingSection(),
               let target = MainSection(rawValue: raw) {
                state.selection = target
            }
            BreakpointStore.shared.acquire()
            NEStateStore.shared.addObserver()
            OverviewTrafficStore.shared.startObserving(vpnOn: model.vpnOn)
            WiFiName.shared.startMonitoring()
            HelperGatewayStore.shared.startCapabilityMonitoring()
            if WiFiName.shared.shouldAutoPrompt {
                showWiFiLocationPrompt = true
            }
        }
        .alert("显示 Wi-Fi 名称需要定位权限", isPresented: $showWiFiLocationPrompt) {
            Button("允许") {
                WiFiName.shared.markPromptAnswered()
                WiFiName.shared.requestAccess()
            }
            Button("不允许", role: .cancel) {
                WiFiName.shared.markPromptAnswered()
            }
        } message: {
            Text("macOS 把 Wi-Fi 名称当作位置信息，读取当前网络名需要定位权限。权限只用于在本机显示名称，不获取坐标、也不上传。")
        }
        .onDisappear {
            BreakpointStore.shared.release()
            OverviewTrafficStore.shared.stopObserving()
            NEStateStore.shared.removeObserver()
            HelperGatewayStore.shared.stopCapabilityMonitoring()
        }
        .onReceive(NotificationCenter.default.publisher(for: .flameOpenSectionFromMenuBar)) { _ in
            if let raw = MenuBarProcessLauncher.consumePendingSection(),
               let target = MainSection(rawValue: raw) {
                nav.path.removeAll()
                state.selection = target
            }
        }
        .onReceive(model.$vpnOn.removeDuplicates()) { on in
            OverviewTrafficStore.shared.updateVPNState(on)
            if on {
                WiFiName.shared.refresh(forceReport: true)
            }
        }
        .onReceive(model.$vpnConnectedDate.removeDuplicates()) { connectedDate in
            if connectedDate != nil {
                OverviewTrafficStore.shared.onTunnelConnected()
                if RequestsStore.shared.hasObservers {
                    RequestsStore.shared.refresh()
                }
                OverviewProbeStore.shared.refreshOnVPNConnect()
            } else {
                OverviewProbeStore.shared.cancelVPNConnectRefresh()
            }
        }
    }

    private static let proxyEntriesByFamily: [(family: ProxyFamily, entries: [NativeProxyTypes.Entry])] = ProxyFamily.allCases.compactMap { family in
        let entries = NativeProxyTypes.all
            .filter { $0.type != "sdp" && ProxyFamily.of($0.type) == family }
            .sorted { $0.title.localizedStandardCompare($1.title) == .orderedAscending }
        return entries.isEmpty ? nil : (family, entries)
    }

    private struct ProxyTypeBox: Identifiable {
        let type: String
        var id: String { type }
    }

    /// 每页专属的右上角按钮：直接放进系统工具栏
    @ToolbarContentBuilder
    private var toolbarContent: some ToolbarContent {
        if state.isSidebarCollapsed {
            if #available(macOS 26.0, *) {
                ToolbarItem(placement: .navigation) {
                    Color.clear
                        .frame(width: 40, height: 1)
                        .accessibilityHidden(true)
                }
                .sharedBackgroundVisibility(.hidden)
            } else {
                ToolbarItem(placement: .navigation) {
                    Color.clear
                        .frame(width: 40, height: 1)
                        .accessibilityHidden(true)
                }
            }
        }
        switch selection {
        case .overview:
            ToolbarItem(placement: .primaryAction) {
                Button {
                    showOverviewCardLayoutPopover.toggle()
                } label: {
                    Label("卡片", systemImage: "slider.horizontal.3")
                }
                .help("自定义概览卡片")
                .transaction { $0.animation = nil }
                .popover(isPresented: $showOverviewCardLayoutPopover, arrowEdge: .bottom) {
                    OverviewCardLayoutPopover()
                }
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
                .transaction { $0.animation = nil }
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
                .transaction { $0.animation = nil }
            }

        case .requests, .capture, .logs:
            // 请求页 / 抓包页 / 日志页由各自子视图管理工具栏，不额外插占位项避免拉偏按钮对齐。
            ToolbarItemGroup(placement: .primaryAction) {}

        case .policy:
            ToolbarItem(placement: .primaryAction) {
                PolicyProbeToolbarButton()
                    .transaction { $0.animation = nil }
            }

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
                        ForEach(Self.proxyEntriesByFamily, id: \.family) { group in
                            Section(group.family.title) {
                                ForEach(group.entries, id: \.type) { e in
                                    Button(e.title) {
                                        // 菜单还在关闭动画里时立刻弹 sheet 会被吞掉，
                                        // 放到下一个 runloop 再设
                                        DispatchQueue.main.async { newProxyType = e.type }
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
                    Divider()
                    Button {
                        DispatchQueue.main.async { showQuickImport = true }
                    } label: {
                        Label("从链接或配置导入…", systemImage: "square.and.arrow.down")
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
                .transaction { $0.animation = nil }
            }

            ToolbarItem(placement: .primaryAction) {
                Button {
                    showProxyOptionsPopover.toggle()
                } label: {
                    Label("代理选项", systemImage: "ellipsis.circle")
                }
                .help("UDP 回退行为与 QUIC 屏蔽模式")
                .transaction { $0.animation = nil }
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
                .transaction { $0.animation = nil }
            }

        case .settings, .diagnostics, .general, .gateway, .mitm:
            // 用 0×0 不可见占位项保活 SwiftUI HostingToolbar，防止切页时 SwiftUI 把
            // window.toolbar 瞬间置 nil 再由 KVO 补回，导致标题栏高度跳变 1 帧。
            if #available(macOS 26.0, *) {
                ToolbarItem(placement: .primaryAction) {
                    Color.clear
                        .frame(width: 0, height: 0)
                        .accessibilityHidden(true)
                }
                .sharedBackgroundVisibility(.hidden)
            } else {
                ToolbarItem(placement: .primaryAction) {
                    Color.clear
                        .frame(width: 0, height: 0)
                        .accessibilityHidden(true)
                }
            }
        }
    }

    @ViewBuilder
    private var detail: some View {
        switch selection {
        case .rules: RulesPane()
        case .general: GeneralPane(nav: nav)
        case .requests: RequestsPane()
        case .capture: CaptureHubPane()
        case .gateway: GatewayPane()
        case .diagnostics: DiagnosticsPane()
        case .policy: PolicyPane(model: model)
        case .proxies: ProxiesPane()
        case .addons: AddonsPane(model: model)
        case .mitm: MITMSettingsPage(nav: nav, isStandaloneTab: true)
        case .settings: SettingsPane(model: model, nav: nav)
        // 概览与日志由外层单独渲染，这里不会被走到
        case .overview, .logs: EmptyView()
        }
    }
}

/// 叶视图隔离的侧边栏：避免侧边栏列表观察无关状态导致主窗口整体重估。
private struct SidebarSectionsList: View {
    @Binding var selection: MainSection

    var body: some View {
        VStack(spacing: 0) {
            SidebarBrandHeader()
            Divider()
                .opacity(0.45)
                .padding(.horizontal, 12)
            List(selection: $selection) {
                ForEach(MainSection.groups) { group in
                    Section {
                        ForEach(group.sections) { section in
                            HStack(spacing: 7) {
                                IconTile(symbol: section.symbol,
                                         swatch: section.swatch,
                                         isSelected: selection == section)
                                Text(section.title)
                                if section == .capture {
                                    Spacer(minLength: 4)
                                    SidebarCaptureBreakpointBadge()
                                }
                            }
                            .tag(section)
                        }
                    } header: {
                        Text(group.title)
                            .padding(.top, group.id == MainSection.groups.first?.id ? 8 : 0)
                    }
                }
            }
            .listStyle(.sidebar)
            .scrollIndicators(.hidden)
            .clipped()
        }
    }
}

/// 侧边栏「抓包」项断点挂起数量角标（叶子隔离，仅观察 `BreakpointStore`，不触发侧边栏重绘）。
private struct SidebarCaptureBreakpointBadge: View {
    @ObservedObject private var store = BreakpointStore.shared

    var body: some View {
        if !store.pending.isEmpty {
            Text("\(store.pending.count)")
                .font(.system(size: 10, weight: .semibold, design: .rounded))
                .monospacedDigit()
                .foregroundStyle(.white)
                .padding(.horizontal, 5.5)
                .padding(.vertical, 1.5)
                .background(Color.orange, in: Capsule())
                .help("\(store.pending.count) 条请求/响应正被断点挂起")
        }
    }
}

/// 侧边栏顶部品牌与连接控制区：左侧 Flame Logo，右侧上下两行（Tint 色液态玻璃胶囊按钮 + 连接时长）。
/// 独立观察 `MergedVPN.shared`，不牵连外层分栏与内容页重绘。
private struct SidebarBrandHeader: View {
    @ObservedObject private var vpn = MergedVPN.shared
    @State private var buttonWidth: CGFloat = 0
    @State private var durationWidth: CGFloat = 0

    private var isTransitioning: Bool {
        vpn.statusText == "正在连接…" || vpn.statusText == "正在断开…"
    }

    private var buttonTitle: String {
        if vpn.statusText == "正在连接…" { return "正在连接…" }
        if vpn.statusText == "正在断开…" { return "正在断开…" }
        return vpn.on ? "已启动" : "点击启动"
    }

    private var buttonTint: Color {
        if isTransitioning { return .orange }
        return vpn.on ? Color(red: 0.11, green: 0.50, blue: 0.27) : .accentColor
    }

    var body: some View {
        HStack(alignment: .center, spacing: 10) {
            Image(nsImage: NSApp.applicationIconImage)
                .resizable()
                .aspectRatio(contentMode: .fit)
                .frame(width: 56, height: 56)

            VStack(alignment: .leading, spacing: 4) {
                Button {
                    vpn.setWanted(!vpn.on)
                } label: {
                    HStack(spacing: 5) {
                        Circle()
                            .fill(Color.white.opacity(vpn.on || isTransitioning ? 0.95 : 0.75))
                            .frame(width: 6, height: 6)
                        Text(buttonTitle)
                            .font(.system(size: 12, weight: .semibold))
                            .foregroundStyle(.white)
                            .lineLimit(1)
                    }
                    .padding(.horizontal, 4)
                }
                .buttonStyle(.glassProminent)
                .buttonBorderShape(.capsule)
                .tint(buttonTint)
                .controlSize(.regular)
                .help(vpn.on ? "点击断开 VPN 连接" : "点击启动 VPN 连接")
                .onGeometryChange(for: CGFloat.self) { proxy in
                    proxy.size.width
                } action: { newWidth in
                    if abs(newWidth - buttonWidth) > 0.5 {
                        buttonWidth = newWidth
                    }
                }

                SidebarDurationLeaf(
                    vpnOn: vpn.on,
                    fallbackConnectedDate: vpn.connectedDate
                )
                .onGeometryChange(for: CGFloat.self) { proxy in
                    proxy.size.width
                } action: { newWidth in
                    if abs(newWidth - durationWidth) > 0.5 {
                        durationWidth = newWidth
                    }
                }
                .frame(
                    minWidth: buttonWidth > 0 ? buttonWidth : nil,
                    alignment: (buttonWidth > 0 && durationWidth > buttonWidth) ? .leading : .center
                )
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .padding(.horizontal, 12)
        .padding(.top, 14)
        .padding(.bottom, 10)
    }
}

/// 独立的侧边栏连接时长叶：1 秒刷新仅更新本行文本，不触发 Logo 或按钮重绘。
private struct SidebarDurationLeaf: View {
    let vpnOn: Bool
    let fallbackConnectedDate: Date?
    private let traffic = OverviewTrafficStore.shared

    var body: some View {
        let startDate = vpnOn ? (traffic.tunnelStartedAt ?? fallbackConnectedDate) : nil
        SidebarDurationClockText(connectedDate: startDate)
    }
}

private struct SidebarDurationClockText: View {
    let connectedDate: Date?
    @State private var durationText: String = "00:00:00"

    var body: some View {
        OverviewNumericText(
            text: durationText,
            font: .system(size: 11.5, weight: .medium),
            color: connectedDate == nil ? .secondary : .primary
        )
        .onAppear {
            durationText = Self.formattedDuration(from: connectedDate, to: Date())
        }
        .task(id: connectedDate) {
            guard let connectedDate else {
                if durationText != "00:00:00" { durationText = "00:00:00" }
                return
            }
            while !Task.isCancelled {
                let next = Self.formattedDuration(from: connectedDate, to: Date())
                if next != durationText { durationText = next }
                try? await Task.sleep(for: .seconds(1))
            }
        }
    }

    private static func formattedDuration(from start: Date?, to now: Date) -> String {
        guard let start else { return "00:00:00" }
        let total = max(0, Int(now.timeIntervalSince(start)))
        let hours = total / 3600
        let minutes = (total % 3600) / 60
        let seconds = total % 60
        return String(format: "%02d:%02d:%02d", hours, minutes, seconds)
    }
}

private struct PolicyProbeToolbarButton: View {
    @ObservedObject private var cache = PolicyLatencyCache.shared

    var body: some View {
        Button {
            cache.probeAllVisibleGroups()
        } label: {
            Label(cache.isProbingAll ? "测速中…" : "测速", systemImage: "bolt.fill")
        }
        .disabled(cache.isProbingAll)
        .help("测试全部策略组延迟")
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
                return ["per-policy", "all-proxy", "all", "always-allow"].contains(raw) ? raw : "per-policy"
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
                    Text("始终放行").tag("always-allow")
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
