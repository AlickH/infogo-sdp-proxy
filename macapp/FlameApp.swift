import SwiftUI
import FlameShared
import AppKit
import WebKit
import Combine

// SDP 代理 - 双进程架构：纯 AppKit 菜单栏常驻进程（--menubar）+ 按需启停的 SwiftUI 主窗口进程

@main
enum FlameEntryPoint {
    static func main() {
        let args = CommandLine.arguments
        let isExplicitUIChild = args.contains("--ui")
            || args.contains("--no-menubar")
            || args.contains("--vpn-remove")
            || args.contains("--vpn-on")
            || args.contains("--merged-setup")
            || args.contains("--ts-activate")
            || args.contains("--ts-login")
        if isExplicitUIChild {
            FlameUIApp.run()
            return
        }
        if let lockFD = MenuBarProcessLauncher.acquireLock() {
            MenuBarAgentApp.run(lockFD: lockFD, openUIOnLaunch: !args.contains("--menubar"))
        } else if MenuBarProcessLauncher.consumeOpenUIFlag() {
            // 由菜单栏主进程通过 NSWorkspace.openApplication 拉起的主窗口子进程
            FlameUIApp.run()
        } else {
            // 菜单栏常驻进程已在运行：直接发 Darwin 通知唤醒/打开主窗口后退出，绝不重复开窗。
            MenuBarAgentApp.postNotification(MenuBarAgentApp.openUINotification)
            exit(0)
        }
    }
}

/// 纯 AppKit UI 进程入口：直接托管 `NSWindow` + `NSSplitViewController`，
/// 不再通过 SwiftUI `WindowGroup` 间接桥接窗口。
@MainActor
enum FlameUIApp {
    private static var strongDelegate: FlameAppDelegate?

    static func run() {
        let app = NSApplication.shared
        let delegate = FlameAppDelegate()
        strongDelegate = delegate
        app.delegate = delegate
        app.mainMenu = buildMainMenu()
        app.run()
    }

    private static func buildMainMenu() -> NSMenu {
        let mainMenu = NSMenu()

        // 应用菜单
        let appMenuItem = NSMenuItem()
        let appMenu = NSMenu(title: "Flame")
        appMenu.addItem(withTitle: "关于 Flame", action: #selector(NSApplication.orderFrontStandardAboutPanel(_:)), keyEquivalent: "")
        appMenu.addItem(.separator())
        appMenu.addItem(withTitle: "隐藏 Flame", action: #selector(NSApplication.hide(_:)), keyEquivalent: "h")
        let hideOthers = appMenu.addItem(withTitle: "隐藏其他", action: #selector(NSApplication.hideOtherApplications(_:)), keyEquivalent: "h")
        hideOthers.keyEquivalentModifierMask = [.command, .option]
        appMenu.addItem(withTitle: "全部显示", action: #selector(NSApplication.unhideAllApplications(_:)), keyEquivalent: "")
        appMenu.addItem(.separator())
        appMenu.addItem(withTitle: "退出 Flame", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        appMenuItem.submenu = appMenu
        mainMenu.addItem(appMenuItem)

        // 文件菜单（无「新建窗口」Cmd+N，与原 CommandGroup(replacing: .newItem) 一致）
        let fileMenuItem = NSMenuItem()
        let fileMenu = NSMenu(title: "文件")
        fileMenu.addItem(withTitle: "关闭窗口", action: #selector(NSWindow.performClose(_:)), keyEquivalent: "w")
        fileMenuItem.submenu = fileMenu
        mainMenu.addItem(fileMenuItem)

        // 编辑菜单（保障文本框剪切/拷贝/粘贴/撤销/全选快捷键可用）
        let editMenuItem = NSMenuItem()
        let editMenu = NSMenu(title: "编辑")
        editMenu.addItem(withTitle: "撤销", action: Selector(("undo:")), keyEquivalent: "z")
        let redo = editMenu.addItem(withTitle: "重做", action: Selector(("redo:")), keyEquivalent: "Z")
        redo.keyEquivalentModifierMask = [.command, .shift]
        editMenu.addItem(.separator())
        editMenu.addItem(withTitle: "剪切", action: #selector(NSText.cut(_:)), keyEquivalent: "x")
        editMenu.addItem(withTitle: "拷贝", action: #selector(NSText.copy(_:)), keyEquivalent: "c")
        editMenu.addItem(withTitle: "粘贴", action: #selector(NSText.paste(_:)), keyEquivalent: "v")
        editMenu.addItem(withTitle: "全选", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")
        editMenuItem.submenu = editMenu
        mainMenu.addItem(editMenuItem)

        // 显示菜单（原生侧边栏切换快捷键）
        let viewMenuItem = NSMenuItem()
        let viewMenu = NSMenu(title: "显示")
        let toggleSidebar = viewMenu.addItem(
            withTitle: "切换侧边栏",
            action: #selector(NSSplitViewController.toggleSidebar(_:)),
            keyEquivalent: "s"
        )
        toggleSidebar.keyEquivalentModifierMask = [.command, .control]
        viewMenuItem.submenu = viewMenu
        mainMenu.addItem(viewMenuItem)

        // 窗口菜单
        let windowMenuItem = NSMenuItem()
        let windowMenu = NSMenu(title: "窗口")
        windowMenu.addItem(withTitle: "最小化", action: #selector(NSWindow.performMiniaturize(_:)), keyEquivalent: "m")
        windowMenu.addItem(withTitle: "缩放", action: #selector(NSWindow.performZoom(_:)), keyEquivalent: "")
        windowMenu.addItem(.separator())
        windowMenu.addItem(withTitle: "前置全部窗口", action: #selector(NSApplication.arrangeInFront(_:)), keyEquivalent: "")
        windowMenuItem.submenu = windowMenu
        mainMenu.addItem(windowMenuItem)
        NSApplication.shared.windowsMenu = windowMenu

        return mainMenu
    }
}

struct ResItem: Identifiable {
    let id = UUID()
    let domain: String
    let resid: String
    let ports: String
}

/// `@unchecked Sendable`：Engine 的回调/定时器会把 self 带进 Task；所有 @Published 更新都在主队列。
final class AppModel: ObservableObject, @unchecked Sendable {
    // 仅主线程读写（SwiftUI 视图生命周期内），Swift 6 下显式声明为 unsafe 全局状态
    nonisolated(unsafe) static weak var shared: AppModel?

    @Published var state = "login_required"
    @Published var username = ""
    @Published var sessionOK = false
    @Published var resources: [ResItem] = []
    @Published var qrURL = ""
    @Published var loginError = ""

    let engine: Engine
    lazy var ne = NEManager()
    let ts = TSManager()

    // VPN 状态：**单一来源**，全部读 MergedVPN.on。
    // 开关按钮、图标、文字必须一致，不能各自持有变量。
    @Published var vpnOn = MergedVPN.shared.on
    /// VPN 总开关的「按需连接」（全局，非按功能配置）
    @Published var vpnOnDemand = MergedVPN.shared.onDemand
    /// 出站路由模式：规则 / 全局 / 直连
    @Published var routingMode: RoutingMode = MergedVPN.shared.routingMode
    /// 全局模式指定出口（空字符串表示自动）
    @Published var globalProxy: String = MergedVPN.shared.globalProxy
    @Published var vpnConnectedDate: Date? = MergedVPN.shared.connectedDate

    private var cancellables = Set<AnyCancellable>()

    /// 所有数据都在 App Group 容器内（沙箱下唯一可写位置）
    var configPath: String { SDPConfig.defaultPath }

    init() {
        engine = Engine()
        AppModel.shared = self
        ensureDirs()

        engine.objectWillChange
            .receive(on: RunLoop.main)
            .sink { [weak self] _ in
                self?.scheduleSync()
            }
            .store(in: &cancellables)

        // VPN 状态的唯一传播通道：MergedVPN 的 @Published 变化。
        // objectWillChange 是「即将变化」，此刻读到的还是旧值，界面会慢一拍。
        // 用一次主队列调度让本轮 runloop 结束后再读，拿到的就是新值。
        MergedVPN.shared.objectWillChange
            .sink { [weak self] _ in
                DispatchQueue.main.async {
                    guard let self else { return }
                    self.syncVPNState()
                }
            }
            .store(in: &cancellables)

        CFNotificationCenterAddObserver(
            CFNotificationCenterGetDarwinNotifyCenter(),
            Unmanaged.passUnretained(self).toOpaque(),
            { _, _, _, _, _ in
                DispatchQueue.main.async {
                    AppModel.shared?.handleSDPAuthStateNotification()
                }
            },
            SharedToken.authStateNotificationName as CFString,
            nil,
            .deliverImmediately
        )

        CFNotificationCenterAddObserver(
            CFNotificationCenterGetDarwinNotifyCenter(),
            Unmanaged.passUnretained(self).toOpaque(),
            { _, _, _, _, _ in
                DispatchQueue.main.async {
                    MergedVPN.shared.syncRoutingFromTunnel()
                    AppModel.shared?.syncVPNState()
                }
            },
            MergedTunnel.routingChangedNotification as CFString,
            nil,
            .deliverImmediately
        )

        Task { @MainActor in
            await engine.start()
            syncFromEngine()
            // 只有当前配置确实声明了 SDP 节点时才在启动时自动拉起扫码轮询，
            // 避免未配置 SDP 的用户后台每 2 秒无限发起 HTTP 轮询。
            if engine.state == "login_required",
               !MergedTunnel.shared.proxyNames(ofType: "sdp").isEmpty {
                _ = await engine.beginLogin()
                syncFromEngine()
            }
            if ProcessInfo.processInfo.environment["FLAME_NE_INSTALL"] == "1" {
                ne.configureAndStart(config: buildNEConfig())
            }
            if ProcessInfo.processInfo.environment["FLAME_NE_AUTO"] == "1" {
                ne.configureAndStart(config: buildNEConfig())
            }
            if ProcessInfo.processInfo.environment["FLAME_TS_AUTO"] == "1" {
                ts.configureAndStart()
            }
        }

        if ProcessInfo.processInfo.environment["FLAME_RESET_VPN"] == "1" {
            ne.removeConfigEntirely()
        } else if ProcessInfo.processInfo.environment["FLAME_NE_OFF"] == "1" {
            ne.disableAndRemoveConfig()
        } else {
            // 启动时只读加载 manager：restore() 内部走 loadAllFromPreferences，
            // 但只读状态、不写配置；没有证据表明 loadAll 本身会重建正在跑的
            // 会话，UI 闪断来自启动时的无条件 save/重写 config。
            MergedVPN.shared.restore()
        }
        // 把共享配置文件对齐到内存里的真实配置。
        // 扩展只读那个文件，文件若残留旧内容（如上一轮的 FINAL→reject），
        // 扩展就会按旧规则跑——曾因此让 WG/TS 的流量全被丢弃。
        MergedTunnel.shared.syncSharedConfig()
        // 配置档案：规则与代理的唯一来源。先于扩展启动载入，
        // 保证容器里的 profile.yaml 已是最新。
        ProfileStore.shared.load()
        // 若用户开启了 iCloud Drive 同步，启动容器监听并执行一次双向合并。
        ICloudProfileSync.shared.startIfEnabled()
        // 订阅源（proxy-providers）由 App 负责拉取并缓存：扩展启动时隧道
        // 还没就绪、DNS 接管正在初始化，那时拉订阅会全部超时。缓存就绪后
        // 扩展只读缓存，启动也快。
        ProfileStore.shared.refreshProviders()
        // 日志页聚合 App 侧的 SDP / Tailscale 日志 + 扩展落盘日志。
        LogStore.shared.attach(engine: engine, ts: ts)
        // 仅当当前配置含 Tailscale 节点时才在启动时拉取 NE 管理器并开启状态轮询，
        // 避免无 Tailscale 节点的用户后台每 2 秒空转 XPC/IPC。
        if !MergedTunnel.shared.proxyNames(ofType: "tailscale").isEmpty {
            ts.refresh()
        }
    }

    private var syncScheduled = false

    private func scheduleSync() {
        if syncScheduled { return }
        syncScheduled = true
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.15) { [weak self] in
            self?.syncScheduled = false
            self?.syncFromEngine()
        }
    }

    private var lastToken = ""
    /// 上次已下发给扩展的策略指纹。
    ///
    /// **必须持久化**：之前只是内存变量，App 每次重启都从 "" 开始，
    /// 于是「策略表变了」永远成立，启动后必然触发一次重连——表现就是
    /// 刚启动时 VPN 先断开再连上。
    private static let lastNEConfigKeyKey = "flame.neConfigKey"
    private var lastNEConfigKey: String {
        get { UserDefaults.standard.string(forKey: Self.lastNEConfigKeyKey) ?? "" }
        set { UserDefaults.standard.set(newValue, forKey: Self.lastNEConfigKeyKey) }
    }

    func handleSDPAuthStateNotification() {
        if SharedToken.isExpired() {
            engine.markOfflineFromNE()
            syncFromEngine()
        }
    }

    func syncFromEngine() {
        let neExpired = SharedToken.isExpired()
        let effectiveState = (neExpired && engine.state == "connected") ? "offline" : engine.state
        let effectiveSessionOK = neExpired ? false : engine.sessionOK
        if state != effectiveState { state = effectiveState }
        if username != engine.username { username = engine.username }
        if sessionOK != effectiveSessionOK { sessionOK = effectiveSessionOK }
        if qrURL != engine.qrURL { qrURL = engine.qrURL }
        if loginError != engine.loginError { loginError = engine.loginError }
        let liveToken = engine.token ?? ""
        if engine.sessionOK, !liveToken.isEmpty, liveToken != lastToken {
            lastToken = liveToken
            SharedToken.write(liveToken)
        }
        // 登录成功后自动接管（首次或重新登录）。
        //
        // 这里的 snapshotRules 只作为 NE 的**初始**资源表：NE 冷启动时手里
        // 没有 resid 映射，SDP 对它来说等于不可用，必须先灌一份。此后由
        // NE 的 PolicyRefresher 自己每 600 秒更新，主 App 不再周期性拉取，
        // 所以 configKey 不变、不会覆盖 NE 维护的表。
        let snapshotRules = engine.store.snapshot()
        let configKey = "\(snapshotRules.count)|\(snapshotRules.first?.pattern ?? "")"
        let neDisabledByEnv = ProcessInfo.processInfo.environment["FLAME_NE_OFF"] == "1"
        if engine.state == "connected", !neDisabledByEnv, snapshotRules.count > 10, configKey != lastNEConfigKey,
           let sdpName = MergedTunnel.shared.proxyNames(ofType: "sdp").first {
            // 只有当前配置里显式声明了 `type == sdp` 节点时才下发策略表与运行时配置。
            lastNEConfigKey = configKey
            MergedTunnel.shared.setNodeConfig(sdpName, config: buildNEConfig())
            // 策略表变化属于「运行时状态」，走 provider message 热更新，
            // **绝不写 NE 配置**——saveToPreferences 会让 NetworkExtension
            // 重建会话，表现就是 UI 一启动 VPN 就断开重连一次。
            if ProcessInfo.processInfo.environment["FLAME_NO_APPLY"] != "1" {
                MergedVPN.shared.applyConfigLive()
            }
        }
        if engine.state != "connected" {
            // 只重置配置指纹；连不连网由 VPN 总开关决定。
            lastNEConfigKey = ""
        }

        // 资源表由 NE 拉取维护，主 App 只读它写在 state.json 里的条数。
        // 这里保留本地 store 的展示（登录后主 App 也会拉一次，用于界面列表），
        // 但**条数以 NE 为准**：主 App 退出期间 NE 继续更新，重启后能看到最新值。
        let snapshot = engine.store.snapshot()
        if snapshot.count != resources.count {
            resources = snapshot.map {
                ResItem(domain: $0.pattern, resid: $0.resid, ports: $0.ports)
            }
        }
    }

    func relogin() {
        Task { @MainActor in
            await engine.logout()
            _ = await engine.beginLogin()
            syncFromEngine()
        }
    }

    func refreshQR() {
        Task { @MainActor in
            _ = await engine.refreshQR()
            syncFromEngine()
        }
    }

    /// VPN 总开关：唯一入口，值由界面直接给出（Toggle 的 set 提供新值）。
    /// 不使用「取反当前值」，避免读到陈旧状态后反向操作。
    func setVPNWanted(_ value: Bool) {
        MergedVPN.shared.setWanted(value)
        syncVPNState()
    }

    func setRoutingMode(_ mode: RoutingMode) {
        MergedVPN.shared.setRoutingMode(mode)
        syncVPNState()
    }

    func setGlobalProxy(_ target: String) {
        MergedVPN.shared.setGlobalProxy(target)
        syncVPNState()
    }

    /// 全局模式可选出口：先策略组、再代理节点（去重保序）。
    var globalProxyChoices: [String] {
        let p = ProfileStore.shared.effectiveProfile()
        var seen = Set<String>()
        var out: [String] = []
        for name in p.proxyGroups.map(\.name) + p.proxies.map(\.name) {
            if seen.insert(name).inserted { out.append(name) }
        }
        return out
    }

    /// 全局模式设为「自动」时实际解析出的出口（与 NE 侧 globalProxyTarget 同口径）。
    var defaultGlobalProxyTarget: String? {
        ProfileStore.shared.effectiveProfile().defaultGlobalProxyTarget
    }

    /// 全局模式当前生效出口。
    var effectiveGlobalProxyTarget: String? {
        let explicit = globalProxy.trimmingCharacters(in: .whitespaces)
        if let resolved = ProfileStore.shared.effectiveProfile()
            .resolvedOutbound(named: explicit) {
            return resolved
        }
        return defaultGlobalProxyTarget
    }

    /// 设置策略组的手动选择
    func setGroupSelection(_ group: String, _ member: String) {
        MergedTunnel.shared.setSelection(group: group, member: member)
        MergedVPN.shared.applyConfigLive()
    }

    /// 配置档案变更后，让扩展热应用新规则（不重建隧道）
    func applyProfileChange() {
        MergedVPN.shared.applyConfigLive()
    }

    /// 总开关的「按需连接」
    func setVPNonDemand(_ value: Bool) {
        MergedVPN.shared.setOnDemand(value)
        syncVPNState()
    }

    func syncVPNState() {
        let vpn = MergedVPN.shared
        if vpnOn != vpn.on { vpnOn = vpn.on }
        if vpnOnDemand != vpn.onDemand { vpnOnDemand = vpn.onDemand }
        if vpnConnectedDate != vpn.connectedDate { vpnConnectedDate = vpn.connectedDate }
        if routingMode != vpn.routingMode { routingMode = vpn.routingMode }
        if globalProxy != vpn.globalProxy { globalProxy = vpn.globalProxy }
    }

    /// 某类型在配置档案里的节点名（日志标签用）。
    static func engineNodeNames(for kind: String) -> [String] {
        ProfileStore.shared.profile.proxies
            .filter { Profile.engineKind(forType: $0.type) == kind }
            .map(\.name)
    }

    static func kindTitle(_ kind: String) -> String {
        switch kind {
        case "sdp": return "SDP 代理"
        case "wg": return "WireGuard"
        case "ts": return "Tailscale"
        default: return kind
        }
    }

    // MARK: - Tailscale

    func openTSLogin() { ts.openLoginPage() }
    func logoutTS() { ts.logout() }
    func loginTS(config: TSConfig? = nil) { ts.login(configOverride: config) }
    func activateTSExtension() { ts.configureAndStart() }

    /// 一次性迁移到合并隧道：下发 SDP 节点与 Tailscale 节点。
    /// 其它引擎由扩展按 profile 里的节点直接构建。
    func setupMergedNodes() {
        let cfg = buildNEConfig()
        MergedTunnel.shared.setNodeConfig("sdp", config: cfg)
        ne.configureAndStart(config: cfg)
        DispatchQueue.main.asyncAfter(deadline: .now() + 1.0) { [weak self] in
            self?.ts.configureAndStart()
        }
    }

    /// 构建 SDP 节点的配置：token/网关/策略/路由
    func buildNEConfig() -> [String: Any] {
        let snapshot = engine.store.snapshot()
        var rules: [[String: String]] = []
        var routes = Set<String>()
        for r in snapshot {
            rules.append(["pattern": r.pattern, "resid": r.resid, "ports": r.ports])
            let p = r.pattern.lowercased()
            if p.contains("/") {
                routes.insert(p)
            } else if PublicDNS.isIPv4(p) {
                routes.insert(p + "/32")
            } else if p.contains("-") && p.filter({ $0 == "." }).count == 6 {
                let segs = p.split(separator: "-", maxSplits: 1)
                if segs.count == 2 {
                    for c in RuleText.ipRangeToCIDRs(String(segs[0]), String(segs[1])) {
                        routes.insert(c)
                    }
                }
            }
        }
        // 内部网段 + 公网入口段统一捕获，域名由 SNI 还原
        routes.insert("172.30.0.0/16")
        routes.insert("10.240.0.0/12")   // 内网 10.24x-10.25x，避开 WireGuard 的 10.0.0.0/24
        // Tailscale 节点地址在 100.64.0.0/10（CGNAT 段），不在此捕获，三个隧道可并存
        routes.insert("122.191.10.0/24")

        var excludes = Set<String>(["127.0.0.1/32"])
        for gw in engine.cfg.gateway.split(separator: ",") {
            let host = String(gw).split(separator: ":").first.map(String.init) ?? ""
            if PublicDNS.isIPv4(host) { excludes.insert(host + "/32") }
            else if let ip = PublicDNS.resolveIPv4(host) { excludes.insert(ip + "/32") }
        }
        if let base = URL(string: engine.cfg.serverBase), let h = base.host, let ip = PublicDNS.resolveIPv4(h) {
            excludes.insert(ip + "/32")
        }
        // 内置直连域名（如 app.cscec5b.com.cn）是公网站点，不能收进隧道
        let directHosts = RuleStore.builtinDirectDomains + (engine.cfg.directDomains ?? [])
        for h in directHosts where !h.isEmpty {
            if PublicDNS.isIPv4(h) { excludes.insert(h + "/32") }
            else if let ip = PublicDNS.resolveIPv4(h) { excludes.insert(ip + "/32") }
        }

        return [
            "token": engine.token ?? "",
            "serverName": engine.cfg.serverName,
            "gateways": engine.cfg.gateway.split(separator: ",").map(String.init),
            "rules": rules,
            "directDomains": engine.cfg.directDomains ?? [],
            "routes": Array(routes),
            "excludeRoutes": Array(excludes),
            "mtu": 1400,
        ]
    }

    private func ensureDirs() {
        _ = SharedStore.dataDirectory
    }
}

// MARK: - 应用退出清理

final class FlameAppDelegate: NSObject, NSApplicationDelegate {
    private var uiLockFD: Int32?
    private var model: AppModel?
    private var mainWindowController: MainWindowController?

    @MainActor
    static func showInDock() {
        if NSApp.activationPolicy() != .regular {
            NSApp.setActivationPolicy(.regular)
        }
        NSApp.activate(ignoringOtherApps: true)
        for win in NSApp.windows {
            win.makeKeyAndOrderFront(nil)
        }
    }

    /// 支持 `--ts-login` 启动参数：启动后直接走一遍「一键登录 Tailscale」，
    /// 方便脚本化安装/排障（等价于在 Tailscale 节点编辑页点一次「登录」）。
    func applicationDidFinishLaunching(_ notification: Notification) {
        if let fd = MenuBarProcessLauncher.acquireUILock() {
            uiLockFD = fd
        } else {
            MenuBarAgentApp.postNotification(MenuBarAgentApp.activateUINotification)
            NSApp.terminate(nil)
            return
        }
        NSApp.setActivationPolicy(.regular)
        if CommandLine.arguments.contains("--no-menubar"), MITMSettings.isCaptureEnabled {
            MITMSettings.setCaptureEnabled(false)
        }
        HelperGatewayStore.shared.wakeHelperIfInstalled()
        // 调试快照：锁屏时 screencapture 只能拿到锁屏，需要进程内渲染
        SnapshotTour.shared.start()
        // 创建 AppModel 与纯 AppKit 主窗口（NSWindow + NSSplitViewController）
        let appModel = AppModel()
        self.model = appModel
        let controller = MainWindowController(model: appModel)
        self.mainWindowController = controller
        controller.showWindow(nil)
        // 启动完成即激活应用，避免主窗口先以非激活态绘制一帧、再在 onAppear 切回激活态
        // 触发 Liquid Glass 工具栏按钮图标的二次过渡动画。
        Self.showInDock()
        // 监听菜单栏常驻进程发出的退出指令（穿透 App Sandbox，保证点菜单栏退出时主界面同步退出）。
        CFNotificationCenterAddObserver(
            CFNotificationCenterGetDarwinNotifyCenter(),
            Unmanaged.passUnretained(self).toOpaque(),
            { _, _, _, _, _ in
                DispatchQueue.main.async {
                    NSApp.terminate(nil)
                }
            },
            MenuBarAgentApp.quitUINotification as CFString,
            nil,
            .deliverImmediately
        )
        // 监听菜单栏常驻进程发出的置前指令（点击 App 图标或「打开主窗口」且主窗口已存在时）。
        CFNotificationCenterAddObserver(
            CFNotificationCenterGetDarwinNotifyCenter(),
            Unmanaged.passUnretained(self).toOpaque(),
            { _, _, _, _, _ in
                Task { @MainActor in
                    FlameAppDelegate.showInDock()
                    NotificationCenter.default.post(name: .flameOpenSectionFromMenuBar, object: nil)
                }
            },
            MenuBarAgentApp.activateUINotification as CFString,
            nil,
            .deliverImmediately
        )
        let args = CommandLine.arguments
        // 脚本化测试：等价于在面板里把 VPN 总开关打开（首次会创建配置）。
        if args.contains("--vpn-remove") {
            DispatchQueue.main.asyncAfter(deadline: .now() + 1.0) {
                AppModel.shared?.ne.removeConfigEntirely()
            }
        }
        if args.contains("--vpn-on") {
            DispatchQueue.main.asyncAfter(deadline: .now() + 2.0) {
                MergedVPN.shared.setWanted(true)
            }
        }
        if args.contains("--merged-setup") {
            MergedTunnel.cleanupLegacyConfigs {
                AppModel.shared?.setupMergedNodes()
            }
            return
        }
        // 只提交一次激活请求：用于把 /Applications 里的新扩展版本推送到系统（升级）
        if args.contains("--ts-activate") {
            DispatchQueue.main.asyncAfter(deadline: .now() + 1.2) {
                AppModel.shared?.activateTSExtension()
            }
            return
        }
        guard args.contains("--ts-login") else { return }
        DispatchQueue.main.asyncAfter(deadline: .now() + 1.2) {
            AppModel.shared?.loginTS()
        }
    }

    func applicationWillTerminate(_ notification: Notification) {
        if let fd = uiLockFD {
            flock(fd, LOCK_UN)
            close(fd)
            uiLockFD = nil
        }
    }

    /// 关闭主窗口直接退出 UI 进程，100% 归还 SwiftUI / Metal / Liquid Glass 内存；
    /// 菜单栏常驻进程与 FlameNE 扩展继续运行。
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        true
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        Self.showInDock()
        return true
    }


}
