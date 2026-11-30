import SwiftUI
import AppKit
import WebKit
import Combine

// SDP 代理 - 纯 Swift 实现（MenuBarExtra + 本地 SOCKS5/HTTP 代理）

@main
struct SDPApp: App {
    @NSApplicationDelegateAdaptor(SDPAppDelegate.self) private var appDelegate
    @StateObject private var model = AppModel()

    /// 启动时打开主窗口。SwiftUI 的 `Window(id:)` 场景不会自动创建，
    /// 必须显式 `openWindow`；放在 label 的 onAppear 里是最早能拿到环境的时机。
    @Environment(\.openWindow) private var openWindow

    var body: some Scene {
        mainWindow
        menuBar
    }

    init() {
        // 调试快照：锁屏时 screencapture 只能拿到锁屏，需要进程内渲染
        SnapshotTour.shared.start()
    }

    @SceneBuilder
    private var mainWindow: some Scene {
        // 主窗口：带侧边栏的完整界面（Surge 那种形态）
        // 用 WindowGroup 而非 Window：WindowGroup 在 App 启动时会自动创建
        // 首个窗口；Window 需要显式 openWindow，而启动阶段拿不到那个环境值。
        Window("Flame", id: "main") {
            MainWindowView(model: model)
        }
        .windowToolbarStyle(.unified)
        .commands {
            CommandGroup(replacing: .newItem) {}
        }
    }

    @SceneBuilder
    private var menuBar: some Scene {
        // menubar：系统原生下拉菜单（与 Surge 一致）。
        // 详细设置都在主窗口里，这里只保留最常用的开关。
        MenuBarExtra {
            MenuBarMenu(model: model, openMainWindow: { openWindow(id: "main") })
        } label: {
            MenuBarIcon(connected: model.state == "connected")
                .onAppear {
                    // menubar 的 label 一定会在启动时渲染，是注入 opener 的
                    // 最早时机。Window 场景不会自动创建，必须靠它显式打开。
                    SDPAppDelegate.openWindowAction = { openWindow(id: "main") }
                }
        }
        .menuBarExtraStyle(.menu)
    }
}

struct MenuBarIcon: View {
    let connected: Bool
    private var symbolName: String { connected ? "checkmark.shield.fill" : "shield.slash.fill" }

    var body: some View {
        if let img = Self.render(symbolName) {
            Image(nsImage: img)
        } else {
            Image(systemName: symbolName).fontWeight(.heavy)
        }
    }

    static func render(_ name: String) -> NSImage? {
        let cfg = NSImage.SymbolConfiguration(pointSize: 18, weight: .heavy)
        guard let img = NSImage(systemSymbolName: name, accessibilityDescription: nil)?
            .withSymbolConfiguration(cfg) else { return nil }
        img.isTemplate = true
        return img
    }
}

enum PanelTab: String, CaseIterable {
    case sdp = "SDP"
    case wireguard = "WireGuard"
    case tailscale = "Tailscale"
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
    @Published var resourceCount = 0
    @Published var resources: [ResItem] = []
    @Published var qrURL = ""
    @Published var loginError = ""
    @Published var logsText = ""
    @Published var showLogs = false
    @Published var lastError = ""
    @Published var neStatus = "未启用"

    let engine: Engine
    let ne = NEManager()
    let wg = WGManager()
    let ts = TSManager()

    @Published var wgStatus = "未启用"
    @Published var wgError = ""
    @Published var wgConfigs: [WGConfig] = []
    @Published var wgActiveID: UUID?
    @Published var wgDraft = WGConfig()
    @Published var wgLogsText = ""

    @Published var tsStatus = "未启用"
    @Published var tsError = ""
    @Published var tsConfigs: [TSConfig] = []
    @Published var tsActiveID: UUID?
    @Published var tsDraft = TSConfig()
    @Published var tsLogsText = ""
    @Published var tsBackendState = ""
    @Published var tsSelfIP = "-"
    @Published var tsTailnet = ""
    @Published var tsLoginURL = ""
    @Published var tsPeers: [TSPeer] = []
    @Published var tsTrafficText = ""
    @Published var tsNeedsRelocation = false

    @Published var tab: PanelTab = .sdp

    // VPN 状态：**单一来源**，全部读 MergedVPN.on。
    // 开关按钮、图标、文字必须一致，不能各自持有变量。
    @Published var vpnOn = MergedVPN.shared.on
    /// VPN 总开关的「按需连接」（全局，非按功能配置）
    @Published var vpnOnDemand = MergedVPN.shared.onDemand
    /// 出站路由模式：规则 / 全局 / 直连
    @Published var routingMode: RoutingMode = MergedVPN.shared.routingMode
    /// 全局模式指定出口（空字符串表示自动）
    @Published var globalProxy: String = MergedVPN.shared.globalProxy
    /// 直连网段（CIDR）：命中这些网段的流量不进隧道，直接走物理网卡
    @Published var directRoutes: [String] = MergedTunnel.shared.directRoutes
    @Published var vpnStatus = MergedVPN.shared.statusText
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

        ne.objectWillChange
            .receive(on: RunLoop.main)
            .sink { [weak self] _ in
                DispatchQueue.main.async {
                    guard let self = self else { return }
                    if self.neStatus != self.ne.statusText {
                        self.neStatus = self.ne.statusText
                    }
                    if !self.ne.lastError.isEmpty, self.lastError != self.ne.lastError {
                        self.lastError = self.ne.lastError
                    }
                    self.engine.log("[NE] \(self.ne.statusText)\(self.ne.lastError.isEmpty ? "" : " err=\(self.ne.lastError)")")
                }
            }
            .store(in: &cancellables)

        wg.objectWillChange
            .receive(on: RunLoop.main)
            .sink { [weak self] _ in
                DispatchQueue.main.async {
                    guard let self = self else { return }
                    // 这些写入会广播给所有观察 AppModel 的页面（包括主窗口骨架）。
                    // WGManager 每 2 秒刷新一次，值没变就不能再发一遍——
                    // 否则整个窗口会跟着 2 秒一次的轮询重建。
                    if self.wgStatus != self.wg.statusText { self.wgStatus = self.wg.statusText }
                    if self.wgError != self.wg.error { self.wgError = self.wg.error }
                    if self.wgConfigs != self.wg.configs { self.wgConfigs = self.wg.configs }
                    if self.wgActiveID != self.wg.activeID { self.wgActiveID = self.wg.activeID }
                    let logs = self.wg.logs.joined(separator: "\n")
                    if self.wgLogsText != logs { self.wgLogsText = logs }
                }
            }
            .store(in: &cancellables)

        ts.objectWillChange
            .receive(on: RunLoop.main)
            .sink { [weak self] _ in
                DispatchQueue.main.async {
                    guard let self = self else { return }
                    // 同 WG：Tailscale 的运行时状态每 2 秒重发一次，值没变时
                    // 不再广播，避免无关的轮询把整个界面一起重建。
                    if self.tsStatus != self.ts.statusText { self.tsStatus = self.ts.statusText }
                    if self.tsError != self.ts.error { self.tsError = self.ts.error }
                    if self.tsConfigs != self.ts.configs { self.tsConfigs = self.ts.configs }
                    if self.tsActiveID != self.ts.activeID { self.tsActiveID = self.ts.activeID }
                    let logs = self.ts.logs.joined(separator: "\n")
                    if self.tsLogsText != logs { self.tsLogsText = logs }
                    if self.tsBackendState != self.ts.backendState { self.tsBackendState = self.ts.backendState }
                    if self.tsSelfIP != self.ts.selfIP { self.tsSelfIP = self.ts.selfIP }
                    if self.tsTailnet != self.ts.tailnet { self.tsTailnet = self.ts.tailnet }
                    if self.tsLoginURL != self.ts.loginURL { self.tsLoginURL = self.ts.loginURL }
                    if self.tsPeers != self.ts.peers { self.tsPeers = self.ts.peers }
                    if self.tsTrafficText != self.ts.trafficText { self.tsTrafficText = self.ts.trafficText }
                    if self.tsNeedsRelocation != self.ts.needsRelocation { self.tsNeedsRelocation = self.ts.needsRelocation }
                }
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

        Task { @MainActor in
            await engine.start()
            syncFromEngine()
            if engine.state == "login_required" {
                _ = await engine.beginLogin()
                syncFromEngine()
            }
            if ProcessInfo.processInfo.environment["SDP_NE_INSTALL"] == "1" {
                ne.configureAndStart(config: buildNEConfig())
            }
            if ProcessInfo.processInfo.environment["SDP_NE_AUTO"] == "1" {
                ne.configureAndStart(config: buildNEConfig())
            }
            if ProcessInfo.processInfo.environment["SDP_WG_AUTO"] == "1" {
                wg.configureAndStart()
            }
            if ProcessInfo.processInfo.environment["SDP_TS_AUTO"] == "1" {
                ts.configureAndStart()
            }
        }

        if ProcessInfo.processInfo.environment["SDP_RESET_VPN"] == "1" {
            ne.removeConfigEntirely()
        } else if ProcessInfo.processInfo.environment["SDP_NE_OFF"] == "1" {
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
        wgDraft = wg.activeConfig ?? WGConfig()
        tsDraft = ts.activeConfig ?? TSConfig()
        // 日志页聚合三个来源 + 扩展落盘日志
        LogStore.shared.attach(engine: engine, wg: wg, ts: ts)
        // WG/TS 的配置列表必须在这里主动拉一次。
        //
        // WGManager/TSManager 在 init 里已经 loadStore() 读好了磁盘配置，
        // 但这边只订阅了它们的 objectWillChange —— 启动后没有状态变化，
        // 订阅就不会触发，界面拿到的 wgConfigs/tsConfigs 一直是空数组，
        // 表现为「重启后配置列表不见了，切一下通道开关才出现」
        // （切开关会调 configureAndStart，触发 objectWillChange 才补上）。
        //
        // 注意只同步本地已加载的数据，不触碰 NetworkExtension。
        syncWGList()
        syncTSList()
    }

    /// 从 WGManager 同步配置列表与状态（不触发任何 NE 请求）
    private func syncWGList() {
        wgStatus = wg.statusText
        // 启动时 manager 的 statusText 还停在初值「未启用」：它的 refresh()
        // 只在隧道状态变化或轮询循环里触发，而这两者在刚启动时都不成立。
        // 这里启动一次轮询（只读缓存的 connection.status + 本地日志，不写 NE），
        // 状态文字才能真正反映当前连接。
        wg.startPolling()
        wgError = wg.error
        wgConfigs = wg.configs
        wgActiveID = wg.activeID
        wgLogsText = wg.logs.joined(separator: "\n")
    }

    /// 从 TSManager 同步配置列表与状态（不触发任何 NE 请求）
    private func syncTSList() {
        tsStatus = ts.statusText
        ts.startPolling()
        tsError = ts.error
        tsConfigs = ts.configs
        tsActiveID = ts.activeID
        tsLogsText = ts.logs.joined(separator: "\n")
        tsBackendState = ts.backendState
        tsSelfIP = ts.selfIP
        tsTailnet = ts.tailnet
        tsLoginURL = ts.loginURL
        tsPeers = ts.peers
        tsTrafficText = ts.trafficText
        tsNeedsRelocation = ts.needsRelocation
    }

    func syncWGLogs() {
        wgLogsText = wg.logs.joined(separator: "\n")
    }

    func syncTSLogs() {
        tsLogsText = ts.logs.joined(separator: "\n")
    }

    func syncLogsForCurrentTab() {
        switch tab {
        case .sdp: syncFromEngine()
        case .wireguard: syncWGLogs()
        case .tailscale: syncTSLogs()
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

    private var lastSyncedState = ""
    private var lastToken = ""
    /// 上次已下发给扩展的策略指纹。
    ///
    /// **必须持久化**：之前只是内存变量，App 每次重启都从 "" 开始，
    /// 于是「策略表变了」永远成立，启动后必然触发一次重连——表现就是
    /// 刚启动时 VPN 先断开再连上。
    private static let lastNEConfigKeyKey = "sdp.neConfigKey"
    private var lastNEConfigKey: String {
        get { UserDefaults.standard.string(forKey: Self.lastNEConfigKeyKey) ?? "" }
        set { UserDefaults.standard.set(newValue, forKey: Self.lastNEConfigKeyKey) }
    }

    func syncFromEngine() {
        let previous = lastSyncedState
        lastSyncedState = engine.state
        if state != engine.state { state = engine.state }
        if username != engine.username { username = engine.username }
        if sessionOK != engine.sessionOK { sessionOK = engine.sessionOK }
        if qrURL != engine.qrURL { qrURL = engine.qrURL }
        if loginError != engine.loginError { loginError = engine.loginError }
        let liveToken = engine.token ?? ""
        if liveToken != lastToken {
            lastToken = liveToken
            SharedToken.write(engine.token)
        }
        // 登录成功后自动接管（首次或重新登录）。
        //
        // 这里的 snapshotRules 只作为 NE 的**初始**资源表：NE 冷启动时手里
        // 没有 resid 映射，SDP 对它来说等于不可用，必须先灌一份。此后由
        // NE 的 PolicyRefresher 自己每 600 秒更新，主 App 不再周期性拉取，
        // 所以 configKey 不变、不会覆盖 NE 维护的表。
        let snapshotRules = engine.store.snapshot()
        let configKey = "\(snapshotRules.count)|\(snapshotRules.first?.pattern ?? "")"
        let neDisabledByEnv = ProcessInfo.processInfo.environment["SDP_NE_OFF"] == "1"
        if engine.state == "connected", !neDisabledByEnv, snapshotRules.count > 10, configKey != lastNEConfigKey {
            // 策略表加载完成后才刷新扩展配置，避免用内置规则（错误 resid）启动。
            lastNEConfigKey = configKey
            MergedTunnel.shared.setNodeConfig("sdp", config: buildNEConfig())
            // 策略表变化属于「运行时状态」，走 provider message 热更新，
            // **绝不写 NE 配置**——saveToPreferences 会让 NetworkExtension
            // 重建会话，表现就是 UI 一启动 VPN 就断开重连一次。
            if ProcessInfo.processInfo.environment["SDP_NO_APPLY"] != "1" {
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
        if let state = SharedStore.readState(),
           let neCount = state["resourceCount"] as? Int, neCount > 0 {
            resourceCount = neCount
        } else {
            resourceCount = resources.count
        }
        // 日志只在面板展开时重建，避免高频写日志触发整面板刷新
        if showLogs {
            logsText = engine.logs.joined(separator: "\n")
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

    func onScanned() {
        Task { await engine.onScanned() }
    }

    func saveWGConfig(_ cfg: WGConfig) {
        wg.upsert(cfg)
    }

    func saveWGDraft() {
        wg.upsert(wgDraft)
        // 配置即节点：保存后把新参数下发给扩展。
        wg.configureAndStart()
    }

    func newWGConfigDraft() {
        wgDraft = WGConfig()
    }

    func editWGDraft(_ id: UUID) {
        if let c = wgConfigs.first(where: { $0.id == id }) { wgDraft = c }
    }

    func selectWG(_ id: UUID) {
        wg.select(id)
        if let c = wg.activeConfig { wgDraft = c }
    }

    func deleteActiveWG() {
        wg.removeActive()
        wgDraft = wg.activeConfig ?? WGConfig()
    }

    /// 按 id 删除某条 WireGuard 配置
    func deleteWG(_ id: UUID) {
        wg.remove(id)
        wgDraft = wg.activeConfig ?? WGConfig()
    }

    func importWG(text: String, name: String) -> Bool {
        guard let cfg = WGManager.parseWgQuickConfig(text, fallbackName: name) else { return false }
        wg.upsert(cfg)
        wgDraft = cfg
        return true
    }

    /// VPN 总开关：唯一入口，值由界面直接给出（Toggle 的 set 提供新值）。
    /// 不使用「取反当前值」，避免读到陈旧状态后反向操作。
    func setVPNWanted(_ value: Bool) {
        MergedVPN.shared.setWanted(value)
        syncVPNState()
    }

    /// 从 MergedVPN 拉取最新状态。
    /// 注意：调用时机必须晚于 @Published 的赋值，否则读到旧值。
    /// 规则编辑器里「出站」可选的目标。
    ///
    /// 取节点列表而不是固定的三个功能名：多节点后同一个协议可以有多个
    /// 实例（wg / wg-home / wg-office…），规则必须能指名到具体节点。
    /// 规则可选的出站：配置档案里的代理名 + 两个保留名。
    ///
    /// 取 profile.proxies 而不是旧 nodes——后者是与配置文件并行的另一套
    /// 定义，两边不同步时规则会引用到不存在的名字。
    /// 规则里能引用的策略名。
    ///
    /// 顺序：DIRECT / REJECT → 策略组 → 代理。
    /// **策略组必须在内**：真实配置的分流几乎都指向组（PROXY / 自动 / US），
    /// 只列代理的话用户在规则里根本选不到组。
    /// 用展开后的配置：订阅节点与组员在原始 profile 里是空的。
    var outboundChoices: [String] {
        ProfileStore.shared.effectiveProfile().outboundChoices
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

    /// 跳过代理的地址列表（通用设置）
    @Published var skipProxy: [String] = MergedTunnel.shared.skipProxy

    func addSkipProxy(_ cidr: String) {
        var list = MergedTunnel.shared.skipProxy
        guard !list.contains(cidr) else { return }
        list.append(cidr)
        MergedTunnel.shared.setSkipProxy(list)
        skipProxy = list
        MergedVPN.shared.applyConfigLive()
    }

    func removeSkipProxy(_ cidr: String) {
        var list = MergedTunnel.shared.skipProxy
        list.removeAll { $0 == cidr }
        MergedTunnel.shared.setSkipProxy(list)
        skipProxy = list
        MergedVPN.shared.applyConfigLive()
    }

    /// 追加一条直连网段。已存在或格式非法则不添加。
    /// 返回是否成功，供界面提示。
    @discardableResult
    func addDirectRoute(_ cidr: String) -> Bool {
        let v = cidr.trimmingCharacters(in: .whitespaces)
        guard !v.isEmpty else { return false }
        // 只接受 IPv4 CIDR：热路径的分类器只解析 IPv4
        let parts = v.split(separator: "/")
        guard parts.count == 2,
              let len = Int(parts[1]), (0...32).contains(len),
              PublicDNS.isIPv4(String(parts[0])) else { return false }
        var list = MergedTunnel.shared.directRoutes
        guard !list.contains(v) else { return false }
        list.append(v)
        MergedTunnel.shared.setDirectRoutes(list)
        directRoutes = list
        // 规则变化只写共享配置，由扩展自己热应用
        MergedVPN.shared.applyConfigLive()
        return true
    }

    func removeDirectRoute(_ cidr: String) {
        var list = MergedTunnel.shared.directRoutes
        list.removeAll { $0 == cidr }
        MergedTunnel.shared.setDirectRoutes(list)
        directRoutes = list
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
        if vpnStatus != vpn.statusText { vpnStatus = vpn.statusText }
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

    func saveTSConfig(_ cfg: TSConfig) {
        ts.upsert(cfg)
    }

    func saveTSDraft() {
        ts.upsert(tsDraft)
        // 配置即节点：保存后把新参数下发给扩展。
        ts.configureAndStart()
    }

    func newTSConfigDraft() {
        tsDraft = TSConfig()
    }

    func editTSDraft(_ id: UUID) {
        if let c = tsConfigs.first(where: { $0.id == id }) { tsDraft = c }
    }

    func selectTS(_ id: UUID) {
        ts.select(id)
        if let c = ts.activeConfig { tsDraft = c }
    }

    func deleteActiveTS() {
        ts.removeActive()
        tsDraft = ts.activeConfig ?? TSConfig()
    }

    /// 按 id 删除某条 Tailscale 配置
    func deleteTS(_ id: UUID) {
        ts.remove(id)
        tsDraft = ts.activeConfig ?? TSConfig()
    }

    func openTSLogin() { ts.openLoginPage() }
    func logoutTS() { ts.logout() }
    func loginTS(config: TSConfig? = nil) { ts.login(configOverride: config) }
    func reloginTS() { ts.relogin() }
    func relocateTS() { ts.relocateToApplications() }
    func activateTSExtension() { ts.configureAndStart() }
    func activateWGExtension() { wg.configureAndStart() }

    /// 一次性迁移到合并隧道：把三类节点的配置都下发一遍。
    /// 没有对应节点的会按各自的配置补建。
    func setupMergedNodes() {
        let cfg = buildNEConfig()
        MergedTunnel.shared.setNodeConfig("sdp", config: cfg)
        ne.configureAndStart(config: cfg)
        DispatchQueue.main.asyncAfter(deadline: .now() + 1.0) { [weak self] in
            guard let self = self else { return }
            self.wg.configureAndStart()
            DispatchQueue.main.asyncAfter(deadline: .now() + 1.0) { [weak self] in
                self?.ts.configureAndStart()
            }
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

    func quit() {
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.2) {
            NSApplication.shared.terminate(nil)
        }
    }

    // MARK: - 系统代理

    private func ensureDirs() {
        _ = SharedStore.dataDirectory
    }

    func uiAddress() -> String {
        let (_, port) = SDPConfig.splitHostPort(engine.cfg.uiListen)
        return "127.0.0.1:\(port)"
    }

    func shutdownSynchronously() {
        // 本地代理与规则服务都已移除：隧道由 NE 独立维持，主 App 退出不影响。
    }
}

// MARK: - 应用退出清理

final class SDPAppDelegate: NSObject, NSApplicationDelegate {
    /// 由 SwiftUI 层注入：打开主窗口的动作。
    /// `Window` 场景不会随 App 启动自动创建，必须显式调用它。
    /// 只在主队列读写（注入在 onAppear，调用在启动回调），与文件里其它
    /// UI 全局状态一致，故显式放行 Swift 6 的静态可变状态检查。
    nonisolated(unsafe) static var openWindowAction: (() -> Void)?

    /// 支持 `--ts-login` 启动参数：启动后直接走一遍「一键登录 Tailscale」，
    /// 方便脚本化安装/排障（等价于在面板里点一次「登录 Tailscale」）。
    func applicationDidFinishLaunching(_ notification: Notification) {
        // 主窗口形态：启动时把 App 带到前台，窗口才会显示出来。
        // 纯菜单栏应用不需要这一步，改成 Window 场景后必须显式激活。
        NSApp.setActivationPolicy(.accessory)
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
        if args.contains("--wg-activate") {
            DispatchQueue.main.asyncAfter(deadline: .now() + 1.2) {
                AppModel.shared?.activateWGExtension()
            }
            return
        }
        guard args.contains("--ts-login") else { return }
        DispatchQueue.main.asyncAfter(deadline: .now() + 1.2) {
            AppModel.shared?.loginTS()
        }
    }

    func applicationWillTerminate(_ notification: Notification) {
        AppModel.shared?.shutdownSynchronously()
    }
}
