import Foundation
import NetworkExtension
import Combine

/// 合并后的 **VPN 总开关**。
///
/// 三隧道合并后只有一条 `NETunnelProviderManager`，所以「连不连网」必须是
/// 一个独立开关；三个页面里的开关只决定「本功能是否参与这条隧道」
/// （`MergedTunnel.features`），不再负责启动/停止 VPN。
///
/// - 总开关开：保存 providerConfiguration → 建立隧道（app extension 由系统按需加载，
///   **不需要** OSSystemExtensionRequest 激活，也不需要用户在系统设置里批准）
/// - 总开关关：只 stop 隧道，保留配置和三个功能的启用状态
/// - 功能开关变化：`applyFeatures()` 在隧道连着时热重连，没连时什么都不做
/// 所有可变状态（wanted / connected / statusText / manager）都在主队列上读写：
/// 偏好设置的回调统一 `DispatchQueue.main.async` 回抛，因此 @unchecked Sendable 成立。
final class MergedVPN: NSObject, ObservableObject, @unchecked Sendable {
    static let shared = MergedVPN()

    static let extensionID = "com.alick.sdp-proxy.tunnel"
    private static let wantedKey = "sdp.merged.vpnWanted"
    private static let onDemandKey = "sdp.merged.onDemand"

    /// 是否开启 OnDemand：开启后系统的 VPN 配置会带 Connect 规则，
    /// 隧道不依赖 UI 存活，UI 启动时也会主动把它拉起来。
    var onDemandEnabled: Bool {
        get { UserDefaults.standard.bool(forKey: Self.onDemandKey) }
        set {
            UserDefaults.standard.set(newValue, forKey: Self.onDemandKey)
            applyOnDemandSetting()
        }
    }

    /// 把 OnDemand 设置写进 VPN 配置。
    /// 这是唯一会 saveToPreferences 的场景：它会重建会话，所以只在
    /// 用户显式切换该设置时执行，且结果对用户可见（隧道会短暂重连）。
    private func applyOnDemandSetting() {
        refresh { mgr in
            guard let mgr else { return }
            mgr.isOnDemandEnabled = self.onDemandEnabled
            if self.onDemandEnabled {
                let rule = NEOnDemandRuleConnect()
                rule.interfaceTypeMatch = .any
                mgr.onDemandRules = [rule]
            } else {
                mgr.onDemandRules = []
            }
            mgr.saveToPreferences { [weak self] err in
                if let err { self?.note("应用 OnDemand 失败: \(err.localizedDescription)") }
                else { self?.note("OnDemand 已设为 \(self?.onDemandEnabled == true)") }
            }
        }
    }

    /// 总开关状态（持久化，App 重启后据此自动恢复）
    @Published private(set) var wanted: Bool
    /// 隧道是否真的连上（NEVPNStatus）
    @Published private(set) var connected = false
    @Published private(set) var statusText = "未连接"

    private var manager: NETunnelProviderManager?
    private var lastLoggedStatus: NEVPNStatus?
    private var lastWasConnectedFlag = false
    /// 自动重连的退避，连上后复位
    private var reconnectBackoff: TimeInterval = 1
    private var reconnectScheduled = false
    private var observer: NSObjectProtocol?
    private var statusTimer: Timer?

    override init() {
        if UserDefaults.standard.object(forKey: Self.wantedKey) == nil {
            // 老版本没有总开关：隧道连着就视为「开」，避免升级后开关与现状不符
            wanted = true
        } else {
            wanted = UserDefaults.standard.bool(forKey: Self.wantedKey)
        }
        super.init()
        // 从本地快照恢复状态，**不触碰 NetworkExtension**。
        // 见 VPNStateCache 的说明：启动时调 loadAllFromPreferences 会让
        // neagent 重建扩展会话，表现就是「UI 一开，VPN 先断开再连上」。
        connected = VPNStateCache.connected
        statusText = VPNStateCache.statusText
        note("init：从本地快照恢复 connected=\(connected) status=\(statusText)")
        // 观察者只在 NE 会话真正建立后才需要（那时本进程已经是它的主人）
    }

    deinit { if let observer { NotificationCenter.default.removeObserver(observer) } }

    // MARK: - 对外

    /// App 启动时调用。
    ///
    /// 文档规定 `loadAllFromPreferences` 读取的是「本 App 创建的配置」，
    /// 且调用会让 neagent 建立到扩展的新连接。因此启动时**不做任何 NE 操作**：
    /// - 用户想连（wanted）且快照显示已连 → 直接沿用，界面按缓存展示
    /// - 用户想连但快照显示未连 → 需要建立，这时才去访问 NE
    /// - 用户不想连而快照显示已连 → 需要断开，这时才去访问 NE
    ///
    /// 换句话说：只有「缓存状态与用户意图不一致」时才动 NE。
    func restore() {
        // UI 启动时按总开关状态校正隧道：开着就保证在跑，关着就保证停了。
        //
        // 关键约束：**不重写 VPN 配置**。已连接就直接复用；配置存在但没连
        // 就只调 startVPNTunnel。只有配置完全不存在（首次安装）才创建。
        // 一旦 saveToPreferences，NetworkExtension 会重建会话，
        // 表现就是「UI 一开，VPN 先断开再连上」。
        note("restore() wanted=\(wanted)")
        attachObserverIfNeeded()
        // 总开关开着就必须保证隧道在跑；关着就必须保证它停了。
        // 这里不写配置（配置已存在时只 startVPNTunnel），所以不会重建会话。
        wanted ? start() : stop()
        return
        VPNStateCache.store(connected: connected, status: statusText)
    }

    /// 启动状态轮询：**只读 state.json**，不注册 NE 通知、不读 NE 配置。
    /// 扩展在跑就会持续写这个文件；扩展没跑文件就过期，据此判断是否在线。
    private func attachObserverIfNeeded() {
        guard statusTimer == nil else { return }
        statusTimer = Timer.scheduledTimer(withTimeInterval: 2, repeats: true) { [weak self] _ in
            self?.pollStateFile()
        }
        pollStateFile()
    }

    /// 从扩展写的 state.json 读取运行状态
    private func pollStateFile() {
        guard let state = SharedStore.readState(),
              let updated = state["updatedAt"] as? TimeInterval else {
            if connected {
                note("state.json 缺失或无效，判定扩展未运行")
                connected = false
                statusText = wanted ? "未连接" : "已断开"
                VPNStateCache.store(connected: false, status: statusText)
                NotificationCenter.default.post(name: .mergedVPNStatusChanged, object: nil)
            }
            return
        }
        // 超过 6 秒没更新视为扩展已停止（扩展每 2 秒写一次）
        let fresh = Date().timeIntervalSince1970 - updated < 6
        let running = (state["running"] as? Bool) ?? false
        let nowConnected = running && fresh
        let text = nowConnected ? "已连接" : (wanted ? "未连接" : "已断开")
        if connected != nowConnected || statusText != text {
            connected = nowConnected
            statusText = text
            VPNStateCache.store(connected: nowConnected, status: text)
            NotificationCenter.default.post(name: .mergedVPNStatusChanged, object: nil)
        }
    }

    func setWanted(_ value: Bool) {
        wanted = value
        UserDefaults.standard.set(value, forKey: Self.wantedKey)
        if value { start() } else { stop() }
    }

    /// 功能开关变化后调用。
    ///
    /// **不重连**：隧道本身不需要重建，换成「只把新配置写进系统偏好」，
    /// 扩展在下次启动隧道时自然读到；当前这条隧道保持不动，避免用户每
    /// 切一次功能开关就断网一次。
    ///
    /// 需要立即生效的场景（比如刚启用某个功能、立刻要用它的网段）由调用方
    /// 决定是否调用 `reconnectForFeatures()`。
    func saveFeaturesOnly(completion: (() -> Void)? = nil) {
        refresh { [weak self] existing in
            guard let self else { completion?(); return }
            guard let mgr = existing else { completion?(); return }
            // 隧道正在跑时**不能**写配置：saveToPreferences 会让
            // NetworkExtension 重建会话（日志为 Plugin failed），隧道真断一次。
            // 运行中的状态变化一律走 applyFeaturesLive（provider message）。
            // 配置持久化只在隧道未连时做——那时重建会话本来就没有代价。
            let status = mgr.connection.status
            guard status != .connected && status != .connecting else {
                self.note("隧道运行中，跳过配置持久化（运行时状态走热更新）")
                completion?()
                return
            }
            let proto = (mgr.protocolConfiguration as? NETunnelProviderProtocol)
                ?? NETunnelProviderProtocol()
            proto.providerConfiguration = MergedTunnel.shared.providerConfiguration()
            mgr.protocolConfiguration = proto
            // Swift 6：completion 非 Sendable，显式放行（只在主队列回调）
            nonisolated(unsafe) let done = completion
            mgr.saveToPreferences { [weak self] error in
                if let error { self?.note("保存功能配置失败: \(error.localizedDescription)") }
                else { self?.note("功能配置已持久化（隧道未运行）") }
                DispatchQueue.main.async { done?() }
            }
        }
    }

    /// 把当前 features 热更新给运行中的扩展——**不碰 VPN 配置，不重建隧道**。
    ///
    /// 为什么不能用 saveToPreferences：修改 NEVPNProtocol 会让
    /// NetworkExtension 重建会话（日志里是 `last stop reason Plugin failed`），
    /// 隧道会真的断一次。功能开关是纯运行时状态，走 provider message 即可。
    /// 功能/策略变化：只写共享配置文件，扩展自己会读到并应用。
    ///
    /// **完全不碰 NE**：不动 VPN 配置（那会重建会话），也不用
    /// sendProviderMessage（那是 UI 主动问的模型，且扩展无法主动推送）。
    /// UI 与扩展之间只有文件这一条通道。
    func applyFeaturesLive(completion: (() -> Void)? = nil) {
        SharedStore.writeConfig(MergedTunnel.shared.providerConfiguration())
        note("已写入共享配置，等待扩展读取")
        completion?()
    }

    // MARK: - 连接管理

    // MARK: - 诊断

    /// 供其它 Manager 写同一条日志线，便于对照时间线
    func noteExternal(_ text: String) { note(text) }

    private func note(_ text: String) {
        let line = "\(ISO8601DateFormatter().string(from: Date())) \(text)\n"
        let path = "/tmp/sdpvpn.log"
        if let h = FileHandle(forWritingAtPath: path) {
            h.seekToEndOfFile(); h.write(Data(line.utf8)); h.closeFile()
        } else {
            try? Data(line.utf8).write(to: URL(fileURLWithPath: path))
        }
    }

    private func start() {
        note("start() wanted=\(wanted)")
        // 启动时如果隧道本来就连着，且配置没变，直接复用，不要停掉重连——
        // 那会让界面先闪一下「正在断开…」再「正在连接…」，而实际上
        // VPN 连接是跨 App 重启保留的，本就没有断开过。
        refresh { [weak self] existing in
            guard let self else { return }
            guard let mgr = existing else {
                // 完全没有配置：首次安装，必须创建一条
                self.reload(reason: "start-无配置")
                return
            }
            // 以扩展自己写的 state.json 为准，而不是 mgr.connection.status：
            // 后者在扩展已退出时仍可能报 connected（过期缓存），
            // 会导致界面显示「已连接」但实际没有隧道。
            if self.extensionIsAlive() {
                note("扩展在运行，直接复用")
                self.manager = mgr
                self.syncStatus()
                return
            }
            // 配置已存在、只是没连：直接启动，**不重写配置**。
            // saveToPreferences 会让 NetworkExtension 重建会话。
            note("配置已存在，直接启动隧道（不重写配置）")
            self.connect(mgr)
            return
        }
    }

    /// 扩展是否真的在运行：看它是否还在刷新 state.json。
    /// 判定「新鲜」而不是「存在」，因为扩展退出后文件会留下旧内容。
    private func extensionIsAlive() -> Bool {
        guard let state = SharedStore.readState(),
              let updated = state["updatedAt"] as? TimeInterval,
              (state["running"] as? Bool) == true else { return false }
        return Date().timeIntervalSince1970 - updated < 6
    }

    /// 读取已保存配置里的 features，用于判断是否需要重推配置
    private static func savedFeatures(_ mgr: NETunnelProviderManager) -> [String]? {
        let cfg = (mgr.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration
        return cfg?["features"] as? [String]
    }

    private func stop() {
        note("stop() 总开关关闭")
        refresh { [weak self] mgr in
            guard let mgr else { return }
            // 用户关总开关时同时关掉 OnDemand，
            // 否则系统会按规则立刻把隧道重新拉起来（「关不掉」）。
            mgr.isOnDemandEnabled = false
            UserDefaults.standard.set(false, forKey: Self.onDemandKey)
            mgr.saveToPreferences { [weak self] error in
                if let error { self?.note("关闭 OnDemand 失败: \(error.localizedDescription)") }
                mgr.connection.stopVPNTunnel()
                self?.note("已关闭 OnDemand 并停止隧道")
            }
        }
        syncStatus()
        statusText = "已断开"
        VPNStateCache.store(connected: false, status: "未连接")
    }

    /// 把 MergedTunnel 里最新的 features + 三份配置写进 VPN 配置并启动/重启隧道
    private func reload(reason: String = "unknown") {
        note("reload() 触发原因=\(reason)")
        refresh { [weak self] existing in
            guard let self else { return }
            let mgr = existing ?? NETunnelProviderManager()
            let proto = (mgr.protocolConfiguration as? NETunnelProviderProtocol)
                ?? NETunnelProviderProtocol()
            proto.providerBundleIdentifier = Self.extensionID
            proto.serverAddress = "SDP"
            proto.providerConfiguration = MergedTunnel.shared.providerConfiguration()
            mgr.protocolConfiguration = proto
            mgr.localizedDescription = "SDP"
            mgr.isEnabled = true
            // OnDemand 必须保持关闭。
            //
            // 实测 nesessionmanager 日志：
            //   Killing extension, pid 31706
            //   NESMVPNSession[...] starting on demand from process SDP (86558)
            // 也就是说，开启 OnDemand 后系统会在 UI 进程出现时**主动**启动
            // 新会话，并先杀掉正在跑的那个——正是「UI 一开，VPN 先断开再连上」。
            //
            // Surge 的配置是 OnDemandEnabled = FALSE（只保留 rules 数组），
            // 隧道由扩展自己维持，UI 出现不会触发任何重建。
            // OnDemand 必须关闭。
            //
            // 实测 nesessionmanager 日志，启用后每次 UI 进程出现都会：
            //   Killing extension, pid 88166
            //   ... starting on demand from process SDP (88240)
            // 系统按规则主动重建会话，旧扩展被杀掉——这就是「UI 一开就断开重连」。
            //
            // Surge 的配置正是 OnDemandEnabled = FALSE（只留下 rules 数组），
            // 隧道完全由扩展自己维持，UI 出现不触发任何重建。
            mgr.isOnDemandEnabled = false
            mgr.onDemandRules = []
            manager = mgr
            let isNew = (existing == nil)
            func doSave() {
            note("saveToPreferences 调用 isNew=\(isNew)")
            mgr.saveToPreferences { [weak self] error in
                guard let self else { return }
                if let error {
                    note("saveToPreferences 失败: \(error.localizedDescription)")
                    statusText = "配置保存失败：\(error.localizedDescription)"
                    return
                }
                VPNStateCache.configured = true
                note("配置已保存 features=\(MergedTunnel.shared.features.sorted())")
                mgr.loadFromPreferences { [weak self] loadError in
                    guard let self else { return }
                    if let loadError { note("loadFromPreferences 失败: \(loadError.localizedDescription)") }
                    self.connect(mgr)
                }
            }
            }
            // 新建的 manager 必须先 loadFromPreferences 才能保存：
            // 未加载过的实例 saveToPreferences 会静默失败（回调不来）。
            if isNew {
                mgr.loadFromPreferences { [weak self] err in
                    self?.note("新建 manager 预加载 err=\(err?.localizedDescription ?? "nil")")
                    doSave()
                }
            } else {
                doSave()
            }
        }
    }

    private func connect(_ mgr: NETunnelProviderManager) {
        let status = mgr.connection.status
        note("connect() status=\(status.rawValue) wanted=\(wanted) enabled=\(mgr.isEnabled)")
        // 从 loadFromPreferences 拿回来的实例，isEnabled 可能被系统重置
        // （其它 VPN 配置启用时会禁用本配置，文档：setting this property
        // will disable VPN configurations of other apps）。
        // 不重新确认就 startVPNTunnel 会直接报 NEVPNErrorDomain error 2
        // (ConfigurationDisabled)。
        if !mgr.isEnabled {
            mgr.isEnabled = true
            mgr.saveToPreferences { [weak self] err in
                if let err { self?.note("重新启用配置失败: \(err.localizedDescription)") }
                self?.connect(mgr)
            }
            return
        }
        if status == .connected || status == .connecting {
            // 隧道还连着：先停，等它**真的**进入 disconnected 再重启。
            //
            // 不能像以前那样固定等 0.8 秒——隧道拆除耗时不受控，提前 start
            // 会撞上 neagent 侧尚未释放的会话，报：
            //   NEAgentErrorDomain error 1
            //   "The connection to service ... was invalidated from this process"
            // 表现是 App 每次重启后隧道都连不上，必须手动等一会再点。
            mgr.connection.stopVPNTunnel()
            waitForDisconnectThenStart(attemptsLeft: 25)
        } else if wanted {
            do { try mgr.connection.startVPNTunnel(); note("启动成功") }
            catch { note("启动失败: \(error.localizedDescription)") }
        }
        statusText = "正在连接…"
        syncStatus()
    }

    /// 轮询等待连接进入 disconnected（每 0.2s，最多 attemptsLeft 次）后启动。
    /// 中断时只要 wanted 变成 false 就放弃，避免用户关掉开关后又被拉起。
    private func waitForDisconnectThenStart(attemptsLeft: Int) {
        guard wanted else { note("等待期间总开关已关闭，放弃启动"); return }
        // 统一用 self.manager，避免把非 Sendable 的 manager 跨闭包传递
        guard let mgr = manager else { note("等待时 manager 已释放"); return }
        let status = mgr.connection.status
        if status != .disconnecting && status != .connected && status != .connecting {
            do {
                try mgr.connection.startVPNTunnel()
                note("启动成功（已确认拆除，status=\(status.rawValue)）")
            } catch {
                note("启动失败: \(error.localizedDescription)")
            }
            return
        }
        guard attemptsLeft > 0 else {
            note("等待隧道拆除超时（status=\(status.rawValue)），放弃启动")
            statusText = "隧道未正常拆除，请重试"
            return
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.2) { [weak self] in
            self?.waitForDisconnectThenStart(attemptsLeft: attemptsLeft - 1)
        }
    }

    private func refresh(completion: ((NETunnelProviderManager?) -> Void)? = nil) {
        NETunnelProviderManager.loadAllFromPreferences { [weak self] managers, _ in
            let found = managers?.first {
                ($0.protocolConfiguration as? NETunnelProviderProtocol)?
                    .providerBundleIdentifier == Self.extensionID
            }
            // Swift 6：NETunnelProviderManager 非 Sendable，显式放行跨闭包传递
            nonisolated(unsafe) let unsafeFound = found
            nonisolated(unsafe) let done = completion
            DispatchQueue.main.async {
                self?.manager = unsafeFound
                self?.syncStatus()
                done?(unsafeFound)
            }
        }
    }

    /// 状态以系统当前值为准。
    ///
    /// 不能只读缓存的 `manager`：隧道由系统托管（宿主退出后仍在跑），
    /// 也可能被系统或其它组件停掉，缓存的 connection 对象会给出过期状态，
    /// 于是界面开关和实际连接对不上。这里每次变更后重新读一次偏好。
    /// 节流后的状态刷新。
    ///
    /// NEVPNStatusDidChange 会在隧道状态每次变化时派发，而
    /// loadAllFromPreferences 本身又会引发新的通知——直接在通知里同步读偏好
    /// 会形成回环，主线程被 libsystem_networkextension 的回调占满（实测
    /// 采样时主线程 100% 停在这个 block 里，界面因此点不动、出转圈光标）。
    /// 这里把连续通知合并成一次，且限制最短间隔。
    private var refreshScheduled = false
    private var lastRefreshAt = Date.distantPast

    private func scheduleStatusRefresh() {
        guard !refreshScheduled else { return }
        refreshScheduled = true
        let elapsed = Date().timeIntervalSince(lastRefreshAt)
        let delay = max(0, 0.25 - elapsed)
        DispatchQueue.main.asyncAfter(deadline: .now() + delay) { [weak self] in
            guard let self else { return }
            self.refreshScheduled = false
            self.lastRefreshAt = Date()
            self.refreshStatusFromSystem()
        }
    }

    /// 通知回调里**只读缓存对象的状态**，不再发 loadAllFromPreferences。
    ///
    /// 这是本次问题的根因：`NEVPNStatusDidChange` 每次都触发一次
    /// `loadAllFromPreferences`，而后者本身会让 neagent 建立新的 Extension
    /// request。于是每次 App 启动、每次状态回调，都在向 neagent 重新「申请」
    /// 会话，系统据此把正在跑的扩展杀掉换成新的
    /// （实测日志：`Killing extension, pid ...` + `starting on demand from process SDP`）。
    ///
    /// `manager.connection.status` 是同一份配置的实时状态，读取它不会产生新请求。
    /// 初始状态在 startTunnel 之后由 connect() 持有 manager 时就已就绪。
    private func refreshStatusFromSystem() {
        syncStatus()
    }

    private func syncStatus() {
        let status = manager?.connection.status ?? .invalid
        let wasConnected = connected
        // 「连上了」以扩展是否在刷新 state.json 为准：
        // NE 的 status 在扩展退出后仍可能是 connected（过期缓存），
        // 只看它会得到「界面显示已连接、实际没有隧道」。
        connected = extensionIsAlive()
        if wanted {
            switch status {
            case .connected: statusText = "已连接"
            case .connecting, .reasserting: statusText = "正在连接…"
            case .disconnecting: statusText = "正在断开…"
            case .disconnected, .invalid: statusText = "未连接"
            @unknown default: statusText = "未知"
            }
        }
        // 只缓存**稳定终态**：connected / disconnected。
        // 中间态（正在连接、正在断开）写进去会让下次启动误判「意图与缓存不一致」
        // 从而重启隧道，正是我们要避免的。
        switch status {
        case .connected, .disconnected:
            VPNStateCache.store(connected: connected, status: statusText)
        default:
            break
        }
        // 状态变化一律落日志，便于确认「隧道何时、因何断开」
        if lastLoggedStatus != status {
            lastLoggedStatus = status
            // 从「已连接」掉下去时标注出来：这是排查「隧道为什么断」的关键点
            let dropped = (status != .connected && lastWasConnectedFlag)
            note("状态变化 status=\(status.rawValue) (\(statusText)) wanted=\(wanted)" +
                 (dropped ? "  ← 从已连接掉线" : ""))
        }
        if status == .connected { lastWasConnectedFlag = true }
        else if status == .disconnected { lastWasConnectedFlag = false }

        // 自愈：总开关开着、但隧道自己掉了（扩展失败/系统回收）时自动拉起来。
        // 加退避，避免扩展反复失败时疯狂重试。
        if wanted, status == .disconnected, !reconnectScheduled {
            reconnectScheduled = true
            let backoff = min(reconnectBackoff, 30)
            DispatchQueue.main.asyncAfter(deadline: .now() + backoff) { [weak self] in
                guard let self else { return }
                self.reconnectScheduled = false
                let now = self.manager?.connection.status ?? .invalid
                guard self.wanted, now == .disconnected else { return }
                self.note("检测到隧道已断开，自动重连（退避 \(backoff)s）")
                do { try self.manager?.connection.startVPNTunnel() }
                catch { self.note("自动重连失败: \(error.localizedDescription)") }
                self.reconnectBackoff = min(self.reconnectBackoff * 2, 30)
            }
        }
        if status == .connected { reconnectBackoff = 1 }
        // 只有「是否连上」真的变了才发通知，避免下游再触发一轮读取
        if wasConnected != connected {
            NotificationCenter.default.post(name: .mergedVPNStatusChanged, object: nil)
        }
    }
}

extension Notification.Name {
    static let mergedVPNStatusChanged = Notification.Name("sdp.mergedVPNStatusChanged")
}
