import Foundation
import NetworkExtension
import Combine

/// VPN 总开关。模型：**NE 扩展是主程序，UI 是只读状态的附属**。
///
/// 铁律：
/// 1. **只有用户点开关才操作 NE**（startVPNTunnel / stopVPNTunnel）。
/// 2. `saveToPreferences` 只允许用于首次创建配置；改配置一律写 App Group
///    的 config.json，由扩展自己读，绝不 save（save 会重建会话杀扩展）。
/// 3. UI 启动只读状态，不做任何写操作。
/// 4. UI 退出什么都不做。
///
/// 状态来源：**`NEVPNStatus`，没有别的**。
/// 它就是系统设置面板显示的那个值，由 `NEVPNStatusDidChange` 实时推送：
/// 扩展活着 → `.connected`；扩展一死 → 立刻变 `.disconnected` 并通知。
///
/// 为什么不用 state.json 判断存活（历史错误）：
/// 那个文件由扩展自己写，扩展一死就没人再更新它，只会永远停在最后一帧。
/// 拿它判断存活必然得到「已经死了却还显示活着」，或者要靠轮询超时去猜，
/// 都做不到实时，而且平白多一条数据通道要维护。
/// 文件只保留一个用途：扩展自述的引擎细节（engines/routes）供界面展示，
/// **不参与「连不连上」的判断**。
final class MergedVPN: NSObject, ObservableObject, @unchecked Sendable {
    static let shared = MergedVPN()

    static let extensionID = "com.alick.sdp-proxy.tunnel"
    private static let autoStartKey = "sdp.merged.vpnWanted"

    /// **唯一状态源**：隧道是否连着。开关、图标、文字全部读它。
    /// 直接来自 `NEVPNStatus`，与系统设置面板一致。
    @Published private(set) var on = false
    @Published private(set) var statusText = "未连接"

    /// 自动启动偏好：UI 启动时若隧道没连，是否自动拉起。
    private var autoStart: Bool

    /// **VPN 总开关的「按需连接」**：是否让系统在联网时自动建立隧道。
    ///
    /// 这是全局设置，原先分散在 WireGuard / Tailscale 各自配置表单里，
    /// 但两者最终都作用于同一条合并隧道，按功能各配一份没有意义。
    /// 现在统一提到这里，直接写进 VPN 配置的 OnDemand 规则。
    private static let onDemandKey = "sdp.merged.onDemand"
    @Published private(set) var onDemand: Bool

    /// **接管模式**：标准（子路由）/ 代理接管优先（叠加系统代理）/ 默认（全接管）。
    ///
    /// 与 Surge 的「接管模式」三选一同义。前两档的区别只在是否下发系统代理，
    /// 第三档换成默认路由全接管；具体语义见 `TakeoverMode`。
    private static let takeoverModeKey = "sdp.merged.takeoverMode"
    /// 旧布尔键，仅用于迁移。
    private static let legacyProxyTakeoverKey = "sdp.merged.proxyTakeover"
    @Published private(set) var takeoverMode: TakeoverMode

    private var manager: NETunnelProviderManager?
    /// 所有 saveToPreferences 串行执行：两次并发保存会让后一次基于
    /// 旧的内存状态覆盖前一次。
    private let neSaveQueue = DispatchQueue(label: "com.alick.sdp.vpn.save")
    private var onDemandSaveGeneration = 0
    private var wantedSaveGeneration = 0
    /// 关闭代理接管会重启一次隧道；这个 token 用来取消过期的重启，
    /// 避免用户随后又点“断开”却被自动拉起。
    private var proxyRestartToken = 0
    private var statusObserver: NSObjectProtocol?
    /// 状态刷新：**读缓存的 manager.connection.status**，不发任何 NE 请求。
    ///
    /// 为什么不能只靠 `NEVPNStatusDidChange`：该系统通知只推给
    /// 「当前持有该会话」的进程。UI 重启后不是会话持有者，隧道真的
    /// 连上时收不到 connected 通知，界面会永久停在「正在连接…」
    /// （实测：scutil 已 Connected，外部进程读 manager.status 已是 3=connected，
    /// 但本进程收不到事件）。
    /// `connection.status` 是缓存的实时值，读它不产生新请求、不重建会话，
    /// 0.5 秒一次的开销可忽略，且与系统设置面板同源。
    private var statusTimer: Timer?

    override init() {
        autoStart = UserDefaults.standard.object(forKey: Self.autoStartKey) == nil
            ? true
            : UserDefaults.standard.bool(forKey: Self.autoStartKey)
        // 默认关闭：OnDemand 默认开启会让“点断开”1 秒后又被系统拉回，
        // 用户会认为 VPN/系统代理关不掉。需要自动连接的场景由用户显式开启。
        onDemand = UserDefaults.standard.object(forKey: Self.onDemandKey) == nil
            ? false
            : UserDefaults.standard.bool(forKey: Self.onDemandKey)
        // 默认 standard（非默认路由）：这是历史行为，也是兼容性最好的档位。
        // 全接管会改变所有 App 的路由，不能作为出厂默认。
        if let raw = UserDefaults.standard.string(forKey: Self.takeoverModeKey) {
            takeoverMode = TakeoverMode.parse(raw)
        } else {
            // 迁移旧布尔：true 曾表示「代理接管优先」。
            takeoverMode = UserDefaults.standard.bool(forKey: Self.legacyProxyTakeoverKey)
                ? .proxyFirst : .standard
        }
        super.init()
        note("init：autoStart=\(autoStart)，状态待 NE 回调")
    }

    deinit {
        if let statusObserver { NotificationCenter.default.removeObserver(statusObserver) }
        statusTimer?.invalidate()
    }

    // MARK: - 生命周期

    /// UI 启动时调用。
    ///
    /// 必须载入偏好才能拿到 `connection` 对象——`NEVPNStatusDidChange`
    /// 的即时状态就是从这里读的。载入本身不写任何东西，也不会重建会话。
    func restore() {
        note("restore() autoStart=\(autoStart)")
        loadManager { [weak self] mgr in
            guard let self else { return }
            self.attachStatusObserver()
            self.startStatusTimer()
            guard let mgr else {
                self.note("无 VPN 配置（首次使用），等用户点开关")
                self.apply(status: .invalid)
                return
            }
            self.apply(status: mgr.connection.status)
            // 代理设置要在所有「是否拉起隧道」分支之前同步：隧道已在运行时
            // 走的是「仅显示状态」那条 return，放在后面就永远执行不到。
            self.syncProxySettingsIfNeeded(mgr)
            // 用户上一次是主动关闭：不得在下次启动时把 OnDemand 重新打开，
            // 否则系统会立刻把隧道拉回来，表现为“关了 App 又自己连上”。
            guard self.autoStart else {
                if mgr.isOnDemandEnabled {
                    mgr.isOnDemandEnabled = false
                    self.savePreferences(mgr) { _ in
                        self.note("用户未开启 VPN，暂停 OnDemand")
                    }
                }
                // 不要在这里 stop：用户可能刚从系统设置里手动连上，
                // 打开 UI 不应把正在跑的隧道打断。只暂停 OnDemand，
                // 防止“手动关闭后又被系统拉回”。
                return
            }
            self.applyOnDemandSetting(to: mgr)
            guard mgr.connection.status != .connected,
                  mgr.connection.status != .connecting else {
                self.note("隧道已在运行，仅显示状态")
                return
            }
            self.note("隧道未运行且已开启自动启动，拉起")
            self.startTunnel(mgr)
        }
    }

    /// 0.5 秒读一次缓存的 connection.status。不发请求、不重建会话。
    /// 这是在没有「会话持有者」身份时唯一能实时反映状态的办法。
    private func startStatusTimer() {
        guard statusTimer == nil else { return }
        statusTimer = Timer.scheduledTimer(withTimeInterval: 0.5, repeats: true) { [weak self] _ in
            guard let self, let mgr = self.manager else { return }
            self.apply(status: mgr.connection.status)
        }
    }

    /// 用户点开关：唯一会启动/停止 NE 的入口。
    func setWanted(_ value: Bool) {
        guard value != on else {
            note("setWanted(\(value)) 已是该状态，忽略")
            return
        }
        note("setWanted(\(value))")
        proxyRestartToken += 1
        let previousWanted = autoStart
        autoStart = value
        wantedSaveGeneration += 1
        let wantedGeneration = wantedSaveGeneration
        UserDefaults.standard.set(value, forKey: Self.autoStartKey)

        if value {
            loadManager { [weak self] existing in
                guard let self else { return }
                guard let mgr = existing else {
                    self.createAndStart()
                    return
                }
                // 手动开启时恢复 OnDemand；规则保留，不覆盖用户配置。
                if self.onDemand {
                    if (mgr.onDemandRules ?? []).isEmpty {
                        Self.applyOnDemandRule(to: mgr, enabled: true)
                    } else {
                        mgr.isOnDemandEnabled = true
                    }
                    self.savePreferences(mgr) { [weak self] err in
                        guard let self else { return }
                        if let err {
                            self.note("恢复 OnDemand 失败: \(err.localizedDescription)")
                            if wantedGeneration == self.wantedSaveGeneration {
                                self.autoStart = previousWanted
                                UserDefaults.standard.set(previousWanted,
                                                          forKey: Self.autoStartKey)
                                self.note("启动意图已回滚为 \(previousWanted)")
                            }
                            return
                        }
                        self.startTunnel(mgr)
                    }
                } else {
                    self.startTunnel(mgr)
                }
            }
        } else {
            loadManager { [weak self] mgr in
                guard let self, let mgr else { return }
                // 只暂停 OnDemand，不清空用户配置的 rules；否则“手动断开”
                // 会把用户设置的自动连接规则永久删掉。
                let needSave = mgr.isOnDemandEnabled
                if needSave { mgr.isOnDemandEnabled = false }
                let stop = { mgr.connection.stopVPNTunnel() }
                if needSave {
                    self.savePreferences(mgr) { [weak self] err in
                        guard let self else { return }
                        if let err {
                            self.note("暂停 OnDemand 失败: \(err.localizedDescription)")
                            if wantedGeneration == self.wantedSaveGeneration {
                                self.autoStart = previousWanted
                                UserDefaults.standard.set(previousWanted,
                                                          forKey: Self.autoStartKey)
                                self.note("断开意图保存失败，已回滚 autoStart=\(previousWanted)")
                            }
                        }
                        stop()
                    }
                } else {
                    stop()
                }
            }
        }
    }

    /// 所有 NE 配置保存走同一个串行队列；回调切回主队列。
    private func savePreferences(_ mgr: NETunnelProviderManager,
                                 completion: @escaping (Error?) -> Void) {
        nonisolated(unsafe) let target = mgr
        nonisolated(unsafe) let done = completion
        neSaveQueue.async {
            target.saveToPreferences { error in
                guard error == nil else {
                    DispatchQueue.main.async { done(error) }
                    return
                }
                // 保存后回读，确认系统接受的字段与内存一致；调用方的
                // completion 会拿到回读错误，而不是盲目假设保存成功。
                target.loadFromPreferences { loadErr in
                    DispatchQueue.main.async { done(loadErr) }
                }
            }
        }
    }

    /// OnDemand 保存会重建会话；如果保存前隧道是连着的，保存后要自动拉回。
    private func restartAfterOnDemandSave(_ mgr: NETunnelProviderManager,
                                          wasConnected: Bool,
                                          generation: Int) {
        guard wasConnected else { return }
        nonisolated(unsafe) let target = mgr
        DispatchQueue.main.asyncAfter(deadline: .now() + 1.2) { [weak self] in
            guard let self, self.autoStart,
                  generation == self.onDemandSaveGeneration else { return }
            if target.connection.status == .disconnected
                || target.connection.status == .invalid {
                self.note("OnDemand 保存后隧道被重建，自动拉起")
                self.startTunnel(target)
            }
        }
    }

    /// 关闭代理接管后，等隧道真正变成 disconnected 再拉起，确保新会话
    /// 用 disabled proxy settings 重新初始化系统代理。
    private func restartAfterProxyRemoval(_ mgr: NETunnelProviderManager,
                                          token: Int, attempt: Int) {
        // NETunnelProviderManager 不是 Sendable；回调最终都在主队列，
        // 与项目里其它 NE 回调同样的显式放行方式。
        nonisolated(unsafe) let target = mgr
        DispatchQueue.main.asyncAfter(deadline: .now() + 1.2) { [weak self] in
            guard let self, self.proxyRestartToken == token else { return }
            let status = target.connection.status
            if status == .disconnected || status == .invalid {
                self.startTunnel(target)
                return
            }
            guard attempt < 6 else {
                self.note("关闭代理接管后隧道未能重启，请手动重连")
                return
            }
            self.restartAfterProxyRemoval(target, token: token, attempt: attempt + 1)
        }
    }

    // MARK: - 状态（只有 NEVPNStatus 这一条）

    private func attachStatusObserver() {
        guard statusObserver == nil else { return }
        statusObserver = NotificationCenter.default.addObserver(
            forName: .NEVPNStatusDidChange, object: nil, queue: .main
        ) { [weak self] note in
            guard let self else { return }
            // 不能按对象身份过滤：startVPNTunnel 之后系统会给出新的
            // connection 实例，`conn === manager.connection` 会永远不成立，
            // 导致 connected 通知被丢弃、界面卡在「正在连接…」。
            // 改按键值识别：只接受属于本扩展的 provider 配置。
            guard let conn = note.object as? NEVPNConnection else { return }
            // NETunnelProviderSession.manager 是 NEVPNManager，再转成
            // NETunnelProviderManager 取 providerBundleIdentifier。
            if let session = conn as? NETunnelProviderSession,
               let providerMgr = session.manager as? NETunnelProviderManager,
               let bid = (providerMgr.protocolConfiguration
                          as? NETunnelProviderProtocol)?.providerBundleIdentifier,
               bid != Self.extensionID {
                return
            }
            self.apply(status: conn.status)
        }
    }

    /// 把 NEVPNStatus 映射到界面状态。**唯一**改变 `on` 的地方。
    private func apply(status: NEVPNStatus) {
        let connected: Bool
        let text: String
        switch status {
        case .connected:
            connected = true; text = "已连接"
        case .connecting, .reasserting:
            connected = true; text = "正在连接…"
        case .disconnecting:
            connected = false; text = "正在断开…"
        case .disconnected:
            connected = false; text = "未连接"
        case .invalid:
            connected = false; text = "未配置"
        @unknown default:
            connected = false; text = "未知状态"
        }
        if on != connected {
            on = connected
            note("状态 → on=\(connected) (\(text)) NEVPNStatus=\(status.rawValue)")
        }
        if statusText != text { statusText = text }
    }

    // MARK: - NE 操作

    private func loadManager(completion: @escaping (NETunnelProviderManager?) -> Void) {
        NETunnelProviderManager.loadAllFromPreferences { [weak self] managers, _ in
            let found = managers?.first {
                ($0.protocolConfiguration as? NETunnelProviderProtocol)?
                    .providerBundleIdentifier == Self.extensionID
            }
            nonisolated(unsafe) let unsafeFound = found
            nonisolated(unsafe) let done = completion
            DispatchQueue.main.async {
                self?.manager = unsafeFound
                done(unsafeFound)
            }
        }
    }

    /// 启动隧道。**不碰配置**，这是隧道不被重建的前提。
    private func startTunnel(_ mgr: NETunnelProviderManager) {
        let status = mgr.connection.status
        if status == .connected || status == .connecting {
            note("隧道已在运行(status=\(status.rawValue))，不重复启动")
            apply(status: status)
            return
        }
        do {
            try mgr.connection.startVPNTunnel()
            note("已请求启动")
        } catch {
            note("启动失败: \(error.localizedDescription)")
            apply(status: mgr.connection.status)
        }
    }

    /// 首次使用：创建 VPN 配置。**只有这里允许 saveToPreferences**。
    ///
    /// 必须开启 OnDemand（Connect 规则），与 AmneziaWG 的实际配置一致
    /// （实测其系统配置为 `OnDemandEnabled: TRUE` + `Action: Connect`）：
    /// app extension 形态下，扩展会被系统在 UI 进程重建时杀掉（实测其
    /// neagent 日志同样出现 `died unexpectedly`），OnDemand 让系统立刻把
    /// 它拉回来，用户无感。不依赖 UI 存活，也不需要 UI 重连。
    private func createAndStart() {
        note("首次创建 VPN 配置")
        let mgr = NETunnelProviderManager()
        let proto = NETunnelProviderProtocol()
        proto.providerBundleIdentifier = Self.extensionID
        proto.serverAddress = "SDP"
        mgr.protocolConfiguration = proto
        mgr.localizedDescription = "SDP"
        mgr.isEnabled = true
        Self.applyOnDemandRule(to: mgr, enabled: onDemand)
        // 系统代理改由 provider 在 setTunnelNetworkSettings 里运行时应用；
        // protocolConfiguration.proxySettings 保持 nil，避免保存配置时重建会话。
        proto.proxySettings = nil
        MergedTunnel.shared.setTakeoverMode(takeoverMode)
        manager = mgr
        // **不要在新 manager 上先 loadFromPreferences 再 save**：
        // 新建对象还没落盘，load 会把刚设置的 protocolConfiguration 覆盖成
        // 空配置，save 出来就是 Invalid（NEVPNErrorDomain error 1）。
        // 先 save，落盘后再 load 刷新 connection。
        self.savePreferences(mgr) { [weak self] error in
            guard let self else { return }
            if let error {
                note("创建配置失败: \(error.localizedDescription)")
                self.apply(status: .invalid)
                return
            }
            note("配置已创建（含 OnDemand，已回读）")
            self.manager = mgr
            self.attachStatusObserver()
            self.startTunnel(mgr)
        }
    }

    // MARK: - 配置下发

    /// 节点配置变化只写 App Group 的 config.json，扩展自己读取热应用。
    /// **完全不碰 NE**。
    func applyConfigLive(completion: (() -> Void)? = nil) {
        SharedStore.writeConfig(MergedTunnel.shared.providerConfiguration())
        completion?()
    }

    /// 把当前 onDemand 与代理接管设置写进已加载的 manager（不一致才 save）。
    private func applyOnDemandSetting(to mgr: NETunnelProviderManager) {
        // **只同步 OnDemand，不同步 proxySettings。**
        //
        // 曾经这里也比对代理设置，结果形成死循环：saveToPreferences 会重建
        // 会话，重建后 protocolConfiguration 回读到的 proxySettings 是旧值
        // （保存是异步的），于是「不一致」永远成立，每次重建都再存一次，
        // 表现为隧道 已连接 ↔ 正在断开 反复跳。
        //
        // 代理设置只在用户显式切换开关时写（见 setProxyTakeover），那是
        // 唯一需要它变化的时机。
        let hasRule = mgr.isOnDemandEnabled && !(mgr.onDemandRules ?? []).isEmpty
        guard hasRule != onDemand else { return }
        let wasConnected = mgr.connection.status == .connected
        let generation = onDemandSaveGeneration
        note("同步 OnDemand：\(hasRule)→\(onDemand)")
        if onDemand {
            if (mgr.onDemandRules ?? []).isEmpty {
                Self.applyOnDemandRule(to: mgr, enabled: true)
            } else {
                mgr.isOnDemandEnabled = true
            }
        } else {
            // 只暂停，不删除用户配置的 rules。
            mgr.isOnDemandEnabled = false
        }
        self.savePreferences(mgr) { [weak self] err in
            guard let self else { return }
            if let err {
                self.note("同步 OnDemand 失败: \(err.localizedDescription)")
            } else if mgr.isOnDemandEnabled != self.onDemand {
                self.note("OnDemand 回读不一致：期望 \(self.onDemand)，实际 \(mgr.isOnDemandEnabled)")
            } else {
                self.note("OnDemand 已同步为 \(self.onDemand)（回读一致）")
                self.restartAfterOnDemandSave(mgr, wasConnected: wasConnected,
                                              generation: generation)
            }
        }
    }

    /// 清理旧版本写在 `NETunnelProviderProtocol.proxySettings` 里的系统代理。
    ///
    /// 新版本由 provider 在运行时 `setTunnelNetworkSettings` 里应用代理；
    /// 保存配置里的旧值会在隧道启动时被系统重新应用，而且它和运行中设置
    /// 是两个状态面。只在 restore 路径清一次，避免每次重建都 save。
    private func syncProxySettingsIfNeeded(_ mgr: NETunnelProviderManager) {
        guard let proto = mgr.protocolConfiguration as? NETunnelProviderProtocol,
              proto.proxySettings != nil else { return }
        note("清理旧版 protocolConfiguration.proxySettings")
        proto.proxySettings = nil
        self.savePreferences(mgr) { [weak self] err in
            guard let self else { return }
            if let err {
                self.note("清理旧代理设置失败: \(err.localizedDescription)")
            } else if proto.proxySettings != nil {
                self.note("旧代理设置回读仍存在：清理未生效")
            } else {
                self.note("旧代理设置已清理，改由 provider 运行时下发")
            }
        }
    }

    /// 用户切换「按需连接」。改变后需要重建会话才能生效。
    func setOnDemand(_ value: Bool) {
        guard value != onDemand else { return }
        note("setOnDemand(\(value))")
        let previous = onDemand
        onDemand = value
        onDemandSaveGeneration += 1
        let generation = onDemandSaveGeneration
        UserDefaults.standard.set(value, forKey: Self.onDemandKey)
        loadManager { [weak self] mgr in
            guard let self, let mgr else { return }
            let wasConnected = mgr.connection.status == .connected
            if value {
                if (mgr.onDemandRules ?? []).isEmpty {
                    Self.applyOnDemandRule(to: mgr, enabled: true)
                } else {
                    mgr.isOnDemandEnabled = true
                }
            } else {
                // 保留 rules，只关闭自动连接。
                mgr.isOnDemandEnabled = false
            }
            self.savePreferences(mgr) { [weak self] err in
                guard let self else { return }
                if let err {
                    self.note("应用 OnDemand 失败: \(err.localizedDescription)")
                    // 只回滚仍是最新一次请求的那个；用户连续切换时不要
                    // 让旧失败覆盖新选择。
                    if generation == self.onDemandSaveGeneration {
                        self.onDemand = previous
                        UserDefaults.standard.set(previous, forKey: Self.onDemandKey)
                        self.note("OnDemand 已回滚为 \(previous)")
                    }
                } else if mgr.isOnDemandEnabled != value {
                    self.note("OnDemand 回读不一致：期望 \(value)，实际 \(mgr.isOnDemandEnabled)")
                    if generation == self.onDemandSaveGeneration {
                        self.onDemand = previous
                        UserDefaults.standard.set(previous, forKey: Self.onDemandKey)
                    }
                } else {
                    self.note("OnDemand 已设为 \(value)（回读一致）")
                    self.restartAfterOnDemandSave(mgr, wasConnected: wasConnected,
                                                  generation: generation)
                }
            }
        }
    }

    /// 打开/关闭「代理接管优先」。
    ///
    /// 只写期望配置到 ne-config.json；由 provider 在运行时
    /// `setTunnelNetworkSettings` 里应用/撤销，不再重建会话。
    func setTakeoverMode(_ mode: TakeoverMode, completion: ((Error?) -> Void)? = nil) {
        guard mode != takeoverMode else {
            completion?(nil)
            return
        }
        // 只更新期望配置；provider 下一个心跳读到 ne-config.json 后，
        // 在自己的 setTunnelNetworkSettings 里应用新的路由与系统代理。
        // 不再 saveToPreferences，避免每次切换都重建整条隧道。
        let wasSystemProxy = takeoverMode.appliesSystemProxy
        takeoverMode = mode
        proxyRestartToken += 1
        UserDefaults.standard.set(mode.rawValue, forKey: Self.takeoverModeKey)
        MergedTunnel.shared.setTakeoverMode(mode)
        note("接管模式 → \(mode.title)（运行时下发）")
        // macOS 不会在同一个 tunnel session 里撤销已经生效的系统代理：
        // setTunnelNetworkSettings 传 disabled settings 后 scutil 仍保留旧值，
        // 必须先 stop 再 start 才会清掉。
        //
        // 只有「从下发代理变成不下发代理」才需要重启；`standard → full`
        // 虽然换了一整套路由，但系统代理本来就没开，热下发即可生效。
        let nowSystemProxy = mode.appliesSystemProxy
        if wasSystemProxy && !nowSystemProxy, let mgr = manager,
           mgr.connection.status == .connected || mgr.connection.status == .connecting {
            let token = proxyRestartToken
            note("关闭系统代理：重启隧道一次以撤销")
            mgr.connection.stopVPNTunnel()
            restartAfterProxyRemoval(mgr, token: token, attempt: 0)
        }
        completion?(nil)
    }

    /// 把 OnDemand 规则写进 manager（不 save，调用方决定何时保存）。
    private static func applyOnDemandRule(to mgr: NETunnelProviderManager, enabled: Bool) {
        if enabled {
            let rule = NEOnDemandRuleConnect()
            rule.interfaceTypeMatch = .any
            mgr.onDemandRules = [rule]
        } else {
            mgr.onDemandRules = []
        }
        mgr.isOnDemandEnabled = enabled
    }

    /// 供其它 Manager 写同一条日志线
    func noteExternal(_ text: String) { note(text) }

    private func note(_ text: String) {
        let line = "\(ISO8601DateFormatter().string(from: Date())) \(text)\n"
        let path = SharedStore.vpnLogPath
        if let h = FileHandle(forWritingAtPath: path) {
            h.seekToEndOfFile(); h.write(Data(line.utf8)); h.closeFile()
        } else {
            try? Data(line.utf8).write(to: URL(fileURLWithPath: path))
        }
    }
}
