import Foundation
import FlameShared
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

    static let extensionID = "com.alick.flame.tunnel"
    private static let autoStartKey = "flame.merged.vpnWanted"

    /// **唯一状态源**：隧道是否连着。开关、图标、文字全部读它。
    /// 直接来自 `NEVPNStatus`，与系统设置面板一致。
    @Published private(set) var on = false
    @Published private(set) var statusText = "未连接"
    @Published private(set) var connectedDate: Date?

    /// 自动启动偏好：UI 启动时若隧道没连，是否自动拉起。
    private var autoStart: Bool

    /// **VPN 总开关的「按需连接」**：是否让系统在联网时自动建立隧道。
    ///
    /// 这是全局设置，原先分散在 WireGuard / Tailscale 各自配置表单里，
    /// 但两者最终都作用于同一条合并隧道，按功能各配一份没有意义。
    /// 现在统一提到这里，直接写进 VPN 配置的 OnDemand 规则。
    private static let onDemandKey = "flame.merged.onDemand"
    @Published private(set) var onDemand: Bool

    /// **接管模式**：TUN（全接管）/ 系统代理优先（TUN + 系统代理）/ 非默认路由。
    ///
    /// 前两档都是默认路由全接管，区别只在是否下发系统代理；第三档不装默认路由。
    /// 具体语义见 `TakeoverMode`。
    private static let takeoverModeKey = "flame.merged.takeoverMode"
    /// 旧布尔键，仅用于迁移。
    private static let legacyProxyTakeoverKey = "flame.merged.proxyTakeover"
    @Published private(set) var takeoverMode: TakeoverMode
    @Published private(set) var routingMode: RoutingMode
    @Published private(set) var globalProxy: String
    @Published private(set) var groupSelections: [String: String]

    private var manager: NETunnelProviderManager?
    /// 所有 saveToPreferences 串行执行：两次并发保存会让后一次基于
    /// 旧的内存状态覆盖前一次。注意 saveToPreferences 本身是异步的，
    /// 只把调用放进串行队列并不能串行化完成；这里用 pending 队列等到
    /// 上一次 save+loadFromPreferences 完成后再启动下一次。
    private let neSaveQueue = DispatchQueue(label: "com.alick.flame.vpn.save")
    private struct PendingSave: @unchecked Sendable {
        let manager: NETunnelProviderManager
        let completion: (Error?) -> Void
    }
    private var pendingSaves: [PendingSave] = []
    private var saveInFlight = false
    private let logQueue = DispatchQueue(label: "com.alick.flame.vpn.log", qos: .utility)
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

    /// 启动看门狗：发出启动请求后迟迟没有进入 `.connected` 时的有界恢复。
    ///
    /// 为什么需要：`startVPNTunnel()` 只是**请求**，不是结果。实测（VM）在
    /// 快速 stop/start、或上一次会话还在拆除时重启 App，系统会接受请求并把
    /// 状态置为 `.connecting`，但 provider 进程根本没被拉起（NE 日志无任何
    /// 新会话、无 SDPNE 进程），状态可以停在 Connecting 数分钟。本进程原先
    /// 什么都不做，用户看到的就是永久「正在连接…」。
    ///
    /// 恢复手段只有「stop 后重新 start」，但必须有界：首次请求后 40 秒仍未
    /// connected 才判定卡死；最多重试 2 次（日志写明第几次）；用户主动关闭
    /// （autoStart=false）绝不拉起；正常连接路径不产生任何额外延迟或重试。
    private static let connectWatchdog: TimeInterval = 40
    private static let stopWaitLimit: TimeInterval = 5
    private let maxStartAttempts = 3   // 首次 + 最多 2 次重试
    /// 每次布防/撤销都自增；异步回调只在代数匹配时生效，避免过期看门狗动手。
    private var watchdogGeneration = 0
    /// 本轮「用户想连」意图里已发出的启动请求次数（连接成功后清零）。
    private var startAttempts = 0
    /// 重试耗尽后给 UI 的明确文案；下一次启动成功后清除。
    private var failureText: String?
    /// 上一次 apply 的原始状态，用来只在「刚变成 connected」时清计数器。
    private var lastAppliedStatus: NEVPNStatus?

    override init() {
        autoStart = UserDefaults.standard.object(forKey: Self.autoStartKey) == nil
            ? true
            : UserDefaults.standard.bool(forKey: Self.autoStartKey)
        // 默认关闭：OnDemand 默认开启会让“点断开”1 秒后又被系统拉回，
        // 用户会认为 VPN/系统代理关不掉。需要自动连接的场景由用户显式开启。
        onDemand = UserDefaults.standard.object(forKey: Self.onDemandKey) == nil
            ? false
            : UserDefaults.standard.bool(forKey: Self.onDemandKey)
        // 默认 full（TUN 模式）。
        if let raw = UserDefaults.standard.string(forKey: Self.takeoverModeKey) {
            takeoverMode = TakeoverMode.parse(raw)
        } else {
            // 迁移旧布尔：true 曾表示「系统代理优先」。
            takeoverMode = UserDefaults.standard.bool(forKey: Self.legacyProxyTakeoverKey)
                ? .proxyFirst : .full
        }
        routingMode = MergedTunnel.shared.routingMode
        globalProxy = MergedTunnel.shared.globalProxy
        groupSelections = MergedTunnel.shared.selections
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
    func restore(allowAutoStart: Bool = true) {
        note("restore(allowAutoStart=\(allowAutoStart)) autoStart=\(autoStart)")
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
            guard allowAutoStart else { return }
            // 代理设置要在所有「是否拉起隧道」分支之前同步：隧道已在运行时
            // 走的是「仅显示状态」那条 return，放在后面就永远执行不到。
            self.syncProxySettingsIfNeeded(mgr)
            // 按需连接关闭时，打开主界面 UI 只同步状态，绝不自动拉起 NE；
            // NE 是否启动完全由用户手动点开关（或开启按需连接后的系统规则）决定。
            guard self.onDemand else {
                if mgr.isOnDemandEnabled {
                    mgr.isOnDemandEnabled = false
                    self.savePreferences(mgr) { _ in
                        self.note("按需连接关闭，暂停残留 OnDemand")
                    }
                }
                return
            }
            // 若用户开启了「按需连接」，重新启动主 App 时恢复 autoStart 与 OnDemand，
            // 避免上一次「退出并断开」写入 autoStart=false 后导致重启 App 既不自动连接、OnDemand 也一直停用。
            if !self.autoStart && self.onDemand {
                self.note("已开启按需连接，启动主 App 自动恢复 VPN 与 OnDemand")
                self.autoStart = true
                UserDefaults.standard.set(true, forKey: Self.autoStartKey)
            }
            // 用户上一次是主动关闭且未开启按需连接：不得在下次启动时把 OnDemand 重新打开。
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
            // 先完成 OnDemand 配置同步（若需 saveToPreferences）再拉起隧道，
            // 避免 saveToPreferences 异步重建会话把刚发出的 startVPNTunnel 冲掉。
            nonisolated(unsafe) let targetMgr = mgr
            self.applyOnDemandSetting(to: targetMgr) { [weak self] in
                guard let self, self.autoStart else { return }
                switch targetMgr.connection.status {
                case .connected:
                    self.note("隧道已在运行，仅显示状态")
                    return
                case .connecting:
                    // 可能是上一次实例留下的卡死会话：状态是 connecting，但
                    // provider 根本没起来，本进程也收不到任何后续事件。
                    // 这里不能直接「仅显示状态」，要布防看门狗做有界恢复。
                    self.note("恢复时隧道处于 connecting，布防看门狗判定是否卡死")
                    self.startAttempts = 0
                    self.armWatchdog(targetMgr, reason: "restore 时已在 connecting")
                    return
                case .disconnecting:
                    self.note("恢复时上一次会话仍在拆除，等它结束后再拉起")
                    self.startAttempts = 0
                    self.startTunnel(targetMgr)
                    return
                default:
                    self.note("隧道未运行且已开启自动启动，拉起")
                    self.startAttempts = 0
                    self.startTunnel(targetMgr)
                }
            }
        }
    }

    /// 2 秒兜底读一次缓存的 connection.status（带 0.5s 容差以配合系统定时器合并）。
    /// 绝大多数状态变更已由 `NEVPNStatusDidChange` 实时推送，这里只负责外部变更兜底。
    private func startStatusTimer() {
        guard statusTimer == nil else { return }
        let t = Timer.scheduledTimer(withTimeInterval: 2.0, repeats: true) { [weak self] _ in
            guard let self, let mgr = self.manager else { return }
            self.apply(status: mgr.connection.status)
        }
        t.tolerance = 0.5
        statusTimer = t
    }

    /// 用户点开关：唯一会启动/停止 NE 的入口。
    func setWanted(_ value: Bool) {
        guard value != on else {
            note("setWanted(\(value)) 已是该状态，忽略")
            return
        }
        note("setWanted(\(value))")
        proxyRestartToken += 1
        // 用户动作是新的意图：撤销上一次布防，重置重试计数。
        // 关闭方向撤销后，看门狗不会再把手动断开误拉起。
        clearWatchdog()
        startAttempts = 0
        failureText = nil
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
                            AppDiagLog.log(.error, "vpn", "保存 VPN 偏好失败（恢复 OnDemand）: \(err.localizedDescription)")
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
                let stop = {
                    AppDiagLog.log(.notice, "vpn", "用户请求停止隧道")
                    mgr.connection.stopVPNTunnel()
                }
                if needSave {
                    self.savePreferences(mgr) { [weak self] err in
                        guard let self else { return }
                        if let err {
                            self.note("暂停 OnDemand 失败: \(err.localizedDescription)")
                            AppDiagLog.log(.error, "vpn", "保存 VPN 偏好失败（暂停 OnDemand）: \(err.localizedDescription)")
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
        neSaveQueue.async { [weak self] in
            guard let self else {
                DispatchQueue.main.async { done(nil) }
                return
            }
            self.pendingSaves.append(PendingSave(manager: target, completion: done))
            self.startNextSaveLocked()
        }
    }

    /// 只在 neSaveQueue 上调用；上一次 saveToPreferences + 回读完成后才启动下一条。
    private func startNextSaveLocked() {
        guard !saveInFlight, !pendingSaves.isEmpty else { return }
        saveInFlight = true
        let item = pendingSaves.removeFirst()
        nonisolated(unsafe) let target = item.manager
        target.saveToPreferences { [weak self] error in
            guard let self else { return }
            if let error {
                self.finishSave(item, error)
                return
            }
            // 保存后回读，确认系统接受的字段与内存一致；调用方的
            // completion 会拿到回读错误，而不是盲目假设保存成功。
            target.loadFromPreferences { [weak self] loadErr in
                self?.finishSave(item, loadErr)
            }
        }
    }

    private func finishSave(_ item: PendingSave, _ error: Error?) {
        neSaveQueue.async { [weak self] in
            guard let self else { return }
            self.saveInFlight = false
            DispatchQueue.main.async { item.completion(error) }
            self.startNextSaveLocked()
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
        let statusChanged = (lastAppliedStatus != status)
        // 刚连上：结束本轮恢复，撤销看门狗、清重试计数与失败文案。
        if status == .connected, lastAppliedStatus != .connected {
            clearWatchdog()
            startAttempts = 0
            failureText = nil
            AppDiagLog.log(.notice, "vpn", "隧道启动成功并已连接")
        }
        lastAppliedStatus = status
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
        if statusChanged {
            AppDiagLog.log(.info, "vpn", "隧道状态变化: \(text) (NEVPNStatus=\(status.rawValue))")
        }
        if on != connected {
            on = connected
            note("状态 → on=\(connected) (\(text)) NEVPNStatus=\(status.rawValue)")
            syncSystemWebProxy()
            syncSystemSocksProxy()
        }
        if status == .connected {
            let date = manager?.connection.connectedDate ?? connectedDate ?? Date()
            if connectedDate != date { connectedDate = date }
        } else if connectedDate != nil {
            connectedDate = nil
        }
        // 重试耗尽后状态会回到 disconnected：给用户明确文案而不是只说「未连接」。
        if let failureText, status != .connecting {
            if statusText != failureText { statusText = failureText }
        } else if statusText != text {
            statusText = text
        }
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
    ///
    /// 三种不直接发请求的状态：
    /// - `.connected`：已经在跑，只显示状态；
    /// - `.connecting`：可能是卡死会话，交给看门狗判定，不重复发请求；
    /// - `.disconnecting`：会话还在拆，此时 `startVPNTunnel()` 会被系统
    ///   静默丢弃（实测 NE 不报错、状态回到 disconnected）。必须等拆除完成
    ///   再启动，否则就是「点了开关没反应」。
    private func startTunnel(_ mgr: NETunnelProviderManager) {
        let status = mgr.connection.status
        switch status {
        case .connected:
            note("隧道已连接，不重复启动")
            apply(status: status)
            return
        case .connecting:
            note("隧道处于 connecting(status=2)，交给看门狗判定是否卡死")
            apply(status: status)
            armWatchdog(mgr, reason: "已在 connecting")
            return
        case .disconnecting:
            note("上一次会话仍在拆除(status=5)，等它变成 disconnected 再启动")
            nonisolated(unsafe) let target = mgr
            waitForDisconnected(target, deadline: Self.stopWaitLimit) { [weak self] ok in
                guard let self else { return }
                guard self.autoStart else {
                    self.note("等待拆除期间用户已关闭 VPN，放弃启动")
                    return
                }
                if ok {
                    self.startTunnel(target)
                } else if target.connection.status == .connected {
                    self.note("等待期间隧道已连接，无需再启动")
                } else {
                    self.note("等待会话拆除超时，放弃本次启动（请手动重连）")
                    AppDiagLog.log(.error, "vpn", "隧道启动失败：等待上一会话拆除超时")
                    self.failureText = "连接失败，请手动重连"
                    self.apply(status: target.connection.status)
                }
            }
            return
        default:
            break
        }
        issueStart(mgr)
    }

    /// 真正发出一次 `startVPNTunnel()` 并布防看门狗。
    private func issueStart(_ mgr: NETunnelProviderManager) {
        startAttempts += 1
        failureText = nil
        do {
            try mgr.connection.startVPNTunnel()
            note("已请求启动（第 \(startAttempts) 次）")
            AppDiagLog.log(.notice, "vpn", "已请求启动隧道（第 \(startAttempts) 次）")
            armWatchdog(mgr, reason: "启动请求")
        } catch {
            note("启动失败（第 \(startAttempts) 次）: \(error.localizedDescription)")
            AppDiagLog.log(.error, "vpn", "隧道启动请求失败（第 \(startAttempts) 次）: \(error.localizedDescription)")
            apply(status: mgr.connection.status)
        }
    }

    // MARK: - 启动看门狗（有界恢复）

    private func armWatchdog(_ mgr: NETunnelProviderManager, reason: String) {
        watchdogGeneration += 1
        let generation = watchdogGeneration
        let deadline = Self.connectWatchdog
        note("看门狗布防（\(reason)）：\(Int(deadline))s 内未连接则 stop 后重试，最多重试 \(maxStartAttempts - 1) 次")
        nonisolated(unsafe) let target = mgr
        DispatchQueue.main.asyncAfter(deadline: .now() + deadline) { [weak self] in
            guard let self, generation == self.watchdogGeneration else { return }
            self.watchdogFired(target)
        }
    }

    /// 撤销布防（代数自增即让已排队的回调失效）。
    private func clearWatchdog() {
        watchdogGeneration += 1
    }

    /// 看门狗到期：仍没进入 `.connected` 就做一次有界恢复。
    private func watchdogFired(_ mgr: NETunnelProviderManager) {
        let status = mgr.connection.status
        if status == .connected {
            note("看门狗：已连接，无需恢复")
            return
        }
        // 用户主动关闭后不得拉起（setWanted(false) 也会撤销布防，这里是双保险）。
        guard autoStart else {
            note("看门狗：用户意图为关闭，不恢复")
            return
        }
        if startAttempts >= maxStartAttempts {
            note("看门狗：已启动 \(startAttempts) 次仍未连接（status=\(status.rawValue)），停止重试，请手动重连")
            AppDiagLog.log(.error, "vpn", "隧道启动失败：已重试 \(startAttempts) 次仍未连接（status=\(status.rawValue)）")
            failureText = "连接失败，请手动重连"
            if status != .disconnected && status != .invalid {
                mgr.connection.stopVPNTunnel()
            }
            return
        }
        let nextAttempt = startAttempts + 1
        note("看门狗：启动后 \(Int(Self.connectWatchdog))s 仍无进展（status=\(status.rawValue)），stop 后重试（第 \(nextAttempt) 次）")
        AppDiagLog.log(.warning, "vpn", "隧道连接超时，准备停止并重试（第 \(nextAttempt) 次）")
        if status == .disconnected || status == .invalid {
            // 请求被系统丢弃、状态已经自行回落：不必 stop，直接重试。
            startTunnel(mgr)
            return
        }
        mgr.connection.stopVPNTunnel()
        nonisolated(unsafe) let target = mgr
        waitForDisconnected(target, deadline: Self.stopWaitLimit) { [weak self] ok in
            guard let self else { return }
            guard self.autoStart else {
                self.note("看门狗：等待拆除期间用户已关闭 VPN，放弃重试")
                return
            }
            if target.connection.status == .connected {
                self.note("看门狗：stop 过程中隧道已连接，放弃重试")
                return
            }
            if ok {
                self.startTunnel(target)
            } else {
                self.note("看门狗：stop 未能在 \(Int(Self.stopWaitLimit))s 内拆除会话，放弃本次恢复，请手动重连")
                self.failureText = "连接失败，请手动重连"
                self.apply(status: target.connection.status)
            }
        }
    }

    /// 轮询等待会话回到 disconnected/invalid，带总时限。
    private func waitForDisconnected(_ mgr: NETunnelProviderManager,
                                     deadline: TimeInterval,
                                     completion: @escaping (Bool) -> Void) {
        let deadlineDate = Date().addingTimeInterval(deadline)
        nonisolated(unsafe) let target = mgr
        nonisolated(unsafe) let done = completion
        nonisolated(unsafe) var timer: Timer?
        timer = Timer.scheduledTimer(withTimeInterval: 0.1, repeats: true) { t in
            let status = target.connection.status
            if status == .disconnected || status == .invalid {
                t.invalidate(); timer = nil; done(true); return
            }
            if Date() >= deadlineDate {
                t.invalidate(); timer = nil; done(false); return
            }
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
        proto.serverAddress = "Flame"
        mgr.protocolConfiguration = proto
        mgr.localizedDescription = "Flame"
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
                AppDiagLog.log(.error, "vpn", "保存 VPN 偏好失败（创建配置）: \(error.localizedDescription)")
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
        syncSystemWebProxy()
        syncSystemSocksProxy()
        completion?()
    }

    private var lastSyncedSystemSocksKey = "0"
    private var lastSyncedSystemWebKey = "0"

    /// 根据接管模式、隧道状态与 FlameHelper 能力，
    /// 优先通过 FlameHelper 直接开关 macOS 系统 HTTP/HTTPS 代理，与 NE 隧道解耦实现无感切换。
    func syncSystemWebProxy() {
        #if os(macOS)
        Task { @MainActor in
            let helperReady = HelperGatewayStore.shared.supportsWebProxy
            MergedTunnel.shared.setHelperManagesWebProxy(helperReady)
            guard helperReady else {
                lastSyncedSystemWebKey = "0"
                return
            }
            let enabled = on && takeoverMode.appliesSystemProxy
            let port = MergedTunnel.shared.localProxyConfig.httpPort
            let bypass = buildSystemProxyBypassDomains()
            let key = enabled ? "1:127.0.0.1:\(port):\(bypass.joined(separator: ","))" : "0"
            guard key != lastSyncedSystemWebKey else { return }
            lastSyncedSystemWebKey = key
            AppDiagLog.log(.info, "vpn", "系统 HTTP/HTTPS 代理开关变更: enabled=\(enabled) port=\(port)")
            HelperGatewayStore.shared.setSystemWebProxy(
                enabled: enabled,
                host: "127.0.0.1",
                port: port,
                bypassDomains: bypass
            )
        }
        #endif
    }

    private func buildSystemProxyBypassDomains() -> [String] {
        var list = ["localhost", "127.0.0.1", "::1", "*.local", "*.ts.net"]
        let skip = ProfileStore.shared.profile.general.skipProxy
        for raw in skip {
            let entry = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !entry.isEmpty else { continue }
            if !list.contains(entry) {
                list.append(entry)
            }
        }
        return list
    }

    /// 根据接管模式、隧道状态与配置中的 `set-system-socks-proxy`，
    /// 通过 FlameHelper 同步系统 SOCKS 代理（仅 macOS 系统代理模式下生效）。
    func syncSystemSocksProxy() {
        #if os(macOS)
        let g = ProfileStore.shared.profile.general.filtered(for: .current)
        let enabled = on
            && takeoverMode.appliesSystemProxy
            && (g.setSystemSocksProxy ?? false)
        let port = MergedTunnel.shared.localProxyConfig.socksPort
        let key = enabled ? "1:127.0.0.1:\(port)" : "0"
        guard key != lastSyncedSystemSocksKey else { return }
        lastSyncedSystemSocksKey = key
        AppDiagLog.log(.info, "vpn", "系统 SOCKS 代理开关变更: enabled=\(enabled) port=\(port)")
        Task { @MainActor in
            HelperGatewayStore.shared.setSystemSocksProxy(
                enabled: enabled,
                host: "127.0.0.1",
                port: port
            )
        }
        #endif
    }

    /// 把当前 onDemand 与代理接管设置写进已加载的 manager（不一致才 save）。
    private func applyOnDemandSetting(to mgr: NETunnelProviderManager,
                                      completion: (() -> Void)? = nil) {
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
        guard hasRule != onDemand else {
            completion?()
            return
        }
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
                AppDiagLog.log(.error, "vpn", "保存 VPN 偏好失败（同步 OnDemand）: \(err.localizedDescription)")
            } else if mgr.isOnDemandEnabled != self.onDemand {
                self.note("OnDemand 回读不一致：期望 \(self.onDemand)，实际 \(mgr.isOnDemandEnabled)")
            } else {
                self.note("OnDemand 已同步为 \(self.onDemand)（回读一致）")
                self.restartAfterOnDemandSave(mgr, wasConnected: wasConnected,
                                              generation: generation)
            }
            completion?()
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
                AppDiagLog.log(.error, "vpn", "保存 VPN 偏好失败（清理旧代理设置）: \(err.localizedDescription)")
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
                    AppDiagLog.log(.error, "vpn", "保存 VPN 偏好失败（应用 OnDemand）: \(err.localizedDescription)")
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

    /// 切换接管模式（TUN / 系统代理优先 / 非默认路由）。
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
        syncSystemWebProxy()
        syncSystemSocksProxy()
        note("接管模式 → \(mode.title)（运行时下发）")
        // 当 FlameHelper 未提供 web-proxy 能力时，HTTP/HTTPS 系统代理仍由 NE 的
        // proxySettings 下发；macOS 不会在同一个 tunnel session 里撤销已生效的
        // NE proxySettings，必须先 stop 再 start 才会清掉。
        // 若 FlameHelper 已接管系统代理（supportsWebProxy == true），则完全热切换、不重启 NE。
        let nowSystemProxy = mode.appliesSystemProxy
        let neManagedProxy = !MergedTunnel.shared.helperManagesWebProxy
        if neManagedProxy && wasSystemProxy && !nowSystemProxy, let mgr = manager,
           mgr.connection.status == .connected || mgr.connection.status == .connecting {
            let token = proxyRestartToken
            note("关闭系统代理：重启隧道一次以撤销")
            AppDiagLog.log(.notice, "vpn", "关闭系统代理，停止并重启隧道以撤销代理设置")
            mgr.connection.stopVPNTunnel()
            restartAfterProxyRemoval(mgr, token: token, attempt: 0)
        }
        completion?(nil)
    }

    func setRoutingMode(_ mode: RoutingMode) {
        guard mode != routingMode else { return }
        routingMode = mode
        MergedTunnel.shared.setRoutingMode(mode)
        note("出站模式 → \(mode.title)（\(mode.rawValue)）")
    }

    func setGlobalProxy(_ target: String) {
        let trimmed = target.trimmingCharacters(in: .whitespaces)
        guard trimmed != globalProxy else { return }
        globalProxy = trimmed
        MergedTunnel.shared.setGlobalProxy(trimmed)
        note("全局出口 → \(trimmed.isEmpty ? "自动" : trimmed)")
    }

    /// 从另一进程修改后同步最新的出站模式、全局出口、按需连接与接管模式。
    func syncRoutingFromTunnel() {
        MergedTunnel.shared.reloadRoutingFromDefaults()
        let mode = MergedTunnel.shared.routingMode
        let gp = MergedTunnel.shared.globalProxy
        let sels = MergedTunnel.shared.selections
        if routingMode != mode { routingMode = mode }
        if globalProxy != gp { globalProxy = gp }
        if groupSelections != sels { groupSelections = sels }
        let d = UserDefaults.standard
        let od = d.object(forKey: Self.onDemandKey) == nil ? false : d.bool(forKey: Self.onDemandKey)
        if onDemand != od { onDemand = od }
        let tm: TakeoverMode
        if let raw = d.string(forKey: Self.takeoverModeKey) {
            tm = TakeoverMode.parse(raw)
        } else {
            tm = d.bool(forKey: Self.legacyProxyTakeoverKey) ? .proxyFirst : .full
        }
        if takeoverMode != tm { takeoverMode = tm }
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

    private static func iso8601Now() -> String {
        var t = time(nil)
        var cal = tm()
        gmtime_r(&t, &cal)
        return String(
            format: "%04d-%02d-%02dT%02d:%02d:%02dZ",
            cal.tm_year + 1900, cal.tm_mon + 1, cal.tm_mday,
            cal.tm_hour, cal.tm_min, cal.tm_sec
        )
    }

    private var vpnLogBytes = -1

    private func note(_ text: String) {
        let line = "\(Self.iso8601Now()) \(text)\n"
        let path = SharedStore.vpnLogPath
        logQueue.async { [weak self] in
            guard let self else { return }
            let fm = FileManager.default
            if self.vpnLogBytes < 0 {
                self.vpnLogBytes = (try? fm.attributesOfItem(atPath: path))?[.size] as? Int ?? 0
            }
            let limit = 2 * 1024 * 1024
            if self.vpnLogBytes > limit {
                let backup = path + ".1"
                try? fm.removeItem(atPath: backup)
                if self.vpnLogBytes > limit * 2 {
                    try? fm.removeItem(atPath: path)
                } else {
                    try? fm.moveItem(atPath: path, toPath: backup)
                }
                self.vpnLogBytes = 0
            }
            let data = Data(line.utf8)
            if let h = FileHandle(forWritingAtPath: path) {
                h.seekToEndOfFile()
                h.write(data)
                h.closeFile()
            } else {
                try? data.write(to: URL(fileURLWithPath: path))
            }
            self.vpnLogBytes += data.count
        }
    }
}
