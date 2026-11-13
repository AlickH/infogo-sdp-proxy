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
/// 文件只保留一个用途：扩展自述的引擎细节（features/routes）供界面展示，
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

    private var manager: NETunnelProviderManager?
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
        onDemand = UserDefaults.standard.object(forKey: Self.onDemandKey) == nil
            ? true
            : UserDefaults.standard.bool(forKey: Self.onDemandKey)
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
            guard self.autoStart else { return }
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
        autoStart = value
        UserDefaults.standard.set(value, forKey: Self.autoStartKey)

        if value {
            loadManager { [weak self] existing in
                guard let self else { return }
                guard let mgr = existing else {
                    self.createAndStart()
                    return
                }
                self.startTunnel(mgr)
            }
        } else {
            loadManager { mgr in
                mgr?.connection.stopVPNTunnel()
            }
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
        manager = mgr
        mgr.loadFromPreferences { [weak self] err in
            guard let self else { return }
            self.note("新建 manager 预加载 err=\(err?.localizedDescription ?? "nil")")
            mgr.saveToPreferences { [weak self] error in
                guard let self else { return }
                if let error {
                    note("创建配置失败: \(error.localizedDescription)")
                    self.apply(status: .invalid)
                    return
                }
                note("配置已创建（含 OnDemand）")
                self.attachStatusObserver()
                self.startTunnel(mgr)
            }
        }
    }

    // MARK: - 配置下发

    /// 功能变化只写 App Group 的 config.json，扩展自己读取热应用。
    /// **完全不碰 NE**。
    func applyFeaturesLive(completion: (() -> Void)? = nil) {
        SharedStore.writeConfig(MergedTunnel.shared.providerConfiguration())
        completion?()
    }

    /// 确保已存的 VPN 配置带 OnDemand 规则。
    ///
    /// 把「按需连接」设置写进 VPN 配置。
    /// 只在当前配置与用户设置不一致时才 save——saveToPreferences 会重建会话。
    func ensureOnDemand() {
        loadManager { [weak self] mgr in
            guard let self, let mgr else { return }
            let hasRule = mgr.isOnDemandEnabled && !(mgr.onDemandRules ?? []).isEmpty
            guard hasRule != self.onDemand else { return }
            self.note("同步 OnDemand：当前=\(hasRule) 目标=\(self.onDemand)")
            Self.applyOnDemandRule(to: mgr, enabled: self.onDemand)
            mgr.saveToPreferences { [weak self] err in
                if let err { self?.note("同步 OnDemand 失败: \(err.localizedDescription)") }
                else { self?.note("OnDemand 已同步为 \(self?.onDemand == true)") }
            }
        }
    }

    /// 用户切换「按需连接」。改变后需要重建会话才能生效。
    func setOnDemand(_ value: Bool) {
        guard value != onDemand else { return }
        note("setOnDemand(\(value))")
        onDemand = value
        UserDefaults.standard.set(value, forKey: Self.onDemandKey)
        loadManager { [weak self] mgr in
            guard let self, let mgr else { return }
            Self.applyOnDemandRule(to: mgr, enabled: value)
            mgr.saveToPreferences { [weak self] err in
                if let err { self?.note("应用 OnDemand 失败: \(err.localizedDescription)") }
                else { self?.note("OnDemand 已设为 \(value)") }
            }
        }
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
