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

    /// **代理接管优先**：在 TUN 全局接管之外，同时让系统走我们的本地代理。
    ///
    /// 与 Surge 的「代理接管优先」同义：能走系统代理的 App 直接给出域名和
    /// 请求头，省掉「包 → 用户态重组 → 再解析」这一圈开销；不认系统代理的
    /// App 仍由 TUN 兜底，所以是叠加而不是替代。
    ///
    /// 实现上**不调用 networksetup**——沙箱进程不允许。用的是 NetworkExtension
    /// 公开的 `NEProxySettings`：挂在 VPN 配置上，由系统自己落到各网络服务。
    /// 这也是 iOS 版 Surge 在强制沙箱下仍能改代理的方式。
    private static let proxyTakeoverKey = "sdp.merged.proxyTakeover"
    @Published private(set) var proxyTakeover: Bool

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
        // 默认关闭：OnDemand 默认开启会让“点断开”1 秒后又被系统拉回，
        // 用户会认为 VPN/系统代理关不掉。需要自动连接的场景由用户显式开启。
        onDemand = UserDefaults.standard.object(forKey: Self.onDemandKey) == nil
            ? false
            : UserDefaults.standard.bool(forKey: Self.onDemandKey)
        // 默认关闭：接管系统代理会改变所有 App 的行为，且我们不希望用户
        // 一装就发现「部分 App 连不上」——那类问题排查成本很高。
        // 本地代理已迁入 NE（ne/Merged/LocalProxyServer.swift）：NE 在隧道
        // 之外，自身出站不会被自己的 TUN 接管，回环问题不再存在。
        proxyTakeover = UserDefaults.standard.object(forKey: Self.proxyTakeoverKey) == nil
            ? false
            : UserDefaults.standard.bool(forKey: Self.proxyTakeoverKey)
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
                    mgr.saveToPreferences { _ in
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
        autoStart = value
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
                    mgr.saveToPreferences { [weak self] err in
                        if let err { self?.note("恢复 OnDemand 失败: \(err.localizedDescription)") }
                        self?.startTunnel(mgr)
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
                    mgr.saveToPreferences { [weak self] err in
                        if let err { self?.note("暂停 OnDemand 失败: \(err.localizedDescription)") }
                        stop()
                    }
                } else {
                    stop()
                }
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
        // proxySettings 要在首次保存前挂上，否则第一次启动不会有代理接管，
        // 用户得再切一次开关才生效。
        applyProxySettings(to: mgr, enabled: proxyTakeover)
        manager = mgr
        // **不要在新 manager 上先 loadFromPreferences 再 save**：
        // 新建对象还没落盘，load 会把刚设置的 protocolConfiguration 覆盖成
        // 空配置，save 出来就是 Invalid（NEVPNErrorDomain error 1）。
        // 先 save，落盘后再 load 刷新 connection。
        mgr.saveToPreferences { [weak self] error in
            guard let self else { return }
            if let error {
                note("创建配置失败: \(error.localizedDescription)")
                self.apply(status: .invalid)
                return
            }
            note("配置已创建（含 OnDemand）")
            mgr.loadFromPreferences { [weak self] loadErr in
                guard let self else { return }
                self.note("配置回读 err=\(loadErr?.localizedDescription ?? "nil")")
                self.manager = mgr
                self.attachStatusObserver()
                self.startTunnel(mgr)
            }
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
        mgr.saveToPreferences { [weak self] err in
            if let err { self?.note("同步 OnDemand 失败: \(err.localizedDescription)") }
            else { self?.note("OnDemand 已同步为 \(self?.onDemand == true)") }
        }
    }

    /// 启动时把 proxySettings 同步到用户意愿的状态。
    ///
    /// 只在 `restore()` 路径调用一次。与 `applyOnDemandSetting` 分开是刻意的：
    /// 那个函数每次重建都会跑，若在那里改 proxySettings 会形成无限重建。
    private func syncProxySettingsIfNeeded(_ mgr: NETunnelProviderManager) {
        guard let proto = mgr.protocolConfiguration as? NETunnelProviderProtocol else { return }
        // 比对要包含地址：只比 httpEnabled 的话，改了地址（127.0.0.1 → ::1）
        // 会被判成「已一致」而永不更新。
        let current = proto.proxySettings?.httpServer?.address
        let expected = proxyTakeover ? Self.proxyAddress : nil
        guard current != expected else { return }
        note("启动同步代理设置：\(current ?? "无")→\(expected ?? "无")")
        applyProxySettings(to: mgr, enabled: proxyTakeover)
        mgr.saveToPreferences { [weak self] err in
            guard let self else { return }
            if let err {
                self.note("同步代理设置失败: \(err.localizedDescription)")
            } else {
                self.note("代理设置已同步为 \(self.proxyTakeover)")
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
            mgr.saveToPreferences { [weak self] err in
                if let err { self?.note("应用 OnDemand 失败: \(err.localizedDescription)") }
                else { self?.note("OnDemand 已设为 \(value)") }
            }
        }
    }

    /// 把「代理接管优先」写进 manager 的 proxySettings（不 save）。
    ///
    /// `NEProxySettings` 是 NetworkExtension 的公开能力：挂到 VPN 配置上之后，
    /// 系统会把代理设置落到各网络服务，效果与在「系统设置 → 网络 → 代理」
    /// 里手填等价，但**沙箱进程也能用**（不需要 networksetup）。
    ///
    /// 三个细节：
    /// - HTTP 与 HTTPS 都要开：现代流量几乎全是 HTTPS，只开 HTTP 没用
    /// - SOCKS 不开：我们的 socks 端口没做 UDP 关联，开了反而让部分 App 走残废路径
    /// - 排除列表必须含回环与内网段，否则代理自己发出的连接会被再次代理，
    ///   形成回环；本地调试端口也会被绕进去
    private func applyProxySettings(to mgr: NETunnelProviderManager, enabled: Bool) {
        guard enabled else {
            // 关闭时显式置空：留着旧的 proxySettings 会让系统继续走代理，
            // 而那时本地代理可能已经没在监听，表现为整个系统断网。
            (mgr.protocolConfiguration as? NETunnelProviderProtocol)?.proxySettings = nil
            return
        }
        guard let proto = mgr.protocolConfiguration as? NETunnelProviderProtocol else { return }

        let settings = NEProxySettings()
        // 用 IPv6 回环地址：NE 在沙箱里无法 bind 到具体的 IPv4 地址，
        // 只能通配监听（lsof 显示 *:11096，IPv6）。客户端连 127.0.0.1 会被
        // 拒绝（IPv4 到不了 IPv6 通配 socket），连 ::1 才是通的。
        let server = NEProxyServer(address: Self.proxyAddress, port: Self.localProxyPort)
        settings.httpEnabled = true
        settings.httpServer = server
        settings.httpsEnabled = true
        settings.httpsServer = server
        settings.excludeSimpleHostnames = true
        // 不设 matchDomains：它的语义是「只代理这些域名」，留空会被理解为
        // 「一个都不代理」，系统就不应用这份代理设置。要限制范围应该用
        // exceptionList（排除法），不是白名单。
        settings.exceptionList = Self.proxyBypassList
        proto.proxySettings = settings
    }

    /// 本地 HTTP 代理端口。与 `Engine` 默认的 httpListen 一致。
    static let localProxyPort = 11096

    /// 本地代理的地址。
    ///
    /// 必须是 IPv6 回环：NE 在沙箱里不能 bind 到具体 IPv4 地址，只能通配
    /// 监听（lsof 显示 *:11096，IPv6）。客户端连 127.0.0.1 到不了 IPv6
    /// 通配 socket，连 ::1 才通。
    static let proxyAddress = "::1"

    /// 代理排除列表：回环、内网、链路本地。
    ///
    /// 缺了 127.0.0.1，代理进程自己发出的连接会被代理回自己；
    /// 缺了内网段，访问 NAS / 打印机这类设备会绕进代理后失败。
    static let proxyBypassList = [
        "127.0.0.1", "localhost", "*.local",
        "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
        "169.254.0.0/16", "::1",
    ]

    /// 打开/关闭「代理接管优先」。
    ///
    /// 必须走 saveToPreferences 让系统重新下发配置；隧道会被重建一次，
    /// 这是 NetworkExtension 的固有限制（改 VPN 配置就要重建会话）。
    func setProxyTakeover(_ enabled: Bool, completion: ((Error?) -> Void)? = nil) {
        guard enabled != proxyTakeover else {
            completion?(nil)
            return
        }
        guard let mgr = manager else {
            note("切换代理接管失败：manager 尚未就绪")
            completion?(NSError(domain: "SDP", code: -1,
                                userInfo: [NSLocalizedDescriptionKey: "VPN 尚未初始化"]))
            return
        }

        proxyTakeover = enabled
        UserDefaults.standard.set(enabled, forKey: Self.proxyTakeoverKey)
        applyProxySettings(to: mgr, enabled: enabled)
        note("代理接管优先 \(enabled ? "开启" : "关闭")")

        // NetworkExtension 的回调是 @Sendable，completion 非 Sendable；
        // 与项目里其它 NE 调用同样的放行方式（回调最终都切回主队列）。
        nonisolated(unsafe) let reply = completion
        mgr.saveToPreferences { [weak self] error in
            guard let self else { return }
            if let error {
                self.note("保存代理设置失败: \(error.localizedDescription)")
                DispatchQueue.main.async { reply?(error) }
                return
            }
            // saveToPreferences 之后必须重新加载，否则新的 protocolConfiguration
            // 不会生效（系统只认磁盘上那份）
            mgr.loadFromPreferences { loadErr in
                DispatchQueue.main.async { reply?(loadErr) }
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
