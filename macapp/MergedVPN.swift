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

    override init() {
        if UserDefaults.standard.object(forKey: Self.wantedKey) == nil {
            // 老版本没有总开关：隧道连着就视为「开」，避免升级后开关与现状不符
            wanted = true
        } else {
            wanted = UserDefaults.standard.bool(forKey: Self.wantedKey)
        }
        super.init()
        observer = NotificationCenter.default.addObserver(
            forName: .NEVPNStatusDidChange, object: nil, queue: .main
        ) { [weak self] _ in self?.scheduleStatusRefresh() }
        refresh()
    }

    deinit { if let observer { NotificationCenter.default.removeObserver(observer) } }

    // MARK: - 对外

    /// App 启动时调用：总开关开着则恢复连接，关着则确保隧道确实停掉
    /// （VPN 连接会跨 App 重启保留，只刷新状态会留下「开关关、隧道却连着」）
    func restore() {
        wanted ? start() : stop()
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
    func applyFeaturesLive(completion: (() -> Void)? = nil) {
        guard wanted, let session = manager?.connection as? NETunnelProviderSession else {
            completion?()
            return
        }
        let payload = MergedTunnel.shared.providerConfiguration()
        guard let json = try? JSONSerialization.data(withJSONObject: payload),
              let text = String(data: json, encoding: .utf8) else {
            completion?()
            return
        }
        nonisolated(unsafe) let done = completion
        do {
            try session.sendProviderMessage(Data(("apply:" + text).utf8)) { [weak self] reply in
                let replyText = reply.flatMap { String(data: $0, encoding: .utf8) } ?? "(nil)"
                self?.note("热更新结果: \(replyText)")
                DispatchQueue.main.async { done?() }
            }
        } catch {
            note("热更新发送失败: \(error.localizedDescription)")
            completion?()
        }
    }

    /// 明确要求重建隧道时调用（如策略表更新这类需要重读全部配置的场景）
    func reconnectForFeatures() {
        guard wanted else { return }
        reload(reason: "reconnectForFeatures")
    }

    // MARK: - 连接管理

    // MARK: - 诊断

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
            guard let mgr = existing, mgr.connection.status == .connected else {
                self.reload(reason: "start-无可用连接")
                return
            }
            let sameFeatures = Self.savedFeatures(mgr) == MergedTunnel.shared.providerConfiguration()["features"] as? [String]
            if sameFeatures {
                note("隧道已连接且功能一致，校验会话存活 status=\(mgr.connection.status.rawValue)")
                self.manager = mgr
                // 状态是 connected 不代表会话还能用：VPN 会话归属于启动它的进程，
                // 上一个 App 退出后系统仍显示 Connected，但实际已失效，
                // 直接复用会在几秒后被系统拆掉（日志为 Plugin failed）。
                // 这里向扩展发一次 ping 验证链路真的活着。
                self.probeExtension { alive in
                    if alive {
                        self.note("会话校验通过，复用现有连接")
                        self.syncStatus()
                    } else {
                        self.note("会话已失效（扩展无响应），重建隧道")
                        self.reload(reason: "start-会话失效")
                    }
                }

            } else {
                note("隧道已连接但功能有变化，重推配置")
                self.reload(reason: "start-功能变化")
            }
        }
    }

    /// 向扩展发一次 ping，确认会话真的还能用。
    ///
    /// NetworkExtension 的会话属于启动它的进程：上一个 App 退出后，系统仍把
    /// 状态报成 connected，但实际链路已经断了。直接复用会在几秒后被系统
    /// 拆掉（nesessionmanager 报 `Plugin failed`），表现就是启动后闪一下断开。
    /// 只有扩展能回应消息，才说明这条会话归当前进程有效。
    private func probeExtension(timeout: TimeInterval = 1.5,
                               completion: @escaping (Bool) -> Void) {
        guard let session = manager?.connection as? NETunnelProviderSession else {
            completion(false)
            return
        }
        // Swift 6：这些闭包跨线程传递，只在主队列读写，显式放行
        nonisolated(unsafe) let done = completion
        nonisolated(unsafe) var finished = false
        nonisolated(unsafe) let finish: (Bool) -> Void = { ok in
            guard !finished else { return }
            finished = true
            DispatchQueue.main.async { done(ok) }
        }
        do {
            try session.sendProviderMessage(Data("ping".utf8)) { reply in
                finish(reply != nil)
            }
        } catch {
            finish(false)
            return
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + timeout) { finish(false) }
    }

    /// 读取已保存配置里的 features，用于判断是否需要重推配置
    private static func savedFeatures(_ mgr: NETunnelProviderManager) -> [String]? {
        let cfg = (mgr.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration
        return cfg?["features"] as? [String]
    }

    private func stop() {
        note("stop() 总开关关闭")
        // 可能还没加载过 manager，先加载再停，避免漏掉已存在的连接
        refresh { mgr in mgr?.connection.stopVPNTunnel() }
        syncStatus()
        statusText = "已断开"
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
            manager = mgr
            mgr.saveToPreferences { [weak self] error in
                guard let self else { return }
                if let error {
                    note("saveToPreferences 失败: \(error.localizedDescription)")
                    statusText = "配置保存失败：\(error.localizedDescription)"
                    return
                }
                note("配置已保存 features=\(MergedTunnel.shared.features.sorted())")
                mgr.loadFromPreferences { [weak self] loadError in
                    guard let self else { return }
                    if let loadError { note("loadFromPreferences 失败: \(loadError.localizedDescription)") }
                    self.connect(mgr)
                }
            }
        }
    }

    private func connect(_ mgr: NETunnelProviderManager) {
        let status = mgr.connection.status
        note("connect() status=\(status.rawValue) wanted=\(wanted) enabled=\(mgr.isEnabled)")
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

    private func refreshStatusFromSystem() {
        NETunnelProviderManager.loadAllFromPreferences { [weak self] managers, _ in
            guard let self else { return }
            let found = managers?.first {
                ($0.protocolConfiguration as? NETunnelProviderProtocol)?
                    .providerBundleIdentifier == Self.extensionID
            }
            nonisolated(unsafe) let unsafeFound = found
            DispatchQueue.main.async {
                if let unsafeFound { self.manager = unsafeFound }
                self.syncStatus()
            }
        }
    }

    private func syncStatus() {
        let status = manager?.connection.status ?? .invalid
        let wasConnected = connected
        connected = status == .connected
        if wanted {
            switch status {
            case .connected: statusText = "已连接"
            case .connecting, .reasserting: statusText = "正在连接…"
            case .disconnecting: statusText = "正在断开…"
            case .disconnected, .invalid: statusText = "未连接"
            @unknown default: statusText = "未知"
            }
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
