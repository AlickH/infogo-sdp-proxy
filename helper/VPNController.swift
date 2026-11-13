import Foundation
import NetworkExtension

/// helper 里的 VPN 控制器：**这个进程独占** NETunnelProviderManager 会话。
///
/// 复用原先在 App 里验证过的连接逻辑（复用已连接会话、等拆除后重启、
/// 处理 ConfigurationDisabled），只是搬到常驻进程。
final class VPNController: NSObject, @unchecked Sendable {
    static let shared = VPNController()

    static let extensionID = "com.alick.sdp-proxy.tunnel"
    private static let wantedKey = "sdp.merged.vpnWanted"

    private(set) var wanted: Bool
    private(set) var connected = false
    private(set) var statusText = "未连接"

    private var manager: NETunnelProviderManager?
    private var observer: NSObjectProtocol?

    override init() {
        wanted = UserDefaults.standard.object(forKey: Self.wantedKey) == nil
            ? true
            : UserDefaults.standard.bool(forKey: Self.wantedKey)
        super.init()
        // 常驻进程只注册一次，状态变化不会丢
        observer = NotificationCenter.default.addObserver(
            forName: .NEVPNStatusDidChange, object: nil, queue: .main
        ) { [weak self] _ in self?.syncStatus() }
    }

    var rawStatusValue: Int { Int((manager?.connection.status ?? .invalid).rawValue) }

    func setWanted(_ value: Bool) {
        wanted = value
        UserDefaults.standard.set(value, forKey: Self.wantedKey)
        if value { start() } else { stop() }
    }

    func restore() {
        note("restore() wanted=\(wanted)")
        wanted ? start() : stop()
    }

    /// 删除本 App ID 名下的全部 NE 配置（用于清理测试残留）
    func purgeAll() {
        NETunnelProviderManager.loadAllFromPreferences { [weak self] managers, _ in
            let doomed = managers ?? []
            self?.note("purge: 找到 \(doomed.count) 条配置")
            let group = DispatchGroup()
            for m in doomed {
                group.enter()
                m.connection.stopVPNTunnel()
                m.removeFromPreferences { _ in group.leave() }
            }
            group.notify(queue: .main) {
                self?.note("purge: 已删除")
                self?.manager = nil
                self?.connected = false
                self?.statusText = "已清理"
            }
        }
    }

    func refreshStateSync() {
        let sem = DispatchSemaphore(value: 0)
        refresh { _ in sem.signal() }
        _ = sem.wait(timeout: .now() + 3)
    }

    /// 把新配置发给运行中的扩展，不重建隧道
    func applyConfiguration(_ payload: [String: Any]) {
        MergedTunnel.shared.replaceConfiguration(payload)
        guard let session = manager?.connection as? NETunnelProviderSession else { return }
        let cfg = MergedTunnel.shared.providerConfiguration()
        guard let json = try? JSONSerialization.data(withJSONObject: cfg),
              let text = String(data: json, encoding: .utf8) else { return }
        do {
            try session.sendProviderMessage(Data(("apply:" + text).utf8)) { [weak self] reply in
                let r = reply.flatMap { String(data: $0, encoding: .utf8) } ?? "(nil)"
                self?.note("热更新回执 \(r)")
            }
        } catch {
            note("热更新失败 \(error.localizedDescription)")
        }
    }

    // MARK: - 连接

    private func start() {
        note("start()")
        refresh { [weak self] existing in
            guard let self else { return }
            guard let mgr = existing, mgr.connection.status == .connected else {
                self.reload(reason: "start-无可用连接")
                return
            }
            // 已连接：会话属于本进程，直接复用，不重建
            let saved = Self.savedFeatures(mgr)
            let current = MergedTunnel.shared.providerConfiguration()["features"] as? [String]
            self.manager = mgr
            if saved == current {
                self.note("已连接且配置一致，复用会话")
            } else {
                self.note("已连接但配置有变化，热更新")
                self.applyConfiguration(MergedTunnel.shared.providerConfiguration())
            }
            self.syncStatus()
        }
    }

    private func stop() {
        note("stop()")
        refresh { mgr in
            guard let mgr else { return }
            mgr.isOnDemandEnabled = false
            mgr.saveToPreferences { _ in mgr.connection.stopVPNTunnel() }
        }
        connected = false
        statusText = "已断开"
    }

    private func reload(reason: String) {
        note("reload reason=\(reason)")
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
            // OnDemand 关闭：启用后系统会在 UI 进程出现时按规则重建会话
            mgr.isOnDemandEnabled = false
            mgr.onDemandRules = []
            self.manager = mgr

            func save() {
                self.note("saveToPreferences 发起")
                mgr.saveToPreferences { [weak self] error in
                    guard let self else { return }
                    if let error {
                        self.note("保存配置失败 \(error.localizedDescription)")
                        return
                    }
                    mgr.loadFromPreferences { [weak self] _ in self?.connect(mgr) }
                }
            }
            // 新建的 manager 必须先 loadFromPreferences 才能保存
            if existing == nil {
                self.note("新建 manager：先 loadFromPreferences")
                mgr.loadFromPreferences { err in
                    self.note("新建预加载完成 err=\(err?.localizedDescription ?? "nil")")
                    save()
                }
            } else {
                save()
            }
        }
    }

    private func connect(_ mgr: NETunnelProviderManager) {
        let status = mgr.connection.status
        note("connect() status=\(status.rawValue) enabled=\(mgr.isEnabled)")
        // 从偏好读回的实例可能已被系统禁用（其它 VPN 启用时会禁用本配置）
        if !mgr.isEnabled {
            mgr.isEnabled = true
            mgr.saveToPreferences { [weak self] _ in self?.connect(mgr) }
            return
        }
        if status == .connected {
            note("已连接，无需重启")
            syncStatus()
            return
        }
        if status == .connecting || status == .disconnecting {
            waitForDisconnectThenStart(mgr, attemptsLeft: 25)
            return
        }
        do {
            try mgr.connection.startVPNTunnel()
            note("启动成功")
        } catch {
            note("启动失败 \(error.localizedDescription)")
        }
        syncStatus()
    }

    private func waitForDisconnectThenStart(_ mgr: NETunnelProviderManager, attemptsLeft: Int) {
        guard wanted else { return }
        let status = mgr.connection.status
        if status == .disconnected || status == .invalid {
            do {
                try mgr.connection.startVPNTunnel()
                note("拆除后启动成功")
            } catch {
                note("拆除后启动失败 \(error.localizedDescription)")
            }
            return
        }
        guard attemptsLeft > 0 else {
            note("等待拆除超时 status=\(status.rawValue)")
            return
        }
        // Swift 6：NETunnelProviderManager 非 Sendable，只在主队列使用
        nonisolated(unsafe) let m = mgr
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.2) { [weak self] in
            self?.waitForDisconnectThenStart(m, attemptsLeft: attemptsLeft - 1)
        }
    }

    private func refresh(completion: @escaping (NETunnelProviderManager?) -> Void) {
        note("loadAll 发起")
        NETunnelProviderManager.loadAllFromPreferences { [weak self] managers, err in
            self?.note("loadAll 回调 managers=\(managers?.count ?? -1) err=\(err?.localizedDescription ?? "nil")")
            let found = managers?.first {
                ($0.protocolConfiguration as? NETunnelProviderProtocol)?
                    .providerBundleIdentifier == Self.extensionID
            }
            nonisolated(unsafe) let unsafeFound = found
            nonisolated(unsafe) let done = completion
            DispatchQueue.main.async {
                if let unsafeFound { self?.manager = unsafeFound }
                done(unsafeFound)
            }
        }
    }

    private func syncStatus() {
        let status = manager?.connection.status ?? .invalid
        connected = status == .connected
        switch status {
        case .connected: statusText = "已连接"
        case .connecting, .reasserting: statusText = "正在连接…"
        case .disconnecting: statusText = "正在断开…"
        case .disconnected, .invalid: statusText = wanted ? "未连接" : "已断开"
        @unknown default: statusText = "未知"
        }
    }

    private static func savedFeatures(_ mgr: NETunnelProviderManager) -> [String]? {
        (mgr.protocolConfiguration as? NETunnelProviderProtocol)?
            .providerConfiguration?["features"] as? [String]
    }

    private func note(_ s: String) {
        let line = "\(ISO8601DateFormatter().string(from: Date())) [vpn] \(s)\n"
        let path = "/tmp/sdp_helper.log"
        if let h = FileHandle(forWritingAtPath: path) {
            h.seekToEndOfFile(); h.write(Data(line.utf8)); h.closeFile()
        } else {
            try? Data(line.utf8).write(to: URL(fileURLWithPath: path))
        }
    }
}
