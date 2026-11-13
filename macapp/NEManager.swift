import Foundation
import NetworkExtension
import Combine

/// 透明代理配置管理（app extension 形态：不需要激活系统扩展）
/// `@unchecked Sendable`：NE 的 @Sendable 回调需要捕获 self；本类状态仅在主队列读写。
final class NEManager: NSObject, ObservableObject, @unchecked Sendable {
    static let extensionID = MergedTunnel.extensionID

    @Published var statusText = "未启用"
    @Published var active = false
    @Published var lastError = ""

    private var manager: NETunnelProviderManager?
    private var pendingConfig: [String: Any] = [:]
    private var observer: NSObjectProtocol?
    private var refreshScheduled = false
    private var configuring = false

    override init() {
        super.init()
        observer = NotificationCenter.default.addObserver(
            forName: .NEVPNStatusDidChange, object: nil, queue: .main
        ) { [weak self] note in
            guard let self = self else { return }
            // 只关心本 App 的透明代理连接，忽略 Surge/Amnezia 等其他 NE 的状态变化
            guard let conn = note.object as? NEVPNConnection, conn === self.manager?.connection else { return }
            self.scheduleRefresh()
        }
    }

    deinit {
        if let observer = observer { NotificationCenter.default.removeObserver(observer) }
    }

    // MARK: - 开关

    func enable(config: [String: Any]) {
        self.pendingConfig = config
        MergedTunnel.shared.set("sdp", enabled: true, config: config)
        statusText = "正在配置…"
        configureAndStart()
    }

    func disable() {
        // 合并后不能 stop 整条隧道——其它功能可能还在用。
        // 只把本功能从 features 里摘掉并重新下发配置。
        MergedTunnel.shared.set("sdp", enabled: false)
        if MergedTunnel.shared.isEmpty {
            manager?.connection.stopVPNTunnel()
        } else {
            configureAndStart()
        }
        statusText = "已关闭"
        active = false
    }

    /// 停止并禁用已保存的透明代理配置（用于紧急恢复网络）
    /// 彻底删除 VPN 配置。配置里的 OnDemand / providerConfiguration 一旦写错
    /// 就会一直残留，改了代码也不生效，必须能整条删掉再重建。
    func removeConfigEntirely() {
        NETunnelProviderManager.loadAllFromPreferences { managers, _ in
            let doomed = (managers ?? []).filter {
                ($0.protocolConfiguration as? NETunnelProviderProtocol)?
                    .providerBundleIdentifier == Self.extensionID
            }
            let group = DispatchGroup()
            for m in doomed {
                group.enter()
                m.connection.stopVPNTunnel()
                m.removeFromPreferences { error in
                    MergedVPN.shared.noteExternal(
                        "删除配置: \(error?.localizedDescription ?? "ok")")
                    group.leave()
                }
            }
            group.notify(queue: .main) {
                if !doomed.isEmpty { VPNStateCache.configured = false }
                MergedVPN.shared.noteExternal("已删除 \(doomed.count) 条 VPN 配置")
            }
        }
    }

    func disableAndRemoveConfig(completion: @escaping () -> Void = {}) {
        NETunnelProviderManager.loadAllFromPreferences { [weak self] managers, _ in
            guard let self = self else { completion(); return }
            let mgr = managers?.first(where: {
                ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == Self.extensionID
            })
            mgr?.connection.stopVPNTunnel()
            mgr?.isEnabled = false
            mgr?.saveToPreferences { _ in
                // Swift 6：completion 非 Sendable，显式放行（仅在主队列回调）
                nonisolated(unsafe) let done = completion
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.5) {
                    self.statusText = "已禁用"
                    self.active = false
                    done()
                }
            }
            if mgr == nil { completion() }
        }
    }

    /// 已保存过配置时，App 启动后自动恢复透明代理
    func autoStartIfConfigured() {
        NETunnelProviderManager.loadAllFromPreferences { [weak self] managers, _ in
            guard let self = self,
                  let mgr = managers?.first(where: {
                      ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == Self.extensionID
                  }) else { return }
            self.manager = mgr
            if MergedVPN.shared.wanted && mgr.isEnabled && mgr.connection.status == .disconnected {
                try? mgr.connection.startVPNTunnel()
            }
            self.refreshStatus()
        }
    }

    // MARK: - 状态

    private func scheduleRefresh() {
        if refreshScheduled { return }
        refreshScheduled = true
        // Swift 6：@Sendable 闭包不能直接捕获非 Sendable 的 self，这里保留弱引用语义
        nonisolated(unsafe) weak var me = self
        DispatchQueue.main.asyncAfter(deadline: .now() + 1.0) {
            me?.refreshScheduled = false
            me?.refreshStatus()
        }
    }

    func refreshStatus() {
        NETunnelProviderManager.loadAllFromPreferences { [weak self] managers, error in
            guard let self = self else { return }
            if let error = error {
                self.lastError = error.localizedDescription
                return
            }
            guard let mgr = managers?.first(where: {
                ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == Self.extensionID
            }) else {
                self.statusText = "未启用"
                self.active = false
                return
            }
            self.manager = mgr
            // 合并后三个功能共用一条隧道：连接状态只能说明「隧道在跑」，
            // 开关是否亮起必须看 features 里有没有自己。
            let on = MergedTunnel.shared.isEnabled("sdp")
            switch mgr.connection.status {
            case .connected:
                self.statusText = on ? "全局接管中" : "未启用（SDP 功能已关闭）"
                self.active = on
            case .connecting, .reasserting:
                self.statusText = "正在启动…"
                self.active = on
            case .disconnecting:
                self.statusText = "正在停止…"
                self.active = false
            case .disconnected, .invalid:
                self.statusText = "已关闭"
                self.active = false
            @unknown default:
                self.statusText = "未知状态"
                self.active = false
            }
        }
    }

    func configureAndStart() {
        if configuring { return }
        // 合并后任何功能启用时都需要重配并重发配置；SDP 的 config 已由 enable(config:)
        // 写入 shared，不依赖实例变量 pendingConfig
        guard !MergedTunnel.shared.features.isEmpty else {
            statusText = "无启用的功能"
            return
        }
        configuring = true
        // 热更新：只把新配置发给运行中的扩展，不改 VPN 配置（后者会重建会话）
        MergedVPN.shared.applyFeaturesLive { [weak self] in
            guard let self else { return }
            self.configuring = false
            self.refreshStatus()
        }
    }

}

// 旧 SystemExtension 激活代理已移除：app extension 由系统按需加载
