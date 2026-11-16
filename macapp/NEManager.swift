import Foundation
import NetworkExtension
import Combine

/// 透明代理配置管理（app extension 形态：不需要激活系统扩展）
/// `@unchecked Sendable`：NE 的 @Sendable 回调需要捕获 self；本类状态仅在主队列读写。
final class NEManager: NSObject, ObservableObject, @unchecked Sendable {
    static let extensionID = MergedTunnel.extensionID

    @Published var statusText = "未启用"
    @Published var lastError = ""

    private var manager: NETunnelProviderManager?
    private var observer: NSObjectProtocol?
    private var refreshScheduled = false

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

    // MARK: - 配置

    /// SDP 节点是配置档案里的一项：写入运行时配置后热下发给扩展。
    /// 隧道生死只由 VPN 总开关决定。
    func configureAndStart(config: [String: Any]) {
        let name = MergedTunnel.shared.ensureNode(
            kind: "sdp", type: "sdp", name: "sdp", config: config)
        MergedTunnel.shared.setNodeConfig(name, config: config)
        statusText = "正在应用配置…"
        MergedVPN.shared.applyConfigLive { [weak self] in
            self?.refreshStatus()
        }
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
                    done()
                }
            }
            if mgr == nil { completion() }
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
                return
            }
            self.manager = mgr
            switch mgr.connection.status {
            case .connected:
                self.statusText = "全局接管中"
            case .connecting, .reasserting:
                self.statusText = "正在启动…"
            case .disconnecting:
                self.statusText = "正在停止…"
            case .disconnected, .invalid:
                self.statusText = "已关闭"
            @unknown default:
                self.statusText = "未知状态"
            }
        }
    }

}

// 旧 SystemExtension 激活代理已移除：app extension 由系统按需加载
