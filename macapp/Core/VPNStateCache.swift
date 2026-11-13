import Foundation

/// VPN 状态的本地快照，避免 UI 启动时为了读状态而去访问 NetworkExtension。
enum VPNStateCache {
    private static let connectedKey = "sdp.vpn.cached.connected"
    private static let statusKey = "sdp.vpn.cached.status"
    private static let configuredKey = "sdp.vpn.cached.configured"

    static var connected: Bool {
        get { UserDefaults.standard.bool(forKey: connectedKey) }
        set { UserDefaults.standard.set(newValue, forKey: connectedKey) }
    }

    static var statusText: String {
        get { UserDefaults.standard.string(forKey: statusKey) ?? "未连接" }
        set { UserDefaults.standard.set(newValue, forKey: statusKey) }
    }

    /// 是否已建过 VPN 配置。配置被删时一并清掉，避免下次启动误判「已连接」。
    static var configured: Bool {
        get { UserDefaults.standard.bool(forKey: configuredKey) }
        set { UserDefaults.standard.set(newValue, forKey: configuredKey) }
    }

    static func store(connected: Bool, status: String) {
        self.connected = connected
        self.statusText = status
    }
}
