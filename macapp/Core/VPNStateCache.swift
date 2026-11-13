import Foundation

/// VPN 状态的本地快照。
///
/// 为什么需要它：Apple 文档里 `NETunnelProviderManager.loadAllFromPreferences`
/// 的语义是「读取**本 App 创建的**配置」，而这个调用会让 neagent 建立到
/// 扩展的连接（新的 Extension request）。UI 每次启动都调它，就会把正在跑的
/// 会话顶掉重建——用户看到的就是「UI 一打开，VPN 先断开再连上」。
///
/// 因此 UI 启动时**只读这份本地快照**，不碰 NetworkExtension：
/// - 快照在每次真实操作（连接/断开/状态变化）后写入
/// - 状态变化仍靠 App 运行期间的 NEVPNStatusDidChange 实时更新
/// - 只有用户点开关、或确实需要改配置时才去访问 NETunnelProviderManager
enum VPNStateCache {
    private static let connectedKey = "sdp.vpn.cached.connected"
    private static let statusKey = "sdp.vpn.cached.status"
    private static let savedAtKey = "sdp.vpn.cached.savedAt"

    static var connected: Bool {
        get { UserDefaults.standard.bool(forKey: connectedKey) }
        set { UserDefaults.standard.set(newValue, forKey: connectedKey) }
    }

    static var statusText: String {
        get { UserDefaults.standard.string(forKey: statusKey) ?? "未连接" }
        set { UserDefaults.standard.set(newValue, forKey: statusKey) }
    }

    static var savedAt: Date? {
        get {
            let t = UserDefaults.standard.double(forKey: savedAtKey)
            return t > 0 ? Date(timeIntervalSince1970: t) : nil
        }
        set { UserDefaults.standard.set(newValue?.timeIntervalSince1970 ?? 0, forKey: savedAtKey) }
    }

    /// 配置里是否记录了「这条 VPN 曾经建过」。
    /// 用它做一次不触碰 NE 的存在性判断：配置被删掉时这个标记也一并清掉，
    /// 于是下次启动不会误以为「已连接」而跳过创建。
    private static let configuredKey = "sdp.vpn.cached.configured"

    static var configured: Bool {
        get { UserDefaults.standard.bool(forKey: configuredKey) }
        set { UserDefaults.standard.set(newValue, forKey: configuredKey) }
    }

    static func store(connected: Bool, status: String) {
        self.connected = connected
        self.statusText = status
        self.savedAt = Date()
    }
}
