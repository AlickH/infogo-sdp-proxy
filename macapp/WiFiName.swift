import CoreLocation
import CoreWLAN

/// 当前 Wi-Fi 名称（SSID）与定位授权状态。
///
/// macOS 把 SSID 视作位置信息：没有定位授权时 CoreWLAN 返回 nil。
/// 授权只用于在本机显示网络名，不取坐标、不上传。
@MainActor
@Observable
final class WiFiName: NSObject, CLLocationManagerDelegate, CWEventDelegate {
    static let shared = WiFiName()

    private(set) var status: CLAuthorizationStatus = .notDetermined
    private(set) var ssid: String?

    /// 启动时已经弹过说明（用户选了「不允许」）就不再重复打扰；
    /// 之后仍可从「实时统计 → 名称」重新发起。
    private let promptAnsweredKey = "flame.wifi.ssidPromptAnswered"

    private let manager = CLLocationManager()
    private var monitoring = false

    override init() {
        super.init()
        manager.delegate = self
        status = manager.authorizationStatus
    }

    var isAuthorized: Bool { status == .authorized }

    /// 是否需要在启动时自动弹说明：系统没问过、我们也没问过。
    var shouldAutoPrompt: Bool {
        status == .notDetermined
            && !UserDefaults.standard.bool(forKey: promptAnsweredKey)
    }

    func markPromptAnswered() {
        UserDefaults.standard.set(true, forKey: promptAnsweredKey)
    }

    /// 开始监听系统 Wi-Fi SSID 切换事件，切换后自动上报给 NE 拆分统计。
    func startMonitoring() {
        if !monitoring {
            monitoring = true
            let client = CWWiFiClient.shared()
            client.delegate = self
            try? client.startMonitoringEvent(with: .ssidDidChange)
        }
        refresh(forceReport: true)
    }

    /// 重新读取授权状态与 SSID（窗口出现、切换接口、授权变化后调用）。
    func refresh(forceReport: Bool = false) {
        let nextStatus = manager.authorizationStatus
        if status != nextStatus { status = nextStatus }
        read(forceReport: forceReport)
    }

    /// 请求定位授权；系统只在“未决定”时弹权限框。
    func requestAccess() {
        guard manager.authorizationStatus == .notDetermined else { return }
        manager.requestWhenInUseAuthorization()
    }

    private func read(forceReport: Bool = false) {
        guard manager.authorizationStatus == .authorized else {
            if ssid != nil { ssid = nil }
            MergedTunnel.reportWiFiSSID(nil, force: forceReport)
            return
        }
        DispatchQueue.global(qos: .utility).async { [weak self] in
            let next = CWWiFiClient.shared().interface()?.ssid()
            Task { @MainActor [weak self] in
                guard let self else { return }
                if self.ssid != next { self.ssid = next }
                MergedTunnel.reportWiFiSSID(next, force: forceReport)
            }
        }
    }

    nonisolated func locationManagerDidChangeAuthorization(_ manager: CLLocationManager) {
        Task { @MainActor in
            self.refresh(forceReport: true)
        }
    }

    nonisolated func ssidDidChangeForWiFiInterface(withName interfaceName: String) {
        Task { @MainActor in
            self.refresh(forceReport: true)
        }
    }
}
