import Foundation
import AppKit
import Combine
import Darwin
import FlameShared

/// 动态探测当前宿主机上的虚拟网桥/虚拟网卡子网（`bridge*` / `vnic*` / `vmnet*`）。
///
/// 不硬编码特定虚拟化软件的默认网段（如 10.211.55.0/24 或 192.168.64.0/24），
/// 通过 POSIX `getifaddrs()` 实时枚举 UP 状态接口的 IPv4 与子网掩码（带 5 秒缓存），
/// 在 App Sandbox 内且无需开启 Helper / 旁路由即可通用识别 Parallels、VMware、UTM、
/// Apple Virtualization、Tart、Lima/Colima 等共享网络虚拟机流量。
enum VirtualBridgeDetector {
    struct Subnet: Equatable, Sendable {
        let interface: String
        let hostIP: String
        let hostIPv4: UInt32
        let netmask: UInt32
    }

    static let defaultVMSymbol = "macwindow.on.rectangle"

    private final class Cache: @unchecked Sendable {
        let lock = NSLock()
        var cachedSubnets: [Subnet] = []
        var lastRefresh: TimeInterval = 0
    }

    private static let cache = Cache()
    private static let cacheTTL: TimeInterval = 5

    static func currentSubnets() -> [Subnet] {
        let now = Date().timeIntervalSince1970
        cache.lock.lock()
        if now - cache.lastRefresh < cacheTTL {
            let snap = cache.cachedSubnets
            cache.lock.unlock()
            return snap
        }
        cache.lock.unlock()

        let fresh = scanInterfaces()
        cache.lock.lock()
        cache.cachedSubnets = fresh
        cache.lastRefresh = now
        cache.lock.unlock()
        return fresh
    }

    /// 宿主机在各虚拟网桥接口上自身的 IPv4 集合（不能被误判为外部虚拟机）。
    static func hostIPs() -> Set<String> {
        Set(currentSubnets().map(\.hostIP))
    }

    /// 判断给定 IPv4 是否落在任一本机虚拟网桥子网内且不等于宿主机接口 IP。
    static func match(ip: String) -> (interface: String, displayName: String, symbol: String)? {
        guard let ipVal = parseIPv4(ip) else { return nil }
        let subnets = currentSubnets()
        guard !subnets.isEmpty else { return nil }
        for subnet in subnets {
            if ipVal == subnet.hostIPv4 { return nil }
        }
        for subnet in subnets {
            if (ipVal & subnet.netmask) == (subnet.hostIPv4 & subnet.netmask) {
                return (subnet.interface, "虚拟机 · \(ip)", defaultVMSymbol)
            }
        }
        return nil
    }

    static func parseIPv4(_ s: String) -> UInt32? {
        let parts = s.split(separator: ".")
        guard parts.count == 4 else { return nil }
        var v: UInt32 = 0
        for p in parts {
            guard let b = UInt32(p), b <= 255 else { return nil }
            v = (v << 8) | b
        }
        return v
    }

    private static func isVirtualBridgeInterface(_ name: String) -> Bool {
        name.hasPrefix("bridge") || name.hasPrefix("vnic") || name.hasPrefix("vmnet")
    }

    private static func scanInterfaces() -> [Subnet] {
        var ifap: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifap) == 0, let first = ifap else { return [] }
        defer { freeifaddrs(first) }

        var results: [Subnet] = []
        var ptr: UnsafeMutablePointer<ifaddrs>? = first
        while let cur = ptr {
            defer { ptr = cur.pointee.ifa_next }
            guard let sa = cur.pointee.ifa_addr, sa.pointee.sa_family == UInt8(AF_INET),
                  let maskSA = cur.pointee.ifa_netmask, maskSA.pointee.sa_family == UInt8(AF_INET) else {
                continue
            }
            let flags = Int32(cur.pointee.ifa_flags)
            guard (flags & IFF_UP) != 0, (flags & IFF_LOOPBACK) == 0 else { continue }
            let name = String(cString: cur.pointee.ifa_name)
            guard isVirtualBridgeInterface(name) else { continue }

            let sin = sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee }
            let msin = maskSA.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee }
            let hostIPv4 = UInt32(bigEndian: sin.sin_addr.s_addr)
            let netmask = UInt32(bigEndian: msin.sin_addr.s_addr)
            // 排除无效掩码与链路本地 169.254.0.0/16
            guard netmask != 0, netmask != 0xFFFF_FFFF, (hostIPv4 >> 16) != 0xA9FE else { continue }

            var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
            var addrCopy = sin.sin_addr
            guard inet_ntop(AF_INET, &addrCopy, &buf, socklen_t(INET_ADDRSTRLEN)) != nil else { continue }
            let hostIP = String(cString: buf)
            guard !hostIP.isEmpty else { continue }

            results.append(Subnet(interface: name, hostIP: hostIP, hostIPv4: hostIPv4, netmask: netmask))
        }
        return results
    }
}

/// 探测外挂 `FlameHelper` 能力与状态的单一数据源，并通过 Mach XPC 下发写操作。
///
/// 按需显隐原则：仅当 `FlameHelper` 正在运行且 `/status` 的 `features` 包含 `"gateway"` 时，
/// `supportsGateway` 为 true，主窗口侧边栏才显示「网关」入口；未安装或停止时完全无感隐藏。
@MainActor
final class HelperGatewayStore: ObservableObject {
    static let shared = HelperGatewayStore()

    @Published private(set) var isHelperRunning = false
    @Published private(set) var helperVersion = 0
    @Published private(set) var helperPID: Int32 = 0
    @Published private(set) var features: Set<String> = []
    @Published private(set) var gatewayRunning = false
    @Published private(set) var dhcpRunning = false

    @Published private(set) var gatewayStatus = GatewayStatusPayload()
    @Published private(set) var dhcpLeases = DHCPLeasesPayload()
    @Published var lastActionError: String?
    @Published var isApplying = false
    @Published private(set) var isRescanning = false

    var supportsGateway: Bool {
        isHelperRunning && features.contains("gateway")
    }

    var supportsDHCP: Bool {
        isHelperRunning && features.contains("dhcp")
    }

    var supportsWebProxy: Bool {
        isHelperRunning && features.contains("web-proxy")
    }

    /// 后台运行的 FlameHelper 版本低于主 App 期望版本时为 true，用于提示用户更新本地后台服务。
    var helperNeedsUpdate: Bool {
        isHelperRunning && helperVersion < FlameHelperConstants.helperBuildVersion
    }

    /// 局域网源 IP → DHCP 租约/设备信息映射（供请求页设备关联查询，O(1) 查找）。
    @Published private(set) var deviceByIP: [String: DHCPLeaseInfo] = [:]
    @Published private(set) var deviceAliases: [String: String] = (
        UserDefaults.standard.dictionary(forKey: "flame.lan.deviceAliases") as? [String: String]
    ) ?? [:]

    private var statusTimer: Timer?
    private var detailObserverCount = 0
    private var statusObserverCount = 0
    private var statusInFlight = false
    private var detailInFlight = false
    /// 连续失败防抖：至少连续 3 次探测失败（约 9 秒）才隐藏网关入口，避免单次瞬断或 keep-alive 复用竞态导致侧边栏闪烁。
    private var consecutiveStatusFailures = 0
    private static let failureThreshold = 3

    private let statusURL = URL(string: "http://\(FlameHelperConstants.httpHost):\(FlameHelperConstants.httpPort)/status")!
    private let gatewayStatusURL = URL(string: "http://\(FlameHelperConstants.httpHost):\(FlameHelperConstants.httpPort)/gateway/status")!
    private let dhcpLeasesURL = URL(string: "http://\(FlameHelperConstants.httpHost):\(FlameHelperConstants.httpPort)/dhcp/leases")!

    private let session: URLSession = {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.timeoutIntervalForRequest = 3.0
        cfg.timeoutIntervalForResource = 4.0
        cfg.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        cfg.httpMaximumConnectionsPerHost = 4
        return URLSession(configuration: cfg)
    }()

    private func makeLocalRequest(_ url: URL) -> URLRequest {
        var req = URLRequest(url: url)
        req.setValue("close", forHTTPHeaderField: "Connection")
        return req
    }

    private nonisolated static let decoder = JSONDecoder()
    private nonisolated static let encoder = JSONEncoder()

    private init() {}

    func startCapabilityMonitoring() {
        statusObserverCount += 1
        guard statusTimer == nil else { return }
        pollStatus()
        let t = Timer(timeInterval: 3.0, repeats: true) { [weak self] _ in
            Task { @MainActor in
                self?.pollStatus()
            }
        }
        t.tolerance = 0.4
        RunLoop.main.add(t, forMode: .default)
        statusTimer = t
    }

    func stopCapabilityMonitoring() {
        statusObserverCount = max(0, statusObserverCount - 1)
        guard statusObserverCount == 0 && detailObserverCount == 0 else { return }
        statusTimer?.invalidate()
        statusTimer = nil
    }

    func addDetailObserver() {
        detailObserverCount += 1
        pollStatus()
        pollDetails()
    }

    func removeDetailObserver() {
        detailObserverCount = max(0, detailObserverCount - 1)
        guard statusObserverCount == 0 && detailObserverCount == 0 else { return }
        statusTimer?.invalidate()
        statusTimer = nil
    }

    func refreshAll() {
        pollStatus()
        pollDetails()
    }

    /// 触发一次主动局域网重扫（ARP 全网段扫描 + Bonjour 重置 + mDNS/NetBIOS/iOS 探测），随后分阶段拉取结果。
    func rescanAll() {
        guard !isRescanning else { return }
        isRescanning = true
        refreshAll()

        Self.performXPC(.rescanDevices) { [weak self] _ in
            self?.refreshAll()
        }

        DispatchQueue.main.asyncAfter(deadline: .now() + 1.0) { [weak self] in
            self?.pollDetails()
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 2.5) { [weak self] in
            self?.pollDetails()
            self?.isRescanning = false
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 4.0) { [weak self] in
            self?.pollDetails()
        }
    }

    func pollStatus() {
        guard !statusInFlight else { return }
        statusInFlight = true
        session.dataTask(with: makeLocalRequest(statusURL)) { [weak self] data, resp, _ in
            let ok = (resp as? HTTPURLResponse)?.statusCode == 200
            let decoded = ok ? data.flatMap { try? Self.decoder.decode(HelperStatusPayload.self, from: $0) } : nil
            DispatchQueue.main.async {
                MainActor.assumeIsolated {
                    guard let self else { return }
                    self.statusInFlight = false
                    if let decoded {
                        let prevWebProxy = self.supportsWebProxy
                        let wasRunning = self.isHelperRunning
                        self.consecutiveStatusFailures = 0
                        if !self.isHelperRunning { self.isHelperRunning = true }
                        if !wasRunning {
                            AppDiagLog.log(.info, "helper", "FlameHelper 已连接 pid=\(decoded.pid) version=\(decoded.version)")
                        }
                        if self.helperVersion != decoded.version { self.helperVersion = decoded.version }
                        if self.helperPID != decoded.pid { self.helperPID = decoded.pid }
                        let nextFeatures = Set(decoded.features)
                        if self.features != nextFeatures { self.features = nextFeatures }
                        if self.gatewayRunning != decoded.gatewayRunning { self.gatewayRunning = decoded.gatewayRunning }
                        if self.dhcpRunning != decoded.dhcpRunning { self.dhcpRunning = decoded.dhcpRunning }
                        if self.supportsWebProxy != prevWebProxy {
                            MergedVPN.shared.syncSystemWebProxy()
                        }
                        if self.detailObserverCount > 0 || decoded.dhcpRunning || decoded.gatewayRunning {
                            self.pollDetails()
                        }
                    } else {
                        self.consecutiveStatusFailures += 1
                        if self.consecutiveStatusFailures >= Self.failureThreshold {
                            let prevWebProxy = self.supportsWebProxy
                            if self.isHelperRunning {
                                AppDiagLog.log(.warning, "helper", "FlameHelper 连续 \(self.consecutiveStatusFailures) 次探测无响应，标记为离线")
                                self.isHelperRunning = false
                            }
                            if self.helperPID != 0 { self.helperPID = 0 }
                            if !self.features.isEmpty { self.features = [] }
                            if self.gatewayRunning { self.gatewayRunning = false }
                            if self.dhcpRunning { self.dhcpRunning = false }
                            if self.gatewayStatus != GatewayStatusPayload() { self.gatewayStatus = GatewayStatusPayload() }
                            if self.dhcpLeases != DHCPLeasesPayload() { self.dhcpLeases = DHCPLeasesPayload() }
                            if !self.deviceByIP.isEmpty { self.deviceByIP = [:] }
                            if self.supportsWebProxy != prevWebProxy {
                                MergedVPN.shared.syncSystemWebProxy()
                            }
                        }
                    }
                }
            }
        }.resume()
    }

    func pollDetails() {
        guard !detailInFlight, supportsGateway else { return }
        detailInFlight = true
        let fetchDHCP = supportsDHCP
        let group = DispatchGroup()
        let box = DetailBox()

        group.enter()
        session.dataTask(with: makeLocalRequest(gatewayStatusURL)) { data, resp, _ in
            if (resp as? HTTPURLResponse)?.statusCode == 200,
               let data,
               let gw = try? Self.decoder.decode(GatewayStatusPayload.self, from: data) {
                box.setGateway(gw)
            }
            group.leave()
        }.resume()

        if fetchDHCP {
            group.enter()
            session.dataTask(with: makeLocalRequest(dhcpLeasesURL)) { data, resp, _ in
                if (resp as? HTTPURLResponse)?.statusCode == 200,
                   let data,
                   let leases = try? Self.decoder.decode(DHCPLeasesPayload.self, from: data) {
                    box.setDHCP(leases)
                }
                group.leave()
            }.resume()
        }

        group.notify(queue: .main) { [weak self] in
            MainActor.assumeIsolated {
                guard let self else { return }
                self.detailInFlight = false
                let (gw, dhcp) = box.snapshot()
                if let gw, gw != self.gatewayStatus {
                    self.gatewayStatus = gw
                }
                if let dhcp {
                    if dhcp != self.dhcpLeases {
                        self.dhcpLeases = dhcp
                    }
                    var map: [String: DHCPLeaseInfo] = [:]
                    for dev in dhcp.discoveredDevices where !dev.ip.isEmpty {
                        map[dev.ip] = dev
                    }
                    for lease in dhcp.leases where !lease.ip.isEmpty {
                        map[lease.ip] = lease
                    }
                    if map != self.deviceByIP {
                        self.deviceByIP = map
                    }
                }
            }
        }
    }

    // MARK: - Mach XPC 写控制面

    private enum XPCAction: Sendable {
        case wakeUp
        case shutdownDaemon
        case restartDaemon
        case uninstallDaemon
        case applyGateway(Data)
        case stopGateway
        case applyDHCP(Data)
        case stopDHCP
        case setDevicePolicy(mac: String, allowed: Bool, staticIP: String?)
        case rescanDevices
        case setSystemSocksProxy(enabled: Bool, host: String, port: Int)
        case setSystemWebProxy(enabled: Bool, host: String, port: Int, bypassDomains: [String])

        var logName: String {
            switch self {
            case .wakeUp: return "wakeUp"
            case .shutdownDaemon: return "shutdownDaemon"
            case .restartDaemon: return "restartDaemon"
            case .uninstallDaemon: return "uninstallDaemon"
            case .applyGateway: return "applyGateway"
            case .stopGateway: return "stopGateway"
            case .applyDHCP: return "applyDHCP"
            case .stopDHCP: return "stopDHCP"
            case .setDevicePolicy: return "setDevicePolicy"
            case .rescanDevices: return "rescanDevices"
            case .setSystemSocksProxy: return "setSystemSocksProxy"
            case .setSystemWebProxy: return "setSystemWebProxy"
            }
        }
    }

    private final class XPCOnceGuard: @unchecked Sendable {
        private let lock = NSLock()
        private var claimed = false
        private let conn: NSXPCConnection

        init(conn: NSXPCConnection) {
            self.conn = conn
        }

        func finishOnce() -> Bool {
            lock.lock()
            let already = claimed
            claimed = true
            lock.unlock()
            guard !already else { return false }
            conn.invalidate()
            return true
        }
    }

    /// 必须在 `nonisolated` 上下文中创建与回调 `NSXPCConnection`：
    /// 若在 `@MainActor` 方法内直接构造 `remoteObjectProxyWithErrorHandler` / XPC reply 闭包，
    /// Swift 6 会为非 `@Sendable` ObjC block 隐式注入 `_swift_task_checkIsolatedSwift` 主线程断言，
    /// 当 XPC 在后台队列回调时直接触发 `SIGTRAP`。
    private nonisolated static func performXPC(
        _ action: XPCAction,
        completion: @escaping @MainActor @Sendable (Result<(Bool, String?), Error>) -> Void
    ) {
        let conn = NSXPCConnection(machServiceName: FlameHelperConstants.machServiceName, options: .privileged)
        conn.remoteObjectInterface = NSXPCInterface(with: FlameHelperXPCProtocol.self)
        let actionName = action.logName
        conn.interruptionHandler = {
            AppDiagLog.log(.warning, "helper-xpc", "XPC 连接中断 (\(actionName))")
        }
        conn.resume()

        let once = XPCOnceGuard(conn: conn)
        let finish: @Sendable (Result<(Bool, String?), Error>) -> Void = { result in
            guard once.finishOnce() else { return }
            Task { @MainActor in
                completion(result)
            }
        }

        let proxy = conn.remoteObjectProxyWithErrorHandler { error in
            AppDiagLog.log(.error, "helper-xpc", "XPC 通信失败 (\(actionName)): \(error.localizedDescription)")
            finish(.failure(error))
        } as? FlameHelperXPCProtocol

        guard let proxy else {
            AppDiagLog.log(.error, "helper-xpc", "无法获取 XPC 远端代理 (\(actionName))")
            finish(.success((false, "无法连接本地后台服务")))
            return
        }

        switch action {
        case .wakeUp:
            proxy.wakeUp { ok, err in finish(.success((ok, err))) }
        case .shutdownDaemon:
            proxy.shutdownDaemon { ok, err in finish(.success((ok, err))) }
        case .restartDaemon:
            proxy.restartDaemon { ok, err in finish(.success((ok, err))) }
        case .uninstallDaemon:
            proxy.uninstallDaemon { ok, err in finish(.success((ok, err))) }
        case .applyGateway(let data):
            proxy.applyGatewayConfig(data) { ok, err in finish(.success((ok, err))) }
        case .stopGateway:
            proxy.stopGateway { ok, err in finish(.success((ok, err))) }
        case .applyDHCP(let data):
            proxy.applyDHCPConfig(data) { ok, err in finish(.success((ok, err))) }
        case .stopDHCP:
            proxy.stopDHCP { ok, err in finish(.success((ok, err))) }
        case .setDevicePolicy(let mac, let allowed, let staticIP):
            proxy.setDevicePolicy(mac: mac, allowed: allowed, staticIP: staticIP) { ok, err in
                finish(.success((ok, err)))
            }
        case .rescanDevices:
            proxy.rescanDevices { ok, err in finish(.success((ok, err))) }
        case .setSystemSocksProxy(let enabled, let host, let port):
            proxy.setSystemSocksProxy(enabled: enabled, host: host, port: port) { ok, err in
                finish(.success((ok, err)))
            }
        case .setSystemWebProxy(let enabled, let host, let port, let bypassDomains):
            proxy.setSystemWebProxy(enabled: enabled, host: host, port: port, bypassDomains: bypassDomains) { ok, err in
                finish(.success((ok, err)))
            }
        }
    }

    /// 通过 Mach XPC 让 FlameHelper 设置或关闭 macOS 系统 SOCKS 代理（需已安装并更新后台服务）。
    func setSystemSocksProxy(enabled: Bool, host: String, port: Int) {
        Self.performXPC(.setSystemSocksProxy(enabled: enabled, host: host, port: port)) { result in
            switch result {
            case .success(let (ok, err)):
                if !ok {
                    AppDiagLog.log(.error, "vpn", "设置系统 SOCKS 代理失败 (enabled=\(enabled)): \(err ?? "unknown")")
                }
            case .failure(let error):
                AppDiagLog.log(.error, "vpn", "设置系统 SOCKS 代理 XPC 失败: \(error.localizedDescription)")
            }
        }
    }

    /// 通过 Mach XPC 让 FlameHelper 设置或关闭 macOS 系统 HTTP/HTTPS 代理，与 NE 隧道解耦以支持无感热切换。
    func setSystemWebProxy(enabled: Bool, host: String, port: Int, bypassDomains: [String]) {
        Self.performXPC(.setSystemWebProxy(enabled: enabled, host: host, port: port, bypassDomains: bypassDomains)) { result in
            switch result {
            case .success(let (ok, err)):
                if !ok {
                    AppDiagLog.log(.error, "vpn", "设置系统 HTTP/HTTPS 代理失败 (enabled=\(enabled)): \(err ?? "unknown")")
                }
            case .failure(let error):
                AppDiagLog.log(.error, "vpn", "设置系统 HTTP/HTTPS 代理 XPC 失败: \(error.localizedDescription)")
            }
        }
    }

    /// 通过 Mach XPC 按需拉起已安装的 FlameHelper 守护进程；未安装时静默忽略。
    func wakeHelperIfInstalled(completion: (@MainActor (Bool) -> Void)? = nil) {
        Self.performXPC(.wakeUp) { [weak self] result in
            guard let self else { return }
            if case .success(let (ok, _)) = result, ok {
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.3) { [weak self] in
                    self?.pollStatus()
                }
                completion?(true)
            } else {
                completion?(false)
            }
        }
    }

    /// 退出并断开 VPN 时通过 Mach XPC 通知 FlameHelper 清理并正常退出（exit 0），不常驻后台。
    func shutdownHelper(completion: (@MainActor () -> Void)? = nil) {
        Self.performXPC(.shutdownDaemon) { _ in
            completion?()
        }
    }

    /// 通过 Mach XPC 重启后台服务（无需再次输入管理员密码）。
    func restartHelper(completion: @escaping @MainActor (Result<Void, Error>) -> Void) {
        Self.performXPC(.restartDaemon) { [weak self] result in
            guard let self else { return }
            switch result {
            case .success(let (ok, err)):
                if ok {
                    DispatchQueue.main.asyncAfter(deadline: .now() + 0.7) { [weak self] in
                        self?.refreshAll()
                    }
                    completion(.success(()))
                } else {
                    completion(.failure(NSError(domain: "FlameHelper", code: 1, userInfo: [NSLocalizedDescriptionKey: err ?? "重启后台服务失败"])))
                }
            case .failure(let error):
                completion(.failure(error))
            }
        }
    }

    /// 通过 Mach XPC 停止并自卸载后台服务（清理规则、移除 LaunchDaemon 与二进制）。
    func uninstallHelper(completion: @escaping @MainActor (Result<Void, Error>) -> Void) {
        Self.performXPC(.uninstallDaemon) { [weak self] result in
            guard let self else { return }
            switch result {
            case .success(let (ok, err)):
                if ok {
                    self.isHelperRunning = false
                    self.helperPID = 0
                    self.features = []
                    self.gatewayRunning = false
                    self.dhcpRunning = false
                    self.gatewayStatus = GatewayStatusPayload()
                    self.dhcpLeases = DHCPLeasesPayload()
                    self.deviceByIP = [:]
                    completion(.success(()))
                } else {
                    completion(.failure(NSError(domain: "FlameHelper", code: 2, userInfo: [NSLocalizedDescriptionKey: err ?? "卸载后台服务失败"])))
                }
            case .failure(let error):
                completion(.failure(error))
            }
        }
    }

    func applyGatewayConfig(_ config: GatewayConfigPayload) {
        guard !isApplying else { return }
        guard let data = try? Self.encoder.encode(config) else { return }
        isApplying = true
        lastActionError = nil
        AppDiagLog.log(.info, "gateway", "请求应用旁路由网关配置: enabled=\(config.enabled) iface=\(config.interfaceName) dns=\(config.dnsEnabled)")

        Self.performXPC(.applyGateway(data)) { [weak self] result in
            guard let self else { return }
            self.isApplying = false
            switch result {
            case .success(let (ok, err)):
                if ok {
                    AppDiagLog.log(.notice, "gateway", "旁路由网关配置已生效: enabled=\(config.enabled) iface=\(config.interfaceName)")
                } else {
                    AppDiagLog.log(.error, "gateway", "旁路由网关配置应用失败: \(err ?? "unknown")")
                }
                self.lastActionError = ok ? nil : (err ?? "网关配置应用失败")
                self.refreshAll()
            case .failure(let error):
                AppDiagLog.log(.error, "gateway", "旁路由网关配置 XPC 通信失败: \(error.localizedDescription)")
                self.lastActionError = "本地后台服务通信失败：\(error.localizedDescription)"
            }
        }
    }

    func stopGateway() {
        guard !isApplying else { return }
        isApplying = true
        lastActionError = nil
        AppDiagLog.log(.info, "gateway", "请求停止旁路由网关")

        Self.performXPC(.stopGateway) { [weak self] result in
            guard let self else { return }
            self.isApplying = false
            switch result {
            case .success(let (ok, err)):
                if ok {
                    AppDiagLog.log(.notice, "gateway", "旁路由网关已停止")
                } else {
                    AppDiagLog.log(.error, "gateway", "停止旁路由网关失败: \(err ?? "unknown")")
                }
                self.lastActionError = ok ? nil : (err ?? "停止网关失败")
                self.refreshAll()
            case .failure(let error):
                AppDiagLog.log(.error, "gateway", "停止旁路由网关 XPC 通信失败: \(error.localizedDescription)")
                self.lastActionError = "本地后台服务通信失败：\(error.localizedDescription)"
            }
        }
    }

    func applyDHCPConfig(_ config: DHCPConfigPayload) {
        guard !isApplying else { return }
        guard let data = try? Self.encoder.encode(config) else { return }
        isApplying = true
        lastActionError = nil
        AppDiagLog.log(.info, "dhcp", "请求应用 DHCP 配置: enabled=\(config.enabled) mode=\(config.mode.rawValue) iface=\(config.interfaceName)")

        Self.performXPC(.applyDHCP(data)) { [weak self] result in
            guard let self else { return }
            self.isApplying = false
            switch result {
            case .success(let (ok, err)):
                if ok {
                    AppDiagLog.log(.notice, "dhcp", "DHCP 服务配置已生效: enabled=\(config.enabled) mode=\(config.mode.rawValue)")
                } else {
                    AppDiagLog.log(.error, "dhcp", "DHCP 配置应用失败: \(err ?? "unknown")")
                }
                self.lastActionError = ok ? nil : (err ?? "DHCP 配置应用失败")
                self.refreshAll()
            case .failure(let error):
                AppDiagLog.log(.error, "dhcp", "DHCP 配置 XPC 通信失败: \(error.localizedDescription)")
                self.lastActionError = "本地后台服务通信失败：\(error.localizedDescription)"
            }
        }
    }

    func stopDHCP() {
        guard !isApplying else { return }
        isApplying = true
        lastActionError = nil
        AppDiagLog.log(.info, "dhcp", "请求停止 DHCP 服务")

        Self.performXPC(.stopDHCP) { [weak self] result in
            guard let self else { return }
            self.isApplying = false
            switch result {
            case .success(let (ok, err)):
                if ok {
                    AppDiagLog.log(.notice, "dhcp", "DHCP 服务已停止")
                } else {
                    AppDiagLog.log(.error, "dhcp", "停止 DHCP 服务失败: \(err ?? "unknown")")
                }
                self.lastActionError = ok ? nil : (err ?? "停止 DHCP 失败")
                self.refreshAll()
            case .failure(let error):
                AppDiagLog.log(.error, "dhcp", "停止 DHCP 服务 XPC 通信失败: \(error.localizedDescription)")
                self.lastActionError = "本地后台服务通信失败：\(error.localizedDescription)"
            }
        }
    }

    func setDevicePolicy(mac: String, allowed: Bool, staticIP: String?) {
        Self.performXPC(.setDevicePolicy(mac: mac, allowed: allowed, staticIP: staticIP)) { [weak self] result in
            guard let self else { return }
            switch result {
            case .success(let (ok, err)):
                if !ok {
                    self.lastActionError = err ?? "更新设备策略失败"
                }
                self.pollDetails()
            case .failure(let error):
                self.lastActionError = "更新设备策略失败：\(error.localizedDescription)"
            }
        }
    }

    func setDeviceAlias(mac: String, alias: String) {
        let key = mac.lowercased().trimmingCharacters(in: .whitespacesAndNewlines)
        guard !key.isEmpty else { return }
        let trimmed = alias.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty {
            deviceAliases.removeValue(forKey: key)
        } else {
            deviceAliases[key] = trimmed
        }
        UserDefaults.standard.set(deviceAliases, forKey: "flame.lan.deviceAliases")
        let snapshot = deviceByIP
        deviceByIP = snapshot
    }

    func displayName(for dev: DHCPLeaseInfo) -> String {
        if let custom = deviceAliases[dev.mac.lowercased()], !custom.isEmpty {
            return custom
        }
        if !dev.hostname.isEmpty, !dev.hostname.contains("\u{FFFD}") {
            return dev.hostname
        }
        if dev.isRouter == true {
            if let vendor = dev.vendor, !vendor.isEmpty {
                return "\(vendor) 路由器"
            }
            return "主路由器"
        }
        if let model = dev.model, !model.isEmpty {
            return model
        }
        if let vendor = dev.vendor, !vendor.isEmpty {
            return "\(vendor) 设备"
        }
        if let os = dev.osHint, !os.isEmpty {
            return "\(os) 设备"
        }
        if dev.isPrivateMAC == true {
            return "隐私地址设备"
        }
        return "未命名设备"
    }

    /// 判断源 IP 是否为非本机的局域网旁路由设备或本机虚拟网桥内的虚拟机，并返回展示名与设备图标符号。
    /// 优先级：
    /// 1. Helper DHCP 租约 / 已发现设备；
    /// 2. 本机动态探测的虚拟网桥子网（`bridge*` / `vnic*` / `vmnet*`，不依赖 Helper 或旁路由开关）；
    /// 3. 旁路由启用且源 IP 属于当前物理局域网网段时的 IP 回退。
    func resolveLANDevice(forIP ip: String?) -> (displayName: String, symbol: String, ip: String)? {
        guard let raw = ip?.trimmingCharacters(in: .whitespacesAndNewlines),
              !raw.isEmpty,
              !raw.hasPrefix("127."),
              !raw.hasPrefix("198.18."),
              !raw.hasPrefix("198.19."),
              raw != gatewayStatus.lanIP else {
            return nil
        }
        if isHelperRunning, let dev = deviceByIP[raw] {
            let name = displayName(for: dev)
            let resolvedName = (name == "未命名设备" || name == "隐私地址设备") ? raw : name
            return (resolvedName, GatewayPane.deviceSymbol(for: dev), raw)
        }
        if let vm = VirtualBridgeDetector.match(ip: raw) {
            let aliases = (UserDefaults.standard.dictionary(forKey: GatewayPane.lanProxyAliasesKey) as? [String: String]) ?? [:]
            let customAlias = aliases[raw]?.trimmingCharacters(in: .whitespacesAndNewlines)
            let name = (customAlias?.isEmpty == false) ? customAlias! : vm.displayName
            let customIcon = GatewayDeviceIconStore.shared.icon(forKey: GatewayDeviceIconStore.ipKey(raw))
            let symbol = (customIcon?.isEmpty == false) ? customIcon! : vm.symbol
            return (name, symbol, raw)
        }
        guard isHelperRunning,
              gatewayRunning,
              gatewayStatus.gatewayActive,
              !gatewayStatus.lanIP.isEmpty,
              !gatewayStatus.subnetMask.isEmpty,
              Self.isSameIPv4Subnet(raw, gatewayStatus.lanIP, mask: gatewayStatus.subnetMask) else {
            return nil
        }
        return (raw, "desktopcomputer", raw)
    }

    private static func isSameIPv4Subnet(_ ipA: String, _ ipB: String, mask: String) -> Bool {
        guard let a = VirtualBridgeDetector.parseIPv4(ipA),
              let b = VirtualBridgeDetector.parseIPv4(ipB),
              let m = VirtualBridgeDetector.parseIPv4(mask) else { return false }
        return (a & m) == (b & m)
    }

    private final class DetailBox: @unchecked Sendable {
        private let lock = NSLock()
        private var gw: GatewayStatusPayload?
        private var dhcp: DHCPLeasesPayload?
        func setGateway(_ v: GatewayStatusPayload) { lock.lock(); gw = v; lock.unlock() }
        func setDHCP(_ v: DHCPLeasesPayload) { lock.lock(); dhcp = v; lock.unlock() }
        func snapshot() -> (GatewayStatusPayload?, DHCPLeasesPayload?) {
            lock.lock(); defer { lock.unlock() }
            return (gw, dhcp)
        }
    }
}
