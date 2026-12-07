import Foundation
import Darwin
import CryptoKit
import FlameShared

final class HelperDaemon: HelperControlHandler, @unchecked Sendable {
    private let attribution = ProcessAttributionService()
    private let gateway = GatewayController()
    private let lanDNS = LANDnsForwarder()
    private let discovery = LANDeviceDiscoveryService()
    private lazy var dhcp = DHCPServer(discovery: discovery)
    private let watchdog = GatewayWatchdog()
    private var httpServer: LocalHTTPServer?
    private var xpcServer: XPCServer?
    private let sigQueue = DispatchQueue(label: "com.alick.flame.helper.signals")
    private var signalSources: [DispatchSourceSignal] = []
    private let shutdownLock = NSLock()
    private var hasShutDown = false
    private let selfBinaryHash: String? = {
        guard let path = Bundle.main.executablePath ?? ProcessInfo.processInfo.arguments.first,
              let data = try? Data(contentsOf: URL(fileURLWithPath: path), options: .mappedIfSafe) else {
            return nil
        }
        return SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }()

    func start() {
        signal(SIGPIPE, SIG_IGN)
        attribution.start()
        discovery.start()

        gateway.onNetworkChanged = { [weak self] activeNet in
            guard let self else { return }
            self.syncDNSWithGateway(activeNet: activeNet)
            self.dhcp.refreshForNetworkChange(gatewayNet: activeNet)
        }

        watchdog.onStateChanged = { [weak self] wdState in
            guard let self else { return }
            let iface = self.gateway.currentActiveNetwork()?.interfaceName
            let upstreams = GatewayController.readPhysicalUpstreamDNS(forInterface: iface)
            self.lanDNS.setDegraded(wdState.shouldDegrade, directUpstreams: upstreams)
            self.dhcp.setPaused(wdState.shouldDegrade)
        }
        watchdog.start()

        let http = LocalHTTPServer(handlers: .init(
            mappingJSON: { [weak self] in
                self?.attribution.mappingJSON() ?? Data("{}".utf8)
            },
            statusJSON: { [weak self] in
                self?.buildStatusJSON() ?? Data("{}".utf8)
            },
            gatewayStatusJSON: { [weak self] in
                self?.buildGatewayStatusJSON() ?? Data("{}".utf8)
            },
            dhcpLeasesJSON: { [weak self] in
                self?.buildDHCPLeasesJSON() ?? Data("{}".utf8)
            }
        ))
        guard http.start() else {
            fputs("FlameHelper: failed to start HTTP server on 127.0.0.1:\(FlameHelperConstants.httpPort)\n", stderr)
            exit(1)
        }
        self.httpServer = http

        let xpc = XPCServer(handler: self)
        xpc.start()
        self.xpcServer = xpc

        restorePersistedServicesAsync()
    }

    /// 在 nonisolated 类方法内注册信号处理器，避免 Swift 6 顶层代码的隐式 @MainActor 隔离
    /// 导致后台 `sigQueue` 收到 SIGTERM/SIGINT 时触发 `_swift_task_checkIsolatedSwift` (SIGTRAP)。
    func installSignalHandlers() {
        signal(SIGTERM, SIG_IGN)
        signal(SIGINT, SIG_IGN)
        var sources: [DispatchSourceSignal] = []
        for sig in [SIGTERM, SIGINT] {
            let source = DispatchSource.makeSignalSource(signal: sig, queue: sigQueue)
            source.setEventHandler { [weak self] in
                self?.shutdown()
                exit(0)
            }
            source.resume()
            sources.append(source)
        }
        signalSources = sources
    }

    func shutdown() {
        shutdownLock.lock()
        if hasShutDown {
            shutdownLock.unlock()
            return
        }
        hasShutDown = true
        shutdownLock.unlock()
        // 严格按顺序清理：先停入口（XPC/HTTP）→ 停看门狗 → 同步落盘并停 DHCP → 停 :53 DNS → 清空 pf Anchor + 释放 pfctl token → 恢复 sysctl 原始值 → 停归属扫描
        xpcServer?.stop()
        httpServer?.stop()
        watchdog.stop()
        dhcp.stop(syncPersist: true)
        lanDNS.stop()
        _ = gateway.stop()
        discovery.stop()
        attribution.stop()
    }

    private func syncDNSWithGateway(activeNet: GatewayController.ActiveNetwork?) {
        let cfg = gateway.currentConfig()
        guard let activeNet, cfg.enabled, cfg.dnsEnabled else {
            lanDNS.stop()
            return
        }
        let wd = watchdog.currentState()
        let upstreams = GatewayController.readPhysicalUpstreamDNS(forInterface: activeNet.interfaceName)
        _ = lanDNS.start(bindIP: activeNet.lanIP, directUpstreams: upstreams, degraded: wd.shouldDegrade)
    }

    private func buildStatusJSON() -> Data {
        let payload = HelperStatusPayload(
            version: FlameHelperConstants.helperBuildVersion,
            pid: getpid(),
            features: ["attribution", "gateway", "dhcp"],
            gatewayRunning: gateway.isGatewayActive,
            dhcpRunning: dhcp.running,
            binaryHash: selfBinaryHash
        )
        return (try? JSONEncoder().encode(payload)) ?? Data("{}".utf8)
    }

    private func buildGatewayStatusJSON() -> Data {
        let wd = watchdog.currentState()
        let payload = gateway.statusPayload(
            dnsActive: lanDNS.isRunning,
            neHealthy: wd.neHealthy,
            degradedToDirect: lanDNS.isDegraded
        )
        return (try? JSONEncoder().encode(payload)) ?? Data("{}".utf8)
    }

    private func buildDHCPLeasesJSON() -> Data {
        let payload = dhcp.leasesPayload()
        return (try? JSONEncoder().encode(payload)) ?? Data("{}".utf8)
    }

    private let configLock = NSLock()
    private static let runtimeConfigPath = "/Library/Application Support/Flame/gateway-config.json"

    private struct PersistedRuntimeConfig: Codable, Equatable {
        var gateway: GatewayConfigPayload?
        var dhcp: DHCPConfigPayload?
    }

    private func loadPersistedRuntimeConfig() -> PersistedRuntimeConfig {
        let url = URL(fileURLWithPath: Self.runtimeConfigPath)
        guard let data = try? Data(contentsOf: url),
              let cfg = try? JSONDecoder().decode(PersistedRuntimeConfig.self, from: data) else {
            return PersistedRuntimeConfig()
        }
        return cfg
    }

    private func mutatePersistedRuntimeConfig(_ mutate: (inout PersistedRuntimeConfig) -> Void) {
        configLock.lock()
        defer { configLock.unlock() }
        var state = loadPersistedRuntimeConfig()
        mutate(&state)
        let url = URL(fileURLWithPath: Self.runtimeConfigPath)
        let dir = url.deletingLastPathComponent()
        try? FileManager.default.createDirectory(
            at: dir,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o755]
        )
        let enc = JSONEncoder()
        enc.outputFormatting = [.prettyPrinted, .sortedKeys]
        if let data = try? enc.encode(state) {
            try? data.write(to: url, options: .atomic)
            try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: Self.runtimeConfigPath)
        }
    }

    private func restorePersistedServicesAsync() {
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self else { return }
            self.configLock.lock()
            let saved = self.loadPersistedRuntimeConfig()
            self.configLock.unlock()

            if let gwCfg = saved.gateway, gwCfg.enabled {
                let (ok, err) = self.gateway.applyConfig(gwCfg)
                if ok {
                    self.syncDNSWithGateway(activeNet: self.gateway.currentActiveNetwork())
                } else {
                    fputs("FlameHelper: restore gateway failed: \(err ?? "unknown")\n", stderr)
                }
            }
            if let dhcpCfg = saved.dhcp, dhcpCfg.enabled, self.gateway.isGatewayActive {
                let (ok, err) = self.dhcp.applyConfig(dhcpCfg, gatewayNet: self.gateway.currentActiveNetwork())
                if !ok {
                    fputs("FlameHelper: restore DHCP failed: \(err ?? "unknown")\n", stderr)
                }
            }
        }
    }

    // MARK: - HelperControlHandler

    func wakeUp() -> (Bool, String?) {
        (true, nil)
    }

    func shutdownDaemon() -> (Bool, String?) {
        // 先返回 XPC 应答，再异步有序清理（保留持久化开关配置）并以 exit(0) 正常退出，
        // 配合 plist 中 KeepAlive.SuccessfulExit = false，launchd 不会自动重启它。
        DispatchQueue.global(qos: .userInitiated).asyncAfter(deadline: .now() + 0.1) { [weak self] in
            self?.shutdown()
            exit(0)
        }
        return (true, nil)
    }

    func restartDaemon() -> (Bool, String?) {
        // 先返回 XPC 应答，再异步有序清理并以非零退出码退出（EX_TEMPFAIL = 75），
        // 配合 plist 中 KeepAlive.SuccessfulExit = false，launchd 会立刻拉起新进程。
        DispatchQueue.global(qos: .userInitiated).asyncAfter(deadline: .now() + 0.1) { [weak self] in
            self?.shutdown()
            exit(75)
        }
        return (true, nil)
    }

    func uninstallDaemon() -> (Bool, String?) {
        // 先返回 XPC 应答，再清理网络规则、删除 LaunchDaemon plist 与二进制，并调用 launchctl bootout 自卸载。
        DispatchQueue.global(qos: .userInitiated).asyncAfter(deadline: .now() + 0.1) { [weak self] in
            self?.shutdown()
            let fm = FileManager.default
            let plistPath = "/Library/LaunchDaemons/\(FlameHelperConstants.launchDaemonLabel).plist"
            let binPath = "/Library/Application Support/Flame/FlameHelper"
            try? fm.removeItem(atPath: plistPath)
            try? fm.removeItem(atPath: binPath)
            try? fm.removeItem(atPath: Self.runtimeConfigPath)

            let proc = Process()
            proc.executableURL = URL(fileURLWithPath: "/bin/launchctl")
            proc.arguments = ["bootout", "system/\(FlameHelperConstants.launchDaemonLabel)"]
            try? proc.run()
            exit(0)
        }
        return (true, nil)
    }

    func applyGatewayConfig(_ configData: Data) -> (Bool, String?) {
        guard let cfg = try? JSONDecoder().decode(GatewayConfigPayload.self, from: configData) else {
            return (false, "网关配置格式无效")
        }
        if !cfg.enabled {
            return stopGateway()
        }
        let (ok, err) = gateway.applyConfig(cfg)
        if ok {
            syncDNSWithGateway(activeNet: gateway.currentActiveNetwork())
            mutatePersistedRuntimeConfig { $0.gateway = cfg }
        } else {
            lanDNS.stop()
        }
        return (ok, err)
    }

    func stopGateway() -> (Bool, String?) {
        dhcp.stop(syncPersist: true)
        lanDNS.stop()
        let res = gateway.stop()
        mutatePersistedRuntimeConfig {
            if var gw = $0.gateway { gw.enabled = false; $0.gateway = gw }
            if var d = $0.dhcp { d.enabled = false; $0.dhcp = d }
        }
        return res
    }

    func applyDHCPConfig(_ configData: Data) -> (Bool, String?) {
        guard let cfg = try? JSONDecoder().decode(DHCPConfigPayload.self, from: configData) else {
            return (false, "DHCP 配置格式无效")
        }
        let res = dhcp.applyConfig(cfg, gatewayNet: gateway.currentActiveNetwork())
        if res.0 {
            mutatePersistedRuntimeConfig { $0.dhcp = cfg }
        }
        return res
    }

    func stopDHCP() -> (Bool, String?) {
        dhcp.stop(syncPersist: true)
        mutatePersistedRuntimeConfig {
            if var d = $0.dhcp { d.enabled = false; $0.dhcp = d }
        }
        return (true, nil)
    }

    func setDevicePolicy(mac: String, allowed: Bool, staticIP: String?) -> (Bool, String?) {
        dhcp.setDevicePolicy(mac: mac, allowed: allowed, staticIP: staticIP)
    }

    func rescanDevices() -> (Bool, String?) {
        dhcp.triggerRescan(gatewayNet: gateway.currentActiveNetwork())
        return (true, nil)
    }
}

let daemon = HelperDaemon()
daemon.start()
daemon.installSignalHandlers()

dispatchMain()
