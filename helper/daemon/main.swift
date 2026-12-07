import Foundation
import Darwin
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
    }

    func shutdown() {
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
            version: 2,
            pid: getpid(),
            features: ["attribution", "gateway", "dhcp"],
            gatewayRunning: gateway.isGatewayActive,
            dhcpRunning: dhcp.running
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

    // MARK: - HelperControlHandler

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
        } else {
            lanDNS.stop()
        }
        return (ok, err)
    }

    func stopGateway() -> (Bool, String?) {
        dhcp.stop(syncPersist: true)
        lanDNS.stop()
        return gateway.stop()
    }

    func applyDHCPConfig(_ configData: Data) -> (Bool, String?) {
        guard let cfg = try? JSONDecoder().decode(DHCPConfigPayload.self, from: configData) else {
            return (false, "DHCP 配置格式无效")
        }
        return dhcp.applyConfig(cfg, gatewayNet: gateway.currentActiveNetwork())
    }

    func stopDHCP() -> (Bool, String?) {
        dhcp.stop(syncPersist: true)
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

let sigQueue = DispatchQueue(label: "com.alick.flame.helper.signals")
signal(SIGTERM, SIG_IGN)
signal(SIGINT, SIG_IGN)

let termSource = DispatchSource.makeSignalSource(signal: SIGTERM, queue: sigQueue)
termSource.setEventHandler {
    daemon.shutdown()
    exit(0)
}
termSource.resume()

let intSource = DispatchSource.makeSignalSource(signal: SIGINT, queue: sigQueue)
intSource.setEventHandler {
    daemon.shutdown()
    exit(0)
}
intSource.resume()

dispatchMain()
