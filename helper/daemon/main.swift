import Foundation
import Darwin
import FlameShared

final class HelperDaemon: HelperControlHandler, @unchecked Sendable {
    private let attribution = ProcessAttributionService()
    private var httpServer: LocalHTTPServer?
    private var xpcServer: XPCServer?
    private let encoder = JSONEncoder()

    func start() {
        signal(SIGPIPE, SIG_IGN)
        attribution.start()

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
        xpcServer?.stop()
        httpServer?.stop()
        attribution.stop()
    }

    private func buildStatusJSON() -> Data {
        let payload = HelperStatusPayload(
            version: 2,
            pid: getpid(),
            features: ["attribution"],
            gatewayRunning: false,
            dhcpRunning: false
        )
        return (try? encoder.encode(payload)) ?? Data("{}".utf8)
    }

    private func buildGatewayStatusJSON() -> Data {
        let payload = GatewayStatusPayload()
        return (try? encoder.encode(payload)) ?? Data("{}".utf8)
    }

    private func buildDHCPLeasesJSON() -> Data {
        let payload = DHCPLeasesPayload()
        return (try? encoder.encode(payload)) ?? Data("{}".utf8)
    }

    // MARK: - HelperControlHandler (Phase 0 skeleton)

    func applyGatewayConfig(_ configData: Data) -> (Bool, String?) {
        (false, "网关模块尚未启用")
    }

    func stopGateway() -> (Bool, String?) {
        (true, nil)
    }

    func applyDHCPConfig(_ configData: Data) -> (Bool, String?) {
        (false, "DHCP 模块尚未启用")
    }

    func stopDHCP() -> (Bool, String?) {
        (true, nil)
    }

    func setDevicePolicy(mac: String, allowed: Bool, staticIP: String?) -> (Bool, String?) {
        (false, "DHCP 模块尚未启用")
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
