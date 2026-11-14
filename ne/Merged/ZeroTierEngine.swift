import Foundation
import NetworkExtension

/// 合并模式下的 ZeroTier 引擎。
///
/// 底层是 `ZeroTierRuntime`（MPL-2.0 的 `zerotier-go` + `iplink`），数据面只搬
/// 裸 IP 包。ZeroTier 是透传型三层引擎（不终结连接），和 WireGuard 一样需要
/// 分类器做双向源地址改写：
///
///   - OS → 引擎：源 198.19.0.1 → 本节点 managed IPv4
///   - 引擎 → OS：目的 managed IPv4 → 198.19.0.1
///
/// 路由（ZeroTier 控制面下发的 managed routes）在 `start()` 后才会到达；
/// 这时 `refreshFromStatus()` 会重新 `prepare` 并通过 `networkChange` 让
/// MergedProvider 重建设置，把真实网段写进 includedRoutes。
final class ZeroTierEngine: TunnelEngine {
    let name: String
    private let transport: ZeroTierTransport

    private(set) var routes: [String] = []
    /// ZeroTier 的 managed 地址由协议内部使用，不挂到 utun 上（与 TS 相同）。
    var addresses: [String] { [] }
    private(set) var dnsServers: [String] = []
    private(set) var dnsMatchDomain = ""
    private(set) var mtu = 1280
    private(set) var outboundTargets: [String] = []

    /// 本节点 managed IPv4（点分十进制）；分类器用它改写源地址。
    private(set) var managedIPv4: String?
    var tunnelSourceAddress: String? { managedIPv4 }

    private var outbound: ((Data) -> Void)?
    private var networkChange: (() -> Void)?
    private var lastConfig: [String: Any] = [:]
    private let lock = NSLock()
    private var delivered = 0

    init(name: String, transport: ZeroTierTransport) {
        self.name = name
        self.transport = transport
    }

    func setNetworkChangeHandler(_ handler: @escaping () -> Void) {
        networkChange = handler
    }

    /// 只算路由 / 地址 / DNS / MTU。未启动时只能拿到配置里写的 routes；
    /// 真正的 managed routes 在 `start()` 后由 `refreshFromStatus()` 补上。
    func prepare(config: [String: Any]) {
        lastConfig = config
        let status = statusDict()
        let configRoutes = (config["routes"] as? [String]) ?? []
        let statusRoutes = (status["routes"] as? [String]) ?? []
        let assigned = (status["assigned"] as? [String]) ?? []

        var merged: [String] = []
        for raw in configRoutes + statusRoutes {
            // 状态里的路由格式是 "10.0.0.0/24 via 10.0.0.1"，只取前缀
            let prefix = raw.split(separator: " ").first.map(String.init) ?? raw
            guard prefix.contains("/"), !prefix.contains(":") else { continue }
            if !merged.contains(prefix) { merged.append(prefix) }
        }
        if let cidr = assigned.first(where: { !$0.contains(":") }) {
            managedIPv4 = cidr.split(separator: "/").first.map(String.init)
            if !merged.contains(cidr) { merged.append(cidr) }
        } else {
            managedIPv4 = nil
        }
        routes = merged.sorted()

        let configuredDNS = (config["dns"] as? [String])?.filter { !$0.contains(":") } ?? []
        let statusDNS = (status["dns"] as? [String])?.filter { !$0.contains(":") } ?? []
        dnsServers = configuredDNS.isEmpty ? statusDNS : configuredDNS
        dnsMatchDomain = (config["dnsDomain"] as? String)
            ?? (status["dnsDomain"] as? String) ?? ""
        if let value = config["mtu"] as? Int, value >= 576 {
            mtu = min(value, 1280)
        } else if let value = status["mtu"] as? Int, value >= 576 {
            mtu = min(value, 1280)
        } else {
            mtu = 1280
        }
    }

    func start(config: [String: Any], completion: @escaping (Error?) -> Void) {
        prepare(config: config)
        guard let network = (config["network"] as? String), !network.isEmpty else {
            completion(ZeroTierEngineError.missingNetwork)
            return
        }
        var bridge: [String: Any] = [
            "network": network,
            "stateDir": (config["stateDir"] as? String) ?? Self.stateDirectory(network: network),
        ]
        if let value = config["identitySecret"] as? String, !value.isEmpty {
            bridge["identitySecret"] = value
        }
        if let value = config["planetPath"] as? String, !value.isEmpty {
            bridge["planetPath"] = value
        }
        if let value = config["primaryPort"] as? Int, value > 0 {
            bridge["primaryPort"] = value
        }
        if let value = config["tcpFallback"] as? Bool {
            bridge["tcpFallback"] = value
        }
        try? FileManager.default.createDirectory(
            atPath: bridge["stateDir"] as! String,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700])

        transport.start(configuration: bridge, packetHandler: { [weak self] packet in
            self?.outbound?(packet)
        }, completion: { [weak self] error in
            guard let self else { completion(error); return }
            if error == nil {
                self.refreshFromStatus()
            }
            completion(error)
        })
    }

    /// 启动后控制面下发 managed 地址/路由，重新 prepare 并通知重建网络设置。
    private func refreshFromStatus() {
        let previous = routes
        prepare(config: lastConfig)
        Diag.log("zerotier", "状态刷新 地址=\(managedIPv4 ?? "-") routes=\(routes.joined(separator: ","))")
        if routes != previous {
            networkChange?()
        }
    }

    func stop() {
        transport.stop()
    }

    func deliver(_ packet: Data, domain: String?, policy: String?) {
        if let error = transport.deliverInboundPacket(packet) {
            delivered &+= 1
            if delivered <= 8 || delivered % 500 == 0 {
                Diag.log("zerotier", "投递失败 #\(delivered): \(error.localizedDescription)")
            }
            return
        }
        delivered &+= 1
        if delivered <= 8 || delivered % 2000 == 0 {
            Diag.log("zerotier", "deliver #\(delivered) \(packet.count)B")
        }
    }

    func onOutbound(_ handler: @escaping (Data) -> Void) {
        outbound = handler
    }

    func health() -> Bool? {
        statusDict()["online"] as? Bool
    }

    func probeLatency(completion: @escaping (Double?) -> Void) {
        completion(nil)
    }

    func handleMessage(_ message: Data, completion: @escaping (Data?) -> Void) {
        let command = String(data: message, encoding: .utf8)?
            .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        switch command {
        case "status":
            completion(transport.statusJSON())
        default:
            completion(nil)
        }
    }

    func logStatus(_ reason: String) {
        guard let data = transport.statusJSON(),
              let text = String(data: data, encoding: .utf8) else { return }
        Diag.log("zerotier", "\(reason) \(text)")
    }

    private func statusDict() -> [String: Any] {
        guard let data = transport.statusJSON(),
              let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return [:]
        }
        return object
    }

    /// 每个网络一个状态目录，identity 持久化在 app group 容器里。
    private static func stateDirectory(network: String) -> String {
        let fm = FileManager.default
        let base = fm.containerURL(
            forSecurityApplicationGroupIdentifier: "KLU8GF65GP.com.alick.sdp-proxy")
            ?? URL(fileURLWithPath: NSTemporaryDirectory(), isDirectory: true)
        let dir = base.appendingPathComponent("zerotier", isDirectory: true)
            .appendingPathComponent(network, isDirectory: true)
        try? fm.createDirectory(at: dir, withIntermediateDirectories: true,
                                attributes: [.posixPermissions: 0o700])
        return dir.path
    }

    enum ZeroTierEngineError: LocalizedError {
        case missingNetwork
        var errorDescription: String? { "ZeroTier 节点缺少 network（网络 ID）" }
    }
}
