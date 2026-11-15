import Darwin
import Foundation
import NetworkExtension

/// 合并模式下的 EasyTier 引擎。
///
/// 内核是 Spotier 的纯 Swift `MeshEngine`（MIT，vendored 在
/// `Vendor/SpotierCore`）：身份/握手/控制面/UDP 打洞/中继/路由/加密转发都在
/// 内核里，本类只负责把它接到 SDP 的单 utun：
///
///   - OS → 内核：dispatcher 先把源地址改写成 EasyTier 的虚拟 IPv4，再
///     `receivePacket`
///   - 内核 → OS：`outboundPackets` → dispatcher 还原成内核认得的源地址
///
/// 路由（proxy CIDR / 虚拟网段）在启动后由 `running_info` 给出；本类会重新
/// prepare 并触发 networkChange，让 MergedProvider 重建 includedRoutes。
final class EasyTierEngine: TunnelEngine, @unchecked Sendable {
    let name: String
    private let deviceSeed: Data
    private let engine: MeshEngine

    private(set) var routes: [String] = []
    /// EasyTier 的虚拟地址由内核使用，不挂到 utun 上（和 TS 相同）。
    var addresses: [String] { [] }
    private(set) var dnsServers: [String] = []
    private(set) var dnsMatchDomain = ""
    private(set) var mtu = 1380
    private(set) var outboundTargets: [String] = []

    /// 本节点在 EasyTier 网络里的虚拟 IPv4；dispatcher 用它改写源地址。
    private(set) var virtualIPv4: String?
    var tunnelSourceAddress: String? { virtualIPv4 }

    private var outbound: ((Data) -> Void)?
    private var networkChange: (() -> Void)?
    private var lastConfig: [String: Any] = [:]
    private var runtimeRoutes: [String] = []
    private var inbound: AsyncStream<Data>.Continuation?
    private var tasks: [Task<Void, Never>] = []
    private var loggedDeliveries = 0

    init(name: String) {
        self.name = name
        let seed = Self.loadOrCreateDeviceSeed()
        self.deviceSeed = seed
        self.engine = MeshEngine(deviceSeed: seed)
    }

    func setNetworkChangeHandler(_ handler: @escaping () -> Void) {
        networkChange = handler
    }

    func prepare(config: [String: Any]) {
        lastConfig = config
        virtualIPv4 = Self.hostPart(config["virtualIPv4"] as? String)
            ?? Self.hostPart(config["virtual-ipv4"] as? String)
        let configuredRoutes = (config["routes"] as? [String]) ?? []
        var merged: [String] = []
        for raw in configuredRoutes + runtimeRoutes {
            if let cidr = Self.normalizedCIDR(raw), !cidr.contains(":") {
                merged.append(cidr)
            }
        }
        if let cidr = Self.normalizedCIDR(config["virtualIPv4"] as? String ?? ""),
           !cidr.contains(":") {
            merged.append(cidr)
        }
        let magicDNS = config["magicDNS"] as? Bool ?? false
        if magicDNS {
            merged.append("100.100.100.101/32")
        }
        var seen = Set<String>()
        routes = merged.filter { seen.insert($0).inserted }.sorted()
        dnsServers = magicDNS ? ["100.100.100.101"] : []
        dnsMatchDomain = (config["magicDNSZone"] as? String) ?? "et.net"
        if let value = config["mtu"] as? Int {
            mtu = min(max(value, 576), 9000)
        }
    }

    func start(config: [String: Any], completion: @escaping (Error?) -> Void) {
        prepare(config: config)
        guard let configuration = makeConfiguration(config) else {
            completion(EasyTierEngineError.missingConfiguration)
            return
        }
        let finish = EasyTierCompletion(completion)
        let (stream, continuation) = AsyncStream.makeStream(of: Data.self)
        inbound = continuation
        tasks.append(Task { [weak self] in
            for await packet in stream {
                guard let self else { return }
                await self.engine.receivePacket(Self.packet(from: packet))
            }
        })
        let outboundStream = engine.outboundPackets
        tasks.append(Task { [weak self] in
            for await packet in outboundStream {
                self?.outbound?(packet.data)
            }
        })
        tasks.append(Task { [weak self] in
            guard let self else { return }
            do {
                try await self.engine.start(configuration: configuration)
                let previous = self.routes
                self.refreshFromRunningInfo()
                if self.routes != previous {
                    self.networkChange?()
                }
                finish.closure(nil)
            } catch {
                finish.closure(error)
            }
        })
    }

    /// ET 的延迟用内核 `running_info` 里各 peer 连接的 `latency_us`
    /// （即 EasyTier 自己的路径延迟）。和 WG/TS 一样，只有内核知道这个数。
    func probeLatency(completion: @escaping (Double?) -> Void) {
        guard let data = engine.runningInfoData(),
              let snapshot = try? JSONDecoder().decode(RunningInfoSnapshot.self, from: data),
              let us = snapshot.peers
                  .flatMap({ $0.connections })
                  .compactMap({ $0.stats?.latencyUs })
                  .filter({ $0 > 0 })
                  .min()
        else { completion(nil); return }
        completion(Double(us) / 1_000_000)
    }

    func stop() {
        inbound?.finish()
        inbound = nil
        for task in tasks { task.cancel() }
        tasks.removeAll()
        let engine = self.engine
        Task { await engine.stop() }
    }

    func deliver(_ packet: Data, domain: String?, policy: String?) {
        inbound?.yield(packet)
        loggedDeliveries &+= 1
        if loggedDeliveries <= 8 || loggedDeliveries % 2000 == 0 {
            Diag.log("easytier", "deliver #\(loggedDeliveries) \(packet.count)B")
        }
    }

    func onOutbound(_ handler: @escaping (Data) -> Void) {
        outbound = handler
    }

    func health() -> Bool? {
        engine.status == .running
    }

    func handleMessage(_ message: Data, completion: @escaping (Data?) -> Void) {
        let command = String(data: message, encoding: .utf8)?
            .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        switch command {
        case "status":
            completion(engine.runningInfoData())
        default:
            completion(nil)
        }
    }

    func logStatus(_ reason: String) {
        guard let data = engine.runningInfoData(),
              let text = String(data: data, encoding: .utf8) else { return }
        Diag.log("easytier", "\(reason) \(text)")
    }

    // MARK: - 内核配置

    private func makeConfiguration(_ config: [String: Any]) -> MeshEngineConfiguration? {
        let networkName = (config["networkName"] as? String)
            ?? (config["network-name"] as? String) ?? ""
        let networkSecret = (config["networkSecret"] as? String)
            ?? (config["network-secret"] as? String) ?? ""
        guard !networkName.isEmpty, !networkSecret.isEmpty else { return nil }

        var virtualIPv4 = (config["virtualIPv4"] as? String) ?? (config["virtual-ipv4"] as? String)
        if virtualIPv4 == nil {
            virtualIPv4 = Self.defaultVirtualIPv4(seed: networkName + networkSecret,
                                                  deviceSeed: deviceSeed)
        }
        var listeners = (config["listeners"] as? [String]) ?? []
        if listeners.isEmpty { listeners = ["udp://0.0.0.0:0"] }

        return MeshEngineConfiguration(
            networkName: networkName,
            networkSecret: networkSecret,
            instanceName: (config["instanceName"] as? String) ?? (config["instance-name"] as? String),
            virtualIPv4: virtualIPv4,
            virtualIPv6: (config["virtualIPv6"] as? String) ?? (config["virtual-ipv6"] as? String),
            peers: (config["peers"] as? [String]) ?? [],
            listeners: listeners,
            mappedListeners: (config["mappedListeners"] as? [String]) ?? (config["mapped-listeners"] as? [String]) ?? [],
            advertisedRoutes: (config["advertisedRoutes"] as? [String]) ?? (config["advertised-routes"] as? [String]) ?? [],
            exitNodes: (config["exitNodes"] as? [String]) ?? (config["exit-nodes"] as? [String]) ?? [],
            enableExitNode: Self.bool(config, "enableExitNode", "enable-exit-node"),
            mtu: (config["mtu"] as? Int) ?? 1380,
            disableP2P: Self.bool(config, "disableP2P", "disable-p2p"),
            p2pOnly: Self.bool(config, "p2pOnly", "p2p-only"),
            disableUDPHolePunching: Self.bool(config, "disableUDPHolePunching", "disable-udp-hole-punching"),
            magicDNS: Self.bool(config, "magicDNS", "magic-dns"),
            magicDNSZone: (config["magicDNSZone"] as? String) ?? (config["magic-dns-zone"] as? String) ?? "et.net"
        )
    }

    /// 启动后从 `running_info` 更新虚拟地址与 proxy CIDR。
    private func refreshFromRunningInfo() {
        guard let data = engine.runningInfoData(),
              let snapshot = try? JSONDecoder().decode(RunningInfoSnapshot.self, from: data) else {
            return
        }
        var discovered: [String] = []
        if let ipv4 = snapshot.myNodeInfo?.virtualIPv4 {
            let address = Self.ipv4String(ipv4.address)
            virtualIPv4 = address
            discovered.append("\(address)/\(ipv4.networkLength)")
        }
        for route in snapshot.routes {
            for cidr in route.proxyCIDRs where !cidr.contains(":") {
                if let normalized = Self.normalizedCIDR(cidr) {
                    discovered.append(normalized)
                }
            }
        }
        runtimeRoutes = discovered
        prepare(config: lastConfig)
    }

    // MARK: - 工具

    private static func packet(from data: Data) -> PacketTunnelPacket {
        let version = (data.first ?? 0) >> 4
        return PacketTunnelPacket(data: data, protocolFamily: version == 6 ? AF_INET6 : AF_INET)
    }

    private static func bool(_ config: [String: Any], _ camel: String, _ hyphen: String) -> Bool {
        if let value = config[camel] as? Bool { return value }
        if let value = config[hyphen] as? Bool { return value }
        if let value = config[camel] as? String { return value.lowercased() == "true" }
        if let value = config[hyphen] as? String { return value.lowercased() == "true" }
        return false
    }

    private static func ipv4String(_ value: RunningInfoSnapshot.IPv4Address) -> String {
        let raw = value.addr
        return "\((raw >> 24) & 0xff).\((raw >> 16) & 0xff).\((raw >> 8) & 0xff).\(raw & 0xff)"
    }

    private static func loadOrCreateDeviceSeed() -> Data {
        let fm = FileManager.default
        let base = fm.containerURL(
            forSecurityApplicationGroupIdentifier: "KLU8GF65GP.com.alick.sdp-proxy")
            ?? URL(fileURLWithPath: NSTemporaryDirectory(), isDirectory: true)
        let directory = base.appendingPathComponent("easytier", isDirectory: true)
        try? fm.createDirectory(at: directory, withIntermediateDirectories: true,
                                attributes: [.posixPermissions: 0o700])
        if let seed = try? DeviceSeedStore(directoryURL: directory).loadOrCreate(),
           !seed.isEmpty {
            return seed
        }
        return Data((0..<32).map { _ in UInt8.random(in: 0...255) })
    }

    private static func hostPart(_ value: String?) -> String? {
        guard let value, !value.isEmpty else { return nil }
        return value.split(separator: "/").first.map(String.init)
    }

    private static func normalizedCIDR(_ raw: String) -> String? {
        let text = raw.trimmingCharacters(in: .whitespaces)
        guard !text.isEmpty else { return nil }
        if text.contains("/") { return text }
        if text.contains(":") { return "\(text)/128" }
        return "\(text)/32"
    }

    /// 没有配置虚拟 IPv4 时给一个稳定的私网地址，保证源地址改写出一个合法值。
    /// 同一个 network name/secret 在同一个设备上会得到同一个地址。
    private static func defaultVirtualIPv4(seed: String, deviceSeed: Data) -> String {
        var hash: UInt32 = 2166136261
        for byte in seed.utf8 {
            hash ^= UInt32(byte)
            hash = hash &* 16777619
        }
        for byte in deviceSeed {
            hash ^= UInt32(byte)
            hash = hash &* 16777619
        }
        let third = UInt8((hash >> 16) & 0xff)
        let fourth = UInt8((hash >> 8) & 0xff) | 1
        return "10.144.\(third).\(fourth)/24"
    }

    enum EasyTierEngineError: LocalizedError {
        case missingConfiguration
        var errorDescription: String? {
            "EasyTier 节点缺少 network-name / network-secret"
        }
    }
}


/// Task 的 sending 闭包不能直接捕获非 Sendable 的 completion；用盒子转一手。
private final class EasyTierCompletion: @unchecked Sendable {
    let closure: (Error?) -> Void
    init(_ closure: @escaping (Error?) -> Void) { self.closure = closure }
}
