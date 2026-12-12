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
///
/// 数据面默认走统一四层引擎（协议栈终结）；仅 macOS 的 `l3-passthrough`
/// 开启时恢复原生透传（iOS 编译期恒四层，见 `prepare` 内守卫）。
final class ZeroTierEngine: TunnelEngine, TunnelStreamDialerSource {
    let name: String
    private let transport: ZeroTierTransport

    private(set) var routes: [String] = []
    /// ZeroTier 的 managed 地址由协议内部使用，不挂到 utun 上（与 TS 相同）。
    var addresses: [String] { [] }
    private(set) var dnsServers: [String] = []
    private(set) var dnsMatchDomain = ""
    private(set) var mtu = 1280
    private(set) var outboundTargets: [String] = []

    /// 已配置的 orbit（mihomo 语义：world 是 16 位十六进制 moon ID，
    /// seed 是 10 位十六进制 node ID），交给 Go 桥在 Join 网络前登记。
    private(set) var orbits: [[String: String]] = []

    /// 本节点 managed IPv4（点分十进制）；分类器用它改写源地址。
    private(set) var managedIPv4: String?
    var tunnelSourceAddress: String? { lock.withLock { managedIPv4 } }

    /// 四层模式（默认）或 L3 直通模式（仅 macOS `l3-passthrough=true`）。
    /// `prepare` 按当前配置刷新，路由表/注册/数据面闭包均动态读取。
    private var l4Mode = true
    var operatesAsL4Tunnel: Bool { lock.withLock { l4Mode } }
    /// `allow-inbound`：对端入站转本机服务（四层模式生效）。
    private var allowInbound = false
    private let stackSlot = TunnelStackSlot()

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
        let status = statusDict()
        let configRoutes = (config["routes"] as? [String]) ?? []
        let statusRoutes = (status["routes"] as? [String]) ?? []
        let assigned = (status["assigned"] as? [String]) ?? []

        let allowManaged = (config["allowManaged"] as? Bool) ?? true
        let allowGlobal = (config["allowGlobal"] as? Bool) ?? false
        let allowDefault = (config["allowDefault"] as? Bool) ?? false
        let allowDNS = (config["allowDNS"] as? Bool) ?? true

        var merged: [String] = []
        for raw in configRoutes {
            let prefix = raw.split(separator: " ").first.map(String.init) ?? raw
            guard prefix.contains("/"), !prefix.contains(":") else { continue }
            if !merged.contains(prefix) { merged.append(prefix) }
        }
        if allowManaged {
            for raw in statusRoutes {
                // 状态里的路由格式是 "10.0.0.0/24 via 10.0.0.1"，只取前缀
                let prefix = raw.split(separator: " ").first.map(String.init) ?? raw
                guard prefix.contains("/"), !prefix.contains(":") else { continue }
                if prefix == "0.0.0.0/0" {
                    guard allowDefault else { continue }
                } else if !Self.isPrivateIPv4Prefix(prefix) {
                    guard allowGlobal else { continue }
                }
                if !merged.contains(prefix) { merged.append(prefix) }
            }
        }
        let nextManaged: String?
        if allowManaged, let cidr = assigned.first(where: { !$0.contains(":") }) {
            nextManaged = cidr.split(separator: "/").first.map(String.init)
            if !merged.contains(cidr) { merged.append(cidr) }
        } else {
            nextManaged = nil
        }
        let configuredDNS = ((config["dns"] as? [String]) ?? []).compactMap(Self.ipv4DNSAddress)
        let statusDNS = allowDNS ? ((status["dns"] as? [String]) ?? []).compactMap(Self.ipv4DNSAddress) : []
        let nextDNS = configuredDNS.isEmpty ? statusDNS : configuredDNS
        let nextDNSDomain = (config["dnsDomain"] as? String)
            ?? (allowDNS ? (status["dnsDomain"] as? String) : nil) ?? ""
        let nextMTU: Int
        if let value = config["mtu"] as? Int, value >= 576 {
            nextMTU = min(value, 1280)
        } else if let value = status["mtu"] as? Int, value >= 576 {
            nextMTU = min(value, 1280)
        } else {
            nextMTU = 1280
        }
        var nextOutbound = (status["rootEndpoints"] as? [String]) ?? []
        if nextOutbound.isEmpty, let planet = try? ZTWorld.defaultPlanet() {
            for r in planet.roots {
                for ep in r.endpoints {
                    let s = ep.description
                    if !nextOutbound.contains(s) { nextOutbound.append(s) }
                }
            }
        }

        let passthrough: Bool = {
            #if os(iOS)
            return false
            #else
            if let b = config["l3Passthrough"] as? Bool { return b }
            if let b = config["l3-passthrough"] as? Bool { return b }
            if let s = (config["l3Passthrough"] as? String)
                ?? (config["l3-passthrough"] as? String) {
                return ["true", "1", "yes", "on"].contains(s.lowercased())
            }
            return false
            #endif
        }()
        let newAllowInbound: Bool = {
            if let b = config["allowInbound"] as? Bool { return b }
            if let b = config["allow-inbound"] as? Bool { return b }
            if let s = (config["allowInbound"] as? String)
                ?? (config["allow-inbound"] as? String) {
                return ["true", "1", "yes", "on"].contains(s.lowercased())
            }
            return false
        }()

        lock.lock()
        lastConfig = config
        l4Mode = !passthrough
        allowInbound = newAllowInbound
        managedIPv4 = nextManaged
        routes = merged.sorted()
        dnsServers = nextDNS
        dnsMatchDomain = nextDNSDomain
        mtu = nextMTU
        outboundTargets = nextOutbound
        lock.unlock()
        if passthrough {
            stackSlot.stop()
        }
    }

    func start(config: [String: Any], completion: @escaping (Error?) -> Void) {
        prepare(config: config)
        guard let rawNet = config["network"] as? String else {
            completion(ZeroTierEngineError.missingNetwork)
            return
        }
        let network = rawNet.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard Self.isHex(network, count: 16) else {
            completion(ZeroTierEngineError.invalidOrbit("network 必须是 16 位十六进制 ID"))
            return
        }
        // orbit 非法必须明确拒绝：静默丢掉会让节点加入错误的 moon/控制器，
        // 表现为「网络能加入但看不到对端」，极难排查。
        let parsedOrbits: [[String: String]]
        do {
            parsedOrbits = try Self.parseOrbit(config["orbit"] ?? config["orbits"])
        } catch {
            completion(error)
            return
        }
        let resolvedStateDir: String
        if let customDir = config["stateDir"] as? String, !customDir.isEmpty {
            let stdPath = URL(fileURLWithPath: customDir).standardizedFileURL.path
            let allowedAppGroup = FileManager.default.containerURL(
                forSecurityApplicationGroupIdentifier: "KLU8GF65GP.com.alick.flame")?
                .appendingPathComponent("zerotier", isDirectory: true).standardizedFileURL.path
            let allowedTmp = URL(fileURLWithPath: NSTemporaryDirectory()).standardizedFileURL.path
            let inAppGroup = allowedAppGroup.map { stdPath == $0 || stdPath.hasPrefix($0 + "/") } ?? false
            let inTmp = stdPath == allowedTmp
                || stdPath.hasPrefix(allowedTmp + "/")
                || stdPath.hasPrefix("/tmp/")
                || stdPath.hasPrefix("/private/tmp/")
            guard !customDir.contains(".."), (inAppGroup || inTmp) else {
                completion(ZeroTierEngineError.invalidOrbit("stateDir 路径非法"))
                return
            }
            resolvedStateDir = stdPath
        } else {
            resolvedStateDir = Self.stateDirectory(network: network)
        }
        lock.lock()
        orbits = parsedOrbits
        lock.unlock()
        var bridge: [String: Any] = [
            "network": network,
            "stateDir": resolvedStateDir,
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
        if (config["tcpFallback"] as? Bool) == true {
            // Z4：官方 VL1 仅 UDP，tcpFallback 已废弃；旧配置保留兼容但忽略。
            Diag.log("zerotier", "tcpFallback 配置已废弃，忽略（官方根不提供 TCP VL1）")
        }
        if !parsedOrbits.isEmpty {
            bridge["orbit"] = parsedOrbits
        }
        try? FileManager.default.createDirectory(
            atPath: bridge["stateDir"] as! String,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700])

        transport.setConfigUpdateHandler { [weak self] in
            self?.refreshFromStatus()
        }
        transport.start(configuration: bridge, packetHandler: { [weak self] packet in
            guard let self else { return }
            if self.operatesAsL4Tunnel {
                if let stack = self.streamStack(), stack.handleInboundIPPacket(packet) {
                    return
                }
                return
            }
            self.outbound?(packet)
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
        let previous = lock.withLock { routes }
        let cfg = lock.withLock { lastConfig }
        prepare(config: cfg)
        let (ip, currentRoutes) = lock.withLock { (managedIPv4, routes) }
        Diag.log("zerotier", "状态刷新 地址=\(ip ?? "-") routes=\(currentRoutes.joined(separator: ","))")
        if currentRoutes != previous {
            networkChange?()
        }
    }

    func stop() {
        stackSlot.stop()
        transport.stop()
    }

    /// 四层拨号器（默认形态）：地址托管就绪前恒注册、建连时实时读栈。
    func makeStreamDialer() -> ProxyDialer? {
        guard operatesAsL4Tunnel else { return nil }
        let box = ZTStackBox()
        box.engine = self
        return TunnelStreamDialer(name: name) { box.engine?.streamStack() }
    }

    private func streamStack() -> TunnelNetstack? {
        let snapshot = lock.withLock {
            (mode: l4Mode, addr: managedIPv4, dns: dnsServers,
             mtu: mtu, allow: allowInbound)
        }
        guard snapshot.mode, let address = snapshot.addr, !address.isEmpty else {
            stackSlot.stop()
            return nil
        }
        let transport = self.transport
        return stackSlot.get(address: address, dnsServers: snapshot.dns,
                             mtu: snapshot.mtu, allowInbound: snapshot.allow) { pkt in
            _ = transport.deliverInboundPacket(pkt)
        }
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
        // 四层模式：经协议栈 ping 托管路由内目标并回填延迟样本
        // （分组健康判定对 .stream 成员要求 LatencyStore 样本）。
        // 与 WG 探测同一语义：立即回调 nil，结果异步写入样本库。
        guard operatesAsL4Tunnel, let stack = streamStack(),
              let target = probeTarget() else {
            completion(nil)
            return
        }
        stack.ping(host: target, timeout: 3) { [name] result in
            if case .success(let rtt) = result {
                LatencyStore.shared.report(engine: name, rtt: rtt)
            }
        }
        completion(nil)
    }

    /// 探测目标：托管路由内除本机外的首个地址。
    private func probeTarget() -> String? {
        let snapshot = lock.withLock { (routes: routes, managed: managedIPv4) }
        guard let managed = snapshot.managed else { return nil }
        for cidr in snapshot.routes where !cidr.contains(":") {
            guard let prefix = IPPrefix(cidr: cidr) else { continue }
            var candidate = prefix.address &+ (1 << 24)
            if IPPrefix.string(candidate) == managed {
                candidate = prefix.address &+ (2 << 24)
            }
            guard prefix.contains(candidate) else { continue }
            let text = IPPrefix.string(candidate)
            if text != managed { return text }
        }
        return nil
    }

    /// 从 `"10.0.0.53"`、`"10.0.0.53:53"` 或 `"10.0.0.53:0"` 提取纯 IPv4 地址；IPv6 返回 nil。
    static func ipv4DNSAddress(from raw: String) -> String? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !trimmed.hasPrefix("[") else { return nil }
        let parts = trimmed.split(separator: ":", omittingEmptySubsequences: false)
        let host: String
        switch parts.count {
        case 1:
            host = trimmed
        case 2:
            // "a.b.c.d:port"
            guard UInt16(parts[1]) != nil else { return nil }
            host = String(parts[0])
        default:
            // 含多个冒号为 IPv6
            return nil
        }
        var addr = in_addr()
        guard host.withCString({ inet_pton(AF_INET, $0, &addr) }) == 1 else { return nil }
        return host
    }

    static func isPrivateIPv4Prefix(_ cidr: String) -> Bool {
        let ipPart = cidr.split(separator: "/").first.map(String.init) ?? cidr
        var addr = in_addr()
        guard ipPart.withCString({ inet_pton(AF_INET, $0, &addr) }) == 1 else { return false }
        let ip = UInt32(bigEndian: addr.s_addr)
        let b0 = (ip >> 24) & 0xFF
        let b1 = (ip >> 16) & 0xFF
        if b0 == 10 { return true }                              // 10.0.0.0/8
        if b0 == 172 && (16...31).contains(b1) { return true }   // 172.16.0.0/12
        if b0 == 192 && b1 == 168 { return true }                // 192.168.0.0/16
        if b0 == 100 && (64...127).contains(b1) { return true }  // 100.64.0.0/10
        if b0 == 127 { return true }                             // 127.0.0.0/8
        if b0 == 169 && b1 == 254 { return true }                // 169.254.0.0/16
        return false
    }

    func handleMessage(_ message: Data, completion: @escaping (Data?) -> Void) {
        let command = String(data: message, encoding: .utf8)?
            .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        switch command {
        case "status":
            refreshFromStatus()
            completion(transport.statusJSON())
        default:
            completion(nil)
        }
    }

    func logStatus(_ reason: String) {
        refreshFromStatus()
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
            forSecurityApplicationGroupIdentifier: "KLU8GF65GP.com.alick.flame")
            ?? URL(fileURLWithPath: NSTemporaryDirectory(), isDirectory: true)
        let dir = base.appendingPathComponent("zerotier", isDirectory: true)
            .appendingPathComponent(network, isDirectory: true)
        try? fm.createDirectory(at: dir, withIntermediateDirectories: true,
                                attributes: [.posixPermissions: 0o700])
        return dir.path
    }

    /// 解析 `orbit` 配置。两种写法：
    ///
    /// ```yaml
    /// orbit:
    ///   - world: c00000000000abcd
    ///     seed: deadbeef01
    /// ```
    ///
    /// 或紧凑写法 `orbit: ["c00000000000abcd:deadbeef01"]`。
    /// world/seed 的合法性在这里就校验（Go 桥 zerotier.ParseOrbit 还会再校验
    /// 一次作为最后一道防线）。
    static func parseOrbit(_ raw: Any?) throws -> [[String: String]] {
        guard let raw else { return [] }
        var result: [[String: String]] = []
        var seenWorlds = Set<String>()
        func append(world rawWorld: String?, seed rawSeed: String?) throws {
            let world = (rawWorld ?? "").trimmingCharacters(in: .whitespaces).lowercased()
            let seed = (rawSeed ?? "").trimmingCharacters(in: .whitespaces).lowercased()
            guard Self.isHex(world, count: 16), world != String(repeating: "0", count: 16) else {
                throw ZeroTierEngineError.invalidOrbit("world 必须是 16 位十六进制 moon ID（实际 \(rawWorld ?? "")）")
            }
            guard Self.isHex(seed, count: 10) else {
                throw ZeroTierEngineError.invalidOrbit("seed 必须是 10 位十六进制 node ID（实际 \(rawSeed ?? "")）")
            }
            guard seenWorlds.insert(world).inserted else {
                throw ZeroTierEngineError.invalidOrbit("orbit world 重复：\(world)")
            }
            result.append(["world": world, "seed": seed])
        }
        func appendCompact(_ item: String) throws {
            let parts = item.split(separator: ":", maxSplits: 1).map(String.init)
            guard parts.count == 2 else {
                throw ZeroTierEngineError.invalidOrbit("orbit 写法应为 world:seed（实际 \(item)）")
            }
            try append(world: parts[0], seed: parts[1])
        }
        if let list = raw as? [[String: Any]] {
            for item in list {
                try append(world: item["world"] as? String, seed: item["seed"] as? String)
            }
        } else if let list = raw as? [[String: String]] {
            for item in list {
                try append(world: item["world"], seed: item["seed"])
            }
        } else if let list = raw as? [String] {
            for item in list {
                try appendCompact(item)
            }
        } else if let text = raw as? String {
            // profile 的标量字段是 String：`orbit: "world:seed,world:seed"`。
            for item in text.split(separator: ",") {
                try appendCompact(String(item))
            }
        } else {
            throw ZeroTierEngineError.invalidOrbit("orbit 必须是 world/seed 数组")
        }
        return result
    }

    private static func isHex(_ value: String, count: Int) -> Bool {
        value.count == count && value.allSatisfy { $0.isHexDigit }
    }

    enum ZeroTierEngineError: LocalizedError {
        case missingNetwork
        case invalidOrbit(String)

        var errorDescription: String? {
            switch self {
            case .missingNetwork:
                return "ZeroTier 节点缺少 network（网络 ID）"
            case let .invalidOrbit(message):
                return "ZeroTier orbit 配置非法：\(message)"
            }
        }
    }
}

/// 以锁保护的弱引用盒，供拨号器 `@Sendable` 栈提供者读取引擎当前栈。
private final class ZTStackBox: @unchecked Sendable {
    private let boxLock = NSLock()
    private weak var stored: ZeroTierEngine?

    var engine: ZeroTierEngine? {
        get {
            boxLock.lock(); defer { boxLock.unlock() }
            return stored
        }
        set {
            boxLock.lock(); stored = newValue; boxLock.unlock()
        }
    }
}
