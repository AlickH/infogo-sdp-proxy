import Darwin
import FlameShared
import Foundation
import NetworkExtension

/// 合并模式下的 EasyTier 引擎。
///
/// 内核是 `Vendor/SpotierCore` 的 `MeshEngine`：
///   - 身份由设备种子派生，peerID 与公钥绑定（可验证，不可冒用）
///   - 邻居/远端 peer 的会话（X25519 + ChaCha20-Poly1305，握手可被中继转发）
///   - NAT 类型探测（STUN）+ 打洞（候选交换 / 端口预测 / 退避重试 / 失败退役中继）
///   - 多跳路由（OSPF 式通告；中继 = 经其它 peer 转发）
///   - advertised-routes / 子网代理 / 出口节点的使用路径
///   - MagicDNS（A/AAAA/PTR/SOA，多 zone）
///
/// 本类只做两件事：把内核接到 SDP 的单 utun，以及把 `Profile` 的配置
/// 映射成内核配置。
///
///   - OS → 内核：dispatcher 先把源地址改写成 EasyTier 的虚拟 IPv4，再
///     `receivePacket`
///   - 内核 → OS：`outboundPackets` → dispatcher 还原成内核认得的源地址
final class EasyTierEngine: TunnelEngine, TunnelStreamDialerSource, @unchecked Sendable {
    let name: String
    private let deviceSeed: Data
    private let engine: ETWireEngine

    private(set) var routes: [String] = []
    /// EasyTier 的虚拟地址由内核使用，不挂到 utun 上（和 TS 相同）。
    var addresses: [String] { [] }
    private(set) var dnsServers: [String] = []
    private(set) var dnsMatchDomain = ""
    private(set) var mtu = 1400
    private(set) var outboundTargets: [String] = []

    /// 本节点在 EasyTier 网络里的虚拟 IPv4；dispatcher 用它改写源地址。
    private(set) var virtualIPv4: String?
    /// 本节点虚拟 IPv6（配置/内核通告）；IPv6 包按版本分发进同一隧道。
    private(set) var virtualIPv6: String?
    /// 配置值为空（DHCP/缺省）时回退内核当前虚拟地址，避免热 prepare 后丢失。
    var tunnelSourceAddress: String? {
        virtualIPv4
            ?? engine.virtualIPv4?.split(separator: "/").first.map(String.init)
    }
    var tunnelSourceAddress6: String? { virtualIPv6 }
    /// L3 直通模式下透传原始 IP 包，源地址必须由 dispatcher 改写成虚拟地址；
    /// 四层模式（默认）下不经此路径。
    var terminatesFlows: Bool { false }

    /// 四层模式（默认）或 L3 直通模式（仅 macOS `l3-passthrough=true`）。
    /// `prepareLocked` 按当前配置刷新，路由表/注册/数据面闭包均动态读取。
    private var l4Mode = true
    var operatesAsL4Tunnel: Bool { stateLock.withLock { l4Mode } }
    /// `allow-inbound`：对端入站转本机服务（四层模式生效）。
    private var allowInbound = false
    private let stackSlot = TunnelStackSlot()

    private var magicDNSEnabled = false
    var magicDNSZones: [String] {
        guard magicDNSEnabled else { return [] }
        let zone = dnsMatchDomain.isEmpty ? MeshEngineConfiguration.defaultMagicDNSZone
            : dnsMatchDomain
        return [zone]
    }

    var magicDNSResolver: String? {
        magicDNSEnabled ? MeshEngineConfiguration.magicDNSResolver : nil
    }

    private let stateLock = NSLock()
    private var outbound: ((Data) -> Void)?
    private var networkChange: (() -> Void)?
    private var lastConfig: [String: Any] = [:]
    private var lastKernelConfiguration: MeshEngineConfiguration?
    private var runtimeRoutes: [String] = []
    private let txQueue = DispatchQueue(label: "com.alick.flame.easytier.tx", qos: .userInitiated)
    private var tasks: [Task<Void, Never>] = []
    private var loggedDeliveries = 0
    private var lastPeriodicLogAt = Date.distantPast

    var supportsBatchedDeliver: Bool { true }

    /// 默认 STUN 服务器列表（官方 `DEFAULT_UDP_STUN_SERVERS`）：txt 动态列表居首，
    /// 其后为 miwifi/bilibili/hitv 固定项；引擎层对 txt: 条目做 TXT 解析展开。
    static let defaultSTUNServers = [
        "txt:stun.easytier.cn",
        "udp://stun.miwifi.com:3478",
        "udp://stun.chat.bilibili.com:3478",
        "udp://stun.hitv.com:3478"
    ]

    init(name: String) {
        self.name = name
        let seed = Self.loadOrCreateDeviceSeed()
        self.deviceSeed = seed
        self.engine = ETWireEngine(deviceSeed: seed)
    }

    func setNetworkChangeHandler(_ handler: @escaping () -> Void) {
        networkChange = handler
    }

    func prepare(config: [String: Any]) {
        stateLock.lock()
        prepareLocked(config: config)
        stateLock.unlock()
        if !operatesAsL4Tunnel {
            stackSlot.stop()
        }
    }

    private func prepareLocked(config: [String: Any]) {
        lastConfig = config
        virtualIPv4 = Self.hostPart(Self.string(config, "virtualIPv4", "virtual-ipv4", "ipv4"))
        virtualIPv6 = Self.hostPart(Self.string(config, "virtualIPv6", "virtual-ipv6"))
        magicDNSEnabled = Self.bool(config, "magicDNS", "magic-dns", "accept-dns")
        #if os(iOS)
        l4Mode = true
        #else
        l4Mode = !Self.bool(config, "l3Passthrough", "l3-passthrough")
        #endif
        allowInbound = Self.bool(config, "allowInbound", "allow-inbound")
        dnsMatchDomain = Self.string(config, "magicDNSZone", "magic-dns-zone", "tld-dns-zone")
            ?? MeshEngineConfiguration.defaultMagicDNSZone
        dnsServers = magicDNSEnabled ? [MeshEngineConfiguration.magicDNSResolver] : []

        var merged: [String] = []
        for raw in Self.stringList(config, "routes")
            + Self.stringList(config, "advertisedRoutes", "advertised-routes", "proxy-networks")
            + runtimeRoutes {
            if let cidr = Self.normalizedCIDR(raw) {
                merged.append(cidr)
            }
        }
        if let cidr = Self.normalizedCIDR(Self.string(config, "virtualIPv4", "virtual-ipv4", "ipv4") ?? ""),
           !cidr.contains(":") {
            merged.append(cidr)
        }
        if let cidr = Self.normalizedCIDR(Self.string(config, "virtualIPv6", "virtual-ipv6") ?? ""),
           cidr.contains(":") {
            merged.append(cidr)
        }
        if magicDNSEnabled {
            merged.append("\(MeshEngineConfiguration.magicDNSResolver)/32")
        }
        var seen = Set<String>()
        routes = merged.filter { seen.insert($0).inserted }.sorted()
        var targets: [String] = []
        var seenTarget = Set<String>()
        let stuns = Self.stringList(config, "stunServers", "stun-servers")
        for raw in Self.stringList(config, "peers") + (stuns.isEmpty ? Self.defaultSTUNServers : stuns) {
            if let hp = Self.hostPort(from: raw), seenTarget.insert(hp).inserted {
                targets.append(hp)
            }
        }
        outboundTargets = targets
        if let value = Self.int(config, "mtu") {
            mtu = min(max(value, 576), 9000)
        }
    }

    func start(config: [String: Any], completion: @escaping (Error?) -> Void) {
        prepare(config: config)
        guard let configuration = makeConfiguration(config) else {
            completion(EasyTierEngineError.missingConfiguration)
            return
        }
        lastKernelConfiguration = configuration

        let finish = EasyTierCompletion(completion)
        engine.outboundHandler = { [weak self] data in
            guard let self else { return }
            if self.operatesAsL4Tunnel {
                if let stack = self.streamStack(), stack.handleInboundIPPacket(data) {
                    return
                }
                return
            }
            self.outbound?(data)
        }
        engine.routesChanged = { [weak self] in
            guard let self else { return }
            DispatchQueue.main.async {
                let previous = self.routes
                self.refreshFromRunningInfo()
                if self.routes != previous {
                    self.networkChange?()
                }
            }
        }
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
        stackSlot.stop()
        for task in tasks { task.cancel() }
        tasks.removeAll()
        let engine = self.engine
        Task { await engine.stop() }
    }

    /// 四层拨号器（默认形态）：虚拟地址就绪前恒注册、建连时实时读栈。
    func makeStreamDialer() -> ProxyDialer? {
        guard operatesAsL4Tunnel else { return nil }
        return TunnelStreamDialer(name: name) { [weak self] in
            self?.streamStack()
        }
    }

    private func streamStack() -> TunnelNetstack? {
        let snapshot = stateLock.withLock {
            (mode: l4Mode, addr: virtualIPv4, dns: dnsServers,
             mtu: mtu, allow: allowInbound)
        }
        guard snapshot.mode else {
            stackSlot.stop()
            return nil
        }
        let address = snapshot.addr
            ?? engine.virtualIPv4?.split(separator: "/").first.map(String.init)
        guard let address, !address.isEmpty else {
            stackSlot.stop()
            return nil
        }
        return stackSlot.get(address: address, dnsServers: snapshot.dns,
                             mtu: snapshot.mtu, allowInbound: snapshot.allow) { [weak self] pkt in
            self?.deliverBatch([pkt])
        }
    }

    func resetForNetworkChange() {
        engine.resetForNetworkChange()
    }

    func deliver(_ packet: Data, domain: String?, policy: String?) {
        deliverBatch([packet])
    }

    func deliverBatch(_ packets: [Data]) {
        guard !packets.isEmpty else { return }
        txQueue.async { [weak self] in
            guard let self else { return }
            for packet in packets {
                self.engine.receivePacketSync(Self.packet(from: packet))
            }
        }
        loggedDeliveries &+= packets.count
        if loggedDeliveries <= 8 || loggedDeliveries % 2000 < packets.count {
            Diag.log("easytier", "deliverBatch #\(loggedDeliveries) count=\(packets.count)")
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
        if reason == "periodic" {
            let now = Date()
            stateLock.lock()
            let skip = now.timeIntervalSince(lastPeriodicLogAt) < 60
            if !skip { lastPeriodicLogAt = now }
            stateLock.unlock()
            if skip { return }
        }
        guard let data = engine.runningInfoData(),
              let text = String(data: data, encoding: .utf8) else { return }
        // 显式按 .info 输出：JSON 内 events 含历史「失败/错误」字样，不能让
        // inferredLevel 误判为 .error 每轮刷盘。
        Diag.log(.info, "easytier", "\(reason) \(text)")
    }

    /// DNS 接管路径直接问引擎，属于本引擎 zone 的名字就地回答。
    func resolveMagicDNS(_ dnsQuery: Data) -> Data? {
        engine.magicDNSAnswer(dnsQuery: dnsQuery)
    }

    // MARK: - 内核配置

    private func makeConfiguration(_ config: [String: Any]) -> MeshEngineConfiguration? {
        let networkName = Self.string(config, "networkName", "network-name") ?? ""
        let networkSecret = Self.string(config, "networkSecret", "network-secret") ?? ""
        guard !networkName.isEmpty else { return nil }

        let dhcp = Self.bool(config, "dhcp")
        let latencyFirst = Self.bool(config, "latencyFirst", "latency-first")
        let encryptionAlgorithm = Self.string(config, "encryptionAlgorithm", "encryption-algorithm") ?? "aes-gcm"
        let disableEncryption = Self.bool(config, "disableEncryption", "disable-encryption")
        let enableExitNode = Self.bool(config, "enableExitNode", "enable-exit-node")
        let virtualIPv6 = Self.string(config, "virtualIPv6", "virtual-ipv6")

        if enableExitNode {
            Diag.log("easytier", "客户端模式不支持作为出口节点提供方（enable-exit-node 已忽略）")
        }
        if virtualIPv6 != nil {
            Diag.log("easytier", "虚拟 IPv6 已透传内核：\(virtualIPv6 ?? "")")
        }

        var virtualIPv4 = Self.string(config, "virtualIPv4", "virtual-ipv4", "ipv4")
        if virtualIPv4 == nil && !dhcp {
            virtualIPv4 = Self.defaultVirtualIPv4(seed: networkName + networkSecret,
                                                  deviceSeed: deviceSeed)
        }
        var listeners = Self.stringList(config, "listeners")
        if listeners.isEmpty { listeners = ["udp://0.0.0.0:0"] }
        for required in listeners where URL(string: required)?.scheme == nil {
            Diag.log("easytier", "监听地址无效：\(required)")
            return nil
        }

        return MeshEngineConfiguration(
            networkName: networkName,
            networkSecret: networkSecret,
            instanceName: Self.string(config, "instanceName", "instance-name")
                ?? Self.defaultInstanceName(),
            virtualIPv4: virtualIPv4,
            virtualIPv6: virtualIPv6,
            peers: Self.stringList(config, "peers"),
            listeners: listeners,
            mappedListeners: Self.stringList(config, "mappedListeners", "mapped-listeners"),
            advertisedRoutes: Self.stringList(config, "advertisedRoutes", "advertised-routes", "proxy-networks"),
            exitNodes: Self.stringList(config, "exitNodes", "exit-nodes"),
            enableExitNode: enableExitNode,
            mtu: Self.int(config, "mtu") ?? 1400,
            disableP2P: Self.bool(config, "disableP2P", "disable-p2p"),
            p2pOnly: Self.bool(config, "p2pOnly", "p2p-only"),
            disableUDPHolePunching: Self.bool(config, "disableUDPHolePunching",
                                              "disable-udp-hole-punching"),
            disableTCPHolePunching: Self.bool(config, "disableTCPHolePunching",
                                              "disable-tcp-hole-punching"),
            magicDNS: Self.bool(config, "magicDNS", "magic-dns", "accept-dns"),
            magicDNSZone: Self.string(config, "magicDNSZone", "magic-dns-zone", "tld-dns-zone")
                ?? MeshEngineConfiguration.defaultMagicDNSZone,
            stunServers: Self.stringList(config, "stunServers", "stun-servers").isEmpty
                ? Self.defaultSTUNServers
                : Self.stringList(config, "stunServers", "stun-servers"),
            stunServersV6: Self.stringList(config, "stunServersV6", "stun-servers-v6"),
            secureMode: Self.bool(config, "secureMode", "secure-mode"),
            secureModePrivateKey: Self.string(config, "secureModePrivateKey",
                                              "secure-mode-private-key", "local-private-key"),
            enableKCPProxy: Self.bool(config, "enableKCPProxy", "enable-kcp-proxy"),
            disableKCPInput: Self.bool(config, "disableKCPInput", "disable-kcp-input"),
            disableRelayKCP: Self.bool(config, "disableRelayKCP", "disable-relay-kcp"),
            dhcp: dhcp,
            latencyFirst: latencyFirst,
            encryptionAlgorithm: encryptionAlgorithm,
            disableEncryption: disableEncryption,
            trustedPeerPublicKeys: Self.stringList(
                config,
                "trustedPeerPublicKeys", "trusted-peer-public-keys", "peer-public-key"
            ),
            defaultProtocol: Self.string(config, "defaultProtocol", "default-protocol") ?? ""
        )
    }

    /// 启动后从 `running_info` 更新虚拟地址、路由与 peer 地址。
    private func refreshFromRunningInfo() {
        guard let data = engine.runningInfoData(),
              let snapshot = try? JSONDecoder().decode(RunningInfoSnapshot.self, from: data) else {
            return
        }
        var discovered: [String] = []
        var discoveredIPv4: String?
        var discoveredIPv6: String?
        if let ipv4 = snapshot.myNodeInfo?.virtualIPv4 {
            let address = Self.ipv4String(ipv4.address)
            discoveredIPv4 = address
            discovered.append("\(address)/\(ipv4.networkLength)")
        }
        if let ipv6 = snapshot.myNodeInfo?.virtualIPv6,
           let address = Self.ipv6String(ipv6.address) {
            discoveredIPv6 = address
            discovered.append("\(address)/\(ipv6.networkLength)")
        }
        for route in snapshot.routes {
            // 对端虚拟地址要作为 /32 进隧道，MagicDNS 返回的地址才能路由过去
            // （对端网段和本机不同时尤其重要）。
            if let ipv4 = route.ipv4Address {
                discovered.append("\(Self.ipv4String(ipv4.address))/32")
            }
            if let ipv6 = route.ipv6Address,
               let address = Self.ipv6String(ipv6.address) {
                discovered.append("\(address)/128")
            }
            for cidr in route.proxyCIDRs {
                if let normalized = Self.normalizedCIDR(cidr) {
                    discovered.append(normalized)
                }
            }
        }
        stateLock.lock()
        if let discoveredIPv4 { virtualIPv4 = discoveredIPv4 }
        runtimeRoutes = discovered
        prepareLocked(config: lastConfig)
        // prepareLocked 以配置值覆写 virtualIPv4，DHCP/缺省路径下会把
        // 刚写入的发现值清成 nil——与下方 IPv6 回填对称地恢复。
        if let discoveredIPv4 { virtualIPv4 = discoveredIPv4 }
        if let discoveredIPv6 { virtualIPv6 = discoveredIPv6 }
        stateLock.unlock()
    }

    // MARK: - 工具

    private static func packet(from data: Data) -> PacketTunnelPacket {
        let version = (data.first ?? 0) >> 4
        return PacketTunnelPacket(data: data, protocolFamily: version == 6 ? AF_INET6 : AF_INET)
    }

    private static func string(_ config: [String: Any], _ keys: String...) -> String? {
        for key in keys {
            if let value = config[key] as? String, !value.isEmpty {
                return value
            }
        }
        return nil
    }

    private static func stringList(_ config: [String: Any], _ keys: String...) -> [String] {
        for key in keys {
            if let list = config[key] as? [String] {
                return list.flatMap { splitList($0) }
            }
            if let value = config[key] as? String {
                let split = splitList(value)
                if !split.isEmpty { return split }
            }
        }
        return []
    }

    private static func splitList(_ value: String) -> [String] {
        value.split(whereSeparator: { $0 == "," || $0 == "\n" })
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
    }

    private static func int(_ config: [String: Any], _ key: String) -> Int? {
        if let value = config[key] as? Int { return value }
        if let value = config[key] as? String { return Int(value) }
        return nil
    }

    private static func bool(_ config: [String: Any], _ keys: String...) -> Bool {
        for key in keys {
            if let value = config[key] as? Bool { return value }
            if let value = config[key] as? String, !value.isEmpty {
                let text = value.trimmingCharacters(in: .whitespaces).lowercased()
                return ["true", "1", "yes", "on"].contains(text)
            }
        }
        return false
    }

    private static func ipv4String(_ value: RunningInfoSnapshot.IPv4Address) -> String {
        let raw = value.addr
        return "\((raw >> 24) & 0xff).\((raw >> 16) & 0xff).\((raw >> 8) & 0xff).\(raw & 0xff)"
    }

    private static func ipv6String(_ value: RunningInfoSnapshot.IPv6Address) -> String? {
        var address = in6_addr()
        let parts = [value.part1, value.part2, value.part3, value.part4]
        var bytes: [UInt8] = []
        for part in parts {
            bytes.append(contentsOf: withUnsafeBytes(of: part.bigEndian) { Array($0) })
        }
        withUnsafeMutableBytes(of: &address) { raw in
            raw.copyMemory(from: UnsafeRawBufferPointer(start: bytes, count: 16))
        }
        var buffer = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        guard inet_ntop(AF_INET6, &address, &buffer, socklen_t(buffer.count)) != nil else {
            return nil
        }
        return String(cString: buffer)
    }

    private static func loadOrCreateDeviceSeed() -> Data {
        let fm = FileManager.default
        let base = fm.containerURL(
            forSecurityApplicationGroupIdentifier: "KLU8GF65GP.com.alick.flame")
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

    private static func defaultInstanceName() -> String {
        let host = Host.current().localizedName ?? ""
        let trimmed = host.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return "spotier" }
        return trimmed
            .replacingOccurrences(of: " ", with: "-")
            .lowercased()
    }

    private static func hostPart(_ value: String?) -> String? {
        guard let value, !value.isEmpty else { return nil }
        return value.split(separator: "/").first.map(String.init)
    }

    private static func hostPort(from raw: String) -> String? {
        var text = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !text.isEmpty else { return nil }
        if !text.contains("://") { text = "tcp://\(text)" }
        guard let url = URL(string: text), let host = url.host, !host.isEmpty else { return nil }
        let port = url.port ?? 11010
        return host.contains(":") ? "[\(host)]:\(port)" : "\(host):\(port)"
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
