import Darwin
import Foundation

/// ZeroTier VL1/VL2 原生节点引擎（对齐 `zerotier-go/node.go` 与 ZeroTierOne）。
///
/// 负责：
/// - Planet / Moon 根服务器全端点连接（IPv4/IPv6 多端点探测 + RTT 选优）与 `HELLO` / `OK` / `WHOIS` / `ECHO` / `RENDEZVOUS` / `PUSH_DIRECT_PATHS` 信令
/// - `HELLO`/`OK(HELLO)` 携带的世界（planet/moon）更新接收、验签、替换与持久化（stateDir）
/// - `NETWORK_CONFIG_REQUEST` / `NETWORK_CONFIG` 分片重组、本地磁盘缓存预热与配置应用
/// - Per-peer VL1 `packetID` 防重放窗口与新节点 2 MiB PoW 身份校验
/// - `FRAME` / `EXT_FRAME` / `MULTICAST_FRAME` 虚拟以太网帧收发
/// ZeroTier 节点与链路重探计数（线程安全），供 `Diag` 周期采样。
enum ZTMetrics {
    private static let lock = NSLock()
    nonisolated(unsafe) private static var registered = false
    nonisolated(unsafe) private static var activeNodes = 0
    nonisolated(unsafe) private static var pathProbes = 0

    static func register() {
        lock.lock()
        let already = registered
        registered = true
        lock.unlock()
        guard !already else { return }
        Diag.registerLinkMetricsSource("zerotier") { ZTMetrics.snapshot() }
    }

    static func nodeStarted() {
        lock.lock(); activeNodes += 1; lock.unlock()
    }

    static func nodeStopped() {
        lock.lock(); activeNodes = max(0, activeNodes - 1); lock.unlock()
    }

    static func recordPathProbes(_ count: Int) {
        guard count > 0 else { return }
        lock.lock(); pathProbes += count; lock.unlock()
    }

    static func snapshot() -> ProtocolLinkMetrics {
        lock.lock(); defer { lock.unlock() }
        return ProtocolLinkMetrics(activeConnections: activeNodes,
                                   reconnectCount: pathProbes,
                                   inFlight: 0,
                                   consecutiveFailures: 0)
    }
}

final class ZTNode: @unchecked Sendable {
    struct PeerState {
        var identity: ZTIdentity
        var sharedKey: Data
        var directEndpoint: WGEndpoint?
        var candidateEndpoints: [WGEndpoint] = []
        var lastReceive: Date = .distantPast
        var lastPathProbeAt: Date = .distantPast
        var rtt: TimeInterval? = nil
        var isRoot: Bool = false
        var lastComSentAt: Date = .distantPast
        var lastComRevision: UInt64 = 0
        /// 上次向该 peer 发送 NEED_MEMBERSHIP_CERTIFICATE 错误的时间（限流）。
        var comErrorSentAt: Date = .distantPast
        var recentPacketIDs: Set<UInt64> = []
        var recentPacketRing: [UInt64] = []
        var recentPacketCursor: Int = 0

        mutating func acceptPacketID(_ id: UInt64) -> Bool {
            if recentPacketIDs.contains(id) { return false }
            recentPacketIDs.insert(id)
            if recentPacketRing.count < 256 {
                recentPacketRing.append(id)
            } else {
                let evicted = recentPacketRing[recentPacketCursor]
                recentPacketRing[recentPacketCursor] = id
                recentPacketCursor = (recentPacketCursor + 1) & 255
                recentPacketIDs.remove(evicted)
            }
            return true
        }
    }

    private struct ConfigAssembly {
        var data: Data
        var received: [Bool]
        var count: Int = 0
    }

    struct FragmentAssembly {
        var fragments: [Int: Data] = [:]
        var totalFragments: Int = 0
        var updatedAt: Date = Date()
    }

    static let maxUDPPayload = 1432
    /// 直连路径过期阈值（对齐官方 `ZT_PEER_PATH_EXPIRATION = 60000*4+3000` ms = 243s）。
    static let peerPathExpiration: TimeInterval = 243
    /// 过期路径重探最小间隔（对齐官方 `ZT_PEER_PING_PERIOD` = 60s 量级）。
    static let peerPathProbeInterval: TimeInterval = 60

    let identity: ZTIdentity
    let networkID: UInt64
    /// 初始 planet（信任锚）；运行期以 `currentPlanet` 为准（可被根的签名更新替换）。
    let planet: ZTWorld
    private let listenPort: UInt16
    private var orbitSeeds: [(worldID: UInt64, seed: ZTAddress)]
    private let stateDir: String?
    private let lock = NSLock()
    /// 当前 planet 与已接受的 moons（锁内访问）；启动时先以初始 planet 为准。
    private var currentPlanet: ZTWorld
    private var moons: [UInt64: ZTWorld] = [:]
    /// init 传入的额外根（Runtime 从 moons.d 加载）地址集合，重算根表时保留。
    private let extraRootAddrs: [ZTAddress]

    private let udp: WGUDPTransport
    private var peers: [ZTAddress: PeerState] = [:]
    private var rootAddresses: [ZTAddress] = []
    private var multicastMembers: Set<ZTAddress> = []
    private var pendingHellos: [UInt64: (addr: ZTAddress, sentAt: Date)] = [:]
    private var config: ZTNetworkConfig?
    /// 已验签成员 COM 缓存（键为 issuedTo）：private 网络入站门控用。
    private var memberCOMs: [ZTAddress: ZTCertificateOfMembership] = [:]
    /// 控制器身份未知时暂存的原始 COM，等 WHOIS 回来再验签。
    private var pendingCOMs: [ZTAddress: Data] = [:]
    /// 对端已验签能力集/标签集/ownership（键为 issuedTo）：入站规则求值用。
    private var memberCaps: [ZTAddress: [ZTCapability]] = [:]
    private var memberTags: [ZTAddress: [ZTTag]] = [:]
    private var memberOwnerships: [ZTAddress: [ZTCertificateOfOwnership]] = [:]
    /// 吊销阈值：target -> (credentialType<<32 | credentialID) -> 阈值时间戳。
    private var revocationThresholds: [ZTAddress: [UInt64: UInt64]] = [:]
    /// 因控制器/托管链签名者身份未知而暂存的原始凭据（kind: 2=cap 3=tag 4=coo 6=revocation），
    /// 任一新身份经 WHOIS 到达后整体重试；总量封顶防无界累积。
    private var pendingCredentials: [(kind: UInt8, raw: Data)] = []
    /// 本节点 COM（配置应用时从 comRaw 解析；无 COM 时门控按无持有处理）。
    private var ourCOM: ZTCertificateOfMembership?
    private var lastPolicyWarnRevision: UInt64 = 0
    private var assemblies: [UInt64: ConfigAssembly] = [:]
    private var fragAssemblies: [UInt64: FragmentAssembly] = [:]
    private var ipLink: ZTIPLink?
    private var onIPPacket: ((Data) -> Void)?
    private var onConfigUpdated: ((ZTNetworkConfig) -> Void)?
    private var timer: DispatchSourceTimer?
    private let timerQueue = DispatchQueue(label: "com.alick.flame.zerotier.node", qos: .utility)
    private var startedAt = Date()
    private var running = false
    private var lastConfigRequest: Date = .distantPast
    private var compressMissStreak = 0
    private var compressSkipRemaining = 0

    init(identity: ZTIdentity,
         networkID: UInt64,
         planet: ZTWorld,
         listenPort: UInt16 = 0,
         extraRoots: [ZTWorldRoot] = [],
         orbitSeeds: [(worldID: UInt64, seed: ZTAddress)] = [],
         stateDir: String? = nil,
         // 兼容旧配置：官方 VL1 仅 UDP 承载、根服务器不提供 TCP VL1 服务，
         // 该参数已无代码路径，仅为保留旧调用方签名而忽略（见 Z4）。
         tcpFallback: Bool = false) {
        self.identity = identity
        self.networkID = networkID
        self.planet = planet
        self.currentPlanet = planet
        self.listenPort = listenPort
        self.orbitSeeds = orbitSeeds
        self.stateDir = stateDir
        self.extraRootAddrs = extraRoots.map { $0.identity.address }
        if tcpFallback {
            Diag.log("zerotier", "tcpFallback 配置已废弃（官方根不提供 TCP VL1），忽略")
        }
        self.udp = WGUDPTransport(listenPort: listenPort)

        for root in planet.roots + extraRoots {
            if let key = try? identity.agree(with: root.identity) {
                // 优先把 IPv4 端点排在前面作为初始首选，同时保留全部 IPv4/IPv6 端点供探测切换
                let v4First = root.endpoints.sorted { lhs, rhs in
                    let lV6 = lhs.description.hasPrefix("[")
                    let rV6 = rhs.description.hasPrefix("[")
                    return !lV6 && rV6
                }
                peers[root.identity.address] = PeerState(
                    identity: root.identity,
                    sharedKey: key,
                    directEndpoint: v4First.first,
                    candidateEndpoints: v4First,
                    lastReceive: .distantPast,
                    isRoot: true
                )
                if !rootAddresses.contains(root.identity.address) {
                    rootAddresses.append(root.identity.address)
                }
            }
        }
    }

    deinit { stop() }

    func start(onIPPacket: @escaping (Data) -> Void,
               onConfigUpdated: @escaping (ZTNetworkConfig) -> Void) throws {
        let cachedCfg = loadCachedNetworkConfig()
        lock.lock()
        self.onIPPacket = onIPPacket
        self.onConfigUpdated = onConfigUpdated
        self.startedAt = Date()
        self.running = true
        let link = ZTIPLink(networkID: networkID, localAddress: identity.address) { [weak self] dstMAC, etherType, payload in
            self?.sendEthernetFrame(dstMAC: dstMAC, etherType: etherType, payload: payload)
        }
        self.ipLink = link
        if let cachedCfg {
            self.config = cachedCfg
        }
        lock.unlock()
        ZTMetrics.register()
        ZTMetrics.nodeStarted()

        if let cachedCfg {
            noteConfigApplied(cachedCfg)
            link.updateAssignedAddresses(cachedCfg.assigned)
            link.updateManagedRoutes(cachedCfg.routes)
            onConfigUpdated(cachedCfg)
        }

        try udp.start { [weak self] datagram, srcEP in
            self?.handleDatagram(datagram, from: srcEP)
        }

        loadPersistedWorlds()
        sendHelloToRoots()
        sendHelloToOrbitSeeds()
        requestNetworkConfigIfNeeded(force: true)

        let t = DispatchSource.makeTimerSource(queue: timerQueue)
        t.schedule(deadline: .now() + 5, repeating: 15)
        t.setEventHandler { [weak self] in
            self?.tick()
        }
        lock.lock(); timer = t; lock.unlock()
        t.resume()
    }

    func stop() {
        lock.lock()
        let wasRunning = running
        running = false
        let t = timer; timer = nil
        pendingHellos.removeAll()
        onIPPacket = nil
        onConfigUpdated = nil
        ipLink = nil
        lock.unlock()
        t?.cancel()
        udp.stop()
        if wasRunning { ZTMetrics.nodeStopped() }
    }

    /// 注入本机发往 ZeroTier 网络的裸 IP 包（L3 -> L2 封装发送）。
    func deliverOutboundIPPacket(_ ipPacket: Data) -> Bool {
        lock.lock()
        let link = ipLink
        let alive = running
        lock.unlock()
        guard alive, let link else { return false }
        return link.sendIPPacket(ipPacket)
    }

    /// 生成与 `ZeroTierEngine.swift` 完全兼容的运行时状态 JSON。
    func statusSnapshot() -> [String: Any] {
        lock.lock()
        let cfg = config
        let now = Date()
        let link = ipLink
        let planetAddrs = Set(currentPlanet.roots.map { $0.identity.address })
        let peerList = peers.values.filter { !$0.isRoot || now.timeIntervalSince($0.lastReceive) < 120 }
        let online = peers.values.contains { $0.isRoot && now.timeIntervalSince($0.lastReceive) < 120 }
        var rootEPs: [String] = []
        for addr in rootAddresses {
            guard let p = peers[addr] else { continue }
            for ep in p.candidateEndpoints {
                let s = ep.description
                if !rootEPs.contains(s) { rootEPs.append(s) }
            }
        }
        lock.unlock()

        let peerIPs = link?.knownPeerIPs() ?? [:]

        let peersArr: [[String: Any]] = peerList.map { p in
            let isDirect = p.directEndpoint != nil && now.timeIntervalSince(p.lastReceive) < 60
            let role: String
            if p.isRoot {
                role = planetAddrs.contains(p.identity.address) ? "PLANET" : "MOON"
            } else {
                role = "LEAF"
            }
            var item: [String: Any] = [
                "address": p.identity.address.description,
                "role": role,
                "direct": isDirect,
            ]
            if let rtt = p.rtt {
                item["latencyMs"] = Int(rtt * 1000)
            }
            if let ep = p.directEndpoint, isDirect || p.isRoot {
                item["endpoint"] = ep.description
            }
            if let ips = peerIPs[p.identity.address], !ips.isEmpty {
                item["ips"] = ips
            }
            return item
        }
        return [
            "address": identity.address.description,
            "network": String(format: "%016llx", networkID),
            "online": online || cfg != nil,
            "assigned": cfg?.assigned ?? [],
            "routes": cfg?.routes ?? [],
            "mtu": cfg?.mtu ?? 1280,
            "dns": cfg?.dnsServers ?? [],
            "dnsDomain": cfg?.dnsDomain ?? "",
            "rootEndpoints": rootEPs,
            "peers": peersArr,
        ]
    }

    // MARK: - 本地 NetworkConfig 磁盘缓存

    private var configCacheURL: URL? {
        guard let stateDir, !stateDir.isEmpty else { return nil }
        return URL(fileURLWithPath: stateDir, isDirectory: true)
            .appendingPathComponent(String(format: "network-%016llx.config", networkID))
    }

    private func loadCachedNetworkConfig() -> ZTNetworkConfig? {
        guard let url = configCacheURL,
              let raw = try? Data(contentsOf: url),
              let parsed = try? ZTNetworkConfig.parse(raw),
              parsed.networkID == networkID,
              parsed.issuedTo == identity.address else {
            return nil
        }
        return parsed
    }

    private func saveCachedNetworkConfig(_ raw: Data) {
        guard let url = configCacheURL else { return }
        try? raw.write(to: url, options: .atomic)
        try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
    }

    // MARK: - 定时保活与配置拉取

    private func tick() {
        let now = Date()
        lock.lock()
        let alive = running
        let activeLeaves = peers.values.filter { !$0.isRoot && now.timeIntervalSince($0.lastReceive) < 120 }
        // Z3：直连路径过期（>=243s 无入站）后清掉 directEndpoint，改向候选端点集
        // 主动重探（HELLO），不等自然流量；重探节流为 60s 一轮。不做完整多路径优选。
        var staleProbes: [(peer: PeerState, endpoints: [WGEndpoint])] = []
        for addr in Array(peers.keys) {
            guard var p = peers[addr], !p.isRoot,
                  now.timeIntervalSince(p.lastReceive) >= Self.peerPathExpiration,
                  now.timeIntervalSince(p.lastPathProbeAt) >= Self.peerPathProbeInterval else { continue }
            var eps = p.candidateEndpoints
            if let direct = p.directEndpoint {
                p.directEndpoint = nil
                if !eps.contains(direct) { eps.insert(direct, at: 0) }
            }
            guard !eps.isEmpty else { continue }
            p.lastPathProbeAt = now
            peers[addr] = p
            staleProbes.append((p, eps))
        }
        let hasConfig = (config != nil)
        fragAssemblies = fragAssemblies.filter { now.timeIntervalSince($0.value.updatedAt) < 10 }
        pendingHellos = pendingHellos.filter { now.timeIntervalSince($0.value.sentAt) < 15 }
        lock.unlock()
        guard alive else { return }
        if !staleProbes.isEmpty { ZTMetrics.recordPathProbes(staleProbes.count) }
        sendHelloToRoots()
        sendHelloToOrbitSeeds()
        requestNetworkConfigIfNeeded(force: false)
        if hasConfig {
            sendMulticastLikeToRoots()
            sendMulticastGatherToRoots()
        }
        for leaf in activeLeaves {
            if let ep = leaf.directEndpoint {
                sendHello(to: leaf, endpoint: ep)
            }
        }
        for probe in staleProbes {
            for ep in probe.endpoints.prefix(4) {
                sendHello(to: probe.peer, endpoint: ep)
            }
        }
    }

    private func sendHelloToRoots() {
        lock.lock()
        let roots = rootAddresses.compactMap { peers[$0] }
        let now = Date()
        lock.unlock()
        for root in roots {
            let alive = now.timeIntervalSince(root.lastReceive) < 60
            if alive, let ep = root.directEndpoint {
                sendHello(to: root, endpoint: ep)
            } else {
                // 根服务器失联或初次握手时并发探测全部 IPv4/IPv6 端点
                let eps = root.candidateEndpoints.isEmpty ? (root.directEndpoint.map { [$0] } ?? []) : root.candidateEndpoints
                for ep in eps {
                    sendHello(to: root, endpoint: ep)
                }
            }
        }
    }

    /// 向尚未获取 world 定义的 orbitSeeds 发送 HELLO（缺身份时先 WHOIS，无直连端点时经根中继），
    /// 以便携带 wanted moon 列表触发对端在 OK(HELLO) 中下发 moon 定义。
    private func sendHelloToOrbitSeeds() {
        lock.lock()
        let pending = orbitSeeds.filter { moons[$0.worldID] == nil }
        guard !pending.isEmpty else {
            lock.unlock()
            return
        }
        let relayEP = bestRootRelayEndpointLocked()
        var targets: [(peer: PeerState, endpoint: WGEndpoint)] = []
        var missing: [ZTAddress] = []
        var seen = Set<ZTAddress>()
        for entry in pending {
            guard seen.insert(entry.seed).inserted else { continue }
            if let peer = peers[entry.seed] {
                if let ep = peer.directEndpoint ?? relayEP {
                    targets.append((peer, ep))
                }
            } else {
                missing.append(entry.seed)
            }
        }
        lock.unlock()
        for addr in missing {
            sendWhois(target: addr)
        }
        for target in targets {
            sendHello(to: target.peer, endpoint: target.endpoint)
        }
    }

    private func requestNetworkConfigIfNeeded(force: Bool) {
        let controllerAddr = ZTAddress.controller(ofNetworkID: networkID)
        lock.lock()
        let hasConfig = (config != nil)
        let elapsed = Date().timeIntervalSince(lastConfigRequest)
        if !force && hasConfig && elapsed < 120 { lock.unlock(); return }
        lastConfigRequest = Date()
        let ctrlPeer = peers[controllerAddr]
        lock.unlock()

        if let ctrlPeer {
            sendNetworkConfigRequest(to: ctrlPeer)
        } else {
            sendWhois(target: controllerAddr)
        }
    }

    // MARK: - VL1 报文构造与发送

    private func sendWire(_ data: Data, to endpoint: WGEndpoint) {
        udp.send(data, to: endpoint)
    }

    private func bestRootRelayEndpointLocked() -> WGEndpoint? {
        let now = Date()
        let healthyRoots = rootAddresses.compactMap { peers[$0] }.filter {
            $0.directEndpoint != nil && now.timeIntervalSince($0.lastReceive) < 120
        }
        // 对齐官方 Topology::getUpstreamPeer：优先选用在线的 Moon 根，再回退到 Planet 根。
        let planetAddrs = Set(currentPlanet.roots.map { $0.identity.address })
        let healthyMoons = healthyRoots.filter { !planetAddrs.contains($0.identity.address) }
        if let fastestMoon = healthyMoons.min(by: { ($0.rtt ?? 10.0) < ($1.rtt ?? 10.0) }) {
            return fastestMoon.directEndpoint
        }
        if let fastest = healthyRoots.min(by: { ($0.rtt ?? 10.0) < ($1.rtt ?? 10.0) }) {
            return fastest.directEndpoint
        }
        return rootAddresses.compactMap { peers[$0]?.directEndpoint }.first
    }

    private func sendHello(to peer: PeerState, endpoint: WGEndpoint) {
        var body = Data()
        body.append(12) // protocol version
        body.append(1); body.append(14); appendBE16(&body, 0) // 1.14.0
        appendBE64(&body, UInt64(Date().timeIntervalSince1970 * 1000))
        identity.appendBinary(to: &body, includePrivate: false)
        ZTWorld.appendInetAddress(endpoint, to: &body)
        lock.lock()
        let curPlanet = currentPlanet
        let curMoons = moons
        let seeds = orbitSeeds
        lock.unlock()
        appendBE64(&body, curPlanet.id)
        appendBE64(&body, curPlanet.timestamp)
        // 尾随 moon 列表（对齐 Peer::sendHELLO）：已有 moons + 尚在 orbitSeeds 中待加入的 world。
        var wanted: [(id: UInt64, ts: UInt64)] = curMoons.values.map { ($0.id, $0.timestamp) }
        for seed in seeds where curMoons[seed.worldID] == nil {
            wanted.append((seed.worldID, 0))
        }
        let moonStart = body.count
        appendBE16(&body, UInt16(wanted.count))
        for m in wanted {
            body.append(ZTWorldType.moon.rawValue)
            appendBE64(&body, m.id)
            appendBE64(&body, m.ts)
        }

        var pkt = ZTPacket(destination: peer.identity.address, source: identity.address, verb: .hello, payload: body)
        pkt.cryptField(sharedKey: peer.sharedKey,
                       start: ZTPacket.payloadOffset + moonStart,
                       length: body.count - moonStart)
        if (try? pkt.armor(sharedKey: peer.sharedKey, encrypt: false)) != nil {
            lock.lock()
            pendingHellos[pkt.packetID] = (peer.identity.address, Date())
            lock.unlock()
            sendWire(pkt.data, to: endpoint)
        }
    }

    private func sendWhois(target: ZTAddress) {
        lock.lock()
        let roots = rootAddresses.compactMap { peers[$0] }
        lock.unlock()
        for root in roots {
            guard let ep = root.directEndpoint else { continue }
            var pkt = ZTPacket(destination: root.identity.address, source: identity.address,
                               verb: .whois, payload: target.bytes)
            if (try? pkt.armor(sharedKey: root.sharedKey, encrypt: true)) != nil {
                sendWire(pkt.data, to: ep)
            }
        }
    }

    private func sendNetworkConfigRequest(to controller: PeerState) {
        let meta = ZTDictionary.encode([
            ("v", Data("7".utf8)),
            ("vend", Data("1".utf8)),
            ("pv", Data("c".utf8)),
            ("majv", Data("1".utf8)),
            ("minv", Data("e".utf8)),
            ("revv", Data("0".utf8)),
            ("mr", Data("400".utf8)),
            ("o", Data("macos/arm64".utf8)),
        ])
        var body = Data()
        appendBE64(&body, networkID)
        appendBE16(&body, UInt16(meta.count))
        body.append(meta)
        lock.lock()
        let rev = config?.revision ?? 0
        let ts = config?.timestamp ?? 0
        lock.unlock()
        appendBE64(&body, rev)
        appendBE64(&body, ts)

        var pkt = ZTPacket(destination: controller.identity.address, source: identity.address,
                           verb: .networkConfigRequest, payload: body)
        pkt.compressIfSmaller()
        sendPacket(pkt, to: controller)
    }

    /// 出站规则求值（对齐 Go SendFrame 的 filterFrame）：出站用本端规则集与本端能力集，
    /// 远端标签/ownership 按目标查已装凭据；组播目标 ZT 地址为 0。DROP 直接丢弃；
    /// TEE/WATCH 发副本；REDIRECT 改发 EXT_FRAME 到重定向目标并停发原帧。
    /// 返回 true 表示继续原发送路径。配置未到达时不求值（保持第一阶段行为）。
    private func outboundRuleGate(frame: ZTRuleFrame, destinationZT: ZTAddress) -> Bool {
        lock.lock()
        guard let cfg = config else { lock.unlock(); return true }
        let context = ZTRuleContext(
            inbound: false,
            sourceZT: identity.address,
            destinationZT: destinationZT,
            ownership: cfg.ownershipCertificates,
            localTags: cfg.tags,
            remoteTags: memberTags[destinationZT] ?? [],
            capabilities: cfg.capabilities)
        lock.unlock()
        let decision = cfg.filterFrame(frame, context: context)
        guard decision.result == .accept else { return false }
        sendRuleTees(decision, frame: frame, inbound: false)
        if let redirect = decision.redirect {
            sendRuleExtFrame(target: redirect, frame: frame, flags: 0x04, length: 0)
            return false
        }
        return true
    }

    /// 入站规则求值（对齐 Go handleFrameLocked 的 filterFrame）：入站用对端 membership
    /// 上下文（对端 caps/tags/ownership）。返回是否应继续本地交付；REDIRECT 时副本发往
    /// 目标后不再本地交付（对齐 applyInboundRuleEffects）。
    private func inboundRuleGate(frame: ZTRuleFrame, sourceZT: ZTAddress) -> Bool {
        lock.lock()
        guard let cfg = config else { lock.unlock(); return true }
        let context = ZTRuleContext(
            inbound: true,
            sourceZT: sourceZT,
            destinationZT: identity.address,
            ownership: memberOwnerships[sourceZT] ?? [],
            localTags: cfg.tags,
            remoteTags: memberTags[sourceZT] ?? [],
            capabilities: memberCaps[sourceZT] ?? [])
        lock.unlock()
        let decision = cfg.filterFrame(frame, context: context)
        guard decision.result == .accept else { return false }
        sendRuleTees(decision, frame: frame, inbound: true)
        if let redirect = decision.redirect {
            sendRuleExtFrame(target: redirect, frame: frame, flags: 0x0a, length: 0)
            return false
        }
        return true
    }

    /// 发射 TEE/WATCH 副本（EXT_FRAME）：入站 tee=0x08 watch=0x1c，出站 tee=0x02 watch=0x16
    /// （对齐 Go sendRuleTeesLocked）。主 TEE 在前、能力集 additionalTee 在后。
    private func sendRuleTees(_ decision: ZTRuleDecision, frame: ZTRuleFrame, inbound: Bool) {
        var tees: [ZTRuleDecision.Tee] = []
        if let tee = decision.tee { tees.append(tee) }
        tees.append(contentsOf: decision.additionalTees)
        for tee in tees {
            var flags: UInt8 = inbound ? 0x08 : 0x02
            if tee.watch { flags = inbound ? 0x1C : 0x16 }
            sendRuleExtFrame(target: tee.target, frame: frame, flags: flags, length: tee.length)
        }
    }

    /// 以 EXT_FRAME 向规则目标发送（截断）帧副本；目标 peer 未知时 WHOIS 索要身份
    ///（Go 的待发队列不在此实现，见报告）。length<=0 或超长时发全量（对齐 Go）。
    private func sendRuleExtFrame(target: ZTAddress, frame: ZTRuleFrame, flags: UInt8, length: Int) {
        lock.lock()
        let peer = peers[target]
        lock.unlock()
        guard let peer else {
            sendWhois(target: target)
            return
        }
        ensureCredentialsSent(to: peer)
        var body = Data()
        appendBE64(&body, networkID)
        body.append(flags)
        body.append(frame.destinationMAC)
        body.append(frame.sourceMAC)
        appendBE16(&body, frame.etherType)
        let n = (length <= 0 || length > frame.payload.count) ? frame.payload.count : length
        body.append(frame.payload.prefix(n))
        var pkt = ZTPacket(destination: target, source: identity.address, verb: .extFrame, payload: body)
        compressAdaptively(&pkt)
        sendPacket(pkt, to: peer)
    }

    /// EXT_FRAME 的 ACK 请求（flags 0x10）应答：OK(EXT_FRAME)（对齐 Go sendExtFrameACK）。
    private func sendExtFrameACK(to peer: PeerState, endpoint: WGEndpoint, packetID: UInt64) {
        var body = Data()
        body.append(ZTVerb.extFrame.rawValue)
        appendBE64(&body, packetID)
        appendBE64(&body, networkID)
        var pkt = ZTPacket(destination: peer.identity.address, source: identity.address, verb: .ok, payload: body)
        if (try? pkt.armor(sharedKey: peer.sharedKey, encrypt: true)) != nil {
            sendWire(pkt.data, to: endpoint)
        }
    }

    private func sendEthernetFrame(dstMAC: Data, etherType: UInt16, payload: Data) {
        guard dstMAC.count == 6 else { return }
        let isBroadcast = dstMAC.allSatisfy { $0 == 0xFF } || (dstMAC[0] & 0x01) != 0
        let localMAC = ZTIPLink.virtualMAC(networkID: networkID, address: identity.address)

        if isBroadcast {
            let frame = ZTRuleFrame(sourceMAC: localMAC, destinationMAC: dstMAC, etherType: etherType, payload: payload)
            guard outboundRuleGate(frame: frame, destinationZT: ZTAddress(0)) else { return }
            var body = Data(capacity: 8 + 1 + 6 + 4 + 2 + payload.count)
            appendBE64(&body, networkID)
            body.append(0) // flags
            body.append(dstMAC)
            body.append(Data(count: 4)) // ADI = 0
            appendBE16(&body, etherType)
            body.append(payload)

            lock.lock()
            let knownMembers = multicastMembers.compactMap { peers[$0] }
            let fallbackPeers = Array(peers.values)
            lock.unlock()

            if knownMembers.isEmpty {
                sendMulticastLikeToRoots()
                sendMulticastGatherToRoots()
            }
            let targets = knownMembers.isEmpty ? fallbackPeers : knownMembers
            for p in targets {
                ensureCredentialsSent(to: p)
                var pkt = ZTPacket(destination: p.identity.address, source: identity.address,
                                   verb: .multicastFrame, payload: body)
                compressAdaptively(&pkt)
                sendPacket(pkt, to: p)
            }
            return
        }

        // 单播：按 zerotier-go/mac.go 公式从虚拟 MAC 还原对端 40-bit 地址
        guard let dstAddr = ZTIPLink.address(fromMAC: dstMAC, networkID: networkID), !dstAddr.isReserved else { return }
        let frame = ZTRuleFrame(sourceMAC: localMAC, destinationMAC: dstMAC, etherType: etherType, payload: payload)
        guard outboundRuleGate(frame: frame, destinationZT: dstAddr) else { return }
        lock.lock()
        let peer = peers[dstAddr]
        lock.unlock()

        guard let peer else {
            sendWhois(target: dstAddr)
            return
        }

        ensureCredentialsSent(to: peer)

        var body = Data(capacity: 8 + 2 + payload.count)
        appendBE64(&body, networkID)
        appendBE16(&body, etherType)
        body.append(payload)

        var pkt = ZTPacket(destination: dstAddr, source: identity.address, verb: .frame, payload: body)
        compressAdaptively(&pkt)
        sendPacket(pkt, to: peer)
    }

    private func compressAdaptively(_ pkt: inout ZTPacket) {
        lock.lock()
        if compressSkipRemaining > 0 {
            compressSkipRemaining -= 1
            lock.unlock()
            return
        }
        lock.unlock()

        let before = pkt.data.count
        pkt.compressIfSmaller()
        let shrunk = pkt.data.count < before

        lock.lock()
        if shrunk {
            compressMissStreak = 0
        } else {
            compressMissStreak += 1
            if compressMissStreak >= 8 {
                compressMissStreak = 0
                compressSkipRemaining = 64
            }
        }
        lock.unlock()
    }

    /// private 网络入站门控（对齐上游 `Network::gate` 与 zerotier-go 的 `allows`）：
    /// public 网络全放行；private 时须持有对方已验签 COM，且其各 qualifier 与
    /// 本节点 COM 在各自 maxDelta 内一致（含身份哈希校验）。配置未到达时不门控
    /// （保持现状的保守兼容：配置到达后立即生效）。
    private func peerAllowedOnNetwork(_ addr: ZTAddress, identity: ZTIdentity) -> Bool {
        lock.lock(); defer { lock.unlock() }
        guard let cfg = config else { return true }
        if cfg.isPublic { return true }
        guard let ourCOM, let peerCOM = memberCOMs[addr] else { return false }
        let hash = ZTCertificateOfMembership.publicKeyHash(address: addr, publicKey: identity.publicKey)
        return ourCOM.agrees(with: peerCOM, otherPublicKeyHash: hash)
    }

    /// 向未通过门控的 peer 回一个 ERROR_NEED_MEMBERSHIP_CERTIFICATE（0x06）
    /// 索要凭据（对齐上游 `_sendErrorNeedCredentials`），每 peer 至多 1 秒一条。
    private func sendNeedCredentials(to peer: PeerState, endpoint: WGEndpoint,
                                     inReVerb: ZTVerb, packetID: UInt64) {
        lock.lock()
        let now = Date()
        let last = peers[peer.identity.address]?.comErrorSentAt ?? .distantPast
        if now.timeIntervalSince(last) < 1 {
            lock.unlock()
            return
        }
        peers[peer.identity.address]?.comErrorSentAt = now
        lock.unlock()
        var body = Data()
        body.append(inReVerb.rawValue)
        appendBE64(&body, packetID)
        body.append(0x06)
        appendBE64(&body, networkID)
        var pkt = ZTPacket(destination: peer.identity.address, source: identity.address,
                           verb: .error, payload: body)
        if (try? pkt.armor(sharedKey: peer.sharedKey, encrypt: true)) != nil {
            sendWire(pkt.data, to: endpoint)
        }
    }

    /// 安装对端 COM：签名须由控制器身份验证、issuedTo 须为签发对象；
    /// 控制器身份未知时暂存并 WHOIS，身份到达后经 retryPendingCOMs 补验。
    private func installCOM(_ com: ZTCertificateOfMembership, raw: Data) {
        guard com.networkID == networkID, !com.issuedTo.isZero else { return }
        let ctrlAddr = ZTAddress.controller(ofNetworkID: networkID)
        lock.lock()
        guard let ctrlPeer = peers[ctrlAddr] else {
            if pendingCOMs[com.issuedTo] == nil {
                pendingCOMs[com.issuedTo] = raw
            }
            lock.unlock()
            sendWhois(target: ctrlAddr)
            return
        }
        lock.unlock()
        guard com.verify(controller: ctrlPeer.identity) else {
            Diag.log("zerotier", "COM 验签失败 issuedTo=\(com.issuedTo) signedBy=\(com.signedBy)")
            return
        }
        lock.lock()
        if let existing = memberCOMs[com.issuedTo], com.timestamp < existing.timestamp {
            lock.unlock()
            return
        }
        memberCOMs[com.issuedTo] = com
        pendingCOMs.removeValue(forKey: com.issuedTo)
        lock.unlock()
        Diag.log("zerotier", "COM 已安装 issuedTo=\(com.issuedTo) ts=\(com.timestamp)")
    }

    private func retryPendingCOMs() {
        lock.lock()
        let pending = pendingCOMs
        pendingCOMs.removeAll()
        lock.unlock()
        for (_, raw) in pending {
            if let (com, _) = try? ZTCertificateOfMembership.parse(raw, offset: 0) {
                installCOM(com, raw: raw)
            }
        }
    }

    private func credentialRevokedLocked(target: ZTAddress, type: UInt8, id: UInt32, timestamp: UInt64) -> Bool {
        guard let thresholds = revocationThresholds[target] else { return false }
        let key = UInt64(type) << 32 | UInt64(id)
        if let t = thresholds[key], timestamp <= t { return true }
        if id != 0, let t = thresholds[UInt64(type) << 32], timestamp <= t { return true }
        return false
    }

    private func deferCredential(kind: UInt8, raw: Data) {
        lock.lock()
        if pendingCredentials.count < 256 {
            pendingCredentials.append((kind: kind, raw: raw))
        }
        lock.unlock()
    }

    /// 安装对端标签：signedBy 须为控制器且验签通过（对齐上游 addCredential(Tag) 模板：
    /// 同 id 旧时间戳拒绝、同 id 新时间戳替换、被吊销拒绝）。控制器未知则暂存并 WHOIS。
    private func installTag(_ tag: ZTTag, raw: Data) {
        guard tag.networkID == networkID, !tag.issuedTo.isZero else { return }
        let ctrlAddr = ZTAddress.controller(ofNetworkID: networkID)
        lock.lock()
        guard let ctrlPeer = peers[ctrlAddr] else {
            lock.unlock()
            deferCredential(kind: 3, raw: raw)
            sendWhois(target: ctrlAddr)
            return
        }
        lock.unlock()
        guard tag.verify(controller: ctrlPeer.identity) else {
            Diag.log("zerotier", "Tag 验签失败 issuedTo=\(tag.issuedTo) id=\(tag.id)")
            return
        }
        lock.lock()
        if credentialRevokedLocked(target: tag.issuedTo, type: 3, id: tag.id, timestamp: tag.timestamp) {
            lock.unlock()
            return
        }
        var tags = memberTags[tag.issuedTo] ?? []
        if let idx = tags.firstIndex(where: { $0.id == tag.id }) {
            guard tag.timestamp >= tags[idx].timestamp else { lock.unlock(); return }
            tags[idx] = tag
        } else {
            guard tags.count < 128 else { lock.unlock(); return }
            tags.append(tag)
        }
        memberTags[tag.issuedTo] = tags
        lock.unlock()
    }

    /// 安装对端 ownership 证书（语义同 installTag，类型 4）。
    private func installOwnership(_ cert: ZTCertificateOfOwnership, raw: Data) {
        guard cert.networkID == networkID, !cert.issuedTo.isZero else { return }
        let ctrlAddr = ZTAddress.controller(ofNetworkID: networkID)
        lock.lock()
        guard let ctrlPeer = peers[ctrlAddr] else {
            lock.unlock()
            deferCredential(kind: 4, raw: raw)
            sendWhois(target: ctrlAddr)
            return
        }
        lock.unlock()
        guard cert.verify(controller: ctrlPeer.identity) else {
            Diag.log("zerotier", "COO 验签失败 issuedTo=\(cert.issuedTo) id=\(cert.id)")
            return
        }
        lock.lock()
        if credentialRevokedLocked(target: cert.issuedTo, type: 4, id: cert.id, timestamp: cert.timestamp) {
            lock.unlock()
            return
        }
        var certs = memberOwnerships[cert.issuedTo] ?? []
        if let idx = certs.firstIndex(where: { $0.id == cert.id }) {
            guard cert.timestamp >= certs[idx].timestamp else { lock.unlock(); return }
            certs[idx] = cert
        } else {
            guard certs.count < 4 else { lock.unlock(); return }
            certs.append(cert)
        }
        memberOwnerships[cert.issuedTo] = certs
        lock.unlock()
    }

    /// 安装对端能力：托管链首环 From 须为控制器、逐环验签（签名者身份缺失则暂存并 WHOIS）。
    private func installCapability(_ cap: ZTCapability, raw: Data) {
        guard cap.networkID == networkID, !cap.issuedTo.isZero else { return }
        let (missing, valid) = cap.verify { [self] addr in
            lock.lock(); defer { lock.unlock() }
            return peers[addr]?.identity
        }
        guard valid else {
            if let missing {
                deferCredential(kind: 2, raw: raw)
                sendWhois(target: missing)
            } else {
                Diag.log("zerotier", "Capability 托管链验签失败 id=\(cap.id) issuedTo=\(cap.issuedTo)")
            }
            return
        }
        lock.lock()
        if credentialRevokedLocked(target: cap.issuedTo, type: 2, id: cap.id, timestamp: cap.timestamp) {
            lock.unlock()
            return
        }
        var caps = memberCaps[cap.issuedTo] ?? []
        if let idx = caps.firstIndex(where: { $0.id == cap.id }) {
            guard cap.timestamp >= caps[idx].timestamp else { lock.unlock(); return }
            caps[idx] = cap
        } else {
            guard caps.count < 128 else { lock.unlock(); return }
            caps.append(cap)
        }
        memberCaps[cap.issuedTo] = caps
        lock.unlock()
    }

    /// 安装吊销：验签后记录阈值并剔除已存储的匹配凭据（对齐 Go addRevocationLocked；
    /// 快速传播不在此处做——本节点不转发吊销，见报告）。
    private func installRevocation(_ rev: ZTRevocation, raw: Data) {
        guard rev.networkID == networkID else { return }
        let ctrlAddr = ZTAddress.controller(ofNetworkID: networkID)
        lock.lock()
        guard let ctrlPeer = peers[ctrlAddr] else {
            lock.unlock()
            deferCredential(kind: 6, raw: raw)
            sendWhois(target: ctrlAddr)
            return
        }
        lock.unlock()
        guard rev.verify(controller: ctrlPeer.identity) else {
            Diag.log("zerotier", "Revocation 验签失败 target=\(rev.target) type=\(rev.credentialType)")
            return
        }
        lock.lock()
        var thresholds = revocationThresholds[rev.target] ?? [:]
        let key = UInt64(rev.credentialType) << 32 | UInt64(rev.credentialID)
        if (thresholds[key] ?? 0) < rev.threshold { thresholds[key] = rev.threshold }
        // 任一吊销同时抬升目标的 COM 阈值（Go addRevocationLocked 语义）。
        let comKey = UInt64(1) << 32
        if (thresholds[comKey] ?? 0) < rev.threshold { thresholds[comKey] = rev.threshold }
        revocationThresholds[rev.target] = thresholds
        let credID = rev.credentialID
        let thr = rev.threshold
        switch rev.credentialType {
        case 1:
            if let com = memberCOMs[rev.target], com.timestamp <= thr {
                memberCOMs.removeValue(forKey: rev.target)
            }
        case 2:
            memberCaps[rev.target] = (memberCaps[rev.target] ?? []).filter {
                (credID != 0 && $0.id != credID) || $0.timestamp > thr
            }
        case 3:
            memberTags[rev.target] = (memberTags[rev.target] ?? []).filter {
                (credID != 0 && $0.id != credID) || $0.timestamp > thr
            }
        case 4:
            memberOwnerships[rev.target] = (memberOwnerships[rev.target] ?? []).filter {
                (credID != 0 && $0.id != credID) || $0.timestamp > thr
            }
        default:
            break
        }
        lock.unlock()
    }

    /// 身份经 WHOIS 到达后补装此前因缺签名者身份而暂存的凭据。
    private func retryPendingCredentials() {
        lock.lock()
        let pending = pendingCredentials
        pendingCredentials.removeAll()
        lock.unlock()
        for (kind, raw) in pending {
            switch kind {
            case 2:
                if let (cap, _) = try? ZTCapability.parse(raw, offset: 0) { installCapability(cap, raw: raw) }
            case 3:
                if let (tag, _) = try? ZTTag.parse(raw, offset: 0) { installTag(tag, raw: raw) }
            case 4:
                if let (cert, _) = try? ZTCertificateOfOwnership.parse(raw, offset: 0) { installOwnership(cert, raw: raw) }
            case 6:
                if let (rev, _) = try? ZTRevocation.parse(raw, offset: 0) { installRevocation(rev, raw: raw) }
            default:
                break
            }
        }
    }

    /// 解析 NETWORK_CREDENTIALS 载荷（对齐 Go handleNetworkCredentialsPayloadLocked）：
    /// COM 序列以 0x00 终结，其后依次为 cap/tag/revocation/coo 四个 u16 计数段。
    /// 各段计数越上限或条目不可解析即停手（已装凭据保留，与上游逐项安装后报错一致）。
    private func handleNetworkCredentials(payload: Data, from srcAddr: ZTAddress) {
        let bytes = [UInt8](payload)
        var pos = 0
        func be16() -> Int? {
            guard pos + 2 <= bytes.count else { return nil }
            let v = (Int(bytes[pos]) << 8) | Int(bytes[pos + 1]); pos += 2; return v
        }
        while pos < bytes.count, bytes[pos] != 0 {
            guard let (com, consumed) = try? ZTCertificateOfMembership.parse(payload, offset: pos),
                  consumed > 0 else { return }
            installCOM(com, raw: Data(bytes[pos..<(pos + consumed)]))
            pos += consumed
        }
        guard pos < bytes.count else { return }
        pos += 1 // COM 终结符
        guard pos < bytes.count else { return }

        guard let capCount = be16(), capCount <= 128 else { return }
        for _ in 0..<capCount {
            guard let (cap, consumed) = try? ZTCapability.parse(payload, offset: pos), consumed > 0 else { return }
            installCapability(cap, raw: Data(bytes[pos..<(pos + consumed)]))
            pos += consumed
        }
        guard pos < bytes.count else { return }

        guard let tagCount = be16(), tagCount <= 128 else { return }
        for _ in 0..<tagCount {
            guard let (tag, consumed) = try? ZTTag.parse(payload, offset: pos), consumed > 0 else { return }
            installTag(tag, raw: Data(bytes[pos..<(pos + consumed)]))
            pos += consumed
        }
        guard pos < bytes.count else { return }

        guard let revCount = be16(), revCount <= 64 else { return }
        for _ in 0..<revCount {
            guard let (rev, consumed) = try? ZTRevocation.parse(payload, offset: pos), consumed > 0 else { return }
            installRevocation(rev, raw: Data(bytes[pos..<(pos + consumed)]))
            pos += consumed
        }
        guard pos < bytes.count else { return }

        guard let cooCount = be16(), cooCount <= 4 else { return }
        for _ in 0..<cooCount {
            guard let (cert, consumed) = try? ZTCertificateOfOwnership.parse(payload, offset: pos), consumed > 0 else { return }
            installOwnership(cert, raw: Data(bytes[pos..<(pos + consumed)]))
            pos += consumed
        }
    }

    /// 配置应用后的附带处理：解析本节点 COM；策略条目计数每 revision 记录一次。
    private func noteConfigApplied(_ cfg: ZTNetworkConfig) {
        let parsed: ZTCertificateOfMembership? = cfg.comRaw.flatMap { raw in
            (try? ZTCertificateOfMembership.parse(raw, offset: 0)).map { $0.cert }
        }
        lock.lock()
        ourCOM = parsed
        let shouldLog = (cfg.hasRules || cfg.hasCapabilities || cfg.hasTags)
            && cfg.revision != lastPolicyWarnRevision
        if shouldLog { lastPolicyWarnRevision = cfg.revision }
        lock.unlock()
        if shouldLog {
            Diag.log("zerotier", "网络配置策略条目已启用（rev=\(cfg.revision) rules=\(cfg.rules.count) caps=\(cfg.capabilities.count) tags=\(cfg.tags.count) coo=\(cfg.ownershipCertificates.count)）：入/出帧按规则集求值")
        }
    }

    private func ensureCredentialsSent(to peer: PeerState) {
        guard !peer.isRoot else { return }
        let now = Date()
        lock.lock()
        guard let cfg = config,
              (cfg.comRaw != nil && !cfg.comRaw!.isEmpty)
                || !cfg.capabilities.isEmpty || !cfg.tags.isEmpty
                || !cfg.ownershipCertificates.isEmpty else {
            lock.unlock()
            return
        }
        let needsPush = (peer.lastComRevision != cfg.revision) || (now.timeIntervalSince(peer.lastComSentAt) > 300)
        if needsPush {
            peers[peer.identity.address]?.lastComRevision = cfg.revision
            peers[peer.identity.address]?.lastComSentAt = now
        }
        lock.unlock()

        if needsPush {
            sendNetworkCredentials(to: peer)
        }
    }

    /// 与上游 Membership::pushCredentials 一致：COM 原文 + 0x00 终结符 +
    /// cap/tag/revocation/coo 四个 u16 计数段；本节点被签发的 caps/tags/COO 全部发出，
    /// 单包放不下时按段分片续发（COM 仅首包）。吊销段计数恒 0（吊销不由此路径传播）。
    private func sendNetworkCredentials(to peer: PeerState) {
        lock.lock()
        guard let cfg = config else { lock.unlock(); return }
        let comRaw = (cfg.comRaw?.isEmpty ?? true) ? nil : cfg.comRaw
        let caps = cfg.capabilities.map { $0.raw }
        let tags = cfg.tags.map { $0.raw }
        let coos = cfg.ownershipCertificates.map { $0.raw }
        lock.unlock()
        guard comRaw != nil || !caps.isEmpty || !tags.isEmpty || !coos.isEmpty else { return }

        let capacity = ZTPacket.maxSize - ZTPacket.minSize - 16
        var capAt = 0, tagAt = 0, cooAt = 0
        var sendCOM = comRaw != nil
        while sendCOM || capAt < caps.count || tagAt < tags.count || cooAt < coos.count {
            var body = Data()
            if sendCOM, let comRaw {
                body.append(comRaw)
                sendCOM = false
            }
            body.append(0)
            var counts: [(at: Int, count: Int)] = []
            func appendSection(_ items: [Data], _ at: inout Int) {
                let countAt = body.count
                body.append(contentsOf: [0, 0])
                var n = 0
                while at < items.count, body.count + items[at].count <= capacity {
                    body.append(items[at])
                    at += 1
                    n += 1
                }
                counts.append((countAt, n))
            }
            appendSection(caps, &capAt)
            appendSection(tags, &tagAt)
            body.append(contentsOf: [0, 0]) // revocations
            appendSection(coos, &cooAt)
            // 某段有待发条目却一条未放入（单条超容）时停手，避免死循环。
            let progressed = counts.reduce(0) { $0 + $1.count } > 0 || body.count > 9
            for (at, n) in counts {
                body[body.startIndex + at] = UInt8((n >> 8) & 0xFF)
                body[body.startIndex + at + 1] = UInt8(n & 0xFF)
            }
            guard progressed else {
                Diag.log("zerotier", "凭据单包发送停手：单条凭据超过单包容量")
                return
            }
            var pkt = ZTPacket(destination: peer.identity.address, source: identity.address,
                               verb: .networkCredentials, payload: body)
            pkt.compressIfSmaller()
            sendPacket(pkt, to: peer)
        }
    }

    private func sendMulticastLikeToRoots() {
        var body = Data(capacity: 8 + 6 + 4)
        appendBE64(&body, networkID)
        body.append(contentsOf: [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF])
        body.append(Data(count: 4)) // ADI = 0

        lock.lock()
        let roots = rootAddresses.compactMap { peers[$0] }
        let ctrl = peers[ZTAddress.controller(ofNetworkID: networkID)]
        lock.unlock()

        var targets = roots
        if let ctrl, !targets.contains(where: { $0.identity.address == ctrl.identity.address }) {
            targets.append(ctrl)
        }
        for t in targets {
            let pkt = ZTPacket(destination: t.identity.address, source: identity.address,
                               verb: .multicastLike, payload: body)
            sendPacket(pkt, to: t)
        }
    }

    private func sendMulticastGatherToRoots() {
        lock.lock()
        let comRaw = (config?.comRaw?.isEmpty ?? true) ? nil : config?.comRaw
        let roots = rootAddresses.compactMap { peers[$0] }
        let ctrl = peers[ZTAddress.controller(ofNetworkID: networkID)]
        lock.unlock()

        var body = Data(capacity: 8 + 1 + 6 + 4 + 4 + (comRaw?.count ?? 0))
        appendBE64(&body, networkID)
        body.append(comRaw != nil ? 0x01 : 0x00) // flags (bit 0 = COM follows)
        body.append(contentsOf: [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF])
        body.append(Data(count: 4)) // ADI = 0
        var gatherLimit = UInt32(16).bigEndian
        Swift.withUnsafeBytes(of: &gatherLimit) { body.append(contentsOf: $0) }
        if let comRaw {
            body.append(comRaw)
        }

        var targets = roots
        if let ctrl, !targets.contains(where: { $0.identity.address == ctrl.identity.address }) {
            targets.append(ctrl)
        }
        for t in targets {
            let pkt = ZTPacket(destination: t.identity.address, source: identity.address,
                               verb: .multicastGather, payload: body)
            sendPacket(pkt, to: t)
        }
    }

    static func fragmentPacket(_ wire: Data, maxUDPPayload: Int = ZTNode.maxUDPPayload) -> [Data] {
        guard wire.count > maxUDPPayload, wire.count >= ZTPacket.minSize else { return [wire] }
        let contChunkSize = maxUDPPayload - 15
        guard contChunkSize > 0 else { return [wire] }
        let remaining = wire.count - maxUDPPayload
        let contCount = (remaining + contChunkSize - 1) / contChunkSize
        let totalFrags = 1 + contCount
        guard totalFrags <= 7 else { return [wire] }

        var head = Data(wire.prefix(maxUDPPayload))
        head[head.startIndex + ZTPacket.flagsOffset] |= ZTPacket.flagFragmented
        var out = [head]

        var off = maxUDPPayload
        for fragNo in 1..<totalFrags {
            let end = min(off + contChunkSize, wire.count)
            var frag = Data(capacity: 15 + (end - off))
            frag.append(wire[wire.startIndex..<(wire.startIndex + 8)])
            frag.append(wire[(wire.startIndex + 8)..<(wire.startIndex + 13)])
            frag.append(0xFF) // ZT_PACKET_FRAGMENT_INDICATOR
            frag.append(UInt8(((fragNo & 0x0F) << 4) | (totalFrags & 0x0F)))
            frag.append(wire[(wire.startIndex + off)..<(wire.startIndex + end)])
            out.append(frag)
            off = end
        }
        return out
    }

    private func sendPacket(_ packet: ZTPacket, to peer: PeerState) {
        var pkt = packet
        guard (try? pkt.armor(sharedKey: peer.sharedKey, encrypt: true)) != nil else { return }
        let wireParts = pkt.data.count > Self.maxUDPPayload ? Self.fragmentPacket(pkt.data) : [pkt.data]

        lock.lock()
        let relayEP = bestRootRelayEndpointLocked()
        lock.unlock()

        let targetEP = peer.directEndpoint ?? relayEP
        guard let targetEP else { return }
        for w in wireParts {
            udp.send(w, to: targetEP)
        }
    }

    // MARK: - VL1 入站报文处理

    private func handleDatagram(_ data: Data, from srcEP: WGEndpoint) {
        if data.count >= 16,
           let dest = ZTAddress(bytes: Data(data[8..<13])),
           dest == identity.address,
           data[13] == 0xFF {
            if let assembled = reassembleFragment(data) {
                handleDatagram(assembled, from: srcEP)
            }
            return
        }
        guard var pkt = ZTPacket(wire: data),
              pkt.destination == identity.address else { return }
        if pkt.isFragmented {
            if let assembled = reassembleFragment(data) {
                handleDatagram(assembled, from: srcEP)
            }
            return
        }
        let srcAddr = pkt.source

        if pkt.cipher == .c25519Poly1305None && pkt.verb == .hello {
            handleCleartextHello(&pkt, from: srcEP)
            return
        }

        lock.lock()
        guard let peer = peers[srcAddr] else {
            lock.unlock()
            sendWhois(target: srcAddr)
            return
        }
        lock.unlock()

        let rawCipher = pkt.cipher.rawValue
        do {
            try pkt.dearmor(sharedKey: peer.sharedKey)
            try pkt.uncompress()
        } catch ZTError.unsupportedCipher {
            Diag.log("zerotier", "丢弃不支持的加密套件 cipher=\(rawCipher) src=\(srcAddr)")
            return
        } catch {
            return
        }

        // Per-peer 防重放校验（仅在 Poly1305 认证通过后记录 packetID）
        lock.lock()
        guard peers[srcAddr]?.acceptPacketID(pkt.packetID) == true else {
            lock.unlock()
            return
        }
        peers[srcAddr]?.lastReceive = Date()
        if pkt.hops == 0, case .udp = srcEP {
            peers[srcAddr]?.directEndpoint = srcEP
            // 学习到的直连端点也记入候选集，供路径过期后重探（Z3 最小语义）。
            if peers[srcAddr]?.candidateEndpoints.contains(srcEP) != true {
                peers[srcAddr]?.candidateEndpoints.append(srcEP)
            }
        }
        lock.unlock()

        let payload = pkt.payload
        switch pkt.verb {
        case .hello:
            let req = Self.parseHelloWorldRequest(payload: payload, sharedKey: peer.sharedKey, packetID: pkt.packetID)
            replyOK(inRePacketID: pkt.packetID, inReVerb: .hello, to: peer, endpoint: srcEP,
                    peerPlanetID: req?.planetID ?? 0, peerPlanetTS: req?.planetTS ?? 0,
                    peerMoons: req?.moons ?? [])

        case .echo:
            replyOK(inRePacketID: pkt.packetID, inReVerb: .echo, to: peer, endpoint: srcEP)

        case .ok:
            handleOK(payload: payload, from: srcAddr)

        case .error:
            if payload.count >= 18 {
                let errCode = payload[payload.startIndex + 9]
                // 0x06 = ERROR_NEED_MEMBERSHIP_CERTIFICATE（对端索要我方 COM）；
                // 此前误判为 0x05（UNSUPPORTED_OPERATION），官方 peer 的凭据请求
                // 会被漏掉、COM 永不送达。载荷在错误码后带 nwid（BE64）。
                if errCode == 0x06, readBE64(payload, 10) == networkID {
                    sendNetworkCredentials(to: peer)
                }
            }

        case .networkCredentials:
            handleNetworkCredentials(payload: payload, from: srcAddr)

        case .rendezvous:
            handleRendezvous(payload: payload)

        case .pushDirectPaths:
            handlePushDirectPaths(payload: payload, from: srcAddr)

        case .networkConfig:
            handleNetworkConfigChunk(payload: payload, packetID: pkt.packetID)

        case .frame:
            guard payload.count >= 10 else { return }
            let nwid = readBE64(payload, 0)
            guard nwid == networkID else { return }
            guard peerAllowedOnNetwork(srcAddr, identity: peer.identity) else {
                sendNeedCredentials(to: peer, endpoint: srcEP, inReVerb: pkt.verb, packetID: pkt.packetID)
                return
            }
            let etherType = readBE16(payload, 8)
            let ethPayload = Data(payload.dropFirst(10))
            let srcMAC = ZTIPLink.virtualMAC(networkID: nwid, address: srcAddr)
            let dstMAC = ZTIPLink.virtualMAC(networkID: nwid, address: identity.address)
            let frame = ZTRuleFrame(sourceMAC: srcMAC, destinationMAC: dstMAC, etherType: etherType, payload: ethPayload)
            guard inboundRuleGate(frame: frame, sourceZT: srcAddr) else { return }
            deliverL2ToIPLink(srcMAC: srcMAC, etherType: etherType, payload: ethPayload)

        case .extFrame:
            guard payload.count >= 9 else { return }
            let nwid = readBE64(payload, 0)
            guard nwid == networkID else { return }
            let extFlags = payload[payload.startIndex + 8]
            var pos = 9
            if extFlags & 0x01 != 0 {
                // 桥接帧携带的嵌入 COM：先安装再走门控（对齐 Go handleExtFrameLocked）。
                guard let (com, consumed) = try? ZTCertificateOfMembership.parse(payload, offset: pos),
                      consumed > 0 else { return }
                installCOM(com, raw: Data(payload[(payload.startIndex + pos)..<(payload.startIndex + pos + consumed)]))
                pos += consumed
            }
            guard payload.count - pos >= 14 else { return }
            let ackRequested = extFlags & 0x10 != 0
            func extAckAndReturn() {
                if ackRequested { sendExtFrameACK(to: peer, endpoint: srcEP, packetID: pkt.packetID) }
            }
            guard peerAllowedOnNetwork(srcAddr, identity: peer.identity) else {
                sendNeedCredentials(to: peer, endpoint: srcEP, inReVerb: pkt.verb, packetID: pkt.packetID)
                extAckAndReturn()
                return
            }
            let base = payload.startIndex + pos
            let dstMAC = Data(payload[base..<(base + 6)])
            let srcMAC = Data(payload[(base + 6)..<(base + 12)])
            let etherType = readBE16(payload, pos + 12)
            let ethPayload = Data(payload.dropFirst(pos + 14))
            let frame = ZTRuleFrame(sourceMAC: srcMAC, destinationMAC: dstMAC, etherType: etherType, payload: ethPayload)
            guard inboundRuleGate(frame: frame, sourceZT: srcAddr) else {
                extAckAndReturn()
                return
            }
            deliverL2ToIPLink(srcMAC: srcMAC, etherType: etherType, payload: ethPayload)
            extAckAndReturn()

        case .multicastFrame:
            guard payload.count >= 9 else { return }
            let nwid = readBE64(payload, 0)
            guard nwid == networkID else { return }
            let mcastFlags = payload[payload.startIndex + 8]
            var pos = 9
            if mcastFlags & 0x01 != 0 {
                guard let (com, consumed) = try? ZTCertificateOfMembership.parse(payload, offset: pos),
                      consumed > 0 else { return }
                installCOM(com, raw: Data(payload[(payload.startIndex + pos)..<(payload.startIndex + pos + consumed)]))
                pos += consumed
            }
            guard peerAllowedOnNetwork(srcAddr, identity: peer.identity) else {
                sendNeedCredentials(to: peer, endpoint: srcEP, inReVerb: pkt.verb, packetID: pkt.packetID)
                return
            }
            if mcastFlags & 0x02 != 0 {
                guard payload.count - pos >= 4 else { return }
                pos += 4 // gatherLimit
            }
            var srcMAC = ZTIPLink.virtualMAC(networkID: nwid, address: srcAddr)
            if mcastFlags & 0x04 != 0 {
                guard payload.count - pos >= 6 else { return }
                let sBase = payload.startIndex + pos
                srcMAC = Data(payload[sBase..<(sBase + 6)])
                pos += 6
            }
            guard payload.count - pos >= 12 else { return }
            let dBase = payload.startIndex + pos
            let dstMAC = Data(payload[dBase..<(dBase + 6)])
            pos += 10 // dstMAC (6) + ADI (4)
            let etherType = readBE16(payload, pos)
            let ethPayload = Data(payload.dropFirst(pos + 2))
            let frame = ZTRuleFrame(sourceMAC: srcMAC, destinationMAC: dstMAC, etherType: etherType, payload: ethPayload)
            guard inboundRuleGate(frame: frame, sourceZT: srcAddr) else { return }
            deliverL2ToIPLink(srcMAC: srcMAC, etherType: etherType, payload: ethPayload)

        default:
            break
        }
    }

    private func handleCleartextHello(_ pkt: inout ZTPacket, from srcEP: WGEndpoint) {
        let body = pkt.payload
        guard body.count >= 13 + 72,
              let (senderID, _) = try? ZTIdentity.parseBinary(body, offset: 13),
              senderID.address == pkt.source,
              let sharedKey = try? identity.agree(with: senderID) else { return }
        guard (try? pkt.dearmor(sharedKey: sharedKey)) != nil else { return }

        lock.lock()
        let alreadyKnown = (peers[senderID.address] != nil)
        lock.unlock()
        // 对陌生节点先做 2 MiB PoW 地址合法性校验，防止伪造身份污染对端表
        if !alreadyKnown {
            guard (try? senderID.validate()) != nil else { return }
        }

        lock.lock()
        var state = peers[senderID.address] ?? PeerState(identity: senderID, sharedKey: sharedKey)
        state.identity = senderID
        state.sharedKey = sharedKey
        if pkt.hops == 0, case .udp = srcEP {
            state.directEndpoint = srcEP
            if !state.candidateEndpoints.contains(srcEP) {
                state.candidateEndpoints.append(srcEP)
            }
        }
        state.lastReceive = Date()
        guard state.acceptPacketID(pkt.packetID) else {
            lock.unlock()
            return
        }
        peers[senderID.address] = state
        lock.unlock()

        let req = Self.parseHelloWorldRequest(payload: pkt.payload, sharedKey: sharedKey, packetID: pkt.packetID)
        replyOK(inRePacketID: pkt.packetID, inReVerb: .hello, to: state, endpoint: srcEP,
                peerPlanetID: req?.planetID ?? 0, peerPlanetTS: req?.planetTS ?? 0,
                peerMoons: req?.moons ?? [])
    }

    /// 解析 HELLO 尾随的世界请求段（对齐 `_doHELLO`）：
    /// `[externalAddr][planetID][planetTS][moonCount:u16BE][type,id,ts]…`，
    /// moon 段在 armor 之外另以 cryptField 加密，解析前先解密副本。
    static func parseHelloWorldRequest(payload: Data, sharedKey: Data, packetID: UInt64)
        -> (planetID: UInt64, planetTS: UInt64, moons: [(id: UInt64, ts: UInt64)])? {
        // 身份从 offset 13 起（proto1+major1+minor1+rev2+ts8）
        guard let (_, consumed) = try? ZTIdentity.parseBinary(payload, offset: 13) else { return nil }
        var pos = 13 + consumed
        guard let (_, epN) = try? ZTWorld.parseInetAddress(payload, offset: pos) else { return (0, 0, []) }
        pos += epN
        guard payload.count - pos >= 16 else { return (0, 0, []) }
        func be64(_ at: Int) -> UInt64 {
            var v: UInt64 = 0
            for k in 0..<8 { v = (v << 8) | UInt64(payload[payload.startIndex + at + k]) }
            return v
        }
        let planetID = be64(pos); let planetTS = be64(pos + 8)
        pos += 16
        var moons: [(UInt64, UInt64)] = []
        if payload.count - pos >= 2 {
            // cryptField 解密：构造仅含 packetID 头的临时包复用 ZTPacket.cryptField，
            // IV 取 packetID 大端字节（末字节掩低3位）。
            var tail = Data(payload[pos..<payload.endIndex])
            var tmp = Data(count: ZTPacket.payloadOffset)
            var idBytes = Data()
            for shift in stride(from: 56, through: 0, by: -8) {
                idBytes.append(UInt8((packetID >> UInt64(shift)) & 0xFF))
            }
            tmp.replaceSubrange(0..<8, with: idBytes)
            tmp.append(tail)
            var wrap = ZTPacket(wire: tmp) ?? ZTPacket(destination: ZTAddress(0), source: ZTAddress(0), verb: .nop)
            wrap.cryptField(sharedKey: sharedKey, start: ZTPacket.payloadOffset, length: tail.count)
            tail = Data(wrap.data[wrap.data.startIndex + ZTPacket.payloadOffset..<wrap.data.endIndex])
            let count = (Int(tail[tail.startIndex]) << 8) | Int(tail[tail.startIndex + 1])
            var off = 2
            for _ in 0..<count {
                guard off + 17 <= tail.count else { break }
                if tail[tail.startIndex + off] == ZTWorldType.moon.rawValue {
                    var id: UInt64 = 0; var ts: UInt64 = 0
                    for k in 0..<8 {
                        id = (id << 8) | UInt64(tail[tail.startIndex + off + 1 + k])
                        ts = (ts << 8) | UInt64(tail[tail.startIndex + off + 9 + k])
                    }
                    moons.append((id, ts))
                }
                off += 17
            }
        }
        return (planetID, planetTS, moons)
    }

    private func replyOK(inRePacketID: UInt64, inReVerb: ZTVerb, to peer: PeerState, endpoint: WGEndpoint,
                         peerPlanetID: UInt64 = 0, peerPlanetTS: UInt64 = 0,
                         peerMoons: [(id: UInt64, ts: UInt64)] = []) {
        var body = Data()
        body.append(inReVerb.rawValue)
        appendBE64(&body, inRePacketID)
        if inReVerb == .hello {
            appendBE64(&body, UInt64(Date().timeIntervalSince1970 * 1000))
            body.append(12); body.append(1); body.append(14); appendBE16(&body, 0)
            ZTWorld.appendInetAddress(endpoint, to: &body)
            // 世界更新段（对齐 _doHELLO 的 OK 构建）：peer 的 planet 比 ours 旧（同 id）
            // 或 peer 请求的 moon 比 ours 旧时回带新版世界，2B BE16 长度占位后回填。
            lock.lock()
            let curPlanet = currentPlanet
            let curMoons = moons
            lock.unlock()
            var worlds = Data()
            if peerPlanetID != 0, peerPlanetID == curPlanet.id, curPlanet.timestamp > peerPlanetTS {
                worlds.append(curPlanet.serialize(forSign: false))
            }
            for m in curMoons.values {
                if let req = peerMoons.first(where: { $0.id == m.id }), m.timestamp > req.ts {
                    worlds.append(m.serialize(forSign: false))
                }
            }
            appendBE16(&body, UInt16(worlds.count))
            body.append(worlds)
        }
        var pkt = ZTPacket(destination: peer.identity.address, source: identity.address, verb: .ok, payload: body)
        if (try? pkt.armor(sharedKey: peer.sharedKey, encrypt: true)) != nil {
            sendWire(pkt.data, to: endpoint)
        }
    }

    private func handleOK(payload: Data, from srcAddr: ZTAddress) {
        guard payload.count >= 9 else { return }
        let inReVerb = ZTVerb(rawValue: payload[payload.startIndex]) ?? .nop
        let inRePacketID = readBE64(payload, 1)
        let rest = Data(payload.dropFirst(9))
        switch inReVerb {
        case .hello:
            let now = Date()
            lock.lock()
            if let probe = pendingHellos.removeValue(forKey: inRePacketID), probe.addr == srcAddr {
                let sample = now.timeIntervalSince(probe.sentAt)
                if let prev = peers[srcAddr]?.rtt {
                    peers[srcAddr]?.rtt = prev * 0.7 + sample * 0.3
                } else {
                    peers[srcAddr]?.rtt = sample
                }
            }
            lock.unlock()
            handleHelloWorldUpdates(rest: rest, from: srcAddr)
        case .whois:
            if let (peerID, _) = try? ZTIdentity.parseBinary(rest, offset: 0),
               (try? peerID.validate()) != nil,
               let sharedKey = try? identity.agree(with: peerID) {
                lock.lock()
                if peers[peerID.address] == nil {
                    peers[peerID.address] = PeerState(identity: peerID, sharedKey: sharedKey)
                }
                let ctrlPeer = peers[ZTAddress.controller(ofNetworkID: networkID)]
                let isPendingOrbitSeed = orbitSeeds.contains { $0.seed == peerID.address && moons[$0.worldID] == nil }
                let seedPeer = isPendingOrbitSeed ? peers[peerID.address] : nil
                let seedEP = isPendingOrbitSeed ? (seedPeer?.directEndpoint ?? bestRootRelayEndpointLocked()) : nil
                lock.unlock()
                if peerID.address == ZTAddress.controller(ofNetworkID: networkID), let ctrlPeer {
                    // 控制器身份刚到达：补验此前因缺身份而暂存的 COM。
                    retryPendingCOMs()
                    sendNetworkConfigRequest(to: ctrlPeer)
                }
                if let seedPeer, let seedEP {
                    sendHello(to: seedPeer, endpoint: seedEP)
                }
                // 托管链签名者等任意身份到达都可能解开此前暂存的 cap/tag/coo/revocation。
                retryPendingCredentials()
            }
        case .networkConfigRequest:
            handleNetworkConfigChunk(payload: rest, packetID: inRePacketID)
        case .multicastGather:
            if rest.count >= 24 {
                let count = Int(readBE16(rest, 22))
                var off = 24
                var discovered: [ZTAddress] = []
                for _ in 0..<count {
                    guard off + 5 <= rest.count else { break }
                    if let addr = ZTAddress(bytes: Data(rest[off..<(off + 5)])),
                       !addr.isReserved, addr != identity.address {
                        discovered.append(addr)
                    }
                    off += 5
                }
                if !discovered.isEmpty {
                    lock.lock()
                    var unknown: [ZTAddress] = []
                    for addr in discovered {
                        multicastMembers.insert(addr)
                        if peers[addr] == nil { unknown.append(addr) }
                    }
                    lock.unlock()
                    for addr in unknown { sendWhois(target: addr) }
                }
            }
        default:
            break
        }
    }

    // MARK: - 世界（planet/moon）更新（Z2，对齐 _doOK 的处理与 Topology::addWorld）

    /// OK(HELLO) 尾段：`[ts8][ver5][externalAddr][worldsLen:u16BE][world…]`。
    /// 仅当发送方是当前根（planet/moon 根表）或 orbitSeed 时才反序列化接受（shouldAcceptWorldUpdateFrom）。
    private func handleHelloWorldUpdates(rest: Data, from srcAddr: ZTAddress) {
        // rest = ts(8) + proto/major/minor/rev(5) + external + worldsLen + worlds
        var pos = 13
        guard rest.count > pos,
              let (_, epN) = try? ZTWorld.parseInetAddress(rest, offset: pos) else { return }
        pos += epN
        guard rest.count - pos >= 2 else { return }
        let worldsLen = Int(readBE16(rest, pos))
        pos += 2
        guard worldsLen > 0, pos + worldsLen <= rest.count else { return }
        lock.lock()
        let accept = shouldAcceptWorldUpdateFromLocked(srcAddr)
        lock.unlock()
        guard accept else { return }
        let end = pos + worldsLen
        while pos < end {
            guard let (world, consumed) = try? ZTWorld.parseWorld(rest, offset: pos), consumed > 0 else { break }
            pos += consumed
            if applyWorldUpdate(world, from: srcAddr) {
                Diag.log("zerotier", "世界更新已接受 type=\(world.type.rawValue) id=\(world.id) ts=\(world.timestamp)")
            }
        }
    }

    private func shouldAcceptWorldUpdateFromLocked(_ addr: ZTAddress) -> Bool {
        if rootAddresses.contains(addr) { return true }
        return orbitSeeds.contains { $0.seed == addr }
    }

    /// 验签并替换世界；成功才持久化。返回是否接受。
    private func applyWorldUpdate(_ world: ZTWorld, from srcAddr: ZTAddress) -> Bool {
        guard world.type == .planet || world.type == .moon, world.validateRoots() else { return false }
        lock.lock()
        let accepted: Bool
        switch world.type {
        case .planet:
            accepted = currentPlanet.shouldBeReplacedBy(world)
            if accepted { currentPlanet = world }
        case .moon:
            if let existing = moons[world.id] {
                accepted = existing.shouldBeReplacedBy(world)
                if accepted { moons[world.id] = world }
            } else {
                // 新 moon：仅当 orbitSeed 指认该 world 且其根包含 seed 时接受（对齐 addWorld）。
                let seedOK = orbitSeeds.contains { seed in
                    seed.worldID == world.id && world.roots.contains { $0.identity.address == seed.seed }
                }
                accepted = seedOK
                if accepted {
                    moons[world.id] = world
                    orbitSeeds.removeAll { $0.worldID == world.id }
                }
            }
        case .null:
            accepted = false
        }
        if accepted {
            installRootPeersLocked(world.roots)
            refreshRootAddressesLocked()
        }
        lock.unlock()
        if accepted {
            persistWorld(world)
            sendHelloToRoots()
        }
        return accepted
    }

    /// 把世界根并入 peers：新根建 PeerState；已有 peer 合并候选端点并标记为根。
    private func installRootPeersLocked(_ roots: [ZTWorldRoot]) {
        for root in roots {
            let sorted = root.endpoints.sorted { lhs, rhs in
                let lV6 = lhs.description.hasPrefix("[")
                let rV6 = rhs.description.hasPrefix("[")
                return !lV6 && rV6
            }
            if var p = peers[root.identity.address] {
                p.identity = root.identity
                p.isRoot = true
                for ep in sorted where !p.candidateEndpoints.contains(ep) {
                    p.candidateEndpoints.append(ep)
                }
                if p.directEndpoint == nil { p.directEndpoint = sorted.first }
                peers[root.identity.address] = p
            } else if let key = try? identity.agree(with: root.identity) {
                peers[root.identity.address] = PeerState(
                    identity: root.identity, sharedKey: key,
                    directEndpoint: sorted.first, candidateEndpoints: sorted,
                    lastReceive: .distantPast, isRoot: true)
            }
        }
    }

    /// 根表 = 当前 planet 根 ∪ 已接受 moons 根 ∪ init 额外根（保持顺序、去重）。
    private func refreshRootAddressesLocked() {
        var result: [ZTAddress] = []
        func appendAddr(_ a: ZTAddress) { if !result.contains(a) { result.append(a) } }
        for r in currentPlanet.roots { appendAddr(r.identity.address) }
        for m in moons.values.sorted(by: { $0.id < $1.id }) {
            for r in m.roots { appendAddr(r.identity.address) }
        }
        for a in extraRootAddrs { appendAddr(a) }
        rootAddresses = result
        for addr in Array(peers.keys) {
            peers[addr]?.isRoot = result.contains(addr)
        }
    }

    private var planetCacheURL: URL? {
        guard let stateDir, !stateDir.isEmpty else { return nil }
        return URL(fileURLWithPath: stateDir, isDirectory: true).appendingPathComponent("planet")
    }

    private func persistWorld(_ world: ZTWorld) {
        guard let stateDir, !stateDir.isEmpty else { return }
        let dir = URL(fileURLWithPath: stateDir, isDirectory: true)
        let url: URL
        switch world.type {
        case .planet:
            url = dir.appendingPathComponent("planet")
        case .moon:
            let moonsDir = dir.appendingPathComponent("moons.d", isDirectory: true)
            try? FileManager.default.createDirectory(at: moonsDir, withIntermediateDirectories: true,
                                                     attributes: [.posixPermissions: 0o700])
            url = moonsDir.appendingPathComponent(String(format: "%016llx.moon", world.id))
        case .null:
            return
        }
        try? world.serialize(forSign: false).write(to: url, options: .atomic)
        try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
    }

    /// 启动加载持久化世界：planet 文件在同 id 且 ts>=初始信任锚时优先（不回退旧根）；
    /// moons.d/*.moon 全部载入 moons。文件不可信边界与官方 stateObject 相同（本地状态目录）。
    private func loadPersistedWorlds() {
        guard let stateDir, !stateDir.isEmpty else { return }
        let dir = URL(fileURLWithPath: stateDir, isDirectory: true)
        lock.lock()
        var changed = false
        if let url = planetCacheURL, let data = try? Data(contentsOf: url),
           let (cached, consumed) = try? ZTWorld.parseWorld(data),
           consumed == data.count, cached.type == .planet,
           cached.id == planet.id, cached.timestamp >= planet.timestamp,
           cached.validateRoots() {
            currentPlanet = cached
            installRootPeersLocked(cached.roots)
            changed = true
            Diag.log("zerotier", "加载持久化 planet id=\(cached.id) ts=\(cached.timestamp)")
        }
        let moonsDir = dir.appendingPathComponent("moons.d", isDirectory: true)
        if let files = try? FileManager.default.contentsOfDirectory(at: moonsDir, includingPropertiesForKeys: nil) {
            for f in files where f.pathExtension == "moon" {
                guard let data = try? Data(contentsOf: f),
                      let (moon, consumed) = try? ZTWorld.parseWorld(data),
                      consumed == data.count, moon.type == .moon, moon.validateRoots() else { continue }
                moons[moon.id] = moon
                installRootPeersLocked(moon.roots)
                changed = true
            }
        }
        if changed { refreshRootAddressesLocked() }
        lock.unlock()
    }

    private func handleNetworkConfigChunk(payload: Data, packetID: UInt64) {
        guard payload.count >= 10 else { return }
        let nwid = readBE64(payload, 0)
        guard nwid == networkID else { return }
        let chunkLen = Int(readBE16(payload, 8))
        guard 10 + chunkLen <= payload.count else { return }
        let chunk = Data(payload[10..<(10 + chunkLen)])
        let tailOffset = 10 + chunkLen

        let updateID: UInt64
        let totalLen: Int
        let chunkIdx: Int
        if tailOffset == payload.count {
            updateID = packetID
            totalLen = chunkLen
            chunkIdx = 0
        } else {
            guard tailOffset + 17 <= payload.count else { return }
            updateID = readBE64(payload, tailOffset + 1)
            totalLen = Int(readBE32(payload, tailOffset + 9))
            chunkIdx = Int(readBE32(payload, tailOffset + 13))
            guard totalLen > 0, totalLen <= 1_048_576, chunkIdx >= 0, chunkIdx + chunkLen <= totalLen else { return }
        }

        lock.lock()
        var asm = assemblies[updateID] ?? ConfigAssembly(data: Data(count: totalLen), received: [Bool](repeating: false, count: totalLen))
        for i in 0..<chunkLen {
            let at = chunkIdx + i
            asm.data[at] = chunk[chunk.startIndex + i]
            if !asm.received[at] {
                asm.received[at] = true
                asm.count += 1
            }
        }
        assemblies[updateID] = asm
        let finishedData: Data? = (asm.count == totalLen) ? asm.data : nil
        if finishedData != nil { assemblies.removeValue(forKey: updateID) }
        lock.unlock()

        if let fullRaw = finishedData, let parsed = try? ZTNetworkConfig.parse(fullRaw) {
            saveCachedNetworkConfig(fullRaw)
            lock.lock()
            self.config = parsed
            let link = self.ipLink
            let cb = self.onConfigUpdated
            lock.unlock()
            noteConfigApplied(parsed)
            link?.updateAssignedAddresses(parsed.assigned)
            link?.updateManagedRoutes(parsed.routes)
            sendMulticastLikeToRoots()
            sendMulticastGatherToRoots()
            cb?(parsed)
        }
    }

    /// 对齐官方 ZeroTierOne `VERB_RENDEZVOUS`: `[1B flags][5B peerAddr][2B port BE][1B addrLen(4|16)][addrBytes]`。
    private func handleRendezvous(payload: Data) {
        guard payload.count >= 13 else { return }
        let base = payload.startIndex
        guard let targetAddr = ZTAddress(bytes: Data(payload[(base + 1)..<(base + 6)])) else { return }
        let port = readBE16(payload, 6)
        let addrLen = Int(payload[base + 8])
        var candidateEP: WGEndpoint?
        if port > 0 && addrLen == 4 && payload.count >= 13 {
            let b = base + 9
            let host = "\(payload[b]).\(payload[b + 1]).\(payload[b + 2]).\(payload[b + 3])"
            candidateEP = .udp(host: host, port: port)
        } else if port > 0 && addrLen == 16 && payload.count >= 25 {
            var addr6 = in6_addr()
            withUnsafeMutableBytes(of: &addr6) { dst in
                payload.copyBytes(to: dst.bindMemory(to: UInt8.self), from: (base + 9)..<(base + 25))
            }
            var buf = [UInt8](repeating: 0, count: Int(INET6_ADDRSTRLEN))
            inet_ntop(AF_INET6, &addr6, &buf, socklen_t(INET6_ADDRSTRLEN))
            let host = String(decoding: buf.prefix(while: { $0 != 0 }), as: UTF8.self)
            candidateEP = .udp(host: host, port: port)
        } else if let (ep, _) = try? ZTWorld.parseInetAddress(payload, offset: 8), let ep {
            candidateEP = ep
        }
        guard let ep = candidateEP else { return }
        lock.lock()
        let peer = peers[targetAddr]
        lock.unlock()
        if let peer {
            sendHello(to: peer, endpoint: ep)
        } else {
            sendWhois(target: targetAddr)
        }
    }

    /// 对齐官方 ZeroTierOne `VERB_PUSH_DIRECT_PATHS`: `[2B count][entries: 1B flags, 1B extLen, ext, 1B addrType(4|6), 1B addrLen, addrBytes, 2B port BE]`。
    private func handlePushDirectPaths(payload: Data, from srcAddr: ZTAddress) {
        guard payload.count >= 2 else { return }
        let base = payload.startIndex
        let count = Int(readBE16(payload, 0))
        var pos = 2
        var eps: [WGEndpoint] = []
        for _ in 0..<min(count, 16) {
            guard pos + 4 <= payload.count else { break }
            let extLen = Int(payload[base + pos + 1])
            pos += 2 + extLen
            guard pos + 2 <= payload.count else { break }
            let addrType = payload[base + pos]
            let addrLen = Int(payload[base + pos + 1])
            pos += 2
            guard pos + addrLen <= payload.count else { break }
            if addrType == 4 && addrLen == 6 {
                let b = base + pos
                let host = "\(payload[b]).\(payload[b + 1]).\(payload[b + 2]).\(payload[b + 3])"
                let port = (UInt16(payload[b + 4]) << 8) | UInt16(payload[b + 5])
                if port > 0 { eps.append(.udp(host: host, port: port)) }
            } else if addrType == 6 && addrLen == 18 {
                let b = base + pos
                var addr6 = in6_addr()
                withUnsafeMutableBytes(of: &addr6) { dst in
                    payload.copyBytes(to: dst.bindMemory(to: UInt8.self), from: b..<(b + 16))
                }
                var buf = [UInt8](repeating: 0, count: Int(INET6_ADDRSTRLEN))
                inet_ntop(AF_INET6, &addr6, &buf, socklen_t(INET6_ADDRSTRLEN))
                let host = String(decoding: buf.prefix(while: { $0 != 0 }), as: UTF8.self)
                let port = (UInt16(payload[b + 16]) << 8) | UInt16(payload[b + 17])
                if port > 0 { eps.append(.udp(host: host, port: port)) }
            }
            pos += addrLen
        }
        lock.lock()
        let peer = peers[srcAddr]
        lock.unlock()
        if let peer {
            for ep in eps.prefix(4) {
                sendHello(to: peer, endpoint: ep)
            }
        }
    }

    static func reassembleFragmentParts(into assemblies: inout [UInt64: FragmentAssembly],
                                        data: Data,
                                        now: Date = Date()) -> Data? {
        guard data.count >= 16 else { return nil }
        let base = data.startIndex
        let packetID = (UInt64(data[base]) << 56) | (UInt64(data[base + 1]) << 48)
            | (UInt64(data[base + 2]) << 40) | (UInt64(data[base + 3]) << 32)
            | (UInt64(data[base + 4]) << 24) | (UInt64(data[base + 5]) << 16)
            | (UInt64(data[base + 6]) << 8)  | UInt64(data[base + 7])

        var asm = assemblies[packetID] ?? FragmentAssembly(fragments: [:], totalFragments: 0, updatedAt: now)
        asm.updatedAt = now

        if data[base + 13] == 0xFF {
            let fragMeta = data[base + 14]
            let fragNo = Int((fragMeta >> 4) & 0x0F)
            let totalFrags = Int(fragMeta & 0x0F)
            guard totalFrags > 1, fragNo >= 1, fragNo < totalFrags else { return nil }
            asm.totalFragments = totalFrags
            asm.fragments[fragNo] = Data(data.dropFirst(15))
        } else if data.count >= ZTPacket.minSize, (data[base + ZTPacket.flagsOffset] & ZTPacket.flagFragmented) != 0 {
            var head = data
            head[head.startIndex + ZTPacket.flagsOffset] &= ~ZTPacket.flagFragmented
            asm.fragments[0] = head
        } else {
            return nil
        }

        assemblies[packetID] = asm
        if asm.totalFragments > 1, asm.fragments.count == asm.totalFragments {
            var full = Data()
            for idx in 0..<asm.totalFragments {
                guard let part = asm.fragments[idx] else { return nil }
                full.append(part)
            }
            assemblies.removeValue(forKey: packetID)
            return full
        }
        return nil
    }

    private func reassembleFragment(_ data: Data) -> Data? {
        lock.lock()
        defer { lock.unlock() }
        return Self.reassembleFragmentParts(into: &fragAssemblies, data: data)
    }

    private func deliverL2ToIPLink(srcMAC: Data, etherType: UInt16, payload: Data) {
        lock.lock()
        let link = ipLink
        let cb = onIPPacket
        lock.unlock()
        if let ipPacket = link?.handleIncomingEthernet(srcMAC: srcMAC, etherType: etherType, payload: payload) {
            cb?(ipPacket)
        }
    }

    private func appendBE16(_ d: inout Data, _ v: UInt16) {
        d.append(UInt8(v >> 8)); d.append(UInt8(v & 0xFF))
    }

    private func appendBE64(_ d: inout Data, _ v: UInt64) {
        for shift in stride(from: 56, through: 0, by: -8) {
            d.append(UInt8((v >> shift) & 0xFF))
        }
    }

    private func readBE16(_ d: Data, _ i: Int) -> UInt16 {
        let b = d.startIndex + i
        return (UInt16(d[b]) << 8) | UInt16(d[b + 1])
    }

    private func readBE32(_ d: Data, _ i: Int) -> UInt32 {
        let b = d.startIndex + i
        return (UInt32(d[b]) << 24) | (UInt32(d[b + 1]) << 16) | (UInt32(d[b + 2]) << 8) | UInt32(d[b + 3])
    }

    private func readBE64(_ d: Data, _ i: Int) -> UInt64 {
        let b = d.startIndex + i
        return (UInt64(d[b]) << 56) | (UInt64(d[b + 1]) << 48)
            | (UInt64(d[b + 2]) << 40) | (UInt64(d[b + 3]) << 32)
            | (UInt64(d[b + 4]) << 24) | (UInt64(d[b + 5]) << 16)
            | (UInt64(d[b + 6]) << 8)  | UInt64(d[b + 7])
    }
}
