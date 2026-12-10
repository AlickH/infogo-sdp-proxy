import Darwin
import Foundation

/// ZeroTier VL1/VL2 原生节点引擎（对齐 `zerotier-go/node.go` 与 ZeroTierOne）。
///
/// 负责：
/// - Planet / Moon 根服务器全端点连接（IPv4/IPv6 多端点探测 + RTT 选优）与 `HELLO` / `OK` / `WHOIS` / `ECHO` / `RENDEZVOUS` / `PUSH_DIRECT_PATHS` 信令
/// - `NETWORK_CONFIG_REQUEST` / `NETWORK_CONFIG` 分片重组、本地磁盘缓存预热与配置应用
/// - 经物理网卡直连（`DirectEgress.dial`）的 TCP 443 回退中继（全控制/数据面统一走回退）
/// - Per-peer VL1 `packetID` 防重放窗口与新节点 2 MiB PoW 身份校验
/// - `FRAME` / `EXT_FRAME` / `MULTICAST_FRAME` 虚拟以太网帧收发
final class ZTNode: @unchecked Sendable {
    struct PeerState {
        var identity: ZTIdentity
        var sharedKey: Data
        var directEndpoint: WGEndpoint?
        var candidateEndpoints: [WGEndpoint] = []
        var lastReceive: Date = .distantPast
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

    let identity: ZTIdentity
    let networkID: UInt64
    let planet: ZTWorld
    private let listenPort: UInt16
    private let orbitSeeds: [(worldID: UInt64, seed: ZTAddress)]
    private let stateDir: String?
    private let tcpFallbackEnabled: Bool
    private let lock = NSLock()
    private let tcpQueue = DispatchQueue(label: "com.alick.flame.zt.tcpfallback", qos: .utility)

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
    /// 本节点 COM（配置应用时从 comRaw 解析；无 COM 时门控按无持有处理）。
    private var ourCOM: ZTCertificateOfMembership?
    private var lastPolicyWarnRevision: UInt64 = 0
    private var assemblies: [UInt64: ConfigAssembly] = [:]
    private var fragAssemblies: [UInt64: FragmentAssembly] = [:]
    private var ipLink: ZTIPLink?
    private var onIPPacket: ((Data) -> Void)?
    private var onConfigUpdated: ((ZTNetworkConfig) -> Void)?
    private var timer: DispatchSourceTimer?
    private var tcpFallbackStream: ProxyStream?
    private var tcpFallbackRxBuf = Data()
    private var tcpFallbackReady = false
    private var tcpFallbackConnecting = false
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
         tcpFallback: Bool = false) {
        self.identity = identity
        self.networkID = networkID
        self.planet = planet
        self.listenPort = listenPort
        self.orbitSeeds = orbitSeeds
        self.stateDir = stateDir
        self.tcpFallbackEnabled = tcpFallback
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

        if let cachedCfg {
            noteConfigApplied(cachedCfg)
            link.updateAssignedAddresses(cachedCfg.assigned)
            link.updateManagedRoutes(cachedCfg.routes)
            onConfigUpdated(cachedCfg)
        }

        try udp.start { [weak self] datagram, srcEP in
            self?.handleDatagram(datagram, from: srcEP)
        }

        sendHelloToRoots()
        for entry in orbitSeeds {
            sendWhois(target: entry.seed)
        }
        requestNetworkConfigIfNeeded(force: true)

        let t = DispatchSource.makeTimerSource(queue: DispatchQueue.global(qos: .utility))
        t.schedule(deadline: .now() + 5, repeating: 15)
        t.setEventHandler { [weak self] in
            self?.tick()
        }
        lock.lock(); timer = t; lock.unlock()
        t.resume()
    }

    func stop() {
        lock.lock()
        running = false
        let t = timer; timer = nil
        let tcp = tcpFallbackStream; tcpFallbackStream = nil
        tcpFallbackReady = false
        tcpFallbackConnecting = false
        tcpFallbackRxBuf.removeAll()
        pendingHellos.removeAll()
        onIPPacket = nil
        onConfigUpdated = nil
        ipLink = nil
        lock.unlock()
        t?.cancel()
        tcp?.cancel()
        udp.stop()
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
        let peerList = peers.values.filter { !$0.isRoot || now.timeIntervalSince($0.lastReceive) < 120 }
        let online = peers.values.contains { $0.isRoot && now.timeIntervalSince($0.lastReceive) < 120 } || tcpFallbackReady
        var rootEPs: [String] = []
        for addr in rootAddresses {
            guard let p = peers[addr] else { continue }
            for ep in p.candidateEndpoints {
                let s = ep.description
                if !rootEPs.contains(s) { rootEPs.append(s) }
            }
        }
        lock.unlock()

        let peersArr: [[String: Any]] = peerList.map { p in
            var item: [String: Any] = [
                "address": p.identity.address.description,
                "role": p.isRoot ? "PLANET" : "LEAF",
                "direct": p.directEndpoint != nil && now.timeIntervalSince(p.lastReceive) < 60,
            ]
            if let rtt = p.rtt {
                item["latencyMs"] = Int(rtt * 1000)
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
        let hasConfig = (config != nil)
        let udpRootAlive = rootAddresses.contains {
            if let last = peers[$0]?.lastReceive { return now.timeIntervalSince(last) < 60 }
            return false
        }
        let shouldStartTCPFallback = tcpFallbackEnabled && !udpRootAlive && tcpFallbackStream == nil && !tcpFallbackConnecting
            && now.timeIntervalSince(startedAt) >= 5
        fragAssemblies = fragAssemblies.filter { now.timeIntervalSince($0.value.updatedAt) < 10 }
        pendingHellos = pendingHellos.filter { now.timeIntervalSince($0.value.sentAt) < 15 }
        lock.unlock()
        guard alive else { return }
        if shouldStartTCPFallback {
            startTCPFallback()
        }
        sendHelloToRoots()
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

    private func shouldUseTCPFallback(forDirectEndpoint ep: WGEndpoint?) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard tcpFallbackEnabled && tcpFallbackReady else { return false }
        let now = Date()
        let udpRootAlive = rootAddresses.contains {
            if let last = peers[$0]?.lastReceive { return now.timeIntervalSince(last) < 60 }
            return false
        }
        if udpRootAlive { return false }
        if case .virtual = ep { return true }
        return true
    }

    private func sendWire(_ data: Data, to endpoint: WGEndpoint) {
        if shouldUseTCPFallback(forDirectEndpoint: endpoint) {
            sendOverTCPFallback(data)
            return
        }
        udp.send(data, to: endpoint)
    }

    private func bestRootRelayEndpointLocked() -> WGEndpoint? {
        let now = Date()
        let healthyRoots = rootAddresses.compactMap { peers[$0] }.filter {
            $0.directEndpoint != nil && now.timeIntervalSince($0.lastReceive) < 120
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
        appendBE64(&body, planet.id)
        appendBE64(&body, planet.timestamp)

        var pkt = ZTPacket(destination: peer.identity.address, source: identity.address, verb: .hello, payload: body)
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

    private func sendEthernetFrame(dstMAC: Data, etherType: UInt16, payload: Data) {
        guard dstMAC.count == 6 else { return }
        let isBroadcast = dstMAC.allSatisfy { $0 == 0xFF } || (dstMAC[0] & 0x01) != 0

        if isBroadcast {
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

    /// 解析 NETWORK_CREDENTIALS 载荷中的 COM 序列（0x00 终结符之后的能力/标签
    /// 段第一阶段不处理，与上游解析循环一致地在终结符处停手）。
    private func handleNetworkCredentials(payload: Data, from srcAddr: ZTAddress) {
        var pos = payload.startIndex
        while pos < payload.endIndex, payload[pos] != 0 {
            guard let (com, consumed) = try? ZTCertificateOfMembership.parse(
                payload, offset: pos - payload.startIndex) else { break }
            let raw = Data(payload[pos..<(pos + consumed)])
            installCOM(com, raw: raw)
            pos += consumed
        }
    }

    /// 配置应用后的附带处理：解析本节点 COM，检测策略网络并告警（每 revision 一次）。
    private func noteConfigApplied(_ cfg: ZTNetworkConfig) {
        let parsed: ZTCertificateOfMembership? = cfg.comRaw.flatMap { raw in
            (try? ZTCertificateOfMembership.parse(raw, offset: 0)).map { $0.cert }
        }
        lock.lock()
        ourCOM = parsed
        let shouldWarn = (cfg.hasRules || cfg.hasCapabilities || cfg.hasTags)
            && cfg.revision != lastPolicyWarnRevision
        if shouldWarn { lastPolicyWarnRevision = cfg.revision }
        lock.unlock()
        if shouldWarn {
            Diag.log("zerotier", "网络配置含 rules/capabilities/tags（rev=\(cfg.revision)）：本节点仅执行 COM 门控、未实现规则求值，策略隔离网络可能出现连通性差异")
        }
    }

    private func ensureCredentialsSent(to peer: PeerState) {
        guard !peer.isRoot else { return }
        let now = Date()
        lock.lock()
        guard let cfg = config, let comRaw = cfg.comRaw, !comRaw.isEmpty else {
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
            sendNetworkCredentials(comRaw: comRaw, to: peer)
        }
    }

    private func sendNetworkCredentials(comRaw: Data, to peer: PeerState) {
        // 与上游 Membership::pushCredentials 一致：COM 原文 + 0x00 终结符 +
        // cap/tag/revocation/coo 四个 u16 计数（第一阶段不发送能力/标签，计数全零）。
        // 此前误把 0x00 放在 COM 之前，对端解析循环会直接在该字节停手。
        var body = Data(capacity: comRaw.count + 9)
        body.append(comRaw)
        body.append(contentsOf: [0, 0, 0, 0, 0, 0, 0, 0, 0])
        var pkt = ZTPacket(destination: peer.identity.address, source: identity.address,
                           verb: .networkCredentials, payload: body)
        pkt.compressIfSmaller()
        sendPacket(pkt, to: peer)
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
        var body = Data(capacity: 8 + 6 + 4 + 4)
        appendBE64(&body, networkID)
        body.append(contentsOf: [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF])
        body.append(Data(count: 4)) // ADI = 0
        var gatherLimit = UInt32(16).bigEndian
        Swift.withUnsafeBytes(of: &gatherLimit) { body.append(contentsOf: $0) }

        lock.lock()
        let roots = rootAddresses.compactMap { peers[$0] }
        lock.unlock()
        for r in roots {
            let pkt = ZTPacket(destination: r.identity.address, source: identity.address,
                               verb: .multicastGather, payload: body)
            sendPacket(pkt, to: r)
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
        let udpRootAlive = rootAddresses.contains {
            if let last = peers[$0]?.lastReceive { return Date().timeIntervalSince(last) < 60 }
            return false
        }
        let useTCP = tcpFallbackEnabled && tcpFallbackReady && !udpRootAlive && peer.directEndpoint == nil
        lock.unlock()

        if useTCP {
            for w in wireParts { sendOverTCPFallback(w) }
            return
        }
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

        guard (try? pkt.dearmor(sharedKey: peer.sharedKey)) != nil,
              (try? pkt.uncompress()) != nil else { return }

        // Per-peer 防重放校验（仅在 Poly1305 认证通过后记录 packetID）
        lock.lock()
        guard peers[srcAddr]?.acceptPacketID(pkt.packetID) == true else {
            lock.unlock()
            return
        }
        peers[srcAddr]?.lastReceive = Date()
        if pkt.hops == 0, case .udp = srcEP {
            peers[srcAddr]?.directEndpoint = srcEP
        }
        lock.unlock()

        let payload = pkt.payload
        switch pkt.verb {
        case .hello:
            replyOK(inRePacketID: pkt.packetID, inReVerb: .hello, to: peer, endpoint: srcEP)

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
                    lock.lock()
                    let com = config?.comRaw
                    lock.unlock()
                    if let com, !com.isEmpty {
                        sendNetworkCredentials(comRaw: com, to: peer)
                    }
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
            deliverL2ToIPLink(srcMAC: srcMAC, etherType: etherType, payload: ethPayload)

        case .extFrame:
            guard payload.count >= 23 else { return }
            let nwid = readBE64(payload, 0)
            guard nwid == networkID else { return }
            guard peerAllowedOnNetwork(srcAddr, identity: peer.identity) else {
                sendNeedCredentials(to: peer, endpoint: srcEP, inReVerb: pkt.verb, packetID: pkt.packetID)
                return
            }
            let srcMAC = Data(payload[15..<21])
            let etherType = readBE16(payload, 21)
            let ethPayload = Data(payload.dropFirst(23))
            deliverL2ToIPLink(srcMAC: srcMAC, etherType: etherType, payload: ethPayload)

        case .multicastFrame:
            guard payload.count >= 21 else { return }
            let nwid = readBE64(payload, 0)
            guard nwid == networkID else { return }
            guard peerAllowedOnNetwork(srcAddr, identity: peer.identity) else {
                sendNeedCredentials(to: peer, endpoint: srcEP, inReVerb: pkt.verb, packetID: pkt.packetID)
                return
            }
            let etherType = readBE16(payload, 19)
            let ethPayload = Data(payload.dropFirst(21))
            let srcMAC = ZTIPLink.virtualMAC(networkID: nwid, address: srcAddr)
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
        }
        state.lastReceive = Date()
        guard state.acceptPacketID(pkt.packetID) else {
            lock.unlock()
            return
        }
        peers[senderID.address] = state
        lock.unlock()

        replyOK(inRePacketID: pkt.packetID, inReVerb: .hello, to: state, endpoint: srcEP)
    }

    private func replyOK(inRePacketID: UInt64, inReVerb: ZTVerb, to peer: PeerState, endpoint: WGEndpoint) {
        var body = Data()
        body.append(inReVerb.rawValue)
        appendBE64(&body, inRePacketID)
        if inReVerb == .hello {
            appendBE64(&body, UInt64(Date().timeIntervalSince1970 * 1000))
            body.append(12); body.append(1); body.append(14); appendBE16(&body, 0)
            ZTWorld.appendInetAddress(endpoint, to: &body)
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
        case .whois:
            if let (peerID, _) = try? ZTIdentity.parseBinary(rest, offset: 0),
               (try? peerID.validate()) != nil,
               let sharedKey = try? identity.agree(with: peerID) {
                lock.lock()
                if peers[peerID.address] == nil {
                    peers[peerID.address] = PeerState(identity: peerID, sharedKey: sharedKey)
                }
                let ctrlPeer = peers[ZTAddress.controller(ofNetworkID: networkID)]
                lock.unlock()
                if peerID.address == ZTAddress.controller(ofNetworkID: networkID), let ctrlPeer {
                    // 控制器身份刚到达：补验此前因缺身份而暂存的 COM。
                    retryPendingCOMs()
                    sendNetworkConfigRequest(to: ctrlPeer)
                }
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

    // MARK: - TCP Fallback Relay (443，经 DirectEgress 物理网卡直连，绕过 utun)

    private func startTCPFallback() {
        lock.lock()
        guard running, tcpFallbackStream == nil, !tcpFallbackConnecting else { lock.unlock(); return }
        let rootHost: String? = rootAddresses.compactMap { addr in
            if case let .udp(host, _) = peers[addr]?.directEndpoint { return host }
            return nil
        }.first
        guard let rootHost else { lock.unlock(); return }
        tcpFallbackConnecting = true
        tcpFallbackReady = false
        tcpFallbackRxBuf.removeAll()
        lock.unlock()

        DirectEgress.dial(host: rootHost, port: 443, queue: tcpQueue) { [weak self] result in
            guard let self else { return }
            switch result {
            case .failure:
                self.lock.lock()
                self.tcpFallbackConnecting = false
                self.tcpFallbackReady = false
                self.lock.unlock()
            case .success(let stream):
                self.lock.lock()
                guard self.running else {
                    self.tcpFallbackConnecting = false
                    self.lock.unlock()
                    stream.cancel()
                    return
                }
                self.tcpFallbackStream = stream
                self.tcpFallbackConnecting = false
                self.tcpFallbackReady = true
                self.lock.unlock()
                self.receiveTCPFallbackLoop(stream)
                self.sendHelloToRoots()
                self.requestNetworkConfigIfNeeded(force: true)
            }
        }
    }

    private func sendOverTCPFallback(_ packet: Data) {
        lock.lock()
        let stream = tcpFallbackStream
        let ready = tcpFallbackReady
        lock.unlock()
        guard ready, let stream, packet.count <= 65535 else { return }
        var framed = Data(capacity: 5 + packet.count)
        framed.append(contentsOf: [0x17, 0x03, 0x03, UInt8((packet.count >> 8) & 0xFF), UInt8(packet.count & 0xFF)])
        framed.append(packet)
        stream.send(framed) { _ in }
    }

    private func receiveTCPFallbackLoop(_ stream: ProxyStream) {
        stream.receive(maximumLength: 262_144) { [weak self] data, isDone, err in
            guard let self else { return }
            if let data, !data.isEmpty {
                var packets: [Data] = []
                self.lock.lock()
                self.tcpFallbackRxBuf.append(data)
                var offset = 0
                let base = self.tcpFallbackRxBuf.startIndex
                let total = self.tcpFallbackRxBuf.count
                while total - offset >= 5 {
                    let pos = base + offset
                    let len = (Int(self.tcpFallbackRxBuf[pos + 3]) << 8) | Int(self.tcpFallbackRxBuf[pos + 4])
                    guard total - offset >= 5 + len else { break }
                    packets.append(Data(self.tcpFallbackRxBuf[(pos + 5)..<(pos + 5 + len)]))
                    offset += 5 + len
                }
                if offset == total {
                    self.tcpFallbackRxBuf.removeAll(keepingCapacity: true)
                } else if offset > 0 {
                    self.tcpFallbackRxBuf.removeFirst(offset)
                }
                self.lock.unlock()
                for p in packets {
                    self.handleDatagram(p, from: .virtual(id: "tcp-fallback"))
                }
            }
            if err != nil || isDone {
                stream.cancel()
                self.lock.lock()
                if self.tcpFallbackStream === stream {
                    self.tcpFallbackStream = nil
                    self.tcpFallbackReady = false
                }
                self.lock.unlock()
                return
            }
            self.lock.lock()
            let active = self.running && self.tcpFallbackStream === stream
            self.lock.unlock()
            if active { self.receiveTCPFallbackLoop(stream) }
        }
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
