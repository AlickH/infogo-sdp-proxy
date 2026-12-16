import Foundation

/// mesh 节点内核。
///
/// 单线程状态机：所有会改状态的事情（收包、定时器、出向包、NAT 结果）
/// 都进同一个 `inbox` 串行处理，避免锁散布在数据面上。传输层的收发是
/// 异步的，但状态只在 `process` 里变化。
///
/// 能力范围（都是「使用方」）：
/// - 与邻居/远端 peer 的会话（X25519 + ChaCha20-Poly1305，密钥方向由
///   peerID 大小决定，握手消息可被中继转发）；
/// - NAT 类型探测 + 打洞（候选交换、端口预测、退避重试、失败退回中继）；
/// - 多跳路由（OSPF 式通告，水平分割、成本择优、过期清理、邻居失效）；
/// - 子网代理与出口节点的使用路径；
/// - MagicDNS（A/AAAA/PTR/SOA，多 zone）。
final class MeshEngine: @unchecked Sendable {
    enum InboundMessage {
        case frame(CoreFrame, TransportEndpoint, TransportID)
        case packet(PacketTunnelPacket)
        case tick(Date)
        case nat(NATDetectionResult)
    }

    struct TransportID: Hashable {
        let rawValue: Int
    }

    let outboundPackets: AsyncStream<PacketTunnelPacket>

    private(set) var status: MeshEngineStatus = .stopped
    private(set) var configuration: MeshEngineConfiguration?
    private(set) var events: [MeshEngineEvent] = []
    private(set) var localIdentity: NodeIdentity?
    private(set) var peerStore = PeerStore()
    private(set) var routeTable = MeshRouteTable()
    private(set) var natResult: NATDetectionResult?
    private(set) var advertisedRoutes: [String] = []

    private let injectedTransports: [any Transport]
    private let deviceSeed: Data
    private var registry: PeerRegistry?
    private var holePunch: HolePunchCoordinator?
    private var transports: [any Transport] = []
    private var udpTransport: UDPTransport?
    /// 出站流式链路（tcp/tls），按远端地址复用。
    private var streamLinks: [String: any Transport] = [:]
    /// 每个入站帧的来源地址属于哪条链路。TCP 的「接受进来的连接」只能
    /// 从原链路回包，不能在临时端口上重新发起一条连接。
    private var endpointOwners: [TransportEndpoint: TransportID] = [:]
    private var transportByID: [TransportID: any Transport] = [:]

    private var inboxContinuation: AsyncStream<InboundMessage>.Continuation?
    private var inboxTask: Task<Void, Never>?
    private var transportTasks: [Task<Void, Never>] = []
    private var tickTask: Task<Void, Never>?
    private var natTask: Task<Void, Never>?
    private var outboundContinuation: AsyncStream<PacketTunnelPacket>.Continuation?

    private var nextSequenceValue: UInt64 = 1
    private var peerTrafficStats: [PeerID: RunningInfoSnapshot.PeerConnectionStats] = [:]
    private var pendingPings: [PeerID: (nonce: UInt64, sentAt: Date)] = [:]
    private var lastAdvertiseAt = Date.distantPast
    private var lastPunchAdvertisementAt = Date.distantPast
    private var startedAt = Date()
    private var loggedInbound = 0
    private var loggedOutbound = 0

    private static let advertisedRouteInterval: TimeInterval = 5
    private static let routeTimeout: TimeInterval = 45
    private static let neighborTimeout: TimeInterval = 30
    private static let pingInterval: TimeInterval = 10
    private static let natRefreshInterval: TimeInterval = 300
    private static let tickInterval: TimeInterval = 0.25

    init(transport: (any Transport)? = nil, deviceSeed: Data = Data("spotier.swift.core.device".utf8)) {
        injectedTransports = transport.map { [$0] } ?? []
        self.deviceSeed = deviceSeed
        let stream = AsyncStream<PacketTunnelPacket>.makeStream(
            bufferingPolicy: .bufferingNewest(2048)
        )
        outboundPackets = stream.stream
        outboundContinuation = stream.continuation
    }

    // MARK: - 生命周期

    func start(configuration: MeshEngineConfiguration) async throws {
        try configuration.validate()
        if status == .running { return }
        setStatus(.starting)
        self.configuration = configuration
        self.advertisedRoutes = MeshRouteTable.normalizedCIDRs(configuration.advertisedRoutes)

        let network = NetworkSecret(
            networkName: configuration.networkName,
            secret: configuration.networkSecret
        )
        let identity = try NodeIdentity.derive(
            network: network,
            deviceSeed: deviceSeed,
            hostname: configuration.instanceName ?? "spotier",
            virtualIPv4: configuration.virtualIPv4,
            virtualIPv6: configuration.virtualIPv6
        )
        localIdentity = identity
        let registry = PeerRegistry(identity: identity, network: network)
        self.registry = registry
        holePunch = HolePunchCoordinator(
            localPeerID: identity.peerID,
            enabled: !configuration.disableP2P && !configuration.disableUDPHolePunching
        )

        let (inbox, inboxContinuation) = AsyncStream<InboundMessage>.makeStream()
        self.inboxContinuation = inboxContinuation
        inboxTask = Task { [weak self] in
            for await message in inbox {
                guard let self else { return }
                await self.process(message)
            }
        }

        do {
            try await startTransports(configuration)
        } catch {
            setStatus(.failed(String(describing: error)))
            events.append(.fatalError(String(describing: error)))
            await stopInternal()
            throw error
        }

        tickTask = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: UInt64(Self.tickInterval * 1_000_000_000))
                guard let self, !Task.isCancelled else { return }
                self.inboxContinuation?.yield(.tick(Date()))
            }
        }

        setStatus(.running)
        // bootstrap 不能阻塞启动：某个 peer 的 TCP 连接可能一直卡在重试。
        Task { await self.bootstrap(configuration) }
        startNATDetection()
    }

    private func startTransports(_ configuration: MeshEngineConfiguration) async throws {
        if !injectedTransports.isEmpty {
            for (index, transport) in injectedTransports.enumerated() {
                try await transport.start()
                transports.append(transport)
                startReader(transport, id: TransportID(rawValue: index))
            }
            return
        }

        // 没有监听也能工作（只作为客户端出站），但打洞需要固定的 UDP 端口。
        var index = 0
        for listener in configuration.listeners {
            let endpoint = try TransportEndpoint(urlString: listener)
            switch endpoint.scheme {
            case "udp":
                guard udpTransport == nil else { continue }
                let transport = try UDPTransport(
                    port: endpoint.port,
                    family: endpoint.host.contains(":") ? AF_INET6 : AF_INET)
                try await transport.start()
                udpTransport = transport
                transports.append(transport)
                startReader(transport, id: TransportID(rawValue: index))
            case "tcp", "tls":
                let transport = try StreamTransport(listen: listener)
                try await transport.start()
                transports.append(transport)
                streamLinks["\(endpoint.scheme)://\(endpoint.host):\(endpoint.port)"] = transport
                startReader(transport, id: TransportID(rawValue: index))
            case "ws", "wss":
                let transport = try WebSocketTransport(listen: listener)
                try await transport.start()
                transports.append(transport)
                streamLinks["\(endpoint.scheme)://\(endpoint.host):\(endpoint.port)"] = transport
                startReader(transport, id: TransportID(rawValue: index))
            default:
                throw TransportError.unsupportedListenerScheme
            }
            index += 1
        }
    }

    private func startReader(_ transport: any Transport, id: TransportID) {
        transportByID[id] = transport
        transportTasks.append(Task { @Sendable [weak self] in
            for await inbound in transport.inboundFrames {
                guard let self else { return }
                self.inboxContinuation?.yield(.frame(
                    inbound.frame,
                    inbound.remoteEndpoint,
                    id
                ))
            }
        })
    }

    private func bootstrap(_ configuration: MeshEngineConfiguration) async {
        guard let registry else { return }
        let natType = natResult?.type.rawValue ?? 0
        let hello = registry.makeHello(flags: 0, natType: natType)
        for peer in configuration.peers {
            guard let endpoint = try? TransportEndpoint(urlString: peer) else {
                events.append(.logLine("忽略无法解析的 peer \(peer)"))
                continue
            }
            await transmit(hello, to: endpoint)
        }
    }

    func stop() async {
        guard status != .stopped else { return }
        setStatus(.stopping)
        await stopInternal()
        setStatus(.stopped)
    }

    private func stopInternal() async {
        tickTask?.cancel(); tickTask = nil
        natTask?.cancel(); natTask = nil
        inboxContinuation?.finish()
        inboxContinuation = nil
        inboxTask?.cancel()
        inboxTask = nil
        for task in transportTasks { task.cancel() }
        transportTasks.removeAll()
        for transport in transports {
            await transport.stop()
        }
        transports.removeAll()
        streamLinks.removeAll()
        endpointOwners.removeAll()
        transportByID.removeAll()
        udpTransport = nil
        registry = nil
        holePunch = nil
        routeTable = MeshRouteTable()
        peerStore = PeerStore()
        peerTrafficStats.removeAll()
        pendingPings.removeAll()
        natResult = nil
        configuration = nil
        localIdentity = nil
    }

    // MARK: - 状态机

    private func process(_ message: InboundMessage) async {
        switch message {
        case .frame(let frame, let endpoint, let transportID):
            await handleFrame(frame, endpoint: endpoint, transportID: transportID)
        case .packet(let packet):
            await handlePacket(packet)
        case .tick(let now):
            await handleTick(now)
        case .nat(let result):
            handleNATResult(result)
        }
    }

    private func handleFrame(
        _ frame: CoreFrame,
        endpoint: TransportEndpoint,
        transportID: TransportID
    ) async {
        guard let registry, let localIdentity else { return }
        loggedInbound += 1
        endpointOwners[endpoint] = transportID

        let addressedToSelf = frame.receiver == localIdentity.peerID
            || (frame.receiver == PeerID(0) && isHello(frame))

        if !addressedToSelf {
            await relay(frame, from: endpoint, transportID: transportID)
            return
        }

        switch frame.payload {
        case .control(let message):
            await handleControl(
                message,
                frame: frame,
                endpoint: endpoint,
                registry: registry
            )
        case .data(let packet):
            await handleData(packet, frame: frame, endpoint: endpoint, registry: registry)
        }
    }

    private func handleData(
        _ packet: DataPacket,
        frame: CoreFrame,
        endpoint: TransportEndpoint,
        registry: PeerRegistry
    ) async {
        guard let session = registry.session(for: frame.sender),
              session.health == .established,
              let crypto = session.crypto else {
            events.append(.logLine("丢弃：没有会话的数据帧"))
            return
        }
        if (frame.flags & CoreFrame.exitNodeFlag) != 0,
           configuration?.enableExitNode != true {
            events.append(.logLine("丢弃：未开启出口节点的数据帧"))
            return
        }
        do {
            let plaintext = try crypto.decrypt(
                sequence: frame.sequence,
                ciphertext: packet.encryptedIPPacket
            )
            registry.markEndpoint(frame.sender, endpoint: endpoint)
            peerStore = registry.peers
            recordReceivedPacket(from: frame.sender, byteCount: plaintext.count)
            emitPacket(PacketTunnelPacket(
                data: plaintext,
                protocolFamily: protocolFamily(for: plaintext)
            ))
        } catch {
            events.append(.logLine("丢弃：数据帧解密失败"))
        }
    }

    private func handleControl(
        _ message: ControlMessage,
        frame: CoreFrame,
        endpoint: TransportEndpoint,
        registry: PeerRegistry
    ) async {
        switch message {
        case .hello(let hello):
            let outcome = registry.handleHello(hello, endpoint: endpoint)
            await sendResponses(outcome.responses, to: endpoint)
            guard let peerID = outcome.peerID else { return }
            peerStore = registry.peers
            if outcome.isNewNeighbor {
                if routeTable.setDirectPeer(
                    peerID: peerID,
                    ipv4: peerStore.peer(id: peerID)?.virtualIPv4,
                    ipv6: peerStore.peer(id: peerID)?.virtualIPv6,
                    now: Date()
                ) {
                    events.append(.logLine("新邻居 \(peerID)"))
                }
                await advertiseRoutes(force: true)
            }
            if outcome.shouldAdvertise {
                await sendPunchAdvertisement(to: [peerID])
            }

        case .sessionOffer(let publicKey):
            noteEndpointIfDirect(sender: frame.sender, endpoint: endpoint, registry: registry)
            let outcome = registry.handleSessionOffer(
                publicKey,
                from: frame.sender,
                endpoint: endpoint
            )
            await sendResponses(outcome.responses, to: endpoint)
            peerStore = registry.peers
            if outcome.sessionEstablished {
                await sessionEstablished(with: frame.sender)
            }

        case .sessionAnswer(let publicKey):
            noteEndpointIfDirect(sender: frame.sender, endpoint: endpoint, registry: registry)
            let outcome = registry.handleSessionAnswer(
                publicKey,
                from: frame.sender,
                endpoint: endpoint
            )
            await sendResponses(outcome.responses, to: endpoint)
            peerStore = registry.peers
            if outcome.sessionEstablished {
                await sessionEstablished(with: frame.sender)
            }

        case .routeUpdate(let payload):
            await handleRouteUpdate(payload, from: frame.sender, registry: registry)

        case .peerPing(let nonce):
            registry.markEndpoint(frame.sender, endpoint: endpoint)
            registry.touch(peerID: frame.sender)
            await transmit(registry.makePong(to: frame.sender, nonce: nonce), to: endpoint)

        case .peerPong(let nonce):
            if let pending = pendingPings.removeValue(forKey: frame.sender),
               pending.nonce == nonce {
                let latencyUs = max(1, Int(Date().timeIntervalSince(pending.sentAt) * 1_000_000))
                var stats = peerTrafficStats[frame.sender]
                    ?? RunningInfoSnapshot.PeerConnectionStats()
                stats.latencyUs = latencyUs
                peerTrafficStats[frame.sender] = stats
            }

        case .punchCandidates(let payload):
            await handlePunchCandidates(
                payload,
                frame: frame,
                endpoint: endpoint,
                registry: registry
            )

        case .punch(let payload):
            await handlePunch(payload, frame: frame, endpoint: endpoint, registry: registry)
        }
    }

    private func sessionEstablished(with peerID: PeerID) async {
        guard let registry else { return }
        // 直连邻居才登记直连路由；远端 peer 的路径由路由通告决定
        // （可能是中继，也可能马上被打洞提升为直连）。
        if let peer = registry.peer(id: peerID), peer.isDirectNeighbor {
            routeTable.setDirectPeer(
                peerID: peerID,
                ipv4: peer.virtualIPv4,
                ipv6: peer.virtualIPv6,
                now: Date()
            )
        }
        events.append(.logLine("会话建立 \(peerID)"))
        await advertiseRoutes(force: true)
        await sendPunchAdvertisement(to: [peerID])
    }

    /// 只有「这个地址确实属于发送者」时才记成它的可用地址。
    /// 经中继到达的帧源地址是中继的地址，记错会把数据/打洞都发给中继。
    private func noteEndpointIfDirect(
        sender: PeerID,
        endpoint: TransportEndpoint,
        registry: PeerRegistry
    ) {
        for peer in registry.allPeers() where peer.id != sender {
            if peer.activeEndpoint == endpoint || peer.directEndpoint == endpoint {
                return
            }
        }
        registry.markEndpoint(sender, endpoint: endpoint)
        peerStore = registry.peers
    }

    private func sendResponses(_ frames: [CoreFrame], to endpoint: TransportEndpoint) async {
        for frame in frames {
            await transmit(frame, to: endpoint)
        }
    }

    // MARK: - 路由

    private func handleRouteUpdate(
        _ payload: Data,
        from peerID: PeerID,
        registry: PeerRegistry
    ) async {
        guard registry.session(for: peerID)?.health == .established else {
            events.append(.logLine("丢弃：未认证的路由通告"))
            return
        }
        guard let advertisement = try? RouteAdvertisement(wireData: payload) else {
            events.append(.logLine("丢弃：路由通告解析失败"))
            return
        }

        // 邻居自己那条记录里的 proxy CIDR 要记到它的直连路由上，
        // 否则它宣告的网段在本节点这一跳就丢了。
        if let own = advertisement.entries.first(where: { $0.ownerPeerID == peerID }) {
            routeTable.setProxyCIDRs(own.proxyCIDRs, for: peerID, now: Date())
            if let peer = registry.peer(id: peerID) {
                routeTable.setDirectPeer(
                    peerID: peerID,
                    ipv4: own.ipv4 ?? peer.virtualIPv4,
                    ipv6: own.ipv6 ?? peer.virtualIPv6,
                    now: Date()
                )
            }
        }

        var learned = false
        for entry in advertisement.entries where entry.ownerPeerID != peerID {
            let accepted = registry.learnPeer(
                id: entry.ownerPeerID,
                hostname: entry.hostname,
                publicKey: entry.publicKey,
                virtualIPv4: entry.ipv4,
                virtualIPv6: entry.ipv6
            )
            if !accepted {
                events.append(.logLine("丢弃：路由通告里的公钥不匹配 \(entry.ownerPeerID)"))
                return
            }
            learned = true
        }
        peerStore = registry.peers

        if routeTable.apply(advertisement, from: peerID, now: Date()) {
            events.append(.routeChanged)
            if learned {
                await advertiseRoutes(force: false)
            }
        }
        await ensureSessionsForKnownPeers()
    }

    private func ensureSessionsForKnownPeers() async {
        guard let registry else { return }
        for peer in registry.allPeers() {
            guard peer.id != localIdentity?.peerID,
                  registry.session(for: peer.id)?.health != .established,
                  let frame = registry.makeSessionOffer(to: peer.id) else {
                continue
            }
            await sendToPeer(frame, peerID: peer.id)
        }
    }

    private func handleTick(_ now: Date) async {
        guard let registry, let configuration else { return }

        // 打洞探测包
        if let holePunch {
            for directive in holePunch.tick(now: now) {
                await sendPunchToken(
                    kind: .request,
                    nonce: directive.nonce,
                    to: directive.peerID,
                    endpoint: directive.endpoint
                )
            }
        }

        if now.timeIntervalSince(lastAdvertiseAt) >= Self.advertisedRouteInterval {
            await advertiseRoutes(force: true)
        }
        if now.timeIntervalSince(lastPunchAdvertisementAt) >= Self.advertisedRouteInterval * 6 {
            await sendPunchCandidates(to: registry.allPeers().map(\.id))
        }

        // 路由过期 / 邻居失效
        var changed = routeTable.expire(now: now, timeout: Self.routeTimeout)
        for peer in registry.peers.directNeighbors
        where now.timeIntervalSince(peer.lastSeen) > Self.neighborTimeout {
            if routeTable.remove(peerID: peer.id) {
                changed = true
            }
            if routeTable.removeRoutes(via: peer.id) {
                changed = true
            }
            registry.remove(peerID: peer.id)
            holePunch?.forget(peerID: peer.id)
            events.append(.logLine("邻居失效 \(peer.id)"))
        }
        if changed {
            events.append(.routeChanged)
            peerStore = registry.peers
            await advertiseRoutes(force: true)
        }

        // 远端 peer 跟着路由一起消失
        let aliveOwners = Set(routeTable.allPeerIDs())
        for peer in registry.allPeers()
        where !peer.isDirectNeighbor && !aliveOwners.contains(peer.id) {
            registry.remove(peerID: peer.id)
            holePunch?.forget(peerID: peer.id)
        }
        peerStore = registry.peers

        // 延迟探测
        if now.timeIntervalSince(startedAt) > 1 {
            for peer in registry.peers.directNeighbors
            where pendingPings[peer.id] == nil
                && (peerTrafficStats[peer.id]?.latencyUs ?? 0) == 0 {
                let nonce = allocateSequence()
                pendingPings[peer.id] = (nonce, now)
                await sendToPeer(
                    registry.makePing(to: peer.id, nonce: nonce),
                    peerID: peer.id
                )
            }
        }

        // 直连路径长时间无流量 → 退回中继并重新打洞
        for (peerID, session) in registry.allSessions() where session.transport == .direct {
            guard let last = registry.peer(id: peerID)?.lastSeen else { continue }
            if now.timeIntervalSince(last) > Self.neighborTimeout {
                holePunch?.invalidateDirect(peerID: peerID, now: now)
                registry.setRelayPath(peerID)
            }
        }
        _ = configuration
    }

    private func advertiseRoutes(force: Bool) async {
        guard let registry, let configuration else { return }
        let now = Date()
        if !force, now.timeIntervalSince(lastAdvertiseAt) < Self.advertisedRouteInterval {
            return
        }
        lastAdvertiseAt = now
        guard let ownEntry = ownRouteEntry(configuration: configuration) else { return }

        for neighbor in registry.peers.directNeighbors {
            guard registry.session(for: neighbor.id)?.health == .established else { continue }
            let advertisement = routeTable.advertisement(
                ownEntry: ownEntry,
                to: neighbor.id,
                peerInfo: { [peerStore] id in
                    guard let peer = peerStore.peer(id: id) else { return nil }
                    return (peer.publicKey, peer.hostname)
                }
            )
            guard let data = try? advertisement.wireData() else { continue }
            let frame = registry.makeRouteUpdate(data, to: neighbor.id)
            await sendToPeer(frame, peerID: neighbor.id)
        }
    }

    private func ownRouteEntry(
        configuration: MeshEngineConfiguration
    ) -> RouteAdvertisement.Entry? {
        guard let localIdentity else { return nil }
        return RouteAdvertisement.Entry(
            ownerPeerID: localIdentity.peerID,
            cost: 0,
            publicKey: localIdentity.publicKey,
            hostname: localIdentity.hostname,
            ipv4: localIdentity.virtualIPv4,
            ipv6: localIdentity.virtualIPv6,
            proxyCIDRs: advertisedRoutes
        )
    }

    /// 更新本机宣告的网段（配置或运行期发现变化时调用）。
    func updateAdvertisedRoutes(_ cidrs: [String]) async {
        let normalized = MeshRouteTable.normalizedCIDRs(cidrs)
        guard normalized != advertisedRoutes else { return }
        advertisedRoutes = normalized
        await advertiseRoutes(force: true)
    }

    // MARK: - 打洞

    private func handlePunchCandidates(
        _ payload: Data,
        frame: CoreFrame,
        endpoint: TransportEndpoint,
        registry: PeerRegistry
    ) async {
        guard let session = registry.session(for: frame.sender),
              session.health == .established,
              let crypto = session.crypto else {
            return
        }
        guard let plaintext = try? crypto.decrypt(
            sequence: frame.sequence,
            ciphertext: payload
        ), let advertisement = try? JSONDecoder().decode(
            PunchAdvertisement.self,
            from: plaintext
        ) else {
            events.append(.logLine("丢弃：打洞候选解密失败"))
            return
        }
        _ = endpoint
        holePunch?.receiveAdvertisement(advertisement, from: frame.sender)
    }

    private func handlePunch(
        _ payload: Data,
        frame: CoreFrame,
        endpoint: TransportEndpoint,
        registry: PeerRegistry
    ) async {
        guard let session = registry.session(for: frame.sender),
              session.health == .established,
              let crypto = session.crypto else {
            return
        }
        guard let plaintext = try? crypto.decrypt(
            sequence: frame.sequence,
            ciphertext: payload
        ), let token = PunchToken(data: plaintext) else {
            return
        }

        switch token.kind {
        case .request:
            _ = holePunch?.receivePunch(
                from: frame.sender,
                endpoint: endpoint,
                nonce: token.nonce
            )
            // 对端的探测包已经打进来了 → 这条路双向可达。
            confirmDirect(peerID: frame.sender, endpoint: endpoint)
            await sendPunchToken(
                kind: .reply,
                nonce: token.nonce,
                to: frame.sender,
                endpoint: endpoint
            )
        case .reply:
            confirmDirect(peerID: frame.sender, endpoint: endpoint)
        }
    }

    private func confirmDirect(peerID: PeerID, endpoint: TransportEndpoint) {
        guard holePunch?.confirmDirect(peerID: peerID, endpoint: endpoint) == true else {
            return
        }
        registry?.setDirectEndpoint(peerID, endpoint: endpoint)
        peerStore = registry?.peers ?? peerStore
        if let peer = peerStore.peer(id: peerID) {
            routeTable.setDirectPeer(
                peerID: peerID,
                ipv4: peer.virtualIPv4,
                ipv6: peer.virtualIPv6,
                now: Date()
            )
        }
        events.append(.logLine("打洞成功 \(peerID) @ \(endpoint.description)"))
        Task { await self.advertiseRoutes(force: true) }
    }

    private func sendPunchAdvertisement(to peerIDs: [PeerID]) async {
        guard let registry,
              holePunch != nil,
              let advertisement = currentPunchAdvertisement() else {
            return
        }
        guard let payload = try? JSONEncoder().encode(advertisement) else { return }
        for peerID in peerIDs {
            guard let session = registry.session(for: peerID),
                  session.health == .established,
                  let crypto = session.crypto else { continue }
            let sequence = allocateSequence()
            guard let sealed = try? crypto.encrypt(sequence: sequence, plaintext: payload) else {
                continue
            }
            let frame = registry.makePunchCandidates(sealed, to: peerID, sequence: sequence)
            await sendToPeer(frame, peerID: peerID)
        }
        lastPunchAdvertisementAt = Date()
    }

    private func sendPunchCandidates(to peerIDs: [PeerID]) async {
        await sendPunchAdvertisement(to: peerIDs)
    }

    /// 本机对外的打洞候选。
    ///
    /// 顺序：配置的端口映射地址 → STUN 观测到的映射地址 → 端口预测。
    /// LAN 内能直连的地址（监听地址）也放进去，同网段不需要打洞。
    private func currentPunchAdvertisement() -> PunchAdvertisement? {
        guard !(configuration?.disableUDPHolePunching ?? true),
              let udpTransport else {
            return nil
        }
        var candidates: [TransportEndpoint] = []
        // 本机监听地址：同网段/同主机可以直接到达，不必经过 NAT。
        for value in configuration?.listeners ?? [] {
            guard let endpoint = try? TransportEndpoint(urlString: value),
                  endpoint.scheme == "udp",
                  endpoint.host != "0.0.0.0" else { continue }
            candidates.append(endpoint)
        }
        if let local = natResult?.localIPv4 {
            candidates.append(TransportEndpoint(
                scheme: "udp",
                host: local,
                port: udpTransport.localPort
            ))
        }
        for value in configuration?.mappedListeners ?? [] {
            if let endpoint = try? TransportEndpoint(urlString: value),
               endpoint.scheme == "udp" {
                candidates.append(endpoint)
            }
        }
        if let natResult {
            candidates.append(contentsOf: natResult.mappedEndpoints)
            candidates.append(contentsOf: natResult.predictedEndpoints)
        }
        let lan = TransportEndpoint(
            scheme: "udp",
            host: "0.0.0.0",
            port: udpTransport.localPort
        )
        _ = lan
        let natType = natResult?.type ?? .unknown
        var seen = Set<TransportEndpoint>()
        let unique = candidates.filter { seen.insert($0).inserted }
        guard !unique.isEmpty else { return nil }
        return PunchAdvertisement(natType: natType, candidates: unique)
    }

    private func sendPunchToken(
        kind: PunchToken.Kind,
        nonce: UInt64,
        to peerID: PeerID,
        endpoint: TransportEndpoint
    ) async {
        guard let registry,
              let session = registry.session(for: peerID),
              session.health == .established,
              let crypto = session.crypto else {
            return
        }
        let token = PunchToken(kind: kind, nonce: nonce).encode()
        let sequence = allocateSequence()
        guard let sealed = try? crypto.encrypt(sequence: sequence, plaintext: token) else {
            return
        }
        let frame = registry.makePunch(sealed, to: peerID, sequence: sequence)
        // 打洞探测必须直接发到候选地址，不能走中继——中继转发无法验证
        // 真实路径，把它当直连会把中继路径误判成 P2P。
        await transmit(frame, to: endpoint)
    }

    // MARK: - NAT

    private func startNATDetection() {
        guard let udpTransport, let configuration, !configuration.stunServers.isEmpty else {
            return
        }
        let servers = configuration.stunServers.compactMap {
            try? TransportEndpoint(urlString: $0)
        }
        guard !servers.isEmpty else { return }
        natTask?.cancel()
        natTask = Task { [weak self] in
            while !Task.isCancelled {
                guard let self else { return }
                let detector = NATDetector(localPort: udpTransport.localPort)
                let result = await detector.detect(
                    socket: udpTransport.natSocket,
                    servers: Array(servers.prefix(2)),
                    extraServer: servers.count > 2 ? servers[2] : nil
                )
                guard !Task.isCancelled else { return }
                self.inboxContinuation?.yield(.nat(result))
                try? await Task.sleep(
                    nanoseconds: UInt64(Self.natRefreshInterval * 1_000_000_000)
                )
            }
        }
    }

    private func handleNATResult(_ result: NATDetectionResult) {
        natResult = result
        events.append(.logLine(
            "NAT \(result.type.label) mapped=\(result.mappedEndpoints.map(\.description).joined(separator: ","))"
        ))
        guard let registry else { return }
        let peerIDs = registry.allPeers().map(\.id)
        Task { await self.sendPunchAdvertisement(to: peerIDs) }
    }

    // MARK: - 数据面

    func receivePacket(_ packet: PacketTunnelPacket) async {
        inboxContinuation?.yield(.packet(packet))
    }

    private func handlePacket(_ packet: PacketTunnelPacket) async {
        guard let registry, let localIdentity, let configuration else { return }

        if let response = magicDNSResponse(to: packet.data) {
            emitPacket(PacketTunnelPacket(data: response, protocolFamily: AF_INET))
            return
        }
        guard let parsed = try? PacketClassifier.parse(packet.data) else {
            events.append(.logLine("丢弃：非 IP 包"))
            return
        }

        let router = PacketRouter(
            routeTable: routeTable,
            localPeerID: localIdentity.peerID,
            localIPv4: localIdentity.virtualIPv4,
            localIPv6: localIdentity.virtualIPv6,
            exitNodes: configuration.exitNodes,
            p2pOnly: configuration.p2pOnly
        )
        let decision = router.route(parsed)
        switch decision {
        case .local:
            emitPacket(packet)
        case .broadcast(let peerIDs):
            for peerID in peerIDs {
                await sendPayload(packet.data, to: peerID, flags: 0, registry: registry)
            }
        case .peer(let peerID):
            await sendPayload(packet.data, to: peerID, flags: 0, registry: registry)
        case .exitNode(let peerID):
            await sendPayload(
                packet.data,
                to: peerID,
                flags: CoreFrame.exitNodeFlag,
                registry: registry
            )
        case .drop:
            events.append(.logLine("丢弃：无法路由 \(parsed.destinationAddress)"))
        }
    }

    private func sendPayload(
        _ payload: Data,
        to peerID: PeerID,
        flags: UInt16,
        registry: PeerRegistry
    ) async {
        guard let session = registry.session(for: peerID),
              session.health == .established,
              let crypto = session.crypto else {
            events.append(.logLine("丢弃：无会话 \(peerID)"))
            _ = registry.makeSessionOffer(to: peerID)
            return
        }
        do {
            let sequence = allocateSequence()
            let ciphertext = try crypto.encrypt(sequence: sequence, plaintext: payload)
            let frame = CoreFrame(
                type: .data,
                flags: flags,
                sender: registry.identity.peerID,
                receiver: peerID,
                sequence: sequence,
                payload: .data(DataPacket(encryptedIPPacket: ciphertext))
            )
            await sendToPeer(frame, peerID: peerID)
            recordSentPacket(to: peerID, byteCount: payload.count)
        } catch {
            events.append(.logLine("发送失败 \(peerID)"))
        }
    }

    /// 把帧交给能到达 `peerID` 的下一跳。
    private func sendToPeer(_ frame: CoreFrame, peerID: PeerID) async {
        guard let registry else { return }
        let route = routeTable.route(to: peerID)
        let nextHop = route?.nextHopPeerID ?? peerID
        if nextHop != peerID {
            registry.setRelayPath(peerID)
        }
        guard let peer = registry.peer(id: nextHop),
              let endpoint = peer.preferredEndpoint else {
            events.append(.logLine("丢弃：peer 没有可用地址 \(nextHop)"))
            return
        }
        await transmit(frame, to: endpoint)
    }

    private func relay(
        _ frame: CoreFrame,
        from endpoint: TransportEndpoint,
        transportID: TransportID
    ) async {
        guard let registry else { return }
        // 打洞探测包不转发：中继路径不能证明 P2P 可达。
        if case .control(.punch) = frame.payload { return }
        if case .control(.peerPing) = frame.payload { return }
        if case .control(.peerPong) = frame.payload { return }
        if case .control(.hello) = frame.payload { return }

        guard let route = routeTable.route(to: frame.receiver) else {
            events.append(.logLine("中继：无路由 \(frame.receiver)"))
            return
        }
        guard route.nextHopPeerID != frame.sender else {
            events.append(.logLine("中继：环路，丢弃"))
            return
        }
        guard let peer = registry.peer(id: route.nextHopPeerID),
              let destination = peer.preferredEndpoint else {
            return
        }
        _ = transportID
        await transmit(frame, to: destination)
        _ = endpoint
    }

    private func transmit(_ frame: CoreFrame, to endpoint: TransportEndpoint) async {
        if endpoint.scheme == "udp", let udpTransport {
            do {
                try await udpTransport.send(frame, to: endpoint)
            } catch {
                events.append(.logLine("UDP 发送失败 \(endpoint.description)"))
            }
            return
        }
        // 该地址上收到过帧：用接收它的那条链路回包（TCP 接受进来的连接
        // 不能在临时端口上重新发起连接）。
        if let id = endpointOwners[endpoint], let owner = transportByID[id] {
            do {
                try await owner.send(frame, to: endpoint)
            } catch {
                events.append(.logLine("发送失败 \(endpoint.description)"))
            }
            return
        }
        switch endpoint.scheme {
        case "udp":
            // 注入的传输（自检/测试替身）没有独立 UDP socket，直接用它。
            guard let injected = transports.first else {
                events.append(.logLine("没有传输可以发送 \(endpoint.description)"))
                return
            }
            do {
                try await injected.send(frame, to: endpoint)
            } catch {
                events.append(.logLine("发送失败 \(endpoint.description)"))
            }
        case "tcp", "tls", "ws", "wss":
            do {
                let transport = try await streamTransport(for: endpoint)
                try await transport.send(frame, to: endpoint)
            } catch {
                events.append(.logLine("流式发送失败 \(endpoint.description)：\(error)"))
            }
        default:
            events.append(.logLine("不支持的传输 \(endpoint.scheme)"))
        }
    }

    /// 按远端地址取（或建立）一条流式链路。TCP/TLS 作为 UDP 不可达时的
    /// 连接路径：握手、路由、数据帧都在同一条链路里复用。
    private func streamTransport(for endpoint: TransportEndpoint) async throws -> any Transport {
        let key = "\(endpoint.scheme)://\(endpoint.host):\(endpoint.port)"
        if let existing = streamLinks[key] { return existing }
        if endpoint.scheme == "ws" || endpoint.scheme == "wss" {
            let transport = try WebSocketTransport(connect: key)
            try await transport.start()
            transports.append(transport)
            startReader(transport, id: TransportID(rawValue: transports.count))
            return transport
        }
        let transport = try StreamTransport(connect: key)
        try await transport.start()
        streamLinks[key] = transport
        transports.append(transport)
        startReader(transport, id: TransportID(rawValue: transports.count))
        return transport
    }

    // MARK: - 对外

    func emitPacket(_ packet: PacketTunnelPacket) {
        loggedOutbound += 1
        outboundContinuation?.yield(packet)
    }

    func hasEstablishedSession(with peerID: PeerID) -> Bool {
        registry?.isSessionEstablished(peerID) ?? false
    }

    func sessionTransport(for peerID: PeerID) -> TransportPreference {
        registry?.session(for: peerID)?.transport ?? .unknown
    }

    func sendProviderCommand(_ command: String) -> Data? {
        command == "running_info" ? runningInfoData() : nil
    }

    func runningInfoData() -> Data? {
        let snapshot = RunningInfoSnapshot.make(
            localIdentity: localIdentity,
            configuration: configuration,
            peerStore: peerStore,
            routeTable: routeTable,
            natResult: natResult,
            events: events,
            running: status == .running,
            errorMessage: errorMessage,
            peerTrafficStats: peerTrafficStats,
            sessions: registry?.allSessions() ?? [:]
        )
        return try? snapshot.jsonData()
    }

    /// 供 DNS 接管路径直接查询：返回 DNS 响应报文（不含 IP/UDP 头）。
    /// 不属于本引擎 zone 的查询返回 nil，由上层继续走上游 DNS。
    func magicDNSAnswer(dnsQuery: Data) -> Data? {
        guard configuration?.magicDNS == true else { return nil }
        return magicDNSResponder().answer(dnsQuery: dnsQuery)
    }

    var magicDNSZones: [String] {
        guard configuration?.magicDNS == true else { return [] }
        return [configuration?.magicDNSZone ?? MeshEngineConfiguration.defaultMagicDNSZone]
    }

    private func magicDNSResponder() -> MagicDNSResponder {
        let zones = [configuration?.magicDNSZone ?? MeshEngineConfiguration.defaultMagicDNSZone]
        return MagicDNSResponder(
            resolverIPv4: MeshEngineConfiguration.magicDNSResolver,
            zones: zones,
            records: MagicDNSResponder.records(
                localIdentity: localIdentity,
                peerStore: peerStore,
                zones: zones
            )
        )
    }

    private func magicDNSResponse(to packet: Data) -> Data? {
        guard configuration?.magicDNS == true else { return nil }
        return magicDNSResponder().response(to: packet)
    }

    private func allocateSequence() -> UInt64 {
        nextSequenceValue += 1
        return nextSequenceValue
    }

    private func setStatus(_ newStatus: MeshEngineStatus) {
        status = newStatus
        events.append(.statusChanged(newStatus))
        if events.count > 200 {
            events.removeFirst(events.count - 200)
        }
    }

    private func recordSentPacket(to peerID: PeerID, byteCount: Int) {
        var stats = peerTrafficStats[peerID] ?? RunningInfoSnapshot.PeerConnectionStats()
        stats.txBytes += byteCount
        stats.txPackets += 1
        peerTrafficStats[peerID] = stats
    }

    private func recordReceivedPacket(from peerID: PeerID, byteCount: Int) {
        var stats = peerTrafficStats[peerID] ?? RunningInfoSnapshot.PeerConnectionStats()
        stats.rxBytes += byteCount
        stats.rxPackets += 1
        peerTrafficStats[peerID] = stats
    }

    private func protocolFamily(for packet: Data) -> Int32 {
        guard let firstByte = packet.first else { return AF_UNSPEC }
        switch firstByte >> 4 {
        case 4: return AF_INET
        case 6: return AF_INET6
        default: return AF_UNSPEC
        }
    }

    private func isHello(_ frame: CoreFrame) -> Bool {
        if case .control(.hello) = frame.payload { return true }
        return false
    }

    private var errorMessage: String? {
        if case .failed(let message) = status { return message }
        return nil
    }
}
