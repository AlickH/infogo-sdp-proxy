import Foundation

/// peer 与会话注册表。
///
/// 只负责「谁在线、和谁有会话、握手消息怎么答」，不碰路由和数据面。
/// MeshEngine 负责把返回值发出去——这样传输层是多条 link 还是单条
/// 都不影响这里。
final class PeerRegistry: @unchecked Sendable {
    let identity: NodeIdentity
    let network: NetworkSecret

    private(set) var peers = PeerStore()
    private(set) var sessions: [PeerID: PeerSession] = [:]

    private let lock = NSLock()
    private var pendingOffers: [PeerID: Date] = [:]

    init(identity: NodeIdentity, network: NetworkSecret) {
        self.identity = identity
        self.network = network
        self.peers = PeerStore()
        self.sessions = [:]
    }

    // MARK: - 查询

    func session(for peerID: PeerID) -> PeerSession? {
        lock.withLock { sessions[peerID] }
    }

    func peer(id: PeerID) -> Peer? {
        lock.withLock { peers.peer(id: id) }
    }

    func allPeers() -> [Peer] {
        lock.withLock { peers.peers }
    }

    func allSessions() -> [PeerID: PeerSession] {
        lock.withLock { sessions }
    }

    func isSessionEstablished(_ peerID: PeerID) -> Bool {
        lock.withLock { sessions[peerID]?.health == .established }
    }

    // MARK: - 出站握手

    func makeHello(flags: UInt16, natType: UInt8) -> CoreFrame {
        makeControl(receiver: PeerID(0), payload: .hello(ControlMessage.Hello(
            hostname: identity.hostname,
            virtualIPv4: identity.virtualIPv4,
            virtualIPv6: identity.virtualIPv6,
            publicKey: identity.publicKey,
            version: "swift-core/2",
            flags: flags,
            natType: natType
        )))
    }

    /// 发起/重发会话握手。返回 nil 表示不需要（已有会话或对端公钥未知）。
    ///
    /// 发 offer 时必须先登记一个 handshaking 会话：对端的 answer 回来要
    /// 落在它上面，否则 `handleSessionAnswer` 找不到会话，握手永远不完成。
    func makeSessionOffer(to peerID: PeerID, now: Date = Date()) -> CoreFrame? {
        lock.lock()
        defer { lock.unlock() }
        if sessions[peerID]?.health == .established { return nil }
        guard let peer = peers.peer(id: peerID), peer.publicKey.count == 32 else { return nil }
        if let last = pendingOffers[peerID], now.timeIntervalSince(last) < 2 {
            return nil
        }
        pendingOffers[peerID] = now
        if sessions[peerID] == nil {
            sessions[peerID] = PeerSession(
                peerID: peerID,
                handshakeState: HandshakeState(
                    network: network,
                    localPeerID: identity.peerID,
                    remotePeerID: peerID,
                    remotePublicKey: peer.publicKey
                )
            )
        }
        return makeControlUnlocked(
            receiver: peerID,
            payload: .sessionOffer(identity.publicKey)
        )
    }

    /// 打洞候选的载荷是 AEAD 加密的，帧序号必须与加密时的序号一致，
    /// 由调用方分配后传进来（不能各用一套计数器）。
    func makePunchCandidates(_ payload: Data, to peerID: PeerID, sequence: UInt64) -> CoreFrame {
        CoreFrame(
            type: .control,
            sender: identity.peerID,
            receiver: peerID,
            sequence: sequence,
            payload: .control(.punchCandidates(payload))
        )
    }

    func makePunch(_ payload: Data, to peerID: PeerID, sequence: UInt64) -> CoreFrame {
        CoreFrame(
            type: .control,
            sender: identity.peerID,
            receiver: peerID,
            sequence: sequence,
            payload: .control(.punch(payload))
        )
    }

    func makeRouteUpdate(_ payload: Data, to peerID: PeerID) -> CoreFrame {
        makeControl(receiver: peerID, payload: .routeUpdate(payload))
    }

    func makePing(to peerID: PeerID, nonce: UInt64) -> CoreFrame {
        makeControl(receiver: peerID, payload: .peerPing(nonce))
    }

    func makePong(to peerID: PeerID, nonce: UInt64) -> CoreFrame {
        makeControl(receiver: peerID, payload: .peerPong(nonce))
    }

    // MARK: - 入站

    struct InboundOutcome {
        /// 需要发回给该 peer 的帧（已按接收端点回发）。
        var responses: [CoreFrame] = []
        /// 新出现/信息更新的直接邻居。
        var peerID: PeerID?
        var isNewNeighbor = false
        /// 收到了对端 hello，需要向它通告路由。
        var shouldAdvertise = false
        /// 会话建立完成（可能是对端发起的握手）。
        var sessionEstablished = false
    }

    func handleHello(
        _ hello: ControlMessage.Hello,
        endpoint: TransportEndpoint,
        now: Date = Date()
    ) -> InboundOutcome {
        var outcome = InboundOutcome()
        guard verify(publicKey: hello.publicKey, is: helloID(hello)) else {
            return outcome
        }
        let peerID = helloID(hello)
        guard peerID != identity.peerID else { return outcome }

        lock.lock()
        let existing = peers.peer(id: peerID)
        var knownEndpoints = existing?.knownEndpoints ?? []
        knownEndpoints.insert(endpoint)
        let peer = Peer(
            id: peerID,
            hostname: hello.hostname,
            virtualIPv4: hello.virtualIPv4,
            virtualIPv6: hello.virtualIPv6,
            publicKey: hello.publicKey,
            knownEndpoints: knownEndpoints,
            activeEndpoint: endpoint,
            directEndpoint: existing?.directEndpoint,
            version: hello.version,
            natType: hello.natType,
            isPublicServer: hello.isPublicServer,
            relayAvailable: hello.relayAvailable,
            lastSeen: now,
            isDirectNeighbor: true
        )
        peers.upsert(peer)
        let isNew = existing == nil
        if isNew {
            outcome.responses.append(makeControlUnlocked(
                receiver: PeerID(0),
                payload: .hello(ControlMessage.Hello(
                    hostname: identity.hostname,
                    virtualIPv4: identity.virtualIPv4,
                    virtualIPv6: identity.virtualIPv6,
                    publicKey: identity.publicKey,
                    version: "swift-core/2",
                    flags: 0,
                    natType: 0
                ))
            ))
        }
        if sessions[peerID]?.health != .established {
            sessions[peerID] = PeerSession(
                peerID: peerID,
                handshakeState: HandshakeState(
                    network: network,
                    localPeerID: identity.peerID,
                    remotePeerID: peerID,
                    remotePublicKey: hello.publicKey
                )
            )
            pendingOffers.removeValue(forKey: peerID)
            outcome.responses.append(makeControlUnlocked(
                receiver: peerID,
                payload: .sessionOffer(identity.publicKey)
            ))
        }
        lock.unlock()

        outcome.peerID = peerID
        outcome.isNewNeighbor = isNew || existing?.isDirectNeighbor != true
        outcome.shouldAdvertise = true
        return outcome
    }

    func handleSessionOffer(
        _ publicKey: Data,
        from peerID: PeerID,
        endpoint: TransportEndpoint,
        now: Date = Date()
    ) -> InboundOutcome {
        var outcome = InboundOutcome()
        guard verify(publicKey: publicKey, is: peerID) else { return outcome }

        lock.lock()
        defer { lock.unlock() }
        if sessions[peerID]?.health == .established {
            // 已在会话中：补一个 answer 让对端也能建立（对端可能刚重启）。
            outcome.responses.append(makeControlUnlocked(
                receiver: peerID,
                payload: .sessionAnswer(identity.publicKey)
            ))
            return outcome
        }

        if var peer = peers.peer(id: peerID) {
            peer.publicKey = publicKey
            peer.knownEndpoints.insert(endpoint)
            peer.activeEndpoint = endpoint
            peer.lastSeen = now
            peers.upsert(peer)
        } else {
            peers.upsert(Peer(
                id: peerID,
                hostname: "",
                virtualIPv4: nil,
                virtualIPv6: nil,
                publicKey: publicKey,
                knownEndpoints: [endpoint],
                activeEndpoint: endpoint,
                lastSeen: now
            ))
        }

        var session = PeerSession(
            peerID: peerID,
            handshakeState: HandshakeState(
                network: network,
                localPeerID: identity.peerID,
                remotePeerID: peerID,
                remotePublicKey: publicKey
            )
        )
        do {
            try session.establish(localIdentity: identity, now: now)
        } catch {
            return outcome
        }
        sessions[peerID] = session
        pendingOffers.removeValue(forKey: peerID)
        outcome.responses.append(makeControlUnlocked(
            receiver: peerID,
            payload: .sessionAnswer(identity.publicKey)
        ))
        outcome.peerID = peerID
        outcome.sessionEstablished = true
        return outcome
    }

    func handleSessionAnswer(
        _ publicKey: Data,
        from peerID: PeerID,
        endpoint: TransportEndpoint,
        now: Date = Date()
    ) -> InboundOutcome {
        var outcome = InboundOutcome()
        guard verify(publicKey: publicKey, is: peerID) else { return outcome }

        lock.lock()
        defer { lock.unlock() }
        guard var session = sessions[peerID] else { return outcome }
        if session.health == .established {
            return outcome
        }
        session.handshakeState.remotePublicKey = publicKey
        do {
            try session.establish(localIdentity: identity, now: now)
        } catch {
            return outcome
        }
        sessions[peerID] = session
        if var peer = peers.peer(id: peerID) {
            peer.publicKey = publicKey
            peer.knownEndpoints.insert(endpoint)
            peer.activeEndpoint = endpoint
            peer.lastSeen = now
            peers.upsert(peer)
        }
        outcome.peerID = peerID
        outcome.sessionEstablished = true
        return outcome
    }

    // MARK: - 状态维护

    func markEndpoint(_ peerID: PeerID, endpoint: TransportEndpoint, now: Date = Date()) {
        lock.lock()
        defer { lock.unlock() }
        guard var peer = peers.peer(id: peerID) else { return }
        peer.knownEndpoints.insert(endpoint)
        peer.activeEndpoint = endpoint
        peer.lastSeen = now
        peers.upsert(peer)
    }

    func setDirectEndpoint(_ peerID: PeerID, endpoint: TransportEndpoint, now: Date = Date()) {
        lock.lock()
        defer { lock.unlock() }
        guard var peer = peers.peer(id: peerID) else { return }
        peer.directEndpoint = endpoint
        peer.knownEndpoints.insert(endpoint)
        peer.lastSeen = now
        peers.upsert(peer)
        if var session = sessions[peerID] {
            session.transport = .direct
            sessions[peerID] = session
        }
    }

    func setRelayPath(_ peerID: PeerID) {
        lock.lock()
        defer { lock.unlock() }
        guard var session = sessions[peerID], session.transport != .direct else { return }
        session.transport = .relay
        sessions[peerID] = session
    }

    /// 由路由通告得知一个远端 peer。公钥与 peerID 不匹配时返回 false。
    @discardableResult
    func learnPeer(
        id: PeerID,
        hostname: String,
        publicKey: Data,
        virtualIPv4: String?,
        virtualIPv6: String?,
        now: Date = Date()
    ) -> Bool {
        guard publicKey.count == 32, verify(publicKey: publicKey, is: id) else {
            return false
        }
        lock.lock()
        defer { lock.unlock() }
        if var peer = peers.peer(id: id) {
            if peer.publicKey != publicKey { return false }
            peer.hostname = hostname
            peer.virtualIPv4 = virtualIPv4
            peer.virtualIPv6 = virtualIPv6
            peer.lastSeen = now
            peers.upsert(peer)
        } else {
            peers.upsert(Peer(
                id: id,
                hostname: hostname,
                virtualIPv4: virtualIPv4,
                virtualIPv6: virtualIPv6,
                publicKey: publicKey,
                lastSeen: now
            ))
        }
        return true
    }

    func touch(peerID: PeerID, now: Date = Date()) {
        lock.lock()
        defer { lock.unlock() }
        guard var peer = peers.peer(id: peerID) else { return }
        peer.lastSeen = now
        peers.upsert(peer)
    }

    func remove(peerID: PeerID) {
        lock.lock()
        defer { lock.unlock() }
        peers.remove(peerID: peerID)
        sessions.removeValue(forKey: peerID)
        pendingOffers.removeValue(forKey: peerID)
    }

    // MARK: - 私有

    private func helloID(_ hello: ControlMessage.Hello) -> PeerID {
        NodeIdentity.peerID(forPublicKey: hello.publicKey, network: network)
    }

    private func verify(publicKey: Data, is peerID: PeerID) -> Bool {
        guard publicKey.count == 32 else { return false }
        return NodeIdentity.peerID(forPublicKey: publicKey, network: network) == peerID
    }

    private func makeControl(receiver: PeerID, payload: ControlMessage) -> CoreFrame {
        lock.lock()
        defer { lock.unlock() }
        return makeControlUnlocked(receiver: receiver, payload: payload)
    }

    private func makeControlUnlocked(receiver: PeerID, payload: ControlMessage) -> CoreFrame {
        nextSequence += 1
        return CoreFrame(
            type: .control,
            sender: identity.peerID,
            receiver: receiver,
            sequence: nextSequence,
            payload: .control(payload)
        )
    }

    private var nextSequence: UInt64 = 1

    /// 控制帧的序号也参与 AEAD 关联数据，必须全局唯一并且单调。
    func allocateSequence() -> UInt64 {
        lock.lock()
        defer { lock.unlock() }
        nextSequence += 1
        return nextSequence
    }
}
