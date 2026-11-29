import Foundation

/// 官方 secure mode 的 **relay 数据面**（`peers/relay_peer_map.rs` +
/// `peers/peer_session.rs`）。
///
/// 直连链路的 PeerSession 只能保护「本跳」；经中继发给另一个 peer 时，
/// 官方会先和最终目的做 Noise_IK 的 `RelayHandshake`，用同一个
/// `SecureDatagramSession` 语义做**端到端**加密，中继只按 `to_peer_id`
/// 转发密文。
///
/// 会话按 peer id 存一份（一个引擎只加入一个网络，所以不需要官方
/// `SessionKey` 里的 network name），直连链路握手与 relay 握手共用同一个
/// 对象，行为与官方的 PeerSessionStore 一致。

extension ETProto {
    /// 官方 `RelayNoiseMsg1Pb`（peer_rpc.proto）。
    struct RelayNoiseMsg1 {
        var version: UInt32 = 1
        var sessionGeneration: UInt32?
        var connID: UUIDParts
        var encryptionAlgorithm: String

        func encode() -> Data {
            var writer = PBWriter()
            writer.field(1, varint: UInt64(version))
            if let sessionGeneration {
                writer.field(3, varint: UInt64(sessionGeneration))
            }
            writer.field(4, bytes: connID.encode())
            writer.field(5, string: encryptionAlgorithm)
            return writer.data
        }

        static func decode(_ data: Data) throws -> RelayNoiseMsg1 {
            let fields = try PBReader.parse(data)
            guard let connID = PBReader.bytes(fields, 4).flatMap(UUIDParts.init(data:)) else {
                throw ETWireError.malformedPacket("RelayNoiseMsg1 缺少 conn id")
            }
            return RelayNoiseMsg1(
                version: UInt32(truncatingIfNeeded: PBReader.varint(fields, 1) ?? 1),
                sessionGeneration: PBReader.varint(fields, 3)
                    .map { UInt32(truncatingIfNeeded: $0) },
                connID: connID,
                encryptionAlgorithm: PBReader.string(fields, 5) ?? ""
            )
        }
    }

    /// 官方 `RelayNoiseMsg2Pb`。
    struct RelayNoiseMsg2 {
        var action: UInt32
        var sessionGeneration: UInt32
        var rootKey: Data?
        var initialEpoch: UInt32
        var connID: UUIDParts?
        var connIDEcho: UUIDParts?
        var encryptionAlgorithm: String

        func encode() -> Data {
            var writer = PBWriter()
            writer.field(3, varint: UInt64(action))
            writer.field(4, varint: UInt64(sessionGeneration))
            if let rootKey {
                writer.field(5, bytes: rootKey)
            }
            writer.field(6, varint: UInt64(initialEpoch))
            if let connID {
                writer.field(7, bytes: connID.encode())
            }
            if let connIDEcho {
                writer.field(8, bytes: connIDEcho.encode())
            }
            writer.field(10, string: encryptionAlgorithm)
            return writer.data
        }

        static func decode(_ data: Data) throws -> RelayNoiseMsg2 {
            let fields = try PBReader.parse(data)
            return RelayNoiseMsg2(
                action: UInt32(truncatingIfNeeded: PBReader.varint(fields, 3) ?? 2),
                sessionGeneration: UInt32(truncatingIfNeeded: PBReader.varint(fields, 4) ?? 0),
                rootKey: PBReader.bytes(fields, 5),
                initialEpoch: UInt32(truncatingIfNeeded: PBReader.varint(fields, 6) ?? 0),
                connID: PBReader.bytes(fields, 7).flatMap(UUIDParts.init(data:)),
                connIDEcho: PBReader.bytes(fields, 8).flatMap(UUIDParts.init(data:)),
                encryptionAlgorithm: PBReader.string(fields, 10) ?? ""
            )
        }
    }
}

/// 官方 `PeerConnSessionActionPb`：Join=0、Sync=1、Create=2。
enum ETSessionAction: UInt32 {
    case join = 0
    case sync = 1
    case create = 2
}

/// 与官方 `PeerSessionStore` 对齐的会话表。
final class ETSecureSessionStore: @unchecked Sendable {
    struct ResponderUpsert {
        var session: ETSecureSession
        var action: ETSessionAction
        var rootKey: Data?
        var generation: UInt32
        var initialEpoch: UInt32
    }

    private let lock = NSLock()
    private var sessions: [UInt32: ETSecureSession] = [:]

    func get(_ peerID: UInt32) -> ETSecureSession? {
        lock.lock()
        defer { lock.unlock() }
        return sessions[peerID]
    }

    func insert(_ session: ETSecureSession, for peerID: UInt32) {
        lock.lock()
        sessions[peerID] = session
        lock.unlock()
    }

    func remove(_ peerID: UInt32) {
        lock.lock()
        sessions.removeValue(forKey: peerID)
        lock.unlock()
    }

    func reset() {
        lock.lock()
        sessions.removeAll()
        lock.unlock()
    }

    /// 清理超过 `olderThan` 秒无加解密活动的非直连会话（对齐官方 30s evict idle）。
    @discardableResult
    func pruneIdle(
        olderThan: TimeInterval = 30,
        excluding activeDirectPeers: Set<UInt32>,
        now: Date = Date()
    ) -> Int {
        lock.lock()
        defer { lock.unlock() }
        var removed = 0
        for (peerID, session) in sessions {
            if activeDirectPeers.contains(peerID) { continue }
            if now.timeIntervalSince(session.lastActivity) > olderThan {
                sessions.removeValue(forKey: peerID)
                removed += 1
            }
        }
        return removed
    }

    struct PreparedNoiseXXResponder {
        var action: ETSessionAction
        var rootKey: Data?
        var generation: UInt32
        var initialEpoch: UInt32
        var sendAlgorithm: String
        var recvAlgorithm: String
        var isExistingSession: Bool
    }

    /// Noise_XX responder 准备阶段（在客户端 msg3 认证通过前绝不修改会话表或泄露现役 rootKey）。
    func prepareNoiseXXResponder(
        peerID: UInt32,
        aGeneration: UInt32?,
        sendAlgorithm: String,
        recvAlgorithm: String
    ) throws -> PreparedNoiseXXResponder {
        lock.lock()
        defer { lock.unlock() }
        if let session = sessions[peerID] {
            try session.checkAlgorithms(send: sendAlgorithm, recv: recvAlgorithm)
            let localGeneration = session.generation
            if let aGeneration, aGeneration == localGeneration {
                return PreparedNoiseXXResponder(
                    action: .join,
                    rootKey: nil,
                    generation: localGeneration,
                    initialEpoch: 0,
                    sendAlgorithm: sendAlgorithm,
                    recvAlgorithm: recvAlgorithm,
                    isExistingSession: true
                )
            }
            let nextGen = localGeneration == UInt32.max ? 1 : (localGeneration &+ 1)
            return PreparedNoiseXXResponder(
                action: .sync,
                rootKey: ETSecureSession.randomRootKey(),
                generation: nextGen,
                initialEpoch: session.nextSyncEpoch(),
                sendAlgorithm: sendAlgorithm,
                recvAlgorithm: recvAlgorithm,
                isExistingSession: true
            )
        }
        return PreparedNoiseXXResponder(
            action: .create,
            rootKey: ETSecureSession.randomRootKey(),
            generation: 1,
            initialEpoch: 0,
            sendAlgorithm: sendAlgorithm,
            recvAlgorithm: recvAlgorithm,
            isExistingSession: false
        )
    }

    /// Noise_XX responder 提交阶段：仅在 msg3 校验通过后写入或同步会话表。
    func commitNoiseXXResponder(
        peerID: UInt32,
        prepared: PreparedNoiseXXResponder
    ) throws -> ETSecureSession {
        lock.lock()
        defer { lock.unlock() }
        switch prepared.action {
        case .join:
            guard let session = sessions[peerID], session.generation == prepared.generation else {
                throw ETWireError.handshakeRejected("Noise_XX JOIN 会话已失效或代数不匹配")
            }
            try session.checkAlgorithms(send: prepared.sendAlgorithm, recv: prepared.recvAlgorithm)
            return session
        case .sync, .create:
            guard let key = prepared.rootKey, key.count == 32 else {
                throw ETWireError.handshakeRejected("Noise_XX \(prepared.action) 缺少 root key")
            }
            if let existing = sessions[peerID] {
                try existing.checkAlgorithms(send: prepared.sendAlgorithm, recv: prepared.recvAlgorithm)
                existing.syncRootKey(
                    rootKey: key,
                    generation: prepared.generation,
                    initialEpoch: prepared.initialEpoch,
                    preserveGrace: false
                )
                return existing
            }
            let created = ETSecureSession(
                rootKey: key,
                generation: prepared.generation,
                initialEpoch: prepared.initialEpoch,
                sendAlgorithm: prepared.sendAlgorithm,
                recvAlgorithm: prepared.recvAlgorithm
            )
            sessions[peerID] = created
            return created
        }
    }

    /// server / responder 侧：官方 `upsert_responder_session`。
    func upsertResponder(
        peerID: UInt32,
        aGeneration: UInt32?,
        sendAlgorithm: String,
        recvAlgorithm: String,
        peerStaticKey: Data?
    ) throws -> ResponderUpsert {
        lock.lock()
        defer { lock.unlock() }
        if let session = sessions[peerID] {
            try session.checkAlgorithms(send: sendAlgorithm, recv: recvAlgorithm)
            let localGeneration = session.generation
            if let aGeneration, aGeneration == localGeneration {
                return ResponderUpsert(
                    session: session,
                    action: .join,
                    rootKey: nil,
                    generation: localGeneration,
                    initialEpoch: 0
                )
            }
            return ResponderUpsert(
                session: session,
                action: .sync,
                rootKey: session.currentRootKey(),
                generation: localGeneration,
                initialEpoch: session.nextSyncEpoch()
            )
        }
        let session = ETSecureSession(
            rootKey: ETSecureSession.randomRootKey(),
            generation: 1,
            initialEpoch: 0,
            sendAlgorithm: sendAlgorithm,
            recvAlgorithm: recvAlgorithm
        )
        sessions[peerID] = session
        return ResponderUpsert(
            session: session,
            action: .create,
            rootKey: session.currentRootKey(),
            generation: 1,
            initialEpoch: 0
        )
    }

    /// initiator 侧：官方 `apply_initiator_action`。
    func applyInitiator(
        peerID: UInt32,
        action: ETSessionAction,
        bGeneration: UInt32,
        rootKey: Data?,
        initialEpoch: UInt32,
        sendAlgorithm: String,
        recvAlgorithm: String,
        peerStaticKey: Data?
    ) throws -> ETSecureSession {
        _ = peerStaticKey
        lock.lock()
        defer { lock.unlock() }
        switch action {
        case .join:
            guard let session = sessions[peerID] else {
                throw ETWireError.handshakeRejected("relay JOIN 但本地没有会话")
            }
            try session.checkAlgorithms(send: sendAlgorithm, recv: recvAlgorithm)
            guard session.generation == bGeneration else {
                throw ETWireError.handshakeRejected("relay JOIN session generation 不匹配")
            }
            return session

        case .sync, .create:
            guard let rootKey, rootKey.count == 32 else {
                throw ETWireError.handshakeRejected("relay \(action) 缺少 root key")
            }
            let session: ETSecureSession
            if let existing = sessions[peerID] {
                session = existing
                try session.checkAlgorithms(send: sendAlgorithm, recv: recvAlgorithm)
            } else {
                session = ETSecureSession(
                    rootKey: rootKey,
                    generation: bGeneration,
                    initialEpoch: initialEpoch,
                    sendAlgorithm: sendAlgorithm,
                    recvAlgorithm: recvAlgorithm
                )
                sessions[peerID] = session
                return session
            }
            session.syncRootKey(
                rootKey: rootKey,
                generation: bGeneration,
                initialEpoch: initialEpoch,
                preserveGrace: action == .sync
            )
            return session
        }
    }
}

/// 等待 relay handshake Ack 的一次性信箱。
private final class ETRelayWaiter: @unchecked Sendable {
    private let condition = NSCondition()
    private var ack: ETPacket?
    private var cancelled = false

    func deliver(_ packet: ETPacket) {
        condition.lock()
        ack = packet
        condition.broadcast()
        condition.unlock()
    }

    func cancel() {
        condition.lock()
        cancelled = true
        condition.broadcast()
        condition.unlock()
    }

    var isCancelled: Bool {
        condition.lock()
        defer { condition.unlock() }
        return cancelled
    }

    /// 返回 nil 表示超时或被取消。
    func wait(timeout: TimeInterval) -> ETPacket? {
        condition.lock()
        defer { condition.unlock() }
        let deadline = Date().addingTimeInterval(timeout)
        while ack == nil && !cancelled {
            if !condition.wait(until: deadline) { break }
        }
        return ack
    }
}

/// 引擎上的 relay 数据面：握手、会话、缓冲、密文收发。
final class ETRelayPeerMap: @unchecked Sendable {
    private static let handshakeTimeout: TimeInterval = 5
    private static let handshakeAttempts = 3
    private static let maxPendingPackets = 32

    private weak var engine: ETWireEngine?
    let sessions = ETSecureSessionStore()

    private let condition = NSCondition()
    private var inFlightHandshakes: Set<UInt32> = []
    private var waiters: [UInt32: ETRelayWaiter] = [:]
    private var pendingPackets: [UInt32: [(type: UInt8, payload: Data)]] = [:]
    private var closed = false

    init() {}

    /// 引擎初始化最后一步调用（避免在 init 里提前使用 self）。
    func attach(engine: ETWireEngine) {
        self.engine = engine
    }

    /// stop → start 之间复用同一个对象时重新打开。
    func reset() {
        condition.lock()
        closed = false
        condition.unlock()
    }

    // MARK: - 数据面

    /// 返回端到端密文；会话未建立时缓冲数据包（官方最多缓冲 32 个）并返回 nil。
    func seal(payload: Data, type: UInt8, to peerID: UInt32) -> Data? {
        guard let engine else { return nil }
        if let session = sessions.get(peerID) {
            return try? session.encrypt(
                payload,
                sender: engine.localPeerID,
                receiver: peerID
            )
        }
        condition.lock()
        var buffer = pendingPackets[peerID] ?? []
        if buffer.count < Self.maxPendingPackets {
            buffer.append((type, payload))
            pendingPackets[peerID] = buffer
        }
        condition.unlock()
        ensureSession(peerID)
        return nil
    }

    /// 解密一条 end-to-end 密文；会话缺失时触发 relay handshake 并返回 nil。
    func open(_ packet: ETPacket) -> Data? {
        guard let engine else { return nil }
        let peerID = packet.header.from
        if let session = sessions.get(peerID) {
            do {
                return try session.decrypt(
                    packet.payload,
                    sender: peerID,
                    receiver: engine.localPeerID
                )
            } catch {
                engine.log("relay session 解密失败 peer=\(peerID)：\(error.localizedDescription)")
                return nil
            }
        }
        ensureSession(peerID)
        return nil
    }

    func hasSession(_ peerID: UInt32) -> Bool {
        sessions.get(peerID) != nil
    }

    // MARK: - 握手

    func ensureSession(_ peerID: UInt32) {
        guard let engine, !isClosed else { return }
        if sessions.get(peerID) != nil { return }
        condition.lock()
        guard !inFlightHandshakes.contains(peerID) else {
            condition.unlock()
            return
        }
        inFlightHandshakes.insert(peerID)
        condition.unlock()
        DispatchQueue.global().async { [weak self] in
            self?.runHandshake(peerID: peerID)
        }
    }

    private var isClosed: Bool {
        condition.lock()
        defer { condition.unlock() }
        return closed
    }

    private func runHandshake(peerID: UInt32) {
        defer {
            condition.lock()
            inFlightHandshakes.remove(peerID)
            condition.unlock()
        }
        guard let engine else { return }
        guard let remoteStatic = engine.staticPublicKey(for: peerID), remoteStatic.count == 32 else {
            engine.log("relay 握手缺少 peer=\(peerID) 的 noise 静态公钥（等 OSPF 同步）")
            return
        }
        let algorithm = engine.encryptionAlgorithm
        for attempt in 0..<Self.handshakeAttempts {
            if isClosed { return }
            guard let handshake = ETNoiseIKHandshake(
                role: .initiator,
                keyPair: engine.secureKeyPair,
                remoteStaticPublicKey: remoteStatic
            ) else {
                engine.log("relay 握手无法初始化 Noise_IK peer=\(peerID)")
                return
            }
            let connID = ETProto.UUIDParts.random()
            let msg1 = ETProto.RelayNoiseMsg1(
                sessionGeneration: sessions.get(peerID)?.generation,
                connID: connID,
                encryptionAlgorithm: algorithm
            )
            let waiter = ETRelayWaiter()
            condition.lock()
            waiters[peerID] = waiter
            condition.unlock()
            do {
                let wire = try handshake.writeMessage(payload: msg1.encode())
                try engine.sendRelayControl(
                    wire,
                    type: ETPacketType.relayHandshake,
                    to: peerID
                )
            } catch {
                condition.lock()
                waiters.removeValue(forKey: peerID)
                condition.unlock()
                engine.log("relay 握手发送失败 peer=\(peerID)：\(error.localizedDescription)")
                continue
            }
            let ack = waiter.wait(timeout: Self.handshakeTimeout)
            condition.lock()
            waiters.removeValue(forKey: peerID)
            condition.unlock()
            // 双向同时发起时被对端接管（较小 peer id 当 initiator），
            // 直接退出，不再重试。
            if waiter.isCancelled { return }
            guard let ack else { continue }
            do {
                let msg2 = try ETProto.RelayNoiseMsg2.decode(
                    handshake.readMessage(ack.payload)
                )
                guard msg2.connIDEcho == connID else {
                    throw ETWireError.handshakeRejected("relay msg2 conn id 不匹配")
                }
                let action = ETSessionAction(rawValue: msg2.action) ?? .create
                let session = try sessions.applyInitiator(
                    peerID: peerID,
                    action: action,
                    bGeneration: msg2.sessionGeneration,
                    rootKey: msg2.rootKey,
                    initialEpoch: msg2.initialEpoch,
                    sendAlgorithm: algorithm,
                    recvAlgorithm: msg2.encryptionAlgorithm,
                    peerStaticKey: handshake.remoteStaticPublic
                )
                engine.log(
                    "relay 会话建立 peer=\(peerID) action=\(action) generation=\(session.generation)"
                )
                engine.relaySessionEstablished(peerID: peerID, session: session)
                return
            } catch {
                engine.log(
                    "relay 握手第 \(attempt + 1) 次失败 peer=\(peerID)：\(error.localizedDescription)"
                )
            }
        }
        condition.lock()
        pendingPackets.removeValue(forKey: peerID)
        condition.unlock()
        engine.log("relay 握手失败 peer=\(peerID)，丢弃缓冲数据")
    }

    /// 收到 RelayHandshake / RelayHandshakeAck。
    func handle(_ packet: ETPacket) {
        guard let engine else { return }
        if packet.header.to != engine.localPeerID {
            engine.forwardPacket(packet)
            return
        }
        let remotePeerID = packet.header.from
        switch packet.header.type {
        case ETPacketType.relayHandshakeAck.rawValue:
            condition.lock()
            let waiter = waiters[remotePeerID]
            condition.unlock()
            waiter?.deliver(packet)
        case ETPacketType.relayHandshake.rawValue:
            handleMsg1(packet, remotePeerID: remotePeerID)
        default:
            break
        }
    }

    private func handleMsg1(_ packet: ETPacket, remotePeerID: UInt32) {
        guard let engine else { return }
        // 双向同时发起时用 peer id 决胜（官方规则：较小者当 initiator）。
        condition.lock()
        let weAreInitiator = inFlightHandshakes.contains(remotePeerID)
        condition.unlock()
        if weAreInitiator {
            if remotePeerID < engine.localPeerID {
                condition.lock()
                waiters.removeValue(forKey: remotePeerID)?.cancel()
                condition.unlock()
            } else {
                return
            }
        }
        guard let expectedStatic = engine.staticPublicKey(for: remotePeerID) else {
            engine.log("relay 握手 msg1 peer=\(remotePeerID) 缺少 route noise 公钥")
            return
        }
        guard let handshake = ETNoiseIKHandshake(
            role: .responder,
            keyPair: engine.secureKeyPair
        ) else {
            return
        }
        do {
            let msg1 = try ETProto.RelayNoiseMsg1.decode(
                handshake.readMessage(packet.payload)
            )
            guard msg1.version == 1 else {
                throw ETWireError.handshakeRejected("relay msg1 version 不支持")
            }
            guard let remoteStatic = handshake.remoteStaticPublic,
                  remoteStatic == expectedStatic else {
                throw ETWireError.handshakeRejected("relay msg1 静态公钥与 route info 不符")
            }
            let algorithm = engine.encryptionAlgorithm
            let upsert = try sessions.upsertResponder(
                peerID: remotePeerID,
                aGeneration: msg1.sessionGeneration,
                sendAlgorithm: algorithm,
                recvAlgorithm: msg1.encryptionAlgorithm,
                peerStaticKey: remoteStatic
            )
            let msg2 = ETProto.RelayNoiseMsg2(
                action: upsert.action.rawValue,
                sessionGeneration: upsert.generation,
                rootKey: upsert.rootKey,
                initialEpoch: upsert.initialEpoch,
                connID: ETProto.UUIDParts.random(),
                connIDEcho: msg1.connID,
                encryptionAlgorithm: algorithm
            )
            let wire = try handshake.writeMessage(payload: msg2.encode())
            try engine.sendRelayControl(
                wire,
                type: ETPacketType.relayHandshakeAck,
                to: remotePeerID
            )
            engine.log(
                "relay 会话应答 peer=\(remotePeerID) action=\(upsert.action) generation=\(upsert.generation)"
            )
            engine.relaySessionEstablished(peerID: remotePeerID, session: upsert.session)
        } catch {
            engine.log("relay 握手 msg1 处理失败 peer=\(remotePeerID)：\(error.localizedDescription)")
        }
    }

    /// 会话建立后把缓冲的数据包用新会话加密发出。
    func flush(peerID: UInt32, session: ETSecureSession) {
        guard let engine else { return }
        condition.lock()
        let packets = pendingPackets.removeValue(forKey: peerID) ?? []
        condition.unlock()
        guard !packets.isEmpty else { return }
        engine.log("relay 会话建立后发送缓冲数据包 peer=\(peerID) count=\(packets.count)")
        for packet in packets {
            guard let ciphertext = try? session.encrypt(
                packet.payload,
                sender: engine.localPeerID,
                receiver: peerID
            ) else { continue }
            engine.sendEncryptedPayload(
                type: packet.type,
                to: peerID,
                payload: ciphertext
            )
        }
    }

    func close() {
        condition.lock()
        closed = true
        let current = waiters.values
        waiters.removeAll()
        pendingPackets.removeAll()
        inFlightHandshakes.removeAll()
        condition.unlock()
        for waiter in current { waiter.cancel() }
    }
}
