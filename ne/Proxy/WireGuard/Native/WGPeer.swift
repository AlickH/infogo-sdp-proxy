import Foundation

/// 单个 WireGuard 对端状态机（严格对齐 wireguard-go `Peer` 与 `timers.go` 语义）。
///
/// 负责：
/// - 维护 `current` / `previous` / `next` 三槽会话密钥（保证 120s 轮换不断流）
/// - 维护在途握手状态、握手超时重发（5s）、会话过期清理（180s）、Passive/Persistent Keepalive
/// - 维护按 Peer 独立的 WARP `reserved`（3 字节）与 Endpoint 漫游
/// - 维护 `rxBytes` / `txBytes` / `lastHandshakeTime` 运行时统计（供 UAPI 状态查询）
final class WGPeer: @unchecked Sendable {
    let publicKey: Data
    let publicKeyHex: String
    let cookieGenerator: WGCookieGenerator

    private let lock = NSLock()
    private let allowEndpointRoaming: Bool
    private var _presharedKey: Data
    private var _endpoint: WGEndpoint?
    private var _persistentKeepalive: TimeInterval
    private var _reserved: (UInt8, UInt8, UInt8)?
    private var _hybridHandshake: Bool

    // 会话三槽：current = 当前发包/收包用；previous = 旧密钥宽限期收包；next = responder 待激活
    private var currentKeypair: WGKeypair?
    private var previousKeypair: WGKeypair?
    private var nextKeypair: WGKeypair?

    private var activeHandshake: WGHandshakeState?
    private var lastHandshakeTimestamp: Data?
    private var stagedPackets: [Data] = []
    private static let maxStagedPackets = 256

    // 计时器与统计
    private var lastHandshakeCompletedAt: Date?
    private var lastPacketSentAt: Date = .distantPast
    private var lastPacketReceivedAt: Date = .distantPast
    private var lastDataSentAt: Date = .distantPast
    private var lastDataReceivedAt: Date = .distantPast
    private var firstUnansweredDataSentAt: Date?
    private var handshakeAttempts: Int = 0
    private var _rxBytes: UInt64 = 0
    private var _txBytes: UInt64 = 0

    init(publicKey: Data,
         presharedKey: Data = WGCrypto.zeroKey,
         endpoint: WGEndpoint? = nil,
         persistentKeepalive: TimeInterval = 0,
         reserved: (UInt8, UInt8, UInt8)? = nil,
         allowEndpointRoaming: Bool = true,
         hybridHandshake: Bool = false) {
        self.publicKey = publicKey
        self.publicKeyHex = WGCrypto.hex(from: publicKey)
        self.cookieGenerator = WGCookieGenerator(peerPublicKey: publicKey)
        self.allowEndpointRoaming = allowEndpointRoaming
        self._presharedKey = presharedKey.count == 32 ? presharedKey : WGCrypto.zeroKey
        self._endpoint = endpoint
        self._persistentKeepalive = max(0, persistentKeepalive)
        self._reserved = reserved
        self._hybridHandshake = hybridHandshake
    }

    var endpoint: WGEndpoint? {
        get { lock.lock(); defer { lock.unlock() }; return _endpoint }
        set { lock.lock(); _endpoint = newValue; lock.unlock() }
    }

    var presharedKey: Data {
        get { lock.lock(); defer { lock.unlock() }; return _presharedKey }
        set { lock.lock(); _presharedKey = newValue.count == 32 ? newValue : WGCrypto.zeroKey; lock.unlock() }
    }

    var persistentKeepalive: TimeInterval {
        get { lock.lock(); defer { lock.unlock() }; return _persistentKeepalive }
        set { lock.lock(); _persistentKeepalive = max(0, newValue); lock.unlock() }
    }

    var reserved: (UInt8, UInt8, UInt8)? {
        get { lock.lock(); defer { lock.unlock() }; return _reserved }
        set { lock.lock(); _reserved = newValue; lock.unlock() }
    }

    var hybridHandshake: Bool {
        get { lock.lock(); defer { lock.unlock() }; return _hybridHandshake }
        set {
            lock.lock()
            if _hybridHandshake != newValue {
                _hybridHandshake = newValue
                activeHandshake = nil
            }
            lock.unlock()
        }
    }

    struct Snapshot: Sendable {
        let publicKeyHex: String
        let presharedKeyHex: String
        let endpoint: String?
        let lastHandshakeUnixSec: Int64
        let lastHandshakeUnixNsec: Int64
        let rxBytes: UInt64
        let txBytes: UInt64
        let persistentKeepaliveSec: Int
        let isHybrid: Bool
    }

    func snapshot() -> Snapshot {
        lock.lock()
        defer { lock.unlock() }
        let ts = lastHandshakeCompletedAt?.timeIntervalSince1970 ?? 0
        let sec = Int64(ts.rounded(.down))
        let nsec = ts > 0 ? Int64((ts - Double(sec)) * 1_000_000_000) : 0
        return Snapshot(
            publicKeyHex: publicKeyHex,
            presharedKeyHex: WGCrypto.hex(from: _presharedKey),
            endpoint: _endpoint?.description,
            lastHandshakeUnixSec: sec,
            lastHandshakeUnixNsec: nsec,
            rxBytes: _rxBytes,
            txBytes: _txBytes,
            persistentKeepaliveSec: Int(_persistentKeepalive),
            isHybrid: currentKeypair?.isHybrid ?? false
        )
    }

    /// 获取本 Peer 当前有效会话对应的所有 localIndex（供设备索引表清理）。
    func activeLocalIndices() -> [UInt32] {
        lock.lock()
        defer { lock.unlock() }
        var out: [UInt32] = []
        if let h = activeHandshake { out.append(h.localIndex) }
        if let k = currentKeypair { out.append(k.localIndex) }
        if let k = previousKeypair { out.append(k.localIndex) }
        if let k = nextKeypair { out.append(k.localIndex) }
        return out
    }

    // MARK: - 出向加密

    struct OutboundAction {
        let datagrams: [Data]
        let endpoint: WGEndpoint?
        let needsHandshakeInitiation: Bool
    }

    /// 封装一个出向明文 IP 包。如果当前无有效会话则入队并请求发起握手。
    func encapsulate(_ ipPacket: Data, now: Date = Date()) -> OutboundAction {
        lock.lock()
        let activeKP: WGKeypair?
        if let kp = currentKeypair, now.timeIntervalSince(kp.createdAt) < WGConstants.rejectAfterTime {
            activeKP = kp
        } else {
            activeKP = nil
        }
        let ep = _endpoint
        lock.unlock()

        if let kp = activeKP {
            do {
                // 在锁外执行 ChaCha20-Poly1305 加密，避免双向满速时阻塞收包线程
                let wire = try kp.sealTransport(ipPacket)
                lock.lock()
                _txBytes &+= UInt64(wire.count)
                lastPacketSentAt = now
                lastDataSentAt = now
                if firstUnansweredDataSentAt == nil {
                    firstUnansweredDataSentAt = now
                }
                let shouldRekey = kp.isInitiator
                    && (now.timeIntervalSince(kp.createdAt) >= WGConstants.rekeyAfterTime
                        || kp.currentSendCounter >= WGConstants.rekeyAfterMessages)
                    && activeHandshake == nil
                let currentEP = _endpoint
                lock.unlock()
                return OutboundAction(datagrams: [wire], endpoint: currentEP, needsHandshakeInitiation: shouldRekey)
            } catch {
                // Counter 耗尽等情况，回退到重新握手
            }
        }

        lock.lock()
        if stagedPackets.count >= Self.maxStagedPackets {
            stagedPackets.removeFirst()
        }
        stagedPackets.append(ipPacket)
        let shouldStart = activeHandshake == nil
        let fallbackEP = _endpoint ?? ep
        lock.unlock()
        return OutboundAction(datagrams: [], endpoint: fallbackEP, needsHandshakeInitiation: shouldStart)
    }

    /// 构造一个新的 Handshake Initiation。
    func beginHandshake(localKey: WGCrypto.KeyPair,
                        localIndex: UInt32,
                        now: Date = Date()) -> (datagram: Data, endpoint: WGEndpoint)? {
        lock.lock()
        defer { lock.unlock() }
        guard let ep = _endpoint else { return nil }
        do {
            let (msg, state) = try WGNoiseHandshake.createInitiation(
                localKey: localKey,
                peerPublicKey: publicKey,
                localIndex: localIndex,
                cookieGen: cookieGenerator,
                hybrid: _hybridHandshake
            )
            activeHandshake = state
            handshakeAttempts += 1
            lastPacketSentAt = now
            _txBytes &+= UInt64(msg.count)
            return (msg, ep)
        } catch {
            return nil
        }
    }

    // MARK: - 入向握手与解密

    /// 处理收到的 Handshake Initiation（Responder 角色）。
    func handleInitiation(_ parsed: WGNoiseHandshake.ParsedInitiation,
                          from endpoint: WGEndpoint,
                          localIndex: UInt32,
                          now: Date = Date()) -> (response: Data, keypair: WGKeypair, removedIndices: [UInt32])? {
        lock.lock()
        defer { lock.unlock() }

        // 校验握手模式与预期一致（对齐 tailscale/wireguard-go ConsumeMessageInitiation）
        guard parsed.hasKEM == _hybridHandshake else {
            return nil
        }

        // 防重放：TAI64N 必须严格递增
        if let prev = lastHandshakeTimestamp, !prev.lexicographicallyPrecedes(parsed.timestamp) {
            return nil
        }
        do {
            let (resp, kp) = try WGNoiseHandshake.createResponse(
                from: parsed,
                localIndex: localIndex,
                presharedKey: _presharedKey,
                cookieGen: cookieGenerator
            )
            lastHandshakeTimestamp = parsed.timestamp
            if allowEndpointRoaming {
                _endpoint = endpoint
            }
            lastPacketReceivedAt = now
            firstUnansweredDataSentAt = nil
            _rxBytes &+= UInt64(parsed.hasKEM ? WGConstants.hybridInitiationSize : WGConstants.initiationSize)
            _txBytes &+= UInt64(resp.count)
            lastPacketSentAt = now

            var removed: [UInt32] = []
            if let oldNext = nextKeypair { removed.append(oldNext.localIndex) }
            nextKeypair = kp
            return (resp, kp, removed)
        } catch {
            return nil
        }
    }

    /// 处理收到的 Handshake Response（Initiator 角色）。
    /// 握手成功后立刻生成一个空 Keepalive 包（激活对端 responder 会话）并冲刷暂存队列。
    func handleResponse(_ datagram: Data,
                        from endpoint: WGEndpoint,
                        localKey: WGCrypto.KeyPair,
                        cookieChecker: WGCookieChecker,
                        now: Date = Date()) -> (keypair: WGKeypair, outbound: [Data], removedIndices: [UInt32])? {
        lock.lock()
        defer { lock.unlock() }
        guard let state = activeHandshake else { return nil }

        do {
            let kp = try WGNoiseHandshake.consumeResponse(
                datagram,
                state: state,
                localKey: localKey,
                presharedKey: _presharedKey,
                cookieChecker: cookieChecker
            )
            activeHandshake = nil
            handshakeAttempts = 0
            if allowEndpointRoaming {
                _endpoint = endpoint
            }
            lastPacketReceivedAt = now
            firstUnansweredDataSentAt = nil
            lastHandshakeCompletedAt = now
            _rxBytes &+= UInt64(datagram.count)

            var removed: [UInt32] = []
            if let oldPrev = previousKeypair { removed.append(oldPrev.localIndex) }
            previousKeypair = currentKeypair
            currentKeypair = kp
            if let oldNext = nextKeypair {
                removed.append(oldNext.localIndex)
                nextKeypair = nil
            }

            var out: [Data] = []
            // 对齐 wireguard-go：收到 Response 后立刻发空包（或首个业务包）确认密钥生效
            if stagedPackets.isEmpty {
                if let ka = try? kp.sealTransport(Data()) {
                    _txBytes &+= UInt64(ka.count)
                    lastPacketSentAt = now
                    out.append(ka)
                }
            } else {
                let queued = stagedPackets
                stagedPackets.removeAll()
                for pkt in queued {
                    if let wire = try? kp.sealTransport(pkt) {
                        _txBytes &+= UInt64(wire.count)
                        lastPacketSentAt = now
                        lastDataSentAt = now
                        out.append(wire)
                    }
                }
            }
            return (kp, out, removed)
        } catch {
            return nil
        }
    }

    /// 处理收到的 Transport Data（Type 4）。
    /// 返回解密后的裸 IP 包（Keepalive 时为 nil）以及激活新会话时冲刷出的出向密文包。
    func handleTransport(_ datagram: Data,
                         from endpoint: WGEndpoint,
                         receiverIndex: UInt32,
                         now: Date = Date()) -> (plaintext: Data?, flushedOutbound: [Data], removedIndices: [UInt32])? {
        lock.lock()
        let kp: WGKeypair
        var promotedFromNext = false
        if let cur = currentKeypair, cur.localIndex == receiverIndex {
            kp = cur
        } else if let prev = previousKeypair, prev.localIndex == receiverIndex {
            kp = prev
        } else if let nxt = nextKeypair, nxt.localIndex == receiverIndex {
            kp = nxt
            promotedFromNext = true
        } else {
            lock.unlock()
            return nil
        }

        guard now.timeIntervalSince(kp.createdAt) < WGConstants.rejectAfterTime else {
            lock.unlock()
            return nil
        }
        lock.unlock()

        // 在锁外执行 ChaCha20-Poly1305 解密与重放窗口检查
        let plaintext: Data?
        do {
            plaintext = try kp.openTransport(datagram)
        } catch {
            return nil
        }

        lock.lock()
        defer { lock.unlock() }

        // 认证通过后才允许 Endpoint 漫游（Tailscale .virtual 模式下禁用覆写）
        if allowEndpointRoaming {
            _endpoint = endpoint
        }
        _rxBytes &+= UInt64(datagram.count)
        lastPacketReceivedAt = now
        firstUnansweredDataSentAt = nil
        if plaintext != nil {
            lastDataReceivedAt = now
        }

        var removed: [UInt32] = []
        var flushed: [Data] = []
        if promotedFromNext && nextKeypair === kp {
            if let oldPrev = previousKeypair { removed.append(oldPrev.localIndex) }
            previousKeypair = currentKeypair
            currentKeypair = kp
            nextKeypair = nil
            lastHandshakeCompletedAt = now

            if !stagedPackets.isEmpty {
                let queued = stagedPackets
                stagedPackets.removeAll()
                for pkt in queued {
                    if let wire = try? kp.sealTransport(pkt) {
                        _txBytes &+= UInt64(wire.count)
                        lastPacketSentAt = now
                        lastDataSentAt = now
                        if firstUnansweredDataSentAt == nil {
                            firstUnansweredDataSentAt = now
                        }
                        flushed.append(wire)
                    }
                }
            }
        }

        return (plaintext, flushed, removed)
    }

    /// 250ms 周期定时器（对齐 wireguard-go `timers.go`）。
    struct TimerAction {
        let sendKeepalive: Data?
        let needsNewHandshake: Bool
        let expiredIndices: [UInt32]
        let endpoint: WGEndpoint?
    }

    func tick(now: Date = Date()) -> TimerAction {
        lock.lock()
        defer { lock.unlock() }

        var expired: [UInt32] = []
        var needsHandshake = false
        var keepalivePacket: Data? = nil

        // 1. 在途握手超时（5s 重试；累计超过 90s 放弃暂存队列）
        if let hs = activeHandshake {
            if now.timeIntervalSince(hs.createdAt) >= WGConstants.rekeyTimeout {
                expired.append(hs.localIndex)
                activeHandshake = nil
                if handshakeAttempts >= 18 {
                    handshakeAttempts = 0
                    stagedPackets.removeAll()
                } else {
                    needsHandshake = true
                }
            }
        }

        // 2. 清理已过期的会话（>= 180s）
        if let prev = previousKeypair, now.timeIntervalSince(prev.createdAt) >= WGConstants.rejectAfterTime {
            expired.append(prev.localIndex)
            previousKeypair = nil
        }
        if let nxt = nextKeypair, now.timeIntervalSince(nxt.createdAt) >= WGConstants.rejectAfterTime {
            expired.append(nxt.localIndex)
            nextKeypair = nil
        }
        if let cur = currentKeypair, now.timeIntervalSince(cur.createdAt) >= WGConstants.rejectAfterTime {
            expired.append(cur.localIndex)
            currentKeypair = nil
            if _persistentKeepalive > 0 || !stagedPackets.isEmpty {
                needsHandshake = true
            }
        }

        // 3. 当前会话活跃期维护
        if let cur = currentKeypair {
            // 收到数据后 10s 未发任何包 → 发一次被动 Keepalive
            if lastDataReceivedAt > lastPacketSentAt,
               now.timeIntervalSince(lastPacketSentAt) >= WGConstants.keepaliveTimeout {
                if let ka = try? cur.sealTransport(Data()) {
                    keepalivePacket = ka
                    lastPacketSentAt = now
                    _txBytes &+= UInt64(ka.count)
                }
            }
            // Persistent Keepalive
            if keepalivePacket == nil, _persistentKeepalive > 0,
               now.timeIntervalSince(lastPacketSentAt) >= _persistentKeepalive {
                if let ka = try? cur.sealTransport(Data()) {
                    keepalivePacket = ka
                    lastPacketSentAt = now
                    _txBytes &+= UInt64(ka.count)
                }
            }
            // 发过数据但超过 15s（KeepaliveTimeout + RekeyTimeout）未收到任何包 → 触发重新握手
            if !needsHandshake, activeHandshake == nil,
               let firstSent = firstUnansweredDataSentAt,
               now.timeIntervalSince(firstSent) >= (WGConstants.keepaliveTimeout + WGConstants.rekeyTimeout) {
                firstUnansweredDataSentAt = now
                needsHandshake = true
            }
        } else if _persistentKeepalive > 0, activeHandshake == nil, _endpoint != nil {
            // 尚未建链但配置了 PersistentKeepalive → 主动发起握手
            if now.timeIntervalSince(lastPacketSentAt) >= WGConstants.rekeyTimeout {
                needsHandshake = true
            }
        }

        return TimerAction(
            sendKeepalive: keepalivePacket,
            needsNewHandshake: needsHandshake,
            expiredIndices: expired,
            endpoint: _endpoint
        )
    }

    func resetSessions() -> [UInt32] {
        lock.lock()
        defer { lock.unlock() }
        var removed: [UInt32] = []
        if let h = activeHandshake { removed.append(h.localIndex); activeHandshake = nil }
        if let k = currentKeypair { removed.append(k.localIndex); currentKeypair = nil }
        if let k = previousKeypair { removed.append(k.localIndex); previousKeypair = nil }
        if let k = nextKeypair { removed.append(k.localIndex); nextKeypair = nil }
        stagedPackets.removeAll()
        handshakeAttempts = 0
        return removed
    }
}
