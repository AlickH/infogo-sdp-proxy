/// WireGuard 后台设备与握手计数（线程安全），供 `Diag` 周期采样。
enum WGMetrics {
    private static let lock = NSLock()
    nonisolated(unsafe) private static var registered = false
    nonisolated(unsafe) private static var activeDevices = 0
    nonisolated(unsafe) private static var handshakeInitiations = 0

    static func register() {
        lock.lock()
        let already = registered
        registered = true
        lock.unlock()
        guard !already else { return }
        Diag.registerLinkMetricsSource("wireguard") { WGMetrics.snapshot() }
    }

    static func deviceStarted() {
        lock.lock(); activeDevices += 1; lock.unlock()
    }

    static func deviceStopped() {
        lock.lock(); activeDevices = max(0, activeDevices - 1); lock.unlock()
    }

    static func handshakeInitiated() {
        lock.lock(); handshakeInitiations += 1; lock.unlock()
    }

    static func snapshot() -> ProtocolLinkMetrics {
        lock.lock(); defer { lock.unlock() }
        return ProtocolLinkMetrics(activeConnections: activeDevices,
                                   reconnectCount: handshakeInitiations,
                                   inFlight: 0,
                                   consecutiveFailures: 0)
    }
}

import Foundation

/// 原生多 Peer WireGuard 设备（替代 `tsbridge` 中的 `amneziawg-go` / `wireguard-go`）。
///
/// 设计亮点：
/// - **可插拔传输层**：默认使用 `WGUDPTransport`；Phase 2 Tailscale 直接注入 `TSMagicTransport`（DERP + DISCO）
/// - **零 cgo 跨界**：裸 IP 包直接进出，无 32 包帧拼装拷贝
/// - **支持 per-peer WARP `reserved`** 与 **AmneziaWG v3** 全量混淆
/// - **兼容 UAPI 状态输出**（`statusUAPI()`），无缝对接现有 `WGEngine.logStatus` 与诊断工具
final class NativeWGDevice: @unchecked Sendable {
    private let lock = NSLock()
    private var localKey: WGCrypto.KeyPair
    private var cookieChecker: WGCookieChecker
    private let transport: WGTransport
    private let allowEndpointRoaming: Bool
    private let mtu: Int
    private let peerTimers: WGPeer.TimerConfig
    private var obfuscator: WGAmneziaCodec?
    private var globalReserved: (UInt8, UInt8, UInt8)?
    private var hasAnyReserved: Bool = false

    private var initWindowStart: Date = .distantPast
    private var initWindowCount: Int = 0
    private static let underLoadThresholdPerSec = 50
    /// 触发负载后保持时长（对齐 wireguard-go UnderLoadAfterTime=1s）；
    /// 负载判定看 underLoadUntil 是否已过期，而不是当前固定窗计数本身。
    private var underLoadUntil: Date = .distantPast
    private static let underLoadHoldInterval: TimeInterval = 1

    private var peersByPubKey: [Data: WGPeer] = [:]
    private var indexTable: [UInt32: WGPeer] = [:]
    private let routingTable = WGRoutingTable<WGPeer>()

    private var outboundHandler: ((Data) -> Void)?
    private var timerSource: DispatchSourceTimer?
    private let timerQueue = DispatchQueue(label: "com.alick.flame.wg.device", qos: .utility)
    private var running = false

    // 诊断计数
    private var decryptedCount: UInt64 = 0
    private var droppedInboundCount: UInt64 = 0

    init(privateKeyBytes: Data,
         transport: WGTransport = WGUDPTransport(),
         amneziaConfig: WGAmneziaConfig? = nil,
         globalReserved: (UInt8, UInt8, UInt8)? = nil,
         allowEndpointRoaming: Bool = true,
         mtu: Int = 0) throws {
        let kp = try WGCrypto.KeyPair(privateKeyBytes: privateKeyBytes)
        self.localKey = kp
        self.cookieChecker = WGCookieChecker(localPublicKey: kp.publicKey)
        self.transport = transport
        self.allowEndpointRoaming = allowEndpointRoaming
        self.mtu = max(0, mtu)
        self.globalReserved = globalReserved
        self.hasAnyReserved = (globalReserved != nil)
        var tCfg = WGPeer.TimerConfig()
        if let amneziaConfig {
            if let r = amneziaConfig.rekeyAfterTime { tCfg.rekeyAfterTime = TimeInterval(r.pick()) }
            if let r = amneziaConfig.rekeyTimeout { tCfg.rekeyTimeout = TimeInterval(r.pick()) }
            if let r = amneziaConfig.rejectAfterTime { tCfg.rejectAfterTime = TimeInterval(r.pick()) }
            if let r = amneziaConfig.keepaliveTimeout { tCfg.keepaliveTimeout = TimeInterval(r.pick()) }
            if let r = amneziaConfig.maxHandshakeAttempts { tCfg.maxHandshakeAttempts = max(1, Int(r.pick())) }
        }
        self.peerTimers = tCfg
        if let amneziaConfig, amneziaConfig.isEnabled {
            self.obfuscator = try WGAmneziaCodec(config: amneziaConfig)
        }
    }

    deinit {
        stop()
    }

    var publicKey: Data {
        lock.lock(); defer { lock.unlock() }
        return localKey.publicKey
    }

    // MARK: - Peer 管理（支持动态增删，供标准 WG 与 Tailscale MapResponse 共用）

    @discardableResult
    func upsertPeer(publicKey: Data,
                    presharedKey: Data = WGCrypto.zeroKey,
                    endpoint: WGEndpoint? = nil,
                    allowedIPs: [String] = [],
                    persistentKeepalive: TimeInterval = 0,
                    reserved: (UInt8, UInt8, UInt8)? = nil,
                    replaceAllowedIPs: Bool = true,
                    hybridHandshake: Bool = false) -> WGPeer {
        lock.lock()
        let peer: WGPeer
        if let existing = peersByPubKey[publicKey] {
            peer = existing
            peer.presharedKey = presharedKey
            if let endpoint { peer.endpoint = endpoint }
            peer.persistentKeepalive = persistentKeepalive
            if let reserved { peer.reserved = reserved }
            peer.hybridHandshake = hybridHandshake
        } else {
            peer = WGPeer(
                publicKey: publicKey,
                presharedKey: presharedKey,
                endpoint: endpoint,
                persistentKeepalive: persistentKeepalive,
                reserved: reserved,
                allowEndpointRoaming: allowEndpointRoaming,
                hybridHandshake: hybridHandshake,
                timers: peerTimers
            )
            peersByPubKey[publicKey] = peer
        }
        if reserved != nil { hasAnyReserved = true }
        lock.unlock()

        if replaceAllowedIPs {
            routingTable.removeAll(for: peer)
        }
        for cidr in allowedIPs {
            if let prefix = WGRoutingTable<WGPeer>.Prefix(cidr: cidr) {
                routingTable.insert(prefix: prefix, value: peer)
            }
        }
        return peer
    }

    func removePeer(publicKey: Data) {
        lock.lock()
        let peer = peersByPubKey.removeValue(forKey: publicKey)
        if let peer {
            let indices = peer.resetSessions()
            for idx in indices { indexTable.removeValue(forKey: idx) }
        }
        hasAnyReserved = (globalReserved != nil) || peersByPubKey.values.contains { $0.reserved != nil }
        lock.unlock()
        if let peer {
            routingTable.removeAll(for: peer)
        }
    }

    func removeAllPeers() {
        lock.lock()
        peersByPubKey.removeAll()
        indexTable.removeAll()
        hasAnyReserved = (globalReserved != nil)
        lock.unlock()
        routingTable.removeAll()
    }

    func peer(forPublicKey pubKey: Data) -> WGPeer? {
        lock.lock(); defer { lock.unlock() }
        return peersByPubKey[pubKey]
    }

    // MARK: - 生命周期

    func start(onDecryptedPacket: @escaping (Data) -> Void) throws {
        lock.lock()
        guard !running else { lock.unlock(); return }
        self.outboundHandler = onDecryptedPacket
        self.running = true
        let initialPeers = Array(peersByPubKey.values)
        lock.unlock()

        WGMetrics.register()
        WGMetrics.deviceStarted()
        try transport.start { [weak self] datagram, endpoint in
            self?.handleWireDatagram(datagram, from: endpoint)
        }

        // 启动 250ms 统一计时器
        let timer = DispatchSource.makeTimerSource(queue: timerQueue)
        timer.schedule(deadline: .now() + 0.25, repeating: 0.25, leeway: .milliseconds(50))
        timer.setEventHandler { [weak self] in
            self?.tickTimers()
        }
        lock.lock()
        timerSource = timer
        lock.unlock()
        timer.resume()

        // 对配置了 persistentKeepalive 的 Peer 立刻发起一次握手
        for peer in initialPeers where peer.persistentKeepalive > 0 {
            initiateHandshake(for: peer)
        }
    }

    func stop() {
        lock.lock()
        guard running else { lock.unlock(); return }
        running = false
        let timer = timerSource
        timerSource = nil
        outboundHandler = nil
        lock.unlock()

        timer?.cancel()
        transport.stop()
        WGMetrics.deviceStopped()
    }

    // MARK: - 数据面：OS → 隧道（加密出站）

    func deliverInboundIPPacket(_ ipPacket: Data) {
        guard let peer = routingTable.lookupDestination(in: ipPacket) else {
            lock.lock(); droppedInboundCount &+= 1; lock.unlock()
            return
        }
        let extraPad = obfuscator?.extraTransportPadding() ?? 0
        let action = peer.encapsulate(ipPacket, mtu: mtu, extraPadding: extraPad)
        if let ep = action.endpoint {
            for pkt in action.datagrams {
                sendWirePacket(pkt, to: ep, peer: peer)
            }
        }
        if action.needsHandshakeInitiation {
            initiateHandshake(for: peer)
        }
    }

    // MARK: - 数据面：网络 → OS（解密入站）

    private func handleWireDatagram(_ rawDatagram: Data, from endpoint: WGEndpoint) {
        guard rawDatagram.count >= 4 else { return }

        // 1. AmneziaWG 反混淆（如启用）
        var datagram = rawDatagram
        if let obf = obfuscator {
            guard let deobf = obf.decodeInbound(rawDatagram) else { return }
            datagram = deobf
        }

        // 2. 仅在配置了 WARP reserved 时清除 1..3 字节，避免破坏 Tailscale 握手重试位（bit 31）的 MAC1 校验
        let needsReservedStrip: Bool = lock.withLock { hasAnyReserved }
        if needsReservedStrip, datagram.count >= 4, (datagram[1] != 0 || datagram[2] != 0 || datagram[3] != 0) {
            datagram[1] = 0
            datagram[2] = 0
            datagram[3] = 0
        }

        let msgType = datagram.readLE32(at: 0) & WGConstants.messageTypeMask
        switch msgType {
        case WGConstants.msgInitiation:
            handleInitiation(datagram, from: endpoint)
        case WGConstants.msgResponse:
            handleResponse(datagram, from: endpoint)
        case WGConstants.msgCookieReply:
            handleCookieReply(datagram)
        case WGConstants.msgTransport:
            handleTransport(datagram, from: endpoint)
        default:
            break
        }
    }

    private func handleInitiation(_ datagram: Data, from endpoint: WGEndpoint) {
        let now = Date()
        lock.lock()
        let lk = localKey
        let cc = cookieChecker
        let cookiesDisabled = (obfuscator?.config.disableCookies == true)
        if now.timeIntervalSince(initWindowStart) >= 1.0 {
            initWindowStart = now
            initWindowCount = 1
        } else {
            initWindowCount += 1
        }
        // 固定窗计数只作负载触发器（本设备没有上游那个握手等待队列深度可测）；
        // 一旦触发，underLoad 保持到 now+1s（UnderLoadAfterTime 语义），
        // 窗口边界附近不再出现「计数未满窗就漏判/双倍计数窗」的判定跳变。
        if initWindowCount > Self.underLoadThresholdPerSec {
            underLoadUntil = now.addingTimeInterval(Self.underLoadHoldInterval)
        }
        let underLoad = !cookiesDisabled && (now < underLoadUntil)
        lock.unlock()

        // 高负载 DoS 防护（对齐 wireguard-go）：要求有效 mac2，否则回发 Type 3 Cookie Reply 并跳过昂贵 X25519
        if underLoad {
            guard cc.checkMAC1(datagram) else { return }
            let srcBytes = Data(endpoint.description.utf8)
            if !cc.checkMAC2(datagram, sourceBytes: srcBytes, now: now) {
                let senderIdx = datagram.count >= 8 ? datagram.readLE32(at: 4) : 0
                if let cookieReply = cc.createCookieReply(for: datagram, sourceBytes: srcBytes, receiverIndex: senderIdx, now: now) {
                    var wire = cookieReply
                    if let obf = obfuscator { wire = obf.encodeOutbound(wire) }
                    transport.send(wire, to: endpoint)
                }
                return
            }
        }

        guard let parsed = try? WGNoiseHandshake.consumeInitiation(
            datagram, localKey: lk, cookieChecker: cc
        ) else { return }

        lock.lock()
        guard let peer = peersByPubKey[parsed.peerStaticPublicKey] else {
            lock.unlock()
            return
        }
        let localIdx = allocateIndexLocked(for: peer)
        lock.unlock()

        guard let res = peer.handleInitiation(parsed, from: endpoint, localIndex: localIdx, now: now) else {
            lock.lock(); indexTable.removeValue(forKey: localIdx); lock.unlock()
            return
        }
        if !res.removedIndices.isEmpty {
            lock.lock()
            for idx in res.removedIndices { indexTable.removeValue(forKey: idx) }
            lock.unlock()
        }
        sendWirePacket(res.response, to: endpoint, peer: peer)
    }

    private func handleResponse(_ datagram: Data, from endpoint: WGEndpoint) {
        guard datagram.count == WGConstants.responseSize || datagram.count == WGConstants.hybridResponseSize else { return }
        let receiverIdx = datagram.readLE32(at: 8)
        lock.lock()
        guard let peer = indexTable[receiverIdx] else { lock.unlock(); return }
        let lk = localKey
        let cc = cookieChecker
        lock.unlock()

        guard let res = peer.handleResponse(
            datagram, from: endpoint, localKey: lk, cookieChecker: cc
        ) else { return }

        if !res.removedIndices.isEmpty {
            lock.lock()
            for idx in res.removedIndices { indexTable.removeValue(forKey: idx) }
            lock.unlock()
        }
        for pkt in res.outbound {
            sendWirePacket(pkt, to: endpoint, peer: peer)
        }
    }

    private func handleCookieReply(_ datagram: Data) {
        guard datagram.count == WGConstants.cookieReplySize else { return }
        let receiverIdx = datagram.readLE32(at: 4)
        lock.lock()
        let peer = indexTable[receiverIdx]
        lock.unlock()
        _ = peer?.cookieGenerator.consumeCookieReply(datagram)
    }

    private func handleTransport(_ datagram: Data, from endpoint: WGEndpoint) {
        guard datagram.count >= WGConstants.minTransportSize else { return }
        let receiverIdx = datagram.readLE32(at: 4)
        lock.lock()
        guard let peer = indexTable[receiverIdx] else { lock.unlock(); return }
        let handler = outboundHandler
        lock.unlock()

        guard let res = peer.handleTransport(
            datagram, from: endpoint, receiverIndex: receiverIdx, mtu: mtu
        ) else { return }

        if !res.removedIndices.isEmpty {
            lock.lock()
            for idx in res.removedIndices { indexTable.removeValue(forKey: idx) }
            lock.unlock()
        }
        for pkt in res.flushedOutbound {
            sendWirePacket(pkt, to: endpoint, peer: peer)
        }
        if res.needsRekey {
            initiateHandshake(for: peer)
        }
        if let plaintext = res.plaintext {
            // RPF 校验：解密后的包源 IP 必须属于该 Peer 的 AllowedIPs
            guard let sourcePeer = routingTable.lookupSource(in: plaintext),
                  sourcePeer === peer else {
                return
            }
            lock.lock(); decryptedCount &+= 1; lock.unlock()
            handler?(plaintext)
        }
    }

    // MARK: - 握手、发送与定时器

    private func initiateHandshake(for peer: WGPeer) {
        lock.lock()
        let lk = localKey
        let localIdx = allocateIndexLocked(for: peer)
        let obf = obfuscator
        lock.unlock()

        // 新建握手会覆盖 peer 的 activeHandshake；旧握手的 localIndex 不
        // 再出现在 allLocalIndices 里，必须在覆盖后显式摘除，否则索引表泄漏。
        // replacedIndex 在 Peer 锁内取，避免与其它线程的协商交错。
        guard let result = peer.beginHandshake(localKey: lk, localIndex: localIdx) else {
            lock.lock(); indexTable.removeValue(forKey: localIdx); lock.unlock()
            return
        }
        if let replacedIndex = result.replacedIndex {
            lock.lock()
            if indexTable[replacedIndex] === peer {
                indexTable.removeValue(forKey: replacedIndex)
            }
            lock.unlock()
        }
        let initiation = result.datagram
        let ep = result.endpoint
        WGMetrics.handshakeInitiated()
        if let obf {
            for preamble in obf.makeHandshakePreambles() {
                transport.send(preamble, to: ep)
            }
        }
        sendWirePacket(initiation, to: ep, peer: peer)
    }

    private func sendWirePacket(_ packet: Data, to endpoint: WGEndpoint, peer: WGPeer) {
        var wire = packet
        // WARP reserved：优先用 Peer 独立 reserved，其次回退设备级 globalReserved
        if let res = peer.reserved ?? globalReserved, wire.count >= 4 {
            wire[1] = res.0
            wire[2] = res.1
            wire[3] = res.2
        }
        if let obf = obfuscator {
            wire = obf.encodeOutbound(wire)
        }
        transport.send(wire, to: endpoint)
    }

    private func tickTimers() {
        lock.lock()
        guard running else { lock.unlock(); return }
        let peers = Array(peersByPubKey.values)
        lock.unlock()

        let now = Date()
        for peer in peers {
            let action = peer.tick(now: now)
            if !action.expiredIndices.isEmpty {
                lock.lock()
                for idx in action.expiredIndices { indexTable.removeValue(forKey: idx) }
                lock.unlock()
            }
            if let ka = action.sendKeepalive, let ep = action.endpoint {
                sendWirePacket(ka, to: ep, peer: peer)
            }
            if let inv = action.invalidateEndpoint {
                transport.invalidateResolvedEndpoint(inv)
            }
            if action.needsNewHandshake {
                initiateHandshake(for: peer)
            }
        }
    }

    private func allocateIndexLocked(for peer: WGPeer) -> UInt32 {
        while true {
            let candidate = UInt32.random(in: 1...UInt32.max)
            if indexTable[candidate] == nil {
                indexTable[candidate] = peer
                return candidate
            }
        }
    }

    // MARK: - UAPI 兼容状态输出（对接 WGEngine.logStatus / App 诊断）

    func statusUAPI() -> String {
        lock.lock()
        let peers = Array(peersByPubKey.values)
        lock.unlock()

        var lines: [String] = []
        for peer in peers {
            let snap = peer.snapshot()
            lines.append("public_key=\(snap.publicKeyHex)")
            lines.append("preshared_key=\(snap.presharedKeyHex)")
            if let ep = snap.endpoint {
                lines.append("endpoint=\(ep)")
            }
            lines.append("last_handshake_time_sec=\(snap.lastHandshakeUnixSec)")
            lines.append("last_handshake_time_nsec=\(snap.lastHandshakeUnixNsec)")
            lines.append("rx_bytes=\(snap.rxBytes)")
            lines.append("tx_bytes=\(snap.txBytes)")
            if snap.persistentKeepaliveSec > 0 {
                lines.append("persistent_keepalive_interval=\(snap.persistentKeepaliveSec)")
            }
            for prefix in routingTable.prefixes(for: peer) {
                lines.append("allowed_ip=\(prefix.cidrString)")
            }
        }
        return lines.joined(separator: "\n")
    }

    func metrics() -> (decrypted: UInt64, droppedInbound: UInt64) {
        lock.lock(); defer { lock.unlock() }
        return (decryptedCount, droppedInboundCount)
    }
}
