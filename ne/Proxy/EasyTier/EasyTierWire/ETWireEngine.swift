import CryptoKit
import Darwin
import Foundation

/// EasyTier v2.6.x 线协议节点（TCP / UDP / WebSocket 传输）。
///
/// 与官方 `easytier-core` 的语义对齐：
///   - legacy handshake（magic `0xd1e1a5e1`，version 1）+ network secret digest
///   - 网络级 AES-GCM 数据面
///   - OSPF 式路由同步（`OspfRouteRpc/SyncRouteInfo` + `RpcPacket`）
///   - 数据包按最终 `to_peer_id` 寻址，中间节点按路由表转发（中继）
///   - P2P：STUN 探测 NAT 类型 → `DirectConnectorRpc` 交换候选地址直连，
///     失败再走 `UdpHolePunchRpc` 打洞；成功后 OSPF cost 置 1，数据切到直连
///   - `PeerCenterRpc` 上报/拉取直连 peer 延迟（官方 v2.6.4 的 peer center
///     只交换延迟，不交换地址）
///
/// 传输：TCP / UDP / WebSocket(ws,wss) / QUIC（官方 quinn-plaintext 0.3.0）/
/// WireGuard（wg://，Noise IK + ChaCha20-Poly1305）。
/// 端口映射与穿透：UPnP IGD (SSDP/SOAP) + NAT-PMP (RFC 6886) 自动映射监听端口 + TCP 打洞（TcpHolePunchRpc）。
/// 未实现：KCP 传输、IPv6 打洞、
/// 子网代理的内核 NAT、出口节点。
/// EasyTier 链路与 P2P 重连计数（线程安全），供 `Diag` 周期采样。
enum ETMetrics {
    private static let lock = NSLock()
    nonisolated(unsafe) private static var registered = false
    nonisolated(unsafe) private static var activeLinks = 0
    nonisolated(unsafe) private static var p2pAttempts = 0
    nonisolated(unsafe) private static var p2pFailures = 0
    nonisolated(unsafe) private static var p2pInFlight = 0
    nonisolated(unsafe) private static var consecutiveFailures = 0
    nonisolated(unsafe) private static var dialAttempts = 0
    nonisolated(unsafe) private static var dialConsecutiveFailures = 0

    static func register() {
        lock.lock()
        let already = registered
        registered = true
        lock.unlock()
        guard !already else { return }
        Diag.registerLinkMetricsSource("easytier") { ETMetrics.snapshot() }
    }

    static func linkAdded() {
        lock.lock(); activeLinks += 1; lock.unlock()
    }

    static func linkRemoved() {
        lock.lock(); activeLinks = max(0, activeLinks - 1); lock.unlock()
    }

    static func linksRemoved(_ count: Int) {
        guard count > 0 else { return }
        lock.lock(); activeLinks = max(0, activeLinks - count); lock.unlock()
    }

    static func p2pAttemptStarted() {
        lock.lock(); p2pAttempts += 1; p2pInFlight += 1; lock.unlock()
    }

    static func p2pAttemptFinished() {
        lock.lock(); p2pInFlight = max(0, p2pInFlight - 1); lock.unlock()
    }

    static func p2pSucceeded() {
        lock.lock(); consecutiveFailures = 0; lock.unlock()
    }

    static func p2pFailed() {
        lock.lock(); p2pFailures += 1; consecutiveFailures += 1; lock.unlock()
    }

    static func dialAttemptStarted() {
        lock.lock(); dialAttempts += 1; lock.unlock()
    }

    static func dialSucceeded() {
        lock.lock(); dialConsecutiveFailures = 0; lock.unlock()
    }

    static func dialFailed() {
        lock.lock(); dialConsecutiveFailures += 1; lock.unlock()
    }

    static func snapshot() -> ProtocolLinkMetrics {
        lock.lock(); defer { lock.unlock() }
        return ProtocolLinkMetrics(activeConnections: activeLinks,
                                   reconnectCount: p2pAttempts + dialAttempts,
                                   inFlight: p2pInFlight,
                                   consecutiveFailures: max(consecutiveFailures, dialConsecutiveFailures))
    }
}

final class ETWireEngine: @unchecked Sendable {
    enum Status: Equatable {
        case stopped
        case running
        case failed(String)
    }

    struct RouteInfo: Equatable {
        var peerID: UInt32
        var instanceID: ETProto.UUIDParts
        var ipv4: String?
        var networkLength: Int
        var proxyCIDRs: [String]
        var hostname: String
        var version: UInt32
        var peerRouteID: UInt64
        var cost: UInt32
        var agentVersion: String
        var udpNATType: UInt32
        var lastSeen: Date
        /// secure mode 的对端 Noise 静态公钥（relay handshake 用）。
        var noiseStaticPublicKey: Data = Data()
        /// 官方 `PeerFeatureFlag.kcp_input`：对端是否接受 KCP 代理输入。
        var kcpInput = false
        /// 官方 `PeerFeatureFlag.no_relay_kcp`：对端是否禁止转发别人的 KCP。
        var noRelayKCP = false
        /// 官方 `PeerFeatureFlag.is_public_server`：公共中继节点。
        var isPublicServer = false
        /// 官方 `PeerFeatureFlag.avoid_relay_data`：尽量避免经该节点中继数据。
        var avoidRelayData = false
        /// 官方 `RoutePeerInfo.ipv6_addr`：该 peer 的虚拟 IPv6（规范化字符串）。
        var ipv6: String? = nil
        var ipv6NetworkLength: Int = 128
    }

    // MARK: - 公开状态

    private(set) var status: Status = .stopped
    let outboundPackets: AsyncStream<PacketTunnelPacket>
    let localPeerID: UInt32
    private(set) var networkName = ""
    private(set) var networkSecret = ""
    private(set) var secretDigest = Data()
    private(set) var crypto = ETNetworkCrypto(networkSecret: "")
    /// 官方 `--secure-mode`：Noise_XX 握手 + peer session 加密。
    private(set) var secureModeEnabled = false
    private(set) var secureKeyPair = ETNoiseKeyPair.generate()
    private(set) var trustedPeerPublicKeySet: Set<Data> = []
    /// 当前生效的加密算法（`aes-gcm` / `aes-256-gcm` / `chacha20` / `none`）。
    private(set) var encryptionAlgorithm = "aes-gcm"
    private(set) var disableEncryption = false
    private let outboundContinuation: AsyncStream<PacketTunnelPacket>.Continuation

    /// 内核 → 上层（utun）的同步回调；EasyTierEngine 用它替代 AsyncStream 消费。
    var outboundHandler: ((Data) -> Void)?
    /// 路由变化回调：EasyTierEngine 重新生成 dispatcher 路由。
    var routesChanged: (() -> Void)?

    private(set) var virtualIPv4: String?
    private(set) var virtualIPv4NetworkLength = 24
    private(set) var virtualIPv6: String?
    private(set) var virtualIPv6NetworkLength = 128
    /// STUN v6 发现到的公网 IPv6 地址（无 IPv6 出口时为 nil）。
    private(set) var publicIPv6: String?
    private(set) var hostname = "spoter"

    // MARK: - 内部状态

    // 递归锁：natInfo/configurationSnapshot 等加锁 getter 可能在已持锁的
    // 内部路径（sendSync→selfPeerInfo）中被调用。
    private let stateLock = NSRecursiveLock()
    private let trafficLock = NSLock()
    private var peerTrafficStats: [UInt32: (rxBytes: UInt64, txBytes: UInt64)] = [:]
    private var closedLinksRxBytes: UInt64 = 0
    private var closedLinksTxBytes: UInt64 = 0
    private var configuration: MeshEngineConfiguration?
    private var links: [UInt32: ETPeerLink] = [:]
    private var routes: [UInt32: RouteInfo] = [:]
    private var directPeers: Set<UInt32> = []
    private var announcedPeers: [UInt32: Set<UInt32>] = [:]
    private var peerAdjacency: [UInt32: Set<UInt32>] = [:]
    private var nextHopTable: [UInt32: ETRouteGraph.NextHopEntry] = [:]
    private var latencyFirstEnabled = false
    private var dhcpEnabled = false
    private var p2pOnlyEnabled = false
    private var instanceID = ETProto.UUIDParts(
        part1: UInt32.random(in: 1...UInt32.max),
        part2: UInt32.random(in: 1...UInt32.max),
        part3: UInt32.random(in: 1...UInt32.max),
        part4: UInt32.random(in: 1...UInt32.max)
    )
    private var peerRouteID = UInt64.random(in: 1...UInt64.max)
    private var sessionID = UInt64.random(in: 1...UInt64.max)
    private var selfRouteVersion: UInt32 = 1
    private var localIPv4 = "127.0.0.1"
    private var localIPv6: String?
    private var advertisedRoutes: [String] = []
    private var exitNodes: [String] = []
    private var listenerSockets: [ETTCPSocket] = []
    private var udpListeners: [ETUDPListener] = []
    private var webSocketListeners: [ETWebSocketListener] = []
    private var quicListeners: [ETQUICListener] = []
    private var wireGuardListeners: [ETWireGuardListener] = []
    private var tickTimer: DispatchSourceTimer?
    private var dialTimer: DispatchSourceTimer?
    private var pendingDials: Set<String> = []
    private var dialAttempts: [String: Int] = [:]
    private var dialNextAttempt: [String: Date] = [:]
    /// 配置 peer 的拨号重试上限：同时最多 4 条在途，失败按 2s→4s→…→60s 退避。
    private static let maxConcurrentConfiguredDials = 4
    private static let dialBackoffBase: TimeInterval = 2
    private static let dialBackoffMax: TimeInterval = 60
    private let tickQueue = DispatchQueue(label: "com.alick.flame.easytier.tick", qos: .utility)
    private let dialQueue = DispatchQueue(label: "com.alick.flame.easytier.dial",
                                          qos: .utility, attributes: .concurrent)
    private var tickCount = 0
    private var events: [String] = []
    private var lastError: String?
    private var startedAt = Date()

    // RPC：所有服务共用一套 transaction 表，响应可能从任意一条链路回来
    //（经 relay 转发的请求尤其如此）。pending 项是独立状态盒：超时闭包只捕获盒本身，
    // 引擎提前释放也不会丢 completion；stop 时统一 flush 为失败。
    private final class PendingRPCBox: @unchecked Sendable {
        private let lock = NSLock()
        private var completion: ((Result<Data, Error>) -> Void)?

        init(_ completion: @escaping (Result<Data, Error>) -> Void) {
            self.completion = completion
        }

        func complete(with result: Result<Data, Error>) {
            lock.lock()
            let pending = completion
            completion = nil
            lock.unlock()
            pending?(result)
        }
    }

    /// attemptP2P 双路竞速门控：首胜 resume true 并取消败者；两路都失败 resume false。
    private final class ETP2PRaceGate: @unchecked Sendable {
        private let lock = NSLock()
        private var continuation: CheckedContinuation<Bool, Never>?
        private var tasks: [Task<Void, Never>] = []
        private var failures = 0
        private let expected: Int
        private var finished = false

        init(continuation: CheckedContinuation<Bool, Never>, expected: Int) {
            self.continuation = continuation
            self.expected = expected
        }

        func add(_ task: Task<Void, Never>) {
            lock.lock()
            if finished {
                lock.unlock()
                task.cancel()
                return
            }
            tasks.append(task)
            lock.unlock()
        }

        func claimWin() {
            lock.lock()
            guard !finished else {
                lock.unlock()
                return
            }
            finished = true
            let pending = continuation
            let current = tasks
            continuation = nil
            lock.unlock()
            current.forEach { $0.cancel() }
            pending?.resume(returning: true)
        }

        func failOne() {
            lock.lock()
            guard !finished else {
                lock.unlock()
                return
            }
            failures += 1
            guard failures >= expected else {
                lock.unlock()
                return
            }
            finished = true
            let pending = continuation
            continuation = nil
            lock.unlock()
            pending?.resume(returning: false)
        }
    }

    private let rpcLock = NSLock()
    private var pendingRPC: [Int64: PendingRPCBox] = [:]
    private var rpcTransactionID: Int64 = Int64.random(in: 1..<Int64.max)

    /// 本机 UDP NAT 探测结果（异步更新；为空表示尚未探测 / 未配置 STUN）。读写走 stateLock。
    private var natInfoStorage: NATDetectionResult?
    private(set) var natInfo: NATDetectionResult? {
        get {
            stateLock.lock()
            defer { stateLock.unlock() }
            return natInfoStorage
        }
        set {
            stateLock.lock()
            natInfoStorage = newValue
            stateLock.unlock()
        }
    }

    /// 已展开的 STUN 服务器缓存（txt: 动态列表在启动探测时一次性解析）。
    private var resolvedSTUNServersCache: [TransportEndpoint] = []

    /// 本机 TCP NAT 类型（独立于 UDP 类型；未知时 TCP 打洞门控/服务端拒绝生效）。
    private var tcpNATTypeStorage: UdpNATType = .unknown
    var myTCPNATType: UdpNATType {
        stateLock.lock()
        defer { stateLock.unlock() }
        return tcpNATTypeStorage
    }

    private func setMyTCPNATType(_ type: UdpNATType) {
        stateLock.lock()
        tcpNATTypeStorage = type
        stateLock.unlock()
    }

    /// 配置快照（stateLock 保护读，避免与 start 写入形成形式竞态）。
    var configurationSnapshot: MeshEngineConfiguration? {
        stateLock.lock()
        defer { stateLock.unlock() }
        return configuration
    }
    private var natTask: Task<Void, Never>?
    /// UPnP IGD / NAT-PMP 动态端口映射结果与续期任务（ET9）。
    private var dynamicPortMappings: [NATPortMappingResult] = []
    private var portMappingTask: Task<Void, Never>?
    /// 实际在跑的监听 URL（端口 0 会被替换成真实端口），供 GetIpList 交换。
    private(set) var runningListenerURLs: [String] = []

    private(set) var holePunchServer: ETUDPHolePunchServer?
    private(set) var tcpHolePunchServer: ETTCPHolePunchServer?
    private(set) var peerCenter: ETPeerCenter?
    /// secure mode 的 relay 数据面（端到端 session / Noise_IK）。
    let relayPeerMap = ETRelayPeerMap()
    /// KCP 代理（`--enable-kcp-proxy` / `--disable-kcp-input`）。
    private var kcpProxy: ETKCPProxy?

    private struct P2PState {
        var nextAttempt = Date()
        var backoffIndex = 0
        var inFlight = false
        var lastError = ""
        /// 对称打洞的 round/portIndex 按 peer 持久化（官方外层循环持有，跨 attempt 不清零）。
        var symRound: UInt32 = 0
        var symPortIndex: UInt32 = 0
        var symStateInitialized = false
    }
    private var p2pStates: [UInt32: P2PState] = [:]
    /// 同时在途的 P2P 打洞尝试上限：避免大量 peer 同时失败时拨号风暴扩散。
    private static let maxConcurrentP2PAttempts = 4

    private let deviceSeed: Data

    init(deviceSeed: Data) {
        self.deviceSeed = deviceSeed
        // 与官方 `peer_manager.rs` 一致：每实例随机 peer_id（避开 0）；
        // deviceSeed 只再用于默认虚拟 IPv4 派生，保持虚拟 IP 跨重启稳定。
        var value = UInt32.random(in: 1...UInt32.max)
        if value == 0 { value = 0x5F0A_1D01 }
        localPeerID = value
        let stream = AsyncStream<PacketTunnelPacket>.makeStream()
        outboundPackets = stream.stream
        outboundContinuation = stream.continuation
        relayPeerMap.attach(engine: self)
    }

    // MARK: - 生命周期

    func start(configuration: MeshEngineConfiguration) async throws {
        try configuration.validate()
        if case .running = status { return }
        let name = configuration.networkName
        let secret = configuration.networkSecret
        networkName = name
        networkSecret = secret
        secretDigest = ETNetworkSecrets.digest(networkName: name, networkSecret: secret)
        let algo = ETEncryptionAlgorithm.parse(
            configuration.encryptionAlgorithm,
            disableEncryption: configuration.disableEncryption
        )
        encryptionAlgorithm = algo.canonicalName
        disableEncryption = (algo == .none)
        crypto = ETNetworkCrypto(networkSecret: secret, algorithm: algo)
        secureModeEnabled = configuration.secureMode
        trustedPeerPublicKeySet = ETSecureHandshake.parseTrustedPublicKeys(configuration.trustedPeerPublicKeys)
        latencyFirstEnabled = configuration.latencyFirst
        dhcpEnabled = configuration.dhcp
        p2pOnlyEnabled = configuration.p2pOnly
        if let privateKey = configuration.secureModePrivateKey,
           let pair = ETNoiseKeyPair(base64PrivateKey: privateKey) {
            secureKeyPair = pair
        } else {
            secureKeyPair = ETNoiseKeyPair.generate()
        }
        self.configuration = configuration
        hostname = Self.sanitizeHostname(configuration.instanceName ?? Host.current().localizedName ?? "spoter")
        localIPv4 = "127.0.0.1"
        virtualIPv4NetworkLength = 24
        virtualIPv4 = nil
        if let raw = configuration.virtualIPv4 {
            let parts = raw.split(separator: "/", maxSplits: 1).map(String.init)
            if let address = parts.first, Self.isIPv4(address) {
                localIPv4 = address
                if parts.count == 2, let length = Int(parts[1]) {
                    virtualIPv4NetworkLength = length
                }
                virtualIPv4 = "\(localIPv4)/\(virtualIPv4NetworkLength)"
            }
        } else if !dhcpEnabled {
            localIPv4 = Self.defaultIPv4(seed: name + secret, deviceSeed: deviceSeed)
            virtualIPv4 = "\(localIPv4)/\(virtualIPv4NetworkLength)"
        }
        localIPv6 = nil
        virtualIPv6 = nil
        virtualIPv6NetworkLength = 128
        publicIPv6 = nil
        if let raw = configuration.virtualIPv6 {
            let parts = raw.split(separator: "/", maxSplits: 1).map(String.init)
            if let address = parts.first, let canonical = ETIPv6.canonical(address) {
                localIPv6 = canonical
                if parts.count == 2, let length = Int(parts[1]), (0...128).contains(length) {
                    virtualIPv6NetworkLength = length
                }
                virtualIPv6 = "\(canonical)/\(virtualIPv6NetworkLength)"
            }
        }
        advertisedRoutes = configuration.advertisedRoutes
            .compactMap(Self.normalizedCIDR)
        exitNodes = configuration.exitNodes
        startedAt = Date()
        events.removeAll()
        lastError = nil
        p2pStates.removeAll()
        natInfo = nil
        setMyTCPNATType(.unknown)
        withStateLock {
            runningListenerURLs.removeAll()
            dynamicPortMappings.removeAll()
        }
        resetTrafficStats()
        resetRoutesForStart()

        seedSelfRoute()
        relayPeerMap.reset()
        status = .running
        ETMetrics.register()
        startKCPProxy(configuration)
        startListeners(configuration.listeners)
        holePunchServer = ETUDPHolePunchServer(engine: self)
        tcpHolePunchServer = ETTCPHolePunchServer(engine: self)
        peerCenter = ETPeerCenter(engine: self)
        peerCenter?.start()
        startNATDetection()
        startPortMapping()
        startDialTimer()
        startTickTimer()

        log(
            "started peer=\(localPeerID) ip=\(virtualIPv4 ?? "-") ipv6=\(virtualIPv6 ?? "-") name=\(name) secure=\(secureModeEnabled) "
                + "noise_pub=\(secureKeyPair.publicKeyData.etHexPrefix())"
        )
        // 立刻尝试拨号，后续由 dialTimer 重试。
        dialConfiguredPeers()
        sendSyncToAll(force: true)
    }

    func stop() async {
        let (currentLinks, currentListeners, currentUDPListeners) = stopInternal()
        for link in currentLinks { link.close() }
        for socket in currentListeners { socket.close() }
        for listener in currentUDPListeners { listener.close() }
    }

    /// 切网或系统唤醒时清空旧链路、NAT 缓存与 P2P 退避状态并立刻重拨。
    func resetForNetworkChange() {
        portMappingTask?.cancel()
        portMappingTask = nil
        stateLock.lock()
        let oldLinks = Array(links.values)
        let oldMappings = dynamicPortMappings
        dynamicPortMappings.removeAll()
        links.removeAll()
        ETMetrics.linksRemoved(oldLinks.count)
        directPeers.removeAll()
        announcedPeers.removeAll()
        peerAdjacency.removeAll()
        nextHopTable.removeAll()
        p2pStates.removeAll()
        pendingDials.removeAll()
        dialAttempts.removeAll()
        dialNextAttempt.removeAll()
        natInfo = nil
        tcpNATTypeStorage = .unknown
        resolvedSTUNServersCache.removeAll()
        let isRunning = (status == .running)
        stateLock.unlock()

        for link in oldLinks {
            link.close()
        }
        if !oldMappings.isEmpty {
            DispatchQueue.global().async {
                for mapping in oldMappings { NATPortMapper.deleteMapping(mapping) }
            }
        }
        relayPeerMap.reset()

        // 切网后旧 socket 仍绑在旧接口（IP_BOUND_IF 在创建时拍快照）：打洞
        // listener 全部停掉、按需在新接口上重建；配置的 UDP listener 经
        // etUDPOpenSocket 同样在创建时绑了 IP_BOUND_IF，必须关闭后按配置
        // 重建，否则其入站流量在新网卡上永远收不到。runningListenerURLs 里
        // 的 udp:// 条目同步摘掉，稍后由 startListeners 重新追加实际端口。
        let newHolePunchServer = ETUDPHolePunchServer(engine: self)
        holePunchServer?.stop()
        holePunchServer = newHolePunchServer
        stateLock.lock()
        let staleUDPListeners = udpListeners
        udpListeners.removeAll()
        runningListenerURLs.removeAll { $0.hasPrefix("udp://") }
        stateLock.unlock()
        for listener in staleUDPListeners { listener.close() }

        log("网络变更复位：已关闭 \(oldLinks.count) 条旧链路，清空 P2P 退避与 NAT 缓存")
        if isRunning {
            if let configuration = configurationSnapshot {
                let udpRaws = configuration.listeners.filter { raw in
                    Self.parseEndpoint(raw, defaultScheme: "tcp", allowZeroPort: true)?.scheme == "udp"
                }
                if !udpRaws.isEmpty { startListeners(udpRaws) }
            }
            startNATDetection()
            startPortMapping()
            dialConfiguredPeers()
            routesChanged?()
        }
    }

    func p2pBackoffCount() -> Int {
        stateLock.lock()
        defer { stateLock.unlock() }
        return p2pStates.count
    }

    /// stop 时把全部在飞 RPC 以失败完成（状态盒保证不重复 resume）。
    private func flushPendingRPC() {
        rpcLock.lock()
        let pending = Array(pendingRPC.values)
        pendingRPC.removeAll()
        rpcLock.unlock()
        for box in pending {
            box.complete(with: .failure(ETWireError.connectionClosed))
        }
    }

    /// 同步收尾，避免在 async 上下文里直接用 NSLock（Swift 6 会报错）。
    private func stopInternal() -> ([ETPeerLink], [ETTCPSocket], [ETUDPListener]) {
        status = .stopped
        kcpProxy?.stop()
        kcpProxy = nil
        tickTimer?.cancel()
        tickTimer = nil
        dialTimer?.cancel()
        dialTimer = nil
        natTask?.cancel()
        natTask = nil
        portMappingTask?.cancel()
        portMappingTask = nil
        holePunchServer?.stop()
        holePunchServer = nil
        tcpHolePunchServer = nil
        peerCenter?.stop()
        peerCenter = nil
        flushPendingRPC()
        relayPeerMap.close()
        stateLock.lock()
        let oldMappings = dynamicPortMappings
        dynamicPortMappings.removeAll()
        let currentLinks = Array(links.values)
        links.removeAll()
        ETMetrics.linksRemoved(currentLinks.count)
        dialAttempts.removeAll()
        dialNextAttempt.removeAll()
        directPeers.removeAll()
        announcedPeers.removeAll()
        let currentListeners = listenerSockets
        listenerSockets.removeAll()
        let currentUDPListeners = udpListeners
        udpListeners.removeAll()
        let currentWebSocketListeners = webSocketListeners
        webSocketListeners.removeAll()
        for listener in currentWebSocketListeners { listener.close() }
        let currentQUICListeners = quicListeners
        quicListeners.removeAll()
        for listener in currentQUICListeners { listener.close() }
        let currentWGListeners = wireGuardListeners
        wireGuardListeners.removeAll()
        for listener in currentWGListeners { listener.close() }
        stateLock.unlock()
        trafficLock.lock()
        peerTrafficStats.removeAll()
        closedLinksRxBytes = 0
        closedLinksTxBytes = 0
        trafficLock.unlock()
        if !oldMappings.isEmpty {
            DispatchQueue.global().async {
                for mapping in oldMappings { NATPortMapper.deleteMapping(mapping) }
            }
        }
        return (currentLinks, currentListeners, currentUDPListeners)
    }

    // MARK: - 对外查询

    func runningInfoData() -> Data? {
        stateLock.lock()
        let routesSnapshot = routes.values.filter { $0.peerID != localPeerID }
        let linksSnapshot = Array(links.values)
        let currentVirtualIPv4 = virtualIPv4
        stateLock.unlock()

        trafficLock.lock()
        let trafficSnapshot = peerTrafficStats
        let closedRx = closedLinksRxBytes
        let closedTx = closedLinksTxBytes
        trafficLock.unlock()

        var routeRows: [[String: Any]] = []
        for route in routesSnapshot.sorted(by: { $0.peerID < $1.peerID }) {
            let hopEntry = withStateLock { nextHopTable[route.peerID] }
            let resolvedHop = hopEntry?.nextHop ?? nextHopPeerID(for: route.peerID) ?? route.peerID
            let resolvedCost = hopEntry?.pathLen ?? Int(route.cost)
            let resolvedLatency = Int(hopEntry?.pathLatencyMs ?? 0)
            let peerTraffic = trafficSnapshot[route.peerID] ?? (0, 0)
            var row: [String: Any] = [
                "peer_id": Int(route.peerID),
                "next_hop_peer_id": Int(resolvedHop),
                "cost": resolvedCost,
                "path_latency": resolvedLatency,
                "proxy_cidrs": route.proxyCIDRs,
                "hostname": route.hostname,
                "inst_id": "",
                "version": route.agentVersion,
                "rx_bytes": peerTraffic.rxBytes,
                "tx_bytes": peerTraffic.txBytes,
            ]
            if let ip = route.ipv4, let value = Self.ipv4Value(ip) {
                row["ipv4_addr"] = [
                    "address": ["addr": Int(value)],
                    "network_length": route.networkLength,
                ]
            }
            if let ip6 = route.ipv6, let parts = ETIPv6.parts(ip6) {
                row["ipv6_addr"] = [
                    "address": [
                        "part1": Int(parts[0]), "part2": Int(parts[1]),
                        "part3": Int(parts[2]), "part4": Int(parts[3]),
                    ],
                    "network_length": route.ipv6NetworkLength,
                ]
            }
            routeRows.append(row)
        }

        var peerRows: [[String: Any]] = []
        for link in linksSnapshot.sorted(by: { $0.remotePeerID < $1.remotePeerID }) {
            let route = routes[link.remotePeerID]
            peerRows.append([
                "peer_id": Int(link.remotePeerID),
                "conns": [[
                    "conn_id": UUID().uuidString,
                    "my_peer_id": Int(localPeerID),
                    "peer_id": Int(link.remotePeerID),
                    "is_client": link.isClient,
                    "features": [],
                    "tunnel": [
                        "tunnel_type": link.tunnelType,
                        "local_addr": ["url": "\(link.tunnelType)://0.0.0.0:0"],
                        "remote_addr": ["url": link.remoteDescription],
                    ],
                    "stats": [
                        "rx_bytes": link.rxBytes,
                        "tx_bytes": link.txBytes,
                        "rx_packets": link.rxPackets,
                        "tx_packets": link.txPackets,
                        "latency_us": link.latencyMicroseconds,
                    ],
                    "loss_rate": 0.0,
                    "network_name": networkName,
                    "is_closed": false,
                ]],
                "hostname": route?.hostname ?? "",
            ])
        }

        let totalRxBytes = linksSnapshot.reduce(closedRx) { $0 &+ UInt64(max(0, $1.rxBytes)) }
        let totalTxBytes = linksSnapshot.reduce(closedTx) { $0 &+ UInt64(max(0, $1.txBytes)) }
        var myNodeInfo: [String: Any] = [
            "hostname": hostname,
            "version": "2.6.4-wire",
            "peer_id": Int(localPeerID),
            "rx_bytes": totalRxBytes,
            "tx_bytes": totalTxBytes,
        ]
        if let currentVirtualIPv4,
           let address = currentVirtualIPv4.split(separator: "/").first,
           let value = Self.ipv4Value(String(address)) {
            myNodeInfo["virtual_ipv4"] = [
                "address": ["addr": Int(value)],
                "network_length": virtualIPv4NetworkLength,
            ]
        }
        stateLock.lock()
        let currentVirtualIPv6 = virtualIPv6
        let currentIPv6Length = virtualIPv6NetworkLength
        let currentPublicIPv6 = publicIPv6
        stateLock.unlock()
        if let currentVirtualIPv6,
           let address = currentVirtualIPv6.split(separator: "/").first,
           let parts = ETIPv6.parts(String(address)) {
            myNodeInfo["virtual_ipv6"] = [
                "address": [
                    "part1": Int(parts[0]), "part2": Int(parts[1]),
                    "part3": Int(parts[2]), "part4": Int(parts[3]),
                ],
                "network_length": currentIPv6Length,
            ]
        }
        if let currentPublicIPv6, let parts = ETIPv6.parts(currentPublicIPv6) {
            myNodeInfo["public_ipv6"] = [
                "part1": Int(parts[0]), "part2": Int(parts[1]),
                "part3": Int(parts[2]), "part4": Int(parts[3]),
            ]
        }

        var info: [String: Any] = [
            "dev_name": hostname,
            "my_node_info": myNodeInfo,
            "events": events,
            "routes": routeRows,
            "peers": peerRows,
            "peer_route_pairs": [],
            "running": status == .running,
        ]
        if let lastError {
            info["error_msg"] = lastError
        }
        return try? JSONSerialization.data(withJSONObject: info, options: [])
    }

    func magicDNSAnswer(dnsQuery: Data) -> Data? {
        guard let configuration = configurationSnapshot, configuration.magicDNS else { return nil }
        stateLock.lock()
        let routeSnapshot = routes.values
        stateLock.unlock()
        var records: [MagicDNSResponder.Record] = [
            MagicDNSResponder.Record(
                hostname: hostname,
                ipv4: localIPv4,
                ipv6: localIPv6),
        ]
        for route in routeSnapshot where route.peerID != localPeerID {
            guard !route.hostname.isEmpty, route.ipv4 != nil || route.ipv6 != nil else { continue }
            records.append(MagicDNSResponder.Record(
                hostname: route.hostname, ipv4: route.ipv4, ipv6: route.ipv6))
        }
        let zone = configuration.magicDNSZone.isEmpty
            ? MeshEngineConfiguration.defaultMagicDNSZone
            : configuration.magicDNSZone
        let responder = MagicDNSResponder(
            resolverIPv4: MeshEngineConfiguration.magicDNSResolver,
            zones: [zone],
            records: records
        )
        return responder.answer(dnsQuery: dnsQuery)
    }

    func updateAdvertisedRoutes(_ cidrs: [String]) {
        stateLock.lock()
        advertisedRoutes = cidrs.compactMap(Self.normalizedCIDR)
        selfRouteVersion &+= 1
        stateLock.unlock()
        sendSyncToAll(force: true)
    }

    // MARK: - 收包

    func receivePacket(_ packet: PacketTunnelPacket) async {
        receivePacketSync(packet)
    }

    /// 同步版本：测试工具/CLI 需要按顺序注入 IP 包，不能引入 Task 调度。
    func receivePacketSync(_ packet: PacketTunnelPacket) {
        let data = packet.data
        guard data.count >= 20 else { return }
        let version = data[data.startIndex] >> 4
        let destinationPeer: UInt32?
        let destinationLabel: String
        switch version {
        case 4:
            // KCP 代理：发往对端虚拟 IP 的 TCP SYN 先由代理终结（能力协商
            // 不通过时返回 false，继续走普通 TCP）；仅 IPv4（代理按 v4 路由）。
            if kcpProxy?.handleOutboundIPPacket(data) == true { return }
            let destination = Self.ipv4String(data.etReadUInt32BE(at: 16))
            destinationLabel = destination
            destinationPeer = routePeerID(forIPv4: destination)
        case 6:
            guard data.count >= 40,
                  let destination = Self.ipv6Destination(data) else { return }
            destinationLabel = destination
            destinationPeer = routePeerID(forIPv6: destination)
        default:
            return
        }
        guard let destinationPeer,
              destinationPeer != localPeerID else {
            return
        }
        let destination = destinationLabel
        if p2pOnlyEnabled {
            let hasDirect = withStateLock { links[destinationPeer] != nil }
            guard hasDirect else { return }
        }
        guard let link = nextHopLink(for: destinationPeer) else {
            log("无可用链路，丢弃发往 \(destination) 的包")
            return
        }
        do {
            try link.sendData(data, to: destinationPeer)
            recordPeerTx(peerID: destinationPeer, bytes: data.count)
        } catch {
            log("发送数据包失败：\(error.localizedDescription)")
        }
    }

    private func resetTrafficStats() {
        trafficLock.lock()
        peerTrafficStats.removeAll()
        closedLinksRxBytes = 0
        closedLinksTxBytes = 0
        trafficLock.unlock()
    }

    private func recordPeerTx(peerID: UInt32, bytes: Int) {
        guard bytes > 0 else { return }
        trafficLock.lock()
        var stat = peerTrafficStats[peerID] ?? (0, 0)
        stat.txBytes &+= UInt64(bytes)
        peerTrafficStats[peerID] = stat
        trafficLock.unlock()
    }

    private func recordPeerRx(peerID: UInt32, bytes: Int) {
        guard bytes > 0 else { return }
        trafficLock.lock()
        var stat = peerTrafficStats[peerID] ?? (0, 0)
        stat.rxBytes &+= UInt64(bytes)
        peerTrafficStats[peerID] = stat
        trafficLock.unlock()
    }

    // MARK: - 链路管理

    func linkClosed(_ link: ETPeerLink) {
        trafficLock.lock()
        closedLinksRxBytes &+= UInt64(max(0, link.rxBytes))
        closedLinksTxBytes &+= UInt64(max(0, link.txBytes))
        trafficLock.unlock()
        stateLock.lock()
        if links[link.remotePeerID] === link {
            links.removeValue(forKey: link.remotePeerID)
            ETMetrics.linkRemoved()
            directPeers.remove(link.remotePeerID)
            announcedPeers[link.remotePeerID] = nil
            peerAdjacency[localPeerID]?.remove(link.remotePeerID)
        }
        p2pStates[link.remotePeerID] = nil
        stateLock.unlock()
        rebuildNextHopTable()
        log("链路断开 peer=\(link.remotePeerID)")
        routesChanged?()
    }

    func addLink(_ link: ETPeerLink) {
        stateLock.lock()
        if let existing = links[link.remotePeerID], !existing.closed {
            // 双方同时发起直连时会各建一条；保留已建立的那条，避免链路抖动。
            stateLock.unlock()
            link.close()
            log("已有到 peer=\(link.remotePeerID) 的链路，忽略重复的 \(link.remoteDescription)")
            return
        }
        let previous = links[link.remotePeerID]
        links[link.remotePeerID] = link
        ETMetrics.linkAdded()
        directPeers.insert(link.remotePeerID)
        peerAdjacency[localPeerID, default: []].insert(link.remotePeerID)
        p2pStates[link.remotePeerID] = nil
        if routes[link.remotePeerID] != nil {
            routes[link.remotePeerID]?.cost = 1
            if link.isForeignRelay {
                routes[link.remotePeerID]?.isPublicServer = true
            }
        } else {
            routes[link.remotePeerID] = RouteInfo(
                peerID: link.remotePeerID,
                instanceID: .zero,
                ipv4: nil,
                networkLength: 24,
                proxyCIDRs: [],
                hostname: "",
                version: 0,
                peerRouteID: 0,
                cost: 1,
                agentVersion: "",
                udpNATType: 0,
                lastSeen: Date(),
                isPublicServer: link.isForeignRelay
            )
        }
        stateLock.unlock()
        previous?.close()
        rebuildNextHopTable()
        log("链路建立 peer=\(link.remotePeerID) \(link.remoteDescription)")
        routesChanged?()
        // 立即同步一次路由，让对端尽快知道我们。
        sendSync(to: link, force: true)
        // 新链路建立后，路由信息里该 peer 的 cost 要立刻变成直连的 1。
        sendSyncToAll(force: true, excluding: link.remotePeerID)
    }

    func handleRPCRequest(
        from peerID: UInt32,
        transactionID: Int64,
        descriptor: ETProto.RpcDescriptor,
        request: Data
    ) {
        let respond: (Data, ETProto.RPCError?) -> Void = { [weak self] response, error in
            self?.sendRPCResponse(
                to: peerID,
                transactionID: transactionID,
                descriptor: descriptor,
                response: response,
                error: error?.encode()
            )
        }
        guard descriptor.domain == networkName else {
            respond(Data(), .invalidService(descriptor.serviceName))
            return
        }
        switch (descriptor.protoName, descriptor.methodIndex) {
        case ("OspfRouteRpc", 1):
            handleSyncRouteRequest(from: peerID, request: request, respond: respond)
        case ("DirectConnectorRpc", 1):
            respond(ETDirectConnector.ipList(engine: self).encode(), nil)
        case ("DirectConnectorRpc", 2):
            guard let req = try? ETProto.SendUdpHolePunchPacketRequest.decode(request) else {
                respond(Data(), .execute("SendUdpHolePunchPacketRequest 解析失败"))
                return
            }
            do {
                try ETDirectConnector.sendUdpHolePunchPacket(engine: self, request: req)
                respond(Data(), nil)
            } catch {
                respond(Data(), .execute(error.localizedDescription))
            }
        case ("UdpHolePunchRpc", 1):
            guard let server = holePunchServer else {
                respond(Data(), .execute("UDP 打洞服务未启动"))
                return
            }
            guard let req = try? ETProto.SelectPunchListenerRequest.decode(request) else {
                respond(Data(), .execute("SelectPunchListenerRequest 解析失败"))
                return
            }
            Task { [weak self] in
                do {
                    let response = try await server.selectPunchListener(
                        forceNew: req.forceNew,
                        preferPortMapping: req.preferPortMapping
                    )
                    self?.sendRPCResponse(
                        to: peerID,
                        transactionID: transactionID,
                        descriptor: descriptor,
                        response: response.encode(),
                        error: nil
                    )
                } catch {
                    self?.sendRPCResponse(
                        to: peerID,
                        transactionID: transactionID,
                        descriptor: descriptor,
                        response: Data(),
                        error: ETProto.RPCError.execute(error.localizedDescription).encode()
                    )
                }
            }
        case ("UdpHolePunchRpc", 2):
            guard let server = holePunchServer,
                  let req = try? ETProto.SendPunchPacketConeRequest.decode(request) else {
                respond(Data(), .execute("SendPunchPacketCone 请求无效"))
                return
            }
            Task {
                do {
                    try await server.sendPunchPacketCone(req)
                    respond(Data(), nil)
                } catch {
                    respond(Data(), .execute(error.localizedDescription))
                }
            }
        case ("UdpHolePunchRpc", 3):
            guard let server = holePunchServer,
                  let req = try? ETProto.SendPunchPacketHardSymRequest.decode(request) else {
                respond(Data(), .execute("SendPunchPacketHardSym 请求无效"))
                return
            }
            Task {
                do {
                    let response = try await server.sendPunchPacketHardSym(req)
                    respond(response.encode(), nil)
                } catch {
                    respond(Data(), .execute(error.localizedDescription))
                }
            }
        case ("UdpHolePunchRpc", 4):
            guard let server = holePunchServer,
                  let req = try? ETProto.SendPunchPacketEasySymRequest.decode(request) else {
                respond(Data(), .execute("SendPunchPacketEasySym 请求无效"))
                return
            }
            Task {
                do {
                    try await server.sendPunchPacketEasySym(req)
                    respond(Data(), nil)
                } catch {
                    respond(Data(), .execute(error.localizedDescription))
                }
            }
        case ("UdpHolePunchRpc", 5):
            guard let server = holePunchServer,
                  let req = try? ETProto.SendPunchPacketBothEasySymRequest.decode(request) else {
                respond(Data(), .execute("SendPunchPacketBothEasySym 请求无效"))
                return
            }
            Task {
                do {
                    let response = try await server.sendPunchPacketBothEasySym(req)
                    respond(response.encode(), nil)
                } catch {
                    respond(Data(), .execute(error.localizedDescription))
                }
            }
        case ("TcpHolePunchRpc", 1):
            guard let server = tcpHolePunchServer,
                  let req = try? ETProto.TcpHolePunchRequest.decode(request) else {
                respond(Data(), .execute("TcpHolePunchRequest 解析失败"))
                return
            }
            // 服务端含一次同步 TCP 映射发现（最长数秒），与其它重型 RPC 一样异步回包。
            Task { [weak self] in
                do {
                    let response = try server.handleExchangeMappedAddr(from: peerID, request: req)
                    self?.sendRPCResponse(
                        to: peerID,
                        transactionID: transactionID,
                        descriptor: descriptor,
                        response: response.encode(),
                        error: nil
                    )
                } catch {
                    self?.sendRPCResponse(
                        to: peerID,
                        transactionID: transactionID,
                        descriptor: descriptor,
                        response: Data(),
                        error: ETProto.RPCError.execute(error.localizedDescription).encode()
                    )
                }
            }
        case ("PeerCenterRpc", 1):
            guard let center = peerCenter,
                  let req = try? ETProto.ReportPeersRequest.decode(request) else {
                respond(Data(), .invalidService(descriptor.serviceName))
                return
            }
            center.handleReportPeers(req)
            respond(Data(), nil)
        case ("PeerCenterRpc", 2):
            guard let center = peerCenter,
                  let req = try? ETProto.GetGlobalPeerMapRequest.decode(request) else {
                respond(Data(), .invalidService(descriptor.serviceName))
                return
            }
            respond(center.handleGetGlobalPeerMap(req).encode(), nil)
        default:
            // 官方对 InvalidService 会 blacklist 1 小时；明确回错误比超时更好。
            respond(Data(), .invalidService(descriptor.serviceName))
        }
    }

    private func handleSyncRouteRequest(
        from peerID: UInt32,
        request: Data,
        respond: (Data, ETProto.RPCError?) -> Void
    ) {
        var changed = false
        do {
            let syncRequest = try ETProto.SyncRouteRequest.decode(request)
            changed = applyPeerInfos(syncRequest.peerInfos, from: peerID)
            if let bitmap = syncRequest.connections {
                applyConnBitmap(bitmap)
            }
            if syncRequest.isInitiator, links[peerID] != nil {
                stateLock.lock()
                announcedPeers[peerID, default: []].formUnion(peerIDSet(syncRequest.peerInfos))
                announcedPeers[peerID, default: []].insert(syncRequest.myPeerID)
                stateLock.unlock()
            }
            rebuildNextHopTable()
        } catch {
            log("SyncRouteInfo 解析失败：\(error.localizedDescription) len=\(request.count)")
        }
        let response = ETProto.SyncRouteResponse(
            isInitiator: false,
            sessionID: sessionID
        ).encode()
        respond(response, nil)
        if changed {
            sendSyncToAll(force: false, excluding: peerID)
        }
    }

    // MARK: - RPC 调用

    /// 向任意 peer 发 RPC：直连就用直连链路，否则交给下一跳（relay）转发。
    /// 响应按 transaction id 在引擎层收口，因此路由切换不影响进行中的调用。
    func rpcCall(
        to peerID: UInt32,
        descriptor: ETProto.RpcDescriptor,
        request: Data,
        timeout: TimeInterval = 5,
        completion: @escaping (Result<Data, Error>) -> Void
    ) {
        guard peerID != localPeerID else {
            completion(.failure(ETWireError.socketFailure("不能向自己发 RPC")))
            return
        }
        guard let link = nextHopLink(for: peerID) else {
            completion(.failure(ETWireError.socketFailure("没有到 peer \(peerID) 的链路")))
            return
        }
        rpcLock.lock()
        rpcTransactionID &+= 1
        let tid = rpcTransactionID
        let box = PendingRPCBox(completion)
        pendingRPC[tid] = box
        rpcLock.unlock()
        // 超时闭包只捕获状态盒（不依赖 self 存活），引擎释放后 completion 照样触发一次。
        DispatchQueue.global().asyncAfter(deadline: .now() + timeout) { [weak self] in
            if let self {
                self.rpcLock.lock()
                if self.pendingRPC[tid] === box {
                    self.pendingRPC.removeValue(forKey: tid)
                }
                self.rpcLock.unlock()
            }
            box.complete(with: .failure(ETWireError.timeout))
        }
        let body = ETProto.RpcRequest(
            request: request,
            timeoutMilliseconds: Int32(timeout * 1000)
        ).encode()
        let packet = ETProto.RpcPacket(
            from: localPeerID,
            to: peerID,
            transactionID: tid,
            descriptor: descriptor,
            body: body,
            isRequest: true,
            totalPieces: 0,
            pieceIndex: 0,
            compressionAlgo: ETProto.compressionNone,
            acceptedCompression: ETProto.compressionNone
        )
        do {
            try link.sendRPC(packet)
        } catch {
            rpcLock.lock()
            if pendingRPC[tid] === box {
                pendingRPC.removeValue(forKey: tid)
            }
            rpcLock.unlock()
            box.complete(with: .failure(error))
        }
    }

    private func sendRPCResponse(
        to peerID: UInt32,
        transactionID: Int64,
        descriptor: ETProto.RpcDescriptor,
        response: Data,
        error: Data?
    ) {
        guard peerID != localPeerID else { return }
        guard let link = nextHopLink(for: peerID) else {
            log("RPC 响应无链路可达 peer=\(peerID)")
            return
        }
        let packet = ETProto.RpcPacket(
            from: localPeerID,
            to: peerID,
            transactionID: transactionID,
            descriptor: descriptor,
            body: ETProto.RpcResponse(response: response, error: error).encode(),
            isRequest: false,
            totalPieces: 0,
            pieceIndex: 0,
            compressionAlgo: ETProto.compressionNone,
            acceptedCompression: ETProto.compressionNone
        )
        try? link.sendRPCResponse(packet)
    }

    func handleRPCResponse(_ payload: Data) {
        guard let rpc = try? ETProto.RpcPacket.decode(payload) else { return }
        rpcLock.lock()
        let box = pendingRPC.removeValue(forKey: rpc.transactionID)
        rpcLock.unlock()
        guard let box else { return }
        guard let response = try? ETProto.RpcResponse.decode(rpc.body) else {
            box.complete(with: .failure(ETWireError.malformedPacket("RPC 响应格式错误")))
            return
        }
        if let description = response.errorDescription {
            box.complete(with: .failure(ETWireError.socketFailure("RPC 错误：\(description)")))
            return
        }
        box.complete(with: .success(response.response))
    }

    private func applyPeerInfos(_ infos: [ETProto.RoutePeerInfo], from peerID: UInt32) -> Bool {
        var changed = false
        stateLock.lock()
        if let linkInfo = infos.first(where: { $0.peerID == peerID }), linkInfo.version > 0 {
            announcedPeers[peerID, default: []].formUnion(peerIDSet(infos))
        }
        for info in infos {
            guard info.peerID != 0 else { continue }
            let existing = routes[info.peerID]
            // 同一 peer 的 version 只在更新时覆盖；我们自己始终以本地为准。
            if info.peerID == localPeerID {
                continue
            }
            if let existing, existing.version > info.version, existing.peerRouteID == info.peerRouteID {
                continue
            }
            let route = RouteInfo(
                peerID: info.peerID,
                instanceID: info.instanceID,
                ipv4: info.ipv4?.address,
                networkLength: info.ipv4?.networkLength ?? 24,
                proxyCIDRs: info.proxyCIDRs,
                hostname: info.hostname,
                version: info.version,
                peerRouteID: info.peerRouteID,
                // 已经有直连链路时，OSPF 的 cost 必须是直连的 1，
                // 不能被 relay 通告的 cost 覆盖。
                cost: directPeers.contains(info.peerID) ? 1 : info.cost,
                agentVersion: info.easytierVersion,
                udpNATType: info.udpNATType,
                lastSeen: Date(),
                noiseStaticPublicKey: info.noiseStaticPublicKey,
                kcpInput: info.featureFlag.kcpInput,
                noRelayKCP: info.featureFlag.noRelayKCP,
                isPublicServer: info.featureFlag.isPublicServer || (links[info.peerID]?.isForeignRelay == true),
                avoidRelayData: info.featureFlag.avoidRelayData,
                ipv6: info.ipv6?.address,
                ipv6NetworkLength: info.ipv6?.networkLength ?? 128
            )
            if existing != route {
                routes[info.peerID] = route
                changed = true
            }
        }
        stateLock.unlock()
        if dhcpEnabled {
            if reconcileDHCP() {
                changed = true
            }
        }
        if changed {
            rebuildNextHopTable()
            routesChanged?()
        }
        return changed
    }

    private func applyConnBitmap(_ bitmap: ETProto.ConnBitmap) {
        let count = bitmap.entries.count
        guard count > 0, bitmap.bitmap.count * 8 >= count * count else { return }
        let now = Date()
        stateLock.lock()
        for (row, entry) in bitmap.entries.enumerated() {
            guard entry.peerID != 0, entry.peerID != localPeerID else { continue }
            var neighbors: Set<UInt32> = []
            for (col, neighbor) in bitmap.entries.enumerated() {
                let bit = row * count + col
                let byte = bitmap.bitmap[bit / 8]
                if ((byte >> (bit % 8)) & 1) == 1, neighbor.peerID != 0 {
                    neighbors.insert(neighbor.peerID)
                }
            }
            peerAdjacency[entry.peerID] = neighbors
            if !neighbors.isEmpty {
                routes[entry.peerID]?.lastSeen = now
            }
        }
        stateLock.unlock()
    }

    func onPeerCenterMapUpdated() {
        if let centerMap = peerCenter?.snapshotMap(), !centerMap.isEmpty {
            let now = Date()
            stateLock.lock()
            for (pid, neighbors) in centerMap where !neighbors.isEmpty {
                routes[pid]?.lastSeen = now
            }
            stateLock.unlock()
        }
        rebuildNextHopTable()
    }

    private func rebuildNextHopTable() {
        let centerMap = peerCenter?.snapshotMap() ?? [:]
        stateLock.lock()
        var adj = peerAdjacency
        adj[localPeerID] = Set(links.keys)
        var avoidPeers: Set<UInt32> = []
        for (pid, info) in routes where info.avoidRelayData {
            avoidPeers.insert(pid)
        }
        let linkLatencies: [UInt32: Int32] = links.mapValues {
            Int32(max(1, $0.latencyMicroseconds / 1000))
        }
        let useLatencyFirst = latencyFirstEnabled
        let myID = localPeerID
        stateLock.unlock()

        let table = ETRouteGraph.computeNextHops(
            localPeerID: myID,
            adjacency: adj,
            avoidRelayPeers: avoidPeers,
            latencyMs: { src, dst in
                if src == myID, let direct = linkLatencies[dst] { return direct }
                if dst == myID, let direct = linkLatencies[src] { return direct }
                return centerMap[src]?[dst] ?? centerMap[dst]?[src]
            },
            latencyFirst: useLatencyFirst
        )

        stateLock.lock()
        nextHopTable = table
        for (pid, entry) in table where pid != myID {
            if routes[pid] != nil {
                routes[pid]?.cost = UInt32(max(1, entry.pathLen))
            }
        }
        stateLock.unlock()
    }

    @discardableResult
    private func reconcileDHCP() -> Bool {
        stateLock.lock()
        let peerIPs: [(peerID: UInt32, ip: String, prefixLength: Int)] = routes.values
            .filter { $0.peerID != localPeerID && !$0.isPublicServer }
            .compactMap { route in
                guard let ip = route.ipv4, Self.isIPv4(ip) else { return nil }
                return (route.peerID, ip, route.networkLength)
            }
        let currentIP = virtualIPv4 != nil ? localIPv4 : nil
        let currentLen = virtualIPv4NetworkLength
        let myID = localPeerID
        stateLock.unlock()

        guard let resolved = ETDHCPAllocator.resolveIP(
            localPeerID: myID,
            currentIP: currentIP,
            currentPrefixLength: currentLen,
            peerIPs: peerIPs
        ) else {
            return false
        }

        let newCIDR = "\(resolved.ip)/\(resolved.prefixLength)"
        stateLock.lock()
        let changed = (virtualIPv4 != newCIDR)
        if changed {
            localIPv4 = resolved.ip
            virtualIPv4NetworkLength = resolved.prefixLength
            virtualIPv4 = newCIDR
            selfRouteVersion &+= 1
        }
        stateLock.unlock()

        if changed {
            seedSelfRoute()
            log("DHCP 分配虚拟 IP：\(newCIDR)")
            routesChanged?()
            sendSyncToAll(force: true)
        }
        return changed
    }

    private func peerIDSet(_ infos: [ETProto.RoutePeerInfo]) -> Set<UInt32> {
        Set(infos.map(\.peerID).filter { $0 != 0 })
    }

    // MARK: - OSPF 同步

    private func resetRoutesForStart() {
        stateLock.lock()
        routes.removeAll()
        peerAdjacency.removeAll()
        nextHopTable.removeAll()
        stateLock.unlock()
    }

    private func seedSelfRoute() {
        let proxies: [String] = advertisedRoutes
        let selfInfo = RouteInfo(
            peerID: localPeerID,
            instanceID: instanceID,
            ipv4: virtualIPv4 != nil ? localIPv4 : nil,
            networkLength: virtualIPv4NetworkLength,
            proxyCIDRs: proxies,
            hostname: hostname,
            version: selfRouteVersion,
            peerRouteID: peerRouteID,
            cost: 0,
            agentVersion: "2.6.4-wire",
            udpNATType: UInt32(natInfo?.type.rawValue ?? 0),
            lastSeen: Date(),
            noiseStaticPublicKey: secureModeEnabled ? secureKeyPair.publicKeyData : Data(),
            kcpInput: !(configurationSnapshot?.disableKCPInput ?? false),
            noRelayKCP: configurationSnapshot?.disableRelayKCP ?? false,
            ipv6: localIPv6,
            ipv6NetworkLength: virtualIPv6NetworkLength
        )
        stateLock.lock()
        routes[localPeerID] = selfInfo
        stateLock.unlock()
    }

    private func selfPeerInfo() -> ETProto.RoutePeerInfo {
        ETProto.RoutePeerInfo(
            peerID: localPeerID,
            instanceID: instanceID,
            cost: 1,
            ipv4: virtualIPv4 != nil
                ? ETProto.IPv4Inet(address: localIPv4, networkLength: virtualIPv4NetworkLength)
                : nil,
            proxyCIDRs: advertisedRoutes,
            hostname: hostname,
            udpNATType: UInt32(natInfo?.type.rawValue ?? 0),
            version: selfRouteVersion,
            easytierVersion: "2.6.4-wire",
            featureFlag: ETProto.PeerFeatureFlag(
                kcpInput: !(configurationSnapshot?.disableKCPInput ?? false),
                noRelayKCP: configurationSnapshot?.disableRelayKCP ?? false
            ),
            peerRouteID: peerRouteID,
            networkLength: UInt32(virtualIPv4NetworkLength),
            ipv6: localIPv6.map {
                ETProto.IPv6Inet(address: $0, networkLength: virtualIPv6NetworkLength)
            },
            noiseStaticPublicKey: secureModeEnabled ? secureKeyPair.publicKeyData : Data()
        )
    }

    private func connBitmap() -> ETProto.ConnBitmap {
        stateLock.lock()
        var peerIDs = Set(links.keys)
        peerIDs.insert(localPeerID)
        let sorted = peerIDs.sorted()
        let entries = sorted.map { ETProto.ConnBitmap.Entry(peerID: $0, version: 1) }
        var bitmap = Data(repeating: 0, count: (sorted.count * sorted.count + 7) / 8)
        if let localIndex = sorted.firstIndex(of: localPeerID) {
            for peerID in links.keys {
                guard let index = sorted.firstIndex(of: peerID) else { continue }
                let bit = localIndex * sorted.count + index
                bitmap[bit / 8] |= UInt8(1 << (bit % 8))
            }
        }
        stateLock.unlock()
        return ETProto.ConnBitmap(entries: entries, bitmap: bitmap)
    }

    private func sendSync(to link: ETPeerLink, force: Bool) {
        stateLock.lock()
        let peers = routes.values
            .filter { $0.peerID != localPeerID && $0.version > 0 }
            .sorted { $0.peerID < $1.peerID }
        let own = selfPeerInfo()
        stateLock.unlock()
        var infos: [ETProto.RoutePeerInfo] = [own]
        for peer in peers {
            infos.append(ETProto.RoutePeerInfo(
                peerID: peer.peerID,
                instanceID: peer.instanceID,
                cost: peer.cost,
                ipv4: peer.ipv4.map { ETProto.IPv4Inet(address: $0, networkLength: peer.networkLength) },
                proxyCIDRs: peer.proxyCIDRs,
                hostname: peer.hostname,
                udpNATType: peer.udpNATType,
                version: peer.version,
                easytierVersion: peer.agentVersion,
                featureFlag: ETProto.PeerFeatureFlag(
                    kcpInput: peer.kcpInput,
                    noRelayKCP: peer.noRelayKCP
                ),
                peerRouteID: peer.peerRouteID,
                networkLength: UInt32(peer.networkLength),
                ipv6: peer.ipv6.map {
                    ETProto.IPv6Inet(address: $0, networkLength: peer.ipv6NetworkLength)
                },
                noiseStaticPublicKey: peer.noiseStaticPublicKey
            ))
        }
        let request = ETProto.SyncRouteRequest(
            myPeerID: localPeerID,
            mySessionID: sessionID,
            isInitiator: true,
            peerInfos: infos,
            connections: connBitmap()
        ).encode()
        let descriptor = ETProto.ospfDescriptor(networkName: networkName)
        rpcCall(to: link.remotePeerID, descriptor: descriptor, request: request, timeout: 4) { _ in }
    }

    private func sendSyncToAll(force: Bool, excluding: UInt32? = nil) {
        stateLock.lock()
        let currentLinks = Array(links.values).filter { $0.remotePeerID != excluding }
        stateLock.unlock()
        for link in currentLinks {
            sendSync(to: link, force: force)
        }
    }

    // MARK: - 路由查询

    private func nextHopPeerID(for peerID: UInt32) -> UInt32? {
        stateLock.lock()
        defer { stateLock.unlock() }
        return nextHopPeerIDLocked(for: peerID)
    }

    private func nextHopLink(for peerID: UInt32) -> ETPeerLink? {
        stateLock.lock()
        defer { stateLock.unlock() }
        guard let hop = nextHopPeerIDLocked(for: peerID) else { return nil }
        return links[hop]
    }

    func isPublicServer(_ peerID: UInt32) -> Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        if links[peerID]?.isForeignRelay == true { return true }
        return routes[peerID]?.isPublicServer == true
    }

    func routePeerID(forIPv4 address: String) -> UInt32? {
        stateLock.lock()
        defer { stateLock.unlock() }
        if let match = routes.values.first(where: { $0.ipv4 == address }) {
            return match.peerID
        }
        for route in routes.values where route.peerID != localPeerID {
            for cidr in route.proxyCIDRs where Self.cidr(cidr, contains: address) {
                return route.peerID
            }
        }
        // 出口节点：未命中任何路由时走配置的出口（支持虚拟 IPv4 / 节点名 hostname / Peer ID）。
        for rawExit in exitNodes {
            let exit = rawExit.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !exit.isEmpty else { continue }
            if let peer = routes.values.first(where: { route in
                route.peerID != localPeerID && (
                    route.ipv4 == exit
                    || (!route.hostname.isEmpty && route.hostname.caseInsensitiveCompare(exit) == .orderedSame)
                    || String(route.peerID) == exit
                )
            }) {
                return peer.peerID
            }
        }
        return nil
    }

    /// 虚拟 IPv6 路由：精确地址匹配优先，其次 proxy CIDRs（IPv6 前缀）。
    func routePeerID(forIPv6 address: String) -> UInt32? {
        guard let canonical = ETIPv6.canonical(address) else { return nil }
        stateLock.lock()
        defer { stateLock.unlock() }
        if let match = routes.values.first(where: { $0.ipv6 == canonical || $0.ipv6 == address }) {
            return match.peerID
        }
        for route in routes.values where route.peerID != localPeerID {
            for cidr in route.proxyCIDRs where cidr.contains(":") && ETIPv6.cidr(cidr, contains: canonical) {
                return route.peerID
            }
        }
        return nil
    }

    // MARK: - secure mode：session 与 relay 数据面

    /// peer 在 secure mode 下公布的 Noise 静态公钥（来自 OSPF route info）。
    func staticPublicKey(for peerID: UInt32) -> Data? {
        stateLock.lock()
        defer { stateLock.unlock() }
        guard let route = routes[peerID], route.noiseStaticPublicKey.count == 32 else {
            return nil
        }
        return route.noiseStaticPublicKey
    }

    func registerSecureSession(_ session: ETSecureSession, for peerID: UInt32) {
        relayPeerMap.sessions.insert(session, for: peerID)
    }

    /// 发送侧加密：直连 peer 用链路握手建立的 session，其它 peer 用端到端
    /// relay session。返回 nil 表示 relay 握手进行中、数据已缓冲（官方行为）。
    func sealSecure(_ payload: Data, type: UInt8, to peerID: UInt32) -> Data? {
        relayPeerMap.seal(payload: payload, type: type, to: peerID)
    }

    /// 接收侧解密：secure mode 的数据/RPC 包一律按来源 peer id 查 session。
    func openSecure(_ packet: ETPacket) -> Data? {
        relayPeerMap.open(packet)
    }

    func handleRelayHandshakePacket(_ packet: ETPacket) {
        relayPeerMap.handle(packet)
    }

    func relaySessionEstablished(peerID: UInt32, session: ETSecureSession) {
        relayPeerMap.flush(peerID: peerID, session: session)
    }

    /// 发 RelayHandshake / RelayHandshakeAck：包本身不加密，按 `to_peer_id`
    /// 交给下一跳；中间节点只转发。
    func sendRelayControl(_ payload: Data, type: ETPacketType, to peerID: UInt32) throws {
        let packet = ETPacket(
            header: ETPeerHeader(
                from: localPeerID,
                to: peerID,
                type: type.rawValue,
                length: UInt32(payload.count)
            ),
            payload: payload
        )
        try sendViaNextHop(packet)
    }

    /// 发已经加密好的载荷（relay session 建立后补发缓冲数据时用）。
    func sendEncryptedPayload(type: UInt8, to peerID: UInt32, payload: Data) {
        let packet = ETPacket(
            header: ETPeerHeader(
                from: localPeerID,
                to: peerID,
                type: type,
                flags: ETPeerHeader.encryptedFlag,
                length: UInt32(payload.count)
            ),
            payload: payload
        )
        do {
            try sendViaNextHop(packet)
        } catch {
            log("补发 relay 数据失败 peer=\(peerID)：\(error.localizedDescription)")
        }
    }

    /// 中继转发：secure mode 下中间节点不解密，只按 `to_peer_id` 换下一跳。
    func forwardPacket(_ packet: ETPacket) {
        guard packet.header.forwardCounter < 8 else {
            log("转发次数超限，丢弃 type=\(packet.header.type) to=\(packet.header.to)")
            return
        }
        var header = packet.header
        header.forwardCounter &+= 1
        let forwarded = ETPacket(header: header, payload: packet.payload)
        do {
            try sendViaNextHop(forwarded)
        } catch {
            log("转发 peer=\(packet.header.to) 失败：\(error.localizedDescription)")
        }
    }

    private func sendViaNextHop(_ packet: ETPacket) throws {
        guard let link = nextHopLink(for: packet.header.to) else {
            throw ETWireError.socketFailure("没有到 peer \(packet.header.to) 的链路")
        }
        try link.sendPacket(packet)
    }

    // MARK: - 数据面

    /// KcpSrc(11) / KcpDst(12) 包：目的 peer 是自己就交给 KCP 代理，否则
    /// 按官方行为继续转发（legacy 每跳重新加密；secure mode 在链路层已原样
    /// 转发，不会走到这里）。
    func receiveKCPPacket(
        type: UInt8,
        from peerID: UInt32,
        to destinationPeerID: UInt32,
        payload: Data
    ) {
        if destinationPeerID != localPeerID {
            sendKCPPayload(type: type, to: destinationPeerID, payload: payload)
            return
        }
        guard let kcpProxy else {
            log("收到 KCP 代理包但未开启 KCP，type=\(type) from=\(peerID)")
            return
        }
        recordPeerRx(peerID: peerID, bytes: payload.count)
        kcpProxy.handlePeerKCPPacket(type: type, payload: payload)
    }

    func receiveDataPacket(from peerID: UInt32, to destinationPeerID: UInt32, payload: Data) {
        guard payload.count >= 20 else { return }
        let version = payload[payload.startIndex] >> 4
        let isIPv6 = version == 6
        guard version == 4 || version == 6 else { return }
        let destination = isIPv6
            ? Self.ipv6Destination(payload)
            : Self.ipv4String(payload.etReadUInt32BE(at: 16))
        let isLocal = isIPv6
            ? (destination != nil && destination == localIPv6)
            : destination == localIPv4
        // 目标是自己（虚拟 IP）或本机同网段 → 交给 utun/上层。
        if isLocal || destinationPeerID == localPeerID {
            recordPeerRx(peerID: peerID, bytes: payload.count)
            outboundContinuation.yield(
                PacketTunnelPacket(data: payload, protocolFamily: isIPv6 ? AF_INET6 : AF_INET))
            outboundHandler?(payload)
            return
        }
        // 否则按官方行为继续转发（中继/多跳）。
        guard let destination,
              let destinationPeer = isIPv6
                  ? routePeerID(forIPv6: destination)
                  : routePeerID(forIPv4: destination),
              destinationPeer != localPeerID,
              let next = nextHopLink(for: destinationPeer) else {
            return
        }
        do {
            try next.sendData(payload, to: destinationPeer)
        } catch {
            log("转发失败：\(error.localizedDescription)")
        }
    }

    // MARK: - KCP 代理

    private func startKCPProxy(_ configuration: MeshEngineConfiguration) {
        let enableSource = configuration.enableKCPProxy
        let enableDestination = !configuration.disableKCPInput
        guard enableSource || enableDestination else { return }
        let proxy = ETKCPProxy(
            localPeerID: localPeerID,
            localVirtualIPv4: localIPv4,
            enableSource: enableSource,
            enableDestination: enableDestination,
            log: { [weak self] message in self?.log(message) }
        )
        proxy.deliverLocal = { [weak self] data in
            guard let self else { return }
            self.outboundContinuation.yield(
                PacketTunnelPacket(data: data, protocolFamily: AF_INET)
            )
            self.outboundHandler?(data)
        }
        proxy.sendKCPPacket = { [weak self] type, peerID, payload in
            self?.sendKCPPayload(type: type, to: peerID, payload: payload)
        }
        proxy.routePeer = { [weak self] ip in
            self?.routePeerID(forIPv4: Self.ipv4String(ip))
        }
        proxy.allowsKCPTo = { [weak self] peerID in
            self?.allowsKCPTo(peerID: peerID) ?? false
        }
        proxy.start()
        kcpProxy = proxy
        log(
            "KCP 代理启动 source=\(enableSource) destination=\(enableDestination) "
                + "disableInput=\(configuration.disableKCPInput) "
                + "disableRelay=\(configuration.disableRelayKCP)"
        )
    }

    /// 发送 KCP 代理包（KcpSrc/KcpDst）：按当前模式（legacy 网络密钥 /
    /// secure session）加密后发往下一跳。
    func sendKCPPayload(type: UInt8, to peerID: UInt32, payload: Data) {
        guard let link = nextHopLink(for: peerID) else {
            log("KCP 代理：没有到 peer \(peerID) 的链路")
            return
        }
        do {
            try link.sendPayload(type: type, to: peerID, payload: payload)
            recordPeerTx(peerID: peerID, bytes: payload.count)
        } catch {
            log("KCP 代理：发送 type=\(type) 失败：\(error.localizedDescription)")
        }
    }

    /// KCP 代理运行统计（验收用）：活跃流数 / KCP 重传数 / 是否启用源代理。
    func kcpProxyStatistics() -> (flows: Int, retransmissions: Int, enabled: Bool) {
        guard let kcpProxy, let source = kcpProxy.source else {
            return (0, 0, false)
        }
        return (source.flowCount, source.retransmissions, true)
    }

    /// 官方 `check_allow_kcp_to_dst`：目的 peer 声明 `kcp_input`，且下一跳
    /// 没声明 `no_relay_kcp`（直连不需要检查中继）。
    func allowsKCPTo(peerID: UInt32) -> Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        if p2pOnlyEnabled && links[peerID] == nil { return false }
        guard let destination = routes[peerID], destination.kcpInput else { return false }
        if links[peerID] != nil { return true }
        guard let nextHop = nextHopPeerIDLocked(for: peerID) else { return false }
        if nextHop == peerID { return true }
        return !(routes[nextHop]?.noRelayKCP ?? false)
    }

    /// 已持 stateLock 时使用的 nextHop 查找。
    private func nextHopPeerIDLocked(for peerID: UInt32) -> UInt32? {
        if let planned = nextHopTable[peerID]?.nextHop, links[planned] != nil {
            return planned
        }
        if links[peerID] != nil { return peerID }
        for (linkID, peers) in announcedPeers where links[linkID] != nil {
            if peers.contains(peerID) { return linkID }
        }
        return links.keys.min()
    }

    // MARK: - 监听与拨号

    private func startListeners(_ listeners: [String]) {
        for raw in listeners {
            guard let endpoint = Self.parseEndpoint(raw, defaultScheme: "tcp", allowZeroPort: true) else {
                log("忽略无法解析的监听地址 \(raw)")
                continue
            }
            switch endpoint.scheme {
            case "tcp":
                do {
                    let socket = try ETTCPSocket.listen(host: endpoint.host, port: endpoint.port)
                    stateLock.lock()
                    listenerSockets.append(socket)
                    stateLock.unlock()
                    let thread = Thread { [weak self] in
                        self?.acceptLoop(socket)
                    }
                    thread.name = "et-wire-accept-\(endpoint.port)"
                    thread.start()
                    stateLock.lock()
                    runningListenerURLs.append(Self.listenerURL(scheme: "tcp", host: endpoint.host, port: socket.localPort))
                    stateLock.unlock()
                    log("监听 tcp://\(endpoint.host):\(socket.localPort)")
                } catch {
                    log("监听 \(raw) 失败：\(error.localizedDescription)")
                }
            case "ws", "wss":
                do {
                    let secure = endpoint.scheme == "wss"
                    let listener = try ETWebSocketListener(
                        host: endpoint.host,
                        port: endpoint.port,
                        secure: secure
                    )
                    stateLock.lock()
                    webSocketListeners.append(listener)
                    stateLock.unlock()
                    let thread = Thread { [weak self] in
                        self?.acceptWebSocketLoop(listener)
                    }
                    thread.name = "et-ws-accept-\(endpoint.port)"
                    thread.start()
                    stateLock.lock()
                    runningListenerURLs.append(Self.listenerURL(
                        scheme: endpoint.scheme, host: endpoint.host, port: listener.localPort))
                    stateLock.unlock()
                    log("监听 \(endpoint.scheme)://\(endpoint.host):\(listener.localPort)")
                } catch {
                    log("监听 \(raw) 失败：\(error.localizedDescription)")
                }
            case "udp":
                do {
                    let listener = try ETUDPListener(host: endpoint.host, port: endpoint.port)
                    stateLock.lock()
                    udpListeners.append(listener)
                    stateLock.unlock()
                    listener.start()
                    let thread = Thread { [weak self] in
                        self?.acceptUDPLoop(listener)
                    }
                    thread.name = "et-udp-accept-\(endpoint.port)"
                    thread.start()
                    stateLock.lock()
                    runningListenerURLs.append(Self.listenerURL(scheme: "udp", host: endpoint.host, port: listener.localPort))
                    stateLock.unlock()
                    log("监听 udp://\(endpoint.host):\(listener.localPort)")
                } catch {
                    log("监听 \(raw) 失败：\(error.localizedDescription)")
                }
            case "quic":
                do {
                    let listener = try ETQUICListener(
                        host: endpoint.host,
                        port: endpoint.port
                    )
                    stateLock.lock()
                    quicListeners.append(listener)
                    stateLock.unlock()
                    let thread = Thread { [weak self] in
                        self?.acceptQUICLoop(listener)
                    }
                    thread.name = "et-quic-accept-\(endpoint.port)"
                    thread.start()
                    stateLock.lock()
                    runningListenerURLs.append(Self.listenerURL(
                        scheme: "quic", host: endpoint.host, port: listener.localPort))
                    stateLock.unlock()
                    log("监听 quic://\(endpoint.host):\(listener.localPort)")
                } catch {
                    log("监听 \(raw) 失败：\(error.localizedDescription)")
                }
            case "wg":
                do {
                    let listener = try ETWireGuardListener(
                        host: endpoint.host,
                        port: endpoint.port,
                        networkName: networkName,
                        networkSecret: networkSecret,
                        log: { [weak self] message in self?.log(message) }
                    )
                    stateLock.lock()
                    wireGuardListeners.append(listener)
                    stateLock.unlock()
                    listener.start()
                    let thread = Thread { [weak self] in
                        self?.acceptWireGuardLoop(listener)
                    }
                    thread.name = "et-wg-accept-\(endpoint.port)"
                    thread.start()
                    stateLock.lock()
                    runningListenerURLs.append(Self.listenerURL(
                        scheme: "wg", host: endpoint.host, port: listener.localPort))
                    stateLock.unlock()
                    log("监听 wg://\(endpoint.host):\(listener.localPort)")
                } catch {
                    log("监听 \(raw) 失败：\(error.localizedDescription)")
                }
            default:
                log("暂不支持的监听传输：\(raw)")
            }
        }
    }

    private func acceptLoop(_ socket: ETTCPSocket) {
        while status == .running {
            do {
                let client = try socket.accept()
                do {
                    let link = try ETPeerLink.accept(engine: self, socket: client)
                    addLink(link)
                } catch {
                    log("入站握手失败：\(error.localizedDescription)")
                }
            } catch {
                if status == .running {
                    log("accept 结束：\(error.localizedDescription)")
                }
                return
            }
        }
    }

    private func acceptUDPLoop(_ listener: ETUDPListener) {
        while status == .running {
            do {
                let connection = try listener.accept()
                do {
                    let link = try ETPeerLink.accept(
                        engine: self,
                        tunnel: connection,
                        remoteDescription: connection.remoteDescription
                    )
                    addLink(link)
                } catch {
                    log("UDP 入站握手失败：\(error.localizedDescription)")
                    connection.close()
                }
            } catch {
                if status == .running {
                    log("UDP accept 结束：\(error.localizedDescription)")
                }
                return
            }
        }
    }

    private func acceptWebSocketLoop(_ listener: ETWebSocketListener) {
        while status == .running {
            do {
                let tunnel = try listener.accept()
                do {
                    let link = try ETPeerLink.accept(
                        engine: self,
                        tunnel: tunnel,
                        remoteDescription: tunnel.remoteDescription
                    )
                    addLink(link)
                } catch {
                    log("\(listener.scheme) 入站握手失败：\(error.localizedDescription)")
                    tunnel.close()
                }
            } catch {
                if status == .running {
                    log("\(listener.scheme) accept 结束：\(error.localizedDescription)")
                }
                return
            }
        }
    }

    private func acceptQUICLoop(_ listener: ETQUICListener) {
        while status == .running {
            do {
                let tunnel = try listener.accept()
                do {
                    let link = try ETPeerLink.accept(
                        engine: self,
                        tunnel: tunnel,
                        remoteDescription: tunnel.remoteDescription
                    )
                    addLink(link)
                } catch {
                    log("quic 入站握手失败：\(error.localizedDescription)")
                    tunnel.close()
                }
            } catch {
                if status == .running {
                    log("quic accept 结束：\(error.localizedDescription)")
                }
                return
            }
        }
    }

    private func acceptWireGuardLoop(_ listener: ETWireGuardListener) {
        while status == .running {
            do {
                let tunnel = try listener.accept()
                do {
                    let link = try ETPeerLink.accept(
                        engine: self,
                        tunnel: tunnel,
                        remoteDescription: tunnel.remoteDescription
                    )
                    addLink(link)
                } catch {
                    log("wg 入站握手失败：\(error.localizedDescription)")
                    tunnel.close()
                }
            } catch {
                if status == .running {
                    log("wg accept 结束：\(error.localizedDescription)")
                }
                return
            }
        }
    }

    private func startDialTimer() {
        let timer = DispatchSource.makeTimerSource(queue: tickQueue)
        timer.schedule(deadline: .now() + 3, repeating: 3)
        timer.setEventHandler { [weak self] in
            self?.dialConfiguredPeers()
        }
        timer.resume()
        dialTimer = timer
    }

    private func dialConfiguredPeers() {
        guard case .running = status, let configuration = configurationSnapshot else { return }
        let now = Date()
        for raw in configuration.peers {
            guard let endpoint = Self.parseEndpoint(raw, defaultScheme: "tcp") else { continue }
            let key = "\(endpoint.scheme)://\(endpoint.host):\(endpoint.port)"
            var shouldDial = false
            stateLock.lock()
            let alreadyConnected = links.values.contains { $0.remoteDescription == key }
            let dialing = pendingDials.contains(key)
            let retryAt = dialNextAttempt[key] ?? .distantPast
            let hasBudget = pendingDials.count < Self.maxConcurrentConfiguredDials
            if !alreadyConnected && !dialing && retryAt <= now && hasBudget {
                pendingDials.insert(key)
                shouldDial = true
            }
            stateLock.unlock()
            guard shouldDial else { continue }
            ETMetrics.dialAttemptStarted()

            dialQueue.async { [weak self] in
                guard let self else { return }
                do {
                    let link: ETPeerLink
                    if endpoint.scheme == "ws" || endpoint.scheme == "wss" {
                        let tunnel = try ETWebSocketTunnel.connect(
                            host: endpoint.host,
                            port: endpoint.port,
                            secure: endpoint.scheme == "wss",
                            path: endpoint.path
                        )
                        link = try ETPeerLink.connect(
                            engine: self,
                            tunnel: tunnel,
                            remoteDescription: tunnel.remoteDescription
                        )
                    } else if endpoint.scheme == "udp" {
                        let connection = try ETUDPConnection.connect(
                            host: endpoint.host,
                            port: endpoint.port
                        )
                        link = try ETPeerLink.connect(
                            engine: self,
                            tunnel: connection,
                            remoteDescription: connection.remoteDescription
                        )
                    } else if endpoint.scheme == "wg" {
                        let tunnel = try ETWGTunnel.connect(
                            host: endpoint.host,
                            port: endpoint.port,
                            networkName: self.networkName,
                            networkSecret: self.networkSecret,
                            log: { [weak self] message in self?.log(message) }
                        )
                        link = try ETPeerLink.connect(
                            engine: self,
                            tunnel: tunnel,
                            remoteDescription: tunnel.remoteDescription
                        )
                    } else if endpoint.scheme == "quic" {
                        let tunnel = try ETQUICTunnel.connect(
                            host: endpoint.host,
                            port: endpoint.port
                        )
                        link = try ETPeerLink.connect(
                            engine: self,
                            tunnel: tunnel,
                            remoteDescription: tunnel.remoteDescription
                        )
                    } else {
                        link = try ETPeerLink.connect(
                            engine: self,
                            host: endpoint.host,
                            port: endpoint.port
                        )
                    }
                    self.stateLock.lock()
                    self.pendingDials.remove(key)
                    self.dialAttempts.removeValue(forKey: key)
                    self.dialNextAttempt.removeValue(forKey: key)
                    self.stateLock.unlock()
                    ETMetrics.dialSucceeded()
                    self.addLink(link)
                } catch {
                    self.stateLock.lock()
                    self.pendingDials.remove(key)
                    let attempt = (self.dialAttempts[key] ?? 0) + 1
                    self.dialAttempts[key] = attempt
                    let exponent = min(attempt - 1, 5)
                    let base = min(Self.dialBackoffMax,
                                   Self.dialBackoffBase * pow(2.0, Double(exponent)))
                    let delay = min(Self.dialBackoffMax, base * Double.random(in: 0.75...1.25))
                    self.dialNextAttempt[key] = Date().addingTimeInterval(delay)
                    self.stateLock.unlock()
                    ETMetrics.dialFailed()
                    self.log("连接 \(raw) 失败：\(error.localizedDescription)（第 \(attempt) 次，"
                             + String(format: "%.1f", delay) + "s 后重试）")
                }
            }
        }
    }

    private func startTickTimer() {
        let timer = DispatchSource.makeTimerSource(queue: tickQueue)
        timer.schedule(deadline: .now() + 1, repeating: 1)
        timer.setEventHandler { [weak self] in
            self?.tick()
        }
        timer.resume()
        tickTimer = timer
    }

    private func tick() {
        guard case .running = status else { return }
        tickCount &+= 1
        let now = Date()
        stateLock.lock()
        let currentLinks = Array(links.values)
        stateLock.unlock()
        for link in currentLinks {
            if link.isTimedOut(now: now, timeout: 15) {
                log("链路心跳超时（>15s 无响应），主动断开 peer=\(link.remotePeerID) \(link.remoteDescription)")
                link.close()
                linkClosed(link)
                continue
            }
            link.tickPing(now: now)
        }
        if tickCount % 5 == 0 {
            scheduleP2P()
            if dhcpEnabled {
                _ = reconcileDHCP()
            }
        }
        if tickCount % 10 == 0, secureModeEnabled {
            let pruned = relayPeerMap.sessions.pruneIdle(
                olderThan: 30,
                excluding: Set(directPeerIDs())
            )
            if pruned > 0 {
                log("清理空闲 relay session：\(pruned) 个")
            }
        }
        peerCenter?.tick()
        // OSPF 同步：每 2 秒一次；路由变化时另有立即同步。
        if tickCount % 2 == 0 {
            // 定期 bump 自己的 route version，刷新对端的 last_update，
            // 避免被 90 秒的 unreachable 清理误删。
            if tickCount % 30 == 0 {
                stateLock.lock()
                selfRouteVersion &+= 1
                routes[localPeerID]?.version = selfRouteVersion
                stateLock.unlock()
            }
            sendSyncToAll(force: false)
        }
        pruneExpiredRoutes()
    }

    private func pruneExpiredRoutes() {
        let now = Date()
        let cutoff = now.addingTimeInterval(-90)
        var removedAny = false
        stateLock.lock()
        for (pid, route) in routes where pid != localPeerID {
            let directlyConnected = links[pid] != nil
            let reachableViaRelay: Bool = {
                if let hop = nextHopTable[pid]?.nextHop, links[hop] != nil {
                    return true
                }
                return false
            }()
            if directlyConnected || reachableViaRelay {
                routes[pid]?.lastSeen = now
                continue
            }
            if route.lastSeen < cutoff {
                routes.removeValue(forKey: pid)
                peerAdjacency.removeValue(forKey: pid)
                for linkID in announcedPeers.keys {
                    announcedPeers[linkID]?.remove(pid)
                }
                removedAny = true
            }
        }
        stateLock.unlock()
        if removedAny {
            rebuildNextHopTable()
            routesChanged?()
        }
    }

    // MARK: - NAT / P2P

    func startNATDetection() {
        guard let configuration = configurationSnapshot else {
            log("未配置 STUN 服务器，跳过 NAT 类型探测（打洞将不可用）")
            return
        }
        // 引擎层空配置回退内置默认集（官方 txt: 动态列表 + 固定项），不再静默跳过探测。
        let urls = configuration.stunServers.isEmpty
            ? NATDetector.officialUDPSTUNURLs
            : configuration.stunServers
        if configuration.stunServers.isEmpty {
            log("未配置 STUN 服务器，使用内置默认集：\(NATDetector.officialUDPSTUNURLs.joined(separator: ","))")
        }
        natTask?.cancel()
        natTask = Task { [weak self] in
            guard let self else { return }
            let servers = await NATDetector.resolveSTUNEndpoints(urls: urls)
            guard !servers.isEmpty else {
                self.log("STUN 服务器地址都无法解析：\(urls)")
                return
            }
            self.withStateLock {
                self.resolvedSTUNServersCache = servers
            }
            while !Task.isCancelled {
                do {
                    let socket = try UDPSocket(port: 0)
                    let detector = NATDetector(localPort: socket.localPort)
                    let result = await detector.detect(
                        socket: socket,
                        servers: Array(servers.prefix(3)),
                        extraServer: servers.count > 3 ? servers[3] : (servers.count > 2 ? servers[2] : nil)
                    )
                    socket.closeSocket()
                    guard !Task.isCancelled else { return }
                    self.applyNATResult(result)
                    await self.detectTCPNATType()
                    let v6URLs = configuration.stunServersV6.isEmpty
                        ? NATDetector.officialUDPV6STUNURLs
                        : configuration.stunServersV6
                    if let mapped6 = await NATDetector.discoverPublicIPv6(urls: v6URLs) {
                        self.withStateLock { self.publicIPv6 = mapped6 }
                        self.log("STUN v6 公网 IPv6：\(mapped6)")
                    }
                } catch {
                    // NAT 探测不可达只影响打洞能力，中继转发不受影响：信息级。
                    self.log(.info, "NAT 探测未完成：\(error.localizedDescription)")
                }
                try? await Task.sleep(nanoseconds: 600_000_000_000)
            }
        }
    }

    /// TCP NAT 粗分类探测（同本地端口连打多台 TCP STUN 服务器比较映射端口）。
    private func detectTCPNATType() async {
        guard let bound = ETTCPHolePunch.bindReusableLocalPort() else { return }
        let localPort = bound.port
        close(bound.fd)
        let mapped = await withCheckedContinuation { (continuation: CheckedContinuation<[TransportEndpoint], Never>) in
            DispatchQueue.global().async {
                continuation.resume(returning: ETTCPHolePunch.discoverTCPMappedEndpoints(
                    localPort: localPort,
                    servers: NATDetector.officialTCPSTUNServers
                ))
            }
        }
        guard !Task.isCancelled else { return }
        let type = NATDetector.tcpNATType(
            mappedEndpoints: mapped,
            localPort: localPort,
            localIPv4: NATDetector.localIPv4()
        )
        setMyTCPNATType(type)
        log("TCP NAT 探测完成 type=\(type.label) mapped=\(mapped.map(\.description).joined(separator: ","))")
    }

    private func applyNATResult(_ result: NATDetectionResult) {
        stateLock.lock()
        natInfo = result
        selfRouteVersion &+= 1
        routes[localPeerID]?.udpNATType = UInt32(result.type.rawValue)
        routes[localPeerID]?.version = selfRouteVersion
        stateLock.unlock()
        log(
            "NAT 探测完成 type=\(result.type.label) mapped="
                + (result.mappedEndpoints.map(\.description).joined(separator: ","))
                + " publicIPs=\(result.publicIPs.joined(separator: ","))"
        )
        sendSyncToAll(force: true)
    }

    /// 自己的 UDP NAT 类型；未探测时与官方一样按 Unknown 处理。
    var myNATType: UdpNATType { natInfo?.type ?? .unknown }

    /// 路由表里该 peer 通告的 UDP NAT 类型。
    func natType(for peerID: UInt32) -> UdpNATType {
        stateLock.lock()
        defer { stateLock.unlock() }
        guard let raw = routes[peerID]?.udpNATType, raw != 0 else { return .unknown }
        return UdpNATType(rawValue: UInt8(truncatingIfNeeded: raw)) ?? .unknown
    }

    func hasDirectLink(_ peerID: UInt32) -> Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        return links[peerID] != nil
    }

    func directPeerIDs() -> [UInt32] {
        stateLock.lock()
        defer { stateLock.unlock() }
        return Array(links.keys)
    }

    func peerLatencyMs(_ peerID: UInt32) -> Int32 {
        stateLock.lock()
        defer { stateLock.unlock() }
        guard let link = links[peerID] else { return 0 }
        return Int32(max(1, link.latencyMicroseconds / 1000))
    }

    /// 所有已知 peer（不含自己）的路由类型快照，供打洞逻辑使用。
    func routedPeers() -> [(peerID: UInt32, natType: UdpNATType)] {
        stateLock.lock()
        defer { stateLock.unlock() }
        return routes.values
            .filter { $0.peerID != localPeerID && $0.version > 0 && !$0.isPublicServer }
            .map { ($0.peerID, UdpNATType(rawValue: UInt8(truncatingIfNeeded: $0.udpNATType)) ?? .unknown) }
    }

    func addDirectLink(_ link: ETPeerLink) {
        addLink(link)
    }

    /// 当前通过 UPnP/NAT-PMP 活跃的 UDP 外部映射地址（供打洞优先复用）。
    var activeUDPMappedEndpoint: TransportEndpoint? {
        withStateLock {
            guard let first = dynamicPortMappings.first(where: { $0.proto.lowercased() == "udp" }) else {
                return nil
            }
            return TransportEndpoint(scheme: "udp", host: first.publicIP, port: first.externalPort)
        }
    }

    var configuredMappedListeners: [String] {
        let configured = configurationSnapshot?.mappedListeners ?? []
        let dynamic = withStateLock { dynamicPortMappings.map(\.listenerURL) }
        var seen = Set<String>()
        var result: [String] = []
        for item in configured + dynamic where !item.isEmpty {
            if seen.insert(item).inserted {
                result.append(item)
            }
        }
        return result
    }

    /// 异步尝试为活跃 UDP/TCP 监听端口建立 NAT-PMP / UPnP IGD 映射，每 30 分钟续期。
    func startPortMapping() {
        let targets: [(proto: String, port: UInt16)] = withStateLock {
            var list: [(String, UInt16)] = []
            for l in udpListeners where l.localPort > 0 {
                list.append(("udp", l.localPort))
            }
            for s in listenerSockets where s.localPort > 0 {
                list.append(("tcp", s.localPort))
            }
            return list
        }
        guard !targets.isEmpty else { return }
        portMappingTask?.cancel()
        portMappingTask = Task { [weak self] in
            while !Task.isCancelled {
                guard let self else { return }
                var refreshed: [NATPortMappingResult] = []
                for target in targets {
                    guard !Task.isCancelled else { return }
                    if let mapped = await NATPortMapper.mapPort(
                        proto: target.proto,
                        internalPort: target.port,
                        lifetime: 3600
                    ) {
                        refreshed.append(mapped)
                    }
                }
                guard !Task.isCancelled else { return }
                let newlyAdded: [NATPortMappingResult] = self.withStateLock {
                    let prevURLs = Set(self.dynamicPortMappings.map(\.listenerURL))
                    self.dynamicPortMappings = refreshed
                    return refreshed.filter { !prevURLs.contains($0.listenerURL) }
                }
                for item in newlyAdded {
                    self.log("UPnP/NAT-PMP 映射成功 \(item.listenerURL) (\(item.source))")
                }
                try? await Task.sleep(nanoseconds: 1_800_000_000_000)
            }
        }
    }

    func udpListenerPorts() -> [UInt16] {
        stateLock.lock()
        defer { stateLock.unlock() }
        return udpListeners.map(\.localPort)
    }

    func configuredSTUNServers() -> [TransportEndpoint] {
        stateLock.lock()
        let cached = resolvedSTUNServersCache
        stateLock.unlock()
        if !cached.isEmpty { return cached }
        let configured = configurationSnapshot?.stunServers ?? []
        let urls = configured.isEmpty ? NATDetector.officialUDPSTUNURLs : configured
        return urls.compactMap { NATDetector.parseSTUNServerString($0) }
    }

    /// TCP 打洞发现专用服务器集（官方 `DEFAULT_TCP_STUN_SERVERS`）。
    func tcpSTUNServers() -> [TransportEndpoint] {
        NATDetector.officialTCPSTUNServers
    }

    func listenerURLs() -> [String] {
        stateLock.lock()
        defer { stateLock.unlock() }
        return runningListenerURLs
    }

    /// 对称打洞的 (round, portIndex) 持久化读取（官方 mod.rs 外层循环持有这两个值）。
    func symPunchState(for peerID: UInt32) -> (round: UInt32, portIndex: UInt32) {
        stateLock.lock()
        defer { stateLock.unlock() }
        if let state = p2pStates[peerID], state.symStateInitialized {
            return (state.symRound, state.symPortIndex)
        }
        return (0, UInt32.random(in: 0..<65535))
    }

    /// 一轮对称打洞失败后更新：nextPortIndex 缺失（RPC 失败）按官方随机重置并初始化。
    func updateSymPunchState(peerID: UInt32, nextPortIndex: UInt32?, roundIncremented: Bool) {
        stateLock.lock()
        var state = p2pStates[peerID] ?? P2PState()
        state.symPortIndex = nextPortIndex ?? UInt32.random(in: 0..<65535)
        if roundIncremented {
            state.symRound &+= 1
        }
        state.symStateInitialized = true
        p2pStates[peerID] = state
        stateLock.unlock()
    }

    func configureP2PBackoff(peerID: UInt32, delay: TimeInterval, error: String) {
        stateLock.lock()
        var state = p2pStates[peerID] ?? P2PState()
        state.inFlight = false
        state.backoffIndex += 1
        state.nextAttempt = Date().addingTimeInterval(delay)
        state.lastError = error
        p2pStates[peerID] = state
        stateLock.unlock()
    }

    private func scheduleP2P() {
        guard let configuration = configurationSnapshot, !configuration.disableP2P else { return }
        stateLock.lock()
        let now = Date()
        let inFlightCount = p2pStates.values.filter { $0.inFlight }.count
        var budget = max(0, Self.maxConcurrentP2PAttempts - inFlightCount)
        var targets: [UInt32] = []
        for route in routes.values where route.peerID != localPeerID && route.version > 0 && !route.isPublicServer {
            guard budget > 0 else { break }
            if links[route.peerID] != nil { continue }
            if let state = p2pStates[route.peerID], state.inFlight || state.nextAttempt > now {
                continue
            }
            var state = p2pStates[route.peerID] ?? P2PState()
            state.inFlight = true
            p2pStates[route.peerID] = state
            targets.append(route.peerID)
            budget -= 1
        }
        stateLock.unlock()
        for peerID in targets {
            Task { [weak self] in
                await self?.attemptP2P(peerID: peerID)
            }
        }
    }

    /// 异步代码不能直接调用 `NSLock.lock()`（Swift 6 标注）；统一走同步包装。
    private func withStateLock<T>(_ body: () -> T) -> T {
        stateLock.lock()
        defer { stateLock.unlock() }
        return body()
    }

    private func attemptP2P(peerID: UInt32) async {
        ETMetrics.p2pAttemptStarted()
        defer { ETMetrics.p2pAttemptFinished() }
        log("P2P：尝试与 peer=\(peerID) 建立直连（当前经 relay）")
        let snapshot = configurationSnapshot
        let canPunchUDP = snapshot.map { !$0.disableUDPHolePunching } ?? false
        let canPunchTCP = snapshot.map { !$0.disableTCPHolePunching } ?? false

        // 并发竞速：DirectConnector（固定监听/内网直连）与 UDPHolePunch 独立并发，
        // 打洞延后 0.8s 起跑以优先让同局域网直连胜出；任一方建连成功即取消另一方并
        // 立刻返回（不用 task group，避免被同步阻塞的败者拨号拖到其超时）。
        let connectedInRace = await withCheckedContinuation { (continuation: CheckedContinuation<Bool, Never>) in
            let gate = ETP2PRaceGate(continuation: continuation, expected: canPunchUDP ? 2 : 1)
            let directTask = Task {
                let ok = await ETDirectConnector.attempt(engine: self, peerID: peerID)
                if ok || self.hasDirectLink(peerID) {
                    gate.claimWin()
                } else {
                    gate.failOne()
                }
            }
            gate.add(directTask)
            if canPunchUDP {
                let punchTask = Task {
                    try? await Task.sleep(nanoseconds: 800_000_000)
                    guard !Task.isCancelled, !self.hasDirectLink(peerID) else {
                        gate.failOne()
                        return
                    }
                    let ok = await ETUDPHolePunchClient.attempt(engine: self, peerID: peerID)
                    if ok || self.hasDirectLink(peerID) {
                        gate.claimWin()
                    } else {
                        gate.failOne()
                    }
                }
                gate.add(punchTask)
            }
        }

        var punched = connectedInRace
        if !connectedInRace && !hasDirectLink(peerID) && canPunchTCP {
            punched = await ETTCPHolePunchClient.attempt(engine: self, peerID: peerID)
        }
        let connected = withStateLock { links[peerID] != nil }
        if connected {
            ETMetrics.p2pSucceeded()
            log("P2P：peer=\(peerID) 已切到直连（cost=1，后续数据不再经 relay）")
            return
        }
        ETMetrics.p2pFailed()
        let backoff: [TimeInterval] = [5, 15, 30, 60, 120]
        let index = withStateLock {
            min(p2pStates[peerID]?.backoffIndex ?? 0, backoff.count - 1)
        }
        let delay = backoff[index]
        configureP2PBackoff(
            peerID: peerID,
            delay: delay,
            error: connectedInRace || punched ? "直连未完成" : "直连与打洞均失败"
        )
        // 打洞未成已回退中继转发（中继链路可用是进本路径的前提），属正常
        // 降级：显式信息级，避免文案中的「失败」二字被 inferredLevel 升格为错误。
        log(.info,
            "P2P：peer=\(peerID) 直连/\(punched ? "打洞成功但链路未建立" : "打洞失败")，"
                + "回退中继转发；\(Int(delay))s 后重试"
        )
    }

    // MARK: - 日志/工具

    func log(_ message: String) {
        Diag.log("easytier", message)
        appendEvent(message)
    }

    /// 显式级别版：正常降级路径（如 P2P 打洞未成、回退中继）用信息级，
    /// 绕开 inferredLevel 对文案关键字的错误升格；events 回显不变。
    func log(_ level: Diag.Level, _ message: String) {
        Diag.log(level, "easytier", message)
        appendEvent(message)
    }

    private func appendEvent(_ message: String) {
        stateLock.lock()
        events.append(message)
        if events.count > 100 {
            events.removeFirst(events.count - 100)
        }
        stateLock.unlock()
    }

    private static func sanitizeHostname(_ value: String) -> String {
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return "spoter" }
        return trimmed.replacingOccurrences(of: " ", with: "-").lowercased()
    }

    private static func defaultIPv4(seed: String, deviceSeed: Data) -> String {
        var hash: UInt32 = 2166136261
        for byte in seed.utf8 {
            hash ^= UInt32(byte)
            hash = hash &* 16777619
        }
        for byte in deviceSeed {
            hash ^= UInt32(byte)
            hash = hash &* 16777619
        }
        let third = UInt8((hash >> 16) & 0xFF)
        let fourth = UInt8((hash >> 8) & 0xFF) | 1
        return "10.144.\(third).\(fourth)"
    }

    private static func isIPv4(_ value: String) -> Bool {
        let parts = value.split(separator: ".")
        guard parts.count == 4 else { return false }
        return parts.allSatisfy { part in
            guard let number = Int(part), (0...255).contains(number) else { return false }
            return true
        }
    }

    static func ipv4Value(_ address: String) -> UInt32? {
        let parts = address.split(separator: ".")
        guard parts.count == 4 else { return nil }
        var value: UInt32 = 0
        for part in parts {
            guard let number = UInt32(part), number <= 255 else { return nil }
            value = (value << 8) | number
        }
        return value
    }

    static func ipv4String(_ value: UInt32) -> String {
        "\((value >> 24) & 0xFF).\((value >> 16) & 0xFF).\((value >> 8) & 0xFF).\(value & 0xFF)"
    }

    /// IPv6 包目的地址（偏移 24..<40）；返回规范化字符串。
    static func ipv6Destination(_ data: Data) -> String? {
        guard data.count >= 40 else { return nil }
        let base = data.startIndex
        let bytes = (0..<16).map { data[base + 24 + $0] }
        return ETIPv6.string(bytes: bytes)
    }

    private static func normalizedCIDR(_ raw: String) -> String? {
        let text = raw.trimmingCharacters(in: .whitespaces)
        guard !text.isEmpty else { return nil }
        if text.contains("/") { return text }
        if text.contains(":") { return "\(text)/128" }
        return "\(text)/32"
    }

    struct ETEndpoint {
        var scheme: String
        var host: String
        var port: UInt16
        /// WebSocket 的 Upgrade 路径；其它传输忽略。
        var path: String
    }

    /// 监听 URL 格式化：IPv6 host 必须加方括号（否则 `udp://::1:11010` 无法再解析）。
    static func listenerURL(scheme: String, host: String, port: UInt16) -> String {
        let displayHost = host.contains(":") ? "[\(host)]" : host
        return "\(scheme)://\(displayHost):\(port)"
    }

    private static func parseEndpoint(
        _ raw: String,
        defaultScheme: String,
        allowZeroPort: Bool = false
    ) -> ETEndpoint? {
        var text = raw.trimmingCharacters(in: .whitespaces)
        if !text.contains("://") {
            text = "\(defaultScheme)://\(text)"
        }
        let minPort = allowZeroPort ? 0 : 1
        guard let url = URL(string: text),
              let scheme = url.scheme?.lowercased(),
              let host = url.host,
              let port = url.port,
              (minPort...65535).contains(port) else {
            return nil
        }
        return ETEndpoint(
            scheme: scheme,
            host: host,
            port: UInt16(port),
            path: url.path.isEmpty ? "/" : url.path
        )
    }

    private static func cidr(_ cidr: String, contains address: String) -> Bool {
        let parts = cidr.split(separator: "/", maxSplits: 1).map(String.init)
        guard let network = parts.first.flatMap(ipv4Value),
              let target = ipv4Value(address) else { return false }
        let length = parts.count == 2 ? Int(parts[1]) ?? 32 : 32
        guard (0...32).contains(length) else { return false }
        if length == 0 { return true }
        let mask: UInt32 = 0xFFFF_FFFF << (32 - UInt32(length))
        return (network & mask) == (target & mask)
    }
}

// MARK: - ET1: OSPF Dijkstra / Latency-First 路由图算法

enum ETRouteGraph {
    static let avoidRelayCost: Int = Int(Int32.max)

    struct NextHopEntry: Equatable {
        let nextHop: UInt32
        let pathLen: Int
        let pathLatencyMs: Int32
    }

    /// 对齐官方 `peer_ospf_route.rs`：
    /// - `latencyFirst == true`：单次 Dijkstra 按延迟边权选最优路径。
    /// - `latencyFirst == false`（默认最少跳数）：先求最短跳数子图，再在子图上按延迟选路。
    /// - 经由 `avoidRelayPeers` 中转的边叠加 `avoidRelayCost` 惩罚（仅作兜底）。
    static func computeNextHops(
        localPeerID: UInt32,
        adjacency: [UInt32: Set<UInt32>],
        avoidRelayPeers: Set<UInt32> = [],
        latencyMs: (UInt32, UInt32) -> Int32? = { _, _ in nil },
        latencyFirst: Bool = false
    ) -> [UInt32: NextHopEntry] {
        var nodes = Set<UInt32>([localPeerID])
        for (u, nbrs) in adjacency {
            nodes.insert(u)
            nodes.formUnion(nbrs)
        }
        guard nodes.count > 1 else { return [:] }

        func edgeLatencyWeight(_ u: UInt32, _ v: UInt32) -> Int {
            let base = max(1, Int(latencyMs(u, v) ?? 500))
            if u != localPeerID && avoidRelayPeers.contains(u) {
                return avoidRelayCost &+ base
            }
            return base
        }

        func hopWeight(_ u: UInt32, _ v: UInt32) -> Int {
            if u != localPeerID && avoidRelayPeers.contains(u) {
                return avoidRelayCost &+ 1
            }
            return 1
        }

        func runDijkstra(
            allowedEdge: ((UInt32, UInt32) -> Bool)?,
            weight: (UInt32, UInt32) -> Int
        ) -> (dist: [UInt32: Int], firstHop: [UInt32: UInt32], hops: [UInt32: Int]) {
            var dist: [UInt32: Int] = [localPeerID: 0]
            var firstHop: [UInt32: UInt32] = [:]
            var hops: [UInt32: Int] = [localPeerID: 0]
            var visited: Set<UInt32> = []

            while visited.count < nodes.count {
                var uOpt: UInt32?
                var bestD = Int.max
                for (n, d) in dist where !visited.contains(n) {
                    if d < bestD || (d == bestD && (uOpt == nil || n < uOpt!)) {
                        bestD = d
                        uOpt = n
                    }
                }
                guard let u = uOpt else { break }
                visited.insert(u)

                let nbrs = (adjacency[u] ?? []).sorted()
                for v in nbrs where v != u {
                    if let allowedEdge, !allowedEdge(u, v) { continue }
                    let w = weight(u, v)
                    let nd = bestD.addingReportingOverflow(w).partialValue
                    let curD = dist[v] ?? Int.max
                    if nd < curD {
                        dist[v] = nd
                        firstHop[v] = (u == localPeerID) ? v : firstHop[u]
                        hops[v] = (hops[u] ?? 0) + 1
                    }
                }
            }
            return (dist, firstHop, hops)
        }

        let finalResult: (dist: [UInt32: Int], firstHop: [UInt32: UInt32], hops: [UInt32: Int])
        if latencyFirst {
            finalResult = runDijkstra(allowedEdge: nil, weight: edgeLatencyWeight)
        } else {
            let hopResult = runDijkstra(allowedEdge: nil, weight: hopWeight)
            finalResult = runDijkstra(
                allowedEdge: { u, v in
                    guard let du = hopResult.dist[u], let dv = hopResult.dist[v] else { return false }
                    return du.addingReportingOverflow(hopWeight(u, v)).partialValue == dv
                },
                weight: edgeLatencyWeight
            )
        }

        var out: [UInt32: NextHopEntry] = [:]
        for (dst, hop) in finalResult.firstHop where dst != localPeerID {
            let cost = finalResult.dist[dst] ?? 0
            let len = finalResult.hops[dst] ?? 1
            let lat = Int32(clamping: cost % avoidRelayCost)
            out[dst] = NextHopEntry(nextHop: hop, pathLen: len, pathLatencyMs: lat)
        }
        return out
    }
}

// MARK: - ET3: DHCP 动态 IPv4 分配与冲突避让

enum ETDHCPAllocator {
    static let defaultSubnetBase: UInt32 = 0x0A7E_7E00 // 10.126.126.0
    static let defaultPrefixLength: Int = 24

    static func resolveIP(
        localPeerID: UInt32,
        currentIP: String?,
        currentPrefixLength: Int,
        peerIPs: [(peerID: UInt32, ip: String, prefixLength: Int)]
    ) -> (ip: String, prefixLength: Int)? {
        guard !peerIPs.isEmpty else { return nil }

        let sortedPeers = peerIPs.sorted { $0.peerID < $1.peerID }
        var targetNet = defaultSubnetBase
        var targetPrefix = defaultPrefixLength
        var foundPeerSubnet = false

        for peer in sortedPeers {
            if let v = ETIPv4.value(peer.ip), (1...30).contains(peer.prefixLength) {
                let mask: UInt32 = 0xFFFF_FFFF << (32 - UInt32(peer.prefixLength))
                targetNet = v & mask
                targetPrefix = peer.prefixLength
                foundPeerSubnet = true
                break
            }
        }
        if !foundPeerSubnet {
            targetNet = defaultSubnetBase
            targetPrefix = defaultPrefixLength
        }

        let mask: UInt32 = 0xFFFF_FFFF << (32 - UInt32(targetPrefix))
        let broadcast = targetNet | ~mask
        var used = Set<UInt32>()
        var lowerPeerConflicts = false
        let currentVal = currentIP.flatMap(ETIPv4.value)

        for peer in sortedPeers {
            guard let v = ETIPv4.value(peer.ip) else { continue }
            used.insert(v)
            if let cur = currentVal, v == cur, peer.peerID < localPeerID {
                lowerPeerConflicts = true
            }
        }

        if let cur = currentVal,
           currentPrefixLength == targetPrefix,
           (cur & mask) == targetNet,
           cur > targetNet,
           cur < broadcast,
           !used.contains(cur),
           !lowerPeerConflicts {
            return (ETIPv4.string(cur), targetPrefix)
        }

        var candidate = targetNet &+ 1
        while candidate < broadcast {
            if !used.contains(candidate) {
                return (ETIPv4.string(candidate), targetPrefix)
            }
            candidate &+= 1
        }
        return nil
    }
}
