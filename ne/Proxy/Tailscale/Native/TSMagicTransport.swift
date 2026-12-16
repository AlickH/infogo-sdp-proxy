import Darwin
import Foundation
import Network
import SystemConfiguration

/// Tailscale 后台链路计数（线程安全）。供 `Diag` 周期采样，不参与协议逻辑。
enum TSMetrics {
    private static let lock = NSLock()
    nonisolated(unsafe) private static var registered = false
    nonisolated(unsafe) private static var activeDERP = 0
    nonisolated(unsafe) private static var reconnectTotal = 0
    nonisolated(unsafe) private static var pendingReconnect = 0
    nonisolated(unsafe) private static var consecutiveFailures = 0

    static func register() {
        lock.lock()
        let already = registered
        registered = true
        lock.unlock()
        guard !already else { return }
        Diag.registerLinkMetricsSource("tailscale") { TSMetrics.snapshot() }
    }

    static func derpClientStarted() {
        lock.lock(); activeDERP += 1; lock.unlock()
    }

    static func derpDisconnected(scheduledRetry: Bool, failures: Int) {
        lock.lock()
        activeDERP = max(0, activeDERP - 1)
        reconnectTotal += 1
        consecutiveFailures = failures
        if scheduledRetry { pendingReconnect += 1 }
        lock.unlock()
    }

    static func reconnectDelayElapsed() {
        lock.lock(); pendingReconnect = max(0, pendingReconnect - 1); lock.unlock()
    }

    static func pendingReconnectsCancelled(_ count: Int) {
        guard count > 0 else { return }
        lock.lock(); pendingReconnect = max(0, pendingReconnect - count); lock.unlock()
    }

    static func derpReady() {
        lock.lock(); consecutiveFailures = 0; lock.unlock()
    }

    static func controlReconnect() {
        lock.lock(); reconnectTotal += 1; lock.unlock()
    }

    static func transportStopped(activeClients: Int, pendingReconnects: Int) {
        lock.lock()
        activeDERP = max(0, activeDERP - activeClients)
        pendingReconnect = max(0, pendingReconnect - pendingReconnects)
        lock.unlock()
    }

    static func snapshot() -> ProtocolLinkMetrics {
        lock.lock(); defer { lock.unlock() }
        return ProtocolLinkMetrics(activeConnections: activeDERP,
                                   reconnectCount: reconnectTotal,
                                   inFlight: pendingReconnect,
                                   consecutiveFailures: consecutiveFailures)
    }
}

/// Tailscale Magicsock 传输层（实现 `WGTransport` 协议，直接挂载在 `NativeWGDevice` 上）。
final class TSMagicTransport: WGTransport, @unchecked Sendable {
    static let discoMagic = Data([0x54, 0x53, 0xF0, 0x9F, 0x92, 0xAC])
    private static let discoPing: UInt8 = 0x01
    private static let discoPong: UInt8 = 0x02
    private static let discoCallMeMaybe: UInt8 = 0x03
    // 对齐 disco/disco.go 的 TypeBindUDPRelayEndpoint* / CallMeMaybeVia /
    // TypeAllocateUDPRelayEndpointRequest|Response。
    private static let discoBindUDPRelayEndpoint: UInt8 = 0x04
    private static let discoBindUDPRelayEndpointChallenge: UInt8 = 0x05
    private static let discoBindUDPRelayEndpointAnswer: UInt8 = 0x06
    private static let discoCallMeMaybeVia: UInt8 = 0x07
    private static let discoAllocateUDPRelayEndpointRequest: UInt8 = 0x08
    private static let discoAllocateUDPRelayEndpointResponse: UInt8 = 0x09
    // Geneve（net/packet/geneve.go）：protocol 字段区分 disco 控制报文与 WG 数据。
    private static let geneveProtoDisco: UInt16 = 0x7A11
    private static let geneveProtoWireGuard: UInt16 = 0x7A12

    struct PeerPathInfo: Sendable {
        let nodePublicKey: Data
        let discoPublicKey: Data?
        let homeDERP: Int
        let candidateEndpoints: [WGEndpoint]
    }

    struct PeerPathState: Sendable {
        var directEndpoint: WGEndpoint?
        var directLastPong: Date = .distantPast
        var directRTT: TimeInterval?
        var lastProbeSentAt: Date = .distantPast
        var isDirect: Bool { directEndpoint != nil && Date().timeIntervalSince(directLastPong) < 45 }
    }

    private struct STUNProbe {
        let regionID: Int
        let sentAt: Date
    }

    private struct DiscoPingProbe {
        let nodeKey: Data
        let endpoint: WGEndpoint
        let sentAt: Date
    }

    /// 对齐 disco.UDPRelayEndpoint（mirrors udprelay ServerEndpoint）。
    /// 生命周期为 TimeInterval 秒（线上为纳秒整数字段）。
    struct UDPRelayEndpointInfo: Sendable {
        var serverDisco: Data
        var clientDisco: [Data]
        var lamportID: UInt64
        var vni: UInt32
        var bindLifetime: TimeInterval
        var steadyLifetime: TimeInterval
        var addrPorts: [WGEndpoint]
    }

    /// UDP relay 绑定握手在途状态（client 角色，对齐 relaymanager 的
    /// BindSent → AnswerSent 两态；服务端角色未实现）。
    private struct RelayHandshakeWork: Sendable {
        var peerNodeKey: Data
        var remoteDisco: Data
        var endpoint: UDPRelayEndpointInfo
        var generation: UInt32
        var answerSent: Bool = false
        var sentPings: [Data: Date] = [:]
        var startedAt: Date = Date()
    }

    private struct RelayPathState: Sendable {
        var endpoint: UDPRelayEndpointInfo
        var addrPort: WGEndpoint
        var readyAt: Date
    }

    private struct PendingRelayAlloc: Sendable {
        var generation: UInt32
        var serverNodeKey: Data
        var remoteNodeKey: Data
        var remoteDisco: Data
        var sentAt: Date
    }

    private let nodeKey: WGCrypto.KeyPair
    private let discoKey: WGCrypto.KeyPair
    private let lock = NSLock()

    var onEndpointsChanged: (@Sendable ([String], Int) -> Void)?
    var onHomeDERPChanged: (@Sendable (Int) -> Void)?

    private var derpOnly: Bool
    private var derpMap: TSControlTypes.DERPMap?
    private var homeRegionID: Int = 0
    private var derpClients: [Int: TSDERPClient] = [:]
    // DERP 重连的独立退避状态（每个 region 一条重连链）。
    private var derpReconnectAttempts: [Int: Int] = [:]
    private var derpRetryAfter: [Int: Date] = [:]
    private var derpReconnectGenerations: [Int: UInt64] = [:]
    private var derpReconnectGeneration: UInt64 = 0
    private static let maxDERPClients = 16
    private static let derpReconnectBaseDelay: TimeInterval = 2
    private static let derpReconnectMaxDelay: TimeInterval = 60
    private static let derpReconnectMaxExponent = 6
    private let queue = DispatchQueue(label: "com.alick.flame.ts.magic", qos: .utility)
    private let natpmpQueue = DispatchQueue(label: "com.alick.flame.ts.natpmp", qos: .utility)

    private var peersByNodeKey: [Data: PeerPathInfo] = [:]
    private var peersByDiscoKey: [Data: PeerPathInfo] = [:]
    private var nodeKeyByHex: [String: Data] = [:]
    private var pathStates: [Data: PeerPathState] = [:]
    private var sharedDiscoKeys: [Data: Data] = [:]
    private var pendingDiscoPings: [Data: DiscoPingProbe] = [:]
    private var lastInitiation: [Data: (datagram: Data, sentAt: Date)] = [:]
    private var lastCallMeMaybeSentAt: [Data: Date] = [:]
    // UDP relay（peer relay server）client 状态：分配在途以
    // "serverNodeKeyHex:remoteNodeKeyHex" 为键，握手以
    // "serverDiscoHex:vni" 为键（对齐官方 serverDiscoVNI）。
    private var pendingRelayAllocs: [String: PendingRelayAlloc] = [:]
    private var relayHandshakes: [String: RelayHandshakeWork] = [:]
    private var relayPaths: [Data: RelayPathState] = [:]
    private var relaySharedKeys: [Data: Data] = [:]
    private var lastRelayDiscoveryAt: [Data: Date] = [:]
    private var relayAllocGeneration: UInt32 = 0
    private var relayHandshakeGeneration: UInt32 = 0

    private let udpTransport = WGUDPTransport(listenPort: 0)
    private var wgReceiveHandler: (@Sendable (Data, WGEndpoint) -> Void)?
    private var localEndpoints: [String] = []
    private var stunPublicEndpoints: Set<String> = []
    private var pendingSTUN: [Data: STUNProbe] = [:]
    private var regionRTTs: [Int: TimeInterval] = [:]
    private var stunTimer: DispatchSourceTimer?
    private var homeFallbackTimer: DispatchSourceTimer?
    private var pathMonitor: NWPathMonitor?
    private var sawInitialPath = false
    private var lastPhysicalPathKey = ""
    private var running = false

    init(nodeKey: WGCrypto.KeyPair, discoKey: WGCrypto.KeyPair, derpOnly: Bool = false) {
        self.nodeKey = nodeKey
        self.discoKey = discoKey
        self.derpOnly = derpOnly
    }

    deinit { stop() }

    var currentHomeRegion: Int {
        lock.lock(); defer { lock.unlock() }
        return homeRegionID
    }

    func setDERPOnly(_ enabled: Bool) {
        lock.lock()
        derpOnly = enabled
        if enabled {
            for k in pathStates.keys { pathStates[k]?.directEndpoint = nil }
        }
        lock.unlock()
    }

    func updateDERPMap(_ map: TSControlTypes.DERPMap, preferredRegionID: Int? = nil) {
        lock.lock()
        self.derpMap = map
        // 若旧 homeRegionID 已不在最新 DERPMap 中或不可用，则清空等待重新测速
        if homeRegionID > 0 {
            let existing = map.Regions?["\(homeRegionID)"]
            if existing == nil || existing?.canServeDERP != true || existing?.Avoid == true {
                homeRegionID = 0
            }
        }
        let chosen: Int
        if let pref = preferredRegionID, pref > 0, map.Regions?["\(pref)"]?.canServeDERP == true {
            chosen = pref
        } else if homeRegionID > 0 {
            chosen = homeRegionID
        } else if let bestByRTT = bestDERPRegionLocked(map: map)?.regionID {
            chosen = bestByRTT
        } else {
            // 尚未收到 STUN RTT 时不盲选 Region 1 (nyc)，先发起探测并设短兜底定时器
            chosen = 0
        }
        let changedHome = (chosen > 0 && chosen != self.homeRegionID)
        if chosen > 0 {
            self.homeRegionID = chosen
            if changedHome {
                clearDERPBackoffLocked(regionID: chosen)
            }
        }
        let isRunning = running
        let eps = localEndpoints
        let cb = onEndpointsChanged
        let homeCb = onHomeDERPChanged
        lock.unlock()

        if isRunning {
            probeSTUNAllRegions(map: map)
            if chosen > 0 {
                ensureDERPConnected(regionID: chosen, preferred: true)
                if changedHome {
                    cb?(eps, chosen)
                    homeCb?(chosen)
                }
            } else {
                scheduleHomeFallbackIfNeeded()
            }
        }
    }

    private func bestDERPRegionLocked(map: TSControlTypes.DERPMap) -> (regionID: Int, rtt: TimeInterval)? {
        guard let regions = map.Regions else { return nil }
        var best: (Int, TimeInterval)?
        for (rid, rtt) in regionRTTs {
            guard let reg = regions["\(rid)"], reg.canServeDERP, reg.Avoid != true else { continue }
            if best == nil || rtt < best!.1 {
                best = (rid, rtt)
            }
        }
        if let best { return best }
        for (rid, rtt) in regionRTTs {
            guard let reg = regions["\(rid)"], reg.canServeDERP else { continue }
            if best == nil || rtt < best!.1 {
                best = (rid, rtt)
            }
        }
        return best
    }

    private func scheduleHomeFallbackIfNeeded() {
        lock.lock()
        guard running, homeRegionID == 0, homeFallbackTimer == nil else {
            lock.unlock()
            return
        }
        let t = DispatchSource.makeTimerSource(queue: queue)
        homeFallbackTimer = t
        lock.unlock()

        t.schedule(deadline: .now() + 0.8)
        t.setEventHandler { [weak self] in
            guard let self else { return }
            self.lock.lock()
            let stillNoHome = self.running && self.homeRegionID == 0
            let map = self.derpMap
            self.lock.unlock()
            if stillNoHome, let map {
                // 0.8s 内 STUN 未返回时，自动启动基于物理网卡的 TCP 直连测速（绕过 utun，1 RTT 对齐官方 /derp/latency-check 思路）
                self.probeDERPTCPFallback(map: map)
            }
            // 再等待 1.5s，若 TCP 测速也未选出则执行最终兜底
            self.queue.asyncAfter(deadline: .now() + 1.5) { [weak self] in
                guard let self else { return }
                self.lock.lock()
                self.homeFallbackTimer?.cancel()
                self.homeFallbackTimer = nil
                guard self.running, self.homeRegionID == 0, let map = self.derpMap, let regions = map.Regions else {
                    self.lock.unlock()
                    return
                }
                let fallbackID: Int
                if let best = self.bestDERPRegionLocked(map: map)?.regionID {
                    fallbackID = best
                } else {
                    let usable = regions.values.filter { $0.canServeDERP && $0.Avoid != true }
                    let custom = usable.filter { $0.RegionID >= 900 }.sorted { $0.RegionID < $1.RegionID }
                    if let firstCustom = custom.first {
                        fallbackID = firstCustom.RegionID
                    } else if let firstUsable = usable.sorted(by: { $0.RegionID < $1.RegionID }).first {
                        fallbackID = firstUsable.RegionID
                    } else {
                        fallbackID = regions.values.map(\.RegionID).sorted().first ?? 1
                    }
                }
                self.homeRegionID = fallbackID
                let code = regions["\(fallbackID)"]?.RegionCode ?? "derp-\(fallbackID)"
                let eps = self.localEndpoints
                let cb = self.onEndpointsChanged
                let homeCb = self.onHomeDERPChanged
                self.lock.unlock()

                Diag.log("ts", "STUN/TCP 兜底选择 HomeDERP -> region=\(fallbackID)(\(code))")
                self.ensureDERPConnected(regionID: fallbackID, preferred: true)
                cb?(eps, fallbackID)
                homeCb?(fallbackID)
            }
        }
        t.resume()
    }

    func updatePeers(_ peers: [PeerPathInfo]) {
        lock.lock()
        let prevPeers = peersByNodeKey
        var activeNodeKeys = Set<Data>()
        var activeDiscoKeys = Set<Data>()
        peersByNodeKey.removeAll()
        peersByDiscoKey.removeAll()
        nodeKeyByHex.removeAll()
        for p in peers {
            activeNodeKeys.insert(p.nodePublicKey)
            peersByNodeKey[p.nodePublicKey] = p
            nodeKeyByHex[WGCrypto.hex(from: p.nodePublicKey)] = p.nodePublicKey
            // 对端 DiscoKey 轮换时重置直连状态，促使立即重新打洞
            if let old = prevPeers[p.nodePublicKey], old.discoPublicKey != p.discoPublicKey {
                pathStates.removeValue(forKey: p.nodePublicKey)
            }
            if let dk = p.discoPublicKey {
                activeDiscoKeys.insert(dk)
                peersByDiscoKey[dk] = p
                if sharedDiscoKeys[dk] == nil,
                   let sk = try? TSNaClBox.sharedKey(myPrivate: discoKey, peerPublic: dk) {
                    sharedDiscoKeys[dk] = sk
                }
            }
        }
        // 清理已移除对端的遗留状态，避免长期运行内存增长
        pathStates = pathStates.filter { activeNodeKeys.contains($0.key) }
        lastInitiation = lastInitiation.filter { activeNodeKeys.contains($0.key) }
        lastCallMeMaybeSentAt = lastCallMeMaybeSentAt.filter { activeNodeKeys.contains($0.key) }
        sharedDiscoKeys = sharedDiscoKeys.filter { activeDiscoKeys.contains($0.key) }
        relayPaths = relayPaths.filter { activeNodeKeys.contains($0.key) }
        pendingRelayAllocs = pendingRelayAllocs.filter {
            activeNodeKeys.contains($0.value.remoteNodeKey) && activeNodeKeys.contains($0.value.serverNodeKey)
        }
        relayHandshakes = relayHandshakes.filter { activeNodeKeys.contains($0.value.peerNodeKey) }
        lastRelayDiscoveryAt = lastRelayDiscoveryAt.filter { activeNodeKeys.contains($0.key) }
        let relayServerDiscos = Set(relayPaths.values.map(\.endpoint.serverDisco))
            .union(relayHandshakes.values.map(\.endpoint.serverDisco))
        relaySharedKeys = relaySharedKeys.filter {
            activeDiscoKeys.contains($0.key) || relayServerDiscos.contains($0.key)
        }
        lock.unlock()
    }

    func peerDirectStatus(nodeKey: Data) -> (direct: Bool, relayCode: String) {
        let details = peerPathDetails(nodeKey: nodeKey)
        return (details.direct, details.relayCode)
    }

    func peerPathDetails(nodeKey: Data) -> (direct: Bool, relayCode: String, endpoint: String?, rttMs: Int?) {
        lock.lock(); defer { lock.unlock() }
        let state = pathStates[nodeKey]
        let regionID = peersByNodeKey[nodeKey]?.homeDERP ?? homeRegionID
        let code = derpMap?.Regions?["\(regionID)"]?.RegionCode ?? (regionID > 0 ? "derp-\(regionID)" : "")
        let isDirect = state?.isDirect ?? false
        let ep = isDirect ? state?.directEndpoint?.description : nil
        let rttMs = (isDirect ? state?.directRTT : nil).map { Int($0 * 1000) }
        return (isDirect, code, ep, rttMs)
    }

    func start(onReceive: @escaping @Sendable (Data, WGEndpoint) -> Void) throws {
        lock.lock()
        self.wgReceiveHandler = onReceive
        self.running = true
        let home = homeRegionID
        let map = derpMap
        lock.unlock()

        try? udpTransport.start { [weak self] datagram, srcEP in
            self?.handleUDPDatagram(datagram, from: srcEP)
        }
        refreshLocalEndpoints()
        requestNATPMPMapping()

        TSMetrics.register()
        let t = DispatchSource.makeTimerSource(queue: queue)
        t.schedule(deadline: .now() + 20, repeating: 20)
        t.setEventHandler { [weak self] in
            guard let self else { return }
            self.udpTransport.rebindPhysicalInterface()
            self.refreshLocalEndpoints()
            self.renewActiveDirectPaths()
            self.lock.lock()
            let curMap = self.derpMap
            self.lock.unlock()
            if let curMap { self.probeSTUNAllRegions(map: curMap) }
        }
        lock.lock()
        stunTimer?.cancel()
        stunTimer = t
        sawInitialPath = false
        lastPhysicalPathKey = ""
        derpReconnectAttempts.removeAll()
        derpRetryAfter.removeAll()
        TSMetrics.pendingReconnectsCancelled(derpReconnectGenerations.count)
        derpReconnectGenerations.removeAll()
        lock.unlock()
        t.resume()

        let monitor = NWPathMonitor()
        monitor.pathUpdateHandler = { [weak self] path in
            guard let self else { return }
            let physIfs = path.availableInterfaces
                .map(\.name)
                .filter { !$0.hasPrefix("utun") && !$0.hasPrefix("lo") && !$0.hasPrefix("awdl") && !$0.hasPrefix("llw") }
                .sorted()
                .joined(separator: ",")
            let pathKey = "\(path.status)|\(PhysicalPath.shared.index)|\(physIfs)"
            self.lock.lock()
            let isFirst = !self.sawInitialPath
            self.sawInitialPath = true
            let changed = (pathKey != self.lastPhysicalPathKey)
            self.lastPhysicalPathKey = pathKey
            let curMap = self.derpMap
            let active = self.running
            if !isFirst && active && changed {
                self.stunPublicEndpoints.removeAll()
                self.regionRTTs.removeAll()
                self.derpReconnectAttempts.removeAll()
                self.derpRetryAfter.removeAll()
                TSMetrics.pendingReconnectsCancelled(self.derpReconnectGenerations.count)
                self.derpReconnectGenerations.removeAll()
            }
            let home = self.homeRegionID
            self.lock.unlock()
            guard !isFirst, active, changed else { return }
            self.udpTransport.rebindPhysicalInterface()
            self.udpTransport.clearResolvedCache()
            self.refreshLocalEndpoints(forceNotify: true)
            self.requestNATPMPMapping()
            if let curMap { self.probeSTUNAllRegions(map: curMap) }
            if home > 0 { self.ensureDERPConnected(regionID: home, preferred: true) }
        }
        lock.lock()
        pathMonitor?.cancel()
        pathMonitor = monitor
        lock.unlock()
        monitor.start(queue: queue)

        if home > 0 {
            ensureDERPConnected(regionID: home, preferred: true)
        }
        if let map {
            probeSTUNAllRegions(map: map)
        }
    }

    func send(_ datagram: Data, to endpoint: WGEndpoint) {
        let resolvedDstKey: Data?
        if case let .virtual(nodeKeyHex) = endpoint {
            lock.lock()
            let cached = nodeKeyByHex[nodeKeyHex]
            lock.unlock()
            if let cached {
                resolvedDstKey = cached
            } else if let raw = WGCrypto.data(fromHex: nodeKeyHex), raw.count == 32 {
                resolvedDstKey = raw
            } else {
                resolvedDstKey = nil
            }
        } else {
            resolvedDstKey = nil
        }

        guard let dstNodeKey = resolvedDstKey else {
            udpTransport.send(datagram, to: endpoint)
            return
        }

        let now = Date()
        let isHandshakeInit = (datagram.count == WGConstants.initiationSize || datagram.count == WGConstants.hybridInitiationSize)
            && (datagram.readLE32(at: 0) & WGConstants.messageTypeMask) == WGConstants.msgInitiation
        lock.lock()
        let onlyDERP = derpOnly
        let pState = pathStates[dstNodeKey]
        let info = peersByNodeKey[dstNodeKey]
        let home = homeRegionID
        if isHandshakeInit {
            // 缓存最近一次在途 WG Handshake Initiation（兼容 148B 标准握手与 1348B 后量子混合握手），
            // DERP 就绪或切入直连时立即重发，消除冷启动 5s 握手冷却。
            lastInitiation[dstNodeKey] = (datagram, now)
        }
        let shouldRenewDirect = !onlyDERP
            && (pState?.isDirect == true)
            && pState?.directEndpoint != nil
            && now.timeIntervalSince(pState?.directLastPong ?? .distantPast) >= 15
            && now.timeIntervalSince(pState?.lastProbeSentAt ?? .distantPast) >= 5
        if shouldRenewDirect {
            pathStates[dstNodeKey]?.lastProbeSentAt = now
        }
        lock.unlock()

        let targetRegion = (info?.homeDERP ?? 0) > 0 ? info!.homeDERP : home
        if !onlyDERP, let state = pState, state.isDirect, let directEP = state.directEndpoint {
            udpTransport.send(datagram, to: directEP)
            // 对齐官方 magicsock：Handshake Initiation 同时经 DERP 双发，
            // 避免 NAT 映射失效或半开时卡在 30s 直连缓存窗口内无法重握。
            if isHandshakeInit, targetRegion > 0 {
                ensureDERPConnected(regionID: targetRegion, preferred: targetRegion == home)
                lock.lock()
                let client = derpClients[targetRegion]
                lock.unlock()
                client?.sendPacket(datagram, toNodeKey: dstNodeKey)
            }
            if shouldRenewDirect, let info, let discoPub = info.discoPublicKey {
                lock.lock()
                let shared = sharedDiscoKeys[discoPub]
                lock.unlock()
                if let shared, let (ping, txID) = buildDiscoPing(sharedKey: shared) {
                    lock.lock()
                    pendingDiscoPings[txID] = DiscoPingProbe(nodeKey: dstNodeKey, endpoint: directEP, sentAt: now)
                    lock.unlock()
                    udpTransport.send(ping, to: directEP)
                }
            }
            return
        }

        // UDP relay 路径就绪时经 Geneve 封装发往 relay server 的 AddrPort
        // （对齐官方 epAddr{ap, vni} 的发送形态）；过期即失效回落 DERP，
        // 不改变既有 DERP-only/直连路径行为。
        if !onlyDERP {
            lock.lock()
            let relay = relayPaths[dstNodeKey]
            lock.unlock()
            if let relay, now.timeIntervalSince(relay.readyAt) < relay.endpoint.steadyLifetime,
               let wrapped = wrapGeneve(datagram, protocol: Self.geneveProtoWireGuard, control: false, vni: relay.endpoint.vni) {
                udpTransport.send(wrapped, to: relay.addrPort)
                if isHandshakeInit, targetRegion > 0 {
                    ensureDERPConnected(regionID: targetRegion, preferred: targetRegion == home)
                    lock.lock()
                    let client = derpClients[targetRegion]
                    lock.unlock()
                    client?.sendPacket(datagram, toNodeKey: dstNodeKey)
                }
                return
            }
        }

        if targetRegion > 0 {
            ensureDERPConnected(regionID: targetRegion, preferred: targetRegion == home)
            lock.lock()
            let client = derpClients[targetRegion]
            lock.unlock()
            client?.sendPacket(datagram, toNodeKey: dstNodeKey)
        }

        if !onlyDERP, let info, let discoPub = info.discoPublicKey {
            let canProbe: Bool
            lock.lock()
            let lastProbe = pathStates[dstNodeKey]?.lastProbeSentAt ?? .distantPast
            if now.timeIntervalSince(lastProbe) >= 3 {
                var st = pathStates[dstNodeKey] ?? PeerPathState()
                st.lastProbeSentAt = now
                pathStates[dstNodeKey] = st
                canProbe = true
            } else {
                canProbe = false
            }
            lock.unlock()
            if canProbe {
                probeDirectPath(peer: info, discoPub: discoPub, targetRegion: targetRegion)
            }
        }
    }

    func stop() {
        lock.lock()
        running = false
        let t = stunTimer; stunTimer = nil
        let ft = homeFallbackTimer; homeFallbackTimer = nil
        let mon = pathMonitor; pathMonitor = nil
        let clients = Array(derpClients.values)
        derpClients.removeAll()
        let pendingReconnects = derpReconnectGenerations.count
        derpReconnectAttempts.removeAll()
        derpRetryAfter.removeAll()
        derpReconnectGenerations.removeAll()
        pendingSTUN.removeAll()
        pendingDiscoPings.removeAll()
        lastInitiation.removeAll()
        lastCallMeMaybeSentAt.removeAll()
        pendingRelayAllocs.removeAll()
        relayHandshakes.removeAll()
        relayPaths.removeAll()
        relaySharedKeys.removeAll()
        lastRelayDiscoveryAt.removeAll()
        wgReceiveHandler = nil
        lock.unlock()

        t?.cancel()
        ft?.cancel()
        mon?.cancel()
        udpTransport.stop()
        for c in clients { c.stop() }
        TSMetrics.transportStopped(activeClients: clients.count, pendingReconnects: pendingReconnects)
    }

    private func clearDERPBackoffLocked(regionID: Int) {
        derpReconnectAttempts.removeValue(forKey: regionID)
        derpRetryAfter.removeValue(forKey: regionID)
        if derpReconnectGenerations.removeValue(forKey: regionID) != nil {
            TSMetrics.pendingReconnectsCancelled(1)
        }
    }

    private func ensureDERPConnected(regionID: Int, preferred: Bool) {
        lock.lock()
        guard running else { lock.unlock(); return }
        if derpClients[regionID] != nil { lock.unlock(); return }
        // 退避期内热路径（send）不允许绕过等待直接重建连接，否则会形成重连风暴。
        if let retryAt = derpRetryAfter[regionID] {
            guard Date() >= retryAt else { lock.unlock(); return }
            derpRetryAfter.removeValue(forKey: regionID)
        }
        guard derpClients.count < Self.maxDERPClients else {
            lock.unlock()
            Diag.logRateLimited(.warning, "ts", key: "ts.derp.cap", window: 10,
                                "DERP 在途连接已达上限 \(Self.maxDERPClients)，跳过 region=\(regionID)")
            return
        }
        guard let region = derpMap?.Regions?["\(regionID)"],
              let node = region.Nodes?.first(where: { $0.STUNOnly != true }) else {
            lock.unlock()
            return
        }
        let client = TSDERPClient(
            regionID: regionID,
            host: node.HostName,
            dialHost: node.effectiveIPv4,
            port: node.effectiveDERPPort,
            certName: node.CertName,
            insecureForTests: node.InsecureForTests == true,
            nodeKey: nodeKey,
            preferred: preferred
        )
        derpClients[regionID] = client
        lock.unlock()
        TSMetrics.derpClientStarted()

        client.start(
            onReady: { [weak self] readyRegion in
                self?.handleDERPReady(regionID: readyRegion)
                self?.flushPendingInitiations(forRegion: readyRegion)
            },
            onPacket: { [weak self] srcNodeKey, payload in
                self?.handleDERPPacket(srcNodeKey: srcNodeKey, payload: payload, regionID: regionID)
            },
            onPeerGone: { [weak self] goneNodeKey in
                guard let self else { return }
                self.lock.lock()
                self.lastInitiation.removeValue(forKey: goneNodeKey)
                self.lock.unlock()
            },
            onDisconnect: { [weak self, weak client] error in
                guard let self, let client else { return }
                self.handleDERPDisconnect(regionID: regionID, client: client, error: error)
            }
        )
    }

    private func handleDERPReady(regionID: Int) {
        lock.lock()
        let hadPendingReconnect = derpReconnectGenerations.removeValue(forKey: regionID) != nil
        derpReconnectAttempts.removeValue(forKey: regionID)
        derpRetryAfter.removeValue(forKey: regionID)
        lock.unlock()
        if hadPendingReconnect { TSMetrics.reconnectDelayElapsed() }
        TSMetrics.derpReady()
    }

    private func handleDERPDisconnect(regionID: Int, client: TSDERPClient, error: Error?) {
        lock.lock()
        guard self.derpClients[regionID] === client else {
            lock.unlock()
            return
        }
        self.derpClients.removeValue(forKey: regionID)
        let stillRunning = running
        let isHome = (regionID == homeRegionID)
        let attempt = (derpReconnectAttempts[regionID] ?? 0) + 1
        derpReconnectAttempts[regionID] = attempt
        let exponent = min(attempt - 1, Self.derpReconnectMaxExponent)
        let base = min(Self.derpReconnectMaxDelay,
                       Self.derpReconnectBaseDelay * pow(2.0, Double(exponent)))
        let delay = min(Self.derpReconnectMaxDelay, base * Double.random(in: 0.75...1.25))
        derpRetryAfter[regionID] = Date().addingTimeInterval(delay)
        var reconnectGeneration: UInt64?
        if stillRunning && isHome {
            derpReconnectGeneration &+= 1
            reconnectGeneration = derpReconnectGeneration
            derpReconnectGenerations[regionID] = derpReconnectGeneration
        }
        lock.unlock()

        TSMetrics.derpDisconnected(scheduledRetry: stillRunning && isHome, failures: attempt)
        let reason = error?.localizedDescription ?? "连接被对端关闭"
        Diag.log(.warning, "ts", "DERP region=\(regionID) 断开（连续第 \(attempt) 次）：\(reason)，"
                 + String(format: "%.1fs", delay) + " 后重连")
        guard let generation = reconnectGeneration else { return }
        queue.asyncAfter(deadline: .now() + delay) { [weak self] in
            self?.derpReconnectDelayElapsed(regionID: regionID, generation: generation)
        }
    }

    private func derpReconnectDelayElapsed(regionID: Int, generation: UInt64) {
        lock.lock()
        guard derpReconnectGenerations[regionID] == generation else {
            lock.unlock()
            return
        }
        derpReconnectGenerations.removeValue(forKey: regionID)
        let shouldRetry = running && homeRegionID == regionID
        if shouldRetry { derpRetryAfter.removeValue(forKey: regionID) }
        lock.unlock()
        TSMetrics.reconnectDelayElapsed()
        guard shouldRetry else { return }
        ensureDERPConnected(regionID: regionID, preferred: true)
    }

    /// DERP 通道就绪时，立即补发 5 秒内因冷启动（尚未选出 HomeDERP 或 DERP 未就绪）滞留的 WG Handshake Initiation。
    private func flushPendingInitiations(forRegion regionID: Int) {
        let now = Date()
        var toSend: [(Data, Data)] = []
        lock.lock()
        let client = derpClients[regionID]
        let home = homeRegionID
        for (nodeKey, cached) in lastInitiation {
            guard now.timeIntervalSince(cached.sentAt) < 5.0 else { continue }
            let peerHome = peersByNodeKey[nodeKey]?.homeDERP ?? 0
            let effectiveRegion = peerHome > 0 ? peerHome : home
            if effectiveRegion == regionID {
                toSend.append((nodeKey, cached.datagram))
            }
        }
        lock.unlock()
        guard let client, !toSend.isEmpty else { return }
        for (nodeKey, initPkt) in toSend {
            client.sendPacket(initPkt, toNodeKey: nodeKey)
        }
    }

    private func handleDERPPacket(srcNodeKey: Data, payload: Data, regionID: Int) {
        if isDiscoPacket(payload) {
            handleDiscoPacket(payload, fromUDP: nil, viaDERPSource: srcNodeKey, viaDERPRegion: regionID)
            return
        }
        lock.lock()
        let cb = wgReceiveHandler
        lock.unlock()
        cb?(payload, .virtual(id: WGCrypto.hex(from: srcNodeKey)))
    }

    private func handleUDPDatagram(_ datagram: Data, from srcEP: WGEndpoint) {
        if let stun = Self.parseSTUNResponse(datagram) {
            handleSTUNResponse(stun)
            return
        }
        if let geneve = Self.parseGeneveHeader(datagram) {
            let payload = Data(datagram[(datagram.startIndex + 8)..<datagram.endIndex])
            switch geneve.protocol {
            case Self.geneveProtoDisco:
                handleDiscoPacket(payload, fromUDP: nil, viaDERPSource: nil, viaDERPRegion: nil,
                                  viaRelay: (addrPort: srcEP, vni: geneve.vni))
            case Self.geneveProtoWireGuard:
                lock.lock()
                let peerKey = relayPaths.first(where: { $0.value.endpoint.vni == geneve.vni })?.key
                let cb = wgReceiveHandler
                lock.unlock()
                if let peerKey {
                    cb?(payload, .virtual(id: WGCrypto.hex(from: peerKey)))
                }
            default:
                break
            }
            return
        }
        if isDiscoPacket(datagram) {
            handleDiscoPacket(datagram, fromUDP: srcEP, viaDERPSource: nil, viaDERPRegion: nil)
            return
        }
        lock.lock()
        let cb = wgReceiveHandler
        lock.unlock()
        cb?(datagram, srcEP)
    }

    private func isDiscoPacket(_ data: Data) -> Bool {
        data.count >= 6 + 32 + 24 + 16 && data.prefix(6) == Self.discoMagic
    }

    private func handleDiscoPacket(_ packet: Data, fromUDP srcEP: WGEndpoint?, viaDERPSource: Data?, viaDERPRegion: Int?,
                                   viaRelay: (addrPort: WGEndpoint, vni: UInt32)? = nil) {
        let base = packet.startIndex
        let senderDiscoPub = Data(packet[(base + 6)..<(base + 38)])
        let nonce = Data(packet[(base + 38)..<(base + 62)])
        let boxed = Data(packet[(base + 62)..<packet.endIndex])

        lock.lock()
        let peer = peersByDiscoKey[senderDiscoPub]
        let cachedShared = sharedDiscoKeys[senderDiscoPub]
        let onlyDERP = derpOnly
        lock.unlock()

        // relay server 的 disco 公钥一般也在 netmap 中；不在时按需计算
        // （BindChallenge 等报文以 serverDisco+VNI 索引在途握手，不依赖 peer 表）。
        let shared = cachedShared ?? sharedKey(withDiscoPub: senderDiscoPub)
        guard let shared,
              let plain = TSNaClBox.open(ciphertextWithTag: boxed, nonce24: nonce, sharedKey: shared),
              plain.count >= 2 else {
            return
        }

        let msgType = plain[plain.startIndex]
        let body = Data(plain.dropFirst(2))

        switch msgType {
        case Self.discoPing:
            guard let peer, body.count >= 12 else { return }
            let txID = Data(body.prefix(12))
            if let relay = viaRelay {
                // 经 UDP relay 转发的 Ping：回 Pong（Src 为 relay AddrPort），
                // 握手已答挑战时再补发一发 Ping（对端 Ping 可能早于本机绑定完成）。
                guard !onlyDERP else { return }
                if let pong = buildDiscoPong(txID: txID, srcEP: relay.addrPort, sharedKey: shared),
                   let wrapped = wrapGeneve(pong, protocol: Self.geneveProtoDisco, control: false, vni: relay.vni) {
                    udpTransport.send(wrapped, to: relay.addrPort)
                }
                if let key = relayHandshakeKey(forPeer: peer.nodePublicKey, vni: relay.vni) {
                    sendDiscoPingViaRelay(workKey: key, addrPort: relay.addrPort)
                }
            } else if let srcEP {
                guard !onlyDERP else { return }
                if let pong = buildDiscoPong(txID: txID, srcEP: srcEP, sharedKey: shared) {
                    udpTransport.send(pong, to: srcEP)
                }
                recordDirectPath(nodeKey: peer.nodePublicKey, endpoint: srcEP, rtt: nil)
            } else if let regionID = viaDERPRegion, regionID > 0 {
                // 对齐官方 magicsock：经 DERP 收到的 DISCO Ping（如 `tailscale ping`）经由 DERP 回 Pong，
                // Pong.Src 填 DerpMagicIPAddr (127.3.3.40) + regionID。
                let derpSrc = WGEndpoint.udp(host: "127.3.3.40", port: UInt16(clamping: regionID))
                if let pong = buildDiscoPong(txID: txID, srcEP: derpSrc, sharedKey: shared) {
                    let dstKey = viaDERPSource ?? peer.nodePublicKey
                    let replyRegion = peer.homeDERP > 0 ? peer.homeDERP : regionID
                    ensureDERPConnected(regionID: replyRegion, preferred: replyRegion == currentHomeRegion)
                    lock.lock()
                    let client = derpClients[replyRegion] ?? derpClients[regionID]
                    lock.unlock()
                    client?.sendPacket(pong, toNodeKey: dstKey)
                }
            }

        case Self.discoPong:
            guard let peer, !onlyDERP, body.count >= 30 else { return }
            if let relay = viaRelay {
                let txID = Data(body.prefix(12))
                recordRelayPong(peerNodeKey: peer.nodePublicKey, txID: txID, addrPort: relay.addrPort, vni: relay.vni)
                return
            }
            guard let srcEP else { return }
            let txID = Data(body.prefix(12))
            let now = Date()
            lock.lock()
            let probe = pendingDiscoPings.removeValue(forKey: txID)
            lock.unlock()
            let rtt = probe.map { now.timeIntervalSince($0.sentAt) }
            recordDirectPath(nodeKey: peer.nodePublicKey, endpoint: srcEP, rtt: rtt)

            // 从 Pong.Src (body[12..<30]) 学习对端看到的本机公网映射地址（即使 STUN 3478 被网络屏蔽也能拿到公网端点供双 NAT 打洞）
            if let reflected = parseAddrPort18(Data(body[body.startIndex + 12 ..< body.startIndex + 30])),
               case let .udp(host, port) = reflected,
               Self.isPublicUnicastIP(host), port > 0 {
                let epStr = reflected.description
                lock.lock()
                let inserted = stunPublicEndpoints.insert(epStr).inserted
                lock.unlock()
                if inserted {
                    Diag.log("ts", "从 DISCO Pong 学习到本机公网映射地址 -> \(epStr)")
                    refreshLocalEndpoints(forceNotify: true)
                }
            }

        case Self.discoCallMeMaybe:
            guard let peer, !onlyDERP else { return }
            let now = Date()
            var off = body.startIndex
            while off + 18 <= body.endIndex {
                if let ep = parseAddrPort18(Data(body[off..<(off + 18)])) {
                    if let (ping, txID) = buildDiscoPing(sharedKey: shared) {
                        lock.lock()
                        pendingDiscoPings[txID] = DiscoPingProbe(nodeKey: peer.nodePublicKey, endpoint: ep, sentAt: now)
                        lock.unlock()
                        udpTransport.send(ping, to: ep)
                    }
                }
                off += 18
            }
            // 若当前尚未直连，回发一次 CallMeMaybe 让对端同步拿到本机最新公网映射端口（双向同时打洞）
            let shouldReciprocate: Bool
            let targetRegion: Int
            lock.lock()
            let isAlreadyDirect = pathStates[peer.nodePublicKey]?.isDirect == true
            let lastCMM = lastCallMeMaybeSentAt[peer.nodePublicKey] ?? .distantPast
            if !isAlreadyDirect && now.timeIntervalSince(lastCMM) >= 3.0 {
                lastCallMeMaybeSentAt[peer.nodePublicKey] = now
                shouldReciprocate = true
            } else {
                shouldReciprocate = false
            }
            targetRegion = peer.homeDERP > 0 ? peer.homeDERP : homeRegionID
            lock.unlock()
            if shouldReciprocate, targetRegion > 0, let cmm = buildDiscoCallMeMaybe(sharedKey: shared) {
                ensureDERPConnected(regionID: targetRegion, preferred: targetRegion == currentHomeRegion)
                lock.lock()
                let client = derpClients[targetRegion]
                lock.unlock()
                client?.sendPacket(cmm, toNodeKey: peer.nodePublicKey)
            }

        case Self.discoBindUDPRelayEndpointChallenge:
            // 服务端挑战（client 角色）：校验 VNI 与 RemoteKey（= 对端 disco）
            // 后原样回显 Challenge 于 Answer，再向对端发 Ping。
            // Challenge 本身是 relay 服务端以 BLAKE2s 密钥 MAC 生成的
            // （net/udprelay/server.go blakeMACFromBindMsg），client 不计算 MAC。
            guard !onlyDERP, let relay = viaRelay,
                  let common = Self.parseBindCommon(body) else { return }
            let key = Self.relayHandshakeKey(serverDisco: senderDiscoPub, vni: common.vni)
            lock.lock()
            guard var work = relayHandshakes[key], !work.answerSent,
                  work.endpoint.vni == common.vni, common.remoteKey == work.remoteDisco else {
                lock.unlock()
                return
            }
            let expired = Date().timeIntervalSince(work.startedAt) >= min(work.endpoint.bindLifetime, 30)
            if expired {
                relayHandshakes.removeValue(forKey: key)
                lock.unlock()
                return
            }
            work.answerSent = true
            relayHandshakes[key] = work
            lock.unlock()
            var answerCommon = common
            answerCommon.challenge = common.challenge // 回显服务端挑战（构造与 disco.go 一致）
            let answerInner = Data([Self.discoBindUDPRelayEndpointAnswer, 0]) + Self.encodeBindCommon(answerCommon)
            let answerPkt = sealDisco(answerInner, sharedKey: shared)
            if let wrapped = wrapGeneve(answerPkt, protocol: Self.geneveProtoDisco, control: true, vni: common.vni) {
                udpTransport.send(wrapped, to: relay.addrPort)
            }
            sendDiscoPingViaRelay(workKey: key, addrPort: relay.addrPort)

        case Self.discoBindUDPRelayEndpoint, Self.discoBindUDPRelayEndpointAnswer,
             Self.discoAllocateUDPRelayEndpointRequest:
            // 服务端角色（本机作为 relay server 被绑定/被请求分配）：未实现。
            Diag.log("ts", "收到 UDP relay 服务端角色报文 type=0x\(String(msgType, radix: 16))，本机不提供 UDP relay 服务，忽略")

        case Self.discoAllocateUDPRelayEndpointResponse:
            guard !onlyDERP, let serverNodeKey = viaDERPSource,
                  let parsed = parseAllocateResponse(body) else { return }
            handleRelayAllocResponse(parsed: parsed, serverNodeKey: serverNodeKey)

        case Self.discoCallMeMaybeVia:
            guard let peer, !onlyDERP, let info = parseCallMeMaybeVia(body) else { return }
            guard info.serverDisco.count == 32, info.serverDisco != Data(repeating: 0, count: 32),
                  !info.addrPorts.isEmpty, info.bindLifetime > 0, info.steadyLifetime > 0,
                  Self.sortedDiscoPair(info.clientDisco) == Self.sortedDiscoPair([discoKey.publicKey, senderDiscoPub]) else {
                Diag.log("ts", "CallMeMaybeVia 字段校验失败，忽略")
                return
            }
            Diag.log("ts", "收到 CallMeMaybeVia: vni=\(info.vni) addrPorts=\(info.addrPorts.count)")
            startRelayHandshake(peerNodeKey: peer.nodePublicKey, remoteDisco: senderDiscoPub, endpoint: info)

        default:
            break
        }
    }

    private static func isPublicUnicastIP(_ host: String) -> Bool {
        var v4 = in_addr()
        if host.withCString({ inet_pton(AF_INET, $0, &v4) }) == 1 {
            let ip = UInt32(bigEndian: v4.s_addr)
            let a = (ip >> 24) & 0xFF
            let b = (ip >> 16) & 0xFF
            if a == 0 || a == 10 || a == 127 { return false }
            if a == 100 && (b >= 64 && b <= 127) { return false } // CGNAT
            if a == 169 && b == 254 { return false }              // link-local
            if a == 172 && (b >= 16 && b <= 31) { return false }  // RFC1918
            if a == 192 && b == 168 { return false }              // RFC1918
            if a >= 224 { return false }                          // multicast/reserved
            return true
        }
        var v6 = in6_addr()
        if host.withCString({ inet_pton(AF_INET6, $0, &v6) }) == 1 {
            let bytes = withUnsafeBytes(of: &v6) { Array($0) }
            if bytes[0] == 0xfe && (bytes[1] & 0xc0) == 0x80 { return false } // link-local
            if (bytes[0] & 0xfe) == 0xfc { return false }                     // ULA fc00::/7
            if bytes[0] == 0xff { return false }                              // multicast
            if bytes.prefix(15).allSatisfy({ $0 == 0 }) { return false }      // :: / ::1
            return true
        }
        return false
    }

    static func shouldSwitchDirectPath(current: WGEndpoint?,
                                       currentRTT: TimeInterval?,
                                       lastPong: Date,
                                       candidate: WGEndpoint,
                                       candidateRTT: TimeInterval?,
                                       now: Date = Date()) -> Bool {
        guard let current, now.timeIntervalSince(lastPong) < 30 else { return true }
        if current == candidate { return true }
        guard let candRTT = candidateRTT else { return false }
        guard let curRTT = currentRTT else { return true }
        return candRTT < curRTT * 0.9
    }

    private func recordDirectPath(nodeKey: Data, endpoint: WGEndpoint, rtt: TimeInterval?) {
        let now = Date()
        var resendInit: Data? = nil
        lock.lock()
        var st = pathStates[nodeKey] ?? PeerPathState()
        let wasDirect = st.isDirect
        if Self.shouldSwitchDirectPath(
            current: st.directEndpoint,
            currentRTT: st.directRTT,
            lastPong: st.directLastPong,
            candidate: endpoint,
            candidateRTT: rtt,
            now: now
        ) {
            st.directEndpoint = endpoint
            st.directLastPong = now
            if let rtt { st.directRTT = rtt }
            pathStates[nodeKey] = st
            if !wasDirect, let cached = lastInitiation[nodeKey], now.timeIntervalSince(cached.sentAt) < 5.0 {
                resendInit = cached.datagram
            }
        }
        lock.unlock()

        if let resendInit {
            udpTransport.send(resendInit, to: endpoint)
        }
    }

    /// 后台空闲期间为当前已直连对端定期发送 DISCO Ping，保持直连路径与 NAT 映射不过期。
    private func renewActiveDirectPaths() {
        let now = Date()
        var targets: [(nodeKey: Data, endpoint: WGEndpoint, sharedKey: Data)] = []
        lock.lock()
        guard running, !derpOnly else { lock.unlock(); return }
        for (nodeKey, state) in pathStates {
            guard state.isDirect,
                  let ep = state.directEndpoint,
                  now.timeIntervalSince(state.directLastPong) >= 15,
                  now.timeIntervalSince(state.lastProbeSentAt) >= 5,
                  let discoPub = peersByNodeKey[nodeKey]?.discoPublicKey,
                  let shared = sharedDiscoKeys[discoPub] else { continue }
            pathStates[nodeKey]?.lastProbeSentAt = now
            targets.append((nodeKey, ep, shared))
        }
        lock.unlock()
        for t in targets {
            if let (ping, txID) = buildDiscoPing(sharedKey: t.sharedKey) {
                lock.lock()
                pendingDiscoPings[txID] = DiscoPingProbe(nodeKey: t.nodeKey, endpoint: t.endpoint, sentAt: now)
                lock.unlock()
                udpTransport.send(ping, to: t.endpoint)
            }
        }
    }

    private func probeDirectPath(peer: PeerPathInfo, discoPub: Data, targetRegion: Int) {
        let now = Date()
        lock.lock()
        let shared = sharedDiscoKeys[discoPub]
        let client = derpClients[targetRegion]
        pendingDiscoPings = pendingDiscoPings.filter { now.timeIntervalSince($0.value.sentAt) < 10 }
        lock.unlock()
        guard let shared else { return }
        for ep in peer.candidateEndpoints {
            if let (ping, txID) = buildDiscoPing(sharedKey: shared) {
                lock.lock()
                pendingDiscoPings[txID] = DiscoPingProbe(nodeKey: peer.nodePublicKey, endpoint: ep, sentAt: now)
                lock.unlock()
                udpTransport.send(ping, to: ep)
            }
        }
        if let cmm = buildDiscoCallMeMaybe(sharedKey: shared) {
            client?.sendPacket(cmm, toNodeKey: peer.nodePublicKey)
        }
        // 直连探测未果时尝试 UDP relay 路径发现（官方 discoverUDPRelayPathsInterval=30s 节流）。
        maybeStartRelayDiscovery(for: peer)
    }

    private func buildDiscoPingInner() -> (inner: Data, txID: Data) {
        let txID = WGCrypto.randomBytes(12)
        var inner = Data(capacity: 2 + 12 + 32)
        inner.append(Self.discoPing)
        inner.append(0)
        inner.append(txID)
        inner.append(nodeKey.publicKey)
        return (inner, txID)
    }

    private func buildDiscoPing(sharedKey: Data) -> (packet: Data, txID: Data)? {
        let (inner, txID) = buildDiscoPingInner()
        let sealed = sealDisco(inner, sharedKey: sharedKey)
        return (sealed, txID)
    }

    private func buildDiscoPong(txID: Data, srcEP: WGEndpoint, sharedKey: Data) -> Data? {
        guard let ep18 = encodeAddrPort18(srcEP) else { return nil }
        var inner = Data(capacity: 2 + 12 + 18)
        inner.append(Self.discoPong)
        inner.append(0)
        inner.append(txID)
        inner.append(ep18)
        return sealDisco(inner, sharedKey: sharedKey)
    }

    private func buildDiscoCallMeMaybe(sharedKey: Data) -> Data? {
        var inner = Data([Self.discoCallMeMaybe, 0])
        lock.lock()
        let eps = localEndpoints
        lock.unlock()
        for raw in eps {
            if let ep = WGEndpoint.parse(raw), let ep18 = encodeAddrPort18(ep) {
                inner.append(ep18)
            }
        }
        return sealDisco(inner, sharedKey: sharedKey)
    }

    // MARK: - UDP relay 辅助（Geneve / Bind / Allocate / CallMeMaybeVia）

    private func sharedKey(withDiscoPub pub: Data) -> Data? {
        lock.lock()
        if let cached = sharedDiscoKeys[pub] ?? relaySharedKeys[pub] {
            lock.unlock()
            return cached
        }
        lock.unlock()
        guard let sk = try? TSNaClBox.sharedKey(myPrivate: discoKey, peerPublic: pub) else { return nil }
        lock.lock()
        relaySharedKeys[pub] = sk
        lock.unlock()
        return sk
    }

    private func wrapGeneve(_ payload: Data, protocol proto: UInt16, control: Bool, vni: UInt32) -> Data? {
        var out = Data(capacity: 8 + payload.count)
        out.append(0)
        out.append(control ? 0x80 : 0)
        out.append(UInt8(proto >> 8))
        out.append(UInt8(proto & 0xFF))
        let v = vni & 0xFF_FFFF
        out.append(UInt8((v >> 16) & 0xFF))
        out.append(UInt8((v >> 8) & 0xFF))
        out.append(UInt8(v & 0xFF))
        out.append(0)
        out.append(payload)
        return out
    }

    static func parseGeneveHeader(_ data: Data) -> (protocol: UInt16, vni: UInt32)? {
        guard data.count >= 8 else { return nil }
        let b = data.startIndex
        guard (data[b] >> 6) == 0 else { return nil }
        let proto = (UInt16(data[b + 2]) << 8) | UInt16(data[b + 3])
        guard proto == geneveProtoDisco || proto == geneveProtoWireGuard else { return nil }
        let vni = (UInt32(data[b + 4]) << 16) | (UInt32(data[b + 5]) << 8) | UInt32(data[b + 6])
        return (proto, vni)
    }

    private static func be64(_ d: Data, _ offset: Int) -> UInt64 {
        let b = d.startIndex + offset
        var v: UInt64 = 0
        for i in 0..<8 { v = (v << 8) | UInt64(d[b + i]) }
        return v
    }

    private static func be32(_ d: Data, _ offset: Int) -> UInt32 {
        let b = d.startIndex + offset
        return (UInt32(d[b]) << 24) | (UInt32(d[b + 1]) << 16) | (UInt32(d[b + 2]) << 8) | UInt32(d[b + 3])
    }

    private static func beData32(_ v: UInt32) -> Data {
        Data([UInt8((v >> 24) & 0xFF), UInt8((v >> 16) & 0xFF), UInt8((v >> 8) & 0xFF), UInt8(v & 0xFF)])
    }

    private static func beData64(_ v: UInt64) -> Data {
        (0..<8).reversed().map { UInt8((v >> (8 * $0)) & 0xFF) }.withUnsafeBufferPointer { Data(buffer: $0) }
    }

    static func sortedDiscoPair(_ pair: [Data]) -> [Data] {
        guard pair.count == 2 else { return pair }
        return [UInt8](pair[0]).lexicographicallyPrecedes([UInt8](pair[1])) ? pair : [pair[1], pair[0]]
    }

    /// 对齐 disco.BindUDPRelayEndpointCommon 的 72B 线格式：
    /// VNI BE32 | Generation BE32 | RemoteKey 32B | Challenge 32B。
    private struct BindCommon {
        var vni: UInt32
        var generation: UInt32
        var remoteKey: Data
        var challenge: Data
    }

    private static func encodeBindCommon(_ c: BindCommon) -> Data {
        var out = Data(capacity: 72)
        out.append(beData32(c.vni))
        out.append(beData32(c.generation))
        out.append(c.remoteKey)
        out.append(c.challenge)
        return out
    }

    private static func parseBindCommon(_ body: Data) -> BindCommon? {
        guard body.count >= 72 else { return nil }
        let b = body.startIndex
        return BindCommon(
            vni: be32(body, 0),
            generation: be32(body, 4),
            remoteKey: Data(body[(b + 8)..<(b + 40)]),
            challenge: Data(body[(b + 40)..<(b + 72)]))
    }

    private static func relayHandshakeKey(serverDisco: Data, vni: UInt32) -> String {
        "\(WGCrypto.hex(from: serverDisco)):\(vni)"
    }

    private func relayHandshakeKey(forPeer nodeKey: Data, vni: UInt32) -> String? {
        lock.lock(); defer { lock.unlock() }
        return relayHandshakes.first(where: { $0.value.peerNodeKey == nodeKey && $0.value.endpoint.vni == vni })?.key
    }

    /// 对齐 disco.UDPRelayEndpoint.encode：ServerDisco | ClientDisco[2] |
    /// LamportID BE64 | VNI BE32 | BindLifetime BE64(ns) |
    /// SteadyStateLifetime BE64(ns) | AddrPort[18B]…。
    private func encodeUDPRelayEndpoint(_ info: UDPRelayEndpointInfo) -> Data {
        var out = Data(capacity: 124 + 18 * info.addrPorts.count)
        out.append(info.serverDisco)
        for cd in info.clientDisco { out.append(cd) }
        out.append(Self.beData64(info.lamportID))
        out.append(Self.beData32(info.vni))
        out.append(Self.beData64(UInt64(max(0, info.bindLifetime * 1e9))))
        out.append(Self.beData64(UInt64(max(0, info.steadyLifetime * 1e9))))
        for ap in info.addrPorts {
            if let e = encodeAddrPort18(ap) { out.append(e) }
        }
        return out
    }

    private func decodeUDPRelayEndpoint(_ body: Data) -> UDPRelayEndpointInfo? {
        guard body.count >= 124 + 18, (body.count - 124) % 18 == 0 else { return nil }
        let b = body.startIndex
        var addrPorts: [WGEndpoint] = []
        var off = b + 124
        while off < body.endIndex {
            guard let ep = parseAddrPort18(Data(body[off..<(off + 18)])) else { return nil }
            addrPorts.append(ep)
            off += 18
        }
        return UDPRelayEndpointInfo(
            serverDisco: Data(body[b..<(b + 32)]),
            clientDisco: [Data(body[(b + 32)..<(b + 64)]), Data(body[(b + 64)..<(b + 96)])],
            lamportID: Self.be64(body, 96),
            vni: Self.be32(body, 104),
            bindLifetime: Double(Self.be64(body, 108)) / 1e9,
            steadyLifetime: Double(Self.be64(body, 116)) / 1e9,
            addrPorts: addrPorts)
    }

    private struct AllocateResponseParsed {
        var generation: UInt32
        var info: UDPRelayEndpointInfo
    }

    /// 对齐 disco.AllocateUDPRelayEndpointResponse：Generation BE32 | UDPRelayEndpoint。
    private func parseAllocateResponse(_ body: Data) -> AllocateResponseParsed? {
        guard body.count >= 4 + 124 + 18 else { return nil }
        guard let info = decodeUDPRelayEndpoint(Data(body[(body.startIndex + 4)..<body.endIndex])) else { return nil }
        return AllocateResponseParsed(generation: Self.be32(body, 0), info: info)
    }

    private func parseCallMeMaybeVia(_ body: Data) -> UDPRelayEndpointInfo? {
        decodeUDPRelayEndpoint(body)
    }

    private func sendDiscoViaDERP(_ packet: Data, toNodeKey: Data, region: Int) {
        guard region > 0 else { return }
        ensureDERPConnected(regionID: region, preferred: region == currentHomeRegion)
        lock.lock()
        let client = derpClients[region]
        lock.unlock()
        client?.sendPacket(packet, toNodeKey: toNodeKey)
    }

    private func sendDiscoPingViaRelay(workKey: String, addrPort: WGEndpoint) {
        lock.lock()
        guard var work = relayHandshakes[workKey], work.answerSent, work.sentPings.count < 10 else {
            lock.unlock()
            return
        }
        let (inner, txID) = buildDiscoPingInner()
        work.sentPings[txID] = Date()
        relayHandshakes[workKey] = work
        let remoteDisco = work.remoteDisco
        let vni = work.endpoint.vni
        lock.unlock()
        guard let sharedRemote = sharedKey(withDiscoPub: remoteDisco) else { return }
        let pkt = sealDisco(inner, sharedKey: sharedRemote)
        guard let wrapped = wrapGeneve(pkt, protocol: Self.geneveProtoDisco, control: false, vni: vni) else { return }
        udpTransport.send(wrapped, to: addrPort)
    }

    private func recordRelayPong(peerNodeKey: Data, txID: Data, addrPort: WGEndpoint, vni: UInt32) {
        lock.lock()
        guard let key = relayHandshakes.first(where: { $0.value.peerNodeKey == peerNodeKey && $0.value.endpoint.vni == vni })?.key,
              let work = relayHandshakes[key], let sentAt = work.sentPings[txID] else {
            lock.unlock()
            return
        }
        let rtt = Date().timeIntervalSince(sentAt)
        relayPaths[peerNodeKey] = RelayPathState(endpoint: work.endpoint, addrPort: addrPort, readyAt: Date())
        relayHandshakes.removeValue(forKey: key)
        lock.unlock()
        Diag.log("ts", "UDP relay 路径已就绪: vni=\(vni) rtt=\(Int(rtt * 1000))ms")
    }

    /// 发起 Bind 握手（对齐 relaymanager.handshakeServerEndpoint 的 client 时序）：
    /// 向 endpoint 的每个 AddrPort 发 Bind（Geneve Control=true），
    /// 等 Challenge 后在 handleDiscoPacket 中回 Answer + Ping。
    private func startRelayHandshake(peerNodeKey: Data, remoteDisco: Data, endpoint info: UDPRelayEndpointInfo) {
        guard info.serverDisco.count == 32, !info.addrPorts.isEmpty else { return }
        let key = Self.relayHandshakeKey(serverDisco: info.serverDisco, vni: info.vni)
        lock.lock()
        if let existing = relayHandshakes[key], existing.endpoint.lamportID >= info.lamportID {
            lock.unlock()
            return
        }
        relayHandshakeGeneration &+= 1
        if relayHandshakeGeneration == 0 { relayHandshakeGeneration &+= 1 }
        let generation = relayHandshakeGeneration
        relayHandshakes[key] = RelayHandshakeWork(
            peerNodeKey: peerNodeKey, remoteDisco: remoteDisco, endpoint: info, generation: generation)
        lock.unlock()
        guard let sharedServer = sharedKey(withDiscoPub: info.serverDisco) else {
            lock.lock(); relayHandshakes.removeValue(forKey: key); lock.unlock()
            return
        }
        let common = BindCommon(vni: info.vni, generation: generation, remoteKey: remoteDisco,
                                challenge: Data(repeating: 0, count: 32))
        let inner = Data([Self.discoBindUDPRelayEndpoint, 0]) + Self.encodeBindCommon(common)
        let pkt = sealDisco(inner, sharedKey: sharedServer)
        guard let wrapped = wrapGeneve(pkt, protocol: Self.geneveProtoDisco, control: true, vni: info.vni) else { return }
        for ap in info.addrPorts {
            udpTransport.send(wrapped, to: ap)
        }
        Diag.log("ts", "UDP relay bind 已发送: vni=\(info.vni) addrs=\(info.addrPorts.count) gen=\(generation)")
    }

    private func handleRelayAllocResponse(parsed: AllocateResponseParsed, serverNodeKey: Data) {
        let info = parsed.info
        lock.lock()
        var matchedKey: String?
        for (k, w) in pendingRelayAllocs
        where w.generation == parsed.generation && w.serverNodeKey == serverNodeKey {
            if Self.sortedDiscoPair(info.clientDisco) == Self.sortedDiscoPair([discoKey.publicKey, w.remoteDisco]) {
                matchedKey = k
                break
            }
        }
        let work = matchedKey.flatMap { pendingRelayAllocs.removeValue(forKey: $0) }
        let remotePeer = work.flatMap { peersByNodeKey[$0.remoteNodeKey] }
        let home = homeRegionID
        lock.unlock()
        guard let work else {
            Diag.log("ts", "UDP relay Allocate 响应无对应在途请求（gen=\(parsed.generation)），丢弃")
            return
        }
        if Date().timeIntervalSince(work.sentAt) > 10 {
            Diag.log("ts", "UDP relay Allocate 响应迟到（>10s），丢弃")
            return
        }
        guard info.serverDisco.count == 32, info.serverDisco != Data(repeating: 0, count: 32),
              !info.addrPorts.isEmpty, info.bindLifetime > 0, info.steadyLifetime > 0 else {
            Diag.log("ts", "UDP relay Allocate 响应字段校验失败，丢弃")
            return
        }
        // 对齐官方时序：分配成功后先向对端发 CallMeMaybeVia（DERP），再发起本机 Bind。
        if let remotePeer,
           let sharedRemote = sharedKey(withDiscoPub: work.remoteDisco) {
            let inner = Data([Self.discoCallMeMaybeVia, 0]) + encodeUDPRelayEndpoint(info)
            let pkt = sealDisco(inner, sharedKey: sharedRemote)
            sendDiscoViaDERP(pkt, toNodeKey: work.remoteNodeKey,
                             region: remotePeer.homeDERP > 0 ? remotePeer.homeDERP : home)
        }
        startRelayHandshake(peerNodeKey: work.remoteNodeKey, remoteDisco: work.remoteDisco, endpoint: info)
    }

    /// 向所有已知 peer relay server 请求为 (本机, remote) 分配端点。
    /// 官方门控为对端 Cap>=121 且对端持有 RelayTarget peer cap；本机
    /// PeerPathInfo 不携带 cap/过滤信息（Runtime 不在独占文件内），
    /// 故对全部 peer 尝试、靠对端 magicsock 自行门控与 10s 超时过滤，
    /// 无可用 relay 时保持 DERP 回落（见报告边界）。
    private func maybeStartRelayDiscovery(for peer: PeerPathInfo) {
        guard !derpOnly, let remoteDisco = peer.discoPublicKey else { return }
        let now = Date()
        lock.lock()
        guard running else { lock.unlock(); return }
        if let path = relayPaths[peer.nodePublicKey],
           now.timeIntervalSince(path.readyAt) < path.endpoint.steadyLifetime {
            lock.unlock()
            return
        }
        if let last = lastRelayDiscoveryAt[peer.nodePublicKey], now.timeIntervalSince(last) < 30 {
            lock.unlock()
            return
        }
        lastRelayDiscoveryAt[peer.nodePublicKey] = now
        let servers = peersByNodeKey.values.filter {
            $0.nodePublicKey != peer.nodePublicKey && $0.discoPublicKey != nil
        }
        let home = homeRegionID
        lock.unlock()
        guard !servers.isEmpty else { return }
        let pair = Self.sortedDiscoPair([discoKey.publicKey, remoteDisco])
        for server in servers {
            guard let serverDisco = server.discoPublicKey else { continue }
            lock.lock()
            relayAllocGeneration &+= 1
            if relayAllocGeneration == 0 { relayAllocGeneration &+= 1 }
            let generation = relayAllocGeneration
            lock.unlock()
            var inner = Data([Self.discoAllocateUDPRelayEndpointRequest, 0])
            inner.append(pair[0])
            inner.append(pair[1])
            inner.append(Self.beData32(generation))
            guard let sharedServer = sharedKey(withDiscoPub: serverDisco) else { continue }
            let pkt = sealDisco(inner, sharedKey: sharedServer)
            lock.lock()
            pendingRelayAllocs["\(WGCrypto.hex(from: server.nodePublicKey)):\(WGCrypto.hex(from: peer.nodePublicKey))"] =
                PendingRelayAlloc(generation: generation, serverNodeKey: server.nodePublicKey,
                                  remoteNodeKey: peer.nodePublicKey, remoteDisco: remoteDisco, sentAt: now)
            lock.unlock()
            sendDiscoViaDERP(pkt, toNodeKey: server.nodePublicKey,
                             region: server.homeDERP > 0 ? server.homeDERP : home)
        }
        Diag.log("ts", "UDP relay 分配请求已发送: servers=\(servers.count)")
    }

    private func sealDisco(_ inner: Data, sharedKey: Data) -> Data {
        let nonce = WGCrypto.randomBytes(24)
        let boxed = TSNaClBox.seal(plaintext: inner, nonce24: nonce, sharedKey: sharedKey)
        var out = Data(capacity: 6 + 32 + 24 + boxed.count)
        out.append(Self.discoMagic)
        out.append(discoKey.publicKey)
        out.append(nonce)
        out.append(boxed)
        return out
    }

    private func encodeAddrPort18(_ ep: WGEndpoint) -> Data? {
        guard case let .udp(host, port) = ep else { return nil }
        var out = Data(count: 18)
        var v4 = in_addr()
        if host.withCString({ inet_pton(AF_INET, $0, &v4) }) == 1 {
            out[10] = 0xFF; out[11] = 0xFF
            withUnsafeBytes(of: &v4.s_addr) { src in
                for i in 0..<4 { out[12 + i] = src[i] }
            }
        } else {
            var v6 = in6_addr()
            guard host.withCString({ inet_pton(AF_INET6, $0, &v6) }) == 1 else { return nil }
            withUnsafeBytes(of: &v6) { src in
                for i in 0..<16 { out[i] = src[i] }
            }
        }
        out[16] = UInt8(port >> 8)
        out[17] = UInt8(port & 0xFF)
        return out
    }

    private func parseAddrPort18(_ d: Data) -> WGEndpoint? {
        guard d.count == 18 else { return nil }
        let base = d.startIndex
        let port = (UInt16(d[base + 16]) << 8) | UInt16(d[base + 17])
        guard port > 0 else { return nil }
        let isV4Mapped = (0..<10).allSatisfy { d[base + $0] == 0 } && d[base + 10] == 0xFF && d[base + 11] == 0xFF
        if isV4Mapped {
            return .udp(host: "\(d[base + 12]).\(d[base + 13]).\(d[base + 14]).\(d[base + 15])", port: port)
        }
        var v6 = in6_addr()
        withUnsafeMutableBytes(of: &v6) { dst in
            d.copyBytes(to: dst.bindMemory(to: UInt8.self), from: base..<(base + 16))
        }
        var buf = [UInt8](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        inet_ntop(AF_INET6, &v6, &buf, socklen_t(INET6_ADDRSTRLEN))
        return .udp(host: String(decoding: buf.prefix(while: { $0 != 0 }), as: UTF8.self), port: port)
    }

    // MARK: - STUN 探测、Home DERP 选优与本地端点采集

    struct STUNResponse: Sendable {
        let txID: Data
        let mappedEndpoint: String
    }

    static func buildSTUNBindingRequest(txID: Data) -> Data {
        precondition(txID.count == 12)
        var req = Data(capacity: 20)
        req.append(contentsOf: [0x00, 0x01]) // Binding Request
        req.append(contentsOf: [0x00, 0x00]) // Length = 0
        req.append(contentsOf: [0x21, 0x12, 0xA4, 0x42]) // Magic Cookie
        req.append(txID)
        return req
    }

    static func parseSTUNResponse(_ data: Data) -> STUNResponse? {
        guard data.count >= 20 else { return nil }
        let b = data.startIndex
        guard data[b] == 0x01, data[b + 1] == 0x01 else { return nil } // Binding Success Response
        guard data[b + 4] == 0x21, data[b + 5] == 0x12, data[b + 6] == 0xA4, data[b + 7] == 0x42 else {
            return nil
        }
        let msgLen = (Int(data[b + 2]) << 8) | Int(data[b + 3])
        guard data.count >= 20 + msgLen else { return nil }
        let txID = Data(data[(b + 8)..<(b + 20)])

        var off = b + 20
        let end = b + 20 + msgLen
        while off + 4 <= end {
            let attrType = (UInt16(data[off]) << 8) | UInt16(data[off + 1])
            let attrLen = (Int(data[off + 2]) << 8) | Int(data[off + 3])
            off += 4
            guard off + attrLen <= end else { break }

            if attrType == 0x0020 || attrType == 0x0001 { // XOR-MAPPED-ADDRESS / MAPPED-ADDRESS
                let isXOR = (attrType == 0x0020)
                if attrLen >= 8 {
                    let family = data[off + 1]
                    var port = (UInt16(data[off + 2]) << 8) | UInt16(data[off + 3])
                    if isXOR { port ^= 0x2112 }
                    if family == 0x01, attrLen >= 8, port > 0 {
                        var ipBytes = [data[off + 4], data[off + 5], data[off + 6], data[off + 7]]
                        if isXOR {
                            ipBytes[0] ^= 0x21; ipBytes[1] ^= 0x12; ipBytes[2] ^= 0xA4; ipBytes[3] ^= 0x42
                        }
                        let ep = "\(ipBytes[0]).\(ipBytes[1]).\(ipBytes[2]).\(ipBytes[3]):\(port)"
                        return STUNResponse(txID: txID, mappedEndpoint: ep)
                    } else if family == 0x02, attrLen >= 20, port > 0 {
                        var v6Bytes = Array(data[(off + 4)..<(off + 20)])
                        if isXOR {
                            let cookie: [UInt8] = [0x21, 0x12, 0xA4, 0x42] + Array(txID)
                            for i in 0..<16 { v6Bytes[i] ^= cookie[i] }
                        }
                        var v6 = in6_addr()
                        withUnsafeMutableBytes(of: &v6) { dst in
                            _ = v6Bytes.withUnsafeBytes { memcpy(dst.baseAddress!, $0.baseAddress!, 16) }
                        }
                        var buf = [UInt8](repeating: 0, count: Int(INET6_ADDRSTRLEN))
                        inet_ntop(AF_INET6, &v6, &buf, socklen_t(INET6_ADDRSTRLEN))
                        let host = String(decoding: buf.prefix(while: { $0 != 0 }), as: UTF8.self)
                        return STUNResponse(txID: txID, mappedEndpoint: "[\(host)]:\(port)")
                    }
                }
            }
            let padded = (attrLen + 3) & ~3
            off += padded
        }
        return nil
    }

    private func probeSTUNAllRegions(map: TSControlTypes.DERPMap) {
        udpTransport.rebindPhysicalInterface()
        guard let regions = map.Regions else { return }
        let now = Date()
        var targets: [(regionID: Int, host: String, port: UInt16)] = []
        for (_, region) in regions {
            guard let node = region.Nodes?.first(where: { $0.effectiveSTUNPort != nil }),
                  let stunPort = node.effectiveSTUNPort else { continue }
            let host = node.effectiveDialHost
            guard !host.isEmpty else { continue }
            targets.append((region.RegionID, host, stunPort))
        }
        guard !targets.isEmpty else { return }

        lock.lock()
        pendingSTUN = pendingSTUN.filter { now.timeIntervalSince($0.value.sentAt) < 10 }
        lock.unlock()

        for t in targets {
            let txID = WGCrypto.randomBytes(12)
            lock.lock()
            pendingSTUN[txID] = STUNProbe(regionID: t.regionID, sentAt: now)
            lock.unlock()
            let req = Self.buildSTUNBindingRequest(txID: txID)
            udpTransport.send(req, to: .udp(host: t.host, port: t.port))
        }
    }

    private func handleSTUNResponse(_ resp: STUNResponse) {
        let now = Date()
        lock.lock()
        guard let probe = pendingSTUN.removeValue(forKey: resp.txID) else {
            lock.unlock()
            return
        }
        let rtt = now.timeIntervalSince(probe.sentAt)
        regionRTTs[probe.regionID] = rtt
        let map = derpMap
        var homeChanged = false
        var chosenRegion = homeRegionID
        var chosenRTT = rtt
        var chosenCode = ""
        if let map, let best = bestDERPRegionLocked(map: map) {
            let currentRTT = homeRegionID > 0 ? regionRTTs[homeRegionID] : nil
            let shouldSwitch: Bool
            if homeRegionID == 0 || currentRTT == nil {
                shouldSwitch = true
            } else if best.regionID != homeRegionID, let cur = currentRTT {
                // 迟滞阈值 15ms，避免多个近邻 DERP 之间频繁抖动
                shouldSwitch = (best.rtt + 0.015 < cur)
            } else {
                shouldSwitch = false
            }
            if shouldSwitch {
                homeRegionID = best.regionID
                chosenRegion = best.regionID
                chosenRTT = best.rtt
                chosenCode = map.Regions?["\(best.regionID)"]?.RegionCode ?? "derp-\(best.regionID)"
                homeChanged = true
                homeFallbackTimer?.cancel()
                homeFallbackTimer = nil
            }
        }
        let addedPublic = stunPublicEndpoints.insert(resp.mappedEndpoint).inserted
        let homeCb = onHomeDERPChanged
        lock.unlock()

        if homeChanged {
            Diag.log("ts", "STUN 选优 HomeDERP -> region=\(chosenRegion)(\(chosenCode)) rtt=\(Int(chosenRTT * 1000))ms public=\(resp.mappedEndpoint)")
            ensureDERPConnected(regionID: chosenRegion, preferred: true)
            homeCb?(chosenRegion)
        }
        if addedPublic || homeChanged {
            refreshLocalEndpoints(forceNotify: true)
        }
    }

    /// STUN（UDP 3478）全部无响应时，通过物理网卡直连 TCP 建连测量 DERP 延迟（1 RTT，比 HTTPS /derp/latency-check 更快且完全绕过 utun）。
    private func probeDERPTCPFallback(map: TSControlTypes.DERPMap) {
        guard let regions = map.Regions else { return }
        let usable = regions.values.filter { $0.canServeDERP && $0.Avoid != true }
        let custom = usable.filter { $0.RegionID >= 900 }.sorted { $0.RegionID < $1.RegionID }
        let official = usable.filter { $0.RegionID < 900 }.sorted { $0.RegionID < $1.RegionID }.prefix(6)
        let candidates = Array(custom) + Array(official)
        guard !candidates.isEmpty else { return }

        let probeQueue = queue
        for region in candidates {
            guard let node = region.Nodes?.first(where: { $0.STUNOnly != true }) else { continue }
            let host = node.effectiveDialHost
            guard !host.isEmpty else { continue }
            let port = node.effectiveDERPPort
            let rid = region.RegionID
            let code = region.RegionCode ?? "derp-\(rid)"
            let sentAt = Date()
            DirectEgress.dial(host: host, port: port, queue: probeQueue) { [weak self] result in
                guard let self else { return }
                guard case let .success(stream) = result else { return }
                stream.cancel()
                let rtt = Date().timeIntervalSince(sentAt)
                self.recordTCPDERPProbeRTT(regionID: rid, code: code, rtt: rtt)
            }
        }
    }

    private func recordTCPDERPProbeRTT(regionID: Int, code: String, rtt: TimeInterval) {
        lock.lock()
        guard running else { lock.unlock(); return }
        regionRTTs[regionID] = rtt
        guard let map = derpMap, let best = bestDERPRegionLocked(map: map) else {
            lock.unlock()
            return
        }
        let currentRTT = homeRegionID > 0 ? regionRTTs[homeRegionID] : nil
        let shouldSwitch: Bool
        if homeRegionID == 0 || currentRTT == nil {
            shouldSwitch = true
        } else if best.regionID != homeRegionID, let cur = currentRTT {
            shouldSwitch = (best.rtt + 0.015 < cur)
        } else {
            shouldSwitch = false
        }
        var homeChanged = false
        var chosenRegion = homeRegionID
        var chosenCode = code
        if shouldSwitch {
            homeRegionID = best.regionID
            chosenRegion = best.regionID
            chosenCode = map.Regions?["\(best.regionID)"]?.RegionCode ?? "derp-\(best.regionID)"
            homeChanged = true
            homeFallbackTimer?.cancel()
            homeFallbackTimer = nil
        }
        let homeCb = onHomeDERPChanged
        lock.unlock()

        if homeChanged {
            Diag.log("ts", "TCP 选优 HomeDERP -> region=\(chosenRegion)(\(chosenCode)) rtt=\(Int(best.rtt * 1000))ms")
            ensureDERPConnected(regionID: chosenRegion, preferred: true)
            homeCb?(chosenRegion)
            refreshLocalEndpoints(forceNotify: true)
        }
    }

    /// 轻量 NAT-PMP (RFC 6886) 自动端口映射：向默认网关 UDP:5351 请求公网 IP 与本机 WireGuard UDP 端口映射。
    private func requestNATPMPMapping() {
        let localPort = udpTransport.boundPort4
        guard localPort > 0 else { return }
        natpmpQueue.async { [weak self] in
            guard let self, let gw = Self.defaultIPv4Gateway() else { return }
            guard let transport = DirectUDPTransport(host: gw, port: 5351) else { return }
            defer { transport.close() }

            // Step 1: External Address Request (version=0, op=0)
            let extReq = Data([0x00, 0x00])
            guard transport.send(extReq, host: gw, port: 5351) == nil,
                  let extResp = transport.receive(),
                  extResp.payload.count >= 12,
                  extResp.payload[0] == 0x00, extResp.payload[1] == 0x80,
                  extResp.payload[2] == 0x00, extResp.payload[3] == 0x00 else { return }
            let extIP = "\(extResp.payload[8]).\(extResp.payload[9]).\(extResp.payload[10]).\(extResp.payload[11])"
            guard Self.isPublicUnicastIP(extIP) else { return }

            // Step 2: Map UDP Port Request (version=0, op=1, internalPort, externalPort, lifetime=3600s)
            var mapReq = Data(capacity: 12)
            mapReq.append(contentsOf: [0x00, 0x01, 0x00, 0x00])
            mapReq.append(UInt8(localPort >> 8)); mapReq.append(UInt8(localPort & 0xFF))
            mapReq.append(UInt8(localPort >> 8)); mapReq.append(UInt8(localPort & 0xFF))
            let lifetime: UInt32 = 3600
            mapReq.append(UInt8((lifetime >> 24) & 0xFF))
            mapReq.append(UInt8((lifetime >> 16) & 0xFF))
            mapReq.append(UInt8((lifetime >> 8) & 0xFF))
            mapReq.append(UInt8(lifetime & 0xFF))
            guard transport.send(mapReq, host: gw, port: 5351) == nil,
                  let mapResp = transport.receive(),
                  mapResp.payload.count >= 16,
                  mapResp.payload[0] == 0x00, mapResp.payload[1] == 0x81,
                  mapResp.payload[2] == 0x00, mapResp.payload[3] == 0x00 else { return }
            let mappedPort = (UInt16(mapResp.payload[10]) << 8) | UInt16(mapResp.payload[11])
            guard mappedPort > 0 else { return }
            let ep = "\(extIP):\(mappedPort)"
            self.lock.lock()
            let inserted = self.stunPublicEndpoints.insert(ep).inserted
            self.lock.unlock()
            if inserted {
                Diag.log("ts", "NAT-PMP 端口映射成功 -> \(ep) (local=\(localPort), gw=\(gw))")
                self.refreshLocalEndpoints(forceNotify: true)
            }
        }
    }

    private static func defaultIPv4Gateway() -> String? {
        guard let store = SCDynamicStoreCreate(nil, "FlameTSNATPMP" as CFString, nil, nil),
              let dict = SCDynamicStoreCopyValue(store, "State:/Network/Global/IPv4" as CFString) as? [String: Any],
              let router = dict["Router"] as? String, !router.isEmpty else {
            return nil
        }
        return router
    }

    private func refreshLocalEndpoints(forceNotify: Bool = false) {
        let p4 = udpTransport.boundPort4
        let p6 = udpTransport.boundPort6
        var eps: [String] = []
        if p4 > 0 || p6 > 0 {
            var ifap: UnsafeMutablePointer<ifaddrs>?
            if getifaddrs(&ifap) == 0, let first = ifap {
                defer { freeifaddrs(first) }
                var cur: UnsafeMutablePointer<ifaddrs>? = first
                while let ptr = cur {
                    let ifa = ptr.pointee
                    cur = ifa.ifa_next
                    guard let addr = ifa.ifa_addr else { continue }
                    let name = String(cString: ifa.ifa_name)
                    if name.hasPrefix("lo") || name.hasPrefix("utun") { continue }
                    let flags = Int32(ifa.ifa_flags)
                    guard (flags & IFF_UP) != 0, (flags & IFF_LOOPBACK) == 0 else { continue }
                    let family = Int32(addr.pointee.sa_family)
                    if family == AF_INET, p4 > 0 {
                        var sin = sockaddr_in()
                        memcpy(&sin, addr, MemoryLayout<sockaddr_in>.size)
                        var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
                        var inAddr = sin.sin_addr
                        inet_ntop(AF_INET, &inAddr, &buf, socklen_t(INET_ADDRSTRLEN))
                        let ip = String(cString: buf)
                        if !ip.hasPrefix("169.254.") && !ip.hasPrefix("100.64.") {
                            let ep = "\(ip):\(p4)"
                            if !eps.contains(ep) { eps.append(ep) }
                        }
                    } else if family == AF_INET6, p6 > 0 {
                        var sin6 = sockaddr_in6()
                        memcpy(&sin6, addr, MemoryLayout<sockaddr_in6>.size)
                        let bytes = withUnsafeBytes(of: &sin6.sin6_addr) { Array($0) }
                        // 跳过 link-local (fe80::/10) 与 Tailscale ULA (fd7a::/16)
                        if bytes[0] == 0xfe && (bytes[1] & 0xc0) == 0x80 { continue }
                        if bytes[0] == 0xfd && bytes[1] == 0x7a { continue }
                        var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
                        var in6 = sin6.sin6_addr
                        inet_ntop(AF_INET6, &in6, &buf, socklen_t(INET6_ADDRSTRLEN))
                        let ip = String(cString: buf)
                        let ep = "[\(ip)]:\(p6)"
                        if !eps.contains(ep) { eps.append(ep) }
                    }
                }
            }
        }

        lock.lock()
        for pub in stunPublicEndpoints.sorted() where !eps.contains(pub) {
            eps.insert(pub, at: 0)
        }
        let changed = (eps != localEndpoints)
        localEndpoints = eps
        let home = homeRegionID
        let cb = onEndpointsChanged
        lock.unlock()

        if changed || forceNotify {
            cb?(eps, home)
        }
    }
}
