import CryptoKit
import Darwin
import Foundation

/// EasyTier v2.6.x 线协议节点（TCP 传输）。
///
/// 与官方 `easytier-core` 的语义对齐：
///   - legacy handshake（magic `0xd1e1a5e1`，version 1）+ network secret digest
///   - 网络级 AES-GCM 数据面
///   - OSPF 式路由同步（`OspfRouteRpc/SyncRouteInfo` + `RpcPacket`）
///   - 数据包按最终 `to_peer_id` 寻址，中间节点按路由表转发（中继）
///
/// 未实现：secure mode（Noise_XX）、UDP/WS/QUIC 传输、NAT 打洞、子网代理的
/// 内核 NAT、出口节点、PeerCenter。TCP 直连 + 经官方节点中继已经可以完成
/// 加入网络 / 路由 / ICMP / 访问网内服务。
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
        var lastSeen: Date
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
    /// 与官方默认一致；secure session 用它协商收发算法。
    let encryptionAlgorithm = "aes-gcm"
    private let outboundContinuation: AsyncStream<PacketTunnelPacket>.Continuation

    /// 内核 → 上层（utun）的同步回调；EasyTierEngine 用它替代 AsyncStream 消费。
    var outboundHandler: ((Data) -> Void)?
    /// 路由变化回调：EasyTierEngine 重新生成 dispatcher 路由。
    var routesChanged: (() -> Void)?

    private(set) var virtualIPv4: String?
    private(set) var virtualIPv4NetworkLength = 24
    private(set) var hostname = "spoter"

    // MARK: - 内部状态

    private let stateLock = NSLock()
    private var configuration: MeshEngineConfiguration?
    private var links: [UInt32: ETPeerLink] = [:]
    private var routes: [UInt32: RouteInfo] = [:]
    private var directPeers: Set<UInt32> = []
    private var announcedPeers: [UInt32: Set<UInt32>] = [:]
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
    private var advertisedRoutes: [String] = []
    private var exitNodes: [String] = []
    private var listenerSockets: [ETTCPSocket] = []
    private var udpListeners: [ETUDPListener] = []
    private var tickTimer: DispatchSourceTimer?
    private var dialTimer: DispatchSourceTimer?
    private var pendingDials: Set<String> = []
    private var tickCount = 0
    private var events: [String] = []
    private var lastError: String?
    private var startedAt = Date()

    init(deviceSeed: Data) {
        var hasher = SHA256()
        hasher.update(data: deviceSeed)
        hasher.update(data: Data("easytier-wire-peer-id".utf8))
        let digest = Data(hasher.finalize())
        // 与官方一样只用 32 位 peer id；避开 0（官方默认无效值）。
        var value = digest.etReadUInt32BE(at: 0)
        if value == 0 { value = 0x5F0A_1D01 }
        localPeerID = value
        let stream = AsyncStream<PacketTunnelPacket>.makeStream()
        outboundPackets = stream.stream
        outboundContinuation = stream.continuation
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
        crypto = ETNetworkCrypto(networkSecret: secret)
        secureModeEnabled = configuration.secureMode
        if let privateKey = configuration.secureModePrivateKey,
           let pair = ETNoiseKeyPair(base64PrivateKey: privateKey) {
            secureKeyPair = pair
        } else {
            secureKeyPair = ETNoiseKeyPair.generate()
        }
        self.configuration = configuration
        hostname = Self.sanitizeHostname(configuration.instanceName ?? Host.current().localizedName ?? "spoter")
        if let raw = configuration.virtualIPv4 {
            let parts = raw.split(separator: "/", maxSplits: 1).map(String.init)
            if let address = parts.first, Self.isIPv4(address) {
                localIPv4 = address
                if parts.count == 2, let length = Int(parts[1]) {
                    virtualIPv4NetworkLength = length
                }
            }
        } else {
            localIPv4 = Self.defaultIPv4(seed: name + secret, deviceSeed: Data("\(localPeerID)".utf8))
        }
        virtualIPv4 = "\(localIPv4)/\(virtualIPv4NetworkLength)"
        advertisedRoutes = configuration.advertisedRoutes
            .compactMap(Self.normalizedCIDR)
        exitNodes = configuration.exitNodes
        startedAt = Date()
        events.removeAll()
        lastError = nil
        resetRoutesForStart()

        seedSelfRoute()
        status = .running
        startListeners(configuration.listeners)
        startDialTimer()
        startTickTimer()

        log(
            "started peer=\(localPeerID) ip=\(virtualIPv4 ?? "-") name=\(name) secure=\(secureModeEnabled) "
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

    /// 同步收尾，避免在 async 上下文里直接用 NSLock（Swift 6 会报错）。
    private func stopInternal() -> ([ETPeerLink], [ETTCPSocket], [ETUDPListener]) {
        status = .stopped
        tickTimer?.cancel()
        tickTimer = nil
        dialTimer?.cancel()
        dialTimer = nil
        stateLock.lock()
        defer { stateLock.unlock() }
        let currentLinks = Array(links.values)
        links.removeAll()
        directPeers.removeAll()
        announcedPeers.removeAll()
        let currentListeners = listenerSockets
        listenerSockets.removeAll()
        let currentUDPListeners = udpListeners
        udpListeners.removeAll()
        return (currentLinks, currentListeners, currentUDPListeners)
    }

    // MARK: - 对外查询

    func runningInfoData() -> Data? {
        stateLock.lock()
        let routesSnapshot = routes.values.filter { $0.peerID != localPeerID }
        let linksSnapshot = Array(links.values)
        let currentVirtualIPv4 = virtualIPv4
        stateLock.unlock()

        var routeRows: [[String: Any]] = []
        for route in routesSnapshot.sorted(by: { $0.peerID < $1.peerID }) {
            var row: [String: Any] = [
                "peer_id": Int(route.peerID),
                "next_hop_peer_id": Int(nextHopPeerID(for: route.peerID) ?? route.peerID),
                "cost": Int(route.cost),
                "path_latency": 0,
                "proxy_cidrs": route.proxyCIDRs,
                "hostname": route.hostname,
                "inst_id": "",
                "version": route.agentVersion,
            ]
            if let ip = route.ipv4, let value = Self.ipv4Value(ip) {
                row["ipv4_addr"] = [
                    "address": ["addr": Int(value)],
                    "network_length": route.networkLength,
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

        var info: [String: Any] = [
            "dev_name": hostname,
            "my_node_info": [
                "hostname": hostname,
                "version": "2.6.4-wire",
                "peer_id": Int(localPeerID),
            ],
            "events": events,
            "routes": routeRows,
            "peers": peerRows,
            "peer_route_pairs": [],
            "running": status == .running,
        ]
        if let currentVirtualIPv4,
           let address = currentVirtualIPv4.split(separator: "/").first,
           let value = Self.ipv4Value(String(address)) {
            info["my_node_info"] = [
                "virtual_ipv4": [
                    "address": ["addr": Int(value)],
                    "network_length": virtualIPv4NetworkLength,
                ],
                "hostname": hostname,
                "version": "2.6.4-wire",
                "peer_id": Int(localPeerID),
            ]
        }
        if let lastError {
            info["error_msg"] = lastError
        }
        return try? JSONSerialization.data(withJSONObject: info, options: [])
    }

    func magicDNSAnswer(dnsQuery: Data) -> Data? {
        guard let configuration, configuration.magicDNS else { return nil }
        stateLock.lock()
        let routeSnapshot = routes.values
        stateLock.unlock()
        var records: [MagicDNSResponder.Record] = [
            MagicDNSResponder.Record(hostname: hostname, ipv4: localIPv4, ipv6: nil),
        ]
        for route in routeSnapshot where route.peerID != localPeerID {
            guard !route.hostname.isEmpty, let ip = route.ipv4 else { continue }
            records.append(MagicDNSResponder.Record(hostname: route.hostname, ipv4: ip, ipv6: nil))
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
        let data = packet.data
        guard data.count >= 20, (data[data.startIndex] >> 4) == 4 else {
            // 目前只支持 IPv4；IPv6 路由/对端管理尚未实现。
            return
        }
        let destination = Self.ipv4String(data.etReadUInt32BE(at: 16))
        guard let destinationPeer = routePeerID(forIPv4: destination),
              destinationPeer != localPeerID else {
            return
        }
        guard let link = nextHopLink(for: destinationPeer) else {
            log("无可用链路，丢弃发往 \(destination) 的包")
            return
        }
        do {
            try link.sendData(data, to: destinationPeer)
        } catch {
            log("发送数据包失败：\(error.localizedDescription)")
        }
    }

    // MARK: - 链路管理

    func linkClosed(_ link: ETPeerLink) {
        stateLock.lock()
        if links[link.remotePeerID] === link {
            links.removeValue(forKey: link.remotePeerID)
            directPeers.remove(link.remotePeerID)
            announcedPeers[link.remotePeerID] = nil
        }
        stateLock.unlock()
        log("链路断开 peer=\(link.remotePeerID)")
        routesChanged?()
    }

    private func addLink(_ link: ETPeerLink) {
        stateLock.lock()
        let previous = links[link.remotePeerID]
        links[link.remotePeerID] = link
        directPeers.insert(link.remotePeerID)
        if routes[link.remotePeerID] == nil {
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
                lastSeen: Date()
            )
        }
        stateLock.unlock()
        previous?.close()
        log("链路建立 peer=\(link.remotePeerID) \(link.remoteDescription)")
        routesChanged?()
        // 立即同步一次路由，让对端尽快知道我们。
        sendSync(to: link, force: true)
    }

    func handleRPCRequest(
        from peerID: UInt32,
        transactionID: Int64,
        descriptor: ETProto.RpcDescriptor,
        request: Data,
        completion: @escaping (Data) -> Void
    ) {
        guard descriptor.domain == networkName,
              descriptor.protoName == "OspfRouteRpc",
              descriptor.serviceName == "OspfRouteRpc",
              descriptor.methodIndex == 1 else {
            // PeerCenter 等可选服务不响应；对端会超时但不影响路由。
            return
        }
        var changed = false
        do {
            let syncRequest = try ETProto.SyncRouteRequest.decode(request)
            changed = applyPeerInfos(syncRequest.peerInfos, from: peerID)
            if syncRequest.isInitiator, let link = links[peerID] {
                stateLock.lock()
                announcedPeers[peerID, default: []].formUnion(peerIDSet(syncRequest.peerInfos))
                announcedPeers[peerID, default: []].insert(syncRequest.myPeerID)
                stateLock.unlock()
                _ = link
            }
        } catch {
            log("SyncRouteInfo 解析失败：\(error.localizedDescription) len=\(request.count)")
        }
        let response = ETProto.SyncRouteResponse(
            isInitiator: false,
            sessionID: sessionID
        ).encode()
        completion(response)
        if changed {
            sendSyncToAll(force: false, excluding: peerID)
        }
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
                cost: info.cost,
                agentVersion: info.easytierVersion,
                lastSeen: Date()
            )
            if existing != route {
                routes[info.peerID] = route
                changed = true
            }
        }
        stateLock.unlock()
        if changed { routesChanged?() }
        return changed
    }

    private func peerIDSet(_ infos: [ETProto.RoutePeerInfo]) -> Set<UInt32> {
        Set(infos.map(\.peerID).filter { $0 != 0 })
    }

    // MARK: - OSPF 同步

    private func resetRoutesForStart() {
        stateLock.lock()
        routes.removeAll()
        stateLock.unlock()
    }

    private func seedSelfRoute() {
        var proxies: [String] = advertisedRoutes
        if let virtualIPv4, !proxies.contains(virtualIPv4) {
            // 自己的虚拟地址由 ipv4 字段表达，不重复放进 proxy_cidrs。
        }
        let selfInfo = RouteInfo(
            peerID: localPeerID,
            instanceID: instanceID,
            ipv4: localIPv4,
            networkLength: virtualIPv4NetworkLength,
            proxyCIDRs: proxies,
            hostname: hostname,
            version: selfRouteVersion,
            peerRouteID: peerRouteID,
            cost: 0,
            agentVersion: "2.6.4-wire",
            lastSeen: Date()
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
            ipv4: ETProto.IPv4Inet(address: localIPv4, networkLength: virtualIPv4NetworkLength),
            proxyCIDRs: advertisedRoutes,
            hostname: hostname,
            udpNATType: 0,
            version: selfRouteVersion,
            easytierVersion: "2.6.4-wire",
            featureFlag: 0,
            peerRouteID: peerRouteID,
            networkLength: UInt32(virtualIPv4NetworkLength)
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
                udpNATType: 0,
                version: peer.version,
                easytierVersion: peer.agentVersion,
                featureFlag: 0,
                peerRouteID: peer.peerRouteID,
                networkLength: UInt32(peer.networkLength)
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
        link.rpcCall(descriptor: descriptor, request: request, timeout: 4) { _ in }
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
        if links[peerID] != nil { return peerID }
        for (linkID, peers) in announcedPeers where links[linkID] != nil {
            if peers.contains(peerID) { return linkID }
        }
        return links.keys.min()
    }

    private func nextHopLink(for peerID: UInt32) -> ETPeerLink? {
        stateLock.lock()
        defer { stateLock.unlock() }
        if let direct = links[peerID] { return direct }
        for (linkID, peers) in announcedPeers where peers.contains(peerID) {
            if let link = links[linkID] { return link }
        }
        return links.values.min { $0.remotePeerID < $1.remotePeerID }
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
        // 出口节点：未命中任何路由时走配置的出口。
        for exit in exitNodes {
            if let peer = routes.values.first(where: { $0.ipv4 == exit }) {
                return peer.peerID
            }
        }
        return nil
    }

    // MARK: - 数据面

    func receiveDataPacket(from peerID: UInt32, to destinationPeerID: UInt32, payload: Data) {
        guard payload.count >= 20, (payload[payload.startIndex] >> 4) == 4 else { return }
        let destination = Self.ipv4String(payload.etReadUInt32BE(at: 16))
        // 目标是自己（虚拟 IP）或本机同网段 → 交给 utun/上层。
        if destination == localIPv4 || destinationPeerID == localPeerID {
            outboundContinuation.yield(PacketTunnelPacket(data: payload, protocolFamily: AF_INET))
            outboundHandler?(payload)
            return
        }
        // 否则按官方行为继续转发（中继/多跳）。
        guard let destinationPeer = routePeerID(forIPv4: destination),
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

    // MARK: - 监听与拨号

    private func startListeners(_ listeners: [String]) {
        for raw in listeners {
            guard let endpoint = Self.parseEndpoint(raw, defaultScheme: "tcp") else {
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
                    log("监听 tcp://\(endpoint.host):\(endpoint.port)")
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
                    log("监听 udp://\(endpoint.host):\(endpoint.port)")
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

    private func startDialTimer() {
        let timer = DispatchSource.makeTimerSource(queue: DispatchQueue.global())
        timer.schedule(deadline: .now() + 3, repeating: 3)
        timer.setEventHandler { [weak self] in
            self?.dialConfiguredPeers()
        }
        timer.resume()
        dialTimer = timer
    }

    private func dialConfiguredPeers() {
        guard case .running = status, let configuration else { return }
        for raw in configuration.peers {
            guard let endpoint = Self.parseEndpoint(raw, defaultScheme: "tcp") else { continue }
            let key = "\(endpoint.scheme)://\(endpoint.host):\(endpoint.port)"
            stateLock.lock()
            let alreadyConnected = links.values.contains { $0.remoteDescription == key }
            let dialing = pendingDials.contains(key)
            if !alreadyConnected && !dialing {
                pendingDials.insert(key)
            }
            stateLock.unlock()
            guard !alreadyConnected, !dialing else { continue }

            DispatchQueue.global().async { [weak self] in
                guard let self else { return }
                do {
                    let link: ETPeerLink
                    if endpoint.scheme == "udp" {
                        let connection = try ETUDPConnection.connect(
                            host: endpoint.host,
                            port: endpoint.port
                        )
                        link = try ETPeerLink.connect(
                            engine: self,
                            tunnel: connection,
                            remoteDescription: connection.remoteDescription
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
                    self.stateLock.unlock()
                    self.addLink(link)
                } catch {
                    self.stateLock.lock()
                    self.pendingDials.remove(key)
                    self.stateLock.unlock()
                    self.log("连接 \(raw) 失败：\(error.localizedDescription)")
                }
            }
        }
    }

    private func startTickTimer() {
        let timer = DispatchSource.makeTimerSource(queue: DispatchQueue.global())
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
        stateLock.lock()
        let currentLinks = Array(links.values)
        stateLock.unlock()
        for link in currentLinks {
            link.sendPing()
        }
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
        let cutoff = Date().addingTimeInterval(-90)
        stateLock.lock()
        let expired = routes.values.filter {
            $0.peerID != localPeerID && $0.lastSeen < cutoff && links[$0.peerID] == nil
        }
        for route in expired {
            routes.removeValue(forKey: route.peerID)
        }
        stateLock.unlock()
    }

    // MARK: - 日志/工具

    func log(_ message: String) {
        print("[easytier-wire] \(message)")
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

    private static func normalizedCIDR(_ raw: String) -> String? {
        let text = raw.trimmingCharacters(in: .whitespaces)
        guard !text.isEmpty else { return nil }
        if text.contains("/") { return text }
        if text.contains(":") { return "\(text)/128" }
        return "\(text)/32"
    }

    private static func parseEndpoint(
        _ raw: String,
        defaultScheme: String
    ) -> (scheme: String, host: String, port: UInt16)? {
        var text = raw.trimmingCharacters(in: .whitespaces)
        if !text.contains("://") {
            text = "\(defaultScheme)://\(text)"
        }
        guard let url = URL(string: text),
              let scheme = url.scheme?.lowercased(),
              let host = url.host,
              let port = url.port,
              (1...65535).contains(port) else {
            return nil
        }
        return (scheme, host, UInt16(port))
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
