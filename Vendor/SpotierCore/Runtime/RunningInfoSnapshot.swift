import Darwin
import Foundation

/// `running_info` 快照。
///
/// 字段名与官方 EasyTier 的 `RunningInfo` JSON 保持一致（`dev_name` /
/// `my_node_info` / `routes` / `peers` …），App 侧与 UI 直接消费这份结构。
struct RunningInfoSnapshot: Codable, Equatable {
    var devName: String
    var myNodeInfo: NodeInfo?
    var events: [String]
    var routes: [Route]
    var peers: [PeerInfo]
    var peerRoutePairs: [PeerRoutePair]
    var running: Bool
    var errorMsg: String?

    enum CodingKeys: String, CodingKey {
        case devName = "dev_name"
        case myNodeInfo = "my_node_info"
        case events, routes, peers, running
        case peerRoutePairs = "peer_route_pairs"
        case errorMsg = "error_msg"
    }

    static func make(
        localIdentity: NodeIdentity?,
        configuration: MeshEngineConfiguration?,
        peerStore: PeerStore,
        routeTable: MeshRouteTable,
        natResult: NATDetectionResult?,
        events: [MeshEngineEvent],
        running: Bool,
        errorMessage: String?,
        peerTrafficStats: [PeerID: PeerConnectionStats] = [:],
        sessions: [PeerID: PeerSession] = [:]
    ) -> RunningInfoSnapshot {
        let routeRows = routeTable.routes.map { route in
            makeRoute(
                route,
                peer: peerStore.peer(id: route.ownerPeerID),
                stats: peerTrafficStats[route.ownerPeerID],
                sessions: sessions
            )
        }
        let peerRows = peerStore.peers.map { peer in
            makePeerInfo(
                peer: peer,
                configuration: configuration,
                stats: peerTrafficStats[peer.id] ?? PeerConnectionStats(),
                session: sessions[peer.id]
            )
        }

        return RunningInfoSnapshot(
            devName: localIdentity?.hostname ?? "",
            myNodeInfo: localIdentity.map { identity in
                NodeInfo(
                    identity: identity,
                    configuration: configuration,
                    natResult: natResult
                )
            },
            events: events.map(\.runningInfoText),
            routes: routeRows,
            peers: peerRows,
            peerRoutePairs: routeRows.map { route in
                PeerRoutePair(
                    route: route,
                    peer: peerRows.first { $0.peerID == route.peerID }
                )
            },
            running: running,
            errorMsg: errorMessage
        )
    }

    func jsonData() throws -> Data {
        try JSONEncoder().encode(self)
    }

    private static func makeRoute(
        _ route: MeshRoute,
        peer: Peer?,
        stats: PeerConnectionStats?,
        sessions: [PeerID: PeerSession]
    ) -> Route {
        let transport = sessions[route.ownerPeerID]?.transport
        return Route(
            peerID: runningInfoPeerID(route.ownerPeerID),
            ipv4Address: route.ipv4.flatMap(IPv4CIDR.init),
            ipv6Address: route.ipv6.flatMap(IPv6CIDR.init),
            nextHopPeerID: runningInfoPeerID(route.nextHopPeerID),
            cost: route.cost,
            pathLatency: stats?.latencyUs ?? 0,
            proxyCIDRs: route.proxyCIDRs,
            hostname: peer?.hostname ?? "",
            instID: "",
            version: peer?.version ?? "",
            nextHopPeerIDLatencyFirst: nil,
            costLatencyFirst: nil,
            pathLatencyLatencyFirst: nil,
            featureFlag: PeerFeatureFlag(
                isPublicServer: peer?.isPublicServer ?? false,
                avoidRelayData: !route.isDirect,
                kcpInput: false,
                noRelayKCP: false,
                supportConnectionListSync: false,
                needP2P: transport != .direct,
                disableP2P: false
            )
        )
    }

    private static func makePeerInfo(
        peer: Peer,
        configuration: MeshEngineConfiguration?,
        stats: PeerConnectionStats,
        session: PeerSession?
    ) -> PeerInfo {
        let endpoint = peer.preferredEndpoint
        let tunnel = makeTunnelInfo(
            endpoint: endpoint,
            configuration: configuration,
            direct: peer.directEndpoint != nil
        )
        let connectionID = connectionUUID(peerID: peer.id, endpoint: endpoint)
        return PeerInfo(
            peerID: runningInfoPeerID(peer.id),
            connections: [
                PeerConnectionInfo(
                    connectionID: uuidString(connectionID),
                    localPeerID: 0,
                    isClient: peer.directEndpoint == nil,
                    peerID: runningInfoPeerID(peer.id),
                    features: session?.transport == .direct ? ["p2p"] : ["relay"],
                    tunnel: tunnel,
                    stats: stats,
                    lossRate: 0,
                    networkName: configuration?.networkName,
                    isClosed: session?.health == .stale
                )
            ],
            defaultConnectionID: connectionID,
            directlyConnectedConnectionIDs: peer.directEndpoint == nil ? [] : [connectionID]
        )
    }

    private static func makeTunnelInfo(
        endpoint: TransportEndpoint?,
        configuration: MeshEngineConfiguration?,
        direct: Bool
    ) -> TunnelInfo? {
        guard let endpoint else { return nil }
        let listener = (configuration?.mappedListeners ?? [])
            .first { $0.hasPrefix("udp://") }
            ?? (configuration?.listeners ?? []).first { $0.hasPrefix("udp://") }
            ?? "udp://0.0.0.0"
        return TunnelInfo(
            tunnelType: direct ? "udp" : "relay",
            localAddress: URLString(url: listener),
            remoteAddress: URLString(url: "udp://\(endpoint.host):\(endpoint.port)")
        )
    }

    private static func connectionUUID(peerID: PeerID, endpoint: TransportEndpoint?) -> UUIDParts {
        UUIDParts(
            part1: UInt32(truncatingIfNeeded: peerID.rawValue >> 32),
            part2: UInt32(truncatingIfNeeded: peerID.rawValue),
            part3: UInt32(endpoint?.port ?? 0),
            part4: endpoint.map { UInt32(truncatingIfNeeded: MeshRouteTable.parseIPv4($0.host) ?? 0) } ?? 0
        )
    }

    private static func uuidString(_ uuid: UUIDParts) -> String {
        String(format: "%08x-%08x-%08x-%08x", uuid.part1, uuid.part2, uuid.part3, uuid.part4)
    }

    private static func runningInfoPeerID(_ peerID: PeerID) -> Int {
        // 官方 peer_id 是 u64，JSON 里用十进制整数；Int 在 64 位平台放得下。
        Int(bitPattern: UInt(peerID.rawValue))
    }
}

extension RunningInfoSnapshot {
    struct NodeInfo: Codable, Equatable {
        var virtualIPv4: IPv4CIDR?
        var virtualIPv6: IPv6CIDR?
        var hostname: String
        var version: String
        var ips: IPList?
        var stunInfo: STUNInfo?
        var listeners: [URLString]?
        var vpnPortalConfig: String?
        var peerID: Int

        init(
            identity: NodeIdentity,
            configuration: MeshEngineConfiguration?,
            natResult: NATDetectionResult?
        ) {
            virtualIPv4 = identity.virtualIPv4.flatMap { IPv4CIDR($0) }
            virtualIPv6 = identity.virtualIPv6.flatMap { IPv6CIDR($0) }
            hostname = identity.hostname
            version = "swift-core/2"
            let configuredListeners = (configuration?.listeners ?? [])
                + (configuration?.mappedListeners ?? [])
            let listenerURLs = configuredListeners.map(URLString.init(url:))
            ips = IPList(
                listeners: listenerURLs,
                publicIPv4: natResult?.mappedEndpoints.first.flatMap {
                    IPv4Address($0.host)
                }
            )
            stunInfo = natResult.map(STUNInfo.init(result:))
            listeners = listenerURLs
            vpnPortalConfig = nil
            peerID = RunningInfoSnapshot.runningInfoPeerID(identity.peerID)
        }

        enum CodingKeys: String, CodingKey {
            case virtualIPv4 = "virtual_ipv4"
            case virtualIPv6 = "virtual_ipv6"
            case hostname, version, ips, listeners
            case stunInfo = "stun_info"
            case vpnPortalConfig = "vpn_portal_cfg"
            case peerID = "peer_id"
        }
    }

    struct IPList: Codable, Equatable {
        var publicIPv4: IPv4Address?
        var interfaceIPv4s: [IPv4Address]?
        var publicIPv6: IPv6Address?
        var interfaceIPv6s: [IPv6Address]?
        var listeners: [URLString]?

        init(listeners: [URLString], publicIPv4: IPv4Address? = nil) {
            self.listeners = listeners
            self.publicIPv4 = publicIPv4
        }

        enum CodingKeys: String, CodingKey {
            case publicIPv4 = "public_ipv4"
            case interfaceIPv4s = "interface_ipv4s"
            case publicIPv6 = "public_ipv6"
            case interfaceIPv6s = "interface_ipv6s"
            case listeners
        }
    }

    struct Route: Codable, Equatable {
        var peerID: Int
        var ipv4Address: IPv4CIDR?
        var ipv6Address: IPv6CIDR?
        var nextHopPeerID: Int
        var cost: Int
        var pathLatency: Int
        var proxyCIDRs: [String]
        var hostname: String
        var stunInfo: STUNInfo?
        var instID: String
        var version: String
        var nextHopPeerIDLatencyFirst: UInt?
        var costLatencyFirst: Int?
        var pathLatencyLatencyFirst: Int?
        var featureFlag: PeerFeatureFlag?

        enum CodingKeys: String, CodingKey {
            case peerID = "peer_id"
            case ipv4Address = "ipv4_addr"
            case ipv6Address = "ipv6_addr"
            case nextHopPeerID = "next_hop_peer_id"
            case cost
            case pathLatency = "path_latency"
            case proxyCIDRs = "proxy_cidrs"
            case hostname
            case stunInfo = "stun_info"
            case instID = "inst_id"
            case version
            case nextHopPeerIDLatencyFirst = "next_hop_peer_id_latency_first"
            case costLatencyFirst = "cost_latency_first"
            case pathLatencyLatencyFirst = "path_latency_latency_first"
            case featureFlag = "feature_flag"
        }

        init(
            peerID: Int,
            ipv4Address: IPv4CIDR?,
            ipv6Address: IPv6CIDR?,
            nextHopPeerID: Int,
            cost: Int,
            pathLatency: Int,
            proxyCIDRs: [String],
            hostname: String,
            instID: String,
            version: String,
            nextHopPeerIDLatencyFirst: UInt? = nil,
            costLatencyFirst: Int? = nil,
            pathLatencyLatencyFirst: Int? = nil,
            featureFlag: PeerFeatureFlag? = nil
        ) {
            self.peerID = peerID
            self.ipv4Address = ipv4Address
            self.ipv6Address = ipv6Address
            self.nextHopPeerID = nextHopPeerID
            self.cost = cost
            self.pathLatency = pathLatency
            self.proxyCIDRs = proxyCIDRs
            self.hostname = hostname
            self.instID = instID
            self.version = version
            self.nextHopPeerIDLatencyFirst = nextHopPeerIDLatencyFirst
            self.costLatencyFirst = costLatencyFirst
            self.pathLatencyLatencyFirst = pathLatencyLatencyFirst
            self.featureFlag = featureFlag
        }
    }

    struct PeerInfo: Codable, Equatable {
        var peerID: Int
        var connections: [PeerConnectionInfo]
        var defaultConnectionID: UUIDParts?
        var directlyConnectedConnectionIDs: [UUIDParts]

        enum CodingKeys: String, CodingKey {
            case peerID = "peer_id"
            case connections = "conns"
            case defaultConnectionID = "default_conn_id"
            case directlyConnectedConnectionIDs = "directly_connected_conns"
        }
    }

    struct PeerConnectionInfo: Codable, Equatable {
        var connectionID: String
        var localPeerID: Int
        var isClient: Bool
        var peerID: Int
        var features: [String]
        var tunnel: TunnelInfo?
        var stats: PeerConnectionStats?
        var lossRate: Double
        var networkName: String?
        var isClosed: Bool?

        enum CodingKeys: String, CodingKey {
            case connectionID = "conn_id"
            case localPeerID = "my_peer_id"
            case isClient = "is_client"
            case peerID = "peer_id"
            case features, tunnel, stats
            case lossRate = "loss_rate"
            case networkName = "network_name"
            case isClosed = "is_closed"
        }

        init(
            connectionID: String,
            localPeerID: Int,
            isClient: Bool,
            peerID: Int,
            features: [String],
            tunnel: TunnelInfo?,
            stats: PeerConnectionStats?,
            lossRate: Double,
            networkName: String?,
            isClosed: Bool?
        ) {
            self.connectionID = connectionID
            self.localPeerID = localPeerID
            self.isClient = isClient
            self.peerID = peerID
            self.features = features
            self.tunnel = tunnel
            self.stats = stats
            self.lossRate = lossRate
            self.networkName = networkName
            self.isClosed = isClosed
        }
    }

    struct PeerConnectionStats: Codable, Equatable {
        var rxBytes = 0
        var txBytes = 0
        var rxPackets = 0
        var txPackets = 0
        var latencyUs = 0

        enum CodingKeys: String, CodingKey {
            case rxBytes = "rx_bytes"
            case txBytes = "tx_bytes"
            case rxPackets = "rx_packets"
            case txPackets = "tx_packets"
            case latencyUs = "latency_us"
        }

        init() {}

        init(from decoder: Decoder) throws {
            let container = try decoder.container(keyedBy: CodingKeys.self)
            rxBytes = try container.decodeIfPresent(Int.self, forKey: .rxBytes) ?? 0
            txBytes = try container.decodeIfPresent(Int.self, forKey: .txBytes) ?? 0
            rxPackets = try container.decodeIfPresent(Int.self, forKey: .rxPackets) ?? 0
            txPackets = try container.decodeIfPresent(Int.self, forKey: .txPackets) ?? 0
            latencyUs = try container.decodeIfPresent(Int.self, forKey: .latencyUs) ?? 0
        }
    }

    struct PeerRoutePair: Codable, Equatable {
        var route: Route
        var peer: PeerInfo?
    }

    struct TunnelInfo: Codable, Equatable {
        var tunnelType: String
        var localAddress: URLString
        var remoteAddress: URLString

        enum CodingKeys: String, CodingKey {
            case tunnelType = "tunnel_type"
            case localAddress = "local_addr"
            case remoteAddress = "remote_addr"
        }
    }

    struct STUNInfo: Codable, Equatable {
        var udpNATType = 0
        var tcpNATType = 0
        var lastUpdateTime: TimeInterval = 0
        var publicIPs: [String] = []
        var minPort: Int?
        var maxPort: Int?

        init() {}

        init(result: NATDetectionResult) {
            udpNATType = Int(result.type.rawValue)
            tcpNATType = 0
            lastUpdateTime = result.detectedAt.timeIntervalSince1970
            publicIPs = result.publicIPs
            minPort = result.minPort.map(Int.init)
            maxPort = result.maxPort.map(Int.init)
        }

        enum CodingKeys: String, CodingKey {
            case udpNATType = "udp_nat_type"
            case tcpNATType = "tcp_nat_type"
            case lastUpdateTime = "last_update_time"
            case publicIPs = "public_ip"
            case minPort = "min_port"
            case maxPort = "max_port"
        }

        init(from decoder: Decoder) throws {
            let container = try decoder.container(keyedBy: CodingKeys.self)
            udpNATType = try container.decodeIfPresent(Int.self, forKey: .udpNATType) ?? 0
            tcpNATType = try container.decodeIfPresent(Int.self, forKey: .tcpNATType) ?? 0
            lastUpdateTime = try container.decodeIfPresent(TimeInterval.self, forKey: .lastUpdateTime) ?? 0
            publicIPs = try container.decodeIfPresent([String].self, forKey: .publicIPs) ?? []
            minPort = try container.decodeIfPresent(Int.self, forKey: .minPort)
            maxPort = try container.decodeIfPresent(Int.self, forKey: .maxPort)
        }
    }

    struct PeerFeatureFlag: Codable, Equatable {
        var isPublicServer = false
        var avoidRelayData = false
        var kcpInput = false
        var noRelayKCP = false
        var supportConnectionListSync = false
        var needP2P = false
        var disableP2P = false

        enum CodingKeys: String, CodingKey {
            case isPublicServer = "is_public_server"
            case avoidRelayData = "avoid_relay_data"
            case kcpInput = "kcp_input"
            case noRelayKCP = "no_relay_kcp"
            case supportConnectionListSync = "support_conn_list_sync"
            case needP2P = "need_p2p"
            case disableP2P = "disable_p2p"
        }
    }

    struct URLString: Codable, Equatable {
        var url: String

        init(url: String) {
            self.url = url
        }
    }

    struct UUIDParts: Codable, Equatable {
        var part1: UInt32
        var part2: UInt32
        var part3: UInt32
        var part4: UInt32
    }

    struct IPv4CIDR: Codable, Equatable {
        var address: IPv4Address
        var networkLength: Int

        init?(_ cidr: String) {
            let parts = cidr.split(separator: "/", maxSplits: 1).map(String.init)
            let addressString = parts[0]
            let length = parts.count == 2 ? Int(parts[1]) : 32
            guard let address = IPv4Address(addressString),
                  let length,
                  (0...32).contains(length) else {
                return nil
            }
            self.address = address
            networkLength = length
        }

        enum CodingKeys: String, CodingKey {
            case address
            case networkLength = "network_length"
        }
    }

    struct IPv4Address: Codable, Equatable {
        var addr: UInt32

        init?(_ string: String) {
            let bytes = string.split(separator: ".").compactMap { UInt32($0) }
            guard bytes.count == 4 else { return nil }
            addr = (bytes[0] << 24) | (bytes[1] << 16) | (bytes[2] << 8) | bytes[3]
        }
    }

    struct IPv6CIDR: Codable, Equatable {
        var address: IPv6Address
        var networkLength: Int

        init?(_ cidr: String) {
            let parts = cidr.split(separator: "/", maxSplits: 1).map(String.init)
            let addressString = parts[0]
            let length = parts.count == 2 ? Int(parts[1]) : 128
            guard let address = IPv6Address(addressString),
                  let length,
                  (0...128).contains(length) else {
                return nil
            }
            self.address = address
            networkLength = length
        }

        enum CodingKeys: String, CodingKey {
            case address
            case networkLength = "network_length"
        }
    }

    struct IPv6Address: Codable, Equatable {
        var part1: UInt32
        var part2: UInt32
        var part3: UInt32
        var part4: UInt32

        init?(_ string: String) {
            var addr = in6_addr()
            guard inet_pton(AF_INET6, string, &addr) == 1 else {
                return nil
            }
            let data = withUnsafeBytes(of: addr) { Data($0) }
            part1 = data.readUInt32(at: 0)
            part2 = data.readUInt32(at: 4)
            part3 = data.readUInt32(at: 8)
            part4 = data.readUInt32(at: 12)
        }
    }
}

private extension MeshEngineEvent {
    var runningInfoText: String {
        switch self {
        case .statusChanged(let status):
            return "status_changed: \(status)"
        case .peerChanged:
            return "peer_changed"
        case .routeChanged:
            return "route_changed"
        case .logLine(let line):
            return line
        case .fatalError(let message):
            return "fatal_error: \(message)"
        }
    }
}
