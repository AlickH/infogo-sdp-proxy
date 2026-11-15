import Foundation

/// 一个已知 peer 的元信息。
///
/// 邻居（直接 hello 过）和远端 peer（由邻居的路由通告得知）都存在这里：
/// 数据面要给远端 peer 加密，需要它的公钥；建会话需要它的 peerID。
struct Peer: Equatable {
    var id: PeerID
    var hostname: String
    var virtualIPv4: String?
    var virtualIPv6: String?
    var publicKey: Data
    /// 曾经收到过它流量的地址（最后一条帧的来源优先）。
    var knownEndpoints: Set<TransportEndpoint>
    var activeEndpoint: TransportEndpoint?
    /// 打洞确认的直连地址。
    var directEndpoint: TransportEndpoint?
    var version: String
    var natType: UInt8
    var isPublicServer: Bool
    var relayAvailable: Bool
    var lastSeen: Date
    var isDirectNeighbor: Bool

    init(
        id: PeerID,
        hostname: String,
        virtualIPv4: String?,
        virtualIPv6: String?,
        publicKey: Data,
        knownEndpoints: Set<TransportEndpoint> = [],
        activeEndpoint: TransportEndpoint? = nil,
        directEndpoint: TransportEndpoint? = nil,
        version: String = "swift-core",
        natType: UInt8 = 0,
        isPublicServer: Bool = false,
        relayAvailable: Bool = false,
        lastSeen: Date,
        isDirectNeighbor: Bool = false
    ) {
        self.id = id
        self.hostname = hostname
        self.virtualIPv4 = virtualIPv4
        self.virtualIPv6 = virtualIPv6
        self.publicKey = publicKey
        self.knownEndpoints = knownEndpoints
        self.activeEndpoint = activeEndpoint
        self.directEndpoint = directEndpoint
        self.version = version
        self.natType = natType
        self.isPublicServer = isPublicServer
        self.relayAvailable = relayAvailable
        self.lastSeen = lastSeen
        self.isDirectNeighbor = isDirectNeighbor
    }

    /// 发数据时首选的地址：打洞确认的直连 > 最后收到帧的地址 > 任意已知地址。
    var preferredEndpoint: TransportEndpoint? {
        if let directEndpoint { return directEndpoint }
        if let activeEndpoint { return activeEndpoint }
        return knownEndpoints.sorted { $0.port < $1.port }.first
    }
}
