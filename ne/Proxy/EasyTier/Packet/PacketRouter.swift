import Darwin
import Foundation

enum PacketRouteDecision: Equatable {
    /// 目标就是本机（或本机宣告的网段），直接交回 utun。
    case local
    /// 广播/组播：发给所有 peer。
    case broadcast([PeerID])
    /// 普通目的地址：交给这个 peer（可能是经中继的下一跳由路由表决定）。
    case peer(PeerID)
    /// 走出口节点代发，数据帧带 exit-node 标记。
    case exitNode(PeerID)
    case drop
}

/// 出向包的路由决策。
///
/// 对齐官方 EasyTier `get_msg_dst_peer_ipv4/ipv6`：
/// 1. 广播/组播 → 所有 peer；
/// 2. 虚拟地址精确命中 → 该 peer；proxy CIDR 最长前缀命中 → 提供者 peer；
/// 3. 本机网段内未命中 → 丢弃（同网段的未知主机不能丢给出口节点）；
/// 4. 其他地址 → 配置的出口节点；没有出口节点或 p2p-only → 丢弃。
struct PacketRouter {
    var routeTable: MeshRouteTable
    var localPeerID: PeerID?
    var localIPv4: String?
    var localIPv6: String?
    var exitNodes: [String]
    var p2pOnly: Bool

    init(
        routeTable: MeshRouteTable,
        localPeerID: PeerID? = nil,
        localIPv4: String? = nil,
        localIPv6: String? = nil,
        exitNodes: [String] = [],
        p2pOnly: Bool = false
    ) {
        self.routeTable = routeTable
        self.localPeerID = localPeerID
        self.localIPv4 = localIPv4
        self.localIPv6 = localIPv6
        self.exitNodes = exitNodes
        self.p2pOnly = p2pOnly
    }

    func route(_ packet: IPPacket) -> PacketRouteDecision {
        if shouldDropIPv6LinkLocalSource(packet) {
            return .drop
        }

        let destination = packet.destinationAddress
        if let receivers = broadcastReceivers(for: packet) {
            return receivers.isEmpty ? .drop : .broadcast(receivers)
        }

        if destination.lowercased() == Self.addressPart(localIPv4)?.lowercased()
            || destination.lowercased() == Self.addressPart(localIPv6)?.lowercased() {
            return .local
        }

        if let route = routeTable.bestRoute(forAddress: destination) {
            if route.ownerPeerID == localPeerID {
                return .local
            }
            return .peer(route.ownerPeerID)
        }

        if Self.isInNetwork(destination, cidr: localIPv4)
            || Self.isInNetwork(destination, cidr: localIPv6) {
            return .drop
        }
        if case .ipv6(let ipv6) = packet, Self.isIPv6LinkLocal(ipv6.destinationAddress) {
            return .drop
        }
        if p2pOnly {
            return .drop
        }
        if let exit = exitNodePeer() {
            return .exitNode(exit)
        }
        return .drop
    }

    private func exitNodePeer() -> PeerID? {
        for address in exitNodes {
            guard let route = routeTable.bestRoute(forAddress: address),
                  route.ownerPeerID != localPeerID else { continue }
            return route.ownerPeerID
        }
        return nil
    }

    private func broadcastReceivers(for packet: IPPacket) -> [PeerID]? {
        switch packet {
        case .ipv4(let ipv4):
            let destination = ipv4.destinationAddress
            let isBroadcast = destination == "255.255.255.255"
                || Self.isIPv4Multicast(destination)
                || Self.isNetworkBroadcast(destination, cidr: localIPv4)
            guard isBroadcast else { return nil }
            return routeTable.peersWithIPv4().filter { $0 != localPeerID }
        case .ipv6(let ipv6):
            let destination = ipv6.destinationAddress
            let isBroadcast = Self.isIPv6Multicast(destination)
                || Self.isIPv6NetworkBroadcast(destination, cidr: localIPv6)
            guard isBroadcast else { return nil }
            return routeTable.allPeerIDs().filter { $0 != localPeerID }
        }
    }

    private func shouldDropIPv6LinkLocalSource(_ packet: IPPacket) -> Bool {
        guard case .ipv6(let ipv6) = packet,
              Self.isIPv6LinkLocal(ipv6.sourceAddress) else {
            return false
        }
        return ipv6.sourceAddress.lowercased() != Self.addressPart(localIPv6)?.lowercased()
    }

    // MARK: - 地址工具

    static func addressPart(_ cidr: String?) -> String? {
        cidr?.split(separator: "/", maxSplits: 1).first.map(String.init)
    }

    static func isInNetwork(_ address: String, cidr: String?) -> Bool {
        guard let cidr else { return false }
        return MeshRouteTable.contains(cidr: cidr, address: address)
    }

    static func isNetworkBroadcast(_ address: String, cidr: String?) -> Bool {
        guard let cidr else { return false }
        let parts = cidr.split(separator: "/", maxSplits: 1).map(String.init)
        guard parts.count == 2, let prefix = Int(parts[1]),
              (0...32).contains(prefix),
              let value = MeshRouteTable.parseIPv4(address) else {
            return false
        }
        let mask = prefix == 0 ? UInt32(0) : UInt32.max << (32 - prefix)
        return value == ((value & mask) | ~mask)
    }

    static func isIPv6NetworkBroadcast(_ address: String, cidr: String?) -> Bool {
        guard let cidr else { return false }
        let parts = cidr.split(separator: "/", maxSplits: 1).map(String.init)
        guard parts.count == 2, let prefix = Int(parts[1]),
              let bytes = MeshRouteTable.parseIPv6(address) else {
            return false
        }
        let fullBytes = prefix / 8
        let remainingBits = prefix % 8
        if remainingBits > 0 {
            let hostMask = UInt8.max >> remainingBits
            guard (bytes[fullBytes] & hostMask) == hostMask else { return false }
        }
        let start = remainingBits == 0 ? fullBytes : fullBytes + 1
        guard start < bytes.count else { return true }
        return bytes[start...].allSatisfy { $0 == UInt8.max }
    }

    static func isIPv4Multicast(_ address: String) -> Bool {
        guard let value = MeshRouteTable.parseIPv4(address) else { return false }
        return (0xE0000000...0xEFFFFFFF).contains(value)
    }

    static func isIPv6Multicast(_ address: String) -> Bool {
        guard let bytes = MeshRouteTable.parseIPv6(address) else { return false }
        return bytes[0] == 0xFF
    }

    static func isIPv6LinkLocal(_ address: String) -> Bool {
        guard let bytes = MeshRouteTable.parseIPv6(address) else { return false }
        return bytes[0] == 0xFE && (bytes[1] & 0xC0) == 0x80
    }
}
