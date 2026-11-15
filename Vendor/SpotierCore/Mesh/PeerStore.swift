import Foundation

/// peer 元信息表。
///
/// 生命周期由路由表驱动：路由过期 → 删 peer。这里不做超时清理，避免
/// 「远端 peer 没有直连流量」被误判为掉线（它可能一直在被邻居通告）。
struct PeerStore: Equatable {
    private var peersByID: [PeerID: Peer] = [:]

    var peers: [Peer] {
        peersByID.values.sorted { $0.id.rawValue < $1.id.rawValue }
    }

    var count: Int { peersByID.count }

    var directNeighbors: [Peer] {
        peers.filter(\.isDirectNeighbor)
    }

    mutating func upsert(_ peer: Peer) {
        peersByID[peer.id] = peer
    }

    func peer(id: PeerID) -> Peer? {
        peersByID[id]
    }

    mutating func updatePeer(id: PeerID, _ update: (inout Peer) -> Void) {
        guard var peer = peersByID[id] else { return }
        update(&peer)
        peersByID[id] = peer
    }

    mutating func remove(peerID: PeerID) {
        peersByID.removeValue(forKey: peerID)
    }
}
