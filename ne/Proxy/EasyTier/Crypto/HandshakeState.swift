import Foundation

/// 一次会话握手里需要保存的对端信息。
///
/// 不再有 initiator/responder 角色：密钥方向由 peerID 大小决定，见
/// `SessionCrypto.establish`。这样双向同时握手、握手中继转发都不会出错。
struct HandshakeState: Equatable {
    var network: NetworkSecret
    var localPeerID: PeerID
    var remotePeerID: PeerID
    var remotePublicKey: Data

    init(
        network: NetworkSecret,
        localPeerID: PeerID,
        remotePeerID: PeerID,
        remotePublicKey: Data
    ) {
        self.network = network
        self.localPeerID = localPeerID
        self.remotePeerID = remotePeerID
        self.remotePublicKey = remotePublicKey
    }
}
