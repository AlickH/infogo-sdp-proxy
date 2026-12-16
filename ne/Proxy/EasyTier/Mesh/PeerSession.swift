import Foundation

enum TransportPreference: Equatable {
    /// 直连（打洞成功或本来就是直连邻居）。
    case direct
    /// 经中继/多跳。
    case relay
    case unknown
}

enum PeerSessionHealth: Equatable {
    case handshaking
    case established
    case stale
}

struct PeerSession {
    var peerID: PeerID
    var handshakeState: HandshakeState
    var crypto: SessionCrypto?
    var transport: TransportPreference
    var health: PeerSessionHealth
    var establishedAt: Date?

    init(
        peerID: PeerID,
        handshakeState: HandshakeState,
        crypto: SessionCrypto? = nil,
        transport: TransportPreference = .unknown,
        health: PeerSessionHealth = .handshaking,
        establishedAt: Date? = nil
    ) {
        self.peerID = peerID
        self.handshakeState = handshakeState
        self.crypto = crypto
        self.transport = transport
        self.health = health
        self.establishedAt = establishedAt
    }

    mutating func establish(localIdentity: NodeIdentity, now: Date = Date()) throws {
        crypto = try SessionCrypto.establish(
            localIdentity: localIdentity,
            remotePeerID: handshakeState.remotePeerID,
            remotePublicKey: handshakeState.remotePublicKey,
            network: handshakeState.network
        )
        health = .established
        establishedAt = now
    }

    mutating func markStale() {
        health = .stale
    }
}
