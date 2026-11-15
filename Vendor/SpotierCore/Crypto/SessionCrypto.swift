import CryptoKit
import Foundation

/// 一对 peer 之间的会话加密。
///
/// 方向由 **peerID 大小**决定（小 → 大 用一组密钥，大 → 小 用另一组），
/// 而不是由握手角色决定。这样双方同时发起握手、或握手消息被中继乱序时，
/// 派生出的密钥仍然一致——否则任何一侧角色判断错一次，整条会话就永远解不开。
final class SessionCrypto: @unchecked Sendable {
    private let sendKey: SymmetricKey
    private let receiveKey: SymmetricKey
    private let lock = NSLock()
    private var receivedSequences = Set<UInt64>()
    /// 记录已收到的最小序号，避免 `receivedSequences` 无限增长。
    private var oldestRemembered: UInt64 = 0

    private init(sendKey: SymmetricKey, receiveKey: SymmetricKey) {
        self.sendKey = sendKey
        self.receiveKey = receiveKey
    }

    static func establish(
        localIdentity: NodeIdentity,
        remotePeerID: PeerID,
        remotePublicKey: Data,
        network: NetworkSecret
    ) throws -> SessionCrypto {
        let privateKey = try Curve25519.KeyAgreement.PrivateKey(
            rawRepresentation: localIdentity.privateKey
        )
        let remoteKey = try Curve25519.KeyAgreement.PublicKey(
            rawRepresentation: remotePublicKey
        )
        let sharedSecret = try privateKey.sharedSecretFromKeyAgreement(with: remoteKey)

        let ordered = [localIdentity.peerID.rawValue, remotePeerID.rawValue].sorted()
        var salt = Data("spotier.v2.session.salt".utf8)
        salt.append(network.bindingMaterial)
        salt.appendUInt64(ordered[0])
        salt.appendUInt64(ordered[1])

        let lowToHigh = sharedSecret.hkdfDerivedSymmetricKey(
            using: SHA256.self,
            salt: salt,
            sharedInfo: Data("spotier.v2.session.low-to-high".utf8),
            outputByteCount: 32
        )
        let highToLow = sharedSecret.hkdfDerivedSymmetricKey(
            using: SHA256.self,
            salt: salt,
            sharedInfo: Data("spotier.v2.session.high-to-low".utf8),
            outputByteCount: 32
        )

        let localIsLow = localIdentity.peerID.rawValue < remotePeerID.rawValue
        return SessionCrypto(
            sendKey: localIsLow ? lowToHigh : highToLow,
            receiveKey: localIsLow ? highToLow : lowToHigh
        )
    }

    func encrypt(sequence: UInt64, plaintext: Data) throws -> Data {
        let sealed = try ChaChaPoly.seal(
            plaintext,
            using: sendKey,
            authenticating: associatedData(sequence: sequence)
        )
        return sealed.combined
    }

    func decrypt(sequence: UInt64, ciphertext: Data) throws -> Data {
        lock.lock()
        let replay = receivedSequences.contains(sequence)
        lock.unlock()
        guard !replay else {
            throw SessionCryptoError.replayedSequence(sequence)
        }

        let sealed = try ChaChaPoly.SealedBox(combined: ciphertext)
        let plaintext = try ChaChaPoly.open(
            sealed,
            using: receiveKey,
            authenticating: associatedData(sequence: sequence)
        )

        lock.lock()
        receivedSequences.insert(sequence)
        if receivedSequences.count > 4096 {
            // 只保留最近的一段：重放窗口不需要覆盖整条会话。
            oldestRemembered = max(oldestRemembered, sequence > 2048 ? sequence - 2048 : 0)
            receivedSequences = receivedSequences.filter { $0 >= oldestRemembered }
        }
        lock.unlock()
        return plaintext
    }

    private func associatedData(sequence: UInt64) -> Data {
        var data = Data("spotier.v2.session.sequence".utf8)
        data.appendUInt64(sequence)
        return data
    }
}

enum SessionCryptoError: Error, Equatable {
    case replayedSequence(UInt64)
}
