import CryptoKit
import Foundation

/// Official EasyTier 2.6.4 secure mode 的 Noise_XX 握手状态机。
///
/// 官方用 Rust crate `snow`（`Noise_XX_25519_ChaChaPoly_SHA256`，prologue 为
/// `easytier-peerconn-noise`）。这里逐字节复刻 snow 0.10 的行为：
///   - `h = protocol_name`（正好 32 字节），`ck = h`，随后 `mix_hash(prologue)`
///   - 每个写/读的 payload 都会 `mix_hash`（即使此时还没有 cipher key，
///     snow 的 `encrypt_and_mix_hash` 也会哈希明文 payload）
///   - ChaChaPoly nonce = 4 字节 0 + 8 字节小端计数器
///   - HKDF 使用 HMAC-SHA256，用 `0x01` / `out1 || 0x02` 派生两个输出
///
/// 握手完成后的 `handshakeHash` 是官方 `get_secret_proof` 的 challenge，
/// 用于校验对端持有 network secret。

enum ETNoiseError: Error, Equatable, LocalizedError {
    case malformedMessage(String)
    case unexpectedMessage(String)
    case cryptoFailure(String)

    var errorDescription: String? {
        switch self {
        case .malformedMessage(let detail): return "Noise 报文格式错误：\(detail)"
        case .unexpectedMessage(let detail): return "Noise 握手顺序错误：\(detail)"
        case .cryptoFailure(let detail): return "Noise 加密失败：\(detail)"
        }
    }
}

struct ETNoiseKeyPair {
    let privateKey: Curve25519.KeyAgreement.PrivateKey

    var privateKeyData: Data { privateKey.rawRepresentation }
    var publicKeyData: Data { privateKey.publicKey.rawRepresentation }

    init(privateKey: Curve25519.KeyAgreement.PrivateKey) {
        self.privateKey = privateKey
    }

    static func generate() -> ETNoiseKeyPair {
        ETNoiseKeyPair(privateKey: Curve25519.KeyAgreement.PrivateKey())
    }

    init?(base64PrivateKey: String) {
        guard let data = Data(base64Encoded: base64PrivateKey),
              let key = try? Curve25519.KeyAgreement.PrivateKey(rawRepresentation: data) else {
            return nil
        }
        self.privateKey = key
    }
}

/// Noise 的 CipherState（只有 ChaChaPoly）。
private struct ETNoiseCipherState {
    private let key: SymmetricKey
    private var counter: UInt64 = 0

    init(key: Data) {
        self.key = SymmetricKey(data: key)
    }

    private mutating func takeNonce() -> ChaChaPoly.Nonce {
        var bytes = [UInt8](repeating: 0, count: 12)
        var value = counter
        for index in 0..<8 {
            bytes[4 + index] = UInt8(truncatingIfNeeded: value & 0xFF)
            value >>= 8
        }
        counter &+= 1
        // 12 字节 nonce 已在上面构造好，Nonce 构造不会失败。
        return try! ChaChaPoly.Nonce(data: Data(bytes))
    }

    mutating func encrypt(_ plaintext: Data, aad: Data) throws -> Data {
        do {
            let box = try ChaChaPoly.seal(
                plaintext,
                using: key,
                nonce: takeNonce(),
                authenticating: aad
            )
            var output = box.ciphertext
            output.append(box.tag)
            return output
        } catch {
            throw ETNoiseError.cryptoFailure("ChaChaPoly seal: \(error)")
        }
    }

    mutating func decrypt(_ ciphertext: Data, aad: Data) throws -> Data {
        guard ciphertext.count >= 16 else {
            throw ETNoiseError.malformedMessage("AEAD 载荷过短")
        }
        let tagStart = ciphertext.count - 16
        let box = try ChaChaPoly.SealedBox(
            nonce: takeNonce(),
            ciphertext: ciphertext.subdata(in: 0..<tagStart),
            tag: ciphertext.subdata(in: tagStart..<ciphertext.count)
        )
        do {
            return try ChaChaPoly.open(box, using: key, authenticating: aad)
        } catch {
            throw ETNoiseError.cryptoFailure("ChaChaPoly open: \(error)")
        }
    }
}

/// HMAC-SHA256 / HKDF 小工具（Noise 与 secure session 共用）。
enum ETHMAC {
    static func sha256(key: Data, data: Data) -> Data {
        Data(HMAC<SHA256>.authenticationCode(for: data, using: SymmetricKey(data: key)))
    }

    /// RFC 5869 HKDF-Extract（salt 为空时按 RFC 使用全 0）。
    static func extract(salt: Data, inputKeyMaterial: Data) -> Data {
        sha256(key: salt, data: inputKeyMaterial)
    }

    static func expand(prk: Data, info: Data, count: Int) -> Data {
        var output = Data()
        var previous = Data()
        var counter: UInt8 = 1
        while output.count < count {
            var block = previous
            block.append(info)
            block.append(counter)
            previous = sha256(key: prk, data: block)
            output.append(previous)
            counter &+= 1
        }
        return output.prefix(count)
    }

    /// Noise `HKDF(chainingKey, ikm, 2)`：返回 (新的 ck, cipher key)。
    static func noiseMixKey(chainingKey: Data, inputKeyMaterial: Data) -> (Data, Data) {
        let temp = sha256(key: chainingKey, data: inputKeyMaterial)
        let out1 = sha256(key: temp, data: Data([0x01]))
        var in2 = out1
        in2.append(0x02)
        let out2 = sha256(key: temp, data: in2)
        return (out1, out2)
    }

    /// 官方 `GlobalCtx::get_secret_proof`：HMAC-SHA256(network secret, "easytier secret proof" + challenge)。
    static func secretProof(networkSecret: String, challenge: Data) -> Data {
        var data = Data("easytier secret proof".utf8)
        data.append(challenge)
        return sha256(key: Data(networkSecret.utf8), data: data)
    }
}

enum ETNoiseProtocol {
    static let name = "Noise_XX_25519_ChaChaPoly_SHA256"
    static let prologue = Data("easytier-peerconn-noise".utf8)
}

/// secure mode 的 relay 握手（官方 `relay_peer_map.rs`）。
///
/// Noise_IK 的 pre-message 是 responder 的静态公钥：initiator 必须先拥有
/// 对端静态公钥（OSPF 的 `RoutePeerInfo.noise_static_pubkey`），responder
/// 在读到 msg1 后校验 initiator 的静态公钥确实来自 route info。
enum ETNoiseRelayProtocol {
    static let name = "Noise_IK_25519_ChaChaPoly_SHA256"
    static let prologue = Data("easytier-relay-noise".utf8)
}

/// Noise_XX 握手状态机（只实现官方用到的 XX 模式）。
final class ETNoiseXXHandshake {
    enum Role {
        case initiator
        case responder
    }

    private let role: Role
    private let localStaticPrivate: Curve25519.KeyAgreement.PrivateKey
    private let localStaticPublic: Data
    private var ephemeralPrivate: Curve25519.KeyAgreement.PrivateKey?
    private var remoteEphemeralPublic: Data?
    private(set) var remoteStaticPublic: Data?

    private var handshakeHash: Data
    private var chainingKey: Data
    private var cipher: ETNoiseCipherState?

    /// 握手消息序号（读写交替）：initiator 写 0/读 1/写 2；responder 读 0/写 1/读 2。
    private var messageIndex = 0

    init(role: Role, keyPair: ETNoiseKeyPair, prologue: Data = ETNoiseProtocol.prologue) {
        self.role = role
        self.localStaticPrivate = keyPair.privateKey
        self.localStaticPublic = keyPair.publicKeyData

        var initial = Data(ETNoiseProtocol.name.utf8)
        if initial.count > 32 {
            initial = Data(SHA256.hash(data: initial))
        } else if initial.count < 32 {
            initial.append(Data(repeating: 0, count: 32 - initial.count))
        }
        handshakeHash = initial
        chainingKey = initial
        mixHash(prologue)
    }

    var hash: Data { handshakeHash }

    func writeMessage(payload: Data) throws -> Data {
        var message = Data()
        switch (role, messageIndex) {
        case (.initiator, 0):
            let ephemeral = Curve25519.KeyAgreement.PrivateKey()
            ephemeralPrivate = ephemeral
            let publicKey = ephemeral.publicKey.rawRepresentation
            message.append(publicKey)
            mixHash(publicKey)
            message.append(try encryptAndHash(payload))

        case (.responder, 1):
            guard let remoteEphemeralPublic else {
                throw ETNoiseError.unexpectedMessage("responder 未收到 initiator ephemeral")
            }
            let ephemeral = Curve25519.KeyAgreement.PrivateKey()
            ephemeralPrivate = ephemeral
            let publicKey = ephemeral.publicKey.rawRepresentation
            message.append(publicKey)
            mixHash(publicKey)
            mixKey(try dh(ephemeral, remoteEphemeralPublic))
            message.append(try encryptAndHash(localStaticPublic))
            mixKey(try dh(localStaticPrivate, remoteEphemeralPublic))
            message.append(try encryptAndHash(payload))

        case (.initiator, 2):
            guard let remoteEphemeralPublic else {
                throw ETNoiseError.unexpectedMessage("initiator 未收到 responder ephemeral")
            }
            message.append(try encryptAndHash(localStaticPublic))
            mixKey(try dh(localStaticPrivate, remoteEphemeralPublic))
            message.append(try encryptAndHash(payload))

        default:
            throw ETNoiseError.unexpectedMessage("write role=\(role) index=\(messageIndex)")
        }
        messageIndex += 1
        return message
    }

    func readMessage(_ message: Data) throws -> Data {
        var offset = 0
        switch (role, messageIndex) {
        case (.responder, 0):
            let publicKey = try take(message, offset: &offset, count: 32)
            remoteEphemeralPublic = publicKey
            mixHash(publicKey)
            let payload = try decryptAndHash(message.subdata(in: offset..<message.count))
            messageIndex += 1
            return payload

        case (.initiator, 1):
            let publicKey = try take(message, offset: &offset, count: 32)
            remoteEphemeralPublic = publicKey
            mixHash(publicKey)
            guard let ephemeralPrivate else {
                throw ETNoiseError.unexpectedMessage("initiator 缺少 ephemeral")
            }
            mixKey(try dh(ephemeralPrivate, publicKey))
            let remoteStatic = try decryptAndHash(try take(message, offset: &offset, count: 48))
            remoteStaticPublic = remoteStatic
            // XX 的 `es` token = initiator ephemeral × responder static。
            mixKey(try dh(ephemeralPrivate, remoteStatic))
            let payload = try decryptAndHash(message.subdata(in: offset..<message.count))
            messageIndex += 1
            return payload

        case (.responder, 2):
            guard let ephemeralPrivate else {
                throw ETNoiseError.unexpectedMessage("responder 缺少 ephemeral")
            }
            let remoteStatic = try decryptAndHash(try take(message, offset: &offset, count: 48))
            remoteStaticPublic = remoteStatic
            mixKey(try dh(ephemeralPrivate, remoteStatic))
            let payload = try decryptAndHash(message.subdata(in: offset..<message.count))
            messageIndex += 1
            return payload

        default:
            throw ETNoiseError.unexpectedMessage("read role=\(role) index=\(messageIndex)")
        }
    }

    // MARK: - Noise 原语

    private func mixHash(_ data: Data) {
        var input = handshakeHash
        input.append(data)
        handshakeHash = Data(SHA256.hash(data: input))
    }

    private func mixKey(_ inputKeyMaterial: Data) {
        let (newChainingKey, key) = ETHMAC.noiseMixKey(
            chainingKey: chainingKey,
            inputKeyMaterial: inputKeyMaterial
        )
        chainingKey = newChainingKey
        cipher = ETNoiseCipherState(key: key)
    }

    private func encryptAndHash(_ plaintext: Data) throws -> Data {
        guard var cipher else {
            // snow 在还没有 key 时也会把明文 payload 混进 handshake hash。
            mixHash(plaintext)
            return plaintext
        }
        let output = try cipher.encrypt(plaintext, aad: handshakeHash)
        self.cipher = cipher
        mixHash(output)
        return output
    }

    private func decryptAndHash(_ ciphertext: Data) throws -> Data {
        let plaintext: Data
        if var cipher {
            plaintext = try cipher.decrypt(ciphertext, aad: handshakeHash)
            self.cipher = cipher
        } else {
            plaintext = ciphertext
        }
        mixHash(ciphertext)
        return plaintext
    }

    private func dh(
        _ privateKey: Curve25519.KeyAgreement.PrivateKey,
        _ publicKeyData: Data
    ) throws -> Data {
        do {
            let publicKey = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: publicKeyData)
            let secret = try privateKey.sharedSecretFromKeyAgreement(with: publicKey)
            return secret.withUnsafeBytes { Data($0) }
        } catch {
            throw ETNoiseError.cryptoFailure("X25519: \(error)")
        }
    }

    private func take(_ data: Data, offset: inout Int, count: Int) throws -> Data {
        guard data.count - offset >= count else {
            throw ETNoiseError.malformedMessage("需要 \(count) 字节，剩余 \(data.count - offset)")
        }
        let value = data.subdata(in: offset..<(offset + count))
        offset += count
        return value
    }
}


/// Noise_IK 握手（官方 relay 数据面）。只做 EasyTier 用到的两段消息：
///
///   <- s
///   -> e, es, s, ss
///   <- e, ee, se
///
/// 与 `ETNoiseXXHandshake` 共用同一套 snow 兼容原语（私有 CipherState）。
final class ETNoiseIKHandshake {
    enum Role {
        case initiator
        case responder
    }

    private let role: Role
    private let localStaticPrivate: Curve25519.KeyAgreement.PrivateKey
    private let localStaticPublic: Data
    /// 预置静态公钥：initiator 是对端、responder 是自己；两者都被 mixHash。
    private let preMessageStatic: Data
    private var remoteStaticPublicKey: Data?

    private var ephemeralPrivate: Curve25519.KeyAgreement.PrivateKey?
    private var remoteEphemeralPublic: Data?

    private var handshakeHash: Data
    private var chainingKey: Data
    private var cipher: ETNoiseCipherState?
    private var messageIndex = 0

    var hash: Data { handshakeHash }
    var remoteStaticPublic: Data? { remoteStaticPublicKey }

    init?(
        role: Role,
        keyPair: ETNoiseKeyPair,
        remoteStaticPublicKey: Data? = nil,
        prologue: Data = ETNoiseRelayProtocol.prologue
    ) {
        switch role {
        case .initiator:
            guard let remoteStaticPublicKey, remoteStaticPublicKey.count == 32 else {
                return nil
            }
            preMessageStatic = remoteStaticPublicKey
        case .responder:
            preMessageStatic = keyPair.publicKeyData
        }
        self.role = role
        self.localStaticPrivate = keyPair.privateKey
        self.localStaticPublic = keyPair.publicKeyData
        self.remoteStaticPublicKey = role == .initiator ? remoteStaticPublicKey : nil

        var initial = Data(ETNoiseRelayProtocol.name.utf8)
        if initial.count > 32 {
            initial = Data(SHA256.hash(data: initial))
        } else if initial.count < 32 {
            initial.append(Data(repeating: 0, count: 32 - initial.count))
        }
        handshakeHash = initial
        chainingKey = initial
        mixHash(prologue)
        // Noise 的 pre-message 静态公钥参与 handshake hash。
        mixHash(preMessageStatic)
    }

    func writeMessage(payload: Data) throws -> Data {
        var message = Data()
        switch (role, messageIndex) {
        case (.initiator, 0):
            let ephemeral = Curve25519.KeyAgreement.PrivateKey()
            ephemeralPrivate = ephemeral
            let publicKey = ephemeral.publicKey.rawRepresentation
            message.append(publicKey)
            mixHash(publicKey)
            mixKey(try dh(ephemeral, preMessageStatic)) // es
            message.append(try encryptAndHash(localStaticPublic)) // s
            mixKey(try dh(localStaticPrivate, preMessageStatic)) // ss
            message.append(try encryptAndHash(payload))

        case (.responder, 1):
            guard let remoteEphemeralPublic else {
                throw ETNoiseError.unexpectedMessage("responder 未收到 initiator ephemeral")
            }
            let ephemeral = Curve25519.KeyAgreement.PrivateKey()
            ephemeralPrivate = ephemeral
            let publicKey = ephemeral.publicKey.rawRepresentation
            message.append(publicKey)
            mixHash(publicKey)
            mixKey(try dh(ephemeral, remoteEphemeralPublic)) // ee
            guard let remoteStatic = remoteStaticPublicKey else {
                throw ETNoiseError.unexpectedMessage("responder 未收到 initiator static")
            }
            mixKey(try dh(ephemeral, remoteStatic)) // se
            message.append(try encryptAndHash(payload))

        default:
            throw ETNoiseError.unexpectedMessage("IK write role=\(role) index=\(messageIndex)")
        }
        messageIndex += 1
        return message
    }

    func readMessage(_ message: Data) throws -> Data {
        var offset = 0
        switch (role, messageIndex) {
        case (.responder, 0):
            let publicKey = try take(message, offset: &offset, count: 32)
            remoteEphemeralPublic = publicKey
            mixHash(publicKey)
            mixKey(try dh(localStaticPrivate, publicKey)) // es
            let remoteStatic = try decryptAndHash(
                try take(message, offset: &offset, count: 48)
            )
            remoteStaticPublicKey = remoteStatic
            mixKey(try dh(localStaticPrivate, remoteStatic)) // ss
            let payload = try decryptAndHash(message.subdata(in: offset..<message.count))
            messageIndex += 1
            return payload

        case (.initiator, 1):
            let publicKey = try take(message, offset: &offset, count: 32)
            remoteEphemeralPublic = publicKey
            mixHash(publicKey)
            guard let ephemeralPrivate else {
                throw ETNoiseError.unexpectedMessage("IK initiator 缺少 ephemeral")
            }
            mixKey(try dh(ephemeralPrivate, publicKey)) // ee
            mixKey(try dh(localStaticPrivate, publicKey)) // se
            let payload = try decryptAndHash(message.subdata(in: offset..<message.count))
            messageIndex += 1
            return payload

        default:
            throw ETNoiseError.unexpectedMessage("IK read role=\(role) index=\(messageIndex)")
        }
    }

    // MARK: - 原语（与 XX 相同）

    private func mixHash(_ data: Data) {
        var input = handshakeHash
        input.append(data)
        handshakeHash = Data(SHA256.hash(data: input))
    }

    private func mixKey(_ inputKeyMaterial: Data) {
        let (newChainingKey, key) = ETHMAC.noiseMixKey(
            chainingKey: chainingKey,
            inputKeyMaterial: inputKeyMaterial
        )
        chainingKey = newChainingKey
        cipher = ETNoiseCipherState(key: key)
    }

    private func encryptAndHash(_ plaintext: Data) throws -> Data {
        guard var cipher else {
            mixHash(plaintext)
            return plaintext
        }
        let output = try cipher.encrypt(plaintext, aad: handshakeHash)
        self.cipher = cipher
        mixHash(output)
        return output
    }

    private func decryptAndHash(_ ciphertext: Data) throws -> Data {
        let plaintext: Data
        if var cipher {
            plaintext = try cipher.decrypt(ciphertext, aad: handshakeHash)
            self.cipher = cipher
        } else {
            plaintext = ciphertext
        }
        mixHash(ciphertext)
        return plaintext
    }

    private func dh(
        _ privateKey: Curve25519.KeyAgreement.PrivateKey,
        _ publicKeyData: Data
    ) throws -> Data {
        do {
            let publicKey = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: publicKeyData)
            let secret = try privateKey.sharedSecretFromKeyAgreement(with: publicKey)
            return secret.withUnsafeBytes { Data($0) }
        } catch {
            throw ETNoiseError.cryptoFailure("X25519: \(error)")
        }
    }

    private func take(_ data: Data, offset: inout Int, count: Int) throws -> Data {
        guard data.count - offset >= count else {
            throw ETNoiseError.malformedMessage("需要 \(count) 字节，剩余 \(data.count - offset)")
        }
        let value = data.subdata(in: offset..<(offset + count))
        offset += count
        return value
    }
}
