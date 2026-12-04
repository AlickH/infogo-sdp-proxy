import CryptoKit
import Foundation

/// WireGuard 原生密码学原语：
/// - X25519（CryptoKit）
/// - ChaCha20-Poly1305（CryptoKit）
/// - XChaCha20-Poly1305（HChaCha20 via NativeCryptoC + CryptoKit ChaChaPoly）
/// - BLAKE2s-256 / Keyed BLAKE2s-128 / HMAC-BLAKE2s（复用 `ETBLAKE2s`）
/// - TAI64N 时间戳
enum WGCrypto {
    static let keySize = 32
    static let macSize = 16
    static let aeadTagSize = 16
    static let xChaChaNonceSize = 24
    static let zeroKey = Data(repeating: 0, count: 32)

    struct KeyPair: Sendable {
        let privateKey: Curve25519.KeyAgreement.PrivateKey
        let publicKey: Data
        let privateKeyData: Data

        init(privateKeyBytes: Data) throws {
            guard privateKeyBytes.count == 32 else {
                throw WGError.invalidKey("私钥长度必须为 32 字节")
            }
            let pk = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: privateKeyBytes)
            self.privateKey = pk
            self.publicKey = pk.publicKey.rawRepresentation
            self.privateKeyData = pk.rawRepresentation
        }

        init(privateKey: Curve25519.KeyAgreement.PrivateKey) {
            self.privateKey = privateKey
            self.publicKey = privateKey.publicKey.rawRepresentation
            self.privateKeyData = privateKey.rawRepresentation
        }

        static func generate() -> KeyPair {
            KeyPair(privateKey: Curve25519.KeyAgreement.PrivateKey())
        }

        func sharedSecret(with peerPublicKey: Data) throws -> Data {
            let peer = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: peerPublicKey)
            let secret = try privateKey.sharedSecretFromKeyAgreement(with: peer)
            return secret.withUnsafeBytes { Data($0) }
        }
    }

    // MARK: - BLAKE2s / KDF

    static func hash(_ parts: Data...) -> Data {
        ETBLAKE2s.hash(parts: parts)
    }

    static func hash(parts: [Data]) -> Data {
        ETBLAKE2s.hash(parts: parts)
    }

    static func mac16(key: Data, _ data: Data) -> Data {
        ETBLAKE2s.keyedMAC16(key: key, data)
    }

    static func hmac(key: Data, data: Data) -> Data {
        ETBLAKE2s.hmac(key: key, data: data)
    }

    static func kdf1(_ chainingKey: Data, _ input: Data) -> Data {
        let temp = hmac(key: chainingKey, data: input)
        return hmac(key: temp, data: Data([0x01]))
    }

    static func kdf2(_ chainingKey: Data, _ input: Data) -> (Data, Data) {
        let temp = hmac(key: chainingKey, data: input)
        let t1 = hmac(key: temp, data: Data([0x01]))
        var t2In = t1
        t2In.append(0x02)
        let t2 = hmac(key: temp, data: t2In)
        return (t1, t2)
    }

    static func kdf3(_ chainingKey: Data, _ input: Data) -> (Data, Data, Data) {
        let temp = hmac(key: chainingKey, data: input)
        let t1 = hmac(key: temp, data: Data([0x01]))
        var t2In = t1
        t2In.append(0x02)
        let t2 = hmac(key: temp, data: t2In)
        var t3In = t2
        t3In.append(0x03)
        let t3 = hmac(key: temp, data: t3In)
        return (t1, t2, t3)
    }

    // MARK: - AEAD (ChaCha20-Poly1305 & XChaCha20-Poly1305)

    static func aeadSeal(key: Data, counter: UInt64 = 0, plaintext: Data, aad: Data) throws -> Data {
        let symKey = SymmetricKey(data: key)
        return try aeadSeal(key: symKey, counter: counter, plaintext: plaintext, aad: aad)
    }

    static func aeadSeal(key: SymmetricKey, counter: UInt64 = 0, plaintext: Data, aad: Data) throws -> Data {
        var nonceBytes = [UInt8](repeating: 0, count: 12)
        var le = counter.littleEndian
        withUnsafeBytes(of: &le) { src in
            for i in 0..<8 { nonceBytes[4 + i] = src[i] }
        }
        let nonce = try ChaChaPoly.Nonce(data: nonceBytes)
        let box = try ChaChaPoly.seal(plaintext, using: key, nonce: nonce, authenticating: aad)
        var out = Data(capacity: box.ciphertext.count + 16)
        out.append(box.ciphertext)
        out.append(box.tag)
        return out
    }

    static func aeadOpen(key: Data, counter: UInt64 = 0, ciphertextAndTag: Data, aad: Data) throws -> Data {
        let symKey = SymmetricKey(data: key)
        return try aeadOpen(key: symKey, counter: counter, ciphertextAndTag: ciphertextAndTag, aad: aad)
    }

    static func aeadOpen(key: SymmetricKey, counter: UInt64 = 0, ciphertextAndTag: Data, aad: Data) throws -> Data {
        guard ciphertextAndTag.count >= aeadTagSize else {
            throw WGError.malformedPacket("AEAD 密文长度不足")
        }
        var nonceBytes = [UInt8](repeating: 0, count: 12)
        var le = counter.littleEndian
        withUnsafeBytes(of: &le) { src in
            for i in 0..<8 { nonceBytes[4 + i] = src[i] }
        }
        let nonce = try ChaChaPoly.Nonce(data: nonceBytes)
        let split = ciphertextAndTag.endIndex - aeadTagSize
        let box = try ChaChaPoly.SealedBox(
            nonce: nonce,
            ciphertext: ciphertextAndTag[ciphertextAndTag.startIndex..<split],
            tag: ciphertextAndTag[split..<ciphertextAndTag.endIndex]
        )
        return try ChaChaPoly.open(box, using: key, authenticating: aad)
    }

    /// XChaCha20-Poly1305（WireGuard Cookie Reply Type 3 专用）。
    /// subkey = HChaCha20(key, nonce[0..<16])，IETF nonce = 0x00000000 || nonce[16..<24]。
    static func xChaChaSeal(key: Data, nonce24: Data, plaintext: Data, aad: Data) throws -> Data {
        guard key.count == 32, nonce24.count == 24 else {
            throw WGError.invalidKey("XChaCha20 key/nonce 长度错误")
        }
        var subkey = [UInt8](repeating: 0, count: 32)
        key.withUnsafeBytes { kPtr in
            nonce24.withUnsafeBytes { nPtr in
                native_hchacha20(
                    kPtr.bindMemory(to: UInt8.self).baseAddress!,
                    nPtr.bindMemory(to: UInt8.self).baseAddress!,
                    &subkey
                )
            }
        }
        var ietfNonce = [UInt8](repeating: 0, count: 12)
        nonce24.copyBytes(to: &ietfNonce[4], from: (nonce24.startIndex + 16)..<(nonce24.startIndex + 24))
        let nonce = try ChaChaPoly.Nonce(data: ietfNonce)
        let box = try ChaChaPoly.seal(
            plaintext,
            using: SymmetricKey(data: subkey),
            nonce: nonce,
            authenticating: aad
        )
        var out = Data(capacity: box.ciphertext.count + 16)
        out.append(box.ciphertext)
        out.append(box.tag)
        return out
    }

    static func xChaChaOpen(key: Data, nonce24: Data, ciphertextAndTag: Data, aad: Data) throws -> Data {
        guard key.count == 32, nonce24.count == 24 else {
            throw WGError.invalidKey("XChaCha20 key/nonce 长度错误")
        }
        guard ciphertextAndTag.count >= aeadTagSize else {
            throw WGError.malformedPacket("XChaCha20 密文长度不足")
        }
        var subkey = [UInt8](repeating: 0, count: 32)
        key.withUnsafeBytes { kPtr in
            nonce24.withUnsafeBytes { nPtr in
                native_hchacha20(
                    kPtr.bindMemory(to: UInt8.self).baseAddress!,
                    nPtr.bindMemory(to: UInt8.self).baseAddress!,
                    &subkey
                )
            }
        }
        var ietfNonce = [UInt8](repeating: 0, count: 12)
        nonce24.copyBytes(to: &ietfNonce[4], from: (nonce24.startIndex + 16)..<(nonce24.startIndex + 24))
        let nonce = try ChaChaPoly.Nonce(data: ietfNonce)
        let split = ciphertextAndTag.endIndex - aeadTagSize
        let box = try ChaChaPoly.SealedBox(
            nonce: nonce,
            ciphertext: ciphertextAndTag[ciphertextAndTag.startIndex..<split],
            tag: ciphertextAndTag[split..<ciphertextAndTag.endIndex]
        )
        return try ChaChaPoly.open(box, using: SymmetricKey(data: subkey), authenticating: aad)
    }

    /// 原始 ChaCha20 XOR（AmneziaWG v3 header_protection_key 专用）。
    static func rawChaCha20XOR(key: Data, nonce12: Data, counter: UInt32 = 0, data: inout [UInt8], range: Range<Int>) {
        guard key.count == 32, nonce12.count == 12, !range.isEmpty else { return }
        key.withUnsafeBytes { kPtr in
            nonce12.withUnsafeBytes { nPtr in
                data.withUnsafeMutableBytes { dPtr in
                    let base = dPtr.bindMemory(to: UInt8.self).baseAddress! + range.lowerBound
                    native_chacha20_xor(
                        kPtr.bindMemory(to: UInt8.self).baseAddress!,
                        nPtr.bindMemory(to: UInt8.self).baseAddress!,
                        counter,
                        base,
                        base,
                        range.count
                    )
                }
            }
        }
    }

    // MARK: - Utilities

    static func constantTimeEquals(_ a: Data, _ b: Data) -> Bool {
        guard a.count == b.count else { return false }
        var diff: UInt8 = 0
        for i in 0..<a.count {
            diff |= a[a.startIndex + i] ^ b[b.startIndex + i]
        }
        return diff == 0
    }

    private static let taiLock = NSLock()
    private nonisolated(unsafe) static var lastTaiSecs: UInt64 = 0
    private nonisolated(unsafe) static var lastTaiNanos: UInt32 = 0

    /// 进程内严格单调递增 TAI64N（对齐 wireguard-go `tai64n.Now()`，防止时钟回拨或同纳秒碰撞被对端拒收）。
    static func tai64n(_ date: Date = Date()) -> Data {
        let secs = date.timeIntervalSince1970
        let whole = secs >= 0 ? UInt64(secs.rounded(.down)) : 0
        var nanos = UInt32(min(999_999_999, max(0, Int(((secs - Double(whole)) * 1_000_000_000).rounded(.down)))))
        var tai = whole &+ 0x4000_0000_0000_000A

        taiLock.lock()
        if tai < lastTaiSecs || (tai == lastTaiSecs && nanos <= lastTaiNanos) {
            tai = lastTaiSecs
            if lastTaiNanos >= 999_999_999 {
                tai &+= 1
                nanos = 0
            } else {
                nanos = lastTaiNanos + 1
            }
        }
        lastTaiSecs = tai
        lastTaiNanos = nanos
        taiLock.unlock()

        var out = Data(count: 12)
        out.withUnsafeMutableBytes { ptr in
            var taiBE = tai.bigEndian
            var nanoBE = nanos.bigEndian
            _ = withUnsafeBytes(of: &taiBE) { memcpy(ptr.baseAddress!, $0.baseAddress!, 8) }
            _ = withUnsafeBytes(of: &nanoBE) { memcpy(ptr.baseAddress! + 8, $0.baseAddress!, 4) }
        }
        return out
    }

    static func randomBytes(_ count: Int) -> Data {
        guard count > 0 else { return Data() }
        var bytes = Data(count: count)
        bytes.withUnsafeMutableBytes { ptr in
            if let base = ptr.baseAddress {
                arc4random_buf(base, count)
            }
        }
        return bytes
    }

    static func data(fromHex hex: String) -> Data? {
        let chars = Array(hex.utf8)
        guard chars.count % 2 == 0 else { return nil }
        var out = Data(capacity: chars.count / 2)
        for i in stride(from: 0, to: chars.count, by: 2) {
            guard let hi = hexNibble(chars[i]), let lo = hexNibble(chars[i + 1]) else { return nil }
            out.append((hi << 4) | lo)
        }
        return out
    }

    static func hex(from data: Data) -> String {
        data.map { String(format: "%02x", $0) }.joined()
    }

    private static func hexNibble(_ c: UInt8) -> UInt8? {
        switch c {
        case 48...57: return c - 48
        case 65...70: return c - 55
        case 97...102: return c - 87
        default: return nil
        }
    }
}

enum WGError: LocalizedError {
    case invalidKey(String)
    case malformedPacket(String)
    case handshakeRejected(String)
    case cryptoFailure(String)
    case invalidConfig(String)

    var errorDescription: String? {
        switch self {
        case .invalidKey(let m): return "WG 密钥错误: \(m)"
        case .malformedPacket(let m): return "WG 报文错误: \(m)"
        case .handshakeRejected(let m): return "WG 握手被拒: \(m)"
        case .cryptoFailure(let m): return "WG 加密失败: \(m)"
        case .invalidConfig(let m): return "WG 配置错误: \(m)"
        }
    }
}
