import CryptoKit
import Foundation

/// BLAKE2s-256 与相关 MAC（WireGuard 握手用）。
///
/// 官方 WireGuard 实现（boringtun）依赖 `blake2` crate 的 BLAKE2s：
///   - `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s` 的 HASH/HMAC 全部是 BLAKE2s；
///   - 握手包的 `mac1` 是 **keyed BLAKE2s，16 字节输出**（`Blake2sMac<U16>`），
///     不是 HMAC；
///   - chaining key 的 KDF 用的是 RFC 2104 HMAC-BLAKE2s（64 字节 block）。
///
/// BoringSSL 不提供 BLAKE2s，CryptoKit 也没有，所以这里按 RFC 7693 手写。
/// 一次性实现（输入都是握手这种几百字节的小数据），不追求流式性能。
enum ETBLAKE2s {
    static let blockSize = 64

    private static let iv: [UInt32] = [
        0x6A09_E667, 0xBB67_AE85, 0x3C6E_F372, 0xA54F_F53A,
        0x510E_527F, 0x9B05_688C, 0x1F83_D9AB, 0x5BE0_CD19,
    ]

    private static let sigma: [[Int]] = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
        [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
        [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
        [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
        [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
        [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
        [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
        [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
        [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
    ]

    /// 无 key 的 BLAKE2s-256。
    static func hash(_ parts: Data...) -> Data {
        digest(outputLength: 32, key: nil, parts: parts)
    }

    /// 无 key 的 BLAKE2s-256（多段输入拼起来再哈希）。
    static func hash(parts: [Data]) -> Data {
        digest(outputLength: 32, key: nil, parts: parts)
    }

    /// keyed BLAKE2s，16 字节输出：WireGuard 的 `mac1`/`mac2`。
    static func keyedMAC16(key: Data, _ parts: Data...) -> Data {
        digest(outputLength: 16, key: key, parts: parts)
    }

    /// keyed BLAKE2s，16 字节输出（多段输入）。
    static func keyedMAC16(key: Data, parts: [Data]) -> Data {
        digest(outputLength: 16, key: key, parts: parts)
    }

    /// RFC 2104 HMAC，底层哈希是 BLAKE2s-256（boringtun 的 `SimpleHmac<Blake2s256>`）。
    static func hmac(key: Data, data: Data) -> Data {
        var normalized = [UInt8](key)
        if normalized.count > blockSize {
            normalized = [UInt8](hash(Data(normalized)))
        }
        if normalized.count < blockSize {
            normalized += [UInt8](repeating: 0, count: blockSize - normalized.count)
        }
        var innerPad = [UInt8](repeating: 0x36, count: blockSize)
        var outerPad = [UInt8](repeating: 0x5C, count: blockSize)
        for index in 0..<blockSize {
            innerPad[index] ^= normalized[index]
            outerPad[index] ^= normalized[index]
        }
        var inner = Data(innerPad)
        inner.append(data)
        let innerHash = hash(inner)
        var outer = Data(outerPad)
        outer.append(innerHash)
        return hash(outer)
    }

    private static func digest(outputLength: Int, key: Data?, parts: [Data]) -> Data {
        var h = iv
        var parameter: UInt32 = 0x0101_0000 ^ UInt32(outputLength)
        if let key {
            parameter ^= UInt32(key.count) << 8
        }
        h[0] ^= parameter

        // keyed 模式：key 补零到 64 字节作为第一个 block。
        var message = [UInt8]()
        if let key {
            message.append(contentsOf: key)
            message.append(contentsOf: [UInt8](repeating: 0, count: blockSize - key.count))
        }
        for part in parts {
            message.append(contentsOf: part)
        }

        let blockCount = max(1, (message.count + blockSize - 1) / blockSize)
        var compressed: UInt64 = 0
        for blockIndex in 0..<blockCount {
            let start = blockIndex * blockSize
            var block = [UInt8](repeating: 0, count: blockSize)
            if start < message.count {
                let end = min(start + blockSize, message.count)
                block.replaceSubrange(0..<(end - start), with: message[start..<end])
                compressed += UInt64(end - start)
            }
            compress(&h, block: block, counter: compressed,
                     last: blockIndex == blockCount - 1)
        }

        var output = [UInt8]()
        output.reserveCapacity(32)
        for word in h {
            output.append(UInt8(word & 0xFF))
            output.append(UInt8((word >> 8) & 0xFF))
            output.append(UInt8((word >> 16) & 0xFF))
            output.append(UInt8((word >> 24) & 0xFF))
        }
        return Data(output.prefix(outputLength))
    }

    private static func rotateRight(_ value: UInt32, _ amount: UInt32) -> UInt32 {
        (value >> amount) | (value << (32 - amount))
    }

    private static func compress(
        _ h: inout [UInt32],
        block: [UInt8],
        counter: UInt64,
        last: Bool
    ) {
        var v = h + iv
        v[12] ^= UInt32(counter & 0xFFFF_FFFF)
        v[13] ^= UInt32((counter >> 32) & 0xFFFF_FFFF)
        if last {
            v[14] = ~v[14]
        }

        var m = [UInt32](repeating: 0, count: 16)
        for index in 0..<16 {
            let offset = index * 4
            m[index] = UInt32(block[offset])
                | UInt32(block[offset + 1]) << 8
                | UInt32(block[offset + 2]) << 16
                | UInt32(block[offset + 3]) << 24
        }

        func g(_ a: Int, _ b: Int, _ c: Int, _ d: Int, _ x: UInt32, _ y: UInt32) {
            v[a] = v[a] &+ v[b] &+ x
            v[d] = rotateRight(v[d] ^ v[a], 16)
            v[c] = v[c] &+ v[d]
            v[b] = rotateRight(v[b] ^ v[c], 12)
            v[a] = v[a] &+ v[b] &+ y
            v[d] = rotateRight(v[d] ^ v[a], 8)
            v[c] = v[c] &+ v[d]
            v[b] = rotateRight(v[b] ^ v[c], 7)
        }

        for round in 0..<10 {
            let s = sigma[round]
            g(0, 4, 8, 12, m[s[0]], m[s[1]])
            g(1, 5, 9, 13, m[s[2]], m[s[3]])
            g(2, 6, 10, 14, m[s[4]], m[s[5]])
            g(3, 7, 11, 15, m[s[6]], m[s[7]])
            g(0, 5, 10, 15, m[s[8]], m[s[9]])
            g(1, 6, 11, 12, m[s[10]], m[s[11]])
            g(2, 7, 8, 13, m[s[12]], m[s[13]])
            g(3, 4, 9, 14, m[s[14]], m[s[15]])
        }

        for index in 0..<8 {
            h[index] ^= v[index] ^ v[index + 8]
        }
    }
}

/// 32 字节静态私钥的 X25519 包装（WireGuard 的 StaticSecret/PublicKey）。
struct ETWGKeyPair {
    let privateKey: Curve25519.KeyAgreement.PrivateKey

    var publicKey: Data { privateKey.publicKey.rawRepresentation }
    var privateKeyData: Data { privateKey.rawRepresentation }

    init(privateKeyBytes: Data) {
        // 与 boringtun 的 `StaticSecret::from([u8; 32])` 一致：原样收下，
        // X25519 标量乘法时再 clamp。
        privateKey = try! Curve25519.KeyAgreement.PrivateKey(
            rawRepresentation: privateKeyBytes)
    }

    static func generate() -> ETWGKeyPair {
        ETWGKeyPair(privateKey: Curve25519.KeyAgreement.PrivateKey())
    }

    init(privateKey: Curve25519.KeyAgreement.PrivateKey) {
        self.privateKey = privateKey
    }

    /// X25519 共享密钥（32 字节）。
    func sharedSecret(with publicKey: Data) throws -> Data {
        let peer = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: publicKey)
        let secret = try privateKey.sharedSecretFromKeyAgreement(with: peer)
        return secret.withUnsafeBytes { Data($0) }
    }
}
