import CryptoKit
import Foundation

/// VMess 的加密基础：cmdKey、AuthID、嵌套 HMAC KDF、AEAD 帧。
///
/// KDF 不是普通 HMAC：Xray/sing 的实现是「以 HMAC 为哈希函数的嵌套 HMAC」链
/// （`VMess AEAD KDF` → salt → path…，最后把 key 当消息）。这里逐层展开实现，
/// 并用端到端互通验证（sing-box VMess 服务端）。
enum VMessCrypto {
    static let authIDKeySalt = "AES Auth ID Encryption"
    static let headerKeySalt = "VMess Header AEAD Key"
    static let headerNonceSalt = "VMess Header AEAD Nonce"
    static let headerLengthKeySalt = "VMess Header AEAD Key_Length"
    static let headerLengthNonceSalt = "VMess Header AEAD Nonce_Length"
    static let responseLengthKeySalt = "AEAD Resp Header Len Key"
    static let responseLengthNonceSalt = "AEAD Resp Header Len IV"
    static let responseKeySalt = "AEAD Resp Header Key"
    static let responseNonceSalt = "AEAD Resp Header IV"

    // MARK: - cmdKey / AuthID

    /// cmdKey = MD5(uuid || "c48619fe-8f02-49e0-b9e9-edf763e17e21")
    static func commandKey(uuid: [UInt8]) -> Data {
        var data = Data(uuid)
        data.append(Data("c48619fe-8f02-49e0-b9e9-edf763e17e21".utf8))
        return Data(Insecure.MD5.hash(data: data))
    }

    /// alterId > 0 的旧认证标识密钥：
    /// MD5(uuid || "16167dc8-16b6-4e6d-b8bb-65dd68113a81")。
    static func alterKey(uuid: [UInt8]) -> Data {
        var data = Data(uuid)
        data.append(Data("16167dc8-16b6-4e6d-b8bb-65dd68113a81".utf8))
        return Data(Insecure.MD5.hash(data: data))
    }

    /// 旧请求头的 AES-128-CFB IV = MD5(timestamp(BE64) × 4)。
    static func legacyHeaderIV(timestamp: UInt64) -> Data {
        var data = Data()
        for _ in 0..<4 { appendUInt64BE(&data, timestamp) }
        return Data(Insecure.MD5.hash(data: data))
    }

    /// 16 字节 AuthID：timestamp(8 BE) | random(4) | crc32(前 12 字节)
    /// 再用 AES-128-ECB 加密。
    static func authID(key: Data) -> Data? {
        var plain = Data()
        appendUInt64BE(&plain, UInt64(Date().timeIntervalSince1970))
        plain.append(SSRandom.bytes(4))
        appendUInt32BE(&plain, crc32IEEE(plain))
        guard let ecbKey = aesECBKey(key: key) else { return nil }
        return aesECBEncryptBlock(key: ecbKey, block: plain)
    }

    private static func aesECBKey(key: Data) -> Data? {
        let derived = kdf(key: key, salt: authIDKeySalt)
        guard derived.count >= 16 else { return nil }
        return Data(derived.prefix(16))
    }

    // MARK: - KDF

    /// 嵌套 HMAC-SHA256：H0 = HMAC(key:"VMess AEAD KDF")，
    /// 之后每层以上一层的 HMAC 作为哈希函数、以下一个 salt/path 作为 key，
    /// 最后用输入 key 作为消息求值。
    static func kdf(key: Data, salt: String, path: [Data] = []) -> Data {
        var hash: (Data) -> Data = { data in
            hmacSHA256(key: Data("VMess AEAD KDF".utf8), message: data)
        }
        func layer(_ layerKey: Data) -> (Data) -> Data {
            let previous = hash
            return { data in
                hmacWithHash(hash: previous, blockSize: 64, key: layerKey, message: data)
            }
        }
        hash = layer(Data(salt.utf8))
        for item in path { hash = layer(item) }
        return hash(key)
    }

    private static func hmacSHA256(key: Data, message: Data) -> Data {
        Data(HMAC<SHA256>.authenticationCode(for: message,
                                             using: SymmetricKey(data: key)))
    }

    /// 泛型 HMAC：`hash` 可以是上一层的 HMAC（VMess 的嵌套构造需要这个）。
    private static func hmacWithHash(hash: (Data) -> Data, blockSize: Int,
                                     key: Data, message: Data) -> Data {
        var normalized = key
        if normalized.count > blockSize { normalized = hash(normalized) }
        if normalized.count < blockSize {
            normalized.append(Data(repeating: 0, count: blockSize - normalized.count))
        }
        var inner = Data(capacity: blockSize + message.count)
        var outer = Data(capacity: blockSize + 32)
        for i in 0..<blockSize {
            inner.append(normalized[i] ^ 0x36)
            outer.append(normalized[i] ^ 0x5c)
        }
        inner.append(message)
        outer.append(hash(inner))
        return hash(outer)
    }

    // MARK: - 数据层 AEAD

    /// 数据记录的非钥：前 2 字节是大的 u16 计数器，其余取 nonce 的前 12 字节。
    static func recordNonce(_ nonce: Data, counter: UInt16) -> Data {
        var out = Data(nonce.prefix(12))
        let start = out.startIndex
        out[start] = UInt8(counter >> 8)
        out[start + 1] = UInt8(counter & 0xff)
        return out
    }

    /// ChaCha20-Poly1305 的 32 字节数据密钥 = MD5(key) || MD5(MD5(key))。
    static func chachaDataKey(_ key: Data) -> Data {
        let first = Data(Insecure.MD5.hash(data: key))
        let second = Data(Insecure.MD5.hash(data: first))
        return first + second
    }

    /// 预计算流级 SymmetricKey（避免每帧重复构造 SymmetricKey 及 ChaCha MD5 派生）。
    static func dataSymmetricKey(_ cipher: VMessDataCipher, key: Data) -> SymmetricKey {
        switch cipher {
        case .aes128gcm:
            return SymmetricKey(data: key)
        case .chacha20poly1305:
            return SymmetricKey(data: chachaDataKey(key))
        }
    }

    static func seal(_ cipher: VMessDataCipher, key: Data, nonce: Data,
                     plaintext: Data) throws -> Data {
        switch cipher {
        case .aes128gcm:
            let box = try AES.GCM.seal(plaintext,
                                       using: SymmetricKey(data: key),
                                       nonce: AES.GCM.Nonce(data: nonce))
            return box.ciphertext + box.tag
        case .chacha20poly1305:
            let box = try ChaChaPoly.seal(plaintext,
                                          using: SymmetricKey(data: chachaDataKey(key)),
                                          nonce: ChaChaPoly.Nonce(data: nonce))
            return box.ciphertext + box.tag
        }
    }

    /// 零拷贝切片加密并直接追加到输出缓冲区（使用预计算 SymmetricKey 与栈上 VMessNonce）。
    @inline(__always)
    static func seal<P: DataProtocol>(_ cipher: VMessDataCipher, key: SymmetricKey,
                                      nonce: inout VMessNonce, plaintext: P,
                                      into out: inout Data) throws {
        switch cipher {
        case .aes128gcm:
            let box = try AES.GCM.seal(plaintext, using: key,
                                       nonce: try nonce.nextAESGCMNonce())
            out.append(box.ciphertext)
            out.append(box.tag)
        case .chacha20poly1305:
            let box = try ChaChaPoly.seal(plaintext, using: key,
                                          nonce: try nonce.nextChaChaNonce())
            out.append(box.ciphertext)
            out.append(box.tag)
        }
    }

    static func open(_ cipher: VMessDataCipher, key: Data, nonce: Data,
                     sealed: Data) throws -> Data {
        let tagLength = 16
        guard sealed.count >= tagLength else {
            throw DialerError.transport("vmess 密文长度不足")
        }
        let body = sealed.prefix(sealed.count - tagLength)
        let tag = sealed.suffix(tagLength)
        switch cipher {
        case .aes128gcm:
            let box = try AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: nonce),
                                            ciphertext: body, tag: tag)
            return try AES.GCM.open(box, using: SymmetricKey(data: key))
        case .chacha20poly1305:
            let box = try ChaChaPoly.SealedBox(nonce: ChaChaPoly.Nonce(data: nonce),
                                               ciphertext: body, tag: tag)
            return try ChaChaPoly.open(box, using: SymmetricKey(data: chachaDataKey(key)))
        }
    }

    /// 零拷贝切片解密（使用预计算 SymmetricKey 与栈上 VMessNonce）。
    @inline(__always)
    static func open(_ cipher: VMessDataCipher, key: SymmetricKey,
                     nonce: inout VMessNonce, sealed: Data.SubSequence) throws -> Data {
        let tagLength = 16
        guard sealed.count >= tagLength else {
            throw DialerError.transport("vmess 密文长度不足")
        }
        let tagStart = sealed.endIndex - tagLength
        let body = sealed[sealed.startIndex..<tagStart]
        let tag = sealed[tagStart..<sealed.endIndex]
        switch cipher {
        case .aes128gcm:
            let box = try AES.GCM.SealedBox(nonce: try nonce.nextAESGCMNonce(),
                                            ciphertext: body, tag: tag)
            return try AES.GCM.open(box, using: key)
        case .chacha20poly1305:
            let box = try ChaChaPoly.SealedBox(nonce: try nonce.nextChaChaNonce(),
                                               ciphertext: body, tag: tag)
            return try ChaChaPoly.open(box, using: key)
        }
    }

    // MARK: - 头 AEAD

    static func sealHeader(key: Data, nonce: Data, plaintext: Data,
                           aad: Data) throws -> Data {
        let box = try AES.GCM.seal(plaintext, using: SymmetricKey(data: key),
                                   nonce: AES.GCM.Nonce(data: nonce),
                                   authenticating: aad)
        return box.ciphertext + box.tag
    }

    static func openHeader(key: Data, nonce: Data, sealed: Data,
                           aad: Data) throws -> Data {
        guard sealed.count >= 16 else {
            throw DialerError.transport("vmess 头长度不足")
        }
        let body = sealed.prefix(sealed.count - 16)
        let tag = sealed.suffix(16)
        let box = try AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: nonce),
                                        ciphertext: body, tag: tag)
        return try AES.GCM.open(box, using: SymmetricKey(data: key), authenticating: aad)
    }

    // MARK: - 杂项

    static func crc32IEEE(_ data: Data) -> UInt32 {
        var crc: UInt32 = 0xffff_ffff
        for byte in data {
            crc ^= UInt32(byte)
            for _ in 0..<8 {
                crc = (crc & 1) != 0 ? (crc >> 1) ^ 0xedb8_8320 : crc >> 1
            }
        }
        return crc ^ 0xffff_ffff
    }

    static func fnv1a32(_ data: Data) -> UInt32 {
        var hash: UInt32 = 0x811c_9dc5
        for byte in data {
            hash ^= UInt32(byte)
            hash = hash &* 0x0100_0193
        }
        return hash
    }

    static func aesECBEncryptBlock(key: Data, block: Data) -> Data? {
        AESECB.encryptBlock(key: key, block: block)
    }

}

/// 请求头里声明、数据层实际使用的加密方式。
enum VMessDataCipher {
    case aes128gcm
    case chacha20poly1305
}

/// 12 字节栈上 VMess 记录 nonce（前 2 字节为大端 u16 计数器，后 10 字节固定取 nonce[2..<12]）。
struct VMessNonce {
    private var bytes: (UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
                        UInt8, UInt8, UInt8, UInt8, UInt8, UInt8)
    private var counter: UInt16 = 0

    init(_ nonce: Data) {
        let s = nonce.startIndex
        let c = nonce.count
        @inline(__always) func b(_ i: Int) -> UInt8 {
            i < c ? nonce[s + i] : 0
        }
        self.bytes = (b(0), b(1), b(2), b(3), b(4), b(5),
                      b(6), b(7), b(8), b(9), b(10), b(11))
    }

    @inline(__always)
    mutating func nextAESGCMNonce() throws -> AES.GCM.Nonce {
        let c = counter
        counter &+= 1
        bytes.0 = UInt8(c >> 8)
        bytes.1 = UInt8(c & 0xff)
        return try withUnsafeBytes(of: &bytes) { try AES.GCM.Nonce(data: $0) }
    }

    @inline(__always)
    mutating func nextChaChaNonce() throws -> ChaChaPoly.Nonce {
        let c = counter
        counter &+= 1
        bytes.0 = UInt8(c >> 8)
        bytes.1 = UInt8(c & 0xff)
        return try withUnsafeBytes(of: &bytes) { try ChaChaPoly.Nonce(data: $0) }
    }
}

enum VMessSecurity: UInt8 {
    case aes128gcm = 3
    case chacha20poly1305 = 4
    case none = 5

    var dataCipher: VMessDataCipher? {
        switch self {
        case .aes128gcm: return .aes128gcm
        case .chacha20poly1305: return .chacha20poly1305
        case .none: return nil
        }
    }
}

func appendUInt16BE(_ data: inout Data, _ value: UInt16) {
    data.append(UInt8(value >> 8))
    data.append(UInt8(value & 0xff))
}

func appendUInt32BE(_ data: inout Data, _ value: UInt32) {
    data.append(UInt8((value >> 24) & 0xff))
    data.append(UInt8((value >> 16) & 0xff))
    data.append(UInt8((value >> 8) & 0xff))
    data.append(UInt8(value & 0xff))
}

func appendUInt64BE(_ data: inout Data, _ value: UInt64) {
    for shift in stride(from: 56, through: 0, by: -8) {
        data.append(UInt8((value >> UInt64(shift)) & 0xff))
    }
}
