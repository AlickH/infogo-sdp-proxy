import CryptoKit
import Foundation

/// ZeroTier 40 位节点地址（10 位十六进制字符串，高 24 位恒为 0）。
struct ZTAddress: Hashable, Sendable, CustomStringConvertible {
    static let byteCount = 5
    let rawValue: UInt64

    init(_ value: UInt64) {
        self.rawValue = value & 0x0000_00FF_FFFF_FFFF
    }

    init?(bytes: Data) {
        guard bytes.count >= Self.byteCount else { return nil }
        let b = bytes.startIndex
        let v = (UInt64(bytes[b]) << 32)
            | (UInt64(bytes[b + 1]) << 24)
            | (UInt64(bytes[b + 2]) << 16)
            | (UInt64(bytes[b + 3]) << 8)
            | UInt64(bytes[b + 4])
        self.rawValue = v
    }

    init?(hex: String) {
        let s = hex.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard s.count == 10, let v = UInt64(s, radix: 16) else { return nil }
        self.rawValue = v & 0x0000_00FF_FFFF_FFFF
    }

    var isZero: Bool { rawValue == 0 }
    var isReserved: Bool { rawValue == 0 || (rawValue >> 32) == 0xFF }

    var bytes: Data {
        Data([
            UInt8((rawValue >> 32) & 0xFF),
            UInt8((rawValue >> 24) & 0xFF),
            UInt8((rawValue >> 16) & 0xFF),
            UInt8((rawValue >> 8) & 0xFF),
            UInt8(rawValue & 0xFF),
        ])
    }

    var description: String {
        String(format: "%010llx", rawValue)
    }

    /// 从 64 位网络 ID 提取控制器节点地址（高 40 位）。
    static func controller(ofNetworkID networkID: UInt64) -> ZTAddress {
        ZTAddress(networkID >> 24)
    }
}

/// ZeroTier 节点身份（X25519 + Ed25519 双密钥对，严格对齐 `zerotier-go/identity.go`）。
///
/// - `publicKey`: 64 字节 = `X25519_pub(32) || Ed25519_pub(32)`
/// - `privateKey`: 64 字节 = `X25519_priv(32) || Ed25519_seed(32)`（可选）
/// - 地址校验：2 MiB Salsa20/20 内存困难哈希（`digest[0] < 17`, `address = digest[59..64]`）
struct ZTIdentity: Sendable {
    static let publicKeySize = 64
    static let privateKeySize = 64
    static let signatureSize = 96
    static let symmetricKeySize = 48
    private static let hashMemorySize = 2 * 1024 * 1024
    private static let hashThreshold: UInt8 = 17

    let address: ZTAddress
    let publicKey: Data    // 64 bytes
    let privateKey: Data?  // 64 bytes or nil

    var hasPrivate: Bool { privateKey != nil }

    var publicString: String {
        "\(address):0:\(WGCrypto.hex(from: publicKey))"
    }

    var secretString: String? {
        guard let priv = privateKey else { return nil }
        return "\(address):0:\(WGCrypto.hex(from: publicKey)):\(WGCrypto.hex(from: priv))"
    }

    /// 生成满足 ZeroTier PoW 门槛的新节点身份。
    static func generate() throws -> ZTIdentity {
        let edSeed = WGCrypto.randomBytes(32)
        let edPriv = try Curve25519.Signing.PrivateKey(rawRepresentation: edSeed)
        let edPub = edPriv.publicKey.rawRepresentation

        var priv = [UInt8](repeating: 0, count: 64)
        let dhInit = WGCrypto.randomBytes(32)
        for i in 0..<32 {
            priv[i] = dhInit[i]
            priv[32 + i] = edSeed[i]
        }

        var pub = [UInt8](repeating: 0, count: 64)
        for i in 0..<32 { pub[32 + i] = edPub[i] }

        while true {
            let dhKey = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: Data(priv[0..<32]))
            let dhPub = dhKey.publicKey.rawRepresentation
            for i in 0..<32 { pub[i] = dhPub[i] }

            let pubData = Data(pub)
            let digest = memoryHardHash(publicKey64: pubData)
            if digest[0] < hashThreshold,
               let addr = ZTAddress(bytes: Data(digest[59..<64])),
               !addr.isReserved {
                return ZTIdentity(address: addr, publicKey: pubData, privateKey: Data(priv))
            }
            incrementPrivate(&priv)
        }
    }

    private static func incrementPrivate(_ priv: inout [UInt8]) {
        // 对齐 ECC::generateSatisfying: priv[8..16] += 1, priv[16..24] -= 1 (LE)
        var v1: UInt64 = 0
        var v2: UInt64 = 0
        for i in 0..<8 {
            v1 |= UInt64(priv[8 + i]) << (i * 8)
            v2 |= UInt64(priv[16 + i]) << (i * 8)
        }
        v1 &+= 1
        v2 &-= 1
        for i in 0..<8 {
            priv[8 + i] = UInt8((v1 >> (i * 8)) & 0xFF)
            priv[16 + i] = UInt8((v2 >> (i * 8)) & 0xFF)
        }
    }

    /// 解析冒号分隔的身份文本（`addr:0:pubHex` 或 `addr:0:pubHex:privHex`）。
    static func parse(_ text: String) throws -> ZTIdentity {
        let parts = text.trimmingCharacters(in: .whitespacesAndNewlines).split(separator: ":")
        guard parts.count == 3 || parts.count == 4,
              let addr = ZTAddress(hex: String(parts[0])),
              parts[1] == "0",
              let pub = WGCrypto.data(fromHex: String(parts[2])),
              pub.count == publicKeySize else {
            throw ZTError.invalidIdentity
        }
        var privData: Data?
        if parts.count == 4 {
            guard let priv = WGCrypto.data(fromHex: String(parts[3])),
                  priv.count == privateKeySize else {
                throw ZTError.invalidIdentity
            }
            privData = priv
        }
        let id = ZTIdentity(address: addr, publicKey: pub, privateKey: privData)
        if privData != nil { try id.validatePrivate() }
        return id
    }

    /// 从二进制字节流解析一个身份并返回消耗字节数。
    static func parseBinary(_ data: Data, offset: Int = 0) throws -> (identity: ZTIdentity, consumed: Int) {
        let minSize = ZTAddress.byteCount + 1 + publicKeySize + 1
        let start = data.startIndex + offset
        guard data.endIndex - start >= minSize,
              let addr = ZTAddress(bytes: Data(data[start..<(start + 5)])),
              data[start + 5] == 0 else {
            throw ZTError.invalidIdentity
        }
        var pos = start + 6
        let pub = Data(data[pos..<(pos + publicKeySize)])
        pos += publicKeySize
        let privLen = Int(data[pos])
        pos += 1
        var privData: Data?
        if privLen != 0 {
            guard privLen == privateKeySize, data.endIndex - pos >= privLen else {
                throw ZTError.invalidIdentity
            }
            privData = Data(data[pos..<(pos + privLen)])
            pos += privLen
        }
        let id = ZTIdentity(address: addr, publicKey: pub, privateKey: privData)
        if privData != nil { try id.validatePrivate() }
        return (id, pos - start)
    }

    func appendBinary(to dst: inout Data, includePrivate: Bool = false) {
        dst.append(address.bytes)
        dst.append(0)
        dst.append(publicKey)
        if includePrivate, let priv = privateKey {
            dst.append(UInt8(Self.privateKeySize))
            dst.append(priv)
        } else {
            dst.append(0)
        }
    }

    /// 验证地址 PoW 与私钥一致性。
    func validate() throws {
        guard !address.isReserved else { throw ZTError.invalidIdentity }
        let digest = Self.memoryHardHash(publicKey64: publicKey)
        guard digest[0] < Self.hashThreshold,
              Data(digest[59..<64]) == address.bytes else {
            throw ZTError.invalidIdentity
        }
        try validatePrivate()
    }

    func validatePrivate() throws {
        guard let priv = privateKey else { return }
        let dhPriv = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: Data(priv.prefix(32)))
        guard dhPriv.publicKey.rawRepresentation == Data(publicKey.prefix(32)) else {
            throw ZTError.invalidIdentity
        }
        let edPriv = try Curve25519.Signing.PrivateKey(rawRepresentation: Data(priv.suffix(32)))
        guard edPriv.publicKey.rawRepresentation == Data(publicKey.suffix(32)) else {
            throw ZTError.invalidIdentity
        }
    }

    /// 协商 48 字节共享对称密钥（`SHA-512(X25519(myPriv, peerPub))[0..48]`）。
    func agree(with peer: ZTIdentity) throws -> Data {
        guard let priv = privateKey else { throw ZTError.missingPrivateKey }
        let myDH = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: Data(priv.prefix(32)))
        let peerDH = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: Data(peer.publicKey.prefix(32)))
        let shared = try myDH.sharedSecretFromKeyAgreement(with: peerDH)
        let raw = shared.withUnsafeBytes { Data($0) }
        let digest = Data(SHA512.hash(data: raw))
        return Data(digest.prefix(Self.symmetricKeySize))
    }

    /// ZeroTier 96 字节签名：`Ed25519.Sign(SHA512(msg)[0..32]) || SHA512(msg)[0..32]`。
    func sign(_ message: Data) throws -> Data {
        guard let priv = privateKey else { throw ZTError.missingPrivateKey }
        let digest32 = Data(Data(SHA512.hash(data: message)).prefix(32))
        let edPriv = try Curve25519.Signing.PrivateKey(rawRepresentation: Data(priv.suffix(32)))
        let sig64 = try edPriv.signature(for: digest32)
        var out = Data(capacity: Self.signatureSize)
        out.append(sig64)
        out.append(digest32)
        return out
    }

    /// 校验 ZeroTier 96 字节签名。
    func verify(_ message: Data, signature: Data) -> Bool {
        guard signature.count == Self.signatureSize else { return false }
        let digest32 = Data(Data(SHA512.hash(data: message)).prefix(32))
        let base = signature.startIndex
        guard Data(signature[(base + 64)..<(base + 96)]) == digest32 else { return false }
        guard let edPub = try? Curve25519.Signing.PublicKey(rawRepresentation: Data(publicKey.suffix(32))) else {
            return false
        }
        return edPub.isValidSignature(Data(signature[base..<(base + 64)]), for: digest32)
    }

    /// 2 MiB Salsa20/20 内存困难哈希（严格对齐 `identityMemoryHardHash`）。
    static func memoryHardHash(publicKey64: Data) -> [UInt8] {
        var digest = Array(SHA512.hash(data: publicKey64))
        var genmem = [UInt8](repeating: 0, count: hashMemorySize)
        let key = Array(digest[0..<32])
        let nonce8 = Array(digest[32..<40])

        // 首块 64B: counter = 0
        key.withUnsafeBufferPointer { kPtr in
            nonce8.withUnsafeBufferPointer { nPtr in
                genmem.withUnsafeMutableBufferPointer { mPtr in
                    native_salsa20_xor(kPtr.baseAddress!, nPtr.baseAddress!, 0, 20, mPtr.baseAddress!, mPtr.baseAddress!, 64)
                    var counter: UInt64 = 1
                    var i = 64
                    while i < hashMemorySize {
                        native_salsa20_xor(
                            kPtr.baseAddress!,
                            nPtr.baseAddress!,
                            counter,
                            20,
                            mPtr.baseAddress!.advanced(by: i - 64),
                            mPtr.baseAddress!.advanced(by: i),
                            64
                        )
                        counter &+= 1
                        i += 64
                    }
                    // 混合阶段
                    digest.withUnsafeMutableBufferPointer { dPtr in
                        var off = 0
                        while off < hashMemorySize {
                            let w1 = (UInt64(mPtr[off]) << 56) | (UInt64(mPtr[off + 1]) << 48)
                                   | (UInt64(mPtr[off + 2]) << 40) | (UInt64(mPtr[off + 3]) << 32)
                                   | (UInt64(mPtr[off + 4]) << 24) | (UInt64(mPtr[off + 5]) << 16)
                                   | (UInt64(mPtr[off + 6]) << 8)  | UInt64(mPtr[off + 7])
                            off += 8
                            let w2 = (UInt64(mPtr[off]) << 56) | (UInt64(mPtr[off + 1]) << 48)
                                   | (UInt64(mPtr[off + 2]) << 40) | (UInt64(mPtr[off + 3]) << 32)
                                   | (UInt64(mPtr[off + 4]) << 24) | (UInt64(mPtr[off + 5]) << 16)
                                   | (UInt64(mPtr[off + 6]) << 8)  | UInt64(mPtr[off + 7])
                            off += 8

                            let idx1 = Int(w1 & 7) * 8
                            let idx2 = Int(w2 % UInt64(hashMemorySize / 8)) * 8
                            for k in 0..<8 {
                                let tmp = mPtr[idx2 + k]
                                mPtr[idx2 + k] = dPtr[idx1 + k]
                                dPtr[idx1 + k] = tmp
                            }
                            native_salsa20_xor(
                                kPtr.baseAddress!,
                                nPtr.baseAddress!,
                                counter,
                                20,
                                dPtr.baseAddress!,
                                dPtr.baseAddress!,
                                64
                            )
                            counter &+= 1
                        }
                    }
                }
            }
        }
        return digest
    }
}

enum ZTError: LocalizedError {
    case invalidIdentity
    case missingPrivateKey
    case invalidWorld
    case invalidPacket
    case unsupportedCipher
    case invalidDictionary
    case invalidConfiguration(String)

    var errorDescription: String? {
        switch self {
        case .invalidIdentity: return "非法的 ZeroTier 节点身份"
        case .missingPrivateKey: return "ZeroTier 节点身份缺少私钥"
        case .invalidWorld: return "非法的 ZeroTier Planet/Moon 定义"
        case .invalidPacket: return "非法的 ZeroTier VL1 报文"
        case .unsupportedCipher: return "不支持的 ZeroTier 加密套件"
        case .invalidDictionary: return "非法的 ZeroTier 网络配置字典"
        case .invalidConfiguration(let s): return "ZeroTier 配置非法：\(s)"
        }
    }
}
