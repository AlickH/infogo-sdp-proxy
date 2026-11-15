import Foundation

/// TLS 1.3 的哈希，对应 QUIC 的 HKDF-Expand-Label。
enum QUICHashFunction: Int {
    case sha256 = 0
    case sha384 = 1

    var bridge: QUICHash { QUICHash(rawValue: rawValue)! }

    var length: Int { self == .sha256 ? 32 : 48 }
}

/// QUIC 使用的 AEAD，对应 TLS 1.3 cipher suite。
enum QUICCipherSuite: Int {
    case aes128GCM = 0
    case aes256GCM = 1
    case chaCha20Poly1305 = 2

    static func from(cipherID: UInt16) -> QUICCipherSuite? {
        switch cipherID {
        case 0x1301: return .aes128GCM
        case 0x1302: return .aes256GCM
        case 0x1303: return .chaCha20Poly1305
        default: return nil
        }
    }

    var bridge: QUICCipher { QUICCipher(rawValue: rawValue)! }

    var keyLength: Int {
        switch self {
        case .aes128GCM: return 16
        case .aes256GCM, .chaCha20Poly1305: return 32
        }
    }

    var hash: QUICHashFunction {
        self == .aes256GCM ? .sha384 : .sha256
    }

    var tagLength: Int { 16 }
}

enum QUICHKDF {
    static func extract(salt: [UInt8], ikm: [UInt8],
                        hash: QUICHashFunction) -> [UInt8] {
        guard let result = QUICHKDFExtract(hash.bridge, Data(salt), Data(ikm)) else {
            fatalError("BoringSSL HKDF-Extract 失败")
        }
        return [UInt8](result)
    }

    /// RFC 8446 §7.1 的 HKDF-Expand-Label。
    static func expandLabel(secret: [UInt8], label: String, context: [UInt8],
                            length: Int, hash: QUICHashFunction) -> [UInt8] {
        let fullLabel = "tls13 " + label
        var info: [UInt8] = []
        info.append(UInt8((length >> 8) & 0xff))
        info.append(UInt8(length & 0xff))
        info.append(UInt8(fullLabel.utf8.count))
        info.append(contentsOf: fullLabel.utf8)
        info.append(UInt8(context.count))
        info.append(contentsOf: context)
        guard let result = QUICHKDFExpand(hash.bridge, Data(secret), Data(info), UInt(length)) else {
            fatalError("BoringSSL HKDF-Expand 失败")
        }
        return [UInt8](result)
    }
}

/// 一个方向（读或写）的包保护状态。QUIC 的 key/iv/hp 都是从 traffic secret
/// 用 HKDF-Expand-Label 派生出来的。
struct QUICPacketProtection {
    let suite: QUICCipherSuite
    /// RFC 9001 §6 的 traffic secret，用来派生下一个 Key Phase。
    let secret: [UInt8]
    let key: [UInt8]
    let iv: [UInt8]
    let headerKey: [UInt8]

    init(secret: [UInt8], suite: QUICCipherSuite) {
        self.init(secret: secret, suite: suite,
                  headerKey: QUICHKDF.expandLabel(
                    secret: secret, label: "quic hp",
                    context: [], length: suite.keyLength, hash: suite.hash))
    }

    private init(secret: [UInt8], suite: QUICCipherSuite, headerKey: [UInt8]) {
        self.suite = suite
        self.secret = secret
        self.headerKey = headerKey
        self.key = QUICHKDF.expandLabel(secret: secret, label: "quic key",
                                        context: [], length: suite.keyLength,
                                        hash: suite.hash)
        self.iv = QUICHKDF.expandLabel(secret: secret, label: "quic iv",
                                       context: [], length: 12, hash: suite.hash)
    }

    /// RFC 9001 §6.1：next_secret = HKDF-Expand-Label(secret, "quic ku", "", Hash.length)。
    /// §6.3 明确 header protection key 在 Key Update 时**不更新**，必须沿用。
    func nextPhase() -> QUICPacketProtection {
        let nextSecret = QUICHKDF.expandLabel(
            secret: secret, label: "quic ku", context: [],
            length: suite.hash.length, hash: suite.hash)
        return QUICPacketProtection(secret: nextSecret, suite: suite,
                                    headerKey: headerKey)
    }

    func nonce(for packetNumber: UInt64) -> [UInt8] {
        var nonce = iv
        var value = packetNumber
        for index in (4..<12).reversed() {
            nonce[index] ^= UInt8(value & 0xff)
            value >>= 8
        }
        return nonce
    }

    func seal(packetNumber: UInt64, header: [UInt8], payload: [UInt8]) -> [UInt8]? {
        guard let result = QUICAeadSeal(suite.bridge, Data(key),
                                        Data(nonce(for: packetNumber)),
                                        Data(header), Data(payload)) else {
            return nil
        }
        return [UInt8](result)
    }

    func open(packetNumber: UInt64, header: [UInt8], ciphertext: [UInt8]) -> [UInt8]? {
        guard let result = QUICAeadOpen(suite.bridge, Data(key),
                                        Data(nonce(for: packetNumber)),
                                        Data(header), Data(ciphertext)) else {
            return nil
        }
        return [UInt8](result)
    }

    /// 头保护掩码（5 字节）。sample 是 pnOffset+4 起的 16 字节密文。
    func headerMask(sample: [UInt8]) -> [UInt8] {
        precondition(sample.count >= 16, "头保护 sample 必须 16 字节")
        let block = Array(sample.prefix(16))
        switch suite {
        case .aes128GCM, .aes256GCM:
            guard let mask = QUICAESECBEncrypt(Data(headerKey), Data(block)) else {
                fatalError("AES-ECB 头保护失败")
            }
            return Array([UInt8](mask).prefix(5))
        case .chaCha20Poly1305:
            let counter = UInt32(block[0]) | UInt32(block[1]) << 8 |
                UInt32(block[2]) << 16 | UInt32(block[3]) << 24
            let nonce = Array(block[4..<16])
            let zeros = [UInt8](repeating: 0, count: 5)
            guard let mask = QUICChaCha20XOR(Data(headerKey), Data(nonce),
                                             counter, Data(zeros)) else {
                fatalError("ChaCha20 头保护失败")
            }
            return [UInt8](mask)
        }
    }
}

/// RFC 9001 §5.2 的 Initial 密钥。客户端在 TLS 给出握手密钥之前就要靠它
/// 加密 ClientHello/解密 ServerHello，所以必须自己从 DCID 派生。
enum QUICInitialKeys {
    static let version1Salt: [UInt8] = [
        0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
        0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
    ]

    static func client(dcid: [UInt8]) -> QUICPacketProtection {
        protection(dcid: dcid, isClient: true)
    }

    static func server(dcid: [UInt8]) -> QUICPacketProtection {
        protection(dcid: dcid, isClient: false)
    }

    private static func protection(dcid: [UInt8],
                                   isClient: Bool) -> QUICPacketProtection {
        let initialSecret = QUICHKDF.extract(salt: version1Salt, ikm: dcid, hash: .sha256)
        let secret = QUICHKDF.expandLabel(secret: initialSecret,
                                          label: isClient ? "client in" : "server in",
                                          context: [], length: 32, hash: .sha256)
        return QUICPacketProtection(secret: secret, suite: .aes128GCM)
    }

    /// 客户端验证 Retry 时用的固定 key/nonce（RFC 9001 §5.8）。
    static let retryKey: [UInt8] = [
        0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a,
        0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e,
    ]
    static let retryNonce: [UInt8] = [
        0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2,
        0x23, 0x98, 0x25, 0xbb,
    ]

    /// Retry 包的完整性标签：AES-128-GCM 加密空明文，AAD 是伪包。
    static func retryIntegrityTag(pseudoPacket: [UInt8]) -> [UInt8]? {
        guard let result = QUICAeadSeal(QUICCipher(rawValue: 0)!, Data(retryKey), Data(retryNonce),
                                        Data(pseudoPacket), Data()) else {
            return nil
        }
        return [UInt8](result)
    }
}

/// 头保护 + AEAD 的密钥集合。握手期间某个方向可能还没就绪。
struct QUICKeySet {
    var read: QUICPacketProtection?
    var write: QUICPacketProtection?

    var isReadable: Bool { read != nil }
    var isWritable: Bool { write != nil }
}
