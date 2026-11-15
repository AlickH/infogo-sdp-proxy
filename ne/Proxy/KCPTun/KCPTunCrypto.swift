import CommonCrypto
import Foundation

/// kcptun 的 UDP 包加密层（对齐 kcp-go v5 的 `BlockCrypt`）。
///
/// 每个 UDP 包 = `[16 字节随机 nonce][CRC32(payload) 小端][KCP 段]`，然后整包
/// 用 CFB 变体加密（固定 IV，见 `KCPTunAESCFBCrypt`）。CRC 覆盖明文 payload，
/// 解密后校验——这就是错误 key 会被静默丢弃的原因（表现为对端无响应）。
///
/// kcptun 的 `--crypt null` 完全不加密也不带包头；`--crypt none` 只带
/// nonce+CRC；`aes`/`aes-128`/`aes-192`/`aes-256` 是 kcp-go 的 AES-CFB 变体。
/// salsa20 / xor / sm4 等其余算法没有系统实现，构造时明确拒绝。
enum KCPTunCipher: String {
    case aes
    case aes128 = "aes-128"
    case aes192 = "aes-192"
    case aes256 = "aes-256"
    case none
    case null

    init?(name: String) {
        switch name.lowercased() {
        case "", "aes": self = .aes
        case "aes-128": self = .aes128
        case "aes-192": self = .aes192
        case "aes-256": self = .aes256
        case "none": self = .none
        case "null": self = .null
        default: return nil
        }
    }

    /// kcp-go 只取派生密钥的前 N 字节；`aes`（以及没有后缀的默认值）用满 32 字节。
    var keyLength: Int? {
        switch self {
        case .aes, .aes256: return 32
        case .aes192: return 24
        case .aes128: return 16
        case .none, .null: return nil
        }
    }

    static let supportedNames = ["aes", "aes-128", "aes-192", "aes-256", "none", "null"]
}

protocol KCPTunBlockCrypt {
    /// 每个 UDP 包额外增加的字节数（KCP 的 mtu 要扣掉它）。
    var headerSize: Int { get }
    func seal(_ payload: [UInt8]) -> [UInt8]
    /// 解密并校验；损坏 / 错误 key 返回 nil（与 kcp-go 丢弃包的行为一致）。
    func open(_ packet: [UInt8]) -> [UInt8]?
}

enum KCPTunCryptFactory {
    static func make(cipher: KCPTunCipher, key: String) -> KCPTunBlockCrypt {
        switch cipher {
        case .null:
            return KCPTunPlainCrypt(headerSize: 0)
        case .none:
            return KCPTunPlainCrypt(headerSize: KCPTunHeader.size)
        case .aes, .aes128, .aes192, .aes256:
            let derived = KCPTunKey.derive(key)
            let length = cipher.keyLength ?? 32
            return KCPTunAESCFBCrypt(key: Data(derived.prefix(length)))
        }
    }
}

/// kcptun 的 PBKDF2：`PBKDF2-HMAC-SHA1(key, salt="kcp-go", 4096, 32)`。
enum KCPTunKey {
    static func derive(_ key: String) -> [UInt8] {
        let password = Array(key.utf8)
        let salt = Array("kcp-go".utf8)
        var derived = [UInt8](repeating: 0, count: 32)
        let status = derived.withUnsafeMutableBufferPointer { out in
            password.withUnsafeBytes { pw in
                salt.withUnsafeBytes { saltBytes in
                    CCKeyDerivationPBKDF(
                        CCPBKDFAlgorithm(kCCPBKDF2),
                        pw.bindMemory(to: Int8.self).baseAddress,
                        password.count,
                        saltBytes.bindMemory(to: UInt8.self).baseAddress, salt.count,
                        CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA1),
                        4096,
                        out.baseAddress, out.count)
                }
            }
        }
        precondition(status == kCCSuccess, "PBKDF2 失败：\(status)")
        return derived
    }
}

/// nonce + CRC 包头（`none` 与 AES 共用；AES 在此基础上再加密整包）。
enum KCPTunHeader {
    static let size = 20

    static func build(_ payload: [UInt8]) -> [UInt8] {
        var out = KCPTunRandom.bytes(16)
        let crc = CRC32IEEE.checksum(payload)
        out.append(UInt8(crc & 0xff))
        out.append(UInt8((crc >> 8) & 0xff))
        out.append(UInt8((crc >> 16) & 0xff))
        out.append(UInt8((crc >> 24) & 0xff))
        out.append(contentsOf: payload)
        return out
    }

    /// 校验明文包（nonce+crc+payload）里的 CRC。
    static func verify(_ plain: [UInt8]) -> Bool {
        guard plain.count >= size else { return false }
        let expected = UInt32(plain[16]) | (UInt32(plain[17]) << 8)
            | (UInt32(plain[18]) << 16) | (UInt32(plain[19]) << 24)
        return expected == CRC32IEEE.checksum(Array(plain[size...]))
    }
}

/// `crypt: none`（带 nonce+CRC）与 `crypt: null`（完全裸包）。
final class KCPTunPlainCrypt: KCPTunBlockCrypt {
    let headerSize: Int

    init(headerSize: Int) {
        self.headerSize = headerSize
    }

    func seal(_ payload: [UInt8]) -> [UInt8] {
        headerSize == 0 ? payload : KCPTunHeader.build(payload)
    }

    func open(_ packet: [UInt8]) -> [UInt8]? {
        guard headerSize > 0 else { return packet }
        guard KCPTunHeader.verify(packet) else { return nil }
        return Array(packet[headerSize...])
    }
}

/// kcp-go 的 AES-CFB 变体：
///
///     tbl = AES(initialVector)
///     dst[i] = src[i] ^ tbl[i]           （逐 16 字节块，最后一块可不足）
///     tbl = AES(密文块)
///
/// 固定 IV + 包首 16 字节随机 nonce，因此同一个 key 下每个包的密文都不同。
final class KCPTunAESCFBCrypt: KCPTunBlockCrypt {
    let headerSize = KCPTunHeader.size

    private static let initialVector = Data([
        167, 115, 79, 156, 18, 172, 27, 1,
        164, 21, 242, 193, 252, 120, 230, 107,
    ])
    private let key: Data

    init(key: Data) {
        self.key = key
    }

    func seal(_ payload: [UInt8]) -> [UInt8] {
        var packet = KCPTunHeader.build(payload)
        transform(&packet, encrypt: true)
        return packet
    }

    func open(_ packet: [UInt8]) -> [UInt8]? {
        guard packet.count >= headerSize else { return nil }
        var plain = packet
        transform(&plain, encrypt: false)
        guard KCPTunHeader.verify(plain) else { return nil }
        return Array(plain[headerSize...])
    }

    private func transform(_ buffer: inout [UInt8], encrypt: Bool) {
        guard !buffer.isEmpty else { return }
        var table = block(Self.initialVector)
        var offset = 0
        while offset < buffer.count {
            let count = min(16, buffer.count - offset)
            if encrypt {
                for i in 0..<count { buffer[offset + i] ^= table[i] }
                if count == 16 { table = block(Data(buffer[offset..<(offset + 16)])) }
            } else {
                let cipher = Array(buffer[offset..<(offset + count)])
                for i in 0..<count { buffer[offset + i] = cipher[i] ^ table[i] }
                if count == 16 {
                    var fill = [UInt8](repeating: 0, count: 16)
                    for i in 0..<16 { fill[i] = cipher[i] }
                    table = block(Data(fill))
                }
            }
            offset += count
        }
    }

    private func block(_ input: Data) -> [UInt8] {
        guard let out = AESECB.encryptBlock(key: key, block: input) else {
            preconditionFailure("AES 单块加密失败（key 长度 \(key.count)）")
        }
        return [UInt8](out)
    }
}

// MARK: - 随机数与校验和

enum KCPTunRandom {
    static func bytes(_ count: Int) -> [UInt8] {
        var rng = SystemRandomNumberGenerator()
        return (0..<count).map { _ in UInt8.random(in: .min ... .max, using: &rng) }
    }
}

/// zlib 的 CRC32（反射多项式 0xEDB88320），kcp-go 的包头用这个。
enum CRC32IEEE {
    private static let table: [UInt32] = (0..<256).map { index in
        var value = UInt32(index)
        for _ in 0..<8 {
            value = (value & 1) != 0 ? (0xEDB8_8320 ^ (value >> 1)) : (value >> 1)
        }
        return value
    }

    static func checksum(_ bytes: [UInt8]) -> UInt32 {
        var crc: UInt32 = 0xFFFF_FFFF
        for byte in bytes {
            crc = table[Int((crc ^ UInt32(byte)) & 0xff)] ^ (crc >> 8)
        }
        return crc ^ 0xFFFF_FFFF
    }
}
