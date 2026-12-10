import CommonCrypto
import Foundation

/// kcptun 的 UDP 包加密层（对齐 kcp-go v5 的 `BlockCrypt`）。
///
/// 每个 UDP 包 = `[16 字节随机 nonce][CRC32(payload) 小端][KCP 段]`，然后整包
/// 用 CFB 变体加密（固定 IV，见 `KCPTunAESCFBCrypt`）。CRC 覆盖明文 payload，
/// 解密后校验——这就是错误 key 会被静默丢弃的原因（表现为对端无响应）。
///
/// kcptun 的 `--crypt null` 完全不加密也不带包头；`--crypt none` 只带
/// nonce+CRC；`aes`/`aes-128`/`aes-192`/`aes-256` 是 kcp-go 的 AES-CFB 变体；
/// `salsa20`/`xor` 按 kcp-go 的 BlockCrypt 惯例只换流密码本体，同一套
/// nonce+CRC 包头/AES-CFB 式整包变换位置不变（见两个 Crypt 类）。
/// `sm4`（kcp-go 有）仍明确拒绝，拒绝文案在 KCPTunOptions。
enum KCPTunCipher: String {
    case aes
    case aes128 = "aes-128"
    case aes192 = "aes-192"
    case aes256 = "aes-256"
    case salsa20
    case xor
    case none
    case null

    init?(name: String) {
        switch name.lowercased() {
        case "", "aes": self = .aes
        case "aes-128": self = .aes128
        case "aes-192": self = .aes192
        case "aes-256": self = .aes256
        case "salsa20": self = .salsa20
        case "xor": self = .xor
        case "none": self = .none
        case "null": self = .null
        default: return nil
        }
    }

    /// kcp-go 只取派生密钥的前 N 字节；`aes`（以及没有后缀的默认值）用满 32 字节。
    var keyLength: Int? {
        switch self {
        case .aes, .aes256, .salsa20, .xor: return 32
        case .aes192: return 24
        case .aes128: return 16
        case .none, .null: return nil
        }
    }

    static let supportedNames = ["aes", "aes-128", "aes-192", "aes-256", "salsa20", "xor", "none", "null"]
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
        case .salsa20:
            return KCPTunSalsa20Crypt(key: KCPTunKey.derive(key))
        case .xor:
            return KCPTunSimpleXORCrypt(key: KCPTunKey.derive(key))
        }
    }
}

/// kcptun 的 PBKDF2：`PBKDF2-HMAC-SHA1(key, salt="kcp-go", 4096, 32)`。
enum KCPTunKey {
    static func derive(_ key: String) -> [UInt8] {
        derive(password: Array(key.utf8), salt: Array("kcp-go".utf8),
               iterations: 4096, length: 32)
    }

    /// 字节口径的 PBKDF2-HMAC-SHA1（xor 的派生密码是 32 字节二进制密钥，不能走字符串口）。
    static func derive(password: [UInt8], salt: [UInt8], iterations: Int, length: Int) -> [UInt8] {
        var derived = [UInt8](repeating: 0, count: length)
        let status = derived.withUnsafeMutableBufferPointer { out in
            password.withUnsafeBytes { pw in
                salt.withUnsafeBytes { saltBytes in
                    CCKeyDerivationPBKDF(
                        CCPBKDFAlgorithm(kCCPBKDF2),
                        pw.bindMemory(to: Int8.self).baseAddress,
                        password.count,
                        saltBytes.bindMemory(to: UInt8.self).baseAddress, salt.count,
                        CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA1),
                        UInt32(iterations),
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
        let total = size + payload.count
        var out = [UInt8](repeating: 0, count: total)
        let crc = CRC32IEEE.checksum(payload)
        out.withUnsafeMutableBufferPointer { dst in
            guard let base = dst.baseAddress else { return }
            arc4random_buf(base, 16)
            base[16] = UInt8(crc & 0xff)
            base[17] = UInt8((crc >> 8) & 0xff)
            base[18] = UInt8((crc >> 16) & 0xff)
            base[19] = UInt8((crc >> 24) & 0xff)
            if !payload.isEmpty {
                payload.withUnsafeBufferPointer { src in
                    if let sBase = src.baseAddress {
                        memcpy(base.advanced(by: size), sBase, payload.count)
                    }
                }
            }
        }
        return out
    }

    /// 校验明文包（nonce+crc+payload）里的 CRC（零拷贝切片计算）。
    static func verify(_ plain: [UInt8]) -> Bool {
        guard plain.count >= size else { return false }
        let expected = UInt32(plain[16]) | (UInt32(plain[17]) << 8)
            | (UInt32(plain[18]) << 16) | (UInt32(plain[19]) << 24)
        let actual = plain.withUnsafeBufferPointer { buf -> UInt32 in
            guard let base = buf.baseAddress else { return 0 }
            return CRC32IEEE.checksum(base.advanced(by: size), count: buf.count - size)
        }
        return expected == actual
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
/// 复用持久化 AES-ECB `CCCryptorRef` 并预计算 `AES(IV)`：
/// - 加密：栈上 16B 缓冲直接调用 `CCCryptorUpdate`，消除每块重建 key schedule 与堆分配；
/// - 解密：CFB 解密的各密文块密钥流彼此独立，整包除首块外用**单次**硬件流水线
///   `CCCryptorUpdate` 批量生成密钥流后再原地异或。
final class KCPTunAESCFBCrypt: KCPTunBlockCrypt, @unchecked Sendable {
    let headerSize = KCPTunHeader.size

    private static let initialVector: [UInt8] = [
        167, 115, 79, 156, 18, 172, 27, 1,
        164, 21, 242, 193, 252, 120, 230, 107,
    ]
    private let lock = NSLock()
    private var ecbRef: CCCryptorRef?
    private let initialTable: (UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
                               UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8)

    init(key: Data) {
        var ref: CCCryptorRef?
        let status = key.withUnsafeBytes { kPtr in
            CCCryptorCreate(
                CCOperation(kCCEncrypt),
                CCAlgorithm(kCCAlgorithmAES),
                CCOptions(kCCOptionECBMode),
                kPtr.baseAddress, key.count, nil,
                &ref)
        }
        precondition(status == kCCSuccess && ref != nil,
                     "AES-ECB CCCryptor 初始化失败（key 长度 \(key.count)）")
        self.ecbRef = ref

        var initTbl: (UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
                      UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8) = (
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
        )
        var moved = 0
        let ivStatus = Self.initialVector.withUnsafeBytes { ivPtr in
            withUnsafeMutableBytes(of: &initTbl) { outPtr in
                CCCryptorUpdate(ref, ivPtr.baseAddress, 16, outPtr.baseAddress, 16, &moved)
            }
        }
        precondition(ivStatus == kCCSuccess && moved == 16, "AES-CFB IV 预计算失败")
        self.initialTable = initTbl
    }

    deinit {
        if let ref = ecbRef { CCCryptorRelease(ref) }
    }

    func seal(_ payload: [UInt8]) -> [UInt8] {
        var packet = KCPTunHeader.build(payload)
        transformEncrypt(&packet)
        return packet
    }

    func open(_ packet: [UInt8]) -> [UInt8]? {
        guard packet.count >= headerSize else { return nil }
        var plain = packet
        transformDecrypt(&plain)
        guard KCPTunHeader.verify(plain) else { return nil }
        return Array(plain[headerSize...])
    }

    private func transformEncrypt(_ buffer: inout [UInt8]) {
        let total = buffer.count
        guard total > 0 else { return }
        var table = initialTable
        lock.lock()
        defer { lock.unlock() }
        guard let ref = ecbRef else { return }
        buffer.withUnsafeMutableBufferPointer { dst in
            guard let base = dst.baseAddress else { return }
            withUnsafeMutableBytes(of: &table) { tRaw in
                let tbl = tRaw.baseAddress!.assumingMemoryBound(to: UInt8.self)
                var offset = 0
                var moved = 0
                while offset < total {
                    let count = min(16, total - offset)
                    let blockPtr = base.advanced(by: offset)
                    for i in 0..<count {
                        blockPtr[i] ^= tbl[i]
                    }
                    if count == 16 && offset + 16 < total {
                        let st = CCCryptorUpdate(ref, blockPtr, 16, tbl, 16, &moved)
                        precondition(st == kCCSuccess && moved == 16, "AES-CFB 加密失败")
                    }
                    offset += count
                }
            }
        }
    }

    private func transformDecrypt(_ buffer: inout [UInt8]) {
        let total = buffer.count
        guard total > 0 else { return }
        var firstTable = initialTable
        // 整包超过 16B 时，后续所有块的密钥流仅依赖前一块密文，可一次批量 ECB 生成。
        let tailBlocksBytes = total > 16 ? ((total - 1) / 16) * 16 : 0
        buffer.withUnsafeMutableBufferPointer { dst in
            guard let base = dst.baseAddress else { return }
            if tailBlocksBytes == 0 {
                withUnsafeBytes(of: &firstTable) { tRaw in
                    let tbl = tRaw.baseAddress!.assumingMemoryBound(to: UInt8.self)
                    for i in 0..<total { base[i] ^= tbl[i] }
                }
                return
            }
            withUnsafeTemporaryAllocation(of: UInt8.self, capacity: tailBlocksBytes) { ksBuf in
                let ks = ksBuf.baseAddress!
                var moved = 0
                lock.lock()
                let st: CCCryptorStatus
                if let ref = ecbRef {
                    st = CCCryptorUpdate(ref, base, tailBlocksBytes, ks, tailBlocksBytes, &moved)
                } else {
                    st = CCCryptorStatus(kCCParamError)
                }
                lock.unlock()
                precondition(st == kCCSuccess && moved == tailBlocksBytes, "AES-CFB 批量解密失败")

                withUnsafeBytes(of: &firstTable) { tRaw in
                    let tbl = tRaw.baseAddress!.assumingMemoryBound(to: UInt8.self)
                    for i in 0..<16 { base[i] ^= tbl[i] }
                }
                let rem = total - 16
                let body = base.advanced(by: 16)
                for i in 0..<rem {
                    body[i] ^= ks[i]
                }
            }
        }
    }
}

/// kcp-go 的 Salsa20（`NewSalsa20BlockCrypt`）：密钥 32 字节（PBKDF2 派生的
/// 全量 32 字节），包头前 8 字节明文当 nonce，`dst[8:]` 用 Salsa20/20
/// XORKeyStream 异或（golang.org/x/crypto/salsa20，20 轮、块计数器从 0 起）。
/// 包头仍是既有「16B nonce + CRC32 小端」，只是前 8 字节兼作 Salsa20 nonce。
final class KCPTunSalsa20Crypt: KCPTunBlockCrypt {
    let headerSize = KCPTunHeader.size
    private let key: [UInt8]

    init(key: [UInt8]) {
        precondition(key.count == 32, "Salsa20 密钥必须 32 字节（得到 \(key.count)）")
        self.key = key
    }

    func seal(_ payload: [UInt8]) -> [UInt8] {
        var packet = KCPTunHeader.build(payload)
        KCPTunSalsa20.apply(key: key, buffer: &packet)
        return packet
    }

    func open(_ packet: [UInt8]) -> [UInt8]? {
        guard packet.count >= headerSize else { return nil }
        var plain = packet
        KCPTunSalsa20.apply(key: key, buffer: &plain)
        guard KCPTunHeader.verify(plain) else { return nil }
        return Array(plain[headerSize...])
    }
}

/// Salsa20/20 核心（x/crypto/salsa20 中 XORKeyStream 的非 XSalsa 分支：
/// nonce 8 字节 + 64 位块计数器拼成 16 字节 subNonce，计数器从 0 起）。
enum KCPTunSalsa20 {
    /// 原地异或：buffer[0..<8] 是明文 nonce 不动，buffer[8...] 与密钥流异或。
    static func apply(key: [UInt8], buffer: inout [UInt8]) {
        precondition(key.count == 32 && buffer.count >= 8)
        guard buffer.count > 8 else { return }
        let keyWords: [UInt32] = (0..<8).map { load32(key, $0 * 4) }
        let nonceWords = (load32(buffer, 0), load32(buffer, 4))
        buffer.withUnsafeMutableBufferPointer { dst in
            guard let base = dst.baseAddress else { return }
            var counter: UInt64 = 0
            var offset = 8
            while offset < dst.count {
                let block = keystreamBlock(keyWords: keyWords,
                                           nonce0: nonceWords.0, nonce1: nonceWords.1,
                                           counter: counter)
                let count = min(64, dst.count - offset)
                for i in 0..<count {
                    base[offset + i] ^= block[i]
                }
                counter &+= 1
                offset += count
            }
        }
    }

    private static func load32(_ bytes: [UInt8], _ offset: Int) -> UInt32 {
        UInt32(bytes[offset])
            | UInt32(bytes[offset + 1]) << 8
            | UInt32(bytes[offset + 2]) << 16
            | UInt32(bytes[offset + 3]) << 24
    }

    private static func rotate(_ value: UInt32, _ count: UInt32) -> UInt32 {
        (value << count) | (value >> (32 - count))
    }

    private static func quarterRound(_ x: inout [UInt32],
                                     _ a: Int, _ b: Int, _ c: Int, _ d: Int) {
        x[b] ^= rotate(x[a] &+ x[d], 7)
        x[c] ^= rotate(x[b] &+ x[a], 9)
        x[d] ^= rotate(x[c] &+ x[b], 13)
        x[a] ^= rotate(x[d] &+ x[c], 18)
    }

    private static func keystreamBlock(keyWords: [UInt32],
                                       nonce0: UInt32, nonce1: UInt32,
                                       counter: UInt64) -> [UInt8] {
        // 状态布局（Salsa20 规范）：sigma 常量在 0/5/10/15，key 在 1-4 与 11-14，
        // nonce 在 6/7，64 位块计数器在 8/9；256 位 key 的 sigma 为 "expand 32-byte k"。
        let sigma: [UInt32] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574]
        var state: [UInt32] = [
            sigma[0], keyWords[0], keyWords[1], keyWords[2],
            keyWords[3], sigma[1], nonce0, nonce1,
            UInt32(counter & 0xFFFF_FFFF), UInt32((counter >> 32) & 0xFFFF_FFFF),
            sigma[2], keyWords[4], keyWords[5], keyWords[6],
            keyWords[7], sigma[3],
        ]
        let original = state
        for _ in 0..<10 { // 10 个 double round = 20 轮
            // column round
            quarterRound(&state, 0, 4, 8, 12)
            quarterRound(&state, 5, 9, 13, 1)
            quarterRound(&state, 10, 14, 2, 6)
            quarterRound(&state, 15, 3, 7, 11)
            // row round
            quarterRound(&state, 0, 1, 2, 3)
            quarterRound(&state, 5, 6, 7, 4)
            quarterRound(&state, 10, 11, 8, 9)
            quarterRound(&state, 15, 12, 13, 14)
        }
        var out = [UInt8](repeating: 0, count: 64)
        for i in 0..<16 {
            let word = state[i] &+ original[i]
            out[i * 4] = UInt8(word & 0xff)
            out[i * 4 + 1] = UInt8((word >> 8) & 0xff)
            out[i * 4 + 2] = UInt8((word >> 16) & 0xff)
            out[i * 4 + 3] = UInt8((word >> 24) & 0xff)
        }
        return out
    }
}

/// kcp-go 的 SimpleXOR（`NewSimpleXORBlockCrypt`）：整包逐字节异或一张
/// 1500 字节派生表（mtuLimit）。派生链是两次 PBKDF2-HMAC-SHA1：先以
/// kcptun 口令派生 32 字节主密钥，再以该二进制密钥为密码、盐
/// "sH3CIVoF#rWLtJo6"、32 轮迭代派生 1500 字节表。与 Go 的 subtle.XORBytes
/// 语义一致：只异或前 min(包长, 表长) 字节，超出部分原样不动。
final class KCPTunSimpleXORCrypt: KCPTunBlockCrypt {
    let headerSize = KCPTunHeader.size
    private let table: [UInt8]

    init(key: [UInt8]) {
        table = KCPTunKey.derive(password: key,
                                 salt: Array("sH3CIVoF#rWLtJo6".utf8),
                                 iterations: 32, length: 1500)
    }

    func seal(_ payload: [UInt8]) -> [UInt8] {
        var packet = KCPTunHeader.build(payload)
        xor(&packet)
        return packet
    }

    func open(_ packet: [UInt8]) -> [UInt8]? {
        guard packet.count >= headerSize else { return nil }
        var plain = packet
        xor(&plain)
        guard KCPTunHeader.verify(plain) else { return nil }
        return Array(plain[headerSize...])
    }

    private func xor(_ buffer: inout [UInt8]) {
        let count = min(buffer.count, table.count)
        for i in 0..<count {
            buffer[i] ^= table[i]
        }
    }
}

// MARK: - 随机数与校验和

enum KCPTunRandom {
    static func bytes(_ count: Int) -> [UInt8] {
        var out = [UInt8](repeating: 0, count: count)
        if count > 0 {
            out.withUnsafeMutableBytes { raw in
                if let base = raw.baseAddress { arc4random_buf(base, count) }
            }
        }
        return out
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
        bytes.withUnsafeBufferPointer { buf in
            guard let base = buf.baseAddress else { return 0 }
            return checksum(base, count: buf.count)
        }
    }

    static func checksum(_ ptr: UnsafePointer<UInt8>, count: Int) -> UInt32 {
        var crc: UInt32 = 0xFFFF_FFFF
        return table.withUnsafeBufferPointer { tbl in
            let t = tbl.baseAddress!
            var i = 0
            while i < count {
                crc = t[Int((crc ^ UInt32(ptr[i])) & 0xff)] ^ (crc >> 8)
                i += 1
            }
            return crc ^ 0xFFFF_FFFF
        }
    }
}
