import CryptoKit
import Foundation
import Security

/// TLS 1.3 的哈希，对应 QUIC 的 HKDF-Expand-Label。
enum QUICHashFunction: Int {
    case sha256 = 0
    case sha384 = 1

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
        let effectiveSalt = salt.isEmpty ? [UInt8](repeating: 0, count: hash.length) : salt
        let key = SymmetricKey(data: effectiveSalt)
        switch hash {
        case .sha256:
            return Array(HMAC<SHA256>.authenticationCode(for: ikm, using: key))
        case .sha384:
            return Array(HMAC<SHA384>.authenticationCode(for: ikm, using: key))
        }
    }

    static func expand(prk: Data, info: Data, length: Int,
                       hash: QUICHashFunction) -> Data? {
        guard length >= 0 else { return nil }
        if length == 0 { return Data() }
        let prkKey = SymmetricKey(data: prk)
        switch hash {
        case .sha256:
            let derived = HKDF<SHA256>.expand(
                pseudoRandomKey: prkKey, info: info, outputByteCount: length)
            return derived.withUnsafeBytes { Data($0) }
        case .sha384:
            let derived = HKDF<SHA384>.expand(
                pseudoRandomKey: prkKey, info: info, outputByteCount: length)
            return derived.withUnsafeBytes { Data($0) }
        }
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
        guard let result = expand(prk: Data(secret), info: Data(info),
                                  length: length, hash: hash) else {
            fatalError("HKDF-Expand 失败")
        }
        return [UInt8](result)
    }
}

/// 密码学随机数（纯 Swift / Security.framework）。
func quicRandomBytes(_ length: Int) -> Data {
    guard length > 0 else { return Data() }
    var data = Data(count: length)
    let status = data.withUnsafeMutableBytes { buf in
        guard let base = buf.baseAddress else { return errSecParam }
        return SecRandomCopyBytes(kSecRandomDefault, length, base)
    }
    return status == errSecSuccess ? data : Data()
}

/// AES-256-GCM 加密，支持任意非空 nonce（CryptoKit 按 NIST SP 800-38D 处理非 12 字节 IV）。
func quicGCMSeal(key: Data, nonce: Data, plaintext: Data) -> Data? {
    guard key.count == 32, !nonce.isEmpty,
          let gcmNonce = try? AES.GCM.Nonce(data: nonce),
          let box = try? AES.GCM.seal(plaintext, using: SymmetricKey(data: key),
                                      nonce: gcmNonce) else {
        return nil
    }
    return box.ciphertext + box.tag
}

/// AES-256-GCM 解密，支持任意非空 nonce。
func quicGCMOpen(key: Data, nonce: Data, ciphertext: Data) -> Data? {
    guard key.count == 32, !nonce.isEmpty, ciphertext.count >= 16,
          let gcmNonce = try? AES.GCM.Nonce(data: nonce) else {
        return nil
    }
    let bodyCount = ciphertext.count - 16
    let ct = ciphertext.prefix(bodyCount)
    let tag = ciphertext.suffix(16)
    guard let box = try? AES.GCM.SealedBox(nonce: gcmNonce, ciphertext: ct, tag: tag) else {
        return nil
    }
    return try? AES.GCM.open(box, using: SymmetricKey(data: key))
}

/// X25519：从 32 字节私钥派生公钥（CryptoKit）。
func quicX25519PublicFromPrivate(_ privateKey: Data) -> Data? {
    guard privateKey.count == 32,
          let key = try? Curve25519.KeyAgreement.PrivateKey(rawRepresentation: privateKey) else {
        return nil
    }
    return key.publicKey.rawRepresentation
}

/// X25519：计算共享密钥，拒绝全零低阶点（CryptoKit）。
func quicX25519SharedSecret(privateKey: Data, peerPublicKey: Data) -> Data? {
    guard privateKey.count == 32, peerPublicKey.count == 32,
          let priv = try? Curve25519.KeyAgreement.PrivateKey(rawRepresentation: privateKey),
          let pub = try? Curve25519.KeyAgreement.PublicKey(rawRepresentation: peerPublicKey),
          let shared = try? priv.sharedSecretFromKeyAgreement(with: pub) else {
        return nil
    }
    let raw = shared.withUnsafeBytes { Data($0) }
    var agg: UInt8 = 0
    for b in raw { agg |= b }
    return agg == 0 ? nil : raw
}

/// 使用系统 SecTrust 校验证书链（纯 Swift / Security.framework）。
func quicVerifyCertificateChain(_ derChain: [Data], hostname: String?) -> String? {
    guard !derChain.isEmpty else { return "证书链为空" }
    var certs: [SecCertificate] = []
    certs.reserveCapacity(derChain.count)
    for der in derChain {
        guard let cert = SecCertificateCreateWithData(nil, der as CFData) else {
            return "证书链包含无法解析的证书"
        }
        certs.append(cert)
    }
    let hostCF: CFString? = (hostname?.isEmpty == false) ? (hostname! as CFString) : nil
    let policy = SecPolicyCreateSSL(true, hostCF)
    var trust: SecTrust?
    let status = SecTrustCreateWithCertificates(certs as CFArray, policy, &trust)
    guard status == errSecSuccess, let trust else {
        return "SecTrustCreateWithCertificates 失败"
    }
    var trustError: CFError?
    if SecTrustEvaluateWithError(trust, &trustError) {
        return nil
    }
    if let desc = trustError.map({ CFErrorCopyDescription($0) as String }) {
        return "证书链校验失败：\(desc)"
    }
    return "证书链校验失败"
}

/// SeaHash 4.1.0 的流式实现，与 Rust `seahash::SeaHasher` 逐字节一致。
///
/// quinn-plaintext 的完整性 tag 是
/// `tag = SeaHasher(header.hash, payload.hash).finish()`；Rust 的 `Hash for [u8]`
/// 先写 usize 长度（小端 8 字节）再写字节内容，这里按同样的写序列复刻。
/// 流式状态机的分块路径（8/16/24/32 字节）必须与 crate 完全一致，否则同一
/// 段字节用不同 write 次数会得到不同结果。
struct QUICSeaHasher {
    private var state: (UInt64, UInt64, UInt64, UInt64)
    private var written: UInt64 = 0
    private var tail: UInt64 = 0
    private var tailLength = 0

    init() {
        state = (0x16f1_1fe8_9b0d_677c, 0xb480_a793_d8e6_c86c,
                 0x6fe2_e5aa_f078_ebc9, 0x14f9_94a4_c525_9381)
    }

    private static func diffuse(_ input: UInt64) -> UInt64 {
        var x = input &* 0x6eed_0e9d_a4d9_4a4f
        let a = x >> 32
        let b = x >> 60
        x ^= a >> b
        return x &* 0x6eed_0e9d_a4d9_4a4f
    }

    private static func readUInt64(_ bytes: [UInt8], _ offset: Int) -> UInt64 {
        var value: UInt64 = 0
        for index in 0..<8 {
            value |= UInt64(bytes[offset + index]) << (UInt64(index) * 8)
        }
        return value
    }

    private static func readPartial(_ bytes: [UInt8], _ offset: Int,
                                    _ count: Int) -> UInt64 {
        var value: UInt64 = 0
        for index in 0..<count {
            value |= UInt64(bytes[offset + index]) << (UInt64(index) * 8)
        }
        return value
    }

    private static func littleEndianBytes(_ value: UInt64) -> [UInt8] {
        var result = [UInt8](repeating: 0, count: 8)
        for index in 0..<8 {
            result[index] = UInt8((value >> (UInt64(index) * 8)) & 0xff)
        }
        return result
    }

    private mutating func push(_ value: UInt64) {
        let a = Self.diffuse(state.0 ^ value)
        state.0 = state.1
        state.1 = state.2
        state.2 = state.3
        state.3 = a
        written &+= 8
    }

    mutating func write(_ bytes: [UInt8]) {
        guard !bytes.isEmpty else { return }
        let copied = min(8 - tailLength, bytes.count)
        var first = Self.littleEndianBytes(tail)
        for index in 0..<copied {
            first[tailLength + index] = bytes[index]
        }
        guard copied + tailLength == 8 else {
            tailLength += copied
            tail = Self.readUInt64(first, 0)
            return
        }
        push(Self.readUInt64(first, 0))
        tailLength = 0
        tail = 0

        var offset = copied
        let rest = bytes.count - copied
        let bulkEnd = rest & ~0x1f
        while offset - copied < bulkEnd {
            state.0 = Self.diffuse(state.0 ^ Self.readUInt64(bytes, offset))
            state.1 = Self.diffuse(state.1 ^ Self.readUInt64(bytes, offset + 8))
            state.2 = Self.diffuse(state.2 ^ Self.readUInt64(bytes, offset + 16))
            state.3 = Self.diffuse(state.3 ^ Self.readUInt64(bytes, offset + 24))
            offset += 32
            written &+= 32
        }
        let excessive = bytes.count - offset
        switch excessive {
        case 0:
            break
        case 1...7:
            tail = Self.readPartial(bytes, offset, excessive)
            tailLength = excessive
        case 8:
            push(Self.readUInt64(bytes, offset))
        case 9...15:
            push(Self.readUInt64(bytes, offset))
            tail = Self.readPartial(bytes, offset + 8, excessive - 8)
            tailLength = excessive - 8
        case 16:
            let a = Self.diffuse(state.0 ^ Self.readUInt64(bytes, offset))
            let b = Self.diffuse(state.1 ^ Self.readUInt64(bytes, offset + 8))
            state.0 = state.2
            state.1 = state.3
            state.2 = a
            state.3 = b
            written &+= 16
        case 17...23:
            let a = Self.diffuse(state.0 ^ Self.readUInt64(bytes, offset))
            let b = Self.diffuse(state.1 ^ Self.readUInt64(bytes, offset + 8))
            state.0 = state.2
            state.1 = state.3
            state.2 = a
            state.3 = b
            tail = Self.readPartial(bytes, offset + 16, excessive - 16)
            tailLength = excessive - 16
            written &+= 16
        case 24:
            let a = Self.diffuse(state.0 ^ Self.readUInt64(bytes, offset))
            let b = Self.diffuse(state.1 ^ Self.readUInt64(bytes, offset + 8))
            let c = Self.diffuse(state.2 ^ Self.readUInt64(bytes, offset + 16))
            state.0 = state.3
            state.1 = a
            state.2 = b
            state.3 = c
            written &+= 24
        default:
            let a = Self.diffuse(state.0 ^ Self.readUInt64(bytes, offset))
            let b = Self.diffuse(state.1 ^ Self.readUInt64(bytes, offset + 8))
            let c = Self.diffuse(state.2 ^ Self.readUInt64(bytes, offset + 16))
            state.0 = state.3
            state.1 = a
            state.2 = b
            state.3 = c
            tail = Self.readPartial(bytes, offset + 24, excessive - 24)
            tailLength = excessive - 24
            written &+= 24
        }
    }

    /// Rust `Hasher::write_usize`：64 位目标上按小端写 8 字节。
    mutating func writeLength(_ length: Int) {
        write(Self.littleEndianBytes(UInt64(length)))
    }

    func finish() -> UInt64 {
        let a: UInt64
        if tailLength > 0 {
            a = Self.diffuse(
                state.0 ^ Self.readPartial(Self.littleEndianBytes(tail), 0, tailLength))
        } else {
            a = state.0
        }
        return Self.diffuse(a ^ state.1 ^ state.2 ^ state.3
            ^ (written &+ UInt64(tailLength)))
    }

    /// quinn-plaintext 的 8 字节 tag（大端写入包尾）。
    static func packetTag(header: [UInt8], payload: [UInt8]) -> UInt64 {
        var hasher = QUICSeaHasher()
        hasher.writeLength(header.count)
        hasher.write(header)
        hasher.writeLength(payload.count)
        hasher.write(payload)
        return hasher.finish()
    }
}

enum QUICPacketProtectionKind {
    case tls
    case plaintext
}

/// 持有 BoringSSL 预初始化的 `QUICProtectionCtx`（复用 EVP_AEAD_CTX + AES_KEY + IV）。
private final class QUICProtectionHandle: @unchecked Sendable {
    let raw: OpaquePointer

    init?(suite: QUICCipherSuite, key: [UInt8], iv: [UInt8], headerKey: [UInt8]) {
        let ptr: OpaquePointer? = key.withUnsafeBufferPointer { kBuf in
            iv.withUnsafeBufferPointer { ivBuf in
                headerKey.withUnsafeBufferPointer { hpBuf in
                    guard let kBase = kBuf.baseAddress,
                          let ivBase = ivBuf.baseAddress,
                          let hpBase = hpBuf.baseAddress else { return nil }
                    return QUICProtectionCreate(
                        suite.bridge,
                        kBase, kBuf.count,
                        ivBase, ivBuf.count,
                        hpBase, hpBuf.count)
                }
            }
        }
        guard let ptr else { return nil }
        self.raw = ptr
    }

    deinit {
        QUICProtectionDestroy(raw)
    }
}

/// 一个方向（读或写）的包保护状态。
///
/// `.tls` 时 key/iv/hp 都从 traffic secret 用 HKDF-Expand-Label 派生；
/// `.plaintext` 时对应 quinn-plaintext 0.3.0：不加密、不做头保护
/// （`sample_size=0`），载荷末尾 8 字节是 SeaHash(header+payload)。
struct QUICPacketProtection {
    let kind: QUICPacketProtectionKind
    let suite: QUICCipherSuite
    /// RFC 9001 §6 的 traffic secret，用来派生下一个 Key Phase。
    let secret: [UInt8]
    let key: [UInt8]
    let iv: [UInt8]
    let headerKey: [UInt8]
    private let handle: QUICProtectionHandle?

    /// EasyTier `quic://` 的 plaintext 模式。
    static func plaintext() -> QUICPacketProtection {
        QUICPacketProtection(kind: .plaintext, secret: [],
                             suite: .aes128GCM, headerKey: [])
    }

    var isPlaintext: Bool { kind == .plaintext }
    /// 包尾完整性 tag 长度：plaintext 是 8，TLS 是 AEAD tag 16。
    var tagLength: Int { isPlaintext ? 8 : suite.tagLength }
    init(secret: [UInt8], suite: QUICCipherSuite) {
        self.init(kind: .tls, secret: secret, suite: suite,
                  headerKey: QUICHKDF.expandLabel(
                    secret: secret, label: "quic hp",
                    context: [], length: suite.keyLength, hash: suite.hash))
    }

    private init(kind: QUICPacketProtectionKind, secret: [UInt8],
                 suite: QUICCipherSuite, headerKey: [UInt8]) {
        self.kind = kind
        self.suite = suite
        self.secret = secret
        self.headerKey = headerKey
        if kind == .tls {
            let derivedKey = QUICHKDF.expandLabel(secret: secret, label: "quic key",
                                                  context: [], length: suite.keyLength,
                                                  hash: suite.hash)
            let derivedIV = QUICHKDF.expandLabel(secret: secret, label: "quic iv",
                                                 context: [], length: 12, hash: suite.hash)
            self.key = derivedKey
            self.iv = derivedIV
            self.handle = QUICProtectionHandle(suite: suite, key: derivedKey,
                                               iv: derivedIV, headerKey: headerKey)
        } else {
            self.key = []
            self.iv = []
            self.handle = nil
        }
    }

    /// RFC 9001 §6.1：next_secret = HKDF-Expand-Label(secret, "quic ku", "", Hash.length)。
    /// §6.3 明确 header protection key 在 Key Update 时**不更新**，必须沿用。
    func nextPhase() -> QUICPacketProtection {
        guard kind == .tls else { return self }
        let nextSecret = QUICHKDF.expandLabel(
            secret: secret, label: "quic ku", context: [],
            length: suite.hash.length, hash: suite.hash)
        return QUICPacketProtection(kind: .tls, secret: nextSecret,
                                    suite: suite, headerKey: headerKey)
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

    /// 返回「载荷 + 完整性 tag」。plaintext 直接把 tag 追加在明文载荷后；
    /// TLS 返回 AEAD 密文（含 16 字节 tag）。
    func seal(packetNumber: UInt64, header: [UInt8], payload: [UInt8]) -> [UInt8]? {
        if isPlaintext {
            var result = payload
            let tag = QUICSeaHasher.packetTag(header: header, payload: payload)
            for shift in stride(from: 56, through: 0, by: -8) {
                result.append(UInt8((tag >> UInt64(shift)) & 0xff))
            }
            return result
        }
        guard let handle else { return nil }
        let cap = payload.count + 16
        var ok: Int32 = 0
        let out = [UInt8](unsafeUninitializedCapacity: cap) { dst, initializedCount in
            var written: Int = 0
            header.withUnsafeBufferPointer { aadBuf in
                payload.withUnsafeBufferPointer { ptBuf in
                    ok = QUICProtectionSeal(
                        handle.raw, packetNumber,
                        aadBuf.baseAddress, aadBuf.count,
                        ptBuf.baseAddress, ptBuf.count,
                        dst.baseAddress!, &written)
                }
            }
            initializedCount = (ok == 1) ? written : 0
        }
        return ok == 1 ? out : nil
    }

    /// 零拷贝切片解密：直接从原报文 `bytes` 的 `ciphertextOffset` 起解密，省去整包密文拷贝与 NSData 桥接。
    func open(packetNumber: UInt64, aad: [UInt8], bytes: [UInt8], ciphertextOffset: Int) -> [UInt8]? {
        let ctLen = bytes.count - ciphertextOffset
        guard ctLen >= tagLength else { return nil }
        if isPlaintext {
            return open(packetNumber: packetNumber, header: aad,
                        ciphertext: Array(bytes[ciphertextOffset...]))
        }
        guard let handle else { return nil }
        let cap = ctLen - 16
        var ok: Int32 = 0
        let out = [UInt8](unsafeUninitializedCapacity: cap) { dst, initializedCount in
            var written: Int = 0
            aad.withUnsafeBufferPointer { aadBuf in
                bytes.withUnsafeBufferPointer { pktBuf in
                    guard let pktBase = pktBuf.baseAddress else { return }
                    ok = QUICProtectionOpen(
                        handle.raw, packetNumber,
                        aadBuf.baseAddress, aadBuf.count,
                        pktBase.advanced(by: ciphertextOffset), ctLen,
                        dst.baseAddress!, &written)
                }
            }
            initializedCount = (ok == 1) ? written : 0
        }
        return ok == 1 ? out : nil
    }

    /// 输入「载荷 + tag」，校验后返回明文载荷。plaintext 校验 SeaHash tag。
    func open(packetNumber: UInt64, header: [UInt8], ciphertext: [UInt8]) -> [UInt8]? {
        if isPlaintext {
            guard ciphertext.count >= tagLength else { return nil }
            let payload = Array(ciphertext.dropLast(tagLength))
            var expected: UInt64 = 0
            for byte in ciphertext.suffix(tagLength) {
                expected = expected << 8 | UInt64(byte)
            }
            guard QUICSeaHasher.packetTag(header: header, payload: payload) == expected else {
                return nil
            }
            return payload
        }
        return open(packetNumber: packetNumber, aad: header, bytes: ciphertext, ciphertextOffset: 0)
    }

    /// 原始指针零分配头保护掩码（栈上 5 字节元组）。
    func headerMaskRaw(sample: UnsafePointer<UInt8>) -> (UInt8, UInt8, UInt8, UInt8, UInt8)? {
        guard let handle else { return nil }
        var mask: (UInt8, UInt8, UInt8, UInt8, UInt8) = (0, 0, 0, 0, 0)
        let ok: Int32 = withUnsafeMutableBytes(of: &mask) { maskBuf in
            QUICProtectionHeaderMask(
                handle.raw,
                sample,
                maskBuf.baseAddress!.assumingMemoryBound(to: UInt8.self))
        }
        return ok == 1 ? mask : nil
    }

    /// 原始指针零分配 AEAD 解密（直接写入调用方预分配缓冲区）。
    func openRaw(packetNumber: UInt64,
                 aad: UnsafePointer<UInt8>, aadLen: Int,
                 ciphertext: UnsafePointer<UInt8>, ciphertextLen: Int,
                 outPlaintext: UnsafeMutablePointer<UInt8>) -> Int? {
        guard let handle, ciphertextLen >= 16 else { return nil }
        var written: Int = 0
        let ok = QUICProtectionOpen(
            handle.raw, packetNumber,
            aad, aadLen,
            ciphertext, ciphertextLen,
            outPlaintext, &written)
        return ok == 1 ? written : nil
    }

    /// 原始指针零分配 AEAD 加密（直接写入调用方预分配缓冲区）。
    func sealRaw(packetNumber: UInt64,
                 aad: UnsafePointer<UInt8>, aadLen: Int,
                 plaintext: UnsafePointer<UInt8>?, plaintextLen: Int,
                 outCiphertext: UnsafeMutablePointer<UInt8>) -> Int? {
        guard let handle else { return nil }
        var written: Int = 0
        let ok = QUICProtectionSeal(
            handle.raw, packetNumber,
            aad, aadLen,
            plaintext, plaintextLen,
            outCiphertext, &written)
        return ok == 1 ? written : nil
    }

    /// 零堆分配头保护掩码（栈上 5 字节元组）。
    func headerMaskTuple(bytes: [UInt8], sampleOffset: Int) -> (UInt8, UInt8, UInt8, UInt8, UInt8) {
        precondition(!isPlaintext, "plaintext 模式没有头保护")
        precondition(sampleOffset + 16 <= bytes.count, "头保护 sample 必须 16 字节")
        guard let handle else { fatalError("头保护上下文缺失") }
        var mask: (UInt8, UInt8, UInt8, UInt8, UInt8) = (0, 0, 0, 0, 0)
        let ok: Int32 = bytes.withUnsafeBufferPointer { pktBuf in
            guard let base = pktBuf.baseAddress else { return 0 }
            return withUnsafeMutableBytes(of: &mask) { maskBuf in
                QUICProtectionHeaderMask(
                    handle.raw,
                    base.advanced(by: sampleOffset),
                    maskBuf.baseAddress!.assumingMemoryBound(to: UInt8.self))
            }
        }
        guard ok == 1 else { fatalError("QUIC 头保护失败") }
        return mask
    }

    /// 头保护掩码（5 字节）。sample 是 pnOffset+4 起的 16 字节密文。
    func headerMask(sample: [UInt8]) -> [UInt8] {
        let m = headerMaskTuple(bytes: sample, sampleOffset: 0)
        return [m.0, m.1, m.2, m.3, m.4]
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
        guard let nonce = try? AES.GCM.Nonce(data: retryNonce),
              let box = try? AES.GCM.seal(
                Data(), using: SymmetricKey(data: retryKey),
                nonce: nonce, authenticating: pseudoPacket) else {
            return nil
        }
        return [UInt8](box.tag)
    }
}

/// 头保护 + AEAD 的密钥集合。握手期间某个方向可能还没就绪。
struct QUICKeySet {
    var read: QUICPacketProtection?
    var write: QUICPacketProtection?

    var isReadable: Bool { read != nil }
    var isWritable: Bool { write != nil }
}
