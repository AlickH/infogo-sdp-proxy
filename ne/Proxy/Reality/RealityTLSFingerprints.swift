import CryptoKit
import Foundation
import Security

// MARK: - Error Domain & Codes (100% aligned with RealityTLS.h)

public let RTLErrorDomain: String = "RTLErrorDomain"

@objc public enum RTLErrorCode: Int {
    /// 参数非法（公钥长度、SNI、ALPN 等）
    case config = 1
    /// 域名解析失败
    case resolve = 2
    /// TCP 建连/收发失败
    case socket = 3
    /// TLS 握手超时
    case handshakeTimeout = 4
    /// TLS 握手失败（含服务端 flight 校验、Finished 校验）
    case handshake = 5
    /// REALITY 认证失败：拿到的是真证书（可能是中间人或被重放）
    case realityAuth = 6
    /// 连接被对端关闭
    case connectionClosed = 7
    /// 本端取消
    case canceled = 8
    /// 协议错误（记录越界、非预期消息）
    case `protocol` = 9
    /// JLS 认证失败：ServerHello.random 解不开（密码错、SNI 不匹配或对端不是 JLS）
    case jlsAuth = 10
}

public typealias RTLCompletion = (Error?) -> Void
public typealias RTLReadCompletion = (Data?, Bool, Error?) -> Void

internal func rtlMakeError(_ code: RTLErrorCode, _ message: String) -> NSError {
    NSError(
        domain: RTLErrorDomain,
        code: code.rawValue,
        userInfo: [NSLocalizedDescriptionKey: message.isEmpty ? "reality" : message]
    )
}

// MARK: - Byte Utilities

internal enum RTLByteOps {
    @inline(__always)
    static func appendUInt8(_ out: inout [UInt8], _ value: UInt8) {
        out.append(value)
    }

    @inline(__always)
    static func appendUInt16(_ out: inout [UInt8], _ value: UInt16) {
        out.append(UInt8((value >> 8) & 0xff))
        out.append(UInt8(value & 0xff))
    }

    @inline(__always)
    static func appendUInt24(_ out: inout [UInt8], _ value: UInt32) {
        out.append(UInt8((value >> 16) & 0xff))
        out.append(UInt8((value >> 8) & 0xff))
        out.append(UInt8(value & 0xff))
    }

    @inline(__always)
    static func readUInt16(_ bytes: [UInt8], at offset: Int) -> UInt16 {
        (UInt16(bytes[offset]) << 8) | UInt16(bytes[offset + 1])
    }

    @inline(__always)
    static func readUInt16(_ data: Data, at offset: Int) -> UInt16 {
        let base = data.startIndex + offset
        return (UInt16(data[base]) << 8) | UInt16(data[base + 1])
    }

    @inline(__always)
    static func readUInt24(_ bytes: [UInt8], at offset: Int) -> UInt32 {
        (UInt32(bytes[offset]) << 16)
            | (UInt32(bytes[offset + 1]) << 8)
            | UInt32(bytes[offset + 2])
    }

    static func randomBytes(_ count: Int) -> [UInt8]? {
        guard count >= 0 else { return nil }
        if count == 0 { return [] }
        var out = [UInt8](repeating: 0, count: count)
        let status = SecRandomCopyBytes(kSecRandomDefault, count, &out)
        return status == errSecSuccess ? out : nil
    }

    static func constantTimeEqual(_ lhs: [UInt8], _ rhs: [UInt8]) -> Bool {
        guard lhs.count == rhs.count else { return false }
        var diff: UInt8 = 0
        for i in 0..<lhs.count {
            diff |= lhs[i] ^ rhs[i]
        }
        return diff == 0
    }

    static func hexString(_ bytes: [UInt8]) -> String {
        let digits: [UInt8] = Array("0123456789abcdef".utf8)
        var out = [UInt8]()
        out.reserveCapacity(bytes.count * 2)
        for b in bytes {
            out.append(digits[Int(b >> 4)])
            out.append(digits[Int(b & 0x0f)])
        }
        return String(decoding: out, as: UTF8.self)
    }

    @inline(__always)
    static func greaseValue(_ index: UInt8) -> UInt16 {
        0x0a0a &+ (0x1010 &* UInt16(index & 0x0f))
    }
}

// MARK: - X25519MLKEM768 Hybrid KEM (TLS Group 0x11ec, Pure CryptoKit)

/// X25519MLKEM768（TLS named group `0x11ec`）混合密钥交换。
///
/// 线格式（draft-ietf-tls-ecdhe-mlkem）：
///   - client key_share = ML-KEM-768 公钥(1184) || X25519 公钥(32)   = 1216
///   - server key_share = ML-KEM-768 密文(1088) || X25519 公钥(32)   = 1120
///   - shared secret    = ML-KEM ss(32) || X25519 ss(32)             = 64
public struct RTLHybridKEMKeyPair {
    public static let mlkemPublicLength = 1184
    public static let mlkemCiphertextLength = 1088
    public static let x25519Length = 32
    public static let clientShareLength = mlkemPublicLength + x25519Length       // 1216
    public static let serverShareLength = mlkemCiphertextLength + x25519Length   // 1120
    public static let sharedSecretLength = 64

    public let mlkemPrivate: MLKEM768.PrivateKey
    public let x25519Private: Curve25519.KeyAgreement.PrivateKey
    public let clientShare: [UInt8]

    public init() throws {
        let mlkem = try MLKEM768.PrivateKey()
        let x25519 = Curve25519.KeyAgreement.PrivateKey()
        let mlkemPub = mlkem.publicKey.rawRepresentation
        let x25519Pub = x25519.publicKey.rawRepresentation
        guard mlkemPub.count == Self.mlkemPublicLength,
              x25519Pub.count == Self.x25519Length
        else {
            throw rtlMakeError(.handshake, "ML-KEM-768 / X25519 公钥长度异常")
        }
        var share = [UInt8]()
        share.reserveCapacity(Self.clientShareLength)
        share.append(contentsOf: mlkemPub)
        share.append(contentsOf: x25519Pub)
        self.mlkemPrivate = mlkem
        self.x25519Private = x25519
        self.clientShare = share
    }

    public func decapsulate(serverShare: [UInt8]) throws -> [UInt8] {
        guard serverShare.count == Self.serverShareLength else {
            throw rtlMakeError(.handshake, "X25519MLKEM768 server share 长度非法")
        }
        let ciphertext = Data(serverShare[0..<Self.mlkemCiphertextLength])
        let peerX25519Bytes = Data(serverShare[Self.mlkemCiphertextLength..<Self.serverShareLength])

        let mlkemSecret = try mlkemPrivate.decapsulate(ciphertext)
        let peerX25519 = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: peerX25519Bytes)
        let x25519Secret = try x25519Private.sharedSecretFromKeyAgreement(with: peerX25519)

        var shared = [UInt8]()
        shared.reserveCapacity(Self.sharedSecretLength)
        mlkemSecret.withUnsafeBytes { shared.append(contentsOf: $0) }
        x25519Secret.withUnsafeBytes { shared.append(contentsOf: $0) }
        guard shared.count == Self.sharedSecretLength else {
            throw rtlMakeError(.handshake, "X25519MLKEM768 共享密钥长度异常")
        }
        return shared
    }

    /// 服务端封装（供单元测试与往返自检使用）。
    public static func serverEncapsulate(clientShare: [UInt8]) throws -> (serverShare: [UInt8], sharedSecret: [UInt8]) {
        guard clientShare.count == clientShareLength else {
            throw rtlMakeError(.handshake, "X25519MLKEM768 client share 长度非法")
        }
        let mlkemPubData = Data(clientShare[0..<mlkemPublicLength])
        let peerX25519Data = Data(clientShare[mlkemPublicLength..<clientShareLength])

        let mlkemPub = try MLKEM768.PublicKey(rawRepresentation: mlkemPubData)
        let encap = try mlkemPub.encapsulate()
        guard encap.encapsulated.count == mlkemCiphertextLength else {
            throw rtlMakeError(.handshake, "ML-KEM-768 密文长度异常")
        }

        let ephX25519 = Curve25519.KeyAgreement.PrivateKey()
        let peerX25519 = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: peerX25519Data)
        let x25519Secret = try ephX25519.sharedSecretFromKeyAgreement(with: peerX25519)

        var serverShare = [UInt8]()
        serverShare.reserveCapacity(serverShareLength)
        serverShare.append(contentsOf: encap.encapsulated)
        serverShare.append(contentsOf: ephX25519.publicKey.rawRepresentation)

        var shared = [UInt8]()
        shared.reserveCapacity(sharedSecretLength)
        encap.sharedSecret.withUnsafeBytes { shared.append(contentsOf: $0) }
        x25519Secret.withUnsafeBytes { shared.append(contentsOf: $0) }
        return (serverShare, shared)
    }
}

// MARK: - Fingerprint Profiles & ClientHello Builder

public enum RTLHelloProfile: String, Sendable {
    /// REALITY（无混合组）/ ShadowTLS / Restls / JLS 默认模板（Chrome 形态，无 ECH GREASE / 无 padding）
    case `default` = "default"
    /// Chrome 120（含 ECH GREASE + 512B padding）
    case chrome = "chrome"
    /// Chrome 133（X25519MLKEM768 + X25519 + ALPS 0x44cd + ECH GREASE）
    case chrome133 = "chrome-133"
    /// Firefox 120（无 GREASE，X25519 + P-256，delegated_credentials，record_size_limit，ECH GREASE）
    case firefox120 = "firefox-120"
    /// Firefox 148（X25519MLKEM768 + X25519 + P-256，SCT，compress_cert zlib/brotli/zstd，ECH GREASE）
    case firefox148 = "firefox-148"
    /// Safari 16（GREASE，X25519，compress_cert zlib，padding）
    case safari16 = "safari-16"
    /// Safari 26.3（GREASE，X25519MLKEM768 + X25519，AES256 优先，compress_cert zlib）
    case safari26 = "safari-26"

    public static func fromProfileName(_ name: String) -> RTLHelloProfile? {
        switch name.lowercased() {
        case "chrome": return .chrome
        case "chrome-133": return .chrome133
        case "firefox-120": return .firefox120
        case "firefox-148": return .firefox148
        case "safari-16": return .safari16
        case "safari-26": return .safari26
        default: return nil
        }
    }
}

public struct RTLHelloPlan {
    /// 完整 ClientHello 握手消息（含 4 字节握手头：0x01 || uint24(bodyLen)）
    public var message: [UInt8]
    /// 32 字节 ClientHello.random
    public var random: [UInt8]
    /// 32 字节 X25519 公钥（与 key_share 中 0x001d 一致）
    public var x25519Public: [UInt8]
    /// 32 字节 X25519 私钥
    public var x25519Private: Curve25519.KeyAgreement.PrivateKey
    /// 可选 P-256 私钥（Firefox-120/148 或 HRR 请求 P-256 时使用）
    public var p256Private: P256.KeyAgreement.PrivateKey?
    /// 可选 X25519MLKEM768 混合密钥对
    public var hybridKeyPair: RTLHybridKEMKeyPair?
    /// 是否包含 X25519MLKEM768 key_share
    public var isHybrid: Bool
}

public enum RTLFingerprintBuilder {
    public static func buildClientHello(
        sni: String,
        alpn: [String],
        profile: RTLHelloProfile
    ) -> RTLHelloPlan? {
        let x25519Private = Curve25519.KeyAgreement.PrivateKey()
        let x25519Public = [UInt8](x25519Private.publicKey.rawRepresentation)
        guard x25519Public.count == 32,
              let random = RTLByteOps.randomBytes(32)
        else { return nil }

        switch profile {
        case .firefox120:
            return buildFirefox120(
                sni: sni, alpn: alpn, random: random,
                x25519Private: x25519Private, x25519Public: x25519Public
            )
        case .firefox148:
            return buildFirefox148(
                sni: sni, alpn: alpn, random: random,
                x25519Private: x25519Private, x25519Public: x25519Public
            )
        case .safari16:
            return buildSafari16(
                sni: sni, alpn: alpn, random: random,
                x25519Private: x25519Private, x25519Public: x25519Public
            )
        case .safari26:
            return buildSafari26(
                sni: sni, alpn: alpn, random: random,
                x25519Private: x25519Private, x25519Public: x25519Public
            )
        case .chrome133:
            return buildChrome133(
                sni: sni, alpn: alpn, random: random,
                x25519Private: x25519Private, x25519Public: x25519Public
            )
        case .chrome:
            return buildChrome120(
                sni: sni, alpn: alpn, random: random,
                x25519Private: x25519Private, x25519Public: x25519Public,
                chromeProfile: true
            )
        case .default:
            return buildChrome120(
                sni: sni, alpn: alpn, random: random,
                x25519Private: x25519Private, x25519Public: x25519Public,
                chromeProfile: false
            )
        }
    }

    /// 响应 HelloRetryRequest 构造 ClientHello2（RFC 8446 §4.1.2）。
    /// 复用原有 random 与 session_id，将 key_share 替换为服务端请求的 selectedGroup，
    /// 并在存在时附带 cookie 扩展（0x002c）。
    public static func buildRetryClientHello(
        originalHello: [UInt8],
        selectedGroup: UInt16,
        cookie: [UInt8]?,
        sni: String,
        alpn: [String],
        plan: inout RTLHelloPlan
    ) -> [UInt8]? {
        // 提取原 ClientHello 的 session_id（偏移 39..71）
        guard originalHello.count >= 71, originalHello[38] == 32 else { return nil }
        let sessionId = Array(originalHello[39..<71])

        // 为目标组准备 key_share payload
        let shareBytes: [UInt8]
        switch selectedGroup {
        case 0x001d: // X25519
            shareBytes = plan.x25519Public
        case 0x0017: // P-256
            let p256 = plan.p256Private ?? P256.KeyAgreement.PrivateKey()
            plan.p256Private = p256
            shareBytes = [UInt8](p256.publicKey.x963Representation)
        case 0x11ec: // X25519MLKEM768
            if let existing = plan.hybridKeyPair {
                shareBytes = existing.clientShare
            } else if let created = try? RTLHybridKEMKeyPair() {
                plan.hybridKeyPair = created
                plan.isHybrid = true
                shareBytes = created.clientShare
            } else {
                return nil
            }
        default:
            return nil
        }

        // 重建精简 RFC 8446 ClientHello2，保持 random / session_id / cipher_suites 一致
        var body = [UInt8]()
        RTLByteOps.appendUInt16(&body, 0x0303)
        body.append(contentsOf: plan.random)
        RTLByteOps.appendUInt8(&body, 32)
        body.append(contentsOf: sessionId)

        let suites: [UInt16] = [
            0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030,
            0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
        ]
        RTLByteOps.appendUInt16(&body, UInt16(suites.count * 2))
        for s in suites { RTLByteOps.appendUInt16(&body, s) }
        RTLByteOps.appendUInt8(&body, 1)
        RTLByteOps.appendUInt8(&body, 0)

        var ext = [UInt8]()
        appendSNI(&ext, sni: sni)
        appendEmptyExt(&ext, type: 0x0017)
        appendRenegotiationInfo(&ext)
        appendSupportedGroups(&ext, groups: [0x11ec, 0x001d, 0x0017, 0x0018])
        appendECPointFormats(&ext)
        appendALPN(&ext, alpn: alpn)
        appendSignatureAlgorithms(&ext, schemes: [
            0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
        ])
        // key_share: 仅包含 HRR 请求的 selectedGroup
        var shares = [UInt8]()
        RTLByteOps.appendUInt16(&shares, selectedGroup)
        RTLByteOps.appendUInt16(&shares, UInt16(shareBytes.count))
        shares.append(contentsOf: shareBytes)
        RTLByteOps.appendUInt16(&ext, 0x0033)
        RTLByteOps.appendUInt16(&ext, UInt16(shares.count + 2))
        RTLByteOps.appendUInt16(&ext, UInt16(shares.count))
        ext.append(contentsOf: shares)

        appendPSKModes(&ext)
        appendSupportedVersions(&ext, versions: [0x0304, 0x0303])

        if let cookie, !cookie.isEmpty {
            RTLByteOps.appendUInt16(&ext, 0x002c)
            RTLByteOps.appendUInt16(&ext, UInt16(cookie.count + 2))
            RTLByteOps.appendUInt16(&ext, UInt16(cookie.count))
            ext.append(contentsOf: cookie)
        }

        RTLByteOps.appendUInt16(&body, UInt16(ext.count))
        body.append(contentsOf: ext)
        return wrapHandshakeMessage(type: 0x01, body: body)
    }

    // MARK: - Profile Builders

    private static func pickThreeGrease() -> (UInt16, UInt16, UInt16)? {
        guard let pick = RTLByteOps.randomBytes(3) else { return nil }
        let g0 = RTLByteOps.greaseValue(pick[0])
        let g1 = RTLByteOps.greaseValue(pick[1])
        var g2 = RTLByteOps.greaseValue(pick[2])
        if g2 == g1 {
            g2 = RTLByteOps.greaseValue(pick[2] &+ 1)
        }
        return (g0, g1, g2)
    }

    private static func buildChrome120(
        sni: String,
        alpn: [String],
        random: [UInt8],
        x25519Private: Curve25519.KeyAgreement.PrivateKey,
        x25519Public: [UInt8],
        chromeProfile: Bool
    ) -> RTLHelloPlan? {
        guard let (grease, greaseExt, greaseExtLast) = pickThreeGrease() else { return nil }

        var body = [UInt8]()
        RTLByteOps.appendUInt16(&body, 0x0303)
        body.append(contentsOf: random)
        RTLByteOps.appendUInt8(&body, 32)
        body.append(contentsOf: repeatElement(0 as UInt8, count: 32))

        let suites: [UInt16] = [
            0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030,
            0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
        ]
        RTLByteOps.appendUInt16(&body, UInt16((1 + suites.count) * 2))
        RTLByteOps.appendUInt16(&body, grease)
        for s in suites { RTLByteOps.appendUInt16(&body, s) }
        RTLByteOps.appendUInt8(&body, 1)
        RTLByteOps.appendUInt8(&body, 0)

        var ext = [UInt8]()
        appendEmptyExt(&ext, type: greaseExt)
        appendSNI(&ext, sni: sni)
        appendEmptyExt(&ext, type: 0x0017)
        appendRenegotiationInfo(&ext)
        appendSupportedGroups(&ext, groups: [greaseExt, 0x001d, 0x0017, 0x0018])
        appendECPointFormats(&ext)
        appendEmptyExt(&ext, type: 0x0023)
        appendALPN(&ext, alpn: alpn)
        appendStatusRequest(&ext)
        appendSignatureAlgorithms(&ext, schemes: [
            0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
        ])
        appendEmptyExt(&ext, type: 0x0012)
        // key_share: GREASE(1B 0) + X25519(32B)
        appendKeyShare(&ext, entries: [
            (greaseExt, [0]),
            (0x001d, x25519Public),
        ])
        appendPSKModes(&ext)
        appendSupportedVersions(&ext, versions: [greaseExt, 0x0304, 0x0303])
        appendCompressCertificate(&ext, algorithms: [2]) // brotli
        appendALPS(&ext, codepoint: 0x4469, protocols: ["h2"])
        if chromeProfile {
            appendGreaseECH(&ext)
            appendSingleZeroExt(&ext, type: greaseExtLast)
            appendChromePadding(&ext, fixedBodyLen: body.count)
        } else {
            appendEmptyExt(&ext, type: greaseExtLast)
        }

        RTLByteOps.appendUInt16(&body, UInt16(ext.count))
        body.append(contentsOf: ext)
        let message = wrapHandshakeMessage(type: 0x01, body: body)
        return RTLHelloPlan(
            message: message,
            random: random,
            x25519Public: x25519Public,
            x25519Private: x25519Private,
            p256Private: nil,
            hybridKeyPair: nil,
            isHybrid: false
        )
    }

    private static func buildChrome133(
        sni: String,
        alpn: [String],
        random: [UInt8],
        x25519Private: Curve25519.KeyAgreement.PrivateKey,
        x25519Public: [UInt8]
    ) -> RTLHelloPlan? {
        guard let hybrid = try? RTLHybridKEMKeyPair(),
              let sessionId = RTLByteOps.randomBytes(32),
              let (grease, greaseExt, greaseExtLast) = pickThreeGrease()
        else { return nil }

        var body = [UInt8]()
        RTLByteOps.appendUInt16(&body, 0x0303)
        body.append(contentsOf: random)
        RTLByteOps.appendUInt8(&body, 32)
        body.append(contentsOf: sessionId)

        let suites: [UInt16] = [
            0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030,
            0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
        ]
        RTLByteOps.appendUInt16(&body, UInt16((1 + suites.count) * 2))
        RTLByteOps.appendUInt16(&body, grease)
        for s in suites { RTLByteOps.appendUInt16(&body, s) }
        RTLByteOps.appendUInt8(&body, 1)
        RTLByteOps.appendUInt8(&body, 0)

        var ext = [UInt8]()
        // 1. GREASE
        appendEmptyExt(&ext, type: greaseExt)
        // 2. ALPS (0x44cd)
        appendALPS(&ext, codepoint: 0x44cd, protocols: ["h2"])
        // 3. ALPN
        appendALPN(&ext, alpn: alpn)
        // 4. supported_groups: GREASE, X25519MLKEM768, X25519, P256, P384
        appendSupportedGroups(&ext, groups: [grease, 0x11ec, 0x001d, 0x0017, 0x0018])
        // 5. EMS
        appendEmptyExt(&ext, type: 0x0017)
        // 6. renegotiation_info
        appendRenegotiationInfo(&ext)
        // 7. key_share: GREASE(1B0), X25519MLKEM768(1216), X25519(32)
        appendKeyShare(&ext, entries: [
            (grease, [0]),
            (0x11ec, hybrid.clientShare),
            (0x001d, x25519Public),
        ])
        // 8. SNI
        appendSNI(&ext, sni: sni)
        // 9. status_request
        appendStatusRequest(&ext)
        // 10. ECH GREASE
        appendGreaseECH(&ext)
        // 11. session_ticket
        appendEmptyExt(&ext, type: 0x0023)
        // 12. ec_point_formats
        appendECPointFormats(&ext)
        // 13. supported_versions
        appendSupportedVersions(&ext, versions: [grease, 0x0304, 0x0303])
        // 14. signature_algorithms
        appendSignatureAlgorithms(&ext, schemes: [
            0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
        ])
        // 15. SCT
        appendEmptyExt(&ext, type: 0x0012)
        // 16. compress_certificate (brotli)
        appendCompressCertificate(&ext, algorithms: [2])
        // 17. psk_key_exchange_modes
        appendPSKModes(&ext)
        // 18. trailing GREASE (1 zero byte)
        appendSingleZeroExt(&ext, type: greaseExtLast)

        RTLByteOps.appendUInt16(&body, UInt16(ext.count))
        body.append(contentsOf: ext)
        let message = wrapHandshakeMessage(type: 0x01, body: body)
        return RTLHelloPlan(
            message: message,
            random: random,
            x25519Public: x25519Public,
            x25519Private: x25519Private,
            p256Private: nil,
            hybridKeyPair: hybrid,
            isHybrid: true
        )
    }

    private static func buildFirefox120(
        sni: String,
        alpn: [String],
        random: [UInt8],
        x25519Private: Curve25519.KeyAgreement.PrivateKey,
        x25519Public: [UInt8]
    ) -> RTLHelloPlan? {
        guard let sessionId = RTLByteOps.randomBytes(32) else { return nil }
        let p256Private = P256.KeyAgreement.PrivateKey()
        let p256Public = [UInt8](p256Private.publicKey.x963Representation)

        var body = [UInt8]()
        RTLByteOps.appendUInt16(&body, 0x0303)
        body.append(contentsOf: random)
        RTLByteOps.appendUInt8(&body, 32)
        body.append(contentsOf: sessionId)

        let suites: [UInt16] = [
            0x1301, 0x1303, 0x1302, 0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c,
            0xc030, 0xc00a, 0xc009, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
        ]
        RTLByteOps.appendUInt16(&body, UInt16(suites.count * 2))
        for s in suites { RTLByteOps.appendUInt16(&body, s) }
        RTLByteOps.appendUInt8(&body, 1)
        RTLByteOps.appendUInt8(&body, 0)

        var ext = [UInt8]()
        appendSNI(&ext, sni: sni)
        appendEmptyExt(&ext, type: 0x0017)
        appendRenegotiationInfo(&ext)
        appendSupportedGroups(&ext, groups: [0x001d, 0x0017, 0x0018, 0x0019, 0x0100, 0x0101])
        appendECPointFormats(&ext)
        appendEmptyExt(&ext, type: 0x0023)
        appendALPN(&ext, alpn: alpn)
        appendStatusRequest(&ext)
        appendDelegatedCredentials(&ext)
        appendKeyShare(&ext, entries: [
            (0x001d, x25519Public),
            (0x0017, p256Public),
        ])
        appendSupportedVersions(&ext, versions: [0x0304, 0x0303])
        appendSignatureAlgorithms(&ext, schemes: [
            0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806,
            0x0401, 0x0501, 0x0601, 0x0203, 0x0201,
        ])
        appendPSKModes(&ext)
        appendRecordSizeLimit(&ext, limit: 16385)
        appendGreaseECH(&ext)

        RTLByteOps.appendUInt16(&body, UInt16(ext.count))
        body.append(contentsOf: ext)
        let message = wrapHandshakeMessage(type: 0x01, body: body)
        return RTLHelloPlan(
            message: message,
            random: random,
            x25519Public: x25519Public,
            x25519Private: x25519Private,
            p256Private: p256Private,
            hybridKeyPair: nil,
            isHybrid: false
        )
    }

    private static func buildFirefox148(
        sni: String,
        alpn: [String],
        random: [UInt8],
        x25519Private: Curve25519.KeyAgreement.PrivateKey,
        x25519Public: [UInt8]
    ) -> RTLHelloPlan? {
        guard let hybrid = try? RTLHybridKEMKeyPair(),
              let sessionId = RTLByteOps.randomBytes(32)
        else { return nil }
        let p256Private = P256.KeyAgreement.PrivateKey()
        let p256Public = [UInt8](p256Private.publicKey.x963Representation)

        var body = [UInt8]()
        RTLByteOps.appendUInt16(&body, 0x0303)
        body.append(contentsOf: random)
        RTLByteOps.appendUInt8(&body, 32)
        body.append(contentsOf: sessionId)

        let suites: [UInt16] = [
            0x1301, 0x1303, 0x1302, 0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c,
            0xc030, 0xc00a, 0xc009, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
        ]
        RTLByteOps.appendUInt16(&body, UInt16(suites.count * 2))
        for s in suites { RTLByteOps.appendUInt16(&body, s) }
        RTLByteOps.appendUInt8(&body, 1)
        RTLByteOps.appendUInt8(&body, 0)

        var ext = [UInt8]()
        appendSNI(&ext, sni: sni)
        appendEmptyExt(&ext, type: 0x0017)
        appendRenegotiationInfo(&ext)
        appendSupportedGroups(&ext, groups: [0x11ec, 0x001d, 0x0017, 0x0018, 0x0019, 0x0100, 0x0101])
        appendECPointFormats(&ext)
        appendALPN(&ext, alpn: alpn)
        appendStatusRequest(&ext)
        appendDelegatedCredentials(&ext)
        appendEmptyExt(&ext, type: 0x0012)
        appendKeyShare(&ext, entries: [
            (0x11ec, hybrid.clientShare),
            (0x001d, x25519Public),
            (0x0017, p256Public),
        ])
        appendSupportedVersions(&ext, versions: [0x0304, 0x0303])
        appendSignatureAlgorithms(&ext, schemes: [
            0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806,
            0x0401, 0x0501, 0x0601, 0x0203, 0x0201,
        ])
        appendRecordSizeLimit(&ext, limit: 16385)
        appendCompressCertificate(&ext, algorithms: [1, 2, 3])
        appendGreaseECH(&ext)

        RTLByteOps.appendUInt16(&body, UInt16(ext.count))
        body.append(contentsOf: ext)
        let message = wrapHandshakeMessage(type: 0x01, body: body)
        return RTLHelloPlan(
            message: message,
            random: random,
            x25519Public: x25519Public,
            x25519Private: x25519Private,
            p256Private: p256Private,
            hybridKeyPair: hybrid,
            isHybrid: true
        )
    }

    private static func buildSafari16(
        sni: String,
        alpn: [String],
        random: [UInt8],
        x25519Private: Curve25519.KeyAgreement.PrivateKey,
        x25519Public: [UInt8]
    ) -> RTLHelloPlan? {
        guard let sessionId = RTLByteOps.randomBytes(32),
              let (grease, greaseExt, greaseExtLast) = pickThreeGrease()
        else { return nil }

        var body = [UInt8]()
        RTLByteOps.appendUInt16(&body, 0x0303)
        body.append(contentsOf: random)
        RTLByteOps.appendUInt8(&body, 32)
        body.append(contentsOf: sessionId)

        let suites: [UInt16] = [
            0x1301, 0x1302, 0x1303, 0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f,
            0xcca8, 0xc00a, 0xc009, 0xc014, 0xc013, 0x009d, 0x009c, 0x0035,
            0x002f, 0xc008, 0xc012, 0x000a,
        ]
        RTLByteOps.appendUInt16(&body, UInt16((1 + suites.count) * 2))
        RTLByteOps.appendUInt16(&body, grease)
        for s in suites { RTLByteOps.appendUInt16(&body, s) }
        RTLByteOps.appendUInt8(&body, 1)
        RTLByteOps.appendUInt8(&body, 0)

        var ext = [UInt8]()
        appendEmptyExt(&ext, type: greaseExt)
        appendSNI(&ext, sni: sni)
        appendEmptyExt(&ext, type: 0x0017)
        appendRenegotiationInfo(&ext)
        appendSupportedGroups(&ext, groups: [grease, 0x001d, 0x0017, 0x0018, 0x0019])
        appendECPointFormats(&ext)
        appendALPN(&ext, alpn: alpn)
        appendStatusRequest(&ext)
        appendSignatureAlgorithms(&ext, schemes: [
            0x0403, 0x0804, 0x0401, 0x0503, 0x0203, 0x0805,
            0x0805, 0x0501, 0x0806, 0x0601, 0x0201,
        ])
        appendEmptyExt(&ext, type: 0x0012)
        appendKeyShare(&ext, entries: [
            (grease, [0]),
            (0x001d, x25519Public),
        ])
        appendPSKModes(&ext)
        appendSupportedVersions(&ext, versions: [grease, 0x0304, 0x0303, 0x0302, 0x0301])
        appendCompressCertificate(&ext, algorithms: [1]) // zlib
        appendSingleZeroExt(&ext, type: greaseExtLast)
        appendChromePadding(&ext, fixedBodyLen: body.count)

        RTLByteOps.appendUInt16(&body, UInt16(ext.count))
        body.append(contentsOf: ext)
        let message = wrapHandshakeMessage(type: 0x01, body: body)
        return RTLHelloPlan(
            message: message,
            random: random,
            x25519Public: x25519Public,
            x25519Private: x25519Private,
            p256Private: nil,
            hybridKeyPair: nil,
            isHybrid: false
        )
    }

    private static func buildSafari26(
        sni: String,
        alpn: [String],
        random: [UInt8],
        x25519Private: Curve25519.KeyAgreement.PrivateKey,
        x25519Public: [UInt8]
    ) -> RTLHelloPlan? {
        guard let hybrid = try? RTLHybridKEMKeyPair(),
              let sessionId = RTLByteOps.randomBytes(32),
              let (grease, greaseExt, greaseExtLast) = pickThreeGrease()
        else { return nil }

        var body = [UInt8]()
        RTLByteOps.appendUInt16(&body, 0x0303)
        body.append(contentsOf: random)
        RTLByteOps.appendUInt8(&body, 32)
        body.append(contentsOf: sessionId)

        let suites: [UInt16] = [
            0x1302, 0x1303, 0x1301, 0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f,
            0xcca8, 0xc00a, 0xc009, 0xc014, 0xc013, 0x009d, 0x009c, 0x0035,
            0x002f, 0xc008, 0xc012, 0x000a,
        ]
        RTLByteOps.appendUInt16(&body, UInt16((1 + suites.count) * 2))
        RTLByteOps.appendUInt16(&body, grease)
        for s in suites { RTLByteOps.appendUInt16(&body, s) }
        RTLByteOps.appendUInt8(&body, 1)
        RTLByteOps.appendUInt8(&body, 0)

        var ext = [UInt8]()
        appendEmptyExt(&ext, type: greaseExt)
        appendSNI(&ext, sni: sni)
        appendEmptyExt(&ext, type: 0x0017)
        appendRenegotiationInfo(&ext)
        appendSupportedGroups(&ext, groups: [grease, 0x11ec, 0x001d, 0x0017, 0x0018, 0x0019])
        appendECPointFormats(&ext)
        appendALPN(&ext, alpn: alpn)
        appendStatusRequest(&ext)
        appendSignatureAlgorithms(&ext, schemes: [
            0x0403, 0x0804, 0x0401, 0x0503, 0x0805,
            0x0805, 0x0501, 0x0806, 0x0601, 0x0201,
        ])
        appendEmptyExt(&ext, type: 0x0012)
        appendKeyShare(&ext, entries: [
            (grease, [0]),
            (0x11ec, hybrid.clientShare),
            (0x001d, x25519Public),
        ])
        appendPSKModes(&ext)
        appendSupportedVersions(&ext, versions: [grease, 0x0304, 0x0303])
        appendCompressCertificate(&ext, algorithms: [1]) // zlib
        appendSingleZeroExt(&ext, type: greaseExtLast)

        RTLByteOps.appendUInt16(&body, UInt16(ext.count))
        body.append(contentsOf: ext)
        let message = wrapHandshakeMessage(type: 0x01, body: body)
        return RTLHelloPlan(
            message: message,
            random: random,
            x25519Public: x25519Public,
            x25519Private: x25519Private,
            p256Private: nil,
            hybridKeyPair: hybrid,
            isHybrid: true
        )
    }

    // MARK: - Extension Helpers

    private static func wrapHandshakeMessage(type: UInt8, body: [UInt8]) -> [UInt8] {
        var msg = [UInt8]()
        msg.reserveCapacity(4 + body.count)
        RTLByteOps.appendUInt8(&msg, type)
        RTLByteOps.appendUInt24(&msg, UInt32(body.count))
        msg.append(contentsOf: body)
        return msg
    }

    private static func appendEmptyExt(_ ext: inout [UInt8], type: UInt16) {
        RTLByteOps.appendUInt16(&ext, type)
        RTLByteOps.appendUInt16(&ext, 0)
    }

    private static func appendSingleZeroExt(_ ext: inout [UInt8], type: UInt16) {
        RTLByteOps.appendUInt16(&ext, type)
        RTLByteOps.appendUInt16(&ext, 1)
        RTLByteOps.appendUInt8(&ext, 0)
    }

    private static func appendSNI(_ ext: inout [UInt8], sni: String) {
        guard !sni.isEmpty else { return }
        let utf8 = Array(sni.utf8)
        var name = [UInt8]()
        name.reserveCapacity(3 + utf8.count)
        RTLByteOps.appendUInt8(&name, 0) // host_name
        RTLByteOps.appendUInt16(&name, UInt16(utf8.count))
        name.append(contentsOf: utf8)

        RTLByteOps.appendUInt16(&ext, 0x0000)
        RTLByteOps.appendUInt16(&ext, UInt16(name.count + 2))
        RTLByteOps.appendUInt16(&ext, UInt16(name.count))
        ext.append(contentsOf: name)
    }

    private static func appendRenegotiationInfo(_ ext: inout [UInt8]) {
        RTLByteOps.appendUInt16(&ext, 0xff01)
        RTLByteOps.appendUInt16(&ext, 1)
        RTLByteOps.appendUInt8(&ext, 0)
    }

    private static func appendSupportedGroups(_ ext: inout [UInt8], groups: [UInt16]) {
        let listLen = UInt16(groups.count * 2)
        RTLByteOps.appendUInt16(&ext, 0x000a)
        RTLByteOps.appendUInt16(&ext, listLen + 2)
        RTLByteOps.appendUInt16(&ext, listLen)
        for g in groups { RTLByteOps.appendUInt16(&ext, g) }
    }

    private static func appendECPointFormats(_ ext: inout [UInt8]) {
        RTLByteOps.appendUInt16(&ext, 0x000b)
        RTLByteOps.appendUInt16(&ext, 2)
        RTLByteOps.appendUInt8(&ext, 1)
        RTLByteOps.appendUInt8(&ext, 0)
    }

    private static func appendALPN(_ ext: inout [UInt8], alpn: [String]) {
        guard !alpn.isEmpty else { return }
        var protos = [UInt8]()
        for proto in alpn {
            let bytes = Array(proto.utf8)
            guard !bytes.isEmpty && bytes.count <= 255 else { continue }
            RTLByteOps.appendUInt8(&protos, UInt8(bytes.count))
            protos.append(contentsOf: bytes)
        }
        guard !protos.isEmpty else { return }
        RTLByteOps.appendUInt16(&ext, 0x0010)
        RTLByteOps.appendUInt16(&ext, UInt16(protos.count + 2))
        RTLByteOps.appendUInt16(&ext, UInt16(protos.count))
        ext.append(contentsOf: protos)
    }

    private static func appendStatusRequest(_ ext: inout [UInt8]) {
        RTLByteOps.appendUInt16(&ext, 0x0005)
        RTLByteOps.appendUInt16(&ext, 5)
        RTLByteOps.appendUInt8(&ext, 1)
        RTLByteOps.appendUInt16(&ext, 0)
        RTLByteOps.appendUInt16(&ext, 0)
    }

    private static func appendSignatureAlgorithms(_ ext: inout [UInt8], schemes: [UInt16]) {
        let listLen = UInt16(schemes.count * 2)
        RTLByteOps.appendUInt16(&ext, 0x000d)
        RTLByteOps.appendUInt16(&ext, listLen + 2)
        RTLByteOps.appendUInt16(&ext, listLen)
        for s in schemes { RTLByteOps.appendUInt16(&ext, s) }
    }

    private static func appendKeyShare(_ ext: inout [UInt8], entries: [(UInt16, [UInt8])]) {
        var shares = [UInt8]()
        for (group, key) in entries {
            RTLByteOps.appendUInt16(&shares, group)
            RTLByteOps.appendUInt16(&shares, UInt16(key.count))
            shares.append(contentsOf: key)
        }
        RTLByteOps.appendUInt16(&ext, 0x0033)
        RTLByteOps.appendUInt16(&ext, UInt16(shares.count + 2))
        RTLByteOps.appendUInt16(&ext, UInt16(shares.count))
        ext.append(contentsOf: shares)
    }

    private static func appendPSKModes(_ ext: inout [UInt8]) {
        RTLByteOps.appendUInt16(&ext, 0x002d)
        RTLByteOps.appendUInt16(&ext, 2)
        RTLByteOps.appendUInt8(&ext, 1)
        RTLByteOps.appendUInt8(&ext, 1)
    }

    private static func appendSupportedVersions(_ ext: inout [UInt8], versions: [UInt16]) {
        let listLen = UInt8(versions.count * 2)
        RTLByteOps.appendUInt16(&ext, 0x002b)
        RTLByteOps.appendUInt16(&ext, UInt16(listLen) + 1)
        RTLByteOps.appendUInt8(&ext, listLen)
        for v in versions { RTLByteOps.appendUInt16(&ext, v) }
    }

    private static func appendCompressCertificate(_ ext: inout [UInt8], algorithms: [UInt16]) {
        let listLen = UInt8(algorithms.count * 2)
        RTLByteOps.appendUInt16(&ext, 0x001b)
        RTLByteOps.appendUInt16(&ext, UInt16(listLen) + 1)
        RTLByteOps.appendUInt8(&ext, listLen)
        for a in algorithms { RTLByteOps.appendUInt16(&ext, a) }
    }

    private static func appendALPS(_ ext: inout [UInt8], codepoint: UInt16, protocols: [String]) {
        var protos = [UInt8]()
        for proto in protocols {
            let bytes = Array(proto.utf8)
            RTLByteOps.appendUInt8(&protos, UInt8(bytes.count))
            protos.append(contentsOf: bytes)
        }
        RTLByteOps.appendUInt16(&ext, codepoint)
        RTLByteOps.appendUInt16(&ext, UInt16(protos.count + 2))
        RTLByteOps.appendUInt16(&ext, UInt16(protos.count))
        ext.append(contentsOf: protos)
    }

    private static func appendDelegatedCredentials(_ ext: inout [UInt8]) {
        let schemes: [UInt16] = [0x0403, 0x0503, 0x0603, 0x0203]
        let listLen = UInt16(schemes.count * 2)
        RTLByteOps.appendUInt16(&ext, 0x0022)
        RTLByteOps.appendUInt16(&ext, listLen + 2)
        RTLByteOps.appendUInt16(&ext, listLen)
        for s in schemes { RTLByteOps.appendUInt16(&ext, s) }
    }

    private static func appendRecordSizeLimit(_ ext: inout [UInt8], limit: UInt16) {
        RTLByteOps.appendUInt16(&ext, 0x001c)
        RTLByteOps.appendUInt16(&ext, 2)
        RTLByteOps.appendUInt16(&ext, limit)
    }

    private static func appendGreaseECH(_ ext: inout [UInt8]) {
        let payloadLens: [UInt16] = [144, 176, 208, 240]
        let pick = RTLByteOps.randomBytes(1)?[0] ?? 0
        let payloadLen = payloadLens[Int(pick & 0x03)]
        let configId = RTLByteOps.randomBytes(1)?[0] ?? 0
        let encapPub = [UInt8](Curve25519.KeyAgreement.PrivateKey().publicKey.rawRepresentation)
        let payload = RTLByteOps.randomBytes(Int(payloadLen)) ?? [UInt8](repeating: 0, count: Int(payloadLen))

        var ech = [UInt8]()
        ech.reserveCapacity(1 + 2 + 2 + 1 + 2 + 32 + 2 + Int(payloadLen))
        RTLByteOps.appendUInt8(&ech, 0x00)      // ClientHelloType = outer
        RTLByteOps.appendUInt16(&ech, 0x0001)   // KDF = HKDF-SHA256
        RTLByteOps.appendUInt16(&ech, 0x0001)   // AEAD = AES-128-GCM
        RTLByteOps.appendUInt8(&ech, configId)
        RTLByteOps.appendUInt16(&ech, 32)
        ech.append(contentsOf: encapPub)
        RTLByteOps.appendUInt16(&ech, payloadLen)
        ech.append(contentsOf: payload)

        RTLByteOps.appendUInt16(&ext, 0xfe0d)
        RTLByteOps.appendUInt16(&ext, UInt16(ech.count))
        ext.append(contentsOf: ech)
    }

    /// BoringSSL/Chrome padding（uTLS `BoringPaddingStyle` 逐位对齐）：
    /// 未打 padding 的 ClientHello 握手消息长度在 (255, 512) 之间时补齐到 512 字节。
    private static func appendChromePadding(_ ext: inout [UInt8], fixedBodyLen: Int) {
        let unpaddedHelloLen = 4 + fixedBodyLen + 2 + ext.count
        guard unpaddedHelloLen > 0xff && unpaddedHelloLen < 0x200 else { return }
        var paddingLen = 0x200 - unpaddedHelloLen
        if paddingLen >= 5 {
            paddingLen -= 4
        } else {
            paddingLen = 1
        }
        RTLByteOps.appendUInt16(&ext, 0x0015)
        RTLByteOps.appendUInt16(&ext, UInt16(paddingLen))
        ext.append(contentsOf: repeatElement(0 as UInt8, count: paddingLen))
    }
}
