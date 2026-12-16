//
// SwiftTLSTypes.swift
// 纯 Swift TLS 1.3 / 1.2 核心类型、编解码、密钥派生、Record 层与证书回调接口。
//
// 零 BoringSSL 依赖，仅使用 Foundation / CryptoKit / Security / Darwin。
//

import CryptoKit
import Darwin
import Foundation
import Security

// MARK: - Error & IO Status

public enum SwiftTLSAlert: UInt8, Sendable {
    case closeNotify = 0
    case unexpectedMessage = 10
    case badRecordMac = 20
    case recordOverflow = 22
    case handshakeFailure = 40
    case badCertificate = 42
    case unsupportedCertificate = 43
    case certificateRevoked = 44
    case certificateExpired = 45
    case certificateUnknown = 46
    case illegalParameter = 47
    case unknownCA = 48
    case accessDenied = 49
    case decodeError = 50
    case decryptError = 51
    case protocolVersion = 70
    case insufficientSecurity = 71
    case internalError = 80
    case inappropriateFallback = 86
    case userCanceled = 90
    case missingExtension = 109
    case unsupportedExtension = 110
    case unrecognizedName = 112
    case badCertificateStatusResponse = 113
    case unknownPSKIdentity = 115
    case certificateRequired = 116
    case noApplicationProtocol = 120
    case echRequired = 121
}

public enum SwiftTLSError: Error, LocalizedError, Sendable {
    case config(String)
    case handshake(String)
    case certificate(String)
    case ech(String)
    case echRejected(retryConfigs: Data?)
    case alert(level: UInt8, description: UInt8)
    case read(String)
    case write(String)
    case closed
    case internalError(String)

    public var isConfigurationError: Bool {
        if case .config = self { return true }
        return false
    }

    public var errorDescription: String? {
        switch self {
        case .config(let m): return "TLS config error: \(m)"
        case .handshake(let m): return "TLS handshake error: \(m)"
        case .certificate(let m): return "TLS certificate error: \(m)"
        case .ech(let m): return "TLS ECH error: \(m)"
        case .echRejected: return "TLS ECH rejected by server (fail-closed)"
        case .alert(let lvl, let desc): return "TLS alert (level=\(lvl), desc=\(desc))"
        case .read(let m): return "TLS read error: \(m)"
        case .write(let m): return "TLS write error: \(m)"
        case .closed: return "TLS connection closed"
        case .internalError(let m): return "TLS internal error: \(m)"
        }
    }
}

/// 非阻塞三态，与 BoringTLSStatus / MITMTLSIOStatus 同构。
public enum SwiftTLSIOStatus: Int, Sendable {
    case ok = 0
    case wantRead = 1
    case wantWrite = 2
    case closed = 3
    case error = 4
}

// MARK: - Protocol Constants

public enum SwiftTLSVersion: UInt16, Sendable {
    case tls10 = 0x0301
    case tls11 = 0x0302
    case tls12 = 0x0303
    case tls13 = 0x0304

    public var displayString: String {
        switch self {
        case .tls10: return "TLSv1"
        case .tls11: return "TLSv1.1"
        case .tls12: return "TLSv1.2"
        case .tls13: return "TLSv1.3"
        }
    }
}

public enum SwiftTLSContentType: UInt8, Sendable {
    case changeCipherSpec = 20
    case alert = 21
    case handshake = 22
    case applicationData = 23
}

public enum SwiftTLSHandshakeType: UInt8, Sendable {
    case clientHello = 1
    case serverHello = 2
    case newSessionTicket = 4
    case endOfEarlyData = 5
    case encryptedExtensions = 8
    case certificate = 11
    case serverKeyExchange = 12
    case certificateRequest = 13
    case serverHelloDone = 14
    case certificateVerify = 15
    case clientKeyExchange = 16
    case finished = 20
    case keyUpdate = 24
    case messageHash = 254
}

public enum SwiftTLSExtensionType: UInt16, Sendable {
    case serverName = 0x0000
    case supportedGroups = 0x000A
    case ecPointFormats = 0x000B
    case signatureAlgorithms = 0x000D
    case alpn = 0x0010
    case extendedMasterSecret = 0x0017
    case sessionTicket = 0x0023
    case preSharedKey = 0x0029
    case earlyData = 0x002A
    case supportedVersions = 0x002B
    case cookie = 0x002C
    case pskKeyExchangeModes = 0x002D
    case keyShare = 0x0033
    case quicTransportParameters = 0x0039
    case echOuterExtensions = 0xFD00
    case encryptedClientHello = 0xFE0D
    case renegotiationInfo = 0xFF01
}

public enum SwiftTLSCipherSuite: UInt16, Sendable, CaseIterable {
    // TLS 1.3
    case tlsAES128GCMSHA256 = 0x1301
    case tlsAES256GCMSHA384 = 0x1302
    case tlsChaCha20Poly1305SHA256 = 0x1303

    // TLS 1.2 ECDHE + AEAD
    case tlsECDHEECDSAWithAES128GCMSHA256 = 0xC02B
    case tlsECDHERSAWithAES128GCMSHA256 = 0xC02F
    case tlsECDHEECDSAWithAES256GCMSHA384 = 0xC02C
    case tlsECDHERSAWithAES256GCMSHA384 = 0xC030
    case tlsECDHERSAWithChaCha20Poly1305SHA256 = 0xCCA8
    case tlsECDHEECDSAWithChaCha20Poly1305SHA256 = 0xCCA9

    public static let defaultTLS13: [SwiftTLSCipherSuite] = [
        .tlsAES128GCMSHA256,
        .tlsAES256GCMSHA384,
        .tlsChaCha20Poly1305SHA256,
    ]

    public static let defaultTLS12: [SwiftTLSCipherSuite] = [
        .tlsECDHEECDSAWithAES128GCMSHA256,
        .tlsECDHERSAWithAES128GCMSHA256,
        .tlsECDHEECDSAWithAES256GCMSHA384,
        .tlsECDHERSAWithAES256GCMSHA384,
        .tlsECDHEECDSAWithChaCha20Poly1305SHA256,
        .tlsECDHERSAWithChaCha20Poly1305SHA256,
    ]

    public var isTLS13: Bool {
        switch self {
        case .tlsAES128GCMSHA256, .tlsAES256GCMSHA384, .tlsChaCha20Poly1305SHA256:
            return true
        default:
            return false
        }
    }

    public var isSHA384: Bool {
        switch self {
        case .tlsAES256GCMSHA384,
             .tlsECDHEECDSAWithAES256GCMSHA384,
             .tlsECDHERSAWithAES256GCMSHA384:
            return true
        default:
            return false
        }
    }

    public var isChaCha20: Bool {
        switch self {
        case .tlsChaCha20Poly1305SHA256,
             .tlsECDHERSAWithChaCha20Poly1305SHA256,
             .tlsECDHEECDSAWithChaCha20Poly1305SHA256:
            return true
        default:
            return false
        }
    }

    public var isRSA: Bool {
        switch self {
        case .tlsECDHERSAWithAES128GCMSHA256,
             .tlsECDHERSAWithAES256GCMSHA384,
             .tlsECDHERSAWithChaCha20Poly1305SHA256:
            return true
        default:
            return false
        }
    }

    public var hashLength: Int { isSHA384 ? 48 : 32 }

    public var keyLength: Int {
        switch self {
        case .tlsAES128GCMSHA256,
             .tlsECDHEECDSAWithAES128GCMSHA256,
             .tlsECDHERSAWithAES128GCMSHA256:
            return 16
        default:
            return 32
        }
    }

    public var tls13IVLength: Int { 12 }

    public var tls12ImplicitIVLength: Int { isChaCha20 ? 12 : 4 }

    public var displayName: String {
        switch self {
        case .tlsAES128GCMSHA256: return "TLS_AES_128_GCM_SHA256"
        case .tlsAES256GCMSHA384: return "TLS_AES_256_GCM_SHA384"
        case .tlsChaCha20Poly1305SHA256: return "TLS_CHACHA20_POLY1305_SHA256"
        case .tlsECDHEECDSAWithAES128GCMSHA256: return "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"
        case .tlsECDHERSAWithAES128GCMSHA256: return "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
        case .tlsECDHEECDSAWithAES256GCMSHA384: return "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"
        case .tlsECDHERSAWithAES256GCMSHA384: return "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"
        case .tlsECDHERSAWithChaCha20Poly1305SHA256: return "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"
        case .tlsECDHEECDSAWithChaCha20Poly1305SHA256: return "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"
        }
    }
}

public enum SwiftTLSNamedGroup: UInt16, Sendable {
    case secp256r1 = 0x0017
    case secp384r1 = 0x0018
    case x25519 = 0x001D
    case x25519MLKEM768 = 0x11EC
}

public enum SwiftTLSSignatureScheme: UInt16, Sendable {
    case rsaPKCS1SHA256 = 0x0401
    case ecdsaSecp256r1SHA256 = 0x0403
    case rsaPKCS1SHA384 = 0x0501
    case ecdsaSecp384r1SHA384 = 0x0503
    case rsaPKCS1SHA512 = 0x0601
    case ecdsaSecp521r1SHA512 = 0x0603
    case rsaPSSRsaeSHA256 = 0x0804
    case rsaPSSRsaeSHA384 = 0x0805
    case rsaPSSRsaeSHA512 = 0x0806
    case ed25519 = 0x0807

    public static let defaultList: [SwiftTLSSignatureScheme] = [
        .ecdsaSecp256r1SHA256,
        .rsaPSSRsaeSHA256,
        .rsaPKCS1SHA256,
        .ecdsaSecp384r1SHA384,
        .rsaPSSRsaeSHA384,
        .rsaPKCS1SHA384,
        .rsaPSSRsaeSHA512,
        .rsaPKCS1SHA512,
        .ecdsaSecp521r1SHA512,
        .ed25519,
    ]
}

/// RFC 8446 §4.1.3 HelloRetryRequest 魔数 Random。
public let swiftTLSHelloRetryRequestRandom = Data([
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11,
    0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E,
    0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
])

// MARK: - Certificate / Signer Integration Interfaces (SwiftX509 Injection Points)

public struct SwiftTLSCertificateVerifyContext: Sendable {
    public let serverName: String
    public let verifyHost: String?
    public let skipVerify: Bool
    public let rootCADER: Data?
    public let rootCAPEM: String?
    public let fingerprintSHA256Hex: String?
    public let pinnedServerPublicKeyDER: Data?
    public let remoteCertTLS: String?
    public let verifyX509Name: String?
    public let verifyX509NameType: String?

    public init(
        serverName: String,
        verifyHost: String? = nil,
        skipVerify: Bool = false,
        rootCADER: Data? = nil,
        rootCAPEM: String? = nil,
        fingerprintSHA256Hex: String? = nil,
        pinnedServerPublicKeyDER: Data? = nil,
        remoteCertTLS: String? = nil,
        verifyX509Name: String? = nil,
        verifyX509NameType: String? = nil
    ) {
        self.serverName = serverName
        self.verifyHost = verifyHost
        self.skipVerify = skipVerify
        self.rootCADER = rootCADER
        self.rootCAPEM = rootCAPEM
        self.fingerprintSHA256Hex = fingerprintSHA256Hex
        self.pinnedServerPublicKeyDER = pinnedServerPublicKeyDER
        self.remoteCertTLS = remoteCertTLS
        self.verifyX509Name = verifyX509Name
        self.verifyX509NameType = verifyX509NameType
    }
}

public struct SwiftTLSCertificateVerifyResult: Sendable {
    public let peerSubject: String?

    public init(peerSubject: String? = nil) {
        self.peerSubject = peerSubject
    }
}

/// 证书链校验回调（主代理集成阶段可注入 `SwiftX509` 实现；未注入时自动使用内置 Security.framework 校验器）。
public typealias SwiftTLSCertificateVerifyHandler = @Sendable (
    _ certificateChainDER: [Data],
    _ context: SwiftTLSCertificateVerifyContext
) throws -> SwiftTLSCertificateVerifyResult

/// CertificateVerify / ServerKeyExchange 签名验证回调（可注入 `SwiftX509` 实现；未注入时使用内置验证器）。
public typealias SwiftTLSSignatureVerifyHandler = @Sendable (
    _ certificateDER: Data,
    _ signature: Data,
    _ content: Data,
    _ scheme: SwiftTLSSignatureScheme
) throws -> Void

/// 私钥签名器协议（客户端 mTLS 与服务端 MITM 均通过此协议签名）。
public protocol SwiftTLSPrivateKeySigner: Sendable {
    /// 支持的 TLS 签名算法（按优先级排序）。
    var supportedSchemes: [SwiftTLSSignatureScheme] { get }
    /// 对给定消息（未哈希的原始待签内容）进行签名。
    func sign(content: Data, scheme: SwiftTLSSignatureScheme) throws -> Data
}

/// 证书链 + 私钥身份对。
public struct SwiftTLSCertificateIdentity: Sendable {
    /// 叶证书在前的 DER 证书链。
    public let certificateChainDER: [Data]
    public let signer: any SwiftTLSPrivateKeySigner

    public init(certificateChainDER: [Data], signer: any SwiftTLSPrivateKeySigner) {
        self.certificateChainDER = certificateChainDER
        self.signer = signer
    }
}

/// 服务端 per-SNI 动态证书提供回调（供 MITM 服务端按 SNI 实时签发或匹配证书）。
public typealias SwiftTLSServerIdentityProvider = @Sendable (_ sni: String?) throws -> SwiftTLSCertificateIdentity

// MARK: - Built-in Private Key Signers

/// 基于 CryptoKit P-256 的签名器（零 Security 依赖，适合 MITM 叶子证书与 EC mTLS）。
public struct SwiftTLSP256Signer: SwiftTLSPrivateKeySigner {
    private let privateKey: P256.Signing.PrivateKey

    public init(privateKey: P256.Signing.PrivateKey) {
        self.privateKey = privateKey
    }

    public init(rawRepresentation: Data) throws {
        self.privateKey = try P256.Signing.PrivateKey(rawRepresentation: rawRepresentation)
    }

    public init(x963Representation: Data) throws {
        self.privateKey = try P256.Signing.PrivateKey(x963Representation: x963Representation)
    }

    public init(derRepresentation: Data) throws {
        self.privateKey = try P256.Signing.PrivateKey(derRepresentation: derRepresentation)
    }

    public init(pemRepresentation: String) throws {
        self.privateKey = try P256.Signing.PrivateKey(pemRepresentation: pemRepresentation)
    }

    public var supportedSchemes: [SwiftTLSSignatureScheme] {
        [.ecdsaSecp256r1SHA256]
    }

    public func sign(content: Data, scheme: SwiftTLSSignatureScheme) throws -> Data {
        guard scheme == .ecdsaSecp256r1SHA256 else {
            throw SwiftTLSError.handshake("P-256 signer does not support scheme 0x\(String(scheme.rawValue, radix: 16))")
        }
        let sig = try privateKey.signature(for: content)
        return sig.derRepresentation
    }
}

/// 基于 CryptoKit P-384 的签名器。
public struct SwiftTLSP384Signer: SwiftTLSPrivateKeySigner {
    private let privateKey: P384.Signing.PrivateKey

    public init(privateKey: P384.Signing.PrivateKey) {
        self.privateKey = privateKey
    }

    public init(derRepresentation: Data) throws {
        self.privateKey = try P384.Signing.PrivateKey(derRepresentation: derRepresentation)
    }

    public init(pemRepresentation: String) throws {
        self.privateKey = try P384.Signing.PrivateKey(pemRepresentation: pemRepresentation)
    }

    public var supportedSchemes: [SwiftTLSSignatureScheme] {
        [.ecdsaSecp384r1SHA384]
    }

    public func sign(content: Data, scheme: SwiftTLSSignatureScheme) throws -> Data {
        guard scheme == .ecdsaSecp384r1SHA384 else {
            throw SwiftTLSError.handshake("P-384 signer does not support scheme 0x\(String(scheme.rawValue, radix: 16))")
        }
        let sig = try privateKey.signature(for: content)
        return sig.derRepresentation
    }
}

/// 基于 CryptoKit Ed25519 的签名器。
public struct SwiftTLSEd25519Signer: SwiftTLSPrivateKeySigner {
    private let privateKey: Curve25519.Signing.PrivateKey

    public init(privateKey: Curve25519.Signing.PrivateKey) {
        self.privateKey = privateKey
    }

    public init(rawRepresentation: Data) throws {
        self.privateKey = try Curve25519.Signing.PrivateKey(rawRepresentation: rawRepresentation)
    }

    public var supportedSchemes: [SwiftTLSSignatureScheme] {
        [.ed25519]
    }

    public func sign(content: Data, scheme: SwiftTLSSignatureScheme) throws -> Data {
        guard scheme == .ed25519 else {
            throw SwiftTLSError.handshake("Ed25519 signer does not support scheme 0x\(String(scheme.rawValue, radix: 16))")
        }
        return try privateKey.signature(for: content)
    }
}

/// 基于 Security.framework SecKey 的通用签名器（支持 RSA-PSS / RSA-PKCS1 / ECDSA）。
public final class SwiftTLSSecKeySigner: SwiftTLSPrivateKeySigner, @unchecked Sendable {
    private let secKey: SecKey
    public let supportedSchemes: [SwiftTLSSignatureScheme]

    public init(secKey: SecKey) throws {
        self.secKey = secKey
        guard let attrs = SecKeyCopyAttributes(secKey) as? [String: Any],
              let keyType = attrs[kSecAttrKeyType as String] as? String else {
            throw SwiftTLSError.config("Unable to inspect SecKey attributes")
        }
        if keyType == (kSecAttrKeyTypeRSA as String) {
            self.supportedSchemes = [
                .rsaPSSRsaeSHA256, .rsaPSSRsaeSHA384, .rsaPSSRsaeSHA512,
                .rsaPKCS1SHA256, .rsaPKCS1SHA384, .rsaPKCS1SHA512,
            ]
        } else if keyType == (kSecAttrKeyTypeECSECPrimeRandom as String) {
            let bits = (attrs[kSecAttrKeySizeInBits as String] as? Int) ?? 256
            switch bits {
            case 384: self.supportedSchemes = [.ecdsaSecp384r1SHA384]
            case 521: self.supportedSchemes = [.ecdsaSecp521r1SHA512]
            default: self.supportedSchemes = [.ecdsaSecp256r1SHA256]
            }
        } else {
            throw SwiftTLSError.config("Unsupported SecKey type: \(keyType)")
        }
    }

    public func sign(content: Data, scheme: SwiftTLSSignatureScheme) throws -> Data {
        guard let alg = swiftTLSSecKeyAlgorithm(for: scheme) else {
            throw SwiftTLSError.handshake("Unsupported signature scheme 0x\(String(scheme.rawValue, radix: 16))")
        }
        var cfError: Unmanaged<CFError>?
        guard let sig = SecKeyCreateSignature(secKey, alg, content as CFData, &cfError) as Data? else {
            let msg = cfError?.takeRetainedValue().localizedDescription ?? "SecKeyCreateSignature failed"
            throw SwiftTLSError.handshake(msg)
        }
        return sig
    }
}

// MARK: - Built-in Default Signature & Certificate Verification

public func swiftTLSSecKeyAlgorithm(for scheme: SwiftTLSSignatureScheme) -> SecKeyAlgorithm? {
    switch scheme {
    case .ecdsaSecp256r1SHA256: return .ecdsaSignatureMessageX962SHA256
    case .ecdsaSecp384r1SHA384: return .ecdsaSignatureMessageX962SHA384
    case .ecdsaSecp521r1SHA512: return .ecdsaSignatureMessageX962SHA512
    case .rsaPSSRsaeSHA256: return .rsaSignatureMessagePSSSHA256
    case .rsaPSSRsaeSHA384: return .rsaSignatureMessagePSSSHA384
    case .rsaPSSRsaeSHA512: return .rsaSignatureMessagePSSSHA512
    case .rsaPKCS1SHA256: return .rsaSignatureMessagePKCS1v15SHA256
    case .rsaPKCS1SHA384: return .rsaSignatureMessagePKCS1v15SHA384
    case .rsaPKCS1SHA512: return .rsaSignatureMessagePKCS1v15SHA512
    case .ed25519: return nil
    }
}

/// 内置 CertificateVerify / ServerKeyExchange 签名验证器。
public func swiftTLSDefaultVerifySignature(
    certificateDER: Data,
    signature: Data,
    content: Data,
    scheme: SwiftTLSSignatureScheme
) throws {
    if scheme == .ed25519 {
        // Extract raw 32-byte Ed25519 public key from X.509 SPKI (OID 1.3.101.112)
        if let rawPub = swiftTLSExtractEd25519PublicKeyFromCertDER(certificateDER) {
            let pub = try Curve25519.Signing.PublicKey(rawRepresentation: rawPub)
            guard pub.isValidSignature(signature, for: content) else {
                throw SwiftTLSError.handshake("Ed25519 signature verification failed")
            }
            return
        }
        throw SwiftTLSError.handshake("Failed to extract Ed25519 public key from certificate")
    }

    guard let cert = SecCertificateCreateWithData(nil, certificateDER as CFData),
          let pubKey = SecCertificateCopyKey(cert) else {
        throw SwiftTLSError.certificate("Failed to parse certificate or extract public key")
    }
    guard let alg = swiftTLSSecKeyAlgorithm(for: scheme) else {
        throw SwiftTLSError.handshake("Unsupported signature scheme 0x\(String(scheme.rawValue, radix: 16))")
    }
    var cfError: Unmanaged<CFError>?
    let ok = SecKeyVerifySignature(pubKey, alg, content as CFData, signature as CFData, &cfError)
    if !ok {
        let msg = cfError?.takeRetainedValue().localizedDescription ?? "signature mismatch"
        throw SwiftTLSError.handshake("Signature verification failed (0x\(String(scheme.rawValue, radix: 16))): \(msg)")
    }
}

/// 从证书 DER 的 SubjectPublicKeyInfo 中提取 Ed25519 (OID 1.3.101.112) 32 字节公钥（仅检查 SPKI，避免扩展字段误匹配且兼容切片 startIndex）。
private func swiftTLSExtractEd25519PublicKeyFromCertDER(_ der: Data) -> Data? {
    guard let spki = swiftTLSExtractSPKIFromCertDER(der) else { return nil }
    // Ed25519 SPKI DER: 30 2A 30 05 06 03 2B 65 70 03 21 00 <32-byte key> (44 bytes)
    let prefix: [UInt8] = [0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x03, 0x21, 0x00]
    guard spki.count == prefix.count + 32 else { return nil }
    let base = spki.startIndex
    for i in 0..<prefix.count {
        if spki[base + i] != prefix[i] { return nil }
    }
    return Data(spki[(base + prefix.count)..<(base + prefix.count + 32)])
}

/// 规范化证书指纹（去冒号/空白、转小写）。
public func swiftTLSNormalizeFingerprintHex(_ hex: String) -> String? {
    let cleaned = hex.replacingOccurrences(of: ":", with: "")
        .trimmingCharacters(in: .whitespacesAndNewlines)
        .lowercased()
    guard cleaned.count == 64,
          cleaned.allSatisfy({ ($0 >= "0" && $0 <= "9") || ($0 >= "a" && $0 <= "f") }) else {
        return nil
    }
    return cleaned
}

/// 计算 Data 的小写十六进制 SHA-256。
public func swiftTLSSHA256Hex(_ data: Data) -> String {
    let digest = SHA256.hash(data: data)
    return digest.map { String(format: "%02x", $0) }.joined()
}

/// 从 PEM 文本提取全部匹配标签的 DER 块（例如 "CERTIFICATE"）。
public func swiftTLSExtractPEMBlocks(from pem: String, label: String) -> [Data] {
    let beginMarker = "-----BEGIN \(label)-----"
    let endMarker = "-----END \(label)-----"
    var results: [Data] = []
    var searchStart = pem.startIndex
    while let bRange = pem.range(of: beginMarker, range: searchStart..<pem.endIndex),
          let eRange = pem.range(of: endMarker, range: bRange.upperBound..<pem.endIndex) {
        let b64 = pem[bRange.upperBound..<eRange.lowerBound]
            .components(separatedBy: .whitespacesAndNewlines)
            .joined()
        if let der = Data(base64Encoded: b64) {
            results.append(der)
        }
        searchStart = eRange.upperBound
    }
    return results
}

/// 内置默认证书校验器（对齐 BoringTLS / QUICTLSBridge 语义：skipVerify、SPKI pin、SHA-256 fingerprint、自定义根 CA、系统信任链）。
public func swiftTLSDefaultVerifyCertificateChain(
    _ chainDER: [Data],
    context: SwiftTLSCertificateVerifyContext
) throws -> SwiftTLSCertificateVerifyResult {
    guard let leafDER = chainDER.first else {
        throw SwiftTLSError.certificate("Server did not provide a certificate chain")
    }
    if let rct = context.remoteCertTLS, !rct.isEmpty {
        throw SwiftTLSError.config("remoteCertTLS requires an external X.509 certificateVerifier")
    }
    if let vxn = context.verifyX509Name, !vxn.isEmpty {
        throw SwiftTLSError.config("verifyX509Name requires an external X.509 certificateVerifier")
    }
    let leafCert = SecCertificateCreateWithData(nil, leafDER as CFData)
    let subject: String? = leafCert.flatMap { SecCertificateCopySubjectSummary($0) as String? }

    let resolvedTargetHost: String?
    if let explicit = context.verifyHost, !explicit.isEmpty {
        resolvedTargetHost = explicit
    } else if !context.serverName.isEmpty {
        resolvedTargetHost = context.serverName
    } else {
        resolvedTargetHost = nil
    }

    // 1. SPKI public key pin (skips chain verification, compares SPKI directly)
    if let pinnedSPKI = context.pinnedServerPublicKeyDER, !pinnedSPKI.isEmpty {
        guard let leafSPKI = swiftTLSExtractSPKIFromCertDER(leafDER) else {
            throw SwiftTLSError.certificate("Unable to extract leaf SubjectPublicKeyInfo")
        }
        if leafSPKI != pinnedSPKI {
            throw SwiftTLSError.certificate("Pinned server public key mismatch")
        }
        // 与 SwiftX509 生产路径一致：仅显式配置 verifyHost 时才叠加主机名校验，
        // 无显式 verifyHost 时 SPKI pin 命中直接放行（pin 本身即信任锚）。
        if let verifyHost = context.verifyHost, !verifyHost.isEmpty {
            guard swiftTLSLeafMatchesHostname(leafDER: leafDER, hostname: verifyHost) else {
                throw SwiftTLSError.certificate("Pinned leaf certificate hostname mismatch for \(verifyHost)")
            }
        }
        return SwiftTLSCertificateVerifyResult(peerSubject: subject)
    }

    // 2. Skip verify
    if context.skipVerify {
        return SwiftTLSCertificateVerifyResult(peerSubject: subject)
    }

    // 3. SHA-256 fingerprint pin (mihomo semantics: leaf match passes directly unless verifyHost is set; intermediate/root match anchors trust)
    if let fp = context.fingerprintSHA256Hex, !fp.isEmpty {
        guard let normalized = swiftTLSNormalizeFingerprintHex(fp) else {
            throw SwiftTLSError.config("Invalid certificate fingerprint SHA-256")
        }
        var matchedIndex: Int?
        for (idx, certDER) in chainDER.enumerated() {
            if swiftTLSSHA256Hex(certDER) == normalized {
                matchedIndex = idx
                break
            }
        }
        guard let hit = matchedIndex else {
            throw SwiftTLSError.certificate("Certificate fingerprint mismatch")
        }
        if hit == 0 {
            if let explicitHost = context.verifyHost, !explicitHost.isEmpty {
                try evaluateSecTrust(chainDER: [leafDER], anchorDERs: [leafDER], host: explicitHost)
            }
            return SwiftTLSCertificateVerifyResult(peerSubject: subject)
        }
        // Verify chain anchored at matched non-leaf certificate
        let anchorDER = chainDER[hit]
        try evaluateSecTrust(chainDER: chainDER, anchorDERs: [anchorDER], host: resolvedTargetHost)
        return SwiftTLSCertificateVerifyResult(peerSubject: subject)
    }

    // 4. Custom Root CA (DER or PEM)
    var customAnchors: [Data] = []
    if let caDER = context.rootCADER, !caDER.isEmpty {
        customAnchors.append(caDER)
    }
    if let caPEM = context.rootCAPEM, !caPEM.isEmpty {
        customAnchors.append(contentsOf: swiftTLSExtractPEMBlocks(from: caPEM, label: "CERTIFICATE"))
    }

    try evaluateSecTrust(
        chainDER: chainDER,
        anchorDERs: customAnchors.isEmpty ? nil : customAnchors,
        host: resolvedTargetHost
    )
    return SwiftTLSCertificateVerifyResult(peerSubject: subject)
}

private func evaluateSecTrust(chainDER: [Data], anchorDERs: [Data]?, host: String?) throws {
    let certs: [SecCertificate] = chainDER.compactMap { SecCertificateCreateWithData(nil, $0 as CFData) }
    guard certs.count == chainDER.count, !certs.isEmpty else {
        throw SwiftTLSError.certificate("Failed to decode X.509 certificate chain")
    }
    let policy = SecPolicyCreateSSL(true, host as CFString?)
    var trustRef: SecTrust?
    let status = SecTrustCreateWithCertificates(certs as CFArray, policy, &trustRef)
    guard status == errSecSuccess, let trust = trustRef else {
        throw SwiftTLSError.certificate("SecTrustCreateWithCertificates failed (\(status))")
    }
    if let anchors = anchorDERs {
        let anchorCerts = anchors.compactMap { SecCertificateCreateWithData(nil, $0 as CFData) }
        guard !anchorCerts.isEmpty else {
            throw SwiftTLSError.config("Failed to decode custom root CA certificate")
        }
        SecTrustSetAnchorCertificates(trust, anchorCerts as CFArray)
        SecTrustSetAnchorCertificatesOnly(trust, true)
    }
    SecTrustSetNetworkFetchAllowed(trust, false)
    var cfError: CFError?
    if !SecTrustEvaluateWithError(trust, &cfError) {
        let desc = (cfError as Error?)?.localizedDescription ?? "certificate trust evaluation failed"
        throw SwiftTLSError.certificate(desc)
    }
}

/// 轻量 ASN.1 DER 遍历：从 X.509 Certificate DER 提取 SubjectPublicKeyInfo（第 7 个 TBSCertificate 字段，跳过可选 version；兼容 startIndex != 0 切片）。
public func swiftTLSExtractSPKIFromCertDER(_ certDER: Data) -> Data? {
    func readTLV(_ data: Data, at offset: Int) -> (tag: UInt8, headerLen: Int, valueLen: Int, next: Int)? {
        guard offset >= data.startIndex, offset < data.endIndex else { return nil }
        let tag = data[offset]
        var idx = offset + 1
        guard idx < data.endIndex else { return nil }
        let lenByte = data[idx]
        idx += 1
        let valueLen: Int
        if lenByte & 0x80 == 0 {
            valueLen = Int(lenByte)
        } else {
            let numBytes = Int(lenByte & 0x7F)
            guard numBytes > 0, numBytes <= 4, idx + numBytes <= data.endIndex else { return nil }
            var v = 0
            for _ in 0..<numBytes {
                v = (v << 8) | Int(data[idx])
                idx += 1
            }
            valueLen = v
        }
        let headerLen = idx - offset
        let next = idx + valueLen
        guard next <= data.endIndex else { return nil }
        return (tag, headerLen, valueLen, next)
    }

    // Outer Certificate SEQUENCE
    guard let outer = readTLV(certDER, at: certDER.startIndex), outer.tag == 0x30 else { return nil }
    // TBSCertificate SEQUENCE
    let tbsStart = certDER.startIndex + outer.headerLen
    guard let tbs = readTLV(certDER, at: tbsStart), tbs.tag == 0x30 else { return nil }
    var cursor = tbsStart + tbs.headerLen
    let tbsEnd = tbs.next

    // Optional [0] EXPLICIT version
    if cursor < tbsEnd, certDER[cursor] == 0xA0 {
        guard let v = readTLV(certDER, at: cursor) else { return nil }
        cursor = v.next
    }
    // Skip: serialNumber, signature, issuer, validity, subject (5 fields)
    for _ in 0..<5 {
        guard cursor < tbsEnd, let field = readTLV(certDER, at: cursor) else { return nil }
        cursor = field.next
    }
    // 6th field is subjectPublicKeyInfo SEQUENCE
    guard cursor < tbsEnd, let spki = readTLV(certDER, at: cursor), spki.tag == 0x30 else {
        return nil
    }
    return Data(certDER[cursor..<spki.next])
}

// MARK: - IP Literal Helper

public func swiftTLSIsIPLiteral(_ host: String) -> Bool {
    guard !host.isEmpty else { return false }
    var buf = [UInt8](repeating: 0, count: 16)
    if inet_pton(AF_INET, host, &buf) == 1 { return true }
    if inet_pton(AF_INET6, host, &buf) == 1 { return true }
    return false
}

/// 叶证书主机名匹配（DNS SAN 单标签通配、IP SAN 精确字节、无 DNS SAN 时回退 CN）。
/// 仅供 SPKI pin 显式 verifyHost 路径使用，不承担完整链校验语义。
public func swiftTLSLeafMatchesHostname(leafDER: Data, hostname rawHost: String) -> Bool {
    let host = rawHost.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    guard !host.isEmpty, let leaf = try? SwiftX509Certificate(der: leafDER) else { return false }
    if swiftTLSIsIPLiteral(host) {
        var buf = [UInt8](repeating: 0, count: 16)
        let target: Data
        if inet_pton(AF_INET, host, &buf) == 1 {
            target = Data(buf[0..<4])
        } else if inet_pton(AF_INET6, host, &buf) == 1 {
            target = Data(buf)
        } else {
            return false
        }
        return leaf.subjectAltNames.contains { san in
            if case .ipAddress(let ipData) = san { return ipData == target }
            return false
        }
    }
    let dnsSANs = leaf.subjectAltNames.compactMap { san -> String? in
        if case .dns(let d) = san { return d.lowercased() }
        return nil
    }
    func matches(pattern: String) -> Bool {
        if pattern == host { return true }
        if pattern.hasPrefix("*.") {
            let suffix = String(pattern.dropFirst(1))
            guard host.hasSuffix(suffix) else { return false }
            let prefix = host.dropLast(suffix.count)
            return !prefix.isEmpty && !prefix.contains(".")
        }
        return false
    }
    if !dnsSANs.isEmpty {
        return dnsSANs.contains(where: matches)
    }
    if let cn = leaf.commonName?.lowercased() {
        return matches(pattern: cn)
    }
    return false
}

// MARK: - Random Bytes Helper

public func swiftTLSRandomBytes(_ count: Int) -> Data {
    var data = Data(count: count)
    _ = data.withUnsafeMutableBytes { ptr in
        SecRandomCopyBytes(kSecRandomDefault, count, ptr.baseAddress!)
    }
    return data
}

// MARK: - Binary Reader & Writer

public struct SwiftTLSByteReader {
    public let data: Data
    public var offset: Int

    public init(_ data: Data) {
        self.data = data
        self.offset = 0
    }

    public var remaining: Int { data.count - offset }
    public var isAtEnd: Bool { offset >= data.count }

    public mutating func readUInt8() throws -> UInt8 {
        guard offset + 1 <= data.count else { throw SwiftTLSError.handshake("Unexpected EOF reading uint8") }
        let v = data[data.startIndex + offset]
        offset += 1
        return v
    }

    public mutating func readUInt16() throws -> UInt16 {
        guard offset + 2 <= data.count else { throw SwiftTLSError.handshake("Unexpected EOF reading uint16") }
        let b0 = UInt16(data[data.startIndex + offset])
        let b1 = UInt16(data[data.startIndex + offset + 1])
        offset += 2
        return (b0 << 8) | b1
    }

    public mutating func readUInt24() throws -> Int {
        guard offset + 3 <= data.count else { throw SwiftTLSError.handshake("Unexpected EOF reading uint24") }
        let b0 = Int(data[data.startIndex + offset])
        let b1 = Int(data[data.startIndex + offset + 1])
        let b2 = Int(data[data.startIndex + offset + 2])
        offset += 3
        return (b0 << 16) | (b1 << 8) | b2
    }

    public mutating func readUInt32() throws -> UInt32 {
        guard offset + 4 <= data.count else { throw SwiftTLSError.handshake("Unexpected EOF reading uint32") }
        let b0 = UInt32(data[data.startIndex + offset])
        let b1 = UInt32(data[data.startIndex + offset + 1])
        let b2 = UInt32(data[data.startIndex + offset + 2])
        let b3 = UInt32(data[data.startIndex + offset + 3])
        offset += 4
        return (b0 << 24) | (b1 << 16) | (b2 << 8) | b3
    }

    public mutating func readBytes(_ count: Int) throws -> Data {
        guard count >= 0, offset + count <= data.count else {
            throw SwiftTLSError.handshake("Unexpected EOF reading \(count) bytes")
        }
        let start = data.startIndex + offset
        let slice = Data(data[start..<(start + count)])
        offset += count
        return slice
    }

    public mutating func readVector8() throws -> Data {
        let len = Int(try readUInt8())
        return try readBytes(len)
    }

    public mutating func readVector16() throws -> Data {
        let len = Int(try readUInt16())
        return try readBytes(len)
    }

    public mutating func readVector24() throws -> Data {
        let len = try readUInt24()
        return try readBytes(len)
    }
}

public struct SwiftTLSByteWriter {
    public var data: Data

    public init(capacity: Int = 256) {
        self.data = Data()
        self.data.reserveCapacity(capacity)
    }

    public mutating func writeUInt8(_ v: UInt8) {
        data.append(v)
    }

    public mutating func writeUInt16(_ v: UInt16) {
        data.append(UInt8((v >> 8) & 0xFF))
        data.append(UInt8(v & 0xFF))
    }

    public mutating func writeUInt24(_ v: Int) {
        data.append(UInt8((v >> 16) & 0xFF))
        data.append(UInt8((v >> 8) & 0xFF))
        data.append(UInt8(v & 0xFF))
    }

    public mutating func writeUInt32(_ v: UInt32) {
        data.append(UInt8((v >> 24) & 0xFF))
        data.append(UInt8((v >> 16) & 0xFF))
        data.append(UInt8((v >> 8) & 0xFF))
        data.append(UInt8(v & 0xFF))
    }

    public mutating func writeUInt64(_ v: UInt64) {
        for shift in stride(from: 56, through: 0, by: -8) {
            data.append(UInt8((v >> shift) & 0xFF))
        }
    }

    public mutating func writeBytes(_ bytes: Data) {
        data.append(bytes)
    }

    public mutating func writeVector8(_ bytes: Data) {
        writeUInt8(UInt8(bytes.count))
        data.append(bytes)
    }

    public mutating func writeVector8Checked(_ bytes: Data) throws {
        guard bytes.count <= Int(UInt8.max) else {
            throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.illegalParameter.rawValue)
        }
        writeUInt8(UInt8(bytes.count))
        data.append(bytes)
    }

    public mutating func writeVector16(_ bytes: Data) {
        writeUInt16(UInt16(bytes.count))
        data.append(bytes)
    }

    public mutating func writeVector16Checked(_ bytes: Data) throws {
        guard bytes.count <= Int(UInt16.max) else {
            throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.illegalParameter.rawValue)
        }
        writeUInt16(UInt16(bytes.count))
        data.append(bytes)
    }

    public mutating func writeVector24(_ bytes: Data) {
        writeUInt24(bytes.count)
        data.append(bytes)
    }

    public mutating func writeVector16(_ build: (inout SwiftTLSByteWriter) -> Void) {
        var sub = SwiftTLSByteWriter()
        build(&sub)
        writeVector16(sub.data)
    }

    public mutating func writeVector16Checked(_ build: (inout SwiftTLSByteWriter) throws -> Void) throws {
        var sub = SwiftTLSByteWriter()
        try build(&sub)
        try writeVector16Checked(sub.data)
    }

    public mutating func writeVector24(_ build: (inout SwiftTLSByteWriter) -> Void) {
        var sub = SwiftTLSByteWriter()
        build(&sub)
        writeVector24(sub.data)
    }

    public mutating func writeExtension(_ type: SwiftTLSExtensionType, payload: Data) {
        writeUInt16(type.rawValue)
        writeVector16(payload)
    }

    public mutating func writeExtensionChecked(_ type: SwiftTLSExtensionType, payload: Data) throws {
        writeUInt16(type.rawValue)
        try writeVector16Checked(payload)
    }

    public mutating func writeExtension(_ type: SwiftTLSExtensionType, _ build: (inout SwiftTLSByteWriter) -> Void) {
        var sub = SwiftTLSByteWriter()
        build(&sub)
        writeExtension(type, payload: sub.data)
    }
}

// MARK: - Handshake & Record Framing

public struct SwiftTLSRecord: Sendable {
    public static let maxPlaintextLength = 16384

    public let contentType: SwiftTLSContentType
    public let legacyVersion: UInt16
    public let payload: Data

    public init(contentType: SwiftTLSContentType, legacyVersion: UInt16 = 0x0303, payload: Data) {
        self.contentType = contentType
        self.legacyVersion = legacyVersion
        self.payload = payload
    }

    public func serialize() -> Data {
        var w = SwiftTLSByteWriter(capacity: 5 + payload.count)
        w.writeUInt8(contentType.rawValue)
        w.writeUInt16(legacyVersion)
        w.writeUInt16(UInt16(payload.count))
        w.writeBytes(payload)
        return w.data
    }

    public func serializeChecked() throws -> Data {
        guard payload.count <= Self.maxPlaintextLength else {
            throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.recordOverflow.rawValue)
        }
        return serialize()
    }

    /// 按最大 16384 字节将明文分片序列化为一条或多条 TLS Record。
    public static func serializeFragmented(
        contentType: SwiftTLSContentType,
        legacyVersion: UInt16 = 0x0303,
        payload: Data
    ) -> Data {
        let maxLen = Self.maxPlaintextLength
        if payload.isEmpty {
            return SwiftTLSRecord(contentType: contentType, legacyVersion: legacyVersion, payload: Data()).serialize()
        }
        let recordCount = (payload.count + maxLen - 1) / maxLen
        var out = Data()
        out.reserveCapacity(payload.count + recordCount * 5)
        let base = payload.startIndex
        var offset = 0
        while offset < payload.count {
            let end = min(offset + maxLen, payload.count)
            let chunkLen = end - offset
            out.append(contentType.rawValue)
            out.append(UInt8((legacyVersion >> 8) & 0xFF))
            out.append(UInt8(legacyVersion & 0xFF))
            out.append(UInt8((chunkLen >> 8) & 0xFF))
            out.append(UInt8(chunkLen & 0xFF))
            out.append(payload[(base + offset)..<(base + end)])
            offset = end
        }
        return out
    }
}

public func swiftTLSWrapHandshake(type: SwiftTLSHandshakeType, body: Data) -> Data {
    var w = SwiftTLSByteWriter(capacity: 4 + body.count)
    w.writeUInt8(type.rawValue)
    w.writeUInt24(body.count)
    w.writeBytes(body)
    return w.data
}

public struct SwiftTLSHandshakeMessage: Sendable {
    public let type: SwiftTLSHandshakeType
    public let body: Data
    public let raw: Data
}

/// 从输入缓冲区尽可能解析完整的 TLS Record（零拷贝游标版本，避免每条记录都 memmove 剩余缓冲）。
public func swiftTLSDrainNextRecord(from buffer: inout Data, offset: inout Int) throws -> SwiftTLSRecord? {
    let remaining = buffer.count - offset
    guard remaining >= 5 else { return nil }
    let base = buffer.startIndex + offset
    let ctRaw = buffer[base]
    let ver = (UInt16(buffer[base + 1]) << 8) | UInt16(buffer[base + 2])
    let len = (Int(buffer[base + 3]) << 8) | Int(buffer[base + 4])
    guard len <= 16384 + 256 else {
        throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.recordOverflow.rawValue)
    }
    guard remaining >= 5 + len else { return nil }
    guard let ct = SwiftTLSContentType(rawValue: ctRaw) else {
        throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.unexpectedMessage.rawValue)
    }
    if len == 0 && (ct == .handshake || ct == .alert) {
        throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.unexpectedMessage.rawValue)
    }
    let payload = buffer[(base + 5)..<(base + 5 + len)]
    offset += 5 + len
    return SwiftTLSRecord(contentType: ct, legacyVersion: ver, payload: payload)
}

/// 压缩已消费的输入缓冲区（仅在排空或已消费超过阈值时回收）。
@inline(__always)
public func swiftTLSCompactInputBuffer(_ buffer: inout Data, offset: inout Int) {
    guard offset > 0 else { return }
    if offset >= buffer.count {
        buffer = Data()
        offset = 0
    } else if offset >= 65536 && offset * 2 >= buffer.count {
        buffer = Data(buffer[(buffer.startIndex + offset)...])
        offset = 0
    }
}

/// 从输入缓冲区尽可能解析完整的 TLS Record。
public func swiftTLSDrainNextRecord(from buffer: inout Data) throws -> SwiftTLSRecord? {
    guard buffer.count >= 5 else { return nil }
    let base = buffer.startIndex
    let ctRaw = buffer[base]
    let ver = (UInt16(buffer[base + 1]) << 8) | UInt16(buffer[base + 2])
    let len = (Int(buffer[base + 3]) << 8) | Int(buffer[base + 4])
    guard len <= 16384 + 256 else {
        throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.recordOverflow.rawValue)
    }
    guard buffer.count >= 5 + len else { return nil }
    guard let ct = SwiftTLSContentType(rawValue: ctRaw) else {
        throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.unexpectedMessage.rawValue)
    }
    if len == 0 && (ct == .handshake || ct == .alert) {
        throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.unexpectedMessage.rawValue)
    }
    let payload = Data(buffer[(base + 5)..<(base + 5 + len)])
    buffer.removeSubrange(base..<(base + 5 + len))
    return SwiftTLSRecord(contentType: ct, legacyVersion: ver, payload: payload)
}

/// 从 Handshake 字节缓冲中解析下一条完整 Handshake 消息。
public func swiftTLSDrainNextHandshake(from buffer: inout Data) throws -> SwiftTLSHandshakeMessage? {
    guard buffer.count >= 4 else { return nil }
    let base = buffer.startIndex
    let typeRaw = buffer[base]
    let len = (Int(buffer[base + 1]) << 16) | (Int(buffer[base + 2]) << 8) | Int(buffer[base + 3])
    guard len <= 256 * 1024 else {
        throw SwiftTLSError.handshake("Handshake message too large: \(len)")
    }
    guard buffer.count >= 4 + len else { return nil }
    guard let hsType = SwiftTLSHandshakeType(rawValue: typeRaw) else {
        throw SwiftTLSError.handshake("Unknown handshake message type: \(typeRaw)")
    }
    let raw = Data(buffer[base..<(base + 4 + len)])
    let body = Data(buffer[(base + 4)..<(base + 4 + len)])
    buffer.removeSubrange(base..<(base + 4 + len))
    return SwiftTLSHandshakeMessage(type: hsType, body: body, raw: raw)
}

// MARK: - Transcript Hash (SHA-256 / SHA-384)

public struct SwiftTLSTranscriptHash {
    private var rawMessages: Data = Data()

    public init() {}

    public mutating func update(_ message: Data) {
        rawMessages.append(message)
    }

    public mutating func reset(with raw: Data = Data()) {
        rawMessages = raw
    }

    /// RFC 8446 §4.4.1: HelloRetryRequest 合成 message_hash 替换初始 ClientHello。
    public mutating func replaceWithMessageHash(isSHA384: Bool) {
        let chHash = currentHash(isSHA384: isSHA384)
        var w = SwiftTLSByteWriter(capacity: 4 + chHash.count)
        w.writeUInt8(SwiftTLSHandshakeType.messageHash.rawValue)
        w.writeUInt24(chHash.count)
        w.writeBytes(chHash)
        rawMessages = w.data
    }

    public func currentHash(isSHA384: Bool) -> Data {
        if isSHA384 {
            return Data(SHA384.hash(data: rawMessages))
        } else {
            return Data(SHA256.hash(data: rawMessages))
        }
    }

    public static func emptyHash(isSHA384: Bool) -> Data {
        if isSHA384 {
            return Data(SHA384.hash(data: Data()))
        } else {
            return Data(SHA256.hash(data: Data()))
        }
    }
}

// MARK: - TLS 1.3 Key Schedule (RFC 8446 §7.1 & RFC 5705 Exporter)

public enum SwiftTLS13Crypto {
    public static func hash(_ data: Data, isSHA384: Bool) -> Data {
        isSHA384 ? Data(SHA384.hash(data: data)) : Data(SHA256.hash(data: data))
    }

    public static func hmac(key: Data, data: Data, isSHA384: Bool) -> Data {
        let symKey = SymmetricKey(data: key)
        if isSHA384 {
            return Data(HMAC<SHA384>.authenticationCode(for: data, using: symKey))
        } else {
            return Data(HMAC<SHA256>.authenticationCode(for: data, using: symKey))
        }
    }

    public static func hkdfExtract(salt: Data, ikm: Data, isSHA384: Bool) -> Data {
        let actualSalt = salt.isEmpty ? Data(repeating: 0, count: isSHA384 ? 48 : 32) : salt
        return hmac(key: actualSalt, data: ikm, isSHA384: isSHA384)
    }

    public static func hkdfExpand(prk: Data, info: Data, length: Int, isSHA384: Bool) -> Data {
        let hashLen = isSHA384 ? 48 : 32
        let n = (length + hashLen - 1) / hashLen
        var okm = Data()
        okm.reserveCapacity(n * hashLen)
        var previous = Data()
        for i in 1...max(1, n) {
            var input = Data()
            input.append(previous)
            input.append(info)
            input.append(UInt8(i))
            previous = hmac(key: prk, data: input, isSHA384: isSHA384)
            okm.append(previous)
        }
        return Data(okm.prefix(length))
    }

    public static func hkdfExpandLabel(
        secret: Data,
        label: String,
        context: Data,
        length: Int,
        isSHA384: Bool
    ) -> Data {
        let fullLabel = Data(("tls13 " + label).utf8)
        var info = SwiftTLSByteWriter(capacity: 2 + 1 + fullLabel.count + 1 + context.count)
        info.writeUInt16(UInt16(length))
        info.writeVector8(fullLabel)
        info.writeVector8(context)
        return hkdfExpand(prk: secret, info: info.data, length: length, isSHA384: isSHA384)
    }

    public static func deriveSecret(
        secret: Data,
        label: String,
        transcriptHash: Data,
        isSHA384: Bool
    ) -> Data {
        hkdfExpandLabel(
            secret: secret,
            label: label,
            context: transcriptHash,
            length: isSHA384 ? 48 : 32,
            isSHA384: isSHA384
        )
    }

    public static func deriveTrafficKeys(
        secret: Data,
        cipherSuite: SwiftTLSCipherSuite
    ) -> (key: Data, iv: Data) {
        let sha384 = cipherSuite.isSHA384
        let key = hkdfExpandLabel(
            secret: secret,
            label: "key",
            context: Data(),
            length: cipherSuite.keyLength,
            isSHA384: sha384
        )
        let iv = hkdfExpandLabel(
            secret: secret,
            label: "iv",
            context: Data(),
            length: cipherSuite.tls13IVLength,
            isSHA384: sha384
        )
        return (key, iv)
    }

    public static func finishedVerifyData(
        baseSecret: Data,
        transcriptHash: Data,
        isSHA384: Bool
    ) -> Data {
        let finishedKey = hkdfExpandLabel(
            secret: baseSecret,
            label: "finished",
            context: Data(),
            length: isSHA384 ? 48 : 32,
            isSHA384: isSHA384
        )
        return hmac(key: finishedKey, data: transcriptHash, isSHA384: isSHA384)
    }

    public static func nextApplicationSecret(
        current: Data,
        isSHA384: Bool
    ) -> Data {
        hkdfExpandLabel(
            secret: current,
            label: "traffic upd",
            context: Data(),
            length: isSHA384 ? 48 : 32,
            isSHA384: isSHA384
        )
    }

    /// RFC 8446 §7.5 TLS 1.3 Keying Material Exporter (RFC 5705).
    public static func exportKeyingMaterial(
        exporterMasterSecret: Data,
        label: Data,
        context: Data,
        length: Int,
        isSHA384: Bool
    ) -> Data {
        let hashLen = isSHA384 ? 48 : 32
        let emptyHash = SwiftTLSTranscriptHash.emptyHash(isSHA384: isSHA384)
        let labelStr = String(decoding: label, as: UTF8.self)
        let derived = hkdfExpandLabel(
            secret: exporterMasterSecret,
            label: labelStr,
            context: emptyHash,
            length: hashLen,
            isSHA384: isSHA384
        )
        let contextHash = hash(context, isSHA384: isSHA384)
        return hkdfExpandLabel(
            secret: derived,
            label: "exporter",
            context: contextHash,
            length: length,
            isSHA384: isSHA384
        )
    }

    /// 构造 RFC 8446 §4.4.3 CertificateVerify 待签名内容。
    public static func certificateVerifyContent(
        transcriptHash: Data,
        isServer: Bool
    ) -> Data {
        var content = Data(repeating: 0x20, count: 64)
        let ctxString = isServer
            ? "TLS 1.3, server CertificateVerify"
            : "TLS 1.3, client CertificateVerify"
        content.append(Data(ctxString.utf8))
        content.append(0x00)
        content.append(transcriptHash)
        return content
    }
}

public struct SwiftTLS13KeySchedule {
    public let cipherSuite: SwiftTLSCipherSuite
    public var isSHA384: Bool { cipherSuite.isSHA384 }
    public var hashLen: Int { cipherSuite.hashLength }

    public private(set) var earlySecret: Data
    public private(set) var handshakeSecret: Data = Data()
    public private(set) var masterSecret: Data = Data()

    public private(set) var clientEarlyTrafficSecret: Data?
    public private(set) var clientHandshakeTrafficSecret: Data = Data()
    public private(set) var serverHandshakeTrafficSecret: Data = Data()
    public private(set) var clientApplicationTrafficSecret: Data = Data()
    public private(set) var serverApplicationTrafficSecret: Data = Data()
    public private(set) var exporterMasterSecret: Data = Data()
    public private(set) var resumptionMasterSecret: Data = Data()

    public init(cipherSuite: SwiftTLSCipherSuite, psk: Data? = nil) {
        self.cipherSuite = cipherSuite
        let hashLen = cipherSuite.hashLength
        let ikm = psk ?? Data(repeating: 0, count: hashLen)
        self.earlySecret = SwiftTLS13Crypto.hkdfExtract(
            salt: Data(repeating: 0, count: hashLen),
            ikm: ikm,
            isSHA384: cipherSuite.isSHA384
        )
    }

    public mutating func deriveClientEarlyTrafficSecret(clientHelloHash: Data) -> Data {
        let s = SwiftTLS13Crypto.deriveSecret(
            secret: earlySecret,
            label: "c e traffic",
            transcriptHash: clientHelloHash,
            isSHA384: isSHA384
        )
        self.clientEarlyTrafficSecret = s
        return s
    }

    public func deriveResumptionBinderKey() -> Data {
        SwiftTLS13Crypto.deriveSecret(
            secret: earlySecret,
            label: "res binder",
            transcriptHash: SwiftTLSTranscriptHash.emptyHash(isSHA384: isSHA384),
            isSHA384: isSHA384
        )
    }

    public mutating func deriveHandshakeSecrets(sharedSecret: Data, transcriptHash: Data) {
        let derived = SwiftTLS13Crypto.deriveSecret(
            secret: earlySecret,
            label: "derived",
            transcriptHash: SwiftTLSTranscriptHash.emptyHash(isSHA384: isSHA384),
            isSHA384: isSHA384
        )
        handshakeSecret = SwiftTLS13Crypto.hkdfExtract(
            salt: derived,
            ikm: sharedSecret,
            isSHA384: isSHA384
        )
        clientHandshakeTrafficSecret = SwiftTLS13Crypto.deriveSecret(
            secret: handshakeSecret,
            label: "c hs traffic",
            transcriptHash: transcriptHash,
            isSHA384: isSHA384
        )
        serverHandshakeTrafficSecret = SwiftTLS13Crypto.deriveSecret(
            secret: handshakeSecret,
            label: "s hs traffic",
            transcriptHash: transcriptHash,
            isSHA384: isSHA384
        )
    }

    public mutating func deriveApplicationSecrets(transcriptHash: Data) {
        let derived = SwiftTLS13Crypto.deriveSecret(
            secret: handshakeSecret,
            label: "derived",
            transcriptHash: SwiftTLSTranscriptHash.emptyHash(isSHA384: isSHA384),
            isSHA384: isSHA384
        )
        masterSecret = SwiftTLS13Crypto.hkdfExtract(
            salt: derived,
            ikm: Data(repeating: 0, count: hashLen),
            isSHA384: isSHA384
        )
        clientApplicationTrafficSecret = SwiftTLS13Crypto.deriveSecret(
            secret: masterSecret,
            label: "c ap traffic",
            transcriptHash: transcriptHash,
            isSHA384: isSHA384
        )
        serverApplicationTrafficSecret = SwiftTLS13Crypto.deriveSecret(
            secret: masterSecret,
            label: "s ap traffic",
            transcriptHash: transcriptHash,
            isSHA384: isSHA384
        )
        exporterMasterSecret = SwiftTLS13Crypto.deriveSecret(
            secret: masterSecret,
            label: "exp master",
            transcriptHash: transcriptHash,
            isSHA384: isSHA384
        )
    }

    public mutating func deriveResumptionMasterSecret(transcriptHash: Data) {
        resumptionMasterSecret = SwiftTLS13Crypto.deriveSecret(
            secret: masterSecret,
            label: "res master",
            transcriptHash: transcriptHash,
            isSHA384: isSHA384
        )
    }

    public func deriveResumptionPSK(ticketNonce: Data) -> Data {
        SwiftTLS13Crypto.hkdfExpandLabel(
            secret: resumptionMasterSecret,
            label: "resumption",
            context: ticketNonce,
            length: hashLen,
            isSHA384: isSHA384
        )
    }

    public mutating func updateClientApplicationSecret() -> Data {
        clientApplicationTrafficSecret = SwiftTLS13Crypto.nextApplicationSecret(
            current: clientApplicationTrafficSecret,
            isSHA384: isSHA384
        )
        return clientApplicationTrafficSecret
    }

    public mutating func updateServerApplicationSecret() -> Data {
        serverApplicationTrafficSecret = SwiftTLS13Crypto.nextApplicationSecret(
            current: serverApplicationTrafficSecret,
            isSHA384: isSHA384
        )
        return serverApplicationTrafficSecret
    }
}

// MARK: - TLS 1.2 PRF (RFC 5246 §5 & RFC 7627 EMS)

public enum SwiftTLS12PRF {
    public static func prf(
        secret: Data,
        label: String,
        seed: Data,
        length: Int,
        isSHA384: Bool
    ) -> Data {
        var fullSeed = Data(label.utf8)
        fullSeed.append(seed)
        var output = Data()
        output.reserveCapacity(length + 48)
        var a = fullSeed
        while output.count < length {
            a = SwiftTLS13Crypto.hmac(key: secret, data: a, isSHA384: isSHA384)
            var input = a
            input.append(fullSeed)
            output.append(SwiftTLS13Crypto.hmac(key: secret, data: input, isSHA384: isSHA384))
        }
        return Data(output.prefix(length))
    }

    public static func masterSecret(
        preMasterSecret: Data,
        clientRandom: Data,
        serverRandom: Data,
        isSHA384: Bool
    ) -> Data {
        var seed = Data()
        seed.append(clientRandom)
        seed.append(serverRandom)
        return prf(secret: preMasterSecret, label: "master secret", seed: seed, length: 48, isSHA384: isSHA384)
    }

    public static func extendedMasterSecret(
        preMasterSecret: Data,
        sessionHash: Data,
        isSHA384: Bool
    ) -> Data {
        prf(secret: preMasterSecret, label: "extended master secret", seed: sessionHash, length: 48, isSHA384: isSHA384)
    }

    public static func deriveKeyBlock(
        masterSecret: Data,
        clientRandom: Data,
        serverRandom: Data,
        cipherSuite: SwiftTLSCipherSuite
    ) -> (clientKey: Data, serverKey: Data, clientIV: Data, serverIV: Data) {
        var seed = Data()
        seed.append(serverRandom)
        seed.append(clientRandom)
        let keyLen = cipherSuite.keyLength
        let ivLen = cipherSuite.tls12ImplicitIVLength
        let block = prf(
            secret: masterSecret,
            label: "key expansion",
            seed: seed,
            length: 2 * keyLen + 2 * ivLen,
            isSHA384: cipherSuite.isSHA384
        )
        let cKey = Data(block[0..<keyLen])
        let sKey = Data(block[keyLen..<(2 * keyLen)])
        let cIV = Data(block[(2 * keyLen)..<(2 * keyLen + ivLen)])
        let sIV = Data(block[(2 * keyLen + ivLen)..<(2 * keyLen + 2 * ivLen)])
        return (cKey, sKey, cIV, sIV)
    }

    public static func verifyData(
        masterSecret: Data,
        isClient: Bool,
        transcriptHash: Data,
        isSHA384: Bool
    ) -> Data {
        let label = isClient ? "client finished" : "server finished"
        return prf(secret: masterSecret, label: label, seed: transcriptHash, length: 12, isSHA384: isSHA384)
    }
}

// MARK: - AEAD Record Cipher (TLS 1.3 & TLS 1.2)

public struct SwiftTLSRecordCipher {
    public let cipherSuite: SwiftTLSCipherSuite
    public let isTLS13: Bool
    private let key: SymmetricKey
    private let iv0: UInt8, iv1: UInt8, iv2: UInt8, iv3: UInt8
    private let iv4: UInt8, iv5: UInt8, iv6: UInt8, iv7: UInt8
    private let iv8: UInt8, iv9: UInt8, iv10: UInt8, iv11: UInt8
    private var innerScratch: [UInt8] = []
    public private(set) var sequenceNumber: UInt64 = 0

    public init(cipherSuite: SwiftTLSCipherSuite, key: Data, iv: Data, isTLS13: Bool) {
        self.cipherSuite = cipherSuite
        self.isTLS13 = isTLS13
        self.key = SymmetricKey(data: key)
        let b = iv.startIndex
        let c = iv.count
        self.iv0 = c > 0 ? iv[b] : 0
        self.iv1 = c > 1 ? iv[b + 1] : 0
        self.iv2 = c > 2 ? iv[b + 2] : 0
        self.iv3 = c > 3 ? iv[b + 3] : 0
        self.iv4 = c > 4 ? iv[b + 4] : 0
        self.iv5 = c > 5 ? iv[b + 5] : 0
        self.iv6 = c > 6 ? iv[b + 6] : 0
        self.iv7 = c > 7 ? iv[b + 7] : 0
        self.iv8 = c > 8 ? iv[b + 8] : 0
        self.iv9 = c > 9 ? iv[b + 9] : 0
        self.iv10 = c > 10 ? iv[b + 10] : 0
        self.iv11 = c > 11 ? iv[b + 11] : 0
    }

    @inline(__always)
    private func withXORNonce<R>(seq: UInt64, _ body: (UnsafeRawBufferPointer) throws -> R) rethrows -> R {
        var n: (UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8) = (
            iv0, iv1, iv2, iv3,
            iv4 ^ UInt8(truncatingIfNeeded: seq >> 56),
            iv5 ^ UInt8(truncatingIfNeeded: seq >> 48),
            iv6 ^ UInt8(truncatingIfNeeded: seq >> 40),
            iv7 ^ UInt8(truncatingIfNeeded: seq >> 32),
            iv8 ^ UInt8(truncatingIfNeeded: seq >> 24),
            iv9 ^ UInt8(truncatingIfNeeded: seq >> 16),
            iv10 ^ UInt8(truncatingIfNeeded: seq >> 8),
            iv11 ^ UInt8(truncatingIfNeeded: seq)
        )
        return try withUnsafeBytes(of: &n, body)
    }

    @inline(__always)
    private func withExplicitNonce<R>(seq: UInt64, _ body: (UnsafeRawBufferPointer) throws -> R) rethrows -> R {
        var n: (UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8) = (
            iv0, iv1, iv2, iv3,
            UInt8(truncatingIfNeeded: seq >> 56),
            UInt8(truncatingIfNeeded: seq >> 48),
            UInt8(truncatingIfNeeded: seq >> 40),
            UInt8(truncatingIfNeeded: seq >> 32),
            UInt8(truncatingIfNeeded: seq >> 24),
            UInt8(truncatingIfNeeded: seq >> 16),
            UInt8(truncatingIfNeeded: seq >> 8),
            UInt8(truncatingIfNeeded: seq)
        )
        return try withUnsafeBytes(of: &n, body)
    }

    @inline(__always)
    private func withExplicitNonceBytes<R>(_ exp: Data, _ body: (UnsafeRawBufferPointer) throws -> R) rethrows -> R {
        let s = exp.startIndex
        var n: (UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8) = (
            iv0, iv1, iv2, iv3,
            exp[s], exp[s + 1], exp[s + 2], exp[s + 3],
            exp[s + 4], exp[s + 5], exp[s + 6], exp[s + 7]
        )
        return try withUnsafeBytes(of: &n, body)
    }

    /// TLS 1.3 加密并直接追加到输出缓冲（复用内部 innerScratch、栈上 nonce/AAD，避免多余堆分配与拷贝）。
    public mutating func sealTLS13Into(contentType: SwiftTLSContentType, plaintext: Data, output: inout Data) throws {
        guard plaintext.count <= SwiftTLSRecord.maxPlaintextLength else {
            throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.recordOverflow.rawValue)
        }
        guard sequenceNumber < UInt64.max else {
            throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.internalError.rawValue)
        }
        let seq = sequenceNumber
        sequenceNumber += 1

        let ptCount = plaintext.count
        let innerLen = ptCount + 1
        if innerScratch.count < innerLen {
            innerScratch = [UInt8](repeating: 0, count: max(innerLen, 16385))
        }
        innerScratch.withUnsafeMutableBytes { dst in
            if ptCount > 0 {
                plaintext.withUnsafeBytes { src in
                    dst.baseAddress!.copyMemory(from: src.baseAddress!, byteCount: ptCount)
                }
            }
            dst.storeBytes(of: contentType.rawValue, toByteOffset: ptCount, as: UInt8.self)
        }

        let encryptedLen = innerLen + 16
        var hdr: (UInt8, UInt8, UInt8, UInt8, UInt8) = (
            SwiftTLSContentType.applicationData.rawValue,
            0x03,
            0x03,
            UInt8((encryptedLen >> 8) & 0xFF),
            UInt8(encryptedLen & 0xFF)
        )

        output.reserveCapacity(output.count + 5 + encryptedLen)
        try withUnsafeBytes(of: &hdr) { aadBuf in
            output.append(aadBuf.bindMemory(to: UInt8.self))
            try innerScratch.withUnsafeBytes { scratchBuf in
                let innerSlice = UnsafeRawBufferPointer(start: scratchBuf.baseAddress, count: innerLen)
                try withXORNonce(seq: seq) { nonceBuf in
                    if cipherSuite.isChaCha20 {
                        let n = try ChaChaPoly.Nonce(data: nonceBuf)
                        let box = try ChaChaPoly.seal(innerSlice, using: key, nonce: n, authenticating: aadBuf)
                        output.append(box.ciphertext)
                        output.append(box.tag)
                    } else {
                        let n = try AES.GCM.Nonce(data: nonceBuf)
                        let box = try AES.GCM.seal(innerSlice, using: key, nonce: n, authenticating: aadBuf)
                        output.append(box.ciphertext)
                        output.append(box.tag)
                    }
                }
            }
        }
    }

    /// TLS 1.3 加密：构造 innerPlaintext = plaintext || contentType，输出完整 TLS ApplicationData Record。
    public mutating func sealTLS13(contentType: SwiftTLSContentType, plaintext: Data) throws -> Data {
        var record = Data()
        try sealTLS13Into(contentType: contentType, plaintext: plaintext, output: &record)
        return record
    }

    /// TLS 1.3 解密：输入 ApplicationData Record 的 payload（支持零拷贝切片），返回 (innerContentType, plaintext)。
    public mutating func openTLS13(recordPayload: Data, legacyVersion: UInt16 = 0x0303) throws -> (SwiftTLSContentType, Data) {
        guard recordPayload.count >= 17 else {
            throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.badRecordMac.rawValue)
        }
        guard sequenceNumber < UInt64.max else {
            throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.internalError.rawValue)
        }
        let seq = sequenceNumber
        sequenceNumber += 1

        var hdr: (UInt8, UInt8, UInt8, UInt8, UInt8) = (
            SwiftTLSContentType.applicationData.rawValue,
            UInt8((legacyVersion >> 8) & 0xFF),
            UInt8(legacyVersion & 0xFF),
            UInt8((recordPayload.count >> 8) & 0xFF),
            UInt8(recordPayload.count & 0xFF)
        )

        let inner: Data = try withUnsafeBytes(of: &hdr) { aadBuf in
            try withXORNonce(seq: seq) { nonceBuf in
                try aeadOpenFast(ciphertextAndTag: recordPayload, nonce: nonceBuf, aad: aadBuf)
            }
        }

        // Strip trailing zero padding per RFC 8446 §5.4
        let base = inner.startIndex
        var idx = inner.count - 1
        while idx >= 0 && inner[base + idx] == 0 {
            idx -= 1
        }
        guard idx >= 0, let ct = SwiftTLSContentType(rawValue: inner[base + idx]) else {
            throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.unexpectedMessage.rawValue)
        }
        return (ct, inner[base..<(base + idx)])
    }

    /// TLS 1.2 加密并直接追加到输出缓冲。
    public mutating func sealTLS12Into(contentType: SwiftTLSContentType, plaintext: Data, output: inout Data) throws {
        guard plaintext.count <= SwiftTLSRecord.maxPlaintextLength else {
            throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.recordOverflow.rawValue)
        }
        guard sequenceNumber < UInt64.max else {
            throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.internalError.rawValue)
        }
        let seq = sequenceNumber
        sequenceNumber += 1

        let ptLen = plaintext.count
        var aad: (UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8) = (
            UInt8(truncatingIfNeeded: seq >> 56),
            UInt8(truncatingIfNeeded: seq >> 48),
            UInt8(truncatingIfNeeded: seq >> 40),
            UInt8(truncatingIfNeeded: seq >> 32),
            UInt8(truncatingIfNeeded: seq >> 24),
            UInt8(truncatingIfNeeded: seq >> 16),
            UInt8(truncatingIfNeeded: seq >> 8),
            UInt8(truncatingIfNeeded: seq),
            contentType.rawValue,
            0x03,
            0x03,
            UInt8((ptLen >> 8) & 0xFF),
            UInt8(ptLen & 0xFF)
        )

        if cipherSuite.isChaCha20 {
            let payloadLen = ptLen + 16
            var hdr: (UInt8, UInt8, UInt8, UInt8, UInt8) = (
                contentType.rawValue, 0x03, 0x03,
                UInt8((payloadLen >> 8) & 0xFF), UInt8(payloadLen & 0xFF)
            )
            output.reserveCapacity(output.count + 5 + payloadLen)
            withUnsafeBytes(of: &hdr) { output.append($0.bindMemory(to: UInt8.self)) }
            try withUnsafeBytes(of: &aad) { aadBuf in
                try withXORNonce(seq: seq) { nonceBuf in
                    let n = try ChaChaPoly.Nonce(data: nonceBuf)
                    let box = try ChaChaPoly.seal(plaintext, using: key, nonce: n, authenticating: aadBuf)
                    output.append(box.ciphertext)
                    output.append(box.tag)
                }
            }
        } else {
            let payloadLen = 8 + ptLen + 16
            var hdrAndExp: (UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8) = (
                contentType.rawValue, 0x03, 0x03,
                UInt8((payloadLen >> 8) & 0xFF), UInt8(payloadLen & 0xFF),
                UInt8(truncatingIfNeeded: seq >> 56),
                UInt8(truncatingIfNeeded: seq >> 48),
                UInt8(truncatingIfNeeded: seq >> 40),
                UInt8(truncatingIfNeeded: seq >> 32),
                UInt8(truncatingIfNeeded: seq >> 24),
                UInt8(truncatingIfNeeded: seq >> 16),
                UInt8(truncatingIfNeeded: seq >> 8),
                UInt8(truncatingIfNeeded: seq)
            )
            output.reserveCapacity(output.count + 5 + payloadLen)
            withUnsafeBytes(of: &hdrAndExp) { output.append($0.bindMemory(to: UInt8.self)) }
            try withUnsafeBytes(of: &aad) { aadBuf in
                try withExplicitNonce(seq: seq) { nonceBuf in
                    let n = try AES.GCM.Nonce(data: nonceBuf)
                    let box = try AES.GCM.seal(plaintext, using: key, nonce: n, authenticating: aadBuf)
                    output.append(box.ciphertext)
                    output.append(box.tag)
                }
            }
        }
    }

    /// TLS 1.2 加密（GCM 使用 8 字节显式 nonce；ChaCha20 使用 RFC 7905 隐式 IV XOR seq）。
    public mutating func sealTLS12(contentType: SwiftTLSContentType, plaintext: Data) throws -> Data {
        var record = Data()
        try sealTLS12Into(contentType: contentType, plaintext: plaintext, output: &record)
        return record
    }

    /// TLS 1.2 解密。
    public mutating func openTLS12(contentType: SwiftTLSContentType, recordPayload: Data) throws -> Data {
        guard sequenceNumber < UInt64.max else {
            throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.internalError.rawValue)
        }
        let seq = sequenceNumber
        sequenceNumber += 1

        if cipherSuite.isChaCha20 {
            guard recordPayload.count >= 16 else {
                throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.badRecordMac.rawValue)
            }
            let ptLen = recordPayload.count - 16
            var aad: (UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8) = (
                UInt8(truncatingIfNeeded: seq >> 56), UInt8(truncatingIfNeeded: seq >> 48),
                UInt8(truncatingIfNeeded: seq >> 40), UInt8(truncatingIfNeeded: seq >> 32),
                UInt8(truncatingIfNeeded: seq >> 24), UInt8(truncatingIfNeeded: seq >> 16),
                UInt8(truncatingIfNeeded: seq >> 8), UInt8(truncatingIfNeeded: seq),
                contentType.rawValue, 0x03, 0x03,
                UInt8((ptLen >> 8) & 0xFF), UInt8(ptLen & 0xFF)
            )
            return try withUnsafeBytes(of: &aad) { aadBuf in
                try withXORNonce(seq: seq) { nonceBuf in
                    try aeadOpenFast(ciphertextAndTag: recordPayload, nonce: nonceBuf, aad: aadBuf)
                }
            }
        } else {
            guard recordPayload.count >= 24 else {
                throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.badRecordMac.rawValue)
            }
            let start = recordPayload.startIndex
            let explicitNonce = recordPayload[start..<(start + 8)]
            let ctAndTag = recordPayload[(start + 8)...]
            let ptLen = ctAndTag.count - 16
            var aad: (UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8) = (
                UInt8(truncatingIfNeeded: seq >> 56), UInt8(truncatingIfNeeded: seq >> 48),
                UInt8(truncatingIfNeeded: seq >> 40), UInt8(truncatingIfNeeded: seq >> 32),
                UInt8(truncatingIfNeeded: seq >> 24), UInt8(truncatingIfNeeded: seq >> 16),
                UInt8(truncatingIfNeeded: seq >> 8), UInt8(truncatingIfNeeded: seq),
                contentType.rawValue, 0x03, 0x03,
                UInt8((ptLen >> 8) & 0xFF), UInt8(ptLen & 0xFF)
            )
            return try withUnsafeBytes(of: &aad) { aadBuf in
                try withExplicitNonceBytes(explicitNonce) { nonceBuf in
                    try aeadOpenFast(ciphertextAndTag: ctAndTag, nonce: nonceBuf, aad: aadBuf)
                }
            }
        }
    }

    @inline(__always)
    private func aeadOpenFast(
        ciphertextAndTag: Data,
        nonce: UnsafeRawBufferPointer,
        aad: UnsafeRawBufferPointer
    ) throws -> Data {
        let ctLen = ciphertextAndTag.count - 16
        let start = ciphertextAndTag.startIndex
        let ct = ciphertextAndTag[start..<(start + ctLen)]
        let tag = ciphertextAndTag[(start + ctLen)...]
        do {
            if cipherSuite.isChaCha20 {
                let n = try ChaChaPoly.Nonce(data: nonce)
                let box = try ChaChaPoly.SealedBox(nonce: n, ciphertext: ct, tag: tag)
                return try ChaChaPoly.open(box, using: key, authenticating: aad)
            } else {
                let n = try AES.GCM.Nonce(data: nonce)
                let box = try AES.GCM.SealedBox(nonce: n, ciphertext: ct, tag: tag)
                return try AES.GCM.open(box, using: key, authenticating: aad)
            }
        } catch {
            throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.badRecordMac.rawValue)
        }
    }
}

// MARK: - Key Exchange (X25519 / P-256 / P-384 / X25519MLKEM768)

public final class SwiftTLSKeyExchangeKeyPair {
    public let group: SwiftTLSNamedGroup
    public let publicKeyBytes: Data

    private let x25519Private: Curve25519.KeyAgreement.PrivateKey?
    private let p256Private: P256.KeyAgreement.PrivateKey?
    private let p384Private: P384.KeyAgreement.PrivateKey?
    private let mlkemStorage: Any?

    public init(group: SwiftTLSNamedGroup) throws {
        self.group = group
        switch group {
        case .x25519:
            let priv = Curve25519.KeyAgreement.PrivateKey()
            self.x25519Private = priv
            self.p256Private = nil
            self.p384Private = nil
            self.mlkemStorage = nil
            self.publicKeyBytes = priv.publicKey.rawRepresentation
        case .secp256r1:
            let priv = P256.KeyAgreement.PrivateKey()
            self.x25519Private = nil
            self.p256Private = priv
            self.p384Private = nil
            self.mlkemStorage = nil
            self.publicKeyBytes = priv.publicKey.x963Representation
        case .secp384r1:
            let priv = P384.KeyAgreement.PrivateKey()
            self.x25519Private = nil
            self.p256Private = nil
            self.p384Private = priv
            self.mlkemStorage = nil
            self.publicKeyBytes = priv.publicKey.x963Representation
        case .x25519MLKEM768:
            guard #available(macOS 26.0, *) else {
                throw SwiftTLSError.handshake("MLKEM768 requires macOS 26.0+")
            }
            let mlPriv = try MLKEM768.PrivateKey()
            let xPriv = Curve25519.KeyAgreement.PrivateKey()
            self.x25519Private = xPriv
            self.p256Private = nil
            self.p384Private = nil
            self.mlkemStorage = mlPriv
            var pub = Data(capacity: 1184 + 32)
            pub.append(mlPriv.publicKey.rawRepresentation)
            pub.append(xPriv.publicKey.rawRepresentation)
            self.publicKeyBytes = pub
        }
    }

    public func sharedSecret(peerPublicKey: Data) throws -> Data {
        switch group {
        case .x25519:
            guard let priv = x25519Private else { throw SwiftTLSError.internalError("missing x25519 key") }
            let pub = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: peerPublicKey)
            let ss = try priv.sharedSecretFromKeyAgreement(with: pub)
            return ss.withUnsafeBytes { Data($0) }
        case .secp256r1:
            guard let priv = p256Private else { throw SwiftTLSError.internalError("missing p256 key") }
            let pub = try P256.KeyAgreement.PublicKey(x963Representation: peerPublicKey)
            let ss = try priv.sharedSecretFromKeyAgreement(with: pub)
            return ss.withUnsafeBytes { Data($0) }
        case .secp384r1:
            guard let priv = p384Private else { throw SwiftTLSError.internalError("missing p384 key") }
            let pub = try P384.KeyAgreement.PublicKey(x963Representation: peerPublicKey)
            let ss = try priv.sharedSecretFromKeyAgreement(with: pub)
            return ss.withUnsafeBytes { Data($0) }
        case .x25519MLKEM768:
            guard #available(macOS 26.0, *),
                  let mlPriv = mlkemStorage as? MLKEM768.PrivateKey,
                  let xPriv = x25519Private else {
                throw SwiftTLSError.internalError("missing MLKEM768 key")
            }
            guard peerPublicKey.count == 1088 + 32 else {
                throw SwiftTLSError.handshake("Invalid X25519MLKEM768 server share length: \(peerPublicKey.count)")
            }
            let ct = peerPublicKey.prefix(1088)
            let xPeer = peerPublicKey.suffix(32)
            let mlSS = try mlPriv.decapsulate(ct)
            let xPub = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: xPeer)
            let xSS = try xPriv.sharedSecretFromKeyAgreement(with: xPub)
            var combined = Data(capacity: 64)
            combined.append(mlSS.withUnsafeBytes { Data($0) })
            combined.append(xSS.withUnsafeBytes { Data($0) })
            return combined
        }
    }

    /// 服务端收到客户端的 X25519MLKEM768 公钥后执行封装并返回 (serverShare, sharedSecret)。
    public static func serverEncapsulateHybrid(clientShare: Data) throws -> (serverShare: Data, sharedSecret: Data) {
        guard #available(macOS 26.0, *) else {
            throw SwiftTLSError.handshake("MLKEM768 requires macOS 26.0+")
        }
        guard clientShare.count == 1184 + 32 else {
            throw SwiftTLSError.handshake("Invalid X25519MLKEM768 client share length: \(clientShare.count)")
        }
        let mlPub = try MLKEM768.PublicKey(rawRepresentation: clientShare.prefix(1184))
        let xPub = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: clientShare.suffix(32))
        let encap = try mlPub.encapsulate()
        let xPriv = Curve25519.KeyAgreement.PrivateKey()
        let xSS = try xPriv.sharedSecretFromKeyAgreement(with: xPub)

        var serverShare = Data(capacity: 1088 + 32)
        serverShare.append(encap.encapsulated)
        serverShare.append(xPriv.publicKey.rawRepresentation)

        var sharedSecret = Data(capacity: 64)
        sharedSecret.append(encap.sharedSecret.withUnsafeBytes { Data($0) })
        sharedSecret.append(xSS.withUnsafeBytes { Data($0) })
        return (serverShare, sharedSecret)
    }
}

// MARK: - Common Extension Encoders / Decoders

public enum SwiftTLSExtensions {
    public static func encodeSNI(_ host: String) -> Data {
        let utf8 = Data(host.utf8)
        var w = SwiftTLSByteWriter(capacity: utf8.count + 5)
        w.writeVector16 { list in
            list.writeUInt8(0x00) // host_name
            list.writeVector16(utf8)
        }
        return w.data
    }

    public static func parseSNI(_ data: Data) throws -> String? {
        var r = SwiftTLSByteReader(data)
        let listData = try r.readVector16()
        var lr = SwiftTLSByteReader(listData)
        while !lr.isAtEnd {
            let nameType = try lr.readUInt8()
            let nameBytes = try lr.readVector16()
            if nameType == 0x00, let s = String(data: nameBytes, encoding: .utf8) {
                return s
            }
        }
        return nil
    }

    public static func encodeALPN(_ protocols: [String]) -> Data {
        var w = SwiftTLSByteWriter()
        w.writeVector16 { list in
            for p in protocols where !p.isEmpty {
                list.writeVector8(Data(p.utf8))
            }
        }
        return w.data
    }

    public static func parseALPN(_ data: Data) throws -> [String] {
        var r = SwiftTLSByteReader(data)
        let listData = try r.readVector16()
        var lr = SwiftTLSByteReader(listData)
        var protos: [String] = []
        while !lr.isAtEnd {
            let pBytes = try lr.readVector8()
            if let s = String(data: pBytes, encoding: .utf8) {
                protos.append(s)
            }
        }
        return protos
    }

    public static func encodeSupportedGroups(_ groups: [SwiftTLSNamedGroup]) -> Data {
        var w = SwiftTLSByteWriter(capacity: 2 + groups.count * 2)
        w.writeVector16 { list in
            for g in groups {
                list.writeUInt16(g.rawValue)
            }
        }
        return w.data
    }

    public static func encodeSignatureAlgorithms(_ schemes: [SwiftTLSSignatureScheme]) -> Data {
        var w = SwiftTLSByteWriter(capacity: 2 + schemes.count * 2)
        w.writeVector16 { list in
            for s in schemes {
                list.writeUInt16(s.rawValue)
            }
        }
        return w.data
    }

    public static func encodeClientSupportedVersions(_ versions: [SwiftTLSVersion]) -> Data {
        var w = SwiftTLSByteWriter(capacity: 1 + versions.count * 2)
        w.writeUInt8(UInt8(versions.count * 2))
        for v in versions {
            w.writeUInt16(v.rawValue)
        }
        return w.data
    }

    public static func encodeClientKeyShares(_ shares: [(group: SwiftTLSNamedGroup, key: Data)]) -> Data {
        var w = SwiftTLSByteWriter()
        w.writeVector16 { list in
            for s in shares {
                list.writeUInt16(s.group.rawValue)
                list.writeVector16(s.key)
            }
        }
        return w.data
    }

    public static func parseExtensions(_ data: Data) throws -> [(type: UInt16, payload: Data)] {
        var r = SwiftTLSByteReader(data)
        var result: [(UInt16, Data)] = []
        while !r.isAtEnd {
            let extType = try r.readUInt16()
            let extData = try r.readVector16()
            result.append((extType, extData))
        }
        return result
    }
}

// MARK: - Constant-Time Compare

public func swiftTLSConstantTimeEqual(_ a: Data, _ b: Data) -> Bool {
    guard a.count == b.count else { return false }
    var diff: UInt8 = 0
    for i in 0..<a.count {
        diff |= a[a.startIndex + i] ^ b[b.startIndex + i]
    }
    return diff == 0
}
