//
// SwiftX509.swift
// 纯 Swift X.509 证书解析、生成（CA / 动态叶证书 / 自签客户端证书）、
// 私钥解析、SPKI / 指纹提取、TLS 1.3 CertificateVerify 验签、
// SecTrust 链校验、BoringTLS / OpenVPN 策略校验。
// 零 BoringSSL / C++ 依赖，兼容 Swift 6 strict concurrency。
//

import CryptoKit
import Foundation
import Security

#if canImport(Darwin)
import Darwin
#endif

// MARK: - 错误定义

public enum SwiftX509Error: Error, LocalizedError, Sendable {
    case invalidInput(String)
    case encryptedPrivateKeyNotSupported
    case unsupportedKeyType(String)
    case unsupportedSignatureAlgorithm(UInt16)
    case keyCertificateMismatch
    case signingFailed(String)
    case signatureVerificationFailed(String)
    case chainVerificationFailed(String)
    case policyViolation(String)

    public var errorDescription: String? {
        switch self {
        case .invalidInput(let msg): return msg
        case .encryptedPrivateKeyNotSupported:
            return "private-key 是加密 PEM，不支持带口令的私钥"
        case .unsupportedKeyType(let msg): return "不支持的密钥类型：\(msg)"
        case .unsupportedSignatureAlgorithm(let alg):
            return String(format: "CertificateVerify：不支持的签名算法 0x%04x", alg)
        case .keyCertificateMismatch: return "证书与私钥不匹配"
        case .signingFailed(let msg): return "签名失败：\(msg)"
        case .signatureVerificationFailed(let msg): return "签名校验失败：\(msg)"
        case .chainVerificationFailed(let msg): return "CERTIFICATE_VERIFY_FAILED：\(msg)"
        case .policyViolation(let msg): return msg
        }
    }
}

// MARK: - 私钥抽象（EC P-256 / P-384 / P-521 / Ed25519 / RSA）

public enum SwiftTLSPrivateKey: Sendable {
    case p256(P256.Signing.PrivateKey)
    case p384(P384.Signing.PrivateKey)
    case p521(P521.Signing.PrivateKey)
    case ed25519(Curve25519.Signing.PrivateKey)
    /// RSA PKCS#1 RSAPrivateKey DER + 对应的 SPKI DER。
    case rsa(pkcs1DER: Data, spkiDER: Data)

    // MARK: 生成

    public static func generateP256() -> SwiftTLSPrivateKey {
        .p256(P256.Signing.PrivateKey())
    }

    // MARK: 解析（PEM / DER 自动识别）

    public static func parsePEM(_ pem: String) throws -> SwiftTLSPrivateKey {
        if SwiftPEM.isEncryptedPrivateKeyPEM(pem) {
            throw SwiftX509Error.encryptedPrivateKeyNotSupported
        }
        let blocks = SwiftPEM.decodeAll(pem)
        for block in blocks {
            switch block.label {
            case "PRIVATE KEY":
                return try parsePKCS8DER(block.data)
            case "EC PRIVATE KEY":
                return try parseSEC1DER(block.data)
            case "RSA PRIVATE KEY":
                return try parseRSAPKCS1DER(block.data)
            default:
                continue
            }
        }
        throw SwiftX509Error.invalidInput("private-key 里没有可解析的 PEM 私钥")
    }

    public static func parsePEM(_ data: Data) throws -> SwiftTLSPrivateKey {
        guard let str = String(data: data, encoding: .utf8) ?? String(data: data, encoding: .ascii) else {
            throw SwiftX509Error.invalidInput("私钥 PEM 不是有效 UTF-8/ASCII")
        }
        return try parsePEM(str)
    }

    /// 自动解析 PKCS#8 / SEC1 EC / PKCS#1 RSA DER（与 d2i_AutoPrivateKey + d2i_ECPrivateKey 对齐）。
    public static func parseDER(_ der: Data) throws -> SwiftTLSPrivateKey {
        guard !der.isEmpty else {
            throw SwiftX509Error.invalidInput("私钥 DER 为空")
        }
        if let key = try? parsePKCS8DER(der) { return key }
        if let key = try? parseSEC1DER(der) { return key }
        if let key = try? parseRSAPKCS1DER(der) { return key }
        throw SwiftX509Error.invalidInput("private-key 不是有效的 PKCS#8 / SEC1 / PKCS#1 私钥 DER")
    }

    public static func parsePKCS8DER(_ der: Data) throws -> SwiftTLSPrivateKey {
        let root = try ASN1Parser.parse(der)
        guard root.tag == 0x30, root.children.count >= 3 else {
            throw SwiftX509Error.invalidInput("PKCS#8 PrivateKeyInfo 结构无效")
        }
        let algSeq = try root.children[1].expectTag(0x30, name: "AlgorithmIdentifier")
        guard !algSeq.children.isEmpty else {
            throw SwiftX509Error.invalidInput("PKCS#8 缺少算法 OID")
        }
        let algOID = try algSeq.children[0].asOID()
        let keyOctets = try root.children[2].asOctetString()

        switch algOID {
        case ASN1OID.ecPublicKey:
            let curveOID: String? = algSeq.children.count >= 2 ? (try? algSeq.children[1].asOID()) : nil
            return try parseSEC1DER(keyOctets, fallbackCurveOID: curveOID)
        case ASN1OID.ed25519:
            // RFC 8410: privateKey OCTET STRING 内嵌一个 32 字节 OCTET STRING
            let inner = try ASN1Parser.parse(keyOctets)
            let seed = try inner.asOctetString()
            guard seed.count == 32 else {
                throw SwiftX509Error.invalidInput("Ed25519 私钥种子长度不是 32 字节")
            }
            return .ed25519(try Curve25519.Signing.PrivateKey(rawRepresentation: seed))
        case ASN1OID.rsaEncryption:
            return try parseRSAPKCS1DER(keyOctets)
        default:
            throw SwiftX509Error.unsupportedKeyType("OID \(algOID)")
        }
    }

    public static func parseSEC1DER(_ der: Data, fallbackCurveOID: String? = nil) throws -> SwiftTLSPrivateKey {
        let root = try ASN1Parser.parse(der)
        guard root.tag == 0x30, root.children.count >= 2 else {
            throw SwiftX509Error.invalidInput("SEC1 ECPrivateKey 结构无效")
        }
        let version = try root.children[0].asInt()
        guard version == 1 else {
            throw SwiftX509Error.invalidInput("SEC1 ECPrivateKey 版本不是 1")
        }
        let rawScalar = try root.children[1].asOctetString()

        var curveOID = fallbackCurveOID
        for child in root.children.dropFirst(2) {
            if child.tag == 0xA0, let oidNode = child.children.first, let oid = try? oidNode.asOID() {
                curveOID = oid
            }
        }
        if curveOID == nil {
            switch rawScalar.count {
            case 32: curveOID = ASN1OID.prime256v1
            case 48: curveOID = ASN1OID.secp384r1
            case 65, 66: curveOID = ASN1OID.secp521r1
            default: break
            }
        }

        switch curveOID {
        case ASN1OID.prime256v1:
            let padded = leftPad(rawScalar, to: 32)
            return .p256(try P256.Signing.PrivateKey(rawRepresentation: padded))
        case ASN1OID.secp384r1:
            let padded = leftPad(rawScalar, to: 48)
            return .p384(try P384.Signing.PrivateKey(rawRepresentation: padded))
        case ASN1OID.secp521r1:
            let padded = leftPad(rawScalar, to: 66)
            return .p521(try P521.Signing.PrivateKey(rawRepresentation: padded))
        default:
            throw SwiftX509Error.unsupportedKeyType("EC curve \(curveOID ?? "unknown")")
        }
    }

    public static func parseRSAPKCS1DER(_ der: Data) throws -> SwiftTLSPrivateKey {
        let root = try ASN1Parser.parse(der)
        // RSAPrivateKey ::= SEQUENCE { version, modulus, publicExponent, privateExponent, p, q, dP, dQ, qInv }
        guard root.tag == 0x30, root.children.count >= 9 else {
            throw SwiftX509Error.invalidInput("RSA PKCS#1 私钥结构无效")
        }
        let modulus = try root.children[1].asPositiveBigIntBytes()
        let exponent = try root.children[2].asPositiveBigIntBytes()
        // 验证 Security.framework 可以装载该 RSA 私钥
        let attrs: [CFString: Any] = [
            kSecAttrKeyType: kSecAttrKeyTypeRSA,
            kSecAttrKeyClass: kSecAttrKeyClassPrivate,
        ]
        var cfError: Unmanaged<CFError>?
        guard SecKeyCreateWithData(der as CFData, attrs as CFDictionary, &cfError) != nil else {
            let reason = cfError?.takeRetainedValue().localizedDescription ?? "SecKeyCreateWithData 失败"
            throw SwiftX509Error.invalidInput("RSA 私钥无效：\(reason)")
        }
        let rsaPubPKCS1 = ASN1DER.sequence([
            ASN1DER.integer(positiveBigEndianBytes: modulus),
            ASN1DER.integer(positiveBigEndianBytes: exponent),
        ])
        let algID = try ASN1DER.algorithmIdentifier(oid: ASN1OID.rsaEncryption, parameters: ASN1DER.null())
        let spki = ASN1DER.sequence([algID, ASN1DER.bitString(rsaPubPKCS1)])
        return .rsa(pkcs1DER: der, spkiDER: spki)
    }

    private static func leftPad(_ data: Data, to length: Int) -> Data {
        if data.count >= length {
            return Data(data.suffix(length))
        }
        var padded = Data(repeating: 0, count: length - data.count)
        padded.append(data)
        return padded
    }

    // MARK: 导出 DER / PEM / SPKI

    /// 导出 SubjectPublicKeyInfo (SPKI) DER。
    public var spkiDER: Data {
        switch self {
        case .p256(let key):
            let alg = (try? ASN1DER.algorithmIdentifier(
                oid: ASN1OID.ecPublicKey,
                parameters: try ASN1DER.oid(ASN1OID.prime256v1)
            )) ?? Data()
            return ASN1DER.sequence([alg, ASN1DER.bitString(key.publicKey.x963Representation)])
        case .p384(let key):
            let alg = (try? ASN1DER.algorithmIdentifier(
                oid: ASN1OID.ecPublicKey,
                parameters: try ASN1DER.oid(ASN1OID.secp384r1)
            )) ?? Data()
            return ASN1DER.sequence([alg, ASN1DER.bitString(key.publicKey.x963Representation)])
        case .p521(let key):
            let alg = (try? ASN1DER.algorithmIdentifier(
                oid: ASN1OID.ecPublicKey,
                parameters: try ASN1DER.oid(ASN1OID.secp521r1)
            )) ?? Data()
            return ASN1DER.sequence([alg, ASN1DER.bitString(key.publicKey.x963Representation)])
        case .ed25519(let key):
            let alg = (try? ASN1DER.algorithmIdentifier(oid: ASN1OID.ed25519)) ?? Data()
            return ASN1DER.sequence([alg, ASN1DER.bitString(key.publicKey.rawRepresentation)])
        case .rsa(_, let spki):
            return spki
        }
    }

    /// 原始 subjectPublicKey BIT STRING 内容字节（不含 unused-bits 字节，供 RFC 5280 SKI 计算）。
    public var publicKeyBitStringBytes: Data {
        switch self {
        case .p256(let key): return key.publicKey.x963Representation
        case .p384(let key): return key.publicKey.x963Representation
        case .p521(let key): return key.publicKey.x963Representation
        case .ed25519(let key): return key.publicKey.rawRepresentation
        case .rsa(_, let spki):
            if let root = try? ASN1Parser.parse(spki),
               root.children.count >= 2,
               let bits = try? root.children[1].asBitString() {
                return bits.bytes
            }
            return Data()
        }
    }

    /// 导出 SEC1 ECPrivateKey DER（仅 EC 密钥非 nil；与 BoringSSL i2d_PrivateKey 对齐）。
    public var sec1DER: Data? {
        switch self {
        case .p256(let key):
            return encodeSEC1(rawPrivate: key.rawRepresentation, curveOID: ASN1OID.prime256v1, pubX963: key.publicKey.x963Representation)
        case .p384(let key):
            return encodeSEC1(rawPrivate: key.rawRepresentation, curveOID: ASN1OID.secp384r1, pubX963: key.publicKey.x963Representation)
        case .p521(let key):
            return encodeSEC1(rawPrivate: key.rawRepresentation, curveOID: ASN1OID.secp521r1, pubX963: key.publicKey.x963Representation)
        case .ed25519, .rsa:
            return nil
        }
    }

    /// 导出 PKCS#8 PrivateKeyInfo DER。
    public var pkcs8DER: Data {
        switch self {
        case .p256(let key):
            return encodeECPKCS8(rawPrivate: key.rawRepresentation, curveOID: ASN1OID.prime256v1, pubX963: key.publicKey.x963Representation)
        case .p384(let key):
            return encodeECPKCS8(rawPrivate: key.rawRepresentation, curveOID: ASN1OID.secp384r1, pubX963: key.publicKey.x963Representation)
        case .p521(let key):
            return encodeECPKCS8(rawPrivate: key.rawRepresentation, curveOID: ASN1OID.secp521r1, pubX963: key.publicKey.x963Representation)
        case .ed25519(let key):
            let alg = (try? ASN1DER.algorithmIdentifier(oid: ASN1OID.ed25519)) ?? Data()
            let inner = ASN1DER.octetString(key.rawRepresentation)
            return ASN1DER.sequence([ASN1DER.integer(0), alg, ASN1DER.octetString(inner)])
        case .rsa(let pkcs1DER, _):
            let alg = (try? ASN1DER.algorithmIdentifier(oid: ASN1OID.rsaEncryption, parameters: ASN1DER.null())) ?? Data()
            return ASN1DER.sequence([ASN1DER.integer(0), alg, ASN1DER.octetString(pkcs1DER)])
        }
    }

    public var pkcs8PEMData: Data {
        SwiftPEM.encodeData(label: "PRIVATE KEY", data: pkcs8DER)
    }

    public var pkcs8PEMString: String {
        SwiftPEM.encode(label: "PRIVATE KEY", data: pkcs8DER)
    }

    /// 校验私钥与证书公钥是否匹配（等价于 X509_check_private_key）。
    public func matchesCertificate(_ certDER: Data) -> Bool {
        guard let cert = try? SwiftX509Certificate(der: certDER) else { return false }
        return cert.spkiDER == self.spkiDER
    }

    // MARK: X.509 证书签名

    /// 使用私钥对 TBSCertificate DER 签名，返回 (SignatureAlgorithmIdentifier DER, 签名字节)。
    public func signX509(tbsDER: Data) throws -> (algorithmIdentifierDER: Data, signatureBytes: Data) {
        switch self {
        case .p256(let key):
            let sig = try key.signature(for: tbsDER)
            let alg = try ASN1DER.algorithmIdentifier(oid: ASN1OID.ecdsaWithSHA256)
            return (alg, sig.derRepresentation)
        case .p384(let key):
            let sig = try key.signature(for: tbsDER)
            let alg = try ASN1DER.algorithmIdentifier(oid: ASN1OID.ecdsaWithSHA384)
            return (alg, sig.derRepresentation)
        case .p521(let key):
            let sig = try key.signature(for: tbsDER)
            let alg = try ASN1DER.algorithmIdentifier(oid: ASN1OID.ecdsaWithSHA512)
            return (alg, sig.derRepresentation)
        case .ed25519(let key):
            let sig = try key.signature(for: tbsDER)
            let alg = try ASN1DER.algorithmIdentifier(oid: ASN1OID.ed25519)
            return (alg, sig)
        case .rsa(let pkcs1DER, _):
            let attrs: [CFString: Any] = [
                kSecAttrKeyType: kSecAttrKeyTypeRSA,
                kSecAttrKeyClass: kSecAttrKeyClassPrivate,
            ]
            var cfErr: Unmanaged<CFError>?
            guard let secKey = SecKeyCreateWithData(pkcs1DER as CFData, attrs as CFDictionary, &cfErr) else {
                throw SwiftX509Error.signingFailed(cfErr?.takeRetainedValue().localizedDescription ?? "SecKey 创建失败")
            }
            guard let sig = SecKeyCreateSignature(secKey, .rsaSignatureMessagePKCS1v15SHA256, tbsDER as CFData, &cfErr) as Data? else {
                throw SwiftX509Error.signingFailed(cfErr?.takeRetainedValue().localizedDescription ?? "RSA 签名失败")
            }
            let alg = try ASN1DER.algorithmIdentifier(oid: ASN1OID.sha256WithRSAEncryption, parameters: ASN1DER.null())
            return (alg, sig)
        }
    }

    private func encodeSEC1(rawPrivate: Data, curveOID: String, pubX963: Data) -> Data {
        let oidDER = (try? ASN1DER.oid(curveOID)) ?? Data()
        return ASN1DER.sequence([
            ASN1DER.integer(1),
            ASN1DER.octetString(rawPrivate),
            ASN1DER.contextSpecific(0, constructed: true, content: oidDER),
            ASN1DER.contextSpecific(1, constructed: true, content: ASN1DER.bitString(pubX963)),
        ])
    }

    private func encodeECPKCS8(rawPrivate: Data, curveOID: String, pubX963: Data) -> Data {
        let oidDER = (try? ASN1DER.oid(curveOID)) ?? Data()
        let alg = (try? ASN1DER.algorithmIdentifier(oid: ASN1OID.ecPublicKey, parameters: oidDER)) ?? Data()
        // RFC 5915 ECPrivateKey 内嵌于 PKCS#8 时不含 [0] parameters（参数已在外部 AlgorithmIdentifier 中）
        let ecInner = ASN1DER.sequence([
            ASN1DER.integer(1),
            ASN1DER.octetString(rawPrivate),
            ASN1DER.contextSpecific(1, constructed: true, content: ASN1DER.bitString(pubX963)),
        ])
        return ASN1DER.sequence([
            ASN1DER.integer(0),
            alg,
            ASN1DER.octetString(ecInner),
        ])
    }
}

// MARK: - X.509 扩展结构

public struct SwiftX509Extension: Sendable {
    public let oid: String
    public let critical: Bool
    public let valueDER: Data
}

public struct SwiftX509KeyUsage: OptionSet, Sendable {
    public let rawValue: UInt16
    public init(rawValue: UInt16) { self.rawValue = rawValue }

    public static let digitalSignature = SwiftX509KeyUsage(rawValue: 1 << 0)
    public static let contentCommitment = SwiftX509KeyUsage(rawValue: 1 << 1)
    public static let keyEncipherment = SwiftX509KeyUsage(rawValue: 1 << 2)
    public static let dataEncipherment = SwiftX509KeyUsage(rawValue: 1 << 3)
    public static let keyAgreement = SwiftX509KeyUsage(rawValue: 1 << 4)
    public static let keyCertSign = SwiftX509KeyUsage(rawValue: 1 << 5)
    public static let cRLSign = SwiftX509KeyUsage(rawValue: 1 << 6)
    public static let encipherOnly = SwiftX509KeyUsage(rawValue: 1 << 7)
    public static let decipherOnly = SwiftX509KeyUsage(rawValue: 1 << 8)
}

public enum SwiftX509GeneralName: Equatable, Sendable {
    case dns(String)
    case ipAddress(Data)
}

// MARK: - X.509 证书解析

public struct SwiftX509Certificate: Sendable {
    public let der: Data
    public let tbsDER: Data
    public let version: Int
    public let serialNumber: Data
    public let signatureAlgorithmOID: String
    public let issuerDER: Data
    public let subjectDER: Data
    public let issuerRDNs: [[(oid: String, value: String)]]
    public let subjectRDNs: [[(oid: String, value: String)]]
    public let notBefore: Date
    public let notAfter: Date
    public let spkiDER: Data
    public let publicKeyAlgorithmOID: String
    public let publicKeyParametersOID: String?
    public let publicKeyBitString: Data
    public let extensions: [SwiftX509Extension]

    public init(der: Data) throws {
        guard !der.isEmpty else {
            throw SwiftX509Error.invalidInput("证书 DER 为空")
        }
        let certNode = try ASN1Parser.parse(der)
        guard certNode.tag == 0x30, certNode.children.count >= 3 else {
            throw SwiftX509Error.invalidInput("X.509 Certificate 顶层 SEQUENCE 无效")
        }
        let tbs = try certNode.children[0].expectTag(0x30, name: "TBSCertificate")
        guard tbs.children.count >= 6 else {
            throw SwiftX509Error.invalidInput("TBSCertificate 字段不足")
        }

        var idx = 0
        let version: Int
        if tbs.children[0].tag == 0xA0, let verNode = tbs.children[0].children.first {
            version = try verNode.asInt()
            idx = 1
        } else {
            version = 0 // v1
        }

        guard tbs.children.count >= idx + 6 else {
            throw SwiftX509Error.invalidInput("TBSCertificate 必填字段缺失")
        }

        let serialNumber = try tbs.children[idx].asIntegerBytes()
        let sigAlgNode = try tbs.children[idx + 1].expectTag(0x30, name: "AlgorithmIdentifier")
        let sigAlgOID = try sigAlgNode.children[0].asOID()

        let issuerNode = try tbs.children[idx + 2].expectTag(0x30, name: "Issuer")
        let validityNode = try tbs.children[idx + 3].expectTag(0x30, name: "Validity")
        guard validityNode.children.count >= 2 else {
            throw SwiftX509Error.invalidInput("Validity 字段不足")
        }
        let notBefore = try validityNode.children[0].asDate()
        let notAfter = try validityNode.children[1].asDate()

        let subjectNode = try tbs.children[idx + 4].expectTag(0x30, name: "Subject")
        let spkiNode = try tbs.children[idx + 5].expectTag(0x30, name: "SubjectPublicKeyInfo")
        guard spkiNode.children.count >= 2 else {
            throw SwiftX509Error.invalidInput("SubjectPublicKeyInfo 字段不足")
        }
        let pkAlgNode = try spkiNode.children[0].expectTag(0x30, name: "PublicKeyAlgorithm")
        let pkAlgOID = try pkAlgNode.children[0].asOID()
        let pkParamsOID: String? = pkAlgNode.children.count >= 2 ? (try? pkAlgNode.children[1].asOID()) : nil
        let (_, pkBits) = try spkiNode.children[1].asBitString()

        var exts: [SwiftX509Extension] = []
        for child in tbs.children.dropFirst(idx + 6) {
            if child.tag == 0xA3, let extSeq = child.children.first, extSeq.tag == 0x30 {
                for extNode in extSeq.children where extNode.tag == 0x30 && extNode.children.count >= 2 {
                    let extOID = try extNode.children[0].asOID()
                    var critical = false
                    var valIdx = 1
                    if extNode.children.count >= 3 && extNode.children[1].tag == 0x01 {
                        critical = try extNode.children[1].asBoolean()
                        valIdx = 2
                    }
                    let valDER = try extNode.children[valIdx].asOctetString()
                    exts.append(SwiftX509Extension(oid: extOID, critical: critical, valueDER: valDER))
                }
            }
        }

        self.der = der
        self.tbsDER = tbs.encoded
        self.version = version
        self.serialNumber = serialNumber
        self.signatureAlgorithmOID = sigAlgOID
        self.issuerDER = issuerNode.encoded
        self.subjectDER = subjectNode.encoded
        self.issuerRDNs = try Self.parseRDNs(issuerNode)
        self.subjectRDNs = try Self.parseRDNs(subjectNode)
        self.notBefore = notBefore
        self.notAfter = notAfter
        self.spkiDER = spkiNode.encoded
        self.publicKeyAlgorithmOID = pkAlgOID
        self.publicKeyParametersOID = pkParamsOID
        self.publicKeyBitString = pkBits
        self.extensions = exts
    }

    public init(pem: Data) throws {
        let blocks = SwiftPEM.decodeAll(pem)
        guard let first = blocks.first(where: { $0.label == "CERTIFICATE" || $0.label == "X509 CERTIFICATE" }) else {
            throw SwiftX509Error.invalidInput("PEM 中没有可解析的 X.509 证书")
        }
        try self.init(der: first.data)
    }

    public init(pemString: String) throws {
        try self.init(pem: Data(pemString.utf8))
    }

    private static func parseRDNs(_ nameNode: ASN1Node) throws -> [[(oid: String, value: String)]] {
        var result: [[(oid: String, value: String)]] = []
        for rdnSet in nameNode.children where rdnSet.tag == 0x31 {
            var attrs: [(oid: String, value: String)] = []
            for atv in rdnSet.children where atv.tag == 0x30 && atv.children.count >= 2 {
                let oid = try atv.children[0].asOID()
                let value = (try? atv.children[1].asString()) ?? ""
                attrs.append((oid: oid, value: value))
            }
            if !attrs.isEmpty {
                result.append(attrs)
            }
        }
        return result
    }

    // MARK: 摘要与指纹

    /// 整张证书 DER 的 SHA-256（与 BoringTLS.mm / mihomo CalculateFingerprint 一致）。
    public var sha256Fingerprint: Data {
        Data(SHA256.hash(data: der))
    }

    /// 整张证书 DER 的 SHA-256 小写十六进制（64 字符）。
    public var sha256FingerprintHex: String {
        sha256Fingerprint.map { String(format: "%02x", $0) }.joined()
    }

    /// SPKI DER 的 SHA-256。
    public var spkiSHA256: Data {
        Data(SHA256.hash(data: spkiDER))
    }

    public var pemData: Data {
        SwiftPEM.encodeData(label: "CERTIFICATE", data: der)
    }

    public var pemString: String {
        SwiftPEM.encode(label: "CERTIFICATE", data: der)
    }

    // MARK: 扩展查询

    public func extensionValue(oid: String) -> Data? {
        extensions.first(where: { $0.oid == oid })?.valueDER
    }

    /// 若证书自带 SubjectKeyIdentifier 扩展，返回其原始字节。
    public var rawSubjectKeyIdentifierExtension: Data? {
        guard let valDER = extensionValue(oid: ASN1OID.subjectKeyIdentifier),
              let node = try? ASN1Parser.parse(valDER),
              let bytes = try? node.asOctetString(),
              !bytes.isEmpty else {
            return nil
        }
        return bytes
    }

    /// 取证书 Key Identifier（与 MITMTLSServer.mm MITMKeyIdentifier 完全对齐）：
    /// 1. 若自带 SKI 扩展则原样复用；
    /// 2. 否则按 RFC 5280 §4.2.1.2 方法 1 对 subjectPublicKey BIT STRING 取 SHA-1。
    public var subjectKeyIdentifier: Data {
        if let existing = rawSubjectKeyIdentifierExtension {
            return existing
        }
        return Data(Insecure.SHA1.hash(data: publicKeyBitString))
    }

    /// KeyUsage 扩展（若证书不含该扩展则返回 nil）。
    public var keyUsage: SwiftX509KeyUsage? {
        guard let valDER = extensionValue(oid: ASN1OID.keyUsage),
              let node = try? ASN1Parser.parse(valDER),
              let (_, bytes) = try? node.asBitString(),
              !bytes.isEmpty else {
            return nil
        }
        var mask: UInt16 = 0
        let b0 = bytes[bytes.startIndex]
        for bit in 0..<8 {
            if (b0 & (0x80 >> bit)) != 0 {
                mask |= (1 << bit)
            }
        }
        if bytes.count >= 2 {
            let b1 = bytes[bytes.index(after: bytes.startIndex)]
            if (b1 & 0x80) != 0 {
                mask |= (1 << 8)
            }
        }
        return SwiftX509KeyUsage(rawValue: mask)
    }

    /// ExtendedKeyUsage 扩展 OID 列表（若证书不含该扩展则返回 nil）。
    public var extendedKeyUsageOIDs: [String]? {
        guard let valDER = extensionValue(oid: ASN1OID.extKeyUsage),
              let seq = try? ASN1Parser.parse(valDER),
              seq.tag == 0x30 else {
            return nil
        }
        return seq.children.compactMap { try? $0.asOID() }
    }

    /// BasicConstraints 的 cA 标记。
    public var isCA: Bool {
        guard let valDER = extensionValue(oid: ASN1OID.basicConstraints),
              let seq = try? ASN1Parser.parse(valDER),
              seq.tag == 0x30,
              let first = seq.children.first,
              first.tag == 0x01,
              let flag = try? first.asBoolean() else {
            return false
        }
        return flag
    }

    /// SubjectAltName 列表（DNS 与 IP）。
    public var subjectAltNames: [SwiftX509GeneralName] {
        guard let valDER = extensionValue(oid: ASN1OID.subjectAltName),
              let seq = try? ASN1Parser.parse(valDER),
              seq.tag == 0x30 else {
            return []
        }
        var result: [SwiftX509GeneralName] = []
        for child in seq.children {
            switch child.tag {
            case 0x82: // dNSName [2] IA5String
                if let dns = String(data: child.value, encoding: .utf8) {
                    result.append(.dns(dns))
                }
            case 0x87: // iPAddress [7] OCTET STRING
                result.append(.ipAddress(child.value))
            default:
                continue
            }
        }
        return result
    }

    /// 取 subject 中最后一个 CN（与 OpenVPNTLS.mm OVPNCommonName / OpenVPN extract_x509_field_ssl 一致）。
    public var commonName: String? {
        var lastCN: String?
        for rdn in subjectRDNs {
            for attr in rdn where attr.oid == ASN1OID.commonName {
                lastCN = attr.value
            }
        }
        return lastCN
    }

    /// 生成 OpenVPN / OpenSSL X509_NAME_print_ex 同款 subject 字符串：
    /// XN_FLAG_SEP_CPLUS_SPC | XN_FLAG_FN_SN | ASN1_STRFLGS_UTF8_CONVERT | ASN1_STRFLGS_ESC_CTRL
    public var openVPNSubjectString: String {
        subjectRDNs.map { rdn in
            rdn.map { attr in
                let name = ASN1OID.dnShortNames[attr.oid] ?? attr.oid
                return "\(name)=\(Self.escapeOpenSSLControlChars(attr.value))"
            }.joined(separator: " + ")
        }.joined(separator: ", ")
    }

    private static func escapeOpenSSLControlChars(_ value: String) -> String {
        var out = ""
        out.reserveCapacity(value.count)
        for scalar in value.unicodeScalars {
            let v = scalar.value
            if v < 0x20 || v == 0x7F {
                out += String(format: "\\%02X", v)
            } else {
                out.unicodeScalars.append(scalar)
            }
        }
        return out
    }
}

// MARK: - PEM 链解析辅助

public enum SwiftX509PEM {
    /// 从 PEM 中提取全部 X.509 证书 DER（与 BSSLUsePEMCertificateChain / OVPNAddCACertificates 对齐）。
    public static func parseCertificateChain(pem: String) throws -> [Data] {
        let blocks = SwiftPEM.decodeAll(pem)
            .filter { $0.label == "CERTIFICATE" || $0.label == "X509 CERTIFICATE" }
        guard !blocks.isEmpty else {
            throw SwiftX509Error.invalidInput("certificate 里没有可解析的 PEM 证书")
        }
        // 验证每张证书 DER 结构合法
        for block in blocks {
            _ = try SwiftX509Certificate(der: block.data)
        }
        return blocks.map(\.data)
    }

    public static func parseCertificateChain(pemData: Data) throws -> [Data] {
        guard let str = String(data: pemData, encoding: .utf8) ?? String(data: pemData, encoding: .ascii) else {
            throw SwiftX509Error.invalidInput("证书 PEM 不是有效 UTF-8/ASCII")
        }
        return try parseCertificateChain(pem: str)
    }

    /// 取 PEM 中第一张证书的 DER（与 MITMTLSCertificateDERFromPEM 对齐）。
    public static func firstCertificateDER(pemData: Data) throws -> Data {
        let chain = try parseCertificateChain(pemData: pemData)
        return chain[0]
    }
}

// MARK: - 证书生成（CA / MITM 叶证书 / 自签客户端证书）

public struct SwiftGeneratedCertificate: Sendable {
    public let certDER: Data
    /// 私钥 DER（EC 密钥为 SEC1 DER，与 MITMTLSGenerateCA 保持兼容；也提供 pkcs8KeyDER）。
    public let keyDER: Data
    public let pkcs8KeyDER: Data
    public let certPEM: Data
    public let keyPEM: Data
    public let privateKey: SwiftTLSPrivateKey
}

public enum SwiftX509Generator {
    /// 生成自签 EC P-256 CA 证书（与 MITMTLSGenerateCA 100% 行为对齐）。
    public static func generateCA(
        commonName: String = "SDP MITM CA",
        organization: String = "SDP MITM",
        validityDays: Int = 365 * 5
    ) throws -> SwiftGeneratedCertificate {
        let key = SwiftTLSPrivateKey.generateP256()
        let now = Date()
        let notBefore = now.addingTimeInterval(-3600)
        let notAfter = now.addingTimeInterval(TimeInterval(validityDays) * 86400)

        let subjectDER = try encodeDistinguishedName([
            (ASN1OID.organizationName, organization),
            (ASN1OID.commonName, commonName),
        ])

        let skiBytes = Data(Insecure.SHA1.hash(data: key.publicKeyBitStringBytes))
        let extensions: [SwiftX509Extension] = [
            // basicConstraints: CA:TRUE (critical)
            SwiftX509Extension(
                oid: ASN1OID.basicConstraints,
                critical: true,
                valueDER: ASN1DER.sequence([ASN1DER.boolean(true)])
            ),
            // keyUsage: keyCertSign(bit5) + cRLSign(bit6) = 0x06, unusedBits=1 (critical)
            SwiftX509Extension(
                oid: ASN1OID.keyUsage,
                critical: true,
                valueDER: ASN1DER.bitString(Data([0x06]), unusedBits: 1)
            ),
            // subjectKeyIdentifier
            SwiftX509Extension(
                oid: ASN1OID.subjectKeyIdentifier,
                critical: false,
                valueDER: ASN1DER.octetString(skiBytes)
            ),
        ]

        let certDER = try buildSignedCertificate(
            serialNumber: randomPositiveSerial(),
            subjectDER: subjectDER,
            issuerDER: subjectDER,
            notBefore: notBefore,
            notAfter: notAfter,
            subjectPublicKeyInfoDER: key.spkiDER,
            extensions: extensions,
            signingKey: key
        )

        let keyDER = key.sec1DER ?? key.pkcs8DER
        return SwiftGeneratedCertificate(
            certDER: certDER,
            keyDER: keyDER,
            pkcs8KeyDER: key.pkcs8DER,
            certPEM: SwiftPEM.encodeData(label: "CERTIFICATE", data: certDER),
            keyPEM: key.pkcs8PEMData,
            privateKey: key
        )
    }

    /// 预计算 CA 的 AuthorityKeyIdentifier 扩展值 DER（用于 MITM 热路径缓存）。
    public static func makeAuthorityKeyIdentifierValueDER(caCertDER: Data) throws -> Data {
        let caCert = try SwiftX509Certificate(der: caCertDER)
        return ASN1DER.sequence([
            ASN1DER.contextSpecific(0, constructed: false, content: caCert.subjectKeyIdentifier),
        ])
    }

    /// 按单域名/IP 动态签发叶证书（与 MITMServer::issueLeaf 100% 对齐）。
    public static func issueLeaf(
        host: String,
        caCertDER: Data,
        caKey: SwiftTLSPrivateKey,
        leafKey: SwiftTLSPrivateKey? = nil,
        validityDays: Int = 30,
        precomputedCAAKIValueDER: Data? = nil
    ) throws -> SwiftGeneratedCertificate {
        try issueLeaf(
            hosts: [host],
            caCertDER: caCertDER,
            caKey: caKey,
            leafKey: leafKey,
            validityDays: validityDays,
            precomputedCAAKIValueDER: precomputedCAAKIValueDER
        )
    }

    /// 按多 SAN（DNS + IP）签发叶证书（同时对齐 MITMServer::issueLeaf 与 MITMTLSExportLeafPKCS12）。
    public static func issueLeaf(
        hosts: [String],
        caCertDER: Data,
        caKey: SwiftTLSPrivateKey,
        leafKey: SwiftTLSPrivateKey? = nil,
        validityDays: Int = 30,
        precomputedCAAKIValueDER: Data? = nil,
        ekuOIDs: [String] = [ASN1OID.ekuServerAuth]
    ) throws -> SwiftGeneratedCertificate {
        let cleanedHosts = hosts
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        guard let firstHost = cleanedHosts.first else {
            throw SwiftX509Error.invalidInput("签发叶证书时 SAN hosts 不能为空")
        }

        let caCert = try SwiftX509Certificate(der: caCertDER)
        let subjectKey = leafKey ?? SwiftTLSPrivateKey.generateP256()

        let now = Date()
        let notBefore = now.addingTimeInterval(-3600)
        let notAfter = now.addingTimeInterval(TimeInterval(validityDays) * 86400)

        // RFC 5280 ub-common-name 上限 64 字节
        let cn = String(firstHost.prefix(64))
        let subjectDER = try encodeDistinguishedName([(ASN1OID.commonName, cn)])

        let sanDER = encodeSANExtension(hosts: cleanedHosts)
        let akiDER: Data
        if let precomputedCAAKIValueDER {
            akiDER = precomputedCAAKIValueDER
        } else {
            akiDER = ASN1DER.sequence([
                ASN1DER.contextSpecific(0, constructed: false, content: caCert.subjectKeyIdentifier),
            ])
        }

        var extensions: [SwiftX509Extension] = [
            SwiftX509Extension(oid: ASN1OID.subjectAltName, critical: false, valueDER: sanDER),
            // basicConstraints: CA:FALSE (critical)
            SwiftX509Extension(oid: ASN1OID.basicConstraints, critical: true, valueDER: ASN1DER.sequence([])),
            // keyUsage: digitalSignature (bit0 = 0x80, unusedBits = 0) (critical)
            SwiftX509Extension(oid: ASN1OID.keyUsage, critical: true, valueDER: ASN1DER.bitString(Data([0x80]), unusedBits: 0)),
        ]
        if !ekuOIDs.isEmpty {
            let ekuElements = try ekuOIDs.map { try ASN1DER.oid($0) }
            extensions.append(SwiftX509Extension(
                oid: ASN1OID.extKeyUsage,
                critical: false,
                valueDER: ASN1DER.sequence(ekuElements)
            ))
        }
        extensions.append(SwiftX509Extension(
            oid: ASN1OID.authorityKeyIdentifier,
            critical: false,
            valueDER: akiDER
        ))

        let certDER = try buildSignedCertificate(
            serialNumber: randomPositiveSerial(),
            subjectDER: subjectDER,
            issuerDER: caCert.subjectDER,
            notBefore: notBefore,
            notAfter: notAfter,
            subjectPublicKeyInfoDER: subjectKey.spkiDER,
            extensions: extensions,
            signingKey: caKey
        )

        let keyDER = subjectKey.sec1DER ?? subjectKey.pkcs8DER
        return SwiftGeneratedCertificate(
            certDER: certDER,
            keyDER: keyDER,
            pkcs8KeyDER: subjectKey.pkcs8DER,
            certPEM: SwiftPEM.encodeData(label: "CERTIFICATE", data: certDER),
            keyPEM: subjectKey.pkcs8PEMData,
            privateKey: subjectKey
        )
    }

    /// 从 SEC1/PKCS#8 EC（或 Ed25519/RSA）私钥 DER 生成自签客户端证书（与 BoringTLSCreateSelfSignedCertificate 100% 对齐）。
    public static func createSelfSignedCertificate(
        privateKeyDER: Data,
        commonName: String = "masque",
        validitySeconds: TimeInterval = 86400
    ) throws -> Data {
        let key = try SwiftTLSPrivateKey.parseDER(privateKeyDER)
        let now = Date()
        let notBefore = now.addingTimeInterval(-3600)
        let notAfter = now.addingTimeInterval(validitySeconds)
        let subjectDER = try encodeDistinguishedName([(ASN1OID.commonName, commonName)])

        return try buildSignedCertificate(
            serialNumber: Data([0x01]),
            subjectDER: subjectDER,
            issuerDER: subjectDER,
            notBefore: notBefore,
            notAfter: notAfter,
            subjectPublicKeyInfoDER: key.spkiDER,
            extensions: [],
            signingKey: key
        )
    }

    // MARK: 内部编码辅助

    public static func encodeDistinguishedName(_ attrs: [(oid: String, value: String)]) throws -> Data {
        var rdns: [Data] = []
        for (oid, value) in attrs {
            let oidDER = try ASN1DER.oid(oid)
            let valDER = isPrintableStringSafe(value) ? ASN1DER.printableString(value) : ASN1DER.utf8String(value)
            let atv = ASN1DER.sequence([oidDER, valDER])
            rdns.append(ASN1DER.set([atv]))
        }
        return ASN1DER.sequence(rdns)
    }

    private static func isPrintableStringSafe(_ s: String) -> Bool {
        for scalar in s.unicodeScalars {
            let v = scalar.value
            let ok = (v >= 0x41 && v <= 0x5A) // A-Z
                || (v >= 0x61 && v <= 0x7A)   // a-z
                || (v >= 0x30 && v <= 0x39)   // 0-9
                || v == 0x20 || v == 0x27 || v == 0x28 || v == 0x29
                || v == 0x2B || v == 0x2C || v == 0x2D || v == 0x2E
                || v == 0x2F || v == 0x3A || v == 0x3D || v == 0x3F
            if !ok { return false }
        }
        return true
    }

    private static func encodeSANExtension(hosts: [String]) -> Data {
        var entries: [Data] = []
        for host in hosts {
            if let ipv4 = parseIPv4(host) {
                entries.append(ASN1DER.contextSpecific(7, constructed: false, content: ipv4))
            } else if let ipv6 = parseIPv6(host) {
                entries.append(ASN1DER.contextSpecific(7, constructed: false, content: ipv6))
            } else {
                entries.append(ASN1DER.contextSpecific(2, constructed: false, content: Data(host.utf8)))
            }
        }
        return ASN1DER.sequence(entries)
    }

    private static func buildSignedCertificate(
        serialNumber: Data,
        subjectDER: Data,
        issuerDER: Data,
        notBefore: Date,
        notAfter: Date,
        subjectPublicKeyInfoDER: Data,
        extensions: [SwiftX509Extension],
        signingKey: SwiftTLSPrivateKey
    ) throws -> Data {
        let sigAlgDER = try signatureAlgorithmIdentifier(for: signingKey)

        var tbsFields: [Data] = [
            // [0] EXPLICIT Version ::= INTEGER (2 = v3)
            ASN1DER.contextSpecific(0, constructed: true, content: ASN1DER.integer(2)),
            // serialNumber
            ASN1DER.integer(positiveBigEndianBytes: serialNumber),
            // signature AlgorithmIdentifier
            sigAlgDER,
            // issuer
            issuerDER,
            // validity
            ASN1DER.sequence([ASN1DER.x509Time(notBefore), ASN1DER.x509Time(notAfter)]),
            // subject
            subjectDER,
            // subjectPublicKeyInfo
            subjectPublicKeyInfoDER,
        ]

        if !extensions.isEmpty {
            var extNodes: [Data] = []
            for ext in extensions {
                var parts = [try ASN1DER.oid(ext.oid)]
                if ext.critical {
                    parts.append(ASN1DER.boolean(true))
                }
                parts.append(ASN1DER.octetString(ext.valueDER))
                extNodes.append(ASN1DER.sequence(parts))
            }
            let extSeq = ASN1DER.sequence(extNodes)
            tbsFields.append(ASN1DER.contextSpecific(3, constructed: true, content: extSeq))
        }

        let tbsDER = ASN1DER.sequence(tbsFields)
        let (actualAlgDER, signatureBytes) = try signingKey.signX509(tbsDER: tbsDER)
        return ASN1DER.sequence([
            tbsDER,
            actualAlgDER,
            ASN1DER.bitString(signatureBytes),
        ])
    }

    private static func signatureAlgorithmIdentifier(for key: SwiftTLSPrivateKey) throws -> Data {
        switch key {
        case .p256:
            return try ASN1DER.algorithmIdentifier(oid: ASN1OID.ecdsaWithSHA256)
        case .p384:
            return try ASN1DER.algorithmIdentifier(oid: ASN1OID.ecdsaWithSHA384)
        case .p521:
            return try ASN1DER.algorithmIdentifier(oid: ASN1OID.ecdsaWithSHA512)
        case .ed25519:
            return try ASN1DER.algorithmIdentifier(oid: ASN1OID.ed25519)
        case .rsa:
            return try ASN1DER.algorithmIdentifier(oid: ASN1OID.sha256WithRSAEncryption, parameters: ASN1DER.null())
        }
    }

    private static func randomPositiveSerial() -> Data {
        var bytes = [UInt8](repeating: 0, count: 16)
        _ = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
        bytes[0] &= 0x7F
        if bytes.allSatisfy({ $0 == 0 }) {
            bytes[15] = 1
        }
        return Data(bytes)
    }

    public static func parseIPv4(_ string: String) -> Data? {
        var addr = in_addr()
        guard inet_pton(AF_INET, string, &addr) == 1 else { return nil }
        return withUnsafeBytes(of: &addr) { Data($0) }
    }

    public static func parseIPv6(_ string: String) -> Data? {
        var addr = in6_addr()
        guard inet_pton(AF_INET6, string, &addr) == 1 else { return nil }
        return withUnsafeBytes(of: &addr) { Data($0) }
    }

    public static func isIPLiteral(_ host: String) -> Bool {
        !host.isEmpty && (parseIPv4(host) != nil || parseIPv6(host) != nil)
    }

    /// 通配符主机名匹配（不区分大小写，支持 * 与 ?；与 MITMHostPatternMatches 对齐）。
    public static func hostPatternMatches(pattern: String, host: String) -> Bool {
        let pChars = Array(pattern.lowercased().utf8)
        let hChars = Array(host.lowercased().utf8)
        var p = 0
        var h = 0
        var starIdx: Int?
        var matchIdx = 0
        while h < hChars.count {
            if p < pChars.count && (pChars[p] == UInt8(ascii: "?") || pChars[p] == hChars[h]) {
                p += 1
                h += 1
            } else if p < pChars.count && pChars[p] == UInt8(ascii: "*") {
                starIdx = p
                p += 1
                matchIdx = h
            } else if let s = starIdx {
                p = s + 1
                matchIdx += 1
                h = matchIdx
            } else {
                return false
            }
        }
        while p < pChars.count && pChars[p] == UInt8(ascii: "*") {
            p += 1
        }
        return p == pChars.count
    }
}

// MARK: - 证书校验与 TLS 1.3 CertificateVerify 验签

public struct SwiftX509VerifyOptions: Sendable {
    public var serverName: String?
    public var skipVerify: Bool
    /// SHA-256 证书指纹（64 位十六进制，可含冒号，对整张证书 DER 求哈希）。
    public var fingerprintSHA256Hex: String?
    /// 服务端叶证书 SPKI DER pin。
    public var pinnedServerPublicKeyDER: Data?
    /// 自定义主机名校验覆盖（mihomo name-cert-verify 语义）。
    public var nameCertVerify: String?
    /// 自定义上游根证书 DER。
    public var rootCADER: Data?

    public init(
        serverName: String? = nil,
        skipVerify: Bool = false,
        fingerprintSHA256Hex: String? = nil,
        pinnedServerPublicKeyDER: Data? = nil,
        nameCertVerify: String? = nil,
        rootCADER: Data? = nil
    ) {
        self.serverName = serverName
        self.skipVerify = skipVerify
        self.fingerprintSHA256Hex = fingerprintSHA256Hex
        self.pinnedServerPublicKeyDER = pinnedServerPublicKeyDER
        self.nameCertVerify = nameCertVerify
        self.rootCADER = rootCADER
    }
}

public enum OpenVPNRemoteCertTLS: String, Sendable {
    case server
    case client
}

public enum OpenVPNVerifyX509NameType: String, Sendable {
    case subject
    case name
    case namePrefix = "name-prefix"
}

public enum SwiftX509Verifier {
    // MARK: SPKI 提取（对齐 QUICX509SubjectPublicKeyInfo）

    public static func subjectPublicKeyInfo(from certificateDER: Data) -> Data? {
        try? SwiftX509Certificate(der: certificateDER).spkiDER
    }

    // MARK: TLS 1.3 CertificateVerify 验签（对齐 QUICVerifyCertificateSignature）

    public static func verifyCertificateVerifySignature(
        certificateDER: Data,
        signature: Data,
        content: Data,
        algorithm: UInt16
    ) throws {
        let cert: SwiftX509Certificate
        do {
            cert = try SwiftX509Certificate(der: certificateDER)
        } catch {
            throw SwiftX509Error.signatureVerificationFailed("CertificateVerify：证书解析失败")
        }

        switch algorithm {
        case 0x0403: // ecdsa_secp256r1_sha256
            guard cert.publicKeyAlgorithmOID == ASN1OID.ecPublicKey,
                  cert.publicKeyParametersOID == ASN1OID.prime256v1 else {
                throw SwiftX509Error.signatureVerificationFailed("公钥不是 P-256")
            }
            let pub = try P256.Signing.PublicKey(x963Representation: cert.publicKeyBitString)
            let sig = try P256.Signing.ECDSASignature(derRepresentation: signature)
            guard pub.isValidSignature(sig, for: content) else {
                throw SwiftX509Error.signatureVerificationFailed(String(format: "算法 0x%04x 验签未通过", algorithm))
            }

        case 0x0503: // ecdsa_secp384r1_sha384
            guard cert.publicKeyAlgorithmOID == ASN1OID.ecPublicKey,
                  cert.publicKeyParametersOID == ASN1OID.secp384r1 else {
                throw SwiftX509Error.signatureVerificationFailed("公钥不是 P-384")
            }
            let pub = try P384.Signing.PublicKey(x963Representation: cert.publicKeyBitString)
            let sig = try P384.Signing.ECDSASignature(derRepresentation: signature)
            guard pub.isValidSignature(sig, for: content) else {
                throw SwiftX509Error.signatureVerificationFailed(String(format: "算法 0x%04x 验签未通过", algorithm))
            }

        case 0x0603: // ecdsa_secp521r1_sha512
            guard cert.publicKeyAlgorithmOID == ASN1OID.ecPublicKey,
                  cert.publicKeyParametersOID == ASN1OID.secp521r1 else {
                throw SwiftX509Error.signatureVerificationFailed("公钥不是 P-521")
            }
            let pub = try P521.Signing.PublicKey(x963Representation: cert.publicKeyBitString)
            let sig = try P521.Signing.ECDSASignature(derRepresentation: signature)
            guard pub.isValidSignature(sig, for: content) else {
                throw SwiftX509Error.signatureVerificationFailed(String(format: "算法 0x%04x 验签未通过", algorithm))
            }

        case 0x0807: // ed25519
            guard cert.publicKeyAlgorithmOID == ASN1OID.ed25519 else {
                throw SwiftX509Error.signatureVerificationFailed("公钥不是 Ed25519")
            }
            let pub = try Curve25519.Signing.PublicKey(rawRepresentation: cert.publicKeyBitString)
            guard pub.isValidSignature(signature, for: content) else {
                throw SwiftX509Error.signatureVerificationFailed(String(format: "算法 0x%04x 验签未通过", algorithm))
            }

        case 0x0804, 0x0809: // rsa_pss_rsae_sha256 / rsa_pss_pss_sha256
            try verifyRSASignature(cert: cert, signature: signature, content: content, secAlg: .rsaSignatureMessagePSSSHA256, code: algorithm)
        case 0x0805, 0x080A: // rsa_pss_rsae_sha384 / rsa_pss_pss_sha384
            try verifyRSASignature(cert: cert, signature: signature, content: content, secAlg: .rsaSignatureMessagePSSSHA384, code: algorithm)
        case 0x0806, 0x080B: // rsa_pss_rsae_sha512 / rsa_pss_pss_sha512
            try verifyRSASignature(cert: cert, signature: signature, content: content, secAlg: .rsaSignatureMessagePSSSHA512, code: algorithm)
        case 0x0401: // rsa_pkcs1_sha256
            try verifyRSASignature(cert: cert, signature: signature, content: content, secAlg: .rsaSignatureMessagePKCS1v15SHA256, code: algorithm)
        case 0x0501: // rsa_pkcs1_sha384
            try verifyRSASignature(cert: cert, signature: signature, content: content, secAlg: .rsaSignatureMessagePKCS1v15SHA384, code: algorithm)
        case 0x0601: // rsa_pkcs1_sha512
            try verifyRSASignature(cert: cert, signature: signature, content: content, secAlg: .rsaSignatureMessagePKCS1v15SHA512, code: algorithm)
        case 0x0201: // rsa_pkcs1_sha1
            try verifyRSASignature(cert: cert, signature: signature, content: content, secAlg: .rsaSignatureMessagePKCS1v15SHA1, code: algorithm)

        default:
            throw SwiftX509Error.unsupportedSignatureAlgorithm(algorithm)
        }
    }

    private static func verifyRSASignature(
        cert: SwiftX509Certificate,
        signature: Data,
        content: Data,
        secAlg: SecKeyAlgorithm,
        code: UInt16
    ) throws {
        guard cert.publicKeyAlgorithmOID == ASN1OID.rsaEncryption || cert.publicKeyAlgorithmOID == ASN1OID.rsaPSS else {
            throw SwiftX509Error.signatureVerificationFailed("公钥不是 RSA")
        }
        let attrs: [CFString: Any] = [
            kSecAttrKeyType: kSecAttrKeyTypeRSA,
            kSecAttrKeyClass: kSecAttrKeyClassPublic,
        ]
        var cfErr: Unmanaged<CFError>?
        guard let secKey = SecKeyCreateWithData(cert.publicKeyBitString as CFData, attrs as CFDictionary, &cfErr) else {
            throw SwiftX509Error.signatureVerificationFailed("无法提取 RSA 公钥")
        }
        var verifyErr: Unmanaged<CFError>?
        let ok = SecKeyVerifySignature(secKey, secAlg, content as CFData, signature as CFData, &verifyErr)
        if !ok {
            throw SwiftX509Error.signatureVerificationFailed(String(format: "算法 0x%04x 验签未通过", code))
        }
    }

    // MARK: SecTrust 链校验

    /// 使用 macOS Security.framework SecTrust 验证证书链。
    /// - Parameters:
    ///   - chainDER: 服务端证书链（首张为 leaf）。
    ///   - hostname: 若非空则校验 SSL 主机名/IP；为 nil 时按 useSSLPolicy 决定策略。
    ///   - customAnchorsDER: 若非空则仅信任这些自定义锚点（忽略系统根库）。
    ///   - useSSLPolicy: true 使用 SecPolicyCreateSSL(true, hostname)；false 使用 SecPolicyCreateBasicX509()。
    public static func verifyChain(
        chainDER: [Data],
        hostname: String? = nil,
        customAnchorsDER: [Data]? = nil,
        useSSLPolicy: Bool = true
    ) throws {
        guard !chainDER.isEmpty else {
            throw SwiftX509Error.chainVerificationFailed("服务端没有提供证书链")
        }
        var secCerts: [SecCertificate] = []
        secCerts.reserveCapacity(chainDER.count)
        for der in chainDER {
            guard let cert = SecCertificateCreateWithData(nil, der as CFData) else {
                throw SwiftX509Error.chainVerificationFailed("证书链中包含无法解析的 DER 证书")
            }
            secCerts.append(cert)
        }

        let policy: SecPolicy
        if useSSLPolicy {
            let trimmed = hostname?.trimmingCharacters(in: .whitespacesAndNewlines)
            let cfHost: CFString? = (trimmed?.isEmpty == false) ? (trimmed! as CFString) : nil
            policy = SecPolicyCreateSSL(true, cfHost)
        } else {
            policy = SecPolicyCreateBasicX509()
        }

        var trustRef: SecTrust?
        let status = SecTrustCreateWithCertificates(secCerts as CFArray, policy, &trustRef)
        guard status == errSecSuccess, let trust = trustRef else {
            throw SwiftX509Error.chainVerificationFailed("SecTrustCreateWithCertificates 失败（\(status)）")
        }

        if let customAnchorsDER {
            var anchors: [SecCertificate] = []
            for anchorDER in customAnchorsDER {
                guard let anchor = SecCertificateCreateWithData(nil, anchorDER as CFData) else {
                    throw SwiftX509Error.chainVerificationFailed("自定义信任根 DER 解析失败")
                }
                anchors.append(anchor)
            }
            SecTrustSetAnchorCertificates(trust, anchors as CFArray)
            SecTrustSetAnchorCertificatesOnly(trust, true)
        }

        SecTrustSetNetworkFetchAllowed(trust, false)

        var cfError: CFError?
        let ok = SecTrustEvaluateWithError(trust, &cfError)
        if !ok {
            let desc = (cfError as Error?)?.localizedDescription ?? "SecTrust 校验未通过"
            throw SwiftX509Error.chainVerificationFailed(desc)
        }
    }

    // MARK: BoringTLS / mihomo 语义对端证书校验

    /// 按 BoringTLS.mm 的完整优先级校验对端证书链：
    /// 1. leaf SPKI pin (`pinnedServerPublicKeyDER`)
    /// 2. 自定义上游根 (`rootCADER`)
    /// 3. SHA-256 指纹 (`fingerprintSHA256Hex`)：命中非叶证书时以该证书为根重验链
    /// 4. `nameCertVerify`
    /// 5. 常规系统信任库校验（除非 `skipVerify == true`）
    public static func verifyPeer(chainDER: [Data], options: SwiftX509VerifyOptions) throws {
        guard !chainDER.isEmpty else {
            throw SwiftX509Error.chainVerificationFailed("服务端没有提供证书")
        }

        let normalizedPin: String?
        if let rawPin = options.fingerprintSHA256Hex, !rawPin.isEmpty {
            let cleaned = rawPin
                .replacingOccurrences(of: ":", with: "")
                .trimmingCharacters(in: .whitespacesAndNewlines)
                .lowercased()
            guard cleaned.count == 64, cleaned.allSatisfy({ $0.isHexDigit }) else {
                throw SwiftX509Error.invalidInput("fingerprint 必须是 32 字节（sha256）的十六进制")
            }
            normalizedPin = cleaned
        } else {
            normalizedPin = nil
        }

        let hasRootCA = options.rootCADER?.isEmpty == false
        let hasFingerprint = normalizedPin != nil
        let hasNameVerify = options.nameCertVerify?.isEmpty == false

        // 1. Leaf SPKI Pin
        if let pinnedSPKI = options.pinnedServerPublicKeyDER, !pinnedSPKI.isEmpty {
            guard let leafSPKI = subjectPublicKeyInfo(from: chainDER[0]), leafSPKI == pinnedSPKI else {
                throw SwiftX509Error.chainVerificationFailed("服务端公钥与 public-key 不匹配")
            }
            if !hasRootCA && !hasFingerprint && !hasNameVerify {
                return
            }
        }

        // 2. 自定义上游根证书
        if let rootCA = options.rootCADER, !rootCA.isEmpty {
            let name = hasNameVerify ? options.nameCertVerify : options.serverName
            try verifyChain(chainDER: chainDER, hostname: name, customAnchorsDER: [rootCA], useSSLPolicy: true)
            if !hasFingerprint {
                return
            }
        }

        // 3. SHA-256 证书指纹（命中非叶证书时以该证书为根重验链）
        if let expectedHex = normalizedPin {
            var matchedIndex: Int?
            for (idx, certDER) in chainDER.enumerated() {
                let actualHex = Data(SHA256.hash(data: certDER)).map { String(format: "%02x", $0) }.joined()
                if actualHex == expectedHex {
                    matchedIndex = idx
                    break
                }
            }
            guard let idx = matchedIndex else {
                throw SwiftX509Error.chainVerificationFailed("证书指纹不匹配（期望 sha256 \(expectedHex)）")
            }
            if idx == 0 {
                if let nameVerify = options.nameCertVerify, !nameVerify.isEmpty {
                    let leaf = try SwiftX509Certificate(der: chainDER[0])
                    guard leafMatchesHostname(leaf, hostname: nameVerify) else {
                        throw SwiftX509Error.chainVerificationFailed("叶证书主机名不匹配（期望「\(nameVerify)」）")
                    }
                }
                return
            }
            let name = hasNameVerify ? options.nameCertVerify : options.serverName
            try verifyChain(chainDER: chainDER, hostname: name, customAnchorsDER: [chainDER[idx]], useSSLPolicy: true)
            return
        }

        // 4. 显式 name-cert-verify（优先于 skipVerify）
        if let nameVerify = options.nameCertVerify, !nameVerify.isEmpty {
            try verifyChain(chainDER: chainDER, hostname: nameVerify, customAnchorsDER: nil, useSSLPolicy: true)
            return
        }

        // 5. 常规校验
        if options.skipVerify {
            return
        }
        try verifyChain(chainDER: chainDER, hostname: options.serverName, customAnchorsDER: nil, useSSLPolicy: true)
    }

    // MARK: OpenVPN 证书校验（对齐 OpenVPNTLS.mm）

    /// 按 OpenVPNTLS.mm 语义校验对端证书链：
    /// 1. 使用私有 CA 列表做完整链信任校验（不要求公网主机名）
    /// 2. `remote-cert-tls server|client`：要求 leaf 存在 keyUsage 扩展、存在 extendedKeyUsage 扩展且包含对应 EKU
    /// 3. `verify-x509-name`：`subject` / `name` / `name-prefix`
    public static func verifyOpenVPNPeer(
        chainDER: [Data],
        caAnchorsDER: [Data],
        remoteCertTLS: OpenVPNRemoteCertTLS? = nil,
        verifyX509Name: String? = nil,
        verifyX509NameType: OpenVPNVerifyX509NameType = .subject
    ) throws {
        guard !chainDER.isEmpty else {
            throw SwiftX509Error.chainVerificationFailed("服务端没有提供证书链")
        }
        guard !caAnchorsDER.isEmpty else {
            throw SwiftX509Error.invalidInput("OpenVPN CA 证书列表为空")
        }

        // 1. 私有 CA 信任链校验（用 BasicX509 策略以同时兼容 server/client EKU，再由下方严格检查 EKU/KU）
        try verifyChain(chainDER: chainDER, hostname: nil, customAnchorsDER: caAnchorsDER, useSSLPolicy: false)

        let leaf = try SwiftX509Certificate(der: chainDER[0])

        // 2. remote-cert-tls 检查
        if let role = remoteCertTLS {
            let roleLabel = role.rawValue
            // 与 OpenVPN 上游（commit 92a5b9f, OPENVPN_KU_REQUIRED）对齐：server/client 均只要求
            // keyUsage 扩展存在，位值由 TLS 握手按所用密钥交换校验。
            guard leaf.keyUsage != nil else {
                throw SwiftX509Error.policyViolation("服务端证书不满足 remote-cert-tls \(roleLabel)：证书没有 keyUsage 扩展")
            }
            guard let ekus = leaf.extendedKeyUsageOIDs else {
                throw SwiftX509Error.policyViolation("服务端证书不满足 remote-cert-tls \(roleLabel)：证书没有 extendedKeyUsage 扩展")
            }
            let wantedOID = role == .server ? ASN1OID.ekuServerAuth : ASN1OID.ekuClientAuth
            if !ekus.contains(wantedOID) {
                let desc = role == .server ? "TLS Web Server Authentication" : "TLS Web Client Authentication"
                throw SwiftX509Error.policyViolation("服务端证书不满足 remote-cert-tls \(roleLabel)：缺少 \(desc) EKU")
            }
        }

        // 3. verify-x509-name 检查
        if let expected = verifyX509Name, !expected.isEmpty {
            let actual: String
            switch verifyX509NameType {
            case .subject:
                actual = leaf.openVPNSubjectString
            case .name, .namePrefix:
                guard let cn = leaf.commonName else {
                    throw SwiftX509Error.policyViolation("服务端证书不满足 verify-x509-name：subject 里没有 CN")
                }
                actual = cn
            }

            let matched: Bool
            switch verifyX509NameType {
            case .subject, .name:
                matched = (actual == expected)
            case .namePrefix:
                matched = actual.hasPrefix(expected)
            }

            if !matched {
                throw SwiftX509Error.policyViolation(
                    "服务端证书不满足 verify-x509-name（类型 \(verifyX509NameType.rawValue)，实际「\(actual)」，期望「\(expected)」）"
                )
            }
        }
    }

    private static func leafMatchesHostname(_ leaf: SwiftX509Certificate, hostname rawHost: String) -> Bool {
        let host = rawHost.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !host.isEmpty else { return false }
        let sans = leaf.subjectAltNames
        if let targetIP = SwiftX509Generator.parseIPv4(host) ?? SwiftX509Generator.parseIPv6(host) {
            for san in sans {
                if case .ipAddress(let ipData) = san, ipData == targetIP {
                    return true
                }
            }
            return false
        }
        let dnsSANs = sans.compactMap { san -> String? in
            if case .dns(let d) = san { return d.lowercased() }
            return nil
        }
        if !dnsSANs.isEmpty {
            return dnsSANs.contains { rfc6125DNSMatch(pattern: $0, host: host) }
        }
        if let cn = leaf.commonName?.lowercased() {
            return rfc6125DNSMatch(pattern: cn, host: host)
        }
        return false
    }

    private static func rfc6125DNSMatch(pattern: String, host: String) -> Bool {
        if pattern == host { return true }
        if pattern.hasPrefix("*.") {
            let suffix = pattern.dropFirst(1) // ".example.com"
            guard host.hasSuffix(suffix) else { return false }
            let prefix = host.dropLast(suffix.count)
            return !prefix.isEmpty && !prefix.contains(".")
        }
        return false
    }
}
