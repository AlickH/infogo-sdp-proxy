//
// SwiftPKCS12.swift
// 纯 Swift PKCS#12 (RFC 7292) 导出与导入实现。
// - 导出采用现代 PBES2 (PBKDF2-HMAC-SHA256 + AES-256-CBC) 与 HMAC-SHA256 MAC，
//   原生兼容 macOS SecPKCS12Import 与 OpenSSL 3/4（无需 -legacy）。
// - 导入同时支持 PBES2（AES-128/192/256-CBC、3DES-CBC）与传统 PKCS#12 PBE
//   （3DES-CBC、RC2-40/128-CBC），以及 BER 不定长编码。
// 零 BoringSSL / C++ 依赖，兼容 Swift 6 strict concurrency。
//

import CommonCrypto
import CryptoKit
import Foundation
import Security

// MARK: - 错误与返回类型

public enum SwiftPKCS12Error: Error, LocalizedError, Sendable {
    case invalidInput(String)
    case invalidFormat(String)
    case macVerificationFailed
    case decryptionFailed(String)
    case unsupportedAlgorithm(String)
    case encryptionFailed(String)
    case missingIdentity

    public var errorDescription: String? {
        switch self {
        case .invalidInput(let msg): return msg
        case .invalidFormat(let msg): return "PKCS#12 格式无效：\(msg)"
        case .macVerificationFailed:
            return "PKCS#12 MAC 校验失败（请检查口令是否正确）"
        case .decryptionFailed(let msg):
            return "PKCS#12 解密失败（请检查口令是否正确）：\(msg)"
        case .unsupportedAlgorithm(let alg):
            return "PKCS#12 不支持的加密/摘要算法：\(alg)"
        case .encryptionFailed(let msg):
            return "PKCS#12 加密失败：\(msg)"
        case .missingIdentity:
            return "PKCS#12 中未找到匹配的证书与私钥"
        }
    }
}

public struct SwiftPKCS12Identity: Sendable {
    public let certDER: Data
    /// PKCS#8 PrivateKeyInfo DER。
    public let keyDER: Data
    public let certPEM: Data
    public let keyPEM: Data
    public let caCertsDER: [Data]
    public let friendlyName: String?
}

// MARK: - PKCS#12 导出与导入

public enum SwiftPKCS12 {
    private static let defaultIterations: Int = 100_000

    // MARK: 导出（对齐 MITMTLSExportPKCS12）

    /// 将证书与私钥 DER 打包为 PKCS#12 (.p12)。
    public static func exportPKCS12(
        certDER: Data,
        keyDER: Data,
        extraCertsDER: [Data] = [],
        password: String,
        friendlyName: String? = "Flame MITM CA"
    ) throws -> Data {
        guard !certDER.isEmpty, !keyDER.isEmpty else {
            throw SwiftPKCS12Error.invalidInput("证书或私钥为空")
        }
        // 校验证书与私钥合法性，并统一把私钥转为 PKCS#8 DER
        _ = try SwiftX509Certificate(der: certDER)
        let privateKey = try SwiftTLSPrivateKey.parseDER(keyDER)
        let pkcs8DER = privateKey.pkcs8DER

        let localKeyId = Data(Insecure.SHA1.hash(data: certDER))
        let resolvedName = (friendlyName?.isEmpty == false) ? friendlyName : nil

        // 1. 构建证书 SafeContents（叶证书带 localKeyId + friendlyName，附加 CA 证书不带 localKeyId）
        var certBags: [Data] = [
            try encodeCertBag(certDER: certDER, localKeyId: localKeyId, friendlyName: resolvedName),
        ]
        for extra in extraCertsDER where !extra.isEmpty {
            certBags.append(try encodeCertBag(certDER: extra, localKeyId: nil, friendlyName: nil))
        }
        let certSafeContentsDER = ASN1DER.sequence(certBags)
        let encryptedCertSafe = try encodeEncryptedDataContentInfo(
            plaintext: certSafeContentsDER,
            password: password,
            iterations: defaultIterations
        )

        // 2. 构建私钥 SafeContents（pkcs8ShroudedKeyBag）
        let shroudedKeyBag = try encodeShroudedKeyBag(
            pkcs8DER: pkcs8DER,
            password: password,
            iterations: defaultIterations,
            localKeyId: localKeyId,
            friendlyName: resolvedName
        )
        let keySafeContentsDER = ASN1DER.sequence([shroudedKeyBag])
        let keySafeContentInfo = try encodeDataContentInfo(keySafeContentsDER)

        // 3. AuthenticatedSafe = SEQUENCE { encryptedCertSafe, keySafeContentInfo }
        let authSafeBytes = ASN1DER.sequence([encryptedCertSafe, keySafeContentInfo])
        let authSafeContentInfo = try encodeDataContentInfo(authSafeBytes)

        // 4. MacData (HMAC-SHA256)
        let macSalt = randomBytes(16)
        let macKey = pkcs12KDF(
            password: password,
            salt: macSalt,
            iterations: defaultIterations,
            id: 3,
            length: 32,
            hash: .sha256
        )
        let macDigest = Data(HMAC<SHA256>.authenticationCode(for: authSafeBytes, using: SymmetricKey(data: macKey)))
        let digestInfo = ASN1DER.sequence([
            try ASN1DER.algorithmIdentifier(oid: ASN1OID.sha256, parameters: ASN1DER.null()),
            ASN1DER.octetString(macDigest),
        ])
        let macData = ASN1DER.sequence([
            digestInfo,
            ASN1DER.octetString(macSalt),
            ASN1DER.integer(Int64(defaultIterations)),
        ])

        // 5. PFX ::= SEQUENCE { version(3), authSafe, macData }
        return ASN1DER.sequence([
            ASN1DER.integer(3),
            authSafeContentInfo,
            macData,
        ])
    }

    /// 从 PEM 导出 PKCS#12（对齐 MITMTLSExportPKCS12）。
    public static func exportPKCS12(
        certPEM: Data,
        keyPEM: Data,
        extraCertsPEM: [Data] = [],
        password: String,
        friendlyName: String? = "Flame MITM CA"
    ) throws -> Data {
        guard !certPEM.isEmpty, !keyPEM.isEmpty else {
            throw SwiftPKCS12Error.invalidInput("CA 证书或私钥为空")
        }
        let certs = try SwiftX509PEM.parseCertificateChain(pemData: certPEM)
        let key = try SwiftTLSPrivateKey.parsePEM(keyPEM)
        var extras: [Data] = Array(certs.dropFirst())
        for pem in extraCertsPEM where !pem.isEmpty {
            extras.append(contentsOf: try SwiftX509PEM.parseCertificateChain(pemData: pem))
        }
        return try exportPKCS12(
            certDER: certs[0],
            keyDER: key.pkcs8DER,
            extraCertsDER: extras,
            password: password,
            friendlyName: friendlyName
        )
    }

    /// 用 CA PEM 签发多 SAN 叶证书并打包为 PKCS#12（含 CA 链；对齐 MITMTLSExportLeafPKCS12）。
    public static func exportLeafPKCS12(
        caCertPEM: Data,
        caKeyPEM: Data,
        hosts: [String],
        password: String,
        friendlyName: String? = "Flame HTTP API",
        validityDays: Int = 365
    ) throws -> Data {
        guard !caCertPEM.isEmpty, !caKeyPEM.isEmpty else {
            throw SwiftPKCS12Error.invalidInput("CA 证书或私钥为空")
        }
        let caCertDER = try SwiftX509PEM.firstCertificateDER(pemData: caCertPEM)
        let caKey = try SwiftTLSPrivateKey.parsePEM(caKeyPEM)

        var sanHosts = hosts
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        if sanHosts.isEmpty {
            sanHosts = ["127.0.0.1", "localhost"]
        }

        let leaf = try SwiftX509Generator.issueLeaf(
            hosts: sanHosts,
            caCertDER: caCertDER,
            caKey: caKey,
            validityDays: validityDays
        )
        return try exportPKCS12(
            certDER: leaf.certDER,
            keyDER: leaf.pkcs8KeyDER,
            extraCertsDER: [caCertDER],
            password: password,
            friendlyName: friendlyName ?? "Flame HTTP API"
        )
    }

    // MARK: 导入（对齐 MITMTLSImportPKCS12）

    public static func importPKCS12(_ p12Data: Data, password: String) throws -> SwiftPKCS12Identity {
        guard !p12Data.isEmpty else {
            throw SwiftPKCS12Error.invalidInput("PKCS#12 数据为空")
        }
        let pfx = try ASN1Parser.parse(p12Data, allowBER: true)
        guard pfx.tag == 0x30, pfx.children.count >= 2 else {
            throw SwiftPKCS12Error.invalidFormat("PFX 顶层 SEQUENCE 无效")
        }
        let version = try pfx.children[0].asInt()
        guard version == 3 else {
            throw SwiftPKCS12Error.invalidFormat("不支持的 PFX 版本 \(version)")
        }

        let authSafeInfo = try pfx.children[1].expectTag(0x30, name: "ContentInfo")
        guard authSafeInfo.children.count >= 2 else {
            throw SwiftPKCS12Error.invalidFormat("authSafe ContentInfo 字段不足")
        }
        let authSafeOID = try authSafeInfo.children[0].asOID()
        guard authSafeOID == ASN1OID.pkcs7Data else {
            throw SwiftPKCS12Error.invalidFormat("authSafe contentType 不是 pkcs7-data")
        }
        let authSafeWrapper = authSafeInfo.children[1]
        guard authSafeWrapper.tag == 0xA0, let authSafeOctetNode = authSafeWrapper.children.first else {
            throw SwiftPKCS12Error.invalidFormat("authSafe 缺少内容")
        }
        let authSafeBytes = try authSafeOctetNode.asOctetString()

        // 验证 MacData（若存在）
        if pfx.children.count >= 3 {
            try verifyMacData(pfx.children[2], authSafeBytes: authSafeBytes, password: password)
        }

        let authSafeSeq = try ASN1Parser.parse(authSafeBytes, allowBER: true)
        guard authSafeSeq.tag == 0x30 else {
            throw SwiftPKCS12Error.invalidFormat("AuthenticatedSafe 不是 SEQUENCE")
        }

        var certEntries: [(der: Data, localKeyId: Data?, friendlyName: String?)] = []
        var keyEntries: [(pkcs8DER: Data, localKeyId: Data?, friendlyName: String?)] = []

        for ci in authSafeSeq.children where ci.tag == 0x30 && ci.children.count >= 2 {
            let contentType = try ci.children[0].asOID()
            let contentWrapper = ci.children[1]
            guard contentWrapper.tag == 0xA0, let inner = contentWrapper.children.first else { continue }

            let safeContentsBytes: Data
            if contentType == ASN1OID.pkcs7Data {
                safeContentsBytes = try inner.asOctetString()
            } else if contentType == ASN1OID.pkcs7EncryptedData {
                safeContentsBytes = try decryptEncryptedData(inner, password: password)
            } else {
                continue
            }

            let safeContentsNode = try ASN1Parser.parse(safeContentsBytes, allowBER: true)
            guard safeContentsNode.tag == 0x30 else { continue }
            try collectBags(
                safeContentsNode.children,
                password: password,
                certs: &certEntries,
                keys: &keyEntries
            )
        }

        guard !keyEntries.isEmpty, !certEntries.isEmpty else {
            throw SwiftPKCS12Error.missingIdentity
        }

        // 按公钥匹配找到对应的 (cert, key) 对
        var matchedCertIndex: Int?
        var matchedKeyEntry: (pkcs8DER: Data, localKeyId: Data?, friendlyName: String?)?
        for keyEntry in keyEntries {
            guard let parsedKey = try? SwiftTLSPrivateKey.parseDER(keyEntry.pkcs8DER) else { continue }
            if let idx = certEntries.firstIndex(where: { parsedKey.matchesCertificate($0.der) }) {
                matchedCertIndex = idx
                matchedKeyEntry = keyEntry
                break
            }
        }

        // 若未找到 SPKI 精确匹配，回退按 localKeyId 匹配
        if matchedCertIndex == nil {
            for keyEntry in keyEntries {
                if let lkid = keyEntry.localKeyId,
                   let idx = certEntries.firstIndex(where: { $0.localKeyId == lkid }) {
                    matchedCertIndex = idx
                    matchedKeyEntry = keyEntry
                    break
                }
            }
        }

        guard let certIdx = matchedCertIndex, let keyEntry = matchedKeyEntry else {
            throw SwiftPKCS12Error.missingIdentity
        }

        let leafCert = certEntries[certIdx]
        let caCerts = certEntries.enumerated().compactMap { $0.offset == certIdx ? nil : $0.element.der }
        let parsedKey = try SwiftTLSPrivateKey.parseDER(keyEntry.pkcs8DER)
        let canonicalPKCS8 = parsedKey.pkcs8DER

        return SwiftPKCS12Identity(
            certDER: leafCert.der,
            keyDER: canonicalPKCS8,
            certPEM: SwiftPEM.encodeData(label: "CERTIFICATE", data: leafCert.der),
            keyPEM: parsedKey.pkcs8PEMData,
            caCertsDER: caCerts,
            friendlyName: leafCert.friendlyName ?? keyEntry.friendlyName
        )
    }

    // MARK: Bag 编解码

    private static func encodeCertBag(certDER: Data, localKeyId: Data?, friendlyName: String?) throws -> Data {
        let certBagValue = ASN1DER.sequence([
            try ASN1DER.oid(ASN1OID.pkcs9CertTypesX509),
            ASN1DER.contextSpecific(0, constructed: true, content: ASN1DER.octetString(certDER)),
        ])
        var elements: [Data] = [
            try ASN1DER.oid(ASN1OID.pkcs12CertBag),
            ASN1DER.contextSpecific(0, constructed: true, content: certBagValue),
        ]
        if let attrs = try encodeBagAttributes(localKeyId: localKeyId, friendlyName: friendlyName) {
            elements.append(attrs)
        }
        return ASN1DER.sequence(elements)
    }

    private static func encodeShroudedKeyBag(
        pkcs8DER: Data,
        password: String,
        iterations: Int,
        localKeyId: Data?,
        friendlyName: String?
    ) throws -> Data {
        let (algDER, ciphertext) = try encryptPBES2AES256CBC(
            plaintext: pkcs8DER,
            password: password,
            iterations: iterations
        )
        let encryptedPrivateKeyInfo = ASN1DER.sequence([
            algDER,
            ASN1DER.octetString(ciphertext),
        ])
        var elements: [Data] = [
            try ASN1DER.oid(ASN1OID.pkcs12ShroudedKeyBag),
            ASN1DER.contextSpecific(0, constructed: true, content: encryptedPrivateKeyInfo),
        ]
        if let attrs = try encodeBagAttributes(localKeyId: localKeyId, friendlyName: friendlyName) {
            elements.append(attrs)
        }
        return ASN1DER.sequence(elements)
    }

    private static func encodeBagAttributes(localKeyId: Data?, friendlyName: String?) throws -> Data? {
        var attrs: [Data] = []
        if let localKeyId {
            attrs.append(ASN1DER.sequence([
                try ASN1DER.oid(ASN1OID.pkcs9LocalKeyId),
                ASN1DER.set([ASN1DER.octetString(localKeyId)]),
            ]))
        }
        if let friendlyName, !friendlyName.isEmpty {
            attrs.append(ASN1DER.sequence([
                try ASN1DER.oid(ASN1OID.pkcs9FriendlyName),
                ASN1DER.set([ASN1DER.bmpString(friendlyName)]),
            ]))
        }
        guard !attrs.isEmpty else { return nil }
        return ASN1DER.set(attrs)
    }

    private static func encodeDataContentInfo(_ content: Data) throws -> Data {
        ASN1DER.sequence([
            try ASN1DER.oid(ASN1OID.pkcs7Data),
            ASN1DER.contextSpecific(0, constructed: true, content: ASN1DER.octetString(content)),
        ])
    }

    private static func encodeEncryptedDataContentInfo(
        plaintext: Data,
        password: String,
        iterations: Int
    ) throws -> Data {
        let (algDER, ciphertext) = try encryptPBES2AES256CBC(
            plaintext: plaintext,
            password: password,
            iterations: iterations
        )
        let encryptedContentInfo = ASN1DER.sequence([
            try ASN1DER.oid(ASN1OID.pkcs7Data),
            algDER,
            ASN1DER.contextSpecific(0, constructed: false, content: ciphertext),
        ])
        let encryptedData = ASN1DER.sequence([
            ASN1DER.integer(0),
            encryptedContentInfo,
        ])
        return ASN1DER.sequence([
            try ASN1DER.oid(ASN1OID.pkcs7EncryptedData),
            ASN1DER.contextSpecific(0, constructed: true, content: encryptedData),
        ])
    }

    private static func collectBags(
        _ bags: [ASN1Node],
        password: String,
        certs: inout [(der: Data, localKeyId: Data?, friendlyName: String?)],
        keys: inout [(pkcs8DER: Data, localKeyId: Data?, friendlyName: String?)]
    ) throws {
        for bag in bags where bag.tag == 0x30 && bag.children.count >= 2 {
            let bagOID = try bag.children[0].asOID()
            let bagValueWrapper = bag.children[1]
            guard bagValueWrapper.tag == 0xA0, let bagValue = bagValueWrapper.children.first else { continue }

            var localKeyId: Data?
            var friendlyName: String?
            if bag.children.count >= 3 && bag.children[2].tag == 0x31 {
                for attr in bag.children[2].children where attr.tag == 0x30 && attr.children.count >= 2 {
                    let attrOID = (try? attr.children[0].asOID()) ?? ""
                    let valuesSet = attr.children[1]
                    guard valuesSet.tag == 0x31, let firstVal = valuesSet.children.first else { continue }
                    if attrOID == ASN1OID.pkcs9LocalKeyId {
                        localKeyId = try? firstVal.asOctetString()
                    } else if attrOID == ASN1OID.pkcs9FriendlyName {
                        friendlyName = try? firstVal.asString()
                    }
                }
            }

            switch bagOID {
            case ASN1OID.pkcs12CertBag:
                guard bagValue.tag == 0x30, bagValue.children.count >= 2 else { continue }
                let certType = try bagValue.children[0].asOID()
                guard certType == ASN1OID.pkcs9CertTypesX509 else { continue }
                let certWrapper = bagValue.children[1]
                guard certWrapper.tag == 0xA0, let certOctets = certWrapper.children.first else { continue }
                let certDER = try certOctets.asOctetString()
                certs.append((der: certDER, localKeyId: localKeyId, friendlyName: friendlyName))

            case ASN1OID.pkcs12KeyBag:
                keys.append((pkcs8DER: bagValue.encoded, localKeyId: localKeyId, friendlyName: friendlyName))

            case ASN1OID.pkcs12ShroudedKeyBag:
                guard bagValue.tag == 0x30, bagValue.children.count >= 2 else { continue }
                let algNode = bagValue.children[0]
                let encryptedKey = try bagValue.children[1].asOctetString()
                let pkcs8DER = try decryptWithAlgorithm(algNode, ciphertext: encryptedKey, password: password)
                keys.append((pkcs8DER: pkcs8DER, localKeyId: localKeyId, friendlyName: friendlyName))

            case ASN1OID.pkcs12SafeContentsBag:
                if bagValue.tag == 0x30 {
                    try collectBags(bagValue.children, password: password, certs: &certs, keys: &keys)
                }

            default:
                continue
            }
        }
    }

    // MARK: 加密与解密（PBES2 + 传统 PKCS#12 PBE）

    private static func encryptPBES2AES256CBC(
        plaintext: Data,
        password: String,
        iterations: Int
    ) throws -> (algDER: Data, ciphertext: Data) {
        let salt = randomBytes(16)
        let iv = randomBytes(16)
        let key = try pbkdf2(
            password: Data(password.utf8),
            salt: salt,
            iterations: iterations,
            keyLength: 32,
            prf: CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256)
        )
        let ciphertext = try ccCrypt(
            operation: CCOperation(kCCEncrypt),
            algorithm: CCAlgorithm(kCCAlgorithmAES),
            key: key,
            iv: iv,
            input: plaintext
        )

        let prfAlg = try ASN1DER.algorithmIdentifier(oid: ASN1OID.hmacWithSHA256, parameters: ASN1DER.null())
        let pbkdf2Params = ASN1DER.sequence([
            ASN1DER.octetString(salt),
            ASN1DER.integer(Int64(iterations)),
            prfAlg,
        ])
        let kdfAlg = try ASN1DER.algorithmIdentifier(oid: ASN1OID.pbkdf2, parameters: pbkdf2Params)
        let encAlg = try ASN1DER.algorithmIdentifier(oid: ASN1OID.aes256CBC, parameters: ASN1DER.octetString(iv))
        let pbes2Params = ASN1DER.sequence([kdfAlg, encAlg])
        let pbes2Alg = try ASN1DER.algorithmIdentifier(oid: ASN1OID.pbes2, parameters: pbes2Params)
        return (pbes2Alg, ciphertext)
    }

    private static func decryptEncryptedData(_ node: ASN1Node, password: String) throws -> Data {
        guard node.tag == 0x30, node.children.count >= 2 else {
            throw SwiftPKCS12Error.invalidFormat("EncryptedData 结构无效")
        }
        let eci = try node.children[1].expectTag(0x30, name: "EncryptedContentInfo")
        guard eci.children.count >= 3 else {
            throw SwiftPKCS12Error.invalidFormat("EncryptedContentInfo 字段不足")
        }
        let algNode = eci.children[1]
        let encryptedNode = eci.children[2]
        let ciphertext: Data
        if encryptedNode.isConstructed {
            var combined = Data()
            for child in encryptedNode.children {
                combined.append(try child.asOctetString())
            }
            ciphertext = combined
        } else {
            ciphertext = encryptedNode.value
        }
        return try decryptWithAlgorithm(algNode, ciphertext: ciphertext, password: password)
    }

    private static func decryptWithAlgorithm(
        _ algNode: ASN1Node,
        ciphertext: Data,
        password: String
    ) throws -> Data {
        guard algNode.tag == 0x30, algNode.children.count >= 2 else {
            throw SwiftPKCS12Error.invalidFormat("加密 AlgorithmIdentifier 无效")
        }
        let algOID = try algNode.children[0].asOID()
        let paramsNode = algNode.children[1]

        if algOID == ASN1OID.pbes2 {
            return try decryptPBES2(paramsNode: paramsNode, ciphertext: ciphertext, password: password)
        }

        // 传统 PKCS#12 PBE：params = SEQUENCE { salt OCTET STRING, iterations INTEGER }
        guard paramsNode.tag == 0x30, paramsNode.children.count >= 2 else {
            throw SwiftPKCS12Error.invalidFormat("PKCS#12 PBE 参数无效")
        }
        let salt = try paramsNode.children[0].asOctetString()
        let iterations = try paramsNode.children[1].asInt()
        guard iterations > 0 && iterations <= 10_000_000 else {
            throw SwiftPKCS12Error.invalidFormat("PBE 迭代次数非法")
        }

        let ccAlg: CCAlgorithm
        let keyLen: Int
        let ivLen = 8
        switch algOID {
        case ASN1OID.pbeWithSHAAnd3KeyTripleDESCBC:
            ccAlg = CCAlgorithm(kCCAlgorithm3DES)
            keyLen = 24
        case ASN1OID.pbeWithSHAAnd40BitRC2CBC:
            ccAlg = CCAlgorithm(kCCAlgorithmRC2)
            keyLen = 5
        case ASN1OID.pbeWithSHAAnd128BitRC2CBC:
            ccAlg = CCAlgorithm(kCCAlgorithmRC2)
            keyLen = 16
        default:
            throw SwiftPKCS12Error.unsupportedAlgorithm(algOID)
        }

        let key = pkcs12KDF(password: password, salt: salt, iterations: iterations, id: 1, length: keyLen, hash: .sha1)
        let iv = pkcs12KDF(password: password, salt: salt, iterations: iterations, id: 2, length: ivLen, hash: .sha1)
        return try ccCrypt(operation: CCOperation(kCCDecrypt), algorithm: ccAlg, key: key, iv: iv, input: ciphertext)
    }

    private static func decryptPBES2(
        paramsNode: ASN1Node,
        ciphertext: Data,
        password: String
    ) throws -> Data {
        guard paramsNode.tag == 0x30, paramsNode.children.count >= 2 else {
            throw SwiftPKCS12Error.invalidFormat("PBES2 参数无效")
        }
        let kdfNode = paramsNode.children[0]
        let encNode = paramsNode.children[1]
        guard kdfNode.tag == 0x30, kdfNode.children.count >= 2,
              encNode.tag == 0x30, encNode.children.count >= 2 else {
            throw SwiftPKCS12Error.invalidFormat("PBES2 KDF/加密方案无效")
        }

        let kdfOID = try kdfNode.children[0].asOID()
        guard kdfOID == ASN1OID.pbkdf2 else {
            throw SwiftPKCS12Error.unsupportedAlgorithm("KDF \(kdfOID)")
        }
        let pbkdf2Params = kdfNode.children[1]
        guard pbkdf2Params.tag == 0x30, pbkdf2Params.children.count >= 2 else {
            throw SwiftPKCS12Error.invalidFormat("PBKDF2 参数无效")
        }
        let salt = try pbkdf2Params.children[0].asOctetString()
        let iterations = try pbkdf2Params.children[1].asInt()
        guard iterations > 0 && iterations <= 10_000_000 else {
            throw SwiftPKCS12Error.invalidFormat("PBKDF2 迭代次数非法")
        }

        var prf = CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA1)
        var explicitKeyLen: Int?
        for child in pbkdf2Params.children.dropFirst(2) {
            if child.tag == 0x02 {
                explicitKeyLen = try? child.asInt()
            } else if child.tag == 0x30, let prfOID = try? child.children.first?.asOID() {
                switch prfOID {
                case ASN1OID.hmacWithSHA1: prf = CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA1)
                case ASN1OID.hmacWithSHA256: prf = CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256)
                case ASN1OID.hmacWithSHA384: prf = CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA384)
                case ASN1OID.hmacWithSHA512: prf = CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA512)
                default: throw SwiftPKCS12Error.unsupportedAlgorithm("PRF \(prfOID)")
                }
            }
        }

        let encOID = try encNode.children[0].asOID()
        let iv = try encNode.children[1].asOctetString()
        let ccAlg: CCAlgorithm
        let expectedKeyLen: Int
        switch encOID {
        case ASN1OID.aes128CBC:
            ccAlg = CCAlgorithm(kCCAlgorithmAES)
            expectedKeyLen = 16
        case ASN1OID.aes192CBC:
            ccAlg = CCAlgorithm(kCCAlgorithmAES)
            expectedKeyLen = 24
        case ASN1OID.aes256CBC:
            ccAlg = CCAlgorithm(kCCAlgorithmAES)
            expectedKeyLen = 32
        case ASN1OID.desEDE3CBC:
            ccAlg = CCAlgorithm(kCCAlgorithm3DES)
            expectedKeyLen = 24
        default:
            throw SwiftPKCS12Error.unsupportedAlgorithm("Cipher \(encOID)")
        }
        if let explicit = explicitKeyLen, explicit != expectedKeyLen {
            throw SwiftPKCS12Error.invalidFormat("PBKDF2 keyLength (\(explicit)) 与加密算法要求 (\(expectedKeyLen)) 不匹配")
        }
        let keyLen = expectedKeyLen

        let key = try pbkdf2(
            password: Data(password.utf8),
            salt: salt,
            iterations: iterations,
            keyLength: keyLen,
            prf: prf
        )
        return try ccCrypt(operation: CCOperation(kCCDecrypt), algorithm: ccAlg, key: key, iv: iv, input: ciphertext)
    }

    // MARK: MAC 校验

    private static func verifyMacData(_ macNode: ASN1Node, authSafeBytes: Data, password: String) throws {
        guard macNode.tag == 0x30, macNode.children.count >= 2 else {
            throw SwiftPKCS12Error.invalidFormat("MacData 结构无效")
        }
        let digestInfo = try macNode.children[0].expectTag(0x30, name: "DigestInfo")
        guard digestInfo.children.count >= 2 else {
            throw SwiftPKCS12Error.invalidFormat("DigestInfo 字段不足")
        }
        let algNode = try digestInfo.children[0].expectTag(0x30, name: "DigestAlgorithm")
        guard algNode.children.count >= 1 else {
            throw SwiftPKCS12Error.invalidFormat("DigestAlgorithm 缺少算法 OID")
        }
        let hashOID = try algNode.children[0].asOID()
        let expectedMac = try digestInfo.children[1].asOctetString()
        let salt = try macNode.children[1].asOctetString()
        let iterations = macNode.children.count >= 3 ? (try macNode.children[2].asInt()) : 1
        guard iterations > 0 && iterations <= 10_000_000 else {
            throw SwiftPKCS12Error.invalidFormat("MacData 迭代次数非法")
        }

        let hashAlg: PKCS12Hash
        switch hashOID {
        case ASN1OID.sha1: hashAlg = .sha1
        case ASN1OID.sha256: hashAlg = .sha256
        case ASN1OID.sha384: hashAlg = .sha384
        case ASN1OID.sha512: hashAlg = .sha512
        default: throw SwiftPKCS12Error.unsupportedAlgorithm("MAC hash \(hashOID)")
        }

        let macKey = pkcs12KDF(
            password: password,
            salt: salt,
            iterations: iterations,
            id: 3,
            length: hashAlg.digestLength,
            hash: hashAlg
        )
        if constantTimeEqual(computeHMAC(hash: hashAlg, key: macKey, data: authSafeBytes), expectedMac) {
            return
        }

        // 部分旧工具在空口令时用 0 字节而非 2 字节 BMP null
        if password.isEmpty {
            let altKey = pkcs12KDF(
                password: password,
                salt: salt,
                iterations: iterations,
                id: 3,
                length: hashAlg.digestLength,
                hash: hashAlg,
                emptyPasswordAsZeroBytes: true
            )
            if constantTimeEqual(computeHMAC(hash: hashAlg, key: altKey, data: authSafeBytes), expectedMac) {
                return
            }
        }

        throw SwiftPKCS12Error.macVerificationFailed
    }

    // MARK: 底层密码原语（RFC 7292 KDF / PBKDF2 / CommonCrypto CBC / HMAC）

    private enum PKCS12Hash {
        case sha1, sha256, sha384, sha512

        var blockLength: Int {
            switch self {
            case .sha1, .sha256: return 64
            case .sha384, .sha512: return 128
            }
        }

        var digestLength: Int {
            switch self {
            case .sha1: return 20
            case .sha256: return 32
            case .sha384: return 48
            case .sha512: return 64
            }
        }

        func hash(_ data: Data) -> Data {
            switch self {
            case .sha1: return Data(Insecure.SHA1.hash(data: data))
            case .sha256: return Data(SHA256.hash(data: data))
            case .sha384: return Data(SHA384.hash(data: data))
            case .sha512: return Data(SHA512.hash(data: data))
            }
        }
    }

    private static func computeHMAC(hash: PKCS12Hash, key: Data, data: Data) -> Data {
        let symKey = SymmetricKey(data: key)
        switch hash {
        case .sha1: return Data(HMAC<Insecure.SHA1>.authenticationCode(for: data, using: symKey))
        case .sha256: return Data(HMAC<SHA256>.authenticationCode(for: data, using: symKey))
        case .sha384: return Data(HMAC<SHA384>.authenticationCode(for: data, using: symKey))
        case .sha512: return Data(HMAC<SHA512>.authenticationCode(for: data, using: symKey))
        }
    }

    /// RFC 7292 Appendix B.2 PKCS#12 KDF。
    private static func pkcs12KDF(
        password: String,
        salt: Data,
        iterations: Int,
        id: UInt8,
        length: Int,
        hash: PKCS12Hash,
        emptyPasswordAsZeroBytes: Bool = false
    ) -> Data {
        let v = hash.blockLength
        let u = hash.digestLength

        let d = Data(repeating: id, count: v)

        let pRaw: Data
        if password.isEmpty && emptyPasswordAsZeroBytes {
            pRaw = Data()
        } else {
            var bmp = password.data(using: .utf16BigEndian) ?? Data()
            bmp.append(contentsOf: [0x00, 0x00])
            pRaw = bmp
        }

        func tile(_ input: Data, toMultipleOf block: Int) -> Data {
            guard !input.isEmpty else { return Data() }
            let target = block * ((input.count + block - 1) / block)
            var out = Data()
            out.reserveCapacity(target)
            while out.count < target {
                let remaining = target - out.count
                out.append(input.prefix(remaining))
            }
            return out
        }

        var iBuf = [UInt8](tile(salt, toMultipleOf: v) + tile(pRaw, toMultipleOf: v))
        let c = (length + u - 1) / u
        var derived = Data()
        derived.reserveCapacity(c * u)

        for idx in 0..<c {
            var a = hash.hash(d + Data(iBuf))
            if iterations > 1 {
                for _ in 1..<iterations {
                    a = hash.hash(a)
                }
            }
            derived.append(a)

            if idx + 1 < c && !iBuf.isEmpty {
                let b = [UInt8](tile(a, toMultipleOf: v).prefix(v))
                var chunkStart = 0
                while chunkStart < iBuf.count {
                    // I_j = (I_j + B + 1) mod 2^(8*v)
                    var carry: UInt16 = 1
                    for k in stride(from: v - 1, through: 0, by: -1) {
                        let sum = UInt16(iBuf[chunkStart + k]) + UInt16(b[k]) + carry
                        iBuf[chunkStart + k] = UInt8(sum & 0xFF)
                        carry = sum >> 8
                    }
                    chunkStart += v
                }
            }
        }
        return Data(derived.prefix(length))
    }

    private static func pbkdf2(
        password: Data,
        salt: Data,
        iterations: Int,
        keyLength: Int,
        prf: CCPseudoRandomAlgorithm
    ) throws -> Data {
        guard keyLength > 0, keyLength <= 1024 else {
            throw SwiftPKCS12Error.invalidFormat("PBKDF2 keyLength 非法：\(keyLength)")
        }
        var out = Data(repeating: 0, count: keyLength)
        let status: Int32 = out.withUnsafeMutableBytes { outBuf in
            password.withUnsafeBytes { passBuf in
                salt.withUnsafeBytes { saltBuf in
                    let passPtr = passBuf.baseAddress?.assumingMemoryBound(to: Int8.self)
                    let saltPtr = saltBuf.baseAddress?.assumingMemoryBound(to: UInt8.self)
                    let outPtr = outBuf.baseAddress?.assumingMemoryBound(to: UInt8.self)
                    return CCKeyDerivationPBKDF(
                        CCPBKDFAlgorithm(kCCPBKDF2),
                        passPtr,
                        password.count,
                        saltPtr,
                        salt.count,
                        prf,
                        UInt32(iterations),
                        outPtr,
                        keyLength
                    )
                }
            }
        }
        guard status == kCCSuccess else {
            throw SwiftPKCS12Error.encryptionFailed("PBKDF2 派生失败（\(status)）")
        }
        return out
    }

    private static func ccCrypt(
        operation: CCOperation,
        algorithm: CCAlgorithm,
        key: Data,
        iv: Data,
        input: Data
    ) throws -> Data {
        let blockSize = (algorithm == CCAlgorithm(kCCAlgorithmAES)) ? kCCBlockSizeAES128 : 8
        guard iv.count == blockSize else {
            throw SwiftPKCS12Error.invalidFormat("IV 长度非法：期望 \(blockSize) 字节，实际 \(iv.count) 字节")
        }
        var out = Data(repeating: 0, count: input.count + blockSize)
        var outLen: Int = 0
        let status: CCCryptorStatus = out.withUnsafeMutableBytes { outBuf in
            input.withUnsafeBytes { inBuf in
                key.withUnsafeBytes { keyBuf in
                    iv.withUnsafeBytes { ivBuf in
                        CCCrypt(
                            operation,
                            algorithm,
                            CCOptions(kCCOptionPKCS7Padding),
                            keyBuf.baseAddress,
                            key.count,
                            ivBuf.baseAddress,
                            inBuf.baseAddress,
                            input.count,
                            outBuf.baseAddress,
                            outBuf.count,
                            &outLen
                        )
                    }
                }
            }
        }
        guard status == kCCSuccess else {
            if operation == CCOperation(kCCDecrypt) {
                throw SwiftPKCS12Error.decryptionFailed("CCCrypt 状态 \(status)")
            }
            throw SwiftPKCS12Error.encryptionFailed("CCCrypt 状态 \(status)")
        }
        out.count = outLen
        return out
    }

    private static func randomBytes(_ count: Int) -> Data {
        var bytes = [UInt8](repeating: 0, count: count)
        _ = SecRandomCopyBytes(kSecRandomDefault, count, &bytes)
        return Data(bytes)
    }

    private static func constantTimeEqual(_ a: Data, _ b: Data) -> Bool {
        guard a.count == b.count else { return false }
        var diff: UInt8 = 0
        for (x, y) in zip(a, b) {
            diff |= (x ^ y)
        }
        return diff == 0
    }
}
