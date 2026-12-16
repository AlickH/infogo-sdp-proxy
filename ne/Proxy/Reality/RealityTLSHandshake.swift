import CryptoKit
import Foundation
import Security

// MARK: - TLS 1.3 Cipher Suite & Crypto Primitives

internal enum RTLHashAlgorithm {
    case sha256
    case sha384

    var digestLength: Int {
        switch self {
        case .sha256: return 32
        case .sha384: return 48
        }
    }
}

internal enum RTLAEADAlgorithm {
    case aes128GCM
    case aes256GCM
    case chacha20Poly1305

    var keyLength: Int {
        switch self {
        case .aes128GCM: return 16
        case .aes256GCM: return 32
        case .chacha20Poly1305: return 32
        }
    }
}

internal struct RTLCipherSuite {
    let rawValue: UInt16
    let hash: RTLHashAlgorithm
    let aead: RTLAEADAlgorithm

    init?(rawValue: UInt16) {
        switch rawValue {
        case 0x1301: // TLS_AES_128_GCM_SHA256
            self.rawValue = rawValue
            self.hash = .sha256
            self.aead = .aes128GCM
        case 0x1302: // TLS_AES_256_GCM_SHA384
            self.rawValue = rawValue
            self.hash = .sha384
            self.aead = .aes256GCM
        case 0x1303: // TLS_CHACHA20_POLY1305_SHA256
            self.rawValue = rawValue
            self.hash = .sha256
            self.aead = .chacha20Poly1305
        default:
            return nil
        }
    }
}

internal struct RTLTrafficKeys {
    var key: [UInt8] = []
    var iv: [UInt8] = []
    var seq: UInt64 = 0
    var valid: Bool = false

    mutating func reset() {
        key.removeAll(keepingCapacity: false)
        iv.removeAll(keepingCapacity: false)
        seq = 0
        valid = false
    }
}

internal enum RTLCrypto {
    static func shaDigest(_ alg: RTLHashAlgorithm, data: [UInt8]) -> [UInt8] {
        switch alg {
        case .sha256:
            return Array(SHA256.hash(data: data))
        case .sha384:
            return Array(SHA384.hash(data: data))
        }
    }

    static func sha256(_ chunks: [[UInt8]]) -> [UInt8] {
        var hasher = SHA256()
        for chunk in chunks {
            hasher.update(data: chunk)
        }
        return Array(hasher.finalize())
    }

    static func hmacDigest(_ alg: RTLHashAlgorithm, key: [UInt8], data: [UInt8]) -> [UInt8] {
        let symKey = SymmetricKey(data: key)
        switch alg {
        case .sha256:
            return Array(HMAC<SHA256>.authenticationCode(for: data, using: symKey))
        case .sha384:
            return Array(HMAC<SHA384>.authenticationCode(for: data, using: symKey))
        }
    }

    static func hmacSHA1(key: [UInt8], chunks: [[UInt8]]) -> [UInt8] {
        var hmac = HMAC<Insecure.SHA1>(key: SymmetricKey(data: key))
        for chunk in chunks {
            hmac.update(data: chunk)
        }
        return Array(hmac.finalize())
    }

    static func hmacSHA512(key: [UInt8], data: [UInt8]) -> [UInt8] {
        Array(HMAC<SHA512>.authenticationCode(for: data, using: SymmetricKey(data: key)))
    }

    static func hkdfExtract(_ alg: RTLHashAlgorithm, salt: [UInt8], ikm: [UInt8]) -> [UInt8] {
        hmacDigest(alg, key: salt, data: ikm)
    }

    static func hkdfExpand(_ alg: RTLHashAlgorithm, prk: [UInt8], info: [UInt8], length: Int) -> [UInt8] {
        var out = [UInt8]()
        out.reserveCapacity(length)
        var block = [UInt8]()
        var counter: UInt8 = 1
        while out.count < length {
            var input = [UInt8]()
            input.reserveCapacity(block.count + info.count + 1)
            input.append(contentsOf: block)
            input.append(contentsOf: info)
            input.append(counter)
            block = hmacDigest(alg, key: prk, data: input)
            out.append(contentsOf: block)
            counter &+= 1
        }
        if out.count > length {
            out.removeSubrange(length..<out.count)
        }
        return out
    }

    /// RFC 8446 §7.1 HKDF-Expand-Label
    static func expandLabel(
        _ alg: RTLHashAlgorithm,
        secret: [UInt8],
        label: String,
        context: [UInt8],
        length: Int
    ) -> [UInt8] {
        let fullLabel = Array(("tls13 " + label).utf8)
        var info = [UInt8]()
        info.reserveCapacity(2 + 1 + fullLabel.count + 1 + context.count)
        RTLByteOps.appendUInt16(&info, UInt16(length))
        RTLByteOps.appendUInt8(&info, UInt8(fullLabel.count))
        info.append(contentsOf: fullLabel)
        RTLByteOps.appendUInt8(&info, UInt8(context.count))
        info.append(contentsOf: context)
        return hkdfExpand(alg, prk: secret, info: info, length: length)
    }

    @inline(__always)
    private static func makeNonce(iv: [UInt8], seq: UInt64) -> [UInt8] {
        var nonce = iv
        for i in 0..<8 {
            nonce[11 - i] ^= UInt8((seq >> (8 * i)) & 0xff)
        }
        return nonce
    }

    static func aeadSeal(
        _ alg: RTLAEADAlgorithm,
        key: [UInt8],
        iv: [UInt8],
        seq: UInt64,
        aad: [UInt8],
        plaintext: [UInt8]
    ) -> [UInt8]? {
        guard iv.count == 12, key.count == alg.keyLength else { return nil }
        let nonceBytes = makeNonce(iv: iv, seq: seq)
        let symKey = SymmetricKey(data: key)
        do {
            switch alg {
            case .aes128GCM, .aes256GCM:
                let nonce = try AES.GCM.Nonce(data: nonceBytes)
                let box = try AES.GCM.seal(plaintext, using: symKey, nonce: nonce, authenticating: aad)
                var out = [UInt8]()
                out.reserveCapacity(plaintext.count + 16)
                out.append(contentsOf: box.ciphertext)
                out.append(contentsOf: box.tag)
                return out
            case .chacha20Poly1305:
                let nonce = try ChaChaPoly.Nonce(data: nonceBytes)
                let box = try ChaChaPoly.seal(plaintext, using: symKey, nonce: nonce, authenticating: aad)
                var out = [UInt8]()
                out.reserveCapacity(plaintext.count + 16)
                out.append(contentsOf: box.ciphertext)
                out.append(contentsOf: box.tag)
                return out
            }
        } catch {
            return nil
        }
    }

    static func aeadOpen(
        _ alg: RTLAEADAlgorithm,
        key: [UInt8],
        iv: [UInt8],
        seq: UInt64,
        aad: ArraySlice<UInt8>,
        ciphertextWithTag: ArraySlice<UInt8>
    ) -> [UInt8]? {
        guard iv.count == 12, key.count == alg.keyLength, ciphertextWithTag.count >= 16 else {
            return nil
        }
        let nonceBytes = makeNonce(iv: iv, seq: seq)
        let symKey = SymmetricKey(data: key)
        let splitIdx = ciphertextWithTag.endIndex - 16
        let ct = ciphertextWithTag[ciphertextWithTag.startIndex..<splitIdx]
        let tag = ciphertextWithTag[splitIdx..<ciphertextWithTag.endIndex]
        do {
            switch alg {
            case .aes128GCM, .aes256GCM:
                let nonce = try AES.GCM.Nonce(data: nonceBytes)
                let box = try AES.GCM.SealedBox(nonce: nonce, ciphertext: ct, tag: tag)
                let plain = try AES.GCM.open(box, using: symKey, authenticating: aad)
                return [UInt8](plain)
            case .chacha20Poly1305:
                let nonce = try ChaChaPoly.Nonce(data: nonceBytes)
                let box = try ChaChaPoly.SealedBox(nonce: nonce, ciphertext: ct, tag: tag)
                let plain = try ChaChaPoly.open(box, using: symKey, authenticating: aad)
                return [UInt8](plain)
            }
        } catch {
            return nil
        }
    }
}

// MARK: - Minimal Strict ASN.1 DER Parser (for X.509 SPKI & Signature Extraction)

internal enum RTLASN1 {
    struct Element {
        let tag: UInt8
        let contentStart: Int
        let contentEnd: Int
        let nextOffset: Int
    }

    static func readElement(_ bytes: [UInt8], at offset: Int, limit: Int) -> Element? {
        guard offset < limit else { return nil }
        let tag = bytes[offset]
        var pos = offset + 1
        guard pos < limit else { return nil }
        let firstLen = bytes[pos]
        pos += 1
        let length: Int
        if firstLen < 0x80 {
            length = Int(firstLen)
        } else {
            let numBytes = Int(firstLen & 0x7f)
            guard numBytes >= 1 && numBytes <= 4 && pos + numBytes <= limit else { return nil }
            var acc = 0
            for i in 0..<numBytes {
                acc = (acc << 8) | Int(bytes[pos + i])
            }
            pos += numBytes
            length = acc
        }
        guard length >= 0 && pos + length <= limit else { return nil }
        return Element(tag: tag, contentStart: pos, contentEnd: pos + length, nextOffset: pos + length)
    }

    struct ParsedCertKeyAndSig {
        let algorithmOID: [UInt8]
        let parameterOID: [UInt8]?
        let publicKeyBits: [UInt8]
        let signatureBits: [UInt8]
    }

    /// 解析 X.509 DER 证书，提取 SubjectPublicKeyInfo（算法 OID、可选曲线 OID、公钥比特串）
    /// 以及外层 Certificate.signatureValue 比特串。
    static func parseX509KeyAndSignature(_ der: [UInt8]) -> ParsedCertKeyAndSig? {
        guard let certSeq = readElement(der, at: 0, limit: der.count),
              certSeq.tag == 0x30
        else { return nil }

        // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
        guard let tbs = readElement(der, at: certSeq.contentStart, limit: certSeq.contentEnd),
              tbs.tag == 0x30,
              let sigAlg = readElement(der, at: tbs.nextOffset, limit: certSeq.contentEnd),
              sigAlg.tag == 0x30,
              let sigVal = readElement(der, at: sigAlg.nextOffset, limit: certSeq.contentEnd),
              sigVal.tag == 0x03
        else { return nil }

        // BIT STRING: 首字节为 unused bits（必须为 0）
        guard sigVal.contentEnd > sigVal.contentStart,
              der[sigVal.contentStart] == 0
        else { return nil }
        let sigBits = Array(der[(sigVal.contentStart + 1)..<sigVal.contentEnd])

        // TBSCertificate: [0] version (optional), serialNumber, signature, issuer, validity, subject, subjectPublicKeyInfo
        var pos = tbs.contentStart
        guard let first = readElement(der, at: pos, limit: tbs.contentEnd) else { return nil }
        if first.tag == 0xa0 {
            pos = first.nextOffset
        }
        // 跳过 serialNumber, signature, issuer, validity, subject（共 5 项）
        for _ in 0..<5 {
            guard let elem = readElement(der, at: pos, limit: tbs.contentEnd) else { return nil }
            pos = elem.nextOffset
        }
        // subjectPublicKeyInfo ::= SEQUENCE { algorithm AlgorithmIdentifier, subjectPublicKey BIT STRING }
        guard let spki = readElement(der, at: pos, limit: tbs.contentEnd),
              spki.tag == 0x30,
              let spkiAlg = readElement(der, at: spki.contentStart, limit: spki.contentEnd),
              spkiAlg.tag == 0x30,
              let spkiPub = readElement(der, at: spkiAlg.nextOffset, limit: spki.contentEnd),
              spkiPub.tag == 0x03
        else { return nil }

        guard let oidElem = readElement(der, at: spkiAlg.contentStart, limit: spkiAlg.contentEnd),
              oidElem.tag == 0x06
        else { return nil }
        let algOID = Array(der[oidElem.contentStart..<oidElem.contentEnd])

        var paramOID: [UInt8]? = nil
        if oidElem.nextOffset < spkiAlg.contentEnd,
           let pElem = readElement(der, at: oidElem.nextOffset, limit: spkiAlg.contentEnd),
           pElem.tag == 0x06
        {
            paramOID = Array(der[pElem.contentStart..<pElem.contentEnd])
        }

        guard spkiPub.contentEnd > spkiPub.contentStart,
              der[spkiPub.contentStart] == 0
        else { return nil }
        let pubBits = Array(der[(spkiPub.contentStart + 1)..<spkiPub.contentEnd])

        return ParsedCertKeyAndSig(
            algorithmOID: algOID,
            parameterOID: paramOID,
            publicKeyBits: pubBits,
            signatureBits: sigBits
        )
    }

    // Standard DER OIDs
    static let oidEd25519: [UInt8] = [0x2b, 0x65, 0x70]                         // 1.3.101.112
    static let oidECPublicKey: [UInt8] = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01] // 1.2.840.10045.2.1
    static let oidP256: [UInt8] = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]  // 1.2.840.10045.3.1.7
    static let oidP384: [UInt8] = [0x2b, 0x81, 0x04, 0x00, 0x22]                // 1.3.132.0.34
    static let oidP521: [UInt8] = [0x2b, 0x81, 0x04, 0x00, 0x23]                // 1.3.132.0.35
    static let oidRSAEncryption: [UInt8] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01] // 1.2.840.113549.1.1.1
}

// MARK: - REALITY Authentication

internal enum RTLRealityAuth {
    /// 与 xray-core / mihomo 对齐的上报客户端版本号（落在现役服务端 minClientVer..maxClientVer 区间内）
    static let clientVersion: [UInt8] = [1, 8, 24]

    /// 计算 32 字节 REALITY session_id（16B 密文 + 16B GCM tag）并写回 ClientHello（偏移 39）。
    /// 返回派生出的 32 字节 AuthKey。
    static func sealSessionID(
        serverPublicKey: [UInt8],
        shortId: [UInt8],
        clientPrivateKey: Curve25519.KeyAgreement.PrivateKey,
        random: [UInt8],
        hello: inout [UInt8]
    ) -> [UInt8]? {
        guard hello.count >= 71, serverPublicKey.count == 32, random.count == 32 else {
            return nil
        }
        // 统一清零 session_id 占位作为 AEAD AAD（对齐 xtls/reality tls.go）
        for i in 39..<71 { hello[i] = 0 }

        guard let peerPub = try? Curve25519.KeyAgreement.PublicKey(rawRepresentation: serverPublicKey),
              let sharedSecret = try? clientPrivateKey.sharedSecretFromKeyAgreement(with: peerPub)
        else { return nil }
        let sharedBytes = sharedSecret.withUnsafeBytes { Array($0) }
        guard sharedBytes.count == 32 else { return nil }

        let salt = Array(random[0..<20])
        let info = Array("REALITY".utf8)
        let prk = RTLCrypto.hkdfExtract(.sha256, salt: salt, ikm: sharedBytes)
        let authKey = RTLCrypto.hkdfExpand(.sha256, prk: prk, info: info, length: 32)
        guard authKey.count == 32 else { return nil }

        // session_id 前 16 字节布局（对齐 mihomo component/tls/reality.go）：
        //   1) 8B 大端 unix 时间戳写入 plain[0..<8]
        //   2) 版本号覆盖 plain[0..<3]（plain[3] 保留时间戳字节）
        //   3) shortId（<=8B）写入 plain[8..<16]
        var plain = [UInt8](repeating: 0, count: 16)
        let now = UInt64(max(0, Int64(Date().timeIntervalSince1970)))
        for i in 0..<8 {
            plain[i] = UInt8((now >> (8 * (7 - i))) & 0xff)
        }
        plain[0] = clientVersion[0]
        plain[1] = clientVersion[1]
        plain[2] = clientVersion[2]
        let sidLen = min(shortId.count, 8)
        for i in 0..<sidLen {
            plain[8 + i] = shortId[i]
        }

        let iv = Array(random[20..<32])
        guard let sealed = RTLCrypto.aeadSeal(
            .aes256GCM, key: authKey, iv: iv, seq: 0, aad: hello, plaintext: plain
        ), sealed.count == 32 else {
            return nil
        }
        for i in 0..<32 {
            hello[39 + i] = sealed[i]
        }
        return authKey
    }

    enum CertVerifyResult {
        case valid(edPublicKey: [UInt8])
        case realCert
        case parseError
    }

    /// 校验服务端 REALITY 临时证书：叶证书公钥必须是 Ed25519，且
    /// `certificate.signature == HMAC-SHA512(authKey, edPublicKey32)`。
    static func verifyEphemeralCert(der: [UInt8], authKey: [UInt8]) -> CertVerifyResult {
        guard let parsed = RTLASN1.parseX509KeyAndSignature(der) else {
            return .parseError
        }
        guard parsed.algorithmOID == RTLASN1.oidEd25519,
              parsed.publicKeyBits.count == 32
        else {
            return .realCert
        }
        guard parsed.signatureBits.count == 64 else {
            return .realCert
        }
        let expected = RTLCrypto.hmacSHA512(key: authKey, data: parsed.publicKeyBits)
        guard expected.count == 64 else {
            return .parseError
        }
        if RTLByteOps.constantTimeEqual(expected, parsed.signatureBits) {
            return .valid(edPublicKey: parsed.publicKeyBits)
        }
        return .realCert
    }
}

// MARK: - Certificate Chain & CertificateVerify Verification (Security + CryptoKit)

internal enum RTLCertVerifier {
    /// 系统信任链 + 主机名校验（禁止联网拉取 OCSP/CRL，避免阻塞数据面握手）。
    /// 返回 nil 表示通过，否则返回失败原因。
    static func verifyChain(ders: [[UInt8]], hostname: String) -> String? {
        guard !ders.isEmpty else { return "服务端没有证书" }
        var certs = [SecCertificate]()
        certs.reserveCapacity(ders.count)
        for der in ders {
            guard let cert = SecCertificateCreateWithData(nil, Data(der) as CFData) else {
                return "证书 DER 解析失败"
            }
            certs.append(cert)
        }
        let hostCF: CFString? = hostname.isEmpty ? nil : (hostname as CFString)
        let policy = SecPolicyCreateSSL(true, hostCF)
        var trustRef: SecTrust?
        let status = SecTrustCreateWithCertificates(certs as CFArray, policy, &trustRef)
        guard status == errSecSuccess, let trust = trustRef else {
            return "SecTrust 创建失败"
        }
        SecTrustSetNetworkFetchAllowed(trust, false)
        var cfError: CFError?
        let ok = SecTrustEvaluateWithError(trust, &cfError)
        if !ok {
            if let err = cfError {
                return (CFErrorCopyDescription(err) as String?) ?? "证书链/主机名校验失败"
            }
            return "证书链/主机名校验失败"
        }
        return nil
    }

    /// 校验 TLS 1.3 CertificateVerify 签名：
    ///   - ECDSA P-256 / P-384 / P-521 与 Ed25519 使用 CryptoKit
    ///   - RSA-PSS (SHA-256 / SHA-384 / SHA-512) 使用 Security.framework `SecKeyVerifySignature`
    /// 返回 nil 表示通过，否则返回失败原因。
    static func verifyCertificateVerify(
        leafDER: [UInt8],
        scheme: UInt16,
        content: [UInt8],
        signature: [UInt8]
    ) -> String? {
        switch scheme {
        case 0x0403: // ecdsa_secp256r1_sha256
            guard let parsed = RTLASN1.parseX509KeyAndSignature(leafDER),
                  parsed.algorithmOID == RTLASN1.oidECPublicKey
            else { return "证书不是 ECDSA" }
            do {
                let pub = try P256.Signing.PublicKey(x963Representation: parsed.publicKeyBits)
                let sig = try P256.Signing.ECDSASignature(derRepresentation: signature)
                return pub.isValidSignature(sig, for: content) ? nil : "CertificateVerify 签名校验失败"
            } catch {
                return "CertificateVerify ECDSA P-256 验签失败"
            }

        case 0x0503: // ecdsa_secp384r1_sha384
            guard let parsed = RTLASN1.parseX509KeyAndSignature(leafDER),
                  parsed.algorithmOID == RTLASN1.oidECPublicKey
            else { return "证书不是 ECDSA" }
            do {
                let pub = try P384.Signing.PublicKey(x963Representation: parsed.publicKeyBits)
                let sig = try P384.Signing.ECDSASignature(derRepresentation: signature)
                return pub.isValidSignature(sig, for: content) ? nil : "CertificateVerify 签名校验失败"
            } catch {
                return "CertificateVerify ECDSA P-384 验签失败"
            }

        case 0x0603: // ecdsa_secp521r1_sha512
            guard let parsed = RTLASN1.parseX509KeyAndSignature(leafDER),
                  parsed.algorithmOID == RTLASN1.oidECPublicKey
            else { return "证书不是 ECDSA" }
            do {
                let pub = try P521.Signing.PublicKey(x963Representation: parsed.publicKeyBits)
                let sig = try P521.Signing.ECDSASignature(derRepresentation: signature)
                return pub.isValidSignature(sig, for: content) ? nil : "CertificateVerify 签名校验失败"
            } catch {
                return "CertificateVerify ECDSA P-521 验签失败"
            }

        case 0x0807: // ed25519
            guard let parsed = RTLASN1.parseX509KeyAndSignature(leafDER),
                  parsed.algorithmOID == RTLASN1.oidEd25519,
                  parsed.publicKeyBits.count == 32
            else { return "证书不是 Ed25519" }
            do {
                let pub = try Curve25519.Signing.PublicKey(rawRepresentation: parsed.publicKeyBits)
                return pub.isValidSignature(signature, for: content) ? nil : "CertificateVerify 签名校验失败"
            } catch {
                return "CertificateVerify Ed25519 验签失败"
            }

        case 0x0804, 0x0805, 0x0806: // rsa_pss_rsae_sha256 / sha384 / sha512
            guard let cert = SecCertificateCreateWithData(nil, Data(leafDER) as CFData),
                  let secKey = SecCertificateCopyKey(cert)
            else {
                return "证书没有公钥"
            }
            let algorithm: SecKeyAlgorithm
            switch scheme {
            case 0x0804: algorithm = .rsaSignatureMessagePSSSHA256
            case 0x0805: algorithm = .rsaSignatureMessagePSSSHA384
            default:     algorithm = .rsaSignatureMessagePSSSHA512
            }
            guard SecKeyIsAlgorithmSupported(secKey, .verify, algorithm) else {
                return "证书不是 RSA 或不支持 RSA-PSS"
            }
            var cfError: Unmanaged<CFError>?
            let ok = SecKeyVerifySignature(
                secKey,
                algorithm,
                Data(content) as CFData,
                Data(signature) as CFData,
                &cfError
            )
            return ok ? nil : "CertificateVerify 签名校验失败"

        default:
            return "不支持的 CertificateVerify 签名方案"
        }
    }

    static func verifyEd25519(publicKey: [UInt8], content: [UInt8], signature: [UInt8]) -> Bool {
        guard publicKey.count == 32, signature.count == 64,
              let pub = try? Curve25519.Signing.PublicKey(rawRepresentation: publicKey)
        else { return false }
        return pub.isValidSignature(signature, for: content)
    }
}
