//
// SwiftTLSX509Bridge.swift
// 连接 SwiftX509（ASN.1 / X.509 / PKCS#12 / SecTrust / OpenVPN 策略校验）与 SwiftTLS 核心引擎。
//

import CryptoKit
import Foundation
import Security

// MARK: - SwiftTLSPrivateKey -> SwiftTLSPrivateKeySigner

public extension SwiftTLSPrivateKey {
    /// 将解析后的纯 Swift 私钥转换为 `SwiftTLSPrivateKeySigner`，供客户端 mTLS 和服务端 MITM 握手签名使用。
    func makeTLSSigner() throws -> any SwiftTLSPrivateKeySigner {
        switch self {
        case .p256(let key):
            return SwiftTLSP256Signer(privateKey: key)
        case .p384(let key):
            return SwiftTLSP384Signer(privateKey: key)
        case .p521(let key):
            return SwiftTLSP521Signer(privateKey: key)
        case .ed25519(let key):
            return SwiftTLSEd25519Signer(privateKey: key)
        case .rsa(let pkcs1DER, _):
            let attrs: [CFString: Any] = [
                kSecAttrKeyType: kSecAttrKeyTypeRSA,
                kSecAttrKeyClass: kSecAttrKeyClassPrivate,
            ]
            var cfErr: Unmanaged<CFError>?
            guard let secKey = SecKeyCreateWithData(pkcs1DER as CFData, attrs as CFDictionary, &cfErr) else {
                let desc = (cfErr?.takeRetainedValue() as Error?)?.localizedDescription ?? "无法创建 RSA SecKey"
                throw SwiftTLSError.config("RSA 私钥加载失败：\(desc)")
            }
            return try SwiftTLSSecKeySigner(secKey: secKey)
        }
    }
}

/// 基于 CryptoKit P-521 的签名器。
public struct SwiftTLSP521Signer: SwiftTLSPrivateKeySigner {
    private let privateKey: P521.Signing.PrivateKey

    public init(privateKey: P521.Signing.PrivateKey) {
        self.privateKey = privateKey
    }

    public var supportedSchemes: [SwiftTLSSignatureScheme] {
        [.ecdsaSecp521r1SHA512]
    }

    public func sign(content: Data, scheme: SwiftTLSSignatureScheme) throws -> Data {
        guard scheme == .ecdsaSecp521r1SHA512 else {
            throw SwiftTLSError.handshake("P-521 signer does not support scheme 0x\(String(scheme.rawValue, radix: 16))")
        }
        let sig = try privateKey.signature(for: content)
        return sig.derRepresentation
    }
}

// MARK: - SwiftX509 Identity & Verifier Bridges

public enum SwiftTLSX509Bridge {
    /// 从 PEM 证书链与私钥构建 `SwiftTLSCertificateIdentity`（校验密钥与叶证书匹配）。
    public static func makeIdentity(certPEM: String, keyPEM: String) throws -> SwiftTLSCertificateIdentity {
        if SwiftPEM.isEncryptedPrivateKeyPEM(keyPEM) {
            throw SwiftTLSError.config("private-key 已加密（不支持带密码私钥）")
        }
        let chain: [Data]
        do {
            chain = try SwiftX509PEM.parseCertificateChain(pem: certPEM)
        } catch {
            throw SwiftTLSError.config("certificate 解析失败：\(error.localizedDescription)")
        }
        let key: SwiftTLSPrivateKey
        do {
            key = try SwiftTLSPrivateKey.parsePEM(keyPEM)
        } catch {
            throw SwiftTLSError.config("private-key 解析失败：\(error.localizedDescription)")
        }
        guard let leaf = chain.first, key.matchesCertificate(leaf) else {
            throw SwiftTLSError.config("certificate 与 private-key 不匹配")
        }
        let signer = try key.makeTLSSigner()
        return SwiftTLSCertificateIdentity(certificateChainDER: chain, signer: signer)
    }

    /// 从 DER 证书链与私钥 DER 构建 `SwiftTLSCertificateIdentity`；若证书链为空则自动签发自签证书（供 MASQUE 使用）。
    public static func makeIdentity(certChainDER: [Data], keyDER: Data) throws -> SwiftTLSCertificateIdentity {
        let key: SwiftTLSPrivateKey
        do {
            key = try SwiftTLSPrivateKey.parseDER(keyDER)
        } catch {
            throw SwiftTLSError.config("private-key DER 解析失败：\(error.localizedDescription)")
        }
        let chain: [Data]
        if certChainDER.isEmpty {
            do {
                let selfSigned = try SwiftX509Generator.createSelfSignedCertificate(privateKeyDER: keyDER)
                chain = [selfSigned]
            } catch {
                throw SwiftTLSError.config("自签客户端证书生成失败：\(error.localizedDescription)")
            }
        } else {
            guard key.matchesCertificate(certChainDER[0]) else {
                throw SwiftTLSError.config("客户端证书与私钥不匹配")
            }
            chain = certChainDER
        }
        let signer = try key.makeTLSSigner()
        return SwiftTLSCertificateIdentity(certificateChainDER: chain, signer: signer)
    }

    /// 供 `SwiftTLSClient` / `SwiftQUICTLSClient` 使用的默认证书链校验器（完整对齐 BoringTLS + OpenVPN 语义）。
    public static let certificateVerifier: SwiftTLSCertificateVerifyHandler = { chainDER, ctx in
        guard !chainDER.isEmpty else {
            throw SwiftTLSError.certificate("服务端没有提供证书")
        }
        let leafSubject = (try? SwiftX509Certificate(der: chainDER[0]))?.openVPNSubjectString

        // OpenVPN 私有 CA 路径（当提供 rootCAPEM 或 remoteCertTLS / verifyX509Name 时）
        if let rootCAPEM = ctx.rootCAPEM, !rootCAPEM.isEmpty {
            let anchors: [Data]
            do {
                anchors = try SwiftX509PEM.parseCertificateChain(pem: rootCAPEM)
            } catch {
                throw SwiftTLSError.config("CA PEM 解析失败：\(error.localizedDescription)")
            }
            let remoteRole: OpenVPNRemoteCertTLS? = ctx.remoteCertTLS.flatMap { OpenVPNRemoteCertTLS(rawValue: $0.lowercased()) }
            let nameType: OpenVPNVerifyX509NameType = ctx.verifyX509NameType.flatMap {
                OpenVPNVerifyX509NameType(rawValue: $0.lowercased())
            } ?? .subject
            do {
                try SwiftX509Verifier.verifyOpenVPNPeer(
                    chainDER: chainDER,
                    caAnchorsDER: anchors,
                    remoteCertTLS: remoteRole,
                    verifyX509Name: ctx.verifyX509Name,
                    verifyX509NameType: nameType
                )
            } catch {
                throw SwiftTLSError.certificate(error.localizedDescription)
            }
            return SwiftTLSCertificateVerifyResult(peerSubject: leafSubject)
        }

        // BoringTLS / QUIC / mihomo 通用路径
        let verifyOpts = SwiftX509VerifyOptions(
            serverName: ctx.serverName.isEmpty ? nil : ctx.serverName,
            skipVerify: ctx.skipVerify,
            fingerprintSHA256Hex: ctx.fingerprintSHA256Hex,
            pinnedServerPublicKeyDER: ctx.pinnedServerPublicKeyDER,
            nameCertVerify: ctx.verifyHost,
            rootCADER: ctx.rootCADER
        )
        do {
            try SwiftX509Verifier.verifyPeer(chainDER: chainDER, options: verifyOpts)
        } catch {
            throw SwiftTLSError.certificate(error.localizedDescription)
        }
        return SwiftTLSCertificateVerifyResult(peerSubject: leafSubject)
    }

    /// 供 `SwiftTLSClient` / `SwiftQUICTLSClient` 使用的 `CertificateVerify` 验签器。
    public static let signatureVerifier: SwiftTLSSignatureVerifyHandler = { certDER, signature, content, scheme in
        do {
            try SwiftX509Verifier.verifyCertificateVerifySignature(
                certificateDER: certDER,
                signature: signature,
                content: content,
                algorithm: scheme.rawValue
            )
        } catch {
            throw SwiftTLSError.handshake("CertificateVerify 验签失败：\(error.localizedDescription)")
        }
    }
}
