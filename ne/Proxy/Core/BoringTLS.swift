//
// BoringTLS.swift
// 纯 Swift 实现的通用 TLS 客户端桥（完全替代 BoringTLS.mm / BoringSSL）。
// 保持与原 BoringTLS.h 100% 兼容的 Swift 侧符号签名，BoringTLSStream 与全部拨号器零改动。
//

import Foundation

public let BoringTLSErrorDomain: String = "BoringTLS"

public enum BoringTLSErrorCode: Int, Sendable {
    case config = 1
    case handshake = 2
    case certificate = 3
    case ECH = 4
    case read = 5
    case write = 6
    case closed = 7
}

private func makeBoringTLSError(_ code: BoringTLSErrorCode, _ message: String) -> NSError {
    NSError(
        domain: BoringTLSErrorDomain,
        code: code.rawValue,
        userInfo: [NSLocalizedDescriptionKey: message]
    )
}

private func mapSwiftTLSError(_ err: Error, fallback: BoringTLSErrorCode = .handshake) -> NSError {
    if let ns = err as NSError?, ns.domain == BoringTLSErrorDomain {
        return ns
    }
    if let tlsErr = err as? SwiftTLSError {
        switch tlsErr {
        case .config(let msg):
            return makeBoringTLSError(.config, msg)
        case .handshake(let msg):
            return makeBoringTLSError(.handshake, msg)
        case .certificate(let msg):
            return makeBoringTLSError(.certificate, msg)
        case .ech(let msg):
            return makeBoringTLSError(.ECH, msg)
        case .echRejected:
            return makeBoringTLSError(.ECH, "服务端拒绝 ECH（已 fail-closed 中止握手）")
        case .read(let msg):
            return makeBoringTLSError(.read, msg)
        case .write(let msg):
            return makeBoringTLSError(.write, msg)
        case .closed:
            return makeBoringTLSError(.closed, "TLS connection closed")
        case .alert(let desc, let detail):
            return makeBoringTLSError(fallback, "TLS alert \(desc): \(detail)")
        case .internalError(let msg):
            return makeBoringTLSError(fallback, msg)
        }
    }
    return makeBoringTLSError(fallback, err.localizedDescription)
}

/// 是否是「配置不合法」类错误（Swift 侧据此选 badConfig/transport）。
public func BoringTLSIsConfigurationError(_ error: NSError?) -> Bool {
    guard let error else { return false }
    return error.domain == BoringTLSErrorDomain && error.code == BoringTLSErrorCode.config.rawValue
}

/// 从 EC 私钥（SEC1/PKCS8 DER）生成自签客户端证书（DER，供 MASQUE/WARP 使用）。
public func BoringTLSCreateSelfSignedCertificate(
    _ privateKeyDER: Data,
    _ error: AutoreleasingUnsafeMutablePointer<NSError?>?
) -> Data? {
    do {
        return try SwiftX509Generator.createSelfSignedCertificate(privateKeyDER: privateKeyDER)
    } catch let err {
        error?.pointee = makeBoringTLSError(.config, err.localizedDescription)
        return nil
    }
}

/// 非阻塞三态：与原 BoringTLS.h 同构。
public enum BoringTLSStatus: Int, Sendable {
    case OK = 0
    case wantRead = 1
    case wantWrite = 2
    case closed = 3
    case error = 4

    fileprivate init(_ st: SwiftTLSIOStatus) {
        switch st {
        case .ok: self = .OK
        case .wantRead: self = .wantRead
        case .wantWrite: self = .wantWrite
        case .closed: self = .closed
        case .error: self = .error
        }
    }
}

/// TLS 修饰器参数。所有 PEM 文本 / 路径解析在 Swift 侧完成。
public final class BoringTLSOptions: NSObject {
    public var serverName: String = ""
    public var skipVerify: Bool = false
    public var alpn: [String] = []
    public var clientCertificatePEM: String?
    public var clientPrivateKeyPEM: String?
    public var clientCertificateDER: Data?
    public var clientPrivateKeyDER: Data?
    public var pinnedServerPublicKeyDER: Data?
    public var echConfigList: Data?
    public var fingerprintHex: String?
    public var nameCertVerify: String?
    public var rootCADER: Data?
    public var maxTLSVersion: String?

    public override init() {
        super.init()
    }
}

/// 一条 TLS 客户端会话（纯 Swift `SwiftTLSClient` 驱动）。
public final class BoringTLSClient: NSObject {
    private let client: SwiftTLSClient

    public init(options: BoringTLSOptions) throws {
        var clientIdentity: SwiftTLSCertificateIdentity?
        let hasCertPEM = !(options.clientCertificatePEM?.isEmpty ?? true)
        let hasKeyPEM = !(options.clientPrivateKeyPEM?.isEmpty ?? true)
        let hasCertDER = !(options.clientCertificateDER?.isEmpty ?? true)
        let hasKeyDER = !(options.clientPrivateKeyDER?.isEmpty ?? true)

        if hasCertPEM || hasKeyPEM {
            guard hasCertPEM, hasKeyPEM,
                  let certPEM = options.clientCertificatePEM,
                  let keyPEM = options.clientPrivateKeyPEM else {
                throw makeBoringTLSError(.config, "客户端证书与私钥 PEM 必须成对提供")
            }
            do {
                clientIdentity = try SwiftTLSX509Bridge.makeIdentity(certPEM: certPEM, keyPEM: keyPEM)
            } catch {
                throw mapSwiftTLSError(error, fallback: .config)
            }
        } else if hasKeyDER, let keyDER = options.clientPrivateKeyDER {
            let chainDER: [Data] = options.clientCertificateDER.flatMap { $0.isEmpty ? nil : [$0] } ?? []
            do {
                clientIdentity = try SwiftTLSX509Bridge.makeIdentity(certChainDER: chainDER, keyDER: keyDER)
            } catch {
                throw mapSwiftTLSError(error, fallback: .config)
            }
        } else if hasCertDER {
            throw makeBoringTLSError(.config, "提供了 clientCertificateDER 但缺少 clientPrivateKeyDER")
        }

        if let rootCADER = options.rootCADER, !rootCADER.isEmpty {
            do {
                _ = try SwiftX509Certificate(der: rootCADER)
            } catch {
                throw makeBoringTLSError(.config, "rootCADER 解析失败：\(error.localizedDescription)")
            }
        }

        let swiftOpts = SwiftTLSClientOptions(
            serverName: options.serverName,
            skipVerify: options.skipVerify,
            alpn: options.alpn,
            clientIdentity: clientIdentity,
            pinnedServerPublicKeyDER: options.pinnedServerPublicKeyDER,
            echConfigList: options.echConfigList,
            fingerprintHex: options.fingerprintHex,
            nameCertVerify: options.nameCertVerify,
            rootCADER: options.rootCADER,
            maxTLSVersion: options.maxTLSVersion,
            certificateVerifier: SwiftTLSX509Bridge.certificateVerifier,
            signatureVerifier: SwiftTLSX509Bridge.signatureVerifier
        )

        do {
            self.client = try SwiftTLSClient(options: swiftOpts)
        } catch {
            throw mapSwiftTLSError(error, fallback: .config)
        }
        super.init()
    }

    public var handshakeComplete: Bool { client.handshakeComplete }
    public var echAccepted: Bool { client.echAccepted }
    public var negotiatedVersion: String? { client.negotiatedVersion }
    public var negotiatedCipher: String? { client.negotiatedCipher }
    public var peerSubject: String? { client.peerSubject }
    public var negotiatedALPN: String? { client.negotiatedALPN }

    public func handshake(_ error: AutoreleasingUnsafeMutablePointer<NSError?>?) -> BoringTLSStatus {
        do {
            let status = try client.handshake()
            return BoringTLSStatus(status)
        } catch let err {
            error?.pointee = mapSwiftTLSError(err, fallback: .handshake)
            return .error
        }
    }

    public func feedInput(_ data: Data) {
        client.feedInput(data)
    }

    public func takeOutput() -> Data? {
        client.takeOutput()
    }

    public func readMax(
        _ maxLength: UInt,
        data: AutoreleasingUnsafeMutablePointer<NSData?>,
        error: AutoreleasingUnsafeMutablePointer<NSError?>?
    ) -> BoringTLSStatus {
        do {
            let (status, chunk) = try client.read(maxLength: Int(maxLength))
            data.pointee = chunk as NSData?
            return BoringTLSStatus(status)
        } catch let err {
            data.pointee = nil
            error?.pointee = mapSwiftTLSError(err, fallback: .read)
            return .error
        }
    }

    public func write(
        _ data: Data,
        consumed: UnsafeMutablePointer<UInt>,
        error: AutoreleasingUnsafeMutablePointer<NSError?>?
    ) -> BoringTLSStatus {
        do {
            let (status, n) = try client.write(data)
            consumed.pointee = UInt(n)
            return BoringTLSStatus(status)
        } catch let err {
            consumed.pointee = 0
            error?.pointee = mapSwiftTLSError(err, fallback: .write)
            return .error
        }
    }

    public func sendCloseNotify(
        _ error: AutoreleasingUnsafeMutablePointer<NSError?>?
    ) -> BoringTLSStatus {
        do {
            let status = try client.sendCloseNotify()
            return BoringTLSStatus(status)
        } catch let err {
            error?.pointee = mapSwiftTLSError(err, fallback: .write)
            return .error
        }
    }
}
