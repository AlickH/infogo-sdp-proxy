//
// OpenVPNTLS.swift
// 纯 Swift 实现的 OpenVPN 控制通道 TLS 客户端（完全替代 OpenVPNTLS.mm / BoringSSL）。
// 保持与原 OpenVPNTLS.h 100% 兼容的 Swift 侧符号签名，OpenVPNEngine 零改动。
//

import Foundation

public let OVPNTLSErrorDomain: String = "OpenVPNTLS"

private func makeOVPNTLSError(_ message: String, code: Int = 1) -> NSError {
    NSError(domain: OVPNTLSErrorDomain, code: code, userInfo: [NSLocalizedDescriptionKey: message])
}

/// OpenVPN 控制通道的字节流接口。
public protocol OVPNTLSIO: AnyObject {
    /// 读最多 max 字节；deadline 到返回 nil，通道关闭也返回 nil。
    func readTLS(_ max: UInt, deadline: Date) -> Data?
    /// 把 TLS 记录写进控制通道。
    func writeTLS(_ data: Data) throws
    /// 控制通道是否已关闭。
    func isTLSClosed() -> Bool
}

public enum OVPNTLSReadStatus: Int, Sendable {
    case OK = 0
    case timeout = 1
    case closed = 2
    case error = 3
}

/// 一次 TLS 读取的结果：显式区分「超时」与「错误」。
public final class OVPNTLSReadResult: NSObject, @unchecked Sendable {
    public let status: OVPNTLSReadStatus
    public let data: Data?
    public let error: NSError?

    fileprivate init(status: OVPNTLSReadStatus, data: Data? = nil, error: NSError? = nil) {
        self.status = status
        self.data = data
        self.error = error
        super.init()
    }
}

/// OpenVPN 控制通道上的 TLS 客户端（纯 Swift `SwiftTLSClient` + 私有 CA / EKU / verify-x509-name）。
public final class OVPNTLSClient: NSObject {
    private let io: OVPNTLSIO
    private let client: SwiftTLSClient
    private let closeLock = NSLock()
    private var _closed = false

    private var isClosed: Bool {
        closeLock.lock()
        defer { closeLock.unlock() }
        return _closed
    }

    public var isHandshakeComplete: Bool { client.handshakeComplete }
    public var handshakeComplete: Bool { client.handshakeComplete }
    public var negotiatedVersion: String? { client.negotiatedVersion }
    public var negotiatedCipher: String? { client.negotiatedCipher }
    public var peerSubject: String? { client.peerSubject }

    public init(
        io: OVPNTLSIO,
        caPEM: String,
        clientCert: String?,
        clientKey: String?,
        minimumVersion: String?,
        remoteCertTLS: String?,
        verifyX509Name: String?,
        verifyX509NameType: String?
    ) throws {
        // 1. 预先校验 CA PEM（配置错误在 init 阶段立即失败）
        let trimmedCA = caPEM.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedCA.isEmpty else {
            throw makeOVPNTLSError("缺少 OpenVPN CA 证书")
        }
        do {
            let anchors = try SwiftX509PEM.parseCertificateChain(pem: trimmedCA)
            guard !anchors.isEmpty else {
                throw makeOVPNTLSError("CA PEM 中没有有效证书")
            }
        } catch let err {
            throw makeOVPNTLSError("CA PEM 解析失败：\(err.localizedDescription)")
        }

        // 2. 校验可选客户端证书与私钥
        var identity: SwiftTLSCertificateIdentity?
        let hasCert = !(clientCert?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ?? true)
        let hasKey = !(clientKey?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ?? true)
        if hasCert || hasKey {
            guard hasCert, hasKey, let certPEM = clientCert, let keyPEM = clientKey else {
                throw makeOVPNTLSError("客户端证书与私钥必须成对提供")
            }
            do {
                identity = try SwiftTLSX509Bridge.makeIdentity(certPEM: certPEM, keyPEM: keyPEM)
            } catch let err {
                throw makeOVPNTLSError(err.localizedDescription)
            }
        }

        // 3. 校验 remote-cert-tls 与 verify-x509-name-type 枚举值
        let normalizedRemoteCertTLS: String?
        if let raw = remoteCertTLS?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(), !raw.isEmpty {
            guard OpenVPNRemoteCertTLS(rawValue: raw) != nil else {
                throw makeOVPNTLSError("不支持的 remote-cert-tls 值：\(raw)")
            }
            normalizedRemoteCertTLS = raw
        } else {
            normalizedRemoteCertTLS = nil
        }

        let trimmedVerifyName = verifyX509Name?.trimmingCharacters(in: .whitespacesAndNewlines)
        let effectiveVerifyName: String? = (trimmedVerifyName?.isEmpty == false) ? trimmedVerifyName : nil

        let normalizedNameType: String?
        if let raw = verifyX509NameType?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(), !raw.isEmpty {
            guard effectiveVerifyName != nil else {
                throw makeOVPNTLSError("指定了 verify-x509-name 类型「\(raw)」但缺少 verify-x509-name 期望值")
            }
            guard OpenVPNVerifyX509NameType(rawValue: raw) != nil else {
                throw makeOVPNTLSError("不支持的 verify-x509-name 类型：\(raw)")
            }
            normalizedNameType = raw
        } else {
            normalizedNameType = nil
        }

        // 4. 校验最低 TLS 版本
        let normalizedMinVer: String?
        if let raw = minimumVersion?.trimmingCharacters(in: .whitespacesAndNewlines), !raw.isEmpty {
            switch raw.lowercased() {
            case "1.0", "tls1.0", "tlsv1.0", "1.1", "tls1.1", "tlsv1.1":
                NSLog("[OpenVPNTLS] 警告：tls-version-min=%@ 低于纯 Swift TLS 最低支持版本，已按 TLS 1.2 处理", raw)
                normalizedMinVer = "1.2"
            case "1.2", "tls1.2", "tlsv1.2":
                normalizedMinVer = "1.2"
            case "1.3", "tls1.3", "tlsv1.3":
                normalizedMinVer = "1.3"
            default:
                throw makeOVPNTLSError("不支持的 tls-version-min：\(raw)（仅支持 1.0 / 1.1 / 1.2 / 1.3）")
            }
        } else {
            normalizedMinVer = nil
        }

        let opts = SwiftTLSClientOptions(
            serverName: "",
            skipVerify: false,
            clientIdentity: identity,
            rootCAPEM: trimmedCA,
            minTLSVersion: normalizedMinVer,
            remoteCertTLS: normalizedRemoteCertTLS,
            verifyX509Name: effectiveVerifyName,
            verifyX509NameType: normalizedNameType,
            certificateVerifier: SwiftTLSX509Bridge.certificateVerifier,
            signatureVerifier: SwiftTLSX509Bridge.signatureVerifier
        )

        do {
            self.client = try SwiftTLSClient(options: opts)
        } catch let err {
            throw makeOVPNTLSError(err.localizedDescription)
        }
        self.io = io
        super.init()
    }

    public func handshake(deadline: Date) throws {
        while !client.handshakeComplete {
            if isClosed || io.isTLSClosed() {
                throw makeOVPNTLSError("控制通道已关闭")
            }
            let status: SwiftTLSIOStatus
            do {
                status = try client.handshake()
            } catch let err {
                try? flushOutput()
                throw makeOVPNTLSError(err.localizedDescription)
            }
            try flushOutput()
            switch status {
            case .ok:
                return
            case .closed:
                throw makeOVPNTLSError("TLS 握手时对端关闭连接")
            case .wantRead:
                if Date() >= deadline {
                    throw makeOVPNTLSError("TLS 握手超时")
                }
                guard let chunk = io.readTLS(16384, deadline: deadline), !chunk.isEmpty else {
                    if io.isTLSClosed() {
                        throw makeOVPNTLSError("控制通道已关闭")
                    }
                    throw makeOVPNTLSError("TLS 握手超时")
                }
                client.feedInput(chunk)
            case .wantWrite:
                try flushOutput()
            case .error:
                throw makeOVPNTLSError("TLS 握手失败")
            }
        }
    }

    public func readMax(_ max: UInt, deadline: Date) -> OVPNTLSReadResult {
        if isClosed || io.isTLSClosed() {
            return OVPNTLSReadResult(status: .closed)
        }
        while true {
            do {
                let (status, data) = try client.read(maxLength: Int(max))
                // 明文已从核心缓冲消费：flush 失败不得丢弃已读明文，仅在无数据返回时上报错误。
                var flushError: Error?
                do {
                    try flushOutput()
                } catch {
                    flushError = error
                }
                switch status {
                case .ok:
                    return OVPNTLSReadResult(status: .OK, data: data)
                case .closed:
                    if let flushError {
                        return OVPNTLSReadResult(status: .error, error: makeOVPNTLSError(flushError.localizedDescription))
                    }
                    return OVPNTLSReadResult(status: .closed)
                case .wantRead:
                    if let flushError {
                        return OVPNTLSReadResult(status: .error, error: makeOVPNTLSError(flushError.localizedDescription))
                    }
                    if Date() >= deadline {
                        return OVPNTLSReadResult(status: .timeout)
                    }
                    guard let chunk = io.readTLS(16384, deadline: deadline), !chunk.isEmpty else {
                        if io.isTLSClosed() {
                            return OVPNTLSReadResult(status: .closed)
                        }
                        return OVPNTLSReadResult(status: .timeout)
                    }
                    client.feedInput(chunk)
                case .wantWrite:
                    try flushOutput()
                case .error:
                    return OVPNTLSReadResult(status: .error, error: makeOVPNTLSError("TLS 读取失败"))
                }
            } catch let err {
                return OVPNTLSReadResult(status: .error, error: makeOVPNTLSError(err.localizedDescription))
            }
        }
    }

    public func write(_ data: Data, deadline: Date) throws {
        if isClosed || io.isTLSClosed() {
            throw makeOVPNTLSError("控制通道已关闭")
        }
        if Date() >= deadline {
            throw makeOVPNTLSError("TLS 写入超时")
        }
        do {
            _ = try client.write(data)
            try flushOutput()
        } catch let err {
            throw makeOVPNTLSError(err.localizedDescription)
        }
    }

    /// 标记关闭。不发送 close_notify（与原 OpenVPNTLS.h 语义一致）。
    public func close() {
        closeLock.lock()
        _closed = true
        closeLock.unlock()
    }

    /// RFC 5705 / RFC 8446 §7.5 Keying Material Exporter（支持 OpenVPN EKM 密钥导出）。
    /// `context == nil` 表示无 context（TLS 1.2 省略长度头），与非空的空 Data 严格区分。
    public func exportKeyingMaterial(label: Data, context: Data? = nil, length: Int) -> Data? {
        guard !isClosed else { return nil }
        return client.exportKeyingMaterial(label: label, context: context, length: length)
    }

#if OVPN_TLS_SELFTEST
    public func sendKeyUpdateForTesting() throws {
        do {
            try client.sendKeyUpdate(requestUpdate: false)
            try flushOutput()
        } catch let err {
            throw makeOVPNTLSError(err.localizedDescription)
        }
    }
#endif

    /// flush 失败时保留的待发密文：takeOutput 已把 chunk 移出核心，写失败必须存回重试，
    /// 否则 KeyUpdate 响应等字节静默丢失导致密钥失步。
    private var pendingFlushData = Data()

    private func flushOutput() throws {
        if !pendingFlushData.isEmpty {
            let pending = pendingFlushData
            pendingFlushData = Data()
            do {
                try io.writeTLS(pending)
            } catch {
                pendingFlushData = pending
                throw error
            }
        }
        while let out = client.takeOutput(), !out.isEmpty {
            do {
                try io.writeTLS(out)
            } catch {
                pendingFlushData = out
                throw error
            }
        }
    }
}
