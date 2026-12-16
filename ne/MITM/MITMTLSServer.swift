//
// MITMTLSServer.swift
// 纯 Swift 实现的 MITM TLS 服务端桥（完全替代 MITMTLSServer.mm / BoringSSL）。
// 保持与原 MITMTLSServer.h 100% 兼容的 Swift 侧符号签名，MITMRuntime/MITMInterceptor/MITMTLSStream 零改动。
//

import Foundation

public let MITMTLSErrorDomain: String = "MITMTLSServer"

public enum MITMTLSIOStatus: Int, Sendable {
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

private func makeMITMError(_ message: String, code: Int = 1) -> NSError {
    NSError(domain: MITMTLSErrorDomain, code: code, userInfo: [NSLocalizedDescriptionKey: message])
}

// MARK: - 内部 MITM 服务端上下文（持有 CA、叶证书 LRU 缓存、SwiftTLSServerContext）

private final class MITMTLSServerBox: @unchecked Sendable {
    let caCertDER: Data
    let caKey: SwiftTLSPrivateKey
    let caAKIValueDER: Data?
    let context: SwiftTLSServerContext

    private let cacheLock = NSLock()
    private var leafCache: [String: (identity: SwiftTLSCertificateIdentity, expiresAt: Date)] = [:]
    private var leafCacheOrder: [String] = []
    private let maxCachedLeaves = 512
    private let leafCacheTTL: TimeInterval = 29 * 86400

    init(caCertDER: Data, caKey: SwiftTLSPrivateKey) throws {
        self.caCertDER = caCertDER
        self.caKey = caKey
        self.caAKIValueDER = try? SwiftX509Generator.makeAuthorityKeyIdentifierValueDER(caCertDER: caCertDER)

        // SwiftTLSServerContext 需要闭包引用 self，先用临时占位初始化后再挂接
        let boxRef = WeakBox()
        self.context = SwiftTLSServerContext(enableH2: true) { sni in
            guard let owner = boxRef.owner else {
                throw SwiftTLSError.internalError("MITM server released")
            }
            return try owner.getOrIssueLeafIdentity(forSNI: sni)
        }
        boxRef.owner = self
    }

    private final class WeakBox: @unchecked Sendable {
        weak var owner: MITMTLSServerBox?
    }

    /// SNI 规范化与合法性校验：与 SwiftTLSServer 共用同一实现（见 swiftTLSServerNormalizeSNI），
    /// 保证决策层放行（接管）的 SNI 在服务端签发路径必然不被拒绝。
    fileprivate static func normalizeSNI(_ rawSNI: String?) -> String? {
        swiftTLSServerNormalizeSNI(rawSNI)
    }

    private func getOrIssueLeafIdentity(forSNI rawSNI: String?) throws -> SwiftTLSCertificateIdentity {
        guard let rawSNI else {
            throw SwiftTLSError.handshake("ClientHello missing SNI")
        }
        guard let host = Self.normalizeSNI(rawSNI) else {
            throw SwiftTLSError.handshake("Invalid SNI hostname")
        }
        let now = Date()

        cacheLock.lock()
        if let cached = leafCache[host] {
            if cached.expiresAt > now {
                if let idx = leafCacheOrder.firstIndex(of: host) {
                    leafCacheOrder.remove(at: idx)
                    leafCacheOrder.append(host)
                }
                cacheLock.unlock()
                return cached.identity
            } else {
                leafCache.removeValue(forKey: host)
                if let idx = leafCacheOrder.firstIndex(of: host) {
                    leafCacheOrder.remove(at: idx)
                }
            }
        }
        cacheLock.unlock()

        let leaf = try SwiftX509Generator.issueLeaf(
            host: host,
            caCertDER: caCertDER,
            caKey: caKey,
            precomputedCAAKIValueDER: caAKIValueDER
        )
        let signer = try leaf.privateKey.makeTLSSigner()
        let identity = SwiftTLSCertificateIdentity(
            certificateChainDER: [leaf.certDER, caCertDER],
            signer: signer
        )
        let expiresAt = now.addingTimeInterval(leafCacheTTL)

        cacheLock.lock()
        if let idx = leafCacheOrder.firstIndex(of: host) {
            leafCacheOrder.remove(at: idx)
        }
        leafCache[host] = (identity: identity, expiresAt: expiresAt)
        leafCacheOrder.append(host)
        while leafCacheOrder.count > maxCachedLeaves {
            let evicted = leafCacheOrder.removeFirst()
            leafCache.removeValue(forKey: evicted)
        }
        cacheLock.unlock()
        return identity
    }
}

// MARK: - CA / 证书 / PKCS#12 工具函数

public func MITMTLSGenerateCA(
    _ error: AutoreleasingUnsafeMutablePointer<NSError?>?
) -> [AnyHashable: Any]? {
    do {
        let ca = try SwiftX509Generator.generateCA()
        return [
            "certDER": ca.certDER,
            "keyDER": ca.keyDER,
            "certPEM": ca.certPEM,
        ]
    } catch let err {
        error?.pointee = makeMITMError(err.localizedDescription)
        return nil
    }
}

public func MITMTLSCreateServer(
    _ caCertDER: Data,
    _ caKeyDER: Data,
    _ error: AutoreleasingUnsafeMutablePointer<NSError?>?
) -> UnsafeMutableRawPointer? {
    do {
        _ = try SwiftX509Certificate(der: caCertDER)
        let caKey = try SwiftTLSPrivateKey.parseDER(caKeyDER)
        let box = try MITMTLSServerBox(caCertDER: caCertDER, caKey: caKey)
        return Unmanaged.passRetained(box).toOpaque()
    } catch let err {
        error?.pointee = makeMITMError(err.localizedDescription)
        return nil
    }
}

public func MITMTLSCreateServerFromPEM(
    _ caCertPEM: Data,
    _ caKeyPEM: Data,
    _ error: AutoreleasingUnsafeMutablePointer<NSError?>?
) -> UnsafeMutableRawPointer? {
    do {
        let chain = try SwiftX509PEM.parseCertificateChain(pemData: caCertPEM)
        guard let caCertDER = chain.first else {
            throw SwiftX509Error.invalidInput("CA PEM 中没有证书")
        }
        let caKey = try SwiftTLSPrivateKey.parsePEM(caKeyPEM)
        let box = try MITMTLSServerBox(caCertDER: caCertDER, caKey: caKey)
        return Unmanaged.passRetained(box).toOpaque()
    } catch let err {
        error?.pointee = makeMITMError(err.localizedDescription)
        return nil
    }
}

public func MITMTLSCertificateDERFromPEM(
    _ pem: Data,
    _ error: AutoreleasingUnsafeMutablePointer<NSError?>?
) -> Data? {
    do {
        let chain = try SwiftX509PEM.parseCertificateChain(pemData: pem)
        guard let first = chain.first else {
            throw SwiftX509Error.invalidInput("PEM 中没有证书")
        }
        return first
    } catch let err {
        error?.pointee = makeMITMError(err.localizedDescription)
        return nil
    }
}

public func MITMTLSExportPKCS12(
    _ certPEM: Data,
    _ keyPEM: Data,
    _ password: String,
    _ friendlyName: String?,
    _ error: AutoreleasingUnsafeMutablePointer<NSError?>?
) -> Data? {
    do {
        return try SwiftPKCS12.exportPKCS12(
            certPEM: certPEM,
            keyPEM: keyPEM,
            password: password,
            friendlyName: friendlyName
        )
    } catch let err {
        error?.pointee = makeMITMError(err.localizedDescription)
        return nil
    }
}

public func MITMTLSImportPKCS12(
    _ p12Data: Data,
    _ password: String,
    _ error: AutoreleasingUnsafeMutablePointer<NSError?>?
) -> [AnyHashable: Any]? {
    do {
        let imported = try SwiftPKCS12.importPKCS12(p12Data, password: password)
        return [
            "certPEM": imported.certPEM,
            "keyPEM": imported.keyPEM,
        ]
    } catch let err {
        error?.pointee = makeMITMError(err.localizedDescription)
        return nil
    }
}

public func MITMTLSExportLeafPKCS12(
    _ caCertPEM: Data,
    _ caKeyPEM: Data,
    _ hosts: [String],
    _ password: String,
    _ friendlyName: String?,
    _ error: AutoreleasingUnsafeMutablePointer<NSError?>?
) -> Data? {
    do {
        return try SwiftPKCS12.exportLeafPKCS12(
            caCertPEM: caCertPEM,
            caKeyPEM: caKeyPEM,
            hosts: hosts,
            password: password,
            friendlyName: friendlyName
        )
    } catch let err {
        error?.pointee = makeMITMError(err.localizedDescription)
        return nil
    }
}

public func MITMTLSSetEnableH2(_ server: UnsafeMutableRawPointer, _ enable: Bool) {
    let box = Unmanaged<MITMTLSServerBox>.fromOpaque(server).takeUnretainedValue()
    box.context.enableH2 = enable
}

public func MITMTLSAddCustomCertificatePEM(
    _ server: UnsafeMutableRawPointer,
    _ hostPattern: String,
    _ certPEM: Data,
    _ keyPEM: Data,
    _ error: AutoreleasingUnsafeMutablePointer<NSError?>?
) -> Bool {
    let box = Unmanaged<MITMTLSServerBox>.fromOpaque(server).takeUnretainedValue()
    do {
        guard let certStr = String(data: certPEM, encoding: .utf8) ?? String(data: certPEM, encoding: .ascii),
              let keyStr = String(data: keyPEM, encoding: .utf8) ?? String(data: keyPEM, encoding: .ascii) else {
            throw SwiftX509Error.invalidInput("自定义证书/私钥 PEM 不是有效 UTF-8")
        }
        let identity = try SwiftTLSX509Bridge.makeIdentity(certPEM: certStr, keyPEM: keyStr)
        box.context.addCustomCertificate(pattern: hostPattern, identity: identity)
        return true
    } catch let err {
        error?.pointee = makeMITMError(err.localizedDescription)
        return false
    }
}

public func MITMTLSFreeServer(_ server: UnsafeMutableRawPointer) {
    Unmanaged<MITMTLSServerBox>.fromOpaque(server).release()
}

// MARK: - 连接生命周期与 I/O

public func MITMTLSAcceptStart(
    _ server: UnsafeMutableRawPointer,
    _ fd: Int32,
    _ error: AutoreleasingUnsafeMutablePointer<NSError?>?
) -> UnsafeMutableRawPointer? {
    let box = Unmanaged<MITMTLSServerBox>.fromOpaque(server).takeUnretainedValue()
    do {
        let conn = try SwiftTLSServerFDConnection(context: box.context, fd: fd)
        return Unmanaged.passRetained(conn).toOpaque()
    } catch let err {
        error?.pointee = makeMITMError(err.localizedDescription)
        return nil
    }
}

public func MITMTLSHandshakeStep(
    _ connection: UnsafeMutableRawPointer,
    _ error: AutoreleasingUnsafeMutablePointer<NSError?>?
) -> MITMTLSIOStatus {
    let conn = Unmanaged<SwiftTLSServerFDConnection>.fromOpaque(connection).takeUnretainedValue()
    do {
        let st = try conn.handshakeStep()
        return MITMTLSIOStatus(st)
    } catch let err {
        error?.pointee = makeMITMError(err.localizedDescription)
        return .error
    }
}

public func MITMTLSAccept(
    _ server: UnsafeMutableRawPointer,
    _ fd: Int32,
    _ timeout: TimeInterval,
    _ error: AutoreleasingUnsafeMutablePointer<NSError?>?
) -> UnsafeMutableRawPointer? {
    let box = Unmanaged<MITMTLSServerBox>.fromOpaque(server).takeUnretainedValue()
    do {
        let conn = try SwiftTLSServerFDConnection(context: box.context, fd: fd)
        try conn.accept(timeout: timeout)
        return Unmanaged.passRetained(conn).toOpaque()
    } catch let err {
        error?.pointee = makeMITMError(err.localizedDescription)
        return nil
    }
}

public func MITMTLSConnectionSNI(_ connection: UnsafeMutableRawPointer) -> String? {
    let conn = Unmanaged<SwiftTLSServerFDConnection>.fromOpaque(connection).takeUnretainedValue()
    return MITMTLSServerBox.normalizeSNI(conn.sni)
}

public func MITMTLSConnectionALPN(_ connection: UnsafeMutableRawPointer) -> String? {
    let conn = Unmanaged<SwiftTLSServerFDConnection>.fromOpaque(connection).takeUnretainedValue()
    return conn.alpn
}

public func MITMTLSReadTry(
    _ connection: UnsafeMutableRawPointer,
    _ maxLength: UInt,
    _ outData: AutoreleasingUnsafeMutablePointer<NSData?>,
    _ error: AutoreleasingUnsafeMutablePointer<NSError?>?
) -> MITMTLSIOStatus {
    let conn = Unmanaged<SwiftTLSServerFDConnection>.fromOpaque(connection).takeUnretainedValue()
    do {
        let (st, data) = try conn.readTry(maxLength: Int(maxLength))
        if st == .closed {
            // 区分对端发送 TLS close_notify 的正常关闭与底层 TCP 异常 EOF（截断）：
            // 尚未收到 close_notify 则视为异常截断并映射为 .error，
            // 避免静默伪装成正常 HTTP 结束。
            if !conn.server.hasReceivedCloseNotify {
                outData.pointee = nil
                error?.pointee = makeMITMError("TLS unexpected EOF without close_notify", code: 2)
                return .error
            }
        }
        if let data {
            outData.pointee = data as NSData
        } else {
            outData.pointee = nil
        }
        return MITMTLSIOStatus(st)
    } catch let err {
        outData.pointee = nil
        error?.pointee = makeMITMError(err.localizedDescription)
        return .error
    }
}

public func MITMTLSWriteTry(
    _ connection: UnsafeMutableRawPointer,
    _ data: Data,
    _ written: UnsafeMutablePointer<UInt>,
    _ error: AutoreleasingUnsafeMutablePointer<NSError?>?
) -> MITMTLSIOStatus {
    let conn = Unmanaged<SwiftTLSServerFDConnection>.fromOpaque(connection).takeUnretainedValue()
    do {
        let (st, n) = try conn.writeTry(data)
        written.pointee = UInt(n)
        return MITMTLSIOStatus(st)
    } catch let err {
        written.pointee = 0
        error?.pointee = makeMITMError(err.localizedDescription)
        return .error
    }
}

public func MITMTLSWriteBytesTry(
    _ connection: UnsafeMutableRawPointer,
    _ bytes: UnsafeRawPointer,
    _ length: UInt,
    _ written: UnsafeMutablePointer<UInt>,
    _ error: AutoreleasingUnsafeMutablePointer<NSError?>?
) -> MITMTLSIOStatus {
    let conn = Unmanaged<SwiftTLSServerFDConnection>.fromOpaque(connection).takeUnretainedValue()
    do {
        let (st, n) = try conn.writeBytesTry(bytes, length: Int(length))
        written.pointee = UInt(n)
        return MITMTLSIOStatus(st)
    } catch let err {
        written.pointee = 0
        error?.pointee = makeMITMError(err.localizedDescription)
        return .error
    }
}

public func MITMTLSRead(
    _ connection: UnsafeMutableRawPointer,
    _ maxLength: UInt,
    _ timeout: TimeInterval,
    _ error: AutoreleasingUnsafeMutablePointer<NSError?>?
) -> Data? {
    let conn = Unmanaged<SwiftTLSServerFDConnection>.fromOpaque(connection).takeUnretainedValue()
    do {
        return try conn.read(maxLength: Int(maxLength), timeout: timeout)
    } catch let err {
        error?.pointee = makeMITMError(err.localizedDescription)
        return nil
    }
}

public func MITMTLSWrite(
    _ connection: UnsafeMutableRawPointer,
    _ data: Data,
    _ timeout: TimeInterval,
    _ error: AutoreleasingUnsafeMutablePointer<NSError?>?
) -> Bool {
    let conn = Unmanaged<SwiftTLSServerFDConnection>.fromOpaque(connection).takeUnretainedValue()
    do {
        try conn.write(data, timeout: timeout)
        return true
    } catch let err {
        error?.pointee = makeMITMError(err.localizedDescription)
        return false
    }
}

public func MITMTLSShutdownWrite(_ connection: UnsafeMutableRawPointer) {
    let conn = Unmanaged<SwiftTLSServerFDConnection>.fromOpaque(connection).takeUnretainedValue()
    conn.shutdownWrite()
}

public func MITMTLSCloseConnection(_ connection: UnsafeMutableRawPointer) {
    Unmanaged<SwiftTLSServerFDConnection>.fromOpaque(connection).release()
}
