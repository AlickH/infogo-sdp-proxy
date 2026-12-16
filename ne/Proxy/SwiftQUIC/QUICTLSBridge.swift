//
// QUICTLSBridge.swift
// 纯 Swift 实现的 SwiftQUIC TLS 桥接层（完全替代 QUICTLSBridge.mm / BoringSSL）。
// 保持与原 QUICTLSBridge.h 100% 兼容的 Swift 侧符号签名，调用方零改动。
//

import Foundation

public let QUICTLErrorDomain: String = "QUICTLSBridge"

public enum QUICCipher: Int, Sendable {
    case aes128GCM = 0
    case aes256GCM = 1
    case chaCha20Poly1305 = 2

    fileprivate var swiftCipher: SwiftQUICCipher {
        switch self {
        case .aes128GCM: return .aes128GCM
        case .aes256GCM: return .aes256GCM
        case .chaCha20Poly1305: return .chacha20Poly1305
        }
    }
}

// MARK: - QUIC Packet Protection (OpaquePointer 兼容包装，底层为纯 Swift SwiftQUICProtection)

public func QUICProtectionCreate(
    _ cipher: QUICCipher,
    _ key: UnsafePointer<UInt8>, _ keyLen: Int,
    _ iv: UnsafePointer<UInt8>, _ ivLen: Int,
    _ hpKey: UnsafePointer<UInt8>, _ hpKeyLen: Int
) -> OpaquePointer? {
    let keyData = Data(bytes: key, count: keyLen)
    let ivData = Data(bytes: iv, count: ivLen)
    let hpData = Data(bytes: hpKey, count: hpKeyLen)
    guard let prot = try? SwiftQUICProtection(
        cipher: cipher.swiftCipher,
        key: keyData,
        iv: ivData,
        hpKey: hpData
    ) else {
        return nil
    }
    return OpaquePointer(Unmanaged.passRetained(prot).toOpaque())
}

public func QUICProtectionDestroy(_ ctx: OpaquePointer?) {
    guard let ctx else { return }
    Unmanaged<SwiftQUICProtection>.fromOpaque(UnsafeRawPointer(ctx)).release()
}

public func QUICProtectionOpen(
    _ ctx: OpaquePointer,
    _ packetNumber: UInt64,
    _ aad: UnsafePointer<UInt8>?, _ aadLen: Int,
    _ ciphertext: UnsafePointer<UInt8>, _ ciphertextLen: Int,
    _ outPlaintext: UnsafeMutablePointer<UInt8>, _ outLen: UnsafeMutablePointer<Int>
) -> Int32 {
    let prot = Unmanaged<SwiftQUICProtection>.fromOpaque(UnsafeRawPointer(ctx)).takeUnretainedValue()
    let aadData = (aad != nil && aadLen > 0) ? Data(bytes: aad!, count: aadLen) : Data()
    let ctData = Data(bytes: ciphertext, count: ciphertextLen)
    guard let pt = try? prot.open(packetNumber: packetNumber, aad: aadData, ciphertext: ctData) else {
        return 0
    }
    outLen.pointee = pt.count
    if !pt.isEmpty {
        pt.copyBytes(to: outPlaintext, count: pt.count)
    }
    return 1
}

public func QUICProtectionSeal(
    _ ctx: OpaquePointer,
    _ packetNumber: UInt64,
    _ aad: UnsafePointer<UInt8>?, _ aadLen: Int,
    _ plaintext: UnsafePointer<UInt8>?, _ plaintextLen: Int,
    _ outCiphertext: UnsafeMutablePointer<UInt8>, _ outLen: UnsafeMutablePointer<Int>
) -> Int32 {
    let prot = Unmanaged<SwiftQUICProtection>.fromOpaque(UnsafeRawPointer(ctx)).takeUnretainedValue()
    let aadData = (aad != nil && aadLen > 0) ? Data(bytes: aad!, count: aadLen) : Data()
    let ptData = (plaintext != nil && plaintextLen > 0) ? Data(bytes: plaintext!, count: plaintextLen) : Data()
    guard let ct = try? prot.seal(packetNumber: packetNumber, aad: aadData, plaintext: ptData) else {
        return 0
    }
    outLen.pointee = ct.count
    if !ct.isEmpty {
        ct.copyBytes(to: outCiphertext, count: ct.count)
    }
    return 1
}

public func QUICProtectionHeaderMask(
    _ ctx: OpaquePointer,
    _ sample16: UnsafePointer<UInt8>,
    _ outMask5: UnsafeMutablePointer<UInt8>
) -> Int32 {
    let prot = Unmanaged<SwiftQUICProtection>.fromOpaque(UnsafeRawPointer(ctx)).takeUnretainedValue()
    let sample = Data(bytes: sample16, count: 16)
    guard let mask = try? prot.headerProtectionMask(sample16: sample), mask.count == 5 else {
        return 0
    }
    mask.copyBytes(to: outMask5, count: 5)
    return 1
}

// MARK: - Darwin Batched UDP

public func QUICUDPRecvBatch(
    _ fd: Int32,
    _ buf: UnsafeMutablePointer<UInt8>,
    _ stride: Int,
    _ outLens: UnsafeMutablePointer<UInt32>,
    _ maxCount: Int32
) -> Int32 {
    Int32(SwiftQUICUDPBatchedIO.recvBatch(
        fd: fd,
        buf: buf,
        stride: stride,
        outLens: outLens,
        maxCount: Int(maxCount)
    ))
}

public func QUICUDPSendBatch(
    _ fd: Int32,
    _ buf: UnsafePointer<UInt8>,
    _ stride: Int,
    _ lens: UnsafePointer<UInt32>,
    _ count: Int32
) -> Int32 {
    Int32(SwiftQUICUDPBatchedIO.sendBatch(
        fd: fd,
        buf: buf,
        stride: stride,
        lens: lens,
        count: Int(count)
    ))
}

// MARK: - CertificateVerify & SPKI

public func QUICVerifyCertificateSignature(
    _ certificateDER: Data,
    _ signature: Data,
    _ content: Data,
    _ algorithm: UInt16,
    _ error: AutoreleasingUnsafeMutablePointer<NSError?>?
) -> Bool {
    do {
        try SwiftX509Verifier.verifyCertificateVerifySignature(
            certificateDER: certificateDER,
            signature: signature,
            content: content,
            algorithm: algorithm
        )
        return true
    } catch let err {
        error?.pointee = NSError(
            domain: QUICTLErrorDomain,
            code: 2,
            userInfo: [NSLocalizedDescriptionKey: err.localizedDescription]
        )
        return false
    }
}

public func QUICX509SubjectPublicKeyInfo(_ certificateDER: Data) -> Data? {
    SwiftX509Verifier.subjectPublicKeyInfo(from: certificateDER)
}

// MARK: - QUICTLSClient (SwiftQUIC 兼容入口，底层为纯 Swift SwiftQUICTLSClient)

public final class QUICTLSClient: @unchecked Sendable {
    private let lock = NSRecursiveLock()
    private let inner: SwiftQUICTLSClient

    private var _secretsHandler: ((Int, Data?, Data?, UInt16) -> Void)?
    public var secretsHandler: ((Int, Data?, Data?, UInt16) -> Void)? {
        get {
            lock.lock()
            defer { lock.unlock() }
            return _secretsHandler
        }
        set {
            lock.lock()
            defer { lock.unlock() }
            _secretsHandler = newValue
            if let handler = newValue {
                inner.secretsHandler = { level, readSecret, writeSecret, cipherID in
                    handler(level.rawValue, readSecret, writeSecret, cipherID)
                }
            } else {
                inner.secretsHandler = nil
            }
        }
    }

    private var _handshakeDataHandler: ((Int, Data) -> Void)?
    public var handshakeDataHandler: ((Int, Data) -> Void)? {
        get {
            lock.lock()
            defer { lock.unlock() }
            return _handshakeDataHandler
        }
        set {
            lock.lock()
            defer { lock.unlock() }
            _handshakeDataHandler = newValue
            if let handler = newValue {
                inner.handshakeDataHandler = { level, data in
                    handler(level.rawValue, data)
                }
            } else {
                inner.handshakeDataHandler = nil
            }
        }
    }

    private var _flushHandler: (() -> Void)?
    public var flushHandler: (() -> Void)? {
        get {
            lock.lock()
            defer { lock.unlock() }
            return _flushHandler
        }
        set {
            lock.lock()
            defer { lock.unlock() }
            _flushHandler = newValue
            inner.flushHandler = newValue
        }
    }

    private var _alertHandler: ((Int, UInt8) -> Void)?
    public var alertHandler: ((Int, UInt8) -> Void)? {
        get {
            lock.lock()
            defer { lock.unlock() }
            return _alertHandler
        }
        set {
            lock.lock()
            defer { lock.unlock() }
            _alertHandler = newValue
            if let handler = newValue {
                inner.alertHandler = { level, alert in
                    handler(level.rawValue, alert)
                }
            } else {
                inner.alertHandler = nil
            }
        }
    }

    private var _sessionHandler: ((Data) -> Void)?
    public var sessionHandler: ((Data) -> Void)? {
        get {
            lock.lock()
            defer { lock.unlock() }
            return _sessionHandler
        }
        set {
            lock.lock()
            defer { lock.unlock() }
            _sessionHandler = newValue
            inner.sessionHandler = newValue
        }
    }

    private var _earlyDataRejectedHandler: (() -> Void)?
    public var earlyDataRejectedHandler: (() -> Void)? {
        get {
            lock.lock()
            defer { lock.unlock() }
            return _earlyDataRejectedHandler
        }
        set {
            lock.lock()
            defer { lock.unlock() }
            _earlyDataRejectedHandler = newValue
            inner.earlyDataRejectedHandler = newValue
        }
    }

    public init(
        serverName: String?,
        verifyHost: String?,
        alpn: [String],
        insecure: Bool,
        transportParams: Data,
        session: Data?,
        enableEarlyData: Bool,
        clientCertificateChain: [Data],
        clientPrivateKey: Data?,
        clientCertificatePEM: String?,
        clientPrivateKeyPEM: String?,
        pinnedServerPublicKey: Data?,
        pinnedCertificateSHA256: String?,
        echConfigList: Data?
    ) throws {
        let hasDER = !clientCertificateChain.isEmpty || (clientPrivateKey?.isEmpty == false)
        let hasPEM = (clientCertificatePEM?.isEmpty == false) || (clientPrivateKeyPEM?.isEmpty == false)
        if hasDER && hasPEM {
            throw NSError(
                domain: QUICTLErrorDomain,
                code: 1,
                userInfo: [NSLocalizedDescriptionKey: "clientCertificateChain/DER 与 clientCertificatePEM 不能同时配置"]
            )
        }

        var identity: SwiftTLSCertificateIdentity?
        if hasPEM {
            guard let certPEM = clientCertificatePEM, !certPEM.isEmpty,
                  let keyPEM = clientPrivateKeyPEM, !keyPEM.isEmpty else {
                throw NSError(
                    domain: QUICTLErrorDomain,
                    code: 1,
                    userInfo: [NSLocalizedDescriptionKey: "certificate 与 private-key 必须成对配置"]
                )
            }
            identity = try SwiftTLSX509Bridge.makeIdentity(certPEM: certPEM, keyPEM: keyPEM)
        } else if hasDER {
            guard let keyDER = clientPrivateKey, !keyDER.isEmpty else {
                throw NSError(
                    domain: QUICTLErrorDomain,
                    code: 1,
                    userInfo: [NSLocalizedDescriptionKey: "缺少 clientPrivateKey DER"]
                )
            }
            identity = try SwiftTLSX509Bridge.makeIdentity(certChainDER: clientCertificateChain, keyDER: keyDER)
        }

        let opts = SwiftQUICTLSClientOptions(
            serverName: serverName,
            verifyHost: insecure ? nil : verifyHost,
            alpn: alpn,
            insecure: insecure,
            transportParams: transportParams,
            session: session,
            enableEarlyData: enableEarlyData,
            clientIdentity: identity,
            pinnedServerPublicKey: pinnedServerPublicKey,
            pinnedCertificateSHA256: pinnedCertificateSHA256,
            echConfigList: echConfigList,
            certificateVerifier: SwiftTLSX509Bridge.certificateVerifier,
            signatureVerifier: SwiftTLSX509Bridge.signatureVerifier
        )
        do {
            self.inner = try SwiftQUICTLSClient(options: opts)
        } catch let err {
            throw NSError(
                domain: QUICTLErrorDomain,
                code: 1,
                userInfo: [NSLocalizedDescriptionKey: err.localizedDescription]
            )
        }
    }

    public func start() throws {
        lock.lock()
        defer { lock.unlock() }
        try inner.start()
    }

    public func provideHandshakeData(_ data: Data, level: Int) throws {
        guard let lvl = SwiftQUICEncryptionLevel(rawValue: level) else {
            throw NSError(
                domain: QUICTLErrorDomain,
                code: 2,
                userInfo: [NSLocalizedDescriptionKey: "Invalid QUIC encryption level: \(level)"]
            )
        }
        lock.lock()
        defer { lock.unlock() }
        try inner.provideHandshakeData(data, level: lvl)
    }

    public func processPostHandshake() throws {
        lock.lock()
        defer { lock.unlock() }
        try inner.processPostHandshake()
    }

    public func resetEarlyDataReject() throws {
        lock.lock()
        defer { lock.unlock() }
        try inner.resetEarlyDataReject()
    }

    public func exportKeyingMaterial(withLabel label: Data, context: Data, length: UInt) -> Data? {
        lock.lock()
        defer { lock.unlock() }
        return inner.exportKeyingMaterial(label: label, context: context, length: Int(length))
    }

    public var isECHRequested: Bool { lock.lock(); defer { lock.unlock() }; return inner.isECHRequested }
    public var isECHAccepted: Bool { lock.lock(); defer { lock.unlock() }; return inner.isECHAccepted }
    public var isHandshakeComplete: Bool { lock.lock(); defer { lock.unlock() }; return inner.isHandshakeComplete }
    public var peerTransportParams: Data { lock.lock(); defer { lock.unlock() }; return inner.peerTransportParams }
    public var negotiatedALPN: String { lock.lock(); defer { lock.unlock() }; return inner.negotiatedALPN }
    public var cipherID: UInt16 { lock.lock(); defer { lock.unlock() }; return inner.cipherID }
    public var sessionBlob: Data? { lock.lock(); defer { lock.unlock() }; return inner.sessionBlob }
    public var isSessionReused: Bool { lock.lock(); defer { lock.unlock() }; return inner.isSessionReused }
    public var isEarlyDataCapableSession: Bool { lock.lock(); defer { lock.unlock() }; return inner.isEarlyDataCapableSession }
    public var isEarlyDataOffered: Bool { lock.lock(); defer { lock.unlock() }; return inner.isEarlyDataOffered }
    public var isEarlyDataAccepted: Bool { lock.lock(); defer { lock.unlock() }; return inner.isEarlyDataAccepted }
    public var isEarlyDataRejected: Bool { lock.lock(); defer { lock.unlock() }; return inner.isEarlyDataRejected }
}
