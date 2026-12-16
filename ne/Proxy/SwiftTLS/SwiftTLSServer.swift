//
// SwiftTLSServer.swift
// 纯 Swift Memory-BIO TLS 1.3 + 精简 TLS 1.2 服务端状态机及 POSIX fd 驱动。
// 覆盖 MITMTLSServer.h 的全部语义：
//   - per-SNI 动态证书回调 + 自定义通配符证书表
//   - ALPN h2 / http/1.1 协商（关闭 h2 且客户端仅提供 h2 时显式失败）
//   - 非阻塞三态（OK / WantRead / WantWrite / Closed / Error）
//   - 阻塞带超时 accept / read / write + close_notify 半关闭
//

import CryptoKit
import Darwin
import Foundation

// MARK: - Server Configuration

/// SNI 共用规范化与校验：转小写、去单个尾点，拒绝 nil/空/>253 字节/空标签/>63 字节标签、
/// 首尾连字符以及 LDH 与下划线（内网主机名）之外的任何字符（含 `*`、控制字符、`/`、`\`）。
/// 决策层（MITM peek 裁决）与服务端必须共用本函数，保证不会出现“裁决接管后服务端拒连”。
public func swiftTLSServerNormalizeSNI(_ rawSNI: String?) -> String? {
    guard let rawSNI else { return nil }
    var host = rawSNI.lowercased()
    if host.hasSuffix(".") {
        host.removeLast()
    }
    guard !host.isEmpty, host.utf8.count <= 253 else { return nil }
    let labels = host.split(separator: ".", omittingEmptySubsequences: false)
    guard !labels.isEmpty else { return nil }
    for label in labels {
        let utf8 = label.utf8
        guard !utf8.isEmpty, utf8.count <= 63 else { return nil }
        guard utf8.first != 0x2D, utf8.last != 0x2D else { return nil } // '-'
        for b in utf8 {
            let isLower = (b >= 0x61 && b <= 0x7A)
            let isDigit = (b >= 0x30 && b <= 0x39)
            let isHyphen = (b == 0x2D)
            let isUnderscore = (b == 0x5F)
            if !(isLower || isDigit || isHyphen || isUnderscore) {
                return nil
            }
        }
    }
    return host
}

public struct SwiftTLSCustomCertificateEntry: Sendable {
    public let pattern: String
    public let identity: SwiftTLSCertificateIdentity

    public init(pattern: String, identity: SwiftTLSCertificateIdentity) {
        self.pattern = pattern.lowercased()
        self.identity = identity
    }

    public func matches(host: String?) -> Bool {
        if pattern == "*" { return true }
        guard let h = host?.lowercased(), !h.isEmpty else { return false }
        if pattern == h { return true }
        if pattern.hasPrefix("*.") {
            let suffix = String(pattern.dropFirst(1)) // ".example.com"
            if h.hasSuffix(suffix) {
                let prefix = h.dropLast(suffix.count)
                return !prefix.isEmpty && !prefix.contains(".")
            }
        }
        return false
    }
}

public final class SwiftTLSServerContext: @unchecked Sendable {
    private let lock = NSLock()
    private var _enableH2: Bool
    private var _customCertificates: [SwiftTLSCustomCertificateEntry]
    public let identityProvider: SwiftTLSServerIdentityProvider

    public var enableH2: Bool {
        get { lock.withLock { _enableH2 } }
        set { lock.withLock { _enableH2 = newValue } }
    }

    public init(
        enableH2: Bool = true,
        customCertificates: [SwiftTLSCustomCertificateEntry] = [],
        identityProvider: @escaping SwiftTLSServerIdentityProvider
    ) {
        self._enableH2 = enableH2
        self._customCertificates = customCertificates
        self.identityProvider = identityProvider
    }

    public func addCustomCertificate(pattern: String, identity: SwiftTLSCertificateIdentity) {
        lock.withLock {
            _customCertificates.append(SwiftTLSCustomCertificateEntry(pattern: pattern, identity: identity))
        }
    }

    public func resolveIdentity(forSNI sni: String?) throws -> SwiftTLSCertificateIdentity {
        // 无 SNI 绝不允许：含 "*" 在内的任何自定义证书模式都不得兜底无 SNI 连接。
        guard sni != nil else {
            throw SwiftTLSError.handshake("ClientHello missing SNI")
        }
        let customs = lock.withLock { _customCertificates }
        for entry in customs {
            if entry.matches(host: sni) {
                return entry.identity
            }
        }
        return try identityProvider(sni)
    }
}

// MARK: - Memory-BIO TLS Server

public final class SwiftTLSServer {
    private enum State {
        case awaitClientHello
        case tls13AwaitClientFinished
        case tls12AwaitClientKeyExchange
        case tls12AwaitChangeCipherSpec
        case tls12AwaitClientFinished
        case connected
        case closed
        case failed
    }

    public let context: SwiftTLSServerContext

    public private(set) var handshakeComplete: Bool = false
    /// 握手协商出的 SNI（小写）。没有 SNI 时为 nil。
    public private(set) var clientSNI: String?
    /// 协商出的 ALPN；客户端没发 ALPN 时为 nil。
    public private(set) var negotiatedALPN: String?
    public private(set) var negotiatedVersion: String?
    public private(set) var negotiatedCipher: String?
    public private(set) var negotiatedCipherSuite: SwiftTLSCipherSuite?
    /// 对端是否已发送 close_notify（只读，供桥接层区分正常关闭与异常 EOF）。
    public var hasReceivedCloseNotify: Bool { peerClosed }

    private var state: State = .awaitClientHello
    private var negotiatedVersionEnum: SwiftTLSVersion?

    private var inputBuffer = Data()
    private var inputOffset = 0
    private var outputBuffer = Data()
    private var handshakeBuffer = Data()
    private var appReadBuffer = Data()
    private var appReadOffset = 0
    private var peerClosed = false
    private var shutdownSent = false
    private var sentHRR = false
    private var ccsCount = 0

    private var transcript = SwiftTLSTranscriptHash()
    private var keySchedule: SwiftTLS13KeySchedule?

    // TLS 1.2 state
    private var clientRandom = Data()
    private var serverRandom = Data()
    private var tls12UseEMS = false
    private var tls12KeyPair: SwiftTLSKeyExchangeKeyPair?
    private var tls12MasterSecret = Data()
    private var tls12ClientWriteKey = Data()
    private var tls12ServerWriteKey = Data()
    private var tls12ClientWriteIV = Data()
    private var tls12ServerWriteIV = Data()

    // Active record ciphers
    private var readCipher: SwiftTLSRecordCipher?
    private var writeCipher: SwiftTLSRecordCipher?

    public init(context: SwiftTLSServerContext) {
        self.context = context
    }

    // MARK: - Memory-BIO Public API

    public func feedInput(_ data: Data) {
        guard !data.isEmpty else { return }
        if inputOffset >= inputBuffer.count {
            inputBuffer = data
            inputOffset = 0
        } else {
            inputBuffer.append(data)
        }
    }

    public func takeOutput() -> Data? {
        guard !outputBuffer.isEmpty else { return nil }
        let out = outputBuffer
        outputBuffer = Data()
        return out
    }

    public func handshake() throws -> SwiftTLSIOStatus {
        if handshakeComplete { return .ok }
        if state == .closed { return .closed }
        if state == .failed { throw SwiftTLSError.handshake("Server handshake already failed") }

        do {
            while !handshakeComplete {
                let progressed = try processIncomingRecords()
                if handshakeComplete { return .ok }
                if state == .closed { return .closed }
                if !progressed {
                    return outputBuffer.isEmpty ? .wantRead : .wantWrite
                }
            }
            return .ok
        } catch {
            state = .failed
            throw error
        }
    }

    private func drainAppRead(maxLength: Int) -> Data? {
        let available = appReadBuffer.count - appReadOffset
        guard available > 0 else { return nil }
        if appReadOffset == 0 && available <= maxLength {
            let out = appReadBuffer
            appReadBuffer = Data()
            return out
        }
        let take = min(maxLength, available)
        let start = appReadBuffer.startIndex + appReadOffset
        let chunk = Data(appReadBuffer[start..<(start + take)])
        appReadOffset += take
        if appReadOffset >= appReadBuffer.count {
            appReadBuffer = Data()
            appReadOffset = 0
        } else if appReadOffset >= 65536 && appReadOffset * 2 >= appReadBuffer.count {
            appReadBuffer = Data(appReadBuffer[(appReadBuffer.startIndex + appReadOffset)...])
            appReadOffset = 0
        }
        return chunk
    }

    public func read(maxLength: Int) throws -> (status: SwiftTLSIOStatus, data: Data?) {
        guard handshakeComplete else {
            throw SwiftTLSError.read("Handshake not complete")
        }
        if let chunk = drainAppRead(maxLength: maxLength) {
            return (.ok, chunk)
        }
        if peerClosed || state == .closed {
            return (.closed, nil)
        }

        while appReadOffset >= appReadBuffer.count {
            let progressed = try processIncomingRecords()
            if let chunk = drainAppRead(maxLength: maxLength) {
                return (.ok, chunk)
            }
            if peerClosed || state == .closed {
                return (.closed, nil)
            }
            if !progressed {
                return (.wantRead, nil)
            }
        }
        return (.wantRead, nil)
    }

    public func write(_ data: Data) throws -> (status: SwiftTLSIOStatus, consumed: Int) {
        guard handshakeComplete else {
            throw SwiftTLSError.write("Handshake not complete")
        }
        guard !shutdownSent && state != .closed else {
            return (.closed, 0)
        }
        guard !data.isEmpty else { return (.ok, 0) }
        guard var wc = writeCipher else {
            throw SwiftTLSError.internalError("Server write cipher not initialized")
        }

        let maxRecordSize = 16384
        let recordCount = (data.count + maxRecordSize - 1) / maxRecordSize
        outputBuffer.reserveCapacity(outputBuffer.count + data.count + recordCount * 32)
        var offset = 0
        let base = data.startIndex
        while offset < data.count {
            let end = min(offset + maxRecordSize, data.count)
            let slice = data[(base + offset)..<(base + end)]
            if wc.isTLS13 {
                try wc.sealTLS13Into(contentType: .applicationData, plaintext: slice, output: &outputBuffer)
            } else {
                try wc.sealTLS12Into(contentType: .applicationData, plaintext: slice, output: &outputBuffer)
            }
            offset = end
        }
        writeCipher = wc
        return (.ok, data.count)
    }

    public func sendCloseNotify() throws -> SwiftTLSIOStatus {
        guard !shutdownSent else { return .ok }
        shutdownSent = true
        let alertPayload = Data([1, SwiftTLSAlert.closeNotify.rawValue])
        if writeCipher != nil {
            try emitProtectedRecord(contentType: .alert, plaintext: alertPayload)
        } else {
            outputBuffer.append(SwiftTLSRecord(contentType: .alert, payload: alertPayload).serialize())
        }
        return .ok
    }

    // MARK: - Record Processing

    private func processIncomingRecords() throws -> Bool {
        var didProgress = false
        defer { swiftTLSCompactInputBuffer(&inputBuffer, offset: &inputOffset) }
        while let record = try swiftTLSDrainNextRecord(from: &inputBuffer, offset: &inputOffset) {
            didProgress = true
            try handleRecord(record)
            if state == .closed || peerClosed { break }
        }
        return didProgress
    }

    private func handleRecord(_ record: SwiftTLSRecord) throws {
        switch record.contentType {
        case .changeCipherSpec:
            if negotiatedVersionEnum == .tls12 && state == .tls12AwaitChangeCipherSpec {
                guard record.payload.count == 1 && record.payload[record.payload.startIndex] == 0x01 else {
                    sendFatalAlert(.unexpectedMessage)
                    throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.unexpectedMessage.rawValue)
                }
                guard let cs = negotiatedCipherSuite else { throw SwiftTLSError.internalError("missing cipher") }
                readCipher = SwiftTLSRecordCipher(
                    cipherSuite: cs,
                    key: tls12ClientWriteKey,
                    iv: tls12ClientWriteIV,
                    isTLS13: false
                )
                state = .tls12AwaitClientFinished
            } else {
                guard record.payload.count == 1 && record.payload[record.payload.startIndex] == 0x01 else {
                    sendFatalAlert(.unexpectedMessage)
                    throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.unexpectedMessage.rawValue)
                }
                ccsCount += 1
                guard ccsCount <= 32 else {
                    sendFatalAlert(.unexpectedMessage)
                    throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.unexpectedMessage.rawValue)
                }
            }

        case .alert:
            if readCipher?.isTLS13 == true {
                sendFatalAlert(.unexpectedMessage)
                throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.unexpectedMessage.rawValue)
            }
            let payload: Data
            if let rc = readCipher, !rc.isTLS13 {
                var rcMut = rc
                payload = try rcMut.openTLS12(contentType: .alert, recordPayload: record.payload)
                readCipher = rcMut
            } else {
                payload = record.payload
            }
            try handleAlert(payload)

        case .handshake:
            if readCipher?.isTLS13 == true {
                sendFatalAlert(.unexpectedMessage)
                throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.unexpectedMessage.rawValue)
            }
            let payload: Data
            if let rc = readCipher, !rc.isTLS13 {
                var rcMut = rc
                payload = try rcMut.openTLS12(contentType: .handshake, recordPayload: record.payload)
                readCipher = rcMut
            } else {
                payload = record.payload
            }
            handshakeBuffer.append(payload)
            try drainHandshakeMessages()

        case .applicationData:
            guard var rc = readCipher else {
                sendFatalAlert(.unexpectedMessage)
                throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.unexpectedMessage.rawValue)
            }
            if rc.isTLS13 {
                let (innerType, plaintext) = try rc.openTLS13(recordPayload: record.payload, legacyVersion: record.legacyVersion)
                readCipher = rc
                switch innerType {
                case .handshake:
                    guard !plaintext.isEmpty else {
                        sendFatalAlert(.unexpectedMessage)
                        throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.unexpectedMessage.rawValue)
                    }
                    handshakeBuffer.append(plaintext)
                    try drainHandshakeMessages()
                case .applicationData:
                    guard handshakeComplete else {
                        sendFatalAlert(.unexpectedMessage)
                        throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.unexpectedMessage.rawValue)
                    }
                    appReadBuffer.append(plaintext)
                case .alert:
                    guard !plaintext.isEmpty else {
                        sendFatalAlert(.unexpectedMessage)
                        throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.unexpectedMessage.rawValue)
                    }
                    try handleAlert(plaintext)
                case .changeCipherSpec:
                    sendFatalAlert(.unexpectedMessage)
                    throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.unexpectedMessage.rawValue)
                }
            } else {
                guard handshakeComplete else {
                    sendFatalAlert(.unexpectedMessage)
                    throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.unexpectedMessage.rawValue)
                }
                let plaintext = try rc.openTLS12(contentType: .applicationData, recordPayload: record.payload)
                readCipher = rc
                appReadBuffer.append(plaintext)
            }
        }
    }

    private func handleAlert(_ payload: Data) throws {
        guard payload.count >= 2 else {
            throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.decodeError.rawValue)
        }
        let level = payload[payload.startIndex]
        let desc = payload[payload.startIndex + 1]
        if desc == SwiftTLSAlert.closeNotify.rawValue {
            peerClosed = true
            if !handshakeComplete {
                state = .closed
            }
            return
        }
        if desc == SwiftTLSAlert.userCanceled.rawValue && level == 1 {
            return
        }
        if level == 2 || negotiatedVersionEnum == .tls13 || readCipher?.isTLS13 == true {
            throw SwiftTLSError.alert(level: level, description: desc)
        }
    }

    private func sendFatalAlert(_ alert: SwiftTLSAlert) {
        let payload = Data([2, alert.rawValue])
        if writeCipher != nil {
            try? emitProtectedRecord(contentType: .alert, plaintext: payload)
        } else {
            outputBuffer.append(SwiftTLSRecord(contentType: .alert, payload: payload).serialize())
        }
    }

    // MARK: - Handshake Dispatch

    private func drainHandshakeMessages() throws {
        var sawKeyUpdate = false
        while let msg = try swiftTLSDrainNextHandshake(from: &handshakeBuffer) {
            if handshakeComplete {
                try handlePostHandshake(msg)
                if msg.type == .keyUpdate {
                    sawKeyUpdate = true
                }
                continue
            }
            switch state {
            case .awaitClientHello:
                guard msg.type == .clientHello else {
                    sendFatalAlert(.unexpectedMessage)
                    throw SwiftTLSError.handshake("Expected ClientHello, got \(msg.type)")
                }
                try handleClientHello(msg)
                if !handshakeBuffer.isEmpty {
                    sendFatalAlert(.unexpectedMessage)
                    throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.unexpectedMessage.rawValue)
                }

            case .tls13AwaitClientFinished:
                guard msg.type == .finished else {
                    sendFatalAlert(.unexpectedMessage)
                    throw SwiftTLSError.handshake("Expected TLS 1.3 client Finished, got \(msg.type)")
                }
                try handleTLS13ClientFinished(msg)
                if !handshakeBuffer.isEmpty {
                    sendFatalAlert(.unexpectedMessage)
                    throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.unexpectedMessage.rawValue)
                }

            case .tls12AwaitClientKeyExchange:
                guard msg.type == .clientKeyExchange else {
                    sendFatalAlert(.unexpectedMessage)
                    throw SwiftTLSError.handshake("Expected TLS 1.2 ClientKeyExchange, got \(msg.type)")
                }
                try handleTLS12ClientKeyExchange(msg)

            case .tls12AwaitClientFinished:
                guard msg.type == .finished else {
                    sendFatalAlert(.unexpectedMessage)
                    throw SwiftTLSError.handshake("Expected TLS 1.2 client Finished, got \(msg.type)")
                }
                try handleTLS12ClientFinished(msg)
                if !handshakeBuffer.isEmpty {
                    sendFatalAlert(.unexpectedMessage)
                    throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.unexpectedMessage.rawValue)
                }

            default:
                throw SwiftTLSError.handshake("Unexpected handshake message \(msg.type) in state \(state)")
            }
        }
        if sawKeyUpdate && !handshakeBuffer.isEmpty {
            sendFatalAlert(.unexpectedMessage)
            throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.unexpectedMessage.rawValue)
        }
    }

    private static func normalizeAndValidateSNI(_ raw: String) -> String? {
        swiftTLSServerNormalizeSNI(raw)
    }

    private static func isTLS13AllowedSignatureScheme(_ scheme: SwiftTLSSignatureScheme) -> Bool {
        switch scheme {
        case .rsaPKCS1SHA256, .rsaPKCS1SHA384, .rsaPKCS1SHA512:
            return false
        case .ecdsaSecp256r1SHA256, .ecdsaSecp384r1SHA384, .ecdsaSecp521r1SHA512,
             .rsaPSSRsaeSHA256, .rsaPSSRsaeSHA384, .rsaPSSRsaeSHA512,
             .ed25519:
            return true
        }
    }

    // MARK: - ClientHello Parsing & Negotiation

    private func handleClientHello(_ msg: SwiftTLSHandshakeMessage) throws {
        var r = SwiftTLSByteReader(msg.body)
        _ = try r.readUInt16() // legacy_version
        let cRandom = try r.readBytes(32)
        let sessionID = try r.readVector8()
        let csBytes = try r.readVector16()
        _ = try r.readVector8() // compression methods

        var clientSuites: [UInt16] = []
        var csr = SwiftTLSByteReader(csBytes)
        while !csr.isAtEnd {
            clientSuites.append(try csr.readUInt16())
        }

        var extensions: [(UInt16, Data)] = []
        if !r.isAtEnd {
            let extBytes = try r.readVector16()
            extensions = try SwiftTLSExtensions.parseExtensions(extBytes)
        }

        var sni: String?
        var clientALPN: [String] = []
        var clientVersions: [UInt16] = []
        var clientGroups: [SwiftTLSNamedGroup] = []
        var clientKeyShares: [(SwiftTLSNamedGroup, Data)] = []
        var clientSigAlgs: [SwiftTLSSignatureScheme] = []
        var clientOfferedEMS = false

        for (extType, extPayload) in extensions {
            switch extType {
            case SwiftTLSExtensionType.serverName.rawValue:
                if let rawSNI = try SwiftTLSExtensions.parseSNI(extPayload) {
                    guard let normalized = Self.normalizeAndValidateSNI(rawSNI) else {
                        sendFatalAlert(.illegalParameter)
                        throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.illegalParameter.rawValue)
                    }
                    sni = normalized
                }
            case SwiftTLSExtensionType.alpn.rawValue:
                clientALPN = try SwiftTLSExtensions.parseALPN(extPayload)
            case SwiftTLSExtensionType.supportedVersions.rawValue:
                var er = SwiftTLSByteReader(extPayload)
                let listData = try er.readVector8()
                var lr = SwiftTLSByteReader(listData)
                while !lr.isAtEnd {
                    clientVersions.append(try lr.readUInt16())
                }
            case SwiftTLSExtensionType.supportedGroups.rawValue:
                var er = SwiftTLSByteReader(extPayload)
                let listData = try er.readVector16()
                var lr = SwiftTLSByteReader(listData)
                while !lr.isAtEnd {
                    if let g = SwiftTLSNamedGroup(rawValue: try lr.readUInt16()) {
                        clientGroups.append(g)
                    }
                }
            case SwiftTLSExtensionType.keyShare.rawValue:
                var er = SwiftTLSByteReader(extPayload)
                let listData = try er.readVector16()
                var lr = SwiftTLSByteReader(listData)
                while !lr.isAtEnd {
                    let gRaw = try lr.readUInt16()
                    let keyData = try lr.readVector16()
                    if let g = SwiftTLSNamedGroup(rawValue: gRaw) {
                        clientKeyShares.append((g, keyData))
                    }
                }
            case SwiftTLSExtensionType.signatureAlgorithms.rawValue:
                var er = SwiftTLSByteReader(extPayload)
                let listData = try er.readVector16()
                var lr = SwiftTLSByteReader(listData)
                while !lr.isAtEnd {
                    if let s = SwiftTLSSignatureScheme(rawValue: try lr.readUInt16()) {
                        clientSigAlgs.append(s)
                    }
                }
            case SwiftTLSExtensionType.extendedMasterSecret.rawValue:
                clientOfferedEMS = true
            default:
                break
            }
        }

        clientSNI = sni
        clientRandom = cRandom

        // Negotiate ALPN (RFC 7301: fatal no_application_protocol when clientALPN is non-empty with no intersection)
        if !clientALPN.isEmpty {
            let h2Allowed = context.enableH2
            if h2Allowed && clientALPN.contains("h2") {
                negotiatedALPN = "h2"
            } else if clientALPN.contains("http/1.1") {
                negotiatedALPN = "http/1.1"
            } else {
                sendFatalAlert(.noApplicationProtocol)
                throw SwiftTLSError.handshake("No mutually supported ALPN protocol (client offered: \(clientALPN.joined(separator: ", ")))")
            }
        } else {
            negotiatedALPN = nil
        }

        // Resolve per-SNI certificate identity
        let identity = try context.resolveIdentity(forSNI: sni)
        guard !identity.certificateChainDER.isEmpty else {
            sendFatalAlert(.internalError)
            throw SwiftTLSError.certificate("Server identity provider returned empty certificate chain")
        }

        // Decide TLS 1.3 vs TLS 1.2
        let supportsTLS13 = clientVersions.contains(SwiftTLSVersion.tls13.rawValue)
        if supportsTLS13, let cs = selectTLS13CipherSuite(clientSuites) {
            try proceedTLS13(
                clientHelloRaw: msg.raw,
                sessionID: sessionID,
                cipherSuite: cs,
                clientGroups: clientGroups,
                clientKeyShares: clientKeyShares,
                clientSigAlgs: clientSigAlgs,
                identity: identity
            )
            return
        }

        // Fallback to TLS 1.2
        guard let cs12 = selectTLS12CipherSuite(clientSuites, signer: identity.signer) else {
            sendFatalAlert(.handshakeFailure)
            throw SwiftTLSError.handshake("No mutually supported TLS 1.3 or TLS 1.2 cipher suite")
        }
        try proceedTLS12(
            clientHelloRaw: msg.raw,
            sessionID: sessionID,
            cipherSuite: cs12,
            clientGroups: clientGroups,
            clientSigAlgs: clientSigAlgs,
            useEMS: clientOfferedEMS,
            identity: identity
        )
    }

    // MARK: - TLS 1.3 Server Flight

    private func selectTLS13CipherSuite(_ clientSuites: [UInt16]) -> SwiftTLSCipherSuite? {
        for preferred in SwiftTLSCipherSuite.defaultTLS13 {
            if clientSuites.contains(preferred.rawValue) {
                return preferred
            }
        }
        return nil
    }

    private func proceedTLS13(
        clientHelloRaw: Data,
        sessionID: Data,
        cipherSuite cs: SwiftTLSCipherSuite,
        clientGroups: [SwiftTLSNamedGroup],
        clientKeyShares: [(SwiftTLSNamedGroup, Data)],
        clientSigAlgs: [SwiftTLSSignatureScheme],
        identity: SwiftTLSCertificateIdentity
    ) throws {
        // Pick matching key share
        let supportedOrder: [SwiftTLSNamedGroup] = [.x25519, .secp256r1, .secp384r1, .x25519MLKEM768]
        var matchedShare: (SwiftTLSNamedGroup, Data)?
        for g in supportedOrder {
            if let share = clientKeyShares.first(where: { $0.0 == g }) {
                matchedShare = share
                break
            }
        }

        if matchedShare == nil {
            // Send HelloRetryRequest if we haven't already
            guard !sentHRR,
                  let targetGroup = supportedOrder.first(where: { clientGroups.contains($0) }) else {
                sendFatalAlert(.handshakeFailure)
                throw SwiftTLSError.handshake("No mutually supported key share group")
            }
            sentHRR = true
            transcript.update(clientHelloRaw)
            transcript.replaceWithMessageHash(isSHA384: cs.isSHA384)

            var hrrBody = SwiftTLSByteWriter()
            hrrBody.writeUInt16(SwiftTLSVersion.tls12.rawValue)
            hrrBody.writeBytes(swiftTLSHelloRetryRequestRandom)
            hrrBody.writeVector8(sessionID)
            hrrBody.writeUInt16(cs.rawValue)
            hrrBody.writeUInt8(0)
            hrrBody.writeVector16 { ew in
                ew.writeExtension(.supportedVersions) { $0.writeUInt16(SwiftTLSVersion.tls13.rawValue) }
                ew.writeExtension(.keyShare) { $0.writeUInt16(targetGroup.rawValue) }
            }
            let hrrRaw = swiftTLSWrapHandshake(type: .serverHello, body: hrrBody.data)
            transcript.update(hrrRaw)
            outputBuffer.append(SwiftTLSRecord.serializeFragmented(contentType: .handshake, legacyVersion: 0x0303, payload: hrrRaw))
            outputBuffer.append(SwiftTLSRecord(contentType: .changeCipherSpec, legacyVersion: 0x0303, payload: Data([1])).serialize())
            return
        }

        // RFC 8446 §4.2.3: Require client signature_algorithms and select strictly from PSS/ECDSA/Ed25519 intersection
        guard !clientSigAlgs.isEmpty,
              let chosenScheme = identity.signer.supportedSchemes.first(where: {
                  Self.isTLS13AllowedSignatureScheme($0) && clientSigAlgs.contains($0)
              }) else {
            sendFatalAlert(.handshakeFailure)
            throw SwiftTLSError.handshake("No mutually supported TLS 1.3 signature scheme")
        }

        let (group, peerKeyBytes) = matchedShare!
        let serverShareBytes: Data
        let sharedSecret: Data
        if group == .x25519MLKEM768 {
            (serverShareBytes, sharedSecret) = try SwiftTLSKeyExchangeKeyPair.serverEncapsulateHybrid(clientShare: peerKeyBytes)
        } else {
            let serverKP = try SwiftTLSKeyExchangeKeyPair(group: group)
            serverShareBytes = serverKP.publicKeyBytes
            sharedSecret = try serverKP.sharedSecret(peerPublicKey: peerKeyBytes)
        }

        negotiatedVersionEnum = .tls13
        negotiatedVersion = SwiftTLSVersion.tls13.displayString
        negotiatedCipherSuite = cs
        negotiatedCipher = cs.displayName
        transcript.update(clientHelloRaw)

        // 1. ServerHello
        serverRandom = swiftTLSRandomBytes(32)
        var shBody = SwiftTLSByteWriter()
        shBody.writeUInt16(SwiftTLSVersion.tls12.rawValue)
        shBody.writeBytes(serverRandom)
        shBody.writeVector8(sessionID)
        shBody.writeUInt16(cs.rawValue)
        shBody.writeUInt8(0)
        shBody.writeVector16 { ew in
            ew.writeExtension(.supportedVersions) { $0.writeUInt16(SwiftTLSVersion.tls13.rawValue) }
            ew.writeExtension(.keyShare) { kw in
                kw.writeUInt16(group.rawValue)
                kw.writeVector16(serverShareBytes)
            }
        }
        let shRaw = swiftTLSWrapHandshake(type: .serverHello, body: shBody.data)
        transcript.update(shRaw)
        outputBuffer.append(SwiftTLSRecord.serializeFragmented(contentType: .handshake, legacyVersion: 0x0303, payload: shRaw))
        outputBuffer.append(SwiftTLSRecord(contentType: .changeCipherSpec, legacyVersion: 0x0303, payload: Data([1])).serialize())

        // Derive handshake keys
        var ks = SwiftTLS13KeySchedule(cipherSuite: cs)
        ks.deriveHandshakeSecrets(
            sharedSecret: sharedSecret,
            transcriptHash: transcript.currentHash(isSHA384: cs.isSHA384)
        )
        let (sHsKey, sHsIV) = SwiftTLS13Crypto.deriveTrafficKeys(secret: ks.serverHandshakeTrafficSecret, cipherSuite: cs)
        let (cHsKey, cHsIV) = SwiftTLS13Crypto.deriveTrafficKeys(secret: ks.clientHandshakeTrafficSecret, cipherSuite: cs)
        writeCipher = SwiftTLSRecordCipher(cipherSuite: cs, key: sHsKey, iv: sHsIV, isTLS13: true)
        readCipher = SwiftTLSRecordCipher(cipherSuite: cs, key: cHsKey, iv: cHsIV, isTLS13: true)

        // 2. EncryptedExtensions
        var eeBody = SwiftTLSByteWriter()
        eeBody.writeVector16 { ew in
            if let alpn = negotiatedALPN {
                ew.writeExtension(.alpn, payload: SwiftTLSExtensions.encodeALPN([alpn]))
            }
        }
        let eeRaw = swiftTLSWrapHandshake(type: .encryptedExtensions, body: eeBody.data)
        transcript.update(eeRaw)
        try emitProtectedRecord(contentType: .handshake, plaintext: eeRaw)

        // 3. Certificate
        var certBody = SwiftTLSByteWriter()
        certBody.writeUInt8(0) // empty request context
        certBody.writeVector24 { list in
            for der in identity.certificateChainDER {
                list.writeVector24(der)
                list.writeUInt16(0) // empty extensions
            }
        }
        let certRaw = swiftTLSWrapHandshake(type: .certificate, body: certBody.data)
        transcript.update(certRaw)
        try emitProtectedRecord(contentType: .handshake, plaintext: certRaw)

        // 4. CertificateVerify
        let cvContent = SwiftTLS13Crypto.certificateVerifyContent(
            transcriptHash: transcript.currentHash(isSHA384: cs.isSHA384),
            isServer: true
        )
        let sig = try identity.signer.sign(content: cvContent, scheme: chosenScheme)
        var cvBody = SwiftTLSByteWriter()
        cvBody.writeUInt16(chosenScheme.rawValue)
        cvBody.writeVector16(sig)
        let cvRaw = swiftTLSWrapHandshake(type: .certificateVerify, body: cvBody.data)
        transcript.update(cvRaw)
        try emitProtectedRecord(contentType: .handshake, plaintext: cvRaw)

        // 5. Server Finished
        let verifyData = SwiftTLS13Crypto.finishedVerifyData(
            baseSecret: ks.serverHandshakeTrafficSecret,
            transcriptHash: transcript.currentHash(isSHA384: cs.isSHA384),
            isSHA384: cs.isSHA384
        )
        let finRaw = swiftTLSWrapHandshake(type: .finished, body: verifyData)
        transcript.update(finRaw)
        try emitProtectedRecord(contentType: .handshake, plaintext: finRaw)

        // Derive application traffic secrets; switch server write cipher immediately
        ks.deriveApplicationSecrets(transcriptHash: transcript.currentHash(isSHA384: cs.isSHA384))
        keySchedule = ks
        let (sAppKey, sAppIV) = SwiftTLS13Crypto.deriveTrafficKeys(secret: ks.serverApplicationTrafficSecret, cipherSuite: cs)
        writeCipher = SwiftTLSRecordCipher(cipherSuite: cs, key: sAppKey, iv: sAppIV, isTLS13: true)

        state = .tls13AwaitClientFinished
    }

    private func handleTLS13ClientFinished(_ msg: SwiftTLSHandshakeMessage) throws {
        guard let cs = negotiatedCipherSuite, var ks = keySchedule else {
            throw SwiftTLSError.internalError("Missing TLS 1.3 key schedule")
        }
        let th = transcript.currentHash(isSHA384: cs.isSHA384)
        let expected = SwiftTLS13Crypto.finishedVerifyData(
            baseSecret: ks.clientHandshakeTrafficSecret,
            transcriptHash: th,
            isSHA384: cs.isSHA384
        )
        guard swiftTLSConstantTimeEqual(msg.body, expected) else {
            sendFatalAlert(.decryptError)
            throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.decryptError.rawValue)
        }
        transcript.update(msg.raw)
        ks.deriveResumptionMasterSecret(transcriptHash: transcript.currentHash(isSHA384: cs.isSHA384))
        keySchedule = ks

        let (cAppKey, cAppIV) = SwiftTLS13Crypto.deriveTrafficKeys(secret: ks.clientApplicationTrafficSecret, cipherSuite: cs)
        readCipher = SwiftTLSRecordCipher(cipherSuite: cs, key: cAppKey, iv: cAppIV, isTLS13: true)

        handshakeComplete = true
        state = .connected
    }

    private func handlePostHandshake(_ msg: SwiftTLSHandshakeMessage) throws {
        if msg.type == .keyUpdate, negotiatedVersionEnum == .tls13, var ks = keySchedule, let cs = negotiatedCipherSuite {
            guard msg.body.count == 1 else {
                throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.decodeError.rawValue)
            }
            let req = msg.body[msg.body.startIndex]
            guard req == 0 || req == 1 else {
                sendFatalAlert(.illegalParameter)
                throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.illegalParameter.rawValue)
            }
            let nextClientSecret = ks.updateClientApplicationSecret()
            let (cKey, cIV) = SwiftTLS13Crypto.deriveTrafficKeys(secret: nextClientSecret, cipherSuite: cs)
            readCipher = SwiftTLSRecordCipher(cipherSuite: cs, key: cKey, iv: cIV, isTLS13: true)
            if req == 1 {
                let ku = swiftTLSWrapHandshake(type: .keyUpdate, body: Data([0]))
                try emitProtectedRecord(contentType: .handshake, plaintext: ku)
                let nextServerSecret = ks.updateServerApplicationSecret()
                let (sKey, sIV) = SwiftTLS13Crypto.deriveTrafficKeys(secret: nextServerSecret, cipherSuite: cs)
                writeCipher = SwiftTLSRecordCipher(cipherSuite: cs, key: sKey, iv: sIV, isTLS13: true)
            }
            keySchedule = ks
        }
    }

    // MARK: - TLS 1.2 Server Flight

    private func selectTLS12CipherSuite(_ clientSuites: [UInt16], signer: any SwiftTLSPrivateKeySigner) -> SwiftTLSCipherSuite? {
        let isRSA = signer.supportedSchemes.contains {
            $0 == .rsaPSSRsaeSHA256 || $0 == .rsaPKCS1SHA256 || $0 == .rsaPSSRsaeSHA384 || $0 == .rsaPKCS1SHA384
        }
        for cs in SwiftTLSCipherSuite.defaultTLS12 {
            if cs.isRSA == isRSA && clientSuites.contains(cs.rawValue) {
                return cs
            }
        }
        return nil
    }

    private func proceedTLS12(
        clientHelloRaw: Data,
        sessionID: Data,
        cipherSuite cs: SwiftTLSCipherSuite,
        clientGroups: [SwiftTLSNamedGroup],
        clientSigAlgs: [SwiftTLSSignatureScheme],
        useEMS: Bool,
        identity: SwiftTLSCertificateIdentity
    ) throws {
        // Select curve and signature scheme strictly within client capability intersections
        let tls12SupportedGroups: [SwiftTLSNamedGroup] = [.x25519, .secp256r1, .secp384r1]
        guard let group = tls12SupportedGroups.first(where: { clientGroups.contains($0) }) else {
            sendFatalAlert(.handshakeFailure)
            throw SwiftTLSError.handshake("No mutually supported TLS 1.2 ECDHE curve")
        }
        guard !clientSigAlgs.isEmpty,
              let chosenScheme = identity.signer.supportedSchemes.first(where: { clientSigAlgs.contains($0) }) else {
            sendFatalAlert(.handshakeFailure)
            throw SwiftTLSError.handshake("No mutually supported TLS 1.2 signature scheme")
        }

        negotiatedVersionEnum = .tls12
        negotiatedVersion = SwiftTLSVersion.tls12.displayString
        negotiatedCipherSuite = cs
        negotiatedCipher = cs.displayName
        tls12UseEMS = useEMS
        transcript.update(clientHelloRaw)

        // 1. ServerHello (RFC 8446 §4.1.3 TLS 1.2 downgrade protection sentinel in last 8 bytes)
        var rnd = swiftTLSRandomBytes(32)
        let downgradeSentinel: [UInt8] = [0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44, 0x01]
        rnd.replaceSubrange(24..<32, with: downgradeSentinel)
        serverRandom = rnd
        var shBody = SwiftTLSByteWriter()
        shBody.writeUInt16(SwiftTLSVersion.tls12.rawValue)
        shBody.writeBytes(serverRandom)
        shBody.writeVector8(sessionID.isEmpty ? swiftTLSRandomBytes(32) : sessionID)
        shBody.writeUInt16(cs.rawValue)
        shBody.writeUInt8(0)
        shBody.writeVector16 { ew in
            ew.writeExtension(.renegotiationInfo, payload: Data([0x00]))
            if useEMS {
                ew.writeExtension(.extendedMasterSecret, payload: Data())
            }
            if let alpn = negotiatedALPN {
                ew.writeExtension(.alpn, payload: SwiftTLSExtensions.encodeALPN([alpn]))
            }
        }
        let shRaw = swiftTLSWrapHandshake(type: .serverHello, body: shBody.data)
        transcript.update(shRaw)
        outputBuffer.append(SwiftTLSRecord.serializeFragmented(contentType: .handshake, legacyVersion: 0x0303, payload: shRaw))

        // 2. Certificate
        var certBody = SwiftTLSByteWriter()
        certBody.writeVector24 { list in
            for der in identity.certificateChainDER {
                list.writeVector24(der)
            }
        }
        let certRaw = swiftTLSWrapHandshake(type: .certificate, body: certBody.data)
        transcript.update(certRaw)
        outputBuffer.append(SwiftTLSRecord.serializeFragmented(contentType: .handshake, legacyVersion: 0x0303, payload: certRaw))

        // 3. ServerKeyExchange (ECDHE)
        let kp = try SwiftTLSKeyExchangeKeyPair(group: group)
        tls12KeyPair = kp

        var params = SwiftTLSByteWriter()
        params.writeUInt8(3) // named_curve
        params.writeUInt16(group.rawValue)
        params.writeVector8(kp.publicKeyBytes)

        var signedContent = Data()
        signedContent.append(clientRandom)
        signedContent.append(serverRandom)
        signedContent.append(params.data)
        let sig = try identity.signer.sign(content: signedContent, scheme: chosenScheme)

        var skeBody = SwiftTLSByteWriter()
        skeBody.writeBytes(params.data)
        skeBody.writeUInt16(chosenScheme.rawValue)
        skeBody.writeVector16(sig)
        let skeRaw = swiftTLSWrapHandshake(type: .serverKeyExchange, body: skeBody.data)
        transcript.update(skeRaw)
        outputBuffer.append(SwiftTLSRecord.serializeFragmented(contentType: .handshake, legacyVersion: 0x0303, payload: skeRaw))

        // 4. ServerHelloDone
        let shdRaw = swiftTLSWrapHandshake(type: .serverHelloDone, body: Data())
        transcript.update(shdRaw)
        outputBuffer.append(SwiftTLSRecord.serializeFragmented(contentType: .handshake, legacyVersion: 0x0303, payload: shdRaw))

        state = .tls12AwaitClientKeyExchange
    }

    private func handleTLS12ClientKeyExchange(_ msg: SwiftTLSHandshakeMessage) throws {
        transcript.update(msg.raw)
        guard let cs = negotiatedCipherSuite, let kp = tls12KeyPair else {
            throw SwiftTLSError.internalError("Missing TLS 1.2 key pair")
        }
        var r = SwiftTLSByteReader(msg.body)
        let clientPub = try r.readVector8()
        let pms = try kp.sharedSecret(peerPublicKey: clientPub)

        if tls12UseEMS {
            let sessionHash = transcript.currentHash(isSHA384: cs.isSHA384)
            tls12MasterSecret = SwiftTLS12PRF.extendedMasterSecret(
                preMasterSecret: pms,
                sessionHash: sessionHash,
                isSHA384: cs.isSHA384
            )
        } else {
            tls12MasterSecret = SwiftTLS12PRF.masterSecret(
                preMasterSecret: pms,
                clientRandom: clientRandom,
                serverRandom: serverRandom,
                isSHA384: cs.isSHA384
            )
        }

        let kb = SwiftTLS12PRF.deriveKeyBlock(
            masterSecret: tls12MasterSecret,
            clientRandom: clientRandom,
            serverRandom: serverRandom,
            cipherSuite: cs
        )
        tls12ClientWriteKey = kb.clientKey
        tls12ServerWriteKey = kb.serverKey
        tls12ClientWriteIV = kb.clientIV
        tls12ServerWriteIV = kb.serverIV

        state = .tls12AwaitChangeCipherSpec
    }

    private func handleTLS12ClientFinished(_ msg: SwiftTLSHandshakeMessage) throws {
        guard let cs = negotiatedCipherSuite else {
            throw SwiftTLSError.internalError("Missing TLS 1.2 cipher suite")
        }
        let thBefore = transcript.currentHash(isSHA384: cs.isSHA384)
        let expected = SwiftTLS12PRF.verifyData(
            masterSecret: tls12MasterSecret,
            isClient: true,
            transcriptHash: thBefore,
            isSHA384: cs.isSHA384
        )
        guard swiftTLSConstantTimeEqual(msg.body, expected) else {
            sendFatalAlert(.decryptError)
            throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.decryptError.rawValue)
        }
        transcript.update(msg.raw)

        // Send ChangeCipherSpec + Server Finished
        outputBuffer.append(SwiftTLSRecord(contentType: .changeCipherSpec, legacyVersion: 0x0303, payload: Data([1])).serialize())
        writeCipher = SwiftTLSRecordCipher(
            cipherSuite: cs,
            key: tls12ServerWriteKey,
            iv: tls12ServerWriteIV,
            isTLS13: false
        )

        let thServer = transcript.currentHash(isSHA384: cs.isSHA384)
        let serverVerify = SwiftTLS12PRF.verifyData(
            masterSecret: tls12MasterSecret,
            isClient: false,
            transcriptHash: thServer,
            isSHA384: cs.isSHA384
        )
        let finRaw = swiftTLSWrapHandshake(type: .finished, body: serverVerify)
        transcript.update(finRaw)
        try emitProtectedRecord(contentType: .handshake, plaintext: finRaw)

        handshakeComplete = true
        state = .connected
    }

    private func emitProtectedRecord(contentType: SwiftTLSContentType, plaintext: Data) throws {
        guard var wc = writeCipher else {
            throw SwiftTLSError.internalError("Server write cipher not initialized")
        }
        defer { writeCipher = wc }
        let maxRecordSize = SwiftTLSRecord.maxPlaintextLength
        if plaintext.isEmpty {
            if wc.isTLS13 {
                try wc.sealTLS13Into(contentType: contentType, plaintext: plaintext, output: &outputBuffer)
            } else {
                try wc.sealTLS12Into(contentType: contentType, plaintext: plaintext, output: &outputBuffer)
            }
            return
        }
        let base = plaintext.startIndex
        var offset = 0
        while offset < plaintext.count {
            let end = min(offset + maxRecordSize, plaintext.count)
            let slice = plaintext[(base + offset)..<(base + end)]
            if wc.isTLS13 {
                try wc.sealTLS13Into(contentType: contentType, plaintext: slice, output: &outputBuffer)
            } else {
                try wc.sealTLS12Into(contentType: contentType, plaintext: slice, output: &outputBuffer)
            }
            offset = end
        }
    }
}

// MARK: - POSIX FD Driver (Non-blocking & Blocking, aligns with MITMTLSServer.h)

public final class SwiftTLSServerFDConnection {
    public let fd: Int32
    public let server: SwiftTLSServer
    private var pendingWireOut = Data()
    private var pendingWireOutOffset = 0
    private var readScratch = [UInt8](repeating: 0, count: 16384)

    private var hasPendingWireOut: Bool { pendingWireOutOffset < pendingWireOut.count }

    public var sni: String? { server.clientSNI }
    public var alpn: String? { server.negotiatedALPN }
    public var isHandshakeComplete: Bool { server.handshakeComplete }

    public init(context: SwiftTLSServerContext, fd: Int32) throws {
        self.fd = fd
        self.server = SwiftTLSServer(context: context)
        let flags = fcntl(fd, F_GETFL, 0)
        if flags >= 0 {
            _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)
        }
    }

    /// 非阻塞推进握手一步。
    public func handshakeStep() throws -> SwiftTLSIOStatus {
        let flushStatus = try flushWireOut()
        if flushStatus == .wantWrite { return .wantWrite }

        while !server.handshakeComplete {
            let status: SwiftTLSIOStatus
            do {
                status = try server.handshake()
            } catch {
                if let out = server.takeOutput() {
                    appendWireOut(out)
                }
                _ = try? flushWireOut()
                throw error
            }
            if let out = server.takeOutput() {
                appendWireOut(out)
            }
            let wStatus = try flushWireOut()
            if status == .ok {
                return wStatus == .wantWrite ? .wantWrite : .ok
            }
            if status == .closed { return .closed }
            if wStatus == .wantWrite { return .wantWrite }

            // Try reading from fd
            let rStatus = try pumpWireIn()
            if rStatus == .wantRead { return .wantRead }
            if rStatus == .closed { return .closed }
        }
        return .ok
    }

    /// 阻塞版握手（带超时，内部用 poll 驱动）。
    public func accept(timeout: TimeInterval) throws {
        let deadline = Date().addingTimeInterval(timeout)
        while true {
            let st = try handshakeStep()
            switch st {
            case .ok: return
            case .closed: throw SwiftTLSError.closed
            case .wantRead:
                try waitFD(events: Int16(POLLIN), deadline: deadline)
            case .wantWrite:
                try waitFD(events: Int16(POLLOUT), deadline: deadline)
            case .error:
                throw SwiftTLSError.handshake("TLS server accept failed")
            }
        }
    }

    /// 非阻塞读。
    public func readTry(maxLength: Int) throws -> (status: SwiftTLSIOStatus, data: Data?) {
        while true {
            let st: SwiftTLSIOStatus
            let data: Data?
            do {
                (st, data) = try server.read(maxLength: maxLength)
            } catch {
                if let out = server.takeOutput() {
                    appendWireOut(out)
                }
                _ = try? flushWireOut()
                throw error
            }
            if let out = server.takeOutput() {
                appendWireOut(out)
                _ = try? flushWireOut()
            }
            if st != .wantRead {
                return (st, data)
            }
            let rSt = try pumpWireIn()
            if rSt == .wantRead { return (.wantRead, nil) }
            if rSt == .closed { return (.closed, nil) }
        }
    }

    /// 非阻塞写。
    public func writeTry(_ data: Data) throws -> (status: SwiftTLSIOStatus, written: Int) {
        if hasPendingWireOut {
            let fl = try flushWireOut()
            if fl == .wantWrite || hasPendingWireOut { return (.wantWrite, 0) }
        }
        let (st, consumed) = try server.write(data)
        if let out = server.takeOutput() {
            appendWireOut(out)
        }
        _ = try flushWireOut()
        return (st, consumed)
    }

    /// 零拷贝指针非阻塞写（对齐 MITMTLSWriteBytesTry）。
    public func writeBytesTry(_ bytes: UnsafeRawPointer, length: Int) throws -> (status: SwiftTLSIOStatus, written: Int) {
        let data = Data(bytes: bytes, count: length)
        return try writeTry(data)
    }

    /// 阻塞读（带超时）。
    public func read(maxLength: Int, timeout: TimeInterval) throws -> Data {
        let deadline = Date().addingTimeInterval(timeout)
        while true {
            let (st, data) = try readTry(maxLength: maxLength)
            switch st {
            case .ok: return data ?? Data()
            case .closed: return Data()
            case .wantRead:
                try waitFD(events: Int16(POLLIN), deadline: deadline)
            case .wantWrite:
                try waitFD(events: Int16(POLLOUT), deadline: deadline)
            case .error:
                throw SwiftTLSError.read("TLS server read failed")
            }
        }
    }

    /// 阻塞写（带超时）。
    public func write(_ data: Data, timeout: TimeInterval) throws {
        let deadline = Date().addingTimeInterval(timeout)
        var offset = 0
        while offset < data.count {
            let slice = Data(data[(data.startIndex + offset)...])
            let (st, written) = try writeTry(slice)
            switch st {
            case .ok:
                offset += written
            case .wantWrite:
                try waitFD(events: Int16(POLLOUT), deadline: deadline)
            case .wantRead:
                try waitFD(events: Int16(POLLIN), deadline: deadline)
            case .closed:
                throw SwiftTLSError.closed
            case .error:
                throw SwiftTLSError.write("TLS server write failed")
            }
        }
        while hasPendingWireOut {
            let fl = try flushWireOut()
            if fl == .wantWrite {
                try waitFD(events: Int16(POLLOUT), deadline: deadline)
            }
        }
    }

    /// 半关闭写侧：发 close_notify；仅在缓冲密文全部刷出后才 shutdown(fd, SHUT_WR) 以避免截断。
    public func shutdownWrite() {
        _ = try? server.sendCloseNotify()
        if let out = server.takeOutput() {
            appendWireOut(out)
        }
        let deadline = Date().addingTimeInterval(0.2)
        while hasPendingWireOut {
            guard let fl = try? flushWireOut() else { break }
            if fl == .wantWrite {
                if (try? waitFD(events: Int16(POLLOUT), deadline: deadline)) == nil {
                    break
                }
            } else {
                break
            }
        }
        if !hasPendingWireOut {
            _ = Darwin.shutdown(fd, SHUT_WR)
        }
    }

    // MARK: - Private FD I/O

    private func appendWireOut(_ out: Data) {
        guard !out.isEmpty else { return }
        if !hasPendingWireOut {
            pendingWireOut = out
            pendingWireOutOffset = 0
        } else {
            pendingWireOut.append(out)
        }
    }

    private func flushWireOut() throws -> SwiftTLSIOStatus {
        while hasPendingWireOut {
            let remaining = pendingWireOut.count - pendingWireOutOffset
            let offset = pendingWireOutOffset
            let n: ssize_t = pendingWireOut.withUnsafeBytes { ptr in
                guard let base = ptr.baseAddress else { return 0 }
                return Darwin.send(fd, base.advanced(by: offset), remaining, 0)
            }
            if n > 0 {
                pendingWireOutOffset += Int(n)
                swiftTLSCompactInputBuffer(&pendingWireOut, offset: &pendingWireOutOffset)
            } else if n < 0 {
                if errno == EAGAIN || errno == EWOULDBLOCK {
                    return .wantWrite
                }
                if errno == EINTR { continue }
                throw SwiftTLSError.write("Socket send failed: errno=\(errno)")
            } else {
                return .closed
            }
        }
        return .ok
    }

    private func pumpWireIn() throws -> SwiftTLSIOStatus {
        let n = readScratch.withUnsafeMutableBytes { ptr in
            Darwin.recv(fd, ptr.baseAddress, ptr.count, 0)
        }
        if n > 0 {
            server.feedInput(Data(bytes: readScratch, count: Int(n)))
            return .ok
        } else if n == 0 {
            return .closed
        } else {
            if errno == EAGAIN || errno == EWOULDBLOCK {
                return .wantRead
            }
            if errno == EINTR { return .ok }
            throw SwiftTLSError.read("Socket recv failed: errno=\(errno)")
        }
    }

    private func waitFD(events: Int16, deadline: Date) throws {
        let remaining = deadline.timeIntervalSinceNow
        if remaining <= 0 {
            throw SwiftTLSError.handshake("TLS socket operation timed out")
        }
        var pfd = pollfd(fd: fd, events: events, revents: 0)
        let ms = max(1, Int32(remaining * 1000))
        let rc = Darwin.poll(&pfd, 1, ms)
        if rc == 0 {
            throw SwiftTLSError.handshake("TLS socket poll timed out")
        }
        if rc < 0 && errno != EINTR {
            throw SwiftTLSError.read("poll failed: errno=\(errno)")
        }
    }
}
