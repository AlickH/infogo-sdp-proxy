//
// SwiftTLSClient.swift
// 纯 Swift Memory-BIO TLS 1.3 + 精简 TLS 1.2 (ECDHE-AEAD) 客户端状态机。
// 覆盖 BoringTLS.h 与 OpenVPNTLS.h 的全部语义：
//   - ECH（fail-closed）
//   - mTLS（客户端证书签名）
//   - SNI / IP 字面量
//   - ALPN 协商
//   - maxTLSVersion="1.2"/"1.3" 与 minTLSVersion
//   - KeyUpdate 与 close_notify
//   - RFC 5705 Exporter
//

import CryptoKit
import Foundation

// MARK: - Client Options

public struct SwiftTLSClientOptions: Sendable {
    public var serverName: String
    public var skipVerify: Bool
    public var alpn: [String]
    public var clientIdentity: SwiftTLSCertificateIdentity?
    public var pinnedServerPublicKeyDER: Data?
    public var echConfigList: Data?
    public var fingerprintHex: String?
    public var nameCertVerify: String?
    public var rootCADER: Data?
    public var rootCAPEM: String?
    /// 强制 TLS 版本上限（"1.2" / "1.3" / nil）。
    public var maxTLSVersion: String?
    /// 强制 TLS 版本下限（"1.2" / "1.3" / nil）。
    public var minTLSVersion: String?
    /// OpenVPN 兼容证书策略字段（传递给 certificateVerifier）。
    public var remoteCertTLS: String?
    public var verifyX509Name: String?
    public var verifyX509NameType: String?
    /// 可注入证书校验回调（集成 SwiftX509 时传入；nil 使用内置默认校验器）。
    public var certificateVerifier: SwiftTLSCertificateVerifyHandler?
    /// 可注入签名验证回调（集成 SwiftX509 时传入；nil 使用内置默认验证器）。
    public var signatureVerifier: SwiftTLSSignatureVerifyHandler?

    public init(
        serverName: String = "",
        skipVerify: Bool = false,
        alpn: [String] = [],
        clientIdentity: SwiftTLSCertificateIdentity? = nil,
        pinnedServerPublicKeyDER: Data? = nil,
        echConfigList: Data? = nil,
        fingerprintHex: String? = nil,
        nameCertVerify: String? = nil,
        rootCADER: Data? = nil,
        rootCAPEM: String? = nil,
        maxTLSVersion: String? = nil,
        minTLSVersion: String? = nil,
        remoteCertTLS: String? = nil,
        verifyX509Name: String? = nil,
        verifyX509NameType: String? = nil,
        certificateVerifier: SwiftTLSCertificateVerifyHandler? = nil,
        signatureVerifier: SwiftTLSSignatureVerifyHandler? = nil
    ) {
        self.serverName = serverName
        self.skipVerify = skipVerify
        self.alpn = alpn
        self.clientIdentity = clientIdentity
        self.pinnedServerPublicKeyDER = pinnedServerPublicKeyDER
        self.echConfigList = echConfigList
        self.fingerprintHex = fingerprintHex
        self.nameCertVerify = nameCertVerify
        self.rootCADER = rootCADER
        self.rootCAPEM = rootCAPEM
        self.maxTLSVersion = maxTLSVersion
        self.minTLSVersion = minTLSVersion
        self.remoteCertTLS = remoteCertTLS
        self.verifyX509Name = verifyX509Name
        self.verifyX509NameType = verifyX509NameType
        self.certificateVerifier = certificateVerifier
        self.signatureVerifier = signatureVerifier
    }
}

// MARK: - Memory-BIO TLS Client

public final class SwiftTLSClient {
    private enum State {
        case initial
        case awaitServerHello
        // TLS 1.3 states
        case tls13AwaitEncryptedExtensions
        case tls13AwaitCertOrCertReq
        case tls13AwaitCertVerify
        case tls13AwaitFinished
        // TLS 1.2 states
        case tls12AwaitCertificate
        case tls12AwaitServerKeyExchange
        case tls12AwaitServerHelloDone
        case tls12AwaitChangeCipherSpec
        case tls12AwaitFinished
        // Established & Closed
        case connected
        case closed
        case failed
    }

    public let options: SwiftTLSClientOptions

    public private(set) var handshakeComplete: Bool = false
    public private(set) var echRequested: Bool = false
    public private(set) var echAccepted: Bool = false
    public private(set) var negotiatedVersion: String?
    public private(set) var negotiatedCipher: String?
    public private(set) var negotiatedCipherSuite: SwiftTLSCipherSuite?
    public private(set) var peerSubject: String?
    public private(set) var negotiatedALPN: String?
    public private(set) var peerCertificateChainDER: [Data] = []

    private let allowTLS13: Bool
    private let allowTLS12: Bool
    private var state: State = .initial
    private var negotiatedVersionEnum: SwiftTLSVersion?

    private var inputBuffer = Data()
    private var inputOffset = 0
    private var outputBuffer = Data()
    private var handshakeBuffer = Data()
    private var appReadBuffer = Data()
    private var appReadOffset = 0
    private var peerClosed = false
    private var shutdownSent = false

    // Key exchange & randoms
    private var clientRandom = Data()
    private var serverRandom = Data()
    private var legacySessionID = Data()
    private var keyPairs: [SwiftTLSNamedGroup: SwiftTLSKeyExchangeKeyPair] = [:]
    private var sentDummyCCS = false
    private var receivedHRR = false
    private var ccsCount = 0
    private var ch1OfferedGroups: [SwiftTLSNamedGroup] = []
    private var ch1SentKeyShareGroups: Set<SwiftTLSNamedGroup> = []
    private var hrrCipherSuite: SwiftTLSCipherSuite?
    /// HRR 指定的 selected_group（非 cookie-only 时持久化，最终 ServerHello 必须与之相同）。
    private var hrrPersistedGroup: SwiftTLSNamedGroup?

    // ECH
    private var echState: SwiftTLSECHClientState?
    private var echInnerTranscript = Data()

    // Transcript & Key Schedule
    private var transcript = SwiftTLSTranscriptHash()
    private var tls12RawTranscript = Data()
    private var keySchedule: SwiftTLS13KeySchedule?

    // TLS 1.3 mTLS state
    private var certRequested = false
    private var certRequestContext = Data()
    private var certRequestSigAlgs: [SwiftTLSSignatureScheme] = []

    // TLS 1.2 state
    private var tls12UseEMS = false
    private var tls12ServerGroup: SwiftTLSNamedGroup?
    private var tls12ServerEphemeralPubKey = Data()
    private var tls12MasterSecret = Data()
    private var tls12ClientWriteKey = Data()
    private var tls12ServerWriteKey = Data()
    private var tls12ClientWriteIV = Data()
    private var tls12ServerWriteIV = Data()
    private var tls12CertRequested = false

    // Active record ciphers
    private var readCipher: SwiftTLSRecordCipher?
    private var writeCipher: SwiftTLSRecordCipher?

    public init(options: SwiftTLSClientOptions) throws {
        self.options = options

        // Eager config validation (aligns with BoringTLSClient initWithOptions:error:)
        if let fp = options.fingerprintHex, !fp.isEmpty {
            guard swiftTLSNormalizeFingerprintHex(fp) != nil else {
                throw SwiftTLSError.config("Invalid SHA-256 fingerprint format (expected 64 hex chars)")
            }
        }
        if !options.serverName.isEmpty && !swiftTLSIsIPLiteral(options.serverName) {
            guard options.serverName.utf8.count <= 255 else {
                throw SwiftTLSError.config("SNI serverName exceeds 255 bytes")
            }
        }
        if !options.alpn.isEmpty {
            var alpnTotalLen = 0
            for proto in options.alpn where !proto.isEmpty {
                let byteLen = proto.utf8.count
                guard byteLen <= Int(UInt8.max) else {
                    throw SwiftTLSError.config("ALPN protocol exceeds 255 bytes")
                }
                alpnTotalLen += 1 + byteLen
                guard alpnTotalLen <= Int(UInt16.max) else {
                    throw SwiftTLSError.config("ALPN protocol list exceeds 65535 bytes")
                }
            }
        }

        let maxVer = try Self.parseVersionFlag(options.maxTLSVersion, defaultVersion: .tls13)
        let minVer = try Self.parseVersionFlag(options.minTLSVersion, defaultVersion: .tls12)
        guard minVer.rawValue <= maxVer.rawValue else {
            throw SwiftTLSError.config("minTLSVersion (\(minVer.displayString)) > maxTLSVersion (\(maxVer.displayString))")
        }
        self.allowTLS13 = (maxVer == .tls13)
        self.allowTLS12 = (minVer == .tls12)

        if let echList = options.echConfigList, !echList.isEmpty {
            guard allowTLS13 else {
                throw SwiftTLSError.config("ECH requires TLS 1.3")
            }
            self.echState = try SwiftTLSECHClientState(echConfigList: echList)
            self.echRequested = true
        }
    }

    private static func parseVersionFlag(_ flag: String?, defaultVersion: SwiftTLSVersion) throws -> SwiftTLSVersion {
        guard let f = flag?.trimmingCharacters(in: .whitespacesAndNewlines), !f.isEmpty else {
            return defaultVersion
        }
        switch f.lowercased() {
        case "1.2", "tls1.2", "tlsv1.2": return .tls12
        case "1.3", "tls1.3", "tlsv1.3": return .tls13
        default:
            throw SwiftTLSError.config("Unsupported TLS version string: \(f)")
        }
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
        if state == .failed { throw SwiftTLSError.handshake("Handshake already failed") }

        do {
            if state == .initial {
                try sendClientHello(hrrSelectedGroup: nil, hrrCookie: nil)
                state = .awaitServerHello
            }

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
            throw SwiftTLSError.internalError("Write cipher not initialized")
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

    /// 发送 TLS 1.3 KeyUpdate（RFC 8446 §4.6.3）并轮换客户端发送密钥。
    public func sendKeyUpdate(requestUpdate: Bool = false) throws {
        guard handshakeComplete, negotiatedVersionEnum == .tls13, var ks = keySchedule, let cs = negotiatedCipherSuite else {
            throw SwiftTLSError.write("KeyUpdate requires an established TLS 1.3 session")
        }
        let body = Data([requestUpdate ? 1 : 0])
        let hs = swiftTLSWrapHandshake(type: .keyUpdate, body: body)
        try emitProtectedRecord(contentType: .handshake, plaintext: hs)

        let nextSecret = ks.updateClientApplicationSecret()
        keySchedule = ks
        let (k, iv) = SwiftTLS13Crypto.deriveTrafficKeys(secret: nextSecret, cipherSuite: cs)
        writeCipher = SwiftTLSRecordCipher(cipherSuite: cs, key: k, iv: iv, isTLS13: true)
    }

    /// RFC 5705 / RFC 8446 §7.5 Keying Material Exporter。
    public func exportKeyingMaterial(label: Data, context: Data? = nil, length: Int) -> Data? {
        guard handshakeComplete, let cs = negotiatedCipherSuite, length >= 0 else { return nil }
        if length == 0 { return Data() }
        if negotiatedVersionEnum == .tls13, let ks = keySchedule {
            return SwiftTLS13Crypto.exportKeyingMaterial(
                exporterMasterSecret: ks.exporterMasterSecret,
                label: label,
                context: context ?? Data(),
                length: length,
                isSHA384: cs.isSHA384
            )
        }
        if negotiatedVersionEnum == .tls12 {
            var seed = Data()
            seed.append(clientRandom)
            seed.append(serverRandom)
            if let ctx = context {
                guard ctx.count <= Int(UInt16.max) else { return nil }
                var w = SwiftTLSByteWriter()
                w.writeVector16(ctx)
                seed.append(w.data)
            }
            return SwiftTLS12PRF.prf(
                secret: tls12MasterSecret,
                label: String(decoding: label, as: UTF8.self),
                seed: seed,
                length: length,
                isSHA384: cs.isSHA384
            )
        }
        return nil
    }

    // MARK: - ClientHello Generation

    private func sendClientHello(hrrSelectedGroup: SwiftTLSNamedGroup?, hrrCookie: Data?) throws {
        if clientRandom.isEmpty {
            clientRandom = swiftTLSRandomBytes(32)
            legacySessionID = swiftTLSRandomBytes(32)
        }

        let groups: [SwiftTLSNamedGroup] = [.x25519, .secp256r1, .secp384r1]
        var sharesToSend: [(SwiftTLSNamedGroup, Data)] = []

        if let hrrGroup = hrrSelectedGroup {
            let kp = try SwiftTLSKeyExchangeKeyPair(group: hrrGroup)
            keyPairs[hrrGroup] = kp
            sharesToSend.append((hrrGroup, kp.publicKeyBytes))
        } else if receivedHRR {
            // Cookie-only HRR: re-send the same key shares as CH1
            for g: SwiftTLSNamedGroup in [.x25519, .secp256r1] {
                if let existing = keyPairs[g] {
                    sharesToSend.append((g, existing.publicKeyBytes))
                }
            }
        } else {
            let x25519KP = try SwiftTLSKeyExchangeKeyPair(group: .x25519)
            let p256KP = try SwiftTLSKeyExchangeKeyPair(group: .secp256r1)
            keyPairs[.x25519] = x25519KP
            keyPairs[.secp256r1] = p256KP
            sharesToSend.append((.x25519, x25519KP.publicKeyBytes))
            sharesToSend.append((.secp256r1, p256KP.publicKeyBytes))
            ch1OfferedGroups = groups
            ch1SentKeyShareGroups = Set(sharesToSend.map(\.0))
        }

        var cipherSuites: [SwiftTLSCipherSuite] = []
        if allowTLS13 { cipherSuites.append(contentsOf: SwiftTLSCipherSuite.defaultTLS13) }
        if allowTLS12 { cipherSuites.append(contentsOf: SwiftTLSCipherSuite.defaultTLS12) }

        var supportedVersions: [SwiftTLSVersion] = []
        if allowTLS13 { supportedVersions.append(.tls13) }
        if allowTLS12 { supportedVersions.append(.tls12) }

        var exts: [(SwiftTLSExtensionType, Data)] = []
        if !options.serverName.isEmpty && !swiftTLSIsIPLiteral(options.serverName) {
            guard options.serverName.utf8.count <= 255 else {
                throw SwiftTLSError.config("SNI serverName exceeds 255 bytes")
            }
            exts.append((.serverName, SwiftTLSExtensions.encodeSNI(options.serverName)))
        }
        exts.append((.supportedGroups, SwiftTLSExtensions.encodeSupportedGroups(groups)))
        exts.append((.ecPointFormats, Data([0x01, 0x00]))) // uncompressed
        exts.append((.signatureAlgorithms, SwiftTLSExtensions.encodeSignatureAlgorithms(SwiftTLSSignatureScheme.defaultList)))
        if !options.alpn.isEmpty {
            exts.append((.alpn, SwiftTLSExtensions.encodeALPN(options.alpn)))
        }
        exts.append((.extendedMasterSecret, Data()))
        exts.append((.renegotiationInfo, Data([0x00])))
        if allowTLS13 {
            exts.append((.supportedVersions, SwiftTLSExtensions.encodeClientSupportedVersions(supportedVersions)))
            exts.append((.pskKeyExchangeModes, Data([0x01, 0x01]))) // psk_dhe_ke
            exts.append((.keyShare, SwiftTLSExtensions.encodeClientKeyShares(sharesToSend)))
        }
        if let cookie = hrrCookie {
            guard !cookie.isEmpty, cookie.count <= 1024 else {
                throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.illegalParameter.rawValue)
            }
            var cw = SwiftTLSByteWriter()
            try cw.writeVector16Checked(cookie)
            exts.append((.cookie, cw.data))
        }

        var body = SwiftTLSByteWriter(capacity: 512)
        body.writeUInt16(SwiftTLSVersion.tls12.rawValue)
        body.writeBytes(clientRandom)
        try body.writeVector8Checked(legacySessionID)
        try body.writeVector16Checked { cw in
            for cs in cipherSuites { cw.writeUInt16(cs.rawValue) }
        }
        body.writeUInt8(1)
        body.writeUInt8(0) // compression = null
        try body.writeVector16Checked { ew in
            for (t, p) in exts {
                try ew.writeExtensionChecked(t, payload: p)
            }
        }

        let wireHandshake: Data
        if let ech = echState {
            // Outer extensions exclude inner SNI; ECH state adds publicName SNI + 0xfe0d
            let outerExts = exts.filter { $0.0 != .serverName }
            let outerRandom = swiftTLSRandomBytes(32)
            let (outerRaw, innerRaw) = try ech.buildOuterClientHello(
                innerClientHelloBodyWithoutECHExt: body.data,
                innerRandom: clientRandom,
                innerSNI: options.serverName,
                outerRandom: outerRandom,
                legacySessionID: legacySessionID,
                cipherSuites: cipherSuites,
                outerBaseExtensions: outerExts,
                isHRRRetry: receivedHRR
            )
            wireHandshake = outerRaw
            // Transcript tracks inner ClientHello when ECH is used
            transcript.update(innerRaw)
            if receivedHRR {
                echInnerTranscript.append(innerRaw)
            } else {
                echInnerTranscript = innerRaw
            }
        } else {
            wireHandshake = swiftTLSWrapHandshake(type: .clientHello, body: body.data)
            transcript.update(wireHandshake)
            if allowTLS12 && options.clientIdentity != nil {
                tls12RawTranscript.append(wireHandshake)
            }
        }

        if receivedHRR && !sentDummyCCS {
            outputBuffer.append(SwiftTLSRecord(contentType: .changeCipherSpec, legacyVersion: 0x0303, payload: Data([1])).serialize())
            sentDummyCCS = true
        }
        outputBuffer.append(SwiftTLSRecord.serializeFragmented(contentType: .handshake, legacyVersion: 0x0301, payload: wireHandshake))
    }

    // MARK: - Incoming Record Processing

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
                    throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.unexpectedMessage.rawValue)
                }
                guard let cs = negotiatedCipherSuite else { throw SwiftTLSError.internalError("missing cipher") }
                readCipher = SwiftTLSRecordCipher(
                    cipherSuite: cs,
                    key: tls12ServerWriteKey,
                    iv: tls12ServerWriteIV,
                    isTLS13: false
                )
                state = .tls12AwaitFinished
            } else {
                // In TLS 1.3, middlebox compatibility CCS must be [0x01] and bounded.
                guard record.payload.count == 1 && record.payload[record.payload.startIndex] == 0x01 else {
                    throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.unexpectedMessage.rawValue)
                }
                ccsCount += 1
                guard ccsCount <= 32 else {
                    throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.unexpectedMessage.rawValue)
                }
            }

        case .alert:
            if readCipher?.isTLS13 == true {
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
                throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.unexpectedMessage.rawValue)
            }
            if rc.isTLS13 {
                let (innerType, plaintext) = try rc.openTLS13(recordPayload: record.payload, legacyVersion: record.legacyVersion)
                readCipher = rc
                switch innerType {
                case .handshake:
                    guard !plaintext.isEmpty else {
                        throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.unexpectedMessage.rawValue)
                    }
                    handshakeBuffer.append(plaintext)
                    try drainHandshakeMessages()
                case .applicationData:
                    guard handshakeComplete else {
                        throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.unexpectedMessage.rawValue)
                    }
                    appReadBuffer.append(plaintext)
                case .alert:
                    guard !plaintext.isEmpty else {
                        throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.unexpectedMessage.rawValue)
                    }
                    try handleAlert(plaintext)
                case .changeCipherSpec:
                    throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.unexpectedMessage.rawValue)
                }
            } else {
                guard handshakeComplete else {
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
            case .awaitServerHello:
                guard msg.type == .serverHello else {
                    throw SwiftTLSError.handshake("Expected ServerHello, got \(msg.type)")
                }
                try handleServerHello(msg)
                if negotiatedVersionEnum == .tls13 && !handshakeBuffer.isEmpty {
                    throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.unexpectedMessage.rawValue)
                }

            // TLS 1.3 flight
            case .tls13AwaitEncryptedExtensions:
                guard msg.type == .encryptedExtensions else {
                    throw SwiftTLSError.handshake("Expected EncryptedExtensions, got \(msg.type)")
                }
                try handleTLS13EncryptedExtensions(msg)

            case .tls13AwaitCertOrCertReq:
                if msg.type == .certificateRequest {
                    try handleTLS13CertificateRequest(msg)
                } else if msg.type == .certificate {
                    try handleTLS13Certificate(msg)
                } else {
                    throw SwiftTLSError.handshake("Expected Certificate or CertificateRequest, got \(msg.type)")
                }

            case .tls13AwaitCertVerify:
                guard msg.type == .certificateVerify else {
                    throw SwiftTLSError.handshake("Expected CertificateVerify, got \(msg.type)")
                }
                try handleTLS13CertificateVerify(msg)

            case .tls13AwaitFinished:
                guard msg.type == .finished else {
                    throw SwiftTLSError.handshake("Expected Finished, got \(msg.type)")
                }
                try handleTLS13ServerFinished(msg)
                if !handshakeBuffer.isEmpty {
                    throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.unexpectedMessage.rawValue)
                }

            // TLS 1.2 flight
            case .tls12AwaitCertificate:
                guard msg.type == .certificate else {
                    throw SwiftTLSError.handshake("Expected TLS 1.2 Certificate, got \(msg.type)")
                }
                try handleTLS12Certificate(msg)

            case .tls12AwaitServerKeyExchange:
                guard msg.type == .serverKeyExchange else {
                    throw SwiftTLSError.handshake("Expected ServerKeyExchange, got \(msg.type)")
                }
                try handleTLS12ServerKeyExchange(msg)

            case .tls12AwaitServerHelloDone:
                if msg.type == .certificateRequest {
                    guard !tls12CertRequested else {
                        throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.unexpectedMessage.rawValue)
                    }
                    transcript.update(msg.raw)
                    if allowTLS12 && options.clientIdentity != nil { tls12RawTranscript.append(msg.raw) }
                    tls12CertRequested = true
                } else if msg.type == .serverHelloDone {
                    try handleTLS12ServerHelloDone(msg)
                } else {
                    throw SwiftTLSError.handshake("Expected ServerHelloDone, got \(msg.type)")
                }

            case .tls12AwaitFinished:
                guard msg.type == .finished else {
                    throw SwiftTLSError.handshake("Expected TLS 1.2 Finished, got \(msg.type)")
                }
                try handleTLS12ServerFinished(msg)
                if !handshakeBuffer.isEmpty {
                    throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.unexpectedMessage.rawValue)
                }

            default:
                throw SwiftTLSError.handshake("Unexpected handshake message \(msg.type) in state \(state)")
            }
        }
        if sawKeyUpdate && !handshakeBuffer.isEmpty {
            throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.unexpectedMessage.rawValue)
        }
    }

    // MARK: - ServerHello (TLS 1.3 vs TLS 1.2 + ECH + HRR)

    private func handleServerHello(_ msg: SwiftTLSHandshakeMessage) throws {
        var r = SwiftTLSByteReader(msg.body)
        let legacyVer = try r.readUInt16()
        let srvRandom = try r.readBytes(32)
        _ = try r.readVector8() // session id
        let csRaw = try r.readUInt16()
        let compression = try r.readUInt8() // compression
        guard compression == 0 else {
            throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.illegalParameter.rawValue)
        }

        guard let cs = SwiftTLSCipherSuite(rawValue: csRaw) else {
            throw SwiftTLSError.handshake("Unsupported cipher suite selected: 0x\(String(csRaw, radix: 16))")
        }

        var extensions: [(UInt16, Data)] = []
        if !r.isAtEnd {
            let extBytes = try r.readVector16()
            extensions = try SwiftTLSExtensions.parseExtensions(extBytes)
        }

        var hasSupportedVersionsExt = false
        var supportedVersionExt: SwiftTLSVersion?
        var serverKeyShareGroup: SwiftTLSNamedGroup?
        var serverKeyShareData: Data?
        var hrrHasKeyShareExt = false
        var hrrSelectedGroup: SwiftTLSNamedGroup?
        var hrrCookie: Data?

        for (extType, extPayload) in extensions {
            switch extType {
            case SwiftTLSExtensionType.supportedVersions.rawValue:
                hasSupportedVersionsExt = true
                var er = SwiftTLSByteReader(extPayload)
                let v = try er.readUInt16()
                guard er.isAtEnd else {
                    throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.decodeError.rawValue)
                }
                guard let sv = SwiftTLSVersion(rawValue: v) else {
                    throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.protocolVersion.rawValue)
                }
                supportedVersionExt = sv
            case SwiftTLSExtensionType.keyShare.rawValue:
                var er = SwiftTLSByteReader(extPayload)
                let gRaw = try er.readUInt16()
                if srvRandom == swiftTLSHelloRetryRequestRandom {
                    hrrHasKeyShareExt = true
                    guard er.isAtEnd else {
                        throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.decodeError.rawValue)
                    }
                    hrrSelectedGroup = SwiftTLSNamedGroup(rawValue: gRaw)
                } else {
                    serverKeyShareGroup = SwiftTLSNamedGroup(rawValue: gRaw)
                    serverKeyShareData = try er.readVector16()
                }
            case SwiftTLSExtensionType.cookie.rawValue:
                var er = SwiftTLSByteReader(extPayload)
                hrrCookie = try er.readVector16()
            case SwiftTLSExtensionType.extendedMasterSecret.rawValue:
                tls12UseEMS = true
            case SwiftTLSExtensionType.alpn.rawValue:
                let protos = try SwiftTLSExtensions.parseALPN(extPayload)
                guard !options.alpn.isEmpty else {
                    throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.unsupportedExtension.rawValue)
                }
                guard protos.count == 1, let chosen = protos.first, options.alpn.contains(chosen) else {
                    throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.illegalParameter.rawValue)
                }
                negotiatedALPN = chosen
            default:
                break
            }
        }

        let selectedVersion: SwiftTLSVersion
        if hasSupportedVersionsExt {
            guard let sv = supportedVersionExt else {
                throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.protocolVersion.rawValue)
            }
            selectedVersion = sv
        } else {
            guard let lv = SwiftTLSVersion(rawValue: legacyVer) else {
                throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.protocolVersion.rawValue)
            }
            selectedVersion = lv
        }

        serverRandom = srvRandom
        negotiatedCipherSuite = cs
        negotiatedCipher = cs.displayName

        // TLS 1.3 path (strictly requires supported_versions == .tls13 and legacy_version == 0x0303)
        if selectedVersion == .tls13 {
            guard hasSupportedVersionsExt, legacyVer == SwiftTLSVersion.tls12.rawValue else {
                throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.protocolVersion.rawValue)
            }
            guard allowTLS13, cs.isTLS13 else {
                throw SwiftTLSError.handshake("Server negotiated TLS 1.3 which is disallowed by configuration")
            }

            // HelloRetryRequest
            if srvRandom == swiftTLSHelloRetryRequestRandom {
                guard !receivedHRR else {
                    throw SwiftTLSError.handshake("Received second HelloRetryRequest")
                }
                if let cookie = hrrCookie {
                    guard !cookie.isEmpty, cookie.count <= 1024 else {
                        throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.illegalParameter.rawValue)
                    }
                }
                if hrrHasKeyShareExt {
                    guard let group = hrrSelectedGroup,
                          ch1OfferedGroups.contains(group),
                          !ch1SentKeyShareGroups.contains(group) else {
                        throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.illegalParameter.rawValue)
                    }
                } else {
                    // Cookie-only HRR must include cookie
                    guard hrrCookie != nil else {
                        throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.illegalParameter.rawValue)
                    }
                }
                receivedHRR = true
                hrrCipherSuite = cs
                hrrPersistedGroup = hrrHasKeyShareExt ? hrrSelectedGroup : nil
                if let ech = echState {
                    let msgHash = SwiftTLSECHClientState.makeMessageHash(echInnerTranscript, isSHA384: cs.isSHA384)
                    let hrrAccepted = try ech.verifyHRRAcceptance(
                        hrrRaw: msg.raw,
                        transcriptBeforeHRR: msgHash,
                        isSHA384: cs.isSHA384
                    )
                    guard hrrAccepted else {
                        throw SwiftTLSError.echRejected(retryConfigs: nil)
                    }
                    echInnerTranscript = msgHash
                    echInnerTranscript.append(msg.raw)
                }
                transcript.replaceWithMessageHash(isSHA384: cs.isSHA384)
                transcript.update(msg.raw)
                try sendClientHello(hrrSelectedGroup: hrrSelectedGroup, hrrCookie: hrrCookie)
                return
            }

            if receivedHRR, let expectedCS = hrrCipherSuite, cs != expectedCS {
                throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.illegalParameter.rawValue)
            }
            if let expectedGroup = hrrPersistedGroup, serverKeyShareGroup != expectedGroup {
                throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.illegalParameter.rawValue)
            }

            // ECH fail-closed verification
            if let ech = echState {
                let accepted = try ech.verifyServerAcceptance(
                    serverHelloRaw: msg.raw,
                    transcriptBeforeSH: echInnerTranscript,
                    isSHA384: cs.isSHA384
                )
                guard accepted else {
                    throw SwiftTLSError.echRejected(retryConfigs: nil)
                }
                echAccepted = true
            }

            negotiatedVersionEnum = .tls13
            negotiatedVersion = SwiftTLSVersion.tls13.displayString
            transcript.update(msg.raw)

            guard let group = serverKeyShareGroup,
                  let peerKey = serverKeyShareData,
                  let kp = keyPairs[group] else {
                throw SwiftTLSError.handshake("ServerHello missing matching key_share")
            }
            let sharedSecret = try kp.sharedSecret(peerPublicKey: peerKey)
            var ks = SwiftTLS13KeySchedule(cipherSuite: cs)
            let shHash = transcript.currentHash(isSHA384: cs.isSHA384)
            ks.deriveHandshakeSecrets(sharedSecret: sharedSecret, transcriptHash: shHash)
            keySchedule = ks

            let (sKey, sIV) = SwiftTLS13Crypto.deriveTrafficKeys(secret: ks.serverHandshakeTrafficSecret, cipherSuite: cs)
            let (cKey, cIV) = SwiftTLS13Crypto.deriveTrafficKeys(secret: ks.clientHandshakeTrafficSecret, cipherSuite: cs)
            readCipher = SwiftTLSRecordCipher(cipherSuite: cs, key: sKey, iv: sIV, isTLS13: true)
            writeCipher = SwiftTLSRecordCipher(cipherSuite: cs, key: cKey, iv: cIV, isTLS13: true)

            state = .tls13AwaitEncryptedExtensions
            return
        }

        // TLS 1.2 path (strictly requires selectedVersion == .tls12 && legacy_version == 0x0303 && minTLSVersion allows TLS 1.2)
        guard selectedVersion == .tls12, !hasSupportedVersionsExt, legacyVer == SwiftTLSVersion.tls12.rawValue else {
            throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.protocolVersion.rawValue)
        }
        guard allowTLS12, !echRequested else {
            throw SwiftTLSError.handshake("Server negotiated TLS 1.2 but TLS 1.3 (or ECH) is required")
        }
        // RFC 8446 §4.1.3 downgrade protection sentinel check
        if allowTLS13 && srvRandom.count == 32 {
            let tail = srvRandom[(srvRandom.startIndex + 24)..<(srvRandom.startIndex + 32)]
            let sentinel12 = Data([0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44, 0x01])
            let sentinel11 = Data([0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44, 0x00])
            if tail == sentinel12 || tail == sentinel11 {
                throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.illegalParameter.rawValue)
            }
        }
        guard !cs.isTLS13 else {
            throw SwiftTLSError.handshake("Invalid TLS 1.2 cipher suite: \(cs.displayName)")
        }
        negotiatedVersionEnum = .tls12
        negotiatedVersion = SwiftTLSVersion.tls12.displayString
        transcript.update(msg.raw)
        if allowTLS12 && options.clientIdentity != nil { tls12RawTranscript.append(msg.raw) }
        state = .tls12AwaitCertificate
    }

    // MARK: - TLS 1.3 Handshake Messages

    private func handleTLS13EncryptedExtensions(_ msg: SwiftTLSHandshakeMessage) throws {
        transcript.update(msg.raw)
        var r = SwiftTLSByteReader(msg.body)
        let extBytes = try r.readVector16()
        let exts = try SwiftTLSExtensions.parseExtensions(extBytes)
        for (extType, extPayload) in exts {
            if extType == SwiftTLSExtensionType.alpn.rawValue {
                let protos = try SwiftTLSExtensions.parseALPN(extPayload)
                guard !options.alpn.isEmpty else {
                    throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.unsupportedExtension.rawValue)
                }
                guard protos.count == 1, let chosen = protos.first, options.alpn.contains(chosen) else {
                    throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.illegalParameter.rawValue)
                }
                negotiatedALPN = chosen
            }
        }
        state = .tls13AwaitCertOrCertReq
    }

    private func handleTLS13CertificateRequest(_ msg: SwiftTLSHandshakeMessage) throws {
        guard !certRequested else {
            throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.unexpectedMessage.rawValue)
        }
        transcript.update(msg.raw)
        var r = SwiftTLSByteReader(msg.body)
        certRequestContext = try r.readVector8()
        let extBytes = try r.readVector16()
        let exts = try SwiftTLSExtensions.parseExtensions(extBytes)
        for (t, p) in exts where t == SwiftTLSExtensionType.signatureAlgorithms.rawValue {
            var sr = SwiftTLSByteReader(p)
            let listData = try sr.readVector16()
            var lr = SwiftTLSByteReader(listData)
            while !lr.isAtEnd {
                if let scheme = SwiftTLSSignatureScheme(rawValue: try lr.readUInt16()) {
                    certRequestSigAlgs.append(scheme)
                }
            }
        }
        certRequested = true
    }

    private func handleTLS13Certificate(_ msg: SwiftTLSHandshakeMessage) throws {
        transcript.update(msg.raw)
        var r = SwiftTLSByteReader(msg.body)
        _ = try r.readVector8() // certificate_request_context (empty for server)
        let certListBytes = try r.readVector24()
        var cr = SwiftTLSByteReader(certListBytes)
        var chain: [Data] = []
        while !cr.isAtEnd {
            let certData = try cr.readVector24()
            _ = try cr.readVector16() // cert extensions
            chain.append(certData)
        }
        guard !chain.isEmpty else {
            throw SwiftTLSError.certificate("Server sent empty certificate chain")
        }
        peerCertificateChainDER = chain
        state = .tls13AwaitCertVerify
    }

    private func handleTLS13CertificateVerify(_ msg: SwiftTLSHandshakeMessage) throws {
        guard let cs = negotiatedCipherSuite, let leafDER = peerCertificateChainDER.first else {
            throw SwiftTLSError.handshake("Missing leaf certificate for CertificateVerify")
        }
        // Hash transcript BEFORE CertificateVerify
        let th = transcript.currentHash(isSHA384: cs.isSHA384)
        var r = SwiftTLSByteReader(msg.body)
        let schemeRaw = try r.readUInt16()
        let sig = try r.readVector16()
        guard let scheme = SwiftTLSSignatureScheme(rawValue: schemeRaw) else {
            throw SwiftTLSError.handshake("Unsupported CertificateVerify scheme: 0x\(String(schemeRaw, radix: 16))")
        }
        // RFC 8446 §4.2.3: RSA-PKCS1 is forbidden in TLS 1.3 CertificateVerify
        switch scheme {
        case .rsaPKCS1SHA256, .rsaPKCS1SHA384, .rsaPKCS1SHA512:
            throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.illegalParameter.rawValue)
        default:
            break
        }
        let content = SwiftTLS13Crypto.certificateVerifyContent(transcriptHash: th, isServer: true)
        let verifySig = options.signatureVerifier ?? swiftTLSDefaultVerifySignature
        try verifySig(leafDER, sig, content, scheme)

        transcript.update(msg.raw)
        state = .tls13AwaitFinished
    }

    private func handleTLS13ServerFinished(_ msg: SwiftTLSHandshakeMessage) throws {
        guard let cs = negotiatedCipherSuite, var ks = keySchedule else {
            throw SwiftTLSError.internalError("Missing TLS 1.3 key schedule")
        }
        let thBeforeFinished = transcript.currentHash(isSHA384: cs.isSHA384)
        let expected = SwiftTLS13Crypto.finishedVerifyData(
            baseSecret: ks.serverHandshakeTrafficSecret,
            transcriptHash: thBeforeFinished,
            isSHA384: cs.isSHA384
        )
        guard swiftTLSConstantTimeEqual(msg.body, expected) else {
            throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.decryptError.rawValue)
        }
        transcript.update(msg.raw)

        // Verify peer certificate chain
        try verifyPeerCertificates()

        // Derive application traffic secrets (transcript through Server Finished)
        let thServerFinished = transcript.currentHash(isSHA384: cs.isSHA384)
        ks.deriveApplicationSecrets(transcriptHash: thServerFinished)

        // Send middlebox compatibility CCS if not sent yet
        if !sentDummyCCS {
            outputBuffer.append(SwiftTLSRecord(contentType: .changeCipherSpec, legacyVersion: 0x0303, payload: Data([1])).serialize())
            sentDummyCCS = true
        }

        // mTLS: if server sent CertificateRequest, send client Certificate (+ CertificateVerify if we have an identity)
        if certRequested {
            try sendTLS13ClientCertificateAndVerify(cipherSuite: cs)
        }

        // Send client Finished (encrypted under clientHandshakeTrafficSecret)
        let thBeforeClientFinished = transcript.currentHash(isSHA384: cs.isSHA384)
        let clientVerify = SwiftTLS13Crypto.finishedVerifyData(
            baseSecret: ks.clientHandshakeTrafficSecret,
            transcriptHash: thBeforeClientFinished,
            isSHA384: cs.isSHA384
        )
        let clientFinishedRaw = swiftTLSWrapHandshake(type: .finished, body: clientVerify)
        transcript.update(clientFinishedRaw)
        try emitProtectedRecord(contentType: .handshake, plaintext: clientFinishedRaw)

        ks.deriveResumptionMasterSecret(transcriptHash: transcript.currentHash(isSHA384: cs.isSHA384))
        keySchedule = ks

        // Switch to Application Traffic Keys
        let (sAppKey, sAppIV) = SwiftTLS13Crypto.deriveTrafficKeys(secret: ks.serverApplicationTrafficSecret, cipherSuite: cs)
        let (cAppKey, cAppIV) = SwiftTLS13Crypto.deriveTrafficKeys(secret: ks.clientApplicationTrafficSecret, cipherSuite: cs)
        readCipher = SwiftTLSRecordCipher(cipherSuite: cs, key: sAppKey, iv: sAppIV, isTLS13: true)
        writeCipher = SwiftTLSRecordCipher(cipherSuite: cs, key: cAppKey, iv: cAppIV, isTLS13: true)

        handshakeComplete = true
        state = .connected
    }

    private func sendTLS13ClientCertificateAndVerify(cipherSuite cs: SwiftTLSCipherSuite) throws {
        var certBody = SwiftTLSByteWriter()
        certBody.writeVector8(certRequestContext)
        if let identity = options.clientIdentity, !identity.certificateChainDER.isEmpty {
            certBody.writeVector24 { list in
                for certDER in identity.certificateChainDER {
                    list.writeVector24(certDER)
                    list.writeUInt16(0) // empty cert extensions
                }
            }
            let certMsg = swiftTLSWrapHandshake(type: .certificate, body: certBody.data)
            transcript.update(certMsg)
            try emitProtectedRecord(contentType: .handshake, plaintext: certMsg)

            // Select compatible TLS 1.3 signature scheme (never RSA-PKCS1)
            let tls13Schemes = identity.signer.supportedSchemes.filter {
                $0 != .rsaPKCS1SHA256 && $0 != .rsaPKCS1SHA384 && $0 != .rsaPKCS1SHA512
            }
            let chosenScheme: SwiftTLSSignatureScheme
            if let match = tls13Schemes.first(where: { certRequestSigAlgs.isEmpty || certRequestSigAlgs.contains($0) }) {
                chosenScheme = match
            } else if !certRequestSigAlgs.isEmpty {
                throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.handshakeFailure.rawValue)
            } else if let first = tls13Schemes.first {
                chosenScheme = first
            } else {
                throw SwiftTLSError.handshake("Client signer has no supported TLS 1.3 signature schemes")
            }

            let th = transcript.currentHash(isSHA384: cs.isSHA384)
            let content = SwiftTLS13Crypto.certificateVerifyContent(transcriptHash: th, isServer: false)
            let sig = try identity.signer.sign(content: content, scheme: chosenScheme)

            var cvBody = SwiftTLSByteWriter()
            cvBody.writeUInt16(chosenScheme.rawValue)
            cvBody.writeVector16(sig)
            let cvMsg = swiftTLSWrapHandshake(type: .certificateVerify, body: cvBody.data)
            transcript.update(cvMsg)
            try emitProtectedRecord(contentType: .handshake, plaintext: cvMsg)
        } else {
            // Empty certificate list per RFC 8446 §4.4.2
            certBody.writeVector24(Data())
            let certMsg = swiftTLSWrapHandshake(type: .certificate, body: certBody.data)
            transcript.update(certMsg)
            try emitProtectedRecord(contentType: .handshake, plaintext: certMsg)
        }
    }

    // MARK: - TLS 1.3 Post-Handshake (NewSessionTicket, KeyUpdate)

    private func handlePostHandshake(_ msg: SwiftTLSHandshakeMessage) throws {
        switch msg.type {
        case .newSessionTicket:
            // Accepted and ignored in stream client (QUIC client persists tickets)
            break
        case .keyUpdate:
            guard negotiatedVersionEnum == .tls13, var ks = keySchedule, let cs = negotiatedCipherSuite else {
                throw SwiftTLSError.handshake("Unexpected KeyUpdate")
            }
            guard msg.body.count == 1 else {
                throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.decodeError.rawValue)
            }
            let reqUpdate = msg.body[msg.body.startIndex]
            guard reqUpdate == 0 || reqUpdate == 1 else {
                throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.illegalParameter.rawValue)
            }
            let nextServerSecret = ks.updateServerApplicationSecret()
            keySchedule = ks
            let (sKey, sIV) = SwiftTLS13Crypto.deriveTrafficKeys(secret: nextServerSecret, cipherSuite: cs)
            readCipher = SwiftTLSRecordCipher(cipherSuite: cs, key: sKey, iv: sIV, isTLS13: true)
            if reqUpdate == 1 {
                try sendKeyUpdate(requestUpdate: false)
            }
        default:
            break
        }
    }

    // MARK: - TLS 1.2 Handshake Messages (ECDHE + AEAD)

    private func handleTLS12Certificate(_ msg: SwiftTLSHandshakeMessage) throws {
        transcript.update(msg.raw)
        if allowTLS12 && options.clientIdentity != nil { tls12RawTranscript.append(msg.raw) }
        var r = SwiftTLSByteReader(msg.body)
        let listData = try r.readVector24()
        var lr = SwiftTLSByteReader(listData)
        var chain: [Data] = []
        while !lr.isAtEnd {
            chain.append(try lr.readVector24())
        }
        guard !chain.isEmpty else {
            throw SwiftTLSError.certificate("Server sent empty TLS 1.2 certificate chain")
        }
        peerCertificateChainDER = chain
        state = .tls12AwaitServerKeyExchange
    }

    private func handleTLS12ServerKeyExchange(_ msg: SwiftTLSHandshakeMessage) throws {
        transcript.update(msg.raw)
        if allowTLS12 && options.clientIdentity != nil { tls12RawTranscript.append(msg.raw) }
        guard let leafDER = peerCertificateChainDER.first else {
            throw SwiftTLSError.handshake("Missing leaf certificate for ServerKeyExchange")
        }
        var r = SwiftTLSByteReader(msg.body)
        let curveType = try r.readUInt8()
        guard curveType == 3 else { // named_curve
            throw SwiftTLSError.handshake("Unsupported ServerKeyExchange curve_type: \(curveType)")
        }
        let namedCurveRaw = try r.readUInt16()
        guard let group = SwiftTLSNamedGroup(rawValue: namedCurveRaw) else {
            throw SwiftTLSError.handshake("Unsupported ServerKeyExchange named_curve: 0x\(String(namedCurveRaw, radix: 16))")
        }
        let pubKey = try r.readVector8()
        let paramsEndOffset = r.offset
        let sigSchemeRaw = try r.readUInt16()
        let sig = try r.readVector16()

        guard let scheme = SwiftTLSSignatureScheme(rawValue: sigSchemeRaw) else {
            throw SwiftTLSError.handshake("Unsupported ServerKeyExchange sig scheme: 0x\(String(sigSchemeRaw, radix: 16))")
        }

        // Verify signature over client_random || server_random || ServerECDHParams
        var signedContent = Data()
        signedContent.append(clientRandom)
        signedContent.append(serverRandom)
        signedContent.append(msg.body.prefix(paramsEndOffset))

        let verifySig = options.signatureVerifier ?? swiftTLSDefaultVerifySignature
        try verifySig(leafDER, sig, signedContent, scheme)

        tls12ServerGroup = group
        tls12ServerEphemeralPubKey = pubKey
        state = .tls12AwaitServerHelloDone
    }

    private func handleTLS12ServerHelloDone(_ msg: SwiftTLSHandshakeMessage) throws {
        transcript.update(msg.raw)
        if allowTLS12 && options.clientIdentity != nil { tls12RawTranscript.append(msg.raw) }
        guard let cs = negotiatedCipherSuite, let group = tls12ServerGroup else {
            throw SwiftTLSError.handshake("Missing TLS 1.2 key exchange parameters")
        }

        // Verify peer certificates before sending keys
        try verifyPeerCertificates()

        // Generate ephemeral client keypair on negotiated curve
        let clientKP = try SwiftTLSKeyExchangeKeyPair(group: group)
        let preMasterSecret = try clientKP.sharedSecret(peerPublicKey: tls12ServerEphemeralPubKey)

        // Optional mTLS client certificate
        if tls12CertRequested {
            var certBody = SwiftTLSByteWriter()
            certBody.writeVector24 { list in
                if let id = options.clientIdentity {
                    for der in id.certificateChainDER {
                        list.writeVector24(der)
                    }
                }
            }
            let certRaw = swiftTLSWrapHandshake(type: .certificate, body: certBody.data)
            transcript.update(certRaw)
            if allowTLS12 && options.clientIdentity != nil { tls12RawTranscript.append(certRaw) }
            outputBuffer.append(SwiftTLSRecord.serializeFragmented(contentType: .handshake, legacyVersion: 0x0303, payload: certRaw))
        }

        // Send ClientKeyExchange
        var ckeBody = SwiftTLSByteWriter()
        ckeBody.writeVector8(clientKP.publicKeyBytes)
        let ckeRaw = swiftTLSWrapHandshake(type: .clientKeyExchange, body: ckeBody.data)
        transcript.update(ckeRaw)
        if allowTLS12 && options.clientIdentity != nil { tls12RawTranscript.append(ckeRaw) }
        outputBuffer.append(SwiftTLSRecord.serializeFragmented(contentType: .handshake, legacyVersion: 0x0303, payload: ckeRaw))

        // Derive master secret (EMS if negotiated, else standard)
        if tls12UseEMS {
            let sessionHash = transcript.currentHash(isSHA384: cs.isSHA384)
            tls12MasterSecret = SwiftTLS12PRF.extendedMasterSecret(
                preMasterSecret: preMasterSecret,
                sessionHash: sessionHash,
                isSHA384: cs.isSHA384
            )
        } else {
            tls12MasterSecret = SwiftTLS12PRF.masterSecret(
                preMasterSecret: preMasterSecret,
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

        // Optional mTLS CertificateVerify (TLS 1.2: sign raw handshake transcript; signer hashes internally)
        if tls12CertRequested, let id = options.clientIdentity, !id.certificateChainDER.isEmpty,
           let scheme = id.signer.supportedSchemes.first {
            let sig = try id.signer.sign(content: tls12RawTranscript, scheme: scheme)
            var cvBody = SwiftTLSByteWriter()
            cvBody.writeUInt16(scheme.rawValue)
            cvBody.writeVector16(sig)
            let cvRaw = swiftTLSWrapHandshake(type: .certificateVerify, body: cvBody.data)
            transcript.update(cvRaw)
            tls12RawTranscript = Data()
            outputBuffer.append(SwiftTLSRecord.serializeFragmented(contentType: .handshake, legacyVersion: 0x0303, payload: cvRaw))
        } else {
            tls12RawTranscript = Data()
        }

        // Send ChangeCipherSpec
        outputBuffer.append(SwiftTLSRecord(contentType: .changeCipherSpec, legacyVersion: 0x0303, payload: Data([1])).serialize())
        writeCipher = SwiftTLSRecordCipher(
            cipherSuite: cs,
            key: tls12ClientWriteKey,
            iv: tls12ClientWriteIV,
            isTLS13: false
        )

        // Send encrypted Finished
        let th = transcript.currentHash(isSHA384: cs.isSHA384)
        let verifyData = SwiftTLS12PRF.verifyData(
            masterSecret: tls12MasterSecret,
            isClient: true,
            transcriptHash: th,
            isSHA384: cs.isSHA384
        )
        let finRaw = swiftTLSWrapHandshake(type: .finished, body: verifyData)
        transcript.update(finRaw)
        try emitProtectedRecord(contentType: .handshake, plaintext: finRaw)

        state = .tls12AwaitChangeCipherSpec
    }

    private func handleTLS12ServerFinished(_ msg: SwiftTLSHandshakeMessage) throws {
        guard let cs = negotiatedCipherSuite else {
            throw SwiftTLSError.internalError("Missing TLS 1.2 cipher suite")
        }
        let th = transcript.currentHash(isSHA384: cs.isSHA384)
        let expected = SwiftTLS12PRF.verifyData(
            masterSecret: tls12MasterSecret,
            isClient: false,
            transcriptHash: th,
            isSHA384: cs.isSHA384
        )
        guard swiftTLSConstantTimeEqual(msg.body, expected) else {
            throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.decryptError.rawValue)
        }
        transcript.update(msg.raw)
        handshakeComplete = true
        state = .connected
    }

    // MARK: - Helpers

    private func verifyPeerCertificates() throws {
        let ctx = SwiftTLSCertificateVerifyContext(
            serverName: options.serverName,
            verifyHost: options.nameCertVerify,
            skipVerify: options.skipVerify,
            rootCADER: options.rootCADER,
            rootCAPEM: options.rootCAPEM,
            fingerprintSHA256Hex: options.fingerprintHex,
            pinnedServerPublicKeyDER: options.pinnedServerPublicKeyDER,
            remoteCertTLS: options.remoteCertTLS,
            verifyX509Name: options.verifyX509Name,
            verifyX509NameType: options.verifyX509NameType
        )
        let verifier = options.certificateVerifier ?? swiftTLSDefaultVerifyCertificateChain
        let res = try verifier(peerCertificateChainDER, ctx)
        self.peerSubject = res.peerSubject
    }

    private func emitProtectedRecord(contentType: SwiftTLSContentType, plaintext: Data) throws {
        guard var wc = writeCipher else {
            throw SwiftTLSError.internalError("Write cipher not initialized")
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

// MARK: - OpenVPNTLS-Compatible Blocking Wrapper (OpenVPNTLS.h)

public protocol SwiftOVPNTLSIO: AnyObject {
    func readTLS(_ max: Int, deadline: Date) -> Data?
    func writeTLS(_ data: Data) throws
    func isTLSClosed() -> Bool
}

public enum SwiftOVPNTLSReadStatus: Int, Sendable {
    case ok = 0
    case timeout
    case closed
    case error
}

public struct SwiftOVPNTLSReadResult: Sendable {
    public let status: SwiftOVPNTLSReadStatus
    public let data: Data?
    public let error: Error?
}

/// 阻塞式 OpenVPN 控制通道 TLS 客户端（对齐 OpenVPNTLS.h 语义）。
public final class SwiftOVPNTLSClient {
    private let io: SwiftOVPNTLSIO
    private let client: SwiftTLSClient
    private var closed = false

    public var isHandshakeComplete: Bool { client.handshakeComplete }
    public var negotiatedVersion: String? { client.negotiatedVersion }
    public var negotiatedCipher: String? { client.negotiatedCipher }
    public var peerSubject: String? { client.peerSubject }

    public init(
        io: SwiftOVPNTLSIO,
        caPEM: String,
        clientIdentity: SwiftTLSCertificateIdentity? = nil,
        minimumVersion: String? = nil,
        remoteCertTLS: String? = nil,
        verifyX509Name: String? = nil,
        verifyX509NameType: String? = nil,
        certificateVerifier: SwiftTLSCertificateVerifyHandler? = SwiftTLSX509Bridge.certificateVerifier
    ) throws {
        self.io = io
        let opts = SwiftTLSClientOptions(
            serverName: "",
            skipVerify: false,
            clientIdentity: clientIdentity,
            rootCAPEM: caPEM,
            minTLSVersion: minimumVersion,
            remoteCertTLS: remoteCertTLS,
            verifyX509Name: verifyX509Name,
            verifyX509NameType: verifyX509NameType,
            certificateVerifier: certificateVerifier ?? SwiftTLSX509Bridge.certificateVerifier
        )
        self.client = try SwiftTLSClient(options: opts)
    }

    public func handshake(deadline: Date) throws {
        while !client.handshakeComplete {
            if closed || io.isTLSClosed() { throw SwiftTLSError.closed }
            let status = try client.handshake()
            try flushOutput()
            if status == .ok { return }
            if status == .closed { throw SwiftTLSError.closed }
            if status == .wantRead {
                if Date() >= deadline {
                    throw SwiftTLSError.handshake("OpenVPN TLS handshake timed out")
                }
                guard let chunk = io.readTLS(16384, deadline: deadline), !chunk.isEmpty else {
                    if io.isTLSClosed() { throw SwiftTLSError.closed }
                    throw SwiftTLSError.handshake("OpenVPN TLS handshake read timed out")
                }
                client.feedInput(chunk)
            }
        }
    }

    public func read(maxLength: Int, deadline: Date) -> SwiftOVPNTLSReadResult {
        if closed || io.isTLSClosed() {
            return SwiftOVPNTLSReadResult(status: .closed, data: nil, error: nil)
        }
        while true {
            do {
                let (status, data) = try client.read(maxLength: maxLength)
                try flushOutput()
                switch status {
                case .ok:
                    return SwiftOVPNTLSReadResult(status: .ok, data: data, error: nil)
                case .closed:
                    return SwiftOVPNTLSReadResult(status: .closed, data: nil, error: nil)
                case .wantRead:
                    if Date() >= deadline {
                        return SwiftOVPNTLSReadResult(status: .timeout, data: nil, error: nil)
                    }
                    guard let chunk = io.readTLS(16384, deadline: deadline), !chunk.isEmpty else {
                        if io.isTLSClosed() {
                            return SwiftOVPNTLSReadResult(status: .closed, data: nil, error: nil)
                        }
                        return SwiftOVPNTLSReadResult(status: .timeout, data: nil, error: nil)
                    }
                    client.feedInput(chunk)
                case .wantWrite:
                    try flushOutput()
                case .error:
                    return SwiftOVPNTLSReadResult(status: .error, data: nil, error: SwiftTLSError.read("TLS read error"))
                }
            } catch {
                return SwiftOVPNTLSReadResult(status: .error, data: nil, error: error)
            }
        }
    }

    public func write(_ data: Data, deadline: Date) throws {
        if closed || io.isTLSClosed() { throw SwiftTLSError.closed }
        if Date() >= deadline { throw SwiftTLSError.write("OpenVPN TLS write timed out") }
        _ = try client.write(data)
        try flushOutput()
    }

    public func sendKeyUpdateForTesting() throws {
        try client.sendKeyUpdate(requestUpdate: false)
        try flushOutput()
    }

    /// 标记关闭，不发送 close_notify（与 OpenVPNTLS.h 语义一致）。
    public func close() {
        closed = true
    }

    private func flushOutput() throws {
        while let out = client.takeOutput(), !out.isEmpty {
            try io.writeTLS(out)
        }
    }
}
