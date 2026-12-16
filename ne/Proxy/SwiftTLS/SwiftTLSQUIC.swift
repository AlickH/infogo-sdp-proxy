//
// SwiftTLSQUIC.swift
// 纯 Swift QUIC TLS 1.3 CRYPTO-frame 握手引擎（含 0-RTT / NewSessionTicket / ECH / mTLS / EKM）、
// 纯 Swift QUIC 包加解密与 Header Protection（AES-ECB / ChaCha20），
// 以及 Darwin recvmsg_x / sendmsg_x 批量 UDP 收发。
//

import CommonCrypto
import CryptoKit
import Darwin
import Foundation

// MARK: - QUIC Cipher & Encryption Level

public enum SwiftQUICCipher: Int, Sendable {
    case aes128GCM = 0
    case aes256GCM = 1
    case chacha20Poly1305 = 2

    public init?(cipherSuiteID: UInt16) {
        switch cipherSuiteID {
        case SwiftTLSCipherSuite.tlsAES128GCMSHA256.rawValue: self = .aes128GCM
        case SwiftTLSCipherSuite.tlsAES256GCMSHA384.rawValue: self = .aes256GCM
        case SwiftTLSCipherSuite.tlsChaCha20Poly1305SHA256.rawValue: self = .chacha20Poly1305
        default: return nil
        }
    }

    public var isSHA384: Bool { self == .aes256GCM }
    public var keyLength: Int { self == .aes128GCM ? 16 : 32 }
    public var hpKeyLength: Int { self == .aes128GCM ? 16 : 32 }
}

/// 与 BoringSSL ssl_encryption_level_t 一致：0=Initial, 1=0-RTT, 2=Handshake, 3=1-RTT。
public enum SwiftQUICEncryptionLevel: Int, Sendable {
    case initial = 0
    case earlyData = 1
    case handshake = 2
    case application = 3
}

// MARK: - Pure Swift QUIC Packet Protection & Header Protection (RFC 9001)

public final class SwiftQUICProtection: @unchecked Sendable {
    public let cipher: SwiftQUICCipher
    private let aeadKey: SymmetricKey
    private let iv: [UInt8]
    private let hpKey: [UInt8]

    /// QUIC v1 Initial Salt (RFC 9001 §5.2)
    public static let quicV1InitialSalt = Data([
        0x38, 0x76, 0x2C, 0xF7, 0xF5, 0x59, 0x34, 0xB3,
        0x4D, 0x17, 0x9A, 0xE6, 0xA4, 0xC8, 0x0C, 0xAD,
        0xCC, 0xBB, 0x7F, 0x0A,
    ])

    /// QUIC v2 Initial Salt (RFC 9369)
    public static let quicV2InitialSalt = Data([
        0x0D, 0xED, 0xE3, 0xDE, 0xF7, 0x00, 0xA6, 0xDB,
        0x81, 0x93, 0x81, 0xBE, 0x6E, 0x26, 0x9D, 0xCB,
        0xF9, 0xBD, 0x2E, 0xD9,
    ])

    public init(cipher: SwiftQUICCipher, key: Data, iv: Data, hpKey: Data) throws {
        guard key.count == cipher.keyLength else {
            throw SwiftTLSError.config("Invalid QUIC AEAD key length: \(key.count)")
        }
        guard iv.count == 12 else {
            throw SwiftTLSError.config("Invalid QUIC IV length: \(iv.count)")
        }
        guard hpKey.count == cipher.hpKeyLength else {
            throw SwiftTLSError.config("Invalid QUIC HP key length: \(hpKey.count)")
        }
        self.cipher = cipher
        self.aeadKey = SymmetricKey(data: key)
        self.iv = Array(iv)
        self.hpKey = Array(hpKey)
    }

    /// RFC 9001 §5.2: 从 Client Destination Connection ID 派生 Initial Secrets。
    public static func deriveInitialSecrets(
        dcid: Data,
        version: UInt32 = 0x0000_0001
    ) -> (clientInitialSecret: Data, serverInitialSecret: Data) {
        let salt = (version == 0x6B33_43CF) ? quicV2InitialSalt : quicV1InitialSalt
        let initialSecret = SwiftTLS13Crypto.hkdfExtract(salt: salt, ikm: dcid, isSHA384: false)
        let clientSecret = SwiftTLS13Crypto.hkdfExpandLabel(
            secret: initialSecret,
            label: "client in",
            context: Data(),
            length: 32,
            isSHA384: false
        )
        let serverSecret = SwiftTLS13Crypto.hkdfExpandLabel(
            secret: initialSecret,
            label: "server in",
            context: Data(),
            length: 32,
            isSHA384: false
        )
        return (clientSecret, serverSecret)
    }

    /// RFC 9001 §5.1: 从 Traffic Secret 派生 (key, iv, hp)。
    public static func derivePacketKeys(
        secret: Data,
        cipher: SwiftQUICCipher
    ) -> (key: Data, iv: Data, hp: Data) {
        let sha384 = cipher.isSHA384
        let key = SwiftTLS13Crypto.hkdfExpandLabel(
            secret: secret,
            label: "quic key",
            context: Data(),
            length: cipher.keyLength,
            isSHA384: sha384
        )
        let iv = SwiftTLS13Crypto.hkdfExpandLabel(
            secret: secret,
            label: "quic iv",
            context: Data(),
            length: 12,
            isSHA384: sha384
        )
        let hp = SwiftTLS13Crypto.hkdfExpandLabel(
            secret: secret,
            label: "quic hp",
            context: Data(),
            length: cipher.hpKeyLength,
            isSHA384: sha384
        )
        return (key, iv, hp)
    }

    /// RFC 9001 §6.1: 1-RTT 密钥更新。
    public static func nextApplicationSecret(current: Data, cipher: SwiftQUICCipher) -> Data {
        SwiftTLS13Crypto.hkdfExpandLabel(
            secret: current,
            label: "quic ku",
            context: Data(),
            length: cipher.isSHA384 ? 48 : 32,
            isSHA384: cipher.isSHA384
        )
    }

    private func buildNonce(packetNumber: UInt64) -> [UInt8] {
        var nonce = iv
        var pn = packetNumber
        for i in stride(from: 11, through: 4, by: -1) {
            nonce[i] ^= UInt8(pn & 0xFF)
            pn >>= 8
        }
        return nonce
    }

    /// AEAD 加密 QUIC 负载（返回 ciphertext || 16-byte tag）。
    public func seal(packetNumber: UInt64, aad: Data, plaintext: Data) throws -> Data {
        let nonce = buildNonce(packetNumber: packetNumber)
        if cipher == .chacha20Poly1305 {
            let n = try ChaChaPoly.Nonce(data: nonce)
            let box = try ChaChaPoly.seal(plaintext, using: aeadKey, nonce: n, authenticating: aad)
            var out = Data(capacity: box.ciphertext.count + 16)
            out.append(box.ciphertext)
            out.append(box.tag)
            return out
        } else {
            let n = try AES.GCM.Nonce(data: nonce)
            let box = try AES.GCM.seal(plaintext, using: aeadKey, nonce: n, authenticating: aad)
            var out = Data(capacity: box.ciphertext.count + 16)
            out.append(box.ciphertext)
            out.append(box.tag)
            return out
        }
    }

    /// AEAD 解密 QUIC 负载（ciphertext 含末尾 16-byte tag）。
    public func open(packetNumber: UInt64, aad: Data, ciphertext: Data) throws -> Data {
        guard ciphertext.count >= 16 else {
            throw SwiftTLSError.read("QUIC ciphertext too short")
        }
        let nonce = buildNonce(packetNumber: packetNumber)
        let ct = ciphertext.prefix(ciphertext.count - 16)
        let tag = ciphertext.suffix(16)
        if cipher == .chacha20Poly1305 {
            let n = try ChaChaPoly.Nonce(data: nonce)
            let box = try ChaChaPoly.SealedBox(nonce: n, ciphertext: ct, tag: tag)
            return try ChaChaPoly.open(box, using: aeadKey, authenticating: aad)
        } else {
            let n = try AES.GCM.Nonce(data: nonce)
            let box = try AES.GCM.SealedBox(nonce: n, ciphertext: ct, tag: tag)
            return try AES.GCM.open(box, using: aeadKey, authenticating: aad)
        }
    }

    /// RFC 9001 §5.4 Header Protection 5 字节掩码。
    public func headerProtectionMask(sample16: Data) throws -> Data {
        guard sample16.count >= 16 else {
            throw SwiftTLSError.config("QUIC HP sample must be 16 bytes")
        }
        if cipher == .chacha20Poly1305 {
            return Self.chacha20HeaderMask(key32: hpKey, sample16: Array(sample16.prefix(16)))
        }
        var outBlock = [UInt8](repeating: 0, count: 16)
        var moved = 0
        let status = sample16.withUnsafeBytes { inPtr in
            CCCrypt(
                CCOperation(kCCEncrypt),
                CCAlgorithm(kCCAlgorithmAES),
                CCOptions(kCCOptionECBMode),
                hpKey,
                hpKey.count,
                nil,
                inPtr.baseAddress,
                16,
                &outBlock,
                16,
                &moved
            )
        }
        guard status == kCCSuccess, moved == 16 else {
            throw SwiftTLSError.internalError("CCCrypt AES-ECB failed: \(status)")
        }
        return Data(outBlock.prefix(5))
    }

    // MARK: - RFC 8439 §2.3 ChaCha20 Block for QUIC Header Protection (RFC 9001 §5.4.4)

    private static func chacha20HeaderMask(key32: [UInt8], sample16: [UInt8]) -> Data {
        @inline(__always)
        func loadLE32(_ arr: [UInt8], _ offset: Int) -> UInt32 {
            UInt32(arr[offset])
                | (UInt32(arr[offset + 1]) << 8)
                | (UInt32(arr[offset + 2]) << 16)
                | (UInt32(arr[offset + 3]) << 24)
        }
        @inline(__always)
        func rotl(_ v: UInt32, _ n: UInt32) -> UInt32 {
            (v << n) | (v >> (32 - n))
        }
        @inline(__always)
        func qr(_ s: inout [UInt32], _ a: Int, _ b: Int, _ c: Int, _ d: Int) {
            s[a] = s[a] &+ s[b]; s[d] = rotl(s[d] ^ s[a], 16)
            s[c] = s[c] &+ s[d]; s[b] = rotl(s[b] ^ s[c], 12)
            s[a] = s[a] &+ s[b]; s[d] = rotl(s[d] ^ s[a], 8)
            s[c] = s[c] &+ s[d]; s[b] = rotl(s[b] ^ s[c], 7)
        }

        let initial: [UInt32] = [
            0x6170_7865, 0x3320_646E, 0x7962_2D32, 0x6B20_6574,
            loadLE32(key32, 0), loadLE32(key32, 4), loadLE32(key32, 8), loadLE32(key32, 12),
            loadLE32(key32, 16), loadLE32(key32, 20), loadLE32(key32, 24), loadLE32(key32, 28),
            loadLE32(sample16, 0),  // counter
            loadLE32(sample16, 4),  // nonce[0]
            loadLE32(sample16, 8),  // nonce[1]
            loadLE32(sample16, 12), // nonce[2]
        ]

        var state = initial
        for _ in 0..<10 {
            qr(&state, 0, 4, 8, 12)
            qr(&state, 1, 5, 9, 13)
            qr(&state, 2, 6, 10, 14)
            qr(&state, 3, 7, 11, 15)
            qr(&state, 0, 5, 10, 15)
            qr(&state, 1, 6, 11, 12)
            qr(&state, 2, 7, 8, 13)
            qr(&state, 3, 4, 9, 14)
        }

        var mask = [UInt8](repeating: 0, count: 5)
        let w0 = state[0] &+ initial[0]
        let w1 = state[1] &+ initial[1]
        mask[0] = UInt8(w0 & 0xFF)
        mask[1] = UInt8((w0 >> 8) & 0xFF)
        mask[2] = UInt8((w0 >> 16) & 0xFF)
        mask[3] = UInt8((w0 >> 24) & 0xFF)
        mask[4] = UInt8(w1 & 0xFF)
        return Data(mask)
    }
}

// MARK: - Darwin Batched UDP (recvmsg_x / sendmsg_x)

public enum SwiftQUICUDPBatchedIO {
    private struct DarwinMsghdrX {
        var msg_name: UnsafeMutableRawPointer?
        var msg_namelen: socklen_t
        var msg_iov: UnsafeMutablePointer<iovec>?
        var msg_iovlen: Int32
        var msg_control: UnsafeMutableRawPointer?
        var msg_controllen: socklen_t
        var msg_flags: Int32
        var msg_datalen: Int
    }

    private typealias RecvmsgXFn = @convention(c) (Int32, UnsafeMutableRawPointer, UInt32, Int32) -> ssize_t
    private typealias SendmsgXFn = @convention(c) (Int32, UnsafeRawPointer, UInt32, Int32) -> ssize_t

    private static let recvmsgX: RecvmsgXFn? = {
        guard let sym = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "recvmsg_x") else { return nil }
        return unsafeBitCast(sym, to: RecvmsgXFn.self)
    }()

    private static let sendmsgX: SendmsgXFn? = {
        guard let sym = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "sendmsg_x") else { return nil }
        return unsafeBitCast(sym, to: SendmsgXFn.self)
    }()

    /// 批量非阻塞接收已连接 UDP socket 数据报（优先走 macOS recvmsg_x）。
    public static func recvBatch(
        fd: Int32,
        buf: UnsafeMutablePointer<UInt8>,
        stride: Int,
        outLens: UnsafeMutablePointer<UInt32>,
        maxCount: Int
    ) -> Int {
        guard fd >= 0, stride > 0, maxCount > 0 else { return 0 }
        let limit = min(maxCount, 64)

        if let fn = recvmsgX {
            var iovs = [iovec](repeating: iovec(iov_base: nil, iov_len: 0), count: limit)
            var msgs = [DarwinMsghdrX](
                repeating: DarwinMsghdrX(
                    msg_name: nil, msg_namelen: 0, msg_iov: nil, msg_iovlen: 1,
                    msg_control: nil, msg_controllen: 0, msg_flags: 0, msg_datalen: 0
                ),
                count: limit
            )
            let n: ssize_t = iovs.withUnsafeMutableBufferPointer { iovBuf in
                msgs.withUnsafeMutableBufferPointer { msgBuf in
                    for i in 0..<limit {
                        iovBuf[i] = iovec(iov_base: UnsafeMutableRawPointer(buf.advanced(by: i * stride)), iov_len: stride)
                        msgBuf[i].msg_iov = iovBuf.baseAddress!.advanced(by: i)
                        msgBuf[i].msg_iovlen = 1
                    }
                    return fn(fd, UnsafeMutableRawPointer(msgBuf.baseAddress!), UInt32(limit), MSG_DONTWAIT)
                }
            }
            if n > 0 {
                for i in 0..<Int(n) {
                    outLens[i] = UInt32(msgs[i].msg_datalen)
                }
                return Int(n)
            }
            if n == 0 || errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR {
                return 0
            }
            return -1
        }

        var count = 0
        while count < limit {
            let n = Darwin.recv(fd, buf.advanced(by: count * stride), stride, MSG_DONTWAIT)
            if n > 0 {
                outLens[count] = UInt32(n)
                count += 1
            } else {
                if count == 0 && n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR {
                    return -1
                }
                break
            }
        }
        return count
    }

    /// 批量非阻塞发送已连接 UDP socket 数据报（单包走 send，多包优先走 macOS sendmsg_x）。
    public static func sendBatch(
        fd: Int32,
        buf: UnsafePointer<UInt8>,
        stride: Int,
        lens: UnsafePointer<UInt32>,
        count: Int
    ) -> Int {
        guard fd >= 0, stride > 0, count > 0 else { return 0 }
        if count == 1 {
            let n = Darwin.send(fd, buf, Int(lens[0]), MSG_DONTWAIT)
            return n >= 0 ? 1 : 0
        }
        let limit = min(count, 64)

        if let fn = sendmsgX {
            var iovs = [iovec](repeating: iovec(iov_base: nil, iov_len: 0), count: limit)
            var msgs = [DarwinMsghdrX](
                repeating: DarwinMsghdrX(
                    msg_name: nil, msg_namelen: 0, msg_iov: nil, msg_iovlen: 1,
                    msg_control: nil, msg_controllen: 0, msg_flags: 0, msg_datalen: 0
                ),
                count: limit
            )
            let sent: ssize_t = iovs.withUnsafeMutableBufferPointer { iovBuf in
                msgs.withUnsafeMutableBufferPointer { msgBuf in
                    for i in 0..<limit {
                        iovBuf[i] = iovec(
                            iov_base: UnsafeMutableRawPointer(mutating: buf.advanced(by: i * stride)),
                            iov_len: Int(lens[i])
                        )
                        msgBuf[i].msg_iov = iovBuf.baseAddress!.advanced(by: i)
                        msgBuf[i].msg_iovlen = 1
                    }
                    return fn(fd, UnsafeRawPointer(msgBuf.baseAddress!), UInt32(limit), MSG_DONTWAIT)
                }
            }
            return sent > 0 ? Int(sent) : 0
        }

        var sent = 0
        while sent < limit {
            let n = Darwin.send(fd, buf.advanced(by: sent * stride), Int(lens[sent]), MSG_DONTWAIT)
            if n < 0 { break }
            sent += 1
        }
        return sent
    }
}

// MARK: - Serializable QUIC Session Ticket (0-RTT / Resumption)

public struct SwiftQUICSessionTicket: Codable, Sendable {
    public let cipherSuiteRaw: UInt16
    public let ticket: Data
    public let psk: Data
    public let ticketAgeAdd: UInt32
    public let ticketLifetime: UInt32
    public let receivedAt: TimeInterval
    public let maxEarlyDataSize: UInt32
    public let alpn: String
    public let serverName: String

    public var isEarlyDataCapable: Bool { maxEarlyDataSize > 0 }

    public func encode() throws -> Data {
        try JSONEncoder().encode(self)
    }

    public static func decode(_ data: Data) throws -> SwiftQUICSessionTicket {
        try JSONDecoder().decode(SwiftQUICSessionTicket.self, from: data)
    }
}

// MARK: - QUIC TLS 1.3 Client (CRYPTO-frame Engine)

public struct SwiftQUICTLSClientOptions: Sendable {
    public var serverName: String?
    public var verifyHost: String?
    public var alpn: [String]
    public var insecure: Bool
    public var transportParams: Data
    public var session: Data?
    public var enableEarlyData: Bool
    public var clientIdentity: SwiftTLSCertificateIdentity?
    public var pinnedServerPublicKey: Data?
    public var pinnedCertificateSHA256: String?
    public var echConfigList: Data?
    public var certificateVerifier: SwiftTLSCertificateVerifyHandler?
    public var signatureVerifier: SwiftTLSSignatureVerifyHandler?

    public init(
        serverName: String? = nil,
        verifyHost: String? = nil,
        alpn: [String],
        insecure: Bool = false,
        transportParams: Data,
        session: Data? = nil,
        enableEarlyData: Bool = false,
        clientIdentity: SwiftTLSCertificateIdentity? = nil,
        pinnedServerPublicKey: Data? = nil,
        pinnedCertificateSHA256: String? = nil,
        echConfigList: Data? = nil,
        certificateVerifier: SwiftTLSCertificateVerifyHandler? = nil,
        signatureVerifier: SwiftTLSSignatureVerifyHandler? = nil
    ) {
        self.serverName = serverName
        self.verifyHost = verifyHost
        self.alpn = alpn
        self.insecure = insecure
        self.transportParams = transportParams
        self.session = session
        self.enableEarlyData = enableEarlyData
        self.clientIdentity = clientIdentity
        self.pinnedServerPublicKey = pinnedServerPublicKey
        self.pinnedCertificateSHA256 = pinnedCertificateSHA256
        self.echConfigList = echConfigList
        self.certificateVerifier = certificateVerifier
        self.signatureVerifier = signatureVerifier
    }
}

public final class SwiftQUICTLSClient {
    private enum State {
        case initial
        case awaitServerHello
        case awaitEncryptedExtensions
        case awaitCertOrCertReq
        case awaitCertVerify
        case awaitFinished
        case connected
        case failed
    }

    public let options: SwiftQUICTLSClientOptions

    // Callbacks (aligning with QUICTLSBridge.h)
    public var secretsHandler: ((_ level: SwiftQUICEncryptionLevel, _ readSecret: Data?, _ writeSecret: Data?, _ cipherID: UInt16) -> Void)?
    public var handshakeDataHandler: ((_ level: SwiftQUICEncryptionLevel, _ data: Data) -> Void)?
    public var flushHandler: (() -> Void)?
    public var alertHandler: ((_ level: SwiftQUICEncryptionLevel, _ alert: UInt8) -> Void)?
    public var sessionHandler: ((_ sessionBlob: Data) -> Void)?
    public var earlyDataRejectedHandler: (() -> Void)?

    // State properties (aligning with QUICTLSBridge.h)
    public private(set) var isECHRequested: Bool = false
    public private(set) var isECHAccepted: Bool = false
    public private(set) var isHandshakeComplete: Bool = false
    public private(set) var peerTransportParams: Data = Data()
    public private(set) var negotiatedALPN: String = ""
    public private(set) var cipherID: UInt16 = 0
    public private(set) var sessionBlob: Data?
    public private(set) var isSessionReused: Bool = false
    public private(set) var isEarlyDataCapableSession: Bool = false
    public private(set) var maxEarlyDataSize: UInt32 = 0
    public private(set) var isEarlyDataOffered: Bool = false
    public private(set) var isEarlyDataAccepted: Bool = false
    public private(set) var isEarlyDataRejected: Bool = false

    private var state: State = .initial
    private var currentLevel: SwiftQUICEncryptionLevel = .initial
    private var cryptoBuffers: [SwiftQUICEncryptionLevel: Data] = [:]

    private var clientRandom = Data()
    private var keyPairs: [SwiftTLSNamedGroup: SwiftTLSKeyExchangeKeyPair] = [:]
    private var transcript = SwiftTLSTranscriptHash()
    private var keySchedule: SwiftTLS13KeySchedule?
    private var negotiatedCipherSuite: SwiftTLSCipherSuite?

    private var echState: SwiftTLSECHClientState?
    private var echInnerTranscript = Data()
    private var resumptionTicket: SwiftQUICSessionTicket?
    private var pskOffered = false
    private var receivedHRR = false
    private var hrrCipherSuite: SwiftTLSCipherSuite?
    /// HRR 指定的 selected_group（非 cookie-only 时持久化，最终 ServerHello 必须与之相同）。
    private var hrrPersistedGroup: SwiftTLSNamedGroup?
    private var ch1KeyShareGroups: Set<SwiftTLSNamedGroup> = []
    private var awaitingEarlyDataReset = false

    private static let supportedGroups: [SwiftTLSNamedGroup] = [.x25519, .secp256r1, .secp384r1]
    private static let maxHRRCookieLength = 1024
    private static let maxSessionTicketLength = 4096
    private static let maxSessionBlobLength = 8192

    // Peer certificates & mTLS
    private var peerCertificateChainDER: [Data] = []
    private var certRequested = false
    private var certRequestContext = Data()
    private var certRequestSigAlgs: [SwiftTLSSignatureScheme] = []

    // Secret caches per level
    private var readSecrets: [SwiftQUICEncryptionLevel: Data] = [:]
    private var writeSecrets: [SwiftQUICEncryptionLevel: Data] = [:]

    public init(options: SwiftQUICTLSClientOptions) throws {
        guard !options.alpn.isEmpty else {
            throw SwiftTLSError.config("QUIC TLS requires non-empty ALPN")
        }
        if let sni = options.serverName, !sni.isEmpty, !swiftTLSIsIPLiteral(sni) {
            guard sni.utf8.count <= 255 else {
                throw SwiftTLSError.config("SNI serverName exceeds 255 bytes")
            }
        }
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
        if let fp = options.pinnedCertificateSHA256, !fp.isEmpty {
            guard swiftTLSNormalizeFingerprintHex(fp) != nil else {
                throw SwiftTLSError.config("Invalid pinnedCertificateSHA256")
            }
        }
        self.options = options

        if let echList = options.echConfigList, !echList.isEmpty {
            self.echState = try SwiftTLSECHClientState(echConfigList: echList)
            self.isECHRequested = true
        }

        if let blob = options.session, !blob.isEmpty,
           blob.count <= Self.maxSessionBlobLength,
           let parsed = try? SwiftQUICSessionTicket.decode(blob),
           !parsed.ticket.isEmpty,
           parsed.ticket.count <= Self.maxSessionTicketLength,
           SwiftTLSCipherSuite(rawValue: parsed.cipherSuiteRaw) != nil {
            let now = Date().timeIntervalSince1970
            let elapsed = now - parsed.receivedAt
            let sniMatch = parsed.serverName == (options.serverName ?? "")
            let alpnMatch = parsed.alpn.isEmpty || options.alpn.contains(parsed.alpn)
            let lifetimeValid = parsed.ticketLifetime > 0
                && elapsed >= 0
                && elapsed < Double(parsed.ticketLifetime)
                && (elapsed * 1000.0) <= Double(UInt32.max)
            if sniMatch && alpnMatch && lifetimeValid {
                self.resumptionTicket = parsed
                self.isEarlyDataCapableSession = parsed.isEarlyDataCapable
                self.maxEarlyDataSize = parsed.maxEarlyDataSize
            }
        }
    }

    // MARK: - Public QUIC TLS Driver Methods

    public func start() throws {
        guard state == .initial else { return }
        do {
            try emitClientHello(hrrSelectedGroup: nil, hrrCookie: nil)
            state = .awaitServerHello
            flushHandler?()
        } catch {
            state = .failed
            throw error
        }
    }

    public func provideHandshakeData(_ data: Data, level: SwiftQUICEncryptionLevel) throws {
        guard state != .failed else {
            throw SwiftTLSError.handshake("QUIC TLS already failed")
        }
        if !data.isEmpty {
            cryptoBuffers[level, default: Data()].append(data)
        }
        do {
            try drainLevel(level)
        } catch let err as SwiftTLSError {
            state = .failed
            if case .alert(_, let desc) = err {
                alertHandler?(level, desc)
            } else if case .echRejected = err {
                alertHandler?(level, SwiftTLSAlert.echRequired.rawValue)
            }
            throw err
        } catch {
            state = .failed
            throw error
        }
    }

    public func processPostHandshake() throws {
        try drainLevel(.application)
    }

    /// 0-RTT 被服务端拒绝后重置 0-RTT 状态并继续完成 1-RTT 握手。
    public func resetEarlyDataReject() throws {
        isEarlyDataRejected = true
        isEarlyDataAccepted = false
        awaitingEarlyDataReset = false
        // Resume draining any buffered handshake messages
        try drainLevel(.handshake)
    }

    /// RFC 5705 / RFC 8446 §7.5 Keying Material Exporter (TUIC v5 等协议使用)。
    public func exportKeyingMaterial(label: Data, context: Data, length: Int) -> Data? {
        guard isHandshakeComplete, let ks = keySchedule, let cs = negotiatedCipherSuite else {
            return nil
        }
        return SwiftTLS13Crypto.exportKeyingMaterial(
            exporterMasterSecret: ks.exporterMasterSecret,
            label: label,
            context: context,
            length: length,
            isSHA384: cs.isSHA384
        )
    }

    // MARK: - ClientHello Construction (QUIC: empty session_id, quic_transport_parameters, optional PSK/0-RTT & ECH)

    private func emitClientHello(hrrSelectedGroup: SwiftTLSNamedGroup?, hrrCookie: Data?) throws {
        if clientRandom.isEmpty {
            clientRandom = swiftTLSRandomBytes(32)
        }

        let groups = Self.supportedGroups
        var shares: [(SwiftTLSNamedGroup, Data)] = []
        if let g = hrrSelectedGroup {
            let kp = try SwiftTLSKeyExchangeKeyPair(group: g)
            keyPairs[g] = kp
            shares.append((g, kp.publicKeyBytes))
        } else if receivedHRR {
            // Cookie-only HRR: reuse CH1 key shares
            for g in [SwiftTLSNamedGroup.x25519, .secp256r1] {
                if let kp = keyPairs[g] {
                    shares.append((g, kp.publicKeyBytes))
                }
            }
        } else {
            let xKP = try SwiftTLSKeyExchangeKeyPair(group: .x25519)
            let pKP = try SwiftTLSKeyExchangeKeyPair(group: .secp256r1)
            keyPairs[.x25519] = xKP
            keyPairs[.secp256r1] = pKP
            ch1KeyShareGroups = [.x25519, .secp256r1]
            shares.append((.x25519, xKP.publicKeyBytes))
            shares.append((.secp256r1, pKP.publicKeyBytes))
        }

        let cipherSuites = SwiftTLSCipherSuite.defaultTLS13
        var exts: [(SwiftTLSExtensionType, Data)] = []
        if let sni = options.serverName, !sni.isEmpty, !swiftTLSIsIPLiteral(sni) {
            exts.append((.serverName, SwiftTLSExtensions.encodeSNI(sni)))
        }
        exts.append((.supportedGroups, SwiftTLSExtensions.encodeSupportedGroups(groups)))
        exts.append((.signatureAlgorithms, SwiftTLSExtensions.encodeSignatureAlgorithms(SwiftTLSSignatureScheme.defaultList)))
        exts.append((.alpn, SwiftTLSExtensions.encodeALPN(options.alpn)))
        exts.append((.supportedVersions, SwiftTLSExtensions.encodeClientSupportedVersions([.tls13])))
        exts.append((.pskKeyExchangeModes, Data([0x01, 0x01]))) // psk_dhe_ke
        exts.append((.keyShare, SwiftTLSExtensions.encodeClientKeyShares(shares)))
        exts.append((.quicTransportParameters, options.transportParams))
        if let cookie = hrrCookie {
            guard cookie.count <= Self.maxHRRCookieLength else {
                throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.illegalParameter.rawValue)
            }
            var cw = SwiftTLSByteWriter()
            cw.writeVector16(cookie)
            exts.append((.cookie, cw.data))
        }

        // Validate every base extension payload and total extension list length fit in UInt16
        let maxUInt16 = Int(UInt16.max)
        var baseExtsLen = 0
        for (_, payload) in exts {
            guard payload.count <= maxUInt16 else {
                throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.illegalParameter.rawValue)
            }
            baseExtsLen += 4 + payload.count
            guard baseExtsLen <= maxUInt16 else {
                throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.illegalParameter.rawValue)
            }
        }

        // Optional PSK + 0-RTT early_data (only when not ECH + not HRR + ticket still valid)
        var validTicket: SwiftQUICSessionTicket? = nil
        var validTicketAgeMs: UInt32 = 0
        if echState == nil, !receivedHRR, let candidate = resumptionTicket {
            let elapsed = Date().timeIntervalSince1970 - candidate.receivedAt
            let sniMatch = candidate.serverName == (options.serverName ?? "")
            let alpnMatch = candidate.alpn.isEmpty || options.alpn.contains(candidate.alpn)
            if sniMatch && alpnMatch && candidate.ticketLifetime > 0
                && !candidate.ticket.isEmpty
                && candidate.ticket.count <= Self.maxSessionTicketLength
                && elapsed >= 0 && elapsed < Double(candidate.ticketLifetime)
                && (elapsed * 1000.0) <= Double(UInt32.max),
               let cs = SwiftTLSCipherSuite(rawValue: candidate.cipherSuiteRaw) {
                let pskIdentitiesLen = 2 + candidate.ticket.count + 4
                let pskExtPrefixLen = 2 + pskIdentitiesLen
                let binderPlaceholderLen = 2 + 1 + cs.hashLength
                let pskExtPayloadLen = pskExtPrefixLen + binderPlaceholderLen
                let earlyDataExtLen = (options.enableEarlyData && candidate.isEarlyDataCapable) ? 4 : 0
                let totalExtsWithPSK = baseExtsLen + earlyDataExtLen + 4 + pskExtPayloadLen
                if pskIdentitiesLen <= maxUInt16
                    && pskExtPayloadLen <= maxUInt16
                    && totalExtsWithPSK <= maxUInt16 {
                    validTicket = candidate
                    validTicketAgeMs = UInt32(elapsed * 1000.0)
                } else {
                    resumptionTicket = nil
                    isEarlyDataCapableSession = false
                    maxEarlyDataSize = 0
                }
            } else {
                resumptionTicket = nil
                isEarlyDataCapableSession = false
                maxEarlyDataSize = 0
            }
        }
        let usePSK = (validTicket != nil)
        let offerEarlyData = usePSK && options.enableEarlyData && (validTicket?.isEarlyDataCapable == true)
        if offerEarlyData {
            exts.append((.earlyData, Data()))
            isEarlyDataOffered = true
        }

        var body = SwiftTLSByteWriter(capacity: 512)
        body.writeUInt16(SwiftTLSVersion.tls12.rawValue)
        body.writeBytes(clientRandom)
        body.writeUInt8(0) // QUIC requires empty legacy_session_id (RFC 9001 §4.1.3)
        body.writeVector16 { cw in
            for cs in cipherSuites { cw.writeUInt16(cs.rawValue) }
        }
        body.writeUInt8(1)
        body.writeUInt8(0)

        let wireHandshake: Data
        if usePSK, let ticket = validTicket, let cs = SwiftTLSCipherSuite(rawValue: ticket.cipherSuiteRaw) {
            pskOffered = true
            let hashLen = cs.hashLength
            let ageMs = validTicketAgeMs
            let obfuscatedAge = ageMs &+ ticket.ticketAgeAdd

            // Encode pre_shared_key with zeroed binder first to compute binder over truncated CH
            var pskIdentities = SwiftTLSByteWriter()
            pskIdentities.writeVector16(ticket.ticket)
            pskIdentities.writeUInt32(obfuscatedAge)

            let binderPlaceholderLen = 2 + 1 + hashLen
            var pskExtPrefix = SwiftTLSByteWriter()
            pskExtPrefix.writeVector16(pskIdentities.data)

            let pskPayloadLen = pskExtPrefix.data.count + binderPlaceholderLen
            var allExts = SwiftTLSByteWriter()
            for (t, p) in exts {
                allExts.writeExtension(t, payload: p)
            }
            allExts.writeUInt16(SwiftTLSExtensionType.preSharedKey.rawValue)
            allExts.writeUInt16(UInt16(pskPayloadLen))
            allExts.writeBytes(pskExtPrefix.data)
            let truncatedEnd = allExts.data.count
            allExts.writeUInt16(UInt16(1 + hashLen))
            allExts.writeUInt8(UInt8(hashLen))
            allExts.writeBytes(Data(repeating: 0, count: hashLen))

            guard allExts.data.count <= maxUInt16 else {
                throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.illegalParameter.rawValue)
            }
            body.writeVector16(allExts.data)
            var fullCH = swiftTLSWrapHandshake(type: .clientHello, body: body.data)
            let truncatedLen = fullCH.count - binderPlaceholderLen
            let truncatedCH = Data(fullCH.prefix(truncatedLen))

            var ks = SwiftTLS13KeySchedule(cipherSuite: cs, psk: ticket.psk)
            let binderKey = ks.deriveResumptionBinderKey()
            let truncHash = SwiftTLS13Crypto.hash(truncatedCH, isSHA384: cs.isSHA384)
            let binder = SwiftTLS13Crypto.finishedVerifyData(
                baseSecret: binderKey,
                transcriptHash: truncHash,
                isSHA384: cs.isSHA384
            )
            // Patch real binder into last hashLen bytes
            let binderRange = (fullCH.endIndex - hashLen)..<fullCH.endIndex
            fullCH.replaceSubrange(binderRange, with: binder)
            _ = truncatedEnd

            wireHandshake = fullCH
            transcript.update(wireHandshake)

            if offerEarlyData {
                let chHash = transcript.currentHash(isSHA384: cs.isSHA384)
                let earlySecret = ks.deriveClientEarlyTrafficSecret(clientHelloHash: chHash)
                noteWriteSecret(earlySecret, level: .earlyData, cipherID: cs.rawValue)
            }
            keySchedule = ks
        } else {
            var plainExts = SwiftTLSByteWriter()
            for (t, p) in exts {
                plainExts.writeExtension(t, payload: p)
            }
            guard plainExts.data.count <= maxUInt16 else {
                throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.illegalParameter.rawValue)
            }
            body.writeVector16(plainExts.data)

            if let ech = echState {
                let outerExts = exts.filter { $0.0 != .serverName }
                let outerRandom = swiftTLSRandomBytes(32)
                let (outerRaw, innerRaw) = try ech.buildOuterClientHello(
                    innerClientHelloBodyWithoutECHExt: body.data,
                    innerRandom: clientRandom,
                    innerSNI: options.serverName ?? "",
                    outerRandom: outerRandom,
                    legacySessionID: Data(),
                    cipherSuites: cipherSuites,
                    outerBaseExtensions: outerExts,
                    isHRRRetry: receivedHRR
                )
                wireHandshake = outerRaw
                echInnerTranscript.append(innerRaw)
                transcript.update(innerRaw)
            } else {
                wireHandshake = swiftTLSWrapHandshake(type: .clientHello, body: body.data)
                transcript.update(wireHandshake)
            }
        }

        handshakeDataHandler?(.initial, wireHandshake)
    }

    // MARK: - Handshake Message Processing

    private func drainLevel(_ level: SwiftQUICEncryptionLevel) throws {
        while !awaitingEarlyDataReset {
            var buf = cryptoBuffers[level] ?? Data()
            guard let msg = try swiftTLSDrainNextHandshake(from: &buf) else {
                cryptoBuffers[level] = buf
                return
            }
            cryptoBuffers[level] = buf
            try handleHandshakeMessage(msg, level: level)
        }
    }

    private func handleHandshakeMessage(_ msg: SwiftTLSHandshakeMessage, level: SwiftQUICEncryptionLevel) throws {
        if isHandshakeComplete {
            try handlePostHandshake(msg)
            return
        }

        switch state {
        case .awaitServerHello:
            guard level == .initial, msg.type == .serverHello else {
                throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.unexpectedMessage.rawValue)
            }
            try handleServerHello(msg)

        case .awaitEncryptedExtensions:
            guard level == .handshake, msg.type == .encryptedExtensions else {
                throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.unexpectedMessage.rawValue)
            }
            try handleEncryptedExtensions(msg)

        case .awaitCertOrCertReq:
            guard level == .handshake else {
                throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.unexpectedMessage.rawValue)
            }
            if msg.type == .certificateRequest {
                try handleCertificateRequest(msg)
            } else if msg.type == .certificate {
                try handleCertificate(msg)
            } else if msg.type == .finished && isSessionReused {
                try handleServerFinished(msg)
            } else {
                throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.unexpectedMessage.rawValue)
            }

        case .awaitCertVerify:
            guard level == .handshake, msg.type == .certificateVerify else {
                throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.unexpectedMessage.rawValue)
            }
            try handleCertificateVerify(msg)

        case .awaitFinished:
            guard level == .handshake, msg.type == .finished else {
                throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.unexpectedMessage.rawValue)
            }
            try handleServerFinished(msg)

        default:
            throw SwiftTLSError.handshake("Unexpected QUIC handshake message \(msg.type) in state \(state)")
        }
    }

    private func handleServerHello(_ msg: SwiftTLSHandshakeMessage) throws {
        var r = SwiftTLSByteReader(msg.body)
        _ = try r.readUInt16() // legacy version
        let srvRandom = try r.readBytes(32)
        _ = try r.readVector8() // session id
        let csRaw = try r.readUInt16()
        _ = try r.readUInt8() // compression

        guard let cs = SwiftTLSCipherSuite(rawValue: csRaw), cs.isTLS13 else {
            throw SwiftTLSError.handshake("QUIC requires TLS 1.3 cipher suite, got 0x\(String(csRaw, radix: 16))")
        }

        let extBytes = try r.readVector16()
        let exts = try SwiftTLSExtensions.parseExtensions(extBytes)

        var selectedVersion: UInt16 = 0
        var serverKeyShareGroup: SwiftTLSNamedGroup?
        var serverKeyShareData: Data?
        var hrrHasKeyShare = false
        var hrrGroup: SwiftTLSNamedGroup?
        var hrrCookie: Data?
        var selectedPSKIndex: UInt16?

        for (t, p) in exts {
            switch t {
            case SwiftTLSExtensionType.supportedVersions.rawValue:
                var er = SwiftTLSByteReader(p)
                selectedVersion = try er.readUInt16()
            case SwiftTLSExtensionType.keyShare.rawValue:
                var er = SwiftTLSByteReader(p)
                let gRaw = try er.readUInt16()
                if srvRandom == swiftTLSHelloRetryRequestRandom {
                    hrrHasKeyShare = true
                    hrrGroup = SwiftTLSNamedGroup(rawValue: gRaw)
                } else {
                    serverKeyShareGroup = SwiftTLSNamedGroup(rawValue: gRaw)
                    serverKeyShareData = try er.readVector16()
                }
            case SwiftTLSExtensionType.cookie.rawValue:
                var er = SwiftTLSByteReader(p)
                hrrCookie = try er.readVector16()
            case SwiftTLSExtensionType.preSharedKey.rawValue:
                var er = SwiftTLSByteReader(p)
                selectedPSKIndex = try er.readUInt16()
            default:
                break
            }
        }

        guard selectedVersion == SwiftTLSVersion.tls13.rawValue else {
            throw SwiftTLSError.handshake("QUIC ServerHello did not negotiate TLS 1.3")
        }

        // HelloRetryRequest
        if srvRandom == swiftTLSHelloRetryRequestRandom {
            guard !receivedHRR else {
                throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.unexpectedMessage.rawValue)
            }
            if let cookie = hrrCookie {
                guard !cookie.isEmpty, cookie.count <= Self.maxHRRCookieLength else {
                    throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.illegalParameter.rawValue)
                }
            }
            guard hrrHasKeyShare || hrrCookie != nil else {
                throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.illegalParameter.rawValue)
            }
            if hrrHasKeyShare {
                guard let g = hrrGroup,
                      Self.supportedGroups.contains(g),
                      !ch1KeyShareGroups.contains(g) else {
                    throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.illegalParameter.rawValue)
                }
            }
            receivedHRR = true
            hrrCipherSuite = cs
            hrrPersistedGroup = hrrHasKeyShare ? hrrGroup : nil
            if let ech = echState {
                let msgHash = SwiftTLSECHClientState.makeMessageHash(echInnerTranscript, isSHA384: cs.isSHA384)
                let accepted = try ech.verifyHRRAcceptance(
                    hrrRaw: msg.raw,
                    transcriptBeforeHRR: msgHash,
                    isSHA384: cs.isSHA384
                )
                guard accepted else {
                    throw SwiftTLSError.echRejected(retryConfigs: nil)
                }
                echInnerTranscript = msgHash
                echInnerTranscript.append(msg.raw)
            }
            transcript.replaceWithMessageHash(isSHA384: cs.isSHA384)
            transcript.update(msg.raw)
            try emitClientHello(hrrSelectedGroup: hrrGroup, hrrCookie: hrrCookie)
            flushHandler?()
            return
        }

        if let expectedCS = hrrCipherSuite, cs != expectedCS {
            throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.illegalParameter.rawValue)
        }
        if let expectedGroup = hrrPersistedGroup, serverKeyShareGroup != expectedGroup {
            throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.illegalParameter.rawValue)
        }

        // ECH fail-closed check
        if let ech = echState {
            let accepted = try ech.verifyServerAcceptance(
                serverHelloRaw: msg.raw,
                transcriptBeforeSH: echInnerTranscript,
                isSHA384: cs.isSHA384
            )
            guard accepted else {
                throw SwiftTLSError.echRejected(retryConfigs: nil)
            }
            isECHAccepted = true
        }

        negotiatedCipherSuite = cs
        cipherID = cs.rawValue
        transcript.update(msg.raw)

        guard let group = serverKeyShareGroup,
              let peerKey = serverKeyShareData,
              let kp = keyPairs[group] else {
            throw SwiftTLSError.handshake("QUIC ServerHello missing matching key_share")
        }
        let sharedSecret = try kp.sharedSecret(peerPublicKey: peerKey)

        var ks: SwiftTLS13KeySchedule
        if pskOffered, selectedPSKIndex == 0, let existingKS = keySchedule, existingKS.cipherSuite == cs {
            ks = existingKS
            isSessionReused = true
        } else {
            ks = SwiftTLS13KeySchedule(cipherSuite: cs)
            isSessionReused = false
        }

        ks.deriveHandshakeSecrets(
            sharedSecret: sharedSecret,
            transcriptHash: transcript.currentHash(isSHA384: cs.isSHA384)
        )
        keySchedule = ks

        // Deliver handshake traffic secrets to QUIC layer (write before read per BoringSSL convention)
        noteWriteSecret(ks.clientHandshakeTrafficSecret, level: .handshake, cipherID: cs.rawValue)
        noteReadSecret(ks.serverHandshakeTrafficSecret, level: .handshake, cipherID: cs.rawValue)

        currentLevel = .handshake
        state = .awaitEncryptedExtensions
    }

    private func handleEncryptedExtensions(_ msg: SwiftTLSHandshakeMessage) throws {
        transcript.update(msg.raw)
        var r = SwiftTLSByteReader(msg.body)
        let extBytes = try r.readVector16()
        let exts = try SwiftTLSExtensions.parseExtensions(extBytes)

        var gotEarlyData = false
        for (t, p) in exts {
            switch t {
            case SwiftTLSExtensionType.alpn.rawValue:
                let protos = try SwiftTLSExtensions.parseALPN(p)
                guard protos.count == 1, let chosen = protos.first, options.alpn.contains(chosen) else {
                    throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.illegalParameter.rawValue)
                }
                negotiatedALPN = chosen
            case SwiftTLSExtensionType.quicTransportParameters.rawValue:
                peerTransportParams = p
            case SwiftTLSExtensionType.earlyData.rawValue:
                gotEarlyData = true
            default:
                break
            }
        }

        if isEarlyDataOffered {
            if gotEarlyData && isSessionReused {
                isEarlyDataAccepted = true
            } else {
                isEarlyDataAccepted = false
                isEarlyDataRejected = true
                awaitingEarlyDataReset = true
                earlyDataRejectedHandler?()
            }
        }

        state = isSessionReused ? .awaitFinished : .awaitCertOrCertReq
    }

    private func handleCertificateRequest(_ msg: SwiftTLSHandshakeMessage) throws {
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
                if let s = SwiftTLSSignatureScheme(rawValue: try lr.readUInt16()) {
                    certRequestSigAlgs.append(s)
                }
            }
        }
        certRequested = true
    }

    private func handleCertificate(_ msg: SwiftTLSHandshakeMessage) throws {
        transcript.update(msg.raw)
        var r = SwiftTLSByteReader(msg.body)
        _ = try r.readVector8()
        let listData = try r.readVector24()
        var lr = SwiftTLSByteReader(listData)
        var chain: [Data] = []
        while !lr.isAtEnd {
            let certDER = try lr.readVector24()
            _ = try lr.readVector16()
            chain.append(certDER)
        }
        guard !chain.isEmpty else {
            throw SwiftTLSError.certificate("QUIC server sent empty certificate chain")
        }
        peerCertificateChainDER = chain
        state = .awaitCertVerify
    }

    private func handleCertificateVerify(_ msg: SwiftTLSHandshakeMessage) throws {
        guard let cs = negotiatedCipherSuite, let leafDER = peerCertificateChainDER.first else {
            throw SwiftTLSError.handshake("Missing leaf cert for QUIC CertificateVerify")
        }
        let th = transcript.currentHash(isSHA384: cs.isSHA384)
        var r = SwiftTLSByteReader(msg.body)
        let schemeRaw = try r.readUInt16()
        let sig = try r.readVector16()
        guard let scheme = SwiftTLSSignatureScheme(rawValue: schemeRaw) else {
            throw SwiftTLSError.handshake("Unsupported QUIC CertificateVerify scheme: 0x\(String(schemeRaw, radix: 16))")
        }
        // RFC 8446 §4.4.3: TLS 1.3 CertificateVerify forbids RSASSA-PKCS1-v1_5 schemes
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
        state = .awaitFinished
    }

    private func handleServerFinished(_ msg: SwiftTLSHandshakeMessage) throws {
        guard let cs = negotiatedCipherSuite, var ks = keySchedule else {
            throw SwiftTLSError.internalError("Missing QUIC key schedule")
        }
        let thBefore = transcript.currentHash(isSHA384: cs.isSHA384)
        let expected = SwiftTLS13Crypto.finishedVerifyData(
            baseSecret: ks.serverHandshakeTrafficSecret,
            transcriptHash: thBefore,
            isSHA384: cs.isSHA384
        )
        guard swiftTLSConstantTimeEqual(msg.body, expected) else {
            throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.decryptError.rawValue)
        }
        transcript.update(msg.raw)

        // Verify server certificate chain (unless resumed session without cert)
        if !isSessionReused {
            let ctx = SwiftTLSCertificateVerifyContext(
                serverName: options.serverName ?? "",
                verifyHost: options.verifyHost,
                skipVerify: options.insecure,
                fingerprintSHA256Hex: options.pinnedCertificateSHA256,
                pinnedServerPublicKeyDER: options.pinnedServerPublicKey
            )
            let verifier = options.certificateVerifier ?? swiftTLSDefaultVerifyCertificateChain
            _ = try verifier(peerCertificateChainDER, ctx)
        }

        // Derive 1-RTT application secrets (transcript through Server Finished)
        ks.deriveApplicationSecrets(transcriptHash: transcript.currentHash(isSHA384: cs.isSHA384))

        // Emit client mTLS Certificate + CertificateVerify if requested
        if certRequested {
            try emitClientCertificateAndVerify(cipherSuite: cs)
        }

        // Emit client Finished at Handshake level
        let clientVerify = SwiftTLS13Crypto.finishedVerifyData(
            baseSecret: ks.clientHandshakeTrafficSecret,
            transcriptHash: transcript.currentHash(isSHA384: cs.isSHA384),
            isSHA384: cs.isSHA384
        )
        let clientFinRaw = swiftTLSWrapHandshake(type: .finished, body: clientVerify)
        transcript.update(clientFinRaw)
        handshakeDataHandler?(.handshake, clientFinRaw)

        ks.deriveResumptionMasterSecret(transcriptHash: transcript.currentHash(isSHA384: cs.isSHA384))
        keySchedule = ks

        // Deliver 1-RTT application traffic secrets
        noteWriteSecret(ks.clientApplicationTrafficSecret, level: .application, cipherID: cs.rawValue)
        noteReadSecret(ks.serverApplicationTrafficSecret, level: .application, cipherID: cs.rawValue)

        currentLevel = .application
        isHandshakeComplete = true
        state = .connected
        flushHandler?()
    }

    private func emitClientCertificateAndVerify(cipherSuite cs: SwiftTLSCipherSuite) throws {
        var certBody = SwiftTLSByteWriter()
        certBody.writeVector8(certRequestContext)
        if let identity = options.clientIdentity, !identity.certificateChainDER.isEmpty {
            certBody.writeVector24 { list in
                for der in identity.certificateChainDER {
                    list.writeVector24(der)
                    list.writeUInt16(0)
                }
            }
            let certRaw = swiftTLSWrapHandshake(type: .certificate, body: certBody.data)
            transcript.update(certRaw)
            handshakeDataHandler?(.handshake, certRaw)

            // TLS 1.3 禁止 RSA-PKCS1；请求列表非空且无交集时直接失败，不回退首选方案。
            let tls13Schemes = identity.signer.supportedSchemes.filter {
                $0 != .rsaPKCS1SHA256 && $0 != .rsaPKCS1SHA384 && $0 != .rsaPKCS1SHA512
            }
            if !certRequestSigAlgs.isEmpty,
               !tls13Schemes.contains(where: { certRequestSigAlgs.contains($0) }) {
                throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.handshakeFailure.rawValue)
            }
            let chosenScheme = tls13Schemes.first {
                certRequestSigAlgs.isEmpty || certRequestSigAlgs.contains($0)
            }

            guard let scheme = chosenScheme else {
                throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.handshakeFailure.rawValue)
            }
            let content = SwiftTLS13Crypto.certificateVerifyContent(
                transcriptHash: transcript.currentHash(isSHA384: cs.isSHA384),
                isServer: false
            )
            let sig = try identity.signer.sign(content: content, scheme: scheme)
            var cvBody = SwiftTLSByteWriter()
            cvBody.writeUInt16(scheme.rawValue)
            cvBody.writeVector16(sig)
            let cvRaw = swiftTLSWrapHandshake(type: .certificateVerify, body: cvBody.data)
            transcript.update(cvRaw)
            handshakeDataHandler?(.handshake, cvRaw)
        } else {
            certBody.writeVector24(Data())
            let certRaw = swiftTLSWrapHandshake(type: .certificate, body: certBody.data)
            transcript.update(certRaw)
            handshakeDataHandler?(.handshake, certRaw)
        }
    }

    // MARK: - Post-Handshake (NewSessionTicket)

    private func handlePostHandshake(_ msg: SwiftTLSHandshakeMessage) throws {
        // RFC 9001 §6: QUIC 禁止 TLS 层发送 KeyUpdate
        if msg.type == .keyUpdate {
            throw SwiftTLSError.alert(level: 2, description: SwiftTLSAlert.unexpectedMessage.rawValue)
        }
        guard msg.type == .newSessionTicket,
              let ks = keySchedule,
              let cs = negotiatedCipherSuite else {
            return
        }
        var r = SwiftTLSByteReader(msg.body)
        let lifetime = try r.readUInt32()
        let ageAdd = try r.readUInt32()
        let nonce = try r.readVector8()
        let ticket = try r.readVector16()
        let extBytes = try r.readVector16()
        let exts = try SwiftTLSExtensions.parseExtensions(extBytes)

        guard !ticket.isEmpty, ticket.count <= Self.maxSessionTicketLength else {
            return
        }

        var maxEarlyData: UInt32 = 0
        for (t, p) in exts where t == SwiftTLSExtensionType.earlyData.rawValue {
            var er = SwiftTLSByteReader(p)
            maxEarlyData = try er.readUInt32()
        }

        let psk = ks.deriveResumptionPSK(ticketNonce: nonce)
        let sessionObj = SwiftQUICSessionTicket(
            cipherSuiteRaw: cs.rawValue,
            ticket: ticket,
            psk: psk,
            ticketAgeAdd: ageAdd,
            ticketLifetime: lifetime,
            receivedAt: Date().timeIntervalSince1970,
            maxEarlyDataSize: maxEarlyData,
            alpn: negotiatedALPN,
            serverName: options.serverName ?? ""
        )
        if let blob = try? sessionObj.encode() {
            sessionBlob = blob
            sessionHandler?(blob)
        }
    }

    // MARK: - Secret Notification

    private func noteWriteSecret(_ secret: Data, level: SwiftQUICEncryptionLevel, cipherID: UInt16) {
        writeSecrets[level] = secret
        secretsHandler?(level, readSecrets[level], secret, cipherID)
    }

    private func noteReadSecret(_ secret: Data, level: SwiftQUICEncryptionLevel, cipherID: UInt16) {
        readSecrets[level] = secret
        secretsHandler?(level, secret, writeSecrets[level], cipherID)
    }
}
