import CryptoKit
import Foundation

/// WireGuard Cookie 生成器（发包侧：生成 mac1 / mac2，消费 Type 3 Cookie Reply）。
/// 严格对齐 wireguard-go `device/cookie.go`。
final class WGCookieGenerator: @unchecked Sendable {
    private static let labelMAC1 = Data("mac1----".utf8)
    private static let labelCookie = Data("cookie--".utf8)

    private let lock = NSLock()
    private let mac1Key: Data
    private let cookieEncryptionKey: Data
    private var cookie: Data?
    private var cookieSetAt: Date = .distantPast
    private var lastMAC1: Data?

    init(peerPublicKey: Data) {
        self.mac1Key = WGCrypto.hash(Self.labelMAC1, peerPublicKey)
        self.cookieEncryptionKey = WGCrypto.hash(Self.labelCookie, peerPublicKey)
    }

    /// 就地填充握手报文末尾 32 字节（mac1[16] + mac2[16]）。
    func addMACs(to message: inout Data) {
        guard message.count >= 32 else { return }
        let smac2 = message.count - 16
        let smac1 = smac2 - 16

        let mac1 = WGCrypto.mac16(key: mac1Key, message.prefix(smac1))
        message.replaceSubrange(smac1..<smac2, with: mac1)

        lock.lock()
        lastMAC1 = mac1
        let activeCookie: Data?
        if let c = cookie, Date().timeIntervalSince(cookieSetAt) <= WGConstants.cookieRefreshTime {
            activeCookie = c
        } else {
            activeCookie = nil
        }
        lock.unlock()

        if let activeCookie {
            let mac2 = WGCrypto.mac16(key: activeCookie, message.prefix(smac2))
            message.replaceSubrange(smac2..<message.count, with: mac2)
        } else {
            message.replaceSubrange(smac2..<message.count, with: Data(repeating: 0, count: 16))
        }
    }

    /// 解析对端发来的 Cookie Reply（Type 3，64 字节）。
    func consumeCookieReply(_ packet: Data) -> Bool {
        guard packet.count == WGConstants.cookieReplySize else { return false }
        let base = packet.startIndex
        let nonce = packet[(base + 8)..<(base + 32)]
        let encryptedCookie = packet[(base + 32)..<(base + 64)]

        lock.lock()
        let aad = lastMAC1
        lock.unlock()
        guard let aad else { return false }

        guard let decrypted = try? WGCrypto.xChaChaOpen(
            key: cookieEncryptionKey,
            nonce24: Data(nonce),
            ciphertextAndTag: Data(encryptedCookie),
            aad: aad
        ), decrypted.count == 16 else {
            return false
        }

        lock.lock()
        cookie = decrypted
        cookieSetAt = Date()
        lock.unlock()
        return true
    }
}

/// WireGuard Cookie 校验器（收包侧：校验发往本机的握手包 mac1）。
final class WGCookieChecker: @unchecked Sendable {
    private static let labelMAC1 = Data("mac1----".utf8)
    private let mac1Key: Data

    init(localPublicKey: Data) {
        self.mac1Key = WGCrypto.hash(Self.labelMAC1, localPublicKey)
    }

    func checkMAC1(_ message: Data) -> Bool {
        guard message.count >= 32 else { return false }
        let smac2 = message.count - 16
        let smac1 = smac2 - 16
        let expected = WGCrypto.mac16(key: mac1Key, message.prefix(smac1))
        let actual = Data(message[(message.startIndex + smac1)..<(message.startIndex + smac2)])
        return WGCrypto.constantTimeEquals(expected, actual)
    }
}

/// 发起方在途握手状态。
struct WGHandshakeState: Sendable {
    let localIndex: UInt32
    let chainingKey: Data
    let hash: Data
    let ephemeral: WGCrypto.KeyPair
    let createdAt: Date
}

/// 一组已建立的传输会话密钥（对齐 wireguard-go `Keypair`）。
final class WGKeypair: @unchecked Sendable {
    let localIndex: UInt32
    let remoteIndex: UInt32
    let isInitiator: Bool
    let createdAt: Date

    private let sendKey: SymmetricKey
    private let receiveKey: SymmetricKey
    private let sendLock = NSLock()
    private let recvLock = NSLock()
    private var sendCounter: UInt64 = 0
    private var replay = WGReplayWindow()

    init(localIndex: UInt32,
         remoteIndex: UInt32,
         sendKey: Data,
         receiveKey: Data,
         isInitiator: Bool,
         createdAt: Date = Date()) {
        self.localIndex = localIndex
        self.remoteIndex = remoteIndex
        self.sendKey = SymmetricKey(data: sendKey)
        self.receiveKey = SymmetricKey(data: receiveKey)
        self.isInitiator = isInitiator
        self.createdAt = createdAt
    }

    var currentSendCounter: UInt64 {
        sendLock.lock()
        defer { sendLock.unlock() }
        return sendCounter
    }

    /// 封装裸 IP 包为 WireGuard Type 4 传输报文（自动按 16 字节对齐填充；空载荷为 Keepalive）。
    func sealTransport(_ plaintext: Data, extraPadding: Int = 0) throws -> Data {
        sendLock.lock()
        let counter = sendCounter
        guard counter < WGConstants.rejectAfterMessages else {
            sendLock.unlock()
            throw WGError.cryptoFailure("发送计数器耗尽，需要重新握手")
        }
        sendCounter &+= 1
        sendLock.unlock()

        // 按 WireGuard 规范对非空明文做 16 字节对齐（对齐 wireguard-go `calculatePaddingSize`）
        var padded = plaintext
        if !padded.isEmpty {
            let rem = padded.count % WGConstants.paddingMultiple
            let padLen = (rem == 0 ? 0 : (WGConstants.paddingMultiple - rem)) + max(0, extraPadding)
            if padLen > 0 {
                padded.append(contentsOf: repeatElement(UInt8(0), count: padLen))
            }
        }

        let ciphertext = try WGCrypto.aeadSeal(
            key: sendKey,
            counter: counter,
            plaintext: padded,
            aad: Data()
        )

        var out = Data(capacity: WGConstants.transportHeaderSize + ciphertext.count)
        out.appendLE32(WGConstants.msgTransport)
        out.appendLE32(remoteIndex)
        out.appendLE64(counter)
        out.append(ciphertext)
        return out
    }

    /// 解封装 WireGuard Type 4 传输报文。返回 nil 表示 Keepalive（空载荷）。
    func openTransport(_ datagram: Data) throws -> Data? {
        guard datagram.count >= WGConstants.minTransportSize else {
            throw WGError.malformedPacket("Transport 包过短: \(datagram.count)")
        }
        let base = datagram.startIndex
        let receiver = datagram.readLE32(at: 4)
        guard receiver == localIndex else {
            throw WGError.malformedPacket("receiver index 不匹配")
        }
        let counter = datagram.readLE64(at: 8)
        let body = Data(datagram[(base + 16)..<datagram.endIndex])

        let plaintext = try WGCrypto.aeadOpen(
            key: receiveKey,
            counter: counter,
            ciphertextAndTag: body,
            aad: Data()
        )

        // 先通过 AEAD 认证再更新重放窗口，防止伪造包污染窗口
        recvLock.lock()
        let accepted = replay.accept(counter)
        recvLock.unlock()
        guard accepted else {
            throw WGError.malformedPacket("重放或过旧的 counter=\(counter)")
        }

        if plaintext.isEmpty {
            return nil // Keepalive
        }

        // 根据 IP 头实际长度剥离 WireGuard 16 字节尾部填充
        return Self.trimIPPadding(plaintext)
    }

    private static func trimIPPadding(_ data: Data) -> Data? {
        guard !data.isEmpty else { return nil }
        let version = data[data.startIndex] >> 4
        if version == 4 {
            guard data.count >= 20 else { return nil }
            let totalLen = (Int(data[data.startIndex + 2]) << 8) | Int(data[data.startIndex + 3])
            guard totalLen >= 20, totalLen <= data.count else { return nil }
            return totalLen == data.count ? data : Data(data.prefix(totalLen))
        } else if version == 6 {
            guard data.count >= 40 else { return nil }
            let payloadLen = (Int(data[data.startIndex + 4]) << 8) | Int(data[data.startIndex + 5])
            let totalLen = 40 + payloadLen
            guard totalLen <= data.count else { return nil }
            return totalLen == data.count ? data : Data(data.prefix(totalLen))
        }
        return nil
    }
}

/// WireGuard `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s` 完整握手实现（含非零 PSK）。
enum WGNoiseHandshake {
    private static let construction = Data("Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s".utf8)
    private static let identifier = Data("WireGuard v1 zx2c4 Jason@zx2c4.com".utf8)

    private static let initialChainKey: Data = WGCrypto.hash(construction)
    private static let initialHash: Data = WGCrypto.hash(initialChainKey, identifier)

    /// 构造 Handshake Initiation（Type 1，148 字节）。
    static func createInitiation(
        localKey: WGCrypto.KeyPair,
        peerPublicKey: Data,
        localIndex: UInt32,
        cookieGen: WGCookieGenerator
    ) throws -> (Data, WGHandshakeState) {
        var ck = initialChainKey
        var hash = WGCrypto.hash(initialHash, peerPublicKey)

        let ephemeral = WGCrypto.KeyPair.generate()
        let ephPub = ephemeral.publicKey
        ck = WGCrypto.kdf1(ck, ephPub)
        hash = WGCrypto.hash(hash, ephPub)

        // DH(e, s_r)
        let (ck1, key1) = WGCrypto.kdf2(ck, try ephemeral.sharedSecret(with: peerPublicKey))
        ck = ck1
        let encryptedStatic = try WGCrypto.aeadSeal(key: key1, plaintext: localKey.publicKey, aad: hash)
        hash = WGCrypto.hash(hash, encryptedStatic)

        // DH(s_i, s_r)
        let (ck2, key2) = WGCrypto.kdf2(ck, try localKey.sharedSecret(with: peerPublicKey))
        ck = ck2
        let ts = WGCrypto.tai64n()
        let encryptedTimestamp = try WGCrypto.aeadSeal(key: key2, plaintext: ts, aad: hash)
        hash = WGCrypto.hash(hash, encryptedTimestamp)

        var msg = Data(capacity: WGConstants.initiationSize)
        msg.appendLE32(WGConstants.msgInitiation)
        msg.appendLE32(localIndex)
        msg.append(ephPub)
        msg.append(encryptedStatic)
        msg.append(encryptedTimestamp)
        msg.append(Data(repeating: 0, count: 32)) // mac1 + mac2 placeholder
        cookieGen.addMACs(to: &msg)

        let state = WGHandshakeState(
            localIndex: localIndex,
            chainingKey: ck,
            hash: hash,
            ephemeral: ephemeral,
            createdAt: Date()
        )
        return (msg, state)
    }

    /// 处理收到的 Handshake Initiation（Type 1），返回发送方静态公钥、对端索引、时间戳与响应构造所需的中间态。
    struct ParsedInitiation {
        let senderIndex: UInt32
        let peerStaticPublicKey: Data
        let peerEphemeralPublicKey: Data
        let timestamp: Data
        let chainingKey: Data
        let hash: Data
    }

    static func consumeInitiation(
        _ message: Data,
        localKey: WGCrypto.KeyPair,
        cookieChecker: WGCookieChecker
    ) throws -> ParsedInitiation {
        guard message.count == WGConstants.initiationSize,
              message.readLE32(at: 0) == WGConstants.msgInitiation else {
            throw WGError.malformedPacket("非法 Handshake Initiation")
        }
        guard cookieChecker.checkMAC1(message) else {
            throw WGError.handshakeRejected("Initiation MAC1 校验失败")
        }

        let base = message.startIndex
        let senderIndex = message.readLE32(at: 4)
        let peerEphemeral = Data(message[(base + 8)..<(base + 40)])
        let encryptedStatic = Data(message[(base + 40)..<(base + 88)])
        let encryptedTimestamp = Data(message[(base + 88)..<(base + 116)])

        var ck = initialChainKey
        var hash = WGCrypto.hash(initialHash, localKey.publicKey)

        hash = WGCrypto.hash(hash, peerEphemeral)
        ck = WGCrypto.kdf1(ck, peerEphemeral)

        let (ck1, key1) = WGCrypto.kdf2(ck, try localKey.sharedSecret(with: peerEphemeral))
        ck = ck1
        let peerStatic = try WGCrypto.aeadOpen(key: key1, ciphertextAndTag: encryptedStatic, aad: hash)
        guard peerStatic.count == 32 else {
            throw WGError.handshakeRejected("解密对端公钥长度非法")
        }
        hash = WGCrypto.hash(hash, encryptedStatic)

        let (ck2, key2) = WGCrypto.kdf2(ck, try localKey.sharedSecret(with: peerStatic))
        ck = ck2
        let ts = try WGCrypto.aeadOpen(key: key2, ciphertextAndTag: encryptedTimestamp, aad: hash)
        guard ts.count == 12 else {
            throw WGError.handshakeRejected("解密时间戳长度非法")
        }
        hash = WGCrypto.hash(hash, encryptedTimestamp)

        return ParsedInitiation(
            senderIndex: senderIndex,
            peerStaticPublicKey: peerStatic,
            peerEphemeralPublicKey: peerEphemeral,
            timestamp: ts,
            chainingKey: ck,
            hash: hash
        )
    }

    /// 构造 Handshake Response（Type 2，92 字节）并生成 Responder 会话密钥。
    static func createResponse(
        from initiation: ParsedInitiation,
        localIndex: UInt32,
        presharedKey: Data,
        cookieGen: WGCookieGenerator
    ) throws -> (Data, WGKeypair) {
        let psk = presharedKey.count == 32 ? presharedKey : WGCrypto.zeroKey
        let ephemeral = WGCrypto.KeyPair.generate()
        let ephPub = ephemeral.publicKey

        var hash = WGCrypto.hash(initiation.hash, ephPub)
        var ck = WGCrypto.kdf1(initiation.chainingKey, ephPub)
        ck = WGCrypto.kdf1(ck, try ephemeral.sharedSecret(with: initiation.peerEphemeralPublicKey))
        ck = WGCrypto.kdf1(ck, try ephemeral.sharedSecret(with: initiation.peerStaticPublicKey))

        let (ckNext, tau, key) = WGCrypto.kdf3(ck, psk)
        ck = ckNext
        hash = WGCrypto.hash(hash, tau)
        let encryptedNothing = try WGCrypto.aeadSeal(key: key, plaintext: Data(), aad: hash)

        var msg = Data(capacity: WGConstants.responseSize)
        msg.appendLE32(WGConstants.msgResponse)
        msg.appendLE32(localIndex)
        msg.appendLE32(initiation.senderIndex)
        msg.append(ephPub)
        msg.append(encryptedNothing)
        msg.append(Data(repeating: 0, count: 32))
        cookieGen.addMACs(to: &msg)

        let (t1, t2) = WGCrypto.kdf2(ck, Data())
        // Responder: send = t2, receive = t1
        let keypair = WGKeypair(
            localIndex: localIndex,
            remoteIndex: initiation.senderIndex,
            sendKey: t2,
            receiveKey: t1,
            isInitiator: false
        )
        return (msg, keypair)
    }

    /// 消费 Handshake Response（Type 2）并生成 Initiator 会话密钥。
    static func consumeResponse(
        _ message: Data,
        state: WGHandshakeState,
        localKey: WGCrypto.KeyPair,
        presharedKey: Data,
        cookieChecker: WGCookieChecker
    ) throws -> WGKeypair {
        guard message.count == WGConstants.responseSize,
              message.readLE32(at: 0) == WGConstants.msgResponse else {
            throw WGError.malformedPacket("非法 Handshake Response")
        }
        guard cookieChecker.checkMAC1(message) else {
            throw WGError.handshakeRejected("Response MAC1 校验失败")
        }
        let base = message.startIndex
        let remoteIndex = message.readLE32(at: 4)
        let receiverIndex = message.readLE32(at: 8)
        guard receiverIndex == state.localIndex else {
            throw WGError.handshakeRejected("Response receiver index 不匹配")
        }

        let peerEphemeral = Data(message[(base + 12)..<(base + 44)])
        let encryptedNothing = Data(message[(base + 44)..<(base + 60)])
        let psk = presharedKey.count == 32 ? presharedKey : WGCrypto.zeroKey

        var hash = WGCrypto.hash(state.hash, peerEphemeral)
        var ck = WGCrypto.kdf1(state.chainingKey, peerEphemeral)
        ck = WGCrypto.kdf1(ck, try state.ephemeral.sharedSecret(with: peerEphemeral))
        ck = WGCrypto.kdf1(ck, try localKey.sharedSecret(with: peerEphemeral))

        let (ckNext, tau, key) = WGCrypto.kdf3(ck, psk)
        ck = ckNext
        hash = WGCrypto.hash(hash, tau)
        _ = try WGCrypto.aeadOpen(key: key, ciphertextAndTag: encryptedNothing, aad: hash)

        let (t1, t2) = WGCrypto.kdf2(ck, Data())
        // Initiator: send = t1, receive = t2
        return WGKeypair(
            localIndex: state.localIndex,
            remoteIndex: remoteIndex,
            sendKey: t1,
            receiveKey: t2,
            isInitiator: true
        )
    }
}

// MARK: - Data 小端读写辅助

extension Data {
    fileprivate mutating func appendLE32(_ value: UInt32) {
        var le = value.littleEndian
        Swift.withUnsafeBytes(of: &le) { append(contentsOf: $0) }
    }

    fileprivate mutating func appendLE64(_ value: UInt64) {
        var le = value.littleEndian
        Swift.withUnsafeBytes(of: &le) { append(contentsOf: $0) }
    }

    func readLE32(at offset: Int) -> UInt32 {
        let i = startIndex + offset
        return UInt32(self[i])
            | (UInt32(self[i + 1]) << 8)
            | (UInt32(self[i + 2]) << 16)
            | (UInt32(self[i + 3]) << 24)
    }

    func readLE64(at offset: Int) -> UInt64 {
        let lo = UInt64(readLE32(at: offset))
        let hi = UInt64(readLE32(at: offset + 4))
        return lo | (hi << 32)
    }
}
