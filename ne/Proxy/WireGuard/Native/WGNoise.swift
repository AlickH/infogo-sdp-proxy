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

/// WireGuard Cookie 校验器（收包侧：校验 mac1 / mac2 并在高负载时签发 Type 3 Cookie Reply，对齐 wireguard-go `device/cookie.go`）。
final class WGCookieChecker: @unchecked Sendable {
    private static let labelMAC1 = Data("mac1----".utf8)
    private static let labelCookie = Data("cookie--".utf8)

    private let lock = NSLock()
    private let mac1Key: Data
    private let cookieEncryptionKey: Data
    private var secret: Data = WGCrypto.randomBytes(32)
    private var secretSetAt: Date = Date()

    init(localPublicKey: Data) {
        self.mac1Key = WGCrypto.hash(Self.labelMAC1, localPublicKey)
        self.cookieEncryptionKey = WGCrypto.hash(Self.labelCookie, localPublicKey)
    }

    func checkMAC1(_ message: Data) -> Bool {
        guard message.count >= 32 else { return false }
        let smac2 = message.count - 16
        let smac1 = smac2 - 16
        let expected = WGCrypto.mac16(key: mac1Key, message.prefix(smac1))
        let actual = Data(message[(message.startIndex + smac1)..<(message.startIndex + smac2)])
        return WGCrypto.constantTimeEquals(expected, actual)
    }

    private func currentCookie(forSource sourceBytes: Data, now: Date = Date()) -> Data {
        lock.lock()
        if now.timeIntervalSince(secretSetAt) > WGConstants.cookieRefreshTime {
            secret = WGCrypto.randomBytes(32)
            secretSetAt = now
        }
        let sec = secret
        lock.unlock()
        return WGCrypto.mac16(key: sec, sourceBytes)
    }

    /// 校验握手报文末尾 16 字节 mac2（用于高负载 DoS 保护）。
    func checkMAC2(_ message: Data, sourceBytes: Data, now: Date = Date()) -> Bool {
        guard message.count >= 32 else { return false }
        let smac2 = message.count - 16
        let cookie = currentCookie(forSource: sourceBytes, now: now)
        let expected = WGCrypto.mac16(key: cookie, message.prefix(smac2))
        let actual = Data(message[(message.startIndex + smac2)..<message.endIndex])
        return WGCrypto.constantTimeEquals(expected, actual)
    }

    /// 构造 64 字节 Type 3 Cookie Reply 报文（XChaCha20-Poly1305，AAD = 收到的 mac1）。
    func createCookieReply(for message: Data, sourceBytes: Data, receiverIndex: UInt32, now: Date = Date()) -> Data? {
        guard message.count >= 32 else { return nil }
        let smac2 = message.count - 16
        let smac1 = smac2 - 16
        let mac1 = Data(message[(message.startIndex + smac1)..<(message.startIndex + smac2)])
        let cookie = currentCookie(forSource: sourceBytes, now: now)
        let nonce24 = WGCrypto.randomBytes(24)
        guard let encryptedCookie = try? WGCrypto.xChaChaSeal(
            key: cookieEncryptionKey,
            nonce24: nonce24,
            plaintext: cookie,
            aad: mac1
        ), encryptedCookie.count == 32 else {
            return nil
        }
        var reply = Data(capacity: WGConstants.cookieReplySize)
        reply.appendLE32(WGConstants.msgCookieReply)
        reply.appendLE32(receiverIndex)
        reply.append(nonce24)
        reply.append(encryptedCookie)
        return reply
    }
}

/// 发起方在途握手状态。
struct WGHandshakeState: @unchecked Sendable {
    let localIndex: UInt32
    let chainingKey: Data
    let hash: Data
    let ephemeral: WGCrypto.KeyPair
    let isHybrid: Bool
    let localKEM: MLKEM768.PrivateKey?
    let createdAt: Date
}

/// 一组已建立的传输会话密钥（对齐 wireguard-go `Keypair`）。
final class WGKeypair: @unchecked Sendable {
    let localIndex: UInt32
    let remoteIndex: UInt32
    let isInitiator: Bool
    let isHybrid: Bool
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
         isHybrid: Bool = false,
         createdAt: Date = Date()) {
        self.localIndex = localIndex
        self.remoteIndex = remoteIndex
        self.sendKey = SymmetricKey(data: sendKey)
        self.receiveKey = SymmetricKey(data: receiveKey)
        self.isInitiator = isInitiator
        self.isHybrid = isHybrid
        self.createdAt = createdAt
    }

    var currentSendCounter: UInt64 {
        sendLock.lock()
        defer { sendLock.unlock() }
        return sendCounter
    }

    /// 封装裸 IP 包为 WireGuard Type 4 传输报文（自动按 16 字节对齐并在 MTU 内封顶；空载荷为 Keepalive）。
    func sealTransport(_ plaintext: Data, mtu: Int = 0, extraPadding: Int = 0) throws -> Data {
        sendLock.lock()
        let counter = sendCounter
        guard counter < WGConstants.rejectAfterMessages else {
            sendLock.unlock()
            throw WGError.cryptoFailure("发送计数器耗尽，需要重新握手")
        }
        sendCounter &+= 1
        sendLock.unlock()

        // 对齐 wireguard-go `calculatePaddingSize(packetSize, mtu)`：16 字节对齐但不撑爆 MTU
        var padded = plaintext
        if !padded.isEmpty {
            let lastUnit = mtu > 0 ? min(padded.count, mtu) : padded.count
            let paddedSize = (lastUnit + (WGConstants.paddingMultiple - 1)) & ~(WGConstants.paddingMultiple - 1)
            let alignPad = max(0, (mtu > 0 ? min(paddedSize, mtu) : paddedSize) - padded.count)
            let extra = max(0, extraPadding)
            let totalPad = mtu > 0 ? min(alignPad + extra, max(0, mtu - padded.count)) : (alignPad + extra)
            if totalPad > 0 {
                padded.append(contentsOf: repeatElement(UInt8(0), count: totalPad))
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

/// WireGuard `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s` 与 Tailscale v1.106 后量子混合握手
/// `Noise_IKhfs+psk2_25519+MLKEM768_ChaChaPoly_BLAKE2s` 完整实现（对齐 tailscale/wireguard-go）。
enum WGNoiseHandshake {
    private static let construction = Data("Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s".utf8)
    private static let hybridConstruction = Data("Noise_IKhfs+psk2_25519+MLKEM768_ChaChaPoly_BLAKE2s".utf8)
    private static let identifier = Data("WireGuard v1 zx2c4 Jason@zx2c4.com".utf8)

    private static let initialChainKey: Data = WGCrypto.hash(construction)
    private static let initialHash: Data = WGCrypto.hash(initialChainKey, identifier)
    private static let hybridInitialChainKey: Data = WGCrypto.hash(hybridConstruction)
    private static let hybridInitialHash: Data = WGCrypto.hash(hybridInitialChainKey, identifier)

    /// 构造 Handshake Initiation（标准 Type 1 为 148 字节；混合后量子 ML-KEM-768 为 1348 字节）。
    static func createInitiation(
        localKey: WGCrypto.KeyPair,
        peerPublicKey: Data,
        localIndex: UInt32,
        cookieGen: WGCookieGenerator,
        hybrid: Bool = false,
        isRetry: Bool = false
    ) throws -> (Data, WGHandshakeState) {
        var ck = hybrid ? hybridInitialChainKey : initialChainKey
        var hash = WGCrypto.hash(hybrid ? hybridInitialHash : initialHash, peerPublicKey)

        let localKEM: MLKEM768.PrivateKey? = hybrid ? try MLKEM768.PrivateKey() : nil
        let ephemeral = WGCrypto.KeyPair.generate()
        let ephPub = ephemeral.publicKey
        ck = WGCrypto.kdf1(ck, ephPub)
        hash = WGCrypto.hash(hash, ephPub)

        // DH(e, s_r)
        let (ck1, key1) = WGCrypto.kdf2(ck, try ephemeral.sharedSecret(with: peerPublicKey))
        ck = ck1

        let encryptedKEM: Data?
        let encryptedStatic: Data
        if let kem = localKEM {
            let ekBytes = kem.publicKey.rawRepresentation
            let encKEM = try WGCrypto.aeadSeal(key: key1, counter: 0, plaintext: ekBytes, aad: hash)
            hash = WGCrypto.hash(hash, encKEM)
            encryptedKEM = encKEM

            // 混合模式下 static key 使用 OneNonce（counter = 1，对齐 tailscale/wireguard-go）
            encryptedStatic = try WGCrypto.aeadSeal(key: key1, counter: 1, plaintext: localKey.publicKey, aad: hash)
            hash = WGCrypto.hash(hash, encryptedStatic)
        } else {
            encryptedKEM = nil
            encryptedStatic = try WGCrypto.aeadSeal(key: key1, counter: 0, plaintext: localKey.publicKey, aad: hash)
            hash = WGCrypto.hash(hash, encryptedStatic)
        }

        // DH(s_i, s_r)
        let (ck2, key2) = WGCrypto.kdf2(ck, try localKey.sharedSecret(with: peerPublicKey))
        ck = ck2
        let ts = WGCrypto.tai64n()
        let encryptedTimestamp = try WGCrypto.aeadSeal(key: key2, counter: 0, plaintext: ts, aad: hash)
        hash = WGCrypto.hash(hash, encryptedTimestamp)

        var msg = Data(capacity: hybrid ? WGConstants.hybridInitiationSize : WGConstants.initiationSize)
        // tailscale fork 的 putTypeField：重传在 type 字段置 bit31。仅限 hybrid 握手——
        // 上游 send.go 只在 HasKEM 时给 IsRetry 赋值，因为标准 wireguard-go 收端
        // 按原始 type 全等分发（不 mask 该位），置位会让标准对端直接丢弃重传包。
        let typeField = WGConstants.msgInitiation
            | (isRetry && hybrid ? WGConstants.handshakeRetryMask : 0)
        msg.appendLE32(typeField)
        msg.appendLE32(localIndex)
        msg.append(ephPub)
        if let encryptedKEM {
            msg.append(encryptedKEM)
        }
        msg.append(encryptedStatic)
        msg.append(encryptedTimestamp)
        msg.append(Data(repeating: 0, count: 32)) // mac1 + mac2 placeholder
        cookieGen.addMACs(to: &msg)

        let state = WGHandshakeState(
            localIndex: localIndex,
            chainingKey: ck,
            hash: hash,
            ephemeral: ephemeral,
            isHybrid: hybrid,
            localKEM: localKEM,
            createdAt: Date()
        )
        return (msg, state)
    }

    /// 处理收到的 Handshake Initiation（Type 1），返回发送方静态公钥、对端索引、时间戳与响应构造所需的中间态。
    struct ParsedInitiation: @unchecked Sendable {
        let senderIndex: UInt32
        let peerStaticPublicKey: Data
        let peerEphemeralPublicKey: Data
        let hasKEM: Bool
        let isRetry: Bool
        let peerKEM: MLKEM768.PublicKey?
        let timestamp: Data
        let chainingKey: Data
        let hash: Data
    }

    static func consumeInitiation(
        _ message: Data,
        localKey: WGCrypto.KeyPair,
        cookieChecker: WGCookieChecker
    ) throws -> ParsedInitiation {
        let isHybrid = (message.count == WGConstants.hybridInitiationSize)
        guard (message.count == WGConstants.initiationSize || isHybrid),
              (message.readLE32(at: 0) & WGConstants.messageTypeMask) == WGConstants.msgInitiation else {
            throw WGError.malformedPacket("非法 Handshake Initiation")
        }
        guard cookieChecker.checkMAC1(message) else {
            throw WGError.handshakeRejected("Initiation MAC1 校验失败")
        }

        let base = message.startIndex
        let senderIndex = message.readLE32(at: 4)
        let peerEphemeral = Data(message[(base + 8)..<(base + 40)])
        var off = base + 40

        let encryptedKEM: Data?
        if isHybrid {
            let kemEnd = off + WGConstants.kemEncapsulationKeySize + WGCrypto.aeadTagSize
            encryptedKEM = Data(message[off..<kemEnd])
            off = kemEnd
        } else {
            encryptedKEM = nil
        }
        let encryptedStatic = Data(message[off..<(off + 48)])
        off += 48
        let encryptedTimestamp = Data(message[off..<(off + 28)])

        var ck = isHybrid ? hybridInitialChainKey : initialChainKey
        var hash = WGCrypto.hash(isHybrid ? hybridInitialHash : initialHash, localKey.publicKey)

        hash = WGCrypto.hash(hash, peerEphemeral)
        ck = WGCrypto.kdf1(ck, peerEphemeral)

        let (ck1, key1) = WGCrypto.kdf2(ck, try localKey.sharedSecret(with: peerEphemeral))
        ck = ck1

        let peerKEM: MLKEM768.PublicKey?
        let peerStatic: Data
        if let encryptedKEM {
            let kemBytes = try WGCrypto.aeadOpen(key: key1, counter: 0, ciphertextAndTag: encryptedKEM, aad: hash)
            guard kemBytes.count == WGConstants.kemEncapsulationKeySize else {
                throw WGError.handshakeRejected("解密对端 ML-KEM 公钥长度非法")
            }
            peerKEM = try MLKEM768.PublicKey(rawRepresentation: kemBytes)
            hash = WGCrypto.hash(hash, encryptedKEM)

            peerStatic = try WGCrypto.aeadOpen(key: key1, counter: 1, ciphertextAndTag: encryptedStatic, aad: hash)
        } else {
            peerKEM = nil
            peerStatic = try WGCrypto.aeadOpen(key: key1, counter: 0, ciphertextAndTag: encryptedStatic, aad: hash)
        }
        guard peerStatic.count == 32 else {
            throw WGError.handshakeRejected("解密对端公钥长度非法")
        }
        hash = WGCrypto.hash(hash, encryptedStatic)

        let (ck2, key2) = WGCrypto.kdf2(ck, try localKey.sharedSecret(with: peerStatic))
        ck = ck2
        let ts = try WGCrypto.aeadOpen(key: key2, counter: 0, ciphertextAndTag: encryptedTimestamp, aad: hash)
        guard ts.count == 12 else {
            throw WGError.handshakeRejected("解密时间戳长度非法")
        }
        hash = WGCrypto.hash(hash, encryptedTimestamp)

        return ParsedInitiation(
            senderIndex: senderIndex,
            peerStaticPublicKey: peerStatic,
            peerEphemeralPublicKey: peerEphemeral,
            hasKEM: isHybrid,
            isRetry: (message.readLE32(at: 0) & WGConstants.handshakeRetryMask) != 0,
            peerKEM: peerKEM,
            timestamp: ts,
            chainingKey: ck,
            hash: hash
        )
    }

    /// 构造 Handshake Response（标准 Type 2 为 92 字节；混合后量子 ML-KEM-768 为 1196 字节）并生成 Responder 会话密钥。
    static func createResponse(
        from initiation: ParsedInitiation,
        localIndex: UInt32,
        presharedKey: Data,
        cookieGen: WGCookieGenerator,
        isRetry: Bool = false
    ) throws -> (Data, WGKeypair) {
        let psk = presharedKey.count == 32 ? presharedKey : WGCrypto.zeroKey
        let ephemeral = WGCrypto.KeyPair.generate()
        let ephPub = ephemeral.publicKey

        var hash = WGCrypto.hash(initiation.hash, ephPub)
        var ck = WGCrypto.kdf1(initiation.chainingKey, ephPub)
        let ssEE = try ephemeral.sharedSecret(with: initiation.peerEphemeralPublicKey)

        let encryptedKEMCT: Data?
        if initiation.hasKEM {
            guard let remoteKEM = initiation.peerKEM else {
                throw WGError.handshakeRejected("混合握手缺少对端 ML-KEM 公钥")
            }
            let (ckKEM, kemKey) = WGCrypto.kdf2(ck, ssEE)
            ck = ckKEM
            let enc = try remoteKEM.encapsulate()
            let encCT = try WGCrypto.aeadSeal(key: kemKey, counter: 0, plaintext: enc.encapsulated, aad: hash)
            hash = WGCrypto.hash(hash, encCT)
            let kemSS = enc.sharedSecret.withUnsafeBytes { Data($0) }
            ck = WGCrypto.kdf1(ck, kemSS)
            encryptedKEMCT = encCT
        } else {
            ck = WGCrypto.kdf1(ck, ssEE)
            encryptedKEMCT = nil
        }

        ck = WGCrypto.kdf1(ck, try ephemeral.sharedSecret(with: initiation.peerStaticPublicKey))

        let (ckNext, tau, key) = WGCrypto.kdf3(ck, psk)
        ck = ckNext
        hash = WGCrypto.hash(hash, tau)
        let encryptedNothing = try WGCrypto.aeadSeal(key: key, counter: 0, plaintext: Data(), aad: hash)

        var msg = Data(capacity: initiation.hasKEM ? WGConstants.hybridResponseSize : WGConstants.responseSize)
        // 与 initiation 同一门控：仅 hybrid 且为重传时置 bit31（上游 putTypeField）。
        let typeField = WGConstants.msgResponse
            | (isRetry && initiation.hasKEM ? WGConstants.handshakeRetryMask : 0)
        msg.appendLE32(typeField)
        msg.appendLE32(localIndex)
        msg.appendLE32(initiation.senderIndex)
        msg.append(ephPub)
        if let encryptedKEMCT {
            msg.append(encryptedKEMCT)
        }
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
            isInitiator: false,
            isHybrid: initiation.hasKEM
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
        let isHybrid = (message.count == WGConstants.hybridResponseSize)
        guard (message.count == WGConstants.responseSize || isHybrid),
              (message.readLE32(at: 0) & WGConstants.messageTypeMask) == WGConstants.msgResponse else {
            throw WGError.malformedPacket("非法 Handshake Response")
        }
        guard isHybrid == state.isHybrid, isHybrid == (state.localKEM != nil) else {
            throw WGError.handshakeRejected("Response 握手模式与预期不匹配")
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
        var off = base + 44
        let encryptedKEMCT: Data?
        if isHybrid {
            let kemEnd = off + WGConstants.kemCiphertextSize + WGCrypto.aeadTagSize
            encryptedKEMCT = Data(message[off..<kemEnd])
            off = kemEnd
        } else {
            encryptedKEMCT = nil
        }
        let encryptedNothing = Data(message[off..<(off + 16)])
        let psk = presharedKey.count == 32 ? presharedKey : WGCrypto.zeroKey

        var hash = WGCrypto.hash(state.hash, peerEphemeral)
        var ck = WGCrypto.kdf1(state.chainingKey, peerEphemeral)
        let ssEE = try state.ephemeral.sharedSecret(with: peerEphemeral)

        if let encryptedKEMCT, let localKEM = state.localKEM {
            let (ckKEM, kemKey) = WGCrypto.kdf2(ck, ssEE)
            ck = ckKEM
            let ct = try WGCrypto.aeadOpen(key: kemKey, counter: 0, ciphertextAndTag: encryptedKEMCT, aad: hash)
            guard ct.count == WGConstants.kemCiphertextSize else {
                throw WGError.handshakeRejected("解密 ML-KEM 密文长度非法")
            }
            hash = WGCrypto.hash(hash, encryptedKEMCT)
            let kemSS = try localKEM.decapsulate(ct).withUnsafeBytes { Data($0) }
            ck = WGCrypto.kdf1(ck, kemSS)
        } else {
            ck = WGCrypto.kdf1(ck, ssEE)
        }

        ck = WGCrypto.kdf1(ck, try localKey.sharedSecret(with: peerEphemeral))

        let (ckNext, tau, key) = WGCrypto.kdf3(ck, psk)
        ck = ckNext
        hash = WGCrypto.hash(hash, tau)
        _ = try WGCrypto.aeadOpen(key: key, counter: 0, ciphertextAndTag: encryptedNothing, aad: hash)

        let (t1, t2) = WGCrypto.kdf2(ck, Data())
        // Initiator: send = t1, receive = t2
        return WGKeypair(
            localIndex: state.localIndex,
            remoteIndex: remoteIndex,
            sendKey: t1,
            receiveKey: t2,
            isInitiator: true,
            isHybrid: isHybrid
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
