import CryptoKit
import Foundation

/// EasyTier `wg://` 传输的 WireGuard（Noise IK）实现。
///
/// 官方 `easytier/src/tunnel/wireguard.rs` 用 `boringtun-easytier 0.6.1`：
///   - 协议：`Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s`，psk 为空（全 0）；
///   - 双方静态密钥来自 `generate_digest_from_str(network_name, network_secret)`
///     —— **两端的 my/peer 密钥是同一对**（`WgConfig::new_from_network_identity`），
///     所以握手里的 `encrypted_static` 解出来就是自己的公钥；
///   - 握手包 148/92 字节，`mac1` 是 keyed BLAKE2s-128（key =
///     `BLAKE2s("mac1----" || peer_static_public)`），`mac2` 未限速时为全 0；
///   - 数据包 type=4，`receiver_index u32 LE | counter u64 LE | ChaChaPoly 密文`，
///     nonce = `0u32 | counter u64 LE`；boringtun 不补 16 字节对齐（注释里明确
///     说 spec 要求但实际不需要），这里保持一致。
///
/// 本文件只做协议状态机（握手 + 传输 + 计时器）；WireGuard 数据报里承载的
/// EasyTier ZCPacket / 假 IPv4 头在 `ETWGTunnel.swift`。

/// 一对 WireGuard 静态密钥。官方内部模式两端密钥相同，peer 公钥就是自己的公钥。
struct ETWGKeys {
    let local: ETWGKeyPair
    let peerPublicKey: Data

    static func fromNetworkIdentity(name: String, secret: String) -> ETWGKeys {
        let keyBytes = ETNetworkSecrets.digest(networkName: name, networkSecret: secret)
        let pair = ETWGKeyPair(privateKeyBytes: keyBytes)
        return ETWGKeys(local: pair, peerPublicKey: pair.publicKey)
    }
}

/// 已完成的握手状态（发起方等待 response 时保存）。
struct ETWGOutboundHandshake {
    var chainingKey: Data
    var hash: Data
    var ephemeral: ETWGKeyPair
    var localIndex: UInt32
    var startedAt: Date
}

/// 一组已建立会话的收发密钥与重放窗口。
final class ETWGTransportSession {
    let localIndex: UInt32
    let remoteIndex: UInt32
    let sendingKey: SymmetricKey
    let receivingKey: SymmetricKey
    let createdAt: Date
    private var sendingCounter: UInt64 = 0
    private var replay = ETWGReplayWindow()

    init(
        localIndex: UInt32,
        remoteIndex: UInt32,
        sendingKey: Data,
        receivingKey: Data,
        createdAt: Date = Date()
    ) {
        self.localIndex = localIndex
        self.remoteIndex = remoteIndex
        self.sendingKey = SymmetricKey(data: sendingKey)
        self.receivingKey = SymmetricKey(data: receivingKey)
        self.createdAt = createdAt
    }

    /// 封装一个明文 IP 包。返回完整 UDP 载荷。
    func formatData(_ plaintext: Data) throws -> Data {
        let counter = sendingCounter
        sendingCounter &+= 1
        var nonceBytes = [UInt8](repeating: 0, count: 12)
        for index in 0..<8 {
            nonceBytes[4 + index] = UInt8((counter >> (8 * UInt64(index))) & 0xFF)
        }
        let nonce = try ChaChaPoly.Nonce(data: Data(nonceBytes))
        let box = try ChaChaPoly.seal(
            plaintext,
            using: sendingKey,
            nonce: nonce,
            authenticating: Data()
        )
        var datagram = Data()
        datagram.etAppendLE32(4)
        datagram.etAppendLE32(remoteIndex)
        datagram.etAppendLE64(counter)
        datagram.append(box.ciphertext)
        datagram.append(box.tag)
        return datagram
    }

    /// 解封装一个 transport 数据包。返回 nil 表示 keepalive（空载荷）。
    func openData(_ datagram: Data) throws -> Data? {
        guard datagram.count >= 16 + 16 else {
            throw ETWireError.malformedPacket("WireGuard 数据包过短：\(datagram.count)")
        }
        let receiver = datagram.etReadLE32(at: 4)
        guard receiver == localIndex else {
            throw ETWireError.malformedPacket(
                "WireGuard receiver index 不匹配：\(receiver) != \(localIndex)")
        }
        let counter = datagram.etReadLE64(at: 8)
        let body = datagram.subdata(in: datagram.startIndex + 16..<datagram.endIndex)
        var nonceBytes = [UInt8](repeating: 0, count: 12)
        for index in 0..<8 {
            nonceBytes[4 + index] = UInt8((counter >> (8 * UInt64(index))) & 0xFF)
        }
        let nonce = try ChaChaPoly.Nonce(data: Data(nonceBytes))
        let tagStart = body.count - 16
        let box = try ChaChaPoly.SealedBox(
            nonce: nonce,
            ciphertext: body.subdata(in: 0..<tagStart),
            tag: body.subdata(in: tagStart..<body.count)
        )
        let plaintext: Data
        do {
            plaintext = try ChaChaPoly.open(box, using: receivingKey, authenticating: Data())
        } catch {
            throw ETWireError.malformedPacket("WireGuard 解密失败")
        }
        // 先解密再记重放位，避免伪造包污染窗口。
        guard replay.accept(counter) else {
            throw ETWireError.malformedPacket("WireGuard 重放包：counter=\(counter)")
        }
        return plaintext.isEmpty ? nil : plaintext
    }
}

/// WireGuard 接收侧 64 位滑动窗口（boringtun 用 1024 位；这里窗口小但语义相同）。
struct ETWGReplayWindow {
    private var next: UInt64 = 0
    private var bits: UInt64 = 0

    mutating func accept(_ counter: UInt64) -> Bool {
        if counter >= next {
            let shift = counter - next
            bits = shift >= 64 ? 0 : bits << shift
            bits |= 1
            next = counter &+ 1
            return true
        }
        let distance = next - 1 - counter
        if distance >= 64 {
            return false
        }
        let mask: UInt64 = 1 << distance
        if bits & mask != 0 {
            return false
        }
        bits |= mask
        return true
    }
}

// MARK: - 握手

enum ETWGHandshake {
    static let initiationSize = 148
    static let responseSize = 92

    private static let construction = Data("Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s".utf8)
    private static let identifier = Data("WireGuard v1 zx2c4 Jason@zx2c4.com".utf8)
    private static let mac1Label = Data("mac1----".utf8)
    private static let zeroPSK = Data(repeating: 0, count: 32)

    /// 构造 handshake initiation（type 1）。
    static func initiation(
        keys: ETWGKeys,
        localIndex: UInt32
    ) throws -> (Data, ETWGOutboundHandshake) {
        var chainingKey = ETBLAKE2s.hash(construction)
        var hash = ETBLAKE2s.hash(parts: [chainingKey, identifier])
        hash = ETBLAKE2s.hash(parts: [hash, keys.peerPublicKey])

        let ephemeral = ETWGKeyPair.generate()
        let ephemeralPublic = ephemeral.publicKey

        chainingKey = kdf1(chainingKey, ephemeralPublic)
        hash = ETBLAKE2s.hash(parts: [hash, ephemeralPublic])

        var (chain, key) = kdf2(
            chainingKey,
            try ephemeral.sharedSecret(with: keys.peerPublicKey)
        )
        chainingKey = chain
        let encryptedStatic = try aeadSeal(key: key, plaintext: keys.local.publicKey, aad: hash)
        hash = ETBLAKE2s.hash(parts: [hash, encryptedStatic])

        (chain, key) = kdf2(
            chainingKey,
            try keys.local.sharedSecret(with: keys.peerPublicKey)
        )
        chainingKey = chain
        let timestamp = tai64n()
        let encryptedTimestamp = try aeadSeal(key: key, plaintext: timestamp, aad: hash)
        hash = ETBLAKE2s.hash(parts: [hash, encryptedTimestamp])

        var message = Data()
        message.etAppendLE32(1)
        message.etAppendLE32(localIndex)
        message.append(ephemeralPublic)
        message.append(encryptedStatic)
        message.append(encryptedTimestamp)
        appendMACs(&message, keys: keys)

        let state = ETWGOutboundHandshake(
            chainingKey: chainingKey,
            hash: hash,
            ephemeral: ephemeral,
            localIndex: localIndex,
            startedAt: Date()
        )
        return (message, state)
    }

    /// 处理对端 initiation，返回 response 与 responder 侧会话密钥。
    static func respond(
        to message: Data,
        keys: ETWGKeys,
        localIndex: UInt32
    ) throws -> (Data, ETWGTransportSession, Data) {
        guard message.count == initiationSize,
              message.etReadLE32(at: 0) == 1 else {
            throw ETWireError.malformedPacket("不是 WireGuard handshake initiation")
        }
        try verifyMAC1(message, keys: keys)

        var chainingKey = ETBLAKE2s.hash(construction)
        var hash = ETBLAKE2s.hash(parts: [chainingKey, identifier])
        hash = ETBLAKE2s.hash(parts: [hash, keys.local.publicKey])

        let peerIndex = message.etReadLE32(at: 4)
        let peerEphemeral = message.subdata(in: 8..<40)
        let encryptedStatic = message.subdata(in: 40..<88)
        let encryptedTimestamp = message.subdata(in: 88..<116)

        hash = ETBLAKE2s.hash(parts: [hash, peerEphemeral])
        chainingKey = kdf1(chainingKey, peerEphemeral)
        var (chain, key) = kdf2(
            chainingKey,
            try keys.local.sharedSecret(with: peerEphemeral)
        )
        chainingKey = chain
        let peerStatic = try aeadOpen(key: key, ciphertext: encryptedStatic, aad: hash)
        guard peerStatic == keys.peerPublicKey else {
            throw ETWireError.handshakeRejected("WireGuard 静态公钥不匹配")
        }
        hash = ETBLAKE2s.hash(parts: [hash, encryptedStatic])

        (chain, key) = kdf2(
            chainingKey,
            try keys.local.sharedSecret(with: keys.peerPublicKey)
        )
        chainingKey = chain
        let timestamp = try aeadOpen(key: key, ciphertext: encryptedTimestamp, aad: hash)
        guard timestamp.count == 12 else {
            throw ETWireError.malformedPacket("WireGuard 时间戳长度错误")
        }
        hash = ETBLAKE2s.hash(parts: [hash, encryptedTimestamp])

        let ephemeral = ETWGKeyPair.generate()
        let ephemeralPublic = ephemeral.publicKey
        hash = ETBLAKE2s.hash(parts: [hash, ephemeralPublic])
        chainingKey = kdf1(chainingKey, ephemeralPublic)
        chainingKey = kdf1(chainingKey, try ephemeral.sharedSecret(with: peerEphemeral))
        chainingKey = kdf1(chainingKey, try ephemeral.sharedSecret(with: peerStatic))

        let temp = ETBLAKE2s.hmac(key: chainingKey, data: zeroPSK)
        chainingKey = ETBLAKE2s.hmac(key: temp, data: Data([0x01]))
        let temp2 = ETBLAKE2s.hmac(key: temp, data: chainingKey + Data([0x02]))
        let key2 = ETBLAKE2s.hmac(key: temp, data: temp2 + Data([0x03]))
        hash = ETBLAKE2s.hash(parts: [hash, temp2])
        let encryptedNothing = try aeadSeal(key: key2, plaintext: Data(), aad: hash)

        var response = Data()
        response.etAppendLE32(2)
        response.etAppendLE32(localIndex)
        response.etAppendLE32(peerIndex)
        response.append(ephemeralPublic)
        response.append(encryptedNothing)
        appendMACs(&response, keys: keys)

        let (sendingKey, receivingKey) = transportKeys(chainingKey)
        let session = ETWGTransportSession(
            localIndex: localIndex,
            remoteIndex: peerIndex,
            // responder 的发送键 = initiator 的接收键（boringtun temp3）。
            sendingKey: receivingKey,
            receivingKey: sendingKey
        )
        return (response, session, timestamp)
    }

    /// 处理 handshake response，返回 initiator 侧会话密钥。
    static func complete(
        response: Data,
        keys: ETWGKeys,
        state: ETWGOutboundHandshake
    ) throws -> ETWGTransportSession {
        guard response.count == responseSize,
              response.etReadLE32(at: 0) == 2 else {
            throw ETWireError.malformedPacket("不是 WireGuard handshake response")
        }
        try verifyMAC1(response, keys: keys)
        guard response.etReadLE32(at: 8) == state.localIndex else {
            throw ETWireError.malformedPacket("WireGuard response receiver index 不匹配")
        }

        let peerIndex = response.etReadLE32(at: 4)
        let peerEphemeral = response.subdata(in: 12..<44)
        let encryptedNothing = response.subdata(in: 44..<60)

        var hash = ETBLAKE2s.hash(parts: [state.hash, peerEphemeral])
        var chainingKey = kdf1(state.chainingKey, peerEphemeral)
        chainingKey = kdf1(chainingKey, try state.ephemeral.sharedSecret(with: peerEphemeral))
        chainingKey = kdf1(chainingKey, try keys.local.sharedSecret(with: peerEphemeral))

        let temp = ETBLAKE2s.hmac(key: chainingKey, data: zeroPSK)
        chainingKey = ETBLAKE2s.hmac(key: temp, data: Data([0x01]))
        let temp2 = ETBLAKE2s.hmac(key: temp, data: chainingKey + Data([0x02]))
        let key2 = ETBLAKE2s.hmac(key: temp, data: temp2 + Data([0x03]))
        hash = ETBLAKE2s.hash(parts: [hash, temp2])
        _ = try aeadOpen(key: key2, ciphertext: encryptedNothing, aad: hash)

        let (sendingKey, receivingKey) = transportKeys(chainingKey)
        return ETWGTransportSession(
            localIndex: state.localIndex,
            remoteIndex: peerIndex,
            sendingKey: sendingKey,
            receivingKey: receivingKey
        )
    }

    // MARK: - 原语

    private static func transportKeys(_ chainingKey: Data) -> (Data, Data) {
        let temp1 = ETBLAKE2s.hmac(key: chainingKey, data: Data())
        let sending = ETBLAKE2s.hmac(key: temp1, data: Data([0x01]))
        let receiving = ETBLAKE2s.hmac(key: temp1, data: sending + Data([0x02]))
        return (sending, receiving)
    }

    private static func kdf1(_ chainingKey: Data, _ input: Data) -> Data {
        ETBLAKE2s.hmac(
            key: ETBLAKE2s.hmac(key: chainingKey, data: input),
            data: Data([0x01])
        )
    }

    private static func kdf2(_ chainingKey: Data, _ input: Data) -> (Data, Data) {
        let temp = ETBLAKE2s.hmac(key: chainingKey, data: input)
        let out1 = ETBLAKE2s.hmac(key: temp, data: Data([0x01]))
        let out2 = ETBLAKE2s.hmac(key: temp, data: out1 + Data([0x02]))
        return (out1, out2)
    }

    private static func aeadSeal(key: Data, plaintext: Data, aad: Data) throws -> Data {
        let nonce = try ChaChaPoly.Nonce(data: Data(repeating: 0, count: 12))
        let box = try ChaChaPoly.seal(
            plaintext,
            using: SymmetricKey(data: key),
            nonce: nonce,
            authenticating: aad
        )
        var output = box.ciphertext
        output.append(box.tag)
        return output
    }

    private static func aeadOpen(key: Data, ciphertext: Data, aad: Data) throws -> Data {
        guard ciphertext.count >= 16 else {
            throw ETWireError.malformedPacket("WireGuard AEAD 载荷过短")
        }
        let tagStart = ciphertext.count - 16
        let nonce = try ChaChaPoly.Nonce(data: Data(repeating: 0, count: 12))
        let box = try ChaChaPoly.SealedBox(
            nonce: nonce,
            ciphertext: ciphertext.subdata(in: 0..<tagStart),
            tag: ciphertext.subdata(in: tagStart..<ciphertext.count)
        )
        do {
            return try ChaChaPoly.open(box, using: SymmetricKey(data: key), authenticating: aad)
        } catch {
            throw ETWireError.handshakeRejected("WireGuard 握手 AEAD 校验失败")
        }
    }

    /// `mac1 = MAC(BLAKE2s("mac1----" || peer_static_public), msg[..mac1])`。
    private static func appendMACs(_ message: inout Data, keys: ETWGKeys) {
        let mac1Key = ETBLAKE2s.hash(parts: [mac1Label, keys.peerPublicKey])
        let mac1 = ETBLAKE2s.keyedMAC16(key: mac1Key, message)
        message.append(mac1)
        message.append(Data(repeating: 0, count: 16))
    }

    private static func verifyMAC1(_ message: Data, keys: ETWGKeys) throws {
        guard message.count >= 32 else {
            throw ETWireError.malformedPacket("WireGuard 握手包过短")
        }
        let mac1Key = ETBLAKE2s.hash(parts: [mac1Label, keys.peerPublicKey])
        let expected = ETBLAKE2s.keyedMAC16(
            key: mac1Key,
            message.subdata(in: 0..<(message.count - 32))
        )
        let actual = message.subdata(in: message.count - 32..<(message.count - 16))
        guard constantTimeEquals(expected, actual) else {
            throw ETWireError.handshakeRejected("WireGuard mac1 校验失败")
        }
    }

    private static func constantTimeEquals(_ lhs: Data, _ rhs: Data) -> Bool {
        guard lhs.count == rhs.count else { return false }
        var difference: UInt8 = 0
        for index in 0..<lhs.count {
            difference |= lhs[lhs.startIndex + index] ^ rhs[rhs.startIndex + index]
        }
        return difference == 0
    }

    /// WireGuard 的 TAI64N 时间戳：8 字节秒（TAI 偏移）+ 4 字节纳秒，全大端。
    static func tai64n(_ date: Date = Date()) -> Data {
        let seconds = date.timeIntervalSince1970
        let whole = UInt64(seconds.rounded(.down))
        let nanos = UInt32(((seconds - Double(whole)) * 1_000_000_000).rounded(.down))
        let tai = whole &+ 0x4000_0000_0000_000A
        var output = Data()
        for shift in stride(from: 56, through: 0, by: -8) {
            output.append(UInt8((tai >> UInt64(shift)) & 0xFF))
        }
        for shift in stride(from: 24, through: 0, by: -8) {
            output.append(UInt8((UInt32(nanos) >> UInt32(shift)) & 0xFF))
        }
        return output
    }
}

// MARK: - 会话状态机

/// 一个对端地址上的 WireGuard 状态机：握手重试、会话轮换、计时器与队列。
final class ETWGSession: @unchecked Sendable {
    enum Output {
        case network(Data)
        case tunnel(Data)
    }

    /// 官方 `MAX_PACKET`（WireGuard 数据报上限）与队列深度。
    static let maximumDatagramSize = 2048
    private static let maximumQueuedPackets = 256

    private let keys: ETWGKeys
    private let log: (String) -> Void
    private let lock = NSLock()

    private var localIndexSeed = UInt32.random(in: 1...UInt32.max)
    private var outbound: ETWGOutboundHandshake?
    private var sessions: [UInt32: ETWGTransportSession] = [:]
    private var currentIndex: UInt32?
    private var queued: [Data] = []
    private var lastHandshakeTimestamp: Data?
    private var establishedAt: Date?
    private var lastPacketSentAt = Date.distantPast
    private var lastPacketReceivedAt = Date.distantPast
    private var lastDataSentAt = Date.distantPast
    private var lastDataReceivedAt = Date.distantPast
    private var isInitiator = false
    private var closed = false

    init(keys: ETWGKeys, log: @escaping (String) -> Void) {
        self.keys = keys
        self.log = log
    }

    var isEstablished: Bool {
        lock.lock()
        defer { lock.unlock() }
        return currentIndex != nil
    }

    func close() {
        lock.lock()
        closed = true
        queued.removeAll()
        sessions.removeAll()
        currentIndex = nil
        lock.unlock()
    }

    /// 主动发起握手。已有握手在途时返回 nil。
    func startHandshake() -> Data? {
        lock.lock()
        defer { lock.unlock() }
        return startHandshakeLocked()
    }

    /// 发送一个明文 IP 包（封进 WireGuard transport 数据报）。
    func encapsulate(_ ipPacket: Data) -> [Data] {
        lock.lock()
        defer { lock.unlock() }
        guard !closed else { return [] }
        if let session = currentSessionLocked() {
            do {
                let datagram = try session.formatData(ipPacket)
                let now = Date()
                lastPacketSentAt = now
                lastDataSentAt = now
                return [datagram]
            } catch {
                log("wg 封装失败：\(error.localizedDescription)")
                return []
            }
        }
        if queued.count < Self.maximumQueuedPackets {
            queued.append(ipPacket)
        }
        if let initiation = startHandshakeLocked() {
            return [initiation]
        }
        return []
    }

    /// 处理一个 UDP 数据报。返回需要发回对端的数据报与被解出的 IP 包。
    func receive(_ datagram: Data) -> [Output] {
        lock.lock()
        defer { lock.unlock() }
        guard !closed else { return [] }
        guard datagram.count >= 4 else { return [] }

        switch datagram.etReadLE32(at: 0) {
        case 1:
            return handleInitiationLocked(datagram)
        case 2:
            return handleResponseLocked(datagram)
        case 4:
            return handleDataLocked(datagram)
        default:
            // cookie reply（type 3）只在 handshake 限速时出现；EasyTier 的
            // 点对点场景不会触发，直接忽略。
            return []
        }
    }

    /// 官方 routine_task：每 250ms 调一次，重试握手 / 保活 / 轮换会话。
    func updateTimers(now: Date = Date()) -> [Data] {
        lock.lock()
        defer { lock.unlock() }
        guard !closed else { return [] }

        if let handshake = outbound {
            // REKEY_TIMEOUT：5 秒没收到 response 就换新 index 重发。
            if now.timeIntervalSince(handshake.startedAt) >= 5 {
                outbound = nil
                if let initiation = startHandshakeLocked(now: now) {
                    return [initiation]
                }
            }
            return []
        }

        guard let establishedAt, let session = currentSessionLocked() else {
            return []
        }

        if now.timeIntervalSince(establishedAt) >= 180 {
            log("wg 会话超过 180 秒，丢弃并重新握手")
            sessions.removeValue(forKey: session.localIndex)
            currentIndex = nil
            self.establishedAt = nil
            return startHandshakeLocked(now: now).map { [$0] } ?? []
        }

        // 发起方在 REKEY_AFTER_TIME 后若还在发数据就换新会话。
        if isInitiator, now.timeIntervalSince(establishedAt) >= 120,
           lastDataSentAt > establishedAt {
            return startHandshakeLocked(now: now).map { [$0] } ?? []
        }

        // 发过数据但 15 秒没收到任何包：重新握手（等价 boringtun 的
        // KEEPALIVE + REKEY_TIMEOUT 规则）。
        if lastDataSentAt > lastPacketReceivedAt,
           now.timeIntervalSince(lastPacketReceivedAt) >= 15 {
            return startHandshakeLocked(now: now).map { [$0] } ?? []
        }

        // 收到过数据但 10 秒没回包：发一个空 transport 包当保活。
        if lastDataReceivedAt > lastPacketSentAt,
           now.timeIntervalSince(lastPacketSentAt) >= 10 {
            do {
                let keepalive = try session.formatData(Data())
                lastPacketSentAt = now
                return [keepalive]
            } catch {
                log("wg 保活发送失败：\(error.localizedDescription)")
            }
        }
        return []
    }

    // MARK: - 内部

    private func nextLocalIndexLocked() -> UInt32 {
        localIndexSeed &+= 0x0101_0101
        if localIndexSeed == 0 { localIndexSeed = 1 }
        return localIndexSeed
    }

    private func startHandshakeLocked(now: Date = Date()) -> Data? {
        guard !closed, outbound == nil else { return nil }
        let localIndex = nextLocalIndexLocked()
        do {
            let (message, state) = try ETWGHandshake.initiation(
                keys: keys,
                localIndex: localIndex
            )
            outbound = state
            lastPacketSentAt = now
            log("wg 发送 handshake initiation index=\(localIndex)")
            return message
        } catch {
            log("wg 握手发起失败：\(error.localizedDescription)")
            return nil
        }
    }

    private func handleInitiationLocked(_ datagram: Data) -> [Output] {
        let localIndex = nextLocalIndexLocked()
        do {
            let (response, session, timestamp) = try ETWGHandshake.respond(
                to: datagram,
                keys: keys,
                localIndex: localIndex
            )
            // TAI64N 是大端 12 字节，字典序即时间序。
            if let previous = lastHandshakeTimestamp,
               !previous.lexicographicallyPrecedes(timestamp) {
                log("wg 拒绝重放的 handshake initiation")
                return []
            }
            lastHandshakeTimestamp = timestamp
            lastPacketReceivedAt = Date()
            storeSessionLocked(session, initiator: false)
            var outputs: [Output] = [.network(response)]
            for packet in drainQueuedLocked() {
                if let data = try? session.formatData(packet) {
                    lastDataSentAt = Date()
                    lastPacketSentAt = lastDataSentAt
                    outputs.append(.network(data))
                }
            }
            return outputs
        } catch {
            // 监听侧会收到任意 UDP 包，握手失败只记日志不关闭会话。
            log("wg 处理 initiation 失败：\(error.localizedDescription)")
            return []
        }
    }

    private func handleResponseLocked(_ datagram: Data) -> [Output] {
        guard let handshake = outbound else { return [] }
        do {
            let session = try ETWGHandshake.complete(
                response: datagram,
                keys: keys,
                state: handshake
            )
            outbound = nil
            lastPacketReceivedAt = Date()
            storeSessionLocked(session, initiator: true)
            var outputs: [Output] = []
            // 官方收到 response 后立刻回一个 keepalive，告诉 responder 密钥已生效。
            if let keepalive = try? session.formatData(Data()) {
                lastPacketSentAt = Date()
                outputs.append(.network(keepalive))
            }
            for packet in drainQueuedLocked() {
                if let data = try? session.formatData(packet) {
                    lastDataSentAt = Date()
                    lastPacketSentAt = lastDataSentAt
                    outputs.append(.network(data))
                }
            }
            log("wg 握手完成 index=\(session.localIndex)->\(session.remoteIndex)")
            return outputs
        } catch {
            log("wg 处理 response 失败：\(error.localizedDescription)")
            return []
        }
    }

    private func handleDataLocked(_ datagram: Data) -> [Output] {
        guard datagram.count >= 16 else { return [] }
        let receiver = datagram.etReadLE32(at: 4)
        guard let session = sessions[receiver] else {
            // 会话可能刚被轮换掉：静默丢弃，交给计时器重握手。
            return []
        }
        do {
            let plaintext = try session.openData(datagram)
            let now = Date()
            lastPacketReceivedAt = now
            guard let plaintext else { return [] }
            lastDataReceivedAt = now
            return [.tunnel(plaintext)]
        } catch {
            log("wg 数据包解密失败：\(error.localizedDescription)")
            return []
        }
    }

    private func storeSessionLocked(_ session: ETWGTransportSession, initiator: Bool) {
        sessions[session.localIndex] = session
        currentIndex = session.localIndex
        establishedAt = Date()
        isInitiator = initiator
        // 最多保留最近 8 个会话（boringtun N_SESSIONS），旧的轮换掉。
        while sessions.count > 8 {
            let oldest = sessions.values.min { $0.createdAt < $1.createdAt }
            if let oldest, oldest.localIndex != session.localIndex {
                sessions.removeValue(forKey: oldest.localIndex)
            } else {
                break
            }
        }
    }

    private func currentSessionLocked() -> ETWGTransportSession? {
        guard let currentIndex else { return nil }
        return sessions[currentIndex]
    }

    private func drainQueuedLocked() -> [Data] {
        let packets = queued
        queued.removeAll()
        return packets
    }
}
