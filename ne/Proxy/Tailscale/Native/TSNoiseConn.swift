import CryptoKit
import Foundation

/// Tailscale `ts2021` 控制面 Noise_IK 加密信道（严格对齐 `tailscale.com/control/controlbase`）。
///
/// 协议规范：
/// - 握手：`Noise_IK_25519_ChaChaPoly_BLAKE2s`
/// - Prologue：`"Tailscale Control Protocol v<protocolVersion>"`
/// - Initiation（101B）：`BE16(version) || 0x01 || BE16(96) || e_pub(32) || enc_s(48) || tag(16)`
/// - Response（51B）：`0x02 || BE16(48) || e_pub(32) || tag(16)`
/// - 数据帧：`0x04 || BE16(len) || ChaCha20Poly1305(plaintext, nonce=0x00000000||BE64(counter))`
final class TSNoiseSession: @unchecked Sendable {
    static let protocolName = Data("Noise_IK_25519_ChaChaPoly_BLAKE2s".utf8)
    static let msgTypeInitiation: UInt8 = 1
    static let msgTypeResponse: UInt8 = 2
    static let msgTypeError: UInt8 = 3
    static let msgTypeRecord: UInt8 = 4
    static let maxPlaintextSize = 4096 - 3 - 16 // 4077 bytes

    struct PendingHandshake: Sendable {
        let protocolVersion: UInt16
        let machineKey: WGCrypto.KeyPair
        let ephemeral: WGCrypto.KeyPair
        let controlPublicKey: Data
        let ck: Data
        let hash: Data
    }

    private let txKey: SymmetricKey
    private let rxKey: SymmetricKey
    private let txLock = NSLock()
    private let rxLock = NSLock()
    private var txNonce: UInt64 = 0
    private var rxNonce: UInt64 = 0
    private var rxBuffer = Data()

    init(txKey: Data, rxKey: Data) {
        self.txKey = SymmetricKey(data: txKey)
        self.rxKey = SymmetricKey(data: rxKey)
    }

    // MARK: - 握手（对齐 controlbase/handshake.go）

    /// 生成 101 字节 `X-Tailscale-Handshake` 初始握手载荷。
    static func createInitiation(
        machineKey: WGCrypto.KeyPair,
        controlPublicKey: Data,
        protocolVersion: UInt16
    ) throws -> (initiation101: Data, pending: PendingHandshake) {
        var h = WGCrypto.hash(protocolName)
        var ck = h

        // Prologue: "Tailscale Control Protocol v<version>"
        let prologue = Data("Tailscale Control Protocol v\(protocolVersion)".utf8)
        h = WGCrypto.hash(h, prologue)
        // <- s
        h = WGCrypto.hash(h, controlPublicKey)

        // -> e, es, s, ss
        let ephemeral = WGCrypto.KeyPair.generate()
        let ephPub = ephemeral.publicKey
        h = WGCrypto.hash(h, ephPub)

        let (ck1, k1) = try mixDH(ck: ck, priv: ephemeral, pub: controlPublicKey)
        ck = ck1
        let encMachinePub = try aeadSealZeroNonce(key: k1, plaintext: machineKey.publicKey, aad: h)
        h = WGCrypto.hash(h, encMachinePub)

        let (ck2, k2) = try mixDH(ck: ck, priv: machineKey, pub: controlPublicKey)
        ck = ck2
        let tag = try aeadSealZeroNonce(key: k2, plaintext: Data(), aad: h)
        h = WGCrypto.hash(h, tag)

        var msg = Data(capacity: 101)
        msg.append(UInt8(protocolVersion >> 8))
        msg.append(UInt8(protocolVersion & 0xFF))
        msg.append(msgTypeInitiation)
        msg.append(0x00)
        msg.append(96)
        msg.append(ephPub)        // 32B
        msg.append(encMachinePub) // 48B
        msg.append(tag)           // 16B

        let pending = PendingHandshake(
            protocolVersion: protocolVersion,
            machineKey: machineKey,
            ephemeral: ephemeral,
            controlPublicKey: controlPublicKey,
            ck: ck,
            hash: h
        )
        return (msg, pending)
    }

    /// 消费服务端返回的 51 字节 Response（或 Error 帧），派生出双向加密信道。
    static func completeHandshake(
        responseFrame: Data,
        pending: PendingHandshake
    ) throws -> TSNoiseSession {
        guard responseFrame.count >= 3 else {
            throw WGError.malformedPacket("ts2021 响应帧过短")
        }
        let base = responseFrame.startIndex
        let msgType = responseFrame[base]
        let length = (Int(responseFrame[base + 1]) << 8) | Int(responseFrame[base + 2])
        if msgType == msgTypeError {
            let errBody = responseFrame.count >= 3 + length
                ? String(data: responseFrame[(base + 3)..<(base + 3 + length)], encoding: .utf8) ?? "unknown"
                : "server error"
            throw WGError.handshakeRejected("ts2021 控制面返回错误: \(errBody)")
        }
        guard msgType == msgTypeResponse, length == 48, responseFrame.count >= 51 else {
            throw WGError.malformedPacket("ts2021 非法响应帧 type=\(msgType) len=\(length)")
        }

        let serverEph = Data(responseFrame[(base + 3)..<(base + 35)])
        let tag = Data(responseFrame[(base + 35)..<(base + 51)])

        var h = WGCrypto.hash(pending.hash, serverEph)
        var ck = pending.ck
        // <- e, ee, se
        let (ck1, _) = try mixDH(ck: ck, priv: pending.ephemeral, pub: serverEph)
        ck = ck1
        let (ck2, k2) = try mixDH(ck: ck, priv: pending.machineKey, pub: serverEph)
        ck = ck2
        _ = try aeadOpenZeroNonce(key: k2, ciphertextAndTag: tag, aad: h)
        h = WGCrypto.hash(h, tag)

        // Split: HKDF(BLAKE2s, ikm="", salt=ck) -> (c1=tx, c2=rx)
        let (txKey, rxKey) = hkdfSplit(ck: ck)
        return TSNoiseSession(txKey: txKey, rxKey: rxKey)
    }

    // MARK: - 数据帧加解密（对齐 controlbase/conn.go）

    /// 将明文按 4077B 分片封装为一个或多个 `0x04 || BE16(len) || ciphertext` 帧。
    func sealRecords(_ plaintext: Data) throws -> Data {
        txLock.lock()
        defer { txLock.unlock() }
        var out = Data(capacity: plaintext.count + 32)
        var off = plaintext.startIndex
        if plaintext.isEmpty {
            return out
        }
        while off < plaintext.endIndex {
            let end = min(off + Self.maxPlaintextSize, plaintext.endIndex)
            let chunk = Data(plaintext[off..<end])
            let nonce = makeBENonce(txNonce)
            txNonce &+= 1
            let box = try ChaChaPoly.seal(chunk, using: txKey, nonce: nonce)
            let ctLen = box.ciphertext.count + 16
            out.append(Self.msgTypeRecord)
            out.append(UInt8(ctLen >> 8))
            out.append(UInt8(ctLen & 0xFF))
            out.append(box.ciphertext)
            out.append(box.tag)
            off = end
        }
        return out
    }

    /// 喂入收到的密文字节流，解出所有完整的明文帧拼接返回。
    func feedAndOpenRecords(_ incoming: Data) throws -> Data {
        rxLock.lock()
        defer { rxLock.unlock() }
        rxBuffer.append(incoming)
        var plaintextOut = Data()

        while rxBuffer.count >= 3 {
            let base = rxBuffer.startIndex
            let msgType = rxBuffer[base]
            let length = (Int(rxBuffer[base + 1]) << 8) | Int(rxBuffer[base + 2])
            let total = 3 + length
            guard rxBuffer.count >= total else { break }
            guard msgType == Self.msgTypeRecord, length >= 16 else {
                throw WGError.malformedPacket("ts2021 非法记录帧 type=\(msgType) len=\(length)")
            }
            let ctStart = base + 3
            let tagStart = base + total - 16
            let nonce = makeBENonce(rxNonce)
            rxNonce &+= 1
            let box = try ChaChaPoly.SealedBox(
                nonce: nonce,
                ciphertext: rxBuffer[ctStart..<tagStart],
                tag: rxBuffer[tagStart..<(base + total)]
            )
            let plain = try ChaChaPoly.open(box, using: rxKey)
            plaintextOut.append(plain)
            rxBuffer.removeFirst(total)
        }
        return plaintextOut
    }

    // MARK: - 内部密码原语（对齐 controlbase HKDF-BLAKE2s）

    private static func mixDH(ck: Data, priv: WGCrypto.KeyPair, pub: Data) throws -> (Data, Data) {
        let shared = try priv.sharedSecret(with: pub)
        // HKDF-Extract(salt=ck, ikm=shared) + Expand(info="") -> 64B (32B ck + 32B key)
        let prk = WGCrypto.hmac(key: ck, data: shared)
        let t1 = WGCrypto.hmac(key: prk, data: Data([0x01]))
        var t2In = t1; t2In.append(0x02)
        let t2 = WGCrypto.hmac(key: prk, data: t2In)
        return (t1, t2)
    }

    private static func hkdfSplit(ck: Data) -> (Data, Data) {
        let prk = WGCrypto.hmac(key: ck, data: Data())
        let t1 = WGCrypto.hmac(key: prk, data: Data([0x01]))
        var t2In = t1; t2In.append(0x02)
        let t2 = WGCrypto.hmac(key: prk, data: t2In)
        return (t1, t2)
    }

    private static func aeadSealZeroNonce(key: Data, plaintext: Data, aad: Data) throws -> Data {
        let nonce = try ChaChaPoly.Nonce(data: Data(repeating: 0, count: 12))
        let box = try ChaChaPoly.seal(plaintext, using: SymmetricKey(data: key), nonce: nonce, authenticating: aad)
        var out = Data(capacity: box.ciphertext.count + 16)
        out.append(box.ciphertext)
        out.append(box.tag)
        return out
    }

    private static func aeadOpenZeroNonce(key: Data, ciphertextAndTag: Data, aad: Data) throws -> Data {
        guard ciphertextAndTag.count >= 16 else { throw WGError.malformedPacket("AEAD 密文过短") }
        let nonce = try ChaChaPoly.Nonce(data: Data(repeating: 0, count: 12))
        let split = ciphertextAndTag.endIndex - 16
        let box = try ChaChaPoly.SealedBox(
            nonce: nonce,
            ciphertext: ciphertextAndTag[ciphertextAndTag.startIndex..<split],
            tag: ciphertextAndTag[split..<ciphertextAndTag.endIndex]
        )
        return try ChaChaPoly.open(box, using: SymmetricKey(data: key), authenticating: aad)
    }

    private func makeBENonce(_ n: UInt64) -> ChaChaPoly.Nonce {
        var bytes = [UInt8](repeating: 0, count: 12)
        var be = n.bigEndian
        Swift.withUnsafeBytes(of: &be) { src in
            for i in 0..<8 { bytes[4 + i] = src[i] }
        }
        return try! ChaChaPoly.Nonce(data: bytes)
    }
}
