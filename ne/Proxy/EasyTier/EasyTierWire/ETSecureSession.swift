import CryptoKit
import Foundation

/// Secure mode 的数据面会话（官方 `PeerSession` + `SecureDatagramSession`）。
///
/// 与官方 2.6.4 对齐的要点：
///   - 会话 root key 由 Noise 握手 msg2 下发（Create/Sync），或本地生成后下发；
///   - 每个 epoch、每个方向的流量密钥 = HKDF-SHA256(root key, salt=0^32,
///     info="et-traffic" + epoch(大端 u32) + dir(0=A→B,1=B→A))；
///   - 方向由 `sender_peer_id < receiver_peer_id` 决定；
///   - AEAD 尾部 `ciphertext || tag(16) || nonce(12)`，nonce =
///     epoch(大端 u32) || seq(大端 u64)；
///   - 算法名与官方一致：`aes-gcm`（AES-128）、`aes-256-gcm`、`chacha20`；
///   - 重放窗口 256 位；发送侧每 100 万包或 10 分钟换 epoch。

enum ETSecureSessionError: Error, Equatable, LocalizedError {
    case unsupportedAlgorithm(String)
    case malformedCiphertext
    case replayRejected
    case decryptFailed

    var errorDescription: String? {
        switch self {
        case .unsupportedAlgorithm(let name): return "不支持的加密算法 \(name)"
        case .malformedCiphertext: return "secure session 密文过短"
        case .replayRejected: return "secure session 重放被拒绝"
        case .decryptFailed: return "secure session 解密失败"
        }
    }
}

enum ETSecureDirection: Int {
    case aToB = 0
    case bToA = 1

    static func of(sender: UInt32, receiver: UInt32) -> ETSecureDirection {
        sender < receiver ? .aToB : .bToA
    }
}

/// 与官方 `ReplayWindow256` 相同的 256 位滑动窗口。
private struct ETReplayWindow {
    private var maxSequence: UInt64 = 0
    private var bitmap = [UInt8](repeating: 0, count: 32)
    private var valid = false

    private func test(_ index: Int) -> Bool {
        (bitmap[index / 8] >> (index % 8)) & 1 == 1
    }

    private mutating func set(_ index: Int) {
        bitmap[index / 8] |= UInt8(1 << (index % 8))
    }

    private mutating func shiftRight(_ shift: Int) {
        guard shift > 0 else { return }
        if shift >= 256 {
            bitmap = [UInt8](repeating: 0, count: 32)
            return
        }
        let byteShift = shift / 8
        let bitShift = shift % 8
        if byteShift > 0 {
            for index in stride(from: bitmap.count - 1, through: 0, by: -1) {
                bitmap[index] = index >= byteShift ? bitmap[index - byteShift] : 0
            }
        }
        if bitShift > 0 {
            var carry: UInt8 = 0
            for index in 0..<bitmap.count {
                let nextCarry = bitmap[index] >> (8 - bitShift)
                bitmap[index] = (bitmap[index] << bitShift) | carry
                carry = nextCarry
            }
        }
    }

    mutating func accept(_ sequence: UInt64) -> Bool {
        if !valid {
            valid = true
            maxSequence = sequence
            set(0)
            return true
        }
        if sequence > maxSequence {
            shiftRight(Int(sequence - maxSequence))
            maxSequence = sequence
            set(0)
            return true
        }
        let delta = Int(maxSequence - sequence)
        if delta >= 256 || test(delta) {
            return false
        }
        set(delta)
        return true
    }

    func canAccept(_ sequence: UInt64) -> Bool {
        if !valid || sequence > maxSequence {
            return true
        }
        let delta = Int(maxSequence - sequence)
        return delta < 256 && !test(delta)
    }
}

private struct ETReceiveSlot {
    var epoch: UInt32
    var window = ETReplayWindow()
    var lastReceivedAt = Date()
}

final class ETSecureSession {
    private static let rotateAfterPackets: UInt64 = 1_000_000
    private static let rotateAfterSeconds: TimeInterval = 10 * 60
    private static let maxEpochAhead: UInt32 = 3

    private let lock = NSLock()
    private var rootKey: Data
    private(set) var generation: UInt32
    private(set) var sendAlgorithm: String
    private(set) var recvAlgorithm: String

    private var sendEpoch: UInt32
    private var sendSequences: [UInt64] = [0, 0]
    private var sendEpochStartedAt = Date()
    private var sendPacketsInEpoch: UInt64 = 0
    private var receiveSlots: [ETReceiveSlot] = []
    private var _lastActivity = Date()

    var lastActivity: Date {
        lock.lock()
        defer { lock.unlock() }
        return _lastActivity
    }

    func setLastActivityForTesting(_ date: Date) {
        lock.lock()
        _lastActivity = date
        lock.unlock()
    }

    init(
        rootKey: Data,
        generation: UInt32,
        initialEpoch: UInt32,
        sendAlgorithm: String,
        recvAlgorithm: String
    ) {
        self.rootKey = rootKey
        self.generation = generation
        self.sendEpoch = initialEpoch
        self.sendAlgorithm = sendAlgorithm
        self.recvAlgorithm = recvAlgorithm
    }

    static func randomRootKey() -> Data {
        var bytes = [UInt8](repeating: 0, count: 32)
        for index in 0..<bytes.count {
            bytes[index] = UInt8.random(in: 0...255)
        }
        return Data(bytes)
    }

    /// 当前 root key（relay handshake 的 Join/Sync 需要）。
    func currentRootKey() -> Data {
        lock.lock()
        defer { lock.unlock() }
        return rootKey
    }

    /// 官方 `SecureDatagramSession::next_sync_epoch`：send_epoch 与所有接收
    /// slot 的 epoch 最大值再 +1。
    func nextSyncEpoch() -> UInt32 {
        lock.lock()
        defer { lock.unlock() }
        var maxEpoch = sendEpoch
        for slot in receiveSlots {
            maxEpoch = max(maxEpoch, slot.epoch)
        }
        return maxEpoch &+ 1
    }

    /// 官方 `sync_root_key`：换 root key / generation / 起始 epoch，重置发送
    /// 序号。`preserveGrace` 且 root key 未变时保留旧接收窗口（对应官方 5 秒
    /// 的 rx grace）。
    func syncRootKey(
        rootKey: Data,
        generation: UInt32,
        initialEpoch: UInt32,
        preserveGrace: Bool
    ) {
        lock.lock()
        defer { lock.unlock() }
        let sameRootKey = self.rootKey == rootKey
        self.rootKey = rootKey
        self.generation = generation
        sendEpoch = initialEpoch
        sendSequences = [0, 0]
        sendPacketsInEpoch = 0
        sendEpochStartedAt = Date()
        if !(preserveGrace && sameRootKey) {
            receiveSlots.removeAll()
        }
    }

    /// 官方 `check_encrypt_algo_same`。
    func checkAlgorithms(send: String, recv: String) throws {
        lock.lock()
        defer { lock.unlock() }
        guard sendAlgorithm == send, recvAlgorithm == recv else {
            throw ETSecureSessionError.unsupportedAlgorithm("对端算法 \(send)/\(recv) 与本地不一致")
        }
    }

    func encrypt(_ plaintext: Data, sender: UInt32, receiver: UInt32) throws -> Data {
        lock.lock()
        defer { lock.unlock() }
        rotateEpochIfNeeded()
        let direction = ETSecureDirection.of(sender: sender, receiver: receiver)
        let epoch = sendEpoch
        let sequence = sendSequences[direction.rawValue]
        sendSequences[direction.rawValue] = sequence &+ 1
        sendPacketsInEpoch &+= 1

        var nonce = Data()
        nonce.etAppendBE32(epoch)
        nonce.etAppendBE64(sequence)
        let key = trafficKey(epoch: epoch, direction: direction)
        let sealed = try Self.seal(
            algorithm: sendAlgorithm,
            key: key,
            nonce: nonce,
            plaintext: plaintext
        )
        _lastActivity = Date()
        var output = sealed
        output.append(nonce)
        return output
    }

    func decrypt(_ rawCiphertext: Data, sender: UInt32, receiver: UInt32) throws -> Data {
        let ciphertext = Data(rawCiphertext)
        guard ciphertext.count >= 28 else {
            throw ETSecureSessionError.malformedCiphertext
        }
        let direction = ETSecureDirection.of(sender: sender, receiver: receiver)
        let nonceStart = ciphertext.count - 12
        let nonce = ciphertext.subdata(in: nonceStart..<ciphertext.count)
        let epoch = nonce.etReadBE32(at: 0)
        let sequence = nonce.etReadBE64(at: 4)

        lock.lock()
        defer { lock.unlock() }
        guard precheck(epoch: epoch, sequence: sequence, direction: direction) else {
            throw ETSecureSessionError.replayRejected
        }
        let key = trafficKey(epoch: epoch, direction: direction)
        let body = ciphertext.subdata(in: 0..<nonceStart)
        let plaintext = try Self.open(
            algorithm: recvAlgorithm,
            key: key,
            nonce: nonce,
            ciphertext: body
        )
        guard commit(epoch: epoch, sequence: sequence, direction: direction) else {
            throw ETSecureSessionError.replayRejected
        }
        _lastActivity = Date()
        return plaintext
    }

    // MARK: - 密钥与 AEAD

    private func trafficKey(epoch: UInt32, direction: ETSecureDirection) -> Data {
        let prk = ETHMAC.extract(salt: Data(repeating: 0, count: 32), inputKeyMaterial: rootKey)
        var info = Data("et-traffic".utf8)
        info.etAppendBE32(epoch)
        info.append(UInt8(direction.rawValue))
        return ETHMAC.expand(prk: prk, info: info, count: 32)
    }

    private static func seal(
        algorithm: String,
        key: Data,
        nonce: Data,
        plaintext: Data
    ) throws -> Data {
        switch algorithm {
        case "aes-gcm", "aes-128-gcm":
            let symmetric = SymmetricKey(data: key.prefix(16))
            let box = try AES.GCM.seal(
                plaintext,
                using: symmetric,
                nonce: try AES.GCM.Nonce(data: nonce)
            )
            var output = Data(box.ciphertext)
            output.append(box.tag)
            return output
        case "aes-256-gcm":
            let symmetric = SymmetricKey(data: key)
            let box = try AES.GCM.seal(
                plaintext,
                using: symmetric,
                nonce: try AES.GCM.Nonce(data: nonce)
            )
            var output = Data(box.ciphertext)
            output.append(box.tag)
            return output
        case "chacha20", "chacha20-poly1305":
            let symmetric = SymmetricKey(data: key)
            let box = try ChaChaPoly.seal(
                plaintext,
                using: symmetric,
                nonce: try ChaChaPoly.Nonce(data: nonce)
            )
            var output = Data(box.ciphertext)
            output.append(box.tag)
            return output
        default:
            throw ETSecureSessionError.unsupportedAlgorithm(algorithm)
        }
    }

    private static func open(
        algorithm: String,
        key: Data,
        nonce: Data,
        ciphertext: Data
    ) throws -> Data {
        guard ciphertext.count >= 16 else {
            throw ETSecureSessionError.malformedCiphertext
        }
        let tagStart = ciphertext.count - 16
        let body = ciphertext.subdata(in: 0..<tagStart)
        let tag = ciphertext.subdata(in: tagStart..<ciphertext.count)
        do {
            switch algorithm {
            case "aes-gcm", "aes-128-gcm":
                let box = try AES.GCM.SealedBox(
                    nonce: try AES.GCM.Nonce(data: nonce),
                    ciphertext: body,
                    tag: tag
                )
                return try AES.GCM.open(box, using: SymmetricKey(data: key.prefix(16)))
            case "aes-256-gcm":
                let box = try AES.GCM.SealedBox(
                    nonce: try AES.GCM.Nonce(data: nonce),
                    ciphertext: body,
                    tag: tag
                )
                return try AES.GCM.open(box, using: SymmetricKey(data: key))
            case "chacha20", "chacha20-poly1305":
                let box = try ChaChaPoly.SealedBox(
                    nonce: try ChaChaPoly.Nonce(data: nonce),
                    ciphertext: body,
                    tag: tag
                )
                return try ChaChaPoly.open(box, using: SymmetricKey(data: key))
            default:
                throw ETSecureSessionError.unsupportedAlgorithm(algorithm)
            }
        } catch let error as ETSecureSessionError {
            throw error
        } catch {
            throw ETSecureSessionError.decryptFailed
        }
    }

    // MARK: - 重放窗口与 epoch

    private func precheck(epoch: UInt32, sequence: UInt64, direction: ETSecureDirection) -> Bool {
        receiveSlots.removeAll { Date().timeIntervalSince($0.lastReceivedAt) > 30 }
        if let slot = receiveSlots.first(where: { $0.epoch == epoch }) {
            return slot.window.canAccept(sequence)
        }
        // 新 epoch：官方只允许比当前最大 epoch 前进 3。
        var baseline = sendEpoch
        for slot in receiveSlots {
            baseline = max(baseline, slot.epoch)
        }
        if receiveSlots.isEmpty {
            return true
        }
        return epoch <= baseline &+ Self.maxEpochAhead
    }

    private func commit(epoch: UInt32, sequence: UInt64, direction: ETSecureDirection) -> Bool {
        if let index = receiveSlots.firstIndex(where: { $0.epoch == epoch }) {
            let accepted = receiveSlots[index].window.accept(sequence)
            receiveSlots[index].lastReceivedAt = Date()
            return accepted
        }
        var slot = ETReceiveSlot(epoch: epoch)
        guard slot.window.accept(sequence) else { return false }
        receiveSlots.insert(slot, at: 0)
        if receiveSlots.count > 2 {
            receiveSlots.removeLast(receiveSlots.count - 2)
        }
        return true
    }

    private func rotateEpochIfNeeded() {
        guard sendPacketsInEpoch >= Self.rotateAfterPackets
            || Date().timeIntervalSince(sendEpochStartedAt) >= Self.rotateAfterSeconds else {
            return
        }
        sendEpoch &+= 1
        sendSequences = [0, 0]
        sendPacketsInEpoch = 0
        sendEpochStartedAt = Date()
    }
}

extension Data {
    mutating func etAppendBE32(_ value: UInt32) {
        append(UInt8((value >> 24) & 0xFF))
        append(UInt8((value >> 16) & 0xFF))
        append(UInt8((value >> 8) & 0xFF))
        append(UInt8(value & 0xFF))
    }

    mutating func etAppendBE64(_ value: UInt64) {
        for shift in stride(from: 56, through: 0, by: -8) {
            append(UInt8((value >> UInt64(shift)) & 0xFF))
        }
    }

    func etReadBE32(at offset: Int) -> UInt32 {
        let index = startIndex + offset
        return (UInt32(self[index]) << 24)
            | (UInt32(self[index + 1]) << 16)
            | (UInt32(self[index + 2]) << 8)
            | UInt32(self[index + 3])
    }

    func etReadBE64(at offset: Int) -> UInt64 {
        var value: UInt64 = 0
        for index in 0..<8 {
            value = (value << 8) | UInt64(self[startIndex + offset + index])
        }
        return value
    }
}
