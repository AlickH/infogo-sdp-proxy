import Foundation
import CryptoKit
import Network

enum MieruError: LocalizedError {
    case message(String)
    case eof

    var errorDescription: String? {
        switch self {
        case .message(let s): return "mieru: \(s)"
        case .eof: return "mieru: connection closed"
        }
    }
}

// MARK: - 密码学

enum MieruCrypto {
    static func sha256(_ data: Data) -> Data { Data(SHA256.hash(data: data)) }

    static func pbkdf2SHA256(password: Data, salt: Data, iterations: Int, keyLen: Int) -> Data {
        let key = SymmetricKey(data: password)
        let blockCount = (keyLen + 31) / 32
        var out = Data()
        for block in 1...blockCount {
            var counter = Data()
            var be = UInt32(block).bigEndian
            withUnsafeBytes(of: &be) { counter.append(contentsOf: $0) }
            var u = Data(HMAC<SHA256>.authenticationCode(for: salt + counter, using: key))
            var t = u
            if iterations > 1 {
                for _ in 1..<iterations {
                    u = Data(HMAC<SHA256>.authenticationCode(for: u, using: key))
                    for i in 0..<t.count { t[i] ^= u[i] }
                }
            }
            out.append(t)
        }
        return out.prefix(keyLen)
    }

    /// XChaCha20 = HChaCha20(key, nonce[0..16]) + ChaCha20-Poly1305(00 00 00 00 || nonce[16..24])
    /// 纯寄存器/栈上 HChaCha20，消除 state/kb/nb/out 4 次堆数组分配。
    @inline(__always)
    private static func hchaCha20Words(key: UnsafePointer<UInt8>,
                                       nonce16: UnsafePointer<UInt8>)
        -> (UInt32, UInt32, UInt32, UInt32, UInt32, UInt32, UInt32, UInt32) {
        @inline(__always)
        func le32(_ p: UnsafePointer<UInt8>, _ off: Int) -> UInt32 {
            UInt32(p[off]) | (UInt32(p[off + 1]) << 8)
                | (UInt32(p[off + 2]) << 16) | (UInt32(p[off + 3]) << 24)
        }
        @inline(__always)
        func rotl(_ x: UInt32, _ n: UInt32) -> UInt32 { (x << n) | (x >> (32 - n)) }
        @inline(__always)
        func qr(_ a: inout UInt32, _ b: inout UInt32, _ c: inout UInt32, _ d: inout UInt32) {
            a &+= b; d ^= a; d = rotl(d, 16)
            c &+= d; b ^= c; b = rotl(b, 12)
            a &+= b; d ^= a; d = rotl(d, 8)
            c &+= d; b ^= c; b = rotl(b, 7)
        }
        var x0: UInt32 = 0x6170_7865
        var x1: UInt32 = 0x3320_646e
        var x2: UInt32 = 0x7962_2d32
        var x3: UInt32 = 0x6b20_6574
        var x4 = le32(key, 0);   var x5 = le32(key, 4)
        var x6 = le32(key, 8);   var x7 = le32(key, 12)
        var x8 = le32(key, 16);  var x9 = le32(key, 20)
        var x10 = le32(key, 24); var x11 = le32(key, 28)
        var x12 = le32(nonce16, 0);  var x13 = le32(nonce16, 4)
        var x14 = le32(nonce16, 8);  var x15 = le32(nonce16, 12)
        for _ in 0..<10 {
            qr(&x0, &x4, &x8, &x12);  qr(&x1, &x5, &x9, &x13)
            qr(&x2, &x6, &x10, &x14); qr(&x3, &x7, &x11, &x15)
            qr(&x0, &x5, &x10, &x15); qr(&x1, &x6, &x11, &x12)
            qr(&x2, &x7, &x8, &x13);  qr(&x3, &x4, &x9, &x14)
        }
        return (x0.littleEndian, x1.littleEndian, x2.littleEndian, x3.littleEndian,
                x12.littleEndian, x13.littleEndian, x14.littleEndian, x15.littleEndian)
    }

    static func hchaCha20(key: Data, nonce: Data) -> Data {
        key.withUnsafeBytes { kRaw in
            nonce.withUnsafeBytes { nRaw in
                var words = hchaCha20Words(
                    key: kRaw.baseAddress!.assumingMemoryBound(to: UInt8.self),
                    nonce16: nRaw.baseAddress!.assumingMemoryBound(to: UInt8.self))
                return withUnsafeBytes(of: &words) { Data($0) }
            }
        }
    }

    static func hchaCha20Key(key: Data, noncePrefix16: UnsafePointer<UInt8>) -> SymmetricKey {
        key.withUnsafeBytes { kRaw in
            var words = hchaCha20Words(
                key: kRaw.baseAddress!.assumingMemoryBound(to: UInt8.self),
                nonce16: noncePrefix16)
            return withUnsafeBytes(of: &words) { SymmetricKey(data: $0) }
        }
    }

    static func xSealInto<D: DataProtocol>(subkey: SymmetricKey,
                                           nonceTail8: UnsafePointer<UInt8>,
                                           plaintext: D,
                                           into out: inout Data) {
        var n12: (UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
                  UInt8, UInt8, UInt8, UInt8, UInt8, UInt8) = (
            0, 0, 0, 0,
            nonceTail8[0], nonceTail8[1], nonceTail8[2], nonceTail8[3],
            nonceTail8[4], nonceTail8[5], nonceTail8[6], nonceTail8[7]
        )
        do {
            let box = try withUnsafeBytes(of: &n12) { raw in
                try ChaChaPoly.seal(plaintext, using: subkey,
                                    nonce: try ChaChaPoly.Nonce(data: raw))
            }
            out.append(box.ciphertext)
            out.append(box.tag)
        } catch {
            fatalError("mieru XChaCha20 seal failed: \(error)")
        }
    }

    static func xOpen(subkey: SymmetricKey,
                      nonceTail8: UnsafePointer<UInt8>,
                      ciphertext: Data) -> Data? {
        guard ciphertext.count >= 16 else { return nil }
        let split = ciphertext.endIndex - 16
        let body = ciphertext[ciphertext.startIndex..<split]
        let tag = ciphertext[split..<ciphertext.endIndex]
        var n12: (UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
                  UInt8, UInt8, UInt8, UInt8, UInt8, UInt8) = (
            0, 0, 0, 0,
            nonceTail8[0], nonceTail8[1], nonceTail8[2], nonceTail8[3],
            nonceTail8[4], nonceTail8[5], nonceTail8[6], nonceTail8[7]
        )
        return withUnsafeBytes(of: &n12) { raw -> Data? in
            guard let nonce = try? ChaChaPoly.Nonce(data: raw),
                  let box = try? ChaChaPoly.SealedBox(nonce: nonce, ciphertext: body, tag: tag) else {
                return nil
            }
            return try? ChaChaPoly.open(box, using: subkey)
        }
    }

    static func xSeal(key: Data, nonce24: Data, plaintext: Data) -> Data {
        var out = Data(capacity: plaintext.count + 16)
        nonce24.withUnsafeBytes { nRaw in
            let nPtr = nRaw.baseAddress!.assumingMemoryBound(to: UInt8.self)
            let subkey = hchaCha20Key(key: key, noncePrefix16: nPtr)
            xSealInto(subkey: subkey, nonceTail8: nPtr.advanced(by: 16), plaintext: plaintext, into: &out)
        }
        return out
    }

    static func xOpen(key: Data, nonce24: Data, ciphertext: Data) -> Data? {
        guard nonce24.count >= 24 else { return nil }
        return nonce24.withUnsafeBytes { nRaw in
            let nPtr = nRaw.baseAddress!.assumingMemoryBound(to: UInt8.self)
            let subkey = hchaCha20Key(key: key, noncePrefix16: nPtr)
            return xOpen(subkey: subkey, nonceTail8: nPtr.advanced(by: 16), ciphertext: ciphertext)
        }
    }
}

/// mieru 的有状态 XChaCha20-Poly1305：首次收发带 24 字节 nonce，
/// 之后 nonce 按大端 +1，不再出现在线上。
/// 缓存 `nonce[0..<16]` 派生的 HChaCha20 子密钥（仅当后 8 字节溢出回绕时刷新），
/// 消除每帧重复执行 HChaCha20 与 SymmetricKey 分配。
struct MieruCipher {
    let key: Data
    let userName: Data
    private var nonce: [UInt8]?
    private var cachedSubkey: SymmetricKey?

    init(key: Data, userName: String) {
        self.key = key
        self.userName = Data(userName.utf8)
    }

    private mutating func ensureSubkey(for n: [UInt8], prefixChanged: Bool) -> SymmetricKey {
        if !prefixChanged, let existing = cachedSubkey { return existing }
        let subkey = n.withUnsafeBufferPointer { buf in
            MieruCrypto.hchaCha20Key(key: key, noncePrefix16: buf.baseAddress!)
        }
        cachedSubkey = subkey
        return subkey
    }

    mutating func encryptInto<D: DataProtocol>(_ plaintext: D, into out: inout Data) {
        if nonce == nil {
            var n = mieruRandomBytes(24)
            mieruApplyUserHint(&n, userName: userName)
            nonce = n
            out.append(contentsOf: n)
            let subkey = ensureSubkey(for: n, prefixChanged: true)
            n.withUnsafeBufferPointer { buf in
                MieruCrypto.xSealInto(subkey: subkey, nonceTail8: buf.baseAddress!.advanced(by: 16),
                                      plaintext: plaintext, into: &out)
            }
            return
        }
        let carryIntoPrefix = mieruIncrementNonce(&nonce!)
        let n = nonce!
        let subkey = ensureSubkey(for: n, prefixChanged: carryIntoPrefix)
        n.withUnsafeBufferPointer { buf in
            MieruCrypto.xSealInto(subkey: subkey, nonceTail8: buf.baseAddress!.advanced(by: 16),
                                  plaintext: plaintext, into: &out)
        }
    }

    mutating func encrypt(_ plaintext: Data) -> Data {
        var out = Data(capacity: (nonce == nil ? 24 : 0) + plaintext.count + 16)
        encryptInto(plaintext, into: &out)
        return out
    }

    mutating func decrypt(_ ciphertext: Data) -> Data? {
        if nonce == nil {
            guard ciphertext.count >= 24 + 16 else { return nil }
            let n = [UInt8](ciphertext.prefix(24))
            nonce = n
            let subkey = ensureSubkey(for: n, prefixChanged: true)
            let bodyStart = ciphertext.startIndex + 24
            return n.withUnsafeBufferPointer { buf in
                MieruCrypto.xOpen(subkey: subkey, nonceTail8: buf.baseAddress!.advanced(by: 16),
                                  ciphertext: ciphertext[bodyStart..<ciphertext.endIndex])
            }
        }
        let carryIntoPrefix = mieruIncrementNonce(&nonce!)
        let n = nonce!
        let subkey = ensureSubkey(for: n, prefixChanged: carryIntoPrefix)
        return n.withUnsafeBufferPointer { buf in
            MieruCrypto.xOpen(subkey: subkey, nonceTail8: buf.baseAddress!.advanced(by: 16),
                              ciphertext: ciphertext)
        }
    }
}

func mieruApplyUserHint(_ nonce: inout [UInt8], userName: Data) {
    guard !userName.isEmpty else { return }
    var input = Data(userName)
    input.append(contentsOf: nonce.prefix(16))
    let digest = MieruCrypto.sha256(input)
    nonce[(nonce.count - 4)..<nonce.count] = Array(digest.prefix(4))[...]
}

@discardableResult
private func mieruIncrementNonce(_ nonce: inout [UInt8]) -> Bool {
    var i = nonce.count - 1
    while i >= 0 {
        nonce[i] = nonce[i] &+ 1
        if nonce[i] != 0 { return i < 16 }
        i -= 1
    }
    return true
}

func mieruRandomBytes(_ n: Int) -> [UInt8] {
    var rng = SystemRandomNumberGenerator()
    var out: [UInt8] = []
    for _ in 0..<n { out.append(UInt8.random(in: .min ... .max, using: &rng)) }
    return out
}

// MARK: - 元数据 / 分段

enum MieruProtocol {
    static let openSessionRequest: UInt8 = 2
    static let openSessionResponse: UInt8 = 3
    static let closeSessionRequest: UInt8 = 4
    static let closeSessionResponse: UInt8 = 5
    static let dataClientToServer: UInt8 = 6
    static let dataServerToClient: UInt8 = 7
    static let ackClientToServer: UInt8 = 8
    static let ackServerToClient: UInt8 = 9
    static let dataClientToServerLowEntropy: UInt8 = 10
    static let dataServerToClientLowEntropy: UInt8 = 11

    static func isSession(_ p: UInt8) -> Bool { p >= 2 && p <= 5 }
    static func isDataAck(_ p: UInt8) -> Bool { p >= 6 && p <= 11 }
    static func isAck(_ p: UInt8) -> Bool { p == 8 || p == 9 }
    static func isLowEntropy(_ p: UInt8) -> Bool { p == 10 || p == 11 }
}

struct MieruMetadata {
    var data = [UInt8](repeating: 0, count: 32)

    static func session(protocol p: UInt8, sessionID: UInt32, seq: UInt32,
                        status: UInt8 = 0, payloadLen: UInt16, suffixLen: UInt8) -> MieruMetadata {
        var m = MieruMetadata()
        m.data[0] = p
        bePut(&m.data, 2, UInt32(Date().timeIntervalSince1970 / 60))
        bePut(&m.data, 6, sessionID)
        bePut(&m.data, 10, seq)
        m.data[14] = status
        bePut(&m.data, 15, payloadLen)
        m.data[17] = suffixLen
        return m
    }

    static func data(protocol p: UInt8, sessionID: UInt32, seq: UInt32,
                     unAckSeq: UInt32, windowSize: UInt16, fragment: UInt8,
                     prefixLen: UInt8, payloadLen: UInt16,
                     suffixLen: UInt8, lowEntropyMode: UInt8 = 0,
                     lowEntropyMask: UInt32 = 0, extractedPayloadLen: UInt16 = 0,
                     lowEntropyRotation: UInt8 = 0) -> MieruMetadata {
        var m = MieruMetadata()
        m.data[0] = p
        m.data[1] = lowEntropyMode
        bePut(&m.data, 2, UInt32(Date().timeIntervalSince1970 / 60))
        bePut(&m.data, 6, sessionID)
        bePut(&m.data, 10, seq)
        bePut(&m.data, 14, unAckSeq)
        bePut(&m.data, 18, windowSize)
        m.data[20] = fragment
        m.data[21] = prefixLen
        bePut(&m.data, 22, payloadLen)
        m.data[24] = suffixLen
        bePut(&m.data, 25, lowEntropyMask)
        bePut(&m.data, 29, extractedPayloadLen)
        m.data[31] = lowEntropyRotation
        return m
    }

    var protocolType: UInt8 { data[0] }
    var sessionID: UInt32 { beGet(m: data, 6) }
    var seq: UInt32 { beGet(m: data, 10) }
    var status: UInt8 { data[14] }
    var payloadLen: UInt16 { UInt16(data[15]) << 8 | UInt16(data[16]) }
    var sessionSuffixLen: UInt8 { data[17] }
    var unAckSeq: UInt32 { beGet(m: data, 14) }
    var windowSize: UInt16 { UInt16(data[18]) << 8 | UInt16(data[19]) }
    var prefixLen: UInt8 { data[21] }
    var suffixLen: UInt8 { data[24] }
    var dataPayloadLen: UInt16 { UInt16(data[22]) << 8 | UInt16(data[23]) }
    var lowEntropyMode: UInt8 { data[1] }
    var lowEntropyMask: UInt32 { beGet(m: data, 25) }
    var extractedPayloadLen: UInt16 { UInt16(data[29]) << 8 | UInt16(data[30]) }
    var lowEntropyRotation: UInt8 { data[31] }
}

private func bePut<T: FixedWidthInteger>(_ m: inout [UInt8], _ off: Int, _ v: T) {
    var be = v.bigEndian
    withUnsafeBytes(of: &be) { raw in
        for (i, b) in raw.enumerated() { m[off + i] = b }
    }
}

private func beGet<T: FixedWidthInteger>(m: [UInt8], _ off: Int) -> T {
    var v: T = 0
    withUnsafeMutableBytes(of: &v) { raw in
        for i in 0..<MemoryLayout<T>.size { raw[i] = m[off + i] }
    }
    return T(bigEndian: v)
}

// MARK: - 会话

/// 承载 SOCKS5 命令的 mieru 会话：TCP 传输（`MieruSession`）与 UDP 传输
/// （`MieruPacketSession`）对上层暴露同一组「按字节读写 + 半关闭」操作。
protocol MieruAppSession: AnyObject, Sendable {
    func writeApp(_ data: Data) throws
    func readApp(max: Int) throws -> Data?
    func finishSend() throws
    func cancel()
}

enum MieruTransport: String {
    case tcp = "TCP"
    case udp = "UDP"
}

struct MieruClientConfig {
    var server: String
    var port: UInt16
    var username: String
    var password: String
    var trafficPattern: MieruTrafficPattern? = nil
    var transport: MieruTransport = .tcp
    /// UDP 传输下每个数据报的目标 MTU（默认 1400，与官方客户端一致）。
    var mtu: Int = 1400
}

fileprivate struct MieruSegment {
    var protocolType: UInt8
    var sessionID: UInt32
    var seq: UInt32
    var status: UInt8
    var payload: Data
}

final class MieruSession: MieruAppSession, @unchecked Sendable {
    let tcp: ByteTCP
    private var sendCipher: MieruCipher
    private var recvCipher: MieruCipher
    let sessionID: UInt32
    /// traffic-pattern 显式启用 low-entropy 时，上行数据段按该模式编码。
    let lowEntropy: MieruLowEntropy.Config?
    /// 发送侧填充上限（prefix = middle，suffix = end）。
    private let maxMiddlePaddingLen: Int
    private let maxEndPaddingLen: Int
    /// 供自检断言最近一次写出的填充长度。
    private(set) var lastWrittenPadding: (prefix: Int, suffix: Int) = (0, 0)
    private let sendLock = NSLock()
    private var sendSeq: UInt32
    private var closed = false
    private var recvStarted = false
    fileprivate(set) var readBuffer = Data()
    private var readBufferOffset = 0

    init(tcp: ByteTCP, key: Data, username: String, sessionID: UInt32,
         trafficPattern: MieruTrafficPattern? = nil) {
        self.tcp = tcp
        self.sendCipher = MieruCipher(key: key, userName: username)
        self.recvCipher = MieruCipher(key: key, userName: username)
        self.sessionID = sessionID
        self.lowEntropy = trafficPattern?.lowEntropy
        self.maxMiddlePaddingLen = trafficPattern?.maxMiddlePaddingLen ?? 0
        self.maxEndPaddingLen = trafficPattern?.maxEndPaddingLen ?? 0
        self.sendSeq = 1
    }

    func writeApp(_ data: Data) throws {
        guard !data.isEmpty else { return }
        sendLock.lock()
        defer { sendLock.unlock() }
        var offset = 0
        // low-entropy 会放大载荷（mode 32 翻倍），chunk 取 16KB 保证编码后 < 65535。
        let maxChunk = lowEntropy == nil ? 32 * 1024 : 16 * 1024
        let segs = (data.count + maxChunk - 1) / maxChunk
        var batch = Data()
        batch.reserveCapacity(data.count + segs * 80)
        while offset < data.count {
            let n = min(maxChunk, data.count - offset)
            let start = data.startIndex + offset
            let chunk = Data(data[start..<(start + n)])
            offset += n
            // prefix/suffix 填充由 traffic-pattern 的 padding 上限决定；不加密，
            // 对端按 metadata 的长度字段跳过。
            let prefix = MieruTrafficPattern.makePadding(maxLen: maxMiddlePaddingLen)
            let suffix = MieruTrafficPattern.makePadding(maxLen: maxEndPaddingLen)
            lastWrittenPadding = (prefix.count, suffix.count)
            if let lowEntropy {
                // metadata 与 payload 是两次独立的 AEAD，顺序必须与线上一致：
                // 先加密 metadata（nonce 在前），再加密 payload。
                let mask = MieruLowEntropy.randomHalfMask(lowEntropy.mode)
                let encodedLen = MieruLowEntropy.encodedLength(for: n, mode: lowEntropy.mode)
                let meta = MieruMetadata.data(
                    protocol: MieruProtocol.dataClientToServerLowEntropy,
                    sessionID: sessionID, seq: sendSeq, unAckSeq: 0, windowSize: 256,
                    fragment: 0, prefixLen: UInt8(prefix.count), payloadLen: UInt16(encodedLen),
                    suffixLen: UInt8(suffix.count),
                    lowEntropyMode: lowEntropy.mode.rawValue, lowEntropyMask: mask,
                    extractedPayloadLen: UInt16(n), lowEntropyRotation: lowEntropy.rotation)
                sendSeq &+= 1
                batch.append(sendCipher.encrypt(Data(meta.data)))
                batch.append(contentsOf: prefix)
                let sealed = sendCipher.encrypt(chunk)
                let body = sealed.prefix(n)
                let tag = sealed.suffix(16)
                let encoded = MieruLowEntropy.encode([UInt8](body), mode: lowEntropy.mode,
                                                     halfMask: mask, rotation: lowEntropy.rotation)
                batch.append(contentsOf: encoded)
                batch.append(tag)
                batch.append(contentsOf: suffix)
            } else {
                let meta = MieruMetadata.data(protocol: MieruProtocol.dataClientToServer,
                                              sessionID: sessionID, seq: sendSeq,
                                              unAckSeq: 0, windowSize: 256, fragment: 0,
                                              prefixLen: UInt8(prefix.count),
                                              payloadLen: UInt16(n),
                                              suffixLen: UInt8(suffix.count))
                sendSeq &+= 1
                sendCipher.encryptInto(meta.data, into: &batch)
                if !prefix.isEmpty { batch.append(contentsOf: prefix) }
                sendCipher.encryptInto(data[start..<(start + n)], into: &batch)
                if !suffix.isEmpty { batch.append(contentsOf: suffix) }
            }
        }
        try tcp.send(batch)
    }

    private func consumeReadBuffer(max: Int) -> Data {
        let avail = readBuffer.count - readBufferOffset
        let n = min(max, avail)
        if readBufferOffset == 0 && n == readBuffer.count {
            let whole = readBuffer
            readBuffer = Data()
            return whole
        }
        let start = readBuffer.startIndex + readBufferOffset
        let out = Data(readBuffer[start..<(start + n)])
        readBufferOffset += n
        if readBufferOffset == readBuffer.count {
            readBuffer = Data()
            readBufferOffset = 0
        } else if readBufferOffset >= 65536 && readBufferOffset * 2 >= readBuffer.count {
            readBuffer.removeFirst(readBufferOffset)
            readBufferOffset = 0
        }
        return out
    }

    func readApp(max: Int) throws -> Data? {
        if readBuffer.count > readBufferOffset {
            return consumeReadBuffer(max: max)
        }
        while true {
            let seg = try readSegment()
            switch seg.protocolType {
            case MieruProtocol.dataServerToClient, MieruProtocol.dataServerToClientLowEntropy:
                if !seg.payload.isEmpty {
                    if readBufferOffset == readBuffer.count {
                        readBuffer = seg.payload
                        readBufferOffset = 0
                    } else {
                        readBuffer.append(seg.payload)
                    }
                    return consumeReadBuffer(max: max)
                }
            case MieruProtocol.closeSessionRequest:
                try sendCloseResponse(seq: seg.seq)
                closed = true
                return nil
            case MieruProtocol.closeSessionResponse:
                closed = true
                return nil
            case MieruProtocol.ackServerToClient:
                continue
            default:
                continue
            }
        }
    }

    func finishSend() throws {
        // 半关闭不发双向销毁会话的 closeSessionRequest（遵循 C-2；cancel() 才发关闭）。
    }

    private func sendCloseResponse(seq: UInt32) throws {
        sendLock.lock()
        defer { sendLock.unlock() }
        let meta = MieruMetadata.session(protocol: MieruProtocol.closeSessionResponse,
                                         sessionID: sessionID, seq: sendSeq,
                                         payloadLen: 0, suffixLen: 0)
        sendSeq &+= 1
        try tcp.send(sendCipher.encrypt(Data(meta.data)))
    }

    private func readSegment() throws -> MieruSegment {
        let hasNonce = !recvStarted
        if hasNonce { recvStarted = true }
        let metaLen = 32 + 16 + (hasNonce ? 24 : 0)
        let encryptedMeta = try tcp.readExactly(metaLen)
        guard let metaPlain = recvCipher.decrypt(encryptedMeta), metaPlain.count == 32 else {
            throw MieruError.message("metadata decrypt failed")
        }
        var meta = MieruMetadata()
        meta.data = [UInt8](metaPlain)
        var payload = Data()
        if MieruProtocol.isSession(meta.protocolType) {
            let payloadLen = Int(meta.payloadLen)
            if payloadLen > 0 {
                let cipherText = try tcp.readExactly(payloadLen + 16)
                guard let plain = recvCipher.decrypt(cipherText) else {
                    throw MieruError.message("payload decrypt failed")
                }
                payload = plain
            }
            let suffix = Int(meta.sessionSuffixLen)
            if suffix > 0 { _ = try tcp.readExactly(suffix) }
        } else if MieruProtocol.isDataAck(meta.protocolType) {
            let prefix = Int(meta.prefixLen)
            if prefix > 0 { _ = try tcp.readExactly(prefix) }
            let payloadLen = Int(meta.dataPayloadLen)
            if payloadLen > 0 {
                let cipherText = try tcp.readExactly(payloadLen + 16)
                if MieruProtocol.isLowEntropy(meta.protocolType) {
                    guard let mode = MieruLowEntropy.Mode(rawValue: meta.lowEntropyMode) else {
                        throw MieruError.message("unknown low entropy mode \(meta.lowEntropyMode)")
                    }
                    let extractedLen = Int(meta.extractedPayloadLen)
                    guard let body = MieruLowEntropy.decode([UInt8](cipherText.prefix(payloadLen)),
                                                            extractedLen: extractedLen, mode: mode,
                                                            halfMask: meta.lowEntropyMask,
                                                            rotation: meta.lowEntropyRotation) else {
                        throw MieruError.message("low entropy payload decode failed")
                    }
                    var reconstructed = Data(body)
                    reconstructed.append(cipherText.suffix(16))
                    guard let plain = recvCipher.decrypt(reconstructed) else {
                        throw MieruError.message("payload decrypt failed")
                    }
                    payload = plain
                } else {
                    guard let plain = recvCipher.decrypt(cipherText) else {
                        throw MieruError.message("payload decrypt failed")
                    }
                    payload = plain
                }
            }
            let suffix = Int(meta.suffixLen)
            if suffix > 0 { _ = try tcp.readExactly(suffix) }
        } else {
            throw MieruError.message("unknown metadata protocol \(meta.protocolType)")
        }
        return MieruSegment(protocolType: meta.protocolType, sessionID: meta.sessionID,
                            seq: meta.seq, status: meta.status, payload: payload)
    }

    func sendOpenSession(request: Data) throws {
        sendLock.lock()
        defer { sendLock.unlock() }
        let meta = MieruMetadata.session(protocol: MieruProtocol.openSessionRequest,
                                         sessionID: sessionID, seq: 0,
                                         payloadLen: UInt16(request.count), suffixLen: 0)
        var out = sendCipher.encrypt(Data(meta.data))
        out.append(sendCipher.encrypt(request))
        try tcp.send(out)
    }

    func cancel() {
        sendLock.lock()
        if !closed {
            closed = true
            let meta = MieruMetadata.session(protocol: MieruProtocol.closeSessionRequest,
                                             sessionID: sessionID, seq: sendSeq,
                                             payloadLen: 0, suffixLen: 0)
            sendSeq &+= 1
            try? tcp.send(sendCipher.encrypt(Data(meta.data)))
        }
        sendLock.unlock()
        tcp.cancel()
    }

    fileprivate func readHandshakeSegment() throws -> MieruSegment { try readSegment() }
}

enum MieruClient {
    /// SOCKS5 CONNECT：一条 mieru 会话承载一条 TCP 流（TCP 传输）。
    static func connect(_ cfg: MieruClientConfig, targetHost: String,
                        targetPort: UInt16, timeout: TimeInterval = 15) throws -> MieruSession {
        guard cfg.transport == .tcp else {
            throw MieruError.message("transport=\(cfg.transport.rawValue) 不支持 TCP 流接口")
        }
        return try open(cfg, command: 1, targetHost: targetHost, targetPort: targetPort,
                        timeout: timeout)
    }

    /// Dialer 入口：按 `transport` 选择 TCP（StreamUnderlay）或 UDP（PacketUnderlay）。
    static func connectApp(_ cfg: MieruClientConfig, targetHost: String,
                           targetPort: UInt16, timeout: TimeInterval = 15) throws -> any MieruAppSession {
        switch cfg.transport {
        case .tcp:
            return try connect(cfg, targetHost: targetHost, targetPort: targetPort,
                               timeout: timeout)
        case .udp:
            return try MieruPacketClient.connect(cfg, command: 1, targetHost: targetHost,
                                                 targetPort: targetPort, timeout: timeout)
        }
    }

    /// SOCKS5 UDP ASSOCIATE：会话内用 packet-over-stream 帧承载 UDP 数据报。
    static func connectUDP(_ cfg: MieruClientConfig, targetHost: String,
                           targetPort: UInt16, timeout: TimeInterval = 15) throws -> any MieruAppSession {
        switch cfg.transport {
        case .tcp:
            return try open(cfg, command: 3, targetHost: targetHost, targetPort: targetPort,
                            timeout: timeout)
        case .udp:
            return try MieruPacketClient.connect(cfg, command: 3, targetHost: targetHost,
                                                 targetPort: targetPort, timeout: timeout)
        }
    }

    private static func open(_ cfg: MieruClientConfig, command: UInt8,
                             targetHost: String, targetPort: UInt16,
                             timeout: TimeInterval) throws -> MieruSession {
        guard !cfg.server.isEmpty, cfg.port > 0 else {
            throw MieruError.message("server/port is required")
        }
        guard !cfg.username.isEmpty, !cfg.password.isEmpty else {
            throw MieruError.message("username/password is required")
        }
        let tcp = try ByteTCP(host: cfg.server, port: cfg.port)
        try tcp.start(timeout: timeout)

        let key = deriveKey(username: cfg.username, password: cfg.password)
        let sessionID = UInt32.random(in: 1..<UInt32.max)
        let session = MieruSession(tcp: tcp, key: key, username: cfg.username,
                                   sessionID: sessionID, trafficPattern: cfg.trafficPattern)

        var request = Data([5, command, 0])
        request.append(try socks5Address(host: targetHost, port: targetPort))

        try session.sendOpenSession(request: request)

        // 读 openSessionResponse + SOCKS5 响应
        var response = Data()
        while true {
            let seg = try session.readHandshakeSegment()
            switch seg.protocolType {
            case MieruProtocol.openSessionResponse:
                if seg.status != 0 {
                    throw MieruError.message("server rejected session (status \(seg.status))")
                }
                if !seg.payload.isEmpty { response.append(seg.payload) }
            case MieruProtocol.dataServerToClient, MieruProtocol.dataServerToClientLowEntropy:
                response.append(seg.payload)
            case MieruProtocol.closeSessionRequest, MieruProtocol.closeSessionResponse:
                throw MieruError.message("server closed the session during handshake")
            case MieruProtocol.ackServerToClient:
                continue
            default:
                continue
            }
            if response.count >= 4 {
                if let len = socks5ResponseLength(response), response.count >= len {
                    guard response[1] == 0 else {
                        throw MieruError.message("server returned socks5 error code \(response[1])")
                    }
                    session.readBuffer = Data(response.dropFirst(len))
                    return session
                }
            }
        }
    }

    static func deriveKey(username: String, password: String) -> Data {
        var hashedInput = Data(password.utf8)
        hashedInput.append(0)
        hashedInput.append(Data(username.utf8))
        let hashedPassword = MieruCrypto.sha256(hashedInput)

        let now = Int64(Date().timeIntervalSince1970)
        let rounded = ((now + 60) / 120) * 120
        var be = UInt64(rounded).bigEndian
        let salt = MieruCrypto.sha256(Data(bytes: &be, count: 8))
        return MieruCrypto.pbkdf2SHA256(password: hashedPassword, salt: salt,
                                        iterations: 64, keyLen: 32)
    }

    static func socks5Address(host: String, port: UInt16) throws -> Data {
        var out = Data()
        if let v4 = mieruIPv4(host) {
            out.append(1); out.append(contentsOf: v4)
        } else if let v6 = mieruIPv6(host) {
            out.append(4); out.append(contentsOf: v6)
        } else {
            let bytes = Array(host.utf8)
            guard bytes.count <= 255 else {
                throw MieruError.message("mieru 域名长度超过 255 字节：\(bytes.count)")
            }
            out.append(3); out.append(UInt8(bytes.count)); out.append(contentsOf: bytes)
        }
        out.append(UInt8(port >> 8)); out.append(UInt8(port & 0xff))
        return out
    }

    static func socks5ResponseLength(_ data: Data) -> Int? {
        guard data.count >= 4 else { return nil }
        switch data[3] {
        case 1: return 10
        case 4: return 22
        case 3:
            guard data.count >= 5 else { return nil }
            return 4 + 1 + Int(data[4]) + 2
        default: return nil
        }
    }

    private static func mieruIPv4(_ s: String) -> [UInt8]? {
        let parts = s.split(separator: ".")
        guard parts.count == 4 else { return nil }
        var out: [UInt8] = []
        for p in parts {
            guard let v = UInt8(p) else { return nil }
            out.append(v)
        }
        return out
    }

    private static func mieruIPv6(_ s: String) -> [UInt8]? {
        var addr = in6_addr()
        guard s.withCString({ inet_pton(AF_INET6, $0, &addr) }) == 1 else { return nil }
        return withUnsafeBytes(of: &addr) { Array($0) }
    }
}


// MARK: - Mieru 原生拨号器

/// Mieru 原生拨号器，支持两种承载（`transport` 配置）：
///
/// - `TCP`（默认）：StreamUnderlay，一条 TCP 连接上顺序读写 mieru segment。
///
///   线上格式（docs/protocol.md）：
///
///       XChaCha20-Poly1305（24 字节 nonce，首次发送带在线上，之后大端 +1）
///       segment = [nonce] | AEAD(32 字节 metadata) | [prefix padding] |
///                 [AEAD(payload)] | suffix padding
///
/// - `UDP`：PacketUnderlay，每个 UDP 数据报一个 segment（见
///   `MieruPacketUnderlay.swift`），可靠传输在 mieru session 层用 seq/ACK/重传实现。
///
/// 密钥 = PBKDF2-SHA256(SHA256(password||0||username), SHA256(BE64(rounded 2min)),
/// 64 次, 32 字节)。
///
/// `traffic-pattern` 在 TCP 传输下支持 padding 与 low-entropy；UDP 传输只支持
/// padding（low-entropy 组合在配置阶段明确拒绝）。
/// multiplexing 由每条目标连接一条 session 实现，行为等价。
final class MieruDialer: ProxyDialer, @unchecked Sendable {
    static var types: [String] { ["mieru"] }

    private let clientConfig: MieruClientConfig?
    private let portRange: ClosedRange<UInt16>?
    private let configError: String?

    init(name: String, config: [String: String],
         maps: [String: [String: String]] = [:]) {
        let server = (config["server"] ?? "").trimmingCharacters(in: .whitespaces)
        let username = (config["username"] ?? "").trimmingCharacters(in: .whitespaces)
        let password = config["password"] ?? ""
        let transportText = (config["transport"] ?? "TCP")
            .trimmingCharacters(in: .whitespaces).lowercased()
        let trafficPattern = (config["traffic-pattern"] ?? "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let mtuText = (config["mtu"] ?? "").trimmingCharacters(in: .whitespaces)
        let fixedPort = UInt16(config["port"] ?? "")
        let range = MieruDialer.parsePortRange(config["port-range"] ?? "")

        var transport = MieruTransport.tcp
        var parsedPattern: MieruTrafficPattern?
        var mtu = 1400
        var chosenPort: UInt16 = 0
        var problems: [String] = []

        if let parsed = MieruDialer.parseTransport(transportText) {
            transport = parsed
        } else {
            problems.append("mieru 只支持 TCP / UDP 传输，收到 \"\(transportText)\"")
        }
        if server.isEmpty { problems.append("mieru 需要 server") }
        if username.isEmpty || password.isEmpty { problems.append("mieru 需要 username 与 password") }
        if !trafficPattern.isEmpty {
            if let pattern = MieruTrafficPattern.parse(trafficPattern) {
                parsedPattern = pattern
            } else {
                problems.append("mieru 的 traffic-pattern 不是合法的 base64 protobuf")
            }
        }
        if let parsedPattern, transport == .udp, parsedPattern.lowEntropy != nil {
            problems.append("mieru UDP 传输不支持 traffic-pattern 的 lowEntropy")
        }
        if !mtuText.isEmpty {
            if let parsed = Int(mtuText), parsed >= 1280, parsed <= 1500 {
                mtu = parsed
            } else {
                problems.append("mieru 的 mtu 必须是 1280...1500 的整数")
            }
        }
        if let fixedPort, fixedPort > 0 {
            chosenPort = fixedPort
        } else if let range {
            chosenPort = UInt16.random(in: range)
        } else {
            problems.append("mieru 需要 port 或 port-range")
        }

        if let error = problems.first {
            configError = error
            clientConfig = nil
            portRange = nil
        } else {
            configError = nil
            clientConfig = MieruClientConfig(
                server: server, port: chosenPort, username: username, password: password,
                trafficPattern: parsedPattern, transport: transport, mtu: mtu)
            portRange = (fixedPort != nil && fixedPort! > 0) ? nil : range
        }
    }

    private static func parseTransport(_ text: String) -> MieruTransport? {
        switch text {
        case "", "tcp": return .tcp
        case "udp": return .udp
        default: return nil
        }
    }

    static func supports(config: [String: String],
                         maps: [String: [String: String]] = [:]) -> Bool {
        let server = (config["server"] ?? "").trimmingCharacters(in: .whitespaces)
        guard !server.isEmpty,
              !(config["username"] ?? "").trimmingCharacters(in: .whitespaces).isEmpty,
              !(config["password"] ?? "").isEmpty else { return false }
        let transportText = (config["transport"] ?? "TCP")
            .trimmingCharacters(in: .whitespaces).lowercased()
        guard let transport = parseTransport(transportText) else { return false }
        let trafficPattern = (config["traffic-pattern"] ?? "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        guard let pattern = trafficPattern.isEmpty
                ? MieruTrafficPattern() : MieruTrafficPattern.parse(trafficPattern) else { return false }
        if transport == .udp && pattern.lowEntropy != nil { return false }
        let mtuText = (config["mtu"] ?? "").trimmingCharacters(in: .whitespaces)
        if !mtuText.isEmpty {
            guard let mtu = Int(mtuText), mtu >= 1280, mtu <= 1500 else { return false }
        }
        if let port = UInt16(config["port"] ?? ""), port > 0 { return true }
        return parsePortRange(config["port-range"] ?? "") != nil
    }

    private static func parsePortRange(_ raw: String) -> ClosedRange<UInt16>? {
        let text = raw.trimmingCharacters(in: .whitespaces)
        guard !text.isEmpty else { return nil }
        let parts = text.split(separator: "-", omittingEmptySubsequences: false)
        if parts.count == 1, let p = UInt16(parts[0]), p > 0 {
            return p...p
        }
        if parts.count == 2,
           let lo = UInt16(parts[0]), let hi = UInt16(parts[1]),
           lo > 0, hi >= lo {
            return lo...hi
        }
        return nil
    }

    func udpTransport(host: String, port: UInt16,
                      queue: DispatchQueue) -> UDPFlowTransport? {
        guard var cfg = clientConfig else { return nil }
        if let portRange {
            cfg.port = UInt16.random(in: portRange)
        }
        return MieruUDPTransport.make(config: cfg, targetHost: host, targetPort: port)
    }

    func connect(host: String, port: UInt16,
                 queue: DispatchQueue,
                 completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        guard var cfg = clientConfig else {
            completion(.failure(DialerError.badConfig(configError ?? "mieru 配置无效")))
            return
        }
        if let portRange {
            cfg.port = UInt16.random(in: portRange)
        }
        Task.detached(priority: .userInitiated) {
            do {
                let session = try MieruClient.connectApp(cfg, targetHost: host, targetPort: port)
                let stream = MieruProxyStream(session: session, queue: queue)
                SDPDialerLog.log("mieru ok \(host):\(port) server=\(cfg.server):\(cfg.port)")
                queue.async { completion(.success(stream)) }
            } catch {
                SDPDialerLog.log("mieru fail \(host):\(port) err=\(error)")
                queue.async {
                    completion(.failure(DialerError.transport("mieru: \(error)")))
                }
            }
        }
    }
}

final class MieruProxyStream: ProxyStream, @unchecked Sendable {
    private let session: any MieruAppSession
    private let queue: DispatchQueue
    private let sendQueue = DispatchQueue(label: "mieru.send")
    private let recvQueue = DispatchQueue(label: "mieru.recv")
    var onFailure: ((Error) -> Void)?

    init(session: any MieruAppSession, queue: DispatchQueue) {
        self.session = session
        self.queue = queue
    }

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        sendQueue.async { [self] in
            do {
                try session.writeApp(data)
                queue.async { completion(nil) }
            } catch {
                queue.async { completion(error) }
            }
        }
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        recvQueue.async { [self] in
            do {
                let data = try session.readApp(max: maximumLength)
                queue.async { completion(data, data == nil, nil) }
            } catch MieruError.eof {
                queue.async { completion(nil, true, nil) }
            } catch {
                let notify = onFailure
                queue.async {
                    completion(nil, true, error)
                    notify?(error)
                }
            }
        }
    }

    func finishSend() {
        sendQueue.async { [self] in
            do { try session.finishSend() } catch {}
        }
    }

    func cancel() {
        session.cancel()
    }
}
