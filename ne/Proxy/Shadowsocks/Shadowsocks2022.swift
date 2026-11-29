import CryptoKit
import Foundation
import Network

/// Shadowsocks 2022（SIP022）。
///
/// TCP 请求流：
///
///     salt（16/32B）
///     AEAD( 1B type=0 | 8B 时间戳 | 2B 下一个 chunk 的明文长度 )          ← 固定头
///     AEAD( ATYP+地址+端口 | 2B 填充长度 | 填充 )                        ← 变长头
///     [AEAD(2B 长度) + AEAD(载荷)] × N
///
/// 响应流只有固定头（type=1 | 时间戳 | 请求 salt | 2B 长度），它同时充当第一个长度块。
/// 子密钥 = BLAKE3 derive_key("shadowsocks 2022 session subkey", PSK + salt)。
///
/// **与经典 SS 的差别**：PSK 是 base64 的固定长度密钥（不是口令）、多两个头块、
/// 载荷上限 0xFFFF（不是 0x3FFF）、时间戳 ±30 秒内有效。
/// 只做 TCP；经典 SS UDP 走 Shadowsocks2022UDPTransport，不在这一层。
///
/// 多用户（SIP023 EIH）：`password` 支持冒号分隔的 PSK 列表，最后一个是用户 PSK，
/// 前面的是身份 PSK。salt 之后先写若干 16 字节身份头，再走用户 PSK 的 AEAD。
/// 身份头固定用 AES 块加密、密钥长度取本方式的 keyLength：AES-128 方式是
/// AES-128-ECB，AES-256 / ChaCha 方式是 AES-256-ECB（SIP023 只要求「AES block
/// cipher」，不限定方式）。
final class Shadowsocks2022Stream: ProxyStream, @unchecked Sendable {
    private static let context = "shadowsocks 2022 session subkey"
    private static let identityContext = "shadowsocks 2022 identity subkey"
    private static let maxPayload = 0xFFFF
    private static let maxPadding = 900
    private static let timestampTolerance: Int64 = 30

    /// 底层字节流：直连 ss 服务端时是 NWConnectionStream，叠插件时是
    /// simple-obfs / v2ray-plugin / kcptun 等包装后的流。SS2022 只关心
    /// 「有序字节流」，插件层的握手与 SS2022 的 salt/头块顺序是
    /// 客户端先插件握手、再写 SS2022 字节（服务端反向拆）。
    private let transport: ProxyStream
    private let queue: DispatchQueue
    /// 内部状态机队列：send/receive/finishSend/cancel 允许从任意线程调用，
    /// 而 transport 回调在拨号 queue 上（可能是并发队列）。所有状态迁移与
    /// transport 读写统一投递到这里串行执行，保证同一时刻只有一个
    /// transport.receive 在途（否则两个读者会撕开 AEAD 帧）。
    private let work = DispatchQueue(label: "com.sdp.ss.2022.stream")
    private let method: Shadowsocks2022Method
    /// 最后一个是用密钥，前面的都是身份密钥
    private let psks: [Data]
    private let target: [UInt8]
    private let requestSalt: Data

    private var sendKey: SymmetricKey
    private var recvKey: SymmetricKey?
    private var sendNonce = SSNonce()
    private var recvNonce = SSNonce()

    private var inbound = Data()
    private var inboundOffset = 0
    private var rawRx = Data()
    private var rawRxOffset = 0
    private var rawRxEOF = false
    private var eof = false
    private var failure: Error?
    private var pendingReceive: ((Data?, Bool, Error?) -> Void)?
    private var pendingMaximum = 0

    private var reading = false
    private var closed = false
    private var started = false

    private static let highWatermark = 1024 * 1024
    private static let readChunkSize = 256 * 1024

    private var inboundAvailable: Int { inbound.count - inboundOffset }
    private var rawRxAvailable: Int { rawRx.count - rawRxOffset }

    var onFailure: ((Error) -> Void)?

    init(transport: ProxyStream, psks: [Data], method: Shadowsocks2022Method,
         target: [UInt8], queue: DispatchQueue) {
        self.transport = transport
        self.queue = queue
        self.method = method
        self.psks = psks
        self.target = target
        // 请求流自己的 salt；响应头会回显它，用来把响应映射到这条请求
        self.requestSalt = SSRandom.bytes(method.keyLength)
        // start() 会用 salt 派生的子密钥覆盖，这里只是占位
        self.sendKey = SymmetricKey(data: psks.last ?? Data(repeating: 0, count: 32))
        // 不把底层流的 onFailure 直接映射成 fail：底层如果已经读出数据却
        // 同时报错（macOS Network.framework 在路径变化时会对已完成的循环连接
        // 报 ENETDOWN），先丢错误会让已收到的字节丢掉。pump 的读路径会拿到
        // 真正的读写错误，插件层的握手失败也从 receive 返回。
    }

    // MARK: - 建链

    func start(completion: @escaping @Sendable (Error?) -> Void) {
        work.async {
            guard !self.started else { return }
            self.started = true
            guard let userPSK = self.psks.last else {
                completion(DialerError.badConfig("ss2022 缺少 PSK"))
                return
            }
            let subkey = Self.deriveSubkey(psk: userPSK, salt: self.requestSalt,
                                           length: self.method.keyLength)
            self.sendKey = subkey
            self.sendNonce = SSNonce()

            // 变长头：地址 + 填充。规范要求「填充或首个载荷至少有一个」，
            // 我们建立连接时还没有载荷，所以总是带随机填充。
            var variable = Data(self.target)
            let paddingLength = Int.random(in: 1...Self.maxPadding)
            appendUInt16(&variable, UInt16(paddingLength))
            variable.append(SSRandom.bytes(paddingLength))

            var fixed = Data([0x00])                       // HeaderTypeClientStream
            appendUInt64(&fixed, UInt64(Date().timeIntervalSince1970))
            appendUInt16(&fixed, UInt16(variable.count))

            var first = self.requestSalt
            guard let identityHeaders = self.identityHeaders(salt: self.requestSalt) else {
                completion(DialerError.transport("ss2022 身份头加密失败"))
                return
            }
            first.append(identityHeaders)
            do {
                first.append(try self.method.cipher.seal(key: self.sendKey,
                                                         nonce: self.sendNonce.next(),
                                                         plaintext: fixed))
                first.append(try self.method.cipher.seal(key: self.sendKey,
                                                         nonce: self.sendNonce.next(),
                                                         plaintext: variable))
            } catch {
                completion(DialerError.transport("ss2022 头加密失败：\(error)"))
                return
            }
            // 规范要求 salt + 两个头块必须一次写出去，避免包长泄露协议特征
            self.transport.send(first) { [weak self] err in
                guard let self else { return }
                self.work.async {
                    if let err {
                        completion(DialerError.transport("ss2022 头发送失败：\(err)"))
                        return
                    }
                    completion(nil)
                    self.pump()
                }
            }
        }
    }

    /// SIP023：每个身份层 = AES-ECB(identity_subkey, first16(hash(下一层 PSK)))。
    /// identity_subkey = BLAKE3 derive_key("shadowsocks 2022 identity subkey",
    /// identityPSK + salt)。
    private func identityHeaders(salt: Data) -> Data? {
        guard psks.count > 1 else { return Data() }
        guard case .aesGCM = method.cipher else { return nil }
        var out = Data()
        for i in 0..<(psks.count - 1) {
            var material = psks[i]
            material.append(salt)
            let subkey = Blake3.deriveKey(context: Self.identityContext,
                                          material: Array(material))
            let key = Data(subkey.prefix(method.keyLength))
            let nextHash = Blake3.hash(Array(psks[i + 1]))
            guard let block = AESECB.encryptBlock(key: key,
                                                  block: Data(nextHash.prefix(16))) else {
                return nil
            }
            out.append(block)
        }
        return out
    }

    // MARK: - ProxyStream

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        work.async {
            if let failure = self.failure { completion(failure); return }
            // 读到 EOF 只是「对端不会再发数据」，写侧仍然可用（ProxyStream 契约），
            // 所以这里不能因为 eof 拒绝发送。
            if self.closed { completion(DialerError.transport("流已关闭")); return }
            guard !data.isEmpty else { completion(nil); return }

            let cipher = self.method.cipher
            let chunks = (data.count + Self.maxPayload - 1) / Self.maxPayload
            var out = Data()
            out.reserveCapacity(data.count + chunks * (2 + 2 * cipher.tagLength))
            var offset = 0
            do {
                while offset < data.count {
                    let n = min(data.count - offset, Self.maxPayload)
                    let start = data.startIndex + offset
                    offset += n
                    try cipher.sealLength(n, key: self.sendKey,
                                          nonce: &self.sendNonce, into: &out)
                    try cipher.seal(key: self.sendKey, nonce: &self.sendNonce,
                                    plaintext: data[start..<(start + n)], into: &out)
                }
            } catch {
                completion(DialerError.transport("ss2022 加密失败：\(error)"))
                return
            }
            self.transport.send(out) { err in
                completion(err.map { DialerError.transport("ss2022 发送失败：\($0)") })
            }
        }
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        work.async {
            if let failure = self.failure { completion(nil, false, failure); return }
            if self.inboundAvailable > 0 {
                let chunk = self.consumeInbound(maximumLength: max(1, maximumLength))
                completion(chunk, false, nil)
                self.pump()
                return
            }
            if self.eof {
                completion(nil, true, nil)
                return
            }
            self.pendingReceive = completion
            self.pendingMaximum = maximumLength
            self.pump()
        }
    }

    func finishSend() {
        work.async {
            guard !self.closed else { return }
            self.transport.finishSend()
        }
    }

    func cancel() {
        work.async {
            self.closed = true
            self.transport.cancel()
        }
    }

    // MARK: - 收帧

    private enum State {
        case responseSalt
        case responseFixedHeader
        case length
        case payload(Int)
    }
    private var state: State = .responseSalt

    @inline(__always)
    private func takeRawSlice(_ count: Int) -> Data.SubSequence? {
        guard rawRxAvailable >= count else { return nil }
        let start = rawRx.startIndex + rawRxOffset
        rawRxOffset += count
        return rawRx[start..<(start + count)]
    }

    private func compactRawIfNeeded() {
        if rawRxOffset == rawRx.count {
            if !rawRx.isEmpty {
                rawRx = Data()
                rawRxOffset = 0
            }
        } else if rawRxOffset >= 65536 && rawRxOffset * 2 >= rawRx.count {
            rawRx.removeFirst(rawRxOffset)
            rawRxOffset = 0
        }
    }

    private func consumeInbound(maximumLength: Int) -> Data {
        let n = min(inboundAvailable, maximumLength)
        if inboundOffset == 0 && n == inbound.count {
            let chunk = inbound
            inbound = Data()
            return chunk
        }
        let start = inbound.startIndex + inboundOffset
        let chunk = Data(inbound[start..<(start + n)])
        inboundOffset += n
        if inboundOffset == inbound.count {
            inbound = Data()
            inboundOffset = 0
        } else if inboundOffset >= 65536 && inboundOffset * 2 >= inbound.count {
            inbound.removeFirst(inboundOffset)
            inboundOffset = 0
        }
        return chunk
    }

    private func pump() {
        guard !closed, failure == nil, !eof else { return }
        drainRaw()
        guard !closed, failure == nil, !eof, !reading else { return }
        if pendingReceive == nil && inboundAvailable >= Self.highWatermark { return }
        reading = true
        transport.receive(maximumLength: Self.readChunkSize) { [weak self] data, isDone, error in
            guard let self else { return }
            self.work.async {
                self.reading = false
                guard !self.closed, self.failure == nil else { return }
                if let error {
                    self.fail(error)
                    return
                }
                if let data, !data.isEmpty {
                    if self.rawRxOffset == self.rawRx.count {
                        self.rawRx = data
                        self.rawRxOffset = 0
                    } else {
                        self.rawRx.append(data)
                    }
                }
                if isDone { self.rawRxEOF = true }
                self.pump()
            }
        }
    }

    private func drainRaw() {
        var produced = false
        let cipher = method.cipher
        loop: while !closed && failure == nil && !eof {
            switch state {
            case .responseSalt:
                let saltLength = method.keyLength
                guard let saltSlice = takeRawSlice(saltLength) else {
                    if rawRxEOF {
                        fail(DialerError.transport("ss2022 服务器在响应前关闭（PSK / 身份头不匹配）"))
                    }
                    break loop
                }
                guard let userPSK = psks.last else {
                    fail(DialerError.badConfig("ss2022 缺少 PSK"))
                    break loop
                }
                recvKey = Self.deriveSubkey(psk: userPSK, salt: Data(saltSlice), length: saltLength)
                recvNonce = SSNonce()
                state = .responseFixedHeader
            case .responseFixedHeader:
                let saltLength = method.keyLength
                let need = 1 + 8 + saltLength + 2 + cipher.tagLength
                guard let sealed = takeRawSlice(need) else {
                    if rawRxEOF {
                        fail(DialerError.transport("ss2022 响应头不完整"))
                    }
                    break loop
                }
                do {
                    let plain = try open(sealed)
                    try validateResponseHeader(plain)
                    let idx = plain.startIndex
                    let lengthOffset = idx + 1 + 8 + saltLength
                    let length = Int(plain[lengthOffset]) << 8 | Int(plain[lengthOffset + 1])
                    state = .payload(length)
                } catch {
                    fail(error)
                    break loop
                }
            case .length:
                let need = 2 + cipher.tagLength
                guard let sealed = takeRawSlice(need) else {
                    if rawRxEOF {
                        if rawRxAvailable > 0 {
                            fail(DialerError.transport("ss2022 长度块被截断"))
                        } else {
                            eof = true
                        }
                    }
                    break loop
                }
                do {
                    let plain = try open(sealed)
                    guard plain.count == 2 else {
                        throw DialerError.transport("ss2022 长度字段长度错误")
                    }
                    let length = Int(plain[plain.startIndex]) << 8
                        | Int(plain[plain.startIndex + 1])
                    state = .payload(length)
                } catch {
                    fail(error)
                    break loop
                }
            case .payload(let n):
                // SIP022：即使 n == 0 也必须读取 16 字节 AEAD tag 并调用 open 递增 recvNonce，
                // 否则后续块 nonce 与流边界永久失步。
                let need = n + cipher.tagLength
                guard let sealed = takeRawSlice(need) else {
                    if rawRxEOF {
                        fail(DialerError.transport("ss2022 载荷块被截断"))
                    }
                    break loop
                }
                do {
                    let plain = try open(sealed)
                    if !plain.isEmpty {
                        if inboundOffset == inbound.count {
                            inbound = plain
                            inboundOffset = 0
                        } else {
                            inbound.append(plain)
                        }
                        produced = true
                    }
                    state = .length
                } catch {
                    fail(error)
                    break loop
                }
            }
        }
        compactRawIfNeeded()
        if produced || eof {
            deliver()
        }
    }

    private func validateResponseHeader(_ plain: Data) throws {
        let idx = plain.startIndex
        let saltLength = method.keyLength
        guard plain.count == 1 + 8 + saltLength + 2 else {
            throw DialerError.transport("ss2022 响应头长度错误")
        }
        guard plain[idx] == 0x01 else {
            throw DialerError.transport("ss2022 响应头类型错误：\(plain[idx])")
        }
        var timestamp: UInt64 = 0
        for i in 0..<8 {
            timestamp = timestamp << 8 | UInt64(plain[idx + 1 + i])
        }
        let nowU = UInt64(max(0, Int64(Date().timeIntervalSince1970)))
        let diff = timestamp >= nowU ? (timestamp - nowU) : (nowU - timestamp)
        if diff > UInt64(Self.timestampTolerance) {
            throw DialerError.transport("ss2022 时间戳偏差过大（检查本机时间）")
        }
        let echoed = plain[(idx + 9)..<(idx + 9 + saltLength)]
        guard Data(echoed) == requestSalt else {
            throw DialerError.transport("ss2022 响应回显的 salt 不匹配")
        }
    }

    @inline(__always)
    private func open(_ sealed: Data.SubSequence) throws -> Data {
        guard let key = recvKey else {
            throw DialerError.transport("ss2022 缺少接收密钥")
        }
        return try method.cipher.open(key: key, nonce: &recvNonce, sealed: sealed)
    }

    private func deliver() {
        guard let completion = pendingReceive else { return }
        if inboundAvailable > 0 {
            let chunk = consumeInbound(maximumLength: max(1, pendingMaximum))
            pendingReceive = nil
            completion(chunk, false, nil)
        } else if eof {
            pendingReceive = nil
            completion(nil, true, nil)
        }
    }

    private func fail(_ error: Error) {
        guard failure == nil, !closed else { return }
        failure = error
        let pending = pendingReceive
        pendingReceive = nil
        pendingMaximum = 0
        pending?(nil, false, error)
        onFailure?(error)
    }

    // MARK: - 密钥

    static func deriveSubkey(psk: Data, salt: Data, length: Int) -> SymmetricKey {
        var material = psk
        material.append(salt)
        let key = Blake3.deriveKey(context: context, material: Array(material))
        // BLAKE3 的输出是 XOF；AES-128 只取前 16 字节（不是拿 32 字节当 AES-256 用）
        return SymmetricKey(data: key.prefix(length))
    }
}

private func appendUInt16(_ data: inout Data, _ value: UInt16) {
    data.append(UInt8(value >> 8))
    data.append(UInt8(value & 0xff))
}

private func appendUInt64(_ data: inout Data, _ value: UInt64) {
    for shift in stride(from: 56, through: 0, by: -8) {
        data.append(UInt8((value >> UInt64(shift)) & 0xff))
    }
}

/// SS2022 的加密方式（SIP022 必选两种 AES + 可选 ChaCha）。
enum Shadowsocks2022Method {
    case aes128gcm
    case aes256gcm
    case chacha20poly1305

    init?(name: String) {
        switch name.lowercased() {
        case "2022-blake3-aes-128-gcm": self = .aes128gcm
        case "2022-blake3-aes-256-gcm": self = .aes256gcm
        case "2022-blake3-chacha20-poly1305": self = .chacha20poly1305
        default: return nil
        }
    }

    var keyLength: Int {
        switch self {
        case .aes128gcm: return 16
        case .aes256gcm, .chacha20poly1305: return 32
        }
    }

    var cipher: SSAeadCipher {
        switch self {
        case .aes128gcm: return .aesGCM(keyLength: 16)
        case .aes256gcm: return .aesGCM(keyLength: 32)
        case .chacha20poly1305: return .chacha20poly1305
        }
    }

    /// Clash 里 `password` 是 base64 PSK；多用户用冒号分隔（最后一个是用户 PSK）。
    /// 补齐被省掉的 `=` 再解码。
    func decodePSKs(_ text: String) -> [Data]? {
        let parts = text.split(separator: ":", omittingEmptySubsequences: false)
        guard !parts.isEmpty else { return nil }
        if self == .chacha20poly1305 && parts.count > 1 { return nil }
        var out: [Data] = []
        for part in parts {
            var s = String(part).trimmingCharacters(in: .whitespacesAndNewlines)
            guard !s.isEmpty else { return nil }
            let remainder = s.count % 4
            if remainder != 0 { s += String(repeating: "=", count: 4 - remainder) }
            guard let data = Data(base64Encoded: s), data.count == keyLength else { return nil }
            out.append(data)
        }
        return out
    }
}
