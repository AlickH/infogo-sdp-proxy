import CryptoKit
import Foundation
import Network

/// Shadowsocks（经典 AEAD，SIP004）。
///
/// 线上格式：
///
///     客户端 salt（key 长度）→ 每帧 = AES-GCM(2 字节大端长度) + AES-GCM(载荷)
///     （每帧的长度的加密和载荷的加密各用掉一个 nonce，nonce 是 12 字节小端计数器）
///     服务器回自己的 salt，之后同样格式
///
/// 子密钥 = HKDF-SHA1(masterKey, salt, info="ss-subkey")，
/// masterKey = EVP_BytesToKey(password)（MD5 链式派生）。
///
/// 只做 TCP。2022-* 需要 BLAKE3（CryptoKit 没有），plugin / obfs 是另一套封装，
/// 都交给 Go——`supports(config:)` 会拒绝，不会用错算法硬连。
final class ShadowsocksDialer: ProxyDialer, @unchecked Sendable {
    static var types: [String] { ["ss", "shadowsocks"] }

    static func supports(config: [String: String],
                         maps: [String: [String: String]]) -> Bool {
        guard config["plugin"]?.isEmpty != false else { return false }
        let name = config["cipher"] ?? config["method"] ?? ""
        let password = config["password"] ?? ""
        guard !password.isEmpty else { return false }
        if let modern = Shadowsocks2022Method(name: name) {
            guard let psks = modern.decodePSKs(password) else { return false }
            if psks.count > 1 && !modern.supportsMultiUser { return false }
            return true
        }
        return ShadowsocksMethod(name: name) != nil
    }

    private let name: String
    private let server: String
    private let port: UInt16
    private let password: String
    private let classic: ShadowsocksMethod?
    private let modern: Shadowsocks2022Method?
    private let config: [String: String]

    init(name: String, config: [String: String],
         maps: [String: [String: String]] = [:]) {
        self.name = name
        self.config = config
        self.server = config["server"] ?? ""
        self.port = UInt16(config["port"] ?? "") ?? 0
        self.password = config["password"] ?? ""
        let methodName = config["cipher"] ?? config["method"] ?? ""
        self.classic = ShadowsocksMethod(name: methodName)
        self.modern = Shadowsocks2022Method(name: methodName)
    }

    func udpTransport(host: String, port: UInt16,
                      queue: DispatchQueue) -> UDPFlowTransport? {
        guard !server.isEmpty, self.port > 0, !password.isEmpty else { return nil }
        if let modern {
            // 只接 AES 的 2022 UDP（ChaCha 是 XChaCha 的另一套构造）与单用户 PSK。
            guard case .aesGCM = modern.cipher,
                  let psks = modern.decodePSKs(password), psks.count == 1 else { return nil }
            return Shadowsocks2022UDPTransport(server: server, port: self.port,
                                               psk: psks[0], method: modern, queue: queue)
        }
        guard let classic else { return nil }
        return ShadowsocksUDPTransport(server: server, port: self.port,
                                       password: password, method: classic, queue: queue)
    }

    func connect(host: String, port targetPort: UInt16,
                 queue: DispatchQueue,
                 completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        guard !server.isEmpty, port > 0 else {
            completion(.failure(DialerError.badConfig("ss 需要 server 与 port")))
            return
        }
        guard !password.isEmpty else {
            completion(.failure(DialerError.badConfig("ss 需要 password")))
            return
        }
        ProxyTransport.connect(server: server, port: port, tls: nil, queue: queue) { result in
            switch result {
            case .failure(let e):
                completion(.failure(e))
            case .success(let conn):
                guard let addr = SOCKS5Address.encode(host: host, port: targetPort) else {
                    completion(.failure(DialerError.badConfig("目标地址过长")))
                    return
                }
                if let modern = self.modern {
                    guard let psks = modern.decodePSKs(self.password),
                          psks.count == 1 || modern.supportsMultiUser else {
                        conn.cancel()
                        completion(.failure(DialerError.badConfig(
                            "ss2022 的 password 必须是 \(modern.keyLength) 字节的 base64 PSK（多用户用冒号分隔）")))
                        return
                    }
                    let stream = Shadowsocks2022Stream(conn: conn, psks: psks,
                                                       method: modern, target: addr,
                                                       queue: queue)
                    stream.start { err in
                        if let err { completion(.failure(err)) }
                        else { completion(.success(stream)) }
                    }
                    return
                }
                guard let classic = self.classic else {
                    conn.cancel()
                    completion(.failure(DialerError.badConfig("不支持的 ss 加密方式")))
                    return
                }
                let stream = ShadowsocksStream(conn: conn, password: self.password,
                                               method: classic, target: addr,
                                               queue: queue)
                stream.start { err in
                    if let err { completion(.failure(err)) }
                    else { completion(.success(stream)) }
                }
            }
        }
    }
}

/// AEAD 加解密（经典 SS 与 2022 共用）。
enum SSAeadCipher {
    case aesGCM(keyLength: Int)
    case chacha20poly1305

    var tagLength: Int { 16 }

    func seal(key: SymmetricKey, nonce: Data, plaintext: Data) throws -> Data {
        switch self {
        case .aesGCM:
            let box = try AES.GCM.seal(plaintext, using: key, nonce: AES.GCM.Nonce(data: nonce))
            return box.ciphertext + box.tag
        case .chacha20poly1305:
            let box = try ChaChaPoly.seal(plaintext, using: key, nonce: ChaChaPoly.Nonce(data: nonce))
            return box.ciphertext + box.tag
        }
    }

    func open(key: SymmetricKey, nonce: Data, sealed: Data) throws -> Data {
        guard sealed.count >= tagLength else {
            throw DialerError.transport("ss 密文长度不足")
        }
        let body = sealed.prefix(sealed.count - tagLength)
        let tag = sealed.suffix(tagLength)
        switch self {
        case .aesGCM:
            let box = try AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: nonce),
                                            ciphertext: body, tag: tag)
            return try AES.GCM.open(box, using: key)
        case .chacha20poly1305:
            let box = try ChaChaPoly.SealedBox(nonce: ChaChaPoly.Nonce(data: nonce),
                                               ciphertext: body, tag: tag)
            return try ChaChaPoly.open(box, using: key)
        }
    }
}

/// 经典 ShadowCrypt（SIP004）的加密方式。名字与 mihomo / Clash 的 `cipher` 字段一致。
enum ShadowsocksMethod {
    case aes128gcm
    case aes192gcm
    case aes256gcm
    case chacha20ietfPoly1305

    init?(name: String) {
        switch name.lowercased() {
        case "aes-128-gcm": self = .aes128gcm
        case "aes-192-gcm": self = .aes192gcm
        case "aes-256-gcm": self = .aes256gcm
        case "chacha20-ietf-poly1305": self = .chacha20ietfPoly1305
        default: return nil
        }
    }

    var keyLength: Int {
        switch self {
        case .aes128gcm: return 16
        case .aes192gcm: return 24
        case .aes256gcm, .chacha20ietfPoly1305: return 32
        }
    }

    var cipher: SSAeadCipher {
        switch self {
        case .aes128gcm: return .aesGCM(keyLength: 16)
        case .aes192gcm: return .aesGCM(keyLength: 24)
        case .aes256gcm: return .aesGCM(keyLength: 32)
        case .chacha20ietfPoly1305: return .chacha20poly1305
        }
    }
}

/// 加密安全随机字节（salt / 填充）。SystemRandomNumberGenerator 底层是
/// arc4random_buf，本身就是 CSPRNG，省掉 SecRandom 的失败分支。
enum SSRandom {
    static func bytes(_ n: Int) -> Data {
        var rng = SystemRandomNumberGenerator()
        var out = Data(capacity: n)
        for _ in 0..<n { out.append(UInt8.random(in: .min ... .max, using: &rng)) }
        return out
    }
}

/// 一条 SS 连接：salt 交换 + 帧编解码 + 字节流接口。
final class ShadowsocksStream: ProxyStream, @unchecked Sendable {
    private let conn: NWConnection
    private let queue: DispatchQueue
    private let method: ShadowsocksMethod
    private let masterKey: Data
    /// 目标地址：SS 的「首帧载荷」就是 SOCKS5 地址，不能省
    private let target: [UInt8]

    private var sendKey: SymmetricKey
    private var recvKey: SymmetricKey?
    private var sendNonce = SSNonce()
    private var recvNonce = SSNonce()

    private var inbound = Data()
    private var eof = false
    private var failure: Error?
    private var pendingReceive: ((Data?, Bool, Error?) -> Void)?
    private var pendingMaximum = 0

    private var reading = false
    private var closed = false
    private var started = false

    private static let highWatermark = 256 * 1024
    /// 单帧最多 0x3FFF 字节（SIP004）
    private static let maxPayload = 0x3FFF

    var onFailure: ((Error) -> Void)?

    init(conn: NWConnection, password: String, method: ShadowsocksMethod,
         target: [UInt8], queue: DispatchQueue) {
        self.conn = conn
        self.queue = queue
        self.method = method
        self.target = target
        let master = Self.masterKey(password: password, keyLength: method.keyLength)
        self.masterKey = master
        // 发送方向的子密钥要等 salt 生成后才能派生，这里先用 master 占位
        self.sendKey = SymmetricKey(data: master)
    }

    // MARK: - 建链

    func start(completion: @escaping @Sendable (Error?) -> Void) {
        guard !started else { return }
        started = true
        // 客户端 salt：随机，长度等于 key 长度
        let salt = SSRandom.bytes(method.keyLength)
        let subkey = Self.subkey(master: masterKey, salt: salt, length: method.keyLength)
        sendKey = subkey
        sendNonce = SSNonce()

        // SS 的第一段明文必须是目标地址（SOCKS5 地址格式），服务器靠它决定连哪里
        var first = salt
        do {
            let length = Data([UInt8(target.count >> 8), UInt8(target.count & 0xff)])
            first.append(try method.cipher.seal(key: sendKey, nonce: sendNonce.next(),
                                         plaintext: length))
            first.append(try method.cipher.seal(key: sendKey, nonce: sendNonce.next(),
                                         plaintext: Data(target)))
        } catch {
            completion(DialerError.transport("ss 首帧加密失败：\(error)"))
            return
        }
        conn.send(content: first, completion: .contentProcessed { [weak self] err in
            guard let self else { return }
            if let err {
                completion(DialerError.transport("ss salt 发送失败：\(err)"))
                return
            }
            completion(nil)
            self.queue.async { self.pump() }
        })
    }

    // MARK: - ProxyStream

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        if let failure { completion(failure); return }
        if closed || eof { completion(DialerError.transport("流已关闭")); return }
        guard !data.isEmpty else { completion(nil); return }

        var out = Data()
        var rest = data
        do {
            while !rest.isEmpty {
                let n = min(rest.count, Self.maxPayload)
                let payload = Data(rest.prefix(n))
                rest.removeFirst(n)
                let length = Data([UInt8(n >> 8), UInt8(n & 0xff)])
                out.append(try method.cipher.seal(key: sendKey, nonce: sendNonce.next(),
                                           plaintext: length))
                out.append(try method.cipher.seal(key: sendKey, nonce: sendNonce.next(),
                                           plaintext: payload))
            }
        } catch {
            completion(DialerError.transport("ss 加密失败：\(error)"))
            return
        }
        conn.send(content: out, completion: .contentProcessed { err in
            completion(err.map { DialerError.transport("ss 发送失败：\($0)") })
        })
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        if let failure { completion(nil, false, failure); return }
        if !inbound.isEmpty {
            let n = min(inbound.count, maximumLength)
            let chunk = Data(inbound.prefix(n))
            inbound.removeFirst(n)
            completion(chunk, false, nil)
            pump()
            return
        }
        if eof {
            completion(nil, true, nil)
            return
        }
        pendingReceive = completion
        pendingMaximum = maximumLength
        pump()
    }

    func finishSend() {
        guard !closed else { return }
        conn.send(content: nil, contentContext: .finalMessage, isComplete: true,
                  completion: .contentProcessed { _ in })
    }

    func cancel() {
        closed = true
        conn.cancel()
    }

    // MARK: - 收帧

    private enum State {
        case salt
        case length
        case payload(Int)
    }
    private var state: State = .salt

    private func pump() {
        guard !reading, !closed, failure == nil, !eof else { return }
        if pendingReceive == nil && inbound.count >= Self.highWatermark { return }
        reading = true
        switch state {
        case .salt:
            let n = method.keyLength
            StreamRead.exactly(conn, n, queue: queue) { [weak self] result in
                guard let self else { return }
                self.reading = false
                switch result {
                case .failure(let e):
                    self.fail(e)
                case .success(.none):
                    self.fail(DialerError.transport("ss 服务器没有发送 salt"))
                case .success(.some(let salt)):
                    self.recvKey = Self.subkey(master: self.masterKey, salt: salt,
                                               length: self.method.keyLength)
                    self.recvNonce = SSNonce()
                    self.state = .length
                    self.pump()
                }
            }
        case .length:
            let n = 2 + method.cipher.tagLength
            StreamRead.exactly(conn, n, queue: queue) { [weak self] result in
                guard let self else { return }
                self.reading = false
                switch result {
                case .failure(let e):
                    self.fail(e)
                case .success(.none):
                    self.eof = true
                    self.deliver()
                case .success(.some(let sealed)):
                    do {
                        guard let key = self.recvKey else {
                            throw DialerError.transport("ss 缺少接收密钥")
                        }
                        let plain = try self.method.cipher.open(key: key,
                                                         nonce: self.recvNonce.next(),
                                                         sealed: sealed)
                        guard plain.count == 2 else {
                            throw DialerError.transport("ss 长度字段长度错误")
                        }
                        let length = Int(plain[plain.startIndex]) << 8
                            | Int(plain[plain.startIndex + 1])
                        guard length > 0, length <= Self.maxPayload else {
                            throw DialerError.transport("ss 帧长度非法：\(length)")
                        }
                        self.state = .payload(length)
                        self.pump()
                    } catch {
                        self.fail(error)
                    }
                }
            }
        case .payload(let n):
            let sealedLen = n + method.cipher.tagLength
            StreamRead.exactly(conn, sealedLen, queue: queue) { [weak self] result in
                guard let self else { return }
                self.reading = false
                switch result {
                case .failure(let e):
                    self.fail(e)
                case .success(.none):
                    self.eof = true
                    self.deliver()
                case .success(.some(let sealed)):
                    do {
                        guard let key = self.recvKey else {
                            throw DialerError.transport("ss 缺少接收密钥")
                        }
                        let plain = try self.method.cipher.open(key: key,
                                                         nonce: self.recvNonce.next(),
                                                         sealed: sealed)
                        self.inbound.append(plain)
                        self.state = .length
                        self.deliver()
                        self.pump()
                    } catch {
                        self.fail(error)
                    }
                }
            }
        }
    }

    private func deliver() {
        guard let completion = pendingReceive else { return }
        if !inbound.isEmpty {
            let n = min(inbound.count, max(1, pendingMaximum))
            let chunk = Data(inbound.prefix(n))
            inbound.removeFirst(n)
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
        pending?(nil, false, error)
        onFailure?(error)
    }

    // MARK: - 密钥派生

    /// EVP_BytesToKey：D_i = MD5(D_{i-1} || password)，拼接到 keyLength。
    static func masterKey(password: String, keyLength: Int) -> Data {
        let pw = Data(password.utf8)
        var out = Data()
        var prev = Data()
        while out.count < keyLength {
            var md5 = Insecure.MD5()
            md5.update(data: prev)
            md5.update(data: pw)
            prev = Data(md5.finalize())
            out.append(prev)
        }
        return Data(out.prefix(keyLength))
    }

    /// HKDF-SHA1(masterKey, salt, "ss-subkey")，长度 = keyLength。
    static func subkey(master: Data, salt: Data, length: Int) -> SymmetricKey {
        HKDF<Insecure.SHA1>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: master),
            salt: salt,
            info: Data("ss-subkey".utf8),
            outputByteCount: length)
    }
}

/// 12 字节小端 nonce 计数器。
struct SSNonce {
    private var counter: UInt64 = 0

    mutating func next() -> Data {
        var out = Data(repeating: 0, count: 12)
        var c = counter
        for i in 0..<8 {
            out[i] = UInt8(c & 0xff)
            c >>= 8
        }
        counter &+= 1
        return out
    }
}
