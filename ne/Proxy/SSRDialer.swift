import CommonCrypto
import CryptoKit
import Foundation
import Network

/// ShadowsocksR（SSR）客户端。
///
/// 目前只做最基础的一组：`cipher` = aes-128/192/256-cfb、
/// `protocol` = origin、`obfs` = plain。其它 protocol/obfs 组合由
/// `supports()` 拒绝，继续走 Go（mihomo）。
///
/// 线上格式：
///
///     TCP 连接
///     客户端：16 字节随机 IV + CFB 加密(目标地址 + 数据)
///     服务端：16 字节随机 IV + CFB 加密(数据)
///     地址是 SOCKS5 的 ATYP+ADDR+PORT
///
/// 密钥派生与 OpenSSL 的 EVP_BytesToKey 一致（MD5 迭代），
/// CFB 是 CFB128，和 `openssl enc -aes-256-cfb` 逐字节一致。
final class SSRDialer: ProxyDialer, @unchecked Sendable {
    static var types: [String] { ["ssr", "shadowsocksr"] }

    private let name: String
    private let server: String
    private let port: UInt16
    private let password: String
    private let cipher: String
    private let keyLength: Int
    private let config: [String: String]

    init(name: String, config: [String: String],
         maps: [String: [String: String]] = [:]) {
        self.name = name
        self.config = config
        self.server = config["server"] ?? ""
        self.port = UInt16(config["port"] ?? "") ?? 0
        self.password = config["password"] ?? ""
        self.cipher = (config["cipher"] ?? "").lowercased()
        self.keyLength = Self.keyLength(for: cipher)
    }

    static func keyLength(for cipher: String) -> Int {
        switch cipher.lowercased() {
        case "aes-128-cfb": return 16
        case "aes-192-cfb": return 24
        case "aes-256-cfb": return 32
        default: return 0
        }
    }

    static func supports(config: [String: String],
                         maps: [String: [String: String]] = [:]) -> Bool {
        guard !(config["server"] ?? "").isEmpty,
              let port = UInt16(config["port"] ?? ""), port > 0,
              !(config["password"] ?? "").isEmpty,
              keyLength(for: config["cipher"] ?? "") > 0 else {
            return false
        }
        let proto = (config["protocol"] ?? "origin").lowercased()
        let obfs = (config["obfs"] ?? "plain").lowercased()
        return proto == "origin" && obfs == "plain"
    }

    func connect(host: String, port targetPort: UInt16,
                 queue: DispatchQueue,
                 completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        guard !server.isEmpty, port > 0 else {
            completion(.failure(DialerError.badConfig("ssr 需要 server 与 port")))
            return
        }
        guard keyLength > 0 else {
            completion(.failure(DialerError.badConfig("ssr 暂不支持 cipher=\(cipher)")))
            return
        }
        guard !password.isEmpty else {
            completion(.failure(DialerError.badConfig("ssr 需要 password")))
            return
        }
        guard let address = SOCKS5Address.encode(host: host, port: targetPort) else {
            completion(.failure(DialerError.badConfig("目标地址过长")))
            return
        }
        let key = SSRKey.derive(password: password, length: keyLength)
        ProxyTransport.connect(server: server, port: port, tls: nil, queue: queue) { result in
            switch result {
            case .failure(let e):
                completion(.failure(e))
            case .success(let conn):
                let stream = SSRStream(conn: conn, key: key, target: Data(address), queue: queue)
                stream.start(completion: completion)
            }
        }
    }
}

/// EVP_BytesToKey（MD5，无 salt，一次迭代），和 OpenSSL 一致。
enum SSRKey {
    static func derive(password: String, length: Int) -> Data {
        let pw = Data(password.utf8)
        var out = Data()
        var previous = Data()
        while out.count < length {
            var md5 = Insecure.MD5()
            md5.update(data: previous)
            md5.update(data: pw)
            previous = Data(md5.finalize())
            out.append(previous)
        }
        return out.prefix(length)
    }
}

/// CFB128 流式加解密；CommonCrypto 的实现与 OpenSSL 逐字节一致。
final class SSRCFB {
    private var cryptor: CCCryptorRef?

    init?(key: Data, iv: Data, encrypt: Bool) {
        guard key.count == 16 || key.count == 24 || key.count == 32, iv.count == 16 else {
            return nil
        }
        let operation = encrypt ? CCOperation(kCCEncrypt) : CCOperation(kCCDecrypt)
        var reference: CCCryptorRef?
        let status = key.withUnsafeBytes { keyBytes in
            iv.withUnsafeBytes { ivBytes in
                CCCryptorCreateWithMode(operation, CCMode(kCCModeCFB),
                                        CCAlgorithm(kCCAlgorithmAES), CCPadding(ccNoPadding),
                                        ivBytes.baseAddress, keyBytes.baseAddress, key.count,
                                        nil, 0, 0, 0, &reference)
            }
        }
        guard status == kCCSuccess, let reference else { return nil }
        cryptor = reference
    }

    deinit {
        if let cryptor { CCCryptorRelease(cryptor) }
    }

    func process(_ data: Data) -> Data {
        guard !data.isEmpty, let cryptor else { return Data() }
        var out = Data(count: data.count)
        let outCount = out.count
        var moved = 0
        let status = out.withUnsafeMutableBytes { outBytes in
            data.withUnsafeBytes { inBytes in
                CCCryptorUpdate(cryptor, inBytes.baseAddress, data.count,
                                outBytes.baseAddress, outCount, &moved)
            }
        }
        guard status == kCCSuccess else { return Data() }
        out.count = moved
        return out
    }
}

final class SSRStream: ProxyStream, @unchecked Sendable {
    private let conn: NWConnection
    private let queue: DispatchQueue
    private let key: Data
    private let target: Data

    private var encryptor: SSRCFB?
    private var decryptor: SSRCFB?
    private var inbound = Data()
    private var eof = false
    private var failure: Error?
    private var pendingReceive: ((Data?, Bool, Error?) -> Void)?
    private var pendingMaximum = 0
    private var reading = false
    private var closed = false

    private static let highWatermark = 256 * 1024

    var onFailure: ((Error) -> Void)?

    init(conn: NWConnection, key: Data, target: Data, queue: DispatchQueue) {
        self.conn = conn
        self.key = key
        self.target = target
        self.queue = queue
        conn.stateUpdateHandler = { [weak self] state in
            switch state {
            case .failed(let error):
                self?.fail(DialerError.transport("\(error)"))
            case .cancelled:
                self?.fail(DialerError.transport("连接被取消"))
            default:
                break
            }
        }
    }

    func start(completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        let iv = Data((0..<16).map { _ in UInt8.random(in: 0...255) })
        guard let encryptor = SSRCFB(key: key, iv: iv, encrypt: true) else {
            completion(.failure(DialerError.transport("ssr 初始化加密失败")))
            return
        }
        self.encryptor = encryptor
        var first = iv
        first.append(encryptor.process(target))
        // 这里必须强持有 self：completion 返回前没有别人保留 stream
        conn.send(content: first, completion: .contentProcessed { error in
            if let error {
                completion(.failure(DialerError.transport("ssr 请求发送失败：\(error)")))
                return
            }
            completion(.success(self))
        })
    }

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        guard failure == nil, !closed else {
            completion(failure ?? DialerError.transport("ssr 连接已关闭"))
            return
        }
        guard let encryptor else {
            completion(DialerError.transport("ssr 还没开始"))
            return
        }
        let encrypted = encryptor.process(data)
        conn.send(content: encrypted, completion: .contentProcessed { error in
            completion(error.map { DialerError.transport("ssr 发送失败：\($0)") })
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
        closed = true
        conn.send(content: nil, contentContext: .finalMessage, isComplete: true,
                  completion: .contentProcessed { _ in })
    }

    func cancel() {
        closed = true
        conn.cancel()
    }

    private func pump() {
        guard !closed, failure == nil, !eof, !reading else { return }
        if pendingReceive == nil && inbound.count >= Self.highWatermark { return }
        reading = true
        if decryptor == nil {
            StreamRead.exactly(conn, 16, queue: queue) { [weak self] result in
                guard let self else { return }
                self.reading = false
                switch result {
                case .failure(let error):
                    self.fail(error)
                case .success(.none):
                    self.fail(DialerError.transport("ssr 服务器没有发送 IV"))
                case .success(.some(let iv)):
                    guard let decryptor = SSRCFB(key: self.key, iv: iv, encrypt: false) else {
                        self.fail(DialerError.transport("ssr 初始化解密失败"))
                        return
                    }
                    self.decryptor = decryptor
                    self.pump()
                }
            }
            return
        }
        conn.receive(minimumIncompleteLength: 1, maximumLength: 64 * 1024) {
            [weak self] data, _, isDone, error in
            guard let self else { return }
            self.reading = false
            if let error {
                self.fail(error)
                return
            }
            if let data, !data.isEmpty, let decryptor = self.decryptor {
                self.inbound.append(decryptor.process(data))
                self.deliver()
            }
            if isDone {
                self.eof = true
                self.deliver()
                return
            }
            self.pump()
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
        guard failure == nil else { return }
        failure = error
        let pending = pendingReceive
        pendingReceive = nil
        pending?(nil, false, error)
        onFailure?(error)
    }
}
