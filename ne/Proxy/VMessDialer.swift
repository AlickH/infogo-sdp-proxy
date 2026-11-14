import CryptoKit
import Foundation
import Network

/// VMess 客户端（AEAD 请求头，TCP，无 mux）。
///
/// 请求头（AEAD，alterId = 0）：
///
///     authID(16) | AEAD(头长度)(18) | connectionNonce(8) | AEAD(头)(N+16)
///
/// 头明文：`version | requestNonce(16) | requestKey(16) | responseV |
///          option | paddingLen<<4|security | 0 | cmd | port(2) | atyp | addr |
///          padding | fnv1a32`
///
/// 数据（security ≠ none）：`u16 明文长度+16 | AEAD(明文)`，
/// 长度字段不用 chunk masking（option 只声明 ChunkStream），记录 nonce 是
/// `[u16 计数器][nonce[2..12]]`。
///
/// 未实现：`alterId > 0` 的旧头、`aes-128-cfb` 旧加密、`network: ws/grpc`、
/// chunk masking / global padding / authenticated length 这些可选混淆项。
/// 不支持的在 `supports()` 里拒绝，节点继续走 Go。
final class VMessDialer: ProxyDialer, @unchecked Sendable {
    static var types: [String] { ["vmess"] }

    static func supports(config: [String: String],
                         maps: [String: [String: String]]) -> Bool {
        let network = (config["network"] ?? "tcp").lowercased()
        guard network == "tcp" || network.isEmpty else { return false }
        guard maps["ws-opts"] == nil, maps["grpc-opts"] == nil else { return false }
        let alterId = Int(config["alterId"] ?? config["alter-id"] ?? "0") ?? 0
        guard alterId == 0 else { return false }
        guard Self.security(named: config["cipher"] ?? "auto") != nil else { return false }
        guard let uuid = config["uuid"], VLESSUUID.bytes(uuid) != nil else { return false }
        return true
    }

    /// Clash 的 `cipher` 字段 → 请求头里的 security 字节。
    static func security(named name: String) -> VMessSecurity? {
        switch name.lowercased() {
        case "auto", "aes-128-gcm": return .aes128gcm
        case "chacha20-poly1305": return .chacha20poly1305
        // 注意：返回类型是 VMessSecurity?，`.none` 会被当成 Optional.none！
        case "none", "zero": return VMessSecurity.none
        default: return nil
        }
    }

    private let name: String
    private let server: String
    private let port: UInt16
    private let uuid: String
    private let security: VMessSecurity
    private let config: [String: String]

    init(name: String, config: [String: String],
         maps: [String: [String: String]] = [:]) {
        self.name = name
        self.config = config
        self.server = config["server"] ?? ""
        self.port = UInt16(config["port"] ?? "") ?? 0
        self.uuid = config["uuid"] ?? ""
        self.security = Self.security(named: config["cipher"] ?? "auto") ?? .aes128gcm
    }

    func connect(host: String, port targetPort: UInt16,
                 queue: DispatchQueue,
                 completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        guard !server.isEmpty, port > 0 else {
            completion(.failure(DialerError.badConfig("vmess 需要 server 与 port")))
            return
        }
        guard let uuidBytes = VLESSUUID.bytes(uuid) else {
            completion(.failure(DialerError.badConfig("vmess 需要合法 UUID")))
            return
        }
        guard let address = V2RayAddress.encode(host: host, port: targetPort) else {
            completion(.failure(DialerError.badConfig("目标地址过长")))
            return
        }

        let cmdKey = VMessCrypto.commandKey(uuid: uuidBytes)
        let requestKey = SSRandom.bytes(16)
        let requestNonce = SSRandom.bytes(16)
        let responseHeader = SSRandom.bytes(1)[0]
        let option: UInt8 = security == .none ? 0 : 0x01   // ChunkStream
        let paddingLength = Int.random(in: 0...15)

        var header = Data()
        header.append(0x01)                        // version
        header.append(requestNonce)                // 16
        header.append(requestKey)                  // 16
        header.append(responseHeader)              // 1
        header.append(option)                      // 1
        header.append(UInt8(paddingLength << 4) | security.rawValue)
        header.append(0x00)                        // reserved
        header.append(0x01)                        // command TCP
        header.append(contentsOf: address)         // port + atyp + addr
        header.append(SSRandom.bytes(paddingLength))
        let checksum = VMessCrypto.fnv1a32(header)
        appendUInt32BE(&header, checksum)

        guard let authID = VMessCrypto.authID(key: cmdKey) else {
            completion(.failure(DialerError.transport("vmess authID 生成失败")))
            return
        }
        let connectionNonce = SSRandom.bytes(8)
        let lengthKey = Data(VMessCrypto.kdf(key: cmdKey, salt: VMessCrypto.headerLengthKeySalt,
                                             path: [authID, connectionNonce]).prefix(16))
        let lengthNonce = Data(VMessCrypto.kdf(key: cmdKey, salt: VMessCrypto.headerLengthNonceSalt,
                                               path: [authID, connectionNonce]).prefix(12))
        let headerKey = Data(VMessCrypto.kdf(key: cmdKey, salt: VMessCrypto.headerKeySalt,
                                             path: [authID, connectionNonce]).prefix(16))
        let headerNonce = Data(VMessCrypto.kdf(key: cmdKey, salt: VMessCrypto.headerNonceSalt,
                                               path: [authID, connectionNonce]).prefix(12))

        var lengthPlain = Data()
        appendUInt16BE(&lengthPlain, UInt16(header.count))
        let encryptedLength: Data
        let encryptedHeader: Data
        do {
            encryptedLength = try VMessCrypto.sealHeader(key: lengthKey, nonce: lengthNonce,
                                                         plaintext: lengthPlain, aad: authID)
            encryptedHeader = try VMessCrypto.sealHeader(key: headerKey, nonce: headerNonce,
                                                         plaintext: header, aad: authID)
        } catch {
            completion(.failure(DialerError.transport("vmess 头加密失败：\(error)")))
            return
        }

        var wire = Data()
        wire.append(authID)
        wire.append(encryptedLength)
        wire.append(connectionNonce)
        wire.append(encryptedHeader)
        let handshake = wire

        let tls = config.bool("tls") ? ProxyTLS.from(config: config, server: server) : nil
        ProxyTransport.connect(server: server, port: port, tls: tls, queue: queue) { result in
            switch result {
            case .failure(let e):
                completion(.failure(e))
            case .success(let conn):
                let stream = VMessStream(conn: conn, requestKey: requestKey,
                                         requestNonce: requestNonce,
                                         security: self.security, queue: queue)
                stream.start(handshake: handshake) { err in
                    if let err { completion(.failure(err)) }
                    else { completion(.success(stream)) }
                }
            }
        }
    }
}

/// VMess 的字节流：请求头一次写出，响应头延迟到第一次 receive 再读。
final class VMessStream: ProxyStream, @unchecked Sendable {
    private let conn: NWConnection
    private let queue: DispatchQueue
    private let requestKey: Data
    private let requestNonce: Data
    private let security: VMessSecurity

    private var responseKey: Data
    private var responseNonce: Data
    private var writeCounter: UInt16 = 0
    private var readCounter: UInt16 = 0

    private var inbound = Data()
    private var eof = false
    private var failure: Error?
    private var pendingReceive: ((Data?, Bool, Error?) -> Void)?
    private var pendingMaximum = 0

    private var reading = false
    private var responseHeaderRead = false
    private var closed = false
    private var started = false

    private static let highWatermark = 256 * 1024
    private static let maxChunk = 15000

    var onFailure: ((Error) -> Void)?

    init(conn: NWConnection, requestKey: Data, requestNonce: Data,
         security: VMessSecurity, queue: DispatchQueue) {
        self.conn = conn
        self.queue = queue
        self.requestKey = requestKey
        self.requestNonce = requestNonce
        self.security = security
        // 响应方向用 SHA256(requestKey/Nonce) 的前 16 字节，与服务端一致
        self.responseKey = Data(SHA256.hash(data: requestKey)).prefix(16)
        self.responseNonce = Data(SHA256.hash(data: requestNonce)).prefix(16)
    }

    // MARK: - 建链

    func start(handshake: Data, completion: @escaping @Sendable (Error?) -> Void) {
        guard !started else { return }
        started = true
        conn.send(content: handshake, completion: .contentProcessed { [weak self] err in
            guard let self else { return }
            if let err {
                completion(DialerError.transport("vmess 请求头发送失败：\(err)"))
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

        if security == .none {
            conn.send(content: data, completion: .contentProcessed { err in
                completion(err.map { DialerError.transport("vmess 发送失败：\($0)") })
            })
            return
        }
        var out = Data()
        var rest = data
        do {
            while !rest.isEmpty {
                let n = min(rest.count, Self.maxChunk)
                let chunk = Data(rest.prefix(n))
                rest.removeFirst(n)
                let nonce = VMessCrypto.recordNonce(requestNonce, counter: writeCounter)
                writeCounter &+= 1
                let sealed = try VMessCrypto.seal(security.dataCipher!, key: requestKey,
                                                  nonce: nonce, plaintext: chunk)
                appendUInt16BE(&out, UInt16(sealed.count))
                out.append(sealed)
            }
        } catch {
            completion(DialerError.transport("vmess 加密失败：\(error)"))
            return
        }
        conn.send(content: out, completion: .contentProcessed { err in
            completion(err.map { DialerError.transport("vmess 发送失败：\($0)") })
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

    // MARK: - 收

    private func pump() {
        guard !reading, !closed, failure == nil, !eof else { return }
        if pendingReceive == nil && inbound.count >= Self.highWatermark { return }
        reading = true
        if !responseHeaderRead {
            readResponseHeader()
        } else {
            readData()
        }
    }

    /// 响应头：加密的 (2 字节长度 + 16) + 加密的头（长度 + 16）。
    private func readResponseHeader() {
        StreamRead.exactly(conn, 2 + 16, queue: queue) { [weak self] result in
            guard let self else { return }
            switch result {
            case .failure(let e):
                self.reading = false
                self.fail(e)
            case .success(.none):
                self.reading = false
                self.eof = true
                self.deliver()
            case .success(.some(let lengthRecord)):
                do {
                    let lengthKey = Data(VMessCrypto.kdf(
                        key: self.responseKey,
                        salt: VMessCrypto.responseLengthKeySalt).prefix(16))
                    let lengthNonce = Data(VMessCrypto.kdf(
                        key: self.responseNonce,
                        salt: VMessCrypto.responseLengthNonceSalt).prefix(12))
                    let plain = try VMessCrypto.openHeader(key: lengthKey, nonce: lengthNonce,
                                                           sealed: lengthRecord, aad: Data())
                    guard plain.count == 2 else {
                        throw DialerError.transport("vmess 响应头长度字段错误")
                    }
                    let headerLength = Int(plain[plain.startIndex]) << 8
                        | Int(plain[plain.startIndex + 1])
                    guard headerLength > 0, headerLength <= 4096 else {
                        throw DialerError.transport("vmess 响应头长度非法：\(headerLength)")
                    }
                    StreamRead.exactly(self.conn, headerLength + 16, queue: self.queue) { second in
                        switch second {
                        case .failure(let e):
                            self.reading = false
                            self.fail(e)
                        case .success(.none):
                            self.reading = false
                            self.fail(DialerError.transport("vmess 响应头不完整"))
                        case .success(.some(let headerRecord)):
                            do {
                                let headerKey = Data(VMessCrypto.kdf(
                                    key: self.responseKey,
                                    salt: VMessCrypto.responseKeySalt).prefix(16))
                                let headerNonce = Data(VMessCrypto.kdf(
                                    key: self.responseNonce,
                                    salt: VMessCrypto.responseNonceSalt).prefix(12))
                                _ = try VMessCrypto.openHeader(key: headerKey, nonce: headerNonce,
                                                               sealed: headerRecord, aad: Data())
                                // 响应头内容（option/cmd/错误信息）目前不需要，
                                // 解密成功即可；后续数据用响应密钥解。
                                self.reading = false
                                self.responseHeaderRead = true
                                self.pump()
                            } catch {
                                self.reading = false
                                self.fail(error)
                            }
                        }
                    }
                } catch {
                    self.reading = false
                    self.fail(error)
                }
            }
        }
    }

    private func readData() {
        if security == .none {
            reading = false
            conn.receive(minimumIncompleteLength: 1, maximumLength: pendingMaximum) {
                [weak self] data, _, isDone, err in
                guard let self else { return }
                if isPeerClosed(err) {
                    self.queue.async {
                        self.eof = true
                        self.deliver()
                    }
                    return
                }
                self.queue.async {
                    guard !self.closed else { return }
                    if let err {
                        self.fail(DialerError.transport("\(err)"))
                        return
                    }
                    if let data, !data.isEmpty { self.inbound.append(data) }
                    if isDone { self.eof = true }
                    self.deliver()
                    if !self.eof { self.pump() }
                }
            }
            return
        }
        StreamRead.exactly(conn, 2, queue: queue) { [weak self] result in
            guard let self else { return }
            switch result {
            case .failure(let e):
                self.reading = false
                self.fail(e)
            case .success(.none):
                self.reading = false
                self.eof = true
                self.deliver()
            case .success(.some(let lengthBytes)):
                let length = Int(lengthBytes[lengthBytes.startIndex]) << 8
                    | Int(lengthBytes[lengthBytes.startIndex + 1])
                guard length > 16, length <= 65535 else {
                    self.reading = false
                    self.fail(DialerError.transport("vmess 数据块长度非法：\(length)"))
                    return
                }
                StreamRead.exactly(self.conn, length, queue: self.queue) { second in
                    switch second {
                    case .failure(let e):
                        self.reading = false
                        self.fail(e)
                    case .success(.none):
                        self.reading = false
                        self.eof = true
                        self.deliver()
                    case .success(.some(let sealed)):
                        do {
                            let nonce = VMessCrypto.recordNonce(self.responseNonce,
                                                                counter: self.readCounter)
                            self.readCounter &+= 1
                            let plain = try VMessCrypto.open(self.security.dataCipher!,
                                                             key: self.responseKey,
                                                             nonce: nonce, sealed: sealed)
                            self.inbound.append(plain)
                            self.reading = false
                            self.deliver()
                            self.pump()
                        } catch {
                            self.reading = false
                            self.fail(error)
                        }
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
        pendingMaximum = 0
        pending?(nil, false, error)
        onFailure?(error)
    }
}
