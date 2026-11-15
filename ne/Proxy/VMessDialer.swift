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
/// alterId > 0 走旧认证头（没有 AEAD 头，也没有 AEAD 长度记录）：
///
///     authID(16) = HMAC-MD5(alterKey, timestamp BE64)
///     AES-128-CFB(cmdKey, IV=MD5(timestamp BE64 ×4))(请求头明文)
///
/// 请求头明文与 AEAD 版相同；数据层仍按 `cipher` 选择（auto→aes-128-gcm），
/// 与 sing-vmess 的 legacy 客户端一致。响应方向是 4 字节旧响应头
/// （AES-128-CFB，key/IV = MD5(requestKey/requestNonce)），之后才是数据，
/// 且数据密钥也改用 MD5 派生（AEAD 版是 SHA256 前 16 字节）。
///
/// 传输层：`network: tcp/ws/grpc` 复用 TransportLayer（ws 取 `ws-opts.path` /
/// `ws-path`，grpc 取 `grpc-opts.grpc-service-name` / `grpc-service-name`，
/// grpc 的 ALPN 固定 h2）。`v2ray-http-upgrade` 与 early data 没有实现，
/// `supports()` 明确拒绝——节点继续走 Go，不静默忽略。
///
/// 未实现：`aes-128-cfb` 旧数据加密（legacy chunk + FNV 校验）、
/// chunk masking / global padding / authenticated length 这些可选混淆项。
final class VMessDialer: ProxyDialer, @unchecked Sendable {
    static var types: [String] { ["vmess"] }

    static func supports(config: [String: String],
                         maps: [String: [String: String]]) -> Bool {
        let network = (config["network"] ?? "tcp").lowercased()
        guard network == "tcp" || network.isEmpty || network == "ws" || network == "grpc" else {
            return false
        }
        // ws/grpc 的 path / service 由 TransportLayer 处理；不支持的变体
        // （v2ray-http-upgrade、early data）继续走 Go，不静默忽略。
        if config.bool("v2ray-http-upgrade") { return false }
        guard (config["max-early-data"] ?? "").isEmpty else { return false }
        // 订阅里这些在 ws-opts 里（平铺 map）。
        if let ws = maps["ws-opts"] {
            if ws["v2ray-http-upgrade"]?.lowercased() == "true" { return false }
            if !(ws["max-early-data"] ?? "").isEmpty { return false }
            if !(ws["early-data-header-name"] ?? "").isEmpty { return false }
        }
        let alterId = Int(config["alterId"] ?? config["alter-id"] ?? "0") ?? 0
        guard alterId >= 0, alterId <= 65535 else { return false }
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
    private let alterId: Int
    private let config: [String: String]
    private let maps: [String: [String: String]]

    init(name: String, config: [String: String],
         maps: [String: [String: String]] = [:]) {
        self.name = name
        self.config = config
        self.maps = maps
        self.server = config["server"] ?? ""
        self.port = UInt16(config["port"] ?? "") ?? 0
        self.uuid = config["uuid"] ?? ""
        self.security = Self.security(named: config["cipher"] ?? "auto") ?? .aes128gcm
        self.alterId = Int(config["alterId"] ?? config["alter-id"] ?? "0") ?? 0
    }

    /// 请求头明文（AEAD 与旧认证共用）。
    ///
    /// `version | requestNonce(16) | requestKey(16) | responseHeader |
    ///  option | paddingLen<<4|security | 0 | cmd | port(2) | atyp | addr |
    ///  padding | fnv1a32`
    static func requestHeader(requestNonce: Data, requestKey: Data,
                              responseHeader: UInt8, option: UInt8,
                              security: VMessSecurity, paddingLength: Int,
                              address: [UInt8]) -> Data {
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
        return header
    }

    /// alterId > 0 的旧认证握手：
    /// HMAC-MD5(alterKey, timestamp BE64) + AES-128-CFB(cmdKey, MD5(timestamp×4))(头)。
    static func legacyHandshake(cmdKey: Data, uuid: [UInt8], header: Data,
                                timestamp: UInt64) -> Data? {
        let alterKey = VMessCrypto.alterKey(uuid: uuid)
        var timestampBytes = Data()
        appendUInt64BE(&timestampBytes, timestamp)
        var wire = Data(HMAC<Insecure.MD5>.authenticationCode(
            for: timestampBytes, using: SymmetricKey(data: alterKey)))
        guard let cfb = SSRCFB(key: cmdKey,
                               iv: VMessCrypto.legacyHeaderIV(timestamp: timestamp),
                               encrypt: true) else { return nil }
        wire.append(cfb.process(header))
        return wire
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

        let header = Self.requestHeader(
            requestNonce: requestNonce, requestKey: requestKey,
            responseHeader: responseHeader, option: option,
            security: security, paddingLength: paddingLength, address: address)

        let handshake: Data
        if alterId > 0 {
            guard let legacy = Self.legacyHandshake(
                cmdKey: cmdKey, uuid: uuidBytes, header: header,
                timestamp: UInt64(Date().timeIntervalSince1970)) else {
                completion(.failure(DialerError.transport("vmess 旧请求头初始化失败")))
                return
            }
            handshake = legacy
        } else {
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
            handshake = wire
        }

        var tls = config.bool("tls") ? ProxyTLS.from(config: config, server: server) : nil
        if (config["network"] ?? "").lowercased() == "grpc" { tls?.alpn = ["h2"] }
        let tlsOptions = tls
        ProxyTransport.connect(server: server, port: port, tls: tlsOptions, queue: queue) { result in
            switch result {
            case .failure(let e):
                completion(.failure(e))
            case .success(let conn):
                TransportLayer.wrap(conn: NWConnectionStream(conn),
                                    config: self.config, maps: self.maps,
                                    server: self.server, sni: tlsOptions?.serverName ?? "",
                                    scheme: tlsOptions == nil ? "http" : "https",
                                    queue: queue) { wrapped in
                    switch wrapped {
                    case .failure(let e):
                        completion(.failure(e))
                    case .success(let inner):
                        let stream = VMessStream(inner: inner, requestKey: requestKey,
                                                 requestNonce: requestNonce,
                                                 security: self.security,
                                                 legacyHeader: self.alterId > 0,
                                                 responseHeader: responseHeader)
                        stream.start(handshake: handshake) { err in
                            if let err { completion(.failure(err)) }
                            else { completion(.success(stream)) }
                        }
                    }
                }
            }
        }
    }
}

/// VMess 的字节流：请求头一次写出，响应头延迟到第一次 receive 再读。
///
/// inner 是下层传输：非 ws 时是 NWConnectionStream，ws 时是 WebSocketStream。
final class VMessStream: ProxyStream, @unchecked Sendable {
    private let inner: ProxyStream
    private let requestKey: Data
    private let requestNonce: Data
    private let security: VMessSecurity
    private let legacyHeader: Bool
    private let responseHeader: UInt8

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
    private var started = false

    private static let highWatermark = 256 * 1024
    private static let maxChunk = 15000

    var onFailure: ((Error) -> Void)? {
        get { inner.onFailure }
        set { inner.onFailure = newValue }
    }

    init(inner: ProxyStream, requestKey: Data, requestNonce: Data,
         security: VMessSecurity, legacyHeader: Bool, responseHeader: UInt8) {
        self.inner = inner
        self.requestKey = requestKey
        self.requestNonce = requestNonce
        self.security = security
        self.legacyHeader = legacyHeader
        self.responseHeader = responseHeader
        if legacyHeader {
            // 旧认证的响应密钥是 MD5（AEAD 版是 SHA256 前 16 字节）。
            self.responseKey = Data(Insecure.MD5.hash(data: requestKey))
            self.responseNonce = Data(Insecure.MD5.hash(data: requestNonce))
        } else {
            self.responseKey = Data(SHA256.hash(data: requestKey)).prefix(16)
            self.responseNonce = Data(SHA256.hash(data: requestNonce)).prefix(16)
        }
    }

    // MARK: - 建链

    func start(handshake: Data, completion: @escaping @Sendable (Error?) -> Void) {
        guard !started else { return }
        started = true
        inner.send(handshake) { [weak self] err in
            guard let self else { return }
            if let err {
                completion(DialerError.transport("vmess 请求头发送失败：\(err)"))
                return
            }
            completion(nil)
            self.pump()
        }
    }

    // MARK: - ProxyStream

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        if let failure { completion(failure); return }
        if eof { completion(DialerError.transport("流已关闭")); return }
        guard !data.isEmpty else { completion(nil); return }

        if security == .none {
            inner.send(data, completion: completion)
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
        inner.send(out) { err in
            completion(err.map { DialerError.transport("vmess 发送失败：\($0)") })
        }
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
        inner.finishSend()
    }

    func cancel() {
        inner.cancel()
    }

    // MARK: - 收

    private func pump() {
        guard !reading, failure == nil, !eof else { return }
        if pendingReceive == nil && inbound.count >= Self.highWatermark { return }
        reading = true
        if !responseHeaderRead {
            readResponseHeader()
        } else {
            readData()
        }
    }

    /// 响应头。
    ///
    /// AEAD：加密的 (2 字节长度 + 16) + 加密的头（长度 + 16）。
    /// 旧认证：4 字节明文头（AES-128-CFB）——首字节必须回显请求头里的
    /// responseHeader，第 4 字节是可选地址长度（目前总是 0）。
    private func readResponseHeader() {
        if legacyHeader {
            readLegacyResponseHeader()
            return
        }
        StreamRead.exactly(stream: inner, 2 + 16) { [weak self] result in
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
                    StreamRead.exactly(stream: self.inner, headerLength + 16) { second in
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

    private func readLegacyResponseHeader() {
        guard let cfb = SSRCFB(key: responseKey, iv: responseNonce, encrypt: false) else {
            reading = false
            fail(DialerError.transport("vmess 旧响应头初始化失败"))
            return
        }
        StreamRead.exactly(stream: inner, 4) { [weak self] result in
            guard let self else { return }
            switch result {
            case .failure(let e):
                self.reading = false
                self.fail(e)
            case .success(.none):
                self.reading = false
                self.eof = true
                self.deliver()
            case .success(.some(let header)):
                let plain = cfb.process(header)
                guard plain.count == 4, plain[plain.startIndex] == self.responseHeader else {
                    self.reading = false
                    self.fail(DialerError.transport("vmess 旧响应头校验失败"))
                    return
                }
                let extra = Int(plain[plain.startIndex + 3])
                guard extra > 0 else {
                    self.reading = false
                    self.responseHeaderRead = true
                    self.pump()
                    return
                }
                // 旧协议里可能跟一段地址；它和响应头共用同一条 CFB 流。
                StreamRead.exactly(stream: self.inner, extra) { [weak self] more in
                    guard let self else { return }
                    switch more {
                    case .failure(let e):
                        self.reading = false
                        self.fail(e)
                    case .success(.none):
                        self.reading = false
                        self.fail(DialerError.transport("vmess 旧响应头地址不完整"))
                    case .success(.some(let bytes)):
                        _ = cfb.process(bytes)
                        self.reading = false
                        self.responseHeaderRead = true
                        self.pump()
                    }
                }
            }
        }
    }

    private func readData() {
        if security == .none {
            reading = false
            inner.receive(maximumLength: pendingMaximum) { [weak self] data, isDone, err in
                guard let self else { return }
                if let err {
                    self.fail(err)
                    return
                }
                if let data, !data.isEmpty { self.inbound.append(data) }
                if isDone { self.eof = true }
                self.deliver()
                if !self.eof { self.pump() }
            }
            return
        }
        StreamRead.exactly(stream: inner, 2) { [weak self] result in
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
                StreamRead.exactly(stream: self.inner, length) { second in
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
        guard failure == nil else { return }
        failure = error
        let pending = pendingReceive
        pendingReceive = nil
        pendingMaximum = 0
        pending?(nil, false, error)
        onFailure?(error)
    }
}
