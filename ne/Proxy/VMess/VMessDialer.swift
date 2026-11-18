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
/// 传输层：
///   - `tcp` / `ws` / `grpc` / `h2` 复用 `TransportLayer`；h2/grpc 的 ALPN 固定 h2。
///   - `http` 是 Xray/V2Ray 的 HTTP transport（HTTP/2 PUT，自定义 method/path/headers）。
///   - `v2ray-http-upgrade` 是 ws 的 HTTP Upgrade 变体，升级后直接搬字节。
///   - ws early data：把头 N 字节以 base64url 放进握手请求，剩余字节升级后发送。
/// 未实现的子变体（如 HTTP 传输的自定义 headers 数组）会明确报错/记录，不静默降级。
///
/// 未实现：`aes-128-cfb` 旧数据加密（legacy chunk + FNV 校验）、
/// chunk masking / global padding / authenticated length 这些可选混淆项。
final class VMessDialer: ProxyDialer, @unchecked Sendable {
    static var types: [String] { ["vmess"] }

    /// 当前 VMess 实现没有接的 TLS/transport 修饰器。
    /// 这些字段一旦存在，节点就不是普通 VMess；忽略它们会静默走错握手，
    /// 所以 supports()/init 必须明确拒绝。
    static func unsupportedModifier(config: [String: String],
                                    maps: [String: [String: String]]) -> String? {
        let mapKeys = ["reality-opts", "shadow-tls-opts", "restls-opts",
                       "jls-opts", "tlsmirror-opts", "ech-opts",
                       "mekya-opts", "mkcp-opts", "kcp-opts"]
        for key in mapKeys {
            if let value = maps[key], !value.isEmpty { return key }
        }
        let flatKeys = ["reality", "shadow-tls", "restls", "jls",
                        "tlsmirror", "ech", "mekya", "mkcp"]
        for key in flatKeys where config.bool(key) { return key }
        if config.bool("mux") { return "mux" }
        if let mux = maps["mux"], mux.bool("enabled") { return "mux" }
        return nil
    }

    static func supports(config: [String: String],
                         maps: [String: [String: String]]) -> Bool {
        guard Self.unsupportedModifier(config: config, maps: maps) == nil else {
            return false
        }
        let network = (config["network"] ?? "tcp").lowercased()
        let allowed = ["", "tcp", "ws", "grpc", "h2", "http", "httpupgrade"]
        guard allowed.contains(network) else { return false }
        // HTTP/1.1 obfs 还没打通（响应头 AEAD 校验失败）；在修好前
        // 必须明确拒绝，不能注册后再静默按 h2 走。
        if network == "http" { return false }

        let early = Self.earlyData(config: config, maps: maps)
        if early.max > 0 {
            // Early data 是 ws/httpupgrade 的握手优化；其他 transport 没有
            // 这个语义，不能假装支持。
            guard network == "ws" || network == "httpupgrade" else { return false }
        }
        if !early.headerName.isEmpty && early.max <= 0 { return false }

        if Self.httpUpgrade(config: config, maps: maps) {
            guard network == "ws" || network == "httpupgrade" else { return false }
        }
        // h2 必须是 TLS + ALPN h2；`network: http` 是 HTTP/1.1 obfs，
        // 可以是明文 HTTP，也可以是 TLS。不能再把 http 当成 h2c。
        if network == "h2" && !config.bool("tls") { return false }
        // 自定义 header 数组还没进 Profile 的 [String:String] maps；
        // 带 headers 的配置先明确拒绝，避免静默走无 header 的请求。
        if let opts = maps["http-opts"], let h = opts["headers"], !h.isEmpty {
            return false
        }
        if let opts = maps["ws-opts"], let h = opts["headers"], !h.isEmpty {
            return false
        }

        let alterId = Int(config["alterId"] ?? config["alter-id"] ?? "0") ?? 0
        guard alterId >= 0, alterId <= 65535 else { return false }
        guard Self.security(named: config["cipher"] ?? "auto") != nil else { return false }
        guard let uuid = config["uuid"], VLESSUUID.bytes(uuid) != nil else { return false }
        return true
    }

    /// ws/httpupgrade 的 early data 配置。平铺字段和 `ws-opts` 内字段都接受。
    static func earlyData(config: [String: String],
                          maps: [String: [String: String]]) -> (max: Int, headerName: String) {
        let ws = maps["ws-opts"] ?? [:]
        let rawMax = config["max-early-data"] ?? ws["max-early-data"] ?? ""
        var max = Int(rawMax.trimmingCharacters(in: .whitespaces)) ?? 0
        if max < 0 { max = 0 }
        let header = (config["early-data-header-name"]
            ?? ws["early-data-header-name"] ?? "")
            .trimmingCharacters(in: .whitespaces)
        return (max, header)
    }

    /// `v2ray-http-upgrade` 平铺或在 `ws-opts` 内。
    static func httpUpgrade(config: [String: String],
                            maps: [String: [String: String]]) -> Bool {
        if config.bool("v2ray-http-upgrade") { return true }
        if config.bool("v2ray-http-upgrade-fast-open") { return true }
        guard let ws = maps["ws-opts"] else { return false }
        return ws["v2ray-http-upgrade"]?.lowercased() == "true"
            || ws["v2ray-http-upgrade-fast-open"]?.lowercased() == "true"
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
    private let configError: String?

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
        if let modifier = Self.unsupportedModifier(config: config, maps: maps) {
            self.configError = "vmess 暂不支持修饰器 \(modifier)"
        } else {
            self.configError = nil
        }
    }

    private var network: String {
        (config["network"] ?? "tcp").lowercased()
    }

    private var isHTTPUpgrade: Bool {
        Self.httpUpgrade(config: config, maps: maps)
    }

    private var earlyData: (max: Int, headerName: String) {
        Self.earlyData(config: config, maps: maps)
    }

    /// HTTP/1.1 伪装传输的请求行/目标/额外头。
    private var httpObfsOptions: (method: String, path: String, host: String,
                                  headers: [(String, String)]) {
        let opts = maps["http-opts"] ?? [:]
        var method = (opts["method"] ?? config["http-method"] ?? "GET")
            .trimmingCharacters(in: .whitespaces)
        if method.isEmpty { method = "GET" }
        var path = (opts["path"] ?? config["http-path"] ?? "/")
            .trimmingCharacters(in: .whitespaces)
        if path.isEmpty { path = "/" }
        if let comma = path.firstIndex(of: ",") { path = String(path[..<comma]) }
        if !path.hasPrefix("/") { path = "/" + path }
        var host = (opts["host"] ?? config["http-host"] ?? "").trimmingCharacters(in: .whitespaces)
        if host.isEmpty { host = config["sni"] ?? config["servername"] ?? server }
        var headers: [(String, String)] = []
        let reserved = ["method", "path", "host", "headers"]
        for (key, value) in opts.sorted(by: { $0.key < $1.key }) {
            guard !reserved.contains(key.lowercased()),
                  !value.isEmpty,
                  !value.contains("\r"), !value.contains("\n") else { continue }
            headers.append((key, value))
        }
        return (method, path, host, headers)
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
        if let configError {
            completion(.failure(DialerError.badConfig(configError)))
            return
        }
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
        if network == "grpc" || network == "h2" {
            tls?.alpn = ["h2"]
        } else if network == "http" {
            tls?.alpn = ["http/1.1"]
        }
        let tlsOptions = tls
        ProxyTransport.connect(server: server, port: port, tls: tlsOptions, queue: queue) { result in
            switch result {
            case .failure(let e):
                completion(.failure(e))
            case .success(let conn):
                let base = NWConnectionStream(conn)
                self.wrapTransport(base: base, tls: tlsOptions, handshake: handshake,
                                   queue: queue) { wrapped in
                    switch wrapped {
                    case .failure(let e):
                        completion(.failure(e))
                    case .success(let (inner, remainingHandshake)):
                        let stream = VMessStream(inner: inner, requestKey: requestKey,
                                                 requestNonce: requestNonce,
                                                 security: self.security,
                                                 legacyHeader: self.alterId > 0,
                                                 responseHeader: responseHeader)
                        stream.start(handshake: remainingHandshake) { err in
                            if let err { completion(.failure(err)) }
                            else { completion(.success(stream)) }
                        }
                    }
                }
            }
        }
    }

    /// 把底层字节流包装成当前 `network` 需要的传输。
    /// 返回「包装后的流」和「还没发送的 VMess 握手字节」：
    /// - 普通 ws/grpc/tcp/h2：握手完全留给 VMessStream 发；
    /// - ws early data / httpupgrade：前 N 字节已进 HTTP 请求，只返回剩余；
    /// - http（HTTP/2 PUT）：握手作为流的 DATA，返回完整握手。
    private func wrapTransport(base: ProxyStream, tls: ProxyTLS?, handshake: Data,
                               queue: DispatchQueue,
                               completion: @escaping @Sendable
                               (Result<(ProxyStream, Data), Error>) -> Void) {
        let sni = tls?.serverName ?? ""
        let scheme = tls == nil ? "http" : "https"
        let ws = WebSocketOptions.make(config: config, maps: maps,
                                       server: server, sni: sni)
        let early = earlyData

        if network == "ws" && early.max > 0 {
            VMessEarlyWebSocket.open(conn: base, path: ws.path, host: ws.host,
                                     handshake: handshake,
                                     maxEarlyData: early.max,
                                     headerName: early.headerName,
                                     queue: queue, completion: completion)
            return
        }
        if network == "httpupgrade" || (network == "ws" && isHTTPUpgrade) {
            VMessHTTPUpgrade.open(conn: base, path: ws.path, host: ws.host,
                                  handshake: handshake,
                                  maxEarlyData: early.max,
                                  headerName: early.headerName,
                                  queue: queue, completion: completion)
            return
        }
        if network == "http" {
            // mihomo/sing-box 的 HTTP/1.1 obfs：首包是 HTTP 请求 body，
            // 响应头之后直接是 VMess 字节流；不是 h2 PUT。
            let opts = httpObfsOptions
            VMessHTTP11.open(conn: base, method: opts.method, path: opts.path,
                             host: opts.host, headers: opts.headers,
                             handshake: handshake, queue: queue,
                             completion: completion)
            return
        }

        TransportLayer.wrap(conn: base, config: config, maps: maps,
                            server: server, sni: sni, scheme: scheme,
                            queue: queue) { wrapped in
            switch wrapped {
            case .success(let stream): completion(.success((stream, handshake)))
            case .failure(let error): completion(.failure(error))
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
        // early data / http 伪装已经把整个握手放进 HTTP 请求，这里可能为空；
        // 不能再发一次，否则服务端会把重复的 VMess 头当数据。
        if handshake.isEmpty {
            completion(nil)
            pump()
            return
        }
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

// MARK: - ws early data / httpupgrade / http 伪装传输

/// mihomo / sing-box 的 VMess HTTP/1.1 obfs。
///
/// 首包不是 HTTP/2 DATA，而是完整 HTTP/1.1 请求：请求行 + Host +
/// 自定义头 + Content-Length + VMess 握手；服务端回 200 响应头后，
/// 双向都直接搬 VMess 字节流。
enum VMessHTTP11 {
    static func open(conn: ProxyStream, method: String, path: String,
                     host: String, headers: [(String, String)],
                     handshake: Data, queue: DispatchQueue,
                     completion: @escaping @Sendable
                     (Result<(ProxyStream, Data), Error>) -> Void) {
        let stream = VMessHTTP11Stream(inner: conn, method: method, path: path,
                                       host: host, headers: headers, queue: queue)
        completion(.success((stream, handshake)))
    }
}

private final class VMessHTTP11Stream: ProxyStream, @unchecked Sendable {
    private let inner: ProxyStream
    private let method: String
    private let path: String
    private let host: String
    private let headers: [(String, String)]
    private let queue: DispatchQueue
    private let lock = NSLock()
    private var sentHead = false
    private var receivedHead = false
    private var inbound = Data()
    private var headerBuffer = Data()
    private var waiting: ((Data?, Bool, Error?) -> Void)?
    private var failure: Error?
    private var finished = false
    private var readingHead = false
    private var _onFailure: ((Error) -> Void)?

    var onFailure: ((Error) -> Void)? {
        get { lock.lock(); defer { lock.unlock() }; return _onFailure }
        set { lock.lock(); _onFailure = newValue; lock.unlock() }
    }

    init(inner: ProxyStream, method: String, path: String, host: String,
         headers: [(String, String)], queue: DispatchQueue) {
        self.inner = inner
        self.method = method
        self.path = path
        self.host = host
        self.headers = headers
        self.queue = queue
        inner.onFailure = { [weak self] error in self?.fail(error) }
    }

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        lock.lock()
        let first = !sentHead
        if first { sentHead = true }
        let closed = finished || failure != nil
        lock.unlock()
        guard !closed else {
            completion(DialerError.transport("vmess http 连接已关闭"))
            return
        }
        if !first {
            inner.send(data, completion: completion)
            return
        }
        var head = "\(method) \(path) HTTP/1.1\r\nHost: \(host)\r\n"
        for (key, value) in headers {
            head += "\(key): \(value)\r\n"
        }
        head += "Content-Length: \(data.count)\r\n\r\n"
        var frame = Data(head.utf8)
        frame.append(data)
        inner.send(frame, completion: completion)
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        lock.lock()
        if !inbound.isEmpty {
            let n = min(max(1, maximumLength), inbound.count)
            let chunk = Data(inbound.prefix(n))
            inbound.removeFirst(n)
            lock.unlock()
            completion(chunk, false, nil)
            return
        }
        if let failure { lock.unlock(); completion(nil, false, failure); return }
        if finished { lock.unlock(); completion(nil, true, nil); return }
        guard waiting == nil else {
            lock.unlock()
            completion(nil, false, DialerError.transport("vmess http 同时只允许一个 receive"))
            return
        }
        waiting = completion
        let needHead = !receivedHead
        lock.unlock()
        if needHead {
            readHead()
        } else {
            // 响应头已经消费完，后续就是裸 VMess 字节流；直接读底层。
            // 之前这里不再发起 read，导致服务器发来数据也永远不回调。
            inner.receive(maximumLength: maximumLength) { [weak self] data, done, error in
                guard let self else { return }
                self.lock.lock()
                self.waiting = nil
                self.lock.unlock()
                completion(data, done, error)
            }
        }
    }

    private func readHead() {
        lock.lock()
        if receivedHead || readingHead { lock.unlock(); return }
        readingHead = true
        lock.unlock()
        inner.receive(maximumLength: 16 * 1024) { [weak self] data, done, error in
            guard let self else { return }
            self.lock.lock()
            if let error {
                self.lock.unlock(); self.fail(error); return
            }
            if let data, !data.isEmpty {
                self.headerBuffer.append(data)
                if let range = self.headerBuffer.range(of: Data("\r\n\r\n".utf8)) {
                    let head = Data(self.headerBuffer[..<range.lowerBound])
                    let rest = Data(self.headerBuffer[range.upperBound...])
                    self.headerBuffer.removeAll()
                    self.receivedHead = true
                    self.readingHead = false
                    self.inbound = rest
                    let completion = self.waiting; self.waiting = nil
                    self.lock.unlock()
                    if !self.isSuccess(head) {
                        self.fail(DialerError.rejected("vmess http 响应不是 2xx"))
                        return
                    }
                    if let completion {
                        if !rest.isEmpty {
                            let n = min(rest.count, 1 << 20)
                            let chunk = Data(rest.prefix(n))
                            self.lock.lock(); self.inbound.removeFirst(n); self.lock.unlock()
                            completion(chunk, false, nil)
                        } else {
                            self.receive(maximumLength: 1 << 20, completion: completion)
                        }
                    }
                    return
                }
                self.lock.unlock()
                self.readHead()
                return
            }
            if done {
                self.lock.unlock()
                self.fail(DialerError.transport("vmess http 响应头不完整"))
            } else {
                self.lock.unlock()
                self.readHead()
            }
        }
    }

    private func isSuccess(_ head: Data) -> Bool {
        guard let text = String(data: head.prefix(128), encoding: .isoLatin1),
              let status = text.split(separator: " ", maxSplits: 2).dropFirst().first,
              let code = Int(status) else { return false }
        return (200..<300).contains(code)
    }

    private func fail(_ error: Error) {
        lock.lock()
        if failure != nil { lock.unlock(); return }
        failure = error
        finished = true
        let waiting = self.waiting
        self.waiting = nil
        let handler = _onFailure
        lock.unlock()
        waiting?(nil, false, error)
        handler?(error)
    }

    func finishSend() { inner.finishSend() }
    func cancel() {
        lock.lock(); finished = true; lock.unlock()
        inner.cancel()
    }
}

/// 在 WebSocket Upgrade 请求里携带 VMess 握手的前 N 字节。
///
/// 与 mihomo 的行为一致：`early-data-header-name` 为空时把 base64url
/// 直接追加到 path 后面；否则放进指定 header。剩余握手字节在 101 之后
/// 通过正常 WebSocket 帧发送。
enum VMessEarlyWebSocket {
    static func open(conn: ProxyStream, path: String, host: String,
                     handshake: Data, maxEarlyData: Int, headerName: String,
                     queue: DispatchQueue,
                     completion: @escaping @Sendable
                     (Result<(ProxyStream, Data), Error>) -> Void) {
        let keep = max(0, min(maxEarlyData, handshake.count))
        let early = Data(handshake.prefix(keep))
        let rest = Data(handshake.dropFirst(keep))
        let encoded = vmessBase64URL(early)
        var requestPath = path.isEmpty ? "/" : path
        var extraHeader = ""
        if headerName.isEmpty {
            requestPath += encoded
        } else {
            extraHeader = "\(headerName): \(encoded)\r\n"
        }
        let key = SSRandom.bytes(16).base64EncodedString()
        let request = "GET \(requestPath) HTTP/1.1\r\n"
            + "Host: \(host)\r\n"
            + "Upgrade: websocket\r\n"
            + "Connection: Upgrade\r\n"
            + "Sec-WebSocket-Key: \(key)\r\n"
            + "Sec-WebSocket-Version: 13\r\n"
            + "User-Agent: SDP\r\n"
            + extraHeader
            + "\r\n"
        conn.send(Data(request.utf8)) { error in
            if let error { completion(.failure(error)); return }
            StreamRead.until(stream: conn, marker: Data("\r\n\r\n".utf8),
                             limit: 32 * 1024) { result in
                switch result {
                case .failure(let error):
                    completion(.failure(error))
                case .success(let (head, leftover)):
                    do {
                        try WebSocket.validateHandshake(head: head, key: key)
                        let stream = WebSocketStream(inner: conn, prefix: leftover,
                                                     queue: queue)
                        completion(.success((stream, rest)))
                    } catch {
                        completion(.failure(error))
                    }
                }
            }
        }
    }
}

/// V2Ray HTTPUpgrade：HTTP/1.1 Upgrade 后直接搬原始字节，没有 WebSocket 帧。
enum VMessHTTPUpgrade {
    static func open(conn: ProxyStream, path: String, host: String,
                     handshake: Data, maxEarlyData: Int, headerName: String,
                     queue: DispatchQueue,
                     completion: @escaping @Sendable
                     (Result<(ProxyStream, Data), Error>) -> Void) {
        let keep = max(0, min(maxEarlyData, handshake.count))
        let early = Data(handshake.prefix(keep))
        let rest = Data(handshake.dropFirst(keep))
        var requestPath = path.isEmpty ? "/" : path
        var extraHeader = ""
        if keep > 0 {
            let encoded = vmessBase64URL(early)
            if headerName.isEmpty {
                requestPath += encoded
            } else {
                extraHeader = "\(headerName): \(encoded)\r\n"
            }
        }
        let request = "GET \(requestPath) HTTP/1.1\r\n"
            + "Host: \(host)\r\n"
            + "Upgrade: websocket\r\n"
            + "Connection: Upgrade\r\n"
            + "User-Agent: SDP\r\n"
            + extraHeader
            + "\r\n"
        conn.send(Data(request.utf8)) { error in
            if let error { completion(.failure(error)); return }
            StreamRead.until(stream: conn, marker: Data("\r\n\r\n".utf8),
                             limit: 32 * 1024) { result in
                switch result {
                case .failure(let error):
                    completion(.failure(error))
                case .success(let (head, leftover)):
                    do {
                        try validateUpgrade(head: head)
                        let stream = VMessBufferedStream(inner: conn, prefix: leftover)
                        completion(.success((stream, rest)))
                    } catch {
                        completion(.failure(error))
                    }
                }
            }
        }
    }

    private static func validateUpgrade(head: Data) throws {
        guard let text = String(data: head, encoding: .isoLatin1) else {
            throw DialerError.transport("vmess httpupgrade 响应不是文本")
        }
        let lines = text.components(separatedBy: "\r\n")
        guard let status = lines.first else {
            throw DialerError.transport("vmess httpupgrade 响应为空")
        }
        let parts = status.split(separator: " ")
        guard parts.count >= 2, Int(parts[1]) == 101 else {
            throw DialerError.rejected("vmess httpupgrade 握手失败：\(status)")
        }
        var connection = ""
        var upgrade = ""
        for line in lines.dropFirst() {
            let pair = line.split(separator: ":", maxSplits: 1)
            guard pair.count == 2 else { continue }
            let name = pair[0].trimmingCharacters(in: .whitespaces).lowercased()
            let value = pair[1].trimmingCharacters(in: .whitespaces).lowercased()
            if name == "connection" { connection = value }
            if name == "upgrade" { upgrade = value }
        }
        guard connection.split(separator: ",").map({ $0.trimmingCharacters(in: .whitespaces) })
            .contains("upgrade"), upgrade == "websocket" else {
            throw DialerError.rejected(
                "vmess httpupgrade 响应缺少 Upgrade/Connection")
        }
    }
}

/// 已经消费过一段前缀字节的流；后续读写全部转发到 inner。
final class VMessBufferedStream: ProxyStream, @unchecked Sendable {
    private let inner: ProxyStream
    private var prefix: Data

    init(inner: ProxyStream, prefix: Data) {
        self.inner = inner
        self.prefix = prefix
    }

    var onFailure: ((Error) -> Void)? {
        get { inner.onFailure }
        set { inner.onFailure = newValue }
    }

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        inner.send(data, completion: completion)
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        if !prefix.isEmpty {
            let n = min(max(1, maximumLength), prefix.count)
            let chunk = Data(prefix.prefix(n))
            prefix.removeFirst(n)
            completion(chunk, false, nil)
            return
        }
        inner.receive(maximumLength: maximumLength, completion: completion)
    }

    func finishSend() { inner.finishSend() }
    func cancel() { inner.cancel() }
}

private func vmessBase64URL(_ data: Data) -> String {
    data.base64EncodedString()
        .replacingOccurrences(of: "+", with: "-")
        .replacingOccurrences(of: "/", with: "_")
        .replacingOccurrences(of: "=", with: "")
}
