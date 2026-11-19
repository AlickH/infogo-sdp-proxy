import CommonCrypto
import Foundation
import Network

/// Trojan 客户端。
///
/// 协议（Trojan 规范）：先与服务器做 TLS，然后发
///
///     hex(SHA224(password)) CRLF  CMD ATYP DST.ADDR DST.PORT  CRLF  payload…
///
/// CMD 0x01 = CONNECT。服务器不回应握手，首字节即载荷，所以发完头就算连上。
///
/// `network` 支持 tcp / ws / grpc / h2 / quic：ws/grpc/h2 走 TransportLayer
/// 的 TLS 传输层（h2 是 v2ray 的 HTTP/2：ALPN h2、PUT 到 path、裸字节载荷），
/// quic 是 v2ray 的 QUIC 传输（ALPN h3，每条连接一条双向流）。
/// `client-fingerprint` 不实现：系统 TLS 无法定制 ClientHello。
final class TrojanDialer: ProxyDialer, @unchecked Sendable {
    static var types: [String] { ["trojan"] }

    struct RealityConfig {
        let publicKey: Data
        let shortId: Data
        let serverName: String
    }

    /// 当前 Trojan 没有实现的 TLS/transport 修饰器。带这些字段的节点不是
    /// 普通 Trojan，静默忽略会按错误握手连接。
    ///
    /// 通用 TLS 修饰器（mTLS/ECH/pinning/name-cert-verify）已由 BoringTLSStream
    /// 实现，不在这里；REALITY 与 ShadowTLS 已接线；Restls/JLS/TLSMirror 以及
    /// mux 仍然明确拒绝。
    static func unsupportedModifier(config: [String: String],
                                    maps: [String: [String: String]]) -> String? {
        let mapKeys = ["restls-opts", "jls-opts", "tlsmirror-opts", "mux"]
        for key in mapKeys {
            if let value = maps[key], !value.isEmpty { return key }
        }
        let flatKeys = ["restls", "jls", "tlsmirror", "ech", "mux"]
        for key in flatKeys where config.bool(key) { return key }
        return nil
    }

    /// ShadowTLS v3 的组合校验；返回错误说明，nil 表示可用。
    ///
    /// Trojan 天生是 TLS 协议，所以 ShadowTLS 直接取代那层 TLS；不能与
    /// REALITY 叠加（两者都是外层安全模式）、不能与 mTLS/ECH/pinning 叠加、
    /// 也不能与 QUIC（UDP 传输）或节点级网络选项（ShadowTLS 自己建 socket）
    /// 叠加。这些组合全部明确拒绝，不静默退回普通 TLS。
    static func shadowTLSError(config: [String: String],
                               maps: [String: [String: String]],
                               reality: RealityConfig?, network: String,
                               tls: ProxyTLS) -> String? {
        let parsed = ShadowTLSClientOptions.parse(
            config: config, maps: maps, server: config["server"] ?? "")
        if let error = parsed.error {
            return "shadow-tls-opts 配置无效：\(error)"
        }
        guard parsed.options != nil else { return nil }
        if reality != nil {
            return "ShadowTLS 与 REALITY 互斥（两者都是外层 TLS 安全模式）"
        }
        if tls.needsBoringTLS {
            return "ShadowTLS 不能与 mTLS/ECH/pinning/name-cert-verify 叠加"
        }
        if network == "quic" {
            return "ShadowTLS 是 TCP 传输，不支持 network=quic"
        }
        if NetOptions.parse(config: config).options.hasOptions {
            return "ShadowTLS 的连接由 ShadowTLSStream 自己建立，"
                + "无法应用网络选项（interface-name/ip-version）"
        }
        if network == "grpc",
           TransportLayer.grpcPoolingEnabled(config: config, maps: maps) {
            return "ShadowTLS + gRPC 连接池未实现"
        }
        return nil
    }

    static func realityConfig(config: [String: String],
                              maps: [String: [String: String]]) -> RealityConfig? {
        guard let reality = maps["reality-opts"], !reality.isEmpty else { return nil }
        let publicKeyText = reality["public-key"] ?? reality["publicKey"] ?? ""
        guard let publicKey = base64URLDecode(publicKeyText), publicKey.count == 32 else {
            return nil
        }
        let shortIdText = reality["short-id"] ?? reality["shortId"] ?? ""
        let shortId = hexDecode(shortIdText) ?? []
        guard shortId.count <= 8 else { return nil }
        let serverName = (reality["server-name"] ?? reality["serverName"]
            ?? config["sni"] ?? config["servername"] ?? "")
            .trimmingCharacters(in: .whitespaces)
        return RealityConfig(publicKey: Data(publicKey),
                             shortId: Data(shortId),
                             serverName: serverName)
    }

    /// tcp / ws / grpc / h2 / quic / httpupgrade 都有原生传输层；其它 network 交回 Go。
    static func supports(config: [String: String],
                         maps: [String: [String: String]]) -> Bool {
        let network = (config["network"] ?? "tcp").lowercased()
        guard network == "tcp" || network.isEmpty || network == "ws"
                || network == "grpc" || network == "h2" || network == "quic"
                || network == "httpupgrade" else {
            return false
        }
        if unsupportedModifier(config: config, maps: maps) != nil { return false }
        // gRPC gun 连接池：参数非法明确拒绝；合法配置走 TransportLayer 的池化
        // 路径（连接复用 + max-connections/min-streams/max-streams 限流）。
        if network == "grpc" {
            if GRPCOptions.make(config: config, maps: maps).rejection != nil {
                return false
            }
        }
        // 节点级网络选项：非法值注册阶段拒绝；REALITY / QUIC / grpc 连接池
        // 的底层连接不经过共享 TCP 拨号层，配了就无法生效，同样拒绝。
        let netOptions = NetOptions.parse(config: config)
        if netOptions.error != nil { return false }
        let reality = realityConfig(config: config, maps: maps)
        if netOptions.options.hasOptions {
            if reality != nil || network == "quic" { return false }
            if network == "grpc",
               TransportLayer.grpcPoolingEnabled(config: config, maps: maps) {
                return false
            }
        }
        if reality != nil {
            // 本轮只做最常见的 REALITY + raw tcp。其它 network 明确拒绝，
            // 不做半支持。
            guard network == "tcp" || network.isEmpty else { return false }
        } else if config.bool("reality") || maps["reality-opts"] != nil {
            // 有 reality 字段但参数不合法：拒绝，不能按普通 TLS 连接。
            return false
        }
        if let fingerprint = config["client-fingerprint"],
           !fingerprint.trimmingCharacters(in: .whitespaces).isEmpty {
            let value = fingerprint.trimmingCharacters(in: .whitespaces).lowercased()
            // 只有 REALITY 走自写 TLS 才有 Chrome 形态；非 REALITY 用系统
            // TLS，不能假装实现了 client-fingerprint。
            if reality == nil || value != "chrome" { return false }
        }
        // 通用 TLS 修饰器：mTLS / ECH / pinning / name-cert-verify 由
        // BoringSSL 路径实现。配置本身不合法的节点在注册阶段就拒绝。
        let tls = ProxyTLS.from(config: config, server: config["server"] ?? "",
                                maps: maps)
        if tls.configError != nil { return false }
        if tls.needsBoringTLS {
            // REALITY 与 quic 的 TLS 不是这条路径：都明确拒绝，不静默忽略。
            if reality != nil || network == "quic" { return false }
        }
        if shadowTLSError(config: config, maps: maps, reality: reality,
                          network: network, tls: tls) != nil {
            return false
        }
        return true
    }

    private let name: String
    private let server: String
    private let port: UInt16
    private let password: String
    private let network: String
    private let config: [String: String]
    private let maps: [String: [String: String]]
    private let quicCore: QUICTransportCore?
    private let reality: RealityConfig?
    private let tls: ProxyTLS
    /// 节点级 mihomo 网络选项（interface-name / ip-version）；空 = 现行为。
    private let net: NetOptions
    private let configError: String?
    /// ShadowTLS v3 外层（nil = 普通系统 TLS/BoringTLS/REALITY 路径）。
    private let shadowTLS: ShadowTLSClientOptions?

    init(name: String, config: [String: String],
         maps: [String: [String: String]] = [:]) {
        self.name = name
        self.config = config
        self.maps = maps
        self.server = config["server"] ?? ""
        self.port = UInt16(config["port"] ?? "") ?? 0
        self.password = config["password"] ?? ""
        let networkValue = (config["network"] ?? "tcp").lowercased()
        self.network = networkValue
        let realityValue = Self.realityConfig(config: config, maps: maps)
        self.reality = realityValue
        let tlsValue = ProxyTLS.from(config: config, server: self.server, maps: maps)
        self.tls = tlsValue
        let netParsed = NetOptions.parse(config: config)
        self.net = netParsed.options
        let grpcPooled = networkValue == "grpc"
            && TransportLayer.grpcPoolingEnabled(config: config, maps: maps)
        let shadowParsed = ShadowTLSClientOptions.parse(
            config: config, maps: maps, server: self.server)
        self.shadowTLS = shadowParsed.options
        let shadowError = Self.shadowTLSError(config: config, maps: maps,
                                              reality: realityValue,
                                              network: networkValue, tls: tlsValue)
        if let modifier = Self.unsupportedModifier(config: config, maps: maps) {
            self.configError = "trojan 暂不支持修饰器 \(modifier)"
        } else if let shadowError {
            self.configError = "trojan \(shadowError)"
        } else if let netError = netParsed.error {
            self.configError = "trojan 网络选项无效：\(netError)"
        } else if netParsed.options.hasOptions && realityValue != nil {
            self.configError = "trojan REALITY 的底层 socket 由自写 TLS 建立，"
                + "无法应用网络选项（interface-name/ip-version），明确拒绝"
        } else if netParsed.options.hasOptions && networkValue == "quic" {
            self.configError = "trojan network=quic 走 QUIC（UDP），"
                + "无法应用 TCP 网络选项（interface-name/ip-version），明确拒绝"
        } else if netParsed.options.hasOptions && grpcPooled {
            self.configError = "trojan grpc 连接池共享底层连接，"
                + "无法按节点应用网络选项（interface-name/ip-version），明确拒绝"
        } else if realityValue != nil && networkValue != "tcp" && !networkValue.isEmpty {
            self.configError = "trojan REALITY 当前只支持 network=tcp"
        } else if (config["reality"] == nil && config.bool("reality"))
                    || (maps["reality-opts"] != nil && realityValue == nil) {
            self.configError = "trojan reality-opts 参数不合法"
        } else if let fp = config["client-fingerprint"],
                  !fp.trimmingCharacters(in: .whitespaces).isEmpty {
            let value = fp.trimmingCharacters(in: .whitespaces).lowercased()
            if realityValue == nil || value != "chrome" {
                self.configError = "trojan client-fingerprint=\(fp) 未实现（只有 REALITY 提供 Chrome 形态）"
            } else {
                self.configError = nil
            }
        } else if let tlsError = tlsValue.configError {
            self.configError = "trojan TLS 修饰器配置无效：\(tlsError)"
        } else if tlsValue.needsBoringTLS && (realityValue != nil || networkValue == "quic") {
            self.configError = "trojan REALITY/quic 的 TLS 不支持 mTLS/ECH/pinning/name-cert-verify"
        } else {
            self.configError = nil
        }
        if self.network == "quic" {
            let alpn = (config["alpn"] ?? "h3")
                .split(separator: ",")
                .map { $0.trimmingCharacters(in: .whitespaces) }
                .filter { !$0.isEmpty }
            self.quicCore = QUICTransportCore(host: self.server, port: self.port,
                                              alpn: alpn.isEmpty ? ["h3"] : alpn,
                                              skipVerify: config.bool("skip-cert-verify"))
        } else {
            self.quicCore = nil
        }
    }

    var upstreamServer: (host: String, port: UInt16)? { (server, port) }

    /// connectOver 只覆盖 network=tcp 的普通 TLS trojan；ws/grpc/h2/quic、
    /// REALITY、ShadowTLS 与通用 TLS 修饰器都另开连接，明确不支持链式。
    var supportsChaining: Bool {
        guard network == "tcp" || network.isEmpty else { return false }
        guard reality == nil, shadowTLS == nil,
              !tls.needsBoringTLS, tls.configError == nil else {
            return false
        }
        return true
    }

    /// 在已有底层流上做 Trojan：先 TLS，再发密码头和 CONNECT 目标。
    /// ws/grpc/h2 需要额外的传输层，暂不支持链式。
    func connectOver(base: ProxyStream, host: String, port targetPort: UInt16,
                     queue: DispatchQueue,
                     completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        if let configError {
            base.cancel()
            completion(.failure(DialerError.badConfig(configError)))
            return
        }
        if net.hasOptions {
            base.cancel()
            completion(.failure(DialerError.badConfig(
                "trojan 链式拨号无法应用网络选项（interface-name/ip-version）："
                + "底层连接由链式前置拨号器建立，明确拒绝而不是静默忽略")))
            return
        }
        guard network == "tcp" || network.isEmpty else {
            base.cancel()
            completion(.failure(DialerError.badConfig(
                "trojan network=\(network) 暂不支持链式拨号")))
            return
        }
        guard reality == nil else {
            base.cancel()
            completion(.failure(DialerError.badConfig(
                "trojan REALITY 暂不支持链式拨号")))
            return
        }
        guard shadowTLS == nil else {
            base.cancel()
            completion(.failure(DialerError.badConfig(
                "trojan ShadowTLS 暂不支持链式拨号（它自己开裸 socket 做握手）")))
            return
        }
        if tls.needsBoringTLS || tls.configError != nil {
            base.cancel()
            completion(.failure(DialerError.badConfig(
                "trojan 链式拨号暂不支持 mTLS/ECH/pinning/name-cert-verify")))
            return
        }
        guard !password.isEmpty else {
            base.cancel()
            completion(.failure(DialerError.badConfig("trojan 需要 password")))
            return
        }
        guard let addr = SOCKS5Address.encode(host: host, port: targetPort) else {
            base.cancel()
            completion(.failure(DialerError.badConfig("目标地址过长")))
            return
        }
        var headerBytes = passwordHeader()
        headerBytes.append(0x01)
        headerBytes.append(contentsOf: addr)
        headerBytes.append(contentsOf: [0x0D, 0x0A])
        let headerData = Data(headerBytes)
        let tls = ProxyTLS.from(config: config, server: server)
        TLSOverStream.connect(base: base, serverName: tls.serverName,
                              skipVerify: tls.skipVerify, alpn: tls.alpn,
                              queue: queue) { result in
            switch result {
            case .failure(let e):
                base.cancel()
                completion(.failure(e))
            case .success(let stream):
                stream.send(headerData) { error in
                    if let error {
                        stream.cancel()
                        completion(.failure(error))
                    } else {
                        completion(.success(stream))
                    }
                }
            }
        }
    }

    func connect(host: String, port targetPort: UInt16,
                 queue: DispatchQueue,
                 completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        connect(host: host, port: targetPort, queue: queue,
                timing: nil, completion: completion)
    }

    func connectTimed(host: String, port: UInt16, queue: DispatchQueue,
                      timing: @escaping @Sendable (Int) -> Void,
                      completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        connect(host: host, port: port, queue: queue,
                timing: timing, completion: completion)
    }

    private func connect(host: String, port targetPort: UInt16,
                         queue: DispatchQueue,
                         timing: (@Sendable (Int) -> Void)?,
                         completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        guard let addr = SOCKS5Address.encode(host: host, port: targetPort) else {
            completion(.failure(DialerError.badConfig("目标地址过长")))
            return
        }
        var header = passwordHeader()
        header.append(0x01)
        header.append(contentsOf: addr)
        header.append(contentsOf: [0x0D, 0x0A])
        let started = Date()
        openStream(header: Data(header), queue: queue) { result in
            if case .success = result, let timing {
                timing(Int(Date().timeIntervalSince(started) * 1000))
            }
            completion(result)
        }
    }

    /// UDP associate：Trojan 的 UDP 包复用这条流，包内自带目标地址。
    private func openUDPAssociate(queue: DispatchQueue,
                                  completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        var header = passwordHeader()
        header.append(0x03)              // CMD = UDP ASSOCIATE
        header.append(contentsOf: [0x01, 0, 0, 0, 0, 0, 0]) // 0.0.0.0:0
        header.append(contentsOf: [0x0D, 0x0A])
        openStream(header: Data(header), queue: queue, completion: completion)
    }

    private final class StreamBox: @unchecked Sendable {
        var stream: ProxyStream?
    }

    func udpTransport(host: String, port: UInt16,
                      queue: DispatchQueue) -> UDPFlowTransport? {
        guard !server.isEmpty, self.port > 0, !password.isEmpty else { return nil }
        let sem = DispatchSemaphore(value: 0)
        let box = StreamBox()
        openUDPAssociate(queue: queue) { result in
            if case .success(let stream) = result { box.stream = stream }
            sem.signal()
        }
        guard sem.wait(timeout: .now() + 5) == .success, let stream = box.stream else {
            return nil
        }
        return TrojanUDPTransport(stream: stream, queue: queue)
    }

    private func passwordHeader() -> [UInt8] {
        var header = Array(Self.sha224Hex(password).utf8)
        header.append(contentsOf: [0x0D, 0x0A])
        return header
    }

    private func openStream(header: Data, queue: DispatchQueue,
                            completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        guard !server.isEmpty, port > 0 else {
            completion(.failure(DialerError.badConfig("trojan 需要 server 与 port")))
            return
        }
        guard !password.isEmpty else {
            completion(.failure(DialerError.badConfig("trojan 需要 password")))
            return
        }
        if let configError {
            completion(.failure(DialerError.badConfig(configError)))
            return
        }
        if let reality {
            guard network == "tcp" || network.isEmpty else {
                completion(.failure(DialerError.badConfig(
                    "trojan REALITY 当前只支持 network=tcp")))
                return
            }
            openRealityStream(header: header, reality: reality,
                              queue: queue, completion: completion)
            return
        }
        guard network == "tcp" || network.isEmpty || network == "ws"
                || network == "grpc" || network == "h2" || network == "quic"
                || network == "httpupgrade" else {
            completion(.failure(DialerError.badConfig("trojan 暂不支持 network=\(network)")))
            return
        }

        // ShadowTLS v3：取代普通 TLS 作为外层，之后照常套 ws/grpc/h2/httpupgrade。
        if let shadowTLS {
            openShadowStream(header: header, config: shadowTLS,
                             queue: queue, completion: completion)
            return
        }

        if network == "quic" {
            guard let core = quicCore else {
                completion(.failure(DialerError.badConfig("trojan quic 未初始化")))
                return
            }
            let payload = header
            Task {
                do {
                    let stream = try await core.openStream()
                    try await stream.send(payload)
                    let wrapped = QUICProxyStream(stream: stream, queue: queue)
                    queue.async { completion(.success(wrapped)) }
                } catch {
                    queue.async {
                        completion(.failure(DialerError.transport("trojan quic: \(error)")))
                    }
                }
            }
            return
        }

        var tlsValue = tls
        if network == "grpc" || network == "h2" { tlsValue.alpn = ["h2"] }
        let tlsOptions = tlsValue
        if network == "grpc",
           TransportLayer.grpcPoolingEnabled(config: config, maps: maps) {
            // gun 连接池：底层 TLS/H2 连接由池复用，这里只提供建连工厂。
            let base = GRPCBaseFactory(
                key: TransportLayer.grpcBaseKey(server: server, port: port,
                                                tls: tlsOptions),
                open: { [server, port, tlsOptions, net] baseQueue, done in
                    ProxyTransport.connectStream(server: server, port: port,
                                                 tls: tlsOptions, net: net,
                                                 queue: baseQueue, completion: done)
                })
            TransportLayer.openPooledGRPC(
                config: config, maps: maps, server: server,
                sni: tlsOptions.serverName, scheme: "https",
                base: base, queue: queue
            ) { wrapped in
                switch wrapped {
                case .failure(let e):
                    completion(.failure(e))
                case .success(let inner):
                    inner.send(header) { err in
                        if let err { completion(.failure(err)); return }
                        completion(.success(inner))
                    }
                }
            }
            return
        }
        ProxyTransport.connectStream(server: server, port: port, tls: tlsOptions,
                                     net: net, queue: queue) { result in
            switch result {
            case .failure(let e):
                completion(.failure(e))
            case .success(let stream):
                // HTTPUpgrade：HTTP/1.1 Upgrade 之后是裸字节流（V2Ray
                // httpupgrade，mihomo 的 `network: httpupgrade`）。与 VMess 共用
                // 同一份升级实现（ws-opts 提供 path/host/headers）。
                if self.network == "httpupgrade" {
                    let ws = WebSocketOptions.make(config: self.config, maps: self.maps,
                                                   server: self.server,
                                                   sni: tlsOptions.serverName)
                    VMessHTTPUpgrade.open(conn: stream, path: ws.path, host: ws.host,
                                          headers: ws.headers,
                                          handshake: Data(), maxEarlyData: 0,
                                          headerName: "", queue: queue) { upgraded in
                        switch upgraded {
                        case .failure(let e):
                            completion(.failure(e))
                        case .success(let (inner, _)):
                            inner.send(header) { err in
                                if let err { completion(.failure(err)); return }
                                completion(.success(inner))
                            }
                        }
                    }
                    return
                }
                TransportLayer.wrap(conn: stream,
                                    config: self.config, maps: self.maps,
                                    server: self.server, sni: tlsOptions.serverName,
                                    scheme: "https", queue: queue) { wrapped in
                    switch wrapped {
                    case .failure(let e):
                        completion(.failure(e))
                    case .success(let inner):
                        inner.send(header) { err in
                            if let err { completion(.failure(err)); return }
                            completion(.success(inner))
                        }
                    }
                }
            }
        }
    }

    private func openRealityStream(header: Data, reality: RealityConfig,
                                   queue: DispatchQueue,
                                   completion: @escaping @Sendable
                                   (Result<ProxyStream, Error>) -> Void) {
        let alpn = (config["alpn"] ?? "")
            .split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
        let sni = reality.serverName.isEmpty ? server : reality.serverName
        let tls = RealityTLSStream(host: server, port: port, sni: sni,
                                   publicKey: reality.publicKey,
                                   shortId: reality.shortId.isEmpty ? nil : reality.shortId,
                                   alpn: alpn.isEmpty ? nil : alpn)
        let adapter = RealityTLSProxyStream(stream: tls, queue: queue)
        let once = OnceFlag()
        tls.whenReady { [weak self] error in
            guard let self, once.fire() else { return }
            if let error {
                queue.async { completion(.failure(error)) }
                return
            }
            tls.sendBytes(header) { error in
                if let error {
                    tls.cancel()
                    queue.async { completion(.failure(error)) }
                    return
                }
                queue.async { completion(.success(adapter)) }
            }
        }
    }

    /// ShadowTLS v3：外层握手到掩蔽站点，握手后发 Trojan 密码头；ws/grpc/h2/
    /// httpupgrade 与普通 TLS 路径共用同一套 TransportLayer 封装。
    private func openShadowStream(header: Data, config: ShadowTLSClientOptions,
                                  queue: DispatchQueue,
                                  completion: @escaping @Sendable
                                  (Result<ProxyStream, Error>) -> Void) {
        ShadowTLSStream.connect(host: server, port: port, sni: config.host,
                                password: config.password, version: config.version,
                                skipVerify: config.skipVerify, queue: queue) {
            [weak self] result in
            guard let self else { return }
            switch result {
            case .failure(let error):
                completion(.failure(error))
            case .success(let base):
                if self.network == "httpupgrade" {
                    let ws = WebSocketOptions.make(config: self.config,
                                                   maps: self.maps,
                                                   server: self.server,
                                                   sni: config.host)
                    VMessHTTPUpgrade.open(conn: base, path: ws.path, host: ws.host,
                                          headers: ws.headers,
                                          handshake: Data(), maxEarlyData: 0,
                                          headerName: "", queue: queue) { upgraded in
                        switch upgraded {
                        case .failure(let e):
                            completion(.failure(e))
                        case .success(let (inner, _)):
                            inner.send(header) { err in
                                if let err { completion(.failure(err)); return }
                                completion(.success(inner))
                            }
                        }
                    }
                    return
                }
                TransportLayer.wrap(conn: base,
                                    config: self.config, maps: self.maps,
                                    server: self.server, sni: config.host,
                                    scheme: "https", queue: queue) { wrapped in
                    switch wrapped {
                    case .failure(let e):
                        completion(.failure(e))
                    case .success(let inner):
                        inner.send(header) { err in
                            if let err { completion(.failure(err)); return }
                            completion(.success(inner))
                        }
                    }
                }
            }
        }
    }

    static func base64URLDecode(_ text: String) -> [UInt8]? {
        var s = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !s.isEmpty else { return nil }
        s = s.replacingOccurrences(of: "-", with: "+")
             .replacingOccurrences(of: "_", with: "/")
        while s.count % 4 != 0 { s += "=" }
        guard let data = Data(base64Encoded: s) else { return nil }
        return [UInt8](data)
    }

    static func hexDecode(_ text: String) -> [UInt8]? {
        let t = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard t.count % 2 == 0 else { return nil }
        var out: [UInt8] = []
        var i = t.startIndex
        while i < t.endIndex {
            let j = t.index(i, offsetBy: 2)
            guard let b = UInt8(t[i..<j], radix: 16) else { return nil }
            out.append(b)
            i = j
        }
        return out
    }

    static func sha224Hex(_ s: String) -> String {
        let bytes = Array(s.utf8)
        var digest = [UInt8](repeating: 0, count: Int(CC_SHA224_DIGEST_LENGTH))
        _ = bytes.withUnsafeBytes { buf in
            CC_SHA224(buf.baseAddress, CC_LONG(bytes.count), &digest)
        }
        return digest.map { String(format: "%02x", $0) }.joined()
    }
}
