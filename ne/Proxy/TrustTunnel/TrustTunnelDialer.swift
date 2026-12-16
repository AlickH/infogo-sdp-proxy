import Foundation
import FlameShared

/// 原生 TrustTunnel 客户端（HTTP/2 / HTTP/3 CONNECT）。
///
/// 协议：https://github.com/trusttunnel/trusttunnel （Apache-2.0）。
/// H2（ALPN h2）与 H3（ALPN h3，`quic: true`）都支持 TCP 与 UDP `_udp2`；
/// `quic` 模式不会静默降级成 H2。
final class TrustTunnelDialer: ProxyDialer, @unchecked Sendable {
    static var types: [String] { ["trusttunnel"] }

    private let server: String
    private let port: UInt16
    private let username: String
    private let password: String
    private let sni: String
    private let skipCertVerify: Bool
    private let quic: Bool
    private let alpn: String
    private let udpEnabled: Bool
    private let clientFingerprint: String
    /// 已解码的 ECHConfigList（H2 与 H3 共用同一份配置）。
    private let echConfigList: Data?
    /// 证书 DER SHA-256 指纹（64 位十六进制；H2 走 BoringTLS，H3 走 SwiftQUIC）。
    private let pinnedFingerprint: String?
    /// H2 的 ECH / fingerprint 走 BoringTLS：这里存好 ProxyTLS。
    private let h2TLS: ProxyTLS?
    private let net: NetOptions
    private let configError: String?

    private let lock = NSLock()
    /// 连接池。默认 1 条，`max-connections` 可调；每条约 H2/H3 连接可承载多 stream。
    private var clients: [HTTP2Client] = []
    private var h3Clients: [TrustTunnelH3Client] = []
    private var roundRobin = 0
    private let maxConnections: Int
    private let minStreams: Int
    private let maxStreams: Int
    private let healthCheckEnabled: Bool
    private var h2Active: [ObjectIdentifier: Int] = [:]
    private var healthTimer: DispatchSourceTimer?
    private let healthQueue = DispatchQueue(label: "trusttunnel.health")
    // _udp2/_icmp 关联建立与传输包装共用实例级串行队列，不再按单次关联新建队列。
    private let udpOpenQueue = DispatchQueue(label: "trusttunnel.udp.open")
    private let icmpOpenQueue = DispatchQueue(label: "trusttunnel.icmp.open")
    private let udpTransportQueue = DispatchQueue(label: "trusttunnel.udp")
    private let icmpTransportQueue = DispatchQueue(label: "trusttunnel.icmp")

    private static let logPrefix = "trusttunnel"

    init(name: String, config: [String: String],
         maps: [String: [String: String]] = [:]) {
        let server = (config["server"] ?? "").trimmingCharacters(in: .whitespaces)
        let port = UInt16((config["port"] ?? "").trimmingCharacters(in: .whitespaces)) ?? 0
        let username = (config["username"] ?? config["user"] ?? "")
            .trimmingCharacters(in: .whitespaces)
        let password = (config["password"] ?? config["pass"] ?? "")
            .trimmingCharacters(in: .whitespaces)
        let sni = (config["sni"] ?? config["servername"] ?? "")
            .trimmingCharacters(in: .whitespaces)
        let alpn = (config["alpn"] ?? "").lowercased()
        let quic = config.bool("quic")
        // 与 mihomo/base 的零值一致：没有显式 udp: true 就不启用 UDP。
        let udpEnabled = config.bool("udp")
        let netParsed = NetOptions.parse(config: config)

        var error: String?
        if server.isEmpty {
            error = "trusttunnel 需要 server"
        } else if port == 0 {
            error = "trusttunnel 需要 port"
        } else if let netError = netParsed.error {
            error = "trusttunnel 网络选项无效：\(netError)"
        } else {
            error = TrustTunnelProtocol.alpnValidationError(configured: alpn,
                                                            quic: quic)
        }
        var echConfigList: Data?
        var h2TLS: ProxyTLS?
        var fingerprintProfile = ""
        var pinnedSHA256: String?
        if error == nil {
            let parsed = Self.parseTLSModifiers(
                config: config, maps: maps, server: server,
                sni: sni.isEmpty ? server : sni,
                skipVerify: config.bool("skip-cert-verify"), quic: quic)
            echConfigList = parsed.ech.configList
            h2TLS = parsed.h2TLS
            fingerprintProfile = parsed.fingerprintProfile ?? ""
            pinnedSHA256 = parsed.pinnedSHA256
            error = parsed.error
        }

        self.server = server
        self.port = port
        self.username = username
        self.password = password
        self.sni = sni.isEmpty ? server : sni
        self.skipCertVerify = config.bool("skip-cert-verify")
        self.quic = quic
        self.alpn = alpn
        self.udpEnabled = udpEnabled
        self.clientFingerprint = fingerprintProfile
        self.echConfigList = echConfigList
        self.pinnedFingerprint = pinnedSHA256
        self.h2TLS = h2TLS
        self.net = netParsed.options
        self.configError = error
        var maxConnections = Int((config["max-connections"] ?? "")
            .trimmingCharacters(in: .whitespaces)) ?? 0
        var minStreams = Int((config["min-streams"] ?? "")
            .trimmingCharacters(in: .whitespaces)) ?? 0
        var maxStreams = Int((config["max-streams"] ?? "")
            .trimmingCharacters(in: .whitespaces)) ?? 0
        if maxConnections == 0 && minStreams == 0 && maxStreams == 0 {
            // mihomo PoolClient 的默认值。
            maxConnections = 8
            minStreams = 5
        }
        self.maxConnections = max(0, min(maxConnections, 32))
        self.minStreams = max(0, minStreams)
        self.maxStreams = max(0, maxStreams)
        self.healthCheckEnabled = config.bool("health-check")
        if healthCheckEnabled {
            startHealthTimer()
        }
    }

    deinit {
        healthTimer?.cancel()
        healthTimer = nil
        resetPooledConnections()
    }

    func resetPooledConnections() {
        lock.lock()
        let h2 = clients
        let h3 = h3Clients
        clients.removeAll()
        h3Clients.removeAll()
        lock.unlock()
        for c in h2 { c.close() }
        for c in h3 { c.close() }
    }

    static func supports(config: [String: String],
                         maps: [String: [String: String]]) -> Bool {
        let server = (config["server"] ?? "").trimmingCharacters(in: .whitespaces)
        guard !server.isEmpty,
              let port = UInt16((config["port"] ?? "").trimmingCharacters(in: .whitespaces)),
              port > 0 else { return false }
        if NetOptions.parse(config: config).error != nil { return false }
        let quic = config.bool("quic")
        let alpn = (config["alpn"] ?? "").lowercased()
        if let error = TrustTunnelProtocol.alpnValidationError(
            configured: alpn, quic: quic) {
            Diag.log("trusttunnel", error + "；节点拒绝注册")
            return false
        }
        let sni = (config["sni"] ?? config["servername"] ?? "")
            .trimmingCharacters(in: .whitespaces)
        let parsed = parseTLSModifiers(
            config: config, maps: maps, server: server,
            sni: sni.isEmpty ? server : sni,
            skipVerify: config.bool("skip-cert-verify"), quic: quic)
        if let error = parsed.error {
            Diag.log("trusttunnel", error + "；节点拒绝注册")
            return false
        }
        return true
    }

    /// `ech-opts` / `client-fingerprint` 的解析与组合校验。
    ///
    /// `supports()` 与 `init` 共用这一份判断，避免「注册放行、连的时候才报错」
    /// 或两处语义漂移。ECH 语义与 mihomo `adapter/outbound/ech.go` 一致：
    /// `enable=true` 必须有 `config`（直接给 base64 ECHConfigList；不做 DNS
    /// HTTPS 记录查询），非法 base64/未知字段/query-server-name 明确拒绝。
    private static func parseTLSModifiers(
        config: [String: String], maps: [String: [String: String]],
        server: String, sni: String, skipVerify: Bool, quic: Bool
    ) -> (ech: QUICEchOptions, fingerprintProfile: String?, h2TLS: ProxyTLS?, pinnedSHA256: String?, error: String?) {
        let ech = QUICEchOptions.parse(maps: maps)
        if let error = ech.configError {
            return (ech, nil, nil, nil, "trusttunnel \(error)")
        }
        let rawClientFP = (config["client-fingerprint"] ?? "")
            .trimmingCharacters(in: .whitespaces)
        if !rawClientFP.isEmpty {
            if quic {
                // QUIC 的 ClientHello 由 QUICTLSBridge 生成，没有 uTLS 入口：
                // 配了指纹只能忽略或明确拒绝，忽略等于静默降级。
                return (ech, nil, nil, nil,
                        "trusttunnel client-fingerprint=\(rawClientFP) 不支持 "
                        + "quic=true/H3：QUIC ClientHello 由 QUICTLSBridge 生成，"
                        + "没有 uTLS 指纹入口")
            }
            guard let profile = ClientFingerprint.normalize(rawClientFP) else {
                return (ech, nil, nil, nil,
                        "trusttunnel client-fingerprint=\(rawClientFP) 未实现"
                        + "（支持 chrome / firefox / safari / random 等常见指纹）")
            }
            if ech.configList != nil {
                return (ech, nil, nil, nil,
                        "trusttunnel client-fingerprint 不能与 ech-opts 叠加："
                        + "自建 ClientHello 与 BoringTLS ECH 占同一条 ClientHello")
            }
            let conflicting = ["certificate", "private-key", "fingerprint",
                               "name-cert-verify"]
            if let key = conflicting.first(where: {
                !(config[$0] ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
                    .isEmpty
            }) {
                return (ech, nil, nil, nil,
                        "trusttunnel client-fingerprint 不能与 \(key) 叠加："
                        + "自建指纹引擎没有 BoringTLS 的 mTLS/pinning/name-cert-verify 入口")
            }
            return (ech, profile, nil, nil, nil)
        }
        // TrustTunnel 尚未接入 mTLS / name-cert-verify，明确拒绝避免静默忽略。
        let unsupportedTLSKeys = ["certificate", "private-key", "name-cert-verify"]
        if let key = unsupportedTLSKeys.first(where: {
            !(config[$0] ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
                .isEmpty
        }) {
            return (ech, nil, nil, nil,
                    "trusttunnel 尚未接入 \(key) TLS 修饰器（拒绝静默忽略）")
        }
        // 证书 SHA-256 pinning（64 位十六进制，可带冒号）
        let rawPin = (config["fingerprint"] ?? "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        var pinnedSHA256: String?
        if !rawPin.isEmpty {
            let normalized = rawPin.replacingOccurrences(of: ":", with: "").lowercased()
            guard normalized.count == 64, normalized.allSatisfy({ $0.isHexDigit }) else {
                return (ech, nil, nil, nil,
                        "trusttunnel fingerprint 必须是 64 位十六进制 SHA-256（收到 \(rawPin)）")
            }
            pinnedSHA256 = normalized
        }
        guard !quic, (ech.configList != nil || pinnedSHA256 != nil) else {
            return (ech, nil, nil, pinnedSHA256, nil)
        }
#if BORING_TLS
        var tlsConfig: [String: String] = [
            "sni": sni,
            "skip-cert-verify": skipVerify ? "true" : "false",
        ]
        if let pinnedSHA256 { tlsConfig["fingerprint"] = pinnedSHA256 }
        var tls = ProxyTLS.from(config: tlsConfig, server: server)
        tls.alpn = TrustTunnelProtocol.alpn(quic: false)
        tls.echConfigList = ech.configList
        return (ech, nil, tls, pinnedSHA256, nil)
#else
        return (ech, nil, nil, nil,
                "trusttunnel ech-opts/fingerprint 需要启用 BoringTLS 的构建"
                + "（当前构建未定义 BORING_TLS）")
#endif
    }

    func connect(host: String, port targetPort: UInt16,
                 queue: DispatchQueue,
                 completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        openStream(host: host, port: targetPort, queue: queue,
                   completion: completion)
    }

    func udpTransport(host: String, port: UInt16,
                      queue: DispatchQueue) -> UDPFlowTransport? {
        guard configError == nil, udpEnabled else { return nil }
        let semaphore = DispatchSemaphore(value: 0)
        let box = StreamBox()
        openStream(host: host, port: port,
                   authority: TrustTunnelProtocol.udpMagicAddress,
                   queue: udpOpenQueue) { result in
            if case .success(let stream) = result {
                if !box.accept(stream) {
                    // 超时后才到达的异步回调必须主动 cancel，防止泄漏流。
                    stream.cancel()
                    return
                }
            }
            semaphore.signal()
        }
        if semaphore.wait(timeout: .now() + 5) == .timedOut {
            if let late = box.markTimedOut() { late.cancel() }
            Diag.log(Self.logPrefix, "UDP \(host):\(port) 建立 _udp2 超时")
            return nil
        }
        guard let stream = box.takeStream() else {
            Diag.log(Self.logPrefix, "UDP \(host):\(port) 建立 _udp2 失败")
            return nil
        }
        return TrustTunnelUDPTransport(stream: stream,
                                       queue: udpTransportQueue)
    }

    /// ICMP 多路复用（PROTOCOL.md §7）：CONNECT `_icmp` 流，载荷即
    /// §7.3/§7.4 的定长 echo 头（由 TrustTunnelICMPTransport 从 IP 包
    /// 拆字段/合成 IP 包）。与 udpEnabled 无关：ICMP 转发是数据面独立
    /// 开关，这里只要求节点配置本身合法。同步等待建流（与 udpTransport
    /// 同形态）；数据面接线缺的那根线见本文件末尾的报告注记。
    func icmpTransport(queue: DispatchQueue) -> TrustTunnelICMPTransport? {
        guard configError == nil else { return nil }
        let semaphore = DispatchSemaphore(value: 0)
        let box = StreamBox()
        openStream(host: TrustTunnelProtocol.icmpMagicAddress, port: 0,
                   authority: TrustTunnelProtocol.icmpMagicAddress,
                   queue: icmpOpenQueue) { result in
            if case .success(let stream) = result {
                if !box.accept(stream) {
                    stream.cancel()
                    return
                }
            }
            semaphore.signal()
        }
        if semaphore.wait(timeout: .now() + 5) == .timedOut {
            if let late = box.markTimedOut() { late.cancel() }
            Diag.log(Self.logPrefix, "ICMP 建立 _icmp 超时")
            return nil
        }
        guard let stream = box.takeStream() else {
            Diag.log(Self.logPrefix, "ICMP 建立 _icmp 失败")
            return nil
        }
        return TrustTunnelICMPTransport(stream: stream,
                                        queue: icmpTransportQueue)
    }

    var upstreamServer: (host: String, port: UInt16)? {
        guard !server.isEmpty, port > 0 else { return nil }
        return (server, port)
    }

    // MARK: - 连接

    private func openStream(host: String, port: UInt16,
                            authority: String? = nil,
                            queue: DispatchQueue,
                            completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        if let configError {
            queue.async { completion(.failure(DialerError.badConfig(configError))) }
            return
        }
        let connectAuthority = authority
            ?? TrustTunnelProtocol.authority(host: host, port: port)
        if quic {
            openH3Stream(authority: connectAuthority,
                         queue: queue, completion: completion)
        } else {
            let extraHeaders = TrustTunnelProtocol.extraConnectHeaders(
                username: username, password: password,
                userAgent: "macOS SDP")
            let c = preparedClient()
            noteH2Start(c)
            c.openConnect(authority: connectAuthority,
                          extraHeaders: extraHeaders,
                          manualReceiveWindow: true) { result in
                switch result {
                case .failure(let error):
                    self.noteH2End(c)
                    queue.async {
                        completion(.failure(DialerError.transport(
                            "TrustTunnel H2 CONNECT \(connectAuthority) 失败：\(error.localizedDescription)")))
                    }
                case .success(let request):
                    let stream = TrustTunnelStream(
                        request: request, queue: queue,
                        onClose: { [weak self] in self?.noteH2End(c) },
                        acknowledgeConsumed: { request.acknowledgeConsumed($0) },
                        maxBufferedBytes: HTTP2Client.tunnelReceiveWindow)
                    stream.start { result in
                        completion(result)
                    }
                }
            }
        }
    }

    private func openH3Stream(
        authority: String,
        queue: DispatchQueue,
        completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void
    ) {
        let headers = TrustTunnelProtocol.h3ConnectHeaders(
            authority: authority, username: username,
            password: password, userAgent: "macOS SDP")
        let client = preparedH3Client()
        client.openConnect(headers: headers) { result in
            switch result {
            case .failure(let error):
                queue.async {
                    completion(.failure(DialerError.transport(
                        "TrustTunnel H3 CONNECT \(authority) 失败：\(error.localizedDescription)")))
                }
            case .success(let request):
                let stream = TrustTunnelStream(request: request, queue: queue)
                stream.start { result in
                    completion(result)
                }
            }
        }
    }

    /// 按 mihomo PoolClient 的语义选 H2 连接：优先负载最低的；
    /// 连接数未满且当前连接超过 min-streams 时新建。
    private func preparedClient() -> HTTP2Client {
        lock.lock()
        if clients.isEmpty {
            let fresh = makeH2Client()
            clients.append(fresh)
        }
        let selected = clients.min { a, b in
            (h2Active[ObjectIdentifier(a)] ?? 0) < (h2Active[ObjectIdentifier(b)] ?? 0)
        } ?? clients[0]
        let count = h2Active[ObjectIdentifier(selected)] ?? 0
        if count == 0 {
            lock.unlock()
            return selected
        }
        if maxConnections > 0 {
            if clients.count >= maxConnections || count < minStreams {
                lock.unlock()
                return selected
            }
        } else if maxStreams > 0 && count < maxStreams {
            lock.unlock()
            return selected
        }
        let fresh = makeH2Client()
        clients.append(fresh)
        lock.unlock()
        return fresh
    }

    private func makeH2Client() -> HTTP2Client {
        let bridgeFactory = makeH2TLSBridgeFactory()
        let fresh = HTTP2Client(host: server, port: port, sni: sni,
                                privateKeyDER: nil, certificateDER: nil,
                                pinnedServerKeyDER: nil,
                                skipVerify: skipCertVerify,
                                allowMissingALPN: true,
                                initialReceiveWindow: HTTP2Client.tunnelReceiveWindow,
                                bridgeFactory: bridgeFactory)
        fresh.onFailure = { [weak self] _ in self?.dropH2(fresh) }
        return fresh
    }

    /// H2 的 TLS 后端选择：
    ///   - 默认（无修饰器）：nil → HTTP2Client 自己的 HTTP2TLSStream，行为不变；
    ///   - ech-opts：BoringTLS（TLS 记录层在 ProxyStream 上，ECH 由 BoringTLS 走）；
    ///   - client-fingerprint=chrome：RealityTLS 通用 Chrome ClientHello 引擎。
    private func makeH2TLSBridgeFactory() -> ((DispatchQueue) -> H2TLSBridge)? {
        if let h2TLS {
#if BORING_TLS
            let echRequested = h2TLS.echConfigList != nil
            return { [weak self] queue in
                let dialer = self
                return H2ProxyStreamTLSBridge(queue: queue) { done in
                    guard let dialer else {
                        done(.failure(DialerError.transport(
                            "trusttunnel dialer 已释放")))
                        return
                    }
                    ProxyTransport.connectStream(server: dialer.server,
                                                 port: dialer.port,
                                                 tls: h2TLS, net: dialer.net,
                                                 queue: queue) { result in
                        if echRequested, case .success(let stream) = result,
                           let boring = stream as? BoringTLSStream {
                            Diag.log(Self.logPrefix,
                                     "H2 ECH_ACCEPTED=\(boring.echAccepted ? 1 : 0)")
                        }
                        done(result)
                    }
                }
            }
#else
            return nil
#endif
        }
        if !clientFingerprint.isEmpty {
            let profile = clientFingerprint
            return { [weak self] queue in
                let dialer = self
                let alpnBox = NegotiatedALPNBox()
                return H2ProxyStreamTLSBridge(
                    queue: queue, negotiatedALPN: { alpnBox.get() }
                ) { done in
                    guard let dialer else {
                        done(.failure(DialerError.transport(
                            "trusttunnel dialer 已释放")))
                        return
                    }
                    var sniValue: String? = dialer.sni
                    var v4 = in_addr()
                    var v6 = in6_addr()
                    if inet_pton(AF_INET, dialer.sni, &v4) == 1
                        || inet_pton(AF_INET6, dialer.sni, &v6) == 1 {
                        sniValue = nil
                    }
                    let reality = RealityTLSStream(
                        host: dialer.server, port: dialer.port, sni: sniValue,
                        alpn: ["h2", "http/1.1"],
                        skipVerify: dialer.skipCertVerify,
                        profile: profile)
                    let stream = RealityTLSProxyStream(stream: reality, queue: queue)
                    reality.whenReady { error in
                        queue.async {
                            if let error {
                                stream.cancel()
                                done(.failure(error))
                                return
                            }
                            let negotiated = reality.negotiatedALPN
                            if !negotiated.isEmpty, negotiated != "h2" {
                                stream.cancel()
                                done(.failure(DialerError.badConfig(
                                    "trusttunnel client-fingerprint 握手协商的 ALPN 是 "
                                    + "\(negotiated)，H2 需要 h2")))
                                return
                            }
                            Diag.log(Self.logPrefix, "H2 CLIENT_FINGERPRINT=\(profile)")
                            alpnBox.set(negotiated)
                            done(.success(stream))
                        }
                    }
                }
            }
        }
        if net.hasOptions {
            var plainTLS = ProxyTLS.from(
                config: ["sni": sni,
                         "skip-cert-verify": skipCertVerify ? "true" : "false"],
                server: server)
            plainTLS.alpn = TrustTunnelProtocol.alpn(quic: false)
            let tlsOptions = plainTLS
            return { [weak self] queue in
                let dialer = self
                return H2ProxyStreamTLSBridge(queue: queue) { done in
                    guard let dialer else {
                        done(.failure(DialerError.transport(
                            "trusttunnel dialer 已释放")))
                        return
                    }
                    ProxyTransport.connectStream(server: dialer.server,
                                                 port: dialer.port,
                                                 tls: tlsOptions, net: dialer.net,
                                                 queue: queue, completion: done)
                }
            }
        }
        return nil
    }

    /// H3 先保持单连接多 stream；池化只在 H2 做，避免 QUIC 连接数不可控。
    private func preparedH3Client() -> TrustTunnelH3Client {
        lock.lock()
        if let existing = h3Clients.first {
            lock.unlock()
            return existing
        }
        let fresh = TrustTunnelH3Client(server: server, port: port, sni: sni,
                                        skipVerify: skipCertVerify,
                                        echConfigList: echConfigList,
                                        pinnedFingerprint: pinnedFingerprint,
                                        net: net)
        fresh.onFailure = { [weak self] _ in self?.dropH3(fresh) }
        h3Clients.append(fresh)
        lock.unlock()
        return fresh
    }

    private func noteH2Start(_ client: HTTP2Client) {
        lock.lock()
        let key = ObjectIdentifier(client)
        h2Active[key] = (h2Active[key] ?? 0) + 1
        lock.unlock()
    }

    private func noteH2End(_ client: HTTP2Client) {
        lock.lock()
        let key = ObjectIdentifier(client)
        let n = (h2Active[key] ?? 1) - 1
        if n <= 0 { h2Active.removeValue(forKey: key) } else { h2Active[key] = n }
        lock.unlock()
    }

    private func dropH2(_ client: HTTP2Client) {
        lock.lock()
        clients.removeAll { $0 === client }
        h2Active.removeValue(forKey: ObjectIdentifier(client))
        lock.unlock()
        client.close()
    }

    private func dropH3(_ client: TrustTunnelH3Client) {
        lock.lock()
        h3Clients.removeAll { $0 === client }
        lock.unlock()
        client.close()
    }

    private func startHealthTimer() {
        let timer = DispatchSource.makeTimerSource(queue: healthQueue)
        timer.schedule(deadline: .now() + 7, repeating: 7)
        timer.setEventHandler { [weak self] in self?.runHealthCheck() }
        timer.resume()
        healthTimer = timer
    }

    private func runHealthCheck() {
        lock.lock()
        // 仅对当前无在途活跃流的空闲 H2 连接发探测，避免探针超时误杀活跃流。
        let idleH2 = clients.filter { (h2Active[ObjectIdentifier($0)] ?? 0) == 0 }
        let h3 = h3Clients
        lock.unlock()
        for client in idleH2 { checkH2(client) }
        for client in h3 { checkH3(client) }
    }

    private func checkH2(_ client: HTTP2Client) {
        let headers = TrustTunnelProtocol.extraConnectHeaders(
            username: username, password: password, userAgent: "macOS SDP")
        let once = HealthOnce()
        let timeout = DispatchWorkItem { [weak self, weak client] in
            guard let self, let client, once.fire() else { return }
            self.dropH2(client)
        }
        // 健康检查超时取规范默认值 7s（PROTOCOL.md 参数表 health check timeout 7000ms）。
        healthQueue.asyncAfter(deadline: .now() + 7, execute: timeout)
        client.openConnect(authority: TrustTunnelProtocol.healthCheckMagicAddress,
                           extraHeaders: headers) { [weak self, weak client] result in
            guard let self, let client else { return }
            switch result {
            case .failure:
                if once.fire() { timeout.cancel(); self.dropH2(client) }
            case .success(let request):
                request.install(
                    onHeaders: { fields in
                        guard once.fire() else { return }
                        timeout.cancel()
                        let status = fields.first { $0.0 == ":status" }
                            .flatMap { Int($0.1) } ?? 0
                        request.cancel()
                        if !TrustTunnelProtocol.isSuccessStatus(status) {
                            self.dropH2(client)
                        }
                    },
                    onBody: { _ in },
                    onFailure: { _ in
                        if once.fire() { timeout.cancel(); self.dropH2(client) }
                    },
                    onFinish: {})
            }
        }
    }

    private func checkH3(_ client: TrustTunnelH3Client) {
        let headers = TrustTunnelProtocol.h3ConnectHeaders(
            authority: TrustTunnelProtocol.healthCheckMagicAddress,
            username: username, password: password, userAgent: "macOS SDP")
        let once = HealthOnce()
        let timeout = DispatchWorkItem { [weak self, weak client] in
            guard let self, let client, once.fire() else { return }
            self.dropH3(client)
        }
        healthQueue.asyncAfter(deadline: .now() + 7, execute: timeout)
        client.openConnect(headers: headers) { [weak self, weak client] result in
            guard let self, let client else { return }
            switch result {
            case .failure:
                if once.fire() { timeout.cancel(); self.dropH3(client) }
            case .success(let request):
                request.install(
                    onHeaders: { fields in
                        guard once.fire() else { return }
                        timeout.cancel()
                        let status = fields.first { $0.0 == ":status" }
                            .flatMap { Int($0.1) } ?? 0
                        request.cancel()
                        if !TrustTunnelProtocol.isSuccessStatus(status) {
                            self.dropH3(client)
                        }
                    },
                    onBody: { _ in },
                    onFailure: { _ in
                        if once.fire() { timeout.cancel(); self.dropH3(client) }
                    },
                    onFinish: {})
            }
        }
    }
}

/// health-check 的单次完成标记：超时与响应只能有一个生效。
private final class HealthOnce: @unchecked Sendable {
    private let lock = NSLock()
    private var done = false
    func fire() -> Bool {
        lock.lock(); defer { lock.unlock() }
        if done { return false }
        done = true
        return true
    }
}

private protocol TrustTunnelRequest: AnyObject {
    func install(onHeaders: @escaping ([(String, String)]) -> Void,
                 onBody: @escaping (Data) -> Void,
                 onFailure: @escaping (Error) -> Void,
                 onFinish: @escaping () -> Void)
    func sendBody(_ data: Data, completion: @escaping (Error?) -> Void)
    func finishSend()
    func cancel()
}

extension HTTP2Request: TrustTunnelRequest {}

/// 把 `HTTP3Request` 的带 datagram 的 install 收窄成和 H2 一致的接口。
private final class TrustTunnelH3Request: TrustTunnelRequest, @unchecked Sendable {
    private let request: HTTP3Request

    init(_ request: HTTP3Request) {
        self.request = request
    }

    func install(onHeaders: @escaping ([(String, String)]) -> Void,
                 onBody: @escaping (Data) -> Void,
                 onFailure: @escaping (Error) -> Void,
                 onFinish: @escaping () -> Void) {
        request.install(onHeaders: onHeaders, onBody: onBody,
                        onDatagram: { _ in }, onFailure: onFailure,
                        onFinish: onFinish)
    }

    func sendBody(_ data: Data, completion: @escaping (Error?) -> Void) {
        request.sendBody(data, completion: completion)
    }

    func finishSend() {
        request.finishSend()
    }

    func cancel() {
        request.cancel()
    }
}

/// TrustTunnel 的 HTTP/3 连接。一条 QUIC 连接承载多条请求流；
/// `_udp2` 与 TCP 共用同一套 CONNECT 语义，只是 authority 不同。
private final class TrustTunnelH3Client: @unchecked Sendable {
    private let connection: SwiftQUICConnection
    private let h3: HTTP3Client
    private let queue: DispatchQueue

    private var started = false
    private var ready = false
    private var failed: Error?
    private var pending: [(headers: [(String, String)],
                           completion: (Result<TrustTunnelRequest, Error>) -> Void)] = []

    var onFailure: ((Error) -> Void)?

    private let echRequested: Bool

    init(server: String, port: UInt16, sni: String, skipVerify: Bool,
         echConfigList: Data?, pinnedFingerprint: String? = nil,
         net: NetOptions = NetOptions()) {
        var configuration = SwiftQUICConnection.Configuration(
            alpn: TrustTunnelProtocol.alpn(quic: true))
        // rustls 会把 IP 当 SNI 视为非法扩展；只有域名形态才发送。
        if !sni.isEmpty, !Self.isIPLiteral(sni) {
            configuration.serverName = sni
        }
        configuration.insecure = skipVerify
        configuration.pinnedCertificateSHA256 = pinnedFingerprint
        configuration.interfaceName = net.interfaceName
        configuration.ipVersion = net.ipVersion.rawValue
        configuration.idleTimeout = 60
        configuration.handshakeTimeout = 15
        configuration.keepAliveInterval = 20
        configuration.keepAliveMaxIdle = 60
        configuration.initialMaxData = 64 * 1024 * 1024
        configuration.initialMaxStreamData = 16 * 1024 * 1024
        // ECH：与 QUICTLSBridge 的 echConfigList 走同一条 BoringSSL 路径。
        configuration.echConfigList = echConfigList
        self.echRequested = echConfigList != nil
        self.connection = SwiftQUICConnection(host: server, port: port,
                                              configuration: configuration)
        self.queue = connection.queue
        self.h3 = HTTP3Client(connection: connection)
    }

    func openConnect(headers: [(String, String)],
                     completion: @escaping (Result<TrustTunnelRequest, Error>) -> Void) {
        queue.async {
            if let failed = self.failed {
                completion(.failure(failed))
                return
            }
            self.pending.append((headers, completion))
            if self.ready {
                self.flush()
            } else {
                self.startIfNeeded()
            }
        }
    }

    private func startIfNeeded() {
        guard !started else { return }
        started = true
        h3.onFailure = { [weak self] error in
            guard let self else { return }
            self.queue.async { self.fail(error) }
        }
        h3.start { [weak self] error in
            guard let self else { return }
            self.queue.async {
                if let error {
                    self.fail(error)
                } else {
                    if self.echRequested {
                        let accepted = self.connection.statistics().echAccepted
                        Diag.log("trusttunnel",
                                 "H3 ECH_ACCEPTED=\(accepted ? 1 : 0)")
                    }
                    self.ready = true
                    self.flush()
                }
            }
        }
    }

    private func flush() {
        guard ready, failed == nil, !pending.isEmpty else { return }
        let items = pending
        pending.removeAll()
        for item in items {
            h3.openRequest(headers: item.headers) { result in
                switch result {
                case .failure(let error):
                    item.completion(.failure(error))
                case .success(let request):
                    item.completion(.success(TrustTunnelH3Request(request)))
                }
            }
        }
    }

    func close() {
        queue.async { self.h3.close() }
    }

    private func fail(_ error: Error) {
        guard failed == nil else { return }
        failed = error
        let items = pending
        pending.removeAll()
        for item in items { item.completion(.failure(error)) }
        onFailure?(error)
    }

    private static func isIPLiteral(_ text: String) -> Bool {
        var v4 = in_addr()
        if inet_pton(AF_INET, text, &v4) == 1 { return true }
        var v6 = in6_addr()
        return inet_pton(AF_INET6, text, &v6) == 1
    }
}

/// 传递 Reality TLS 握手协商出的 ALPN（握手在后台队列完成，桥在完成后读取）。
private final class NegotiatedALPNBox: @unchecked Sendable {
    private let lock = NSLock()
    private var value: String?

    func set(_ value: String?) {
        lock.lock()
        self.value = value
        lock.unlock()
    }

    func get() -> String? {
        lock.lock(); defer { lock.unlock() }
        return value
    }
}

private final class StreamBox: @unchecked Sendable {
    private let lock = NSLock()
    private var stream: ProxyStream?
    private var timedOut = false

    func accept(_ candidate: ProxyStream) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        if timedOut { return false }
        stream = candidate
        return true
    }

    func markTimedOut() -> ProxyStream? {
        lock.lock()
        defer { lock.unlock() }
        timedOut = true
        let late = stream
        stream = nil
        return late
    }

    func takeStream() -> ProxyStream? {
        lock.lock()
        defer { lock.unlock() }
        return stream
    }
}

// MARK: - 一条 CONNECT 流

private final class TrustTunnelStream: ProxyStream, @unchecked Sendable {
    private let request: TrustTunnelRequest
    private let queue: DispatchQueue
    private let lock = NSLock()
    private var buffer = Data()
    private var bufferOffset = 0
    private var finished = false
    private var failure: Error?
    private var opened = false
    private var openCompletion: ((Result<ProxyStream, Error>) -> Void)?
    private var waiting: ((Data?, Bool, Error?) -> Void)?
    private var waitingMax = 0
    private var timeoutWorkItem: DispatchWorkItem?
    private var onClose: (() -> Void)?
    private var didClose = false
    private let acknowledgeConsumed: ((Int) -> Void)?
    private let maxBufferedBytes: Int?

    private var _onFailure: ((Error) -> Void)?
    var onFailure: ((Error) -> Void)? {
        get { lock.lock(); defer { lock.unlock() }; return _onFailure }
        set {
            lock.lock()
            _onFailure = newValue
            let error = failure
            lock.unlock()
            if let error, newValue != nil { newValue?(error) }
        }
    }

    init(request: TrustTunnelRequest, queue: DispatchQueue,
         onClose: (() -> Void)? = nil,
         acknowledgeConsumed: ((Int) -> Void)? = nil,
         maxBufferedBytes: Int? = nil) {
        self.request = request
        self.queue = queue
        self.onClose = onClose
        self.acknowledgeConsumed = acknowledgeConsumed
        self.maxBufferedBytes = maxBufferedBytes
        request.install(
            onHeaders: { [weak self] fields in self?.receiveHeaders(fields) },
            onBody: { [weak self] data in self?.receiveBody(data) },
            onFailure: { [weak self] error in self?.fail(error) },
            onFinish: { [weak self] in self?.receiveFinish() })
    }

    private func notifyClose() {
        lock.lock()
        if didClose { lock.unlock(); return }
        didClose = true
        let handler = onClose
        onClose = nil
        lock.unlock()
        handler?()
    }

    func start(completion: @escaping (Result<ProxyStream, Error>) -> Void) {
        lock.lock()
        if let failure {
            lock.unlock()
            queue.async { completion(.failure(failure)) }
            return
        }
        if opened {
            lock.unlock()
            queue.async { completion(.success(self)) }
            return
        }
        openCompletion = completion
        // 必须强持有 self：在 CONNECT 响应到达前，调用方还没有拿到
        // ProxyStream，没有任何强引用持有这条流。用 weak 会在 openStream
        // 返回后立刻释放，响应头回调永远不触发，表现为 10 秒超时。
        // 成功/fail 都会 cancel 并清空 timeoutWorkItem，随后解除引用。
        let item = DispatchWorkItem { [self] in
            self.fail(DialerError.transport("TrustTunnel CONNECT 超时"))
        }
        timeoutWorkItem = item
        lock.unlock()
        queue.asyncAfter(deadline: .now() + 10, execute: item)
    }

    private func receiveHeaders(_ fields: [(String, String)]) {
        let status = fields.first { $0.0 == ":status" }.flatMap { Int($0.1) } ?? 0
        guard status >= 100 else {
            fail(DialerError.transport("TrustTunnel 响应缺少 :status"))
            return
        }
        if status < 200 { return }
        guard TrustTunnelProtocol.isSuccessStatus(status) else {
            fail(DialerError.rejected(
                TrustTunnelProtocol.statusFailureDescription(status)))
            return
        }
        lock.lock()
        guard !opened else { lock.unlock(); return }
        opened = true
        let completion = openCompletion
        openCompletion = nil
        timeoutWorkItem?.cancel()
        timeoutWorkItem = nil
        lock.unlock()
        if let completion {
            queue.async { completion(.success(self)) }
        }
    }

    private func receiveBody(_ data: Data) {
        queue.async {
            self.lock.lock()
            guard !self.finished, self.failure == nil else { self.lock.unlock(); return }
            if let waiting = self.waiting {
                let maxLen = self.waitingMax
                self.waiting = nil
                self.waitingMax = 0
                if data.count <= maxLen {
                    self.lock.unlock()
                    waiting(data, false, nil)
                    self.acknowledgeConsumed?(data.count)
                } else {
                    let head = Data(data.prefix(maxLen))
                    let tail = Data(data.dropFirst(maxLen))
                    if let limit = self.maxBufferedBytes,
                       self.buffer.count - self.bufferOffset + tail.count > limit {
                        let error = DialerError.transport(
                            "TrustTunnel 接收缓冲超过 \(limit) 字节上限")
                        self.lock.unlock()
                        // waiting 已被摘出，fail() 不会再回调它，必须在此以同一错误唤醒。
                        waiting(nil, false, error)
                        self.fail(error)
                        return
                    }
                    if self.bufferOffset == self.buffer.count {
                        self.buffer = tail
                        self.bufferOffset = 0
                    } else {
                        self.buffer.append(tail)
                    }
                    self.lock.unlock()
                    waiting(head, false, nil)
                    self.acknowledgeConsumed?(head.count)
                }
            } else {
                if let limit = self.maxBufferedBytes,
                   self.buffer.count - self.bufferOffset + data.count > limit {
                    self.lock.unlock()
                    self.fail(DialerError.transport(
                        "TrustTunnel 接收缓冲超过 \(limit) 字节上限"))
                    return
                }
                if self.bufferOffset == self.buffer.count {
                    self.buffer = data
                    self.bufferOffset = 0
                } else {
                    self.buffer.append(data)
                }
                self.lock.unlock()
            }
        }
    }

    private func receiveFinish() {
        queue.async {
            self.lock.lock()
            guard !self.finished, self.failure == nil else { self.lock.unlock(); return }
            self.finished = true
            if let waiting = self.waiting {
                self.waiting = nil
                self.lock.unlock()
                waiting(nil, true, nil)
            } else {
                self.lock.unlock()
            }
            self.notifyClose()
        }
    }

    private func fail(_ error: Error) {
        queue.async {
            self.lock.lock()
            guard self.failure == nil else { self.lock.unlock(); return }
            self.failure = error
            self.finished = true
            let open = self.openCompletion
            self.openCompletion = nil
            self.timeoutWorkItem?.cancel()
            self.timeoutWorkItem = nil
            let waiting = self.waiting
            self.waiting = nil
            let handler = self._onFailure
            self.lock.unlock()
            // 本地失败（超时/拒绝响应/缓冲超限）同样取消底层流：回收 H2 流槽位
            // 并停止对端继续发送；对端失败时底层已终态，cancel 幂等无副作用。
            self.request.cancel()
            if let open { open(.failure(error)) }
            if let waiting { waiting(nil, false, error) }
            handler?(error)
            self.notifyClose()
        }
    }

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        request.sendBody(data) { error in
            self.queue.async { completion(error) }
        }
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        lock.lock()
        let available = buffer.count - bufferOffset
        if available > 0 {
            let count = min(max(1, maximumLength), available)
            let chunk: Data
            if bufferOffset == 0 && count == buffer.count {
                chunk = buffer
                buffer = Data()
            } else {
                let start = buffer.startIndex + bufferOffset
                chunk = Data(buffer[start..<(start + count)])
                bufferOffset += count
                if bufferOffset == buffer.count {
                    buffer = Data()
                    bufferOffset = 0
                } else if bufferOffset >= 65_536 && bufferOffset * 2 >= buffer.count {
                    buffer.removeFirst(bufferOffset)
                    bufferOffset = 0
                }
            }
            lock.unlock()
            completion(chunk, false, nil)
            acknowledgeConsumed?(chunk.count)
            return
        }
        if let failure {
            lock.unlock()
            completion(nil, false, failure)
            return
        }
        if finished {
            lock.unlock()
            completion(nil, true, nil)
            return
        }
        if waiting != nil {
            lock.unlock()
            completion(nil, false, DialerError.transport(
                "TrustTunnel 同时只允许一个 receive 在途"))
            return
        }
        waiting = completion
        waitingMax = max(1, maximumLength)
        lock.unlock()
    }

    func finishSend() {
        request.finishSend()
    }

    func cancel() {
        lock.lock()
        let alreadyClosed = finished || failure != nil
        finished = true
        let open = openCompletion
        openCompletion = nil
        let waiting = self.waiting
        self.waiting = nil
        timeoutWorkItem?.cancel()
        timeoutWorkItem = nil
        lock.unlock()
        // 明确取消也要把在途的 open / receive 回调唤醒，否则调用方
        // 会永久挂住；HTTP2Request.cancel 只发 RST_STREAM，不会回调。
        queue.async {
            if let open {
                open(.failure(DialerError.transport("TrustTunnel 连接已取消")))
            }
            waiting?(nil, true, nil)
            self.notifyClose()
        }
        if !alreadyClosed { request.cancel() }
    }
}

// MARK: - UDP

/// `_udp2` 流包装成 UDPFlowTransport。帧格式在 TrustTunnelProtocol 里。
private final class TrustTunnelUDPTransport: UDPFlowTransport, @unchecked Sendable {
    private let stream: ProxyStream
    private let queue: DispatchQueue
    private let lock = NSLock()
    private let semaphore = DispatchSemaphore(value: 0)
    private var replies: [(Data, String)] = []
    private var repliesHead = 0
    private var buffer = Data()
    private var bufferOffset = 0
    private var closed = false

    init(stream: ProxyStream, queue: DispatchQueue) {
        self.stream = stream
        self.queue = queue
        stream.onFailure = { [weak self] _ in self?.close() }
        readNext()
    }

    func send(_ payload: Data, host: String, port: UInt16) -> Error? {
        if isClosed { return nil }
        guard let frame = TrustTunnelProtocol.encodeUDP(
            payload: payload, destinationHost: host,
            destinationPort: port, appName: "SDP") else {
            return DialerError.badConfig(
                "TrustTunnel UDP 只支持 IP 目标：\(host)")
        }
        stream.send(frame) { [weak self] error in
            if error != nil { self?.close() }
        }
        return nil
    }

    func receive() -> (payload: Data, address: String)? {
        semaphore.wait()
        lock.lock(); defer { lock.unlock() }
        guard repliesHead < replies.count else { return nil }
        let item = replies[repliesHead]
        replies[repliesHead] = (Data(), "")
        repliesHead += 1
        if repliesHead == replies.count {
            replies.removeAll(keepingCapacity: true)
            repliesHead = 0
        } else if repliesHead >= 64 && repliesHead * 2 >= replies.count {
            replies.removeFirst(repliesHead)
            repliesHead = 0
        }
        return item
    }

    func close() {
        lock.lock()
        if closed { lock.unlock(); return }
        closed = true
        buffer = Data()
        bufferOffset = 0
        lock.unlock()
        stream.cancel()
        semaphore.signal()
    }

    private var isClosed: Bool {
        lock.lock(); defer { lock.unlock() }
        return closed
    }

    private func readNext() {
        if isClosed { return }
        stream.receive(maximumLength: 256 * 1024) { [weak self] data, isDone, error in
            guard let self else { return }
            if error != nil || isDone {
                self.close()
                return
            }
            if let data, !data.isEmpty {
                var decodedCount = 0
                var malformed = false
                self.lock.lock()
                if self.bufferOffset == self.buffer.count {
                    self.buffer = data
                    self.bufferOffset = 0
                } else {
                    self.buffer.append(data)
                }
                decodeLoop: while true {
                    switch TrustTunnelProtocol.decodeUDPResult(from: self.buffer, offset: &self.bufferOffset) {
                    case .frame(let payload, let addr, let port):
                        let address = addr.contains(":")
                            ? "[\(addr)]:\(port)"
                            : "\(addr):\(port)"
                        if self.replies.count < 1024 {
                            self.replies.append((payload, address))
                            decodedCount += 1
                        }
                    case .needMore:
                        break decodeLoop
                    case .malformed(let reason):
                        Diag.log("trusttunnel", "UDP 帧解码错误：\(reason)")
                        malformed = true
                        break decodeLoop
                    }
                }
                if self.bufferOffset == self.buffer.count {
                    if !self.buffer.isEmpty {
                        self.buffer = Data()
                        self.bufferOffset = 0
                    }
                } else if self.bufferOffset >= 65_536 && self.bufferOffset * 2 >= self.buffer.count {
                    self.buffer.removeFirst(self.bufferOffset)
                    self.bufferOffset = 0
                }
                self.lock.unlock()
                for _ in 0..<decodedCount {
                    self.semaphore.signal()
                }
                if malformed {
                    self.close()
                    return
                }
            }
            self.readNext()
        }
    }
}

// MARK: - ICMP

/// `_icmp` 流包装（PROTOCOL.md §7）。发送面吃整包 IP 字节：校验版本/
/// 协议/Echo Request 后拆出目标、ID、序列、TTL 组 §7.3 头（echo 数据
/// 本身不上线）；接收面解 §7.4 定长头并按原请求源地址合成回包 IP
/// （ICMP 数据为空——协议不回传 echo 数据）。未配对的回包（ID/序列在
/// 本端无在途请求）直接丢弃。
final class TrustTunnelICMPTransport: @unchecked Sendable {
    private struct PendingEcho {
        let source: String
        let isV6: Bool
    }

    private let stream: ProxyStream
    private let queue: DispatchQueue
    private let lock = NSLock()
    private let semaphore = DispatchSemaphore(value: 0)
    private var replies: [Data] = []
    private var repliesHead = 0
    private var buffer = Data()
    private var bufferOffset = 0
    private var closed = false
    /// (identifier << 16) | sequence → 原请求源（合成回包目标）。
    private var pending: [UInt32: PendingEcho] = [:]

    init(stream: ProxyStream, queue: DispatchQueue) {
        self.stream = stream
        self.queue = queue
        stream.onFailure = { [weak self] _ in self?.close() }
        readNext()
    }

    /// 发送一整包 IP（v4 ICMP Echo Request 或 v6 ICMPv6 Echo Request）。
    /// 非 ICMP echo 包返回明确错误，不静默吞。
    func send(ipPacket: Data) -> Error? {
        if isClosed { return DialerError.transport("TrustTunnel ICMP 流已关闭") }
        guard let parsed = Self.parseEchoRequest(ipPacket) else {
            return DialerError.badConfig("TrustTunnel _icmp 只接受 ICMP Echo Request IP 包")
        }
        guard let frame = TrustTunnelProtocol.encodeICMPRequest(
            identifier: parsed.identifier, destinationHost: parsed.destination,
            sequence: parsed.sequence, ttl: parsed.ttl,
            dataSize: UInt16(clamping: parsed.dataSize)) else {
            return DialerError.badConfig(
                "TrustTunnel _icmp 只支持 IP 目标：\(parsed.destination)")
        }
        lock.lock()
        if pending.count > 4096 { pending.removeAll(keepingCapacity: true) }
        pending[(UInt32(parsed.identifier) << 16) | UInt32(parsed.sequence)] =
            PendingEcho(source: parsed.source, isV6: parsed.isV6)
        lock.unlock()
        stream.send(frame) { [weak self] error in
            if error != nil { self?.close() }
        }
        return nil
    }

    /// 阻塞读一个合成回包 IP；流关闭/失败返回 nil。
    func receive() -> Data? {
        semaphore.wait()
        lock.lock(); defer { lock.unlock() }
        guard repliesHead < replies.count else { return nil }
        let item = replies[repliesHead]
        replies[repliesHead] = Data()
        repliesHead += 1
        if repliesHead == replies.count {
            replies.removeAll(keepingCapacity: true)
            repliesHead = 0
        } else if repliesHead >= 64 && repliesHead * 2 >= replies.count {
            replies.removeFirst(repliesHead)
            repliesHead = 0
        }
        return item.isEmpty ? nil : item
    }

    func close() {
        lock.lock()
        if closed { lock.unlock(); return }
        closed = true
        buffer = Data()
        bufferOffset = 0
        lock.unlock()
        stream.cancel()
        semaphore.signal()
    }

    private var isClosed: Bool {
        lock.lock(); defer { lock.unlock() }
        return closed
    }

    private func readNext() {
        if isClosed { return }
        stream.receive(maximumLength: 256 * 1024) { [weak self] data, isDone, error in
            guard let self else { return }
            if error != nil || isDone {
                self.close()
                return
            }
            if let data, !data.isEmpty {
                var decodedCount = 0
                self.lock.lock()
                if self.bufferOffset == self.buffer.count {
                    self.buffer = data
                    self.bufferOffset = 0
                } else {
                    self.buffer.append(data)
                }
                while true {
                    switch TrustTunnelProtocol.decodeICMPReplyResult(
                        from: self.buffer, offset: &self.bufferOffset) {
                    case .needMore:
                        break
                    case .reply(let identifier, let source, let type, let code, let sequence):
                        let key = (UInt32(identifier) << 16) | UInt32(sequence)
                        guard let echo = self.pending.removeValue(forKey: key),
                              self.replies.count < 1024,
                              let packet = Self.buildReplyPacket(
                                  source: source, destination: echo.source,
                                  isV6: echo.isV6, type: type, code: code,
                                  identifier: identifier, sequence: sequence) else {
                            continue
                        }
                        self.replies.append(packet)
                        decodedCount += 1
                    }
                    // needMore 时必须跳出循环（decode 已推进则继续取下一帧）。
                    if self.buffer.count - self.bufferOffset < 22 { break }
                }
                if self.bufferOffset == self.buffer.count {
                    if !self.buffer.isEmpty {
                        self.buffer = Data()
                        self.bufferOffset = 0
                    }
                } else if self.bufferOffset >= 65_536 && self.bufferOffset * 2 >= self.buffer.count {
                    self.buffer.removeFirst(self.bufferOffset)
                    self.bufferOffset = 0
                }
                self.lock.unlock()
                for _ in 0..<decodedCount {
                    self.semaphore.signal()
                }
            }
            self.readNext()
        }
    }

    // MARK: IP 包拆解/合成

    private struct ParsedEcho {
        let source: String
        let destination: String
        let ttl: UInt8
        let identifier: UInt16
        let sequence: UInt16
        let dataSize: Int
        let isV6: Bool
    }

    private static func parseEchoRequest(_ packet: Data) -> ParsedEcho? {
        guard !packet.isEmpty else { return nil }
        let base = packet.startIndex
        let version = packet[base] >> 4
        if version == 4 {
            let ihl = Int(packet[base] & 0x0f) * 4
            guard ihl >= 20, packet.count >= ihl + 8, packet[base + 9] == 1,
                  packet[base + ihl] == 8 else { return nil }
            let src = dotted(packet, base + 12)
            let dst = dotted(packet, base + 16)
            let idOff = base + ihl
            return ParsedEcho(
                source: src, destination: dst, ttl: packet[base + 8],
                identifier: be16(packet, idOff + 4),
                sequence: be16(packet, idOff + 6),
                dataSize: packet.count - ihl - 8, isV6: false)
        }
        if version == 6 {
            // 只认「下一个头直接是 ICMPv6」形态（扩展头不支持，与 UDPPacket 同取舍）。
            guard packet.count >= 40 + 8, packet[base + 6] == 58,
                  packet[base + 40] == 128 else { return nil }
            return ParsedEcho(
                source: v6String(packet, base + 8),
                destination: v6String(packet, base + 24),
                ttl: packet[base + 7],
                identifier: be16(packet, base + 44),
                sequence: be16(packet, base + 46),
                dataSize: packet.count - 40 - 8, isV6: true)
        }
        return nil
    }

    private static func buildReplyPacket(source: String, destination: String,
                                         isV6: Bool, type: UInt8, code: UInt8,
                                         identifier: UInt16,
                                         sequence: UInt16) -> Data? {
        guard let src = TrustTunnelProtocol.ipv4OrIPv6Bytes(source),
              let dst = TrustTunnelProtocol.ipv4OrIPv6Bytes(destination) else {
            return nil
        }
        if !isV6 {
            var pkt = Data(count: 20 + 8)
            pkt.withUnsafeMutableBytes { raw in
                let p = raw.baseAddress!.assumingMemoryBound(to: UInt8.self)
                p[0] = 0x45
                p[2] = 0; p[3] = 28
                p[8] = 64
                p[9] = 1
                for i in 0..<4 { p[12 + i] = src[12 + i]; p[16 + i] = dst[12 + i] }
                p[20] = type; p[21] = code
                p[22] = UInt8(identifier >> 8); p[23] = UInt8(identifier & 0xff)
                p[24] = UInt8(sequence >> 8); p[25] = UInt8(sequence & 0xff)
            }
            let ipSum = checksum(pkt, offset: 0, length: 20)
            pkt[10] = UInt8(ipSum >> 8); pkt[11] = UInt8(ipSum & 0xff)
            let icmpSum = checksum(pkt, offset: 20, length: 8)
            pkt[22] = UInt8(icmpSum >> 8); pkt[23] = UInt8(icmpSum & 0xff)
            return pkt
        }
        var pkt = Data(count: 40 + 8)
        pkt.withUnsafeMutableBytes { raw in
            let p = raw.baseAddress!.assumingMemoryBound(to: UInt8.self)
            p[0] = 0x60
            p[4] = 0; p[5] = 8
            p[6] = 58
            p[7] = 64
            for i in 0..<16 { p[8 + i] = src[i]; p[24 + i] = dst[i] }
            p[40] = type; p[41] = code
            p[42] = UInt8(identifier >> 8); p[43] = UInt8(identifier & 0xff)
            p[44] = UInt8(sequence >> 8); p[45] = UInt8(sequence & 0xff)
        }
        var pseudo = Data(capacity: 40)
        pseudo.append(contentsOf: src)
        pseudo.append(contentsOf: dst)
        pseudo.append(contentsOf: [0, 0, 0, 8, 0, 0, 0, 58])
        pseudo.append(pkt)
        let sum = checksum(pseudo, offset: 0, length: pseudo.count)
        pkt[42] = UInt8(sum >> 8); pkt[43] = UInt8(sum & 0xff)
        return pkt
    }

    private static func checksum(_ data: Data, offset: Int, length: Int) -> UInt16 {
        var sum: UInt32 = 0
        var i = offset
        let end = offset + length
        while i + 1 < end {
            sum &+= UInt32(data[i]) << 8 | UInt32(data[i + 1])
            i += 2
        }
        if i < end {
            sum &+= UInt32(data[i]) << 8
        }
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) &+ (sum >> 16)
        }
        return UInt16(~sum & 0xffff)
    }

    private static func be16(_ data: Data, _ index: Int) -> UInt16 {
        UInt16(data[index]) << 8 | UInt16(data[index + 1])
    }

    private static func dotted(_ data: Data, _ offset: Int) -> String {
        "\(data[offset]).\(data[offset + 1]).\(data[offset + 2]).\(data[offset + 3])"
    }

    private static func v6String(_ data: Data, _ offset: Int) -> String {
        var bytes = [UInt8](repeating: 0, count: 16)
        for i in 0..<16 { bytes[i] = data[offset + i] }
        return TrustTunnelProtocol.addressString(bytes)
    }
}
