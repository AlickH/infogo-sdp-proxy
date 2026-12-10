import CryptoKit
import Foundation
import Network

/// AnyTLS 客户端。
///
/// 线上格式（从 anytls-go 的协议行为整理，实现是本仓库自己写的）：
///
///     TLS 建连
///     32 字节 SHA256(password) + u16 填充长度 + 零填充     ← 认证（每会话一次）
///     [cmd=4 设置]                                         ← 每会话一次
///     之后每开一条连接：[cmd=1 SYN sid] [cmd=2 PSH sid 目标地址]
///     数据：cmd=2 PSH 帧，帧头 7 字节：cmd(1) sid(4) len(2)
///     对端 cmd=3 FIN 表示流结束，cmd=7 SYNACK 带 payload 表示建流失败
///
/// 一个 TLS 会话可以承载多条流（sid 从 1 递增）；空闲会话会被复用，省掉
/// 每条连接的 TLS 握手。会话上限 8 条并发流，超过就再开一个 TLS 会话。
final class AnyTLSDialer: ProxyDialer, @unchecked Sendable {
    static var types: [String] { ["anytls"] }

    /// 支持的修饰器：`shadow-tls-opts` / `restls-opts` / `jls-opts`（都取代
    /// TLS 外层）、通用 TLS 修饰器（mTLS / ECH / pinning / name-cert-verify，
    /// 仅普通 TLS 路径）、`client-fingerprint: chrome`（普通 TLS 路径改走
    /// RealityTLS.mm 的 Chrome 120 形态自建 ClientHello，握手后仍是普通 TLS
    /// 记录层）。三个外层修饰器互斥。
    /// 明确拒绝：REALITY / mux / client-metadata、chrome 以外的浏览器指纹
    /// 以及会话复用调优参数；Restls / ShadowTLS / JLS 不接受 mTLS/ECH/
    /// pinning（与 mihomo 一样，这些选项是给普通 TLS 路径的，叠加没有语义）。
    static func supports(config: [String: String],
                         maps: [String: [String: String]]) -> Bool {
        if UnsupportedSmux.isEnabled(maps: maps) { return false }
        let mapKeys = ["reality-opts", "mux"]
        for key in mapKeys where !(maps[key] ?? [:]).isEmpty { return false }
        let flatKeys = ["jls", "reality", "mux", "client-metadata",
                        "idle-session-check-interval", "idle-session-timeout",
                        "min-idle-session", "disable-reuse"]
        for key in flatKeys {
            let value = (config[key] ?? "").trimmingCharacters(in: .whitespaces)
            if value.isEmpty { continue }
            if ["false", "0", "no"].contains(value.lowercased()) { continue }
            return false
        }
        let tls = ProxyTLS.from(config: config, server: config["server"] ?? "",
                                maps: maps)
        if tls.configError != nil { return false }
        let shadow = ShadowTLSClientOptions.parse(
            config: config, maps: maps, server: config["server"] ?? "")
        if shadow.error != nil { return false }
        let restls = RestlsClientOptions.parse(config: config, maps: maps)
        if restls.error != nil { return false }
        let jls = JLSClientOptions.parse(config: config, maps: maps)
        if jls.error != nil { return false }
        let securityModes = [shadow.options != nil, restls.options != nil,
                             jls.options != nil].filter { $0 }.count
        if securityModes > 1 { return false }
        if NetOptions.parse(config: config).error != nil { return false }
        // client-fingerprint：支持常见浏览器短名归一化，仅接普通 TLS 路径；
        // 与其他外层安全模式或 BoringTLS 修饰器组合在注册期明确拒绝。
        if clientFingerprintError(config: config, maps: maps, tls: tls) != nil {
            return false
        }
        if restls.options != nil, tls.needsBoringTLS { return false }
        if shadow.options != nil, tls.needsBoringTLS { return false }
        if jls.options != nil, tls.needsBoringTLS { return false }
        return true
    }

    /// `client-fingerprint` 的解析与组合校验；返回错误说明，nil = 没配置或可用。
    ///
    /// 本轮只实现 `chrome`：普通 TLS 链路用 RealityTLS.mm 的 opt-in 通用路径
    /// （Chrome 120 形态自建 ClientHello，握手后保留 TLS 记录层）。其它浏览器
    /// 指纹明确拒绝，绝不静默退回系统 TLS。互斥项的依据：
    ///   - ShadowTLS / Restls / JLS：各自取代外层 TLS（mihomo 把它们放在同一个
    ///     `securityModes` 列表里），叠加没有语义；
    ///   - mTLS / ECH / pinning / name-cert-verify：这些修饰器要在 BoringTLS 的
    ///     ClientHello 上生效，而 Chrome 指纹由自建引擎构造 ClientHello。
    /// 节点级网络选项由注册层的 `NetOptions.registrationRejection` 统一拒绝
    /// （AnyTLS 未接线），与是否配指纹无关，这里不重复。
    static func clientFingerprintError(config: [String: String],
                                       maps: [String: [String: String]],
                                       tls: ProxyTLS) -> String? {
        let raw = (config["client-fingerprint"] ?? "")
            .trimmingCharacters(in: .whitespaces)
        guard !raw.isEmpty else { return nil }
        guard ClientFingerprint.normalize(raw) != nil else {
            return "anytls client-fingerprint=\(raw) 未实现（支持 chrome / firefox / safari / random 等常见指纹）"
        }
        if ShadowTLSClientOptions.parse(
            config: config, maps: maps, server: config["server"] ?? "").options != nil {
            return "anytls client-fingerprint 与 ShadowTLS 互斥（两者都占外层 TLS）"
        }
        if RestlsClientOptions.parse(config: config, maps: maps).options != nil {
            return "anytls client-fingerprint 与 Restls 互斥（两者都占外层 TLS）"
        }
        if JLSClientOptions.parse(config: config, maps: maps).options != nil {
            return "anytls client-fingerprint 与 JLS 互斥（两者都占外层 TLS）"
        }
        if tls.needsBoringTLS {
            return "anytls client-fingerprint 不能与 mTLS/ECH/pinning/name-cert-verify 叠加"
                + "（这些修饰器在 BoringTLS 的 ClientHello 上生效，指纹由自建引擎构造）"
        }
        return nil
    }

    private let name: String
    private let server: String
    private let port: UInt16
    private let password: String
    private let config: [String: String]
    /// TLS 参数（也在链式 connectOver 里复用）。
    private let tls: ProxyTLS
    private let passwordDigest: Data
    /// ShadowTLS v3 外层（nil = 普通系统 TLS / BoringTLS）。
    private let shadowTLS: ShadowTLSClientOptions?
    /// restls-opts（nil = 普通 TLS / ShadowTLS / JLS 路径）。
    private let restls: RestlsClientOptions?
    /// jls-opts（nil = 普通 TLS / ShadowTLS / Restls 路径）。
    private let jls: JLSClientOptions?
    /// `client-fingerprint: chrome`（普通 TLS 链路改走 RealityTLS.mm 的
    /// Chrome 120 形态自建 ClientHello；nil 以外的指纹在注册期已拒绝）。
    private let chromeFingerprint: Bool
    private let fingerprintProfile: String?
    /// shadow-tls-opts / restls-opts / jls-opts / client-fingerprint 的解析/
    /// 组合错误（supports 之外再兜一层明确失败）。
    private let configError: String?
    /// 在 init 里建好：lazy 初始化在多线程同时 connect 时不是线程安全的
    private let client: AnyTLSClient

    func resetPooledConnections() {
        client.closeAll()
    }

    init(name: String, config: [String: String],
         maps: [String: [String: String]] = [:]) {
        self.name = name
        self.config = config
        let server = config["server"] ?? ""
        let port = UInt16(config["port"] ?? "") ?? 0
        let password = config["password"] ?? ""
        self.server = server
        self.port = port
        self.password = password
        let tls = ProxyTLS.from(config: config, server: server, maps: maps)
        self.tls = tls
        self.passwordDigest = Data(SHA256.hash(data: Data(password.utf8)))
        let shadow = ShadowTLSClientOptions.parse(
            config: config, maps: maps, server: server)
        self.shadowTLS = shadow.options
        let restls = RestlsClientOptions.parse(config: config, maps: maps)
        self.restls = restls.options
        let jls = JLSClientOptions.parse(config: config, maps: maps)
        self.jls = jls.options
        let rawFingerprint = (config["client-fingerprint"] ?? "")
            .trimmingCharacters(in: .whitespaces)
        self.fingerprintProfile = ClientFingerprint.normalize(rawFingerprint)
        self.chromeFingerprint = fingerprintProfile != nil
        let netParsed = NetOptions.parse(config: config)
        let modes = [shadow.options != nil, restls.options != nil,
                     jls.options != nil].filter { $0 }.count
        if let smuxErr = UnsupportedSmux.error(maps: maps, protocolName: "anytls") {
            self.configError = smuxErr
        } else if let error = netParsed.error {
            self.configError = "anytls 网络选项无效：\(error)"
        } else if let error = shadow.error {
            self.configError = "anytls shadow-tls-opts 配置无效：\(error)"
        } else if let error = restls.error {
            self.configError = "anytls restls-opts 配置无效：\(error)"
        } else if let error = jls.error {
            self.configError = "anytls jls-opts 配置无效：\(error)"
        } else if modes > 1 {
            self.configError = "anytls ShadowTLS / Restls / JLS 互斥（都取代 TLS 外层）"
        } else if let error = Self.clientFingerprintError(config: config,
                                                          maps: maps, tls: tls) {
            self.configError = error
        } else if restls.options != nil, tls.needsBoringTLS {
            self.configError = "anytls Restls 不能与 mTLS/ECH/pinning/name-cert-verify 叠加"
        } else if shadow.options != nil, tls.needsBoringTLS {
            self.configError = "anytls ShadowTLS 不能与 mTLS/ECH/pinning/name-cert-verify 叠加"
        } else if jls.options != nil, tls.needsBoringTLS {
            self.configError = "anytls JLS 不能与 mTLS/ECH/pinning/name-cert-verify 叠加"
        } else {
            self.configError = nil
        }
        self.client = AnyTLSClient(server: server, port: port,
                                   passwordDigest: passwordDigest, tls: tls,
                                   net: netParsed.options,
                                   chromeFingerprint: chromeFingerprint,
                                   fingerprintProfile: fingerprintProfile,
                                   shadowTLS: shadow.options,
                                   restls: restls.options,
                                   jls: jls.options)
    }

    var upstreamServer: (host: String, port: UInt16)? { (server, port) }

    /// 链式拨号：TLS 之上的会话/流逻辑不变，只是底层连接由前置代理提供。
    /// 通用 TLS 修饰器（mTLS/ECH/pinning）走 BoringSSL、ShadowTLS / Restls /
    /// JLS / `client-fingerprint: chrome` 自己开裸 socket 做握手，都不能叠在
    /// 已有流上，这类节点明确不支持链式。
    var supportsChaining: Bool {
        !tls.needsBoringTLS && tls.configError == nil && !chromeFingerprint
            && shadowTLS == nil && restls == nil && jls == nil
    }

    /// 在已有代理流上做 AnyTLS：TLS-over-stream + 一次认证 + 打开目标流。
    ///
    /// 链式路径不复用会话池（一条前置连接对应一条 AnyTLS 会话），流结束时
    /// 主动关闭会话，避免底层连接泄漏。
    func connectOver(base: ProxyStream, host: String, port targetPort: UInt16,
                     queue: DispatchQueue,
                     completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        // 会进 @Sendable 的 TLS 回调，必须显式 @Sendable。
        let reject: @Sendable (String) -> Void = { message in
            base.cancel()
            completion(.failure(DialerError.badConfig("anytls 链式拨号：\(message)")))
        }
        guard supportsChaining else {
            if restls != nil {
                reject("Restls 自己开裸 socket 做 TLS 1.3 握手，无法在链式流上执行")
            } else if jls != nil {
                reject("JLS 自己开裸 socket 做 TLS 1.3 握手，无法在链式流上执行")
            } else if shadowTLS != nil {
                reject("ShadowTLS 自己开裸 socket 做握手，无法在链式流上执行")
            } else if chromeFingerprint {
                reject("client-fingerprint 的连接由自建 TLS 引擎建立"
                       + "（自己开裸 socket 做握手），无法在链式流上执行")
            } else {
                reject("TLS 修饰器无法在链式流上执行")
            }
            return
        }
        guard !password.isEmpty else {
            reject("需要 password")
            return
        }
        guard let addr = SOCKS5Address.encode(host: host, port: targetPort) else {
            reject("目标地址过长")
            return
        }
        let tls = self.tls
        TLSOverStream.connect(base: base, serverName: tls.serverName,
                              skipVerify: tls.skipVerify, alpn: tls.alpn,
                              queue: queue) { result in
            switch result {
            case .failure(let error):
                base.cancel()
                completion(.failure(error))
            case .success(let stream):
                let session = AnyTLSMultiplexSession(
                    conn: stream, passwordDigest: self.passwordDigest,
                    queue: queue, onClosed: { _ in })
                session.start { error in
                    if let error {
                        stream.cancel()
                        completion(.failure(error))
                        return
                    }
                    session.openStream(target: addr) { opened in
                        switch opened {
                        case .failure(let error):
                            stream.cancel()
                            completion(.failure(error))
                        case .success(let mux):
                            completion(.success(AnyTLSChainedStream(
                                inner: mux, close: { session.closeIdle() })))
                        }
                    }
                }
            }
        }
    }

    func connect(host: String, port targetPort: UInt16,
                 queue: DispatchQueue,
                 completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        if let configError {
            completion(.failure(DialerError.badConfig(configError)))
            return
        }
        guard !server.isEmpty, port > 0 else {
            completion(.failure(DialerError.badConfig("anytls 需要 server 与 port")))
            return
        }
        guard !password.isEmpty else {
            completion(.failure(DialerError.badConfig("anytls 需要 password")))
            return
        }
        guard let addr = SOCKS5Address.encode(host: host, port: targetPort) else {
            completion(.failure(DialerError.badConfig("目标地址过长")))
            return
        }
        client.openStream(target: addr, queue: queue, completion: completion)
    }

    /// AnyTLS 的 UDP 走 UOT（UDP-over-TCP）：先开一条到
    /// `sp.v2.udp-over-tcp.arpa:0` 的 AnyTLS 流，再按 sing-box 的 UOT 帧承载
    /// 目标地址和载荷。服务端（mihomo / sing-box / anytls-go）在 sing handler
    /// 里识别这个 magic host。
    /// 链式 UDP：base 到达 AnyTLS 服务器后建会话，开一条到 UOT magic
    /// 目标的流，再交给 UOT 帧层。TLS 修饰器由 supportsChaining 拦截。
    func udpTransportOver(base: ProxyStream, host: String, port targetPort: UInt16,
                          queue: DispatchQueue) -> UDPFlowTransport? {
        guard configError == nil, supportsChaining, !password.isEmpty else {
            base.cancel(); return nil
        }
        guard let target = SOCKS5Address.encode(host: AnyTLSUOT.magicAddress,
                                                port: 0) else {
            base.cancel(); return nil
        }
        let tls = self.tls
        let sem = DispatchSemaphore(value: 0)
        final class Box: @unchecked Sendable { var stream: ProxyStream? }
        let box = Box()
        TLSOverStream.connect(base: base, serverName: tls.serverName,
                              skipVerify: tls.skipVerify, alpn: tls.alpn,
                              queue: queue) { result in
            switch result {
            case .failure:
                base.cancel()
                sem.signal()
            case .success(let stream):
                let session = AnyTLSMultiplexSession(
                    conn: stream, passwordDigest: self.passwordDigest,
                    queue: queue, onClosed: { _ in })
                session.start { error in
                    if let error {
                        stream.cancel(); sem.signal(); return
                    }
                    session.openStream(target: target) { opened in
                        switch opened {
                        case .success(let mux):
                            box.stream = AnyTLSChainedStream(
                                inner: mux, close: { session.closeIdle() })
                        case .failure:
                            stream.cancel()
                        }
                        sem.signal()
                    }
                }
            }
        }
        guard sem.wait(timeout: .now() + 10) == .success,
              let stream = box.stream else { return nil }
        return AnyTLSUDPTransport(stream: stream, initialHost: host,
                                  initialPort: targetPort, queue: queue)
    }

    func udpTransport(host: String, port: UInt16,
                      queue: DispatchQueue) -> UDPFlowTransport? {
        guard configError == nil else { return nil }
        guard config.bool("udp") else { return nil }
        guard !server.isEmpty, self.port > 0, !password.isEmpty else { return nil }
        guard let target = SOCKS5Address.encode(host: AnyTLSUOT.magicAddress, port: 0)
        else { return nil }
        let semaphore = DispatchSemaphore(value: 0)
        let box = AnyTLSStreamBox()
        client.openStream(target: target, queue: queue) { result in
            if case .success(let stream) = result { box.stream = stream }
            semaphore.signal()
        }
        guard semaphore.wait(timeout: .now() + 5) == .success,
              let stream = box.stream else {
            return nil
        }
        return AnyTLSUDPTransport(stream: stream, initialHost: host,
                                  initialPort: port, queue: queue)
    }
}

/// 把 `RealityTLSStream`（Chrome 形态自建 ClientHello 的 TLS 1.3 记录层）
/// 适配成 `ProxyStream`，作为 AnyTLS 会话的底层连接。
///
/// 语义与 `Reality/RealityVision.swift` 的 `RealityTLSProxyStream` 相同；这里
/// 内联一份的原因是自检脚本按手写源文件清单编译 AnyTLS（不额外拉入
/// RealityVision.swift），避免 AnyTLS 的接线把 REALITY vision 一起拖进每个
/// 自检的最小构建。
private final class AnyTLSChromeTLSStream: ProxyStream, @unchecked Sendable {
    private let stream: RealityTLSStream
    private let queue: DispatchQueue

    var onFailure: ((Error) -> Void)? {
        didSet {
            guard onFailure != nil else { return }
            stream.failureHandler = { [weak self] error in
                guard let self else { return }
                self.queue.async { self.onFailure?(error) }
            }
        }
    }

    init(stream: RealityTLSStream, queue: DispatchQueue) {
        self.stream = stream
        self.queue = queue
    }

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        stream.sendBytes(data) { [queue] error in
            queue.async { completion(error) }
        }
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        stream.receiveMaximumLength(UInt(maximumLength)) { [queue] data, eof, error in
            queue.async { completion(data, eof, error) }
        }
    }

    func finishSend() { stream.finishSend() }
    func cancel() { stream.cancel() }
}

/// 一个节点上的会话池：优先复用已有会话，没有可用的才新建 TLS。
final class AnyTLSClient: @unchecked Sendable {
    private let server: String
    private let port: UInt16
    private let passwordDigest: Data
    private let tls: ProxyTLS
    /// `client-fingerprint: chrome`：普通 TLS 外层改走 RealityTLS.mm 的
    /// Chrome 120 形态自建 ClientHello（握手后仍是普通 TLS 记录层）。
    private let chromeFingerprint: Bool
    private let fingerprintProfile: String?
    /// ShadowTLS v3 外层（nil = 普通系统 TLS / BoringTLS）。
    private let shadowTLS: ShadowTLSClientOptions?
    /// Restls 外层（nil = 普通 TLS / ShadowTLS / JLS）。
    private let restls: RestlsClientOptions?
    /// JLS 外层（nil = 普通 TLS / ShadowTLS / Restls）。
    private let jls: JLSClientOptions?
    private let net: NetOptions
    private let lock = NSLock()
    private var sessions: [AnyTLSMultiplexSession] = []
    private var sharedPaddingScheme: String?
    private var sweepTimer: DispatchSourceTimer?

    init(server: String, port: UInt16, passwordDigest: Data, tls: ProxyTLS,
         net: NetOptions = NetOptions(),
         chromeFingerprint: Bool, fingerprintProfile: String?,
         shadowTLS: ShadowTLSClientOptions?, restls: RestlsClientOptions?,
         jls: JLSClientOptions?) {
        self.server = server
        self.port = port
        self.passwordDigest = passwordDigest
        self.tls = tls
        self.net = net
        self.chromeFingerprint = chromeFingerprint
        self.fingerprintProfile = fingerprintProfile
        self.shadowTLS = shadowTLS
        self.restls = restls
        self.jls = jls
        // 空闲会话回收：否则每次并发高峰都会永久留下几条 TLS 连接
        let timer = DispatchSource.makeTimerSource(queue: DispatchQueue(label: "anytls-idle"))
        timer.schedule(deadline: .now() + 30, repeating: 30)
        timer.setEventHandler { [weak self] in self?.sweepIdleSessions() }
        timer.resume()
        sweepTimer = timer
    }

    deinit {
        sweepTimer?.cancel()
    }

    func openStream(target: [UInt8], queue: DispatchQueue,
                    completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        if let session = reusableSession() {
            session.openStream(target: target, completion: completion)
            return
        }
        openBase(queue: queue) { [weak self] result in
            guard let self else { return }
            switch result {
            case .failure(let e):
                completion(.failure(e))
            case .success(let conn):
                self.lock.lock()
                let scheme = self.sharedPaddingScheme
                self.lock.unlock()
                let session = AnyTLSMultiplexSession(
                    conn: conn, passwordDigest: self.passwordDigest, queue: queue,
                    initialPaddingScheme: scheme,
                    onPaddingScheme: { [weak self] newScheme in
                        guard let self else { return }
                        self.lock.lock()
                        self.sharedPaddingScheme = newScheme
                        self.lock.unlock()
                    },
                    onClosed: { [weak self] closed in self?.remove(closed) })
                session.start { err in
                    if let err {
                        completion(.failure(err))
                        return
                    }
                    self.lock.lock()
                    self.sessions.append(session)
                    self.lock.unlock()
                    session.openStream(target: target, completion: completion)
                }
            }
        }
    }

    /// 建一条 AnyTLS 会话的底层字节流：Restls / JLS / ShadowTLS v3 取代普通 TLS。
    private func openBase(queue: DispatchQueue,
                          completion: @escaping @Sendable
                          (Result<ProxyStream, Error>) -> Void) {
        if let jls {
            // mihomo 的 JLS 握手 SNI 就是节点 Host（sni 缺省时用 server），
            // 必须与服务端 jls-config.sni 一致。
            let sni = tls.serverName.isEmpty ? server : tls.serverName
            JLSStream(host: server, port: port, sni: sni,
                      username: jls.username, password: jls.password,
                      alpn: tls.alpn) { result in
                completion(result.map { $0 as ProxyStream })
            }
            return
        }
        if let restls {
            // mihomo 的 Restls 握手 SNI 就是节点 Host（sni 缺省时用 server）。
            let sni = tls.serverName.isEmpty ? server : tls.serverName
            RestlsStream(host: server, port: port, sni: sni, options: restls,
                         alpn: tls.alpn, skipVerify: tls.skipVerify,
                         queue: queue) { result in
                completion(result.map { $0 as ProxyStream })
            }
            return
        }
        guard let shadowTLS else {
            if chromeFingerprint {
                // 通用 Chrome 120 形态自建 ClientHello（RealityTLS.mm 的 opt-in
                // plain 引擎）：握手后保留 TLS 记录层。证书校验走普通 TLS 语义
                // ——skip-cert-verify，以及 sni 主机名（节点 server 是 IP 时
                // 引擎按 IP SAN 校验）。ALPN 按 AnyTLS 现有语义把节点的 `alpn`
                // 原样交给引擎；未配置时引擎用 Chrome 默认 ["h2","http/1.1"]。
                //
                // 等 whenReady 再交出连接：握手失败（证书/协议错误）必须在
                // connect 阶段明确失败；普通 TLS 路径的 connectStream 也是
                // 握手完成才返回。
                let stream = RealityTLSStream(host: server, port: port,
                                              sni: tls.serverName,
                                              alpn: tls.alpn,
                                              skipVerify: tls.skipVerify,
                                              profile: fingerprintProfile ?? "chrome-133")
                let adapter = AnyTLSChromeTLSStream(stream: stream, queue: queue)
                stream.whenReady { error in
                    if let error {
                        completion(.failure(error))
                        return
                    }
                    completion(.success(adapter))
                }
                return
            }
            // ECH 证据：ECH 请求了但服务端没接受时 BoringTLS 直接让握手失败，
            // 能走到这里说明 ECH 结果已确定；把 ECH_ACCEPTED 写进诊断日志供
            // 自检断言（与 TUIC / Hysteria2 的 ECH 证据同语义）。只在配了
            // ech-opts 时打，默认路径没有这一行。
            let echRequested = tls.echConfigList != nil
            let serverName = tls.serverName
            let serverHost = server
            let serverPort = port
            ProxyTransport.connectStream(server: serverHost, port: serverPort,
                                         tls: tls, net: net, queue: queue) { result in
                #if BORING_TLS
                if echRequested, case .success(let stream) = result,
                   let boring = stream as? BoringTLSStream {
                    Diag.log("anytls", "ECH_ACCEPTED=\(boring.echAccepted ? 1 : 0) "
                             + "server=\(serverHost):\(serverPort) sni=\(serverName)")
                }
                #endif
                completion(result)
            }
            return
        }
        ShadowTLSStream.connect(host: server, port: port, sni: shadowTLS.host,
                                password: shadowTLS.password,
                                version: shadowTLS.version,
                                skipVerify: shadowTLS.skipVerify,
                                queue: queue, completion: completion)
    }

    private func reusableSession() -> AnyTLSMultiplexSession? {
        lock.lock()
        defer { lock.unlock() }
        sessions.removeAll { !$0.alive }
        return sessions.first { $0.canAcceptStream }
    }

    private func remove(_ session: AnyTLSMultiplexSession) {
        lock.lock()
        sessions.removeAll { $0 === session }
        lock.unlock()
    }

    private func sweepIdleSessions() {
        lock.lock()
        let idle = sessions.filter { $0.shouldCloseIdle }
        lock.unlock()
        for session in idle { session.closeIdle() }
    }

    func closeAll() {
        lock.lock()
        let current = sessions
        sessions.removeAll()
        lock.unlock()
        for session in current { session.closeIdle() }
    }
}

/// 一条 TLS 连接：承载多条流。
final class AnyTLSMultiplexSession: @unchecked Sendable {
    private let conn: ProxyStream
    /// 始终使用内部私有串行队列保护所有会话可变状态（绝不直接信任调用方队列，C-4）。
    private let work = DispatchQueue(label: "anytls.session.work")
    private let callbackQueue: DispatchQueue
    private let passwordDigest: Data
    private let onPaddingScheme: ((String) -> Void)?
    private let onClosed: (AnyTLSMultiplexSession) -> Void
    private var padding: AnyTLSPadding

    private let stateLock = NSLock()
    private var _alive = true
    private var _streamCount = 0

    private var nextStreamID: UInt32 = 0
    private var streams: [UInt32: AnyTLSMuxStream] = [:]
    private var rawRx = Data()
    private var rawRxOffset = 0
    private var reading = false
    private var started = false
    private var lastActiveAt = DispatchTime.now().uptimeNanoseconds

    private static let maxStreams = 8
    private static let streamHighWatermark = 256 * 1024
    private static let readChunkSize = 256 * 1024

    var alive: Bool {
        stateLock.lock(); defer { stateLock.unlock() }
        return _alive
    }

    var canAcceptStream: Bool {
        stateLock.lock(); defer { stateLock.unlock() }
        return _alive && _streamCount < Self.maxStreams
    }

    /// 没有活跃流且超过 60 秒没动过。
    var shouldCloseIdle: Bool {
        stateLock.lock(); defer { stateLock.unlock() }
        guard _alive, _streamCount == 0 else { return false }
        let idle = Double(DispatchTime.now().uptimeNanoseconds - lastActiveAt) / 1e9
        return idle > 60
    }

    func closeIdle() {
        work.async { self.failAll(DialerError.transport("anytls 空闲会话关闭")) }
    }

    init(conn: ProxyStream, passwordDigest: Data, queue: DispatchQueue,
         initialPaddingScheme: String? = nil,
         onPaddingScheme: ((String) -> Void)? = nil,
         onClosed: @escaping (AnyTLSMultiplexSession) -> Void) {
        self.conn = conn
        self.passwordDigest = passwordDigest
        self.callbackQueue = queue
        self.padding = AnyTLSPadding(scheme: initialPaddingScheme)
        self.onPaddingScheme = onPaddingScheme
        self.onClosed = onClosed
        // 底层的 TLS/TCP 失败（含证书/ECH 错误）要能打断所有流。
        conn.onFailure = { [weak self] error in
            self?.work.async { self?.failAll(error) }
        }
    }

    // MARK: - 会话建立

    func start(completion: @escaping @Sendable (Error?) -> Void) {
        work.async {
            guard !self.started else { return }
            self.started = true
            var initial = Data(self.passwordDigest)
            let plen = UInt16(self.padding.authPaddingLength)
            initial.append(UInt8(plen >> 8))
            initial.append(UInt8(plen & 0xff))
            initial.append(Data(repeating: 0, count: Int(plen)))
            let settings = "v=2\nclient=SDP\npadding-md5=\(self.padding.md5)"
            initial.append(self.padding.shape(Self.frame(cmd: 4, sid: 0,
                                                         payload: Data(settings.utf8))))
            self.conn.send(initial) { [weak self] err in
                guard let self else { return }
                if let err {
                    self.callbackQueue.async {
                        completion(DialerError.transport("anytls 认证包发送失败：\(err)"))
                    }
                    return
                }
                self.callbackQueue.async { completion(nil) }
                self.work.async { self.pumpRead() }
            }
        }
    }

    // MARK: - 流

    func openStream(target: [UInt8],
                    completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        work.async {
            guard self.alive else {
                self.callbackQueue.async {
                    completion(.failure(DialerError.transport("anytls 会话已关闭")))
                }
                return
            }
            self.nextStreamID += 1
            let sid = self.nextStreamID
            let stream = AnyTLSMuxStream(session: self, sid: sid)
            self.streams[sid] = stream
            self.stateLock.lock()
            self._streamCount += 1
            self.lastActiveAt = DispatchTime.now().uptimeNanoseconds
            self.stateLock.unlock()

            var batch = Data()
            batch.append(Self.frame(cmd: 1, sid: sid, payload: Data()))
            batch.append(Self.frame(cmd: 2, sid: sid, payload: Data(target)))
            self.conn.send(self.padding.shape(batch)) { [weak self] err in
                guard let self else { return }
                if let err {
                    self.work.async {
                        self.removeStream(sid)
                        self.callbackQueue.async {
                            completion(.failure(DialerError.transport("anytls 建流失败：\(err)")))
                        }
                    }
                    return
                }
                self.callbackQueue.async { completion(.success(stream)) }
            }
        }
    }

    fileprivate func sendData(_ sid: UInt32, data: Data,
                              completion: @escaping (Error?) -> Void) {
        work.async {
            guard self.alive, self.streams[sid] != nil else {
                completion(DialerError.transport("anytls 流已关闭"))
                return
            }
            guard !data.isEmpty else { completion(nil); return }
            let maxChunk = 32 * 1024
            let chunks = (data.count + maxChunk - 1) / maxChunk
            var batch = Data()
            batch.reserveCapacity(data.count + chunks * 7)
            let s0 = UInt8((sid >> 24) & 0xff)
            let s1 = UInt8((sid >> 16) & 0xff)
            let s2 = UInt8((sid >> 8) & 0xff)
            let s3 = UInt8(sid & 0xff)
            var offset = 0
            while offset < data.count {
                let n = min(data.count - offset, maxChunk)
                let start = data.startIndex + offset
                offset += n
                var hdr: (UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8) = (
                    2, s0, s1, s2, s3,
                    UInt8((n >> 8) & 0xff),
                    UInt8(n & 0xff)
                )
                withUnsafeBytes(of: &hdr) { batch.append(contentsOf: $0) }
                batch.append(data[start..<(start + n)])
            }
            self.conn.send(self.padding.shape(batch)) { err in
                completion(err.map { DialerError.transport("anytls 发送失败：\($0)") })
            }
        }
    }

    fileprivate func cancelStream(_ sid: UInt32) {
        work.async {
            guard self.alive, self.streams[sid] != nil else { return }
            let frame = self.padding.shape(Self.frame(cmd: 3, sid: sid, payload: Data()))
            self.conn.send(frame) { _ in }
            self.removeStream(sid)
        }
    }

    /// 流不再使用：从表里摘掉；会话本身继续留着复用（仅在 work 上调用）。
    private func removeStream(_ sid: UInt32) {
        guard streams.removeValue(forKey: sid) != nil else { return }
        stateLock.lock()
        _streamCount = max(0, _streamCount - 1)
        lastActiveAt = DispatchTime.now().uptimeNanoseconds
        stateLock.unlock()
    }

    // MARK: - 收帧（批量读取 + O(1) 游标解帧）

    private func pumpRead() {
        guard alive, !reading else { return }
        reading = true
        conn.receive(maximumLength: Self.readChunkSize) { [weak self] data, isDone, error in
            guard let self else { return }
            self.work.async {
                self.reading = false
                guard self.alive else { return }
                if let error {
                    self.failAll(error)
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
                self.drainFrames()
                guard self.alive else { return }
                if isDone {
                    if self.rawRxOffset < self.rawRx.count {
                        self.failAll(DialerError.transport("anytls 帧被截断"))
                    } else {
                        self.failAll(DialerError.transport("anytls 连接已关闭"))
                    }
                    return
                }
                self.pumpRead()
            }
        }
    }

    private func drainFrames() {
        while alive {
            let available = rawRx.count - rawRxOffset
            guard available >= 7 else { break }
            let base = rawRx.startIndex + rawRxOffset
            let cmd = rawRx[base]
            let sid = UInt32(rawRx[base + 1]) << 24
                | UInt32(rawRx[base + 2]) << 16
                | UInt32(rawRx[base + 3]) << 8
                | UInt32(rawRx[base + 4])
            let length = Int(rawRx[base + 5]) << 8
                | Int(rawRx[base + 6])
            let frameSize = 7 + length
            guard available >= frameSize else { break }
            let payloadStart = base + 7
            let payloadEnd = payloadStart + length
            rawRxOffset += frameSize
            if cmd == 2 {
                if length > 0 {
                    streams[sid]?.appendSlice(rawRx[payloadStart..<payloadEnd])
                }
            } else {
                let payload = length > 0 ? Data(rawRx[payloadStart..<payloadEnd]) : Data()
                handle(cmd: cmd, sid: sid, payload: payload)
            }
        }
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

    private func handle(cmd: UInt8, sid: UInt32, payload: Data) {
        switch cmd {
        case 0:     // waste
            break
        case 2:     // PSH
            streams[sid]?.append(payload)
        case 3:     // FIN
            streams[sid]?.remoteFIN()
        case 4:
            break
        case 5:     // alert：整条会话失效
            let text = String(data: payload, encoding: .utf8) ?? ""
            failAll(DialerError.rejected("anytls 服务器：\(text)"))
        case 6:     // 服务器下发新的填充规则：不重置活跃会话的 counter/sendPadding，并共享给后续新会话
            if let raw = String(data: payload, encoding: .utf8) {
                padding.update(scheme: raw, resetCounter: false)
                onPaddingScheme?(raw)
            }
        case 7:     // SYNACK：payload 非空表示建流失败，发 cmdFIN 并移除流
            if !payload.isEmpty, let stream = streams[sid] {
                let text = String(data: payload, encoding: .utf8) ?? ""
                let fin = padding.shape(Self.frame(cmd: 3, sid: sid, payload: Data()))
                conn.send(fin) { _ in }
                removeStream(sid)
                stream.fail(DialerError.rejected("anytls 建流失败：\(text)"))
            }
        case 8:     // 心跳：回显请求帧的 sid
            let frame = padding.shape(Self.frame(cmd: 9, sid: sid, payload: Data()))
            conn.send(frame) { _ in }
        default:
            break
        }
    }

    private func failAll(_ error: Error) {
        stateLock.lock()
        guard _alive else {
            stateLock.unlock()
            return
        }
        _alive = false
        stateLock.unlock()
        onClosed(self)
        let all = streams
        streams.removeAll()
        stateLock.lock()
        _streamCount = 0
        stateLock.unlock()
        for (_, stream) in all { stream.fail(error) }
        conn.cancel()
    }

    fileprivate static func frame(cmd: UInt8, sid: UInt32, payload: Data) -> Data {
        var out = Data(capacity: 7 + payload.count)
        out.append(cmd)
        out.append(UInt8((sid >> 24) & 0xff))
        out.append(UInt8((sid >> 16) & 0xff))
        out.append(UInt8((sid >> 8) & 0xff))
        out.append(UInt8(sid & 0xff))
        let len = UInt16(payload.count)
        out.append(UInt8((len >> 8) & 0xff))
        out.append(UInt8(len & 0xff))
        out.append(payload)
        return out
    }
}

/// 会话里的一条流，对转发层暴露 ProxyStream（内部全字段加锁，遵循 C-2/C-4）。
final class AnyTLSMuxStream: ProxyStream, @unchecked Sendable {
    private weak var session: AnyTLSMultiplexSession?
    private let sid: UInt32
    private let lock = NSLock()

    private var inbound = Data()
    private var inboundOffset = 0
    private var eof = false
    private var failure: Error?
    private var pendingReceive: ((Data?, Bool, Error?) -> Void)?
    private var pendingMaximum = 0
    private var sendClosed = false
    private var closed = false
    private var onFailureStorage: ((Error) -> Void)?

    private var inboundAvailable: Int { inbound.count - inboundOffset }

    var onFailure: ((Error) -> Void)? {
        get { lock.lock(); defer { lock.unlock() }; return onFailureStorage }
        set { lock.lock(); onFailureStorage = newValue; lock.unlock() }
    }

    init(session: AnyTLSMultiplexSession, sid: UInt32) {
        self.session = session
        self.sid = sid
    }

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        lock.lock()
        let err = failure
        let isClosed = closed || sendClosed
        lock.unlock()
        if let err { completion(err); return }
        if isClosed { completion(DialerError.transport("流已关闭")); return }
        if let session {
            session.sendData(sid, data: data, completion: completion)
        } else {
            completion(DialerError.transport("anytls 会话已关闭"))
        }
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        lock.lock()
        if inboundAvailable > 0 {
            let chunk = consumeInboundLocked(maximumLength: max(1, maximumLength))
            lock.unlock()
            completion(chunk, false, nil)
            return
        }
        if let failure {
            lock.unlock()
            completion(nil, false, failure)
            return
        }
        if eof {
            lock.unlock()
            completion(nil, true, nil)
            return
        }
        if closed {
            lock.unlock()
            completion(nil, false, DialerError.transport("流已关闭"))
            return
        }
        pendingReceive = completion
        pendingMaximum = max(1, maximumLength)
        lock.unlock()
    }

    /// AnyTLS 协议没有单向半关闭帧（cmdFIN 是双向拆流）；仅关闭本端写侧并保留读侧（C-2）。
    func finishSend() {
        lock.lock()
        sendClosed = true
        lock.unlock()
    }

    func cancel() {
        lock.lock()
        if closed { lock.unlock(); return }
        closed = true
        sendClosed = true
        let pending = pendingReceive
        pendingReceive = nil
        pendingMaximum = 0
        lock.unlock()
        session?.cancelStream(sid)
        pending?(nil, false, DialerError.transport("流已关闭"))
    }

    fileprivate func append(_ data: Data) {
        guard !data.isEmpty else { return }
        lock.lock()
        guard !closed, failure == nil else { lock.unlock(); return }
        if inboundAvailable == 0, let completion = pendingReceive, data.count <= max(1, pendingMaximum) {
            pendingReceive = nil
            pendingMaximum = 0
            lock.unlock()
            completion(data, false, nil)
            return
        }
        if inboundOffset == inbound.count {
            inbound = data
            inboundOffset = 0
        } else {
            inbound.append(data)
        }
        let delivered = takeDeliveryLocked()
        lock.unlock()
        if let delivered { delivered.completion(delivered.data, delivered.done, nil) }
    }

    fileprivate func appendSlice(_ slice: Data.SubSequence) {
        guard !slice.isEmpty else { return }
        lock.lock()
        guard !closed, failure == nil else { lock.unlock(); return }
        if inboundAvailable == 0, let completion = pendingReceive, slice.count <= max(1, pendingMaximum) {
            pendingReceive = nil
            pendingMaximum = 0
            lock.unlock()
            completion(Data(slice), false, nil)
            return
        }
        if inboundOffset == inbound.count {
            inbound = Data(slice)
            inboundOffset = 0
        } else {
            inbound.append(contentsOf: slice)
        }
        let delivered = takeDeliveryLocked()
        lock.unlock()
        if let delivered { delivered.completion(delivered.data, delivered.done, nil) }
    }

    fileprivate func remoteFIN() {
        lock.lock()
        eof = true
        let delivered = takeDeliveryLocked()
        lock.unlock()
        if let delivered { delivered.completion(delivered.data, delivered.done, nil) }
    }

    fileprivate func fail(_ error: Error) {
        lock.lock()
        guard failure == nil else { lock.unlock(); return }
        failure = error
        let pending = pendingReceive
        pendingReceive = nil
        pendingMaximum = 0
        let handler = onFailureStorage
        lock.unlock()
        pending?(nil, false, error)
        handler?(error)
    }

    private func consumeInboundLocked(maximumLength: Int) -> Data {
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

    private func takeDeliveryLocked() -> (completion: (Data?, Bool, Error?) -> Void, data: Data?, done: Bool)? {
        guard let completion = pendingReceive else { return nil }
        if inboundAvailable > 0 {
            let chunk = consumeInboundLocked(maximumLength: max(1, pendingMaximum))
            pendingReceive = nil
            pendingMaximum = 0
            return (completion, chunk, false)
        } else if eof {
            pendingReceive = nil
            pendingMaximum = 0
            return (completion, nil, true)
        }
        return nil
    }
}


// MARK: - UOT（UDP-over-TCP）

private final class AnyTLSStreamBox: @unchecked Sendable {
    var stream: ProxyStream?
}

/// sing-box 的 UOT 帧格式：
///   Request:  isConnect(1) + AddrPort
///   Packet:   AddrPort + length(2, big-endian) + payload
/// AddrPort 的 family byte 与 SOCKS5 不同：0x00 IPv4、0x01 IPv6、0x02 FQDN。
private enum AnyTLSUOT {
    static let magicAddress = "sp.v2.udp-over-tcp.arpa"

    static func encodeAddress(host: String, port: UInt16) -> Data? {
        var out = Data()
        if let v4 = IPv4Address(host) {
            out.append(0x00)
            out.append(contentsOf: v4.rawValue)
        } else if let v6 = IPv6Address(host) {
            out.append(0x01)
            out.append(contentsOf: v6.rawValue)
        } else {
            let name = Array(host.utf8)
            guard name.count <= 255 else { return nil }
            out.append(0x02)
            out.append(UInt8(name.count))
            out.append(contentsOf: name)
        }
        out.append(UInt8(port >> 8))
        out.append(UInt8(port & 0xff))
        return out
    }

    static func decodeAddress(_ data: Data, base: Int, offset: inout Int) -> (String, UInt16)? {
        let total = data.count
        guard offset < total else { return nil }
        let family = data[base + offset]
        offset += 1
        let host: String
        switch family {
        case 0x00:
            guard offset + 4 <= total else { return nil }
            let p = base + offset
            host = "\(data[p]).\(data[p+1]).\(data[p+2]).\(data[p+3])"
            offset += 4
        case 0x01:
            guard offset + 16 <= total else { return nil }
            var addr = in6_addr()
            let p = base + offset
            withUnsafeMutableBytes(of: &addr) { dst in
                for i in 0..<16 { dst[i] = data[p + i] }
            }
            var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
            inet_ntop(AF_INET6, &addr, &buf, socklen_t(INET6_ADDRSTRLEN))
            host = String(cString: buf)
            offset += 16
        case 0x02:
            guard offset < total else { return nil }
            let length = Int(data[base + offset])
            offset += 1
            guard offset + length <= total else { return nil }
            host = String(decoding: data[(base + offset)..<(base + offset + length)], as: UTF8.self)
            offset += length
        default:
            return nil
        }
        guard offset + 2 <= total else { return nil }
        let port = UInt16(data[base + offset]) << 8 | UInt16(data[base + offset + 1])
        offset += 2
        return (host, port)
    }

    static func decodePacket(_ data: Data, offset: inout Int) -> (payload: Data, address: String)? {
        let base = data.startIndex
        var cursor = offset
        guard let (host, port) = decodeAddress(data, base: base, offset: &cursor) else { return nil }
        guard cursor + 2 <= data.count else { return nil }
        let length = Int(data[base + cursor]) << 8 | Int(data[base + cursor + 1])
        cursor += 2
        guard cursor + length <= data.count else { return nil }
        let payload = Data(data[(base + cursor)..<(base + cursor + length)])
        offset = cursor + length
        let address = host.contains(":") && !host.hasPrefix("[")
            ? "[\(host)]:\(port)" : "\(host):\(port)"
        return (payload, address)
    }

}

/// 一条 UOT 关联：一个 AnyTLS 流承载多个 UDP 目标，5-tuple 由上层
/// `UDPFlow` 管理。首次 send 时把 UOT Request 和数据帧合并发出，避免
/// “请求还没写、数据先到”的竞态。
private final class AnyTLSUDPTransport: UDPFlowTransport, @unchecked Sendable {
    private let stream: ProxyStream
    private let initialHost: String
    private let initialPort: UInt16
    private let queue: DispatchQueue
    private let lock = NSLock()
    private let semaphore = DispatchSemaphore(value: 0)
    private var replies: [(Data, String)] = []
    private var repliesHead = 0
    private var buffer = Data()
    private var bufferOffset = 0
    private var requestSent = false
    private var closed = false
    private var failure: Error?

    init(stream: ProxyStream, initialHost: String, initialPort: UInt16,
         queue: DispatchQueue) {
        self.stream = stream
        self.initialHost = initialHost
        self.initialPort = initialPort
        self.queue = queue
        stream.onFailure = { [weak self] error in
            guard let self else { return }
            self.lock.lock()
            if self.failure == nil { self.failure = error }
            self.closed = true
            self.lock.unlock()
            self.semaphore.signal()
        }
        readNext()
    }

    func send(_ payload: Data, host: String, port: UInt16) -> Error? {
        guard payload.count <= 65535 else {
            return DialerError.badConfig("UOT payload 超过 65535 字节")
        }
        guard let address = AnyTLSUOT.encodeAddress(host: host, port: port)
        else { return DialerError.badConfig("UOT 目标地址过长") }
        var frame = Data()
        lock.lock()
        if closed { lock.unlock(); return DialerError.transport("UOT 关联已关闭") }
        if !requestSent {
            // UOT Request 用的是 M.SocksaddrSerializer（SOCKS5 ATYP 0x01/0x04/0x03），
            // 而 UOT Packet 用的是 uot.AddrParser（0x00/0x01/0x02）；两者不能混用。
            guard let initial = SOCKS5Address.encode(host: initialHost,
                                                     port: initialPort) else {
                lock.unlock()
                return DialerError.badConfig("UOT 初始目标地址无效")
            }
            requestSent = true
            frame.append(0)          // isConnect = false：每条 packet 带目标地址
            frame.append(contentsOf: initial)
        }
        lock.unlock()
        frame.append(address)
        frame.append(UInt8(payload.count >> 8))
        frame.append(UInt8(payload.count & 0xff))
        frame.append(payload)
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
        lock.unlock()
        stream.cancel()
        semaphore.signal()
    }

    private func readNext() {
        lock.lock()
        if closed { lock.unlock(); return }
        lock.unlock()
        stream.receive(maximumLength: 262_144) { [weak self] data, done, error in
            guard let self else { return }
            if let data, !data.isEmpty {
                self.lock.lock()
                if self.bufferOffset == self.buffer.count {
                    self.buffer = data
                    self.bufferOffset = 0
                } else {
                    self.buffer.append(data)
                }
                while let packet = AnyTLSUOT.decodePacket(self.buffer, offset: &self.bufferOffset) {
                    if self.replies.count - self.repliesHead >= 1024 {
                        self.replies[self.repliesHead] = (Data(), "")
                        self.repliesHead += 1
                    }
                    self.replies.append((packet.payload, packet.address))
                    self.semaphore.signal()
                }
                if self.bufferOffset == self.buffer.count {
                    if !self.buffer.isEmpty {
                        self.buffer.removeAll(keepingCapacity: true)
                        self.bufferOffset = 0
                    }
                } else if self.bufferOffset >= 65536 && self.bufferOffset * 2 >= self.buffer.count {
                    self.buffer.removeFirst(self.bufferOffset)
                    self.bufferOffset = 0
                }
                self.lock.unlock()
            }
            if error != nil || done {
                self.lock.lock()
                if self.failure == nil, let error { self.failure = error }
                self.closed = true
                self.lock.unlock()
                self.semaphore.signal()
                return
            }
            self.readNext()
        }
    }
}

/// 链式 AnyTLS 的流：会话只为这一条连接创建，流结束/取消时同步关闭会话，
/// 否则底层 TLS（跑在前置代理上的那条流）会一直挂着。
final class AnyTLSChainedStream: ProxyStream, @unchecked Sendable {
    private let inner: ProxyStream
    private let closeSession: () -> Void
    private let lock = NSLock()
    private var closed = false

    var onFailure: ((Error) -> Void)? {
        didSet { inner.onFailure = onFailure }
    }

    init(inner: ProxyStream, close: @escaping () -> Void) {
        self.inner = inner
        self.closeSession = close
    }

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        inner.send(data, completion: completion)
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        inner.receive(maximumLength: maximumLength) { [weak self] data, isDone, error in
            if isDone || error != nil { self?.shutdown() }
            completion(data, isDone, error)
        }
    }

    func finishSend() {
        inner.finishSend()
    }

    func cancel() {
        inner.cancel()
        shutdown()
    }

    private func shutdown() {
        lock.lock()
        let already = closed
        closed = true
        lock.unlock()
        guard !already else { return }
        closeSession()
    }
}
