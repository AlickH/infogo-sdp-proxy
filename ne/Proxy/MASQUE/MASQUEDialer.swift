import Foundation

/// MASQUE 原生拨号器（HTTP/3，ngtcp2 + nghttp3 + BoringSSL）。
///
/// ── 形态 ─────────────────────────────────────────────────────────────────
///
/// 1. **TCP 目标：HTTP/3 CONNECT（L4 模式）**
///
///    与 mihomo 的 `network: h3-l4proxy` 完全一致：一条 HTTP/3 请求流，
///    `:method=CONNECT` + `:authority=目标 host:port`，2xx 之后就是裸 TCP
///    字节流。Cloudflare 的 `consumer-masque-proxy.cloudflareclient.com`
///    是这种端点。普通 MASQUE（`network` 为空或 `h2`）走的是 CONNECT-IP
///    （RFC 9484）+ 用户态 IP 栈，那是 L3 形态，由 `MASQUEEngine` 接管，
///    不在本文件——所以 `supports` 只接受 `h3-l4proxy`。
///
/// 2. **UDP 目标：CONNECT-UDP（RFC 9298）**
///
///    `udp: true` 时，每个目标 host:port 开一条扩展 CONNECT
///    （`:protocol=connect-udp`），UDP 载荷用 H3 datagram 或 DATAGRAM
///    capsule 承载。注意 **CONNECT-UDP 只能承载 UDP**，不能作为 TCP 隧道。
///    HTTP/3（h3-l4proxy）与 HTTP/2（`network: h2`）两种传输都支持：
///    h2 下走 RFC 8441 扩展 CONNECT + DATAGRAM capsule，每个目标一条
///    请求流。服务端不支持时该 UDP 流明确失败（不会静默改成别的路径）。
///
///    `network: h2` 的节点在合并架构里是 CONNECT-IP L3，由
///    `MASQUEEngine` 接管 TCP/UDP；这里支持 h2 的 CONNECT-UDP 是为了让
///    同一个 MASQUEConnection 能力完整（也供 L4 用法直接构造），
///    所以 `supports()` 仍只接受 h3-l4proxy，避免抢走 L3 节点。
///
/// 认证与 mihomo 一致：`private-key`（base64 SEC1 EC 私钥）由 C 层现场
/// 生成自签客户端证书；`public-key`（base64 PKIX 公钥）pin 服务端证书公钥。
final class MASQUEDialer: ProxyDialer, @unchecked Sendable {
    static var types: [String] { ["masque"] }

    private let server: String
    private let port: UInt16
    private let sni: String
    private let username: String
    private let password: String
    private let privateKey: String
    private let publicKey: String
    private let skipCertVerify: Bool
    private let network: String
    private let udpEnabled: Bool
    private let options: MASQUEOptions
    private let configError: String?

    private let lock = NSLock()
    private var connection: MASQUEConnection?

    func resetPooledConnections() {
        lock.lock()
        let old = connection
        connection = nil
        lock.unlock()
        old?.cancel()
    }

    init(name: String, config: [String: String],
         maps: [String: [String: String]] = [:]) {
        let server = (config["server"] ?? "").trimmingCharacters(in: .whitespaces)
        let port = UInt16((config["port"] ?? "").trimmingCharacters(in: .whitespaces)) ?? 0
        let username = (config["username"] ?? "").trimmingCharacters(in: .whitespaces)
        let password = config["password"] ?? ""
        let privateKey = (config["private-key"] ?? "").trimmingCharacters(in: .whitespaces)
        let publicKey = (config["public-key"] ?? "").trimmingCharacters(in: .whitespaces)
        let sni = (config["sni"] ?? config["servername"] ?? "")
            .trimmingCharacters(in: .whitespaces)
        let network = (config["network"] ?? "").trimmingCharacters(in: .whitespaces).lowercased()
        let skip = config.bool("skip-cert-verify")
        let udp = config.bool("udp")

        // ip-stack 在 mihomo 是 map（ip-stack: { mode: ... }），合到解析输入里。
        var optionValues = config
        if let mode = maps["ip-stack"]?["mode"], !mode.isEmpty,
           (optionValues["ip-stack"] ?? "").isEmpty {
            optionValues["ip-stack"] = mode
        }
        var parsedOptions = MASQUEOptions()
        var optionError: String?
        do {
            parsedOptions = try MASQUEOptions.parse(optionValues)
            // L4 没有内层 IP 包/IP 栈：这些选项在 h3-l4proxy 下不适用，
            // 明确拒绝而不是静默忽略。
            if parsedOptions.mtu != nil {
                optionError = "mtu 只作用于 CONNECT-IP L3（h3-l4proxy 没有"
                    + "内层 IP 包，无从生效）"
            } else if parsedOptions.ipStack != nil {
                optionError = "ip-stack 只作用于 CONNECT-IP L3（h3-l4proxy "
                    + "没有 IP 栈；CONNECT 直接把目标字节流转发）"
            }
        } catch {
            optionError = error.localizedDescription
        }

        var error: String?
        if server.isEmpty {
            error = "masque 需要 server"
        } else if port == 0 {
            error = "masque 需要 port"
        } else if network != "h3-l4proxy" && network != "h2" {
            error = "原生 MASQUE 的 L4 形态只有 h3-l4proxy（TCP over HTTP/3 "
                + "CONNECT）；network=h2 只承载 CONNECT-UDP；"
                + "当前 network=\(network.isEmpty ? "空（CONNECT-IP L3）" : network)"
        }
        if error == nil, let optionError {
            error = "masque 选项无效：\(optionError)"
        }

        if error == nil, let modifier = Self.unsupportedTLSModifier(config, type: "masque") {
            error = modifier
        }
        self.server = server
        self.port = port
        self.sni = sni.isEmpty ? server : sni
        self.username = username
        self.password = password
        self.privateKey = privateKey
        self.publicKey = publicKey
        self.skipCertVerify = skip
        self.network = network
        self.udpEnabled = udp
        self.options = parsedOptions
        self.configError = error
    }

    static func supports(config: [String: String],
                         maps: [String: [String: String]] = [:]) -> Bool {
        let server = (config["server"] ?? "").trimmingCharacters(in: .whitespaces)
        guard !server.isEmpty,
              let port = UInt16((config["port"] ?? "").trimmingCharacters(in: .whitespaces)),
              port > 0
        else { return false }
        // 没实现的变体明确交给注册阶段失败：不静默忽略用户配置。
        guard (config["network"] ?? "").trimmingCharacters(in: .whitespaces)
            .lowercased() == "h3-l4proxy" else { return false }
        var optionValues = config
        if let mode = maps["ip-stack"]?["mode"], !mode.isEmpty,
           (optionValues["ip-stack"] ?? "").isEmpty {
            optionValues["ip-stack"] = mode
        }
        let options: MASQUEOptions
        do {
            options = try MASQUEOptions.parse(optionValues)
        } catch {
            Diag.log("proxy", "masque 注册被拒绝：\(error.localizedDescription)")
            return false
        }
        if options.mtu != nil {
            Diag.log("proxy", "masque 注册被拒绝：mtu 只作用于 CONNECT-IP L3；"
                + "h3-l4proxy 没有内层 IP 包")
            return false
        }
        if options.ipStack != nil {
            Diag.log("proxy", "masque 注册被拒绝：ip-stack 只作用于"
                + " CONNECT-IP L3；h3-l4proxy 没有 IP 栈")
            return false
        }
        return true
    }

    func connect(host: String, port targetPort: UInt16,
                 queue: DispatchQueue,
                 completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        guard configError == nil else {
            completion(.failure(DialerError.badConfig(configError ?? "masque 配置无效")))
            return
        }
        if network == "h2" {
            completion(.failure(DialerError.badConfig(
                "masque network=h2 只承载 CONNECT-UDP；TCP 请用 h3-l4proxy "
                + "或 CONNECT-IP L3")))
            return
        }
        let conn = preparedConnection()
        // remote-dns-resolve：域名先经隧道内的 DNS 解析成 IP，再对 IP 发
        // CONNECT。IP 字面量目标不需要解析，直接走原来的路径。
        guard options.remoteDNSResolve, !masqueIsIPLiteral(host),
              !options.dnsServers.isEmpty else {
            openTCP(connection: conn, host: host, port: targetPort,
                    queue: queue, completion: completion)
            return
        }
        MASQUERemoteDNS(connection: conn, servers: options.dnsServers,
                        host: host, queue: queue) { [weak self] result in
            guard let self else { return }
            switch result {
            case .failure(let error):
                if !conn.usable { self.discard(conn) }
                queue.async { completion(.failure(error)) }
            case .success(let address):
                SDPDialerLog.log("masque remote-dns \(host) → \(address) "
                    + "via \(self.options.dnsServers.map { "\($0.host):\($0.port)" })")
                self.openTCP(connection: conn, host: address, port: targetPort,
                             queue: queue, completion: completion)
            }
        }
    }

    private func openTCP(connection conn: MASQUEConnection, host: String,
                         port targetPort: UInt16, queue: DispatchQueue,
                         completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        conn.openTCP(toHost: host, port: targetPort) { [weak self] cStream, error in
            guard let cStream else {
                if let self, !conn.usable { self.discard(conn) }
                let message = error?.localizedDescription ?? "打开 CONNECT 失败"
                queue.async {
                    completion(.failure(DialerError.transport("masque: \(message)")))
                }
                return
            }
            let stream = MASQUEProxyStream(cStream: cStream, queue: queue)
            SDPDialerLog.log("masque ok \(host):\(targetPort) "
                + "server=\(self?.server ?? "?"):\(self?.port ?? 0)")
            queue.async { completion(.success(stream)) }
        }
    }

    func udpTransport(host: String, port: UInt16,
                      queue: DispatchQueue) -> UDPFlowTransport? {
        guard configError == nil, udpEnabled else { return nil }
        return MASQUEUDPTransport(connection: preparedConnection(),
                                  host: host, port: port, queue: queue)
    }

    func preparedConnection() -> MASQUEConnection {
        lock.lock()
        defer { lock.unlock() }
        if let connection, connection.usable { return connection }
        let fresh = MASQUEConnection(host: server, port: port,
                                     sni: sni,
                                     privateKey: privateKey.isEmpty ? nil : privateKey,
                                     publicKey: publicKey.isEmpty ? nil : publicKey,
                                     skipCertVerify: skipCertVerify,
                                     network: network,
                                     congestionControl: options.congestionControlConfigured
                                        ? options.congestionControl.rawValue : nil,
                                     cwnd: options.cwndPackets ?? 0,
                                     bbrProfile: nil,
                                     username: username.isEmpty ? nil : username,
                                     password: password.isEmpty ? nil : password)
        connection = fresh
        return fresh
    }

    private func discard(_ conn: MASQUEConnection) {
        lock.lock()
        if connection === conn { connection = nil }
        lock.unlock()
    }
}

extension MASQUEConnection: @unchecked Sendable {}
extension MASQUEStream: @unchecked Sendable {}
extension MASQUEUDPFlow: @unchecked Sendable {}

/// 一条 HTTP/3 CONNECT 隧道，暴露成 ProxyStream。
final class MASQUEProxyStream: ProxyStream, @unchecked Sendable {
    private let cStream: MASQUEStream
    private let queue: DispatchQueue

    var onFailure: ((Error) -> Void)? {
        didSet {
            guard onFailure != nil else { return }
            cStream.failureHandler = { [weak self] error in
                guard let self else { return }
                self.queue.async { self.onFailure?(error) }
            }
        }
    }

    init(cStream: MASQUEStream, queue: DispatchQueue) {
        self.cStream = cStream
        self.queue = queue
    }

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        cStream.send(data) { [queue] error in
            queue.async { completion(error) }
        }
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        cStream.receiveMaximumLength(UInt(maximumLength)) { [queue] data, eof, error in
            queue.async { completion(data, eof, error) }
        }
    }

    func finishSend() {
        cStream.finishSend()
    }

    func cancel() {
        cStream.cancel()
    }
}

/// 把一条 CONNECT-UDP 请求流包装成 UDPFlowTransport（每个目标一条流）。
///
/// C 层的 `openUDP` 要等 2xx 才返回 flow（HTTP/2 还要先等服务端的
/// SETTINGS_ENABLE_CONNECT_PROTOCOL），而 `udpTransport` 是同步
/// 返回的，所以这里在 flow 就绪前缓存最多 256 个载荷；就绪后按顺序补发。
final class MASQUEUDPTransport: UDPFlowTransport, @unchecked Sendable {
    private static let maxPending = 256

    private let lock = NSLock()
    private let semaphore = DispatchSemaphore(value: 0)
    private let queue: DispatchQueue
    private let address: String
    private var flow: MASQUEUDPFlow?
    private var pendingSends: [Data] = []
    private var replies: [Data] = []
    private var repliesHead: Int = 0
    private var closed = false
    private var failed = false

    init(connection: MASQUEConnection, host: String, port: UInt16,
         queue: DispatchQueue) {
        self.queue = queue
        self.address = host.contains(":") ? "[\(host)]:\(port)" : "\(host):\(port)"
        connection.openUDP(toHost: host, port: port) { [weak self] flow, error in
            guard let self else {
                flow?.cancel()
                return
            }
            self.queue.async { self.handleOpen(flow: flow, error: error) }
        }
    }

    func send(_ payload: Data, host: String, port: UInt16) -> Error? {
        lock.lock()
        if closed { lock.unlock(); return nil }
        if failed {
            lock.unlock()
            return DialerError.transport("masque CONNECT-UDP 未建立")
        }
        if let flow {
            lock.unlock()
            flow.sendPayload(payload, completion: { _ in })
            return nil
        }
        if pendingSends.count < Self.maxPending {
            pendingSends.append(payload)
        }
        lock.unlock()
        return nil
    }

    func receive() -> (payload: Data, address: String)? {
        semaphore.wait()
        lock.lock()
        defer { lock.unlock() }
        guard !closed, repliesHead < replies.count else { return nil }
        let payload = replies[repliesHead]
        repliesHead += 1
        if repliesHead == replies.count {
            replies.removeAll(keepingCapacity: true)
            repliesHead = 0
        } else if repliesHead >= 64 && repliesHead * 2 >= replies.count {
            replies.removeFirst(repliesHead)
            repliesHead = 0
        }
        return (payload, address)
    }

    func close() {
        lock.lock()
        if closed {
            lock.unlock()
            return
        }
        closed = true
        let flow = self.flow
        self.flow = nil
        pendingSends.removeAll()
        lock.unlock()
        flow?.cancel()
        semaphore.signal()
    }

    private func handleOpen(flow: MASQUEUDPFlow?, error: Error?) {
        lock.lock()
        if closed {
            lock.unlock()
            flow?.cancel()
            return
        }
        guard let flow else {
            failed = true
            lock.unlock()
            if let error {
                Diag.log("proxy", "masque CONNECT-UDP \(address) 失败: "
                    + error.localizedDescription)
            }
            semaphore.signal()
            return
        }
        self.flow = flow
        // handlePayload / handleFailure 均由 self.lock 保护，直接同步入队省去每包 queue.async 跳转。
        flow.receiveHandler = { [weak self] payload in
            self?.handlePayload(payload)
        }
        flow.failureHandler = { [weak self] error in
            self?.handleFailure(error)
        }
        let pending = pendingSends
        pendingSends.removeAll()
        lock.unlock()
        for payload in pending {
            flow.sendPayload(payload, completion: { _ in })
        }
    }

    private func handlePayload(_ payload: Data) {
        lock.lock()
        if closed || failed {
            lock.unlock()
            return
        }
        replies.append(payload)
        lock.unlock()
        semaphore.signal()
    }

    private func handleFailure(_ error: Error) {
        lock.lock()
        if closed || failed {
            lock.unlock()
            return
        }
        failed = true
        let flow = self.flow
        self.flow = nil
        pendingSends.removeAll()
        lock.unlock()
        flow?.cancel()
        Diag.log("proxy", "masque CONNECT-UDP \(address) 中止: "
            + error.localizedDescription)
        semaphore.signal()
    }
}

/// `remote-dns-resolve` 的实现：经 MASQUE CONNECT 隧道做 DNS-over-TCP。
///
/// 与 mihomo 的 l4 proxy 语义一致：域名目标不由本机系统 DNS 解析，而是在
/// 隧道内开一条到 dns 服务器的 TCP 流（RFC 1035 §4.2.2：两字节长度前缀），
/// 拿到 A 记录后再对解析出的 IP 发起 CONNECT。解析流量因此真正走代理端
/// 网络，本机系统 DNS 不参与。
///
/// `dns` 列表按顺序尝试：一条流的查询失败/无 A 记录就换下一个服务器；
/// 整体 8 秒超时，成功后关闭这条 DNS 流（它只用于解析，不复用）。
final class MASQUERemoteDNS: @unchecked Sendable {
    private static let timeoutSeconds: Double = 8
    private static let responseLimit = 4096

    private let connection: MASQUEConnection
    private let servers: [MASQUEDNSServer]
    private let host: String
    private let queue: DispatchQueue
    private let completion: (Result<String, Error>) -> Void
    private let stateQueue: DispatchQueue

    private var serverIndex = 0
    private var stream: MASQUEStream?
    private var buffer = Data()
    private var finished = false
    private var deadline = DispatchTime.now()
    private var timeoutItem: DispatchWorkItem?
    /// 解析期间自持有：connect() 返回后没有别的强引用，否则对象在
    /// CONNECT 完成的回调到达前就被释放，整个解析静默卡死。
    private var selfRetain: MASQUERemoteDNS?

    init(connection: MASQUEConnection, servers: [MASQUEDNSServer],
         host: String, queue: DispatchQueue,
         completion: @escaping (Result<String, Error>) -> Void) {
        self.connection = connection
        self.servers = servers
        self.host = host
        self.queue = queue
        self.completion = completion
        self.stateQueue = DispatchQueue(label: "masque.remote-dns")
        self.deadline = .now() + .milliseconds(Int(Self.timeoutSeconds * 1000))
        let item = DispatchWorkItem { [weak self] in
            guard let self else { return }
            self.stateQueue.async {
                guard !self.finished else { return }
                self.finish(.failure(DialerError.transport(
                    "masque remote-dns: \(self.host) 解析超时"
                    + "（\(self.servers.count) 个 dns 服务器）")))
            }
        }
        self.timeoutItem = item
        DispatchQueue.global(qos: .utility)
            .asyncAfter(deadline: .now() + Self.timeoutSeconds, execute: item)
        self.selfRetain = self
        nextServer()
    }

    private func nextServer() {
        guard !finished else { return }
        guard serverIndex < servers.count else {
            finish(.failure(DialerError.transport(
                "masque remote-dns: \(host) 在所有 dns 服务器上都没有 A 记录")))
            return
        }
        let server = servers[serverIndex]
        serverIndex += 1
        connection.openTCP(toHost: server.host, port: server.port) { [weak self] cStream, error in
            guard let self else {
                cStream?.cancel()
                return
            }
            self.stateQueue.async {
                guard !self.finished else {
                    cStream?.cancel()
                    return
                }
                guard let cStream else {
                    self.retryOrFail(server: server,
                                     error: error ?? DialerError.transport(
                                        "masque remote-dns: 打开 "
                                        + "\(server.host):\(server.port) 失败"))
                    return
                }
                self.stream = cStream
                self.buffer = Data()
                let message = DnsMessage.buildQuery(self.host)
                var framed = Data([UInt8((message.count >> 8) & 0xff),
                                   UInt8(message.count & 0xff)])
                framed.append(message)
                cStream.send(framed) { [weak self] error in
                    guard let self else { return }
                    self.stateQueue.async {
                        guard !self.finished else { return }
                        if let error {
                            self.retryOrFail(server: server, error: error)
                            return
                        }
                        self.readResponse(server: server)
                    }
                }
            }
        }
    }

    private func readResponse(server: MASQUEDNSServer) {
        guard !finished, self.stream != nil else { return }
        self.stream?.receiveMaximumLength(UInt(Self.responseLimit)) { [weak self] data, eof, error in
            guard let self else { return }
            self.stateQueue.async {
                guard !self.finished, let stream = self.stream else { return }
                if let error {
                    self.retryOrFail(server: server,
                                     error: DialerError.transport(
                                        "masque remote-dns: 读取 "
                                        + "\(server.host):\(server.port) 失败: "
                                        + error.localizedDescription))
                    return
                }
                if let data { self.buffer.append(data) }
                if self.buffer.count >= 2 {
                    let length = Int(self.buffer[0]) << 8 | Int(self.buffer[1])
                    if length > 0, self.buffer.count >= 2 + length {
                        let message = self.buffer.subdata(in: 2..<(2 + length))
                        if let answer = DnsMessage.parseAnswers(message).first {
                            self.finish(.success(answer.ip))
                        } else {
                            self.retryOrFail(server: server,
                                             error: DialerError.transport(
                                                "masque remote-dns: \(server.host)"
                                                + ":\(server.port) 对 \(self.host)"
                                                + " 没有返回 A 记录"))
                        }
                        return
                    }
                }
                if eof {
                    self.retryOrFail(server: server,
                                     error: DialerError.transport(
                                        "masque remote-dns: \(server.host):"
                                        + "\(server.port) 提前关闭"))
                    return
                }
                self.readResponse(server: server)
            }
        }
    }

    private func retryOrFail(server: MASQUEDNSServer, error: Error) {
        let current = stream
        stream = nil
        current?.cancel()
        Diag.log("proxy", "masque remote-dns \(server.host):\(server.port) "
            + "解析失败，尝试下一个: \(error.localizedDescription)")
        if DispatchTime.now() >= deadline {
            finish(.failure(error))
            return
        }
        nextServer()
    }

    private func finish(_ result: Result<String, Error>) {
        guard !finished else { return }
        finished = true
        timeoutItem?.cancel()
        let current = stream
        stream = nil
        current?.cancel()
        selfRetain = nil
        let completion = self.completion
        // 与 ProxyDialer 的约定一致：回调切回调用方传入的队列。
        queue.async { completion(result) }
    }
}
