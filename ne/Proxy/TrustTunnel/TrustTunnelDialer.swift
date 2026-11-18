import Foundation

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
    private let echOptions: String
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
        let fingerprint = (config["client-fingerprint"] ?? "")
            .trimmingCharacters(in: .whitespaces)
        let ech = (config["ech-opts"] ?? "").trimmingCharacters(in: .whitespaces)

        var error: String?
        if server.isEmpty {
            error = "trusttunnel 需要 server"
        } else if port == 0 {
            error = "trusttunnel 需要 port"
        } else if !fingerprint.isEmpty {
            // 不静默忽略：传了指纹但没实现，节点会按系统 TLS 连接，行为不符。
            error = "trusttunnel client-fingerprint=\(fingerprint) 尚未实现"
        } else if !ech.isEmpty {
            error = "trusttunnel ech-opts 尚未实现"
        } else {
            error = TrustTunnelProtocol.alpnValidationError(
                configured: alpn, quic: quic)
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
        self.clientFingerprint = fingerprint
        self.echOptions = ech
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
        let quic = config.bool("quic")
        let alpn = (config["alpn"] ?? "").lowercased()
        if let error = TrustTunnelProtocol.alpnValidationError(
            configured: alpn, quic: quic) {
            Diag.log("trusttunnel", error + "；节点拒绝注册")
            return false
        }
        if !(config["client-fingerprint"] ?? "").trimmingCharacters(in: .whitespaces).isEmpty {
            Diag.log("trusttunnel", "client-fingerprint 尚未实现；节点拒绝注册")
            return false
        }
        if !(config["ech-opts"] ?? "").trimmingCharacters(in: .whitespaces).isEmpty {
            Diag.log("trusttunnel", "ech-opts 尚未实现；节点拒绝注册")
            return false
        }
        return true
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
        let openQueue = DispatchQueue(label: "trusttunnel.udp.open")
        let semaphore = DispatchSemaphore(value: 0)
        let box = StreamBox()
        openStream(host: host, port: port,
                   authority: TrustTunnelProtocol.udpMagicAddress,
                   queue: openQueue) { result in
            if case .success(let stream) = result { box.stream = stream }
            semaphore.signal()
        }
        guard semaphore.wait(timeout: .now() + 5) == .success,
              let stream = box.stream else {
            Diag.log(Self.logPrefix, "UDP \(host):\(port) 建立 _udp2 失败")
            return nil
        }
        return TrustTunnelUDPTransport(stream: stream,
                                       queue: DispatchQueue(label: "trusttunnel.udp"))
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
                          extraHeaders: extraHeaders) { result in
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
                        onClose: { [weak self] in self?.noteH2End(c) })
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
        let fresh = HTTP2Client(host: server, port: port, sni: sni,
                                privateKeyDER: nil, certificateDER: nil,
                                pinnedServerKeyDER: nil,
                                skipVerify: skipCertVerify)
        fresh.onFailure = { [weak self] _ in self?.dropH2(fresh) }
        return fresh
    }

    /// H3 先保持单连接多 stream；池化只在 H2 做，避免 QUIC 连接数不可控。
    private func preparedH3Client() -> TrustTunnelH3Client {
        lock.lock()
        if let existing = h3Clients.first {
            lock.unlock()
            return existing
        }
        let fresh = TrustTunnelH3Client(server: server, port: port, sni: sni,
                                        skipVerify: skipCertVerify)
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
        let h2 = clients
        let h3 = h3Clients
        lock.unlock()
        for client in h2 { checkH2(client) }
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
        healthQueue.asyncAfter(deadline: .now() + 5, execute: timeout)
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
        healthQueue.asyncAfter(deadline: .now() + 5, execute: timeout)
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

    init(server: String, port: UInt16, sni: String, skipVerify: Bool) {
        var configuration = SwiftQUICConnection.Configuration(
            alpn: TrustTunnelProtocol.alpn(quic: true))
        // rustls 会把 IP 当 SNI 视为非法扩展；只有域名形态才发送。
        if !sni.isEmpty, !Self.isIPLiteral(sni) {
            configuration.serverName = sni
        }
        configuration.insecure = skipVerify
        configuration.idleTimeout = 60
        configuration.handshakeTimeout = 15
        configuration.keepAliveInterval = 20
        configuration.initialMaxData = 16 * 1024 * 1024
        configuration.initialMaxStreamData = 4 * 1024 * 1024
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

private final class StreamBox: @unchecked Sendable {
    var stream: ProxyStream?
}

// MARK: - 一条 CONNECT 流

private final class TrustTunnelStream: ProxyStream, @unchecked Sendable {
    private let request: TrustTunnelRequest
    private let queue: DispatchQueue
    private let lock = NSLock()
    private var buffer = Data()
    private var finished = false
    private var failure: Error?
    private var opened = false
    private var openCompletion: ((Result<ProxyStream, Error>) -> Void)?
    private var waiting: ((Data?, Bool, Error?) -> Void)?
    private var timeoutWorkItem: DispatchWorkItem?
    private var onClose: (() -> Void)?
    private var didClose = false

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
         onClose: (() -> Void)? = nil) {
        self.request = request
        self.queue = queue
        self.onClose = onClose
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
                self.waiting = nil
                self.lock.unlock()
                waiting(data, false, nil)
            } else {
                self.buffer.append(data)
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
        if !buffer.isEmpty {
            let count = min(maximumLength, buffer.count)
            let data = buffer.prefix(count)
            buffer.removeFirst(count)
            lock.unlock()
            completion(Data(data), false, nil)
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
    private var buffer = Data()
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
        guard !replies.isEmpty else { return nil }
        return replies.removeFirst()
    }

    func close() {
        lock.lock()
        if closed { lock.unlock(); return }
        closed = true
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
        stream.receive(maximumLength: 64 * 1024) { [weak self] data, isDone, error in
            guard let self else { return }
            if error != nil || isDone {
                self.close()
                return
            }
            if let data, !data.isEmpty {
                self.lock.lock()
                self.buffer.append(data)
                while let frame = TrustTunnelProtocol.decodeUDP(from: &self.buffer) {
                    let address = frame.address.contains(":")
                        ? "[\(frame.address)]:\(frame.port)"
                        : "\(frame.address):\(frame.port)"
                    self.replies.append((frame.payload, address))
                    self.semaphore.signal()
                }
                self.lock.unlock()
            }
            self.readNext()
        }
    }
}
