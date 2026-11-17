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
    private let privateKey: String
    private let publicKey: String
    private let skipCertVerify: Bool
    private let network: String
    private let udpEnabled: Bool
    private let configError: String?

    private let lock = NSLock()
    private var connection: MASQUEConnection?

    init(name: String, config: [String: String],
         maps: [String: [String: String]] = [:]) {
        let server = (config["server"] ?? "").trimmingCharacters(in: .whitespaces)
        let port = UInt16((config["port"] ?? "").trimmingCharacters(in: .whitespaces)) ?? 0
        let privateKey = (config["private-key"] ?? "").trimmingCharacters(in: .whitespaces)
        let publicKey = (config["public-key"] ?? "").trimmingCharacters(in: .whitespaces)
        let sni = (config["sni"] ?? config["servername"] ?? "")
            .trimmingCharacters(in: .whitespaces)
        let network = (config["network"] ?? "").trimmingCharacters(in: .whitespaces).lowercased()
        let skip = config.bool("skip-cert-verify")
        let udp = config.bool("udp")

        var error: String?
        if server.isEmpty {
            error = "masque 需要 server"
        } else if port == 0 {
            error = "masque 需要 port"
        } else if network != "h3-l4proxy" && network != "h2" {
            error = "原生 MASQUE 的 L4 形态只有 h3-l4proxy（TCP over HTTP/3 "
                + "CONNECT）；network=h2 只承载 CONNECT-UDP；"
                + "当前 network=\(network.isEmpty ? "空（CONNECT-IP L3）" : network)"
        } else if privateKey.isEmpty || publicKey.isEmpty {
            error = "masque 需要 private-key 与 public-key"
        }

        self.server = server
        self.port = port
        self.sni = sni.isEmpty ? server : sni
        self.privateKey = privateKey
        self.publicKey = publicKey
        self.skipCertVerify = skip
        self.network = network
        self.udpEnabled = udp
        self.configError = error
    }

    static func supports(config: [String: String],
                         maps: [String: [String: String]] = [:]) -> Bool {
        let server = (config["server"] ?? "").trimmingCharacters(in: .whitespaces)
        guard !server.isEmpty,
              let port = UInt16((config["port"] ?? "").trimmingCharacters(in: .whitespaces)),
              port > 0,
              !(config["private-key"] ?? "").trimmingCharacters(in: .whitespaces).isEmpty,
              !(config["public-key"] ?? "").trimmingCharacters(in: .whitespaces).isEmpty
        else { return false }
        // 没实现的变体明确交给 Go：不静默忽略用户配置。
        guard (config["network"] ?? "").trimmingCharacters(in: .whitespaces)
            .lowercased() == "h3-l4proxy" else { return false }
        if config.bool("remote-dns-resolve") { return false }
        if let dns = config["dns"], !dns.trimmingCharacters(in: .whitespaces).isEmpty {
            return false
        }
        if let cc = config["congestion-controller"],
           !cc.trimmingCharacters(in: .whitespaces).isEmpty { return false }
        if let cwnd = config["cwnd"], !cwnd.trimmingCharacters(in: .whitespaces).isEmpty {
            return false
        }
        if let bbr = config["bbr-profile"],
           !bbr.trimmingCharacters(in: .whitespaces).isEmpty { return false }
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
                                     sni: sni, privateKey: privateKey,
                                     publicKey: publicKey,
                                     skipCertVerify: skipCertVerify,
                                     network: network)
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
        guard !closed, !replies.isEmpty else { return nil }
        let payload = replies.removeFirst()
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
        flow.receiveHandler = { [weak self] payload in
            guard let self else { return }
            self.queue.async { self.handlePayload(payload) }
        }
        flow.failureHandler = { [weak self] error in
            guard let self else { return }
            self.queue.async { self.handleFailure(error) }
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
