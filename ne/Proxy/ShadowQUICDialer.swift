import Foundation

/// ShadowQuic 原生拨号器（QUIC + JLS）。
///
/// 一条 QUIC 连接可以并发开多条双向流；这里按节点缓存连接（`ShadowQuicConnection`
/// 握手完成前会把请求排队），每条 TCP 流对应一条 QUIC 流。连接失效
/// （usable == false）时下一次拨号自动重建。
///
/// 协议：TCP 是流首字节 0x01 + SOCKS5 地址；UDP 走 0x04 关联（控制流
/// 「地址 + id」映射，数据用单向流）。两者都由 C 层（ShadowQUICC.mm）承载。
/// JLS 认证也在 C 层完成；这里不做 TLS 证书校验（JLS 认证取代证书链）。
final class ShadowQUICDialer: ProxyDialer, @unchecked Sendable {
    static var types: [String] { ["shadowquic"] }

    private let server: String
    private let port: UInt16
    private let sni: String
    private let alpn: String
    private let username: String
    private let password: String
    /// 空闲 keep-alive（PING）间隔，毫秒；0 关闭。
    private let keepAliveMillis: UInt64
    private let configError: String?

    private let lock = NSLock()
    private var connection: ShadowQuicConnection?

    /// UDP 关联的 id 与传输对象。id 在一条 QUIC 连接内全局唯一。
    private var nextUDPID: UInt16 = 0
    private var udpRegistry: [UInt16: (conn: ShadowQuicConnection,
                                       transport: ShadowQUICUDPTransport)] = [:]
    private var uniHandlerConnection: ShadowQuicConnection?

    init(name: String, config: [String: String],
         maps: [String: [String: String]] = [:]) {
        let server = (config["server"] ?? "").trimmingCharacters(in: .whitespaces)
        let port = UInt16((config["port"] ?? "").trimmingCharacters(in: .whitespaces)) ?? 0
        let username = config["username"] ?? ""
        let password = config["password"] ?? ""
        let sni = (config["sni"] ?? config["servername"] ?? "")
            .trimmingCharacters(in: .whitespaces)
        let alpn = (config["alpn"] ?? "").trimmingCharacters(in: .whitespaces)
        let keepAlive = UInt64((config["keep-alive-interval"] ?? "")
            .trimmingCharacters(in: .whitespaces)) ?? 0

        var error: String?
        if server.isEmpty {
            error = "shadowquic 需要 server"
        } else if port == 0 {
            error = "shadowquic 需要 port"
        } else if username.isEmpty || password.isEmpty {
            error = "shadowquic 需要 username 与 password"
        }

        self.server = server
        self.port = port
        self.sni = sni.isEmpty ? server : sni
        self.alpn = alpn
        self.username = username
        self.password = password
        self.keepAliveMillis = keepAlive
        self.configError = error
    }

    static func supports(config: [String: String],
                         maps: [String: [String: String]] = [:]) -> Bool {
        let server = (config["server"] ?? "").trimmingCharacters(in: .whitespaces)
        guard !server.isEmpty,
              let port = UInt16((config["port"] ?? "").trimmingCharacters(in: .whitespaces)),
              port > 0,
              !(config["username"] ?? "").isEmpty,
              !(config["password"] ?? "").isEmpty else { return false }
        // 未实现的选项明确交给 Go：不静默忽略用户配置。
        if config.bool("zero-rtt") { return false }
        if let up = config["up"], !up.trimmingCharacters(in: .whitespaces).isEmpty { return false }
        if let down = config["down"], !down.trimmingCharacters(in: .whitespaces).isEmpty { return false }
        if let cc = config["congestion-controller"],
           !cc.trimmingCharacters(in: .whitespaces).isEmpty { return false }
        return true
    }

    func connect(host: String, port targetPort: UInt16,
                 queue: DispatchQueue,
                 completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        guard configError == nil else {
            completion(.failure(DialerError.badConfig(configError ?? "shadowquic 配置无效")))
            return
        }
        let conn = preparedConnection()
        conn.openStream(toHost: host, port: targetPort) { [weak self] cStream, error in
            guard let cStream else {
                if let self, !conn.usable { self.discard(conn) }
                let message = error?.localizedDescription ?? "打开流失败"
                queue.async {
                    completion(.failure(DialerError.transport("shadowquic: \(message)")))
                }
                return
            }
            let stream = ShadowQUICProxyStream(cStream: cStream, queue: queue)
            SDPDialerLog.log("shadowquic ok \(host):\(targetPort) server=\(self?.server ?? "?"):\(self?.port ?? 0)")
            queue.async { completion(.success(stream)) }
        }
    }

    func udpTransport(host: String, port: UInt16,
                      queue: DispatchQueue) -> UDPFlowTransport? {
        guard configError == nil else { return nil }
        let conn = preparedConnection()
        installUniHandler(for: conn)
        lock.lock()
        nextUDPID &+= 1
        if nextUDPID == 0 { nextUDPID = 1 }
        let id = nextUDPID
        lock.unlock()
        guard let transport = ShadowQUICUDPTransport.make(
            conn: conn, id: id, host: host, port: port,
            onClose: { [weak self] in self?.removeUDP(id: id) }) else {
            return nil
        }
        lock.lock()
        udpRegistry[id] = (conn, transport)
        lock.unlock()
        SDPDialerLog.log("shadowquic udp associate id=\(id) \(host):\(port)")
        _ = queue
        return transport
    }

    private func removeUDP(id: UInt16) {
        lock.lock()
        udpRegistry.removeValue(forKey: id)
        lock.unlock()
    }

    /// 服务端为 UDP 目标新开的单向流：首 2 字节是 id，按 id 交给对应传输。
    private func installUniHandler(for conn: ShadowQuicConnection) {
        lock.lock()
        if uniHandlerConnection === conn {
            lock.unlock()
            return
        }
        uniHandlerConnection = conn
        lock.unlock()
        conn.setUniStreamHandler { [weak self] stream in
            guard let self else {
                stream.cancel()
                return
            }
            self.routeUniStream(conn: conn, stream: stream)
        }
    }

    private func routeUniStream(conn: ShadowQuicConnection, stream: ShadowQuicStream) {
        let buffer = NSMutableData()
        func readMore() {
            stream.receiveMaximumLength(UInt(2 - buffer.length)) { [weak self] data, eof, error in
                guard let self else {
                    stream.cancel()
                    return
                }
                if let data, !data.isEmpty { buffer.append(data) }
                if buffer.length < 2 {
                    if eof || error != nil {
                        stream.cancel()
                        return
                    }
                    readMore()
                    return
                }
                let bytes = [UInt8](buffer as Data)
                let id = UInt16(bytes[0]) << 8 | UInt16(bytes[1])
                self.lock.lock()
                let entry = self.udpRegistry[id]
                self.lock.unlock()
                if let entry, entry.conn === conn {
                    entry.transport.attachIncoming(stream)
                } else {
                    stream.cancel()
                }
            }
        }
        readMore()
    }

    private func preparedConnection() -> ShadowQuicConnection {
        lock.lock()
        defer { lock.unlock() }
        if let connection, connection.usable { return connection }
        let fresh = ShadowQuicConnection(host: server, port: port,
                                         sni: sni, alpn: alpn,
                                         username: username, password: password)
        if keepAliveMillis > 0 {
            fresh.setKeepAliveInterval(keepAliveMillis)
        }
        connection = fresh
        return fresh
    }

    private func discard(_ conn: ShadowQuicConnection) {
        lock.lock()
        if connection === conn { connection = nil }
        lock.unlock()
    }
}

extension ShadowQuicConnection: @unchecked Sendable {}
extension ShadowQuicStream: @unchecked Sendable {}

final class ShadowQUICProxyStream: ProxyStream, @unchecked Sendable {
    private let cStream: ShadowQuicStream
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

    init(cStream: ShadowQuicStream, queue: DispatchQueue) {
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
