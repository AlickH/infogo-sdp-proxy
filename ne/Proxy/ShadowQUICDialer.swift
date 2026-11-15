import Foundation

/// ShadowQuic 原生拨号器（QUIC + JLS）。
///
/// 一条 QUIC 连接可以并发开多条双向流；这里按节点缓存连接（`ShadowQuicConnection`
/// 握手完成前会把请求排队），每条 TCP 流对应一条 QUIC 流。连接失效
/// （usable == false）时下一次拨号自动重建。
///
/// 协议：流首字节 0x01 + SOCKS5 地址，由 C 层（ShadowQUICC.mm）写入。
/// JLS 认证也在 C 层完成；这里不做 TLS 证书校验（JLS 认证取代证书链）。
final class ShadowQUICDialer: ProxyDialer, @unchecked Sendable {
    static var types: [String] { ["shadowquic"] }

    private let server: String
    private let port: UInt16
    private let sni: String
    private let alpn: String
    private let username: String
    private let password: String
    private let configError: String?

    private let lock = NSLock()
    private var connection: ShadowQuicConnection?

    init(name: String, config: [String: String],
         maps: [String: [String: String]] = [:]) {
        let server = (config["server"] ?? "").trimmingCharacters(in: .whitespaces)
        let port = UInt16((config["port"] ?? "").trimmingCharacters(in: .whitespaces)) ?? 0
        let username = config["username"] ?? ""
        let password = config["password"] ?? ""
        let sni = (config["sni"] ?? config["servername"] ?? "")
            .trimmingCharacters(in: .whitespaces)
        let alpn = (config["alpn"] ?? "").trimmingCharacters(in: .whitespaces)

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

    private func preparedConnection() -> ShadowQuicConnection {
        lock.lock()
        defer { lock.unlock() }
        if let connection, connection.usable { return connection }
        let fresh = ShadowQuicConnection(host: server, port: port,
                                         sni: sni, alpn: alpn,
                                         username: username, password: password)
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
