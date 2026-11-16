import Foundation

/// ShadowQuic 原生拨号器（QUIC + JLS）。
///
/// 一条 QUIC 连接可以并发开多条双向流；这里按节点缓存连接（`ShadowQUICConnection`
/// 握手完成前会把请求排队），每条 TCP 流对应一条 QUIC 流。连接失效
/// （usable == false）时下一次拨号自动重建。
///
/// 协议：TCP 是流首字节 0x01 + SOCKS5 地址；UDP 走 0x04 关联（控制流
/// 「地址 + id」映射，数据用单向流）。QUIC 由 SwiftQUIC 承载，JLS 认证由
/// QUICJLSHandshakeProvider 在握手层完成。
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
    /// Brutal 速率（字节/秒）。up 为 0 表示不启用 Brutal。
    private let upBps: UInt64
    private let downBps: UInt64
    private let congestionControl: QUICCongestionControlKind
    private let zeroRTT: Bool
    private let configError: String?

    /// TLS session ticket 缓存：App Group 容器内落盘，进程重启后仍可 0-RTT。
    /// 自检通过 `SDP_SHADOWQUIC_SESSION_DIR` 指定目录；容器不可用时退内存池。
    private static let sessionCache: QUICSessionCache = {
        let environment = ProcessInfo.processInfo.environment
        if let raw = environment["SDP_SHADOWQUIC_SESSION_DIR"], !raw.isEmpty {
            return QUICSessionCache(directory: URL(fileURLWithPath: raw,
                                                   isDirectory: true))
        }
        if let base = FileManager.default.containerURL(
            forSecurityApplicationGroupIdentifier: "KLU8GF65GP.com.alick.sdp-proxy") {
            let directory = base.appendingPathComponent(
                "shadowquic-sessions", isDirectory: true)
            // ticket/PSK 是密钥材料，目录按 0700 建。
            try? FileManager.default.createDirectory(
                at: directory, withIntermediateDirectories: true,
                attributes: [.posixPermissions: 0o700])
            return QUICSessionCache(directory: directory)
        }
        return QUICSessionCache.shared
    }()

    private let lock = NSLock()
    private var connection: ShadowQUICConnection?

    /// UDP 关联的 id 与传输对象。id 在一条 QUIC 连接内全局唯一。
    private var nextUDPID: UInt16 = 0
    private var udpRegistry: [UInt16: (conn: ShadowQUICConnection,
                                       transport: ShadowQUICUDPTransport)] = [:]
    private var uniHandlerConnection: ShadowQUICConnection?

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
        let zeroRTT = config.bool("zero-rtt")
        let upRaw = (config["up"] ?? "").trimmingCharacters(in: .whitespaces)
        let downRaw = (config["down"] ?? "").trimmingCharacters(in: .whitespaces)
        let up = Self.bandwidth(upRaw)
        let down = Self.bandwidth(downRaw)
        let ccRaw = (config["congestion-controller"] ?? "")
            .trimmingCharacters(in: .whitespaces).lowercased()
        let cc = QUICCongestionControlKind(rawValue: ccRaw)

        var error: String?
        if server.isEmpty {
            error = "shadowquic 需要 server"
        } else if port == 0 {
            error = "shadowquic 需要 port"
        } else if username.isEmpty || password.isEmpty {
            error = "shadowquic 需要 username 与 password"
        } else if !ccRaw.isEmpty && cc == nil {
            error = "shadowquic 不支持 congestion-controller=\(ccRaw)"
                + "（可选 newreno / brutal）"
        } else if !upRaw.isEmpty && up == 0 {
            error = "shadowquic up 速率无效: \(upRaw)"
        } else if !downRaw.isEmpty && down == 0 {
            error = "shadowquic down 速率无效: \(downRaw)"
        } else if cc == .brutal || !upRaw.isEmpty || !downRaw.isEmpty {
            if up == 0 || down == 0 {
                error = "shadowquic 启用 brutal 需要 up 与 down（例如 \"20 Mbps\" / \"100 Mbps\"）"
            } else if cc == .newReno {
                error = "shadowquic congestion-controller=newreno 与 up/down 冲突"
            }
        }

        var congestionControl = cc ?? .newReno
        if (up > 0 && down > 0) || cc == .brutal {
            congestionControl = .brutal
        }

        self.server = server
        self.port = port
        self.sni = sni.isEmpty ? server : sni
        self.alpn = alpn
        self.username = username
        self.password = password
        self.keepAliveMillis = keepAlive
        self.upBps = up
        self.downBps = down
        self.congestionControl = congestionControl
        self.zeroRTT = zeroRTT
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
        let upRaw = (config["up"] ?? "").trimmingCharacters(in: .whitespaces)
        let downRaw = (config["down"] ?? "").trimmingCharacters(in: .whitespaces)
        let ccRaw = (config["congestion-controller"] ?? "")
            .trimmingCharacters(in: .whitespaces).lowercased()
        if !ccRaw.isEmpty && QUICCongestionControlKind(rawValue: ccRaw) == nil {
            return false
        }
        if !upRaw.isEmpty || !downRaw.isEmpty {
            let up = bandwidth(upRaw)
            let down = bandwidth(downRaw)
            guard up > 0, down > 0 else { return false }
            if ccRaw == "newreno" { return false }
        } else if ccRaw == "brutal" {
            return false
        }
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
    private func installUniHandler(for conn: ShadowQUICConnection) {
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

    private func routeUniStream(conn: ShadowQUICConnection, stream: SwiftQUICStream) {
        let buffer = NSMutableData()
        func readMore() {
            stream.receive(maximumLength: 2 - buffer.length) { [weak self] data, eof, error in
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

    private func preparedConnection() -> ShadowQUICConnection {
        lock.lock()
        defer { lock.unlock() }
        if let connection, connection.reusable { return connection }
        let fresh = ShadowQUICConnection(host: server, port: port,
                                         sni: sni, alpn: alpn,
                                         username: username, password: password,
                                         upBps: upBps, downBps: downBps,
                                         congestionControl: congestionControl,
                                         sessionCache: Self.sessionCache,
                                         enableEarlyData: zeroRTT)
        if keepAliveMillis > 0 {
            fresh.setKeepAliveInterval(keepAliveMillis)
        }
        connection = fresh
        return fresh
    }

    private func discard(_ conn: ShadowQUICConnection) {
        lock.lock()
        if connection === conn { connection = nil }
        lock.unlock()
    }

    /// 自检/诊断用：当前连接的 QUIC 统计；未建连时为 nil。
    func statisticsSnapshot() -> QUICStats? {
        lock.lock()
        let conn = connection
        lock.unlock()
        return conn?.statisticsSnapshot()
    }

    /// 关闭缓存的连接（自检里用来模拟「换一条新连接」）。
    func cancel() {
        lock.lock()
        let conn = connection
        connection = nil
        udpRegistry.removeAll()
        lock.unlock()
        conn?.cancel()
    }

    /// 与 hysteria2 的 `up`/`down` 相同的速率写法：
    /// 纯数字按 Mbps，或 "100 Mbps" / "12.5 MB/s" / "1 Gbps"。
    static func bandwidth(_ raw: String) -> UInt64 {
        let text = raw.trimmingCharacters(in: .whitespaces).lowercased()
        guard !text.isEmpty else { return 0 }
        let fields = text.split(whereSeparator: { $0 == " " || $0 == "\t" })
            .map(String.init)
        guard let first = fields.first, let value = Double(first), value > 0 else {
            return 0
        }
        let unit = fields.count > 1 ? fields[1] : ""
        let multiplier: Double
        switch true {
        case unit.isEmpty:                 multiplier = 125_000
        case unit.hasPrefix("mb/s"):       multiplier = 1_000_000
        case unit.hasPrefix("kb/s"):       multiplier = 1_000
        case unit.hasPrefix("gb/s"):       multiplier = 1_000_000_000
        case unit.hasPrefix("mbps"), unit.hasPrefix("mbit"):
            multiplier = 125_000
        case unit.hasPrefix("kbps"), unit.hasPrefix("kbit"):
            multiplier = 125
        case unit.hasPrefix("gbps"), unit.hasPrefix("gbit"):
            multiplier = 125_000_000
        case unit.hasPrefix("bps"), unit.hasPrefix("bit"):
            multiplier = 1.0 / 8.0
        default:                           multiplier = 125_000
        }
        return UInt64(value * multiplier)
    }
}

final class ShadowQUICProxyStream: ProxyStream, @unchecked Sendable {
    private let cStream: SwiftQUICStream
    private let queue: DispatchQueue

    var onFailure: ((Error) -> Void)? {
        didSet {
            guard onFailure != nil else { return }
            cStream.onFailure = { [weak self] error in
                guard let self else { return }
                self.queue.async { self.onFailure?(error) }
            }
        }
    }

    init(cStream: SwiftQUICStream, queue: DispatchQueue) {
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
        cStream.receive(maximumLength: maximumLength) { [queue] data, eof, error in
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
