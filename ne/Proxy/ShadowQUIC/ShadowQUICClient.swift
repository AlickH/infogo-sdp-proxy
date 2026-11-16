import Foundation

/// ShadowQuic 原生客户端（SwiftQUIC + JLS）。
///
/// 协议（spongebob888/shadowquic，与 mihomo transport/shadowquic 一致）：
/// 一条 QUIC 连接上开若干双向流，每条流首字节是命令（0x01 = TCP connect），
/// 后面跟 SOCKS5 地址；认证完全由 JLS 在 TLS ClientHello/ServerHello 的
/// random 字段里完成（见 QUICJLSHandshake.swift），不校验伪装证书链。
///
/// 一条连接可以并发开流；握手完成前的 open 请求排队，握手失败时统一回调错误。
final class ShadowQUICConnection: @unchecked Sendable {
    private let connection: SwiftQUICConnection
    private let queue: DispatchQueue
    private let lock = NSLock()
    private var ready = false
    private var failure: Error?
    private var closed = false
    private struct PendingOpen {
        /// nil 表示单向流（UDP 数据流），非 nil 表示带请求头的双向流。
        let request: Data?
        let completion: (SwiftQUICStream?, Error?) -> Void
    }
    private var pending: [PendingOpen] = []
    private var peerStreamHandler: ((SwiftQUICStream) -> Void)?
    /// 已有可用于 0-RTT 的缓存会话：握手完成前也立即开流，数据走 early data。
    private let earlyDataEligible: Bool

    init(host: String, port: UInt16, sni: String?, alpn: String?,
         username: String, password: String,
         upBps: UInt64 = 0, downBps: UInt64 = 0,
         congestionControl: QUICCongestionControlKind = .newReno,
         sessionCache: QUICSessionCache? = nil,
         enableEarlyData: Bool = false) {
        let protocols = (alpn ?? "").split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
        let serverName = Self.serverName(sni: sni, host: host)
        let usernameValue = username
        let passwordValue = password
        let serverALPN = protocols.isEmpty ? ["h3"] : protocols

        var configuration = SwiftQUICConnection.Configuration(alpn: serverALPN)
        configuration.serverName = serverName
        configuration.handshakeTimeout = 15
        configuration.idleTimeout = 60
        if congestionControl == .brutal {
            configuration.congestionControl = .brutal
            // 配置用字节/秒，SwiftQUIC 内部用 bit/s。
            configuration.brutalTXRate = upBps * 8
            configuration.brutalRXRate = downBps * 8
        }
        if enableEarlyData, let sessionCache {
            configuration.sessionCache = sessionCache
            configuration.enableEarlyData = true
        }
        configuration.handshakeProvider = { parameters in
            try QUICJLSHandshakeProvider(parameters: parameters,
                                         username: usernameValue,
                                         password: passwordValue)
        }

        // 缓存键必须与 SwiftQUICConnection.prepareSessionResumption 完全一致。
        earlyDataEligible = enableEarlyData && sessionCache?.entry(
            host: host, port: port, alpn: serverALPN.first ?? "",
            serverName: serverName) != nil

        connection = SwiftQUICConnection(host: host, port: port,
                                         configuration: configuration)
        queue = connection.queue
        connection.onPeerStream = { [weak self] stream in
            guard let self else {
                stream.cancel()
                return
            }
            self.lock.lock()
            let handler = self.peerStreamHandler
            self.lock.unlock()
            if let handler {
                handler(stream)
            } else {
                stream.cancel()
            }
        }
        connection.onStateChange = { [weak self] state in
            if case .closed = state { self?.markClosed() }
        }
        connection.start { [weak self] result in
            guard let self else { return }
            switch result {
            case .success:
                self.lock.lock()
                self.ready = true
                let requests = self.pending
                self.pending.removeAll()
                self.lock.unlock()
                for request in requests { self.start(request) }
            case .failure(let error):
                self.fail(error)
            }
        }
    }

    /// 打开一条到 host:port 的双向流，并写入 command=0x01 + SOCKS5 地址。
    /// completion 在连接队列上执行，完成表示请求已进入发送缓冲。
    func openStream(toHost host: String, port: UInt16,
                    completion: @escaping (SwiftQUICStream?, Error?) -> Void) {
        guard let address = SOCKS5Address.encode(host: host, port: port) else {
            completion(nil, DialerError.badConfig("目标地址过长"))
            return
        }
        var request = Data([0x01])
        request.append(contentsOf: address)
        enqueue(request: request, completion: completion)
    }

    /// 打开 UDP ASSOCIATE 的控制流（command=0x04 + 0.0.0.0:0）。
    func openAssociation(completion: @escaping (SwiftQUICStream?, Error?) -> Void) {
        let request = Data([0x04, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
        enqueue(request: request, completion: completion)
    }

    /// 打开一条客户端→服务端的单向流，用于 UDP 数据（首 2 字节是目标 id）。
    func openUniStream(completion: @escaping (SwiftQUICStream?, Error?) -> Void) {
        enqueue(PendingOpen(request: nil, completion: completion))
    }

    /// 服务端发起的单向流（每条 UDP 目标一条）。回调在连接队列上执行。
    func setUniStreamHandler(_ handler: ((SwiftQUICStream) -> Void)?) {
        lock.lock()
        peerStreamHandler = handler
        lock.unlock()
    }

    /// 空闲 keep-alive 间隔（毫秒）；0 关闭。
    func setKeepAliveInterval(_ milliseconds: UInt64) {
        connection.setKeepAliveInterval(Double(milliseconds) / 1000)
    }

    /// 自检/诊断用：QUIC 连接统计（cc、pacing_rate、0-RTT 计数等）。
    func statisticsSnapshot() -> QUICStats {
        connection.statistics()
    }

    /// 是否还能开新流（握手完成、连接未失效）。
    var usable: Bool {
        lock.lock()
        defer { lock.unlock() }
        return ready && !closed && failure == nil
    }

    /// 是否还能复用（握手进行中也算）：避免并发拨号重复建连。
    var reusable: Bool {
        lock.lock()
        defer { lock.unlock() }
        return !closed && failure == nil
    }

    /// 彻底关闭连接，所有在途流收到错误。
    func cancel() {
        connection.close()
        markClosed()
    }

    // MARK: - 内部

    private static func serverName(sni: String?, host: String) -> String? {
        let name = (sni ?? "").trimmingCharacters(in: .whitespaces)
        let candidate = name.isEmpty ? host : name
        guard !candidate.isEmpty, !isIPLiteral(candidate) else { return nil }
        return candidate
    }

    private static func isIPLiteral(_ text: String) -> Bool {
        var v4 = in_addr()
        if inet_pton(AF_INET, text, &v4) == 1 { return true }
        var v6 = in6_addr()
        return inet_pton(AF_INET6, text, &v6) == 1
    }

    private func enqueue(request: Data,
                        completion: @escaping (SwiftQUICStream?, Error?) -> Void) {
        enqueue(PendingOpen(request: request, completion: completion))
    }

    private func enqueue(_ open: PendingOpen) {
        queue.async { [weak self] in
            guard let self else {
                open.completion(nil, DialerError.transport("shadowquic 连接已释放"))
                return
            }
            self.lock.lock()
            if let failure = self.failure {
                self.lock.unlock()
                open.completion(nil, failure)
                return
            }
            if self.ready || self.earlyDataEligible {
                // 有缓存会话时不排队：立即开流，请求头与数据在 0-RTT
                // 密钥就绪后就能发出；服务端拒绝时 SwiftQUIC 会按 1-RTT 重发。
                self.lock.unlock()
                self.start(open)
            } else {
                self.pending.append(open)
                self.lock.unlock()
            }
        }
    }

    /// 握手已完成：开流并（双向流）写入请求头。
    private func start(_ open: PendingOpen) {
        guard let request = open.request else {
            open.completion(connection.openUnidirectionalStream(), nil)
            return
        }
        let stream = connection.openStream()
        write(request: request, on: stream, completion: open.completion)
    }

    private func write(request: Data, on stream: SwiftQUICStream,
                       completion: @escaping (SwiftQUICStream?, Error?) -> Void) {
        stream.send(request) { error in
            if let error {
                stream.cancel()
                completion(nil, error)
            } else {
                completion(stream, nil)
            }
        }
    }

    private func fail(_ error: Error) {
        lock.lock()
        if failure == nil { failure = error }
        let requests = pending
        pending.removeAll()
        lock.unlock()
        for request in requests { request.completion(nil, error) }
    }

    private func markClosed() {
        lock.lock()
        closed = true
        let requests = pending
        pending.removeAll()
        lock.unlock()
        let error = failure ?? DialerError.transport("shadowquic 连接已关闭")
        for request in requests { request.completion(nil, error) }
    }
}
