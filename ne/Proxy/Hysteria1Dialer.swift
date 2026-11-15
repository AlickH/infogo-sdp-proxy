import Foundation

/// 本文件的日志统一走 Diag（与其它原生拨号器一致）。
private enum HysteriaLog {
    static func log(_ s: String) { Diag.log("hysteria", s) }
}

/// Hysteria v1 原生拨号器（QUIC，协议见 HysteriaQUICC.mm）。
///
/// v1 与 v2 是不同协议：
///   - 控制流做 version=3 认证 + 速率协商（up/down 必填）；
///   - 每条 TCP 一条 QUIC 双向流；UDP 先开关联流拿 sessionID，载荷走
///     QUIC DATAGRAM。
///
/// 明确不实现（配置里出现就报错，不回退）：
///   - obfs（XPlus）与 wechat / faketcp 传输；
///   - 端口跳跃（ports）。
final class Hysteria1Dialer: ProxyDialer, @unchecked Sendable {
    static var types: [String] { ["hysteria"] }

    private let server: String
    private let port: UInt16
    private let sni: String
    private let insecure: Bool
    private let auth: Data
    private let upBps: UInt64
    private let downBps: UInt64
    private let alpn: [String]
    private let fastOpen: Bool
    private let disableMTU: Bool
    private let configError: String?

    private let lock = NSLock()
    private var client: Hysteria1Client?

    init(name: String, config: [String: String],
         maps: [String: [String: String]] = [:]) {
        let server = Hysteria2Dialer.trimmed(config["server"])
        let port = UInt16(Hysteria2Dialer.trimmed(config["port"])) ?? 0
        let sni = Hysteria2Dialer.trimmed(config["sni"])
        let insecure = config.bool("skip-cert-verify") || config.bool("insecure")
        let single = Hysteria2Dialer.first(config, ["auth-str"])
        let encoded = Hysteria2Dialer.first(config, ["auth"])
        let authString = single.isEmpty ? encoded : single
        var authData = Data(authString.utf8)
        var error: String?

        if !encoded.isEmpty && single.isEmpty {
            guard let decoded = Data(base64Encoded: encoded) else {
                error = "hysteria auth 不是合法 base64"
                self.auth = Data()
                self.upBps = 0
                self.downBps = 0
                self.alpn = []
                self.fastOpen = false
                self.disableMTU = false
                self.server = server
                self.port = port
                self.sni = sni.isEmpty ? server : sni
                self.insecure = insecure
                self.configError = error
                return
            }
            authData = decoded
        }

        let up = Hysteria1Dialer.bandwidth(config, ["up", "up-speed"])
        let down = Hysteria1Dialer.bandwidth(config, ["down", "down-speed"])
        let protocolName = Hysteria2Dialer.first(config, ["protocol", "obfs-protocol"])
            .lowercased()
        let obfs = Hysteria2Dialer.trimmed(config["obfs"])
        let ports = Hysteria2Dialer.first(config, ["ports"])
        let fastOpen = config.bool("fast-open")
        let disableMTU = config.bool("disable-mtu-discovery")
        let alpn = Hysteria2Dialer.trimmed(config["alpn"])
            .split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }

        if server.isEmpty { error = "hysteria 需要 server" }
        else if port == 0 { error = "hysteria 需要 port" }
        else if authString.isEmpty { error = "hysteria 需要 auth 或 auth-str" }
        else if !protocolName.isEmpty && protocolName != "udp" {
            error = "hysteria 原生只支持 protocol=udp，收到 \(protocolName)"
        } else if !obfs.isEmpty {
            error = "hysteria 原生不支持 obfs=\(obfs)"
        } else if !ports.isEmpty {
            error = "hysteria 原生不支持端口跳跃（ports=\(ports)）"
        } else if up == 0 || down == 0 {
            error = "hysteria 需要 up/down（例如 \"100 Mbps\"）"
        }

        self.server = server
        self.port = port
        self.sni = sni.isEmpty ? server : sni
        self.insecure = insecure
        self.auth = authData
        self.upBps = up
        self.downBps = down
        self.alpn = alpn
        self.fastOpen = fastOpen
        self.disableMTU = disableMTU
        self.configError = error
    }

    static func supports(config: [String: String],
                         maps: [String: [String: String]] = [:]) -> Bool {
        let server = Hysteria2Dialer.trimmed(config["server"])
        guard !server.isEmpty,
              let port = UInt16(Hysteria2Dialer.trimmed(config["port"])), port > 0,
              !Hysteria2Dialer.first(config, ["auth-str", "auth"]).isEmpty else {
            return false
        }
        // 未实现的变体不接管，留给调用方看到「无原生实现」的日志。
        let protocolName = Hysteria2Dialer.first(config, ["protocol", "obfs-protocol"])
            .lowercased()
        if !protocolName.isEmpty && protocolName != "udp" { return false }
        if !Hysteria2Dialer.trimmed(config["obfs"]).isEmpty { return false }
        if !Hysteria2Dialer.first(config, ["ports"]).isEmpty { return false }
        return true
    }

    func connect(host: String, port targetPort: UInt16,
                 queue: DispatchQueue,
                 completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        guard configError == nil else {
            completion(.failure(DialerError.badConfig(configError ?? "hysteria 配置无效")))
            return
        }
        let client = preparedClient()
        client.openStream(toHost: host, port: targetPort) { [weak self] stream, error in
            guard let stream else {
                if let self, !client.usable { self.discard(client) }
                let message = error?.localizedDescription ?? "打开流失败"
                HysteriaLog.log("hysteria1 fail \(host):\(targetPort) \(message)")
                queue.async {
                    completion(.failure(DialerError.transport("hysteria: \(message)")))
                }
                return
            }
            HysteriaLog.log("hysteria1 ok \(host):\(targetPort) server=\(self?.server ?? "?"):\(self?.port ?? 0)")
            let wrapped = Hysteria1ProxyStream(stream: stream, queue: queue)
            queue.async { completion(.success(wrapped)) }
        }
    }

    func udpTransport(host: String, port: UInt16,
                      queue: DispatchQueue) -> UDPFlowTransport? {
        guard configError == nil else { return nil }
        let client = preparedClient()
        var session: Hysteria1UDPSession?
        let semaphore = DispatchSemaphore(value: 0)
        client.createUDPSession { created, error in
            if let error {
                HysteriaLog.log("hysteria1 UDP 会话失败 \(host):\(port) "
                                 + error.localizedDescription)
            }
            session = created
            semaphore.signal()
        }
        if semaphore.wait(timeout: .now() + 10) == .timedOut {
            HysteriaLog.log("hysteria1 UDP 会话超时 \(host):\(port)")
            return nil
        }
        guard let session else {
            if !client.usable { discard(client) }
            return nil
        }
        return Hysteria1UDPTransport(session: session)
    }

    private func preparedClient() -> Hysteria1Client {
        lock.lock()
        defer { lock.unlock() }
        if let client, client.usable { return client }
        let fresh = Hysteria1Client(
            server: server, port: port, sni: sni, insecure: insecure,
            auth: auth, upBps: upBps, downBps: downBps,
            alpn: alpn, fastOpen: fastOpen, disableMTU: disableMTU)
        client = fresh
        return fresh
    }

    private func discard(_ old: Hysteria1Client) {
        lock.lock()
        if client === old { client = nil }
        lock.unlock()
    }

    /// up/down 支持两种写法：
    ///   - mihomo：`up: 100 Mbps` / `12.5 MB/s` / 纯数字 Mbps
    ///   - Stash：`up-speed: 100`（Mbps 整数）
    static func bandwidth(_ config: [String: String], _ keys: [String]) -> UInt64 {
        for key in keys {
            let raw = Hysteria2Dialer.trimmed(config[key])
            guard !raw.isEmpty else { continue }
            if let value = Double(raw), value > 0 {
                return UInt64(value * 125_000)
            }
            let parsed = Hysteria2Dialer.bandwidth(raw)
            if parsed > 0 { return parsed }
        }
        return 0
    }
}

extension Hysteria1Client: @unchecked Sendable {}
extension Hysteria1UDPSession: @unchecked Sendable {}

final class Hysteria1ProxyStream: ProxyStream, @unchecked Sendable {
    private let stream: HQStream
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

    init(stream: HQStream, queue: DispatchQueue) {
        self.stream = stream
        self.queue = queue
    }

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        stream.send(data) { [queue] error in
            queue.async { completion(error) }
        }
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        stream.receiveMaximumLength( UInt(maximumLength)) { [queue] data, eof, error in
            queue.async { completion(data, eof, error) }
        }
    }

    func finishSend() { stream.finishSend() }
    func cancel() { stream.cancel() }
}

final class Hysteria1UDPTransport: UDPFlowTransport, @unchecked Sendable {
    private let session: Hysteria1UDPSession
    private let lock = NSLock()
    private var closed = false

    init(session: Hysteria1UDPSession) {
        self.session = session
    }

    func send(_ payload: Data, host: String, port: UInt16) -> Error? {
        lock.lock()
        let isClosed = closed
        lock.unlock()
        if isClosed { return DialerError.transport("hysteria1 UDP 会话已关闭") }
        var failure: Error?
        let semaphore = DispatchSemaphore(value: 0)
        session.send(payload, host: host, port: port) { error in
            failure = error
            semaphore.signal()
        }
        if semaphore.wait(timeout: .now() + 5) == .timedOut {
            return DialerError.transport("hysteria1 UDP 发送超时")
        }
        return failure
    }

    func receive() -> (payload: Data, address: String)? {
        var address: NSString?
        guard let data = session.receiveBlocking(address: &address) else { return nil }
        return (data, (address as String?) ?? "")
    }

    func close() {
        lock.lock()
        if closed { lock.unlock(); return }
        closed = true
        lock.unlock()
        session.close()
    }
}
