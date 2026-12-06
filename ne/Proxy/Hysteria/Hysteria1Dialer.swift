import Foundation

/// 本文件的日志统一走 Diag（与其它原生拨号器一致）。
private enum HysteriaLog {
    static func log(_ s: String) { Diag.log("hysteria", s) }
}

/// Hysteria v1 原生拨号器（SwiftQUIC，协议见 `Hysteria1SwiftClient.swift`）。
///
/// v1 与 v2 是不同协议：
///   - 控制流做 version=3 认证 + 速率协商（up/down 必填）；
///   - 每条 TCP 一条 QUIC 双向流；UDP 先开关联流拿 sessionID，载荷走
///     QUIC DATAGRAM；
///   - 混淆按官方 app/v1.3.5：`obfs` 是 XPlus 的密码（16 字节 salt +
///     SHA256 XOR）；`protocol: wechat`（或 wechat-video）在载荷前加 13
///     字节视频通话头，配 `obfs` 时头之后再做 XPlus；
///   - `ports`（"20000-20010,30000"）+ `hop-interval`（秒，默认 10、最小 8）
///     做端口跳跃。v1 的跳跃不通知 QUIC 层，只换底层 UDP socket 与目标
///     端口（`SwiftQUICConnection.switchUDPPath`），旧 socket 保留一个周期。
///
/// 明确不做：faketcp。官方 v1 的 macOS 构建里 `core/pktconns/faketcp/
/// tcp_stub.go` 对 !linux 直接返回 not supported，配置出现时明确报错。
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
    private let obfsType: String
    private let obfsPassword: String
    private let ports: [UInt16]
    private let hopSeconds: Double
    private let fingerprint: String
    private let net: NetOptions
    private let configError: String?

    private let lock = NSLock()
    private var client: Hysteria1SwiftClient?

    func resetPooledConnections() {
        lock.lock()
        let old = client
        client = nil
        lock.unlock()
        old?.cancel()
    }

    init(name: String, config: [String: String],
         maps: [String: [String: String]] = [:]) {
        let server = Hysteria2Dialer.trimmed(config["server"])
        let port = UInt16(Hysteria2Dialer.trimmed(config["port"])) ?? 0
        let sni = Hysteria2Dialer.trimmed(config["sni"])
        let insecure = config.bool("skip-cert-verify") || config.bool("insecure")
        let encoded = Hysteria2Dialer.first(config, ["auth"])
        let single = Hysteria2Dialer.first(config, ["auth-str"])
        let authString = encoded.isEmpty ? single : encoded
        var authData = Data(single.utf8)
        var error: String?

        if !encoded.isEmpty {
            if let decoded = Data(base64Encoded: encoded) {
                authData = decoded
            } else {
                error = "hysteria auth 不是合法 base64"
                authData = Data()
            }
        }

        let up = Hysteria1Dialer.bandwidth(config, ["up", "up-speed"])
        let down = Hysteria1Dialer.bandwidth(config, ["down", "down-speed"])
        let protocolName = Hysteria2Dialer.first(config, ["obfs-protocol", "protocol"])
            .lowercased()
        let obfs = Hysteria2Dialer.trimmed(config["obfs"])
        let fastOpen = config.bool("fast-open")
        let alpn = Hysteria2Dialer.trimmed(config["alpn"])
            .split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }

        // v1 的 obfs 是一个密码（不是类型），作用在 protocol 选定的包连接上：
        // udp → XPlus；wechat → 13 字节头 + XPlus。
        var obfsType = ""
        if error == nil {
            switch protocolName {
            case "", "udp":
                obfsType = obfs.isEmpty ? "" : "xplus"
            case "wechat", "wechat-video":
                obfsType = "wechat"
            case "faketcp":
                error = "hysteria v1 的 faketcp 传输在官方 macOS 构建里不存在"
                    + "（core/pktconns/faketcp/tcp_stub.go 对 !linux 返回 not supported）"
            default:
                error = "hysteria v1 不支持 protocol=\(protocolName)"
                    + "（可选 udp / wechat / wechat-video）"
            }
        }

        var parsedPorts: [UInt16] = []
        var hopSeconds = 0.0
        if error == nil, let raw = config["ports"],
           !Hysteria2Dialer.trimmed(raw).isEmpty {
            if let values = Hysteria1Dialer.parsePorts(raw) {
                parsedPorts = values
                let interval = Double(Hysteria2Dialer.trimmed(config["hop-interval"])) ?? 0
                hopSeconds = interval > 0 ? interval : 10
            } else {
                error = "hysteria v1 ports 无效: \(raw)"
            }
        }

        if error == nil && server.isEmpty { error = "hysteria 需要 server" }
        if error == nil && port == 0 && parsedPorts.isEmpty { error = "hysteria 需要 port 或 ports" }
        if error == nil && authString.isEmpty { error = "hysteria 需要 auth 或 auth-str" }
        if error == nil && authData.count > Int(UInt16.max) {
            error = "hysteria auth 超过 65535 字节"
        }
        if error == nil && (up == 0 || down == 0) {
            error = "hysteria 需要 up/down（例如 \"100 Mbps\"）"
        }

        var parsedFingerprint = ""
        let rawFingerprint = Hysteria2Dialer.trimmed(config["fingerprint"])
        if error == nil, !rawFingerprint.isEmpty {
            let normalized = rawFingerprint.replacingOccurrences(of: ":", with: "").lowercased()
            if normalized.count == 64 && normalized.allSatisfy({ $0.isHexDigit }) {
                parsedFingerprint = normalized
            } else {
                error = "hysteria v1 fingerprint 必须是 32 字节（sha256）十六进制"
            }
        }
        let netParsed = NetOptions.parse(config: config)
        if error == nil, let netError = netParsed.error {
            error = "hysteria v1 网络选项无效：\(netError)"
        }
        if error == nil, !Hysteria2Dialer.trimmed(config["client-fingerprint"]).isEmpty {
            error = "hysteria v1 尚未实现 client-fingerprint（不能静默忽略）"
        }
        self.server = server
        self.port = port > 0 ? port : (parsedPorts.first ?? 0)
        self.sni = sni.isEmpty ? server : sni
        self.insecure = insecure
        self.auth = authData
        self.upBps = up
        self.downBps = down
        self.alpn = alpn
        self.fastOpen = fastOpen
        self.obfsType = obfsType
        self.obfsPassword = obfs
        self.ports = parsedPorts
        self.hopSeconds = hopSeconds
        self.fingerprint = error == nil ? parsedFingerprint : ""
        self.net = netParsed.options
        self.configError = error
    }

    static func supports(config: [String: String],
                         maps: [String: [String: String]] = [:]) -> Bool {
        let server = Hysteria2Dialer.trimmed(config["server"])
        let port = UInt16(Hysteria2Dialer.trimmed(config["port"])) ?? 0
        let hasPorts = !Hysteria2Dialer.trimmed(config["ports"]).isEmpty
        guard !server.isEmpty,
              (port > 0 || hasPorts),
              !Hysteria2Dialer.first(config, ["auth", "auth-str"]).isEmpty else {
            return false
        }
        // 结构性问题（例如 faketcp）由本实现接管后明确报错，不回退到 Go。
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
        client.openStream(toHost: host, port: targetPort) { [weak self] handle, error in
            guard let handle else {
                if let self, !client.usable { self.discard(client) }
                let message = error?.localizedDescription ?? "打开流失败"
                HysteriaLog.log("hysteria1 fail \(host):\(targetPort) \(message)")
                queue.async {
                    completion(.failure(DialerError.transport("hysteria: \(message)")))
                }
                return
            }
            HysteriaLog.log("hysteria1 ok \(host):\(targetPort) server=\(self?.server ?? "?"):\(self?.port ?? 0)")
            let wrapped = Hysteria1ProxyStream(handle: handle, queue: queue)
            queue.async { completion(.success(wrapped)) }
        }
    }

    var supportsEndpointIndependentUDP: Bool { configError == nil }

    func udpTransport(host: String, port: UInt16,
                      queue: DispatchQueue) -> UDPFlowTransport? {
        guard configError == nil else { return nil }
        let client = preparedClient()
        var session: Hysteria1SwiftUDPSession?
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

    private func preparedClient() -> Hysteria1SwiftClient {
        lock.lock()
        defer { lock.unlock() }
        if let client, client.usable { return client }
        let fresh = Hysteria1SwiftClient(
            server: server, port: port, sni: sni, insecure: insecure,
            auth: auth, upBps: upBps, downBps: downBps,
            alpn: alpn, fastOpen: fastOpen,
            obfsType: obfsType, obfsPassword: obfsPassword,
            ports: ports, hopSeconds: hopSeconds,
            fingerprint: fingerprint,
            interfaceName: net.interfaceName, ipVersion: net.ipVersion.rawValue)
        fresh.onInvalidated = { [weak self, weak fresh] in
            guard let self, let fresh else { return }
            self.discard(fresh)
        }
        client = fresh
        return fresh
    }

    private func discard(_ old: Hysteria1SwiftClient) {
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

    /// v1 的 ports 语法（core/pktconns/udp/hop.go 的 parseAddr）：
    /// "20000,20010-20012,30000"。范围两端写反时按升序展开；
    /// 其他格式错误返回 nil（而不是静默丢掉端口）。
    static func parsePorts(_ raw: String) -> [UInt16]? {
        var values: [UInt16] = []
        for part in raw.split(separator: ",") {
            let item = part.trimmingCharacters(in: .whitespaces)
            if item.isEmpty { continue }
            if item.contains("-") {
                let bounds = item.split(separator: "-", omittingEmptySubsequences: false)
                guard bounds.count == 2,
                      let a = UInt16(bounds[0]), let b = UInt16(bounds[1]),
                      a > 0, b > 0 else { return nil }
                values.append(contentsOf: min(a, b)...max(a, b))
            } else {
                guard let value = UInt16(item), value > 0 else { return nil }
                values.append(value)
            }
        }
        return values.isEmpty ? nil : values
    }
}

final class Hysteria1ProxyStream: ProxyStream, @unchecked Sendable {
    private let handle: Hysteria1SwiftStreamHandle
    private let queue: DispatchQueue

    var onFailure: ((Error) -> Void)? {
        didSet {
            guard onFailure != nil else { return }
            handle.failureHandler = { [weak self] error in
                guard let self else { return }
                self.queue.async { self.onFailure?(error) }
            }
        }
    }

    init(handle: Hysteria1SwiftStreamHandle, queue: DispatchQueue) {
        self.handle = handle
        self.queue = queue
    }

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        handle.send(data) { [queue] error in
            queue.async { completion(error) }
        }
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        handle.receive(maximumLength: maximumLength) { [queue] data, eof, error in
            queue.async { completion(data, eof, error) }
        }
    }

    func finishSend() { handle.finishSend() }
    func cancel() { handle.cancel() }
}

final class Hysteria1UDPTransport: UDPFlowTransport, @unchecked Sendable {
    private let session: Hysteria1SwiftUDPSession
    private let lock = NSLock()
    private var closed = false

    var isEndpointIndependent: Bool { true }

    init(session: Hysteria1SwiftUDPSession) {
        self.session = session
    }

    func send(_ payload: Data, host: String, port: UInt16) -> Error? {
        lock.lock()
        let isClosed = closed
        lock.unlock()
        if isClosed { return DialerError.transport("hysteria1 UDP 会话已关闭") }
        session.send(payload, host: host, port: port) { _ in }
        return nil
    }

    func receive() -> (payload: Data, address: String)? {
        session.receive()
    }

    func startReceiving(
        on queue: DispatchQueue,
        handler: @escaping @Sendable ((payload: Data, address: String)?) -> Void
    ) -> Bool {
        session.startReceiving(on: queue, handler: handler)
    }

    func close() {
        lock.lock()
        if closed { lock.unlock(); return }
        closed = true
        lock.unlock()
        session.close()
    }
}
