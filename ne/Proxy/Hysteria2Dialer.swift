import Foundation

/// 本文件的日志统一走 Diag（与其它原生拨号器一致）。
private enum HysteriaLog {
    static func log(_ s: String) { Diag.log("hysteria", s) }
}

/// Hysteria2 原生拨号器（QUIC + HTTP/3 认证，见 HysteriaQUICC.mm）。
///
/// 一条 QUIC 连接可并发开多条双向流；连接在第一次拨号/建 UDP 会话时懒建立，
/// 认证失败或连接失效后下一次操作会换一条新连接。TCP、UDP、salamander/gecko
/// 混淆、端口跳跃都在 C 层完成；这里只做配置解析和 ProxyStream/UDPFlow 适配。
///
/// 配置字段沿用 mihomo 的 hysteria2 写法：
///   server / port / password(auth) / sni / skip-cert-verify
///   obfs=salamander|gecko + obfs-password + obfs-min/max-packet-size
///   up / down（Mbps 数值或 "100 Mbps" / "12.5 MB/s"）
///   ports="20000-20010,30000" + hop-interval（秒，最小 5）
final class Hysteria2Dialer: ProxyDialer, @unchecked Sendable {
    static var types: [String] { ["hysteria2", "hy2"] }

    private let server: String
    private let port: UInt16
    private let sni: String
    private let insecure: Bool
    private let auth: String
    private let downBps: UInt64
    private let upBps: UInt64
    private let obfsType: String
    private let obfsPassword: String
    private let geckoMin: Int
    private let geckoMax: Int
    private let ports: [NSNumber]
    private let hopSeconds: Double
    private let quicStack: String
    private let configError: String?

    private let lock = NSLock()
    private var client: (any Hysteria2ClientBackend)?

    init(name: String, config: [String: String],
         maps: [String: [String: String]] = [:]) {
        let server = Hysteria2Dialer.trimmed(config["server"])
        let port = UInt16(Hysteria2Dialer.trimmed(config["port"])) ?? 0
        let auth = Hysteria2Dialer.first(config, ["password", "auth"])
        let sni = Hysteria2Dialer.trimmed(config["sni"])
        let insecure = config.bool("skip-cert-verify") || config.bool("insecure")
        let obfs = Hysteria2Dialer.trimmed(config["obfs"]).lowercased()
        let obfsPassword = Hysteria2Dialer.trimmed(config["obfs-password"])
        let geckoMin = Int(Hysteria2Dialer.trimmed(config["obfs-min-packet-size"])) ?? 0
        let geckoMax = Int(Hysteria2Dialer.trimmed(config["obfs-max-packet-size"])) ?? 0
        let downBps = Hysteria2Dialer.bandwidth(config["down"])
        let upBps = Hysteria2Dialer.bandwidth(config["up"])
        let hopSeconds = Double(Hysteria2Dialer.trimmed(config["hop-interval"])) ?? 0
        let quicStack = (Hysteria2Dialer.trimmed(config["quic-stack"])).lowercased()

        var error: String?
        var parsedPorts: [UInt16] = []
        if server.isEmpty { error = "hysteria2 需要 server" }
        else if port == 0 { error = "hysteria2 需要 port" }
        else if auth.isEmpty { error = "hysteria2 需要 password/auth" }
        else if !["", "salamander", "gecko"].contains(obfs) {
            error = "hysteria2 不支持 obfs=\(obfs)"
        } else if !obfs.isEmpty && obfsPassword.isEmpty {
            error = "hysteria2 obfs=\(obfs) 需要 obfs-password"
        } else if !["", "swift", "ngtcp2"].contains(quicStack) {
            error = "hysteria2 不支持的 quic-stack=\(quicStack)"
        } else if geckoMin < 0 || geckoMax < 0 || geckoMin > geckoMax
                    || geckoMax > 2048 {
            error = "hysteria2 gecko 包长无效 min=\(geckoMin) max=\(geckoMax)"
        } else if let raw = config["ports"],
                  !Hysteria2Dialer.trimmed(raw).isEmpty {
            if let values = Hysteria2Dialer.parsePorts(raw) {
                parsedPorts = values
            } else {
                error = "hysteria2 ports 无效: \(raw)"
            }
            if parsedPorts.count > 1 && hopSeconds > 0 && hopSeconds < 5 {
                error = "hysteria2 hop-interval 最小 5 秒，收到 \(hopSeconds)"
            }
        }

        self.server = server
        self.port = port
        self.sni = sni.isEmpty ? server : sni
        self.insecure = insecure
        self.auth = auth
        self.downBps = downBps
        self.upBps = upBps
        self.obfsType = obfs
        self.obfsPassword = obfsPassword
        self.geckoMin = geckoMin
        self.geckoMax = geckoMax
        self.ports = parsedPorts.map { NSNumber(value: $0) }
        self.hopSeconds = hopSeconds > 0 ? hopSeconds : 30
        self.quicStack = quicStack.isEmpty ? "swift" : quicStack
        self.configError = error
    }

    static func supports(config: [String: String],
                         maps: [String: [String: String]] = [:]) -> Bool {
        let server = trimmed(config["server"])
        guard !server.isEmpty,
              let port = UInt16(trimmed(config["port"])), port > 0,
              !first(config, ["password", "auth"]).isEmpty else { return false }
        // 结构性错误只影响这一个节点：返回 true 让 DialerRegistry 接管，
        // 拨号时给出明确错误，而不是静默交给已删除的 Go 实现。
        return true
    }

    func connect(host: String, port targetPort: UInt16,
                 queue: DispatchQueue,
                 completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        guard configError == nil else {
            completion(.failure(DialerError.badConfig(configError ?? "hysteria2 配置无效")))
            return
        }
        let client = preparedClient()
        client.openStream(toHost: host, port: targetPort) { [weak self] stream, error in
            guard let stream else {
                if let self, !client.usable { self.discard(client) }
                let message = error?.localizedDescription ?? "打开流失败"
                HysteriaLog.log("hysteria2 fail \(host):\(targetPort) \(message)")
                queue.async {
                    completion(.failure(DialerError.transport("hysteria2: \(message)")))
                }
                return
            }
            HysteriaLog.log("hysteria2 ok \(host):\(targetPort) server=\(self?.server ?? "?"):\(self?.port ?? 0)")
            let wrapped = Hysteria2ProxyStream(stream: stream, queue: queue)
            queue.async { completion(.success(wrapped)) }
        }
    }

    func udpTransport(host: String, port: UInt16,
                      queue: DispatchQueue) -> UDPFlowTransport? {
        guard configError == nil else { return nil }
        let client = preparedClient()
        var session: (any Hysteria2UDPHandle)?
        let semaphore = DispatchSemaphore(value: 0)
        client.createUDPSession { created, error in
            if let error {
                HysteriaLog.log("hysteria2 UDP 会话失败 \(host):\(port) "
                                 + error.localizedDescription)
            }
            session = created
            semaphore.signal()
        }
        if semaphore.wait(timeout: .now() + 10) == .timedOut {
            HysteriaLog.log("hysteria2 UDP 会话超时 \(host):\(port)")
            return nil
        }
        guard let session else {
            if !client.usable { discard(client) }
            return nil
        }
        return Hysteria2UDPTransport(session: session)
    }

    private func preparedClient() -> any Hysteria2ClientBackend {
        lock.lock()
        defer { lock.unlock() }
        if let client, client.usable { return client }
        let fresh: any Hysteria2ClientBackend
        if quicStack == "ngtcp2" {
            fresh = Hysteria2NGTCP2Client(Hysteria2Client(
                server: server, port: port, sni: sni, insecure: insecure,
                auth: auth, downBps: downBps, upBps: upBps,
                obfsType: obfsType, obfsPassword: obfsPassword,
                geckoMin: geckoMin, geckoMax: geckoMax,
                ports: ports, hopSeconds: hopSeconds))
        } else {
            fresh = Hysteria2SwiftClient(
                server: server, port: port, sni: sni, insecure: insecure,
                auth: auth, downBps: downBps, upBps: upBps,
                obfsType: obfsType, obfsPassword: obfsPassword,
                geckoMin: geckoMin, geckoMax: geckoMax,
                ports: ports.map { $0.uint16Value }, hopSeconds: hopSeconds)
        }
        client = fresh
        return fresh
    }

    private func discard(_ old: any Hysteria2ClientBackend) {
        lock.lock()
        if client === old { client = nil }
        lock.unlock()
    }

    // MARK: - 配置解析

    static func trimmed(_ value: String?) -> String {
        (value ?? "").trimmingCharacters(in: .whitespaces)
    }

    static func first(_ config: [String: String], _ keys: [String]) -> String {
        for key in keys {
            let value = trimmed(config[key])
            if !value.isEmpty { return value }
        }
        return ""
    }

    /// mihomo 的 up/down：纯数字按 Mbps 解释，带单位时按 bit/byte 换算。
    static func bandwidth(_ raw: String?) -> UInt64 {
        let text = trimmed(raw).lowercased()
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
        case unit.hasPrefix("mb/s") || unit == "mB/s".lowercased():
            multiplier = 1_000_000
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

    /// "20000-20002,30000" → [20000, 20001, 20002, 30000]。
    /// 返回 nil 表示格式错误（而不是静默丢掉端口）。
    static func parsePorts(_ raw: String) -> [UInt16]? {
        var values: [UInt16] = []
        for part in raw.split(separator: ",") {
            let item = part.trimmingCharacters(in: .whitespaces)
            if item.isEmpty { continue }
            if item.contains("-") {
                let bounds = item.split(separator: "-", omittingEmptySubsequences: false)
                guard bounds.count == 2,
                      let lower = UInt16(bounds[0]), let upper = UInt16(bounds[1]),
                      lower > 0, upper >= lower else { return nil }
                // 限制展开规模，避免 "1-65535" 之类的配置占用大量内存。
                guard Int(upper) - Int(lower) <= 4096 else { return nil }
                values.append(contentsOf: (lower...upper).filter { $0 > 0 })
            } else {
                guard let value = UInt16(item), value > 0 else { return nil }
                values.append(value)
            }
        }
        if values.count > 256 { return nil }
        return values.isEmpty ? nil : values
    }
}

extension Hysteria2Client: @unchecked Sendable {}
extension Hysteria2UDPSession: @unchecked Sendable {}
extension HQStream: @unchecked Sendable {}

// MARK: - 两种 QUIC 栈的公共接口

/// Hysteria2 客户端后端：SwiftQUIC（默认）或 ngtcp2（quic-stack=ngtcp2）。
protocol Hysteria2ClientBackend: AnyObject, Sendable {
    var udpEnabled: Bool { get }
    var usable: Bool { get }
    func openStream(toHost host: String, port: UInt16,
                    completion: @escaping (any Hysteria2StreamHandle?, Error?) -> Void)
    func createUDPSession(completion: @escaping (any Hysteria2UDPHandle?, Error?) -> Void)
    func cancel()
}

/// 一条已完成 TCPRequest/TCPResponse 的 Hysteria2 双向流。
protocol Hysteria2StreamHandle: AnyObject, Sendable {
    var failureHandler: ((Error) -> Void)? { get set }
    func send(_ data: Data, completion: @escaping (Error?) -> Void)
    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void)
    func finishSend()
    func cancel()
}

/// 一个 Hysteria2 UDP 会话（DATAGRAM 的 sessionID）。
protocol Hysteria2UDPHandle: AnyObject, Sendable {
    func send(_ payload: Data, host: String, port: UInt16,
              completion: @escaping (Error?) -> Void)
    func receive() -> (payload: Data, address: String)?
    func close()
}

// MARK: - ngtcp2 后端（保留旧路径）

final class Hysteria2NGTCP2Client: Hysteria2ClientBackend, @unchecked Sendable {
    private let client: Hysteria2Client

    init(_ client: Hysteria2Client) { self.client = client }

    var udpEnabled: Bool { client.udpEnabled }
    var usable: Bool { client.usable }

    func openStream(toHost host: String, port: UInt16,
                    completion: @escaping (any Hysteria2StreamHandle?, Error?) -> Void) {
        client.openStream(toHost: host, port: port) { stream, error in
            guard let stream else { completion(nil, error); return }
            completion(Hysteria2ObjCStreamHandle(stream), nil)
        }
    }

    func createUDPSession(completion: @escaping (any Hysteria2UDPHandle?, Error?) -> Void) {
        client.createUDPSession { session, error in
            guard let session else { completion(nil, error); return }
            completion(Hysteria2ObjCUDPHandle(session), nil)
        }
    }

    func cancel() { client.cancel() }
}

final class Hysteria2ObjCStreamHandle: Hysteria2StreamHandle, @unchecked Sendable {
    private let stream: HQStream

    init(_ stream: HQStream) { self.stream = stream }

    var failureHandler: ((Error) -> Void)? {
        get { nil }
        set { stream.failureHandler = newValue }
    }

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        stream.send(data, completion: completion)
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        stream.receiveMaximumLength(UInt(maximumLength), completion: completion)
    }

    func finishSend() { stream.finishSend() }
    func cancel() { stream.cancel() }
}

final class Hysteria2ObjCUDPHandle: Hysteria2UDPHandle, @unchecked Sendable {
    private let session: Hysteria2UDPSession

    init(_ session: Hysteria2UDPSession) { self.session = session }

    func send(_ payload: Data, host: String, port: UInt16,
              completion: @escaping (Error?) -> Void) {
        session.send(payload, host: host, port: port, completion: completion)
    }

    func receive() -> (payload: Data, address: String)? {
        var address: NSString?
        guard let data = session.receiveBlocking(address: &address) else { return nil }
        return (data, (address as String?) ?? "")
    }

    func close() { session.close() }
}

/// 把 Hysteria2 流适配成 ProxyStream。
final class Hysteria2ProxyStream: ProxyStream, @unchecked Sendable {
    private let stream: any Hysteria2StreamHandle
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

    init(stream: any Hysteria2StreamHandle, queue: DispatchQueue) {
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
        stream.receive(maximumLength: maximumLength) { [queue] data, eof, error in
            queue.async { completion(data, eof, error) }
        }
    }

    func finishSend() { stream.finishSend() }
    func cancel() { stream.cancel() }
}

/// Hysteria2 UDP 会话 → 引擎的 UDPFlowTransport。
final class Hysteria2UDPTransport: UDPFlowTransport, @unchecked Sendable {
    private let session: any Hysteria2UDPHandle
    private let lock = NSLock()
    private var closed = false

    init(session: any Hysteria2UDPHandle) {
        self.session = session
    }

    func send(_ payload: Data, host: String, port: UInt16) -> Error? {
        lock.lock()
        let isClosed = closed
        lock.unlock()
        if isClosed { return DialerError.transport("hysteria2 UDP 会话已关闭") }
        var failure: Error?
        let semaphore = DispatchSemaphore(value: 0)
        session.send(payload, host: host, port: port) { error in
            failure = error
            semaphore.signal()
        }
        if semaphore.wait(timeout: .now() + 5) == .timedOut {
            return DialerError.transport("hysteria2 UDP 发送超时")
        }
        return failure
    }

    func receive() -> (payload: Data, address: String)? {
        session.receive()
    }

    func close() {
        lock.lock()
        if closed { lock.unlock(); return }
        closed = true
        lock.unlock()
        session.close()
    }
}
