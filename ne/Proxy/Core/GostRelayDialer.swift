import Foundation
import Network

/// gost relay 出站（mihomo `adapter/outbound/gost_relay.go` +
/// `transport/gost/relay.go` 的 Swift 实现）。
///
/// 连接模型：先到 relay 服务端，再在字节流上发 relay 帧告诉服务端最终目标。
/// 变体：
/// - `tls: true`：先对服务端做 TLS（sni / skip-cert-verify 及 BoringTLS 修饰器）；
/// - `mux: true`：在字节流上跑 smux v1 会话，每条逻辑流再发 relay 帧。服务端
///   必须是 mux 监听器（`relay+mtls` = TLS+smux / `relay+mtcp` = 明文 smux）；
///   普通 `relay://`、`relay+tls://` 监听器不认 smux（实测被 reset）；
/// - `udpTransport`：relay UDP 关联（命令带 0x80 标志、network=UDP），之后按
///   2 字节大端长度收发数据报。
///
/// 握手响应的处理与 mihomo 不同（重要）：gost 服务端默认 `nodelay=false` 时
/// 会把 relay 响应头**合并到首个目标数据**里，客户端在发数据前阻塞等响应会
/// 与「服务端等客户端数据」互相卡死（mihomo 的 eager read 在这种服务端配置
/// 下会一直等到超时）。这里按 gost 自身 client（`connector/relay`）的语义：
/// 请求头随首个发送一起写出（先读后写时先单独写出请求头），响应在首次读取
/// 时校验 —— 错误状态（unauthorized 等）在首次读时以明确错误抛出，不静默。
final class GostRelayDialer: ProxyDialer, @unchecked Sendable {
    static let types = ["gost-relay"]

    static func supports(config: [String: String],
                         maps: [String: [String: String]]) -> Bool {
        guard !(config["server"] ?? "").isEmpty,
              let port = UInt16(config["port"] ?? ""), port > 0 else { return false }
        guard config.bool("tls") else { return true }
        let tls = ProxyTLS.from(config: config, server: config["server"] ?? "",
                                maps: maps)
        if tls.configError != nil { return false }
        // client-fingerprint 是 mihomo 的 uTLS 指纹，系统 TLS 与 BoringTLS
        // 都表达不了（与其它协议同一取舍：明确拒绝而不是静默忽略）。
        let fingerprint = (config["client-fingerprint"] ?? "")
            .trimmingCharacters(in: .whitespaces)
        return fingerprint.isEmpty
    }

    private let name: String
    private let server: String
    private let port: UInt16
    private let username: String
    private let password: String
    private let forward: Bool
    private let muxEnabled: Bool
    /// 只在 `tls: true` 时非空；没开 TLS 时 mihomo 也忽略这些修饰器。
    private let tls: ProxyTLS?
    private let configError: String?

    /// mux 会话缓存：同一拨号器实例的多条连接共用一条 smux 会话（单条 TCP/TLS
    /// 连接上多流复用）。会话死掉时由 onClose 清空，下一次拨号重建。
    private let sessionLock = NSLock()
    private var muxSession: GostRelayMuxSession?
    private var muxConnecting = false
    private var muxWaiters: [@Sendable (Result<GostRelayMuxSession, Error>) -> Void] = []
    private let muxDialQueue = DispatchQueue(label: "gost.relay.mux.dial")
    /// `udpTransport` 是同步接口（阻塞等握手），内部拨号必须走另一条队列，
    /// 否则回调投递到被阻塞的队列上会死锁。
    private let udpDialQueue = DispatchQueue(label: "gost.relay.udp.dial")

    init(name: String, config: [String: String], maps: [String: [String: String]]) {
        self.name = name
        self.server = config["server"] ?? ""
        self.port = UInt16(config["port"] ?? "") ?? 0
        self.username = config["username"] ?? ""
        self.password = config["password"] ?? ""
        self.forward = config.bool("forward")
        self.muxEnabled = config.bool("mux")
        let tlsValue = config.bool("tls")
            ? ProxyTLS.from(config: config, server: config["server"] ?? "", maps: maps)
            : nil
        self.tls = tlsValue
        let clientFingerprint = (config["client-fingerprint"] ?? "")
            .trimmingCharacters(in: .whitespaces)
        if let tlsError = tlsValue?.configError {
            self.configError = "gost-relay TLS 修饰器配置无效：\(tlsError)"
        } else if tlsValue != nil, !clientFingerprint.isEmpty {
            self.configError = "gost-relay client-fingerprint=\(clientFingerprint) 未实现"
                + "（系统 TLS / BoringTLS 都不做 uTLS 指纹）"
        } else {
            self.configError = nil
        }
        Diag.log("gost", "init \(name) server=\(self.server) port=\(self.port) "
            + "tls=\(tlsValue != nil) mux=\(self.muxEnabled) "
            + "forward=\(self.forward) rawPort=\(config["port"] ?? "nil")")
    }

    var upstreamServer: (host: String, port: UInt16)? { (server, port) }
    var supportsChaining: Bool { configError == nil }

    func resetPooledConnections() {
        sessionLock.lock()
        let old = muxSession
        muxSession = nil
        sessionLock.unlock()
        old?.close()
    }

    // MARK: - TCP

    func connect(host: String, port targetPort: UInt16,
                 queue: DispatchQueue,
                 completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        guard let configError else {
            openChannel(queue: queue) { [weak self] result in
                guard let self else {
                    if case .success(let stream) = result { stream.cancel() }
                    completion(.failure(DialerError.transport("gost-relay 拨号器已释放")))
                    return
                }
                switch result {
                case .failure(let error):
                    Diag.log("gost", "\(self.name) relay 通道失败：\(error.localizedDescription)")
                    completion(.failure(error))
                case .success(let stream):
                    let targetHost = self.forward ? "" : host
                    guard let request = GostRelayWire.connectRequest(
                        host: targetHost, port: targetPort,
                        username: self.username, password: self.password,
                        udp: false) else {
                        stream.cancel()
                        completion(.failure(DialerError.badConfig(
                            "gost-relay 目标地址无效：\(targetHost):\(targetPort)")))
                        return
                    }
                    Diag.log("gost", "\(self.name) relay 通道就绪，目标 "
                        + (targetHost.isEmpty ? "(forward)" : "\(targetHost):\(targetPort)"))
                    completion(.success(GostRelayConnectStream(base: stream, request: request)))
                }
            }
            return
        }
        completion(.failure(DialerError.badConfig(configError)))
    }

    /// 在已有代理流上做 gost relay 握手（链式拨号）。TLS 与 mux 变体按
    /// 「base 已经到达 relay 服务端」的语义继续叠：先 TLS，再 smux，再 relay 帧。
    func connectOver(base: ProxyStream, host: String, port targetPort: UInt16,
                     queue: DispatchQueue,
                     completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        guard let configError else {
            withTLSIfNeeded(base: base, queue: queue) { [weak self] result in
                guard let self else {
                    base.cancel()
                    completion(.failure(DialerError.transport("gost-relay 拨号器已释放")))
                    return
                }
                switch result {
                case .failure(let error):
                    base.cancel()
                    completion(.failure(error))
                case .success(let stream):
                    self.withOptionalMuxStream(stream: stream, queue: queue) { muxResult in
                        switch muxResult {
                        case .failure(let error):
                            stream.cancel()
                            completion(.failure(error))
                        case .success(let channel):
                            let targetHost = self.forward ? "" : host
                            guard let request = GostRelayWire.connectRequest(
                                host: targetHost, port: targetPort,
                                username: self.username, password: self.password,
                                udp: false) else {
                                channel.cancel()
                                completion(.failure(DialerError.badConfig(
                                    "gost-relay 目标地址无效：\(targetHost):\(targetPort)")))
                                return
                            }
                            completion(.success(
                                GostRelayConnectStream(base: channel, request: request)))
                        }
                    }
                }
            }
            return
        }
        base.cancel()
        completion(.failure(DialerError.badConfig(configError)))
    }

    // MARK: - UDP

    /// relay UDP 关联：每条 flow（固定目标）一条关联，数据报按 2 字节大端
    /// 长度帧收发。目标地址语义与其它 UDP 出站一致：优先用域名，交给服务端解析。
    func udpTransport(host: String, port: UInt16,
                      queue: DispatchQueue) -> UDPFlowTransport? {
        guard configError == nil else {
            Diag.log("gost", "\(name) UDP 不可用：\(configError ?? "")")
            return nil
        }
        let box = ChannelBox()
        let semaphore = DispatchSemaphore(value: 0)
        openChannel(queue: udpDialQueue) { result in
            box.store(result)
            semaphore.signal()
        }
        guard semaphore.wait(timeout: .now() + 5) == .success else {
            box.abandon()
            Diag.log("gost", "\(name) UDP 关联拨号超时")
            return nil
        }
        switch box.take() {
        case .failure(let error):
            Diag.log("gost", "\(name) UDP 关联拨号失败：\(error.localizedDescription)")
            return nil
        case .success(let stream):
            let targetHost = forward ? "" : host
            guard let request = GostRelayWire.connectRequest(
                host: targetHost, port: port,
                username: username, password: password, udp: true) else {
                stream.cancel()
                Diag.log("gost", "\(name) UDP 目标地址无效：\(host):\(port)")
                return nil
            }
            let address = host.contains(":") ? "[\(host)]:\(port)" : "\(host):\(port)"
            Diag.log("gost", "\(name) UDP 关联就绪，目标 \(address)")
            return GostRelayUDPTransport(stream: stream, request: request,
                                         targetHost: host, targetPort: port,
                                         address: address)
        }
    }

    // MARK: - 通道建立

    /// 到 relay 服务端的通道：mux 时是一条 smux 逻辑流，否则是一条 TCP/TLS 流。
    private func openChannel(queue: DispatchQueue,
                             completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        guard muxEnabled else {
            dialServer(queue: queue, completion: completion)
            return
        }
        openMuxStream(queue: queue, allowRetry: true, completion: completion)
    }

    /// 到服务端的 TCP（可选 TLS）连接。
    private func dialServer(queue: DispatchQueue,
                            completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        guard !server.isEmpty, port > 0 else {
            completion(.failure(DialerError.badConfig("gost-relay 需要 server 与 port")))
            return
        }
        Diag.log("gost", "\(name) 拨 relay \(server):\(port)")
        DirectEgress.dial(host: server, port: port, queue: queue) { [weak self] result in
            guard let self else {
                if case .success(let stream) = result { stream.cancel() }
                completion(.failure(DialerError.transport("gost-relay 拨号器已释放")))
                return
            }
            switch result {
            case .failure(let error):
                completion(.failure(error))
            case .success(let base):
                self.withTLSIfNeeded(base: base, queue: queue, completion: completion)
            }
        }
    }

    private func withTLSIfNeeded(base: ProxyStream, queue: DispatchQueue,
                                 completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        guard let tls else {
            completion(.success(base))
            return
        }
#if BORING_TLS
        // 生产 target（SDPNE）与带 BORING_TLS 的自检都走 BoringSSL：它能把
        // 「证书链不受信 / 主机名不匹配」这类错误直接报出来，也支持
        // mTLS/ECH/pinning/name-cert-verify 全量修饰器。
        BoringTLSStream.connect(base: base, options: tls.boringOptions(),
                                queue: queue) { result in
            switch result {
            case .failure(let error):
                base.cancel()
                completion(.failure(DialerError.transport(
                    "gost-relay TLS 握手失败：\(gostRelayErrorText(error))")))
            case .success(let stream):
                completion(.success(stream))
            }
        }
#else
        // 未启用 BoringTLS 的最小自检构建：只能表达 sni/skip-verify/alpn。
        // 需要 BoringSSL 的修饰器明确拒绝，不静默退回系统 TLS。
        guard !tls.needsBoringTLS else {
            base.cancel()
            completion(.failure(DialerError.badConfig(
                "该构建未启用 BoringTLS，无法使用 mTLS/ECH/fingerprint/name-cert-verify")))
            return
        }
        TLSOverStream.connect(base: base, serverName: tls.serverName,
                              skipVerify: tls.skipVerify, alpn: tls.alpn,
                              queue: queue) { result in
            switch result {
            case .failure(let error):
                base.cancel()
                completion(.failure(DialerError.transport(
                    "gost-relay TLS 握手失败：\(gostRelayErrorText(error))")))
            case .success(let stream):
                completion(.success(stream))
            }
        }
#endif
    }

    /// 链式拨号里叠 mux：base 上临时建一条 smux 会话并开一条流。会话由流
    /// 强引用保活（流结束/会话关闭即释放），不进入拨号器缓存——缓存的会话
    /// 属于直连 relay 服务端的那条底层连接，链式每次的底层连接不同。
    private func withOptionalMuxStream(stream: ProxyStream, queue: DispatchQueue,
                                       completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        guard muxEnabled else {
            completion(.success(stream))
            return
        }
        let session = GostRelayMuxSession(stream: stream, queue: queue)
        session.openStream(queue: queue, ownsSession: true) { result in
            switch result {
            case .failure(let error):
                session.close()
                completion(.failure(error))
            case .success(let muxStream):
                completion(.success(muxStream))
            }
        }
    }

    // MARK: - mux 会话缓存

    private func openMuxStream(queue: DispatchQueue, allowRetry: Bool,
                               completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        withMuxSession(queue: queue) { [weak self] result in
            guard let self else {
                queue.async {
                    completion(.failure(DialerError.transport("gost-relay 拨号器已释放")))
                }
                return
            }
            switch result {
            case .failure(let error):
                queue.async { completion(.failure(error)) }
            case .success(let session):
                session.openStream(queue: queue) { [weak self] openResult in
                    guard let self else {
                        if case .success(let stream) = openResult { stream.cancel() }
                        completion(.failure(DialerError.transport("gost-relay 拨号器已释放")))
                        return
                    }
                    switch openResult {
                    case .success(let stream):
                        completion(.success(stream))
                    case .failure(let error):
                        // 会话在空闲期间被服务端关掉（KeepAlive 超时 / 服务端重启）：
                        // 丢掉旧会话重连一次。不是静默重试——第二次仍失败会明确报错。
                        guard allowRetry, session.isClosed else {
                            completion(.failure(error))
                            return
                        }
                        self.forgetMuxSession(session)
                        self.openMuxStream(queue: queue, allowRetry: false,
                                           completion: completion)
                    }
                }
            }
        }
    }

    private func withMuxSession(queue: DispatchQueue,
                                completion: @escaping @Sendable (Result<GostRelayMuxSession, Error>) -> Void) {
        sessionLock.lock()
        if let session = muxSession, !session.isClosed {
            sessionLock.unlock()
            queue.async { completion(.success(session)) }
            return
        }
        if muxConnecting {
            muxWaiters.append({ result in queue.async { completion(result) } })
            sessionLock.unlock()
            return
        }
        muxConnecting = true
        sessionLock.unlock()

        let done: @Sendable (Result<GostRelayMuxSession, Error>) -> Void = { [weak self] result in
            guard let self else { return }
            self.sessionLock.lock()
            self.muxConnecting = false
            if case .success(let session) = result {
                self.muxSession = session
            }
            let waiters = self.muxWaiters
            self.muxWaiters.removeAll()
            self.sessionLock.unlock()
            for waiter in waiters { waiter(result) }
            completion(result)
        }

        muxDialQueue.async { [weak self] in
            guard let self else { return }
            self.dialServer(queue: self.muxDialQueue) { result in
                switch result {
                case .failure(let error):
                    done(.failure(error))
                case .success(let stream):
                    let dialer = self
                    let session = GostRelayMuxSession(stream: stream,
                                                      queue: self.muxDialQueue)
                    session.onClose = { [weak dialer, weak session] _ in
                        guard let dialer, let session else { return }
                        dialer.forgetMuxSession(session)
                    }
                    Diag.log("gost", "\(self.name) mux 会话就绪")
                    done(.success(session))
                }
            }
        }
    }

    private func forgetMuxSession(_ session: GostRelayMuxSession) {
        sessionLock.lock()
        if muxSession === session {
            muxSession = nil
            Diag.log("gost", "\(name) mux 会话已失效，下次拨号重建")
        }
        sessionLock.unlock()
    }
}

/// 同步接口里把异步结果交回等待线程的小盒。
private final class ChannelBox: @unchecked Sendable {
    private let lock = NSLock()
    private var result: Result<ProxyStream, Error>?
    private var abandoned = false

    func store(_ value: Result<ProxyStream, Error>) {
        lock.lock()
        if abandoned {
            lock.unlock()
            if case .success(let stream) = value { stream.cancel() }
            return
        }
        result = value
        lock.unlock()
    }

    /// 超时后迟到的通道要主动关掉，不能泄漏一条连接。
    func abandon() {
        lock.lock()
        abandoned = true
        let late = result
        result = nil
        lock.unlock()
        if case .success(let stream) = late { stream.cancel() }
    }

    func take() -> Result<ProxyStream, Error> {
        lock.lock()
        let value = result
        result = nil
        lock.unlock()
        return value ?? .failure(DialerError.transport("gost-relay 通道未建立"))
    }
}

// MARK: - relay 帧格式（对应 mihomo transport/gost/relay.go 与 go-gost/relay）

enum GostRelayWire {
    static let version: UInt8 = 0x01
    static let cmdConnect: UInt8 = 0x01
    static let flagUDP: UInt8 = 0x80

    static let featureUserAuth: UInt8 = 0x01
    static let featureAddr: UInt8 = 0x02
    static let featureNetwork: UInt8 = 0x04

    static let networkTCP: UInt16 = 0x0000
    static let networkUDP: UInt16 = 0x0001

    /// 发 CONNECT 请求。`host` 为空表示 forward 模式（服务端用自己的目标）。
    /// TCP/UDP 目标地址编码与 SOCKS5 ATYP 一致（0x01 IPv4 / 0x03 域名 / 0x04 IPv6）。
    static func connectRequest(host: String, port: UInt16,
                               username: String, password: String,
                               udp: Bool) -> Data? {
        var features: [Data] = []
        if !username.isEmpty || !password.isEmpty {
            guard username.utf8.count <= 0xFF, password.utf8.count <= 0xFF else {
                return nil
            }
            var auth = Data([UInt8(username.utf8.count)])
            auth.append(contentsOf: username.utf8)
            auth.append(UInt8(password.utf8.count))
            auth.append(contentsOf: password.utf8)
            features.append(feature(type: featureUserAuth, payload: auth))
        }
        if !host.isEmpty {
            guard let addr = SOCKS5Address.encode(host: host, port: port) else { return nil }
            features.append(feature(type: featureAddr, payload: Data(addr)))
        }
        let network = udp ? networkUDP : networkTCP
        features.append(feature(type: featureNetwork, payload: Data([
            UInt8(network >> 8), UInt8(network & 0xff),
        ])))
        var payload = Data()
        for item in features { payload.append(item) }
        guard payload.count <= 0xFFFF else { return nil }
        var request = Data([version, udp ? (cmdConnect | flagUDP) : cmdConnect,
                            UInt8((payload.count >> 8) & 0xff),
                            UInt8(payload.count & 0xff)])
        request.append(payload)
        return request
    }

    private static func feature(type: UInt8, payload: Data) -> Data {
        var out = Data([type,
                        UInt8((payload.count >> 8) & 0xff),
                        UInt8(payload.count & 0xff)])
        out.append(payload)
        return out
    }

    /// 读并校验 4 字节响应头（+ 可选 feature 载荷）。
    static func readResponse(_ stream: ProxyStream,
                             completion: @escaping @Sendable (Error?) -> Void) {
        StreamRead.exactly(stream: stream, 4) { result in
            switch result {
            case .failure(let error):
                completion(error)
            case .success(nil):
                completion(DialerError.transport("gost-relay 握手响应缺失（连接被对端关闭）"))
            case .success(let data?):
                let header = [UInt8](data)
                guard header[0] == version else {
                    completion(DialerError.transport(
                        "gost-relay 响应版本错误：0x\(String(format: "%02x", header[0]))"))
                    return
                }
                let status = header[1]
                guard status == 0 else {
                    completion(DialerError.rejected(
                        "gost-relay 服务端状态 0x\(String(format: "%02x", status))"
                        + "（\(statusText(status))）"))
                    return
                }
                let length = Int(header[2]) << 8 | Int(header[3])
                guard length > 0 else {
                    completion(nil)
                    return
                }
                StreamRead.exactly(stream: stream, length) { result in
                    switch result {
                    case .failure(let error):
                        completion(error)
                    case .success(nil):
                        completion(DialerError.transport("gost-relay 响应特性被截断"))
                    case .success:
                        completion(nil)
                    }
                }
            }
        }
    }

    static func statusText(_ status: UInt8) -> String {
        switch status {
        case 0x00: return "ok"
        case 0x01: return "bad request"
        case 0x02: return "unauthorized"
        case 0x03: return "forbidden"
        case 0x04: return "timeout"
        case 0x05: return "service unavailable"
        case 0x06: return "host unreachable"
        case 0x07: return "network unreachable"
        case 0x08: return "internal server error"
        default: return "unknown"
        }
    }
}

/// 错误的可读文本：去掉 `DialerError` 自带的「连接失败：」等前缀，避免多层
/// 包装后出现 `transport("连接失败：transport(...)")` 这种难读的嵌套。
func gostRelayErrorText(_ error: Error) -> String {
    switch error {
    case DialerError.badConfig(let text),
         DialerError.transport(let text),
         DialerError.rejected(let text):
        return text
    default:
        return error.localizedDescription
    }
}

/// 把非 Sendable 的完成回调带过 `@Sendable` 边界（ProxyStream 的
/// `receive` completion 不是 Sendable，而 `StreamRead` 的 completion 是）。
private final class UncheckedBox<T>: @unchecked Sendable {
    let value: T
    init(_ value: T) { self.value = value }
}

/// 已建立通道上的 relay CONNECT 包装：请求头随首个发送一起写出，响应在
/// 首次读取时校验（原因见 `GostRelayDialer` 顶部注释：服务端默认会把响应
/// 头合并到首个目标数据里，eager read 会死锁）。
final class GostRelayConnectStream: ProxyStream, @unchecked Sendable {
    private let base: ProxyStream
    private let lock = NSLock()
    private let writeQueue = DispatchQueue(label: "gost.relay.connect.write")
    private var pendingRequest: Data?
    private var responseChecked = false
    /// 请求头已完全写出且过渡写队列已排空：稳态写直通底层 `base.send`。
    private var steadyWrite = false
    /// 响应头已校验完成：稳态读直通底层 `base.receive`。
    private var steadyRead = false
    private var failure: Error?
    private var pendingWrites: [(Data?, ((Error?) -> Void)?)] = []
    private var pendingWriteHead = 0
    private var writing = false

    var onFailure: ((Error) -> Void)?

    init(base: ProxyStream, request: Data) {
        self.base = base
        self.pendingRequest = request
        base.onFailure = { [weak self] error in
            self?.onFailure?(error)
        }
    }

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        lock.lock()
        if let failure {
            lock.unlock()
            completion(failure)
            return
        }
        if steadyWrite {
            lock.unlock()
            base.send(data, completion: completion)
            return
        }
        lock.unlock()

        writeQueue.async { [weak self] in
            guard let self else {
                completion(DialerError.transport("gost-relay 流已释放"))
                return
            }
            if let failure = self.currentFailure() {
                completion(failure)
                return
            }
            if let request = self.takeRequest() {
                var combined = Data(capacity: request.count + data.count)
                combined.append(request)
                combined.append(data)
                self.enqueueWrite(combined, completion: completion)
            } else {
                self.enqueueWrite(data, completion: completion)
            }
        }
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        lock.lock()
        if let failure {
            lock.unlock()
            completion(nil, true, failure)
            return
        }
        if steadyRead {
            lock.unlock()
            base.receive(maximumLength: maximumLength, completion: completion)
            return
        }
        lock.unlock()

        writeQueue.async { [weak self] in
            guard let self else {
                completion(nil, true, DialerError.transport("gost-relay 流已释放"))
                return
            }
            if let failure = self.currentFailure() {
                completion(nil, true, failure)
                return
            }
            if let request = self.takeRequest() {
                // 目标先说话（FTP/VNC/MySQL 这类）：请求头必须先单独写出，
                // 否则服务端永远等不到请求、也就不会回响应头。
                self.enqueueWrite(request) { [weak self] error in
                    guard let self else {
                        completion(nil, true, DialerError.transport("gost-relay 流已释放"))
                        return
                    }
                    if let error {
                        self.fail(error)
                        completion(nil, true, error)
                        return
                    }
                    self.readResponseIfNeeded(maximumLength: maximumLength,
                                              completion: completion)
                }
            } else {
                self.readResponseIfNeeded(maximumLength: maximumLength,
                                          completion: completion)
            }
        }
    }

    func finishSend() {
        lock.lock()
        let direct = steadyWrite
        lock.unlock()
        if direct {
            base.finishSend()
            return
        }
        writeQueue.async { [weak self] in
            guard let self else { return }
            if let request = self.takeRequest() {
                self.enqueueWrite(request) { [weak self] error in
                    if let error { self?.fail(error) }
                }
            }
            self.enqueueWrite(nil, completion: nil)
        }
    }

    private func enqueueWrite(_ data: Data?, completion: ((Error?) -> Void)?) {
        pendingWrites.append((data, completion))
        if !writing {
            drainWrites()
        }
    }

    private func drainWrites() {
        guard pendingWriteHead < pendingWrites.count else {
            pendingWrites.removeAll(keepingCapacity: true)
            pendingWriteHead = 0
            writing = false
            lock.lock()
            if pendingRequest == nil { steadyWrite = true }
            lock.unlock()
            return
        }
        writing = true
        let (data, completion) = pendingWrites[pendingWriteHead]
        pendingWriteHead += 1
        if pendingWriteHead == pendingWrites.count {
            pendingWrites.removeAll(keepingCapacity: true)
            pendingWriteHead = 0
        } else if pendingWriteHead >= 64 && pendingWriteHead * 2 >= pendingWrites.count {
            pendingWrites.removeFirst(pendingWriteHead)
            pendingWriteHead = 0
        }
        if let data {
            base.send(data) { [weak self] error in
                completion?(error)
                self?.writeQueue.async { self?.drainWrites() }
            }
        } else {
            base.finishSend()
            completion?(nil)
            drainWrites()
        }
    }

    func cancel() {
        base.cancel()
    }

    private func currentFailure() -> Error? {
        lock.lock(); defer { lock.unlock() }
        return failure
    }

    private func takeRequest() -> Data? {
        lock.lock(); defer { lock.unlock() }
        let request = pendingRequest
        pendingRequest = nil
        return request
    }

    private func readResponseIfNeeded(maximumLength: Int,
                                      completion: @escaping (Data?, Bool, Error?) -> Void) {
        lock.lock()
        let checked = responseChecked
        responseChecked = true
        lock.unlock()
        guard !checked else {
            base.receive(maximumLength: maximumLength, completion: completion)
            return
        }
        let box = UncheckedBox(completion)
        GostRelayWire.readResponse(base) { [weak self] error in
            guard let self else {
                box.value(nil, true, DialerError.transport("gost-relay 流已释放"))
                return
            }
            if let error {
                self.fail(error)
                box.value(nil, true, error)
                return
            }
            self.lock.lock()
            self.steadyRead = true
            self.lock.unlock()
            self.base.receive(maximumLength: maximumLength, completion: box.value)
        }
    }

    private func fail(_ error: Error) {
        lock.lock()
        if failure == nil { failure = error }
        lock.unlock()
        base.cancel()
    }
}
