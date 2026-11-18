import Foundation
import Network

/// 原生代理拨号器。
///
/// 与 Go 侧（mihomo adapter）并存：策略名查到有原生实现就走这里，没有就走 Go。
/// 每个协议一个文件，新增协议不需要改调用方。
///
/// **为什么是 NWConnection 而不是裸 socket**：TLS 类的协议（trojan/anytls）
/// 必须用系统的 TLS 实现，而 `Network.framework` 的 TLS 只能挂在 NWConnection 上。
/// 纯 TCP 的协议（socks5/http）用它也没有额外成本。
protocol ProxyDialer: AnyObject {
    /// 该实现负责的 Clash 类型名（小写）
    static var types: [String] { get }

    /// 原生实现是否覆盖这个节点的配置。
    ///
    /// 返回 false 时该节点继续走 Go——这不是兜底，而是「这个变体还没迁移」
    /// （例如 trojan 的 network: ws）。用不支持的配置去拨号只会失败得更晚。
    /// maps 放嵌套选项（reality-opts / ws-opts / grpc-opts）。
    static func supports(config: [String: String],
                         maps: [String: [String: String]]) -> Bool

    init(name: String, config: [String: String], maps: [String: [String: String]])

    /// 通过代理连接到 host:port。回调在传入的 queue 上。
    ///
    /// host 优先传域名而不是 IP：交给代理去解析，才能拿到就近节点，
    /// 也让代理端能按域名做策略（与 Go 侧的处理一致）。
    func connect(host: String, port: UInt16,
                 queue: DispatchQueue,
                 completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void)

    /// 带代理连接耗时回调的拨号；默认忽略计时，支持计时的拨号器覆盖。
    /// 必须声明为协议要求，否则通过 existential 调用会走扩展默认实现，
    /// 具体协议的实现永远不会被派发到。
    func connectTimed(host: String, port: UInt16, queue: DispatchQueue,
                      timing: @escaping @Sendable (Int) -> Void,
                      completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void)

    /// 在已有代理流上继续对目标发起连接（Surge underlying-proxy 的基础）。
    /// 默认不支持；HTTP/SOCKS5 等 CONNECT 类实现会覆盖。
    func connectOver(base: ProxyStream, host: String, port: UInt16,
                     queue: DispatchQueue,
                     completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void)

    /// 代理服务器地址，供链式拨号先通过 underlying 到达它。
    var upstreamServer: (host: String, port: UInt16)? { get }

    /// 可选：为 UDP flow 提供 transport（Trojan 的 UDP associate 等）。
    /// 默认没有；有 UDP 的协议在自己的文件里实现。
    func udpTransport(host: String, port: UInt16,
                      queue: DispatchQueue) -> UDPFlowTransport?
}

extension ProxyDialer {
    static func supports(config: [String: String],
                          maps: [String: [String: String]]) -> Bool { true }

    func udpTransport(host: String, port: UInt16,
                      queue: DispatchQueue) -> UDPFlowTransport? { nil }

    func connectOver(base: ProxyStream, host: String, port: UInt16,
                     queue: DispatchQueue,
                     completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        completion(.failure(DialerError.badConfig("该协议不支持链式拨号")))
    }

    /// 带代理连接耗时回调的拨号。默认实现忽略回调，支持计时的拨号器覆盖。
    func connectTimed(host: String, port: UInt16, queue: DispatchQueue,
                      timing: @escaping @Sendable (Int) -> Void,
                      completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        connect(host: host, port: port, queue: queue, completion: completion)
    }

    var upstreamServer: (host: String, port: UInt16)? { nil }
}


/// 策略名 → 原生拨号器。
final class DialerRegistry: @unchecked Sendable {
    static let shared = DialerRegistry()

    private let lock = NSLock()
    private var dialers: [String: ProxyDialer] = [:]
    /// 策略 → 节点服务器地址与类型，供测速直接握手用。
    private var servers: [String: (host: String, port: UInt16, type: String)] = [:]

    /// 已注册的实现。新增协议在这里补一行。
    private static let implementations: [ProxyDialer.Type] = [
        SOCKS5Dialer.self,
        HTTPProxyDialer.self,
        TrojanDialer.self,
        AnyTLSDialer.self,
        TUICDialer.self,
        Hysteria2Dialer.self,
        Hysteria1Dialer.self,
        SnellDialer.self,
        ShadowsocksDialer.self,
        SSRDialer.self,
        VLESSDialer.self,
        VMessDialer.self,
        SDPDialer.self,
        SudokuDialer.self,
        MieruDialer.self,
        ShadowQUICDialer.self,
        MASQUEDialer.self,
        SSHDialer.self,
        GostRelayDialer.self,
    ]

    private static let byType: [String: ProxyDialer.Type] = {
        var m: [String: ProxyDialer.Type] = [:]
        for impl in implementations {
            for t in impl.types { m[t] = impl }
        }
        return m
    }()

    /// 界面的菜单清单与真实实现是否一致。
    ///
    /// 两边是分开维护的（界面在 App target，实现在扩展），不一致会导致
    /// 「菜单里能选但没有原生实现」或反过来。启动时比一次，写日志暴露。
    static func catalogMismatch() -> String? {
        let listed = Set(NativeProxyTypes.all.map { $0.type })
        let real = Set(byType.keys)
        let onlyUI = listed.subtracting(NativeProxyTypes.goNative).subtracting(real).sorted()
        // 别名（例如 socks）不必出现在菜单里：一个实现只要有一个类型
        // 在菜单中就够，多出来的别名不算不一致。
        let uncovered = implementations
            .filter { impl in !impl.types.contains { listed.contains($0) } }
            .flatMap { $0.types }
            .sorted()
        if onlyUI.isEmpty && uncovered.isEmpty { return nil }
        return "菜单与实现不一致：仅菜单\(onlyUI) 未被菜单覆盖的实现\(uncovered)"
    }

    /// 判断某协议是否已有原生实现（供注册阶段决定走哪边）
    static func supports(type: String) -> Bool {
        byType[type.lowercased()] != nil
    }

    @discardableResult
    func register(policy: String, type: String,
                  config: [String: String],
                  maps: [String: [String: String]] = [:]) -> Bool {
        guard let impl = Self.byType[type.lowercased()] else { return false }
        // 类型本身也是实现需要的输入（http / https、socks5 / socks5-tls 是
        // 同一份实现的两个变体）。字段里没有 type，这里补进去。
        var cfg = config
        cfg["type"] = type.lowercased()
        guard impl.supports(config: cfg, maps: maps) else { return false }
        let base = impl.init(name: policy, config: cfg, maps: maps)
        var d: ProxyDialer = base
        if let underlying = cfg["underlying-proxy"], !underlying.isEmpty,
           base.upstreamServer != nil {
            d = ChainedProxyDialer(inner: base, underlying: underlying, name: policy)
        }
        if let host = cfg["server"] ?? cfg["endpoint"] ?? cfg["host"], !host.isEmpty,
           let port = UInt16(cfg["port"] ?? "") {
            servers[policy] = (host, port, type.lowercased())
        }
        lock.lock(); dialers[policy] = d; lock.unlock()
        return true
    }

    /// 某策略对应节点的协议类型（小写）。
    ///
    /// 测速需要按类型排除：SDP 这类专用隧道对公网目标必然拨号失败，
    /// 参与 url-test 只会反复消耗网关连接。
    func type(of policy: String) -> String {
        lock.lock(); defer { lock.unlock() }
        return servers[policy]?.type ?? ""
    }

    func dialer(for policy: String?) -> ProxyDialer? {
        guard let policy else { return nil }
        lock.lock(); defer { lock.unlock() }
        return dialers[policy]
    }

    func policies() -> [String] {
        lock.lock(); defer { lock.unlock() }
        return Array(dialers.keys)
    }

    /// 移除某个策略的原生实现（上游配置变更 / 节点被删除时）。
    func unregister(policy: String) {
        lock.lock(); dialers.removeValue(forKey: policy); lock.unlock()
    }

    /// 用原生拨号器测一次「连到 target」的耗时；没有该策略返回 false。
    /// 5 秒超时，超时/失败回调 nil。
    @discardableResult
    func probe(policy: String, host: String, port: UInt16,
               timeout: TimeInterval = 5,
               completion: @escaping @Sendable (Double?) -> Void) -> Bool {
        guard let dialer = dialer(for: policy) else { return false }
        // 延迟 = 节点服务器的一次 TCP 握手。
        //
        // 之前是「通过代理拨公网目标」，把「节点 → 目标」也算进去了：
        // 美国节点连国内解析出的 IP 要跨太平洋，数值直接翻倍；订阅自带的
        // test-host 又把目标指到苹果 CDN，测出来和实际体验完全对不上。
        // QUIC 系（hy2/tuic）没有 TCP 端口，仍走代理拨号。
        let udpOnly: Set<String> = ["hysteria2", "hy2", "tuic"]
        if let s = servers[policy], !udpOnly.contains(s.type) {
            return tcpProbe(host: s.host, port: s.port,
                            timeout: timeout, completion: completion)
        }
        let start = DispatchTime.now()
        let once = OnceFlag()
        let queue = DispatchQueue.global(qos: .utility)
        queue.asyncAfter(deadline: .now() + timeout) {
            if once.fire() { completion(nil) }
        }
        dialer.connect(host: host, port: port, queue: queue) { result in
            switch result {
            case .success(let stream):
                stream.cancel()
                guard once.fire() else { return }
                let ns = DispatchTime.now().uptimeNanoseconds - start.uptimeNanoseconds
                completion(Double(ns) / 1_000_000)
            case .failure:
                guard once.fire() else { return }
                completion(nil)
            }
        }
        return true
    }

    /// 一次非阻塞 TCP 握手，返回毫秒；失败返回 nil。
    private func tcpProbe(host: String, port: UInt16, timeout: TimeInterval,
                          completion: @escaping @Sendable (Double?) -> Void) -> Bool {
        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        guard host.withCString({ inet_pton(AF_INET, $0, &addr.sin_addr) }) == 1 else {
            // 域名形式：先同步解析（订阅里的 server 一般是 IP，很少走到这里）
            let resolved = PublicDNS.resolveIPv4(host)
            guard let ip = resolved, ip.withCString({ inet_pton(AF_INET, $0, &addr.sin_addr) }) == 1 else {
                completion(nil); return true
            }
            return tcpProbeResolved(addr: addr, timeout: timeout, completion: completion)
        }
        return tcpProbeResolved(addr: addr, timeout: timeout, completion: completion)
    }

    private func tcpProbeResolved(addr: sockaddr_in, timeout: TimeInterval,
                                  completion: @escaping @Sendable (Double?) -> Void) -> Bool {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { completion(nil); return true }
        var addr = addr
        let start = DispatchTime.now()
        _ = fcntl(fd, F_SETFL, fcntl(fd, F_GETFL, 0) | O_NONBLOCK)
        let rc = withUnsafePointer(to: &addr) { p in
            p.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        if rc != 0 && errno != EINPROGRESS { close(fd); completion(nil); return true }
        DispatchQueue.global(qos: .utility).async {
            var pfd = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
            let n = poll(&pfd, 1, Int32(timeout * 1000))
            defer { close(fd) }
            guard n > 0, pfd.revents & Int16(POLLOUT) != 0 else { completion(nil); return }
            var err: Int32 = 0
            var len = socklen_t(MemoryLayout<Int32>.size)
            getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len)
            guard err == 0 else { completion(nil); return }
            let ns = DispatchTime.now().uptimeNanoseconds - start.uptimeNanoseconds
            completion(Double(ns) / 1_000_000)
        }
        return true
    }

    func removeAll() {
        lock.lock(); dialers.removeAll(); lock.unlock()
    }
}

/// gost relay（mihomo `transport/gost/relay.go` 的 Swift 实现）。
///
/// 这是一个「outbound」而不是本地多级链：先连 relay 服务端，再发送
/// gost relay 帧告诉服务端最终目标。TLS/mux 变体先不接，`supports`
/// 返回 false 让它们继续走 Go 侧。
final class GostRelayDialer: ProxyDialer, @unchecked Sendable {
    static let types = ["gost-relay"]
    static func supports(config: [String: String],
                         maps: [String: [String: String]]) -> Bool {
        !config.bool("tls") && !config.bool("mux")
            && !(config["server"] ?? "").isEmpty
            && UInt16(config["port"] ?? "") != nil
    }

    private let name: String
    private let server: String
    private let port: UInt16
    private let username: String
    private let password: String
    private let forward: Bool

    init(name: String, config: [String: String], maps: [String: [String: String]]) {
        self.name = name
        self.server = config["server"] ?? ""
        self.port = UInt16(config["port"] ?? "") ?? 0
        self.username = config["username"] ?? ""
        self.password = config["password"] ?? ""
        self.forward = config.bool("forward")
        Diag.log("gost", "init \(name) server=\(self.server) port=\(self.port) rawPort=\(config["port"] ?? "nil")")
    }

    func connect(host: String, port: UInt16,
                 queue: DispatchQueue,
                 completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        guard !server.isEmpty, self.port > 0 else {
            completion(.failure(DialerError.badConfig("gost-relay server/port 缺失")))
            return
        }
        Diag.log("gost", "\(name) 拨 relay \(server):\(port)")
        DirectEgress.dial(host: server, port: self.port, queue: queue) { [weak self] result in
            guard let self else { return }
            switch result {
            case .failure(let e):
                Diag.log("gost", "\(name) relay 拨号失败: \(e)")
                completion(.failure(e))
            case .success(let stream):
                Diag.log("gost", "\(name) relay TCP 就绪，发送请求")
                let target = self.forward ? "" : "\(host):\(port)"
                guard let request = Self.relayRequest(target: target,
                                                      username: self.username,
                                                      password: self.password) else {
                    stream.cancel()
                    completion(.failure(DialerError.badConfig("gost-relay 目标地址无效")))
                    return
                }
                stream.send(request) { error in
                    if let error {
                        Diag.log("gost", "\(self.name) relay 请求发送失败: \(error)")
                        stream.cancel()
                        completion(.failure(error)); return
                    }
                    Diag.log("gost", "\(self.name) relay 请求已发送，等响应")
                    Self.readRelayResponse(stream, queue: queue) { err in
                        if let err {
                            Diag.log("gost", "\(self.name) relay 响应失败: \(err)")
                            stream.cancel()
                            completion(.failure(err))
                        } else {
                            Diag.log("gost", "\(self.name) relay 握手完成")
                            completion(.success(stream))
                        }
                    }
                }
            }
        }
    }

    // MARK: - wire format（对应 mihomo transport/gost/relay.go）

    private static func relayRequest(target: String, username: String, password: String) -> Data? {
        var features: [Data] = []
        if !username.isEmpty || !password.isEmpty {
            var auth = Data([UInt8(username.utf8.count)])
            auth.append(contentsOf: username.utf8)
            auth.append(UInt8(password.utf8.count))
            auth.append(contentsOf: password.utf8)
            features.append(feature(0x01, auth))
        }
        if !target.isEmpty {
            guard let addr = encodeAddr(target) else { return nil }
            features.append(feature(0x02, addr))
        }
        features.append(feature(0x04, Data([0, 0])))
        var payload = Data()
        for f in features { payload.append(f) }
        guard payload.count <= 0xFFFF else { return nil }
        var header = Data([0x01, 0x01,
                           UInt8((payload.count >> 8) & 0xff),
                           UInt8(payload.count & 0xff)])
        header.append(payload)
        return header
    }

    private static func feature(_ type: UInt8, _ payload: Data) -> Data {
        var out = Data([type,
                        UInt8((payload.count >> 8) & 0xff),
                        UInt8(payload.count & 0xff)])
        out.append(payload)
        return out
    }

    private static func encodeAddr(_ target: String) -> Data? {
        let parts = target.split(separator: ":", omittingEmptySubsequences: false)
        guard parts.count == 2, let port = UInt16(parts[1]) else { return nil }
        let host = String(parts[0])
        var out = Data()
        var v4 = in_addr()
        var v6 = in6_addr()
        if host.withCString({ inet_pton(AF_INET, $0, &v4) }) == 1 {
            out.append(0x01)
            withUnsafeBytes(of: &v4) { out.append(contentsOf: $0) }
        } else if host.withCString({ inet_pton(AF_INET6, $0, &v6) }) == 1 {
            out.append(0x04)
            withUnsafeBytes(of: &v6) { out.append(contentsOf: $0) }
        } else {
            guard host.utf8.count <= 0xFF else { return nil }
            out.append(0x03)
            out.append(UInt8(host.utf8.count))
            out.append(contentsOf: host.utf8)
        }
        out.append(UInt8(port >> 8))
        out.append(UInt8(port & 0xff))
        return out
    }

    private static func readRelayResponse(_ stream: ProxyStream, queue: DispatchQueue,
                                          completion: @escaping (Error?) -> Void) {
        readExactly(stream, count: 4) { header in
            guard let header, header.count == 4 else {
                completion(DialerError.transport("gost-relay 响应头不完整")); return
            }
            guard header[0] == 0x01 else {
                completion(DialerError.transport("gost-relay 版本错误")); return
            }
            guard header[1] == 0x00 else {
                completion(DialerError.rejected("gost-relay 状态 0x\(String(format: "%02x", header[1]))"))
                return
            }
            let len = Int(header[2]) << 8 | Int(header[3])
            if len == 0 { completion(nil); return }
            readExactly(stream, count: len) { _ in completion(nil) }
        }
    }

    private static func readExactly(_ stream: ProxyStream, count: Int,
                                    completion: @escaping (Data?) -> Void) {
        stream.receive(maximumLength: count) { data, _, error in
            guard error == nil, let data, data.count == count else {
                completion(nil); return
            }
            completion(data)
        }
    }
}

/// Surge 式 `underlying-proxy` 的第一层实现。
///
/// 当前代理先通过底层代理连到自己的服务器，再在自己的流上执行协议握手。
/// 目前 HTTP/HTTPS/SOCKS5 实现了 connectOver；其他协议会在 connectOver
/// 默认实现里明确失败，不会静默直连。
final class ChainedProxyDialer: ProxyDialer, @unchecked Sendable {
    static var types: [String] { [] }
    static func supports(config: [String: String],
                         maps: [String: [String: String]]) -> Bool { true }

    private let inner: ProxyDialer
    private let underlying: String
    private let name: String

    init(inner: ProxyDialer, underlying: String, name: String) {
        self.inner = inner
        self.underlying = underlying
        self.name = name
    }

    /// ProxyDialer 协议要求；ChainedProxyDialer 只能通过上面的 init 构造。
    required init(name: String, config: [String: String],
                  maps: [String: [String: String]]) {
        fatalError("ChainedProxyDialer is constructed via init(inner:underlying:name:)")
    }

    var upstreamServer: (host: String, port: UInt16)? { inner.upstreamServer }

    func connectTimed(host: String, port: UInt16, queue: DispatchQueue,
                      timing: @escaping @Sendable (Int) -> Void,
                      completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        let started = Date()
        connect(host: host, port: port, queue: queue) { result in
            if case .success = result {
                timing(Int(Date().timeIntervalSince(started) * 1000))
            }
            completion(result)
        }
    }

    func connect(host: String, port: UInt16,
                 queue: DispatchQueue,
                 completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        guard underlying.lowercased() != name.lowercased() else {
            completion(.failure(DialerError.badConfig("underlying-proxy 不能指向自己")))
            return
        }
        guard let server = inner.upstreamServer else {
            completion(.failure(DialerError.badConfig("节点缺少 server/port")))
            return
        }
        guard let under = DialerRegistry.shared.dialer(for: underlying) else {
            completion(.failure(DialerError.badConfig("underlying-proxy「\(underlying)」没有可用的代理实现")))
            return
        }
        Diag.log("proxy", "链式拨号 \(name) 经 \(underlying) 到 \(server.host):\(server.port)")
        under.connect(host: server.host, port: server.port, queue: queue) { result in
            switch result {
            case .failure(let e):
                completion(.failure(e))
            case .success(let base):
                self.inner.connectOver(base: base, host: host, port: port,
                                       queue: queue) { over in
                    switch over {
                    case .failure(let e):
                        base.cancel()
                        completion(.failure(e))
                    case .success(let stream):
                        completion(.success(stream))
                    }
                }
            }
        }
    }
}

/// 在任意 ProxyStream 上读固定长度/读到 marker 的辅助函数。
/// 链式拨号不能在已有流上重新建 NWConnection，所以 HTTP/SOCKS 的握手
/// 需要改成基于 ProxyStream 的通用读写。
enum ProxyStreamIO {
    static func readExactly(_ stream: ProxyStream, _ count: Int,
                            completion: @escaping (Result<Data, Error>) -> Void) {
        var buf = Data()
        func loop() {
            if buf.count >= count {
                completion(.success(Data(buf.prefix(count))))
                return
            }
            stream.receive(maximumLength: count - buf.count) { data, _, err in
                if let err { completion(.failure(err)); return }
                if let data { buf.append(data) }
                if buf.count >= count {
                    completion(.success(Data(buf.prefix(count))))
                } else {
                    loop()
                }
            }
        }
        loop()
    }

    static func readUntil(_ stream: ProxyStream, marker: Data, limit: Int,
                          completion: @escaping (Result<Data, Error>) -> Void) {
        var buf = Data()
        func loop() {
            if let r = buf.range(of: marker) {
                completion(.success(Data(buf[..<r.upperBound])))
                return
            }
            if buf.count > limit {
                completion(.failure(DialerError.transport("响应头超过限制")))
                return
            }
            stream.receive(maximumLength: 16 * 1024) { data, _, err in
                if let err { completion(.failure(err)); return }
                if let data { buf.append(data) }
                loop()
            }
        }
        loop()
    }
}
