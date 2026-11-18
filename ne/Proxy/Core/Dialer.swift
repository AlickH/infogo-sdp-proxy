import Foundation
import Network

/// 原生代理拨号器。
///
/// 原生实现注册表。没有 mihomo/Go 回退：不支持的类型或变体在注册阶段
/// 明确失败，不会在运行期静默换协议。每个协议一个文件。
///
/// **为什么是 NWConnection 而不是裸 socket**：TLS 类的协议（trojan/anytls）
/// 必须用系统的 TLS 实现，而 `Network.framework` 的 TLS 只能挂在 NWConnection 上。
/// 纯 TCP 的协议（socks5/http）用它也没有额外成本。
protocol ProxyDialer: AnyObject {
    /// 该实现负责的 Clash 类型名（小写）
    static var types: [String] { get }

    /// 原生实现是否覆盖这个节点的配置。
    ///
    /// 返回 false 表示该变体没有原生实现，节点注册会明确失败；
    /// 不再有 Go 回退。
    /// maps 放嵌套选项（reality-opts / ws-opts / grpc-opts）。
    static func supports(config: [String: String],
                         maps: [String: [String: String]]) -> Bool

    init(name: String, config: [String: String], maps: [String: [String: String]])

    /// 通过代理连接到 host:port。回调在传入的 queue 上。
    ///
    /// host 优先传域名而不是 IP：交给代理去解析，才能拿到就近节点，
    /// 也让代理端能按域名做策略。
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

    /// 该实例是否实现了真正的 `connectOver`（能叠在已有代理流上完成握手）。
    ///
    /// 注册阶段据此拒绝「配了 `dialer-proxy`/`underlying-proxy`、协议却不会在
    /// 流上建链」的节点。不能靠「实际上有没有覆盖 connectOver」判断：
    /// 协议扩展里总有一个默认实现，只是它明确报错；注册时拦下才能让错误
    /// 在配置加载阶段暴露，而不是等第一条连接时才失败。
    var supportsChaining: Bool { get }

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

    /// 默认不支持链式；实现 connectOver 的协议在自己的文件里覆盖成 true。
    var supportsChaining: Bool { false }

    func connectOver(base: ProxyStream, host: String, port: UInt16,
                     queue: DispatchQueue,
                     completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        base.cancel()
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


/// 策略名解析的结论。
///
/// `dialer-proxy` 的值按 mihomo 语义可以是具体节点，也可以是策略组名；
/// 组只能在**连接时**展开成当时选中的成员（组的选择会随延迟/用户操作变化，
/// 注册时展开就会用旧选择）。所以这项解析交给注入的 resolver，
/// 而不是在 DialerRegistry 里猜。
enum ChainPolicy: Equatable, Sendable {
    /// 具体节点（registry 里有原生拨号器的策略名）。
    case node(String)
    /// 名字根本不存在：配置错误（必须明确报错，不能直连）。
    case unknown
    /// 组存在，但当前没有任何可用成员。
    case groupUnavailable
    /// 指向 DIRECT / REJECT / L3 隧道引擎等「不是流式代理」的东西。
    case notProxy
}

/// 一次链式拨号途中已经走过的策略名（统一小写做环路比较）。
///
/// dialer-proxy 成环（A→B→A）如果不拦，会无限递归直到栈溢出，表现为 NE
/// 进程直接消失。这里用「访问集合 + 深度上限」双保险：成环时给出完整路径，
/// 过深时明确报错，都不静默直连。
struct ChainHop: Sendable {
    /// 允许的最大前置层数。真实订阅里两三层足够；超过这个数一定配错了。
    static let maxDepth = 8

    private(set) var visited: [String] = []

    func contains(_ policy: String) -> Bool {
        visited.contains(policy.lowercased())
    }

    /// 追加一个策略名；返回 nil 表示超过深度上限。
    func appending(_ policy: String) -> ChainHop? {
        guard visited.count < Self.maxDepth else { return nil }
        var next = self
        next.visited.append(policy.lowercased())
        return next
    }

    /// 供错误信息展示的链路文本。
    var path: String { visited.joined(separator: " → ") }
}

/// 能把自己串进 dialer-proxy 链的拨号器（目前只有 ChainedProxyDialer）。
///
/// `hop` 沿链传递，用于环路/深度检测；普通协议的 `connect` 没有这个参数，
/// 因为它们不会再往下递归。
protocol ChainableDialer: ProxyDialer {
    func connect(host: String, port: UInt16, queue: DispatchQueue,
                 hop: ChainHop,
                 completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void)
}

/// 走完整前置链测一次「到达本节点服务器」的耗时。
///
/// 测速必须走链：直连测的是本机到落地服务器的 TCP 往返，而链式节点的真实
/// 路径是「本机 → 前置 → 落地服务器」，直连测出来的数字和实际体验无关，
/// 还会被当成节点健康证据（url-test 选到一个「直连可达、链不通」的节点）。
protocol ChainProbeDialer: ProxyDialer {
    func probeChain(timeout: TimeInterval,
                    completion: @escaping @Sendable (Double?) -> Void)
}

/// 策略名 → 原生拨号器。
final class DialerRegistry: @unchecked Sendable {
    static let shared = DialerRegistry()

    private let lock = NSLock()
    private var dialers: [String: ProxyDialer] = [:]
    /// 策略 → 节点服务器地址与类型，供测速直接握手用。
    private var servers: [String: (host: String, port: UInt16, type: String)] = [:]
    /// 策略名（含策略组名）→ 具体节点的解析器，由 MergedProvider 注入。
    ///
    /// 组的选择随延迟/用户手动选择变化，只能在连接时解析；注册阶段展开会用
    /// 旧选择。没有注入时（ProxyProbe / 自检）只认具体节点名。
    private var policyResolver: (@Sendable (String) -> ChainPolicy)?
    /// 每个策略最近一次注册被拒的明确原因（供自检/诊断读取）。
    ///
    /// `register` 只返回 Bool，调用方（StreamProxyEngine）的日志只说
    /// 「无原生实现」，看不出是缺协议还是链式配置非法。这里留一份原文。
    private var rejections: [String: String] = [:]
    /// 其中属于「链式配置非法」的部分：MergedProvider 在启动时据此 fail-fast。
    ///
    /// 链式配置写错却静默跳过该节点，其余节点继续跑，用户会以为前置生效了；
    /// 必须让整条隧道启动失败并给出原因（mihomo 也是加载期报错）。
    private var chainRejections: [String: String] = [:]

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
        TrustTunnelDialer.self,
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
        guard let impl = Self.byType[type.lowercased()] else {
            return reject(policy, "type \(type) 没有原生实现")
        }
        // 类型本身也是实现需要的输入（http / https、socks5 / socks5-tls 是
        // 同一份实现的两个变体）。字段里没有 type，这里补进去。
        var cfg = config
        cfg["type"] = type.lowercased()
        guard impl.supports(config: cfg, maps: maps) else {
            return reject(policy, "type \(type) 的该变体没有原生实现")
        }
        let base = impl.init(name: policy, config: cfg, maps: maps)
        var d: ProxyDialer = base

        // 前置代理：mihomo 的 `dialer-proxy` 优先，Surge 的 `underlying-proxy`
        // 作为等价写法保留。两者同时出现时只保留 dialer-proxy——mihomo 语义
        // 里没有 underlying-proxy，双跳叠加没有可依据的标准行为，取一条明确的
        // 链比让用户猜「到底走了几层」好。
        let dialerProxy = (cfg["dialer-proxy"] ?? "").trimmingCharacters(in: .whitespaces)
        let underlyingProxy = (cfg["underlying-proxy"] ?? "").trimmingCharacters(in: .whitespaces)
        let chainSource: String
        let chainTarget: String
        if !dialerProxy.isEmpty {
            chainSource = "dialer-proxy"
            chainTarget = dialerProxy
            if !underlyingProxy.isEmpty {
                Diag.log("proxy", "策略「\(policy)」同时配置了 dialer-proxy 与 underlying-proxy，按 mihomo 语义取 dialer-proxy=\(dialerProxy)")
            }
        } else if !underlyingProxy.isEmpty {
            chainSource = "underlying-proxy"
            chainTarget = underlyingProxy
        } else {
            chainSource = ""
            chainTarget = ""
        }
        if !chainTarget.isEmpty {
            if chainTarget.caseInsensitiveCompare(policy) == .orderedSame {
                return reject(policy, "\(chainSource) 不能指向自己（\(chainTarget)）",
                              chain: true)
            }
            guard base.supportsChaining, base.upstreamServer != nil else {
                // 静默忽略等于悄悄直连：用户以为走了前置，实际暴露本机 IP。
                return reject(policy, "配置了 \(chainSource)=\(chainTarget)，但 type \(type) 没有链式（connectOver）实现",
                              chain: true)
            }
            d = ChainedProxyDialer(inner: base, target: chainTarget,
                                   name: policy, source: chainSource)
        }
        if let host = cfg["server"] ?? cfg["endpoint"] ?? cfg["host"], !host.isEmpty,
           let port = UInt16(cfg["port"] ?? "") {
            servers[policy] = (host, port, type.lowercased())
        }
        lock.lock()
        dialers[policy] = d
        rejections.removeValue(forKey: policy)
        chainRejections.removeValue(forKey: policy)
        lock.unlock()
        return true
    }

    /// 记录并返回注册失败（调用方只看 Bool，原文留在 rejections 里）。
    private func reject(_ policy: String, _ reason: String,
                        chain: Bool = false) -> Bool {
        lock.lock()
        rejections[policy] = reason
        if chain { chainRejections[policy] = reason }
        lock.unlock()
        Diag.log("proxy", "拒绝注册策略「\(policy)」：\(reason)")
        return false
    }

    /// 启动期链式配置校验用：被拒绝的链式配置（策略 → 原因）。
    func chainRejectionsSnapshot() -> [String: String] {
        lock.lock(); defer { lock.unlock() }
        return chainRejections
    }

    /// 某策略最近一次注册被拒的原因；没有则为 nil。
    func registrationError(for policy: String) -> String? {
        lock.lock(); defer { lock.unlock() }
        return rejections[policy]
    }

    /// 注入「策略名/组名 → 具体节点」的解析器（MergedProvider 调用）。
    func setPolicyResolver(_ resolver: (@Sendable (String) -> ChainPolicy)?) {
        lock.lock(); policyResolver = resolver; lock.unlock()
    }

    /// 解析 dialer-proxy 的前置目标。
    ///
    /// 先按具体节点名匹配（大小写不敏感，与规则里策略名的匹配口径一致），
    /// 匹配不到再交给注入的 resolver 展开组名。解析结果必须是已注册的
    /// 原生拨号器，否则明确报错——不能返回 nil 让上层静默直连。
    func resolveChainTarget(_ raw: String)
        -> Result<(policy: String, dialer: ProxyDialer), Error> {
        let name = raw.trimmingCharacters(in: .whitespaces)
        guard !name.isEmpty else {
            return .failure(DialerError.badConfig("前置代理名为空"))
        }
        lock.lock()
        var matched: (String, ProxyDialer)?
        for (key, value) in dialers where key == name {
            matched = (key, value); break
        }
        if matched == nil {
            for (key, value) in dialers where key.caseInsensitiveCompare(name) == .orderedSame {
                matched = (key, value); break
            }
        }
        let resolver = policyResolver
        lock.unlock()
        if let matched {
            return .success((matched.0, matched.1))
        }
        guard let resolver else {
            return .failure(DialerError.badConfig(
                "前置代理「\(name)」不存在（没有该策略，或它不是流式代理）"))
        }
        switch resolver(name) {
        case .node(let leaf):
            guard let dialer = dialer(matching: leaf) else {
                return .failure(DialerError.badConfig(
                    "前置策略「\(name)」选中的节点「\(leaf)」没有原生拨号实现"))
            }
            return .success((dialer.0, dialer.1))
        case .unknown:
            return .failure(DialerError.badConfig(
                "前置代理「\(name)」不存在（没有该策略，或它不是流式代理）"))
        case .groupUnavailable:
            return .failure(DialerError.badConfig("前置策略组「\(name)」当前没有可用成员"))
        case .notProxy:
            return .failure(DialerError.badConfig("前置代理「\(name)」不是可拨号的代理节点或组"))
        }
    }

    /// 大小写不敏感的具体策略查找（返回规范名与拨号器）。
    private func dialer(matching policy: String) -> (String, ProxyDialer)? {
        lock.lock(); defer { lock.unlock() }
        if let d = dialers[policy] { return (policy, d) }
        for (key, value) in dialers where key.caseInsensitiveCompare(policy) == .orderedSame {
            return (key, value)
        }
        return nil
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
        lock.lock()
        dialers.removeValue(forKey: policy)
        rejections.removeValue(forKey: policy)
        chainRejections.removeValue(forKey: policy)
        lock.unlock()
    }

    /// 用原生拨号器测一次「连到 target」的耗时；没有该策略返回 false。
    /// 5 秒超时，超时/失败回调 nil。
    @discardableResult
    func probe(policy: String, host: String, port: UInt16,
               timeout: TimeInterval = 5,
               completion: @escaping @Sendable (Double?) -> Void) -> Bool {
        guard let dialer = dialer(for: policy) else { return false }
        // 链式节点必须沿前置链测到自己的服务器；直连测的是本机到落地服务器的
        // TCP 往返，和真实数据路径无关（url-test 会据此选到链其实不通的节点）。
        if let chained = dialer as? ChainProbeDialer {
            chained.probeChain(timeout: timeout, completion: completion)
            return true
        }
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
        lock.lock()
        dialers.removeAll()
        servers.removeAll()
        rejections.removeAll()
        chainRejections.removeAll()
        lock.unlock()
    }
}

/// gost relay（mihomo `transport/gost/relay.go` 的 Swift 实现）。
///
/// 这是一个「outbound」而不是本地多级链：先连 relay 服务端，再发送
/// gost relay 帧告诉服务端最终目标。TLS/mux 变体先不接，`supports`
/// 返回 false 表示不支持该变体，节点会明确注册失败。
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
    private let tlsEnabled: Bool
    private let muxEnabled: Bool

    init(name: String, config: [String: String], maps: [String: [String: String]]) {
        self.name = name
        self.server = config["server"] ?? ""
        self.port = UInt16(config["port"] ?? "") ?? 0
        self.username = config["username"] ?? ""
        self.password = config["password"] ?? ""
        self.forward = config.bool("forward")
        self.tlsEnabled = config.bool("tls")
        self.muxEnabled = config.bool("mux")
        Diag.log("gost", "init \(name) server=\(self.server) port=\(self.port) rawPort=\(config["port"] ?? "nil")")
    }

    var upstreamServer: (host: String, port: UInt16)? { (server, port) }
    /// relay 服务端的 TLS / mux 变体在 supports() 里已拒绝；剩下的纯 relay
    /// 就是「在字节流上发一段请求」，可以叠在已有流上。
    var supportsChaining: Bool { !tlsEnabled && !muxEnabled }

    /// 在已有代理流上发 gost relay 请求（链式拨号）。
    func connectOver(base: ProxyStream, host: String, port targetPort: UInt16,
                     queue: DispatchQueue,
                     completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        guard supportsChaining else {
            base.cancel()
            completion(.failure(DialerError.badConfig(
                "gost-relay 的 tls/mux 变体不支持链式拨号")))
            return
        }
        let target = forward ? "" : "\(host):\(targetPort)"
        guard let request = Self.relayRequest(target: target,
                                              username: username,
                                              password: password) else {
            base.cancel()
            completion(.failure(DialerError.badConfig("gost-relay 目标地址无效")))
            return
        }
        base.send(request) { error in
            if let error {
                base.cancel()
                completion(.failure(error))
                return
            }
            Self.readRelayResponse(base, queue: queue) { error in
                if let error {
                    base.cancel()
                    completion(.failure(error))
                } else {
                    completion(.success(base))
                }
            }
        }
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

/// 链式拨号：先通过前置代理到达本节点的服务器，再在本协议流上握手。
///
/// 信号来源有两个（语义等价，都是「拨这个节点的服务器地址时走前置」）：
/// - mihomo `dialer-proxy`：优先级更高，值可以是节点名，也可以是策略组名
///   （组在连接时展开成当前选中的成员）；
/// - Surge `underlying-proxy`：本项目原有写法，只按策略名解析（组名同样会
///   经 resolver 展开，与 dialer-proxy 共用一套解析）。
///
/// 多级链（A 的前置是 B，B 的前置是 C）通过 `ChainableDialer.connect(hop:)`
/// 递归：hop 记录已经走过的策略名，重复即环路，超过 `ChainHop.maxDepth` 即
/// 过深，两者都明确报 badConfig。链路解析失败/没有原生实现同样明确失败，
/// 绝不落回直连。
final class ChainedProxyDialer: ProxyDialer, ChainableDialer, ChainProbeDialer,
                                @unchecked Sendable {
    static var types: [String] { [] }
    static func supports(config: [String: String],
                         maps: [String: [String: String]]) -> Bool { true }

    private let inner: ProxyDialer
    /// 前置策略名（未解析：可能是节点，也可能是组）。
    private let target: String
    private let name: String
    /// "dialer-proxy" / "underlying-proxy"，只用于错误信息和日志。
    private let source: String

    init(inner: ProxyDialer, target: String, name: String, source: String) {
        self.inner = inner
        self.target = target
        self.name = name
        self.source = source
    }

    /// ProxyDialer 协议要求；ChainedProxyDialer 只能通过上面的 init 构造。
    required init(name: String, config: [String: String],
                  maps: [String: [String: String]]) {
        fatalError("ChainedProxyDialer is constructed via init(inner:target:name:source:)")
    }

    var upstreamServer: (host: String, port: UInt16)? { inner.upstreamServer }
    /// 本身还是会话层的协议拨号器，链式节点也可以再作为别人的前置。
    var supportsChaining: Bool { inner.supportsChaining }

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
        connect(host: host, port: port, queue: queue,
                hop: ChainHop(), completion: completion)
    }

    func connect(host: String, port: UInt16, queue: DispatchQueue,
                 hop: ChainHop,
                 completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        openBaseToServer(queue: queue, hop: hop) { [weak self] result in
            guard let self else {
                if case .success(let stream) = result { stream.cancel() }
                completion(.failure(DialerError.transport("链式拨号器已释放")))
                return
            }
            switch result {
            case .failure(let error):
                completion(.failure(error))
            case .success(let base):
                // 前置流已经到本节点服务器，剩下的就是本协议自己的握手。
                self.inner.connectOver(base: base, host: host, port: port,
                                       queue: queue) { over in
                    switch over {
                    case .failure(let error):
                        base.cancel()
                        completion(.failure(error))
                    case .success(let stream):
                        completion(.success(stream))
                    }
                }
            }
        }
    }

    /// 作为别人的前置被使用时，base 已经到达本节点服务器：直接做本协议握手。
    /// 自己的前置链只影响「怎么到达本节点服务器」，与上层无关。
    func connectOver(base: ProxyStream, host: String, port: UInt16,
                     queue: DispatchQueue,
                     completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        guard inner.supportsChaining else {
            base.cancel()
            completion(.failure(DialerError.badConfig(
                "\(source) 链式拨号：type 没有 connectOver 实现")))
            return
        }
        inner.connectOver(base: base, host: host, port: port,
                          queue: queue, completion: completion)
    }

    /// 通过前置链连到**本节点自己的服务器**，返回还没做本协议握手的流。
    private func openBaseToServer(
        queue: DispatchQueue, hop: ChainHop,
        completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        guard let server = inner.upstreamServer else {
            completion(.failure(DialerError.badConfig(
                "\(source) 链式拨号失败：节点缺少 server/port")))
            return
        }
        guard let nextHop = hop.appending(name) else {
            completion(.failure(DialerError.badConfig(
                "\(source) 链路过深（超过 \(ChainHop.maxDepth) 层）：\(hop.path)")))
            return
        }
        switch DialerRegistry.shared.resolveChainTarget(target) {
        case .failure(let error):
            completion(.failure(error))
        case .success(let resolved):
            guard !nextHop.contains(resolved.policy) else {
                completion(.failure(DialerError.badConfig(
                    "\(source) 检测到环路：\(nextHop.path) → \(resolved.policy)")))
                return
            }
            Diag.log("proxy", "链式拨号 \(name) 经 \(resolved.policy) 到 \(server.host):\(server.port)（\(source)）")
            let done: @Sendable (Result<ProxyStream, Error>) -> Void = completion
            if let chained = resolved.dialer as? ChainableDialer {
                chained.connect(host: server.host, port: server.port,
                                queue: queue, hop: nextHop, completion: done)
            } else {
                resolved.dialer.connect(host: server.host, port: server.port,
                                        queue: queue, completion: done)
            }
        }
    }

    func probeChain(timeout: TimeInterval,
                    completion: @escaping @Sendable (Double?) -> Void) {
        let once = OnceFlag()
        let queue = DispatchQueue(label: "com.alick.sdp.chain.probe")
        queue.asyncAfter(deadline: .now() + timeout) {
            if once.fire() { completion(nil) }
        }
        let started = DispatchTime.now()
        openBaseToServer(queue: queue, hop: ChainHop()) { result in
            switch result {
            case .success(let stream):
                stream.cancel()
                guard once.fire() else { return }
                let ns = DispatchTime.now().uptimeNanoseconds - started.uptimeNanoseconds
                completion(Double(ns) / 1_000_000)
            case .failure(let error):
                Diag.log("proxy", "\(self.name) 链式探测失败：\(error.localizedDescription)")
                guard once.fire() else { return }
                completion(nil)
            }
        }
    }

    /// UDP 的链式转发没有实现：前置流是 TCP，而 QUIC/UDP 协议的数据面
    /// 无法塞进它。明确丢弃（日志可查），不回退直连。
    func udpTransport(host: String, port: UInt16,
                      queue: DispatchQueue) -> UDPFlowTransport? {
        Diag.log("proxy", "\(name) 的 UDP 不能链式转发（\(source)=\(target)），丢弃该 flow 而不是直连")
        return nil
    }
}
