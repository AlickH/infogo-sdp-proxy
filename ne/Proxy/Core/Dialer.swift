import Foundation
import FlameShared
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

    /// 可选：在一条已经到达本节点服务器的前置流上建立 UDP transport
    /// （链式 UDP）。默认没有；实现它的协议负责在 base 上完成本协议握手。
    func udpTransportOver(base: ProxyStream, host: String, port: UInt16,
                          queue: DispatchQueue) -> UDPFlowTransport?

    /// 该拨号器产出的 `udpTransport` 是否支持 Endpoint-Independent Mapping（逐包寻址）。
    /// 必须声明为协议要求以确保 existential 派发到具体实现。
    var supportsEndpointIndependentUDP: Bool { get }

    /// 网络切换或系统休眠/唤醒时关闭内部持有的复用会话/连接池，避免后续请求复用半死连接。
    func resetPooledConnections()

    /// 供诊断日志与协议错误聚合统计使用的协议标识（如 `vless`、`hy2`、`ss`）。
    var protocolLabel: String { get }
}

extension ProxyDialer {
    static func supports(config: [String: String],
                          maps: [String: [String: String]]) -> Bool { true }

    func udpTransport(host: String, port: UInt16,
                      queue: DispatchQueue) -> UDPFlowTransport? { nil }

    func udpTransportOver(base: ProxyStream, host: String, port: UInt16,
                          queue: DispatchQueue) -> UDPFlowTransport? { nil }

    var supportsEndpointIndependentUDP: Bool { false }

    func resetPooledConnections() {}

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

    var protocolLabel: String {
        Self.types.first ?? String(describing: Self.self).lowercased()
    }
}

extension ProxyDialer {
    /// 拒绝「会影响握手安全语义、但本协议没有实现」的 TLS 修饰器。
    ///
    /// `client-fingerprint`（uTLS）与 `fingerprint`（证书 pinning）都不是
    /// 可以忽略的选项：前者让用户以为指纹生效，后者是安全承诺（以为锁定了
    /// 服务端证书，实际没有）。QUIC 系协议没有对应实现，必须注册期失败，
    /// 不能静默忽略。
    static func unsupportedTLSModifier(_ config: [String: String],
                                       type: String) -> String? {
        for key in ["client-fingerprint", "fingerprint"] {
            let value = (config[key] ?? "").trimmingCharacters(in: .whitespaces)
            guard !value.isEmpty else { continue }
            return "\(type) 尚未实现 \(key)（不能静默忽略）"
        }
        return nil
    }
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
    /// 由 `registerCustom` 注册的四层隧道流式拨号器集合（WG/Tailnet/EasyTier 等），
    /// 避免被流式上游热更新（`StreamProxyEngine.syncUpstreams` → `unregister`）误删。
    private var customPolicies: Set<String> = []
    /// 策略 → 节点服务器地址、类型与是否纯 UDP 传输，供测速直接握手用。
    private var servers: [String: (host: String, port: UInt16, type: String, udpOnly: Bool)] = [:]
    /// 策略 → 协议类型（小写）。独立于 `servers` 维护，确保无显式 server/port 的节点（如 SDP）也能查询类型。
    private var policyTypes: [String: String] = [:]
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

    /// 已注册的实现（只读元类型表）。新增协议在这里补一行。
    private nonisolated(unsafe) static let implementations: [ProxyDialer.Type] = [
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

    private nonisolated(unsafe) static let byType: [String: ProxyDialer.Type] = {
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
        let lowerType = type.lowercased()
        let isUDPOnly: Bool = {
            if ["hysteria", "hysteria2", "hy2", "tuic", "shadowquic", "masque"].contains(lowerType) {
                return true
            }
            if lowerType == "trusttunnel", cfg.bool("quic") { return true }
            if lowerType == "mieru", (cfg["transport"] ?? "").lowercased() == "udp" { return true }
            let net = (cfg["network"] ?? "").lowercased()
            if net == "mkcp" || net == "kcp" { return true }
            if (cfg["plugin"] ?? "").lowercased() == "kcptun" { return true }
            return false
        }()
        let serverInfo: (host: String, port: UInt16, type: String, udpOnly: Bool)?
        if let host = cfg["server"] ?? cfg["endpoint"] ?? cfg["host"], !host.isEmpty,
           let port = UInt16(cfg["port"] ?? "") {
            serverInfo = (host, port, lowerType, isUDPOnly)
        } else {
            serverInfo = nil
        }
        lock.lock()
        if let serverInfo {
            servers[policy] = serverInfo
        } else {
            servers.removeValue(forKey: policy)
        }
        dialers[policy] = d
        policyTypes[policy] = lowerType
        customPolicies.remove(policy)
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
    /// 注册一个「不是按类型创建」的拨号器（例如 WG 的共享 netstack）。
    ///
    /// 它同时参与 LocalProxyServer/MITM 的策略解析和 dialer-proxy 链；
    /// TUN 路径仍由 `MergedProvider` 的 Outbound 决定，互不影响。
    func registerCustom(policy: String, dialer: ProxyDialer) {
        lock.lock()
        dialers[policy] = dialer
        policyTypes.removeValue(forKey: policy)
        customPolicies.insert(policy)
        lock.unlock()
        Diag.log("proxy", "注册隧道流式拨号器「\(policy)」")
    }

    func unregisterCustom(policy: String) {
        lock.lock()
        customPolicies.remove(policy)
        dialers.removeValue(forKey: policy)
        policyTypes.removeValue(forKey: policy)
        lock.unlock()
    }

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
        if let t = policyTypes[policy] { return t }
        if let t = servers[policy]?.type { return t }
        for (key, value) in policyTypes where key.caseInsensitiveCompare(policy) == .orderedSame {
            return value
        }
        return ""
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
    /// 不删除 `registerCustom` 注册的四层隧道拨号器，由 `unregisterCustom` 单独管理。
    func unregister(policy: String) {
        lock.lock()
        if !customPolicies.contains(policy) {
            dialers.removeValue(forKey: policy)
            policyTypes.removeValue(forKey: policy)
        }
        servers.removeValue(forKey: policy)
        rejections.removeValue(forKey: policy)
        chainRejections.removeValue(forKey: policy)
        lock.unlock()
    }

    /// 复位所有已注册拨号器的连接池（网络切换 / 休眠唤醒时调用）。
    func resetAllPooledConnections() {
        lock.lock()
        let snapshot = Array(dialers.values)
        lock.unlock()
        for d in snapshot {
            d.resetPooledConnections()
        }
    }

    private var unifiedDelayEnabled: Bool = true

    func setUnifiedDelay(_ enabled: Bool) {
        lock.lock()
        unifiedDelayEnabled = enabled
        lock.unlock()
    }

    /// 校验 HTTP 状态码是否满足 expected-status（支持 `204`、`200/302`、`200-299`）。
    static func matchesExpectedStatus(_ code: Int, spec: String) -> Bool {
        let trimmed = spec.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return true }
        for part in trimmed.split(separator: "/") {
            let item = part.trimmingCharacters(in: .whitespaces)
            if item.contains("-") {
                let bounds = item.split(separator: "-", maxSplits: 1)
                if bounds.count == 2,
                   let lo = Int(bounds[0].trimmingCharacters(in: .whitespaces)),
                   let hi = Int(bounds[1].trimmingCharacters(in: .whitespaces)),
                   code >= lo && code <= hi {
                    return true
                }
            } else if let exact = Int(item), code == exact {
                return true
            }
        }
        return false
    }

    /// 探测目标：完整保留配置 URL 的 scheme/host/port/path/query。
    struct ProbeTarget: Sendable {
        var host: String
        var port: UInt16
        var path: String = "/"
        var useTLS: Bool = false

        /// 从配置 URL 解析；scheme 非 http/https、无 host 或端口越界时返回 nil。
        static func fromURL(_ url: URL) -> ProbeTarget? {
            guard let host = url.host, !host.isEmpty,
                  let scheme = url.scheme?.lowercased(),
                  scheme == "http" || scheme == "https" else { return nil }
            let useTLS = scheme == "https"
            let portValue = url.port ?? (useTLS ? 443 : 80)
            guard (1...65535).contains(portValue) else { return nil }
            let components = URLComponents(url: url, resolvingAgainstBaseURL: false)
            var path = components?.percentEncodedPath ?? url.path
            if path.isEmpty { path = "/" }
            if let query = components?.percentEncodedQuery, !query.isEmpty {
                path += "?\(query)"
            }
            return ProbeTarget(host: host, port: UInt16(portValue), path: path, useTLS: useTLS)
        }

        static func fromURLString(_ string: String) -> ProbeTarget? {
            guard let url = URL(string: string) else { return nil }
            return fromURL(url)
        }

        static let defaultTarget = ProbeTarget(host: "www.gstatic.com", port: 80,
                                               path: "/generate_204", useTLS: false)
    }

    /// 用原生拨号器做真实端到端 HTTP 探测（HEAD 配置路径），验证代理协议握手与落地连通性。
    /// unified-delay 开启时与 Surge/mihomo 一致：同连接发两次 HEAD 只测第二轮、剥离握手差异；
    /// 第二轮失败或服务端不支持 keep-alive 时回退第一轮全程耗时（自拨号开始计）。
    /// 没有该策略返回 false；超时或未收到合法 HTTP 响应回调 nil。
    @discardableResult
    func probe(policy: String, target: ProbeTarget,
               timeout: TimeInterval = 5,
               expectedStatus: String = "",
               completion: @escaping @Sendable (Double?) -> Void) -> Bool {
        guard let dialer = dialer(for: policy) else { return false }
        // 统一经代理连目标发真实 HTTP 探针（含 HY2/TUIC 与链式节点）：
        // - 消除 HY2/TUIC 等 0-RTT 多路复用协议只测本地开流得到 0-1ms 假延迟；
        // - 消除 TCP 节点只测中转机裸握手、无法验证鉴权与落地连通性的问题。
        let probeHost = target.host.isEmpty ? "www.gstatic.com" : target.host
        let probePort: UInt16 = target.port == 0 ? 80 : target.port
        let reqPath = target.path.hasPrefix("/") ? target.path : "/" + target.path
        let hostHeader: String = {
            let h = probeHost.contains(":") ? "[\(probeHost)]" : probeHost
            let isDefaultPort = target.useTLS ? probePort == 443 : probePort == 80
            return isDefaultPort ? h : "\(h):\(probePort)"
        }()
        let requestData = Data("HEAD \(reqPath) HTTP/1.1\r\nHost: \(hostHeader)\r\n\r\n".utf8)
        let queue = DispatchQueue.global(qos: .userInitiated)
        let unifiedDelay: Bool = {
            lock.lock(); defer { lock.unlock() }
            return unifiedDelayEnabled
        }()

        let session = ProbeSession(
            requestData: requestData,
            expectedStatus: expectedStatus,
            unifiedDelay: unifiedDelay,
            completion: completion
        )
        session.startTimer(timeout: timeout, queue: queue)

        dialer.connect(host: probeHost, port: probePort, queue: queue) { result in
            switch result {
            case .failure:
                session.finish(nil)
            case .success(let stream):
                guard session.attach(stream) else { return }
                guard target.useTLS else {
                    session.runRound(stream: stream, startRef: session.connectStart,
                                     isSecondRound: false, firstRoundTotalMs: nil)
                    return
                }
                let elapsed = Double(DispatchTime.now().uptimeNanoseconds
                    - session.connectStart.uptimeNanoseconds) / 1_000_000_000
                TLSOverStream.connect(base: stream, serverName: probeHost,
                                      skipVerify: false, alpn: ["http/1.1"],
                                      queue: queue,
                                      timeout: max(0.5, timeout - elapsed)) { tlsResult in
                    switch tlsResult {
                    case .failure:
                        session.finish(nil)
                    case .success(let tlsStream):
                        // attach 已存储流：置顶为 TLS 流，超时取消时只取消这一层。
                        guard session.attach(tlsStream) else { return }
                        session.runRound(stream: tlsStream, startRef: session.connectStart,
                                         isSecondRound: false, firstRoundTotalMs: nil)
                    }
                }
            }
        }
        return true
    }

    /// 单次探测会话：两轮 HEAD 状态机。回调链单线推进（同时只有一个 receive 在途），终局由 `box` 一次性裁决。
    final class ProbeSession: @unchecked Sendable {
        private let lock = NSLock()
        private var done = false
        private var topStream: ProxyStream?
        private var timer: DispatchSourceTimer?
        let connectStart = DispatchTime.now()
        private let requestData: Data
        private let expectedStatus: String
        private let unifiedDelay: Bool
        private let completion: @Sendable (Double?) -> Void

        init(requestData: Data, expectedStatus: String, unifiedDelay: Bool,
             completion: @escaping @Sendable (Double?) -> Void) {
            self.requestData = requestData
            self.expectedStatus = expectedStatus
            self.unifiedDelay = unifiedDelay
            self.completion = completion
        }

        func startTimer(timeout: TimeInterval, queue: DispatchQueue) {
            let timer = DispatchSource.makeTimerSource(queue: queue)
            timer.schedule(deadline: .now() + timeout)
            timer.setEventHandler { self.finish(nil) }
            lock.lock()
            self.timer = timer
            lock.unlock()
            timer.resume()
        }

        /// 登记当前顶层流（明文流或 TLS 封装流）；已结束时取消传入流并返回 false。
        func attach(_ stream: ProxyStream) -> Bool {
            lock.lock()
            if done {
                lock.unlock()
                stream.cancel()
                return false
            }
            topStream = stream
            lock.unlock()
            return true
        }

        func finish(_ ms: Double?) {
            lock.lock()
            if done {
                lock.unlock()
                return
            }
            done = true
            let stream = topStream
            let timer = self.timer
            topStream = nil
            self.timer = nil
            lock.unlock()
            timer?.cancel()
            stream?.cancel()
            completion(ms)
        }

        private func millisecondsSince(_ start: DispatchTime) -> Double {
            max(1.0, Double(DispatchTime.now().uptimeNanoseconds - start.uptimeNanoseconds) / 1_000_000)
        }

        /// 累积读取直到响应头完整（HEAD 无 body，头结束即响应结束）；分片、EOF、上限均有兜底。
        private func readHeaders(stream: ProxyStream,
                                 done: @escaping @Sendable (Data?) -> Void) {
            final class Accumulator: @unchecked Sendable {
                var data = Data()
            }
            let acc = Accumulator()
            func step() {
                stream.receive(maximumLength: 1024) { chunk, isDone, err in
                    if let chunk { acc.data.append(chunk) }
                    let hasTerminator = acc.data.range(of: Data("\r\n\r\n".utf8)) != nil
                        || acc.data.range(of: Data("\n\n".utf8)) != nil
                    if hasTerminator || acc.data.count >= 16384 {
                        done(acc.data)
                        return
                    }
                    if err != nil || isDone {
                        done(acc.data.isEmpty ? nil : acc.data)
                        return
                    }
                    step()
                }
            }
            step()
        }

        func runRound(stream: ProxyStream, startRef: DispatchTime,
                      isSecondRound: Bool, firstRoundTotalMs: Double?) {
            stream.send(requestData) { sendErr in
                guard sendErr == nil else {
                    self.finish(isSecondRound ? firstRoundTotalMs : nil)
                    return
                }
                self.readHeaders(stream: stream) { headers in
                    guard let headers else {
                        self.finish(isSecondRound ? firstRoundTotalMs : nil)
                        return
                    }
                    let headerText = String(decoding: headers, as: UTF8.self)
                    guard headerText.hasPrefix("HTTP/") else {
                        self.finish(isSecondRound ? firstRoundTotalMs : nil)
                        return
                    }
                    if !self.expectedStatus.isEmpty {
                        let code = headerText.firstIndex(of: " ").flatMap {
                            Int(headerText[headerText.index(after: $0)...].prefix(3))
                        }
                        guard let code,
                              DialerRegistry.matchesExpectedStatus(code, spec: self.expectedStatus) else {
                            self.finish(nil)
                            return
                        }
                    }
                    let totalMs = self.millisecondsSince(self.connectStart)
                    guard self.unifiedDelay else {
                        self.finish(totalMs)
                        return
                    }
                    if !isSecondRound {
                        let lower = headerText.lowercased()
                        let serverWillClose = lower.contains("connection: close")
                            || (headerText.hasPrefix("HTTP/1.0")
                                && !lower.contains("connection: keep-alive"))
                        if serverWillClose {
                            self.finish(totalMs)
                            return
                        }
                        self.runRound(stream: stream, startRef: DispatchTime.now(),
                                      isSecondRound: true, firstRoundTotalMs: totalMs)
                        return
                    }
                    self.finish(self.millisecondsSince(startRef))
                }
            }
        }
    }

    /// 构造最小 RFC 1035 DNS A 查询报文，供 `proxy-test-udp` 节点 UDP 连通性探测使用。
    private static func buildDNSQuery(hostname: String, txID: UInt16) -> Data {
        var packet = Data()
        packet.reserveCapacity(64)
        packet.append(UInt8((txID >> 8) & 0xFF))
        packet.append(UInt8(txID & 0xFF))
        packet.append(contentsOf: [0x01, 0x00]) // RD=1
        packet.append(contentsOf: [0x00, 0x01]) // QDCOUNT=1
        packet.append(contentsOf: [0x00, 0x00, 0x00, 0x00, 0x00, 0x00]) // AN/NS/AR=0
        for label in hostname.split(separator: ".") {
            let bytes = Array(label.utf8)
            guard !bytes.isEmpty, bytes.count <= 63 else { continue }
            packet.append(UInt8(bytes.count))
            packet.append(contentsOf: bytes)
        }
        packet.append(0x00) // root
        packet.append(contentsOf: [0x00, 0x01]) // QTYPE=A
        packet.append(contentsOf: [0x00, 0x01]) // QCLASS=IN
        return packet
    }

    /// 通过节点 UDP 转发通道发送 DNS A 查询（`proxy-test-udp`：`hostname@ipv4`），
    /// 校验节点 UDP 转发可用性并返回往返延迟（ms）。
    @discardableResult
    func probeUDP(policy: String, hostname: String, serverIP: String,
                  timeout: TimeInterval = 5,
                  completion: @escaping @Sendable (Double?) -> Void) -> Bool {
        guard let dialer = dialer(for: policy) else { return false }
        let queue = DispatchQueue.global(qos: .userInitiated)
        guard let rawTransport = dialer.udpTransport(host: serverIP, port: 53, queue: queue) else {
            completion(nil)
            return true
        }
        nonisolated(unsafe) let transport = rawTransport
        let txID = UInt16.random(in: 1...UInt16.max)
        let query = Self.buildDNSQuery(hostname: hostname, txID: txID)

        final class UDPProbeBox: @unchecked Sendable {
            private let lock = NSLock()
            private var done = false
            func claim() -> Bool {
                lock.lock(); defer { lock.unlock() }
                if done { return false }
                done = true
                return true
            }
        }

        let box = UDPProbeBox()
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + max(0.5, timeout))
        timer.setEventHandler {
            guard box.claim() else { return }
            transport.close()
            completion(nil)
        }
        timer.resume()

        let start = DispatchTime.now()
        let finishWithPacket: @Sendable ((payload: Data, address: String)?) -> Void = { reply in
            guard let reply, reply.payload.count >= 12,
                  reply.payload[reply.payload.startIndex] == UInt8((txID >> 8) & 0xFF),
                  reply.payload[reply.payload.startIndex + 1] == UInt8(txID & 0xFF),
                  (reply.payload[reply.payload.startIndex + 2] & 0x80) != 0 else {
                guard box.claim() else { return }
                timer.cancel()
                transport.close()
                completion(nil)
                return
            }
            guard box.claim() else { return }
            timer.cancel()
            transport.close()
            let ns = DispatchTime.now().uptimeNanoseconds - start.uptimeNanoseconds
            completion(max(1.0, Double(ns) / 1_000_000))
        }

        let pushed = transport.startReceiving(on: queue) { reply in
            finishWithPacket(reply)
        }
        if let err = transport.send(query, host: serverIP, port: 53) {
            _ = err
            if box.claim() {
                timer.cancel()
                transport.close()
                completion(nil)
            }
            return true
        }
        if !pushed {
            queue.async {
                let reply = transport.receive()
                finishWithPacket(reply)
            }
        }
        return true
    }

    func removeAll() {
        lock.lock()
        dialers.removeAll()
        customPolicies.removeAll()
        servers.removeAll()
        rejections.removeAll()
        chainRejections.removeAll()
        lock.unlock()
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
    var supportsEndpointIndependentUDP: Bool { inner.supportsEndpointIndependentUDP }

    func resetPooledConnections() {
        inner.resetPooledConnections()
    }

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
        let queue = DispatchQueue(label: "com.alick.flame.chain.probe")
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

    /// 链式 UDP：前置流到本节点服务器后，由内层协议在 base 上建立
    /// UDP transport（目前 Trojan 的标准 TLS 路径支持）。内层不支持时
    /// 明确丢弃，不回退直连。
    func udpTransport(host: String, port: UInt16,
                      queue: DispatchQueue) -> UDPFlowTransport? {
        let sem = DispatchSemaphore(value: 0)
        final class Box: @unchecked Sendable { var transport: UDPFlowTransport? }
        let box = Box()
        openBaseToServer(queue: queue, hop: ChainHop()) { [weak self] result in
            guard let self else { sem.signal(); return }
            switch result {
            case .failure(let error):
                Diag.log("proxy", "\(self.name) 链式 UDP 到服务器失败：\(error.localizedDescription)")
                sem.signal()
            case .success(let base):
                if let transport = self.inner.udpTransportOver(
                    base: base, host: host, port: port, queue: queue) {
                    box.transport = transport
                } else {
                    Diag.log("proxy", "\(self.name) 的 UDP 不能链式转发"
                             + "（\(self.source)=\(self.target)），丢弃该 flow 而不是直连")
                    base.cancel()
                }
                sem.signal()
            }
        }
        _ = sem.wait(timeout: .now() + 10)
        return box.transport
    }
}
