import Foundation
import FlameShared
import Network
import NetworkExtension

extension MergedProvider {
    /// 按节点规格创建引擎。index 是该 kind 内的序号：
    /// 0 用默认句柄（与旧行为一致），之后每个各分配一个新句柄。
    func makeEngine(id: String, kind: String, index: Int,
                            fields: [String: String] = [:]) -> TunnelEngine? {
        switch kind {
        case "sdp":
            return nil   // SDP 走进程内 SDPDialer，不再是 hev/L3
        case "wg":
            let handle = index == 0 ? 0 : WGDeviceRegistry.shared.allocateHandle()
            return WGEngine(name: id, handle: handle)
        case "ts":
            let handle = index == 0 ? 0 : NativeTSRuntime.allocateHandle()
            return TSEngine(name: id, handle: handle, packetFlow: packetFlow)
        case "zt":
            // Go 桥是单例，与 TS 不同：只允许一个 ZeroTier 网络同时运行
            return index == 0 ? ZeroTierEngine(name: id) : nil
        case "et":
            return EasyTierEngine(name: id)
        case "openvpn":
            // 原生 L3 隧道（TLS 控制通道 + P_DATA_V2 数据通道）
            return OpenVPNEngine(name: id)
        case "masque":
            // 原生 CONNECT-IP（RFC 9484）L3 隧道；h3-l4proxy 不走这里。
            return MASQUEEngine(name: id)
        default:
            // 流式代理不使用这里——它们由**一个**共享引擎承载，
            // 见 streamEngine 与 registerStreamProxies。
            return nil
        }
    }

    /// 共享的流式代理引擎。
    ///
    /// hev 的 lwIP 每进程只能跑一个实例（第二个会在 netif_add 断言崩溃），
    /// 所以订阅里的上百个节点必须共用一个引擎，由随包下发的策略名区分
    /// 该用哪个上游。
    /// 把所有流式代理同步到共享引擎上。返回该引擎（没有可用流式代理时为 nil）。
    ///
    /// 冷启动和热更新都走这里：**引擎实例复用**，只同步上游集合。
    /// 以前热更新直接重建引擎集合、把 __stream__ 落下，swapEngines 就会
    /// 停止它；而 MergedProvider 仍持有同一个实例并继续解析出 .stream
    /// 出站，结果包进了已 stop 的引擎，被静默丢弃。
    static func quicBlockPolicies(profile: Profile) -> Set<String> {
        let onValues: Set<String> = ["true", "1", "yes", "on"]
        var out = Set<String>()
        for p in profile.proxies {
            let v = (p.fields["block-quic"] ?? "").trimmingCharacters(in: .whitespaces).lowercased()
            if onValues.contains(v) {
                out.insert(p.name)
            }
        }
        return out
    }

    static func udpDisabledPolicies(profile: Profile) -> Set<String> {
        let offValues: Set<String> = ["false", "0", "no", "off"]
        var out = Set<String>()
        for p in profile.proxies {
            let v = (p.fields["udp"] ?? "").trimmingCharacters(in: .whitespaces).lowercased()
            if offValues.contains(v) {
                out.insert(p.name)
            }
        }
        return out
    }

    func registerStreamProxies(profile: Profile,
                                       cfg: [String: Any]) -> StreamProxyEngine? {
        let streamNodes = profile.proxies.filter { Self.isStreamProxy($0) }
        // 四层隧道节点（WG/MASQUE 等）不经 DialerRegistry.register(type:)
        // 注册，而是以自定义拨号器接入同一个共享流式引擎；仅有此类节点
        // 时仍需创建引擎承载它们的连接终结与回包写回。
        let l4TunnelNodes = profile.proxies.filter { Self.isL4TunnelProxy($0) }
        guard !streamNodes.isEmpty || !l4TunnelNodes.isEmpty else {
            streamEngine = nil
            DialerRegistry.shared.setPolicyResolver(nil)
            return nil
        }

        // 名字必须不可能与配置里的策略名撞。之前叫 "proxy"，而机场订阅里
        // 常见的组名就是 PROXY——resolve 先按引擎名查，于是规则里的 PROXY
        // 组被解析成了这个引擎本身，组逻辑全被绕过。
        let engine = streamEngine ?? StreamProxyEngine(name: "__stream__")
        streamEngine = engine
        let surge = SurgeRuntimeConfig.resolve(cfg: cfg, profile: profile)
        engine.setUDPNotSupportedBehaviour(surge.udpPolicyNotSupportedBehaviour)
        engine.setQUICBlock(mode: surge.blockQUICMode, policies: Self.quicBlockPolicies(profile: profile))
        engine.setUDPDisabledPolicies(Self.udpDisabledPolicies(profile: profile))
        engine.setUDPTimeouts(UDPTimeoutConfig.parse(cfg["udpTimeouts"] as? [String: Any]))
        engine.clearProbeOverrides()
        engine.setDefaultProbeConfig(url: surge.proxyTestURL, timeout: surge.testTimeout, udpTarget: surge.proxyTestUDP)
        // 组级前置代理：组内所有流式成员都通过同一个前置代理。
        // 节点自己的配置优先；dialer-proxy（mihomo）与 underlying-proxy（Surge）
        // 在节点上同时出现时由 DialerRegistry 按 mihomo 语义取 dialer-proxy。
        let groupChains = Self.groupChainFields(profile: profile)
        let groupDialer = groupChains.dialer
        let groupUnderlying = groupChains.underlying
        var upstreams: [StreamProxyEngine.Upstream] = []
        var routes: [String] = []
        var excludeRoutes: [String] = []
        for proxy in streamNodes {
            var fields = proxy.fields
            let hasOwnChain = fields["dialer-proxy"]?.isEmpty == false
                || fields["underlying-proxy"]?.isEmpty == false
            if !hasOwnChain, let groupDialer = groupDialer[proxy.name] {
                fields["dialer-proxy"] = groupDialer
            }
            if !hasOwnChain, fields["dialer-proxy"]?.isEmpty != false,
               let groupUnderlying = groupUnderlying[proxy.name] {
                fields["underlying-proxy"] = groupUnderlying
            }
            let runtime = Self.runtimeConfig(for: proxy, cfg: cfg) ?? [:]
            for (k, v) in runtime { fields[k] = String(describing: v) }
            let globalFP = surge.globalClientFingerprint.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if !globalFP.isEmpty, globalFP != "none",
               (fields["client-fingerprint"]?.trimmingCharacters(in: .whitespaces).isEmpty ?? true) {
                fields["client-fingerprint"] = globalFP
            }
            upstreams.append(.init(policy: proxy.name, type: proxy.type,
                                   config: fields, maps: proxy.maps))
            let nodeRoutes = Self.streamNodeRoutes(for: proxy, runtime: runtime)
            routes.append(contentsOf: nodeRoutes.routes)
            excludeRoutes.append(contentsOf: nodeRoutes.excludeRoutes)
            if let h = fields["test-host"], let p = Int(fields["test-port"] ?? "443") {
                // test-host 无 scheme：保留原有效行为（明文、/generate_204、443 按 80），完整 URL 语义走 test-url。
                engine.setProbeTarget(policy: proxy.name, host: h,
                                      port: p == 443 ? 80 : p, path: "/generate_204")
            }
        }
        // 四层隧道节点声明的显式网段同样要进隧道（其协议路由由引擎本身
        // 声明并进入 includedRoutes，这里只补 fields/runtime 里的 routes）。
        for proxy in l4TunnelNodes {
            let runtime = Self.runtimeConfig(for: proxy, cfg: cfg) ?? [:]
            let nodeRoutes = Self.streamNodeRoutes(for: proxy, runtime: runtime)
            routes.append(contentsOf: nodeRoutes.routes)
            excludeRoutes.append(contentsOf: nodeRoutes.excludeRoutes)
        }
        let changed = engine.syncUpstreams(upstreams)
        engine.setNodeRoutes(routes: Self.unique(routes),
                             excludeRoutes: Self.unique(excludeRoutes))
        // dialer-proxy 的值可以是策略组名：注册时只记名字，连接时才展开成
        // 组当前选中的节点（组选择随延迟/用户手动切换变化）。解析器与规则
        // 共用同一套选组逻辑，保证「规则选了哪个节点」和「链的前置是哪个节点」
        // 不会各选各的。
        Self.installChainResolver(profile: profile, cfg: cfg, engine: engine)
        let registered = engine.registeredPolicies.count
        Diag.log("merged", "流式代理引擎注册 \(registered)/\(streamNodes.count) 个上游"
                 + (l4TunnelNodes.isEmpty ? ""
                    : "（另有四层隧道节点 \(l4TunnelNodes.map(\.name).joined(separator: ","))）")
                 + (changed > 0 ? "（重建 \(changed)）" : "（无变化）")
                 + (routes.isEmpty ? "" : "，网段 \(Self.unique(routes).count) 条"))
        guard registered > 0 || !l4TunnelNodes.isEmpty else {
            streamEngine = nil
            DialerRegistry.shared.setPolicyResolver(nil)
            return nil
        }
        // 策略组自己的 test-url / timeout 优先于全局与节点默认值：把成员目标写进
        // StreamProxyEngine，测速时按节点使用（与 mihomo / Surge 语义一致）。
        let streamNodeNames = Set(streamNodes.map(\.name))
        for g in profile.proxyGroups {
            if !g.testURL.isEmpty,
               let target = DialerRegistry.ProbeTarget.fromURLString(g.testURL) {
                for member in g.proxies where streamNodeNames.contains(member) {
                    engine.setProbeTarget(policy: member, target: target)
                }
            }
            if g.hasExplicitTimeout, g.timeout > 0 {
                for member in g.proxies where streamNodeNames.contains(member) {
                    engine.setProbeTimeout(policy: member, timeout: TimeInterval(g.timeout))
                }
            }
            if !g.expectedStatus.isEmpty {
                for member in g.proxies where streamNodeNames.contains(member) {
                    engine.setProbeExpectedStatus(g.expectedStatus, for: member)
                }
            }
        }
        // 节点级 test-url / test-timeout 覆盖所属组与全局默认值（节点 > 组 > 全局）。
        for proxy in streamNodes {
            if let rawURL = proxy.fields["test-url"]?.trimmingCharacters(in: .whitespaces),
               !rawURL.isEmpty,
               let target = DialerRegistry.ProbeTarget.fromURLString(rawURL) {
                engine.setProbeTarget(policy: proxy.name, target: target)
            }
            if let rawTimeout = proxy.fields["test-timeout"]?.trimmingCharacters(in: .whitespaces),
               let timeout = Double(rawTimeout), timeout > 0 {
                engine.setProbeTimeout(policy: proxy.name, timeout: timeout)
            }
        }
        return engine
    }

    /// 把 makeResolver 的闭包包成 Sendable，供 DialerRegistry 的解析器使用。
    ///
    /// makeResolver 返回的闭包内部有 load-balance 游标（已在 NSLock 下）和
    /// 组状态，本身不是 Sendable；拨号路径确实会从多个队列调用它，这里显式
    /// 声明可跨线程（实际状态要么不可变、要么已有锁保护）。
    final class ChainPolicyResolverBox: @unchecked Sendable {
        private let resolve: (String) -> Outbound?
        private let groupNames: Set<String>

        init(resolve: @escaping (String) -> Outbound?, groupNames: Set<String>) {
            self.resolve = resolve
            self.groupNames = groupNames
        }

        func policy(for name: String) -> ChainPolicy {
            if let outbound = resolve(name) {
                switch outbound {
                case .stream(_, let policy):
                    return .node(policy)
                case .direct, .reject, .tunnel:
                    return .notProxy
                }
            }
            return groupNames.contains(name.lowercased()) ? .groupUnavailable : .unknown
        }
    }

    /// rematch / sub-rules 的加载期校验。返回 nil 表示合法。
    ///
    /// 判定规则集中在 `RematchTarget.validationError`（与 `RuleEngine.build`
    /// 使用同一份定义），这里只补上 YAML 解析器记录的结构性问题。
    static func rematchConfigError(profile: Profile) -> String? {
        if let issue = profile.parseIssues.first { return issue }
        return RematchTarget.validationError(proxies: profile.proxies,
                                             rules: profile.rules,
                                             subRules: profile.subRules)
    }

    /// 启动期链式配置校验：返回第一个明确原因，nil 表示没问题。
    ///
    /// 两类问题：
    /// 1) 流式代理注册阶段被拒（协议没有 connectOver、组不存在等）；
    /// 2) 隧道节点配了前置代理——四层模式节点的加密出口（WG/MASQUE 端点）
    ///    不经前置拨号，配了只能被忽略，必须明确报错；它们仍可作为其他
    ///    节点的 `dialer-proxy` 前置（经 DialerRegistry 注册后可被解析）；
    /// 3) 仍走 L3 直通的节点没有「按 host:port 建连」的语义，同理明确报错。
    static func chainConfigError(profile: Profile) -> String? {
        let rejected = DialerRegistry.shared.chainRejectionsSnapshot()
        if !rejected.isEmpty {
            return rejected.sorted { $0.key < $1.key }
                .map { "「\($0.key)」\($0.value)" }
                .joined(separator: "；")
        }
        for proxy in profile.proxies where Self.isL4TunnelProxy(proxy) {
            for key in ["dialer-proxy", "underlying-proxy"] {
                let value = (proxy.fields[key] ?? "")
                    .trimmingCharacters(in: .whitespaces)
                if !value.isEmpty {
                    return "节点「\(proxy.name)」(\(proxy.type)) 配置了 \(key)=\(value)，"
                        + "但该隧道节点的加密出口不支持前置拨号"
                        + "（可作为其他节点的 dialer-proxy 前置）"
                }
            }
        }
        for group in profile.proxyGroups
        where !group.dialerProxy.isEmpty || !group.underlyingProxy.isEmpty {
            let key = !group.dialerProxy.isEmpty ? "dialer-proxy" : "underlying-proxy"
            let value = !group.dialerProxy.isEmpty ? group.dialerProxy : group.underlyingProxy
            for member in group.proxies {
                if let proxy = profile.proxies.first(where: {
                    $0.name.caseInsensitiveCompare(member) == .orderedSame
                }), Self.isL4TunnelProxy(proxy) {
                    return "策略组「\(group.name)」配置了 \(key)=\(value)，"
                        + "成员「\(proxy.name)」是隧道节点，其加密出口不支持前置拨号"
                }
            }
        }
        for proxy in profile.proxies
        where !Self.isStreamProxy(proxy) && !Self.isL4TunnelProxy(proxy) {
            for key in ["dialer-proxy", "underlying-proxy"] {
                let value = (proxy.fields[key] ?? "")
                    .trimmingCharacters(in: .whitespaces)
                if !value.isEmpty {
                    return "节点「\(proxy.name)」(\(proxy.type)) 配置了 \(key)=\(value)，"
                        + "但该类型不是流式代理，不支持链式拨号"
                }
            }
        }
        return nil
    }

    /// 组级前置代理 → 成员的继承表（纯函数，自检可直接验证）。
    ///
    /// 语义：组上写的 dialer-proxy / underlying-proxy 对该组所有直接成员生效；
    /// 同一成员出现在多个组时取第一个声明它的组（与规则首条命中一致）。
    /// 成员自己配了前置代理时以成员为准，由调用方判断。
    static func groupChainFields(profile: Profile)
        -> (dialer: [String: String], underlying: [String: String]) {
        var dialer: [String: String] = [:]
        var underlying: [String: String] = [:]
        for g in profile.proxyGroups {
            for member in g.proxies {
                if !g.dialerProxy.isEmpty, dialer[member] == nil {
                    dialer[member] = g.dialerProxy
                }
                if !g.underlyingProxy.isEmpty, underlying[member] == nil {
                    underlying[member] = g.underlyingProxy
                }
            }
        }
        return (dialer, underlying)
    }

    /// 注入「策略名/组名 → 具体节点名」的解析器，供 DialerRegistry 在连接时
    /// 展开 dialer-proxy 的组名。
    ///
    /// 解析结果限定为流式代理：DIRECT/REJECT 和 L3 隧道引擎（wg/ts/zt/...）
    /// 不能作为 TCP 前置，明确告诉调用方「不是可拨号的代理」而不是返回 nil
    /// 让上层猜。
    static func installChainResolver(profile: Profile, cfg: [String: Any],
                                             engine: StreamProxyEngine) {
        let rawSelections = (cfg["selections"] as? [String: String]) ?? [:]
        var selections: [String: String] = [:]
        for (key, value) in rawSelections { selections[key.lowercased()] = value }
        let resolve = Self.makeResolver(profile: profile, engines: [],
                                        selections: selections, stream: engine)
        let box = ChainPolicyResolverBox(
            resolve: resolve,
            groupNames: Set(profile.proxyGroups.map { $0.name.lowercased() }))
        DialerRegistry.shared.setPolicyResolver { name in
            box.policy(for: name)
        }
    }

    /// 流式节点声明的网段与排除网段。
    ///
    /// L3 引擎的 routes 会同时进 includedRoutes 和引擎路由表；流式引擎没有
    /// 「按网段转发」的能力，但**网段本身仍然要进隧道**（例如 SDP 的企业
    /// 内网），否则内核不会把包送进来。这里把它们取出来交给
    /// `StreamProxyEngine.setNodeRoutes`，再由 buildRuleEngine 生成
    /// `IP-CIDR,<网段>,<节点名>` 决定每个网段走哪个上游。
    /// 所有需要 Node 自己拨号的服务器域名（流式节点、WG endpoint 等）。
    /// 这些域名必须由 DnsProxy 返回真实 IP，不能分配 fake-IP。
    static func outboundServerDomains(profile: Profile) -> [String] {
        var hosts = Set<String>()
        func add(_ raw: String?) {
            guard var v = raw?.trimmingCharacters(in: .whitespaces), !v.isEmpty else { return }
            if v.contains("://"), let host = URL(string: v)?.host, !host.isEmpty {
                v = host
            } else if v.hasPrefix("["), let close = v.firstIndex(of: "]") {
                v = String(v[v.index(after: v.startIndex)..<close])
            } else if let colon = v.lastIndex(of: ":") {
                let before = v[..<colon]
                if !before.contains(":") { v = String(before) }
            }
            v = v.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
            guard !v.isEmpty, IPv4Address(v) == nil, IPv6Address(v) == nil else { return }
            hosts.insert(v.lowercased())
        }
        for proxy in profile.proxies {
            add(proxy.fields["server"])
            add(proxy.fields["endpoint"])
            let lowerType = proxy.type.lowercased()
            if lowerType == "easytier" || lowerType == "et" {
                for raw in csv(proxy.fields["peers"]) + csv(proxy.fields["stun-servers"]) {
                    let text = raw.contains("://") ? raw : "tcp://\(raw)"
                    if let host = URL(string: text)?.host, !host.isEmpty {
                        add(host)
                    }
                }
            } else if lowerType == "wireguard" || lowerType == "wg" {
                for peer in proxy.mapLists["peers"] ?? [] {
                    add(peer["endpoint"])
                    add(peer["server"])
                    add(peer["host"])
                }
            } else if lowerType == "tailscale" || lowerType == "ts" {
                add(proxy.fields["control-url"])
                add(proxy.fields["controlURL"])
            } else if lowerType == "sdp" {
                for gw in csv(proxy.fields["gateway"]) {
                    add(gw)
                }
            }
        }
        return Array(hosts)
    }

    static func streamNodeRoutes(for proxy: Profile.Proxy,
                                         runtime: [String: Any])
        -> (routes: [String], excludeRoutes: [String]) {
        let routes = (runtime["routes"] as? [String])
            ?? csv(proxy.fields["routes"])
        let excludes = (runtime["excludeRoutes"] as? [String])
            ?? csv(proxy.fields["excludeRoutes"])
        return (routes, excludes)
    }

    static func csv(_ raw: String?) -> [String] {
        guard let raw else { return [] }
        return raw.split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
    }

    static func unique(_ list: [String]) -> [String] {
        var seen = Set<String>()
        return list.filter { seen.insert($0).inserted }
    }

    /// 节点的运行时配置。键依次是节点名、内部 kind、配置里的类型名。
    /// 三种写法都要认：节点可能叫「SDP」「公司代理」，运行时配置却按
    /// `sdp` 存——只按节点名查会漏掉登录流程刚写进去的 token/routes。
    static func runtimeConfig(for proxy: Profile.Proxy,
                                      cfg: [String: Any],
                                      allowKindFallback: Bool = true) -> [String: Any]? {
        let kind = engineKind(forType: proxy.type) ?? ""
        var keys = [proxy.name]
        if allowKindFallback {
            keys.append(contentsOf: [kind, proxy.type.lowercased()])
        }
        for key in keys where !key.isEmpty {
            if let runtime = cfg[key] as? [String: Any] { return runtime }
        }
        return nil
    }

    /// 是否流式代理类型（相对 wg / ts / zt / et / openvpn / masque 等 L3 隧道而言）
    static func isStreamType(_ type: String) -> Bool {
        let t = type.lowercased()
        if t == "wireguard" || t == "wg"
            || t == "tailscale" || t == "ts"
            || t == "zerotier" || t == "zt"
            || t == "easytier" || t == "et"
            || t == "openvpn" || t == "masque" { return false }
        return engineKind(forType: type) != nil
    }

    /// 节点是否以「控制面保留、数据面走统一四层引擎」模式接入。
    ///
    /// WireGuard / Tailscale / OpenVPN 与 MASQUE CONNECT-IP 恒为四层；
    /// `h3-l4proxy` 是既有流式代理（`isStreamProxy`），不属于本类。
    /// ZeroTier/EasyTier 默认四层，仅 macOS `l3-passthrough` 时为直通；
    /// 本判定与引擎侧 `operatesAsL4Tunnel` 同源（见 `l3PassthroughEnabled`）。
    static func isL4TunnelProxy(_ proxy: Profile.Proxy) -> Bool {
        let t = proxy.type.lowercased()
        switch t {
        case "wireguard", "wg", "tailscale", "ts", "openvpn":
            return true
        case "masque":
            return masqueNetwork(proxy).lowercased() != "h3-l4proxy"
        case "zerotier", "zt", "easytier", "et":
            return !l3PassthroughEnabled(fields: proxy.fields)
        default:
            return false
        }
    }

    /// L3 直通（`l3-passthrough`）是否开启：仅 macOS 生效，iOS 编译期恒为 false。
    /// 本助手是配置解析层强制点；引擎 `prepare` 内另有一道同口径守卫。
    static func l3PassthroughEnabled(fields: [String: String]) -> Bool {
        #if os(iOS)
        return false
        #else
        let raw = (fields["l3-passthrough"] ?? fields["l3Passthrough"] ?? "")
            .trimmingCharacters(in: .whitespaces).lowercased()
        return ["true", "1", "yes", "on"].contains(raw)
        #endif
    }

    /// 节点是否走共享的流式代理引擎（L4 masque 也在这里，但它不是 L3）。
    static func isStreamProxy(_ proxy: Profile.Proxy) -> Bool {
        if proxy.type.lowercased() == "masque" {
            // 只有 h3-l4proxy 是「按 host:port 建连」的 L4 流式代理。
            // 空 network（CONNECT-IP over HTTP/3）和 h2（CONNECT-IP over
            // HTTP/2）都是 L3 隧道，由 makeEngine 建 MASQUEEngine。
            return masqueNetwork(proxy).lowercased() == "h3-l4proxy"
        }
        return engineKind(forType: proxy.type) != nil && isStreamType(proxy.type)
    }

    /// masque 节点的 network 选项（去掉空白，保留原大小写给 mihomo 语义）。
    static func masqueNetwork(_ proxy: Profile.Proxy) -> String {
        (proxy.fields["network"] ?? "").trimmingCharacters(in: .whitespaces)
    }

    /// 节点规格：id / 类型 / 该节点自己的配置。
    struct NodeSpec {
        let id: String
        let kind: String
        let config: [String: Any]
        /// 配置文件里的原始字段，流式代理需要（server/port/password…）
        let fields: [String: String]
    }

    static func sameConfig(_ lhs: [String: Any]?, _ rhs: [String: Any]) -> Bool {
        guard let lhs else { return false }
        return NSDictionary(dictionary: lhs).isEqual(to: rhs)
    }

    /// Tailscale 启动级字段（controlURL / authKey / stateDir / ephemeral / mtu）
    /// 变化时必须重建 tsnet.Server；其余运行期选项（hostname / routes / exit-node 等）
    /// 可走 EditPrefs 热更新，不必断线重建。
    static func tsNeedsRebuild(old: [String: Any]?, new: [String: Any]) -> Bool {
        guard let old else { return false }
        let keys = ["controlURL", "authKey", "stateDir", "ephemeral", "mtu"]
        return keys.contains { key in
            let a = old[key].map { "\($0)" } ?? ""
            let b = new[key].map { "\($0)" } ?? ""
            return a != b
        }
    }

    /// 从配置档案的 proxies 生成节点规格。
    ///
    /// **proxies 是唯一真相源**：配了几个代理就建几个引擎，代理名既是
    /// 引擎名也是规则里引用的名字。不存在另一套 nodes 需要同步——
    /// 那正是「规则引用 TS、引擎却叫 ts」这类问题的来源。
    ///
    /// 每个代理的字段（privateKey / endpoint / allowedIPs …）原样
    /// 作为该引擎的配置传下去。
    static func resolveNodes(profile rawProfile: Profile, cfg: [String: Any]) -> [NodeSpec] {
        // 传进来的 profile 已由 loadProfile() 展开，这里直接用
        let profile = rawProfile
        var out: [NodeSpec] = []
        var seenKind = Set<String>()
        for proxy in profile.proxies {
            // rematch 不是引擎：它不建连、没有节点规格。规则命中后由
            // RuleEngine 的重匹配循环消费（规则表里照常引用它的名字）。
            if proxy.type.lowercased() == RematchTarget.typeName {
                Diag.log("merged", "rematch 出站「\(proxy.name)」不建连（仅规则重匹配）")
                continue
            }
            // 配置文件用的是 Clash 的类型名（wireguard / tailscale），
            // 内部引擎按短名注册（wg / ts）。这一步转换不能省——
            // 少了它引擎匹配不上，表现是「配了三个代理只建出一个」。
            let type = proxy.type.lowercased()
            let kind: String?
            if type == "masque" {
                // mihomo 只把 h3-l4proxy 当 L4 代理；其余 network（空、h2，
                // 以及未知值）都是 CONNECT-IP L3，区别只在底层传输是
                // HTTP/3 还是 HTTP/2。
                kind = Self.masqueNetwork(proxy).lowercased() == "h3-l4proxy"
                    ? "masque-l4" : "masque"
            } else {
                kind = Self.engineKind(forType: proxy.type)
            }
            guard let kind else {
                Diag.log("merged", "跳过不支持的代理类型「\(proxy.type)」: \(proxy.name)")
                continue
            }

            // 配置来源有两类，职责不同：
            //   - profile.yaml：用户写的静态字段（endpoint、密钥…）
            //   - 登录流程写入的运行时配置（SDP 的 routes / token / rules，
            //     WG 的 endpoint 解析结果等），存在 ne-config.json 里
            // 运行时配置优先：它是最新的真实状态，用户不该也不需要
            // 往配置文件里抄 112 条企业网段。
            var config = Self.engineConfig(kind: kind, fields: proxy.fields,
                                           maps: proxy.maps, mapLists: proxy.mapLists)
            // 运行时配置按节点名 / kind / 类型名查找。同一 kind 有多个
            // 节点时，kind 级配置只能给第一个节点，否则第二个 WG/TS 会
            // 被第一个节点的 endpoint/address 覆盖（多节点互相冒充）。
            let isFirstOfKind = seenKind.insert(kind).inserted
            if let runtime = Self.runtimeConfig(for: proxy, cfg: cfg,
                                                allowKindFallback: isFirstOfKind) {
                for (k, v) in runtime { config[k] = v }
            }
            out.append(NodeSpec(id: proxy.name, kind: kind, config: config, fields: proxy.fields))
        }
        Diag.log("merged", "节点规格: " + out.map { "\($0.id)/\($0.kind)" }.joined(separator: " "))
        return out
    }

    /// Clash 的类型名 → 内部引擎 kind。
    ///
    /// 对外的配置文件跟 Clash 一致（wireguard / tailscale），内部引擎
    /// 按短名区分（wg / ts）。映射表集中在这里，加新类型只改这一处。
    static func engineKind(forType type: String) -> String? {
        switch type.lowercased() {
        case "sdp": return "sdp"
        case "wireguard", "wg": return "wg"
        case "tailscale", "ts": return "ts"
        case "zerotier", "zt": return "zt"
        case "easytier", "et": return "et"
        case "openvpn": return "openvpn"
        // 流式代理：类型名直接透传给 DialerRegistry 的原生实现。
        // 支持 http / https / socks5 / trojan / vmess / vless / ss / ssr /
        // snell / hysteria / hysteria2 / tuic / ssh / anytls / masque /
        // trusttunnel 等。`https` / `socks5-tls` 由各自 dialer 处理。
        // 不在这里放没有原生实现的类型——那样注册会明确失败。
        case "http", "https", "socks5", "socks5-tls", "socks", "shadowsocks",
             "trojan", "vmess", "vless", "ss", "ssr", "shadowsocksr",
             "snell", "hysteria", "hysteria2", "hy2", "tuic", "ssh", "anytls",
             "masque", "trusttunnel", "shadowquic", "mieru", "sudoku",
             "gost-relay":
            return type.lowercased()
        default: return nil
        }
    }

    /// 把 YAML 里的人类写法转成引擎期望的类型。
    ///
    /// 配置文件里 `allowedIPs: 10.0.0.0/24, 10.1.0.0/16` 比 YAML 列表
    /// 好写得多，而引擎要的是 `[String]`。这里按字段类型做转换，
    /// 顺带补上引擎用到的默认值。
    static func engineConfig(kind: String, fields: [String: String],
                                     maps: [String: [String: String]] = [:],
                                     mapLists: [String: [[String: String]]] = [:]) -> [String: Any] {
        func list(_ key: String) -> [String] {
            guard let raw = fields[key] else { return [] }
            return raw.split(separator: ",")
                      .map { $0.trimmingCharacters(in: .whitespaces) }
                      .filter { !$0.isEmpty }
        }
        func int(_ key: String) -> Int? {
            guard let raw = fields[key] else { return nil }
            return Int(raw.trimmingCharacters(in: .whitespaces))
        }

        var out: [String: Any] = [:]
        switch kind {
        case "wg":
            if let v = fields["privateKey"] ?? fields["private-key"] { out["privateKey"] = v }
            // 多 peer：`peers: [{public-key: x, endpoint: a:1, allowed-ips: ...}]`
            // 每项字段名沿用 wg-quick 的连字符写法，和 mihomo 一致。
            if let peers = mapLists["peers"], !peers.isEmpty {
                out["peers"] = peers.map { p -> [String: Any] in
                    var item: [String: Any] = [:]
                    if let v = p["public-key"] ?? p["publicKey"] { item["publicKey"] = v }
                    if let v = p["pre-shared-key"] ?? p["preshared-key"]
                        ?? p["presharedKey"] { item["presharedKey"] = v }
                    // mihomo 的 peer 用 server/port 两个字段，wg-quick 用 endpoint；
                    // 两种写法都接受，server+port 拼成 endpoint。
                    if let v = p["endpoint"], !v.isEmpty {
                        item["endpoint"] = v
                    } else if let host = p["server"] ?? p["host"], !host.isEmpty {
                        let port = (p["port"] ?? "").trimmingCharacters(in: .whitespaces)
                        let endpoint = port.isEmpty ? host : "\(host):\(port)"
                        item["endpoint"] = endpoint
                    }
                    if let raw = p["allowed-ips"] ?? p["allowedIPs"] {
                        item["allowedIPs"] = raw.split(separator: ",")
                            .map { $0.trimmingCharacters(in: .whitespaces) }
                            .filter { !$0.isEmpty }
                    }
                    if let raw = p["keepalive"] ?? p["persistent-keepalive"],
                       let n = Int(raw.trimmingCharacters(in: .whitespaces)) {
                        item["keepalive"] = n
                    }
                    // per-peer reserved（mihomo 写法）：engine 会明确拒绝
                    // （Go 桥的 reserved 是 per-device 全局改写），这里原样
                    // 传递，绝不静默丢掉。
                    if let raw = p["reserved"], !raw.isEmpty {
                        let parts = raw.split(whereSeparator: { $0 == "," || $0 == " " })
                            .compactMap { Int($0) }.filter { (0...255).contains($0) }
                        if parts.count == 3 { item["reserved"] = parts }
                    }
                    return item
                }.filter { ($0["publicKey"] as? String)?.isEmpty == false }
            }
            // 单 peer 的老写法与 mihomo kebab-case 写法均支持
            if let v = fields["peerPublicKey"] ?? fields["public-key"] ?? fields["publicKey"] {
                out["peerPublicKey"] = v
            }
            if let v = fields["presharedKey"] ?? fields["pre-shared-key"] ?? fields["preshared-key"] {
                out["presharedKey"] = v
            }
            if let v = fields["endpoint"], !v.isEmpty {
                out["endpoint"] = v
            } else if let host = fields["server"], !host.isEmpty,
                      let port = fields["port"]?.trimmingCharacters(in: .whitespaces), !port.isEmpty {
                let formatted = host.contains(":") && !host.hasPrefix("[") ? "[\(host)]" : host
                out["endpoint"] = "\(formatted):\(port)"
            }
            let allowedIPs = list("allowedIPs")
            out["allowedIPs"] = allowedIPs.isEmpty ? list("allowed-ips") : allowedIPs
            var addresses = list("address")
            if addresses.isEmpty {
                for ip in list("ip") {
                    addresses.append(ip.contains("/") ? ip : "\(ip)/32")
                }
                for ip6 in list("ipv6") {
                    addresses.append(ip6.contains("/") ? ip6 : "\(ip6)/128")
                }
            }
            out["addresses"] = addresses
            out["dns"] = list("dns")
            if let raw = fields["allow-inbound"] ?? fields["allowInbound"] {
                out["allowInbound"] = ["true", "1", "yes", "on"]
                    .contains(raw.lowercased())
            }
            if let v = int("mtu") { out["mtu"] = v }
            if let v = int("keepalive") ?? int("persistent-keepalive") {
                out["persistentKeepalive"] = v
            }
            // ip-stack：本引擎只有 system 语义，其余取值由引擎明确拒绝；
            // 这里必须透传，否则 YAML 里写了会被上游静默忽略。
            if let v = fields["ip-stack"], !v.isEmpty {
                out["ip-stack"] = v
            } else if let mode = maps["ip-stack"]?["mode"], !mode.isEmpty {
                out["ip-stack"] = mode
            }
            // WARP 的 reserved：三个字节，Clash 写法是 `reserved: [1, 2, 3]`
            if let raw = fields["reserved"], !raw.isEmpty {
                let parts = raw.split(whereSeparator: { $0 == "," || $0 == " " })
                    .compactMap { Int($0) }.filter { (0...255).contains($0) }
                if parts.count == 3 { out["reserved"] = parts }
            }
            // AmneziaWG 混淆参数：Clash 写法是
            //   amnezia-wg-option: { jc: 5, jmin: 500, jmax: 1000, ... }
            if let awg = maps["amnezia-wg-option"], !awg.isEmpty {
                out["amnezia"] = awg
            }
        case "masque", "masque-l4":
            for key in ["server", "port", "username", "password",
                        "private-key", "public-key",
                        "sni", "servername", "uri", "ip", "ipv6",
                        "network", "skip-cert-verify", "udp",
                        "congestion-controller", "cwnd", "bbr-profile",
                        "remote-dns-resolve"] {
                if let v = fields[key], !v.isEmpty { out[key] = v }
            }
            out["routes"] = list("routes")
            out["dns"] = list("dns")
            if let v = int("mtu") { out["mtu"] = v }
            if let raw = fields["allow-inbound"] ?? fields["allowInbound"] {
                out["allowInbound"] = raw
            }
            if let v = fields["ip-stack"], !v.isEmpty {
                out["ip-stack"] = v
            } else if let mode = maps["ip-stack"]?["mode"], !mode.isEmpty {
                out["ip-stack"] = mode
            }
        case "ts":
            if let v = fields["controlURL"] ?? fields["control-url"] { out["controlURL"] = v }
            if let v = fields["hostname"] { out["hostname"] = v }
            if let v = fields["authKey"] ?? fields["auth-key"] { out["authKey"] = v }
            if let v = fields["stateDir"] ?? fields["state-dir"] { out["stateDir"] = v }
            if let raw = fields["ephemeral"] {
                out["ephemeral"] = raw.lowercased() == "true" || raw == "1"
            }
            out["routes"] = list("routes")
            out["dns"] = list("dns")
            if let v = int("mtu") { out["mtu"] = v }
            if let raw = fields["allow-inbound"] ?? fields["allowInbound"] {
                out["allowInbound"] = ["true", "1", "yes", "on"]
                    .contains(raw.lowercased())
            }
            if let v = int("idle-keepalive") ?? int("idleKeepalive") { out["idle-keepalive"] = v }
            // Tailscale 全量选项（含高级面板 11 项：DERP Only / 双栈 IPv6 优先 / 允许对端访问 / 通告路由等）
            for (yaml, camel) in [("exit-node", "exitNode"),
                                  ("exit-node-allow-lan-access", "exitNodeAllowLANAccess"),
                                  ("advertise-exit-node", "advertiseExitNode"),
                                  ("advertise-routes", "advertiseRoutes"),
                                  ("accept-routes", "acceptRoutes"),
                                  ("accept-dns", "acceptDNS"),
                                  ("derp-only", "derpOnly"),
                                  ("prefer-ipv6", "preferIPv6"),
                                  ("allow-peer-access", "allowPeerAccess"),
                                  ("auto-magicdns-rule", "autoMagicDNSRule")] {
                if let v = fields[yaml] ?? fields[camel] { out[yaml] = v }
            }
        case "et":
            if let v = fields["network-name"] ?? fields["networkName"] { out["networkName"] = v }
            if let v = fields["network-secret"] ?? fields["networkSecret"] {
                out["networkSecret"] = v
            }
            if let v = fields["instance-name"] ?? fields["instanceName"] { out["instanceName"] = v }
            if let v = fields["virtual-ipv4"] ?? fields["virtualIPv4"] ?? fields["ipv4"] {
                out["virtualIPv4"] = v
            }
            if let v = fields["virtual-ipv6"] ?? fields["virtualIPv6"] { out["virtualIPv6"] = v }
            if let v = fields["encryption-algorithm"] ?? fields["encryptionAlgorithm"] {
                out["encryptionAlgorithm"] = v
            }
            out["peers"] = list("peers")
            out["listeners"] = list("listeners")
            out["mappedListeners"] = list("mapped-listeners")
            out["routes"] = list("routes")
            let adv = list("advertised-routes")
            out["advertisedRoutes"] = adv.isEmpty ? list("proxy-networks") : adv
            out["exitNodes"] = list("exit-nodes")
            let stuns = list("stun-servers")
            if !stuns.isEmpty { out["stunServers"] = stuns }
            let trustedKeys = list("trusted-peer-public-keys")
            if !trustedKeys.isEmpty {
                out["trustedPeerPublicKeys"] = trustedKeys
            } else {
                let altKeys = list("peer-public-key")
                if !altKeys.isEmpty { out["trustedPeerPublicKeys"] = altKeys }
            }
            if let v = int("mtu") { out["mtu"] = v }
            if let raw = fields["magic-dns-zone"] ?? fields["magicDNSZone"] ?? fields["tld-dns-zone"] {
                out["magicDNSZone"] = raw
            }
            if let raw = fields["secure-mode-private-key"] ?? fields["secureModePrivateKey"]
                ?? fields["local-private-key"] {
                out["secureModePrivateKey"] = raw
            }
            for (camel, hyphen) in [
                ("enableExitNode", "enable-exit-node"),
                ("disableP2P", "disable-p2p"),
                ("p2pOnly", "p2p-only"),
                ("disableUDPHolePunching", "disable-udp-hole-punching"),
                ("disableTCPHolePunching", "disable-tcp-hole-punching"),
                ("magicDNS", "magic-dns"),
                ("secureMode", "secure-mode"),
                ("enableKCPProxy", "enable-kcp-proxy"),
                ("disableKCPInput", "disable-kcp-input"),
                ("disableRelayKCP", "disable-relay-kcp"),
                ("dhcp", "dhcp"),
                ("latencyFirst", "latency-first"),
                ("disableEncryption", "disable-encryption"),
            ] {
                if let raw = fields[hyphen] ?? fields[camel] {
                    out[camel] = raw.lowercased() == "true" || raw == "1"
                }
            }
            if out["magicDNS"] == nil, let raw = fields["accept-dns"] {
                out["magicDNS"] = raw.lowercased() == "true" || raw == "1"
            }
            out["l3Passthrough"] = l3PassthroughEnabled(fields: fields)
            if let raw = fields["allow-inbound"] ?? fields["allowInbound"] {
                out["allowInbound"] = ["true", "1", "yes", "on"]
                    .contains(raw.lowercased())
            }
        case "zt":
            if let v = fields["network"] { out["network"] = v }
            if let v = fields["identity-secret"] ?? fields["identitySecret"] {
                out["identitySecret"] = v
            }
            if let v = fields["state-dir"] ?? fields["stateDir"] { out["stateDir"] = v }
            if let v = fields["planet"] ?? fields["planetPath"] { out["planetPath"] = v }
            out["routes"] = list("routes")
            out["dns"] = list("dns")
            if let v = fields["dns-domain"] ?? fields["dnsDomain"], !v.isEmpty {
                out["dnsDomain"] = v
            }
            if let v = int("mtu") { out["mtu"] = v }
            if let v = int("primary-port") ?? int("primaryPort") { out["primaryPort"] = v }
            if let raw = fields["tcp-fallback"] ?? fields["tcpFallback"] {
                out["tcpFallback"] = raw.lowercased() == "true" || raw == "1"
            }
            for (hyphen, camel) in [
                ("allow-managed", "allowManaged"),
                ("allow-global", "allowGlobal"),
                ("allow-default", "allowDefault"),
                ("allow-dns", "allowDNS"),
            ] {
                if let raw = fields[hyphen] ?? fields[camel] {
                    out[camel] = raw.lowercased() == "true" || raw == "1"
                }
            }
            out["l3Passthrough"] = l3PassthroughEnabled(fields: fields)
            if let raw = fields["allow-inbound"] ?? fields["allowInbound"] {
                out["allowInbound"] = ["true", "1", "yes", "on"]
                    .contains(raw.lowercased())
            }
            // mihomo ZeroTierOption.Orbit：[[{world,seed}]] 嵌套列表。
            // 块式 YAML 由 mapLists 收集；行内 "world:seed,..." 字符串由引擎解析。
            if let orbit = mapLists["orbit"], !orbit.isEmpty {
                out["orbit"] = orbit
            } else if let raw = fields["orbit"] ?? fields["orbits"], !raw.isEmpty {
                out["orbit"] = raw
            }
        case "sdp":
            // SDP 的网关/令牌由登录流程维护，配置文件里通常留空；
            // 用户显式写了就用用户的。
            if let v = fields["gateway"] { out["gateways"] = list("gateway") }
            if let v = fields["token"] { out["token"] = v }
        case "openvpn":
            // 字段名与 mihomo 的 OpenVPNOption / client.ovpn 保持一致。
            // ca/cert/key/tls-auth 等既接受内联 PEM，也接受文件路径
            // （沙箱里只能读容器内路径）；运行时可从 ne-config.json 覆盖。
            for key in ["server", "proto", "cipher", "auth", "username", "password",
                        "key-direction", "tls-auth", "tls-crypt", "tls-crypt-v2",
                        "ca", "cert", "key", "data-ciphers", "data-ciphers-fallback",
                        "tls-version-min", "remote-cert-tls", "verify-x509-name",
                        "verify-x509-name-type",
                        // 本轮新增选项（引擎已实现并有 E2E）：
                        "peer-info", "handshake-timeout", "tran-window",
                        "dev", "ip-stack", "remote-dns-resolve", "udp",
                        "mtu", "tun-mtu", "compress",
                        // mihomo BasicOption 网络子集：interface-name / ip-version
                        // 真正生效；tfo / mptcp / routing-mark 由引擎按平台结论拒绝。
                        "interface-name", "ip-version", "tfo", "mptcp",
                        "routing-mark"] {
                if let v = fields[key], !v.isEmpty { out[key] = v }
            }
            // 常见的 camelCase 别名
            if out["tls-auth"] == nil, let v = fields["tlsAuth"] { out["tls-auth"] = v }
            if out["tls-crypt"] == nil, let v = fields["tlsCrypt"] { out["tls-crypt"] = v }
            if out["tls-crypt-v2"] == nil, let v = fields["tlsCryptV2"] { out["tls-crypt-v2"] = v }
            if out["key-direction"] == nil, let v = fields["keyDirection"] { out["key-direction"] = v }
            if out["tls-version-min"] == nil, let v = fields["tlsVersionMin"] { out["tls-version-min"] = v }
            if out["remote-cert-tls"] == nil, let v = fields["remoteCertTLS"] { out["remote-cert-tls"] = v }
            if out["verify-x509-name"] == nil, let v = fields["verifyX509Name"] { out["verify-x509-name"] = v }
            if out["verify-x509-name-type"] == nil, let v = fields["verifyX509NameType"] { out["verify-x509-name-type"] = v }
            if let v = int("port") { out["port"] = v }
            if let v = int("mtu") { out["mtu"] = v }
            if let v = int("ping") { out["ping"] = v }
            if let v = int("ping-restart") ?? int("pingRestart") { out["ping-restart"] = v }
            if let peerInfoMap = maps["peer-info"], !peerInfoMap.isEmpty {
                out["peer-info"] = peerInfoMap
            }
            if let v = fields["comp-lzo"] ?? fields["compLZO"] { out["comp-lzo"] = v }
            out["routes"] = list("routes")
            out["addresses"] = list("address") + list("addresses")
            out["dns"] = list("dns")
            if let raw = fields["allow-inbound"] ?? fields["allowInbound"] {
                out["allowInbound"] = ["true", "1", "yes", "on"]
                    .contains(raw.lowercased())
            }
        default:
            break
        }
        return out
    }

    /// 把引擎产出的包写回内核（与 PacketDispatcher 内的回调同一逻辑）
    func writeToFlow(_ packet: Data) {
        let version = (packet.first ?? 0) >> 4
        flowWrite(packet, isIPv6: version == 6)
    }

    func flowWrite(_ packet: Data, isIPv6: Bool) {
        packetFlow.writePackets([packet], withProtocols: [NSNumber(value: isIPv6 ? 30 : 2)])
    }

    func finishDrain(_ engine: TunnelEngine) {
        drainLock.lock()
        let before = drainingEngines.count
        drainingEngines.removeAll { $0 === engine }
        let removed = drainingEngines.count < before
        drainLock.unlock()
        guard removed else { return }
        Diag.log("merged", "排空结束，停止 \(engine.name)")
        engine.stop()
    }
}
