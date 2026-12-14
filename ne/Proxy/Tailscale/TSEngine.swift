import Foundation
import NetworkExtension

/// 合并模式下的 Tailscale 引擎。
///
/// 复用 `TSBridgeRuntime`（状态目录、占位隧道、MagicDNS、status 都在里面），
/// 但用 `ownsFlow: false` 让它不自己驱动 packetFlow，改由 `PacketDispatcher` 搬运。
///
/// 与独立扩展模式的一处简化：合并后隧道已经因为其它功能而存在，
/// 因此不再需要「先建占位隧道再升级真实地址」；状态目录里已有登录态，
/// `addresses` 直接从状态读真实 100.x 地址；四层模式下地址只供协议栈
/// 使用、不再挂到 utun（见 `operatesAsL4Tunnel`）。
final class TSEngine: TunnelEngine, TunnelStreamDialerSource {
    /// 引擎名。默认 "ts"（单节点行为不变）；多节点时由节点 id 决定。
    let name: String
    /// Go 侧实例句柄。0 = 默认实例。
    private let handle: Int32

    private(set) var routes: [String] = []
    /// Tailscale 自己的 100.x 地址（tsnet 内部使用），不挂到 utun 上。
    private(set) var localAddresses: [String] = []
    /// Tailscale 的 IPv6 ULA 地址（fd7a:...）；只有配置声明了 IPv6 路由时
    /// 才挂到 utun 上，用于内部 ULA 验证。
    private(set) var localAddresses6: [String] = []

    /// 四层模式：utun 上不挂任何 TS 地址（100.x 与 fd7a ULA 均只供协议栈内部）。
    var addresses: [String] { [] }
    var operatesAsL4Tunnel: Bool { true }

    /// 控制面是否已下发真实 IPv4（区别于占位 100.64.0.254）：占位地址建栈
    /// 发出的包源地址对端不认，必须等真实地址就绪才创建协议栈。
    private(set) var hasRealIPv4 = false
    /// `allow-inbound`：对端入站转本机服务（与 TS 的 allow-peer-access 叠加，
    /// 先经入站过滤再经协议栈转发闸，两道闸同时放行才到本机）。
    private(set) var allowInbound = false
    private let stackSlot = TunnelStackSlot()

    /// tsnet 只认自己的 100.x 作为明文包源地址：单 utun 上内核只会给应用的
    /// 连接挑 198.19.0.1，tsnet 收到后认为不是发给自己的，直接丢弃。
    /// 所以和 WG 一样要做双向转换（见 SourceRewriter 的说明）。
    ///
    /// 必须实时读取：TS 的地址在登录后才会从占位 100.64.0.254 变成真实 100.x。
    var tunnelSourceAddress: String? {
        let addrs = stateLock.withLock { localAddresses }
        guard let cidr = addrs.first(where: { !$0.contains(":") }) else { return nil }
        return cidr.split(separator: "/").first.map(String.init) ?? cidr
    }

    var tunnelSourceAddress6: String? {
        let addrs6 = stateLock.withLock { localAddresses6 }
        guard let cidr = addrs6.first else { return nil }
        return cidr.split(separator: "/").first.map(String.init) ?? cidr
    }
    private(set) var dnsServers: [String] = []
    private(set) var dnsMatchDomain = ""
    private(set) var mtu = 1280

    /// Tailscale 的外联目标：controlplane + DERP 中继。
    /// 这些是扩展自己发起的连接，必须排除出隧道，否则永远握不上手。
    /// DERP 服务器是运行时由控制面下发的，这里只能排除已知的 control URL；
    /// 运行中新出现的 DERP 地址由 `TSBridgeRuntime` 走它自己的出口（不受本隧道影响）。
    private(set) var outboundTargets: [String] = []

    /// 客户端选项（exit-node / accept-routes / accept-dns / allow-lan）。
    private(set) var options = TSOptions.empty
    /// 对端被批准/当前作为主路由的网段（来自 tsnet status 的 peerRoutes）。
    private(set) var peerRoutes: [String] = []
    /// 当前是否真的选中了 exit node（status.ExitNodeStatus 非空）。
    /// NE 的默认路由只在它为 true 时装——没选中就装 /1 会把全量流量吸进
    /// 隧道然后黑洞。
    private(set) var exitNodeActive = false
    /// 最近一次状态里的 prefs 应用错误（Go 桥 DeviceStatus 的 prefs.error）。
    private(set) var prefsError: String?

    private let runtime: NativeTSRuntime
    private let stateLock = NSLock()
    private var outbound: ((Data) -> Void)?
    private var networkChange: (() -> Void)?
    private var lastConfig: [String: Any] = [:]
    /// 最近一次 prepare 的状态拓扑指纹，用于识别运行中的路由/exit node 变化。
    private var lastTopology = ""
    /// 启动时等待 prefs 生效的超时。
    private static let prefsWaitTimeoutMS: Int32 = 20_000

    /// 合并后网络设置由 dispatcher 统一管，这里不自己下发；但 TSBridgeRuntime
    /// 内部会用这个回调判断「设置是否应用成功」，必须回 nil。
    ///
    /// 登录后控制面下发真实 100.x 地址时它会**再次**回调——这时重新读一遍
    /// status 刷新 routes/addresses，并通知 MergedProvider 重建设置。不这么做
    /// 的话 utun 上只剩占位 100.64.0.254，真实地址的回包会被内核丢掉。
    private var refreshApply: (NEPacketTunnelNetworkSettings, @escaping (Error?) -> Void) -> Void {
        { [weak self] _, done in
            guard let self = self else { done(nil); return }
            let cfg = self.stateLock.withLock { self.lastConfig }
            self.prepare(config: cfg)
            let (a4, a6, r) = self.stateLock.withLock { (self.localAddresses, self.localAddresses6, self.routes) }
            Diag.log(.info, "ts", "地址变更 -> 本机地址 \(a4.joined(separator: ",")) v6=\(a6.joined(separator: ",")) routes=\(r.joined(separator: ","))")
            // 把新地址/路由交给 MergedProvider 统一重算并下发。
            //
            // 不看传进来的 settings：那是 TSBridgeRuntime 自己按它理解的字段
            // 拼的，与 dispatcher 合并全部引擎后的结果不一致；直接用它下发会
            // 覆盖掉 SDP/WG 的路由，且 provider 记录的指纹与实际生效的不符，
            // 之后的重算会被误判为"无变化"而不生效——表现就是 TS 要重启
            // 整条 VPN 才拿到真实地址。
            self.networkChange?()
            done(nil)
        }
    }

    func setNetworkChangeHandler(_ handler: @escaping () -> Void) {
        networkChange = handler
    }

    init(name: String = "ts", handle: Int32 = 0, packetFlow: NEPacketTunnelFlow) {
        self.name = name
        self.handle = handle
        self.runtime = NativeTSRuntime(packetFlow: packetFlow, handle: handle, ownsFlow: false)
        runtime.l4StackProvider = { [weak self] in self?.streamStack() }
    }

    /// 当前地址键下的协议栈（无真实地址时返回 nil；地址变化时槽位自动重建）。
    func streamStack() -> TunnelNetstack? {
        let snapshot = stateLock.withLock {
            (hasReal: hasRealIPv4, addrs: localAddresses,
             dns: dnsServers, mtu: mtu, allow: allowInbound)
        }
        guard snapshot.hasReal,
              let raw = snapshot.addrs.first(where: { !$0.contains(":") }) else {
            stackSlot.stop()
            return nil
        }
        let address = raw.split(separator: "/").first.map(String.init) ?? raw
        guard !address.isEmpty else {
            stackSlot.stop()
            return nil
        }
        let rt = runtime
        return stackSlot.get(address: address, dnsServers: snapshot.dns,
                             mtu: snapshot.mtu, allowInbound: snapshot.allow) { [weak rt] pkt in
            rt?.sendFromStack(pkt)
        }
    }

    func makeStreamDialer() -> ProxyDialer? {
        let box = TSStackBox()
        box.engine = self
        return TunnelStreamDialer(name: name) { box.engine?.streamStack() }
    }

    /// 只算路由 / 地址 / DNS / MTU，供 dispatcher 在建设置前调用。
    /// 地址来自 `TsbridgeDeviceStatus(handle)` 的 selfIPs——那是上一次控制面
    /// 留下的状态，所以起数据面之前就能拿到，不需要等 start()。
    func prepare(config: [String: Any]) {
        let status = statusDict()
        let allIPs = (status["selfIPs"] as? [String]) ?? []
        let ips = allIPs.filter { !$0.contains(":") }
        let ips6 = allIPs.filter { $0.contains(":") }

        let parsedOptions = TSOptions.parse(config: config)
        let acceptDNS = parsedOptions.acceptDNS
            ?? (config["acceptDNS"] as? Bool)
            ?? true
        // Tailscale 的节点地址始终在 100.64.0.0/10 里，这个网段不是可选项。
        // 配置解析会把没写 `routes` 的节点变成空数组，不能让它把默认网段擦掉——
        // 否则 tsnet 能登录、能握手，但内核根本不会把 100.x 的包送进 utun，
        // 表现为「TS 已连接，规则却一条都不生效」。
        let configuredRoutes = ((config["routes"] as? [String]) ?? [])
            .filter { !$0.isEmpty }
        let effectiveRoutes = configuredRoutes.isEmpty
            ? ["100.64.0.0/10"] : configuredRoutes
        let newPeerRoutes = (status["peerRoutes"] as? [String]) ?? []
        let newExitNodeActive = (status["exitNode"] as? [String: Any]) != nil
        let newPrefsError: String?
        if let prefs = status["prefs"] as? [String: Any],
           let error = prefs["error"] as? String, !error.isEmpty {
            newPrefsError = error
        } else {
            newPrefsError = nil
        }
        let newRoutes = TSTunnelRoutePolicy.resolve(
            configured: effectiveRoutes,
            acceptRoutes: parsedOptions.acceptRoutes ?? false,
            peerRoutes: newPeerRoutes,
            exitNodeActive: newExitNodeActive)

        let newHasRealIPv4 = ips.contains { $0 != "100.64.0.254" }
        let newAllowInbound: Bool = {
            if let b = config["allowInbound"] as? Bool { return b }
            if let b = config["allow-inbound"] as? Bool { return b }
            if let s = (config["allowInbound"] as? String)
                ?? (config["allow-inbound"] as? String) {
                return ["true", "1", "yes", "on"].contains(s.lowercased())
            }
            return false
        }()
        let newLocalAddresses = ips.isEmpty ? ["100.64.0.254/32"] : ips.map { $0 + "/32" }
        let newLocalAddresses6 = ips6.map { $0.contains("/") ? $0 : $0 + "/128" }
        let customDNS = ((config["dns"] as? [String]) ?? []).filter { !$0.isEmpty }
        let newDNSServers = !customDNS.isEmpty ? customDNS : (acceptDNS ? ["100.100.100.100"] : [])
        let newDNSMatchDomain = (status["tailnet"] as? String) ?? ""
        let rawControl = (config["controlURL"] as? String) ?? (config["control-url"] as? String) ?? ""
        let control = rawControl.isEmpty ? TSControlClient.Config().controlURL : rawControl
        var newOutboundTargets: [String]
        if let url = URL(string: control), let host = url.host {
            let port = url.port ?? (url.scheme?.lowercased() == "http" ? 80 : 443)
            let formattedHost = host.contains(":") && !host.hasPrefix("[") ? "[\(host)]" : host
            newOutboundTargets = ["\(formattedHost):\(port)"]
        } else {
            newOutboundTargets = []
        }
        for derpTarget in runtime.activeDERPOutboundTargets where !newOutboundTargets.contains(derpTarget) {
            newOutboundTargets.append(derpTarget)
        }
        let newTopology = Self.topology(of: status)

        stateLock.lock()
        options = parsedOptions
        peerRoutes = newPeerRoutes
        exitNodeActive = newExitNodeActive
        prefsError = newPrefsError
        routes = newRoutes
        hasRealIPv4 = newHasRealIPv4
        allowInbound = newAllowInbound
        localAddresses = newLocalAddresses
        localAddresses6 = newLocalAddresses6
        dnsServers = newDNSServers
        dnsMatchDomain = newDNSMatchDomain
        outboundTargets = newOutboundTargets
        if let m = config["mtu"] as? Int, m >= 576 { mtu = m }
        lastTopology = newTopology
        stateLock.unlock()
    }

    func start(config: [String: Any], completion: @escaping (Error?) -> Void) {
        lastConfig = config
        prepare(config: config)

        // 先做不需要 netmap 的选项校验：非法 exit-node 直接让启动失败，
        // 不能把明显配错的节点静默拉起来。
        if let error = options.validate() {
            completion(error)
            return
        }

        runtime.setOutboundHandler { [weak self] packet in self?.outbound?(packet) }
        runtime.start(configuration: config, applySettings: refreshApply) { [weak self] error in
            guard let self else { completion(error); return }
            if let error {
                completion(error)
                return
            }
            self.applyClientOptions(config: config, completion: completion)
        }
    }

    /// 把 exit-node / accept-routes / accept-dns 通过 Go 桥的
    /// DeviceConfigurePrefs 落到 tsnet prefs。
    ///
    /// 预授权登录（authKey 非空）时阻塞等待生效：配置错误必须是**启动错误**，
    /// 否则用户看到的只是「隧道起来了但流量不按预期走」这种静默失效。
    /// 交互式登录时 backend 要等用户授权才会 Running，不能阻塞隧道建立，
    /// 此时只登记选项，由 Go 桥的 IPN bus watcher 在登录完成后应用；
    /// 失败会出现在 status 的 prefs.error 里（`prefsError`）。
    private func applyClientOptions(config: [String: Any], completion: @escaping (Error?) -> Void) {
        prepare(config: config)
        completion(nil)
    }

    /// 运行期配置变更热更新：直接通知 NativeTSRuntime 更新选项并重算路由/DNS。
    func reconfigure(config: [String: Any]) {
        lastConfig = config
        let parsed = TSOptions.parse(config: config)
        if let err = parsed.validate() {
            Diag.log(.warning, "ts", "热更新选项非法，已忽略: \(err.localizedDescription)")
            return
        }
        runtime.reconfigure(config)
        prepare(config: config)
        networkChange?()
    }

    func stop() {
        stackSlot.stop()
        runtime.stop {}
    }

    func deliver(_ packet: Data, domain: String?, policy: String?) {
        runtime.deliver(packet)
        // 与 WG 一致：计数器不再为日志专门加锁，采样也放宽
        deliverSeq &+= 1
        if deliverSeq <= 12 || deliverSeq % 2000 == 0 {
            Diag.log(.verbose, "ts", "deliver #\(deliverSeq) \(packet.count)B")
        }
    }

    /// 单写者（dispatcher 回调）访问，无需加锁
    private var deliverSeq = 0

    func onOutbound(_ handler: @escaping (Data) -> Void) { outbound = handler }

    /// 最近一次状态查询得到的 backendState
    private var lastBackendState: String?
    /// 最近一次状态里的在线 peer 地址（探测时用作目标）
    private var lastPeerIPs: [String] = []
    private let healthLock = NSLock()

    func handleMessage(_ message: Data, completion: @escaping (Data?) -> Void) {
        let cmd = String(data: message, encoding: .utf8)?
            .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        switch cmd {
        case "status":
            let data = runtime.statusJSON()
            self.logStatus(data)
            completion(data)
        case "logout": runtime.logout(); completion(Data("ok".utf8))
        case "login": runtime.loginInteractive(); completion(Data("ok".utf8))
        case _ where cmd.hasPrefix("prefs "):
            let prefix = "prefs "
            let payload = String(cmd.dropFirst(prefix.count))
            if runtime.configurePrefs(json: payload) {
                completion(Data("ok".utf8))
            } else {
                Diag.log(.error, "ts", "运行期改 prefs 失败: invalid json")
                completion(Data("error:invalid json".utf8))
            }
        case "ping": completion(Data("pong".utf8))
        default: completion(nil)
        }
    }

    /// 把 tsnet 的收发字节与每个 peer 的中转/直连情况落到诊断日志。
    /// App 每 2s 轮询一次 status，正好当采样点。
    private func logStatus(_ data: Data?) {
        guard let data = data,
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            Diag.log(.warning, "ts-status", "无法解析 status")
            return
        }
        let state = obj["backendState"] as? String ?? "?"
        let rx = obj["rxBytes"] as? Int ?? -1
        let tx = obj["txBytes"] as? Int ?? -1
        let peers = obj["peers"] as? [[String: Any]] ?? []
        // summary 只在日志确实落盘时拼：状态每 2 秒轮询一次，级别被压到 info
        // 以上时不该做这份字符串工作。
        if Diag.isLogging(.verbose) {
            let summary = peers.prefix(4).map { p -> String in
                let ip = p["ip"] as? String ?? "?"
                let online = (p["online"] as? Bool ?? false) ? "on" : "off"
                let direct = (p["direct"] as? Bool ?? false) ? "direct" : "relay"
                let relay = p["relay"] as? String ?? ""
                return "\(ip)/\(online)/\(direct)\(relay.isEmpty ? "" : ":\(relay)")"
            }.joined(separator: " ")
            Diag.log(.verbose, "ts-status", "\(state) rx=\(rx) tx=\(tx) peers=\(peers.count) \(summary)")
        }
        healthLock.lock()
        lastBackendState = state
        // 只收在线的 peer，离线的拨过去只会超时
        lastPeerIPs = peers.filter { ($0["online"] as? Bool) == true }
            .compactMap { $0["ip"] as? String }
        healthLock.unlock()

        // 登录、peer 上线/开始广告 exit node、路由批准都会改变拓扑：
        // 用状态轮询（App 每 2s 一次）复核一次，变了就重算路由并重建
        // NE 设置。只在启动时读一次会让「后来才出现的 exit node / 路由」
        // 永远不生效。
        refreshTopologyIfNeeded(status: obj)
    }

    /// 状态拓扑变化 → 重算 prepare + 通知 MergedProvider 重建设置。
    /// 复用 `logStatus` 已经解析出的状态，避免一轮轮询生成两遍 JSON。
    private func refreshTopologyIfNeeded(status: [String: Any]) {
        let fingerprint = Self.topology(of: status)
        guard !fingerprint.isEmpty, fingerprint != lastTopology else { return }
        let previousRoutes = routes
        prepare(config: lastConfig)
        Diag.log(.info, "ts", "拓扑变化 -> 路由 \(previousRoutes.joined(separator: ",")) => \(routes.joined(separator: ",")) exit=\(exitNodeActive) peerRoutes=\(peerRoutes.joined(separator: ",")) prefsError=\(prefsError ?? "-")")
        networkChange?()
    }

    /// 与路由/选项相关的状态指纹：selfIPs、对端主路由、当前 exit node、
    /// prefs 应用状态。地址变化也包含在内（登录后从占位地址变真实地址）。
    static func topology(of status: [String: Any]) -> String {
        let ips = (status["selfIPs"] as? [String])?.sorted() ?? []
        let peers = (status["peerRoutes"] as? [String])?.sorted() ?? []
        let exit = status["exitNode"] as? [String: Any]
        let exitID = exit?["id"] as? String ?? ""
        let exitOnline = (exit?["online"] as? Bool) == true ? "on" : "off"
        let prefs = status["prefs"] as? [String: Any]
        let applied = (prefs?["applied"] as? Bool) == true ? "applied" : "pending"
        let error = prefs?["error"] as? String ?? ""
        let routeAll = (prefs?["routeAll"] as? Bool) == true ? "1" : "0"
        return ([ips.joined(separator: ","), "exit=\(exitID)/\(exitOnline)",
                 "peer=\(peers.joined(separator: ","))",
                 "prefs=\(applied)/\(routeAll)/\(error)"])
            .joined(separator: "|")
    }

    /// 主动测延迟：通过 tsnet 拨号到目标地址，测建连耗时。
    ///
    /// 目标取本机在 tailnet 里的一个对端地址；没有可用目标时返回 nil。
    func probeLatency(completion: @escaping (Double?) -> Void) {
        // 只有 backendState 为 Running 时拨号才有意义
        guard health() == true else { completion(nil); return }
        guard let target = probeTarget() else {
            healthLock.lock()
            let n = lastPeerIPs.count
            healthLock.unlock()
            Diag.log(.verbose, "latency", "TS 无可用探测目标（在线 peer \(n) 个）")
            completion(nil); return
        }

        let rt = runtime
        DispatchQueue.global(qos: .utility).async {
            completion(rt.probeLatency(target: target, timeoutMS: 3000))
        }
    }

    /// 探测目标：从已知 peers 里选一个在线的 100.x 地址。
    private func probeTarget() -> String? {
        healthLock.lock()
        let peers = lastPeerIPs
        healthLock.unlock()
        return peers.first
    }

    /// backendState 为 Running 才算可用。
    /// 登录中 / 需要登录 / 已停止都不可用——那种状态下转发必然失败。
    ///
    /// 没有任何状态记录时**主动查一次**：lastBackendState 原本只在收到
    /// 控制消息时更新，而扩展内部从不主动发这类消息，于是第一次调用
    /// 永远返回 nil——探测和 fallback 都被误判成「判断不了」。
    func health() -> Bool? {
        healthLock.lock()
        let known = lastBackendState
        healthLock.unlock()
        if let known { return known == "Running" }

        // 主动查一次并缓存
        guard let data = runtime.statusJSON() else { return nil }
        logStatus(data)
        healthLock.lock()
        let s = lastBackendState
        healthLock.unlock()
        guard let s else { return nil }
        return s == "Running"
    }

    /// 本节点的状态（直接从 NativeTSRuntime 读取）。
    private func statusDict() -> [String: Any] {
        guard let data = runtime.statusJSON(),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return [:]
        }
        return obj
    }
}

enum TailscaleEngineError: LocalizedError {
    case optionsFailed(String)

    var errorDescription: String? {
        switch self {
        case let .optionsFailed(message):
            return "Tailscale 客户端选项（exit-node/accept-routes）未能生效：\(message)"
        }
    }
}

/// 以锁保护的弱引用盒，供拨号器 `@Sendable` 栈提供者读取引擎当前栈
/// （引擎本身非 Sendable 且会随热更新重建，盒子随拨号器同生命周期）。
private final class TSStackBox: @unchecked Sendable {
    private let boxLock = NSLock()
    private weak var stored: TSEngine?

    var engine: TSEngine? {
        get {
            boxLock.lock(); defer { boxLock.unlock() }
            return stored
        }
        set {
            boxLock.lock(); stored = newValue; boxLock.unlock()
        }
    }
}
