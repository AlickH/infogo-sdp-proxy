import Foundation
import FlameShared
import Network
import NetworkExtension
import Darwin

/// 合并后的唯一 Provider：一条 packet flow + 分类器 + 若干节点引擎。
///
/// 引擎完全由配置档案里的 `proxies` 决定：SDP / WireGuard / Tailscale
/// 与其它代理节点平级，有节点就建引擎，规则匹配到哪个节点就走哪个。
/// 没有额外的「功能开关」。
final class MergedProvider: NEPacketTunnelProvider {
    var dispatcher: PacketDispatcher?
    var engines: [TunnelEngine] = []
    /// 已注册成流式拨号器的隧道引擎名（目前只有 WG）。热更新时按差集增删。
    var tunnelDialerNames: Set<String> = []
    /// 引擎名 → kind（sdp / wg / ts / …）。UI 靠它区分「扩展里到底有哪些
    /// 类型的引擎」，例如判断 Tailscale 引擎是否真的在跑。
    var engineKinds: [String: String] = [:]
    /// 热更新删除的引擎先排空旧连接，30 秒后再 stop。
    var drainingEngines: [TunnelEngine] = []
    let drainLock = NSLock()
    /// 上次应用的每节点配置，用于识别需要重建的 WG 节点。
    var lastEngineConfigs: [String: [String: Any]] = [:]
    /// 保护定时器、停止标志与通知观察者的生命周期锁，防止 stopTunnel 与异步回调竞态。
    let lifecycleLock = NSLock()
    var isStopped = false
    /// 配置热更新检查是否已激活（复用 diagTimer，不再单独创建第二个 1 秒定时器）。
    var configWatchActive = false
    var providerRefreshObserver: NSObjectProtocol?
    var pathMonitor: NWPathMonitor?
    var lastPathKey = ""
    /// 路径监控、1.5s 延迟重采样与整体去抖共用同一条串行队列；路径相关状态只在队列上读写。
    let pathMonitorQueue = DispatchQueue(label: "com.alick.flame.path")
    var pathResampleWorkItem: DispatchWorkItem?
    var pathRefreshWorkItem: DispatchWorkItem?
    var diagTimer: DispatchSourceTimer?
    /// rulesets 缓存目录与缓存文件的 vnode 事件监听（规则表重建的事件触发入口）。
    var ruleSetWatcher: RuleSetCacheWatcher?
    /// 四个定时刷新器（订阅/规则集、SDP token、企业资源表、GeoIP）的共享
    /// 调度器。注册与启停都只走这一个入口；日志标签仍是 provider/policy/
    /// token/geoip，排查时按老关键字过滤即可。
    let refresherScheduler = RefresherScheduler(logger: Diag.log)
    /// 上次读取的 config.json 修改时间，用于判断 UI 是否改了配置
    var lastConfigStamp: Date?
    /// 各引擎自述状态
    var engineStatus: [String: [String: Any]] = [:]
    /// MITM 运行时。统一创建一次、注入给共享流式引擎，供 state.json 报告状态（NSLock 保护跨线程读写）。
    private let mitmLock = NSLock()
    private var _mitmRuntime: MITMRuntime?
    var mitmRuntime: MITMRuntime? {
        get { mitmLock.lock(); defer { mitmLock.unlock() }; return _mitmRuntime }
        set { mitmLock.lock(); _mitmRuntime = newValue; mitmLock.unlock() }
    }
    var lastMITMConfigFingerprint: String = ""
    /// pcap 录制：数据面每包调用，启停走 App 消息。独立于 HTTP 抓包会话。
    let pcapSink = PcapSink()
    /// 上一次成功应用的网络设置指纹，用于跳过无意义的全量重建
    var appliedFingerprint: String?
    /// 运行中 tunnel network settings 实际生效的代理接管状态。
    /// 与 App 保存的期望值分开，避免把「已保存」当成「已生效」。
    var runtimeProxyApplied = false
    /// 成功下发网络设置的次数，供 state.json 判断 generation。
    var networkGeneration = 0
    let networkResetDebouncer = NetworkResetDebouncer(minInterval: 2.0)
    let networkResetLock = NSLock()
    var networkResetCount = 0
    var lastNetworkResetReason = ""
    var lastNetworkResetAt: TimeInterval = 0
    /// 诊断定时器计数，用于控制探测频率
    var probeTick = 0
    /// 自动选择组（url-test / fallback / smart）引用的节点名。
    ///
    /// 延迟数据只服务于这些组的成员选择。`select` 组由用户手动指定，
    /// 测了也不会自动切到最快节点，没必要测；未被任何组引用的节点同理。
    /// 集合在启动时算一次，配置变更后重建。
    var autoGroupMembers: Set<String> = []
    var autoGroupSpecs: [GroupProbeScheduler.GroupSpec] = [] {
        didSet {
            let maxInterval = autoGroupSpecs.map { $0.interval > 0 ? $0.interval : 300 }.max() ?? 300
            LatencyStore.shared.updateStaleWindow(maxGroupIntervalSec: maxInterval)
        }
    }
    let groupProbeScheduler = GroupProbeScheduler()
    var lastSelections: [String: String] = [:]
    var lastRouteMode: RoutingMode = .direct
    var lastGlobalProxy: String = ""
    /// 共享流式代理引擎（hev/lwIP 每进程仅单实例）。
    var streamEngine: StreamProxyEngine?
    /// 规则表重建的串行锁：定时兜底、vnode 事件、providers 通知与控制面都会
    /// 触发重建，并发进入会同时改指纹与策略组缓存。
    let ruleRefreshLock = NSLock()
    /// `refreshRuleTable` 输入指纹，未变化时跳过规则重建。
    var lastRuleInputs: String = ""
    /// `refreshRuleTable` 快速时间戳哨兵（profile/config/rulesets mtime + 引擎数），未变时跳过读盘与全量校验。
    var lastRuleRefreshStamp: String = ""
    /// 上次记录的 rematch 配置错误，避免刷屏。
    var lastRematchError: String?
    /// 缓存给 state.json 的 smartSnapshot（每 30s 刷新一次，实时视图走 IPC smart-stats）。
    var cachedSmartSnapshot: [String: Any] = [:]
    var lastSmartSnapshotAt: TimeInterval = 0

    // MARK: - 刷新器生命周期

    /// 把四个刷新器的周期任务注册到共享调度器。
    ///
    /// 注册幂等（同名任务以第一次注册为准），所以 startTunnel 重复调用不会
    /// 产生双份 timer。各自的首延迟/间隔保持改造前的值：订阅 60s/300s、
    /// 资源表 15s/600s、token 5s/60s、GeoIP 60s/6h。
    func registerRefreshers() {
        TokenRefresher.shared.schedule(on: refresherScheduler)
        PolicyRefresher.shared.schedule(on: refresherScheduler)
        ProviderRefresher.shared.schedule(on: refresherScheduler)
        GeoIPRefresher.shared.schedule(on: refresherScheduler)
    }

    /// **进程退出诊断**：扩展被外部终止时，stopTunnel 不一定被调用
    /// （SIGKILL 直接消失）。装上信号处理器 + atexit，把能捕获的退出原因
    /// 写进日志，用来区分「系统杀的」还是「自己崩的」。
    /// SIGKILL 无法捕获——所以**看不到记录本身就说明是 SIGKILL**。
    nonisolated(unsafe) static var diagnosticsInstalled = false

    static func installExitDiagnostics() {
        guard !diagnosticsInstalled else { return }
        diagnosticsInstalled = true
        atexit {
            Diag.log(.notify, "lifecycle", "进程 atexit 退出")
            Diag.flush()
            EventLog.flush()
        }
        // SIGPIPE 不能走“记录后 re-raise”：任何裸 socket 的 EPIPE 都会
        // 把整个 NE 进程杀掉。写入侧改用 SO_NOSIGPIPE（见 RealityTLS），
        // 这里再忽略一次作为进程级兜底。
        signal(SIGPIPE, SIG_IGN)
        for sig in [SIGTERM, SIGINT, SIGHUP, SIGQUIT] {
            signal(sig) { signo in
                // 信号 handler 里不能做锁/文件/日期格式化；只写 stderr。
                let message = "FlameNE received terminating signal\n"
                _ = message.withCString {
                    write(STDERR_FILENO, $0, strlen($0))
                }
                // 恢复默认处理并重新投递，让进程正常终止
                signal(signo, SIG_DFL)
                raise(signo)
            }
        }
        // 未捕获异常（Swift/ObjC）会在 abort 前走到这里
        NSSetUncaughtExceptionHandler { ex in
            let detail = "\(ex.name.rawValue) \(ex.reason ?? "")"
            Diag.log(.error, "lifecycle", "未捕获异常: \(detail)")
            EventLog.record(category: "lifecycle", severity: "error", title: "扩展未捕获异常", detail: detail)
            Diag.flush()
            EventLog.flush()
        }
    }

    override func startTunnel(options: [String: NSObject]? = nil,
                              completionHandler: @escaping (Error?) -> Void) {
        Self.installExitDiagnostics()
        lifecycleLock.lock()
        isStopped = false
        lifecycleLock.unlock()
        // 直连出口/DNS 上游要绑物理网卡。必须在建隧道之前解析：
        // 隧道一起来，全局 IPv4 主接口可能就变成 utun 了。
        PhysicalPath.shared.start()
        TrafficStatsStore.shared.reset()
        ProtocolErrorMetrics.reset()
        ProxyTransport.defaultPhysicalInterface = { PhysicalPath.shared.interface }
        ProxyTransport.defaultPhysicalInterfaceIndex = { PhysicalPath.shared.index }
        Gateway.configureParameters = { params, host in
            ProxyTransport.applyDefaultPhysicalInterface(to: params, host: host)
        }
        SwiftQUICConnection.defaultPhysicalInterface = { PhysicalPath.shared.interface }
        SwiftQUICConnection.defaultPhysicalInterfaceIndex = { PhysicalPath.shared.index }
        SwiftQUICConnection.diagnosticSink = { stage, msg in
            ProtocolErrorMetrics.record(protocol: "quic", stage: stage, error: msg)
            Diag.logRateLimited(.warning, "quic", key: "quic|\(stage)", window: 10,
                                "QUIC 异常 [\(stage)] \(msg)")
        }
        HTTP2Client.diagnosticSink = { stage, msg in
            ProtocolErrorMetrics.record(protocol: "h2", stage: stage, error: msg)
            Diag.logRateLimited(.warning, "h2", key: "h2|\(stage)", window: 10,
                                "HTTP/2 异常 [\(stage)] \(msg)")
        }
        SmuxSession.diagnosticSink = { stage, msg in
            ProtocolErrorMetrics.record(protocol: "singmux", stage: stage, error: msg)
            Diag.logRateLimited(.warning, "proxy", key: "smux|\(stage)", window: 10,
                                "Mux 异常 [\(stage)] \(msg)")
        }
        RealityTLSStream.setDefaultPhysicalInterfaceProvider { PhysicalPath.shared.index }
        SSHClient.setDefaultPhysicalInterfaceProvider { PhysicalPath.shared.index }
        DnsProxy.installDoHH2Factory { host, port, iface, onClose in
            DoHHTTP2ClientSession(host: host, port: port, iface: iface,
                                  skipVerify: DnsProxy.encryptedDNSSkipCertVerification,
                                  onClose: onClose)
        }
        if let smartURL = SharedStore.dataDirectory?.appendingPathComponent("smart-stats.json") {
            LatencyStore.shared.loadSmartSnapshot(from: smartURL)
        }
        if let hitsURL = SharedStore.ruleHitsURL {
            RuleHitStore.shared.load(from: hitsURL)
        }
        // 优先读 UI 写下的共享配置：这样改功能/策略不需要动 VPN 配置，
        // 也就不会触发 NetworkExtension 重建会话。
        let cfg = SharedStore.readConfig()
            ?? (protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration
            ?? [:]
        Self.applyRequestLogLimit(cfg)
        let profile = Self.loadProfile()
        let surge = SurgeRuntimeConfig.resolve(cfg: cfg, profile: profile)
        Diag.setLogLevel(surge.logLevel)
        if let dirtyWarning = Diag.checkAndMarkProcessStart() {
            Diag.log(.warning, "lifecycle", dirtyWarning)
            EventLog.record(category: "lifecycle", severity: "warning",
                            title: "检测到上次异常退出", detail: dirtyWarning)
        }
        do {
            let info = Bundle.main.infoDictionary
            let appVer = (info?["CFBundleShortVersionString"] as? String) ?? "?"
            let appBuild = (info?["CFBundleVersion"] as? String) ?? "?"
            let osVer = ProcessInfo.processInfo.operatingSystemVersionString
            #if arch(arm64)
            let arch = "arm64"
            #elseif arch(x86_64)
            let arch = "x86_64"
            #else
            let arch = "unknown"
            #endif
            let tcpStackName = (cfg["tcpStack"] as? String) ?? "default"
            let routeModeRaw = (cfg["mode"] as? String) ?? "rule"
            let mitmOn = (cfg["mitm"] as? [String: Any])?["enabled"] as? Bool ?? false
            let envSummary = "FlameNE v\(appVer)(\(appBuild)) macOS=\(osVer) arch=\(arch)"
                + " pid=\(getpid()) logLevel=\(Diag.currentLogLevel)"
                + " mode=\(routeModeRaw) tcpStack=\(tcpStackName)"
                + " mitm=\(mitmOn) ipv6=\(surge.ipv6 == true) findProcess=\(surge.findProcessMode)"
                + " proxies=\(profile.proxies.count) groups=\(profile.proxyGroups.count) rules=\(profile.rules.count)"
            Diag.log(.notify, "lifecycle", "启动环境: \(envSummary)")
            EventLog.record(category: "lifecycle", severity: "notify",
                            title: "隧道启动", detail: envSummary)
        }
        // rematch / sub-rules 配置写错必须在启动阶段失败：静默丢掉一条规则
        // 会让流量落到下一条（通常是 MATCH/DIRECT），用户看不出没生效。
        if let rematchError = Self.rematchConfigError(profile: profile) {
            Diag.log(.error, "rule", "rematch 配置无效：\(rematchError)")
            DialerRegistry.shared.removeAll()
            completionHandler(MergedProviderError.invalidRematch(rematchError))
            return
        }
        if let mismatch = DialerRegistry.catalogMismatch() {
            Diag.log(.warning, "proxy", mismatch)
        }
        let nodeSpecs = Self.resolveNodes(profile: profile, cfg: cfg)
        lastEngineConfigs = [:]
        for spec in nodeSpecs { lastEngineConfigs[spec.id] = spec.config }
        let initialSelections = (cfg["selections"] as? [String: String]) ?? [:]
        autoGroupMembers = Self.collectAutoGroupMembers(profile: profile, selections: initialSelections)
        autoGroupSpecs = Self.collectAutoGroupSpecs(profile: profile, selections: initialSelections)
        Diag.log(.notify, "merged", "启动节点: " + nodeSpecs.map { "\($0.id)/\($0.kind)" }.joined(separator: " ") +
                 " pid=\(getpid())")
        var built = buildEngines(nodeSpecs)
        if let stream = registerStreamProxies(profile: profile, cfg: cfg) {
            stream.setTCPStack(cfg["tcpStack"] as? String)
            built.append(stream)
        }
        // 链式配置（dialer-proxy / underlying-proxy）写错必须让启动失败并给出
        // 原因：静默跳过那个节点等于「用户以为走了前置，实际直连」。
        if let chainError = Self.chainConfigError(profile: profile) {
            Diag.log(.error, "proxy", chainError)
            DialerRegistry.shared.removeAll()
            completionHandler(MergedProviderError.invalidChain(chainError))
            return
        }
        let engineList = built
        guard !engineList.isEmpty else {
            completionHandler(MergedProviderError.noNodes)
            return
        }
        engines = engineList
        engineKinds = [:]
        for spec in nodeSpecs { engineKinds[spec.id] = spec.kind }
        if let streamEngine { engineKinds[streamEngine.name] = "stream" }

        // 先把三份配置摊平，再让每个引擎「只算路由、不起数据面」。
        // 顺序很关键：PacketDispatcher 的分类表和 buildSettings() 读的就是
        // prepare 填进去的 routes / excludeRoutes / addresses / DNS。
        // 若等到 start() 才填，includedRoutes 会是空数组，而 macOS 把
        // 「空 includedRoutes」当成「接管全部 IPv4 流量」，会装上默认路由，
        // 连 SDP 自己的网关地址（本该在 excludeRoutes 里）也一起吸进隧道，
        // 结果就是隧道显示已连接、三路流量全部出不去。
        // 每个引擎的配置来自它自己的节点规格（同一 kind 的多个节点各用各的）
        var configs: [String: [String: Any]] = [:]
        for spec in nodeSpecs { configs[spec.id] = spec.config }
        for engine in engineList {
            let c = configs[engine.name] ?? [:]
            // 只打非敏感值，便于核对配置来源
            func brief(_ v: Any) -> String {
                if let a = v as? [String] { return "[" + a.joined(separator: ",") + "]" }
                if let a = v as? [Any] { return "[" + a.map { "\($0)" }.joined(separator: ",") + "]" }
                return "\(v)"
            }
            let safe = c.filter { $0.key != "privateKey" && $0.key != "token" && $0.key != "authKey" }
                .sorted { $0.key < $1.key }
                .map { "\($0.key)=\(brief($0.value))" }
                .joined(separator: " ")
            Diag.log(.notify, "merged", "引擎 \(engine.name) 配置: \(safe)")
            engine.prepare(config: c)
        }
        // prepare 之后才有 tunnel 地址 / MTU / DNS；流式拨号器必须在这之后注册。
        syncTunnelStreamDialers(engineList)
        Diag.log(.notify, "merged", "路由规划 " +
                 engineList.map { "\($0.name)=\($0.routes.count)/排除\($0.excludeRoutes.count)" }
                     .joined(separator: " "))

        // 引擎的外联目标必须解析成真实 IP 并排除出隧道。
        //
        // 依据 `NEIPv4Settings.h` 对 excludedRoutes 的定义：
        //   "Traffic matching these routes will be routed through the current
        //    primary physical interface of the device."
        // 引擎自己发起的连接（SDP 网关 / WG 加密 UDP / TS controlplane）必须走这条
        // 物理路径，否则会被本隧道重新吸回来：握手每几秒重来一次、rx 恒为 0。
        //
        // SystemExtension 时代系统按每条 VPN 的 serverAddress 自动做这件事，
        // 合并成一条隧道后系统无从得知，只能在这里显式补。
        //
        // 注意解析只在启动时做一次并缓存：隧道起来之后系统 DNS 可能已被别的
        // VPN（假 IP 模式）接管，那时再解析会得到 198.18.x 这类不可路由的地址，
        // 反而把正确的排除项覆盖掉。
        // 用户配置的「跳过代理」列表 + 引擎外联目标，两类都要排除出隧道。
        //
        // skipProxy 相当于 Surge 的 skip-proxy：命中它的流量必须走物理
        // 网卡。这既是功能（访问本地设备、内网服务），也是**兜底安全阀**：
        // 万一规则都没命中，用户至少能靠它保住关键连通性。
        let skipProxy = (cfg["skipProxy"] as? [String]) ?? []
        // 「直连路由」和 skip-proxy 一样，必须进 excludedRoutes 才能走物理网卡。
        // 之前只读了 skipProxy，界面上的 directRoutes 实际被 NE 忽略了。
        let directRoutes = (cfg["directRoutes"] as? [String]) ?? []
        var extraExcludes = Self.resolveExcludes(for: engineList)
        for cidr in skipProxy + directRoutes where !extraExcludes.contains(cidr) {
            extraExcludes.append(cidr)
        }
        if !skipProxy.isEmpty {
            Diag.log(.notify, "merged", "skip-proxy " + skipProxy.joined(separator: " "))
        }
        if !directRoutes.isEmpty {
            Diag.log(.notify, "merged", "直连路由 " + directRoutes.joined(separator: " "))
        }
        Diag.log(.notify, "merged", "外联排除 " + (extraExcludes.isEmpty ? "无" : extraExcludes.joined(separator: " ")))

        let d = PacketDispatcher(flow: packetFlow)
        d.setPcapSink(pcapSink)
        d.setExtraExcludes(extraExcludes)
        // DNS 熔断后需要重新下发网络设置，才能让系统 DNS 失效我们、
        // 回到引擎自带的那份。这里注入一个「重下发」的入口。
        d.onSettingsDirty = { [weak self] reason in
            guard let self else { return }
            Diag.log(.notify, "merged", "重新下发网络设置：\(reason)")
            self.reapplySettings()
        }
        // 不再有「兜底引擎」：未命中任何规则或路由时一律直连。
        //
        // 原先兜底给 SDP，语义是「未命中全部交给企业网关」——只在企业
        // 内网场景成立。接管全部 DNS 后，互联网流量都会「未命中」，
        // 全塞给只能访问内网的引擎，结果就是整机断网。
        d.setSkipProxy(skipProxy)
        d.setExtraIncludes(surge.tunIncludedRoutes)
        let hostTuples = surge.hosts.map { ($0.host, $0.value) }
        d.setHosts(hostTuples, readEtcHosts: surge.readEtcHosts)
        HostsResolver.configureProxyHostOverride(entries: hostTuples, readEtcHosts: surge.readEtcHosts, enabled: surge.useLocalHostItemForProxy)
        d.setAlwaysRealIP(surge.alwaysRealIP)
        d.setIPv6Options(enabled: surge.ipv6, vifMode: surge.ipv6VIF)
        d.setAllowDNSSVCB(surge.allowDNSSVCB)
        d.setICMPForwarding(surge.icmpForwarding)
        DnsProxy.setEncryptedDNSSkipCertVerification(surge.encryptedDNSSkipCertVerification)
        DnsProxy.setEncryptedDNSFollowOutboundMode(surge.encryptedDNSFollowOutboundMode)
        DirectEgress.setKeepAliveInterval(surge.keepAliveInterval)
        DirectEgress.setTCPConcurrent(surge.tcpConcurrent)
        DirectEgress.setDefaultInterfaceName(surge.interfaceName)
        ProxyTransport.setKeepAliveInterval(surge.keepAliveInterval)
        ProxyTransport.setTCPConcurrent(surge.tcpConcurrent)
        ProxyTransport.setDefaultInterfaceName(surge.interfaceName)
        DialerRegistry.shared.setUnifiedDelay(surge.unifiedDelay)
        RequestLog.setFindProcessMode(surge.findProcessMode)
        RejectResponder.setShowErrorPageForReject(surge.showErrorPageForReject)
        ProtocolSniffer.shared.configureHostLists(forceHTTP: surge.forceHTTPEngineHosts, rawTCP: surge.rawTCPHosts, rawTCPKeywords: surge.rawTCPKeywords)
        d.setExcludeSimpleHostnames(surge.excludeSimpleHostnames)
        d.setHijackDNS(surge.hijackDNS)
        d.setOutboundDomains(Self.allOutboundDomains(profile: profile, cfg: cfg))
        d.setCustomDNSUpstreams((cfg["dnsUpstreams"] as? [String]) ?? [])
        d.setDNSPolicy((cfg["dnsPolicy"] as? [String]) ?? [])
        Self.applyDNSFallback(d, cfg: cfg)
        d.setDNSMode((cfg["dnsMode"] as? String) ?? (((cfg["dnsUpstreams"] as? [String]) ?? []).isEmpty ? "system" : "custom"))
        d.setFakeIPv6Enabled((cfg["fakeIPv6"] as? Bool) == true)
        d.register(engineList)
        // 用户规则优先于引擎自带路由。
        // 明确记录「有没有规则」：规则为空和规则里带 FINAL→reject 是
        // 完全不同的行为（后者会丢弃所有未命中流量），日志里必须能区分。
        let ruleEngine = Self.buildRuleEngine(cfg: cfg, engines: engineList, stream: streamEngine)
        if ruleEngine == nil {
            Diag.log(.notify, "rule", "无用户规则，按引擎路由 + 兜底引擎分发")
        }
        d.setRuleEngine(ruleEngine)
        lastSelections = initialSelections
        lastRouteMode = Self.routingMode(cfg)
        lastGlobalProxy = (cfg["globalProxy"] as? String)?.trimmingCharacters(in: .whitespaces) ?? ""
        DnsProxy.setProxiedEncryptedDNSHandler(Self.makeProxiedEncryptedDNSHandler(
            ruleEngine: ruleEngine,
            routingMode: lastRouteMode,
            globalProxy: lastGlobalProxy,
            outboundDomains: Self.outboundServerDomains(profile: profile),
            dnsUpstreams: (cfg["dnsUpstreams"] as? [String]) ?? []
        ))
        nonisolated(unsafe) weak var weakSelf = self
        LatencyStore.shared.onReprobeRequested = { node in
            weakSelf?.streamEngine?.probeSingle(policy: node)
        }
        let failoverResolver = Self.makeSmartFailoverResolver(
            profile: profile, selections: initialSelections)
        streamEngine?.setSmartFailoverResolver(failoverResolver)
        LocalProxyServer.shared.setSmartFailoverResolver(failoverResolver)
        // 本地代理与 TUN 共用同一份规则引擎：两条路径判定必须一致。
        // 它在 NE 里，主 App 退出不影响；自身出站在隧道之外，不会回环。
        let ruleLines = Self.ruleLines(profile: profile, cfg: cfg)
        // MITM 运行时：解析配置、加载 CA、按需创建抓包存储。
        // 任何一步失败都降级为「未启用」，不能让隧道起不来。
        let runtime = MITMRuntime(
            cfg: cfg,
            ruleLines: ruleLines,
            sessionsRoot: SharedStore.dataDirectory?
                .appendingPathComponent("mitm-capture", isDirectory: true),
            caDirectory: SharedStore.dataDirectory?
                .appendingPathComponent("mitm", isDirectory: true),
            log: { message in Diag.log(.info, "mitm", message) })
        mitmRuntime = runtime
        lastMITMConfigFingerprint = Self.mitmConfigFingerprint(cfg: cfg, ruleLines: ruleLines)
        streamEngine?.setMITMRuntime(runtime)
        Self.installECHStrip(runtime: runtime, dispatcher: d)
        LocalProxyServer.shared.setMITMRuntime(runtime)
        LocalProxyServer.shared.configure(
            ruleEngine: ruleEngine,
            uaRules: lastRouteMode == .rule ? UserAgentRules.compile(from: ruleLines) : [],
            skipProxy: skipProxy,
            directRoutes: directRoutes,
            excludeSimpleHostnames: surge.excludeSimpleHostnames,
            udpNotSupportedBehaviour: surge.udpPolicyNotSupportedBehaviour,
            quicBlockMode: surge.blockQUICMode,
            quicBlockPolicies: Self.quicBlockPolicies(profile: profile),
            udpDisabledPolicies: Self.udpDisabledPolicies(profile: profile),
            resolveDirect: { [weak d] host in d?.resolveDirectIPv4(host) })
        let localProxy = LocalProxySettings.parse(cfg["localProxy"] as? [String: Any])
        for issue in localProxy.issues { Diag.log(.warning, "proxy", issue) }
        LocalProxyServer.shared.setLocalProxySettings(localProxy.settings)
        LocalProxyServer.shared.start()
        nonisolated(unsafe) weak var ecWeakSelf = self
        ExternalController.shared.configure(
            address: cfg["externalController"] as? String,
            secret: cfg["externalControllerSecret"] as? String,
            webDashboard: (cfg["externalControllerWebDashboard"] as? Bool) ?? false,
            tlsEnabled: (cfg["externalControllerTLS"] as? Bool) ?? false,
            tlsIdentityProvider: { bindHost in
                ecWeakSelf?.makeExternalControllerTLSIdentity(bindHost: bindHost)
            },
            backend: self)
        // 四个定时刷新器统一交给 RefresherScheduler：注册与启停只有一个入口，
        // 重复调用幂等（不会出现双份 timer），stop 时统一取消。
        //
        // 它们都必须在 NE 里，而不是主 App：
        // - token 续期：主 App 退出后仍能续，SDP 节点不会因 token 过期而失效；
        // - 企业资源表：数据面依赖（resid 映射），主 App 退出后不能停止更新；
        // - 订阅与规则集：首次拉取仍由主 App 做（NE 刚起时网络与 DNS 都没就绪，
        //   拉取会全部超时），这里负责之后的续期；
        // - GeoIP：数据面依赖（GEOIP 规则），且 NE 在隧道之外，自身出站不会被
        //   自己的 utun 吞掉，主 App 只做首次手动触发。
        registerRefreshers()
        refresherScheduler.start()
        // DIRECT 出口就是这条共享引擎：它已经有 hev（用户态 TCP 栈），
        // 直连流量在这里终结后由 DirectEgress 绑物理网卡拨出去。
        // 没有流式代理时它是 nil——那种配置下 DIRECT 只能靠 excludedRoutes
        // 让目的地址根本不进隧道（见 buildSettings）。
        d.setDirectEngine(streamEngine)
        DirectEgress.setDNSResolver { [weak d] host in
            d?.resolveDirectIPv4(host).map { IPPrefix.string($0) }
        }
        dispatcher = d
        // 路径回调可能立刻触发 refreshExcludesForPath，必须在 dispatcher 就绪后再启动监控。
        startPathMonitor()

        // 配置变更检查：config.json 变了就热应用。不能高频扫（无谓 IO），
        // 1 秒足够——功能开关不是要求毫秒级响应的操作。
        //
        // 注意：**没有心跳**。UI 判断隧道状态用 NEVPNStatus，那是系统给的
        // 实时值，不需要扩展持续写文件自证活着（扩展一死文件就再也不更新，
        // 靠它判断存活必然失真）。state.json 只为展示引擎细节而写。
        // 记录启动时读到的配置 mtime：首轮心跳不能把“启动时刚读过的配置”
        // 再当成一次变更，否则每次拉起隧道都会多一次热应用/网络设置下发。
        if let url = SharedStore.configURL,
           let attrs = try? FileManager.default.attributesOfItem(atPath: url.path),
           let stamp = attrs[.modificationDate] as? Date {
            lastConfigStamp = stamp
        }
        // 注意：heartbeatTimer 推迟到首次 setTunnelNetworkSettings 和引擎启动完成后
        // 再创建并立刻 resume，避免启动失败或提前 stopTunnel 时释放仍处于挂起态的
        // DispatchSourceTimer 触发 libdispatch SIGTRAP 崩溃。

        diagTimer = DispatchSource.makeTimerSource(queue: .global(qos: .utility))
        diagTimer?.schedule(deadline: .now() + 0.1, repeating: 1)
        let observer = NotificationCenter.default.addObserver(
            forName: .neProvidersRefreshed, object: nil, queue: nil) { [weak self] _ in
                guard let self else { return }
                let cfg = SharedStore.readConfig() ?? [:]
                if self.streamEngine != nil {
                    let profile = Self.loadProfile()
                    _ = self.registerStreamProxies(profile: profile, cfg: cfg)
                    self.dispatcher?.setOutboundDomains(Self.allOutboundDomains(profile: profile, cfg: cfg))
                    self.syncTunnelStreamDialers(self.engines)
                    self.ruleRefreshLock.lock()
                    self.lastRuleInputs = ""
                    self.lastRuleRefreshStamp = ""
                    self.ruleRefreshLock.unlock()
                    self.refreshRuleTable()
                    self.groupProbeScheduler.reset()
                } else if let json = try? JSONSerialization.data(withJSONObject: cfg),
                          let text = String(data: json, encoding: .utf8) {
                    self.applyConfiguration(text) { _ in
                        self.groupProbeScheduler.reset()
                    }
                }
            }
        lifecycleLock.lock()
        if let oldObs = providerRefreshObserver {
            NotificationCenter.default.removeObserver(oldObs)
        }
        providerRefreshObserver = observer
        lifecycleLock.unlock()
        diagTimer?.setEventHandler { [weak self] in
            guard let self else { return }
            if self.lifecycleLock.withLock({ self.configWatchActive && !self.isStopped }) {
                self.consumeConfigIfChanged()
            }
            let liveBytes = self.currentTrafficBytes()
            TrafficStatsStore.shared.tick(globalUp: liveBytes.up, globalDown: liveBytes.down)
            // 实时速率与连接数已走内存 IPC（live-metrics），state.json 改为每 15 秒写一次，
            // 避免每秒全量序列化 + 原子写盘 + chmod 消耗 CPU 并频繁唤醒主 App 读盘。
            // state.json 只供诊断面板（NEStateStore 文件事件监听）读取，验收口径允许 15 秒滞后。
            if self.probeTick == 0 || self.probeTick % 15 == 0 {
                self.publishState()
            }
            self.probeTick += 1
            if self.probeTick == 1 || self.probeTick % 2 == 0 {
                // 各引擎的健康状态供 state.json 与组探测使用，每 2 秒刷新一次。
                for e in self.engines { e.logStatus("periodic") }
                // 流式上游在这一层探测：按组级 interval / lazy 调度并跨组去重
                if let streamEngine = self.streamEngine {
                    let dueNodes = self.groupProbeScheduler.dueNodes(
                        groups: self.autoGroupSpecs,
                        defaultInterval: 300,
                        now: Date(),
                        hitTimestamp: { LatencyStore.shared.lastGroupHitTimestamp($0) }
                    )
                    if !dueNodes.isEmpty {
                        let filtered = dueNodes.filter {
                            !StreamProxyEngine.probeExcludedTypes.contains(DialerRegistry.shared.type(of: $0))
                        }
                        streamEngine.probeNodes(filtered)
                    }
                }
                // 写回系统失败（writePackets 返回 false）只能在这里看到：
                // 它发生在分类器里，不在任何引擎的 logStatus 路径上。
                self.dispatcher?.logWriteFailures()
            }
            // 规则表由 rulesets 目录/缓存文件的 vnode 事件驱动重建（见 RuleSetCacheWatcher），
            // 这里保留启动首拍一次与 30 秒兜底：监听建不起来或事件丢失时仍能收敛。
            if self.probeTick == 1 || self.probeTick % 30 == 0 {
                self.refreshRuleTable()
                self.ruleSetWatcher?.refresh()
            }
            // 流映射与三层隧道记录的回收是全表过滤，降到每 10 秒一次。
            if self.probeTick % 10 == 0 {
                self.dispatcher?.sweepFakeIPs()
                self.logPerfSummary()
            }
            // 延迟探测：每 20 秒一次（这里每 1 秒进来，用计数控制）。
            if self.probeTick % 20 == 0 { self.dispatcher?.probeLatencies() }
            if self.probeTick % 300 == 0,
               let smartURL = SharedStore.dataDirectory?.appendingPathComponent("smart-stats.json") {
                LatencyStore.shared.saveSmartSnapshot(to: smartURL)
            }
            if self.probeTick % 30 == 0,
               let hitsURL = SharedStore.ruleHitsURL {
                RuleHitStore.shared.save(to: hitsURL)
            }
        }
        diagTimer?.resume()

        // rulesets 缓存目录/文件的变化走 vnode 事件（App 下载规则集后立即重建规则表），
        // 30 秒兜底轮询在 diagTimer 里。
        let watcher = RuleSetCacheWatcher { [weak self] in
            guard let self else { return }
            guard self.lifecycleLock.withLock({ !self.isStopped }) else { return }
            self.refreshRuleTable()
        }
        lifecycleLock.lock()
        let previousWatcher = ruleSetWatcher
        ruleSetWatcher = watcher
        lifecycleLock.unlock()
        previousWatcher?.stop()
        watcher.start()

        // Tailscale 登录后才会拿到真实 100.x 地址，那时引擎会回调这里重建设置
        for engine in engineList {
            engine.setNetworkChangeHandler { [weak self] in
                self?.reapplySettings(configs: configs)
            }
        }

        // 必须先建立虚拟网卡，再启动引擎的读写循环
        let settings = d.buildSettings(takeover: Self.takeoverMode(cfg))
        applyRuntimeProxy(to: settings, cfg: cfg)
        let fingerprint = networkFingerprint(d, cfg: cfg)
        setTunnelNetworkSettings(settings) { [weak self] error in
            guard let self = self else { return }
            self.lifecycleLock.lock()
            let alreadyStopped = self.isStopped
            self.lifecycleLock.unlock()
            if alreadyStopped {
                completionHandler(error)
                return
            }
            if let error = error {
                Diag.log(.error, "merged", "应用网络设置失败: \(error.localizedDescription)")
                self.cleanupAfterStartFailure()
                completionHandler(error)
                return
            }
            self.appliedFingerprint = fingerprint
            self.runtimeProxyApplied = Self.appliesNESystemProxy(cfg)
            self.networkGeneration += 1
            // 网络设置已应用，198.18.0.2 挂在 utun 上，此时才能 bind:53
            d.startDNS()
            let deadline = (cfg["dnsDeadline"] as? NSNumber)?.doubleValue
            let cooldown = (cfg["dnsCooldown"] as? NSNumber)?.doubleValue
            d.setDNSTiming(deadline: deadline, cooldown: cooldown)
            d.setDNSServeStale((cfg["dnsServeStale"] as? Bool) ?? true)
            d.setDNSFallbackPhysical((cfg["dnsFallbackPhysical"] as? Bool) == true)
            d.start(configs: configs) { startError in
                if let startError = startError {
                    Diag.log(.error, "merged", "引擎启动失败: \(startError.localizedDescription)")
                    EventLog.record(category: "lifecycle", severity: "error",
                                    title: "引擎启动失败", detail: startError.localizedDescription)
                    self.cleanupAfterStartFailure()
                } else {
                    let readyText = engineList.map { "\($0.name)=\($0.routes.count)路由" }.joined(separator: " ")
                    Diag.log(.notify, "merged", "全部引擎已就绪 \(readyText)")
                    EventLog.record(category: "lifecycle", severity: "notify",
                                    title: "隧道就绪", detail: readyText)
                    if let rt = self.mitmRuntime, !rt.issues.isEmpty {
                        let summary = rt.issues.prefix(3).map(\.message).joined(separator: "；")
                        EventLog.record(category: "mitm", severity: "warning",
                                        title: "MITM 配置告警（\(rt.issues.count) 项）", detail: summary)
                    }
                    self.startHeartbeatTimerIfActive()
                }
                completionHandler(startError)
            }
        }
    }

    override func handleAppMessage(_ messageData: Data,
                                   completionHandler: ((Data?) -> Void)? = nil) {
        // 热更新协议：形如 `apply:<json>`，用于在不重建隧道的前提下
        // 增删功能引擎。功能开关走这里，而不是改 VPN 配置——
        // 后者会让 NetworkExtension 重建会话（日志为 Plugin failed），
        // 表现就是每切一次开关整条隧道断一次。
        if let text = String(data: messageData, encoding: .utf8),
           text.hasPrefix(Self.applyPrefix) {
            let payload = String(text.dropFirst(Self.applyPrefix.count))
            applyConfiguration(payload) { result in
                completionHandler?(result.data(using: .utf8))
            }
            return
        }
        // UI 通过这个通道读隧道自述状态，不必去碰 NETunnelProviderManager。
        if let text = String(data: messageData, encoding: .utf8),
           text == Self.statusCommand {
            let json = statusJSON()
            completionHandler?(Data(json.utf8))
            return
        }
        // 抓包会话的运行时启停。单独走消息，不复用 apply: 配置热更新——
        // 后者会重建引擎/网络设置，为了开关抓包不值得。
        if let text = String(data: messageData, encoding: .utf8) {
            // 打断单条连接：界面右键「打断连接」。id 是 relay id。
            if text.hasPrefix("close-connection:") {
                let id = String(text.dropFirst("close-connection:".count))
                completionHandler?(Self.jsonReply(["closed": closeConnection(id: id)]))
                return
            }
            if text.hasPrefix("set-wifi-ssid:") {
                let ssid = String(text.dropFirst("set-wifi-ssid:".count))
                TrafficStatsStore.shared.setWiFiSSID(ssid)
                completionHandler?(Self.jsonReply(["ok": true]))
                return
            }
            switch text {
            case "capture-start":
                let name = mitmRuntime?.startCaptureSession() ?? ""
                completionHandler?(Self.jsonReply(["session": name]))
                return
            case "capture-stop":
                _ = mitmRuntime?.stopCaptureSession()
                completionHandler?(Self.jsonReply(["ok": true]))
                return
            case "capture-status":
                let name = mitmRuntime?.activeCaptureSession ?? ""
                completionHandler?(Self.jsonReply(["session": name]))
                return
            case "pcap-start":
                let directory = SharedStore.dataDirectory?
                    .appendingPathComponent("pcap", isDirectory: true)
                if let dir = directory, let snap = pcapSink.start(directory: dir) {
                    completionHandler?(Self.jsonReply([
                        "file": snap.file ?? "",
                        "startedAt": snap.startedAt,
                        "maxBytes": Int(snap.maxBytes),
                        "maxDuration": Int(snap.maxDuration),
                    ]))
                } else {
                    completionHandler?(Self.jsonReply(["file": ""]))
                }
                return
            case let cmd where cmd.hasPrefix("pcap-start:"):
                let payload = String(cmd.dropFirst("pcap-start:".count))
                    .trimmingCharacters(in: .whitespacesAndNewlines)
                var maxBytes = PcapRecorder.defaultMaxFileBytes
                var maxDuration = PcapRecorder.defaultMaxDurationSeconds
                if let data = payload.data(using: .utf8),
                   let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
                    if let n = obj["maxBytes"] as? NSNumber {
                        maxBytes = n.uint64Value
                    }
                    if let d = obj["maxDuration"] as? NSNumber {
                        maxDuration = d.doubleValue
                    }
                }
                let directory = SharedStore.dataDirectory?
                    .appendingPathComponent("pcap", isDirectory: true)
                if let dir = directory,
                   let snap = pcapSink.start(
                    directory: dir,
                    maxFileBytes: maxBytes,
                    maxDurationSeconds: maxDuration
                   ) {
                    completionHandler?(Self.jsonReply([
                        "file": snap.file ?? "",
                        "startedAt": snap.startedAt,
                        "maxBytes": Int(snap.maxBytes),
                        "maxDuration": Int(snap.maxDuration),
                    ]))
                } else {
                    completionHandler?(Self.jsonReply(["file": ""]))
                }
                return
            case "pcap-stop":
                if let result = pcapSink.stop() {
                    completionHandler?(Self.jsonReply([
                        "file": result.file?.lastPathComponent ?? "",
                        "bytes": Int(result.bytes),
                        "packets": Int(result.packets),
                        "dropped": result.dropped,
                        "duration": result.duration,
                        "stopReason": result.stopReason,
                    ]))
                } else {
                    completionHandler?(Self.jsonReply([
                        "file": "",
                        "bytes": 0,
                        "packets": 0,
                        "dropped": 0,
                        "duration": 0,
                        "stopReason": "manual",
                    ]))
                }
                return
            case "pcap-status":
                let st = pcapSink.statusSnapshot()
                completionHandler?(Self.jsonReply([
                    "active": st.active,
                    "file": st.file,
                    "packets": Int(st.packets),
                    "bytes": Int(st.bytes),
                    "dropped": st.dropped,
                    "startedAt": st.startedAt,
                    "elapsed": st.elapsed,
                    "maxBytes": Int(st.maxBytes),
                    "maxDuration": Int(st.maxDuration),
                    "lastStopReason": st.lastStopReason,
                ]))
                return
            case "live-metrics":
                let traffic = currentTrafficBytes()
                let mem = Self.residentMemoryBytes()
                let streamMetrics = streamEngine?.metrics() ?? [:]
                completionHandler?(Self.jsonReply([
                    "updatedAt": Date().timeIntervalSince1970,
                    "startedAt": TrafficStatsStore.shared.startedAtTimestamp,
                    "up": traffic.up,
                    "down": traffic.down,
                    "activeTcpConnections": streamMetrics["activeTcpConnections"] ?? 0,
                    "activeUDPFlows": streamMetrics["activeUDPFlows"] ?? 0,
                    "memoryBytes": mem,
                    "requestCount": RequestLog.shared.count,
                    "activeRequestCount": RequestLog.shared.activeCount,
                ]))
                return
            case "traffic-stats":
                completionHandler?(Self.jsonReply(TrafficStatsStore.shared.snapshot()))
                return
            case "lan-proxy-clients":
                completionHandler?(Self.jsonReply(LocalProxyServer.shared.snapshotLANClients()))
                return
            case "lan-proxy-clients-clear":
                LocalProxyServer.shared.clearOfflineLANClients()
                completionHandler?(Self.jsonReply(["ok": true]))
                return
            case let cmd where cmd.hasPrefix("lan-proxy-client-remove:"):
                let ip = String(cmd.dropFirst("lan-proxy-client-remove:".count))
                    .trimmingCharacters(in: .whitespacesAndNewlines)
                if !ip.isEmpty {
                    LocalProxyServer.shared.removeLANClient(ip: ip)
                }
                completionHandler?(Self.jsonReply(["ok": true]))
                return
            case "lan-gateway-clients":
                completionHandler?(Self.jsonReply(LANGatewayClientTracker.shared.snapshot()))
                return
            case "lan-gateway-clients-clear":
                LANGatewayClientTracker.shared.clearOffline()
                completionHandler?(Self.jsonReply(["ok": true]))
                return
            case let cmd where cmd.hasPrefix("lan-gateway-client-remove:"):
                let ip = String(cmd.dropFirst("lan-gateway-client-remove:".count))
                    .trimmingCharacters(in: .whitespacesAndNewlines)
                if !ip.isEmpty {
                    LANGatewayClientTracker.shared.remove(ip: ip)
                }
                completionHandler?(Self.jsonReply(["ok": true]))
                return
            case "requests":
                // 实时请求列表（含瞬时速率）：只在内存里，不落到 state.json。
                completionHandler?(Self.jsonReply(RequestLog.shared.liveSnapshot()))
                return
            case "mitm-transactions":
                // 实时 MITM 事务列表（最近 200 条，含 hasPreview 标记）。
                completionHandler?(Self.jsonReply(mitmRuntime?.transactions.snapshot(limit: 200) ?? []))
                return
            case "smart-stats":
                completionHandler?(Self.jsonReply(LatencyStore.shared.smartSnapshot()))
                return
            case "smart-reset":
                LatencyStore.shared.resetSmartStats()
                cachedSmartSnapshot = [:]
                lastSmartSnapshotAt = 0
                if let smartURL = SharedStore.dataDirectory?.appendingPathComponent("smart-stats.json") {
                    try? FileManager.default.removeItem(at: smartURL)
                }
                publishState()
                completionHandler?(Self.jsonReply(["ok": true]))
                return
            case "mitm-generate-ca":
                guard let caDir = SharedStore.dataDirectory?
                    .appendingPathComponent("mitm", isDirectory: true) else {
                    completionHandler?(Self.jsonReply(["error": "共享容器目录不可用"]))
                    return
                }
                let certURL = caDir.appendingPathComponent("ca-cert.pem")
                let legacyKeyURL = caDir.appendingPathComponent("ca-key.pem")
                switch MITMRuntime.regenerateCA(
                    certURL: certURL,
                    legacyKeyURL: legacyKeyURL,
                    log: { message in Diag.log(.info, "mitm", message) }
                ) {
                case .success:
                    // 热重建 MITMRuntime 让新 CA 立即生效（无需重连隧道）。
                    if let d = dispatcher {
                        let cfg = SharedStore.readConfig() ?? [:]
                        let profile = Self.loadProfile()
                        let ruleLines = Self.ruleLines(profile: profile, cfg: cfg)
                        let newRuntime = MITMRuntime(
                            cfg: cfg,
                            ruleLines: ruleLines,
                            sessionsRoot: SharedStore.dataDirectory?
                                .appendingPathComponent("mitm-capture", isDirectory: true),
                            caDirectory: caDir,
                            log: { message in Diag.log(.info, "mitm", message) })
                        mitmRuntime = newRuntime
                        lastMITMConfigFingerprint = Self.mitmConfigFingerprint(cfg: cfg, ruleLines: ruleLines)
                        streamEngine?.setMITMRuntime(newRuntime)
                        Self.installECHStrip(runtime: newRuntime, dispatcher: d)
                        LocalProxyServer.shared.setMITMRuntime(newRuntime)
                        ExternalController.shared.reloadTLSListenerIfNeeded()
                    }
                    publishState()
                    completionHandler?(Self.jsonReply([
                        "ok": true,
                        "caCertificatePath": certURL.path,
                    ]))
                case .failure(let error):
                    completionHandler?(Self.jsonReply(["error": error.localizedDescription]))
                }
                return
            default:
                if text == "mitm-breakpoints" {
                    completionHandler?(Self.jsonReply(Self.mitmBreakpointsReply()))
                    return
                }
                if text.hasPrefix("mitm-breakpoint-resolve:") {
                    let rawJSON = String(text.dropFirst("mitm-breakpoint-resolve:".count))
                    var ok = false
                    if let data = rawJSON.data(using: .utf8),
                       let decision = try? JSONDecoder().decode(BreakpointDecisionPayload.self, from: data) {
                        ok = BreakpointCoordinator.shared.resolve(decision)
                    }
                    completionHandler?(Self.jsonReply(["ok": ok]))
                    return
                }
                if text.hasPrefix("mitm-transactions:") {
                    let rawRev = String(text.dropFirst("mitm-transactions:".count))
                        .trimmingCharacters(in: .whitespacesAndNewlines)
                    let since = rawRev.isEmpty ? nil : UInt64(rawRev)
                    let data = mitmRuntime?.transactions.snapshotJSONData(limit: 200, sinceRevision: since)
                        ?? Data("{\"revision\":0,\"items\":[]}".utf8)
                    completionHandler?(data)
                    return
                }
                if text.hasPrefix("mitm-transaction-detail:") || text.hasPrefix("mitm-transaction-detail ") {
                    let rawID = String(text.dropFirst("mitm-transaction-detail:".count))
                        .trimmingCharacters(in: .whitespacesAndNewlines)
                    if let uuid = UUID(uuidString: rawID),
                       let detail = mitmRuntime?.transactions.detailSnapshot(uuid)
                        ?? TransactionStore.shared.detailSnapshot(uuid) {
                        completionHandler?(Self.jsonReply(detail))
                    } else {
                        completionHandler?(Self.jsonReply(["error": "not_found"]))
                    }
                    return
                }
                if text.hasPrefix("request-events:") {
                    let rawID = String(text.dropFirst("request-events:".count))
                        .trimmingCharacters(in: .whitespacesAndNewlines)
                    if let uuid = UUID(uuidString: rawID),
                       let events = RequestLog.shared.eventsSnapshot(id: uuid) {
                        completionHandler?(Self.jsonReply(events))
                    } else {
                        completionHandler?(Self.jsonReply([]))
                    }
                    return
                }
                if text.hasPrefix("mitm-export-p12:") {
                    let password = String(text.dropFirst("mitm-export-p12:".count))
                    let result: Result<Data, Error>
                    if let runtime = mitmRuntime, runtime.caCertificatePath != nil {
                        result = runtime.exportPKCS12(password: password)
                    } else if let certURL = SharedStore.dataDirectory?
                        .appendingPathComponent("mitm", isDirectory: true)
                        .appendingPathComponent("ca-cert.pem") {
                        result = MITMRuntime.exportCAPKCS12(certURL: certURL, password: password)
                    } else {
                        result = .failure(NSError(
                            domain: MITMTLSErrorDomain, code: 1,
                            userInfo: [NSLocalizedDescriptionKey: "尚未生成 MITM CA 证书"]))
                    }
                    switch result {
                    case .success(let p12):
                        completionHandler?(Self.jsonReply(["p12": p12.base64EncodedString()]))
                    case .failure(let error):
                        completionHandler?(Self.jsonReply(["error": error.localizedDescription]))
                    }
                    return
                }
                break
            }
        }
        guard let d = dispatcher else { completionHandler?(nil); return }
        d.handleMessage(messageData) { reply in
            completionHandler?(reply)
        }
    }

    static let applyPrefix = "apply:"
    static let statusCommand = "tunnel-status"

    func resetNetworkState(reason: String, triggerProbe: Bool = true) {
        guard networkResetDebouncer.shouldTrigger() else {
            Diag.log(.verbose, "merged", "网络复位去抖跳过（reason=\(reason)）")
            return
        }
        let counts = streamEngine?.resetForNetworkChange() ?? (0, 0)
        dispatcher?.resetDNSForNetworkChange()
        var l3ResetCount = 0
        for engine in engines {
            if let streamEngine, engine === streamEngine { continue }
            engine.resetForNetworkChange()
            l3ResetCount += 1
        }

        networkResetLock.lock()
        networkResetCount += 1
        lastNetworkResetReason = reason
        lastNetworkResetAt = Date().timeIntervalSince1970
        let total = networkResetCount
        networkResetLock.unlock()

        let resetMsg = "reason=\(reason), count=\(total), tcp=\(counts.0), udp=\(counts.1), l3=\(l3ResetCount)"
        Diag.log(.notify, "merged", "网络状态复位（\(resetMsg)）")
        EventLog.record(category: "network", severity: "notify", title: "网络状态复位", detail: resetMsg)
        if triggerProbe {
            DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + 2) { [weak self] in
                guard let self else { return }
                self.lifecycleLock.lock()
                let stopped = self.isStopped
                self.lifecycleLock.unlock()
                guard !stopped else { return }
                self.streamEngine?.probeAll(autoGroupMembers: self.autoGroupMembers)
            }
        }
    }

    override func sleep(completionHandler: @escaping () -> Void) {
        completionHandler()
    }

    override func wake() {
        resetNetworkState(reason: "wake", triggerProbe: true)
    }

    /// 应用「最近请求保留条数」。设置页改完写进共享配置，NE 启动与热更新时读。
    static func applyRequestLogLimit(_ cfg: [String: Any]) {
        let limit = (cfg["requestLogLimit"] as? NSNumber)?.intValue
            ?? RequestLog.defaultLimit
        RequestLog.shared.setLimit(limit)
    }

    static func jsonReply(_ dict: [String: Any]) -> Data {
        (try? JSONSerialization.data(withJSONObject: dict)) ?? Data("{}".utf8)
    }

    static func jsonReply(_ array: [[String: Any]]) -> Data {
        (try? JSONSerialization.data(withJSONObject: array)) ?? Data("[]".utf8)
    }

    /// 隧道自述状态：UI 只读这个，不访问 NetworkExtension。
    func statusJSON() -> String {
        let dict: [String: Any] = [
            "running": true,
            "engines": engines.map { ["name": $0.name, "kind": engineKinds[$0.name] ?? "unknown"] },
        ]
        guard let data = try? JSONSerialization.data(withJSONObject: dict),
              let text = String(data: data, encoding: .utf8) else { return "{}" }
        return text
    }

    /// 串行化 `applyConfiguration`，避免定时监控 / XPC / ExternalController / 订阅刷新并发交错重建引擎。
    private let applyConfigQueue = DispatchQueue(label: "com.alick.flame.merged.apply", qos: .userInitiated)

    /// 合并代理节点服务器域名与域名型 DNS 上游（DoH/DoT/DoQ、fallback、dnsPolicy），
    /// 保证它们在 DNS 阶段永远返回真实 IP，不落入 fake-IP 回环。
    static func allOutboundDomains(profile: Profile, cfg: [String: Any]) -> [String] {
        var seen = Set<String>()
        var out: [String] = []
        func addHost(_ raw: String) {
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else { return }
            let host: String
            if let url = URL(string: trimmed), let h = url.host, !h.isEmpty {
                host = h.lowercased()
            } else {
                let noHash = trimmed.split(separator: "#", maxSplits: 1).first.map(String.init) ?? trimmed
                let clean = noHash.hasPrefix("[")
                    ? String(noHash.dropFirst().prefix(while: { $0 != "]" }))
                    : (noHash.split(separator: ":", maxSplits: 1).first.map(String.init) ?? noHash)
                host = clean.trimmingCharacters(in: CharacterSet(charactersIn: ".")).lowercased()
            }
            guard !host.isEmpty,
                  IPPrefix.parseIP(host) == nil,
                  !host.contains(":") else { return }
            if seen.insert(host).inserted { out.append(host) }
        }
        for d in Self.outboundServerDomains(profile: profile) { addHost(d) }
        for s in (cfg["dnsUpstreams"] as? [String]) ?? [] { addHost(s) }
        for s in (cfg["dnsFallback"] as? [String]) ?? [] { addHost(s) }
        for line in (cfg["dnsPolicy"] as? [String]) ?? [] {
            let parts = line.split(separator: "=", maxSplits: 1)
            guard parts.count == 2 else { continue }
            for srv in parts[1].split(separator: ",") {
                addHost(String(srv))
            }
        }
        return out
    }

    /// 运行中应用新的 providerConfiguration。
    ///
    /// 只做三件事：算新引擎集合 → 换掉旧引擎 → 重新下发网络设置。
    /// packetFlow 与隧道接口保持不动，所以界面上的 VPN 连接不会闪断。
    func applyConfiguration(_ json: String,
                                    completion: @escaping (String) -> Void) {
        applyConfigQueue.async { [weak self] in
            guard let self else { completion("error:stopped"); return }
            self.applyConfigurationOnQueue(json, completion: completion)
        }
    }

    private func applyConfigurationOnQueue(_ json: String,
                                           completion: @escaping (String) -> Void) {
        lifecycleLock.lock()
        let alreadyStopped = isStopped
        lifecycleLock.unlock()
        guard !alreadyStopped else {
            completion("error:stopped")
            return
        }
        guard let data = json.data(using: .utf8),
              let cfg = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else {
            completion("error:bad-json")
            return
        }
        guard let d = dispatcher else {
            completion("error:no-dispatcher")
            return
        }
        Self.applyRequestLogLimit(cfg)

        // 按节点列表决定要哪些引擎，与冷启动的 buildEngines 保持同一套语义。
        // 之前这里遍历固定的 ["sdp","wg","ts"]，改成多节点后必须同步，
        // 否则热更新会漏掉第二个同类型节点。
        let profile = Self.loadProfile()
        let surge = SurgeRuntimeConfig.resolve(cfg: cfg, profile: profile)
        Diag.setLogLevel(surge.logLevel)
        if let dirtyWarning = Diag.checkAndMarkProcessStart() {
            Diag.log(.warning, "lifecycle", dirtyWarning)
            EventLog.record(category: "lifecycle", severity: "warning",
                            title: "检测到上次异常退出", detail: dirtyWarning)
        }
        do {
            let info = Bundle.main.infoDictionary
            let appVer = (info?["CFBundleShortVersionString"] as? String) ?? "?"
            let appBuild = (info?["CFBundleVersion"] as? String) ?? "?"
            let osVer = ProcessInfo.processInfo.operatingSystemVersionString
            #if arch(arm64)
            let arch = "arm64"
            #elseif arch(x86_64)
            let arch = "x86_64"
            #else
            let arch = "unknown"
            #endif
            let tcpStackName = (cfg["tcpStack"] as? String) ?? "default"
            let routeModeRaw = (cfg["mode"] as? String) ?? "rule"
            let mitmOn = (cfg["mitm"] as? [String: Any])?["enabled"] as? Bool ?? false
            let envSummary = "FlameNE v\(appVer)(\(appBuild)) macOS=\(osVer) arch=\(arch)"
                + " pid=\(getpid()) logLevel=\(Diag.currentLogLevel)"
                + " mode=\(routeModeRaw) tcpStack=\(tcpStackName)"
                + " mitm=\(mitmOn) ipv6=\(surge.ipv6 == true) findProcess=\(surge.findProcessMode)"
                + " proxies=\(profile.proxies.count) groups=\(profile.proxyGroups.count) rules=\(profile.rules.count)"
            Diag.log(.notify, "lifecycle", "启动环境: \(envSummary)")
            EventLog.record(category: "lifecycle", severity: "notify",
                            title: "隧道启动", detail: envSummary)
        }
        // 热更新同样先校验：配置写错时保留当前规则表并明确报错，不要把
        // 全表替换成空。
        if let rematchError = Self.rematchConfigError(profile: profile) {
            Diag.log(.error, "rule", "热更新：rematch 配置无效，保留当前规则表：\(rematchError)")
            completion("error:invalid-rematch")
            return
        }
        let nodeSpecs = Self.resolveNodes(profile: profile, cfg: cfg)
        var engineConfigs: [String: [String: Any]] = [:]
        for spec in nodeSpecs { engineConfigs[spec.id] = spec.config }
        let previousStream = streamEngine
        // 流式上游的配置也可能变了（SDP 登录后 token/rules 更新、订阅增删）。
        // 先同步上游集合，引擎实例本身必须保留——它承载着正在传的流量。
        let stream = registerStreamProxies(profile: profile, cfg: cfg)
        var current: [String: TunnelEngine] = [:]
        for engine in engines { current[engine.name] = engine }

        // 只新建「新增的」引擎；已有的继续用，不打断它们的会话
        var next: [TunnelEngine] = []
        var toStart: [(TunnelEngine, [String: Any])] = []
        var kindCount: [String: Int] = [:]
        for spec in nodeSpecs {
            let index = kindCount[spec.kind, default: 0]
            kindCount[spec.kind] = index + 1
            let nodeConfig = spec.config
            if let existing = current[spec.id] {
                // WG 的 endpoint/密钥/allowedIPs 不会通过 prepare 写进
                // wireguard-go；配置变了必须重建设备，否则 utun 路由变了、
                // 设备还在用旧 UAPI，表现为“改完配置不生效”。
                if spec.kind == "wg",
                   !Self.sameConfig(lastEngineConfigs[spec.id], nodeConfig) {
                    Diag.log(.notify, "merged", "WG 配置变化，重建 \(spec.id)")
                    existing.stop()
                    guard let rebuilt = makeEngine(id: spec.id, kind: spec.kind,
                                                   index: index, fields: spec.fields) else {
                        continue
                    }
                    rebuilt.prepare(config: nodeConfig)
                    next.append(rebuilt)
                    toStart.append((rebuilt, nodeConfig))
                } else if spec.kind == "ts",
                          !Self.sameConfig(lastEngineConfigs[spec.id], nodeConfig) {
                    if Self.tsNeedsRebuild(old: lastEngineConfigs[spec.id], new: nodeConfig) {
                        Diag.log(.notify, "merged", "TS 启动级配置变化，重建 \(spec.id)")
                        existing.stop()
                        guard let rebuilt = makeEngine(id: spec.id, kind: spec.kind,
                                                       index: index, fields: spec.fields) else {
                            continue
                        }
                        rebuilt.prepare(config: nodeConfig)
                        next.append(rebuilt)
                        toStart.append((rebuilt, nodeConfig))
                    } else if let tsEngine = existing as? TSEngine {
                        Diag.log(.notify, "merged", "TS 运行期配置变化，热更新 \(spec.id)")
                        tsEngine.reconfigure(config: nodeConfig)
                        next.append(existing)
                    } else {
                        existing.prepare(config: nodeConfig)
                        next.append(existing)
                    }
                } else {
                    existing.prepare(config: nodeConfig)
                    next.append(existing)
                }
            } else {
                guard let built = makeEngine(id: spec.id, kind: spec.kind, index: index, fields: spec.fields) else { continue }
                built.prepare(config: nodeConfig)
                next.append(built)
                toStart.append((built, nodeConfig))
            }
        }
        // 流式引擎不在 nodeSpecs 里：它是所有流式节点的共享出口，必须和
        // 节点引擎一起进入引擎集合、规则表和 status。漏掉它 → swapEngines
        // 会把一个仍在承载流量的引擎判成「已删除」并 stop()，表现是所有
        // 走流式节点（和 DIRECT）的流量静默丢包、日志里没有拨号行。
        if let stream {
            next.append(stream)
            if stream !== previousStream {
                toStart.append((stream, [:]))
            }
        }
        guard !next.isEmpty else {
            completion("error:no-engine")
            return
        }
        var kinds: [String: String] = [:]
        for spec in nodeSpecs { kinds[spec.id] = spec.kind }
        if let stream { kinds[stream.name] = "stream" }
        engineKinds = kinds
        lastEngineConfigs = [:]
        for spec in nodeSpecs { lastEngineConfigs[spec.id] = spec.config }

        d.setSkipProxy((cfg["skipProxy"] as? [String]) ?? [])
        d.setExtraIncludes(surge.tunIncludedRoutes)
        let hostTuples = surge.hosts.map { ($0.host, $0.value) }
        d.setHosts(hostTuples, readEtcHosts: surge.readEtcHosts)
        HostsResolver.configureProxyHostOverride(entries: hostTuples, readEtcHosts: surge.readEtcHosts, enabled: surge.useLocalHostItemForProxy)
        d.setAlwaysRealIP(surge.alwaysRealIP)
        d.setIPv6Options(enabled: surge.ipv6, vifMode: surge.ipv6VIF)
        d.setAllowDNSSVCB(surge.allowDNSSVCB)
        d.setICMPForwarding(surge.icmpForwarding)
        DnsProxy.setEncryptedDNSSkipCertVerification(surge.encryptedDNSSkipCertVerification)
        DnsProxy.setEncryptedDNSFollowOutboundMode(surge.encryptedDNSFollowOutboundMode)
        DirectEgress.setKeepAliveInterval(surge.keepAliveInterval)
        DirectEgress.setTCPConcurrent(surge.tcpConcurrent)
        DirectEgress.setDefaultInterfaceName(surge.interfaceName)
        ProxyTransport.setKeepAliveInterval(surge.keepAliveInterval)
        ProxyTransport.setTCPConcurrent(surge.tcpConcurrent)
        ProxyTransport.setDefaultInterfaceName(surge.interfaceName)
        DialerRegistry.shared.setUnifiedDelay(surge.unifiedDelay)
        RequestLog.setFindProcessMode(surge.findProcessMode)
        RejectResponder.setShowErrorPageForReject(surge.showErrorPageForReject)
        ProtocolSniffer.shared.configureHostLists(forceHTTP: surge.forceHTTPEngineHosts, rawTCP: surge.rawTCPHosts, rawTCPKeywords: surge.rawTCPKeywords)
        d.setExcludeSimpleHostnames(surge.excludeSimpleHostnames)
        d.setHijackDNS(surge.hijackDNS)
        d.setOutboundDomains(Self.allOutboundDomains(profile: profile, cfg: cfg))
        let dnsUpstreams = (cfg["dnsUpstreams"] as? [String]) ?? []
        d.setCustomDNSUpstreams(dnsUpstreams)
        d.setDNSPolicy((cfg["dnsPolicy"] as? [String]) ?? [])
        Self.applyDNSFallback(d, cfg: cfg)
        d.setDNSMode((cfg["dnsMode"] as? String) ?? (dnsUpstreams.isEmpty ? "system" : "custom"))
        let deadline = (cfg["dnsDeadline"] as? NSNumber)?.doubleValue
        let cooldown = (cfg["dnsCooldown"] as? NSNumber)?.doubleValue
        d.setDNSTiming(deadline: deadline, cooldown: cooldown)
        d.setDNSServeStale((cfg["dnsServeStale"] as? Bool) ?? true)
        d.setDNSFallbackPhysical((cfg["dnsFallbackPhysical"] as? Bool) == true)
        d.setFakeIPv6Enabled((cfg["fakeIPv6"] as? Bool) == true)
        let removed = d.swapEngines(next)
        engines = next
        syncTunnelStreamDialers(next)
        // DIRECT 也由同一个流式引擎终结连接；引擎集合变了要同步，
        // 否则显式规则/兜底直连会继续往已经停掉的实例投包。
        d.setDirectEngine(stream)
        // 规则也要一起重建：用户改的是「某网段走哪条隧道」，热更新时
        // 若不重算，规则里指向的引擎还是旧实例（或旧集合），
        // 表现就是改了规则不生效、必须重启隧道。
        let newRuleEngine = Self.buildRuleEngine(cfg: cfg, engines: next, stream: stream)
        d.setRuleEngine(newRuleEngine)
        let newSelections = (cfg["selections"] as? [String: String]) ?? [:]
        let disconnectOnPolicyChange = (cfg["disconnectOnPolicyChange"] as? Bool) ?? true
        let changedGroups = Self.changedPolicyGroups(
            oldSelections: lastSelections, newSelections: newSelections, profile: profile)
        lastSelections = newSelections
        let newRouteMode = Self.routingMode(cfg)
        let newGlobalProxy = (cfg["globalProxy"] as? String)?.trimmingCharacters(in: .whitespaces) ?? ""
        let oldRouteMode = lastRouteMode
        let modeChanged = (newRouteMode != lastRouteMode)
            || (newRouteMode == .global && newGlobalProxy != lastGlobalProxy)
        lastRouteMode = newRouteMode
        lastGlobalProxy = newGlobalProxy
        DnsProxy.setProxiedEncryptedDNSHandler(Self.makeProxiedEncryptedDNSHandler(
            ruleEngine: newRuleEngine,
            routingMode: newRouteMode,
            globalProxy: newGlobalProxy,
            outboundDomains: Self.outboundServerDomains(profile: profile),
            dnsUpstreams: (cfg["dnsUpstreams"] as? [String]) ?? []
        ))
        ruleRefreshLock.lock()
        lastRuleInputs = ruleInputFingerprint(profile: profile, cfg: cfg)
        lastRuleRefreshStamp = ""
        ruleRefreshLock.unlock()
        autoGroupMembers = Self.collectAutoGroupMembers(profile: profile, selections: newSelections)
        autoGroupSpecs = Self.collectAutoGroupSpecs(profile: profile, selections: newSelections)
        if modeChanged {
            d.clearPinnedFlows()
            if disconnectOnPolicyChange {
                let t1 = NativeRelay.cancelAllRelays()
                let t2 = ProxyStreamRelay.cancelAllRelays()
                let u = stream?.closeAllUDPFlows() ?? 0
                let msg = "\(oldRouteMode.rawValue) → \(newRouteMode.rawValue)（断开旧连接 tcp=\(t1 + t2) udp=\(u)）"
                Diag.log(.notify, "merged", "出站模式切换 \(msg)")
                EventLog.record(category: "config", severity: "notify", title: "出站模式切换", detail: msg)
            } else {
                let msg = "\(oldRouteMode.rawValue) → \(newRouteMode.rawValue)"
                Diag.log(.notify, "merged", "出站模式切换 \(msg)")
                EventLog.record(category: "config", severity: "notify", title: "出站模式切换", detail: msg)
            }
        } else if disconnectOnPolicyChange, !changedGroups.isEmpty {
            d.clearPinnedFlows()
            let t1 = NativeRelay.cancelRelays(inGroups: changedGroups)
            let t2 = ProxyStreamRelay.cancelRelays(inGroups: changedGroups)
            let u = stream?.closeUDPFlows(inGroups: changedGroups) ?? 0
            Diag.log(.notify, "merged", "策略切换断开旧连接 groups=\(changedGroups.sorted().joined(separator: ",")) tcp=\(t1 + t2) udp=\(u)")
        }
        let newFailover = Self.makeSmartFailoverResolver(
            profile: profile, selections: newSelections)
        stream?.setSmartFailoverResolver(newFailover)
        LocalProxyServer.shared.setSmartFailoverResolver(newFailover)
        let newSkipProxy = (cfg["skipProxy"] as? [String]) ?? []
        let newDirectRoutes = (cfg["directRoutes"] as? [String]) ?? []
        let newRuleLines = Self.ruleLines(profile: profile, cfg: cfg)
        let newMITMFP = Self.mitmConfigFingerprint(cfg: cfg, ruleLines: newRuleLines)
        if newMITMFP != lastMITMConfigFingerprint || mitmRuntime == nil {
            // 仅在 MITM/抓包/改写配置或 HTTP 规则实际变化时才重建 MITMRuntime，
            // 避免切节点/切模式/改 DNS 时清空 200 条实时事务缓存或强杀进行中的磁盘抓包。
            let newRuntime = MITMRuntime(
                cfg: cfg,
                ruleLines: newRuleLines,
                sessionsRoot: SharedStore.dataDirectory?
                    .appendingPathComponent("mitm-capture", isDirectory: true),
                caDirectory: SharedStore.dataDirectory?
                    .appendingPathComponent("mitm", isDirectory: true),
                log: { message in Diag.log(.info, "mitm", message) })
            mitmRuntime = newRuntime
            lastMITMConfigFingerprint = newMITMFP
            stream?.setMITMRuntime(newRuntime)
            Self.installECHStrip(runtime: newRuntime, dispatcher: d)
            LocalProxyServer.shared.setMITMRuntime(newRuntime)
        }
        let localProxy = LocalProxySettings.parse(cfg["localProxy"] as? [String: Any])
        for issue in localProxy.issues { Diag.log(.warning, "proxy", issue) }
        LocalProxyServer.shared.setLocalProxySettings(localProxy.settings)
        let quicPolicies = Self.quicBlockPolicies(profile: profile)
        let udpDisabled = Self.udpDisabledPolicies(profile: profile)
        stream?.setQUICBlock(mode: surge.blockQUICMode, policies: quicPolicies)
        stream?.setUDPDisabledPolicies(udpDisabled)
        LocalProxyServer.shared.configure(
            ruleEngine: newRuleEngine,
            uaRules: newRouteMode == .rule ? UserAgentRules.compile(from: newRuleLines) : [],
            skipProxy: newSkipProxy,
            directRoutes: newDirectRoutes,
            excludeSimpleHostnames: surge.excludeSimpleHostnames,
            udpNotSupportedBehaviour: surge.udpPolicyNotSupportedBehaviour,
            quicBlockMode: surge.blockQUICMode,
            quicBlockPolicies: quicPolicies,
            udpDisabledPolicies: udpDisabled,
            resolveDirect: { [weak d] host in d?.resolveDirectIPv4(host) })
        nonisolated(unsafe) weak var ecWeakSelf = self
        ExternalController.shared.configure(
            address: cfg["externalController"] as? String,
            secret: cfg["externalControllerSecret"] as? String,
            webDashboard: (cfg["externalControllerWebDashboard"] as? Bool) ?? false,
            tlsEnabled: (cfg["externalControllerTLS"] as? Bool) ?? false,
            tlsIdentityProvider: { bindHost in
                ecWeakSelf?.makeExternalControllerTLSIdentity(bindHost: bindHost)
            },
            backend: self)

        // 移除的引擎不立刻 stop：它可能还在承载已建立的连接。
        // 先摘出路由表/规则表，让新连接不再进来，30 秒后统一释放。
        for engine in removed {
            Diag.log(.notify, "merged", "热更新：\(engine.name) 进入排空（30s）")
            drainLock.lock(); drainingEngines.append(engine); drainLock.unlock()
            let target = engine
            nonisolated(unsafe) let drainTarget = target
            DispatchQueue.global().asyncAfter(deadline: .now() + 30) { [weak self] in
                self?.finishDrain(drainTarget)
            }
        }

        // 重算外联排除与网络设置
        var excludes = Self.resolveExcludes(for: next)
        let directRoutes = (cfg["directRoutes"] as? [String]) ?? []
        for cidr in ((cfg["skipProxy"] as? [String]) ?? []) + directRoutes where !excludes.contains(cidr) {
            excludes.append(cidr)
        }
        d.setExtraExcludes(excludes)
        // 引擎集合到此不再变化；异步回调里只能引用不变的副本。
        let nextNames = next.map(\.name).joined(separator: ",")

        let group = DispatchGroup()
        for (engine, cfg) in toStart {
            group.enter()
            d.installOutboundHandler(for: engine)
            engine.setNetworkChangeHandler { [weak self] in
                self?.reapplySettings(configs: engineConfigs)
            }
            engine.start(config: cfg) { err in
                if let err { Diag.log(.error, "merged", "热更新：\(engine.name) 启动失败 \(err.localizedDescription)") }
                group.leave()
            }
        }

        group.notify(queue: .global(qos: .userInitiated)) { [weak self] in
            guard let self else { completion("error:released"); return }
            self.lifecycleLock.lock()
            let alreadyStopped = self.isStopped
            self.lifecycleLock.unlock()
            guard !alreadyStopped else { completion("error:stopped"); return }
            let settings = d.buildSettings(takeover: Self.takeoverMode(cfg))
            self.applyRuntimeProxy(to: settings, cfg: cfg)
            let fingerprint = self.networkFingerprint(d, cfg: cfg)
            // 引擎/规则已经在上面完成更新；这里只决定是否需要重下网络设置。
            // 网络设置没变时绝不能再次 setTunnelNetworkSettings——那会重置
            // 整条 utun，把正在传的 WG/TS/TCP 连接一起打断。
            if fingerprint == self.appliedFingerprint {
                d.startDNS()
                Diag.log(.notify, "merged", "热更新完成（网络设置未变）引擎=\(nextNames)")
                EventLog.record(category: "config", severity: "notify", title: "配置热更新完成",
                                detail: "网络设置未变 引擎=\(nextNames)")
                completion("ok:networkUnchanged,engines=\(nextNames)")
                return
            }
            self.setTunnelNetworkSettings(settings) { error in
                self.lifecycleLock.lock()
                let stoppedNow = self.isStopped
                self.lifecycleLock.unlock()
                guard !stoppedNow else { completion("error:stopped"); return }
                if let error {
                    Diag.log(.error, "merged", "热更新：应用网络设置失败 \(error.localizedDescription)")
                    completion("error:settings")
                    return
                }
                self.appliedFingerprint = fingerprint
                self.runtimeProxyApplied = Self.appliesNESystemProxy(cfg)
                self.networkGeneration += 1
                self.dispatcher?.startDNS()
                Diag.log(.notify, "merged", "热更新完成 引擎=\(nextNames)")
                EventLog.record(category: "config", severity: "notify", title: "配置热更新完成",
                                detail: "网络设置已更新 引擎=\(nextNames)")
                completion("ok:\(nextNames)")
            }
        }
    }

    /// 仅在隧道仍处于活动态时启用配置热监控（复用 diagTimer，减少定时器唤醒）。
    private func startHeartbeatTimerIfActive() {
        lifecycleLock.lock()
        if !isStopped { configWatchActive = true }
        lifecycleLock.unlock()
    }

    /// 启动中途失败时统一回收已开启的定时器、本地代理、监控与全局闭包，防止残留泄漏。
    private func cleanupAfterStartFailure() {
        lifecycleLock.lock()
        isStopped = true
        configWatchActive = false
        let diag = diagTimer
        diagTimer = nil
        let watcher = ruleSetWatcher
        ruleSetWatcher = nil
        let obs = providerRefreshObserver
        providerRefreshObserver = nil
        lifecycleLock.unlock()

        diag?.cancel()
        watcher?.stop()
        if let obs { NotificationCenter.default.removeObserver(obs) }
        DnsProxy.setProxiedEncryptedDNSHandler(nil)
        dispatcher?.stopDNS()
        pathMonitor?.cancel()
        pathMonitor = nil
        dispatcher?.stop()
        dispatcher = nil
        LocalProxyServer.shared.setMITMRuntime(nil)
        LocalProxyServer.shared.setSmartFailoverResolver(nil)
        LocalProxyServer.shared.stop()
        ExternalController.shared.stop()
        streamEngine?.setMITMRuntime(nil)
        streamEngine?.setSmartFailoverResolver(nil)
        streamEngine = nil
        mitmRuntime = nil
        _ = pcapSink.stop()
        refresherScheduler.stop()
        DialerRegistry.shared.setPolicyResolver(nil)
        engines = []
        syncTunnelStreamDialers([])
    }

    override func stopTunnel(with reason: NEProviderStopReason,
                             completionHandler: @escaping () -> Void) {
        lifecycleLock.lock()
        isStopped = true
        configWatchActive = false
        let diag = diagTimer
        diagTimer = nil
        let watcher = ruleSetWatcher
        ruleSetWatcher = nil
        let obs = providerRefreshObserver
        providerRefreshObserver = nil
        lifecycleLock.unlock()

        BreakpointCoordinator.shared.releaseAll()
        diag?.cancel()
        watcher?.stop()
        if let obs { NotificationCenter.default.removeObserver(obs) }

        if let smartURL = SharedStore.dataDirectory?.appendingPathComponent("smart-stats.json") {
            LatencyStore.shared.saveSmartSnapshot(to: smartURL)
        }
        if let hitsURL = SharedStore.ruleHitsURL {
            RuleHitStore.shared.save(to: hitsURL, force: true)
        }
        DnsProxy.setProxiedEncryptedDNSHandler(nil)
        SwiftQUICConnection.diagnosticSink = nil
        HTTP2Client.diagnosticSink = nil
        SmuxSession.diagnosticSink = nil
        dispatcher?.stopDNS()
        let reasonText = String(describing: reason)
        Diag.log(.notify, "merged", "停止 reason=\(reasonText)")
        EventLog.record(category: "lifecycle", severity: "notify", title: "隧道停止", detail: "reason=\(reasonText)")
        Diag.markCleanShutdown()
        EventLog.flush()
        Diag.flush()
        pathMonitor?.cancel()
        pathMonitor = nil
        dispatcher?.stop()
        dispatcher = nil
        drainLock.lock()
        let draining = drainingEngines
        drainingEngines = []
        drainLock.unlock()
        for engine in draining { engine.stop() }
        LocalProxyServer.shared.setMITMRuntime(nil)
        LocalProxyServer.shared.setSmartFailoverResolver(nil)
        LocalProxyServer.shared.stop()
        ExternalController.shared.stop()
        streamEngine?.setMITMRuntime(nil)
        streamEngine?.setSmartFailoverResolver(nil)
        streamEngine = nil
        mitmRuntime = nil
        _ = pcapSink.stop()
        // 一个入口统一取消四个刷新器的 timer。
        refresherScheduler.stop()
        // 解析器持有 profile 与引擎；隧道停止后不应再被拨号路径使用。
        DialerRegistry.shared.setPolicyResolver(nil)
        engines = []
        syncTunnelStreamDialers([])
        completionHandler()
    }

    // MARK: - 运行中重建设置

    /// 引擎报告的地址/路由变化（Tailscale 拿到真实 100.x 之后）→ 重新规划 + 重下发。
    /// 只更新网络设置，不重启引擎、不重建 flow。
    /// 把引擎的外联目标解析成需要排除出隧道的网段。
    ///
    /// 返回 `p/q` 形式（IPv4 用 /32、IPv6 用 /128），交给 `PacketDispatcher`
    /// 转成 `NEIPv4Route` 放进 `excludedRoutes`。
    static func resolveExcludes(for engines: [TunnelEngine]) -> [String] {
        var out: [String] = []
        var seen = Set<String>()
        var skipped: [String] = []
        for engine in engines {
            let ips = EndpointResolver.resolveHosts(engine.outboundTargets)
            for ip in ips {
                // 如果这个外联目标落在**另一条已启用隧道的路由**里，它
                // 就应该走那条隧道，而不是被排除到物理网卡。典型场景：
                // 第二个 WireGuard 引擎的端点 10.0.0.1 属于第一个 WG 的
                // 10.0.0.0/24；排除它会让 UDP 直接发往不可路由的私网。
                if let u32 = IPPrefix.parseIP(ip) {
                    let reachedByOther = engines.contains { other in
                        other.name != engine.name && other.routes.contains { cidr in
                            IPPrefix(cidr: cidr)?.contains(u32) == true
                        }
                    }
                    if reachedByOther {
                        skipped.append(ip)
                        continue
                    }
                }
                let cidr = ip.contains(":") ? "\(ip)/128" : "\(ip)/32"
                if seen.insert(cidr).inserted { out.append(cidr) }
            }
        }
        Diag.log(.warning, "merged", "外联目标 " + engines.flatMap(\.outboundTargets).joined(separator: " ") +
                 " -> " + (out.isEmpty ? "解析失败(不排除)" : out.joined(separator: " ")) +
                 (skipped.isEmpty ? "" : "（经其它隧道: \(skipped.joined(separator: ","))）"))
        return out
    }

    func reapplySettings(configs: [String: [String: Any]]) {
        guard let d = dispatcher else { return }
        let list = engines
        for engine in list {
            engine.prepare(config: configs[engine.name] ?? [:])
        }
        // 路由也可能在运行中变化（ZeroTier 的 managed routes）
        d.refreshRoutes()
        // 内容没变就不要重建：setTunnelNetworkSettings 会重置整条隧道的网络栈，
        // 正在传数据的其它引擎（WG）也会被打断，用户看到的就是「WG 也跟着重启」。
        // TS 登录成功会回调这里，但登录只改自己的地址/路由，不该波及别人。
        let cfg = SharedStore.readConfig() ?? [:]
        let fingerprint = networkFingerprint(d, cfg: cfg)
        guard fingerprint != appliedFingerprint else {
            Diag.log(.verbose, "merged", "网络设置无变化，跳过重建")
            return
        }
        let settings = d.buildSettings(takeover: Self.takeoverMode(cfg))
        applyRuntimeProxy(to: settings, cfg: cfg)
        setTunnelNetworkSettings(settings) { [weak self] error in
            if let error = error {
                Diag.log(.error, "merged", "更新网络设置失败: \(error.localizedDescription)")
            } else {
                self?.appliedFingerprint = fingerprint
                self?.networkGeneration += 1
                Diag.log(.notify, "merged", "网络设置已更新 " +
                         list.map { "\($0.name)=\($0.addresses.count)地址/\($0.routes.count)路由" }
                             .joined(separator: " "))
            }
        }
    }

    // MARK: - 构建

    /// 按节点列表创建引擎。
    ///
    /// 节点由 UI 侧下发（`providerConfiguration["nodes"]`），每项形如
    /// `{"id":"wg-home","kind":"wg","enabled":true}`。同一 kind 可以有多个
    /// 节点——这正是多节点并行运行的基础：每个节点拿到自己的 Go 实例
    /// 句柄与独立设备，互不干扰。
    ///
    func buildEngines(_ specs: [NodeSpec]) -> [TunnelEngine] {
        var kindCount: [String: Int] = [:]
        var list: [TunnelEngine] = []
        for spec in specs {
            let index = kindCount[spec.kind, default: 0]
            kindCount[spec.kind] = index + 1
            if let e = makeEngine(id: spec.id, kind: spec.kind, index: index, fields: spec.fields) {
                list.append(e)
            }
        }
        return list
    }

    enum MergedProviderError: LocalizedError {
        case noNodes
        case invalidChain(String)
        case invalidRematch(String)
        var errorDescription: String? {
            switch self {
            case .noNodes:
                return "配置档案里没有可用的节点"
            case .invalidChain(let reason):
                return "链式代理配置无效：\(reason)"
            case .invalidRematch(let reason):
                return "rematch 配置无效：\(reason)"
            }
        }
    }
}

// MARK: - ExternalControllerBackend (P4)

extension MergedProvider: ExternalControllerBackend {
    func getConfigs() -> [String: Any] {
        let cfg = SharedStore.readConfig() ?? [:]
        let lp = LocalProxyServer.shared.currentSettings
        let takeover = Self.takeoverMode(cfg)
        return [
            "port": Int(lp.httpPort),
            "socks-port": Int(lp.socksPort),
            "allow-lan": lp.allowLAN,
            "mode": (cfg["mode"] as? String) ?? RoutingMode.direct.rawValue,
            "log-level": String(describing: Diag.currentLogLevel),
            "takeover": takeover.rawValue,
            "fake-ip6": (dispatcher?.fakeIPv6Enabled == true),
        ]
    }

    func patchConfigs(_ patch: [String: Any]) -> String? {
        var cfg = SharedStore.readConfig() ?? [:]
        var changed = false
        if let level = patch["log-level"] as? String {
            guard let normalized = Profile.GeneralSettings.normalizeLogLevel(level) else {
                return "Invalid log-level: \(level)"
            }
            cfg["logLevel"] = normalized
            Diag.setLogLevel(normalized)
            changed = true
        }
        if let mode = patch["mode"] as? String {
            let lower = mode.lowercased()
            guard lower == "rule" || lower == "global" || lower == "direct" else {
                return "Invalid mode: \(mode)"
            }
            cfg["mode"] = lower
            dispatcher?.clearPinnedFlows()
            changed = true
        }
        if let fake6 = patch["fake-ip6"] as? Bool {
            cfg["fakeIPv6"] = fake6
            dispatcher?.setFakeIPv6Enabled(fake6)
            changed = true
        }
        if let takeover = patch["takeover"] as? String {
            let parsed: TakeoverMode
            switch takeover.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
            case "standard": parsed = .standard
            case "proxyfirst", "proxy_first", "proxy-first": parsed = .proxyFirst
            case "full": parsed = .full
            default: return "Invalid takeover: \(takeover)"
            }
            cfg["takeoverMode"] = parsed.configValue
            changed = true
        }
        if changed {
            SharedStore.writeConfig(cfg)
            if let data = try? JSONSerialization.data(withJSONObject: cfg),
               let json = String(data: data, encoding: .utf8) {
                applyConfiguration(json) { _ in }
            }
        }
        return nil
    }

    func getProxies() -> [String: Any] {
        let profile = Self.loadProfile()
        let cfg = SharedStore.readConfig() ?? [:]
        let selections = (cfg["selections"] as? [String: String]) ?? lastSelections
        let latencies = LatencyStore.shared.snapshot()
        let nowISO = ISO8601DateFormatter().string(from: Date())
        var out: [String: Any] = [
            "DIRECT": ["name": "DIRECT", "type": "Direct", "history": [], "udp": true],
            "REJECT": ["name": "REJECT", "type": "Reject", "history": [], "udp": true],
            "REJECT-TINYGIF": ["name": "REJECT-TINYGIF", "type": "Reject", "history": [], "udp": true],
            "REJECT-DROP": ["name": "REJECT-DROP", "type": "RejectDrop", "history": [], "udp": true],
            "REJECT-NO-DROP": ["name": "REJECT-NO-DROP", "type": "Reject", "history": [], "udp": true],
        ]
        for p in profile.proxies {
            var history: [[String: Any]] = []
            if let rtt = latencies[p.name] {
                history.append(["time": nowISO, "delay": Int((rtt * 1000).rounded())])
            }
            out[p.name] = [
                "name": p.name,
                "type": p.type,
                "history": history,
                "udp": true,
            ]
        }
        for g in profile.proxyGroups {
            let selected = selections[g.name] ?? g.proxies.first ?? ""
            out[g.name] = [
                "name": g.name,
                "type": Self.clashGroupType(g.type),
                "all": g.proxies,
                "now": selected,
                "history": [],
                "udp": true,
            ]
        }
        return out
    }

    func getProxy(named name: String) -> [String: Any]? {
        getProxies()[name] as? [String: Any]
    }

    func selectProxy(group: String, member: String) -> (status: Int, error: String?) {
        let profile = Self.loadProfile()
        guard let g = profile.proxyGroups.first(where: { $0.name == group }) else {
            return (404, "Group not found: \(group)")
        }
        guard g.type.lowercased() == "select" else {
            return (400, "Group \(group) is not a select group")
        }
        guard g.proxies.contains(member) else {
            return (400, "Proxy \(member) not in group \(group)")
        }
        var cfg = SharedStore.readConfig() ?? [:]
        var selections = (cfg["selections"] as? [String: String]) ?? lastSelections
        let oldSelections = lastSelections
        selections[group] = member
        cfg["selections"] = selections
        SharedStore.writeConfig(cfg)
        if let url = SharedStore.configURL,
           let attrs = try? FileManager.default.attributesOfItem(atPath: url.path),
           let stamp = attrs[.modificationDate] as? Date {
            lastConfigStamp = stamp
        }
        lastSelections = selections
        ruleRefreshLock.lock()
        lastRuleInputs = ""
        lastRuleRefreshStamp = ""
        ruleRefreshLock.unlock()
        refreshRuleTable()
        let disconnect = (cfg["disconnectOnPolicyChange"] as? Bool) ?? true
        if disconnect {
            let groups = Self.changedPolicyGroups(
                oldSelections: oldSelections, newSelections: selections, profile: profile
            ).union([group])
            dispatcher?.clearPinnedFlows()
            let t1 = NativeRelay.cancelRelays(inGroups: groups)
            let t2 = ProxyStreamRelay.cancelRelays(inGroups: groups)
            let u = streamEngine?.closeUDPFlows(inGroups: groups) ?? 0
            Diag.log(.info, "controller", "切换策略组 \(group) → \(member)（断开旧连接 tcp=\(t1 + t2) udp=\(u)）")
        }
        return (204, nil)
    }

    func testProxyDelay(name: String, url: String, timeoutMs: Int,
                        completion: @escaping @Sendable (Result<Int, Error>) -> Void) {
        let timeout = TimeInterval(timeoutMs) / 1000.0
        if url.lowercased().hasPrefix("udp://") || Profile.GeneralSettings.parseProxyTestUDP(url) != nil {
            let rawSpec = url.lowercased().hasPrefix("udp://")
                ? String(url.dropFirst("udp://".count))
                : url
            let fallback = streamEngine?.currentDefaultUDPProbeTarget() ?? ("google.com", "1.1.1.1")
            let target = Profile.GeneralSettings.parseProxyTestUDP(rawSpec) ?? fallback
            let started = DialerRegistry.shared.probeUDP(
                policy: name,
                hostname: target.hostname,
                serverIP: target.serverIP,
                timeout: timeout
            ) { ms in
                if let ms {
                    completion(.success(Int(ms.rounded())))
                } else {
                    completion(.failure(NSError(domain: "ExternalController", code: 504,
                                                userInfo: [NSLocalizedDescriptionKey: "UDP probe timeout or unsupported"])))
                }
            }
            if !started {
                completion(.failure(NSError(domain: "ExternalController", code: 404,
                                            userInfo: [NSLocalizedDescriptionKey: "Proxy not found or not probeable"])))
            }
            return
        }
        let target = DialerRegistry.ProbeTarget.fromURLString(url)
            ?? DialerRegistry.ProbeTarget.defaultTarget
        let started = DialerRegistry.shared.probe(policy: name, target: target, timeout: timeout) { ms in
            LatencyStore.shared.reportStreamProbe(policy: name, rtt: ms.map { $0 / 1000.0 })
            if let ms {
                completion(.success(Int(ms.rounded())))
            } else {
                completion(.failure(NSError(domain: "ExternalController", code: 504,
                                            userInfo: [NSLocalizedDescriptionKey: "Probe timeout or failed"])))
            }
        }
        if !started {
            completion(.failure(NSError(domain: "ExternalController", code: 404,
                                        userInfo: [NSLocalizedDescriptionKey: "Proxy not found or not probeable"])))
        }
    }

    // MARK: - MITM / Capture / Rewrite / Script / PCAP（MCP 控制面桥接）

    private static let mcpDefaultMaxBodyBytes = 64 * 1024
    private static let mcpHardMaxBodyBytes = 256 * 1024
    private static let mcpBinaryHexPreviewBytes = 256

    private static let mcpDefaultCaptureDuration: TimeInterval = 180
    private static let mcpHardMaxCaptureDuration: TimeInterval = 600
    private static let mcpDefaultCaptureBytes: UInt64 = 50 * 1024 * 1024
    private static let mcpHardMaxCaptureBytes: UInt64 = 256 * 1024 * 1024
    private static let mcpDefaultCaptureRequests = 500
    private static let mcpHardMaxCaptureRequests = 2000

    private static let mcpDefaultPcapDuration: TimeInterval = 60
    private static let mcpHardMaxPcapDuration: TimeInterval = 300
    private static let mcpDefaultPcapBytes: UInt64 = 64 * 1024 * 1024
    private static let mcpHardMaxPcapBytes: UInt64 = 256 * 1024 * 1024

    func getMITMStatus() -> [String: Any]? {
        let runtime = mitmRuntime
        let pcap = pcapSink.statusSnapshot()
        let activeSession = runtime?.activeCaptureSession ?? ""
        return [
            "mitmEnabled": runtime?.mitm.enabled ?? false,
            "mitmActive": runtime?.isActive ?? false,
            "caTrusted": runtime?.mitm.caTrusted ?? false,
            "hostListCount": runtime?.mitm.hostname.count ?? 0,
            "captureActive": !activeSession.isEmpty,
            "captureSession": activeSession,
            "pcapActive": pcap.active,
            "pcapFile": pcap.file,
            "rewriteCount": runtime?.rewrite.rules.count ?? 0,
            "scriptEnabled": runtime?.isScriptActive ?? false,
            "issues": (runtime?.issues ?? []).map(\.description),
        ]
    }

    func getMITMTransactions(query: [String: String]) -> [String: Any]? {
        let rawLimit = Int(query["limit"] ?? "") ?? 50
        let limit = max(1, min(rawLimit, 200))
        let hostFilter = query["host"]?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let methodFilter = query["method"]?.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        let statusFilter = query["status"]?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let searchFilter = query["search"]?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let sinceRev = query["since_revision"].flatMap(UInt64.init)

        let hasFilters = !(hostFilter?.isEmpty ?? true)
            || !(methodFilter?.isEmpty ?? true)
            || !(statusFilter?.isEmpty ?? true)
            || !(searchFilter?.isEmpty ?? true)

        var revision: UInt64 = 0
        if let store = mitmRuntime?.transactions {
            let probeData = store.snapshotJSONData(limit: 1, sinceRevision: sinceRev)
            if let probeObj = (try? JSONSerialization.jsonObject(with: probeData)) as? [String: Any] {
                if let revNum = probeObj["revision"] as? NSNumber {
                    revision = revNum.uint64Value
                }
                if (probeObj["unchanged"] as? Bool) == true && !hasFilters {
                    return [
                        "revision": revision,
                        "total": 0,
                        "items": [],
                        "unchanged": true,
                    ]
                }
            }
        }

        var merged: [[String: Any]] = []
        var seenIDs = Set<String>()
        if let mitmItems = mitmRuntime?.transactions.snapshot(limit: 1000) {
            for item in mitmItems {
                if let id = item["id"] as? String, seenIDs.insert(id).inserted {
                    merged.append(item)
                }
            }
        }
        for item in TransactionStore.shared.snapshot(limit: 1000) {
            if let id = item["id"] as? String, seenIDs.insert(id).inserted {
                merged.append(item)
            }
        }
        merged.sort {
            (($0["startedAt"] as? Double) ?? 0) < (($1["startedAt"] as? Double) ?? 0)
        }

        let filtered = merged.filter { item in
            Self.matchesTransactionFilter(
                host: (item["host"] as? String) ?? "",
                method: (item["method"] as? String) ?? "",
                status: item["status"] as? Int,
                error: item["error"] as? String,
                url: (item["url"] as? String) ?? "",
                notes: (item["notes"] as? [String]) ?? [],
                graphqlOperation: item["graphqlOperation"] as? String,
                hostFilter: hostFilter,
                methodFilter: methodFilter,
                statusFilter: statusFilter,
                searchFilter: searchFilter
            )
        }

        let total = filtered.count
        let slice = Array(filtered.suffix(limit))
        return [
            "revision": revision,
            "total": total,
            "items": slice,
        ]
    }

    func getMITMTransactionDetail(id: String, query: [String: String]) -> (status: Int, body: [String: Any]) {
        guard let uuid = UUID(uuidString: id) else {
            return (400, ["message": "Invalid transaction ID: \(id)"])
        }
        let store: TransactionStore
        var base: [String: Any]
        if let runtimeStore = mitmRuntime?.transactions, let snap = runtimeStore.detailSnapshot(uuid) {
            store = runtimeStore
            base = snap
        } else if let snap = TransactionStore.shared.detailSnapshot(uuid) {
            store = TransactionStore.shared
            base = snap
        } else {
            return (404, ["message": "Transaction not found"])
        }

        let maxBodyBytes = Self.parseMaxBodyBytes(query["max_body_bytes"])
        let shouldDecode = Self.parseDecodeFlag(query["decode"])

        // 移除原始 base64 字段，改用带截断/解码保护的结构化 requestBody / responseBody。
        base.removeValue(forKey: "requestBodyBase64")
        base.removeValue(forKey: "responseBodyBase64")

        if let preview = store.preview(uuid) {
            base["requestBody"] = Self.formatBodyForController(
                raw: preview.requestBody,
                originalSize: preview.requestBodyOriginalSize,
                originallyTruncated: preview.requestBodyTruncated,
                contentType: preview.requestContentType,
                contentEncoding: preview.requestContentEncoding,
                isChunked: preview.requestChunked,
                maxBodyBytes: maxBodyBytes,
                decode: shouldDecode
            )
            base["responseBody"] = Self.formatBodyForController(
                raw: preview.responseBody,
                originalSize: preview.responseBodyOriginalSize,
                originallyTruncated: preview.responseBodyTruncated,
                contentType: preview.responseContentType,
                contentEncoding: preview.responseContentEncoding,
                isChunked: preview.responseChunked,
                maxBodyBytes: maxBodyBytes,
                decode: shouldDecode
            )
        } else {
            if base["requestHeaders"] == nil { base["requestHeaders"] = [] }
            if base["responseHeaders"] == nil { base["responseHeaders"] = [] }
            if base["requestTrailers"] == nil { base["requestTrailers"] = [] }
            if base["responseTrailers"] == nil { base["responseTrailers"] = [] }
            if base["redactedNames"] == nil { base["redactedNames"] = [] }
        }
        return (200, base)
    }

    func startMITMCapture(body: [String: Any]) -> (status: Int, body: [String: Any]) {
        guard let runtime = mitmRuntime else {
            return (500, ["message": "MITM runtime unavailable"])
        }
        let rawDur = (body["max_duration"] as? NSNumber)?.doubleValue
            ?? (body["maxDuration"] as? NSNumber)?.doubleValue
            ?? Self.mcpDefaultCaptureDuration
        let rawBytes = (body["max_bytes"] as? NSNumber)?.uint64Value
            ?? (body["maxBytes"] as? NSNumber)?.uint64Value
            ?? Self.mcpDefaultCaptureBytes
        let rawReqs = (body["max_requests"] as? NSNumber)?.intValue
            ?? (body["maxRequests"] as? NSNumber)?.intValue
            ?? Self.mcpDefaultCaptureRequests

        let clampedDuration = max(1, min(rawDur, Self.mcpHardMaxCaptureDuration))
        let clampedBytes = max(1024, min(rawBytes, Self.mcpHardMaxCaptureBytes))
        let clampedRequests = max(1, min(rawReqs, Self.mcpHardMaxCaptureRequests))

        let limits = CaptureLimits(
            seconds: clampedDuration,
            requests: clampedRequests,
            bytes: clampedBytes
        )
        guard let session = runtime.startCaptureSession(limits: limits) else {
            return (500, ["message": "Failed to start capture session"])
        }
        return (200, [
            "active": true,
            "session": session,
            "limits": [
                "max_duration": Int(clampedDuration),
                "max_bytes": Int(clampedBytes),
                "max_requests": clampedRequests,
            ],
        ])
    }

    func stopMITMCapture() -> (status: Int, body: [String: Any]) {
        guard let runtime = mitmRuntime else {
            return (500, ["message": "MITM runtime unavailable"])
        }
        if let summary = runtime.stopCaptureSessionSummary() {
            return (200, [
                "active": false,
                "session": summary.name,
                "requestCount": summary.requestCount,
                "bytes": Int(summary.bytes),
            ])
        }
        return (200, [
            "active": false,
            "session": "",
            "requestCount": 0,
            "bytes": 0,
        ])
    }

    func listMITMSessions() -> [String: Any]? {
        guard let root = SharedStore.dataDirectory?
            .appendingPathComponent("mitm-capture", isDirectory: true) else {
            return ["sessions": []]
        }
        let iso = ISO8601DateFormatter()
        let sessions = CaptureReader.sessions(root: root).map { s -> [String: Any] in
            var dict: [String: Any] = [
                "name": s.name,
                "startedAt": iso.string(from: s.startedAt),
                "requestCount": s.requestCount,
                "bytes": Int(s.bytes),
                "filteredCount": s.filteredCount,
            ]
            if let ended = s.endedAt { dict["endedAt"] = iso.string(from: ended) }
            if let reason = s.endReason { dict["endReason"] = reason }
            return dict
        }
        return ["sessions": sessions]
    }

    func listMITMSessionRecords(sessionName: String, query: [String: String]) -> (status: Int, body: [String: Any]) {
        guard CapturePathGuard.isValidSessionName(sessionName) else {
            return (400, ["message": "Invalid session name: \(sessionName)"])
        }
        guard let root = SharedStore.dataDirectory?
            .appendingPathComponent("mitm-capture", isDirectory: true) else {
            return (404, ["message": "Capture root unavailable"])
        }
        let dir = CaptureReader.sessionDirectory(root: root, name: sessionName)
        var isDir: ObjCBool = false
        guard FileManager.default.fileExists(atPath: dir.path, isDirectory: &isDir), isDir.boolValue else {
            return (404, ["message": "Session not found: \(sessionName)"])
        }

        let rawLimit = Int(query["limit"] ?? "") ?? 50
        let limit = max(1, min(rawLimit, 200))
        let offset = max(0, Int(query["offset"] ?? "") ?? 0)
        let hostFilter = query["host"]?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let methodFilter = query["method"]?.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        let statusFilter = query["status"]?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let searchFilter = query["search"]?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()

        let all = CaptureReader.records(in: dir)
        let filtered = all.filter { rec in
            Self.matchesTransactionFilter(
                host: rec.host,
                method: rec.method,
                status: rec.status,
                error: rec.error,
                url: rec.url,
                notes: rec.notes ?? [],
                graphqlOperation: rec.graphqlOperation,
                hostFilter: hostFilter,
                methodFilter: methodFilter,
                statusFilter: statusFilter,
                searchFilter: searchFilter
            )
        }
        let total = filtered.count
        let page: [CaptureRecord]
        if offset >= total {
            page = []
        } else {
            page = Array(filtered[offset..<min(total, offset + limit)])
        }
        let iso = ISO8601DateFormatter()
        let items = page.map { Self.encodeCaptureRecord($0, iso: iso) }
        return (200, [
            "total": total,
            "items": items,
        ])
    }

    func getMITMSessionRecordDetail(sessionName: String, seq: Int, query: [String: String]) -> (status: Int, body: [String: Any]) {
        guard CapturePathGuard.isValidSessionName(sessionName) else {
            return (400, ["message": "Invalid session name: \(sessionName)"])
        }
        guard let root = SharedStore.dataDirectory?
            .appendingPathComponent("mitm-capture", isDirectory: true) else {
            return (404, ["message": "Capture root unavailable"])
        }
        let dir = CaptureReader.sessionDirectory(root: root, name: sessionName)
        let records = CaptureReader.records(in: dir)
        guard let record = records.first(where: { $0.sequence == seq }) else {
            return (404, ["message": "Record #\(seq) not found in session \(sessionName)"])
        }

        let maxBodyBytes = Self.parseMaxBodyBytes(query["max_body_bytes"])
        let shouldDecode = Self.parseDecodeFlag(query["decode"])
        let detail = CaptureReader.detail(of: record, in: dir, includeBodies: true)
        let iso = ISO8601DateFormatter()

        var headersDict: [String: Any] = [
            "request": [],
            "response": [],
            "requestTrailers": [],
            "responseTrailers": [],
            "redactedNames": [],
        ]
        if let h = detail.headers {
            // 始终保证敏感头脱敏，即使磁盘会话未开启脱敏也不通过 MCP 暴露明文凭证。
            let policy = HeaderPolicy(enabled: true, maskSensitive: true)
            var redacted = Set(h.redactedNames)
            let maskFields: ([HeaderField]) -> [[String: Any]] = { fields in
                fields.map { f in
                    if policy.isSensitive(name: f.name) {
                        redacted.insert(f.name.lowercased())
                        return ["name": f.name, "value": "***"]
                    }
                    return ["name": f.name, "value": f.value]
                }
            }
            headersDict = [
                "request": maskFields(h.request),
                "response": maskFields(h.response),
                "requestTrailers": maskFields(h.requestTrailers),
                "responseTrailers": maskFields(h.responseTrailers),
                "redactedNames": Array(redacted).sorted(),
            ]
        }

        let reqBodyDict = Self.formatBodyForController(
            raw: detail.requestBody,
            originalSize: record.requestBody?.originalSize ?? detail.requestBody?.count ?? 0,
            originallyTruncated: record.requestBody?.truncated ?? false,
            contentType: record.requestBody?.contentType,
            contentEncoding: record.requestBody?.contentEncoding,
            isChunked: false,
            maxBodyBytes: maxBodyBytes,
            decode: shouldDecode
        )
        let respBodyDict = Self.formatBodyForController(
            raw: detail.responseBody,
            originalSize: record.responseBody?.originalSize ?? detail.responseBody?.count ?? 0,
            originallyTruncated: record.responseBody?.truncated ?? false,
            contentType: record.responseBody?.contentType ?? record.contentType,
            contentEncoding: record.responseBody?.contentEncoding,
            isChunked: record.chunked ?? false,
            maxBodyBytes: maxBodyBytes,
            decode: shouldDecode
        )

        return (200, [
            "record": Self.encodeCaptureRecord(record, iso: iso),
            "headers": headersDict,
            "requestBody": reqBodyDict,
            "responseBody": respBodyDict,
        ])
    }

    func listMITMRewrites() -> [String: Any]? {
        let cfg = SharedStore.readConfig() ?? [:]
        let (parsed, _) = RewriteConfig.parse(cfg["rewrite"])
        let mitmCfg = mitmRuntime?.mitm ?? MITMConfig.parse(cfg["mitm"] as? [String: Any]).config
        let unreachableIDs = Set(parsed.unreachable(mitm: mitmCfg).map(\.id))
        let rules = parsed.rules.map { rule in
            Self.serializeRewriteRule(rule, reachable: !unreachableIDs.contains(rule.id))
        }
        return ["rules": rules]
    }

    func createMITMRewrite(body: [String: Any]) -> (status: Int, body: [String: Any]) {
        var cfg = SharedStore.readConfig() ?? [:]
        var rawList = (cfg["rewrite"] as? [[String: Any]]) ?? []

        guard let normalized = Self.normalizeRewriteInput(body, existingID: nil) else {
            return (400, ["message": "Missing required rewrite fields: kind, match, replace"])
        }
        let ruleID = normalized["id"] as! String
        if rawList.contains(where: { ($0["id"] as? String) == ruleID }) {
            return (400, ["message": "Rewrite rule id already exists: \(ruleID)"])
        }

        rawList.append(normalized)
        let (parsed, issues) = RewriteConfig.parse(rawList)
        let errors = issues.filter { $0.severity == .error }
        if !errors.isEmpty {
            return (400, ["message": errors.map(\.description).joined(separator: "; ")])
        }
        guard let created = parsed.rules.first(where: { $0.id == ruleID }) else {
            return (400, ["message": "Invalid rewrite rule"])
        }

        cfg["rewrite"] = rawList
        let runtime = hotReloadMITMFromExternalController(cfg: cfg)
        let unreachableIDs = Set(runtime.rewrite.unreachable(mitm: runtime.mitm).map(\.id))
        return (201, Self.serializeRewriteRule(created, reachable: !unreachableIDs.contains(created.id)))
    }

    func updateMITMRewrite(id: String, body: [String: Any]) -> (status: Int, body: [String: Any]) {
        var cfg = SharedStore.readConfig() ?? [:]
        var rawList = (cfg["rewrite"] as? [[String: Any]]) ?? []
        guard let idx = rawList.firstIndex(where: { ($0["id"] as? String) == id }) else {
            return (404, ["message": "Rewrite rule not found: \(id)"])
        }

        var merged = rawList[idx]
        if let enabled = body["enabled"] as? Bool { merged["enabled"] = enabled }
        if let kind = (body["kind"] as? String) ?? (body["type"] as? String)
            ?? ((body["action"] as? [String: Any])?["kind"] as? String)
            ?? ((body["action"] as? [String: Any])?["type"] as? String) {
            merged["kind"] = kind
        }
        if let match = body["match"] as? String { merged["match"] = match }
        if let replace = (body["replace"] as? String)
            ?? ((body["action"] as? [String: Any])?["replace"] as? String) {
            merged["replace"] = replace
        }
        if let hosts = body["hosts"] as? [String] { merged["hosts"] = hosts }
        if let statusCode = (body["status-code"] as? Int) ?? (body["statusCode"] as? Int) {
            merged["status-code"] = statusCode
        }
        if let respHeaders = (body["response-headers"] as? [String]) ?? (body["responseHeaders"] as? [String]) {
            merged["response-headers"] = respHeaders
        }
        if let comment = (body["comment"] as? String) ?? (body["name"] as? String) {
            merged["comment"] = comment
        }
        if let ops = (body["graphql-operations"] as? [String]) ?? (body["graphqlOperations"] as? [String]) {
            merged["graphql-operations"] = ops
        }
        merged["id"] = id

        rawList[idx] = merged
        let (parsed, issues) = RewriteConfig.parse(rawList)
        let errors = issues.filter { $0.severity == .error }
        if !errors.isEmpty {
            return (400, ["message": errors.map(\.description).joined(separator: "; ")])
        }
        guard let updated = parsed.rules.first(where: { $0.id == id }) else {
            return (400, ["message": "Invalid rewrite rule update"])
        }

        cfg["rewrite"] = rawList
        let runtime = hotReloadMITMFromExternalController(cfg: cfg)
        let unreachableIDs = Set(runtime.rewrite.unreachable(mitm: runtime.mitm).map(\.id))
        return (200, Self.serializeRewriteRule(updated, reachable: !unreachableIDs.contains(updated.id)))
    }

    func deleteMITMRewrite(id: String) -> (status: Int, error: String?) {
        var cfg = SharedStore.readConfig() ?? [:]
        var rawList = (cfg["rewrite"] as? [[String: Any]]) ?? []
        let before = rawList.count
        rawList.removeAll { ($0["id"] as? String) == id }
        guard rawList.count < before else {
            return (404, "Rewrite rule not found: \(id)")
        }
        cfg["rewrite"] = rawList
        _ = hotReloadMITMFromExternalController(cfg: cfg)
        return (204, nil)
    }

    func listMITMBreakpointRules() -> [String: Any]? {
        let cfg = SharedStore.readConfig() ?? [:]
        let (parsed, _) = BreakpointConfig.parse(cfg["breakpoints"])
        return ["rules": parsed.rules.map(Self.serializeBreakpointRule)]
    }

    func createMITMBreakpointRule(body: [String: Any]) -> (status: Int, body: [String: Any]) {
        var cfg = SharedStore.readConfig() ?? [:]
        var rawList = (cfg["breakpoints"] as? [[String: Any]]) ?? []
        guard let normalized = Self.normalizeBreakpointInput(body, existingID: nil) else {
            return (400, ["message": "Missing required breakpoint fields: match"])
        }
        let ruleID = normalized["id"] as! String
        if rawList.contains(where: { ($0["id"] as? String) == ruleID }) {
            return (400, ["message": "Breakpoint rule id already exists: \(ruleID)"])
        }
        rawList.append(normalized)
        let (parsed, issues) = BreakpointConfig.parse(rawList)
        let errors = issues.filter { $0.severity == .error }
        if !errors.isEmpty {
            return (400, ["message": errors.map(\.description).joined(separator: "; ")])
        }
        guard let created = parsed.rules.first(where: { $0.id == ruleID }) else {
            return (400, ["message": "Invalid breakpoint rule"])
        }
        cfg["breakpoints"] = rawList
        _ = hotReloadMITMFromExternalController(cfg: cfg)
        return (201, Self.serializeBreakpointRule(created))
    }

    func deleteMITMBreakpointRule(id: String) -> (status: Int, error: String?) {
        var cfg = SharedStore.readConfig() ?? [:]
        var rawList = (cfg["breakpoints"] as? [[String: Any]]) ?? []
        let before = rawList.count
        rawList.removeAll { ($0["id"] as? String) == id }
        guard rawList.count < before else {
            return (404, "Breakpoint rule not found: \(id)")
        }
        cfg["breakpoints"] = rawList
        _ = hotReloadMITMFromExternalController(cfg: cfg)
        return (204, nil)
    }

    func getMITMBreakpoints() -> [String: Any]? {
        Self.mitmBreakpointsReply()
    }

    func resolveMITMBreakpoint(id: String, body: [String: Any]) -> (status: Int, body: [String: Any]) {
        let decision = Self.breakpointDecision(id: id, body: body)
        let ok = BreakpointCoordinator.shared.resolve(decision)
        return ok ? (200, ["ok": true]) : (404, ["message": "Breakpoint not found: \(id)"])
    }

    static func mitmBreakpointsReply() -> [String: Any] {
        let items = BreakpointCoordinator.shared.pendingList()
        var itemDicts: [[String: Any]] = []
        if let data = try? JSONEncoder().encode(items),
           let parsed = try? JSONSerialization.jsonObject(with: data) as? [[String: Any]] {
            itemDicts = parsed
        }
        return [
            "items": itemDicts,
            "maxConcurrent": BreakpointCoordinator.maxConcurrent,
            "heartbeatAgeSeconds": BreakpointCoordinator.shared.heartbeatAgeSeconds(),
        ]
    }

    static func serializeBreakpointRule(_ rule: BreakpointRule) -> [String: Any] {
        var dict: [String: Any] = [
            "id": rule.id,
            "match": rule.match,
            "enabled": rule.enabled,
            "onRequest": rule.onRequest,
            "onResponse": rule.onResponse,
            "timeoutSeconds": rule.timeoutSeconds,
            "comment": rule.comment,
        ]
        dict["hosts"] = rule.hosts
        return dict
    }

    private static func normalizeBreakpointInput(_ body: [String: Any], existingID: String?) -> [String: Any]? {
        guard let match = body["match"] as? String, !match.isEmpty else { return nil }
        let id = existingID
            ?? ((body["id"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines)).flatMap { $0.isEmpty ? nil : $0 }
            ?? "bp-\(UUID().uuidString.prefix(8).lowercased())"
        var out: [String: Any] = [
            "id": id,
            "match": match,
            "enabled": (body["enabled"] as? Bool) ?? true,
            "on-request": (body["on-request"] as? Bool) ?? (body["onRequest"] as? Bool) ?? true,
            "on-response": (body["on-response"] as? Bool) ?? (body["onResponse"] as? Bool) ?? false,
        ]
        if let hosts = body["hosts"] as? [String] { out["hosts"] = hosts }
        if let timeout = (body["timeout-seconds"] as? Int) ?? (body["timeoutSeconds"] as? Int) {
            out["timeout-seconds"] = timeout
        }
        if let comment = (body["comment"] as? String) ?? (body["name"] as? String) {
            out["comment"] = comment
        }
        return out
    }

    static func breakpointDecision(id: String, body: [String: Any]) -> BreakpointDecisionPayload {
        var headers: [BreakpointHeader]?
        if let rawHeaders = body["headers"] as? [[String: Any]] {
            headers = rawHeaders.compactMap { dict in
                guard let name = dict["name"] as? String else { return nil }
                return BreakpointHeader(name: name, value: dict["value"] as? String ?? "")
            }
        }
        return BreakpointDecisionPayload(
            id: id,
            action: (body["action"] as? String) ?? "pass",
            method: body["method"] as? String,
            url: body["url"] as? String,
            status: (body["status"] as? Int) ?? (body["status-code"] as? Int),
            headers: headers,
            bodyBase64: body["bodyBase64"] as? String)
    }

    func getMITMScripts() -> [String: Any]? {
        let cfg = SharedStore.readConfig() ?? [:]
        let mitmDict = (cfg["mitm"] as? [String: Any]) ?? [:]
        let reqScript = (mitmDict["script-request"] as? String) ?? mitmRuntime?.mitm.scriptRequest ?? ""
        let respScript = (mitmDict["script-response"] as? String) ?? mitmRuntime?.mitm.scriptResponse ?? ""
        let enabled = !reqScript.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            || !respScript.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        return [
            "enabled": enabled,
            "requestScript": reqScript,
            "responseScript": respScript,
            "issues": (mitmRuntime?.issues ?? []).map(\.description),
        ]
    }

    func patchMITMScripts(body: [String: Any]) -> (status: Int, body: [String: Any]) {
        var cfg = SharedStore.readConfig() ?? [:]
        var mitmDict = (cfg["mitm"] as? [String: Any]) ?? [:]

        var reqScript = (mitmDict["script-request"] as? String) ?? ""
        var respScript = (mitmDict["script-response"] as? String) ?? ""

        if let r = body["requestScript"] as? String { reqScript = r }
        if let s = body["responseScript"] as? String { respScript = s }
        if let enabled = body["enabled"] as? Bool, !enabled {
            reqScript = ""
            respScript = ""
        }

        mitmDict["script-request"] = reqScript
        mitmDict["script-response"] = respScript
        cfg["mitm"] = mitmDict

        let runtime = hotReloadMITMFromExternalController(cfg: cfg)
        let active = !reqScript.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            || !respScript.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        return (200, [
            "enabled": active,
            "requestScript": reqScript,
            "responseScript": respScript,
            "issues": runtime.issues.map(\.description),
        ])
    }

    func getPcapStatus() -> [String: Any]? {
        let st = pcapSink.statusSnapshot()
        var out: [String: Any] = [
            "active": st.active,
            "file": st.file,
            "packets": Int(st.packets),
            "bytes": Int(st.bytes),
            "dropped": st.dropped,
            "startedAt": st.startedAt,
            "elapsed": st.elapsed,
            "maxBytes": Int(st.maxBytes),
            "maxDuration": Int(st.maxDuration),
        ]
        if !st.lastStopReason.isEmpty {
            out["stopReason"] = st.lastStopReason
        }
        return out
    }

    func startPcap(body: [String: Any]) -> (status: Int, body: [String: Any]) {
        guard let directory = SharedStore.dataDirectory?
            .appendingPathComponent("pcap", isDirectory: true) else {
            return (500, ["message": "Shared data directory unavailable"])
        }
        let rawDur = (body["max_duration"] as? NSNumber)?.doubleValue
            ?? (body["maxDuration"] as? NSNumber)?.doubleValue
            ?? Self.mcpDefaultPcapDuration
        let rawBytes = (body["max_bytes"] as? NSNumber)?.uint64Value
            ?? (body["maxBytes"] as? NSNumber)?.uint64Value
            ?? Self.mcpDefaultPcapBytes

        let clampedDuration = max(1, min(rawDur, Self.mcpHardMaxPcapDuration))
        let clampedBytes = max(PcapRecorder.minMaxFileBytes, min(rawBytes, Self.mcpHardMaxPcapBytes))

        guard let snap = pcapSink.start(
            directory: directory,
            maxFileBytes: clampedBytes,
            maxDurationSeconds: clampedDuration
        ) else {
            return (500, ["message": "Failed to start PCAP recording"])
        }
        var out: [String: Any] = [
            "active": snap.active,
            "file": snap.file ?? "",
            "packets": Int(snap.packets),
            "bytes": Int(snap.bytes),
            "dropped": snap.dropped,
            "startedAt": snap.startedAt,
            "elapsed": snap.elapsed,
            "maxBytes": Int(snap.maxBytes),
            "maxDuration": Int(snap.maxDuration),
        ]
        if let reason = snap.stopReason { out["stopReason"] = reason }
        return (200, out)
    }

    func stopPcap() -> (status: Int, body: [String: Any]) {
        if let result = pcapSink.stop() {
            return (200, [
                "file": result.file?.lastPathComponent ?? "",
                "path": result.file?.path ?? "",
                "packets": Int(result.packets),
                "bytes": Int(result.bytes),
                "dropped": result.dropped,
                "duration": result.duration,
                "stopReason": result.stopReason,
            ])
        }
        return (200, [
            "file": "",
            "path": "",
            "packets": 0,
            "bytes": 0,
            "dropped": 0,
            "duration": 0,
            "stopReason": "manual",
        ])
    }

    func listPcapFiles() -> [String: Any]? {
        guard let dir = SharedStore.dataDirectory?
            .appendingPathComponent("pcap", isDirectory: true) else {
            return ["files": []]
        }
        let names = (try? FileManager.default.contentsOfDirectory(atPath: dir.path)) ?? []
        let iso = ISO8601DateFormatter()
        var entries: [(mtime: Date, dict: [String: Any])] = []
        for name in names where name.hasSuffix(".pcap") || name.hasSuffix(".pcapng") {
            let url = dir.appendingPathComponent(name)
            guard let attrs = try? FileManager.default.attributesOfItem(atPath: url.path) else { continue }
            let size = (attrs[.size] as? NSNumber)?.uint64Value ?? 0
            let mtime = (attrs[.modificationDate] as? Date) ?? Date.distantPast
            entries.append((mtime, [
                "name": name,
                "path": url.path,
                "bytes": Int(size),
                "modifiedAt": iso.string(from: mtime),
            ]))
        }
        entries.sort { $0.mtime > $1.mtime }
        return ["files": entries.map(\.dict)]
    }

    // MARK: - MCP 控制面辅助方法

    private func hotReloadMITMFromExternalController(cfg initialCfg: [String: Any]) -> MITMRuntime {
        var cfg = initialCfg
        let prevRev = (cfg["mcpConfigRevision"] as? Int) ?? 0
        cfg["mcpConfigRevision"] = prevRev + 1
        cfg["mcpConfigUpdatedAt"] = Date().timeIntervalSince1970
        SharedStore.writeConfig(cfg)

        let profile = Self.loadProfile()
        let ruleLines = Self.ruleLines(profile: profile, cfg: cfg)
        let newRuntime = MITMRuntime(
            cfg: cfg,
            ruleLines: ruleLines,
            sessionsRoot: SharedStore.dataDirectory?
                .appendingPathComponent("mitm-capture", isDirectory: true),
            caDirectory: SharedStore.dataDirectory?
                .appendingPathComponent("mitm", isDirectory: true),
            log: { message in Diag.log(.info, "mitm", message) }
        )
        mitmRuntime = newRuntime
        lastMITMConfigFingerprint = Self.mitmConfigFingerprint(cfg: cfg, ruleLines: ruleLines)
        streamEngine?.setMITMRuntime(newRuntime)
        if let d = dispatcher {
            Self.installECHStrip(runtime: newRuntime, dispatcher: d)
        }
        LocalProxyServer.shared.setMITMRuntime(newRuntime)
        return newRuntime
    }

    private static func parseMaxBodyBytes(_ raw: String?) -> Int {
        guard let raw, let val = Int(raw) else { return mcpDefaultMaxBodyBytes }
        return max(0, min(val, mcpHardMaxBodyBytes))
    }

    private static func parseDecodeFlag(_ raw: String?) -> Bool {
        guard let raw else { return true }
        let lower = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return lower != "false" && lower != "0" && lower != "no"
    }

    private static func matchesTransactionFilter(
        host: String,
        method: String,
        status: Int?,
        error: String?,
        url: String,
        notes: [String],
        graphqlOperation: String?,
        hostFilter: String?,
        methodFilter: String?,
        statusFilter: String?,
        searchFilter: String?
    ) -> Bool {
        if let hf = hostFilter, !hf.isEmpty, !host.lowercased().contains(hf) {
            return false
        }
        if let mf = methodFilter, !mf.isEmpty, method.uppercased() != mf {
            return false
        }
        if let sf = statusFilter, !sf.isEmpty {
            if sf == "error" || sf == "err" {
                let isErr = (error != nil && !(error?.isEmpty ?? true)) || ((status ?? 0) >= 400)
                if !isErr { return false }
            } else if sf.count == 3, sf.hasSuffix("xx"), let lead = Int(String(sf.prefix(1))) {
                guard let st = status, (st / 100) == lead else { return false }
            } else if let exact = Int(sf) {
                guard status == exact else { return false }
            }
        }
        if let q = searchFilter, !q.isEmpty {
            let hitURL = url.lowercased().contains(q)
            let hitHost = host.lowercased().contains(q)
            let hitNotes = notes.contains { $0.lowercased().contains(q) }
            let hitOp = (graphqlOperation ?? "").lowercased().contains(q)
            let hitErr = (error ?? "").lowercased().contains(q)
            if !(hitURL || hitHost || hitNotes || hitOp || hitErr) {
                return false
            }
        }
        return true
    }

    private static func formatBodyForController(
        raw: Data?,
        originalSize: Int,
        originallyTruncated: Bool,
        contentType: String?,
        contentEncoding: String?,
        isChunked: Bool,
        maxBodyBytes: Int,
        decode: Bool
    ) -> [String: Any] {
        var out: [String: Any] = [
            "originalSize": originalSize,
            "truncated": originallyTruncated,
            "isText": false,
            "decoded": decode,
        ]
        if let contentType { out["contentType"] = contentType }
        if let contentEncoding { out["contentEncoding"] = contentEncoding }

        guard let raw, !raw.isEmpty else {
            out["size"] = 0
            return out
        }

        let formatted = HTTPBodyDecoder.format(
            raw,
            contentType: contentType,
            transferEncoding: (decode && isChunked) ? "chunked" : nil,
            contentEncoding: decode ? contentEncoding : nil,
            isChunkedHint: decode && isChunked,
            maxOutputBytes: HTTPBodyDecoder.defaultMaxDecompressedBytes,
            maxHexBytes: mcpBinaryHexPreviewBytes
        )

        out["originalSize"] = max(originalSize, formatted.decodedSize)
        if let note = formatted.note { out["note"] = note }

        if let text = formatted.formattedText ?? formatted.rawText {
            let truncated = Self.truncateUTF8(text, maxBytes: maxBodyBytes)
            out["isText"] = true
            out["size"] = truncated.text.utf8.count
            out["truncated"] = originallyTruncated || truncated.truncated || formatted.sizeLimitExceeded
            out["text"] = truncated.text
        } else {
            out["isText"] = false
            out["size"] = formatted.decodedSize
            out["truncated"] = originallyTruncated || formatted.decodedSize > mcpBinaryHexPreviewBytes || formatted.sizeLimitExceeded
            out["hexPreview"] = formatted.hexPreview ?? Self.simpleHexPreview(formatted.decodedData, maxBytes: mcpBinaryHexPreviewBytes)
        }
        return out
    }

    private static func truncateUTF8(_ text: String, maxBytes: Int) -> (text: String, truncated: Bool) {
        let utf8 = text.utf8
        if utf8.count <= maxBytes {
            return (text, false)
        }
        guard maxBytes > 0 else { return ("", true) }
        var count = 0
        var endIdx = text.startIndex
        for idx in text.indices {
            let nextIdx = text.index(after: idx)
            let charBytes = text[idx..<nextIdx].utf8.count
            if count + charBytes > maxBytes { break }
            count += charBytes
            endIdx = nextIdx
        }
        return (String(text[..<endIdx]), true)
    }

    private static func simpleHexPreview(_ data: Data, maxBytes: Int) -> String {
        let prefix = data.prefix(maxBytes)
        return prefix.map { String(format: "%02x", $0) }.joined(separator: " ")
    }

    private static func encodeCaptureRecord(_ r: CaptureRecord, iso: ISO8601DateFormatter) -> [String: Any] {
        var dict: [String: Any] = [
            "sequence": r.sequence,
            "method": r.method,
            "scheme": r.scheme,
            "host": r.host,
            "port": r.port,
            "path": SensitiveData.maskedURLPath(r.path),
            "url": SensitiveData.maskedURLPath(r.url),
            "startedAt": iso.string(from: r.startedAt),
            "bytesUp": r.bytesUp,
            "bytesDown": r.bytesDown,
        ]
        if let ua = r.userAgent { dict["userAgent"] = ua }
        if let st = r.status { dict["status"] = st }
        if let ct = r.contentType { dict["contentType"] = ct }
        if let cl = r.contentLength { dict["contentLength"] = cl }
        if let ch = r.chunked { dict["chunked"] = ch }
        if let dur = r.durationMs { dict["durationMs"] = dur }
        if let ttfb = r.ttfbMs { dict["ttfbMs"] = ttfb }
        if let rule = r.rule { dict["rule"] = rule }
        if let policy = r.policy { dict["policy"] = policy }
        if let error = r.error { dict["error"] = error }
        if let notes = r.notes, !notes.isEmpty { dict["notes"] = notes }
        if let op = r.graphqlOperation { dict["graphqlOperation"] = op }
        if let processName = r.processName { dict["processName"] = processName }
        if let processPath = r.processPath { dict["processPath"] = processPath }
        if let processPid = r.processPid { dict["processPid"] = Int(processPid) }
        if let frames = r.wsFrames, !frames.isEmpty {
            dict["wsFrames"] = frames.map { frame in
                [
                    "direction": frame.direction,
                    "offsetMs": frame.offsetMs,
                    "opcode": frame.opcode,
                    "fin": frame.fin,
                    "rsv1": frame.rsv1,
                    "payloadBase64": frame.payloadBase64,
                    "payloadSize": frame.payloadSize,
                    "truncated": frame.truncated,
                ] as [String: Any]
            }
        }
        if let messages = r.wsMessages, !messages.isEmpty {
            dict["wsMessages"] = messages.map { message in
                [
                    "direction": message.direction,
                    "offsetMs": message.offsetMs,
                    "opcode": message.opcode,
                    "payloadBase64": message.payloadBase64,
                    "payloadSize": message.payloadSize,
                    "compressed": message.compressed,
                    "truncated": message.truncated,
                ] as [String: Any]
            }
        }
        return dict
    }

    private static func serializeRewriteRule(_ rule: RewriteRule, reachable: Bool) -> [String: Any] {
        var dict: [String: Any] = [
            "id": rule.id,
            "name": rule.comment.isEmpty ? rule.id : rule.comment,
            "kind": rule.kind.rawValue,
            "enabled": rule.enabled,
            "match": rule.match,
            "replace": rule.replace,
            "action": [
                "kind": rule.kind.rawValue,
                "replace": rule.replace,
            ],
            "hosts": rule.hosts,
            "responseHeaders": rule.responseHeaders,
            "comment": rule.comment,
            "graphqlOperations": rule.graphqlOperations,
            "reachable": reachable,
        ]
        if let code = rule.statusCode { dict["statusCode"] = code }
        return dict
    }

    private static func normalizeRewriteInput(_ body: [String: Any], existingID: String?) -> [String: Any]? {
        let actionObj = body["action"] as? [String: Any]
        guard let kind = (body["kind"] as? String)
                ?? (body["type"] as? String)
                ?? (actionObj?["kind"] as? String)
                ?? (actionObj?["type"] as? String),
              let match = body["match"] as? String,
              let replace = (body["replace"] as? String) ?? (actionObj?["replace"] as? String) else {
            return nil
        }
        let id = existingID
            ?? ((body["id"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines)).flatMap { $0.isEmpty ? nil : $0 }
            ?? "mcp-\(UUID().uuidString.prefix(8).lowercased())"
        var out: [String: Any] = [
            "id": id,
            "kind": kind,
            "match": match,
            "replace": replace,
            "enabled": (body["enabled"] as? Bool) ?? true,
        ]
        if let hosts = body["hosts"] as? [String] { out["hosts"] = hosts }
        if let statusCode = (body["status-code"] as? Int) ?? (body["statusCode"] as? Int) {
            out["status-code"] = statusCode
        }
        if let respHeaders = (body["response-headers"] as? [String]) ?? (body["responseHeaders"] as? [String]) {
            out["response-headers"] = respHeaders
        }
        if let comment = (body["comment"] as? String) ?? (body["name"] as? String) {
            out["comment"] = comment
        }
        if let ops = (body["graphql-operations"] as? [String]) ?? (body["graphqlOperations"] as? [String]) {
            out["graphql-operations"] = ops
        }
        return out
    }

    /// 复用 MITM CA 为外部控制面（`http-api-tls`）签发覆盖本机与监听地址的服务端证书。
    private func makeExternalControllerTLSIdentity(bindHost: String) -> SecIdentity? {
        guard let runtime = mitmRuntime else { return nil }
        var hosts = ["127.0.0.1", "localhost", "::1"]
        let trimmed = bindHost
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
        if !trimmed.isEmpty, trimmed != "0.0.0.0", trimmed != "::", !hosts.contains(trimmed) {
            hosts.insert(trimmed, at: 0)
        }
        return runtime.makeServerTLSIdentity(hosts: hosts)
    }

    /// 构造加密 DNS 跟随出站模式（`encrypted-dns-follow-outbound-mode`）处理器：
    /// 开启后按当前出站模式（全局/规则）通过 `ProxyDialer` + `BoringTLSStream` 转发 DoH/DoT 查询，
    /// 并对代理服务器自身域名与 DNS 上游主机名严格直连防回环。
    static func makeProxiedEncryptedDNSHandler(
        ruleEngine: RuleEngine?,
        routingMode: RoutingMode,
        globalProxy: String,
        outboundDomains: [String],
        dnsUpstreams: [String]
    ) -> DnsProxy.ProxiedEncryptedDNSHandler? {
        #if BORING_TLS
        guard routingMode != .direct else { return nil }
        var bypassDomains = Set(outboundDomains.map { $0.lowercased() })
        for server in dnsUpstreams {
            if let host = URL(string: server)?.host?.lowercased(), !host.isEmpty {
                bypassDomains.insert(host)
            }
        }
        let frozenBypass = bypassDomains
        nonisolated(unsafe) let capturedRuleEngine = ruleEngine
        return { server, query, timeout, completion in
            // 防回环：查询代理服务器域名或加密 DNS 服务器自身域名时，强制走物理网卡直连。
            if let qName = DnsMessage.parseQuestion(query)?.name.lowercased() {
                let normalized = qName.hasSuffix(".") ? String(qName.dropLast()) : qName
                if frozenBypass.contains(normalized) {
                    return false
                }
            }
            let isDoH = server.hasPrefix("https://")
            let isDoT = server.hasPrefix("tls://")
            guard isDoH || isDoT,
                  let url = URL(string: server),
                  let host = url.host, !host.isEmpty else {
                return false
            }
            let port = UInt16(url.port ?? (isDoH ? 443 : 853))
            let path = url.path.isEmpty ? "/dns-query" : url.path

            // 按当前出站模式选择代理策略（统一经 RuleEngine 解析，支持策略组与 Smart 组）
            let policy: String?
            switch routingMode {
            case .direct:
                policy = nil
            case .global:
                if let rules = capturedRuleEngine {
                    let ipVal = IPPrefix.parseIP(host) ?? (IPPrefix.parseIP(FakeIPPool.dnsAddress) ?? 0)
                    let domainVal = IPPrefix.parseIP(host) == nil ? host : nil
                    let ctx = MatchContext(destination: ipVal, port: port, domain: domainVal)
                    let out = rules.finalOutbound(for: ctx) ?? rules.finalOutbound
                    if case .stream(_, let name) = out {
                        policy = name
                    } else {
                        policy = nil
                    }
                } else {
                    let gp = globalProxy.trimmingCharacters(in: .whitespaces)
                    let upper = gp.uppercased()
                    policy = (!gp.isEmpty && upper != "DIRECT" && upper != "REJECT") ? gp : nil
                }
            case .rule:
                if let rules = capturedRuleEngine {
                    let ipVal = IPPrefix.parseIP(host) ?? (IPPrefix.parseIP(FakeIPPool.dnsAddress) ?? 0)
                    let domainVal = IPPrefix.parseIP(host) == nil ? host : nil
                    let ctx = MatchContext(destination: ipVal, port: port, domain: domainVal)
                    let out = rules.outbound(for: ctx) ?? rules.finalOutbound(for: ctx) ?? rules.finalOutbound
                    if case .stream(_, let name) = out {
                        policy = name
                    } else {
                        policy = nil
                    }
                } else {
                    policy = nil
                }
            }
            guard let policy, let dialer = DialerRegistry.shared.dialer(for: policy) else {
                return false
            }

            let queue = DispatchQueue.global(qos: .utility)
            final class Box: @unchecked Sendable {
                private let lock = NSLock()
                private var done = false
                private var stream: ProxyStream?
                func attach(_ s: ProxyStream) -> Bool {
                    lock.lock()
                    if done { lock.unlock(); s.cancel(); return false }
                    stream = s
                    lock.unlock()
                    return true
                }
                func finish() -> (won: Bool, stream: ProxyStream?) {
                    lock.lock()
                    if done { lock.unlock(); return (false, nil) }
                    done = true
                    let s = stream
                    stream = nil
                    lock.unlock()
                    return (true, s)
                }
            }

            let box = Box()
            let timer = DispatchSource.makeTimerSource(queue: queue)
            timer.schedule(deadline: .now() + max(1.0, timeout))
            timer.setEventHandler {
                let res = box.finish()
                guard res.won else { return }
                res.stream?.cancel()
                completion(nil)
            }
            timer.resume()

            let complete: @Sendable (Data?) -> Void = { data in
                let res = box.finish()
                guard res.won else { return }
                timer.cancel()
                res.stream?.cancel()
                completion(data)
            }

            dialer.connect(host: host, port: port, queue: queue) { result in
                switch result {
                case .failure:
                    complete(nil)
                case .success(let base):
                    guard box.attach(base) else { return }
                    let tlsOpts = BoringTLSOptions()
                    tlsOpts.serverName = host
                    tlsOpts.skipVerify = DnsProxy.encryptedDNSSkipCertVerification
                    if isDoH {
                        tlsOpts.alpn = ["http/1.1"]
                    }
                    BoringTLSStream.connect(base: base, options: tlsOpts, queue: queue) { tlsResult in
                        switch tlsResult {
                        case .failure:
                            complete(nil)
                        case .success(let tlsStream):
                            guard box.attach(tlsStream) else { return }
                            let payload: Data
                            if isDoH {
                                var req = "POST \(path) HTTP/1.1\r\nHost: \(host)\r\n"
                                req += "Content-Type: application/dns-message\r\n"
                                req += "Accept: application/dns-message\r\n"
                                req += "Content-Length: \(query.count)\r\nConnection: close\r\n\r\n"
                                var d = Data(req.utf8)
                                d.append(query)
                                payload = d
                            } else {
                                var d = Data(capacity: 2 + query.count)
                                d.append(UInt8((query.count >> 8) & 0xFF))
                                d.append(UInt8(query.count & 0xFF))
                                d.append(query)
                                payload = d
                            }
                            tlsStream.send(payload) { sendErr in
                                if sendErr != nil { complete(nil); return }
                                final class Acc: @unchecked Sendable {
                                    var buf = Data()
                                }
                                let acc = Acc()
                                func readMore() {
                                    tlsStream.receive(maximumLength: 65535) { chunk, isComplete, recvErr in
                                        if recvErr != nil { complete(nil); return }
                                        if let chunk {
                                            if acc.buf.count + chunk.count > 131_072 {
                                                complete(nil)
                                                return
                                            }
                                            acc.buf.append(chunk)
                                        }
                                        if isDoH {
                                            let sep = Data([13, 10, 13, 10])
                                            if let range = acc.buf.range(of: sep) {
                                                let head = String(decoding: acc.buf[..<range.lowerBound], as: UTF8.self)
                                                guard head.hasPrefix("HTTP/1.1 200") || head.hasPrefix("HTTP/1.0 200") else {
                                                    complete(nil)
                                                    return
                                                }
                                                let body = Data(acc.buf[range.upperBound...])
                                                var expectedLen: Int?
                                                var isChunked = false
                                                for line in head.components(separatedBy: "\r\n") {
                                                    let low = line.lowercased()
                                                    if low.hasPrefix("content-length:") {
                                                        let parts = line.split(separator: ":", maxSplits: 1)
                                                        if parts.count == 2,
                                                           let n = Int(parts[1].trimmingCharacters(in: .whitespaces)),
                                                           n >= 0, n <= 131_072 {
                                                            expectedLen = n
                                                        }
                                                    } else if low.hasPrefix("transfer-encoding:"), low.contains("chunked") {
                                                        isChunked = true
                                                    }
                                                }
                                                if isChunked {
                                                    let decoded = HTTPBodyDecoder.decodePayload(
                                                        body, transferEncoding: "chunked",
                                                        contentEncoding: nil,
                                                        isChunkedHint: true,
                                                        maxOutputBytes: 131_072)
                                                    if decoded.chunkedComplete && !decoded.sizeLimitExceeded {
                                                        complete(decoded.data)
                                                        return
                                                    }
                                                } else if let n = expectedLen, body.count >= n {
                                                    complete(Data(body.prefix(n)))
                                                    return
                                                } else if isComplete && !body.isEmpty {
                                                    complete(body)
                                                    return
                                                }
                                            }
                                        } else {
                                            if acc.buf.count >= 2 {
                                                let msgLen = (Int(acc.buf[0]) << 8) | Int(acc.buf[1])
                                                if msgLen > 0, acc.buf.count >= 2 + msgLen {
                                                    complete(Data(acc.buf[2..<(2 + msgLen)]))
                                                    return
                                                }
                                            }
                                        }
                                        if isComplete {
                                            complete(nil)
                                            return
                                        }
                                        readMore()
                                    }
                                }
                                readMore()
                            }
                        }
                    }
                }
            }
            return true
        }
        #else
        return nil
        #endif
    }

    func getRules() -> [[String: Any]] {
        let profile = Self.loadProfile()
        let cfg = SharedStore.readConfig() ?? [:]
        let lines = Self.ruleLines(profile: profile, cfg: cfg)
        let hits = RuleHitStore.shared.snapshot()
        var out: [[String: Any]] = []
        out.reserveCapacity(lines.count)
        for line in lines {
            guard let parsed = ProfileRule.parse(line) else { continue }
            out.append([
                "type": parsed.kind.rawValue,
                "payload": parsed.value,
                "proxy": parsed.policy,
                "hits": Int(hits[line] ?? 0),
            ])
        }
        return out
    }

    static func mitmConfigFingerprint(cfg: [String: Any], ruleLines: [String]) -> String {
        let httpRules = ruleLines.filter { line in
            let upper = line.trimmingCharacters(in: .whitespaces).uppercased()
            return upper.hasPrefix("USER-AGENT,") || upper.hasPrefix("URL-REGEX,")
        }
        let payload: [String: Any] = [
            "mitm": cfg["mitm"] ?? [:],
            "capture": cfg["capture"] ?? [:],
            "rewrite": cfg["rewrite"] ?? [],
            "httpRules": httpRules,
        ]
        guard let data = try? JSONSerialization.data(withJSONObject: payload, options: [.sortedKeys]) else {
            return UUID().uuidString
        }
        return String(decoding: data, as: UTF8.self)
    }

    func getConnections() -> [String: Any] {
        let iso = ISO8601DateFormatter()
        var conns: [[String: Any]] = []
        for r in NativeRelay.activeSnapshots() {
            conns.append([
                "id": r.id,
                "metadata": [
                    "network": "tcp",
                    "type": "TUN",
                    "host": r.host,
                    "destinationPort": "\(r.port)",
                ],
                "upload": Int(r.upload),
                "download": Int(r.download),
                "start": iso.string(from: r.startedAt),
                "chains": r.chains,
                "rule": r.rule,
            ])
        }
        for r in ProxyStreamRelay.activeSnapshots() {
            conns.append([
                "id": r.id,
                "metadata": [
                    "network": "tcp",
                    "type": "HTTP/SOCKS5",
                ],
                "upload": Int(r.upload),
                "download": Int(r.download),
                "start": iso.string(from: r.startedAt),
                "chains": r.chains,
                "rule": "",
            ])
        }
        let totals = currentTrafficBytes()
        return [
            "downloadTotal": Int(totals.down),
            "uploadTotal": Int(totals.up),
            "connections": conns,
        ]
    }

    func closeAllConnections() {
        _ = NativeRelay.cancelAllRelays()
        _ = ProxyStreamRelay.cancelAllRelays()
    }

    func closeConnection(id: String) -> Bool {
        NativeRelay.cancelRelay(id: id) || ProxyStreamRelay.cancelRelay(id: id)
    }

    func currentTrafficBytes() -> (up: UInt64, down: UInt64) {
        // 四个来源都是进程级累计计数器的 O(1) 读取：中继在收包路径上按 0.5 秒节流增量上报，
        // 因此这里不遍历活跃中继表，可以在 1 秒诊断定时器里直接调用。
        let a = NativeRelay.totalTrafficBytes()
        let b = ProxyStreamRelay.totalTrafficBytes()
        let c = streamEngine?.udpTrafficBytes() ?? (up: 0, down: 0)
        let d = dispatcher?.l3TrafficBytes() ?? (up: 0, down: 0)
        return (a.up &+ b.up &+ c.up &+ d.up, a.down &+ b.down &+ c.down &+ d.down)
    }

    private static func clashGroupType(_ raw: String) -> String {
        switch raw.lowercased() {
        case "select": return "Selector"
        case "url-test": return "URLTest"
        case "fallback": return "Fallback"
        case "smart": return "Smart"
        default: return raw
        }
    }
}
