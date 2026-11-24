import Foundation
import Network
import NetworkExtension
import Darwin
import Tsbridge

/// 合并后的唯一 Provider：一条 packet flow + 分类器 + 若干节点引擎。
///
/// 引擎完全由配置档案里的 `proxies` 决定：SDP / WireGuard / Tailscale
/// 与其它代理节点平级，有节点就建引擎，规则匹配到哪个节点就走哪个。
/// 没有额外的「功能开关」。
final class MergedProvider: NEPacketTunnelProvider {
    private var dispatcher: PacketDispatcher?
    private var engines: [TunnelEngine] = []
    /// 已注册成流式拨号器的隧道引擎名（目前只有 WG）。热更新时按差集增删。
    private var tunnelDialerNames: Set<String> = []
    /// 引擎名 → kind（sdp / wg / ts / …）。UI 靠它区分「扩展里到底有哪些
    /// 类型的引擎」，例如判断 Tailscale 引擎是否真的在跑。
    private var engineKinds: [String: String] = [:]
    /// 热更新删除的引擎先排空旧连接，30 秒后再 stop。
    private var drainingEngines: [TunnelEngine] = []
    private let drainLock = NSLock()
    /// 上次应用的每节点配置，用于识别需要重建的 WG 节点。
    private var lastEngineConfigs: [String: [String: Any]] = [:]
    private var heartbeatTimer: DispatchSourceTimer?
    private var pathMonitor: NWPathMonitor?
    private var lastPathKey = ""
    private var diagTimer: DispatchSourceTimer?
    /// 四个定时刷新器（订阅/规则集、SDP token、企业资源表、GeoIP）的共享
    /// 调度器。注册与启停都只走这一个入口；日志标签仍是 provider/policy/
    /// token/geoip，排查时按老关键字过滤即可。
    private let refresherScheduler = RefresherScheduler(logger: Diag.log)
    /// 上次读取的 config.json 修改时间，用于判断 UI 是否改了配置
    private var lastConfigStamp: Date?
    /// 各引擎自述状态
    private var engineStatus: [String: [String: Any]] = [:]
    /// MITM 运行时。统一创建一次、注入给共享流式引擎，供 state.json 报告状态。
    private var mitmRuntime: MITMRuntime?
    /// pcap 录制：数据面每包调用，启停走 App 消息。独立于 HTTP 抓包会话。
    private let pcapSink = PcapSink()
    /// 上一次成功应用的网络设置指纹，用于跳过无意义的全量重建
    private var appliedFingerprint: String?
    /// 运行中 tunnel network settings 实际生效的代理接管状态。
    /// 与 App 保存的期望值分开，避免把「已保存」当成「已生效」。
    private var runtimeProxyApplied = false
    /// 成功下发网络设置的次数，供 state.json 判断 generation。
    private var networkGeneration = 0
    /// 诊断定时器计数，用于控制探测频率
    private var probeTick = 0
    /// 自动选择组（url-test / fallback / smart）引用的节点名。
    ///
    /// 延迟数据只服务于这些组的成员选择。`select` 组由用户手动指定，
    /// 测了也不会自动切到最快节点，没必要测；未被任何组引用的节点同理。
    /// 集合在启动时算一次，配置变更后重建。
    private var autoGroupMembers: Set<String> = []

    // MARK: - 刷新器生命周期

    /// 把四个刷新器的周期任务注册到共享调度器。
    ///
    /// 注册幂等（同名任务以第一次注册为准），所以 startTunnel 重复调用不会
    /// 产生双份 timer。各自的首延迟/间隔保持改造前的值：订阅 60s/300s、
    /// 资源表 15s/600s、token 5s/60s、GeoIP 60s/6h。
    private func registerRefreshers() {
        TokenRefresher.shared.schedule(on: refresherScheduler)
        PolicyRefresher.shared.schedule(on: refresherScheduler)
        ProviderRefresher.shared.schedule(on: refresherScheduler)
        GeoIPRefresher.shared.schedule(on: refresherScheduler)
    }

    /// **进程退出诊断**：扩展被外部终止时，stopTunnel 不一定被调用
    /// （SIGKILL 直接消失）。装上信号处理器 + atexit，把能捕获的退出原因
    /// 写进日志，用来区分「系统杀的」还是「自己崩的」。
    /// SIGKILL 无法捕获——所以**看不到记录本身就说明是 SIGKILL**。
    nonisolated(unsafe) private static var diagnosticsInstalled = false

    private static func installExitDiagnostics() {
        guard !diagnosticsInstalled else { return }
        diagnosticsInstalled = true
        atexit {
            Diag.log("lifecycle", "进程 atexit 退出")
        }
        // SIGPIPE 不能走“记录后 re-raise”：任何裸 socket 的 EPIPE 都会
        // 把整个 NE 进程杀掉。写入侧改用 SO_NOSIGPIPE（见 RealityTLS），
        // 这里再忽略一次作为进程级兜底。
        signal(SIGPIPE, SIG_IGN)
        for sig in [SIGTERM, SIGINT, SIGHUP, SIGQUIT] {
            signal(sig) { signo in
                // 信号 handler 里不能做锁/文件/日期格式化；只写 stderr。
                let message = "SDPNE received terminating signal\n"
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
            Diag.log("lifecycle", "未捕获异常: \(ex.name.rawValue) \(ex.reason ?? "")")
        }
    }

    override func startTunnel(options: [String: NSObject]? = nil,
                              completionHandler: @escaping (Error?) -> Void) {
        Self.installExitDiagnostics()
        // 直连出口/DNS 上游要绑物理网卡。必须在建隧道之前解析：
        // 隧道一起来，全局 IPv4 主接口可能就变成 utun 了。
        PhysicalPath.shared.start()
        // 优先读 UI 写下的共享配置：这样改功能/策略不需要动 VPN 配置，
        // 也就不会触发 NetworkExtension 重建会话。
        let cfg = SharedStore.readConfig()
            ?? (protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration
            ?? [:]
        let profile = Self.loadProfile()
        // rematch / sub-rules 配置写错必须在启动阶段失败：静默丢掉一条规则
        // 会让流量落到下一条（通常是 MATCH/DIRECT），用户看不出没生效。
        if let rematchError = Self.rematchConfigError(profile: profile) {
            Diag.log("rule", "rematch 配置无效：\(rematchError)")
            DialerRegistry.shared.removeAll()
            completionHandler(MergedProviderError.invalidRematch(rematchError))
            return
        }
        if let mismatch = DialerRegistry.catalogMismatch() {
            Diag.log("proxy", mismatch)
        }
        let nodeSpecs = Self.resolveNodes(profile: profile, cfg: cfg)
        lastEngineConfigs = [:]
        for spec in nodeSpecs { lastEngineConfigs[spec.id] = spec.config }
        autoGroupMembers = Self.collectAutoGroupMembers(profile: profile)
        Diag.log("merged", "启动节点: " + nodeSpecs.map { "\($0.id)/\($0.kind)" }.joined(separator: " ") +
                 " pid=\(getpid())")
        var built = buildEngines(nodeSpecs)
        if let stream = registerStreamProxies(profile: profile, cfg: cfg) {
            built.append(stream)
        }
        // 链式配置（dialer-proxy / underlying-proxy）写错必须让启动失败并给出
        // 原因：静默跳过那个节点等于「用户以为走了前置，实际直连」。
        if let chainError = Self.chainConfigError(profile: profile) {
            Diag.log("proxy", chainError)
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
            Diag.log("merged", "引擎 \(engine.name) 配置: \(safe)")
            engine.prepare(config: c)
        }
        // prepare 之后才有 tunnel 地址 / MTU / DNS；流式拨号器必须在这之后注册。
        syncTunnelStreamDialers(engineList)
        Diag.log("merged", "路由规划 " +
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
            Diag.log("merged", "skip-proxy " + skipProxy.joined(separator: " "))
        }
        if !directRoutes.isEmpty {
            Diag.log("merged", "直连路由 " + directRoutes.joined(separator: " "))
        }
        Diag.log("merged", "外联排除 " + (extraExcludes.isEmpty ? "无" : extraExcludes.joined(separator: " ")))

        let d = PacketDispatcher(flow: packetFlow)
        d.setPcapSink(pcapSink)
        d.setExtraExcludes(extraExcludes)
        // DNS 熔断后需要重新下发网络设置，才能让系统 DNS 失效我们、
        // 回到引擎自带的那份。这里注入一个「重下发」的入口。
        d.onSettingsDirty = { [weak self] reason in
            guard let self else { return }
            Diag.log("merged", "重新下发网络设置：\(reason)")
            self.reapplySettings()
        }
        // 不再有「兜底引擎」：未命中任何规则或路由时一律直连。
        //
        // 原先兜底给 SDP，语义是「未命中全部交给企业网关」——只在企业
        // 内网场景成立。接管全部 DNS 后，互联网流量都会「未命中」，
        // 全塞给只能访问内网的引擎，结果就是整机断网。
        d.setSkipProxy(skipProxy)
        d.setOutboundDomains(Self.outboundServerDomains(profile: profile))
        d.setCustomDNSUpstreams((cfg["dnsUpstreams"] as? [String]) ?? [])
        d.setDNSPolicy((cfg["dnsPolicy"] as? [String]) ?? [])
        Self.applyDNSFallback(d, cfg: cfg)
        d.setDNSMode((cfg["dnsMode"] as? String) ?? (((cfg["dnsUpstreams"] as? [String]) ?? []).isEmpty ? "system" : "custom"))
        d.register(engineList)
        // 用户规则优先于引擎自带路由。
        // 明确记录「有没有规则」：规则为空和规则里带 FINAL→reject 是
        // 完全不同的行为（后者会丢弃所有未命中流量），日志里必须能区分。
        let ruleEngine = Self.buildRuleEngine(cfg: cfg, engines: engineList, stream: streamEngine)
        if ruleEngine == nil {
            Diag.log("rule", "无用户规则，按引擎路由 + 兜底引擎分发")
        }
        d.setRuleEngine(ruleEngine)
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
            log: { message in Diag.log("mitm", message) })
        mitmRuntime = runtime
        streamEngine?.setMITMRuntime(runtime)
        Self.installECHStrip(runtime: runtime, dispatcher: d)
        LocalProxyServer.shared.setMITMRuntime(runtime)
        LocalProxyServer.shared.configure(
            ruleEngine: ruleEngine,
            uaRules: UserAgentRules.compile(from: ruleLines),
            skipProxy: skipProxy,
            directRoutes: directRoutes,
            resolveDirect: { [weak d] host in d?.resolveDirectIPv4(host) })
        startPathMonitor()
        let localProxy = LocalProxySettings.parse(cfg["localProxy"] as? [String: Any])
        for issue in localProxy.issues { Diag.log("proxy", issue) }
        LocalProxyServer.shared.setLocalProxySettings(localProxy.settings)
        LocalProxyServer.shared.start()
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
        dispatcher = d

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
        heartbeatTimer = DispatchSource.makeTimerSource(queue: .global(qos: .utility))
        heartbeatTimer?.schedule(deadline: .now(), repeating: 1)
        heartbeatTimer?.setEventHandler { [weak self] in
            guard let self else { return }
            self.consumeConfigIfChanged()
        }
        // 注意：不在这里 resume。必须等首次 setTunnelNetworkSettings 和
        // 引擎启动完成后再开心跳，否则首轮热应用会和初始设置并发下发。

        diagTimer = DispatchSource.makeTimerSource(queue: .global(qos: .utility))
        diagTimer?.schedule(deadline: .now() + 2, repeating: 2)
        NotificationCenter.default.addObserver(
            forName: .neProvidersRefreshed, object: nil, queue: nil) { [weak self] _ in
                guard let self else { return }
                // 清掉输入指纹，强制下一轮重建规则表
                self.lastRuleInputs = ""
                self.refreshRuleTable()
            }
        diagTimer?.setEventHandler { [weak self] in
            guard let self else { return }
            self.publishState()
            // 先更新各引擎的健康状态，再据此重建规则表——顺序不能反，
            // 否则这一轮重建用的是上一轮的健康结论。
            for e in self.engines { e.logStatus("periodic") }
            // 延迟探测：每 20 秒一次（这里每 2 秒进来，用计数控制）。
            //
            // 频率比 Surge 的 interval=600 高，因为 WireGuard 的探测
            // 大部分会失败（会话有效期内不重握手，约 180 秒才换密钥）——
            // 探测本身几乎无成本，多试几次才能在那唯一的机会窗口里
            // 采到样本。失败不清零，所以频繁重试不会有副作用。
            self.probeTick += 1
            if self.probeTick % 10 == 0 { self.dispatcher?.probeLatencies() }
            // 流式上游在这一层探测：它们共用一个引擎，延迟按策略名记
            if self.probeTick % 20 == 0 {
                self.streamEngine?.probeAll(autoGroupMembers: self.autoGroupMembers)
            }
            self.refreshRuleTable()
            self.dispatcher?.sweepFakeIPs()
            // 写回系统失败（writePackets 返回 false）只能在这里看到：
            // 它发生在分类器里，不在任何引擎的 logStatus 路径上。
            self.dispatcher?.logWriteFailures()
            // 延迟探测：每 30 秒一次（这里每 2 秒进来，用计数控制）
        }
        diagTimer?.resume()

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
            if let error = error {
                Diag.log("merged", "应用网络设置失败: \(error.localizedDescription)")
                completionHandler(error)
                return
            }
            self.appliedFingerprint = fingerprint
            self.runtimeProxyApplied = Self.takeoverMode(cfg).appliesSystemProxy
            self.networkGeneration += 1
            // 网络设置已应用，198.18.0.2 挂在 utun 上，此时才能 bind:53
            d.startDNS()
            let deadline = (cfg["dnsDeadline"] as? NSNumber)?.doubleValue
            let cooldown = (cfg["dnsCooldown"] as? NSNumber)?.doubleValue
            d.setDNSTiming(deadline: deadline, cooldown: cooldown)
            d.setDNSFallbackPhysical((cfg["dnsFallbackPhysical"] as? Bool) == true)
            d.start(configs: configs) { startError in
                if let startError = startError {
                    Diag.log("merged", "引擎启动失败: \(startError.localizedDescription)")
                } else {
                    Diag.log("merged", "全部引擎已就绪 " +
                             engineList.map { "\($0.name)=\($0.routes.count)路由" }
                                 .joined(separator: " "))
                }
                self.heartbeatTimer?.resume()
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
                let name = directory.flatMap { pcapSink.start(directory: $0) } ?? ""
                completionHandler?(Self.jsonReply(["file": name]))
                return
            case "pcap-stop":
                let result = pcapSink.stop()
                completionHandler?(Self.jsonReply([
                    "file": result.file ?? "",
                    "bytes": Int(result.bytes),
                    "dropped": result.dropped,
                ]))
                return
            case "pcap-status":
                completionHandler?(Self.jsonReply(["file": pcapSink.currentFile ?? ""]))
                return
            default:
                break
            }
        }
        guard let d = dispatcher else { completionHandler?(nil); return }
        d.handleMessage(messageData) { reply in
            completionHandler?(reply)
        }
    }

    private static let applyPrefix = "apply:"
    private static let statusCommand = "tunnel-status"

    private static func jsonReply(_ dict: [String: Any]) -> Data {
        (try? JSONSerialization.data(withJSONObject: dict)) ?? Data("{}".utf8)
    }

    /// 隧道自述状态：UI 只读这个，不访问 NetworkExtension。
    private func statusJSON() -> String {
        let dict: [String: Any] = [
            "running": true,
            "engines": engines.map { ["name": $0.name, "kind": engineKinds[$0.name] ?? "unknown"] },
        ]
        guard let data = try? JSONSerialization.data(withJSONObject: dict),
              let text = String(data: data, encoding: .utf8) else { return "{}" }
        return text
    }

    /// 运行中应用新的 providerConfiguration。
    ///
    /// 只做三件事：算新引擎集合 → 换掉旧引擎 → 重新下发网络设置。
    /// packetFlow 与隧道接口保持不动，所以界面上的 VPN 连接不会闪断。
    private func applyConfiguration(_ json: String,
                                    completion: @escaping (String) -> Void) {
        guard let data = json.data(using: .utf8),
              let cfg = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else {
            completion("error:bad-json")
            return
        }
        guard let d = dispatcher else {
            completion("error:no-dispatcher")
            return
        }

        // 按节点列表决定要哪些引擎，与冷启动的 buildEngines 保持同一套语义。
        // 之前这里遍历固定的 ["sdp","wg","ts"]，改成多节点后必须同步，
        // 否则热更新会漏掉第二个同类型节点。
        let profile = Self.loadProfile()
        // 热更新同样先校验：配置写错时保留当前规则表并明确报错，不要把
        // 全表替换成空。
        if let rematchError = Self.rematchConfigError(profile: profile) {
            Diag.log("rule", "热更新：rematch 配置无效，保留当前规则表：\(rematchError)")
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
                    Diag.log("merged", "WG 配置变化，重建 \(spec.id)")
                    existing.stop()
                    guard let rebuilt = makeEngine(id: spec.id, kind: spec.kind,
                                                   index: index, fields: spec.fields) else {
                        continue
                    }
                    rebuilt.prepare(config: nodeConfig)
                    next.append(rebuilt)
                    toStart.append((rebuilt, nodeConfig))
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
        d.setCustomDNSUpstreams((cfg["dnsUpstreams"] as? [String]) ?? [])
        d.setDNSPolicy((cfg["dnsPolicy"] as? [String]) ?? [])
        Self.applyDNSFallback(d, cfg: cfg)
        d.setDNSMode((cfg["dnsMode"] as? String) ?? "system")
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
        let newSkipProxy = (cfg["skipProxy"] as? [String]) ?? []
        let newDirectRoutes = (cfg["directRoutes"] as? [String]) ?? []
        let newRuleLines = Self.ruleLines(profile: profile, cfg: cfg)
        // 热更新重建 MITM 运行时：配置/CA 可能都变了。旧运行时的 TLS 服务端
        // 由 ARC 释放（MITMRuntime.deinit 负责 free），已建立的 MITM 连接不受影响。
        let newRuntime = MITMRuntime(
            cfg: cfg,
            ruleLines: newRuleLines,
            sessionsRoot: SharedStore.dataDirectory?
                .appendingPathComponent("mitm-capture", isDirectory: true),
            caDirectory: SharedStore.dataDirectory?
                .appendingPathComponent("mitm", isDirectory: true),
            log: { message in Diag.log("mitm", message) })
        mitmRuntime = newRuntime
        stream?.setMITMRuntime(newRuntime)
        Self.installECHStrip(runtime: newRuntime, dispatcher: d)
        LocalProxyServer.shared.setMITMRuntime(newRuntime)
        let localProxy = LocalProxySettings.parse(cfg["localProxy"] as? [String: Any])
        for issue in localProxy.issues { Diag.log("proxy", issue) }
        LocalProxyServer.shared.setLocalProxySettings(localProxy.settings)
        LocalProxyServer.shared.configure(
            ruleEngine: newRuleEngine,
            uaRules: UserAgentRules.compile(from: Self.ruleLines(profile: profile, cfg: cfg)),
            skipProxy: newSkipProxy,
            directRoutes: newDirectRoutes,
            resolveDirect: { [weak d] host in d?.resolveDirectIPv4(host) })

        // 移除的引擎不立刻 stop：它可能还在承载已建立的连接。
        // 先摘出路由表/规则表，让新连接不再进来，30 秒后统一释放。
        for engine in removed {
            Diag.log("merged", "热更新：\(engine.name) 进入排空（30s）")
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

        let group = DispatchGroup()
        for (engine, cfg) in toStart {
            group.enter()
            d.installOutboundHandler(for: engine)
            engine.setNetworkChangeHandler { [weak self] in
                self?.reapplySettings(configs: engineConfigs)
            }
            engine.start(config: cfg) { err in
                if let err { Diag.log("merged", "热更新：\(engine.name) 启动失败 \(err.localizedDescription)") }
                group.leave()
            }
        }

        group.notify(queue: .global(qos: .userInitiated)) { [weak self] in
            guard let self else { completion("error:released"); return }
            let settings = d.buildSettings(takeover: Self.takeoverMode(cfg))
            self.applyRuntimeProxy(to: settings, cfg: cfg)
            let fingerprint = self.networkFingerprint(d, cfg: cfg)
            // 引擎/规则已经在上面完成更新；这里只决定是否需要重下网络设置。
            // 网络设置没变时绝不能再次 setTunnelNetworkSettings——那会重置
            // 整条 utun，把正在传的 WG/TS/TCP 连接一起打断。
            if fingerprint == self.appliedFingerprint {
                d.startDNS()
                Diag.log("merged", "热更新完成（网络设置未变）引擎=\(next.map(\.name).joined(separator: ","))")
                completion("ok:networkUnchanged,engines=\(next.map(\.name).joined(separator: ","))")
                return
            }
            self.setTunnelNetworkSettings(settings) { error in
                if let error {
                    Diag.log("merged", "热更新：应用网络设置失败 \(error.localizedDescription)")
                    completion("error:settings")
                    return
                }
                self.appliedFingerprint = fingerprint
                self.runtimeProxyApplied = Self.takeoverMode(cfg).appliesSystemProxy
                self.networkGeneration += 1
                self.dispatcher?.startDNS()
                Diag.log("merged", "热更新完成 引擎=\(next.map(\.name).joined(separator: ","))")
                completion("ok:\(next.map(\.name).joined(separator: ","))")
            }
        }
    }

    /// 构建用户规则。
    ///
    /// 规则按顺序生效、首条命中即决定出站，因此能表达「某段直连、
    /// 其余走隧道」这类顺序语义——前缀树做不到（它按最长前缀匹配）。
    ///
    /// 来源有两处：
    /// - `directRoutes`：简化的直连网段列表（界面上的「直连网段」区块）
    /// - `rules`：完整规则数组（type / value / outbound），优先级更高
    ///
    /// 两者都没有时返回 nil，dispatcher 退回引擎路由。
    /// 唯一的「策略名 → 出站」解析实现。
    ///
    /// 冷启动和每 2 秒的规则表重建必须用同一份。原先各写一套，重建那份
    /// 不认识流式上游，结果启动时正确的规则表在 2 秒后被覆盖成
    /// 「PROXY 组解析不出来、相关规则全丢弃」——日志里表现为规则数骤减
    /// 加上大量「未知策略 PROXY」。
    static func makeResolver(profile: Profile,
                             engines: [TunnelEngine],
                             selections: [String: String],
                             stream: StreamProxyEngine?) -> (String) -> Outbound? {
        var byName: [String: TunnelEngine] = [:]
        for e in engines { byName[e.name.lowercased()] = e }

        var groups: [String: Profile.ProxyGroup] = [:]
        for g in profile.proxyGroups { groups[g.name.lowercased()] = g }

        // 流式上游的名字集合：它们不各自成引擎，统一由 stream 承载
        let streamNames = Set(profile.proxies.filter { isStreamProxy($0) }.map(\.name))
        let lbLock = NSLock()
        var lbCursor = 0
        /// Smart 组上一次选中的成员：用于防抖，避免延迟抖动导致来回切。
        var smartSelection: [String: String] = [:]

        // 策略解析只有一条规则：从被引用的策略一路递归到最终出站。
        // 组可以选择另一个组，组也可以选择具体节点；不再在解析失败时
        // 悄悄回退到“组里第一个成员”——那会让用户强制选择的节点被忽略。
        func resolveMember(_ rawPolicy: String,
                           _ visited: inout Set<String>) -> Outbound? {
            let raw = rawPolicy.trimmingCharacters(in: .whitespaces)
            guard !raw.isEmpty else { return nil }
            let key = raw.lowercased()
            if key == "direct" { return .direct }
            if key == "reject" { return .reject }
            if let e = byName[key] { return .tunnel(e) }
            if streamNames.contains(raw), let st = stream {
                return .stream(st, policy: raw)
            }
            guard let group = groups[key] else { return nil }
            return resolveGroup(group, &visited)
        }

        func policyName(of out: Outbound) -> String? {
            switch out {
            case .tunnel(let e): return e.name
            case .stream(_, let policy): return policy
            case .direct, .reject: return nil
            }
        }

        func isHealthy(_ out: Outbound) -> Bool {
            switch out {
            case .tunnel(let e): return e.health() != false
            case .stream(_, let policy):
                return LatencyStore.shared.latency(for: policy) != nil
                    && !LatencyStore.shared.isFailing(policy)
            case .direct, .reject: return true
            }
        }

        func resolveGroup(_ group: Profile.ProxyGroup,
                          _ visited: inout Set<String>) -> Outbound? {
            let key = group.name.lowercased()
            guard !visited.contains(key) else {
                Diag.log("rule", "策略组循环引用：\(group.name)")
                return nil
            }
            var path = visited
            path.insert(key)

            // 用户强制选择优先于任何组类型；强制成员解析失败就明确失败，
            // 不回退到组内其它成员，否则用户看到的选择和实际出口不一致。
            if let picked = selections[key]?.trimmingCharacters(in: .whitespaces),
               !picked.isEmpty {
                if let out = resolveMember(picked, &path) {
                    Diag.log("rule", "组「\(group.name)」强制 →「\(picked)」")
                    return out
                }
                Diag.log("rule", "组「\(group.name)」强制成员「\(picked)」无法解析")
                return nil
            }

            let members = group.proxies.filter { !Profile.isInfoNode($0) }

            switch group.type.lowercased() {
            case "persistent":
                let persistedKey = "sdp.merged.persistent." + key
                let defaults = UserDefaults(suiteName: "KLU8GF65GP.com.alick.sdp-proxy")
                if let saved = defaults?.string(forKey: persistedKey),
                   let out = resolveMember(saved, &path) {
                    return out
                }
                for member in members {
                    if let out = resolveMember(member, &path) {
                        defaults?.set(member, forKey: persistedKey)
                        Diag.log("rule", "persistent「\(group.name)」→「\(member)」")
                        return out
                    }
                }
                Diag.log("rule", "persistent「\(group.name)」没有可用成员")
                return nil

            case "load-balance":
                var candidates: [(String, Outbound)] = []
                for member in members {
                    if let out = resolveMember(member, &path), isHealthy(out) {
                        candidates.append((member, out))
                    }
                }
                if candidates.isEmpty {
                    for member in members {
                        if let out = resolveMember(member, &path) {
                            candidates.append((member, out))
                        }
                    }
                }
                guard !candidates.isEmpty else {
                    Diag.log("rule", "load-balance「\(group.name)」没有可用成员")
                    return nil
                }
                lbLock.lock()
                let pick = candidates[lbCursor % candidates.count]
                lbCursor &+= 1
                lbLock.unlock()
                Diag.log("rule", "load-balance「\(group.name)」→「\(pick.0)」")
                return pick.1

            case "fallback":
                for member in members {
                    if let out = resolveMember(member, &path), isHealthy(out) {
                        return out
                    }
                }
                Diag.log("rule", "fallback「\(group.name)」没有健康成员")
                return nil

            case "smart":
                var ranked: [(member: String, out: Outbound, score: Double)] = []
                var fallback: (String, Outbound)?
                for member in members {
                    guard let out = resolveMember(member, &path) else { continue }
                    if fallback == nil { fallback = (member, out) }
                    // Smart 组只允许代理成员（与服务端语义一致）：DIRECT/
                    // REJECT 没有可比较的延迟与失败状态。
                    guard let name = policyName(of: out) else { continue }
                    guard !LatencyStore.shared.isFailing(name) else { continue }
                    let score = SmartGroupRanking.score(
                        latency: LatencyStore.shared.latency(for: name),
                        lastSuccess: LatencyStore.shared.lastSuccess(for: name),
                        now: Date())
                    ranked.append((member, out, score))
                }
                guard let best = ranked.min(by: { $0.score < $1.score }) else {
                    if let fallback {
                        Diag.log("rule", "smart「\(group.name)」没有健康成员，回退「\(fallback.0)」")
                        return fallback.1
                    }
                    Diag.log("rule", "smart「\(group.name)」没有可用成员")
                    return nil
                }
                lbLock.lock()
                let previous = smartSelection[key]
                lbLock.unlock()
                var chosen = best
                if let previous,
                   let current = ranked.first(where: { $0.member == previous }),
                   !SmartGroupRanking.shouldSwitch(current: current.score,
                                                   candidate: best.score) {
                    chosen = current
                }
                lbLock.lock(); smartSelection[key] = chosen.member; lbLock.unlock()
                Diag.log("rule", "smart「\(group.name)」→「\(chosen.member)」"
                         + " 分数 \(String(format: "%.0f", chosen.score * 1000))ms")
                return chosen.out

            case "url-test":
                var best: (String, Outbound, Double)?
                var first: (String, Outbound)?
                for member in members {
                    guard let out = resolveMember(member, &path) else { continue }
                    if first == nil { first = (member, out) }
                    guard let name = policyName(of: out),
                          let rtt = LatencyStore.shared.latency(for: name) else { continue }
                    if best == nil || rtt < best!.2 { best = (member, out, rtt) }
                }
                if let best {
                    Diag.log("rule", "url-test「\(group.name)」→「\(best.0)」RTT \(Int(best.2 * 1000))ms")
                    return best.1
                }
                if let first { return first.1 }
                Diag.log("rule", "url-test「\(group.name)」没有可用成员")
                return nil

            default: // select
                for member in members {
                    if let out = resolveMember(member, &path) { return out }
                }
                Diag.log("rule", "select「\(group.name)」没有可用成员")
                return nil
            }
        }

        return { policy in
            var visited = Set<String>()
            if let out = resolveMember(policy, &visited) { return out }
            return nil
        }
    }

    private static func buildRuleEngine(cfg: [String: Any],
                                        engines: [TunnelEngine],
                                        stream: StreamProxyEngine? = nil) -> RuleEngine? {
        // **规则只有一个来源：profile.yaml**。
        //
        // 规则是用户数据，写在配置文件里、用户可读可改。原先还有
        // cfg["rules"] 字典数组和 directRoutes 两个旁路，三者合并的
        // 优先级藏在代码里，用户既看不到实际生效的规则，也无法预测
        // 改一处会影响什么。
        let profile = loadProfile()
        // 初始化 GEOIP 数据：只装 MaxMind 库。文件由 GeoIPRefresher 在 NE 内
        // 定时更新；缺失时 GEOIP 规则不命中（规则表继续走 FINAL），不猜结果。
        if let configured = (cfg["geositePath"] as? String),
           !configured.trimmingCharacters(in: .whitespaces).isEmpty {
            GeoSiteStore.shared.load(path: configured)
        } else if let dir = SharedStore.dataDirectory?.appendingPathComponent("geoip") {
            GeoSiteStore.shared.load(path: dir.appendingPathComponent("geosite.dat").path)
        }
        if let dir = SharedStore.dataDirectory?.appendingPathComponent("geoip") {
            let country = dir.appendingPathComponent("GeoLite2-Country.mmdb").path
            let asn = dir.appendingPathComponent("GeoLite2-ASN.mmdb").path
            let hasCountry = FileManager.default.fileExists(atPath: country)
            let hasASN = FileManager.default.fileExists(atPath: asn)
            GeoIPStore.shared.loadMaxMind(countryPath: hasCountry ? country : nil,
                                          asnPath: hasASN ? asn : nil)
        }

        // 策略名 → 出站。DIRECT / REJECT 是保留名，其余按引擎名查。
        // 这一段把「规则只写名字」和「实际投递给谁」解耦：以后加新的
        // 代理类型或多节点，只要名字能查到引擎，规则格式不用变。
        // 名字匹配**不区分大小写**：配置文件里写 SDP / WG / TS 更自然，
        // 而引擎内部名是小写的。这个差异曾让规则被静默跳过——日志里
        // 只剩 MATCH，用户以为规则写对了却没生效。
        var byName: [String: TunnelEngine] = [:]
        for e in engines { byName[e.name.lowercased()] = e }
        // 策略组：规则可以引用组名，由组决定实际走哪个成员。
        var groups: [String: Profile.ProxyGroup] = [:]
        for g in profile.proxyGroups { groups[g.name.lowercased()] = g }

        // 用户为 select 组选定的成员。键为小写组名。
        //
        // 用本次传入的 cfg，不要再回读磁盘：同一份规则表里「规则用哪份
        // 配置、组选择用哪份配置」必须是同一个来源。两处各读一份时，
        // 传入的 cfg 与磁盘内容一旦不同，规则表就会混用新旧配置。
        // 组名统一小写：App 存的是配置里的原始大小写（PROXY / AI-Select），
        // 而查找用的是 g.name.lowercased()。不归一化就永远查不到，
        // 用户「强制」了也会被当成没选。
        let rawSelections = (cfg["selections"] as? [String: String]) ?? [:]
        var selections: [String: String] = [:]
        for (key, value) in rawSelections { selections[key.lowercased()] = value }

        let resolve = Self.makeResolver(profile: profile, engines: engines,
                                        selections: selections, stream: stream)

        // 流式节点自带的网段也要成为规则：SDP 的企业内网由 SDP 节点访问，
        // 但流式引擎没有「按网段转发」的 L3 路由表。生成
        // `IP-CIDR,<网段>,<节点名>` 并排在 MATCH 之前（用户规则之后），
        // 与 L3 引擎路由原有的优先级一致。
        let lines = Self.ruleLines(profile: profile, cfg: cfg)
        guard !lines.isEmpty else { return nil }
        if !profile.proxies.isEmpty {
            let names = profile.proxies.map { "\($0.name)(\($0.type))" }.joined(separator: " ")
            Diag.log("rule", "配置里的代理: \(names)")
        }
        let dynamicPolicies = Set(profile.proxyGroups
            .filter { $0.type.lowercased() == "load-balance" }
            .map { $0.name.lowercased() })
        return RuleEngine.build(ruleLines: lines, engines: engines,
                                providers: profile.ruleProviders,
                                subRules: profile.subRules,
                                rematchProxies: RematchTarget.table(from: profile.proxies),
                                resolvePolicy: resolve,
                                dynamicPolicies: dynamicPolicies)
    }

    /// 配置文件里的规则 + 流式节点自带的网段规则。冷启动与每 2 秒的
    /// 规则表重建必须用同一份，否则后一次会把前一次补上的规则覆盖掉。
    /// 解密名单同时决定 DNS 层是否剥 ECH：不剥的话客户端会用 ECH 加密 SNI，
    /// MITM 解不开只能透传。未启用 MITM 时清掉判定，避免误伤正常 ECH。
    private static func installECHStrip(runtime: MITMRuntime,
                                        dispatcher: PacketDispatcher) {
        guard runtime.mitm.enabled else {
            dispatcher.setECHStripPredicate(nil)
            return
        }
        let hosts = runtime.mitm.hostList
        dispatcher.setECHStripPredicate { host in
            hosts.shouldIntercept(host: host, port: 443)
        }
    }

    /// ne-config 的 fallback DNS + fallback-filter。
    private static func applyDNSFallback(_ d: PacketDispatcher,
                                         cfg: [String: Any]) {
        let servers = (cfg["dnsFallback"] as? [String]) ?? []
        let raw = (cfg["fallbackFilter"] as? [String: Any]) ?? [:]
        let geoip = (raw["geoip"] as? Bool) ?? false
        let cidrs = (raw["ipcidr"] as? [String]) ?? []
        let domains = (raw["domain"] as? [String]) ?? []
        d.setDNSFallback(servers: servers, geoip: geoip,
                         cidrs: cidrs, domains: domains)
    }

    /// 把有 netstack 的隧道引擎注册成流式拨号器；移除的引擎同步注销。
    private func syncTunnelStreamDialers(_ engines: [TunnelEngine]) {
        var current: Set<String> = []
        for engine in engines {
            guard let wg = engine as? WGEngine, let dialer = wg.makeStreamDialer()
            else { continue }
            current.insert(wg.name)
            DialerRegistry.shared.registerCustom(policy: wg.name, dialer: dialer)
        }
        for name in tunnelDialerNames.subtracting(current) {
            DialerRegistry.shared.unregisterCustom(policy: name)
        }
        tunnelDialerNames = current
    }

    /// 供 state.json 的 MITM 状态。界面据此显示「MITM 未生效」及原因。
    private static func mitmState(_ runtime: MITMRuntime?) -> [String: Any] {
        guard let runtime else { return ["active": false] }
        var state: [String: Any] = [
            "active": runtime.isActive,
            "transactions": runtime.transactions.totalCount,
            "issues": runtime.issues.map(\.description),
        ]
        if runtime.isActive {
            state["hosts"] = runtime.mitm.hostname.count
        }
        // App 需要证书路径来引导用户安装信任。
        if let caPath = runtime.caCertificatePath {
            state["caCertificatePath"] = caPath
        }
        return state
    }

    private static func ruleLines(profile: Profile, cfg: [String: Any]) -> [String] {
        var lines = profile.rules
        let streamRules = Self.streamRouteRules(profile: profile, cfg: cfg)
        guard !streamRules.isEmpty else { return lines }
        let matchIndex = lines.firstIndex {
            ProfileRule.parse($0)?.kind == .match
        } ?? lines.count
        lines.insert(contentsOf: streamRules, at: matchIndex)
        return lines
    }

    /// 把流式节点声明的 routes 变成指向该节点的规则。
    /// 同一网段被多个节点声明时按节点顺序保留第一条（与规则首条命中一致）。
    private static func streamRouteRules(profile: Profile,
                                         cfg: [String: Any]) -> [String] {
        var seen = Set<String>()
        var lines: [String] = []
        for proxy in profile.proxies where isStreamProxy(proxy) {
            let runtime = runtimeConfig(for: proxy, cfg: cfg) ?? [:]
            let routes = streamNodeRoutes(for: proxy, runtime: runtime).routes
            for cidr in routes where seen.insert(cidr).inserted {
                lines.append("IP-CIDR,\(cidr),\(proxy.name)")
            }
            // SDP 的资源表按**域名**配置（resid 也按域名查）。只把网段当
            // 路由不够：企业站点是域名，必须生成 DOMAIN-SUFFIX 规则，
            // 否则这些流量走到 MATCH/DIRECT，SDP 根本收不到。
            if proxy.type.lowercased() == "sdp" {
                let rules = (cfg["sdp"] as? [String: Any])?["rules"] as? [[String: Any]] ?? []
                for item in rules {
                    guard let pattern = item["pattern"] as? String, !pattern.isEmpty,
                          !pattern.hasPrefix(".") || pattern.count > 1 else { continue }
                    // IP / 区间 / CIDR 已经在 routes 里覆盖，这里只处理域名
                    if pattern.first?.isNumber == true { continue }
                    let key = "D:\(pattern)"
                    guard seen.insert(key).inserted else { continue }
                    lines.append("DOMAIN-SUFFIX,\(pattern),\(proxy.name)")
                }
            }
        }
        return lines
    }

    /// 读 App Group 容器里的 profile.yaml。
    /// 读不到时返回空档案（调用方据此退回引擎路由）。
    /// 最近一次解析结果，按 profile.yaml 的修改时间缓存。
    ///
    /// 规则表每 2 秒重建一次，每次都会读配置。展开订阅后一次解析要读
    /// 4 个缓存文件（合计 660KB）再展开 163 个节点——不缓存的话每秒
    /// 几十 MB 的解析工作。
    ///
    /// `profile.yaml` 里**不含敏感值**（password / privateKey / token 等）：
    /// App 把它们拆到了同目录的 secrets.json（0600）。这里解析后按代理名+
    /// 字段合并回来，之后的引擎构建 / 规则解析拿到的都是完整节点。
    nonisolated(unsafe) private static var profileCache: (mtime: Date, profile: Profile)?
    private static let profileCacheLock = NSLock()

    /// 收集所有**自动选择组**引用的节点名。
    ///
    /// 只看 `url-test` / `fallback` / `smart`：这三类的出口由延迟决定，
    /// 测速才有意义。`select` 是手动选择，加载延迟不改变行为。
    ///
    /// 组的 `use:`（订阅源）在这里无法展开成具体节点名——那些名字在
    /// `profile.proxies` 里不存在（订阅节点由 proxy-providers 运行时展开）。
    /// 所以对 `use:` 只能退化为「按订阅源整体放行」，由调用方再判断。
    private static func collectAutoGroupMembers(profile: Profile) -> Set<String> {
        var members = Set<String>()
        for group in profile.proxyGroups where group.isAutoSelect {
            for name in group.proxies { members.insert(name) }
        }
        return members
    }

    static func loadProfile() -> Profile {
        guard let base = FileManager.default.containerURL(
                forSecurityApplicationGroupIdentifier: SharedStore.groupID) else {
            return Profile()
        }
        let url = base.appendingPathComponent("data/profile.yaml")
        guard let attrs = try? FileManager.default.attributesOfItem(atPath: url.path),
              let mtime = attrs[.modificationDate] as? Date else {
            return Profile()
        }
        profileCacheLock.lock()
        if let hit = profileCache, hit.mtime == mtime {
            profileCacheLock.unlock()
            return hit.profile
        }
        profileCacheLock.unlock()

        guard let text = try? String(contentsOf: url, encoding: .utf8) else {
            Diag.log("merged", "读取 profile.yaml 失败: \(url.path)")
            return Profile()
        }
        // profile.yaml 只存普通配置：敏感值在同目录 secrets.json，按代理名+
        // 字段合并回来。不合并的话引擎会拿着空 password / token 去拨号。
        let raw = ProfileYAML.parse(text).mergingSecrets(ProfileSecrets.load())
        // 统一在这里展开 proxy-providers。所有消费方（引擎构建、规则解析、
        // 策略组）都必须看到展开后的节点，否则组会是空的、指向它的规则全部
        // 失效——实测表现就是「节点都建起来了，但所有代理规则被丢弃」。
        let p = raw.expanded { _, url in ProxyProviderLoader.cached(url: url) }
        Self.warnMissingPolicyRefs(p)
        let withUse = raw.proxyGroups.filter { !$0.use.isEmpty }.count
        // 组展开结果只在配置变化时打一次，便于核对「订阅 + 本地追加」
        for g in p.proxyGroups {
            let fromProviders = g.use.compactMap { p.proxyProviders[$0]?.append }.flatMap { $0 }
            Diag.log("merged", "组「\(g.name)」成员 \(g.proxies.count) 个"
                     + (fromProviders.isEmpty ? "" : "，本机追加：\(fromProviders.joined(separator: ","))"))
        }
        profileCacheLock.lock()
        profileCache = (mtime, p)
        profileCacheLock.unlock()
        Diag.log("merged", "配置解析: 代理 \(raw.proxies.count)→\(p.proxies.count)"
                 + " / 订阅源 \(raw.proxyProviders.count)"
                 + " / 组 \(p.proxyGroups.count)（\(withUse) 个引用订阅源）"
                 + " / 规则 \(p.rules.count)")
        return p
    }

    /// 重建规则表，让策略组的选择跟随引擎健康状态变化。
    ///
    /// 规则表原本是启动时构建的静态快照：fallback 组在那一刻选定成员，
    /// 之后某个成员挂了也不会切换——「故障切换」名不副实。
    ///
    /// 重建代价很低（规则百来条，RULE-SET 有缓存不会重复下载），
    /// 2 秒一次对 CPU 毫无压力。只在结论**确实变了**时才替换，
    /// 避免无谓的锁竞争。
    /// 上次规则表构建用的输入指纹。
    ///
    /// `refreshRuleTable` 每 2 秒调用一次，而一次 `RuleEngine.build` 要展开
    /// 三万条规则（含通配符正则编译）——无条件重建会把 CPU 打满，表现就是
    /// VPN 卡死。这里先比输入指纹，没变就完全跳过构建。
    private var lastRuleInputs: String = ""
    /// 上次记录的 rematch 配置错误：避免每 2 秒刷同一条日志。
    private var lastRematchError: String?

    private func ruleInputFingerprint(profile: Profile, cfg: [String: Any]) -> String {
        // 只取影响规则表内容的输入：规则原文、策略组定义、组的手动选择、
        // 引擎名称（引擎路由会变成规则）、子规则表与 rematch 出站
        // （两者都直接改变规则命中结果）。
        //
        // **不包含**策略组当前选中的节点：出站在每次命中时重新解析，
        // 组切换不需要重建规则表。
        let selections = (cfg["selections"] as? [String: String]) ?? [:]
        let selPart = selections.sorted { $0.key < $1.key }
            .map { "\($0.key)=\($0.value)" }.joined(separator: ",")
        let groupPart = profile.proxyGroups
            .map { "\($0.name):\($0.type):\($0.proxies.joined(separator: "+")):\($0.use.joined(separator: "+"))" }
            .joined(separator: ";")
        let enginePart = engines.map(\.name).sorted().joined(separator: ",")
        let subRulePart = profile.subRules.keys.sorted()
            .map { "\($0)=\((profile.subRules[$0] ?? []).joined(separator: "/"))" }
            .joined(separator: ";")
        let rematchPart = RematchTarget.table(from: profile.proxies)
            .sorted { $0.key < $1.key }
            .map { "\($0.key):\($0.value.rematchName ?? "-")/\($0.value.subRule ?? "-")" }
            .joined(separator: ",")
        return "\(profile.rules.count)|\(profile.rules.hashValue)|"
             + "\(subRulePart.hashValue)|\(rematchPart)|"
             + "\(groupPart.hashValue)|\(selPart)|\(enginePart)"
    }

    private func refreshRuleTable() {
        guard let d = dispatcher else { return }
        let profile = Self.loadProfile()
        let engineList = engines
        guard !engineList.isEmpty else { return }
        let cfg = SharedStore.readConfig() ?? [:]

        // rematch / sub-rules 写错时保留当前规则表（不要把全表换空），
        // 日志只在错误变化时打一次。
        if let error = Self.rematchConfigError(profile: profile) {
            if lastRematchError != error {
                lastRematchError = error
                Diag.log("rule", "规则表重建跳过：rematch 配置无效：\(error)")
            }
            return
        }
        lastRematchError = nil

        // 输入没变就跳过：省掉三万条规则的重建与日志
        let fingerprint = ruleInputFingerprint(profile: profile, cfg: cfg)
        guard fingerprint != lastRuleInputs else { return }
        lastRuleInputs = fingerprint

        // 组选择随配置下发（ne-config.json 的 selections 字段）
        let selections = (cfg["selections"] as? [String: String]) ?? [:]
        let resolve = Self.makeResolver(profile: profile, engines: engineList,
                                        selections: selections, stream: streamEngine)
        let lines = Self.ruleLines(profile: profile, cfg: cfg)
        let dynamicPolicies = Set(Self.loadProfile().proxyGroups
            .filter { $0.type.lowercased() == "load-balance" }
            .map { $0.name.lowercased() })
        guard let rebuilt = RuleEngine.build(ruleLines: lines, engines: engineList,
                                             providers: profile.ruleProviders,
                                             subRules: profile.subRules,
                                             rematchProxies: RematchTarget.table(
                                                 from: profile.proxies),
                                             resolvePolicy: resolve) else { return }
        // 与当前生效的规则表比较，变了才替换
        let signature = rebuilt.signature()
        if signature != d.currentRuleSignature() {
            Diag.log("rule", "规则表更新（组选择变化）")
            d.setRuleEngine(rebuilt)
        }
    }

    /// 把「代理接管优先」作为**运行时** tunnel network settings 下发。
    ///
    /// 不走 `NETunnelProviderProtocol.proxySettings` + saveToPreferences：
    /// 那会重建会话，还会在 macOS 上留下每服务代理残留。provider 在
    /// `setTunnelNetworkSettings` 里带 `proxySettings`，系统按当前会话应用，
    /// 关闭时同一路径传 nil 撤销。
    /// 从共享配置解析接管模式。
    ///
    /// 兼容旧键：老版本只有布尔 `proxyTakeover`。`true` 对应 `proxyFirst`
    /// （当时唯一的含义），缺省一律 `standard`——**不能让老配置在升级后
    /// 突然变成全接管**，那会直接改变所有用户的路由行为。
    private static func takeoverMode(_ cfg: [String: Any]) -> TakeoverMode {
        if let raw = cfg["takeoverMode"] as? String {
            return TakeoverMode.parse(raw)
        }
        return (cfg["proxyTakeover"] as? Bool) == true ? .proxyFirst : .standard
    }

    private func applyRuntimeProxy(to settings: NEPacketTunnelNetworkSettings,
                                   cfg: [String: Any]) {
        let enabled = Self.takeoverMode(cfg).appliesSystemProxy
        let proxy = NEProxySettings()
        if enabled {
            // 本地 listener 同时绑 127.0.0.1 和 ::1；优先写 IPv4，兼容只认
            // IPv4 的客户端。地址必须与 LocalProxyServer 的实际监听一致。
            let server = NEProxyServer(address: "127.0.0.1",
                                       port: Int(LocalProxyServer.shared.httpPort))
            proxy.httpEnabled = true
            proxy.httpServer = server
            proxy.httpsEnabled = true
            proxy.httpsServer = server
            proxy.excludeSimpleHostnames = true
            // exceptionList 是**域名后缀**，不能放 CIDR；IP 段排除属于 TUN
            // 的 excludedRoutes，见 PacketDispatcher.buildSettings。
            var bypass = ["localhost", "*.local", "*.ts.net"]
            for entry in ((cfg["skipProxy"] as? [String]) ?? []) {
                // skipProxy 同时允许 CIDR；CIDR 不进代理例外，只进 TUN
                // excludedRoutes。这里只取域名字面量。
                if entry.contains("/") || entry.isEmpty { continue }
                // IP 字面量不是域名后缀；它属于 TUN excludedRoutes，
                // 不能伪装成 NEProxySettings.exceptionList。
                if IPPrefix.parseIP(entry) != nil || entry.contains(":") { continue }
                let host = entry.hasPrefix("*.") ? String(entry.dropFirst(2))
                    : (entry.hasPrefix(".") ? String(entry.dropFirst()) : entry)
                if !bypass.contains(host) { bypass.append(host) }
            }
            proxy.exceptionList = bypass
        } else {
            // 不能只传 nil：系统会保留上一次已经生效的代理设置。
            // 必须显式下发一个「HTTP/HTTPS 都关闭」的对象。
            proxy.httpEnabled = false
            proxy.httpsEnabled = false
        }
        settings.proxySettings = proxy
    }

    /// 网络设置指纹：在 DNS/路由/地址之外，把接管模式也算进去，
    /// 否则切换模式不会触发一次重下发。
    ///
    /// 必须用**模式本身**而不是「是否下发系统代理」：`standard` 与 `full`
    /// 都不下发系统代理，但路由完全不同，只比对布尔会把两者当成没变化。
    private func networkFingerprint(_ d: PacketDispatcher, cfg: [String: Any]) -> String {
        let takeover = Self.takeoverMode(cfg)
        return d.settingsFingerprint() + "|mode:\(takeover.configValue)"
    }

    /// 重新计算并下发网络设置（用于 DNS 熔断后恢复系统 DNS）。
    ///
    /// 必须清掉 appliedFingerprint，否则 setTunnelNetworkSettings 的
    /// 跳过逻辑会认为「设置没变」而不执行。
    private func reapplySettings() {
        guard let d = dispatcher else { return }
        appliedFingerprint = nil
        let cfg = SharedStore.readConfig() ?? [:]
        let settings = d.buildSettings(takeover: Self.takeoverMode(cfg))
        applyRuntimeProxy(to: settings, cfg: cfg)
        let fingerprint = networkFingerprint(d, cfg: cfg)
        setTunnelNetworkSettings(settings) { [weak self] error in
            guard let self else { return }
            if let error {
                Diag.log("merged", "重下发失败: \(error.localizedDescription)")
                return
            }
            self.appliedFingerprint = fingerprint
            self.runtimeProxyApplied = Self.takeoverMode(cfg).appliesSystemProxy
            self.networkGeneration += 1
            Diag.log("merged", "重下发完成，DNS 已恢复系统设置")
        }
    }

    /// 把运行状态写进共享文件，UI 只读这个来渲染界面。
    /// 网络路径变化（Wi-Fi/有线/多网卡）后重新解析外联目标并重下发排除路由。
    private func startPathMonitor() {
        guard pathMonitor == nil else { return }
        nonisolated(unsafe) let provider = self
        let monitor = NWPathMonitor()
        monitor.pathUpdateHandler = { path in
            // 只把**物理接口**算进路径 key。NWPathMonitor 也会看到本 NE
            // 自己创建的 utun；把 utun 算进去会让路径在“网络设置已下发”
            // 后立刻变化，触发 refreshExcludesForPath -> reapplySettings
            // -> 路径再变的自激循环，表现为 WG 反复“断线”、请求变慢。
            let physical = path.availableInterfaces.filter {
                $0.type == .wifi || $0.type == .wiredEthernet || $0.type == .cellular
            }.map(\.name).sorted()
            let key = path.status == .satisfied
                ? "up:" + physical.joined(separator: ",")
                : "down"
            guard key != provider.lastPathKey else { return }
            let first = provider.lastPathKey.isEmpty
            provider.lastPathKey = key
            guard !first, path.status == .satisfied else { return }
            DispatchQueue.main.async { provider.refreshExcludesForPath() }
        }
        monitor.start(queue: DispatchQueue(label: "com.alick.sdp.path"))
        pathMonitor = monitor
    }

    private func refreshExcludesForPath() {
        guard let d = dispatcher, !engines.isEmpty else { return }
        EndpointResolver.invalidateCache()
        let cfg = SharedStore.readConfig() ?? [:]
        var excludes = Self.resolveExcludes(for: engines)
        let skip = (cfg["skipProxy"] as? [String]) ?? []
        let direct = (cfg["directRoutes"] as? [String]) ?? []
        for cidr in skip + direct where !excludes.contains(cidr) {
            excludes.append(cidr)
        }
        d.setExtraExcludes(excludes)
        d.resetDNSUpstreamHealth()
        Diag.log("merged", "网络路径变化，重新解析外联排除")
        reapplySettings()
    }

    private func publishState() {
        var enginesInfo: [[String: Any]] = []
        for e in engines {
            enginesInfo.append([
                "name": e.name,
                "kind": engineKinds[e.name] ?? "unknown",
                "routes": e.routes.count,
            ])
        }
        let payload: [String: Any] = [
            "running": true,
            "updatedAt": Date().timeIntervalSince1970,
            "engines": enginesInfo,
            // 资源表由 NE 拉取，主 App 只读这里展示，不再自己发请求
            "resourceCount": PolicyRefresher.shared.ruleCount,
            "resourceRoutes": PolicyRefresher.shared.routeCount,
            // 最近请求：结构化数据，界面按 form 展示。
            // 与日志分开——日志是给人读的排查材料，这里每条都带齐
            // 目标/规则/策略/节点/流量，不需要界面再去解析文本。
            "requests": RequestLog.shared.snapshot(),
            "mitm": Self.mitmState(mitmRuntime),
            // 数据面指标：连接/fake-IP/NAT/上游状态，供诊断页和日志对账。
            "metrics": dispatcher?.metrics() ?? [:],
            "dns": dispatcher?.dnsMetrics() ?? [:],
            "stream": streamEngine?.metrics() ?? [:],
            "networkGeneration": networkGeneration,
            "proxyTakeoverApplied": runtimeProxyApplied,
            "providers": ProviderRefresher.shared.metrics(),
            "geoIP": GeoIPRefresher.shared.metrics(),
        ]
        SharedStore.writeState(payload)
    }

    /// 节点/策略组删除后，规则或组里可能还引用旧名字。RuleEngine 会丢弃
    /// 这些规则，但只在数据面临时打日志；这里在加载时汇总一次，便于发现
    /// “删了节点但配置没清干净”。
    private static func warnMissingPolicyRefs(_ p: Profile) {
        let proxyNames = Set(p.proxies.map(\.name))
        let groupNames = Set(p.proxyGroups.map(\.name))
        let known = proxyNames.union(groupNames)
        guard !known.isEmpty else { return }
        var missingRules: [String: Int] = [:]
        for raw in p.rules {
            guard let r = ProfileRule.parse(raw) else { continue }
            let policy = r.policy
            if policy.uppercased() == "DIRECT" || policy.uppercased() == "REJECT" { continue }
            if !known.contains(policy) { missingRules[policy, default: 0] += 1 }
        }
        var missingGroupMembers: [String: Int] = [:]
        for g in p.proxyGroups {
            for member in g.proxies where !known.contains(member) {
                missingGroupMembers[member, default: 0] += 1
            }
        }
        if !missingRules.isEmpty {
            Diag.log("merged", "规则引用缺失策略: " + missingRules
                .map { "\($0.key)×\($0.value)" }
                .sorted().joined(separator: " "))
        }
        if !missingGroupMembers.isEmpty {
            Diag.log("merged", "策略组引用缺失节点: " + missingGroupMembers
                .map { "\($0.key)×\($0.value)" }
                .sorted().joined(separator: " "))
        }
    }

    /// 订阅缓存被刷新后调用：清掉 profile 缓存并重建规则表。
    ///
    /// 订阅换节点会改变策略组成员，规则集内容变化会改变展开出的具体规则，
    /// 两者都要重算。走 `refreshRuleTable` 而不是重建隧道——重建会话的
    /// 代价远大于收益，而规则表本身支持热替换。
    static func notifyProvidersRefreshed() {
        profileCacheLock.lock()
        profileCache = nil
        profileCacheLock.unlock()
        NotificationCenter.default.post(name: .neProvidersRefreshed, object: nil)
    }

    /// 检查 UI 是否改过 config.json；变了就在运行中应用，不重建隧道。
    private func consumeConfigIfChanged() {
        guard let url = SharedStore.configURL,
              let attrs = try? FileManager.default.attributesOfItem(atPath: url.path),
              let stamp = attrs[.modificationDate] as? Date else { return }
        if let last = lastConfigStamp, stamp <= last { return }
        lastConfigStamp = stamp
        guard let cfg = SharedStore.readConfig() else { return }
        guard let json = try? JSONSerialization.data(withJSONObject: cfg),
              let text = String(data: json, encoding: .utf8) else { return }
        Diag.log("merged", "检测到 config.json 变更，热应用")
        applyConfiguration(text) { result in
            Diag.log("merged", "热应用结果 \(result)")
        }
    }

    /// 按节点规格创建引擎。index 是该 kind 内的序号：
    /// 0 用默认句柄（与旧行为一致），之后每个各分配一个新句柄。
    private func makeEngine(id: String, kind: String, index: Int,
                            fields: [String: String] = [:]) -> TunnelEngine? {
        switch kind {
        case "sdp":
            return nil   // SDP 走进程内 SDPDialer，不再是 hev/L3
        case "wg":
            let handle = index == 0 ? 0 : TsbridgeWgNewDevice()
            return WGEngine(name: id, handle: handle)
        case "ts":
            let handle = index == 0 ? 0 : TsbridgeNewDevice()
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
    private var streamEngine: StreamProxyEngine?

    /// 把所有流式代理同步到共享引擎上。返回该引擎（没有可用流式代理时为 nil）。
    ///
    /// 冷启动和热更新都走这里：**引擎实例复用**，只同步上游集合。
    /// 以前热更新直接重建引擎集合、把 __stream__ 落下，swapEngines 就会
    /// 停止它；而 MergedProvider 仍持有同一个实例并继续解析出 .stream
    /// 出站，结果包进了已 stop 的引擎，被静默丢弃。
    private func registerStreamProxies(profile: Profile,
                                       cfg: [String: Any]) -> StreamProxyEngine? {
        let streamNodes = profile.proxies.filter { Self.isStreamProxy($0) }
        guard !streamNodes.isEmpty else {
            streamEngine = nil
            DialerRegistry.shared.setPolicyResolver(nil)
            return nil
        }

        // 名字必须不可能与配置里的策略名撞。之前叫 "proxy"，而机场订阅里
        // 常见的组名就是 PROXY——resolve 先按引擎名查，于是规则里的 PROXY
        // 组被解析成了这个引擎本身，组逻辑全被绕过。
        let engine = streamEngine ?? StreamProxyEngine(name: "__stream__")
        streamEngine = engine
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
            upstreams.append(.init(policy: proxy.name, type: proxy.type,
                                   config: fields, maps: proxy.maps))
            let nodeRoutes = Self.streamNodeRoutes(for: proxy, runtime: runtime)
            routes.append(contentsOf: nodeRoutes.routes)
            excludeRoutes.append(contentsOf: nodeRoutes.excludeRoutes)
            if let h = fields["test-host"], let p = Int(fields["test-port"] ?? "443") {
                engine.setProbeTarget(policy: proxy.name, host: h, port: p)
            }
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
                 + (changed > 0 ? "（重建 \(changed)）" : "（无变化）")
                 + (routes.isEmpty ? "" : "，网段 \(Self.unique(routes).count) 条"))
        guard registered > 0 else {
            streamEngine = nil
            DialerRegistry.shared.setPolicyResolver(nil)
            return nil
        }
        // 策略组自己的 test-url 优先于节点 test-host：把成员目标写进
        // StreamProxyEngine，测速时按节点使用（与 mihomo 的 group url 一致）。
        for g in profile.proxyGroups where !g.testURL.isEmpty {
            guard let url = URL(string: g.testURL), let host = url.host else { continue }
            let port = UInt16(url.port ?? (url.scheme == "http" ? 80 : 443))
            for member in g.proxies where streamNodes.contains(where: { $0.name == member }) {
                engine.setProbeTarget(policy: member, host: host, port: Int(port))
            }
        }
        return engine
    }

    /// 把 makeResolver 的闭包包成 Sendable，供 DialerRegistry 的解析器使用。
    ///
    /// makeResolver 返回的闭包内部有 load-balance 游标（已在 NSLock 下）和
    /// 组状态，本身不是 Sendable；拨号路径确实会从多个队列调用它，这里显式
    /// 声明可跨线程（实际状态要么不可变、要么已有锁保护）。
    private final class ChainPolicyResolverBox: @unchecked Sendable {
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
    private static func rematchConfigError(profile: Profile) -> String? {
        if let issue = profile.parseIssues.first { return issue }
        return RematchTarget.validationError(proxies: profile.proxies,
                                             rules: profile.rules,
                                             subRules: profile.subRules)
    }

    /// 启动期链式配置校验：返回第一个明确原因，nil 表示没问题。
    ///
    /// 两类问题：
    /// 1) 流式代理注册阶段被拒（协议没有 connectOver、组不存在等）；
    /// 2) L3 隧道节点（wg/ts/zt/et/openvpn/masque-L3）配了前置代理——它们
    ///    没有「按 host:port 建连」的语义，配了只能被忽略，必须明确报错。
    private static func chainConfigError(profile: Profile) -> String? {
        let rejected = DialerRegistry.shared.chainRejectionsSnapshot()
        if !rejected.isEmpty {
            return rejected.sorted { $0.key < $1.key }
                .map { "「\($0.key)」\($0.value)" }
                .joined(separator: "；")
        }
        for proxy in profile.proxies where !Self.isStreamProxy(proxy) {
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
    private static func installChainResolver(profile: Profile, cfg: [String: Any],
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
    private static func outboundServerDomains(profile: Profile) -> [String] {
        var hosts = Set<String>()
        func add(_ raw: String?) {
            guard var v = raw?.trimmingCharacters(in: .whitespaces), !v.isEmpty else { return }
            // endpoint 可以是 host:port
            if let colon = v.lastIndex(of: ":"), !v.hasPrefix("[") {
                let before = v[..<colon]
                if !before.contains(":") { v = String(before) }
            }
            v = v.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
            guard IPv4Address(v) == nil, IPv6Address(v) == nil else { return }
            hosts.insert(v.lowercased())
        }
        for proxy in profile.proxies {
            add(proxy.fields["server"])
            add(proxy.fields["endpoint"])
        }
        return Array(hosts)
    }

    private static func streamNodeRoutes(for proxy: Profile.Proxy,
                                         runtime: [String: Any])
        -> (routes: [String], excludeRoutes: [String]) {
        let routes = (runtime["routes"] as? [String])
            ?? csv(proxy.fields["routes"])
        let excludes = (runtime["excludeRoutes"] as? [String])
            ?? csv(proxy.fields["excludeRoutes"])
        return (routes, excludes)
    }

    private static func csv(_ raw: String?) -> [String] {
        guard let raw else { return [] }
        return raw.split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
    }

    private static func unique(_ list: [String]) -> [String] {
        var seen = Set<String>()
        return list.filter { seen.insert($0).inserted }
    }

    /// 节点的运行时配置。键依次是节点名、内部 kind、配置里的类型名。
    /// 三种写法都要认：节点可能叫「SDP」「公司代理」，运行时配置却按
    /// `sdp` 存——只按节点名查会漏掉登录流程刚写进去的 token/routes。
    private static func runtimeConfig(for proxy: Profile.Proxy,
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

    private static func sameConfig(_ lhs: [String: Any]?, _ rhs: [String: Any]) -> Bool {
        guard let lhs else { return false }
        return NSDictionary(dictionary: lhs).isEqual(to: rhs)
    }

    /// 从配置档案的 proxies 生成节点规格。
    ///
    /// **proxies 是唯一真相源**：配了几个代理就建几个引擎，代理名既是
    /// 引擎名也是规则里引用的名字。不存在另一套 nodes 需要同步——
    /// 那正是「规则引用 TS、引擎却叫 ts」这类问题的来源。
    ///
    /// 每个代理的字段（privateKey / endpoint / allowedIPs …）原样
    /// 作为该引擎的配置传下去。
    private static func resolveNodes(profile rawProfile: Profile, cfg: [String: Any]) -> [NodeSpec] {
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
    private static func engineKind(forType type: String) -> String? {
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
    private static func engineConfig(kind: String, fields: [String: String],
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
            for key in ["server", "port", "private-key", "public-key",
                        "sni", "servername", "uri", "ip", "ipv6",
                        "network", "skip-cert-verify", "udp",
                        "congestion-controller", "cwnd", "bbr-profile",
                        "remote-dns-resolve"] {
                if let v = fields[key], !v.isEmpty { out[key] = v }
            }
            out["routes"] = list("routes")
            out["dns"] = list("dns")
            if let v = int("mtu") { out["mtu"] = v }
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
            if let v = int("mtu") { out["mtu"] = v }
            // mihomo TailscaleOption：exit node / 接受对端子网路由 / DNS。
            // YAML 是连字符，但设置 UI 可能写 camelCase，两种都认。
            for (yaml, camel) in [("exit-node", "exitNode"),
                                  ("exit-node-allow-lan-access", "exitNodeAllowLANAccess"),
                                  ("accept-routes", "acceptRoutes"),
                                  ("accept-dns", "acceptDNS")] {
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
            out["peers"] = list("peers")
            out["listeners"] = list("listeners")
            out["mappedListeners"] = list("mapped-listeners")
            out["routes"] = list("routes")
            let adv = list("advertised-routes")
            out["advertisedRoutes"] = adv.isEmpty ? list("proxy-networks") : adv
            out["exitNodes"] = list("exit-nodes")
            if let v = int("mtu") { out["mtu"] = v }
            if let raw = fields["magic-dns-zone"] ?? fields["magicDNSZone"] ?? fields["tld-dns-zone"] {
                out["magicDNSZone"] = raw
            }
            if let raw = fields["secure-mode-private-key"] ?? fields["secureModePrivateKey"]
                ?? fields["local-private-key"] {
                out["secureModePrivateKey"] = raw
            }
            for (key, camel, hyphen) in [
                ("enable-exit-node", "enableExitNode", "enable-exit-node"),
                ("disable-p2p", "disableP2P", "disable-p2p"),
                ("p2p-only", "p2pOnly", "p2p-only"),
                ("disable-udp-hole-punching", "disableUDPHolePunching", "disable-udp-hole-punching"),
                ("magic-dns", "magicDNS", "magic-dns"),
                ("secure-mode", "secureMode", "secure-mode"),
                ("enable-kcp-proxy", "enableKCPProxy", "enable-kcp-proxy"),
                ("disable-kcp-input", "disableKCPInput", "disable-kcp-input"),
                ("disable-relay-kcp", "disableRelayKCP", "disable-relay-kcp"),
            ] {
                if let raw = fields[hyphen] ?? fields[camel] {
                    out[camel] = raw.lowercased() == "true" || raw == "1"
                }
                _ = key
            }
            if out["magicDNS"] == nil, let raw = fields["accept-dns"] {
                out["magicDNS"] = raw.lowercased() == "true" || raw == "1"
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
            if let v = int("mtu") { out["mtu"] = v }
            if let v = int("primary-port") ?? int("primaryPort") { out["primaryPort"] = v }
            if let raw = fields["tcp-fallback"] ?? fields["tcpFallback"] {
                out["tcpFallback"] = raw.lowercased() == "true" || raw == "1"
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
        default:
            break
        }
        return out
    }

    /// 把引擎产出的包写回内核（与 PacketDispatcher 内的回调同一逻辑）
    private func writeToFlow(_ packet: Data) {
        let version = (packet.first ?? 0) >> 4
        flowWrite(packet, isIPv6: version == 6)
    }

    private func flowWrite(_ packet: Data, isIPv6: Bool) {
        packetFlow.writePackets([packet], withProtocols: [NSNumber(value: isIPv6 ? 30 : 2)])
    }

    private func finishDrain(_ engine: TunnelEngine) {
        drainLock.lock()
        drainingEngines.removeAll { $0 === engine }
        drainLock.unlock()
        Diag.log("merged", "排空结束，停止 \(engine.name)")
        engine.stop()
    }

    override func stopTunnel(with reason: NEProviderStopReason,
                             completionHandler: @escaping () -> Void) {
        dispatcher?.stopDNS()
        Diag.log("merged", "停止 reason=\(String(describing: reason))")
        Diag.flush()
        heartbeatTimer?.cancel()
        heartbeatTimer = nil
        pathMonitor?.cancel()
        pathMonitor = nil
        diagTimer?.cancel()
        diagTimer = nil
        dispatcher?.stop()
        dispatcher = nil
        drainLock.lock()
        let draining = drainingEngines
        drainingEngines = []
        drainLock.unlock()
        for engine in draining { engine.stop() }
        LocalProxyServer.shared.stop()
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
    private static func resolveExcludes(for engines: [TunnelEngine]) -> [String] {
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
        Diag.log("merged", "外联目标 " + engines.flatMap(\.outboundTargets).joined(separator: " ") +
                 " -> " + (out.isEmpty ? "解析失败(不排除)" : out.joined(separator: " ")) +
                 (skipped.isEmpty ? "" : "（经其它隧道: \(skipped.joined(separator: ","))）"))
        return out
    }

    private func reapplySettings(configs: [String: [String: Any]]) {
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
            Diag.log("merged", "网络设置无变化，跳过重建")
            return
        }
        let settings = d.buildSettings(takeover: Self.takeoverMode(cfg))
        applyRuntimeProxy(to: settings, cfg: cfg)
        setTunnelNetworkSettings(settings) { [weak self] error in
            if let error = error {
                Diag.log("merged", "更新网络设置失败: \(error.localizedDescription)")
            } else {
                self?.appliedFingerprint = fingerprint
                self?.networkGeneration += 1
                Diag.log("merged", "网络设置已更新 " +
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
    private func buildEngines(_ specs: [NodeSpec]) -> [TunnelEngine] {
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
