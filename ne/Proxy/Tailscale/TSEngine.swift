import Foundation
import NetworkExtension
import Tsbridge

/// 合并模式下的 Tailscale 引擎。
///
/// 复用 `TSBridgeRuntime`（状态目录、占位隧道、MagicDNS、status 都在里面），
/// 但用 `ownsFlow: false` 让它不自己驱动 packetFlow，改由 `PacketDispatcher` 搬运。
///
/// 与独立扩展模式的一处简化：合并后隧道已经因为其它功能而存在，
/// 因此不再需要「先建占位隧道再升级真实地址」；状态目录里已有登录态，
/// `addresses` 直接从 TsbridgeStatus() 读真实 100.x 地址。
final class TSEngine: TunnelEngine {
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

    /// utun 上只挂 TS 的 IPv6 ULA；100.x 仍由 tsnet 内部使用。
    var addresses: [String] { localAddresses6 }

    /// tsnet 只认自己的 100.x 作为明文包源地址：单 utun 上内核只会给应用的
    /// 连接挑 198.19.0.1，tsnet 收到后认为不是发给自己的，直接丢弃。
    /// 所以和 WG 一样要做双向转换（见 SourceRewriter 的说明）。
    ///
    /// 必须实时读取：TS 的地址在登录后才会从占位 100.64.0.254 变成真实 100.x。
    var tunnelSourceAddress: String? {
        guard let cidr = localAddresses.first(where: { !$0.contains(":") }) else { return nil }
        return cidr.split(separator: "/").first.map(String.init) ?? cidr
    }

    var tunnelSourceAddress6: String? {
        guard let cidr = localAddresses6.first else { return nil }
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

    private let runtime: TSBridgeRuntime
    private var outbound: ((Data) -> Void)?
    private var networkChange: (() -> Void)?
    private var lastConfig: [String: Any] = [:]

    /// 合并后网络设置由 dispatcher 统一管，这里不自己下发；但 TSBridgeRuntime
    /// 内部会用这个回调判断「设置是否应用成功」，必须回 nil。
    ///
    /// 登录后控制面下发真实 100.x 地址时它会**再次**回调——这时重新读一遍
    /// status 刷新 routes/addresses，并通知 MergedProvider 重建设置。不这么做
    /// 的话 utun 上只剩占位 100.64.0.254，真实地址的回包会被内核丢掉。
    private var refreshApply: (NEPacketTunnelNetworkSettings, @escaping (Error?) -> Void) -> Void {
        { [weak self] _, done in
            guard let self = self else { done(nil); return }
            self.prepare(config: self.lastConfig)
            Diag.log("ts", "地址变更 -> 本机地址 \(self.localAddresses.joined(separator: ",")) v6=\(self.localAddresses6.joined(separator: ",")) routes=\(self.routes.joined(separator: ","))")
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
        self.runtime = TSBridgeRuntime(packetFlow: packetFlow, handle: handle, ownsFlow: false)
    }

    /// 只算路由 / 地址 / DNS / MTU，供 dispatcher 在建设置前调用。
    /// 地址来自 `TsbridgeStatus()` 的 selfIPs——那是上一次控制面留下的状态，
    /// 所以在起数据面之前就能拿到，不需要等 start()。
    func prepare(config: [String: Any]) {
        let status = Self.statusDict()
        let allIPs = (status["selfIPs"] as? [String]) ?? []
        let ips = allIPs.filter { !$0.contains(":") }
        let ips6 = allIPs.filter { $0.contains(":") }
        let acceptDNS = config["acceptDNS"] as? Bool ?? true

        routes = (config["routes"] as? [String])?.filter { !$0.isEmpty } ?? ["100.64.0.0/10"]
        localAddresses = ips.isEmpty ? ["100.64.0.254/32"] : ips.map { $0 + "/32" }
        localAddresses6 = ips6.map { $0.contains("/") ? $0 : $0 + "/128" }
        dnsServers = acceptDNS ? ["100.100.100.100"] : []
        dnsMatchDomain = (status["tailnet"] as? String) ?? ""
        if let control = config["controlURL"] as? String, !control.isEmpty,
           let host = URL(string: control)?.host {
            outboundTargets = [host + ":443"]
        } else {
            outboundTargets = []
        }
        if let m = config["mtu"] as? Int, m >= 576 { mtu = m }
    }

    func start(config: [String: Any], completion: @escaping (Error?) -> Void) {
        lastConfig = config
        prepare(config: config)

        runtime.setOutboundHandler { [weak self] packet in self?.outbound?(packet) }
        runtime.start(configuration: config, applySettings: refreshApply, completion: completion)
    }

    func stop() { runtime.stop {} }

    func deliver(_ packet: Data, domain: String?, policy: String?) {
        runtime.deliver(packet)
        // 与 WG 一致：计数器不再为日志专门加锁，采样也放宽
        deliverSeq &+= 1
        if deliverSeq <= 12 || deliverSeq % 2000 == 0 {
            Diag.log("ts", "deliver #\(deliverSeq) \(packet.count)B")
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
        case "ping": completion(Data("pong".utf8))
        default: completion(nil)
        }
    }

    /// 把 tsnet 的收发字节与每个 peer 的中转/直连情况落到诊断日志。
    /// App 每 2s 轮询一次 status，正好当采样点。
    private func logStatus(_ data: Data?) {
        guard let data = data,
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            Diag.log("ts-status", "无法解析 status")
            return
        }
        let state = obj["backendState"] as? String ?? "?"
        let rx = obj["rxBytes"] as? Int ?? -1
        let tx = obj["txBytes"] as? Int ?? -1
        let peers = obj["peers"] as? [[String: Any]] ?? []
        let summary = peers.prefix(4).map { p -> String in
            let ip = p["ip"] as? String ?? "?"
            let online = (p["online"] as? Bool ?? false) ? "on" : "off"
            let direct = (p["direct"] as? Bool ?? false) ? "direct" : "relay"
            let relay = p["relay"] as? String ?? ""
            return "\(ip)/\(online)/\(direct)\(relay.isEmpty ? "" : ":\(relay)")"
        }.joined(separator: " ")
        Diag.log("ts-status", "\(state) rx=\(rx) tx=\(tx) peers=\(peers.count) \(summary)")
        healthLock.lock()
        lastBackendState = state
        // 只收在线的 peer，离线的拨过去只会超时
        lastPeerIPs = peers.filter { ($0["online"] as? Bool) == true }
            .compactMap { $0["ip"] as? String }
        healthLock.unlock()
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
            Diag.log("latency", "TS 无可用探测目标（在线 peer \(n) 个）")
            completion(nil); return
        }

        let h = handle
        DispatchQueue.global(qos: .utility).async {
            let ms = TsbridgeProbeLatency(h, target, 3000)
            completion(ms < 0 ? nil : Double(ms) / 1000.0)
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

    private static func statusDict() -> [String: Any] {
        guard let data = TsbridgeStatus().data(using: .utf8),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return [:]
        }
        return obj
    }
}
