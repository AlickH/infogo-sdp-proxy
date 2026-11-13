import Foundation
import NetworkExtension

/// 单条 packet flow 上的「包分类器」。
///
/// 合并前：三条隧道各有一个 utun，内核按目的前缀把包送到不同接口。
/// 合并后：只有一条 utun，内核把包交给这里，再由 `PacketDispatcher`
/// 按目的地址分给对应的引擎；引擎回吐的包统一写回同一个 flow。
///
/// 关键约束：
/// - 三条隧道声明的网段互不重叠，所以「最长前缀匹配」不会二义
/// - 每个引擎的 `onOutbound` 回调可能来自不同线程，写 flow 前不加锁也可以
///   （NEPacketTunnelFlow.writePackets 允许并发调用）
final class PacketDispatcher {
    private let flow: NEPacketTunnelFlow
    private let lock = NSLock()
    private var engines: [TunnelEngine] = []
    /// 路由表：radix trie，查找代价与表大小无关。
    /// 用 @unchecked 包装是因为它在 register/swap 时整体替换、之后只读，
    /// 读取方拿到的是一致的快照引用。
    private var table: RouteTable?
    private var running = false

    /// 未按任何前缀命中时的兜底引擎（目前是 SDP 的规则兜底）
    private var fallback: TunnelEngine?

    /// 用户规则（DIRECT / REJECT / 指定隧道）构成的路由表，优先级高于引擎路由
    private var ruleTable: RouteTable?
    /// 规则未命中时的默认出站
    private var defaultOutbound: Outbound?

    /// 额外排除出隧道的网段。
    ///
    /// 由 `MergedProvider` 注入：三个引擎自己外联目标的解析结果（SDP 网关、
    /// WG endpoint、TS controlplane）。这些流量由扩展进程自己发起，必须走
    /// 物理网卡，否则会被自己的 utun 吸回去、永远收不到回包。
    private var extraExcludes: [String] = []

    /// 透传型引擎当前的地址（引擎名 → 点分十进制）。
    ///
    /// **不能缓存**：Tailscale 启动时只有占位地址 100.64.0.254，登录后才换成真实的
    /// 100.x。若在 register() 时求值一次，之后所有回包的源地址都会被改写成那个
    /// 已经不存在的占位地址，内核直接丢弃——表现为「隧道连着、status 显示 Running、
    /// 但内网一个包都通不了」。所以每次改写都读引擎的实时 addresses。

    /// 诊断计数，便于在 App 侧确认包确实流经了分类器
    private(set) var inboundCount: UInt64 = 0
    private(set) var outboundCount: UInt64 = 0
    private let counters = DispatchQueue(label: "sdp.dispatcher.counters", attributes: .concurrent)

    init(flow: NEPacketTunnelFlow) { self.flow = flow }

    /// 运行中替换引擎集合（热更新）。
    ///
    /// 与 `register` 的区别：这个方法在隧道已经在跑时调用，只换引擎和
    /// 路由表，不动 packetFlow、不重建接口。被移除的引擎会被 stop()，
    /// 新加入的引擎由调用方负责 start()。
    /// 返回被移除的引擎列表，供调用方清理。
    func swapEngines(_ newEngines: [TunnelEngine],
                     fallback newFallback: TunnelEngine?) -> [TunnelEngine] {
        lock.lock()
        let removed = engines.filter { old in
            !newEngines.contains { $0.name == old.name }
        }
        engines = newEngines
        fallback = newFallback
        table = Self.makeTable(newEngines)
        lock.unlock()
        return removed
    }

    /// 注册引擎并建立路由表。start() 之前调用。
    func register(_ engines: [TunnelEngine], fallback: TunnelEngine?) {
        lock.lock(); defer { lock.unlock() }
        self.engines = engines
        self.fallback = fallback
        self.table = Self.makeTable(engines)
    }

    private static func makeTable(_ engines: [TunnelEngine]) -> RouteTable {
        var entries: [(IPPrefix, Outbound)] = []
        for engine in engines {
            for cidr in engine.routes {
                guard let prefix = IPPrefix(cidr: cidr) else { continue }
                entries.append((prefix, .tunnel(engine)))
            }
        }
        return RouteTable(entries: entries)
    }

    /// 规则路由表：规则的匹配结果（DIRECT / REJECT / 指定隧道）覆盖在
    /// 引擎自带路由之上。由 MergedProvider 在启动/热更新时注入。
    func setRuleTable(_ table: RouteTable?) {
        lock.lock(); defer { lock.unlock() }
        ruleTable = table
    }

    /// 兜底出站：未命中任何规则时用它。默认交给 SDP 引擎，
    /// 与引入规则之前的行为一致。
    func setDefaultOutbound(_ outbound: Outbound?) {
        lock.lock(); defer { lock.unlock() }
        defaultOutbound = outbound
    }

    /// 各引擎最近一次出向时，**内核实际选择**的源地址（如 198.19.0.1）。
    ///
    /// 回向必须还原成它，而不是引擎的隧道地址：内核只认得自己当初写进
    /// 连接的那个地址，还原成别的值会被判定为「不属于任何连接」并回 RST。
    private var kernelSources: [String: String] = [:]

    /// 记录内核为某引擎选用的源地址。
    ///
    /// 同一个引擎的源地址在一次会话里几乎不变（单 utun 只有一个隧道地址），
    /// 但这个方法原先在**每个包**上都会加锁写入。先用无锁读挡掉重复写入，
    /// 只有真的变了才去拿锁。
    private func setKernelSource(_ engine: String, _ addr: String) {
        if kernelSources[engine] == addr { return }
        lock.lock(); defer { lock.unlock() }
        kernelSources[engine] = addr
    }

    private func kernelSource(for engine: String) -> String? {
        lock.withLock { kernelSources[engine] }
    }

    /// 注入引擎外联目标的排除网段（必须在 buildSettings() 之前调用）
    func setExtraExcludes(_ cidrs: [String]) {
        lock.lock(); defer { lock.unlock() }
        extraExcludes = cidrs
    }

    /// 把所有启用引擎的路由/地址/DNS 合并成一份网络设置。
    /// 网络设置的「内容指纹」：地址 / 包含路由 / 排除路由 / DNS / MTU。
    ///
    /// 用途：`setTunnelNetworkSettings` 会重建整条隧道的网络栈，正在跑的
    /// 其它引擎（如 WG 的数据面）也会被波及。只在内容真的变了才值得重建，
    /// 否则一次 TS 登录拿地址就会让用户感觉「WG 也跟着重启了」。
    func settingsFingerprint() -> String {
        let list = lock.withLock { engines }
        var parts: [String] = []
        parts.append("a:" + list.flatMap(\.addresses).sorted().joined(separator: ","))
        parts.append("r:" + list.flatMap(\.routes).sorted().joined(separator: ","))
        let merged = list.flatMap(\.excludeRoutes) + lock.withLock { extraExcludes }
        parts.append("x:" + merged.sorted().joined(separator: ","))
        parts.append("d:" + list.flatMap(\.dnsServers).joined(separator: ","))
        parts.append("m:" + list.map(\.dnsMatchDomain).filter { !$0.isEmpty }.joined(separator: ","))
        parts.append("t:" + String(list.map(\.mtu).max() ?? 1280))
        return parts.joined(separator: "|")
    }

    func buildSettings(tunnelRemoteAddress: String = "127.0.0.1") -> NEPacketTunnelNetworkSettings {
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: tunnelRemoteAddress)
        let list = lock.withLock { engines }

        let addrs = list.flatMap(\.addresses).filter { !$0.contains(":") }
        if !addrs.isEmpty {
            let ipv4 = NEIPv4Settings(addresses: addrs.map { cidrHost($0) },
                                      subnetMasks: addrs.map { cidrMask($0) })
            var routes: [NEIPv4Route] = []
            for engine in list {
                for cidr in engine.routes where !cidr.contains(":") {
                    routes.append(NEIPv4Route(destinationAddress: cidrHost(cidr),
                                              subnetMask: cidrMask(cidr)))
                }
            }
            ipv4.includedRoutes = routes
            let declared = list.flatMap(\.excludeRoutes)
            let merged = declared + lock.withLock { extraExcludes }
            let excludes = merged.compactMap { cidr -> NEIPv4Route? in
                guard !cidr.contains(":"), let pfx = IPPrefix(cidr: cidr) else { return nil }
                // 回环地址永远不进 utun，把它作为 route 目的地会被 NE 判为非法：
                // "IPv4 routes are invalid: IPv4Route Destination address is loopback"，
                // 整份网络设置会被丢弃（隧道显示已连接但一个包都不走）。
                guard pfx.address != IPPrefix.parseIP("127.0.0.1") else { return nil }
                let bits = pfx.mask.byteSwapped
                let mask = "\((bits >> 24) & 255).\((bits >> 16) & 255).\((bits >> 8) & 255).\(bits & 255)"
                return NEIPv4Route(destinationAddress: cidrHost(cidr), subnetMask: mask)
            }
            if !excludes.isEmpty { ipv4.excludedRoutes = excludes }
            settings.ipv4Settings = ipv4
        }

        let dns = list.flatMap(\.dnsServers)
        if !dns.isEmpty {
            var unique: [String] = []
            for s in dns where !unique.contains(s) { unique.append(s) }
            let d = NEDNSSettings(servers: unique)
            // 只有 Tailscale 需要分域解析；不带 ~（macOS 上 matchDomains 本身即后缀匹配）
            let domains = list.map(\.dnsMatchDomain).filter { !$0.isEmpty }
            if !domains.isEmpty { d.matchDomains = domains }
            settings.dnsSettings = d
        }

        settings.mtu = NSNumber(value: list.map(\.mtu).max() ?? 1280)
        return settings
    }

    /// 启动所有引擎并开始搬包。
    func start(configs: [String: [String: Any]], completion: @escaping (Error?) -> Void) {
        let list = lock.withLock { engines }
        guard !list.isEmpty else { completion(MergedError.noEngine); return }

        for engine in list {
            let name = engine.name
            engine.onOutbound { [weak self] packet in
                guard let self = self else { return }
                self.counters.async(flags: .barrier) { self.outboundCount += 1 }
                let seq = self.bumpOutbound()
                if seq <= Self.logSampleFirst || seq % Self.logSampleEvery == 0 {
                    Diag.log("outbound", "#\(seq) \(name) \(packet.count)B -> flow")
                }
                // 引擎 → OS：把 NAT 过的目的地址还原成内核认得的隧道地址
                let restored: Data
                if let kernelSrc = self.kernelSource(for: name) {
                    restored = SourceRewriter.rewrite(packet, destination: kernelSrc) ?? packet
                } else {
                    restored = packet
                }
                let version = (restored.first ?? 0) >> 4
                let af: NSNumber = version == 6 ? 30 : 2
                // writePackets 会返回 false 表示写回被拒（包被静默丢弃）。
                // 不检查返回值的话，引擎明明产出了包、系统却一个都没收到，
                // 而日志上看起来一切正常。
                let ok = self.flow.writePackets([restored], withProtocols: [af])
                if !ok {
                    Diag.log("outbound", "FAIL #\(seq) \(name) \(restored.count)B 写回被拒")
                }
            }
        }

        let group = DispatchGroup()
        var firstError: Error?
        let errLock = NSLock()
        for engine in list {
            group.enter()
            engine.start(config: configs[engine.name] ?? [:]) { err in
                if let err = err {
                    errLock.lock()
                    if firstError == nil { firstError = err }
                    errLock.unlock()
                }
                group.leave()
            }
        }
        group.notify(queue: .global(qos: .userInitiated)) { [weak self] in
            guard let self = self else { completion(nil); return }
            if let err = firstError { completion(err); return }
            self.running = true
            self.pump()
            completion(nil)
        }
    }

    func stop() {
        running = false
        let list = lock.withLock { engines }
        for e in list { e.stop() }
    }

    /// 控制消息路由：约定首行是 `wg:` / `ts:` / `sdp:` 前缀
    func handleMessage(_ data: Data, completion: @escaping (Data?) -> Void) {
        let list = lock.withLock { engines }
        guard let text = String(data: data, encoding: .utf8),
              let target = list.first(where: { text.hasPrefix($0.name + ":") }),
              let colon = text.firstIndex(of: ":") else {
            // 没前缀时交给第一个引擎，兼容旧的单引擎消息
            if let first = list.first { first.handleMessage(data, completion: completion) }
            else { completion(nil) }
            return
        }
        let body = String(text[text.index(after: colon)...])
        target.handleMessage(Data(body.utf8), completion: completion)
    }

    // MARK: - 搬运

    /// 每个包最多记一条采样日志（每 N 个包），避免热路径上频繁写盘。
    ///
    /// 原来 `engine?.name != "sdp"` 会让**所有 WG/TS 的包**逐条落盘：
    /// 每条都要新建 ISO8601 格式化器、开/关一次文件句柄，大流量下这块
    /// 开销比转发本身还高。诊断改用「首次若干条 + 千分之一采样」。
    private static let logSampleFirst: UInt64 = 12
    private static let logSampleEvery: UInt64 = 2000

    private func shouldLogPacket(_ seq: UInt64) -> Bool {
        seq <= Self.logSampleFirst || seq % Self.logSampleEvery == 0
    }

    private func pump() {
        guard running else { return }
        flow.readPackets { [weak self] packets, _ in
            guard let self = self, self.running else { return }
            if !packets.isEmpty {
                self.counters.async(flags: .barrier) {
                    self.inboundCount += UInt64(packets.count)
                }
            }
            // 路由表与兜底引擎在两类回调之外只整体替换，这里取一次引用，
            // 整批包共用——原来每个包都要加锁并复制一次数组。
            let table = self.lock.withLock { self.table }
            let rules = self.lock.withLock { self.ruleTable }
            let fallback = self.lock.withLock { self.fallback }
            let defaultOut = self.lock.withLock { self.defaultOutbound }
            // 序号在本地累加，整批只写回一次锁：
            // 原来每包一次 lock/unlock，小包高 PPS 时是很实在的开销。
            var seq = self.inboundSeq
            for packet in packets {
                guard let dst = IPPrefix.destination(of: packet) else { continue }
                seq &+= 1

                // 出站解析顺序：用户规则 → 引擎自带路由 → 默认出站。
                // 规则优先，这样「IP-CIDR,...,DIRECT」能盖过某条隧道
                // 自带的同名网段（例如 WG 声明了 10.0.0.0/24，用户仍可
                // 把其中一段改成直连）。
                let outbound: Outbound?
                if let rule = rules?.match(dst) {
                    outbound = rule
                } else if let engine = table?.match(dst)?.engine {
                    outbound = .tunnel(engine)
                } else if let d = defaultOut {
                    outbound = d
                } else if let f = fallback {
                    outbound = .tunnel(f)
                } else {
                    outbound = nil
                }

                if self.shouldLogPacket(seq) {
                    let src = IPPrefix.source(of: packet).map(IPPrefix.string) ?? "?"
                    Diag.log("pump", "#\(seq) \(src) -> \(IPPrefix.string(dst)) \(packet.count)B -> \(outbound?.displayName ?? "无出站,丢弃")")
                }

                guard let outbound else { continue }

                // DIRECT / REJECT 不走引擎：它们直接决定这个包的归宿。
                switch outbound {
                case .reject:
                    // 丢弃即可。回 RST 需要篡改 TCP 状态机，留待后续。
                    continue
                case .direct:
                    // 直连 = 原样写回 flow。内核收到后按路由表把它交给
                    // 物理网卡；因为该目的地址不在 includedRoutes 里，
                    // 不会被再次吸回 utun。
                    self.writeToFlow(packet)
                    continue
                case .tunnel(let engine):
                    // 三层隧道（WG）做双向地址转换，详见 SourceRewriter 的说明：
                    //   OS → 引擎：源 198.19.0.1 → 10.0.0.3（对端才认）
                    //   引擎 → OS：目的 10.0.0.3 → 198.19.0.1（内核才认，否则回 RST）
                    // 终结型引擎（SDP/TS）不改，它们在用户态重建连接，
                    // 源地址不参与对端回包决策。
                    if let tunnelAddr = engine.tunnelSourceAddress {
                        if let kernelSrc = IPPrefix.source(of: packet).map(IPPrefix.string) {
                            setKernelSource(engine.name, kernelSrc)
                        }
                        if let fixed = SourceRewriter.rewrite(packet, source: tunnelAddr) {
                            engine.deliver(fixed)
                        } else {
                            engine.deliver(packet)
                        }
                    } else {
                        engine.deliver(packet)
                    }
                }
            }
            self.lock.lock()
            if seq > self.inboundSeq { self.inboundSeq = seq }
            self.lock.unlock()
            self.pump()
        }
    }

    /// 把一个包原样写回 packetFlow。
    ///
    /// DIRECT 出站用它：包不进任何引擎，直接交给内核按物理网卡发送。
    private func writeToFlow(_ packet: Data) {
        let version = (packet.first ?? 0) >> 4
        let af: NSNumber = version == 6 ? 30 : 2
        let ok = flow.writePackets([packet], withProtocols: [af])
        if !ok {
            Diag.log("direct", "写回被拒 \(packet.count)B")
        }
    }

    private var inboundSeq: UInt64 = 0
    private var outboundSeq: UInt64 = 0

    private func bumpInbound() -> UInt64 {
        lock.lock(); defer { lock.unlock() }
        inboundSeq += 1
        return inboundSeq
    }

    private func bumpOutbound() -> UInt64 {
        lock.lock(); defer { lock.unlock() }
        outboundSeq += 1
        return outboundSeq
    }

    // MARK: - 工具

    private func cidrHost(_ cidr: String) -> String {
        cidr.split(separator: "/").first.map(String.init) ?? cidr
    }

    private func cidrMask(_ cidr: String) -> String {
        let parts = cidr.split(separator: "/")
        let prefix = parts.count > 1 ? (Int(parts[1]) ?? 32) : 32
        let p = max(0, min(prefix, 32))
        let bits: UInt32 = p == 0 ? 0 : UInt32.max << (32 - p)
        return "\((bits >> 24) & 255).\((bits >> 16) & 255).\((bits >> 8) & 255).\(bits & 255)"
    }

    enum MergedError: LocalizedError {
        case noEngine
        var errorDescription: String? { "没有启用任何隧道功能" }
    }
}

private extension NSLock {
    func withLock<T>(_ body: () -> T) -> T {
        lock(); defer { unlock() }
        return body()
    }
}
