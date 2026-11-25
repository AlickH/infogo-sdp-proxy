import Foundation
import Network

/// 流式代理引擎：HTTP / SOCKS5 / Trojan / VMess / SS / Hysteria2 ……
///
/// **与 WG/TS 的本质区别**：那些是「按网段转发 IP 包」的隧道，这些是
/// 「按 host:port 建立连接」的代理。所以两者必须是两种引擎形态：
///   - 透传型（WG/TS）：分类器把裸 IP 包交给引擎
///   - 终结型（本类）：hev 的 lwIP 把 TCP 流重组出来，再交给代理协议拨号
///
/// 具体协议由 `ProxyDialer` 原生实现——我们只管「把流接进来、用代理拨出去、
/// 双向搬运」。新增一种协议不需要改这个文件，只改 `DialerRegistry`。
final class StreamProxyEngine: TunnelEngine {
    let name: String

    /// 直连出口的保留策略名。
    ///
    /// DIRECT 不是「写回 flow」——那在单 utun 架构里发不出去（见 DirectEgress）。
    /// 它和代理出口一样，是一条要终结连接的出口，因此复用本引擎的 hev，
    /// 用一个不可能与用户策略重名的内部名字区分。
    static let directPolicy = "__direct__"

    private(set) var routes: [String] = []
    private(set) var excludeRoutes: [String] = []
    /// 终结型引擎的地址由 hev 的 lwIP 提供，与 SDP 一致
    private(set) var addresses: [String] = ["198.19.0.1/24"]
    private(set) var dnsServers: [String] = []
    let dnsMatchDomain = ""
    /// 终结型引擎在用户态（hev/lwIP）终结 TCP，不直接向物理网卡发裸 IP 包；
    /// macOS NEPacketTunnelNetworkSettings 的 MTU 超过 4096 会被 nesessionmanager
    /// 回退为 1500，取 4064（与 Surge Enhanced Mode 一致）可把包数、NEPacketTunnelFlow
    /// 桥接与 lwIP 分段开销降低 ~2.7 倍。
    /// 若同时存在 WG/OpenVPN 等 L3 引擎，PacketDispatcher 会自动按 L3 MTU 封顶。
    private(set) var mtu = 4064
    private(set) var outboundTargets: [String] = []

    /// 终结型：不需要分类器改写源地址
    var terminatesFlows: Bool { true }
    var tunnelSourceAddress: String? { nil }

    /// 策略名 → 注册时的配置指纹。热更新据此判断哪些上游真的变了，
    /// 没变的不重建——用户改一条规则不该把 160 个上游全部重拨。
    private var upstreamFingerprints: [String: String] = [:]
    private let handleLock = NSLock()
    /// UDP 5-tuple 会话：key = policy|src:port|dst:port
    private var udpFlows: [String: UDPFlow] = [:]
    private let udpLock = NSLock()
    private var activeConnections = 0
    /// 因并发上限被拒绝的连接数（自进程启动起累计，metric 用）。
    private var rejectedConnections = 0
    /// 超限日志限频：连接风暴时不能每条拒绝都写一次盘。
    private var lastOverloadLog = Date.distantPast

    /// 同时处理的 TCP 流上限。
    ///
    /// 为什么必须有上限：hev 每条连接带 256KB 的 lwIP 缓冲（见
    /// `startHevBridge` 的 `tcp-buffer-size`），每条连接还会占一个 fd 和一个
    /// 私有串行队列。原先只统计不限制，一个并发高的客户端（浏览器、P2P、
    /// 重试风暴）就能把 NE 的内存和线程数线性推到系统上限；iOS 的 packet
    /// tunnel 进程上限约 50MiB，超了直接被 jetsam 杀掉。
    ///
    /// 256 与 `LocalProxyServer` 的入口上限一致。超限时关闭内部 SOCKS 连接，
    /// hev 会把应用侧连接重置——客户端立刻失败，不会排队等到超时。
    private static let maxConcurrentStreams = 256

    /// 同时活跃的 UDP 5-tuple 会话上限。
    ///
    /// 每个 UDP 流在上游侧可能是一整条 QUIC 会话（HY2 每个 flow 一条
    /// `Hysteria2SwiftUDPSession`：socket + 定时器 + 发送队列），比 TCP 流
    /// 贵得多。不设限时一个 UDP 扫描/视频客户端就能把 fd 和内存吃光。
    /// 只拦**新流**，已有流不受影响；被拦的包回 ICMP unreachable，让发送方
    /// 立刻失败而不是等自己的超时。
    private static let maxUDPFlows = 256
    /// 已预留但尚未插入 `udpFlows` 的新流。创建 transport 在锁外，没有这个
    /// 计数时并发首包会同时看到「未满」并各自建一条流，上限形同虚设。
    private var pendingUDPFlows = 0
    private var rejectedUDPFlows = 0
    private var lastUDPOverloadLog = Date.distantPast

    private var udpSweep: DispatchSourceTimer?
    private static let udpTransportQueue = DispatchQueue(
        label: "sdp.udp.transport", qos: .utility)
    private var outbound: ((Data) -> Void)?
    private let lock = NSLock()
    private var _stopped = false
    private var stopped: Bool {
        lock.lock(); defer { lock.unlock() }
        return _stopped
    }

    /// 目标地址 → 域名提示。
    ///
    /// 假 IP 方案下应用连的是假地址。流式/直连出口现在**保留假 IP** 投递，
    /// 域名和真实 IP 靠这张表带到 SOCKS 交接点；代理拨号优先用域名，
    /// DIRECT 用真实 IP，回程由 hev 直接以假 IP 作为源地址。
    /// 目标地址 → (域名, 策略名)。
    ///
    /// 策略名是必须的：这个引擎承载着订阅里的全部上游，SOCKS 层拿到连接时
    /// 只有目标地址，得靠它才知道该用哪个上游拨号。
    private struct Hint {
        let domain: String?
        let policy: String?
        /// 命中的规则原文（如 `RULE-SET,tld-not-cn,PROXY`）。
        /// 只用于日志：排查「为什么这条连接走了这个节点」时，光知道最终节点
        /// 不够——同一节点可能来自 url-test 组，也可能被某条规则直接指定。
        let rule: String?
        /// 假 IP 对应的真实目的 IP。DIRECT 用它拨号，请求记录用它算地区/ASN。
        let realIP: String?
        /// 写入时间。SOCKS 交接通常发生在几百毫秒内；按时间淘汰，
        /// 避免高并发时把刚写入的 hint 挤掉。
        let at: Date
    }
    private var domainHints: [String: Hint] = [:]
    private let hintLock = NSLock()

    private func noteHint(host: String, port: UInt16,
                          domain: String?, policy: String?, rule: String?,
                          realIP: String?) {
        guard domain != nil || policy != nil else { return }
        hintLock.lock(); defer { hintLock.unlock() }
        // **合并而不是覆盖**：同一五元组的每个包都会进来一次，但只有拿到
        // 规则的那一次带 rule。整体覆盖会让后续包的 rule=nil 把已有值冲掉，
        // 连接层查到 hint 却永远拿不到规则。
        let key = "\(host):\(port)"
        let prev = domainHints[key]
        let hint = Hint(domain: domain ?? prev?.domain,
                        policy: policy ?? prev?.policy,
                        rule: rule ?? prev?.rule,
                        realIP: realIP ?? prev?.realIP,
                        at: Date())
        domainHints[key] = hint
        if domainHints.count > 8192 {
            let cutoff = Date().addingTimeInterval(-60)
            domainHints = domainHints.filter { $0.value.at >= cutoff }
            if domainHints.count > 8192 {
                let overflow = domainHints.count - 4096
                for (k, _) in domainHints.sorted(by: { $0.value.at < $1.value.at }).prefix(overflow) {
                    domainHints.removeValue(forKey: k)
                }
            }
        }
    }

    private func hint(host: String, port: UInt16) -> Hint? {
        hintLock.lock(); defer { hintLock.unlock() }
        return domainHints["\(host):\(port)"]
    }

    /// DIRECT 出口的网络选项。
    ///
    /// mihomo 的 DIRECT 是内置出站、没有 per-proxy 配置；本仓库的 DIRECT 由这条
    /// 共享流式引擎终结后用 `DirectEgress` 拨号，所以这里留一个显式注入点。
    /// 默认空选项 = 现行为（自动探测物理网卡、地址族不限制）。
    private(set) var directNetOptions = NetOptions()

    /// 配置 DIRECT 出口的网络选项。返回 nil = 接受；否则是明确拒绝原因。
    ///
    /// 与节点级的解析/拒绝语义完全一致（同一个 `NetOptions.parse`），
    /// 非法值不会静默生效。
    @discardableResult
    func setDirectNetOptions(config: [String: String]) -> String? {
        let parsed = NetOptions.parse(config: config)
        guard parsed.error == nil else { return parsed.error }
        if !parsed.options.interfaceName.isEmpty {
            NetInterfaceResolver.shared.warmUp()
        }
        directNetOptions = parsed.options
        return nil
    }

    /// MITM 运行时。nil 表示没配 MITM 或配置不可用，走原路径。
    ///
    /// 由 `MergedProvider` 在隧道启动/热更新时注入；它与本地代理入口共用同一份
    /// 配置（见 `LocalProxyServer` 的同类注入），避免 TUN 与系统代理两条入口
    /// 对同一个站点一个解密、一个不解密。
    private var mitmRuntime: MITMRuntime?

    /// 注入 MITM 运行时。传 nil 关闭。
    func setMITMRuntime(_ runtime: MITMRuntime?) {
        mitmRuntime = runtime
    }

    private var hevFD: Int32 = -1
    private var bridgeFD: Int32 = -1
    private var bridgeSource: DispatchSourceRead?
    private var socksPort: UInt16 = 0
    /// hev 内部 SOCKS5 的随机凭据：监听仍在 127.0.0.1，但本机其它进程
    /// 不能直接拿它当免费代理。
    private var socksUser = ""
    private var socksPass = ""
    private var running = false
    /// hev 是否已经启动过（懒启动的一次性标记）
    private var hevStarting = false
    private let hevLock = NSLock()

    init(name: String) {
        self.name = name
    }

    /// 注册一个上游代理。返回是否成功。
    @discardableResult
    func register(policy: String, type: String, config: [String: String],
                  maps: [String: [String: String]] = [:]) -> Bool {
        let fingerprint = Self.fingerprint(type: type, config: config, maps: maps)

        // 记下代理服务器地址：它由 NE 自己拨号，必须排除出隧道。
        // 否则节点声明 0.0.0.0/0（全隧道）时，拨号连接会被自己的 utun
        // 吸回来。排除项由 MergedProvider.resolveExcludes 解析成 /32。
        if let server = config["server"], !server.isEmpty {
            let port = config["port"] ?? ""
            let target = port.isEmpty ? server : "\(server):\(port)"
            if !outboundTargets.contains(target) { outboundTargets.append(target) }
        }
        // kcptun 的 UDP 端点与 ss 服务器不是同一地址：它同样由 NE 自己拨号，
        // 不排除出隧道的话，全隧道配置下会被自己的 utun 吸回去。
        if let kcptun = config["kcptun-server"], !kcptun.isEmpty,
           !outboundTargets.contains(kcptun) {
            outboundTargets.append(kcptun)
        }

        // 节点级网络选项（mihomo BasicOption：interface-name / tfo / mptcp /
        // routing-mark / ip-version）。解析与拒绝语义集中在共享的 NetOptions：
        // 非法/平台不支持的取值、链式拨号下无法生效的组合、以及尚未接线的协议
        // 类型，都在注册阶段明确拒绝并记录原因——静默忽略会让用户以为配置生效了。
        if let rejection = NetOptions.registrationRejection(type: type,
                                                            config: config) {
            Diag.log("proxy", "上游 \(policy) 网络选项不可用：\(rejection)，拒绝注册")
            return false
        }
        // 网卡存在性已在解析阶段校验；这里预热 NWPath 缓存，让第一连接更快，
        // 也顺带确认网卡在当前路径上（不在则建连阶段会明确失败）。
        if !NetOptions.parse(config: config).options.interfaceName.isEmpty {
            NetInterfaceResolver.shared.warmUp()
        }

        // 只有原生实现。没有 mihomo/Go 回退：未支持的类型或变体必须
        // 在注册阶段明确失败，不能静默换成别的路径。
        guard DialerRegistry.shared.register(policy: policy, type: type,
                                             config: config, maps: maps) else {
            Diag.log("proxy", "上游 \(policy) 无原生实现（type=\(type)），拒绝注册")
            return false
        }
        handleLock.lock()
        upstreamFingerprints[policy] = fingerprint
        handleLock.unlock()
        Diag.log("proxy", "上游 \(policy) 就绪 原生 \(type)")
        return true
    }

    /// 上游的完整配置指纹。用排序后的键值而不是 JSON 文本：
    /// JSONSerialization 不保证字典的键顺序，同样的配置可能得出不同字符串，
    /// 会让每次热更新都被误判成「配置变了」而重建全部上游。
    private static func fingerprint(type: String, config: [String: String],
                                    maps: [String: [String: String]]) -> String {
        var parts = ["type=\(type.lowercased())"]
        for (k, v) in config.sorted(by: { $0.key < $1.key }) {
            parts.append("\(k)=\(v)")
        }
        for (k, m) in maps.sorted(by: { $0.key < $1.key }) {
            let inner = m.sorted { $0.key < $1.key }
                .map { "\($0.key)=\($0.value)" }.joined(separator: "&")
            parts.append("\(k)={\(inner)}")
        }
        return parts.joined(separator: "\n")
    }

    /// 一个待注册的上游。
    struct Upstream {
        let policy: String
        let type: String
        let config: [String: String]
        let maps: [String: [String: String]]
    }

    /// 把上游集合同步成 `nodes`：新增/配置变化的重新注册，消失的关闭。
    /// 返回真正重建的数量。
    ///
    /// 热更新必须走这里而不是重复调用 register：register 不负责关闭旧拨号器，
    /// 反复改配置会一直泄漏。
    @discardableResult
    func syncUpstreams(_ nodes: [Upstream]) -> Int {
        let wanted = Set(nodes.map(\.policy))
        for policy in registeredPolicies where !wanted.contains(policy) {
            removeUpstream(policy)
        }

        var changed = 0
        for node in nodes {
            let fingerprint = Self.fingerprint(type: node.type, config: node.config,
                                               maps: node.maps)
            let current = handleLock.withLock { upstreamFingerprints[node.policy] }
            if current == fingerprint { continue }
            removeUpstream(node.policy)
            if register(policy: node.policy, type: node.type,
                        config: node.config, maps: node.maps) {
                changed += 1
            }
        }
        return changed
    }

    /// 关闭并移除一个上游。
    private func removeUpstream(_ policy: String) {
        handleLock.lock()
        upstreamFingerprints.removeValue(forKey: policy)
        handleLock.unlock()
        DialerRegistry.shared.unregister(policy: policy)
    }

    /// 已注册的策略名（供延迟探测遍历）
    var registeredPolicies: [String] { DialerRegistry.shared.policies() }

    /// 只算 MTU。路由由 `setNodeRoutes` 注入——这个引擎承载多个节点，
    /// 每个节点自己的 routes 必须取并集，不能在 prepare 里按单个配置覆盖。
    func prepare(config: [String: Any]) {
        if let m = config["mtu"] as? Int, m >= 576 { mtu = m }
    }

    /// 所有流式节点声明的网段（例如 SDP 的企业内网）。
    ///
    /// 这些网段没有对应的 L3 引擎，但**必须**进 utun 的 includedRoutes，
    /// 否则内核根本不会把它们送进隧道。进隧道之后具体走哪个上游，
    /// 由 MergedProvider 生成的 `IP-CIDR,<网段>,<节点名>` 规则决定。
    func setNodeRoutes(routes: [String], excludeRoutes: [String]) {
        self.routes = routes
        self.excludeRoutes = excludeRoutes
    }

    func start(config: [String: Any], completion: @escaping (Error?) -> Void) {
        // 上游代理在 register() 阶段就已建好，这里不需要再建。
        //
        // hev 在这里就启动，不要等第一个包：DIRECT 也走这条引擎，
        // 而 hev 的 SOCKS 监听比 lwIP 晚约 0.3 秒就绪。等到第一个 SYN
        // 才启动的话，lwIP 会在监听器还没起来时就去连它，收到
        // ECONNREFUSED 后直接回 RST——表现为「隧道刚起时第一连接必失败」。
        ensureHevStarted()
        ensureUDPSweep()
        completion(nil)
    }

    func stop() {
        lock.lock()
        _stopped = true
        lock.unlock()
        running = false
        bridgeSource?.cancel()
        bridgeSource = nil
        handleLock.lock()
        upstreamFingerprints.removeAll()
        handleLock.unlock()
        DialerRegistry.shared.removeAll()
        udpSweep?.cancel()
        udpSweep = nil
        udpLock.lock()
        let flows = Array(udpFlows.values)
        udpFlows.removeAll()
        udpLock.unlock()
        for flow in flows { flow.close() }
        if hevFD >= 0 { close(hevFD); hevFD = -1 }
        if bridgeFD >= 0 { close(bridgeFD); bridgeFD = -1 }
        Diag.log("proxy", "\(name) stopped")
    }

    /// 带规则来源的投递。内部承载多个上游，日志里要说明最终选了哪个、
    /// 依据哪条规则选的。
    func deliver(_ packet: Data, domain: String?, policy: String?) {
        deliver(packet, domain: domain, policy: policy, rule: nil, realIP: nil)
    }

    func deliver(_ packet: Data, domain: String?, policy: String?,
                 rule: String?, realIP: String?) {
        // 有 UDP 能力的上游（HY2 / Trojan 等）按 5-tuple 直接处理，不经过 hev。
        // DIRECT 也要走这条：它的 UDP 出口同样是绑定物理网卡的 socket。
        if let policy, let udp = UDPPacket.parse(packet),
           policy == Self.directPolicy || DialerRegistry.shared.dialer(for: policy) != nil {
            deliverUDP(packet, udp, domain: domain, policy: policy, realIP: realIP)
            return
        }
        if !running { ensureHevStarted() }
        guard running, bridgeFD >= 0 else { return }
        // 仅在 TCP SYN（建连首包）或非 TCP 包时更新 domainHints，避免每个稳态 ACK/数据包
        // 都抢 hintLock + 构造 "ip:port" 字符串 + 分配 Date()。
        if Self.needsHintUpdate(packet) {
            noteHint(packet: packet, domain: domain, policy: policy,
                     rule: rule, realIP: realIP)
        }
        var type: UInt32 = (packet.first ?? 0) >> 4 == 6 ? UInt32(AF_INET6) : UInt32(AF_INET)
        type = type.bigEndian
        // 零拷贝 sendmsg（2 段 iovec：[4B AF 头, packet]），省去每包 Data 分配与整包拷贝。
        // **必须发到 bridgeFD**：socketpair 是双向的，hev 读 hevFD，我们写 bridgeFD。
        let fd = bridgeFD
        withUnsafeMutablePointer(to: &type) { typePtr in
            packet.withUnsafeBytes { pktBuf in
                guard let pktBase = pktBuf.baseAddress else { return }
                var iov = (
                    iovec(iov_base: UnsafeMutableRawPointer(typePtr), iov_len: 4),
                    iovec(iov_base: UnsafeMutableRawPointer(mutating: pktBase), iov_len: pktBuf.count)
                )
                withUnsafeMutablePointer(to: &iov) { iovTuple in
                    iovTuple.withMemoryRebound(to: iovec.self, capacity: 2) { iovPtr in
                        var msg = msghdr()
                        msg.msg_iov = iovPtr
                        msg.msg_iovlen = 2
                        _ = sendmsg(fd, &msg, MSG_DONTWAIT)
                    }
                }
            }
        }
    }

    /// TCP 稳态数据包/ACK 不需要重复刷新 domainHints（SOCKS5 交接只在 SYN 建连后查一次）。
    /// SYN（flags & 0x02 != 0）或非 TCP 包返回 true。
    private static func needsHintUpdate(_ packet: Data) -> Bool {
        guard let first = packet.first else { return true }
        let version = first >> 4
        if version == 4 {
            guard packet.count >= 20 else { return true }
            let proto = packet[packet.startIndex + 9]
            guard proto == 6 else { return true } // 非 TCP
            let ihl = Int(first & 0x0F) * 4
            guard ihl >= 20, packet.count >= ihl + 14 else { return true }
            let flags = packet[packet.startIndex + ihl + 13]
            return (flags & 0x02) != 0
        } else if version == 6 {
            guard packet.count >= 40 else { return true }
            let nextHdr = packet[packet.startIndex + 6]
            guard nextHdr == 6 else { return true }
            guard packet.count >= 54 else { return true }
            let flags = packet[packet.startIndex + 40 + 13]
            return (flags & 0x02) != 0
        }
        return true
    }

    /// 本地地址文本（ip:port），查不到时返回 nil。
    private static func localAddressText(_ fd: Int32) -> String? {
        var addr = sockaddr_in()
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        let ok = withUnsafeMutablePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                getsockname(fd, $0, &len)
            }
        }
        guard ok == 0 else { return nil }
        let ip = String(cString: inet_ntoa(addr.sin_addr))
        return "\(ip):\(UInt16(bigEndian: addr.sin_port))"
    }

    /// 远端 IP 的国家代码。只对 IPv4 有效（GeoIP 表是 IPv4 的）。
    private static func countryText(for host: String) -> String? {
        guard let ip = IPPrefix.parseIP(host) else { return nil }
        return GeoIPStore.shared.country(of: ip)
    }

    /// 从规则原文取第三段作为策略组名。
    ///
    /// 规则形如 `DOMAIN-SUFFIX,google.com,PROXY`，第三段既可能是策略组，
    /// 也可能是具体节点名或内置策略（DIRECT/REJECT）。不在这里区分——
    /// 界面要展示的是「规则写了什么」，与最终节点是否相同由 policy 字段体现。
    private static func groupName(fromRule rule: String?) -> String? {
        guard let rule else { return nil }
        let parts = rule.split(separator: ",").map {
            $0.trimmingCharacters(in: .whitespaces)
        }
        // FINAL 只有两段：FINAL,PROXY
        if parts.first?.uppercased() == "FINAL" {
            return parts.count >= 2 ? parts[1] : nil
        }
        return parts.count >= 3 ? parts[2] : nil
    }

    /// 从 IP 包的目的地址与端口登记域名提示
    private func noteHint(packet: Data, domain: String?, policy: String?,
                          rule: String?, realIP: String?) {
        let host: String
        let port: UInt16
        if (packet.first ?? 0) >> 4 == 6 {
            guard let dst = IPv6Prefix.destination(of: packet),
                  let p = IPv6Prefix.destinationPort(of: packet) else { return }
            host = IPv6Prefix.string(dst)
            port = p
        } else {
            guard let dst = IPPrefix.destination(of: packet),
                  let p = IPPrefix.destinationPort(of: packet) else { return }
            host = IPPrefix.string(dst)
            port = p
        }
        noteHint(host: host, port: port, domain: domain, policy: policy,
                 rule: rule, realIP: realIP)
    }

    func onOutbound(_ handler: @escaping (Data) -> Void) {
        outbound = handler
    }

    func handleMessage(_ message: Data, completion: @escaping (Data?) -> Void) {
        completion(registeredPolicies.isEmpty ? nil : Data("ok".utf8))
    }

    func health() -> Bool? { !registeredPolicies.isEmpty }

    /// 延迟探测：遍历所有已注册上游，各测一次拨号耗时。
    ///
    /// 结果写进 LatencyStore，键是**策略名**（不是引擎名）——一个引擎承载
    /// 多个上游，按引擎名记会把所有节点混成一个数字。
    /// 永不参与测速的协议类型（与组引用无关）。
    private static let probeExcludedTypes: Set<String> = ["sdp"]

    /// 只对**自动选择组**的成员测速。
    ///
    /// 延迟数据的唯一消费者是 `MergedProvider` 里 url-test / fallback / smart
    /// 的选成员逻辑。`select` 组由用户手动指定，测了也不会自动切到最快的，
    /// 纯属浪费；未被任何组引用的节点同理。
    ///
    /// **专用隧道必须排除**：SDP 的规则由资源表自包含（`RuleStore` 只认企业
    /// 内网 resid），对公网测速目标拨号必然失败。url-test 会把它当「节点不通」
    /// 反复重试，每次都在消耗网关连接，累积表现为「VPN 开一段时间就和
    /// 服务端断开」。它的健康标准是「企业资源能否访问」，不是公网延迟。
    ///
    /// 参数 `autoGroupMembers` 为 nil 时退化为「测全部」——`PacketDispatcher`
    /// 的手动测速走这条路径（用户点测速按钮，意图明确）。
    func probeAll(autoGroupMembers: Set<String>? = nil,
                  completion: (() -> Void)? = nil) {
        let allPolicies = DialerRegistry.shared.policies()

        // 过滤：只留自动组引用、且不是专用隧道的策略
        func wanted(_ policy: String) -> Bool {
            guard let members = autoGroupMembers else { return true }
            guard members.contains(policy) else { return false }
            return !Self.probeExcludedTypes.contains(DialerRegistry.shared.type(of: policy))
        }
        let nativePolicies = allPolicies.filter(wanted)

        guard !nativePolicies.isEmpty else {
            completion?(); return
        }

        let target = probeTarget()
        // 所有成员并发测速，不要串行等 5 秒超时。
        let group = DispatchGroup()
        let limit = DispatchSemaphore(value: 16)
        for policy in nativePolicies {
            group.enter()
            DispatchQueue.global(qos: .utility).async {
                limit.wait()
                defer { limit.signal(); group.leave() }
                let t = self.probeTargets[policy] ?? target
                let started = DialerRegistry.shared.probe(
                    policy: policy, host: t.host, port: UInt16(t.port)
                ) { ms in
                    LatencyStore.shared.report(engine: policy,
                                               rtt: ms.map { $0 / 1000.0 })
                }
                if !started { }
            }
        }
        group.notify(queue: .global(qos: .utility)) { completion?() }
    }

    /// 延迟快照（策略名 → 秒），供 App 的「测速」面板读取。
    func latencyJSON() -> String {
        let snap = LatencyStore.shared.snapshot()
        let ms = snap.mapValues { Int(($0 * 1000).rounded()) }
        guard let data = try? JSONSerialization.data(withJSONObject: ms) else { return "{}" }
        return String(data: data, encoding: .utf8) ?? "{}"
    }

    /// 探测目标：优先用配置里的 test-host，否则用公网 443。
    /// 流式代理是「按 host:port 建连」，可以直接访问公网目标。
    private func probeTarget() -> (host: String, port: Int) {
        for policy in registeredPolicies {
            if let h = probeTargets[policy] { return h }
        }
        // 用 anycast 地址固定测「客户端 ↔ 节点」的往返。
        // 之前用 www.apple.com 解析出的 IP，往往是就近的中国/Akamai 节点，
        // 美国出口再连回来要跨一次太平洋，RTT 直接翻倍（实测 465ms，
        // Surge 同期 230ms）。anycast（1.1.1.1）从任何地区出发都近。
        // gstatic 的 generate_204 是 mihomo 的默认测速目标，全球 anycast。
        return ("www.gstatic.com", 80)
    }

    /// 每个上游自己的探测目标（来自其配置的 test-host / test-port）
    private var probeTargets: [String: (host: String, port: Int)] = [:]

    func setProbeTarget(policy: String, host: String, port: Int) {
        handleLock.lock(); defer { handleLock.unlock() }
        probeTargets[policy] = (host, port)
    }

    /// 首次投递时才建立 hev（lwIP 栈 + SOCKS 监听）。
    /// 订阅里动辄上百个上游，启动阶段逐个建 hev 会耗尽资源。
    private func ensureHevStarted() {
        hevLock.lock(); defer { hevLock.unlock() }
        guard !hevStarting, !running else { return }
        hevStarting = true
        startHevBridge()
    }

    // MARK: - hev 桥接

    /// 与 SDP 相同的结构：hev 的 lwIP 终结 TCP，把流以 SOCKS5 形式交出来。
    private func startHevBridge() {
        var fds: [Int32] = [0, 0]
        guard socketpair(AF_UNIX, SOCK_DGRAM, 0, &fds) == 0 else {
            Diag.log("proxy", "socketpair 失败")
            return
        }
        hevFD = fds[0]
        bridgeFD = fds[1]
        let hevFDValue = fds[0]
        var sz: Int32 = 4 * 1024 * 1024
        for fd in fds {
            setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sz, socklen_t(MemoryLayout<Int32>.size))
            setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &sz, socklen_t(MemoryLayout<Int32>.size))
        }

        // 每个流式引擎用独立端口，避免多实例冲突
        socksPort = Self.nextPort()
        let listening = socksPort
        socksUser = "u" + UUID().uuidString.replacingOccurrences(of: "-", with: "")
        socksPass = "p" + UUID().uuidString.replacingOccurrences(of: "-", with: "")

        let yaml = """
        tunnel:
          name: utun0
          mtu: \(mtu)
          ipv4: 198.19.0.1
          ipv6: 'fc00::1'
          icmp: 'off'
        socks5:
          port: \(listening)
          address: 127.0.0.1
          username: '\(socksUser)'
          password: '\(socksPass)'
          udp: 'udp'
        misc:
          log-level: warn
          # 8KB 的 TCP buffer 在 100-300ms RTT 链路上会把单流吞吐压到
          # 几百 Kbps；YouTube 预览图/网页并发加载会明显慢于 Surge。
          # 提到 256KB，避免 lwIP 窗口成为瓶颈。
          tcp-buffer-size: 262144
        """
        let yamlBytes = Array(yaml.utf8)
        running = true
        Diag.log("proxy", "\(name) hev starting port=\(listening)")

        let thread = Thread { [weak self] in
            let rc = yamlBytes.withUnsafeBufferPointer { buf in
                hev_socks5_tunnel_main_from_str(buf.baseAddress, UInt32(buf.count), hevFDValue)
            }
            self?.DiagLog("hev exited rc=\(rc)")
        }
        thread.name = "hev-\(name)"
        thread.start()

        // hev → OS：把解密后的包交回分派器。
        // 使用专用串行队列 + 复用 64KiB 缓冲区：原先在 while 循环里每包 new 一个 64KiB
        // Array（repeating: 0），64 MiB 下载要白白分配并清零 ~3 GB 堆内存！
        let bridgeQueue = DispatchQueue(label: "com.alick.flame.hev.bridge", qos: .userInitiated)
        let recvBuf = UnsafeMutablePointer<UInt8>.allocate(capacity: 65536)
        let source = DispatchSource.makeReadSource(fileDescriptor: bridgeFD, queue: bridgeQueue)
        source.setEventHandler { [weak self] in
            guard let self, self.running else { return }
            let fd = self.bridgeFD
            guard fd >= 0 else { return }
            while true {
                let n = recv(fd, recvBuf, 65536, MSG_DONTWAIT)
                guard n > 4 else { break }
                let pkt = Data(bytes: recvBuf.advanced(by: 4), count: n - 4)
                self.outbound?(pkt)
            }
        }
        source.setCancelHandler {
            recvBuf.deallocate()
        }
        source.resume()
        bridgeSource = source

        // 等 hev 的 SOCKS 端口就绪后开始接管连接
        DispatchQueue.global().asyncAfter(deadline: .now() + 0.3) { [weak self] in
            self?.acceptLoop(port: listening)
        }
    }

    nonisolated(unsafe) private static var portCursor: UInt16 = 12000
    private static let portLock = NSLock()
    private static func nextPort() -> UInt16 {
        portLock.lock(); defer { portLock.unlock() }
        portCursor = portCursor >= 12900 ? 12000 : portCursor + 1
        return portCursor
    }

    private func DiagLog(_ s: String) { Diag.log("proxy", "\(name) \(s)") }

    /// 原生转发的串行队列。所有 fd 事件与 NWConnection 回调都在这里，
    /// 不额外占线程（事件驱动），也不会和 hev 的线程抢资源。
    /// 供 state.json 暴露的内部 SOCKS5 桥指标。
    func metrics() -> [String: Any] {
        lock.lock()
        let tcp = activeConnections
        let rejected = rejectedConnections
        lock.unlock()
        udpLock.lock()
        let udp = udpFlows.count
        let rejectedUDP = rejectedUDPFlows
        udpLock.unlock()
        return ["activeTcpConnections": tcp,
                "maxTcpConnections": Self.maxConcurrentStreams,
                "rejectedTcpConnections": rejected,
                "activeUDPFlows": udp,
                "maxUDPFlows": Self.maxUDPFlows,
                "rejectedUDPFlows": rejectedUDP,
                "socksPort": socksPort]
    }

    static let relayQueue = DispatchQueue(label: "com.alick.sdp.proxy.relay")

    /// 尝试占用一个流槽位；false 表示已达上限。
    ///
    /// 计数与日志分开：日志要写盘，不能拿着锁等 I/O。
    private func admitStream() -> Bool {
        lock.lock()
        if activeConnections < Self.maxConcurrentStreams {
            activeConnections += 1
            lock.unlock()
            return true
        }
        rejectedConnections += 1
        let total = rejectedConnections
        let shouldLog = Date().timeIntervalSince(lastOverloadLog) >= 5
        if shouldLog { lastOverloadLog = Date() }
        lock.unlock()
        if shouldLog {
            DiagLog("拒绝新连接：并发流已达上限 \(Self.maxConcurrentStreams)"
                    + "（累计拒绝 \(total)）")
        }
        return false
    }

    private func releaseStream() {
        lock.lock(); activeConnections -= 1; lock.unlock()
    }

    // MARK: - 接收 hev 交出的 SOCKS5 连接

    private func acceptLoop(port: UInt16) {
        while running {
            let fd = socket(AF_INET, SOCK_STREAM, 0)
            guard fd >= 0 else { return }
            var addr = sockaddr_in()
            addr.sin_family = sa_family_t(AF_INET)
            addr.sin_port = port.bigEndian
            guard inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr) == 1 else {
                close(fd); return
            }
            var yes: Int32 = 1
            setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, socklen_t(MemoryLayout<Int32>.size))
            let rc = withUnsafePointer(to: &addr) { p in
                p.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
            guard rc == 0, listen(fd, 64) == 0 else { close(fd); return }

            DiagLog("SOCKS 监听 \(port)")
            while running {
                let client = accept(fd, nil, nil)
                guard client >= 0 else { continue }
                // 对端先关时 send 会触发 SIGPIPE，默认动作是终止进程（NE 直接消失）
                var one: Int32 = 1
                setsockopt(client, SOL_SOCKET, SO_NOSIGPIPE, &one,
                           socklen_t(MemoryLayout<Int32>.size))
                // 槽位在 accept 处就占，超限直接关掉——不要在拒绝路径上
                // 再起一个任务去跑握手，那正好是连接风暴时要避免的。
                guard admitStream() else {
                    close(client)
                    continue
                }
                DispatchQueue.global().async { [weak self] in
                    self?.handleSocks(client)
                }
            }
            close(fd)
        }
    }

    /// 处理一条 SOCKS5 连接：握手 → 拿目标 → 用代理拨号 → 双向转发
    private func deliverUDP(_ packet: Data, _ udp: UDPPacket.Parsed,
                            domain: String?,
                            policy: String, realIP: String?) {
        let source = udp.sourceString
        let destination = udp.destinationString
        let key = "\(policy)|\(source):\(udp.sourcePort)|\(destination):\(udp.destinationPort)"
        // 直连必须用真实 IP：域名会被系统解析器再查一次，而系统解析器
        // 此刻指向我们自己的 DNS 代理——绕一圈又回到 utun。
        // 代理优先用域名，交给代理端解析。
        let targetHost: String
        if policy == Self.directPolicy {
            targetHost = realIP ?? destination
        } else {
            targetHost = domain ?? realIP ?? destination
        }

        udpLock.lock()
        if let existing = udpFlows[key] {
            udpLock.unlock()
            _ = existing.send(udp.payload)
            return
        }
        // 预留一个槽位。transport 的创建在锁外（可能要建 QUIC 会话），
        // 没有预留计数时并发首包会各自认为「还没满」，一起越过上限。
        guard udpFlows.count + pendingUDPFlows < Self.maxUDPFlows else {
            rejectedUDPFlows += 1
            let total = rejectedUDPFlows
            let shouldLog = Date().timeIntervalSince(lastUDPOverloadLog) >= 5
            if shouldLog { lastUDPOverloadLog = Date() }
            udpLock.unlock()
            if shouldLog {
                DiagLog("UDP 流已达上限 \(Self.maxUDPFlows)，丢弃新流（累计 \(total)）")
            }
            // 明确回 ICMP unreachable：UDP 没有连接可以 reset，静默丢包
            // 会让客户端一直重试到自己的超时。
            if let reply = RejectResponder.response(for: packet) {
                outbound?(reply)
            }
            return
        }
        pendingUDPFlows += 1
        udpLock.unlock()
        // 无论是成功插入、提前返回还是创建失败，预留都要归还。
        defer {
            udpLock.lock()
            pendingUDPFlows -= 1
            udpLock.unlock()
        }

        let transport: UDPFlowTransport?
        if policy == Self.directPolicy {
            transport = DirectUDPTransport(host: targetHost, port: udp.destinationPort)
        } else if let dialer = DialerRegistry.shared.dialer(for: policy) {
            transport = dialer.udpTransport(host: targetHost,
                                            port: udp.destinationPort,
                                            queue: Self.udpTransportQueue)
        } else {
            transport = nil
        }
        guard let transport else {
            Diag.log("proxy", "UDP 无可用 transport \(targetHost):\(udp.destinationPort)")
            return
        }
        guard let created = UDPFlow(
            key: key, transport: transport, targetHost: targetHost,
            targetPort: udp.destinationPort, targetIP: udp.destination,
            clientIP: udp.source, clientPort: udp.sourcePort,
            outbound: { [weak self] reply in self?.outbound?(reply) }
        ) else {
            transport.close()
            return
        }

        udpLock.lock()
        if let raced = udpFlows[key] {
            udpLock.unlock()
            transport.close()
            _ = raced.send(udp.payload)
            return
        }
        created.onClose = { [weak self] in
            self?.udpLock.lock()
            self?.udpFlows.removeValue(forKey: key)
            self?.udpLock.unlock()
        }
        udpFlows[key] = created
        udpLock.unlock()
        created.start()

        if let error = created.send(udp.payload) {
            Diag.log("proxy", "UDP 发送失败 \(key): \(error.localizedDescription)")
            created.close()
        }
    }

    private func ensureUDPSweep() {
        guard udpSweep == nil else { return }
        let timer = DispatchSource.makeTimerSource(
            queue: DispatchQueue(label: "hy2.udp.sweep"))
        timer.schedule(deadline: .now() + 30, repeating: 30)
        timer.setEventHandler { [weak self] in self?.sweepUDPFlows() }
        timer.resume()
        udpSweep = timer
    }

    private func sweepUDPFlows() {
        let now = Date()
        var stale: [UDPFlow] = []
        udpLock.lock()
        for (key, flow) in udpFlows
        where now.timeIntervalSince(flow.lastActivity) > 60 {
            stale.append(flow)
            udpFlows.removeValue(forKey: key)
        }
        udpLock.unlock()
        for flow in stale { flow.close() }
    }

    private func handleSocks(_ client: Int32) {
        let requestStart = Date()
        defer {
            close(client)
            releaseStream()
        }

        /// 握手阶段的总预算。没有它，一个本地进程开满上限个连接、每次只发
        /// 半个 SOCKS 问候，就能把 256 个槽位全部占死，正常流量被拒。
        /// 握手完成后 relay 不受这个 deadline 影响（长连接可以空闲）。
        let handshakeDeadline = requestStart.addingTimeInterval(15)

        func readExactly(_ n: Int) -> Data? {
            var out = Data()
            while out.count < n {
                let remaining = handshakeDeadline.timeIntervalSinceNow
                guard remaining > 0 else { return nil }
                var pfd = pollfd(fd: client, events: Int16(POLLIN), revents: 0)
                let ready = poll(&pfd, 1, Int32(remaining * 1000))
                if ready == 0 { return nil }
                if ready < 0 {
                    if errno == EINTR { continue }
                    return nil
                }
                var buf = [UInt8](repeating: 0, count: n - out.count)
                let got = recv(client, &buf, buf.count, 0)
                guard got > 0 else { return nil }
                out.append(contentsOf: buf[0..<got])
            }
            return out
        }

        //  greeting: VER NMETHODS METHODS...
        guard let g = readExactly(2), g[0] == 0x05 else { return }
        guard let methods = readExactly(Int(g[1])) else { return }
        guard methods.contains(0x02) else {
            _ = send(client, [0x05, 0xFF] as [UInt8], 2, 0)
            return
        }
        _ = send(client, [0x05, 0x02] as [UInt8], 2, 0)

        // username/password 子协商：VER ULEN USER PLEN PASS
        guard let v = readExactly(1), v[0] == 0x01 else { return }
        guard let ul = readExactly(1), let userData = readExactly(Int(ul[0])) else { return }
        guard let pl = readExactly(1), let passData = readExactly(Int(pl[0])) else { return }
        guard String(data: userData, encoding: .utf8) == socksUser,
              String(data: passData, encoding: .utf8) == socksPass else {
            _ = send(client, [0x01, 0x01] as [UInt8], 2, 0)
            return
        }
        _ = send(client, [0x01, 0x00] as [UInt8], 2, 0)

        //  request: VER CMD RSV ATYP DST.ADDR DST.PORT
        guard let req = readExactly(4) else { return }
        var host = ""
        switch req[3] {
        case 0x01:
            guard let ip = readExactly(4) else { return }
            host = "\(ip[0]).\(ip[1]).\(ip[2]).\(ip[3])"
        case 0x03:
            guard let l = readExactly(1), let d = readExactly(Int(l[0])) else { return }
            host = String(data: d, encoding: .utf8) ?? ""
        case 0x04:
            guard let ip = readExactly(16) else { return }
            host = IPv6Prefix.string(Array(ip))
        default:
            return
        }
        guard let p = readExactly(2) else { return }
        let port = UInt16(p[0]) << 8 | UInt16(p[1])

        // 每条连接一个私有串行队列：所有连接共用同一个串行队列时，
        // 一条大流量的读写会占满队列，别的连接全部排队——表现就是
        // 「打开一个网页，其它连接被卡断」。
        let connQueue = DispatchQueue(label: "com.alick.sdp.proxy.conn.\(client)")

        //  用哪个上游由随包下发的策略名决定；域名优先于 IP——交给代理
        //  去解析才能拿到就近节点，也让代理端能按域名做策略。
        let h = hint(host: host, port: port)
        let target = h?.domain ?? h?.realIP ?? host

        // MITM：命中解密名单就由拦截器接管，**不进入任何上游拨号**。
        //
        // 时机很关键：必须在回 SOCKS 成功之后（客户端收到成功才开始 TLS），
        // 又必须在任何拨号之前（否则连接已被上游占用，解密没有意义）。
        // 一旦进了 TLS 握手，客户端字节会被消费掉，失败也只能关闭连接，
        // 不能再回退成透传。
        // 判定用**域名**：fake-IP 连接里 SOCKS 目标是 198.18.x.x，域名只在
        // hint 里（DNS 反查）。用 host 直接判会永远不命中解密名单。
        let mitmHost = h?.domain ?? host
        /// MITM 分支是否已经回过 SOCKS 成功。回过了，透传路径不能再回一次。
        var socksSuccessSent = false
        if let mitm = mitmRuntime, mitm.shouldIntercept(host: mitmHost, port: port) {
            // **必须先回 SOCKS 成功**：hev 收到成功后才把客户端字节转给我们，
            // 否则下面的 MSG_PEEK 永远看不到 ClientHello（VM 里实测过：一直
            // 「未收到 ClientHello」，随后透传把 TLS 直连给上游）。
            _ = send(client, [0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0] as [UInt8], 10, 0)
            socksSuccessSent = true
            // 再读一眼 ClientHello 决定：只支持 h2、带 ECH、或根本不是 TLS
            // 的客户端必须原样透传。用 MSG_PEEK 读，不消费字节，所以透传时
            // 后续 relay 从第一个字节开始搬。
            let decision = mitm.decideInterception(clientFD: client, host: mitmHost, port: port)
            if case .passthrough(let reason) = decision {
                Diag.log("mitm", "\(name) 跳过 \(mitmHost):\(port)：\(reason)")
                // 不 return：落到下面的既有拨号路径。
            } else {
                // 此后的字节由拦截器消费，失败也不再回退透传。
                let policy = h?.policy
                let realIP = h?.realIP
                let net = directNetOptions
                let engineName = name
                let dial: @Sendable (String, UInt16, String?) async throws -> ProxyStream = {
                    upstreamHost, upstreamPort, override in
                    // 出口优先级：请求级规则覆盖 > 连接级策略。
                    // 规则写 DIRECT 就强制直连——这正是「URL 规则换出口」的用法。
                    let isDirect = override == "DIRECT"
                        || (override == nil && policy == Self.directPolicy)
                    if isDirect {
                        // DIRECT 必须用真实 IP：域名会走系统解析器，而它指向
                        // 我们自己的 DNS 代理，会再绕回 utun。
                        let dialHost = realIP ?? upstreamHost
                        return try await withCheckedThrowingContinuation { continuation in
                            DirectEgress.dial(host: dialHost, port: upstreamPort,
                                              queue: .global(), net: net) { result in
                                continuation.resume(with: result)
                            }
                        }
                    }
                    let effective = override ?? policy
                    guard let native = DialerRegistry.shared.dialer(for: effective) else {
                        throw DialerError.transport(
                            "MITM 上游没有原生实现（策略 \(effective ?? "nil")）")
                    }
                    return try await withCheckedThrowingContinuation { continuation in
                        native.connectTimed(host: upstreamHost, port: upstreamPort,
                                            queue: .global(), timing: { _ in }) { result in
                            continuation.resume(with: result)
                        }
                    }
                }
                let done = DispatchSemaphore(value: 0)
                Task { [mitmHost] in
                    let ok = await mitm.intercept(clientFD: client, host: mitmHost,
                                                  port: port, dialUpstream: dial)
                    if !ok {
                        Diag.log("mitm", "\(engineName) 接管失败 \(mitmHost):\(port)")
                    }
                    done.signal()
                }
                done.wait()
                return
            }
        }


        // DIRECT：在用户态终结后直接用绑定物理网卡的 socket 拨号。
        // 用包里的目的地址（host）而不是域名：域名要走系统解析器，
        // 而系统解析器指向我们自己的 DNS 代理，会再绕回 utun。
        if h?.policy == Self.directPolicy {
            // DIRECT 要拨真实地址：fake-IP 目标必须用反查出的真实 IP（假 IP 不可路由）。
            //
            // 但「没有 realIP」≠「假地址」：IPv4 直接写 IP、全部 IPv6 目标本来
            // 就没有经过 fake-IP，host 就是真实地址，直接用。之前一律要求
            // realIP，导致这些直连被回 05 01 静默丢弃（IPv6 DIRECT 全挂）。
            //
            // fake-IP 段以 `FakeIPPool.networkPrefix` 为准（该池是 DnsProxy 的
            // 唯一假 IP 段，当前不可配置；DnsProxy 自己在多处也用同一常量判断）。
            let directHost: String
            if let h, let real = h.realIP {
                directHost = real
            } else if host.hasPrefix(FakeIPPool.networkPrefix) {
                DiagLog("DIRECT 缺少真实 IP（假地址 \(host)）")
                _ = send(client, [0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0] as [UInt8], 10, 0)
                return
            } else {
                directHost = host
            }
            DiagLog("DIRECT → \(directHost):\(port)")
            let relayFD = dup(client)
            guard relayFD >= 0 else {
                DiagLog("dup 失败 fd=\(client) errno=\(errno)")
                return
            }
            let engineName = name
            let log: @Sendable (String) -> Void = { m in
                Diag.log("direct", "\(engineName) \(m)")
            }
            let reqID = RequestLog.shared.begin(
                host: target, port: port, rule: h?.rule,
                group: Self.groupName(fromRule: h?.rule),
                policy: Self.directPolicy, kind: "direct")
            // MITM 判定阶段可能已经回过 SOCKS 成功；闭包里只能捕获 let。
            let alreadySent = socksSuccessSent
            DirectEgress.dial(host: directHost, port: port, queue: connQueue,
                              net: directNetOptions) { result in
                switch result {
                case .success(let stream):
                    RequestLog.shared.finish(reqID, bytesIn: 0, bytesOut: 0, error: nil)
                    LatencyStore.shared.recordSuccess(h?.policy ?? "")
                    if !alreadySent {
                        _ = send(relayFD, [0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0] as [UInt8], 10, 0)
                    }
                    let relay = NativeRelay(fd: relayFD, stream: stream,
                                            queue: connQueue)
                    // **连接真正结束时**才补流量并标记完成。之前在这里就
                    // finish，等于每条连接刚建立就算「已完成」、流量永远 0，
                    // 界面上看不出连接是否真在传数据。
                    relay.onFinish = { down, up in
                        RequestLog.shared.finish(reqID, bytesIn: down,
                                                 bytesOut: up, error: nil)
                    }
                    relay.onTraffic = { down, up in
                        RequestLog.shared.updateTraffic(reqID, bytesIn: down,
                                                        bytesOut: up)
                    }
                    NativeRelay.retain(relay)
                    relay.start()
                case .failure(let e):
                    RequestLog.shared.finish(reqID, bytesIn: 0, bytesOut: 0,
                                             error: e.localizedDescription)
                    log("直连失败 \(directHost):\(port) \(e.localizedDescription)")
                    _ = send(relayFD, [0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0] as [UInt8], 10, 0)
                    close(relayFD)
                }
            }
            return
        }

        guard let native = DialerRegistry.shared.dialer(for: h?.policy) else {
            _ = send(client, [0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0] as [UInt8], 10, 0)
            DiagLog("没有原生上游（策略 \(h?.policy ?? "nil")）")
            return
        }
        // 日志要能直接答「为什么这条连接走了这个节点」：只打最终节点不够——
        // 同一节点可能来自 url-test 组的自动选择，也可能被某条规则直接指定，
        // 这两种情况的排查方向完全不同。规则原文一并打出来。
        let via = h?.rule.map { "（规则 \($0)）" } ?? ""
        DiagLog("连接 \(target):\(port) → 节点「\(h?.policy ?? "?")」\(via)")

        // 目标只有 IP、分类器也没给出域名时，SDP 查不到 resid（它的资源表
        // 按域名配置）。这里先回 SOCKS 成功，读首段数据嗅探 SNI / HTTP Host，
        // 用域名去查资源——这就是旧 L3 实现能连通、流式实现却失败的差别。
        var dialHost = target
        var sniffed = Data()
        var replied = socksSuccessSent
        if h?.domain == nil, Self.isIPLiteral(target), native is SDPDialer {
            _ = send(client, [0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0] as [UInt8], 10, 0)
            replied = true
            sniffed = Self.peekFirstBytes(fd: client, max: 1500, timeoutMs: 400)
            if let name = ProtocolSniffer.sniffHost(payload: sniffed, isTCP: true) {
                dialHost = name
                DiagLog("SNI/Host 嗅探「\(name)」→ 目标 \(target):\(port)")
            }
        }

        // 整条连接都在 Swift 里：没有 Go/mihomo 回退。
            // **必须在这里先 dup**：拨号是异步的，本函数返回时 defer 会关掉
            // client；等到回调里再 dup，拿到的是一个已经回收的 fd 号。
            // 成功回复也走这个副本，否则 hev 永远收不到 SOCKS 应答。
            let relayFD = dup(client)
            guard relayFD >= 0 else {
                DiagLog("dup 失败 fd=\(client) errno=\(errno)")
                return
            }
            let engineName = name
            let log: @Sendable (String) -> Void = { m in
                Diag.log("proxy", "\(engineName) \(m)")
            }
            let initialBytes = sniffed
            let alreadyReplied = replied
            // 请求记录：在这里落一条，把「目标 / 命中规则 / 最终节点」一次写全。
            // 与日志分开维护——日志是给人读的排查材料，这里是结构化数据，
            // 界面可以直接按字段展示，不需要再解析文本。
            let reqID = RequestLog.shared.begin(
                host: target, port: port,
                rule: h?.rule,
                group: Self.groupName(fromRule: h?.rule),
                policy: h?.policy,
                kind: "stream",
                localAddress: Self.localAddressText(client),
                remoteAddress: h?.realIP ?? dialHost,
                country: Self.countryText(for: h?.realIP ?? dialHost))

            native.connectTimed(host: dialHost, port: port, queue: connQueue,
                                timing: { ms in
                RequestLog.shared.markProxyReady(reqID, milliseconds: ms)
                Diag.log("timing", "\(target):\(port) 代理就绪=\(ms)ms")
            }) { result in
                switch result {
                case .success(let stream):
                    let connectMs = Int(Date().timeIntervalSince(requestStart) * 1000)
                    RequestLog.shared.markConnected(reqID, milliseconds: connectMs)
                    Diag.log("timing", "\(target):\(port) 节点=\(h?.policy ?? "?") connect=\(connectMs)ms")
                    if !alreadyReplied {
                        _ = send(relayFD, [0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0] as [UInt8], 10, 0)
                    }
                    let relay = NativeRelay(fd: relayFD, stream: stream,
                                            queue: connQueue)
                    relay.onFirstByte = {
                        let ms = Int(Date().timeIntervalSince(requestStart) * 1000)
                        RequestLog.shared.markFirstByte(reqID, milliseconds: ms)
                        Diag.log("timing", "\(target):\(port) 首字节=\(ms)ms")
                    }
                    // 连接结束时补流量并标记完成；存活期间周期性上报进度，
                    // 长连接（IMAP / WebSocket）也能实时看到占用。
                    relay.onFinish = { down, up in
                        RequestLog.shared.finish(reqID, bytesIn: down,
                                                 bytesOut: up, error: nil)
                    }
                    relay.onTraffic = { down, up in
                        RequestLog.shared.updateTraffic(reqID, bytesIn: down,
                                                        bytesOut: up)
                    }
                    NativeRelay.retain(relay)
                    relay.start()
                    if !initialBytes.isEmpty {
                        stream.send(initialBytes) { _ in }
                    }
                case .failure(let e):
                    RequestLog.shared.finish(reqID, bytesIn: 0, bytesOut: 0,
                                             error: e.localizedDescription)
                    LatencyStore.shared.recordFailure(h?.policy ?? "")
                    log("原生拨号失败 \(target):\(port) \(e.localizedDescription)")
                    _ = send(relayFD, [0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0] as [UInt8], 10, 0)
                    close(relayFD)
                }
            }
            return
    }
}

private extension StreamProxyEngine {
    static func isIPLiteral(_ s: String) -> Bool {
        var addr = in_addr()
        return s.withCString { inet_pton(AF_INET, $0, &addr) == 1 }
    }

    /// 非阻塞读首段数据，最多等 timeoutMs，够解析 ClientHello 就行。
    static func peekFirstBytes(fd: Int32, max: Int, timeoutMs: Int) -> Data {
        var out = Data()
        var buf = [UInt8](repeating: 0, count: max)
        let deadline = Date().addingTimeInterval(Double(timeoutMs) / 1000)
        while out.count < max, Date() < deadline {
            let n = recv(fd, &buf, max - out.count, MSG_DONTWAIT)
            if n > 0 {
                out.append(contentsOf: buf[0..<n])
                // 收到完整 ClientHello 就够了；继续等只会拖慢首包
                if out.count >= 5, let need = clientHelloLength(out), out.count >= need { break }
            } else if n == 0 {
                break
            } else if errno != EAGAIN && errno != EWOULDBLOCK {
                break
            } else {
                usleep(20_000)
            }
        }
        return out
    }

    /// TLS 记录头的长度（含 5 字节头），不是握手则返回 nil。
    static func clientHelloLength(_ d: Data) -> Int? {
        guard d.count >= 5, d[0] == 0x16 else { return nil }
        let n = Int(d[3]) << 8 | Int(d[4])
        return 5 + n
    }
}

/// 让 Diag.log 在这类里可用
private extension StreamProxyEngine {
    func log(_ s: String) { Diag.log("proxy", s) }
}
