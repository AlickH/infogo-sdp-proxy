import Foundation
import FlameShared
import Network

/// 把非 Sendable 的出站处理闭包装进 @unchecked Sendable 盒子，
/// 供 ICMP 中继等跨队列 @Sendable 回调捕获（闭包本身只调用一次回包写回）。
private final class ICMPRelayOutboundBox: @unchecked Sendable {
    let handler: ((Data) -> Void)?
    init(_ handler: ((Data) -> Void)?) { self.handler = handler }
}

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

    /// 直连出口在「最近请求」里的显示名。
    ///
    /// `directPolicy` 是内部键（LatencyStore、拨号器注册都用它），不能直接
    /// 当展示文本；请求记录是给用户看的，写进去的必须是 `DIRECT`。
    static let directDisplayName = "DIRECT"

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
    var upstreamFingerprints: [String: String] = [:]
    let handleLock = NSLock()
    /// 跨批次探测登记（`handleLock` 保护）：策略名 → 在飞探测代次与合并等待者。
    /// 多批次（定时/手动/复测）同测一个节点时只保留先行者，后来者挂等待者收尾，旧结果不覆盖新结果。
    private var probeGenerations: [String: UInt64] = [:]
    private var probeWaiters: [String: [() -> Void]] = [:]
    private var probeGenerationCounter: UInt64 = 0
    /// UDP 会话表：键是数值化的策略 id + 5-tuple（EI 会话不含目标）。
    var udpFlows: [UDPFlowKey: UDPFlow] = [:]
    let udpLock = NSLock()
    /// ICMP 多路复用 transport（按 policy 懒创建，仅 TrustTunnel 提供）。
    var icmpTransports: [String: TrustTunnelICMPTransport] = [:]
    let icmpLock = NSLock()
    var activeConnections = 0
    /// 因并发上限被拒绝的连接数（自进程启动起累计，metric 用）。
    var rejectedConnections = 0
    /// 因并发上限驱逐最空闲代理连接的次数（metric 用）。
    var evictedTcpConnections = 0
    /// 超限日志限频：连接风暴时不能每条拒绝都写一次盘。
    var lastOverloadLog = Date.distantPast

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
    #if os(macOS)
    static let maxConcurrentStreams = 1024
    #else
    static let maxConcurrentStreams = 256
    #endif

    /// 同时活跃的 UDP 5-tuple 会话上限。
    ///
    /// 每个 UDP 流在上游侧可能是一整条 QUIC 会话（HY2 每个 flow 一条
    /// `Hysteria2SwiftUDPSession`：socket + 定时器 + 发送队列），比 TCP 流
    /// 贵得多。不设限时一个 UDP 扫描/视频客户端就能把 fd 和内存吃光。
    /// 只拦**新流**，已有流不受影响；被拦的包回 ICMP unreachable，让发送方
    /// 立刻失败而不是等自己的超时。
    #if os(macOS)
    static let maxUDPFlows = 1024
    #else
    static let maxUDPFlows = 256
    #endif
    /// 异步建流中的 UDP 会话表（受 `udpLock` 保护，key 与 `udpFlows` 相同）。
    var pendingUDP: [UDPFlowKey: PendingUDPFlow] = [:]
    var droppedPendingUDPPackets = 0
    var rejectedUDPFlows = 0
    var lastUDPOverloadLog = Date.distantPast
    /// UDP 转发累计字节数（受 `udpLock` 保护，并入整机流量统计）。
    var udpBytesUp: UInt64 = 0
    var udpBytesDown: UInt64 = 0
    var udpPacketsUp: UInt64 = 0
    var udpPacketsDown: UInt64 = 0

    func udpTrafficBytes() -> (up: UInt64, down: UInt64) {
        udpLock.lock(); defer { udpLock.unlock() }
        return (udpBytesUp, udpBytesDown)
    }

    /// UDP 分级空闲超时配置（可通过 ne-config `udpTimeouts` 覆盖）。
    var udpTimeoutsLocked = UDPTimeoutConfig()
    var udpTimeouts: UDPTimeoutConfig {
        udpLock.lock(); defer { udpLock.unlock() }
        return udpTimeoutsLocked
    }
    func setUDPTimeouts(_ config: UDPTimeoutConfig) {
        udpLock.lock()
        udpTimeoutsLocked = config
        udpLock.unlock()
    }

    /// 供 EI UDP 回包时为未知域名分配 fake-IP（由 PacketDispatcher / MergedProvider 注入）。
    private var _fakeIPAllocator: (@Sendable (String) -> [UInt8]?)?
    func setFakeIPAllocator(_ allocator: (@Sendable (String) -> [UInt8]?)?) {
        lock.lock(); _fakeIPAllocator = allocator; lock.unlock()
    }
    func snapshotFakeIPAllocator() -> (@Sendable (String) -> [UInt8]?)? {
        lock.lock(); defer { lock.unlock() }
        return _fakeIPAllocator
    }

    var udpSweep: DispatchSourceTimer?
    static let udpTransportQueue = DispatchQueue(
        label: "com.alick.flame.udp.transport", qos: .utility)
    /// 并发建流队列：各协议 `udpTransport` 可能阻塞等待握手，不能占用串行的 `udpTransportQueue`。
    static let udpSetupQueue = DispatchQueue(
        label: "com.alick.flame.udp.setup", qos: .utility, attributes: .concurrent)
    var outbound: ((Data) -> Void)?
    var outboundBatch: (([Data]) -> Void)?
    let lock = NSLock()
    var _stopped = false
    var stopped: Bool {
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
    struct Hint {
        let domain: String?
        let policy: String?
        /// 命中的规则原文（如 `RULE-SET,tld-not-cn,PROXY`）。
        /// 只用于日志：排查「为什么这条连接走了这个节点」时，光知道最终节点
        /// 不够——同一节点可能来自 url-test 组，也可能被某条规则直接指定。
        let rule: String?
        /// 假 IP 对应的真实目的 IP。DIRECT 用它拨号，请求记录用它算地区/ASN。
        let realIP: String?
        /// 原始源地址（`ip:port`）。TUN + lwip 把流量重注入成本机回环连接后，
        /// 引擎侧只能看到回环端口；真正的发起方端口留在这里，供请求记录使用。
        let source: String?
        /// 写入时间。SOCKS 交接通常发生在几百毫秒内；按时间淘汰，
        /// 避免高并发时把刚写入的 hint 挤掉。
        let at: Date
    }
    /// `domainHints` 的键：目标地址（数值）+ 端口。
    ///
    /// SOCKS 交接点只拿到目标地址与端口，还原不出源端口，所以这里不复用
    /// `RuleHitStore.ConnKey` 的完整五元组。IPv4 用 `UInt32`、IPv6 用
    /// `IPv6Addr`，键构造不产生字符串或数组。
    enum HintKey: Hashable {
        case ipv4(host: UInt32, port: UInt16)
        case ipv6(host: IPv6Addr, port: UInt16)

        /// 字符串入口只在建流期使用：SOCKS5 请求里的目标地址（hev 交接）
        /// 或 lwip-direct 的 accept 参数。域名形态的目标不会命中这张表，
        /// 与改造前的字符串键行为一致。
        init?(host: String, port: UInt16) {
            if host.contains(":") {
                guard let addr = IPv6Addr.parseIP(host) else { return nil }
                self = .ipv6(host: addr, port: port)
            } else {
                guard let addr = IPPrefix.parseIP(host) else { return nil }
                self = .ipv4(host: addr, port: port)
            }
        }
    }

    var domainHints: [HintKey: Hint] = [:]
    let hintLock = NSLock()

    func noteHint(key: HintKey,
                  domain: String?, policy: String?, rule: String?,
                  realIP: String?, source: String? = nil) {
        guard domain != nil || policy != nil else { return }
        hintLock.lock(); defer { hintLock.unlock() }
        // **合并而不是覆盖**：同一连接的建连首包可能进来不止一次（SYN 重传、
        // PROCESS 挂起回放），但只有拿到规则的那一次带 rule。整体覆盖会让
        // 后续包的 rule=nil 把已有值冲掉，连接层查到 hint 却永远拿不到规则。
        let prev = domainHints[key]
        let hint = Hint(domain: domain ?? prev?.domain,
                        policy: policy ?? prev?.policy,
                        rule: rule ?? prev?.rule,
                        realIP: realIP ?? prev?.realIP,
                        source: source ?? prev?.source,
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

    /// P3 lwip-direct 专用 5-tuple hint 表（精确匹配 srcIP:srcPort|dstIP:dstPort，避免同 dst:port 并发竞争）。
    var fiveTupleHints: [String: Hint] = [:]

    func hint(host: String, port: UInt16) -> Hint? {
        guard let key = HintKey(host: host, port: port) else { return nil }
        hintLock.lock(); defer { hintLock.unlock() }
        return domainHints[key]
    }

    func noteFiveTupleHint(srcIP: String, srcPort: UInt16, dstIP: String, dstPort: UInt16,
                           domain: String?, policy: String?, rule: String?, realIP: String?) {
        guard domain != nil || policy != nil else { return }
        hintLock.lock(); defer { hintLock.unlock() }
        let key = "\(srcIP):\(srcPort)|\(dstIP):\(dstPort)"
        let prev = fiveTupleHints[key]
        fiveTupleHints[key] = Hint(
            domain: domain ?? prev?.domain,
            policy: policy ?? prev?.policy,
            rule: rule ?? prev?.rule,
            realIP: realIP ?? prev?.realIP,
            source: "\(srcIP):\(srcPort)",
            at: Date()
        )
        if fiveTupleHints.count > 4096 {
            let cutoff = Date().addingTimeInterval(-30)
            fiveTupleHints = fiveTupleHints.filter { $0.value.at >= cutoff }
            if fiveTupleHints.count > 4096 {
                let overflow = fiveTupleHints.count - 2048
                for (k, _) in fiveTupleHints.sorted(by: { $0.value.at < $1.value.at }).prefix(overflow) {
                    fiveTupleHints.removeValue(forKey: k)
                }
            }
        }
    }

    func takeFiveTupleHint(srcIP: String, srcPort: UInt16, dstIP: String, dstPort: UInt16) -> Hint? {
        let fallbackKey = HintKey(host: dstIP, port: dstPort)
        hintLock.lock(); defer { hintLock.unlock() }
        let key = "\(srcIP):\(srcPort)|\(dstIP):\(dstPort)"
        if let exact = fiveTupleHints.removeValue(forKey: key) {
            return exact
        }
        return fallbackKey.flatMap { domainHints[$0] }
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
    ///
    /// 读写都走 `mitmRuntimeLock`：热更新在配置线程写入、hev/lwIP 数据面
    /// 在连接线程读取，无锁直读会读到一半替换的引用。数据面用
    /// `mitmRuntimeSnapshot()` 一次取定，快照之后不受热更新影响。
    private let mitmRuntimeLock = NSLock()
    private var _mitmRuntime: MITMRuntime?
    var mitmRuntime: MITMRuntime? {
        get {
            mitmRuntimeLock.lock(); defer { mitmRuntimeLock.unlock() }
            return _mitmRuntime
        }
        set {
            mitmRuntimeLock.lock(); defer { mitmRuntimeLock.unlock() }
            _mitmRuntime = newValue
        }
    }

    func mitmRuntimeSnapshot() -> MITMRuntime? {
        mitmRuntimeLock.lock(); defer { mitmRuntimeLock.unlock() }
        return _mitmRuntime
    }

    /// 注入 MITM 运行时。传 nil 关闭。
    func setMITMRuntime(_ runtime: MITMRuntime?) {
        mitmRuntimeLock.lock(); defer { mitmRuntimeLock.unlock() }
        _mitmRuntime = runtime
    }

    /// Smart 策略组透明故障转移解析器：当某个候选节点建连失败或慢握手时，
    /// 返回同组内下一个综合评分最优的健康流式节点名。
    private var _smartFailoverResolver: (@Sendable (String, String?, UInt32?, Set<String>) -> String?)?

    func setSmartFailoverResolver(
        _ resolver: (@Sendable (String, String?, UInt32?, Set<String>) -> String?)?
    ) {
        lock.lock(); defer { lock.unlock() }
        _smartFailoverResolver = resolver
    }

    func nextSmartFailover(group: String, domain: String?, realIP: UInt32?,
                           excluding: Set<String>) -> String? {
        snapshotSmartFailoverResolver()?(group, domain, realIP, excluding)
    }

    func snapshotSmartFailoverResolver()
        -> (@Sendable (String, String?, UInt32?, Set<String>) -> String?)? {
        lock.lock(); defer { lock.unlock() }
        return _smartFailoverResolver
    }

    var hevFD: Int32 = -1
    var bridgeFD: Int32 = -1
    var socksListenFD: Int32 = -1
    var bridgeSource: DispatchSourceRead?
    var socksPort: UInt16 = 0
    /// hev 内部 SOCKS5 的随机凭据：监听仍在 127.0.0.1，但本机其它进程
    /// 不能直接拿它当免费代理。
    var socksUser = ""
    var socksPass = ""
    /// 用户态 TCP 栈模式：现已统一使用纯 Swift 用户态协议栈（`SwiftTCPStack`）。
    enum TCPStackMode: String { case hev = "hev"; case lwipDirect = "swift" }
    private static let tcpStackInitLock = NSLock()
    nonisolated(unsafe) private static var processTCPStack: TCPStackMode?
    private(set) var tcpStack: TCPStackMode = .lwipDirect

    func setTCPStack(_ mode: String?) {
        hevLock.lock(); defer { hevLock.unlock() }
        guard !hevStarting, !running else { return }
        tcpStack = .lwipDirect
    }

    private let runningLock = NSLock()
    private var _running = false
    /// 引擎是否在运行。桥接队列回调与 stop() 并发读写，必须走锁。
    var running: Bool {
        get {
            runningLock.lock(); defer { runningLock.unlock() }
            return _running
        }
        set {
            runningLock.lock()
            _running = newValue
            runningLock.unlock()
        }
    }
    /// 当前持有的用户态 TCP 栈 owner token（hevLock 保护）；仅当前 owner 可停桥。
    var lwipBridgeToken: LwIPDirectBridge.OwnerToken?
    /// hev / lwip-direct 是否已经启动过（懒启动的一次性标记）
    var hevStarting = false
    let hevLock = NSLock()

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
    static func fingerprint(type: String, config: [String: String],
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
        // 只清理本引擎管理的流式上游，不能遍历 DialerRegistry.policies()
        // 误删 MergedProvider 注册的四层隧道自定义拨号器（WG/Tailnet/EasyTier 等）。
        let existing = handleLock.withLock { Array(upstreamFingerprints.keys) }
        for policy in existing where !wanted.contains(policy) {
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
        // 重建 outboundTargets，清除已移除节点的历史代理地址
        var refreshedTargets: [String] = []
        var seenTargets = Set<String>()
        for node in nodes {
            if let server = node.config["server"], !server.isEmpty {
                let port = node.config["port"] ?? ""
                let target = port.isEmpty ? server : "\(server):\(port)"
                if seenTargets.insert(target).inserted { refreshedTargets.append(target) }
            }
            if let kcptun = node.config["kcptun-server"], !kcptun.isEmpty,
               seenTargets.insert(kcptun).inserted {
                refreshedTargets.append(kcptun)
            }
        }
        outboundTargets = refreshedTargets
        return changed
    }

    /// 关闭并移除一个上游。
    func removeUpstream(_ policy: String) {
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

    /// 同步最终下发给 utun 的实际 MTU（如 WireGuard/Tailscale 将 utun 封顶至 1280 时），
    /// 避免 hev/lwIP 仍按 4064 通告 MSS，导致局域网旁路由设备（en0 MTU 1500）出现 Path MTU 黑洞。
    func syncTunnelMTU(_ tunnelMTU: Int) {
        guard tunnelMTU >= 576 else { return }
        hevLock.lock()
        if !hevStarting && !running {
            mtu = min(mtu, tunnelMTU)
        }
        hevLock.unlock()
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
        hevLock.lock()
        let wasHevStarted = hevStarting && tcpStack == .hev
        let wasLwIPDirect = tcpStack == .lwipDirect
        let bridgeToken = lwipBridgeToken
        lwipBridgeToken = nil
        running = false
        let listenFD = socksListenFD
        socksListenFD = -1
        let src = bridgeSource
        bridgeSource = nil
        let orphanBridgeFD = (src == nil) ? bridgeFD : -1
        bridgeFD = -1
        let orphanHevFD = wasHevStarted ? -1 : hevFD
        if !wasHevStarted { hevFD = -1 }
        hevLock.unlock()

        // 热更新排空结束的旧实例若已被新实例取代，其 token 已被新 generation 顶掉：
        // 此时只能收尾本实例的本地状态，不得再改动全局注册表（新实例的拨号器与
        // 四层隧道自定义拨号器都注册在同一张表里，按策略名全清会误杀新实例）。
        let bridgeSuperseded = bridgeToken.map {
            !LwIPDirectBridge.shared.isCurrent($0)
        } ?? false

        if let bridgeToken, wasLwIPDirect || wasHevStarted {
            LwIPDirectBridge.shared.stop(bridgeToken)
        }
        if listenFD >= 0 {
            shutdown(listenFD, SHUT_RDWR)
            close(listenFD)
        }
        src?.cancel()
        if orphanBridgeFD >= 0 { close(orphanBridgeFD) }
        if orphanHevFD >= 0 { close(orphanHevFD) }
        handleLock.lock()
        let ownPolicies = Array(upstreamFingerprints.keys)
        upstreamFingerprints.removeAll()
        handleLock.unlock()
        if !bridgeSuperseded {
            for policy in ownPolicies {
                DialerRegistry.shared.unregister(policy: policy)
            }
        }
        udpSweep?.cancel()
        udpSweep = nil
        udpLock.lock()
        let flows = Array(udpFlows.values)
        udpFlows.removeAll()
        pendingUDP.removeAll()
        udpLock.unlock()
        for flow in flows { flow.close() }
        icmpLock.lock()
        let icmpFlows = Array(icmpTransports.values)
        icmpTransports.removeAll()
        icmpLock.unlock()
        for transport in icmpFlows { transport.close() }
        Diag.log("proxy", "\(name) stopped")
    }

    /// 带规则来源的投递。内部承载多个上游，日志里要说明最终选了哪个、
    /// 依据哪条规则选的。
    func deliver(_ packet: Data, domain: String?, policy: String?) {
        deliver(packet, domain: domain, policy: policy, rule: nil, realIP: nil)
    }

    func deliver(_ packet: Data, domain: String?, policy: String?,
                 rule: String?, realIP: String?) {
        // ICMP：仅当目标策略的拨号器提供 _icmp 多路复用（TrustTunnel）时接管；
        // 四层隧道拨号器经用户态协议栈做 Echo 中继；其余保持既有行为
        // （透传型引擎在各自 deliver 内处理 ICMP）。
        if Self.isICMPPacket(packet), let policy, policy != Self.directPolicy,
           let ttDialer = DialerRegistry.shared.dialer(for: policy) as? TrustTunnelDialer {
            deliverICMP(packet, dialer: ttDialer, policy: policy)
            return
        }
        if Self.isICMPPacket(packet), let policy, policy != Self.directPolicy,
           let tunnelDialer = DialerRegistry.shared.dialer(for: policy) as? TunnelStreamDialer {
            let outboundBox = ICMPRelayOutboundBox(self.outbound)
            tunnelDialer.relayICMPEcho(packet) { replyPacket in
                if let replyPacket {
                    outboundBox.handler?(replyPacket)
                }
            }
            return
        }
        // 有 UDP 能力的上游（HY2 / Trojan 等）按 5-tuple 直接处理，不经过 hev。
        // DIRECT 也要走这条：它的 UDP 出口同样是绑定物理网卡的 socket。
        if let policy, let udp = UDPPacket.parse(packet),
           policy == Self.directPolicy || DialerRegistry.shared.dialer(for: policy) != nil {
            deliverUDP(packet, udp, domain: domain, policy: policy, rule: rule, realIP: realIP)
            return
        }
        // 未被 deliverUDP 接管的 UDP 包（如策略不可用或异常/分片 UDP）绝不能喂给 hev：
        // hev 只负责 TCP，收到 UDP 会向内部 SOCKS5 反复发起 UDP ASSOCIATE 0.0.0.0:0。
        if Self.isUDPPacket(packet) { return }
        if !running { ensureHevStarted() }
        guard running else { return }
        // 仅在 TCP SYN（建连首包）或非 TCP 包时更新 domainHints，避免每个稳态 ACK/数据包
        // 都抢 hintLock + 构造 "ip:port" 字符串 + 分配 Date()。
        if Self.needsHintUpdate(packet) {
            noteHint(packet: packet, domain: domain, policy: policy,
                     rule: rule, realIP: realIP)
        }
        if tcpStack == .lwipDirect {
            LwIPDirectBridge.shared.input(packet)
            return
        }
        guard bridgeFD >= 0 else { return }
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

    /// 解析 IPv6 传输层协议号与偏移：跳过逐跳（0）、路由（43）、目的选项（60）扩展头，
    /// 口径与 SwiftTCPStack 的入站解析保持一致。
    private static func ipv6Transport(of packet: Data) -> (proto: UInt8, offset: Int, totalLen: Int)? {
        packet.withUnsafeBytes { raw -> (proto: UInt8, offset: Int, totalLen: Int)? in
            guard raw.count >= 40, (raw[0] >> 4) == 6 else { return nil }
            let totalLen = 40 + (Int(raw[4]) << 8) + Int(raw[5])
            guard totalLen <= raw.count else { return nil }
            var next = raw[6]
            var off = 40
            var hops = 0
            while next == 0 || next == 43 || next == 60 {
                guard hops < 4, off + 2 <= totalLen else { return nil }
                let extNext = raw[off]
                let extLen = (Int(raw[off + 1]) + 1) * 8
                guard off + extLen <= totalLen else { return nil }
                next = extNext
                off += extLen
                hops += 1
            }
            return (next, off, totalLen)
        }
    }

    /// 判断裸 IP 包是否为 UDP（IPv4 proto=17 或 IPv6 最终 nextHdr=17，含扩展头）。
    static func isUDPPacket(_ packet: Data) -> Bool {
        guard let first = packet.first else { return false }
        let version = first >> 4
        if version == 4 {
            return packet.count >= 20 && packet[packet.startIndex + 9] == 17
        } else if version == 6 {
            guard let transport = Self.ipv6Transport(of: packet) else { return false }
            return transport.proto == 17
        }
        return false
    }

    /// TCP 稳态数据包/ACK 不需要重复刷新 domainHints（SOCKS5 交接只在 SYN 建连后查一次）。
    /// SYN（flags & 0x02 != 0）或非 TCP 包返回 true。
    static func needsHintUpdate(_ packet: Data) -> Bool {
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
            guard let transport = Self.ipv6Transport(of: packet) else { return true }
            guard transport.proto == 6, transport.offset + 14 <= transport.totalLen else { return true }
            let flags = packet[packet.startIndex + transport.offset + 13]
            return (flags & 0x02) != 0
        }
        return true
    }

    /// 客户端侧地址文本（ip:port），查不到时返回 nil。
    ///
    /// 取 `getpeername` 而不是 `getsockname`：本地代理收到的连接，本地端是
    /// 监听端口（属于扩展自己），对端才是发起连接的那个 App 的临时端口。
    /// 请求记录要靠这个端口去映射发起进程。
    static func localAddressText(_ fd: Int32) -> String? {
        var addr = sockaddr_in()
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        let ok = withUnsafeMutablePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                getpeername(fd, $0, &len)
            }
        }
        guard ok == 0 else { return nil }
        let ip = String(cString: inet_ntoa(addr.sin_addr))
        return "\(ip):\(UInt16(bigEndian: addr.sin_port))"
    }

    /// 远端 IP 的国家代码，用于界面展示。只对 IPv4 有效（GeoIP 表是 IPv4 的）。
    ///
    /// 用展示口径：任播段在库里只有 `registered_country`，严格口径会查不到。
    static func countryText(for host: String) -> String? {
        guard let ip = IPPrefix.parseIP(host) else { return nil }
        return GeoIPStore.shared.displayCountry(of: ip)
    }

    /// 从 IP 包的目的地址与端口登记域名提示
    func noteHint(packet: Data, domain: String?, policy: String?,
                          rule: String?, realIP: String?) {
        let key: HintKey
        let srcHost: String
        let srcPort: UInt16
        let dstPort: UInt16
        let ipProto: UInt8
        var dstHost: String?
        if (packet.first ?? 0) >> 4 == 6 {
            guard let hdr = IPv6Prefix.parseHeader(packet),
                  let transport = Self.ipv6Transport(of: packet),
                  (transport.proto == 6 || transport.proto == 17),
                  transport.offset + 4 <= transport.totalLen else { return }
            let portBase = packet.startIndex + transport.offset
            let sp = (UInt16(packet[portBase]) << 8) | UInt16(packet[portBase + 1])
            let dp = (UInt16(packet[portBase + 2]) << 8) | UInt16(packet[portBase + 3])
            key = .ipv6(host: hdr.dst, port: dp)
            srcHost = IPv6Addr.string(hdr.src)
            srcPort = sp
            dstPort = dp
            ipProto = transport.proto
            if tcpStack == .lwipDirect {
                dstHost = IPv6Addr.string(hdr.dst)
            }
        } else {
            guard let hdr = IPPrefix.parseHeader(packet),
                  let sp = hdr.srcPort, let dp = hdr.dstPort else { return }
            key = .ipv4(host: hdr.dst, port: dp)
            srcHost = IPPrefix.string(hdr.src)
            srcPort = sp
            dstPort = dp
            ipProto = hdr.proto
            if tcpStack == .lwipDirect {
                dstHost = IPPrefix.string(hdr.dst)
            }
        }
        if srcPort > 0 {
            RequestLog.pushSourcePort(srcPort, proto: ipProto)
        }
        noteHint(key: key, domain: domain, policy: policy, rule: rule, realIP: realIP,
                 source: "\(srcHost):\(srcPort)")
        if tcpStack == .lwipDirect, let dstHost {
            noteFiveTupleHint(srcIP: srcHost, srcPort: srcPort, dstIP: dstHost, dstPort: dstPort,
                              domain: domain, policy: policy, rule: rule, realIP: realIP)
        }
    }

    func onOutbound(_ handler: @escaping (Data) -> Void) {
        outbound = handler
    }

    func onOutboundBatch(_ handler: @escaping ([Data]) -> Void) {
        outboundBatch = handler
    }

    func handleMessage(_ message: Data, completion: @escaping (Data?) -> Void) {
        completion(registeredPolicies.isEmpty ? nil : Data("ok".utf8))
    }

    func health() -> Bool? { !registeredPolicies.isEmpty }

    /// 网络切换或休眠唤醒复位：取消所有中继（含代理与直连）与 UDP 流，并清空各拨号器及 H2 连接池。
    @discardableResult
    func resetForNetworkChange() -> (tcpCancelled: Int, udpClosed: Int) {
        let tcpNative = NativeRelay.cancelAllRelays()
        let tcpLocal = ProxyStreamRelay.cancelAllRelays()
        let udpClosed = closeAllUDPFlows()
        DialerRegistry.shared.resetAllPooledConnections()
        TransportLayer.closeAllGRPCPools()
        Task { await H2UpstreamPool.shared.closeAll() }
        return (tcpNative + tcpLocal, udpClosed)
    }

    /// 延迟探测：遍历所有已注册上游，各测一次拨号耗时。
    ///
    /// 结果写进 LatencyStore，键是**策略名**（不是引擎名）——一个引擎承载
    /// 多个上游，按引擎名记会把所有节点混成一个数字。
    /// 永不参与测速的协议类型（与组引用无关）。
    static let probeExcludedTypes: Set<String> = ["sdp"]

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

        // 过滤：排除专用隧道（SDP / 隧道四层拨号器），避免手动测速或自动探测
        // 对 L3 隧道发起公网 HTTP 探测（既无意义，也会触发 WG 懒初始化 netstack）。
        func wanted(_ policy: String) -> Bool {
            if Self.probeExcludedTypes.contains(DialerRegistry.shared.type(of: policy)) {
                return false
            }
            if DialerRegistry.shared.dialer(for: policy) is TunnelStreamDialer {
                return false
            }
            guard let members = autoGroupMembers else { return true }
            return members.contains(policy)
        }
        let nativePolicies = allPolicies.filter(wanted)
        probeNodes(nativePolicies, completion: completion)
    }

    func probeSingle(policy: String, completion: (() -> Void)? = nil) {
        guard !Self.probeExcludedTypes.contains(DialerRegistry.shared.type(of: policy)),
              !(DialerRegistry.shared.dialer(for: policy) is TunnelStreamDialer) else {
            completion?()
            return
        }
        probeNodes([policy], completion: completion)
    }

    /// 回调驱动并发探测（最多 8 个 in-flight，零信号量线程阻塞），按节点名去重。
    func probeNodes(_ policies: [String], completion: (() -> Void)? = nil) {
        var seen = Set<String>()
        var unique: [String] = []
        for p in policies where !p.isEmpty {
            // 统一排除：周期组探测等旁路入口直接调本函数，四层隧道节点
            // 对公网探测目标必然超时，不能参与流式节点失败计数。
            if DialerRegistry.shared.dialer(for: p) is TunnelStreamDialer {
                continue
            }
            if seen.insert(p).inserted { unique.append(p) }
        }
        guard !unique.isEmpty else {
            completion?()
            return
        }

        let (defaultTarget, defaultTimeout, targetsSnap, timeoutsSnap, expectedSnap) = handleLock.withLock {
            (defaultProbeTarget, defaultProbeTimeout, probeTargets, probeTimeouts, probeExpectedStatus)
        }

        final class ProbeBatch: @unchecked Sendable {
            let lock = NSLock()
            let policies: [String]
            let defaultTarget: DialerRegistry.ProbeTarget
            let defaultTimeout: TimeInterval
            let targetsSnap: [String: DialerRegistry.ProbeTarget]
            let timeoutsSnap: [String: TimeInterval]
            let expectedSnap: [String: String]
            let completion: (() -> Void)?
            weak var owner: StreamProxyEngine?
            var nextIndex = 0
            var inFlight = 0
            var completionFired = false
            let maxInFlight = 8

            init(policies: [String],
                 defaultTarget: DialerRegistry.ProbeTarget,
                 defaultTimeout: TimeInterval,
                 targetsSnap: [String: DialerRegistry.ProbeTarget],
                 timeoutsSnap: [String: TimeInterval],
                 expectedSnap: [String: String],
                 completion: (() -> Void)?) {
                self.policies = policies
                self.defaultTarget = defaultTarget
                self.defaultTimeout = defaultTimeout
                self.targetsSnap = targetsSnap
                self.timeoutsSnap = timeoutsSnap
                self.expectedSnap = expectedSnap
                self.completion = completion
            }

            func start() {
                lock.lock()
                while inFlight < maxInFlight && nextIndex < policies.count {
                    let policy = policies[nextIndex]
                    nextIndex += 1
                    inFlight += 1
                    lock.unlock()
                    launch(policy)
                    lock.lock()
                }
                let done = (inFlight == 0 && nextIndex >= policies.count)
                lock.unlock()
                if done { fireCompletion() }
            }

            private func fireCompletion() {
                lock.lock()
                if completionFired { lock.unlock(); return }
                completionFired = true
                lock.unlock()
                completion?()
            }

            private func launch(_ policy: String) {
                // 跨批合并：同节点已有在飞探测时挂等待者，不重复拨号；其结果即本批结果。
                let token: UInt64
                if let owner {
                    owner.handleLock.lock()
                    if owner.probeGenerations[policy] != nil {
                        owner.probeWaiters[policy, default: []].append { self.onOneFinished() }
                        owner.handleLock.unlock()
                        return
                    }
                    owner.probeGenerationCounter &+= 1
                    token = owner.probeGenerationCounter
                    owner.probeGenerations[policy] = token
                    owner.handleLock.unlock()
                } else {
                    token = 0
                }
                let t = targetsSnap[policy] ?? defaultTarget
                let to = timeoutsSnap[policy] ?? defaultTimeout
                let expected = expectedSnap[policy] ?? ""
                let started = DialerRegistry.shared.probe(
                    policy: policy, target: t,
                    timeout: to,
                    expectedStatus: expected
                ) { ms in
                    self.finishProbe(policy: policy, token: token, ms: ms)
                }
                if !started {
                    finishProbe(policy: policy, token: token, ms: nil, report: false)
                }
            }

            private func finishProbe(policy: String, token: UInt64, ms: Double?, report: Bool = true) {
                var waiters: [() -> Void] = []
                var isCurrent = owner == nil
                if let owner {
                    owner.handleLock.lock()
                    if owner.probeGenerations[policy] == token {
                        owner.probeGenerations.removeValue(forKey: policy)
                        waiters = owner.probeWaiters.removeValue(forKey: policy) ?? []
                        isCurrent = true
                    }
                    owner.handleLock.unlock()
                }
                if report, isCurrent {
                    LatencyStore.shared.reportStreamProbe(policy: policy,
                                                          rtt: ms.map { $0 / 1000.0 })
                }
                onOneFinished()
                // 本批结果已写入 LatencyStore 后再收尾合并批次，其完成快照才能读到该值。
                waiters.forEach { $0() }
            }

            private func onOneFinished() {
                var nextPolicy: String?
                var allDone = false
                lock.lock()
                inFlight -= 1
                if nextIndex < policies.count {
                    nextPolicy = policies[nextIndex]
                    nextIndex += 1
                    inFlight += 1
                } else if inFlight == 0 {
                    allDone = true
                }
                lock.unlock()
                if let nextPolicy {
                    launch(nextPolicy)
                } else if allDone {
                    fireCompletion()
                }
            }
        }

        let batch = ProbeBatch(
            policies: unique,
            defaultTarget: defaultTarget,
            defaultTimeout: defaultTimeout,
            targetsSnap: targetsSnap,
            timeoutsSnap: timeoutsSnap,
            expectedSnap: expectedSnap,
            completion: completion
        )
        batch.owner = self
        batch.start()
    }

    /// 延迟快照（策略名 → 毫秒；-1 表示最近一次测速超时），供 App 的「测速」面板读取。
    func latencyJSON() -> String {
        let ms = LatencyStore.shared.displaySnapshot()
        guard let data = try? JSONSerialization.data(withJSONObject: ms) else { return "{}" }
        return String(data: data, encoding: .utf8) ?? "{}"
    }

    /// 探测目标：优先用配置里的 test-host / proxy-test-url，否则用公网 anycast。
    /// 流式代理是「按 host:port 建连」，可以直接访问公网目标。
    func probeTarget() -> DialerRegistry.ProbeTarget {
        handleLock.lock(); defer { handleLock.unlock() }
        for policy in registeredPolicies {
            if let h = probeTargets[policy] { return h }
        }
        return defaultProbeTarget
    }

    /// 默认探测目标与超时（来自 Surge `[General]` `proxy-test-url` / `proxy-test-udp` / `test-timeout`）。
    var defaultProbeTarget: DialerRegistry.ProbeTarget = DialerRegistry.ProbeTarget.defaultTarget
    var defaultUDPProbeTarget: (hostname: String, serverIP: String) = ("google.com", "1.1.1.1")
    var defaultProbeTimeout: TimeInterval = 5
    /// 每个上游自己的探测目标（来自其配置的 test-host / test-port 或所属组 url）
    var probeTargets: [String: DialerRegistry.ProbeTarget] = [:]
    /// 每个上游自己的探测超时（来自所属组显式 `timeout`）
    var probeTimeouts: [String: TimeInterval] = [:]
    /// 每个上游自己的期望 HTTP 状态码（来自所属组 `expected-status`）
    var probeExpectedStatus: [String: String] = [:]

    func setDefaultProbeConfig(url: String?, timeout: Int?, udpTarget: String? = nil) {
        handleLock.lock(); defer { handleLock.unlock() }
        if let url, let parsed = DialerRegistry.ProbeTarget.fromURLString(url) {
            defaultProbeTarget = parsed
        } else {
            defaultProbeTarget = DialerRegistry.ProbeTarget.defaultTarget
        }
        if let udpTarget, let parsedUDP = Profile.GeneralSettings.parseProxyTestUDP(udpTarget) {
            defaultUDPProbeTarget = parsedUDP
        } else {
            defaultUDPProbeTarget = ("google.com", "1.1.1.1")
        }
        if let timeout, timeout > 0 {
            defaultProbeTimeout = TimeInterval(timeout)
        } else {
            defaultProbeTimeout = 5
        }
    }

    func currentDefaultUDPProbeTarget() -> (hostname: String, serverIP: String) {
        handleLock.lock(); defer { handleLock.unlock() }
        return defaultUDPProbeTarget
    }

    func setProbeTarget(policy: String, host: String, port: Int,
                        path: String = "/", useTLS: Bool = false) {
        guard (1...65535).contains(port), !host.isEmpty else { return }
        handleLock.lock(); defer { handleLock.unlock() }
        probeTargets[policy] = DialerRegistry.ProbeTarget(
            host: host, port: UInt16(port), path: path, useTLS: useTLS)
    }

    func setProbeTarget(policy: String, target: DialerRegistry.ProbeTarget) {
        handleLock.lock(); defer { handleLock.unlock() }
        probeTargets[policy] = target
    }

    func setProbeTimeout(policy: String, timeout: TimeInterval) {
        guard timeout > 0 else { return }
        handleLock.lock(); defer { handleLock.unlock() }
        probeTimeouts[policy] = timeout
    }

    func setProbeExpectedStatus(_ status: String, for policy: String) {
        let trimmed = status.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        handleLock.lock(); defer { handleLock.unlock() }
        probeExpectedStatus[policy] = trimmed
    }

    func clearProbeOverrides() {
        handleLock.lock(); defer { handleLock.unlock() }
        probeTargets.removeAll()
        probeTimeouts.removeAll()
        probeExpectedStatus.removeAll()
    }

    /// 节点不支持 UDP 转发时的兜底行为（REJECT / DIRECT）。
    private var _udpNotSupportedBehaviour: UDPNotSupportedBehaviour = .reject

    var udpNotSupportedBehaviour: UDPNotSupportedBehaviour {
        lock.lock(); defer { lock.unlock() }
        return _udpNotSupportedBehaviour
    }

    func setUDPNotSupportedBehaviour(_ behaviour: UDPNotSupportedBehaviour) {
        lock.lock()
        _udpNotSupportedBehaviour = behaviour
        lock.unlock()
    }

    private var _quicBlockMode: QUICBlockMode = .perPolicy
    private var _quicBlockPolicies: Set<String> = []
    private var _udpDisabledPolicies: Set<String> = []

    var quicBlockMode: QUICBlockMode {
        lock.lock(); defer { lock.unlock() }
        return _quicBlockMode
    }

    func setQUICBlock(mode: QUICBlockMode, policies: Set<String>) {
        lock.lock()
        _quicBlockMode = mode
        _quicBlockPolicies = policies
        lock.unlock()
    }

    func setUDPDisabledPolicies(_ policies: Set<String>) {
        lock.lock()
        _udpDisabledPolicies = policies
        lock.unlock()
    }

    func isUDPDisabled(policy: String) -> Bool {
        lock.lock(); defer { lock.unlock() }
        return _udpDisabledPolicies.contains(policy)
    }

    func shouldBlockQUIC(port: UInt16, policy: String) -> Bool {
        guard port == 443 else { return false }
        lock.lock()
        let mode = _quicBlockMode
        let policies = _quicBlockPolicies
        lock.unlock()
        switch mode {
        case .all:
            return true
        case .allProxy:
            return policy != Self.directPolicy
        case .perPolicy:
            return policy != Self.directPolicy && policies.contains(policy)
        case .alwaysAllow:
            return false
        }
    }

    /// 首次投递时才建立用户态 TCP 栈（hev 或 lwip-direct），并强制进程级互斥。
    func ensureHevStarted() {
        hevLock.lock(); defer { hevLock.unlock() }
        guard !hevStarting, !running else { return }
        hevStarting = true

        let activeMode: TCPStackMode = Self.tcpStackInitLock.withLock {
            if let existing = Self.processTCPStack {
                if existing != tcpStack {
                    Diag.log("proxy", "进程已初始化 TCP 栈 \(existing.rawValue)，禁止同时启动 \(tcpStack.rawValue)，保持 \(existing.rawValue)")
                    tcpStack = existing
                }
                return existing
            }
            Self.processTCPStack = tcpStack
            return tcpStack
        }
        if activeMode == .lwipDirect {
            startLwIPDirectBridge()
        } else {
            startHevBridge()
        }
    }

}
