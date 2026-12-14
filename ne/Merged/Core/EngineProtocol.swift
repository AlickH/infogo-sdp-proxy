import Foundation
import FlameShared
import NetworkExtension
import Darwin

/// 一个 IPv4 网段，用于把目的地址归到某条管道。
///
/// 只支持 IPv4 是刻意的：当前三条隧道声明的路由全是 IPv4
/// （SDP 172.30/16、10.240/12、122.191.10/24；WG 10.0.0.0/24；TS 100.64/10）。
struct IPPrefix {
    let address: UInt32
    let mask: UInt32
    let prefixLength: Int

    init?(cidr: String) {
        let parts = cidr.split(separator: "/")
        guard let host = parts.first,
              let prefix = parts.count > 1 ? Int(parts[1]) : 32,
              (0...32).contains(prefix),
              let addr = Self.parseIP(String(host)) else { return nil }
        // 掩码必须按**字节**构造，不能简单地 `UInt32.max << (32 - prefix)`
        // 然后 `byteSwapped`：
        //
        // `s_addr` 里点分地址的第一个八位组在**最低**字节（10.0.0.2 →
        // 0x0200000A），所以「前缀 p 位」= 从低字节开始、每字节内从**高位**
        // 往下数。`byteSwapped` 只对 8 的整数倍前缀碰巧正确；
        // /10、/12、/16 之类的非字节对齐前缀会算出错误的掩码，
        // 曾导致 100.118.141.29 匹配不上 100.64.0.0/10，
        // 于是所有 TS 节点的流量都落到兜底引擎、整条功能不通。
        let m = Self.mask(forPrefix: prefix)
        self.address = addr & m
        self.mask = m
        self.prefixLength = prefix
    }

    /// 按 s_addr 的字节布局构造前缀掩码。
    static func mask(forPrefix p: Int) -> UInt32 {
        guard p > 0 else { return 0 }
        var m: UInt32 = 0
        var remaining = p
        for byteIdx in 0..<4 {
            if remaining <= 0 { break }
            let take = min(8, remaining)
            let byteMask = UInt32(0xFF << (8 - take)) & 0xFF
            m |= byteMask << (8 * byteIdx)
            remaining -= take
        }
        return m
    }

    func contains(_ ip: UInt32) -> Bool { (ip & mask) == address }

    static func parseIP(_ s: String) -> UInt32? {
        var addr = in_addr()
        guard s.withCString({ inet_pton(AF_INET, $0, &addr) }) == 1 else { return nil }
        return addr.s_addr
    }

    /// 网络字节序的 UInt32 → 点分十进制（仅用于诊断日志）
    static func string(_ netOrder: UInt32) -> String {
        var addr = in_addr(s_addr: netOrder)
        var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
        inet_ntop(AF_INET, &addr, &buf, socklen_t(INET_ADDRSTRLEN))
        return String(cString: buf)
    }

    /// 从裸 IPv4 包里取目的地址（字节 16...19），返回值保持网络字节序
    static func destination(of packet: Data) -> UInt32? {
        guard packet.count >= 20, (packet[0] >> 4) == 4 else { return nil }
        return packet.withUnsafeBytes { raw in
            raw.loadUnaligned(fromByteOffset: 16, as: UInt32.self)
        }
    }

    /// 源地址（字节 12...15），仅用于诊断日志
    /// 取目的端口（TCP 或 UDP）。非 TCP/UDP 或包不完整时返回 nil。
    ///
    /// IP 头长度是可变的（IHL），所以端口偏移必须按 IHL 算，
    /// 不能写死 20+2——带选项的 IP 头会让固定偏移读到错误字节。
    static func destinationPort(of packet: Data) -> UInt16? {
        guard packet.count >= 20, (packet[0] >> 4) == 4 else { return nil }
        let proto = packet[9]
        guard proto == 6 || proto == 17 else { return nil }   // TCP / UDP
        let ihl = Int(packet[0] & 0x0F) * 4
        guard ihl >= 20, packet.count >= ihl + 4 else { return nil }
        return (UInt16(packet[ihl + 2]) << 8) | UInt16(packet[ihl + 3])
    }

    static func source(of packet: Data) -> UInt32? {
        guard packet.count >= 20, (packet[0] >> 4) == 4 else { return nil }
        return packet.withUnsafeBytes { raw in
            raw.loadUnaligned(fromByteOffset: 12, as: UInt32.self)
        }
    }

    /// 取源端口（TCP 或 UDP）。偏移同样按 IHL 算。
    ///
    /// 用于给连接建五元组键：同一目标发起新请求时系统会换一个源端口，
    /// 靠它区分「同一条连接的后续包」和「新的一次请求」。
    static func sourcePort(of packet: Data) -> UInt16? {
        guard packet.count >= 20, (packet[0] >> 4) == 4 else { return nil }
        let proto = packet[9]
        guard proto == 6 || proto == 17 else { return nil }
        let ihl = Int(packet[0] & 0x0F) * 4
        guard ihl >= 20, packet.count >= ihl + 2 else { return nil }
        return (UInt16(packet[ihl]) << 8) | UInt16(packet[ihl + 1])
    }

    /// 传输层协议号（6 = TCP，17 = UDP）。
    static func ipProtocol(of packet: Data) -> UInt8? {
        guard packet.count >= 20, (packet[0] >> 4) == 4 else { return nil }
        return packet[9]
    }

    /// 单遍解析 IPv4 首部与 L4 关键字段（纯值类型，零堆分配）。
    /// 在 `PacketDispatcher.pump()` 热路径上替代每包 5–15 次重复解析。
    struct HeaderInfo {
        let src: UInt32
        let dst: UInt32
        let proto: UInt8
        let ihl: UInt8
        let srcPort: UInt16?
        let dstPort: UInt16?
        let tcpFlags: UInt8?

        var isSYNOnly: Bool {
            guard let f = tcpFlags else { return false }
            return (f & 0x12) == 0x02 // SYN && !ACK
        }

        var isConnectionEnd: Bool {
            guard let f = tcpFlags else { return false }
            return (f & 0x05) != 0 // FIN || RST
        }
    }

    /// 单次 `withUnsafeBytes` 读取 IPv4 源/目的地址、协议号、L4 端口与 TCP 标志位。
    static func parseHeader(_ packet: Data) -> HeaderInfo? {
        packet.withUnsafeBytes { raw in
            guard raw.count >= 20 else { return nil }
            let vihl = raw[0]
            guard (vihl >> 4) == 4 else { return nil }
            let ihl = Int(vihl & 0x0F) * 4
            guard ihl >= 20, raw.count >= ihl else { return nil }
            let proto = raw[9]
            let src = raw.loadUnaligned(fromByteOffset: 12, as: UInt32.self)
            let dst = raw.loadUnaligned(fromByteOffset: 16, as: UInt32.self)
            let fragOffset = (UInt16(raw[6] & 0x1F) << 8) | UInt16(raw[7])
            var srcPort: UInt16?
            var dstPort: UInt16?
            var tcpFlags: UInt8?
            if fragOffset == 0, (proto == 6 || proto == 17), raw.count >= ihl + 4 {
                srcPort = (UInt16(raw[ihl]) << 8) | UInt16(raw[ihl + 1])
                dstPort = (UInt16(raw[ihl + 2]) << 8) | UInt16(raw[ihl + 3])
                if proto == 6, raw.count >= ihl + 14 {
                    tcpFlags = raw[ihl + 13]
                }
            }
            return HeaderInfo(
                src: src, dst: dst, proto: proto, ihl: UInt8(ihl),
                srcPort: srcPort, dstPort: dstPort, tcpFlags: tcpFlags
            )
        }
    }

    /// 零拷贝返回传输层 payload 切片（支持非零 `startIndex` 的调用方，如 `ProtocolSniffer`）。
    static func payloadSlice(of packet: Data) -> Data? {
        guard let startOffset = packet.withUnsafeBytes({ raw -> Int? in
            guard raw.count >= 20, (raw[0] >> 4) == 4 else { return nil }
            let fragOffset = (UInt16(raw[6] & 0x1F) << 8) | UInt16(raw[7])
            guard fragOffset == 0 else { return nil }
            let proto = raw[9]
            let ihl = Int(raw[0] & 0x0F) * 4
            guard ihl >= 20, raw.count > ihl else { return nil }
            switch proto {
            case 17:
                let start = ihl + 8
                return raw.count > start ? start : nil
            case 6:
                guard raw.count > ihl + 12 else { return nil }
                let dataOffset = Int(raw[ihl + 12] >> 4) * 4
                guard dataOffset >= 20 else { return nil }
                let start = ihl + dataOffset
                return raw.count > start ? start : nil
            default:
                return nil
            }
        }) else { return nil }
        let idx = packet.index(packet.startIndex, offsetBy: startOffset)
        return packet[idx...]
    }

    /// 取传输层 payload（TCP/UDP 数据部分）。
    ///
    /// 返回零基 `Data`，保留给假设 `startIndex == 0` 的旧调用方。
    static func payload(of packet: Data) -> Data? {
        guard let slice = payloadSlice(of: packet) else { return nil }
        return Data(slice)
    }

    /// TCP 是否只带 SYN（不带 payload 的建连包）。
    static func isSYNOnly(of packet: Data) -> Bool {
        guard packet.count >= 20, (packet[0] >> 4) == 4, packet[9] == 6 else { return false }
        let fragOffset = (UInt16(packet[6] & 0x1F) << 8) | UInt16(packet[7])
        guard fragOffset == 0 else { return false }
        let ihl = Int(packet[0] & 0x0F) * 4
        guard ihl >= 20, packet.count >= ihl + 14 else { return false }
        let flags = packet[ihl + 13]
        let syn = flags & 0x02 != 0
        let ack = flags & 0x10 != 0
        return syn && !ack
    }

    /// TCP 标志位是否带 FIN 或 RST——连接结束的信号。
    static func isConnectionEnd(of packet: Data) -> Bool {
        guard packet.count >= 20, (packet[0] >> 4) == 4, packet[9] == 6 else { return false }
        let fragOffset = (UInt16(packet[6] & 0x1F) << 8) | UInt16(packet[7])
        guard fragOffset == 0 else { return false }
        let ihl = Int(packet[0] & 0x0F) * 4
        guard ihl >= 20, packet.count >= ihl + 14 else { return false }
        let flags = packet[ihl + 13]
        return flags & 0x01 != 0 || flags & 0x04 != 0   // FIN = 0x01, RST = 0x04
    }
}

/// 一条可被分类器驱动的隧道引擎。
///
/// 合并前每个引擎各自是一个 `NEPacketTunnelProvider`，自己持有 packetFlow；
/// 合并后只保留「吃裸 IP 包 / 吐裸 IP 包」这部分，网络设置和 flow 由
/// `PacketDispatcher` 统一管理。
protocol TunnelEngine: AnyObject {
    var name: String { get }

    /// 该引擎负责的目的网段（最长前缀优先）
    var routes: [String] { get }

    /// 需要挂到 utun 上的**接口地址**（CIDR），以及 DNS 设置。
    ///
    /// 只有真正在用户态终结流量、自己发起外联的引擎（共享流式引擎的 hev）才需要它：
    /// hev 的配置里写死了 `ipv4: 198.19.0.1`，这个地址必须存在于网卡上。
    ///
    /// WG / TS **不应该**往这里放地址。它们的地址是协议内部的标识
    /// （WG 的 10.0.0.3、TS 的 100.x），由各自的引擎在用户态使用，
    /// 内核完全不需要知道。往 utun 上多挂一个地址只会让内核多一个源地址候选，
    /// 反而选错——Surge 处理成百上千个节点时也只用一个隧道地址。
    var addresses: [String] { get }

    /// 本引擎在协议层使用的地址（点分十进制），用于把它收到的包的源地址
    /// 改写成本引擎自己。
    ///
    /// 只有**三层隧道**（WireGuard）需要：它把明文包加密后发往对端，对端按
    /// 明文包的源 IP 决定回包发往哪里。单 utun 上内核只会选隧道自己的地址，
    /// 对端没有这个地址，回包就全丢了。
    ///
    /// 终结型引擎（共享流式引擎的 hev、TS 的 tsnet）不需要：它们在用户态重建连接，
    /// 源地址不参与对端回包决策，写了反而会破坏其内部会话。
    var tunnelSourceAddress: String? { get }

    /// IPv6 版的 `tunnelSourceAddress`（CONNECT-IP 只下发 IPv6 地址时用）。
    ///
    /// 与 IPv4 分开是因为单 utun 上两个协议族各有一个内核选中的源地址，
    /// 改写时必须按族匹配，不能拿 v4 地址去改 v6 包。
    var tunnelSourceAddress6: String? { get }

    /// 本引擎是否**自己终结**流量（在用户态重建连接）。
    ///
    /// `true`（SDP：hev/lwIP 终结 TCP 后另起 NWConnection）时内核写的源地址
    /// 无关紧要，包只用于还原目的地址；`false`（WG/TS：透传原始 IP 包）时
    /// 源地址会被对端当成真实来源，必须由分类器改写成该引擎自己的地址，
    /// 否则对端不认、回包全丢。
    var terminatesFlows: Bool { get }

    /// 本引擎是否处于「控制面保留、数据面走统一四层引擎」模式。
    ///
    /// 四层模式下引擎不再作为 `PacketDispatcher` 的 L3 分发出口、不向
    /// `utun` 挂载隧道地址；其 `routes` 在路由表中映射为
    /// `.stream(共享流式引擎, policy: 引擎名)`，策略解析同样返回 `.stream`，
    /// 数据经 `makeStreamDialer()` 注册到 `DialerRegistry` 后由
    /// `StreamProxyEngine` 终结。非四层模式默认 `false`（含 macOS 上
    /// ZeroTier/EasyTier 的 L3 直通模式）。
    var operatesAsL4Tunnel: Bool { get }
    /// 不进入隧道的路由（如 127.0.0.1/32）
    var excludeRoutes: [String] { get }

    /// 本引擎自己发起外联时要连的目标（`host:port` 或裸 host）。
    ///
    /// 这些地址必须被排除出隧道，否则引擎的加密流量会被自己的 utun 吸回去：
    /// SystemExtension 时代由系统按每条 VPN 的 `serverAddress` 自动排除，
    /// 合并成一条隧道后系统无从得知，只能由引擎自己报上来。
    var outboundTargets: [String] { get }
    var dnsServers: [String] { get }
    var dnsMatchDomain: String { get }
    var mtu: Int { get }

    /// 只解析配置、把 `routes` / `excludeRoutes` / `addresses` / `dnsServers` / `mtu`
    /// 算出来，**不启动任何数据面**（不开 socket、不连网关、不建隧道）。
    ///
    /// 必须由 `MergedProvider` 在 `PacketDispatcher.register()` 与
    /// `buildSettings()` **之前**调用：这两个方法读的就是这些属性。
    /// 若等到 `start()` 才填充，`includedRoutes` 会是空数组——而 macOS 把
    /// 「空的 includedRoutes」当成「接管全部 IPv4 流量」，会装上默认路由，
    /// 连扩展自己要用的网关地址也一起吸进隧道（`excludeRoutes` 同样还是空的），
    /// 表现就是隧道显示已连接、但所有流量出不去。
    func prepare(config: [String: Any])

    /// 启动引擎；完成时所有后台读写循环都应已就绪
    func start(config: [String: Any], completion: @escaping (Error?) -> Void)

    /// 停止引擎并结束所有后台循环
    func stop()

    /// OS → 引擎
    ///
    /// - Parameter domain: 该包对应的域名提示（来自假 IP 反查）。终结型
    ///   引擎可以直接用它决定去向，不必再自己嗅探 SNI——假 IP 场景下
    ///   包里的地址已被换掉，SNI 未必还含原始域名（curl 直连 IP 就不发
    ///   SNI）。透传型引擎忽略此参数。
    /// - Parameter policy: 该包命中的策略名（代理或组的名字）。终结型引擎
    ///   需要它来决定「这一条连接该走哪个上游」——一个流式引擎可以承载
    ///   很多个代理配置（hev 每进程只能跑一个实例，无法一节点一引擎）。
    func deliver(_ packet: Data, domain: String?, policy: String?)

    /// 带规则来源与真实目的 IP 的投递。
    ///
    /// - Parameter rule: 命中的规则原文，**仅用于日志与请求记录**。引擎据此
    ///   能说明「这条连接为什么走了这个节点」——同一节点可能来自 url-test
    ///   组的自动选择，也可能被某条规则直接指定，排查方向完全不同。
    /// - Parameter realIP: 假 IP 反查出的真实目的 IPv4。流式引擎的 SOCKS
    ///   交接需要它决定 DIRECT 的实际拨号地址，以及请求记录里的远端地址。
    ///   透传型 L3 引擎忽略它。
    ///
    /// 必须是**协议要求**而不是扩展里的默认实现：调用方持有的是
    /// `TunnelEngine` existential，扩展方法走静态派发，会落到默认实现
    /// 而丢掉参数——这正是请求记录里 `rule` 一直是 nil 的原因。
    func deliver(_ packet: Data, domain: String?, policy: String?,
                 rule: String?, realIP: String?)

    /// 是否支持批量投递（一次跨语言调用送多包）。
    ///
    /// 只有纯 L3 透传引擎能覆盖：它们忽略 domain/policy/rule/realIP，把裸 IP
    /// 包交给自己的用户态隧道即可（WG 的内存 TUN 一次 cgo 送多包）。终结型
    /// 引擎按连接处理，一包一次是语义要求，保持默认 false。
    var supportsBatchedDeliver: Bool { get }

    /// 批量投递（仅当 `supportsBatchedDeliver` 为 true 时调用）。
    ///
    /// 默认逐包 deliver；覆盖者负责保持同引擎内的包序。
    func deliverBatch(_ packets: [Data])

    /// 引擎当前是否处于「能转发流量」的状态。
    ///
    /// 供策略组的 fallback 使用。判定依据是各协议自己的可靠信号，
    /// 而不是「最近有没有流量」这种猜测：
    ///   - WireGuard：最近一次握手是否仍在有效期内
    ///   - Tailscale：backendState 是否为 Running
    ///   - SDP：hev 是否在运行
    ///
    /// 返回 nil 表示该引擎无法判断（调用方按可用处理，不因为探测不到
    /// 就把流量判死）。
    func health() -> Bool?

    /// 主动测一次延迟（秒），由引擎自己实现。
    ///
    /// **为什么必须各引擎自己测**：从外部测不通——探测包会被引擎按网段
    /// 丢弃、WireGuard 会话有效期内不重握手、对端不保证开 ICMP、终结型
    /// 引擎在用户态重建连接、看不到应用发出的原始握手。
    ///
    /// 各引擎测的量不同：
    ///   - Tailscale：tsnet 拨号到目标地址的耗时
    ///   - WireGuard：握手往返
    /// 所以**只能同类型之间比较**，跨类型比「谁更快」没有意义。
    ///
    /// - Parameter completion: 秒；nil 表示这次测不了（不代表节点挂了）
    func probeLatency(completion: @escaping (Double?) -> Void)

    /// 引擎的「新鲜度」评分：数值越小越活跃，nil 表示判断不了。
    ///
    /// 用于 url-test 组的排序。**这不是真实延迟**——WireGuard 工作在
    /// IP 层、没有拨号接口，无法主动测 RTT。这里用的是各协议自己的
    /// 活跃信号（WG 的握手距今时间、TS 的 peer 在线数），只能回答
    /// 「哪条隧道最近更活跃」，不能回答「哪条更快」。
    ///
    /// 之所以还是做：比「无条件取第一个」有信息量，且不会误导——
    /// 界面上明确标注它排的是活跃度而非延迟。
    func freshness() -> Double?

    /// 注册「引擎 → OS」的回调（只会注册一次）
    func onOutbound(_ handler: @escaping (Data) -> Void)

    /// App 侧发来的控制消息（status / login / logout 等）
    func handleMessage(_ message: Data, completion: @escaping (Data?) -> Void)

    /// 周期性状态采样（用于诊断：握手/收发计数）。
    /// 默认空实现；只有 WG 这种「发出去了但收不到」的引擎需要。
    func logStatus(_ reason: String)

    /// 引擎自己负责解析的 DNS zone（MagicDNS）。
    /// 默认空：不参与 DNS 接管的按域分流。
    var magicDNSZones: [String] { get }

    /// 本引擎 MagicDNS 的解析地址（系统 DNS 指向它，查询随隧道进内核处理）。
    var magicDNSResolver: String? { get }

    /// 直接用 DNS 查询报文问引擎：属于它 zone 的名字返回响应报文，
    /// 否则返回 nil（调用方继续走上游 DNS）。
    func resolveMagicDNS(_ dnsQuery: Data) -> Data?

    /// 引擎在运行中发现地址 / 路由变化时调用。
    ///
    /// 目前只有 Tailscale 需要：`start()` 时控制面还没下发地址，只能用占位
    /// `100.64.0.254`；登录/连上之后才有真实 `100.x.y.z`，那时必须重建设置，
    /// 否则真实地址永远进不了 utun，回包会被内核丢掉。默认实现是空操作。
    func setNetworkChangeHandler(_ handler: @escaping () -> Void)

    /// 网络切换或系统唤醒时复位旧连接/会话与退避状态（必须声明在 protocol 本体以确保 existential 派发）。
    func resetForNetworkChange()
}

extension TunnelEngine {
    /// 带规则来源的投递。
    ///
    /// - Parameter rule: 命中的规则原文，**仅用于日志**。引擎据此能说明
    ///   「这条连接为什么走了这个节点」——同一节点可能来自 url-test 组的
    ///   自动选择，也可能被某条规则直接指定，排查方向完全不同。
    ///
    /// 默认实现丢掉这个参数：多数引擎（WG/TS/ZeroTier/OpenVPN/EasyTier）
    /// 只按网段分流，连接落到它们身上说明规则已经把包送到了，再记一次
    /// 规则原文没有增量信息。需要它的只有 StreamProxyEngine——它在一个
    /// 引擎里承载多个上游，必须说明最终选了哪个。
    /// 不关心规则来源的引擎（WG / TS / ZeroTier / OpenVPN / EasyTier）
    /// 用这个默认实现：它们只按网段分流，连接落到它们身上说明规则已经把
    /// 包送到了，再记一次规则原文没有增量信息。
    func deliver(_ packet: Data, domain: String?, policy: String?,
                 rule: String?, realIP: String?) {
        deliver(packet, domain: domain, policy: policy)
    }

    var supportsBatchedDeliver: Bool { false }

    func deliverBatch(_ packets: [Data]) {
        for packet in packets {
            deliver(packet, domain: nil, policy: nil)
        }
    }

    var magicDNSZones: [String] { [] }
    var magicDNSResolver: String? { nil }
    func resolveMagicDNS(_ dnsQuery: Data) -> Data? { nil }
    func health() -> Bool? { nil }
    func probeLatency(completion: @escaping (Double?) -> Void) { completion(nil) }
    func freshness() -> Double? { nil }
    var excludeRoutes: [String] { [] }
    var outboundTargets: [String] { [] }
    /// 默认按「透传原始包」处理：需要分类器改写源地址才算正确
    var terminatesFlows: Bool { false }
    var operatesAsL4Tunnel: Bool { false }
    var tunnelSourceAddress: String? { nil }
    /// 预解析的 IPv4 隧道地址（主机序，首个八位组在高字节）。
    ///
    /// 回程 NAT 还原每包都要用这个地址；`SourceRewriter` 的 String 版每包
    /// 调一次 `inet_pton`（实测 56ns），配置生效时解析一次即可。
    var tunnelSourceV4: UInt32? { nil }
    var tunnelSourceAddress6: String? { nil }
    func setNetworkChangeHandler(_ handler: @escaping () -> Void) {}
    func logStatus(_ reason: String) {}
    func resetForNetworkChange() {}
}

// MARK: - utun 的 IPv6 设置

/// 把所有引擎的 IPv6 地址/路由汇编成 `NEIPv6Settings`。
///
/// 只有确实存在 IPv6 地址时才返回非 nil：`NEIPv6Settings` 没有地址
/// 就没有意义，而**空的 includedRoutes 会被系统当成接管全部 IPv6
/// 流量**（与 IPv4 的坑相同，见 PacketDispatcher.buildSettings）。
///
/// 放在这里是为了让「引擎集合 → 网络设置」这段纯逻辑能脱离
/// NEPacketTunnelFlow / VPN 上下文单独自检（Tools/RouteTableSelfTest）。
func makeIPv6Settings(engines: [TunnelEngine],
                      extraExcludes: [String],
                      fakeIPv6: Bool = false) -> NEIPv6Settings? {
    var addresses = engines.flatMap(\.addresses).filter { $0.contains(":") }
    if fakeIPv6, addresses.isEmpty {
        addresses.append("fdfe:dcba:9876::1/64")
    }
    guard !addresses.isEmpty else { return nil }
    func host(_ cidr: String) -> String {
        cidr.split(separator: "/").first.map(String.init) ?? cidr
    }
    func prefixLength(_ cidr: String) -> Int {
        let parts = cidr.split(separator: "/")
        return parts.count > 1 ? (Int(parts[1]) ?? 128) : 128
    }
    let settings = NEIPv6Settings(
        addresses: addresses.map { host($0) },
        networkPrefixLengths: addresses.map { NSNumber(value: prefixLength($0)) })
    var routes: [NEIPv6Route] = []
    for engine in engines {
        // 四层协议栈一期只有 IPv4：四层引擎的 IPv6 路由不进 utun 设置，
        // 与路由表跳过四层引擎 IPv6 条目的策略保持一致。
        guard !engine.operatesAsL4Tunnel else { continue }
        for cidr in engine.routes where cidr.contains(":") {
            guard let prefix = IPv6Prefix(cidr: cidr) else { continue }
            routes.append(NEIPv6Route(
                destinationAddress: IPv6Prefix.string(prefix.address),
                networkPrefixLength: NSNumber(value: prefix.prefixLength)))
        }
    }
    if fakeIPv6, let fakePrefix = IPv6Prefix(cidr: "fdfe:dcba:9876::/64") {
        let fakeAddr = IPv6Prefix.string(fakePrefix.address)
        let alreadyIncluded = routes.contains {
            $0.destinationAddress == fakeAddr && $0.destinationNetworkPrefixLength.intValue == 64
        }
        if !alreadyIncluded {
            routes.append(NEIPv6Route(
                destinationAddress: fakeAddr,
                networkPrefixLength: NSNumber(value: 64)))
        }
    }
    settings.includedRoutes = routes
    // 回环 ::1 不能作为路由目的地：NE 会拒绝整份网络设置。
    let loopback: [UInt8] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
    let excludes = (engines.flatMap(\.excludeRoutes) + extraExcludes).compactMap {
        cidr -> NEIPv6Route? in
        guard cidr.contains(":"), let prefix = IPv6Prefix(cidr: cidr) else { return nil }
        guard !(prefix.prefixLength == 128 && prefix.address == loopback) else {
            return nil
        }
        return NEIPv6Route(
            destinationAddress: IPv6Prefix.string(prefix.address),
            networkPrefixLength: NSNumber(value: prefix.prefixLength))
    }
    if !excludes.isEmpty { settings.excludedRoutes = excludes }
    return settings
}

// MARK: - 出站抽象

/// 一条流量的最终去向。
///
/// 之前路由表直接存 `TunnelEngine`，只有「交给某个隧道」一种可能。
/// 引入 Outbound 之后，同一个匹配结果可以表示三种意图：
/// - `.tunnel`  交给隧道引擎（SDP / WireGuard / Tailscale …）
/// - `.direct`  直连：包原样写回 packetFlow，内核按物理网卡发出去
/// - `.reject`  拒绝：直接丢弃（后续可扩展成回 TCP RST）
///
/// 这是 Surge 式分流的基石：没有 DIRECT，所有未命中路由的流量要么被
/// 兜底吸进某条隧道、要么只能靠 `excludedRoutes` 推给内核，
/// 而后者作用于整个网段、无法按规则细分。
enum Outbound {
    case tunnel(TunnelEngine)
    /// 流式代理：由一个共享引擎承载，policy 指明具体用哪个上游。
    ///
    /// 为什么不给每个代理一个引擎：hev 的 lwIP 每进程只能跑一个实例，
    /// 第二个 startHevBridge 会在 netif_add 里断言崩溃。订阅动辄上百节点，
    /// 一节点一引擎从根上不成立。
    case stream(TunnelEngine, policy: String)
    case direct
    case reject(RejectPolicy)

    var displayName: String {
        switch self {
        case .tunnel(let e): return e.name
        case .stream(_, let p): return p
        case .direct: return "DIRECT"
        case .reject(let mode): return mode.rawValue
        }
    }

    /// 直连/拒绝不参与「合并网络设置」：它们不声明地址、路由和 DNS。
    var engine: TunnelEngine? {
        switch self {
        case .tunnel(let e): return e
        case .stream(let e, _): return e
        default: return nil
        }
    }

    /// 投递时要传给引擎的策略名（流式代理需要，隧道引擎不需要）
    var policyName: String? {
        if case .stream(_, let p) = self { return p }
        return nil
    }
}

/// 128 位 IPv6 地址：两个 UInt64 分别保存前 8 字节与后 8 字节，按大端解释。
///
/// 与 `IPv6Prefix` 的 `[UInt8]` 表示并存：热路径（pinned 流键、假 IP 反查、
/// 诊断日志）用这个值类型，零数组、零字符串分配；规则前缀匹配仍用
/// `IPv6Prefix`，因为 trie 要按字节寻址。
struct IPv6Addr: Hashable {
    let hi: UInt64
    let lo: UInt64

    init(hi: UInt64, lo: UInt64) {
        self.hi = hi
        self.lo = lo
    }

    init?(bytes: [UInt8]) {
        guard bytes.count == 16 else { return nil }
        var hi: UInt64 = 0
        var lo: UInt64 = 0
        for i in 0..<8 {
            hi = (hi << 8) | UInt64(bytes[i])
            lo = (lo << 8) | UInt64(bytes[8 + i])
        }
        self.hi = hi
        self.lo = lo
    }

    /// 第 `index` 个字节（0 为地址最高字节，网络序）。
    @inline(__always)
    func byte(_ index: Int) -> UInt8 {
        if index < 8 { return UInt8(truncatingIfNeeded: hi >> (56 - 8 * index)) }
        return UInt8(truncatingIfNeeded: lo >> (120 - 8 * index))
    }

    /// 第 `index` 位（0 为最高位），供前缀树按位匹配。
    @inline(__always)
    func bit(_ index: Int) -> Int {
        if index < 64 { return Int((hi >> (63 - index)) & 1) }
        return Int((lo >> (63 - (index - 64))) & 1)
    }

    /// 网络序 16 字节。只在冷路径（构造 MatchContext、日志）上使用。
    var bytes: [UInt8] {
        var out = [UInt8](repeating: 0, count: 16)
        for i in 0..<16 { out[i] = byte(i) }
        return out
    }

    static func parseIP(_ s: String) -> IPv6Addr? {
        var addr = in6_addr()
        guard s.withCString({ inet_pton(AF_INET6, $0, &addr) }) == 1 else { return nil }
        return withUnsafeBytes(of: addr) { raw in
            var hi: UInt64 = 0
            var lo: UInt64 = 0
            for i in 0..<8 {
                hi = (hi << 8) | UInt64(raw[i])
                lo = (lo << 8) | UInt64(raw[8 + i])
            }
            return IPv6Addr(hi: hi, lo: lo)
        }
    }

    /// 网络序地址 → 文本（仅用于诊断日志）
    static func string(_ addr: IPv6Addr) -> String {
        IPv6Prefix.string(addr.bytes)
    }
}

/// 单遍解析出的 IPv6 首部（纯值类型，零堆分配）。
///
/// 端口只在下一个头就是 TCP(6)/UDP(17) 且包足够长时给出；扩展头不解析，
/// 与 `IPv6Prefix.destinationPort` 等既有方法的语义一致。
struct IPv6HeaderInfo {
    let src: IPv6Addr
    let dst: IPv6Addr
    let nextHeader: UInt8
    let srcPort: UInt16?
    let dstPort: UInt16?
}

/// 一个 IPv6 网段（16 字节网络序 + 前缀长度）。
///
/// 与 `IPPrefix` 分开而不是泛化成一个 128 位结构：IPv4 热路径上的
/// 32 位整数比较更快，而 IPv6 只由 CONNECT-IP 的 ROUTE_ADVERTISEMENT
/// 与 utun 路由使用，量很小。两者都按「网络序字节」比较，避免主机序
/// 与网络序混淆（IPv4 那份踩过这个坑）。
struct IPv6Prefix: Equatable {
    /// 已经按前缀长度把主机位清零的 16 字节地址（网络序）
    let address: [UInt8]
    let prefixLength: Int

    init?(cidr: String) {
        let parts = cidr.split(separator: "/")
        guard let host = parts.first,
              let prefix = parts.count > 1 ? Int(parts[1]) : 128,
              (0...128).contains(prefix),
              var addr = Self.parseIP(String(host)) else { return nil }
        Self.mask(&addr, prefix: prefix)
        self.address = addr
        self.prefixLength = prefix
    }

    static func mask(_ addr: inout [UInt8], prefix: Int) {
        for i in 0..<16 {
            let bitsBefore = i * 8
            if bitsBefore >= prefix {
                addr[i] = 0
            } else if bitsBefore + 8 > prefix {
                let keep = prefix - bitsBefore
                addr[i] &= UInt8(truncatingIfNeeded: 0xFF << (8 - keep))
            }
        }
    }

    func contains(_ ip: [UInt8]) -> Bool {
        guard ip.count == 16 else { return false }
        let fullBytes = prefixLength >> 3
        for i in 0..<fullBytes {
            if ip[i] != address[i] { return false }
        }
        let remBits = prefixLength & 7
        if remBits > 0 {
            let maskByte = UInt8(truncatingIfNeeded: 0xFF << (8 - remBits))
            if (ip[fullBytes] & maskByte) != address[fullBytes] { return false }
        }
        return true
    }

    static func parseIP(_ s: String) -> [UInt8]? {
        var addr = in6_addr()
        guard s.withCString({ inet_pton(AF_INET6, $0, &addr) }) == 1 else { return nil }
        return withUnsafeBytes(of: addr) { Array($0) }
    }

    static func string(_ bytes: [UInt8]) -> String {
        guard bytes.count == 16 else { return "?" }
        var addr = in6_addr()
        withUnsafeMutableBytes(of: &addr) { raw in
            raw.copyBytes(from: bytes)
        }
        var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        inet_ntop(AF_INET6, &addr, &buf, socklen_t(INET6_ADDRSTRLEN))
        return String(cString: buf)
    }

    /// 从裸 IPv6 包里取目的地址（字节 24...39）
    static func destination(of packet: Data) -> [UInt8]? {
        guard packet.count >= 40, (packet[0] >> 4) == 6 else { return nil }
        return Array(packet[24..<40])
    }

    /// 从裸 IPv6 包里取目的端口（TCP/UDP）。
    ///
    /// 只处理「下一个头就是 TCP/UDP」的包：扩展头会改变端口偏移，
    /// 这里明确返回 nil，而不是按固定偏移读出一个错误的值。
    static func destinationPort(of packet: Data) -> UInt16? {
        guard packet.count >= 44, (packet[0] >> 4) == 6 else { return nil }
        let proto = packet[6]
        guard proto == 6 || proto == 17 else { return nil }
        return (UInt16(packet[42]) << 8) | UInt16(packet[43])
    }

    /// 从裸 IPv6 包里取源端口（TCP/UDP）。与 `destinationPort` 同口径，仅处理无扩展头情形。
    static func sourcePort(of packet: Data) -> UInt16? {
        guard packet.count >= 42, (packet[0] >> 4) == 6 else { return nil }
        let proto = packet[6]
        guard proto == 6 || proto == 17 else { return nil }
        return (UInt16(packet[40]) << 8) | UInt16(packet[41])
    }

    /// 源地址（字节 8...23），仅用于诊断日志
    static func source(of packet: Data) -> [UInt8]? {
        guard packet.count >= 40, (packet[0] >> 4) == 6 else { return nil }
        return Array(packet[8..<24])
    }

    /// 下一个头（传输层协议号）。与 `IPPrefix.ipProtocol` 同一语义。
    static func ipProtocol(of packet: Data) -> UInt8? {
        guard packet.count >= 40, (packet[0] >> 4) == 6 else { return nil }
        return packet[6]
    }

    /// 单次 `withUnsafeBytes` 读取 IPv6 源/目的地址、下一个头与 L4 端口。
    ///
    /// 热路径上替代 `source(of:)/destination(of:)/sourcePort(...)` 的多次解析；
    /// 扩展头会改变端口偏移，这里与 `destinationPort` 一样不解析，端口给 nil。
    static func parseHeader(_ packet: Data) -> IPv6HeaderInfo? {
        packet.withUnsafeBytes { raw in
            guard raw.count >= 40, (raw[0] >> 4) == 6 else { return nil }
            let srcHi = UInt64(bigEndian: raw.loadUnaligned(fromByteOffset: 8, as: UInt64.self))
            let srcLo = UInt64(bigEndian: raw.loadUnaligned(fromByteOffset: 16, as: UInt64.self))
            let dstHi = UInt64(bigEndian: raw.loadUnaligned(fromByteOffset: 24, as: UInt64.self))
            let dstLo = UInt64(bigEndian: raw.loadUnaligned(fromByteOffset: 32, as: UInt64.self))
            let nextHeader = raw[6]
            var srcPort: UInt16?
            var dstPort: UInt16?
            if (nextHeader == 6 || nextHeader == 17), raw.count >= 44 {
                srcPort = (UInt16(raw[40]) << 8) | UInt16(raw[41])
                dstPort = (UInt16(raw[42]) << 8) | UInt16(raw[43])
            }
            return IPv6HeaderInfo(
                src: IPv6Addr(hi: srcHi, lo: srcLo),
                dst: IPv6Addr(hi: dstHi, lo: dstLo),
                nextHeader: nextHeader,
                srcPort: srcPort,
                dstPort: dstPort
            )
        }
    }
}

/// IPv6 前缀路由表（radix trie，128 层）。
///
/// 与 `RouteTable` 相同的语义：最长前缀匹配、只按目的地址分类。
/// 独立一张表是因为键宽不同；把两者塞进一个泛型树反而让两边都变慢。
final class RouteTable6 {
    private final class Node {
        var child0: Node?
        var child1: Node?
        var outbound: Outbound?
    }

    private let root = Node()

    init(entries: [(IPv6Prefix, Outbound)]) {
        for (prefix, outbound) in entries { insert(prefix: prefix, outbound: outbound) }
    }

    /// 数值地址版本：热路径上省掉 `[UInt8]` 分配。
    func match(_ dst: IPv6Addr) -> Outbound? {
        var node: Node? = root
        var best: Outbound?
        var depth = 0
        while let n = node, depth < 128 {
            if let o = n.outbound { best = o }
            node = dst.bit(depth) == 1 ? n.child1 : n.child0
            depth += 1
        }
        if let o = node?.outbound { best = o }
        return best
    }

    func match(_ dst: [UInt8]) -> Outbound? {
        guard let addr = IPv6Addr(bytes: dst) else { return nil }
        return match(addr)
    }

    private func insert(prefix: IPv6Prefix, outbound: Outbound) {
        var node = root
        for depth in 0..<prefix.prefixLength {
            let byte = prefix.address[depth / 8]
            let bit = (byte >> (7 - depth % 8)) & 1
            if bit == 1 {
                if node.child1 == nil { node.child1 = Node() }
                node = node.child1!
            } else {
                if node.child0 == nil { node.child0 = Node() }
                node = node.child0!
            }
        }
        node.outbound = outbound
    }
}

/// IPv4 前缀路由表（radix trie）。
///
/// 为什么不用数组做线性 `first(where:)`：原来的实现每个包都要遍历整张表
/// （节点多时上百项），是热路径上最明显的一处开销。前缀树把查找代价压到
/// 最深 32 次单步跳转，与表大小几乎无关。
///
/// 只做 IPv4：当前所有隧道声明的路由全是 IPv4，与 IPPrefix 的约定一致。
final class RouteTable {
    private final class Node {
        var child0: Node?
        var child1: Node?
        /// 该节点（若作为前缀终点）对应的出站
        var outbound: Outbound?
    }

    private let root = Node()

    init(entries: [(IPPrefix, Outbound)]) {
        for (prefix, outbound) in entries { insert(prefix: prefix, outbound: outbound) }
    }

    /// 按最长前缀匹配选引擎。
    ///
    /// **位序是关键**，必须与 `IPPrefix.mask(forPrefix:)` 的构造方式一致：
    /// `s_addr` 把点分地址的第一个八位组放在**最低**字节（10.0.0.2 →
    /// 0x0200000A），因此第 n 个「地址位」对应的 UInt32 位是：
    ///   字节序号 = n / 8（0 = 第一个八位组），字节内位序从**高位**起。
    /// 也就是 `bitIndex = byteIdx*8 + (7 - bitInByte)`。
    ///
    /// 曾用过 `(dst >> depth) & 1`（字节内从低位起），也用过从第 31 位
    /// 往下取，两种都与掩码对不上，让 10.0.0.2 / 100.x 匹配不到各自网段，
    /// 所有包都落到旧的兜底 SDP 引擎上——表现为 WG 和 TS 同时"连不上"。
    func match(_ dst: UInt32) -> Outbound? {
        // 转成大端位序（首八位组在最高位），循环内用移位代替除法和取模。
        let key = UInt32(bigEndian: dst)
        var node: Node? = root
        var best: Outbound?
        var depth = 0
        while let n = node, depth < 32 {
            if let o = n.outbound { best = o }        // 记录沿途最深的命中
            let bit = (key >> (31 - depth)) & 1
            node = bit == 1 ? n.child1 : n.child0
            depth += 1
        }
        // depth == 32 时还要检查最后一个节点的终结标记（/32 主机路由）
        if let o = node?.outbound { best = o }
        return best
    }

    private func insert(prefix: IPPrefix, outbound: Outbound) {
        let key = UInt32(bigEndian: prefix.address)
        var node = root
        for depth in 0..<prefix.prefixLength {
            let bit = (key >> (31 - depth)) & 1
            if bit == 1 {
                if node.child1 == nil { node.child1 = Node() }
                node = node.child1!
            } else {
                if node.child0 == nil { node.child0 = Node() }
                node = node.child0!
            }
        }
        node.outbound = outbound
    }
}
