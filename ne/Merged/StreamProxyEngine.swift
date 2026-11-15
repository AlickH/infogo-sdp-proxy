import Foundation
import Network
import Tsbridge

/// 流式代理引擎：HTTP / SOCKS5 / Trojan / VMess / SS / Hysteria2 ……
///
/// **与 WG/TS 的本质区别**：那些是「按网段转发 IP 包」的隧道，这些是
/// 「按 host:port 建立连接」的代理。所以两者必须是两种引擎形态：
///   - 透传型（WG/TS）：分类器把裸 IP 包交给引擎
///   - 终结型（本类）：hev 的 lwIP 把 TCP 流重组出来，再交给代理协议拨号
///
/// 具体协议由 mihomo 的 adapter 实现——我们只管「把流接进来、用代理拨出去、
/// 双向搬运」。新增一种协议不需要改这个文件，只改配置里的 type。
final class StreamProxyEngine: TunnelEngine {
    let name: String

    private(set) var routes: [String] = []
    private(set) var excludeRoutes: [String] = []
    /// 终结型引擎的地址由 hev 的 lwIP 提供，与 SDP 一致
    private(set) var addresses: [String] = ["198.19.0.1/24"]
    private(set) var dnsServers: [String] = []
    let dnsMatchDomain = ""
    private(set) var mtu = 1500
    private(set) var outboundTargets: [String] = []

    /// 终结型：不需要分类器改写源地址
    var terminatesFlows: Bool { true }
    var tunnelSourceAddress: String? { nil }

    /// 策略名 → mihomo 代理句柄。
    ///
    /// 一个引擎承载订阅里的全部上游：hev 的 lwIP 每进程只能跑一个实例，
    /// 一节点一引擎会在 netif_add 里断言崩溃（实测导入 163 节点时）。
    private var proxyHandles: [String: Int32] = [:]
    /// Hysteria2 走官方 Go 客户端库（MIT），不经过 mihomo。
    private var hy2Handles: [String: Int32] = [:]
    /// VLESS REALITY + xtls-rprx-vision 走 Xray-core（MPL）的 Go 实例。
    private var xrayHandles: [String: Int32] = [:]
    /// Snell v4 的 Go 实现（自写，不经过 mihomo）。
    private var snellHandles: [String: Int32] = [:]
    /// Hysteria v1 的 Go 实现（v1 协议 + 现代 quic-go）。
    private var hy1Handles: [String: Int32] = [:]
    /// SSH 的 Go 实现（x/crypto/ssh）。
    private var sshHandles: [String: Int32] = [:]
    private let handleLock = NSLock()
    /// HY2 UDP 5-tuple 会话：key = policy|src:port|dst:port
    private var hy2UDPFlows: [String: UDPFlow] = [:]
    private let udpLock = NSLock()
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
    /// 假 IP 方案下应用连的是假地址，分类器查回真实 IP 与域名后把包改成
    /// 真实 IP 再投递，域名就此丢掉。而流式代理（尤其 HTTP/SOCKS5）
    /// **需要域名**——交给代理去解析才能拿到就近的 CDN 节点，也能让代理端
    /// 做基于域名的策略。所以投递时把域名记下来，SOCKS 层按
    /// 「真实IP:端口」查回。
    /// 目标地址 → (域名, 策略名)。
    ///
    /// 策略名是必须的：这个引擎承载着订阅里的全部上游，SOCKS 层拿到连接时
    /// 只有目标地址，得靠它才知道该用哪个上游拨号。
    private struct Hint {
        let domain: String?
        let policy: String?
    }
    private var domainHints: [String: Hint] = [:]
    private let hintLock = NSLock()

    private func noteHint(host: String, port: UInt16,
                          domain: String?, policy: String?) {
        guard domain != nil || policy != nil else { return }
        hintLock.lock(); defer { hintLock.unlock() }
        domainHints["\(host):\(port)"] = Hint(domain: domain, policy: policy)
        if domainHints.count > 1024 {
            for k in domainHints.keys.prefix(512) { domainHints.removeValue(forKey: k) }
        }
    }

    private func hint(host: String, port: UInt16) -> Hint? {
        hintLock.lock(); defer { hintLock.unlock() }
        return domainHints["\(host):\(port)"]
    }

    private var hevFD: Int32 = -1
    private var bridgeFD: Int32 = -1
    private var bridgeSource: DispatchSourceRead?
    private var socksPort: UInt16 = 0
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
        let json = Self.makeJSON(type: type, config: config, maps: maps)
        guard !json.isEmpty else { return false }

        // Hysteria2：官方 Go 客户端库（MIT），不再创建 mihomo 实例。
        // 配置不合法（例如未知 obfs）时才回退 Go，避免静默降级。
        if type.lowercased() == "hysteria2" {
            var hy2: Int32 = -1
            var hy2Err: NSError?
            if TsbridgeHy2New(json, &hy2, &hy2Err), hy2 > 0 {
                if let path = Diag.path { TsbridgeSetLogPath(path) }
                handleLock.lock()
                hy2Handles[policy] = hy2
                handleLock.unlock()
                Diag.log("proxy", "上游 \(policy) 使用原生 Hysteria2")
                return true
            }
            Diag.log("proxy", "上游 \(policy) Hysteria2 原生失败，回退 Go: \(hy2Err?.localizedDescription ?? type)")
        }

        // Hysteria v1：与 hysteria2 不同协议，走自写客户端（现代 quic-go）。
        if type.lowercased() == "hysteria" {
            var hy1: Int32 = -1
            var hy1Err: NSError?
            if TsbridgeHy1New(json, &hy1, &hy1Err), hy1 > 0 {
                if let path = Diag.path { TsbridgeSetLogPath(path) }
                handleLock.lock()
                hy1Handles[policy] = hy1
                handleLock.unlock()
                Diag.log("proxy", "上游 \(policy) 使用原生 Hysteria v1")
                return true
            }
            Diag.log("proxy", "上游 \(policy) Hysteria v1 原生失败，回退 Go: \(hy1Err?.localizedDescription ?? type)")
        }

        // SSH：x/crypto/ssh（BSD）的 direct-tcpip 通道。
        if type.lowercased() == "ssh" {
            var ssh: Int32 = -1
            var sshErr: NSError?
            if TsbridgeSSHNew(json, &ssh, &sshErr), ssh > 0 {
                if let path = Diag.path { TsbridgeSetLogPath(path) }
                handleLock.lock()
                sshHandles[policy] = ssh
                handleLock.unlock()
                Diag.log("proxy", "上游 \(policy) 使用原生 SSH")
                return true
            }
            Diag.log("proxy", "上游 \(policy) SSH 原生失败，回退 Go: \(sshErr?.localizedDescription ?? type)")
        }

        // 原生实现优先：支持就不建 mihomo 实例（延迟探测也走原生）。
        if DialerRegistry.shared.register(policy: policy, type: type,
                                          config: config, maps: maps) {
            if let path = Diag.path { TsbridgeSetLogPath(path) }
            Diag.log("proxy", "上游 \(policy) 就绪 原生 \(type)")
            return true
        }
        if DialerRegistry.supports(type: type) {
            // 类型有原生实现，但这个节点的变体还没迁移（例如 trojan 的 ws），
            // 继续走 Go。写日志是为了避免「以为走了原生」的误判。
            Diag.log("proxy", "上游 \(policy) 的原生实现不支持该配置，仍走 Go")
        }

        var handle: Int32 = -1
        var err: NSError?
        guard TsbridgeProxyNew(json, &handle, &err), handle > 0 else {
            Diag.log("proxy", "上游 \(policy) 创建失败: \(err?.localizedDescription ?? type)")
            return false
        }
        if let path = Diag.path { TsbridgeSetLogPath(path) }
        handleLock.lock()
        proxyHandles[policy] = handle
        handleLock.unlock()
        Diag.log("proxy", "上游 \(policy) 就绪 type=\(TsbridgeProxyType(handle))")
        return true
    }

    /// 构造 mihomo 需要的 JSON。抽出来是为了 register 与延迟探测共用。
    static func makeJSON(type: String, config: [String: String],
                         maps: [String: [String: String]] = [:]) -> String {
        let resolved = resolveType(type.lowercased())
        var mapping: [String: Any] = ["name": type, "type": resolved.type]
        for (k, v) in resolved.extra { mapping[k] = v }
        // 嵌套 map（reality-opts / ws-opts / grpc-opts）原样传下去，
        // mihomo 的 decoder 期望的是对象而不是字符串
        for (k, v) in maps { mapping[k] = v }
        for (k, v) in config where !v.isEmpty {
            if arrayFields.contains(k) {
                let items = v.split(separator: ",")
                    .map { $0.trimmingCharacters(in: .whitespaces) }
                    .filter { !$0.isEmpty }
                if !items.isEmpty { mapping[k] = items }
            } else if booleanFields.contains(k) {
                switch v.lowercased() {
                case "true", "yes", "1":  mapping[k] = true
                case "false", "no", "0":  mapping[k] = false
                default: break
                }
            } else {
                mapping[k] = v
            }
        }
        guard let data = try? JSONSerialization.data(withJSONObject: mapping) else { return "" }
        return String(data: data, encoding: .utf8) ?? ""
    }

    private func handle(for policy: String?) -> Int32 {
        handleLock.lock(); defer { handleLock.unlock() }
        if let policy, let h = proxyHandles[policy] { return h }
        return proxyHandles.values.first ?? -1
    }

    private func hy2Handle(for policy: String?) -> Int32 {
        handleLock.lock(); defer { handleLock.unlock() }
        if let policy, let h = hy2Handles[policy] { return h }
        return hy2Handles.values.first ?? -1
    }

    private func xrayHandle(for policy: String?) -> Int32 {
        handleLock.lock(); defer { handleLock.unlock() }
        if let policy, let h = xrayHandles[policy] { return h }
        return xrayHandles.values.first ?? -1
    }

    private func snellHandle(for policy: String?) -> Int32 {
        handleLock.lock(); defer { handleLock.unlock() }
        if let policy, let h = snellHandles[policy] { return h }
        return snellHandles.values.first ?? -1
    }

    private func hy1Handle(for policy: String?) -> Int32 {
        handleLock.lock(); defer { handleLock.unlock() }
        if let policy, let h = hy1Handles[policy] { return h }
        return hy1Handles.values.first ?? -1
    }

    private func sshHandle(for policy: String?) -> Int32 {
        handleLock.lock(); defer { handleLock.unlock() }
        if let policy, let h = sshHandles[policy] { return h }
        return sshHandles.values.first ?? -1
    }

    /// 已注册的策略名（供延迟探测遍历）
    var registeredPolicies: [String] {
        handleLock.lock(); defer { handleLock.unlock() }
        return Array(proxyHandles.keys) + Array(hy2Handles.keys)
            + Array(xrayHandles.keys) + Array(snellHandles.keys)
            + Array(hy1Handles.keys) + Array(sshHandles.keys)
            + DialerRegistry.shared.policies()
    }

    /// 只算路由/地址，不起数据面。分类器建设置前调用。
    func prepare(config: [String: Any]) {
        // 流式代理没有「网段」概念，路由由规则里的 IP-CIDR 决定。
        // 它只在规则明确指向它时才被使用。
        routes = []
        excludeRoutes = []
        if let m = config["mtu"] as? Int, m >= 576 { mtu = m }
    }

    /// mihomo 里声明为 bool 的选项名。
    ///
    /// 取自 adapter/outbound/*.go 中带 `proxy:"..."` 标签的 bool 字段。
    /// 需要在这里列举而不是「凡是 true/false 字符串就当布尔」：后者会
    /// 把密码恰为 "true" 这类情况误转。
    /// mihomo 里声明为切片（[]string / []T）的选项名。
    /// 配置文件的字段值只有字符串，所以用逗号分隔来表达数组。
    private static let arrayFields: Set<String> = [
        "alpn",
    ]

    private static let booleanFields: Set<String> = [
        "udp", "tls", "skip-cert-verify", "tfo", "fast-open",
        "udp-over-tcp", "udp-over-stream", "disable-sni", "reduce-rtt",
        "global-padding", "authenticated-length", "disable-mtu-discovery",
        "remote-dns-resolve", "mux", "xudp", "zero-rtt", "congestion",
        "disable", "enable", "enabled", "no-grpc-header", "only-tcp",
        "padding", "reuse", "disable-cookies", "health-check",
        "low-bandwidth", "mptcp", "v2ray-http-upgrade",
    ]

    /// 用户写的类型名 → mihomo 的类型名 + 隐式字段。
    ///
    /// 配置文件沿用 Surge 的写法（`https`、`socks5-tls` 是独立类型），
    /// 但 mihomo 里它们是 `http` / `socks5` 加上 `tls: true`。
    /// `shadowsocks` 的正式类型名是 `ss`。翻译只做这一层，不引入兜底。
    private static func resolveType(_ type: String) -> (type: String, extra: [String: Any]) {
        switch type {
        case "https":       return ("http", ["tls": true])
        case "socks5-tls":  return ("socks5", ["tls": true])
        case "shadowsocks": return ("ss", [:])
        default:            return (type, [:])
        }
    }

    func start(config: [String: Any], completion: @escaping (Error?) -> Void) {
        // 上游代理在 register() 阶段就已建好，这里不需要再建。
        // hev 也推迟到第一次有流量时（见 ensureHevStarted）。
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
        let handles = proxyHandles
        proxyHandles.removeAll()
        handleLock.unlock()
        for (_, h) in handles where h > 0 { TsbridgeProxyClose(h) }
        handleLock.lock()
        let hy2s = hy2Handles
        hy2Handles.removeAll()
        handleLock.unlock()
        for (_, h) in hy2s where h > 0 { TsbridgeHy2Close(h) }
        handleLock.lock()
        let xrays = xrayHandles
        xrayHandles.removeAll()
        handleLock.unlock()
        for (_, h) in xrays where h > 0 { TsbridgeXrayClose(h) }
        handleLock.lock()
        let snells = snellHandles
        snellHandles.removeAll()
        handleLock.unlock()
        for (_, h) in snells where h > 0 { TsbridgeSnellClose(h) }
        handleLock.lock()
        let hy1s = hy1Handles
        hy1Handles.removeAll()
        handleLock.unlock()
        for (_, h) in hy1s where h > 0 { TsbridgeHy1Close(h) }
        handleLock.lock()
        let sshes = sshHandles
        sshHandles.removeAll()
        handleLock.unlock()
        for (_, h) in sshes where h > 0 { TsbridgeSSHClose(h) }
        DialerRegistry.shared.removeAll()
        udpSweep?.cancel()
        udpSweep = nil
        udpLock.lock()
        let flows = Array(hy2UDPFlows.values)
        hy2UDPFlows.removeAll()
        udpLock.unlock()
        for flow in flows { flow.close() }
        if hevFD >= 0 { close(hevFD); hevFD = -1 }
        if bridgeFD >= 0 { close(bridgeFD); bridgeFD = -1 }
        Diag.log("proxy", "\(name) stopped")
    }

    func deliver(_ packet: Data, domain: String?, policy: String?) {
        // 有 UDP 能力的上游（HY2 / Trojan 等）按 5-tuple 直接处理，不经过 hev。
        if let policy, let udp = UDPPacket.parse(packet),
           hy2Handle(for: policy) > 0 || hy1Handle(for: policy) > 0
             || xrayHandle(for: policy) > 0
             || DialerRegistry.shared.dialer(for: policy) != nil {
            deliverUDP(udp, domain: domain, policy: policy)
            return
        }
        ensureHevStarted()
        guard running, bridgeFD >= 0 else { return }
        noteHint(packet: packet, domain: domain, policy: policy)
        var out = Data()
        var type: UInt32 = (packet.first ?? 0) >> 4 == 6 ? UInt32(AF_INET6) : UInt32(AF_INET)
        type = type.bigEndian
        withUnsafeBytes(of: &type) { out.append(contentsOf: $0) }
        out.append(packet)
        // **必须发到 bridgeFD**：socketpair 是双向的，数据发到一端、从另一端
        // 可读。hev 拿的是 hevFD，所以它读得到的是我们发到 bridgeFD 的数据。
        // 发到 hevFD 只会被我们自己那一端收到，hev 永远收不到——表现为
        // 流量进了引擎却毫无反应。
        out.withUnsafeBytes { buf in
            _ = send(bridgeFD, buf.baseAddress, buf.count, MSG_DONTWAIT)
        }
    }

    /// 从 IP 包的目的地址与端口登记域名提示
    private func noteHint(packet: Data, domain: String?, policy: String?) {
        guard let dst = IPPrefix.destination(of: packet) else { return }
        guard let port = IPPrefix.destinationPort(of: packet) else { return }
        noteHint(host: IPPrefix.string(dst), port: port, domain: domain, policy: policy)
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
    func probeAll(completion: (() -> Void)? = nil) {
        handleLock.lock()
        let snapshot = proxyHandles
        let hy2Snapshot = hy2Handles
        let xraySnapshot = xrayHandles
        let snellSnapshot = snellHandles
        let hy1Snapshot = hy1Handles
        let sshSnapshot = sshHandles
        let nativePolicies = DialerRegistry.shared.policies()
        handleLock.unlock()
        guard !snapshot.isEmpty || !hy2Snapshot.isEmpty
                || !xraySnapshot.isEmpty || !snellSnapshot.isEmpty
                || !hy1Snapshot.isEmpty || !sshSnapshot.isEmpty
                || !nativePolicies.isEmpty else {
            completion?(); return
        }

        let target = probeTarget()
        DispatchQueue.global(qos: .utility).async {
            for (policy, handle) in snapshot {
                let ms = TsbridgeProxyTest(handle, target.host, Int32(target.port), 5000)
                LatencyStore.shared.report(engine: policy,
                                           rtt: ms < 0 ? nil : Double(ms) / 1000.0)
            }
            for (policy, handle) in hy2Snapshot {
                let ms = TsbridgeHy2Test(handle, target.host, Int32(target.port), 5000)
                LatencyStore.shared.report(engine: policy,
                                           rtt: ms < 0 ? nil : Double(ms) / 1000.0)
            }
            for (policy, handle) in xraySnapshot {
                let ms = TsbridgeXrayTest(handle, target.host, Int32(target.port), 5000)
                LatencyStore.shared.report(engine: policy,
                                           rtt: ms < 0 ? nil : Double(ms) / 1000.0)
            }
            for (policy, handle) in snellSnapshot {
                let ms = TsbridgeSnellTest(handle, target.host, Int32(target.port), 5000)
                LatencyStore.shared.report(engine: policy,
                                           rtt: ms < 0 ? nil : Double(ms) / 1000.0)
            }
            for (policy, handle) in hy1Snapshot {
                let ms = TsbridgeHy1Test(handle, target.host, Int32(target.port), 5000)
                LatencyStore.shared.report(engine: policy,
                                           rtt: ms < 0 ? nil : Double(ms) / 1000.0)
            }
            for (policy, handle) in sshSnapshot {
                let ms = TsbridgeSSHTest(handle, target.host, Int32(target.port), 5000)
                LatencyStore.shared.report(engine: policy,
                                           rtt: ms < 0 ? nil : Double(ms) / 1000.0)
            }
            let group = DispatchGroup()
            for policy in nativePolicies {
                group.enter()
                let started = DialerRegistry.shared.probe(
                    policy: policy, host: target.host, port: UInt16(target.port)
                ) { ms in
                    LatencyStore.shared.report(engine: policy,
                                               rtt: ms.map { $0 / 1000.0 })
                    group.leave()
                }
                if !started { group.leave() }
            }
            group.wait()
            completion?()
        }
    }

    /// 探测目标：优先用配置里的 test-host，否则用公网 443。
    /// 流式代理是「按 host:port 建连」，可以直接访问公网目标。
    private func probeTarget() -> (host: String, port: Int) {
        for policy in registeredPolicies {
            if let h = probeTargets[policy] { return h }
        }
        return ("www.apple.com", 443)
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
          udp: 'udp'
        misc:
          log-level: warn
          tcp-buffer-size: 8192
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

        // hev → OS：把解密后的包交回分派器
        let source = DispatchSource.makeReadSource(fileDescriptor: bridgeFD, queue: .global())
        source.setEventHandler { [weak self] in
            guard let self, self.running else { return }
            while true {
                var buf = [UInt8](repeating: 0, count: 65536)
                let n = recv(self.bridgeFD, &buf, buf.count, MSG_DONTWAIT)
                guard n > 4 else { break }
                let pkt = Data(buf[4..<n])
                self.outbound?(pkt)
            }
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
    static let relayQueue = DispatchQueue(label: "com.alick.sdp.proxy.relay")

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
                DispatchQueue.global().async { [weak self] in
                    self?.handleSocks(client)
                }
            }
            close(fd)
        }
    }

    /// 处理一条 SOCKS5 连接：握手 → 拿目标 → 用代理拨号 → 双向转发
    private func deliverUDP(_ udp: UDPPacket.Parsed, domain: String?,
                            policy: String) {
        let source = udp.source.map(String.init).joined(separator: ".")
        let destination = udp.destination.map(String.init).joined(separator: ".")
        let key = "\(policy)|\(source):\(udp.sourcePort)|\(destination):\(udp.destinationPort)"
        let targetHost = domain ?? destination

        udpLock.lock()
        let existing = hy2UDPFlows[key]
        udpLock.unlock()
        if let existing {
            _ = existing.send(udp.payload)
            return
        }

        let hy2 = hy2Handle(for: policy)
        let hy1 = hy1Handle(for: policy)
        let xray = xrayHandle(for: policy)
        let transport: UDPFlowTransport?
        if hy2 > 0 {
            transport = GoHy2UDPTransport(proxyHandle: hy2)
        } else if hy1 > 0 {
            transport = GoHy1UDPTransport(proxyHandle: hy1)
        } else if xray > 0 {
            transport = GoXrayUDPTransport(proxyHandle: xray,
                                           targetHost: targetHost,
                                           targetPort: udp.destinationPort)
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
        if let raced = hy2UDPFlows[key] {
            udpLock.unlock()
            transport.close()
            _ = raced.send(udp.payload)
            return
        }
        created.onClose = { [weak self] in
            self?.udpLock.lock()
            self?.hy2UDPFlows.removeValue(forKey: key)
            self?.udpLock.unlock()
        }
        hy2UDPFlows[key] = created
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
        for (key, flow) in hy2UDPFlows
        where now.timeIntervalSince(flow.lastActivity) > 60 {
            stale.append(flow)
            hy2UDPFlows.removeValue(forKey: key)
        }
        udpLock.unlock()
        for flow in stale { flow.close() }
    }

    private func handleSocks(_ client: Int32) {
        defer { close(client) }

        func readExactly(_ n: Int) -> Data? {
            var out = Data()
            while out.count < n {
                var buf = [UInt8](repeating: 0, count: n - out.count)
                let got = recv(client, &buf, buf.count, 0)
                guard got > 0 else { return nil }
                out.append(contentsOf: buf[0..<got])
            }
            return out
        }

        //  greeting: VER NMETHODS METHODS...
        guard let g = readExactly(2), g[0] == 0x05 else { return }
        guard let _ = readExactly(Int(g[1])) else { return }
        _ = send(client, [0x05, 0x00] as [UInt8], 2, 0)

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
        default:
            return
        }
        guard let p = readExactly(2) else { return }
        let port = UInt16(p[0]) << 8 | UInt16(p[1])

        //  用哪个上游由随包下发的策略名决定；域名优先于 IP——交给代理
        //  去解析才能拿到就近节点，也让代理端能按域名做策略。
        let h = hint(host: host, port: port)
        let target = h?.domain ?? host
        let upstream = handle(for: h?.policy)
        let hy2 = hy2Handle(for: h?.policy)
        let native = DialerRegistry.shared.dialer(for: h?.policy)
        let xray = xrayHandle(for: h?.policy)
        let snell = snellHandle(for: h?.policy)
        let hy1 = hy1Handle(for: h?.policy)
        let ssh = sshHandle(for: h?.policy)
        guard upstream > 0 || hy2 > 0 || xray > 0 || snell > 0
                || hy1 > 0 || ssh > 0 || native != nil else {
            _ = send(client, [0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0] as [UInt8], 10, 0)
            DiagLog("没有可用上游（策略 \(h?.policy ?? "nil")）")
            return
        }
        DiagLog("上游「\(h?.policy ?? "?")」→ \(target):\(port)")

        // 原生实现优先：不经过 Go 的拨号与转发，整条连接都在 Swift 里。
        if let native {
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
            native.connect(host: target, port: port, queue: Self.relayQueue) { result in
                switch result {
                case .success(let stream):
                    _ = send(relayFD, [0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0] as [UInt8], 10, 0)
                    let relay = NativeRelay(fd: relayFD, stream: stream,
                                            queue: Self.relayQueue)
                    NativeRelay.retain(relay)
                    relay.start()
                case .failure(let e):
                    log("原生拨号失败 \(target):\(port) \(e.localizedDescription)")
                    _ = send(relayFD, [0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0] as [UInt8], 10, 0)
                    close(relayFD)
                }
            }
            return
        }

        if xray > 0 {
            let connHandle = TsbridgeXrayDial(xray, target, Int32(port), 8000)
            guard connHandle > 0 else {
                _ = send(client, [0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0] as [UInt8], 10, 0)
                DiagLog("REALITY 拨号失败 \(target):\(port)")
                return
            }
            DiagLog("已连接 (REALITY) \(target):\(port)")
            defer { TsbridgeConnClose(connHandle) }
            _ = send(client, [0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0] as [UInt8], 10, 0)
            TsbridgeProxyRelay(connHandle, client)
            return
        }

        if snell > 0 {
            let connHandle = TsbridgeSnellDial(snell, target, Int32(port), 8000)
            guard connHandle > 0 else {
                _ = send(client, [0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0] as [UInt8], 10, 0)
                DiagLog("Snell 拨号失败 \(target):\(port)")
                return
            }
            DiagLog("已连接 (Snell) \(target):\(port)")
            defer { TsbridgeConnClose(connHandle) }
            _ = send(client, [0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0] as [UInt8], 10, 0)
            TsbridgeProxyRelay(connHandle, client)
            return
        }

        if ssh > 0 {
            let connHandle = TsbridgeSSHDial(ssh, target, Int32(port), 8000)
            guard connHandle > 0 else {
                _ = send(client, [0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0] as [UInt8], 10, 0)
                DiagLog("SSH 拨号失败 \(target):\(port)")
                return
            }
            DiagLog("已连接 (SSH) \(target):\(port)")
            defer { TsbridgeConnClose(connHandle) }
            _ = send(client, [0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0] as [UInt8], 10, 0)
            TsbridgeProxyRelay(connHandle, client)
            return
        }

        if hy1 > 0 {
            let connHandle = TsbridgeHy1Dial(hy1, target, Int32(port), 8000)
            guard connHandle > 0 else {
                _ = send(client, [0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0] as [UInt8], 10, 0)
                DiagLog("Hysteria v1 拨号失败 \(target):\(port)")
                return
            }
            DiagLog("已连接 (Hysteria v1) \(target):\(port)")
            defer { TsbridgeConnClose(connHandle) }
            _ = send(client, [0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0] as [UInt8], 10, 0)
            TsbridgeProxyRelay(connHandle, client)
            return
        }

        if hy2 > 0 {
            let connHandle = TsbridgeHy2Dial(hy2, target, Int32(port), 8000)
            guard connHandle > 0 else {
                _ = send(client, [0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0] as [UInt8], 10, 0)
                DiagLog("Hysteria2 拨号失败 \(target):\(port)")
                return
            }
            DiagLog("已连接 (Hysteria2) \(target):\(port)")
            defer { TsbridgeConnClose(connHandle) }
            _ = send(client, [0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0] as [UInt8], 10, 0)
            TsbridgeProxyRelay(connHandle, client)
            return
        }

        let connHandle = TsbridgeProxyDial(upstream, target, Int32(port), 8000)
        guard connHandle > 0 else {
            _ = send(client, [0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0] as [UInt8], 10, 0)
            DiagLog("拨号失败 \(target):\(port)")
            return
        }
        DiagLog("已连接 \(target):\(port)")
        defer { TsbridgeConnClose(connHandle) }

        _ = send(client, [0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0] as [UInt8], 10, 0)

        //  双向搬运交给 Go。
        //
        //  这里不能自己起两个 DispatchQueue 做阻塞拷贝：每条连接占 2~3 个
        //  线程，而全局队列的线程数有上限。一个页面同时开十几条连接就会
        //  耗尽线程池，后续连接全部卡住——实测表现为大站超时、小站正常。
        //  Go 的 goroutine 只要几 KB，同一链路承载上千连接没有压力。
        TsbridgeProxyRelay(connHandle, client)
    }
}

/// 让 Diag.log 在这类里可用
private extension StreamProxyEngine {
    func log(_ s: String) { Diag.log("proxy", s) }
}
