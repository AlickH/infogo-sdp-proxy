import Foundation
import FlameShared
import Network
import Darwin

/// 本地 HTTP 代理，运行在 **NE 内**，只为系统代理提供入口。
///
/// ## 它解决的问题
///
/// 未解密的 HTTPS 里没有 User-Agent。客户端在使用 HTTP 代理时会在 CONNECT
/// 请求里带上 UA，这是唯一能看到明文的入口。所以想让 `USER-AGENT` 规则生效，
/// 必须有一个 HTTP 代理。
///
/// ## 为什么必须在 NE 里
///
/// 主 App 的 socket 落在 TUN 的接管范围内（includedRoutes 覆盖 0.0.0.0/0），
/// 代理自己发出的连接会被自己的隧道再接管一次，NE 无法区分「代理的上游连接」
/// 与普通流量，表现为超时——一开系统代理就全系统断网。
///
/// NE 进程在隧道之外，自身出站天然绕过自己的 TUN。见 docs/ARCHITECTURE.md。
///
/// ## 出口选择
///
/// 复用 NE 已有的两套机制，不新建路径：
/// - `RuleEngine.matchedRule` 决定这条连接属于哪个出站
/// - 流式代理只走 `DialerRegistry`（原生协议）；没有原生实现直接返回 502
/// - DIRECT 直接建连；REJECT 回 403
///
/// 隧道类引擎（WG / Tailscale）没有「给我一条流」的接口，只能收发包。
/// 它们的网段由系统代理的 exceptionList 排除，让流量继续走 TUN——功能不受
/// 影响，只是没经过这个入口。
/// 本地代理的本机设置：端口、是否允许 LAN、认证。
///
/// LAN 监听必须配认证：否则同网段任何人都能把它当开放代理。没有凭据时
/// 强制退回回环，并把原因交给调用方记日志。
struct LocalProxySettings: Equatable, Sendable {
    var httpPort: UInt16 = 11096
    var socksPort: UInt16 = 11095
    var httpBindHost: String = ""
    var socksBindHost: String = ""
    var allowLAN = false
    var restrictedToLAN = true
    var mitmExternal = false
    var username = ""
    var password = ""

    var requiresAuth: Bool { !username.isEmpty }

    /// `allowLAN` 作为局域网代理总开关（对齐 mihomo 主从语义）：
    /// - 关闭时强制回环监听 `127.0.0.1`，忽略自定义绑定地址；
    /// - 开启时若用户显式指定了非回环网卡 IP 则尊重该地址，否则监听 `0.0.0.0`。
    var effectiveHTTPBindHost: String {
        guard allowLAN else { return "127.0.0.1" }
        let h = httpBindHost.trimmingCharacters(in: .whitespacesAndNewlines)
        if !h.isEmpty, !Self.isLoopbackHost(h) {
            return h == "*" ? "0.0.0.0" : h
        }
        return "0.0.0.0"
    }

    var effectiveSOCKSBindHost: String {
        guard allowLAN else { return "127.0.0.1" }
        let h = socksBindHost.trimmingCharacters(in: .whitespacesAndNewlines)
        if !h.isEmpty, !Self.isLoopbackHost(h) {
            return h == "*" ? "0.0.0.0" : h
        }
        return "0.0.0.0"
    }

    static func isLoopbackHost(_ raw: String) -> Bool {
        let h = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            .trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
            .lowercased()
        return h == "127.0.0.1" || h == "::1" || h == "localhost"
    }

    var httpAllowsLAN: Bool { allowLAN }
    var socksAllowsLAN: Bool { allowLAN }

    static func parse(_ raw: [String: Any]?) -> (settings: LocalProxySettings,
                                                   issues: [String]) {
        var settings = LocalProxySettings()
        var issues: [String] = []
        guard let raw else { return (settings, issues) }

        func port(_ key: String, fallback: UInt16) -> UInt16 {
            guard let value = raw[key] else { return fallback }
            let number: Int?
            if let n = value as? Int { number = n }
            else if let s = value as? String { number = Int(s) }
            else { number = nil }
            guard let number, (1024...65535).contains(number) else {
                issues.append("\(key) 端口无效：\(value)（1024...65535）")
                return fallback
            }
            return UInt16(number)
        }
        settings.httpPort = port("httpPort", fallback: 11096)
        settings.socksPort = port("socksPort", fallback: 11095)
        if settings.httpPort == settings.socksPort {
            issues.append("HTTP 与 SOCKS 端口不能相同（\(settings.httpPort)）")
            settings.socksPort = settings.httpPort == 11095 ? 11096 : 11095
        }
        settings.httpBindHost = (raw["httpBindHost"] as? String ?? "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        settings.socksBindHost = (raw["socksBindHost"] as? String ?? "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        if let value = raw["allowLAN"] as? Bool { settings.allowLAN = value }
        if let value = raw["restrictedToLAN"] as? Bool { settings.restrictedToLAN = value }
        if let value = raw["mitmExternal"] as? Bool { settings.mitmExternal = value }
        settings.username = (raw["username"] as? String ?? "")
            .trimmingCharacters(in: .whitespaces)
        settings.password = raw["password"] as? String ?? ""
        return (settings, issues)
    }
}

final class LocalProxyServer: @unchecked Sendable {
    static let shared = LocalProxyServer()

    var settings = LocalProxySettings()

    /// 当前 HTTP 端口（系统代理设置与 UI 读取）。
    var httpPort: UInt16 {
        lock.lock(); defer { lock.unlock() }
        return settings.httpPort
    }

    var currentSettings: LocalProxySettings {
        lock.lock(); defer { lock.unlock() }
        return settings
    }

    /// 更新设置；监听中且端口/绑定/认证变化时自动重启监听。
    func setLocalProxySettings(_ new: LocalProxySettings) {
        let authHeader: String? = new.requiresAuth
            ? "Basic " + Data("\(new.username):\(new.password)".utf8).base64EncodedString()
            : nil
        lock.lock()
        let changed = new != settings
        settings = new
        cachedBasicAuth = authHeader
        let wasRunning = running
        lock.unlock()
        guard changed else { return }
        if wasRunning { stop(); start() }
    }

    func settingsSnapshot() -> LocalProxySettings {
        lock.lock(); defer { lock.unlock() }
        return settings
    }

    var listeners: [NWListener] = []
    var socksListeners: [NWListener] = []
    var running = false
    let lock = NSLock()
    let connQueue = DispatchQueue(label: "com.alick.flame.proxy.connections")
    var activeConnections = 0
    #if os(macOS)
    static let maxConnections = 1024
    #else
    static let maxConnections = 256
    #endif
    static let headerTimeout: TimeInterval = 10

    /// 规则引擎与 UA 规则由 `MergedProvider` 注入：它们在启动隧道时才有，
    /// 而且必须与 TUN 路径用**同一份**——两条路径判定不一致会让同一个域名
    /// 一会儿走隧道一会儿走代理。
    var ruleEngine: RuleEngine?
    var userAgentRules: [UserAgentRules.Rule]?
    /// 按需把域名解析成真实 IPv4，供 IP-CIDR/GEOIP 规则使用。
    var resolveDirect: ((String) -> UInt32?)?
    struct ResolvedIP { let ip: UInt32; let atNs: UInt64 }
    var resolvedIPs: [String: ResolvedIP] = [:]
    var resolvedMisses: [String: UInt64] = [:]
    let resolveLock = NSLock()
    /// 与 TUN 共用的 skip-proxy / 直连路由。命中后这条本地代理请求
    /// 直接走物理网卡，不交给隧道/代理规则。
    var skipProxy: [String] = []
    var directRoutes: [String] = []
    /// 预编译 skip-proxy + directRoutes 索引，避免每条连接重解析 CIDR 与字符串。
    var skipMatcher = SkipMatcher.empty
    /// Surge `exclude-simple-hostnames`：单标签主机名直接走 DIRECT。
    var excludeSimpleHostnames: Bool = false
    /// Surge `udp-policy-not-supported-behaviour`：节点不支持 UDP 时的兜底行为。
    var udpNotSupportedBehaviour: UDPNotSupportedBehaviour = .reject
    /// Surge `block-quic`：全局 QUIC 屏蔽模式及按策略屏蔽的节点名集合。
    var quicBlockMode: QUICBlockMode = .perPolicy
    var quicBlockPolicies: Set<String> = []
    /// 显式禁用 UDP 转发的节点名集合（`udp = false`）。
    var udpDisabledPolicies: Set<String> = []
    /// 缓存 Basic 认证期望值，避免每个 HTTP 请求重复做 Base64 编码。
    var cachedBasicAuth: String?

    /// 通过局域网代理（HTTP/SOCKS5）接入的非回环客户端记录。
    struct LANClientRecord {
        let ip: String
        let firstSeen: TimeInterval
        var lastSeen: TimeInterval
        var activeConnections: Int
        var totalConnections: Int
        var bytesIn: UInt64
        var bytesOut: UInt64
        var protocols: Set<String>
        var deviceHint: String?
        var lastUserAgent: String?
    }
    let lanClientsLock = NSLock()
    var lanClients: [String: LANClientRecord] = [:]
    static let maxLANClients = 64
    static let lanClientOnlineWindow: TimeInterval = 30

    /// 注入当前生效的规则与 UA 规则。隧道重建时重新注入。
    /// MITM 运行时（与 TUN 入口共用同一个实例，见 MergedProvider）。
    var mitmRuntime: MITMRuntime?

    /// 注入 MITM 运行时。传 nil 关闭。
    func setMITMRuntime(_ runtime: MITMRuntime?) {
        lock.lock(); defer { lock.unlock() }
        mitmRuntime = runtime
    }

    /// Smart 策略组透明故障转移解析器。
    var smartFailoverResolver: (@Sendable (String, String?, UInt32?, Set<String>) -> String?)?

    func setSmartFailoverResolver(
        _ resolver: (@Sendable (String, String?, UInt32?, Set<String>) -> String?)?
    ) {
        lock.lock(); defer { lock.unlock() }
        smartFailoverResolver = resolver
    }

    func nextSmartFailover(group: String, domain: String?, realIP: UInt32?,
                           excluding: Set<String>) -> String? {
        lock.lock()
        let fn = smartFailoverResolver
        lock.unlock()
        return fn?(group, domain, realIP, excluding)
    }

    func configure(ruleEngine: RuleEngine?, uaRules: [UserAgentRules.Rule]?,
                   skipProxy: [String] = [], directRoutes: [String] = [],
                   excludeSimpleHostnames: Bool = false,
                   udpNotSupportedBehaviour: UDPNotSupportedBehaviour = .reject,
                   quicBlockMode: QUICBlockMode = .perPolicy,
                   quicBlockPolicies: Set<String> = [],
                   udpDisabledPolicies: Set<String> = [],
                   resolveDirect: ((String) -> UInt32?)? = nil) {
        let compiledSkip = SkipMatcher(skipProxy: skipProxy, directRoutes: directRoutes)
        lock.lock()
        self.ruleEngine = ruleEngine
        self.userAgentRules = uaRules
        self.skipProxy = skipProxy
        self.directRoutes = directRoutes
        self.skipMatcher = compiledSkip
        self.excludeSimpleHostnames = excludeSimpleHostnames
        self.udpNotSupportedBehaviour = udpNotSupportedBehaviour
        self.quicBlockMode = quicBlockMode
        self.quicBlockPolicies = quicBlockPolicies
        self.udpDisabledPolicies = udpDisabledPolicies
        lock.unlock()
        resolveLock.lock()
        self.resolveDirect = resolveDirect
        resolveLock.unlock()
    }

    func updateRuleEngine(_ ruleEngine: RuleEngine?, uaRules: [UserAgentRules.Rule]?) {
        lock.lock()
        self.ruleEngine = ruleEngine
        self.userAgentRules = uaRules
        lock.unlock()
    }

    init() {}

    /// 407 响应：LAN 模式必须带凭据。
    static let proxyAuthRequired = Data(
        ("HTTP/1.1 407 Proxy Authentication Required\r\n"
         + "Proxy-Authenticate: Basic realm=\"SDP\"\r\n"
         + "Content-Length: 0\r\nConnection: close\r\n\r\n").utf8)
    static let httpHeaderSeparator = Data([0x0D, 0x0A, 0x0D, 0x0A])
    static let http200Established = Data("HTTP/1.1 200 Connection Established\r\n\r\n".utf8)
    static let http400BadRequest = Data("HTTP/1.1 400 Bad Request\r\n\r\n".utf8)

    /// 配置了凭据就校验 `Proxy-Authorization: Basic ...`。
    func authorizedHTTP(_ lines: [String]) -> Bool {
        let expected: String?
        lock.lock()
        if !settings.requiresAuth {
            lock.unlock()
            return true
        }
        if let cached = cachedBasicAuth {
            expected = cached
        } else {
            let computed = "Basic " + Data("\(settings.username):\(settings.password)".utf8)
                .base64EncodedString()
            cachedBasicAuth = computed
            expected = computed
        }
        lock.unlock()
        guard let expected else { return true }
        for line in lines {
            guard let value = Self.asciiHeaderValue(line, lowerName: "proxy-authorization") else { continue }
            return value == expected
        }
        return false
    }

    // MARK: - 生命周期

    func start() {
        lock.lock()
        guard !running else { lock.unlock(); return }
        running = true
        let box = settings
        lock.unlock()

        guard let p = NWEndpoint.Port(rawValue: box.httpPort) else {
            lock.lock(); running = false; lock.unlock()
            return
        }
        let bindHost = box.effectiveHTTPBindHost
        let hosts: [String]
        if bindHost == "0.0.0.0" || bindHost == "::" {
            hosts = ["0.0.0.0", "::"]
        } else if LocalProxySettings.isLoopbackHost(bindHost) {
            hosts = ["127.0.0.1", "::1"]
        } else {
            // 指定特定网卡 IP 时，同时保留 127.0.0.1 以保证 macOS 系统代理（127.0.0.1:port）始终可用
            hosts = [bindHost, "127.0.0.1"]
        }
        let allowsLAN = box.httpAllowsLAN
        for host in hosts {
            let params = NWParameters.tcp
            params.allowLocalEndpointReuse = true
            params.requiredLocalEndpoint = .hostPort(host: NWEndpoint.Host(host), port: p)
            guard let listener = try? NWListener(using: params) else {
                Diag.log("proxy", "本地代理监听 \(host):\(box.httpPort) 失败")
                continue
            }
            listener.stateUpdateHandler = { state in
                if case .failed(let e) = state {
                    Diag.log("proxy", "本地代理监听失败：\(e.localizedDescription)")
                }
            }
            listener.newConnectionHandler = { [weak self] conn in
                let remote = conn.currentPath?.remoteEndpoint ?? conn.endpoint
                if !allowsLAN, !Self.isLoopback(remote) {
                    Diag.log("proxy", "拒绝非回环来源：\(conn.endpoint)")
                    conn.cancel()
                    return
                }
                if allowsLAN, box.restrictedToLAN, !Self.isPrivateOrLoopback(remote) {
                    Diag.log("proxy", "拒绝非局域网来源（proxy-restricted-to-lan）：\(conn.endpoint)")
                    conn.cancel()
                    return
                }
                conn.start(queue: .global())
                self?.handle(conn)
            }
            listener.start(queue: .global())
            lock.lock(); listeners.append(listener); lock.unlock()
            Diag.log("proxy", "本地 HTTP 代理监听 \(host):\(box.httpPort)"
                     + (allowsLAN ? "（LAN）" : ""))
        }
        lock.lock()
        let up = !listeners.isEmpty
        if !up { running = false }
        lock.unlock()
        if !up {
            Diag.log("proxy", "本地代理没有可用的 loopback 监听")
        } else {
            startSocks5()
        }
    }

    func stop() {
        lock.lock()
        guard running else { lock.unlock(); return }
        running = false
        let current = listeners
        let socks = socksListeners
        listeners = []
        socksListeners = []
        lock.unlock()
        for listener in current { listener.cancel() }
        for listener in socks { listener.cancel() }
        Diag.log("proxy", "本地 HTTP/SOCKS5 代理已停止")
    }

    // MARK: - 连接处理

    func handle(_ conn: NWConnection) {
        var allowed = false
        connQueue.sync {
            if activeConnections < Self.maxConnections {
                activeConnections += 1
                allowed = true
            }
        }
        guard allowed else {
            conn.cancel()
            return
        }

        let lanClientIP = Self.externalClientIP(from: conn.currentPath?.remoteEndpoint ?? conn.endpoint)
        if let ip = lanClientIP {
            recordLANClientConnect(ip: ip, proto: "HTTP")
        }

        Task {
            defer {
                connQueue.sync { activeConnections -= 1 }
                if let ip = lanClientIP {
                    recordLANClientDisconnect(ip: ip)
                }
            }
            let client = SocketStream(conn: conn)
            let timeout = DispatchWorkItem { conn.cancel() }
            DispatchQueue.global().asyncAfter(deadline: .now() + Self.headerTimeout,
                                             execute: timeout)
            defer { timeout.cancel() }
            var methodLabel = "CONNECT"
            do {
                let head = try await readHTTPHeaders(client)
                // 头部已读完，后面的 relay 可能持续几分钟；不能让它被
                // 10 秒的“头部读取超时”误杀。
                timeout.cancel()
                // readHTTPHeaders 可能把紧跟头部的请求体也读进来（POST
                // 常见：headers + body 在同一个 TCP 段）。必须先把它
                // 原样转给上游，否则上游只收到头、body 永久丢失。
                guard let range = head.range(of: Self.httpHeaderSeparator) else {
                    try? await client.send(Self.http400BadRequest)
                    conn.cancel()
                    return
                }
                let headerData = head[..<range.upperBound]
                let earlyBody = head[range.upperBound...]
                guard let text = String(data: headerData, encoding: .utf8) else {
                    conn.cancel(); return
                }
                let lines = text.components(separatedBy: "\r\n")
                guard let first = lines.first else { conn.cancel(); return }
                let parts = first.split(separator: " ")
                guard parts.count >= 2 else { conn.cancel(); return }
                let method = String(parts[0])
                let target = String(parts[1])
                let inbound = settingsSnapshot()
                let clientLocalAddr = Self.normalizedClientAddress(
                    from: conn.currentPath?.remoteEndpoint ?? conn.endpoint)

                // 轻量 CA 扫码下载：仅局域网代理开启且 mitmExternal 时暴露。
                // 证书本身公开、不走代理认证（手机浏览器无法带 Proxy-Authorization），
                // 监听层已按 restrictedToLAN 做来源限制；关闭任一开关即不可见（落回 400）。
                if (method == "GET" || method == "HEAD"),
                   target == "/ca.cer" || target.hasPrefix("/ca.cer?"),
                   inbound.allowLAN, inbound.mitmExternal {
                    if await serveCACertificate(client: client, method: method) {
                        conn.cancel()
                        return
                    }
                    try? await client.send(Data("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".utf8))
                    conn.cancel()
                    return
                }

                if !authorizedHTTP(lines) {
                    try? await client.send(Self.proxyAuthRequired)
                    Diag.log("proxy", "[HTTP] 认证失败：\(target)")
                    conn.cancel()
                    return
                }

                if method != "CONNECT" {
                    methodLabel = "HTTP"
                    // 明文 HTTP：客户端发 absolute-form（GET http://host/path）。
                    // 转成 origin-form 后直接转发，响应也原样回给客户端。
                    guard let req = Self.parseHTTPProxyTarget(target) else {
                        try? await client.send(Self.http400BadRequest)
                        conn.cancel(); return
                    }
                    let ua = Self.userAgent(from: lines)
                    if let ip = lanClientIP, let ua {
                        recordLANClientUserAgent(ip: ip, ua: ua)
                    }
                    let meta = try await openUpstreamWithMeta(host: req.host, port: req.port,
                                                              userAgent: ua,
                                                              inType: "HTTP",
                                                              inPort: inbound.httpPort,
                                                              localAddress: clientLocalAddr)
                    let upstream = meta.stream
                    var handedOff = false
                    defer { if !handedOff { upstream.cancel() } }
                    let head = Self.rewritePlainHTTPHead(lines: lines, path: req.path,
                                                          authority: req.authority)
                    guard !head.isEmpty else {
                        try? await client.send(Self.http400BadRequest)
                        conn.cancel(); return
                    }
                    try await upstream.send(Data(head.utf8))
                    if !earlyBody.isEmpty {
                        try await upstream.send(earlyBody)
                    }
                    let localInitialEvents: [(String, String)] = [
                        ("Connection", "Handled by Local HTTP Proxy (:\(inbound.httpPort))"),
                        ("Rule", meta.group.map { "Policy: \($0) → \(meta.policy)" } ?? "Policy: \(meta.policy)"),
                        ("Proxy", meta.isProxy ? "Connected via「\(meta.policy)」→ \(req.host):\(req.port)" : "Direct connected to \(req.host):\(req.port)"),
                    ]
                    let remoteInfo = initialRemoteAndCountry(host: req.host, realIP: meta.realIP)
                    let reqID = RequestLog.shared.begin(
                        host: req.host, port: req.port, rule: nil,
                        group: meta.group, policy: meta.policy,
                        kind: meta.isProxy ? "stream" : "direct", proto: "HTTP",
                        localAddress: clientLocalAddr,
                        remoteAddress: remoteInfo.remote,
                        country: remoteInfo.country,
                        initialEvents: localInitialEvents,
                        isLocalProxy: true)
                    backfillRemoteInfoIfNeeded(reqID: reqID, host: req.host, needsResolve: remoteInfo.needsResolve)
                    let mitmSnap = mitmRuntimeSnapshot()
                    let maskSensitive = mitmSnap?.capture.headerPolicy.maskSensitive ?? true
                    let httpTap = PlainHTTPPreviewTap(
                        store: TransactionStore.shared,
                        connectionID: reqID,
                        host: req.host,
                        port: req.port,
                        rule: nil,
                        group: meta.group,
                        policy: meta.policy,
                        headerPolicy: HeaderPolicy(enabled: true, maskSensitive: maskSensitive),
                        bodyPreviewEnabled: mitmSnap?.isBodyPreviewEnabled ?? false,
                        onHTTPInfo: { txID, httpMethod, url, status, ct in
                            RequestLog.shared.setHTTPInfo(reqID, transactionID: txID,
                                                          method: httpMethod, url: url,
                                                          status: status, contentType: ct)
                        })
                    _ = httpTap.feedClient(Data(head.utf8))
                    if !earlyBody.isEmpty { _ = httpTap.feedClient(earlyBody) }
                    Diag.log("proxy", "[HTTP] \(method) \(req.authority)\(req.path) UA=\(ua ?? "-")")
                    handedOff = true
                    await relayStreams(client, upstream,
                                       isProxy: meta.isProxy,
                                       groupName: meta.group,
                                       policyName: meta.policy,
                                       onClientPayload: { [weak self] data in
                                           if let ip = lanClientIP { self?.touchLANClientActivity(ip: ip) }
                                           _ = httpTap.feedClient(data)
                                       },
                                       onServerPayload: { [weak self] data in
                                           if let ip = lanClientIP { self?.touchLANClientActivity(ip: ip) }
                                           _ = httpTap.feedServer(data)
                                       },
                                       onFinish: { [weak self] down, up in
                                           if let ip = lanClientIP {
                                               self?.recordLANClientTraffic(ip: ip, bytesIn: down, bytesOut: up)
                                           }
                                           httpTap.finish(bytesUp: up, bytesDown: down, error: nil)
                                           RequestLog.shared.finish(reqID, bytesIn: down, bytesOut: up, error: nil)
                                       })
                    return
                }

                guard let authority = Self.parseAuthority(target) else {
                    try? await client.send(Self.http400BadRequest)
                    conn.cancel(); return
                }
                let host = authority.host
                let port = authority.port
                let ua = Self.userAgent(from: lines)
                if let ip = lanClientIP, let ua {
                    recordLANClientUserAgent(ip: ip, ua: ua)
                }

                // MITM：系统代理入口与 TUN 共用同一份 host list。
                //
                // 必须在回 200 之后才能拿到 ClientHello（客户端看到 200 才开始
                // 握手），所以这里先回 200，再用 socketpair 把 NWConnection
                // 桥到 fd 上做裁决；判为透传时 fd 上字节一个不少，继续走普通隧道。
                let isLoopbackClient = Self.isLoopback(conn.currentPath?.remoteEndpoint ?? conn.endpoint)
                let allowMITMForClient = isLoopbackClient || inbound.mitmExternal
                if allowMITMForClient,
                   let mitm = mitmRuntimeSnapshot(),
                   mitm.shouldIntercept(host: host, port: port) {
                    try await client.send(Self.http200Established)
                    guard let bridge = NWConnectionFD(conn, earlyData: earlyBody) else {
                        conn.cancel(); return
                    }
                    defer { bridge.close() }

                    let decision = mitm.decideInterception(clientFD: bridge.fd,
                                                           host: host, port: port)
                    if case .passthrough(let reason) = decision {
                        Diag.log("proxy", "[CONNECT] MITM 跳过 \(host):\(port)：\(reason)")
                        do {
                            let meta = try await openUpstreamWithMeta(host: host, port: port,
                                                                      userAgent: ua,
                                                                      inType: "HTTP",
                                                                      inPort: inbound.httpPort,
                                                                      localAddress: clientLocalAddr)
                            var handedOff = false
                            defer { if !handedOff { meta.stream.cancel() } }
                            let remoteInfo = initialRemoteAndCountry(host: host, realIP: meta.realIP)
                            let reqID = RequestLog.shared.begin(
                                host: host, port: port, rule: nil,
                                group: meta.group, policy: meta.policy,
                                kind: meta.isProxy ? "stream" : "direct",
                                proto: port == 443 ? "HTTPS" : "HTTP",
                                localAddress: clientLocalAddr,
                                remoteAddress: remoteInfo.remote,
                                country: remoteInfo.country,
                                isLocalProxy: true)
                            backfillRemoteInfoIfNeeded(reqID: reqID, host: host, needsResolve: remoteInfo.needsResolve)
                            handedOff = true
                            await relay(FDByteStream(fd: bridge.fd), meta.stream)
                            RequestLog.shared.finish(reqID, bytesIn: 0, bytesOut: 0, error: nil)
                        } catch {
                            Diag.log("proxy", "[CONNECT] 透传拨号失败 \(host):\(port)：\(error)")
                            conn.cancel()
                        }
                        return
                    }

                    Diag.log("proxy", "[CONNECT] MITM 接管 \(host):\(port)")
                    let mitmRemoteInfo = initialRemoteAndCountry(host: host, realIP: nil)
                    // 连接池出口标识取规划出的策略名；直连规划没有策略名，传 nil。
                    // 规划失败（拒绝/需隧道）时也传 nil，真正的拨号由 dial 闭包
                    // 重新规划并明确失败，不能在这里提前拦掉已回 200 的连接。
                    var poolEgressID: String?
                    if let egressPlan = try? await plan(host: host, port: port,
                                                        userAgent: ua,
                                                        inType: "HTTP",
                                                        inPort: inbound.httpPort),
                       case .stream(let policy, _, _) = egressPlan {
                        poolEgressID = policy
                    }
                    let ok = await mitm.intercept(
                        clientFD: bridge.fd, host: host, port: port,
                        localAddress: clientLocalAddr,
                        remoteAddress: mitmRemoteInfo.remote,
                        country: mitmRemoteInfo.country,
                        poolEgressID: poolEgressID,
                        sourcePort: Self.sourcePort(
                            from: conn.currentPath?.remoteEndpoint ?? conn.endpoint),
                        dialUpstream: mitmUpstreamDialer(userAgent: ua,
                                                         inPort: inbound.httpPort))
                    if !ok {
                        Diag.log("proxy", "[CONNECT] MITM 接管失败 \(host):\(port)")
                    }
                    conn.cancel()
                    return
                }

                let meta = try await openUpstreamWithMeta(host: host, port: port, userAgent: ua,
                                                          inType: "HTTP",
                                                          inPort: inbound.httpPort,
                                                          localAddress: clientLocalAddr)
                let upstream = meta.stream
                var handedOff = false
                defer { if !handedOff { upstream.cancel() } }
                try await client.send(Self.http200Established)
                if !earlyBody.isEmpty {
                    try await upstream.send(earlyBody)
                }
                let connectEvents: [(String, String)] = [
                    ("Connection", "Handled by Local HTTP Proxy (:\(inbound.httpPort))"),
                    ("Rule", meta.group.map { "Policy: \($0) → \(meta.policy ?? "DIRECT")" } ?? "Policy: \(meta.policy ?? "DIRECT")"),
                    ("Proxy", meta.isProxy ? "Connected via「\(meta.policy ?? "")」→ \(host):\(port)" : "Direct connected to \(host):\(port)"),
                ]
                let remoteInfo = initialRemoteAndCountry(host: host, realIP: meta.realIP)
                let reqID = RequestLog.shared.begin(
                    host: host, port: port, rule: nil,
                    group: meta.group, policy: meta.policy,
                    kind: meta.isProxy ? "stream" : "direct",
                    proto: port == 443 ? "HTTPS" : "HTTP",
                    localAddress: clientLocalAddr,
                    remoteAddress: remoteInfo.remote,
                    country: remoteInfo.country,
                    initialEvents: connectEvents,
                    isLocalProxy: true)
                backfillRemoteInfoIfNeeded(reqID: reqID, host: host, needsResolve: remoteInfo.needsResolve)
                let touchActivity = makeLANActivityToucher(ip: lanClientIP)
                handedOff = true
                await relayStreams(client, upstream,
                                   isProxy: meta.isProxy,
                                   groupName: meta.group,
                                   policyName: meta.policy,
                                   onClientPayload: touchActivity,
                                   onServerPayload: touchActivity,
                                   onFinish: { [weak self] down, up in
                                       if let ip = lanClientIP {
                                           self?.recordLANClientTraffic(ip: ip, bytesIn: down, bytesOut: up)
                                       }
                                       RequestLog.shared.finish(reqID, bytesIn: down, bytesOut: up, error: nil)
                                   })
            } catch {
                if case LocalProxyError.rejected(let rejectPolicy) = error {
                    Diag.log("proxy", "[\(methodLabel)] 被规则拒绝（\(rejectPolicy.rawValue)）")
                    switch rejectPolicy {
                    case .drop:
                        // 静默丢弃：不发送任何 HTTP 响应，等待客户端超时或主动断开
                        try? await Task.sleep(nanoseconds: 30_000_000_000)
                    case .tinygif where methodLabel == "HTTP":
                        try? await client.send(RejectResponder.tinyGIFHTTPResponse)
                    case .tinygif, .reject, .noDrop:
                        let payload = methodLabel == "HTTP"
                            ? RejectResponder.httpRejectResponse()
                            : RejectResponder.forbiddenHTTPResponse
                        try? await client.send(payload)
                    }
                    conn.cancel()
                    return
                }
                let needsTunnel = (error as? LocalProxyError) == .needsTunnel
                Diag.log("proxy", "[\(methodLabel)] \(needsTunnel ? "目标属于隧道引擎" : "失败")：\(error)")
                let status = Self.httpStatus(for: error)
                try? await client.send(Data(("HTTP/1.1 " + status + "\r\n\r\n").utf8))
                conn.cancel()
            }
        }
    }

    // MARK: - 局域网代理共享客户端追踪

    /// 提取并规范化客户端地址（去掉 ::ffff: 与 %scope，确保 IPv4 格式干净）。
    static func normalizedClientAddress(from endpoint: NWEndpoint?) -> String? {
        guard case let .hostPort(host, port)? = endpoint else { return nil }
        var text = "\(host)"
        if let pct = text.firstIndex(of: "%") {
            text = String(text[..<pct])
        }
        if text.lowercased().hasPrefix("::ffff:") {
            text = String(text.dropFirst(7))
        }
        guard !text.isEmpty else { return nil }
        if text.contains(":") {
            return "[\(text)]:\(port.rawValue)"
        }
        return "\(text):\(port.rawValue)"
    }

    /// 导出 MITM CA 证书（DER）供局域网真机扫码下载安装。无可用 CA 时返回 false。
    func serveCACertificate(client: SocketStream, method: String) async -> Bool {
        guard let path = mitmRuntimeSnapshot()?.caCertificatePath,
              let pem = try? Data(contentsOf: URL(fileURLWithPath: path)), !pem.isEmpty,
              let der = MITMTLSCertificateDERFromPEM(pem, nil), !der.isEmpty else {
            return false
        }
        let head = "HTTP/1.1 200 OK\r\n"
            + "Content-Type: application/x-x509-ca-cert\r\n"
            + "Content-Disposition: attachment; filename=\"flame-ca.cer\"\r\n"
            + "Content-Length: \(der.count)\r\n"
            + "Connection: close\r\n\r\n"
        try? await client.send(Data(head.utf8))
        if method != "HEAD" {
            try? await client.send(der)
        }
        return true
    }

    /// 客户端源端口，供 MITM 事务进程归因与 PROCESS 规则反查。
    static func sourcePort(from endpoint: NWEndpoint?) -> UInt16? {
        guard case let .hostPort(_, port)? = endpoint else { return nil }
        return port.rawValue
    }

    /// 从 NWEndpoint 提取非回环客户端 IP；回环或无法解析时返回 nil。
    static func externalClientIP(from endpoint: NWEndpoint?) -> String? {
        guard case let .hostPort(host, _)? = endpoint else { return nil }
        var text = "\(host)"
        if let pct = text.firstIndex(of: "%") {
            text = String(text[..<pct])
        }
        if text.lowercased().hasPrefix("::ffff:") {
            text = String(text.dropFirst(7))
        }
        guard !text.isEmpty else { return nil }
        if text == "127.0.0.1" || text == "::1" || text == "localhost" || text.hasPrefix("127.") {
            return nil
        }
        return text
    }

    func recordLANClientConnect(ip: String, proto: String) {
        let now = Date().timeIntervalSince1970
        lanClientsLock.lock()
        if var rec = lanClients[ip] {
            rec.lastSeen = now
            rec.activeConnections += 1
            rec.totalConnections += 1
            rec.protocols.insert(proto)
            lanClients[ip] = rec
        } else {
            if lanClients.count >= Self.maxLANClients,
               let victim = lanClients.values
                .filter({ $0.activeConnections == 0 })
                .min(by: { $0.lastSeen < $1.lastSeen }) {
                lanClients.removeValue(forKey: victim.ip)
            }
            lanClients[ip] = LANClientRecord(
                ip: ip,
                firstSeen: now,
                lastSeen: now,
                activeConnections: 1,
                totalConnections: 1,
                bytesIn: 0,
                bytesOut: 0,
                protocols: [proto],
                deviceHint: nil,
                lastUserAgent: nil
            )
        }
        lanClientsLock.unlock()
    }

    func recordLANClientDisconnect(ip: String) {
        lanClientsLock.lock()
        if var rec = lanClients[ip] {
            rec.activeConnections = max(0, rec.activeConnections - 1)
            lanClients[ip] = rec
        }
        lanClientsLock.unlock()
    }

    func makeLANActivityToucher(ip: String?) -> (@Sendable (Data) -> Void)? {
        guard let ip else { return nil }
        return { [weak self] _ in
            self?.touchLANClientActivity(ip: ip)
        }
    }

    /// 长连接持续传输数据时刷新活跃时间（按 1 秒节流，避免高频写锁竞争）。
    func touchLANClientActivity(ip: String) {
        let now = Date().timeIntervalSince1970
        lanClientsLock.lock()
        if var rec = lanClients[ip], (now - rec.lastSeen) >= 1.0 {
            rec.lastSeen = now
            lanClients[ip] = rec
        }
        lanClientsLock.unlock()
    }

    func recordLANClientTraffic(ip: String, bytesIn: UInt64, bytesOut: UInt64) {
        guard bytesIn > 0 || bytesOut > 0 else { return }
        lanClientsLock.lock()
        if var rec = lanClients[ip] {
            rec.bytesIn &+= bytesIn
            rec.bytesOut &+= bytesOut
            lanClients[ip] = rec
        }
        lanClientsLock.unlock()
    }

    func recordLANClientUserAgent(ip: String, ua: String) {
        let trimmed = ua.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        let hint = Self.inferDeviceHint(from: trimmed)
        lanClientsLock.lock()
        if var rec = lanClients[ip] {
            if rec.lastUserAgent == nil || hint != nil {
                rec.lastUserAgent = String(trimmed.prefix(180))
            }
            if let hint {
                if rec.deviceHint == nil || Self.deviceHintPriority(hint) > Self.deviceHintPriority(rec.deviceHint!) {
                    rec.deviceHint = hint
                }
            }
            lanClients[ip] = rec
        }
        lanClientsLock.unlock()
    }

    func snapshotLANClients() -> [[String: Any]] {
        let now = Date().timeIntervalSince1970
        lanClientsLock.lock()
        let records = Array(lanClients.values)
        lanClientsLock.unlock()
        let sorted = records.sorted { lhs, rhs in
            let lOnline = (now - lhs.lastSeen) < Self.lanClientOnlineWindow
            let rOnline = (now - rhs.lastSeen) < Self.lanClientOnlineWindow
            if lOnline != rOnline { return lOnline }
            return lhs.ip.localizedStandardCompare(rhs.ip) == .orderedAscending
        }
        return sorted.map { rec in
            let online = (now - rec.lastSeen) < Self.lanClientOnlineWindow
            var dict: [String: Any] = [
                "ip": rec.ip,
                "firstSeen": rec.firstSeen,
                "lastSeen": rec.lastSeen,
                "activeConnections": rec.activeConnections,
                "totalConnections": rec.totalConnections,
                "bytesIn": rec.bytesIn,
                "bytesOut": rec.bytesOut,
                "protocols": rec.protocols.sorted(),
                "online": online,
            ]
            if let hint = rec.deviceHint { dict["deviceHint"] = hint }
            if let ua = rec.lastUserAgent { dict["lastUserAgent"] = ua }
            return dict
        }
    }

    func clearOfflineLANClients() {
        let now = Date().timeIntervalSince1970
        lanClientsLock.lock()
        lanClients = lanClients.filter { _, rec in
            (now - rec.lastSeen) < Self.lanClientOnlineWindow
        }
        lanClientsLock.unlock()
    }

    /// 剥离 `Connection` / `Proxy-Connection` 并强制写入 `Connection: close`，
    /// 防止明文 HTTP Keep-Alive 第二条请求泄露 `Proxy-Authorization` 或错路由到第一个上游。
    private static func rewritePlainHTTPHead(lines: [String], path: String,
                                           authority: String) -> String {
        var filtered: [String] = []
        filtered.reserveCapacity(lines.count)
        if let first = lines.first {
            filtered.append(first)
        }
        for line in lines.dropFirst() {
            guard !line.isEmpty else { continue }
            if let colon = line.firstIndex(of: ":") {
                let name = line[..<colon].trimmingCharacters(in: .whitespaces).lowercased()
                if name == "connection" || name == "proxy-connection" {
                    continue
                }
            }
            filtered.append(line)
        }
        let rewritten = rewriteHTTPHead(lines: filtered, path: path, authority: authority)
        guard !rewritten.isEmpty else { return "" }
        // 注意：Swift String 中 "\r\n" 是单个 Character（grapheme cluster），不能用 dropLast(4)（会多切掉最后两个有效字符）。
        if rewritten.hasSuffix("\r\n\r\n") {
            return String(decoding: rewritten.utf8.dropLast(4), as: UTF8.self) + "\r\nConnection: close\r\n\r\n"
        }
        return rewritten + "Connection: close\r\n\r\n"
    }

    func removeLANClient(ip: String) {
        lanClientsLock.lock()
        lanClients.removeValue(forKey: ip)
        lanClientsLock.unlock()
    }

    private static func deviceHintPriority(_ hint: String) -> Int {
        switch hint {
        case "iPhone", "iPad", "Apple TV", "Apple Watch", "Mac", "HarmonyOS": return 3
        case "Android", "Windows", "Linux", "Nintendo Switch", "PlayStation": return 2
        default: return 1
        }
    }

    private static func inferDeviceHint(from ua: String) -> String? {
        let lower = ua.lowercased()
        if lower.contains("iphone") { return "iPhone" }
        if lower.contains("ipad") { return "iPad" }
        if lower.contains("appletv") || lower.contains("apple tv") { return "Apple TV" }
        if lower.contains("watchos") || lower.contains("watch,") { return "Apple Watch" }
        if lower.contains("harmonyos") || lower.contains("openharmony") { return "HarmonyOS" }
        if lower.contains("android") { return "Android" }
        if lower.contains("macintosh") || lower.contains("mac os x") || lower.contains("macos") { return "Mac" }
        if lower.contains("windows nt") || lower.contains("win64") || lower.contains("win32") { return "Windows" }
        if lower.contains("nintendo switch") { return "Nintendo Switch" }
        if lower.contains("playstation") { return "PlayStation" }
        if lower.contains("linux") || lower.contains("ubuntu") || lower.contains("x11;") { return "Linux" }
        if lower.contains("darwin/") || lower.contains("cfnetwork/") { return "Apple 设备" }
        return nil
    }

}

enum LocalProxyError: Error, Equatable {
    case badRequest
    case rejected(RejectPolicy)
    /// 目标属于隧道类引擎，无法从这条路径接管
    case needsTunnel
    case noDialer
}

extension LocalProxyServer {
    /// MITM 上游拨号闭包：HTTP CONNECT 与 SOCKS5 两个入口共用同一份出口逻辑，
    /// 避免一处改了出口选择、另一处解密后的上游还走旧路径。
    /// 请求级规则覆盖（override 为具名策略）优先用原生拨号器；
    /// override == "DIRECT" 强制直连；其余按规则规划走 `openUpstreamStream`。
    func mitmUpstreamDialer(userAgent: String?, inPort: UInt16)
        -> @Sendable (String, UInt16, String?) async throws -> ProxyStream {
        { [weak self] upstreamHost, upstreamPort, override in
            guard let self else {
                throw DialerError.transport("本地代理已释放，无法为 MITM 拨号")
            }
            if override == "DIRECT" {
                return try await self.directStream(host: upstreamHost,
                                                   port: upstreamPort)
            }
            if let override,
               DialerRegistry.shared.dialer(for: override) != nil {
                return try await self.dialStreamProxy(
                    policy: override, host: upstreamHost,
                    port: upstreamPort)
            }
            return try await self.openUpstreamStream(
                host: upstreamHost, port: upstreamPort, userAgent: userAgent,
                inType: "MITM", inPort: inPort)
        }
    }
}

/// 握手完成后的统一数据面转发：优先解包成原生 `ProxyStream` 走回调驱动的
/// `ProxyStreamRelay`（零每块 Task/Continuation 分配），其他流类型回退到 `relay`。
func relayStreams(_ client: ByteStream, _ upstream: ByteStream,
                  isProxy: Bool = false, groupName: String? = nil, policyName: String? = nil,
                  onClientPayload: (@Sendable (Data) -> Void)? = nil,
                  onServerPayload: (@Sendable (Data) -> Void)? = nil,
                  onFinish: (@Sendable (_ down: UInt64, _ up: UInt64) -> Void)? = nil) async {
    func unwrap(_ s: ByteStream) -> ProxyStream? {
        if let bridge = s as? ProxyStreamBridge { return bridge.rawStream }
        if let sock = s as? SocketStream { return NWConnectionStream(sock.conn) }
        return nil
    }
    if let a = unwrap(client), let b = unwrap(upstream) {
        let start = Date()
        let onFirstByte: (@Sendable () -> Void)?
        let onNoDataTimeout: (@Sendable () -> Void)?
        let onZeroReplyClose: (@Sendable () -> Void)?
        let noDataTimeout: TimeInterval
        if isProxy, let policy = policyName {
            noDataTimeout = 8.0
            onFirstByte = {
                let ms = max(1, Int(Date().timeIntervalSince(start) * 1000))
                LatencyStore.shared.recordSuccess(policy, connectMs: ms)
                LatencyStore.shared.recordFirstByte(policy, firstByteMs: ms)
            }
            let protoLabel = DialerRegistry.shared.dialer(for: policy)?.protocolLabel ?? "proxy"
            onNoDataTimeout = {
                ProtocolErrorMetrics.record(protocol: protoLabel, stage: "first_byte_timeout",
                                            error: "本地代理 8s 无回包 [\(policy)]")
                Diag.logRateLimited(.warning, "proxy",
                                    key: "local-nodata|\(protoLabel)|\(policy)", window: 10,
                                    "[本地代理] TCP 建连后 8s 无回包 [proto=\(protoLabel) policy=\(policy)]")
                LatencyStore.shared.recordFailure(policy)
            }
            onZeroReplyClose = {
                ProtocolErrorMetrics.record(protocol: protoLabel, stage: "zero_reply_close",
                                            error: "本地代理 0 回包断连 [\(policy)]")
                Diag.logRateLimited(.warning, "proxy",
                                    key: "local-zeroreply|\(protoLabel)|\(policy)", window: 10,
                                    "[本地代理] TCP 发出数据后 0 回包断连 [proto=\(protoLabel) policy=\(policy)]")
                LatencyStore.shared.recordFailure(policy)
            }
        } else {
            noDataTimeout = 0
            onFirstByte = nil
            onNoDataTimeout = nil
            onZeroReplyClose = nil
        }
        let relayProto: String = {
            if isProxy, let policy = policyName {
                return DialerRegistry.shared.dialer(for: policy)?.protocolLabel ?? "proxy"
            }
            return "direct"
        }()
        let relayPolicy = policyName ?? (isProxy ? "PROXY" : "DIRECT")
        let onErrorClose: @Sendable (_ stage: String, _ error: String, _ down: UInt64, _ up: UInt64) -> Void = { stage, errMsg, down, up in
            if stage.hasPrefix("upstream_") {
                ProtocolErrorMetrics.record(protocol: relayProto, stage: stage, error: errMsg)
                Diag.logRateLimited(.warning, "proxy",
                                    key: "local-relay|\(relayProto)|\(relayPolicy)|\(stage)", window: 5,
                                    "[本地代理] 中继异常中断 [proto=\(relayProto) policy=\(relayPolicy) stage=\(stage) ↑\(up)B ↓\(down)B] \(errMsg)")
            }
        }
        await ProxyStreamRelay.run(
            a, b, isProxy: isProxy, groupName: groupName, policyName: policyName,
            noDataTimeoutSeconds: noDataTimeout,
            onFirstByte: onFirstByte,
            onNoDataTimeout: onNoDataTimeout,
            onZeroReplyClose: onZeroReplyClose,
            onClientPayload: onClientPayload,
            onServerPayload: onServerPayload,
            onErrorClose: onErrorClose,
            onFinish: onFinish)
    } else {
        await relay(client, upstream)
        onFinish?(0, 0)
    }
}

/// 把回调式的 `ProxyStream` 适配成 async 的 `ByteStream`。
///
/// 两者语义一致（发送 / 接收 / 取消），只是调用风格不同。
final class ProxyStreamBridge: ByteStream, @unchecked Sendable {
    private let stream: ProxyStream
    var rawStream: ProxyStream { stream }

    init(stream: ProxyStream) {
        self.stream = stream
    }

    func send(_ data: Data) async throws {
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
            stream.send(data) { error in
                if let error {
                    cont.resume(throwing: error)
                } else {
                    cont.resume()
                }
            }
        }
    }

    func receive(max: Int) async throws -> Data? {
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Data?, Error>) in
            stream.receive(maximumLength: max) { data, _, error in
                if let error {
                    cont.resume(throwing: error)
                } else {
                    cont.resume(returning: data)
                }
            }
        }
    }

    func closeWrite() async {
        stream.finishSend()
    }

    func cancel() {
        stream.cancel()
    }
}
