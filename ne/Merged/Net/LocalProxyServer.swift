import Foundation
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
    var allowLAN = false
    var username = ""
    var password = ""

    var requiresAuth: Bool { !username.isEmpty }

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
        if let value = raw["allowLAN"] as? Bool { settings.allowLAN = value }
        settings.username = (raw["username"] as? String ?? "")
            .trimmingCharacters(in: .whitespaces)
        settings.password = raw["password"] as? String ?? ""
        if settings.allowLAN && settings.username.isEmpty {
            issues.append("允许局域网连接必须设置用户名/密码；已退回仅回环")
            settings.allowLAN = false
        }
        return (settings, issues)
    }
}

final class LocalProxyServer: @unchecked Sendable {
    static let shared = LocalProxyServer()

    private var settings = LocalProxySettings()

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
        lock.lock()
        let changed = new != settings
        settings = new
        let wasRunning = running
        lock.unlock()
        guard changed else { return }
        if wasRunning { stop(); start() }
    }

    private func settingsSnapshot() -> LocalProxySettings {
        lock.lock(); defer { lock.unlock() }
        return settings
    }

    private var listeners: [NWListener] = []
    private var socksListener: NWListener?
    private var running = false
    private let lock = NSLock()
    private let connQueue = DispatchQueue(label: "com.alick.sdp.proxy.connections")
    private var activeConnections = 0
    private static let maxConnections = 256
    private static let headerTimeout: TimeInterval = 10

    /// 规则引擎与 UA 规则由 `MergedProvider` 注入：它们在启动隧道时才有，
    /// 而且必须与 TUN 路径用**同一份**——两条路径判定不一致会让同一个域名
    /// 一会儿走隧道一会儿走代理。
    private var ruleEngine: RuleEngine?
    private var userAgentRules: [UserAgentRules.Rule]?
    /// 按需把域名解析成真实 IPv4，供 IP-CIDR/GEOIP 规则使用。
    private var resolveDirect: ((String) -> UInt32?)?
    private struct ResolvedIP { let ip: UInt32; let at: Date }
    private var resolvedIPs: [String: ResolvedIP] = [:]
    private var resolvedMisses: [String: Date] = [:]
    private let resolveLock = NSLock()
    /// 与 TUN 共用的 skip-proxy / 直连路由。命中后这条本地代理请求
    /// 直接走物理网卡，不交给隧道/代理规则。
    private var skipProxy: [String] = []
    private var directRoutes: [String] = []

    /// 注入当前生效的规则与 UA 规则。隧道重建时重新注入。
    /// MITM 运行时（与 TUN 入口共用同一个实例，见 MergedProvider）。
    private var mitmRuntime: MITMRuntime?

    /// 注入 MITM 运行时。传 nil 关闭。
    func setMITMRuntime(_ runtime: MITMRuntime?) {
        lock.lock(); defer { lock.unlock() }
        mitmRuntime = runtime
    }

    func configure(ruleEngine: RuleEngine?, uaRules: [UserAgentRules.Rule]?,
                   skipProxy: [String] = [], directRoutes: [String] = [],
                   resolveDirect: ((String) -> UInt32?)? = nil) {
        lock.lock()
        self.ruleEngine = ruleEngine
        self.userAgentRules = uaRules
        self.skipProxy = skipProxy
        self.directRoutes = directRoutes
        self.resolveDirect = resolveDirect
        lock.unlock()
    }

    private init() {}

    /// 407 响应：LAN 模式必须带凭据。
    private static let proxyAuthRequired = Data(
        ("HTTP/1.1 407 Proxy Authentication Required\r\n"
         + "Proxy-Authenticate: Basic realm=\"SDP\"\r\n"
         + "Content-Length: 0\r\nConnection: close\r\n\r\n").utf8)

    /// 配置了凭据就校验 `Proxy-Authorization: Basic ...`。
    private func authorizedHTTP(_ lines: [String]) -> Bool {
        let box = settingsSnapshot()
        guard box.requiresAuth else { return true }
        let expected = "Basic " + Data("\(box.username):\(box.password)".utf8)
            .base64EncodedString()
        for line in lines {
            guard let colon = line.firstIndex(of: ":") else { continue }
            let name = line[..<colon].trimmingCharacters(in: .whitespaces).lowercased()
            guard name == "proxy-authorization" else { continue }
            let value = line[line.index(after: colon)...]
                .trimmingCharacters(in: .whitespaces)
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
        // 回环默认同时监听 v4/v6（残留的 SDP 2 服务可能指向 ::1）；允许 LAN
        // 时绑通配地址，并强制要求认证（parse 已保证）。
        let hosts = box.allowLAN ? ["0.0.0.0", "::"] : ["127.0.0.1", "::1"]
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
                // 仅回环模式下的双保险：即使 bind 落到了通配地址，也拒绝
                // 非回环来源。允许 LAN 时由认证把关。
                if !box.allowLAN,
                   !Self.isLoopback(conn.currentPath?.remoteEndpoint ?? conn.endpoint) {
                    Diag.log("proxy", "拒绝非回环来源：\(conn.endpoint)")
                    conn.cancel()
                    return
                }
                conn.start(queue: .global())
                self?.handle(conn)
            }
            listener.start(queue: .global())
            lock.lock(); listeners.append(listener); lock.unlock()
            Diag.log("proxy", "本地 HTTP 代理监听 \(host):\(box.httpPort)"
                     + (box.allowLAN ? "（LAN）" : ""))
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
        let socks = socksListener
        listeners = []
        socksListener = nil
        lock.unlock()
        for listener in current { listener.cancel() }
        socks?.cancel()
        Diag.log("proxy", "本地 HTTP/SOCKS5 代理已停止")
    }

    // MARK: - 连接处理

    private func handle(_ conn: NWConnection) {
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

        Task {
            defer {
                connQueue.sync { activeConnections -= 1 }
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
                let separator = Data([0x0D, 0x0A, 0x0D, 0x0A])
                let headerData: Data
                let earlyBody: Data
                if let range = head.range(of: separator) {
                    headerData = head[..<range.upperBound]
                    earlyBody = head[range.upperBound...]
                } else {
                    headerData = head
                    earlyBody = Data()
                }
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
                        try? await client.send(Data("HTTP/1.1 400 Bad Request\r\n\r\n".utf8))
                        conn.cancel(); return
                    }
                    let ua = Self.userAgent(from: lines)
                    let upstream = try await openUpstream(host: req.host, port: req.port,
                                                          userAgent: ua,
                                                          inType: "HTTP",
                                                          inPort: inbound.httpPort)
                    let head = Self.rewriteHTTPHead(lines: lines, path: req.path,
                                                    authority: req.authority)
                    guard !head.isEmpty else {
                        try? await client.send(Data("HTTP/1.1 400 Bad Request\r\n\r\n".utf8))
                        conn.cancel(); return
                    }
                    try await upstream.send(Data(head.utf8))
                    if !earlyBody.isEmpty {
                        try await upstream.send(earlyBody)
                    }
                    Diag.log("proxy", "[HTTP] \(method) \(req.authority)\(req.path) UA=\(ua ?? "-")")
                    await relayStreams(client, upstream)
                    return
                }

                guard let authority = Self.parseAuthority(target) else {
                    try? await client.send(Data("HTTP/1.1 400 Bad Request\r\n\r\n".utf8))
                    conn.cancel(); return
                }
                let host = authority.host
                let port = authority.port
                let ua = Self.userAgent(from: lines)

                // MITM：系统代理入口与 TUN 共用同一份 host list。
                //
                // 必须在回 200 之后才能拿到 ClientHello（客户端看到 200 才开始
                // 握手），所以这里先回 200，再用 socketpair 把 NWConnection
                // 桥到 fd 上做裁决；判为透传时 fd 上字节一个不少，继续走普通隧道。
                if let mitm = mitmRuntimeSnapshot(),
                   mitm.shouldIntercept(host: host, port: port) {
                    try await client.send(Data("HTTP/1.1 200 Connection Established\r\n\r\n".utf8))
                    guard let bridge = NWConnectionFD(conn) else {
                        conn.cancel(); return
                    }
                    defer { bridge.close() }
                    if !earlyBody.isEmpty { bridge.writeFromClient(earlyBody) }

                    let decision = mitm.decideInterception(clientFD: bridge.fd,
                                                           host: host, port: port)
                    if case .passthrough(let reason) = decision {
                        Diag.log("proxy", "[CONNECT] MITM 跳过 \(host):\(port)：\(reason)")
                        do {
                            let upstream = try await openUpstream(host: host, port: port,
                                                                  userAgent: ua,
                                                                  inType: "HTTP",
                                                                  inPort: inbound.httpPort)
                            await relay(FDByteStream(fd: bridge.fd), upstream)
                        } catch {
                            Diag.log("proxy", "[CONNECT] 透传拨号失败 \(host):\(port)：\(error)")
                            conn.cancel()
                        }
                        return
                    }

                    Diag.log("proxy", "[CONNECT] MITM 接管 \(host):\(port)")
                    nonisolated(unsafe) let opener = self
                    let ok = await mitm.intercept(
                        clientFD: bridge.fd, host: host, port: port,
                        dialUpstream: { upstreamHost, upstreamPort, override in
                            // 请求级规则写 DIRECT 时强制直连（绕过连接级策略）。
                            if override == "DIRECT" {
                                return try await opener.directStream(host: upstreamHost,
                                                                     port: upstreamPort)
                            }
                            // 具名策略优先用原生拨号器（与 TUN 路径一致），
                            // 拿到的就是 ProxyStream，不经过 ByteStream 适配。
                            if let override,
                               DialerRegistry.shared.dialer(for: override) != nil {
                                return try await opener.dialStreamProxy(
                                    policy: override, host: upstreamHost,
                                    port: upstreamPort)
                            }
                            return try await opener.openUpstreamStream(
                                host: upstreamHost, port: upstreamPort, userAgent: ua,
                                inType: "MITM", inPort: inbound.httpPort)
                        })
                    if !ok {
                        Diag.log("proxy", "[CONNECT] MITM 接管失败 \(host):\(port)")
                    }
                    conn.cancel()
                    return
                }

                let upstream = try await openUpstream(host: host, port: port, userAgent: ua,
                                                      inType: "HTTP",
                                                      inPort: inbound.httpPort)
                try await client.send(Data("HTTP/1.1 200 Connection Established\r\n\r\n".utf8))
                if !earlyBody.isEmpty {
                    try await upstream.send(earlyBody)
                }
                await relayStreams(client, upstream)
            } catch {
                let rejected = (error as? LocalProxyError) == .rejected
                let needsTunnel = (error as? LocalProxyError) == .needsTunnel
                Diag.log("proxy", "[\(methodLabel)] \(rejected ? "被规则拒绝" : needsTunnel ? "目标属于隧道引擎" : "失败")：\(error)")
                let status = Self.httpStatus(for: error)
                try? await client.send(Data(("HTTP/1.1 " + status + "\r\n\r\n").utf8))
                conn.cancel()
            }
        }
    }

    // MARK: - SOCKS5（P2，可选）

    private func startSocks5() {
        let box = settingsSnapshot()
        guard let p = NWEndpoint.Port(rawValue: box.socksPort) else { return }
        let hosts = box.allowLAN ? ["0.0.0.0", "::"] : ["127.0.0.1"]
        var bound = false
        for host in hosts {
            let params = NWParameters.tcp
            params.allowLocalEndpointReuse = true
            params.requiredLocalEndpoint = .hostPort(host: NWEndpoint.Host(host), port: p)
            guard let listener = try? NWListener(using: params) else {
                Diag.log("proxy", "SOCKS5 监听 \(host):\(box.socksPort) 失败")
                continue
            }
            listener.stateUpdateHandler = { state in
                if case .failed(let e) = state {
                    Diag.log("proxy", "SOCKS5 监听失败：\(e.localizedDescription)")
                }
            }
            listener.newConnectionHandler = { [weak self] conn in
                if !box.allowLAN,
                   !Self.isLoopback(conn.currentPath?.remoteEndpoint ?? conn.endpoint) {
                    conn.cancel(); return
                }
                conn.start(queue: .global())
                self?.handleSocks5(conn)
            }
            listener.start(queue: .global())
            lock.lock(); socksListener = listener; lock.unlock()
            Diag.log("proxy", "本地 SOCKS5 代理监听 \(host):\(box.socksPort)"
                     + (box.allowLAN ? "（LAN）" : ""))
            bound = true
            break
        }
        if !bound { Diag.log("proxy", "SOCKS5 没有可用的监听地址") }
    }

    /// RFC 1928 最小实现：no-auth + CONNECT/IPv4/IPv6/域名。
    private func handleSocks5(_ conn: NWConnection) {
        var allowed = false
        connQueue.sync {
            if activeConnections < Self.maxConnections {
                activeConnections += 1
                allowed = true
            }
        }
        guard allowed else { conn.cancel(); return }

        Task {
            defer { connQueue.sync { activeConnections -= 1 } }
            let client = SocketStream(conn: conn)
            let timeout = DispatchWorkItem { conn.cancel() }
            DispatchQueue.global().asyncAfter(deadline: .now() + Self.headerTimeout,
                                             execute: timeout)
            defer { timeout.cancel() }
            do {
                let greeting = try await readExactly(client, 2)
                guard greeting[0] == 5 else { throw LocalProxyError.badRequest }
                let n = Int(greeting[1])
                guard n > 0 else { throw LocalProxyError.badRequest }
                let methods = try await readExactly(client, n)
                let box = settingsSnapshot()
                if box.requiresAuth {
                    guard methods.contains(2) else {
                        try? await client.send(Data([5, 0xFF]))
                        throw LocalProxyError.rejected
                    }
                    try await client.send(Data([5, 2]))
                    // RFC 1929：VER(1) ULEN USER PLEN PASS
                    let head = try await readExactly(client, 2)
                    guard head[0] == 1 else { throw LocalProxyError.badRequest }
                    let userData = try await readExactly(client, Int(head[1]))
                    let passLen = try await readExactly(client, 1)
                    let passData = try await readExactly(client, Int(passLen[0]))
                    guard String(data: userData, encoding: .utf8) == box.username,
                          String(data: passData, encoding: .utf8) == box.password else {
                        try? await client.send(Data([1, 1]))
                        throw LocalProxyError.rejected
                    }
                    try await client.send(Data([1, 0]))
                } else {
                    guard methods.contains(0) else {
                        try? await client.send(Data([5, 0xFF]))
                        throw LocalProxyError.rejected
                    }
                    try await client.send(Data([5, 0]))
                }
                let req = try await readExactly(client, 4)
                guard req[0] == 5 else {
                    try? await client.send(Data([5, 7, 0, 1, 0, 0, 0, 0, 0, 0]))
                    throw LocalProxyError.badRequest
                }
                if req[1] == 3 {
                    // UDP ASSOCIATE：请求里的地址是客户端预期源，允许 0.0.0.0:0。
                    _ = try? await Self.readSocksTarget(client, atyp: req[3])
                    try await handleUDPAssociate(client)
                    return
                }
                guard req[1] == 1 else {
                    try? await client.send(Data([5, 7, 0, 1, 0, 0, 0, 0, 0, 0]))
                    throw LocalProxyError.badRequest
                }
                let host: String
                switch req[3] {
                case 1:
                    let b = try await readExactly(client, 4)
                    host = b.map(String.init).joined(separator: ".")
                case 3:
                    let len = Int(try await readExactly(client, 1)[0])
                    let b = try await readExactly(client, len)
                    guard let h = String(data: Data(b), encoding: .utf8), !h.isEmpty else {
                        throw LocalProxyError.badRequest
                    }
                    host = h
                case 4:
                    let b = try await readExactly(client, 16)
                    var addr = in6_addr()
                    b.withUnsafeBytes { raw in
                        withUnsafeMutableBytes(of: &addr) { dst in
                            dst.copyBytes(from: raw)
                        }
                    }
                    var out = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
                    inet_ntop(AF_INET6, &addr, &out, socklen_t(INET6_ADDRSTRLEN))
                    host = String(cString: out)
                default:
                    throw LocalProxyError.badRequest
                }
                let pb = try await readExactly(client, 2)
                let port = UInt16(pb[0]) << 8 | UInt16(pb[1])
                let upstream = try await openUpstream(
                    host: host, port: port,
                    inType: "SOCKS5",
                    inPort: settingsSnapshot().socksPort)
                try await client.send(Data([5, 0, 0, 1, 0, 0, 0, 0, 0, 0]))
                // 握手完成，后面的 relay 不再受 10 秒头超时约束。
                timeout.cancel()
                Diag.log("proxy", "[SOCKS5] \(host):\(port)")
                await relayStreams(client, upstream)
            } catch {
                let rejected = (error as? LocalProxyError) == .rejected
                let needsTunnel = (error as? LocalProxyError) == .needsTunnel
                Diag.log("proxy", "[SOCKS5] \(rejected ? "拒绝" : needsTunnel ? "目标属于隧道引擎" : "失败")：\(error)")
                try? await client.send(Data([5, Self.socks5Reply(for: error), 0, 1, 0, 0, 0, 0, 0, 0]))
                conn.cancel()
            }
        }
    }

    private static func readSocksTarget(_ client: SocketStream, atyp: UInt8) async throws -> (String, UInt16) {
        let host: String
        switch atyp {
        case 1:
            let b = try await readExactly(client, 4)
            host = b.map(String.init).joined(separator: ".")
        case 3:
            let len = Int(try await readExactly(client, 1)[0])
            let b = try await readExactly(client, len)
            guard let h = String(data: Data(b), encoding: .utf8), !h.isEmpty else {
                throw LocalProxyError.badRequest
            }
            host = h
        case 4:
            let b = try await readExactly(client, 16)
            var addr = in6_addr()
            b.withUnsafeBytes { raw in
                withUnsafeMutableBytes(of: &addr) { dst in dst.copyBytes(from: raw) }
            }
            var out = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
            inet_ntop(AF_INET6, &addr, &out, socklen_t(INET6_ADDRSTRLEN))
            host = String(cString: out)
        default:
            throw LocalProxyError.badRequest
        }
        let pb = try await readExactly(client, 2)
        return (host, UInt16(pb[0]) << 8 | UInt16(pb[1]))
    }

    /// SOCKS5 UDP ASSOCIATE（RFC 1928 §7）。
    ///
    /// 客户端把 UDP 载荷按 `RSV(2) | FRAG(1) | ATYP(1) | ADDR | PORT(2) | DATA`
    /// 封装后发到中继端口；这里解析目标、按规则选出口，再把目标回包封成同样
    /// 的格式发回客户端。TCP 控制连接保持打开到关联结束（RFC 1928）。
    ///
    /// 参数用 `ByteStream` 而不是 `SocketStream`：UDP 关联只依赖控制连接的
    /// 发送与 EOF，不依赖 Network.framework 的具体连接类型。
    func handleUDPAssociate(_ client: ByteStream) async throws {
        let fd = socket(AF_INET, SOCK_DGRAM, 0)
        guard fd >= 0 else { throw LocalProxyError.badRequest }
        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")
        addr.sin_port = 0
        guard bind(fd, withUnsafePointer(to: &addr) {
            UnsafeRawPointer($0).assumingMemoryBound(to: sockaddr.self)
        }, socklen_t(MemoryLayout<sockaddr_in>.size)) == 0 else {
            Darwin.close(fd)
            throw LocalProxyError.badRequest
        }
        var bound = sockaddr_in()
        var boundLength = socklen_t(MemoryLayout<sockaddr_in>.size)
        guard getsockname(fd, withUnsafeMutablePointer(to: &bound) {
            UnsafeMutableRawPointer($0).assumingMemoryBound(to: sockaddr.self)
        }, &boundLength) == 0 else {
            Darwin.close(fd)
            throw LocalProxyError.badRequest
        }
        let port = UInt16(bigEndian: bound.sin_port)
        do {
            try await client.send(Data([5, 0, 0, 1, 127, 0, 0, 1,
                                        UInt8(port >> 8), UInt8(port & 0xff)]))
        } catch {
            Darwin.close(fd)
            throw error
        }
        Diag.log("proxy", "[SOCKS5] UDP ASSOCIATE 127.0.0.1:\(port)（客户端数据报"
                 + "按目标选出口：DIRECT 走物理网卡，回环目标走 lo0；域名在本地解析成 IP）")
        // fd 所有权交给关联对象：关联收尾时由它的接收线程关闭，避免控制连接
        // 这边关 fd 与 recvfrom 竞争。
        let association = SocksUDPAssociation(fd: fd, server: self)
        Thread { association.run() }.start()
        // 控制连接关闭 = 关联结束。控制连接上本来不应该再有数据，这里只等 EOF；
        // 收到数据就丢弃（SOCKS5 的 UDP 关联不在这条连接上传数据）。
        while true {
            let chunk: Data?
            do {
                chunk = try await client.receive(max: 1)
            } catch {
                break
            }
            guard chunk != nil else { break }
            try? await Task.sleep(nanoseconds: 200_000_000)
        }
        association.requestClose()
    }

    /// 客户端 SOCKS5 UDP 请求数据报的解析结果。
    private enum SocksUDPRequest {
        case forward(host: String, port: UInt16, payload: Data)
        /// 非法报文：丢弃并记录原因（不崩溃、不瞎转发）。
        case drop(reason: String)
    }

    /// 解析 RFC 1928 §7 的 UDP 请求头。
    ///
    /// 目标支持 IPv4 / 域名 / IPv6；`FRAG != 0`、未知 ATYP、长度不足都明确丢弃。
    private static func parseSOCKS5UDPRequest(_ data: Data) -> SocksUDPRequest {
        let bytes = [UInt8](data)
        guard bytes.count >= 4 else {
            return .drop(reason: "长度不足（\(bytes.count)B，连 4 字节头都不够）")
        }
        guard bytes[0] == 0, bytes[1] == 0 else { return .drop(reason: "RSV 非 0") }
        guard bytes[2] == 0 else { return .drop(reason: "FRAG=\(bytes[2])，不支持分片") }
        let host: String
        var offset: Int
        switch bytes[3] {
        case 0x01:
            guard bytes.count >= 10 else {
                return .drop(reason: "ATYP=IPv4 但长度不足（\(bytes.count)B < 10B）")
            }
            host = "\(bytes[4]).\(bytes[5]).\(bytes[6]).\(bytes[7])"
            offset = 8
        case 0x03:
            guard bytes.count >= 5 else {
                return .drop(reason: "ATYP=域名但缺少长度字节（\(bytes.count)B < 5B）")
            }
            let length = Int(bytes[4])
            guard length > 0, bytes.count >= 5 + length + 2 else {
                return .drop(reason: "ATYP=域名长度 \(length)B 与报文长度 \(bytes.count)B 不符")
            }
            guard let name = String(data: Data(bytes[5..<(5 + length)]),
                                    encoding: .utf8), !name.isEmpty else {
                return .drop(reason: "ATYP=域名的名字不是合法 UTF-8")
            }
            host = name
            offset = 5 + length
        case 0x04:
            guard bytes.count >= 22 else {
                return .drop(reason: "ATYP=IPv6 但长度不足（\(bytes.count)B < 22B）")
            }
            var addr6 = in6_addr()
            withUnsafeMutableBytes(of: &addr6) { dst in
                dst.copyBytes(from: bytes[4..<20])
            }
            var out = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
            inet_ntop(AF_INET6, &addr6, &out, socklen_t(INET6_ADDRSTRLEN))
            host = String(cString: out)
            offset = 20
        default:
            return .drop(reason: "ATYP=0x\(String(format: "%02x", bytes[3])) 不支持")
        }
        guard bytes.count >= offset + 2 else {
            return .drop(reason: "缺少端口字段（\(bytes.count)B < \(offset + 2)B）")
        }
        let port = UInt16(bytes[offset]) << 8 | UInt16(bytes[offset + 1])
        return .forward(host: host, port: port, payload: Data(bytes[(offset + 2)...]))
    }

    /// 把 SOCKS5 UDP 的目标解析成 IP 字面量。
    ///
    /// `DirectUDPTransport` 只接受 IP 字面量（inet_pton），域名必须在本地解析；
    /// 流式出口也统一用解析后的 IP 建连，回包 header 才有确定的地址族。
    /// 规则匹配仍用原始域名（`routeHost`），不受解析影响。
    /// 优先 IPv4：生产环境用注入的 DnsProxy 解析器（不走 fake-IP、不写缓存）；
    /// 拿不到 A 记录再退系统解析取 AAAA。解析结果写进日志，不静默换目标。
    private func resolveUDPDestination(_ host: String) -> String? {
        if IPPrefix.parseIP(host) != nil || IPv6Prefix.parseIP(host) != nil {
            return host
        }
        if let resolver = currentResolver() {
            if let ip = resolver(host) {
                let text = IPPrefix.string(ip)
                Diag.log("proxy", "[SOCKS5-UDP] 域名 \(host) → IPv4 \(text)（本地解析后建出口）")
                return text
            }
        } else if let text = Self.systemResolve(host, family: AF_INET) {
            Diag.log("proxy", "[SOCKS5-UDP] 域名 \(host) → IPv4 \(text)（系统解析，本地建出口）")
            return text
        }
        if let text = Self.systemResolve(host, family: AF_INET6) {
            Diag.log("proxy", "[SOCKS5-UDP] 域名 \(host) → IPv6 \(text)（IPv4 无结果后的回退）")
            return text
        }
        Diag.log("proxy", "[SOCKS5-UDP] 域名 \(host) 解析失败（IPv4/IPv6 均无结果）")
        return nil
    }

    /// 目标 IP 字面量 → SOCKS5 回包 header 的 ADDR 字节（4 或 16 字节）。
    private static func addressBytes(_ host: String) -> [UInt8]? {
        var v4 = in_addr()
        if host.withCString({ inet_pton(AF_INET, $0, &v4) }) == 1 {
            return withUnsafeBytes(of: v4) { Array($0) }
        }
        return IPv6Prefix.parseIP(host)
    }

    /// 系统解析（getaddrinfo）指定协议族的第一个地址；解析失败返回 nil。
    private static func systemResolve(_ host: String, family: Int32) -> String? {
        var hints = addrinfo(ai_flags: AI_ADDRCONFIG, ai_family: family,
                             ai_socktype: SOCK_DGRAM, ai_protocol: IPPROTO_UDP,
                             ai_addrlen: 0, ai_canonname: nil, ai_addr: nil, ai_next: nil)
        var result: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, nil, &hints, &result) == 0, let head = result else {
            return nil
        }
        defer { freeaddrinfo(head) }
        var node: UnsafeMutablePointer<addrinfo>? = head
        while let current = node {
            if let sa = current.pointee.ai_addr,
               sa.pointee.sa_family == UInt8(family) {
                var buf = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                if getnameinfo(sa, current.pointee.ai_addrlen, &buf,
                               socklen_t(buf.count), nil, 0, NI_NUMERICHOST) == 0 {
                    let text = String(cString: buf)
                    if !text.isEmpty { return text }
                }
            }
            node = current.pointee.ai_next
        }
        return nil
    }

    /// 一次 SOCKS5 UDP ASSOCIATE 的运行期状态。
    ///
    /// 一个目标（请求里的域名/IP + 端口）对应一条 UDP 出口：出口已经
    /// `connect` 到目标，回程线程只负责把回包封成 SOCKS5 UDP 响应发给客户端。
    /// 目标只解析一次：同一目标的后续报文复用同一条出口（旧实现每个包新建
    /// 一条出口和一个线程，长会话会堆积）。
    private final class SocksUDPAssociation: @unchecked Sendable {
        /// 回包 header 里的目标地址：回包地址是该数据报的来源，也就是目标。
        private struct Destination {
            /// IP 字面量（transport/日志用）
            let host: String
            /// 4 字节 = IPv4，16 字节 = IPv6；回包 ATYP 由长度决定
            let address: [UInt8]
            let port: UInt16
        }

        /// 一个目标的 UDP 出口与会话状态。
        private final class Session: @unchecked Sendable {
            let key: String
            let transport: UDPFlowTransport
            let destination: Destination
            private let lock = NSLock()
            private var closed = false

            init(key: String, transport: UDPFlowTransport, destination: Destination) {
                self.key = key
                self.transport = transport
                self.destination = destination
            }

            var isClosed: Bool {
                lock.lock(); defer { lock.unlock() }
                return closed
            }

            func close() {
                lock.lock(); defer { lock.unlock() }
                if closed { return }
                closed = true
                transport.close()
            }
        }

        private struct ClientEndpoint {
            var storage: sockaddr_storage
            var length: socklen_t
        }

        private let fd: Int32
        private unowned let server: LocalProxyServer
        private let lock = NSLock()
        private var closed = false
        private var client: ClientEndpoint?
        private var sessions: [String: Session] = [:]

        init(fd: Int32, server: LocalProxyServer) {
            self.fd = fd
            self.server = server
        }

        var isClosed: Bool {
            lock.lock(); defer { lock.unlock() }
            return closed
        }

        /// 接收线程主循环：从客户端收 SOCKS5 UDP 数据报，按目标分发。
        func run() {
            var buffer = [UInt8](repeating: 0, count: 65535)
            while !isClosed {
                // recvfrom 没有超时；用 poll 限时，让 requestClose 能及时生效。
                var descriptor = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
                let ready = poll(&descriptor, 1, 500)
                if ready < 0 {
                    if errno == EINTR { continue }
                    Diag.log("proxy", "[SOCKS5-UDP] 中继 poll 失败 errno=\(errno)")
                    break
                }
                if ready == 0 { continue }
                var source = sockaddr_storage()
                var sourceLength = socklen_t(MemoryLayout<sockaddr_storage>.size)
                let n = withUnsafeMutablePointer(to: &source) { ptr in
                    recvfrom(fd, &buffer, buffer.count, 0,
                             UnsafeMutableRawPointer(ptr).assumingMemoryBound(to: sockaddr.self),
                             &sourceLength)
                }
                guard n > 0 else {
                    if isClosed { break }
                    if errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK {
                        continue
                    }
                    Diag.log("proxy", "[SOCKS5-UDP] 中继读取失败 errno=\(errno)")
                    break
                }
                handle(Data(buffer[0..<n]), from: source, length: sourceLength)
            }
            shutdown()
        }

        private func handle(_ datagram: Data, from source: sockaddr_storage,
                            length: socklen_t) {
            switch LocalProxyServer.parseSOCKS5UDPRequest(datagram) {
            case .drop(let reason):
                Diag.log("proxy", "[SOCKS5-UDP] 丢弃报文：\(reason)")
            case .forward(let host, let port, let payload):
                // 中继只绑回环，来源必为本机进程；以最近一个合法数据报的
                // 源地址作为回包目的地址（SOCKS5 关联的客户端就是它）。
                rememberClient(source, length: length)
                forward(host: host, port: port, payload: payload)
            }
        }

        private func rememberClient(_ storage: sockaddr_storage, length: socklen_t) {
            lock.lock()
            client = ClientEndpoint(storage: storage, length: length)
            lock.unlock()
        }

        private func forward(host: String, port: UInt16, payload: Data) {
            let key = "\(host)|\(port)"
            if let session = session(for: key) {
                deliver(payload, session: session)
                return
            }
            guard let dialHost = server.resolveUDPDestination(host) else {
                Diag.log("proxy", "[SOCKS5-UDP] 丢弃 \(host):\(port)：目标无法解析成 IP")
                return
            }
            guard let address = LocalProxyServer.addressBytes(dialHost) else {
                Diag.log("proxy", "[SOCKS5-UDP] 丢弃 \(host):\(port)：解析结果不是 IP 字面量（\(dialHost)）")
                return
            }
            guard let transport = server.udpTransport(routeHost: host, dialHost: dialHost,
                                                      port: port) else {
                Diag.log("proxy", "[SOCKS5-UDP] \(host):\(port) 没有可用的 UDP 出口"
                         + "（目标 \(dialHost):\(port)）")
                return
            }
            let destination = Destination(host: dialHost, address: address, port: port)
            let session = Session(key: key, transport: transport, destination: destination)
            guard store(session) else {
                session.close()
                return
            }
            Diag.log("proxy", "[SOCKS5-UDP] \(host):\(port) → \(dialHost):\(port)"
                     + "（ATYP=0x\(address.count == 16 ? "04" : "01")，出口已建立）")
            Thread { [weak self] in self?.readLoop(session) }.start()
            deliver(payload, session: session)
        }

        /// 回程线程：把目标回包封成 SOCKS5 UDP 响应发给客户端。
        private func readLoop(_ session: Session) {
            while !isClosed && !session.isClosed {
                guard let reply = session.transport.receive() else {
                    if !isClosed {
                        Diag.log("proxy", "[SOCKS5-UDP] 出口 \(session.key) 无回包/已关闭")
                    }
                    break
                }
                var response = Data([0, 0, 0,
                                     session.destination.address.count == 16 ? 0x04 : 0x01])
                response.append(contentsOf: session.destination.address)
                response.append(UInt8(session.destination.port >> 8))
                response.append(UInt8(session.destination.port & 0xff))
                response.append(reply.payload)
                guard sendToClient(response) else {
                    Diag.log("proxy", "[SOCKS5-UDP] 回包发送客户端失败"
                             + "（关联已结束或客户端地址未知）")
                    break
                }
            }
            close(session)
        }

        /// 发回客户端。与 shutdown 共用一把锁：保证 fd 关闭后不会再被拿来
        /// sendto（fd 号可能已被进程内其他 socket 复用）。
        private func sendToClient(_ data: Data) -> Bool {
            lock.lock(); defer { lock.unlock() }
            guard !closed, let endpoint = client else { return false }
            var storage = endpoint.storage
            let sent = data.withUnsafeBytes { raw -> Int in
                withUnsafePointer(to: &storage) { ptr in
                    sendto(fd, raw.baseAddress, raw.count, 0,
                           UnsafeRawPointer(ptr).assumingMemoryBound(to: sockaddr.self),
                           endpoint.length)
                }
            }
            return sent == data.count
        }

        private func session(for key: String) -> Session? {
            lock.lock(); defer { lock.unlock() }
            return sessions[key]
        }

        private func store(_ session: Session) -> Bool {
            lock.lock(); defer { lock.unlock() }
            guard !closed else { return false }
            sessions[session.key] = session
            return true
        }

        private func deliver(_ payload: Data, session: Session) {
            if let error = session.transport.send(payload, host: session.destination.host,
                                                  port: session.destination.port) {
                Diag.log("proxy", "[SOCKS5-UDP] 出口 \(session.key) 发送失败：\(error)")
                close(session)
            }
        }

        /// 关闭出口：从表里摘除（只摘自己）+ 关闭 transport（唤醒回程线程）。
        private func close(_ session: Session) {
            lock.lock()
            if sessions[session.key] === session {
                sessions.removeValue(forKey: session.key)
            }
            lock.unlock()
            session.close()
        }

        /// 控制连接已结束：置关闭标志并关闭所有出口，让各线程退出。
        /// 不在这里关 fd——fd 由接收线程在退出前关闭，避免和 recvfrom 竞争。
        func requestClose() {
            lock.lock()
            if closed { lock.unlock(); return }
            closed = true
            let all = Array(sessions.values)
            sessions.removeAll()
            lock.unlock()
            for session in all { session.close() }
        }

        /// 接收线程收尾：置关闭标志、关 fd、释放出口。
        private func shutdown() {
            lock.lock()
            closed = true
            let all = Array(sessions.values)
            sessions.removeAll()
            client = nil
            Darwin.close(fd)
            lock.unlock()
            for session in all { session.close() }
        }
    }

    /// 按规则为 SOCKS5 UDP ASSOCIATE 选择出口：DIRECT 用物理网卡（回环目标
    /// 走 lo0），流式代理用协议自己的 UDP transport（SS/Trojan/Hysteria 等）。
    ///
    /// `routeHost` 是客户端请求里的原始目标（域名规则要用它匹配），
    /// `dialHost` 是本地解析后的 IP 字面量（出口只能拿 IP 建连）。
    private func udpTransport(routeHost: String, dialHost: String,
                              port: UInt16) -> UDPFlowTransport? {
        let (engine, skip, direct): (RuleEngine?, [String], [String]) = {
            lock.lock(); defer { lock.unlock() }
            return (ruleEngine, skipProxy, directRoutes)
        }()
        if Self.isSkipped(routeHost, skipProxy: skip, directRoutes: direct) {
            return DirectUDPTransport(host: dialHost, port: port)
        }
        guard let engine else { return DirectUDPTransport(host: dialHost, port: port) }
        // 域名目标用解析后的 IPv4 填 destination/realIP，IP-CIDR / GEOIP 规则
        // 才能按真实地址匹配；域名规则仍按 routeHost 命中。
        let routeIP = IPPrefix.parseIP(routeHost)
        let ip = routeIP ?? IPPrefix.parseIP(dialHost)
        let ctx = MatchContext(destination: ip ?? 0,
                               port: port, domain: routeHost, ipProtocol: 17,
                               source: 0x7F00_0001,
                               source6: [UInt8](repeating: 0, count: 15) + [1],
                               inType: "SOCKS5",
                               inPort: settingsSnapshot().socksPort,
                               realIP: ip)
        let outbound: Outbound?
        if let matched = engine.matchedRule(for: ctx) {
            outbound = engine.outbound(for: matched)
        } else {
            outbound = engine.finalOutbound
        }
        Diag.log("proxy", "[SOCKS5-UDP] 路由 \(routeHost):\(port) → \(dialHost):\(port)"
                 + " 出口 \(outbound?.displayName ?? "DIRECT")")
        switch outbound {
        case .direct, .none:
            return DirectUDPTransport(host: dialHost, port: port)
        case .reject:
            Diag.log("proxy", "[SOCKS5-UDP] 规则拒绝 \(routeHost):\(port)")
            return nil
        case .stream(_, let policy):
            guard let dialer = DialerRegistry.shared.dialer(for: policy) else {
                Diag.log("proxy", "[SOCKS5-UDP] 策略 \(policy) 没有拨号器")
                return nil
            }
            guard let t = dialer.udpTransport(host: dialHost, port: port, queue: .global()) else {
                Diag.log("proxy", "[SOCKS5-UDP] 策略 \(policy) 不支持 UDP")
                return nil
            }
            Diag.log("proxy", "[SOCKS5-UDP] 使用流式出口 \(policy) → \(dialHost):\(port)")
            LatencyStore.shared.recordSuccess(policy)
            return t
        case .tunnel(let e):
            Diag.log("proxy", "[SOCKS5-UDP] 目标属于隧道 \(e.name)，UDP ASSOCIATE 不支持")
            return nil
        }
    }

    private static func isLoopback(_ endpoint: NWEndpoint?) -> Bool {
        guard case let .hostPort(host, _)? = endpoint else { return false }
        let text = "\(host)"
        return text == "127.0.0.1" || text == "::1" || text == "localhost"
            || text.hasPrefix("::ffff:127.")
    }

    /// 解析明文 HTTP 代理的 absolute-form：http://host[:port]/path?query。
    /// 只接受 http；https 必须先 CONNECT。
    static func parseHTTPProxyTarget(_ target: String)
        -> (host: String, port: UInt16, path: String, authority: String)? {
        guard let comps = URLComponents(string: target),
              comps.scheme?.lowercased() == "http",
              let host = comps.host, !host.isEmpty else { return nil }
        let port = comps.port ?? 80
        guard let p = UInt16(exactly: port) else { return nil }
        var path = comps.percentEncodedPath
        if path.isEmpty { path = "/" }
        if let q = comps.percentEncodedQuery { path += "?" + q }
        let authority = comps.port == nil ? host : "\(host):\(port)"
        return (host, p, path, authority)
    }

    /// 把 absolute-form 请求头改成 origin-form；去掉只对代理有意义的头。
    private static func rewriteHTTPHead(lines: [String], path: String,
                                       authority: String) -> String {
        guard let first = lines.first else { return "" }
        let parts = first.split(separator: " ", maxSplits: 2,
                                omittingEmptySubsequences: false)
        guard parts.count == 3 else { return "" }
        var out = ["\(parts[0]) \(path) \(parts[2])"]
        var hasHost = false
        for line in lines.dropFirst() {
            guard !line.isEmpty else { continue }
            let lower = line.lowercased()
            if lower.hasPrefix("proxy-connection:") || lower.hasPrefix("proxy-authorization:") {
                continue
            }
            if lower.hasPrefix("host:") { hasHost = true }
            out.append(line)
        }
        if !hasHost { out.append("Host: \(authority)") }
        return out.joined(separator: "\r\n") + "\r\n\r\n"
    }

    /// CONNECT 的 authority-form 必须带端口；这里严格按 RFC 9110 解析，
    /// 不做“缺端口就当 443”的兜底。
    static func parseAuthority(_ text: String) -> (host: String, port: UInt16)? {
        if text.hasPrefix("[") {
            guard let close = text.firstIndex(of: "]") else { return nil }
            let host = String(text[text.index(after: text.startIndex)..<close])
            guard !host.isEmpty else { return nil }
            let rest = text[text.index(after: close)...]
            guard rest.hasPrefix(":"),
                  let port = UInt16(rest.dropFirst()) else { return nil }
            return (host, port)
        }
        let parts = text.split(separator: ":", omittingEmptySubsequences: false)
        guard parts.count == 2, !parts[0].isEmpty,
              let port = UInt16(parts[1]) else { return nil }
        return (String(parts[0]), port)
    }

    /// skipProxy/directRoutes 匹配：CIDR 按 IP 字面量匹配；域名单按
    /// 精确或后缀（.example.com / *.example.com）匹配。
    static func isSkipped(_ host: String, skipProxy: [String], directRoutes: [String]) -> Bool {
        let lower = host.lowercased()
        let ip = IPPrefix.parseIP(lower)
        for entry in skipProxy + directRoutes {
            let e = entry.lowercased().trimmingCharacters(in: .whitespaces)
            guard !e.isEmpty else { continue }
            if e.contains("/") {
                if let ip, let prefix = IPPrefix(cidr: e), prefix.contains(ip) { return true }
                continue
            }
            if ip != nil {
                if lower == e { return true }
                continue
            }
            if lower == e { return true }
            let suffix = e.hasPrefix("*.") ? String(e.dropFirst(1)) : (e.hasPrefix(".") ? e : "." + e)
            if lower.hasSuffix(suffix) { return true }
        }
        return false
    }

    private static func userAgent(from lines: [String]) -> String? {
        lines.first { $0.lowercased().hasPrefix("user-agent:") }
            .map { String($0.dropFirst("user-agent:".count))
                .trimmingCharacters(in: .whitespaces) }
    }

    // MARK: - 出站

    /// 域名 → 真实 IPv4。只在规则含 IP-CIDR/GEOIP 时调用；60 秒短缓存，
    /// 避免本地代理每个连接都打一次上游 DNS。
    private func resolvedIP(for host: String) async -> UInt32? {
        let key = host.lowercased()
        if cachedMiss(key) { return nil }
        if let cached = cachedIP(key) { return cached }
        guard let resolver = currentResolver() else { return nil }
        let ip: UInt32? = await withCheckedContinuation { cont in
            DispatchQueue.global(qos: .utility).async {
                cont.resume(returning: resolver(key))
            }
        }
        if let ip { cacheIP(ip, for: key) } else { cacheMiss(key) }
        return ip
    }

    /// 同步小锁：async 上下文里不能直接调用 NSLock.lock()。
    private func cachedIP(_ key: String) -> UInt32? {
        resolveLock.lock(); defer { resolveLock.unlock() }
        guard let cached = resolvedIPs[key],
              Date().timeIntervalSince(cached.at) < 60 else { return nil }
        return cached.ip
    }

    private func currentResolver() -> ((String) -> UInt32?)? {
        resolveLock.lock(); defer { resolveLock.unlock() }
        return resolveDirect
    }

    private func cacheIP(_ ip: UInt32, for key: String) {
        resolveLock.lock(); defer { resolveLock.unlock() }
        if resolvedIPs.count > 1024 { resolvedIPs.removeAll() }
        resolvedIPs[key] = ResolvedIP(ip: ip, at: Date())
        resolvedMisses.removeValue(forKey: key)
    }

    /// 解析失败也缓存 30 秒：IPv6-only 域名不该每个连接都等一次上游超时。
    private func cachedMiss(_ key: String) -> Bool {
        resolveLock.lock(); defer { resolveLock.unlock() }
        guard let at = resolvedMisses[key],
              Date().timeIntervalSince(at) < 30 else { return false }
        return true
    }

    private func cacheMiss(_ key: String) {
        resolveLock.lock(); defer { resolveLock.unlock() }
        if resolvedMisses.count > 1024 { resolvedMisses.removeAll() }
        resolvedMisses[key] = Date()
    }

    private func mitmRuntimeSnapshot() -> MITMRuntime? {
        lock.lock(); defer { lock.unlock() }
        return mitmRuntime
    }

    /// 出口规划：只决定「走哪条出口」，不做拨号。
    ///
    /// 本地代理转发（ByteStream）与 MITM 上游（ProxyStream）共用这一份判定——
    /// 两套各写一遍的话，规则一改就会出现「TUN 解密走 A 出口、系统代理走 B 出口」。
    private enum UpstreamPlan {
        case direct
        case stream(policy: String)
    }

    private func plan(host: String, port: UInt16, userAgent: String?,
                      inType: String? = nil,
                      inPort: UInt16? = nil) async throws -> UpstreamPlan {
        // 1) UA 规则优先：它只有这条路径能判定。
        let (uaRules, engine, skip, directRoutes): ([UserAgentRules.Rule]?, RuleEngine?, [String], [String]) = {
            lock.lock(); defer { lock.unlock() }
            return (userAgentRules, ruleEngine, skipProxy, self.directRoutes)
        }()

        // skip-proxy / directRoutes 与 TUN 路径同一语义：命中后走物理网卡。
        // 必须放在规则引擎之前，否则本地代理会先把请求交给代理规则。
        if Self.isSkipped(host, skipProxy: skip, directRoutes: directRoutes) {
            Diag.log("proxy", "[skip] \(host):\(port) 命中 skip-proxy/直连路由")
            return .direct
        }

        if let uaRules,
           let action = UserAgentRules.decision(uaRules, userAgent: userAgent) {
            switch action {
            case .reject:
                Diag.log("proxy", "[UA规则] \(host):\(port) UA=\(userAgent ?? "-") → 拒绝")
                throw LocalProxyError.rejected
            case .direct:
                Diag.log("proxy", "[UA规则] \(host):\(port) → 直连")
                return .direct
            case .tunnel:
                Diag.log("proxy", "[UA规则] \(host):\(port) → 按规则选出口")
            }
        }

        // 2) 交给规则引擎：与 TUN 路径共用同一套规则。IP 字面量直接填；
        // 域名只在规则里确实有 IP-CIDR/GEOIP 时才按需解析一次真实 IP。
        var ip = IPPrefix.parseIP(host)
        if ip == nil, engine?.needsResolvedIP == true {
            ip = await resolvedIP(for: host)
        }
        let ctx = MatchContext(destination: ip ?? 0,
                               port: port, domain: host, ipProtocol: 6,
                               source: 0x7F00_0001,
                               source6: [UInt8](repeating: 0, count: 15) + [1],
                               inType: inType, inPort: inPort,
                               realIP: ip)
        guard let engine else { return .direct }
        guard let matched = engine.matchedRule(for: ctx) else {
            // 未命中任何规则 → FINAL
            guard let final = engine.finalOutbound else { return .direct }
            return try Self.plan(for: final)
        }
        return try Self.plan(for: engine.outbound(for: matched))
    }

    private static func plan(for outbound: Outbound) throws -> UpstreamPlan {
        switch outbound {
        case .direct:
            return .direct
        case .reject:
            throw LocalProxyError.rejected
        case .stream(_, let policy):
            return .stream(policy: policy)
        case .tunnel(let engine):
            // 有的隧道引擎（WireGuard）在自己的 device 上挂了 netstack，
            // 注册了同名流式拨号器。此时可以像普通代理一样从这条路径拨；
            // 没有拨号器的（TS/ZT/OpenVPN/...）保持原语义交给 TUN。
            if DialerRegistry.shared.dialer(for: engine.name) != nil {
                return .stream(policy: engine.name)
            }
            Diag.log("proxy", "归属隧道「\(engine.name)」，请由 TUN 处理")
            throw LocalProxyError.needsTunnel
        }
    }

    private func openUpstream(host: String, port: UInt16,
                              userAgent: String? = nil,
                              inType: String? = nil,
                              inPort: UInt16? = nil) async throws -> ByteStream {
        switch try await plan(host: host, port: port, userAgent: userAgent,
                              inType: inType, inPort: inPort) {
        case .direct:
            return try await direct(host: host, port: port)
        case .stream(let policy):
            return try await dialStream(policy: policy, host: host, port: port)
        }
    }

    /// 与 `openUpstream` 同一判定，但直接返回 `ProxyStream`。
    ///
    /// MITM 的上游 TLS 只接受 ProxyStream；走 ByteStream 再包回去会多两层适配，
    /// 真实环境里出现过「上游 TLS 握手 12s 超时」——数据被卡在适配层。
    private func openUpstreamStream(host: String, port: UInt16,
                                    userAgent: String? = nil,
                                    inType: String? = nil,
                                    inPort: UInt16? = nil) async throws -> ProxyStream {
        switch try await plan(host: host, port: port, userAgent: userAgent,
                              inType: inType, inPort: inPort) {
        case .direct:
            return try await directStream(host: host, port: port)
        case .stream(let policy):
            return try await dialStreamProxy(policy: policy, host: host, port: port)
        }
    }

    private func directStream(host: String, port: UInt16) async throws -> ProxyStream {
        try await withCheckedThrowingContinuation { cont in
            DirectEgress.dial(host: host, port: port, queue: .global()) { result in
                cont.resume(with: result)
            }
        }
    }

    private func dialStreamProxy(policy: String, host: String, port: UInt16) async throws -> ProxyStream {
        guard let dialer = DialerRegistry.shared.dialer(for: policy) else {
            Diag.log("proxy", "策略「\(policy)」没有原生实现；该应用请走 TUN")
            throw LocalProxyError.noDialer
        }
        return try await withCheckedThrowingContinuation { cont in
            dialer.connect(host: host, port: port, queue: .global()) { result in
                switch result {
                case .success(let stream):
                    LatencyStore.shared.recordSuccess(policy)
                    cont.resume(returning: stream)
                case .failure(let error):
                    LatencyStore.shared.recordFailure(policy)
                    cont.resume(throwing: error)
                }
            }
        }
    }

    private func dialStream(policy: String, host: String, port: UInt16) async throws -> ByteStream {
        if let dialer = DialerRegistry.shared.dialer(for: policy) {
            return try await withCheckedThrowingContinuation { cont in
                dialer.connect(host: host, port: port, queue: .global()) { result in
                    switch result {
                    case .success(let stream):
                        LatencyStore.shared.recordSuccess(policy)
                        cont.resume(returning: ProxyStreamBridge(stream: stream))
                    case .failure(let e):
                        LatencyStore.shared.recordFailure(policy)
                        cont.resume(throwing: e)
                    }
                }
            }
        }
        Diag.log("proxy", "策略「\(policy)」没有原生实现；该应用请走 TUN")
        throw LocalProxyError.noDialer
    }

    /// 直连物理网卡。
    ///
    /// 必须走 `DirectEgress`：它显式 `requiredInterface = 物理网卡`。
    /// 这里直接用 `NWConnection(.tcp)` 在 full/proxyFirst 模式会按普通
    /// 路由表走，可能被自己的 utun 吸回来，与 TUN 路径的直连语义不同。
    private func direct(host: String, port: UInt16) async throws -> ByteStream {
        try await withCheckedThrowingContinuation { cont in
            DirectEgress.dial(host: host, port: port, queue: .global()) { result in
                switch result {
                case .success(let stream):
                    cont.resume(returning: ProxyStreamBridge(stream: stream))
                case .failure(let error):
                    cont.resume(throwing: error)
                }
            }
        }
    }
}

// MARK: - 失败到客户端状态码的映射（product decision，见 ARCHITECTURE「proxyFirst + L3」）

extension LocalProxyServer {
    /// HTTP(S) 本地代理的响应行。
    ///
    /// - `.rejected`（规则 REJECT）与 `.needsTunnel`（目标归属 wg/ts/zt/et/
    ///   openvpn/masque-L3 等隧道引擎，流式路径无法接管）都回 **403**：
    ///   这是「明确告诉客户端不接管」，不是上游故障；502 会让客户端当成
    ///   瞬时错误反复重试，反而更糟。
    /// - 其它失败（`badRequest` / `noDialer` / 拨号失败）回 **502**。
    static func httpStatus(for error: Error) -> String {
        switch error as? LocalProxyError {
        case .rejected, .needsTunnel: return "403 Forbidden"
        default: return "502 Bad Gateway"
        }
    }

    /// SOCKS5 的 REP 字段：0x02 = connection not allowed by ruleset（同 403 语义），
    /// 0x04 = host unreachable（其它失败）。
    static func socks5Reply(for error: Error) -> UInt8 {
        switch error as? LocalProxyError {
        case .rejected, .needsTunnel: return 0x02
        default: return 0x04
        }
    }
}

enum LocalProxyError: Error {
    case badRequest
    case rejected
    /// 目标属于隧道类引擎，无法从这条路径接管
    case needsTunnel
    case noDialer
}

/// 握手完成后的统一数据面转发：优先解包成原生 `ProxyStream` 走回调驱动的
/// `ProxyStreamRelay`（零每块 Task/Continuation 分配），其他流类型回退到 `relay`。
private func relayStreams(_ client: ByteStream, _ upstream: ByteStream) async {
    func unwrap(_ s: ByteStream) -> ProxyStream? {
        if let bridge = s as? ProxyStreamBridge { return bridge.rawStream }
        if let sock = s as? SocketStream { return NWConnectionStream(sock.conn) }
        return nil
    }
    if let a = unwrap(client), let b = unwrap(upstream) {
        await ProxyStreamRelay.run(a, b)
    } else {
        await relay(client, upstream)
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
