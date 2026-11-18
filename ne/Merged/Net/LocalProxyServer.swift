import Foundation
import Network
import Darwin
import Tsbridge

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
/// - 流式代理优先走 `DialerRegistry`（原生协议）；没有原生实现时走
///   共享 `StreamProxyEngine` 的 Go 回退（socketpair + TsbridgeProxyRelay）
/// - DIRECT 直接建连；REJECT 回 403
///
/// 隧道类引擎（WG / Tailscale）没有「给我一条流」的接口，只能收发包。
/// 它们的网段由系统代理的 exceptionList 排除，让流量继续走 TUN——功能不受
/// 影响，只是没经过这个入口。
final class LocalProxyServer: @unchecked Sendable {
    static let shared = LocalProxyServer()

    static let port: UInt16 = 11096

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
    /// 共享流式引擎：本地代理没有原生 dialer 时，用它承载的 Go 回退。
    private weak var streamEngine: StreamProxyEngine?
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
    func configure(ruleEngine: RuleEngine?, uaRules: [UserAgentRules.Rule]?,
                   skipProxy: [String] = [], directRoutes: [String] = [],
                   streamEngine: StreamProxyEngine? = nil,
                   resolveDirect: ((String) -> UInt32?)? = nil) {
        lock.lock()
        self.ruleEngine = ruleEngine
        self.userAgentRules = uaRules
        self.skipProxy = skipProxy
        self.directRoutes = directRoutes
        self.streamEngine = streamEngine
        self.resolveDirect = resolveDirect
        lock.unlock()
    }

    private init() {}

    // MARK: - 生命周期

    func start() {
        lock.lock()
        guard !running else { lock.unlock(); return }
        running = true
        lock.unlock()

        guard let p = NWEndpoint.Port(rawValue: Self.port) else {
            lock.lock(); running = false; lock.unlock()
            return
        }
        // 残留的 SDP 2 服务可能指向 ::1:11096，而新配置可能用
        // 127.0.0.1；两个回环族都监听，避免“只改一边”把代理打断。
        for host in ["127.0.0.1", "::1"] {
            let params = NWParameters.tcp
            params.allowLocalEndpointReuse = true
            params.requiredLocalEndpoint = .hostPort(host: NWEndpoint.Host(host), port: p)
            guard let listener = try? NWListener(using: params) else {
                Diag.log("proxy", "本地代理监听 \(host):\(Self.port) 失败")
                continue
            }
            listener.stateUpdateHandler = { state in
                if case .failed(let e) = state {
                    Diag.log("proxy", "本地代理监听失败：\(e.localizedDescription)")
                }
            }
            listener.newConnectionHandler = { [weak self] conn in
                // 双保险：即使系统/API 最终仍把 socket 绑到通配地址，
                // 也只接受回环来源，避免 11096 变成 LAN 开放代理。
                guard Self.isLoopback(conn.currentPath?.remoteEndpoint ?? conn.endpoint) else {
                    Diag.log("proxy", "拒绝非回环来源：\(conn.endpoint)")
                    conn.cancel()
                    return
                }
                conn.start(queue: .global())
                self?.handle(conn)
            }
            listener.start(queue: .global())
            lock.lock(); listeners.append(listener); lock.unlock()
            Diag.log("proxy", "本地 HTTP 代理监听 \(host):\(Self.port)")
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
                                                          userAgent: ua)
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
                    await relay(client, upstream)
                    return
                }

                guard let authority = Self.parseAuthority(target) else {
                    try? await client.send(Data("HTTP/1.1 400 Bad Request\r\n\r\n".utf8))
                    conn.cancel(); return
                }
                let host = authority.host
                let port = authority.port
                let ua = Self.userAgent(from: lines)

                let upstream = try await openUpstream(host: host, port: port, userAgent: ua)
                try await client.send(Data("HTTP/1.1 200 Connection Established\r\n\r\n".utf8))
                if !earlyBody.isEmpty {
                    try await upstream.send(earlyBody)
                }
                await relay(client, upstream)
            } catch {
                let rejected = (error as? LocalProxyError) == .rejected
                let needsTunnel = (error as? LocalProxyError) == .needsTunnel
                Diag.log("proxy", "[\(methodLabel)] \(rejected ? "被规则拒绝" : needsTunnel ? "目标属于隧道引擎" : "失败")：\(error)")
                // 403 让客户端知道是主动拒绝；502 会被当成上游故障反复重试。
                // 命中 WG/TS 的目标无法从 HTTP/SOCKS 流式路径接管，也必须
                // 明确告诉客户端，而不是伪装成上游 502。
                let status = (rejected || needsTunnel) ? "403 Forbidden" : "502 Bad Gateway"
                try? await client.send(Data(("HTTP/1.1 " + status + "\r\n\r\n").utf8))
                conn.cancel()
            }
        }
    }

    // MARK: - SOCKS5（P2，可选）

    static let socksPort: UInt16 = 11095

    private func startSocks5() {
        guard let p = NWEndpoint.Port(rawValue: Self.socksPort) else { return }
        let params = NWParameters.tcp
        params.allowLocalEndpointReuse = true
        params.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: p)
        guard let listener = try? NWListener(using: params) else {
            Diag.log("proxy", "SOCKS5 监听 127.0.0.1:\(Self.socksPort) 失败")
            return
        }
        listener.stateUpdateHandler = { state in
            if case .failed(let e) = state {
                Diag.log("proxy", "SOCKS5 监听失败：\(e.localizedDescription)")
            }
        }
        listener.newConnectionHandler = { [weak self] conn in
            guard Self.isLoopback(conn.currentPath?.remoteEndpoint ?? conn.endpoint) else {
                conn.cancel(); return
            }
            conn.start(queue: .global())
            self?.handleSocks5(conn)
        }
        listener.start(queue: .global())
        lock.lock(); socksListener = listener; lock.unlock()
        Diag.log("proxy", "本地 SOCKS5 代理监听 127.0.0.1:\(Self.socksPort)")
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
                guard methods.contains(0) else {
                    try? await client.send(Data([5, 0xFF]))
                    throw LocalProxyError.rejected
                }
                try await client.send(Data([5, 0]))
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
                let upstream = try await openUpstream(host: host, port: port)
                try await client.send(Data([5, 0, 0, 1, 0, 0, 0, 0, 0, 0]))
                // 握手完成，后面的 relay 不再受 10 秒头超时约束。
                timeout.cancel()
                Diag.log("proxy", "[SOCKS5] \(host):\(port)")
                await relay(client, upstream)
            } catch {
                let rejected = (error as? LocalProxyError) == .rejected
                let needsTunnel = (error as? LocalProxyError) == .needsTunnel
                Diag.log("proxy", "[SOCKS5] \(rejected ? "拒绝" : needsTunnel ? "目标属于隧道引擎" : "失败")：\(error)")
                try? await client.send(Data([5, (rejected || needsTunnel) ? 2 : 4, 0, 1, 0, 0, 0, 0, 0, 0]))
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

    /// SOCKS5 UDP ASSOCIATE（IPv4 DIRECT 子集）。
    ///
    /// 代理 UDP 需要流式引擎的 SOCKS UDP 接口；当前先支持 DIRECT，避免把
    /// UDP 包误送给 TCP 出口。非 DIRECT 目标返回成功但数据包丢弃并记日志。
    private func handleUDPAssociate(_ client: SocketStream) async throws {
        let fd = socket(AF_INET, SOCK_DGRAM, 0)
        guard fd >= 0 else { throw LocalProxyError.badRequest }
        defer { Darwin.close(fd) }
        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")
        addr.sin_port = 0
        guard bind(fd, withUnsafePointer(to: &addr) { UnsafeRawPointer($0).assumingMemoryBound(to: sockaddr.self) },
                   socklen_t(MemoryLayout<sockaddr_in>.size)) == 0 else {
            throw LocalProxyError.badRequest
        }
        var bound = sockaddr_in()
        var blen = socklen_t(MemoryLayout<sockaddr_in>.size)
        guard getsockname(fd, withUnsafeMutablePointer(to: &bound) {
            UnsafeMutableRawPointer($0).assumingMemoryBound(to: sockaddr.self)
        }, &blen) == 0 else { throw LocalProxyError.badRequest }
        let port = UInt16(bigEndian: bound.sin_port)
        try await client.send(Data([5, 0, 0, 1, 127, 0, 0, 1,
                                    UInt8(port >> 8), UInt8(port & 0xff)]))
        Diag.log("proxy", "[SOCKS5] UDP ASSOCIATE 127.0.0.1:\(port)（DIRECT only）")

        final class UDPState: @unchecked Sendable {
            let addr = UnsafeMutablePointer<sockaddr_in>.allocate(capacity: 1)
            var len = socklen_t(MemoryLayout<sockaddr_in>.size)
            var known = false
            init() { addr.initialize(to: sockaddr_in()) }
        }
        let state = UDPState()
        let thread = Thread { [weak self] in
            var buf = [UInt8](repeating: 0, count: 65535)
            while self?.running == true {
                var src = sockaddr_in()
                var slen = socklen_t(MemoryLayout<sockaddr_in>.size)
                let n = withUnsafeMutablePointer(to: &src) { srcPtr -> Int in
                    recvfrom(fd, &buf, buf.count, 0,
                             UnsafeMutableRawPointer(srcPtr).assumingMemoryBound(to: sockaddr.self),
                             &slen)
                }
                guard n > 0 else { break }
                // 客户端发来的 SOCKS5 UDP 头：RSV(2) FRAG(1) ATYP...
                if n >= 10, buf[0] == 0, buf[1] == 0, buf[2] == 0, buf[3] == 0x01 {
                    let dh = "\(buf[4]).\(buf[5]).\(buf[6]).\(buf[7])"
                    Diag.log("proxy", "[SOCKS5-UDP] datagram -> \(dh):\(UInt16(buf[8]) << 8 | UInt16(buf[9]))")
                    state.addr.pointee = src
                    state.len = slen
                    state.known = true
                    let host = "\(buf[4]).\(buf[5]).\(buf[6]).\(buf[7])"
                    let p = UInt16(buf[8]) << 8 | UInt16(buf[9])
                    let payload = Data(buf[10..<n])
                    guard let transport = self?.udpTransport(host: host, port: p) else {
                        Diag.log("proxy", "[SOCKS5-UDP] 没有可用的 UDP 出口 \(host):\(p)")
                        continue
                    }
                    if let e = transport.send(payload, host: host, port: p) {
                        Diag.log("proxy", "[SOCKS5-UDP] 发送失败 \(host):\(p) \(e)")
                        transport.close(); continue
                    }
                    // 每个目标一个物理网卡绑定的 UDP 出口，回包再封 SOCKS5 头给客户端。
                    Thread {
                        while self?.running == true {
                            guard let r = transport.receive() else {
                                Diag.log("proxy", "[SOCKS5-UDP] 出口 \(host):\(p) 无回包/已关闭")
                                break
                            }
                            var header = Data([0, 0, 0, 1])
                            let ip = IPPrefix.parseIP(host) ?? 0
                            header.append(UInt8((ip >> 24) & 0xff))
                            header.append(UInt8((ip >> 16) & 0xff))
                            header.append(UInt8((ip >> 8) & 0xff))
                            header.append(UInt8(ip & 0xff))
                            header.append(UInt8(p >> 8)); header.append(UInt8(p & 0xff))
                            header.append(r.payload)
                            _ = header.withUnsafeBytes { raw in
                                sendto(fd, raw.baseAddress, raw.count, 0,
                                       UnsafeMutableRawPointer(state.addr)
                                           .assumingMemoryBound(to: sockaddr.self), state.len)
                            }
                        }
                        transport.close()
                    }.start()
                } else if state.known, self?.running == true {
                    // 目标回包 → 封装成 SOCKS5 UDP 响应交给客户端。
                    guard buf.count >= 0 else { continue }
                    let payload = Data(buf[0..<n])
                    var header = Data([0, 0, 0, 0x01,
                                       UInt8((src.sin_addr.s_addr >> 0) & 0xff),
                                       UInt8((src.sin_addr.s_addr >> 8) & 0xff),
                                       UInt8((src.sin_addr.s_addr >> 16) & 0xff),
                                       UInt8((src.sin_addr.s_addr >> 24) & 0xff),
                                       UInt8(src.sin_port >> 8), UInt8(src.sin_port & 0xff)])
                    header.append(payload)
                    _ = header.withUnsafeBytes { raw in
                        sendto(fd, raw.baseAddress, raw.count, 0,
                               UnsafeMutableRawPointer(state.addr).assumingMemoryBound(to: sockaddr.self), state.len)
                    }
                }
            }
        }
        thread.start()

        // 控制连接关闭 = 关联结束。RFC 1928：TCP 控制连接保持到 UDP 不再需要。
        while running {
            guard let data = try? await client.receive(max: 1), data != nil else { break }
            try? await Task.sleep(nanoseconds: 200_000_000)
        }
        state.addr.deallocate()
    }

    /// 按规则为 SOCKS5 UDP ASSOCIATE 选择出口：DIRECT 用物理网卡，
    /// 流式代理用协议自己的 UDP transport（SS/Trojan/Hysteria 等）。
    private func udpTransport(host: String, port: UInt16) -> UDPFlowTransport? {
        let (engine, skip, direct): (RuleEngine?, [String], [String]) = {
            lock.lock(); defer { lock.unlock() }
            return (ruleEngine, skipProxy, directRoutes)
        }()
        if Self.isSkipped(host, skipProxy: skip, directRoutes: direct) {
            return DirectUDPTransport(host: host, port: port)
        }
        guard let engine else { return DirectUDPTransport(host: host, port: port) }
        let ip = IPPrefix.parseIP(host)
        let ctx = MatchContext(destination: ip ?? 0,
                               port: port, domain: host, ipProtocol: 17,
                               realIP: ip)
        let outbound: Outbound?
        if let matched = engine.matchedRule(for: ctx) {
            outbound = engine.outbound(for: matched)
        } else {
            outbound = engine.finalOutbound
        }
        Diag.log("proxy", "[SOCKS5-UDP] 路由 \(host):\(port) -> \(outbound?.displayName ?? "DIRECT")")
        switch outbound {
        case .direct, .none:
            return DirectUDPTransport(host: host, port: port)
        case .reject:
            return nil
        case .stream(_, let policy):
            guard let dialer = DialerRegistry.shared.dialer(for: policy) else {
                Diag.log("proxy", "[SOCKS5-UDP] 策略 \(policy) 没有拨号器")
                return nil
            }
            guard let t = dialer.udpTransport(host: host, port: port, queue: .global()) else {
                Diag.log("proxy", "[SOCKS5-UDP] 策略 \(policy) 不支持 UDP")
                return nil
            }
            Diag.log("proxy", "[SOCKS5-UDP] 使用流式出口 \(policy) -> \(host):\(port)")
            LatencyStore.shared.recordSuccess(policy)
            return t
        case .tunnel(let e):
            Diag.log("proxy", "[SOCKS5-UDP] 目标属于隧道 \(e.name)，UDP ASSOCIATE 不支持")
            return nil
        }
    }

    private func udpDirectAllowed(host: String, port: UInt16) -> Bool {
        let (engine, skip, direct): (RuleEngine?, [String], [String]) = {
            lock.lock(); defer { lock.unlock() }
            return (ruleEngine, skipProxy, directRoutes)
        }()
        if Self.isSkipped(host, skipProxy: skip, directRoutes: direct) { return true }
        guard let engine else { return true }
        let ip = IPPrefix.parseIP(host)
        let ctx = MatchContext(destination: ip ?? 0,
                               port: port, domain: host, ipProtocol: 17,
                               realIP: ip)
        guard let matched = engine.matchedRule(for: ctx) else {
            switch engine.finalOutbound {
            case .direct, .none: return true
            default: return false
            }
        }
        if case .direct = engine.outbound(for: matched) { return true }
        return false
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

    private func openUpstream(host: String, port: UInt16,
                              userAgent: String? = nil) async throws -> ByteStream {
        // 1) UA 规则优先：它只有这条路径能判定。
        let (uaRules, engine, skip, directRoutes): ([UserAgentRules.Rule]?, RuleEngine?, [String], [String]) = {
            lock.lock(); defer { lock.unlock() }
            return (userAgentRules, ruleEngine, skipProxy, self.directRoutes)
        }()

        // skip-proxy / directRoutes 与 TUN 路径同一语义：命中后走物理网卡。
        // 必须放在规则引擎之前，否则本地代理会先把请求交给代理规则。
        if Self.isSkipped(host, skipProxy: skip, directRoutes: directRoutes) {
            Diag.log("proxy", "[skip] \(host):\(port) 命中 skip-proxy/直连路由")
            return try await direct(host: host, port: port)
        }

        if let uaRules,
           let action = UserAgentRules.decision(uaRules, userAgent: userAgent) {
            switch action {
            case .reject:
                Diag.log("proxy", "[UA规则] \(host):\(port) UA=\(userAgent ?? "-") → 拒绝")
                throw LocalProxyError.rejected
            case .direct:
                Diag.log("proxy", "[UA规则] \(host):\(port) → 直连")
                return try await direct(host: host, port: port)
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
                               realIP: ip)
        guard let engine else {
            return try await direct(host: host, port: port)
        }
        guard let matched = engine.matchedRule(for: ctx) else {
            // 未命中任何规则 → FINAL
            guard let final = engine.finalOutbound else {
                return try await direct(host: host, port: port)
            }
            return try await route(final, host: host, port: port)
        }
        return try await route(engine.outbound(for: matched), host: host, port: port)
    }

    private func route(_ outbound: Outbound, host: String, port: UInt16) async throws -> ByteStream {
        switch outbound {
        case .direct:
            return try await direct(host: host, port: port)
        case .reject:
            throw LocalProxyError.rejected
        case .stream(_, let policy):
            // 流式代理：走统一的拨号接口，18 种协议都在这条路上
            return try await dialStream(policy: policy, host: host, port: port)
        case .tunnel(let engine):
            // 隧道类引擎没有流式接口。让它的流量继续走 TUN（系统代理不覆盖
            // 这些网段），而不是在这里猜一个能用的连接方式。
            Diag.log("proxy", "\(host):\(port) 归属隧道「\(engine.name)」，请由 TUN 处理")
            throw LocalProxyError.needsTunnel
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
        if let streamEngine, streamEngine.goProxyHandle(for: policy) != nil {
            return try await goStream(policy: policy, host: host, port: port)
        }
        Diag.log("proxy", "策略「\(policy)」既没有原生实现也没有 Go 回退；该应用请走 TUN")
        throw LocalProxyError.noDialer
    }

    /// Go 回退：Go 侧用 TsbridgeProxyRelay 在 socketpair 的一端搬字节，
    /// Swift 侧把另一端包成 ByteStream 交给本地代理的 relay。
    ///
    /// 之前这里只查 DialerRegistry，Go-only 长尾节点在系统代理/显式代理
    /// 入口会 502，而 TUN 路径正常。Go 桥本身已有 ProxyDial/ProxyRelay
    /// 和 ConnClose，不需要新增导出。
    private func goStream(policy: String, host: String, port: UInt16) async throws -> ByteStream {
        guard let streamEngine, let handle = streamEngine.goProxyHandle(for: policy) else {
            throw LocalProxyError.noDialer
        }
        let connHandle = TsbridgeProxyDial(handle, host, Int32(port), 8000)
        guard connHandle > 0 else {
            LatencyStore.shared.recordFailure(policy)
            throw DialerError.transport("Go 拨号失败 \(host):\(port)")
        }
        var fds: [Int32] = [0, 0]
        guard socketpair(AF_UNIX, SOCK_STREAM, 0, &fds) == 0 else {
            TsbridgeConnClose(connHandle)
            throw DialerError.transport("Go 回退 socketpair 失败 errno=\(errno)")
        }
        let swiftFD = fds[0]
        let goFD = fds[1]
        for fd in fds {
            var one: Int32 = 1
            setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one,
                       socklen_t(MemoryLayout<Int32>.size))
        }
        DispatchQueue.global(qos: .utility).async {
            TsbridgeProxyRelay(connHandle, goFD)
            close(goFD)
            TsbridgeConnClose(connHandle)
        }
        LatencyStore.shared.recordSuccess(policy)
        Diag.log("proxy", "本地代理 Go 回退「\(policy)」→ \(host):\(port)")
        return FileDescriptorByteStream(fd: swiftFD)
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

/// socketpair 的 Swift 端：把 fd 包装成 ByteStream，交给本地代理的 relay。
///
/// 读、写各用一条串行队列：同一个串行队列会让“等数据”的 read 挡住 write，
/// 双向转发直接互相卡死。写侧另有锁，防止并发 send 交错。
private final class FileDescriptorByteStream: ByteStream, @unchecked Sendable {
    private let fd: Int32
    private let readQueue: DispatchQueue
    private let writeQueue: DispatchQueue
    private let writeLock = NSLock()
    private let stateLock = NSLock()
    private var closed = false

    init(fd: Int32) {
        self.fd = fd
        self.readQueue = DispatchQueue(label: "sdp.local-proxy.fd.read.\(fd)")
        self.writeQueue = DispatchQueue(label: "sdp.local-proxy.fd.write.\(fd)")
    }

    func send(_ data: Data) async throws {
        guard !data.isEmpty else { return }
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
            writeQueue.async {
                self.writeLock.lock()
                defer { self.writeLock.unlock() }
                var offset = 0
                let failed: Bool = data.withUnsafeBytes { raw in
                    guard let base = raw.baseAddress else { return false }
                    while offset < raw.count {
                        let n = write(self.fd, base.advanced(by: offset), raw.count - offset)
                        if n > 0 {
                            offset += n
                            continue
                        }
                        if n < 0, errno == EINTR { continue }
                        return true
                    }
                    return false
                }
                if failed {
                    cont.resume(throwing: DialerError.transport(
                        "本地代理 fd 写入失败 errno=\(errno)"))
                } else {
                    cont.resume()
                }
            }
        }
    }

    func receive(max: Int) async throws -> Data? {
        guard max > 0 else { return nil }
        return try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Data?, Error>) in
            readQueue.async {
                var buf = [UInt8](repeating: 0, count: max)
                while true {
                    let n = read(self.fd, &buf, buf.count)
                    if n > 0 {
                        cont.resume(returning: Data(buf[0..<n]))
                        return
                    }
                    if n == 0 {
                        cont.resume(returning: nil)
                        return
                    }
                    if errno == EINTR { continue }
                    cont.resume(throwing: DialerError.transport(
                        "本地代理 fd 读取失败 errno=\(errno)"))
                    return
                }
            }
        }
    }

    func closeWrite() async {
        _ = shutdown(fd, SHUT_WR)
    }

    func cancel() {
        stateLock.lock()
        if closed { stateLock.unlock(); return }
        closed = true
        stateLock.unlock()
        // 先 shutdown 唤醒阻塞中的 read/write，再 close。
        _ = shutdown(fd, SHUT_RDWR)
        close(fd)
    }

    deinit {
        if !closed { close(fd) }
    }
}

enum LocalProxyError: Error {
    case badRequest
    case rejected
    /// 目标属于隧道类引擎，无法从这条路径接管
    case needsTunnel
    case noDialer
}

/// 把回调式的 `ProxyStream` 适配成 async 的 `ByteStream`。
///
/// 两者语义一致（发送 / 接收 / 取消），只是调用风格不同。桥接层存在的
/// 唯一理由是本地代理用 async 写起来更直白（错误能直接 throw），而
/// 各协议的拨号器是既有实现，不改。
final class ProxyStreamBridge: ByteStream, @unchecked Sendable {
    private let stream: ProxyStream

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
