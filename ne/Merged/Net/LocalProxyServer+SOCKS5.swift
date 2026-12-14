import Foundation
import FlameShared
import Network

extension LocalProxyServer {
    // MARK: - SOCKS5（P2，可选）

    func startSocks5() {
        let box = settingsSnapshot()
        guard let p = NWEndpoint.Port(rawValue: box.socksPort) else { return }
        let bindHost = box.effectiveSOCKSBindHost
        let hosts: [String]
        if bindHost == "0.0.0.0" || bindHost == "::" {
            hosts = ["0.0.0.0", "::"]
        } else if LocalProxySettings.isLoopbackHost(bindHost) {
            hosts = ["127.0.0.1", "::1"]
        } else {
            hosts = [bindHost, "127.0.0.1"]
        }
        let allowsLAN = box.socksAllowsLAN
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
                let remote = conn.currentPath?.remoteEndpoint ?? conn.endpoint
                if !allowsLAN, !Self.isLoopback(remote) {
                    conn.cancel(); return
                }
                if allowsLAN, box.restrictedToLAN, !Self.isPrivateOrLoopback(remote) {
                    Diag.log("proxy", "拒绝非局域网 SOCKS5 来源：\(conn.endpoint)")
                    conn.cancel(); return
                }
                conn.start(queue: .global())
                self?.handleSocks5(conn)
            }
            listener.start(queue: .global())
            lock.lock(); socksListeners.append(listener); lock.unlock()
            Diag.log("proxy", "本地 SOCKS5 代理监听 \(host):\(box.socksPort)"
                     + (allowsLAN ? "（LAN）" : ""))
            bound = true
        }
        if !bound { Diag.log("proxy", "SOCKS5 没有可用的监听地址") }
    }

    /// RFC 1928 最小实现：no-auth + CONNECT/IPv4/IPv6/域名。
    func handleSocks5(_ conn: NWConnection) {
        var allowed = false
        connQueue.sync {
            if activeConnections < Self.maxConnections {
                activeConnections += 1
                allowed = true
            }
        }
        guard allowed else { conn.cancel(); return }

        let lanClientIP = Self.externalClientIP(from: conn.currentPath?.remoteEndpoint ?? conn.endpoint)
        if let ip = lanClientIP {
            recordLANClientConnect(ip: ip, proto: "SOCKS5")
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
                        throw LocalProxyError.rejected(.noDrop)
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
                        throw LocalProxyError.rejected(.noDrop)
                    }
                    try await client.send(Data([1, 0]))
                } else {
                    guard methods.contains(0) else {
                        try? await client.send(Data([5, 0xFF]))
                        throw LocalProxyError.rejected(.noDrop)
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
                    _ = try await Self.readSocksTarget(client, atyp: req[3])
                    timeout.cancel()
                    let localIP = Self.localIPv4Address(from: conn.currentPath?.localEndpoint) ?? "127.0.0.1"
                    try await handleUDPAssociate(client, bindHost: localIP)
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
                    guard !b.contains(where: { $0 < 0x21 || $0 == 0x7f }),
                          let h = String(data: Data(b), encoding: .utf8), !h.isEmpty else {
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
                timeout.cancel()
                let inboundPort = settingsSnapshot().socksPort
                let clientLocalAddr = Self.normalizedClientAddress(
                    from: conn.currentPath?.remoteEndpoint ?? conn.endpoint)

                // MITM：与 HTTP CONNECT 分支同一口径（来源门控一致、判定在
                // 拨号前）。必须先回 SOCKS 成功：客户端收到成功才开始 TLS，
                // 之后的 MSG_PEEK 才看得到 ClientHello（与 hev 路径同一时序）。
                let isLoopbackClient = Self.isLoopback(
                    conn.currentPath?.remoteEndpoint ?? conn.endpoint)
                let allowMITMForClient = isLoopbackClient
                    || settingsSnapshot().mitmExternal
                if allowMITMForClient,
                   let mitm = mitmRuntimeSnapshot(),
                   mitm.shouldIntercept(host: host, port: port) {
                    try await client.send(Data([5, 0, 0, 1, 0, 0, 0, 0, 0, 0]))
                    timeout.cancel()
                    guard let bridge = NWConnectionFD(conn) else {
                        conn.cancel()
                        return
                    }
                    defer { bridge.close() }

                    let decision = mitm.decideInterception(clientFD: bridge.fd,
                                                           host: host, port: port)
                    if case .passthrough(let reason) = decision {
                        Diag.log("proxy", "[SOCKS5] MITM 跳过 \(host):\(port)：\(reason)")
                        do {
                            let meta = try await openUpstreamWithMeta(
                                host: host, port: port,
                                inType: "SOCKS5",
                                inPort: inboundPort,
                                localAddress: clientLocalAddr)
                            var handedOff = false
                            defer { if !handedOff { meta.stream.cancel() } }
                            let remoteInfo = initialRemoteAndCountry(
                                host: host, realIP: meta.realIP)
                            let reqID = RequestLog.shared.begin(
                                host: host, port: port, rule: nil,
                                group: meta.group, policy: meta.policy,
                                kind: meta.isProxy ? "stream" : "direct",
                                proto: "SOCKS5",
                                localAddress: clientLocalAddr,
                                remoteAddress: remoteInfo.remote,
                                country: remoteInfo.country,
                                isLocalProxy: true)
                            backfillRemoteInfoIfNeeded(
                                reqID: reqID, host: host,
                                needsResolve: remoteInfo.needsResolve)
                            handedOff = true
                            await relay(FDByteStream(fd: bridge.fd), meta.stream)
                            RequestLog.shared.finish(reqID, bytesIn: 0, bytesOut: 0,
                                                     error: nil)
                        } catch {
                            Diag.log("proxy", "[SOCKS5] MITM 透传拨号失败 \(host):\(port)：\(error)")
                            conn.cancel()
                        }
                        return
                    }

                    Diag.log("proxy", "[SOCKS5] MITM 接管 \(host):\(port)")
                    let mitmRemoteInfo = initialRemoteAndCountry(host: host, realIP: nil)
                    // 连接池出口标识取规划出的策略名；直连规划传 nil。
                    // 规划失败时也传 nil，真正的拨号由 dial 闭包重新规划并
                    // 明确失败，不能在这里提前处理已回成功的连接。
                    var poolEgressID: String?
                    if let egressPlan = try? await plan(host: host, port: port,
                                                        userAgent: nil,
                                                        inType: "SOCKS5",
                                                        inPort: inboundPort),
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
                        dialUpstream: mitmUpstreamDialer(userAgent: nil,
                                                         inPort: inboundPort))
                    if !ok {
                        Diag.log("proxy", "[SOCKS5] MITM 接管失败 \(host):\(port)")
                    }
                    conn.cancel()
                    return
                }

                let meta = try await openUpstreamWithMeta(
                    host: host, port: port,
                    inType: "SOCKS5",
                    inPort: inboundPort,
                    localAddress: clientLocalAddr)
                let upstream = meta.stream
                var handedOff = false
                defer { if !handedOff { upstream.cancel() } }
                try await client.send(Data([5, 0, 0, 1, 0, 0, 0, 0, 0, 0]))
                Diag.log("proxy", "[SOCKS5] \(host):\(port)")
                let socksEvents: [(String, String)] = [
                    ("Connection", "Handled by Local SOCKS5 Proxy (:\(inboundPort))"),
                    ("Rule", meta.group.map { "Policy: \($0) → \(meta.policy ?? "DIRECT")" } ?? "Policy: \(meta.policy ?? "DIRECT")"),
                    ("Proxy", meta.isProxy ? "Connected via「\(meta.policy ?? "")」→ \(host):\(port)" : "Direct connected to \(host):\(port)"),
                ]
                let remoteInfo = initialRemoteAndCountry(host: host, realIP: meta.realIP)
                let reqID = RequestLog.shared.begin(
                    host: host, port: port, rule: nil,
                    group: meta.group, policy: meta.policy,
                    kind: meta.isProxy ? "stream" : "direct",
                    proto: "SOCKS5",
                    localAddress: clientLocalAddr,
                    remoteAddress: remoteInfo.remote,
                    country: remoteInfo.country,
                    initialEvents: socksEvents,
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
                    Diag.log("proxy", "[SOCKS5] 拒绝（\(rejectPolicy.rawValue)）")
                    if rejectPolicy == .drop {
                        try? await Task.sleep(nanoseconds: 30_000_000_000)
                    } else {
                        try? await client.send(Data([5, Self.socks5Reply(for: error), 0, 1, 0, 0, 0, 0, 0, 0]))
                    }
                    conn.cancel()
                    return
                }
                let needsTunnel = (error as? LocalProxyError) == .needsTunnel
                Diag.log("proxy", "[SOCKS5] \(needsTunnel ? "目标属于隧道引擎" : "失败")：\(error)")
                try? await client.send(Data([5, Self.socks5Reply(for: error), 0, 1, 0, 0, 0, 0, 0, 0]))
                conn.cancel()
            }
        }
    }

    static func readSocksTarget(_ client: SocketStream, atyp: UInt8) async throws -> (String, UInt16) {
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

    private static func localIPv4Address(from endpoint: NWEndpoint?) -> String? {
        guard case let .hostPort(host, _)? = endpoint else { return nil }
        var text = "\(host)"
        if let pct = text.firstIndex(of: "%") {
            text = String(text[..<pct])
        }
        if text.lowercased().hasPrefix("::ffff:") {
            text = String(text.dropFirst(7))
        }
        var addr = in_addr()
        guard !text.isEmpty, text != "0.0.0.0",
              text.withCString({ inet_pton(AF_INET, $0, &addr) }) == 1 else {
            return nil
        }
        return text
    }

    /// SOCKS5 UDP ASSOCIATE（RFC 1928 §7）。
    ///
    /// 客户端把 UDP 载荷按 `RSV(2) | FRAG(1) | ATYP(1) | ADDR | PORT(2) | DATA`
    /// 封装后发到中继端口；这里解析目标、按规则选出口，再把目标回包封成同样
    /// 的格式发回客户端。TCP 控制连接保持打开到关联结束（RFC 1928）。
    ///
    /// 参数用 `ByteStream` 而不是 `SocketStream`：UDP 关联只依赖控制连接的
    /// 发送与 EOF，不依赖 Network.framework 的具体连接类型。
    func handleUDPAssociate(_ client: ByteStream, bindHost: String = "127.0.0.1") async throws {
        let fd = socket(AF_INET, SOCK_DGRAM, 0)
        guard fd >= 0 else { throw LocalProxyError.badRequest }
        var ipAddr = in_addr()
        let resolvedHost: String
        if bindHost.withCString({ inet_pton(AF_INET, $0, &ipAddr) }) == 1 {
            resolvedHost = bindHost
        } else {
            inet_pton(AF_INET, "127.0.0.1", &ipAddr)
            resolvedHost = "127.0.0.1"
        }
        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_addr = ipAddr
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
        let octets = withUnsafeBytes(of: ipAddr.s_addr) { Array($0) }
        do {
            try await client.send(Data([5, 0, 0, 1,
                                        octets[0], octets[1], octets[2], octets[3],
                                        UInt8(port >> 8), UInt8(port & 0xff)]))
        } catch {
            Darwin.close(fd)
            throw error
        }
        Diag.log("proxy", "[SOCKS5] UDP ASSOCIATE \(resolvedHost):\(port)（客户端数据报"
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
    enum SocksUDPRequest {
        case forward(host: String, port: UInt16, payload: Data)
        /// 非法报文：丢弃并记录原因（不崩溃、不瞎转发）。
        case drop(reason: String)
    }

    /// 解析 RFC 1928 §7 的 UDP 请求头。
    ///
    /// 目标支持 IPv4 / 域名 / IPv6；`FRAG != 0`、未知 ATYP、长度不足都明确丢弃。
    static func parseSOCKS5UDPRequest(_ data: Data) -> SocksUDPRequest {
        data.withUnsafeBytes { raw in
            parseSOCKS5UDPRequest(raw)
        }
    }

    /// 直接从原始字节缓冲解析 SOCKS5 UDP 请求头，消除 `[UInt8](data)` 整包拷贝。
    static func parseSOCKS5UDPRequest(_ raw: UnsafeRawBufferPointer) -> SocksUDPRequest {
        let count = raw.count
        guard count >= 4, let bytes = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else {
            return .drop(reason: "长度不足（\(count)B，连 4 字节头都不够）")
        }
        guard bytes[0] == 0, bytes[1] == 0 else { return .drop(reason: "RSV 非 0") }
        guard bytes[2] == 0 else { return .drop(reason: "FRAG=\(bytes[2])，不支持分片") }
        let host: String
        let offset: Int
        switch bytes[3] {
        case 0x01:
            guard count >= 10 else {
                return .drop(reason: "ATYP=IPv4 但长度不足（\(count)B < 10B）")
            }
            host = "\(bytes[4]).\(bytes[5]).\(bytes[6]).\(bytes[7])"
            offset = 8
        case 0x03:
            guard count >= 5 else {
                return .drop(reason: "ATYP=域名但缺少长度字节（\(count)B < 5B）")
            }
            let length = Int(bytes[4])
            guard length > 0, count >= 5 + length + 2 else {
                return .drop(reason: "ATYP=域名长度 \(length)B 与报文长度 \(count)B 不符")
            }
            let nameBuf = UnsafeBufferPointer(start: bytes.advanced(by: 5), count: length)
            guard let name = String(bytes: nameBuf, encoding: .utf8), !name.isEmpty else {
                return .drop(reason: "ATYP=域名的名字不是合法 UTF-8")
            }
            host = name
            offset = 5 + length
        case 0x04:
            guard count >= 22 else {
                return .drop(reason: "ATYP=IPv6 但长度不足（\(count)B < 22B）")
            }
            var addr6 = in6_addr()
            withUnsafeMutableBytes(of: &addr6) { dst in
                if let dBase = dst.baseAddress {
                    memcpy(dBase, bytes.advanced(by: 4), 16)
                }
            }
            var out = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
            inet_ntop(AF_INET6, &addr6, &out, socklen_t(INET6_ADDRSTRLEN))
            host = String(cString: out)
            offset = 20
        default:
            return .drop(reason: "ATYP=0x\(String(format: "%02x", bytes[3])) 不支持")
        }
        guard count >= offset + 2 else {
            return .drop(reason: "缺少端口字段（\(count)B < \(offset + 2)B）")
        }
        let port = UInt16(bytes[offset]) << 8 | UInt16(bytes[offset + 1])
        let payloadLen = count - (offset + 2)
        let payload = payloadLen > 0
            ? Data(bytes: bytes.advanced(by: offset + 2), count: payloadLen)
            : Data()
        return .forward(host: host, port: port, payload: payload)
    }

    /// 把 SOCKS5 UDP 的目标解析成 IP 字面量。
    ///
    /// `DirectUDPTransport` 只接受 IP 字面量（inet_pton），域名必须在本地解析；
    /// 流式出口也统一用解析后的 IP 建连，回包 header 才有确定的地址族。
    /// 规则匹配仍用原始域名（`routeHost`），不受解析影响。
    /// 优先 IPv4：生产环境用注入的 DnsProxy 解析器（不走 fake-IP、不写缓存）；
    /// 拿不到 A 记录再退系统解析取 AAAA。解析结果写进日志，不静默换目标。
    func resolveUDPDestination(_ host: String) -> String? {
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
    static func addressBytes(_ host: String) -> [UInt8]? {
        var v4 = in_addr()
        if host.withCString({ inet_pton(AF_INET, $0, &v4) }) == 1 {
            return withUnsafeBytes(of: v4) { Array($0) }
        }
        return IPv6Prefix.parseIP(host)
    }

    /// 系统解析（getaddrinfo）指定协议族的第一个地址；解析失败返回 nil。
    static func systemResolve(_ host: String, family: Int32) -> String? {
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
    final class SocksUDPAssociation: @unchecked Sendable {
        /// 回包 header 里的目标地址：回包地址是该数据报的来源，也就是目标。
        private struct Destination {
            /// IP 字面量（transport/日志用）
            let host: String
            /// 4 字节 = IPv4，16 字节 = IPv6；回包 ATYP 由长度决定
            let address: [UInt8]
            let port: UInt16
            /// 预构造的 SOCKS5 UDP 回包固定头（IPv4 10B / IPv6 22B），避免每包重复拼接。
            let responseHeader: Data

            init(host: String, address: [UInt8], port: UInt16) {
                self.host = host
                self.address = address
                self.port = port
                var hdr = Data(capacity: 4 + address.count + 2)
                hdr.append(contentsOf: [0, 0, 0, address.count == 16 ? 0x04 : 0x01])
                hdr.append(contentsOf: address)
                hdr.append(UInt8(port >> 8))
                hdr.append(UInt8(port & 0xff))
                self.responseHeader = hdr
            }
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
            var sockBuf: Int32 = 2 * 1024 * 1024
            _ = setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &sockBuf,
                           socklen_t(MemoryLayout<Int32>.size))
            _ = setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sockBuf,
                           socklen_t(MemoryLayout<Int32>.size))
        }

        var isClosed: Bool {
            lock.lock(); defer { lock.unlock() }
            return closed
        }

        /// 接收线程主循环：从客户端收 SOCKS5 UDP 数据报，按目标分发。
        func run() {
            let buffer = UnsafeMutablePointer<UInt8>.allocate(capacity: 65535)
            defer { buffer.deallocate() }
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
                    recvfrom(fd, buffer, 65535, 0,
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
                handle(UnsafeRawBufferPointer(start: buffer, count: n),
                       from: source, length: sourceLength)
            }
            shutdown()
        }

        private func handle(_ raw: UnsafeRawBufferPointer, from source: sockaddr_storage,
                            length: socklen_t) {
            switch LocalProxyServer.parseSOCKS5UDPRequest(raw) {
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
            let header = session.destination.responseHeader
            while !isClosed && !session.isClosed {
                guard let reply = session.transport.receive() else {
                    if !isClosed {
                        Diag.log("proxy", "[SOCKS5-UDP] 出口 \(session.key) 无回包/已关闭")
                    }
                    break
                }
                var response = Data(capacity: header.count + reply.payload.count)
                response.append(header)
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
    func udpTransport(routeHost: String, dialHost: String,
                              port: UInt16) -> UDPFlowTransport? {
        // MITM 命中域的 QUIC 先于 skip-proxy 与全局 QUIC 模式阻断：
        // 名单内的 QUIC 一律拦，迫使客户端回落 TCP/TLS 才能被解密；
        // 先于 skip 短路判定，否则直连名单会把这类 QUIC 放行到物理网卡。
        if port == 443, let mitm = mitmRuntimeSnapshot(),
           mitm.mitm.autoQUICBlock,
           mitm.shouldIntercept(host: routeHost, port: port) {
            Diag.log("proxy", "[SOCKS5-UDP] QUIC 已屏蔽(MITM 名单) \(routeHost):\(port)")
            return nil
        }
        let (engine, matcher, excludeSimple, udpBehaviour, quicMode, quicPolicies, udpDisabled):
            (RuleEngine?, SkipMatcher, Bool, UDPNotSupportedBehaviour, QUICBlockMode, Set<String>, Set<String>) = {
            lock.lock(); defer { lock.unlock() }
            return (ruleEngine, skipMatcher, excludeSimpleHostnames,
                    udpNotSupportedBehaviour, quicBlockMode, quicBlockPolicies, udpDisabledPolicies)
        }()
        if matcher.matches(routeHost) {
            return DirectUDPTransport(host: dialHost, port: port)
        }
        if excludeSimple && Profile.GeneralSettings.isSimpleHostname(routeHost) {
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
            if port == 443 && quicMode == .all {
                Diag.log("proxy", "[SOCKS5-UDP] QUIC 已屏蔽(all) \(routeHost):\(port)")
                return nil
            }
            return DirectUDPTransport(host: dialHost, port: port)
        case .reject(let rejectPolicy):
            let effective = RejectAutoDropTracker.shared.effectiveMode(
                for: rejectPolicy, host: routeHost)
            Diag.log("proxy", "[SOCKS5-UDP] 规则拒绝（\(effective.rawValue)）\(routeHost):\(port)")
            return nil
        case .stream(_, let policy):
            if port == 443 && (quicMode == .all || quicMode == .allProxy
                               || (quicMode == .perPolicy && quicPolicies.contains(policy))) {
                Diag.log("proxy", "[SOCKS5-UDP] QUIC 已屏蔽(\(quicMode.rawValue)) \(routeHost):\(port) [\(policy)]")
                return nil
            }
            guard let dialer = DialerRegistry.shared.dialer(for: policy) else {
                Diag.log("proxy", "[SOCKS5-UDP] 策略 \(policy) 没有拨号器")
                return nil
            }
            guard !udpDisabled.contains(policy),
                  let t = dialer.udpTransport(host: dialHost, port: port, queue: .global()) else {
                if udpBehaviour == .direct {
                    Diag.log("proxy", "[SOCKS5-UDP] 策略 \(policy) 不支持 UDP，按配置 DIRECT 直连 \(dialHost):\(port)")
                    return DirectUDPTransport(host: dialHost, port: port)
                }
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

    static func isLoopback(_ endpoint: NWEndpoint?) -> Bool {
        guard case let .hostPort(host, _)? = endpoint else { return false }
        let text = "\(host)"
        return text == "127.0.0.1" || text == "::1" || text == "localhost"
            || text.hasPrefix("::ffff:127.")
    }

    static func isPrivateOrLoopback(_ endpoint: NWEndpoint?) -> Bool {
        if isLoopback(endpoint) { return true }
        guard case let .hostPort(host, _)? = endpoint else { return false }
        var text = "\(host)".lowercased()
        if let pct = text.firstIndex(of: "%") { text = String(text[..<pct]) }
        if text.hasPrefix("::ffff:") { text = String(text.dropFirst("::ffff:".count)) }
        if let ip = IPPrefix.parseIP(text) {
            let a = (ip >> 24) & 0xFF
            let b = (ip >> 16) & 0xFF
            if a == 127 || a == 10 { return true }
            if a == 172 && (16...31).contains(b) { return true }
            if a == 192 && b == 168 { return true }
            if a == 169 && b == 254 { return true }
            if a == 100 && (64...127).contains(b) { return true }
            return false
        }
        if text.hasPrefix("fe80:") || text.hasPrefix("fc") || text.hasPrefix("fd") {
            return true
        }
        return false
    }

    /// 解析明文 HTTP 代理的 absolute-form：http://host[:port]/path?query。
}
