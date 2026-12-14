import Foundation
import Network

extension StreamProxyEngine {
    // MARK: - hev 桥接

    /// 与 SDP 相同的结构：hev 的 lwIP 终结 TCP，把流以 SOCKS5 形式交出来。
    func startHevBridge() {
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

        #if os(macOS)
        let defaultHevTcpBufferSize = 262_144
        #else
        // iOS NE 物理内存硬上限约 50 MiB：256 并发流 × 256 KiB = 64 MiB 会直接撞穿 Jetsam，
        // iOS 下压到 64 KiB（满载 ~16 MiB）兼顾吞吐与内存红线。
        let defaultHevTcpBufferSize = 65_536
        #endif
        // 本机拼接缓冲的三档 A/B（P1-4）不需要重新编译：FLAME_HEV_TCP_BUFFER 覆盖。
        let hevTcpBufferSize = Foundation.ProcessInfo.processInfo
            .environment["FLAME_HEV_TCP_BUFFER"]
            .flatMap(Int.init)
            .map { max(4_096, min($0, 4 * 1024 * 1024)) }
            ?? defaultHevTcpBufferSize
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
          # macOS 提到 256KB 避免 lwIP 窗口成为瓶颈；iOS 受 50MiB 限制降到 64KB。
          tcp-buffer-size: \(hevTcpBufferSize)
        """
        let yamlBytes = Array(yaml.utf8)
        running = true
        Diag.log("proxy", "\(name) hev starting port=\(listening) mtu=\(mtu)")

        let thread = Thread { [weak self] in
            let rc = yamlBytes.withUnsafeBufferPointer { buf in
                hev_socks5_tunnel_main_from_str(buf.baseAddress, UInt32(buf.count), hevFDValue)
            }
            close(hevFDValue)
            if let self {
                self.hevLock.lock()
                if self.hevFD == hevFDValue { self.hevFD = -1 }
                self.hevLock.unlock()
                self.DiagLog("hev exited rc=\(rc)")
            }
        }
        thread.name = "hev-\(name)"
        thread.start()

        // hev → OS：把解密后的包交回分派器。
        // 使用专用串行队列 + 复用 64KiB 缓冲区：原先在 while 循环里每包 new 一个 64KiB
        // Array（repeating: 0），64 MiB 下载要白白分配并清零 ~3 GB 堆内存！
        let bridgeQueue = DispatchQueue(label: "com.alick.flame.hev.bridge", qos: .userInitiated)
        let recvBuf = UnsafeMutablePointer<UInt8>.allocate(capacity: 65536)
        let bridgeFDValue = fds[1]
        var batch: [Data] = []
        batch.reserveCapacity(64)
        let source = DispatchSource.makeReadSource(fileDescriptor: bridgeFDValue, queue: bridgeQueue)
        source.setEventHandler { [weak self] in
            guard let self, self.running else { return }
            if let batchHandler = self.outboundBatch {
                while true {
                    let n = recv(bridgeFDValue, recvBuf, 65536, MSG_DONTWAIT)
                    guard n > 4 else { break }
                    batch.append(Data(bytes: recvBuf.advanced(by: 4), count: n - 4))
                    if batch.count >= 64 {
                        batchHandler(batch)
                        batch.removeAll(keepingCapacity: true)
                    }
                }
                if !batch.isEmpty {
                    batchHandler(batch)
                    batch.removeAll(keepingCapacity: true)
                }
            } else {
                while true {
                    let n = recv(bridgeFDValue, recvBuf, 65536, MSG_DONTWAIT)
                    guard n > 4 else { break }
                    let pkt = Data(bytes: recvBuf.advanced(by: 4), count: n - 4)
                    self.outbound?(pkt)
                }
            }
        }
        source.setCancelHandler {
            recvBuf.deallocate()
            close(bridgeFDValue)
        }
        source.resume()
        bridgeSource = source

        // 等 hev 的 SOCKS 端口就绪后开始接管连接
        DispatchQueue.global().asyncAfter(deadline: .now() + 0.3) { [weak self] in
            self?.acceptLoop(port: listening)
        }
    }

    nonisolated(unsafe) static var portCursor: UInt16 = 12000
    static let portLock = NSLock()
    static func nextPort() -> UInt16 {
        portLock.lock(); defer { portLock.unlock() }
        portCursor = portCursor >= 12900 ? 12000 : portCursor + 1
        return portCursor
    }

    func DiagLog(_ s: String) { Diag.log("proxy", "\(name) \(s)") }

    /// 原生转发的串行队列。所有 fd 事件与 NWConnection 回调都在这里，
    /// 不额外占线程（事件驱动），也不会和 hev 的线程抢资源。
    /// 供 state.json 暴露的内部 SOCKS5 桥指标。
    func metrics() -> [String: Any] {
        lock.lock()
        let tcp = activeConnections
        let rejected = rejectedConnections
        let evicted = evictedTcpConnections
        lock.unlock()
        udpLock.lock()
        let udp = udpFlows.count
        let pendingUDPCount = pendingUDP.count
        let droppedPending = droppedPendingUDPPackets
        let rejectedUDP = rejectedUDPFlows
        let packetsUp = udpPacketsUp
        let packetsDown = udpPacketsDown
        udpLock.unlock()
        return ["activeTcpConnections": tcp,
                "maxTcpConnections": Self.maxConcurrentStreams,
                "rejectedTcpConnections": rejected,
                "evictedTcpConnections": evicted,
                "activeUDPFlows": udp,
                "pendingUDPFlows": pendingUDPCount,
                "droppedPendingUDPPackets": droppedPending,
                "maxUDPFlows": Self.maxUDPFlows,
                "rejectedUDPFlows": rejectedUDP,
                "udpPacketsUp": Int(packetsUp),
                "udpPacketsDown": Int(packetsDown),
                "socksPort": socksPort,
                "tcpStack": tcpStack.rawValue,
                "lwipActiveConns": tcpStack == .lwipDirect ? Int(LwIPDirectBridge.shared.activeConnections()) : 0,
                "lwipDroppedInputPackets": tcpStack == .lwipDirect ? LwIPDirectBridge.shared.droppedInputPacketCount() : 0]
    }




    /// 尝试占用一个流槽位；false 表示已达上限。
    ///
    /// 计数与日志分开：日志要写盘，不能拿着锁等 I/O。
    func admitStream() -> Bool {
        lock.lock()
        if activeConnections < Self.maxConcurrentStreams {
            activeConnections += 1
            lock.unlock()
            return true
        }
        lock.unlock()

        // 在锁外尝试驱逐最空闲的代理连接（避免与池锁死锁）；lwip-direct 走 ProxyStreamRelay。
        let evicted = tcpStack == .lwipDirect
            ? (ProxyStreamRelay.evictMostIdle(minIdleSeconds: 10) || NativeRelay.evictMostIdle(minIdleSeconds: 10))
            : (NativeRelay.evictMostIdle(minIdleSeconds: 10) || ProxyStreamRelay.evictMostIdle(minIdleSeconds: 10))
        lock.lock()
        if evicted || activeConnections < Self.maxConcurrentStreams {
            activeConnections += 1
            if evicted { evictedTcpConnections += 1 }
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

    func releaseStream() {
        lock.lock(); activeConnections -= 1; lock.unlock()
    }

    // MARK: - 接收 hev 交出的 SOCKS5 连接

    func acceptLoop(port: UInt16) {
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
            guard rc == 0, listen(fd, SOMAXCONN) == 0 else { close(fd); return }
            hevLock.lock()
            let stillRunning = running
            if stillRunning { socksListenFD = fd }
            hevLock.unlock()
            guard stillRunning else { close(fd); return }

            DiagLog("SOCKS 监听 \(port)")
            while running {
                let client = accept(fd, nil, nil)
                if client < 0 {
                    let err = errno
                    if err == EINTR { continue }
                    if err == EBADF || err == EINVAL || !running { break }
                    if err == EMFILE || err == ENFILE || err == ENOBUFS || err == ENOMEM {
                        usleep(50_000)
                        continue
                    }
                    usleep(10_000)
                    continue
                }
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
                final class OnceFlag: @unchecked Sendable {
                    private let lock = NSLock()
                    private var done = false
                    func testAndSet() -> Bool {
                        lock.lock(); defer { lock.unlock() }
                        if done { return false }
                        done = true
                        return true
                    }
                }
                let slotOnce = OnceFlag()
                nonisolated(unsafe) weak var weakEngine = self
                let releaseSlot: @Sendable () -> Void = {
                    if slotOnce.testAndSet() { weakEngine?.releaseStream() }
                }
                let requestStart = Date()
                let hs = InternalSocksHandshake(
                    fd: client,
                    socksUser: socksUser,
                    socksPass: socksPass,
                    timeout: 15
                ) { result in
                    switch result {
                    case .failure:
                        releaseSlot()
                    case .success(let target):
                        let connQueue = DispatchQueue(label: "com.alick.flame.proxy.conn.\(client)")
                        connQueue.async {
                            weakEngine?.continueAfterSocksHandshake(
                                client: client,
                                host: target.host,
                                port: target.port,
                                requestStart: requestStart,
                                connQueue: connQueue,
                                releaseSlot: releaseSlot
                            )
                        }
                    }
                }
                hs.start()
            }
            hevLock.lock()
            let needClose = (socksListenFD == fd)
            if needClose { socksListenFD = -1 }
            hevLock.unlock()
            if needClose { close(fd) }
        }
    }

    func continueAfterSocksHandshake(client: Int32,
                                     host: String,
                                     port: UInt16,
                                     requestStart: Date,
                                     connQueue: DispatchQueue,
                                     releaseSlot: @escaping @Sendable () -> Void) {
        var closeClientInDefer = true
        var handedOff = false
        defer {
            if closeClientInDefer { close(client) }
            if !handedOff { releaseSlot() }
        }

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
        let isExternalLANSource: Bool = {
            guard let src = h?.source, !src.isEmpty else { return false }
            let srcIP: String
            if src.hasPrefix("["), let end = src.firstIndex(of: "]") {
                srcIP = String(src[src.index(after: src.startIndex)..<end])
            } else if let colon = src.lastIndex(of: ":") {
                srcIP = String(src[..<colon])
            } else {
                srcIP = src
            }
            return Self.isExternalLANSource(ip: srcIP)
        }()
        let allowMITMForSource = !isExternalLANSource || LocalProxyServer.shared.currentSettings.mitmExternal
        /// MITM 分支是否已经回过 SOCKS 成功。回过了，透传路径不能再回一次。
        var socksSuccessSent = false
        if allowMITMForSource, let mitm = mitmRuntimeSnapshot(), mitm.shouldIntercept(host: mitmHost, port: port) {
            // MITM 路径（decideInterception / intercept）期望阻塞 socket
            let flags = fcntl(client, F_GETFL, 0)
            if flags >= 0 { _ = fcntl(client, F_SETFL, flags & ~O_NONBLOCK) }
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
                        // 我们自己的 DNS 代理，会再绕回 utun。仅当拨号目标仍是
                        // 原连接主机时才用其真实 IP 还原假 IP；跨主机目标
                        // （URL 改写 / Map Remote）用目标自身经 DirectEgress 解析。
                        let dialHost = (upstreamHost.caseInsensitiveCompare(mitmHost) == .orderedSame
                            ? realIP : nil) ?? upstreamHost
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
                    let dialTarget = HostsResolver.proxyTargetHost(for: upstreamHost)
                    return try await withCheckedThrowingContinuation { continuation in
                        native.connectTimed(host: dialTarget, port: upstreamPort,
                                            queue: .global(), timing: { _ in }) { result in
                            continuation.resume(with: result)
                        }
                    }
                }
                closeClientInDefer = false
                handedOff = true
                let mitmLocal = h?.source ?? Self.localAddressText(client)
                let mitmRemote = h?.realIP
                let mitmCountry = h?.realIP.flatMap { Self.countryText(for: $0) }
                let mitmRule = h?.rule
                let mitmGroup = RuleEngine.groupName(fromRule: h?.rule)
                let mitmPolicy = h?.policy
                let mitmSourcePort = h?.source.flatMap { src -> UInt16? in
                    guard let colon = src.lastIndex(of: ":") else { return nil }
                    return UInt16(src[src.index(after: colon)...])
                }
                Task { [mitmHost] in
                    defer {
                        close(client)
                        releaseSlot()
                    }
                    let ok = await mitm.intercept(
                        clientFD: client, host: mitmHost, port: port,
                        localAddress: mitmLocal, remoteAddress: mitmRemote,
                        country: mitmCountry, connectionRule: mitmRule,
                        connectionGroup: mitmGroup, connectionPolicy: mitmPolicy,
                        poolEgressID: mitmPolicy,
                        sourcePort: mitmSourcePort,
                        dialUpstream: dial)
                    if !ok {
                        Diag.log("mitm", "\(engineName) 接管失败 \(mitmHost):\(port)")
                    }
                }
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
            } else if host.hasPrefix(FakeIPPool.networkPrefix) || FakeIPPool.isFakeIPv6String(host) {
                DiagLog("DIRECT 缺少真实 IP（假地址 \(host)）")
                if !socksSuccessSent {
                    _ = send(client, [0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0] as [UInt8], 10, 0)
                }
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
            let reqLocalAddr = h?.source ?? Self.localAddressText(client)
            let reqCountry = Self.countryText(for: directHost)
            let reqGroup = RuleEngine.groupName(fromRule: h?.rule)
            var directInitialEvents: [(String, String)] = [
                ("Connection", "Handled by VIF" + (reqLocalAddr.map { " · \($0)" } ?? "")),
            ]
            if let domain = h?.domain, let real = h?.realIP {
                let isFake = host.hasPrefix(FakeIPPool.networkPrefix) || FakeIPPool.isFakeIPv6String(host)
                directInitialEvents.append((
                    "DNS",
                    isFake ? "Fake-IP \(host) mapped \(domain) → \(real)" : "DNS resolved \(domain) → \(real)"
                ))
            }
            if let rule = h?.rule, !rule.isEmpty {
                directInitialEvents.append(("Rule", "Rule matched: \(rule)"))
            }
            directInitialEvents.append(("Rule", "Policy selected: \(Self.directDisplayName)"))
            directInitialEvents.append(("Socket", "Connecting with address: \(directHost):\(port)"))
            let reqID = RequestLog.shared.begin(
                host: target, port: port, rule: h?.rule,
                group: reqGroup,
                policy: Self.directDisplayName, kind: "direct", proto: "TCP",
                localAddress: reqLocalAddr,
                remoteAddress: directHost,
                country: reqCountry,
                initialEvents: directInitialEvents)
            let mitmSnap = mitmRuntimeSnapshot()
            let maskSensitive = mitmSnap?.capture.headerPolicy.maskSensitive ?? true
            let directBodyPreviewEnabled = mitmSnap?.isBodyPreviewEnabled ?? false
            // MITM 判定阶段可能已经回过 SOCKS 成功；闭包里只能捕获 let。
            let alreadySent = socksSuccessSent
            handedOff = true
            DirectEgress.dial(host: directHost, port: port, queue: connQueue,
                              net: directNetOptions) { result in
                switch result {
                case .success(let stream):
                    LatencyStore.shared.recordSuccess(h?.policy ?? "")
                    let directConnectMs = max(0, Int(Date().timeIntervalSince(requestStart) * 1000))
                    RequestLog.shared.markConnected(reqID, milliseconds: directConnectMs)
                    if !alreadySent {
                        _ = send(relayFD, [0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0] as [UInt8], 10, 0)
                    }
                    let relay = NativeRelay(fd: relayFD, stream: stream,
                                            queue: connQueue, isProxy: false,
                                            targetHost: target, targetPort: port,
                                            ruleSource: h?.rule)
                    // **连接真正结束时**才补流量并标记完成。之前在这里就
                    // finish，等于每条连接刚建立就算「已完成」、流量永远 0，
                    // 界面上看不出连接是否真在传数据。
                    RequestLog.shared.setRelayID(reqID, relay.id.uuidString)
                    let httpTap = PlainHTTPPreviewTap(
                        store: TransactionStore.shared,
                        connectionID: relay.id,
                        host: target,
                        port: port,
                        rule: h?.rule,
                        group: reqGroup,
                        policy: Self.directDisplayName,
                        localAddress: reqLocalAddr,
                        remoteAddress: directHost,
                        country: reqCountry,
                        headerPolicy: HeaderPolicy(enabled: true, maskSensitive: maskSensitive),
                        bodyPreviewEnabled: directBodyPreviewEnabled,
                        onHTTPInfo: { txID, method, url, status, ct in
                            RequestLog.shared.setHTTPInfo(reqID, transactionID: txID,
                                                          method: method, url: url,
                                                          status: status, contentType: ct)
                        })
                    relay.onFirstByte = {
                        let ms = max(1, Int(Date().timeIntervalSince(requestStart) * 1000))
                        RequestLog.shared.markFirstByte(reqID, milliseconds: ms)
                    }
                    relay.onFirstPayload = { data in
                        guard !ProtocolSniffer.shared.shouldKeepRawTCP(host: target, port: port) else {
                            RequestLog.shared.setProtocol(reqID, "TCP")
                            return
                        }
                        let proto = ProtocolSniffer.sniff(payload: data, isTCP: true, port: port)
                        RequestLog.shared.setProtocol(reqID, proto)
                        if proto == "HTTPS" {
                            let sni = ProtocolSniffer.sniffHost(payload: data, isTCP: true)
                            RequestLog.shared.appendEvent(
                                reqID, category: "TLS",
                                message: sni.map { "TLS Client Hello SNI: \($0)" } ?? "TLS Client Hello detected"
                            )
                        } else if proto == "HTTP", let hHost = ProtocolSniffer.sniffHost(payload: data, isTCP: true) {
                            RequestLog.shared.appendEvent(reqID, category: "HTTP", message: "HTTP Host: \(hHost)")
                        }
                    }
                    relay.onClientPayload = { [weak relay] data in
                        if !httpTap.feedClient(data) {
                            relay?.onClientPayload = nil
                            if httpTap.isAborted { relay?.onServerPayload = nil }
                        }
                    }
                    relay.onServerPayload = { [weak relay] data in
                        if !httpTap.feedServer(data) {
                            relay?.onServerPayload = nil
                        }
                    }
                    relay.onFinish = { down, up in
                        httpTap.finish(bytesUp: up, bytesDown: down, error: nil)
                        RequestLog.shared.finish(reqID, bytesIn: down,
                                                 bytesOut: up, error: nil)
                        releaseSlot()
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
                    if !alreadySent {
                        _ = send(relayFD, [0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0] as [UInt8], 10, 0)
                    }
                    close(relayFD)
                    releaseSlot()
                }
            }
            return
        }

        guard let native = DialerRegistry.shared.dialer(for: h?.policy) else {
            let errMsg = "没有原生上游（策略 \(h?.policy ?? "nil")）"
            let failID = RequestLog.shared.begin(
                host: target, port: port,
                rule: h?.rule,
                group: RuleEngine.groupName(fromRule: h?.rule),
                policy: h?.policy,
                kind: "stream",
                localAddress: h?.source ?? Self.localAddressText(client),
                remoteAddress: h?.realIP ?? target,
                country: Self.countryText(for: h?.realIP ?? target))
            RequestLog.shared.finish(failID, bytesIn: 0, bytesOut: 0, error: errMsg)
            if !socksSuccessSent {
                _ = send(client, [0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0] as [UInt8], 10, 0)
            }
            DiagLog(errMsg)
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
            if !replied {
                _ = send(client, [0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0] as [UInt8], 10, 0)
                replied = true
            }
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
            let initialBytes = sniffed
            let alreadyReplied = replied
            // 请求记录：在这里落一条，把「目标 / 命中规则 / 最终节点」一次写全。
            // 与日志分开维护——日志是给人读的排查材料，这里是结构化数据，
            // 界面可以直接按字段展示，不需要再解析文本。
            let proxyLocalAddr = h?.source ?? Self.localAddressText(client)
            let proxyRemoteAddr = h?.realIP ?? dialHost
            let proxyCountry = Self.countryText(for: proxyRemoteAddr)
            let proxyRule = h?.rule
            let proxyMitmSnap = mitmRuntimeSnapshot()
            let proxyMaskSensitive = proxyMitmSnap?.capture.headerPolicy.maskSensitive ?? true
            let proxyBodyPreviewEnabled = proxyMitmSnap?.isBodyPreviewEnabled ?? false
            let proxyGroup = RuleEngine.groupName(fromRule: proxyRule)
            var proxyInitialEvents: [(String, String)] = [
                ("Connection", "Handled by VIF" + (proxyLocalAddr.map { " · \($0)" } ?? "")),
            ]
            if !initialBytes.isEmpty, dialHost != target {
                proxyInitialEvents.append(("TLS", "Sniffed SNI / Host: \(dialHost)"))
            }
            if let proxyRule, !proxyRule.isEmpty {
                proxyInitialEvents.append(("Rule", "Rule matched: \(proxyRule)"))
            }
            if let proxyGroup, let p = h?.policy, proxyGroup != p {
                proxyInitialEvents.append(("Rule", "Policy group: \(proxyGroup) → \(p)"))
            } else if let p = h?.policy, !p.isEmpty {
                proxyInitialEvents.append(("Rule", "Policy selected: \(p)"))
            }
            if let domain = h?.domain, let real = h?.realIP {
                let isFake = host.hasPrefix(FakeIPPool.networkPrefix) || FakeIPPool.isFakeIPv6String(host)
                proxyInitialEvents.append((
                    "DNS",
                    isFake ? "Fake-IP \(host) mapped \(domain) → \(real)" : "DNS mapping: \(domain) → \(real)"
                ))
            }
            let reqID = RequestLog.shared.begin(
                host: target, port: port,
                rule: proxyRule,
                group: proxyGroup,
                policy: h?.policy,
                kind: "stream", proto: "TCP",
                localAddress: proxyLocalAddr,
                remoteAddress: proxyRemoteAddr,
                country: proxyCountry,
                initialEvents: proxyInitialEvents)

            let initialPolicy = h?.policy ?? ""
            let groupName = RuleEngine.groupName(fromRule: h?.rule)
            let realIPU32 = IPPrefix.parseIP(h?.realIP ?? dialHost)
            let targetASN: UInt64? = realIPU32
                .flatMap { GeoIPStore.shared.autonomousSystem(of: $0)?.number }
            let canFailover = !alreadyReplied && groupName != nil
            let failoverFn = snapshotSmartFailoverResolver()

            /// 协调一次连接的透明故障转移与慢握手切换（最多重试 2 次），确保仅一条胜出流接管 relayFD。
            final class SmartDialCoordinator: @unchecked Sendable {
                private let lock = NSLock()
                private var settled = false
                private var inFlight = 0
                private var tried: Set<String> = []
                private var retriesUsed = 0
                private var slowTimer: DispatchWorkItem?
                private let maxRetries = 2

                let reqID: UUID
                let requestStart: Date
                let relayFD: Int32
                let connQueue: DispatchQueue
                let target: String
                let dialHost: String
                let port: UInt16
                let domainHint: String?
                let realIPU32: UInt32?
                let targetASN: UInt64?
                let groupName: String?
                let canFailover: Bool
                let alreadyReplied: Bool
                let initialBytes: Data
                let engineName: String
                let ruleSource: String?
                let localAddress: String?
                let remoteAddress: String?
                let country: String?
                let maskSensitive: Bool
                let bodyPreviewEnabled: Bool
                let failover: (@Sendable (String, String?, UInt32?, Set<String>) -> String?)?
                let releaseSlot: @Sendable () -> Void

                init(reqID: UUID, requestStart: Date, relayFD: Int32,
                     connQueue: DispatchQueue, target: String, dialHost: String, port: UInt16,
                     domainHint: String?, realIPU32: UInt32?, targetASN: UInt64?,
                     groupName: String?, canFailover: Bool, alreadyReplied: Bool,
                     initialBytes: Data, engineName: String,
                     ruleSource: String?, localAddress: String?,
                     remoteAddress: String?, country: String?, maskSensitive: Bool,
                     bodyPreviewEnabled: Bool,
                     failover: (@Sendable (String, String?, UInt32?, Set<String>) -> String?)?,
                     releaseSlot: @escaping @Sendable () -> Void) {
                    self.reqID = reqID
                    self.requestStart = requestStart
                    self.relayFD = relayFD
                    self.connQueue = connQueue
                    self.target = target
                    self.dialHost = dialHost
                    self.port = port
                    self.domainHint = domainHint
                    self.realIPU32 = realIPU32
                    self.targetASN = targetASN
                    self.groupName = groupName
                    self.canFailover = canFailover
                    self.alreadyReplied = alreadyReplied
                    self.initialBytes = initialBytes
                    self.engineName = engineName
                    self.ruleSource = ruleSource
                    self.localAddress = localAddress
                    self.remoteAddress = remoteAddress
                    self.country = country
                    self.maskSensitive = maskSensitive
                    self.bodyPreviewEnabled = bodyPreviewEnabled
                    self.failover = failover
                    self.releaseSlot = releaseSlot
                }

                private func cancelSlowTimer() {
                    lock.lock()
                    let t = slowTimer
                    slowTimer = nil
                    lock.unlock()
                    t?.cancel()
                }

                func launch(policyName: String, dialer: any ProxyDialer, isPrimary: Bool,
                            alreadyReserved: Bool = false) {
                    let attemptStart = Date()
                    if !alreadyReserved {
                        let shouldStart: Bool = {
                            lock.lock(); defer { lock.unlock() }
                            guard !settled else { return false }
                            tried.insert(policyName)
                            inFlight += 1
                            return true
                        }()
                        guard shouldStart else { return }
                    }
                    RequestLog.shared.appendEvent(
                        reqID, category: "Proxy",
                        message: isPrimary
                            ? "Connecting via「\(policyName)」→ \(dialHost):\(port)"
                            : "Failover dialing「\(policyName)」→ \(dialHost):\(port)"
                    )

                    // 慢握手并发竞速备份（Surge 风格）：仅对主尝试启用，按节点历史均值 × 1.8 + 0.15s 动态计算阈值（0.35s...3.0s，无历史默认 1.5s）。
                    if isPrimary, canFailover, let groupName, let failover {
                        let slowThresholdSec: TimeInterval = {
                            if let expected = LatencyStore.shared.expectedConnectLatency(for: policyName) {
                                return min(3.0, max(0.35, expected * 1.8 + 0.15))
                            }
                            return 1.5
                        }()
                        let timer = DispatchWorkItem { [weak self] in
                            guard let self else { return }
                            let excluding: Set<String>? = {
                                self.lock.lock(); defer { self.lock.unlock() }
                                guard !self.settled, self.retriesUsed < self.maxRetries else { return nil }
                                return self.tried
                            }()
                            guard let excluding,
                                  let nextPolicy = failover(groupName, self.domainHint ?? self.target,
                                                            self.realIPU32, excluding),
                                  let nextDialer = DialerRegistry.shared.dialer(for: nextPolicy) else {
                                return
                            }
                            // 同一临界区内原子登记 tried + inFlight + retriesUsed，防止与 .failure 竞态重复拨同一节点或误判 inFlight==0。
                            let reserved: Bool = {
                                self.lock.lock(); defer { self.lock.unlock() }
                                guard !self.settled,
                                      self.retriesUsed < self.maxRetries,
                                      !self.tried.contains(nextPolicy) else { return false }
                                self.retriesUsed += 1
                                self.tried.insert(nextPolicy)
                                self.inFlight += 1
                                return true
                            }()
                            guard reserved else { return }
                            RequestLog.shared.appendEvent(
                                self.reqID, category: "Proxy",
                                message: "Slow handshake (>\(String(format: "%.1f", slowThresholdSec))s), racing「\(policyName)」→「\(nextPolicy)」"
                            )
                            Diag.log("proxy", "\(self.engineName) smart 慢握手切换（>\(String(format: "%.1f", slowThresholdSec))s）\(self.target):\(self.port) \(policyName) → \(nextPolicy)")
                            self.launch(policyName: nextPolicy, dialer: nextDialer, isPrimary: false, alreadyReserved: true)
                        }
                        lock.lock()
                        slowTimer = timer
                        lock.unlock()
                        connQueue.asyncAfter(deadline: .now() + slowThresholdSec, execute: timer)
                    }

                    let effectiveDialHost = HostsResolver.proxyTargetHost(for: dialHost)
                    let protoLabel = dialer.protocolLabel
                    dialer.connectTimed(host: effectiveDialHost, port: port, queue: connQueue,
                                        timing: { [reqID, target, port] ms in
                        RequestLog.shared.markProxyReady(reqID, milliseconds: ms)
                        Diag.log(.verbose, "timing", "\(target):\(port) 代理就绪=\(ms)ms")
                    }) { [self] result in
                        if isPrimary { self.cancelSlowTimer() }
                        switch result {
                        case .success(let stream):
                            let connectMs = Int(Date().timeIntervalSince(attemptStart) * 1000)
                            let won: Bool = {
                                self.lock.lock(); defer { self.lock.unlock() }
                                self.inFlight = max(0, self.inFlight - 1)
                                if self.settled { return false }
                                self.settled = true
                                return true
                            }()
                            guard won else {
                                stream.cancel()
                                return
                            }
                            self.cancelSlowTimer()
                            let totalConnectMs = Int(Date().timeIntervalSince(self.requestStart) * 1000)
                            RequestLog.shared.markConnected(self.reqID, milliseconds: totalConnectMs)
                            Diag.log(.verbose, "timing", "\(self.target):\(self.port) 节点=\(policyName) connect=\(connectMs)ms")
                            if !self.alreadyReplied {
                                _ = send(self.relayFD, [0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0] as [UInt8], 10, 0)
                            }
                            let relay = NativeRelay(fd: self.relayFD, stream: stream,
                                                    queue: self.connQueue,
                                                    isProxy: true,
                                                    groupName: self.groupName,
                                                    policyName: policyName,
                                                    targetHost: self.target, targetPort: self.port,
                                                    ruleSource: self.ruleSource,
                                                    initialBytes: self.initialBytes)
                            let target = self.target
                            let port = self.port
                            let reqID = self.reqID
                            let targetASN = self.targetASN
                            let engineName = self.engineName
                            let releaseSlot = self.releaseSlot
                            final class RelayStateBox: @unchecked Sendable {
                                private let lock = NSLock()
                                private var noDataFired = false
                                private var relayErr: String?
                                func markNoDataFired() { lock.lock(); noDataFired = true; lock.unlock() }
                                var hasNoDataFired: Bool { lock.lock(); defer { lock.unlock() }; return noDataFired }
                                func setError(_ msg: String) {
                                    lock.lock()
                                    if relayErr == nil { relayErr = msg }
                                    lock.unlock()
                                }
                                var errorText: String? { lock.lock(); defer { lock.unlock() }; return relayErr }
                            }
                            let relayState = RelayStateBox()
                            relay.onFirstByte = {
                                let ms = max(1, Int(Date().timeIntervalSince(attemptStart) * 1000))
                                RequestLog.shared.markFirstByte(reqID, milliseconds: ms)
                                LatencyStore.shared.recordSuccess(
                                    policyName, connectMs: connectMs, host: target, asn: targetASN)
                                LatencyStore.shared.recordFirstByte(
                                    policyName, firstByteMs: ms, host: target, asn: targetASN)
                                Diag.log(.verbose, "timing", "\(target):\(port) 首字节=\(ms)ms")
                            }
                            relay.noDataTimeoutSeconds = 8.0
                            relay.onNoDataTimeout = {
                                relayState.markNoDataFired()
                                relayState.setError("first_byte_timeout: 8s 无回包")
                                RequestLog.shared.appendEvent(
                                    reqID, category: "Error",
                                    message: "No response data within 8s timeout [\(policyName)]"
                                )
                                ProtocolErrorMetrics.record(protocol: protoLabel, stage: "first_byte_timeout",
                                                            error: "8s 无回包 [\(policyName)]")
                                Diag.logRateLimited(.warning, "proxy",
                                                    key: "nodata|\(protoLabel)|\(policyName)", window: 10,
                                                    "\(engineName) TCP 建连后 8s 无回包 \(target):\(port) [proto=\(protoLabel) policy=\(policyName)]")
                                LatencyStore.shared.recordFailure(policyName, host: target, asn: targetASN)
                            }
                            relay.onErrorClose = { stage, errMsg, down, up in
                                let fullErr = "\(stage): \(errMsg)"
                                relayState.setError(fullErr)
                                ProtocolErrorMetrics.record(protocol: protoLabel, stage: stage, error: errMsg)
                                Diag.logRateLimited(.warning, "proxy",
                                                    key: "relay|\(protoLabel)|\(policyName)|\(stage)", window: 5,
                                                    "\(engineName) 中继异常中断 \(target):\(port) [proto=\(protoLabel) policy=\(policyName) stage=\(stage) ↑\(up)B ↓\(down)B] \(errMsg)")
                            }
                            RequestLog.shared.setRelayID(reqID, relay.id.uuidString)
                            let httpTap = PlainHTTPPreviewTap(
                                store: TransactionStore.shared,
                                connectionID: relay.id,
                                host: target,
                                port: port,
                                rule: self.ruleSource,
                                group: self.groupName,
                                policy: policyName,
                                localAddress: self.localAddress,
                                remoteAddress: self.remoteAddress,
                                country: self.country,
                                headerPolicy: HeaderPolicy(enabled: true, maskSensitive: self.maskSensitive),
                                bodyPreviewEnabled: self.bodyPreviewEnabled,
                                onHTTPInfo: { txID, method, url, status, ct in
                                    RequestLog.shared.setHTTPInfo(reqID, transactionID: txID,
                                                                  method: method, url: url,
                                                                  status: status, contentType: ct)
                                })
                            relay.onFirstPayload = { data in
                                guard !ProtocolSniffer.shared.shouldKeepRawTCP(host: target, port: port) else {
                                    RequestLog.shared.setProtocol(reqID, "TCP")
                                    return
                                }
                                let proto = ProtocolSniffer.sniff(payload: data, isTCP: true, port: port)
                                RequestLog.shared.setProtocol(reqID, proto)
                                if proto == "HTTPS" {
                                    let sni = ProtocolSniffer.sniffHost(payload: data, isTCP: true)
                                    RequestLog.shared.appendEvent(
                                        reqID, category: "TLS",
                                        message: sni.map { "TLS Client Hello SNI: \($0)" } ?? "TLS Client Hello detected"
                                    )
                                } else if proto == "HTTP", let hHost = ProtocolSniffer.sniffHost(payload: data, isTCP: true) {
                                    RequestLog.shared.appendEvent(reqID, category: "HTTP", message: "HTTP Host: \(hHost)")
                                }
                            }
                            relay.onClientPayload = { [weak relay] data in
                                if !httpTap.feedClient(data) {
                                    relay?.onClientPayload = nil
                                    if httpTap.isAborted { relay?.onServerPayload = nil }
                                }
                            }
                            relay.onServerPayload = { [weak relay] data in
                                if !httpTap.feedServer(data) {
                                    relay?.onServerPayload = nil
                                }
                            }
                            relay.onFinish = { down, up in
                                if up > 0 && down == 0 && !relayState.hasNoDataFired && relayState.errorText == nil {
                                    relayState.setError("zero_reply_close: 发出 \(up)B 后 0 回包断连")
                                    ProtocolErrorMetrics.record(protocol: protoLabel, stage: "zero_reply_close",
                                                                error: "发出 \(up)B 后 0 回包断连 [\(policyName)]")
                                    Diag.logRateLimited(.warning, "proxy",
                                                        key: "zeroreply|\(protoLabel)|\(policyName)", window: 10,
                                                        "\(engineName) TCP 发出数据后 0 回包断连 \(target):\(port) [proto=\(protoLabel) policy=\(policyName)]")
                                    LatencyStore.shared.recordFailure(policyName, host: target, asn: targetASN)
                                }
                                let finalErr = relayState.errorText
                                httpTap.finish(bytesUp: up, bytesDown: down, error: finalErr)
                                RequestLog.shared.finish(reqID, bytesIn: down,
                                                         bytesOut: up, error: finalErr)
                                LatencyStore.shared.recordTransfer(
                                    policyName, bytesIn: down, bytesOut: up,
                                    durationSec: Date().timeIntervalSince(attemptStart),
                                    host: target, asn: targetASN)
                                releaseSlot()
                            }
                            relay.onTraffic = { down, up in
                                RequestLog.shared.updateTraffic(reqID, bytesIn: down,
                                                                bytesOut: up)
                            }
                            NativeRelay.retain(relay)
                            relay.start()
                        case .failure(let e):
                            LatencyStore.shared.recordFailure(policyName, host: self.target, asn: self.targetASN)
                            enum Action { case ignore, tryFailover(Set<String>), waitOthers, giveUp }
                            let action: Action = {
                                self.lock.lock(); defer { self.lock.unlock() }
                                self.inFlight = max(0, self.inFlight - 1)
                                if self.settled { return .ignore }
                                if self.canFailover, self.retriesUsed < self.maxRetries {
                                    return .tryFailover(self.tried)
                                }
                                if self.inFlight > 0 { return .waitOthers }
                                self.settled = true
                                return .giveUp
                            }()
                            switch action {
                            case .tryFailover(let excluding):
                                if let groupName = self.groupName,
                                   let failover = self.failover,
                                   let nextPolicy = failover(groupName, self.domainHint ?? self.target,
                                                             self.realIPU32, excluding),
                                   let nextDialer = DialerRegistry.shared.dialer(for: nextPolicy) {
                                    let reserved: Bool = {
                                        self.lock.lock(); defer { self.lock.unlock() }
                                        guard !self.settled,
                                              self.retriesUsed < self.maxRetries,
                                              !self.tried.contains(nextPolicy) else { return false }
                                        self.retriesUsed += 1
                                        self.tried.insert(nextPolicy)
                                        self.inFlight += 1
                                        return true
                                    }()
                                    if reserved {
                                        RequestLog.shared.appendEvent(
                                            self.reqID, category: "Proxy",
                                            message: "「\(policyName)」failed (\(e.localizedDescription)), switching to「\(nextPolicy)」"
                                        )
                                        Diag.log("proxy", "\(self.engineName) smart 透明故障转移 \(self.target):\(self.port) \(policyName) → \(nextPolicy)（\(e.localizedDescription)）")
                                        self.launch(policyName: nextPolicy, dialer: nextDialer, isPrimary: false, alreadyReserved: true)
                                        return
                                    }
                                }
                                let shouldClose: Bool = {
                                    self.lock.lock(); defer { self.lock.unlock() }
                                    if self.settled || self.inFlight > 0 { return false }
                                    self.settled = true
                                    return true
                                }()
                                if shouldClose {
                                    ProtocolErrorMetrics.record(protocol: protoLabel, stage: "dial",
                                                                error: e.localizedDescription)
                                    RequestLog.shared.finish(self.reqID, bytesIn: 0, bytesOut: 0,
                                                             error: e.localizedDescription)
                                    Diag.logRateLimited(.warning, "proxy",
                                                        key: "dial|\(protoLabel)|\(policyName)", window: 5,
                                                        "\(self.engineName) 原生拨号失败 \(self.target):\(self.port) [proto=\(protoLabel) policy=\(policyName)] \(e.localizedDescription)")
                                    if !self.alreadyReplied {
                                        _ = send(self.relayFD, [0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0] as [UInt8], 10, 0)
                                    }
                                    close(self.relayFD)
                                    self.releaseSlot()
                                }
                            case .giveUp:
                                ProtocolErrorMetrics.record(protocol: protoLabel, stage: "dial",
                                                            error: e.localizedDescription)
                                RequestLog.shared.finish(self.reqID, bytesIn: 0, bytesOut: 0,
                                                         error: e.localizedDescription)
                                Diag.logRateLimited(.warning, "proxy",
                                                    key: "dial|\(protoLabel)|\(policyName)", window: 5,
                                                    "\(self.engineName) 原生拨号失败 \(self.target):\(self.port) [proto=\(protoLabel) policy=\(policyName)] \(e.localizedDescription)")
                                if !self.alreadyReplied {
                                    _ = send(self.relayFD, [0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0] as [UInt8], 10, 0)
                                }
                                close(self.relayFD)
                                self.releaseSlot()
                            case .waitOthers, .ignore:
                                break
                            }
                        }
                    }
                }
            }

            handedOff = true
            let coordinator = SmartDialCoordinator(
                reqID: reqID, requestStart: requestStart, relayFD: relayFD,
                connQueue: connQueue, target: target, dialHost: dialHost, port: port,
                domainHint: h?.domain, realIPU32: realIPU32, targetASN: targetASN,
                groupName: groupName, canFailover: canFailover,
                alreadyReplied: alreadyReplied, initialBytes: initialBytes,
                engineName: engineName,
                ruleSource: proxyRule, localAddress: proxyLocalAddr,
                remoteAddress: proxyRemoteAddr, country: proxyCountry,
                maskSensitive: proxyMaskSensitive,
                bodyPreviewEnabled: proxyBodyPreviewEnabled,
                failover: failoverFn,
                releaseSlot: releaseSlot)
            coordinator.launch(policyName: initialPolicy, dialer: native, isPrimary: true)
            return
    }
}

private extension StreamProxyEngine {
    /// 发起方是否属于隧道外局域网（hev 与 lwip-direct 共用的 MITM 来源门控）。
    /// 本机回环、隧道虚拟段（198.18/198.19）与 ULA 不算外部来源。
    static func isExternalLANSource(ip: String) -> Bool {
        if ip.isEmpty || ip == "127.0.0.1" || ip == "::1"
            || ip.hasPrefix("10.0.0.")
            || ip.hasPrefix("198.18.")
            || ip.hasPrefix("198.19.")
            || ip.hasPrefix("fc00:")
            || ip.hasPrefix("fd") {
            return false
        }
        return true
    }

    static func isIPLiteral(_ s: String) -> Bool {
        var addr = in_addr()
        return s.withCString { inet_pton(AF_INET, $0, &addr) == 1 }
    }

    /// 非阻塞读首段数据，最多等 timeoutMs，够解析 ClientHello 就行。
    /// 用 poll 等待数据就绪替代 20ms usleep 忙等轮询，消除首包建连无谓延迟。
    static func peekFirstBytes(fd: Int32, max: Int, timeoutMs: Int) -> Data {
        var out = Data()
        out.reserveCapacity(min(max, 1500))
        var buf = [UInt8](repeating: 0, count: max)
        let deadline = Date().addingTimeInterval(Double(timeoutMs) / 1000)
        while out.count < max {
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
                let remMs = Int32(deadline.timeIntervalSinceNow * 1000)
                if remMs <= 0 { break }
                var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
                let ready = poll(&pfd, 1, remMs)
                if ready <= 0 {
                    if ready < 0 && errno == EINTR { continue }
                    break
                }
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


// MARK: - P3: lwIP raw API 直连交付（零 socketpair / 零回环 SOCKS5）

/// 基于 `lwip_bridge.c` 单线程 raw API 的 `ProxyStream` 实现。
final class LwIPTCPStream: ProxyStream, @unchecked Sendable {
    let connID: UInt64
    private let bridge: LwIPDirectBridge
    private let lock = NSLock()

    private var recvQueue: [Data] = []
    private var recvQueueHead = 0
    private var recvOffset = 0
    private var recvEOF = false
    private var closed = false
    private var terminalError: Error?

    private var pendingReceive: (maxLen: Int, completion: (Data?, Bool, Error?) -> Void)?

    private struct PendingSend {
        let data: Data
        var offset: Int
        let completion: (Error?) -> Void
    }
    private var pendingSends: [PendingSend] = []
    private var pendingSendHead = 0
    private var sendFinished = false
    private var shutdownWriteIssued = false

    private var _onFailure: ((Error) -> Void)?
    var onFailure: ((Error) -> Void)? {
        get {
            lock.lock(); defer { lock.unlock() }
            return _onFailure
        }
        set {
            lock.lock()
            _onFailure = newValue
            lock.unlock()
        }
    }

    init(connID: UInt64, bridge: LwIPDirectBridge) {
        self.connID = connID
        self.bridge = bridge
    }

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        guard !data.isEmpty else { completion(nil); return }
        lock.lock()
        if closed || sendFinished {
            let err = terminalError ?? DialerError.transport("lwIP stream closed")
            lock.unlock()
            completion(err)
            return
        }
        pendingSends.append(PendingSend(data: data, offset: 0, completion: completion))
        let needKick = (pendingSends.count - pendingSendHead == 1)
        lock.unlock()
        if needKick {
            bridge.queue.async { [weak self] in self?.drainSendsOnLwIPQueue() }
        }
    }

    func receive(maximumLength: Int, completion: @escaping (Data?, Bool, Error?) -> Void) {
        let maxLen = max(1, maximumLength)
        lock.lock()
        if let chunk = popRecvLocked(maxLen: maxLen) {
            lock.unlock()
            let consumed = chunk.count
            bridge.queue.async { [connID] in
                lwip_bridge_recved(connID, UInt16(min(consumed, Int(UInt16.max))))
            }
            completion(chunk, false, nil)
            return
        }
        if recvEOF {
            lock.unlock()
            completion(nil, true, nil)
            return
        }
        if closed {
            let err = terminalError
            lock.unlock()
            completion(nil, true, err)
            return
        }
        pendingReceive = (maxLen, completion)
        lock.unlock()
    }

    func finishSend() {
        lock.lock()
        guard !sendFinished && !closed else { lock.unlock(); return }
        sendFinished = true
        let idle = (pendingSendHead >= pendingSends.count)
        if idle { shutdownWriteIssued = true }
        lock.unlock()
        if idle {
            bridge.queue.async { [connID] in lwip_bridge_shutdown_write(connID) }
        }
    }

    func cancel() {
        lock.lock()
        if closed { lock.unlock(); return }
        closed = true
        let err = terminalError ?? DialerError.transport("lwIP stream cancelled")
        let rx = pendingReceive
        pendingReceive = nil
        let txs = pendingSendHead < pendingSends.count ? Array(pendingSends[pendingSendHead...]) : []
        pendingSends.removeAll()
        pendingSendHead = 0
        _onFailure = nil
        let graceful = recvEOF && sendFinished
        lock.unlock()

        rx?.completion(nil, true, err)
        for tx in txs { tx.completion(err) }
        bridge.removeStream(connID: connID)
        bridge.queue.async { [connID] in
            if graceful {
                lwip_bridge_close(connID)
            } else {
                lwip_bridge_abort(connID)
            }
        }
    }

    // MARK: - lwIP 串行队列回调

    func handleRecvOnLwIPQueue(data: Data?, isEOF: Bool) {
        lock.lock()
        if closed { lock.unlock(); return }
        if let data, !data.isEmpty {
            recvQueue.append(data)
        }
        if isEOF { recvEOF = true }
        if let rx = pendingReceive {
            if let chunk = popRecvLocked(maxLen: rx.maxLen) {
                pendingReceive = nil
                lock.unlock()
                lwip_bridge_recved(connID, UInt16(min(chunk.count, Int(UInt16.max))))
                rx.completion(chunk, false, nil)
                return
            } else if recvEOF {
                pendingReceive = nil
                lock.unlock()
                rx.completion(nil, true, nil)
                return
            }
        }
        lock.unlock()
    }

    func handleSentOnLwIPQueue() {
        drainSendsOnLwIPQueue()
    }

    func handleErrOnLwIPQueue(code: Int32) {
        lock.lock()
        if closed { lock.unlock(); return }
        closed = true
        let err = DialerError.transport("lwIP TCP error \(code)")
        terminalError = err
        let rx = pendingReceive
        pendingReceive = nil
        let txs = pendingSendHead < pendingSends.count ? Array(pendingSends[pendingSendHead...]) : []
        pendingSends.removeAll()
        pendingSendHead = 0
        let failCb = _onFailure
        _onFailure = nil
        lock.unlock()

        bridge.removeStream(connID: connID)
        rx?.completion(nil, true, err)
        for tx in txs { tx.completion(err) }
        failCb?(err)
    }

    private func drainSendsOnLwIPQueue() {
        bridge.beginOutputBatch()
        defer { bridge.endOutputBatch() }
        while true {
            lock.lock()
            if closed {
                let err = terminalError ?? DialerError.transport("lwIP stream closed")
                let txs = pendingSendHead < pendingSends.count ? Array(pendingSends[pendingSendHead...]) : []
                pendingSends.removeAll()
                pendingSendHead = 0
                lock.unlock()
                for tx in txs { tx.completion(err) }
                return
            }
            guard pendingSendHead < pendingSends.count else {
                let needShutdown = sendFinished && !shutdownWriteIssued
                if needShutdown { shutdownWriteIssued = true }
                lock.unlock()
                if needShutdown { lwip_bridge_shutdown_write(connID) }
                return
            }
            let current = pendingSends[pendingSendHead]
            let remaining = current.data.count - current.offset
            lock.unlock()

            var written: Int = 0
            let rc: Int32 = current.data.withUnsafeBytes { raw in
                guard let base = raw.baseAddress else { return -1 }
                return lwip_bridge_write(
                    connID,
                    base.advanced(by: current.offset).assumingMemoryBound(to: UInt8.self),
                    remaining,
                    &written
                )
            }
            if rc < 0 {
                handleErrOnLwIPQueue(code: rc)
                return
            }
            if written == 0 {
                // tcp_sndbuf 已满：挂起等待 on_sent 回调再继续
                return
            }
            lock.lock()
            guard pendingSendHead < pendingSends.count else { lock.unlock(); return }
            pendingSends[pendingSendHead].offset += written
            if pendingSends[pendingSendHead].offset >= pendingSends[pendingSendHead].data.count {
                let done = pendingSends[pendingSendHead]
                pendingSendHead += 1
                if pendingSendHead >= pendingSends.count {
                    pendingSends.removeAll(keepingCapacity: true)
                    pendingSendHead = 0
                } else if pendingSendHead >= 32 && pendingSendHead * 2 >= pendingSends.count {
                    pendingSends.removeFirst(pendingSendHead)
                    pendingSendHead = 0
                }
                let needShutdown = sendFinished && pendingSendHead >= pendingSends.count && !shutdownWriteIssued
                if needShutdown { shutdownWriteIssued = true }
                lock.unlock()
                done.completion(nil)
                if needShutdown {
                    lwip_bridge_shutdown_write(connID)
                    return
                }
            } else {
                // lwip_bridge_write 单次最多写 u16_t(65535B)，对 64KiB 块会剩余 1B；
                // 只要本次 written > 0 就继续循环排空，直到写完或 tcp_sndbuf 满返回 written == 0。
                lock.unlock()
                continue
            }
        }
    }

    private func popRecvLocked(maxLen: Int) -> Data? {
        guard recvQueueHead < recvQueue.count else { return nil }
        let first = recvQueue[recvQueueHead]
        let avail = first.count - recvOffset
        if recvOffset == 0 && avail <= maxLen {
            recvQueue[recvQueueHead] = Data()
            recvQueueHead += 1
            if recvQueueHead >= recvQueue.count {
                recvQueue.removeAll(keepingCapacity: true)
                recvQueueHead = 0
            } else if recvQueueHead >= 32 && recvQueueHead * 2 >= recvQueue.count {
                recvQueue.removeFirst(recvQueueHead)
                recvQueueHead = 0
            }
            return first
        }
        let take = min(maxLen, avail)
        let start = first.startIndex + recvOffset
        let slice = Data(first[start..<(start + take)])
        recvOffset += take
        if recvOffset >= first.count {
            recvQueue[recvQueueHead] = Data()
            recvQueueHead += 1
            recvOffset = 0
            if recvQueueHead >= recvQueue.count {
                recvQueue.removeAll(keepingCapacity: true)
                recvQueueHead = 0
            } else if recvQueueHead >= 32 && recvQueueHead * 2 >= recvQueue.count {
                recvQueue.removeFirst(recvQueueHead)
                recvQueueHead = 0
            }
        }
        return slice
    }
}

/// 单线程串行驱动的 lwIP raw API 桥接管理器（严禁与 hev 同时初始化）。
final class LwIPDirectBridge: @unchecked Sendable {
    static let shared = LwIPDirectBridge()

    let queue = DispatchQueue(label: "com.alick.flame.lwip.direct", qos: .userInitiated)
    private var timer: DispatchSourceTimer?
    private let streamsLock = NSLock()
    private var streams: [UInt64: LwIPTCPStream] = [:]
    private var onOutputPacket: (@Sendable (Data) -> Void)?
    private var onOutputBatch: (@Sendable ([Data]) -> Void)?
    private var outputBatchBuf: [Data] = []
    private var outputBatchDepth = 0
    private var onAcceptConn: (@Sendable (LwIPTCPStream, String, UInt16, String, UInt16, Bool) -> Void)?

    /// 入站包的突发合并：pump 逐包调 input 时只入队，由 lwIP 串行队列一次灌一批，
    /// 把每包一次 queue.async 降到每批一次。FLAME_LWIP_INPUT_BATCH=0 可回退逐包。
    private static let inputBatchEnabled =
        Foundation.ProcessInfo.processInfo.environment["FLAME_LWIP_INPUT_BATCH"] != "0"
    private static let maxPendingInput = 1024
    private let inputLock = NSLock()
    private var pendingInput: [Data] = []
    private var inputDrainScheduled = false
    private var inputStopped = true
    private var droppedInputPackets = 0

    private init() {}

    func beginOutputBatch() {
        outputBatchDepth += 1
    }

    func endOutputBatch() {
        outputBatchDepth = max(0, outputBatchDepth - 1)
        if outputBatchDepth == 0 && !outputBatchBuf.isEmpty {
            let batch = outputBatchBuf
            outputBatchBuf.removeAll(keepingCapacity: true)
            onOutputBatch?(batch)
        }
    }

    private func emitOutput(_ pkt: Data) {
        if outputBatchDepth > 0, let batchHandler = onOutputBatch {
            outputBatchBuf.append(pkt)
            if outputBatchBuf.count >= 64 {
                let batch = outputBatchBuf
                outputBatchBuf.removeAll(keepingCapacity: true)
                batchHandler(batch)
            }
            return
        }
        if let batchHandler = onOutputBatch {
            batchHandler([pkt])
        } else {
            onOutputPacket?(pkt)
        }
    }

    func start(
        mtu: Int,
        onOutput: @escaping @Sendable (Data) -> Void,
        onOutputBatch: (@Sendable ([Data]) -> Void)? = nil,
        onAccept: @escaping @Sendable (LwIPTCPStream, String, UInt16, String, UInt16, Bool) -> Void
    ) {
        // 同步开放入站排队：避免 startLwIPDirectBridge 刚设 running=true、queue.async 尚未执行时丢弃首包 SYN。
        inputLock.lock()
        inputStopped = false
        pendingInput.removeAll(keepingCapacity: true)
        inputDrainScheduled = false
        inputLock.unlock()

        queue.async {
            self.timer?.cancel()
            self.timer = nil
            self.outputBatchBuf.removeAll(keepingCapacity: true)
            self.outputBatchDepth = 0
            self.onOutputPacket = onOutput
            self.onOutputBatch = onOutputBatch
            self.onAcceptConn = onAccept
            let ctx = Unmanaged.passUnretained(self).toOpaque()
            let rc = lwip_bridge_init(
                UInt16(max(576, min(mtu, 9000))),
                { pkt, len, rawCtx in
                    guard let pkt, len > 0, let rawCtx else { return }
                    let bridge = Unmanaged<LwIPDirectBridge>.fromOpaque(rawCtx).takeUnretainedValue()
                    bridge.emitOutput(Data(bytes: pkt, count: len))
                },
                { connID, srcIP, srcPort, dstIP, dstPort, isV6, rawCtx in
                    guard let rawCtx else { return }
                    let bridge = Unmanaged<LwIPDirectBridge>.fromOpaque(rawCtx).takeUnretainedValue()
                    let sIP = srcIP.map { String(cString: $0) } ?? ""
                    let dIP = dstIP.map { String(cString: $0) } ?? ""
                    let stream = LwIPTCPStream(connID: connID, bridge: bridge)
                    bridge.streamsLock.lock()
                    bridge.streams[connID] = stream
                    bridge.streamsLock.unlock()
                    bridge.onAcceptConn?(stream, sIP, srcPort, dIP, dstPort, isV6 != 0)
                },
                { connID, data, len, isEOF, rawCtx in
                    guard let rawCtx else { return }
                    let bridge = Unmanaged<LwIPDirectBridge>.fromOpaque(rawCtx).takeUnretainedValue()
                    let stream = bridge.stream(for: connID)
                    let chunk: Data? = (data != nil && len > 0) ? Data(bytes: data!, count: len) : nil
                    stream?.handleRecvOnLwIPQueue(data: chunk, isEOF: isEOF != 0)
                },
                { connID, _, rawCtx in
                    guard let rawCtx else { return }
                    let bridge = Unmanaged<LwIPDirectBridge>.fromOpaque(rawCtx).takeUnretainedValue()
                    bridge.stream(for: connID)?.handleSentOnLwIPQueue()
                },
                { connID, errCode, rawCtx in
                    guard let rawCtx else { return }
                    let bridge = Unmanaged<LwIPDirectBridge>.fromOpaque(rawCtx).takeUnretainedValue()
                    bridge.stream(for: connID)?.handleErrOnLwIPQueue(code: errCode)
                },
                ctx
            )
            if rc != 0 {
                Diag.log("proxy", "lwip_bridge_init 失败 rc=\(rc)")
                return
            }
            let t = DispatchSource.makeTimerSource(queue: self.queue)
            t.schedule(deadline: .now() + .milliseconds(250), repeating: .milliseconds(250))
            t.setEventHandler { lwip_bridge_timer_tick() }
            t.resume()
            self.timer = t
            Diag.log("proxy", "lwip-direct 启动完成 mtu=\(mtu)（零回环 SOCKS5）")
        }
    }

    func stop() {
        queue.async {
            self.inputLock.lock()
            self.inputStopped = true
            self.pendingInput.removeAll(keepingCapacity: true)
            self.inputDrainScheduled = false
            self.inputLock.unlock()
            self.timer?.cancel()
            self.timer = nil
            lwip_bridge_shutdown()
            self.streamsLock.lock()
            let activeStreams = Array(self.streams.values)
            self.streams.removeAll()
            self.streamsLock.unlock()
            for stream in activeStreams {
                stream.handleErrOnLwIPQueue(code: -1)
            }
            self.outputBatchBuf.removeAll(keepingCapacity: false)
            self.outputBatchDepth = 0
            self.onOutputPacket = nil
            self.onOutputBatch = nil
            self.onAcceptConn = nil
        }
    }

    func input(_ packet: Data) {
        guard Self.inputBatchEnabled else {
            queue.async { Self.feed(packet) }
            return
        }
        inputLock.lock()
        if inputStopped {
            inputLock.unlock()
            return
        }
        var droppedToLog = 0
        if pendingInput.count < Self.maxPendingInput {
            pendingInput.append(packet)
        } else {
            droppedInputPackets &+= 1
            if droppedInputPackets % 128 == 1 {
                droppedToLog = droppedInputPackets
            }
        }
        let schedule = !inputDrainScheduled
        if schedule { inputDrainScheduled = true }
        inputLock.unlock()
        if droppedToLog > 0 {
            Diag.log(.warning, "lwip", "入站批队列满，累计丢弃 \(droppedToLog) 个包")
        }
        if schedule {
            queue.async { self.drainInput() }
        }
    }

    private func drainInput() {
        while true {
            inputLock.lock()
            if inputStopped || pendingInput.isEmpty {
                inputDrainScheduled = false
                inputLock.unlock()
                return
            }
            let batch = pendingInput
            pendingInput.removeAll(keepingCapacity: true)
            inputLock.unlock()
            beginOutputBatch()
            for packet in batch { Self.feed(packet) }
            endOutputBatch()
        }
    }

    func droppedInputPacketCount() -> Int {
        inputLock.lock(); defer { inputLock.unlock() }
        return droppedInputPackets
    }

    private static func feed(_ packet: Data) {
        packet.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return }
            _ = lwip_bridge_input(base.assumingMemoryBound(to: UInt8.self), raw.count)
        }
    }

    func activeConnections() -> UInt32 {
        lwip_bridge_active_conns()
    }

    fileprivate func stream(for connID: UInt64) -> LwIPTCPStream? {
        streamsLock.lock(); defer { streamsLock.unlock() }
        return streams[connID]
    }

    fileprivate func removeStream(connID: UInt64) {
        streamsLock.lock()
        streams.removeValue(forKey: connID)
        streamsLock.unlock()
    }
}

extension StreamProxyEngine {
    func startLwIPDirectBridge() {
        running = true
        nonisolated(unsafe) weak var weakEngine = self
        LwIPDirectBridge.shared.start(
            mtu: mtu,
            onOutput: { pkt in
                guard let engine = weakEngine, engine.running else { return }
                engine.outbound?(pkt)
            },
            onOutputBatch: { pkts in
                guard let engine = weakEngine, engine.running, !pkts.isEmpty else { return }
                if let batch = engine.outboundBatch {
                    batch(pkts)
                } else {
                    for pkt in pkts { engine.outbound?(pkt) }
                }
            },
            onAccept: { stream, srcIP, srcPort, dstIP, dstPort, _ in
                weakEngine?.handleLwIPDirectAccept(
                    stream: stream, srcIP: srcIP, srcPort: srcPort,
                    dstIP: dstIP, dstPort: dstPort)
            }
        )
    }

    func handleLwIPDirectAccept(
        stream: LwIPTCPStream,
        srcIP: String, srcPort: UInt16,
        dstIP: String, dstPort: UInt16
    ) {
        guard admitStream() else {
            stream.cancel()
            return
        }
        let slotOnce = OnceFlag()
        nonisolated(unsafe) weak var weakEngine = self
        let releaseSlot: @Sendable () -> Void = {
            if slotOnce.fire() { weakEngine?.releaseStream() }
        }

        let h = takeFiveTupleHint(srcIP: srcIP, srcPort: srcPort, dstIP: dstIP, dstPort: dstPort)
        let target = h?.domain ?? h?.realIP ?? dstIP
        let connQueue = DispatchQueue(label: "com.alick.flame.lwip.conn.\(stream.connID)", qos: .userInitiated)

        // MITM：与 hev 路径同一判定（名单 + 外部 LAN 来源门控）。
        // lwip-direct 没有回环 SOCKS5 成功回复这一步——TCP 已在 lwIP
        // 侧建好，应用直接发 ClientHello，所以桥到 fd 后在 fd 上 peek
        // 裁决即可，不需要先应答。裁决与拨号都放在本连接的 connQueue 上：
        // decideInterception 会 poll 等首包（最长 0.5s），在 lwIP 的
        // accept 回调里直接做会堵住单线程 lwIP 队列。
        let mitmHost = h?.domain ?? dstIP
        let allowMITMForSource = !Self.isExternalLANSource(ip: srcIP)
            || LocalProxyServer.shared.currentSettings.mitmExternal
        if allowMITMForSource, let mitm = mitmRuntimeSnapshot(),
           mitm.shouldIntercept(host: mitmHost, port: dstPort) {
            let policyHint = h?.policy
            let realIPHint = h?.realIP
            let ruleHint = h?.rule
            let netOptions = directNetOptions
            let engineName = name
            connQueue.async { [weak self] in
                guard let self else {
                    stream.cancel()
                    releaseSlot()
                    return
                }
                guard let bridge = ProxyStreamFD(stream) else {
                    Diag.log("mitm", "\(engineName) lwip-direct socketpair 桥创建失败 \(mitmHost):\(dstPort)")
                    stream.cancel()
                    releaseSlot()
                    return
                }
                let decision = mitm.decideInterception(clientFD: bridge.fd,
                                                       host: mitmHost, port: dstPort)
                if case .passthrough(let reason) = decision {
                    Diag.log("mitm", "\(engineName) lwip-direct 跳过 \(mitmHost):\(dstPort)：\(reason)")
                    // 不退桥：peek 没消费字节，fd 上的数据经桥原样搬给流对端；
                    // 透传就是原拨号逻辑，client 一侧换成 FDByteStream relay。
                    let clientStream = FDByteStream(fd: bridge.fd)
                    if policyHint == Self.directPolicy {
                        let directHost: String
                        if let real = realIPHint {
                            directHost = real
                        } else if dstIP.hasPrefix(FakeIPPool.networkPrefix) || FakeIPPool.isFakeIPv6String(dstIP) {
                            Diag.log("proxy", "\(engineName) lwip-direct DIRECT 缺少真实 IP（假地址 \(dstIP)）")
                            bridge.close()
                            releaseSlot()
                            return
                        } else {
                            directHost = dstIP
                        }
                        let reqID = RequestLog.shared.begin(
                            host: target, port: dstPort, rule: ruleHint,
                            group: RuleEngine.groupName(fromRule: ruleHint),
                            policy: Self.directDisplayName, kind: "direct",
                            localAddress: "\(srcIP):\(srcPort)",
                            remoteAddress: directHost,
                            country: Self.countryText(for: directHost))
                        DirectEgress.dial(host: directHost, port: dstPort, queue: connQueue,
                                          net: netOptions) { result in
                            switch result {
                            case .success(let upstream):
                                Task {
                                    await relay(clientStream, ProxyStreamByteStream(upstream))
                                    bridge.close()
                                    RequestLog.shared.finish(reqID, bytesIn: 0, bytesOut: 0,
                                                             error: nil)
                                    releaseSlot()
                                }
                            case .failure(let e):
                                RequestLog.shared.finish(reqID, bytesIn: 0, bytesOut: 0,
                                                         error: e.localizedDescription)
                                bridge.close()
                                releaseSlot()
                            }
                        }
                        return
                    }
                    guard let policyHint,
                          let native = DialerRegistry.shared.dialer(for: policyHint) else {
                        let errMsg = "没有原生上游（策略 \(policyHint ?? "nil")）"
                        let failID = RequestLog.shared.begin(
                            host: target, port: dstPort,
                            rule: ruleHint,
                            group: RuleEngine.groupName(fromRule: ruleHint),
                            policy: policyHint,
                            kind: "stream",
                            localAddress: "\(srcIP):\(srcPort)",
                            remoteAddress: realIPHint ?? target,
                            country: Self.countryText(for: realIPHint ?? target))
                        RequestLog.shared.finish(failID, bytesIn: 0, bytesOut: 0, error: errMsg)
                        Diag.log("proxy", "\(engineName) lwip-direct 无原生上游（策略 \(policyHint ?? "nil")）")
                        bridge.close()
                        releaseSlot()
                        return
                    }
                    let groupName = RuleEngine.groupName(fromRule: ruleHint)
                    let reqID = RequestLog.shared.begin(
                        host: target, port: dstPort, rule: ruleHint,
                        group: groupName, policy: policyHint, kind: "stream",
                        localAddress: "\(srcIP):\(srcPort)",
                        remoteAddress: realIPHint ?? target,
                        country: Self.countryText(for: realIPHint ?? target))
                    let effectiveTarget = HostsResolver.proxyTargetHost(for: target)
                    native.connectTimed(host: effectiveTarget, port: dstPort, queue: connQueue,
                                        timing: { ms in
                        RequestLog.shared.markProxyReady(reqID, milliseconds: ms)
                    }) { result in
                        switch result {
                        case .success(let upstream):
                            Task {
                                await relay(clientStream, ProxyStreamByteStream(upstream))
                                bridge.close()
                                RequestLog.shared.finish(reqID, bytesIn: 0, bytesOut: 0,
                                                         error: nil)
                                releaseSlot()
                            }
                        case .failure(let e):
                            RequestLog.shared.finish(reqID, bytesIn: 0, bytesOut: 0,
                                                     error: e.localizedDescription)
                            bridge.close()
                            releaseSlot()
                        }
                    }
                    return
                }

                // 拦截：此后的字节由拦截器消费，失败也不回退透传。
                // dial 闭包复刻 hev 路径的 DIRECT/原生策略逻辑。
                Diag.log("mitm", "\(engineName) lwip-direct 接管 \(mitmHost):\(dstPort)")
                let dial: @Sendable (String, UInt16, String?) async throws -> ProxyStream = {
                    upstreamHost, upstreamPort, override in
                    let isDirect = override == "DIRECT"
                        || (override == nil && policyHint == Self.directPolicy)
                    if isDirect {
                        let dialHost = (upstreamHost.caseInsensitiveCompare(mitmHost) == .orderedSame
                            ? realIPHint : nil) ?? upstreamHost
                        return try await withCheckedThrowingContinuation { continuation in
                            DirectEgress.dial(host: dialHost, port: upstreamPort,
                                              queue: .global(), net: netOptions) { result in
                                continuation.resume(with: result)
                            }
                        }
                    }
                    let effective = override ?? policyHint
                    guard let native = DialerRegistry.shared.dialer(for: effective) else {
                        throw DialerError.transport(
                            "MITM 上游没有原生实现（策略 \(effective ?? "nil")）")
                    }
                    let dialTarget = HostsResolver.proxyTargetHost(for: upstreamHost)
                    return try await withCheckedThrowingContinuation { continuation in
                        native.connectTimed(host: dialTarget, port: upstreamPort,
                                            queue: .global(), timing: { _ in }) { result in
                            continuation.resume(with: result)
                        }
                    }
                }
                let mitmCountry = realIPHint.flatMap { Self.countryText(for: $0) }
                Task {
                    defer {
                        bridge.close()
                        releaseSlot()
                    }
                    let ok = await mitm.intercept(
                        clientFD: bridge.fd, host: mitmHost, port: dstPort,
                        localAddress: "\(srcIP):\(srcPort)", remoteAddress: realIPHint,
                        country: mitmCountry, connectionRule: ruleHint,
                        connectionGroup: RuleEngine.groupName(fromRule: ruleHint),
                        connectionPolicy: policyHint, poolEgressID: policyHint,
                        sourcePort: srcPort,
                        dialUpstream: dial)
                    if !ok {
                        Diag.log("mitm", "\(engineName) lwip-direct 接管失败 \(mitmHost):\(dstPort)")
                    }
                }
            }
            return
        }

        if h?.policy == Self.directPolicy {
            let directHost: String
            if let real = h?.realIP {
                directHost = real
            } else if dstIP.hasPrefix(FakeIPPool.networkPrefix) || FakeIPPool.isFakeIPv6String(dstIP) {
                DiagLog("lwip-direct DIRECT 缺少真实 IP（假地址 \(dstIP)）")
                stream.cancel()
                releaseSlot()
                return
            } else {
                directHost = dstIP
            }
            let reqID = RequestLog.shared.begin(
                host: target, port: dstPort, rule: h?.rule,
                group: RuleEngine.groupName(fromRule: h?.rule),
                policy: Self.directDisplayName, kind: "direct",
                localAddress: "\(srcIP):\(srcPort)",
                remoteAddress: directHost,
                country: Self.countryText(for: directHost))
            DirectEgress.dial(host: directHost, port: dstPort, queue: connQueue, net: directNetOptions) { result in
                switch result {
                case .success(let upstream):
                    let relay = ProxyStreamRelay(stream, upstream, isProxy: false,
                                                 groupName: RuleEngine.groupName(fromRule: h?.rule),
                                                 policyName: Self.directPolicy, queue: connQueue)
                    relay.onErrorClose = { stage, errMsg, down, up in
                        // 仅记录上游异常（客户端主动 RST 属正常短连接行为，避免噪音）
                        if stage.hasPrefix("upstream_") {
                            ProtocolErrorMetrics.record(protocol: "direct", stage: stage, error: errMsg)
                            Diag.logRateLimited(.warning, "direct",
                                                key: "lwip-direct-relay|\(stage)", window: 10,
                                                "lwip-direct 直连中继中断 \(directHost):\(dstPort) [stage=\(stage) ↑\(up)B ↓\(down)B] \(errMsg)")
                        }
                    }
                    relay.start {
                        let fail = relay.terminalFailure
                        let errText = (fail != nil && fail!.stage.hasPrefix("upstream_"))
                            ? "\(fail!.stage): \(fail!.error)" : nil
                        RequestLog.shared.finish(reqID, bytesIn: UInt64(max(0, relay.bytesDown)),
                                                 bytesOut: UInt64(max(0, relay.bytesUp)), error: errText)
                        releaseSlot()
                    }
                case .failure(let e):
                    ProtocolErrorMetrics.record(protocol: "direct", stage: "dial", error: e.localizedDescription)
                    Diag.logRateLimited(.warning, "direct",
                                        key: "lwip-direct-dial|\(directHost):\(dstPort)", window: 10,
                                        "lwip-direct 直连失败 \(directHost):\(dstPort) \(e.localizedDescription)")
                    RequestLog.shared.finish(reqID, bytesIn: 0, bytesOut: 0, error: e.localizedDescription)
                    stream.cancel()
                    releaseSlot()
                }
            }
            return
        }

        guard let policy = h?.policy, let native = DialerRegistry.shared.dialer(for: policy) else {
            let errMsg = "没有原生上游（策略 \(h?.policy ?? "nil")）"
            let failID = RequestLog.shared.begin(
                host: target, port: dstPort,
                rule: h?.rule,
                group: RuleEngine.groupName(fromRule: h?.rule),
                policy: h?.policy,
                kind: "stream",
                localAddress: "\(srcIP):\(srcPort)",
                remoteAddress: h?.realIP ?? target,
                country: Self.countryText(for: h?.realIP ?? target))
            RequestLog.shared.finish(failID, bytesIn: 0, bytesOut: 0, error: errMsg)
            DiagLog("lwip-direct 无原生上游（策略 \(h?.policy ?? "nil")）")
            stream.cancel()
            releaseSlot()
            return
        }
        let groupName = RuleEngine.groupName(fromRule: h?.rule)
        let reqID = RequestLog.shared.begin(
            host: target, port: dstPort, rule: h?.rule,
            group: groupName, policy: policy, kind: "stream",
            localAddress: "\(srcIP):\(srcPort)",
            remoteAddress: h?.realIP ?? target,
            country: Self.countryText(for: h?.realIP ?? target))
        let protoLabel = native.protocolLabel
        let effectiveTarget = HostsResolver.proxyTargetHost(for: target)
        native.connectTimed(host: effectiveTarget, port: dstPort, queue: connQueue, timing: { ms in
            RequestLog.shared.markProxyReady(reqID, milliseconds: ms)
        }) { result in
            switch result {
            case .success(let upstream):
                let relay = ProxyStreamRelay(stream, upstream, isProxy: true,
                                             groupName: groupName, policyName: policy, queue: connQueue)
                relay.onErrorClose = { stage, errMsg, down, up in
                    if stage.hasPrefix("upstream_") {
                        ProtocolErrorMetrics.record(protocol: protoLabel, stage: stage, error: errMsg)
                        Diag.logRateLimited(.warning, "proxy",
                                            key: "lwip-relay|\(protoLabel)|\(policy)|\(stage)", window: 5,
                                            "lwip-direct 中继异常中断 \(target):\(dstPort) [proto=\(protoLabel) policy=\(policy) stage=\(stage) ↑\(up)B ↓\(down)B] \(errMsg)")
                    }
                }
                relay.start {
                    let fail = relay.terminalFailure
                    let errText = (fail != nil && fail!.stage.hasPrefix("upstream_"))
                        ? "\(fail!.stage): \(fail!.error)" : nil
                    RequestLog.shared.finish(reqID, bytesIn: UInt64(max(0, relay.bytesDown)),
                                             bytesOut: UInt64(max(0, relay.bytesUp)), error: errText)
                    releaseSlot()
                }
            case .failure(let e):
                ProtocolErrorMetrics.record(protocol: protoLabel, stage: "dial", error: e.localizedDescription)
                Diag.logRateLimited(.warning, "proxy",
                                    key: "lwip-dial|\(protoLabel)|\(policy)", window: 5,
                                    "lwip-direct 原生拨号失败 \(target):\(dstPort) [proto=\(protoLabel) policy=\(policy)] \(e.localizedDescription)")
                RequestLog.shared.finish(reqID, bytesIn: 0, bytesOut: 0, error: e.localizedDescription)
                stream.cancel()
                releaseSlot()
            }
        }
    }
}
