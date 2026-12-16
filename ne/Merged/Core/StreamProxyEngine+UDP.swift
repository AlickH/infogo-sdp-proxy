import Foundation
import FlameShared
import Network

/// 策略 → 是否支持 UDP Endpoint-Independent Mapping 的缓存。
///
/// `DialerRegistry` 的注册/移除入口不在本文件，缓存没有同步失效点；条目按
/// 5 秒 TTL 过期，注册表变化最迟一个 TTL 后生效。拨号器注册后 EI 能力不变，
/// TTL 只需覆盖「策略被重新注册/移除」这一窗口。
private final class EndpointIndependenceCache: @unchecked Sendable {
    static let shared = EndpointIndependenceCache()

    private static let ttlNanoseconds: UInt64 = 5_000_000_000
    private static let maxEntries = 512

    private let lock = NSLock()
    private var entries: [String: (independent: Bool, expiresAt: UInt64)] = [:]

    func value(for policy: String, now: UInt64) -> Bool? {
        lock.lock(); defer { lock.unlock() }
        guard let entry = entries[policy], entry.expiresAt > now else {
            entries.removeValue(forKey: policy)
            return nil
        }
        return entry.independent
    }

    func store(_ independent: Bool, for policy: String, now: UInt64) {
        lock.lock()
        entries[policy] = (independent, now &+ Self.ttlNanoseconds)
        if entries.count > Self.maxEntries {
            entries = entries.filter { $0.value.expiresAt > now }
        }
        lock.unlock()
    }
}

extension StreamProxyEngine {
    /// 策略名 → 稳定数值 id，供 `UDPFlowKey` 使用。
    ///
    /// id 只分配、不回收、不复用，旧会话键里的 id 始终指向同一策略，因此
    /// `DialerRegistry` 的策略注册/移除不需要同步失效。表按进程生命周期常驻，
    /// 条目数等于出现过的策略名数量。
    private final class UDPPolicyIDTable: @unchecked Sendable {
        static let shared = UDPPolicyIDTable()

        private let lock = NSLock()
        private var ids: [String: UInt32] = [:]
        private var nextID: UInt32 = 1

        func id(for policy: String) -> UInt32 {
            lock.lock(); defer { lock.unlock() }
            if let id = ids[policy] { return id }
            let id = nextID
            nextID &+= 1
            ids[policy] = id
            return id
        }
    }

    enum UnsupportedUDPAction: Equatable, Sendable {
        case reject
        case direct(host: String)
    }

    static func resolveUnsupportedUDPAction(
        behaviour: UDPNotSupportedBehaviour,
        realIP: String?,
        destination: String
    ) -> UnsupportedUDPAction {
        switch behaviour {
        case .reject:
            return .reject
        case .direct:
            if let realIP, !realIP.isEmpty,
               !realIP.hasPrefix(FakeIPPool.networkPrefix),
               !FakeIPPool.isFakeIPv6String(realIP) {
                return .direct(host: realIP)
            }
            if !destination.isEmpty,
               !destination.hasPrefix(FakeIPPool.networkPrefix),
               !FakeIPPool.isFakeIPv6String(destination) {
                return .direct(host: destination)
            }
            return .reject
        }
    }

    /// 判断裸 IP 包是否为 ICMP（v4 proto=1 或 v6 nextHeader=58；不展开扩展头链，
    /// 与 isUDPPacket 的既有判定深度一致）。
    static func isICMPPacket(_ packet: Data) -> Bool {
        guard let first = packet.first else { return false }
        let version = first >> 4
        if version == 4 {
            return packet.count >= 20 && packet[packet.startIndex + 9] == 1
        }
        return version == 6 && packet.count >= 40 && packet[packet.startIndex + 6] == 58
    }

    /// ICMP 走 _icmp 多路复用（TrustTunnel）：按 policy 懒创建 transport，
    /// 回包经 outbound 回注数据面。建流在 udpSetupQueue 后台执行，本包随建流发出。
    func deliverICMP(_ packet: Data, dialer: TrustTunnelDialer, policy: String) {
        guard !stopped else { return }
        icmpLock.lock()
        if let transport = icmpTransports[policy] {
            icmpLock.unlock()
            _ = transport.send(ipPacket: packet)
            return
        }
        icmpLock.unlock()
        Self.udpSetupQueue.async { [weak self] in
            guard let self, !self.stopped else { return }
            guard let transport = dialer.icmpTransport(
                queue: DispatchQueue(label: "trusttunnel.icmp.engine")) else {
                DiagLog("ICMP：_icmp 流建立失败 policy=\(policy)")
                return
            }
            icmpLock.lock()
            if self.stopped {
                icmpLock.unlock()
                transport.close()
                return
            }
            let won: Bool
            if icmpTransports[policy] == nil {
                icmpTransports[policy] = transport
                won = true
            } else {
                won = false
            }
            let active = icmpTransports[policy]!
            icmpLock.unlock()
            if !won {
                transport.close()
            } else {
                DispatchQueue.global(qos: .utility).async { [weak self, weak active] in
                    guard let self, let active else { return }
                    while let reply = active.receive() {
                        self.outbound?(reply)
                    }
                    self.icmpLock.lock()
                    if self.icmpTransports[policy] === active {
                        self.icmpTransports.removeValue(forKey: policy)
                    }
                    self.icmpLock.unlock()
                }
            }
            _ = active.send(ipPacket: packet)
        }
    }

    private func isEndpointIndependentPolicy(_ policy: String, destinationPort: UInt16) -> Bool {
        // DNS over UDP/53 保持 5-tuple 隔离，不走 EI 合并（不进缓存）。
        guard destinationPort != 53 else { return false }
        if policy == Self.directPolicy { return true }
        let now = DispatchTime.now().uptimeNanoseconds
        if let cached = EndpointIndependenceCache.shared.value(for: policy, now: now) {
            return cached
        }
        let dialer = DialerRegistry.shared.dialer(for: policy)
        let independent = dialer?.supportsEndpointIndependentUDP == true
        EndpointIndependenceCache.shared.store(independent, for: policy, now: now)
        return independent
    }

    /// `destination` 按需求值：只有 domain/realIP 都缺时才需要把目的地址格式化成文本，
    /// 慢路径每包调用，不能无条件格式化（IPv6 要走 inet_ntop）。
    private func udpTargetHost(policy: String, domain: String?, realIP: String?,
                               destination: @autoclosure () -> String) -> String {
        // 直连必须用真实 IP：域名会被系统解析器再查一次，而系统解析器此刻指向我们自己的 DNS 代理。
        // 代理优先用域名，交给代理端解析。
        if policy == Self.directPolicy {
            return realIP ?? destination()
        }
        return domain ?? realIP ?? destination()
    }

    /// UDP 快路径：查表命中直接发送，新流登记 pending 后立即返回，transport 在后台并发建立。
    func deliverUDP(_ packet: Data, _ udp: UDPPacket.Parsed,
                            domain: String?,
                            policy: String,
                            rule: String? = nil,
                            realIP: String?) {
        guard !stopped else { return }
        let isEI = isEndpointIndependentPolicy(policy, destinationPort: udp.destinationPort)
        let key = UDPFlowKey(policyID: UDPPolicyIDTable.shared.id(for: policy),
                             udp: udp, isEndpointIndependent: isEI)
        let targetHost = udpTargetHost(policy: policy, domain: domain, realIP: realIP,
                                       destination: udp.destinationString)

        udpLock.lock()
        let timeoutCandidate = udpTimeoutsLocked.timeout(forPort: udp.destinationPort)
        if let existing = udpFlows[key] {
            udpBytesUp &+= UInt64(udp.payload.count)
            udpPacketsUp &+= 1
            udpLock.unlock()
            _ = existing.send(udp.payload, dstIP: udp.destination, dstPort: udp.destinationPort,
                              targetHost: targetHost, realIP: realIP,
                              timeoutCandidate: timeoutCandidate)
            return
        }
        if let pending = pendingUDP[key] {
            droppedPendingUDPPackets += pending.enqueue(
                PendingUDPFlow.QueuedPacket(packet: packet, udp: udp, domain: domain, realIP: realIP, rule: rule))
            udpLock.unlock()
            return
        }
        guard udpFlows.count + pendingUDP.count < Self.maxUDPFlows else {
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
        let pending = PendingUDPFlow()
        _ = pending.enqueue(
            PendingUDPFlow.QueuedPacket(packet: packet, udp: udp, domain: domain, realIP: realIP, rule: rule))
        pendingUDP[key] = pending
        udpLock.unlock()

        Self.udpSetupQueue.async { [weak self] in
            self?.establishUDP(key: key, firstPacket: packet, firstUDP: udp,
                               domain: domain, policy: policy, rule: rule, realIP: realIP)
        }
    }

    private func establishUDP(key: UDPFlowKey, firstPacket: Data, firstUDP: UDPPacket.Parsed,
                              domain: String?, policy: String, rule: String?, realIP: String?) {
        if stopped {
            udpLock.lock()
            pendingUDP.removeValue(forKey: key)
            udpLock.unlock()
            return
        }

        let destination = firstUDP.destinationString
        let displayKey = key.displayKey(policy: policy)
        let targetHost = udpTargetHost(policy: policy, domain: domain, realIP: realIP, destination: destination)
        let displayHost = domain ?? realIP ?? destination
        let localAddress = firstUDP.isIPv6
            ? "[\(firstUDP.sourceString)]:\(firstUDP.sourcePort)"
            : "\(firstUDP.sourceString):\(firstUDP.sourcePort)"
        RequestLog.pushSourcePort(firstUDP.sourcePort, proto: 17)
        let remoteAddress = realIP ?? destination
        let sniffedProto = ProtocolSniffer.sniff(
            payload: firstUDP.payload,
            isTCP: false,
            port: firstUDP.destinationPort
        ) ?? "UDP"
        let groupName = RuleEngine.groupName(fromRule: rule)

        var effectiveIsProxy = (policy != Self.directPolicy)
        let asnHost = realIP ?? destination
        let targetASN: UInt64? = IPPrefix.parseIP(asnHost)
            .flatMap { GeoIPStore.shared.autonomousSystem(of: $0)?.number }
        let flowStart = Date()

        func failSetup(delayReplyForAttribution: Bool = false) {
            if effectiveIsProxy {
                LatencyStore.shared.recordFailure(policy, host: targetHost, asn: targetASN, isUDP: true)
            }
            udpLock.lock()
            pendingUDP.removeValue(forKey: key)
            udpLock.unlock()
            if let reply = RejectResponder.response(for: firstPacket) {
                if delayReplyForAttribution {
                    final class OutboundReplyBox: @unchecked Sendable {
                        let handler: ((Data) -> Void)?
                        init(_ handler: ((Data) -> Void)?) { self.handler = handler }
                    }
                    let box = OutboundReplyBox(outbound)
                    HelperProcessLookup.deferRejectReply(sourcePort: firstUDP.sourcePort, proto: 17) {
                        box.handler?(reply)
                    }
                } else {
                    outbound?(reply)
                }
            }
        }

        if shouldBlockQUIC(port: firstUDP.destinationPort, policy: policy) {
            Diag.log("proxy", "QUIC 已屏蔽(\(quicBlockMode.rawValue)) \(targetHost):\(firstUDP.destinationPort) [\(policy)]")
            RequestLog.shared.noteBlocked(
                host: displayHost, port: firstUDP.destinationPort,
                policy: "QUIC-BLOCK", proto: "QUIC", rule: rule,
                localAddress: localAddress,
                remoteAddress: remoteAddress,
                country: Self.countryText(for: remoteAddress)
            )
            effectiveIsProxy = false
            failSetup(delayReplyForAttribution: true)
            return
        }

        let transport: UDPFlowTransport?
        if policy == Self.directPolicy {
            transport = DirectUDPTransport(host: targetHost, port: firstUDP.destinationPort)
        } else if let dialer = DialerRegistry.shared.dialer(for: policy) {
            if !isUDPDisabled(policy: policy),
               let udpT = dialer.udpTransport(host: targetHost,
                                              port: firstUDP.destinationPort,
                                              queue: Self.udpTransportQueue) {
                transport = udpT
            } else {
                switch Self.resolveUnsupportedUDPAction(
                    behaviour: udpNotSupportedBehaviour,
                    realIP: realIP,
                    destination: destination
                ) {
                case .direct(let directHost):
                    transport = DirectUDPTransport(host: directHost, port: firstUDP.destinationPort)
                    effectiveIsProxy = false
                    Diag.log("proxy", "UDP 策略 \(policy) 不支持 UDP，按配置 DIRECT 直连 \(directHost):\(firstUDP.destinationPort)")
                case .reject:
                    transport = nil
                }
            }
        } else {
            transport = nil
        }

        guard let transport else {
            Diag.log("proxy", "UDP 无可用 transport \(targetHost):\(firstUDP.destinationPort)")
            RequestLog.shared.noteRejected(
                host: displayHost, port: firstUDP.destinationPort,
                rule: rule, group: groupName, policy: policy,
                proto: sniffedProto,
                localAddress: localAddress,
                remoteAddress: remoteAddress,
                country: Self.countryText(for: remoteAddress)
            )
            failSetup(delayReplyForAttribution: true)
            return
        }
        let flowIdleTimeout = udpTimeouts.timeout(forPort: firstUDP.destinationPort)
        let fakeAllocator = snapshotFakeIPAllocator()
        guard let created = UDPFlow(
            key: displayKey, transport: transport, targetHost: targetHost,
            targetPort: firstUDP.destinationPort, targetIP: firstUDP.destination,
            clientIP: firstUDP.source, clientPort: firstUDP.sourcePort,
            idleTimeout: flowIdleTimeout,
            groupName: groupName,
            resolveDomainToFakeIP: fakeAllocator,
            outbound: { [weak self] reply in
                guard let self else { return }
                self.udpLock.lock()
                self.udpBytesDown &+= UInt64(reply.count)
                self.udpPacketsDown &+= 1
                self.udpLock.unlock()
                self.outbound?(reply)
            }
        ) else {
            transport.close()
            failSetup()
            return
        }

        let reqID = RequestLog.shared.begin(
            host: displayHost,
            port: firstUDP.destinationPort,
            rule: rule,
            group: groupName,
            policy: effectiveIsProxy ? policy : Self.directDisplayName,
            kind: effectiveIsProxy ? "stream" : "direct",
            proto: sniffedProto,
            localAddress: localAddress,
            remoteAddress: remoteAddress,
            country: Self.countryText(for: remoteAddress)
        )
        let isProxyFlow = effectiveIsProxy
        created.onClose = { [weak self, weak created] in
            guard let self else { return }
            self.udpLock.lock()
            if let created, self.udpFlows[key] === created {
                self.udpFlows.removeValue(forKey: key)
            }
            self.udpLock.unlock()
        }
        created.onFirstReply = {
            let rttMs = max(1, Int(Date().timeIntervalSince(flowStart) * 1000))
            RequestLog.shared.markFirstByte(reqID, milliseconds: rttMs)
            if isProxyFlow {
                LatencyStore.shared.recordSuccess(
                    policy, firstByteMs: rttMs, host: targetHost, asn: targetASN, isUDP: true)
            }
        }
        if isProxyFlow {
            created.onFirstReplyTimeout = {
                LatencyStore.shared.recordFailure(
                    policy, host: targetHost, asn: targetASN, isUDP: true)
            }
        }
        created.onTraffic = { down, up in
            RequestLog.shared.updateTraffic(reqID, bytesIn: down, bytesOut: up)
        }
        created.onFinish = { down, up, err in
            RequestLog.shared.finish(reqID, bytesIn: down, bytesOut: up, error: err)
        }

        // 先启动接收再按 FIFO 顺序排空 pending 队列，排空后再原子发布到 udpFlows[key]，
        // 避免新到达的 UDP 包抢在首包前发出以及在回调尚未安装完时产生并发数据竞争。
        created.start()
        while true {
            udpLock.lock()
            guard !stopped, let pending = pendingUDP[key], udpFlows[key] == nil else {
                pendingUDP.removeValue(forKey: key)
                udpLock.unlock()
                created.close()
                return
            }
            let batch = pending.drainQueued()
            if batch.isEmpty {
                pendingUDP.removeValue(forKey: key)
                udpFlows[key] = created
                udpLock.unlock()
                return
            }
            udpLock.unlock()

            for item in batch {
                let itemHost = udpTargetHost(policy: policy, domain: item.domain,
                                             realIP: item.realIP, destination: item.udp.destinationString)
                let itemTimeout = udpTimeouts.timeout(forPort: item.udp.destinationPort)
                udpLock.lock()
                udpBytesUp &+= UInt64(item.udp.payload.count)
                udpPacketsUp &+= 1
                udpLock.unlock()
                if let error = created.send(item.udp.payload,
                                            dstIP: item.udp.destination,
                                            dstPort: item.udp.destinationPort,
                                            targetHost: itemHost,
                                            realIP: item.realIP,
                                            timeoutCandidate: itemTimeout) {
                    let udpProto = effectiveIsProxy
                        ? (DialerRegistry.shared.dialer(for: policy)?.protocolLabel ?? "proxy")
                        : "direct"
                    if effectiveIsProxy {
                        LatencyStore.shared.recordFailure(policy, host: itemHost, asn: targetASN, isUDP: true)
                    }
                    ProtocolErrorMetrics.record(protocol: udpProto, stage: "udp_send", error: error.localizedDescription)
                    Diag.logRateLimited(.warning, "proxy",
                                        key: "udp-send|\(udpProto)|\(policy)", window: 10,
                                        "UDP 发送失败 \(displayKey) [proto=\(udpProto) policy=\(policy)]: \(error.localizedDescription)")
                    udpLock.lock()
                    pendingUDP.removeValue(forKey: key)
                    udpLock.unlock()
                    created.close(error: error.localizedDescription)
                    return
                }
            }
        }
    }

    func ensureUDPSweep() {
        guard udpSweep == nil else { return }
        let timer = DispatchSource.makeTimerSource(
            queue: DispatchQueue(label: "hy2.udp.sweep"))
        timer.schedule(deadline: .now() + 10, repeating: 10)
        timer.setEventHandler { [weak self] in self?.sweepUDPFlows() }
        timer.resume()
        udpSweep = timer
    }

    func sweepUDPFlows() {
        let now = Date()
        let nowNanoseconds = DispatchTime.now().uptimeNanoseconds
        var stale: [UDPFlow] = []
        udpLock.lock()
        for (key, flow) in udpFlows where flow.isIdle(at: nowNanoseconds) {
            stale.append(flow)
            udpFlows.removeValue(forKey: key)
        }
        for (key, pending) in pendingUDP
        where now.timeIntervalSince(pending.createdAt) > 35 {
            pendingUDP.removeValue(forKey: key)
        }
        udpLock.unlock()
        for flow in stale { flow.close() }
    }

    @discardableResult
    func closeAllUDPFlows() -> Int {
        udpLock.lock()
        let all = Array(udpFlows.values)
        udpFlows.removeAll()
        pendingUDP.removeAll()
        udpLock.unlock()
        for flow in all { flow.close() }
        return all.count
    }

    @discardableResult
    func closeUDPFlows(inGroups groups: Set<String>) -> Int {
        guard !groups.isEmpty else { return 0 }
        let lower = Set(groups.map { $0.lowercased() })
        udpLock.lock()
        var victims: [UDPFlow] = []
        for (k, flow) in udpFlows {
            if let g = flow.groupName?.lowercased(), lower.contains(g) {
                victims.append(flow)
                udpFlows.removeValue(forKey: k)
            }
        }
        udpLock.unlock()
        for flow in victims { flow.close() }
        return victims.count
    }
}
