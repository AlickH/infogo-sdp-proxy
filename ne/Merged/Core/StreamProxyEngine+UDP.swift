import Foundation
import Network

extension StreamProxyEngine {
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
            if let realIP, !realIP.isEmpty, !realIP.hasPrefix(FakeIPPool.networkPrefix) {
                return .direct(host: realIP)
            }
            if !destination.isEmpty, !destination.hasPrefix(FakeIPPool.networkPrefix) {
                return .direct(host: destination)
            }
            return .reject
        }
    }

    /// UDP 快路径：查表命中直接发送，新流登记 pending 后立即返回，transport 在后台并发建立。
    func deliverUDP(_ packet: Data, _ udp: UDPPacket.Parsed,
                            domain: String?,
                            policy: String, realIP: String?) {
        guard !stopped else { return }
        let source = udp.sourceString
        let destination = udp.destinationString
        let key = "\(policy)|\(source):\(udp.sourcePort)|\(destination):\(udp.destinationPort)"

        udpLock.lock()
        if let existing = udpFlows[key] {
            udpLock.unlock()
            _ = existing.send(udp.payload)
            return
        }
        if let pending = pendingUDP[key] {
            droppedPendingUDPPackets += pending.enqueue(
                PendingUDPFlow.QueuedPacket(packet: packet, udp: udp, domain: domain, realIP: realIP))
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
            PendingUDPFlow.QueuedPacket(packet: packet, udp: udp, domain: domain, realIP: realIP))
        pendingUDP[key] = pending
        udpLock.unlock()

        Self.udpSetupQueue.async { [weak self] in
            self?.establishUDP(key: key, firstPacket: packet, firstUDP: udp,
                               domain: domain, policy: policy, realIP: realIP)
        }
    }

    private func establishUDP(key: String, firstPacket: Data, firstUDP: UDPPacket.Parsed,
                              domain: String?, policy: String, realIP: String?) {
        if stopped {
            udpLock.lock()
            pendingUDP.removeValue(forKey: key)
            udpLock.unlock()
            return
        }

        let destination = firstUDP.destinationString
        // 直连必须用真实 IP：域名会被系统解析器再查一次，而系统解析器
        // 此刻指向我们自己的 DNS 代理——绕一圈又回到 utun。
        // 代理优先用域名，交给代理端解析。
        let targetHost: String
        if policy == Self.directPolicy {
            targetHost = realIP ?? destination
        } else {
            targetHost = domain ?? realIP ?? destination
        }

        var effectiveIsProxy = (policy != Self.directPolicy)
        let asnHost = realIP ?? destination
        let targetASN: UInt64? = IPPrefix.parseIP(asnHost)
            .flatMap { GeoIPStore.shared.autonomousSystem(of: $0)?.number }
        let flowStart = Date()

        let transport: UDPFlowTransport?
        if policy == Self.directPolicy {
            transport = DirectUDPTransport(host: targetHost, port: firstUDP.destinationPort)
        } else if let dialer = DialerRegistry.shared.dialer(for: policy) {
            if let udpT = dialer.udpTransport(host: targetHost,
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

        func failSetup() {
            if effectiveIsProxy {
                LatencyStore.shared.recordFailure(policy, host: targetHost, asn: targetASN, isUDP: true)
            }
            udpLock.lock()
            pendingUDP.removeValue(forKey: key)
            udpLock.unlock()
            if let reply = RejectResponder.response(for: firstPacket) {
                outbound?(reply)
            }
        }

        guard let transport else {
            Diag.log("proxy", "UDP 无可用 transport \(targetHost):\(firstUDP.destinationPort)")
            failSetup()
            return
        }
        let flowIdleTimeout = udpTimeouts.timeout(forPort: firstUDP.destinationPort)
        guard let created = UDPFlow(
            key: key, transport: transport, targetHost: targetHost,
            targetPort: firstUDP.destinationPort, targetIP: firstUDP.destination,
            clientIP: firstUDP.source, clientPort: firstUDP.sourcePort,
            idleTimeout: flowIdleTimeout,
            outbound: { [weak self] reply in self?.outbound?(reply) }
        ) else {
            transport.close()
            failSetup()
            return
        }

        if effectiveIsProxy {
            created.onFirstReply = {
                let rttMs = max(1, Int(Date().timeIntervalSince(flowStart) * 1000))
                LatencyStore.shared.recordSuccess(
                    policy, firstByteMs: rttMs, host: targetHost, asn: targetASN, isUDP: true)
            }
            created.onFirstReplyTimeout = {
                LatencyStore.shared.recordFailure(
                    policy, host: targetHost, asn: targetASN, isUDP: true)
            }
        }

        udpLock.lock()
        let pending = pendingUDP.removeValue(forKey: key)
        if stopped || pending == nil || udpFlows[key] != nil {
            udpLock.unlock()
            transport.close()
            return
        }
        created.onClose = { [weak self] in
            self?.udpLock.lock()
            if self?.udpFlows[key] === created {
                self?.udpFlows.removeValue(forKey: key)
            }
            self?.udpLock.unlock()
        }
        udpFlows[key] = created
        udpLock.unlock()

        created.start()
        for item in pending?.queued ?? [] {
            if let error = created.send(item.udp.payload) {
                if effectiveIsProxy {
                    LatencyStore.shared.recordFailure(policy, host: targetHost, asn: targetASN, isUDP: true)
                }
                Diag.log("proxy", "UDP 发送失败 \(key): \(error.localizedDescription)")
                created.close()
                break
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
        var stale: [UDPFlow] = []
        udpLock.lock()
        for (key, flow) in udpFlows
        where now.timeIntervalSince(flow.lastActivity) > flow.idleTimeout {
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
}
