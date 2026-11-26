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

    /// 处理一条 SOCKS5 连接：握手 → 拿目标 → 用代理拨号 → 双向转发
    func deliverUDP(_ packet: Data, _ udp: UDPPacket.Parsed,
                            domain: String?,
                            policy: String, realIP: String?) {
        let source = udp.sourceString
        let destination = udp.destinationString
        let key = "\(policy)|\(source):\(udp.sourcePort)|\(destination):\(udp.destinationPort)"
        // 直连必须用真实 IP：域名会被系统解析器再查一次，而系统解析器
        // 此刻指向我们自己的 DNS 代理——绕一圈又回到 utun。
        // 代理优先用域名，交给代理端解析。
        let targetHost: String
        if policy == Self.directPolicy {
            targetHost = realIP ?? destination
        } else {
            targetHost = domain ?? realIP ?? destination
        }

        udpLock.lock()
        if let existing = udpFlows[key] {
            udpLock.unlock()
            _ = existing.send(udp.payload)
            return
        }
        // 预留一个槽位。transport 的创建在锁外（可能要建 QUIC 会话），
        // 没有预留计数时并发首包会各自认为「还没满」，一起越过上限。
        guard udpFlows.count + pendingUDPFlows < Self.maxUDPFlows else {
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
        pendingUDPFlows += 1
        udpLock.unlock()
        // 无论是成功插入、提前返回还是创建失败，预留都要归还。
        defer {
            udpLock.lock()
            pendingUDPFlows -= 1
            udpLock.unlock()
        }

        var effectiveIsProxy = (policy != Self.directPolicy)
        let asnHost = realIP ?? destination
        let targetASN: UInt64? = IPPrefix.parseIP(asnHost)
            .flatMap { GeoIPStore.shared.autonomousSystem(of: $0)?.number }
        let flowStart = Date()

        let transport: UDPFlowTransport?
        if policy == Self.directPolicy {
            transport = DirectUDPTransport(host: targetHost, port: udp.destinationPort)
        } else if let dialer = DialerRegistry.shared.dialer(for: policy) {
            if let udpT = dialer.udpTransport(host: targetHost,
                                              port: udp.destinationPort,
                                              queue: Self.udpTransportQueue) {
                transport = udpT
            } else {
                switch Self.resolveUnsupportedUDPAction(
                    behaviour: udpNotSupportedBehaviour,
                    realIP: realIP,
                    destination: destination
                ) {
                case .direct(let directHost):
                    transport = DirectUDPTransport(host: directHost, port: udp.destinationPort)
                    effectiveIsProxy = false
                    Diag.log("proxy", "UDP 策略 \(policy) 不支持 UDP，按配置 DIRECT 直连 \(directHost):\(udp.destinationPort)")
                case .reject:
                    transport = nil
                }
            }
        } else {
            transport = nil
        }
        guard let transport else {
            if effectiveIsProxy {
                LatencyStore.shared.recordFailure(policy, host: targetHost, asn: targetASN, isUDP: true)
            }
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
            if effectiveIsProxy {
                LatencyStore.shared.recordFailure(policy, host: targetHost, asn: targetASN, isUDP: true)
            }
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
        if let raced = udpFlows[key] {
            udpLock.unlock()
            transport.close()
            _ = raced.send(udp.payload)
            return
        }
        created.onClose = { [weak self] in
            self?.udpLock.lock()
            self?.udpFlows.removeValue(forKey: key)
            self?.udpLock.unlock()
        }
        udpFlows[key] = created
        udpLock.unlock()
        created.start()

        if let error = created.send(udp.payload) {
            if effectiveIsProxy {
                LatencyStore.shared.recordFailure(policy, host: targetHost, asn: targetASN, isUDP: true)
            }
            Diag.log("proxy", "UDP 发送失败 \(key): \(error.localizedDescription)")
            created.close()
        }
    }

    func ensureUDPSweep() {
        guard udpSweep == nil else { return }
        let timer = DispatchSource.makeTimerSource(
            queue: DispatchQueue(label: "hy2.udp.sweep"))
        timer.schedule(deadline: .now() + 30, repeating: 30)
        timer.setEventHandler { [weak self] in self?.sweepUDPFlows() }
        timer.resume()
        udpSweep = timer
    }

    func sweepUDPFlows() {
        let now = Date()
        var stale: [UDPFlow] = []
        udpLock.lock()
        for (key, flow) in udpFlows
        where now.timeIntervalSince(flow.lastActivity) > 60 {
            stale.append(flow)
            udpFlows.removeValue(forKey: key)
        }
        udpLock.unlock()
        for flow in stale { flow.close() }
    }
}
