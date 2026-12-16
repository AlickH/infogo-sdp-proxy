import Darwin
import Foundation
import Network

/// 隧道协议栈的配置/传输错误。
enum TunnelNetstackError: LocalizedError, Equatable {
    case invalidConfig(String)
    case timeout(String)
    case closed

    var errorDescription: String? {
        switch self {
        case .invalidConfig(let message): return "TunnelNetstack 配置错误: \(message)"
        case .timeout(let message): return "TunnelNetstack 超时: \(message)"
        case .closed: return "TunnelNetstack 已释放"
        }
    }
}

/// 轻量级原生用户态 IPv4 TCP/UDP 协议栈，挂载在各隧道协议的裸 IP 包收发口上，
/// 为统一四层引擎（`StreamProxyEngine` + `TunnelStreamDialer`）提供拨号能力。
///
/// 纯 Swift 实现、零全局状态：进程内可按节点多实例运行，不与
/// `hev-socks5-tunnel` 内含的静态 lwIP 符号冲突，也不引入 gVisor 的体积与内存。
/// 能力：出站 TCP（三次握手/重传/窗口/半关闭）、双向 UDP 会话（空闲超时回收）、
/// ICMP Echo 应答与 `ping`、可选 `allowInbound` 本地转发（被动 TCP/UDP）。
final class TunnelNetstack: @unchecked Sendable {
    let localIPv4: UInt32 // network byte order (big-endian)
    let localIPv4String: String
    let dnsServers: [UInt32]
    let mtu: Int
    let mss: Int

    private let sendIPPacket: (Data) -> Void
    private let lock = NSLock()
    private var nextPort: UInt16 = 49152
    private var tcpConns: [TunnelTCPKey: TunnelTCPConnection] = [:]
    private var udpWaiters: [UInt16: (Data) -> Void] = [:]
    private var udpSessions: [UInt16: TunnelUDPSession] = [:]
    private var pingWaiters: [TunnelPingKey: TunnelPingWaiter] = [:]
    private var inboundTCPBridges: [TunnelTCPKey: ManagedNWConnection] = [:]
    private var inboundUDP: [TunnelInboundUDPKey: TunnelInboundUDPSession] = [:]
    private var timer: DispatchSourceTimer?
    // 入站本地转发的固定专用队列：禁止按连接/会话动态新建 DispatchQueue。
    private let timerQueue = DispatchQueue(label: "com.alick.flame.tunnelnetstack.timer", qos: .utility)
    private let inboundTCPQueue = DispatchQueue(label: "com.alick.flame.tunnelnetstack.inbound.tcp", qos: .utility)
    private let inboundUDPQueue = DispatchQueue(label: "com.alick.flame.tunnelnetstack.inbound.udp", qos: .utility)

    /// 是否把发往 `localIPv4` 且未命中任何出站连接/会话的入站流量转发到
    /// 本机 `127.0.0.1:<dstPort>`。默认关闭：TCP 回 RST、UDP/ICMP 静默丢弃
    /// （ICMP Echo 应答不受此开关影响，见 `handleInboundICMP`）。
    let allowInbound: Bool
    /// 入站转发端口白名单；`nil` 表示允许所有端口。
    let allowInboundPorts: Set<UInt16>?
    /// 出站 UDP 会话默认空闲超时（秒），单会话可覆盖。
    let udpIdleTimeout: TimeInterval
    /// 未命中连接/会话的入站包是否由本栈消费（回 RST 或丢弃）。
    /// 默认 true：四层模式下本栈就是终结者，不应把虚拟地址的包漏回 `utun`。
    /// 仅临时探测栈（如 Tailscale 延迟探测）置 false，让未命中的包继续走原路径。
    let consumeUnmatchedInbound: Bool

    init?(localAddress: String,
          dnsServers: [String],
          mtu: Int,
          allowInbound: Bool = false,
          allowInboundPorts: Set<UInt16>? = nil,
          udpIdleTimeout: TimeInterval = 120,
          consumeUnmatchedInbound: Bool = true,
          sendIPPacket: @escaping (Data) -> Void) {
        guard let ip = Self.parseIPv4(localAddress) else { return nil }
        self.localIPv4 = ip
        self.localIPv4String = localAddress
        self.dnsServers = dnsServers.compactMap(Self.parseIPv4)
        self.mtu = max(576, min(mtu, 9000))
        self.mss = max(536, self.mtu - 40)
        self.allowInbound = allowInbound
        self.allowInboundPorts = allowInboundPorts
        self.udpIdleTimeout = max(1, udpIdleTimeout)
        self.consumeUnmatchedInbound = consumeUnmatchedInbound
        self.sendIPPacket = sendIPPacket

        let t = DispatchSource.makeTimerSource(queue: timerQueue)
        t.schedule(deadline: .now() + 0.2, repeating: 0.2, leeway: .milliseconds(40))
        t.setEventHandler { [weak self] in self?.tick() }
        t.resume()
        self.timer = t
    }

    deinit {
        stop()
    }

    func stop() {
        lock.lock()
        let t = timer; timer = nil
        let conns = Array(tcpConns.values)
        tcpConns.removeAll()
        udpWaiters.removeAll()
        let sessions = Array(udpSessions.values)
        udpSessions.removeAll()
        pingWaiters.removeAll()
        let tcpBridges = Array(inboundTCPBridges.values)
        inboundTCPBridges.removeAll()
        let udpFlows = Array(inboundUDP.values)
        inboundUDP.removeAll()
        lock.unlock()
        t?.cancel()
        for c in conns { c.cancel() }
        for s in sessions { s.onExpire?() }
        for b in tcpBridges { b.close() }
        for f in udpFlows { f.connection.close() }
    }

    /// 当前出站 UDP 会话数（自检与诊断用）。
    var udpSessionCount: Int {
        lock.lock(); defer { lock.unlock() }
        return udpSessions.count
    }

    /// 当前入站 UDP 转发会话数（自检与诊断用）。
    var inboundUDPSessionCount: Int {
        lock.lock(); defer { lock.unlock() }
        return inboundUDP.count
    }

    private func inboundPortAllowed(_ port: UInt16) -> Bool {
        guard let ports = allowInboundPorts else { return true }
        return ports.contains(port)
    }

    /// 供各隧道协议收到明文 IP 包时投递到本协议栈。
    /// 返回 true 表示已被本栈消费（命中连接/会话、入站转发、ICMP 应答，或
    /// 按未匹配策略回 RST/丢弃），调用方不应再把包送回系统 `utun`。
    func handleInboundIPPacket(_ packet: Data) -> Bool {
        guard packet.count >= 20 else { return false }
        let base = packet.startIndex
        guard (packet[base] >> 4) == 4 else { return false }
        let ihl = Int(packet[base] & 0x0F) * 4
        guard ihl >= 20, packet.count >= ihl + 8 else { return false }
        let dstIP = packet.readBE32(at: 16)
        guard dstIP == localIPv4 else { return false }

        let srcIP = packet.readBE32(at: 12)
        let proto = packet[base + 9]
        if proto == 6, packet.count >= ihl + 20 {
            return handleInboundTCP(packet, ihl: ihl, srcIP: srcIP)
        } else if proto == 17, packet.count >= ihl + 8 {
            return handleInboundUDP(packet, ihl: ihl, srcIP: srcIP)
        } else if proto == 1, packet.count >= ihl + 8 {
            return handleInboundICMP(packet, ihl: ihl, srcIP: srcIP)
        }
        // 发往本机地址的其他协议：四层模式下无终结者，直接消费丢弃，
        // 避免把虚拟地址的包漏回 utun 形成回环。
        return consumeUnmatchedInbound
    }

    private func handleInboundTCP(_ packet: Data, ihl: Int, srcIP: UInt32) -> Bool {
        let base = packet.startIndex
        let srcPort = packet.readBE16(at: ihl)
        let dstPort = packet.readBE16(at: ihl + 2)
        let segment = Data(packet[(base + ihl)..<packet.endIndex])

        let key = TunnelTCPKey(localPort: dstPort, remoteIPv4: srcIP, remotePort: srcPort)
        lock.lock()
        let conn = tcpConns[key]
        lock.unlock()
        if let conn {
            conn.handleSegment(segment)
            return true
        }

        let flags = segment.count >= 14 ? segment[segment.startIndex + 13] : 0
        let isSYNOnly = (flags & 0x02) != 0 && (flags & 0x10) == 0
        if allowInbound, isSYNOnly, inboundPortAllowed(dstPort) {
            let remoteSeq = segment.readBE32(at: 4)
            let synOptions: Data = {
                let off = tcpDataOffset(segment)
                guard off > 20 else { return Data() }
                return Data(segment[(segment.startIndex + 20)..<(segment.startIndex + off)])
            }()
            let passive = TunnelTCPConnection.passive(
                stack: self,
                localIPv4: localIPv4,
                localPort: dstPort,
                remoteIPv4: srcIP,
                remotePort: srcPort,
                remoteSeq: remoteSeq,
                mss: mss,
                remoteWindowScale: TunnelTCPConnection.parseWindowScale(in: synOptions),
                remoteMSS: TunnelTCPConnection.parseMSS(in: synOptions)
            )
            passive.onEstablished = { [weak self, weak passive] in
                guard let self, let passive else { return }
                self.startInboundTCPBridge(passive, localPort: dstPort)
            }
            lock.lock()
            // 同一四元组的重传 SYN 复用已建被动连接；不同源端口的并发
            // 连接用不同键并行存在（同一服务端口多连接）。
            if tcpConns[key] == nil {
                tcpConns[key] = passive
                lock.unlock()
                passive.beginPassive()
                return true
            }
            lock.unlock()
            passive.cancel()
        }

        guard consumeUnmatchedInbound else { return false }
        emitTCPReset(
            srcIP: srcIP, srcPort: srcPort, dstPort: dstPort,
            incomingSeq: segment.readBE32(at: 4),
            incomingAck: segment.readBE32(at: 8),
            incomingFlags: flags,
            incomingPayloadLength: segment.count - tcpDataOffset(segment)
        )
        return true
    }

    private func tcpDataOffset(_ segment: Data) -> Int {
        guard segment.count >= 13 else { return 20 }
        let offset = Int((segment[segment.startIndex + 12] >> 4) & 0x0F) * 4
        return offset >= 20 && offset <= segment.count ? offset : segment.count
    }

    private func emitTCPReset(srcIP: UInt32, srcPort: UInt16, dstPort: UInt16,
                              incomingSeq: UInt32, incomingAck: UInt32,
                              incomingFlags: UInt8, incomingPayloadLength: Int) {
        var seg = Data(capacity: 20)
        seg.appendBE16(dstPort)
        seg.appendBE16(srcPort)
        if (incomingFlags & 0x10) != 0 {
            seg.appendBE32(incomingAck)
            var ackNum = incomingSeq &+ UInt32(incomingPayloadLength)
            if (incomingFlags & 0x02) != 0 || (incomingFlags & 0x01) != 0 {
                ackNum &+= 1
            }
            seg.appendBE32(ackNum)
        } else {
            seg.appendBE32(0)
            seg.appendBE32(incomingSeq &+ 1)
        }
        seg.append(0x50) // data offset 20, no options
        seg.append(0x14) // RST | ACK
        seg.appendBE16(0)
        seg.appendBE16(0)
        seg.appendBE16(0)
        let csum = Self.transportChecksum(
            srcIP: localIPv4, dstIP: srcIP, proto: 6, segment: seg)
        seg[16] = UInt8(csum >> 8)
        seg[17] = UInt8(csum & 0xFF)
        emitIPv4(proto: 6, dstIP: srcIP, payload: seg)
    }

    private func handleInboundUDP(_ packet: Data, ihl: Int, srcIP: UInt32) -> Bool {
        let base = packet.startIndex
        let srcPort = packet.readBE16(at: ihl)
        let dstPort = packet.readBE16(at: ihl + 2)
        let udpLength = Int(packet.readBE16(at: ihl + 4))
        let end = udpLength >= 8
            ? min(packet.endIndex, base + ihl + udpLength)
            : packet.endIndex
        let payload = Data(packet[(base + ihl + 8)..<end])

        lock.lock()
        if let session = udpSessions[dstPort], session.remoteIPv4 == srcIP,
           session.remotePort == srcPort {
            session.lastActive = Date()
            let handler = session.onPacket
            lock.unlock()
            handler(payload)
            return true
        }
        if let waiter = udpWaiters.removeValue(forKey: dstPort) {
            lock.unlock()
            waiter(payload)
            return true
        }
        lock.unlock()

        if allowInbound, inboundPortAllowed(dstPort) {
            forwardInboundUDP(payload, remoteIP: srcIP, remotePort: srcPort,
                              localPort: dstPort)
            return true
        }
        return consumeUnmatchedInbound
    }

    private func handleInboundICMP(_ packet: Data, ihl: Int, srcIP: UInt32) -> Bool {
        let base = packet.startIndex
        let icmpStart = base + ihl
        let type = packet[icmpStart]
        if type == 8 {
            // Echo Request：直接构造 Echo Reply 发回对端（不受 allowInbound 影响）。
            let totalLen = Int(packet.readBE16(at: 2))
            let msgEnd = totalLen >= ihl + 8
                ? min(packet.endIndex, base + totalLen)
                : packet.endIndex
            var reply = Data(packet[icmpStart..<msgEnd])
            reply[0] = 0
            reply[2] = 0
            reply[3] = 0
            let csum = Self.checksum(reply)
            reply[2] = UInt8(csum >> 8)
            reply[3] = UInt8(csum & 0xFF)
            emitIPv4(proto: 1, dstIP: srcIP, payload: reply)
            return true
        }
        if type == 0, packet.count >= ihl + 8 {
            let identifier = packet.readBE16(at: ihl + 4)
            let sequence = packet.readBE16(at: ihl + 6)
            let key = TunnelPingKey(remoteIPv4: srcIP, identifier: identifier,
                                    sequence: sequence)
            lock.lock()
            let waiter = pingWaiters.removeValue(forKey: key)
            lock.unlock()
            if let waiter {
                waiter.handler(Data(packet[icmpStart..<packet.endIndex]))
            }
            return consumeUnmatchedInbound || waiter != nil
        }
        return consumeUnmatchedInbound
    }

    /// 通过隧道拨一条 TCP 流（支持 IP 字面量或经隧道内 DNS 解析域名）。
    func dialTCP(host: String, port: UInt16, timeout: TimeInterval = 10,
                 completion: @escaping @Sendable (Result<TunnelTCPConnection, Error>) -> Void) {
        if let ip = Self.parseIPv4(host) {
            openTCP(remoteIP: ip, remotePort: port, timeout: timeout, completion: completion)
            return
        }
        resolveViaTunnelDNS(host: host, timeout: min(5, timeout)) { [weak self] ip in
            guard let self else {
                completion(.failure(TunnelNetstackError.invalidConfig("netstack 已释放")))
                return
            }
            guard let ip else {
                completion(.failure(TunnelNetstackError.invalidConfig("隧道 DNS 解析 \(host) 失败")))
                return
            }
            self.openTCP(remoteIP: ip, remotePort: port, timeout: timeout, completion: completion)
        }
    }

    private func openTCP(remoteIP: UInt32, remotePort: UInt16, timeout: TimeInterval,
                         completion: @escaping @Sendable (Result<TunnelTCPConnection, Error>) -> Void) {
        let localPort = allocatePort()
        let conn = TunnelTCPConnection(
            stack: self,
            localIPv4: localIPv4,
            localPort: localPort,
            remoteIPv4: remoteIP,
            remotePort: remotePort,
            mss: mss
        )
        lock.lock()
        tcpConns[TunnelTCPKey(localPort: localPort, remoteIPv4: remoteIP, remotePort: remotePort)] = conn
        lock.unlock()
        conn.connect(timeout: timeout, completion: completion)
    }

    fileprivate func unregisterTCP(_ conn: TunnelTCPConnection) {
        let key = TunnelTCPKey(localPort: conn.localPort,
                               remoteIPv4: conn.remoteIPv4,
                               remotePort: conn.remotePort)
        lock.lock()
        tcpConns.removeValue(forKey: key)
        let bridge = inboundTCPBridges.removeValue(forKey: key)
        lock.unlock()
        bridge?.close()
    }

    // MARK: - 双向 UDP 会话

    /// 解析主机为 IPv4：IP 字面量直接返回，其余经隧道内 DNS（第一个 DNS 服务器）。
    func resolveHost(_ host: String, timeout: TimeInterval = 5,
                     completion: @escaping @Sendable (UInt32?) -> Void) {
        if let ip = Self.parseIPv4(host) {
            completion(ip)
            return
        }
        resolveViaTunnelDNS(host: host, timeout: timeout, completion: completion)
    }

    /// 建立一条到固定对端的 UDP 会话，返回本栈分配的本地端口。
    /// 回包在对端地址匹配时按 `onPacket` 投递；空闲超过 `idleTimeout` 后回收并回调 `onExpire`。
    @discardableResult
    func openUDP(remoteIP: UInt32, remotePort: UInt16,
                 idleTimeout: TimeInterval? = nil,
                 onPacket: @escaping (Data) -> Void,
                 onExpire: (() -> Void)? = nil) -> UInt16 {
        let localPort = allocatePort()
        let session = TunnelUDPSession(
            localPort: localPort, remoteIPv4: remoteIP, remotePort: remotePort,
            idleTimeout: idleTimeout ?? udpIdleTimeout,
            onPacket: onPacket, onExpire: onExpire)
        lock.lock()
        udpSessions[localPort] = session
        lock.unlock()
        return localPort
    }

    /// 经已建立的 UDP 会话发一个报文。会话不存在时返回 false。
    @discardableResult
    func sendUDP(localPort: UInt16, payload: Data) -> Bool {
        lock.lock()
        guard let session = udpSessions[localPort] else {
            lock.unlock()
            return false
        }
        session.lastActive = Date()
        let dstIP = session.remoteIPv4
        let dstPort = session.remotePort
        lock.unlock()
        emitUDPDatagram(srcPort: localPort, dstIP: dstIP, dstPort: dstPort, payload: payload)
        return true
    }

    func closeUDP(localPort: UInt16) {
        lock.lock()
        udpSessions.removeValue(forKey: localPort)
        lock.unlock()
    }

    fileprivate func emitUDPDatagram(srcPort: UInt16, dstIP: UInt32, dstPort: UInt16, payload: Data) {
        var udp = Data(capacity: 8 + payload.count)
        udp.appendBE16(srcPort)
        udp.appendBE16(dstPort)
        udp.appendBE16(UInt16(8 + payload.count))
        udp.appendBE16(0)
        udp.append(payload)
        var csum = Self.transportChecksum(srcIP: localIPv4, dstIP: dstIP, proto: 17, segment: udp)
        if csum == 0 { csum = 0xFFFF }
        udp[6] = UInt8(csum >> 8)
        udp[7] = UInt8(csum & 0xFF)
        emitIPv4(proto: 17, dstIP: dstIP, payload: udp)
    }

    // MARK: - ICMP Echo

    /// 向对端发 ICMP Echo Request 并等待 Echo Reply，返回往返耗时（秒）。
    func ping(host: String, timeout: TimeInterval = 5,
              completion: @escaping @Sendable (Result<TimeInterval, Error>) -> Void) {
        let started = Date()
        resolveHost(host, timeout: min(5, timeout)) { [weak self] ip in
            guard let self else {
                completion(.failure(TunnelNetstackError.closed))
                return
            }
            guard let ip else {
                completion(.failure(TunnelNetstackError.invalidConfig("隧道 DNS 解析 \(host) 失败")))
                return
            }
            var icmp = Data(capacity: 16)
            icmp.append(8)
            icmp.append(0)
            icmp.appendBE16(0)
            icmp.appendBE16(UInt16.random(in: 1...UInt16.max))
            icmp.appendBE16(1)
            icmp.append(Data("flame-ping".utf8))
            self.relayICMPEchoRequest(icmp, dstIP: ip, timeout: timeout) { reply in
                if reply != nil {
                    completion(.success(Date().timeIntervalSince(started)))
                } else {
                    completion(.failure(TunnelNetstackError.timeout("ping \(host) 超时")))
                }
            }
        }
    }

    /// 转发一帧应用侧的 ICMP Echo Request 并把对端 Echo Reply（ICMP 报文）交回调用方。
    /// 超时、无匹配回包或入参不是 Echo Request 时回调 nil。
    func relayICMPEchoRequest(_ icmpRequest: Data, dstIP: UInt32,
                              timeout: TimeInterval = 5,
                              completion: @escaping @Sendable (Data?) -> Void) {
        let base = icmpRequest.startIndex
        guard icmpRequest.count >= 8, icmpRequest[base] == 8 else {
            completion(nil)
            return
        }
        let identifier = icmpRequest.readBE16(at: 4)
        let sequence = icmpRequest.readBE16(at: 6)
        let key = TunnelPingKey(remoteIPv4: dstIP, identifier: identifier, sequence: sequence)

        final class OnceBox: @unchecked Sendable {
            private let boxLock = NSLock()
            private var done = false
            func fire() -> Bool {
                boxLock.lock(); defer { boxLock.unlock() }
                guard !done else { return false }
                done = true
                return true
            }
        }
        let once = OnceBox()
        let finish: @Sendable (Data?) -> Void = { reply in
            guard once.fire() else { return }
            completion(reply)
        }
        let waiter = TunnelPingWaiter { reply in finish(reply) }
        lock.lock()
        pingWaiters[key] = waiter
        lock.unlock()

        var msg = icmpRequest
        msg[base + 2] = 0
        msg[base + 3] = 0
        let csum = Self.checksum(msg)
        msg[base + 2] = UInt8(csum >> 8)
        msg[base + 3] = UInt8(csum & 0xFF)
        emitIPv4(proto: 1, dstIP: dstIP, payload: msg)

        DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + timeout) { [weak self] in
            guard let self else { finish(nil); return }
            self.lock.lock()
            if self.pingWaiters[key] === waiter {
                self.pingWaiters.removeValue(forKey: key)
            }
            self.lock.unlock()
            finish(nil)
        }
    }

    // MARK: - allowInbound 本地转发

    private func startInboundTCPBridge(_ conn: TunnelTCPConnection, localPort: UInt16) {
        guard let port = NWEndpoint.Port(rawValue: localPort) else {
            conn.cancel()
            return
        }
        let nw = ManagedNWConnection(host: NWEndpoint.Host("127.0.0.1"), port: port, using: .tcp)
        let bridgeKey = TunnelTCPKey(localPort: conn.localPort,
                                     remoteIPv4: conn.remoteIPv4,
                                     remotePort: conn.remotePort)
        lock.lock()
        inboundTCPBridges[bridgeKey] = nw
        lock.unlock()
        nw.stateUpdateHandler = { [weak self, weak conn, weak nw] state in
            switch state {
            case .ready:
                guard let self, let conn, let nw else { return }
                self.pumpTunnelTCPToLocal(conn: conn, nw: nw)
                self.pumpLocalTCPToTunnel(conn: conn, nw: nw)
            case .failed, .cancelled:
                nw?.close()
                conn?.cancel()
                guard let self, let nw else { return }
                self.lock.lock()
                if self.inboundTCPBridges[bridgeKey] === nw {
                    self.inboundTCPBridges.removeValue(forKey: bridgeKey)
                }
                self.lock.unlock()
            default:
                break
            }
        }
        conn.onFailure = { [weak nw] _ in nw?.close() }
        nw.start(queue: inboundTCPQueue)
    }

    private func pumpTunnelTCPToLocal(conn: TunnelTCPConnection, nw: ManagedNWConnection) {
        conn.receive(maximumLength: 65536) { [weak self, weak conn] data, isDone, error in
            guard let self, let conn else { return }
            if let data, !data.isEmpty {
                nw.send(content: data, completion: .contentProcessed { _ in
                    self.pumpTunnelTCPToLocal(conn: conn, nw: nw)
                })
                return
            }
            if error != nil {
                conn.cancel()
                return
            }
            if isDone {
                // 干净半关闭：只半关闭本地写端，等本地服务读完 EOF
                // 写完响应并关闭后，由本地→隧道方向正常 finishSend 收尾；
                // 此处不能 cancel（会发 RST 截断尚未发完的响应）。
                nw.send(content: nil, contentContext: .finalMessage,
                        isComplete: true, completion: .contentProcessed { _ in })
                return
            }
            self.pumpTunnelTCPToLocal(conn: conn, nw: nw)
        }
    }

    private func pumpLocalTCPToTunnel(conn: TunnelTCPConnection, nw: ManagedNWConnection) {
        nw.receive(minimumIncompleteLength: 1, maximumLength: 65536) { [weak self, weak conn] data, _, isComplete, error in
            guard let self, let conn else { return }
            if let data, !data.isEmpty {
                conn.send(data) { _ in
                    self.pumpLocalTCPToTunnel(conn: conn, nw: nw)
                }
                return
            }
            if isComplete || error != nil {
                conn.finishSend()
                return
            }
            self.pumpLocalTCPToTunnel(conn: conn, nw: nw)
        }
    }

    private func forwardInboundUDP(_ payload: Data, remoteIP: UInt32, remotePort: UInt16, localPort: UInt16) {
        let key = TunnelInboundUDPKey(remoteIPv4: remoteIP, remotePort: remotePort, localPort: localPort)
        lock.lock()
        if let existing = inboundUDP[key] {
            existing.lastActive = Date()
            let conn = existing.connection
            lock.unlock()
            conn.send(content: payload, completion: .contentProcessed { _ in })
            return
        }
        lock.unlock()
        guard let port = NWEndpoint.Port(rawValue: localPort) else { return }
        let conn = ManagedNWConnection(host: NWEndpoint.Host("127.0.0.1"), port: port, using: .udp)
        let session = TunnelInboundUDPSession(connection: conn)
        lock.lock()
        if let raced = inboundUDP[key] {
            lock.unlock()
            raced.lastActive = Date()
            raced.connection.send(content: payload, completion: .contentProcessed { _ in })
            conn.close()
            return
        }
        inboundUDP[key] = session
        lock.unlock()
        conn.start(queue: inboundUDPQueue)
        conn.send(content: payload, completion: .contentProcessed { _ in })
        receiveInboundUDP(session, key: key)
    }

    private func receiveInboundUDP(_ session: TunnelInboundUDPSession, key: TunnelInboundUDPKey) {
        session.connection.receive(minimumIncompleteLength: 1, maximumLength: 65535) { [weak self, weak session] data, _, _, error in
            guard let self, let session else { return }
            if let data, !data.isEmpty {
                self.lock.lock()
                session.lastActive = Date()
                self.lock.unlock()
                self.emitUDPDatagram(srcPort: key.localPort, dstIP: key.remoteIPv4,
                                     dstPort: key.remotePort, payload: data)
            }
            if let error {
                _ = error
                self.lock.lock()
                if self.inboundUDP[key] === session {
                    self.inboundUDP.removeValue(forKey: key)
                }
                self.lock.unlock()
                session.connection.close()
                return
            }
            self.receiveInboundUDP(session, key: key)
        }
    }

    fileprivate func emitIPv4(proto: UInt8, dstIP: UInt32, payload: Data) {
        let totalLen = 20 + payload.count
        var pkt = Data(capacity: totalLen)
        pkt.append(0x45)
        pkt.append(0x00)
        pkt.appendBE16(UInt16(totalLen))
        pkt.appendBE16(UInt16.random(in: 1...UInt16.max))
        pkt.appendBE16(0x4000) // DF
        pkt.append(64)
        pkt.append(proto)
        pkt.appendBE16(0) // checksum placeholder
        pkt.appendBE32(localIPv4)
        pkt.appendBE32(dstIP)

        let csum = Self.checksum(pkt)
        pkt[10] = UInt8(csum >> 8)
        pkt[11] = UInt8(csum & 0xFF)
        pkt.append(payload)
        sendIPPacket(pkt)
    }

    private func tick() {
        let now = Date()
        lock.lock()
        let conns = Array(tcpConns.values)
        let expiredSessions = udpSessions.filter { now.timeIntervalSince($0.value.lastActive) > $0.value.idleTimeout }
        for (port, _) in expiredSessions { udpSessions.removeValue(forKey: port) }
        let expiredInbound = inboundUDP.filter { now.timeIntervalSince($0.value.lastActive) > udpIdleTimeout }
        for (key, _) in expiredInbound { inboundUDP.removeValue(forKey: key) }
        lock.unlock()
        for c in conns { c.tick(now: now) }
        for (_, session) in expiredSessions { session.onExpire?() }
        for (_, session) in expiredInbound { session.connection.close() }
    }

    private func allocatePort() -> UInt16 {
        lock.lock()
        defer { lock.unlock() }
        for _ in 0..<16000 {
            let p = nextPort
            nextPort = nextPort >= 65000 ? 49152 : nextPort + 1
            if !tcpConns.keys.contains(where: { $0.localPort == p }) && udpWaiters[p] == nil && udpSessions[p] == nil
                && !inboundUDP.keys.contains(where: { $0.localPort == p }) {
                return p
            }
        }
        return UInt16.random(in: 49152...65000)
    }

    // MARK: - 隧道内 DNS A 记录查询（UDP 53）

    private func resolveViaTunnelDNS(host: String, timeout: TimeInterval,
                                     completion: @escaping @Sendable (UInt32?) -> Void) {
        guard let dnsIP = dnsServers.first else {
            completion(nil)
            return
        }
        let txID = UInt16.random(in: 1...UInt16.max)
        let query = Self.buildDNSAQuery(host: host, txID: txID)
        let localPort = allocatePort()

        final class OnceBox: @unchecked Sendable {
            private let lock = NSLock()
            private var done = false
            func fire() -> Bool {
                lock.lock(); defer { lock.unlock() }
                guard !done else { return false }
                done = true
                return true
            }
        }
        let once = OnceBox()
        let finish: @Sendable (UInt32?) -> Void = { ip in
            guard once.fire() else { return }
            completion(ip)
        }

        lock.lock()
        udpWaiters[localPort] = { response in
            finish(Self.parseDNSAResponse(response, expectedTxID: txID))
        }
        lock.unlock()

        var udp = Data(capacity: 8 + query.count)
        udp.appendBE16(localPort)
        udp.appendBE16(53)
        udp.appendBE16(UInt16(8 + query.count))
        udp.appendBE16(0)
        udp.append(query)
        var udpCsum = Self.transportChecksum(srcIP: localIPv4, dstIP: dnsIP, proto: 17, segment: udp)
        if udpCsum == 0 { udpCsum = 0xFFFF }
        udp[6] = UInt8(udpCsum >> 8)
        udp[7] = UInt8(udpCsum & 0xFF)
        emitIPv4(proto: 17, dstIP: dnsIP, payload: udp)

        DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + timeout) { [weak self] in
            self?.lock.lock()
            self?.udpWaiters.removeValue(forKey: localPort)
            self?.lock.unlock()
            finish(nil)
        }
    }

    static func parseIPv4(_ s: String) -> UInt32? {
        var addr = in_addr()
        guard s.withCString({ inet_pton(AF_INET, $0, &addr) }) == 1 else { return nil }
        return UInt32(bigEndian: addr.s_addr)
    }

    @inline(__always)
    private static func accumulateChecksum(_ data: Data, into sum: inout UInt32) {
        data.withUnsafeBytes { raw in
            guard let p = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
            let n = raw.count
            var i = 0
            while i + 1 < n {
                sum &+= (UInt32(p[i]) << 8) | UInt32(p[i + 1])
                i += 2
            }
            if i < n {
                sum &+= UInt32(p[i]) << 8
            }
        }
    }

    static func checksum(_ data: Data) -> UInt16 {
        var sum: UInt32 = 0
        accumulateChecksum(data, into: &sum)
        while (sum >> 16) != 0 {
            sum = (sum & 0xFFFF) &+ (sum >> 16)
        }
        return UInt16(~sum & 0xFFFF)
    }

    static func transportChecksum(srcIP: UInt32, dstIP: UInt32, proto: UInt8, segment: Data) -> UInt16 {
        var sum: UInt32 = 0
        sum &+= (srcIP >> 16) & 0xFFFF
        sum &+= srcIP & 0xFFFF
        sum &+= (dstIP >> 16) & 0xFFFF
        sum &+= dstIP & 0xFFFF
        sum &+= UInt32(proto)
        sum &+= UInt32(UInt16(segment.count))
        accumulateChecksum(segment, into: &sum)
        while (sum >> 16) != 0 {
            sum = (sum & 0xFFFF) &+ (sum >> 16)
        }
        return UInt16(~sum & 0xFFFF)
    }

    private static func buildDNSAQuery(host: String, txID: UInt16) -> Data {
        var out = Data()
        out.appendBE16(txID)
        out.appendBE16(0x0100) // RD=1
        out.appendBE16(1)      // QDCOUNT=1
        out.appendBE16(0); out.appendBE16(0); out.appendBE16(0)
        for label in host.split(separator: ".") {
            let b = Array(label.utf8)
            out.append(UInt8(min(63, b.count)))
            out.append(contentsOf: b.prefix(63))
        }
        out.append(0)
        out.appendBE16(1) // QTYPE A
        out.appendBE16(1) // QCLASS IN
        return out
    }

    private static func parseDNSAResponse(_ data: Data, expectedTxID: UInt16) -> UInt32? {
        guard data.count >= 12, data.readBE16(at: 0) == expectedTxID else { return nil }
        let qdCount = Int(data.readBE16(at: 4))
        let anCount = Int(data.readBE16(at: 6))
        var off = 12
        for _ in 0..<qdCount {
            while off < data.count {
                let len = Int(data[data.startIndex + off])
                if len == 0 { off += 1; break }
                if (len & 0xC0) == 0xC0 { off += 2; break }
                off += 1 + len
            }
            off += 4
        }
        for _ in 0..<anCount {
            guard off < data.count else { break }
            if (data[data.startIndex + off] & 0xC0) == 0xC0 {
                off += 2
            } else {
                while off < data.count {
                    let len = Int(data[data.startIndex + off])
                    if len == 0 { off += 1; break }
                    off += 1 + len
                }
            }
            guard off + 10 <= data.count else { break }
            let rtype = data.readBE16(at: off)
            let rdlen = Int(data.readBE16(at: off + 8))
            off += 10
            guard off + rdlen <= data.count else { break }
            if rtype == 1 && rdlen == 4 {
                return data.readBE32(at: off)
            }
            off += rdlen
        }
        return nil
    }
}

/// 出站 UDP 会话：本地端口 → 固定对端，空闲超时由协议栈 `tick` 回收。
/// `lastActive` 只在协议栈锁下读写。
final class TunnelUDPSession: @unchecked Sendable {
    let localPort: UInt16
    let remoteIPv4: UInt32
    let remotePort: UInt16
    let idleTimeout: TimeInterval
    var lastActive = Date()
    let onPacket: (Data) -> Void
    let onExpire: (() -> Void)?

    init(localPort: UInt16, remoteIPv4: UInt32, remotePort: UInt16,
         idleTimeout: TimeInterval,
         onPacket: @escaping (Data) -> Void,
         onExpire: (() -> Void)?) {
        self.localPort = localPort
        self.remoteIPv4 = remoteIPv4
        self.remotePort = remotePort
        self.idleTimeout = idleTimeout
        self.onPacket = onPacket
        self.onExpire = onExpire
    }
}

struct TunnelPingKey: Hashable {
    let remoteIPv4: UInt32
    let identifier: UInt16
    let sequence: UInt16
}

/// 单次 ICMP Echo 等待者：以实例身份区分同三元组的并发等待，
/// 超时清理只删除自己登记的那一份。
final class TunnelPingWaiter: @unchecked Sendable {
    let handler: (Data) -> Void
    init(handler: @escaping (Data) -> Void) {
        self.handler = handler
    }
}

/// TCP 连接表键：本地端口 + 对端地址/端口。被动入站按此键并发，
/// 同一服务端口可同时存在多条来自不同源端口的连接。
struct TunnelTCPKey: Hashable {
    let localPort: UInt16
    let remoteIPv4: UInt32
    let remotePort: UInt16
}

struct TunnelInboundUDPKey: Hashable {
    let remoteIPv4: UInt32
    let remotePort: UInt16
    let localPort: UInt16
}

/// 入站 UDP 转发会话：对端五元组 → 本机 UDP 连接。`lastActive` 只在协议栈锁下读写。
final class TunnelInboundUDPSession: @unchecked Sendable {
    let connection: ManagedNWConnection
    var lastActive = Date()

    init(connection: ManagedNWConnection) {
        self.connection = connection
    }
}

/// 挂载在 `TunnelNetstack` 上的轻量级 TCP 连接：主动拨号（三次握手）与
/// 被动接受（`allowInbound` 时 SYN-ACK 建连）共用同一状态机，支持
/// 重传、窗口流控、半关闭与 RST。
final class TunnelTCPConnection: @unchecked Sendable {
    private enum State { case synSent, synReceived, established, finWait, closed }
    private static let flagFIN: UInt8 = 0x01
    private static let flagSYN: UInt8 = 0x02
    private static let flagRST: UInt8 = 0x04
    private static let flagPSH: UInt8 = 0x08
    private static let flagACK: UInt8 = 0x10

    weak var stack: TunnelNetstack?
    let localIPv4: UInt32
    let localPort: UInt16
    let remoteIPv4: UInt32
    let remotePort: UInt16
    let mss: Int

    private static let maxRecvBuffer = 1 << 20 // 1 MiB
    private static let rcvWScale: UInt8 = 4
    private static let maxOOOSegments = 32

    private let lock = NSLock()
    private var state: State = .synSent
    private var sndUna: UInt32
    private var sndNxt: UInt32
    private var rcvNxt: UInt32 = 0
    private var sndWnd: Int = 65535
    private var sndWScale: UInt8 = 0
    /// 对端通告的 MSS（SYN/SYN-ACK 选项）；发送分片取 min(本地 mss, peerMSS)。
    private var peerMSS: Int?
    private var sendMSS: Int { peerMSS.map { min(mss, $0) } ?? mss }

    private var connectCompletion: (@Sendable (Result<TunnelTCPConnection, Error>) -> Void)?
    private var connectDeadline: Date = .distantFuture
    private var lastSynSentAt: Date = .distantPast

    private var unackedBuffer = Data()
    private var unackedOffset = 0
    private var pendingSendBuffer = Data()
    private var pendingSendOffset = 0
    private var lastDataSentAt: Date = .distantPast
    private var rttMeasureSeq: UInt32?
    private var rttMeasureSentAt: Date?
    private var srtt: TimeInterval = 0
    private var rttvar: TimeInterval = 0
    private var rto: TimeInterval = 1.0
    private var dupAckCount = 0
    private var lastAckSeq: UInt32 = 0
    private var finSeq: UInt32?
    private var finSentAt: Date?

    private var recvBuffer = Data()
    private var recvOffset = 0

    private var unackedCount: Int { unackedBuffer.count - unackedOffset }
    private var pendingSendCount: Int { pendingSendBuffer.count - pendingSendOffset }
    private var recvCount: Int { recvBuffer.count - recvOffset }

    @inline(__always)
    private func consumeUnackedLocked(_ n: Int) {
        unackedOffset += n
        if unackedOffset >= unackedBuffer.count {
            unackedBuffer.removeAll(keepingCapacity: true)
            unackedOffset = 0
        } else if unackedOffset >= 65536 && unackedOffset * 2 >= unackedBuffer.count {
            unackedBuffer.removeFirst(unackedOffset)
            unackedOffset = 0
        }
    }

    @inline(__always)
    private func consumePendingSendLocked(_ n: Int) {
        pendingSendOffset += n
        if pendingSendOffset >= pendingSendBuffer.count {
            pendingSendBuffer.removeAll(keepingCapacity: true)
            pendingSendOffset = 0
        } else if pendingSendOffset >= 65536 && pendingSendOffset * 2 >= pendingSendBuffer.count {
            pendingSendBuffer.removeFirst(pendingSendOffset)
            pendingSendOffset = 0
        }
    }

    @inline(__always)
    private func popRecvLocked(maxLen: Int) -> Data {
        let avail = recvCount
        let take = min(maxLen, avail)
        if recvOffset == 0 && take == recvBuffer.count {
            let out = recvBuffer
            recvBuffer = Data()
            return out
        }
        let start = recvBuffer.startIndex + recvOffset
        let out = Data(recvBuffer[start..<(start + take)])
        recvOffset += take
        if recvOffset >= recvBuffer.count {
            recvBuffer.removeAll(keepingCapacity: true)
            recvOffset = 0
        } else if recvOffset >= 65536 && recvOffset * 2 >= recvBuffer.count {
            recvBuffer.removeFirst(recvOffset)
            recvOffset = 0
        }
        return out
    }
    private var oooSegments: [UInt32: Data] = [:]
    private var peerEOF = false
    private var pendingReceive: (maxLen: Int, completion: (Data?, Bool, Error?) -> Void)?
    var onFailure: ((Error) -> Void)?
    /// 被动连接三次握手完成时回调一次（协议栈据此建立本地转发桥）。
    var onEstablished: (() -> Void)?

    init(stack: TunnelNetstack, localIPv4: UInt32, localPort: UInt16,
         remoteIPv4: UInt32, remotePort: UInt16, mss: Int) {
        self.stack = stack
        self.localIPv4 = localIPv4
        self.localPort = localPort
        self.remoteIPv4 = remoteIPv4
        self.remotePort = remotePort
        self.mss = mss
        let iss = UInt32.random(in: 1...UInt32.max)
        self.sndUna = iss
        self.sndNxt = iss &+ 1
    }

    /// 创建一条被动连接（对端 SYN 已到达，尚未回 SYN-ACK）。
    static func passive(stack: TunnelNetstack, localIPv4: UInt32, localPort: UInt16,
                        remoteIPv4: UInt32, remotePort: UInt16,
                        remoteSeq: UInt32, mss: Int,
                        remoteWindowScale: UInt8 = 0,
                        remoteMSS: Int? = nil) -> TunnelTCPConnection {
        let conn = TunnelTCPConnection(
            stack: stack, localIPv4: localIPv4, localPort: localPort,
            remoteIPv4: remoteIPv4, remotePort: remotePort, mss: mss)
        conn.lock.lock()
        conn.state = .synReceived
        conn.rcvNxt = remoteSeq &+ 1
        // Window Scale 只存在于 SYN（RFC 7323）：建连时刻从 SYN 选项保存，
        // 第 3 个 ACK 不带该选项，不能在那时再解析。
        conn.sndWScale = remoteWindowScale
        conn.peerMSS = remoteMSS
        conn.connectDeadline = Date().addingTimeInterval(30)
        conn.lastSynSentAt = Date()
        conn.lock.unlock()
        return conn
    }

    /// 发出 SYN-ACK（被动建连第一步），随后由 `tick` 按 1 秒间隔重传直到对端 ACK。
    func beginPassive() {
        lock.lock()
        guard state == .synReceived else { lock.unlock(); return }
        lastSynSentAt = Date()
        let seq = sndUna
        let ack = rcvNxt
        let opts = makeSYNOptions()
        let wnd = advertisedRcvWindowLocked()
        lock.unlock()
        sendSegment(seq: seq, ack: ack, flags: Self.flagSYN | Self.flagACK,
                    window: wnd, options: opts, payload: Data())
    }

    func connect(timeout: TimeInterval,
                 completion: @escaping @Sendable (Result<TunnelTCPConnection, Error>) -> Void) {
        lock.lock()
        connectCompletion = completion
        connectDeadline = Date().addingTimeInterval(timeout)
        lastSynSentAt = Date()
        let seq = sndUna
        let opts = makeSYNOptions()
        let wnd = advertisedRcvWindowLocked()
        lock.unlock()
        sendSegment(seq: seq, ack: 0, flags: Self.flagSYN, window: wnd, options: opts, payload: Data())
    }

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        guard !data.isEmpty else { completion(nil); return }
        lock.lock()
        guard state == .established else {
            lock.unlock()
            completion(TunnelNetstackError.invalidConfig("TCP 连接未建立或已关闭"))
            return
        }
        pendingSendBuffer.append(data)
        let (chunks, ack, wnd) = drainSendLocked(now: Date())
        lock.unlock()

        for (seq, chunk) in chunks {
            sendSegment(seq: seq, ack: ack, flags: Self.flagACK | Self.flagPSH, window: wnd, payload: chunk)
        }
        completion(nil)
    }

    func receive(maximumLength: Int, completion: @escaping (Data?, Bool, Error?) -> Void) {
        lock.lock()
        if recvCount > 0 {
            let out = popRecvLocked(maxLen: max(1, maximumLength))
            lock.unlock()
            completion(out, false, nil)
            return
        }
        if peerEOF || state == .closed {
            lock.unlock()
            completion(nil, true, nil)
            return
        }
        pendingReceive = (max(1, maximumLength), completion)
        lock.unlock()
    }

    func finishSend() {
        lock.lock()
        guard state == .established else { lock.unlock(); return }
        state = .finWait
        let seq = sndNxt
        finSeq = seq
        finSentAt = Date()
        sndNxt &+= 1
        let ack = rcvNxt
        let wnd = advertisedRcvWindowLocked()
        lock.unlock()
        sendSegment(seq: seq, ack: ack, flags: Self.flagFIN | Self.flagACK, window: wnd, payload: Data())
    }

    func cancel() {
        lock.lock()
        if state == .closed { lock.unlock(); return }
        let shouldReset = (state == .established || state == .synSent
            || state == .synReceived || state == .finWait)
        state = .closed
        let seq = sndNxt
        let ack = rcvNxt
        let wnd = advertisedRcvWindowLocked()
        let cc = connectCompletion; connectCompletion = nil
        let rx = pendingReceive; pendingReceive = nil
        oooSegments.removeAll()
        pendingSendBuffer.removeAll()
        pendingSendOffset = 0
        lock.unlock()

        if shouldReset {
            sendSegment(seq: seq, ack: ack, flags: Self.flagRST | Self.flagACK, window: wnd, payload: Data())
        }
        stack?.unregisterTCP(self)
        cc?(.failure(TunnelNetstackError.invalidConfig("连接已取消")))
        rx?.completion(nil, true, nil)
    }

    func handleSegment(_ seg: Data) {
        guard seg.count >= 20 else { return }
        let seq = seg.readBE32(at: 4)
        let ack = seg.readBE32(at: 8)
        let dataOffset = Int((seg[seg.startIndex + 12] >> 4) & 0x0F) * 4
        let flags = seg[seg.startIndex + 13]
        let rawWnd = Int(seg.readBE16(at: 14))
        guard dataOffset >= 20, dataOffset <= seg.count else { return }
        let options = dataOffset > 20 ? Data(seg[(seg.startIndex + 20)..<(seg.startIndex + dataOffset)]) : Data()
        let payload = Data(seg[(seg.startIndex + dataOffset)..<seg.endIndex])

        if (flags & Self.flagRST) != 0 {
            failAll(TunnelNetstackError.invalidConfig("对端发送 RST"))
            return
        }

        // 被动连接先行处理：重传的 SYN 回 SYN-ACK；对端 ACK 到达时转入
        // established 并回调建连完成，捎带 payload/FIN 的段再按稳态重走一遍。
        lock.lock()
        if state == .synReceived {
            if (flags & Self.flagSYN) != 0, (flags & Self.flagACK) == 0,
               seq == rcvNxt &- 1 {
                lastSynSentAt = Date()
                let synSeq = sndUna
                let synAck = rcvNxt
                let opts = makeSYNOptions()
                let wnd = advertisedRcvWindowLocked()
                lock.unlock()
                sendSegment(seq: synSeq, ack: synAck, flags: Self.flagSYN | Self.flagACK,
                            window: wnd, options: opts, payload: Data())
                return
            }
            if (flags & Self.flagACK) != 0, ack == sndNxt {
                sndUna = ack
                // sndWScale 已在 passive() 时从 SYN 选项保存；ACK 不带 WS 选项。
                sndWnd = max(1460, rawWnd << Int(sndWScale))
                state = .established
                let established = onEstablished
                onEstablished = nil
                let ackSeq = sndNxt
                let ackNum = rcvNxt
                let wnd = advertisedRcvWindowLocked()
                lock.unlock()
                sendSegment(seq: ackSeq, ack: ackNum, flags: Self.flagACK,
                            window: wnd, payload: Data())
                established?()
                if !payload.isEmpty || (flags & Self.flagFIN) != 0 {
                    handleSegment(seg)
                }
                return
            }
            lock.unlock()
            return
        }
        lock.unlock()

        let now = Date()
        lock.lock()
        switch state {
        case .synReceived:
            // 已在上方前置分支处理；两次加锁之间状态仍未迁移时直接丢弃本段，
            // 对端重传的 SYN/ACK 会再次进入前置分支。
            lock.unlock()
            return
        case .synSent:
            if (flags & (Self.flagSYN | Self.flagACK)) == (Self.flagSYN | Self.flagACK),
               ack == sndNxt {
                sndUna = ack
                rcvNxt = seq &+ 1
                sndWScale = Self.parseWindowScale(in: options)
                peerMSS = Self.parseMSS(in: options)
                sndWnd = max(1460, rawWnd << Int(sndWScale))
                state = .established
                let cc = connectCompletion; connectCompletion = nil
                let ackSeq = sndNxt
                let ackNum = rcvNxt
                let wnd = advertisedRcvWindowLocked()
                lock.unlock()
                sendSegment(seq: ackSeq, ack: ackNum, flags: Self.flagACK, window: wnd, payload: Data())
                cc?(.success(self))
                return
            }
            lock.unlock()

        case .established, .finWait:
            var fastRetransmit: (UInt32, Data)? = nil
            if (flags & Self.flagACK) != 0 {
                sndWnd = max(1460, rawWnd << Int(sndWScale))
                let acked = Int(ack &- sndUna)
                if acked > 0 && acked <= unackedCount {
                    consumeUnackedLocked(acked)
                    sndUna = ack
                    lastDataSentAt = now
                    dupAckCount = 0
                    lastAckSeq = ack
                    if let mSeq = rttMeasureSeq, let mAt = rttMeasureSentAt, Int32(bitPattern: ack &- mSeq) >= 0 {
                        updateRTOLocked(sample: now.timeIntervalSince(mAt))
                        rttMeasureSeq = nil
                        rttMeasureSentAt = nil
                    }
                } else if let fSeq = finSeq, ack == fSeq &+ 1 {
                    if unackedCount > 0 {
                        let take = min(unackedCount, Int(fSeq &- sndUna))
                        if take > 0 { consumeUnackedLocked(take) }
                    }
                    sndUna = ack
                    finSeq = nil
                    dupAckCount = 0
                } else if ack == sndUna && unackedCount > 0 && payload.isEmpty {
                    if ack == lastAckSeq {
                        dupAckCount += 1
                    } else {
                        lastAckSeq = ack
                        dupAckCount = 1
                    }
                    if dupAckCount == 3 {
                        let start = unackedBuffer.startIndex + unackedOffset
                        let len = min(sendMSS, unackedCount)
                        fastRetransmit = (sndUna, Data(unackedBuffer[start..<(start + len)]))
                        rttMeasureSeq = nil
                    }
                }
            }

            var needAck = false
            if !payload.isEmpty {
                let diff = Int32(bitPattern: seq &- rcvNxt)
                if diff == 0 {
                    appendReceiveLocked(payload)
                    rcvNxt &+= UInt32(payload.count)
                    drainOOOLocked()
                    needAck = true
                } else if diff > 0 {
                    if oooSegments.count < Self.maxOOOSegments, oooSegments[seq] == nil {
                        oooSegments[seq] = payload
                    }
                    needAck = true
                } else {
                    needAck = true
                }
            }
            if (flags & Self.flagFIN) != 0 {
                if seq &+ UInt32(payload.count) == rcvNxt {
                    rcvNxt &+= 1
                }
                peerEOF = true
                needAck = true
            }

            let (moreChunks, sendAck, wnd) = drainSendLocked(now: now)

            var rxDeliver: ((Data?, Bool, Error?) -> Void, Data?, Bool)? = nil
            if let rx = pendingReceive {
                if recvCount > 0 {
                    let out = popRecvLocked(maxLen: rx.maxLen)
                    pendingReceive = nil
                    rxDeliver = (rx.completion, out, false)
                } else if peerEOF {
                    pendingReceive = nil
                    rxDeliver = (rx.completion, nil, true)
                }
            }
            let sendSeq = sndNxt
            let closeNow = peerEOF && state == .finWait && finSeq == nil
            if closeNow {
                state = .closed
                oooSegments.removeAll()
                pendingSendBuffer.removeAll()
                pendingSendOffset = 0
            }
            lock.unlock()

            if let (rSeq, rChunk) = fastRetransmit {
                sendSegment(seq: rSeq, ack: sendAck, flags: Self.flagACK | Self.flagPSH, window: wnd, payload: rChunk)
            }
            for (cSeq, cData) in moreChunks {
                sendSegment(seq: cSeq, ack: sendAck, flags: Self.flagACK | Self.flagPSH, window: wnd, payload: cData)
            }
            if needAck && moreChunks.isEmpty {
                sendSegment(seq: sendSeq, ack: sendAck, flags: Self.flagACK, window: wnd, payload: Data())
            }
            if closeNow {
                stack?.unregisterTCP(self)
            }
            if let d = rxDeliver {
                d.0(d.1, d.2, nil)
            }

        case .closed:
            lock.unlock()
        }
    }

    fileprivate func tick(now: Date) {
        lock.lock()
        switch state {
        case .synSent:
            if now >= connectDeadline {
                lock.unlock()
                failAll(TunnelNetstackError.invalidConfig("TCP 握手超时"))
                return
            }
            if now.timeIntervalSince(lastSynSentAt) >= 1.0 {
                lastSynSentAt = now
                let seq = sndUna
                let opts = makeSYNOptions()
                let wnd = advertisedRcvWindowLocked()
                lock.unlock()
                sendSegment(seq: seq, ack: 0, flags: Self.flagSYN, window: wnd, options: opts, payload: Data())
                return
            }
            lock.unlock()
        case .synReceived:
            if now >= connectDeadline {
                lock.unlock()
                failAll(TunnelNetstackError.timeout("被动 TCP 握手超时"))
                return
            }
            if now.timeIntervalSince(lastSynSentAt) >= 1.0 {
                lastSynSentAt = now
                let seq = sndUna
                let ack = rcvNxt
                let opts = makeSYNOptions()
                let wnd = advertisedRcvWindowLocked()
                lock.unlock()
                sendSegment(seq: seq, ack: ack, flags: Self.flagSYN | Self.flagACK,
                            window: wnd, options: opts, payload: Data())
                return
            }
            lock.unlock()
        case .established:
            if unackedCount > 0, now.timeIntervalSince(lastDataSentAt) >= rto {
                let start = unackedBuffer.startIndex + unackedOffset
                let len = min(sendMSS, unackedCount)
                let retransmit = Data(unackedBuffer[start..<(start + len)])
                let seq = sndUna
                let ack = rcvNxt
                let wnd = advertisedRcvWindowLocked()
                lastDataSentAt = now
                rto = min(4.0, rto * 1.5)
                rttMeasureSeq = nil
                lock.unlock()
                sendSegment(seq: seq, ack: ack, flags: Self.flagACK | Self.flagPSH, window: wnd, payload: retransmit)
                return
            }
            lock.unlock()
        case .finWait:
            if let fAt = finSentAt, now.timeIntervalSince(fAt) >= 10.0 {
                state = .closed
                let rx = pendingReceive; pendingReceive = nil
                oooSegments.removeAll()
                pendingSendBuffer.removeAll()
                pendingSendOffset = 0
                lock.unlock()
                stack?.unregisterTCP(self)
                rx?.completion(nil, true, nil)
                return
            }
            if let fSeq = finSeq, let fAt = finSentAt, now.timeIntervalSince(fAt) >= rto {
                finSentAt = now
                let ack = rcvNxt
                let wnd = advertisedRcvWindowLocked()
                lock.unlock()
                sendSegment(seq: fSeq, ack: ack, flags: Self.flagFIN | Self.flagACK, window: wnd, payload: Data())
                return
            }
            lock.unlock()
        case .closed:
            lock.unlock()
        }
    }

    private func failAll(_ error: Error) {
        lock.lock()
        if state == .closed { lock.unlock(); return }
        state = .closed
        let cc = connectCompletion; connectCompletion = nil
        let rx = pendingReceive; pendingReceive = nil
        let fail = onFailure; onFailure = nil
        oooSegments.removeAll()
        pendingSendBuffer.removeAll()
        pendingSendOffset = 0
        lock.unlock()

        stack?.unregisterTCP(self)
        cc?(.failure(error))
        rx?.completion(nil, true, error)
        fail?(error)
    }

    private func makeSYNOptions() -> Data {
        let m = UInt16(max(536, min(mss, 8960)))
        return Data([
            0x02, 0x04, UInt8(m >> 8), UInt8(m & 0xFF), // MSS
            0x01,                                        // NOP
            0x03, 0x03, Self.rcvWScale                   // Window Scale
        ])
    }

    fileprivate static func parseWindowScale(in options: Data) -> UInt8 {
        var i = options.startIndex
        while i < options.endIndex {
            let kind = options[i]
            if kind == 0 { break }
            if kind == 1 { i += 1; continue }
            guard i + 1 < options.endIndex else { break }
            let len = Int(options[i + 1])
            guard len >= 2, i + len <= options.endIndex else { break }
            if kind == 3 && len == 3 {
                return min(14, options[i + 2])
            }
            i += len
        }
        return 0
    }

    fileprivate static func parseMSS(in options: Data) -> Int? {
        var i = options.startIndex
        while i < options.endIndex {
            let kind = options[i]
            if kind == 0 { break }
            if kind == 1 { i += 1; continue }
            guard i + 1 < options.endIndex else { break }
            let len = Int(options[i + 1])
            guard len >= 2, i + len <= options.endIndex else { break }
            if kind == 2 && len == 4 {
                return max(536, (Int(options[i + 2]) << 8) | Int(options[i + 3]))
            }
            i += len
        }
        return nil
    }

    private func advertisedRcvWindowLocked() -> UInt16 {
        let free = max(0, Self.maxRecvBuffer - recvCount)
        let scaled = free >> Int(Self.rcvWScale)
        return UInt16(min(65535, scaled))
    }

    private func appendReceiveLocked(_ data: Data) {
        let space = Self.maxRecvBuffer - recvCount
        guard space > 0 else { return }
        if data.count <= space {
            recvBuffer.append(data)
        } else {
            recvBuffer.append(data.prefix(space))
        }
    }

    private func drainOOOLocked() {
        while let seg = oooSegments.removeValue(forKey: rcvNxt) {
            appendReceiveLocked(seg)
            rcvNxt &+= UInt32(seg.count)
        }
    }

    private func drainSendLocked(now: Date) -> ([(UInt32, Data)], UInt32, UInt16) {
        guard state == .established, pendingSendCount > 0 else {
            return ([], rcvNxt, advertisedRcvWindowLocked())
        }
        let avail = max(0, sndWnd - unackedCount)
        guard avail > 0 else {
            return ([], rcvNxt, advertisedRcvWindowLocked())
        }
        let toSendCount = min(avail, pendingSendCount)
        var chunks: [(UInt32, Data)] = []
        var offset = 0
        while offset < toSendCount {
            let chunkLen = min(sendMSS, toSendCount - offset)
            let start = pendingSendBuffer.startIndex + pendingSendOffset + offset
            let slice = Data(pendingSendBuffer[start..<(start + chunkLen)])
            chunks.append((sndNxt, slice))
            if rttMeasureSeq == nil {
                rttMeasureSeq = sndNxt &+ UInt32(slice.count)
                rttMeasureSentAt = now
            }
            sndNxt &+= UInt32(slice.count)
            unackedBuffer.append(slice)
            offset += chunkLen
        }
        consumePendingSendLocked(toSendCount)
        if !chunks.isEmpty { lastDataSentAt = now }
        return (chunks, rcvNxt, advertisedRcvWindowLocked())
    }

    private func updateRTOLocked(sample: TimeInterval) {
        let s = max(0.01, min(10.0, sample))
        if srtt == 0 {
            srtt = s
            rttvar = s / 2.0
        } else {
            rttvar = 0.75 * rttvar + 0.25 * abs(srtt - s)
            srtt = 0.875 * srtt + 0.125 * s
        }
        rto = max(0.2, min(4.0, srtt + 4.0 * rttvar))
    }

    private func sendSegment(seq: UInt32, ack: UInt32, flags: UInt8,
                             window: UInt16, options: Data = Data(), payload: Data) {
        let hdrBytes = 20 + options.count
        let doffByte = UInt8((hdrBytes / 4) << 4)
        var seg = Data(capacity: hdrBytes + payload.count)
        seg.appendBE16(localPort)
        seg.appendBE16(remotePort)
        seg.appendBE32(seq)
        seg.appendBE32(ack)
        seg.append(doffByte)
        seg.append(flags)
        seg.appendBE16(window)
        seg.appendBE16(0) // checksum placeholder
        seg.appendBE16(0) // urgent ptr
        if !options.isEmpty { seg.append(options) }
        seg.append(payload)

        let csum = TunnelNetstack.transportChecksum(
            srcIP: localIPv4, dstIP: remoteIPv4, proto: 6, segment: seg
        )
        seg[16] = UInt8(csum >> 8)
        seg[17] = UInt8(csum & 0xFF)
        stack?.emitIPv4(proto: 6, dstIP: remoteIPv4, payload: seg)
    }
}

/// 过渡兼容：既有 WireGuard 代码仍以旧名引用同一实现。
typealias WGNetstack = TunnelNetstack
typealias NativeWGTCPConnection = TunnelTCPConnection

// MARK: - Big-Endian 读写辅助

extension Data {
    mutating func appendBE16(_ v: UInt16) {
        append(UInt8(v >> 8))
        append(UInt8(v & 0xFF))
    }

    mutating func appendBE32(_ v: UInt32) {
        append(UInt8((v >> 24) & 0xFF))
        append(UInt8((v >> 16) & 0xFF))
        append(UInt8((v >> 8) & 0xFF))
        append(UInt8(v & 0xFF))
    }

    func readBE16(at offset: Int) -> UInt16 {
        let i = startIndex + offset
        return (UInt16(self[i]) << 8) | UInt16(self[i + 1])
    }

    func readBE32(at offset: Int) -> UInt32 {
        let i = startIndex + offset
        return (UInt32(self[i]) << 24)
            | (UInt32(self[i + 1]) << 16)
            | (UInt32(self[i + 2]) << 8)
            | UInt32(self[i + 3])
    }
}
