import Foundation

/// 合并模式下的原生 MASQUE CONNECT-IP（RFC 9484）L3 引擎。
///
/// 与 WireGuard / OpenVPN 同类：透传原始 IP 包，不做用户态 TCP 终结。
///   - `deliver`：utun 收到的 IP 包 → HTTP Datagram（Context ID 0）→ 服务端；
///   - 服务端回来的 IP 包 → `onOutbound` → PacketDispatcher 写回同一个 utun。
///
/// 传输层有两种，选择来自节点的 `network`：
///   - 空（默认）：HTTP/3 + HTTP Datagram（RFC 9484）；
///   - `h2`：TLS + HTTP/2 的 CONNECT-IP（Cloudflare cf-connect-ip），
///     IP 包走请求流的 DATAGRAM capsule。mihomo 的 `network: h2` 同义。
///
/// 地址和路由来自 CONNECT-IP 的 capsule：
///   - ADDRESS_ASSIGN(0x01) → `assignedAddresses`（协议栈的本地地址，IPv4/IPv6）
///   - ROUTE_ADVERTISEMENT(0x03) → `routes`（哪些目标进这条隧道；
///     IPv6 的区间在 C 层展开成前缀）
/// 两者都要等隧道建立后才知道，所以拿到后通过 `networkChange` 让
/// MergedProvider 重新下发 utun 设置（与 OpenVPN 的 PUSH_REPLY 相同）。
/// 四层模式下本引擎恒定 `operatesAsL4Tunnel`：数据面经 `TunnelNetstack`
/// 终结后由 `MASQUEIPDialer`（即 `TunnelStreamDialer`）统一拨号，不再
/// 向 utun 挂载 CONNECT-IP 地址。
///
/// IP 包本身**不是** capsule：RFC 9484 §6 规定用 HTTP Datagram，
/// 载荷 = Context ID(varint，IP 包为 0) + 完整 IP 包。
final class MASQUEEngine: TunnelEngine, TunnelStreamDialerSource, @unchecked Sendable {
    let name: String

    private(set) var routes: [String] = []
    /// CONNECT-IP 分配的本地地址（仅供协议栈使用，不挂 utun）。
    private(set) var assignedAddresses: [String] = []
    /// 四层模式不向 utun 挂载任何地址。
    var addresses: [String] { [] }
    var operatesAsL4Tunnel: Bool { true }
    private let stackSlot = TunnelStackSlot()
    private(set) var dnsServers: [String] = []
    let dnsMatchDomain = ""
    private(set) var mtu = 1280
    private(set) var outboundTargets: [String] = []

    /// 三层透传：源地址由分类器改写成 CONNECT-IP 分配的地址。
    var terminatesFlows: Bool { false }
    var tunnelSourceAddress: String? {
        lock.lock(); defer { lock.unlock() }
        return Self.sourceAddress(from: assignedAddresses)
    }
    var tunnelSourceAddress6: String? {
        lock.lock(); defer { lock.unlock() }
        return Self.sourceAddress6(from: assignedAddresses)
    }

    private struct Config {
        let server: String
        let port: UInt16
        let sni: String
        let username: String
        let password: String
        let privateKey: String
        let publicKey: String
        let skipVerify: Bool
        let network: String
        let uri: String
        let ipv4: String?
        let ipv6: String?
        let routes: [String]
        let remoteAddress: String
        /// `allow-inbound`：对端入站转发到本机服务（默认关闭）。
        let allowInbound: Bool
        /// QUIC 连接选项（congestion-controller / cwnd）、CONNECT-IP 选项
        /// （mtu / remote-dns-resolve / dns / ip-stack）。解析与校验在
        /// MASQUEOptions 里统一做，准备阶段非法值直接失败。
        let options: MASQUEOptions
    }

    private let lock = NSLock()
    private var config: Config?
    private var configError: String?
    private var connection: MASQUEConnection?
    private var flow: MASQUEIPFlow?
    private var running = false
    private var failedState = false
    private var outbound: ((Data) -> Void)?
    private var networkChange: (() -> Void)?

    /// ADDRESS_ASSIGN / ROUTE_ADVERTISEMENT 是「全量替换」语义：
    /// 最新一次 capsule 就是当前完整列表（空列表 = 全部撤销）。
    private var hasAddressAssignment = false
    private var hasRouteAdvertisement = false
    private var discoveredAddresses: [String] = []
    private var discoveredRoutes: [String] = []

    private var lastPacketAt: Date?
    private var rxPackets: UInt64 = 0
    private var rxBytes: UInt64 = 0
    private var txPackets: UInt64 = 0
    private var txBytes: UInt64 = 0

    init(name: String) {
        self.name = name
    }

    // MARK: - 生命周期

    /// 只算静态的地址 / 路由 / MTU。服务端下发的值要等 start() 之后，
    /// 拿到后通过 networkChange 重算并重下发。
    func prepare(config: [String: Any]) {
        lock.lock()
        defer { lock.unlock() }
        do {
            let parsed = try Self.parse(config)
            self.config = parsed
            self.configError = nil
            outboundTargets = [parsed.remoteAddress]
        } catch {
            self.config = nil
            self.configError = error.localizedDescription
            outboundTargets = []
        }
        recomputeLocked()
    }

    private func recomputeLocked() {
        guard let config else {
            routes = []
            assignedAddresses = []
            dnsServers = []
            mtu = 1280
            return
        }
        if hasAddressAssignment {
            assignedAddresses = discoveredAddresses
        } else {
            assignedAddresses = [config.ipv4, config.ipv6].compactMap { $0 }
        }
        if hasRouteAdvertisement {
            routes = discoveredRoutes
        } else {
            routes = config.routes
        }
        // 四层模式下分配地址不挂 utun，不再把本机地址补进 routes：
        // 自路由会让发往本机的流量经流式拨号器回环，且地址变化会
        // 频繁触发网络设置重建。
        var seen = Set<String>()
        routes = routes.filter { seen.insert($0).inserted }
        mtu = config.options.mtu ?? 1280
        dnsServers = config.options.dnsServers.map(\.host)
    }

    func start(config: [String: Any], completion: @escaping (Error?) -> Void) {
        prepare(config: config)
        lock.lock()
        let parsed = self.config
        let error = self.configError
        lock.unlock()
        if let error {
            completion(MASQUEEngineError.config(error))
            return
        }
        guard let parsed else {
            completion(MASQUEEngineError.config("masque CONNECT-IP 配置为空"))
            return
        }

        let conn = MASQUEConnection(host: parsed.server, port: parsed.port,
                                    sni: parsed.sni,
                                    privateKey: parsed.privateKey.isEmpty ? nil : parsed.privateKey,
                                    publicKey: parsed.publicKey.isEmpty ? nil : parsed.publicKey,
                                    skipCertVerify: parsed.skipVerify,
                                    network: parsed.network,
                                    congestionControl:
                                        parsed.options.congestionControlConfigured
                                            ? parsed.options.congestionControl.rawValue
                                            : nil,
                                    cwnd: parsed.options.cwndPackets ?? 0,
                                    bbrProfile: nil,
                                    username: parsed.username.isEmpty ? nil : parsed.username,
                                    password: parsed.password.isEmpty ? nil : parsed.password)
        // CONNECT-IP 的选项语义在启动时写清楚：哪些真的作用在数据面上、
        // 哪些只是声明。避免「配置了但没人消费」被当成生效。
        let dnsText = parsed.options.dnsServers
            .map { "\($0.host):\($0.port)" }.joined(separator: ",")
        Diag.log("masque", "\(name) CONNECT-IP 选项：network="
            + (parsed.network.isEmpty ? "h3" : parsed.network)
            + " cc=\(parsed.options.congestionControl.rawValue)"
            + (parsed.options.cwndPackets.map { " cwnd=\($0)包" } ?? "")
            + " mtu=\(parsed.options.mtu ?? 1280)"
            + " ip-stack=\(parsed.options.ipStack ?? "system")"
            + (dnsText.isEmpty ? "" : " dns=\(dnsText)")
            + (parsed.options.remoteDNSResolve
               ? "（remote-dns-resolve：dns 作为隧道 DNS 上游）" : ""))
        lock.lock()
        let oldFlow = flow
        let oldConn = connection
        connection = conn
        running = false
        failedState = false
        flow = nil
        sendErrorCount = 0
        oversizeIPv6Logged = false
        lock.unlock()
        oldFlow?.packetHandler = nil
        oldFlow?.configurationHandler = nil
        oldFlow?.failureHandler = nil
        oldFlow?.cancel()
        oldConn?.cancel()
        stackSlot.stop()

        conn.openIP(withURI: parsed.uri) { [weak self] flow, openError in
            guard let self else {
                flow?.cancel()
                return
            }
            guard let flow else {
                self.lock.lock()
                let isCurrent = (self.connection === conn)
                if isCurrent {
                    self.running = false
                    self.failedState = true
                    self.flow = nil
                    self.connection = nil
                }
                self.lock.unlock()
                conn.cancel()
                let message = openError?.localizedDescription ?? "unknown"
                Diag.log("masque", "\(self.name) CONNECT-IP 建立失败: \(message)")
                completion(MASQUEEngineError.transport("masque CONNECT-IP: \(message)"))
                return
            }
            self.lock.lock()
            guard self.connection === conn else {
                self.lock.unlock()
                flow.cancel()
                conn.cancel()
                completion(MASQUEEngineError.transport("masque CONNECT-IP 已取消"))
                return
            }
            self.flow = flow
            self.running = true
            self.lastPacketAt = nil
            self.lock.unlock()

            flow.packetHandler = { [weak self] packet in
                self?.handlePacket(packet)
            }
            flow.configurationHandler = { [weak self] addresses, routes,
                                          addressesAssigned, routesAdvertised in
                self?.handleConfiguration(addresses: addresses, routes: routes,
                                          addressesAssigned: addressesAssigned,
                                          routesAdvertised: routesAdvertised)
            }
            flow.failureHandler = { [weak self, weak flow] failure in
                self?.handleFailure(failure, from: flow)
            }
            Diag.log("masque", "\(self.name) CONNECT-IP 已建立 uri=\(parsed.uri)")
            completion(nil)
        }
    }

    func stop() {
        stackSlot.stop()
        lock.lock()
        let flow = self.flow
        let conn = self.connection
        self.flow = nil
        self.connection = nil
        running = false
        failedState = false
        hasAddressAssignment = false
        hasRouteAdvertisement = false
        discoveredAddresses = []
        discoveredRoutes = []
        lastPacketAt = nil
        lock.unlock()
        flow?.packetHandler = nil
        flow?.configurationHandler = nil
        flow?.failureHandler = nil
        flow?.cancel()
        conn?.cancel()
        lock.lock()
        recomputeLocked()
        lock.unlock()
        Diag.log("masque", "\(name) 已停止")
    }

    // MARK: - 数据面

    var supportsBatchedDeliver: Bool { true }

    func deliverBatch(_ packets: [Data]) {
        guard !packets.isEmpty else { return }
        var totalBytes: UInt64 = 0
        for p in packets { totalBytes += UInt64(p.count) }
        lock.lock()
        let flow = self.flow
        let active = running
        let mtu = self.mtu
        let pathLimit = flow.map { Int($0.maxPacketSize) } ?? 1200
        let innerMTU = max(576, min(mtu, pathLimit))
        if active {
            txPackets += UInt64(packets.count)
            txBytes += totalBytes
            lastPacketAt = Date()
        }
        lock.unlock()
        guard active, let flow else { return }

        var batch: [Data] = []
        batch.reserveCapacity(packets.count)
        for packet in packets {
            let outgoing = Self.clampTCPMSS(packet, mtu: innerMTU)
            let version = (outgoing.first ?? 0) >> 4
            if version == 4 && outgoing.count > innerMTU {
                let fragments = Self.ipv4Fragments(outgoing, mtu: innerMTU)
                batch.append(contentsOf: fragments)
            } else if version == 6 && outgoing.count > innerMTU {
                logOversizeIPv6(outgoing.count)
            } else {
                batch.append(outgoing)
            }
        }
        if !batch.isEmpty {
            flow.sendPackets(batch)
        }
    }

    func deliver(_ packet: Data, domain: String?, policy: String?) {
        lock.lock()
        let flow = self.flow
        let active = running
        let mtu = self.mtu
        let pathLimit = flow.map { Int($0.maxPacketSize) } ?? 1200
        let innerMTU = max(576, min(mtu, pathLimit))
        if active {
            txPackets += 1
            txBytes += UInt64(packet.count)
            lastPacketAt = Date()
        }
        lock.unlock()
        guard active, let flow else { return }

        // 双端 TCP MSS Clamping：让内核和远端在 SYN/SYN-ACK 阶段直接把 MSS
        // 协商到 innerMTU 以内，避免 utun MTU=1500/4064 触发 IPv4 逐包分片或 IPv6 丢包。
        let outgoing = Self.clampTCPMSS(packet, mtu: innerMTU)
        // 合并隧道的 utun MTU 可能大于 CONNECT-IP 内层 MTU（1280）：对非 TCP
        // 或未遵守 MSS 的大 IPv4 包保留分片兜底。
        if (outgoing.first ?? 0) >> 4 == 4 && outgoing.count > innerMTU {
            let fragments = Self.ipv4Fragments(outgoing, mtu: innerMTU)
            if fragments.count > 1 {
                for fragment in fragments {
                    flow.sendPacket(fragment) { [weak self] error in
                        guard let self, let error else { return }
                        self.logSendError(error)
                    }
                }
                return
            }
        } else if (outgoing.first ?? 0) >> 4 == 6 && outgoing.count > innerMTU {
            logOversizeIPv6(outgoing.count)
            return
        }
        flow.sendPacket(outgoing) { [weak self] error in
            guard let self, let error else { return }
            // 单个包发不出去通常是 MTU/队列问题；限流写日志，避免刷屏。
            self.logSendError(error)
        }
    }

    /// IPv4 分片：保留原 IP 头（含选项），按 mtu 切载荷，重算头校验和。
    /// 合并隧道 utun MTU 是 1500 时这是 CONNECT-IP 能承载大包的必要处理。
    static func ipv4Fragments(_ packet: Data, mtu: Int) -> [Data] {
        guard packet.count >= 20 else { return [packet] }
        let base = packet.startIndex
        guard (packet[base] >> 4) == 4 else { return [packet] }
        let ihl = Int(packet[base] & 0x0f) * 4
        guard ihl >= 20, ihl <= packet.count, mtu > ihl else { return [packet] }
        let maxPayload = ((mtu - ihl) / 8) * 8
        guard maxPayload >= 8 else { return [packet] }
        let header = Data(packet[base..<(base + ihl)])
        let payload = Data(packet[(base + ihl)..<packet.endIndex])
        var fragments: [Data] = []
        var offset = 0
        while offset < payload.count {
            let take = min(maxPayload, payload.count - offset)
            let last = offset + take >= payload.count
            var fragment = Data(header)
            let total = ihl + take
            fragment[2] = UInt8((total >> 8) & 0xff)
            fragment[3] = UInt8(total & 0xff)
            var flagsOffset = UInt16(offset / 8) & 0x1fff
            if !last { flagsOffset |= 0x2000 }   // MF；DF 清零
            fragment[6] = UInt8((flagsOffset >> 8) & 0xff)
            fragment[7] = UInt8(flagsOffset & 0xff)
            fragment[10] = 0
            fragment[11] = 0
            var sum: UInt32 = 0
            var i = 0
            while i + 1 < ihl {
                sum += (UInt32(fragment[i]) << 8) | UInt32(fragment[i + 1])
                i += 2
            }
            if i < ihl { sum += UInt32(fragment[i]) << 8 }
            while sum >> 16 != 0 { sum = (sum & 0xffff) + (sum >> 16) }
            let checksum = ~UInt16(sum & 0xffff)
            fragment[10] = UInt8(checksum >> 8)
            fragment[11] = UInt8(checksum & 0xff)
            fragment.append(payload[offset..<(offset + take)])
            fragments.append(fragment)
            offset += take
        }
        return fragments.isEmpty ? [packet] : fragments
    }

    /// TCP MSS Clamping（RFC 1624 增量校验和）：仅在 TCP SYN / SYN-ACK 包上
    /// 把 MSS 选项钳制到 `mtu - 40`（IPv4）或 `mtu - 60`（IPv6），其余数据包
    /// 零拷贝快速返回。
    static func clampTCPMSS(_ packet: Data, mtu: Int) -> Data {
        guard packet.count >= 40 else { return packet }
        let base = packet.startIndex
        let version = packet[base] >> 4
        let tcpOff: Int
        let maxMSS: UInt16
        if version == 4 {
            let ihl = Int(packet[base] & 0x0f) * 4
            guard ihl >= 20, packet[base + 9] == 6 else { return packet }
            let fragOff = (UInt16(packet[base + 6] & 0x1f) << 8) | UInt16(packet[base + 7])
            guard fragOff == 0, ihl + 20 <= packet.count else { return packet }
            tcpOff = ihl
            maxMSS = UInt16(max(536, mtu - 40))
        } else if version == 6 {
            guard packet[base + 6] == 6, 40 + 20 <= packet.count else { return packet }
            tcpOff = 40
            maxMSS = UInt16(max(1220, mtu - 60))
        } else {
            return packet
        }
        // 仅处理带 SYN 标志（SYN / SYN-ACK）的 TCP 包
        guard (packet[base + tcpOff + 13] & 0x02) != 0 else { return packet }
        let tcpHdrLen = Int(packet[base + tcpOff + 12] >> 4) * 4
        guard tcpHdrLen > 20, tcpOff + tcpHdrLen <= packet.count else { return packet }

        var opt = tcpOff + 20
        let optEnd = tcpOff + tcpHdrLen
        while opt < optEnd {
            let kind = packet[base + opt]
            if kind == 0 { break }
            if kind == 1 { opt += 1; continue }
            guard opt + 1 < optEnd else { break }
            let len = Int(packet[base + opt + 1])
            guard len >= 2, opt + len <= optEnd else { break }
            if kind == 2 && len == 4 {
                let mssOff = opt + 2
                let oldMSS = (UInt16(packet[base + mssOff]) << 8)
                    | UInt16(packet[base + mssOff + 1])
                guard oldMSS > maxMSS else { return packet }
                var out = packet
                let outBase = out.startIndex
                let oldCsum = (UInt16(out[outBase + tcpOff + 16]) << 8)
                    | UInt16(out[outBase + tcpOff + 17])
                let newCsum: UInt16
                if (mssOff - tcpOff) % 2 == 0 {
                    out[outBase + mssOff] = UInt8(maxMSS >> 8)
                    out[outBase + mssOff + 1] = UInt8(maxMSS & 0xff)
                    newCsum = rfc1624Update(checksum: oldCsum, oldWord: oldMSS, newWord: maxMSS)
                } else {
                    let w1Off = mssOff - 1
                    let w2Off = mssOff + 1
                    let oldW1 = (UInt16(out[outBase + w1Off]) << 8) | UInt16(out[outBase + w1Off + 1])
                    let oldW2 = (UInt16(out[outBase + w2Off]) << 8) | UInt16(out[outBase + w2Off + 1])
                    out[outBase + mssOff] = UInt8(maxMSS >> 8)
                    out[outBase + mssOff + 1] = UInt8(maxMSS & 0xff)
                    let newW1 = (UInt16(out[outBase + w1Off]) << 8) | UInt16(out[outBase + w1Off + 1])
                    let newW2 = (UInt16(out[outBase + w2Off]) << 8) | UInt16(out[outBase + w2Off + 1])
                    let mid = rfc1624Update(checksum: oldCsum, oldWord: oldW1, newWord: newW1)
                    newCsum = rfc1624Update(checksum: mid, oldWord: oldW2, newWord: newW2)
                }
                out[outBase + tcpOff + 16] = UInt8(newCsum >> 8)
                out[outBase + tcpOff + 17] = UInt8(newCsum & 0xff)
                return out
            }
            opt += len
        }
        return packet
    }

    /// RFC 1624 增量校验和更新：hc' = ~(~hc + ~m + m')。
    @inline(__always)
    private static func rfc1624Update(checksum: UInt16, oldWord: UInt16, newWord: UInt16) -> UInt16 {
        var sum = UInt32(~checksum) + UInt32(~oldWord) + UInt32(newWord)
        while (sum >> 16) != 0 {
            sum = (sum & 0xffff) + (sum >> 16)
        }
        return ~UInt16(sum & 0xffff)
    }

    private var oversizeIPv6Logged = false
    private func logOversizeIPv6(_ size: Int) {
        lock.lock()
        let shouldLog = !oversizeIPv6Logged
        oversizeIPv6Logged = true
        lock.unlock()
        if shouldLog {
            Diag.log("masque", "\(name) IPv6 包 \(size)B 超过 CONNECT-IP "
                + "内层 MTU；IPv6 不能在隧道内分片，丢弃")
        }
    }

    func onOutbound(_ handler: @escaping (Data) -> Void) {
        outbound = handler
    }

    func setNetworkChangeHandler(_ handler: @escaping () -> Void) {
        networkChange = handler
    }

    /// 四层拨号器（CONNECT-IP 数据面）：经协议栈拨号进入统一四层引擎。
    func makeStreamDialer() -> ProxyDialer? {
        return MASQUEIPDialer(name: name) { [weak self] in
            self?.streamStack()
        }
    }

    private func streamStack() -> TunnelNetstack? {
        lock.lock()
        let assigned = assignedAddresses
        let allowInbound = config?.allowInbound ?? false
        let dns = dnsServers
        let currentMTU = mtu
        lock.unlock()
        guard let raw = assigned.first(where: { !$0.contains(":") }) else {
            stackSlot.stop()
            return nil
        }
        let address = raw.split(separator: "/").first.map(String.init) ?? raw
        return stackSlot.get(address: address, dnsServers: dns, mtu: currentMTU,
                             allowInbound: allowInbound) { [weak self] pkt in
            self?.deliverBatch([pkt])
        }
    }

    private func handlePacket(_ packet: Data) {
        lock.lock()
        rxPackets += 1
        rxBytes += UInt64(packet.count)
        lastPacketAt = Date()
        let mtu = self.mtu
        let pathLimit = flow.map { Int($0.maxPacketSize) } ?? 1200
        let innerMTU = max(576, min(mtu, pathLimit))
        lock.unlock()
        let clamped = Self.clampTCPMSS(packet, mtu: innerMTU)
        if let stack = streamStack(), stack.handleInboundIPPacket(clamped) {
            return
        }
        // 四层模式：未被协议栈终结的包不写回 utun（CONNECT-IP 地址无接口）。
    }

    private func handleConfiguration(addresses: [String], routes: [String],
                                     addressesAssigned: Bool,
                                     routesAdvertised: Bool) {
        lock.lock()
        if addressesAssigned {
            discoveredAddresses = addresses
            hasAddressAssignment = true
        }
        if routesAdvertised {
            discoveredRoutes = routes
            hasRouteAdvertisement = true
        }
        let oldAddresses = self.assignedAddresses
        let oldRoutes = self.routes
        recomputeLocked()
        let changed = oldAddresses != self.assignedAddresses || oldRoutes != self.routes
        let newAddresses = self.assignedAddresses
        let newRoutes = self.routes
        let change = networkChange
        lock.unlock()

        Diag.log("masque", "\(name) CONNECT-IP 配置: 地址=\(newAddresses) "
            + "路由=\(newRoutes.count)条" + (changed ? "（重下发）" : ""))
        guard changed, let change else { return }
        // C 回调在自己的串行队列上；重下发网络设置不能阻塞它。
        DispatchQueue.global(qos: .userInitiated).async { change() }
    }

    private func handleFailure(_ error: Error, from sourceFlow: MASQUEIPFlow?) {
        lock.lock()
        guard sourceFlow == nil || self.flow === sourceFlow else {
            lock.unlock()
            return
        }
        running = false
        failedState = true
        let conn = connection
        flow = nil
        connection = nil
        lock.unlock()
        stackSlot.stop()
        conn?.cancel()
        Diag.log("masque", "\(name) CONNECT-IP 中断: \(error.localizedDescription)")
    }

    private var sendErrorCount = 0
    private func logSendError(_ error: Error) {
        lock.lock()
        sendErrorCount += 1
        let count = sendErrorCount
        lock.unlock()
        if count <= 5 || count % 100 == 0 {
            Diag.log("masque", "\(name) CONNECT-IP 发包失败(\(count)): "
                + error.localizedDescription)
        }
    }

    // MARK: - 状态

    func health() -> Bool? {
        lock.lock(); defer { lock.unlock() }
        if failedState { return false }
        guard let connection else { return nil }
        return running && flow != nil && connection.usable
    }

    func freshness() -> Double? {
        lock.lock(); defer { lock.unlock() }
        guard let lastPacketAt else { return nil }
        return Date().timeIntervalSince(lastPacketAt)
    }

    /// CONNECT-IP 没有拨号接口；这里用底层连接的 RTT 作为路径延迟：
    /// HTTP/3 是 QUIC 平滑 RTT，HTTP/2 是 TCP+TLS 握手耗时（一次性采样）。
    /// 它衡量的是到 MASQUE 端点的往返，与 WG 的握手 RTT 同类，不能跨协议比较。
    func probeLatency(completion: @escaping (Double?) -> Void) {
        lock.lock()
        let conn = connection
        let active = running
        lock.unlock()
        guard active, let conn else {
            completion(nil)
            return
        }
        conn.getRTTMilliseconds { milliseconds in
            completion(milliseconds > 0 ? milliseconds / 1000.0 : nil)
        }
    }

    func logStatus(_ reason: String) {
        lock.lock()
        let active = running
        let addresses = self.assignedAddresses
        let routes = self.routes
        let rxPackets = self.rxPackets
        let txPackets = self.txPackets
        let rxBytes = self.rxBytes
        let txBytes = self.txBytes
        lock.unlock()
        Diag.log("masque", "\(name) 状态(\(reason))："
            + (active ? "已连接" : "未连接")
            + " 地址=\(addresses) 路由=\(routes.count)条"
            + " rx=\(rxPackets)包/\(rxBytes)B tx=\(txPackets)包/\(txBytes)B")
    }

    func handleMessage(_ message: Data, completion: @escaping (Data?) -> Void) {
        completion(nil)
    }

    // MARK: - 配置

    private static func text(_ value: Any?) -> String? {
        if let s = value as? String { return s }
        if let n = value as? NSNumber { return n.stringValue }
        return nil
    }

    private static func int(_ value: Any?) -> Int? {
        if let i = value as? Int { return i }
        if let n = value as? NSNumber { return n.intValue }
        if let s = value as? String { return Int(s.trimmingCharacters(in: .whitespaces)) }
        return nil
    }

    private static func stringList(_ value: Any?) -> [String] {
        if let list = value as? [String] { return list.filter { !$0.isEmpty } }
        if let raw = value as? String {
            return raw.split(separator: ",")
                .map { $0.trimmingCharacters(in: .whitespaces) }
                .filter { !$0.isEmpty }
        }
        return []
    }

    private static func parse(_ config: [String: Any]) throws -> Config {
        guard let server = text(config["server"]), !server.isEmpty else {
            throw MASQUEEngineError.config("masque 需要 server")
        }
        guard let port = int(config["port"]), (1...65535).contains(port) else {
            throw MASQUEEngineError.config("masque 需要合法 port")
        }
        let username = (text(config["username"]) ?? "").trimmingCharacters(in: .whitespaces)
        let password = text(config["password"]) ?? ""
        let privateKey = (text(config["private-key"]) ?? "").trimmingCharacters(in: .whitespaces)
        let publicKey = (text(config["public-key"]) ?? "").trimmingCharacters(in: .whitespaces)
        // 只有 "h2" 换传输；其余值沿用 mihomo 语义（CONNECT-IP over HTTP/3）。
        let network = (text(config["network"]) ?? "").lowercased()
        let configuredSNI = text(config["sni"]) ?? text(config["servername"])
        let sni: String
        if let configuredSNI, !configuredSNI.isEmpty {
            sni = configuredSNI
        } else if masqueIsIPLiteral(server) {
            sni = network == "h3-l4proxy"
                ? "consumer-masque-proxy.cloudflareclient.com"
                : "consumer-masque.cloudflareclient.com"
        } else {
            sni = server
        }
        let skip = ["true", "1", "yes"].contains(
            (text(config["skip-cert-verify"]) ?? "").lowercased())
        let uri = text(config["uri"]).flatMap { $0.isEmpty ? nil : $0 }
            ?? "https://cloudflareaccess.com"
        let ipv4 = text(config["ip"]).flatMap { raw -> String? in
            guard !raw.isEmpty else { return nil }
            return raw.contains("/") ? raw : "\(raw)/32"
        }
        let ipv6 = text(config["ipv6"]).flatMap { raw -> String? in
            guard !raw.isEmpty else { return nil }
            return raw.contains("/") ? raw : "\(raw)/128"
        }
        let routes = stringList(config["routes"])

        // 与 MASQUEDialer 共用同一套选项解析/校验：非法值在 prepare/start
        // 阶段就明确失败，不带病建连。
        var optionValues: [String: String] = [:]
        for key in ["congestion-controller", "cwnd", "bbr-profile",
                    "remote-dns-resolve", "mtu", "ip-stack"] {
            if let value = text(config[key]), !value.isEmpty {
                optionValues[key] = value
            }
        }
        if let dns = config["dns"] as? [String] {
            optionValues["dns"] = dns.joined(separator: ",")
        } else if let dns = text(config["dns"]), !dns.isEmpty {
            optionValues["dns"] = dns
        }
        let options: MASQUEOptions
        do {
            options = try MASQUEOptions.parse(optionValues)
        } catch {
            throw MASQUEEngineError.config(
                "masque 选项无效：\(error.localizedDescription)")
        }
        if network == "h2", options.hasQUICOptions {
            throw MASQUEEngineError.config(
                "network=h2 是 HTTP/2 传输，没有 QUIC 拥塞控制/初始窗口"
                + "（congestion-controller/cwnd 不适用）")
        }

        let allowInbound = ["true", "1", "yes", "on"].contains(
            (text(config["allowInbound"]) ?? text(config["allow-inbound"]) ?? "").lowercased())
            || (config["allowInbound"] as? Bool) == true
            || (config["allow-inbound"] as? Bool) == true

        return Config(server: server, port: UInt16(port),
                      sni: sni.isEmpty ? server : sni,
                      username: username, password: password,
                      privateKey: privateKey, publicKey: publicKey,
                      skipVerify: skip, network: network, uri: uri,
                      ipv4: ipv4, ipv6: ipv6,
                      routes: routes,
                      remoteAddress: "\(server):\(port)",
                      allowInbound: allowInbound,
                      options: options)
    }

    private enum MASQUEEngineError: LocalizedError {
        case config(String)
        case transport(String)

        var errorDescription: String? {
            switch self {
            case .config(let message): return "MASQUE 配置无效：\(message)"
            case .transport(let message): return "MASQUE 连接失败：\(message)"
            }
        }
    }

    private static func sourceAddress(from addresses: [String]) -> String? {
        for address in addresses where !address.contains(":") {
            if let host = address.split(separator: "/").first.map(String.init) {
                return host
            }
        }
        return nil
    }

    private static func sourceAddress6(from addresses: [String]) -> String? {
        for address in addresses where address.contains(":") {
            if let host = address.split(separator: "/").first.map(String.init),
               IPv6Prefix.parseIP(host) != nil {
                return host
            }
        }
        return nil
    }
}

/// CONNECT-IP 的四层拨号器名：CONNECT-IP 流量经 `TunnelNetstack` 终结，
/// 与 `MASQUEDialer`（h3-l4proxy 的 TCP 流式拨号）共用同一注册表入口。
typealias MASQUEIPDialer = TunnelStreamDialer
