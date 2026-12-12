import Foundation

/// 能把自身数据面暴露为流式拨号器的隧道引擎（四层模式）。
/// 独立成协议而非塞进 `TunnelEngine`：`EngineProtocol.swift` 会被不含
/// `ProxyDialer` 的子集自检单独编译，不能反向依赖拨号器类型。
protocol TunnelStreamDialerSource: AnyObject {
    func makeStreamDialer() -> ProxyDialer?
}

/// 把任意隧道协议的裸 IP 收发口经共享 `TunnelNetstack` 暴露为统一四层拨号器。
///
/// 各协议引擎只负责控制面与加解密：WireGuard 设备、Tailscale 控制面、
/// OpenVPN TLS 通道、MASQUE CONNECT-IP 流、ZeroTier / EasyTier 节点。
/// 本拨号器在协议就绪（本地隧道地址已知）后懒创建协议栈，结构上不依赖
/// 具体协议的连接对象，因此六类协议共用同一实现。注册方式不是
/// `DialerRegistry.register(type:)`（那些类型没有「服务器地址」语义），
/// 而是由 `MergedProvider.syncTunnelStreamDialers` 按节点名注册为自定义拨号器。
final class TunnelStreamDialer: ProxyDialer, @unchecked Sendable {
    static var types: [String] { [] }
    static func supports(config: [String: String],
                         maps: [String: [String: String]]) -> Bool { false }

    let name: String
    private let stackProvider: @Sendable () -> TunnelNetstack?
    private let unavailableReason: String

    init(name: String,
         unavailableReason: String = "隧道本地地址尚未就绪（控制面未分配地址）",
         stackProvider: @escaping @Sendable () -> TunnelNetstack?) {
        self.name = name
        self.unavailableReason = unavailableReason
        self.stackProvider = stackProvider
    }

    required init(name: String, config: [String: String],
                  maps: [String: [String: String]]) {
        self.name = name
        self.stackProvider = { nil }
        self.unavailableReason = "TunnelStreamDialer 不能按类型注册"
    }

    var upstreamServer: (host: String, port: UInt16)? { nil }

    /// 协议栈集成点：StreamProxyEngine 的 ICMP 转发、后续子网转发钩子都经此拿栈。
    var stack: TunnelNetstack? { stackProvider() }

    func connect(host: String, port: UInt16,
                 queue: DispatchQueue,
                 completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        let finish: @Sendable (Result<ProxyStream, Error>) -> Void = { result in
            queue.async { completion(result) }
        }
        guard let stack = stackProvider() else {
            finish(.failure(DialerError.badConfig(unavailableReason)))
            return
        }
        stack.dialTCP(host: host, port: port) { result in
            switch result {
            case .success(let connection):
                finish(.success(TunnelTCPStream(connection: connection)))
            case .failure(let error):
                finish(.failure(DialerError.transport(error.localizedDescription)))
            }
        }
    }

    func udpTransport(host: String, port: UInt16,
                      queue: DispatchQueue) -> UDPFlowTransport? {
        guard let stack = stackProvider() else { return nil }
        return TunnelUDPTransport(stack: stack, host: host, port: port)
    }

    /// 转发一帧 TUN 侧 ICMP Echo Request 报文：经隧道拿到 Echo Reply 后
    /// 构造 IP 报文（源=对端、目的=应用侧源地址）调用 `reply`，超时或失败回调 nil。
    func relayICMPEcho(_ packet: Data,
                       reply: @escaping @Sendable (Data?) -> Void) {
        guard let stack = stackProvider() else {
            reply(nil)
            return
        }
        guard packet.count >= 28, (packet[packet.startIndex] >> 4) == 4 else {
            reply(nil)
            return
        }
        let base = packet.startIndex
        let ihl = Int(packet[base] & 0x0F) * 4
        guard ihl >= 20, packet.count >= ihl + 8, packet[base + 9] == 1 else {
            reply(nil)
            return
        }
        func be32(_ off: Int) -> UInt32 {
            (UInt32(packet[base + off]) << 24)
                | (UInt32(packet[base + off + 1]) << 16)
                | (UInt32(packet[base + off + 2]) << 8)
                | UInt32(packet[base + off + 3])
        }
        let appSrc = be32(12)
        let peerDst = be32(16)
        let icmp = Data(packet[(base + ihl)..<packet.endIndex])
        stack.relayICMPEchoRequest(icmp, dstIP: peerDst, timeout: 5) { replyICMP in
            guard let replyICMP else {
                reply(nil)
                return
            }
            reply(Self.buildICMPReplyPacket(srcIP: peerDst, dstIP: appSrc, icmp: replyICMP))
        }
    }

    private static func buildICMPReplyPacket(srcIP: UInt32, dstIP: UInt32, icmp: Data) -> Data {
        let totalLen = 20 + icmp.count
        var pkt = Data(capacity: totalLen)
        pkt.append(0x45)
        pkt.append(0)
        pkt.append(UInt8(totalLen >> 8))
        pkt.append(UInt8(totalLen & 0xFF))
        pkt.appendBE16(UInt16.random(in: 1...UInt16.max))
        pkt.appendBE16(0)
        pkt.append(64)
        pkt.append(1)
        pkt.appendBE16(0)
        pkt.appendBE32(srcIP)
        pkt.appendBE32(dstIP)
        let csum = TunnelNetstack.checksum(pkt)
        pkt[10] = UInt8(csum >> 8)
        pkt[11] = UInt8(csum & 0xFF)
        pkt.append(icmp)
        return pkt
    }
}

/// 绑定在 `TunnelNetstack` 出站 UDP 会话上的 `UDPFlowTransport`。
///
/// 按目标 `(host, port)` 懒建会话：IP 字面量同步建会话，域名先经隧道 DNS
/// 解析、解析期间的报文按序缓冲，解析完成一次性发出。非端点无关模式：
/// 每个目标独立会话，回包按会话固定对端写回。
final class TunnelUDPTransport: UDPFlowTransport, @unchecked Sendable {
    private struct DestKey: Hashable {
        let host: String
        let port: UInt16
    }

    private final class Dest: @unchecked Sendable {
        let key: DestKey
        var localPort: UInt16?
        var pending: [Data] = []
        var resolving = false
        var failed = false

        init(key: DestKey) {
            self.key = key
        }
    }

    private let stack: TunnelNetstack
    private let idleTimeout: TimeInterval
    private let cond = NSCondition()
    private var dests: [DestKey: Dest] = [:]
    private var queue: [(payload: Data, address: String)] = []
    private var pushQueue: DispatchQueue?
    private var pushHandler: (@Sendable ((payload: Data, address: String)?) -> Void)?
    private var closed = false

    init(stack: TunnelNetstack, host: String, port: UInt16, idleTimeout: TimeInterval = 120) {
        self.stack = stack
        self.idleTimeout = idleTimeout
        _ = send(Data(), host: host, port: port)
    }

    var isEndpointIndependent: Bool { false }

    func send(_ payload: Data, host: String, port: UInt16) -> Error? {
        let key = DestKey(host: host, port: port)
        cond.lock()
        if closed {
            cond.unlock()
            return TunnelNetstackError.closed
        }
        if let dest = dests[key] {
            if let localPort = dest.localPort {
                cond.unlock()
                return stack.sendUDP(localPort: localPort, payload: payload)
                    ? nil : TunnelNetstackError.closed
            }
            if dest.failed {
                cond.unlock()
                return TunnelNetstackError.invalidConfig("隧道 DNS 解析 \(host) 失败")
            }
            if !payload.isEmpty {
                dest.pending.append(payload)
            }
            let needResolve = !dest.resolving
            if needResolve {
                dest.resolving = true
            }
            cond.unlock()
            if needResolve {
                resolve(dest: dest, key: key)
            }
            return nil
        }
        let dest = Dest(key: key)
        dests[key] = dest
        if let ip = TunnelNetstack.parseIPv4(host) {
            cond.unlock()
            let localPort = openSession(dest: dest, key: key, remoteIP: ip)
            if !payload.isEmpty {
                _ = stack.sendUDP(localPort: localPort, payload: payload)
            }
            return nil
        }
        dest.resolving = true
        if !payload.isEmpty {
            dest.pending.append(payload)
        }
        cond.unlock()
        resolve(dest: dest, key: key)
        return nil
    }

    func receive() -> (payload: Data, address: String)? {
        cond.lock()
        while queue.isEmpty && !closed {
            cond.wait()
        }
        if queue.isEmpty {
            cond.unlock()
            return nil
        }
        let first = queue.removeFirst()
        cond.unlock()
        return first
    }

    func startReceiving(
        on queue: DispatchQueue,
        handler: @escaping @Sendable ((payload: Data, address: String)?) -> Void
    ) -> Bool {
        cond.lock()
        if closed {
            cond.unlock()
            return false
        }
        pushQueue = queue
        pushHandler = handler
        let queued = self.queue
        self.queue.removeAll()
        cond.unlock()
        for item in queued {
            queue.async { handler(item) }
        }
        return true
    }

    func close() {
        cond.lock()
        if closed {
            cond.unlock()
            return
        }
        closed = true
        let ports = dests.values.compactMap(\.localPort)
        dests.removeAll()
        queue.removeAll()
        let handler = pushHandler
        let pushQueue = self.pushQueue
        self.pushHandler = nil
        self.pushQueue = nil
        cond.broadcast()
        cond.unlock()
        for port in ports {
            stack.closeUDP(localPort: port)
        }
        if let handler, let pushQueue {
            pushQueue.async { handler(nil) }
        }
    }

    private func resolve(dest: Dest, key: DestKey) {
        stack.resolveHost(key.host) { [weak self, weak dest] ip in
            guard let self, let dest else { return }
            self.cond.lock()
            dest.resolving = false
            if self.closed {
                self.cond.unlock()
                return
            }
            guard let ip else {
                dest.failed = true
                dest.pending.removeAll()
                self.cond.unlock()
                return
            }
            let pending = dest.pending
            dest.pending.removeAll()
            self.cond.unlock()
            let localPort = self.openSession(dest: dest, key: key, remoteIP: ip)
            for payload in pending {
                _ = self.stack.sendUDP(localPort: localPort, payload: payload)
            }
        }
    }

    private func openSession(dest: Dest, key: DestKey, remoteIP: UInt32) -> UInt16 {
        let localPort = stack.openUDP(
            remoteIP: remoteIP,
            remotePort: key.port,
            idleTimeout: idleTimeout,
            onPacket: { [weak self] data in
                self?.enqueueReply(data, address: "\(key.host):\(key.port)")
            },
            onExpire: { [weak self] in
                self?.close()
            }
        )
        cond.lock()
        dest.localPort = localPort
        let isClosed = closed
        cond.unlock()
        if isClosed {
            stack.closeUDP(localPort: localPort)
        }
        return localPort
    }

    private func enqueueReply(_ payload: Data, address: String) {
        cond.lock()
        if closed {
            cond.unlock()
            return
        }
        if let handler = pushHandler, let queue = pushQueue {
            cond.unlock()
            queue.async { handler((payload: payload, address: address)) }
            return
        }
        queue.append((payload: payload, address: address))
        cond.signal()
        cond.unlock()
    }
}

/// 协议栈槽位：引擎的本地隧道地址可能在控制面就绪后才出现、也可能中途
/// 变化（登录完成、DHCP 重分配、PUSH_REPLY）。按（地址/DNS/MTU/allowInbound）
/// 为键复用栈，键变化时停用旧栈并新建，入站拦截始终读 `current`。
final class TunnelStackSlot: @unchecked Sendable {
    private let lock = NSLock()
    private var stack: TunnelNetstack?
    private var key = ""

    var current: TunnelNetstack? {
        lock.lock(); defer { lock.unlock() }
        return stack
    }

    func get(address: String?,
             dnsServers: [String],
             mtu: Int,
             allowInbound: Bool,
             sendIPPacket: @escaping (Data) -> Void) -> TunnelNetstack? {
        guard let address, !address.isEmpty else { return nil }
        let newKey = [address, dnsServers.joined(separator: ","),
                      String(mtu), allowInbound ? "1" : "0"]
            .joined(separator: "|")
        lock.lock()
        if let stack, key == newKey {
            lock.unlock()
            return stack
        }
        let old = stack
        let created = TunnelNetstack(
            localAddress: address, dnsServers: dnsServers, mtu: mtu,
            allowInbound: allowInbound, sendIPPacket: sendIPPacket)
        stack = created
        key = created == nil ? "" : newKey
        lock.unlock()
        old?.stop()
        return created
    }

    func stop() {
        lock.lock()
        let old = stack
        stack = nil
        key = ""
        lock.unlock()
        old?.stop()
    }
}
