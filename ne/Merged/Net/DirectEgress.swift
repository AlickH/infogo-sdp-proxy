import Foundation
import Network
import Darwin
import SystemConfiguration

/// 物理网卡。
///
/// 合并模式的 utun 一旦接管网段（配置里最常见的 198.18.0.0/16，或节点自己
/// 声明的 0.0.0.0/0），NE 进程自己发起的连接就**不能按普通路由表走**：
/// 那样包会被自己的 utun 吸回来，再进一次 `pump`，形成回环。
///
/// 因此「直连出口」和「DNS 上游」都必须显式绑定物理网卡：
/// - POSIX socket 用 `IP_BOUND_IF`（按接口索引）
/// - NWConnection 用 `NWParameters.requiredInterface`（按 NWInterface）
///
/// 接口的确定分两步：
/// 1. `SystemConfiguration` 的 `State:/Network/Global/IPv4` 给出主接口名
///    （隧道不是网络服务，主接口仍是 en0/en1 这类物理口）；
/// 2. `NWPathMonitor` 把名字映射成 `NWInterface`（Network.framework 只允许
///    从 path 里拿到这个对象）。
final class PhysicalPath: @unchecked Sendable {
    static let shared = PhysicalPath()

    private let lock = NSLock()
    private var _interface: NWInterface?
    private var _name = ""
    private var _index: UInt32 = 0
    private var started = false

    private let monitor = NWPathMonitor()
    private let monitorQueue = DispatchQueue(label: "sdp.physical-path")
    private let firstPath = DispatchSemaphore(value: 0)

    /// 直连出口用的接口对象；未就绪时为 nil。
    var interface: NWInterface? {
        lock.lock(); defer { lock.unlock() }
        return _interface
    }

    var name: String {
        lock.lock(); defer { lock.unlock() }
        return _name
    }

    /// 接口索引，供 `IP_BOUND_IF` 使用；0 表示未知。
    var index: UInt32 {
        lock.lock(); defer { lock.unlock() }
        return _index
    }

    /// 在建立隧道之前调用一次。会同步等第一份 path，确保后续拨号有接口可用。
    func start() {
        lock.lock()
        if started { lock.unlock(); return }
        started = true
        // 主接口名可以同步拿到，DNS 的 IP_BOUND_IF 只需要索引。
        let primary = Self.primaryInterfaceName()
        if let primary {
            _name = primary
            _index = if_nametoindex(primary)
        }
        lock.unlock()

        monitor.pathUpdateHandler = { [weak self] path in
            guard let self else { return }
            let chosen = path.availableInterfaces.first { iface in
                guard let primary else { return false }
                return iface.name == primary
            } ?? path.availableInterfaces.first {
                $0.type == .wiredEthernet || $0.type == .wifi || $0.type == .cellular
            }
            guard let chosen else {
                Diag.log("direct", "路径上没有物理网卡: "
                         + path.availableInterfaces.map { "\($0.name)(\($0.type))" }
                            .joined(separator: ","))
                return
            }
            self.lock.lock()
            self._interface = chosen
            self._name = chosen.name
            self._index = if_nametoindex(chosen.name)
            self.lock.unlock()
            self.firstPath.signal()
        }
        monitor.start(queue: monitorQueue)

        // 最多等 3 秒：启动阶段没有流量，等它比第一批直连包被丢弃划算。
        _ = firstPath.wait(timeout: .now() + 3)
        if let interface {
            Diag.log("direct", "物理出口 \(interface.name) index=\(index) type=\(interface.type)")
        } else {
            Diag.log("direct", "物理出口未就绪（NWPathMonitor 没有给出物理网卡）")
        }
    }

    private static func primaryInterfaceName() -> String? {
        guard let store = SCDynamicStoreCreate(nil, "sdp.physical-path" as CFString, nil, nil),
              let value = SCDynamicStoreCopyValue(store, "State:/Network/Global/IPv4" as CFString)
                        as? [String: Any],
              let name = value["PrimaryInterface"] as? String,
              !name.isEmpty else { return nil }
        // 主接口是隧道时不能拿来当直连出口；交给 NWPathMonitor 选物理口。
        let tunnelPrefixes = ["utun", "ipsec", "ppp", "tun", "tap"]
        if tunnelPrefixes.contains(where: { name.hasPrefix($0) }) { return nil }
        return name
    }

    /// 把 POSIX socket 绑到物理网卡。绑定失败说明接口索引无效，
    /// 这种时候**不能静默继续**——继续的话连接会命中隧道。
    ///
    /// 绑定选项必须按协议族选：IPv6 socket 用 `IP_BOUND_IF` 会得到
    /// `EINVAL`（实测 macOS 27），要走 `IPV6_BOUND_IF`。
    @discardableResult
    static func bind(_ fd: Int32, family: Int32 = AF_INET) -> Bool {
        let index = shared.index
        guard index != 0 else { return false }
        var ifIndex = Int32(bitPattern: index)
        let level = family == AF_INET6 ? IPPROTO_IPV6 : IPPROTO_IP
        let option = family == AF_INET6 ? IPV6_BOUND_IF : IP_BOUND_IF
        return setsockopt(fd, level, option, &ifIndex,
                          socklen_t(MemoryLayout<Int32>.size)) == 0
    }

    /// 当前物理网卡所在的局域网网段（`a.b.c.d/nn` 形式），拿不到返回空。
    ///
    /// 全接管模式需要它：隧道设成默认路由后，本机所在局域网（打印机、
    /// 文件共享、HomeKit 等）的流量也会被吸进隧道，而隧道里没有这些对端。
    /// 排除**本机实际所在的网段**而非整个私有地址空间，是因为 SDP 的
    /// 企业内网就落在 `10.240.0.0/12`、`172.30.0.0/16` 这些私有段里——
    /// 笼统排除会把企业资源一起挤出去。
    static func localSubnet() -> String? {
        let primary = shared.name
        guard !primary.isEmpty else { return nil }
        var ifaddr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddr) == 0, let first = ifaddr else { return nil }
        defer { freeifaddrs(ifaddr) }
        var ptr: UnsafeMutablePointer<ifaddrs>? = first
        while let cur = ptr {
            let ifa = cur.pointee
            if String(cString: ifa.ifa_name) == primary,
               let sa = ifa.ifa_addr, sa.pointee.sa_family == UInt8(AF_INET),
               let mask = ifa.ifa_netmask {
                var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                let hostLen = socklen_t(sa.pointee.sa_len)
                guard getnameinfo(sa, hostLen, &host, socklen_t(host.count),
                                  nil, 0, NI_NUMERICHOST) == 0 else { return nil }
                let ip = String(cString: host)
                // 掩码统一到**主机字节序**再算前缀与网段基址：
                // sin_addr 是网络序，直接数 nonzeroBitCount 结果相同，
                // 但按位与之后再拆字节必须用主机序，否则字节顺序反了。
                let maskHost = UInt32(bigEndian: mask.withMemoryRebound(
                    to: sockaddr_in.self, capacity: 1) { $0.pointee.sin_addr.s_addr })
                guard maskHost != 0 else { return nil }
                guard let addrNetOrder = IPPrefix.parseIP(ip) else { return nil }
                let addrHost = UInt32(bigEndian: addrNetOrder)
                let base = addrHost & maskHost
                // 前缀长度 = 掩码前导 1 的个数。
                let bits = maskHost.nonzeroBitCount
                let octets = [
                    (base >> 24) & 255, (base >> 16) & 255,
                    (base >> 8) & 255, base & 255,
                ].map(String.init).joined(separator: ".")
                return "\(octets)/\(bits)"
            }
            ptr = ifa.ifa_next
        }
        return nil
    }
}

/// DIRECT 出站的真正实现：在用户态终结连接，再用绑定物理网卡的 socket 拨号。
///
/// 原来 `.direct` 的处理是把包原样 `writePackets` 写回 flow，指望内核按路由
/// 表发出去。这是行不通的：写回 flow 的包是「从隧道进来的入站包」，内核
/// 不会转发它；而且只要目的地址落在 includedRoutes 里（198.18.0.0/16 或
/// 节点声明的默认路由），内核再选路时又会选回 utun。实测表现为连接超时、
/// 一个包都出不去。
///
/// 正确语义：DIRECT 是一条出口，和代理出口并列——由 hev 终结 TCP/UDP 流，
/// 再由这里直接拨号，**socket 绑定物理网卡**。这样无论隧道接管了哪些
/// 网段，直连流量都从物理口出去。
enum DirectEgress {
    /// 拨号超时（秒）。直连没有代理握手，正常几百毫秒内就绪。
    static let timeout: TimeInterval = 8

    /// 把 IPv6 字面量归一成可拨号的形式。
    ///
    /// 链路本地地址（fe80::/10）必须带 scope（%网卡），否则内核不知道从哪个
    /// 接口发。SOCKS5 的 ATYP=IPv6 只有 16 字节地址、没有 scope 字段，所以
    /// 直连出口按自己绑定的物理网卡补齐——这是 RFC 4007 要求的语义，也是
    /// 链路本地直连唯一能工作的方式。
    static func endpointHost(_ host: String, interface: String) -> String {
        guard !host.contains("%"), isLinkLocal(host) else { return host }
        return host + "%" + interface
    }

    static func isLinkLocal(_ host: String) -> Bool {
        var addr = in6_addr()
        guard host.withCString({ inet_pton(AF_INET6, $0, &addr) }) == 1 else {
            return false
        }
        return withUnsafeBytes(of: addr) { raw in
            raw.count == 16 && raw[0] == 0xfe && (raw[1] & 0xc0) == 0x80
        }
    }

    /// 回环目标：这类地址由内核 lo0 的本地路由直接接管，任何 utun 路由都抢不走。
    ///
    /// 「绑物理网卡」的唯一目的是防止直连流量被自己的 utun 吸回去；回环目标
    /// 不存在这个问题。反过来，对回环目标绑物理网卡是**错的**：socket 设
    /// `IP_BOUND_IF=en0` 后 `sendto 127.0.0.1` 直接返回 EADDRNOTAVAIL（实测
    /// macOS）；`NWConnection` 设 `requiredInterface` 连回环地址会一直等不到
    /// ready。因此直连出口对回环目标**按目标性质跳过绑定**，不是「绑失败再回退」。
    ///
    /// 覆盖：`localhost`、127.0.0.0/8、::1、::ffff:127.x（IPv4-mapped）。
    static func isLoopbackTarget(_ host: String) -> Bool {
        if host.lowercased() == "localhost" { return true }
        var v4 = in_addr()
        if host.withCString({ inet_pton(AF_INET, $0, &v4) }) == 1 {
            // s_addr 是网络序：第一个八位组在最低字节。
            return (v4.s_addr & 0xff) == 127
        }
        var v6 = in6_addr()
        guard host.withCString({ inet_pton(AF_INET6, $0, &v6) }) == 1 else {
            return false
        }
        return withUnsafeBytes(of: v6) { raw -> Bool in
            let bytes = Array(raw)
            guard bytes.count == 16 else { return false }
            if bytes[0..<15].allSatisfy({ $0 == 0 }) && bytes[15] == 1 { return true } // ::1
            return bytes[0..<10].allSatisfy({ $0 == 0 })
                && bytes[10] == 0xff && bytes[11] == 0xff && bytes[12] == 127
        }
    }

    static func dial(host: String, port: UInt16, queue: DispatchQueue,
                     net: NetOptions = NetOptions(),
                     completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        guard let nwPort = NWEndpoint.Port(rawValue: port) else {
            completion(.failure(DialerError.transport("端口非法 \(host):\(port)")))
            return
        }
        // ip-version：dual 原样使用（DIRECT 目标通常是 dispatcher 已经反查好的
        // 真实 IP，行为不变）；配了单一族/prefer 时在这里解析并校验地址族。
        let resolvedHost: String
        switch net.dialAddress(for: host) {
        case .failure(let error):
            completion(.failure(error))
            return
        case .success(let address):
            resolvedHost = address
        }
        let tcp = NWProtocolTCP.Options()
        tcp.noDelay = true
        let params = NWParameters(tls: nil, tcp: tcp)
        let target: String
        if isLoopbackTarget(resolvedHost) {
            // 回环目标走 lo0：不能/不需要绑物理网卡，原因见 isLoopbackTarget。
            target = resolvedHost
        } else if !net.interfaceName.isEmpty {
            // 节点显式指定 interface-name：绑这条网卡（不再用自动探测的物理口）。
            // 绑不上就明确失败，不静默回退到默认路由。
            if let error = net.applyInterface(to: params, destination: resolvedHost) {
                completion(.failure(DialerError.badConfig(error)))
                return
            }
            target = endpointHost(resolvedHost, interface: net.interfaceName)
        } else {
            guard let interface = PhysicalPath.shared.interface else {
                completion(.failure(DialerError.transport(
                    "直连出口不可用（物理网卡未就绪）\(host):\(port)")))
                return
            }
            params.requiredInterface = interface
            target = endpointHost(resolvedHost, interface: interface.name)
        }
        let conn = NWConnection(host: NWEndpoint.Host(target), port: nwPort, using: params)

        let settled = OnceFlag()
        // 回调可能在任意线程，completion 只允许一次；conn 由 NWConnectionStream 持有。
        conn.stateUpdateHandler = { state in
            switch state {
            case .ready:
                if settled.fire() {
                    completion(.success(NWConnectionStream(conn)))
                }
            case .failed(let error):
                if settled.fire() {
                    completion(.failure(error))
                }
            case .cancelled:
                if settled.fire() {
                    completion(.failure(DialerError.transport("直连被取消 \(host):\(port)")))
                }
            default:
                break
            }
        }
        conn.start(queue: queue)
        queue.asyncAfter(deadline: .now() + timeout) {
            if settled.fire() {
                conn.cancel()
                completion(.failure(DialerError.transport("直连 \(host):\(port) 超时")))
            }
        }
    }
}

/// DIRECT 的 UDP 出口（Endpoint-Independent，未 connect 的绑网卡 socket）。
///
/// 先绑物理网卡再 bind 到本地任意端口，发送用 `sendto`、接收用 `recvfrom` 并返回对端地址，
/// 既支持 Full Cone（Endpoint-Independent NAT），也支持通过 `DispatchSourceRead` 推送收包。
final class DirectUDPTransport: UDPFlowTransport, @unchecked Sendable {
    private static let recvBufCapacity = 65535
    private let fd: Int32
    private let family: Int32
    private let isLoopback: Bool
    private let recvBuf: UnsafeMutablePointer<UInt8>
    private let lock = NSLock()
    private var closed = false
    private var readSource: DispatchSourceRead?

    var isEndpointIndependent: Bool { true }

    init?(host: String, port: UInt16) {
        var addr6 = sockaddr_in6()
        let v6 = host.withCString { inet_pton(AF_INET6, $0, &addr6.sin6_addr) } == 1
        let family: Int32 = v6 ? AF_INET6 : AF_INET
        let loopback = DirectEgress.isLoopbackTarget(host)
        let fd = socket(family, SOCK_DGRAM, 0)
        guard fd >= 0 else { return nil }
        // 回环目标走 lo0：绑物理网卡会让 sendto 回环地址失败，原因见
        // DirectEgress.isLoopbackTarget。非回环目标保持「绑定失败即拒绝」。
        if !loopback {
            guard PhysicalPath.bind(fd, family: family) else {
                Diag.log("direct", "UDP 出口绑定物理网卡失败 errno=\(errno)")
                Darwin.close(fd)
                return nil
            }
        }
        // bind 到本地任意端口（未 connect），支持同一本地端口向多个对端 sendto / 从任意对端 recvfrom。
        let rc: Int32
        if v6 {
            var local6 = sockaddr_in6()
            local6.sin6_family = sa_family_t(AF_INET6)
            local6.sin6_addr = in6addr_any
            local6.sin6_port = 0
            rc = withUnsafePointer(to: &local6) { p in
                p.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in6>.size))
                }
            }
        } else {
            var local4 = sockaddr_in()
            local4.sin_family = sa_family_t(AF_INET)
            local4.sin_addr.s_addr = INADDR_ANY
            local4.sin_port = 0
            rc = withUnsafePointer(to: &local4) { p in
                p.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
        }
        guard rc == 0 else {
            Darwin.close(fd)
            return nil
        }
        // 调大内核 UDP 收发缓冲（尽力而为），吸收突发 QUIC/流媒体包，避免默认小缓冲丢包。
        var sockBuf: Int32 = 2 * 1024 * 1024
        _ = setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &sockBuf,
                       socklen_t(MemoryLayout<Int32>.size))
        _ = setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sockBuf,
                       socklen_t(MemoryLayout<Int32>.size))
        // 阻塞模式兜底超时，防止极端情况下阻塞线程永久卡死。
        var tv = timeval(tv_sec: 60, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv,
                   socklen_t(MemoryLayout<timeval>.size))
        self.fd = fd
        self.family = family
        self.isLoopback = loopback
        self.recvBuf = UnsafeMutablePointer<UInt8>.allocate(capacity: Self.recvBufCapacity)
    }

    deinit {
        recvBuf.deallocate()
    }

    func send(_ payload: Data, host: String, port: UInt16) -> Error? {
        guard !isClosed else { return nil }
        let sent: Int
        if family == AF_INET6 {
            var addr6 = sockaddr_in6()
            addr6.sin6_family = sa_family_t(AF_INET6)
            addr6.sin6_port = port.bigEndian
            guard host.withCString({ inet_pton(AF_INET6, $0, &addr6.sin6_addr) }) == 1 else {
                return DialerError.badConfig("direct UDP 非法 IPv6 目标 \(host)")
            }
            if DirectEgress.isLinkLocal(host) {
                addr6.sin6_scope_id = PhysicalPath.shared.index
            }
            sent = payload.withUnsafeBytes { buf in
                withUnsafePointer(to: &addr6) { p in
                    p.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                        Darwin.sendto(fd, buf.baseAddress, buf.count, 0, sa,
                                      socklen_t(MemoryLayout<sockaddr_in6>.size))
                    }
                }
            }
        } else {
            var addr4 = sockaddr_in()
            addr4.sin_family = sa_family_t(AF_INET)
            addr4.sin_port = port.bigEndian
            guard inet_pton(AF_INET, host, &addr4.sin_addr) == 1 else {
                return DialerError.badConfig("direct UDP 非法 IPv4 目标 \(host)")
            }
            sent = payload.withUnsafeBytes { buf in
                withUnsafePointer(to: &addr4) { p in
                    p.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                        Darwin.sendto(fd, buf.baseAddress, buf.count, 0, sa,
                                      socklen_t(MemoryLayout<sockaddr_in>.size))
                    }
                }
            }
        }
        guard sent == payload.count else {
            return POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
        }
        return nil
    }

    private func formatAddress(_ storage: sockaddr_storage) -> String {
        var s = storage
        if Int32(s.ss_family) == AF_INET {
            return withUnsafePointer(to: &s) { ptr in
                ptr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { in4 in
                    var a = in4.pointee.sin_addr
                    var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
                    inet_ntop(AF_INET, &a, &buf, socklen_t(INET_ADDRSTRLEN))
                    let port = UInt16(bigEndian: in4.pointee.sin_port)
                    return "\(String(cString: buf)):\(port)"
                }
            }
        } else if Int32(s.ss_family) == AF_INET6 {
            return withUnsafePointer(to: &s) { ptr in
                ptr.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { in6 in
                    var a = in6.pointee.sin6_addr
                    var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
                    inet_ntop(AF_INET6, &a, &buf, socklen_t(INET6_ADDRSTRLEN))
                    let port = UInt16(bigEndian: in6.pointee.sin6_port)
                    return "[\(String(cString: buf))]:\(port)"
                }
            }
        }
        return ""
    }

    /// 阻塞读一次；超时/失败返回 nil，`UDPFlow` 据此结束会话。
    func receive() -> (payload: Data, address: String)? {
        var from = sockaddr_storage()
        var fromLen = socklen_t(MemoryLayout<sockaddr_storage>.size)
        let n = withUnsafeMutablePointer(to: &from) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                recvfrom(fd, recvBuf, Self.recvBufCapacity, 0, sa, &fromLen)
            }
        }
        guard n > 0 else { return nil }
        return (Data(bytes: recvBuf, count: n), formatAddress(from))
    }

    func startReceiving(
        on queue: DispatchQueue,
        handler: @escaping @Sendable ((payload: Data, address: String)?) -> Void
    ) -> Bool {
        lock.lock()
        guard !closed, readSource == nil else {
            lock.unlock()
            return false
        }
        let flags = fcntl(fd, F_GETFL, 0)
        if flags >= 0 { _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK) }
        let source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue)
        let fdValue = fd
        source.setEventHandler { [weak self] in
            guard let self, !self.isClosed else { return }
            while !self.isClosed {
                var from = sockaddr_storage()
                var fromLen = socklen_t(MemoryLayout<sockaddr_storage>.size)
                let n = withUnsafeMutablePointer(to: &from) { ptr in
                    ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                        recvfrom(fdValue, self.recvBuf, Self.recvBufCapacity, MSG_DONTWAIT, sa, &fromLen)
                    }
                }
                if n > 0 {
                    let pkt = Data(bytes: self.recvBuf, count: n)
                    let addr = self.formatAddress(from)
                    handler((pkt, addr))
                } else if errno == EINTR {
                    continue
                } else if errno == EAGAIN || errno == EWOULDBLOCK {
                    break
                } else {
                    self.close()
                    handler(nil)
                    break
                }
            }
        }
        source.setCancelHandler {
            Darwin.close(fdValue)
        }
        readSource = source
        lock.unlock()
        source.resume()
        return true
    }

    func close() {
        lock.lock()
        if closed { lock.unlock(); return }
        closed = true
        let source = readSource
        readSource = nil
        lock.unlock()
        if let source {
            source.cancel()
        } else {
            Darwin.close(fd)
        }
    }

    private var isClosed: Bool {
        lock.lock(); defer { lock.unlock() }
        return closed
    }
}
