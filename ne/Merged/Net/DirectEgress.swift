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
    private let monitorQueue = DispatchQueue(label: "com.alick.flame.physical-path")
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
        // 隧道启动阶段的一次性入口：拉起进程 FD 与分协议链路周期采样。
        Diag.startResourceMonitor()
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
        guard let store = SCDynamicStoreCreate(nil, "com.alick.flame.physical-path" as CFString, nil, nil),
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

    /// 返回所有活跃物理网卡的 IPv4 局域网网段 CIDR（包含主网卡与次级网卡），用于旁路由回程防环路。
    static func allLocalSubnets() -> [String] {
        let ignoredPrefixes = ["lo", "utun", "awdl", "llw", "anpi", "ap", "gif", "stf", "iptap", "pktap", "feth", "vmenet", "bridge"]
        var ifaddr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddr) == 0, let first = ifaddr else { return [] }
        defer { freeifaddrs(ifaddr) }
        var seen = Set<String>()
        var ptr: UnsafeMutablePointer<ifaddrs>? = first
        while let cur = ptr {
            let ifa = cur.pointee
            let name = String(cString: ifa.ifa_name)
            let flags = Int32(ifa.ifa_flags)
            let isPhysical = !ignoredPrefixes.contains(where: { name.hasPrefix($0) })
                && (flags & (IFF_UP | IFF_RUNNING)) == (IFF_UP | IFF_RUNNING)
                && (flags & (IFF_LOOPBACK | IFF_POINTOPOINT)) == 0
            if isPhysical,
               let sa = ifa.ifa_addr, sa.pointee.sa_family == UInt8(AF_INET),
               let mask = ifa.ifa_netmask {
                var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                let hostLen = socklen_t(sa.pointee.sa_len)
                if getnameinfo(sa, hostLen, &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST) == 0 {
                    let ip = String(cString: host)
                    if !ip.hasPrefix("169.254."),
                       let addrNetOrder = IPPrefix.parseIP(ip) {
                        let maskHost = UInt32(bigEndian: mask.withMemoryRebound(
                            to: sockaddr_in.self, capacity: 1) { $0.pointee.sin_addr.s_addr })
                        if maskHost != 0 {
                            let base = UInt32(bigEndian: addrNetOrder) & maskHost
                            let bits = maskHost.nonzeroBitCount
                            let octets = [
                                (base >> 24) & 255, (base >> 16) & 255,
                                (base >> 8) & 255, base & 255,
                            ].map(String.init).joined(separator: ".")
                            seen.insert("\(octets)/\(bits)")
                        }
                    }
                }
            }
            ptr = ifa.ifa_next
        }
        return seen.sorted()
    }
}

/// DIRECT 出站的真正实现：在用户态终结连接，再用绑定物理网卡的 POSIX socket 拨号。
///
/// 为什么用 POSIX `IP_BOUND_IF` / `IPV6_BOUND_IF` 而不是 `NWConnection.requiredInterface`：
/// 在 TUN 模式（`0.0.0.0/1` + `128.0.0.0/1` 接管全量 IPv4）下，`NWConnection`
/// 即使设了 `params.requiredInterface = en0`，Network.framework 仍会按内核路由表
/// 判定目标地址归属 `utun`，从而永久卡在 `.waiting` 直到 8 秒超时——表现为全量直连不通。
/// 而 BSD socket 层的 `IP_BOUND_IF` / `IPV6_BOUND_IF` 直接强制从物理网卡发包，
/// 与 `DirectUDPTransport` / `DnsProxy.ask` 机制一致，完全绕过 `utun` 路由表。
enum DirectEgress {
    /// 拨号超时（秒）。直连没有代理握手，正常几百毫秒内就绪。
    static let timeout: TimeInterval = 8

    private static let resolverLock = NSLock()
    nonisolated(unsafe) private static var _dnsResolver: (@Sendable (String) -> String?)?
    nonisolated(unsafe) private static var _keepAliveInterval: Int = 0
    nonisolated(unsafe) private static var _tcpConcurrent: Bool = false
    nonisolated(unsafe) private static var _defaultInterfaceName: String = ""

    static func setKeepAliveInterval(_ seconds: Int) {
        resolverLock.lock()
        _keepAliveInterval = max(0, seconds)
        resolverLock.unlock()
    }

    static func setTCPConcurrent(_ enabled: Bool) {
        resolverLock.lock()
        _tcpConcurrent = enabled
        resolverLock.unlock()
    }

    static func setDefaultInterfaceName(_ name: String) {
        resolverLock.lock()
        _defaultInterfaceName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        resolverLock.unlock()
    }

    private static var keepAliveInterval: Int {
        resolverLock.lock(); defer { resolverLock.unlock() }
        return _keepAliveInterval
    }

    private static var tcpConcurrent: Bool {
        resolverLock.lock(); defer { resolverLock.unlock() }
        return _tcpConcurrent
    }

    private static var defaultInterfaceName: String {
        resolverLock.lock(); defer { resolverLock.unlock() }
        return _defaultInterfaceName
    }

    /// 注入直连 DNS 解析器（供本地 HTTP/SOCKS5 代理传入域名时解析出真实 IPv4）。
    static func setDNSResolver(_ resolver: (@Sendable (String) -> String?)?) {
        resolverLock.lock()
        _dnsResolver = resolver
        resolverLock.unlock()
    }

    private static func resolveDomainAll(_ host: String, limit: Int = 4) -> [(ip: String, family: Int32)] {
        var out: [(ip: String, family: Int32)] = []
        var seen = Set<String>()
        resolverLock.lock()
        let fn = _dnsResolver
        resolverLock.unlock()
        if let ip = fn?(host), !ip.isEmpty, let fam = addressFamily(of: ip), seen.insert(ip).inserted {
            out.append((ip, fam))
        }
        var hints = addrinfo()
        hints.ai_family = AF_UNSPEC
        hints.ai_socktype = SOCK_STREAM
        var res: UnsafeMutablePointer<addrinfo>?
        if getaddrinfo(host, nil, &hints, &res) == 0, let first = res {
            defer { freeaddrinfo(first) }
            var cur: UnsafeMutablePointer<addrinfo>? = first
            while let info = cur, out.count < limit {
                if info.pointee.ai_family == AF_INET, let sa = info.pointee.ai_addr {
                    var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
                    var addr = sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee.sin_addr }
                    if inet_ntop(AF_INET, &addr, &buf, socklen_t(INET_ADDRSTRLEN)) != nil {
                        let ip = String(cString: buf)
                        if !ip.hasPrefix(FakeIPPool.networkPrefix), seen.insert(ip).inserted {
                            out.append((ip, AF_INET))
                        }
                    }
                } else if info.pointee.ai_family == AF_INET6, let sa = info.pointee.ai_addr {
                    var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
                    var addr = sa.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { $0.pointee.sin6_addr }
                    if inet_ntop(AF_INET6, &addr, &buf, socklen_t(INET6_ADDRSTRLEN)) != nil {
                        let ip = String(cString: buf)
                        if !FakeIPPool.isFakeIPv6String(ip), seen.insert(ip).inserted {
                            out.append((ip, AF_INET6))
                        }
                    }
                }
                cur = info.pointee.ai_next
            }
        }
        return out
    }

    private static func dialPOSIXConcurrent(
        targets: [(ip: String, family: Int32)],
        port: UInt16,
        displayHost: String,
        queue: DispatchQueue,
        net: NetOptions,
        completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void
    ) {
        final class RaceState: @unchecked Sendable {
            let lock = NSLock()
            var settled = false
            var remaining: Int
            var lastError: Error = DialerError.transport("直连并发建连失败")
            init(total: Int) { self.remaining = total }
        }
        let state = RaceState(total: targets.count)
        for target in targets {
            dialPOSIX(ip: target.ip, family: target.family, port: port,
                      displayHost: displayHost, queue: queue, net: net) { result in
                switch result {
                case .success(let stream):
                    state.lock.lock()
                    let won = !state.settled
                    if won { state.settled = true }
                    state.lock.unlock()
                    if won {
                        completion(.success(stream))
                    } else {
                        stream.cancel()
                    }
                case .failure(let err):
                    state.lock.lock()
                    state.lastError = err
                    state.remaining -= 1
                    let allFailed = !state.settled && state.remaining <= 0
                    if allFailed { state.settled = true }
                    let finalErr = state.lastError
                    state.lock.unlock()
                    if allFailed {
                        completion(.failure(finalErr))
                    }
                }
            }
        }
    }

    private static func resolveDomain(_ host: String) -> String? {
        resolverLock.lock()
        let fn = _dnsResolver
        resolverLock.unlock()
        if let ip = fn?(host), !ip.isEmpty {
            return ip
        }
        // 回退系统解析（仅用于回环/本机 hosts 或无 DnsProxy 时）
        var hints = addrinfo()
        hints.ai_family = AF_UNSPEC
        hints.ai_socktype = SOCK_STREAM
        var res: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, nil, &hints, &res) == 0, let first = res else { return nil }
        defer { freeaddrinfo(first) }
        var cur: UnsafeMutablePointer<addrinfo>? = first
        while let info = cur {
            if info.pointee.ai_family == AF_INET, let sa = info.pointee.ai_addr {
                var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
                var addr = sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee.sin_addr }
                if inet_ntop(AF_INET, &addr, &buf, socklen_t(INET_ADDRSTRLEN)) != nil {
                    let ip = String(cString: buf)
                    if !ip.hasPrefix(FakeIPPool.networkPrefix) { return ip }
                }
            } else if info.pointee.ai_family == AF_INET6, let sa = info.pointee.ai_addr {
                var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
                var addr = sa.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { $0.pointee.sin6_addr }
                if inet_ntop(AF_INET6, &addr, &buf, socklen_t(INET6_ADDRSTRLEN)) != nil {
                    let ip = String(cString: buf)
                    if !FakeIPPool.isFakeIPv6String(ip) { return ip }
                }
            }
            cur = info.pointee.ai_next
        }
        return nil
    }

    /// 把 IPv6 字面量归一成可拨号的形式。
    static func endpointHost(_ host: String, interface: String) -> String {
        guard !host.contains("%"), isLinkLocal(host) else { return host }
        return host + "%" + interface
    }

    static func isLinkLocal(_ host: String) -> Bool {
        let bare = host.split(separator: "%", maxSplits: 1).first.map(String.init) ?? host
        var addr = in6_addr()
        guard bare.withCString({ inet_pton(AF_INET6, $0, &addr) }) == 1 else {
            return false
        }
        return withUnsafeBytes(of: addr) { raw in
            raw.count == 16 && raw[0] == 0xfe && (raw[1] & 0xc0) == 0x80
        }
    }

    /// 回环目标：这类地址由内核 lo0 的本地路由直接接管，任何 utun 路由都抢不走。
    /// 覆盖：`localhost`、127.0.0.0/8、::1、::ffff:127.x（IPv4-mapped）。
    static func isLoopbackTarget(_ host: String) -> Bool {
        if host.lowercased() == "localhost" { return true }
        var v4 = in_addr()
        if host.withCString({ inet_pton(AF_INET, $0, &v4) }) == 1 {
            return (v4.s_addr & 0xff) == 127
        }
        let bare = host.split(separator: "%", maxSplits: 1).first.map(String.init) ?? host
        var v6 = in6_addr()
        guard bare.withCString({ inet_pton(AF_INET6, $0, &v6) }) == 1 else {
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

    private static func addressFamily(of host: String) -> Int32? {
        var v4 = in_addr()
        if host.withCString({ inet_pton(AF_INET, $0, &v4) }) == 1 { return AF_INET }
        let bare = host.split(separator: "%", maxSplits: 1).first.map(String.init) ?? host
        var v6 = in6_addr()
        if bare.withCString({ inet_pton(AF_INET6, $0, &v6) }) == 1 { return AF_INET6 }
        return nil
    }

    static func dial(host: String, port: UInt16, queue: DispatchQueue,
                     net: NetOptions = NetOptions(),
                     completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        guard port > 0 else {
            completion(.failure(DialerError.transport("端口非法 \(host):\(port)")))
            return
        }
        let resolvedHost: String
        switch net.dialAddress(for: host) {
        case .failure(let error):
            completion(.failure(error))
            return
        case .success(let address):
            resolvedHost = address
        }

        if let family = addressFamily(of: resolvedHost) {
            dialPOSIX(ip: resolvedHost, family: family, port: port,
                      displayHost: host, queue: queue, net: net, completion: completion)
            return
        }
        if resolvedHost.lowercased() == "localhost" {
            dialPOSIX(ip: "127.0.0.1", family: AF_INET, port: port,
                      displayHost: host, queue: queue, net: net, completion: completion)
            return
        }
        // 域名（通常来自本地 HTTP/SOCKS5 代理的 DIRECT 请求）：先在后台用直连 DNS 解析为真实 IP
        DispatchQueue.global(qos: .userInitiated).async {
            if tcpConcurrent {
                let targets = resolveDomainAll(resolvedHost)
                if targets.count > 1 {
                    dialPOSIXConcurrent(targets: targets, port: port,
                                        displayHost: host, queue: queue, net: net, completion: completion)
                    return
                } else if let first = targets.first {
                    dialPOSIX(ip: first.ip, family: first.family, port: port,
                              displayHost: host, queue: queue, net: net, completion: completion)
                    return
                }
            }
            guard let ip = resolveDomain(resolvedHost),
                  let family = addressFamily(of: ip) else {
                queue.async {
                    completion(.failure(DialerError.transport("直连解析失败 \(host):\(port)")))
                }
                return
            }
            dialPOSIX(ip: ip, family: family, port: port,
                      displayHost: host, queue: queue, net: net, completion: completion)
        }
    }

    private static func dialPOSIX(ip: String, family: Int32, port: UInt16,
                                  displayHost: String, queue: DispatchQueue,
                                  net: NetOptions,
                                  completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        let fd = socket(family, SOCK_STREAM, 0)
        guard fd >= 0 else {
            completion(.failure(DialerError.transport("直连创建 socket 失败 \(displayHost):\(port) errno=\(errno)")))
            return
        }
        var one: Int32 = 1
        _ = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
        _ = setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, socklen_t(MemoryLayout<Int32>.size))
        let ka = keepAliveInterval
        if ka > 0 {
            var kaOn: Int32 = 1
            var kaSec = Int32(ka)
            _ = setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &kaOn, socklen_t(MemoryLayout<Int32>.size))
            _ = setsockopt(fd, IPPROTO_TCP, TCP_KEEPALIVE, &kaSec, socklen_t(MemoryLayout<Int32>.size))
            _ = setsockopt(fd, IPPROTO_TCP, TCP_KEEPINTVL, &kaSec, socklen_t(MemoryLayout<Int32>.size))
        }

        let loopback = isLoopbackTarget(ip)
        var boundIfIndex: UInt32 = 0
        let effectiveIface = !net.interfaceName.isEmpty ? net.interfaceName : defaultInterfaceName
        if !loopback {
            if !effectiveIface.isEmpty {
                let idx = if_nametoindex(effectiveIface)
                guard idx != 0 else {
                    Darwin.close(fd)
                    completion(.failure(DialerError.badConfig("指定直连网卡不存在：\(effectiveIface)")))
                    return
                }
                var ifIdx = Int32(bitPattern: idx)
                let level = family == AF_INET6 ? IPPROTO_IPV6 : IPPROTO_IP
                let option = family == AF_INET6 ? IPV6_BOUND_IF : IP_BOUND_IF
                guard setsockopt(fd, level, option, &ifIdx, socklen_t(MemoryLayout<Int32>.size)) == 0 else {
                    let err = errno
                    Darwin.close(fd)
                    completion(.failure(DialerError.transport("绑定网卡 \(effectiveIface) 失败 errno=\(err)")))
                    return
                }
                boundIfIndex = idx
            } else {
                guard PhysicalPath.bind(fd, family: family) else {
                    let err = errno
                    Darwin.close(fd)
                    completion(.failure(DialerError.transport(
                        "直连出口不可用（绑定物理网卡失败 errno=\(err)）\(displayHost):\(port)")))
                    return
                }
                boundIfIndex = PhysicalPath.shared.index
            }
        }

        let flags = fcntl(fd, F_GETFL, 0)
        if flags >= 0 { _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK) }

        let rc: Int32
        if family == AF_INET {
            var addr = sockaddr_in()
            addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            addr.sin_family = sa_family_t(AF_INET)
            addr.sin_port = port.bigEndian
            guard inet_pton(AF_INET, ip, &addr.sin_addr) == 1 else {
                Darwin.close(fd)
                completion(.failure(DialerError.transport("直连非法 IPv4 \(ip)")))
                return
            }
            rc = withUnsafePointer(to: &addr) { p in
                p.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
        } else {
            let bare = ip.split(separator: "%", maxSplits: 1).first.map(String.init) ?? ip
            var addr6 = sockaddr_in6()
            addr6.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
            addr6.sin6_family = sa_family_t(AF_INET6)
            addr6.sin6_port = port.bigEndian
            guard bare.withCString({ inet_pton(AF_INET6, $0, &addr6.sin6_addr) }) == 1 else {
                Darwin.close(fd)
                completion(.failure(DialerError.transport("直连非法 IPv6 \(ip)")))
                return
            }
            if isLinkLocal(bare) {
                addr6.sin6_scope_id = boundIfIndex
            }
            rc = withUnsafePointer(to: &addr6) { p in
                p.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in6>.size))
                }
            }
        }

        if rc == 0 {
            let stream = DirectTCPStream(fd: fd, queue: queue)
            completion(.success(stream))
            return
        }
        let connectErr = errno
        guard connectErr == EINPROGRESS else {
            Darwin.close(fd)
            completion(.failure(DialerError.transport(
                "直连 \(displayHost):\(port) 失败（\(String(cString: strerror(connectErr)))）")))
            return
        }

        let settled = OnceFlag()
        let writeSource = DispatchSource.makeWriteSource(fileDescriptor: fd, queue: queue)
        let timer = DispatchSource.makeTimerSource(queue: queue)
        final class FDOwner: @unchecked Sendable {
            var closeOnCancel = true
        }
        let owner = FDOwner()

        writeSource.setCancelHandler {
            if owner.closeOnCancel {
                Darwin.close(fd)
            }
        }
        writeSource.setEventHandler {
            guard settled.fire() else { return }
            timer.cancel()
            var soErr: Int32 = 0
            var len = socklen_t(MemoryLayout<Int32>.size)
            let grc = getsockopt(fd, SOL_SOCKET, SO_ERROR, &soErr, &len)
            if grc == 0 && soErr == 0 {
                owner.closeOnCancel = false
                writeSource.cancel()
                let stream = DirectTCPStream(fd: fd, queue: queue)
                completion(.success(stream))
            } else {
                let code = grc == 0 ? soErr : errno
                writeSource.cancel()
                completion(.failure(DialerError.transport(
                    "直连 \(displayHost):\(port) 失败（\(String(cString: strerror(code)))）")))
            }
        }
        timer.schedule(deadline: .now() + timeout)
        timer.setEventHandler {
            guard settled.fire() else { return }
            writeSource.cancel()
            completion(.failure(DialerError.transport("直连 \(displayHost):\(port) 超时")))
        }
        writeSource.resume()
        timer.resume()
    }
}

/// 由 `DispatchSource` cancel handler 强持有的 FD 关闭盒，
/// 确保即使 `DirectTCPStream` 已进入 `deinit`，最后一个 source 取消后仍会关闭 `fd`；
/// 当不存在活跃 source 时经 `queue.async` 串行关闭，避免与 `queue` 上正在执行的 `recv`/`send`/`shutdown` 竞态。
private final class DirectFDCloseBox: @unchecked Sendable {
    private let lock = NSLock()
    let fd: Int32
    private var openSources = 0
    private var closing = false
    private var fdClosed = false

    init(fd: Int32) {
        self.fd = fd
    }

    func addSource() {
        lock.lock()
        openSources += 1
        lock.unlock()
    }

    func sourceCancelled() {
        lock.lock()
        openSources = max(0, openSources - 1)
        let shouldClose = closing && openSources == 0 && !fdClosed
        if shouldClose { fdClosed = true }
        lock.unlock()
        if shouldClose {
            Darwin.close(fd)
        }
    }

    func markClosing(on queue: DispatchQueue) {
        lock.lock()
        closing = true
        let shouldCloseNow = (openSources == 0 && !fdClosed)
        if shouldCloseNow { fdClosed = true }
        lock.unlock()
        if shouldCloseNow {
            let fdToClose = fd
            queue.async { Darwin.close(fdToClose) }
        }
    }
}

/// 基于非阻塞 POSIX TCP socket 的 `ProxyStream`（用于 `DirectEgress` 绑定物理网卡直连）。
final class DirectTCPStream: ProxyStream, @unchecked Sendable {
    private let fd: Int32
    private let closeBox: DirectFDCloseBox
    private let queue: DispatchQueue
    private let callbacks: CallbackDispatcher
    private let lock = NSLock()

    private var closed = false

    private var readSource: DispatchSourceRead?
    private var readResumed = false
    private var pendingReceive: (maxLen: Int, completion: (Data?, Bool, Error?) -> Void)?
    /// 读缓冲首次读时分配、之后每流复用 64 KiB：避免每块分配/清零，也避免
    /// 一条从未读过数据的 DIRECT 连接常驻 64 KiB。只在 `queue` 的 `tryRead` 访问。
    private var readBuf: [UInt8] = []
    private static let readBufCapacity = 64 * 1024

    private struct PendingSend {
        let data: Data
        var offset: Int
        let completion: (Error?) -> Void
    }
    private var writeSource: DispatchSourceWrite?
    private var writeResumed = false
    private var pendingSends: [PendingSend] = []
    private var sendFinished = false
    private var shutdownIssued = false

    var onFailure: ((Error) -> Void)?

    init(fd: Int32, queue: DispatchQueue) {
        self.fd = fd
        self.closeBox = DirectFDCloseBox(fd: fd)
        self.queue = queue
        self.callbacks = CallbackDispatcher(queue: queue)
    }

    deinit {
        cancel()
    }

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        guard !data.isEmpty else { completion(nil); return }
        lock.lock()
        if closed || sendFinished {
            lock.unlock()
            completion(DialerError.transport("直连流已关闭"))
            return
        }
        pendingSends.append(PendingSend(data: data, offset: 0, completion: completion))
        let needKick = (pendingSends.count == 1)
        lock.unlock()
        if needKick {
            queue.async { [weak self] in self?.drainWrites() }
        }
    }

    func receive(maximumLength: Int, completion: @escaping (Data?, Bool, Error?) -> Void) {
        let maxLen = max(1, maximumLength)
        callbacks.run { [weak self] in
            guard let self else {
                completion(nil, true, nil)
                return
            }
            self.lock.lock()
            if self.closed {
                self.lock.unlock()
                completion(nil, true, nil)
                return
            }
            self.pendingReceive = (maxLen, completion)
            self.lock.unlock()
            self.tryRead()
        }
    }

    func finishSend() {
        queue.async { [weak self] in
            guard let self else { return }
            self.lock.lock()
            guard !self.closed && !self.sendFinished else {
                self.lock.unlock()
                return
            }
            self.sendFinished = true
            let canShutdownNow = self.pendingSends.isEmpty && !self.shutdownIssued
            if canShutdownNow { self.shutdownIssued = true }
            self.lock.unlock()
            if canShutdownNow {
                _ = Darwin.shutdown(self.fd, SHUT_WR)
            }
        }
    }

    func cancel() {
        lock.lock()
        if closed {
            lock.unlock()
            return
        }
        closed = true
        let rx = pendingReceive
        pendingReceive = nil
        let txs = pendingSends
        pendingSends.removeAll()
        let rs = readSource
        let rsResumed = readResumed
        readSource = nil
        readResumed = false
        let ws = writeSource
        let wsResumed = writeResumed
        writeSource = nil
        writeResumed = false
        lock.unlock()

        let err = DialerError.transport("直连已取消")
        rx?.completion(nil, true, nil)
        for tx in txs { tx.completion(err) }

        closeBox.markClosing(on: queue)
        if let rs {
            if !rsResumed { rs.resume() }
            rs.cancel()
        }
        if let ws {
            if !wsResumed { ws.resume() }
            ws.cancel()
        }
    }

    private func ensureReadSourceLocked() -> DispatchSourceRead {
        if let rs = readSource { return rs }
        let rs = DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue)
        let box = closeBox
        box.addSource()
        rs.setEventHandler { [weak self] in self?.tryRead() }
        rs.setCancelHandler { box.sourceCancelled() }
        readSource = rs
        readResumed = false
        return rs
    }

    private func ensureWriteSourceLocked() -> DispatchSourceWrite {
        if let ws = writeSource { return ws }
        let ws = DispatchSource.makeWriteSource(fileDescriptor: fd, queue: queue)
        let box = closeBox
        box.addSource()
        ws.setEventHandler { [weak self] in self?.drainWrites() }
        ws.setCancelHandler { box.sourceCancelled() }
        writeSource = ws
        writeResumed = false
        return ws
    }

    private func tryRead() {
        lock.lock()
        if closed {
            lock.unlock()
            return
        }
        guard let req = pendingReceive else {
            if let rs = readSource, readResumed {
                rs.suspend()
                readResumed = false
            }
            lock.unlock()
            return
        }
        let maxLen = req.maxLen
        lock.unlock()

        let capacity = min(maxLen, Self.readBufCapacity)
        if readBuf.count < capacity {
            readBuf = [UInt8](repeating: 0, count: Self.readBufCapacity)
        }
        let n = readBuf.withUnsafeMutableBytes { raw in
            Darwin.recv(fd, raw.baseAddress, capacity, MSG_DONTWAIT)
        }
        if n > 0 {
            let chunk = Data(readBuf[0..<n])
            lock.lock()
            let done = pendingReceive
            pendingReceive = nil
            if let rs = readSource, readResumed {
                rs.suspend()
                readResumed = false
            }
            lock.unlock()
            done?.completion(chunk, false, nil)
            return
        }
        if n == 0 {
            lock.lock()
            let done = pendingReceive
            pendingReceive = nil
            if let rs = readSource, readResumed {
                rs.suspend()
                readResumed = false
            }
            lock.unlock()
            done?.completion(nil, true, nil)
            return
        }
        let err = errno
        if err == EINTR {
            tryRead()
            return
        }
        if err == EAGAIN || err == EWOULDBLOCK {
            lock.lock()
            if !closed && pendingReceive != nil {
                let rs = ensureReadSourceLocked()
                if !readResumed {
                    rs.resume()
                    readResumed = true
                }
            }
            lock.unlock()
            return
        }
        let failure = DialerError.transport("直连读取失败（\(String(cString: strerror(err)))）")
        lock.lock()
        let done = pendingReceive
        pendingReceive = nil
        let failCb = onFailure
        onFailure = nil
        lock.unlock()
        cancel()
        done?.completion(nil, true, failure)
        failCb?(failure)
    }

    private func drainWrites() {
        while true {
            lock.lock()
            if closed {
                lock.unlock()
                return
            }
            guard !pendingSends.isEmpty else {
                if let ws = writeSource, writeResumed {
                    ws.suspend()
                    writeResumed = false
                }
                let doShutdown = sendFinished && !shutdownIssued
                if doShutdown { shutdownIssued = true }
                lock.unlock()
                if doShutdown { _ = Darwin.shutdown(fd, SHUT_WR) }
                return
            }
            let current = pendingSends[0]
            let remaining = current.data.count - current.offset
            lock.unlock()

            let n: Int = current.data.withUnsafeBytes { raw in
                guard let base = raw.baseAddress else { return -1 }
                return Darwin.send(fd, base.advanced(by: current.offset), remaining, 0)
            }
            if n > 0 {
                lock.lock()
                guard !closed, !pendingSends.isEmpty else {
                    lock.unlock()
                    return
                }
                pendingSends[0].offset += n
                if pendingSends[0].offset >= pendingSends[0].data.count {
                    let done = pendingSends.removeFirst()
                    lock.unlock()
                    done.completion(nil)
                    continue
                }
                lock.unlock()
                continue
            }
            let err = errno
            if err == EINTR { continue }
            if err == EAGAIN || err == EWOULDBLOCK {
                lock.lock()
                if !closed && !pendingSends.isEmpty {
                    let ws = ensureWriteSourceLocked()
                    if !writeResumed {
                        ws.resume()
                        writeResumed = true
                    }
                }
                lock.unlock()
                return
            }
            let failure = DialerError.transport("直连写入失败（\(String(cString: strerror(err)))）")
            lock.lock()
            let txs = pendingSends
            pendingSends.removeAll()
            let failCb = onFailure
            onFailure = nil
            lock.unlock()
            cancel()
            for tx in txs { tx.completion(failure) }
            failCb?(failure)
            return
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
    /// 建流时的目标地址（创建方传入的真实 IP）：后续包的 targetHost 可能是域名
    ///（策略层按域名选路），直连 sendto 只认 IP 字面量，非 IP 时回退到它。
    private let boundHost: String
    private let recvBuf: UnsafeMutablePointer<UInt8>
    private let lock = NSLock()
    private var closed = false
    private var readSource: DispatchSourceRead?
    /// 直连 UDP 的发送目标在一条会话内固定；缓存已解析的 sockaddr，避免每包
    /// 两次 inet_pton（先判断字面量、再真正解析）。按 host+port 失效。
    private var sendCacheHost: String?
    private var sendCachePort: UInt16 = 0
    private var sendCacheValid = false
    private var sendAddr4 = sockaddr_in()
    private var sendAddr6 = sockaddr_in6()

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
        self.boundHost = host
        self.recvBuf = UnsafeMutablePointer<UInt8>.allocate(capacity: Self.recvBufCapacity)
    }

    deinit {
        close()
        recvBuf.deallocate()
    }

    func send(_ payload: Data, host: String, port: UInt16) -> Error? {
        lock.lock()
        if closed {
            lock.unlock()
            return nil
        }
        var failure: Error?
        if !sendCacheValid || sendCacheHost != host || sendCachePort != port {
            var resolved = host
            if family == AF_INET6 {
                var addr6 = sockaddr_in6()
                addr6.sin6_family = sa_family_t(AF_INET6)
                addr6.sin6_port = port.bigEndian
                if resolved.withCString({ inet_pton(AF_INET6, $0, &addr6.sin6_addr) }) != 1 {
                    // 直连出口只认 IP 字面量；域名目标回退建流时地址。
                    resolved = boundHost
                    if resolved.withCString({ inet_pton(AF_INET6, $0, &addr6.sin6_addr) }) != 1 {
                        failure = DialerError.badConfig("direct UDP 非法 IPv6 目标 \(resolved)")
                    }
                }
                if failure == nil {
                    addr6.sin6_scope_id = DirectEgress.isLinkLocal(resolved)
                        ? PhysicalPath.shared.index : 0
                    sendAddr6 = addr6
                }
            } else {
                var addr4 = sockaddr_in()
                addr4.sin_family = sa_family_t(AF_INET)
                addr4.sin_port = port.bigEndian
                if inet_pton(AF_INET, resolved, &addr4.sin_addr) != 1 {
                    resolved = boundHost
                    if inet_pton(AF_INET, resolved, &addr4.sin_addr) != 1 {
                        failure = DialerError.badConfig("direct UDP 非法 IPv4 目标 \(resolved)")
                    }
                }
                if failure == nil { sendAddr4 = addr4 }
            }
            if failure == nil {
                sendCacheHost = host
                sendCachePort = port
                sendCacheValid = true
            }
        }
        let addr4 = sendAddr4
        let addr6 = sendAddr6
        let useIPv6 = family == AF_INET6
        lock.unlock()
        if let failure { return failure }

        let sent: Int
        if useIPv6 {
            var addr = addr6
            sent = payload.withUnsafeBytes { buf in
                withUnsafePointer(to: &addr) { p in
                    p.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                        Darwin.sendto(fd, buf.baseAddress, buf.count, 0, sa,
                                      socklen_t(MemoryLayout<sockaddr_in6>.size))
                    }
                }
            }
        } else {
            var addr = addr4
            sent = payload.withUnsafeBytes { buf in
                withUnsafePointer(to: &addr) { p in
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
        guard n >= 0 else { return nil }
        return (n > 0 ? Data(bytes: recvBuf, count: n) : Data(), formatAddress(from))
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
                if n >= 0 {
                    let pkt = n > 0 ? Data(bytes: self.recvBuf, count: n) : Data()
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
