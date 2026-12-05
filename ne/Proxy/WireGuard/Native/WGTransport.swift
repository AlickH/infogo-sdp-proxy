import Darwin
import Foundation
import Network

/// 抽象的对端传输地址。
/// - 标准 WireGuard 使用 `.udp(host, port)`
/// - Phase 2 Tailscale 可使用 `.virtual(peerPublicKeyHex)` 或 `.udp`，通过自定义 `WGTransport` 路由到 DERP / DISCO 直连
enum WGEndpoint: Hashable, Sendable {
    case udp(host: String, port: UInt16)
    case virtual(id: String)

    var description: String {
        switch self {
        case let .udp(host, port):
            return host.contains(":") ? "[\(host)]:\(port)" : "\(host):\(port)"
        case let .virtual(id):
            return "virtual://\(id)"
        }
    }

    static func parse(_ raw: String) -> WGEndpoint? {
        let s = raw.trimmingCharacters(in: .whitespaces)
        guard !s.isEmpty else { return nil }
        if s.hasPrefix("[") {
            guard let close = s.firstIndex(of: "]") else { return nil }
            let host = String(s[s.index(after: s.startIndex)..<close])
            let rest = s[s.index(after: close)...]
            guard rest.hasPrefix(":"), let port = UInt16(rest.dropFirst()), port > 0 else { return nil }
            return .udp(host: host, port: port)
        }
        guard let colon = s.lastIndex(of: ":") else { return nil }
        let host = String(s[..<colon])
        guard !host.isEmpty, let port = UInt16(s[s.index(after: colon)...]), port > 0 else { return nil }
        return .udp(host: host, port: port)
    }
}

/// 可插拔的 WireGuard 底层报文传输接口。
/// - 标准 WG：由 `WGUDPTransport` 实现（BSD UDP socket，支持 IPv4/IPv6 与漫游）
/// - Tailscale：由 Phase 2 的 `TSMagicTransport` 实现（DERP + STUN/DISCO 直连）
protocol WGTransport: AnyObject, Sendable {
    func start(onReceive: @escaping @Sendable (Data, WGEndpoint) -> Void) throws
    func send(_ datagram: Data, to endpoint: WGEndpoint)
    func stop()
    func invalidateResolvedEndpoint(_ endpoint: WGEndpoint)
}

extension WGTransport {
    func invalidateResolvedEndpoint(_ endpoint: WGEndpoint) {}
}

/// 标准 WireGuard BSD UDP 传输层（支持 IPv4/IPv6 双栈、非阻塞事件驱动收发、异步域名解析与 sockaddr 缓存）。
final class WGUDPTransport: WGTransport, @unchecked Sendable {
    private let listenPort: UInt16
    private let bindToPhysicalInterface: Bool
    private let lock = NSLock()
    private let ioQueue = DispatchQueue(label: "com.alick.flame.wg.udp", qos: .userInitiated)
    private let dnsQueue = DispatchQueue(label: "com.alick.flame.wg.dns", qos: .utility)
    private var fd4: Int32 = -1
    private var fd6: Int32 = -1
    private var boundIfIndex: UInt32 = 0
    private var source4: DispatchSourceRead?
    private var source6: DispatchSourceRead?
    private var _boundPort4: UInt16 = 0
    private var _boundPort6: UInt16 = 0
    private var running = false
    private var pathMonitor: NWPathMonitor?
    private var sawInitialPath = false
    private var resolvedCache: [WGEndpoint: ResolvedAddr] = [:]
    private var resolvingKeys: Set<WGEndpoint> = []

    private struct ResolvedAddr {
        let storage: sockaddr_storage
        let length: socklen_t
        let isV6: Bool
        let resolvedAt: Date
    }

    init(listenPort: UInt16 = 0, bindToPhysicalInterface: Bool = true) {
        self.listenPort = listenPort
        self.bindToPhysicalInterface = bindToPhysicalInterface
    }

    deinit {
        stop()
    }

    var boundPort4: UInt16 {
        lock.lock(); defer { lock.unlock() }
        return _boundPort4
    }

    var boundPort6: UInt16 {
        lock.lock(); defer { lock.unlock() }
        return _boundPort6
    }

    /// 将已打开的 UDP socket 重新绑定到当前物理网卡（绕过本机 utun 默认路由，防止 STUN/DISCO/WG 报文回环进代理）。
    func rebindPhysicalInterface() {
        guard bindToPhysicalInterface else { return }
        let idx = PhysicalPath.shared.index
        guard idx != 0 else { return }
        lock.lock()
        let s4 = fd4
        let s6 = fd6
        let changed = (idx != boundIfIndex)
        if changed { boundIfIndex = idx }
        lock.unlock()
        guard changed else { return }
        if s4 >= 0 { _ = PhysicalPath.bind(s4, family: AF_INET) }
        if s6 >= 0 { _ = PhysicalPath.bind(s6, family: AF_INET6) }
    }

    func start(onReceive: @escaping @Sendable (Data, WGEndpoint) -> Void) throws {
        lock.lock()
        if running {
            lock.unlock()
            return
        }
        let s4 = try Self.openUDPSocket(family: AF_INET, port: listenPort, bindToPhysical: bindToPhysicalInterface)
        let s6 = try? Self.openUDPSocket(family: AF_INET6, port: listenPort, bindToPhysical: bindToPhysicalInterface)
        self.boundIfIndex = bindToPhysicalInterface ? PhysicalPath.shared.index : 0
        self.fd4 = s4
        self.fd6 = s6 ?? -1
        self._boundPort4 = Self.queryBoundPort(fd: s4, family: AF_INET)
        self._boundPort6 = s6.map { Self.queryBoundPort(fd: $0, family: AF_INET6) } ?? 0
        self.running = true

        let src4 = makeReadSource(fd: s4, onReceive: onReceive)
        self.source4 = src4
        let src6 = s6.flatMap { $0 >= 0 ? makeReadSource(fd: $0, onReceive: onReceive) : nil }
        self.source6 = src6
        self.sawInitialPath = false
        let monitor: NWPathMonitor?
        if bindToPhysicalInterface {
            let mon = NWPathMonitor()
            mon.pathUpdateHandler = { [weak self] _ in
                guard let self else { return }
                self.lock.lock()
                let isFirst = !self.sawInitialPath
                self.sawInitialPath = true
                let active = self.running
                self.lock.unlock()
                guard !isFirst, active else { return }
                self.rebindPhysicalInterface()
                self.clearResolvedCache()
            }
            self.pathMonitor = mon
            monitor = mon
        } else {
            monitor = nil
        }
        lock.unlock()

        src4.resume()
        src6?.resume()
        monitor?.start(queue: dnsQueue)
    }

    func send(_ datagram: Data, to endpoint: WGEndpoint) {
        guard case let .udp(host, port) = endpoint else { return }
        if let target = resolveCachedOrLiteral(endpoint: endpoint, host: host, port: port) {
            sendRaw(datagram, to: target)
            return
        }
        // 首次遇到域名：异步解析完成后再发送，绝不阻塞发包线程
        resolveAsync(endpoint: endpoint, host: host, port: port) { [weak self] resolved in
            guard let self, let resolved else { return }
            self.sendRaw(datagram, to: resolved)
        }
    }

    private func sendRaw(_ datagram: Data, to target: ResolvedAddr) {
        lock.lock()
        let fd = target.isV6 ? fd6 : fd4
        let isRunning = running
        lock.unlock()
        guard isRunning, fd >= 0 else { return }

        var addr = target.storage
        let addrLen = target.length
        datagram.withUnsafeBytes { ptr in
            guard let base = ptr.baseAddress else { return }
            withUnsafePointer(to: &addr) { saPtr in
                saPtr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                    _ = Darwin.sendto(fd, base, datagram.count, 0, sa, addrLen)
                }
            }
        }
    }

    func stop() {
        lock.lock()
        guard running else { lock.unlock(); return }
        running = false
        let src4 = source4; source4 = nil
        let src6 = source6; source6 = nil
        let mon = pathMonitor; pathMonitor = nil
        let s4 = fd4; fd4 = -1
        let s6 = fd6; fd6 = -1
        _boundPort4 = 0
        _boundPort6 = 0
        resolvedCache.removeAll()
        resolvingKeys.removeAll()
        lock.unlock()

        mon?.cancel()
        if let src4 {
            src4.cancel()
        } else if s4 >= 0 {
            Darwin.close(s4)
        }
        if let src6 {
            src6.cancel()
        } else if s6 >= 0 {
            Darwin.close(s6)
        }
    }

    func clearResolvedCache() {
        lock.lock()
        resolvedCache.removeAll()
        resolvingKeys.removeAll()
        lock.unlock()
    }

    func invalidateResolvedEndpoint(_ endpoint: WGEndpoint) {
        lock.lock()
        resolvedCache.removeValue(forKey: endpoint)
        resolvingKeys.remove(endpoint)
        lock.unlock()
    }

    private func makeReadSource(fd: Int32,
                                onReceive: @escaping @Sendable (Data, WGEndpoint) -> Void) -> DispatchSourceRead {
        let src = DispatchSource.makeReadSource(fileDescriptor: fd, queue: ioQueue)
        var buf = [UInt8](repeating: 0, count: 65536)
        var addr = sockaddr_storage()
        var v4EndpointCache: [UInt64: WGEndpoint] = [:]
        src.setEventHandler { [weak self] in
            guard let self else { return }
            while true {
                self.lock.lock()
                let active = self.running
                self.lock.unlock()
                if !active { break }

                var addrLen = socklen_t(MemoryLayout<sockaddr_storage>.size)
                let n: ssize_t = buf.withUnsafeMutableBytes { bufPtr in
                    withUnsafeMutablePointer(to: &addr) { saPtr in
                        saPtr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                            Darwin.recvfrom(fd, bufPtr.baseAddress!, bufPtr.count, 0, sa, &addrLen)
                        }
                    }
                }
                if n > 0 {
                    let ep: WGEndpoint?
                    if Int32(addr.ss_family) == AF_INET {
                        let key64: UInt64 = withUnsafePointer(to: &addr) {
                            $0.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { sin in
                                (UInt64(sin.pointee.sin_addr.s_addr) << 16) | UInt64(sin.pointee.sin_port)
                            }
                        }
                        if let cached = v4EndpointCache[key64] {
                            ep = cached
                        } else if let built = Self.endpoint(from: addr) {
                            if v4EndpointCache.count >= 256 { v4EndpointCache.removeAll(keepingCapacity: true) }
                            v4EndpointCache[key64] = built
                            ep = built
                        } else {
                            ep = nil
                        }
                    } else {
                        ep = Self.endpoint(from: addr)
                    }
                    if let ep {
                        let data = Data(bytes: buf, count: n)
                        onReceive(data, ep)
                    }
                    continue
                }
                if n == 0 {
                    break
                }
                let err = errno
                if err == EAGAIN || err == EWOULDBLOCK {
                    break
                }
                if err == EINTR || err == ECONNREFUSED || err == ENETUNREACH || err == EHOSTUNREACH || err == ENOBUFS {
                    continue
                }
                break
            }
        }
        src.setCancelHandler {
            Darwin.close(fd)
        }
        return src
    }

    private func resolveCachedOrLiteral(endpoint: WGEndpoint, host: String, port: UInt16) -> ResolvedAddr? {
        let now = Date()
        lock.lock()
        if let cached = resolvedCache[endpoint] {
            let age = now.timeIntervalSince(cached.resolvedAt)
            if age < 300 {
                lock.unlock()
                if age >= 240 {
                    resolveAsync(endpoint: endpoint, host: host, port: port, completion: nil)
                }
                return cached
            }
            lock.unlock()
            // 缓存已过期：先返回旧地址并在后台平滑续期，避免阻塞发包热路径
            resolveAsync(endpoint: endpoint, host: host, port: port, completion: nil)
            return cached
        }
        lock.unlock()

        // IPv4 / IPv6 字面量快速路径
        var v4 = in_addr()
        if host.withCString({ inet_pton(AF_INET, $0, &v4) }) == 1 {
            var sin = sockaddr_in()
            sin.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            sin.sin_family = sa_family_t(AF_INET)
            sin.sin_port = port.bigEndian
            sin.sin_addr = v4
            var storage = sockaddr_storage()
            memcpy(&storage, &sin, MemoryLayout<sockaddr_in>.size)
            let res = ResolvedAddr(storage: storage, length: socklen_t(MemoryLayout<sockaddr_in>.size),
                                   isV6: false, resolvedAt: now)
            lock.lock(); resolvedCache[endpoint] = res; lock.unlock()
            return res
        }

        var v6 = in6_addr()
        if host.withCString({ inet_pton(AF_INET6, $0, &v6) }) == 1 {
            var sin6 = sockaddr_in6()
            sin6.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
            sin6.sin6_family = sa_family_t(AF_INET6)
            sin6.sin6_port = port.bigEndian
            sin6.sin6_addr = v6
            var storage = sockaddr_storage()
            memcpy(&storage, &sin6, MemoryLayout<sockaddr_in6>.size)
            let res = ResolvedAddr(storage: storage, length: socklen_t(MemoryLayout<sockaddr_in6>.size),
                                   isV6: true, resolvedAt: now)
            lock.lock(); resolvedCache[endpoint] = res; lock.unlock()
            return res
        }

        return nil
    }

    private func resolveAsync(endpoint: WGEndpoint, host: String, port: UInt16,
                              completion: (@Sendable (ResolvedAddr?) -> Void)?) {
        lock.lock()
        if resolvingKeys.contains(endpoint) && completion == nil {
            lock.unlock()
            return
        }
        resolvingKeys.insert(endpoint)
        lock.unlock()

        dnsQueue.async { [weak self] in
            guard let self else { completion?(nil); return }
            let resolved = Self.resolveBlocking(host: host, port: port, bindToPhysical: self.bindToPhysicalInterface)
            self.lock.lock()
            self.resolvingKeys.remove(endpoint)
            if let resolved {
                self.resolvedCache[endpoint] = resolved
            }
            self.lock.unlock()
            if let resolved, let ep = Self.endpoint(from: resolved.storage) {
                Diag.log("wg", "解析端点 \(host):\(port) → \(ep.description)")
            } else {
                Diag.log("wg", "解析端点失败 \(host):\(port)")
            }
            completion?(resolved)
        }
    }

    /// 解析域名端点：优先通过绑定物理网卡（IP_BOUND_IF）的直连 DNS 查询，
    /// 彻底绕过本机 utun / Fake-IP 代理；若直连 DNS 不可用（如内网域名或 /etc/hosts），
    /// 再回退系统 getaddrinfo 并过滤 198.18.0.0/15 Fake-IP。
    private static func resolveBlocking(host: String, port: UInt16, bindToPhysical: Bool) -> ResolvedAddr? {
        if bindToPhysical {
            for server in ["223.5.5.5", "119.29.29.29", "1.1.1.1"] {
                if let ip = resolveIPv4OverPhysical(host: host, dnsServer: server, timeout: 1.5),
                   let res = makeIPv4ResolvedAddr(ip: ip, port: port) {
                    return res
                }
            }
        }
        var hints = addrinfo()
        hints.ai_family = AF_UNSPEC
        hints.ai_socktype = SOCK_DGRAM
        var resPtr: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, String(port), &hints, &resPtr) == 0, let first = resPtr else {
            return nil
        }
        defer { freeaddrinfo(first) }

        var chosen: UnsafeMutablePointer<addrinfo>? = nil
        var cur: UnsafeMutablePointer<addrinfo>? = first
        while let p = cur {
            if p.pointee.ai_family == AF_INET, let sa = p.pointee.ai_addr {
                let sin = sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee }
                let ip = UInt32(bigEndian: sin.sin_addr.s_addr)
                // 跳过 Fake-IP (198.18.0.0/15)，避免系统 DNS 代理污染 WG 端点缓存
                if (ip & 0xFFFE_0000) == 0xC612_0000 {
                    cur = p.pointee.ai_next
                    continue
                }
                chosen = p
                break
            }
            if chosen == nil && p.pointee.ai_family == AF_INET6 {
                chosen = p
            }
            cur = p.pointee.ai_next
        }
        guard let target = chosen, let sa = target.pointee.ai_addr else { return nil }
        var storage = sockaddr_storage()
        memcpy(&storage, sa, Int(target.pointee.ai_addrlen))
        return ResolvedAddr(
            storage: storage,
            length: target.pointee.ai_addrlen,
            isV6: target.pointee.ai_family == AF_INET6,
            resolvedAt: Date()
        )
    }

    private static func makeIPv4ResolvedAddr(ip: UInt32, port: UInt16) -> ResolvedAddr? {
        // 拒绝 Fake-IP (198.18.0.0/15) 与未指定/环回地址
        if (ip & 0xFFFE_0000) == 0xC612_0000 || ip == 0 { return nil }
        var sin = sockaddr_in()
        sin.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        sin.sin_family = sa_family_t(AF_INET)
        sin.sin_port = port.bigEndian
        sin.sin_addr = in_addr(s_addr: ip.bigEndian)
        var storage = sockaddr_storage()
        memcpy(&storage, &sin, MemoryLayout<sockaddr_in>.size)
        return ResolvedAddr(
            storage: storage,
            length: socklen_t(MemoryLayout<sockaddr_in>.size),
            isV6: false,
            resolvedAt: Date()
        )
    }

    private static func resolveIPv4OverPhysical(host: String, dnsServer: String, timeout: TimeInterval) -> UInt32? {
        var txID = UInt16.random(in: 1...UInt16.max)
        var query = Data(capacity: 64)
        query.append(UInt8(txID >> 8))
        query.append(UInt8(txID & 0xFF))
        query.append(contentsOf: [0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
        for label in host.split(separator: ".") {
            let bytes = Array(label.utf8)
            guard !bytes.isEmpty, bytes.count < 64 else { return nil }
            query.append(UInt8(bytes.count))
            query.append(contentsOf: bytes)
        }
        query.append(0x00)
        query.append(contentsOf: [0x00, 0x01, 0x00, 0x01]) // A, IN

        let fd = Darwin.socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard fd >= 0 else { return nil }
        defer { Darwin.close(fd) }
        _ = PhysicalPath.bind(fd, family: AF_INET)

        let sec = Int(timeout)
        let usec = Int32((timeout - Double(sec)) * 1_000_000)
        var tv = timeval(tv_sec: sec, tv_usec: usec)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        var sin = sockaddr_in()
        sin.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        sin.sin_family = sa_family_t(AF_INET)
        sin.sin_port = UInt16(53).bigEndian
        guard dnsServer.withCString({ inet_pton(AF_INET, $0, &sin.sin_addr) }) == 1 else { return nil }

        let sent = withUnsafePointer(to: &sin) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                query.withUnsafeBytes { buf in
                    Darwin.sendto(fd, buf.baseAddress, buf.count, 0, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
        }
        guard sent == query.count else { return nil }

        var resp = [UInt8](repeating: 0, count: 1500)
        let n = Darwin.recv(fd, &resp, resp.count, 0)
        guard n > 12 else { return nil }
        guard UInt16(resp[0]) << 8 | UInt16(resp[1]) == txID else { return nil }

        var i = 12
        func skipName() -> Bool {
            var steps = 0
            while i < n && steps < 64 {
                steps += 1
                let len = Int(resp[i])
                if len == 0 { i += 1; return true }
                if (len & 0xC0) == 0xC0 {
                    guard i + 2 <= n else { return false }
                    i += 2
                    return true
                }
                i += 1 + len
            }
            return false
        }
        guard skipName(), i + 4 <= n else { return nil }
        i += 4
        let ancount = Int(resp[6]) << 8 | Int(resp[7])
        for _ in 0..<ancount {
            guard skipName(), i + 10 <= n else { break }
            let rtype = Int(resp[i]) << 8 | Int(resp[i + 1])
            let rdlen = Int(resp[i + 8]) << 8 | Int(resp[i + 9])
            i += 10
            guard i + rdlen <= n else { break }
            if rtype == 1 && rdlen == 4 {
                let ip = (UInt32(resp[i]) << 24) | (UInt32(resp[i + 1]) << 16)
                    | (UInt32(resp[i + 2]) << 8) | UInt32(resp[i + 3])
                if (ip & 0xFFFE_0000) != 0xC612_0000 && ip != 0 {
                    txID = 0
                    return ip
                }
            }
            i += rdlen
        }
        return nil
    }

    private static func openUDPSocket(family: Int32, port: UInt16, bindToPhysical: Bool) throws -> Int32 {
        let fd = Darwin.socket(family, SOCK_DGRAM, IPPROTO_UDP)
        guard fd >= 0 else {
            throw WGError.invalidConfig("创建 UDP socket 失败: errno=\(errno)")
        }
        var one: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, socklen_t(MemoryLayout<Int32>.size))
        if bindToPhysical {
            // 绑定物理网卡（IP_BOUND_IF / IPV6_BOUND_IF），避免 TUN 模式下公网 STUN / DISCO / WG 报文被自己的 utun 截获
            _ = PhysicalPath.bind(fd, family: family)
        }
        let flags = Darwin.fcntl(fd, F_GETFL, 0)
        if flags >= 0 {
            _ = Darwin.fcntl(fd, F_SETFL, flags | O_NONBLOCK)
        }
        // 扩大收发缓冲区以提升高吞吐场景表现（按系统上限阶梯回退）
        for targetSize: Int32 in [7 * 1024 * 1024, 4 * 1024 * 1024, 2 * 1024 * 1024, 1 * 1024 * 1024] {
            var sz = targetSize
            if setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &sz, socklen_t(MemoryLayout<Int32>.size)) == 0 {
                break
            }
        }
        for targetSize: Int32 in [7 * 1024 * 1024, 4 * 1024 * 1024, 2 * 1024 * 1024, 1 * 1024 * 1024] {
            var sz = targetSize
            if setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sz, socklen_t(MemoryLayout<Int32>.size)) == 0 {
                break
            }
        }

        if family == AF_INET6 {
            setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, socklen_t(MemoryLayout<Int32>.size))
            var sin6 = sockaddr_in6()
            sin6.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
            sin6.sin6_family = sa_family_t(AF_INET6)
            sin6.sin6_port = port.bigEndian
            let rc = withUnsafePointer(to: &sin6) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in6>.size))
                }
            }
            if rc != 0 {
                Darwin.close(fd)
                throw WGError.invalidConfig("bind IPv6 UDP 失败: errno=\(errno)")
            }
        } else {
            var sin = sockaddr_in()
            sin.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            sin.sin_family = sa_family_t(AF_INET)
            sin.sin_port = port.bigEndian
            let rc = withUnsafePointer(to: &sin) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
            if rc != 0 {
                Darwin.close(fd)
                throw WGError.invalidConfig("bind IPv4 UDP 失败: errno=\(errno)")
            }
        }
        return fd
    }

    private static func queryBoundPort(fd: Int32, family: Int32) -> UInt16 {
        var storage = sockaddr_storage()
        var len = socklen_t(MemoryLayout<sockaddr_storage>.size)
        let rc = withUnsafeMutablePointer(to: &storage) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                Darwin.getsockname(fd, sa, &len)
            }
        }
        guard rc == 0 else { return 0 }
        if family == AF_INET {
            return withUnsafePointer(to: &storage) {
                $0.withMemoryRebound(to: sockaddr_in.self, capacity: 1) {
                    UInt16(bigEndian: $0.pointee.sin_port)
                }
            }
        } else {
            return withUnsafePointer(to: &storage) {
                $0.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) {
                    UInt16(bigEndian: $0.pointee.sin6_port)
                }
            }
        }
    }

    private static func endpoint(from storage: sockaddr_storage) -> WGEndpoint? {
        var copy = storage
        if Int32(storage.ss_family) == AF_INET {
            return withUnsafePointer(to: &copy) {
                $0.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { sin in
                    var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
                    var addr = sin.pointee.sin_addr
                    inet_ntop(AF_INET, &addr, &buf, socklen_t(INET_ADDRSTRLEN))
                    return .udp(host: String(cString: buf), port: UInt16(bigEndian: sin.pointee.sin_port))
                }
            }
        } else if Int32(storage.ss_family) == AF_INET6 {
            return withUnsafePointer(to: &copy) {
                $0.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { sin6 in
                    var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
                    var addr = sin6.pointee.sin6_addr
                    inet_ntop(AF_INET6, &addr, &buf, socklen_t(INET6_ADDRSTRLEN))
                    return .udp(host: String(cString: buf), port: UInt16(bigEndian: sin6.pointee.sin6_port))
                }
            }
        }
        return nil
    }
}
