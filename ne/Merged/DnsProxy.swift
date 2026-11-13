import Foundation

/// 假 IP 与域名的双向映射。
///
/// 为什么需要这张表：分类器只拿到 IP 包，包里没有域名。假 IP 让域名
/// 与地址**一对一**绑定（不像真实 IP 会被多个域名共享），因此反查是
/// 精确的——这是不做 SNI 嗅探也能做域名规则的前提。
///
/// 分配策略：从 `198.18.0.0/16` 里顺序取，跳过首尾与 DNS 自身地址。
/// 同一域名复用同一个假 IP，保证连接复用场景下反查结果稳定。
final class FakeIPPool {
    /// 假 IP 段。用 198.18.0.0/16（RFC 2544 基准测试保留段）——
    /// Surge / Clash / mihomo 都用这里，是事实标准。
    static let networkPrefix = "198.18."
    /// DNS 服务器自己占用的地址，不参与分配
    static let dnsAddress = "198.18.0.2"

    private let lock = NSLock()
    /// 域名 → 假 IP
    private var byDomain: [String: String] = [:]
    /// 假 IP → (域名, 真实 IP)。真实 IP 可能为空（还没拿到上游响应）
    private var byFakeIP: [String: (domain: String, realIPs: [String], expires: Date)] = [:]

    /// 下一个可用地址的第三个八位组与第四个八位组
    private var counter: UInt32 = 0

    /// 地址有效期。上游 TTL 通常更长，但假 IP 只需覆盖「应用到建连」
    /// 这段窗口；过期回收可避免表无限增长。
    private let ttl: TimeInterval = 300

    // MARK: - 分配

    /// 为域名分配（或复用）假 IP。
    func allocate(domain: String) -> String {
        let key = domain.lowercased()
        lock.lock(); defer { lock.unlock() }

        if let existing = byDomain[key] { return existing }

        // 0.3 ~ 0.255，避开 .0（网络地址）、.1（网关占位）、.2（DNS 自己）
        let base: UInt32 = 0x0300   // 198.18.3.0 起，留出低位给特殊用途
        let ipU32 = base + counter
        counter &+= 1
        let b2 = (ipU32 >> 8) & 0xFF
        let b3 = ipU32 & 0xFF
        let ip = "198.18.\(b2).\(b3)"

        byDomain[key] = ip
        byFakeIP[ip] = (key, [], Date().addingTimeInterval(ttl))
        return ip
    }

    /// 记录假 IP 对应的真实 IP（拿到上游响应后调用）。
    func setRealIPs(domain: String, ips: [String]) {
        let key = domain.lowercased()
        lock.lock(); defer { lock.unlock() }
        guard let fake = byDomain[key], var entry = byFakeIP[fake] else { return }
        entry.realIPs = ips
        byFakeIP[fake] = entry
    }

    // MARK: - 反查

    /// 分类器用：给定目的 IP，返回域名与真实 IP。
    /// 非假 IP 段返回 nil（调用方按普通 IP 处理）。
    func lookup(fakeIP: String) -> (domain: String, realIPs: [String])? {
        guard fakeIP.hasPrefix(Self.networkPrefix) else { return nil }
        lock.lock(); defer { lock.unlock() }
        guard let entry = byFakeIP[fakeIP] else { return nil }
        if entry.expires < Date() { return nil }
        return (entry.domain, entry.realIPs)
    }

    /// 是否为假 IP 段
    func isFake(_ ip: String) -> Bool { ip.hasPrefix(Self.networkPrefix) }

    // MARK: - 回收

    /// 清理过期表项。由心跳周期性调用。
    func evictExpired() {
        lock.lock(); defer { lock.unlock() }
        let now = Date()
        var dead: [String] = []
        for (fake, entry) in byFakeIP where entry.expires < now {
            dead.append(fake)
        }
        for fake in dead {
            if let e = byFakeIP.removeValue(forKey: fake) {
                byDomain.removeValue(forKey: e.domain)
            }
        }
    }

    /// 供日志/诊断
    var count: Int {
        lock.lock(); defer { lock.unlock() }
        return byFakeIP.count
    }
}

/// DNS 代理：接管系统 DNS，把查询转给上游，同时为域名分配假 IP。
///
/// 数据流：
///   App 查 google.com
///     → 我们收到（UDP:53 @ 198.18.0.2）
///     → 转发上游（走物理网卡，不能进隧道，否则递归）
///     → 拿到真实 IP，记进 FakeIPPool
///     → 返回**假 IP** 给 App
///   App 发往假 IP 的包
///     → 分类器反查 → 域名 → 规则匹配
final class DnsProxy {
    private let pool: FakeIPPool
    private let queue = DispatchQueue(label: "dns.proxy", qos: .userInitiated)
    private var socket4: Int32 = -1
    private var source: DispatchSourceRead?
    private var running = false

    /// 上游 DNS 地址。优先用配置里的，没有则用系统快照。
    /// 允许运行时替换（界面上可改）。
    private var upstreams: [String]

    init(pool: FakeIPPool, upstreams: [String]) {
        self.pool = pool
        self.upstreams = upstreams
    }

    func setUpstreams(_ list: [String]) {
        guard !list.isEmpty else { return }
        upstreams = list
        Diag.log("dns", "上游改为 \(list.joined(separator: ","))")
    }

    // MARK: - 生命周期

    func start() {
        guard !running else { return }
        guard let fd = bindSocket() else {
            Diag.log("dns", "绑定 \(FakeIPPool.dnsAddress):53 失败")
            return
        }
        socket4 = fd
        running = true

        let src = DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue)
        src.setEventHandler { [weak self] in self?.receiveLoop() }
        src.resume()
        source = src
        Diag.log("dns", "DNS 代理启动 @ \(FakeIPPool.dnsAddress):53 上游=\(upstreams.joined(separator: ","))")
    }

    func stop() {
        running = false
        source?.cancel()
        source = nil
        if socket4 >= 0 { close(socket4); socket4 = -1 }
        Diag.log("dns", "DNS 代理停止")
    }

    /// 绑到 198.18.0.2:53。
    /// 这个地址此时已由 dispatcher 挂在 utun 上，所以能绑成功。
    private func bindSocket() -> Int32? {
        let fd = socket(AF_INET, SOCK_DGRAM, 0)
        guard fd >= 0 else { return nil }

        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = in_port_t(53).bigEndian
        guard inet_pton(AF_INET, FakeIPPool.dnsAddress, &addr.sin_addr) == 1 else {
            close(fd); return nil
        }
        let rc = withUnsafePointer(to: &addr) { p in
            p.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard rc == 0 else { close(fd); return nil }

        // 非阻塞，避免收包时卡住事件队列
        let flags = fcntl(fd, F_GETFL, 0)
        _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)
        return fd
    }

    // MARK: - 收包

    private func receiveLoop() {
        while running {
            var buf = [UInt8](repeating: 0, count: 4096)
            var from = sockaddr_in()
            var fromLen = socklen_t(MemoryLayout<sockaddr_in>.size)

            let n = withUnsafeMutablePointer(to: &from) { fp in
                fp.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                    recvfrom(socket4, &buf, buf.count, 0, sa, &fromLen)
                }
            }
            guard n > 0 else { return }

            let query = Data(buf[0..<n])
            handle(query, from: from)
        }
    }

    private func handle(_ query: Data, from: sockaddr_in) {
        guard let (domain, qtype) = DnsMessage.parseQuestion(query) else {
            return  // 解析不了就不干预
        }

        // 只对 A 查询返回假 IP；其它类型（AAAA、MX…）原样转发，
        // 因为假 IP 只有 IPv4，伪造 AAAA 会导致应用优先走 IPv6 而绕过规则。
        let wantsFake = (qtype == 1)

        queryUpstream(query) { [weak self] response in
            guard let self else { return }
            guard let response else {
                Diag.log("dns", "上游无响应 \(domain)")
                return
            }

            let answers = DnsMessage.parseAnswers(response)
            let realIPs = answers.map(\.ip)

            if !realIPs.isEmpty {
                Diag.log("dns", "\(domain) → \(realIPs.joined(separator: ","))")
            }

            if wantsFake, !realIPs.isEmpty {
                // 先分配（固定该域名的假 IP），再记录真实地址
                let fake = self.pool.allocate(domain: domain)
                self.pool.setRealIPs(domain: domain, ips: realIPs)
                if let fakeResp = DnsMessage.rewriteARecord(query, ip: fake) {
                    self.reply(fakeResp, to: from)
                    return
                }
            }
            self.reply(response, to: from)
        }
    }

    private func reply(_ data: Data, to addr: sockaddr_in) {
        var dest = addr
        _ = withUnsafePointer(to: &dest) { p in
            p.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                data.withUnsafeBytes { buf in
                    sendto(socket4, buf.baseAddress, buf.count, 0, sa,
                           socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
        }
    }

    // MARK: - 上游

    /// 向配置的上游发查询。走独立 socket——它的流量必须绕开隧道，
    /// 否则查询会重新进入分类器形成死循环（靠 excludeRoutes 保证）。
    private func queryUpstream(_ query: Data, completion: @escaping (Data?) -> Void) {
        let targets = upstreams
        var done = false

        for server in targets {
            let fd = socket(AF_INET, SOCK_DGRAM, 0)
            guard fd >= 0 else { continue }
            var addr = sockaddr_in()
            addr.sin_family = sa_family_t(AF_INET)
            addr.sin_port = in_port_t(53).bigEndian
            guard inet_pton(AF_INET, server, &addr.sin_addr) == 1 else {
                close(fd); continue
            }
            var tv = timeval(tv_sec: 3, tv_usec: 0)
            setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

            let sent = withUnsafePointer(to: &addr) { p in
                p.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                    query.withUnsafeBytes { buf in
                        sendto(fd, buf.baseAddress, buf.count, 0, sa,
                               socklen_t(MemoryLayout<sockaddr_in>.size))
                    }
                }
            }
            guard sent == query.count else { close(fd); continue }

            var resp = [UInt8](repeating: 0, count: 4096)
            let n = recv(fd, &resp, resp.count, 0)
            close(fd)

            if n > 12, !done {
                done = true
                completion(Data(resp[0..<n]))
                return
            }
        }
        if !done { completion(nil) }
    }
}
