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

    /// 分配游标。用「下一个未占用」而非自增计数：扩容与回收后
    /// 不会因为归零而把仍在用的地址分给别人。
    private var cursor: UInt32 = 0

    /// 地址有效期。上游 TTL 通常更长，但假 IP 只需覆盖「应用到建连」
    /// 这段窗口；过期回收可避免表无限增长。
    private let ttl: TimeInterval = 300

    // MARK: - 分配

    /// 为域名分配（或复用）假 IP。
    ///
    /// 分配策略是「找第一个未被占用的地址」，而不是自增计数。
    /// 自增计数在扩展重启后会归零，把仍在用的地址重新分给别的域名；
    /// 此时应用侧的 DNS 缓存还记着旧映射，连过去就落到错误目标上。
    func allocate(domain: String) -> String {
        let key = domain.lowercased()
        lock.lock(); defer { lock.unlock() }

        if let existing = byDomain[key] { return existing }

        // 从 198.18.3.0 起，避开 .0（网络地址）、.1（网关占位）、
        // .2（DNS 自己）。可用空间 198.18.3.0 ~ 198.18.255.255。
        let base: UInt32 = 0x0300
        let capacity: UInt32 = 0x10000 - base
        var ip: String?
        for i in 0..<capacity {
            let idx = (cursor &+ i) % capacity
            let ipU32 = base &+ idx
            let candidate = "198.18.\((ipU32 >> 8) & 0xFF).\(ipU32 & 0xFF)"
            if byFakeIP[candidate] == nil {
                cursor = (idx &+ 1) % capacity
                ip = candidate
                break
            }
        }
        var assigned: String
        if let picked = ip {
            assigned = picked
        } else {
            // 池满：回收最旧的一条。真实使用中几乎不可能发生
            // （65536 个地址），但宁可有确定行为也不要返回空。
            let oldest = byFakeIP.min { $0.value.expires < $1.value.expires }
            if let (oldIP, entry) = oldest {
                byFakeIP.removeValue(forKey: oldIP)
                byDomain.removeValue(forKey: entry.domain)
            }
            let ipU32 = base
            assigned = "198.18.\((ipU32 >> 8) & 0xFF).\(ipU32 & 0xFF)"
        }

        byDomain[key] = assigned
        byFakeIP[assigned] = (key, [], Date().addingTimeInterval(ttl))
        return assigned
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

/// DNS 代理逻辑：处理一个 DNS 查询报文，返回要回给应用的响应。
///
/// **不是**自己 bind 53 端口——扩展是沙箱进程，绑定特权的 <1024 端口
/// 会 EACCES（实测 errno=13）。而 198.18.0.2 挂在 utun 上，发往它的
/// DNS 包会自然进入 packetFlow，由分类器识别后交给这里处理、再把响应
/// 包写回 flow。这是 packet tunnel 里接管 DNS 的唯一正确路径。
final class DnsProxy {
    private let pool: FakeIPPool
    /// 上游 DNS 地址（配置里的，或系统快照）
    private var upstreams: [String]
    private let queue = DispatchQueue(label: "dns.proxy", qos: .userInitiated)

    /// 判定「这个域名该不该走隧道」。返回 true 才分配假 IP。
    ///
    /// 为什么必须在 DNS 阶段判定：假 IP 只对「在用户态重建连接」的
    /// 出口可行（SDP / TS / WG）。DIRECT 的回程由内核直接收发，我们
    /// 改不到源地址，应用会因为「回包来源与自己连的地址不符」而 RST。
    /// 所以直连的域名必须返回真实 IP，让它根本不进隧道。
    var shouldProxy: ((_ domain: String, _ port: UInt16?) -> Bool)?

    init(pool: FakeIPPool, upstreams: [String]) {
        self.pool = pool
        self.upstreams = upstreams
    }

    func setUpstreams(_ list: [String]) {
        guard !list.isEmpty else { return }
        upstreams = list
        Diag.log("dns", "上游改为 \(list.joined(separator: ","))")
    }

    /// 处理一个 DNS 查询，结果通过 completion 回传（可能在后台线程）。
    /// 返回 nil 表示这个查询我们不管，交给调用方按普通流量处理。
    func handle(query: Data, completion: @escaping (Data?) -> Void) -> Bool {
        guard let (domain, qtype) = DnsMessage.parseQuestion(query) else { return false }

        // 只伪造 A 记录。AAAA 原样转发：伪造 IPv6 会让应用优先走 v6，
        // 而假 IP 池只有 v4，等于绕过规则。
        //
        // 是否伪造还要看规则：直连的域名返回真实 IP，让它完全不进隧道。
        // 端口在 DNS 阶段拿不到（DNS 不携带端口），按 nil 判定——规则里
        // 带 PORT 条件的会被跳过，由分类器在数据面再判一次。
        let wantsFake = (qtype == 1) && (shouldProxy?(domain, nil) ?? false)

        queue.async { [weak self] in
            guard let self else { return }
            guard let response = self.queryUpstream(query) else {
                Diag.log("dns", "上游无响应 \(domain)")
                completion(nil)
                return
            }
            let answers = DnsMessage.parseAnswers(response)
            let realIPs = answers.map(\.ip)
            if !realIPs.isEmpty {
                Diag.log("dns", "\(domain) → \(realIPs.joined(separator: ","))")
            }
            if wantsFake, !realIPs.isEmpty {
                let fake = self.pool.allocate(domain: domain)
                self.pool.setRealIPs(domain: domain, ips: realIPs)
                if let fakeResp = DnsMessage.rewriteARecord(query, ip: fake) {
                    Diag.log("dns", "\(domain) ⇒ 假IP \(fake) (真实 \(realIPs.first ?? "?"))")
                    completion(fakeResp)
                    return
                }
                Diag.log("dns", "\(domain) 改写失败，回原始响应")
            }
            completion(response)
        }
        return true
    }

    /// 向配置的上游发查询。必须走物理网卡——若查询自己又进隧道会死循环。
    /// 向上游发查询。
    ///
    /// **并发发给所有上游，取最先返回的那个**。串行重试的问题很实际：
    /// 列表里第一个是 Tailscale 的 MagicDNS（100.100.100.100），它在
    /// TS 没连上时不可达，串行逻辑要等满 3 秒超时才试下一个。期间所有
    /// 依赖解析的连接都卡着——观感就是「开了隧道就断网」。
    ///
    /// 并发后最坏情况等于单个上游的超时，而不是 N 倍。
    private func queryUpstream(_ query: Data) -> Data? {
        let targets = upstreams
        guard !targets.isEmpty else { return nil }

        let group = DispatchGroup()
        let lock = NSLock()
        var result: Data?
        var answered = false

        for server in targets {
            group.enter()
            DispatchQueue.global(qos: .userInitiated).async {
                defer { group.leave() }
                // 已经有答案就不再发：省一次无用请求
                lock.lock(); let skip = answered; lock.unlock()
                if skip { return }

                guard let data = Self.ask(server: server, query: query) else { return }
                lock.lock()
                if !answered { answered = true; result = data }
                lock.unlock()
            }
        }
        // 最多等 3 秒；到点有谁返回就用谁
        _ = group.wait(timeout: .now() + 3)
        lock.lock(); defer { lock.unlock() }
        return result
    }

    /// 向单个上游发一次查询（同步、带超时）。
    private static func ask(server: String, query: Data) -> Data? {
        let fd = socket(AF_INET, SOCK_DGRAM, 0)
        guard fd >= 0 else { return nil }
        defer { close(fd) }

        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = in_port_t(53).bigEndian
        guard inet_pton(AF_INET, server, &addr.sin_addr) == 1 else { return nil }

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
        guard sent == query.count else { return nil }

        var resp = [UInt8](repeating: 0, count: 4096)
        let n = recv(fd, &resp, resp.count, 0)
        guard n > 12 else { return nil }
        return Data(resp[0..<n])
    }
}
