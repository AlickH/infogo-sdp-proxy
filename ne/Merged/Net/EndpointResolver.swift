import Foundation
import FlameShared
import Darwin

/// 把引擎自己的「外联目标」解析成真实 IP，并作为 `excludedRoutes` 交给内核。
///
/// 为什么必须有这一步：合并成一条隧道后，网络设置里装的是「接管哪些网段」。
/// 三个引擎的外联流量（SDP 网关 TCP、WG 的加密 UDP、TS 的 DERP/controlplane）
/// 全部由扩展进程自己发起，如果这些目标落在隧道接管的范围内，就会被自己的
/// utun 吸回去——包发出去再也收不回来，表现为握手每几秒重来一次、`rx` 永远是 0。
///
/// SystemExtension 时代系统会按每条 VPN 的 `serverAddress` 自动做这件事；
/// 合并后 `serverAddress` 只有一个字符串，系统无从得知三个引擎各自的真实目标，
/// 所以必须在这里显式补上。
enum EndpointResolver {
    /// 解析一个已配置的 `<host>:<port>` 或裸 host 里的主机名。
    /// 主机名会先经系统 DNS 解析成 IP；解析失败时返回空数组（不制造假排除项）。
    /// 进程内解析缓存：同一 host 不重复 getaddrinfo。第一次解析仍可能
    /// 阻塞调用方，但有硬超时；后续热更新直接命中缓存，不再碰 DNS。
    private static let cacheLock = NSLock()
    nonisolated(unsafe) private static var cache: [String: [String]] = [:]
    nonisolated(unsafe) private static var diskCacheLoaded = false
    private static let cacheURL: URL? = SharedStore.dataDirectory?
        .appendingPathComponent("endpoint-cache.json")

    static func resolveHosts(_ targets: [String]) -> [String] {
        let hosts = targets.map(hostPart)
            .filter { !$0.isEmpty }
            .reduce(into: [String]()) { if !$0.contains($1) { $0.append($1) } }
        guard !hosts.isEmpty else { return [] }

        loadDiskCacheIfNeeded()
        cacheLock.lock()
        let snapshot = cache
        cacheLock.unlock()

        var pending: [String] = []
        var resolved: [String: [String]] = [:]
        for host in hosts {
            if isIPv4(host) || isIPv6(host) {
                resolved[host] = [host]
            } else if let ips = snapshot[host] {
                resolved[host] = ips
            } else {
                pending.append(host)
            }
        }
        if !pending.isEmpty {
            let fresh = resolveWithTimeout(pending, timeout: 1.5)
            if !fresh.isEmpty {
                cacheLock.lock()
                for (host, ips) in fresh where !ips.isEmpty { cache[host] = ips }
                cacheLock.unlock()
                for (host, ips) in fresh where !ips.isEmpty { resolved[host] = ips }
                saveDiskCache()
            }
        }

        var out: [String] = []
        var seen = Set<String>()
        for host in hosts {
            for ip in resolved[host] ?? [] where seen.insert(ip).inserted {
                out.append(ip)
            }
        }
        return out
    }

    /// 网络路径变化后强制下一次解析走真实 DNS，而不是旧的缓存。
    static func invalidateCache() {
        cacheLock.lock()
        cache.removeAll()
        diskCacheLoaded = false
        cacheLock.unlock()
        if let cacheURL { try? FileManager.default.removeItem(at: cacheURL) }
    }

    private static func loadDiskCacheIfNeeded() {
        cacheLock.lock()
        let loaded = diskCacheLoaded
        diskCacheLoaded = true
        cacheLock.unlock()
        guard !loaded, let cacheURL,
              let data = try? Data(contentsOf: cacheURL),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: [String]]
        else { return }
        cacheLock.lock()
        for (host, ips) in obj where !ips.isEmpty { cache[host] = ips }
        cacheLock.unlock()
    }

    private static func saveDiskCache() {
        guard let cacheURL else { return }
        cacheLock.lock()
        let snapshot = cache
        cacheLock.unlock()
        guard let data = try? JSONSerialization.data(withJSONObject: snapshot,
                                                     options: [.sortedKeys]) else { return }
        try? data.write(to: cacheURL, options: .atomic)
    }

    /// 并发解析外联主机名，并在统一截止时间前收集所有已完成的解析结果。
    /// 避免串行解析时个别慢域名拖垮整批（原先超时会丢弃全部已解析结果）。
    private static func resolveWithTimeout(_ hosts: [String],
                                           timeout: TimeInterval) -> [String: [String]] {
        let lock = NSLock()
        nonisolated(unsafe) var partial: [String: [String]] = [:]
        let group = DispatchGroup()
        let queue = DispatchQueue.global(qos: .userInitiated)
        for host in hosts {
            group.enter()
            queue.async {
                let ips = resolve(host)
                lock.lock()
                partial[host] = ips
                lock.unlock()
                group.leave()
            }
        }
        let timedOut = group.wait(timeout: .now() + timeout) == .timedOut
        lock.lock()
        let snapshot = partial
        lock.unlock()
        if timedOut {
            let missing = hosts.filter { snapshot[$0] == nil }
            if !missing.isEmpty {
                Diag.log("merged", "外联目标部分解析超时（\(missing.count)/\(hosts.count)：\(missing.prefix(6).joined(separator: ","))），其余已保留")
            }
        }
        return snapshot
    }

    /// `1.2.3.4:80` / `[::1]:80` / `host` → host
    private static func hostPart(_ s: String) -> String {
        let t = s.trimmingCharacters(in: .whitespaces)
        guard !t.isEmpty else { return "" }
        if t.hasPrefix("[") {
            if let close = t.firstIndex(of: "]") {
                return String(t[t.index(after: t.startIndex)..<close])
            }
            return t
        }
        // 只有一个冒号且右侧是端口时，剥掉端口；IPv6 裸地址有多个冒号，保留原样
        if let colon = t.lastIndex(of: ":"), t.filter({ $0 == ":" }).count == 1 {
            return String(t[..<colon])
        }
        return t
    }

    private static func resolve(_ host: String) -> [String] {
        if isIPv4(host) || isIPv6(host) { return [host] }

        var hints = addrinfo(
            ai_flags: AI_ADDRCONFIG,
            ai_family: AF_UNSPEC,
            ai_socktype: SOCK_STREAM,
            ai_protocol: 0,
            ai_addrlen: 0,
            ai_canonname: nil,
            ai_addr: nil,
            ai_next: nil)
        var result: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, nil, &hints, &result) == 0, let head = result else {
            return []
        }
        defer { freeaddrinfo(head) }

        var ips: [String] = []
        var node: UnsafeMutablePointer<addrinfo>? = head
        while let cur = node {
            if let sa = cur.pointee.ai_addr {
                var buf = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                if getnameinfo(sa, cur.pointee.ai_addrlen, &buf, socklen_t(buf.count),
                               nil, 0, NI_NUMERICHOST) == 0 {
                    let ip = String(cString: buf)
                    // 跳过 Fake-IP (198.18.0.0/15)，避免写入 excludedRoutes 与 endpoint-cache.json
                    if !ip.isEmpty, !isFakeIP(ip) { ips.append(ip) }
                }
            }
            node = cur.pointee.ai_next
        }
        return ips
    }

    private static func isFakeIP(_ s: String) -> Bool {
        var a = in_addr()
        guard s.withCString({ inet_pton(AF_INET, $0, &a) }) == 1 else { return false }
        let ip = UInt32(bigEndian: a.s_addr)
        return (ip & 0xFFFE_0000) == 0xC612_0000
    }

    private static func isIPv4(_ s: String) -> Bool {
        var a = in_addr()
        return s.withCString { inet_pton(AF_INET, $0, &a) } == 1
    }

    private static func isIPv6(_ s: String) -> Bool {
        var a = in6_addr()
        return s.withCString { inet_pton(AF_INET6, $0, &a) } == 1
    }
}
