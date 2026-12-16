import Foundation
import FlameShared
import Network

extension LocalProxyServer {
    /// 只接受 http；https 必须先 CONNECT。
    static func parseHTTPProxyTarget(_ target: String)
        -> (host: String, port: UInt16, path: String, authority: String)? {
        guard let comps = URLComponents(string: target),
              comps.scheme?.lowercased() == "http",
              let host = comps.host, !host.isEmpty else { return nil }
        let port = comps.port ?? 80
        guard let p = UInt16(exactly: port) else { return nil }
        var path = comps.percentEncodedPath
        if path.isEmpty { path = "/" }
        if let q = comps.percentEncodedQuery { path += "?" + q }
        let authority = comps.port == nil ? host : "\(host):\(port)"
        return (host, p, path, authority)
    }

    /// 预编译的 skip-proxy / directRoutes 匹配器：
    /// 配置下发时编译一次，热路径 O(labels) 哈希查域名 + 直接比对 IP/CIDR。
    struct SkipMatcher: Sendable {
        static let empty = SkipMatcher()

        private let exactDomains: Set<String>
        private let suffixDomains: Set<String>
        private let exactIPs: Set<UInt32>
        private let cidrs: [IPPrefix]
        private let isEmpty: Bool

        private init() {
            self.exactDomains = []
            self.suffixDomains = []
            self.exactIPs = []
            self.cidrs = []
            self.isEmpty = true
        }

        init(skipProxy: [String], directRoutes: [String]) {
            var exactDomains: Set<String> = []
            var suffixDomains: Set<String> = []
            var exactIPs: Set<UInt32> = []
            var cidrs: [IPPrefix] = []

            func ingest(_ entry: String) {
                let e = entry.trimmingCharacters(in: .whitespaces).lowercased()
                guard !e.isEmpty else { return }
                if e.contains("/") {
                    if let prefix = IPPrefix(cidr: e) { cidrs.append(prefix) }
                    return
                }
                if let ip = IPPrefix.parseIP(e) {
                    exactIPs.insert(ip)
                    return
                }
                if e.hasPrefix("*.") {
                    let tail = String(e.dropFirst(2))
                    if !tail.isEmpty { suffixDomains.insert(tail) }
                } else if e.hasPrefix(".") {
                    let tail = String(e.dropFirst(1))
                    if !tail.isEmpty { suffixDomains.insert(tail) }
                } else {
                    exactDomains.insert(e)
                    suffixDomains.insert(e)
                }
            }
            for entry in skipProxy { ingest(entry) }
            for entry in directRoutes { ingest(entry) }

            self.exactDomains = exactDomains
            self.suffixDomains = suffixDomains
            self.exactIPs = exactIPs
            self.cidrs = cidrs
            self.isEmpty = exactDomains.isEmpty && suffixDomains.isEmpty
                && exactIPs.isEmpty && cidrs.isEmpty
        }

        func matches(_ host: String) -> Bool {
            guard !isEmpty else { return false }
            if let ip = IPPrefix.parseIP(host) {
                if exactIPs.contains(ip) { return true }
                for prefix in cidrs where prefix.contains(ip) { return true }
                return false
            }
            let lower = LocalProxyServer.asciiLowerIfNeeded(host)
            if exactDomains.contains(lower) { return true }
            if suffixDomains.isEmpty { return false }
            // 按标签逐级截断：a.b.c -> b.c -> c，匹配 ".example.com" / "*.example.com" / "example.com"
            var cursor = lower.startIndex
            let end = lower.endIndex
            while let dot = lower[cursor..<end].firstIndex(of: ".") {
                let next = lower.index(after: dot)
                if next >= end { break }
                if suffixDomains.contains(String(lower[next..<end])) { return true }
                cursor = next
            }
            return false
        }
    }

    @inline(__always)
    static func asciiLower(_ b: UInt8) -> UInt8 {
        (b >= 65 && b <= 90) ? (b &+ 32) : b
    }

    @inline(__always)
    static func asciiLowerIfNeeded(_ s: String) -> String {
        var needsLower = false
        for b in s.utf8 {
            if (b >= 65 && b <= 90) || b >= 0x80 { needsLower = true; break }
        }
        return needsLower ? s.lowercased() : s
    }

    @inline(__always)
    static func asciiHasPrefixLower(_ line: String, _ lowerPrefix: String) -> Bool {
        let a = line.utf8
        let b = lowerPrefix.utf8
        guard a.count >= b.count else { return false }
        var ia = a.startIndex
        var ib = b.startIndex
        while ib < b.endIndex {
            if asciiLower(a[ia]) != b[ib] { return false }
            ia = a.index(after: ia)
            ib = b.index(after: ib)
        }
        return true
    }

    /// 零分配提取 `Name: value` 头（忽略大小写，按 RFC 9112 §5.1 拒绝冒号前空白）。
    static func asciiHeaderValue(_ line: String, lowerName: String) -> Substring? {
        guard let colon = line.firstIndex(of: ":") else { return nil }
        let nameSlice = line[line.startIndex..<colon]
        let a = nameSlice.utf8
        let b = lowerName.utf8
        guard a.count == b.count else { return nil }
        var ia = a.startIndex
        var ib = b.startIndex
        while ib < b.endIndex {
            if asciiLower(a[ia]) != b[ib] { return nil }
            ia = a.index(after: ia)
            ib = b.index(after: ib)
        }
        var valStart = line.index(after: colon)
        var valEnd = line.endIndex
        while valStart < valEnd && (line[valStart] == " " || line[valStart] == "\t") {
            valStart = line.index(after: valStart)
        }
        while valEnd > valStart {
            let prev = line.index(before: valEnd)
            if line[prev] == " " || line[prev] == "\t" { valEnd = prev } else { break }
        }
        return line[valStart..<valEnd]
    }

    /// 把 absolute-form 请求头改成 origin-form；去掉只对代理有意义的头。
    static func rewriteHTTPHead(lines: [String], path: String,
                                       authority: String) -> String {
        guard let first = lines.first else { return "" }
        let parts = first.split(separator: " ", maxSplits: 2,
                                omittingEmptySubsequences: false)
        guard parts.count == 3 else { return "" }
        var out: [String] = []
        out.reserveCapacity(lines.count + 1)
        out.append("\(parts[0]) \(path) \(parts[2])")
        var hasHost = false
        for line in lines.dropFirst() {
            guard !line.isEmpty else { continue }
            let trimmedLine = line.drop(while: { $0 == " " || $0 == "\t" })
            if asciiHasPrefixLower(String(trimmedLine), "proxy-connection")
                || asciiHasPrefixLower(String(trimmedLine), "proxy-authorization") {
                if let colon = trimmedLine.firstIndex(of: ":") {
                    let fieldName = trimmedLine[..<colon].trimmingCharacters(in: .whitespaces).lowercased()
                    if fieldName == "proxy-connection" || fieldName == "proxy-authorization" {
                        continue
                    }
                }
            }
            var isHost = false
            if let colon = line.firstIndex(of: ":") {
                let fieldName = String(line[..<colon])
                    .trimmingCharacters(in: .whitespaces).lowercased()
                isHost = fieldName == "host"
            }
            if isHost {
                hasHost = true
                out.append("Host: \(authority)")
            } else {
                out.append(line)
            }
        }
        if !hasHost { out.append("Host: \(authority)") }
        return out.joined(separator: "\r\n") + "\r\n\r\n"
    }

    /// CONNECT 的 authority-form 必须带端口；这里严格按 RFC 9110 解析，
    /// 不做“缺端口就当 443”的兜底。
    static func parseAuthority(_ text: String) -> (host: String, port: UInt16)? {
        guard !text.utf8.contains(where: { $0 < 0x21 || $0 == 0x7f }) else { return nil }
        if text.hasPrefix("[") {
            guard let close = text.firstIndex(of: "]") else { return nil }
            let host = String(text[text.index(after: text.startIndex)..<close])
            guard !host.isEmpty else { return nil }
            let rest = text[text.index(after: close)...]
            guard rest.hasPrefix(":"),
                  let port = UInt16(rest.dropFirst()) else { return nil }
            return (host, port)
        }
        let parts = text.split(separator: ":", omittingEmptySubsequences: false)
        guard parts.count == 2, !parts[0].isEmpty,
              let port = UInt16(parts[1]) else { return nil }
        return (String(parts[0]), port)
    }

    /// skipProxy/directRoutes 匹配：CIDR 按 IP 字面量匹配；域名单按
    /// 精确或后缀（.example.com / *.example.com）匹配。
    static func isSkipped(_ host: String, skipProxy: [String], directRoutes: [String]) -> Bool {
        if skipProxy.isEmpty && directRoutes.isEmpty { return false }
        return SkipMatcher(skipProxy: skipProxy, directRoutes: directRoutes).matches(host)
    }

    static func userAgent(from lines: [String]) -> String? {
        for line in lines {
            if let value = asciiHeaderValue(line, lowerName: "user-agent") {
                return String(value)
            }
        }
        return nil
    }

    // MARK: - 出站

    private enum ResolvedCacheLookup {
        case hit(UInt32)
        case miss
        case absent
    }

    /// 域名 → 真实 IPv4。只在规则含 IP-CIDR/GEOIP 时调用；60 秒短缓存，
    /// 避免本地代理每个连接都打一次上游 DNS。
    func resolvedIP(for host: String) async -> UInt32? {
        let key = Self.asciiLowerIfNeeded(host)
        switch lookupResolvedCache(key) {
        case .hit(let ip): return ip
        case .miss: return nil
        case .absent: break
        }
        guard let resolver = currentResolver() else { return nil }
        let ip: UInt32? = await withCheckedContinuation { cont in
            DispatchQueue.global(qos: .utility).async {
                cont.resume(returning: resolver(key))
            }
        }
        if let ip { cacheIP(ip, for: key) } else { cacheMiss(key) }
        return ip
    }

    /// 单锁单调时钟查缓存（一次加锁同时判断负缓存与正缓存）。
    private func lookupResolvedCache(_ key: String) -> ResolvedCacheLookup {
        let now = DispatchTime.now().uptimeNanoseconds
        resolveLock.lock(); defer { resolveLock.unlock() }
        if let at = resolvedMisses[key], now &- at < 30_000_000_000 {
            return .miss
        }
        if let cached = resolvedIPs[key], now &- cached.atNs < 60_000_000_000 {
            return .hit(cached.ip)
        }
        return .absent
    }

    func currentResolver() -> ((String) -> UInt32?)? {
        resolveLock.lock(); defer { resolveLock.unlock() }
        return resolveDirect
    }

    func cacheIP(_ ip: UInt32, for key: String) {
        let now = DispatchTime.now().uptimeNanoseconds
        resolveLock.lock(); defer { resolveLock.unlock() }
        if resolvedIPs.count > 1024 { resolvedIPs.removeAll(keepingCapacity: true) }
        resolvedIPs[key] = ResolvedIP(ip: ip, atNs: now)
        resolvedMisses.removeValue(forKey: key)
    }

    /// 解析失败也缓存 30 秒：IPv6-only 域名不该每个连接都等一次上游超时。
    func cacheMiss(_ key: String) {
        let now = DispatchTime.now().uptimeNanoseconds
        resolveLock.lock(); defer { resolveLock.unlock() }
        if resolvedMisses.count > 1024 { resolvedMisses.removeAll(keepingCapacity: true) }
        resolvedMisses[key] = now
    }

    func mitmRuntimeSnapshot() -> MITMRuntime? {
        lock.lock(); defer { lock.unlock() }
        return mitmRuntime
    }

    /// 出口规划：只决定「走哪条出口」，不做拨号。
    ///
    /// 本地代理转发（ByteStream）与 MITM 上游（ProxyStream）共用这一份判定——
    /// 两套各写一遍的话，规则一改就会出现「TUN 解密走 A 出口、系统代理走 B 出口」。
    enum UpstreamPlan {
        case direct
        case stream(policy: String, group: String?, ip: UInt32?)
    }

    func plan(host: String, port: UInt16, userAgent: String?,
                      inType: String? = nil,
                      inPort: UInt16? = nil,
                      sourcePort: UInt16? = nil) async throws -> UpstreamPlan {
        // 1) UA 规则优先：它只有这条路径能判定。
        let (uaRules, engine, matcher, excludeSimple): ([UserAgentRules.Rule]?, RuleEngine?, SkipMatcher, Bool) = {
            lock.lock(); defer { lock.unlock() }
            return (userAgentRules, ruleEngine, skipMatcher, excludeSimpleHostnames)
        }()
        var proc: HelperProcessLookup.ProcessInfo? = nil
        if engine?.needsProcess == true, let sourcePort, sourcePort > 0 {
            proc = HelperProcessLookup.usesAsyncLookup
                ? await HelperProcessLookup.lookupAsync(sourcePort: sourcePort, proto: 6)
                : HelperProcessLookup.lookup(sourcePort: sourcePort, proto: 6)
        }

        // skip-proxy / directRoutes 与 TUN 路径同一语义：命中后走物理网卡；
        // 但若命中 SDP 企业资源规则，仍由 SDP 接管（避免 `*.cn` 截胡企业域名）。
        if matcher.matches(host) {
            if let engine {
                let ip = IPPrefix.parseIP(host)
                let probeCtx = MatchContext(destination: ip ?? 0, port: port, domain: host,
                                            ipProtocol: 6, source: 0x7F00_0001,
                                            source6: [UInt8](repeating: 0, count: 15) + [1],
                                            inType: inType, inPort: inPort, realIP: ip,
                                            processName: proc?.name, processPath: proc?.path)
                if let matched = engine.matchedRule(for: probeCtx) {
                    let out = engine.outbound(for: matched, context: probeCtx)
                    if case .stream(_, let policy) = out,
                       DialerRegistry.shared.type(of: policy) == "sdp" {
                        let group = matched.policy ?? RuleEngine.groupName(fromRule: matched.source)
                        return .stream(policy: policy, group: group, ip: ip)
                    }
                }
            }
            Diag.log("proxy", "[skip] \(host):\(port) 命中 skip-proxy/直连路由")
            return .direct
        }
        if excludeSimple && Profile.GeneralSettings.isSimpleHostname(host) {
            Diag.log("proxy", "[simple-host] \(host):\(port) 命中 exclude-simple-hostnames → DIRECT")
            return .direct
        }

        if let uaRules,
           let action = UserAgentRules.decision(uaRules, userAgent: userAgent) {
            switch action {
            case .reject(let rejectPolicy):
                Diag.log("proxy", "[UA规则] \(host):\(port) UA=\(userAgent ?? "-") → \(rejectPolicy.rawValue)")
                throw LocalProxyError.rejected(rejectPolicy)
            case .direct:
                Diag.log("proxy", "[UA规则] \(host):\(port) → 直连")
                return .direct
            case .tunnel:
                Diag.log("proxy", "[UA规则] \(host):\(port) → 按规则选出口")
            }
        }

        // 2) 交给规则引擎：与 TUN 路径共用同一套规则。IP 字面量直接填；
        // 域名在规则遍历到未标记 no-resolve 的 IP 类规则时才按需解析一次真实 IP，
        // 前置域名规则命中或 IP 规则带 no-resolve 时不触发多余 DNS 查询。
        let literalIP = IPPrefix.parseIP(host)
        let initialCtx = MatchContext(destination: literalIP ?? 0,
                                      port: port, domain: host, ipProtocol: 6,
                                      source: 0x7F00_0001,
                                      source6: [UInt8](repeating: 0, count: 15) + [1],
                                      inType: inType, inPort: inPort,
                                      realIP: literalIP,
                                      processName: proc?.name, processPath: proc?.path)
        guard let engine else { return .direct }
        let (matched, resolved) = await engine.matchedRuleResolvingIP(for: initialCtx) {
            await self.resolvedIP(for: host)
        }
        let ip = resolved ?? literalIP
        let ctx = MatchContext(destination: ip ?? 0,
                               port: port, domain: host, ipProtocol: 6,
                               source: 0x7F00_0001,
                               source6: [UInt8](repeating: 0, count: 15) + [1],
                               inType: inType, inPort: inPort,
                               realIP: ip,
                               processName: proc?.name, processPath: proc?.path)
        guard let matched else {
            // 未命中任何规则 → FINAL（带上下文以支持 smart 组）
            guard let final = engine.finalOutbound(for: ctx) else { return .direct }
            let group = RuleEngine.groupName(fromRule: engine.finalRuleSource)
            return try Self.plan(for: final, group: group, ip: ip)
        }
        let group = matched.policy ?? RuleEngine.groupName(fromRule: matched.source)
        return try Self.plan(for: engine.outbound(for: matched, context: ctx), group: group, ip: ip)
    }

    static func plan(for outbound: Outbound, group: String? = nil, ip: UInt32? = nil) throws -> UpstreamPlan {
        switch outbound {
        case .direct:
            return .direct
        case .reject(let rejectPolicy):
            throw LocalProxyError.rejected(rejectPolicy)
        case .stream(_, let policy):
            return .stream(policy: policy, group: group, ip: ip)
        case .tunnel(let engine):
            // 有的隧道引擎（WireGuard）在自己的 device 上挂了 netstack，
            // 注册了同名流式拨号器。此时可以像普通代理一样从这条路径拨；
            // 没有拨号器的（TS/ZT/OpenVPN/...）保持原语义交给 TUN。
            if DialerRegistry.shared.dialer(for: engine.name) != nil {
                return .stream(policy: engine.name, group: group, ip: ip)
            }
            Diag.log("proxy", "归属隧道「\(engine.name)」，请由 TUN 处理")
            throw LocalProxyError.needsTunnel
        }
    }

    private static func parsePort(from localAddress: String?) -> UInt16? {
        guard let localAddress, let colon = localAddress.lastIndex(of: ":") else { return nil }
        return UInt16(localAddress[localAddress.index(after: colon)...])
    }

    func openUpstreamWithMeta(host: String, port: UInt16,
                              userAgent: String? = nil,
                              inType: String? = nil,
                              inPort: UInt16? = nil,
                              localAddress: String? = nil) async throws -> (stream: ByteStream, isProxy: Bool, group: String?, policy: String?, realIP: UInt32?) {
        let srcPort = Self.parsePort(from: localAddress)
        do {
            switch try await plan(host: host, port: port, userAgent: userAgent,
                                  inType: inType, inPort: inPort, sourcePort: srcPort) {
            case .direct:
                return (try await direct(host: host, port: port), false, nil, nil, IPPrefix.parseIP(host))
            case .stream(let policy, let group, let ip):
                return (try await dialStream(policy: policy, host: host, port: port,
                                             group: group, realIP: ip),
                        true, group, policy, ip ?? IPPrefix.parseIP(host))
            }
        } catch LocalProxyError.rejected(let requestedPolicy) {
            let effective = RejectAutoDropTracker.shared.effectiveMode(
                for: requestedPolicy, host: host)
            let rejectedIP = IPPrefix.parseIP(host).map { IPPrefix.string($0) }
            // 系统代理这条路上的拒绝同样要能在「最近请求」里看到。
            RequestLog.shared.noteRejected(host: host, port: port, rule: nil,
                                           policy: effective.rawValue,
                                           proto: "TCP",
                                           localAddress: localAddress,
                                           remoteAddress: rejectedIP ?? host,
                                           country: rejectedIP.flatMap { StreamProxyEngine.countryText(for: $0) },
                                           isLocalProxy: true)
            if let srcPort, srcPort > 0, HelperProcessLookup.cached(sourcePort: srcPort, proto: 6) == nil {
                _ = await HelperProcessLookup.lookupAsync(sourcePort: srcPort, proto: 6, timeoutMilliseconds: 100)
            }
            throw LocalProxyError.rejected(effective)
        }
    }

    /// 计算本地代理请求的初始对端地址与国家代码；若仅有域名尚未解析，则在后台异步解析后回填 RequestLog（零阻塞建连）。
    func initialRemoteAndCountry(host: String, realIP: UInt32?) -> (remote: String, country: String?, needsResolve: Bool) {
        if let ip = realIP ?? IPPrefix.parseIP(host) {
            let ipStr = IPPrefix.string(ip)
            return (ipStr, StreamProxyEngine.countryText(for: ipStr), false)
        }
        return (host, StreamProxyEngine.countryText(for: host), true)
    }

    func backfillRemoteInfoIfNeeded(reqID: UUID, host: String, needsResolve: Bool) {
        guard needsResolve else { return }
        Task.detached(priority: .utility) { [weak self] in
            guard let self, let ip = await self.resolvedIP(for: host) else { return }
            let ipStr = IPPrefix.string(ip)
            let country = StreamProxyEngine.countryText(for: ipStr)
            RequestLog.shared.setRemoteInfo(reqID, remoteAddress: ipStr, country: country)
        }
    }

    func openUpstream(host: String, port: UInt16,
                              userAgent: String? = nil,
                              inType: String? = nil,
                              inPort: UInt16? = nil) async throws -> ByteStream {
        try await openUpstreamWithMeta(host: host, port: port,
                                       userAgent: userAgent,
                                       inType: inType,
                                       inPort: inPort).stream
    }

    /// 与 `openUpstream` 同一判定，但直接返回 `ProxyStream`。
    ///
    /// MITM 的上游 TLS 只接受 ProxyStream；走 ByteStream 再包回去会多两层适配，
    /// 真实环境里出现过「上游 TLS 握手 12s 超时」——数据被卡在适配层。
    func openUpstreamStream(host: String, port: UInt16,
                                    userAgent: String? = nil,
                                    inType: String? = nil,
                                    inPort: UInt16? = nil) async throws -> ProxyStream {
        switch try await plan(host: host, port: port, userAgent: userAgent,
                              inType: inType, inPort: inPort) {
        case .direct:
            return try await directStream(host: host, port: port)
        case .stream(let policy, let group, let ip):
            return try await dialStreamProxy(policy: policy, host: host, port: port,
                                             group: group, realIP: ip)
        }
    }

    func directStream(host: String, port: UInt16) async throws -> ProxyStream {
        try await withCheckedThrowingContinuation { cont in
            DirectEgress.dial(host: host, port: port, queue: .global()) { result in
                cont.resume(with: result)
            }
        }
    }

    func dialStreamProxy(policy: String, host: String, port: UInt16,
                         group: String? = nil, realIP: UInt32? = nil) async throws -> ProxyStream {
        let dialHost = HostsResolver.proxyTargetHost(for: host)
        let asn = realIP.flatMap { GeoIPStore.shared.autonomousSystem(of: $0)?.number }
        guard let initialDialer = DialerRegistry.shared.dialer(for: policy) else {
            Diag.log("proxy", "策略「\(policy)」没有原生实现；该应用请走 TUN")
            throw LocalProxyError.noDialer
        }

        // 若未开启 Smart 故障转移，保持简单单路拨号。
        guard let group else {
            let start = Date()
            do {
                let stream: ProxyStream = try await withCheckedThrowingContinuation { cont in
                    initialDialer.connect(host: dialHost, port: port, queue: .global()) { result in
                        cont.resume(with: result)
                    }
                }
                _ = start
                return stream
            } catch {
                LatencyStore.shared.recordFailure(policy, host: host, asn: asn)
                throw error
            }
        }

        // 支持 Smart 组并发竞速备份（Backup Connector）：主节点慢握手时并行拉起备用节点。
        final class LocalDialRace: @unchecked Sendable {
            private let lock = NSLock()
            private let host: String
            private let port: UInt16
            private let group: String
            private let realIP: UInt32?
            private let asn: UInt64?
            private let nextFailover: @Sendable (String, String?, UInt32?, Set<String>) -> String?
            private let cont: CheckedContinuation<ProxyStream, Error>
            private let queue = DispatchQueue.global(qos: .userInitiated)
            private var tried: Set<String> = []
            private var inFlight = 0
            private var retriesUsed = 0
            private let maxRetries = 2
            private var settled = false
            private var slowTimer: DispatchWorkItem?
            private var lastError: Error = LocalProxyError.noDialer

            init(host: String, port: UInt16, group: String, realIP: UInt32?, asn: UInt64?,
                 nextFailover: @escaping @Sendable (String, String?, UInt32?, Set<String>) -> String?,
                 cont: CheckedContinuation<ProxyStream, Error>) {
                self.host = host
                self.port = port
                self.group = group
                self.realIP = realIP
                self.asn = asn
                self.nextFailover = nextFailover
                self.cont = cont
            }

            private func cancelSlowTimer() {
                lock.lock()
                let t = slowTimer
                slowTimer = nil
                lock.unlock()
                t?.cancel()
            }

            func launch(policyName: String, dialer: any ProxyDialer, isPrimary: Bool) {
                let attemptStart = Date()
                let shouldStart: Bool = {
                    lock.lock(); defer { lock.unlock() }
                    guard !settled else { return false }
                    tried.insert(policyName)
                    inFlight += 1
                    return true
                }()
                guard shouldStart else { return }

                if isPrimary {
                    let thresholdSec: TimeInterval = {
                        if let expected = LatencyStore.shared.expectedConnectLatency(for: policyName) {
                            return min(3.0, max(0.35, expected * 1.8 + 0.15))
                        }
                        return 1.5
                    }()
                    let timer = DispatchWorkItem { [weak self] in
                        guard let self else { return }
                        let excluding: Set<String>? = {
                            self.lock.lock(); defer { self.lock.unlock() }
                            guard !self.settled, self.retriesUsed < self.maxRetries else { return nil }
                            return self.tried
                        }()
                        guard let excluding,
                              let nextPolicy = self.nextFailover(self.group, self.host, self.realIP, excluding),
                              let nextDialer = DialerRegistry.shared.dialer(for: nextPolicy) else {
                            return
                        }
                        let reserved: Bool = {
                            self.lock.lock(); defer { self.lock.unlock() }
                            guard !self.settled, self.retriesUsed < self.maxRetries else { return false }
                            self.retriesUsed += 1
                            return true
                        }()
                        guard reserved else { return }
                        Diag.log("proxy", "[本地代理] smart 并发竞速备份（>\(String(format: "%.1f", thresholdSec))s）\(self.host):\(self.port) \(policyName) → \(nextPolicy)")
                        self.launch(policyName: nextPolicy, dialer: nextDialer, isPrimary: false)
                    }
                    lock.lock()
                    slowTimer = timer
                    lock.unlock()
                    queue.asyncAfter(deadline: .now() + thresholdSec, execute: timer)
                }

                dialer.connect(host: host, port: port, queue: queue) { [self] result in
                    if isPrimary { self.cancelSlowTimer() }
                    switch result {
                    case .success(let stream):
                        let won: Bool = {
                            self.lock.lock(); defer { self.lock.unlock() }
                            self.inFlight = max(0, self.inFlight - 1)
                            if self.settled { return false }
                            self.settled = true
                            return true
                        }()
                        guard won else {
                            stream.cancel()
                            return
                        }
                        self.cancelSlowTimer()
                        self.cont.resume(returning: stream)
                    case .failure(let error):
                        LatencyStore.shared.recordFailure(policyName, host: self.host, asn: self.asn)
                        enum Action { case ignore, retry(Set<String>), waitOthers, giveUp }
                        let action: Action = {
                            self.lock.lock(); defer { self.lock.unlock() }
                            self.lastError = error
                            self.inFlight = max(0, self.inFlight - 1)
                            if self.settled { return .ignore }
                            if self.retriesUsed < self.maxRetries {
                                self.retriesUsed += 1
                                return .retry(self.tried)
                            }
                            if self.inFlight > 0 { return .waitOthers }
                            self.settled = true
                            return .giveUp
                        }()
                        switch action {
                        case .retry(let excluding):
                            if let nextPolicy = self.nextFailover(self.group, self.host, self.realIP, excluding),
                               let nextDialer = DialerRegistry.shared.dialer(for: nextPolicy) {
                                Diag.log("proxy", "[本地代理] smart 透明故障转移 \(self.host):\(self.port) \(policyName) → \(nextPolicy)")
                                self.launch(policyName: nextPolicy, dialer: nextDialer, isPrimary: false)
                                return
                            }
                            let finalErr: Error? = {
                                self.lock.lock(); defer { self.lock.unlock() }
                                if self.settled { return nil }
                                if self.inFlight > 0 { return nil }
                                self.settled = true
                                return self.lastError
                            }()
                            if let finalErr {
                                self.cancelSlowTimer()
                                self.cont.resume(throwing: finalErr)
                            }
                        case .giveUp:
                            self.cancelSlowTimer()
                            self.cont.resume(throwing: error)
                        case .waitOthers, .ignore:
                            break
                        }
                    }
                }
            }
        }

        return try await withCheckedThrowingContinuation { cont in
            let race = LocalDialRace(
                host: dialHost, port: port, group: group, realIP: realIP, asn: asn,
                nextFailover: { [weak self] g, d, ip, excl in
                    self?.nextSmartFailover(group: g, domain: d, realIP: ip, excluding: excl)
                },
                cont: cont)
            race.launch(policyName: policy, dialer: initialDialer, isPrimary: true)
        }
    }

    func dialStream(policy: String, host: String, port: UInt16,
                    group: String? = nil, realIP: UInt32? = nil) async throws -> ByteStream {
        let stream = try await dialStreamProxy(
            policy: policy, host: host, port: port, group: group, realIP: realIP)
        return ProxyStreamBridge(stream: stream)
    }

    /// 直连物理网卡。
    ///
    /// 必须走 `DirectEgress`：它显式 `requiredInterface = 物理网卡`。
    /// 这里直接用 `NWConnection(.tcp)` 在 full/proxyFirst 模式会按普通
    /// 路由表走，可能被自己的 utun 吸回来，与 TUN 路径的直连语义不同。
    func direct(host: String, port: UInt16) async throws -> ByteStream {
        try await withCheckedThrowingContinuation { cont in
            DirectEgress.dial(host: host, port: port, queue: .global()) { result in
                switch result {
                case .success(let stream):
                    cont.resume(returning: ProxyStreamBridge(stream: stream))
                case .failure(let error):
                    cont.resume(throwing: error)
                }
            }
        }
    }
}

// MARK: - 失败到客户端状态码的映射（product decision，见 ARCHITECTURE「proxyFirst + L3」）

extension LocalProxyServer {
    /// HTTP(S) 本地代理的响应行。
    ///
    /// - `.rejected`（规则 REJECT）与 `.needsTunnel`（目标归属 wg/ts/zt/et/
    ///   openvpn/masque-L3 等隧道引擎，流式路径无法接管）都回 **403**：
    ///   这是「明确告诉客户端不接管」，不是上游故障；502 会让客户端当成
    ///   瞬时错误反复重试，反而更糟。
    /// - 其它失败（`badRequest` / `noDialer` / 拨号失败）回 **502**。
    static func httpStatus(for error: Error) -> String {
        switch error as? LocalProxyError {
        case .rejected, .needsTunnel: return "403 Forbidden"
        default: return "502 Bad Gateway"
        }
    }

    /// SOCKS5 的 REP 字段：0x02 = connection not allowed by ruleset（同 403 语义），
    /// 0x04 = host unreachable（其它失败）。
    static func socks5Reply(for error: Error) -> UInt8 {
        switch error as? LocalProxyError {
        case .rejected, .needsTunnel: return 0x02
        default: return 0x04
        }
    }
}
