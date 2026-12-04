import Darwin
import Foundation

/// Tailscale 本地 MagicDNS 应答器（拦截发往 `100.100.100.100:53` 的 UDP DNS 包）。
///
/// 支持：
/// - 查询本机与所有 tailnet 对端的短名与 FQDN（`host` / `host.<tailnet>`）
/// - A (IPv4) / AAAA (IPv6) / PTR (反向解析 `*.in-addr.arpa`) 应答
/// - 控制面 `DNSConfig.ExtraRecords` 自定义静态记录
/// - `preferIPv6`：双栈节点在 A 查询时返回 NODATA 引导客户端优先使用 IPv6（单栈 IPv4 节点不受影响）
/// - `DNSConfig.Routes`（Split DNS）与 `DNSConfig.Resolvers`（全局上游）异步直连转发（通过 `DirectUDPTransport` 绕过 utun）
final class TSMagicDNS: @unchecked Sendable {
    static let magicDNSIPv4: UInt32 = (100 << 24) | (100 << 16) | (100 << 8) | 100

    struct Record: Sendable {
        let ipv4: [UInt32]
        let ipv6: [Data] // 16-byte network order
    }

    private let lock = NSLock()
    private var records: [String: Record] = [:]
    private var ptrByIPv4: [UInt32: String] = [:]
    private var suffix: String = ""
    private var preferIPv6: Bool = false
    private var splitRoutes: [(suffix: String, resolvers: [(host: String, port: UInt16)])] = []
    private var globalResolvers: [(host: String, port: UInt16)] = []
    private var asyncReplyHandler: (@Sendable (Data) -> Void)?
    private let forwardQueue = DispatchQueue(label: "com.alick.flame.ts.dns.fwd", qos: .userInitiated, attributes: .concurrent)

    func setAsyncReplyHandler(_ handler: (@Sendable (Data) -> Void)?) {
        lock.lock()
        asyncReplyHandler = handler
        lock.unlock()
    }

    func update(suffix: String,
                entries: [(name: String, ips: [String])],
                preferIPv6: Bool,
                dnsConfig: TSControlTypes.DNSConfig? = nil) {
        let normSuffix = suffix.trimmingCharacters(in: CharacterSet(charactersIn: ".")).lowercased()
        var map: [String: Record] = [:]
        var ptrs: [UInt32: String] = [:]

        func mergeRecord(name rawName: String, v4: [UInt32], v6: [Data]) {
            let key = rawName.trimmingCharacters(in: CharacterSet(charactersIn: ".")).lowercased()
            guard !key.isEmpty, (!v4.isEmpty || !v6.isEmpty) else { return }
            if let old = map[key] {
                var mv4 = old.ipv4
                for a in v4 where !mv4.contains(a) { mv4.append(a) }
                var mv6 = old.ipv6
                for a in v6 where !mv6.contains(a) { mv6.append(a) }
                map[key] = Record(ipv4: mv4, ipv6: mv6)
            } else {
                map[key] = Record(ipv4: v4, ipv6: v6)
            }
        }

        for item in entries {
            let fqdn = item.name.trimmingCharacters(in: CharacterSet(charactersIn: ".")).lowercased()
            guard !fqdn.isEmpty else { continue }
            var v4: [UInt32] = []
            var v6: [Data] = []
            for raw in item.ips {
                let ip = raw.split(separator: "/").first.map(String.init) ?? raw
                var a4 = in_addr()
                if ip.withCString({ inet_pton(AF_INET, $0, &a4) }) == 1 {
                    let hostOrder = UInt32(bigEndian: a4.s_addr)
                    v4.append(hostOrder)
                    if ptrs[hostOrder] == nil { ptrs[hostOrder] = fqdn }
                    continue
                }
                var a6 = in6_addr()
                if ip.withCString({ inet_pton(AF_INET6, $0, &a6) }) == 1 {
                    v6.append(withUnsafeBytes(of: &a6) { Data($0) })
                }
            }
            guard !v4.isEmpty || !v6.isEmpty else { continue }
            mergeRecord(name: fqdn, v4: v4, v6: v6)
            if !normSuffix.isEmpty, fqdn.hasSuffix("." + normSuffix) {
                let short = String(fqdn.dropLast(normSuffix.count + 1))
                if !short.isEmpty { mergeRecord(name: short, v4: v4, v6: v6) }
            }
        }

        // 合并控制面下发的 ExtraRecords（A / AAAA）
        if let extras = dnsConfig?.ExtraRecords {
            for rec in extras {
                let typ = (rec.recordType ?? "").uppercased()
                guard typ.isEmpty || typ == "A" || typ == "AAAA" else { continue }
                guard let name = rec.Name, let rawVal = rec.Value else { continue }
                let val = rawVal.trimmingCharacters(in: .whitespaces)
                var a4 = in_addr()
                if val.withCString({ inet_pton(AF_INET, $0, &a4) }) == 1 {
                    mergeRecord(name: name, v4: [UInt32(bigEndian: a4.s_addr)], v6: [])
                    continue
                }
                var a6 = in6_addr()
                if val.withCString({ inet_pton(AF_INET6, $0, &a6) }) == 1 {
                    let bytes = withUnsafeBytes(of: &a6) { Data($0) }
                    mergeRecord(name: name, v4: [], v6: [bytes])
                }
            }
        }

        // 解析 Split DNS 路由（按后缀长度降序最长匹配）与全局上游解析器
        var routes: [(suffix: String, resolvers: [(host: String, port: UInt16)])] = []
        if let rawRoutes = dnsConfig?.Routes {
            for (domain, list) in rawRoutes {
                let norm = domain.trimmingCharacters(in: CharacterSet(charactersIn: ".")).lowercased()
                let parsed = (list ?? []).compactMap { Self.parseResolverAddr($0.Addr) }
                if !norm.isEmpty && !parsed.isEmpty {
                    routes.append((suffix: norm, resolvers: parsed))
                }
            }
            routes.sort { $0.suffix.count > $1.suffix.count }
        }
        let globals = (dnsConfig?.Resolvers ?? []).compactMap { Self.parseResolverAddr($0.Addr) }

        lock.lock()
        self.suffix = normSuffix
        self.records = map
        self.ptrByIPv4 = ptrs
        self.preferIPv6 = preferIPv6
        self.splitRoutes = routes
        self.globalResolvers = globals
        lock.unlock()
    }

    private static func parseResolverAddr(_ raw: String?) -> (host: String, port: UInt16)? {
        guard let raw else { return nil }
        let s = raw.trimmingCharacters(in: .whitespaces)
        // 仅转发传统 UDP DNS 上游（跳过 DoH https:// URL）
        guard !s.isEmpty, !s.contains("://") else { return nil }
        if let ep = WGEndpoint.parse(s), case let .udp(h, p) = ep {
            return (h, p)
        }
        return (s, 53)
    }

    /// 如果 `ipPacket` 是发往 `100.100.100.100:53` 的 UDP DNS 查询：
    /// - 命中本地 MagicDNS / ExtraRecords / PTR 时直接同步构造回包返回；
    /// - 命中 Split DNS 或配置了全局上游时异步转发并消费该包（返回空 Data 指示已接管？不，改由返回 `Handled` 或直接同步返回 nil 并异步回调）。
    /// 为保持调用简洁：返回 `.some(reply)` 表示立即回注；返回 `.none` 表示非 MagicDNS 流量。
    enum HandleResult {
        case notMagicDNS
        case immediateReply(Data)
        case forwardedAsync
    }

    func handleOutboundPacketResult(_ ipPacket: Data) -> HandleResult {
        guard ipPacket.count >= 28 else { return .notMagicDNS }
        let base = ipPacket.startIndex
        guard (ipPacket[base] >> 4) == 4 else { return .notMagicDNS }
        let ihl = Int(ipPacket[base] & 0x0F) * 4
        guard ihl >= 20, ipPacket.count >= ihl + 8 + 12 else { return .notMagicDNS }
        guard ipPacket[base + 9] == 17 else { return .notMagicDNS } // UDP

        let dstIP = readBE32(ipPacket, base + 16)
        guard dstIP == Self.magicDNSIPv4 else { return .notMagicDNS }
        let dstPort = readBE16(ipPacket, base + ihl + 2)
        guard dstPort == 53 else { return .notMagicDNS }

        let srcIP = readBE32(ipPacket, base + 12)
        let srcPort = readBE16(ipPacket, base + ihl)
        let dnsQuery = Data(ipPacket[(base + ihl + 8)..<ipPacket.endIndex])

        switch resolveLocalOrUpstream(query: dnsQuery) {
        case .reply(let dnsReply):
            return .immediateReply(wrapUDPReply(dnsReply, toSrcIP: srcIP, toSrcPort: srcPort))
        case .forward(let upstream):
            forwardUpstreamAsync(query: dnsQuery, upstream: upstream, toSrcIP: srcIP, toSrcPort: srcPort)
            return .forwardedAsync
        case .drop:
            return .notMagicDNS
        }
    }

    /// 兼容旧签名的便捷封装（本地命中时直接返回应答包）。
    func handleOutboundPacket(_ ipPacket: Data) -> Data? {
        if case let .immediateReply(reply) = handleOutboundPacketResult(ipPacket) {
            return reply
        }
        return nil
    }

    private enum ResolveOutcome {
        case reply(Data)
        case forward((host: String, port: UInt16))
        case drop
    }

    private func resolveLocalOrUpstream(query: Data) -> ResolveOutcome {
        guard query.count >= 12 else { return .drop }
        let base = query.startIndex
        let txID = readBE16(query, base)
        let flags = readBE16(query, base + 2)
        let qdCount = readBE16(query, base + 4)
        guard qdCount >= 1 else { return .drop }

        var off = base + 12
        var labels: [String] = []
        while off < query.endIndex {
            let len = Int(query[off])
            off += 1
            if len == 0 { break }
            guard (len & 0xC0) == 0, off + len <= query.endIndex else { return .drop }
            if let s = String(data: query[off..<(off + len)], encoding: .utf8) {
                labels.append(s)
            }
            off += len
        }
        guard off + 4 <= query.endIndex else { return .drop }
        let qtype = readBE16(query, off)
        let questionEnd = off + 4
        let qname = labels.joined(separator: ".").lowercased()

        lock.lock()
        let rec = records[qname]
        let ptrMap = ptrByIPv4
        let prefV6 = preferIPv6
        let routes = splitRoutes
        let globals = globalResolvers
        let hasAsync = (asyncReplyHandler != nil)
        lock.unlock()

        // 1. PTR 反向解析（d.c.b.a.in-addr.arpa → peer FQDN）
        if qtype == 12, let ip = Self.parseInAddrArpa(qname), let fqdn = ptrMap[ip] {
            let rdata = Self.encodeDNSName(fqdn)
            var answers = Data()
            appendBE16(&answers, 0xC00C)
            appendBE16(&answers, 12)     // TYPE PTR
            appendBE16(&answers, 1)      // CLASS IN
            appendBE32(&answers, 15)     // TTL 15s
            appendBE16(&answers, UInt16(rdata.count))
            answers.append(rdata)
            return .reply(buildHeaderAndBody(txID: txID, flags: flags, rcode: 0, anCount: 1,
                                             question: query[(base + 12)..<questionEnd], answers: answers))
        }

        // 2. 本地 MagicDNS / ExtraRecords 命中
        if let rec {
            var answers = Data()
            var anCount: UInt16 = 0
            if qtype == 1 { // A
                // preferIPv6 开启且对端同时具备 IPv6 时返回 NODATA，引导系统优先使用 IPv6
                let suppressA = prefV6 && !rec.ipv6.isEmpty
                if !suppressA {
                    for v4 in rec.ipv4 {
                        appendBE16(&answers, 0xC00C)
                        appendBE16(&answers, 1)
                        appendBE16(&answers, 1)
                        appendBE32(&answers, 15)
                        appendBE16(&answers, 4)
                        appendBE32(&answers, v4)
                        anCount += 1
                    }
                }
            } else if qtype == 28 { // AAAA
                for v6 in rec.ipv6 {
                    appendBE16(&answers, 0xC00C)
                    appendBE16(&answers, 28)
                    appendBE16(&answers, 1)
                    appendBE32(&answers, 15)
                    appendBE16(&answers, 16)
                    answers.append(v6)
                    anCount += 1
                }
            }
            return .reply(buildHeaderAndBody(txID: txID, flags: flags, rcode: 0, anCount: anCount,
                                             question: query[(base + 12)..<questionEnd], answers: answers))
        }

        // 3. Split DNS 路由匹配或全局上游转发
        if hasAsync {
            for r in routes {
                if qname == r.suffix || qname.hasSuffix("." + r.suffix), let first = r.resolvers.first {
                    return .forward(first)
                }
            }
            if let firstGlobal = globals.first {
                return .forward(firstGlobal)
            }
        }

        // 4. 未命中且无上游 → 返回 NXDOMAIN
        return .reply(buildHeaderAndBody(txID: txID, flags: flags, rcode: 3, anCount: 0,
                                         question: query[(base + 12)..<questionEnd], answers: Data()))
    }

    private func forwardUpstreamAsync(query: Data, upstream: (host: String, port: UInt16),
                                      toSrcIP srcIP: UInt32, toSrcPort srcPort: UInt16) {
        forwardQueue.async { [weak self] in
            guard let self else { return }
            guard let transport = DirectUDPTransport(host: upstream.host, port: upstream.port) else { return }
            defer { transport.close() }
            if transport.send(query, host: upstream.host, port: upstream.port) != nil { return }
            guard let resp = transport.receive(), !resp.payload.isEmpty else { return }
            let ipReply = self.wrapUDPReply(resp.payload, toSrcIP: srcIP, toSrcPort: srcPort)
            self.lock.lock()
            let cb = self.asyncReplyHandler
            self.lock.unlock()
            cb?(ipReply)
        }
    }

    private func buildHeaderAndBody(txID: UInt16, flags: UInt16, rcode: UInt16, anCount: UInt16,
                                    question: Data.SubSequence, answers: Data) -> Data {
        var resp = Data(capacity: 12 + question.count + answers.count)
        appendBE16(&resp, txID)
        let rd = flags & 0x0100
        appendBE16(&resp, 0x8400 | rd | rcode) // QR=1, AA=1
        appendBE16(&resp, 1)
        appendBE16(&resp, anCount)
        appendBE16(&resp, 0)
        appendBE16(&resp, 0)
        resp.append(question)
        resp.append(answers)
        return resp
    }

    private func wrapUDPReply(_ dnsReply: Data, toSrcIP srcIP: UInt32, toSrcPort srcPort: UInt16) -> Data {
        var udp = Data(capacity: 8 + dnsReply.count)
        appendBE16(&udp, 53)
        appendBE16(&udp, srcPort)
        appendBE16(&udp, UInt16(8 + dnsReply.count))
        appendBE16(&udp, 0)
        udp.append(dnsReply)
        let udpCsum = WGNetstack.transportChecksum(
            srcIP: Self.magicDNSIPv4, dstIP: srcIP, proto: 17, segment: udp
        )
        udp[6] = UInt8(udpCsum >> 8)
        udp[7] = UInt8(udpCsum & 0xFF)

        let totalLen = 20 + udp.count
        var ip = Data(capacity: totalLen)
        ip.append(0x45); ip.append(0x00)
        appendBE16(&ip, UInt16(totalLen))
        appendBE16(&ip, UInt16.random(in: 1...UInt16.max))
        appendBE16(&ip, 0x4000)
        ip.append(64); ip.append(17)
        appendBE16(&ip, 0)
        appendBE32(&ip, Self.magicDNSIPv4)
        appendBE32(&ip, srcIP)
        let ipCsum = WGNetstack.checksum(ip)
        ip[10] = UInt8(ipCsum >> 8)
        ip[11] = UInt8(ipCsum & 0xFF)
        ip.append(udp)
        return ip
    }

    private static func parseInAddrArpa(_ qname: String) -> UInt32? {
        let suffix = ".in-addr.arpa"
        guard qname.hasSuffix(suffix) else { return nil }
        let parts = qname.dropLast(suffix.count).split(separator: ".")
        guard parts.count == 4,
              let d = UInt32(parts[0]), d <= 255,
              let c = UInt32(parts[1]), c <= 255,
              let b = UInt32(parts[2]), b <= 255,
              let a = UInt32(parts[3]), a <= 255 else { return nil }
        return (a << 24) | (b << 16) | (c << 8) | d
    }

    private static func encodeDNSName(_ fqdn: String) -> Data {
        var out = Data()
        for label in fqdn.split(separator: ".") {
            let bytes = Array(label.utf8)
            guard !bytes.isEmpty, bytes.count <= 63 else { continue }
            out.append(UInt8(bytes.count))
            out.append(contentsOf: bytes)
        }
        out.append(0)
        return out
    }

    private func readBE16(_ d: Data, _ i: Int) -> UInt16 {
        (UInt16(d[i]) << 8) | UInt16(d[i + 1])
    }

    private func readBE32(_ d: Data, _ i: Int) -> UInt32 {
        (UInt32(d[i]) << 24) | (UInt32(d[i + 1]) << 16) | (UInt32(d[i + 2]) << 8) | UInt32(d[i + 3])
    }

    private func appendBE16(_ d: inout Data, _ v: UInt16) {
        d.append(UInt8(v >> 8)); d.append(UInt8(v & 0xFF))
    }

    private func appendBE32(_ d: inout Data, _ v: UInt32) {
        d.append(UInt8((v >> 24) & 0xFF)); d.append(UInt8((v >> 16) & 0xFF))
        d.append(UInt8((v >> 8) & 0xFF)); d.append(UInt8(v & 0xFF))
    }
}
