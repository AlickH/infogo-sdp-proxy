import Darwin
import Foundation

/// Tailscale 入站访问控制（对齐官方 `wgengine/filter`）：
/// - 支持 IPv4 与 IPv6 五元组状态过滤（本机主动发起会话对应的回包始终放行）
/// - 支持 `allow-peer-access`（`ShieldsUp`）总开关
/// - 支持控制面下发的 `MapResponse.PacketFilter` ACL 规则校验（源 IP/CIDR/IP 段、目标 IP/端口段、协议号）
final class TSInboundFilter: @unchecked Sendable {
    private enum IPAddr: Hashable, Comparable {
        case v4(UInt32)
        case v6(UInt64, UInt64) // high, low (host byte order)

        static func < (lhs: IPAddr, rhs: IPAddr) -> Bool {
            switch (lhs, rhs) {
            case let (.v4(a), .v4(b)): return a < b
            case let (.v6(ah, al), .v6(bh, bl)): return ah != bh ? ah < bh : al < bl
            case (.v4, .v6): return true
            case (.v6, .v4): return false
            }
        }
    }

    private struct FlowKey: Hashable {
        let proto: UInt8
        let localIP: IPAddr
        let localPort: UInt16
        let remoteIP: IPAddr
        let remotePort: UInt16
    }

    private enum IPMatcher: Sendable {
        case any
        case v4Range(UInt32, UInt32)
        case v6Range(UInt64, UInt64, UInt64, UInt64) // loHi, loLo, hiHi, hiLo

        func matches(_ ip: IPAddr) -> Bool {
            switch (self, ip) {
            case (.any, _): return true
            case let (.v4Range(lo, hi), .v4(v)): return v >= lo && v <= hi
            case let (.v6Range(lhi, llo, hhi, hlo), .v6(vh, vl)):
                let geLo = (vh > lhi) || (vh == lhi && vl >= llo)
                let leHi = (vh < hhi) || (vh == hhi && vl <= hlo)
                return geLo && leHi
            default:
                return false
            }
        }

        static func parse(_ spec: String) -> IPMatcher? {
            let s = spec.trimmingCharacters(in: .whitespaces)
            if s == "*" || s == "0.0.0.0/0" || s == "::/0" { return .any }
            if s.hasPrefix("cap:") { return nil }
            if let dash = s.firstIndex(of: "-") {
                let a = String(s[..<dash])
                let b = String(s[s.index(after: dash)...])
                guard let ipA = parseAddr(a), let ipB = parseAddr(b) else { return nil }
                switch (ipA, ipB) {
                case let (.v4(x), .v4(y)): return .v4Range(min(x, y), max(x, y))
                case let (.v6(xh, xl), .v6(yh, yl)):
                    return ipA <= ipB ? .v6Range(xh, xl, yh, yl) : .v6Range(yh, yl, xh, xl)
                default: return nil
                }
            }
            if let slash = s.firstIndex(of: "/") {
                let ipStr = String(s[..<slash])
                guard let prefix = Int(s[s.index(after: slash)...]),
                      let addr = parseAddr(ipStr) else { return nil }
                switch addr {
                case let .v4(v):
                    let p = max(0, min(prefix, 32))
                    let mask: UInt32 = p == 0 ? 0 : (UInt32.max << (32 - p))
                    let lo = v & mask
                    let hi = lo | ~mask
                    return .v4Range(lo, hi)
                case let .v6(hi, lo):
                    let p = max(0, min(prefix, 128))
                    let maskHi: UInt64 = p == 0 ? 0 : (p >= 64 ? UInt64.max : (UInt64.max << (64 - p)))
                    let maskLo: UInt64 = p <= 64 ? 0 : (p >= 128 ? UInt64.max : (UInt64.max << (128 - p)))
                    let netHi = hi & maskHi
                    let netLo = lo & maskLo
                    return .v6Range(netHi, netLo, netHi | ~maskHi, netLo | ~maskLo)
                }
            }
            guard let addr = parseAddr(s) else { return nil }
            switch addr {
            case let .v4(v): return .v4Range(v, v)
            case let .v6(h, l): return .v6Range(h, l, h, l)
            }
        }

        private static func parseAddr(_ s: String) -> IPAddr? {
            var a4 = in_addr()
            if s.withCString({ inet_pton(AF_INET, $0, &a4) }) == 1 {
                return .v4(UInt32(bigEndian: a4.s_addr))
            }
            var a6 = in6_addr()
            if s.withCString({ inet_pton(AF_INET6, $0, &a6) }) == 1 {
                return withUnsafeBytes(of: &a6) { raw -> IPAddr in
                    let b = Array(raw)
                    let hi = (UInt64(b[0]) << 56) | (UInt64(b[1]) << 48) | (UInt64(b[2]) << 40) | (UInt64(b[3]) << 32)
                        | (UInt64(b[4]) << 24) | (UInt64(b[5]) << 16) | (UInt64(b[6]) << 8) | UInt64(b[7])
                    let lo = (UInt64(b[8]) << 56) | (UInt64(b[9]) << 48) | (UInt64(b[10]) << 40) | (UInt64(b[11]) << 32)
                        | (UInt64(b[12]) << 24) | (UInt64(b[13]) << 16) | (UInt64(b[14]) << 8) | UInt64(b[15])
                    return .v6(hi, lo)
                }
            }
            return nil
        }
    }

    private struct CompiledDst: Sendable {
        let ip: IPMatcher
        let firstPort: UInt16
        let lastPort: UInt16
    }

    private struct CompiledRule: Sendable {
        let srcs: [IPMatcher]
        let dsts: [CompiledDst]
        let protos: Set<UInt8> // empty = TCP(6) + UDP(17) + ICMPv4(1) + ICMPv6(58)
    }

    private struct ParsedPacket {
        let proto: UInt8
        let srcIP: IPAddr
        let dstIP: IPAddr
        let srcPort: UInt16
        let dstPort: UInt16
        let hasPorts: Bool
    }

    private let lock = NSLock()
    private var allowPeerAccess: Bool
    private var hasPacketFilter = false
    private var compiledRules: [CompiledRule] = []
    private var outboundFlows: [FlowKey: Date] = [:]
    private var lastActivityAt = Date()

    init(allowPeerAccess: Bool = true) {
        self.allowPeerAccess = allowPeerAccess
    }

    func setAllowPeerAccess(_ allow: Bool) {
        lock.lock()
        allowPeerAccess = allow
        lock.unlock()
    }

    /// 更新控制面下发的 `PacketFilter`（遵循 CapVer >= 6 语义：nil 表示保持不变；空数组表示默认拒绝所有新入站）。
    func updatePacketFilter(_ rules: [TSControlTypes.FilterRule]?) {
        guard let rules else { return }
        var compiled: [CompiledRule] = []
        compiled.reserveCapacity(rules.count)
        for r in rules {
            let srcs = (r.SrcIPs ?? []).compactMap(IPMatcher.parse)
            guard !srcs.isEmpty else { continue }
            let dsts: [CompiledDst] = (r.DstPorts ?? []).compactMap { dp in
                guard let m = IPMatcher.parse(dp.IP ?? "*") else { return nil }
                return CompiledDst(ip: m, firstPort: dp.Ports?.First ?? 0, lastPort: dp.Ports?.Last ?? 65535)
            }
            guard !dsts.isEmpty else { continue }
            var protos = Set<UInt8>()
            for p in (r.IPProto ?? []) where p >= 0 && p <= 255 {
                protos.insert(UInt8(p))
            }
            compiled.append(CompiledRule(srcs: srcs, dsts: dsts, protos: protos))
        }
        lock.lock()
        hasPacketFilter = true
        compiledRules = compiled
        lock.unlock()
    }

    var lastActivity: Date {
        lock.lock(); defer { lock.unlock() }
        return lastActivityAt
    }

    func touchActivity() {
        lock.lock(); lastActivityAt = Date(); lock.unlock()
    }

    /// 记录本机发往对端的出向包，确保对应回包在关闭 `allowPeerAccess` 或启用 `PacketFilter` 时正常放行。
    func recordOutbound(_ ipPacket: Data) {
        lock.lock()
        lastActivityAt = Date()
        let needTrack = !allowPeerAccess || hasPacketFilter
        lock.unlock()
        guard needTrack, let parsed = parsePacket(ipPacket), parsed.hasPorts else { return }

        let key = FlowKey(
            proto: parsed.proto,
            localIP: parsed.srcIP,
            localPort: parsed.srcPort,
            remoteIP: parsed.dstIP,
            remotePort: parsed.dstPort
        )
        lock.lock()
        outboundFlows[key] = Date()
        if outboundFlows.count > 4096 {
            let cutoff = Date().addingTimeInterval(-120)
            outboundFlows = outboundFlows.filter { $0.value > cutoff }
        }
        lock.unlock()
    }

    /// 校验来自对端的入站包是否放行（支持 IPv4 与 IPv6）。
    func shouldAllowInbound(_ ipPacket: Data) -> Bool {
        lock.lock()
        lastActivityAt = Date()
        let allowAll = allowPeerAccess
        let filterEnabled = hasPacketFilter
        let rules = compiledRules
        lock.unlock()

        if allowAll && !filterEnabled {
            return true
        }

        guard let parsed = parsePacket(ipPacket) else { return allowAll }

        // 1. 已建立出向会话的回包无条件放行（对齐 wgengine/filter 状态跟踪）
        if parsed.hasPorts {
            let key = FlowKey(
                proto: parsed.proto,
                localIP: parsed.dstIP,
                localPort: parsed.dstPort,
                remoteIP: parsed.srcIP,
                remotePort: parsed.srcPort
            )
            let ttl: TimeInterval = parsed.proto == 6 ? 3600 : 180
            lock.lock()
            let isReturn = outboundFlows[key].map { Date().timeIntervalSince($0) < ttl } ?? false
            if isReturn { outboundFlows[key] = Date() }
            lock.unlock()
            if isReturn { return true }
        }

        // 2. ShieldsUp（关闭「允许对端访问」）阻断所有非回包入站
        guard allowAll else { return false }

        // 3. 若未收到控制面 PacketFilter，则放行；否则严格按 ACL 规则匹配
        guard filterEnabled else { return true }

        // ICMP Echo Reply (type 0 for v4, type 129 for v6) 属于本机 ping 回包，放行
        if isICMPEchoReply(ipPacket, proto: parsed.proto) {
            return true
        }

        return matchesPacketFilter(parsed, rules: rules)
    }

    private func matchesPacketFilter(_ pkt: ParsedPacket, rules: [CompiledRule]) -> Bool {
        for rule in rules {
            if !rule.protos.isEmpty {
                guard rule.protos.contains(pkt.proto) else { continue }
            } else {
                guard pkt.proto == 6 || pkt.proto == 17 || pkt.proto == 1 || pkt.proto == 58 else { continue }
            }
            guard rule.srcs.contains(where: { $0.matches(pkt.srcIP) }) else { continue }
            for dst in rule.dsts {
                guard dst.ip.matches(pkt.dstIP) else { continue }
                if pkt.hasPorts {
                    if pkt.dstPort >= dst.firstPort && pkt.dstPort <= dst.lastPort {
                        return true
                    }
                } else {
                    // ICMP 等无端口协议：仅匹配通配端口段（0..65535）
                    if dst.firstPort == 0 && dst.lastPort == 65535 {
                        return true
                    }
                }
            }
        }
        return false
    }

    private func isICMPEchoReply(_ pkt: Data, proto: UInt8) -> Bool {
        guard pkt.count >= 20 else { return false }
        let base = pkt.startIndex
        let ver = pkt[base] >> 4
        if ver == 4 && proto == 1 {
            let ihl = Int(pkt[base] & 0x0F) * 4
            guard pkt.count > ihl else { return false }
            return pkt[base + ihl] == 0 // ICMPv4 Echo Reply
        }
        if ver == 6 && proto == 58 {
            guard pkt.count > 40 else { return false }
            return pkt[base + 40] == 129 // ICMPv6 Echo Reply
        }
        return false
    }

    private func parsePacket(_ pkt: Data) -> ParsedPacket? {
        guard pkt.count >= 20 else { return nil }
        let base = pkt.startIndex
        let ver = pkt[base] >> 4
        if ver == 4 {
            let ihl = Int(pkt[base] & 0x0F) * 4
            guard ihl >= 20, pkt.count >= ihl else { return nil }
            let proto = pkt[base + 9]
            let srcIP = IPAddr.v4(readBE32(pkt, base + 12))
            let dstIP = IPAddr.v4(readBE32(pkt, base + 16))
            if (proto == 6 || proto == 17), pkt.count >= ihl + 4 {
                return ParsedPacket(
                    proto: proto,
                    srcIP: srcIP,
                    dstIP: dstIP,
                    srcPort: readBE16(pkt, base + ihl),
                    dstPort: readBE16(pkt, base + ihl + 2),
                    hasPorts: true
                )
            }
            return ParsedPacket(proto: proto, srcIP: srcIP, dstIP: dstIP, srcPort: 0, dstPort: 0, hasPorts: false)
        } else if ver == 6 {
            guard pkt.count >= 40 else { return nil }
            let proto = pkt[base + 6]
            let srcIP = IPAddr.v6(readBE64(pkt, base + 8), readBE64(pkt, base + 16))
            let dstIP = IPAddr.v6(readBE64(pkt, base + 24), readBE64(pkt, base + 32))
            if (proto == 6 || proto == 17), pkt.count >= 44 {
                return ParsedPacket(
                    proto: proto,
                    srcIP: srcIP,
                    dstIP: dstIP,
                    srcPort: readBE16(pkt, base + 40),
                    dstPort: readBE16(pkt, base + 42),
                    hasPorts: true
                )
            }
            return ParsedPacket(proto: proto, srcIP: srcIP, dstIP: dstIP, srcPort: 0, dstPort: 0, hasPorts: false)
        }
        return nil
    }

    private func readBE16(_ d: Data, _ i: Int) -> UInt16 {
        (UInt16(d[i]) << 8) | UInt16(d[i + 1])
    }

    private func readBE32(_ d: Data, _ i: Int) -> UInt32 {
        (UInt32(d[i]) << 24) | (UInt32(d[i + 1]) << 16) | (UInt32(d[i + 2]) << 8) | UInt32(d[i + 3])
    }

    private func readBE64(_ d: Data, _ i: Int) -> UInt64 {
        (UInt64(readBE32(d, i)) << 32) | UInt64(readBE32(d, i + 4))
    }
}
