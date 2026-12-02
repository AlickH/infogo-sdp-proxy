import Darwin
import Foundation

/// Tailscale 本地 MagicDNS 应答器（拦截发往 `100.100.100.100:53` 的 UDP DNS 包）。
///
/// 支持：
/// - 查询本机与所有 tailnet 对端的短名与 FQDN（`host` / `host.<tailnet>`）
/// - A (IPv4) 与 AAAA (IPv6) 记录应答
/// - `preferIPv6`：双栈域名优先返回 IPv6（当收到 A 查询且对端有 IPv6 时可按策略配置）
final class TSMagicDNS: @unchecked Sendable {
    static let magicDNSIPv4: UInt32 = (100 << 24) | (100 << 16) | (100 << 8) | 100

    struct Record: Sendable {
        let ipv4: [UInt32]
        let ipv6: [Data] // 16-byte network order
    }

    private let lock = NSLock()
    private var records: [String: Record] = [:]
    private var suffix: String = ""
    private var preferIPv6: Bool = false

    func update(suffix: String, entries: [(name: String, ips: [String])], preferIPv6: Bool) {
        let normSuffix = suffix.trimmingCharacters(in: CharacterSet(charactersIn: ".")).lowercased()
        var map: [String: Record] = [:]
        for item in entries {
            let fqdn = item.name.trimmingCharacters(in: CharacterSet(charactersIn: ".")).lowercased()
            guard !fqdn.isEmpty else { continue }
            var v4: [UInt32] = []
            var v6: [Data] = []
            for raw in item.ips {
                let ip = raw.split(separator: "/").first.map(String.init) ?? raw
                var a4 = in_addr()
                if ip.withCString({ inet_pton(AF_INET, $0, &a4) }) == 1 {
                    v4.append(UInt32(bigEndian: a4.s_addr))
                    continue
                }
                var a6 = in6_addr()
                if ip.withCString({ inet_pton(AF_INET6, $0, &a6) }) == 1 {
                    v6.append(withUnsafeBytes(of: &a6) { Data($0) })
                }
            }
            guard !v4.isEmpty || !v6.isEmpty else { continue }
            let rec = Record(ipv4: v4, ipv6: v6)
            map[fqdn] = rec
            if !normSuffix.isEmpty, fqdn.hasSuffix("." + normSuffix) {
                let short = String(fqdn.dropLast(normSuffix.count + 1))
                if !short.isEmpty { map[short] = rec }
            }
        }
        lock.lock()
        self.suffix = normSuffix
        self.records = map
        self.preferIPv6 = preferIPv6
        lock.unlock()
    }

    /// 如果 `ipPacket` 是发往 `100.100.100.100:53` 的 UDP DNS 查询，直接构造完整的 IPv4/UDP 应答包返回；
    /// 否则返回 nil，交由常规隧道流程处理。
    func handleOutboundPacket(_ ipPacket: Data) -> Data? {
        guard ipPacket.count >= 28 else { return nil }
        let base = ipPacket.startIndex
        guard (ipPacket[base] >> 4) == 4 else { return nil }
        let ihl = Int(ipPacket[base] & 0x0F) * 4
        guard ihl >= 20, ipPacket.count >= ihl + 8 + 12 else { return nil }
        guard ipPacket[base + 9] == 17 else { return nil } // UDP

        let dstIP = readBE32(ipPacket, base + 16)
        guard dstIP == Self.magicDNSIPv4 else { return nil }
        let dstPort = readBE16(ipPacket, base + ihl + 2)
        guard dstPort == 53 else { return nil }

        let srcIP = readBE32(ipPacket, base + 12)
        let srcPort = readBE16(ipPacket, base + ihl)
        let dnsQuery = Data(ipPacket[(base + ihl + 8)..<ipPacket.endIndex])
        guard let dnsReply = buildDNSReply(for: dnsQuery) else { return nil }

        // 构造回包：src=100.100.100.100:53 → dst=srcIP:srcPort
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

    private func buildDNSReply(for query: Data) -> Data? {
        guard query.count >= 12 else { return nil }
        let base = query.startIndex
        let txID = readBE16(query, base)
        let flags = readBE16(query, base + 2)
        let qdCount = readBE16(query, base + 4)
        guard qdCount >= 1 else { return nil }

        var off = base + 12
        var labels: [String] = []
        while off < query.endIndex {
            let len = Int(query[off])
            off += 1
            if len == 0 { break }
            guard (len & 0xC0) == 0, off + len <= query.endIndex else { return nil }
            if let s = String(data: query[off..<(off + len)], encoding: .utf8) {
                labels.append(s)
            }
            off += len
        }
        guard off + 4 <= query.endIndex else { return nil }
        let qtype = readBE16(query, off)
        let qclass = readBE16(query, off + 2)
        let questionEnd = off + 4
        let qname = labels.joined(separator: ".").lowercased()

        lock.lock()
        let rec = records[qname]
        lock.unlock()

        var answers = Data()
        var anCount: UInt16 = 0
        let rcode: UInt16

        if let rec {
            rcode = 0 // NOERROR
            if qtype == 1 { // A
                for v4 in rec.ipv4 {
                    appendBE16(&answers, 0xC00C) // pointer to question name
                    appendBE16(&answers, 1)      // TYPE A
                    appendBE16(&answers, 1)      // CLASS IN
                    appendBE32(&answers, 60)     // TTL 60s
                    appendBE16(&answers, 4)
                    appendBE32(&answers, v4)
                    anCount += 1
                }
            } else if qtype == 28 { // AAAA
                for v6 in rec.ipv6 {
                    appendBE16(&answers, 0xC00C)
                    appendBE16(&answers, 28)     // TYPE AAAA
                    appendBE16(&answers, 1)
                    appendBE32(&answers, 60)
                    appendBE16(&answers, 16)
                    answers.append(v6)
                    anCount += 1
                }
            }
        } else {
            rcode = 3 // NXDOMAIN
        }

        var resp = Data(capacity: (questionEnd - base) + answers.count)
        appendBE16(&resp, txID)
        let rd = flags & 0x0100
        appendBE16(&resp, 0x8400 | rd | rcode) // QR=1, AA=1
        appendBE16(&resp, 1)                   // QDCOUNT
        appendBE16(&resp, anCount)             // ANCOUNT
        appendBE16(&resp, 0)                   // NSCOUNT
        appendBE16(&resp, 0)                   // ARCOUNT
        resp.append(query[(base + 12)..<questionEnd])
        resp.append(answers)
        _ = qclass
        return resp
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
