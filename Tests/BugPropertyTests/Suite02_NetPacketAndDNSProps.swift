import Foundation
import Network
import FlameShared

// Minimal PhysicalPath stub required by DnsDoTConnection.swift when compiled standalone
final class PhysicalPath: @unchecked Sendable {
    static let shared = PhysicalPath()
    var interface: NWInterface? { nil }
    var defaultIPv4Gateway: String? { nil }
    @discardableResult
    static func bind(_ fd: Int32, family: Int32 = AF_INET) -> Bool { false }
}

@main
struct Suite02Main {
    static func main() {
        let runner = PropRunner(suiteName: "Suite02_NetPacketAndDNS")

        // 1. SourceRewriter: network byte-order identity, RFC 1624 incremental checksum, 0->0xFFFF, IPv4/IPv6 round-trip, fragments
        runner.property(
            "source_rewriter_ipv4_byte_order_and_checksum_round_trip",
            commits: ["bd8d207", "74574b1", "19ddefe", "6cc691b", "6f4d5ac"]
        ) { rng, trials in
            for _ in 0..<trials {
                let src1 = Gen.ipv4Octets(&rng, avoidReserved: true)
                let src2 = Gen.ipv4Octets(&rng, avoidReserved: true)
                let dst1 = Gen.ipv4Octets(&rng, avoidReserved: true)
                let dst2 = Gen.ipv4Octets(&rng, avoidReserved: true)

                let s1Str = "\(src1.0).\(src1.1).\(src1.2).\(src1.3)"
                let s2Str = "\(src2.0).\(src2.1).\(src2.2).\(src2.3)"
                let d2Str = "\(dst2.0).\(dst2.1).\(dst2.2).\(dst2.3)"

                // Byte-order identity invariant (catches 9.0.66.10 bug)
                let srAddr = SourceRewriter.parseAddress(s2Str)
                let ipPfxAddr = IPPrefix.parseIP(s2Str)
                try propAssert(srAddr != nil && srAddr == ipPfxAddr, "SourceRewriter.parseAddress == IPPrefix.parseIP")

                let payload = Array(Gen.arbitraryData(&rng, lenRange: 0...40))
                let isTCP = Gen.bool(&rng)
                let ihlWords = Gen.pick(&rng, from: [5, 6])
                let pkt: Data
                if isTCP {
                    pkt = Gen.ipv4TCPPacket(
                        src: src1, dst: dst1,
                        srcPort: Gen.port(&rng), dstPort: Gen.port(&rng),
                        seq: Gen.uint32(&rng), ack: Gen.uint32(&rng),
                        flags: 0x18, payload: payload, ihlWords: ihlWords
                    )
                } else {
                    pkt = Gen.ipv4UDPPacket(
                        src: src1, dst: dst1,
                        srcPort: Gen.port(&rng), dstPort: Gen.port(&rng),
                        payload: payload, zeroUDPChecksum: false
                    )
                }

                // Same-address fast path returns nil
                try propAssert(SourceRewriter.rewrite(pkt, source: s1Str) == nil, "same src returns nil")

                if src1 != src2 {
                    guard let rw1 = SourceRewriter.rewrite(pkt, sourceAddress: srAddr!) else {
                        throw PropFailure("rewrite(sourceAddress:) returned nil for distinct IP")
                    }
                    // Verify IP header checksum and transport checksum match full RFC 1071
                    let bytes = Array(rw1)
                    let ihl = Int(bytes[0] & 0x0F) * 4
                    try propAssertEqual(Gen.internetChecksum(bytes, offset: 0, length: ihl), 0, "IPv4 header csum valid")
                    var tc = Gen.ipv4TransportChecksum(bytes, ihl: ihl, totalLen: bytes.count, proto: bytes[9])
                    if tc == 0 { tc = 0xFFFF }
                    // Full verify: computing checksum over packet with valid non-zero checksum yields 0 (or 0xFFFF when negated)
                    try propAssert(Gen.ipv4TransportChecksum(bytes, ihl: ihl, totalLen: bytes.count, proto: bytes[9]) == 0,
                                   "IPv4 transport csum valid after rewrite")

                    // Round-trip back to src1 restores exact bytes
                    guard let rwBack = SourceRewriter.rewrite(rw1, source: s1Str) else {
                        throw PropFailure("round-trip rewrite back returned nil")
                    }
                    try propAssertEqual(rwBack, pkt, "IPv4 source rewrite round-trip")
                }

                if dst1 != dst2 {
                    guard let rwDst = SourceRewriter.rewrite(pkt, destination: d2Str),
                          let rwDstBack = SourceRewriter.rewrite(rwDst, destination: "\(dst1.0).\(dst1.1).\(dst1.2).\(dst1.3)") else {
                        throw PropFailure("dst rewrite round-trip returned nil")
                    }
                    try propAssertEqual(rwDstBack, pkt, "IPv4 dst rewrite round-trip")
                }
            }
        }

        // 2. SourceRewriter IPv4 fragments & IPv6 round-trip
        runner.property(
            "source_rewriter_fragments_and_ipv6_round_trip",
            commits: ["6cc691b", "6f4d5ac", "74574b1"]
        ) { rng, trials in
            for _ in 0..<trials {
                let s1 = Gen.ipv4Octets(&rng, avoidReserved: true)
                let s2 = Gen.ipv4Octets(&rng, avoidReserved: true)
                if s1 != s2 {
                    // Non-first fragment (offset > 0): transport bytes must NOT be modified
                    let nonFirst = Gen.ipv4TCPPacket(
                        src: s1, dst: (10, 0, 0, 2),
                        srcPort: 1234, dstPort: 443,
                        seq: 1, ack: 0, flags: 0x10,
                        payload: [1, 2, 3, 4], fragField: 0x0008, computeChecksums: true
                    )
                    if let rw = SourceRewriter.rewrite(nonFirst, source: "\(s2.0).\(s2.1).\(s2.2).\(s2.3)") {
                        try propAssertEqual(Array(rw[20...]), Array(nonFirst[20...]), "non-first frag payload untouched")
                        try propAssertEqual(Gen.internetChecksum(Array(rw), offset: 0, length: 20), 0, "frag IP csum valid")
                    }
                }

                // IPv6 round-trip
                let v6s1 = Gen.ipv6Bytes(&rng)
                var v6s2 = Gen.ipv6Bytes(&rng)
                v6s2[15] ^= 0xFF
                let v6s1Str = IPv6Prefix.string(v6s1)
                let v6s2Str = IPv6Prefix.string(v6s2)
                let payload = Array(Gen.arbitraryData(&rng, lenRange: 0...32))
                let pkt6 = Gen.ipv6TCPPacket(src: v6s1, dst: Gen.ipv6Bytes(&rng),
                                             srcPort: Gen.port(&rng), dstPort: Gen.port(&rng),
                                             seq: Gen.uint32(&rng), ack: Gen.uint32(&rng),
                                             flags: 0x18, payload: payload)
                guard let rw6 = SourceRewriter.rewriteIPv6(pkt6, source: v6s2Str),
                      let rw6Back = SourceRewriter.rewriteIPv6(rw6, source: v6s1Str) else {
                    throw PropFailure("IPv6 rewrite round-trip returned nil")
                }
                try propAssertEqual(rw6Back, pkt6, "IPv6 source rewrite round-trip")
            }
        }

        // 3. RejectResponder RFC 793 SYN vs ACK RST & ICMP/ICMPv6 Unreachable + RejectAutoDropTracker
        runner.property(
            "reject_responder_rfc793_and_auto_drop",
            commits: ["0ea3131", "f521d85"]
        ) { rng, trials in
            for _ in 0..<trials {
                let src = Gen.ipv4Octets(&rng, avoidReserved: true)
                let dst = Gen.ipv4Octets(&rng, avoidReserved: true)
                let sp = Gen.port(&rng)
                let dp = Gen.port(&rng)
                let seq = Gen.uint32(&rng)
                let ack = Gen.uint32(&rng)
                let isSYN = Gen.bool(&rng)
                let payload = isSYN ? [] : Array(Gen.arbitraryData(&rng, lenRange: 1...24))
                let flags: UInt8 = isSYN ? 0x02 : 0x18 // SYN vs ACK|PSH

                let tcpPkt = Gen.ipv4TCPPacket(src: src, dst: dst, srcPort: sp, dstPort: dp,
                                               seq: seq, ack: ack, flags: flags, payload: payload)
                guard let rst = RejectResponder.response(for: tcpPkt) else {
                    throw PropFailure("RejectResponder returned nil for valid IPv4 TCP")
                }
                let r = Array(rst)
                try propAssertEqual(r.count, 40, "RST length == 40")
                try propAssertEqual(Gen.internetChecksum(r, offset: 0, length: 20), 0, "RST IP csum")
                try propAssertEqual(Gen.ipv4TransportChecksum(r, ihl: 20, totalLen: 40, proto: 6), 0, "RST TCP csum")
                // Swapped ports
                try propAssertEqual((UInt16(r[20]) << 8) | UInt16(r[21]), dp, "RST srcPort == orig dstPort")
                try propAssertEqual((UInt16(r[22]) << 8) | UInt16(r[23]), sp, "RST dstPort == orig srcPort")
                let rSeq = (UInt32(r[24]) << 24) | (UInt32(r[25]) << 16) | (UInt32(r[26]) << 8) | UInt32(r[27])
                let rAck = (UInt32(r[28]) << 24) | (UInt32(r[29]) << 16) | (UInt32(r[30]) << 8) | UInt32(r[31])
                if isSYN {
                    try propAssertEqual(r[33], 0x14, "SYN -> RST|ACK")
                    try propAssertEqual(rSeq, 0, "SYN -> seq == 0")
                    try propAssertEqual(rAck, seq &+ 1, "SYN -> ack == seq + 1")
                } else {
                    try propAssertEqual(r[33], 0x04, "ACK -> pure RST")
                    try propAssertEqual(rSeq, ack, "ACK -> seq == orig ack")
                    try propAssertEqual(rAck, 0, "ACK -> ack == 0")
                }

                // UDP -> ICMP port unreachable
                let udpPkt = Gen.ipv4UDPPacket(src: src, dst: dst, srcPort: sp, dstPort: dp, payload: [1, 2, 3, 4])
                guard let icmp = RejectResponder.response(for: udpPkt) else {
                    throw PropFailure("RejectResponder returned nil for IPv4 UDP")
                }
                let ic = Array(icmp)
                try propAssertEqual(ic[9], 1, "ICMP proto")
                try propAssertEqual(ic[20], 3, "ICMP type 3")
                try propAssertEqual(ic[21], 3, "ICMP code 3")
                try propAssertEqual(Gen.internetChecksum(ic, offset: 0, length: 20), 0, "ICMP IP csum")
                try propAssertEqual(Gen.internetChecksum(ic, offset: 20, length: ic.count - 20), 0, "ICMP csum")
            }

            // RejectAutoDropTracker threshold = 50 within 30s
            let tracker = RejectAutoDropTracker.shared
            let host = "prop-\(UUID().uuidString.lowercased()).example.com"
            let t0: TimeInterval = 1_000_000
            for i in 0..<49 {
                let m = tracker.effectiveMode(for: .reject, host: host, now: t0 + Double(i) * 0.1)
                try propAssertEqual(m, .reject, "hit \(i+1) < 50 stays .reject")
            }
            let m50 = tracker.effectiveMode(for: .reject, host: host, now: t0 + 5.0)
            try propAssertEqual(m50, .drop, "hit 50 upgrades to .drop")
            try propAssertEqual(tracker.effectiveMode(for: .noDrop, host: host, now: t0 + 5.1), .noDrop, "noDrop never upgrades")
            let afterWindow = tracker.effectiveMode(for: .reject, host: host, now: t0 + 40.0)
            try propAssertEqual(afterWindow, .reject, "after 30s window resets to .reject")
        }

        // 4. DnsMessage round-trip, rewriteARecord, servfail, TTL decrement, fuzz safety
        runner.property(
            "dns_message_round_trip_and_fuzz_safety",
            commits: ["8768abf", "5677041", "68bc44f"]
        ) { rng, trials in
            for _ in 0..<trials {
                let domain = Gen.hostname(&rng)
                let qtype: UInt16 = Gen.pick(&rng, from: [1, 28, 16])
                let q = DnsMessage.buildQuery(domain, qtype: qtype)
                guard let parsedQ = DnsMessage.parseQuestion(q) else {
                    throw PropFailure("parseQuestion(buildQuery(\(domain))) returned nil")
                }
                try propAssertEqual(parsedQ.name, domain, "DNS question name")
                try propAssertEqual(parsedQ.qtype, qtype, "DNS qtype")

                let ip = Gen.ipv4String(&rng, avoidReserved: true)
                let ttl = Gen.uint32(&rng, in: 10...3600)
                guard let aResp = DnsMessage.rewriteARecord(q, ip: ip, ttl: ttl) else {
                    throw PropFailure("rewriteARecord returned nil")
                }
                try propAssertEqual(DnsMessage.responseCode(aResp), 0, "NOERROR")
                let ans = DnsMessage.parseAnswers(aResp)
                try propAssertEqual(ans.count, 1, "answer count")
                try propAssertEqual(ans[0].ip, ip, "answer ip")
                try propAssertEqual(ans[0].ttl, ttl, "answer ttl")
                try propAssert(!DnsMessage.containsFakeIPv4Answer(aResp), "non-fake IP check")

                let fakeIP = "198.18.\(Gen.int(&rng, in: 3...254)).\(Gen.int(&rng, in: 1...254))"
                if let fakeResp = DnsMessage.rewriteARecord(q, ip: fakeIP, ttl: 60) {
                    try propAssert(DnsMessage.containsFakeIPv4Answer(fakeResp), "fake IP detected")
                }

                // SERVFAIL & TTL decrement
                guard let sf = DnsMessage.servfail(query: q) else {
                    throw PropFailure("servfail returned nil")
                }
                try propAssertEqual(DnsMessage.responseCode(sf), 2, "SERVFAIL rcode")
                try propAssertEqual(DnsMessage.extractCacheTTL(sf)?.cacheable, false, "SERVFAIL uncacheable")

                let newTXID = Gen.uint16(&rng)
                let dec = DnsMessage.rewriteIDAndDecrementTTL(aResp, txID: newTXID, elapsedSeconds: 5)
                try propAssertEqual(DnsMessage.be16(dec, 0), newTXID, "rewritten txid")
                let decAns = DnsMessage.parseAnswers(dec)
                try propAssertEqual(decAns[0].ttl, ttl - 5, "decremented ttl")

                // Fuzz random bytes (including pointer loop)
                let fuzz = Gen.arbitraryData(&rng, lenRange: 0...96)
                _ = DnsMessage.parseQuestion(fuzz)
                _ = DnsMessage.parseAnswers(fuzz)
                _ = DnsMessage.extractCacheTTL(fuzz)
                _ = DnsMessage.containsFakeIPv4Answer(fuzz)
            }

            // Explicit compression pointer self-loop
            let loopPkt = Data([0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0xC0, 0x0C, 0, 1, 0, 1])
            try propAssert(DnsMessage.parseQuestion(loopPkt) == nil, "compression loop rejected safely")
        }

        // 5. FakeIPPool bijection + reserved exclusion + EndpointResolver.isFakeIP + UDPPacket
        runner.property(
            "fake_ip_pool_bijection_and_udp_packet_codec",
            commits: ["68bc44f", "746010b", "1d95b19", "9d0d979", "0e91859"]
        ) { rng, trials in
            let pool = FakeIPPool()
            var seen: [String: String] = [:]
            for _ in 0..<trials {
                let d = Gen.hostname(&rng)
                guard let ip = pool.allocate(domain: d) else {
                    throw PropFailure("FakeIPPool exhausted early")
                }
                try propAssert(ip.hasPrefix("198.18."), "allocated fake IP in 198.18.0.0/16")
                try propAssert(!ip.hasPrefix("198.18.0."), "never allocates reserved 198.18.0.x")
                try propAssertEqual(pool.lookup(fakeIP: ip)?.domain, d.lowercased(), "reverse lookup matches domain")
                try propAssertEqual(pool.allocate(domain: d), ip, "forward lookup stable")
                if let prev = seen[d] {
                    try propAssertEqual(ip, prev, "idempotent allocation for same domain")
                }
                seen[d] = ip

                // UDPPacket round-trip
                let srcO = Gen.ipv4Octets(&rng, avoidReserved: true)
                let dstO = Gen.ipv4Octets(&rng, avoidReserved: true)
                let srcBytes = [srcO.0, srcO.1, srcO.2, srcO.3]
                let dstBytes = [dstO.0, dstO.1, dstO.2, dstO.3]
                let sp = Gen.port(&rng)
                let dp = Gen.port(&rng)
                let payload = Gen.arbitraryData(&rng, lenRange: 0...64)
                if let wire = UDPPacket.build(source: srcBytes, sourcePort: sp,
                                              destination: dstBytes, destinationPort: dp,
                                              payload: payload),
                   let parsed = UDPPacket.parse(wire) {
                    try propAssert(UDPPacket.verifyChecksums(wire), "UDPPacket checksum valid")
                    try propAssertEqual(parsed.source, srcBytes, "UDPPacket src")
                    try propAssertEqual(parsed.destination, dstBytes, "UDPPacket dst")
                    try propAssertEqual(parsed.sourcePort, sp, "UDPPacket srcPort")
                    try propAssertEqual(parsed.destinationPort, dp, "UDPPacket dstPort")
                    try propAssertEqual(parsed.payload, payload, "UDPPacket payload")
                } else {
                    throw PropFailure("UDPPacket.build/parse round-trip failed")
                }
            }
        }

        // 6. SourceRewriter.MultiSourceNATTable: multi-source LAN IP & ICMP Echo ID return NAT + local fast-path
        runner.property(
            "source_rewriter_multi_source_lan_nat_table",
            commits: ["phase1-gateway-mvp"]
        ) { rng, trials in
            let localTunnelStr = "198.19.0.1"
            let localTunnelU32 = SourceRewriter.parseAddress(localTunnelStr)!
            let wgAddrStr = "10.0.0.3"
            let nat = SourceRewriter.MultiSourceNATTable(localTunnelIP: localTunnelU32, limit: 1024)

            for _ in 0..<trials {
                let remoteO = Gen.ipv4Octets(&rng, avoidReserved: true)
                let sp = Gen.port(&rng)
                let dp = Gen.port(&rng)

                // Local tunnel IP takes fast-path (not inserted into multi-source table)
                let localPkt = Gen.ipv4TCPPacket(
                    src: (198, 19, 0, 1), dst: remoteO,
                    srcPort: sp, dstPort: dp, seq: 1, ack: 0, flags: 0x02, payload: []
                )
                try propAssert(!nat.recordOutbound(localPkt), "local tunnel IP uses fast-path")

                // LAN device IP (192.168.1.x) gets recorded and restored on return
                let lanHost = UInt8(Gen.int(&rng, in: 20...250))
                let lanO: (UInt8, UInt8, UInt8, UInt8) = (192, 168, 1, lanHost)
                let lanU32 = SourceRewriter.parseAddress("192.168.1.\(lanHost)")!
                let lanPkt = Gen.ipv4TCPPacket(
                    src: lanO, dst: remoteO,
                    srcPort: sp, dstPort: dp, seq: 42, ack: 0, flags: 0x02, payload: []
                )
                try propAssert(nat.recordOutbound(lanPkt), "LAN device IP recorded in multi-source table")
                guard SourceRewriter.rewrite(lanPkt, source: wgAddrStr) != nil else {
                    throw PropFailure("failed to rewrite LAN src to WG addr")
                }
                // Simulate WG return packet (remote -> 10.0.0.3, swapped ports)
                let returnPkt = Gen.ipv4TCPPacket(
                    src: remoteO, dst: (10, 0, 0, 3),
                    srcPort: dp, dstPort: sp, seq: 100, ack: 43, flags: 0x12, payload: []
                )
                let resolvedDst = nat.resolveReturnDestination(for: returnPkt)
                try propAssertEqual(resolvedDst, lanU32, "return dst restored to LAN device IP")
                guard let restored = SourceRewriter.rewrite(returnPkt, destinationAddress: resolvedDst) else {
                    throw PropFailure("failed to rewrite return dst to LAN IP")
                }
                let restoredBytes = Array(restored)
                try propAssertEqual(Gen.internetChecksum(restoredBytes, offset: 0, length: 20), 0, "restored IP csum")
                try propAssertEqual(Gen.ipv4TransportChecksum(restoredBytes, ihl: 20, totalLen: restoredBytes.count, proto: 6), 0, "restored TCP csum")

                // ICMP Echo Request (type 8) / Reply (type 0) multi-source NAT
                let echoID = Gen.uint16(&rng)
                var icmpReq = [UInt8](repeating: 0, count: 28)
                icmpReq[0] = 0x45; icmpReq[2] = 0; icmpReq[3] = 28; icmpReq[8] = 64; icmpReq[9] = 1
                icmpReq[12] = lanO.0; icmpReq[13] = lanO.1; icmpReq[14] = lanO.2; icmpReq[15] = lanO.3
                icmpReq[16] = remoteO.0; icmpReq[17] = remoteO.1; icmpReq[18] = remoteO.2; icmpReq[19] = remoteO.3
                icmpReq[20] = 8; icmpReq[24] = UInt8(echoID >> 8); icmpReq[25] = UInt8(echoID & 0xFF)
                try propAssert(nat.recordOutbound(Data(icmpReq)), "ICMP Echo request recorded")

                var icmpRep = icmpReq
                icmpRep[12] = remoteO.0; icmpRep[13] = remoteO.1; icmpRep[14] = remoteO.2; icmpRep[15] = remoteO.3
                icmpRep[16] = 10; icmpRep[17] = 0; icmpRep[18] = 0; icmpRep[19] = 3
                icmpRep[20] = 0
                try propAssertEqual(nat.resolveReturnDestination(for: Data(icmpRep)), lanU32, "ICMP Echo reply restored to LAN IP")

                // Local Mac connection reusing same 5-tuple must clear stale LAN entry
                let localReusePkt = Gen.ipv4TCPPacket(
                    src: (198, 19, 0, 1), dst: remoteO,
                    srcPort: sp, dstPort: dp, seq: 1, ack: 0, flags: 0x02, payload: []
                )
                try propAssert(!nat.recordOutbound(localReusePkt), "local tunnel IP returns false")
                try propAssertEqual(nat.resolveReturnDestination(for: returnPkt), localTunnelU32, "stale LAN entry cleared on local port reuse")

                // Non-first IPv4 fragment must not extract bogus ports
                var nonFirstFrag = Array(lanPkt)
                nonFirstFrag[6] = 0x00
                nonFirstFrag[7] = 0x08 // fragOffset = 8
                try propAssert(SourceRewriter.MultiSourceNATTable.extractFlowKey(from: Data(nonFirstFrag), outbound: true) == nil, "reject non-first IPv4 fragment")
            }
        }

        exit(runner.run())
    }
}
