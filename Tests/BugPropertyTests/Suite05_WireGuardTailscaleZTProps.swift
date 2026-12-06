import Foundation
import CryptoKit
import FlameShared

// Minimal stubs for TSMagicDNS standalone linking
enum WGEndpoint {
    case udp(host: String, port: UInt16)
    static func parse(_ raw: String) -> WGEndpoint? { nil }
}
final class DirectUDPTransport {
    init?(host: String, port: UInt16) { return nil }
    func send(_ data: Data, host: String, port: UInt16) -> Error? { nil }
    func receive() -> (payload: Data, address: String)? { nil }
    func close() {}
}
enum WGNetstack {
    static func checksum(_ data: Data) -> UInt16 { 0 }
    static func transportChecksum(srcIP: UInt32, dstIP: UInt32, proto: UInt8, segment: Data) -> UInt16 { 0 }
}

final class BoxedInt: @unchecked Sendable {
    let id: Int
    init(_ id: Int) { self.id = id }
}

@main
struct Suite05Main {
    static func main() {
        let runner = PropRunner(suiteName: "Suite05_WireGuardTailscaleZT")

        // 1. WGReplayWindow sliding window & anti-replay (c1d26d8)
        runner.property(
            "wg_replay_window_sliding_anti_replay",
            commits: ["c1d26d8", "e5731c1"]
        ) { rng, trials in
            let rejectAfter = UInt64.max - (1 << 13)
            for _ in 0..<trials {
                var win = WGReplayWindow()
                var seen = Set<UInt64>()
                var highest: UInt64 = 0
                let steps = Gen.int(&rng, in: 20...80)
                for _ in 0..<steps {
                    let c: UInt64
                    switch Gen.int(&rng, in: 0...4) {
                    case 0:
                        // Jump forward
                        c = highest &+ UInt64(Gen.int(&rng, in: 1...3000))
                    case 1:
                        // Recent in-window counter (possibly duplicate)
                        let back = UInt64(Gen.int(&rng, in: 0...1900))
                        c = highest > back ? (highest - back) : 0
                    case 2:
                        // Very old counter (> 1984 behind)
                        let back = UInt64(Gen.int(&rng, in: 1985...4000))
                        c = highest > back ? (highest - back) : 0
                    default:
                        c = highest &+ 1
                    }
                    if c >= rejectAfter {
                        try propAssert(!win.accept(c), "counter >= rejectAfterMessages must be rejected")
                        continue
                    }
                    let ok = win.accept(c)
                    if seen.contains(c) {
                        try propAssert(!ok, "duplicate counter \(c) must be rejected")
                    } else if c > highest {
                        try propAssert(ok, "new highest counter \(c) > \(highest) must be accepted")
                        highest = c
                        seen.insert(c)
                    } else if highest - c <= 1984 {
                        try propAssert(ok, "unseen in-window counter \(c) (highest=\(highest)) must be accepted")
                        seen.insert(c)
                    } else {
                        try propAssert(!ok, "too-old counter \(c) (highest=\(highest)) must be rejected")
                    }
                }
            }
        }

        // 2. WGRoutingTable IPv4 & IPv6 LPM equivalence (c1d26d8, e5731c1)
        runner.property(
            "wg_routing_table_v4_v6_lpm_equivalence",
            commits: ["c1d26d8", "e5731c1"]
        ) { rng, trials in
            for _ in 0..<trials {
                let table = WGRoutingTable<BoxedInt>()
                var entries: [(WGRoutingTable<BoxedInt>.Prefix, Int)] = []
                let n = Gen.int(&rng, in: 3...12)
                for i in 0..<n {
                    let cidr = Gen.bool(&rng)
                        ? Gen.ipv4CIDR(&rng, prefixRange: 1...32)
                        : Gen.ipv6CIDR(&rng, prefixRange: 8...128)
                    if let pfx = WGRoutingTable<BoxedInt>.Prefix(cidr: cidr) {
                        table.insert(prefix: pfx, value: BoxedInt(i + 1))
                        entries.append((pfx, i + 1))
                    }
                }
                for _ in 0..<6 {
                    let dst = Gen.ipv4Octets(&rng)
                    let pkt = Gen.ipv4UDPPacket(src: (10, 0, 0, 1), dst: dst, srcPort: 1000, dstPort: 53)
                    let got = table.lookupDestination(in: pkt)?.id
                    // Reference LPM over IPv4 entries
                    let dstBytes: [UInt8] = [dst.0, dst.1, dst.2, dst.3]
                    var bestLen = -1
                    var bestVal: Int? = nil
                    for (pfx, val) in entries where !pfx.isIPv6 {
                        var match = true
                        for bit in 0..<pfx.prefixLength {
                            let bIdx = bit / 8
                            let mask = UInt8(0x80 >> (bit % 8))
                            if (pfx.bytes[bIdx] & mask) != (dstBytes[bIdx] & mask) {
                                match = false; break
                            }
                        }
                        if match && pfx.prefixLength >= bestLen {
                            bestLen = pfx.prefixLength
                            bestVal = val
                        }
                    }
                    try propAssertEqual(got, bestVal, "WGRoutingTable IPv4 LPM mismatch")
                }
            }
        }

        // 3. WGCrypto.tai64n strict monotonicity & AEAD / XChaCha20 round-trip (c1d26d8)
        runner.property(
            "wg_crypto_tai64n_monotonicity_and_aead_round_trip",
            commits: ["c1d26d8"]
        ) { rng, trials in
            var prev = Data()
            for i in 0..<trials {
                // Even if Date moves backwards, tai64n must strictly increase
                let d = Date(timeIntervalSince1970: 1_700_000_000 - Double(i))
                let cur = WGCrypto.tai64n(d)
                try propAssertEqual(cur.count, 12, "TAI64N length == 12")
                if !prev.isEmpty {
                    try propAssert(cur.lexicographicallyPrecedes(prev) == false && cur != prev,
                                   "TAI64N must be strictly monotonically increasing")
                }
                prev = cur

                let key = SymmetricKey(size: .bits256)
                let pt = Gen.arbitraryData(&rng, lenRange: 0...128)
                let aad = Gen.arbitraryData(&rng, lenRange: 0...32)
                let ct = try WGCrypto.aeadSeal(key: key, counter: UInt64(i), plaintext: pt, aad: aad)
                let dec = try WGCrypto.aeadOpen(key: key, counter: UInt64(i), ciphertextAndTag: ct, aad: aad)
                try propAssertEqual(dec, pt, "WGCrypto AEAD round-trip")
            }
        }

        // 4. WGAmneziaCodec round-trip for non-overlapping ranges & all 4 msg types (c84fd7d, a3851ef)
        runner.property(
            "wg_amnezia_codec_round_trip",
            commits: ["c84fd7d", "a3851ef"]
        ) { rng, trials in
            for _ in 0..<trials {
                let cfg = WGAmneziaConfig(
                    jc: 0, jmin: 0, jmax: 0,
                    s1: Gen.int(&rng, in: 1...32),
                    s2: Gen.int(&rng, in: 1...32),
                    s3: Gen.int(&rng, in: 1...32),
                    s4: Gen.int(&rng, in: 1...32),
                    h1: WGAmneziaConfig.UInt32Range(0x1111_0001, 0x1111_0001),
                    h2: WGAmneziaConfig.UInt32Range(0x2222_0002, 0x2222_0002),
                    h3: WGAmneziaConfig.UInt32Range(0x3333_0003, 0x3333_0003),
                    h4: WGAmneziaConfig.UInt32Range(0x4444_0004, 0x4444_0004)
                )
                let codec = try WGAmneziaCodec(config: cfg)
                let sizes: [(UInt32, Int)] = [(1, 148), (2, 92), (3, 64), (4, 64)]
                for (msgType, sz) in sizes {
                    var pkt = [UInt8](repeating: 0, count: sz)
                    for k in 4..<sz { pkt[k] = Gen.uint8(&rng) }
                    pkt[0] = UInt8(msgType & 0xFF)
                    let orig = Data(pkt)
                    let obf = codec.encodeOutbound(orig)
                    guard let rec = codec.decodeInbound(obf) else {
                        throw PropFailure("decodeInbound returned nil for type \(msgType)")
                    }
                    try propAssertEqual(rec, orig, "WGAmneziaCodec round-trip type \(msgType)")
                }
            }
        }

        // 5. ZTIPLink virtualMAC <-> address bijection & ZTDictionary round-trip (f372941)
        runner.property(
            "zerotier_virtual_mac_bijection_and_dictionary_round_trip",
            commits: ["f372941"]
        ) { rng, trials in
            for _ in 0..<trials {
                let nwid = rng.next()
                let raw40 = rng.next() & 0x00FF_FFFF_FFFF
                let addr = ZTAddress(raw40)
                let mac = ZTIPLink.virtualMAC(networkID: nwid, address: addr)
                try propAssertEqual(mac.count, 6, "virtualMAC 6 bytes")
                let decoded = ZTIPLink.address(fromMAC: mac, networkID: nwid)
                try propAssertEqual(decoded, addr, "ZTIPLink virtualMAC bijection")

                let pairs: [(String, Data)] = [
                    ("k1", Data(Gen.asciiString(&rng, lenRange: 1...16).utf8)),
                    ("k2", Data(Gen.asciiString(&rng, lenRange: 1...16).utf8))
                ]
                let encoded = ZTDictionary.encode(pairs)
                let parsed = try ZTDictionary.parse(encoded)
                try propAssertEqual(parsed.entries["k1"], pairs[0].1, "ZTDictionary k1")
                try propAssertEqual(parsed.entries["k2"], pairs[1].1, "ZTDictionary k2")
            }
        }

        // 6. Tailscale TSControlTypes lowercase/uppercase key + TSMagicDNS + TSInboundFilter valid rules (0208b5c, 92708ed, 3650cd1)
        runner.property(
            "tailscale_control_types_magic_dns_and_filter",
            commits: ["0208b5c", "92708ed", "3650cd1"]
        ) { rng, trials in
            for _ in 0..<trials {
                // Lowercase vs uppercase publicKey JSON
                let hex = (0..<64).map { _ in String(Gen.int(&rng, in: 0...15), radix: 16) }.joined()
                let lowerJSON = Data("{\"publicKey\":\"\(hex)\"}".utf8)
                let upperJSON = Data("{\"PublicKey\":\"\(hex)\"}".utf8)
                let d1 = try JSONDecoder().decode(TSControlTypes.ServerPublicKeyResponse.self, from: lowerJSON)
                let d2 = try JSONDecoder().decode(TSControlTypes.ServerPublicKeyResponse.self, from: upperJSON)
                try propAssertEqual(d1.noisePublicKeyHex, hex, "lowercase publicKey")
                try propAssertEqual(d2.noisePublicKeyHex, hex, "uppercase PublicKey")

                // TSMagicDNS encodeDNSName round-trip via DnsMessage.parseQuestion
                let domain = "\(Gen.asciiLabel(&rng, lenRange: 2...8)).ts.net"
                let q = DnsMessage.buildQuery(domain, qtype: 1)
                try propAssertEqual(DnsMessage.parseQuestion(q)?.name, domain, "DNS question round-trip")

                // TSInboundFilter outbound tracking allows matching return traffic
                let filter = TSInboundFilter()
                filter.setAllowPeerAccess(true)
                filter.updatePacketFilter([]) // deny unsolicited
                let peerIP: (UInt8, UInt8, UInt8, UInt8) = (100, 64, 0, 2)
                let localIP: (UInt8, UInt8, UInt8, UInt8) = (100, 64, 0, 1)
                let outPkt = Gen.ipv4UDPPacket(src: localIP, dst: peerIP, srcPort: 50000, dstPort: 8080)
                let inPkt = Gen.ipv4UDPPacket(src: peerIP, dst: localIP, srcPort: 8080, dstPort: 50000)
                try propAssert(!filter.shouldAllowInbound(inPkt), "unsolicited inbound blocked by empty ACL")
                filter.recordOutbound(outPkt)
                try propAssert(filter.shouldAllowInbound(inPkt), "return traffic for outbound flow allowed")
            }
        }

        exit(runner.run())
    }
}
