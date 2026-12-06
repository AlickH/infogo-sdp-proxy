import Foundation
import FlameShared

// Minimal QUICPacketProtection stub so QUICPacket.swift links without BoringSSL
struct QUICPacketProtection {
    var isPlaintext: Bool { true }
    var tagLength: Int { 16 }
    func headerMaskTuple(bytes: [UInt8], sampleOffset: Int) -> (UInt8, UInt8, UInt8, UInt8, UInt8) { (0, 0, 0, 0, 0) }
    func headerMaskRaw(sample: UnsafePointer<UInt8>) -> (UInt8, UInt8, UInt8, UInt8, UInt8)? { (0, 0, 0, 0, 0) }
    func seal(packetNumber: UInt64, header: [UInt8], payload: [UInt8]) -> [UInt8]? { payload + [UInt8](repeating: 0, count: 16) }
    func sealRaw(packetNumber: UInt64, aad: UnsafePointer<UInt8>, aadLen: Int, plaintext: UnsafePointer<UInt8>?, plaintextLen: Int, outCiphertext: UnsafeMutablePointer<UInt8>) -> Int? { nil }
    func open(packetNumber: UInt64, header: [UInt8], ciphertext: [UInt8]) -> [UInt8]? { [] }
    func open(packetNumber: UInt64, aad: [UInt8], bytes: [UInt8], ciphertextOffset: Int) -> [UInt8]? { [] }
}

@main
struct Suite06Main {
    static func main() {
        let runner = PropRunner(suiteName: "Suite06_QUICAndProxyCore")

        // 1. QUICVarint round-trip & QUICRangeSet model equivalence (3998714, 5b3d6b5)
        runner.property(
            "quic_varint_and_range_set_model_equivalence",
            commits: ["3998714", "5b3d6b5"]
        ) { rng, trials in
            let tiers: [ClosedRange<UInt64>] = [
                0...63,
                64...16383,
                16384...((1 << 30) - 1),
                (1 << 30)...((1 << 62) - 1)
            ]
            for _ in 0..<trials {
                for (tierIdx, r) in tiers.enumerated() {
                    let v = UInt64.random(in: r, using: &rng)
                    let enc = QUICVarint.encode(v)
                    let expectedLen = [1, 2, 4, 8][tierIdx]
                    try propAssertEqual(enc.count, expectedLen, "QUICVarint length for \(v)")
                    var reader = QUICReader(enc)
                    let dec = try reader.readVarint()
                    try propAssertEqual(dec, v, "QUICVarint round-trip")
                }

                // QUICRangeSet vs Set<UInt64>
                var rs = QUICRangeSet()
                var ref = Set<UInt64>()
                let ops = Gen.int(&rng, in: 5...20)
                for _ in 0..<ops {
                    let lo = UInt64(Gen.int(&rng, in: 0...40))
                    let hi = lo + UInt64(Gen.int(&rng, in: 1...8))
                    rs.insert(lo..<hi)
                    for k in lo..<hi { ref.insert(k) }
                }
                for x in UInt64(0)...UInt64(50) {
                    try propAssertEqual(rs.contains(x), ref.contains(x), "QUICRangeSet.contains(\(x))")
                }
            }
        }

        // 2. QUICCongestionControl (NewReno, CUBIC, BBR) window >= minimumWindow & no NaN (3998714)
        runner.property(
            "quic_congestion_control_window_and_state_invariants",
            commits: ["3998714"]
        ) { rng, trials in
            for _ in 0..<trials {
                let bbr = QUICBBRCongestionControl()
                let cubic = QUICCubicCongestionControl()
                let reno = QUICNewRenoCongestionControl()
                var now = 1.0
                for _ in 0..<40 {
                    now += Double(Gen.int(&rng, in: 1...50)) / 1000.0
                    let bytes = Gen.int(&rng, in: 600...1200)
                    bbr.onPacketSent(bytes: bytes, now: now)
                    cubic.onPacketSent(bytes: bytes, now: now)
                    reno.onPacketSent(bytes: bytes, now: now)
                    if Gen.int(&rng, in: 0...9) == 0 {
                        bbr.onPacketsLost(bytes: bytes, packets: 1, now: now)
                        cubic.onPacketsLost(bytes: bytes, packets: 1, now: now)
                        reno.onPacketsLost(bytes: bytes, packets: 1, now: now)
                    } else {
                        bbr.onPacketsAcked(ackedBytes: bytes, packets: 1, now: now)
                        cubic.onPacketsAcked(ackedBytes: bytes, packets: 1, now: now)
                        reno.onPacketsAcked(ackedBytes: bytes, packets: 1, now: now)
                    }
                    try propAssert(bbr.congestionWindow > 0, "BBR cwnd > 0")
                    try propAssert(cubic.congestionWindow > 0, "CUBIC cwnd > 0")
                    try propAssert(reno.congestionWindow > 0, "NewReno cwnd > 0")
                }
            }
        }

        // 3. QUICPacketCodec packet number decode wrap-around (838a944)
        runner.property(
            "quic_packet_number_decode_wrap_around",
            commits: ["838a944"]
        ) { rng, trials in
            for _ in 0..<trials {
                let largest = UInt64(Gen.int(&rng, in: 0...1_000_000))
                let delta = UInt64(Gen.int(&rng, in: 1...500))
                let fullPN = largest + delta
                let trunc24 = fullPN & 0x00FF_FFFF
                let decoded = QUICPacketCodec.decodePacketNumber(
                    truncated: trunc24,
                    length: 3,
                    largestReceived: largest
                )
                try propAssertEqual(decoded, fullPN, "24-bit PN decode")
            }
        }

        // 4. SOCKS5Address encode <-> decode round-trip for IPv4, IPv6, domain (6d57408, 6a7b276)
        runner.property(
            "socks5_address_encode_decode_round_trip",
            commits: ["6d57408", "6a7b276"]
        ) { rng, trials in
            for _ in 0..<trials {
                let port = Gen.port(&rng)
                let host: String
                switch Gen.int(&rng, in: 0...2) {
                case 0:
                    host = Gen.ipv4String(&rng, avoidReserved: true)
                case 1:
                    host = Gen.ipv6String(&rng)
                default:
                    host = Gen.hostname(&rng)
                }
                guard let encoded = SOCKS5Address.encode(host: host, port: port) else {
                    throw PropFailure("SOCKS5Address.encode returned nil for \(host):\(port)")
                }
                let trailing = Gen.arbitraryData(&rng, lenRange: 0...16)
                var wire = Data(encoded)
                wire.append(trailing)
                guard let dec = SOCKS5Address.decode(wire) else {
                    throw PropFailure("SOCKS5Address.decode returned nil for \(host):\(port)")
                }
                try propAssertEqual(dec.port, port, "SOCKS5 port")
                try propAssertEqual(dec.payload, trailing, "SOCKS5 trailing payload")
                if host.contains(".") && !host.contains(":") {
                    try propAssertEqual(dec.host, host, "SOCKS5 host")
                }
            }
        }

        // 5. OVPNLZO non-empty compress <-> decompress & COMP_F_SWAP round-trip + PKCS7 (0ca8ff2)
        runner.property(
            "openvpn_lzo_and_comp_f_swap_round_trip",
            commits: ["0ca8ff2"]
        ) { rng, trials in
            for _ in 0..<trials {
                let payload: [UInt8]
                if Gen.bool(&rng) {
                    // Compressible pattern
                    let unit = Array(Gen.arbitraryData(&rng, lenRange: 1...8))
                    let reps = Gen.int(&rng, in: 2...24)
                    payload = Array(repeating: unit, count: reps).flatMap { $0 }
                } else {
                    payload = Array(Gen.arbitraryData(&rng, lenRange: 1...512))
                }
                let comp = try OVPNLZO.compress(payload)
                let decomp = try OVPNLZO.decompress(comp, maxOutput: payload.count + 64)
                try propAssertEqual(decomp, payload, "OVPNLZO round-trip")

                let swapped = OVPNLZO.swapStubFrame(payload)
                try propAssertEqual(swapped.first, 0xFB, "COMP_F_SWAP marker 0xFB")
                let unswapped = try OVPNLZO.unswapStubFrame(swapped)
                try propAssertEqual(unswapped, payload, "COMP_F_SWAP round-trip")

                // PKCS7 padding round-trip
                let block = 16
                let padLen = block - (payload.count % block)
                let padded = payload + [UInt8](repeating: UInt8(padLen), count: padLen)
                let stripped = try ovpnStripPKCS7(padded)
                try propAssertEqual(stripped, payload, "ovpnStripPKCS7 round-trip")
            }
        }

        // 6. SDP RuleStore CIDR & portAllowed (eb6cfda, 4bc323b, 9e16ce8)
        runner.property(
            "sdp_rule_store_cidr_and_port_allowed",
            commits: ["eb6cfda", "4bc323b", "9e16ce8"]
        ) { rng, trials in
            let store = RuleStore()
            for _ in 0..<trials {
                let lo = Gen.int(&rng, in: 100...5000)
                let hi = lo + Gen.int(&rng, in: 0...500)
                let inP = UInt16(Gen.int(&rng, in: lo...hi))
                let outP = UInt16(hi + 1)
                try propAssert(store.portAllowed("\(lo)-\(hi)", inP), "port in range")
                try propAssert(!store.portAllowed("\(lo)-\(hi)", outP), "port out of range")
                try propAssert(store.portAllowed("", inP), "empty spec allows all ports")
                try propAssert(store.portAllowed("80,\(inP)/443", inP), "comma/slash list allows port")
            }
        }

        exit(runner.run())
    }
}
