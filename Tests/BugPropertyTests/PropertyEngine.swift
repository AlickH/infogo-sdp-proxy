import Foundation

// MARK: - Deterministic PRNG (SplitMix64)

public struct SplitMix64: RandomNumberGenerator {
    private var state: UInt64

    public init(seed: UInt64) {
        self.state = seed
    }

    public mutating func next() -> UInt64 {
        state &+= 0x9E37_79B9_7F4A_7C15
        var z = state
        z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
        z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
        return z ^ (z >> 31)
    }
}

// MARK: - Config & Result

public struct PropertyConfig {
    public let seed: UInt64
    public let trials: Int

    public static func fromEnv(defaultTrials: Int = 200) -> PropertyConfig {
        let env = ProcessInfo.processInfo.environment
        let seed: UInt64
        if let raw = env["PROP_SEED"]?.trimmingCharacters(in: .whitespacesAndNewlines), !raw.isEmpty {
            if raw.lowercased().hasPrefix("0x"), let v = UInt64(raw.dropFirst(2), radix: 16) {
                seed = v
            } else if let v = UInt64(raw) {
                seed = v
            } else {
                seed = 0x5EED_F1A3_2026_1206
            }
        } else {
            seed = 0x5EED_F1A3_2026_1206
        }

        let trials: Int
        if let rawT = env["PROP_TRIALS"], let t = Int(rawT), t > 0 {
            trials = t
        } else {
            trials = defaultTrials
        }
        return PropertyConfig(seed: seed, trials: trials)
    }
}

public struct PropFailure: Error, CustomStringConvertible {
    public let message: String
    public init(_ message: String) { self.message = message }
    public var description: String { message }
}

@inline(__always)
public func propAssert(_ condition: @autoclosure () -> Bool, _ message: @autoclosure () -> String) throws {
    if !condition() {
        throw PropFailure(message())
    }
}

@inline(__always)
public func propAssertEqual<T: Equatable>(_ lhs: T, _ rhs: T, _ context: @autoclosure () -> String = "") throws {
    if lhs != rhs {
        let ctx = context()
        let prefix = ctx.isEmpty ? "" : "\(ctx): "
        throw PropFailure("\(prefix)expected \(rhs), got \(lhs)")
    }
}

// MARK: - Shrinker

public enum Shrinker {
    public static func shrinkInt(_ x: Int) -> [Int] {
        if x == 0 { return [] }
        var out: [Int] = [0]
        if x < 0 && x != Int.min { out.append(-x) }
        var cur = x / 2
        while cur != 0 {
            out.append(x - cur)
            cur /= 2
        }
        return Array(Set(out)).sorted { abs($0) < abs($1) }
    }

    public static func shrinkUInt64(_ x: UInt64) -> [UInt64] {
        if x == 0 { return [] }
        var out: [UInt64] = [0]
        var cur = x / 2
        while cur != 0 {
            out.append(x - cur)
            cur /= 2
        }
        return Array(Set(out)).sorted()
    }

    public static func shrinkArray<T>(_ arr: [T]) -> [[T]] {
        if arr.isEmpty { return [] }
        var out: [[T]] = [[]]
        if arr.count > 1 {
            let mid = arr.count / 2
            out.append(Array(arr[..<mid]))
            out.append(Array(arr[mid...]))
        }
        if arr.count <= 16 {
            for i in arr.indices {
                var copy = arr
                copy.remove(at: i)
                out.append(copy)
            }
        } else {
            let step = max(1, arr.count / 8)
            for i in stride(from: 0, to: arr.count, by: step) {
                var copy = arr
                let end = min(arr.count, i + step)
                copy.removeSubrange(i..<end)
                out.append(copy)
            }
        }
        return out
    }

    public static func shrinkBytes(_ bytes: [UInt8]) -> [[UInt8]] {
        shrinkArray(bytes)
    }

    public static func shrinkData(_ data: Data) -> [Data] {
        shrinkArray(Array(data)).map { Data($0) }
    }

    public static func shrinkString(_ s: String) -> [String] {
        if s.isEmpty { return [] }
        let chars = Array(s)
        return shrinkArray(chars).map { String($0) }
    }

    public static func minimize<T>(initial: T, shrink: (T) -> [T], fails: (T) -> Bool, maxSteps: Int = 64) -> T {
        var current = initial
        var steps = 0
        while steps < maxSteps {
            var improved = false
            for cand in shrink(current) {
                steps += 1
                if fails(cand) {
                    current = cand
                    improved = true
                    break
                }
                if steps >= maxSteps { break }
            }
            if !improved { break }
        }
        return current
    }
}

// MARK: - PropRunner

public final class PropRunner {
    public struct Entry {
        public let name: String
        public let commits: [String]
        public let trials: Int?
        public let body: (inout SplitMix64, Int) throws -> Void
    }

    public let suiteName: String
    public let config: PropertyConfig
    private var entries: [Entry] = []

    public init(suiteName: String, config: PropertyConfig = .fromEnv()) {
        self.suiteName = suiteName
        self.config = config
    }

    public func property(_ name: String,
                         commits: [String],
                         trials: Int? = nil,
                         _ body: @escaping (inout SplitMix64, Int) throws -> Void) {
        entries.append(Entry(name: name, commits: commits, trials: trials, body: body))
    }

    public func forAll<T>(_ name: String,
                          commits: [String],
                          trials: Int? = nil,
                          generate: @escaping (inout SplitMix64) -> T,
                          shrink: ((T) -> [T])? = nil,
                          check: @escaping (T) throws -> Void) {
        property(name, commits: commits, trials: trials) { rng, count in
            for trial in 0..<count {
                let sample = generate(&rng)
                do {
                    try check(sample)
                } catch {
                    if let shrinkFn = shrink {
                        let minimal = Shrinker.minimize(initial: sample, shrink: shrinkFn, fails: { cand in
                            do {
                                try check(cand)
                                return false
                            } catch {
                                return true
                            }
                        })
                        var minErr = "\(error)"
                        do {
                            try check(minimal)
                        } catch let e2 {
                            minErr = "\(e2)"
                        }
                        throw PropFailure("trial \(trial)/\(count): \(minErr) | minimal counterexample: \(minimal)")
                    }
                    throw PropFailure("trial \(trial)/\(count): \(error) | sample: \(sample)")
                }
            }
        }
    }

    @discardableResult
    public func run() -> Int32 {
        print("=== [\(suiteName)] seed=0x\(String(config.seed, radix: 16)) defaultTrials=\(config.trials) ===")
        var passed = 0
        var failed = 0
        for (idx, entry) in entries.enumerated() {
            let t = entry.trials ?? config.trials
            var rng = SplitMix64(seed: config.seed ^ UInt64(idx &+ 1) &* 0x9E37_79B9_7F4A_7C15)
            let t0 = DispatchTime.now().uptimeNanoseconds
            do {
                try entry.body(&rng, t)
                let ms = Double(DispatchTime.now().uptimeNanoseconds - t0) / 1_000_000.0
                passed += 1
                let commitsStr = entry.commits.joined(separator: ",")
                print(String(format: "  [PASS] %-56s (%4d trials, %6.2f ms) [%@]",
                             (entry.name as NSString).utf8String!, t, ms, commitsStr))
            } catch {
                failed += 1
                print("  [FAIL] \(entry.name) [\(entry.commits.joined(separator: ","))] -> \(error)")
            }
        }
        print("--- [\(suiteName)] Summary: \(passed) passed, \(failed) failed (total \(entries.count)) ---")
        return failed == 0 ? 0 : 1
    }
}

// MARK: - Domain Generators

public enum Gen {
    public static func uint8(_ rng: inout SplitMix64, in range: ClosedRange<UInt8> = 0...255) -> UInt8 {
        UInt8.random(in: range, using: &rng)
    }

    public static func uint16(_ rng: inout SplitMix64, in range: ClosedRange<UInt16> = 0...UInt16.max) -> UInt16 {
        UInt16.random(in: range, using: &rng)
    }

    public static func uint32(_ rng: inout SplitMix64, in range: ClosedRange<UInt32> = 0...UInt32.max) -> UInt32 {
        UInt32.random(in: range, using: &rng)
    }

    public static func int(_ rng: inout SplitMix64, in range: ClosedRange<Int>) -> Int {
        Int.random(in: range, using: &rng)
    }

    public static func bool(_ rng: inout SplitMix64) -> Bool {
        Bool.random(using: &rng)
    }

    public static func pick<T>(_ rng: inout SplitMix64, from items: [T]) -> T {
        items[Int.random(in: 0..<items.count, using: &rng)]
    }

    public static func ipv4Octets(_ rng: inout SplitMix64, avoidReserved: Bool = false) -> (UInt8, UInt8, UInt8, UInt8) {
        if avoidReserved {
            let firstChoices: [UInt8] = [1, 8, 9, 11, 45, 52, 77, 93, 104, 142, 151, 185, 203, 212]
            let a = pick(&rng, from: firstChoices)
            let b = uint8(&rng)
            let c = uint8(&rng)
            let d = uint8(&rng, in: 1...254)
            return (a, b, c, d)
        }
        return (uint8(&rng), uint8(&rng), uint8(&rng), uint8(&rng))
    }

    public static func ipv4(_ rng: inout SplitMix64, avoidReserved: Bool = false) -> UInt32 {
        let (a, b, c, d) = ipv4Octets(&rng, avoidReserved: avoidReserved)
        // Network byte order (big-endian bytes stored in UInt32)
        var raw: UInt32 = 0
        withUnsafeMutableBytes(of: &raw) { ptr in
            ptr[0] = a; ptr[1] = b; ptr[2] = c; ptr[3] = d
        }
        return raw
    }

    public static func ipv4String(_ rng: inout SplitMix64, avoidReserved: Bool = false) -> String {
        let (a, b, c, d) = ipv4Octets(&rng, avoidReserved: avoidReserved)
        return "\(a).\(b).\(c).\(d)"
    }

    public static func ipv4CIDR(_ rng: inout SplitMix64, prefixRange: ClosedRange<Int> = 1...32) -> String {
        let ip = ipv4String(&rng)
        let pfx = int(&rng, in: prefixRange)
        return "\(ip)/\(pfx)"
    }

    public static func ipv6Bytes(_ rng: inout SplitMix64) -> [UInt8] {
        var bytes = (0..<16).map { _ in uint8(&rng) }
        // Avoid :: and multicast/loopback edge cases unless wanted
        bytes[0] = pick(&rng, from: [0x20, 0x24, 0x26, 0x2a, 0xfd])
        return bytes
    }

    public static func ipv6String(_ rng: inout SplitMix64) -> String {
        let b = ipv6Bytes(&rng)
        var groups: [String] = []
        for i in stride(from: 0, to: 16, by: 2) {
            let val = (UInt16(b[i]) << 8) | UInt16(b[i + 1])
            groups.append(String(val, radix: 16))
        }
        return groups.joined(separator: ":")
    }

    public static func ipv6CIDR(_ rng: inout SplitMix64, prefixRange: ClosedRange<Int> = 1...128) -> String {
        "\(ipv6String(&rng))/\(int(&rng, in: prefixRange))"
    }

    public static func port(_ rng: inout SplitMix64) -> UInt16 {
        uint16(&rng, in: 1...65535)
    }

    public static func asciiLabel(_ rng: inout SplitMix64, lenRange: ClosedRange<Int> = 1...10) -> String {
        let alpha = Array("abcdefghijklmnopqrstuvwxyz0123456789")
        let n = int(&rng, in: lenRange)
        var out = ""
        out.reserveCapacity(n)
        for i in 0..<n {
            if i > 0 && i + 1 < n && int(&rng, in: 0...9) == 0 {
                out.append("-")
            } else {
                out.append(pick(&rng, from: alpha))
            }
        }
        return out
    }

    public static func hostname(_ rng: inout SplitMix64, labelsRange: ClosedRange<Int> = 2...4) -> String {
        let count = int(&rng, in: labelsRange)
        let tlds = ["com", "org", "net", "io", "dev", "cn", "jp", "uk"]
        var parts = (0..<(count - 1)).map { _ in asciiLabel(&rng, lenRange: 2...8) }
        parts.append(pick(&rng, from: tlds))
        return parts.joined(separator: ".")
    }

    public static func asciiString(_ rng: inout SplitMix64, lenRange: ClosedRange<Int> = 0...32,
                                   alphabet: String = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.~") -> String {
        let chars = Array(alphabet)
        let n = int(&rng, in: lenRange)
        return String((0..<n).map { _ in pick(&rng, from: chars) })
    }

    public static func unicodeString(_ rng: inout SplitMix64, lenRange: ClosedRange<Int> = 0...16) -> String {
        let pool = Array("abcXYZ019-_中文字段テスト🚀éñ")
        let n = int(&rng, in: lenRange)
        return String((0..<n).map { _ in pick(&rng, from: pool) })
    }

    public static func arbitraryData(_ rng: inout SplitMix64, lenRange: ClosedRange<Int> = 0...128) -> Data {
        let n = int(&rng, in: lenRange)
        var bytes = [UInt8](repeating: 0, count: n)
        for i in 0..<n { bytes[i] = uint8(&rng) }
        return Data(bytes)
    }

    // MARK: - RFC 1071 Checksums & IPv4/IPv6 Packet Builders

    public static func internetChecksum(_ bytes: [UInt8], offset: Int = 0, length: Int? = nil) -> UInt16 {
        let len = length ?? (bytes.count - offset)
        var sum: UInt32 = 0
        var i = offset
        let end = offset + len
        while i + 1 < end {
            sum &+= (UInt32(bytes[i]) << 8) | UInt32(bytes[i + 1])
            i += 2
        }
        if i < end { sum &+= UInt32(bytes[i]) << 8 }
        while sum >> 16 != 0 { sum = (sum & 0xFFFF) &+ (sum >> 16) }
        return UInt16(~sum & 0xFFFF)
    }

    public static func ipv4TransportChecksum(_ pkt: [UInt8], ihl: Int, totalLen: Int, proto: UInt8) -> UInt16 {
        var sum: UInt32 = 0
        sum &+= (UInt32(pkt[12]) << 8) | UInt32(pkt[13])
        sum &+= (UInt32(pkt[14]) << 8) | UInt32(pkt[15])
        sum &+= (UInt32(pkt[16]) << 8) | UInt32(pkt[17])
        sum &+= (UInt32(pkt[18]) << 8) | UInt32(pkt[19])
        sum &+= UInt32(proto)
        sum &+= UInt32(totalLen - ihl)
        var i = ihl
        while i + 1 < totalLen {
            sum &+= (UInt32(pkt[i]) << 8) | UInt32(pkt[i + 1])
            i += 2
        }
        if i < totalLen { sum &+= UInt32(pkt[i]) << 8 }
        while sum >> 16 != 0 { sum = (sum & 0xFFFF) &+ (sum >> 16) }
        return UInt16(~sum & 0xFFFF)
    }

    public static func ipv6TransportChecksum(_ pkt: [UInt8], next: UInt8, offset: Int = 40, upperLen: Int) -> UInt16 {
        var sum: UInt32 = 0
        for i in stride(from: 8, to: 40, by: 2) {
            sum &+= (UInt32(pkt[i]) << 8) | UInt32(pkt[i + 1])
        }
        sum &+= UInt32((upperLen >> 16) & 0xFFFF)
        sum &+= UInt32(upperLen & 0xFFFF)
        sum &+= UInt32(next)
        var i = offset
        let end = offset + upperLen
        while i + 1 < end {
            sum &+= (UInt32(pkt[i]) << 8) | UInt32(pkt[i + 1])
            i += 2
        }
        if i < end { sum &+= UInt32(pkt[i]) << 8 }
        while sum >> 16 != 0 { sum = (sum & 0xFFFF) &+ (sum >> 16) }
        return UInt16(~sum & 0xFFFF)
    }

    public static func ipv4TCPPacket(src: (UInt8, UInt8, UInt8, UInt8),
                                     dst: (UInt8, UInt8, UInt8, UInt8),
                                     srcPort: UInt16, dstPort: UInt16,
                                     seq: UInt32, ack: UInt32, flags: UInt8,
                                     payload: [UInt8] = [],
                                     ihlWords: Int = 5,
                                     fragField: UInt16 = 0x4000,
                                     computeChecksums: Bool = true) -> Data {
        let ihl = max(5, ihlWords) * 4
        let total = ihl + 20 + payload.count
        var pkt = [UInt8](repeating: 0, count: total)
        pkt[0] = UInt8(0x40 | (ihl / 4))
        pkt[2] = UInt8((total >> 8) & 0xFF); pkt[3] = UInt8(total & 0xFF)
        pkt[6] = UInt8((fragField >> 8) & 0xFF); pkt[7] = UInt8(fragField & 0xFF)
        pkt[8] = 64
        pkt[9] = 6
        pkt[12] = src.0; pkt[13] = src.1; pkt[14] = src.2; pkt[15] = src.3
        pkt[16] = dst.0; pkt[17] = dst.1; pkt[18] = dst.2; pkt[19] = dst.3

        pkt[ihl] = UInt8(srcPort >> 8); pkt[ihl + 1] = UInt8(srcPort & 0xFF)
        pkt[ihl + 2] = UInt8(dstPort >> 8); pkt[ihl + 3] = UInt8(dstPort & 0xFF)
        pkt[ihl + 4] = UInt8((seq >> 24) & 0xFF); pkt[ihl + 5] = UInt8((seq >> 16) & 0xFF)
        pkt[ihl + 6] = UInt8((seq >> 8) & 0xFF); pkt[ihl + 7] = UInt8(seq & 0xFF)
        pkt[ihl + 8] = UInt8((ack >> 24) & 0xFF); pkt[ihl + 9] = UInt8((ack >> 16) & 0xFF)
        pkt[ihl + 10] = UInt8((ack >> 8) & 0xFF); pkt[ihl + 11] = UInt8(ack & 0xFF)
        pkt[ihl + 12] = 0x50
        pkt[ihl + 13] = flags
        pkt[ihl + 14] = 0x40; pkt[ihl + 15] = 0x00
        if !payload.isEmpty {
            pkt.replaceSubrange((ihl + 20)..<total, with: payload)
        }
        if computeChecksums {
            let ipc = internetChecksum(pkt, offset: 0, length: ihl)
            pkt[10] = UInt8(ipc >> 8); pkt[11] = UInt8(ipc & 0xFF)
            if (fragField & 0x3FFF) == 0 {
                var tc = ipv4TransportChecksum(pkt, ihl: ihl, totalLen: total, proto: 6)
                if tc == 0 { tc = 0xFFFF }
                pkt[ihl + 16] = UInt8(tc >> 8); pkt[ihl + 17] = UInt8(tc & 0xFF)
            }
        }
        return Data(pkt)
    }

    public static func ipv4UDPPacket(src: (UInt8, UInt8, UInt8, UInt8),
                                     dst: (UInt8, UInt8, UInt8, UInt8),
                                     srcPort: UInt16, dstPort: UInt16,
                                     payload: [UInt8] = [],
                                     zeroUDPChecksum: Bool = false) -> Data {
        let ihl = 20
        let udpLen = 8 + payload.count
        let total = ihl + udpLen
        var pkt = [UInt8](repeating: 0, count: total)
        pkt[0] = 0x45
        pkt[2] = UInt8((total >> 8) & 0xFF); pkt[3] = UInt8(total & 0xFF)
        pkt[6] = 0x40; pkt[7] = 0x00
        pkt[8] = 64
        pkt[9] = 17
        pkt[12] = src.0; pkt[13] = src.1; pkt[14] = src.2; pkt[15] = src.3
        pkt[16] = dst.0; pkt[17] = dst.1; pkt[18] = dst.2; pkt[19] = dst.3
        pkt[20] = UInt8(srcPort >> 8); pkt[21] = UInt8(srcPort & 0xFF)
        pkt[22] = UInt8(dstPort >> 8); pkt[23] = UInt8(dstPort & 0xFF)
        pkt[24] = UInt8(udpLen >> 8); pkt[25] = UInt8(udpLen & 0xFF)
        if !payload.isEmpty {
            pkt.replaceSubrange(28..<total, with: payload)
        }
        let ipc = internetChecksum(pkt, offset: 0, length: ihl)
        pkt[10] = UInt8(ipc >> 8); pkt[11] = UInt8(ipc & 0xFF)
        if !zeroUDPChecksum {
            var uc = ipv4TransportChecksum(pkt, ihl: ihl, totalLen: total, proto: 17)
            if uc == 0 { uc = 0xFFFF }
            pkt[26] = UInt8(uc >> 8); pkt[27] = UInt8(uc & 0xFF)
        }
        return Data(pkt)
    }

    public static func ipv6TCPPacket(src: [UInt8], dst: [UInt8],
                                     srcPort: UInt16, dstPort: UInt16,
                                     seq: UInt32, ack: UInt32, flags: UInt8,
                                     payload: [UInt8] = [],
                                     computeChecksum: Bool = true) -> Data {
        let upperLen = 20 + payload.count
        var pkt = [UInt8](repeating: 0, count: 40 + upperLen)
        pkt[0] = 0x60
        pkt[4] = UInt8((upperLen >> 8) & 0xFF); pkt[5] = UInt8(upperLen & 0xFF)
        pkt[6] = 6
        pkt[7] = 64
        pkt.replaceSubrange(8..<24, with: src)
        pkt.replaceSubrange(24..<40, with: dst)
        pkt[40] = UInt8(srcPort >> 8); pkt[41] = UInt8(srcPort & 0xFF)
        pkt[42] = UInt8(dstPort >> 8); pkt[43] = UInt8(dstPort & 0xFF)
        pkt[44] = UInt8((seq >> 24) & 0xFF); pkt[45] = UInt8((seq >> 16) & 0xFF)
        pkt[46] = UInt8((seq >> 8) & 0xFF); pkt[47] = UInt8(seq & 0xFF)
        pkt[48] = UInt8((ack >> 24) & 0xFF); pkt[49] = UInt8((ack >> 16) & 0xFF)
        pkt[50] = UInt8((ack >> 8) & 0xFF); pkt[51] = UInt8(ack & 0xFF)
        pkt[52] = 0x50
        pkt[53] = flags
        if !payload.isEmpty {
            pkt.replaceSubrange(60..<(40 + upperLen), with: payload)
        }
        if computeChecksum {
            var tc = ipv6TransportChecksum(pkt, next: 6, offset: 40, upperLen: upperLen)
            if tc == 0 { tc = 0xFFFF }
            pkt[56] = UInt8(tc >> 8); pkt[57] = UInt8(tc & 0xFF)
        }
        return Data(pkt)
    }

    public static func ipv6UDPPacket(src: [UInt8], dst: [UInt8],
                                     srcPort: UInt16, dstPort: UInt16,
                                     payload: [UInt8] = [],
                                     computeChecksum: Bool = true) -> Data {
        let upperLen = 8 + payload.count
        var pkt = [UInt8](repeating: 0, count: 40 + upperLen)
        pkt[0] = 0x60
        pkt[4] = UInt8((upperLen >> 8) & 0xFF); pkt[5] = UInt8(upperLen & 0xFF)
        pkt[6] = 17
        pkt[7] = 64
        pkt.replaceSubrange(8..<24, with: src)
        pkt.replaceSubrange(24..<40, with: dst)
        pkt[40] = UInt8(srcPort >> 8); pkt[41] = UInt8(srcPort & 0xFF)
        pkt[42] = UInt8(dstPort >> 8); pkt[43] = UInt8(dstPort & 0xFF)
        pkt[44] = UInt8((upperLen >> 8) & 0xFF); pkt[45] = UInt8(upperLen & 0xFF)
        if !payload.isEmpty {
            pkt.replaceSubrange(48..<(40 + upperLen), with: payload)
        }
        if computeChecksum {
            var uc = ipv6TransportChecksum(pkt, next: 17, offset: 40, upperLen: upperLen)
            if uc == 0 { uc = 0xFFFF }
            pkt[46] = UInt8(uc >> 8); pkt[47] = UInt8(uc & 0xFF)
        }
        return Data(pkt)
    }

    public static func tlsClientHello(sni: String, alpn: [String] = [], extraGREASE: Bool = false) -> Data {
        var exts: [UInt8] = []
        if extraGREASE {
            exts.append(contentsOf: [0x0A, 0x0A, 0x00, 0x00])
        }
        // SNI extension (type 0x0000)
        let sniBytes = Array(sni.utf8)
        let listLen = 3 + sniBytes.count
        let extLen = 2 + listLen
        exts.append(contentsOf: [0x00, 0x00, UInt8(extLen >> 8), UInt8(extLen & 0xFF)])
        exts.append(contentsOf: [UInt8(listLen >> 8), UInt8(listLen & 0xFF)])
        exts.append(0x00)
        exts.append(contentsOf: [UInt8(sniBytes.count >> 8), UInt8(sniBytes.count & 0xFF)])
        exts.append(contentsOf: sniBytes)

        if !alpn.isEmpty {
            var alpnList: [UInt8] = []
            for proto in alpn {
                let pb = Array(proto.utf8)
                alpnList.append(UInt8(pb.count))
                alpnList.append(contentsOf: pb)
            }
            let alpnExtLen = 2 + alpnList.count
            exts.append(contentsOf: [0x00, 0x10, UInt8(alpnExtLen >> 8), UInt8(alpnExtLen & 0xFF)])
            exts.append(contentsOf: [UInt8(alpnList.count >> 8), UInt8(alpnList.count & 0xFF)])
            exts.append(contentsOf: alpnList)
        }

        var body: [UInt8] = []
        body.append(contentsOf: [0x03, 0x03]) // TLS 1.2 legacy version
        body.append(contentsOf: [UInt8](repeating: 0xAA, count: 32)) // random
        body.append(0x00) // session id len
        body.append(contentsOf: [0x00, 0x02, 0x13, 0x01]) // cipher suites
        body.append(contentsOf: [0x01, 0x00]) // compression
        body.append(contentsOf: [UInt8(exts.count >> 8), UInt8(exts.count & 0xFF)])
        body.append(contentsOf: exts)

        let hsLen = body.count
        var hs: [UInt8] = [0x01, UInt8((hsLen >> 16) & 0xFF), UInt8((hsLen >> 8) & 0xFF), UInt8(hsLen & 0xFF)]
        hs.append(contentsOf: body)

        let recLen = hs.count
        var rec: [UInt8] = [0x16, 0x03, 0x01, UInt8(recLen >> 8), UInt8(recLen & 0xFF)]
        rec.append(contentsOf: hs)
        return Data(rec)
    }
}
