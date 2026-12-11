import Foundation
import Network
import FlameShared

final class PhysicalPath: @unchecked Sendable {
    static let shared = PhysicalPath()
    var interface: NWInterface? { nil }
}

final class StubTunnelEngine: TunnelEngine, @unchecked Sendable {
    let name: String
    let kind: String = "stub"
    let routes: [String] = []
    let addresses: [String] = []
    let terminatesFlows: Bool = true
    let excludeRoutes: [String] = []
    let outboundTargets: [String] = []
    let dnsServers: [String] = []
    let dnsMatchDomain: String = ""
    let mtu: Int = 1500
    init(name: String) { self.name = name }
    func prepare(config: [String: Any]) {}
    func start(config: [String: Any], completion: @escaping (Error?) -> Void) { completion(nil) }
    func stop() {}
    func deliver(_ packet: Data, domain: String?, policy: String?) {}
    func health() -> Bool? { true }
    func probeLatency(completion: @escaping (Double?) -> Void) { completion(10) }
    func freshness() -> Double? { 0 }
    func onOutbound(_ handler: @escaping (Data) -> Void) {}
    func handleMessage(_ message: Data, completion: @escaping (Data?) -> Void) { completion(nil) }
}

@main
struct Suite03Main {
    static func main() {
        let runner = PropRunner(suiteName: "Suite03_RoutingAndRules")

        // 1. IPPrefix / RouteTable IPv4 & IPv6 radix trie LPM vs naive linear scan (e9bc594, b19ec9d)
        runner.property(
            "route_table_v4_and_v6_lpm_equivalence",
            commits: ["e9bc594", "b19ec9d"]
        ) { rng, trials in
            for _ in 0..<trials {
                let stub = StubTunnelEngine(name: "stub")
                var entries4: [(IPPrefix, Outbound)] = []
                let count4 = Gen.int(&rng, in: 3...15)
                // Always include non-byte-aligned prefixes like /10, /12, /19, /23
                let edgeCIDRs = ["100.64.0.0/10", "10.0.0.0/12", "172.16.0.0/19", "192.168.0.0/23"]
                for (i, c) in edgeCIDRs.enumerated() {
                    if let pfx = IPPrefix(cidr: c) {
                        entries4.append((pfx, .stream(stub, policy: "edge-\(i + 1)")))
                    }
                }
                for i in 0..<count4 {
                    let cidr = Gen.ipv4CIDR(&rng, prefixRange: 1...32)
                    if let pfx = IPPrefix(cidr: cidr) {
                        entries4.append((pfx, .stream(stub, policy: "n-\(100 + i)")))
                    }
                }
                let table4 = RouteTable(entries: entries4)

                for _ in 0..<10 {
                    let ip = Gen.ipv4(&rng)
                    let trieMatch = table4.match(ip)
                    // Naive linear LPM (last inserted wins on tie, matching RouteTable.insert overwrite)
                    var bestPrefix = -1
                    var bestVal: Outbound? = nil
                    for (pfx, val) in entries4 {
                        if pfx.contains(ip) && pfx.prefixLength >= bestPrefix {
                            bestPrefix = pfx.prefixLength
                            bestVal = val
                        }
                    }
                    try propAssertEqual(trieMatch?.displayName, bestVal?.displayName, "IPv4 RouteTable LPM mismatch")
                }

                // IPv6 RouteTable6 LPM
                var entries6: [(IPv6Prefix, Outbound)] = []
                let count6 = Gen.int(&rng, in: 3...12)
                for i in 0..<count6 {
                    let cidr = Gen.ipv6CIDR(&rng, prefixRange: 8...128)
                    if let pfx = IPv6Prefix(cidr: cidr) {
                        entries6.append((pfx, .stream(stub, policy: "v6-\(200 + i)")))
                    }
                }
                let table6 = RouteTable6(entries: entries6)
                for _ in 0..<8 {
                    let addr = Gen.ipv6Bytes(&rng)
                    let trieMatch = table6.match(addr)
                    var bestPrefix = -1
                    var bestVal: Outbound? = nil
                    for (pfx, val) in entries6 {
                        if pfx.contains(addr) && pfx.prefixLength >= bestPrefix {
                            bestPrefix = pfx.prefixLength
                            bestVal = val
                        }
                    }
                    try propAssertEqual(trieMatch?.displayName, bestVal?.displayName, "IPv6 RouteTable6 LPM mismatch")
                }
            }
        }

        // 2. WildcardMatch vs reference DP matcher + ReDoS linear-time bound
        runner.property(
            "wildcard_match_dp_equivalence_and_redos_bound",
            commits: ["4a4ed6f", "904a0f9"]
        ) { rng, trials in
            func refMatch(_ pattern: String, _ text: String) -> Bool {
                let p = Array(pattern.lowercased())
                let t = Array(text.lowercased())
                var dp = Array(repeating: Array(repeating: false, count: t.count + 1), count: p.count + 1)
                dp[0][0] = true
                for i in 1...p.count {
                    if p[i - 1] == "*" { dp[i][0] = dp[i - 1][0] }
                }
                if p.isEmpty || t.isEmpty {
                    return dp[p.count][t.count]
                }
                for i in 1...p.count {
                    for j in 1...t.count {
                        if p[i - 1] == "*" {
                            dp[i][j] = dp[i - 1][j] || dp[i][j - 1]
                        } else if p[i - 1] == "?" || p[i - 1] == t[j - 1] {
                            dp[i][j] = dp[i - 1][j - 1]
                        }
                    }
                }
                return dp[p.count][t.count]
            }

            for _ in 0..<trials {
                let pChars = Array("abc*?")
                let tChars = Array("abc")
                let plen = Gen.int(&rng, in: 1...10)
                let tlen = Gen.int(&rng, in: 0...12)
                let pat = String((0..<plen).map { _ in Gen.pick(&rng, from: pChars) })
                let txt = String((0..<tlen).map { _ in Gen.pick(&rng, from: tChars) })
                try propAssertEqual(WildcardMatch.matches(pat, txt),
                                    refMatch(pat, txt),
                                    "WildcardMatch(\(pat), \(txt))")
            }

            // ReDoS bound: 40 '*' wildcards on 64-char non-matching string must finish quickly
            let evilPat = String(repeating: "*a", count: 30) + "z"
            let evilTxt = String(repeating: "a", count: 64)
            let t0 = DispatchTime.now().uptimeNanoseconds
            let res = WildcardMatch.matches(evilPat, evilTxt)
            let ms = Double(DispatchTime.now().uptimeNanoseconds - t0) / 1_000_000.0
            try propAssert(!res, "evil ReDoS pattern should not match")
            try propAssert(ms < 50.0, "WildcardMatch ReDoS bound exceeded: \(ms) ms")
        }

        // 3. RuleEngine segment-hash equivalence & rematch cycle guard
        runner.property(
            "rule_engine_segment_hash_parity_and_rematch_cycle",
            commits: ["8d31a0d", "cd47c02", "e96fb8b", "b7d1e64", "34d367f", "ad544b4", "904a0f9", "4a4ed6f"]
        ) { rng, trials in
            for _ in 0..<trials {
                var ruleLines: [String] = []
                var expected: [(kind: String, domain: String, policy: String)] = []
                let n = Gen.int(&rng, in: 5...25)
                let policies = ["DIRECT", "REJECT"]
                for _ in 0..<n {
                    let dom = Gen.hostname(&rng, labelsRange: 2...3)
                    let pol = Gen.pick(&rng, from: policies)
                    if Gen.bool(&rng) {
                        ruleLines.append("DOMAIN,\(dom),\(pol)")
                        expected.append(("DOMAIN", dom.lowercased(), pol))
                    } else {
                        ruleLines.append("DOMAIN-SUFFIX,\(dom),\(pol)")
                        expected.append(("DOMAIN-SUFFIX", dom.lowercased(), pol))
                    }
                }
                guard let engine = RuleEngine.build(
                    ruleLines: ruleLines,
                    engines: [],
                    resolvePolicy: { name in
                        if name == "DIRECT" { return .direct }
                        if name == "REJECT" { return .reject(.reject) }
                        return nil
                    }
                ) else {
                    throw PropFailure("RuleEngine.build returned nil")
                }
                for _ in 0..<5 {
                    let q = expected.isEmpty ? Gen.hostname(&rng) : (Gen.bool(&rng) ? Gen.pick(&rng, from: expected).domain : "sub.\(Gen.pick(&rng, from: expected).domain)")
                    let ctx = MatchContext(
                        destination: 0, port: 443, domain: q, ipProtocol: 6
                    )
                    let actual = engine.matchedRule(for: ctx)?.outbound
                    var ref: Outbound? = nil
                    for e in expected {
                        if e.kind == "DOMAIN" && q == e.domain {
                            ref = e.policy == "DIRECT" ? .direct : .reject(.reject)
                            break
                        } else if e.kind == "DOMAIN-SUFFIX" && (q == e.domain || q.hasSuffix(".\(e.domain)")) {
                            ref = e.policy == "DIRECT" ? .direct : .reject(.reject)
                            break
                        }
                    }
                    try propAssertEqual(actual?.displayName, ref?.displayName, "RuleEngine segment hash mismatch for \(q)")
                }
            }

            // Rematch cycle guard terminates with .reject
            let stub = StubTunnelEngine(name: "stub")
            let tA = RematchTarget(proxyName: "goA", rematchName: "goA", subRule: "A")
            let tB = RematchTarget(proxyName: "goB", rematchName: "goB", subRule: "B")
            guard let cyclicEngine = RuleEngine.build(
                ruleLines: ["DOMAIN,loop.example.com,goA"],
                engines: [stub],
                subRules: [
                    "A": ["DOMAIN,loop.example.com,goB"],
                    "B": ["DOMAIN,loop.example.com,goA"]
                ],
                rematchProxies: ["goa": tA, "gob": tB],
                resolvePolicy: { name in
                    if name == "goA" || name == "goB" || name == "DIRECT" { return .direct }
                    if name == "REJECT" { return .reject(.reject) }
                    return nil
                }
            ) else {
                throw PropFailure("cyclicEngine build returned nil")
            }
            let ctx = MatchContext(
                destination: 0, port: 443, domain: "loop.example.com", ipProtocol: 6
            )
            let res = cyclicEngine.matchedRule(for: ctx)
            try propAssertEqual(res?.outbound.displayName, Outbound.reject(.reject).displayName, "REMATCH cycle must terminate with .reject")
        }

        // 4. MMDBReader fuzz safety (avoiding self-pointer loop in metadata, witnessed separately)
        runner.property(
            "mmdb_reader_truncated_and_corrupt_bounds_safety",
            commits: ["911a7a4", "01f709", "f82b1a6"]
        ) { rng, trials in
            for _ in 0..<trials {
                var blob = Array(Gen.arbitraryData(&rng, lenRange: 0...128))
                if Gen.bool(&rng) {
                    // Append MaxMind marker + truncated/corrupt metadata
                    let marker: [UInt8] = [0xAB, 0xCD, 0xEF, 0x4D, 0x61, 0x78, 0x4D,
                                           0x69, 0x6E, 0x64, 0x2E, 0x63, 0x6F, 0x6D]
                    blob.append(contentsOf: marker)
                    blob.append(contentsOf: Gen.arbitraryData(&rng, lenRange: 0...24))
                }
                if let reader = MMDBReader(data: Data(blob)) {
                    let ip = Gen.ipv4(&rng)
                    _ = reader.countryCode(ipv4: ip)
                    _ = reader.displayCountryCode(ipv4: ip)
                    _ = reader.autonomousSystem(ipv4: ip)
                }
            }
        }

        // 5. ProtocolSniffer TLS SNI / HTTP Host / SYN-exclusion / fuzz safety
        runner.property(
            "protocol_sniffer_sni_http_and_syn_exclusion",
            commits: ["c891c95", "98c3aa7", "9e16ce8"]
        ) { rng, trials in
            for _ in 0..<trials {
                let host = Gen.hostname(&rng)
                let hello = Gen.tlsClientHello(sni: host, alpn: ["h2", "http/1.1"], extraGREASE: true)
                try propAssertEqual(ProtocolSniffer.sniff(payload: hello, isTCP: true, port: 443), "HTTPS", "TLS sniff")
                try propAssertEqual(ProtocolSniffer.sniffHost(payload: hello, isTCP: true), host.lowercased(), "TLS SNI")

                let port = Gen.port(&rng)
                let httpReq = Data("GET /test HTTP/1.1\r\nHost: \(host):\(port)\r\n\r\n".utf8)
                try propAssertEqual(ProtocolSniffer.sniff(payload: httpReq, isTCP: true, port: 80), "HTTP", "HTTP sniff")
                try propAssertEqual(ProtocolSniffer.sniffHost(payload: httpReq, isTCP: true), host.lowercased(), "HTTP Host")

                // SYN packets never cache protocol
                let key = RuleHitStore.ConnKey(src: IPPrefix.parseIP("198.19.0.1")!,
                                               srcPort: 1000,
                                               dst: IPPrefix.parseIP("1.1.1.1")!,
                                               dstPort: 443, proto: 6)
                let synRes = ProtocolSniffer.shared.identifyInfo(key: key, payload: hello, isTCP: true, isSYN: true)
                try propAssert(synRes.proto == nil && synRes.host == nil, "SYN must not sniff/cache")

                // Random bytes never crash sniff/sniffHost
                let fuzz = Gen.arbitraryData(&rng, lenRange: 0...128)
                _ = ProtocolSniffer.sniff(payload: fuzz, isTCP: Gen.bool(&rng), port: Gen.port(&rng))
                _ = ProtocolSniffer.sniffHost(payload: fuzz, isTCP: true)
            }
        }

        // 6. LatencyStore & SmartGroupRanking & RequestLog
        runner.property(
            "latency_store_cooldown_and_request_log_ring",
            commits: ["5b98299", "784ecd2", "240040d", "9d4b1d0", "cf0f5ab", "97832b2", "118588d", "d57176e"]
        ) { rng, trials in
            let store = LatencyStore.shared
            for i in 0..<min(trials, 50) {
                let node = "prop-node-\(i)-\(UUID().uuidString.prefix(6))"
                store.recordFailure(node, isUDP: false)
                try propAssert(store.isFailing(node, isUDP: false, maxFailedTimes: 1), "TCP failure recorded")
                try propAssert(!store.isFailing(node, isUDP: true, maxFailedTimes: 1), "TCP failure isolated from UDP")
                store.recordSuccess(node, connectMs: 42, isUDP: false)
                try propAssert(!store.isFailing(node, isUDP: false, maxFailedTimes: 1), "success clears failure")
            }

            let log = RequestLog.shared
            log.setLimit(50)
            for _ in 0..<trials {
                let host = Gen.hostname(&rng)
                let id = log.begin(host: host, port: 443, rule: "MATCH", group: nil, policy: "DIRECT", kind: "direct", proto: "TCP")
                log.updateTraffic(id, bytesIn: 100, bytesOut: 200)
                log.finish(id, bytesIn: 100, bytesOut: 200, error: nil)
            }
            let snap = log.liveSnapshot()
            try propAssert(snap.count <= 50, "RequestLog respects limit")
        }

        exit(runner.run())
    }
}
