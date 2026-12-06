import Foundation
import FlameShared

@main
struct Suite07Main {
    static func main() {
        let runner = PropRunner(suiteName: "Suite07_HelperGatewayDHCP")

        // 1. PortAttributionTable: upsert, 900s TTL expiry, JSON escaping, 8192 bounded eviction
        runner.property(
            "helper_swift_attribution_upsert_ttl_escaping_and_eviction",
            commits: ["phase0-helper-swift"]
        ) { rng, trials in
            let table = PortAttributionTable()
            let now: Int64 = 1_700_000_000
            var expectedLive: Set<Int> = []
            for i in 0..<max(trials, 200) {
                let port = 10000 + i
                let pid = 500 + Int(Gen.uint16(&rng) % 500)
                let expired = (i % 3 == 0)
                let ts = expired
                    ? (now - PortAttributionTable.historySeconds - Int64(1 + (i % 50)))
                    : (now - Int64(i % 800))
                if !expired { expectedLive.insert(port) }
                table.upsert(port: port, pid: pid, name: "proc_\(i)", path: "/usr/bin/proc_\(i)", now: ts)
            }

            // Control chars, quotes, backslashes
            table.upsert(
                port: 20001,
                pid: 9001,
                name: "app\"with\\quote\n\t\u{01}",
                path: "/Applications/My \"App\"\\bin/test\nexe",
                now: now
            )
            expectedLive.insert(20001)

            let jsonData = table.buildJSON(now: now)
            let obj = try JSONSerialization.jsonObject(with: jsonData) as? [String: Any]
            guard let ports = obj?["ports"] as? [String: [String: Any]] else {
                throw PropFailure("invalid JSON output from PortAttributionTable.buildJSON")
            }
            try propAssertEqual(ports.count, expectedLive.count, "live port count matches 900s TTL")
            try propAssertEqual(ports["20001"]?["name"] as? String, "app\"with\\quote\n\t\u{01}", "JSON name escaping")
            try propAssertEqual(ports["20001"]?["path"] as? String, "/Applications/My \"App\"\\bin/test\nexe", "JSON path escaping")

            // Bounded eviction at 8192 slots
            for i in 0..<(PortAttributionTable.maxEntries + 150) {
                let port = 22000 + i
                let ts = (i % 10 == 0) ? (now - PortAttributionTable.historySeconds - 30) : (now - 5 + Int64(i % 5))
                table.upsert(port: port, pid: 1000 + (i % 100), name: "evict", path: "/usr/bin/evict", now: ts)
            }
            try propAssertEqual(table.count, PortAttributionTable.maxEntries, "table bounded at 8192")
            let evictJSON = table.buildJSON(now: now)
            let evictObj = try JSONSerialization.jsonObject(with: evictJSON) as? [String: Any]
            let evictPorts = evictObj?["ports"] as? [String: Any]
            let newestKey = "\(22000 + PortAttributionTable.maxEntries + 149)"
            try propAssert(evictPorts?[newestKey] != nil, "newest port survives eviction")
        }

        // 2. NetstatParser: Skywalk IPv4, spaces in name, UDP, IPv6, empty name, fuzz safety
        runner.property(
            "helper_swift_netstat_parser_and_fuzz",
            commits: ["phase0-helper-swift"]
        ) { rng, trials in
            let cases: [(String, Int, Int, String)] = [
                ("tcp4       0      0  10.0.0.3.63165         198.18.3.133.443       ESTABLISHED        12400         3022  262144  131440      WeatherMenu:1142   00000 00000000 0000000000000000 00000000 00000000      0      0 000000\n", 63165, 1142, "WeatherMenu"),
                ("tcp4       0      0  10.0.0.3.63467         198.18.3.34.443        TIME_WAIT          11770         2033  262144  131440 DeepSeek Harness:87357  02131 00000108 0000000003748264 00000081 04000900      0      0 000000\n", 63467, 87357, "DeepSeek Harness"),
                ("udp4       0      0  10.0.0.3.51468         198.18.13.52.123                              0           48  786896    9216           Safari:56179  00002 00000000 000000000338a2a4 00000000 04202900      2      0 000002\n", 51468, 56179, "Safari"),
                ("tcp6       0      0  fe80::10d9:8040:.65532 fe80::10a6:3573:.58905 ESTABLISHED      2235606      1049098  131072  131072         rapportd:664    00102 00000004 000000000366b73c 20080083 01000800      3      0 000004\n", 65532, 664, "rapportd"),
                ("tcp6       0      0  ::1.18080              *.*                    LISTEN                 0            0  131072  131072                 :34340  00100 00000006 00000000036b5340 00000000 00000800      1      0 000000\n", 18080, 34340, ""),
            ]
            for (line, expPort, expPID, expName) in cases {
                guard let parsed = NetstatParser.parseLine(line) else {
                    throw PropFailure("failed to parse netstat line: \(line)")
                }
                try propAssertEqual(parsed.port, expPort, "parsed port")
                try propAssertEqual(parsed.pid, expPID, "parsed pid")
                try propAssertEqual(parsed.name, expName, "parsed name")
            }

            // Fuzz safety
            for _ in 0..<trials {
                let raw = Gen.arbitraryData(&rng, lenRange: 0...120)
                let str = String(decoding: raw, as: UTF8.self)
                _ = NetstatParser.parseLine(str)
            }
        }

        // 3. LocalHTTPValidator: Host == 127.0.0.1:19517, rejects Origin / Referer, GET-only
        runner.property(
            "helper_http_host_origin_referer_and_method_security",
            commits: ["phase0-helper-swift"]
        ) { rng, trials in
            let validPaths = ["/mapping", "/status", "/gateway/status", "/dhcp/leases", "/"]
            for _ in 0..<trials {
                let path = Gen.pick(&rng, from: validPaths)
                let reqWithHost = "GET \(path) HTTP/1.1\r\nHost: 127.0.0.1:19517\r\n\r\n"
                try propAssertEqual(LocalHTTPValidator.validate(rawRequest: reqWithHost), .allowed(path: path), "valid Host allowed")

                let reqNoHost = "GET \(path) HTTP/1.1\r\n\r\n"
                try propAssertEqual(LocalHTTPValidator.validate(rawRequest: reqNoHost), .allowed(path: path), "no Host local allowed")

                let evilHost = "GET \(path) HTTP/1.1\r\nHost: \(Gen.hostname(&rng)):19517\r\n\r\n"
                if case .forbidden = LocalHTTPValidator.validate(rawRequest: evilHost) {
                } else {
                    throw PropFailure("evil Host must be forbidden")
                }

                let withOrigin = "GET \(path) HTTP/1.1\r\nHost: 127.0.0.1:19517\r\nOrigin: https://\(Gen.hostname(&rng))\r\n\r\n"
                if case .forbidden = LocalHTTPValidator.validate(rawRequest: withOrigin) {
                } else {
                    throw PropFailure("Origin header must be forbidden")
                }

                let withReferer = "GET \(path) HTTP/1.1\r\nHost: 127.0.0.1:19517\r\nReferer: https://\(Gen.hostname(&rng))/\r\n\r\n"
                if case .forbidden = LocalHTTPValidator.validate(rawRequest: withReferer) {
                } else {
                    throw PropFailure("Referer header must be forbidden")
                }

                let badMethod = Gen.pick(&rng, from: ["POST", "PUT", "DELETE", "PATCH"])
                let methodReq = "\(badMethod) \(path) HTTP/1.1\r\nHost: 127.0.0.1:19517\r\n\r\n"
                try propAssertEqual(LocalHTTPValidator.validate(rawRequest: methodReq), .methodNotAllowed, "non-GET rejected")
            }
        }

        // 4. GatewayModels Codable round-trip
        runner.property(
            "gateway_and_dhcp_models_codable_round_trip",
            commits: ["phase0-helper-swift"]
        ) { rng, trials in
            let enc = JSONEncoder()
            let dec = JSONDecoder()
            for _ in 0..<trials {
                let status = HelperStatusPayload(
                    version: 2,
                    pid: Int32(Gen.int(&rng, in: 100...99999)),
                    features: ["attribution", "gateway", "dhcp"],
                    gatewayRunning: Gen.bool(&rng),
                    dhcpRunning: Gen.bool(&rng)
                )
                let d1 = try enc.encode(status)
                try propAssertEqual(try dec.decode(HelperStatusPayload.self, from: d1), status, "HelperStatusPayload round-trip")

                let mode = Gen.pick(&rng, from: DHCPMode.allCases)
                let dhcpCfg = DHCPConfigPayload(
                    enabled: Gen.bool(&rng),
                    interfaceName: "en0",
                    mode: mode,
                    poolStart: "192.168.1.50",
                    poolEnd: "192.168.1.200",
                    leaseSeconds: UInt32(Gen.int(&rng, in: 900...1800))
                )
                let d2 = try enc.encode(dhcpCfg)
                try propAssertEqual(try dec.decode(DHCPConfigPayload.self, from: d2), dhcpCfg, "DHCPConfigPayload round-trip")
            }
        }

        // 5. GatewayRuleBuilder: interface name validation, subnet mask/CIDR, PF anchor rule generation
        runner.property(
            "gateway_pf_rule_builder_and_interface_validation",
            commits: ["phase1-gateway-mvp"]
        ) { rng, trials in
            let validIfaces = ["en0", "en1", "en5", "en12"]
            let invalidIfaces = [
                "", "lo0", "utun0", "utun4", "awdl0", "llw0", "anpi0", "ap1", "bridge0",
                "gif0", "stf0", "en0; rm -rf /", "en0\npass in all", "en 0", "EN0", "0en",
                "aaaaaaaaaaaaaaaaaaaa0"
            ]
            for bad in invalidIfaces {
                try propAssert(!GatewayRuleBuilder.isValidPhysicalInterfaceName(bad), "reject invalid iface \(bad)")
                let net = GatewayRuleBuilder.parseIPv4("192.168.1.0")!
                try propAssert(
                    GatewayRuleBuilder.generatePFAnchorRules(interfaceName: bad, subnetNetwork: net, prefixLength: 24) == nil,
                    "reject PF rules for invalid iface \(bad)"
                )
            }

            // Invalid prefix lengths & non-contiguous masks
            for badMask in ["0.0.0.0", "255.0.255.0", "192.168.1.1", "255.255.254.1"] {
                let m = GatewayRuleBuilder.parseIPv4(badMask)!
                try propAssert(GatewayRuleBuilder.subnetMaskToPrefixLength(m) == nil, "reject non-contiguous mask \(badMask)")
            }

            for _ in 0..<trials {
                let iface = Gen.pick(&rng, from: validIfaces)
                let prefix = Gen.int(&rng, in: 8...30)
                let hostMask: UInt32 = UInt32.max << (32 - prefix)
                let maskAddr = in_addr(s_addr: hostMask.bigEndian)
                try propAssertEqual(GatewayRuleBuilder.subnetMaskToPrefixLength(maskAddr), prefix, "prefix length round-trip")

                let o = Gen.ipv4Octets(&rng, avoidReserved: true)
                let ipStr = "\(o.0).\(o.1).\(o.2).\(o.3)"
                let maskStr = GatewayRuleBuilder.formatIPv4(maskAddr)
                guard let netInfo = GatewayRuleBuilder.networkCIDR(ip: ipStr, mask: maskStr) else {
                    throw PropFailure("networkCIDR failed for \(ipStr)/\(maskStr)")
                }
                try propAssertEqual(netInfo.prefixLength, prefix, "cidr prefix")

                guard let rules = GatewayRuleBuilder.generatePFAnchorRules(
                    interfaceName: iface,
                    subnetNetwork: netInfo.network,
                    prefixLength: netInfo.prefixLength
                ) else {
                    throw PropFailure("generatePFAnchorRules returned nil")
                }
                try propAssert(rules.contains("nat on \(iface) inet from \(netInfo.cidr) to ! 198.18.0.0/16 -> (\(iface))"), "PF nat rule")
                try propAssert(rules.contains("pass in quick on \(iface) inet from \(netInfo.cidr) to any keep state"), "PF pass in")
                try propAssert(rules.contains("pass out quick on \(iface) inet from \(netInfo.cidr) to any keep state"), "PF pass out")
                try propAssert(!rules.contains(";"), "no shell metacharacters in PF rules")
            }
        }

        exit(runner.run())
    }
}
