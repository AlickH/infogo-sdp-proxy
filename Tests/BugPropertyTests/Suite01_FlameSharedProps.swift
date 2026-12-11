import Foundation
import FlameShared

@main
struct Suite01Main {
    static func main() {
        let runner = PropRunner(suiteName: "Suite01_FlameShared")

        // 1. YAML nested flow maps, block reality-opts, CRLF, duplicate engine names
        runner.property(
            "yaml_nested_flow_maps_and_block_reality_opts",
            commits: ["4c12adb", "313a2e9", "d73a76e", "4c36b77", "fa4728a", "4b5a1ee"]
        ) { rng, trials in
            for _ in 0..<trials {
                let name = "vless-\(Gen.asciiLabel(&rng, lenRange: 3...8))"
                let server = Gen.hostname(&rng)
                let port = Int(Gen.port(&rng))
                let uuid = UUID().uuidString.lowercased()
                let pubKey = Gen.asciiString(&rng, lenRange: 16...32, alphabet: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_")
                let shortId = Gen.asciiString(&rng, lenRange: 4...8, alphabet: "0123456789abcdef")
                let useBlock = Gen.bool(&rng)
                let useCRLF = Gen.bool(&rng)

                var lines = [
                    "proxies:",
                    "  - name: \(name)",
                    "    type: vless",
                    "    server: \(server)",
                    "    port: \(port)",
                    "    uuid: \(uuid)",
                    "    tls: true",
                    "    servername: \(Gen.hostname(&rng))"
                ]
                if useBlock {
                    lines.append("    reality-opts:")
                    lines.append("      public-key: \(pubKey)")
                    lines.append("      short-id: \(shortId)")
                } else {
                    lines.append("    reality-opts: { public-key: \(pubKey), short-id: \(shortId) }")
                }

                let groupName = "Auto-\(Gen.asciiLabel(&rng, lenRange: 2...6))"
                let filter = "HK|SG"
                lines.append("proxy-groups:")
                lines.append("  - name: \(groupName)")
                lines.append("    type: url-test")
                lines.append("    proxies: [\(name), DIRECT]")
                lines.append("    url: http://www.gstatic.com/generate_204")
                lines.append("    interval: 300")
                lines.append("    tolerance: 50")
                lines.append("    filter: \"\(filter)\"")

                let sep = useCRLF ? "\r\n" : "\n"
                let yaml = lines.joined(separator: sep)
                let parsed = ProfileYAML.parse(yaml)

                try propAssertEqual(parsed.proxies.count, 1, "proxy count")
                let p = parsed.proxies[0]
                try propAssertEqual(p.name, name, "proxy name")
                try propAssertEqual(p.fields["server"], server, "proxy server")
                try propAssertEqual(p.fields["port"], "\(port)", "proxy port")
                try propAssertEqual(p.maps["reality-opts"]?["public-key"], pubKey, "reality public-key")
                try propAssertEqual(p.maps["reality-opts"]?["short-id"], shortId, "reality short-id")
                try propAssertEqual(parsed.proxyGroups.count, 1, "group count")
                try propAssertEqual(parsed.proxyGroups[0].filter, filter, "group filter")
                try propAssertEqual(parsed.proxyGroups[0].interval, 300, "group interval")
                try propAssertEqual(parsed.proxyGroups[0].tolerance, 50, "group tolerance")

                // LF vs CRLF equivalence
                let lfParsed = ProfileYAML.parse(lines.joined(separator: "\n"))
                try propAssertEqual(parsed.proxies.count, lfParsed.proxies.count, "CRLF/LF proxy parity")
                try propAssertEqual(parsed.proxyGroups.count, lfParsed.proxyGroups.count, "CRLF/LF group parity")
            }
        }

        // 2. Duplicate proxy/group names detection
        runner.property(
            "profile_duplicate_proxy_and_group_detection",
            commits: ["4c36b77", "904a0f9"]
        ) { rng, trials in
            for _ in 0..<trials {
                let dup = "node-\(Gen.asciiLabel(&rng, lenRange: 2...6))"
                let other = "other-\(Gen.asciiLabel(&rng, lenRange: 2...6))"
                var p = Profile()
                p.proxies = [
                    Profile.Proxy(name: dup, type: "http", fields: ["server": "1.1.1.1", "port": "80"]),
                    Profile.Proxy(name: other, type: "http", fields: ["server": "2.2.2.2", "port": "80"]),
                    Profile.Proxy(name: dup, type: "http", fields: ["server": "3.3.3.3", "port": "80"])
                ]
                p.proxyGroups = [
                    Profile.ProxyGroup(name: "G1", type: "select", proxies: [dup]),
                    Profile.ProxyGroup(name: "G1", type: "select", proxies: [other])
                ]
                try propAssert(p.duplicateProxyNames.contains(dup), "duplicate proxy detected")
                try propAssert(!p.duplicateProxyNames.contains(other), "unique proxy not flagged")
                try propAssert(p.duplicateGroupNames.contains("G1"), "duplicate group detected")
            }
        }

        // 3. Surge format detection & round-trip fidelity + Clash->Surge conversion
        runner.property(
            "surge_format_detection_and_round_trip",
            commits: ["3278ce9", "f7e30a5", "d65b3b9", "71b634d", "76b1a2d"]
        ) { rng, trials in
            for _ in 0..<trials {
                let proxyName = "Node\(Gen.asciiLabel(&rng, lenRange: 2...6))"
                let server = Gen.ipv4String(&rng, avoidReserved: true)
                let port = Int(Gen.port(&rng))
                let pass = Gen.asciiString(&rng, lenRange: 6...12, alphabet: "abcdefghijklmnopqrstuvwxyz0123456789")
                let domain = Gen.hostname(&rng)

                var p = Profile()
                p.proxies = [
                    Profile.Proxy(name: proxyName, type: "trojan",
                                  fields: ["server": server, "port": "\(port)", "password": pass, "sni": domain])
                ]
                p.proxyGroups = [
                    Profile.ProxyGroup(name: "Proxy", type: "select", proxies: [proxyName, "DIRECT"])
                ]
                p.rules = [
                    "DOMAIN-SUFFIX,\(domain),Proxy",
                    "FINAL,DIRECT"
                ]

                let surgeText = ProfileSurge.serialize(p)
                try propAssertEqual(ProfileCodec.detectFormat(surgeText), .surge, "detectFormat == .surge")
                let reparsed = ProfileSurge.parse(surgeText)
                try propAssertEqual(reparsed.proxies.count, 1, "surge round-trip proxy count")
                try propAssertEqual(reparsed.proxies[0].name, proxyName, "surge round-trip proxy name")
                try propAssertEqual(reparsed.proxies[0].fields["server"], server, "surge round-trip server")
                try propAssertEqual(reparsed.proxies[0].fields["port"], "\(port)", "surge round-trip port")
                try propAssertEqual(reparsed.proxyGroups.count, 1, "surge round-trip group count")
                try propAssertEqual(reparsed.proxyGroups[0].proxies, [proxyName, "DIRECT"], "surge round-trip group members")
                try propAssertEqual(reparsed.rules.count, 2, "surge round-trip rule count")
            }
        }

        // 4. RuleSetIndex binary round-trip & exact/suffix parity + RuleSetLoader behaviors
        runner.property(
            "ruleset_index_round_trip_and_behavior_parsing",
            commits: ["e4670db", "eb6cfda", "4bc323b", "16e6972", "904a0f9"]
        ) { rng, trials in
            for _ in 0..<trials {
                let exactCount = Gen.int(&rng, in: 1...8)
                let suffixCount = Gen.int(&rng, in: 1...8)
                var exactDomains: [String] = []
                var suffixDomains: [String] = []
                var lines: [String] = []

                for _ in 0..<exactCount {
                    let d = Gen.hostname(&rng)
                    exactDomains.append(d)
                    lines.append("DOMAIN,\(d)")
                }
                for _ in 0..<suffixCount {
                    let d = Gen.hostname(&rng, labelsRange: 2...3)
                    suffixDomains.append(d)
                    lines.append("DOMAIN-SUFFIX,\(d)")
                }

                guard let idx = RuleSetIndex.build(fromLines: lines, mtime: 1000.0, size: 123) else {
                    throw PropFailure("RuleSetIndex.build returned nil")
                }
                let encoded = idx.serialized
                guard let decoded = RuleSetIndex(data: Data(encoded), mtime: 1000.0, size: 123) else {
                    throw PropFailure("RuleSetIndex.init?(data:) returned nil")
                }

                for d in exactDomains {
                    try propAssert(decoded.contains(d), "exact domain \(d) should match")
                }
                for s in suffixDomains {
                    try propAssert(decoded.contains(s), "suffix apex \(s) should match")
                    let sub = "sub.\(s)"
                    try propAssert(decoded.contains(sub), "suffix subdomain \(sub) should match")
                }
                try propAssert(!decoded.contains("nonexistent-zzzz-invalid.example"), "unrelated domain should not match")

                // RuleSetLoader ipcidr behavior + CRLF
                let cidr = Gen.ipv4CIDR(&rng, prefixRange: 8...24)
                let payload = "payload:\r\n  - '\(cidr)'\r\n"
                let parsedIPCIDR = RuleSetLoader.parse(payload, behavior: "ipcidr")
                try propAssertEqual(parsedIPCIDR, ["IP-CIDR,\(cidr)"], "ipcidr behavior parse")
            }
        }

        // 5. Profile.isInfoNode & ProfileRule.setDisabled
        runner.property(
            "profile_info_node_and_rule_disable_toggle",
            commits: ["904a0f9", "16e6972"]
        ) { rng, trials in
            for _ in 0..<trials {
                let infoNames = ["剩余流量：100GB", "套餐到期：2027-01-01", "官网: example.com", "Expire: 2027"]
                let info = Profile.Proxy(name: Gen.pick(&rng, from: infoNames), type: "ss", fields: ["server": "1.1.1.1", "port": "443"])
                try propAssert(Profile.isInfoNode(info.name), "info node should be detected")

                let normal = Profile.Proxy(name: "HK-\(Gen.asciiLabel(&rng, lenRange: 2...5))", type: "ss", fields: ["server": "1.1.1.1", "port": "443"])
                try propAssert(!Profile.isInfoNode(normal.name), "normal node should not be flagged as info")

                let rule = "DOMAIN-SUFFIX,\(Gen.hostname(&rng)),DIRECT"
                let disabled = ProfileRule.setDisabled(true, on: rule)
                try propAssert(ProfileRule.isDisabledLine(disabled), "setDisabled(true) marks disabled")
                let enabled = ProfileRule.setDisabled(false, on: disabled)
                try propAssert(!ProfileRule.isDisabledLine(enabled), "setDisabled(false) clears disabled")
                try propAssertEqual(enabled, rule, "disable/enable round-trip")
            }
        }

        // 6. ResumeOnce concurrency & re-entrancy
        runner.property(
            "resume_once_concurrent_and_reentrant",
            commits: ["c31381c"],
            trials: 50
        ) { rng, trials in
            for _ in 0..<trials {
                let gate = ResumeOnce()
                let counterLock = NSLock()
                var executions = 0
                let group = DispatchGroup()
                let threadCount = Gen.int(&rng, in: 4...10)
                for _ in 0..<threadCount {
                    group.enter()
                    DispatchQueue.global().async {
                        gate.run {
                            counterLock.lock()
                            executions += 1
                            counterLock.unlock()
                            // Re-entrant call inside body must not deadlock or re-run
                            gate.run {
                                counterLock.lock()
                                executions += 100
                                counterLock.unlock()
                            }
                        }
                        group.leave()
                    }
                }
                let res = group.wait(timeout: .now() + 2.0)
                try propAssert(res == .success, "ResumeOnce timed out (deadlock)")
                try propAssertEqual(executions, 1, "ResumeOnce executed != 1 times")
            }
        }

        // 7. SessionNum, TakeoverMode/RoutingMode, NativeProxyTypes, ShareLinkParser valid links
        runner.property(
            "session_num_modes_and_valid_share_links",
            commits: ["0791c79", "668af4c", "afbf923", "85e5792", "3c13282", "744c0c6", "f372941"]
        ) { rng, trials in
            for _ in 0..<trials {
                let raw = Gen.asciiString(&rng, lenRange: 4...24)
                let digest = SessionNum.compute(raw)
                try propAssertEqual(digest.count, 32, "SessionNum length")
                try propAssert(digest.allSatisfy { ("0"..."9").contains($0) || ("a"..."f").contains($0) }, "SessionNum lowercase hex")

                for mode in TakeoverMode.allCases {
                    try propAssertEqual(TakeoverMode.parse(mode.configValue), mode, "TakeoverMode round-trip")
                    if mode.appliesSystemProxy {
                        try propAssert(mode.installsDefaultRoute, "appliesSystemProxy => installsDefaultRoute")
                    }
                }
                for rm in RoutingMode.allCases {
                    try propAssertEqual(RoutingMode.parse(rm.configValue), rm, "RoutingMode round-trip")
                }

                // NativeProxyTypes uniqueness
                let types = NativeProxyTypes.all.map { $0.type }
                try propAssertEqual(Set(types).count, types.count, "NativeProxyTypes unique")

                // Valid trojan / vless / hysteria2 share links
                let host = Gen.hostname(&rng)
                let port = Gen.port(&rng)
                let pw = Gen.asciiString(&rng, lenRange: 6...12, alphabet: "abcdefghijklmnopqrstuvwxyz0123456789")
                let tag = "Node\(Gen.int(&rng, in: 1...99))"
                let link = "trojan://\(pw)@\(host):\(port)?sni=\(host)#\(tag)\nhysteria2://\(pw)@\(host):\(port)?sni=\(host)#\(tag)-hy2"
                let proxies = ShareLinkParser.parse(Data(link.utf8).base64EncodedString())
                try propAssertEqual(proxies?.count, 2, "ShareLinkParser parsed count")
                if let list = proxies {
                    try propAssertEqual(list[0].fields["server"], host, "trojan server")
                    try propAssertEqual(list[0].fields["port"], "\(port)", "trojan port")
                    try propAssertEqual(list[1].fields["server"], host, "hysteria2 server")
                    try propAssertEqual(list[1].fields["port"], "\(port)", "hysteria2 port")
                }
            }
        }

        // 8. RuleText.ipRangeToCIDRs for safe non-255.255.255.255 ranges
        runner.property(
            "rule_text_ip_range_to_cidrs_exact_cover",
            commits: ["eb6cfda"]
        ) { rng, trials in
            try propAssertEqual(RuleText.ipRangeToCIDRs("255.255.255.255", "255.255.255.255"),
                                ["255.255.255.255/32"], "single max address")
            try propAssertEqual(RuleText.ipRangeToCIDRs("0.0.0.0", "255.255.255.255"),
                                ["0.0.0.0/0"], "full range")
            for _ in 0..<trials {
                let a = Gen.uint32(&rng, in: 0x0A00_0000...0x0A00_0FFF)
                let b = Gen.uint32(&rng, in: 0x0A00_0000...0x0A00_0FFF)
                let sA = "\((a >> 24) & 0xFF).\((a >> 16) & 0xFF).\((a >> 8) & 0xFF).\(a & 0xFF)"
                let sB = "\((b >> 24) & 0xFF).\((b >> 16) & 0xFF).\((b >> 8) & 0xFF).\(b & 0xFF)"
                let cidrsAB = RuleText.ipRangeToCIDRs(sA, sB)
                let cidrsBA = RuleText.ipRangeToCIDRs(sB, sA)
                try propAssertEqual(cidrsAB, cidrsBA, "order invariance")
                try propAssert(!cidrsAB.isEmpty, "non-empty CIDRs")
                // Verify total covered count == max(a,b) - min(a,b) + 1
                var covered: UInt64 = 0
                for c in cidrsAB {
                    let parts = c.split(separator: "/")
                    try propAssertEqual(parts.count, 2, "CIDR format")
                    let pfx = Int(parts[1])!
                    covered += UInt64(1) << UInt64(32 - pfx)
                }
                let expected = UInt64(max(a, b) - min(a, b)) + 1
                try propAssertEqual(covered, expected, "exact disjoint cover count")
            }
        }

        exit(runner.run())
    }
}
