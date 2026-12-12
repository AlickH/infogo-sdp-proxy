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

        // 1b. 单端口查询：NE 用 /mapping?port=NNNN 只取一条记录
        runner.property(
            "helper_swift_single_port_mapping_json",
            commits: ["per-port-mapping"]
        ) { _, _ in
            let table = PortAttributionTable()
            let now: Int64 = 1_700_000_000
            table.upsert(port: 23456, pid: 789,
                         name: "Weird \"App\"\\\\Name",
                         path: "/Applications/Weird \"App\"/bin/x", now: now)
            let data = table.portJSON(port: 23456, now: now)
            let obj = try JSONSerialization.jsonObject(with: data) as? [String: Any]
            try propAssertEqual(obj?["port"] as? Int, 23456, "single port field")
            try propAssertEqual(obj?["pid"] as? Int, 789, "single pid field")
            try propAssertEqual(obj?["name"] as? String,
                                "Weird \"App\"\\\\Name", "single port name escaping")
            try propAssertEqual(obj?["path"] as? String,
                                "/Applications/Weird \"App\"/bin/x", "single port path escaping")
            let missing = table.portJSON(port: 23457, now: now)
            let missingObj = try JSONSerialization.jsonObject(with: missing) as? [String: Any]
            try propAssert(missingObj?.isEmpty == true, "missing port returns empty object")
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
                try propAssert(rules.contains("scrub in on \(iface) inet from \(netInfo.cidr) to any max-mss 1240"), "PF scrub max-mss 1240 rule")
                try propAssert(rules.contains("no nat on \(iface) inet from \(netInfo.cidr) to 198.18.0.0/16"), "PF no nat fake-ip rule")
                try propAssert(rules.contains("no nat on \(iface) inet from \(netInfo.cidr) to \(netInfo.cidr)"), "PF no nat lan rule")
                try propAssert(rules.contains("nat on \(iface) inet from \(netInfo.cidr) to any -> (\(iface))"), "PF nat rule")
                try propAssert(FlameHelperConstants.pfAnchorName == "com.apple/com.alick.flame.gateway", "PF anchor nested under com.apple/*")
                try propAssert(rules.contains("pass in quick on \(iface) inet from \(netInfo.cidr) to any keep state"), "PF pass in")
                try propAssert(rules.contains("pass out quick on \(iface) inet from \(netInfo.cidr) to any keep state"), "PF pass out")
                try propAssert(!rules.contains(";"), "no shell metacharacters in PF rules")
            }

            // Dry-run generated rules against macOS /sbin/pfctl -n to catch syntax errors
            if FileManager.default.isExecutableFile(atPath: "/sbin/pfctl"),
               let sampleNet = GatewayRuleBuilder.parseIPv4("192.168.77.0"),
               let sampleRules = GatewayRuleBuilder.generatePFAnchorRules(interfaceName: "en0", subnetNetwork: sampleNet, prefixLength: 24) {
                let proc = Process()
                proc.executableURL = URL(fileURLWithPath: "/sbin/pfctl")
                proc.arguments = ["-n", "-a", FlameHelperConstants.pfAnchorName, "-f", "-"]
                let inPipe = Pipe()
                let errPipe = Pipe()
                proc.standardInput = inPipe
                proc.standardError = errPipe
                proc.standardOutput = Pipe()
                try proc.run()
                inPipe.fileHandleForWriting.write(Data((sampleRules + "\n").utf8))
                try? inPipe.fileHandleForWriting.close()
                proc.waitUntilExit()
                try propAssertEqual(proc.terminationStatus, 0, "pfctl -n syntax check must succeed")
            }
        }

        // 6. RawFrameCodec: Ethernet/IPv4/UDP checksum & round-trip + ARP frame codec (200 trials)
        runner.property(
            "bpf_raw_frame_codec_checksum_and_arp_round_trip",
            commits: ["phase2-bpf-dhcp"]
        ) { rng, trials in
            for _ in 0..<max(trials, 200) {
                let srcMAC = (0..<6).map { _ in UInt8(Gen.uint16(&rng) & 0xFF) }
                let dstMAC = (0..<6).map { _ in UInt8(Gen.uint16(&rng) & 0xFF) }
                let srcO = Gen.ipv4Octets(&rng, avoidReserved: true)
                let dstO = Gen.ipv4Octets(&rng, avoidReserved: true)
                let srcIP = GatewayRuleBuilder.parseIPv4("\(srcO.0).\(srcO.1).\(srcO.2).\(srcO.3)")!.s_addr
                let dstIP = GatewayRuleBuilder.parseIPv4("\(dstO.0).\(dstO.1).\(dstO.2).\(dstO.3)")!.s_addr
                let sp = Gen.port(&rng)
                let dp = Gen.port(&rng)
                let payload = Gen.arbitraryData(&rng, lenRange: 0...320)

                guard let frame = RawFrameCodec.buildEthernetIPv4UDPFrame(
                    srcMAC: srcMAC, dstMAC: dstMAC,
                    srcIP: srcIP, dstIP: dstIP,
                    srcPort: sp, dstPort: dp, payload: payload
                ) else {
                    throw PropFailure("buildEthernetIPv4UDPFrame returned nil")
                }
                let bytes = Array(frame)
                try propAssertEqual(RawFrameCodec.internetChecksum(bytes, offset: 14, length: 20), 0, "IPv4 header checksum == 0")

                guard let parsed = RawFrameCodec.parseEthernetIPv4UDPFrame(frame) else {
                    throw PropFailure("parseEthernetIPv4UDPFrame returned nil")
                }
                try propAssertEqual(parsed.srcMAC, srcMAC, "srcMAC round-trip")
                try propAssertEqual(parsed.dstMAC, dstMAC, "dstMAC round-trip")
                try propAssertEqual(parsed.srcIP, srcIP, "srcIP round-trip")
                try propAssertEqual(parsed.dstIP, dstIP, "dstIP round-trip")
                try propAssertEqual(parsed.srcPort, sp, "srcPort round-trip")
                try propAssertEqual(parsed.dstPort, dp, "dstPort round-trip")
                try propAssertEqual(parsed.payload, payload, "UDP payload round-trip")

                let macStr = RawFrameCodec.formatMAC(srcMAC)
                try propAssertEqual(RawFrameCodec.parseMAC(macStr), srcMAC, "MAC format/parse round-trip")

                // ARP request frame sanity
                guard let arp = RawFrameCodec.buildARPRequestFrame(senderMAC: srcMAC, senderIP: srcIP, targetIP: dstIP) else {
                    throw PropFailure("buildARPRequestFrame returned nil")
                }
                try propAssertEqual(arp.count, 42, "ARP request frame length == 42")
                try propAssert(!RawFrameCodec.isARPReply(arp, forIP: dstIP), "ARP request is not reply")

                // IPv4 fragment rejection in RawFrameCodec
                var fragBytes = bytes
                fragBytes[20] = 0x20 // MF=1
                try propAssert(RawFrameCodec.parseEthernetIPv4UDPFrame(Data(fragBytes)) == nil, "reject fragmented IPv4 UDP frame")
            }
        }

        // 7. DHCPMessage encode/decode round-trip & malformed fuzz safety (200 trials)
        runner.property(
            "dhcp_message_codec_round_trip_and_fuzz_safety",
            commits: ["phase2-bpf-dhcp"]
        ) { rng, trials in
            let types: [DHCPMessageType] = [.discover, .offer, .request, .decline, .ack, .nak, .release, .inform]
            for _ in 0..<max(trials, 200) {
                let mac = (0..<6).map { _ in UInt8(Gen.uint16(&rng) & 0xFF) }
                let mt = Gen.pick(&rng, from: types)
                let srvIP = GatewayRuleBuilder.parseIPv4("192.168.1.10")!.s_addr
                let mask = GatewayRuleBuilder.parseIPv4("255.255.255.0")!.s_addr
                let yiIP = GatewayRuleBuilder.parseIPv4("192.168.1.\(Gen.int(&rng, in: 50...200))")!.s_addr
                let xid = Gen.uint32(&rng)
                let lease = UInt32(Gen.int(&rng, in: 900...1800))

                let msg = DHCPMessage(
                    op: (mt == .offer || mt == .ack || mt == .nak) ? 2 : 1,
                    xid: xid,
                    flags: Gen.bool(&rng) ? 0x8000 : 0,
                    ciaddr: 0,
                    yiaddr: yiIP,
                    siaddr: srvIP,
                    chaddr: mac,
                    messageType: mt,
                    subnetMask: mask,
                    router: srvIP,
                    dnsServers: [srvIP],
                    hostname: "iPhone-\(xid % 1000)",
                    requestedIP: yiIP,
                    leaseTime: lease,
                    serverIdentifier: srvIP,
                    renewalT1: lease / 2,
                    rebindingT2: (lease * 7) / 8
                )
                let wire = msg.encode()
                try propAssert(wire.count >= 300, "RFC 2131 minimum 300 bytes")
                guard let decoded = DHCPMessage.decode(wire) else {
                    throw PropFailure("DHCPMessage.decode returned nil for valid encoded packet")
                }
                try propAssertEqual(decoded.op, msg.op, "op")
                try propAssertEqual(decoded.xid, msg.xid, "xid")
                try propAssertEqual(decoded.flags, msg.flags, "flags")
                try propAssertEqual(decoded.yiaddr, msg.yiaddr, "yiaddr")
                try propAssertEqual(decoded.chaddr, msg.chaddr, "chaddr")
                try propAssertEqual(decoded.messageType, msg.messageType, "messageType")
                try propAssertEqual(decoded.subnetMask, msg.subnetMask, "subnetMask")
                try propAssertEqual(decoded.router, msg.router, "router")
                try propAssertEqual(decoded.dnsServers, msg.dnsServers, "dnsServers")
                try propAssertEqual(decoded.hostname, msg.hostname, "hostname")
                try propAssertEqual(decoded.requestedIP, msg.requestedIP, "requestedIP")
                try propAssertEqual(decoded.leaseTime, msg.leaseTime, "leaseTime")
                try propAssertEqual(decoded.serverIdentifier, msg.serverIdentifier, "serverIdentifier")
                try propAssertEqual(decoded.renewalT1, msg.renewalT1, "T1")
                try propAssertEqual(decoded.rebindingT2, msg.rebindingT2, "T2")

                // Fuzz arbitrary / truncated bytes never crash
                let fuzz = Gen.arbitraryData(&rng, lenRange: 0...320)
                _ = DHCPMessage.decode(fuzz)
            }
        }

        // 8. DHCPLeaseEngine: RFC 2131 4-way handshake, whitelist/blacklist/global, DECLINE/RELEASE/INFORM, watchdog pause (200 trials)
        runner.property(
            "dhcp_state_machine_modes_conflict_and_watchdog_pause",
            commits: ["phase2-bpf-dhcp"]
        ) { rng, trials in
            let srvIP = GatewayRuleBuilder.parseIPv4("192.168.1.10")!.s_addr
            let mask = GatewayRuleBuilder.parseIPv4("255.255.255.0")!.s_addr
            let poolStart = UInt32(bigEndian: GatewayRuleBuilder.parseIPv4("192.168.1.50")!.s_addr)
            let poolEnd = UInt32(bigEndian: GatewayRuleBuilder.parseIPv4("192.168.1.200")!.s_addr)

            for i in 0..<max(trials, 200) {
                let now = 1_700_000_000.0 + Double(i)
                let settings = DHCPServerSettings(
                    mode: .whitelist,
                    serverIP: srvIP,
                    subnetMask: mask,
                    routerIP: srvIP,
                    dnsIP: srvIP,
                    poolStartHost: poolStart,
                    poolEndHost: poolEnd,
                    leaseSeconds: 1800
                )
                let engine = DHCPLeaseEngine(settings: settings)
                let mac: [UInt8] = [0x02, 0xAA, 0xBB, UInt8((i >> 8) & 0xFF), UInt8(i & 0xFF), 0x01]
                let macStr = RawFrameCodec.formatMAC(mac)
                let xid = Gen.uint32(&rng)

                // 1. Whitelist mode: unauthorized MAC is silently ignored, but recorded in discoveredDevices (preserving observed ciaddr/requestedIP without creating active lease)
                let observedIP = GatewayRuleBuilder.parseIPv4("192.168.1.77")!.s_addr
                let disc = DHCPMessage(op: 1, xid: xid, flags: 0x8000, chaddr: mac, messageType: .discover, hostname: "iPhone-Test", requestedIP: observedIP)
                try propAssert(engine.handleMessage(disc, now: now) == nil, "unauthorized MAC ignored in whitelist mode")
                let snap1 = engine.snapshotLeases(now: now)
                try propAssert(snap1.discovered.contains(where: { $0.mac == macStr && $0.hostname == "iPhone-Test" && $0.ip == "192.168.1.77" }), "discovered device recorded with observed IP")
                try propAssert(snap1.leases.isEmpty, "unauthorized device must not enter active leases")

                // 2. Authorize MAC → DISCOVER yields OFFER, REQUEST yields ACK with Router=DNS=serverIP & 1800s lease
                try propAssert(engine.setDevicePolicy(mac: macStr, allowed: true, staticIP: nil, now: now), "authorize MAC")
                guard let offerAct = engine.handleMessage(disc, now: now),
                      offerAct.reply.messageType == .offer else {
                    throw PropFailure("expected DHCPOFFER for authorized MAC")
                }
                let offeredIP = offerAct.reply.yiaddr
                try propAssert(offeredIP != srvIP, "offered IP must not collide with server IP")
                try propAssertEqual(offerAct.reply.router, srvIP, "Router option == Mac LAN IP")
                try propAssertEqual(offerAct.reply.dnsServers, [srvIP], "DNS option == Mac LAN IP")
                try propAssertEqual(offerAct.reply.leaseTime, 1800, "lease time == 1800s")

                let req = DHCPMessage(
                    op: 1, xid: xid, flags: 0x8000, chaddr: mac,
                    messageType: .request, requestedIP: offeredIP, serverIdentifier: srvIP
                )
                guard let ackAct = engine.handleMessage(req, now: now),
                      ackAct.reply.messageType == .ack else {
                    throw PropFailure("expected DHCPACK for valid REQUEST")
                }
                try propAssertEqual(ackAct.reply.yiaddr, offeredIP, "ACK yiaddr matches OFFER")

                // 3. Out-of-subnet REQUEST yields DHCPNAK
                let badIP = GatewayRuleBuilder.parseIPv4("10.99.99.99")!.s_addr
                let badReq = DHCPMessage(op: 1, xid: xid &+ 1, chaddr: mac, messageType: .request, requestedIP: badIP, serverIdentifier: srvIP)
                guard let nakAct = engine.handleMessage(badReq, now: now),
                      nakAct.reply.messageType == .nak else {
                    throw PropFailure("expected DHCPNAK for out-of-subnet REQUEST")
                }

                // 4. Watchdog pause suppresses OFFER/ACK
                engine.setPaused(true)
                try propAssert(engine.handleMessage(disc, now: now) == nil, "paused engine suppresses DISCOVER")
                try propAssert(engine.handleMessage(req, now: now) == nil, "paused engine suppresses REQUEST")
                engine.setPaused(false)

                // 5. Foreign-server or unowned DECLINE must NOT poison pool
                let otherSID = GatewayRuleBuilder.parseIPv4("192.168.1.1")!.s_addr
                let foreignDecline = DHCPMessage(op: 1, xid: xid &+ 2, chaddr: mac, messageType: .decline, requestedIP: offeredIP, serverIdentifier: otherSID)
                try propAssert(engine.handleMessage(foreignDecline, now: now) == nil, "foreign DECLINE ignored")

                // 6. Valid DECLINE marks owned IP conflicted; next DISCOVER allocates a different IP
                let decline = DHCPMessage(op: 1, xid: xid &+ 3, chaddr: mac, messageType: .decline, requestedIP: offeredIP, serverIdentifier: srvIP)
                try propAssert(engine.handleMessage(decline, now: now) == nil, "DECLINE produces no reply")
                guard let offer2 = engine.handleMessage(disc, now: now + 1),
                      offer2.reply.messageType == .offer else {
                    throw PropFailure("expected new OFFER after DECLINE")
                }
                try propAssert(offer2.reply.yiaddr != offeredIP, "declined IP skipped on next allocation")

                // 7. Renewal REQUEST echoes ciaddr in DHCPACK, and mode switch preserves unconfigured devices
                let renewReq = DHCPMessage(op: 1, xid: xid &+ 4, ciaddr: offer2.reply.yiaddr, chaddr: mac, messageType: .request, serverIdentifier: srvIP)
                guard let renewAck = engine.handleMessage(renewReq, now: now + 2),
                      renewAck.reply.messageType == .ack else {
                    throw PropFailure("expected DHCPACK on renewal")
                }
                try propAssertEqual(renewAck.reply.ciaddr, offer2.reply.yiaddr, "renewal ACK echoes ciaddr")

                var blSettings = settings
                blSettings.mode = .blacklist
                engine.updateSettings(blSettings)
                let newMAC: [UInt8] = [0x02, 0xCC, 0xDD, UInt8((i >> 8) & 0xFF), UInt8(i & 0xFF), 0x09]
                let newDisc = DHCPMessage(op: 1, xid: xid &+ 5, flags: 0x8000, chaddr: newMAC, messageType: .discover)
                let unknownWaitEngine = DHCPLeaseEngine(settings: settings)
                _ = unknownWaitEngine.handleMessage(newDisc, now: now) // discovered in whitelist (unapproved)
                unknownWaitEngine.updateSettings(blSettings)
                try propAssert(unknownWaitEngine.handleMessage(newDisc, now: now + 1) != nil, "switching whitelist -> blacklist must not auto-blacklist previously unapproved devices")
            }
        }

        // 9. DeviceFingerprinter (OUI, private MAC, DHCP Option 55/60, Apple model) & NetBIOSCodec (200 trials)
        runner.property(
            "lan_device_fingerprinter_oui_dhcp_prl_and_netbios_codec",
            commits: ["device-discovery-enrichment"]
        ) { rng, trials in
            // Private MAC detection
            try propAssert(DeviceFingerprinter.isPrivateMAC("8e:50:1f:43:f2:bc"), "8e:... is private MAC")
            try propAssert(DeviceFingerprinter.isPrivateMAC("7a:66:49:4d:b0:0b"), "7a:... is private MAC")
            try propAssert(!DeviceFingerprinter.isPrivateMAC("f8:38:8d:37:f4:2e"), "f8:... is hardware MAC")
            try propAssert(!DeviceFingerprinter.isPrivateMAC("a0:36:bc:66:fe:67"), "a0:... is hardware MAC")
            try propAssert(DeviceFingerprinter.vendorForMAC("8e:50:1f:43:f2:bc") == nil, "private MAC must not map to OUI vendor")
            try propAssertEqual(DeviceFingerprinter.vendorForMAC("a0:36:bc:66:fe:67"), "华硕", "OUI lookup for ASUSTek")
            try propAssertEqual(DeviceFingerprinter.vendorForMAC("10:90:fa:38:d9:83"), "Apple", "OUI lookup for Apple")

            // Apple model prettifier (including Mac17,x) & hostname model hint
            try propAssertEqual(DeviceFingerprinter.friendlyAppleModel("MacBookPro18,1"), "MacBook Pro", "MacBook Pro model")
            try propAssertEqual(DeviceFingerprinter.friendlyAppleModel("Mac17,5"), "Mac", "Mac17,5 model")
            try propAssertEqual(DeviceFingerprinter.friendlyAppleModel("iPhone16,2"), "iPhone", "iPhone model")
            try propAssertEqual(DeviceFingerprinter.friendlyAppleModel("AudioAccessory5,1"), "HomePod", "HomePod model")
            try propAssertEqual(DeviceFingerprinter.modelHintFromHostname("APhone"), nil, "APhone doesn't force iPhone without mobdev2")
            try propAssertEqual(DeviceFingerprinter.modelHintFromHostname("iPhone-15"), "iPhone", "hostname iPhone hint")
            try propAssertEqual(DeviceFingerprinter.modelHintFromHostname("iPad-Pro"), "iPad", "hostname iPad hint")

            // GB18030 / UTF-8 hostname decoding
            try propAssertEqual(DeviceFingerprinter.decodeLANHostname(Array("MacBook-Pro".utf8)), "MacBook-Pro", "UTF-8 hostname")
            let gbBytes: [UInt8] = [0xCD, 0xF5, 0xD0, 0xA1, 0xC3, 0xF7, 0x2D, 0x50, 0x43, 0x20, 0x00] // "王小明-PC" in GB18030
            try propAssertEqual(DeviceFingerprinter.decodeLANHostname(gbBytes), "王小明-PC", "GB18030 hostname")

            // DHCP Option 55/60 OS fingerprinting + HarmonyOS/Android non-Apple regression
            let applePRL: [UInt8] = [1, 121, 3, 6, 15, 114, 119, 252]
            try propAssertEqual(DeviceFingerprinter.osHintFromDHCP(vendorClass: nil, paramRequestList: applePRL), "Apple", "Apple PRL")
            let harmonyPRL: [UInt8] = [1, 3, 6, 15, 26, 28, 51, 58, 59, 114, 121]
            try propAssertEqual(DeviceFingerprinter.osHintFromDHCP(vendorClass: nil, paramRequestList: harmonyPRL, hostname: "ALN-AL80"), "Android", "HarmonyOS ALN-AL80 must not be tagged Apple")
            let winPRL: [UInt8] = [1, 3, 6, 15, 44, 46, 47, 249]
            try propAssertEqual(DeviceFingerprinter.osHintFromDHCP(vendorClass: "MSFT 5.0", paramRequestList: winPRL), "Windows", "Windows PRL")
            let androidPRL: [UInt8] = [1, 3, 6, 15, 26, 28, 51, 58, 59]
            try propAssertEqual(DeviceFingerprinter.osHintFromDHCP(vendorClass: "android-dhcp-14", paramRequestList: androidPRL), "Android", "Android PRL")

            // mDNS reverse PTR codec & RawFrameCodec.parseARPReply
            guard let ptrQuery = MDNSCodec.buildReversePTRQuery(ip: "192.168.77.5", transactionID: 0x1234) else {
                throw PropFailure("failed to build reverse mDNS PTR query")
            }
            try propAssert(ptrQuery.count > 20, "mDNS PTR query non-empty")
            var ptrResp: [UInt8] = [
                0x12, 0x34, 0x84, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
                0x01, 0x35, 0x00, // name "5"
                0x00, 0x0C, 0x00, 0x01, 0x00, 0x00, 0x00, 0x78,
                0x00, 14, // RDLENGTH = 14
                6, 0x41, 0x50, 0x68, 0x6F, 0x6E, 0x65, // "APhone"
                5, 0x6C, 0x6F, 0x63, 0x61, 0x6C,       // "local"
                0x00
            ]
            try propAssertEqual(MDNSCodec.parseReversePTRResponse(Data(ptrResp)), "APhone", "mDNS PTR response decode")
            var arpReplyFrame = [UInt8](repeating: 0, count: 42)
            arpReplyFrame[12] = 0x08; arpReplyFrame[13] = 0x06
            arpReplyFrame[20] = 0x00; arpReplyFrame[21] = 0x02
            arpReplyFrame[22] = 0x10; arpReplyFrame[23] = 0x90; arpReplyFrame[24] = 0xFA
            arpReplyFrame[25] = 0x38; arpReplyFrame[26] = 0xD9; arpReplyFrame[27] = 0x83
            arpReplyFrame[28] = 192; arpReplyFrame[29] = 168; arpReplyFrame[30] = 77; arpReplyFrame[31] = 15
            let parsedARP = RawFrameCodec.parseARPReply(Data(arpReplyFrame))
            try propAssertEqual(parsedARP?.ip, "192.168.77.15", "ARP reply IP")
            try propAssertEqual(parsedARP?.mac, "10:90:fa:38:d9:83", "ARP reply MAC")

            for i in 0..<max(trials, 200) {
                let tid = Gen.uint16(&rng)
                let query = NetBIOSCodec.buildNameStatusQuery(transactionID: tid)
                try propAssertEqual(query.count, 50, "NetBIOS NBSTAT query length == 50")

                // Build valid NetBIOS NBSTAT response with 1 unique workstation name
                let wsName = "WORKSTATION-\(i % 100)"
                let paddedName = wsName.padding(toLength: 15, withPad: " ", startingAt: 0)
                var resp: [UInt8] = [
                    UInt8((tid >> 8) & 0xFF), UInt8(tid & 0xFF),
                    0x84, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
                    0x00, // empty compressed name terminator
                    0x00, 0x21, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
                    0x00, 19, // RDLENGTH
                    1 // NUM_NAMES = 1
                ]
                resp.append(contentsOf: paddedName.utf8.prefix(15))
                resp.append(0x00) // workstation suffix
                resp.append(contentsOf: [0x04, 0x00]) // unique (group bit = 0)
                try propAssertEqual(NetBIOSCodec.parseNameStatusResponse(Data(resp), expectedTransactionID: tid), wsName, "NetBIOS parse round-trip")
                try propAssert(NetBIOSCodec.parseNameStatusResponse(Data(resp), expectedTransactionID: tid &+ 1) == nil, "reject mismatched NetBIOS tid")

                // Fuzz truncated NetBIOS packets
                let fuzz = Gen.arbitraryData(&rng, lenRange: 0...80)
                _ = NetBIOSCodec.parseNameStatusResponse(fuzz, expectedTransactionID: tid)

                // DHCP Option 55/60 encode/decode round-trip
                let mac: [UInt8] = [0x02, 0x11, 0x22, 0x33, UInt8(i & 0xFF), 0x44]
                let msg = DHCPMessage(
                    op: 1, xid: Gen.uint32(&rng), chaddr: mac,
                    messageType: .discover, hostname: "TestHost",
                    paramRequestList: applePRL, vendorClassID: "android-dhcp-14"
                )
                guard let decoded = DHCPMessage.decode(msg.encode()) else {
                    throw PropFailure("failed to decode DHCP message with Option 55/60")
                }
                try propAssertEqual(decoded.paramRequestList, applePRL, "Option 55 round-trip")
                try propAssertEqual(decoded.vendorClassID, "android-dhcp-14", "Option 60 round-trip")
            }
        }

        exit(runner.run())
    }
}
