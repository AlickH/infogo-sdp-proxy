import Foundation
import Network
import FlameShared

// Minimal stubs for standalone linking of DnsDoTConnection / TrafficStatsStore / TSMagicDNS
final class PhysicalPath: @unchecked Sendable {
    static let shared = PhysicalPath()
    var interface: NWInterface? { nil }
    var defaultIPv4Gateway: String? { nil }
    static func bind(_ fd: Int32) {}
}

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

private func check(_ id: String, _ desc: String, _ cond: Bool) -> Bool {
    if cond {
        print("  [WITNESS OK] \(id): \(desc)")
        return true
    } else {
        print("  [WITNESS FAILED TO REPRODUCE] \(id): \(desc)")
        return false
    }
}

@main
struct CounterexampleWitnessesMain {
    static func main() {
        print("=== [Executable Counterexample Witnesses Against Unmodified HEAD] ===")
        var ok = true

        // CE-01: RuleText.ipRangeToCIDRs wrap at 255.255.255.255
        let ce01 = RuleText.ipRangeToCIDRs("255.255.255.255", "255.255.255.255")
        ok = check("CE-01", "RuleText.ipRangeToCIDRs(255.255.255.255) == \(ce01)",
                   ce01 == ["255.255.255.255/32", "0.0.0.0/0"]) && ok

        // CE-02: ShareLinkParser hy2:// drops 12 chars instead of 6
        let hy2Link = Data("hy2://pw@example.com:8443#HK".utf8).base64EncodedString()
        let ce02 = ShareLinkParser.parse(hy2Link)?.first
        ok = check("CE-02", "ShareLinkParser hy2:// server=\(ce02?.fields["server"] ?? "nil")",
                   ce02?.fields["server"] == "mple.com") && ok

        // CE-03: ProfileYAML flow-map single-quote(') swallows next key & quote/backslash doubling
        let parsedMap = ProfileYAML.parse("proxies:\n  - name: n1\n    type: vless\n    server: 1.1.1.1\n    port: 443\n    uuid: u\n    opts: { a: foo'bar, b: 1 }")
        let bLost = parsedMap.proxies.first?.maps["opts"]?["b"] == nil
        var pBackslash = Profile()
        pBackslash.proxyGroups = [Profile.ProxyGroup(name: "G", type: "select", proxies: ["DIRECT"], filter: #"HK\d+"#)]
        let rtBackslash = ProfileYAML.parse(ProfileYAML.serialize(pBackslash)).proxyGroups.first?.filter
        ok = check("CE-03", "FlowMap.inline(') drops key 'b' (\(bLost)) & YAML round-trip doubles backslash (\(rtBackslash ?? ""))",
                   bLost && rtBackslash == #"HK\\d+"#) && ok

        // CE-04: Profile.isSensitiveField misses EasyTier secure-mode-private-key
        ok = check("CE-04", "isSensitiveField(\"secure-mode-private-key\") == false",
                   Profile.isSensitiveField("secure-mode-private-key") == false) && ok

        // CE-05: Profile.expanded skips include-other-group when no providers/use exist
        var pExp = Profile()
        pExp.proxies = [Profile.Proxy(name: "n1", type: "http", fields: ["server": "1.1.1.1", "port": "80"])]
        pExp.proxyGroups = [
            Profile.ProxyGroup(name: "GroupA", type: "select", proxies: ["n1"]),
            Profile.ProxyGroup(name: "GroupB", type: "select", proxies: [], includeOtherGroups: ["GroupA"])
        ]
        let expandedB = pExp.expanded(loader: { _, _ in [] }).proxyGroups.last?.proxies ?? ["unexpected"]
        ok = check("CE-05", "Profile.expanded GroupB.proxies == \(expandedB) (include-other-group skipped)",
                   expandedB.isEmpty) && ok

        // CE-06: RuleSetIndex fingerprint collision between DOMAIN and DOMAIN-SUFFIX
        let idx1 = RuleSetIndex.build(fromLines: ["DOMAIN,example.com"], mtime: 1, size: 1)
        let idx2 = RuleSetIndex.build(fromLines: ["DOMAIN-SUFFIX,example.com"], mtime: 1, size: 1)
        ok = check("CE-06", "RuleSetIndex fingerprint collision DOMAIN vs DOMAIN-SUFFIX",
                   idx1 != nil && idx2 != nil && idx1!.fingerprint == idx2!.fingerprint) && ok

        // CE-07: RejectResponder emits RST in response to incoming RST
        var rstIn = [UInt8](repeating: 0, count: 40)
        rstIn[0] = 0x45; rstIn[3] = 40; rstIn[9] = 6
        rstIn[12] = 10; rstIn[15] = 1; rstIn[16] = 10; rstIn[19] = 2
        rstIn[32] = 0x50; rstIn[33] = 0x04 // RST flag
        let rstOut = RejectResponder.response(for: Data(rstIn))
        ok = check("CE-07", "RejectResponder responds with RST to an incoming RST",
                   rstOut != nil) && ok

        // CE-08: DnsMessage.noDataResponse leaves trailing OPT record while setting ARCOUNT=0
        var qWithOPT = DnsMessage.buildQuery("example.com", qtype: 28)
        qWithOPT[11] = 1 // ARCOUNT=1
        qWithOPT.append(contentsOf: [0x00, 0x00, 0x29, 0x04, 0xD0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
        let nd = DnsMessage.noDataResponse(qWithOPT)
        ok = check("CE-08", "DnsMessage.noDataResponse ARCOUNT=0 with trailing OPT bytes (len=\(nd?.count ?? 0) > origQ)",
                   nd != nil && nd![11] == 0 && nd!.count == qWithOPT.count) && ok

        // CE-09: MMDBReader int32 decoding bug (big-endian unsigned read + LSB sign bit check)
        // Construct minimal valid MMDB with metadata containing int32(-1) = [0x00, 0x01, 0x04, 0xFF, 0xFF, 0xFF, 0xFF]
        // Actually easiest to verify via HTTP1Head/etc; let's build minimal MMDB with 1 node + 16B sep + 1B data + marker + metadata map!
        var mmdb = Data(repeating: 0, count: 1 * 6 + 16 + 1)
        mmdb.append(contentsOf: [0xAB, 0xCD, 0xEF, 0x4D, 0x61, 0x78, 0x4D, 0x69, 0x6E, 0x64, 0x2E, 0x63, 0x6F, 0x6D])
        // Metadata map (3 pairs): node_count=1, record_size=24, int32_test = 1-byte int32 0x80 (128, decoded as -128!)
        // Map of 3 pairs: type=7 (0xE3)
        func mmdbStr(_ s: String) -> [UInt8] {
            let b = Array(s.utf8)
            return [UInt8(0x40 | b.count)] + b
        }
        mmdb.append(0xE3)
        mmdb.append(contentsOf: mmdbStr("node_count")); mmdb.append(contentsOf: [0xA1, 0x01]) // uint16(1)
        mmdb.append(contentsOf: mmdbStr("record_size")); mmdb.append(contentsOf: [0xA1, 0x18]) // uint16(24)
        // Extended type 8 (int32): ctrl = 0x01 (type=0, size=1), next=0x01 (7+1=8), payload=0x80
        mmdb.append(contentsOf: mmdbStr("database_type")); mmdb.append(contentsOf: mmdbStr("Test"))
        // Actually put int32 in data section at offset 0 (node value = nodeCount + 0? No, offset > nodeCount -> 1+16 = 17? Wait: searchTreeSize + (node - count))
        // Keep data section with map { "v": int32(0x80) } at dataSectionStart (offset 6+16 = 22), and node 0 -> 1 + 0? No, node > count means node = 2 -> offset = 6 + (2-1) = 7? No, dataSectionStart = 6+16 = 22, so node = 1 + 16 = 17!
        // Let's set node 0 left & right = 17 (0x00, 0x00, 0x11)
        mmdb[2] = 0x11; mmdb[5] = 0x11
        // At offset 22 (dataSectionStart): map(1) -> "v": int32(0x80)
        var mmdbBytes = Array(mmdb)
        mmdbBytes.replaceSubrange(22..<23, with: [0xE1] + mmdbStr("v") + [0x01, 0x01, 0x80])
        // Re-append marker + metadata at end
        mmdbBytes = Array(mmdbBytes.prefix(22)) + [0xE1] + mmdbStr("v") + [0x01, 0x01, 0x80]
            + [0xAB, 0xCD, 0xEF, 0x4D, 0x61, 0x78, 0x4D, 0x69, 0x6E, 0x64, 0x2E, 0x63, 0x6F, 0x6D]
            + [0xE3] + mmdbStr("node_count") + [0xA1, 0x01] + mmdbStr("record_size") + [0xA1, 0x18] + mmdbStr("database_type") + mmdbStr("T")
        let reader = MMDBReader(data: Data(mmdbBytes))
        let val09 = reader?.lookup(ipv4: 0)?["v"] as? Int64
        ok = check("CE-09", "MMDBReader decodes 1-byte int32(0x80=+128) as \(val09 ?? 0)",
                   val09 == -128) && ok

        // CE-10: ProtocolSniffer.sniffHost accepts bracketed path-traversal Host
        let evilHostReq = Data("GET / HTTP/1.1\r\nHost: [../../etc/passwd;evil]\r\n\r\n".utf8)
        let sniffed = ProtocolSniffer.sniffHost(payload: evilHostReq, isTCP: true)
        ok = check("CE-10", "ProtocolSniffer.sniffHost returns unsanitized \(sniffed ?? "nil")",
                   sniffed == "../../etc/passwd;evil") && ok

        // CE-11: HTTP1HeadParser bare-\n smuggling, >32KiB bypass, and CL+TE precedence
        let bareLF = Data("GET / HTTP/1.1\r\nHost: a.com\nTransfer-Encoding: chunked\r\n\r\n".utf8)
        let ce11a: Bool
        if case .request = HTTP1HeadParser.parseRequest(bareLF) { ce11a = true } else { ce11a = false }
        let bigPad = String(repeating: "a", count: 35_000)
        let bigReq = Data("GET / HTTP/1.1\r\nHost: a.com\r\nX-Pad: \(bigPad)\r\n\r\n".utf8)
        let ce11b: Bool
        if case .request = HTTP1HeadParser.parseRequest(bigReq) { ce11b = true } else { ce11b = false }
        let clTeResp = Data("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n".utf8)
        var ce11c = false
        if case .response(let rh) = HTTP1HeadParser.parseResponseHead(clTeResp) {
            ce11c = rh.isChunked && rh.declaredLength == 5
        }
        ok = check("CE-11", "HTTP1HeadParser bare-LF=\(ce11a), >32KiB=\(ce11b), CL+TE declaredLength==5=\(ce11c)",
                   ce11a && ce11b && ce11c) && ok

        // CE-12: HTTPBodyDecoder.dechunk premature complete=true on "5\r\nhello\r\n0\r\n"
        let ce12 = HTTPBodyDecoder.dechunk(Data("5\r\nhello\r\n0\r\n".utf8))
        ok = check("CE-12", "HTTPBodyDecoder.dechunk premature complete=\(ce12.complete) without final CRLF",
                   ce12.complete == true && ce12.data == Data("hello".utf8)) && ok

        // CE-13: CaptureEndReason raw-value mismatch
        let ce13Decoded = CaptureReader.CapturedEndReason.decode(CaptureEndReason.timeLimit.rawValue)
        ok = check("CE-13", "CaptureEndReason mismatch: writer='time-limit' vs reader='limit-seconds' (decoded=\(ce13Decoded ?? "nil"))",
                   CaptureEndReason.timeLimit.rawValue == "time-limit" && ce13Decoded == "time-limit") && ok

        // CE-14: RuleEngine IP-SUFFIX nil != 0 bug & PROTOCOL,TCP matching UDP/53
        let ce14ValidEng = RuleEngine.build(
            ruleLines: ["IP-SUFFIX,not-an-ip,DIRECT", "PROTOCOL,TCP,REJECT"],
            engines: [],
            resolvePolicy: { $0 == "DIRECT" ? .direct : ($0 == "REJECT" ? .reject(.reject) : nil) }
        )
        let ce14ZeroRejected = RuleEngine.build(
            ruleLines: ["IP-SUFFIX,0.0.0.0,DIRECT"],
            engines: [],
            resolvePolicy: { _ in .direct }
        ) == nil
        let hasInvalidIPSuffix = ce14ValidEng != nil && ce14ZeroRejected
        let udp53Ctx = MatchContext(destination: 0x08080808, port: 53, domain: nil, ipProtocol: 17, sniffedProtocol: "DNS")
        let udp53MatchesTCP = ce14ValidEng?.matchedRule(for: udp53Ctx)?.outbound.displayName == "REJECT"
        ok = check("CE-14", "RuleEngine accepts IP-SUFFIX,not-an-ip (\(hasInvalidIPSuffix)) & PROTOCOL,TCP matches UDP/53 (\(udp53MatchesTCP))",
                   hasInvalidIPSuffix && udp53MatchesTCP) && ok

        // CE-15: TSInboundFilter 0.0.0.0/0 matches IPv6 & malformed packet fails-open under deny-all ACL
        let f1 = TSInboundFilter()
        f1.setAllowPeerAccess(true)
        f1.updatePacketFilter([TSControlTypes.FilterRule(SrcIPs: ["0.0.0.0/0"], DstPorts: [TSControlTypes.NetPortRange(IP: "*", Ports: TSControlTypes.PortRange(First: 0, Last: 65535))])])
        var v6Pkt = [UInt8](repeating: 0, count: 48)
        v6Pkt[0] = 0x60; v6Pkt[5] = 8; v6Pkt[6] = 17
        let v6AllowedByV4Wildcard = f1.shouldAllowInbound(Data(v6Pkt))
        let f3 = TSInboundFilter()
        f3.setAllowPeerAccess(true)
        f3.updatePacketFilter([]) // deny-all
        let malformedAllowed = f3.shouldAllowInbound(Data([0x50, 0x00]))
        ok = check("CE-15", "TSInboundFilter 0.0.0.0/0->v6=\(v6AllowedByV4Wildcard), malformedFailOpen=\(malformedAllowed)",
                   v6AllowedByV4Wildcard && malformedAllowed) && ok

        // CE-16: QUICVarint wrap at 1<<62, Brutal nextSendTime <= now, buildLong dead zone 65
        let wrappedVarint = QUICVarint.encode(1 << 62)
        var r16 = QUICReader(wrappedVarint)
        let dec16 = try? r16.readVarint()
        let brutal = QUICBrutalCongestionControl(bytesPerSecond: 100_000)
        brutal.onPacketSent(bytes: 1200, now: 10.0)
        let nextT = brutal.nextSendTime(now: 10.006)
        let keys = QUICPacketProtection()
        let unpadded = QUICPacketCodec.buildLong(
            type: .initial,
            destinationConnectionID: [1, 2, 3, 4], sourceConnectionID: [5, 6, 7, 8],
            token: [], packetNumber: 1, frames: [0x01], keys: keys, padTo: 65 + 16 // base is 16B => target remainder 65
        )
        ok = check("CE-16", "QUICVarint(1<<62)->\(dec16 ?? 999), Brutal nextT=\(nextT)<=10.006, buildLong padTo=81->len=\(unpadded.count)",
                   dec16 == 0 && nextT <= 10.006 && unpadded.count != 81) && ok

        // CE-17: OVPNLZO.compress([]) fails decompress round-trip
        let lzoEmpty = (try? OVPNLZO.compress([])) ?? []
        var lzoThrew = false
        do { _ = try OVPNLZO.decompress(lzoEmpty, maxOutput: 64) } catch { lzoThrew = true }
        ok = check("CE-17", "OVPNLZO.decompress(OVPNLZO.compress([])) throws=\(lzoThrew)", lzoThrew) && ok

        // CE-18: WGAmneziaCodec skips obfuscation when WARP reserved != (0,0,0)
        let amCfg = WGAmneziaConfig(jc: 0, jmin: 0, jmax: 0, s1: 8, s2: 8, s3: 8, s4: 8,
                                    h1: .init(10, 10), h2: .init(20, 20), h3: .init(30, 30), h4: .init(40, 40))
        let amCodec = try! WGAmneziaCodec(config: amCfg)
        var warpPkt = Data(repeating: 0, count: 64)
        warpPkt[0] = 4; warpPkt[1] = 1; warpPkt[2] = 2; warpPkt[3] = 3
        let amOut = amCodec.encodeOutbound(warpPkt)
        ok = check("CE-18", "WGAmneziaCodec skips obfuscation when reserved=(1,2,3) (unchanged=\(amOut == warpPkt))",
                   amOut == warpPkt) && ok

        print(ok ? "--- All 18 non-crashing counterexample witnesses REPRODUCED on HEAD ---"
                 : "--- SOME witnesses did NOT reproduce ---")
        exit(ok ? 0 : 1)
    }
}
