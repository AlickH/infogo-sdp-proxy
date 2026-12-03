import Foundation

// 独立 Swift 6 自检套件：验证原生 Tailscale 协议栈（StateStore / NaClBox / ts2021 Noise 握手与帧加密 / MagicDNS / InboundFilter / ControlTypes）

final class TestRunner: @unchecked Sendable {
    var passed = 0
    var failed = 0

    func check(_ cond: Bool, _ name: String) {
        if cond {
            passed += 1
            print("[PASS] \(name)")
        } else {
            failed += 1
            print("[FAIL] \(name)")
        }
    }
}

private func runStateStoreTests(_ t: TestRunner) {
    let dir = URL(fileURLWithPath: NSTemporaryDirectory())
        .appendingPathComponent("ts-selftest-\(UUID().uuidString)", isDirectory: true)
    defer { try? FileManager.default.removeItem(at: dir) }

    let s1 = TSStateStore(stateDir: dir.path)
    let m1 = s1.machineKey.publicKey
    let n1 = s1.nodeKey.publicKey
    let d1 = s1.discoKey.publicKey
    t.check(m1.count == 32 && n1.count == 32 && d1.count == 32, "StateStore generates 32B keys")

    s1.markLoggedIn(selfIPs: ["100.64.0.10", "fd7a:115c:a1e0::10"], tailnet: "example.ts.net")
    let legacyPath = dir.appendingPathComponent("tailscaled.state")
    let legacyRaw = (try? String(contentsOf: legacyPath, encoding: .utf8)) ?? ""
    t.check(legacyRaw.contains("_current-profile"), "StateStore syncs _current-profile marker for TSManager")

    let s2 = TSStateStore(stateDir: dir.path)
    t.check(s2.machineKey.publicKey == m1 && s2.nodeKey.publicKey == n1 && s2.discoKey.publicKey == d1,
            "StateStore persists keys across reload")
    t.check(s2.cachedSelfIPs == ["100.64.0.10", "fd7a:115c:a1e0::10"] && s2.cachedTailnet == "example.ts.net",
            "StateStore persists cached selfIPs and tailnet")

    s2.clearLogin()
    let legacyCleared = (try? String(contentsOf: legacyPath, encoding: .utf8)) ?? ""
    t.check(!legacyCleared.contains("_current-profile"), "StateStore clearLogin removes _current-profile")
}

private func runNaClBoxTests(_ t: TestRunner) {
    let a = WGCrypto.KeyPair.generate()
    let b = WGCrypto.KeyPair.generate()
    do {
        let skAB = try TSNaClBox.sharedKey(myPrivate: a, peerPublic: b.publicKey)
        let skBA = try TSNaClBox.sharedKey(myPrivate: b, peerPublic: a.publicKey)
        t.check(skAB == skBA && skAB.count == 32, "TSNaClBox DH shared key symmetry")

        let nonce = WGCrypto.randomBytes(24)
        let msg = Data("hello-tailscale-derp-disco".utf8)
        let boxed = TSNaClBox.seal(plaintext: msg, nonce24: nonce, sharedKey: skAB)
        let opened = TSNaClBox.open(ciphertextWithTag: boxed, nonce24: nonce, sharedKey: skBA)
        t.check(opened == msg, "TSNaClBox seal/open roundtrip")

        var tampered = boxed
        tampered[0] ^= 0xFF
        t.check(TSNaClBox.open(ciphertextWithTag: tampered, nonce24: nonce, sharedKey: skBA) == nil,
                "TSNaClBox rejects tampered ciphertext")
    } catch {
        t.check(false, "TSNaClBox threw unexpected error: \(error)")
    }
}

private func runTS2021NoiseTests(_ t: TestRunner) {
    let clientKey = WGCrypto.KeyPair.generate()
    let serverKey = WGCrypto.KeyPair.generate()
    do {
        let (initMsg, _) = try TSNoiseSession.createInitiation(
            machineKey: clientKey,
            controlPublicKey: serverKey.publicKey,
            protocolVersion: 100
        )
        t.check(initMsg.count == 101, "ts2021 initiation is exact 101 bytes (got \(initMsg.count))")
        t.check(initMsg[0] == 0 && initMsg[1] == 100 && initMsg[2] == 1 && initMsg[3] == 0 && initMsg[4] == 96,
                "ts2021 initiation header matches version=100, type=1, len=96")

        // 验证数据帧 4077B 分片 + 双向加解密（含半包粘包拆分）
        let k1 = WGCrypto.randomBytes(32)
        let k2 = WGCrypto.randomBytes(32)
        let sender = TSNoiseSession(txKey: k1, rxKey: k2)
        let receiver = TSNoiseSession(txKey: k2, rxKey: k1)
        let payload = WGCrypto.randomBytes(9000)
        let wire = try sender.sealRecords(payload)
        let part1 = Data(wire.prefix(500))
        let part2 = Data(wire.dropFirst(500))
        let out1 = try receiver.feedAndOpenRecords(part1)
        let out2 = try receiver.feedAndOpenRecords(part2)
        t.check(out1 + out2 == payload, "ts2021 Noise record multi-frame + split-stream roundtrip (9000B)")
    } catch {
        t.check(false, "TSNoiseSession test failed: \(error)")
    }
}

private func runMagicDNSTests(_ t: TestRunner) {
    let dns = TSMagicDNS()
    dns.update(
        suffix: "my-net.ts.net",
        entries: [
            (name: "mac-studio.my-net.ts.net", ips: ["100.64.0.5", "fd7a:115c:a1e0::5"]),
            (name: "nas.my-net.ts.net", ips: ["100.64.0.9"])
        ],
        preferIPv6: false
    )

    func buildDNSQuery(name: String, qtype: UInt16) -> Data {
        var dnsPayload = Data([
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00
        ])
        for label in name.split(separator: ".") {
            let b = Data(label.utf8)
            dnsPayload.append(UInt8(b.count))
            dnsPayload.append(b)
        }
        dnsPayload.append(0)
        dnsPayload.append(UInt8(qtype >> 8)); dnsPayload.append(UInt8(qtype & 0xFF))
        dnsPayload.append(0x00); dnsPayload.append(0x01)

        var udp = Data(count: 8)
        udp[0] = 0xD4; udp[1] = 0x31
        udp[2] = 0x00; udp[3] = 53
        let ulen = UInt16(8 + dnsPayload.count)
        udp[4] = UInt8(ulen >> 8); udp[5] = UInt8(ulen & 0xFF)
        udp.append(dnsPayload)

        var ip = Data(count: 20)
        ip[0] = 0x45
        let tlen = UInt16(20 + udp.count)
        ip[2] = UInt8(tlen >> 8); ip[3] = UInt8(tlen & 0xFF)
        ip[8] = 64
        ip[9] = 17
        ip[12] = 100; ip[13] = 64; ip[14] = 0; ip[15] = 2
        ip[16] = 100; ip[17] = 100; ip[18] = 100; ip[19] = 100
        ip.append(udp)
        return ip
    }

    let rA = dns.handleOutboundPacket(buildDNSQuery(name: "mac-studio.my-net.ts.net", qtype: 1))
    t.check(rA != nil && rA!.suffix(4) == Data([100, 64, 0, 5]), "MagicDNS answers A query for FQDN")

    let rShort = dns.handleOutboundPacket(buildDNSQuery(name: "nas", qtype: 1))
    t.check(rShort != nil && rShort!.suffix(4) == Data([100, 64, 0, 9]), "MagicDNS answers short hostname A query")

    let rAAAA = dns.handleOutboundPacket(buildDNSQuery(name: "mac-studio.my-net.ts.net", qtype: 28))
    t.check(rAAAA != nil && rAAAA!.count > 52, "MagicDNS answers AAAA query for dual-stack host")

    let rUnknown = dns.handleOutboundPacket(buildDNSQuery(name: "google.com", qtype: 1))
    t.check(rUnknown != nil && rUnknown!.count >= 32 && (rUnknown![31] & 0x0F) == 3,
            "MagicDNS returns NXDOMAIN for unknown domains")
}

private func runInboundFilterTests(_ t: TestRunner) {
    let f = TSInboundFilter(allowPeerAccess: false)

    func makeTCP(src: [UInt8], dst: [UInt8], sport: UInt16, dport: UInt16) -> Data {
        var ip = Data(count: 40)
        ip[0] = 0x45; ip[3] = 40; ip[8] = 64; ip[9] = 6
        for i in 0..<4 { ip[12 + i] = src[i]; ip[16 + i] = dst[i] }
        ip[20] = UInt8(sport >> 8); ip[21] = UInt8(sport & 0xFF)
        ip[22] = UInt8(dport >> 8); ip[23] = UInt8(dport & 0xFF)
        return ip
    }

    let unsolicited = makeTCP(src: [100, 64, 0, 5], dst: [100, 64, 0, 2], sport: 44444, dport: 22)
    t.check(!f.shouldAllowInbound(unsolicited), "InboundFilter blocks unsolicited peer traffic when allowPeerAccess=false")

    let outbound = makeTCP(src: [100, 64, 0, 2], dst: [100, 64, 0, 5], sport: 50000, dport: 80)
    f.recordOutbound(outbound)
    let reply = makeTCP(src: [100, 64, 0, 5], dst: [100, 64, 0, 2], sport: 80, dport: 50000)
    t.check(f.shouldAllowInbound(reply), "InboundFilter allows return traffic for tracked outbound flow")

    f.setAllowPeerAccess(true)
    t.check(f.shouldAllowInbound(unsolicited), "InboundFilter allows peer traffic when allowPeerAccess=true")
}

private func runControlTypesTests(_ t: TestRunner) {
    let rawHex = String(repeating: "ab", count: 32)
    let d1 = TSControlTypes.rawKeyData("nodekey:\(rawHex)")
    let d2 = TSControlTypes.rawKeyData("discokey:\(rawHex)")
    t.check(d1?.count == 32 && d2?.count == 32 && d1 == d2, "TSControlTypes strips nodekey:/discokey: prefix")

    let sampleJSON = """
    {
      "Node": {
        "ID": 1001,
        "Name": "my-mac.tail123.ts.net.",
        "Key": "nodekey:\(rawHex)",
        "Addresses": ["100.64.0.2/32", "fd7a:115c:a1e0::2/128"],
        "AllowedIPs": ["100.64.0.2/32"],
        "HomeDERP": 4
      },
      "Peers": [
        {
          "ID": 2002,
          "StableID": "n2002",
          "Name": "exit-box.tail123.ts.net.",
          "Key": "nodekey:\(rawHex)",
          "Addresses": ["100.64.0.9/32"],
          "AllowedIPs": ["100.64.0.9/32", "0.0.0.0/0", "::/0"],
          "Online": true,
          "DERP": "127.3.3.40:4"
        }
      ],
      "Domain": "tail123.ts.net"
    }
    """
    let dec = try? JSONDecoder().decode(TSControlTypes.MapResponse.self, from: Data(sampleJSON.utf8))
    t.check(dec != nil && dec?.Domain == "tail123.ts.net", "MapResponse JSON decode succeeds")
    t.check(dec?.Peers?.first?.isExitNodeOption == true, "NodeInfo detects Exit Node option")
    t.check(dec?.Peers?.first?.effectiveHomeDERP == 4, "NodeInfo parses legacy DERP region ID")
}

private func runSTUNAndDERPTests(_ t: TestRunner) {
    let txID = Data(repeating: 0x5A, count: 12)
    let req = TSMagicTransport.buildSTUNBindingRequest(txID: txID)
    t.check(req.count == 20 && req[0] == 0x00 && req[1] == 0x01, "STUN Binding Request 20B format valid")

    // 构造 RFC 5389 Binding Success Response + XOR-MAPPED-ADDRESS (1.2.3.4:54321)
    var resp = Data([0x01, 0x01, 0x00, 0x0C, 0x21, 0x12, 0xA4, 0x42])
    resp.append(txID)
    let xPort: UInt16 = 54321 ^ 0x2112
    resp.append(contentsOf: [0x00, 0x20, 0x00, 0x08, 0x00, 0x01, UInt8(xPort >> 8), UInt8(xPort & 0xFF)])
    let xIP: [UInt8] = [UInt8(1 ^ 0x21), UInt8(2 ^ 0x12), UInt8(3 ^ 0xA4), UInt8(4 ^ 0x42)]
    resp.append(contentsOf: xIP)

    let parsed = TSMagicTransport.parseSTUNResponse(resp)
    t.check(parsed?.txID == txID && parsed?.mappedEndpoint == "1.2.3.4:54321",
            "STUN XOR-MAPPED-ADDRESS IPv4 parse succeeds")

    let lanEP = WGEndpoint.udp(host: "192.168.1.10", port: 51820)
    let wanEP = WGEndpoint.udp(host: "203.0.113.5", port: 51820)
    let now = Date()
    let keepLAN = TSMagicTransport.shouldSwitchDirectPath(
        current: lanEP, currentRTT: 0.002, lastPong: now,
        candidate: wanEP, candidateRTT: 0.040, now: now
    )
    let upgradeToLAN = TSMagicTransport.shouldSwitchDirectPath(
        current: wanEP, currentRTT: 0.040, lastPong: now,
        candidate: lanEP, candidateRTT: 0.002, now: now
    )
    t.check(!keepLAN && upgradeToLAN, "DISCO Pong RTT prefers lower-latency LAN path over slower WAN path")
}

@main
struct NativeTSSelfTest {
    static func main() {
        let t = TestRunner()
        runStateStoreTests(t)
        runNaClBoxTests(t)
        runTS2021NoiseTests(t)
        runMagicDNSTests(t)
        runInboundFilterTests(t)
        runControlTypesTests(t)
        runSTUNAndDERPTests(t)
        print("\n=== NativeTS SelfTest Summary: \(t.passed) passed, \(t.failed) failed ===")
        if t.failed > 0 { exit(1) }
    }
}
