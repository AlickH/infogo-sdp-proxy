import Foundation

// 独立 Swift 6 自检套件：验证原生 ZeroTier 协议栈（Identity PoW/签名/协商 / Earth Planet 解析 / VL1 Salsa20-12+Poly1305+LZ4 / NetworkConfig 字典 / ZTIPLink MAC+ARP）

final class ZTTestRunner: @unchecked Sendable {
    var passed = 0
    var failed = 0
    func check(_ cond: Bool, _ name: String) {
        if cond { passed += 1; print("[PASS] \(name)") }
        else { failed += 1; print("[FAIL] \(name)") }
    }
}

private func runIdentityTests(_ t: ZTTestRunner) {
    do {
        let id1 = try ZTIdentity.generate()
        let id2 = try ZTIdentity.generate()
        t.check(!id1.address.isReserved && id1.hasPrivate, "ZTIdentity.generate produces valid PoW identity (\(id1.address))")
        try id1.validate()
        t.check(true, "ZTIdentity.validate verifies 2MB Salsa20/20 memory-hard PoW")

        let text = id1.secretString!
        let parsed = try ZTIdentity.parse(text)
        t.check(parsed.address == id1.address && parsed.publicKey == id1.publicKey && parsed.privateKey == id1.privateKey,
                "ZTIdentity text serialize/parse roundtrip")

        var bin = Data()
        id1.appendBinary(to: &bin, includePrivate: true)
        let (parsedBin, consumed) = try ZTIdentity.parseBinary(bin)
        t.check(consumed == bin.count && parsedBin.address == id1.address, "ZTIdentity binary roundtrip")

        let k1 = try id1.agree(with: id2)
        let k2 = try id2.agree(with: id1)
        t.check(k1 == k2 && k1.count == 48, "ZTIdentity 48-byte SHA512(X25519) key agreement symmetry")

        let msg = Data("ZeroTier-native-swift-verify".utf8)
        let sig = try id1.sign(msg)
        t.check(sig.count == 96 && id1.verify(msg, signature: sig), "ZTIdentity 96-byte Ed25519 sign/verify")
        t.check(!id2.verify(msg, signature: sig), "ZTIdentity rejects wrong signer")
    } catch {
        t.check(false, "ZTIdentity test threw: \(error)")
    }
}

private func runWorldTests(_ t: ZTTestRunner) {
    do {
        let earth = try ZTWorld.defaultPlanet()
        t.check(earth.type == .planet && earth.id == ZTWorld.earthID, "ZTWorld.defaultPlanet parses official Earth planet (id=\(earth.id))")
        t.check(earth.roots.count >= 2, "Earth planet contains \(earth.roots.count) root servers")
        let epTotal = earth.roots.reduce(0) { $0 + $1.endpoints.count }
        t.check(epTotal >= 4, "Earth planet roots contain \(epTotal) physical endpoints")
        try earth.roots[0].identity.validate()
        t.check(true, "Earth root[0] identity (\(earth.roots[0].identity.address)) passes 2MB PoW validation")
    } catch {
        t.check(false, "ZTWorld test threw: \(error)")
    }
}

private func runPacketAndDictTests(_ t: ZTTestRunner) {
    do {
        let a = ZTAddress(0x1122334455)
        let b = ZTAddress(0x66778899AA)
        let key = WGCrypto.randomBytes(48)
        let repeatedPayload = Data(repeating: 0x41, count: 256)

        var pkt = ZTPacket(destination: b, source: a, verb: .frame, payload: repeatedPayload)
        pkt.compressIfSmaller()
        t.check(pkt.isCompressed && pkt.payload.count < repeatedPayload.count, "ZTPacket raw LZ4 compression shrinks repetitive payload")

        try pkt.armor(sharedKey: key, encrypt: true)
        t.check(pkt.cipher == .c25519Poly1305Salsa2012, "ZTPacket Salsa20/12 + Poly1305 armor")

        var rx = ZTPacket(wire: pkt.data)!
        try rx.dearmor(sharedKey: key)
        try rx.uncompress()
        t.check(rx.verb == .frame && rx.payload == repeatedPayload, "ZTPacket dearmor + LZ4 uncompress roundtrip")

        var tampered = pkt.data
        tampered[tampered.count - 1] ^= 0x01
        var rxBad = ZTPacket(wire: tampered)!
        var threw = false
        do { try rxBad.dearmor(sharedKey: key) } catch { threw = true }
        t.check(threw, "ZTPacket Poly1305 rejects tampered ciphertext")

        // ZTDictionary + ZTNetworkConfig
        var ipField = Data()
        ZTWorld.appendInetAddress(.udp(host: "10.147.20.42", port: 24), to: &ipField)
        let dictRaw = ZTDictionary.encode([
            ("v", Data("7".utf8)),
            ("nwid", Data("8056c2e21c000001".utf8)),
            ("id", Data("1122334455".utf8)),
            ("n", Data("home-lan".utf8)),
            ("mtu", Data("af0".utf8)), // 2800
            ("I", ipField),
        ])
        let cfg = try ZTNetworkConfig.parse(dictRaw)
        t.check(cfg.networkID == 0x8056c2e21c000001 && cfg.name == "home-lan" && cfg.mtu == 2800,
                "ZTNetworkConfig parses dictionary metadata")
        t.check(cfg.assigned == ["10.147.20.42/24"], "ZTNetworkConfig parses assigned managed IP")
    } catch {
        t.check(false, "ZTPacket/Dict test threw: \(error)")
    }
}

private func runIPLinkTests(_ t: ZTTestRunner) {
    let nwid: UInt64 = 0x8056c2e21c000001
    let addrA = ZTAddress(0x1122334455)
    let addrB = ZTAddress(0xAABBCCDDEE)

    let macA = ZTIPLink.virtualMAC(networkID: nwid, address: addrA)
    let recoveredA = ZTIPLink.address(fromMAC: macA, networkID: nwid)
    t.check(macA.count == 6 && recoveredA == addrA, "ZTIPLink virtual MAC -> ZTAddress exact roundtrip")

    final class Box: @unchecked Sendable {
        var sentFrames: [(Data, UInt16, Data)] = []
    }
    let boxA = Box()
    let linkA = ZTIPLink(networkID: nwid, localAddress: addrA) { dst, et, payload in
        boxA.sentFrames.append((dst, et, payload))
    }
    linkA.updateAssignedAddresses(["10.147.20.1/24"])

    // 发送一个去往 10.147.20.2 的 IPv4 包：首次应触发 ARP Request
    var ipPkt = Data(count: 20)
    ipPkt[0] = 0x45; ipPkt[3] = 20; ipPkt[8] = 64; ipPkt[9] = 1
    ipPkt[12] = 10; ipPkt[13] = 147; ipPkt[14] = 20; ipPkt[15] = 1
    ipPkt[16] = 10; ipPkt[17] = 147; ipPkt[18] = 20; ipPkt[19] = 2
    _ = linkA.sendIPPacket(ipPkt)
    t.check(boxA.sentFrames.count == 1 && boxA.sentFrames[0].1 == ZTIPLink.etherTypeARP,
            "ZTIPLink triggers ARP request on cache miss")

    // 模拟对端 B 回复 ARP Reply -> 应立即冲刷排队中的 IPv4 包
    let macB = ZTIPLink.virtualMAC(networkID: nwid, address: addrB)
    var arpReply = Data([0x00, 0x01, 0x08, 0x00, 0x06, 0x04, 0x00, 0x02])
    arpReply.append(macB)
    arpReply.append(contentsOf: [10, 147, 20, 2])
    arpReply.append(macA)
    arpReply.append(contentsOf: [10, 147, 20, 1])
    _ = linkA.handleIncomingEthernet(srcMAC: macB, etherType: ZTIPLink.etherTypeARP, payload: arpReply)
    t.check(boxA.sentFrames.count == 2 && boxA.sentFrames[1].0 == macB && boxA.sentFrames[1].1 == ZTIPLink.etherTypeIPv4,
            "ZTIPLink flushes queued IPv4 packet upon ARP reply")

    // 托管 via 路由：访问 192.168.50.10 时应向网关 10.147.20.2 发 ARP（直接命中已有 ARP 缓存并单播给 B）
    linkA.updateManagedRoutes(["192.168.50.0/24 via 10.147.20.2"])
    var viaPkt = Data(count: 20)
    viaPkt[0] = 0x45; viaPkt[3] = 20; viaPkt[8] = 64; viaPkt[9] = 1
    viaPkt[12] = 10; viaPkt[13] = 147; viaPkt[14] = 20; viaPkt[15] = 1
    viaPkt[16] = 192; viaPkt[17] = 168; viaPkt[18] = 50; viaPkt[19] = 10
    _ = linkA.sendIPPacket(viaPkt)
    t.check(boxA.sentFrames.count == 3 && boxA.sentFrames[2].0 == macB && boxA.sentFrames[2].1 == ZTIPLink.etherTypeIPv4,
            "ZTIPLink resolves managed via-route gateway ARP instead of destination IP")

    // VL1 分片与重组闭环（> 1432B 报文自动分片并还原）
    let bigPayload = Data((0..<2600).map { UInt8($0 & 0xFF) })
    let bigPkt = ZTPacket(destination: addrB, source: addrA, verb: .frame, payload: bigPayload)
    let frags = ZTNode.fragmentPacket(bigPkt.data)
    t.check(frags.count == 2 && frags[0].count == ZTNode.maxUDPPayload && frags[1][13] == 0xFF,
            "ZTNode splits >1432B packet into VL1 fragments")
    var asmTable: [UInt64: ZTNode.FragmentAssembly] = [:]
    let p0 = ZTNode.reassembleFragmentParts(into: &asmTable, data: frags[0])
    let p1 = ZTNode.reassembleFragmentParts(into: &asmTable, data: frags[1])
    t.check(p0 == nil && p1 == bigPkt.data, "ZTNode reassembles VL1 fragments into exact original packet")
}

@main
struct NativeZTSelfTest {
    static func main() {
        let t = ZTTestRunner()
        runIdentityTests(t)
        runWorldTests(t)
        runPacketAndDictTests(t)
        runIPLinkTests(t)
        print("\n=== NativeZT SelfTest Summary: \(t.passed) passed, \(t.failed) failed ===")
        if t.failed > 0 { exit(1) }
    }
}
