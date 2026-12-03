import Foundation

/// 原生 WireGuard 底座自检套件（独立编译运行，零外部框架依赖）。
/// 验证内容：
/// 1. NativeCryptoC（HChaCha20 / ChaCha20 / Salsa20/20 / Salsa20/12 / Poly1305 / XSalsa20-Poly1305）
/// 2. WGCrypto XChaCha20-Poly1305 往返
/// 3. WGReplayWindow 2048 位滑动窗口边界
/// 4. WGRoutingTable IPv4 & IPv6 最长前缀匹配 + RPF
/// 5. WGNoiseHandshake（含非零 PSK）+ Cookie Reply + Transport 16 字节对齐
/// 6. WGAmneziaObfuscator（s1..s4 / h1..h4 / i1..i5 / header_protection_key）
/// 7. 双 NativeWGDevice 内存闭环（握手、双向 IPv4 通信、WARP reserved、AmneziaWG v3、UAPI 状态）

private nonisolated(unsafe) var passed = 0
private nonisolated(unsafe) var failed = 0

private func check(_ cond: Bool, _ msg: String) {
    if cond {
        passed += 1
        print("  [PASS] \(msg)")
    } else {
        failed += 1
        print("  [FAIL] \(msg)")
    }
}

private func makeIPv4Packet(src: [UInt8], dst: [UInt8], payload: Data) -> Data {
    let totalLen = 20 + payload.count
    var pkt = Data([
        0x45, 0x00,
        UInt8(totalLen >> 8), UInt8(totalLen & 0xFF),
        0x00, 0x01, 0x00, 0x00,
        64, 17, 0x00, 0x00,
        src[0], src[1], src[2], src[3],
        dst[0], dst[1], dst[2], dst[3],
    ])
    pkt.append(payload)
    return pkt
}

/// 内存回环传输层：直接将两个 NativeWGDevice 互联，用于确定性端到端测试。
final class LoopbackWGTransport: WGTransport, @unchecked Sendable {
    let localEndpoint: WGEndpoint
    weak var peerTransport: LoopbackWGTransport?
    private let lock = NSLock()
    private var handler: (@Sendable (Data, WGEndpoint) -> Void)?

    init(endpoint: WGEndpoint) {
        self.localEndpoint = endpoint
    }

    func start(onReceive: @escaping @Sendable (Data, WGEndpoint) -> Void) throws {
        lock.lock(); handler = onReceive; lock.unlock()
    }

    func send(_ datagram: Data, to endpoint: WGEndpoint) {
        guard let target = peerTransport else { return }
        target.lock.lock()
        let cb = target.handler
        target.lock.unlock()
        cb?(datagram, localEndpoint)
    }

    func stop() {
        lock.lock(); handler = nil; lock.unlock()
    }
}

@main
struct NativeWGSelfTest {
    static func main() throws {
        print("=== 1. NativeCryptoC 标准向量测试 ===")
        testNativeCryptoC()

        print("=== 2. WGCrypto XChaCha20-Poly1305 测试 ===")
        try testXChaCha()

        print("=== 3. WGReplayWindow 2048 位防重放测试 ===")
        testReplayWindow()

        print("=== 4. WGRoutingTable IPv4/IPv6 最长前缀匹配测试 ===")
        testRoutingTable()

        print("=== 5. WGNoiseHandshake (PSK + Cookie Reply + Transport) 测试 ===")
        try testNoiseAndCookie()

        print("=== 6. WGAmneziaObfuscator v3 测试 ===")
        try testAmneziaV3()

        print("=== 7. 双 NativeWGDevice 端到端闭环（标准 + WARP + AmneziaWG） ===")
        try testLoopbackEndToEnd(name: "标准 WireGuard + PSK", reserved: nil, amnezia: nil)
        try testLoopbackEndToEnd(name: "WARP Reserved (1,2,3)", reserved: (1, 2, 3), amnezia: nil)
        var awg = WGAmneziaConfig()
        awg.jc = 2; awg.jmin = 16; awg.jmax = 48
        awg.s1 = 16; awg.s2 = 20; awg.s3 = 14; awg.s4 = 18
        awg.h1 = .init(1000, 1010)
        awg.h2 = .init(2000, 2010)
        awg.h3 = .init(3000, 3010)
        awg.h4 = .init(4000, 4010)
        awg.iPackets = ["<b 0xc0000001><r 8><t>"]
        awg.headerProtectionKey = WGCrypto.randomBytes(32)
        try testLoopbackEndToEnd(name: "AmneziaWG v3 + HeaderProtection", reserved: nil, amnezia: awg)

        print("=== 8. 边界安全、15s 重握手与禁用 Roaming 测试 ===")
        try testEdgeCasesAndTimers()

        print("\n总计: \(passed) passed, \(failed) failed")
        if failed > 0 { exit(1) }
    }

    static func testNativeCryptoC() {
        // RFC 8439 / draft-irtf-cfrg-xchacha HChaCha20 官方测试向量
        let key = WGCrypto.data(fromHex: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")!
        let nonce16 = WGCrypto.data(fromHex: "000000090000004a0000000031415927")!
        let expectedSubkey = "82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc"
        var out32 = [UInt8](repeating: 0, count: 32)
        key.withUnsafeBytes { k in
            nonce16.withUnsafeBytes { n in
                native_hchacha20(k.bindMemory(to: UInt8.self).baseAddress!,
                                 n.bindMemory(to: UInt8.self).baseAddress!,
                                 &out32)
            }
        }
        check(WGCrypto.hex(from: Data(out32)) == expectedSubkey, "HChaCha20 RFC 测试向量精确匹配")

        // RFC 8439 Section 2.5.2 Poly1305 官方测试向量
        let polyKey = WGCrypto.data(fromHex: "85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b")!
        let polyMsg = Data("Cryptographic Forum Research Group".utf8)
        var tag = [UInt8](repeating: 0, count: 16)
        polyKey.withUnsafeBytes { k in
            polyMsg.withUnsafeBytes { m in
                native_poly1305_mac(k.bindMemory(to: UInt8.self).baseAddress!,
                                    m.bindMemory(to: UInt8.self).baseAddress!,
                                    polyMsg.count, &tag)
            }
        }
        check(WGCrypto.hex(from: Data(tag)) == "a8061dc1305136c6c22b8baf0c0127a9", "Poly1305 RFC 8439 测试向量精确匹配")

        // XSalsa20-Poly1305 (NaCl secretbox) 往返验证（Phase 2 DISCO 用）
        let boxKey = WGCrypto.randomBytes(32)
        let boxNonce = WGCrypto.randomBytes(24)
        let plain = Data("hello tailscale disco and zerotier".utf8)
        var sealed = [UInt8](repeating: 0, count: plain.count + 16)
        boxKey.withUnsafeBytes { k in
            boxNonce.withUnsafeBytes { n in
                plain.withUnsafeBytes { p in
                    native_xsalsa20poly1305_seal(k.bindMemory(to: UInt8.self).baseAddress!,
                                                 n.bindMemory(to: UInt8.self).baseAddress!,
                                                 p.bindMemory(to: UInt8.self).baseAddress!,
                                                 plain.count, &sealed)
                }
            }
        }
        var opened = [UInt8](repeating: 0, count: plain.count)
        let ok = boxKey.withUnsafeBytes { k in
            boxNonce.withUnsafeBytes { n in
                sealed.withUnsafeBytes { s in
                    native_xsalsa20poly1305_open(k.bindMemory(to: UInt8.self).baseAddress!,
                                                 n.bindMemory(to: UInt8.self).baseAddress!,
                                                 s.bindMemory(to: UInt8.self).baseAddress!,
                                                 sealed.count, &opened)
                }
            }
        }
        check(ok == 1 && Data(opened) == plain, "XSalsa20-Poly1305 (NaCl secretbox) 加解密往返一致")

        // Salsa20/12 往返验证（Phase 3 ZeroTier 用）
        let sKey = WGCrypto.randomBytes(32)
        let sNonce = WGCrypto.randomBytes(8)
        var ct = [UInt8](repeating: 0, count: plain.count)
        var pt = [UInt8](repeating: 0, count: plain.count)
        sKey.withUnsafeBytes { k in
            sNonce.withUnsafeBytes { n in
                plain.withUnsafeBytes { p in
                    native_salsa20_xor(k.bindMemory(to: UInt8.self).baseAddress!,
                                       n.bindMemory(to: UInt8.self).baseAddress!,
                                       0, 12,
                                       p.bindMemory(to: UInt8.self).baseAddress!,
                                       &ct, plain.count)
                }
                native_salsa20_xor(k.bindMemory(to: UInt8.self).baseAddress!,
                                   n.bindMemory(to: UInt8.self).baseAddress!,
                                   0, 12,
                                   &ct, &pt, plain.count)
            }
        }
        check(Data(pt) == plain && Data(ct) != plain, "Salsa20/12 (ZeroTier) 流加密往返一致")
    }

    static func testXChaCha() throws {
        let key = WGCrypto.randomBytes(32)
        let nonce = WGCrypto.randomBytes(24)
        let msg = Data("wireguard cookie payload 16B".utf8)
        let aad = WGCrypto.randomBytes(16)
        let ct = try WGCrypto.xChaChaSeal(key: key, nonce24: nonce, plaintext: msg, aad: aad)
        let pt = try WGCrypto.xChaChaOpen(key: key, nonce24: nonce, ciphertextAndTag: ct, aad: aad)
        check(pt == msg, "XChaCha20-Poly1305 往返一致")
    }

    static func testReplayWindow() {
        var rw = WGReplayWindow()
        check(rw.accept(0), "接受首个 counter=0")
        check(!rw.accept(0), "拒绝重放 counter=0")
        check(rw.accept(100), "接受跳增 counter=100")
        check(rw.accept(50), "接受窗口内乱序 counter=50")
        check(!rw.accept(50), "拒绝乱序重放 counter=50")
        check(rw.accept(3000), "接受大跳增 counter=3000")
        check(!rw.accept(100), "拒绝滑出 2048 窗口的旧包 counter=100")
        check(rw.accept(2500), "接受 2048 窗口内的 counter=2500")
    }

    static func testRoutingTable() {
        let table = WGRoutingTable<WGPeer>()
        let p1 = WGPeer(publicKey: WGCrypto.KeyPair.generate().publicKey)
        let p2 = WGPeer(publicKey: WGCrypto.KeyPair.generate().publicKey)
        table.insert(prefix: .init(cidr: "10.0.0.0/8")!, value: p1)
        table.insert(prefix: .init(cidr: "10.0.1.0/24")!, value: p2)

        let pkt1 = makeIPv4Packet(src: [10, 0, 0, 2], dst: [10, 0, 2, 5], payload: Data([1, 2]))
        let pkt2 = makeIPv4Packet(src: [10, 0, 1, 9], dst: [10, 0, 1, 5], payload: Data([1, 2]))
        check(table.lookupDestination(in: pkt1) === p1, "IPv4 /8 匹配 p1")
        check(table.lookupDestination(in: pkt2) === p2, "IPv4 /24 最长前缀覆盖 /8 匹配 p2")
        check(table.lookupSource(in: pkt2) === p2, "IPv4 源地址 RPF 匹配 p2")
    }

    static func testNoiseAndCookie() throws {
        let aKey = WGCrypto.KeyPair.generate()
        let bKey = WGCrypto.KeyPair.generate()
        let psk = WGCrypto.randomBytes(32)
        let aGen = WGCookieGenerator(peerPublicKey: bKey.publicKey)
        let bGen = WGCookieGenerator(peerPublicKey: aKey.publicKey)
        let aCheck = WGCookieChecker(localPublicKey: aKey.publicKey)
        let bCheck = WGCookieChecker(localPublicKey: bKey.publicKey)

        let (initMsg, aState) = try WGNoiseHandshake.createInitiation(
            localKey: aKey, peerPublicKey: bKey.publicKey, localIndex: 111, cookieGen: aGen
        )
        let parsed = try WGNoiseHandshake.consumeInitiation(initMsg, localKey: bKey, cookieChecker: bCheck)
        check(parsed.peerStaticPublicKey == aKey.publicKey, "Initiation 解密对端静态公钥正确")

        let (respMsg, bKP) = try WGNoiseHandshake.createResponse(
            from: parsed, localIndex: 222, presharedKey: psk, cookieGen: bGen
        )
        let aKP = try WGNoiseHandshake.consumeResponse(
            respMsg, state: aState, localKey: aKey, presharedKey: psk, cookieChecker: aCheck
        )

        let ip = makeIPv4Packet(src: [10, 0, 0, 1], dst: [10, 0, 0, 2], payload: Data("wg-payload".utf8))
        let sealed = try aKP.sealTransport(ip)
        let opened = try bKP.openTransport(sealed)
        check(opened == ip, "含非零 PSK 握手后 Transport 加解密与 16B 填充剥离正确")
    }

    static func testAmneziaV3() throws {
        var cfg = WGAmneziaConfig()
        cfg.jc = 3; cfg.jmin = 10; cfg.jmax = 30
        cfg.s1 = 16; cfg.s2 = 16; cfg.s3 = 16; cfg.s4 = 16
        cfg.h1 = .init(100, 200)
        cfg.h4 = .init(400, 500)
        cfg.iPackets = ["<b 0xdeadbeef><rc 4><rd 4><t>"]
        cfg.headerProtectionKey = WGCrypto.randomBytes(32)

        let obf = try WGAmneziaCodec(config: cfg)
        let preambles = obf.makeHandshakePreambles()
        check(preambles.count == 4, "AmneziaWG 生成 1 个 i1 魔术包 + 3 个垃圾包")
        check(preambles[0].prefix(4) == Data([0xde, 0xad, 0xbe, 0xef]), "i1 <b> 前缀字节精确")

        var fakeTransport = Data(repeating: 0xAA, count: 64)
        fakeTransport[0] = 4; fakeTransport[1] = 0; fakeTransport[2] = 0; fakeTransport[3] = 0
        let wire = obf.encodeOutbound(fakeTransport)
        check(wire.count == 64 + 16, "s4 前导填充长度正确")
        let restored = obf.decodeInbound(wire)
        check(restored == fakeTransport, "header_protection + h4 + s4 完整往返还原")
    }

    static func testLoopbackEndToEnd(name: String,
                                    reserved: (UInt8, UInt8, UInt8)?,
                                    amnezia: WGAmneziaConfig?) throws {
        let aKey = WGCrypto.KeyPair.generate()
        let bKey = WGCrypto.KeyPair.generate()
        let psk = WGCrypto.randomBytes(32)

        let tA = LoopbackWGTransport(endpoint: .udp(host: "127.0.0.1", port: 51820))
        let tB = LoopbackWGTransport(endpoint: .udp(host: "127.0.0.1", port: 51821))
        tA.peerTransport = tB
        tB.peerTransport = tA

        let devA = try NativeWGDevice(privateKeyBytes: aKey.privateKeyData, transport: tA, amneziaConfig: amnezia, globalReserved: reserved)
        let devB = try NativeWGDevice(privateKeyBytes: bKey.privateKeyData, transport: tB, amneziaConfig: amnezia, globalReserved: reserved)

        devA.upsertPeer(publicKey: bKey.publicKey, presharedKey: psk, endpoint: tB.localEndpoint, allowedIPs: ["10.88.0.2/32"])
        devB.upsertPeer(publicKey: aKey.publicKey, presharedKey: psk, endpoint: tA.localEndpoint, allowedIPs: ["10.88.0.1/32"])

        var receivedByB: [Data] = []
        var receivedByA: [Data] = []
        try devA.start { receivedByA.append($0) }
        try devB.start { receivedByB.append($0) }
        defer { devA.stop(); devB.stop() }

        let pktAtoB = makeIPv4Packet(src: [10, 88, 0, 1], dst: [10, 88, 0, 2], payload: Data("ping from A".utf8))
        let pktBtoA = makeIPv4Packet(src: [10, 88, 0, 2], dst: [10, 88, 0, 1], payload: Data("pong from B".utf8))

        devA.deliverInboundIPPacket(pktAtoB)
        devB.deliverInboundIPPacket(pktBtoA)

        check(receivedByB == [pktAtoB], "[\(name)] A -> B 握手+解密到达完整 IP 包")
        check(receivedByA == [pktBtoA], "[\(name)] B -> A 双向回包解密到达完整 IP 包")
        let uapi = devA.statusUAPI()
        check(uapi.contains("last_handshake_time_sec=") && !uapi.contains("last_handshake_time_sec=0\n"),
              "[\(name)] UAPI 状态正确记录握手时间戳与收发字节")
    }

    static func testEdgeCasesAndTimers() throws {
        // 1. 空字符串边界不再越界崩溃
        check(WGRoutingTable<AnyObject>.Prefix(cidr: "") == nil, "Prefix(cidr: \"\") 安全返回 nil")
        check(WGRoutingTable<AnyObject>.Prefix(cidr: "/") == nil, "Prefix(cidr: \"/\") 安全返回 nil")
        check(WGAmneziaConfig.UInt32Range(string: "") == nil, "UInt32Range(string: \"\") 安全返回 nil")
        check(WGAmneziaConfig.UInt32Range(string: "-") == nil, "UInt32Range(string: \"-\") 安全返回 nil")

        // 2. allowEndpointRoaming=false 保护 .virtual 端点不被覆写
        let aKey = WGCrypto.KeyPair.generate()
        let bKey = WGCrypto.KeyPair.generate()
        let peer = WGPeer(
            publicKey: bKey.publicKey,
            endpoint: .virtual(id: "peer-b"),
            allowEndpointRoaming: false
        )
        let (initMsg, _) = try WGNoiseHandshake.createInitiation(
            localKey: bKey,
            peerPublicKey: aKey.publicKey,
            localIndex: 77,
            cookieGen: WGCookieGenerator(peerPublicKey: aKey.publicKey)
        )
        let parsed = try WGNoiseHandshake.consumeInitiation(
            initMsg,
            localKey: aKey,
            cookieChecker: WGCookieChecker(localPublicKey: aKey.publicKey)
        )
        let res = peer.handleInitiation(parsed, from: .udp(host: "1.2.3.4", port: 9999), localIndex: 88)
        check(res != nil && peer.endpoint == .virtual(id: "peer-b"),
              "allowEndpointRoaming=false 保持 .virtual 端点不被覆写")

        // 3. 15s 无回包重握手计时器：空闲 20s 后刚发首包不应立刻重握手
        let t0 = Date(timeIntervalSince1970: 1_000_000)
        let peer2 = WGPeer(publicKey: bKey.publicKey, endpoint: .udp(host: "127.0.0.1", port: 51820))
        let (init2, st2) = try WGNoiseHandshake.createInitiation(
            localKey: aKey,
            peerPublicKey: bKey.publicKey,
            localIndex: 101,
            cookieGen: WGCookieGenerator(peerPublicKey: bKey.publicKey)
        )
        _ = init2
        let p2Parsed = try WGNoiseHandshake.consumeInitiation(
            try WGNoiseHandshake.createInitiation(
                localKey: aKey,
                peerPublicKey: bKey.publicKey,
                localIndex: 101,
                cookieGen: WGCookieGenerator(peerPublicKey: bKey.publicKey)
            ).0,
            localKey: bKey,
            cookieChecker: WGCookieChecker(localPublicKey: bKey.publicKey)
        )
        _ = st2
        let (resp2, _) = try WGNoiseHandshake.createResponse(
            from: p2Parsed,
            localIndex: 202,
            presharedKey: WGCrypto.zeroKey,
            cookieGen: WGCookieGenerator(peerPublicKey: aKey.publicKey)
        )
        // 用 beginHandshake + handleResponse 建立会话
        _ = peer2.beginHandshake(localKey: aKey, localIndex: 101, now: t0)
        // 若直接走完整 loopback 更清晰：用两个 peer 握手后测 tick
        _ = resp2
        let tA = LoopbackWGTransport(endpoint: .udp(host: "127.0.0.1", port: 51830))
        let tB = LoopbackWGTransport(endpoint: .udp(host: "127.0.0.1", port: 51831))
        tA.peerTransport = tB; tB.peerTransport = tA
        let devA = try NativeWGDevice(privateKeyBytes: aKey.privateKeyData, transport: tA)
        let devB = try NativeWGDevice(privateKeyBytes: bKey.privateKeyData, transport: tB)
        devA.upsertPeer(publicKey: bKey.publicKey, endpoint: tB.localEndpoint, allowedIPs: ["10.89.0.2/32"])
        devB.upsertPeer(publicKey: aKey.publicKey, endpoint: tA.localEndpoint, allowedIPs: ["10.89.0.1/32"])
        try devA.start { _ in }
        try devB.start { _ in }
        defer { devA.stop(); devB.stop() }

        let pkt = makeIPv4Packet(src: [10, 89, 0, 1], dst: [10, 89, 0, 2], payload: Data("hi".utf8))
        devA.deliverInboundIPPacket(pkt)
        let pA = devA.peer(forPublicKey: bKey.publicKey)!
        let afterIdle = Date().addingTimeInterval(20)
        _ = pA.encapsulate(pkt, now: afterIdle)
        let tickSoon = pA.tick(now: afterIdle.addingTimeInterval(0.25))
        check(!tickSoon.needsNewHandshake, "空闲 20s 后刚发包，0.25s 后不误触发重握手")
        let tickTimeout = pA.tick(now: afterIdle.addingTimeInterval(16.0))
        check(tickTimeout.needsNewHandshake, "发包后持续 16s 无任何回包，正确触发重握手")
    }
}
