import Foundation

/// EasyTier 客户端内核纯逻辑自检：路由表语义、MagicDNS、协议编解码。
///
/// 这些是不依赖网络/进程的单元级断言，补上多进程组网测不到的边界
/// （等价路径、水平分割、过期、zone 匹配、打洞包格式）。
@main
struct EasyTierCoreUnitTest {
    static var passed = 0
    static var failed = 0

    static func check(_ name: String, _ condition: Bool) {
        if condition {
            passed += 1
            print("  PASS  \(name)")
        } else {
            failed += 1
            print("  FAIL  \(name)")
        }
    }

    static func main() {
        setvbuf(stdout, nil, _IONBF, 0)
        print("=== EasyTier 内核单元自检 ===")
        routeTableSemantics()
        routeAdvertisementWire()
        magicDNS()
        punchProtocol()
        ospfDijkstraRouting()
        encryptionAndP2POnly()
        dhcpAllocation()
        foreignRelayProtocol()
        networkChangeReset()
        directConnectorQUICOrdering()
        secureModeEnhancements()
        natPortMappingProtocols()
        tcpHolePunchProtocol()

        print("通过 \(passed) 项，失败 \(failed) 项")
        exit(failed == 0 ? 0 : 1)
    }

    // MARK: - 路由表

    static func routeTableSemantics() {
        let a = PeerID(1), b = PeerID(2), c = PeerID(3), d = PeerID(4), e = PeerID(5)
        let now = Date()
        let key = Data(repeating: 0, count: 32)

        var table = MeshRouteTable()
        table.setDirectPeer(peerID: b, ipv4: "10.0.0.2/24", ipv6: nil, now: now)
        table.setDirectPeer(peerID: c, ipv4: "10.0.0.3/24", ipv6: nil, now: now)
        check("直连邻居 cost=1 且下一跳是自己",
              table.route(to: b)?.cost == 1 && table.route(to: b)?.nextHopPeerID == b)

        // E 是远端 peer：B 通告它（B 到 E 的 cost=1）→ 我们经 B 到 E 的 cost=2。
        _ = table.apply(RouteAdvertisement(entries: [
            .init(ownerPeerID: e, cost: 1, publicKey: key,
                  hostname: "e", ipv4: "10.0.0.5/24", ipv6: nil,
                  proxyCIDRs: ["192.168.50.0/24"])
        ]), from: b, now: now)
        check("经邻居学到的路由 cost=通告+1、下一跳=邻居",
              table.route(to: e)?.cost == 2 && table.route(to: e)?.nextHopPeerID == b)

        // 另一条更贵的路径（D 通告 E cost 5）不替换现有。
        _ = table.apply(RouteAdvertisement(entries: [
            .init(ownerPeerID: e, cost: 5, publicKey: key,
                  hostname: "e", ipv4: "10.0.0.5/24", ipv6: nil, proxyCIDRs: [])
        ]), from: d, now: now)
        check("更贵的等价路由不抢占", table.route(to: e)?.nextHopPeerID == b)

        // 更便宜（D 通告 E cost 0 → 我们 cost 1）替换。
        _ = table.apply(RouteAdvertisement(entries: [
            .init(ownerPeerID: e, cost: 0, publicKey: key,
                  hostname: "e", ipv4: "10.0.0.5/24", ipv6: nil, proxyCIDRs: [])
        ]), from: d, now: now)
        check("更便宜的路由替换", table.route(to: e)?.nextHopPeerID == d
                && table.route(to: e)?.cost == 1)

        // 水平分割：发回给 B 时不包含「下一跳是 B」的路由。
        let own = RouteAdvertisement.Entry(
            ownerPeerID: a, cost: 0, publicKey: Data(repeating: 1, count: 32),
            hostname: "a", ipv4: "10.0.0.1/24", ipv6: nil, proxyCIDRs: []
        )
        let info: [PeerID: (publicKey: Data, hostname: String)] = [
            b: (Data(repeating: 2, count: 32), "b"),
            c: (Data(repeating: 3, count: 32), "c"),
            d: (Data(repeating: 4, count: 32), "d")
        ]
        let toB = table.advertisement(ownEntry: own, to: b) { info[$0] }
        check("水平分割：不把经该邻居的路由发回去",
              !toB.entries.contains { $0.ownerPeerID == e })
        check("路由通告总是包含自己的记录",
              toB.entries.contains { $0.ownerPeerID == a && $0.cost == 0 })
        check("路由通告带上其他邻居（它们不是经 B 学来的）",
              toB.entries.contains { $0.ownerPeerID == c })

        // 邻居断开：删掉经它到达的路由。
        _ = table.removeRoutes(via: d)
        check("邻居断开删掉经过它的路由", table.route(to: e) == nil)

        // 接收方就是该路由的 owner 时，不能把它的路由再发回去。
        let toC = table.advertisement(ownEntry: own, to: c) { info[$0] }
        check("不发回接收方自己的路由", !toC.entries.contains { $0.ownerPeerID == c })

        // 过期。
        var expiring = MeshRouteTable()
        expiring.setDirectPeer(peerID: b, ipv4: "10.0.0.2/24", ipv6: nil, now: now)
        _ = expiring.expire(now: now.addingTimeInterval(100), timeout: 45)
        check("超时路由被清理", expiring.route(to: b) == nil)

        // 查找：虚拟地址精确匹配优先于同网段的 CIDR。
        var lookup = MeshRouteTable()
        lookup.setDirectPeer(peerID: b, ipv4: "10.0.0.2/24", ipv6: nil, now: now)
        lookup.setProxyCIDRs(["10.0.0.0/24"], for: b, now: now)
        lookup.setDirectPeer(peerID: c, ipv4: "10.0.0.3/24", ipv6: nil, now: now)
        check("按虚拟地址精确命中", lookup.bestRoute(forAddress: "10.0.0.3")?.ownerPeerID == c)
        check("proxy CIDR 命中提供者", lookup.bestRoute(forAddress: "10.0.0.99")?.ownerPeerID == b)

        // /0（出口节点的默认路由形式）也算最长前缀匹配的极端情况。
        var defaultRoute = MeshRouteTable()
        defaultRoute.setDirectPeer(peerID: b, ipv4: "10.0.0.2/24", ipv6: nil, now: now)
        defaultRoute.setProxyCIDRs(["0.0.0.0/0"], for: b, now: now)
        check("/0 路由命中任意地址", defaultRoute.bestRoute(forAddress: "8.8.8.8")?.ownerPeerID == b)
    }

    static func routeAdvertisementWire() {
        let entry = RouteAdvertisement.Entry(
            ownerPeerID: PeerID(0x1122334455667788),
            cost: 7,
            publicKey: Data(repeating: 9, count: 32),
            hostname: "节点-甲",
            ipv4: "10.1.2.3/24",
            ipv6: "fd00::3/64",
            proxyCIDRs: ["192.168.50.0/24", "0.0.0.0/0"]
        )
        do {
            let data = try RouteAdvertisement(entries: [entry]).wireData()
            let decoded = try RouteAdvertisement(wireData: data)
            check("路由通告二进制往返一致", decoded.entries == [entry])
        } catch {
            check("路由通告二进制往返一致（异常 \(error)）", false)
        }
    }

    // MARK: - MagicDNS

    static func magicDNS() {
        let responder = MagicDNSResponder(
            resolverIPv4: "100.100.100.101",
            zones: ["et.net", "corp.example"],
            records: [
                .init(hostname: "alpha", ipv4: "10.0.0.1", ipv6: "fd00::1"),
                .init(hostname: "beta", ipv4: "10.0.0.2", ipv6: nil)
            ]
        )

        func query(_ name: String, _ type: UInt16) -> Data {
            var data = Data([0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            for label in name.split(separator: ".") {
                data.append(UInt8(label.utf8.count))
                data.append(contentsOf: Array(label.utf8))
            }
            data.append(0)
            data.append(contentsOf: [UInt8(type >> 8), UInt8(type & 0xFF), 0, 1])
            return data
        }

        func answerIP(_ response: Data?, type: UInt16) -> String? {
            guard let response, response.count > 12 else { return nil }
            // 最后一个 answer 的 rdata 在报文尾部；A=4 字节，AAAA=16 字节。
            let length = type == 1 ? 4 : 16
            guard response.count >= length else { return nil }
            let rdata = response.suffix(length)
            if type == 1 {
                return rdata.map(String.init).joined(separator: ".")
            }
            let bytes = Array(rdata)
            return stride(from: 0, to: 16, by: 2).map {
                String((UInt16(bytes[$0]) << 8) | UInt16(bytes[$0 + 1]), radix: 16)
            }.joined(separator: ":")
        }

        check("A 记录", answerIP(responder.answer(dnsQuery: query("alpha.et.net", 1)), type: 1) == "10.0.0.1")
        check("AAAA 记录",
              answerIP(responder.answer(dnsQuery: query("alpha.et.net", 28)), type: 28)
                == "fd00:0:0:0:0:0:0:1")
        check("记录名大小写不敏感", answerIP(responder.answer(dnsQuery: query("ALPHA.ET.NET", 1)), type: 1) == "10.0.0.1")
        check("PTR 反查（in-addr.arpa → hostname）", {
            guard let response = responder.answer(dnsQuery: query("2.0.0.10.in-addr.arpa", 12)) else {
                return false
            }
            return response.range(of: Data("beta".utf8)) != nil
        }())
        check("SOA 顶点", responder.answer(dnsQuery: query("et.net", 6)) != nil)
        check("zone 内未知名字 NXDOMAIN", {
            guard let response = responder.answer(dnsQuery: query("nope.et.net", 1)),
                  response.count >= 4 else { return false }
            return (UInt16(response[2]) << 8 | UInt16(response[3])) & 0x000F == 3
        }())
        check("其它 zone 由同一 responder 服务",
              answerIP(responder.answer(dnsQuery: query("beta.corp.example", 1)), type: 1) == "10.0.0.2")
        check("不属于任何 zone 的查询不答复",
              responder.answer(dnsQuery: query("example.com", 1)) == nil)
    }

    // MARK: - 打洞协议

    static func punchProtocol() {
        let token = PunchToken(kind: .request, nonce: 0x0102030405060708)
        check("打洞 token 往返", PunchToken(data: token.encode()) == token)
        check("打洞 token 拒绝畸形数据", PunchToken(data: Data([0xFF, 1, 2])) == nil)

        let advertisement = PunchAdvertisement(
            natType: .symmetricEasyInc,
            candidates: [
                TransportEndpoint(host: "203.0.113.9", port: 40000),
                TransportEndpoint(host: "203.0.113.9", port: 40007)
            ]
        )
        do {
            let data = try JSONEncoder().encode(advertisement)
            let decoded = try JSONDecoder().decode(PunchAdvertisement.self, from: data)
            check("打洞候选 JSON 往返",
                  decoded.natType == UdpNATType.symmetricEasyInc.rawValue
                    && decoded.endpoints.count == 2)
        } catch {
            check("打洞候选 JSON 往返（异常 \(error)）", false)
        }

        // STUN 编解码：请求/成功响应类型不能混（class 位跨 bit8）。
        let tid = Data(repeating: 0xAB, count: 12)
        guard let request = STUNMessage.bindingRequest(transactionID: tid, changeIP: false, changePort: false),
              let decoded = STUNMessage.decode(request) else {
            check("STUN 请求往返", false)
            return
        }
        check("STUN 请求往返", decoded.messageClass == .request
                && decoded.method == STUNMessage.bindingMethod
                && decoded.transactionID == tid)

        var response = Data()
        response.appendUInt16(STUNMessage.messageType(.successResponse, method: STUNMessage.bindingMethod))
        var attributes = Data()
        // XOR-MAPPED-ADDRESS: 203.0.113.9:40000
        let address: UInt32 = 203 << 24 | 0 << 16 | 113 << 8 | 9
        let xorAddress = address ^ STUNMessage.magicCookie
        let xorPort = UInt16(40000) ^ UInt16(STUNMessage.magicCookie >> 16)
        attributes.appendUInt16(0x0020)
        attributes.appendUInt16(8)
        attributes.append(contentsOf: [0, 1])
        attributes.appendUInt16(xorPort)
        attributes.appendUInt32(xorAddress)
        response.appendUInt16(UInt16(attributes.count))
        response.appendUInt32(STUNMessage.magicCookie)
        response.append(tid)
        response.append(attributes)
        let mapped = STUNMessage.decode(response)?.mappedEndpoint
        check("STUN 成功响应解析（XOR-MAPPED-ADDRESS）",
              mapped?.host == "203.0.113.9" && mapped?.port == 40000)
    }

    // MARK: - ET1: OSPF Dijkstra & Latency-First

    static func ospfDijkstraRouting() {
        // 拓扑：
        // 1 -> 2 -> 4 (2跳，总延迟 10+10=20ms)
        // 1 -> 3 -> 4 (2跳，总延迟 80+20=100ms)
        // 1 -> 4      (1跳，直连延迟 200ms)
        let adj: [UInt32: Set<UInt32>] = [
            1: [2, 3, 4],
            2: [1, 4],
            3: [1, 4],
            4: [1, 2, 3],
        ]
        let lat: (UInt32, UInt32) -> Int32? = { u, v in
            switch (min(u, v), max(u, v)) {
            case (1, 2): return 10
            case (2, 4): return 10
            case (1, 3): return 80
            case (3, 4): return 20
            case (1, 4): return 200
            default: return 500
            }
        }

        let leastHop = ETRouteGraph.computeNextHops(
            localPeerID: 1, adjacency: adj, avoidRelayPeers: [], latencyMs: lat, latencyFirst: false
        )
        check("最少跳数模式优先走直连 1跳", leastHop[4]?.nextHop == 4 && leastHop[4]?.pathLen == 1)

        // 去掉 1->4 直连，剩两条 2 跳路径：1->2->4 (20ms) vs 1->3->4 (100ms)
        let adj2: [UInt32: Set<UInt32>] = [1: [2, 3], 2: [1, 4], 3: [1, 4], 4: [2, 3]]
        let tieBreak = ETRouteGraph.computeNextHops(
            localPeerID: 1, adjacency: adj2, avoidRelayPeers: [], latencyMs: lat, latencyFirst: false
        )
        check("同跳数按更低延迟选 1->2->4", tieBreak[4]?.nextHop == 2 && tieBreak[4]?.pathLen == 2)

        // latencyFirst: 1->2->4 (20ms) 优于 1->4 (200ms)
        let latFirst = ETRouteGraph.computeNextHops(
            localPeerID: 1, adjacency: adj, avoidRelayPeers: [], latencyMs: lat, latencyFirst: true
        )
        check("latencyFirst 选 2跳低延迟 1->2->4", latFirst[4]?.nextHop == 2 && latFirst[4]?.pathLatencyMs == 20)

        // avoid_relay_data: 若 2 声明 avoid_relay_data，则 1->3->4 胜出
        let avoid = ETRouteGraph.computeNextHops(
            localPeerID: 1, adjacency: adj2, avoidRelayPeers: [2], latencyMs: lat, latencyFirst: true
        )
        check("avoid_relay_data 避开节点2选 1->3->4", avoid[4]?.nextHop == 3)

        // 仅 2 一条路径时仍能兜底
        let onlyAvoid = ETRouteGraph.computeNextHops(
            localPeerID: 1, adjacency: [1: [2], 2: [1, 4], 4: [2]],
            avoidRelayPeers: [2], latencyMs: lat, latencyFirst: false
        )
        check("唯一路径为 avoid_relay 时仍兜底可达", onlyAvoid[4]?.nextHop == 2)
    }

    // MARK: - ET2: 多算法加密与 p2pOnly

    static func encryptionAndP2POnly() {
        let k128 = ETNetworkSecrets.key128(networkSecret: "sec-test")
        let k256a = ETNetworkSecrets.key256(networkSecret: "sec-test")
        let k256b = ETNetworkSecrets.key256(networkSecret: "sec-test")
        check("key256 长度为 32B 且确定性一致", k256a.count == 32 && k256a == k256b && !k256a.starts(with: k128))

        let sample = Data("easytier-payload-1234567890".utf8)
        for algo in [ETEncryptionAlgorithm.aesGcm, .aes256Gcm, .chacha20, .none] {
            let c1 = ETNetworkCrypto(networkSecret: "net-pw", algorithm: algo)
            let c2 = ETNetworkCrypto(networkSecret: "net-pw", algorithm: algo)
            let sealed = c1.encrypt(sample)
            let opened = try? c2.decrypt(sealed)
            check("\(algo.canonicalName) 加解密往返一致", opened == sample)
            if algo != .none {
                let wrong = ETNetworkCrypto(networkSecret: "wrong-pw", algorithm: algo)
                let shouldFail = (try? wrong.decrypt(sealed)) == nil
                check("\(algo.canonicalName) 错密钥解密失败", shouldFail)
            }
        }

        // p2pOnly=true 时无直连链路不走中继
        let engine = ETWireEngine(deviceSeed: Data(repeating: 0x22, count: 32))
        let sem = DispatchSemaphore(value: 0)
        Task {
            try? await engine.start(configuration: MeshEngineConfiguration(
                networkName: "p2p-only-test",
                networkSecret: "sec",
                virtualIPv4: "10.144.9.2/24",
                p2pOnly: true
            ))
            sem.signal()
        }
        sem.wait()
        // 构造一条发往同网段未知/非直连 peer 的包，应被 p2pOnly 安全丢弃而不报错崩溃
        var pkt = Data(repeating: 0, count: 20)
        pkt[0] = 0x45
        pkt[16] = 10; pkt[17] = 144; pkt[18] = 9; pkt[19] = 99
        engine.receivePacketSync(PacketTunnelPacket(data: pkt, protocolFamily: AF_INET))
        check("ETWireEngine p2pOnly 配置启动成功", engine.status == .running && !engine.disableEncryption)
        let stopSem = DispatchSemaphore(value: 0)
        Task { await engine.stop(); stopSem.signal() }
        stopSem.wait()
    }

    // MARK: - ET3: DHCP 分配与冲突避让

    static func dhcpAllocation() {
        let none = ETDHCPAllocator.resolveIP(
            localPeerID: 100, currentIP: nil, currentPrefixLength: 24, peerIPs: []
        )
        check("无 peer 时 DHCP 暂不分配", none == nil)

        let fallback = ETDHCPAllocator.resolveIP(
            localPeerID: 100, currentIP: nil, currentPrefixLength: 24,
            peerIPs: [(peerID: 10, ip: "invalid", prefixLength: 24)]
        )
        check("无有效网段时回退 10.126.126.1/24",
              fallback?.ip == "10.126.126.1" && fallback?.prefixLength == 24)

        let joinNet = ETDHCPAllocator.resolveIP(
            localPeerID: 100, currentIP: nil, currentPrefixLength: 24,
            peerIPs: [
                (peerID: 10, ip: "10.10.20.1", prefixLength: 24),
                (peerID: 20, ip: "10.10.20.2", prefixLength: 24),
            ]
        )
        check("对齐对端 10.10.20.0/24 并跳过已占地址",
              joinNet?.ip == "10.10.20.3" && joinNet?.prefixLength == 24)

        let stable = ETDHCPAllocator.resolveIP(
            localPeerID: 100, currentIP: "10.10.20.8", currentPrefixLength: 24,
            peerIPs: [(peerID: 10, ip: "10.10.20.1", prefixLength: 24)]
        )
        check("无冲突时保持现有 DHCP IP 稳定", stable?.ip == "10.10.20.8")

        let conflict = ETDHCPAllocator.resolveIP(
            localPeerID: 100, currentIP: "10.10.20.2", currentPrefixLength: 24,
            peerIPs: [
                (peerID: 10, ip: "10.10.20.1", prefixLength: 24),
                (peerID: 50, ip: "10.10.20.2", prefixLength: 24),
            ]
        )
        check("发生冲突且对端 peerID 更小时自动避让",
              conflict?.ip == "10.10.20.3")
    }

    // MARK: - ET4: Foreign Network 公共中继协议

    static func foreignRelayProtocol() {
        let flag = ETProto.PeerFeatureFlag(
            isPublicServer: true, avoidRelayData: true, kcpInput: true, noRelayKCP: false
        )
        let decodedFlag = ETProto.PeerFeatureFlag.decode(flag.encode())
        check("PeerFeatureFlag 4字段编解码往返一致", decodedFlag == flag)

        // 本机回环模拟 Foreign Network 公共中继服务端
        let listenFD = socket(AF_INET, SOCK_STREAM, 0)
        guard listenFD >= 0 else {
            check("Foreign Relay 回环测试 socket 创建", false)
            return
        }
        defer { close(listenFD) }
        var one: Int32 = 1
        setsockopt(listenFD, SOL_SOCKET, SO_REUSEADDR, &one, socklen_t(MemoryLayout<Int32>.size))
        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = 0
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")
        let bound = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(listenFD, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bound == 0, listen(listenFD, 4) == 0 else {
            check("Foreign Relay 回环监听", false)
            return
        }
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        withUnsafeMutablePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                _ = getsockname(listenFD, $0, &len)
            }
        }
        let port = UInt16(bigEndian: addr.sin_port)

        let rpcWasPlaintext = LockedBool(false)
        let serverDone = DispatchSemaphore(value: 0)
        DispatchQueue.global().async {
            let clientFD = accept(listenFD, nil, nil)
            defer {
                if clientFD >= 0 { close(clientFD) }
                serverDone.signal()
            }
            guard clientFD >= 0 else { return }
            let sock = ETTCPSocket(descriptor: clientFD)
            guard let reqPkt = try? sock.readPacket(),
                  reqPkt.header.type == ETPacketType.handshake.rawValue else { return }
            let rsp = ETProto.HandshakeRequest(
                myPeerID: 9999,
                networkName: "public-relay-net",
                networkSecretDigest: Data(repeating: 0xAA, count: 32)
            )
            let rspPayload = rsp.encode()
            try? sock.writePacket(ETPacket(
                header: ETPeerHeader(from: 9999, to: 0, type: ETPacketType.handshake.rawValue, length: UInt32(rspPayload.count)),
                payload: rspPayload
            ))
            // 读取客户端发来的首个 RPC 包（SyncRoute），验证 flags==0（明文）
            for _ in 0..<5 {
                guard let pkt = try? sock.readPacket() else { break }
                if pkt.header.type == ETPacketType.rpcRequest.rawValue {
                    if !pkt.header.isEncrypted { rpcWasPlaintext.set(true) }
                    break
                }
            }
        }

        let engine = ETWireEngine(deviceSeed: Data(repeating: 0x33, count: 32))
        let startSem = DispatchSemaphore(value: 0)
        Task {
            try? await engine.start(configuration: MeshEngineConfiguration(
                networkName: "my-private-net",
                networkSecret: "my-secret",
                virtualIPv4: "10.144.8.2/24"
            ))
            startSem.signal()
        }
        startSem.wait()

        let link = try? ETPeerLink.connect(engine: engine, host: "127.0.0.1", port: port, timeout: 3)
        check("接入异网公共中继握手成功且标记 isForeignRelay", link?.isForeignRelay == true)
        if let link {
            engine.addLink(link)
            check("引擎识别公共中继 isPublicServer == true", engine.isPublicServer(9999))
        }
        _ = serverDone.wait(timeout: .now() + 3)
        check("发往公共中继的 RPC 为明文（flags=0）", rpcWasPlaintext.get())

        let stopSem = DispatchSemaphore(value: 0)
        Task { await engine.stop(); stopSem.signal() }
        stopSem.wait()
    }

    // MARK: - ET5: 切网/唤醒统一复位

    static func networkChangeReset() {
        final class MockWireTunnel: ETWireTunnel, @unchecked Sendable {
            let tunnelType = "mock"
            private let lock = NSLock()
            private var _closed = false
            var isClosed: Bool { lock.lock(); defer { lock.unlock() }; return _closed }
            func readPacket() throws -> ETPacket { throw ETWireError.connectionClosed }
            func writePacket(_ packet: ETPacket) throws {}
            func close() { lock.lock(); _closed = true; lock.unlock() }
        }

        let engine = ETWireEngine(deviceSeed: Data(repeating: 0x55, count: 32))
        let startSem = DispatchSemaphore(value: 0)
        Task {
            try? await engine.start(configuration: MeshEngineConfiguration(
                networkName: "et5-reset-test",
                networkSecret: "sec",
                virtualIPv4: "10.144.55.2/24"
            ))
            startSem.signal()
        }
        startSem.wait()

        let mockTunnel = MockWireTunnel()
        let mockLink = ETPeerLink(
            tunnel: mockTunnel,
            remotePeerID: 7777,
            isClient: true,
            remoteDescription: "mock://127.0.0.1:1234",
            engine: engine
        )
        engine.addLink(mockLink)
        engine.configureP2PBackoff(peerID: 8888, delay: 60, error: "timeout")
        check("ET5 复位前存在直连 peer 与 P2P 退避", engine.directPeerIDs() == [7777] && engine.p2pBackoffCount() == 1)

        engine.resetForNetworkChange()
        check("ET5 复位后旧链路与底层隧道已关闭", mockLink.closed && mockTunnel.isClosed)
        check("ET5 复位后 directPeerIDs 清空", engine.directPeerIDs().isEmpty)
        check("ET5 复位后 p2pStates 清空", engine.p2pBackoffCount() == 0)
        check("ET5 复位后引擎保持 running", engine.status == .running)

        let stopSem = DispatchSemaphore(value: 0)
        Task { await engine.stop(); stopSem.signal() }
        stopSem.wait()
    }

    // MARK: - ET7: DirectConnector quic:// 优先级与主机展开

    static func directConnectorQUICOrdering() {
        let sorted = ETDirectConnector.sortListeners([
            "wss://1.1.1.1:443",
            "tcp://1.1.1.1:11010",
            "wg://0.0.0.0:11011",
            "quic://0.0.0.0:11012",
            "udp://0.0.0.0:11010",
        ])
        check("ET7 DirectConnector 优先级顺序 udp > quic > wg > tcp > wss",
              sorted == [
                  "udp://0.0.0.0:11010",
                  "quic://0.0.0.0:11012",
                  "wg://0.0.0.0:11011",
                  "tcp://1.1.1.1:11010",
                  "wss://1.1.1.1:443",
              ])
        let expanded = ETDirectConnector.expandCandidateHosts(
            host: "0.0.0.0",
            publicHost: "203.0.113.5",
            interfaceHosts: ["192.168.1.10", "203.0.113.5", "10.0.0.2"]
        )
        check("ET7 0.0.0.0 展开为 publicHost + 去重 interfaceHosts",
              expanded == ["203.0.113.5", "192.168.1.10", "10.0.0.2"])
        let explicit = ETDirectConnector.expandCandidateHosts(
            host: "127.0.0.1",
            publicHost: "203.0.113.5",
            interfaceHosts: ["192.168.1.10"]
        )
        check("ET7 显式主机不展开", explicit == ["127.0.0.1"])
    }

    // MARK: - ET8: Secure Mode Join/Sync、空闲清理与公钥 Pin/SharedNode

    static func secureModeEnhancements() {
        final class PipeEndpoint: ETWireTunnel, @unchecked Sendable {
            let tunnelType = "pipe"
            private let cond = NSCondition()
            private var queue: [ETPacket] = []
            private var isClosed = false
            weak var peer: PipeEndpoint?

            func enqueue(_ packet: ETPacket) {
                cond.lock()
                queue.append(packet)
                cond.signal()
                cond.unlock()
            }

            func readPacket() throws -> ETPacket {
                cond.lock()
                defer { cond.unlock() }
                while queue.isEmpty && !isClosed {
                    cond.wait()
                }
                guard !queue.isEmpty else { throw ETWireError.connectionClosed }
                return queue.removeFirst()
            }

            func writePacket(_ packet: ETPacket) throws {
                cond.lock()
                let closed = isClosed
                let target = peer
                cond.unlock()
                guard !closed, let target else { throw ETWireError.connectionClosed }
                target.enqueue(packet)
            }

            func close() {
                cond.lock()
                isClosed = true
                cond.broadcast()
                cond.unlock()
            }
        }

        func makePipe() -> (PipeEndpoint, PipeEndpoint) {
            let a = PipeEndpoint()
            let b = PipeEndpoint()
            a.peer = b
            b.peer = a
            return (a, b)
        }

        let keyA = ETNoiseKeyPair.generate()
        let keyB = ETNoiseKeyPair.generate()
        let storeA = ETSecureSessionStore()
        let storeB = ETSecureSessionStore()
        let digest = ETNetworkSecrets.digest(networkName: "sec-net", networkSecret: "top-secret")

        func runHandshake(
            clientPeer: UInt32, serverPeer: UInt32,
            clientKey: ETNoiseKeyPair, serverKey: ETNoiseKeyPair,
            clientStore: ETSecureSessionStore, serverStore: ETSecureSessionStore,
            secret: String, digest: Data,
            clientTrusted: Set<Data> = [], serverTrusted: Set<Data> = [],
            expectedPeerID: UInt32? = 0
        ) -> (Result<ETSecureHandshakeResult, Error>, Result<ETSecureHandshakeResult, Error>) {
            let resolvedExpected = expectedPeerID == 0 ? serverPeer : expectedPeerID
            let (tC, tS) = makePipe()
            let group = DispatchGroup()
            var resC: Result<ETSecureHandshakeResult, Error> = .failure(ETWireError.connectionClosed)
            var resS: Result<ETSecureHandshakeResult, Error> = .failure(ETWireError.connectionClosed)
            group.enter()
            DispatchQueue.global().async {
                defer {
                    tC.close()
                    tS.close()
                    group.leave()
                }
                resC = Result {
                    try ETSecureHandshake.client(
                        tunnel: tC, localPeerID: clientPeer,
                        networkName: "sec-net", networkSecret: secret, secretDigest: digest,
                        keyPair: clientKey, algorithm: "aes-gcm",
                        sessions: clientStore, expectedPeerID: resolvedExpected,
                        trustedPublicKeys: clientTrusted
                    )
                }
            }
            group.enter()
            DispatchQueue.global().async {
                defer {
                    tS.close()
                    tC.close()
                    group.leave()
                }
                resS = Result {
                    let first = try tS.readPacket()
                    return try ETSecureHandshake.server(
                        tunnel: tS, firstPacket: first, localPeerID: serverPeer,
                        networkName: "sec-net", networkSecret: secret, secretDigest: digest,
                        keyPair: serverKey, algorithm: "aes-gcm",
                        sessions: serverStore,
                        trustedPublicKeys: serverTrusted
                    )
                }
            }
            group.wait()
            return (resC, resS)
        }

        // 1. 首次握手 Create + 反向二次握手 Join/Sync，验证双方保持一致 generation 且双向密文零失败
        let (c1, s1) = runHandshake(
            clientPeer: 101, serverPeer: 202,
            clientKey: keyA, serverKey: keyB,
            clientStore: storeA, serverStore: storeB,
            secret: "top-secret", digest: digest
        )
        let r1OK = (try? c1.get()) != nil && (try? s1.get()) != nil
        check("ET8 首次 Noise_XX 握手成功", r1OK)
        let (c2, s2) = runHandshake(
            clientPeer: 202, serverPeer: 101,
            clientKey: keyB, serverKey: keyA,
            clientStore: storeB, serverStore: storeA,
            secret: "top-secret", digest: digest
        )
        let r2OK = (try? c2.get()) != nil && (try? s2.get()) != nil
        let genA = storeA.get(202)?.generation
        let genB = storeB.get(101)?.generation
        check("ET8 反向二次握手走 Join/Sync 且双方 generation 一致", r2OK && genA != nil && genA == genB)
        if let sessA = storeA.get(202), let sessB = storeB.get(101) {
            let msg1 = Data("hello-from-A".utf8)
            let msg2 = Data("hello-from-B".utf8)
            let ct1 = try? sessA.encrypt(msg1, sender: 101, receiver: 202)
            let pt1 = ct1.flatMap { try? sessB.decrypt($0, sender: 101, receiver: 202) }
            let ct2 = try? sessB.encrypt(msg2, sender: 202, receiver: 101)
            let pt2 = ct2.flatMap { try? sessA.decrypt($0, sender: 202, receiver: 101) }
            check("ET8 双向互拨后密文互通零失败", pt1 == msg1 && pt2 == msg2)
        } else {
            check("ET8 双向互拨后密文互通零失败", false)
        }

        // 2. pruneIdle 清理超过 30s 空闲的非直连会话，保留活跃直连会话
        let idleStore = ETSecureSessionStore()
        let sIdle = ETSecureSession(rootKey: ETSecureSession.randomRootKey(), generation: 1, initialEpoch: 0, sendAlgorithm: "aes-gcm", recvAlgorithm: "aes-gcm")
        let sDirect = ETSecureSession(rootKey: ETSecureSession.randomRootKey(), generation: 1, initialEpoch: 0, sendAlgorithm: "aes-gcm", recvAlgorithm: "aes-gcm")
        let oldDate = Date().addingTimeInterval(-31)
        sIdle.setLastActivityForTesting(oldDate)
        sDirect.setLastActivityForTesting(oldDate)
        idleStore.insert(sIdle, for: 3001)
        idleStore.insert(sDirect, for: 3002)
        let pruned = idleStore.pruneIdle(olderThan: 30, excluding: [3002])
        check("ET8 pruneIdle 清理 31s 非直连会话并保留直连会话",
              pruned == 1 && idleStore.get(3001) == nil && idleStore.get(3002) != nil)

        // 3. trustedPeerPublicKeys 白名单命中放行（含无 secret 的 SharedNode/Credential 模式）、未命中拒绝
        let pinnedSetA = ETSecureHandshake.parseTrustedPublicKeys([keyB.publicKeyData.base64EncodedString()])
        let pinnedSetB = ETSecureHandshake.parseTrustedPublicKeys([keyA.publicKeyData.map { String(format: "%02x", $0) }.joined()])
        let (credC, credS) = runHandshake(
            clientPeer: 401, serverPeer: 402,
            clientKey: keyA, serverKey: keyB,
            clientStore: ETSecureSessionStore(), serverStore: ETSecureSessionStore(),
            secret: "", digest: Data(),
            clientTrusted: pinnedSetA, serverTrusted: pinnedSetB
        )
        check("ET8 公钥 Pin + 无 secret Credential 模式放行",
              (try? credC.get()) != nil && (try? credS.get()) != nil)

        let wrongKey = ETNoiseKeyPair.generate()
        let wrongSet = Set([wrongKey.publicKeyData])
        let (rejC, rejS) = runHandshake(
            clientPeer: 403, serverPeer: 404,
            clientKey: keyA, serverKey: keyB,
            clientStore: ETSecureSessionStore(), serverStore: ETSecureSessionStore(),
            secret: "top-secret", digest: digest,
            clientTrusted: wrongSet, serverTrusted: []
        )
        _ = rejS
        check("ET8 公钥 Pin 不命中时拒绝握手", (try? rejC.get()) == nil)

        // 4. 回归：未认证对端在 msg3 失败前不得泄露已有会话 rootKey，也不得污染会话表
        let preKey = storeB.get(101)?.currentRootKey()
        let preGen = storeB.get(101)?.generation
        let serverPin = Set([keyA.publicKeyData])
        let (_, spoofS) = runHandshake(
            clientPeer: 101, serverPeer: 202,
            clientKey: wrongKey, serverKey: keyB,
            clientStore: ETSecureSessionStore(), serverStore: storeB,
            secret: "top-secret", digest: digest,
            serverTrusted: serverPin
        )
        let (_, unknownBadS) = runHandshake(
            clientPeer: 999, serverPeer: 202,
            clientKey: wrongKey, serverKey: keyB,
            clientStore: ETSecureSessionStore(), serverStore: storeB,
            secret: "top-secret", digest: digest,
            serverTrusted: serverPin
        )
        let t4OK = (try? spoofS.get()) == nil
            && (try? unknownBadS.get()) == nil
            && storeB.get(101)?.currentRootKey() == preKey
            && storeB.get(101)?.generation == preGen
            && storeB.get(999) == nil
        check("ET8 伪造握手失败不篡改已有会话也不污染未知 peer", t4OK)

        // 5. 回归：合法对端以 expectedPeerID=nil 重握手走 Sync，双方代数同步为 gen+1 且密文互通
        let (reC, reS) = runHandshake(
            clientPeer: 101, serverPeer: 202,
            clientKey: keyA, serverKey: keyB,
            clientStore: storeA, serverStore: storeB,
            secret: "top-secret", digest: digest,
            expectedPeerID: nil
        )
        let reOK = (try? reC.get()) != nil && (try? reS.get()) != nil
        let reGenA = storeA.get(202)?.generation
        let reGenB = storeB.get(101)?.generation
        var reRoundtrip = false
        if let sA = storeA.get(202), let sB = storeB.get(101),
           let ct = try? sA.encrypt(Data("rekey-ok".utf8), sender: 101, receiver: 202),
           let pt = try? sB.decrypt(ct, sender: 101, receiver: 202) {
            reRoundtrip = (pt == Data("rekey-ok".utf8))
        }
        let t5OK = reOK && preGen != nil && reGenA == reGenB && reGenB == (preGen! &+ 1) && reRoundtrip
        check("ET8 未知代数重握手走 Sync 升级代数并密文互通", t5OK)
    }

    // MARK: - ET9: NAT-PMP (RFC 6886) 与 UPnP IGD SSDP/SOAP 编解码

    static func natPortMappingProtocols() {
        let extReq = NATPortMapper.buildNATPMPExternalIPRequest()
        check("ET9 NAT-PMP op=0 外网 IP 请求为 [0,0]", extReq == Data([0x00, 0x00]))

        let extResp = Data([0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 203, 0, 113, 42])
        check("ET9 NAT-PMP op=0 外网 IP 响应解析", NATPortMapper.parseNATPMPExternalIPResponse(extResp) == "203.0.113.42")

        let mapReq = NATPortMapper.buildNATPMPMapRequest(proto: "udp", internalPort: 11010, externalPort: 11010, lifetime: 3600)
        check("ET9 NAT-PMP op=1 UDP 映射请求 12 字节且端口/租期大端正确",
              mapReq.count == 12 && mapReq[1] == 1 && mapReq[4] == 0x2B && mapReq[5] == 0x02 && mapReq[10] == 0x0E && mapReq[11] == 0x10)

        let mapResp = Data([
            0x00, 0x81, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x10,
            0x2B, 0x02, 0x2B, 0x02,
            0x00, 0x00, 0x0E, 0x10,
        ])
        let parsedMap = NATPortMapper.parseNATPMPMapResponse(mapResp, expectedProto: "udp")
        check("ET9 NAT-PMP op=1 UDP 映射响应解析",
              parsedMap?.internalPort == 11010 && parsedMap?.externalPort == 11010 && parsedMap?.lifetime == 3600)

        check("ET9 私网 IP 推导默认网关",
              NATPortMapper.inferGatewayIPv4(from: "192.168.50.12") == "192.168.50.1"
                && NATPortMapper.inferGatewayIPv4(from: "8.8.8.8") == nil)

        let ssdpSearch = NATPortMapper.buildSSDPSearch()
        check("ET9 UPnP SSDP M-SEARCH 报文包含目标 ST",
              String(data: ssdpSearch, encoding: .utf8)?.contains("InternetGatewayDevice:1") == true)

        let locLine = "LOCATION: http://" + "192.168.1.1:5000/rootDesc.xml"
        let ssdp = Data(("HTTP/1.1 200 OK\r\n" + locLine + "\r\n\r\n").utf8)
        let loc = NATPortMapper.parseSSDPLocation(ssdp)
        check("ET9 UPnP SSDP LOCATION 解析", loc?.port == 5000 && loc?.path == "/rootDesc.xml")

        let st = "urn:schemas-upnp-org:service:WANIPConnection:1"
        let deviceXML = "<root><device><serviceList><service><serviceType>\(st)</serviceType><controlURL>/ctl/IPConn</controlURL></service></serviceList></device></root>"
        let ctrl = loc.flatMap { NATPortMapper.parseUPnPControlURL(deviceXML: deviceXML, baseURL: $0) }
        check("ET9 UPnP controlURL 相对路径解析",
              ctrl?.controlURL.path == "/ctl/IPConn" && ctrl?.serviceType == st)

        let addXML = String(data: NATPortMapper.buildSOAPAddPortMapping(
            serviceType: st, proto: "tcp", internalIP: "192.168.1.10",
            internalPort: 11010, externalPort: 11010, lifetime: 3600
        ), encoding: .utf8) ?? ""
        check("ET9 UPnP SOAP AddPortMapping XML 字段完整",
              addXML.contains("<NewProtocol>TCP</NewProtocol>") && addXML.contains("<NewInternalClient>192.168.1.10</NewInternalClient>"))

        let extXML = "<resp><NewExternalIPAddress>198.51.100.7</NewExternalIPAddress></resp>"
        check("ET9 UPnP SOAP 外网 IP 解析", NATPortMapper.parseSOAPExternalIP(extXML) == "198.51.100.7")

        let mapping = NATPortMappingResult(
            proto: "udp", publicIP: "198.51.100.7", externalPort: 11010, internalPort: 11010,
            lifetimeSeconds: 3600, source: "upnp", gateway: nil, controlURL: nil, serviceType: nil
        )
        check("ET9 NATPortMappingResult listenerURL 格式", mapping.listenerURL == "udp://198.51.100.7:11010")
    }

    // MARK: - ET9: TcpHolePunchRpc (v2.6.4 ExchangeMappedAddr) 与角色判定

    static func tcpHolePunchProtocol() {
        let desc = ETProto.tcpPunchDescriptor(networkName: "mesh-a", method: 1)
        check("ET9 TcpHolePunchRpc descriptor 对齐官方 v2.6.4",
              desc.domain == "mesh-a" && desc.protoName == "TcpHolePunchRpc" && desc.serviceName == "TcpHolePunchRpc" && desc.methodIndex == 1)

        let req = ETProto.TcpHolePunchRequest(connectorMappedAddr: ETProto.SocketAddr(host: "203.0.113.10", port: 41234))
        let decodedReq = try? ETProto.TcpHolePunchRequest.decode(req.encode())
        check("ET9 TcpHolePunchRequest protobuf 往返一致", decodedReq == req)

        let rsp = ETProto.TcpHolePunchResponse(listenerMappedAddr: ETProto.SocketAddr(host: "198.51.100.20", port: 52345))
        let decodedRsp = try? ETProto.TcpHolePunchResponse.decode(rsp.encode())
        check("ET9 TcpHolePunchResponse protobuf 往返一致", decodedRsp == rsp)

        check("ET9 TCP 打洞 client/server 角色判定反对称且确定",
              ETTCPHolePunch.shouldActAsClient(localPeerID: 100, remotePeerID: 200) == true
                && ETTCPHolePunch.shouldActAsClient(localPeerID: 200, remotePeerID: 100) == false)

        let cfg = MeshEngineConfiguration(networkName: "n", networkSecret: "s")
        check("ET9 disableTCPHolePunching 默认关闭", cfg.disableTCPHolePunching == false)
    }
}

private final class LockedBool: @unchecked Sendable {
    private let lock = NSLock()
    private var value: Bool
    init(_ value: Bool) { self.value = value }
    func set(_ v: Bool) { lock.lock(); value = v; lock.unlock() }
    func get() -> Bool { lock.lock(); defer { lock.unlock() }; return value }
}
