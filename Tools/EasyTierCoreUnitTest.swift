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
}
