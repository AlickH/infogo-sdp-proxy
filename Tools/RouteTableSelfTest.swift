import Foundation
import NetworkExtension

/// 路由表 / 前缀匹配 / 包字段解析的纯逻辑自检（不需要 NE 上下文）。
@main
struct RouteTableSelfTest {
    private static var passed = 0
    private static var failed = 0

    private static func check(_ name: String, _ ok: Bool) {
        if ok { passed += 1; print("  PASS  \(name)") }
        else { failed += 1; print("  FAIL  \(name)") }
    }

    final class MockEngine: TunnelEngine {
        let name: String
        var routes: [String]
        var addresses: [String] = []
        var dnsServers: [String] = []
        var dnsMatchDomain = ""
        var mtu = 1500
        init(_ name: String, routes: [String]) { self.name = name; self.routes = routes }
        func prepare(config: [String: Any]) {}
        func start(config: [String: Any], completion: @escaping (Error?) -> Void) { completion(nil) }
        func stop() {}
        func deliver(_ packet: Data, domain: String?, policy: String?) {}
        func onOutbound(_ handler: @escaping (Data) -> Void) {}
        func handleMessage(_ message: Data, completion: @escaping (Data?) -> Void) { completion(nil) }
    }

    static func main() {
        setvbuf(stdout, nil, _IONBF, 0)
        print("=== RouteTable / IPPrefix 自检 ===")

        check("mask /0", IPPrefix.mask(forPrefix: 0) == 0)
        check("mask /8", IPPrefix.mask(forPrefix: 8) == 0x000000FF)
        check("mask /16", IPPrefix.mask(forPrefix: 16) == 0x0000FFFF)
        check("mask /24", IPPrefix.mask(forPrefix: 24) == 0x00FFFFFF)
        check("mask /32", IPPrefix.mask(forPrefix: 32) == 0xFFFFFFFF)

        guard let tailscale = IPPrefix(cidr: "100.64.0.0/10"),
              let ip = IPPrefix.parseIP("100.118.141.29"),
              let outside = IPPrefix.parseIP("101.0.0.1"),
              let low = IPPrefix.parseIP("100.63.255.255") else {
            print("FAIL 前缀解析"); exit(1)
        }
        check("100.64/10 包含 100.118.141.29", tailscale.contains(ip))
        check("100.64/10 不含 101.0.0.1", !tailscale.contains(outside))
        check("100.64/10 不含 100.63.255.255", !tailscale.contains(low))
        check("非法 CIDR", IPPrefix(cidr: "10.0.0.0/33") == nil && IPPrefix(cidr: "abc") == nil)

        let a = MockEngine("A", routes: ["10.0.0.0/8"])
        let b = MockEngine("B", routes: ["10.1.0.0/16"])
        let c = MockEngine("C", routes: ["0.0.0.0/0"])
        let table = RouteTable(entries: [
            (IPPrefix(cidr: "10.0.0.0/8")!, .tunnel(a)),
            (IPPrefix(cidr: "10.1.0.0/16")!, .tunnel(b)),
            (IPPrefix(cidr: "0.0.0.0/0")!, .tunnel(c)),
        ])
        func match(_ s: String) -> String {
            guard let ip = IPPrefix.parseIP(s) else { return "?" }
            return table.match(ip)?.displayName ?? "nil"
        }
        check("最长前缀 10.1.2.3 -> B", match("10.1.2.3") == "B")
        check("10.2.3.4 -> A", match("10.2.3.4") == "A")
        check("192.168.1.1 -> C（/0）", match("192.168.1.1") == "C")

        let empty = RouteTable(entries: [])
        check("空表不命中", empty.match(IPPrefix.parseIP("1.2.3.4")!) == nil)

        let host = RouteTable(entries: [(IPPrefix(cidr: "10.9.9.9/32")!, .tunnel(a))])
        check("/32 命中", host.match(IPPrefix.parseIP("10.9.9.9")!)?.displayName == "A")
        check("/32 不误伤邻居", host.match(IPPrefix.parseIP("10.9.9.10")!) == nil)

        let stream = RouteTable(entries: [(IPPrefix(cidr: "0.0.0.0/0")!,
                                           .stream(a, policy: "node-1"))])
        let streamOut = stream.match(IPPrefix.parseIP("8.8.8.8")!)
        check("stream displayName", streamOut?.displayName == "node-1")
        check("stream policyName", streamOut?.policyName == "node-1")
        check("stream engine", streamOut?.engine === a)

        // destinationPort 必须按 IHL 计算
        var tcp = [UInt8](repeating: 0, count: 40)
        tcp[0] = 0x45
        tcp[9] = 6
        tcp[22] = 0x01; tcp[23] = 0xBB // 443
        check("TCP 目的端口", IPPrefix.destinationPort(of: Data(tcp)) == 443)

        var udp = [UInt8](repeating: 0, count: 28)
        udp[0] = 0x45
        udp[9] = 17
        udp[22] = 0x00; udp[23] = 0x35 // 53
        check("UDP 目的端口", IPPrefix.destinationPort(of: Data(udp)) == 53)

        var options = [UInt8](repeating: 0, count: 44)
        options[0] = 0x46 // IHL = 24
        options[9] = 6
        options[26] = 0x1F; options[27] = 0x90 // 8080 at IHL(24)+2
        check("带 IP 选项的目的端口", IPPrefix.destinationPort(of: Data(options)) == 8080)

        var packet = [UInt8](repeating: 0, count: 20)
        packet[0] = 0x45
        packet[16] = 100; packet[17] = 64; packet[18] = 1; packet[19] = 2
        let dst = IPPrefix.destination(of: Data(packet))
        check("destination 解析", dst != nil && IPPrefix.string(dst!) == "100.64.1.2")
        check("非 IPv4 返回 nil", IPPrefix.destination(of: Data([0x60])) == nil)

        // ── IPv6 前缀 / 路由表 ──
        guard let route6 = IPv6Prefix(cidr: "2001:db8:100::/112"),
              let default6 = IPv6Prefix(cidr: "::/0"),
              let inRoute = IPv6Prefix.parseIP("2001:db8:100::1"),
              let outRoute = IPv6Prefix.parseIP("2001:db8:200::1"),
              let v6Host = IPv6Prefix(cidr: "2606:4700:4700::2/128") else {
            print("FAIL IPv6 前缀解析"); exit(1)
        }
        check("IPv6 /112 含同段地址", route6.contains(inRoute))
        check("IPv6 /112 不含邻段地址", !route6.contains(outRoute))
        check("IPv6 ::/0 含任意地址", default6.contains(v6Host.address))
        check("IPv6 非法 CIDR", IPv6Prefix(cidr: "2001:db8::/129") == nil
            && IPv6Prefix(cidr: "abcd") == nil)
        check("IPv6 host 掩码", IPv6Prefix(cidr: "2001:db8::1/64")?.address
            == IPv6Prefix.parseIP("2001:db8::"))

        let table6 = RouteTable6(entries: [
            (route6, .tunnel(a)),
            (default6, .tunnel(c)),
        ])
        check("IPv6 最长前缀命中", table6.match(inRoute)?.displayName == "A")
        check("IPv6 兜底 ::/0", table6.match(outRoute)?.displayName == "C")
        let empty6 = RouteTable6(entries: [])
        check("IPv6 空表不命中", empty6.match(inRoute) == nil)

        // IPv6 头目的地址解析（字节 24..39）。
        var v6packet = [UInt8](repeating: 0, count: 40)
        v6packet[0] = 0x60
        v6packet[24] = 0x20; v6packet[25] = 0x01; v6packet[39] = 0x01
        check("IPv6 destination 解析",
              IPv6Prefix.destination(of: Data(v6packet)).map(IPv6Prefix.string)
              == "2001::1")
        check("非 IPv6 返回 nil", IPv6Prefix.destination(of: Data([0x45])) == nil)

        // ── IPv6 双向地址改写（含 TCP/UDP/ICMPv6 校验和）──
        // 向量由独立 Python 参考实现生成：只替换 16 字节地址并重算
        // 传输层校验和（IPv6 伪首部含地址）。
        func data(_ hex: String) -> Data {
            var out = Data()
            var index = hex.startIndex
            while index < hex.endIndex {
                let next = hex.index(index, offsetBy: 2)
                out.append(UInt8(hex[index..<next], radix: 16)!)
                index = next
            }
            return out
        }
        let srcRewrite: [(String, String, String)] = [
            ("UDP 源改写",
             "60000000000c11402606470047000000000000000000000220010db801000000000000000000000130390035000c04cc74657374",
             "60000000000c11402606470047000000000000000000000320010db801000000000000000000000130390035000c04cb74657374"),
            ("UDP + 扩展头源改写",
             "6000000000143c402606470047000000000000000000000220010db8010000000000000000000001110001040000000030390035000c04cc74657374",
             "6000000000143c402606470047000000000000000000000320010db8010000000000000000000001110001040000000030390035000c04cb74657374"),
            ("ICMPv6 源改写",
             "60000000000c3a402606470047000000000000000000000220010db80100000000000000000000018000186e0001000141424344",
             "60000000000c3a402606470047000000000000000000000320010db80100000000000000000000018000186d0001000141424344"),
        ]
        for (name, input, expected) in srcRewrite {
            let got = SourceRewriter.rewriteIPv6(data(input), source: "2606:4700:4700::3")
            check(name, got == data(expected))
        }
        let tcpIn = "60000000001906402606470047000000000000000000000220010db801000000000000000000000101bb15b300000001000000005018ffff71c4000068656c6c6f"
        let tcpOut = "6000000000190640260647004700000000000000000000022606470047000000000000000000000201bb15b300000001000000005018ffffec75000068656c6c6f"
        check("TCP 目的改写",
              SourceRewriter.rewriteIPv6(data(tcpIn),
                                         destination: "2606:4700:4700::2") == data(tcpOut))
        check("地址相同返回 nil",
              SourceRewriter.rewriteIPv6(data(tcpIn),
                                         source: "2606:4700:4700::2") == nil)

        // ── utun NEIPv6Settings（地址/前缀/路由）──
        let v6Engine = MockEngine("v6", routes: ["::/0", "2001:db8:100::/112"])
        v6Engine.addresses = ["2606:4700:4700::2/128", "172.16.0.2/32"]
        let v6Settings = makeIPv6Settings(engines: [v6Engine],
                                          extraExcludes: ["::1/128", "8.8.8.8/32"])
        check("NEIPv6Settings 由 IPv6 地址生成", v6Settings != nil)
        check("NEIPv6 地址只含 v6",
              v6Settings?.addresses == ["2606:4700:4700::2"])
        check("NEIPv6 前缀长度",
              v6Settings?.networkPrefixLengths == [NSNumber(value: 128)])
        let included = v6Settings?.includedRoutes ?? []
        let hasDefault = included.contains { (route: NEIPv6Route) -> Bool in
            route.destinationAddress == "::" && route.destinationNetworkPrefixLength.intValue == 0
        }
        let hasSpecific = included.contains { (route: NEIPv6Route) -> Bool in
            route.destinationAddress == "2001:db8:100::"
                && route.destinationNetworkPrefixLength.intValue == 112
        }
        check("NEIPv6 包含路由 ::/0", hasDefault)
        check("NEIPv6 包含路由 2001:db8:100::/112", hasSpecific)
        let excluded = v6Settings?.excludedRoutes ?? []
        check("NEIPv6 排除 ::1（非法路由）且只保留 v6 项",
              excluded.count == 0)
        let noV6 = makeIPv6Settings(engines: [a], extraExcludes: [])
        check("没有 IPv6 地址时不给 NEIPv6Settings", noV6 == nil)

        print("通过 \(passed) 项，失败 \(failed) 项")
        exit(failed == 0 ? 0 : 1)
    }
}
