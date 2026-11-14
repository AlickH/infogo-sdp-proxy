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

        print("通过 \(passed) 项，失败 \(failed) 项")
        exit(failed == 0 ? 0 : 1)
    }
}
