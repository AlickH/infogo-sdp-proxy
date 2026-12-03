import Foundation
import NetworkExtension

/// ZeroTier 引擎自检：不需要真实网络/签名扩展。
/// 用 mock transport 验证路由、managed IPv4、MTU、DNS、动态 route 变更、
/// start 透传、deliver/stop。Go 桥的数据面由真实的 controller 测试覆盖。
@main
struct ZeroTierSelfTest {
    private static var passed = 0
    private static var failed = 0

    private static func check(_ name: String, _ ok: Bool) {
        if ok { passed += 1; print("  PASS  \(name)") }
        else { failed += 1; print("  FAIL  \(name)") }
    }

    final class Mock: ZeroTierTransport {
        var status: String
        var newStatusOnStart: String?
        var configuration: [String: Any]?
        var packets: [Data] = []
        var stopped = false

        init(status: String = #"{"running":false}"#) { self.status = status }

        func start(configuration: [String: Any],
                   packetHandler: @escaping (Data) -> Void,
                   completion: @escaping (Error?) -> Void) {
            self.configuration = configuration
            if let newStatus = newStatusOnStart { status = newStatus }
            completion(nil)
        }
        func deliverInboundPacket(_ packet: Data) -> Error? {
            packets.append(packet)
            return nil
        }
        func statusJSON() -> Data? { status.data(using: .utf8) }
        func stop() { stopped = true }
    }

    static func main() {
        setvbuf(stdout, nil, _IONBF, 0)
        print("=== ZeroTier 引擎自检 ===")

        // 1) 状态里的 managed IP / routes / MTU / DNS
        print("[1] prepare")
        let status = """
        {"running":true,"online":true,"assigned":["10.147.17.121/24"],
         "routes":["10.147.17.0/24 via 10.147.17.1"],
         "mtu":2800,"dns":["10.147.17.53"],"dnsDomain":"zt.example"}
        """
        let mock = Mock(status: status)
        let engine = ZeroTierEngine(name: "zt", transport: mock)
        engine.prepare(config: ["routes": ["10.147.17.0/24"]])

        check("IPv4 routes（去重）", engine.routes == ["10.147.17.0/24", "10.147.17.121/24"])
        check("managed IPv4", engine.managedIPv4 == "10.147.17.121")
        check("tunnelSourceAddress", engine.tunnelSourceAddress == "10.147.17.121")
        check("MTU 钳到 1280", engine.mtu == 1280)
        check("status DNS", engine.dnsServers == ["10.147.17.53"])
        check("status DNS 域名", engine.dnsMatchDomain == "zt.example")
        check("online -> health", engine.health() == true)

        // 2) start 透传 + 动态 routes 触发 networkChange
        print("[2] start / 动态路由")
        let mock2 = Mock()
        mock2.newStatusOnStart = """
        {"running":true,"online":true,"assigned":["10.200.0.5/24"],
         "routes":["10.200.0.0/24"],"mtu":2800}
        """
        let engine2 = ZeroTierEngine(name: "zt2", transport: mock2)
        var changes = 0
        engine2.setNetworkChangeHandler { changes += 1 }
        engine2.prepare(config: [:])
        check("启动前没有路由", engine2.routes.isEmpty)

        var startError: Error?
        engine2.start(config: [
            "network": "2ae5666725a1b2c3",
            "stateDir": "/tmp/zt-engine-selftest",
            "identitySecret": "secret",
            "primaryPort": 12000,
            "tcpFallback": true,
        ]) { startError = $0 }
        // completion 由 mock 同步调用；ZeroTierEngine 的 start 是同步流程
        check("start 成功", startError == nil)
        check("network 透传", mock2.configuration?["network"] as? String == "2ae5666725a1b2c3")
        check("stateDir 透传", mock2.configuration?["stateDir"] as? String == "/tmp/zt-engine-selftest")
        check("identitySecret 透传", mock2.configuration?["identitySecret"] as? String == "secret")
        check("primaryPort 透传", mock2.configuration?["primaryPort"] as? Int == 12000)
        check("tcpFallback 透传", mock2.configuration?["tcpFallback"] as? Bool == true)
        check("启动后拿到 managed 地址", engine2.managedIPv4 == "10.200.0.5")
        check("启动后路由更新", engine2.routes == ["10.200.0.0/24", "10.200.0.5/24"])
        check("路由变化触发 networkChange", changes == 1)

        // 3) 投递 / stop / IPv6-only
        print("[3] 投递 / stop / ad-hoc")
        let packet = Data([0x45, 0, 0, 20])
        engine2.deliver(packet, domain: nil, policy: nil)
        check("deliver 转给 transport", mock2.packets == [packet])
        engine2.stop()
        check("stop 转给 transport", mock2.stopped)

        let mock3 = Mock(status: #"{"running":true,"assigned":["fcaf:16:1::1/40"],"routes":[]}"#)
        let engine3 = ZeroTierEngine(name: "zt3", transport: mock3)
        engine3.prepare(config: [:])
        check("IPv6-only 不产生 IPv4 路由", engine3.routes.isEmpty)
        check("IPv6-only 没有 managed IPv4", engine3.managedIPv4 == nil)

        // 4) 配置 DNS 覆盖 status
        print("[4] 配置优先")
        let mock4 = Mock(status: #"{"running":true,"assigned":["10.1.0.2/24"],"dns":["10.1.0.53"]}"#)
        let engine4 = ZeroTierEngine(name: "zt4", transport: mock4)
        engine4.prepare(config: ["dns": ["10.9.9.9"], "dnsDomain": "example.test"])
        check("配置 DNS 覆盖 status", engine4.dnsServers == ["10.9.9.9"])
        check("配置 DNS 域名", engine4.dnsMatchDomain == "example.test")

        // 5) orbit 解析与透传（mihomo ZeroTierOrbitOption 语义）
        print("[5] orbit")
        let dictOrbit: [[String: String]] = [["world": "c00000000000abcd", "seed": "deadbeef01"]]
        do {
            let parsed = try ZeroTierEngine.parseOrbit(dictOrbit)
            check("world/seed 数组解析", parsed == dictOrbit)
        } catch {
            check("world/seed 数组解析（\(error)）", false)
        }
        do {
            let parsed = try ZeroTierEngine.parseOrbit(["c00000000000ABCD:DEADBEEF01"])
            check("world:seed 紧凑写法（统一小写）",
                  parsed == [["world": "c00000000000abcd", "seed": "deadbeef01"]])
        } catch {
            check("world:seed 紧凑写法（\(error)）", false)
        }
        do {
            let parsed = try ZeroTierEngine.parseOrbit("c00000000000abcd:deadbeef01, d00000000000beef:deadbeef02")
            check("逗号分隔字符串写法", parsed.count == 2 && parsed[1]["world"] == "d00000000000beef")
        } catch {
            check("逗号分隔字符串写法（\(error)）", false)
        }
        check("空 orbit 合法", (try? ZeroTierEngine.parseOrbit(nil))?.isEmpty == true)
        func rejects(_ raw: Any?, _ name: String) {
            var rejected = false
            do { _ = try ZeroTierEngine.parseOrbit(raw) } catch { rejected = true }
            check("非法 orbit 明确拒绝：\(name)", rejected)
        }
        rejects([["world": "short", "seed": "deadbeef01"]], "world 长度/非十六进制")
        rejects([["world": "0000000000000000", "seed": "deadbeef01"]], "world 全零")
        rejects([["world": "c00000000000abcd", "seed": "xyz"]], "seed 非十六进制")
        rejects([["world": "c00000000000abcd"]], "缺 seed")
        rejects([["world": "c00000000000abcd", "seed": "deadbeef01"],
                 ["world": "c00000000000abcd", "seed": "deadbeef02"]], "world 重复")
        rejects(["world-seed-no-colon"], "紧凑写法缺冒号")

        let orbitMock = Mock()
        orbitMock.newStatusOnStart = #"{"running":true,"online":true,"assigned":["10.9.0.2/24"],"routes":[]}"#
        let orbitEngine = ZeroTierEngine(name: "zt-orbit", transport: orbitMock)
        var orbitError: Error?
        orbitEngine.start(config: [
            "network": "2ae5666725a1b2c3",
            "stateDir": "/tmp/zt-orbit-selftest",
            "orbit": dictOrbit,
        ]) { orbitError = $0 }
        check("orbit 透传给 Go 桥", orbitError == nil
            && (orbitMock.configuration?["orbit"] as? [[String: String]]) == dictOrbit)
        check("引擎记录 orbit", orbitEngine.orbits == dictOrbit)

        let badMock = Mock()
        let badEngine = ZeroTierEngine(name: "zt-bad-orbit", transport: badMock)
        var badError: Error?
        badEngine.start(config: [
            "network": "2ae5666725a1b2c3",
            "orbit": [["world": "nope", "seed": "deadbeef01"]],
        ]) { badError = $0 }
        check("非法 orbit 让 start 明确失败", badError != nil && badMock.configuration == nil)

        print("[6] allowManaged / allowGlobal / allowDefault / allowDNS")
        let policyStatus = """
        {"running":true,"online":true,"assigned":["10.147.17.121/24"],
         "routes":["10.147.17.0/24","8.8.8.0/24","0.0.0.0/0 via 10.147.17.1"],
         "dns":["10.147.17.53"],"dnsDomain":"zt.example"}
        """
        let pEngine = ZeroTierEngine(name: "zt-policy", transport: Mock(status: policyStatus))
        pEngine.prepare(config: ["routes": ["10.200.0.0/16"], "allowManaged": false, "allowDNS": false])
        check("allowManaged=false 忽略托管 IP 与托管路由", pEngine.managedIPv4 == nil && pEngine.routes == ["10.200.0.0/16"])
        check("allowDNS=false 忽略控制器 DNS", pEngine.dnsServers.isEmpty && pEngine.dnsMatchDomain.isEmpty)

        pEngine.prepare(config: ["allowManaged": true, "allowGlobal": false, "allowDefault": false, "allowDNS": true])
        check("默认禁止公网与默认路由", pEngine.routes == ["10.147.17.0/24", "10.147.17.121/24"])
        check("allowDNS=true 接受控制器 DNS", pEngine.dnsServers == ["10.147.17.53"] && pEngine.dnsMatchDomain == "zt.example")

        pEngine.prepare(config: ["allowManaged": true, "allowGlobal": true, "allowDefault": true])
        check("allowGlobal+allowDefault 放行公网与 0.0.0.0/0",
              pEngine.routes == ["0.0.0.0/0", "10.147.17.0/24", "10.147.17.121/24", "8.8.8.0/24"])

        print("通过 \(passed) 项，失败 \(failed) 项")
        exit(failed == 0 ? 0 : 1)
    }
}
