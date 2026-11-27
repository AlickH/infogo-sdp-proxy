import Foundation

/// W7 自检：验证 UDP 分级空闲超时配置、端口映射、ne-config 覆盖与回收判定。
@main
struct UDPTimeoutSelfTest {
    private static var passed = 0
    private static var failed = 0

    private static func check(_ name: String, _ ok: Bool) {
        if ok { passed += 1; print("  PASS  \(name)") }
        else { failed += 1; print("  FAIL  \(name)") }
    }

    final class DummyTransport: UDPFlowTransport, @unchecked Sendable {
        func send(_ payload: Data, host: String, port: UInt16) -> Error? { nil }
        func receive() -> (payload: Data, address: String)? { nil }
        func close() {}
    }

    static func makeFlow(port: UInt16, cfg: UDPTimeoutConfig) -> UDPFlow {
        UDPFlow(
            key: "k-\(port)", transport: DummyTransport(), targetHost: "1.1.1.1",
            targetPort: port, targetIP: [1, 1, 1, 1],
            clientIP: [10, 0, 0, 2], clientPort: 10000 + port,
            idleTimeout: cfg.timeout(forPort: port), outbound: { _ in }
        )!
    }

    static func main() {
        setvbuf(stdout, nil, _IONBF, 0)
        print("=== W7 UDP 分级空闲超时自检 ===")

        let def = UDPTimeoutConfig()
        check("53/853/5353 默认 10s", def.timeout(forPort: 53) == 10 && def.timeout(forPort: 853) == 10 && def.timeout(forPort: 5353) == 10)
        check("123(NTP) 默认 10s", def.timeout(forPort: 123) == 10)
        check("443(QUIC) 默认 120s", def.timeout(forPort: 443) == 120)
        check("普通端口 8080 默认 60s", def.timeout(forPort: 8080) == 60)

        let custom = UDPTimeoutConfig.parse([
            "dns": 15,
            "quic": "180",
            "default": 45,
            "3478": 90,
            "bad": -5,
        ])
        check("ne-config 覆盖 dns/quic/default/指定端口",
              custom.timeout(forPort: 53) == 15
              && custom.timeout(forPort: 443) == 180
              && custom.timeout(forPort: 8080) == 45
              && custom.timeout(forPort: 3478) == 90)

        let dnsFlow = makeFlow(port: 53, cfg: def)
        let quicFlow = makeFlow(port: 443, cfg: def)
        let genFlow = makeFlow(port: 9000, cfg: def)

        let t15 = dnsFlow.lastActivity.addingTimeInterval(15)
        check("15s 时 DNS 流过期、普通流与 QUIC 流存活",
              t15.timeIntervalSince(dnsFlow.lastActivity) > dnsFlow.idleTimeout
              && t15.timeIntervalSince(genFlow.lastActivity) <= genFlow.idleTimeout
              && t15.timeIntervalSince(quicFlow.lastActivity) <= quicFlow.idleTimeout)

        let t70 = genFlow.lastActivity.addingTimeInterval(70)
        check("70s 时普通流过期、QUIC 流仍存活",
              t70.timeIntervalSince(genFlow.lastActivity) > genFlow.idleTimeout
              && t70.timeIntervalSince(quicFlow.lastActivity) <= quicFlow.idleTimeout)

        let t130 = quicFlow.lastActivity.addingTimeInterval(130)
        check("130s 时 QUIC 流过期",
              t130.timeIntervalSince(quicFlow.lastActivity) > quicFlow.idleTimeout)

        // 多目的地 EI 流：取最大值
        let eiFlow = makeFlow(port: 53, cfg: def)
        eiFlow.updateIdleTimeout(def.timeout(forPort: 443))
        check("EI 多目的地升级为最大超时 120s", eiFlow.idleTimeout == 120)
        eiFlow.updateIdleTimeout(def.timeout(forPort: 123))
        check("EI 不因短端口降级", eiFlow.idleTimeout == 120)

        print("通过 \(passed) 项，失败 \(failed) 项")
        exit(failed == 0 ? 0 : 1)
    }
}
