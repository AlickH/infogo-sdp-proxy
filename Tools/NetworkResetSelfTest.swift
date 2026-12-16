import Foundation

private func check(_ cond: Bool, _ msg: String) {
    if !cond {
        fputs("FAIL: \(msg)\n", stderr)
        exit(1)
    }
    print("PASS: \(msg)")
}

private final class MockStream: ProxyStream, @unchecked Sendable {
    var cancelled = false
    var onFailure: ((Error) -> Void)?
    func send(_ data: Data, completion: @escaping (Error?) -> Void) { completion(nil) }
    func receive(maximumLength: Int, completion: @escaping (Data?, Bool, Error?) -> Void) {}
    func finishSend() {}
    func cancel() { cancelled = true }
}

@main
struct NetworkResetSelfTest {
    static func main() {
        // 1. NetworkResetDebouncer (2s window)
        let debouncer = NetworkResetDebouncer(minInterval: 2.0)
        var fired = 0
        for dt in [0.0, 0.2, 0.5, 1.0, 1.9] {
            if debouncer.shouldTrigger(now: 1000.0 + dt) { fired += 1 }
        }
        check(fired == 1, "burst of 5 triggers within 2s coalesced to 1")
        check(debouncer.shouldTrigger(now: 1002.1), "trigger after 2s window allowed")

        // 2. NativeRelay: 网络复位调用链 StreamProxyEngine.resetForNetworkChange() -> cancelAllRelays()，
        //    同时取消代理与直连中继；cancelAllProxyRelays() 保留为只取消代理的兼容接口。
        let q = DispatchQueue(label: "test.net.reset.relay")
        var svD: [Int32] = [0, 0]
        var svP: [Int32] = [0, 0]
        check(socketpair(AF_UNIX, SOCK_STREAM, 0, &svD) == 0, "socketpair direct")
        check(socketpair(AF_UNIX, SOCK_STREAM, 0, &svP) == 0, "socketpair proxy")
        let sD = MockStream()
        let sP = MockStream()
        let rD = NativeRelay(fd: svD[0], stream: sD, queue: q, isProxy: false)
        let rP = NativeRelay(fd: svP[0], stream: sP, queue: q, isProxy: true, groupName: "G1", policyName: "N1")
        NativeRelay.retain(rD)
        NativeRelay.retain(rP)
        let n = NativeRelay.cancelAllProxyRelays()
        q.sync {}
        check(n == 1 && sP.cancelled && !sD.cancelled, "cancelAllProxyRelays compatibility: proxy relay only")
        rD.cancel()
        q.sync {}
        close(svD[1]); close(svP[1])

        var svD2: [Int32] = [0, 0]
        var svP2: [Int32] = [0, 0]
        check(socketpair(AF_UNIX, SOCK_STREAM, 0, &svD2) == 0, "socketpair direct 2")
        check(socketpair(AF_UNIX, SOCK_STREAM, 0, &svP2) == 0, "socketpair proxy 2")
        let sD2 = MockStream()
        let sP2 = MockStream()
        let rD2 = NativeRelay(fd: svD2[0], stream: sD2, queue: q, isProxy: false)
        let rP2 = NativeRelay(fd: svP2[0], stream: sP2, queue: q, isProxy: true, groupName: "G2", policyName: "N2")
        NativeRelay.retain(rD2)
        NativeRelay.retain(rP2)
        let resetCount = NativeRelay.cancelAllRelays()
        q.sync {}
        check(resetCount == 2 && sD2.cancelled && sP2.cancelled,
              "cancelAllRelays (network reset) cancelled both proxy and direct relays")
        close(svD2[1]); close(svP2[1])

        // 3. ProxyStreamRelay: 兼容接口只取消代理；网络复位调用链
        //    StreamProxyEngine.resetForNetworkChange() -> cancelAllRelays() 取消代理与直连。
        let pDirectA = MockStream()
        let pDirectB = MockStream()
        let pProxyA = MockStream()
        let pProxyB = MockStream()
        let prD = ProxyStreamRelay(pDirectA, pDirectB, isProxy: false, queue: q)
        let prP = ProxyStreamRelay(pProxyA, pProxyB, isProxy: true, groupName: "G2", policyName: "N2", queue: q)
        prD.start {}
        prP.start {}
        q.sync {}
        let pn = ProxyStreamRelay.cancelAllProxyRelays()
        q.sync {}
        check(pn == 1 && pProxyA.cancelled && !pDirectA.cancelled,
              "ProxyStreamRelay.cancelAllProxyRelays compatibility: proxy relay only")
        let evictOK = ProxyStreamRelay.evictMostIdle(minIdleSeconds: 0)
        q.sync {}
        check(evictOK && pDirectA.cancelled, "ProxyStreamRelay.evictMostIdle evicted active relay")

        let pDirectC = MockStream()
        let pDirectD = MockStream()
        let pProxyC = MockStream()
        let pProxyD = MockStream()
        let prD2 = ProxyStreamRelay(pDirectC, pDirectD, isProxy: false, queue: q)
        let prP2 = ProxyStreamRelay(pProxyC, pProxyD, isProxy: true, groupName: "G3", policyName: "N3", queue: q)
        prD2.start {}
        prP2.start {}
        q.sync {}
        let pAll = ProxyStreamRelay.cancelAllRelays()
        q.sync {}
        check(pAll == 2 && pDirectC.cancelled && pDirectD.cancelled
              && pProxyC.cancelled && pProxyD.cancelled,
              "ProxyStreamRelay.cancelAllRelays (network reset) cancelled both proxy and direct relays")

        // 4. ET5: TunnelEngine existential dispatch for resetForNetworkChange()
        final class MockL3Engine: TunnelEngine {
            let name = "mock-l3"
            let routes: [String] = []
            let addresses: [String] = []
            let dnsServers: [String] = []
            let dnsMatchDomain = ""
            let mtu = 1400
            var resetCalls = 0
            func prepare(config: [String: Any]) {}
            func start(config: [String: Any], completion: @escaping (Error?) -> Void) { completion(nil) }
            func stop() {}
            func deliver(_ packet: Data, domain: String?, policy: String?) {}
            func onOutbound(_ handler: @escaping (Data) -> Void) {}
            func handleMessage(_ message: Data, completion: @escaping (Data?) -> Void) { completion(nil) }
            func resetForNetworkChange() { resetCalls += 1 }
        }
        let customL3 = MockL3Engine()
        let engines: [TunnelEngine] = [customL3]
        for engine in engines {
            engine.resetForNetworkChange()
        }
        check(customL3.resetCalls == 1, "TunnelEngine existential dispatches resetForNetworkChange to concrete L3 engine")

        print("ALL NETWORK RESET TESTS PASSED")
    }
}
