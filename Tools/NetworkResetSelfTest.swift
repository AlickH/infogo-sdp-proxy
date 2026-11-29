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

        // 2. NativeRelay.cancelAllProxyRelays cancels proxy relays, preserves direct relays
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
        check(n == 1 && sP.cancelled && !sD.cancelled, "cancelAllProxyRelays cancelled proxy relay only")
        rD.cancel()
        q.sync {}
        close(svD[1]); close(svP[1])

        // 3. ProxyStreamRelay.cancelAllProxyRelays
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
        check(pn == 1 && pProxyA.cancelled && !pDirectA.cancelled, "ProxyStreamRelay.cancelAllProxyRelays cancelled proxy relay only")
        let evictOK = ProxyStreamRelay.evictMostIdle(minIdleSeconds: 0)
        q.sync {}
        check(evictOK && pDirectA.cancelled, "ProxyStreamRelay.evictMostIdle evicted active relay")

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
