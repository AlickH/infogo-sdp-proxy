import Foundation

/// Mock ProxyStream for testing NativeRelay eviction and cancellation.
private final class MockProxyStream: ProxyStream, @unchecked Sendable {
    let lock = NSLock()
    var cancelled = false
    var onFailure: ((Error) -> Void)?

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        completion(nil)
    }

    func receive(maximumLength: Int, completion: @escaping (Data?, Bool, Error?) -> Void) {
        // Keep pending until cancelled
    }

    func finishSend() {}

    func cancel() {
        lock.lock()
        cancelled = true
        lock.unlock()
    }
}

private func check(_ cond: Bool, _ msg: String) {
    if !cond {
        fputs("FAIL: \(msg)\n", stderr)
        exit(1)
    }
    print("PASS: \(msg)")
}

@main
struct TCPEvictionSelfTest {
    static func main() {
        let q = DispatchQueue(label: "test.tcp.eviction")

        // 1. Direct vs Proxy relays & idle eviction
        var svDirect: [Int32] = [0, 0]
        var svProxy1: [Int32] = [0, 0]
        var svProxy2: [Int32] = [0, 0]
        check(socketpair(AF_UNIX, SOCK_STREAM, 0, &svDirect) == 0, "socketpair direct")
        check(socketpair(AF_UNIX, SOCK_STREAM, 0, &svProxy1) == 0, "socketpair proxy1")
        check(socketpair(AF_UNIX, SOCK_STREAM, 0, &svProxy2) == 0, "socketpair proxy2")

        let sDirect = MockProxyStream()
        let sProxy1 = MockProxyStream()
        let sProxy2 = MockProxyStream()

        // Make rProxy1 the oldest relay (inserted first)
        let rProxy1 = NativeRelay(fd: svProxy1[0], stream: sProxy1, queue: q,
                                  isProxy: true, groupName: "G1", policyName: "N1")
        usleep(20_000)
        let rDirect = NativeRelay(fd: svDirect[0], stream: sDirect, queue: q,
                                  isProxy: false)
        usleep(20_000)
        let rProxy2 = NativeRelay(fd: svProxy2[0], stream: sProxy2, queue: q,
                                  isProxy: true, groupName: "G2", policyName: "N2")

        NativeRelay.retain(rProxy1)
        NativeRelay.retain(rDirect)
        NativeRelay.retain(rProxy2)

        // Fresh relays should NOT be evicted when minIdleSeconds = 10
        check(!NativeRelay.evictMostIdle(minIdleSeconds: 10), "fresh relays not evicted at minIdle=10s")
        q.sync {}
        check(!sProxy1.cancelled && !sProxy2.cancelled && !sDirect.cancelled, "no stream cancelled yet")

        // Evict most idle with minIdleSeconds = 0 -> should pick rProxy1 (oldest)
        check(NativeRelay.evictMostIdle(minIdleSeconds: 0), "evictMostIdle(0) evicted oldest relay")
        q.sync {}
        check(sProxy1.cancelled, "oldest relay rProxy1 cancelled")
        check(!sProxy2.cancelled, "newer proxy relay rProxy2 still alive")
        check(!sDirect.cancelled, "direct relay rDirect still alive")

        // Group cancellation: G2
        let cancelledG2 = NativeRelay.cancelRelays(inGroups: ["G2"])
        q.sync {}
        check(cancelledG2 == 1 && sProxy2.cancelled, "cancelRelays(inGroups: [G2]) cancelled rProxy2")
        check(!sDirect.cancelled, "direct relay unaffected by group cancel")

        // Clean up rDirect
        rDirect.cancel()
        q.sync {}
        check(sDirect.cancelled, "direct relay cancelled explicitly")
        close(svDirect[1])
        close(svProxy1[1])
        close(svProxy2[1])

        // 2. cancelAllProxyRelays cancels proxy only, leaves direct untouched
        var svA: [Int32] = [0, 0]
        var svB: [Int32] = [0, 0]
        _ = socketpair(AF_UNIX, SOCK_STREAM, 0, &svA)
        _ = socketpair(AF_UNIX, SOCK_STREAM, 0, &svB)
        let sA = MockProxyStream()
        let sB = MockProxyStream()
        let rA = NativeRelay(fd: svA[0], stream: sA, queue: q, isProxy: false)
        let rB = NativeRelay(fd: svB[0], stream: sB, queue: q, isProxy: true, groupName: "G3", policyName: "N3")
        NativeRelay.retain(rA)
        NativeRelay.retain(rB)
        let cancelledAll = NativeRelay.cancelAllProxyRelays()
        q.sync {}
        check(cancelledAll >= 1 && sB.cancelled && !sA.cancelled, "cancelAllProxyRelays cancels proxy only")
        rA.cancel()
        q.sync {}
        close(svA[1])
        close(svB[1])

        print("ALL TCP EVICTION TESTS PASSED")
    }
}
