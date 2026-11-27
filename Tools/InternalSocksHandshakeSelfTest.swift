import Foundation

private func check(_ cond: Bool, _ msg: String) {
    if !cond {
        fputs("FAIL: \(msg)\n", stderr)
        exit(1)
    }
    print("PASS: \(msg)")
}

private func sendAll(_ fd: Int32, _ bytes: [UInt8]) {
    var sent = 0
    while sent < bytes.count {
        let n = bytes.withUnsafeBytes { raw in
            send(fd, raw.baseAddress!.advanced(by: sent), bytes.count - sent, 0)
        }
        if n <= 0 { break }
        sent += n
    }
}

private func recvExact(_ fd: Int32, _ count: Int) -> [UInt8]? {
    var out = [UInt8]()
    out.reserveCapacity(count)
    var buf = [UInt8](repeating: 0, count: count)
    while out.count < count {
        let n = recv(fd, &buf, count - out.count, 0)
        if n <= 0 { return nil }
        out.append(contentsOf: buf[0..<n])
    }
    return out
}

private func runHandshake(user: String = "u", pass: String = "p", timeout: TimeInterval = 5,
                          clientBlock: @escaping @Sendable (Int32) -> Void) -> Result<(host: String, port: UInt16), Error> {
    var sv: [Int32] = [0, 0]
    guard socketpair(AF_UNIX, SOCK_STREAM, 0, &sv) == 0 else {
        fatalError("socketpair failed")
    }
    let serverFD = sv[0]
    let clientFD = sv[1]
    let sem = DispatchSemaphore(value: 0)
    nonisolated(unsafe) var outcome: Result<(host: String, port: UInt16), Error>!

    let hs = InternalSocksHandshake(fd: serverFD, socksUser: user, socksPass: pass, timeout: timeout) { res in
        outcome = res
        if case .success = res {
            close(serverFD)
        }
        sem.signal()
    }
    hs.start()

    DispatchQueue.global().async {
        clientBlock(clientFD)
        close(clientFD)
    }

    _ = sem.wait(timeout: .now() + 5)
    return outcome
}

@main
struct InternalSocksHandshakeSelfTest {
    static func main() {
        // 1. Standard IPv4 handshake
        let r1 = runHandshake { fd in
            sendAll(fd, [0x05, 0x01, 0x02])
            let g = recvExact(fd, 2)
            assert(g == [0x05, 0x02])
            sendAll(fd, [0x01, 0x01, UInt8(ascii: "u"), 0x01, UInt8(ascii: "p")])
            let a = recvExact(fd, 2)
            assert(a == [0x01, 0x00])
            sendAll(fd, [0x05, 0x01, 0x00, 0x01, 1, 2, 3, 4, 0x01, 0xBB])
        }
        if case .success(let target) = r1 {
            check(target.host == "1.2.3.4" && target.port == 443, "IPv4 handshake parsed 1.2.3.4:443")
        } else {
            check(false, "IPv4 handshake failed")
        }

        // 2. Pipelined domain handshake in a single write
        let r2 = runHandshake { fd in
            let domain = Array("example.com".utf8)
            var pkt: [UInt8] = [0x05, 0x01, 0x02]
            pkt += [0x01, 0x01, UInt8(ascii: "u"), 0x01, UInt8(ascii: "p")]
            pkt += [0x05, 0x01, 0x00, 0x03, UInt8(domain.count)] + domain + [0x1F, 0x90]
            sendAll(fd, pkt)
            let resp = recvExact(fd, 4)
            assert(resp == [0x05, 0x02, 0x01, 0x00])
        }
        if case .success(let target) = r2 {
            check(target.host == "example.com" && target.port == 8080, "pipelined domain handshake parsed example.com:8080")
        } else {
            check(false, "pipelined domain handshake failed")
        }

        // 3. 1-byte trickle IPv6 handshake
        let r3 = runHandshake { fd in
            var ip6 = [UInt8](repeating: 0, count: 16)
            ip6[0] = 0x20; ip6[1] = 0x01; ip6[15] = 0x01 // 2001::1
            let pkt: [UInt8] = [0x05, 0x01, 0x02,
                                0x01, 0x01, UInt8(ascii: "u"), 0x01, UInt8(ascii: "p"),
                                0x05, 0x01, 0x00, 0x04] + ip6 + [0x00, 0x50]
            for b in pkt {
                sendAll(fd, [b])
                usleep(500)
            }
            _ = recvExact(fd, 4)
        }
        if case .success(let target) = r3 {
            check(target.host == "2001::1" && target.port == 80, "1-byte trickle IPv6 handshake parsed 2001::1:80")
        } else {
            check(false, "trickle IPv6 handshake failed")
        }

        // 4. Wrong credentials rejected
        let r4 = runHandshake { fd in
            sendAll(fd, [0x05, 0x01, 0x02, 0x01, 0x01, UInt8(ascii: "x"), 0x01, UInt8(ascii: "p")])
            let resp = recvExact(fd, 4)
            assert(resp == [0x05, 0x02, 0x01, 0x01])
        }
        if case .failure = r4 {
            check(true, "wrong credentials rejected")
        } else {
            check(false, "wrong credentials should fail")
        }

        // 5. Short timeout closes stalled client
        let r5 = runHandshake(timeout: 0.15) { fd in
            sendAll(fd, [0x05, 0x01]) // incomplete greeting
            usleep(350_000)
        }
        if case .failure = r5 {
            check(true, "stalled client timed out")
        } else {
            check(false, "stalled client should time out")
        }

        // 6. 200 concurrent handshakes (event-driven, without blocking 200 GCD threads)
        let group = DispatchGroup()
        let lock = NSLock()
        var okCount = 0
        for i in 0..<200 {
            group.enter()
            var sv: [Int32] = [0, 0]
            guard socketpair(AF_UNIX, SOCK_STREAM, 0, &sv) == 0 else {
                fatalError("socketpair failed")
            }
            let serverFD = sv[0]
            let clientFD = sv[1]
            let expectedHost = "host\(i).test"
            let hs = InternalSocksHandshake(fd: serverFD, socksUser: "u", socksPass: "p", timeout: 5) { res in
                if case .success(let t) = res {
                    close(serverFD)
                    if t.host == expectedHost && t.port == 443 {
                        lock.lock(); okCount += 1; lock.unlock()
                    }
                }
                group.leave()
            }
            hs.start()

            let domain = Array(expectedHost.utf8)
            let pkt: [UInt8] = [0x05, 0x01, 0x02,
                                0x01, 0x01, UInt8(ascii: "u"), 0x01, UInt8(ascii: "p"),
                                0x05, 0x01, 0x00, 0x03, UInt8(domain.count)] + domain + [0x01, 0xBB]
            DispatchQueue.global().async {
                sendAll(clientFD, pkt)
                _ = recvExact(clientFD, 4)
                close(clientFD)
            }
        }
        group.wait()
        check(okCount == 200, "200 concurrent handshakes succeeded (\(okCount)/200)")

        print("ALL INTERNAL SOCKS HANDSHAKE TESTS PASSED")
    }
}
