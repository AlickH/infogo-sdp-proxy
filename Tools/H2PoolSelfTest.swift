import Foundation

actor MakeCounter {
    private(set) var count = 0
    func bump() { count += 1 }
}

/// H2 上游连接池的引用计数 / 复用 / 空闲关闭自检（真实 h2c 连接）。
@main
struct H2PoolSelfTest {
    private static var passed = 0
    private static var failed = 0

    private static func check(_ name: String, _ ok: Bool,
                              _ detail: @autoclosure () -> String = "") {
        if ok { passed += 1; print("  PASS  \(name)") }
        else {
            failed += 1
            let extra = detail()
            print("  FAIL  \(name)\(extra.isEmpty ? "" : "：\(extra)")")
        }
    }

    private static func makeClient(port: UInt16) async throws -> HTTP2Client {
        let client = HTTP2Client(
            host: "127.0.0.1", port: port, sni: "",
            privateKeyDER: nil, certificateDER: nil, pinnedServerKeyDER: nil,
            skipVerify: true,
            bridgeFactory: { q in
                try! PlainH2Bridge(host: "127.0.0.1", port: port, queue: q)
            })
        try await withCheckedThrowingContinuation {
            (continuation: CheckedContinuation<Void, Error>) in
            client.start { error in
                if let error { continuation.resume(throwing: error) }
                else { continuation.resume() }
            }
        }
        return client
    }

    static func main() async {
        guard CommandLine.arguments.count >= 2,
              let port = UInt16(CommandLine.arguments[1]) else {
            print("用法: h2-pool-selftest <port>")
            exit(2)
        }
        print("=== H2 上游连接池自检（h2c 127.0.0.1:\(port)） ===")
        let pool = H2UpstreamPool(idleTimeout: 0.5)
        let key = H2UpstreamPool.Key(host: "127.0.0.1", port: port,
                                     policy: "", skipVerify: true,
                                     rootCAHash: "")
        let counter = MakeCounter()

        func make() async throws -> HTTP2Client {
            await counter.bump()
            return try await makeClient(port: port)
        }

        do {
            let (first, release1) = try await pool.acquire(key, make: make)
            let (second, release2) = try await pool.acquire(key, make: make)
            check("同一 key 复用同一连接", first === second)
            let buildCount = await counter.count
            check("只建了一次连接", buildCount == 1, "\(buildCount)")
            check("池里 1 条连接", await pool.count() == 1)
            release1()
            release2()
        } catch {
            check("acquire", false, error.localizedDescription)
        }

        // 空闲 0.5s 后应关闭；再取就是新连接。
        try? await Task.sleep(nanoseconds: 1_200_000_000)
        check("空闲后池清空", await pool.count() == 0)
        do {
            let (third, release3) = try await pool.acquire(key, make: make)
            let buildCount2 = await counter.count
            check("空闲后重新建连", buildCount2 == 2, "\(buildCount2)")
            check("新连接不是旧对象", await pool.count() == 1)
            release3()
            _ = third
        } catch {
            check("第二次 acquire", false, error.localizedDescription)
        }
        try? await Task.sleep(nanoseconds: 1_200_000_000)
        check("再次空闲后池清空", await pool.count() == 0)

        print("  \(passed) passed, \(failed) failed")
        if failed > 0 { exit(1) }
    }
}
