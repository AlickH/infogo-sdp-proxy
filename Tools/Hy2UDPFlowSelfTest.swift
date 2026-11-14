import Foundation

/// 纯 Swift 的 HY2 UDP flow 自检：mock transport，验证
/// 发送/接收循环、响应 IPv4/UDP 包构造、校验和、close 回调。
@main
struct Hy2UDPFlowSelfTest {
    private static var passed = 0
    private static var failed = 0

    private static func check(_ name: String, _ ok: Bool) {
        if ok { passed += 1; print("  PASS  \(name)") }
        else { failed += 1; print("  FAIL  \(name)") }
    }

    final class MockTransport: Hy2UDPTransport, @unchecked Sendable {
        private let lock = NSLock()
        private let sem = DispatchSemaphore(value: 0)
        private var replies: [(Data, String)] = []
        private var closed = false
        private(set) var sent: [(Data, String, UInt16)] = []

        func send(_ payload: Data, host: String, port: UInt16) -> Error? {
            lock.lock(); sent.append((payload, host, port)); lock.unlock()
            return nil
        }
        func receive() -> (payload: Data, address: String)? {
            sem.wait()
            lock.lock(); defer { lock.unlock() }
            if replies.isEmpty { return nil }
            let r = replies.removeFirst()
            return (r.0, r.1)
        }
        func close() {
            lock.lock(); closed = true; lock.unlock()
            sem.signal()
        }
        func reply(_ payload: Data, address: String) {
            lock.lock(); replies.append((payload, address)); lock.unlock()
            sem.signal()
        }
    }

    final class Box: @unchecked Sendable {
        private let lock = NSLock()
        private var value: [Data] = []
        private var closeCount = 0
        func append(_ d: Data) { lock.lock(); value.append(d); lock.unlock() }
        func first() -> Data? { lock.lock(); defer { lock.unlock() }; return value.first }
        func count() -> Int { lock.lock(); defer { lock.unlock() }; return value.count }
        func didClose() { lock.lock(); closeCount += 1; lock.unlock() }
        func closes() -> Int { lock.lock(); defer { lock.unlock() }; return closeCount }
    }

    static func main() {
        setvbuf(stdout, nil, _IONBF, 0)
        print("=== HY2 UDP Flow 自检 ===")

        let mock = MockTransport()
        let box = Box()
        let received = DispatchSemaphore(value: 0)
        guard let flow = Hy2UDPFlow(
            key: "test", transport: mock, targetHost: "example.com",
            targetPort: 53, targetIP: [93, 184, 216, 34],
            clientIP: [10, 0, 0, 2], clientPort: 12345,
            outbound: { packet in box.append(packet); received.signal() }
        ) else {
            print("FAIL flow init"); exit(1)
        }
        flow.onClose = { box.didClose() }
        flow.start()
        _ = flow.send(Data("hello".utf8))
        mock.reply(Data("pong".utf8), address: "93.184.216.34:53")

        if received.wait(timeout: .now() + 3) == .timedOut {
            print("FAIL 等待响应超时"); exit(1)
        }
        guard let packet = box.first(), let parsed = UDPPacket.parse(packet) else {
            print("FAIL 响应包无法解析"); exit(1)
        }
        check("源地址是目标", parsed.source == [93, 184, 216, 34])
        check("源端口是 53", parsed.sourcePort == 53)
        check("目的地址是客户端", parsed.destination == [10, 0, 0, 2])
        check("目的端口是客户端端口", parsed.destinationPort == 12345)
        check("payload 是 pong", parsed.payload == Data("pong".utf8))
        check("IPv4/UDP 校验和正确", UDPPacket.verifyChecksums(packet))
        check("发送请求带上 host:port", mock.sent.first?.1 == "example.com" && mock.sent.first?.2 == 53)

        flow.close()
        check("close 回调只触发一次", box.closes() == 1)
        // 再 close 不应重复回调
        flow.close()
        check("重复 close 不重复回调", box.closes() == 1)

        print("通过 \(passed) 项，失败 \(failed) 项")
        exit(failed == 0 ? 0 : 1)
    }
}
