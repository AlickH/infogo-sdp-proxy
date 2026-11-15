import Foundation

/// 纯 Swift 的 HY2 UDP flow 自检：mock transport，验证
/// 发送/接收循环、响应 IPv4/UDP 包构造、校验和、close 回调。
@main
struct UDPFlowSelfTest {
    private static var passed = 0
    private static var failed = 0

    private static func check(_ name: String, _ ok: Bool) {
        if ok { passed += 1; print("  PASS  \(name)") }
        else { failed += 1; print("  FAIL  \(name)") }
    }

    final class MockTransport: UDPFlowTransport, @unchecked Sendable {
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
        guard let flow = UDPFlow(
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

        // ── IPv6 向量 ─────────────────────────────────────────────
        // 期望值由独立 Python 实现算出（RFC 8200 伪首部 + 反码和）：
        //   src 2001:db8::2:53 → dst 2001:db8::1:5353，payload "pong"
        let expected = Data([
            0x60, 0x00, 0x00, 0x00, 0x00, 0x0c, 17, 64,
            0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02,
            0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01,
            0x00, 0x35, 0x14, 0xe9, 0x00, 0x0c, 0xb0, 0x6c, 0x70, 0x6f, 0x6e, 0x67,
        ])
        let built = UDPPacket.build(
            source: [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02],
            sourcePort: 53,
            destination: [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01],
            destinationPort: 5353, payload: Data("pong".utf8))
        check("IPv6/UDP 构造逐字节等于参考实现", built == expected)

        if let built, let parsed6 = UDPPacket.parse(built) {
            check("IPv6 源地址解析", parsed6.source == Array(expected[8..<24]))
            check("IPv6 目的地址解析", parsed6.destination == Array(expected[24..<40]))
            check("IPv6 源端口", parsed6.sourcePort == 53)
            check("IPv6 目的端口", parsed6.destinationPort == 5353)
            check("IPv6 payload", parsed6.payload == Data("pong".utf8))
            check("IPv6 标记", parsed6.isIPv6)
            check("IPv6 校验和正确", UDPPacket.verifyChecksums(built))
            check("IPv6 地址文本", parsed6.sourceString == "2001:db8::2"
                  && parsed6.destinationString == "2001:db8::1")
        } else {
            check("IPv6 解析", false)
        }

        // IPv6 的 UDP 校验和必填：改一个字节必须被检出
        if let built {
            var broken = built
            broken[broken.count - 1] ^= 0xff
            check("IPv6 损坏 payload 被校验和检出", !UDPPacket.verifyChecksums(broken))
        }

        // IPv6 扩展头（分片）不支持：必须明确拒绝，不能按固定偏移误读
        if let built {
            var fragmented = built
            fragmented[6] = 44
            check("IPv6 分片头明确拒绝", UDPPacket.parse(fragmented) == nil)
        }

        // UDPFlow 的 IPv6 回程：源/目的是 16 字节地址时必须构造 IPv6 包
        let mock6 = MockTransport()
        let box6 = Box()
        let received6 = DispatchSemaphore(value: 0)
        let target6: [UInt8] = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02]
        let client6: [UInt8] = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x09]
        guard let flow6 = UDPFlow(
            key: "test6", transport: mock6, targetHost: "2001:db8::2",
            targetPort: 53, targetIP: target6,
            clientIP: client6, clientPort: 12345,
            outbound: { packet in box6.append(packet); received6.signal() }
        ) else {
            print("FAIL IPv6 flow init"); exit(1)
        }
        flow6.start()
        mock6.reply(Data("pong".utf8), address: "2001:db8::2:53")
        if received6.wait(timeout: .now() + 3) == .timedOut {
            print("FAIL IPv6 回程超时"); exit(1)
        }
        if let reply6 = box6.first(), let parsedReply6 = UDPPacket.parse(reply6) {
            check("IPv6 flow 回程源地址", parsedReply6.source == target6)
            check("IPv6 flow 回程目的地址", parsedReply6.destination == client6)
            check("IPv6 flow 回程校验和", UDPPacket.verifyChecksums(reply6))
        } else {
            check("IPv6 flow 回程构造", false)
        }
        flow6.close()

        print("通过 \(passed) 项，失败 \(failed) 项")
        exit(failed == 0 ? 0 : 1)
    }
}
