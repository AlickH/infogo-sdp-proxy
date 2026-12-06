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
        func all() -> [Data] { lock.lock(); defer { lock.unlock() }; return value }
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

        // ── W3: Endpoint-Independent NAT（Full Cone）+ 推送式接收 ─────
        final class PushEITransport: UDPFlowTransport, @unchecked Sendable {
            private let lock = NSLock()
            private var pushQueue: DispatchQueue?
            private var pushHandler: (@Sendable ((payload: Data, address: String)?) -> Void)?
            private(set) var sent: [(Data, String, UInt16)] = []
            private(set) var closed = false
            var isEndpointIndependent: Bool { true }

            func send(_ payload: Data, host: String, port: UInt16) -> Error? {
                lock.lock(); sent.append((payload, host, port)); lock.unlock()
                return nil
            }
            func receive() -> (payload: Data, address: String)? { nil }
            func startReceiving(
                on queue: DispatchQueue,
                handler: @escaping @Sendable ((payload: Data, address: String)?) -> Void
            ) -> Bool {
                lock.lock()
                pushQueue = queue
                pushHandler = handler
                lock.unlock()
                return true
            }
            func push(_ payload: Data, from address: String) {
                lock.lock(); let q = pushQueue; let h = pushHandler; lock.unlock()
                q?.async { h?((payload, address)) }
            }
            func close() {
                lock.lock()
                closed = true
                let q = pushQueue; let h = pushHandler
                pushQueue = nil; pushHandler = nil
                lock.unlock()
                q?.async { h?(nil) }
            }
        }

        // 地址解析测试（IPv4 / [IPv6]:port / bare IPv6:port / 域名:port）
        let p4 = UDPPacket.parseHostPort("1.2.3.4:5353")
        let p6b = UDPPacket.parseHostPort("[2001:db8::1]:443")
        let p6r = UDPPacket.parseHostPort("2001:db8::1:443")
        let pDom = UDPPacket.parseHostPort("stun.l.google.com:19302")
        check("parseHostPort IPv4", p4?.host == "1.2.3.4" && p4?.port == 5353)
        check("parseHostPort [IPv6]:port", p6b?.host == "2001:db8::1" && p6b?.port == 443)
        check("parseHostPort bare IPv6:port", p6r?.host == "2001:db8::1" && p6r?.port == 443)
        check("parseHostPort domain:port", pDom?.host == "stun.l.google.com" && pDom?.port == 19302)

        let eiTransport = PushEITransport()
        let eiBox = Box()
        let eiSem = DispatchSemaphore(value: 0)
        guard let eiFlow = UDPFlow(
            key: "ei|10.0.0.2:55555", transport: eiTransport,
            targetHost: "1.1.1.1", targetPort: 3478,
            targetIP: [1, 1, 1, 1], clientIP: [10, 0, 0, 2], clientPort: 55555,
            resolveDomainToFakeIP: { dom in
                dom == "newpeer.example.com" ? [198, 18, 9, 9] : nil
            },
            outbound: { pkt in eiBox.append(pkt); eiSem.signal() }
        ) else {
            print("FAIL eiFlow init"); exit(1)
        }
        eiFlow.start()
        // 同一 src:port 发往 3 个目的地（含 1 个 fake-IP 目标）
        _ = eiFlow.send(Data("d1".utf8), dstIP: [1, 1, 1, 1], dstPort: 3478, targetHost: "1.1.1.1")
        _ = eiFlow.send(Data("d2".utf8), dstIP: [8, 8, 8, 8], dstPort: 3478, targetHost: "8.8.8.8")
        _ = eiFlow.send(Data("d3".utf8), dstIP: [198, 18, 3, 10], dstPort: 9999,
                        targetHost: "game.example.com", realIP: "93.184.216.34")
        check("EI 3 目的地共发 3 包到同一个 transport", eiTransport.sent.count == 3)

        // 3 个目的地各自回包（fake-IP 目标由真实 IP 回包），外加 1 个未知对端 IP（Full Cone）和 1 个未知域名
        eiTransport.push(Data("r1".utf8), from: "1.1.1.1:3478")
        eiTransport.push(Data("r2".utf8), from: "8.8.8.8:3478")
        eiTransport.push(Data("r3".utf8), from: "93.184.216.34:9999")
        eiTransport.push(Data("r4".utf8), from: "203.0.113.50:40000")
        eiTransport.push(Data("r5".utf8), from: "newpeer.example.com:7777")
        // 非法假 IP 回包应被丢弃
        eiTransport.push(Data("bad".utf8), from: "198.18.1.2:80")

        for _ in 0..<5 {
            if eiSem.wait(timeout: .now() + 2) == .timedOut { break }
        }
        Thread.sleep(forTimeInterval: 0.05)
        let eiReplies = (0..<eiBox.count()).compactMap { idx -> UDPPacket.Parsed? in
            // 读出全部已入队包
            nil
        }
        _ = eiReplies
        check("EI 收到 5 个有效回包（丢弃 198.18 假地址回包）", eiBox.count() == 5 && eiFlow.droppedReplies == 1)

        // 验证每个回包源地址正确还原
        let snap = eiBox.all().compactMap { UDPPacket.parse($0) }
        check("回包1源地址=1.1.1.1:3478", snap.contains { $0.source == [1, 1, 1, 1] && $0.sourcePort == 3478 && $0.payload == Data("r1".utf8) })
        check("回包2源地址=8.8.8.8:3478", snap.contains { $0.source == [8, 8, 8, 8] && $0.sourcePort == 3478 && $0.payload == Data("r2".utf8) })
        check("回包3(真实IP)还原为假IP 198.18.3.10:9999", snap.contains { $0.source == [198, 18, 3, 10] && $0.sourcePort == 9999 && $0.payload == Data("r3".utf8) })
        check("回包4(Full Cone 未知对端)源地址=203.0.113.50:40000", snap.contains { $0.source == [203, 0, 113, 50] && $0.sourcePort == 40000 && $0.payload == Data("r4".utf8) })
        check("回包5(未知域名)分配假IP 198.18.9.9:7777", snap.contains { $0.source == [198, 18, 9, 9] && $0.sourcePort == 7777 && $0.payload == Data("r5".utf8) })
        eiFlow.close()

        // 验证即使 onClose 强捕获了 UDPFlow，close() 后 UDPFlow 与 transport 仍能正常释放
        weak var weakFlow: UDPFlow?
        weak var weakTransport: PushEITransport?
        var onCloseCalled = false
        do {
            let t = PushEITransport()
            weakTransport = t
            let f = UDPFlow(
                key: "leak-check|10.0.0.3:40000", transport: t,
                targetHost: "1.1.1.1", targetPort: 53,
                targetIP: [1, 1, 1, 1], clientIP: [10, 0, 0, 3], clientPort: 40000,
                outbound: { _ in }
            )!
            weakFlow = f
            f.onClose = {
                if f.key == "leak-check|10.0.0.3:40000" {
                    onCloseCalled = true
                }
            }
            f.start()
            f.close()
        }
        Thread.sleep(forTimeInterval: 0.05)
        check("UDPFlow close() 触发 onClose 且无引用环泄漏",
              onCloseCalled && weakFlow == nil && weakTransport == nil)

        print("通过 \(passed) 项，失败 \(failed) 项")
        exit(failed == 0 ? 0 : 1)
    }
}
