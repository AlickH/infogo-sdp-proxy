import Foundation

/// W1 自检：验证 PendingUDPFlow 限流/FIFO 语义，以及阻塞 dialer 建立期间
/// 已有流投递不被阻塞（每次 < 5 ms）且阻塞流就绪后排队报文按序发出。
@main
struct UDPPendingSelfTest {
    private static var passed = 0
    private static var failed = 0

    private static func check(_ name: String, _ ok: Bool) {
        if ok { passed += 1; print("  PASS  \(name)") }
        else { failed += 1; print("  FAIL  \(name)") }
    }

    final class RecordingTransport: UDPFlowTransport, @unchecked Sendable {
        private let lock = NSLock()
        private(set) var sent: [Data] = []
        private var closed = false
        var onSend: ((Data) -> Void)?

        func send(_ payload: Data, host: String, port: UInt16) -> Error? {
            lock.lock()
            sent.append(payload)
            let cb = onSend
            lock.unlock()
            cb?(payload)
            return nil
        }

        func receive() -> (payload: Data, address: String)? {
            while !isClosed { Thread.sleep(forTimeInterval: 0.05) }
            return nil
        }

        func close() {
            lock.lock(); closed = true; lock.unlock()
        }

        private var isClosed: Bool {
            lock.lock(); defer { lock.unlock() }
            return closed
        }
    }

    final class AsyncUDPHarness: @unchecked Sendable {
        let lock = NSLock()
        var flows: [String: UDPFlow] = [:]
        var pending: [String: PendingUDPFlow] = [:]
        var dropped = 0
        var stopped = false
        let setupQueue = DispatchQueue(label: "test.udp.setup", qos: .utility, attributes: .concurrent)
        let dialer: (String) -> UDPFlowTransport?

        init(dialer: @escaping (String) -> UDPFlowTransport?) {
            self.dialer = dialer
        }

        func deliver(_ packet: Data, _ udp: UDPPacket.Parsed, key: String) {
            lock.lock()
            if stopped { lock.unlock(); return }
            if let existing = flows[key] {
                lock.unlock()
                _ = existing.send(udp.payload)
                return
            }
            if let p = pending[key] {
                dropped += p.enqueue(.init(packet: packet, udp: udp, domain: nil, realIP: nil))
                lock.unlock()
                return
            }
            let p = PendingUDPFlow()
            _ = p.enqueue(.init(packet: packet, udp: udp, domain: nil, realIP: nil))
            pending[key] = p
            lock.unlock()

            setupQueue.async { [weak self] in
                guard let self else { return }
                guard let t = self.dialer(key) else {
                    self.lock.lock(); self.pending.removeValue(forKey: key); self.lock.unlock()
                    return
                }
                guard let flow = UDPFlow(
                    key: key, transport: t, targetHost: udp.destinationString,
                    targetPort: udp.destinationPort, targetIP: udp.destination,
                    clientIP: udp.source, clientPort: udp.sourcePort, outbound: { _ in }
                ) else {
                    t.close()
                    return
                }
                self.lock.lock()
                let entry = self.pending.removeValue(forKey: key)
                if self.stopped || entry == nil {
                    self.lock.unlock()
                    t.close()
                    return
                }
                self.flows[key] = flow
                self.lock.unlock()
                flow.start()
                for item in entry?.queued ?? [] {
                    _ = flow.send(item.udp.payload)
                }
            }
        }
    }

    static func makePacket(srcPort: UInt16, dstPort: UInt16, payload: Data) -> (Data, UDPPacket.Parsed) {
        let pkt = UDPPacket.build(
            source: [10, 0, 0, 2], sourcePort: srcPort,
            destination: [93, 184, 216, 34], destinationPort: dstPort,
            payload: payload)!
        return (pkt, UDPPacket.parse(pkt)!)
    }

    static func main() {
        setvbuf(stdout, nil, _IONBF, 0)
        print("=== W1 PendingUDPFlow 自检 ===")

        // 1) 包数上限 16
        let q1 = PendingUDPFlow()
        var drops = 0
        for i in 0..<20 {
            let (pkt, udp) = makePacket(srcPort: 5000, dstPort: 53, payload: Data([UInt8(i)]))
            drops += q1.enqueue(.init(packet: pkt, udp: udp, domain: nil, realIP: nil))
        }
        check("超过 16 包时丢弃 4 个最旧包", drops == 4 && q1.queued.count == 16)
        check("保留最新的 16 个包（4..19）", q1.queued.first?.udp.payload == Data([4]) && q1.queued.last?.udp.payload == Data([19]))

        // 2) 字节上限 64 KiB
        let q2 = PendingUDPFlow()
        var byteDrops = 0
        let big = Data(repeating: 0xAA, count: 20_000)
        for _ in 0..<5 {
            let (pkt, udp) = makePacket(srcPort: 5001, dstPort: 443, payload: big)
            byteDrops += q2.enqueue(.init(packet: pkt, udp: udp, domain: nil, realIP: nil))
        }
        check("超过 64 KiB 触发丢旧（5*20KB -> 留 3 个 60KB）", byteDrops == 2 && q2.queued.count == 3 && q2.queuedBytes == 60_000)

        // 3) 阻塞 2s 的新流不影响已有流
        let slowTransport = RecordingTransport()
        let fastTransport = RecordingTransport()
        let fastReady = DispatchSemaphore(value: 0)
        let slowDrained = DispatchSemaphore(value: 0)
        var slowCount = 0
        slowTransport.onSend = { _ in
            slowCount += 1
            if slowCount == 5 { slowDrained.signal() }
        }
        var fastCount = 0
        fastTransport.onSend = { _ in
            fastCount += 1
            if fastCount == 1 { fastReady.signal() }
        }

        let harness = AsyncUDPHarness { key in
            if key == "slow" {
                Thread.sleep(forTimeInterval: 2.0)
                return slowTransport
            }
            return fastTransport
        }

        let (fpkt, fudp) = makePacket(srcPort: 10001, dstPort: 443, payload: Data("init".utf8))
        harness.deliver(fpkt, fudp, key: "fast")
        check("快流建好", fastReady.wait(timeout: .now() + 2) == .success)

        // 发起阻塞 2s 的慢流并排队 5 个包
        for i in 0..<5 {
            let (spkt, sudp) = makePacket(srcPort: 10002, dstPort: 443, payload: Data("slow-\(i)".utf8))
            harness.deliver(spkt, sudp, key: "slow")
        }

        // 在慢流阻塞期间，向 fast 流投递 100 个包，每个必须 < 5 ms
        var maxMs = 0.0
        for i in 0..<100 {
            let (pkt, udp) = makePacket(srcPort: 10001, dstPort: 443, payload: Data("fast-\(i)".utf8))
            let t0 = DispatchTime.now().uptimeNanoseconds
            harness.deliver(pkt, udp, key: "fast")
            let ms = Double(DispatchTime.now().uptimeNanoseconds - t0) / 1_000_000.0
            if ms > maxMs { maxMs = ms }
        }
        check("阻塞期间向已有流投递 100 包均 < 5ms（max=\(String(format: "%.2f", maxMs))ms）", maxMs < 5.0)
        check("慢流在 2s 后完成并按序发出全部 5 个排队包", slowDrained.wait(timeout: .now() + 4) == .success)
        let expectedSeq = (0..<5).map { Data("slow-\($0)".utf8) }
        check("慢流排队包顺序一致", slowTransport.sent == expectedSeq)

        slowTransport.close()
        fastTransport.close()
        print("通过 \(passed) 项，失败 \(failed) 项")
        exit(failed == 0 ? 0 : 1)
    }
}
