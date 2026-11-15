import Foundation

/// KCP ARQ 核心自检（`ETKCP.swift`）：不联网，用一条可注入丢包/乱序/抖动的
/// 虚拟链路驱动两个 KCP 端点，验证：
///
///   - 段头/流模式分片与重组、ACK、窗口推进
///   - 无丢包时的吞吐基线
///   - 5–10% 丢包 + 抖动 + 乱序下数据完整、发生重传并最终完成
///   - `nodelay / interval / resend / nc` 参数语义与官方 kcp-sys 一致
@main
struct ETKCPUnitTest {
    static var passed = 0
    static var failed = 0

    static func check(_ name: String, _ condition: Bool, _ detail: String = "") {
        if condition {
            passed += 1
            print("  PASS  \(name)\(detail.isEmpty ? "" : "  (\(detail))")")
        } else {
            failed += 1
            print("  FAIL  \(name)\(detail.isEmpty ? "" : "  (\(detail))")")
        }
    }

    // MARK: - 虚拟链路

    /// 可注入丢包 / 抖动 / 乱序的单向链路。
    final class LossyLink {
        struct Pending {
            var due: UInt32
            var data: [UInt8]
        }

        var lossRate: Double
        var jitterMs: UInt32
        var reorder: Bool
        private(set) var sent = 0
        private(set) var dropped = 0
        private(set) var delivered = 0
        private var queue: [Pending] = []
        private var destination: ETKCP?
        private var random: UInt64

        init(lossRate: Double, jitterMs: UInt32, reorder: Bool, seed: UInt64) {
            self.lossRate = lossRate
            self.jitterMs = jitterMs
            self.reorder = reorder
            self.random = seed
        }

        func attach(_ kcp: ETKCP) { destination = kcp }

        private func nextRandom() -> Double {
            random = random &* 6364136223846793005 &+ 1442695040888963407
            return Double(random >> 11) / Double(UInt64(1) << 53)
        }

        func send(_ data: Data, now: UInt32) {
            sent += 1
            if nextRandom() < lossRate {
                dropped += 1
                return
            }
            var due = now
            if jitterMs > 0 {
                due &+= UInt32(nextRandom() * Double(jitterMs))
            }
            if reorder && nextRandom() < 0.1 {
                due &+= jitterMs + 1
            }
            queue.append(Pending(due: due, data: Array(data)))
        }

        func deliverDue(now: UInt32) {
            guard let destination else { return }
            var index = 0
            while index < queue.count {
                if queue[index].due <= now {
                    let item = queue.remove(at: index)
                    delivered += 1
                    _ = destination.input(item.data)
                } else {
                    index += 1
                }
            }
        }
    }

    // MARK: - 驱动

    final class Harness {
        let a: ETKCP
        let b: ETKCP
        let aToB: LossyLink
        let bToA: LossyLink
        let start = DispatchTime.now()
        private(set) var received: [UInt8] = []

        init(lossAtoB: Double, lossBtoA: Double, jitter: UInt32, reorder: Bool) {
            var config = ETKCPConfig.turbo(conv: 42, interval: 5)
            config.mtu = 1200
            a = ETKCP(config: config)
            b = ETKCP(config: config)
            aToB = LossyLink(lossRate: lossAtoB, jitterMs: jitter, reorder: reorder, seed: 1)
            bToA = LossyLink(lossRate: lossBtoA, jitterMs: jitter, reorder: reorder, seed: 2)
            aToB.attach(b)
            bToA.attach(a)
            a.output = { [weak self] data in
                guard let self else { return }
                self.aToB.send(data, now: self.nowMs())
            }
            b.output = { [weak self] data in
                guard let self else { return }
                self.bToA.send(data, now: self.nowMs())
            }
        }

        func nowMs() -> UInt32 {
            UInt32(truncatingIfNeeded:
                (DispatchTime.now().uptimeNanoseconds - start.uptimeNanoseconds) / 1_000_000)
        }

        /// 把 `payload` 按上层写入的粒度（8KB）推给 A，并驱动链路。
        /// 返回是否在超时前全部送达。
        func run(payload: [UInt8], timeoutMs: Int) -> Bool {
            let deadline = nowMs() + UInt32(timeoutMs)
            var offset = 0
            while true {
                let now = nowMs()
                if now >= deadline { return false }
                if offset < payload.count {
                    if a.waitsnd < 512 {
                        let end = min(offset + 8192, payload.count)
                        _ = a.send(Array(payload[offset..<end]))
                        offset = end
                    }
                }
                a.update()
                b.update()
                aToB.deliverDue(now: now)
                bToA.deliverDue(now: now)
                while let chunk = b.recv() {
                    received.append(contentsOf: chunk)
                }
                if received.count >= payload.count { return true }
                usleep(500)
            }
        }
    }

    // MARK: - 用例

    static func headerAndParams() {
        var config = ETKCPConfig.turbo(conv: 7)
        config.interval = 5
        let kcp = ETKCP(config: config)
        check("turbo 参数：interval=5 未被 10ms 下限钳制", kcp.interval == 5)
        check("turbo 参数：mtu=1200 / mss=1176", kcp.mtu == 1200 && kcp.mss == 1176)
        check("turbo 参数：sndwnd=1024 / rcvwnd=1024", kcp.sndWnd == 1024 && kcp.rcvWnd == 1024)

        var checked = 0
        kcp.output = { data in
            guard checked == 0 else { return }
            checked += 1
            check("输出段头 24 字节", data.count >= 24)
            check("conv 小端", data[0] == 7 && data[1] == 0 && data[2] == 0 && data[3] == 0)
            check("cmd=PUSH(81)", data[4] == 81)
            check("stream 模式 frg=0", data[5] == 0)
        }
        kcp.update()
        _ = kcp.send(Array("hello".utf8))
        usleep(6000)
        kcp.update()
    }

    static func streamMerge() {
        let kcp = ETKCP(config: .turbo(conv: 9, interval: 5))
        var outputs: [Data] = []
        kcp.output = { outputs.append($0) }
        kcp.update()
        _ = kcp.send(Array(repeating: 1, count: 100))
        _ = kcp.send(Array(repeating: 2, count: 200))
        usleep(6000)
        kcp.update()
        check("stream 模式合并连续 send", outputs.count == 1 && outputs[0].count == 24 + 300,
              "outputs=\(outputs.count) sizes=\(outputs.map(\.count))")
    }

    static func inOrderTransfer() {
        let payload = Array((0..<200_000).map { UInt8($0 % 251) })
        let harness = Harness(lossAtoB: 0, lossBtoA: 0, jitter: 0, reorder: false)
        let start = harness.nowMs()
        let ok = harness.run(payload: payload, timeoutMs: 8000)
        let elapsed = harness.nowMs() - start
        check("无丢包 200KB 完整送达", ok, "elapsed=\(elapsed)ms")
        check("无丢包数据逐字节一致", harness.received == payload)
        check("无丢包无重传", harness.a.retransmitted == 0,
              "retrans=\(harness.a.retransmitted)")
    }

    static func lossyTransfer(loss: Double, jitter: UInt32, reorder: Bool) {
        let size = 300_000
        let payload = Array((0..<size).map { UInt8(($0 &* 31 &+ 7) % 251) })
        let harness = Harness(lossAtoB: loss, lossBtoA: loss / 2, jitter: jitter, reorder: reorder)
        let start = harness.nowMs()
        let ok = harness.run(payload: payload, timeoutMs: 20000)
        let elapsed = harness.nowMs() - start

        check("丢包 \(Int(loss * 100))% + 抖动 \(jitter)ms：300KB 完整送达", ok,
              "elapsed=\(elapsed)ms recv=\(harness.received.count)")
        check("丢包 \(Int(loss * 100))%：数据逐字节一致", harness.received == payload)
        check("丢包 \(Int(loss * 100))%：发生了重传", harness.a.retransmitted > 0,
              "retrans=\(harness.a.retransmitted) dropped=\(harness.aToB.dropped)")
    }

    static func outOfOrder() {
        // 先到第 2 段再补第 1 段：接收端必须按 sn 重排。
        let sender = ETKCP(config: .turbo(conv: 11, interval: 5))
        let receiver = ETKCP(config: .turbo(conv: 11, interval: 5))
        var packets: [Data] = []
        sender.output = { packets.append($0) }
        sender.update()
        _ = sender.send(Array("seg-one".utf8))
        usleep(6000)
        sender.update()
        _ = sender.send(Array("seg-two".utf8))
        usleep(6000)
        sender.update()

        check("乱序用例产生了至少两段", packets.count >= 2, "count=\(packets.count)")
        guard packets.count >= 2 else { return }
        for packet in packets.reversed() {
            _ = receiver.input(Array(packet))
        }
        usleep(6000)
        receiver.update()
        var received: [UInt8] = []
        while let chunk = receiver.recv() { received.append(contentsOf: chunk) }
        let text = String(decoding: received, as: UTF8.self)
        check("乱序投递后按 sn 重组为原始顺序", text == "seg-oneseg-two", "text=\(text)")
    }

    static func firstSegmentLoss() {
        let harness = Harness(lossAtoB: 0, lossBtoA: 0, jitter: 0, reorder: false)
        let payload = Array(repeating: UInt8(0x5A), count: 40_000)

        // 丢第一个数据段：丢包率临时置 1，发送一段后再恢复。
        harness.aToB.lossRate = 1
        _ = harness.a.send(Array(repeating: 1, count: 1000))
        usleep(6000)
        harness.a.update()
        let droppedFirst = harness.aToB.dropped > 0
        harness.aToB.lossRate = 0

        // 被丢的 1000 字节不是本次 payload：恢复丢包率后会随重传补到。
        let ok = harness.run(payload: payload, timeoutMs: 15000)
        let trailing = harness.received.count >= payload.count
            ? Array(harness.received.suffix(payload.count)) : []
        check("丢失首段后仍完整送达", ok && trailing == payload,
              "recv=\(harness.received.count)")
        check("首段丢失触发重传", droppedFirst && harness.a.retransmitted > 0,
              "retrans=\(harness.a.retransmitted)")
    }

    static func main() {
        setvbuf(stdout, nil, _IONBF, 0)
        print("=== KCP ARQ 核心自检 ===")
        headerAndParams()
        streamMerge()
        inOrderTransfer()
        lossyTransfer(loss: 0.05, jitter: 5, reorder: false)
        lossyTransfer(loss: 0.10, jitter: 15, reorder: true)
        outOfOrder()
        firstSegmentLoss()

        print("通过 \(passed) 项，失败 \(failed) 项")
        exit(failed == 0 ? 0 : 1)
    }
}
