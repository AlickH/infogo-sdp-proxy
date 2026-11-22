import Foundation

/// CUBIC 拥塞控制的纯逻辑自检：不跑 QUIC，只驱动 RFC 9438 的状态机。
///
/// 覆盖：慢启动线性增长、丢包按 beta=0.7 减窗、同一 RTT 内不重复减窗、
/// 拥塞避免阶段能继续增长、PTO 减窗、初始窗口配置生效。
@main
struct CUBICSelfTest {
    private static var passed = 0
    private static var failed = 0

    private static func check(_ name: String, _ ok: Bool,
                              _ detail: @autoclosure () -> String = "") {
        if ok {
            passed += 1
            print("  PASS  \(name)")
        } else {
            failed += 1
            let extra = detail()
            print("  FAIL  \(name)\(extra.isEmpty ? "" : "：\(extra)")")
        }
    }

    static func main() {
        print("CUBICSelfTest")

        // 默认初始窗口 10×MSS
        let cc = QUICCubicCongestionControl()
        check("初始窗口 12000", cc.congestionWindow == 12_000,
              "\(cc.congestionWindow)")

        // 慢启动：每个 ACK 窗口 +acked
        cc.onPacketsAcked(ackedBytes: 1200, packets: 1, now: 0)
        check("慢启动 +1200", cc.congestionWindow == 13_200,
              "\(cc.congestionWindow)")
        cc.onPacketsAcked(ackedBytes: 1200, packets: 1, now: 0.01)
        check("慢启动继续 +1200", cc.congestionWindow == 14_400,
              "\(cc.congestionWindow)")

        // 丢包：beta=0.7
        cc.onPacketsLost(bytes: 1200, packets: 1, now: 0.02)
        check("丢包后窗口 ×0.7", cc.congestionWindow == 10_080,
              "\(cc.congestionWindow)")

        // 同一 RTT 内的第二次丢包不重复减窗
        cc.onPacketsLost(bytes: 1200, packets: 1, now: 0.03)
        check("同 RTT 内不重复减窗", cc.congestionWindow == 10_080,
              "\(cc.congestionWindow)")

        // 拥塞避免：时间推进后 ACK 能继续涨窗
        var now = 0.02
        var grew = true
        for _ in 0..<20 {
            let before = cc.congestionWindow
            now += 0.05
            cc.onPacketsAcked(ackedBytes: 1200, packets: 1, now: now)
            if cc.congestionWindow <= before { grew = false }
        }
        check("拥塞避免阶段持续增长", grew, "\(cc.congestionWindow)")
        check("增长后不超上限", cc.congestionWindow <= 16 * 1024 * 1024,
              "\(cc.congestionWindow)")

        // 下一个 RTT 后的丢包继续按 0.7 减
        let beforeLoss = cc.congestionWindow
        now += 0.5
        cc.onPacketsLost(bytes: 1200, packets: 1, now: now)
        let expected = max(Int(Double(beforeLoss) * 0.7), 2 * 1200)
        check("第二次丢包再次 ×0.7", cc.congestionWindow == expected,
              "before=\(beforeLoss) after=\(cc.congestionWindow) expect=\(expected)")

        // PTO 减窗
        let beforePTO = cc.congestionWindow
        now += 0.5
        cc.onPTO(now: now)
        check("PTO 减窗", cc.congestionWindow < beforePTO,
              "\(beforePTO) → \(cc.congestionWindow)")

        // 配置初始窗口
        let tuned = QUICCubicCongestionControl(initialCongestionWindow: 24_000)
        check("初始窗口可配置", tuned.congestionWindow == 24_000,
              "\(tuned.congestionWindow)")
        let tiny = QUICCubicCongestionControl(initialCongestionWindow: 100)
        check("初始窗口不低于 2×MSS", tiny.congestionWindow == 2400,
              "\(tiny.congestionWindow)")

        print("  \(passed) passed, \(failed) failed")
        if failed > 0 { exit(1) }
    }
}
