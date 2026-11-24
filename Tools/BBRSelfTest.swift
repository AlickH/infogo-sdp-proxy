import Foundation

/// BBRv1 状态机/模型自检（纯逻辑，不需要 QUIC 连接）。
@main
struct BBRSelfTest {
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

    /// 固定投递速率喂 ACK：每个 50ms 窗口确认 2400B（≈48KB/s）。
    private static func feed(_ cc: QUICBBRCongestionControl,
                             from start: Double, rounds: Int,
                             bytesPerRound: Int = 2400) -> Double {
        var now = start
        for _ in 0..<rounds {
            cc.onPacketSent(bytes: bytesPerRound, now: now)
            now += 0.05
            cc.onPacketsAcked(ackedBytes: bytesPerRound, packets: 2, now: now)
            cc.onRTTUpdate(smoothedRTT: 0.05)
        }
        return now
    }

    static func main() {
        print("=== BBRv1 拥塞控制自检 ===")
        let cc = QUICBBRCongestionControl()
        check("名称", cc.name == "bbr")
        check("初始窗口 10×MSS", cc.congestionWindow == 12_000,
              "\(cc.congestionWindow)")

        var now = feed(cc, from: 0, rounds: 100)
        check("采到投递速率", cc.debugMaxBandwidth > 0,
              "\(cc.debugMaxBandwidth)")
        check("pacing 速率 > 0", cc.pacingRate > 0, "\(cc.pacingRate)")
        check("窗口 >= 4×MSS", cc.congestionWindow >= 4 * 1200,
              "\(cc.congestionWindow)")
        check("最小 RTT 已记录", abs(cc.debugMinRTT - 0.05) < 0.001,
              "\(cc.debugMinRTT)")
        check("Startup 已退出", cc.debugState != "startup", cc.debugState)

        // ProbeBW 的增益轮转：1.25 / 0.75 / 1 都应出现。
        var gains = Set<Double>()
        for _ in 0..<40 {
            now = feed(cc, from: now, rounds: 1)
            gains.insert((cc.debugPacingGain * 1000).rounded() / 1000)
        }
        check("ProbeBW 出现 1.25 增益", gains.contains(1.25), "\(gains.sorted())")
        check("ProbeBW 出现 0.75 增益", gains.contains(0.75), "\(gains.sorted())")

        // 丢包不应减窗（BBR 的设计）。
        let before = cc.congestionWindow
        cc.onPacketsLost(bytes: 2400, packets: 2, now: now)
        check("丢包不减窗", cc.congestionWindow == before,
              "\(before) -> \(cc.congestionWindow)")

        // pacing：预算耗尽时下一次发送必须被推迟。
        let next = cc.nextSendTime(now: now + 0.000001)
        check("pacing 推迟发送", next > now + 0.000001,
              "next=\(next) now=\(now)")

        // ProbeRTT：10s 后进入低窗探测。
        let rttCC = QUICBBRCongestionControl()
        _ = feed(rttCC, from: 0, rounds: 20)
        _ = feed(rttCC, from: 11, rounds: 1)
        check("10s 后进入 ProbeRTT", rttCC.debugState == "probeRTT",
              rttCC.debugState)
        check("ProbeRTT 窗口 4×MSS", rttCC.congestionWindow == 4 * 1200,
              "\(rttCC.congestionWindow)")

        // 真实 uptime 起点（now = 50_000.0）：前几包不得跳过 Startup 进入 ProbeRTT。
        let uptimeCC = QUICBBRCongestionControl()
        var t = 50_000.0
        uptimeCC.onRTTUpdate(smoothedRTT: 0.05)
        t = feed(uptimeCC, from: t, rounds: 2)
        check("uptime=50000 首两包保持 Startup", uptimeCC.debugState == "startup",
              uptimeCC.debugState)
        // 完整经历 Startup -> Drain -> ProbeBW（10s 内不应触发 ProbeRTT）
        var sawStates = Set<String>([uptimeCC.debugState])
        for _ in 0..<120 {
            t = feed(uptimeCC, from: t, rounds: 1)
            sawStates.insert(uptimeCC.debugState)
        }
        check("uptime=50000 10s 内不误进 ProbeRTT", !sawStates.contains("probeRTT"),
              "saw=\(sawStates.sorted())")
        check("uptime=50000 正常进入 ProbeBW", uptimeCC.debugState == "probeBW",
              "state=\(uptimeCC.debugState) saw=\(sawStates.sorted())")

        // 丢包应扣减 inflight，不能永久卡死在 Drain。
        let drainCC = QUICBBRCongestionControl()
        var dt = 50_000.0
        drainCC.onPacketSent(bytes: 100_000, now: dt)
        drainCC.onPacketsLost(bytes: 100_000, packets: 80, now: dt + 0.01)
        dt = feed(drainCC, from: dt + 0.02, rounds: 100)
        check("丢包后不卡死 Drain", drainCC.debugState == "probeBW",
              drainCC.debugState)

        print("  \(passed) passed, \(failed) failed")
        if failed > 0 { exit(1) }
    }
}
