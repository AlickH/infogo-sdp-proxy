import Foundation

/// Smart 组评分与 LatencyStore 成功/失败状态的纯逻辑自检。
///
/// 不启动隧道、不编译 MergedProvider；只验证真正决定排序的部分：
/// 延迟、最近成功、从未成功、样本过期、防抖阈值。
@main
struct SmartGroupSelfTest {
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
        print("SmartGroupSelfTest")
        let now = Date()
        let store = LatencyStore.shared

        // 失败冷却：失败后 isFailing，成功后清掉并记录时间
        store.recordFailure("node-fail")
        check("拨号失败进入冷却", store.isFailing("node-fail"))
        check("失败不产生 lastSuccess", store.lastSuccess(for: "node-fail") == nil)
        store.recordSuccess("node-fail")
        check("成功后清掉冷却", !store.isFailing("node-fail"))
        check("成功记录 lastSuccess", store.lastSuccess(for: "node-fail") != nil)

        // 评分：越快越好
        let fast = SmartGroupRanking.score(latency: 0.05, lastSuccess: now, now: now)
        let slow = SmartGroupRanking.score(latency: 0.30, lastSuccess: now, now: now)
        check("快节点分数更低", fast < slow, "\(fast) vs \(slow)")

        // 没样本：用默认值并保留参与资格，但比正常节点差
        let untested = SmartGroupRanking.score(latency: nil, lastSuccess: nil, now: now)
        check("没样本不是无穷差", untested.isFinite)
        check("没样本比正常节点差", untested > fast, "\(untested) vs \(fast)")

        // 从未成功 vs 成功过：同延迟下成功过的更优
        let never = SmartGroupRanking.score(latency: 0.05, lastSuccess: nil, now: now)
        check("从未成功的节点被惩罚", never > fast, "\(never) vs \(fast)")

        // 很久没成功：加过期惩罚
        let stale = SmartGroupRanking.score(
            latency: 0.05, lastSuccess: now.addingTimeInterval(-600), now: now)
        check("样本过期被惩罚", stale > fast, "\(stale) vs \(fast)")

        // 防抖：小幅领先不切，明显领先才切
        check("小幅领先不切换",
              !SmartGroupRanking.shouldSwitch(current: 0.10, candidate: 0.09))
        check("明显领先才切换",
              SmartGroupRanking.shouldSwitch(current: 0.10, candidate: 0.08))

        // 清理，避免污染同进程的其它用例
        store.forget(engine: "node-fail")

        print("  \(passed) passed, \(failed) failed")
        if failed > 0 { exit(1) }
    }
}
