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
        check("自定义 tolerance 生效",
              !SmartGroupRanking.shouldSwitch(current: 0.20, candidate: 0.16, toleranceSec: 0.05)
              && SmartGroupRanking.shouldSwitch(current: 0.20, candidate: 0.14, toleranceSec: 0.05))

        // 连续失败指数退避计数 & 成功后清零
        store.recordFailure("node-backoff")
        store.recordFailure("node-backoff")
        check("连续失败计数递增", store.consecutiveFailures(for: "node-backoff") == 2)
        store.recordSuccess("node-backoff", connectMs: 40, host: "api.github.com", asn: 36459)
        check("成功后连续失败清零", store.consecutiveFailures(for: "node-backoff") == 0)

        // 站点归一化 eTLD+1
        check("常规子域归一", SmartGroupRanking.siteKey(for: "API.GitHub.COM.") == "github.com")
        check("二级后缀归一", SmartGroupRanking.siteKey(for: "www.bbc.co.uk") == "bbc.co.uk")
        check("IP 字面量返回 nil", SmartGroupRanking.siteKey(for: "1.1.1.1") == nil)

        // policy-priority 正则加权
        let prio = SmartPriority("HK:0.8;US:1.4")
        check("priority <1 提高优先级", abs(prio.multiplier(for: "HK-01") - 0.8) < 0.001)
        check("priority >1 降低优先级", abs(prio.multiplier(for: "US-West") - 1.4) < 0.001)
        check("priority 未命中为 1.0", abs(prio.multiplier(for: "JP-01") - 1.0) < 0.001)

        // 三级评分：同一站点下实测更快的节点胜出，即使全局探针略慢
        store.report(engine: "node-a", rtt: 0.12)
        store.report(engine: "node-b", rtt: 0.10)
        store.recordSuccess("node-a", connectMs: 40, firstByteMs: 50, host: "www.youtube.com", asn: 15169)
        store.recordSuccess("node-b", connectMs: 280, firstByteMs: 320, host: "www.youtube.com", asn: 15169)
        let scoreA = store.smartScore(for: "node-a", site: "youtube.com", asn: 15169, preferASN: false)
        let scoreB = store.smartScore(for: "node-b", site: "youtube.com", asn: 15169, preferASN: false)
        check("站点级真实延迟优先于全局探针", scoreA < scoreB, "\(scoreA) vs \(scoreB)")

        // 快照落盘与加载往返
        let tmp = URL(fileURLWithPath: NSTemporaryDirectory())
            .appendingPathComponent("smart-selftest-\(UUID().uuidString).json")
        let saved = store.saveSmartSnapshot(to: tmp, force: true)
        check("快照写入成功", saved)
        store.forget(engine: "node-a")
        store.loadSmartSnapshot(from: tmp)
        let restoredA = store.smartScore(for: "node-a", site: "youtube.com", asn: 15169, preferASN: false)
        check("重启加载快照后保留站点优势", restoredA < scoreB, "\(restoredA) vs \(scoreB)")
        try? FileManager.default.removeItem(at: tmp)

        // 清理，避免污染同进程的其它用例
        store.forget(engine: "node-fail")
        store.forget(engine: "node-backoff")
        store.forget(engine: "node-a")
        store.forget(engine: "node-b")

        print("  \(passed) passed, \(failed) failed")
        if failed > 0 { exit(1) }
    }
}
