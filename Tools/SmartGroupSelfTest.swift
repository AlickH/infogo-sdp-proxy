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

        // 仅探针通过、从未跑真实流量的节点不再吃 neverSucceededPenalty；
        // 无探针又无成功的节点仍保留罚分。
        store.reportStreamProbe(policy: "node-probe-only", rtt: 0.05)
        let probeOnlyScore = store.smartScore(for: "node-probe-only", site: nil, asn: nil, preferASN: false)
        check("探针通过免除从未成功罚分", probeOnlyScore < 0.10, "\(probeOnlyScore)")
        let neverAnyScore = store.smartScore(for: "node-never-any", site: nil, asn: nil, preferASN: false)
        check("无探针无成功仍保留罚分", neverAnyScore > 0.9, "\(neverAnyScore)")

        // 快照落盘与加载往返（含 UDP 统计）
        store.recordSuccess("node-a", connectMs: 35, host: "dns.google", asn: 15169, isUDP: true)
        store.recordFailure("node-b", host: "dns.google", asn: 15169, isUDP: true)
        check("UDP 失败进入独立冷却且不影响 TCP",
              store.isFailing("node-b", isUDP: true, maxFailedTimes: 1) && !store.isFailing("node-b", isUDP: false))
        let udpScoreA = store.smartScore(for: "node-a", site: "google", asn: 15169, preferASN: false, isUDP: true)
        let udpScoreB = store.smartScore(for: "node-b", site: "google", asn: 15169, preferASN: false, isUDP: true)
        check("UDP 独立评分反映 UDP 质量", udpScoreA < udpScoreB, "\(udpScoreA) vs \(udpScoreB)")

        // 粘性缓存：失败即时失效 + >30% 权重骤降判定
        store.setSmartSelectedMember("node-a", score: 0.10, for: "proxy|tcp|youtube.com")
        check("粘性记录保存成员与评分",
              store.smartStickySelection(for: "proxy|tcp|youtube.com")?.member == "node-a")
        check("评分骤降 >30% 触发即时失效",
              SmartGroupRanking.isSharpDegradation(previousScore: 0.10, currentScore: 0.135))
        check("小幅波动不触发骤降失效",
              !SmartGroupRanking.isSharpDegradation(previousScore: 0.10, currentScore: 0.12))
        store.recordFailure("node-a", host: "www.youtube.com", asn: 15169)
        check("节点失败即时清除其 TCP 粘性缓存",
              store.smartStickySelection(for: "proxy|tcp|youtube.com") == nil)
        // 恢复 node-a 成功状态以便后续快照验证
        store.recordSuccess("node-a", connectMs: 40, firstByteMs: 50, host: "www.youtube.com", asn: 15169)

        // 低比例探索：闲置 >30 分钟的健康候选在命中 roll=0 时被选中，roll=1 不探索
        let idleCandidates: [(member: String, score: Double, lastActivity: TimeInterval)] = [
            ("node-a", 0.05, now.timeIntervalSince1970 - 10),
            ("node-b", 0.12, now.timeIntervalSince1970 - 3600),
            ("node-c", 0.15, now.timeIntervalSince1970 - 7200),
        ]
        check("探索命中时挑选最久未活跃候选",
              SmartGroupRanking.pickExplorationCandidate(
                  candidates: idleCandidates, excluding: "node-a", now: now, roll: 0) == "node-c")
        check("未命中探索概率返回 nil",
              SmartGroupRanking.pickExplorationCandidate(
                  candidates: idleCandidates, excluding: "node-a", now: now, roll: 1) == nil)

        // 可观测性快照 & 落盘加载往返
        let snapView = store.smartSnapshot(now: now)
        check("smartSnapshot 包含综合评分与成功率",
              snapView["node-a"]?["scoreMs"] != nil && snapView["node-a"]?["successRate"] != nil)

        let tmp = URL(fileURLWithPath: NSTemporaryDirectory())
            .appendingPathComponent("smart-selftest-\(UUID().uuidString).json")
        let saved = store.saveSmartSnapshot(to: tmp, force: true)
        check("快照写入成功", saved)
        let beforeSaveA = store.smartScore(for: "node-a", site: "youtube.com", asn: 15169, preferASN: false)
        store.forget(engine: "node-a")
        store.loadSmartSnapshot(from: tmp)
        // 重启后样本需重新探测补齐；补同值探针后评分应与落盘前一致（站点 EWMA/成功率已恢复）。
        store.reportStreamProbe(policy: "node-a", rtt: 0.12)
        let restoredA = store.smartScore(for: "node-a", site: "youtube.com", asn: 15169, preferASN: false)
        check("重启加载快照后评分恢复一致", abs(restoredA - beforeSaveA) < 0.001, "\(restoredA) vs \(beforeSaveA)")
        try? FileManager.default.removeItem(at: tmp)

        // 一键重置清空所有统计与冷却
        store.recordFailure("node-reset")
        store.resetSmartStats()
        check("resetSmartStats 清空失败冷却", !store.isFailing("node-reset"))

        // 流式探测：单次失败保留，连续两次失败才清样本/展示-1/判失败；恢复后更新毫秒
        store.reportStreamProbe(policy: "stream-timeout", rtt: 0.050)
        check("流式测速成功写入样本与展示缓存",
              store.latency(for: "stream-timeout") == 0.050
              && store.displaySnapshot()["stream-timeout"] == 50
              && !store.isFailing("stream-timeout"))
        store.reportStreamProbe(policy: "stream-timeout", rtt: nil)
        check("单次探测失败保留样本与展示值且不判失败",
              store.latency(for: "stream-timeout") == 0.050
              && store.displaySnapshot()["stream-timeout"] == 50
              && !store.isFailing("stream-timeout"))
        store.reportStreamProbe(policy: "stream-timeout", rtt: nil)
        check("连续两次探测失败清除样本、展示为-1并标记失败",
              store.latency(for: "stream-timeout") == nil
              && store.displaySnapshot()["stream-timeout"] == -1
              && store.isFailing("stream-timeout"))
        store.reportStreamProbe(policy: "stream-timeout", rtt: 0.045)
        check("流式测速恢复后清除失败并更新为45ms",
              store.latency(for: "stream-timeout") == 0.045
              && store.displaySnapshot()["stream-timeout"] == 45
              && !store.isFailing("stream-timeout"))

        // url-test 在节点超时后自动跳过并选下一个健康节点
        store.reportStreamProbe(policy: "u1", rtt: 0.030)
        store.reportStreamProbe(policy: "u2", rtt: 0.080)
        check("url-test 初始选择更快的 u1",
              store.selectURLTest(group: "G-URL", members: ["u1", "u2"]) == "u1")
        store.reportStreamProbe(policy: "u1", rtt: nil)
        check("url-test 在 u1 单次失败后仍保持 u1",
              store.selectURLTest(group: "G-URL", members: ["u1", "u2"]) == "u1")
        store.reportStreamProbe(policy: "u1", rtt: nil)
        check("url-test 在 u1 连续失败后自动切换至 u2",
              store.selectURLTest(group: "G-URL", members: ["u1", "u2"]) == "u2")

        // GroupProbeScheduler 支持 url-test / fallback / smart / load-balance 且遵守 lazy
        let scheduler = GroupProbeScheduler()
        let specs = [
            GroupProbeScheduler.GroupSpec(name: "g-url", type: "url-test", members: ["n1"], interval: 30, lazy: false),
            GroupProbeScheduler.GroupSpec(name: "g-fb", type: "fallback", members: ["n2"], interval: 30, lazy: false),
            GroupProbeScheduler.GroupSpec(name: "g-sm", type: "smart", members: ["n3"], interval: 30, lazy: false),
            GroupProbeScheduler.GroupSpec(name: "g-lb", type: "load-balance", members: ["n4"], interval: 30, lazy: false),
            GroupProbeScheduler.GroupSpec(name: "g-lazy", type: "fallback", members: ["n5"], interval: 30, lazy: true),
        ]
        let coldDue = scheduler.dueNodes(groups: specs, now: now, hitTimestamp: { _ in nil })
        check("冷启动调度覆盖 4 种自动/健康组",
              Set(["n1", "n2", "n3", "n4", "n5"]).isSubset(of: Set(coldDue)))
        let later = now.addingTimeInterval(35)
        let lazySkipDue = scheduler.dueNodes(groups: specs, now: later, hitTimestamp: { _ in nil })
        check("lazy 组无命中时跳过后续调度", !lazySkipDue.contains("n5") && lazySkipDue.contains("n4"))
        store.recordGroupHit("g-lazy", now: later.addingTimeInterval(20))
        let lazyHitDue = scheduler.dueNodes(groups: specs, now: later.addingTimeInterval(35),
                                            hitTimestamp: { store.lastGroupHitTimestamp($0) })
        check("lazy 组命中后恢复调度", lazyHitDue.contains("n5"))

        // P0-2.6：组解析缓存的显式失效信号
        let epoch0 = LatencyStore.healthEpochValue
        store.recordFailure("node-epoch")
        check("失败递增 healthEpoch", LatencyStore.healthEpochValue > epoch0)
        let afterFailure = LatencyStore.healthEpochValue
        store.recordSuccess("node-epoch")
        check("失败恢复递增 healthEpoch", LatencyStore.healthEpochValue > afterFailure)
        let afterRecovery = LatencyStore.healthEpochValue
        store.recordSuccess("node-epoch")
        check("普通成功样本不递增 healthEpoch", LatencyStore.healthEpochValue == afterRecovery)
        store.setSmartSelectedMember("node-epoch", for: "g-epoch")
        check("粘性选择变化递增 healthEpoch", LatencyStore.healthEpochValue > afterRecovery)
        store.resetSmartStats()
        check("resetSmartStats 递增 healthEpoch", LatencyStore.healthEpochValue > afterRecovery)

        // 清理，避免污染同进程的其它用例
        store.forget(engine: "node-fail")
        store.forget(engine: "node-epoch")
        store.forget(engine: "node-backoff")
        store.forget(engine: "node-a")
        store.forget(engine: "node-b")
        store.forget(engine: "node-reset")
        store.forget(engine: "stream-timeout")
        store.forget(engine: "u1")
        store.forget(engine: "u2")

        print("  \(passed) passed, \(failed) failed")
        if failed > 0 { exit(1) }
    }
}
