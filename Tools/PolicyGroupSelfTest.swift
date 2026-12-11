import Foundation

private func check(_ cond: Bool, _ msg: String) {
    if !cond {
        fputs("FAIL: \(msg)\n", stderr)
        exit(1)
    }
    print("PASS: \(msg)")
}

@main
struct PolicyGroupSelfTest {
    static func main() {
        let store = LatencyStore.shared

        // 1. url-test tolerance=50ms suppresses oscillation (120/100/130ms)
        store.report(engine: "N1", rtt: 0.120)
        store.report(engine: "N2", rtt: 0.100)
        let first = store.selectURLTest(group: "Auto", members: ["N1", "N2", "N3"], toleranceMs: 50)
        check(first == "N2", "initial url-test picks lowest RTT N2 (100ms)")

        // N1 becomes 80ms (only 20ms better than N2=100ms < tolerance 50ms) -> keep N2
        store.report(engine: "N1", rtt: 0.080)
        let second = store.selectURLTest(group: "Auto", members: ["N1", "N2", "N3"], toleranceMs: 50)
        check(second == "N2", "tolerance=50ms keeps N2 when N1 is only 20ms faster")

        // N3 becomes 40ms (60ms better than N2=100ms > tolerance 50ms) -> switch to N3
        store.report(engine: "N3", rtt: 0.040)
        let third = store.selectURLTest(group: "Auto", members: ["N1", "N2", "N3"], toleranceMs: 50)
        check(third == "N3", "switches to N3 when 60ms faster (> tolerance 50ms)")

        // 2. Current member failing (2 consecutive, default threshold) -> immediate switch
        store.recordFailure("N3")
        store.recordFailure("N3")
        let fourth = store.selectURLTest(group: "Auto", members: ["N1", "N2", "N3"], toleranceMs: 50)
        check(fourth == "N1", "failing N3 immediately switches to healthy N1")

        // 3. All members failing -> fallback to lowest RTT
        store.recordFailure("N1")
        store.recordFailure("N1")
        store.recordFailure("N2")
        store.recordFailure("N2")
        let fifth = store.selectURLTest(group: "Auto", members: ["N1", "N2", "N3"], toleranceMs: 50)
        check(fifth == "N3", "all failing falls back to lowest RTT N3 (40ms)")

        // 4. Lazy group skipping & cross-group node deduplication
        let scheduler = GroupProbeScheduler()
        let groups = [
            GroupProbeScheduler.GroupSpec(name: "LazyG", type: "url-test", members: ["A", "B"], interval: 60, lazy: true),
            GroupProbeScheduler.GroupSpec(name: "ActiveG", type: "smart", members: ["B", "C"], interval: 60, lazy: false),
        ]
        let t0 = Date()
        // Cold start probes both groups and deduplicates "B"
        let cold = scheduler.dueNodes(groups: groups, defaultInterval: 40, now: t0, hitTimestamp: { _ in nil })
        check(cold == ["A", "B", "C"], "cold probe deduplicates B across groups (got \(cold))")

        // After 61s with no hits: LazyG is skipped, ActiveG is probed
        let t1 = t0.addingTimeInterval(61)
        let activeOnly = scheduler.dueNodes(groups: groups, defaultInterval: 40, now: t1, hitTimestamp: { _ in nil })
        check(activeOnly == ["B", "C"], "lazy group skipped when idle, non-lazy group probed (got \(activeOnly))")

        // With recent hit on LazyG: both due
        let t2 = t1.addingTimeInterval(61)
        let bothDue = scheduler.dueNodes(groups: groups, defaultInterval: 40, now: t2, hitTimestamp: { g in
            g == "LazyG" ? t2.addingTimeInterval(-10) : nil
        })
        check(bothDue == ["A", "B", "C"], "lazy group with recent hit is probed and deduplicated")

        // 5. Failure-triggered reprobe rate limiting
        let reprobeLock = NSLock()
        nonisolated(unsafe) var reprobeCount = 0
        store.reprobeDelaySeconds = 0.02
        store.reprobeRateLimitSeconds = 30
        store.reprobeFailureThreshold = 2
        let sem = DispatchSemaphore(value: 0)
        store.onReprobeRequested = { node in
            if node == "Flaky" {
                reprobeLock.lock(); reprobeCount += 1; reprobeLock.unlock()
                sem.signal()
            }
        }
        store.recordFailure("Flaky")
        store.recordFailure("Flaky") // hits threshold=2
        store.recordFailure("Flaky") // rate limited
        _ = sem.wait(timeout: .now() + 1)
        usleep(50_000)
        check(reprobeCount == 1, "failure reprobe triggered once and rate-limited (count=\(reprobeCount))")

        print("ALL POLICY GROUP TESTS PASSED")
    }
}
