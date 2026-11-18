// 大并发 / 长连接 / 半关闭稳定性探针（不启动 VPN）。
//
// 客户端全部是生产代码：`VLESSDialer` / `ShadowsocksDialer`，经本机 mihomo
// inbound 拨本机 Python 回显服务端。本文件不实现任何协议。
//
// 模式（对应 scripts/run-stability-selftest.sh 的各个用例）：
//   concurrency    N 条并发连接，每条 1KB 回显；统计成功/失败、P50/P95、
//                  fd 前后差、峰值 RSS。
//   probe          N 次「健康检查式」握手探测（分 waves 波，拨号经代理到目标后
//                  立即 cancel），等价 DialerRegistry.probe / url-test 的握手测速
//                  路径；用于 §0 pool/health 大并发。
//   mixed          一半连接打正常目标、一半打不可达端口；好目标必须全部成功，
//                  坏目标必须全部以明确错误结束，互不影响；之后再拨一条新的
//                  正常连接必须成功。
//   long-lived     单条长连接持续 iterations × interval-ms 的小包回显，
//                  每次逐字节校验，期间连接不断。
//   half-close     客户端发完后 finishSend()，服务端读到 EOF 后补发
//                  HALF-CLOSE-TAIL 再关闭；客户端必须收到「原数据 + tail」
//                  并且看到 EOF。N 条并发。
//   server-half-close  服务端先发 greeting 再半关闭写侧；客户端必须收到
//                  greeting + EOF，且 EOF 之后仍能向服务端写数据（服务端侧
//                  记录由脚本断言）。
//   bulk           N 条并发 × bytes 大包回显，逐条 sha256 校验。
//
// 指标统一输出 `METRIC key=value ...`，判定结果输出 PASS/FAIL；失败时打印
// 前几条具体错误。退出码 0 = PASS，1 = FAIL，2 = 参数错误，124 = 超时。
//
// 环境变量：本程序只读命令行参数，不读环境变量（脚本负责拼参数）。

import CryptoKit
import Darwin
import Foundation

// MARK: - 参数

struct Options {
    var mode: String
    var label: String = "vless"
    var server: String = "127.0.0.1"
    var port: UInt16 = 0
    var uuid: String = ""
    var password: String = ""
    var cipher: String = "chacha20-ietf-poly1305"
    var echo: UInt16 = 0
    var greet: UInt16 = 0
    var badPort: UInt16 = 0
    var count: Int = 200
    var bytes: Int = 1024
    var iterations: Int = 150
    var intervalMs: Int = 200
    var maxFdDelta: Int = 8
    var waves: Int = 3
    var timeoutSec: Int = 180

    init?(_ argv: [String]) {
        let args = Array(argv.dropFirst())
        guard let mode = args.first, !mode.hasPrefix("--") else { return nil }
        self.mode = mode
        var i = 1
        while i < args.count {
            let key = args[i]
            guard i + 1 < args.count else { return nil }
            let value = args[i + 1]
            i += 2
            switch key {
            case "--label": label = value
            case "--server": server = value
            case "--port": guard let v = UInt16(value) else { return nil }; port = v
            case "--uuid": uuid = value
            case "--password": password = value
            case "--cipher": cipher = value
            case "--echo-port": guard let v = UInt16(value) else { return nil }; echo = v
            case "--greet-port": guard let v = UInt16(value) else { return nil }; greet = v
            case "--bad-port": guard let v = UInt16(value) else { return nil }; badPort = v
            case "--count": guard let v = Int(value), v > 0 else { return nil }; count = v
            case "--bytes": guard let v = Int(value), v > 0 else { return nil }; bytes = v
            case "--iterations": guard let v = Int(value), v > 0 else { return nil }; iterations = v
            case "--interval-ms": guard let v = Int(value), v >= 0 else { return nil }; intervalMs = v
            case "--max-fd-delta": guard let v = Int(value), v >= 0 else { return nil }; maxFdDelta = v
            case "--waves": guard let v = Int(value), v > 0 else { return nil }; waves = v
            case "--timeout": guard let v = Int(value), v > 0 else { return nil }; timeoutSec = v
            default: return nil
            }
        }
    }
}

// MARK: - 进程指标

/// 当前进程打开的 fd 数量（用 libproc 列 fd 表，比遍历 /dev/fd 不受
/// 目录枚举本身开 fd 的影响）。
func fdCount() -> Int {
    let pid = getpid()
    let rawSize = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, nil, 0)
    guard rawSize > 0 else { return -1 }
    let capacity = Int(rawSize) / MemoryLayout<proc_fdinfo>.size + 16
    var buffer = [proc_fdinfo](repeating: proc_fdinfo(), count: capacity)
    let got = buffer.withUnsafeMutableBytes { raw -> Int32 in
        proc_pidinfo(pid, PROC_PIDLISTFDS, 0, raw.baseAddress, Int32(raw.count))
    }
    guard got > 0 else { return -1 }
    return Int(got) / MemoryLayout<proc_fdinfo>.size
}

/// 当前进程常驻内存（KB）。
func rssKB() -> Int {
    var info = mach_task_basic_info()
    var count = mach_msg_type_number_t(
        MemoryLayout<mach_task_basic_info>.size / MemoryLayout<integer_t>.size)
    let result = withUnsafeMutablePointer(to: &info) {
        $0.withMemoryRebound(to: integer_t.self, capacity: Int(count)) { pointer in
            task_info(mach_task_self_,
                      task_flavor_t(MACH_TASK_BASIC_INFO), pointer, &count)
        }
    }
    guard result == KERN_SUCCESS else { return -1 }
    return Int(info.resident_size / 1024)
}

/// 场景运行期间每 50ms 采一次 RSS，取峰值。
final class PeakSampler: @unchecked Sendable {
    private let lock = NSLock()
    private var peak = 0
    private let queue = DispatchQueue(label: "stability.rss")
    private var timer: DispatchSourceTimer?

    init() {
        let t = DispatchSource.makeTimerSource(queue: queue)
        t.schedule(deadline: .now(), repeating: .milliseconds(50))
        t.setEventHandler { [weak self] in
            guard let self else { return }
            let value = rssKB()
            self.lock.lock()
            if value > self.peak { self.peak = value }
            self.lock.unlock()
        }
        t.resume()
        timer = t
    }

    func stop() -> Int {
        timer?.cancel()
        timer = nil
        lock.lock()
        defer { lock.unlock() }
        return peak
    }
}

// MARK: - 结果统计

/// 线程安全的结果收集器（并发任务都往里写）。
final class Verdict: @unchecked Sendable {
    private let lock = NSLock()
    private var okCount = 0
    private var failureList: [(String, String)] = []
    private var latencyList: [Double] = []

    func success(_ label: String, _ milliseconds: Double) {
        lock.lock()
        okCount += 1
        latencyList.append(milliseconds)
        lock.unlock()
        _ = label
    }

    func failure(_ label: String, _ error: String) {
        lock.lock()
        failureList.append((label, error))
        lock.unlock()
    }

    func summary() -> (ok: Int, fail: Int, latencies: [Double], failures: [(String, String)]) {
        lock.lock()
        defer { lock.unlock() }
        return (okCount, failureList.count, latencyList, failureList)
    }
}

func percentile(_ values: [Double], _ p: Double) -> Double {
    guard !values.isEmpty else { return 0 }
    let sorted = values.sorted()
    let index = min(sorted.count - 1, max(0, Int((Double(sorted.count - 1) * p).rounded())))
    return sorted[index]
}

func nowMs() -> Double {
    Double(DispatchTime.now().uptimeNanoseconds) / 1_000_000
}

// MARK: - 字节流工具

func randomBytes(_ count: Int) -> Data {
    var generator = SystemRandomNumberGenerator()
    var data = Data(capacity: count)
    for _ in 0..<count { data.append(UInt8.random(in: .min ... .max, using: &generator)) }
    return data
}

func sha256Hex(_ data: Data) -> String {
    SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
}

/// 一次连接尝试只结算一次（成功/失败/超时先到者生效）。
final class ConnectOnce: @unchecked Sendable {
    private let lock = NSLock()
    private var done = false
    private let continuation: CheckedContinuation<ProxyStream, Error>

    init(_ continuation: CheckedContinuation<ProxyStream, Error>) {
        self.continuation = continuation
    }

    func finish(_ result: Result<ProxyStream, Error>) {
        lock.lock()
        if done { lock.unlock(); return }
        done = true
        lock.unlock()
        continuation.resume(with: result)
    }
}

/// 拨号并带超时：Network.framework 会把某些 connect 失败（例如对端端口关闭）
/// 报成 `.waiting` 而不回调 `.failed`，生产 Dialer 因此不返回；探针必须自己
/// 兜一个超时，否则整个脚本会挂住。
func connectStream(_ dialer: ProxyDialer, host: String, port: UInt16,
                   timeout: TimeInterval = 10) async throws -> ProxyStream {
    try await withCheckedThrowingContinuation { continuation in
        let once = ConnectOnce(continuation)
        dialer.connect(host: host, port: port, queue: .global()) { result in
            once.finish(result)
        }
        DispatchQueue.global().asyncAfter(deadline: .now() + timeout) {
            once.finish(.failure(DialerError.transport("连接超时（\(Int(timeout))s）")))
        }
    }
}

func sendAll(_ stream: ProxyStream, _ data: Data) async throws {
    try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
        stream.send(data) { error in
            if let error { continuation.resume(throwing: error) }
            else { continuation.resume() }
        }
    }
}

func receiveChunk(_ stream: ProxyStream, maximumLength: Int) async -> (Data?, Bool, Error?) {
    await withCheckedContinuation { continuation in
        stream.receive(maximumLength: maximumLength) { data, isDone, error in
            continuation.resume(returning: (data, isDone, error))
        }
    }
}

/// 读到恰好 `count` 字节；EOF 提前到来或出错都抛错。
func receiveExact(_ stream: ProxyStream, count: Int) async throws -> Data {
    var out = Data(capacity: count)
    while out.count < count {
        let (data, isDone, error) = await receiveChunk(stream, maximumLength: count - out.count)
        if let error { throw error }
        if let data, !data.isEmpty { out.append(data) }
        if isDone {
            throw DialerError.transport("提前 EOF：\(out.count)/\(count) 字节")
        }
        if data == nil || data!.isEmpty {
            throw DialerError.transport("receive 返回空块且未 EOF")
        }
    }
    return out
}

/// 读到 EOF 为止，返回完整数据（有上限，防跑飞）。
func receiveUntilEOF(_ stream: ProxyStream, limit: Int = 8 << 20) async throws -> Data {
    var out = Data()
    while true {
        let (data, isDone, error) = await receiveChunk(stream, maximumLength: 64 * 1024)
        if let error { throw error }
        if let data, !data.isEmpty {
            out.append(data)
            if out.count > limit {
                throw DialerError.transport("EOF 前就收到 \(out.count) 字节，超过上限 \(limit)")
            }
        }
        if isDone { return out }
    }
}

/// 回溯一条连接：发 payload、收同样长度、逐字节比对。
func roundTrip(_ stream: ProxyStream, payload: Data) async throws -> Data {
    try await sendAll(stream, payload)
    return try await receiveExact(stream, count: payload.count)
}

// MARK: - 拨号器构造

func makeDialer(_ options: Options) -> ProxyDialer {
    var config: [String: String] = [
        "server": options.server,
        "port": String(options.port),
    ]
#if PROXY_SS
    config["type"] = "ss"
    config["cipher"] = options.cipher
    config["password"] = options.password
    return ShadowsocksDialer(name: "stability-ss", config: config, maps: [:])
#else
    config["type"] = "vless"
    config["uuid"] = options.uuid
    config["network"] = "tcp"
    return VLESSDialer(name: "stability-vless", config: config, maps: [:])
#endif
}

/// 并发任务里捕获拨号器用（协议 existential 本身不是 Sendable）。
final class DialerBox: @unchecked Sendable {
    let dialer: ProxyDialer
    init(_ dialer: ProxyDialer) { self.dialer = dialer }
}

// MARK: - 指标与判定

struct ScenarioMetrics {
    var scenario: String
    var label: String
    var startedMs: Double
    var fdBefore: Int
    var fdAfter: Int
    var peakRSSKB: Int
    var extra: [(String, String)]
}

func report(_ verdict: Verdict, _ metrics: ScenarioMetrics) -> Bool {
    let summary = verdict.summary()
    let elapsed = (nowMs() - metrics.startedMs) / 1000
    var parts = [
        "scenario=\(metrics.scenario)",
        "protocol=\(metrics.label)",
        "ok=\(summary.ok)",
        "fail=\(summary.fail)",
        String(format: "p50_ms=%.2f", percentile(summary.latencies, 0.50)),
        String(format: "p95_ms=%.2f", percentile(summary.latencies, 0.95)),
        String(format: "elapsed_s=%.2f", elapsed),
        "fd_before=\(metrics.fdBefore)",
        "fd_after=\(metrics.fdAfter)",
        "fd_delta=\(metrics.fdAfter - metrics.fdBefore)",
        "rss_peak_kb=\(metrics.peakRSSKB)",
    ]
    for (key, value) in metrics.extra { parts.append("\(key)=\(value)") }
    print("METRIC " + parts.joined(separator: " "))

    for (index, failure) in summary.failures.prefix(5).enumerated() {
        print("FAILCASE [\(index)] \(failure.0): \(failure.1)")
    }
    if summary.fail > summary.failures.prefix(5).count {
        print("FAILCASE …其余 \(summary.fail - 5) 条见上")
    }

    let fdDelta = metrics.fdAfter - metrics.fdBefore
    var problems: [String] = []
    if summary.fail != 0 { problems.append("失败 \(summary.fail) 条") }
    if fdDelta > metrics.extraMaxFdDelta() { problems.append("fd 增长 \(fdDelta) 超过阈值 \(metrics.extraMaxFdDelta())") }
    if metrics.peakRSSKB > 512 * 1024 {
        problems.append("峰值 RSS \(metrics.peakRSSKB)KB 超过 512MB")
    }
    if problems.isEmpty {
        print("PASS \(metrics.scenario)（\(summary.ok) 成功 / 0 失败）")
        return true
    }
    print("FAIL \(metrics.scenario)：" + problems.joined(separator: "；"))
    return false
}

extension ScenarioMetrics {
    /// `max_fd_delta` 从 extra 里取（脚本传入），缺省 8。
    func extraMaxFdDelta() -> Int {
        Int(extra.first { $0.0 == "max_fd_delta" }?.1 ?? "8") ?? 8
    }
}

// MARK: - 场景实现

func finish(_ verdict: Verdict, options: Options, scenario: String,
            started: Double, fdBefore: Int, sampler: PeakSampler,
            extra: [(String, String)]) -> Bool {
    let fdAfter = fdCount()
    let peak = sampler.stop()
    var allExtra = extra
    allExtra.append(("max_fd_delta", String(options.maxFdDelta)))
    return report(verdict, ScenarioMetrics(
        scenario: scenario, label: options.label,
        startedMs: started, fdBefore: fdBefore, fdAfter: fdAfter,
        peakRSSKB: peak, extra: allExtra))
}

/// 并发 1KB 回显。
func runConcurrency(_ options: Options, _ dialer: ProxyDialer) async -> Bool {
    let box = DialerBox(dialer)
    // 预热一次，把首连的懒加载 fd 开销排除在基线之外。
    do {
        if let stream = try? await connectStream(dialer, host: options.server, port: options.echo) {
            _ = try? await roundTrip(stream, payload: randomBytes(64))
            stream.cancel()
        }
    }
    try? await Task.sleep(nanoseconds: 200_000_000)
    let started = nowMs()
    let fdBefore = fdCount()
    let sampler = PeakSampler()
    let verdict = Verdict()

    await withTaskGroup(of: Void.self) { group in
        for index in 0..<options.count {
            group.addTask {
                let label = "conn#\(index)"
                let payload = randomBytes(options.bytes)
                let begin = nowMs()
                do {
                    let stream = try await connectStream(box.dialer, host: options.server,
                                                         port: options.echo)
                    let echoed = try await roundTrip(stream, payload: payload)
                    stream.cancel()
                    guard echoed == payload else {
                        throw DialerError.transport("回显内容不一致（\(echoed.count) 字节）")
                    }
                    verdict.success(label, nowMs() - begin)
                } catch {
                    verdict.failure(label, "\(error)")
                }
            }
        }
    }
    try? await Task.sleep(nanoseconds: 300_000_000)
    return finish(verdict, options: options, scenario: "concurrency",
                  started: started, fdBefore: fdBefore, sampler: sampler,
                  extra: [("count", String(options.count)),
                          ("bytes", String(options.bytes))])
}

/// N 条并发「健康检查式」探测：只做拨号握手（含协议握手）然后立即 cancel，
/// 等价于 DialerRegistry.probe / url-test 的握手测速路径；分 waves 批重复，
/// 模拟健康检查定时器在真实流量之外反复探测。
func runProbe(_ options: Options, _ dialer: ProxyDialer) async -> Bool {
    let box = DialerBox(dialer)
    let waves = max(1, options.waves)
    let base = max(1, options.count / waves)
    let remainder = options.count % waves
    // 预热一次，排除首连懒加载。
    if let stream = try? await connectStream(dialer, host: options.server,
                                             port: options.echo) {
        stream.cancel()
    }
    try? await Task.sleep(nanoseconds: 200_000_000)
    let started = nowMs()
    let fdBefore = fdCount()
    let sampler = PeakSampler()
    let verdict = Verdict()

    var attempted = 0
    for wave in 0..<waves {
        let perWave = base + (wave < remainder ? 1 : 0)
        attempted += perWave
        await withTaskGroup(of: Void.self) { group in
            for index in 0..<perWave {
                group.addTask {
                    let label = "wave\(wave)#\(index)"
                    let begin = nowMs()
                    do {
                        let stream = try await connectStream(box.dialer,
                                                             host: options.server,
                                                             port: options.echo)
                        stream.cancel()
                        verdict.success(label, nowMs() - begin)
                    } catch {
                        verdict.failure(label, "\(error)")
                    }
                }
            }
        }
        if wave + 1 < waves {
            try? await Task.sleep(nanoseconds: 100_000_000)
        }
    }
    try? await Task.sleep(nanoseconds: 300_000_000)
    return finish(verdict, options: options, scenario: "probe",
                  started: started, fdBefore: fdBefore, sampler: sampler,
                  extra: [("count", String(attempted)),
                          ("waves", String(waves)),
                          ("target", "proxy+target-handshake")])
}

/// 一半正常、一半不可达目标。
func runMixed(_ options: Options, _ dialer: ProxyDialer) async -> Bool {
    let box = DialerBox(dialer)
    try? await Task.sleep(nanoseconds: 200_000_000)
    let started = nowMs()
    let fdBefore = fdCount()
    let sampler = PeakSampler()
    let verdict = Verdict()
    let goodCount = options.count / 2
    let badCount = options.count - goodCount

    await withTaskGroup(of: Void.self) { group in
        for index in 0..<options.count {
            group.addTask {
                let isGood = index < goodCount
                let label = isGood ? "good#\(index)" : "bad#\(index)"
                let begin = nowMs()
                if isGood {
                    do {
                        let payload = randomBytes(options.bytes)
                        let stream = try await connectStream(box.dialer, host: options.server,
                                                             port: options.echo)
                        let echoed = try await roundTrip(stream, payload: payload)
                        stream.cancel()
                        guard echoed == payload else {
                            throw DialerError.transport("回显内容不一致")
                        }
                        verdict.success(label, nowMs() - begin)
                    } catch {
                        verdict.failure(label, "正常目标竟然失败：\(error)")
                    }
                } else {
                    // 目标端口不可达：整条路径（connect / send / receive）任意
                    // 一步明确失败都算「失败被正确处理」。
                    do {
                        let stream = try await connectStream(box.dialer, host: options.server,
                                                             port: options.badPort)
                        _ = try? await sendAll(stream, randomBytes(64))
                        let (data, isDone, error) = await receiveChunk(stream, maximumLength: 1024)
                        stream.cancel()
                        if error != nil || isDone || data == nil || data?.isEmpty == true {
                            verdict.success(label, nowMs() - begin)
                        } else {
                            verdict.failure(label, "不可达目标竟然收到了数据")
                        }
                    } catch {
                        verdict.success(label, nowMs() - begin)
                    }
                }
            }
        }
    }

    // 混合失败之后，拨号器必须还能正常工作。
    do {
        let stream = try await connectStream(dialer, host: options.server, port: options.echo)
        let echoed = try await roundTrip(stream, payload: randomBytes(128))
        stream.cancel()
        guard echoed.count == 128 else {
            throw DialerError.transport("回显长度 \(echoed.count)，期望 128")
        }
    } catch {
        verdict.failure("after-mixed", "混合失败后正常拨号失败：\(error)")
    }

    try? await Task.sleep(nanoseconds: 300_000_000)
    return finish(verdict, options: options, scenario: "mixed",
                  started: started, fdBefore: fdBefore, sampler: sampler,
                  extra: [("good", String(goodCount)), ("bad", String(badCount)),
                          ("bad_port", String(options.badPort))])
}

/// 单条长连接持续小包回显。
func runLongLived(_ options: Options, _ dialer: ProxyDialer) async -> Bool {
    let started = nowMs()
    let fdBefore = fdCount()
    let sampler = PeakSampler()
    let verdict = Verdict()
    let stream: ProxyStream
    do {
        stream = try await connectStream(dialer, host: options.server, port: options.echo)
    } catch {
        sampler.stop()
        print("FAIL 长连接建立失败：\(error)")
        return false
    }
    let interval = UInt64(max(0, options.intervalMs)) * 1_000_000
    for index in 0..<options.iterations {
        var payload = Data()
        payload.append(UInt8((index >> 24) & 0xff))
        payload.append(UInt8((index >> 16) & 0xff))
        payload.append(UInt8((index >> 8) & 0xff))
        payload.append(UInt8(index & 0xff))
        payload.append(randomBytes(12))
        let begin = nowMs()
        do {
            let echoed = try await roundTrip(stream, payload: payload)
            if echoed == payload {
                verdict.success("round#\(index)", nowMs() - begin)
            } else {
                verdict.failure("round#\(index)", "回显内容不一致")
            }
        } catch {
            verdict.failure("round#\(index)", "\(error)")
            break
        }
        if index + 1 < options.iterations, interval > 0 {
            try? await Task.sleep(nanoseconds: interval)
        }
    }
    stream.cancel()
    try? await Task.sleep(nanoseconds: 200_000_000)
    var ok = finish(verdict, options: options, scenario: "long-lived",
                    started: started, fdBefore: fdBefore, sampler: sampler,
                    extra: [("iterations", String(options.iterations)),
                            ("interval_ms", String(options.intervalMs))])
    let summary = verdict.summary()
    if summary.ok != options.iterations {
        print("FAIL long-lived：期望 \(options.iterations) 轮，成功 \(summary.ok) 轮")
        ok = false
    }
    return ok
}

/// 客户端先半关闭：发完 finishSend，服务端读到 EOF 后补 tail 再关。
func runHalfClose(_ options: Options, _ dialer: ProxyDialer) async -> Bool {
    let tail = Data("HALF-CLOSE-TAIL".utf8)
    let box = DialerBox(dialer)
    try? await Task.sleep(nanoseconds: 200_000_000)
    let started = nowMs()
    let fdBefore = fdCount()
    let sampler = PeakSampler()
    let verdict = Verdict()

    await withTaskGroup(of: Void.self) { group in
        for index in 0..<options.count {
            group.addTask {
                let label = "halfclose#\(index)"
                let payload = randomBytes(options.bytes)
                let begin = nowMs()
                do {
                    let stream = try await connectStream(box.dialer, host: options.server,
                                                         port: options.echo)
                    try await sendAll(stream, payload)
                    stream.finishSend()
                    let received = try await receiveUntilEOF(stream)
                    stream.cancel()
                    guard received == payload + tail else {
                        throw DialerError.transport(
                            "EOF 后数据不符：收到 \(received.count) 字节，"
                            + "期望 \(payload.count + tail.count)（原数据 + tail）")
                    }
                    verdict.success(label, nowMs() - begin)
                } catch {
                    verdict.failure(label, "\(error)")
                }
            }
        }
    }
    try? await Task.sleep(nanoseconds: 200_000_000)
    let ok = finish(verdict, options: options, scenario: "half-close",
                    started: started, fdBefore: fdBefore, sampler: sampler,
                    extra: [("count", String(options.count)),
                            ("bytes", String(options.bytes)),
                            ("tail", "HALF-CLOSE-TAIL")])
    let summary = verdict.summary()
    if summary.ok != options.count {
        print("FAIL half-close：期望 \(options.count) 条成功，实际 \(summary.ok)")
        return false
    }
    return ok
}

/// 服务端先半关闭：客户端收到 greeting + EOF 后仍要能写。
func runServerHalfClose(_ options: Options, _ dialer: ProxyDialer) async -> Bool {
    let greeting = Data("SERVER-HALF-CLOSE-GREETING".utf8)
    let box = DialerBox(dialer)
    try? await Task.sleep(nanoseconds: 200_000_000)
    let started = nowMs()
    let fdBefore = fdCount()
    let sampler = PeakSampler()
    let verdict = Verdict()

    await withTaskGroup(of: Void.self) { group in
        for index in 0..<options.count {
            group.addTask {
                let label = "greet#\(index)"
                let begin = nowMs()
                do {
                    let stream = try await connectStream(box.dialer, host: options.server,
                                                         port: options.greet)
                    // 服务端发 greeting 后 shutdown(SHUT_WR)：这里必须读到
                    // greeting 且随后收到 EOF。
                    let received = try await receiveUntilEOF(stream, limit: 4096)
                    guard received == greeting else {
                        throw DialerError.transport(
                            "greeting 不符：收到 \(received.count) 字节")
                    }
                    // EOF 之后写侧必须仍然可用，数据要真的到服务端（脚本查
                    // 服务端日志里的 PING 数量）。
                    try await sendAll(stream, Data("PING-AFTER-EOF-\(index)".utf8))
                    stream.finishSend()
                    verdict.success(label, nowMs() - begin)
                    // 给服务端读数据留时间，再释放连接。
                    try? await Task.sleep(nanoseconds: 100_000_000)
                    stream.cancel()
                } catch {
                    verdict.failure(label, "\(error)")
                }
            }
        }
    }
    try? await Task.sleep(nanoseconds: 300_000_000)
    return finish(verdict, options: options, scenario: "server-half-close",
                  started: started, fdBefore: fdBefore, sampler: sampler,
                  extra: [("count", String(options.count)),
                          ("greeting", "SERVER-HALF-CLOSE-GREETING")])
}

/// N 条并发大包回显，sha256 逐条校验。
func runBulk(_ options: Options, _ dialer: ProxyDialer) async -> Bool {
    let box = DialerBox(dialer)
    try? await Task.sleep(nanoseconds: 200_000_000)
    let started = nowMs()
    let fdBefore = fdCount()
    let sampler = PeakSampler()
    let verdict = Verdict()

    await withTaskGroup(of: Void.self) { group in
        for index in 0..<options.count {
            group.addTask {
                let label = "bulk#\(index)"
                let payload = randomBytes(options.bytes)
                let expected = sha256Hex(payload)
                let begin = nowMs()
                do {
                    let stream = try await connectStream(box.dialer, host: options.server,
                                                         port: options.echo)
                    let echoed = try await roundTrip(stream, payload: payload)
                    stream.cancel()
                    guard echoed == payload else {
                        verdict.failure(label, "回显 sha256 不一致：\(sha256Hex(echoed)) != \(expected)")
                        return
                    }
                    guard sha256Hex(echoed) == expected else {
                        verdict.failure(label, "sha256 不一致")
                        return
                    }
                    verdict.success(label, nowMs() - begin)
                } catch {
                    verdict.failure(label, "\(error)")
                }
            }
        }
    }
    try? await Task.sleep(nanoseconds: 300_000_000)
    let ok = finish(verdict, options: options, scenario: "bulk",
                    started: started, fdBefore: fdBefore, sampler: sampler,
                    extra: [("count", String(options.count)),
                            ("bytes", String(options.bytes)),
                            ("sha256", "per-connection")])
    let summary = verdict.summary()
    if summary.ok != options.count {
        print("FAIL bulk：期望 \(options.count) 条成功，实际 \(summary.ok)")
        return false
    }
    return ok
}

// MARK: - 入口

func startWatchdog(seconds: Int) {
    DispatchQueue.global().asyncAfter(deadline: .now() + Double(seconds)) {
        FileHandle.standardError.write(Data("FAIL 场景超时（>\(seconds)s），强制退出\n".utf8))
        exit(124)
    }
}

@main
struct StabilitySelfTest {
    static func main() async {
        setvbuf(stdout, nil, _IONBF, 0)
        guard let options = Options(CommandLine.arguments) else {
            print("FAIL 参数错误；用法：stability-selftest <mode> --port N --echo-port N ...")
            exit(2)
        }
        startWatchdog(seconds: options.timeoutSec)
        let dialer = makeDialer(options)
        let pass: Bool
        switch options.mode {
        case "concurrency":
            pass = await runConcurrency(options, dialer)
        case "probe":
            pass = await runProbe(options, dialer)
        case "mixed":
            pass = await runMixed(options, dialer)
        case "long-lived":
            pass = await runLongLived(options, dialer)
        case "half-close":
            pass = await runHalfClose(options, dialer)
        case "server-half-close":
            pass = await runServerHalfClose(options, dialer)
        case "bulk":
            pass = await runBulk(options, dialer)
        default:
            print("FAIL 未知 mode：\(options.mode)")
            exit(2)
        }
        exit(pass ? 0 : 1)
    }
}
