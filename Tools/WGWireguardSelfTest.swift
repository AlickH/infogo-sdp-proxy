import Foundation
import Darwin
import NetworkExtension
import Tsbridge

/// WireGuard 选项自检探针。
///
/// 它把**生产代码**（`ne/Proxy/WireGuard/WGEngine.swift`、`WGProbe.swift`、
/// `ne/Merged/Core/EngineProtocol.swift`、`Diag.swift`、`LatencyStore.swift`）
/// 直接编进来用，不复制一份逻辑：这样 E2E 验证的 UAPI 生成、校验、数据面
/// 回调与 NE 里跑的是同一份实现。
///
/// 用法：
///   WGWireguardSelfTest unit <cases.json>
///   WGWireguardSelfTest echo <engine-config.json> <spec.json>
///   WGWireguardSelfTest bench <engine-config.json> <bench-spec.json>
///   WGWireguardSelfTest restart <engine-config.json> <cycles> [hot]
///
/// 输出：人类可读的 PASS/FAIL 行 + 最后一行 `RESULT_JSON {...}` 供脚本断言。
@main
struct WGWireguardSelfTestMain {
    static func main() {
        let args = CommandLine.arguments
        guard args.count >= 3 else {
            FileHandle.standardError.write(Data("用法：probe unit <cases.json> | probe echo <config.json> <spec.json>\n".utf8))
            exit(2)
        }
        let mode = args[1]
        let code: Int32
        switch mode {
        case "plan":
            code = runPlan(path: args[2])
        case "unit":
            code = runUnit(path: args[2])
        case "echo":
            guard args.count >= 4 else {
                FileHandle.standardError.write(Data("echo 模式需要 <config.json> <spec.json>\n".utf8))
                exit(2)
            }
            code = runEcho(configPath: args[2], specPath: args[3])
        case "hotpath":
            // 纯函数微基准：每包地址改写的固定成本（String vs 预解析 UInt32）。
            guard args.count >= 3 else {
                FileHandle.standardError.write(Data("hotpath 模式需要 <spec.json>\n".utf8))
                exit(2)
            }
            code = runHotpath(path: args[2])
        case "bench":
            // 通过生产 WGEngine + 真实 WG 服务端的 round-trip 吞吐基准。
            guard args.count >= 4 else {
                FileHandle.standardError.write(Data("bench 模式需要 <client.json> <bench-spec.json>\n".utf8))
                exit(2)
            }
            code = runBench(configPath: args[2], specPath: args[3])
        case "restart":
            // 生命周期回归：反复 start/stop 生产 WGEngine，统计读循环
            // 「开始 vs 结束」是否平衡。不平衡 = 读线程永久卡在旧设备上。
            guard args.count >= 4 else {
                FileHandle.standardError.write(Data("restart 模式需要 <config.json> <cycles>\n".utf8))
                exit(2)
            }
            code = runRestart(configPath: args[2], cycles: Int(args[3]) ?? 20,
                              hot: args.count >= 5 && args[4] == "hot")
        case "hold":
            // 只把设备拉起来并保持 N 秒，不跑探针：给外部脚本一个「活着的
            // 生产客户端」，用于注入握手包/抓取其回包（cookie 路径 E2E）。
            // 第 4 个参数是可选的日志过滤子串：只回显命中的 wireguard-go
            // 日志（最多 3 条），避免 under-load 灌包产生的海量日志把
            // stdout 管道写满、进程卡死。
            guard args.count >= 4 else {
                FileHandle.standardError.write(Data("hold 模式需要 <config.json> <seconds> [log-filter]\n".utf8))
                exit(2)
            }
            code = runHold(configPath: args[2], seconds: Double(args[3]) ?? 5,
                           logFilter: args.count >= 5 ? args[4] : nil)
        default:
            FileHandle.standardError.write(Data("未知模式 \(mode)\n".utf8))
            exit(2)
        }
        exit(code)
    }

    // MARK: - 热路径微基准

    /// 纯函数微基准：三层隧道回程 NAT 还原（每包改写目的地址）的固定成本。
    ///
    /// 对比 `String` 版（每包 inet_pton）与新加的预解析 `UInt32` 版，
    /// 以及只做解析的成本，用来判断「配置期缓存地址」值不值。
    static func runHotpath(path: String) -> Int32 {
        guard let spec = readJSON(path) else {
            warn("hotpath: 读配置失败")
            return 2
        }
        let count = max(1, (spec["count"] as? Int) ?? 200_000)
        let size = max(28, min(1400, (spec["size"] as? Int) ?? 64))
        let srcIP = IPv4.parse("10.66.0.9") ?? 0x0A420009
        let dstIP = IPv4.parse("10.66.0.7") ?? 0x0A420007
        let packet = IPv4.buildUDP(src: srcIP, dst: dstIP, srcPort: 40000, dstPort: 9000,
                                   payload: Data(repeating: 0x5a, count: size - 28))
        let textA = "10.66.0.7", textB = "10.66.0.8"
        // 与 IPPrefix 同一表示：用 parseAddress 得到网络字节序值。
        let addrA = SourceRewriter.parseAddress(textA) ?? 0
        let addrB = SourceRewriter.parseAddress(textB) ?? 0
        var sink = 0

        func bench(_ name: String, _ body: (Int) -> Void) -> [String: Any] {
            let t0 = DispatchTime.now().uptimeNanoseconds
            for i in 0..<count { body(i) }
            let ns = Double(DispatchTime.now().uptimeNanoseconds - t0) / Double(count)
            print(String(format: "INFO hotpath %@ %.1f ns/包（size=%d）", name, ns, size))
            return ["name": name, "nsPerPacket": ns]
        }

        // 正确性：预解析 API 与 String API 必须逐字节等价（含 nil 情形）。
        var mismatches = 0
        let addresses = ["10.66.0.7", "192.168.1.1", "255.255.255.255", "0.0.0.0", "10.66.0.9"]
        for sizeCase in [28, 64, 1200] {
            let pkt = IPv4.buildUDP(src: srcIP, dst: dstIP, srcPort: 40000, dstPort: 9000,
                                    payload: Data(repeating: 0x11, count: sizeCase - 28))
            for text in addresses {
                guard let u32 = SourceRewriter.parseAddress(text) else {
                    mismatches += 1
                    print("FAIL hotpath 解析 \(text) 失败")
                    continue
                }
                let a = SourceRewriter.rewrite(pkt, destination: text)
                let b = SourceRewriter.rewrite(pkt, destinationAddress: u32)
                if a != b {
                    mismatches += 1
                    print("FAIL hotpath destination 改写不一致 size=\(sizeCase) addr=\(text)")
                }
                let c = SourceRewriter.rewrite(pkt, source: text)
                let d = SourceRewriter.rewrite(pkt, sourceAddress: u32)
                if c != d {
                    mismatches += 1
                    print("FAIL hotpath source 改写不一致 size=\(sizeCase) addr=\(text)")
                }
            }
        }
        // 显式字节断言：等价测试抓不到「两个版本一起错」的字节序问题。
        do {
            // 用「还没被改写」的源/目的地址，否则 rewrite 会因「已是目标地址」返回 nil。
            let pkt = IPv4.buildUDP(src: IPv4.parse("198.19.0.1") ?? srcIP,
                                    dst: IPv4.parse("192.168.1.1") ?? dstIP,
                                    srcPort: 40000, dstPort: 9000,
                                    payload: Data(repeating: 0x11, count: 36))
            if let u = SourceRewriter.parseAddress("10.66.0.9"),
               let out = SourceRewriter.rewrite(pkt, sourceAddress: u) {
                let bytes = [UInt8](out[12..<16])
                if bytes != [10, 66, 0, 9] {
                    mismatches += 1
                    print("FAIL hotpath 源地址字节序错误: \(bytes)（期望 [10, 66, 0, 9]）")
                }
            } else { mismatches += 1; print("FAIL hotpath 源地址改写返回 nil") }
            if let u = SourceRewriter.parseAddress("10.66.0.7"),
               let out = SourceRewriter.rewrite(pkt, destinationAddress: u) {
                let bytes = [UInt8](out[16..<20])
                if bytes != [10, 66, 0, 7] {
                    mismatches += 1
                    print("FAIL hotpath 目的地址字节序错误: \(bytes)（期望 [10, 66, 0, 7]）")
                }
            } else { mismatches += 1; print("FAIL hotpath 目的地址改写返回 nil") }
        }
        print(mismatches == 0 ? "PASS hotpath 预解析地址与 String 版逐字节等价（含字节序断言）"
                              : "FAIL hotpath \(mismatches) 处不一致")

        let results: [[String: Any]] = [
            bench("baseline-loop") { _ in sink &+= 1 },
            bench("inet-pton-only") { i in
                if SourceRewriter.parseAddress(i % 2 == 0 ? textA : textB) != nil { sink &+= 1 }
            },
            bench("rewrite-string") { i in
                if SourceRewriter.rewrite(packet, destination: i % 2 == 0 ? textA : textB) != nil {
                    sink &+= 1
                }
            },
            bench("rewrite-u32") { i in
                if SourceRewriter.rewrite(packet,
                                          destinationAddress: i % 2 == 0 ? addrA : addrB) != nil {
                    sink &+= 1
                }
            },
        ]
        emitResult(["mode": "hotpath", "count": count, "size": size, "sink": sink,
                    "pass": mismatches == 0, "results": results])
        return mismatches == 0 ? 0 : 1
    }

    // MARK: - 吞吐基准

    /// Round-trip 基准：通过生产 WGEngine 和真实 WG 服务端发 count 个 UDP 包，
    /// 用 payload 前 8 字节的 seq 匹配回显，量「Swift 投递 → Go 加解密/队列 →
    /// Swift 读回」这条桥接 + WG 路径的 pps 与 RTT。
    ///
    /// 与 NE 内的区别：没有 packetFlow 和分类器（那部分只能在真机 App 上量），
    /// 也不经系统路由。因此它专门用来做「桥接 / 内存 TUN」相关改动的 A/B，
    /// 不能直接当产品的端到端吞吐数字。
    static func runBench(configPath: String, specPath: String) -> Int32 {
        guard let config = readJSON(configPath), let spec = readJSON(specPath) else {
            warn("bench: 读配置失败")
            return 2
        }
        let name = (spec["name"] as? String) ?? "bench"
        guard let dstStr = spec["dst"] as? String, let dstIP = IPv4.parse(dstStr),
              let echoPort = spec["dst_port"] as? Int else {
            warn("bench: spec 缺 dst / dst_port")
            return 2
        }
        let handle: Int32 = TsbridgeWgNewDevice()
        currentHandle = handle
        let collector = PacketCollector()
        let engine = WGEngine(name: name, handle: handle)
        engine.onOutbound { data in collector.append(data) }

        var startError: Error?
        let startSem = DispatchSemaphore(value: 0)
        engine.start(config: config) { err in
            startError = err
            startSem.signal()
        }
        _ = startSem.wait(timeout: .now() + 10)
        if let startError {
            print("FAIL \(name)/start \(startError.localizedDescription)")
            emitResult(["mode": "bench", "name": name, "pass": false,
                        "errors": ["start: \(startError.localizedDescription)"], "cases": []])
            engine.stop()
            return 1
        }
        // 等握手完成（数据面就绪的唯一可靠信号，与 echo 模式同一判据）。
        let readyDeadline = Date().addingTimeInterval(Double((spec["ready_timeout_ms"] as? Int) ?? 3000) / 1000.0)
        var ready = false
        while Date() < readyDeadline {
            if (WGEngine.parseKV(TsbridgeWgStatusOn(handle))["last_handshake_time_sec"] ?? "0") != "0" {
                ready = true
                break
            }
            Thread.sleep(forTimeInterval: 0.02)
        }
        guard ready else {
            print("FAIL \(name)/start 未完成握手（bench 需要真实回显服务端）")
            emitResult(["mode": "bench", "name": name, "pass": false,
                        "errors": ["handshake timeout"], "cases": []])
            engine.stop()
            return 1
        }
        guard let srcIP = IPv4.parse(engine.tunnelSourceAddress ?? "") else {
            print("FAIL \(name)/start 无 tunnel source address")
            engine.stop()
            return 1
        }
        // 数据面同步：同 echo 模式，重复丢小包直到回显。
        do {
            let srcPort = UInt16.random(in: 40000...48000)
            let payload = Data("bench-warmup".utf8)
            let deadline = Date().addingTimeInterval(3)
            while Date() < deadline {
                let assembler = DatagramAssembler()
                collector.reset()
                engine.deliver(IPv4.buildUDP(src: srcIP, dst: dstIP, srcPort: srcPort,
                                             dstPort: UInt16(echoPort), payload: payload),
                               domain: nil, policy: nil)
                let waitUntil = Date().addingTimeInterval(0.2)
                var synced = false
                while Date() < waitUntil && !synced {
                    for raw in collector.drain() {
                        for dg in assembler.ingest(raw)
                        where dg.dstPort == srcPort && dg.payload == payload { synced = true }
                    }
                    if !synced { Thread.sleep(forTimeInterval: 0.01) }
                }
                if synced { break }
            }
        }

        let cases = (spec["cases"] as? [[String: Any]]) ?? []
        var out: [[String: Any]] = []
        var failures = 0
        for c in cases {
            let size = (c["size"] as? Int) ?? 64
            let count = max(1, (c["count"] as? Int) ?? 10000)
            let timeoutMS = (c["timeout_ms"] as? Int) ?? 15000
            guard size >= 8, size + 28 <= maxIPPacket else {
                print("FAIL \(name)/case size=\(size) 非法（需要 8 ≤ size ≤ 65507，按 UDP 负载计）")
                failures += 1
                continue
            }
            let srcPort = UInt16.random(in: 40000...50000)
            let assembler = DatagramAssembler()
            collector.reset()
            let decBefore = TsbridgeWgDecryptedCount()
            let dropBefore = TsbridgeWgDroppedCount()
            let statsBefore = WGEngine.parseKV(TsbridgeWgStatsOn(handle))

            var sendTimes = [UInt64](repeating: 0, count: count)
            var rttUS: [Double] = []
            rttUS.reserveCapacity(count)
            var received = 0

            // 滑动窗口发送：保持 sent - received ≤ window。
            //
            // 不能一次性灌完：内存 tun 的 in 队列只有 512，瞬间灌 20000 个包
            // 会丢 3/4（实测 64B 丢 15346/20000），量到的是「溢出速率」而不是
            // 可持续吞吐，RTT 也会被排队时间污染（p50 49ms）。
            let window = max(1, (c["window"] as? Int) ?? 64)
            /// 一次 cgo 投递多少个包（1 = 单包 API）。用来对比批量投递收益。
            let batchSize = max(1, min(window, (c["batch"] as? Int) ?? 1))
            /// 累计花在投递里的时间：这是 Swift → Go 这一跳（cgo + 查表/加锁
            /// + channel + 拷贝）的真实成本，与回显无关。
            var deliverNS: UInt64 = 0
            func makePacket(_ seq: Int) -> Data {
                var payload = Data()
                let be = UInt64(seq).bigEndian
                withUnsafeBytes(of: be) { payload.append(contentsOf: $0) }
                if size > 8 { payload.append(Data(repeating: 0x5a, count: size - 8)) }
                sendTimes[seq] = DispatchTime.now().uptimeNanoseconds
                return IPv4.buildUDP(src: srcIP, dst: dstIP, srcPort: srcPort,
                                     dstPort: UInt16(echoPort), payload: payload)
            }

            let totalStart = DispatchTime.now().uptimeNanoseconds
            var lastRecvNS = totalStart
            var sent = 0
            let deadline = Date().addingTimeInterval(Double(timeoutMS) / 1000.0)
            while received < count && Date() < deadline {
                let idleBefore = received
                while sent < count && sent - received < window {
                    let upper = min(count, sent + batchSize)
                    if batchSize == 1 {
                        let pkt = makePacket(sent)
                        let t0 = DispatchTime.now().uptimeNanoseconds
                        engine.deliver(pkt, domain: nil, policy: nil)
                        deliverNS += DispatchTime.now().uptimeNanoseconds - t0
                    } else {
                        var pkts: [Data] = []
                        pkts.reserveCapacity(upper - sent)
                        for seq in sent..<upper { pkts.append(makePacket(seq)) }
                        let t0 = DispatchTime.now().uptimeNanoseconds
                        _ = engine.deliverBatchPackets(pkts)
                        deliverNS += DispatchTime.now().uptimeNanoseconds - t0
                    }
                    sent = upper
                }
                for raw in collector.drain() {
                    for dg in assembler.ingest(raw) where dg.dstPort == srcPort && dg.payload.count >= 8 {
                        let seq = dg.payload.prefix(8).reduce(UInt64(0)) { ($0 << 8) | UInt64($1) }
                        guard seq < UInt64(count) else { continue }
                        let sentAt = sendTimes[Int(seq)]
                        guard sentAt != 0 else { continue } // 重复回显只算一次
                        sendTimes[Int(seq)] = 0
                        let nowNS = DispatchTime.now().uptimeNanoseconds
                        lastRecvNS = nowNS
                        rttUS.append(Double(nowNS - sentAt) / 1000.0)
                        received += 1
                    }
                }
                if sent == count && received == idleBefore {
                    // 全部发完且这一轮没有新回包：再等 300ms 仍没有就按丢包收尾，
                    // 不干等满超时（丢 1 个包多花几十秒会把 pps 之外的东西也拖长）。
                    if DispatchTime.now().uptimeNanoseconds - lastRecvNS > 300_000_000 { break }
                    Thread.sleep(forTimeInterval: 0.0005)
                }
            }
            let totalNS = DispatchTime.now().uptimeNanoseconds - totalStart
            // 丢包时不能用「等超时的总时长」算 pps（会把丢包算成慢），
            // 用「首包发出 → 最后一个回包」的时长；waitedMS 单独报告等待代价。
            let activeNS = received > 0 ? lastRecvNS - totalStart : totalNS
            let decAfter = TsbridgeWgDecryptedCount()
            let dropAfter = TsbridgeWgDroppedCount()
            let statsAfter = WGEngine.parseKV(TsbridgeWgStatsOn(handle))
            func delta(_ key: String) -> Int {
                (Int(statsAfter[key] ?? "0") ?? 0) - (Int(statsBefore[key] ?? "0") ?? 0)
            }

            rttUS.sort()
            func percentile(_ p: Double) -> Double {
                guard !rttUS.isEmpty else { return -1 }
                let idx = min(rttUS.count - 1, max(0, Int(Double(rttUS.count - 1) * p)))
                return rttUS[idx]
            }
            let pps = received > 0 ? Double(received) / (Double(activeNS) / 1e9) : 0
            let deliverUS = Double(deliverNS) / Double(max(1, count)) / 1000.0
            let caseResult: [String: Any] = [
                "size": size, "count": count, "batch": batchSize, "received": received,
                "lost": count - received,
                "pps": pps, "deliverUsAvg": deliverUS,
                "waitedMs": Double(totalNS) / 1e6,
                "rttP50us": percentile(0.5), "rttP99us": percentile(0.99),
                "encryptedDelta": decAfter - decBefore,
                "outDroppedDelta": dropAfter - dropBefore,
                "inDropped": delta("in_dropped"), "outDropped": delta("out_dropped"),
                "inQueue": Int(statsAfter["in_queue"] ?? "0") ?? 0,
                "outQueue": Int(statsAfter["out_queue"] ?? "0") ?? 0,
            ]
            out.append(caseResult)
            print("INFO bench size=\(size) batch=\(batchSize) recv=\(received)/\(count) lost=\(count - received) "
                  + String(format: "pps=%.0f deliver=%.2fus rtt_p50=%.0fus rtt_p99=%.0fus ",
                           pps, deliverUS, percentile(0.5), percentile(0.99))
                  + "out_enq_delta=\(decAfter - decBefore) out_drop=\(delta("out_dropped")) "
                  + "in_drop=\(delta("in_dropped"))")
            if received < count { failures += 1 }
        }
        let pass = failures == 0 && !out.isEmpty
        emitResult(["mode": "bench", "name": name, "pass": pass, "cases": out,
                    "status": WGEngine.parseKV(TsbridgeWgStatusOn(handle))])
        engine.stop()
        return pass ? 0 : 1
    }

    // MARK: - 生命周期回归

    /// 反复 start/stop 生产 WGEngine，用 Diag.sink 精确统计读循环起止。
    ///
    /// 判据：每轮 start 起一个读循环，stop 后必须结束。restart 竞态里
    /// 旧循环可能被新设备「接走」或卡在被丢弃的设备上，那样就少一条结束
    /// 日志——这就是泄漏的直接证据，且不依赖线程数采样或 timing。
    static func runRestart(configPath: String, cycles: Int, hot: Bool = false) -> Int32 {
        guard let config = readJSON(configPath) else {
            warn("restart: 读配置失败")
            return 2
        }
        final class Counter: @unchecked Sendable {
            var started = 0
            var ended = 0
            var nilWhileRunning = 0
            /// 运行中读循环数的峰值：1 才是正常。>1 说明旧循环没退出，
            /// 正在和新循环一起消费同一条 out 队列（重复消费者）。
            var maxRunning = 0
            let lock = NSLock()
        }
        let counter = Counter()
        // sink 是同步投递的，不受 Diag 落盘 0.5s 延迟影响。
        Diag.sink = { _, message in
            counter.lock.lock(); defer { counter.lock.unlock() }
            if message.hasPrefix("读循环开始运行") { counter.started += 1 }
            else if message.hasPrefix("出向读循环结束") { counter.ended += 1 }
            else if message.hasPrefix("readOutbound 返回 nil") { counter.nilWhileRunning += 1 }
        }
        // 后台 1ms 采样运行中的读循环数。竞态窗口只有微秒级，
        // 只在重启点采一次很容易漏掉「两个循环并存」的瞬间。
        let samplerStop = DispatchSemaphore(value: 0)
        DispatchQueue.global(qos: .userInitiated).async {
            while samplerStop.wait(timeout: .now() + .milliseconds(1)) == .timedOut {
                counter.lock.lock()
                let running = counter.started - counter.ended
                if running > counter.maxRunning { counter.maxRunning = running }
                counter.lock.unlock()
            }
        }
        let engine = WGEngine(name: "lifecycle")
        var failures: [String] = []
        let total = max(1, cycles)
        for i in 0..<total {
            var startErr: Error?
            let sem = DispatchSemaphore(value: 0)
            engine.start(config: config) { err in startErr = err; sem.signal() }
            _ = sem.wait(timeout: .now() + 5)
            if let startErr {
                failures.append("cycle \(i): start 失败 \(startErr.localizedDescription)")
                break
            }
            // 首个周期顺带验证 WgStatsOn（per-device 数据面计数）真的可读。
            if i == 0 {
                let stats = TsbridgeWgStatsOn(0)
                print("INFO stats(handle=0) \(stats.replacingOccurrences(of: "\n", with: " "))")
                if stats.isEmpty {
                    failures.append("WgStatsOn 返回空（per-device 计数未导出）")
                }
            }
            // 留出读循环真正阻塞在 Read 上的窗口（竞态只在阻塞时出现）。
            Thread.sleep(forTimeInterval: 0.05)
            engine.stop()
            if hot && i + 1 < total {
                // 热重启：不等旧循环退出就再 start，复现生产里
                // 「配置变化 → stop + start 紧挨着」的窗口。
                let sem2 = DispatchSemaphore(value: 0)
                engine.start(config: config) { _ in sem2.signal() }
                _ = sem2.wait(timeout: .now() + 5)
                Thread.sleep(forTimeInterval: 0.05)
                continue
            }
            // 等本轮循环退出；世代判定下它应在旧设备关闭后立刻返回。
            let deadline = Date().addingTimeInterval(1.0)
            while Date() < deadline {
                counter.lock.lock()
                let running = counter.started - counter.ended
                counter.lock.unlock()
                if running <= 0 { break }
                Thread.sleep(forTimeInterval: 0.01)
            }
        }
        engine.stop()
        Thread.sleep(forTimeInterval: 0.2)
        samplerStop.signal()
        Thread.sleep(forTimeInterval: 0.01)
        counter.lock.lock()
        let started = counter.started, ended = counter.ended
        let nilRunning = counter.nilWhileRunning, maxRunning = counter.maxRunning
        counter.lock.unlock()
        Diag.sink = nil
        let leaked = started - ended
        let pass = leaked <= 0 && maxRunning <= 1 && failures.isEmpty
        print("INFO restart cycles=\(total) hot=\(hot) 读循环开始=\(started) 结束=\(ended)"
              + " 泄漏=\(leaked) 并发峰值=\(maxRunning) nil未停止=\(nilRunning)")
        if pass {
            print("PASS restart 读循环全部退出")
        } else {
            print("FAIL restart 读循环泄漏 \(leaked)（开始 \(started) 结束 \(ended)）")
        }
        for f in failures { print("FAIL restart/\(f)") }
        emitResult(["mode": "restart", "cycles": total, "hot": hot, "started": started,
                    "ended": ended, "leaked": leaked, "maxRunning": maxRunning,
                    "nilWhileRunning": nilRunning, "pass": pass, "errors": failures])
        return pass ? 0 : 1
    }

    // MARK: - 配置校验用例

    static func runPlan(path: String) -> Int32 {
        guard let config = readJSON(path) else {
            warn("plan: 读配置失败")
            return 2
        }
        do {
            let plan = try WGEngine.buildPlan(config: config)
            print("--- UAPI ---")
            print(plan.uapi, terminator: "")
            print("--- DERIVED ---")
            print("routes=\(plan.routes) addresses=\(plan.addresses) dns=\(plan.dns) mtu=\(plan.mtu) keepalive=\(plan.keepalive) outboundTargets=\(plan.outboundTargets)")
            return 0
        } catch {
            warn("plan: \(error.localizedDescription)")
            return 1
        }
    }

    static func runUnit(path: String) -> Int32 {
        guard let json = readJSON(path), let rawCases = json["cases"] as? [[String: Any]] else {
            warn("unit: 无法读取 cases")
            return 2
        }
        var failures = 0
        var results: [[String: Any]] = []
        for raw in rawCases {
            guard let name = raw["name"] as? String,
                  let config = raw["config"] as? [String: Any],
                  let expect = raw["expect"] as? [String: Any] else {
                warn("unit: 用例缺 name/config/expect")
                failures += 1
                continue
            }
            var errors: [String] = []
            let plan: WGPlan?
            do {
                plan = try WGEngine.buildPlan(config: config)
            } catch {
                plan = nil
                errors.append(error.localizedDescription)
            }
            var ok = true
            func checkName(_ name: String, _ condition: Bool, _ detail: String) {
                if !condition {
                    ok = false
                    errors.append("\(name): \(detail)")
                }
            }
            if expect["error"] != nil {
                checkName("error", plan == nil,
                          "期望配置被拒绝，实际通过（uapi=\(plan?.uapi ?? "")）")
                if plan != nil { ok = false }
                if let plan, plan.uapi.isEmpty { checkName("error", false, "空 uapi") }
                if let contains = expect["errorContains"] as? String, let actual = errors.first {
                    checkName("errorContains", actual.contains(contains),
                              "错误信息 \(actual.debugDescription) 不含 \(contains.debugDescription)")
                }
            } else if let plan {
                for key in (expect["uapiContains"] as? [String]) ?? [] {
                    checkName("uapiContains", plan.uapi.contains(key), "uapi 不含 \(key.debugDescription)")
                }
                for key in (expect["uapiNotContains"] as? [String]) ?? [] {
                    checkName("uapiNotContains", !plan.uapi.contains(key), "uapi 意外含 \(key.debugDescription)")
                }
                if let targets = expect["outboundTargets"] as? [String] {
                    checkName("outboundTargets", plan.outboundTargets == targets,
                              "outboundTargets=\(plan.outboundTargets) 期望 \(targets)")
                }
                if let routes = expect["routes"] as? [String] {
                    checkName("routes", plan.routes == routes, "routes=\(plan.routes) 期望 \(routes)")
                }
                if let mtu = expect["mtu"] as? Int {
                    checkName("mtu", plan.mtu == mtu, "mtu=\(plan.mtu) 期望 \(mtu)")
                }
                if let keepalive = expect["keepalive"] as? Int {
                    checkName("keepalive", plan.keepalive == keepalive,
                              "keepalive=\(plan.keepalive) 期望 \(keepalive)")
                }
            } else {
                checkName("expect", false, "期望配置通过，实际被拒绝: \(errors)")
            }
            print("\(ok ? "PASS" : "FAIL") unit/\(name) \(ok ? "" : errors.joined(separator: "; "))")
            if !ok { failures += 1 }
            results.append(["name": name, "ok": ok, "errors": errors])
        }
        emitResult(["mode": "unit", "pass": failures == 0, "failures": failures, "results": results])
        return failures == 0 ? 0 : 1
    }

    // MARK: - 数据面 E2E

    static func runEcho(configPath: String, specPath: String) -> Int32 {
        guard let config = readJSON(configPath), let spec = readJSON(specPath) else {
            warn("echo: 读配置失败")
            return 2
        }
        let caseName = (spec["name"] as? String) ?? "echo"
        let handle: Int32 = TsbridgeWgNewDevice()
        currentHandle = handle
        let collector = PacketCollector()
        let engine = WGEngine(name: caseName, handle: handle)
        engine.onOutbound { data in collector.append(data) }

        var errors: [String] = []
        var results: [[String: Any]] = []
        var startError: Error?
        let startSem = DispatchSemaphore(value: 0)
        engine.start(config: config) { err in
            startError = err
            startSem.signal()
        }
        _ = startSem.wait(timeout: .now() + 10)
        if let startError {
            print("FAIL \(caseName)/start \(startError.localizedDescription)")
            emitResult(["mode": "echo", "name": caseName, "pass": false,
                        "errors": ["start: \(startError.localizedDescription)"], "results": []])
            engine.stop()
            return 1
        }

        print("PASS \(caseName)/start")
        // wireguard-go 的 peer 启动是异步的：device.Up() 返回时 peer.isRunning
        // 未必已置位，此时送进 tun 的包会被 TUN reader 静默丢弃。有
        // persistent-keepalive 时启动会自动握手，等握手完成就是最可靠的
        // 「数据面就绪」信号；没有 keepalive 就退化为短等待。
        let readyTimeoutMS = (spec["ready_timeout_ms"] as? Int) ?? 2000
        let readyDeadline = Date().addingTimeInterval(Double(readyTimeoutMS) / 1000.0)
        var ready = false
        while Date() < readyDeadline {
            let st = parseStatus(TsbridgeWgStatusOn(handle))
            if ((st["last_handshake_time_sec"] as? Int) ?? 0) != 0 { ready = true; break }
            Thread.sleep(forTimeInterval: 0.02)
        }
        if !ready {
            Thread.sleep(forTimeInterval: 0.3)
            print("INFO \(caseName)/start 无 keepalive 自握手，退化为 300ms 等待")
        }
        // 数据面同步（warm-up）：peer 的 Start 与 TUN reader 就绪是异步的，
        // 启动后立刻塞的第一个包可能被 TUN reader 在 peer 尚未 running 时丢弃。
        // 每个 warmup 目标重复丢一个小 UDP 包直到回显（或超时），再开始正式断言；
        // 负向用例不配 warmup，退化为固定等待。
        if let warmups = spec["warmup"] as? [[String: Any]] {
            let warmTimeout = Double((spec["warmup_timeout_ms"] as? Int) ?? 3000) / 1000.0
            for warm in warmups {
                guard let dst = warm["dst"] as? String, let dstIP = IPv4.parse(dst),
                      let srcIP = IPv4.parse(engine.tunnelSourceAddress ?? ""),
                      let echoPort = warm["dst_port"] as? Int else { continue }
                let payload = Data("warmup".utf8)
                let srcPort = UInt16.random(in: 40000...40999)
                let deadline = Date().addingTimeInterval(warmTimeout)
                var synced = false
                while Date() < deadline {
                    let assembler = DatagramAssembler()
                    collector.reset()
                    let pkt = IPv4.buildUDP(src: srcIP, dst: dstIP, srcPort: srcPort,
                                            dstPort: UInt16(echoPort), payload: payload)
                    engine.deliver(pkt, domain: nil, policy: nil)
                    let waitUntil = Date().addingTimeInterval(0.2)
                    while Date() < waitUntil {
                        let packets = collector.drain()
                        for raw in packets {
                            for datagram in assembler.ingest(raw)
                            where datagram.dstPort == srcPort && datagram.payload == payload {
                                synced = true
                            }
                        }
                        if synced { break }
                        Thread.sleep(forTimeInterval: 0.01)
                    }
                    if synced { break }
                }
                if synced {
                    print("INFO \(caseName)/warmup \(dst):\(echoPort) 已同步")
                } else {
                    print("INFO \(caseName)/warmup \(dst):\(echoPort) 超时未同步（负向/故障用例可忽略）")
                }
            }
        }
        if (spec["dump_status"] as? Bool) == true {
            print("--- client-status ---")
            print(TsbridgeWgStatusOn(handle))
        }
        // 引擎派生属性断言（这些值来自生产 buildPlan，dispatcher 用它们建 utun 设置）。
        if let expect = spec["expect"] as? [String: Any] {
            if let mtu = expect["mtu"] as? Int {
                if engine.mtu != mtu {
                    errors.append("engine.mtu=\(engine.mtu) 期望 \(mtu)")
                }
            }
            if let routes = expect["routes"] as? [String] {
                if engine.routes != routes {
                    errors.append("engine.routes=\(engine.routes) 期望 \(routes)")
                }
            }
            if let targets = expect["outboundTargets"] as? [String] {
                if engine.outboundTargets != targets {
                    errors.append("engine.outboundTargets=\(engine.outboundTargets) 期望 \(targets)")
                }
            }
            if let minHandshake = expect["requireHandshake"] as? Bool, minHandshake {
                // 延后到 probe 之后再断言（握手由第一个包触发）。
            }
        }

        let probes = (spec["probes"] as? [[String: Any]]) ?? []
        for probe in probes {
            let name = (probe["name"] as? String) ?? "probe\(results.count)"
            let expectEcho = ((probe["expect"] as? String) ?? "echo") == "echo"
            let retries = expectEcho ? max(1, (spec["retries"] as? Int) ?? 3) : 1
            var outcome = runProbe(probe, engine: engine, collector: collector)
            var attempt = 1
            while !outcome.ok && attempt < retries {
                attempt += 1
                print("INFO \(caseName)/\(name) 第 \(attempt) 次重试（启动期首包可能被 TUN reader 丢弃）：\(outcome.detail)")
                outcome = runProbe(probe, engine: engine, collector: collector)
            }
            print("\(outcome.ok ? "PASS" : "FAIL") \(caseName)/\(name) \(outcome.detail)")
            if !outcome.ok { errors.append("\(name): \(outcome.detail)") }
            results.append(["name": name, "ok": outcome.ok, "detail": outcome.detail])
        }

        // 生产桥的运行时状态（握手 / 收发字节）——与 NE 里 logStatus 读的是同一份。
        let status = parseStatus(TsbridgeWgStatusOn(handle))
        print("INFO \(caseName)/status handshake=\(status["last_handshake_time_sec"] ?? 0) "
              + "rx=\(status["rx_bytes"] ?? 0) tx=\(status["tx_bytes"] ?? 0) "
              + "endpoint=\(status["endpoint"] ?? "")")
        if let expect = spec["expect"] as? [String: Any],
           (expect["requireHandshake"] as? Bool) == true {
            let hs = (status["last_handshake_time_sec"] as? Int) ?? 0
            if hs == 0 {
                errors.append("requireHandshake: 服务端从未握手成功")
            }
        }

        let pass = errors.isEmpty
        emitResult(["mode": "echo", "name": caseName, "pass": pass, "errors": errors,
                    "engine": ["mtu": engine.mtu, "routes": engine.routes,
                               "addresses": engine.addresses,
                               "outboundTargets": engine.outboundTargets],
                    "status": status, "results": results,
                    "decryptedCount": TsbridgeWgDecryptedCount(),
                    "droppedCount": TsbridgeWgDroppedCount()])
        engine.stop()
        return pass ? 0 : 1
    }

    /// `hold` 模式：启动生产 WGEngine 并保持设备在线 N 秒。
    ///
    /// 它本身不做任何断言，作用是给脚本一个可以灌包的真实客户端：
    ///   - 打印 `LISTEN_PORT <port>`（UAPI 的 listen_port，listen_port=0 时
    ///     是内核实际分配的端口），脚本据此往该端口发伪造握手包；
    ///   - 把 wireguard-go 日志里命中 `logFilter` 的行打出来（最多 3 条），
    ///     便于断言 cookie 路径确实被触发（"Sending cookie response ..."）。
    ///     under-load 时每条被拒握手都会产生一行日志，全量回显会把 stdout
    ///     管道写满，所以这里必须限流。
    static func runHold(configPath: String, seconds: Double, logFilter: String?) -> Int32 {
        guard let config = readJSON(configPath) else {
            warn("hold: 读配置失败")
            return 2
        }
        let handle: Int32 = TsbridgeWgNewDevice()
        currentHandle = handle
        let engine = WGEngine(name: "hold", handle: handle)
        var startError: Error?
        let sem = DispatchSemaphore(value: 0)
        engine.start(config: config) { err in
            startError = err
            sem.signal()
        }
        _ = sem.wait(timeout: .now() + 10)
        if let startError {
            print("FAIL hold/start \(startError.localizedDescription)")
            fflush(stdout)
            engine.stop()
            return 1
        }
        print("PASS hold/start")
        let status = TsbridgeWgStatusOn(handle)
        var listenPort = 0
        for line in status.split(separator: "\n") where line.hasPrefix("listen_port=") {
            listenPort = Int(line.dropFirst("listen_port=".count)) ?? 0
        }
        print("LISTEN_PORT \(listenPort)")
        print("--- client-status ---")
        print(status, terminator: status.hasSuffix("\n") ? "" : "\n")
        fflush(stdout)

        var emitted = 0
        func emitFiltered() {
            guard emitted < 3 else { return }
            for line in TsbridgeWgDrainLog().split(separator: "\n") {
                guard emitted < 3 else { break }
                if let logFilter, !line.contains(logFilter) { continue }
                print("WGLOG \(line)")
                emitted += 1
            }
            fflush(stdout)
        }
        let deadline = Date().addingTimeInterval(max(0, seconds))
        while Date() < deadline {
            emitFiltered()
            Thread.sleep(forTimeInterval: 0.2)
        }
        engine.stop()
        emitFiltered()
        print("DONE hold")
        fflush(stdout)
        return listenPort == 0 ? 1 : 0
    }

    nonisolated(unsafe) static var currentHandle: Int32 = 0

    struct ProbeOutcome {
        let ok: Bool
        let detail: String
    }

    static func runProbe(_ probe: [String: Any], engine: WGEngine, collector: PacketCollector) -> ProbeOutcome {
        let kind = (probe["kind"] as? String) ?? "udp"
        let dst = (probe["dst"] as? String) ?? ""
        let size = (probe["size"] as? Int) ?? 64
        let expectEcho = ((probe["expect"] as? String) ?? "echo") == "echo"
        let timeoutMS = (probe["timeout_ms"] as? Int) ?? 6000
        guard let dstIP = IPv4.parse(dst), let srcIP = IPv4.parse(engine.tunnelSourceAddress ?? "") else {
            return ProbeOutcome(ok: false, detail: "地址非法 dst=\(dst) src=\(engine.tunnelSourceAddress ?? "nil")")
        }
        let srcPort = UInt16.random(in: 42000...48000)
        var payload = testPayload(name: (probe["name"] as? String) ?? "x", size: size)
        if let hexSeed = probe["seed"] as? String, !hexSeed.isEmpty {
            payload = Data(hexSeed.utf8)
        }
        let assembler = DatagramAssembler()
        collector.reset()

        var sent = 0
        var expectedChunks: [Data] = []
        switch kind {
        case "icmp":
            guard size <= 65507 else { return ProbeOutcome(ok: false, detail: "icmp 负载 \(size) 超过 65507") }
            let icmp = IPv4.buildICMPEcho(src: srcIP, dst: dstIP, payload: payload)
            engine.deliver(icmp, domain: nil, policy: nil)
            sent = 1
            expectedChunks = [payload]
        case "udp":
            guard size + 28 <= maxIPPacket else {
                return ProbeOutcome(ok: false, detail: "单包 UDP 负载 \(size) 超限，用 udp-frag")
            }
            let udp = IPv4.buildUDP(src: srcIP, dst: dstIP, srcPort: srcPort,
                                    dstPort: UInt16((probe["dst_port"] as? Int) ?? 7801), payload: payload)
            engine.deliver(udp, domain: nil, policy: nil)
            sent = 1
            expectedChunks = [payload]
        case "udp-frag":
            guard size + 28 <= maxIPPacket else {
                return ProbeOutcome(ok: false, detail: "udp-frag 负载 \(size) 超过单 IP 包上限")
            }
            let mtu = (probe["fragment_mtu"] as? Int) ?? engine.mtu
            let udp = IPv4.buildUDP(src: srcIP, dst: dstIP, srcPort: srcPort,
                                    dstPort: UInt16((probe["dst_port"] as? Int) ?? 7801), payload: payload)
            let frags = IPv4.fragment(udp, mtu: mtu)
            guard frags.count > 1 else {
                return ProbeOutcome(ok: false, detail: "未发生分片（mtu=\(mtu) len=\(udp.count)）")
            }
            for f in frags { engine.deliver(f, domain: nil, policy: nil) }
            sent = frags.count
            expectedChunks = [payload]
        case "udp-stream":
            // 大数据：切成多个 UDP datagram（每个 ≤ 1000B 负载），逐包回显后校验总字节数。
            let chunkSize = (probe["chunk"] as? Int) ?? 1000
            guard size > chunkSize else { return ProbeOutcome(ok: false, detail: "udp-stream 需要 size > chunk") }
            var offset = 0
            while offset < size {
                let end = min(offset + chunkSize, size)
                var chunk = payload.subdata(in: offset..<end)
                // 前 4 字节写序号，便于逐包配对。
                let seq = UInt32(offset / chunkSize)
                chunk[0] = UInt8((seq >> 24) & 0xff)
                chunk[1] = UInt8((seq >> 16) & 0xff)
                chunk[2] = UInt8((seq >> 8) & 0xff)
                chunk[3] = UInt8(seq & 0xff)
                expectedChunks.append(chunk)
                let udp = IPv4.buildUDP(src: srcIP, dst: dstIP, srcPort: srcPort,
                                        dstPort: UInt16((probe["dst_port"] as? Int) ?? 7801), payload: chunk)
                engine.deliver(udp, domain: nil, policy: nil)
                sent += 1
                offset = end
            }
        default:
            return ProbeOutcome(ok: false, detail: "未知 kind \(kind)")
        }

        let txBefore = (parseStatus(TsbridgeWgStatusOn(currentHandle))["tx_bytes"] as? Int) ?? -1
        let deadline = Date().addingTimeInterval(Double(timeoutMS) / 1000.0)
        var matched: [Int: Data] = [:]     // chunkIndex -> echoed payload
        var unexpected = 0
        while Date() < deadline {
            let packets = collector.drain()
            for pkt in packets {
                for datagram in assembler.ingest(pkt) {
                    if let idx = matchChunk(datagram, expected: expectedChunks, srcIP: srcIP, srcPort: srcPort) {
                        matched[idx] = datagram.payload
                    } else {
                        unexpected += 1
                    }
                }
            }
            if expectEcho, matched.count == expectedChunks.count { break }
            Thread.sleep(forTimeInterval: 0.01)
        }

        let txAfter = (parseStatus(TsbridgeWgStatusOn(currentHandle))["tx_bytes"] as? Int) ?? -1
        print("INFO probe-tx \(probe["name"] as? String ?? "?") tx \(txBefore)->\(txAfter) sent=\(sent)")
        if expectEcho {
            guard matched.count == expectedChunks.count else {
                return ProbeOutcome(ok: false,
                                    detail: "收到 \(matched.count)/\(expectedChunks.count) 个回显包（sent=\(sent) "
                                    + "assembler=\(assembler.debugState())）")
            }
            for (idx, chunk) in expectedChunks.enumerated()
            where matched[idx] != chunk {
                let got = matched[idx] ?? Data()
                return ProbeOutcome(ok: false, detail: "第 \(idx) 包内容不一致（期望 \(chunk.count)B，收到 \(got.count)B）")
            }
            return ProbeOutcome(ok: true, detail: "sent=\(sent) echoed=\(matched.count) bytes=\(expectedChunks.reduce(0) { $0 + $1.count })")
        } else {
            guard matched.isEmpty else {
                return ProbeOutcome(ok: false, detail: "期望超时但收到 \(matched.count) 个回显包")
            }
            return ProbeOutcome(ok: true, detail: "按预期超时（\(timeoutMS)ms 内无回显，sent=\(sent)）")
        }
    }

    static func resultsTail(_ matched: [Int: Data]) -> String {
        matched.keys.sorted().suffix(4).map(String.init).joined(separator: ",")
    }

    static func matchChunk(_ datagram: Datagram, expected: [Data], srcIP: UInt32, srcPort: UInt16) -> Int? {
        // 回包：目的 = 我们的源地址；UDP 还要匹配我们的源端口。
        guard datagram.dst == srcIP else { return nil }
        switch datagram.proto {
        case 17:
            guard datagram.dstPort == srcPort else { return nil }
            for (i, chunk) in expected.enumerated() where datagram.payload.count == chunk.count {
                // udp-stream 的前 4 字节是序号，其余内容必须逐字节一致。
                if datagram.payload == chunk { return i }
            }
        case 1:
            if datagram.icmpType == 0, let chunk = expected.first, datagram.payload == chunk {
                return 0
            }
        default:
            break
        }
        return nil
    }

    static func parseStatus(_ uapi: String) -> [String: Any] {
        // 多 peer 时 IpcGet 会按 peer 重复输出这几行：握手时间取最大（任一对端
        // 握过手即可），收发字节求和。只取最后一段会把「最后一个 peer 不可达」
        // 误判成「整条隧道从未握手」。
        var handshake = 0
        var rx = 0
        var tx = 0
        var endpoint = ""
        for line in uapi.split(separator: "\n") {
            let parts = line.split(separator: "=", maxSplits: 1)
            guard parts.count == 2 else { continue }
            let key = String(parts[0])
            let value = String(parts[1])
            switch key {
            case "last_handshake_time_sec":
                handshake = max(handshake, Int(value) ?? 0)
            case "rx_bytes":
                rx += Int(value) ?? 0
            case "tx_bytes":
                tx += Int(value) ?? 0
            case "endpoint":
                if endpoint.isEmpty && !value.isEmpty { endpoint = value }
            default:
                break
            }
        }
        var out: [String: Any] = ["last_handshake_time_sec": handshake, "rx_bytes": rx, "tx_bytes": tx]
        if !endpoint.isEmpty { out["endpoint"] = endpoint }
        return out
    }

    static func testPayload(name: String, size: Int) -> Data {
        // 确定性内容：便于回显逐字节校验与失败定位。
        var bytes = [UInt8]()
        bytes.reserveCapacity(size)
        var seed: UInt32 = 2166136261
        for c in name.utf8 {
            seed = (seed ^ UInt32(c)) &* 16777619
        }
        for i in 0..<size {
            seed = seed &* 1664525 &+ 1013904223
            bytes.append(UInt8((seed >> 16) & 0xff))
            _ = i
        }
        return Data(bytes)
    }

    // MARK: - 工具

    static var maxIPPacket: Int { 65535 }

    static func readJSON(_ path: String) -> [String: Any]? {
        guard let data = FileManager.default.contents(atPath: path),
              let obj = try? JSONSerialization.jsonObject(with: data),
              let dict = obj as? [String: Any] else { return nil }
        return dict
    }

    static func emitResult(_ result: [String: Any]) {
        guard let data = try? JSONSerialization.data(withJSONObject: result, options: [.sortedKeys]),
              let text = String(data: data, encoding: .utf8) else { return }
        print("RESULT_JSON \(text)")
    }
}

// MARK: - 最小 IPv4 / UDP / ICMP 构造与重组

struct IPv4 {
    static func parse(_ s: String) -> UInt32? {
        var addr = in_addr()
        guard s.withCString({ inet_pton(AF_INET, $0, &addr) }) == 1 else { return nil }
        // 统一表示：点分地址第一个八位组在高字节，例如 10.66.0.7 → 0x0A420007。
        // s_addr 是网络字节序；在本机（小端）按数值读出来是反的，必须换一次。
        return UInt32(bigEndian: addr.s_addr)
    }

    static func bytes(_ ip: UInt32) -> [UInt8] {
        [UInt8((ip >> 24) & 0xff), UInt8((ip >> 16) & 0xff),
         UInt8((ip >> 8) & 0xff), UInt8(ip & 0xff)]
    }

    static func buildUDP(src: UInt32, dst: UInt32, srcPort: UInt16, dstPort: UInt16,
                         payload: Data, ttl: UInt8 = 64) -> Data {
        var udp = Data()
        udp.append(contentsOf: be16(srcPort))
        udp.append(contentsOf: be16(dstPort))
        udp.append(contentsOf: be16(UInt16(8 + payload.count)))
        udp.append(contentsOf: [0, 0]) // checksum 占位
        udp.append(payload)
        let pseudo = bytes(src) + bytes(dst) + [0, 17] + be16(UInt16(udp.count))
        let ck = checksum(pseudo + udp)
        udp[6] = UInt8((ck >> 8) & 0xff)
        udp[7] = UInt8(ck & 0xff)
        return buildIPv4(src: src, dst: dst, proto: 17, payload: udp, ttl: ttl, id: UInt16.random(in: 1...65535))
    }

    static func buildICMPEcho(src: UInt32, dst: UInt32, payload: Data, id: UInt16 = 0x4242) -> Data {
        var icmp = Data([8, 0, 0, 0]) // type=8 code=0 checksum 占位
        icmp.append(contentsOf: be16(id))
        icmp.append(contentsOf: be16(1)) // seq
        icmp.append(payload)
        let ck = checksum(icmp)
        icmp[2] = UInt8((ck >> 8) & 0xff)
        icmp[3] = UInt8(ck & 0xff)
        return buildIPv4(src: src, dst: dst, proto: 1, payload: icmp, ttl: 64, id: UInt16.random(in: 1...65535))
    }

    static func buildIPv4(src: UInt32, dst: UInt32, proto: UInt8, payload: Data,
                          ttl: UInt8, id: UInt16) -> Data {
        let totalLen = 20 + payload.count
        var pkt: [UInt8] = [0x45, 0x00,
                            UInt8((totalLen >> 8) & 0xff), UInt8(totalLen & 0xff),
                            UInt8((id >> 8) & 0xff), UInt8(id & 0xff),
                            0x00, 0x00,
                            ttl, proto, 0x00, 0x00]
        pkt.append(contentsOf: bytes(src))
        pkt.append(contentsOf: bytes(dst))
        pkt.append(contentsOf: payload)
        let ck = checksum(Data(pkt[0..<20]))
        pkt[10] = UInt8((ck >> 8) & 0xff)
        pkt[11] = UInt8(ck & 0xff)
        return Data(pkt)
    }

    /// 按 mtu 做 IP 分片（和内核一致：偏移单位 8 字节，除最后一片外 MF=1）。
    static func fragment(_ packet: Data, mtu: Int) -> [Data] {
        guard packet.count > mtu, mtu > 20 else { return [packet] }
        let header = Data(packet.prefix(20))
        let body = Data(packet.dropFirst(20))
        let maxChunk = ((mtu - 20) / 8) * 8
        guard maxChunk >= 8 else { return [packet] }
        let id = UInt16(packet[4]) << 8 | UInt16(packet[5])
        var out: [Data] = []
        var offset = 0
        while offset < body.count {
            let end = min(offset + maxChunk, body.count)
            let more = end < body.count
            let chunk = body[offset..<end]
            var pkt = Data(header)
            let totalLen = 20 + chunk.count
            pkt[2] = UInt8((totalLen >> 8) & 0xff)
            pkt[3] = UInt8(totalLen & 0xff)
            let flagsAndOffset = (more ? 0x2000 : 0) | ((offset / 8) & 0x1fff)
            pkt[6] = UInt8((flagsAndOffset >> 8) & 0xff)
            pkt[7] = UInt8(flagsAndOffset & 0xff)
            pkt[10] = 0
            pkt[11] = 0
            pkt.append(contentsOf: chunk)
            let ck = checksum(Data(pkt[0..<20]))
            pkt[10] = UInt8((ck >> 8) & 0xff)
            pkt[11] = UInt8(ck & 0xff)
            _ = id
            out.append(pkt)
            offset = end
        }
        return out
    }

    static func checksum(_ data: Data) -> UInt16 {
        var sum: UInt32 = 0
        var i = 0
        let bytes = [UInt8](data)
        while i + 1 < bytes.count {
            sum += UInt32(bytes[i]) << 8 | UInt32(bytes[i + 1])
            i += 2
        }
        if i < bytes.count { sum += UInt32(bytes[i]) << 8 }
        while sum >> 16 != 0 { sum = (sum & 0xffff) + (sum >> 16) }
        return UInt16(~sum & 0xffff)
    }

    static func be16(_ v: UInt16) -> [UInt8] { [UInt8((v >> 8) & 0xff), UInt8(v & 0xff)] }
}

/// 解密回包 → 完整 IP datagram（支持 IP 分片重组）。
struct Datagram {
    let src: UInt32
    let dst: UInt32
    let proto: UInt8
    let srcPort: UInt16
    let dstPort: UInt16
    let icmpType: UInt8
    let payload: Data
}

final class DatagramAssembler {
    private struct Key: Hashable {
        let src: UInt32
        let dst: UInt32
        let proto: UInt8
        let id: UInt16
    }
    private struct Pending {
        var pieces: [Int: Data] = [:]
        /// 重组后 L4 body 的总长度；由最后一片（MF=0）确定。
        var expectedLen: Int = 0
        var headerLen: Int = 20
    }
    private var pending: [Key: Pending] = [:]
    private(set) var ingested = 0
    private(set) var completed = 0
    private(set) var lastDecoded: Datagram?

    func debugState() -> String {
        let desc = pending.map { key, state in
            "\(key.id): pieces=\(state.pieces.keys.sorted()) expected=\(state.expectedLen) headerLen=\(state.headerLen)"
        }.joined(separator: "; ")
        let last = lastDecoded.map { "last src=\(String(format: "%08x", $0.src)) dst=\(String(format: "%08x", $0.dst)) proto=\($0.proto) sport=\($0.srcPort) dport=\($0.dstPort) len=\($0.payload.count)" } ?? "nil"
        return "ingested=\(ingested) completed=\(completed) \(last) pending=[\(desc)]"
    }

    func ingest(_ pkt: Data) -> [Datagram] {
        ingested += 1
        guard pkt.count >= 20, (pkt[0] >> 4) == 4 else { return [] }
        let ihl = Int(pkt[0] & 0x0f) * 4
        guard ihl >= 20, pkt.count >= ihl else { return [] }
        let totalLen = Int(pkt[2]) << 8 | Int(pkt[3])
        guard totalLen >= ihl else { return [] }
        let src = UInt32(pkt[12]) << 24 | UInt32(pkt[13]) << 16 | UInt32(pkt[14]) << 8 | UInt32(pkt[15])
        let dst = UInt32(pkt[16]) << 24 | UInt32(pkt[17]) << 16 | UInt32(pkt[18]) << 8 | UInt32(pkt[19])
        let proto = pkt[9]
        let id = UInt16(pkt[4]) << 8 | UInt16(pkt[5])
        let frag = UInt16(pkt[6]) << 8 | UInt16(pkt[7])
        let offset = Int(frag & 0x1fff) * 8
        let more = (frag & 0x2000) != 0
        let body = Data(pkt[ihl..<min(totalLen, pkt.count)])

        if offset == 0 && !more {
            return [decodeBody(src: src, dst: dst, proto: proto, body: body)]
        }
        // IP 分片：只有首片含传输层头，按偏移拼出完整 L4 body。
        let key = Key(src: src, dst: dst, proto: proto, id: id)
        var state = pending[key] ?? Pending()
        state.pieces[offset] = body
        if offset == 0 { state.headerLen = ihl }
        if !more { state.expectedLen = offset + body.count }
        guard state.expectedLen > 0 else {
            pending[key] = state
            return []
        }
        var covered = 0
        for pieceOffset in state.pieces.keys.sorted() {
            if pieceOffset != covered { break }
            guard let piece = state.pieces[pieceOffset] else { break }
            covered += piece.count
        }
        guard covered >= state.expectedLen else {
            pending[key] = state
            return []
        }
        pending.removeValue(forKey: key)
        completed += 1
        var full = Data()
        for pieceOffset in state.pieces.keys.sorted() {
            full.append(state.pieces[pieceOffset]!)
        }
        let datagram = decodeBody(src: src, dst: dst, proto: proto, body: Data(full.prefix(state.expectedLen)))
        lastDecoded = datagram
        return [datagram]
    }

    private func decodeBody(src: UInt32, dst: UInt32, proto: UInt8, body: Data) -> Datagram {
        switch proto {
        case 17:
            guard body.count >= 8 else {
                return Datagram(src: src, dst: dst, proto: proto, srcPort: 0, dstPort: 0,
                                icmpType: 0, payload: Data())
            }
            let sport = UInt16(body[0]) << 8 | UInt16(body[1])
            let dport = UInt16(body[2]) << 8 | UInt16(body[3])
            let udpLen = Int(body[4]) << 8 | Int(body[5])
            let payload = (udpLen >= 8 && udpLen <= body.count) ? body.subdata(in: 8..<udpLen) : body.dropFirst(8)
            return Datagram(src: src, dst: dst, proto: proto, srcPort: sport, dstPort: dport,
                            icmpType: 0, payload: payload)
        case 1:
            guard body.count >= 8 else {
                return Datagram(src: src, dst: dst, proto: proto, srcPort: 0, dstPort: 0,
                                icmpType: 0, payload: Data())
            }
            return Datagram(src: src, dst: dst, proto: proto, srcPort: 0, dstPort: 0,
                            icmpType: body[0], payload: body.subdata(in: 8..<body.count))
        default:
            return Datagram(src: src, dst: dst, proto: proto, srcPort: 0, dstPort: 0,
                            icmpType: 0, payload: body)
        }
    }
}

final class PacketCollector: @unchecked Sendable {
    private let lock = NSLock()
    private var packets: [Data] = []
    private var readIndex = 0

    func append(_ data: Data) {
        lock.lock(); packets.append(data); lock.unlock()
    }

    func reset() {
        lock.lock(); packets.removeAll(); readIndex = 0; lock.unlock()
    }

    func drain() -> [Data] {
        lock.lock(); defer { lock.unlock() }
        guard readIndex < packets.count else { return [] }
        let out = Array(packets[readIndex...])
        readIndex = packets.count
        if packets.count > 8192 {
            packets.removeFirst(readIndex)
            readIndex = 0
        }
        return out
    }
}

private func warn(_ s: String) {
    FileHandle.standardError.write(Data((s + "\n").utf8))
}
