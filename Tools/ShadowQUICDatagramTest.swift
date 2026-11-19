import Foundation

/// ShadowQuic UDP 两种承载的 E2E 自检探针。
///
/// 服务端是真实 mihomo shadowquic inbound（`build/servers/mihomo/mihomo`），
/// 目标是本机 UDP echo；客户端就是生产代码 `ShadowQUICDialer`。
///
/// 环境变量：
///   SQ_PORT                  QUIC 服务端端口
///   SQ_UDP_TARGET_PORT       UDP echo 目标端口
///   SQ_USER / SQ_PASS        JLS 用户名/口令
///   SQ_OVER_STREAM=1         走 CommandAssociateStream（否则默认 DATAGRAM 0x03）
///   SQ_MAX_FRAME=<n>         本端 max-datagram-frame-size（transport parameter）
///   SQ_SIZES="32,1200"       逐字节回显尺寸
///   SQ_BOUNDARY=1            打印协商上限，并断言「上限+1」明确报错
///   SQ_FAIL_SIZE="8192"      这些尺寸必须明确报错（不静默截断、不挂死）
///   SQ_BULK_COUNT=1000       稳定性：混合尺寸往返计数
///   SQ_BULK_MAX=1200         稳定性混合尺寸里的最大值
///   SQ_EXPECT_NIL=1          期望 UDP transport 创建失败（负向：服务端无 DATAGRAM）
/// 退出码：0 PASS；1 FAIL；2 负向场景按预期拒绝。
@main
struct ShadowQUICDatagramTest {
    static func main() {
        setvbuf(stdout, nil, _IONBF, 0)
        let env = ProcessInfo.processInfo.environment
        // 自检时把 SDPDialerLog 同步转到 stdout：负向场景必须在输出里
        // 看到「为什么拒绝」，不能只靠统一日志。
        if env["SQ_DIAG"] == "1" {
            Diag.sink = { tag, message in
                print("DIAG [\(tag)] \(message)")
            }
        }
        guard let portText = env["SQ_PORT"], UInt16(portText) != nil,
              let udpText = env["SQ_UDP_TARGET_PORT"], let udpPort = UInt16(udpText),
              let user = env["SQ_USER"], let password = env["SQ_PASS"] else {
            print("FAIL 缺少 SQ_PORT / SQ_UDP_TARGET_PORT / SQ_USER / SQ_PASS")
            exit(1)
        }
        let overStream = env["SQ_OVER_STREAM"] == "1"
        let modeName = overStream ? "udp-over-stream" : "datagram"
        var config: [String: String] = [
            "server": "127.0.0.1", "port": portText,
            "username": user, "password": password,
        ]
        if overStream { config["udp-over-stream"] = "true" }
        if let raw = env["SQ_MAX_FRAME"], !raw.isEmpty {
            config["max-datagram-frame-size"] = raw
        }
        guard ShadowQUICDialer.supports(config: config, maps: [:]) else {
            print("FAIL shadowquic supports() 拒绝了配置: \(config)")
            exit(1)
        }
        let dialer = ShadowQUICDialer(name: "shadowquic-\(modeName)-selftest",
                                      config: config)
        let host = "127.0.0.1"
        let transport = dialer.udpTransport(host: host, port: udpPort, queue: .global())

        if env["SQ_EXPECT_NIL"] == "1" {
            if let transport {
                transport.close()
                print("FAIL 期望 UDP transport 创建失败，实际创建成功（mode=\(modeName)）")
                exit(1)
            }
            let reason = dialer.lastUDPFailure() ?? "(没有记录原因)"
            print("EXPECTED_REJECT mode=\(modeName) reason=\(reason)")
            exit(2)
        }
        guard let transport else {
            print("FAIL UDP transport 创建失败 mode=\(modeName): "
                + (dialer.lastUDPFailure() ?? "(没有记录原因)"))
            exit(1)
        }

        let collector = ReplyCollector(transport)
        var failures = 0

        // ── 协商上限 ────────────────────────────────────────────────
        let datagramLimit = dialer.datagramFramePayloadLimit()
        if !overStream {
            print("INFO mode=datagram negotiated_max_frame_payload=\(datagramLimit)B "
                + "max_udp_payload=\(max(0, datagramLimit - 2))B")
            if datagramLimit <= 0 {
                print("FAIL DATAGRAM 模式下对端没有启用 DATAGRAM")
                exit(1)
            }
        }

        // ── 预热：DATAGRAM 首包要等握手/PMTU 就绪 ────────────────────
        if roundTrip(transport: transport, collector: collector,
                     payload: pattern(size: 32, seed: 1), host: host, port: udpPort,
                     modeName: modeName, label: "预热 32B") != nil {
            print("FAIL 预热 32B 往返失败")
            exit(1)
        }

        // ── 逐字节 + 数据报边界 ─────────────────────────────────────
        let sizeList = parseSizes(env["SQ_SIZES"] ?? "32,1200")
        for size in sizeList {
            let payload = pattern(size: size, seed: UInt8(truncatingIfNeeded: size))
            if let error = roundTrip(transport: transport, collector: collector,
                                     payload: payload, host: host, port: udpPort,
                                     modeName: modeName, label: "\(size)B") {
                print("FAIL \(size)B 往返失败: \(error)")
                failures += 1
            } else {
                print("PASS size=\(size)B byte_exact")
            }
        }
        // 连续两个不同尺寸的数据报必须各自保持边界（不会被粘包/拆分）。
        let small = pattern(size: 32, seed: 0xAA)
        let large = pattern(size: sizeList.max() ?? 1200, seed: 0xBB)
        if let error = boundaryPair(transport: transport, collector: collector,
                                    first: small, second: large,
                                    host: host, port: udpPort, modeName: modeName) {
            print("FAIL 数据报边界: \(error)")
            failures += 1
        } else {
            print("PASS boundary \(small.count)B+\(large.count)B 两条消息边界保持")
        }

        // ── 超过协商上限必须明确报错 ────────────────────────────────
        if !overStream, env["SQ_BOUNDARY"] == "1" {
            let maxUDP = datagramLimit - 2
            let tooLarge = pattern(size: maxUDP + 1, seed: 0xCC)
            if let error = transport.send(tooLarge, host: host, port: udpPort) {
                print("PASS reject size=\(tooLarge.count)B（协商上限+1）: "
                    + "\(error.localizedDescription)")
            } else {
                print("FAIL \(tooLarge.count)B 超过协商上限 \(maxUDP)B 却没有报错")
                failures += 1
            }
        }
        for size in parseSizes(env["SQ_FAIL_SIZE"] ?? "") {
            let payload = pattern(size: size, seed: 0xDD)
            if let error = transport.send(payload, host: host, port: udpPort) {
                print("PASS reject size=\(size)B: \(error.localizedDescription)")
            } else {
                print("FAIL \(size)B 应明确拒绝，实际被接受（禁止静默截断）")
                failures += 1
            }
        }

        // ── 同一连接多关联：id 路由不能串流 ─────────────────────────
        let multiCount = Int(env["SQ_MULTI"] ?? "") ?? 0
        if multiCount > 1 {
            if let message = multiAssociation(dialer: dialer, count: multiCount,
                                              host: host, port: udpPort,
                                              modeName: modeName) {
                print("FAIL multi-association: \(message)")
                failures += 1
            }
        }

        // ── 稳定性：同一连接上混合尺寸往返 ──────────────────────────
        let bulkCount = Int(env["SQ_BULK_COUNT"] ?? "") ?? 0
        if bulkCount > 0 {
            let bulkMax = Int(env["SQ_BULK_MAX"] ?? "") ?? 1200
            if let message = bulk(transport: transport, collector: collector,
                                  count: bulkCount, maxSize: bulkMax,
                                  host: host, port: udpPort, modeName: modeName) {
                print("FAIL stability: \(message)")
                failures += 1
            }
        }

        transport.close()
        let stats = dialer.statisticsSnapshot()
        if let stats {
            print("QUICSTATS datagrams_sent=\(stats.datagramsSent) "
                + "datagrams_received=\(stats.datagramsReceived) "
                + "datagrams_dropped=\(stats.datagramsDropped) "
                + "unknown_id=\(dialer.unknownDatagramCount()) "
                + "packets_lost=\(stats.packetsLost)")
        }
        if failures > 0 {
            print("FAIL shadowquic \(modeName) 有 \(failures) 项失败")
            exit(1)
        }
        print("PASS shadowquic \(modeName) E2E")
        exit(0)
    }

    // MARK: - 场景

    /// 发一个报文并等回显；DATAGRAM 允许重发（不可靠语义），stream 只发一次。
    private static func roundTrip(transport: UDPFlowTransport, collector: ReplyCollector,
                                  payload: Data, host: String, port: UInt16,
                                  modeName: String, label: String) -> String? {
        let attempts = modeName == "datagram" ? 5 : 1
        for attempt in 1...attempts {
            if let error = transport.send(payload, host: host, port: port) {
                return "发送失败: \(error.localizedDescription)"
            }
            guard let reply = collector.waitNext(timeout: 3.0) else {
                if attempt < attempts { continue }
                return "未收到回显（尝试 \(attempts) 次）"
            }
            guard reply.payload == payload else {
                return "回显不一致（期望 \(payload.count)B 实际 \(reply.payload.count)B）"
            }
            guard reply.address == "\(host):\(port)" else {
                return "回显地址错误: \(reply.address)"
            }
            return nil
        }
        return "未收到回显"
    }

    private static func boundaryPair(transport: UDPFlowTransport,
                                     collector: ReplyCollector,
                                     first: Data, second: Data,
                                     host: String, port: UInt16,
                                     modeName: String) -> String? {
        let attempts = modeName == "datagram" ? 5 : 1
        for _ in 1...attempts {
            if let error = transport.send(first, host: host, port: port) {
                return "发送第一条失败: \(error.localizedDescription)"
            }
            if let error = transport.send(second, host: host, port: port) {
                return "发送第二条失败: \(error.localizedDescription)"
            }
            var got: [Data] = []
            for _ in 0..<2 {
                guard let reply = collector.waitNext(timeout: 3.0) else { break }
                got.append(reply.payload)
            }
            if got.count == 2 {
                if got[0] == first && got[1] == second {
                    return nil
                }
                if Set(got) == Set([first, second]) {
                    // 乱序在 DATAGRAM 语义下合法；stream 模式必须保序。
                    if modeName == "datagram" {
                        print("NOTE boundary_pair 乱序（DATAGRAM 允许），内容一致")
                        return nil
                    }
                    return "stream 模式收到乱序"
                }
                return "两条消息内容不一致（边界被破坏）"
            }
            if modeName == "stream" {
                return "只收到 \(got.count)/2 条"
            }
        }
        return "多次重试后仍未收到两条独立回显"
    }

    private static func bulk(transport: UDPFlowTransport, collector: ReplyCollector,
                             count: Int, maxSize: Int, host: String, port: UInt16,
                             modeName: String) -> String? {
        let sizes = [32, 200, 500, max(min(900, maxSize), 200),
                     min(1200, maxSize)]
        var sent: [Int: Data] = [:]
        let begin = Date()
        for seq in 0..<count {
            let size = max(sizes[seq % sizes.count], 8)
            let payload = sequencePayload(seq: seq, size: size)
            sent[seq] = payload
            if let error = transport.send(payload, host: host, port: port) {
                return "第 \(seq) 条发送失败: \(error.localizedDescription)"
            }
        }
        let sendElapsed = Date().timeIntervalSince(begin)

        let deadline = Date().addingTimeInterval(modeName == "datagram" ? 30 : 60)
        var received: [Int: Data] = [:]
        var duplicates = 0
        var orderViolations = 0
        var lastSeq = -1
        var outOfOrder = 0
        while received.count + duplicates < count, Date() < deadline {
            let remaining = max(0.2, min(2.0, deadline.timeIntervalSinceNow))
            guard let reply = collector.waitNext(timeout: remaining) else { break }
            guard reply.payload.count >= 4 else { continue }
            let bytes = [UInt8](reply.payload.prefix(4))
            let seq = Int(UInt32(bytes[0]) << 24 | UInt32(bytes[1]) << 16
                          | UInt32(bytes[2]) << 8 | UInt32(bytes[3]))
            guard let expected = sent[seq] else { continue }
            if received[seq] != nil {
                duplicates += 1
                continue
            }
            guard reply.payload == expected else {
                return "seq=\(seq) 回显内容不一致（期望 \(expected.count)B "
                    + "实际 \(reply.payload.count)B）"
            }
            if seq < lastSeq { orderViolations += 1 }
            if seq == lastSeq { outOfOrder += 1 }
            lastSeq = max(lastSeq, seq)
            received[seq] = reply.payload
        }
        let elapsed = Date().timeIntervalSince(begin)
        let lost = count - received.count
        let lossRate = Double(lost) / Double(count)
        print(String(format: "BULK count=%d received=%d lost=%d (%.2f%%) duplicates=%d "
                     + "order_violations=%d send=%.3fs total=%.3fs mode=%@",
                     count, received.count, lost, lossRate * 100, duplicates,
                     orderViolations, sendElapsed, elapsed, modeName))
        if received.count == 0 { return "一条回显都没收到" }
        if duplicates > 0 { return "出现重复回显 \(duplicates) 条" }
        if modeName == "udp-over-stream" {
            // 单向流是可靠流：必须全部按序收到。
            if lost != 0 { return "stream 模式丢包 \(lost) 条" }
            if orderViolations != 0 { return "stream 模式乱序 \(orderViolations) 条" }
        } else if lossRate > 0.02 {
            return "DATAGRAM 丢包率 \(String(format: "%.2f", lossRate * 100))% 超过 2%"
        }
        return nil
    }

    /// 同一条 QUIC 连接上开多个 UDP 关联（每个目标一条控制流），
    /// 验证服务端分配的 id 按关联路由，不会把回包投给别的关联。
    private static func multiAssociation(dialer: ShadowQUICDialer,
                                         count: Int,
                                         host: String, port: UInt16,
                                         modeName: String) -> String? {
        // 不动 main 里用过的 base transport：它已有一个读线程，再挂第二个会
        // 抢回包。这里全部新建，测完关闭。
        var transports: [UDPFlowTransport] = []
        for index in 0..<count {
            guard let transport = dialer.udpTransport(host: host, port: port,
                                                      queue: .global()) else {
                return "第 \(index) 个关联创建失败"
            }
            transports.append(transport)
        }
        var collectors: [ReplyCollector] = []
        for transport in transports {
            collectors.append(ReplyCollector(transport))
        }
        defer { for transport in transports { transport.close() } }
        let attempts = modeName == "datagram" ? 8 : 1
        for round in 0..<3 {
            for attempt in 1...attempts {
                var pending: [(Int, Data)] = []
                for (index, transport) in transports.enumerated() {
                    let payload = tagPayload(index: index, round: round, size: 64)
                    if let error = transport.send(payload, host: host, port: port) {
                        return "round=\(round) idx=\(index) 发送失败: "
                            + error.localizedDescription
                    }
                    pending.append((index, payload))
                }
                var received: [Int: Data] = [:]
                var mismatched = false
                for _ in 0..<transports.count {
                    for (index, payload) in pending where received[index] == nil {
                        guard let reply = collectors[index].waitNext(timeout: 0.5) else { continue }
                        received[index] = reply.payload
                        if reply.payload != payload { mismatched = true }
                        break
                    }
                }
                if mismatched { return "round=\(round) 回包与关联不匹配（串流）" }
                if received.count == transports.count {
                    print("PASS multi-association round=\(round) "
                        + "\(transports.count) 个关联各自收到自己的回包")
                    break
                }
                if attempt == attempts {
                    return "round=\(round) 只收到 \(received.count)/\(transports.count) 个关联的回包"
                }
            }
        }
        return nil
    }

    private static func tagPayload(index: Int, round: Int, size: Int) -> Data {
        var data = pattern(size: max(size, 8), seed: UInt8(truncatingIfNeeded: index &* 31 &+ round))
        data.replaceSubrange(0..<4, with: [UInt8(index), UInt8(round), 0xA5, 0x5A])
        return data
    }

    private static func parseSizes(_ raw: String) -> [Int] {
        raw.split(separator: ",").compactMap { Int($0.trimmingCharacters(in: .whitespaces)) }
            .filter { $0 > 0 }
    }

    private static func pattern(size: Int, seed: UInt8) -> Data {
        var data = Data(capacity: size)
        var value = UInt32(seed) &* 2654435761 &+ 1
        for _ in 0..<size {
            value = value &* 1664525 &+ 1013904223
            data.append(UInt8(truncatingIfNeeded: value >> 24))
        }
        return data
    }

    private static func sequencePayload(seq: Int, size: Int) -> Data {
        var data = pattern(size: size, seed: UInt8(truncatingIfNeeded: seq))
        let header = [UInt8((seq >> 24) & 0xFF), UInt8((seq >> 16) & 0xFF),
                      UInt8((seq >> 8) & 0xFF), UInt8(seq & 0xFF)]
        data.replaceSubrange(0..<4, with: header)
        return data
    }
}

/// 后台读线程：把阻塞的 `receive()` 变成带超时的队列。
private final class ReplyCollector: @unchecked Sendable {
    private let transport: UDPFlowTransport
    private let condition = NSCondition()
    private var replies: [(payload: Data, address: String)] = []
    private var ended = false

    init(_ transport: UDPFlowTransport) {
        self.transport = transport
        DispatchQueue.global().async { [weak self] in
            guard let self else { return }
            while true {
                guard let reply = self.transport.receive() else { break }
                self.condition.lock()
                self.replies.append(reply)
                self.condition.broadcast()
                self.condition.unlock()
            }
            self.condition.lock()
            self.ended = true
            self.condition.broadcast()
            self.condition.unlock()
        }
    }

    func waitNext(timeout: TimeInterval) -> (payload: Data, address: String)? {
        let deadline = Date().addingTimeInterval(timeout)
        condition.lock()
        while replies.isEmpty && !ended && Date() < deadline {
            _ = condition.wait(until: deadline)
        }
        if replies.isEmpty {
            condition.unlock()
            return nil
        }
        let reply = replies.removeFirst()
        condition.unlock()
        return reply
    }
}
