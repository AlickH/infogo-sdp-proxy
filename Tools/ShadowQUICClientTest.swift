import Foundation

/// ShadowQuic 原生客户端自检：JLS 握手 + TCP connect + 任意字节数回显。
///
/// 用法：shadowquic-selftest <server> <serverPort> <user> <pass> <target> <targetPort> <bytes>
/// 退出码：0 成功；1 参数/连接失败；2 回显/断言不一致；3 超时。
///
/// 环境变量（都可以不设）：
///   SQ_UP / SQ_DOWN / SQ_CC   Brutal 速率（如 "20 Mbps"）与拥塞控制
///   SQ_ZERO_RTT=1             开启 zero-rtt（配合 FLAME_SHADOWQUIC_SESSION_DIR）
///   SQ_SEED_TICKET=1          回显后等到 NewSessionTicket 落盘再退出
///   SQ_EXPECT_EARLY=accept|reject  断言第二次连接确实用了 0-RTT
@main
struct ShadowQUICClientTest {
    static func main() {
        setvbuf(stdout, nil, _IONBF, 0)
        let args = CommandLine.arguments
        guard args.count >= 8,
              UInt16(args[2]) != nil,
              let targetPort = UInt16(args[6]),
              let total = Int(args[7]), total >= 0 else {
            print("usage: shadowquic-selftest <server> <port> <user> <pass> <target> <targetPort> <bytes>")
            exit(1)
        }
        let environment = ProcessInfo.processInfo.environment
        var config: [String: String] = [
            "server": args[1], "port": args[2],
            "username": args[3], "password": args[4],
            "sni": "localhost",
        ]
        for (key, variable) in [("up", "SQ_UP"), ("down", "SQ_DOWN"),
                                ("congestion-controller", "SQ_CC")] {
            if let value = environment[variable], !value.isEmpty {
                config[key] = value
            }
        }
        if environment["SQ_ZERO_RTT"] == "1" { config["zero-rtt"] = "true" }
        guard ShadowQUICDialer.supports(config: config, maps: [:]) else {
            print("FAIL shadowquic supports() 拒绝了配置")
            exit(1)
        }
        let dialer = ShadowQUICDialer(name: "shadowquic-selftest", config: config)
        let queue = DispatchQueue(label: "shadowquic.selftest")
        let connected = DispatchSemaphore(value: 0)
        let box = Box<(ProxyStream?, Error?)>((nil, nil))
        dialer.connect(host: args[5], port: targetPort, queue: queue) { result in
            switch result {
            case .success(let stream): box.set((stream, nil))
            case .failure(let error): box.set((nil, error))
            }
            connected.signal()
        }
        if connected.wait(timeout: .now() + 20) == .timedOut {
            print("FAIL JLS/QUIC 握手超时")
            exit(3)
        }
        let (stream, error) = box.get()
        if let error {
            print("FAIL 连接失败: \(error)")
            exit(1)
        }
        guard let stream else {
            print("FAIL 连接失败: 没有流")
            exit(1)
        }

        var payload = Data()
        payload.reserveCapacity(total)
        for i in 0..<total { payload.append(UInt8(i % 251)) }

        var received = Data()
        received.reserveCapacity(total)
        let done = DispatchSemaphore(value: 0)
        let result = Box<Error?>(nil)

        func readMore() {
            stream.receive(maximumLength: 65536) { data, eof, error in
                if let error {
                    result.set(error)
                    done.signal()
                    return
                }
                if let data { received.append(data) }
                if eof || received.count >= payload.count {
                    done.signal()
                    return
                }
                readMore()
            }
        }
        readMore()

        let start = DispatchTime.now()
        var offset = 0
        func sendMore() {
            if offset >= payload.count {
                stream.finishSend()
                return
            }
            let end = min(offset + 65536, payload.count)
            let chunk = payload.subdata(in: offset..<end)
            offset = end
            stream.send(chunk) { error in
                if let error {
                    result.set(error)
                    done.signal()
                    return
                }
                sendMore()
            }
        }
        sendMore()

        if done.wait(timeout: .now() + 60) == .timedOut {
            print("FAIL 回显超时（收到 \(received.count)/\(payload.count) 字节）")
            stream.cancel()
            exit(3)
        }
        let elapsed = Double(DispatchTime.now().uptimeNanoseconds
            - start.uptimeNanoseconds) / 1_000_000_000
        if let error = result.get() {
            print("FAIL 传输失败: \(error)")
            stream.cancel()
            exit(1)
        }
        guard received == payload else {
            print("FAIL 回显不一致（收到 \(received.count)/\(payload.count) 字节）")
            stream.cancel()
            exit(2)
        }

        if environment["SQ_SEED_TICKET"] == "1" {
            var waited = 0.0
            while dialer.statisticsSnapshot()?.sessionTicketsReceived ?? 0 == 0,
                  waited < 5 {
                Thread.sleep(forTimeInterval: 0.05)
                waited += 0.05
            }
            let tickets = dialer.statisticsSnapshot()?.sessionTicketsReceived ?? 0
            guard tickets > 0 else {
                print("FAIL 没有收到 NewSessionTicket")
                stream.cancel()
                exit(2)
            }
            print("TICKET \(tickets)")
        }

        if let expected = environment["SQ_EXPECT_EARLY"], !expected.isEmpty {
            guard let stats = dialer.statisticsSnapshot() else {
                print("FAIL 拿不到连接统计")
                stream.cancel()
                exit(2)
            }
            print(String(format: "STATS resumed=%d offered=%d accepted=%d "
                         + "rejected=%d early_bytes=%d tickets=%d",
                         stats.sessionResumed ? 1 : 0,
                         stats.earlyDataOffered ? 1 : 0,
                         stats.earlyDataAccepted ? 1 : 0,
                         stats.earlyDataRejected ? 1 : 0,
                         stats.earlyDataBytesSent,
                         stats.sessionTicketsReceived))
            guard stats.sessionResumed, stats.earlyDataOffered,
                  stats.earlyDataBytesSent > 0 else {
                print("FAIL 第二次连接没有用 0-RTT（resumed=\(stats.sessionResumed) "
                    + "offered=\(stats.earlyDataOffered) "
                    + "early_bytes=\(stats.earlyDataBytesSent)）")
                stream.cancel()
                exit(2)
            }
            switch expected {
            case "accept":
                guard stats.earlyDataAccepted, !stats.earlyDataRejected else {
                    print("FAIL 期望 0-RTT 被接受，实际被拒绝")
                    stream.cancel()
                    exit(2)
                }
            case "reject":
                guard stats.earlyDataRejected, !stats.earlyDataAccepted else {
                    print("FAIL 期望 0-RTT 被拒绝，实际被接受")
                    stream.cancel()
                    exit(2)
                }
            default:
                print("FAIL 未知 SQ_EXPECT_EARLY=\(expected)")
                stream.cancel()
                exit(1)
            }
        }

        let stats = dialer.statisticsSnapshot()
        print(String(format: "STATS cc=%@ pacing_rate=%.0f ack_rate=%.3f "
                     + "elapsed=%.3f bytes=%d",
                     stats?.congestionControl ?? "?",
                     stats?.pacingRate ?? 0,
                     stats?.ackRate ?? 0,
                     elapsed, received.count))
        stream.cancel()
        dialer.cancel()
        print("PASS shadowquic JLS + TCP \(payload.count)B 回显一致")
        exit(0)
    }
}

private final class Box<T>: @unchecked Sendable {
    private let lock = NSLock()
    private var value: T
    init(_ value: T) { self.value = value }
    func get() -> T { lock.lock(); defer { lock.unlock() }; return value }
    func set(_ newValue: T) { lock.lock(); value = newValue; lock.unlock() }
}
