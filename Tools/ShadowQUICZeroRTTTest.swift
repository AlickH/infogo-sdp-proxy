import Foundation

/// ShadowQuic JLS 0-RTT 自检。
///
/// 用法：shadowquic-zerortt <server> <serverPort> <user> <pass> <target> <targetPort> <bytes>
/// 环境变量：
///   SQ_PHASE=seed|resume|both   seed 只写缓存；resume 只用缓存；both 同进程两轮
///   SQ_EXPECT_EARLY=accept|reject  resume 阶段断言服务端是否接受 0-RTT
///   FLAME_SHADOWQUIC_SESSION_DIR   session ticket 落盘目录（两次连接共享）
///
/// 退出码：0 成功；1 参数/连接失败；2 断言/回显不一致；3 超时。
@main
struct ShadowQUICZeroRTTTest {
    static func main() {
        setvbuf(stdout, nil, _IONBF, 0)
        let environment = ProcessInfo.processInfo.environment
        let args = CommandLine.arguments
        guard args.count >= 8,
              let serverPort = UInt16(args[2]),
              let targetPort = UInt16(args[6]),
              let bytes = Int(args[7]), bytes > 0,
              let phase = environment["SQ_PHASE"], ["seed", "resume", "both"].contains(phase) else {
            print("usage: SQ_PHASE=seed|resume|both shadowquic-zerortt "
                + "<server> <port> <user> <pass> <target> <targetPort> <bytes>")
            exit(1)
        }
        let config: [String: String] = [
            "server": args[1], "port": args[2],
            "username": args[3], "password": args[4],
            "sni": "localhost", "zero-rtt": "true",
        ]
        guard ShadowQUICDialer.supports(config: config, maps: [:]) else {
            print("FAIL shadowquic supports() 拒绝了 zero-rtt 配置")
            exit(1)
        }
        let target = (host: args[5], port: targetPort)
        let expect = environment["SQ_EXPECT_EARLY"] ?? ""

        if phase == "seed" || phase == "both" {
            guard runRound(config: config, target: target, bytes: bytes,
                           seed: true, expect: "") else {
                exit(2)
            }
        }
        if phase == "resume" || phase == "both" {
            guard runRound(config: config, target: target, bytes: bytes,
                           seed: false, expect: expect) else {
                exit(2)
            }
        }
        print("PASS shadowquic 0-RTT phase=\(phase) expect=\(expect.isEmpty ? "-" : expect)")
        exit(0)
    }

    /// 一条独立连接：seed 等 ticket 落盘；resume 断言 0-RTT 统计并回显。
    private static func runRound(config: [String: String],
                                 target: (host: String, port: UInt16),
                                 bytes: Int, seed: Bool, expect: String) -> Bool {
        let dialer = ShadowQUICDialer(name: "shadowquic-zerortt", config: config)
        let queue = DispatchQueue(label: "shadowquic.zerortt")
        let connected = DispatchSemaphore(value: 0)
        let box = Box<(ProxyStream?, Error?)>((nil, nil))
        dialer.connect(host: target.host, port: target.port, queue: queue) { result in
            switch result {
            case .success(let stream): box.set((stream, nil))
            case .failure(let error): box.set((nil, error))
            }
            connected.signal()
        }
        if connected.wait(timeout: .now() + 20) == .timedOut {
            print("FAIL \(seed ? "seed" : "resume") 连接超时")
            return false
        }
        let (stream, error) = box.get()
        if let error {
            print("FAIL \(seed ? "seed" : "resume") 连接失败: \(error)")
            return false
        }
        guard let stream else {
            print("FAIL \(seed ? "seed" : "resume") 没有流")
            return false
        }

        var payload = Data()
        payload.reserveCapacity(bytes)
        for index in 0..<bytes { payload.append(UInt8(index % 251)) }
        var received = Data()
        let done = DispatchSemaphore(value: 0)
        let result = Box<Error?>(nil)

        func readMore() {
            stream.receive(maximumLength: 65536) { data, eof, error in
                if let error {
                    result.set(error); done.signal(); return
                }
                if let data { received.append(data) }
                if eof || received.count >= payload.count {
                    done.signal(); return
                }
                readMore()
            }
        }
        readMore()

        let started = DispatchTime.now()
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
                    result.set(error); done.signal(); return
                }
                sendMore()
            }
        }
        sendMore()

        if done.wait(timeout: .now() + 60) == .timedOut {
            print("FAIL \(seed ? "seed" : "resume") 回显超时（\(received.count)/\(bytes)B）")
            stream.cancel()
            return false
        }
        let elapsed = Double(DispatchTime.now().uptimeNanoseconds
            - started.uptimeNanoseconds) / 1_000_000_000
        if let error = result.get() {
            print("FAIL \(seed ? "seed" : "resume") 传输失败: \(error)")
            stream.cancel()
            return false
        }
        guard received == payload else {
            print("FAIL \(seed ? "seed" : "resume") 回显不一致"
                + "（收到 \(received.count)/\(bytes)B）")
            stream.cancel()
            return false
        }

        guard let stats = dialer.statisticsSnapshot() else {
            print("FAIL 拿不到连接统计")
            stream.cancel()
            return false
        }

        if seed {
            var waited = 0.0
            while dialer.statisticsSnapshot()?.sessionTicketsReceived ?? 0 == 0,
                  waited < 5 {
                Thread.sleep(forTimeInterval: 0.02)
                waited += 0.02
            }
            let tickets = dialer.statisticsSnapshot()?.sessionTicketsReceived ?? 0
            guard tickets > 0 else {
                print("FAIL 第一条连接没有收到 NewSessionTicket")
                stream.cancel()
                return false
            }
            print(String(format: "SEED tickets=%d elapsed=%.3fs", tickets, elapsed))
            stream.cancel()
            dialer.cancel()
            // 给缓存落盘/连接拆除留一点时间，再开第二条连接。
            Thread.sleep(forTimeInterval: 0.2)
            return true
        }

        print(String(format: "RESUME resumed=%d offered=%d accepted=%d "
                     + "rejected=%d early_bytes=%d elapsed=%.3fs",
                     stats.sessionResumed ? 1 : 0,
                     stats.earlyDataOffered ? 1 : 0,
                     stats.earlyDataAccepted ? 1 : 0,
                     stats.earlyDataRejected ? 1 : 0,
                     stats.earlyDataBytesSent, elapsed))
        stream.cancel()
        dialer.cancel()
        guard stats.earlyDataOffered, stats.earlyDataBytesSent > 0 else {
            print("FAIL 第二条连接没有用 0-RTT（offered=\(stats.earlyDataOffered) "
                + "early_bytes=\(stats.earlyDataBytesSent)）")
            return false
        }
        switch expect {
        case "accept":
            guard stats.sessionResumed else {
                print("FAIL 期望恢复会话，实际没有")
                return false
            }
            guard stats.earlyDataAccepted, !stats.earlyDataRejected else {
                print("FAIL 期望 0-RTT 被接受，实际被拒绝")
                return false
            }
        case "reject":
            guard stats.sessionResumed else {
                print("FAIL 期望恢复会话，实际没有")
                return false
            }
            guard stats.earlyDataRejected, !stats.earlyDataAccepted else {
                print("FAIL 期望 0-RTT 被拒绝，实际被接受")
                return false
            }
        case "reject-noresume":
            // 服务端换了 ticket key：PSK 解不开，只能做完整握手；客户端仍须
            // 发现早数据被拒并把数据按 1-RTT 重发。
            guard !stats.sessionResumed else {
                print("FAIL 换 ticket key 后不应恢复会话")
                return false
            }
            guard stats.earlyDataRejected, !stats.earlyDataAccepted else {
                print("FAIL 期望 0-RTT 被拒绝，实际被接受")
                return false
            }
        default:
            print("FAIL resume 阶段缺少 SQ_EXPECT_EARLY=accept|reject|reject-noresume")
            return false
        }
        return true
    }
}

private final class Box<T>: @unchecked Sendable {
    private let lock = NSLock()
    private var value: T
    init(_ value: T) { self.value = value }
    func get() -> T { lock.lock(); defer { lock.unlock() }; return value }
    func set(_ newValue: T) { lock.lock(); value = newValue; lock.unlock() }
}
