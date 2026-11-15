import Foundation
import Network

/// ss over kcptun 的端到端自检探针。
///
/// 环境变量由 `scripts/run-kcptun-selftest.sh` 注入：
///
///     SS_PORT / SS_PASSWORD / ECHO_PORT
///     KCP_PORT / KCP_KEY / KCP_CRYPT
///     MODE=basic|timing|negative
///     RUN=direct|kcptun         （timing 模式）
///
/// 走的是生产路径 `ShadowsocksDialer.connect`，不是单独的 KCP 客户端：
/// ss 的 salt/帧头必须原样经过 kcptun 隧道，才能证明 ss 与 kcptun 真的串起来了。
@main
struct KCPTunSelfTest {
    static let cipher = "aes-256-gcm"

    static func main() {
        setvbuf(stdout, nil, _IONBF, 0)
        let env = ProcessInfo.processInfo.environment
        guard let ssPort = UInt16(env["SS_PORT"] ?? ""),
              let echoPort = UInt16(env["ECHO_PORT"] ?? "") else {
            print("缺少 SS_PORT / ECHO_PORT")
            exit(2)
        }
        let password = env["SS_PASSWORD"] ?? "kcptun-selftest-pass"
        let mode = env["MODE"] ?? "basic"

        do {
            switch mode {
            case "basic":
                guard let kcpPort = UInt16(env["KCP_PORT"] ?? "") else {
                    print("缺少 KCP_PORT")
                    exit(2)
                }
                let dialer = makeDialer(ssPort: ssPort, kcpPort: kcpPort,
                                        crypt: env["KCP_CRYPT"] ?? "aes",
                                        key: env["KCP_KEY"] ?? "kcptun-selftest",
                                        password: password)
                let sizes = (env["SIZES"] ?? "64,65536,1048576")
                    .split(separator: ",").compactMap { Int($0) }
                for size in sizes {
                    let elapsed = try echo(dialer: dialer, echoPort: echoPort, size: size)
                    print(String(format: "PASS basic size=%d elapsed_ms=%.1f", size, elapsed))
                }
                exit(0)

            case "timing":
                let run = env["RUN"] ?? "kcptun"
                let dialer: ShadowsocksDialer
                if run == "direct" {
                    dialer = makeDialer(ssPort: ssPort, kcpPort: nil, crypt: "aes",
                                        key: "", password: password)
                } else {
                    guard let kcpPort = UInt16(env["KCP_PORT"] ?? "") else {
                        print("缺少 KCP_PORT")
                        exit(2)
                    }
                    dialer = makeDialer(ssPort: ssPort, kcpPort: kcpPort,
                                        crypt: env["KCP_CRYPT"] ?? "aes",
                                        key: env["KCP_KEY"] ?? "kcptun-selftest",
                                        password: password)
                }
                for index in 1...3 {
                    let elapsed = try echo(dialer: dialer, echoPort: echoPort,
                                            size: 1024 * 1024)
                    print(String(format: "RESULT run=%@ round=%d elapsed_ms=%.1f",
                                 run, index, elapsed))
                }
                exit(0)

            case "raw":
                guard let kcpPort = UInt16(env["KCP_PORT"] ?? "") else {
                    print("缺少 KCP_PORT")
                    exit(2)
                }
                let config = makeKCPConfig(kcpPort: kcpPort,
                                           crypt: env["KCP_CRYPT"] ?? "aes",
                                           key: env["KCP_KEY"] ?? "kcptun-selftest")
                let options = try KCPTunOptions.from(config: config, maps: [:])
                let queue = DispatchQueue(label: "kcptun.raw.selftest")
                let stream = KCPTunStream(options: options, queue: queue)
                let started = DispatchSemaphore(value: 0)
                let startBox = LockedBox<Error?>()
                stream.start { error in
                    startBox.set(error)
                    started.signal()
                }
                guard started.wait(timeout: .now() + 15) == .success else {
                    throw ProbeError("KCPTunStream.start 超时")
                }
                if let error = startBox.get() ?? nil { throw error }
                defer { stream.cancel() }
                for index in 1...3 {
                    let payload = pattern(1024 * 1024)
                    let start = DispatchTime.now()
                    try EchoJob(stream: stream, payload: payload, queue: queue).run()
                    let elapsed = DispatchTime.now().uptimeNanoseconds
                        - start.uptimeNanoseconds
                    print(String(format: "RESULT run=raw round=%d elapsed_ms=%.1f",
                                 index, Double(elapsed) / 1_000_000))
                }
                exit(0)

            case "negative":
                try negative(ssPort: ssPort, echoPort: echoPort, password: password, env: env)
                exit(0)

            default:
                print("未知 MODE=\(mode)")
                exit(2)
            }
        } catch {
            print("FAIL \(error.localizedDescription)")
            exit(1)
        }
    }

    // MARK: - 配置

    static func makeDialer(ssPort: UInt16, kcpPort: UInt16?, crypt: String,
                           key: String, password: String) -> ShadowsocksDialer {
        var config: [String: String] = [
            "server": "127.0.0.1",
            "port": String(ssPort),
            "cipher": cipher,
            "password": password,
        ]
        if let kcpPort {
            config["plugin"] = "kcptun"
            config["kcptun-server"] = "127.0.0.1:\(kcpPort)"
            config["kcptun-key"] = key
            config["kcptun-crypt"] = crypt
            config["kcptun-mode"] = "fast3"
        }
        return ShadowsocksDialer(name: "kcptun-selftest", config: config)
    }


    static func makeKCPConfig(kcpPort: UInt16, crypt: String,
                              key: String) -> [String: String] {
        [
            "plugin": "kcptun",
            "kcptun-server": "127.0.0.1:\(kcpPort)",
            "kcptun-key": key,
            "kcptun-crypt": crypt,
            "kcptun-mode": "fast3",
        ]
    }

    // MARK: - 回显

    static func echo(dialer: ShadowsocksDialer, echoPort: UInt16,
                     size: Int) throws -> Double {
        // send / receive / 建链必须共用同一条串行队列（生产里 NativeRelay
        // 就是这么用的）；ShadowsocksStream 的 pump 状态不是线程安全的。
        let queue = DispatchQueue(label: "kcptun.selftest.conn")
        let stream = try connect(dialer: dialer, host: "127.0.0.1", port: echoPort,
                                 queue: queue)
        defer { stream.cancel() }
        let payload = pattern(size)
        let start = DispatchTime.now()
        try EchoJob(stream: stream, payload: payload, queue: queue).run()
        let elapsed = DispatchTime.now().uptimeNanoseconds - start.uptimeNanoseconds
        return Double(elapsed) / 1_000_000
    }

    static func connect(dialer: ShadowsocksDialer, host: String,
                        port: UInt16,
                        queue: DispatchQueue) throws -> ProxyStream {
        let box = LockedBox<Result<ProxyStream, Error>>()
        let sem = DispatchSemaphore(value: 0)
        dialer.connect(host: host, port: port, queue: queue) { result in
            box.set(result)
            sem.signal()
        }
        guard sem.wait(timeout: .now() + 25) == .success,
              let result = box.get() else {
            throw ProbeError("连接超时")
        }
        return try result.get()
    }

    /// 确定性伪随机载荷：长度不同内容也不同，便于定位截断/错位。
    static func pattern(_ size: Int) -> Data {
        var state: UInt32 = 0x1234_5678
        var out = Data(capacity: size)
        for _ in 0..<size {
            state = state &* 1_664_525 &+ 1_013_904_223
            out.append(UInt8((state >> 16) & 0xff))
        }
        return out
    }

    // MARK: - 负向

    static func negative(ssPort: UInt16, echoPort: UInt16, password: String,
                         env: [String: String]) throws {
        guard let kcpPort = UInt16(env["KCP_PORT"] ?? "") else {
            print("缺少 KCP_PORT")
            exit(2)
        }

        // 1) 错误 key：CRC 全部对不上，表现为握手超时。
        let wrong = makeDialer(ssPort: ssPort, kcpPort: kcpPort, crypt: "aes",
                               key: "definitely-the-wrong-key", password: password)
        do {
            _ = try connect(dialer: wrong, host: "127.0.0.1", port: echoPort,
                            queue: DispatchQueue(label: "negative.wrong"))
            print("FAIL 错误 key 竟然连上了")
            exit(1)
        } catch {
            print("PASS negative wrong-key: \(error.localizedDescription)")
        }

        // 2) 对端不是 kcptun（把 ss 的 TCP 端口当 kcptun 端口）：
        //    UDP 打到一个没有 UDP 监听者的端口，收不到合法 KCP 包。
        let notKCP = makeDialer(ssPort: ssPort, kcpPort: ssPort, crypt: "aes",
                                key: env["KCP_KEY"] ?? "kcptun-selftest",
                                password: password)
        do {
            _ = try connect(dialer: notKCP, host: "127.0.0.1", port: echoPort,
                            queue: DispatchQueue(label: "negative.notkcp"))
            print("FAIL 非 kcptun 对端竟然连上了")
            exit(1)
        } catch {
            print("PASS negative not-kcptun: \(error.localizedDescription)")
        }

        // 3) 不支持的 crypt：配置阶段就要明确报错，不能硬连。
        let badCrypt = makeDialer(ssPort: ssPort, kcpPort: kcpPort, crypt: "salsa20",
                                  key: env["KCP_KEY"] ?? "kcptun-selftest",
                                  password: password)
        do {
            _ = try connect(dialer: badCrypt, host: "127.0.0.1", port: echoPort,
                            queue: DispatchQueue(label: "negative.badcrypt"))
            print("FAIL 不支持的 crypt 竟然没报错")
            exit(1)
        } catch {
            print("PASS negative bad-crypt: \(error.localizedDescription)")
        }
    }
}

private struct ProbeError: LocalizedError {
    let message: String
    init(_ message: String) { self.message = message }
    var errorDescription: String? { "自检失败：\(message)" }
}

/// 线程安全的单值盒子（只保留第一次写入）。
private final class LockedBox<T>: @unchecked Sendable {
    private let lock = NSLock()
    private var value: T?

    func set(_ newValue: T) {
        lock.lock()
        if value == nil { value = newValue }
        lock.unlock()
    }

    func get() -> T? {
        lock.lock(); defer { lock.unlock() }
        return value
    }
}

/// 一边发一边收（转发层的真实用法），否则 1MB 会因 smux 流控互相等死。
///
/// 所有 send/receive 都排在同一条串行队列上，与 `NativeRelay` 一致——
/// `ShadowsocksStream` 不保证 send 与 receive 能从不同线程并发调用，
/// 用两个线程硬灌会得到假的 AEAD 失败。
private final class EchoJob: @unchecked Sendable {
    private let stream: ProxyStream
    private let payload: Data
    private let queue: DispatchQueue

    private var sendOffset = 0
    private var received = Data()
    private var receiveDone = false
    private var failure: Error?
    private var finished = false
    private var completion: (() -> Void)?

    init(stream: ProxyStream, payload: Data, queue: DispatchQueue) {
        self.stream = stream
        self.payload = payload
        self.queue = queue
    }

    func run() throws {
        let sem = DispatchSemaphore(value: 0)
        queue.async {
            self.completion = { sem.signal() }
            self.pumpSend()
            self.pumpReceive()
            self.queue.asyncAfter(deadline: .now() + 60) {
                guard !self.finished else { return }
                self.record(ProbeError("回显 \(self.payload.count) 字节超时"))
            }
        }
        guard sem.wait(timeout: .now() + 70) == .success else {
            throw ProbeError("回显 \(payload.count) 字节超时")
        }
        if let failure { throw failure }
        guard received.count == payload.count else {
            throw ProbeError("回显长度 \(received.count) != \(payload.count)")
        }
        guard received == payload else {
            throw ProbeError("回显内容不一致")
        }
    }

    private func pumpSend() {
        guard failure == nil, sendOffset < payload.count else { return }
        let count = min(64 * 1024, payload.count - sendOffset)
        let chunk = payload.subdata(in: sendOffset..<(sendOffset + count))
        stream.send(chunk) { [weak self] error in
            guard let self else { return }
            self.queue.async {
                guard self.failure == nil else { return }
                if let error {
                    self.record(error)
                    return
                }
                self.sendOffset += count
                self.pumpSend()
                self.checkDone()
            }
        }
    }

    private func pumpReceive() {
        guard failure == nil, !receiveDone else { return }
        stream.receive(maximumLength: 64 * 1024) { [weak self] data, isDone, error in
            guard let self else { return }
            self.queue.async {
                guard self.failure == nil else { return }
                if let error {
                    self.record(error)
                    return
                }
                if let data, !data.isEmpty { self.received.append(data) }
                if isDone {
                    self.receiveDone = true
                    if self.received.count < self.payload.count {
                        self.record(ProbeError("回显提前结束"))
                    }
                } else if self.received.count >= self.payload.count {
                    self.receiveDone = true
                } else {
                    self.pumpReceive()
                }
                self.checkDone()
            }
        }
    }

    private func checkDone() {
        guard !finished, sendOffset == payload.count, receiveDone else { return }
        finished = true
        let callback = completion
        completion = nil
        callback?()
    }

    private func record(_ error: Error) {
        guard failure == nil else { return }
        failure = error
        guard !finished else { return }
        finished = true
        let callback = completion
        completion = nil
        callback?()
    }
}
