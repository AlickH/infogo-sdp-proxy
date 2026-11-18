import Foundation
import Network

/// ss + ShadowTLS v3 的端到端自检探针。
///
/// 环境变量：SS_HOST / SS_PORT / SS_PASSWORD / ECHO_HOST / ECHO_PORT /
/// SHADOWTLS_HOST / SHADOWTLS_PASSWORD / SIZES。
/// 走生产路径 `ShadowsocksDialer.connect`，验证 ShadowTLS 记录层后
/// SS 的 salt/帧仍能端到端回显。
@main
struct ShadowTLSSelfTest {
    static let cipher = "aes-128-gcm"

    static func main() {
        setvbuf(stdout, nil, _IONBF, 0)
        let env = ProcessInfo.processInfo.environment
        guard let ssPort = UInt16(env["SS_PORT"] ?? ""),
              let echoPort = UInt16(env["ECHO_PORT"] ?? "") else {
            print("缺少 SS_PORT / ECHO_PORT")
            exit(2)
        }
        let password = env["SS_PASSWORD"] ?? "kcptun-selftest-pass"

        do {
            let dialer = makeDialer(ssPort: ssPort, password: password)
            let sizes = (env["SIZES"] ?? "8192,65536,1048576")
                .split(separator: ",").compactMap { Int($0) }
            for size in sizes {
                let elapsed = try echo(dialer: dialer, echoPort: echoPort, size: size)
                print(String(format: "PASS shadowtls size=%d elapsed_ms=%.1f", size, elapsed))
            }
            exit(0)
        } catch {
            print("FAIL \(error.localizedDescription)")
            exit(1)
        }
    }

    // MARK: - 配置

    static func makeDialer(ssPort: UInt16, password: String) -> ShadowsocksDialer {
        let env = ProcessInfo.processInfo.environment
        let host = env["SS_HOST"] ?? "127.0.0.1"
        var config: [String: String] = [
            "server": host,
            "port": String(ssPort),
            "cipher": cipher,
            "password": password,
        ]
        if env["NO_PLUGIN"] != "1" {
            config["plugin"] = "shadow-tls"
            if (env["SHADOWTLS_SKIP_VERIFY"] ?? "1") != "0" {
                config["skip-cert-verify"] = "true"
            }
        }
        // skip-cert-verify 默认 true 保持旧用例；=0 时走真实目标站点证书链 +
        // SNI 主机名校验（shadow-tls 的 plain TLS 握手）。
        let skipVerify = (env["SHADOWTLS_SKIP_VERIFY"] ?? "1") != "0"
        var opts: [String: String] = [
            "host": env["SHADOWTLS_HOST"] ?? "www.apple.com",
            "password": env["SHADOWTLS_PASSWORD"] ?? "shadowpass",
            "version": env["SHADOWTLS_VERSION"] ?? "3",
        ]
        opts["skip-cert-verify"] = skipVerify ? "true" : "false"
        return ShadowsocksDialer(name: "shadowtls-selftest", config: config,
                                 maps: ["plugin-opts": opts])
    }

    // MARK: - 回显

    static func echo(dialer: ShadowsocksDialer, echoPort: UInt16,
                     size: Int) throws -> Double {
        // send / receive / 建链必须共用同一条串行队列（生产里 NativeRelay
        // 就是这么用的）；ShadowsocksStream 的 pump 状态不是线程安全的。
        let queue = DispatchQueue(label: "kcptun.selftest.conn")
        let stream = try connect(dialer: dialer, host: ProcessInfo.processInfo.environment["ECHO_HOST"] ?? "127.0.0.1", port: echoPort,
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
