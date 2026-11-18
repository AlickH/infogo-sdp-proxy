import Foundation
import CryptoKit

/// Snell 原生拨号器的本机端到端自检（真实 snell 服务端）。
///
/// 环境变量：
///   SNELL_SERVER SNELL_PORT SNELL_PSK SNELL_VERSION SNELL_MODE
///   SNELL_OBFS SNELL_OBFS_HOST（v1–v3 的 simple-obfs：http / tls）
///
/// 覆盖：请求头、Argon2id 密钥派生、v1 ChaCha20-Poly1305 / v2-v5 AES-128-GCM
/// 的帧收发、半关闭、64B 与 1MB 回显。SNELL_MODE 只对 v6 有意义（unshaped）。
///
/// UDP-over-TCP（CommandUDP）由 `run-snell-udp-selftest.sh` 单独覆盖。

let server = selftestEnv("SNELL_SERVER", "127.0.0.1")
let port = UInt16(selftestEnv("SNELL_PORT")) ?? 0
let psk = selftestEnv("SNELL_PSK", "testpass")
let version = Int(selftestEnv("SNELL_VERSION", "4")) ?? 4
let mode = selftestEnv("SNELL_MODE")
let obfs = selftestEnv("SNELL_OBFS")
let obfsHost = selftestEnv("SNELL_OBFS_HOST", "bing.com")
/// 大流量/半关闭回归：设置后只跑该用例（字节数），覆盖并发收发与 finishSend。
let flowSize = Int(selftestEnv("SNELL_FLOW_SIZE")) ?? 0

nonisolated(unsafe) var dialer: SnellDialer!
nonisolated(unsafe) var echo: EchoServers!
let queue = DispatchQueue(label: "snell.selftest")

func dialEcho(_ label: String) -> ProxyStream {
    let semaphore = DispatchSemaphore(value: 0)
    let box = LockedBox<Result<ProxyStream, Error>>()
    dialer.connect(host: "127.0.0.1", port: echo.tcpPort, queue: queue) { value in
        box.set(value)
        semaphore.signal()
    }
    guard semaphore.wait(timeout: .now() + 15) == .success else {
        selftestFail("\(label): 拨号超时")
    }
    guard let result = box.value else { selftestFail("\(label): 没有结果") }
    switch result {
    case .success(let stream):
        return stream
    case .failure(let error):
        selftestFail("\(label): \(error)")
    }
}

func roundTrip(_ label: String, size: Int) {
    let stream = dialEcho(label)
    defer { stream.cancel() }
    var payload = Data(count: size)
    payload.withUnsafeMutableBytes { raw in
        for i in 0..<raw.count { raw[i] = UInt8((i &* 131 &+ 17) & 0xff) }
    }
    let started = selftestNow()
    if let error = sendAll(stream, payload) { selftestFail("\(label): 发送失败 \(error)") }
    guard let echoed = readExactly(stream, size) else { selftestFail("\(label): 读回失败") }
    guard echoed == payload else { selftestFail("\(label): 回显不一致") }
    let elapsed = Double(selftestNow() - started) / 1_000_000_000
    let digest = SHA256.hash(data: echoed)
    print("PASS \(label) v\(version) \(size) 字节 双向 "
          + "\(String(format: "%.2f", elapsed))s "
          + "sha256=\(digest.compactMap { String(format: "%02x", $0) }.joined().prefix(16))")
}

/// 大流量 + 半关闭回归。
///
/// 不能「先发完再读」：8MB 会把 TCP/代理窗口填满，echo 服务端写回也阻塞，
/// 双方互等就死锁。这里发送放独立线程、主线程同时收；发完调用 finishSend
/// 半关闭，收齐回显后再确认服务端确实关闭（done=true），验证 Snell 的
/// 半关闭语义没有把连接提前拆掉、也没有把尾部数据丢掉。
func flowRoundTrip(_ label: String, size: Int) {
    let stream = dialEcho(label)
    defer { stream.cancel() }
    var payload = Data(count: size)
    payload.withUnsafeMutableBytes { raw in
        for i in 0..<raw.count { raw[i] = UInt8((i &* 131 &+ 17) & 0xff) }
    }
    let sendError = LockedBox<Error>()
    let senderDone = DispatchSemaphore(value: 0)
    Thread.detachNewThread {
        defer { senderDone.signal() }
        let chunk = 64 * 1024
        var offset = 0
        while offset < payload.count {
            let take = min(chunk, payload.count - offset)
            let piece = payload.subdata(in: offset..<(offset + take))
            let semaphore = DispatchSemaphore(value: 0)
            let box = LockedBox<Error>()
            stream.send(piece) { error in
                if let error { box.set(error) }
                semaphore.signal()
            }
            if semaphore.wait(timeout: .now() + 60) == .timedOut {
                sendError.set(DialerError.transport("发送超时")); return
            }
            if let failure = box.value { sendError.set(failure); return }
            offset += take
        }
        stream.finishSend()
    }

    let started = selftestNow()
    var received = Data()
    while received.count < size {
        if let failure = sendError.value {
            selftestFail("\(label): 发送失败 \(failure)")
        }
        let semaphore = DispatchSemaphore(value: 0)
        let dataBox = LockedBox<Data>()
        let doneBox = LockedBox<Bool>()
        let errorBox = LockedBox<Error>()
        stream.receive(maximumLength: min(64 * 1024, size - received.count)) {
            data, done, error in
            if let data { dataBox.set(data) }
            doneBox.set(done)
            if let error { errorBox.set(error) }
            semaphore.signal()
        }
        if semaphore.wait(timeout: .now() + 60) == .timedOut {
            selftestFail("\(label): 接收超时（收到 \(received.count)/\(size)）")
        }
        if let failure = errorBox.value {
            selftestFail("\(label): 接收失败 \(failure)")
        }
        if let data = dataBox.value, !data.isEmpty { received.append(data) }
        if doneBox.value == true, received.count < size {
            selftestFail("\(label): 对端提前关闭（收到 \(received.count)/\(size)）")
        }
    }
    guard received == payload else { selftestFail("\(label): 回显不一致") }
    // 半关闭：写完侧关闭后，服务端应当把回显发完再关闭连接。
    var sawEOF = false
    let deadline = DispatchTime.now() + .seconds(10)
    while !sawEOF && DispatchTime.now() < deadline {
        let semaphore = DispatchSemaphore(value: 0)
        let doneBox = LockedBox<Bool>()
        stream.receive(maximumLength: 1) { _, done, _ in
            doneBox.set(done)
            semaphore.signal()
        }
        if semaphore.wait(timeout: .now() + 3) == .timedOut { break }
        sawEOF = doneBox.value == true
    }
    guard sawEOF else { selftestFail("\(label): 半关闭后服务端没有关闭连接") }
    _ = senderDone.wait(timeout: .now() + 5)
    let elapsed = Double(selftestNow() - started) / 1_000_000_000
    let digest = SHA256.hash(data: received)
    print("PASS \(label) v\(version) \(size) 字节 并发收发 + 半关闭 "
          + "\(String(format: "%.2f", elapsed))s "
          + "sha256=\(digest.compactMap { String(format: "%02x", $0) }.joined().prefix(16))")
}

@main
struct SnellNativeSelfTest {
    static func main() {
        signal(SIGPIPE, SIG_IGN)
        guard port > 0, !psk.isEmpty, (1...6).contains(version) else {
            selftestFail("SNELL_PORT / SNELL_PSK / SNELL_VERSION 无效")
        }
        echo = EchoServers()
        defer { echo.stop() }

        var config: [String: String] = [
            "server": server, "port": String(port),
            "psk": psk, "version": String(version),
        ]
        if !mode.isEmpty { config["mode"] = mode }
        if !obfs.isEmpty {
            config["obfs"] = obfs
            config["obfs-host"] = obfsHost
        }
        dialer = SnellDialer(name: "selftest", config: config)

        print("=== snell v\(version)\(mode.isEmpty ? "" : " mode=\(mode)")\(obfs.isEmpty ? "" : " obfs=\(obfs)") "
              + "TCP echo=\(echo.tcpPort) ===")
        if flowSize > 0 {
            flowRoundTrip("TCP 大流量", size: flowSize)
            print("PASS snell v\(version) 大流量/半关闭（\(flowSize) 字节）")
            exit(0)
        }
        roundTrip("TCP 小包", size: 64)
        roundTrip("TCP 1MB", size: 1024 * 1024)
        print("PASS snell v\(version)")
        exit(0)
    }
}
