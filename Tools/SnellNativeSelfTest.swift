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
        roundTrip("TCP 小包", size: 64)
        roundTrip("TCP 1MB", size: 1024 * 1024)
        print("PASS snell v\(version)")
        exit(0)
    }
}
