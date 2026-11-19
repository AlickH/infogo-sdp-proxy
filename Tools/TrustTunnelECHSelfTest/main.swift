import Foundation
import Network

/// TrustTunnel `ech-opts` / `client-fingerprint` 自检探针。
///
/// 走生产路径：DialerRegistry 注册 trusttunnel 节点 → TrustTunnelDialer →
/// HTTP2Client（默认 HTTP2TLSStream / ECH 时 BoringTLS / chrome 时 RealityTLS）
/// 或 SwiftQUIC + QUICTLSBridge（H3 ECH）。诊断日志通过 Diag.sink 捕获，
/// 用来断言 ECH_ACCEPTED / CLIENT_FINGERPRINT 这类生产日志结论。
///
/// 全部参数走环境变量（脚本动态端口更方便）：
///   TTECH_MODE=echo|capture|fail|config-reject
///   TTECH_SERVER / TTECH_PORT / TTECH_QUIC / TTECH_SNI / TTECH_USER / TTECH_PASS
///   TTECH_ECH=none|config|no-config|bad-base64|query-server-name|unknown-field
///   TTECH_ECH_CONFIG=<base64 ECHConfigList>
///   TTECH_FINGERPRINT=（空）|chrome|firefox
///   TTECH_TARGET_HOST / TTECH_TARGET_PORT / TTECH_SIZES=1200,8192
///   TTECH_EXPECT_ECH=1|0（echo 模式断言 Diag 里的 ECH_ACCEPTED 值）
///   TTECH_FAIL_MATCH=（fail 模式期望的错误子串）
///   TTECH_TIMEOUT=秒
/// 退出码：0 = 该模式断言通过；1 = 失败（打印 FAIL 原因）。
setvbuf(stdout, nil, _IONBF, 0)

func fail(_ message: String) -> Never {
    print("FAIL \(message)")
    exit(1)
}

func info(_ message: String) {
    print("INFO \(message)")
}

func env(_ key: String, _ fallback: String = "") -> String {
    ProcessInfo.processInfo.environment[key] ?? fallback
}

let mode = env("TTECH_MODE", "echo")
let server = env("TTECH_SERVER", "127.0.0.1")
guard let port = UInt16(env("TTECH_PORT", "0")), port > 0 else {
    fail("缺少有效的 TTECH_PORT")
}
let quic = ["1", "true", "yes"].contains(env("TTECH_QUIC", "0").lowercased())
let sni = env("TTECH_SNI", "localhost")
let username = env("TTECH_USER", "u")
let password = env("TTECH_PASS", "p")
let echVariant = env("TTECH_ECH", "none")
let echConfig = env("TTECH_ECH_CONFIG", "")
let fingerprint = env("TTECH_FINGERPRINT", "")
let targetHost = env("TTECH_TARGET_HOST", server)
guard let targetPort = UInt16(env("TTECH_TARGET_PORT", "0")), targetPort > 0 else {
    fail("缺少有效的 TTECH_TARGET_PORT")
}
let sizes = env("TTECH_SIZES", "1200").split(separator: ",").compactMap { Int($0) }
let expectECH = env("TTECH_EXPECT_ECH", "")
let failMatch = env("TTECH_FAIL_MATCH", "")
guard let timeout = Double(env("TTECH_TIMEOUT", "25")) else {
    fail("TTECH_TIMEOUT 非法")
}

// 捕获生产诊断日志（Diag.log 会同时写到 os_log/文件，这里只收进内存断言）。
let captureLock = NSLock()
var captured: [String] = []
Diag.sink = { tag, message in
    captureLock.lock()
    if captured.count < 64 { captured.append("\(tag): \(message)") }
    captureLock.unlock()
}
func capturedSnapshot() -> [String] {
    captureLock.lock(); defer { captureLock.unlock() }
    return captured
}

// ── 节点配置与 maps ──────────────────────────────────────────────────
var config: [String: String] = [
    "server": server,
    "port": String(port),
    "quic": quic ? "true" : "false",
    "sni": sni,
    "username": username,
    "password": password,
    "skip-cert-verify": "true",
]
if !fingerprint.isEmpty {
    config["client-fingerprint"] = fingerprint
}
// 互斥矩阵用：直接注入这些配置项，验证注册期拒绝（不会真的去解析证书）。
for (envKey, configKey) in [("TTECH_CERT", "certificate"),
                            ("TTECH_KEY", "private-key"),
                            ("TTECH_CERT_FINGERPRINT", "fingerprint"),
                            ("TTECH_NAME_CERT_VERIFY", "name-cert-verify")] {
    let value = env(envKey, "")
    if !value.isEmpty { config[configKey] = value }
}
var maps: [String: [String: String]] = [:]
if echVariant == "disabled" {
    // mihomo 语义：enable=false 时即使带了 config 也不开 ECH。
    maps["ech-opts"] = ["enable": "false", "config": echConfig]
} else if echVariant != "none" {
    var ech: [String: String] = ["enable": "true"]
    switch echVariant {
    case "config":
        ech["config"] = echConfig
    case "no-config":
        break
    case "bad-base64":
        ech["config"] = "!!!not-base64!!!"
    case "query-server-name":
        ech["config"] = echConfig
        ech["query-server-name"] = "example.com"
    case "unknown-field":
        ech["config"] = echConfig
        ech["future-field"] = "1"
    default:
        fail("未知 TTECH_ECH=\(echVariant)")
    }
    maps["ech-opts"] = ech
}

print("INFO mode=\(mode) quic=\(quic) server=\(server):\(port) sni=\(sni) ech=\(echVariant) fingerprint=\(fingerprint.isEmpty ? "none" : fingerprint)")

// ── 注册（生产 DialerRegistry → TrustTunnelDialer）────────────────────
let registered = DialerRegistry.shared.register(
    policy: "tt-ech-selftest", type: "trusttunnel", config: config, maps: maps)
if !registered {
    let reason = DialerRegistry.shared.registrationError(for: "tt-ech-selftest") ?? "未知原因"
    // DialerRegistry.register 只看 supports() 的 Bool，具体拒绝原因在
    // supports() 里通过 Diag.log 记录；这里把 Diag 捕获一起纳入匹配。
    let diagText = capturedSnapshot().joined(separator: "\n")
    print("REJECT \(reason)")
    for line in capturedSnapshot() { print("DIAG \(line)") }
    let combined = reason + "\n" + diagText
    if mode == "config-reject" {
        if failMatch.isEmpty || combined.contains(failMatch) {
            print("RESULT PASS（注册期明确拒绝：\(diagText.isEmpty ? reason : diagText)）")
            exit(0)
        }
        fail("注册被拒但原因不含「\(failMatch)」：\(combined)")
    }
    fail("节点注册失败：\(combined)")
}
if mode == "config-reject" {
    fail("期望注册期拒绝（\(failMatch)），实际注册成功")
}
guard let dialer = DialerRegistry.shared.dialer(for: "tt-ech-selftest") else {
    fail("没有 trusttunnel 原生拨号器")
}

// ── 连接目标（自检用的 echo 服务端）──────────────────────────────────
final class ReadBox: @unchecked Sendable {
    let lock = NSLock()
    var buffer = Data()
    var error: Error?
    var done = false
}
final class SendBox: @unchecked Sendable {
    let lock = NSLock()
    var started = false
}

func payload(_ size: Int, seed: UInt8) -> Data {
    Data((0..<size).map { UInt8(($0 &* 31 &+ Int(seed)) & 0xFF) })
}

let queue = DispatchQueue(label: "tt.ech.selftest")
let semaphore = DispatchSemaphore(value: 0)
let result = ReadBox()
let sendBox = SendBox()
var connectedAt = 0.0

func finish(_ message: String, code: Int32) -> Never {
    print(message)
    exit(code)
}

func checkECHExpectation() {
    guard !expectECH.isEmpty else { return }
    let lines = capturedSnapshot()
    let marker = "ECH_ACCEPTED=\(expectECH)"
    if lines.contains(where: { $0.contains(marker) }) {
        info("诊断日志断言 \(marker) 命中")
    } else {
        for line in lines { print("DIAG \(line)") }
        fail("诊断日志里没有 \(marker)")
    }
}

func checkFingerprintExpectation() {
    guard fingerprint == "chrome" else { return }
    let lines = capturedSnapshot()
    if lines.contains(where: { $0.contains("CLIENT_FINGERPRINT=chrome") }) {
        info("诊断日志断言 CLIENT_FINGERPRINT=chrome 命中")
    } else {
        for line in lines { print("DIAG \(line)") }
        fail("诊断日志里没有 CLIENT_FINGERPRINT=chrome")
    }
}

switch mode {
case "config-reject":
    fail("config-reject 模式不会走到连接阶段")

case "capture":
    // 只是把生产路径的 ClientHello 发给抓包服务端；握手失败是预期的。
    dialer.connect(host: targetHost, port: targetPort, queue: queue) { outcome in
        switch outcome {
        case .failure(let error):
            print("CAPTURE_HANDSHAKE_FAILED \(error.localizedDescription)")
        case .success(let stream):
            stream.cancel()
            print("CAPTURE_UNEXPECTED_SUCCESS")
        }
        semaphore.signal()
    }
    _ = semaphore.wait(timeout: .now() + timeout)
    print("RESULT PASS（ClientHello 已发出）")
    exit(0)

case "fail":
    let start = ProcessInfo.processInfo.systemUptime
    dialer.connect(host: targetHost, port: targetPort, queue: queue) { outcome in
        switch outcome {
        case .failure(let error):
            result.error = error
        case .success(let stream):
            stream.cancel()
        }
        semaphore.signal()
    }
    _ = semaphore.wait(timeout: .now() + timeout)
    let elapsed = ProcessInfo.processInfo.systemUptime - start
    result.lock.lock()
    let error = result.error
    result.lock.unlock()
    guard let error else {
        fail("期望失败（\(failMatch)），实际连接成功或超时（\(String(format: "%.1f", elapsed))s）")
    }
    let message = error.localizedDescription
    print("ERROR \(message)")
    print("ELAPSED \(String(format: "%.2f", elapsed))")
    if !failMatch.isEmpty && !message.contains(failMatch) {
        fail("失败原因不含「\(failMatch)」：\(message)")
    }
    for line in capturedSnapshot() { print("DIAG \(line)") }
    print("RESULT PASS（\(String(format: "%.2f", elapsed))s 有界失败：\(message)）")
    exit(0)

case "echo":
    func sendNext(_ stream: ProxyStream, index: Int) {
        if index >= sizes.count {
            stream.cancel()
            semaphore.signal()
            return
        }
        let data = payload(sizes[index], seed: UInt8(index))
        stream.send(data) { error in
            if let error {
                result.error = error
                semaphore.signal()
                return
            }
            result.lock.lock()
            result.buffer.removeAll()
            result.lock.unlock()
            readEcho(stream, expected: sizes[index], index: index, sent: data)
        }
    }

    func readEcho(_ stream: ProxyStream, expected: Int, index: Int, sent: Data) {
        stream.receive(maximumLength: 64 * 1024) { data, isDone, error in
            guard let error = error else {
                result.lock.lock()
                if let data { result.buffer.append(data) }
                let count = result.buffer.count
                let current = result.buffer
                result.lock.unlock()
                if count >= expected {
                    if Data(current.prefix(expected)) == sent {
                        info("ECHO size=\(expected) ok=1")
                    } else {
                        fail("ECHO size=\(expected) 内容不一致")
                    }
                    sendNext(stream, index: index + 1)
                    return
                }
                if isDone {
                    result.error = DialerError.transport("回显不完整")
                    semaphore.signal()
                    return
                }
                readEcho(stream, expected: expected, index: index, sent: sent)
                return
            }
            result.error = error
            semaphore.signal()
        }
    }

    dialer.connect(host: targetHost, port: targetPort, queue: queue) { outcome in
        switch outcome {
        case .failure(let error):
            result.error = error
            semaphore.signal()
        case .success(let stream):
            connectedAt = ProcessInfo.processInfo.systemUptime
            queue.async { sendNext(stream, index: 0) }
        }
    }

    _ = semaphore.wait(timeout: .now() + timeout)
    result.lock.lock()
    let error = result.error
    result.lock.unlock()
    if let error {
        for line in capturedSnapshot() { print("DIAG \(line)") }
        fail("连接/回显失败：\(error.localizedDescription)")
    }
    let elapsed = ProcessInfo.processInfo.systemUptime - connectedAt
    print("CONNECT_MS \(String(format: "%.1f", elapsed * 1000))")
    checkECHExpectation()
    checkFingerprintExpectation()
    for line in capturedSnapshot() { print("DIAG \(line)") }
    print("RESULT PASS（\(sizes) 字节回显逐字节一致）")
    exit(0)

default:
    fail("未知 TTECH_MODE=\(mode)")
}
