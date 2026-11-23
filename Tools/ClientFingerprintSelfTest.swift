import Foundation
import Network

/// `client-fingerprint`（Chrome ClientHello）自检探针。
///
/// 对端由 scripts/run-client-fingerprint-selftest.sh 提供：
///   - Python TLS 服务端只抓 ClientHello 原始字节（`hello` 模式）；
///   - 真实 mihomo v1.19.34 的 trojan inbound（`echo` / `expect-fail` 模式）。
/// 客户端是生产代码（TrojanDialer + RealityTLS.mm 的 opt-in 通用 Chrome 指纹
/// 路径），不是测试替身。
///
/// 用法：
///   client-fingerprint-selftest hello <port>
///   client-fingerprint-selftest echo <port> <targetPort> <bytes>
///   client-fingerprint-selftest expect-fail <port> <targetPort> <needle>
///   client-fingerprint-selftest supports-json <yes|no> <json>
///
/// 环境变量：
///   CF_SERVER（默认 127.0.0.1）/ CF_SNI（默认 example.com）
///   CF_PASSWORD（trojan 密码，默认 testpass）
///   CF_SKIP_VERIFY（"0" 时校验证书，默认跳过）
///   CF_ALPN（逗号分隔；缺省时按 network 走 Chrome 默认 h2,http/1.1）
///   CF_WS_PATH（network=ws 时的 path，对应 mihomo 节点 ws-path）
///   CF_NETWORK（默认 tcp；用于 echo/expect-fail）
///   CF_HELLO_WAIT_MS（hello 模式等待握手结果的上限，默认 8000）

private func fail(_ message: String) -> Never {
    print("FAIL \(message)")
    exit(1)
}

private final class Box<T>: @unchecked Sendable {
    var value: T?
}

private func env(_ key: String, default fallback: String) -> String {
    let value = ProcessInfo.processInfo.environment[key] ?? ""
    return value.isEmpty ? fallback : value
}

/// `client-fingerprint: chrome` 的 Trojan 节点配置（与 mihomo 节点 YAML 同名字段）。
private func chromeConfig(server: String, port: String, network: String) -> [String: String] {
    var config: [String: String] = [
        "server": server,
        "port": port,
        "password": env("CF_PASSWORD", default: "testpass"),
        "network": network,
        "client-fingerprint": env("CF_FINGERPRINT", default: "chrome"),
        "skip-cert-verify": "true",
    ]
    let sni = env("CF_SNI", default: "example.com")
    if !sni.isEmpty { config["sni"] = sni }
    let alpn = env("CF_ALPN", default: "")
    if !alpn.isEmpty { config["alpn"] = alpn }
    let wsPath = env("CF_WS_PATH", default: "")
    if !wsPath.isEmpty { config["ws-path"] = wsPath }
    if env("CF_SKIP_VERIFY", default: "1") == "0" {
        config["skip-cert-verify"] = "false"
    }
    return config
}

// ── hello 模式：只求把 ClientHello 发到抓包服务端 ─────────────────────────

private func runHello(_ args: [String]) {
    guard args.count >= 1, let port = UInt16(args[0]) else {
        fail("hello 参数不足：hello <port>")
    }
    let sni = env("CF_SNI", default: "example.com")
    let alpn = env("CF_ALPN", default: "h2,http/1.1")
        .split(separator: ",")
        .map { $0.trimmingCharacters(in: .whitespaces) }
        .filter { !$0.isEmpty }
    let stream = RealityTLSStream(host: env("CF_SERVER", default: "127.0.0.1"),
                                  port: port, sni: sni, alpn: alpn,
                                  skipVerify: env("CF_SKIP_VERIFY", default: "1") != "0",
                                  profile: env("CF_FINGERPRINT", default: "chrome"))
    let sem = DispatchSemaphore(value: 0)
    let outcome = Box<String>()
    stream.failureHandler = { error in
        if outcome.value == nil {
            outcome.value = "handshake failed: \(error.localizedDescription)"
            sem.signal()
        }
    }
    stream.whenReady { error in
        if outcome.value != nil { return }
        if let error {
            outcome.value = "handshake failed: \(error.localizedDescription)"
        } else {
            let negotiated = stream.negotiatedALPN
            outcome.value = "handshake complete alpn=\(negotiated.isEmpty ? "-" : negotiated)"
        }
        sem.signal()
    }
    let waitMs = Int(env("CF_HELLO_WAIT_MS", default: "8000")) ?? 8000
    if sem.wait(timeout: .now() + .milliseconds(waitMs)) != .success {
        stream.cancel()
        fail("hello 等待握手结果超时（\(waitMs)ms）")
    }
    // 抓包服务端只收不回到 Finished：握手失败是预期路径；真的握手完成也说明
    // ClientHello 已被对端接受。两种情况都证明 ClientHello 上线。
    stream.cancel()
    print("PASS hello sent（\(outcome.value ?? "?")）")
}

// ── echo / expect-fail 模式：真实 mihomo trojan inbound ────────────────────

private func connect(_ dialer: ProxyDialer, host: String, port: UInt16,
                     queue: DispatchQueue) -> Result<ProxyStream, Error> {
    let sem = DispatchSemaphore(value: 0)
    let result = Box<Result<ProxyStream, Error>>()
    queue.async {
        dialer.connect(host: host, port: port, queue: queue) {
            result.value = $0
            sem.signal()
        }
    }
    guard sem.wait(timeout: .now() + 25) == .success, let value = result.value else {
        return .failure(DialerError.transport("connect 超时"))
    }
    return value
}

private func send(_ stream: ProxyStream, _ data: Data,
                  queue: DispatchQueue) -> Error? {
    let sem = DispatchSemaphore(value: 0)
    let errorBox = Box<Error>()
    queue.async {
        stream.send(data) { error in
            errorBox.value = error
            sem.signal()
        }
    }
    guard sem.wait(timeout: .now() + 25) == .success else {
        return DialerError.transport("send 超时")
    }
    return errorBox.value
}

private func echo(_ stream: ProxyStream, _ data: Data, label: String,
                  queue: DispatchQueue) -> Data? {
    if let error = send(stream, data, queue: queue) {
        print("FAIL \(label) send: \(error.localizedDescription)")
        return nil
    }
    var received = Data()
    while received.count < data.count {
        let sem = DispatchSemaphore(value: 0)
        let dataBox = Box<Data>()
        let doneBox = Box<Bool>()
        let errorBox = Box<Error>()
        queue.async {
            stream.receive(maximumLength: 64 * 1024) { chunk, isDone, error in
                dataBox.value = chunk
                doneBox.value = isDone
                errorBox.value = error
                sem.signal()
            }
        }
        guard sem.wait(timeout: .now() + 25) == .success else {
            print("FAIL \(label) receive 超时（已收 \(received.count)/\(data.count)B）")
            return nil
        }
        if let error = errorBox.value {
            print("FAIL \(label) receive: \(error.localizedDescription)")
            return nil
        }
        if let chunk = dataBox.value, !chunk.isEmpty {
            received.append(chunk)
            continue
        }
        if doneBox.value == true {
            print("FAIL \(label) 对端提前关闭（已收 \(received.count)/\(data.count)B）")
            return nil
        }
    }
    if received.count != data.count {
        print("  DIAG sent=\(data.count) recv=\(received.count)"
            + " hex=\(received.prefix(24).map { String(format: "%02x", $0) }.joined())")
    }
    return received
}

private func makePayload(size: Int, seed: UInt8) -> Data {
    var out = Data(capacity: size)
    var state = seed
    for _ in 0..<size {
        state = state &* 33 &+ 17
        out.append(state)
    }
    return out
}

private func runEcho(_ args: [String]) {
    guard args.count >= 3, let port = UInt16(args[0]),
          let targetPort = UInt16(args[1]), let bytes = Int(args[2]) else {
        fail("echo 参数不足：echo <port> <targetPort> <bytes>")
    }
    let network = env("CF_NETWORK", default: "tcp")
    let config = chromeConfig(server: env("CF_SERVER", default: "127.0.0.1"),
                              port: String(port), network: network)
    let dialer = TrojanDialer(name: "client-fingerprint-selftest",
                              config: config, maps: [:])
    let queue = DispatchQueue(label: "cf.selftest.echo")
    let fingerprint = env("CF_FINGERPRINT", default: "chrome")
    switch connect(dialer, host: "127.0.0.1", port: targetPort, queue: queue) {
    case .failure(let error):
        fail("client-fingerprint=\(fingerprint) trojan/\(network) 连接失败：\(error.localizedDescription)")
    case .success(let stream):
        defer { stream.cancel() }
        let data = makePayload(size: bytes, seed: 0x5c)
        let label = "client-fingerprint=\(fingerprint) trojan/\(network) \(bytes)B"
        guard let reply = echo(stream, data, label: label, queue: queue) else {
            fail("\(label) 回显失败")
        }
        guard reply == data else { fail("\(label) 回显不一致（\(reply.count)B）") }
        print("PASS \(label) 回显一致")
    }
}

private func runExpectFail(_ args: [String]) {
    guard args.count >= 3, let port = UInt16(args[0]),
          let targetPort = UInt16(args[1]) else {
        fail("expect-fail 参数不足：expect-fail <port> <targetPort> <needle>")
    }
    let needle = args[2]
    let network = env("CF_NETWORK", default: "tcp")
    let config = chromeConfig(server: env("CF_SERVER", default: "127.0.0.1"),
                              port: String(port), network: network)
    let dialer = TrojanDialer(name: "client-fingerprint-selftest",
                              config: config, maps: [:])
    let queue = DispatchQueue(label: "cf.selftest.expect-fail")
    switch connect(dialer, host: "127.0.0.1", port: targetPort, queue: queue) {
    case .success(let stream):
        stream.cancel()
        fail("预期明确失败，但连接成功（不符合预期）")
    case .failure(let error):
        let message = error.localizedDescription
        guard message.contains(needle) else {
            fail("失败原因不是「\(needle)」：\(message)")
        }
        print("EXPECTED_FAILURE=\(message)")
        print("PASS 负向用例按预期失败")
    }
}

// ── supports-json 模式：注册阶段拒绝矩阵 ──────────────────────────────────

private func supportsCheck(config: [String: String],
                           maps: [String: [String: String]],
                           expected: Bool, label: String) {
    let actual = TrojanDialer.supports(config: config, maps: maps)
    guard actual == expected else {
        fail("\(label) supports=\(actual)，期望 \(expected)")
    }
    print("PASS \(label) supports=\(actual)")
}

private func runSupportsJSON(_ args: [String]) {
    guard args.count >= 2 else {
        fail("supports-json 参数不足：supports-json <yes|no> <json>")
    }
    let expected = args[0] == "yes"
    let json = args[1]
    // 基线就是「普通 trojan + client-fingerprint: chrome」，其它字段由 JSON 覆盖。
    var config = chromeConfig(server: "127.0.0.1", port: "443", network: "tcp")
    var maps: [String: [String: String]] = [:]
    guard let data = json.data(using: .utf8),
          let object = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else {
        fail("supports-json 的 JSON 解析失败：\(json)")
    }
    if let overrides = object["config"] as? [String: String] {
        config.merge(overrides) { _, new in new }
    }
    if let mapOverrides = object["maps"] as? [String: [String: String]] {
        maps.merge(mapOverrides) { _, new in new }
    }
    supportsCheck(config: config, maps: maps, expected: expected,
                  label: "trojan json=\(json)")
}

@main
struct ClientFingerprintSelfTest {
    static func main() {
        setvbuf(stdout, nil, _IONBF, 0)
        let args = Array(CommandLine.arguments.dropFirst())
        guard let mode = args.first else {
            fail("缺少模式（hello/echo/expect-fail/supports-json）")
        }
        let rest = Array(args.dropFirst())
        switch mode {
        case "hello": runHello(rest)
        case "echo": runEcho(rest)
        case "expect-fail": runExpectFail(rest)
        case "supports-json": runSupportsJSON(rest)
        default: fail("未知模式 \(mode)")
        }
        exit(0)
    }
}
