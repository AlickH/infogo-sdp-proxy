import Foundation
import Network

/// VLESS `client-fingerprint: chrome` 自检探针。
///
/// 与 `Tools/ClientFingerprintSelfTest.swift`（Trojan 版本）分开编译：那边是
/// Trojan 的 46 项断言基线，这里只驱动生产 `VLESSDialer` 的普通 TLS 链路，
/// 避免改动既有基线。对端由 `scripts/run-client-fingerprint-selftest.sh` 提供：
///   - Python 服务端只抓 ClientHello 原始字节（`hello` / `hello-default`）；
///   - 真实 mihomo v1.19.34 的 vless inbound（`echo` / `expect-fail`）。
///
/// 用法：
///   vless-cf-selftest hello <port>
///   vless-cf-selftest hello-default <port>
///   vless-cf-selftest echo <port> <targetPort> <bytes>
///   vless-cf-selftest expect-fail <port> <targetPort> <needle>
///   vless-cf-selftest expect-fail-json <port> <targetPort> <needle> <json>
///   vless-cf-selftest supports-json <yes|no> <json>
///   vless-cf-selftest chain-check
///
/// 环境变量：
///   CF_SERVER（默认 127.0.0.1）/ CF_SNI（默认 example.com）
///   CF_UUID（默认 b831381d-6324-4d53-ad4f-8cda48b30811）
///   CF_SKIP_VERIFY（"0" 时校验证书，默认跳过）
///   CF_ALPN（逗号分隔；缺省时按 network 走 Chrome 默认 h2,http/1.1）
///   CF_WS_PATH（network=ws 时的 path，对应 mihomo 节点 ws-path）
///   CF_NETWORK（默认 tcp；用于 echo/expect-fail/hello）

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

private let defaultUUID = "b831381d-6324-4d53-ad4f-8cda48b30811"

/// 节点配置（与 mihomo 节点 YAML 同名字段）；fingerprint 非 nil 时打开
/// `client-fingerprint: chrome`。
private func vlessConfig(fingerprint: String? = "chrome",
                         network: String? = nil) -> [String: String] {
    var config: [String: String] = [
        "server": env("CF_SERVER", default: "127.0.0.1"),
        "port": "1",
        "uuid": env("CF_UUID", default: defaultUUID),
        "network": network ?? env("CF_NETWORK", default: "tcp"),
        "tls": "true",
        "skip-cert-verify": "true",
    ]
    if let fingerprint { config["client-fingerprint"] = fingerprint }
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

private func makeDialer(_ config: [String: String],
                        maps: [String: [String: String]] = [:]) -> VLESSDialer {
    VLESSDialer(name: "vless-client-fingerprint-selftest",
                config: config, maps: maps)
}

private func connect(_ dialer: VLESSDialer, host: String, port: UInt16,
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

// ── hello：把 ClientHello 发到抓包服务端（握手失败是预期路径） ──────────────

private func runHello(_ args: [String], chrome: Bool) {
    guard args.count >= 1, let port = UInt16(args[0]) else {
        fail("hello 参数不足：hello <port>")
    }
    var config = vlessConfig(fingerprint: chrome ? "chrome" : nil)
    config["port"] = String(port)
    let dialer = makeDialer(config)
    let queue = DispatchQueue(label: "vless-cf.selftest.hello")
    // 抓包服务端只收 ClientHello 不回完整握手：连接失败是预期路径。目标地址
    // 只进 VLESS 请求头（握手成功后才发），这里随便给一个合法目标。
    let result = connect(dialer, host: "example.com", port: 443, queue: queue)
    switch result {
    case .success(let stream):
        stream.cancel()
    case .failure:
        break
    }
    print("PASS hello sent（chrome=\(chrome)）")
}

// ── echo / expect-fail：真实 mihomo vless inbound ─────────────────────────

private func runEcho(_ args: [String]) {
    guard args.count >= 3, let port = UInt16(args[0]),
          let targetPort = UInt16(args[1]), let bytes = Int(args[2]) else {
        fail("echo 参数不足：echo <port> <targetPort> <bytes>")
    }
    var config = vlessConfig()
    config["port"] = String(port)
    let dialer = makeDialer(config)
    let queue = DispatchQueue(label: "vless-cf.selftest.echo")
    let network = config["network"] ?? "tcp"
    switch connect(dialer, host: "127.0.0.1", port: targetPort, queue: queue) {
    case .failure(let error):
        fail("vless client-fingerprint=chrome/\(network) 连接失败："
            + error.localizedDescription)
    case .success(let stream):
        defer { stream.cancel() }
        let data = makePayload(size: bytes, seed: 0x5c)
        let label = "vless client-fingerprint=chrome/\(network) \(bytes)B"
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
    var config = vlessConfig()
    config["port"] = String(port)
    let dialer = makeDialer(config)
    let queue = DispatchQueue(label: "vless-cf.selftest.expect-fail")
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

/// 带配置覆盖的负向：验证 connect() 的注册期错误文案（不只是 supports()）。
private func runExpectFailJSON(_ args: [String]) {
    guard args.count >= 4, let port = UInt16(args[0]),
          let targetPort = UInt16(args[1]) else {
        fail("expect-fail-json 参数不足：expect-fail-json <port> <targetPort> <needle> <json>")
    }
    let needle = args[2]
    let json = args[3]
    var config = vlessConfig()
    config["port"] = String(port)
    var maps: [String: [String: String]] = [:]
    applyOverrides(json, config: &config, maps: &maps)
    let dialer = makeDialer(config, maps: maps)
    let queue = DispatchQueue(label: "vless-cf.selftest.expect-fail-json")
    switch connect(dialer, host: "127.0.0.1", port: targetPort, queue: queue) {
    case .success(let stream):
        stream.cancel()
        fail("预期明确失败，但连接成功（不符合预期）：\(json)")
    case .failure(let error):
        let message = error.localizedDescription
        guard message.contains(needle) else {
            fail("失败原因不是「\(needle)」：\(message)")
        }
        print("EXPECTED_FAILURE=\(message)")
        print("PASS 负向用例按预期失败（\(json)）")
    }
}

/// 把 `{"config": {...}, "fingerprint": "x", "maps": {...}}` 合并进基线配置。
private func applyOverrides(_ json: String,
                            config: inout [String: String],
                            maps: inout [String: [String: String]]) {
    guard let data = json.data(using: .utf8),
          let object = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else {
        fail("JSON 解析失败：\(json)")
    }
    if let overrides = object["config"] as? [String: String] {
        config.merge(overrides) { _, new in new }
    }
    if let fingerprint = object["fingerprint"] as? String {
        config["client-fingerprint"] = fingerprint
    }
    if let mapOverrides = object["maps"] as? [String: [String: String]] {
        maps.merge(mapOverrides) { _, new in new }
    }
}

// ── supports-json：注册阶段拒绝矩阵 ──────────────────────────────────────

private func runSupportsJSON(_ args: [String]) {
    guard args.count >= 2 else {
        fail("supports-json 参数不足：supports-json <yes|no> <json>")
    }
    let expected = args[0] == "yes"
    let json = args[1]
    // 基线就是「普通 vless + tls + client-fingerprint: chrome」，其它字段由
    // JSON 覆盖。
    var config = vlessConfig()
    var maps: [String: [String: String]] = [:]
    applyOverrides(json, config: &config, maps: &maps)
    let actual = VLESSDialer.supports(config: config, maps: maps)
    guard actual == expected else {
        fail("vless json=\(json) supports=\(actual)，期望 \(expected)")
    }
    print("PASS vless json=\(json) supports=\(actual)")
}

// ── chain-check：链接器模式的明确拒绝 ────────────────────────────────────

/// 只用于触发 connectOver 的拒绝分支：不会真的收发。
private final class DeadStream: ProxyStream, @unchecked Sendable {
    var onFailure: ((Error) -> Void)?
    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        completion(DialerError.transport("dead stream"))
    }
    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        completion(nil, true, nil)
    }
    func finishSend() {}
    func cancel() {}
}

private func runChainCheck(_ args: [String]) {
    let dialer = makeDialer(vlessConfig())
    guard dialer.supportsChaining == false else {
        fail("client-fingerprint 的 supportsChaining 应为 false")
    }
    let sem = DispatchSemaphore(value: 0)
    let result = Box<Result<ProxyStream, Error>>()
    let queue = DispatchQueue(label: "vless-cf.selftest.chain")
    let base = DeadStream()
    queue.async {
        dialer.connectOver(base: base, host: "127.0.0.1", port: 443,
                           queue: queue) {
            result.value = $0
            sem.signal()
        }
    }
    guard sem.wait(timeout: .now() + 10) == .success, let value = result.value else {
        fail("connectOver 没有在 10s 内回调")
    }
    switch value {
    case .success:
        fail("client-fingerprint 的 connectOver 不应成功")
    case .failure(let error):
        let message = error.localizedDescription
        guard message.contains("client-fingerprint") else {
            fail("connectOver 拒绝原因没有提到 client-fingerprint：\(message)")
        }
        print("EXPECTED_FAILURE=\(message)")
    }
    print("PASS 链式拨号明确拒绝（supportsChaining=false）")
}

@main
struct VLESSClientFingerprintSelfTest {
    static func main() {
        setvbuf(stdout, nil, _IONBF, 0)
        let args = Array(CommandLine.arguments.dropFirst())
        guard let mode = args.first else {
            fail("缺少模式（hello/hello-default/echo/expect-fail/expect-fail-json/supports-json/chain-check）")
        }
        let rest = Array(args.dropFirst())
        switch mode {
        case "hello": runHello(rest, chrome: true)
        case "hello-default": runHello(rest, chrome: false)
        case "echo": runEcho(rest)
        case "expect-fail": runExpectFail(rest)
        case "expect-fail-json": runExpectFailJSON(rest)
        case "supports-json": runSupportsJSON(rest)
        case "chain-check": runChainCheck(rest)
        default: fail("未知模式 \(mode)")
        }
        exit(0)
    }
}
