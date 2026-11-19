import Foundation
import Network

/// REALITY 作为「TLS 替换」接 VLESS / Trojan × ws/grpc/h2/httpupgrade 的自检探针。
///
/// 对端是真实 sing-box 服务端（见 scripts/run-reality-transport-selftest.sh），
/// 客户端是生产代码（VLESSDialer / TrojanDialer + RealityTLS + TransportLayer）。
///
/// 用法：
///   reality-transport-selftest echo <vless|trojan> <network> <port> <identity>
///                                   <targetPort> <bytes> <param>
///   reality-transport-selftest expect-fail <vless|trojan> <network> <port>
///                                   <identity> <targetPort> <expected> [param]
///   reality-transport-selftest supports <vless|trojan> <network> <flow|->
///                                   <yes|no>
///   reality-transport-selftest supports-json <vless|trojan> <yes|no> <json>
///
/// REALITY 参数由环境变量给出（与服务端一致）：
///   REALITY_PUBKEY / REALITY_SHORT_ID / REALITY_SNI / REALITY_ALPN(可选)
///
/// param 按 network 解释：ws/httpupgrade = path，grpc = service name，
/// h2 = path，tcp = 忽略。VLESS 的 httpupgrade path 走 `httpupgrade-path`，
/// Trojan 的 httpupgrade 与 mihomo 一致复用 ws-opts（`ws-path`）。
///
/// supports-json 的 JSON 形如 `{"config":{...},"maps":{...}}`，在基础
/// 配置上合并，用来验证「非法组合必须 supports()=false」。

private enum Kind: String {
    case vless
    case trojan
}

private func fail(_ message: String) -> Never {
    print("FAIL \(message)")
    exit(1)
}

private func payload(size: Int, seed: UInt8) -> Data {
    var out = Data(capacity: size)
    var state = seed
    for _ in 0..<size {
        out.append(state)
        state = state &* 13 &+ 7
    }
    return out
}

/// 把 JSON 里的 `config` / `maps` 合并进基础配置（supports-json 用）。
@discardableResult
private func applyOverrides(_ json: String,
                            config: inout [String: String],
                            maps: inout [String: [String: String]]) -> Bool {
    guard let data = json.data(using: .utf8),
          let object = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else {
        return false
    }
    if let overrides = object["config"] as? [String: String] {
        config.merge(overrides) { _, new in new }
    }
    if let mapOverrides = object["maps"] as? [String: [String: String]] {
        maps.merge(mapOverrides) { _, new in new }
    }
    return true
}

private func baseConfig(kind: Kind, identity: String, port: String,
                        network: String) -> ([String: String], [String: [String: String]]) {
    let env = ProcessInfo.processInfo.environment
    var config: [String: String] = [
        "server": env["REALITY_SERVER"] ?? "127.0.0.1",
        "port": port,
        "network": network,
        "tls": "true",
    ]
    if kind == .vless {
        config["uuid"] = identity
    } else {
        config["password"] = identity
    }
    if let sni = env["REALITY_SNI"], !sni.isEmpty { config["sni"] = sni }
    if let alpn = env["REALITY_ALPN"], !alpn.isEmpty { config["alpn"] = alpn }
    var maps: [String: [String: String]] = [:]
    if let publicKey = env["REALITY_PUBKEY"], !publicKey.isEmpty {
        maps["reality-opts"] = [
            "public-key": publicKey,
            "short-id": env["REALITY_SHORT_ID"] ?? "",
        ]
    }
    return (config, maps)
}

private func applyParam(_ param: String, kind: Kind, network: String,
                        config: inout [String: String],
                        maps: inout [String: [String: String]]) {
    switch network {
    case "ws":
        if !param.isEmpty { config["ws-path"] = param }
    case "grpc":
        if !param.isEmpty { config["grpc-service-name"] = param }
    case "h2":
        if !param.isEmpty { config["h2-path"] = param }
    case "httpupgrade":
        // VLESS 有独立的 httpupgrade-opts；Trojan 与 mihomo 一致复用 ws-opts。
        if !param.isEmpty {
            if kind == .vless {
                config["httpupgrade-path"] = param
            } else {
                config["ws-path"] = param
            }
        }
    case "xhttp":
        var opts = maps["xhttp-opts"] ?? [:]
        opts["path"] = param.isEmpty ? "/xhttp" : param
        let mode = ProcessInfo.processInfo.environment["REALITY_XHTTP_MODE"] ?? ""
        opts["mode"] = mode.isEmpty ? "stream-one" : mode
        maps["xhttp-opts"] = opts
    default:
        break
    }
}

private func makeDialer(kind: Kind, identity: String, port: String,
                        network: String, param: String) -> ProxyDialer {
    var (config, maps) = baseConfig(kind: kind, identity: identity,
                                    port: port, network: network)
    applyParam(param, kind: kind, network: network, config: &config,
               maps: &maps)
    switch kind {
    case .vless:
        return VLESSDialer(name: "reality-transport-selftest", config: config, maps: maps)
    case .trojan:
        return TrojanDialer(name: "reality-transport-selftest", config: config, maps: maps)
    }
}

private final class Box<T>: @unchecked Sendable {
    var value: T?
}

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
    guard sem.wait(timeout: .now() + 25) == .success,
          let value = result.value else {
        fail("connect \(host):\(port) 超时")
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

/// 发一整块、读到同样多为止（逐字节比较在调用方）。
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

private func runEcho(_ args: [String]) {
    guard args.count >= 7 else {
        fail("echo 参数不足：echo <vless|trojan> <network> <port> <identity> "
             + "<targetPort> <bytes> <param>")
    }
    guard let kind = Kind(rawValue: args[0].lowercased()) else { fail("未知协议 \(args[0])") }
    let network = args[1].lowercased()
    let port = args[2]
    let identity = args[3]
    guard let targetPort = UInt16(args[4]), let bytes = Int(args[5]) else {
        fail("targetPort/bytes 不是整数")
    }
    let param = args[6]
    let dialer = makeDialer(kind: kind, identity: identity, port: port,
                            network: network, param: param)
    let queue = DispatchQueue(label: "reality.transport.selftest")
    switch connect(dialer, host: "127.0.0.1", port: targetPort, queue: queue) {
    case .failure(let error):
        fail("\(kind.rawValue) REALITY+\(network) 连接失败：\(error.localizedDescription)")
    case .success(let stream):
        defer { stream.cancel() }
        let data = payload(size: bytes, seed: 0x11)
        let label = "\(kind.rawValue) REALITY+\(network) \(bytes)B"
        guard let reply = echo(stream, data, label: label, queue: queue) else {
            fail("\(label) 回显失败")
        }
        guard reply == data else { fail("\(label) 回显不一致（\(reply.count)B）") }
        print("PASS \(label) 回显一致")
    }
}

private func runExpectFail(_ args: [String]) {
    guard args.count >= 6 else {
        fail("expect-fail 参数不足：expect-fail <vless|trojan> <network> <port> "
             + "<identity> <targetPort> <expected> [param]")
    }
    guard let kind = Kind(rawValue: args[0].lowercased()) else { fail("未知协议 \(args[0])") }
    let network = args[1].lowercased()
    let port = args[2]
    let identity = args[3]
    guard let targetPort = UInt16(args[4]) else { fail("targetPort 不是整数") }
    let expected = args[5]
    let param = args.count > 6 ? args[6] : ""
    let dialer = makeDialer(kind: kind, identity: identity, port: port,
                            network: network, param: param)
    let queue = DispatchQueue(label: "reality.transport.expect-fail")
    switch connect(dialer, host: "127.0.0.1", port: targetPort, queue: queue) {
    case .success(let stream):
        stream.cancel()
        fail("\(kind.rawValue) REALITY+\(network) 期望失败但连上了")
    case .failure(let error):
        guard error.localizedDescription.contains(expected) else {
            fail("\(kind.rawValue) REALITY+\(network) 错误信息不含「\(expected)」："
                 + error.localizedDescription)
        }
        print("PASS \(kind.rawValue) REALITY+\(network) 明确失败："
              + error.localizedDescription)
    }
}

private func supportsCheck(kind: Kind, config: [String: String],
                           maps: [String: [String: String]],
                           expected: Bool, label: String) {
    let actual: Bool
    switch kind {
    case .vless: actual = VLESSDialer.supports(config: config, maps: maps)
    case .trojan: actual = TrojanDialer.supports(config: config, maps: maps)
    }
    guard actual == expected else {
        fail("\(label) supports=\(actual)，期望 \(expected)")
    }
    print("PASS \(label) supports=\(actual)")
}

private func runSupports(_ args: [String]) {
    guard args.count >= 4 else {
        fail("supports 参数不足：supports <vless|trojan> <network> <flow|-> <yes|no>")
    }
    guard let kind = Kind(rawValue: args[0].lowercased()) else { fail("未知协议 \(args[0])") }
    let network = args[1].lowercased()
    let flow = args[2]
    let expected = args[3] == "yes"
    var (config, maps) = baseConfig(kind: kind, identity: "b831381d-6324-4d53-ad4f-8cda48b30811",
                                    port: "443", network: network)
    if flow != "-", !flow.isEmpty { config["flow"] = flow }
    applyParam("", kind: kind, network: network, config: &config, maps: &maps)
    supportsCheck(kind: kind, config: config, maps: maps, expected: expected,
                  label: "\(kind.rawValue) REALITY+\(network)"
                    + (flow == "-" ? "" : "+flow=\(flow)"))
}

private func runSupportsJSON(_ args: [String]) {
    guard args.count >= 3 else {
        fail("supports-json 参数不足：supports-json <vless|trojan> <yes|no> <json>")
    }
    guard let kind = Kind(rawValue: args[0].lowercased()) else { fail("未知协议 \(args[0])") }
    let expected = args[1] == "yes"
    let json = args[2]
    var (config, maps) = baseConfig(kind: kind, identity: "b831381d-6324-4d53-ad4f-8cda48b30811",
                                    port: "443", network: "tcp")
    guard applyOverrides(json, config: &config, maps: &maps) else {
        fail("supports-json 的 JSON 解析失败：\(json)")
    }
    supportsCheck(kind: kind, config: config, maps: maps, expected: expected,
                  label: "\(kind.rawValue) json=\(json)")
}

@main
struct RealityTransportSelfTest {
    static func main() {
        setvbuf(stdout, nil, _IONBF, 0)
        let args = Array(CommandLine.arguments.dropFirst())
        guard let mode = args.first else {
            fail("缺少模式（echo/expect-fail/supports/supports-json）")
        }
        let rest = Array(args.dropFirst())
        switch mode {
        case "echo": runEcho(rest)
        case "expect-fail": runExpectFail(rest)
        case "supports": runSupports(rest)
        case "supports-json": runSupportsJSON(rest)
        default: fail("未知模式 \(mode)")
        }
        exit(0)
    }
}
