import Foundation

/// REALITY 链式拨号（REALITY over 前置 ProxyStream）真实链路探针。
///
/// 客户端侧全部是**生产代码**：
///   - `DialerRegistry.register` 注册前置（`ShadowsocksDialer`）与带
///     `dialer-proxy` 的 REALITY 节点，注册表按生产语义构造
///     `ChainedProxyDialer`；
///   - `ChainedProxyDialer.connect` → 前置 SS 流 → `RealityOverStream`
///     （socketpair + 自写 TLS 引擎的 fd 传输）→ 内层 VLESS/Trojan/VMess。
/// 服务端由 scripts/run-reality-chain-selftest.sh 起的本机 mihomo 提供：
/// A = 前置 shadowsocks inbound，B = vless/trojan/vmess × REALITY inbound，
/// 目标是本机 TCP echo。
///
/// mode：
///   e2e         链式建立 → 内层协议 → echo size 字节逐字节校验
///   expect-fail 预期在前置连接或 REALITY 握手阶段明确失败（带超时上限）；
///               --expect 用 | 分隔多个可接受的可读原因
///   udp-reject  链式节点 UDP 必须明确拒绝（ChainedProxyDialer 返回 nil + 日志）
///   matrix      支持/拒绝矩阵：打印 `MATRIX <case>=true|false`

setvbuf(stdout, nil, _IONBF, 0)

@Sendable func fail(_ message: String) -> Never {
    print("FAIL \(message)")
    exit(1)
}

nonisolated(unsafe) var options: [String: String] = [:]
nonisolated(unsafe) var args = Array(CommandLine.arguments.dropFirst())
guard let mode = args.first else { fail("缺少 mode") }
args.removeFirst()
while !args.isEmpty {
    let flag = args.removeFirst()
    guard flag.hasPrefix("--"), args.count >= 1 else {
        fail("参数格式错误：\(flag)")
    }
    options[String(flag.dropFirst(2))] = args.removeFirst()
}

func opt(_ key: String) -> String {
    guard let value = options[key], !value.isEmpty else {
        fail("缺少参数 --\(key)")
    }
    return value
}

func optUInt16(_ key: String) -> UInt16 {
    guard let value = UInt16(opt(key)) else { fail("参数 --\(key) 不是端口") }
    return value
}

func optInt(_ key: String) -> Int {
    guard let value = Int(opt(key)) else { fail("参数 --\(key) 不是整数") }
    return value
}

func optOr(_ key: String, _ fallback: String) -> String {
    options[key] ?? fallback
}

@Sendable func describe(_ error: Error) -> String {
    (error as? LocalizedError)?.errorDescription ?? error.localizedDescription
}

final class Box<T>: @unchecked Sendable {
    var value: T?
}

// MARK: - 节点描述（与生产 Profile 的 config/maps 形状一致）

struct NodeSpec {
    let kind: String
    let server: String
    let port: UInt16
    let identity: String
    let network: String
    let flow: String
    let realityPublicKey: String
    let realityShortId: String
    let realitySNI: String
    let wsPath: String
    let grpcService: String
    let httpupgradePath: String
    let alpn: String
    var extraConfig: [String: String] = [:]
    var extraMaps: [String: [String: String]] = [:]

    var config: [String: String] {
        var c: [String: String] = [
            "server": server,
            "port": "\(port)",
            "network": network,
            "tls": "true",
            "sni": realitySNI,
        ]
        switch kind {
        case "vless":
            c["uuid"] = identity
        case "trojan":
            c["password"] = identity
        default:
            c["uuid"] = identity
            c["alterId"] = "0"
            c["cipher"] = "auto"
        }
        if !flow.isEmpty { c["flow"] = flow }
        if !alpn.isEmpty { c["alpn"] = alpn }
        if !grpcService.isEmpty, network == "grpc" {
            c["grpc-service-name"] = grpcService
        }
        for (k, v) in extraConfig { c[k] = v }
        return c
    }

    var maps: [String: [String: String]] {
        var m: [String: [String: String]] = [:]
        if !realityPublicKey.isEmpty {
            m["reality-opts"] = [
                "public-key": realityPublicKey,
                "short-id": realityShortId,
            ]
        }
        if network == "ws" {
            m["ws-opts"] = ["path": wsPath]
        }
        if network == "httpupgrade" {
            m["httpupgrade-opts"] = ["path": httpupgradePath]
        }
        if network == "grpc" {
            m["grpc-opts"] = ["grpc-service-name": grpcService]
        }
        for (k, v) in extraMaps { m[k] = v }
        return m
    }

    func makeDialer() -> ProxyDialer {
        let cfg = config
        let maps = self.maps
        switch kind {
        case "vless":
            return VLESSDialer(name: "reality-node", config: cfg, maps: maps)
        case "trojan":
            return TrojanDialer(name: "reality-node", config: cfg, maps: maps)
        case "vmess":
            return VMessDialer(name: "reality-node", config: cfg, maps: maps)
        default:
            fail("未知 kind \(kind)")
        }
    }
}

func nodeSpecFromOptions() -> NodeSpec {
    var spec = NodeSpec(
        kind: opt("node-type"), server: opt("node-host"),
        port: optUInt16("node-port"), identity: opt("identity"),
        network: optOr("network", "tcp"), flow: optOr("flow", ""),
        realityPublicKey: opt("reality-pubkey"),
        realityShortId: optOr("reality-shortid", ""),
        realitySNI: optOr("reality-sni", "www.apple.com"),
        wsPath: optOr("ws-path", "/"),
        grpcService: optOr("grpc-service", "GunService"),
        httpupgradePath: optOr("httpupgrade-path", "/"),
        alpn: optOr("alpn", ""))
    if options["xudp"] == "true" { spec.extraConfig["xudp"] = "true" }
    return spec
}

// MARK: - 生产链式注册

/// 注册前置 + REALITY 节点（带 dialer-proxy），返回生产 `ChainedProxyDialer`。
func registerChain(_ spec: NodeSpec) -> ProxyDialer {
    let registry = DialerRegistry.shared
    let frontConfig: [String: String] = [
        "server": opt("front-server"),
        "port": opt("front-port"),
        "cipher": optOr("front-cipher", "aes-128-gcm"),
        "password": opt("front-password"),
    ]
    guard registry.register(policy: "front", type: "ss", config: frontConfig) else {
        fail("注册前置 front 失败：\(registry.registrationError(for: "front") ?? "未知原因")")
    }
    var config = spec.config
    config["dialer-proxy"] = "front"
    guard registry.register(policy: "reality-node", type: spec.kind,
                            config: config, maps: spec.maps) else {
        fail("注册 REALITY 链式节点失败："
             + "\(registry.registrationError(for: "reality-node") ?? "未知原因")")
    }
    guard let dialer = registry.dialer(for: "reality-node") else {
        fail("注册成功后取不到 reality-node 的拨号器")
    }
    guard dialer is ChainedProxyDialer else {
        fail("REALITY 节点没有走链式拨号（dialer 不是 ChainedProxyDialer）")
    }
    print("PASS 注册成功：REALITY 节点经 dialer-proxy=front 走 ChainedProxyDialer")
    return dialer
}

// MARK: - 同步原语

func waitSemaphore(_ semaphore: DispatchSemaphore, seconds: Double,
                   _ label: String) {
    if semaphore.wait(timeout: .now() + seconds) != .success {
        fail("\(label) 超时（\(Int(seconds))s）")
    }
}

func makeQueue(_ label: String) -> DispatchQueue {
    DispatchQueue(label: "reality-chain.\(label)")
}

func echoRoundTrip(_ stream: ProxyStream, size: Int, queue: DispatchQueue,
                   label: String) {
    let payload = Data((0..<size).map { UInt8(($0 * 31 + 7) & 0xff) })
    let semaphore = DispatchSemaphore(value: 0)
    let box = Box<String>()
    stream.send(payload) { error in
        if let error {
            box.value = "FAIL 发送失败：\(describe(error))"
            stream.cancel()
            semaphore.signal()
            return
        }
        var received = Data()
        func readMore() {
            stream.receive(maximumLength: 64 * 1024) { data, isDone, error in
                if let error {
                    box.value = "FAIL 接收失败：\(describe(error))"
                    stream.cancel()
                    semaphore.signal()
                    return
                }
                if let data { received.append(data) }
                if received.count >= size {
                    stream.cancel()
                    if received.prefix(size) == payload {
                        box.value = "ok"
                    } else {
                        box.value = "回显内容不一致（收到 \(received.count) 字节）"
                    }
                    semaphore.signal()
                    return
                }
                if isDone {
                    box.value = "对端提前关闭（收到 \(received.count)/\(size) 字节）"
                    semaphore.signal()
                    return
                }
                readMore()
            }
        }
        readMore()
    }
    waitSemaphore(semaphore, seconds: 20, "\(label) \(size)B 回显")
    if let message = box.value, message.hasPrefix("FAIL") {
        fail("\(label) \(size)B：\(message)")
    }
    if let message = box.value, message != "ok" {
        fail("\(label) \(size)B：\(message)")
    }
    print("PASS \(label) 回显 \(size)B 逐字节一致")
}

// MARK: - mode：e2e

func runE2E() {
    let spec = nodeSpecFromOptions()
    let dialer = registerChain(spec)
    let queue = makeQueue("e2e")
    let echoHost = opt("echo-host")
    let echoPort = optUInt16("echo-port")
    let semaphore = DispatchSemaphore(value: 0)
    let box = Box<Result<ProxyStream, Error>>()
    dialer.connect(host: echoHost, port: echoPort, queue: queue) { result in
        box.value = result
        semaphore.signal()
    }
    waitSemaphore(semaphore, seconds: 25, "REALITY 链式连接")
    switch box.value {
    case .failure(let error):
        fail("REALITY 链式连接失败：\(describe(error))")
    case .success(let stream):
        print("PASS REALITY 链式握手 + 内层 \(spec.kind) 协议完成")
        echoRoundTrip(stream, size: optInt("size"), queue: queue,
                      label: "\(spec.kind) REALITY over SS")
    case nil:
        fail("REALITY 链式连接无结果")
    }
}

// MARK: - mode：direct（无链式默认路径回归）

/// 不配 dialer-proxy 的 REALITY 节点仍走原来的「自建 socket」路径，
/// 用来证明链式支持没有改变默认行为（同一份探针/同一天服务端）。
func runDirect() {
    let spec = nodeSpecFromOptions()
    let registry = DialerRegistry.shared
    guard registry.register(policy: "reality-direct", type: spec.kind,
                            config: spec.config, maps: spec.maps) else {
        fail("注册直连 REALITY 节点失败："
             + "\(registry.registrationError(for: "reality-direct") ?? "未知原因")")
    }
    guard let dialer = registry.dialer(for: "reality-direct") else {
        fail("注册成功后取不到直连节点拨号器")
    }
    guard !(dialer is ChainedProxyDialer) else {
        fail("没配 dialer-proxy 的节点却走了链式拨号")
    }
    print("PASS 无链式 REALITY 节点仍是直连拨号器（默认路径未变）")
    let queue = makeQueue("direct")
    let semaphore = DispatchSemaphore(value: 0)
    let box = Box<Result<ProxyStream, Error>>()
    dialer.connect(host: opt("echo-host"), port: optUInt16("echo-port"),
                   queue: queue) { result in
        box.value = result
        semaphore.signal()
    }
    waitSemaphore(semaphore, seconds: 25, "直连 REALITY 连接")
    switch box.value {
    case .failure(let error):
        fail("直连 REALITY 连接失败：\(describe(error))")
    case .success(let stream):
        print("PASS 直连 REALITY（自建 socket）握手完成")
        echoRoundTrip(stream, size: optInt("size"), queue: queue,
                      label: "\(spec.kind) REALITY 直连")
    case nil:
        fail("直连 REALITY 连接无结果")
    }
}

// MARK: - mode：expect-fail

func runExpectFail() {
    let spec = nodeSpecFromOptions()
    let expect = optOr("expect", "")
    let queue = makeQueue("neg")
    let started = Date()
    let dialer = registerChain(spec)
    let semaphore = DispatchSemaphore(value: 0)
    let box = Box<String>()
    dialer.connect(host: opt("echo-host"), port: optUInt16("echo-port"),
                   queue: queue) { result in
        switch result {
        case .failure(let error):
            box.value = describe(error)
        case .success(let stream):
            stream.cancel()
            box.value = "SUCCESS"
        }
        semaphore.signal()
    }
    waitSemaphore(semaphore, seconds: 20, "负向用例（明确失败）")
    let elapsed = Date().timeIntervalSince(started)
    guard let message = box.value else { fail("负向用例无结果") }
    guard message != "SUCCESS" else { fail("负向用例本应失败，却连上了") }
    if !expect.isEmpty {
        // 同一失败在不同竞态下可能由不同方向先观测到（例如前置密码错误时，
        // 可能是「前置流在握手完成前关闭」，也可能是某个方向的 socket 读写
        // 先报 ECONNRESET）。--expect 用 | 分隔可接受的可读失败原因。
        let alternatives = expect.split(separator: "|").map(String.init)
        guard alternatives.contains(where: message.contains) else {
            fail("失败原因不含「\(expect)」：\(message)")
        }
    }
    guard elapsed < 15 else {
        fail("负向用例 \(String(format: "%.1f", elapsed))s 才失败（疑似挂死）")
    }
    print("PASS 负向用例在 \(String(format: "%.1f", elapsed))s 内明确失败：\(message)")
}

// MARK: - mode：udp-reject

func runUDPReject() {
    let logBox = Box<String>()
    Diag.sink = { _, message in
        if message.contains("UDP 不能链式转发") { logBox.value = message }
    }
    let spec = nodeSpecFromOptions()
    let dialer = registerChain(spec)
    let queue = makeQueue("udp")
    let transport = dialer.udpTransport(host: "127.0.0.1", port: 443, queue: queue)
    guard transport == nil else {
        transport?.close()
        fail("链式 REALITY 节点的 UDP 没有明确拒绝（返回了 transport，会绕过前置直连）")
    }
    guard let udpLog = logBox.value, !udpLog.isEmpty else {
        fail("链式 UDP 被丢弃但没有日志（用户无法排查）")
    }
    print("PASS 链式 REALITY 节点 UDP 明确拒绝：transport=nil，日志「\(udpLog)」")
}

// MARK: - mode：matrix

struct MatrixCase {
    let label: String
    let expected: Bool
    let spec: NodeSpec
}

func runMatrix() {
    let identity = "b831381d-6324-4d53-ad4f-8cda48b30811"
    let pubkey = "jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0"
    func spec(_ kind: String, _ network: String = "tcp",
              flow: String = "", reality: Bool = true,
              extraConfig: [String: String] = [:],
              extraMaps: [String: [String: String]] = [:]) -> NodeSpec {
        NodeSpec(kind: kind, server: "127.0.0.1", port: 4433,
                 identity: identity, network: network, flow: flow,
                 realityPublicKey: reality ? pubkey : "",
                 realityShortId: reality ? "0123456789abcdef" : "",
                 realitySNI: "www.apple.com", wsPath: "/",
                 grpcService: "GunService", httpupgradePath: "/",
                 alpn: "", extraConfig: extraConfig, extraMaps: extraMaps)
    }
    let cases: [MatrixCase] = [
        MatrixCase(label: "vless reality tcp", expected: true,
                   spec: spec("vless")),
        MatrixCase(label: "vless reality ws", expected: true,
                   spec: spec("vless", "ws")),
        MatrixCase(label: "vless reality grpc", expected: true,
                   spec: spec("vless", "grpc")),
        MatrixCase(label: "vless reality httpupgrade", expected: true,
                   spec: spec("vless", "httpupgrade")),
        MatrixCase(label: "vless reality tcp vision", expected: true,
                   spec: spec("vless", flow: "xtls-rprx-vision")),
        MatrixCase(label: "vless reality ws vision", expected: false,
                   spec: spec("vless", "ws", flow: "xtls-rprx-vision")),
        MatrixCase(label: "vless reality + shadowtls", expected: false,
                   spec: spec("vless", extraMaps: [
                       "shadow-tls-opts": ["host": "www.apple.com",
                                           "password": "x", "version": "3"],
                   ])),
        MatrixCase(label: "vless reality + mTLS/ECH/pinning", expected: false,
                   spec: spec("vless", extraConfig: [
                       "fingerprint": String(repeating: "0", count: 64),
                   ])),
        MatrixCase(label: "vless non-reality ws", expected: true,
                   spec: spec("vless", "ws", reality: false)),
        MatrixCase(label: "vless non-reality vision", expected: false,
                   spec: spec("vless", flow: "xtls-rprx-vision",
                              reality: false)),
        MatrixCase(label: "trojan reality tcp", expected: true,
                   spec: spec("trojan")),
        MatrixCase(label: "trojan reality ws", expected: true,
                   spec: spec("trojan", "ws")),
        MatrixCase(label: "trojan reality grpc", expected: true,
                   spec: spec("trojan", "grpc")),
        MatrixCase(label: "trojan reality quic", expected: false,
                   spec: spec("trojan", "quic")),
        MatrixCase(label: "trojan reality + mTLS/ECH/pinning", expected: false,
                   spec: spec("trojan", extraConfig: [
                       "fingerprint": String(repeating: "0", count: 64),
                   ])),
        MatrixCase(label: "vmess reality tcp", expected: true,
                   spec: spec("vmess")),
        MatrixCase(label: "vmess reality ws", expected: false,
                   spec: spec("vmess", "ws")),
        MatrixCase(label: "vmess reality + mTLS/ECH/pinning", expected: false,
                   spec: spec("vmess", extraConfig: [
                       "fingerprint": String(repeating: "0", count: 64),
                   ])),
    ]
    var failures = 0
    for item in cases {
        let actual = item.spec.makeDialer().supportsChaining
        print("MATRIX \(item.label)=\(actual ? "true" : "false")")
        if actual != item.expected {
            print("FAIL 矩阵用例「\(item.label)」期望 \(item.expected)，实际 \(actual)")
            failures += 1
        }
    }
    if failures > 0 { fail("矩阵 \(failures) 项与预期不符") }
    print("PASS 支持/拒绝矩阵 \(cases.count) 项与预期一致")
}

// MARK: - 入口

switch mode {
case "e2e":
    runE2E()
case "direct":
    runDirect()
case "expect-fail":
    runExpectFail()
case "udp-reject":
    runUDPReject()
case "matrix":
    runMatrix()
default:
    fail("未知 mode \(mode)")
}
