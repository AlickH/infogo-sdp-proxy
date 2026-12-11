import Foundation
import Network

/// dialer-proxy / underlying-proxy 真实链路自检探针。
///
/// 客户端侧走**生产代码**：`DialerRegistry.register` + `ChainedProxyDialer` +
/// 各协议自己的 `connectOver`。服务端由 scripts/run-dialer-proxy-selftest.sh
/// 起的本机 mihomo 提供（前置 SS inbound + 出口 VLESS inbound），目标是本机
/// TCP echo。
///
/// 每个 mode 是一个独立进程（registry 状态互不影响），脚本逐个调用并断言
/// 退出码与输出：
///   direct      对照：exit 节点不配前置，直连出口 inbound 回显 3 种尺寸
///   dialer      节点级 dialer-proxy=front（mihomo 写法）回显
///   underlying  节点级 underlying-proxy=front（Surge 写法）回显
///   group       组名解析：exit 的 dialer-proxy 指向组，组当前选中 mid，
///               mid 自己又配了 dialer-proxy=front（递归两层）
///   probe       测速路径必须走链：DialerRegistry.probe 返回非 nil
///   negative-self / negative-cycle / negative-missing / negative-protocol
///               负向：必须明确报错（退出码 0 + 输出「明确失败」）
///
/// 为什么不用 NE：这里直接驱动协议层，失败点就是链式拨号本身；进 NE 只会
/// 把同样的失败藏进 VPN 里更难定位。

setvbuf(stdout, nil, _IONBF, 0)

@Sendable func fail(_ message: String) -> Never {
    print("FAIL \(message)")
    exit(1)
}

// MARK: - 参数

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

/// 注册一个节点；失败直接打印原因并退出（注册失败本身就是被测行为时，
/// 由 negative-* 分支自己判断）。
@discardableResult
func register(_ policy: String, _ type: String, _ config: [String: String],
              maps: [String: [String: String]] = [:]) -> Bool {
    let ok = DialerRegistry.shared.register(policy: policy, type: type,
                                            config: config, maps: maps)
    if !ok, let reason = DialerRegistry.shared.registrationError(for: policy) {
        print("REGISTER-REJECT \(policy)：\(reason)")
    }
    return ok
}

// MARK: - echo 用例

@Sendable func describe(_ error: Error) -> String {
    (error as? LocalizedError)?.errorDescription ?? error.localizedDescription
}

/// 通过 dialer 连到 echo 并回显 size 字节，逐字节比较。
func echoRoundTrip(_ dialer: ProxyDialer, host: String, port: UInt16,
                   size: Int, label: String) {
    let queue = DispatchQueue(label: "dialer-proxy.echo.\(size)")
    let semaphore = DispatchSemaphore(value: 0)
    let box = EchoResultBox()

    dialer.connect(host: host, port: port, queue: queue) { result in
        switch result {
        case .failure(let error):
            box.error = describe(error)
            semaphore.signal()
        case .success(let stream):
            let payload = Data((0..<size).map { UInt8(($0 * 31 + 7) & 0xff) })
            stream.send(payload) { error in
                if let error {
                    box.error = describe(error)
                    stream.cancel()
                    semaphore.signal()
                    return
                }
                var received = Data()
                func readMore() {
                    stream.receive(maximumLength: 64 * 1024) { data, isDone, error in
                        if let error {
                            box.error = describe(error)
                            stream.cancel()
                            semaphore.signal()
                            return
                        }
                        if let data { received.append(data) }
                        if received.count >= size {
                            stream.cancel()
                            if received.prefix(size) == payload {
                                semaphore.signal()
                            } else {
                                box.error = "回显内容不一致（收到 \(received.count) 字节）"
                                semaphore.signal()
                            }
                            return
                        }
                        if isDone {
                            box.error = "对端提前关闭（收到 \(received.count)/\(size) 字节）"
                            semaphore.signal()
                            return
                        }
                        readMore()
                    }
                }
                readMore()
            }
        }
    }
    guard semaphore.wait(timeout: .now() + 15) == .success else {
        fail("\(label) \(size)B 超时")
    }
    if let error = box.error { fail("\(label) \(size)B：\(error)") }
    print("PASS \(label) 回显 \(size)B 逐字节一致")
}

final class EchoResultBox: @unchecked Sendable {
    var error: String?
    var rtt: Double?
}

func echoCases(_ policy: String, label: String) {
    guard let dialer = DialerRegistry.shared.dialer(for: policy) else {
        fail("\(policy) 没有注册成功")
    }
    let host = opt("echo-host")
    let port = optUInt16("echo-port")
    for size in [64, 1200, 8192] {
        echoRoundTrip(dialer, host: host, port: port, size: size,
                      label: "\(label)(\(policy))")
    }
}

func exitConfig() -> [String: String] {
    var config: [String: String] = ["server": opt("exit-server"),
                                    "port": opt("exit-port"),
                                    "uuid": opt("exit-uuid")]
    let env = ProcessInfo.processInfo.environment
    if env["EXIT_TLS"] == "1" {
        config["tls"] = "true"
        if let sni = env["EXIT_SNI"], !sni.isEmpty { config["sni"] = sni }
        if env["EXIT_SKIP_VERIFY"] == "1" { config["skip-cert-verify"] = "true" }
    }
    return config
}

func exitMaps() -> [String: [String: String]] {
    let env = ProcessInfo.processInfo.environment
    guard let pub = env["EXIT_REALITY_PUBKEY"], !pub.isEmpty else { return [:] }
    return ["reality-opts": ["public-key": pub,
                             "short-id": env["EXIT_REALITY_SHORT_ID"] ?? ""]]
}

func midConfig() -> [String: String] {
    ["server": opt("mid-server"), "port": opt("mid-port"),
     "uuid": opt("mid-uuid")]
}

func frontConfig() -> [String: String] {
    ["server": opt("front-server"), "port": opt("front-port"),
     "cipher": opt("front-cipher"), "password": opt("front-password")]
}

// MARK: - 负向公共

func expectConnectFailure(_ policy: String, contains needle: String) {
    guard let dialer = DialerRegistry.shared.dialer(for: policy) else {
        fail("\(policy) 没有注册成功，无法验证连接期报错")
    }
    let queue = DispatchQueue(label: "dialer-proxy.negative")
    let semaphore = DispatchSemaphore(value: 0)
    let box = EchoResultBox()
    dialer.connect(host: "example.invalid", port: 80, queue: queue) { result in
        if case .failure(let error) = result {
            box.error = describe(error)
        }
        semaphore.signal()
    }
    guard semaphore.wait(timeout: .now() + 10) == .success else {
        fail("\(policy) 负向用例超时（预期明确失败）")
    }
    guard let error = box.error else {
        fail("\(policy) 预期明确失败，实际连接成功")
    }
    guard error.contains(needle) else {
        fail("\(policy) 报错不含「\(needle)」：\(error)")
    }
    print("PASS \(policy) 明确失败：\(error)")
}

// MARK: - 场景

switch mode {
case "direct":
    // 对照：出口 inbound 本身可达，没有前置也能通。
    guard register("exit", "vless", exitConfig(), maps: exitMaps()) else { fail("注册 exit 失败") }
    echoCases("exit", label: "对照直连")

case "dialer":
    guard register("front", "shadowsocks", frontConfig()) else { fail("注册 front 失败") }
    var exit = exitConfig()
    exit["dialer-proxy"] = "front"
    guard register("exit", "vless", exit, maps: exitMaps()) else { fail("注册 exit 失败") }
    echoCases("exit", label: "dialer-proxy")

case "underlying":
    guard register("front", "shadowsocks", frontConfig()) else { fail("注册 front 失败") }
    var exit = exitConfig()
    exit["underlying-proxy"] = "front"
    guard register("exit", "vless", exit, maps: exitMaps()) else { fail("注册 exit 失败") }
    echoCases("exit", label: "underlying-proxy")

case "group":
    guard register("front", "shadowsocks", frontConfig()) else { fail("注册 front 失败") }
    var mid = midConfig()
    mid["dialer-proxy"] = "front"
    guard register("mid", "vless", mid) else { fail("注册 mid 失败") }
    // 组名到节点的解析由 MergedProvider 注入；这里注入等价的最小实现，
    // 模拟「组当前选中 mid」。
    DialerRegistry.shared.setPolicyResolver { name in
        name.lowercased() == "exit-group" ? .node("mid") : .unknown
    }
    var exit = exitConfig()
    exit["dialer-proxy"] = "Exit-Group"
    guard register("exit", "vless", exit, maps: exitMaps()) else { fail("注册 exit 失败") }
    echoCases("exit", label: "组级 dialer-proxy(exit→Exit-Group→mid→front)")

case "group-inherit":
    // 组级 dialer-proxy：组上配置对成员生效。字段合并走生产代码里的
    // MergedProvider.groupChainFields（注册流式上游时用的同一个函数），
    // 然后把合并结果真正注册成节点做回显——证明组级配置最终生效。
    guard register("front", "shadowsocks", frontConfig()) else { fail("注册 front 失败") }
    let node = Profile.Proxy(name: "exit", type: "vless", fields: exitConfig())
    let profile = Profile(proxies: [node], proxyGroups: [
        Profile.ProxyGroup(name: "Chain", type: "select",
                           proxies: ["exit"], dialerProxy: "front"),
    ])
    let inherited = MergedProvider.groupChainFields(profile: profile).dialer["exit"] ?? ""
    guard inherited == "front" else {
        fail("组级 dialer-proxy 没有继承到成员：\(inherited)")
    }
    var exit = exitConfig()
    exit["dialer-proxy"] = inherited
    guard register("exit", "vless", exit, maps: exitMaps()) else { fail("注册 exit 失败") }
    echoCases("exit", label: "组级 dialer-proxy 继承")

case "anytls-chain":
    // AnyTLS 总是 TLS：链式路径要验证「TLS-over-前置流 + AnyTLS 会话」。
    guard register("front", "shadowsocks", frontConfig()) else { fail("注册 front 失败") }
    var any: [String: String] = [
        "server": opt("exit-server"), "port": opt("anytls-port"),
        "password": opt("anytls-password"),
        // 自签证书：只跳过校验，TLS 握手本身仍真实执行。
        "skip-cert-verify": "true",
    ]
    any["dialer-proxy"] = "front"
    guard register("anytls", "anytls", any) else { fail("注册 anytls 失败") }
    echoCases("anytls", label: "AnyTLS 链式")

case "snell-chain":
    guard register("front", "shadowsocks", frontConfig()) else { fail("注册 front 失败") }
    var snell: [String: String] = [
        "server": opt("exit-server"), "port": opt("snell-port"),
        "psk": opt("snell-psk"), "version": "4",
    ]
    snell["dialer-proxy"] = "front"
    guard register("snell", "snell", snell) else { fail("注册 snell 失败") }
    echoCases("snell", label: "Snell 链式")

case "probe":
    guard register("front", "shadowsocks", frontConfig()) else { fail("注册 front 失败") }
    var exit = exitConfig()
    exit["dialer-proxy"] = "front"
    guard register("exit", "vless", exit, maps: exitMaps()) else { fail("注册 exit 失败") }
    let semaphore = DispatchSemaphore(value: 0)
    let box = EchoResultBox()
    let started = DialerRegistry.shared.probe(policy: "exit",
                                              target: DialerRegistry.ProbeTarget(host: "127.0.0.1",
                                                                                 port: optUInt16("echo-port"))) { ms in
        box.rtt = ms
        semaphore.signal()
    }
    guard started else { fail("probe 未启动") }
    guard semaphore.wait(timeout: .now() + 15) == .success, let rtt = box.rtt else {
        fail("链式探测失败（预期沿前置链测到节点服务器）")
    }
    print(String(format: "PASS 测速走链：exit 探测 %.1fms", rtt))

case "negative-self":
    var exit = exitConfig()
    exit["dialer-proxy"] = "self"
    guard !register("self", "vless", exit) else {
        fail("dialer-proxy 指向自己没有在注册阶段拒绝")
    }
    guard DialerRegistry.shared.chainRejectionsSnapshot()["self"] != nil else {
        fail("自引用没有被记为「链式配置非法」，启动期无法 fail-fast")
    }
    print("PASS 自引用在注册阶段明确拒绝")

case "negative-cycle":
    guard register("front", "shadowsocks", frontConfig()) else { fail("注册 front 失败") }
    var a = exitConfig()
    a["dialer-proxy"] = "cycle-b"
    var b = midConfig()
    b["dialer-proxy"] = "cycle-a"
    // a/b 的服务器都在本机 mihomo 上，构造的是纯配置环路。
    a["server"] = midConfig()["server"]
    a["port"] = midConfig()["port"]
    guard register("cycle-a", "vless", a),
          register("cycle-b", "vless", b) else {
        fail("构造环路节点注册失败")
    }
    expectConnectFailure("cycle-a", contains: "环路")

case "negative-missing":
    guard register("front", "shadowsocks", frontConfig()) else { fail("注册 front 失败") }
    var exit = exitConfig()
    exit["dialer-proxy"] = "no-such-policy"
    guard register("exit", "vless", exit) else {
        fail("指向不存在策略的节点注册失败（应在连接阶段报错）")
    }
    expectConnectFailure("exit", contains: "不存在")

case "negative-protocol":
    // VMess 当前没有 connectOver：配了前置必须在注册阶段明确拒绝，
    // 不能静默直连。
    guard register("front", "shadowsocks", frontConfig()) else { fail("注册 front 失败") }
    var vmess: [String: String] = [
        "server": opt("exit-server"), "port": opt("exit-port"),
        "uuid": opt("exit-uuid"), "alterId": "0", "cipher": "auto",
    ]
    vmess["dialer-proxy"] = "front"
    guard !register("vmess-chain", "vmess", vmess) else {
        fail("没有 connectOver 的协议配了 dialer-proxy 却注册成功")
    }
    let reason = DialerRegistry.shared.registrationError(for: "vmess-chain") ?? ""
    guard reason.contains("链式") else {
        fail("拒绝原因不明确：\(reason)")
    }
    guard DialerRegistry.shared.chainRejectionsSnapshot()["vmess-chain"] != nil else {
        fail("链式非法配置没有被记录，启动期无法 fail-fast")
    }
    print("PASS 不支持链式的协议明确拒绝：\(reason)")

case "negative-chained-protocol":
    // 前置本身可用，但节点的协议变体不支持链式（socks5-tls 需要在流上再 TLS）。
    guard register("front", "shadowsocks", frontConfig()) else { fail("注册 front 失败") }
    let cfg: [String: String] = [
        "server": opt("front-server"), "port": opt("front-port"),
        "dialer-proxy": "front",
    ]
    guard !register("socks-tls", "socks5-tls", cfg) else {
        fail("socks5-tls 配 dialer-proxy 却注册成功")
    }
    print("PASS socks5-tls 变体明确拒绝链式")

default:
    fail("未知 mode \(mode)")
}

exit(0)
