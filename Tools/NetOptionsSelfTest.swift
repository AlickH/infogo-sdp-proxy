import Foundation
import Network
import Darwin

// 节点级网络选项（mihomo BasicOption：interface-name / tfo / mptcp /
// routing-mark / ip-version）的自检探针。
//
// 直接编译生产代码（ProxyTransport 的 NetOptions、DirectEgress、SOCKS5Dialer、
// HTTPProxyDialer、TrojanDialer），不依赖 NE/VPN：
//   - `--unit`：解析/拒绝语义、ip-version 解析、网卡绑定参数、各协议
//     `supports()` 的注册期结论（纯参数级断言）；
//   - `direct` / `socks5` / `http` / `trojan`：真实拨号 + TCP echo 回显
//     （DIRECT 直连，代理协议拨本机 mihomo inbound）。
//
// 退出码：0 = 符合预期（成功 / --expect-fail 确实失败）；1 = 不符合预期；
//         2 = 参数错误。

// ── 生产代码依赖的最小桩（Dialer.swift 会带入整个注册表）───────────────

protocol UDPFlowTransport: AnyObject {
    func send(_ payload: Data, host: String, port: UInt16) -> Error?
    func receive() -> (payload: Data, address: String)?
    func close()
}

protocol ProxyDialer: AnyObject {
    static var types: [String] { get }
    static func supports(config: [String: String],
                         maps: [String: [String: String]]) -> Bool
    init(name: String, config: [String: String], maps: [String: [String: String]])
    func connect(host: String, port: UInt16, queue: DispatchQueue,
                 completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void)
    func connectTimed(host: String, port: UInt16, queue: DispatchQueue,
                      timing: @escaping @Sendable (Int) -> Void,
                      completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void)
    func connectOver(base: ProxyStream, host: String, port: UInt16,
                     queue: DispatchQueue,
                     completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void)
    var upstreamServer: (host: String, port: UInt16)? { get }
    var supportsChaining: Bool { get }
    func udpTransport(host: String, port: UInt16,
                      queue: DispatchQueue) -> UDPFlowTransport?
}

extension ProxyDialer {
    static func supports(config: [String: String],
                         maps: [String: [String: String]]) -> Bool { true }

    func udpTransport(host: String, port: UInt16,
                      queue: DispatchQueue) -> UDPFlowTransport? { nil }

    var supportsChaining: Bool { false }

    func connectOver(base: ProxyStream, host: String, port: UInt16,
                     queue: DispatchQueue,
                     completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        base.cancel()
        completion(.failure(DialerError.badConfig("该协议不支持链式拨号")))
    }

    func connectTimed(host: String, port: UInt16, queue: DispatchQueue,
                      timing: @escaping @Sendable (Int) -> Void,
                      completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        connect(host: host, port: port, queue: queue, completion: completion)
    }

    var upstreamServer: (host: String, port: UInt16)? { nil }
}

// ── 通用工具 ─────────────────────────────────────────────────────────

let probeQueue = DispatchQueue(label: "net-options-probe")

func fail(_ message: String) -> Never {
    print("FAIL \(message)")
    exit(1)
}

final class Box<T>: @unchecked Sendable {
    var value: Result<T, Error>?
}

/// 同步等待异步结果（自检探针里用信号量最直接）。
func awaitResult<T>(timeout: TimeInterval = 20,
                    _ body: (@escaping @Sendable (Result<T, Error>) -> Void) -> Void)
    -> Result<T, Error> {
    let semaphore = DispatchSemaphore(value: 0)
    let box = Box<T>()
    body { result in
        box.value = result
        semaphore.signal()
    }
    if semaphore.wait(timeout: .now() + timeout) != .success {
        return .failure(DialerError.transport("自检等待超时 \(timeout)s"))
    }
    return box.value ?? .failure(DialerError.transport("没有回调结果"))
}

func parseHostPort(_ text: String) -> (host: String, port: UInt16)? {
    if text.hasPrefix("[") {
        guard let close = text.firstIndex(of: "]") else { return nil }
        let host = String(text[text.index(after: text.startIndex)..<close])
        let rest = text[text.index(after: close)...]
        guard rest.hasPrefix(":"), let port = UInt16(rest.dropFirst()) else { return nil }
        return (host, port)
    }
    guard let colon = text.lastIndex(of: ":") else { return nil }
    let host = String(text[..<colon])
    guard let port = UInt16(text[text.index(after: colon)...]), !host.isEmpty else {
        return nil
    }
    return (host, port)
}

/// 发 n 字节并读回同样长度；内容逐字节比对。
func echoRoundTrip(stream: ProxyStream, bytes: Int) -> Result<Void, Error> {
    var payload = Data()
    payload.reserveCapacity(bytes)
    for i in 0..<bytes { payload.append(UInt8(i & 0xff)) }

    let sendResult: Result<Void, Error> = awaitResult {
        (done: @escaping @Sendable (Result<Void, Error>) -> Void) in
        stream.send(payload) { error in
            if let error { done(.failure(error)) } else { done(.success(())) }
        }
    }
    if case .failure(let error) = sendResult {
        stream.cancel()
        return .failure(error)
    }

    let received: Result<Data, Error> = awaitResult {
        (done: @escaping @Sendable (Result<Data, Error>) -> Void) in
        var buffer = Data()
        func step() {
            stream.receive(maximumLength: bytes - buffer.count) { data, _, error in
                if let error {
                    done(.failure(DialerError.transport("读取回显失败：\(error)")))
                    return
                }
                if let data { buffer.append(data) }
                if buffer.count >= bytes {
                    done(.success(buffer))
                } else {
                    step()
                }
            }
        }
        step()
    }
    stream.cancel()
    switch received {
    case .failure(let error):
        return .failure(error)
    case .success(let echoed):
        guard echoed == payload else {
            return .failure(DialerError.transport(
                "回显不一致（收到 \(echoed.count)B，期望 \(bytes)B）"))
        }
        return .success(())
    }
}

/// 在独立队列上做回显。
///
/// 拨号的 completion 在连接的串行队列上跑；如果直接在它里面用信号量等
/// send/receive 完成，会把这个队列堵死（完成回调永远排不上）→ 死锁。
func echoThen(_ stream: ProxyStream, bytes: Int,
              done: @escaping @Sendable (Result<Void, Error>) -> Void) {
    DispatchQueue.global().async {
        done(echoRoundTrip(stream: stream, bytes: bytes))
    }
}

func describe(_ error: Error) -> String {
    (error as? LocalizedError)?.errorDescription ?? "\(error)"
}

// ── 参数 ─────────────────────────────────────────────────────────────

struct ProbeArgs {
    var mode = ""
    var unit = false
    var config: [String: String] = [:]
    var targetHost = ""
    var targetPort: UInt16 = 0
    var bytes = 0
    var expectFail = false
    var expectError = ""
    var serverHost = ""
    var serverPort: UInt16 = 0
    var skipCertVerify = false

    init(_ arguments: [String]) {
        var rest = arguments
        while let argument = rest.first {
            rest.removeFirst()
            switch argument {
            case "--unit":
                unit = true
            case "--config":
                guard let pair = rest.first else { fail("--config 缺少 key=value") }
                rest.removeFirst()
                guard let eq = pair.firstIndex(of: "=") else {
                    fail("--config 不是 key=value：\(pair)")
                }
                config[String(pair[..<eq])] = String(pair[pair.index(after: eq)...])
            case "--target":
                guard let value = rest.first, let parsed = parseHostPort(value) else {
                    fail("--target 不是 host:port")
                }
                rest.removeFirst()
                targetHost = parsed.host
                targetPort = parsed.port
            case "--server":
                guard let value = rest.first, let parsed = parseHostPort(value) else {
                    fail("--server 不是 host:port")
                }
                rest.removeFirst()
                serverHost = parsed.host
                serverPort = parsed.port
            case "--bytes":
                guard let value = rest.first, let n = Int(value) else { fail("--bytes 非法") }
                rest.removeFirst()
                bytes = n
            case "--expect-fail":
                expectFail = true
            case "--expect-error":
                guard let value = rest.first else { fail("--expect-error 缺少内容") }
                rest.removeFirst()
                expectError = value
            case "--skip-cert-verify":
                skipCertVerify = true
            default:
                guard mode.isEmpty, !argument.hasPrefix("-") else {
                    fail("未知参数：\(argument)")
                }
                mode = argument
            }
        }
    }
}

// ── 结果断言 ─────────────────────────────────────────────────────────

func expectFailureOrPass(_ result: Result<Void, Error>, label: String,
                          expectFail: Bool, expectError: String) -> Never {
    switch result {
    case .success:
        if expectFail {
            print("FAIL \(label)：期望失败但成功了")
            exit(1)
        }
        print("PASS \(label)")
    case .failure(let error):
        let message = describe(error)
        if expectFail {
            if !expectError.isEmpty && !message.contains(expectError) {
                print("FAIL \(label)：失败原因不含「\(expectError)」：\(message)")
                exit(1)
            }
            print("EXPECTED-REJECT \(label)：\(message)")
        } else {
            print("FAIL \(label)：\(message)")
            exit(1)
        }
    }
    exit(0)
}

// ── --unit：解析 / 拒绝 / 参数级断言 ─────────────────────────────────

var unitPassed = 0
var unitFailed = 0

func check(_ name: String, _ condition: Bool, _ detail: @autoclosure () -> String = "") {
    if condition {
        unitPassed += 1
        print("  PASS  \(name)")
    } else {
        unitFailed += 1
        print("  FAIL  \(name)\(detail().isEmpty ? "" : "：\(detail())")")
    }
}

func runUnit() -> Never {
    setvbuf(stdout, nil, _IONBF, 0)
    print("=== 网络选项参数级断言（NetOptions / 各协议 supports）===")

    // 默认：不配置任何选项 = 现行为
    let plain = NetOptions.parse(config: ["server": "127.0.0.1", "port": "443"])
    check("默认无选项解析成功", plain.error == nil, plain.error ?? "")
    check("默认无选项 hasOptions=false", !plain.options.hasOptions)
    check("默认 ip-version=dual", plain.options.ipVersion == .dual)

    // interface-name
    let primary = primaryInterfaceName()
    let withInterface = NetOptions.parse(config: ["interface-name": primary])
    check("interface-name=\(primary) 解析成功", withInterface.error == nil,
          withInterface.error ?? "")
    check("interface-name 生效后 hasOptions=true", withInterface.options.hasOptions)
    let missingInterface = NetOptions.parse(config: ["interface-name": "en4242"])
    check("不存在的网卡被拒绝",
          missingInterface.error?.contains("不存在") == true,
          missingInterface.error ?? "nil")

    // tfo / mptcp / routing-mark：平台不支持 → 明确拒绝
    check("tfo=true 明确拒绝",
          NetOptions.parse(config: ["tfo": "true"]).error?
            .contains("tfo=true 未实现") == true)
    check("mptcp=true 明确拒绝",
          NetOptions.parse(config: ["mptcp": "true"]).error?
            .contains("mptcp=true 未实现") == true)
    let mark = NetOptions.parse(config: ["routing-mark": "123"])
    check("routing-mark=123 明确拒绝", mark.error?.contains("不支持") == true,
          mark.error ?? "nil")
    check("routing-mark=0 视为未配置",
          NetOptions.parse(config: ["routing-mark": "0"]).error == nil)
    check("routing-mark 非整数明确拒绝",
          NetOptions.parse(config: ["routing-mark": "abc"]).error?
            .contains("不是整数") == true)

    // ip-version：mihomo 的全部合法值
    for value in ["dual", "ipv4", "ipv6", "ipv4-prefer", "ipv6-prefer"] {
        check("ip-version=\(value) 合法",
              NetOptions.parse(config: ["ip-version": value]).error == nil)
    }
    check("ip-version=ipv4only 明确拒绝",
          NetOptions.parse(config: ["ip-version": "ipv4only"]).error?
            .contains("非法") == true)

    // ip-version 连接族：字面量冲突必须明确失败
    func version(_ raw: String) -> NetOptions {
        NetOptions.parse(config: ["ip-version": raw]).options
    }
    func address(_ raw: String, _ host: String) -> Result<String, Error> {
        version(raw).dialAddress(for: host)
    }
    if case .success(let address) = address("ipv4", "127.0.0.1") {
        check("ipv4 接受 IPv4 字面量", address == "127.0.0.1")
    } else {
        check("ipv4 接受 IPv4 字面量", false)
    }
    if case .success(let address) = address("ipv6", "::1") {
        check("ipv6 接受 IPv6 字面量", address == "::1")
    } else {
        check("ipv6 接受 IPv6 字面量", false)
    }
    check("ipv6 拒绝 IPv4 字面量（族冲突）",
          errorContains(address("ipv6", "127.0.0.1"), "冲突"))
    check("ipv4 拒绝 IPv6 字面量（族冲突）",
          errorContains(address("ipv4", "::1"), "冲突"))
    check("ipv4 解析 localhost → 127.0.0.1",
          successValue(address("ipv4", "localhost")) == "127.0.0.1")
    check("ipv6 解析 localhost → ::1",
          successValue(address("ipv6", "localhost")) == "::1")
    check("ipv4-prefer 解析 localhost → 127.0.0.1",
          successValue(address("ipv4-prefer", "localhost")) == "127.0.0.1")
    check("ipv6-prefer 解析 localhost → ::1",
          successValue(address("ipv6-prefer", "localhost")) == "::1")
    check("prefer 不改写 IPv6 字面量",
          successValue(address("ipv4-prefer", "::1")) == "::1")

    // 回环目标不绑定网卡（mihomo bind_darwin 语义）
    check("回环目标跳过网卡绑定",
          NetOptions.skipsInterfaceBinding("127.0.0.1")
              && NetOptions.skipsInterfaceBinding("::1")
              && NetOptions.skipsInterfaceBinding("localhost"))
    check("普通目标不跳过网卡绑定",
          !NetOptions.skipsInterfaceBinding("192.168.77.253"))

    // 参数级证据：requiredInterface 真的被设上（不是只在配置里记一笔）
    let tcp = NWProtocolTCP.Options()
    let params = NWParameters(tls: nil, tcp: tcp)
    let bindError = withInterface.options.applyInterface(
        to: params, destination: "192.168.77.253")
    check("interface-name 应用到 NWParameters.requiredInterface",
          bindError == nil && params.requiredInterface?.name == primary,
          "error=\(bindError ?? "nil") iface=\(params.requiredInterface?.name ?? "nil")")
    let loopbackParams = NWParameters(tls: nil, tcp: tcp)
    check("回环目标不设置 requiredInterface",
          withInterface.options.applyInterface(
            to: loopbackParams, destination: "127.0.0.1") == nil
              && loopbackParams.requiredInterface == nil)
    var notOnPath = NetOptions()
    notOnPath.interfaceName = "lo0"
    let notOnPathError = notOnPath.applyInterface(
        to: NWParameters(tls: nil, tcp: tcp), destination: "192.168.77.253")
    check("存在但不在当前路径的网卡明确报错",
          notOnPathError?.contains("不在当前网络路径") == true,
          notOnPathError ?? "nil")

    // 注册期结论：非法/未实现选项让各协议 supports() 拒绝
    let badConfigs: [(String, [String: String])] = [
        ("tfo", ["tfo": "true"]),
        ("mptcp", ["mptcp": "true"]),
        ("routing-mark", ["routing-mark": "100"]),
        ("坏 ip-version", ["ip-version": "ipv4only"]),
    ]
    for (label, extra) in badConfigs {
        var config: [String: String] = ["server": "127.0.0.1", "port": "443"]
        config.merge(extra) { _, new in new }
        check("SOCKS5Dialer.supports 拒绝 \(label)",
              !SOCKS5Dialer.supports(config: config, maps: [:]))
        check("HTTPProxyDialer.supports 拒绝 \(label)",
              !HTTPProxyDialer.supports(config: config, maps: [:]))
        check("TrojanDialer.supports 拒绝 \(label)",
              !TrojanDialer.supports(config: config, maps: [:]))
    }
    var goodConfig: [String: String] = ["server": "127.0.0.1", "port": "443",
                                        "password": "testpass"]
    goodConfig["ip-version"] = "ipv4"
    check("SOCKS5Dialer.supports 接受 ip-version=ipv4",
          SOCKS5Dialer.supports(config: goodConfig, maps: [:]))
    check("HTTPProxyDialer.supports 接受 ip-version=ipv4",
          HTTPProxyDialer.supports(config: goodConfig, maps: [:]))
    check("TrojanDialer.supports 接受 ip-version=ipv4",
          TrojanDialer.supports(config: goodConfig, maps: [:]))
    var quicConfig: [String: String] = ["server": "127.0.0.1", "port": "443",
                                        "password": "testpass",
                                        "network": "quic",
                                        "ip-version": "ipv4"]
    check("TrojanDialer.supports 拒绝 quic + 网络选项",
          !TrojanDialer.supports(config: quicConfig, maps: [:]))
    quicConfig.removeValue(forKey: "ip-version")
    check("TrojanDialer.supports 接受纯 quic（无网络选项）",
          TrojanDialer.supports(config: quicConfig, maps: [:]))

    // 注册阶段统一校验（StreamProxyEngine.register 用的同一个函数）
    check("注册校验：socks5 + ip-version=ipv4 通过",
          NetOptions.registrationRejection(
            type: "socks5", config: ["ip-version": "ipv4"]) == nil)
    check("注册校验：trojan + interface-name 通过",
          NetOptions.registrationRejection(
            type: "trojan", config: ["interface-name": primary]) == nil)
    let unwired = NetOptions.registrationRejection(
        type: "vless", config: ["interface-name": primary])
    check("注册校验：未接线协议（vless）明确拒绝",
          unwired?.contains("尚未接线") == true, unwired ?? "nil")
    let chained = NetOptions.registrationRejection(
        type: "socks5",
        config: ["ip-version": "ipv4", "dialer-proxy": "前置"])
    check("注册校验：链式拨号 + 网络选项明确拒绝",
          chained?.contains("链式拨号") == true, chained ?? "nil")
    let badRegistration = NetOptions.registrationRejection(
        type: "http", config: ["tfo": "true"])
    check("注册校验：非法取值明确拒绝",
          badRegistration?.contains("tfo=true 未实现") == true,
          badRegistration ?? "nil")
    check("注册校验：无网络选项时任何类型都通过",
          NetOptions.registrationRejection(
            type: "vless", config: ["server": "1.2.3.4", "port": "443"]) == nil)

    print("通过 \(unitPassed) 项，失败 \(unitFailed) 项")
    exit(unitFailed == 0 ? 0 : 1)
}

func primaryInterfaceName() -> String {
    var head: UnsafeMutablePointer<ifaddrs>?
    guard getifaddrs(&head) == 0 else { return "en0" }
    defer { freeifaddrs(head) }
    var pointer = head
    while let current = pointer {
        defer { pointer = current.pointee.ifa_next }
        let family = current.pointee.ifa_addr?.pointee.sa_family
        guard family == UInt8(AF_INET) else { continue }
        let name = String(cString: current.pointee.ifa_name)
        guard name.hasPrefix("en") else { continue }
        return name
    }
    return "en0"
}

func errorContains(_ result: Result<String, Error>, _ needle: String) -> Bool {
    if case .failure(let error) = result {
        return describe(error).contains(needle)
    }
    return false
}

func successValue(_ result: Result<String, Error>) -> String? {
    if case .success(let value) = result { return value }
    return nil
}

// ── 拨号模式 ─────────────────────────────────────────────────────────

func makeDialConfig(_ args: ProbeArgs) -> [String: String] {
    var config = args.config
    if !args.serverHost.isEmpty {
        config["server"] = args.serverHost
        config["port"] = String(args.serverPort)
    }
    if args.skipCertVerify { config["skip-cert-verify"] = "true" }
    return config
}

func dialAndEcho(_ args: ProbeArgs) -> Result<Void, Error> {
    let config = makeDialConfig(args)
    let parsed = NetOptions.parse(config: config)
    if let error = parsed.error {
        return .failure(DialerError.badConfig(error))
    }

    let target = (host: args.targetHost, port: args.targetPort)
    switch args.mode {
    case "direct":
        return awaitResult { (done: @escaping @Sendable (Result<Void, Error>) -> Void) in
            DirectEgress.dial(host: target.host, port: target.port,
                              queue: probeQueue, net: parsed.options) { result in
                switch result {
                case .failure(let error): done(.failure(error))
                case .success(let stream):
                    echoThen(stream, bytes: args.bytes, done: done)
                }
            }
        }
    case "socks5":
        let dialer = SOCKS5Dialer(name: "probe", config: config)
        guard SOCKS5Dialer.supports(config: config, maps: [:]) else {
            return .failure(DialerError.badConfig("SOCKS5Dialer.supports 返回 false"))
        }
        return awaitResult { (done: @escaping @Sendable (Result<Void, Error>) -> Void) in
            dialer.connect(host: target.host, port: target.port,
                           queue: probeQueue) { result in
                switch result {
                case .failure(let error): done(.failure(error))
                case .success(let stream):
                    echoThen(stream, bytes: args.bytes, done: done)
                }
            }
        }
    case "http":
        let dialer = HTTPProxyDialer(name: "probe", config: config)
        guard HTTPProxyDialer.supports(config: config, maps: [:]) else {
            return .failure(DialerError.badConfig("HTTPProxyDialer.supports 返回 false"))
        }
        return awaitResult { (done: @escaping @Sendable (Result<Void, Error>) -> Void) in
            dialer.connect(host: target.host, port: target.port,
                           queue: probeQueue) { result in
                switch result {
                case .failure(let error): done(.failure(error))
                case .success(let stream):
                    echoThen(stream, bytes: args.bytes, done: done)
                }
            }
        }
    case "trojan":
        let dialer = TrojanDialer(name: "probe", config: config)
        guard TrojanDialer.supports(config: config, maps: [:]) else {
            return .failure(DialerError.badConfig("TrojanDialer.supports 返回 false"))
        }
        return awaitResult { (done: @escaping @Sendable (Result<Void, Error>) -> Void) in
            dialer.connect(host: target.host, port: target.port,
                           queue: probeQueue) { result in
                switch result {
                case .failure(let error): done(.failure(error))
                case .success(let stream):
                    echoThen(stream, bytes: args.bytes, done: done)
                }
            }
        }
    default:
        return .failure(DialerError.badConfig("未知模式 \(args.mode)"))
    }
}

// ── 入口 ─────────────────────────────────────────────────────────────

@main
struct NetOptionsProbe {
    static func main() {
        let args = ProbeArgs(Array(CommandLine.arguments.dropFirst()))
        setvbuf(stdout, nil, _IONBF, 0)

        if args.unit { runUnit() }

        guard !args.mode.isEmpty else {
            print("用法：net-options-selftest --unit | "
                  + "direct|socks5|http|trojan --target host:port --bytes N "
                  + "[--server host:port] [--config k=v]... "
                  + "[--expect-fail] [--expect-error 文本]")
            exit(2)
        }

        // DIRECT 默认出口要自动探测物理网卡；代理拨号不需要，但预热无副作用。
        PhysicalPath.shared.start()

        let label = "\(args.mode) target=\(args.targetHost):\(args.targetPort) "
            + "bytes=\(args.bytes) options=\(makeDialConfig(args))"

        if let parseError = NetOptions.parse(config: makeDialConfig(args)).error,
           !args.expectFail {
            fail("\(label) 解析失败：\(parseError)")
        }

        expectFailureOrPass(dialAndEcho(args), label: label,
                            expectFail: args.expectFail,
                            expectError: args.expectError)
    }
}
