// JLS 客户端自检探针（真实 mihomo anytls inbound + jls-config）。
//
// 用法见 scripts/run-jls-selftest.sh。编译的是生产代码：
//   - ne/Proxy/AnyTLS/AnyTLSDialer.swift（JLS 接线在这里）
//   - ne/Proxy/Core/JLS.swift（JLS 客户端协议：选项解析 + 认证计算 + 转发流）
//   - ne/Proxy/Reality/RealityTLS.mm（TLS 1.3 握手 + 两个 JLS additive hook）
//
// 子命令：
//   anytls      AnyTLS（JLS 外层）→ 目标 echo，发送/读回 N 字节逐字节比对
//   udp         AnyTLS UOT（JLS 外层）→ UDP echo
//   supports    注册期 supports() 接受/拒绝矩阵（不联网）
//   expect-fail 期望拨号/回显失败（负向用例），打印 FAIL 原因
//
// 退出码：0 = 符合预期；1 = 不符合预期；2 = 参数错误。

import Foundation

// ── 生产代码依赖的最小桩（与 Tools/RestlsSelfTest 一致）──────────────

protocol UDPFlowTransport: AnyObject, Sendable {
    func send(_ payload: Data, host: String, port: UInt16) -> Error?
    func receive() -> (payload: Data, address: String)?
    func close()
}

protocol ProxyDialer: AnyObject, Sendable {
    static var types: [String] { get }
    static func supports(config: [String: String],
                         maps: [String: [String: String]]) -> Bool
    init(name: String, config: [String: String], maps: [String: [String: String]])
    func connect(host: String, port: UInt16, queue: DispatchQueue,
                 completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void)
    func connectOver(base: ProxyStream, host: String, port: UInt16,
                     queue: DispatchQueue,
                     completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void)
    var upstreamServer: (host: String, port: UInt16)? { get }
    func udpTransport(host: String, port: UInt16,
                      queue: DispatchQueue) -> UDPFlowTransport?
}

// ── 参数 ─────────────────────────────────────────────────────────────

struct Options {
    var server = "127.0.0.1"
    var port: UInt16 = 0
    var password = ""
    var jlsUsername = ""
    var jlsPassword = ""
    var jlsExtra: [String: String] = [:]
    var sni: String?
    var skipCertVerify = true
    var targetHost = "127.0.0.1"
    var targetPort: UInt16 = 0
    var byteCount = 1200
    var sizes: [Int] = []
    var timeout: TimeInterval = 12
    var needle = ""
    /// 只跑普通 TLS AnyTLS（不带 jls-opts），用于默认路径回归。
    var plainTLS = false
}

func badArgs(_ message: String) -> Never {
    print("参数错误：\(message)")
    exit(2)
}

func failTest(_ message: String) -> Never {
    print("FAIL \(message)")
    exit(1)
}

func parseOptions(_ args: [String]) -> Options {
    var options = Options()
    var index = 2
    func nextValue(_ name: String) -> String {
        index += 1
        guard index < args.count else { badArgs("\(name) 缺值") }
        return args[index]
    }
    while index < args.count {
        let arg = args[index]
        switch arg {
        case "--server": options.server = nextValue(arg)
        case "--port":
            guard let value = UInt16(nextValue(arg)) else { badArgs("--port 非法") }
            options.port = value
        case "--password": options.password = nextValue(arg)
        case "--jls-username": options.jlsUsername = nextValue(arg)
        case "--jls-password": options.jlsPassword = nextValue(arg)
        case "--jls-extra":
            // 形如 key=value，可重复；用于负向用例构造非法/冲突配置。
            let pair = nextValue(arg)
            let parts = pair.split(separator: "=", maxSplits: 1,
                                   omittingEmptySubsequences: false)
            guard parts.count == 2 else { badArgs("--jls-extra 需要 key=value") }
            options.jlsExtra[String(parts[0])] = String(parts[1])
        case "--sni": options.sni = nextValue(arg)
        case "--skip-cert-verify":
            options.skipCertVerify = nextValue(arg) == "true"
        case "--target-host": options.targetHost = nextValue(arg)
        case "--target-port":
            guard let value = UInt16(nextValue(arg)) else { badArgs("--target-port 非法") }
            options.targetPort = value
        case "--bytes":
            guard let value = Int(nextValue(arg)) else { badArgs("--bytes 非法") }
            options.byteCount = value
        case "--sizes":
            let raw = nextValue(arg)
            options.sizes = raw.split(separator: ",").compactMap { Int($0) }
            if options.sizes.isEmpty { badArgs("--sizes 非法") }
        case "--timeout":
            guard let value = Double(nextValue(arg)) else { badArgs("--timeout 非法") }
            options.timeout = value
        case "--needle": options.needle = nextValue(arg)
        case "--plain": options.plainTLS = true
        default: badArgs("未知参数 \(arg)")
        }
        index += 1
    }
    return options
}

// ── 同步等待工具 ─────────────────────────────────────────────────────

final class ResultBox<Value>: @unchecked Sendable {
    private let lock = NSLock()
    private var value: Result<Value, Error>?
    func set(_ result: Result<Value, Error>) {
        lock.lock(); value = result; lock.unlock()
    }
    func get() -> Result<Value, Error>? {
        lock.lock(); defer { lock.unlock() }
        return value
    }
}

func waitFor<T>(_ box: ResultBox<T>, timeout: TimeInterval,
                what: String) -> Result<T, Error> {
    let deadline = Date().addingTimeInterval(timeout)
    while box.get() == nil {
        if Date() > deadline {
            return .failure(DialerError.transport("\(what)超时（\(Int(timeout))s）"))
        }
        usleep(5_000)
    }
    return box.get()!
}

final class ReadBox: @unchecked Sendable {
    private let lock = NSLock()
    private var buffer = Data()
    private var finished = false
    private var failure: Error?

    func append(_ data: Data) {
        lock.lock(); buffer.append(data); lock.unlock()
    }
    func finish(_ error: Error?) {
        lock.lock(); finished = true; failure = error; lock.unlock()
    }
    func snapshot() -> (Data, Bool, Error?) {
        lock.lock(); defer { lock.unlock() }
        return (buffer, finished, failure)
    }
}

func readExactly(_ stream: ProxyStream, count: Int,
                 timeout: TimeInterval) -> Result<Data, Error> {
    let box = ReadBox()
    func step() {
        let (buffer, finished, failure) = box.snapshot()
        if let failure { box.finish(failure); return }
        if buffer.count >= count || finished { box.finish(nil); return }
        stream.receive(maximumLength: max(1, count - buffer.count)) { data, isDone, error in
            if let error { box.finish(error); return }
            if let data, !data.isEmpty { box.append(data) }
            if isDone { box.finish(nil); return }
            step()
        }
    }
    step()
    let deadline = Date().addingTimeInterval(timeout)
    while true {
        let (buffer, finished, failure) = box.snapshot()
        if let failure { return .failure(failure) }
        if buffer.count >= count { return .success(buffer) }
        if finished {
            return .failure(DialerError.transport(
                "对端提前关闭：只收到 \(buffer.count)/\(count) 字节"))
        }
        if Date() > deadline {
            return .failure(DialerError.transport("读取回显超时（\(Int(timeout))s）"))
        }
        usleep(5_000)
    }
}

func sendAndWait(_ stream: ProxyStream, _ data: Data,
                 timeout: TimeInterval) -> Error? {
    let box = ResultBox<Void>()
    stream.send(data) { error in
        if let error { box.set(.failure(error)) } else { box.set(.success(())) }
    }
    switch waitFor(box, timeout: timeout, what: "发送") {
    case .failure(let error): return error
    case .success: return nil
    }
}

/// 固定可复现载荷（0..<n 循环），避免随机数掩盖截断问题。
func makePayload(_ count: Int) -> Data {
    Data((0..<count).map { UInt8($0 & 0xFF) })
}

// ── 配置构造 ─────────────────────────────────────────────────────────

func dialerConfig(_ options: Options) -> (config: [String: String],
                                          maps: [String: [String: String]]) {
    var config: [String: String] = [
        "type": "anytls",
        "server": options.server,
        "port": String(options.port),
        "password": options.password,
        "skip-cert-verify": options.skipCertVerify ? "true" : "false",
    ]
    if let sni = options.sni { config["sni"] = sni }
    if options.plainTLS { return (config, [:]) }
    var jls: [String: String] = [
        "username": options.jlsUsername,
        "password": options.jlsPassword,
    ]
    for (key, value) in options.jlsExtra { jls[key] = value }
    return (config, ["jls-opts": jls])
}

// ── 各子命令 ─────────────────────────────────────────────────────────

func runStream(_ options: Options) -> Never {
    let (config, maps) = dialerConfig(options)
    guard AnyTLSDialer.supports(config: config, maps: maps) else {
        expectFailure("supports() 判定该 JLS 节点不可用（配置：\(config) maps=\(maps)）")
    }
    let dialer = AnyTLSDialer(name: "jls-selftest", config: config, maps: maps)
    let queue = DispatchQueue(label: "jls.anytls.\(UUID().uuidString)")
    let sizes = options.sizes.isEmpty ? [options.byteCount] : options.sizes
    for size in sizes {
        let box = ResultBox<ProxyStream>()
        dialer.connect(host: options.targetHost, port: options.targetPort,
                       queue: queue) { result in
            box.set(result)
        }
        let stream: ProxyStream
        switch waitFor(box, timeout: options.timeout, what: "AnyTLS+JLS 建流") {
        case .failure(let error):
            expectFailure("AnyTLS+JLS 建流失败（\(size)B）：\(error.localizedDescription)")
        case .success(let value):
            stream = value
        }
        let payload = makePayload(size)
        if let error = sendAndWait(stream, payload, timeout: options.timeout) {
            stream.cancel()
            expectFailure("发送失败（\(size)B）：\(error.localizedDescription)")
        }
        switch readExactly(stream, count: size, timeout: options.timeout) {
        case .failure(let error):
            stream.cancel()
            expectFailure("回显失败（\(size)B）：\(error.localizedDescription)")
        case .success(let echoed):
            guard echoed == payload else {
                stream.cancel()
                expectFailure("回显不一致（\(size)B）")
            }
        }
        print("ECHO_BYTES=\(size)")
        stream.cancel()
    }
    let label = options.plainTLS ? "普通 TLS" : "JLS"
    print("PASS \(label) over AnyTLS：\(sizes.map(String.init).joined(separator: "/"))B 逐字节回显")
    exit(0)
}

func runUDP(_ options: Options) -> Never {
    let (config, maps) = dialerConfig(options)
    guard AnyTLSDialer.supports(config: config, maps: maps) else {
        expectFailure("supports() 判定该 JLS 节点不可用")
    }
    let dialer = AnyTLSDialer(name: "jls-selftest", config: config, maps: maps)
    let queue = DispatchQueue(label: "jls.anytls.udp.\(UUID().uuidString)")
    guard let udp = dialer.udpTransport(host: options.targetHost,
                                        port: options.targetPort, queue: queue) else {
        expectFailure("udpTransport 返回 nil")
    }
    let sizes = options.sizes.isEmpty ? [options.byteCount] : options.sizes
    for size in sizes {
        let payload = makePayload(size)
        if let error = udp.send(payload, host: options.targetHost,
                                port: options.targetPort) {
            expectFailure("UDP 发送失败（\(size)B）：\(error.localizedDescription)")
        }
        let deadline = Date().addingTimeInterval(options.timeout)
        var echoed: Data?
        while Date() < deadline {
            if let received = udp.receive() {
                if received.payload.count >= size {
                    echoed = received.payload
                    break
                }
            }
            usleep(5_000)
        }
        guard let echoed else { expectFailure("UDP 回显超时（\(size)B）") }
        guard echoed.prefix(size) == payload else {
            expectFailure("UDP 回显不一致（\(size)B）")
        }
        print("UDP_ECHO_BYTES=\(size) ADDR=\(echoed.count)")
    }
    udp.close()
    print("PASS JLS over AnyTLS UOT")
    exit(0)
}

func runSupports(_ options: Options) -> Never {
    var failures = 0
    func check(_ label: String, _ condition: Bool) {
        if condition {
            print("PASS \(label)")
        } else {
            print("FAIL \(label)")
            failures += 1
        }
    }
    let base: [String: String] = [
        "type": "anytls", "server": "127.0.0.1", "port": "443",
        "password": "anytls-pass", "skip-cert-verify": "true",
    ]
    func maps(_ jls: [String: String]) -> [String: [String: String]] {
        jls.isEmpty ? [:] : ["jls-opts": jls]
    }
    let good = ["username": "jls-user", "password": "jls-pass"]
    check("anytls+jls 基础", AnyTLSDialer.supports(config: base, maps: maps(good)))
    var withSNI = base
    withSNI["sni"] = "mask.example.com"
    withSNI["alpn"] = "h2,http/1.1"
    check("anytls+jls 带 sni/alpn", AnyTLSDialer.supports(
        config: withSNI, maps: maps(good)))
    check("anytls+jls 缺 username 明确拒绝", !AnyTLSDialer.supports(
        config: base, maps: maps(["password": "p"])))
    check("anytls+jls 缺 password 明确拒绝", !AnyTLSDialer.supports(
        config: base, maps: maps(["username": "u"])))
    check("anytls+jls 未知字段明确拒绝", !AnyTLSDialer.supports(
        config: base, maps: maps(["username": "u", "password": "p",
                                  "version": "3"])))
    check("anytls+jls 与 shadow-tls 互斥", !AnyTLSDialer.supports(
        config: base,
        maps: ["jls-opts": good,
               "shadow-tls-opts": ["host": "mask.example.com",
                                   "password": "st", "version": "3"]]))
    check("anytls+jls 与 restls 互斥", !AnyTLSDialer.supports(
        config: base,
        maps: ["jls-opts": good,
               "restls-opts": ["password": "r", "version-hint": "tls13"]]))
    var mtls = base
    mtls["certificate"] = "-----BEGIN CERTIFICATE-----"
    mtls["private-key"] = "-----BEGIN PRIVATE KEY-----"
    check("anytls+jls 与 mTLS 明确拒绝", !AnyTLSDialer.supports(
        config: mtls, maps: maps(good)))
    check("anytls+jls 与 ECH 明确拒绝", !AnyTLSDialer.supports(
        config: base,
        maps: ["jls-opts": good,
               "ech-opts": ["enable": "true", "config": "AAAA"]]))
    check("anytls+jls 与 REALITY 明确拒绝", !AnyTLSDialer.supports(
        config: base, maps: ["jls-opts": good,
                             "reality-opts": ["public-key": "x"]]))
    var flat = base
    flat["jls"] = "true"
    check("anytls 平铺 jls 明确拒绝", !AnyTLSDialer.supports(config: flat, maps: [:]))
    // 普通 TLS anytls（无修饰器）仍然支持（回归）。
    check("anytls 普通 TLS 回归", AnyTLSDialer.supports(config: base, maps: [:]))
    // 链式：JLS 自己开裸 socket，明确不支持。
    let jlsDialer = AnyTLSDialer(name: "jls-selftest", config: base, maps: maps(good))
    check("anytls+jls 不支持链式拨号", !jlsDialer.supportsChaining)
    let plainDialer = AnyTLSDialer(name: "jls-selftest", config: base, maps: [:])
    check("anytls 普通 TLS 支持链式拨号", plainDialer.supportsChaining)
    if failures > 0 {
        print("FAIL supports 矩阵有 \(failures) 项不符合预期")
        exit(1)
    }
    print("PASS supports 矩阵")
    exit(0)
}

func runExpectFail(_ options: Options) -> Never {
    let (config, maps) = dialerConfig(options)
    let queue = DispatchQueue(label: "jls.fail.\(UUID().uuidString)")
    var message: String
    if AnyTLSDialer.supports(config: config, maps: maps) {
        let dialer = AnyTLSDialer(name: "jls-selftest", config: config, maps: maps)
        let box = ResultBox<ProxyStream>()
        dialer.connect(host: options.targetHost, port: options.targetPort,
                       queue: queue) { result in box.set(result) }
        switch waitFor(box, timeout: options.timeout, what: "建流（预期失败）") {
        case .failure(let error):
            message = error.localizedDescription
        case .success(let stream):
            // 建流成功也可能在数据面失败（例如对端不是 JLS listener，
            // AnyTLS 认证/建流阶段被断开）。继续发一包并等回显。
            defer { stream.cancel() }
            let payload = makePayload(64)
            if let error = sendAndWait(stream, payload, timeout: options.timeout) {
                message = error.localizedDescription
            } else {
                switch readExactly(stream, count: 64, timeout: options.timeout) {
                case .failure(let error):
                    message = error.localizedDescription
                case .success:
                    expectFailure("预期失败但 64B 回显成功（JLS 没有生效？）")
                }
            }
        }
    } else {
        // 注册期拒绝时把具体原因一起打印，负向用例才能断言「拒绝的是哪一条规则」。
        let parsed = JLSClientOptions.parse(config: config, maps: maps)
        let detail = parsed.error ?? "jls-opts 组合不合法（与其它修饰器冲突）"
        message = "supports=false：注册期拒绝：\(detail)"
    }
    if !options.needle.isEmpty, !message.contains(options.needle) {
        expectFailure("失败原因不是「\(options.needle)」：\(message)")
    }
    print("EXPECTED_FAILURE=\(message)")
    print("PASS 负向用例按预期失败")
    exit(0)
}

func expectFailure(_ message: String) -> Never {
    print("FAIL \(message)")
    exit(1)
}

// ── 入口 ─────────────────────────────────────────────────────────────

let arguments = CommandLine.arguments
guard arguments.count >= 2 else {
    print("用法：jls-selftest <anytls|udp|supports|expect-fail> [选项]")
    exit(2)
}
let mode = arguments[1]
let options = parseOptions(arguments)
switch mode {
case "anytls": runStream(options)
case "udp": runUDP(options)
case "supports": runSupports(options)
case "expect-fail": runExpectFail(options)
default:
    print("未知子命令 \(mode)")
    exit(2)
}
