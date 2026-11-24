// AnyTLS ECH 自检探针（真实 mihomo anytls inbound + `ech-key`）。
//
// 用法见 scripts/run-anytls-ech-selftest.sh。编译的是生产代码：
//   - ne/Proxy/AnyTLS/AnyTLSDialer.swift（ech-opts → ProxyTLS → BoringTLS）
//   - ne/Proxy/Core/ProxyTransport.swift + BoringTLSStream.swift
//   - ne/Proxy/Core/BoringTLS.mm（BoringSSL SSL_set1_ech_config_list）
//
// 子命令：
//   tcp          AnyTLS（普通 TLS 路径）→ 目标 echo，发送/读回 N 字节逐字节比对；
//                从 Diag 日志断言生产路径记录了 ECH_ACCEPTED=1（或不出现假阳性）
//   udp          AnyTLS UOT（同一 ECH 会话路径）→ UDP echo
//   expect-fail  期望拨号/回显明确失败（负向用例），打印原因与耗时
//   supports     注册期 supports() 接受/拒绝矩阵（不联网）
//
// 退出码：0 = 符合预期；1 = 不符合预期；2 = 参数错误。

import Foundation

// ── 生产代码依赖的最小桩（与 Tools/JLSSelfTest 一致）────────────────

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
    /// ech-opts 形态：none / config / no-config / bad-base64 /
    /// query-server-name / unknown-field / enable-false。
    var echVariant = "none"
    var echConfig = ""
    /// nil = 不检查；true = 必须有 ECH_ACCEPTED=1；false = 必须没有假阳性。
    var expectECH: Bool?
    var sni: String?
    var skipCertVerify = true
    var targetHost = "127.0.0.1"
    var targetPort: UInt16 = 0
    var sizes: [Int] = [1200]
    var timeout: TimeInterval = 12
    var needle = ""
    /// 注册期拒绝用例：只构造拨号器并立即 connect，不等网络。
    var configOnly = false
    /// 追加的块选项（例如与 shadow-tls-opts / restls-opts / jls-opts 组合）。
    var extraMaps: [String: [String: String]] = [:]
    /// `client-fingerprint`（空 = 不配置；只支持 chrome）。
    var clientFingerprint = ""
    /// 追加的节点平铺字段（例如 mTLS 的 certificate/private-key、pinning、
    /// name-cert-verify；--map 只能给块选项）。
    var extraConfig: [String: String] = [:]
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
        case "--ech-variant": options.echVariant = nextValue(arg)
        case "--ech-config": options.echConfig = nextValue(arg)
        case "--expect-ech":
            let value = nextValue(arg).lowercased()
            options.expectECH = ["1", "true", "yes"].contains(value)
        case "--sni": options.sni = nextValue(arg)
        case "--skip-cert-verify":
            options.skipCertVerify = nextValue(arg) == "true"
        case "--target-host": options.targetHost = nextValue(arg)
        case "--target-port":
            guard let value = UInt16(nextValue(arg)) else {
                badArgs("--target-port 非法")
            }
            options.targetPort = value
        case "--sizes":
            let raw = nextValue(arg)
            options.sizes = raw.split(separator: ",").compactMap { Int($0) }
            if options.sizes.isEmpty { badArgs("--sizes 非法") }
        case "--timeout":
            guard let value = Double(nextValue(arg)) else { badArgs("--timeout 非法") }
            options.timeout = value
        case "--needle": options.needle = nextValue(arg)
        case "--map":
            let pair = nextValue(arg)
            guard let eq = pair.firstIndex(of: "=") else {
                badArgs("--map 需要 block.key=value")
            }
            let path = String(pair[..<eq])
            let parts = path.split(separator: ".", maxSplits: 1).map(String.init)
            guard parts.count == 2 else { badArgs("--map 需要 block.key=value") }
            options.extraMaps[parts[0], default: [:]][parts[1]] =
                String(pair[pair.index(after: eq)...])
        case "--config-only": options.configOnly = true
        case "--client-fingerprint": options.clientFingerprint = nextValue(arg)
        case "--config":
            let pair = nextValue(arg)
            guard let eq = pair.firstIndex(of: "=") else {
                badArgs("--config 需要 key=value")
            }
            options.extraConfig[String(pair[..<eq])] =
                String(pair[pair.index(after: eq)...])
        default: badArgs("未知参数 \(arg)")
        }
        index += 1
    }
    return options
}

// ── 同步等待工具 ─────────────────────────────────────────────────────

final class Locked<Value>: @unchecked Sendable {
    private let lock = NSLock()
    private var stored: Value
    init(_ value: Value) { stored = value }
    var value: Value {
        lock.lock(); defer { lock.unlock() }
        return stored
    }
    func withLock<Result>(_ body: (inout Value) -> Result) -> Result {
        lock.lock(); defer { lock.unlock() }
        return body(&stored)
    }
}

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
        stream.receive(maximumLength: max(1, count - buffer.count)) {
            data, isDone, error in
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

// ── 配置构造 / ECH 证据 ──────────────────────────────────────────────

func dialerConfig(_ options: Options, udp: Bool = false) -> [String: String] {
    var config: [String: String] = [
        "type": "anytls",
        "server": options.server,
        "port": String(options.port),
        "password": options.password,
        "skip-cert-verify": options.skipCertVerify ? "true" : "false",
    ]
    if udp { config["udp"] = "true" }
    if let sni = options.sni { config["sni"] = sni }
    if !options.clientFingerprint.isEmpty {
        config["client-fingerprint"] = options.clientFingerprint
    }
    for (key, value) in options.extraConfig { config[key] = value }
    return config
}

func dialerMaps(_ options: Options) -> [String: [String: String]] {
    var maps = echMaps(options)
    for (block, values) in options.extraMaps {
        for (key, value) in values { maps[block, default: [:]][key] = value }
    }
    return maps
}

func echMaps(_ options: Options) -> [String: [String: String]] {
    switch options.echVariant {
    case "none":
        return [:]
    case "config":
        return ["ech-opts": ["enable": "true", "config": options.echConfig]]
    case "no-config":
        return ["ech-opts": ["enable": "true"]]
    case "bad-base64":
        return ["ech-opts": ["enable": "true", "config": "!!!not-base64!!!"]]
    case "query-server-name":
        return ["ech-opts": ["enable": "true", "config": options.echConfig,
                             "query-server-name": "override.example"]]
    case "unknown-field":
        return ["ech-opts": ["enable": "true", "config": options.echConfig,
                             "extra": "x"]]
    case "enable-false":
        return ["ech-opts": ["enable": "false", "config": options.echConfig]]
    default:
        badArgs("未知 --ech-variant \(options.echVariant)")
    }
}

let evidence = Locked<[String]>([])

/// 生产路径的 ECH 证据都走 Diag：`[anytls] ECH_ACCEPTED=1 server=... sni=...`。
func installDiagnosticSink() {
    Diag.sink = { tag, message in
        guard tag == "anytls" else { return }
        evidence.withLock { $0.append(message) }
    }
}

func assertEvidence(_ options: Options, label: String) {
    let lines = evidence.value.filter { $0.contains("ECH_ACCEPTED=") }
    for line in lines { print("  diag: [anytls] \(line)") }
    guard let expect = options.expectECH else { return }
    let accepted = lines.contains { $0.contains("ECH_ACCEPTED=1") }
    if expect {
        guard accepted else {
            failTest("\(label)：期望生产路径日志出现 ECH_ACCEPTED=1，实际：\(lines)")
        }
        print("PASS \(label)：生产路径 ECH_ACCEPTED=1")
    } else {
        // 不开 ECH 时生产路径根本不打 ECH_ACCEPTED；只要求没有假阳性。
        guard !accepted else {
            failTest("\(label)：未开 ECH 时不应出现 ECH_ACCEPTED=1，实际：\(lines)")
        }
        print("PASS \(label)：未开 ECH 时没有 ECH_ACCEPTED=1 假阳性")
    }
}

// ── 子命令：tcp / udp ────────────────────────────────────────────────

func makeDialer(_ options: Options, udp: Bool = false) -> AnyTLSDialer {
    let config = dialerConfig(options, udp: udp)
    let maps = dialerMaps(options)
    guard AnyTLSDialer.supports(config: config, maps: maps) else {
        failTest("supports() 拒绝了该节点配置（config=\(config) maps=\(maps)）")
    }
    return AnyTLSDialer(name: "anytls-ech-selftest", config: config, maps: maps)
}

func runTCP(_ options: Options) -> Never {
    let dialer = makeDialer(options)
    let queue = DispatchQueue(label: "anytls.ech.tcp.\(UUID().uuidString)")
    for size in options.sizes {
        let box = ResultBox<ProxyStream>()
        dialer.connect(host: options.targetHost, port: options.targetPort,
                       queue: queue) { result in box.set(result) }
        let stream: ProxyStream
        switch waitFor(box, timeout: options.timeout, what: "AnyTLS 建流") {
        case .failure(let error):
            failTest("AnyTLS 建流失败（\(size)B）：\(error.localizedDescription)")
        case .success(let value):
            stream = value
        }
        let payload = makePayload(size)
        if let error = sendAndWait(stream, payload, timeout: options.timeout) {
            stream.cancel()
            failTest("发送失败（\(size)B）：\(error.localizedDescription)")
        }
        switch readExactly(stream, count: size, timeout: options.timeout) {
        case .failure(let error):
            stream.cancel()
            failTest("回显失败（\(size)B）：\(error.localizedDescription)")
        case .success(let echoed):
            guard echoed == payload else {
                stream.cancel()
                failTest("回显不一致（\(size)B）")
            }
        }
        print("ECHO_BYTES=\(size)")
        stream.cancel()
    }
    assertEvidence(options, label: "AnyTLS TCP \(options.sizes.map(String.init).joined(separator: "/"))B")
    print("PASS AnyTLS TCP 回显（\(options.sizes.map(String.init).joined(separator: "/"))B）")
    exit(0)
}

/// `UDPFlowTransport.receive()` 是阻塞调用；自检里必须能加超时，
/// 否则对端不回包时整个探针会挂死（负向/超时语义就没了）。
func receiveUDP(_ udp: UDPFlowTransport, timeout: TimeInterval)
    -> (payload: Data, address: String)? {
    let box = Locked<(payload: Data, address: String)?>(nil)
    let semaphore = DispatchSemaphore(value: 0)
    DispatchQueue.global().async {
        let value = udp.receive()
        box.withLock { $0 = value }
        semaphore.signal()
    }
    guard semaphore.wait(timeout: .now() + timeout) == .success else { return nil }
    return box.value ?? nil
}

func runUDP(_ options: Options) -> Never {
    let dialer = makeDialer(options, udp: true)
    let queue = DispatchQueue(label: "anytls.ech.udp.\(UUID().uuidString)")
    guard let udp = dialer.udpTransport(host: options.targetHost,
                                        port: options.targetPort,
                                        queue: queue) else {
        failTest("udpTransport 返回 nil")
    }
    for size in options.sizes {
        let payload = makePayload(size)
        if let error = udp.send(payload, host: options.targetHost,
                                port: options.targetPort) {
            failTest("UOT 发送失败（\(size)B）：\(error.localizedDescription)")
        }
        let deadline = Date().addingTimeInterval(options.timeout)
        var echoed: Data?
        while Date() < deadline {
            let remaining = max(0.1, deadline.timeIntervalSinceNow)
            if let received = receiveUDP(udp, timeout: remaining) {
                if received.payload.count >= size {
                    echoed = received.payload
                    break
                }
            }
        }
        guard let echoed else { failTest("UOT 回显超时（\(size)B）") }
        guard echoed.prefix(size) == payload else {
            failTest("UOT 回显不一致（\(size)B）")
        }
        print("UOT_ECHO_BYTES=\(size) ADDR=\(echoed.count)")
    }
    udp.close()
    assertEvidence(options, label: "AnyTLS UOT \(options.sizes.map(String.init).joined(separator: "/"))B")
    print("PASS AnyTLS UOT 回显（\(options.sizes.map(String.init).joined(separator: "/"))B）")
    exit(0)
}

// ── 子命令：expect-fail ──────────────────────────────────────────────

func runExpectFail(_ options: Options) -> Never {
    let config = dialerConfig(options)
    let maps = dialerMaps(options)
    let supported = AnyTLSDialer.supports(config: config, maps: maps)
    print("SUPPORTS=\(supported)")
    let dialer = AnyTLSDialer(name: "anytls-ech-selftest", config: config,
                              maps: maps)
    let queue = DispatchQueue(label: "anytls.ech.fail.\(UUID().uuidString)")
    let started = DispatchTime.now().uptimeNanoseconds
    let timeout = options.configOnly ? min(options.timeout, 2) : options.timeout
    let box = ResultBox<ProxyStream>()
    dialer.connect(host: options.targetHost, port: options.targetPort,
                   queue: queue) { result in box.set(result) }
    var message: String
    switch waitFor(box, timeout: timeout, what: "建流（预期失败）") {
    case .failure(let error):
        message = error.localizedDescription
    case .success(let stream):
        // 建流成功也可能在数据面失败（例如对端不是 AnyTLS listener）。
        defer { stream.cancel() }
        let payload = makePayload(64)
        if let error = sendAndWait(stream, payload, timeout: timeout) {
            message = error.localizedDescription
        } else {
            switch readExactly(stream, count: 64, timeout: timeout) {
            case .failure(let error):
                message = error.localizedDescription
            case .success:
                failTest("预期失败但 64B 回显成功（ECH 没有生效？静默降级）")
            }
        }
    }
    let elapsed = Double(DispatchTime.now().uptimeNanoseconds - started)
        / 1_000_000_000
    if !options.needle.isEmpty, !message.contains(options.needle) {
        failTest("失败原因不是「\(options.needle)」：\(message)")
    }
    print(String(format: "ELAPSED_SECONDS=%.3f", elapsed))
    print("EXPECTED_FAILURE=\(message)")
    print("PASS 负向用例按预期失败")
    exit(0)
}

// ── 子命令：hello（把 ClientHello 发到抓包服务端）──────────────────────

/// 只做「连到抓包服务端并把第一份 ClientHello 发出去」：抓包服务端收完
/// ClientHello 会回一条 fatal alert，因此连接通常以 TLS 失败结束；只要
/// supports() 放行且我们拿到了结果，就证明 ClientHello 已上线（原始字节由
/// 脚本拿去和 uTLS 参考对比）。
func runHello(_ options: Options) -> Never {
    let config = dialerConfig(options)
    let maps = dialerMaps(options)
    guard AnyTLSDialer.supports(config: config, maps: maps) else {
        failTest("supports() 拒绝了该节点配置（config=\(config) maps=\(maps)）")
    }
    let dialer = AnyTLSDialer(name: "anytls-fingerprint-selftest", config: config,
                              maps: maps)
    let queue = DispatchQueue(label: "anytls.fp.hello.\(UUID().uuidString)")
    let box = ResultBox<ProxyStream>()
    dialer.connect(host: options.targetHost, port: options.targetPort,
                   queue: queue) { box.set($0) }
    switch waitFor(box, timeout: max(options.timeout, 15),
                   what: "AnyTLS 建流（抓包）") {
    case .failure(let error):
        print("HELLO_RESULT=failure \(error.localizedDescription)")
    case .success(let stream):
        stream.cancel()
        print("HELLO_RESULT=success")
    }
    print("PASS hello sent")
    exit(0)
}

// ── 子命令：supports ─────────────────────────────────────────────────

func runSupports() -> Never {
    var failures = 0
    func check(_ label: String, _ condition: Bool) {
        if condition {
            print("PASS supports \(label)")
        } else {
            print("FAIL supports \(label)")
            failures += 1
        }
    }
    let base: [String: String] = [
        "type": "anytls", "server": "127.0.0.1", "port": "443",
        "password": "anytls-pass", "skip-cert-verify": "true",
    ]
    // 只验证 base64 解析（真正的 ECHConfigList 内容由握手期 BoringSSL 校验）。
    let ech: [String: String] = ["enable": "true", "config": "AAECAwQFBgcICQ=="]
    let echMaps: [String: [String: String]] = ["ech-opts": ech]
    let shadowMaps: [String: [String: String]] = ["shadow-tls-opts": [
        "host": "mask.example.com", "password": "st-pass", "version": "3",
    ]]
    let restlsMaps: [String: [String: String]] = ["restls-opts": [
        "password": "r", "version-hint": "tls13",
    ]]
    let jlsMaps: [String: [String: String]] = ["jls-opts": [
        "username": "jls-user", "password": "jls-pass",
    ]]

    check("anytls 基础", AnyTLSDialer.supports(config: base, maps: [:]))
    check("anytls ech-opts 合法配置", AnyTLSDialer.supports(
        config: base, maps: echMaps))
    check("anytls ech-opts 与 mTLS 可叠加", AnyTLSDialer.supports(
        config: base.merging([
            "certificate": "-----BEGIN CERTIFICATE-----\nX\n-----END CERTIFICATE-----\n",
            "private-key": "-----BEGIN PRIVATE KEY-----\nX\n-----END PRIVATE KEY-----\n",
        ]) { _, b in b }, maps: echMaps))
    check("anytls ech-opts 缺 config 拒绝", !AnyTLSDialer.supports(
        config: base, maps: ["ech-opts": ["enable": "true"]]))
    check("anytls ech-opts 非法 base64 拒绝", !AnyTLSDialer.supports(
        config: base,
        maps: ["ech-opts": ["enable": "true", "config": "!!!bad!!!"]]))
    check("anytls ech-opts 未知字段拒绝", !AnyTLSDialer.supports(
        config: base,
        maps: ["ech-opts": ech.merging(["extra": "x"]) { a, _ in a }]))
    check("anytls ech-opts query-server-name 拒绝", !AnyTLSDialer.supports(
        config: base,
        maps: ["ech-opts": ech.merging(
            ["query-server-name": "q.example"]) { a, _ in a }]))
    // ProxyTLS 的解析顺序：字段名先校验，enable=false 之后再忽略 config
    // 内容（与 enable=true 缺 config/非法 base64 的拒绝语义一起构成矩阵）。
    check("anytls ech-opts enable=false 不启用（不拒绝）", AnyTLSDialer.supports(
        config: base,
        maps: ["ech-opts": ["enable": "false", "config": "!!!bad!!!"]]))
    check("anytls ech-opts 与 shadow-tls 互斥", !AnyTLSDialer.supports(
        config: base, maps: echMaps.merging(shadowMaps) { a, _ in a }))
    check("anytls ech-opts 与 restls 互斥", !AnyTLSDialer.supports(
        config: base, maps: echMaps.merging(restlsMaps) { a, _ in a }))
    check("anytls ech-opts 与 jls 互斥", !AnyTLSDialer.supports(
        config: base, maps: echMaps.merging(jlsMaps) { a, _ in a }))
    check("anytls ech-opts 与 REALITY 拒绝", !AnyTLSDialer.supports(
        config: base,
        maps: echMaps.merging(["reality-opts": ["public-key": "x"]]) { a, _ in a }))
    check("anytls ech-opts 与 client-fingerprint 拒绝", !AnyTLSDialer.supports(
        config: base.merging(["client-fingerprint": "chrome"]) { _, b in b },
        maps: echMaps))

    // client-fingerprint=chrome：普通 TLS 链路改走 RealityTLS.mm 的 opt-in
    // Chrome 120 形态自建 ClientHello；只支持 chrome，且与其它 TLS 层/
    // BoringTLS 修饰器/链式互斥。
    let chromeBase = base.merging(["client-fingerprint": "chrome"]) { _, b in b }
    let mtlsConfig: [String: String] = [
        "certificate": "-----BEGIN CERTIFICATE-----\nX\n-----END CERTIFICATE-----\n",
        "private-key": "-----BEGIN PRIVATE KEY-----\nX\n-----END PRIVATE KEY-----\n",
    ]
    check("anytls client-fingerprint=chrome", AnyTLSDialer.supports(
        config: chromeBase, maps: [:]))
    check("anytls client-fingerprint=chrome + alpn", AnyTLSDialer.supports(
        config: chromeBase.merging(["alpn": "h2,http/1.1"]) { _, b in b },
        maps: [:]))
    check("anytls client-fingerprint=chrome + skip-cert-verify",
          AnyTLSDialer.supports(
            config: chromeBase.merging(["skip-cert-verify": "false"]) { _, b in b },
            maps: [:]))
    check("anytls client-fingerprint=「 Chrome 」（大小写/空白不敏感）",
          AnyTLSDialer.supports(
            config: base.merging(["client-fingerprint": " Chrome "]) { _, b in b },
            maps: [:]))
    check("anytls mTLS（无指纹，默认路径不变）", AnyTLSDialer.supports(
        config: base.merging(mtlsConfig) { _, b in b }, maps: [:]))
    for name in ["firefox", "safari", "ios", "android", "edge", "random",
                 "netscape"] {
        check("anytls client-fingerprint=\(name) 拒绝", !AnyTLSDialer.supports(
            config: base.merging(["client-fingerprint": name]) { _, b in b },
            maps: [:]))
    }
    check("anytls client-fingerprint + ShadowTLS 互斥", !AnyTLSDialer.supports(
        config: chromeBase, maps: shadowMaps))
    check("anytls client-fingerprint + Restls 互斥", !AnyTLSDialer.supports(
        config: chromeBase, maps: restlsMaps))
    check("anytls client-fingerprint + JLS 互斥", !AnyTLSDialer.supports(
        config: chromeBase, maps: jlsMaps))
    check("anytls client-fingerprint + ECH 互斥", !AnyTLSDialer.supports(
        config: chromeBase, maps: echMaps))
    check("anytls client-fingerprint + mTLS 互斥", !AnyTLSDialer.supports(
        config: chromeBase.merging(mtlsConfig) { _, b in b }, maps: [:]))
    check("anytls client-fingerprint + pinning 互斥", !AnyTLSDialer.supports(
        config: chromeBase.merging(
            ["fingerprint": String(repeating: "ab", count: 32)]) { _, b in b },
        maps: [:]))
    check("anytls client-fingerprint + name-cert-verify 互斥",
          !AnyTLSDialer.supports(
            config: chromeBase.merging(["name-cert-verify": "verify.example"]) { _, b in b },
            maps: [:]))
    check("anytls client-fingerprint + REALITY 拒绝", !AnyTLSDialer.supports(
        config: chromeBase,
        maps: ["reality-opts": ["public-key": "x"]]))
    check("anytls client-fingerprint + mux 拒绝", !AnyTLSDialer.supports(
        config: chromeBase.merging(["mux": "true"]) { _, b in b }, maps: [:]))
    check("anytls client-fingerprint + client-metadata 拒绝",
          !AnyTLSDialer.supports(
            config: chromeBase.merging(["client-metadata": "x"]) { _, b in b },
            maps: [:]))

    // 链式：ECH 必须走 BoringSSL 裸 socket、chrome 由自建引擎开裸 socket，
    // 都不能在已有流上做 TLS。
    let echDialer = AnyTLSDialer(name: "anytls-ech-selftest", config: base,
                                 maps: echMaps)
    check("anytls ech-opts 不支持链式拨号", !echDialer.supportsChaining)
    let plainDialer = AnyTLSDialer(name: "anytls-ech-selftest", config: base,
                                   maps: [:])
    check("anytls 普通 TLS 支持链式拨号", plainDialer.supportsChaining)
    let chromeDialer = AnyTLSDialer(name: "anytls-ech-selftest",
                                    config: chromeBase, maps: [:])
    check("anytls client-fingerprint=chrome 不支持链式拨号",
          !chromeDialer.supportsChaining)
    if failures > 0 {
        failTest("supports 矩阵有 \(failures) 项不符合预期")
    }
    print("PASS supports 矩阵")
    exit(0)
}

// ── 入口 ─────────────────────────────────────────────────────────────

let arguments = CommandLine.arguments
guard arguments.count >= 2 else {
    print("用法：anytls-selftest-probe <tcp|udp|expect-fail|supports|hello> [选项]")
    exit(2)
}
let mode = arguments[1]
let options = parseOptions(arguments)
installDiagnosticSink()
switch mode {
case "tcp": runTCP(options)
case "udp": runUDP(options)
case "expect-fail": runExpectFail(options)
case "supports": runSupports()
case "hello": runHello(options)
default:
    print("未知子命令 \(mode)")
    exit(2)
}
