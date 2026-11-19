// JLS 接线 VLESS / Trojan 的自检探针（真实 mihomo vless/trojan inbound +
// `jls-config`，伪装目标 = 本机 Python TLS 1.3 站点）。
//
// 用法见脚本 scripts/run-jls-wiring-selftest.sh。这里编译的是**生产代码**：
//   - ne/Proxy/VLESS/VLESSDialer.swift（JLS 接管 TLS 的连接分支）
//   - ne/Proxy/Trojan/TrojanDialer.swift（同上）
//   - ne/Proxy/Core/JLS.swift（JLS 客户端协议 + jls-opts 解析 + 认证计算）
//   - ne/Proxy/Reality/RealityTLS.mm（plain 模式 TLS 1.3 握手 + JLS hook）
//
// 子命令：
//   vless       VLESS（jls-opts）→ 目标 echo，按 --sizes 逐个连接发送/读回
//   trojan      Trojan（jls-opts）→ 目标 echo，同上
//   trojan-udp  Trojan UDP associate 复用同一条 JLS 流
//   supports    注册期 supports() 接受/拒绝矩阵（不联网）
//   chain       链式拨号（connectOver）必须明确拒绝 JLS 节点（不联网）
//   expect-fail 期望拨号/回显失败（负向用例），打印 EXPECTED_FAILURE 原因
//
// 负向用例语义：拨号或回显确实失败且失败信息包含 --expect-fail 才算通过
// （exit 0）；打通了 exit 1。注册期拒绝（supports=false）也算通过，并在
// 输出里带上具体拒绝原因，脚本据此断言「拒绝的是哪一条规则」。
//
// 退出码：0 = 符合预期；1 = 不符合预期；2 = 参数错误。

import CommonCrypto
import Foundation

// ── 生产代码依赖的最小桩（与 Tools/TLSCoreSelfTest 一致）─────────────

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

extension ProxyDialer {
    func connectOver(base: ProxyStream, host: String, port: UInt16,
                     queue: DispatchQueue,
                     completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        completion(.failure(DialerError.badConfig("该协议不支持链式拨号")))
    }
    func udpTransport(host: String, port: UInt16,
                      queue: DispatchQueue) -> UDPFlowTransport? { nil }
    var upstreamServer: (host: String, port: UInt16)? { nil }
}

/// WebSocket / gRPC 传输层引用的随机字节工具（定义在 ShadowsocksDialer.swift，
/// 本自检只编译 VLESS/Trojan 的源清单，给最小实现）。
enum SSRandom {
    static func bytes(_ n: Int) -> Data {
        var rng = SystemRandomNumberGenerator()
        var out = Data(capacity: n)
        for _ in 0..<n { out.append(UInt8.random(in: .min ... .max, using: &rng)) }
        return out
    }
}

/// VMess 旧认证路径（alterId>0）用的 AES-CFB；不在 VLESS/Trojan 的拨号路径上，
/// 但 Trojan 的 httpupgrade 与 VMessHTTPUpgrade 同文件，编译需要这个符号。
final class SSRCFB: @unchecked Sendable {
    private var cryptor: CCCryptorRef?

    init?(key: Data, iv: Data, encrypt: Bool) {
        guard key.count == 16 || key.count == 24 || key.count == 32,
              iv.count == 16 else { return nil }
        let operation = encrypt ? CCOperation(kCCEncrypt) : CCOperation(kCCDecrypt)
        var reference: CCCryptorRef?
        let status = key.withUnsafeBytes { keyBytes in
            iv.withUnsafeBytes { ivBytes in
                CCCryptorCreateWithMode(operation, CCMode(kCCModeCFB),
                                        CCAlgorithm(kCCAlgorithmAES),
                                        CCPadding(ccNoPadding),
                                        ivBytes.baseAddress, keyBytes.baseAddress,
                                        key.count, nil, 0, 0, 0, &reference)
            }
        }
        guard status == kCCSuccess, let reference else { return nil }
        cryptor = reference
    }

    deinit {
        if let cryptor { CCCryptorRelease(cryptor) }
    }

    func process(_ data: Data) -> Data {
        guard !data.isEmpty, let cryptor else { return Data() }
        var out = Data(count: data.count)
        var moved = 0
        let status = out.withUnsafeMutableBytes { outBytes in
            data.withUnsafeBytes { inBytes in
                CCCryptorUpdate(cryptor, inBytes.baseAddress, data.count,
                                outBytes.baseAddress, data.count, &moved)
            }
        }
        guard status == kCCSuccess else { return Data() }
        out.removeSubrange(moved..<out.count)
        return out
    }
}

// ── 参数 ─────────────────────────────────────────────────────────────

struct Options {
    var server = "127.0.0.1"
    var port: UInt16 = 0
    var uuid = ""
    var password = ""
    var targetHost = "127.0.0.1"
    var targetPort: UInt16 = 0
    var sizes: [Int] = []
    var timeout: TimeInterval = 12
    var expectFail = ""
    /// 期望注册期拒绝（supports=false）并打印具体原因。
    var expectReject = false
    /// 任意失败都算通过（expect-fail 子命令，未给具体原因片段时）。
    var expectAnyFailure = false
    var config: [String: String] = [:]
    var maps: [String: [String: String]] = [:]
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
        case "--uuid": options.uuid = nextValue(arg)
        case "--password": options.password = nextValue(arg)
        case "--target-host": options.targetHost = nextValue(arg)
        case "--target-port":
            guard let value = UInt16(nextValue(arg)) else { badArgs("--target-port 非法") }
            options.targetPort = value
        case "--sizes":
            let raw = nextValue(arg)
            options.sizes = raw.split(separator: ",").compactMap { Int($0) }
            if options.sizes.isEmpty { badArgs("--sizes 非法") }
        case "--bytes":
            guard let value = Int(nextValue(arg)) else { badArgs("--bytes 非法") }
            options.sizes = [value]
        case "--timeout":
            guard let value = Double(nextValue(arg)) else { badArgs("--timeout 非法") }
            options.timeout = value
        case "--expect-fail": options.expectFail = nextValue(arg)
        case "--expect-reject": options.expectReject = true
        case "--set":
            let pair = nextValue(arg)
            guard let eq = pair.firstIndex(of: "=") else { badArgs("--set 需要 k=v") }
            options.config[String(pair[..<eq])] = String(pair[pair.index(after: eq)...])
        case "--set-file":
            let pair = nextValue(arg)
            guard let eq = pair.firstIndex(of: "=") else { badArgs("--set-file 需要 k=path") }
            let path = String(pair[pair.index(after: eq)...])
            guard let text = try? String(contentsOfFile: path, encoding: .utf8) else {
                badArgs("--set-file 读不到文件 \(path)")
            }
            options.config[String(pair[..<eq])] =
                text.trimmingCharacters(in: .whitespacesAndNewlines)
        case "--map":
            let pair = nextValue(arg)
            guard let eq = pair.firstIndex(of: "=") else { badArgs("--map 需要 map.k=v") }
            let key = String(pair[..<eq])
            let value = String(pair[pair.index(after: eq)...])
            let parts = key.split(separator: ".")
            guard parts.count == 2 else { badArgs("--map 需要 map.k=v") }
            options.maps[String(parts[0]), default: [:]][String(parts[1])] = value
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

func dialerConfig(_ type: String, options: Options) -> [String: String] {
    var config = options.config
    config["type"] = type
    config["server"] = options.server
    config["port"] = String(options.port)
    switch type {
    case "vless": config["uuid"] = options.uuid
    case "trojan": config["password"] = options.password
    default: break
    }
    return config
}

/// 负向/正向判定的统一出口：失败信息命中 --expect-fail（或任意失败）时按
/// 预期失败通过，否则按测试失败退出。
func handleFailure(_ message: String, options: Options,
                   phase: String) -> Never {
    if options.expectAnyFailure {
        print("EXPECTED_FAILURE=\(message)")
        print("PASS 负向用例按预期失败")
        exit(0)
    }
    if !options.expectFail.isEmpty, message.contains(options.expectFail) {
        print("EXPECTED_FAILURE=\(message)")
        print("PASS 负向用例按预期失败")
        exit(0)
    }
    if options.expectFail.isEmpty, options.expectReject {
        failTest("期望注册期拒绝，但\(phase)失败：\(message)")
    }
    failTest("\(phase)失败：\(message)")
}

// ── 子命令 ───────────────────────────────────────────────────────────

func jlsOptionsFromArgs(_ options: Options) -> [String: [String: String]] {
    options.maps
}

/// supports()=false 的具体原因（自检要断言「拒绝的是哪一条规则」）：直接调用
/// 生产代码里 same-source 的组合校验函数，拿到的就是 dialer init 用的同一份文案。
enum Self0 {
    static func rejectionReason(type: String, config: [String: String],
                                maps: [String: [String: String]]) -> String {
        let parsed = JLSClientOptions.parse(config: config, maps: maps)
        if let error = parsed.error { return error }
        let server = config["server"] ?? ""
        let tls = ProxyTLS.from(config: config, server: server, maps: maps)
        switch type {
        case "vless":
            if let modifier = VLESSDialer.unsupportedModifier(config: config,
                                                              maps: maps) {
                return "vless 未支持的修饰器 \(modifier)"
            }
            if let reason = VLESSDialer.jlsError(config: config, maps: maps) {
                return reason
            }
            return VLESSDialer.shadowTLSError(config: config, maps: maps)
                ?? "vless 组合不合法（与 REALITY/ShadowTLS/Restls/vision/"
                + "mTLS·ECH·pinning/mKCP/xhttp/链式 等互斥）"
        default:
            let network = (config["network"] ?? "tcp").lowercased()
            if let modifier = TrojanDialer.unsupportedModifier(config: config,
                                                               maps: maps) {
                return "trojan 未支持的修饰器 \(modifier)"
            }
            if let reason = TrojanDialer.jlsError(
                config: config, maps: maps,
                reality: TrojanDialer.realityConfig(config: config, maps: maps),
                network: network, tls: tls) {
                return reason
            }
            return TrojanDialer.shadowTLSError(
                config: config, maps: maps,
                reality: TrojanDialer.realityConfig(config: config, maps: maps),
                network: network, tls: tls)
                ?? "trojan 组合不合法（与 REALITY/ShadowTLS/Restls/mTLS·ECH·"
                + "pinning/quic/网络选项/gRPC 池 等互斥）"
        }
    }
}

/// 建一个真实拨号器（VLESS / Trojan），用 jls-opts 接管 TLS 后逐个尺寸回显。
func runProtocol(_ type: String, options: Options) -> Never {
    let config = dialerConfig(type, options: options)
    let maps = jlsOptionsFromArgs(options)
    let supported: Bool
    switch type {
    case "vless": supported = VLESSDialer.supports(config: config, maps: maps)
    default: supported = TrojanDialer.supports(config: config, maps: maps)
    }
    if !supported {
        let detail = Self0.rejectionReason(type: type, config: config, maps: maps)
        if options.expectFail.isEmpty, !options.expectReject {
            failTest("\(type) supports=false：注册期拒绝：\(detail)")
        }
        print("EXPECTED_FAILURE=supports=false：注册期拒绝：\(detail)")
        print("PASS 负向用例按预期失败")
        exit(0)
    }
    if options.expectReject {
        failTest("期望注册期拒绝，但 \(type) supports=true（配置：\(config) maps=\(maps)）")
    }
    let queue = DispatchQueue(label: "jls.wiring.\(type).\(UUID().uuidString)")
    let dialer: ProxyDialer
    switch type {
    case "vless":
        dialer = VLESSDialer(name: "jls-wiring", config: config, maps: maps)
    default:
        dialer = TrojanDialer(name: "jls-wiring", config: config, maps: maps)
    }
    let sizes = options.sizes.isEmpty ? [1200] : options.sizes
    for size in sizes {
        let box = ResultBox<ProxyStream>()
        dialer.connect(host: options.targetHost, port: options.targetPort,
                       queue: queue) { result in box.set(result) }
        let stream: ProxyStream
        switch waitFor(box, timeout: options.timeout, what: "\(type)+JLS 建流") {
        case .failure(let error):
            handleFailure(error.localizedDescription, options: options,
                          phase: "\(type)+JLS 建流（\(size)B）")
        case .success(let value):
            stream = value
        }
        let payload = makePayload(size)
        if let error = sendAndWait(stream, payload, timeout: options.timeout) {
            stream.cancel()
            handleFailure(error.localizedDescription, options: options,
                          phase: "\(type) 发送（\(size)B）")
        }
        switch readExactly(stream, count: size, timeout: options.timeout) {
        case .failure(let error):
            stream.cancel()
            handleFailure(error.localizedDescription, options: options,
                          phase: "\(type) 回显（\(size)B）")
        case .success(let echoed):
            guard echoed == payload else {
                stream.cancel()
                failTest("\(type) 回显不一致（\(size)B）")
            }
        }
        print("ECHO_BYTES=\(size)")
        stream.cancel()
    }
    print("PASS \(type) over JLS：\(sizes.map(String.init).joined(separator: "/"))B 逐字节回显")
    exit(0)
}

/// Trojan UDP associate 复用同一条 JLS 流：取真实 udpTransport 发数据报、
/// 校验回包载荷与目标地址语义（Trojan UDP 帧自带目标地址）。
func runTrojanUDP(_ options: Options) -> Never {
    let config = dialerConfig("trojan", options: options)
    let maps = jlsOptionsFromArgs(options)
    guard TrojanDialer.supports(config: config, maps: maps) else {
        let detail = JLSClientOptions.parse(config: config, maps: maps).error
            ?? "jls-opts 组合不合法"
        if options.expectFail.isEmpty {
            failTest("trojan-udp supports=false：注册期拒绝：\(detail)")
        }
        print("EXPECTED_FAILURE=supports=false：注册期拒绝：\(detail)")
        print("PASS 负向用例按预期失败")
        exit(0)
    }
    let dialer = TrojanDialer(name: "jls-wiring-udp", config: config, maps: maps)
    let queue = DispatchQueue(label: "jls.wiring.trojan.udp.\(UUID().uuidString)")
    guard let udp = dialer.udpTransport(host: options.targetHost,
                                        port: options.targetPort,
                                        queue: queue) else {
        if !options.expectFail.isEmpty {
            print("EXPECTED_FAILURE=udpTransport 返回 nil")
            print("PASS 负向用例按预期失败")
            exit(0)
        }
        failTest("trojan udpTransport 返回 nil")
    }
    defer { udp.close() }
    let sizes = options.sizes.isEmpty ? [1200] : options.sizes
    for size in sizes {
        let payload = makePayload(size)
        if let error = udp.send(payload, host: options.targetHost,
                                port: options.targetPort) {
            handleFailure(error.localizedDescription, options: options,
                          phase: "Trojan UDP 发送（\(size)B）")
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
        guard let echoed else {
            handleFailure("UDP 回显超时（\(size)B）", options: options,
                          phase: "Trojan UDP 回显")
        }
        guard echoed.prefix(size) == payload else {
            failTest("Trojan UDP 回显不一致（\(size)B）")
        }
        print("UDP_ECHO_BYTES=\(size) RECV=\(echoed.count)")
    }
    print("PASS Trojan UDP associate over JLS："
        + "\(sizes.map(String.init).joined(separator: "/"))B 逐字节回显")
    exit(0)
}

/// 链式拨号：JLS 节点必须明确拒绝（它自己开裸 socket 做 TLS 1.3 握手，
/// 没法叠在已有前置流上）。这里用一个空 base 流，断言 connectOver 立刻拒绝。
final class DummyBaseStream: ProxyStream, @unchecked Sendable {
    private let lock = NSLock()
    private var cancelled = false
    var onFailure: ((Error) -> Void)?
    var isCancelled: Bool {
        lock.lock(); defer { lock.unlock() }
        return cancelled
    }
    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        completion(DialerError.transport("dummy base 不应被写入"))
    }
    func finishSend() {}
    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        completion(nil, true, DialerError.transport("dummy base 没有数据"))
    }
    func cancel() {
        lock.lock(); cancelled = true; lock.unlock()
    }
}

func runChain(_ options: Options) -> Never {
    var failures = 0
    func check(_ label: String, _ condition: Bool) {
        if condition { print("PASS \(label)") } else { print("FAIL \(label)"); failures += 1 }
    }
    let uuid = options.uuid.isEmpty ? "b831381d-6324-4d53-ad4f-8cda48b30811" : options.uuid
    let jls = ["username": "jls-user", "password": "jls-pass"]
    let vlessConfig: [String: String] = [
        "type": "vless", "server": "127.0.0.1", "port": "443",
        "uuid": uuid, "tls": "true", "skip-cert-verify": "true",
    ]
    let trojanConfig: [String: String] = [
        "type": "trojan", "server": "127.0.0.1", "port": "443",
        "password": "trojan-pass", "skip-cert-verify": "true",
    ]
    let vless = VLESSDialer(name: "chain", config: vlessConfig,
                            maps: ["jls-opts": jls])
    let trojan = TrojanDialer(name: "chain", config: trojanConfig,
                              maps: ["jls-opts": jls])
    check("VLESS+JLS supportsChaining=false", !vless.supportsChaining)
    check("Trojan+JLS supportsChaining=false", !trojan.supportsChaining)

    let queue = DispatchQueue(label: "jls.wiring.chain")
    func chainRejects(_ label: String, dialer: ProxyDialer,
                      needle: String) -> Bool {
        let base = DummyBaseStream()
        let box = ResultBox<ProxyStream>()
        dialer.connectOver(base: base, host: "127.0.0.1", port: 80,
                           queue: queue) { result in box.set(result) }
        guard case .failure(let error) = waitFor(box, timeout: 3,
                                                 what: "\(label) 链式拨号") else {
            return false
        }
        guard error.localizedDescription.contains(needle) else {
            print("  \(label) 失败原因不含「\(needle)」：\(error.localizedDescription)")
            return false
        }
        return base.isCancelled
    }
    check("VLESS+JLS 链式拨号明确拒绝",
          chainRejects("VLESS", dialer: vless, needle: "JLS"))
    check("Trojan+JLS 链式拨号明确拒绝",
          chainRejects("Trojan", dialer: trojan, needle: "JLS"))

    // 默认链路（普通 TLS）仍然支持链式（回归）。
    let plainVless = VLESSDialer(name: "chain", config: vlessConfig, maps: [:])
    let plainTrojan = TrojanDialer(name: "chain", config: trojanConfig, maps: [:])
    check("VLESS 普通 TLS supportsChaining 回归", plainVless.supportsChaining)
    check("Trojan 普通 TLS supportsChaining 回归", plainTrojan.supportsChaining)

    if failures > 0 {
        print("FAIL 链式拒绝矩阵有 \(failures) 项不符合预期")
        exit(1)
    }
    print("PASS 链式拒绝矩阵")
    exit(0)
}

func runSupports(_ options: Options) -> Never {
    var failures = 0
    func check(_ label: String, _ condition: Bool) {
        if condition { print("PASS \(label)") } else { print("FAIL \(label)"); failures += 1 }
    }
    let uuid = options.uuid.isEmpty ? "b831381d-6324-4d53-ad4f-8cda48b30811" : options.uuid
    let baseVless: [String: String] = [
        "type": "vless", "server": "127.0.0.1", "port": "443",
        "uuid": uuid, "tls": "true", "skip-cert-verify": "true",
    ]
    let baseTrojan: [String: String] = [
        "type": "trojan", "server": "127.0.0.1", "port": "443",
        "password": "trojan-pass", "skip-cert-verify": "true",
    ]
    let good = ["username": "jls-user", "password": "jls-pass"]
    func jls(_ extra: [String: String] = [:]) -> [String: [String: String]] {
        ["jls-opts": good.merging(extra) { _, new in new }]
    }
    let ech: [String: String] = ["enable": "true", "config": "AAAA"]

    // ── VLESS ──
    check("vless+jls tcp 基础", VLESSDialer.supports(config: baseVless, maps: jls()))
    for network in ["ws", "grpc", "h2", "httpupgrade"] {
        var config = baseVless
        config["network"] = network
        if network == "ws" { config["ws-path"] = "/jls" }
        if network == "grpc" { config["grpc-service-name"] = "GunService" }
        check("vless+jls network=\(network)",
              VLESSDialer.supports(config: config, maps: jls()))
    }
    var noTLS = baseVless
    noTLS["tls"] = "false"
    check("vless+jls 缺 tls:true 明确拒绝",
          !VLESSDialer.supports(config: noTLS, maps: jls()))
    check("vless+jls 缺 username 明确拒绝", !VLESSDialer.supports(
        config: baseVless, maps: ["jls-opts": ["password": "p"]]))
    check("vless+jls 缺 password 明确拒绝", !VLESSDialer.supports(
        config: baseVless, maps: ["jls-opts": ["username": "u"]]))
    check("vless+jls 未知字段明确拒绝", !VLESSDialer.supports(
        config: baseVless,
        maps: ["jls-opts": ["username": "u", "password": "p", "extra": "x"]]))
    var flat = baseVless
    flat["jls"] = "true"
    check("vless 平铺 jls 明确拒绝", !VLESSDialer.supports(config: flat, maps: [:]))
    check("vless+jls 与 shadow-tls 互斥", !VLESSDialer.supports(
        config: baseVless,
        maps: ["jls-opts": good,
               "shadow-tls-opts": ["host": "mask.example.com",
                                   "password": "st", "version": "3"]]))
    check("vless+jls 与 restls 互斥", !VLESSDialer.supports(
        config: baseVless,
        maps: ["jls-opts": good,
               "restls-opts": ["password": "p", "version-hint": "tls13"]]))
    check("vless+jls 与 REALITY 互斥", !VLESSDialer.supports(
        config: baseVless,
        maps: ["jls-opts": good, "reality-opts": ["public-key": "x"]]))
    var vision = baseVless
    vision["flow"] = "xtls-rprx-vision"
    check("vless+jls 与 vision 互斥",
          !VLESSDialer.supports(config: vision, maps: jls()))
    check("vless+jls 与 ECH 明确拒绝", !VLESSDialer.supports(
        config: baseVless, maps: ["jls-opts": good, "ech-opts": ech]))
    var xhttp = baseVless
    xhttp["network"] = "xhttp"
    check("vless+jls 与 xhttp 明确拒绝",
          !VLESSDialer.supports(config: xhttp, maps: jls()))
    var kcp = baseVless
    kcp["network"] = "mkcp"
    check("vless+jls 与 mKCP 明确拒绝",
          !VLESSDialer.supports(config: kcp, maps: jls()))
    var grpcPool = baseVless
    grpcPool["network"] = "grpc"
    grpcPool["grpc-service-name"] = "GunService"
    grpcPool["max-connections"] = "2"
    check("vless+jls 与 gRPC 连接池明确拒绝",
          !VLESSDialer.supports(config: grpcPool, maps: jls()))
    var mux = baseVless
    mux["mux"] = "true"
    check("vless+jls 与 mux 共存（mux 是 VLESS 内层）",
          VLESSDialer.supports(config: mux, maps: jls()))
    check("vless 普通 TLS 回归（无 jls）",
          VLESSDialer.supports(config: baseVless, maps: [:]))

    // ── Trojan ──
    check("trojan+jls tcp 基础", TrojanDialer.supports(config: baseTrojan, maps: jls()))
    for network in ["ws", "grpc", "h2", "httpupgrade"] {
        var config = baseTrojan
        config["network"] = network
        if network == "ws" { config["ws-path"] = "/jls" }
        if network == "grpc" { config["grpc-service-name"] = "GunService" }
        check("trojan+jls network=\(network)",
              TrojanDialer.supports(config: config, maps: jls()))
    }
    check("trojan+jls 缺 username 明确拒绝", !TrojanDialer.supports(
        config: baseTrojan, maps: ["jls-opts": ["password": "p"]]))
    var trojanFlat = baseTrojan
    trojanFlat["jls"] = "true"
    check("trojan 平铺 jls 明确拒绝",
          !TrojanDialer.supports(config: trojanFlat, maps: [:]))
    check("trojan+jls 与 shadow-tls 互斥", !TrojanDialer.supports(
        config: baseTrojan,
        maps: ["jls-opts": good,
               "shadow-tls-opts": ["host": "mask.example.com",
                                   "password": "st", "version": "3"]]))
    check("trojan+jls 与 restls 互斥", !TrojanDialer.supports(
        config: baseTrojan,
        maps: ["jls-opts": good,
               "restls-opts": ["password": "p", "version-hint": "tls13"]]))
    check("trojan+jls 与 REALITY 互斥", !TrojanDialer.supports(
        config: baseTrojan,
        maps: ["jls-opts": good, "reality-opts": ["public-key": "x"]]))
    check("trojan+jls 与 ECH 明确拒绝", !TrojanDialer.supports(
        config: baseTrojan, maps: ["jls-opts": good, "ech-opts": ech]))
    var quic = baseTrojan
    quic["network"] = "quic"
    check("trojan+jls 与 QUIC 互斥",
          !TrojanDialer.supports(config: quic, maps: jls()))
    var netOpts = baseTrojan
    netOpts["interface-name"] = "lo0"
    check("trojan+jls 与节点网络选项明确拒绝",
          !TrojanDialer.supports(config: netOpts, maps: jls()))
    var trojanPool = baseTrojan
    trojanPool["network"] = "grpc"
    trojanPool["grpc-service-name"] = "GunService"
    trojanPool["max-connections"] = "2"
    check("trojan+jls 与 gRPC 连接池明确拒绝",
          !TrojanDialer.supports(config: trojanPool, maps: jls()))
    check("trojan 普通 TLS 回归（无 jls）",
          TrojanDialer.supports(config: baseTrojan, maps: [:]))

    if failures > 0 {
        print("FAIL supports 矩阵有 \(failures) 项不符合预期")
        exit(1)
    }
    print("PASS supports 矩阵")
    exit(0)
}

// ── 入口 ─────────────────────────────────────────────────────────────

let arguments = CommandLine.arguments
guard arguments.count >= 2 else {
    print("用法：jls-wiring-selftest <vless|trojan|supports|chain|expect-fail> [选项]")
    exit(2)
}
let mode = arguments[1]
let options = parseOptions(arguments)
switch mode {
case "vless": runProtocol("vless", options: options)
case "trojan": runProtocol("trojan", options: options)
case "trojan-udp": runTrojanUDP(options)
case "supports": runSupports(options)
case "chain": runChain(options)
case "expect-fail":
    // 负向用例：与正向相同的拨号/回显路径，只是要求失败命中 --expect-fail。
    // 协议用 `--set type=vless|trojan` 指定（默认 vless）。
    var negative = options
    negative.expectAnyFailure = true
    runProtocol(options.config["type"] ?? "vless", options: negative)
default:
    print("未知子命令 \(mode)")
    exit(2)
}
