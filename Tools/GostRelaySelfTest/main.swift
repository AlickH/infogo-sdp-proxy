import Foundation

// ─────────────────────────────────────────────────────────────────────
// GostRelay 自检探针：直接驱动 ne/Proxy/Core/GostRelayDialer.swift 的生产
// 实现，对真实 gost v3 relay 服务端做 E2E。
//
// 与其它协议自检一样，这里只放一个 ProxyDialer 协议桩（生产实现在
// Dialer.swift 里依赖 DialerRegistry 与全部拨号器，探针不链接那一层）。
// ─────────────────────────────────────────────────────────────────────

protocol ProxyDialer: AnyObject {
    static var types: [String] { get }
    static func supports(config: [String: String],
                         maps: [String: [String: String]]) -> Bool
    init(name: String, config: [String: String], maps: [String: [String: String]])
    func connect(host: String, port: UInt16, queue: DispatchQueue,
                 completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void)
    func connectOver(base: ProxyStream, host: String, port: UInt16, queue: DispatchQueue,
                     completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void)
    var upstreamServer: (host: String, port: UInt16)? { get }
    var supportsChaining: Bool { get }
    func udpTransport(host: String, port: UInt16, queue: DispatchQueue) -> UDPFlowTransport?
}

extension ProxyDialer {
    static func supports(config: [String: String],
                         maps: [String: [String: String]]) -> Bool { true }
    func udpTransport(host: String, port: UInt16,
                      queue: DispatchQueue) -> UDPFlowTransport? { nil }
    var supportsChaining: Bool { false }
    func connectOver(base: ProxyStream, host: String, port: UInt16, queue: DispatchQueue,
                     completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        base.cancel()
        completion(.failure(DialerError.badConfig("该协议不支持链式拨号")))
    }
    var upstreamServer: (host: String, port: UInt16)? { nil }
}

// MARK: - 工具

final class Box<T>: @unchecked Sendable {
    private let lock = NSLock()
    private var stored: T?
    func set(_ value: T) { lock.lock(); stored = value; lock.unlock() }
    func get() -> T? { lock.lock(); defer { lock.unlock() }; return stored }
}

struct Args {
    private(set) var flags = Set<String>()
    private(set) var values: [String: String] = [:]

    init(_ argv: [String]) {
        var index = 0
        while index < argv.count {
            let item = argv[index]
            if item.hasPrefix("--") {
                let name = String(item.dropFirst(2))
                if index + 1 < argv.count, !argv[index + 1].hasPrefix("--") {
                    values[name] = argv[index + 1]
                    index += 2
                } else {
                    flags.insert(name)
                    index += 1
                }
            } else {
                index += 1
            }
        }
    }

    func has(_ name: String) -> Bool { flags.contains(name) }
    subscript(_ name: String) -> String? { values[name] }
    func int(_ name: String, default fallback: Int) -> Int {
        values[name].flatMap(Int.init) ?? fallback
    }
}

func fail(_ message: String) -> Never {
    print("FAIL \(message)")
    exit(1)
}

func parseTarget(_ text: String) -> (host: String, port: UInt16) {
    if text.hasPrefix("[") {
        guard let close = text.firstIndex(of: "]"), text.index(after: close) < text.endIndex else {
            fail("目标地址无效：\(text)")
        }
        let host = String(text[text.index(after: text.startIndex)..<close])
        let portText = String(text[text.index(after: close)...]).dropFirst()
        guard let port = UInt16(portText) else { fail("目标端口无效：\(text)") }
        return (host, port)
    }
    guard let split = text.lastIndex(of: ":") else { fail("目标地址无效：\(text)") }
    let host = String(text[text.startIndex..<split])
    guard let port = UInt16(text[text.index(after: split)...]) else {
        fail("目标端口无效：\(text)")
    }
    return (host, port)
}

func makeDialer(_ args: Args) -> GostRelayDialer {
    var config: [String: String] = [
        "server": args["server"] ?? "",
        "port": args["port"] ?? "",
    ]
    for flag in ["tls", "mux", "forward"] where args.has(flag) {
        config[flag] = "true"
    }
    if args.has("skip-cert-verify") { config["skip-cert-verify"] = "true" }
    if let sni = args["sni"], !sni.isEmpty { config["sni"] = sni }
    if let user = args["username"], !user.isEmpty { config["username"] = user }
    if let password = args["password"], !password.isEmpty { config["password"] = password }
    return GostRelayDialer(name: "probe", config: config, maps: [:])
}

func pattern(_ count: Int, seed: UInt8) -> Data {
    var data = Data(capacity: count)
    for index in 0..<count { data.append(seed &+ UInt8(index % 251)) }
    return data
}

let callbackQueue = DispatchQueue(label: "gost.relay.probe.callback")
let workQueue = DispatchQueue(label: "gost.relay.probe.work")

func wait(_ semaphore: DispatchSemaphore, _ seconds: Double) -> Bool {
    semaphore.wait(timeout: .now() + seconds) == .success
}

/// 一次完整 TCP 回显：connect → send → 读回 → 逐字节比较。
func runTCP(_ dialer: GostRelayDialer, target: (host: String, port: UInt16),
            size: Int, seed: UInt8) -> Error? {
    let connectSem = DispatchSemaphore(value: 0)
    let connectBox = Box<Result<ProxyStream, Error>>()
    dialer.connect(host: target.host, port: target.port, queue: callbackQueue) { result in
        connectBox.set(result)
        connectSem.signal()
    }
    guard wait(connectSem, 15) else { return DialerError.transport("connect 超时") }
    guard let connectResult = connectBox.get() else {
        return DialerError.transport("connect 没有回调")
    }
    let stream: ProxyStream
    switch connectResult {
    case .failure(let error): return error
    case .success(let value): stream = value
    }
    defer { stream.cancel() }

    let payload = pattern(size, seed: seed)
    let sendSem = DispatchSemaphore(value: 0)
    let sendBox = Box<Error>()
    stream.send(payload) { error in
        if let error { sendBox.set(error) }
        sendSem.signal()
    }
    guard wait(sendSem, 15) else { return DialerError.transport("send 超时") }
    if let error = sendBox.get() { return error }

    let readSem = DispatchSemaphore(value: 0)
    let readBox = Box<Result<Data?, Error>>()
    StreamRead.exactly(stream: stream, size) { result in
        readBox.set(result)
        readSem.signal()
    }
    guard wait(readSem, 20) else { return DialerError.transport("读回显超时") }
    switch readBox.get() {
    case .failure(let error):
        return error
    case .none:
        return DialerError.transport("读回显没有回调")
    case .success(let data?):
        guard data == payload else {
            for index in 0..<min(data.count, payload.count) where data[index] != payload[index] {
                return DialerError.transport("回显第 \(index) 字节不一致")
            }
            return DialerError.transport("回显长度 \(data.count) != \(size)")
        }
        return nil
    case .success(nil):
        return DialerError.transport("回显被截断（连接关闭）")
    }
}

/// 一次完整 UDP 回显：relay UDP 关联 → 发一包 → 等回包 → 逐字节比较。
func runUDP(_ dialer: GostRelayDialer, target: (host: String, port: UInt16),
            size: Int, seed: UInt8) -> Error? {
    guard let transport = dialer.udpTransport(host: target.host, port: target.port,
                                              queue: workQueue) else {
        return DialerError.transport("udpTransport 返回 nil（关联未建立）")
    }
    defer { transport.close() }
    let payload = pattern(size, seed: seed)
    if let error = transport.send(payload, host: target.host, port: target.port) {
        return error
    }
    let readSem = DispatchSemaphore(value: 0)
    let readBox = Box<(payload: Data, address: String)>()
    let timedOut = Box<Bool>()
    workQueue.async {
        if let reply = transport.receive() {
            readBox.set(reply)
        } else {
            timedOut.set(true)
        }
        readSem.signal()
    }
    guard wait(readSem, 10) else {
        return DialerError.transport("UDP 回包超时（10s）")
    }
    if timedOut.get() == true {
        return DialerError.transport("relay UDP 关联已关闭，没有回包")
    }
    guard let reply = readBox.get() else {
        return DialerError.transport("UDP 没有回包")
    }
    guard reply.payload == payload else {
        return DialerError.transport(
            "UDP 回包不一致（收到 \(reply.payload.count)B，期望 \(size)B）")
    }
    guard !reply.address.isEmpty else {
        return DialerError.transport("UDP 回包地址为空")
    }
    return nil
}

func runConcurrent(count: Int, sizes: [Int],
                   _ body: @escaping @Sendable (Int, Int) -> Error?) -> [Error] {
    let group = DispatchGroup()
    let lock = NSLock()
    var errors: [Error] = []
    for index in 0..<count {
        let size = sizes[index % sizes.count]
        group.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            let error = body(index, size)
            if let error {
                lock.lock(); errors.append(error); lock.unlock()
            }
            group.leave()
        }
    }
    group.wait()
    return errors
}

func sizes(_ args: Args) -> [Int] {
    let text = args["sizes"] ?? "64,1200,8192"
    let list = text.split(separator: ",").compactMap { Int($0.trimmingCharacters(in: .whitespaces)) }
    guard !list.isEmpty else { fail("--sizes 无效：\(text)") }
    return list
}

// MARK: - 模式

let argv = Array(CommandLine.arguments.dropFirst())
guard let mode = argv.first else {
    print("usage: GostRelaySelfTest <tcp|udp|udp-stress|tcp-expect-fail|udp-expect-fail|supports-matrix> [flags]")
    exit(2)
}
let args = Args(Array(argv.dropFirst()))

switch mode {
case "supports-matrix":
    func expect(_ label: String, _ value: Bool, _ wanted: Bool) {
        if value == wanted {
            print("PASS supports \(label) = \(wanted)")
        } else {
            fail("supports \(label)：期望 \(wanted)，实际 \(value)")
        }
    }
    let base = ["server": "127.0.0.1", "port": "18443"]
    expect("明文 relay", GostRelayDialer.supports(config: base, maps: [:]), true)
    expect("tls+mux", GostRelayDialer.supports(
        config: base.merging(["tls": "true", "mux": "true"]) { $1 }, maps: [:]), true)
    expect("缺 server", GostRelayDialer.supports(config: ["port": "1"], maps: [:]), false)
    expect("端口非法", GostRelayDialer.supports(
        config: base.merging(["port": "abc"]) { $1 }, maps: [:]), false)
    expect("tls+client-fingerprint", GostRelayDialer.supports(
        config: base.merging(["tls": "true", "client-fingerprint": "chrome"]) { $1 },
        maps: [:]), false)
    expect("tls+fingerprint 非 sha256", GostRelayDialer.supports(
        config: base.merging(["tls": "true", "fingerprint": "abcd"]) { $1 }, maps: [:]), false)
    expect("tls+仅 certificate", GostRelayDialer.supports(
        config: base.merging(["tls": "true", "certificate": "-----BEGIN CERTIFICATE-----"]) { $1 },
        maps: [:]), false)
    expect("明文+client-fingerprint（mihomo 忽略）", GostRelayDialer.supports(
        config: base.merging(["client-fingerprint": "chrome"]) { $1 }, maps: [:]), true)

case "tcp":
    let target = parseTarget(args["target"] ?? "")
    let dialer = makeDialer(args)
    let list = sizes(args)
    let streams = args.int("streams", default: 1)
    if streams <= 1 {
        for size in list {
            if let error = runTCP(dialer, target: target, size: size, seed: 1) {
                fail("TCP \(size)B：\(error)")
            }
            print("PASS tcp \(size)B")
        }
    } else {
        let errors = runConcurrent(count: streams, sizes: list) { index, size in
            runTCP(dialer, target: target, size: size, seed: UInt8(index + 1))
        }
        if let error = errors.first { fail("TCP 并发 \(streams) 条：\(error)") }
        print("PASS tcp 并发 \(streams) 条流（sizes=\(list)）")
    }

case "udp":
    let target = parseTarget(args["target"] ?? "")
    let dialer = makeDialer(args)
    let list = sizes(args)
    let streams = args.int("streams", default: 1)
    if streams <= 1 {
        for size in list {
            if let error = runUDP(dialer, target: target, size: size, seed: 2) {
                fail("UDP \(size)B：\(error)")
            }
            print("PASS udp \(size)B (\(target.host))")
        }
    } else {
        let errors = runConcurrent(count: streams, sizes: list) { index, size in
            runUDP(dialer, target: target, size: size, seed: UInt8(index + 2))
        }
        if let error = errors.first { fail("UDP 并发 \(streams) 条：\(error)") }
        print("PASS udp 并发 \(streams) 条关联（sizes=\(list)）")
    }

case "udp-stress":
    // 同一 relay UDP 关联连续 N 个数据报，混合尺寸，逐字节校验。
    // 这条用例专门盯「请求头/首帧写时序」与关联生命周期：任何丢包、
    // 乱序、字节不一致都算失败（不允许重试掩盖）。
    let target = parseTarget(args["target"] ?? "")
    let dialer = makeDialer(args)
    let list = sizes(args)
    let count = args.int("count", default: 200)
    guard let transport = dialer.udpTransport(host: target.host, port: target.port,
                                              queue: workQueue) else {
        fail("udp-stress：udpTransport 返回 nil")
    }
    defer { transport.close() }
    for index in 0..<count {
        let size = list[index % list.count]
        let payload = pattern(size, seed: UInt8((index &* 7 &+ 3) & 0xff))
        if let error = transport.send(payload, host: target.host, port: target.port) {
            fail("udp-stress 第 \(index) 个数据报发送失败：\(error.localizedDescription)")
        }
        let readSem = DispatchSemaphore(value: 0)
        let readBox = Box<(payload: Data, address: String)>()
        let closedBox = Box<Bool>()
        workQueue.async {
            if let reply = transport.receive() {
                readBox.set(reply)
            } else {
                closedBox.set(true)
            }
            readSem.signal()
        }
        guard wait(readSem, 10) else {
            fail("udp-stress 第 \(index) 个数据报（\(size)B）回包超时")
        }
        if closedBox.get() == true {
            fail("udp-stress 第 \(index) 个数据报（\(size)B）：关联被关闭")
        }
        guard let reply = readBox.get() else {
            fail("udp-stress 第 \(index) 个数据报（\(size)B）：没有回包")
        }
        guard reply.payload == payload else {
            fail("udp-stress 第 \(index) 个数据报（\(size)B）：回包不一致"
                + "（收到 \(reply.payload.count)B）")
        }
    }
    print("PASS udp-stress：同一关联连续 \(count) 个数据报，尺寸 \(list) 逐字节一致")

case "tcp-expect-fail":
    let target = parseTarget(args["target"] ?? "127.0.0.1:1")
    let dialer = makeDialer(args)
    if let error = runTCP(dialer, target: target, size: 64, seed: 3) {
        let text = "\(error.localizedDescription)"
        if let expected = args["expect"], !expected.isEmpty,
           !text.lowercased().contains(expected.lowercased()) {
            fail("失败原因不符合预期（期望包含「\(expected)」）：\(text)")
        }
        print("PASS 按预期失败：\(text)")
    } else {
        fail("期望失败但实际成功")
    }

case "udp-expect-fail":
    let target = parseTarget(args["target"] ?? "127.0.0.1:1")
    let dialer = makeDialer(args)
    guard let transport = dialer.udpTransport(host: target.host, port: target.port,
                                              queue: workQueue) else {
        print("PASS UDP 关联按预期建立失败（udpTransport=nil）")
        exit(0)
    }
    defer { transport.close() }
    let payload = pattern(32, seed: 4)
    if let error = transport.send(payload, host: target.host, port: target.port) {
        print("PASS UDP 发送按预期失败：\(error.localizedDescription)")
        exit(0)
    }
    let semaphore = DispatchSemaphore(value: 0)
    let closed = Box<Bool>()
    workQueue.async {
        if transport.receive() == nil { closed.set(true) }
        semaphore.signal()
    }
    guard wait(semaphore, 5) else {
        fail("UDP 关联没有在 5s 内关闭（既没有回包也没有关闭）")
    }
    if closed.get() == true {
        print("PASS UDP 关联按预期关闭（无回包）")
    } else {
        fail("UDP 在错误的认证下仍然收到回包")
    }

default:
    print("未知模式：\(mode)")
    exit(2)
}
