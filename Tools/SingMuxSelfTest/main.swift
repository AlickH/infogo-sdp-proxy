import Foundation

setvbuf(stdout, nil, _IONBF, 0)

/// 通用 sing-mux（mihomo `smux` / sing-box `multiplex`）自检客户端。
///
/// 用法：
///   sing-mux-selftest echo    <port> <uuid> <targetHost> <targetPort> <bytes> [opts]
///   sing-mux-selftest streams <port> <uuid> <targetHost> <targetPort> <streams> <bytes> [opts]
///   sing-mux-selftest burst   <port> <uuid> <targetHost> <targetPort> <streams> <iterations> <bytes> [opts]
///   sing-mux-selftest hold    <port> <uuid> <targetHost> <targetPort> <streams> <bytes> [opts]
///   sing-mux-selftest read-fail <port> <uuid> <targetHost> <targetPort> <bytes> [opts]
///   sing-mux-selftest reject  <port> <uuid> <targetHost> <targetPort> <expected> [opts]
///   sing-mux-selftest supports <yes|no> [opts]
///
/// opts 形式（每个是独立 argv）：
///   smux.<field>=<value>     → maps["smux"]，例如 smux.enabled=true、
///                              smux.protocol=smux、smux.max-connections=1、
///                              smux.min-streams=8、smux.max-streams=2、
///                              smux.padding=true、smux.only-tcp=true
///   node.<field>=<value>     → 节点字段，例如 node.tls=true、node.sni=localhost、
///                              node.skip-cert-verify=true、node.mux=true
///   map.<name>.<field>=<v>   → 任意嵌套 map，例如 map.mux.enabled=true
///
/// 覆盖：单流按字节回显；并发多流；多次 burst（稳定性）；保持打开多条流
/// （会话选择语义）；负向（配置拒绝 / 服务端未开 multiplex 的明确失败）。
/// 输出 `STATS ...` 行给脚本做证据（连接池创建/复用/存活会话数）。

private let smuxSessionTargetHost = "sp.mux.sing-box.arpa"

private final class Box<T>: @unchecked Sendable {
    var value: T?
}

private final class LockedErrors: @unchecked Sendable {
    private let lock = NSLock()
    private var items: [String] = []

    func append(_ text: String) {
        lock.lock(); items.append(text); lock.unlock()
    }

    var all: [String] {
        lock.lock(); defer { lock.unlock() }; return items
    }
}

private enum TestError: LocalizedError {
    case message(String)
    case timeout(String)

    var errorDescription: String? {
        switch self {
        case .message(let text): return text
        case .timeout(let text): return "超时：\(text)"
        }
    }
}

private func fail(_ message: String) -> Never {
    print("FAIL \(message)")
    exit(1)
}

private func optionText(_ error: Error) -> String {
    switch error {
    case DialerError.badConfig(let text),
         DialerError.transport(let text),
         DialerError.rejected(let text):
        return text
    case TestError.message(let text), TestError.timeout(let text):
        return text
    default:
        return error.localizedDescription
    }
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

// MARK: - 配置

private struct NodeOptions {
    var config: [String: String]
    var maps: [String: [String: String]]
}

private func parseOptions(_ args: [String], base: NodeOptions) -> NodeOptions {
    var result = base
    for arg in args {
        guard let eq = arg.firstIndex(of: "=") else {
            fail("无法解析的选项：\(arg)（需要 key=value）")
        }
        let key = String(arg[..<eq])
        let value = String(arg[arg.index(after: eq)...])
        if key.hasPrefix("smux."), key.count > "smux.".count {
            result.maps["smux", default: [:]][String(key.dropFirst("smux.".count))] = value
        } else if key.hasPrefix("node."), key.count > "node.".count {
            result.config[String(key.dropFirst("node.".count))] = value
        } else if key.hasPrefix("map.") {
            let rest = key.dropFirst("map.".count)
            guard let dot = rest.firstIndex(of: ".") else {
                fail("无法解析的选项前缀：\(arg)")
            }
            let name = String(rest[..<dot])
            let field = String(rest[rest.index(after: dot)...])
            guard !name.isEmpty, !field.isEmpty else { fail("无法解析的选项前缀：\(arg)") }
            result.maps[name, default: [:]][field] = value
        } else {
            fail("无法解析的选项前缀：\(arg)")
        }
    }
    return result
}

private func baseOptions(port: UInt16, uuid: String) -> NodeOptions {
    NodeOptions(config: [
        "type": "vless",
        "server": "127.0.0.1",
        "port": "\(port)",
        "uuid": uuid,
        "network": "tcp",
    ], maps: [:])
}

private func makeDialer(_ options: NodeOptions, name: String = "selftest") -> VLESSDialer {
    VLESSDialer(name: name, config: options.config, maps: options.maps)
}

// MARK: - 拨号与回显

private func connectStream(_ dialer: VLESSDialer, host: String, port: UInt16,
                           queue: DispatchQueue) throws -> ProxyStream {
    let sem = DispatchSemaphore(value: 0)
    let box = Box<Result<ProxyStream, Error>>()
    dialer.connect(host: host, port: port, queue: queue) { result in
        box.value = result
        sem.signal()
    }
    guard sem.wait(timeout: .now() + 20) == .success, let result = box.value else {
        throw TestError.timeout("connect \(host):\(port)")
    }
    switch result {
    case .success(let stream): return stream
    case .failure(let error): throw error
    }
}

private func sendAll(_ stream: ProxyStream, _ data: Data) throws {
    let sem = DispatchSemaphore(value: 0)
    let box = Box<Error>()
    stream.send(data) { error in box.value = error; sem.signal() }
    guard sem.wait(timeout: .now() + 30) == .success else {
        throw TestError.timeout("send \(data.count)B")
    }
    if let error = box.value { throw error }
}

private func receiveExactly(_ stream: ProxyStream, count: Int,
                            deadline: Date) throws -> Data {
    var out = Data(capacity: count)
    while out.count < count {
        let remaining = deadline.timeIntervalSinceNow
        guard remaining > 0 else { throw TestError.timeout("receive \(count)B") }
        let sem = DispatchSemaphore(value: 0)
        let box = Box<(Data?, Bool, Error?)>()
        let want = min(64 * 1024, count - out.count)
        stream.receive(maximumLength: want) { chunk, done, error in
            box.value = (chunk, done, error)
            sem.signal()
        }
        guard sem.wait(timeout: .now() + max(0.1, remaining)) == .success,
              let (chunk, done, error) = box.value else {
            throw TestError.timeout("receive \(count)B（已收到 \(out.count)B）")
        }
        if let error { throw error }
        if let chunk, !chunk.isEmpty { out.append(chunk) }
        if done {
            if out.count < count {
                throw TestError.message(
                    "连接提前关闭：期望 \(count)B，只收到 \(out.count)B")
            }
            break
        }
    }
    return out
}

/// 一条流上的完整回显：发 payload、逐字节校验返回。
private func echoOnce(_ dialer: VLESSDialer, targetHost: String, targetPort: UInt16,
                      payload data: Data, queue: DispatchQueue,
                      deadline: Date = Date().addingTimeInterval(60)) throws {
    let stream = try connectStream(dialer, host: targetHost, port: targetPort,
                                   queue: queue)
    defer { stream.cancel() }
    try sendAll(stream, data)
    let echoed = try receiveExactly(stream, count: data.count, deadline: deadline)
    guard echoed == data else {
        var mismatch = -1
        for i in 0..<min(echoed.count, data.count) where echoed[i] != data[i] {
            mismatch = i
            break
        }
        throw TestError.message("回显不一致（长度 \(echoed.count)/\(data.count)，"
            + "首个差异下标 \(mismatch)）")
    }
}

private func runConcurrent(_ count: Int, _ body: @escaping (Int, @escaping (Error?) -> Void) -> Void) -> [String] {
    let group = DispatchGroup()
    let queue = DispatchQueue(label: "selftest.concurrent", attributes: .concurrent)
    let errors = LockedErrors()
    for index in 0..<count {
        group.enter()
        queue.async {
            body(index) { error in
                if let error { errors.append("流 \(index)：\(optionText(error))") }
                group.leave()
            }
        }
    }
    group.wait()
    return errors.all
}

// MARK: - 命令

private func commandEcho(_ args: [String]) {
    guard args.count >= 5 else { fail("echo 需要 port uuid targetHost targetPort bytes") }
    let port = UInt16(args[0]) ?? 0
    let uuid = args[1]
    let targetHost = args[2]
    let targetPort = UInt16(args[3]) ?? 0
    guard let bytes = Int(args[4]), bytes > 0 else { fail("bytes 非法") }
    let options = parseOptions(Array(args.dropFirst(5)),
                               base: baseOptions(port: port, uuid: uuid))
    let dialer = makeDialer(options)
    do {
        try echoOnce(dialer, targetHost: targetHost, targetPort: targetPort,
                     payload: payload(size: bytes, seed: 0x5a),
                     queue: DispatchQueue(label: "selftest.echo"))
        print("PASS echo \(bytes)B 逐字节一致")
    } catch {
        _ = dialer.smuxStats
        fail("echo \(bytes)B：\(optionText(error))")
    }
    reportStats(dialer, label: "echo \(bytes)B")
}

private func commandSizes(_ args: [String]) {
    guard args.count >= 5 else {
        fail("sizes 需要 port uuid targetHost targetPort sizes(逗号分隔)")
    }
    let port = UInt16(args[0]) ?? 0
    let uuid = args[1]
    let targetHost = args[2]
    let targetPort = UInt16(args[3]) ?? 0
    let sizes = args[4].split(separator: ",").compactMap { Int($0) }
    guard !sizes.isEmpty, sizes.allSatisfy({ $0 > 0 }) else { fail("sizes 非法") }
    let options = parseOptions(Array(args.dropFirst(5)),
                               base: baseOptions(port: port, uuid: uuid))
    let dialer = makeDialer(options)
    let queue = DispatchQueue(label: "selftest.sizes")
    do {
        for (index, bytes) in sizes.enumerated() {
            try echoOnce(dialer, targetHost: targetHost, targetPort: targetPort,
                         payload: payload(size: bytes, seed: UInt8(0x30 + index)),
                         queue: queue)
        }
    } catch {
        fail("sizes 失败：\(optionText(error))")
    }
    print("PASS sizes \(sizes.map(String.init).joined(separator: "/"))B 逐字节一致")
    reportStats(dialer, label: "sizes")
}

private func commandStreams(_ args: [String]) {
    guard args.count >= 6 else {
        fail("streams 需要 port uuid targetHost targetPort count bytes")
    }
    let port = UInt16(args[0]) ?? 0
    let uuid = args[1]
    let targetHost = args[2]
    let targetPort = UInt16(args[3]) ?? 0
    guard let streams = Int(args[4]), streams > 0,
          let bytes = Int(args[5]), bytes > 0 else { fail("streams/bytes 非法") }
    let options = parseOptions(Array(args.dropFirst(6)),
                               base: baseOptions(port: port, uuid: uuid))
    let dialer = makeDialer(options)
    let queue = DispatchQueue(label: "selftest.streams")
    let data = payload(size: bytes, seed: 0x33)
    let errors = runConcurrent(streams) { _, done in
        do {
            try echoOnce(dialer, targetHost: targetHost, targetPort: targetPort,
                         payload: data, queue: queue)
            done(nil)
        } catch {
            done(error)
        }
    }
    if !errors.isEmpty { fail("并发流失败：\(errors.joined(separator: "；"))") }
    print("PASS streams \(streams) 条并发流 × \(bytes)B 逐字节一致")
    reportStats(dialer, label: "streams \(streams)×\(bytes)B")
}

private func commandBurst(_ args: [String]) {
    guard args.count >= 7 else {
        fail("burst 需要 port uuid targetHost targetPort streams iterations bytes")
    }
    let port = UInt16(args[0]) ?? 0
    let uuid = args[1]
    let targetHost = args[2]
    let targetPort = UInt16(args[3]) ?? 0
    guard let streams = Int(args[4]), streams > 0,
          let iterations = Int(args[5]), iterations > 0,
          let bytes = Int(args[6]), bytes > 0 else { fail("burst 参数非法") }
    let options = parseOptions(Array(args.dropFirst(7)),
                               base: baseOptions(port: port, uuid: uuid))
    let dialer = makeDialer(options)
    let queue = DispatchQueue(label: "selftest.burst")
    let data = payload(size: bytes, seed: 0x71)
    let errors = runConcurrent(streams) { _, done in
        let deadline = Date().addingTimeInterval(180)
        for iteration in 0..<iterations {
            do {
                try echoOnce(dialer, targetHost: targetHost, targetPort: targetPort,
                             payload: data, queue: queue, deadline: deadline)
            } catch {
                done(TestError.message("第 \(iteration) 次：\(optionText(error))"))
                return
            }
        }
        done(nil)
    }
    if !errors.isEmpty { fail("burst 失败：\(errors.joined(separator: "；"))") }
    print("PASS burst \(streams) 并发 × \(iterations) 次 × \(bytes)B")
    reportStats(dialer, label: "burst \(streams)×\(iterations)×\(bytes)B")
}

private func commandHold(_ args: [String]) {
    guard args.count >= 6 else {
        fail("hold 需要 port uuid targetHost targetPort streams bytes")
    }
    let port = UInt16(args[0]) ?? 0
    let uuid = args[1]
    let targetHost = args[2]
    let targetPort = UInt16(args[3]) ?? 0
    guard let streams = Int(args[4]), streams > 0,
          let bytes = Int(args[5]), bytes > 0 else { fail("hold 参数非法") }
    let options = parseOptions(Array(args.dropFirst(6)),
                               base: baseOptions(port: port, uuid: uuid))
    let dialer = makeDialer(options)
    let queue = DispatchQueue(label: "selftest.hold")
    let data = payload(size: bytes, seed: 0x21)
    var held: [ProxyStream] = []
    for index in 0..<streams {
        do {
            let stream = try connectStream(dialer, host: targetHost,
                                           port: targetPort, queue: queue)
            try sendAll(stream, data)
            let echoed = try receiveExactly(stream, count: data.count,
                                            deadline: Date().addingTimeInterval(30))
            guard echoed == data else {
                throw TestError.message("回显不一致")
            }
            held.append(stream)
        } catch {
            for stream in held { stream.cancel() }
            fail("hold 第 \(index + 1) 条流：\(optionText(error))")
        }
    }
    print("PASS hold \(streams) 条流保持打开且回显一致")
    reportStats(dialer, label: "hold \(streams)")
    for stream in held { stream.cancel() }
}

private func commandReadFail(_ args: [String]) {
    guard args.count >= 5 else {
        fail("read-fail 需要 port uuid targetHost targetPort bytes")
    }
    let port = UInt16(args[0]) ?? 0
    let uuid = args[1]
    let targetHost = args[2]
    let targetPort = UInt16(args[3]) ?? 0
    guard let bytes = Int(args[4]), bytes > 0 else { fail("bytes 非法") }
    let options = parseOptions(Array(args.dropFirst(5)),
                               base: baseOptions(port: port, uuid: uuid))
    let dialer = makeDialer(options)
    let queue = DispatchQueue(label: "selftest.readfail")
    let data = payload(size: bytes, seed: 0x11)
    do {
        try echoOnce(dialer, targetHost: targetHost, targetPort: targetPort,
                     payload: data, queue: queue,
                     deadline: Date().addingTimeInterval(15))
    } catch {
        // 明确失败即可：服务端关闭时序不同，可能先报读错误（sing-mux 读失败 /
        // 会话关闭），也可能先报写错误（Broken pipe / reset）。只有超时不算
        // 「明确失败」——那说明实现会挂死。
        if let testError = error as? TestError {
            switch testError {
            case .timeout(let text):
                fail("挂死超时，不是明确失败：\(text)")
            case .message(let text):
                print("EXPECTED-FAIL \(text)")
                return
            }
        }
        print("EXPECTED-FAIL \(optionText(error))")
        return
    }
    fail("服务端没开 multiplex 时 smux 回显不应成功")
}

private func commandReject(_ args: [String]) {
    guard args.count >= 5 else {
        fail("reject 需要 port uuid targetHost targetPort expected")
    }
    let port = UInt16(args[0]) ?? 0
    let uuid = args[1]
    let targetHost = args[2]
    let targetPort = UInt16(args[3]) ?? 0
    let expected = args[4]
    let options = parseOptions(Array(args.dropFirst(5)),
                               base: baseOptions(port: port, uuid: uuid))
    let dialer = makeDialer(options)
    do {
        _ = try connectStream(dialer, host: targetHost, port: targetPort,
                              queue: DispatchQueue(label: "selftest.reject"))
    } catch {
        let text = optionText(error)
        guard text.contains(expected) else {
            fail("错误信息不含「\(expected)」：\(text)")
        }
        print("PASS reject：\(text)")
        return
    }
    fail("应当拒绝但 connect 成功了（期望错误含「\(expected)」）")
}

private func commandSupports(_ args: [String]) {
    guard let expectation = args.first else { fail("supports 需要 yes|no") }
    let options = parseOptions(Array(args.dropFirst()),
                               base: baseOptions(port: 1,
                                                 uuid: "b831381d-6324-4d53-ad4f-8cda48b30811"))
    let supported = VLESSDialer.supports(config: options.config, maps: options.maps)
    let want = expectation == "yes"
    guard supported == want else {
        fail("supports=\(supported)，期望 \(expectation)；config=\(options.config) maps=\(options.maps)")
    }
    print("PASS supports \(expectation)")
}

private func reportStats(_ dialer: VLESSDialer, label: String) {
    guard let stats = dialer.smuxStats else { return }
    print("STATS \(label) sessions-created=\(stats.sessionsCreated) "
        + "sessions-reused=\(stats.sessionsReused) "
        + "streams-opened=\(stats.streamsOpened) sessions-alive=\(stats.sessionsAlive)")
}

// MARK: - 入口

let arguments = Array(CommandLine.arguments.dropFirst())
guard let command = arguments.first else {
    fail("缺少命令（echo/streams/burst/hold/read-fail/reject/supports）")
}
let rest = Array(arguments.dropFirst())
switch command {
case "echo": commandEcho(rest)
case "sizes": commandSizes(rest)
case "streams": commandStreams(rest)
case "burst": commandBurst(rest)
case "hold": commandHold(rest)
case "read-fail": commandReadFail(rest)
case "reject": commandReject(rest)
case "supports": commandSupports(rest)
default: fail("未知命令：\(command)")
}
