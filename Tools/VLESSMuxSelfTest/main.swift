import Foundation

setvbuf(stdout, nil, _IONBF, 0)

/// VLESS mux.cool / XUDP 自检（本机 Xray 服务端 + 本机 TCP/UDP 回显）。
///
/// 用法：
///   vless-mux-selftest stream <port> <uuid> <targetHost> <targetPort>
///                             <mux-concurrency> <streams> <expectCreated> [tls]
///   vless-mux-selftest xudp   <port> <uuid> <targetHost> <tcpTargetPort>
///                             <udpTargetPort> [dedicated]
///   vless-mux-selftest plain  <port> <uuid> <targetHost> <targetPort>
///                             <network> <bytes> [wsPath|grpcService]
///   vless-mux-selftest reject <port> <uuid> <targetHost> <targetPort>
///                             <network> <wsPath|grpcService|-> <flow|-> <alpn|->
///                             <expected message>
///   vless-mux-selftest supports <network> <flow|-> <yes|no>
///
/// REALITY 节点由环境变量描述（与服务端一致）：
///   VLESS_SELFTEST_REALITY_PUBKEY / VLESS_SELFTEST_REALITY_SHORTID / VLESS_SELFTEST_SNI
///
/// stream：并发开 <streams> 条逻辑流，各 64KB 回显，校验串行复用（上游连接数）。
/// xudp：先挂一条 TCP 流证明共享，再走 32/1200/8192B 的 XUDP 回显；
///       dedicated 表示只开 xudp、不开 mux（每条 UDP 关联独占一条 mux 连接）。
/// plain：非 mux 回归（network = tcp / ws / grpc），单流 <bytes> 回显。
/// reject：负向，connect 必须以包含 <expected message> 的错误失败（组合非法、
///        ALPN 与 network 不符等）。
/// supports：`VLESSDialer.supports` 的判定（决定节点是否走原生实现而非回退 Go）。

private final class Box<T>: @unchecked Sendable {
    var value: T?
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

private func connect(_ dialer: ProxyDialer, host: String, port: UInt16,
                     queue: DispatchQueue) -> ProxyStream {
    let sem = DispatchSemaphore(value: 0)
    let streamBox = Box<ProxyStream>()
    let errorBox = Box<Error>()
    dialer.connect(host: host, port: port, queue: queue) { result in
        switch result {
        case .success(let stream): streamBox.value = stream
        case .failure(let error): errorBox.value = error
        }
        sem.signal()
    }
    guard sem.wait(timeout: .now() + 20) == .success else {
        fail("connect \(host):\(port) 超时")
    }
    if let error = errorBox.value {
        fail("connect \(host):\(port): \(error.localizedDescription)")
    }
    guard let stream = streamBox.value else { fail("connect 没有回调流") }
    return stream
}

/// ProxyStream 的收发必须和 connect(queue:) 用同一个串行队列：
/// HTTP2Stream / WebSocketStream 在 receive 里直接改内部缓冲，不是线程安全的
/// （生产路径里 NativeRelay 也在那一个队列上调用）。自检也遵守这个约定。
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
    guard sem.wait(timeout: .now() + 20) == .success else {
        return DialerError.transport("send 超时")
    }
    return errorBox.value
}

/// 发一整块、读到同样多为止。返回 nil 表示失败（已打印原因）。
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
        guard sem.wait(timeout: .now() + 20) == .success else {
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

/// XUDP transport 的 receive 是阻塞的，放到后台线程等。
private func receiveUDP(_ transport: UDPFlowTransport, label: String) -> Data? {
    let sem = DispatchSemaphore(value: 0)
    let box = Box<Data>()
    DispatchQueue.global().async {
        box.value = transport.receive()?.payload
        sem.signal()
    }
    guard sem.wait(timeout: .now() + 15) == .success else {
        print("FAIL \(label) 等待 UDP 响应超时")
        return nil
    }
    return box.value
}

private func makeConfig(port: String, uuid: String,
                        extra: [String: String]) -> ([String: String], [String: [String: String]]) {
    var config = ["server": "127.0.0.1", "port": port, "uuid": uuid, "network": "tcp"]
    config.merge(extra) { _, new in new }
    var maps: [String: [String: String]] = [:]
    let env = ProcessInfo.processInfo.environment
    if let publicKey = env["VLESS_SELFTEST_REALITY_PUBKEY"], !publicKey.isEmpty {
        maps["reality-opts"] = [
            "public-key": publicKey,
            "short-id": env["VLESS_SELFTEST_REALITY_SHORTID"] ?? "",
        ]
        if config["sni"] == nil, let sni = env["VLESS_SELFTEST_SNI"], !sni.isEmpty {
            config["sni"] = sni
        }
    }
    return (config, maps)
}

private func makeDialer(port: String, uuid: String, extra: [String: String]) -> VLESSDialer {
    let (config, maps) = makeConfig(port: port, uuid: uuid, extra: extra)
    return VLESSDialer(name: "vless-mux-selftest", config: config, maps: maps)
}

/// 用 JSON 覆盖 config/maps 构造 dialer：`{"config":{...},"maps":{"xhttp-opts":{...}}}`。
/// xhttp / xmux / vision UDP 这类需要 map 选项的用例用它，避免给普通模式加一堆参数。
private func makeDialerJSON(port: String, uuid: String, json: String) -> VLESSDialer {
    var (config, maps) = makeConfig(port: port, uuid: uuid, extra: [:])
    if let data = json.data(using: .utf8),
       let object = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] {
        if let overrides = object["config"] as? [String: String] {
            config.merge(overrides) { _, new in new }
        }
        if let mapOverrides = object["maps"] as? [String: [String: String]] {
            maps.merge(mapOverrides) { _, new in new }
        }
    }
    return VLESSDialer(name: "vless-mux-selftest", config: config, maps: maps)
}

/// 单条会话做一次 echo（callbackQueue 上串行收发，遵守 ProxyStream 约定）。
private func echoOnce(_ dialer: VLESSDialer, host: String, port: UInt16,
                      bytes: Int, label: String,
                      queue: DispatchQueue) -> Bool {
    let stream = connect(dialer, host: host, port: port, queue: queue)
    defer { stream.cancel() }
    let data = payload(size: bytes, seed: 0x5a)
    guard let reply = echo(stream, data, label: label, queue: queue) else { return false }
    guard reply == data else { print("FAIL \(label) 回显不一致"); return false }
    return true
}

// MARK: - stream

private func runStream(port: String, uuid: String, targetHost: String,
                       targetPort: UInt16, concurrency: Int, streams: Int,
                       expectCreated: Int, tls: Bool) {
    var extra = ["mux": "true", "mux-concurrency": "\(concurrency)"]
    if tls {
        extra["tls"] = "true"
        extra["skip-cert-verify"] = "true"
        extra["sni"] = "www.bing.com"
    }
    let dialer = makeDialer(port: port, uuid: uuid, extra: extra)
    let callbackQueue = DispatchQueue(label: "vless.mux.selftest.callback")
    let workQueue = DispatchQueue(label: "vless.mux.selftest.work",
                                  attributes: .concurrent)
    let failures = Box<[String]>()
    let failuresLock = NSLock()
    let group = DispatchGroup()

    for index in 0..<streams {
        group.enter()
        workQueue.async {
            defer { group.leave() }
            let stream = connect(dialer, host: targetHost, port: targetPort,
                                 queue: callbackQueue)
            defer { stream.cancel() }
            let data = payload(size: 64 * 1024, seed: UInt8(index & 0xff))
            guard let reply = echo(stream, data, label: "流 \(index)",
                                  queue: callbackQueue) else {
                failuresLock.lock()
                failures.value = (failures.value ?? []) + ["流 \(index) 失败"]
                failuresLock.unlock()
                return
            }
            guard reply == data else {
                failuresLock.lock()
                failures.value = (failures.value ?? []) + ["流 \(index) 回显不一致"]
                failuresLock.unlock()
                return
            }
        }
    }
    guard group.wait(timeout: .now() + 60) == .success else { fail("并发流超时") }
    if let failures = failures.value, !failures.isEmpty {
        fail("并发流失败：\(failures.joined(separator: "; "))")
    }
    guard let stats = dialer.muxStats else { fail("没有 mux 会话池计数") }
    guard stats.connectionsCreated == expectCreated else {
        fail("上游 mux 连接数 \(stats.connectionsCreated)，期望 \(expectCreated)")
    }

    // 全部逻辑流已 cancel：等会话回到空闲，再开一条验证复用（不新建连接）。
    Thread.sleep(forTimeInterval: 0.5)
    let stream = connect(dialer, host: targetHost, port: targetPort,
                         queue: callbackQueue)
    defer { stream.cancel() }
    let data = payload(size: 64 * 1024, seed: 0x5a)
    guard let reply = echo(stream, data, label: "复用流", queue: callbackQueue),
          reply == data else {
        fail("复用流回显不一致")
    }
    guard let after = dialer.muxStats else { fail("没有 mux 会话池计数") }
    guard after.connectionsCreated == expectCreated else {
        fail("复用后又建了连接：created=\(after.connectionsCreated)，期望 \(expectCreated)")
    }
    print("PASS mux \(streams) 条并发流（上限 \(concurrency)）各 64KB 回显一致，"
          + "上游连接 \(after.connectionsCreated) 条，空闲后复用同一连接")
}

// MARK: - xudp

private func runXUDP(port: String, uuid: String, host: String,
                     tcpPort: UInt16, udpPort: UInt16, dedicated: Bool) {
    var extra = ["xudp": "true"]
    if !dedicated { extra["mux"] = "true" }
    let dialer = makeDialer(port: port, uuid: uuid, extra: extra)
    let callbackQueue = DispatchQueue(label: "vless.mux.selftest.callback")

    // 共享模式：先挂一条 TCP 流，XUDP 关联必须挂到同一条上游连接上。
    var tcpStream: ProxyStream?
    if !dedicated {
        let stream = connect(dialer, host: host, port: tcpPort, queue: callbackQueue)
        let data = payload(size: 4096, seed: 0x33)
        guard let reply = echo(stream, data, label: "XUDP 预热 TCP 流",
                               queue: callbackQueue), reply == data else {
            fail("XUDP 预热 TCP 流回显不一致")
        }
        tcpStream = stream
    }
    defer { tcpStream?.cancel() }

    guard let transport = dialer.udpTransport(host: host, port: udpPort,
                                              queue: callbackQueue) else {
        fail("udpTransport 返回 nil")
    }
    defer { transport.close() }
    for size in [32, 1200, 8192] {
        let data = payload(size: size, seed: UInt8(size & 0xff))
        if let error = transport.send(data, host: host, port: udpPort) {
            fail("XUDP \(size)B 发送失败：\(error.localizedDescription)")
        }
        guard let reply = receiveUDP(transport, label: "XUDP \(size)B") else {
            fail("XUDP \(size)B 没有收到回显")
        }
        guard reply == data else {
            fail("XUDP \(size)B 回显不一致（\(reply.count)B）")
        }
    }
    print("PASS XUDP \(dedicated ? "（xudp 单独）" : "（mux 共享）") 32/1200/8192B 回显一致")

    if !dedicated {
        guard let stats = dialer.muxStats, stats.connectionsCreated == 1 else {
            fail("XUDP 没有与 TCP 流共享同一条 mux 连接：\(String(describing: dialer.muxStats))")
        }
    }

    // 引擎路径：UDPFlow 按 5-tuple 收包，回程要能拼出正确的 IPv4/UDP 包。
    guard let flowTransport = dialer.udpTransport(host: host, port: udpPort,
                                                  queue: callbackQueue) else {
        fail("UDPFlow 用的 udpTransport 返回 nil")
    }
    let outbound = Box<Data>()
    let semaphore = DispatchSemaphore(value: 0)
    guard let flow = UDPFlow(
        key: "xudp-selftest", transport: flowTransport,
        targetHost: host, targetPort: udpPort,
        targetIP: [127, 0, 0, 1], clientIP: [10, 0, 0, 2], clientPort: 40404,
        outbound: { packet in
            outbound.value = packet
            semaphore.signal()
        }
    ) else {
        fail("UDPFlow 构造失败")
    }
    flow.start()
    let data = payload(size: 64, seed: 0x77)
    if let error = flow.send(data) {
        fail("UDPFlow send：\(error.localizedDescription)")
    }
    guard semaphore.wait(timeout: .now() + 15) == .success,
          let packet = outbound.value,
          let parsed = UDPPacket.parse(packet) else {
        fail("UDPFlow 没有收到可解析的回程 IP 包")
    }
    guard parsed.source == [127, 0, 0, 1], parsed.sourcePort == udpPort,
          parsed.destination == [10, 0, 0, 2], parsed.destinationPort == 40404,
          parsed.payload == data else {
        fail("UDPFlow 回程包地址/载荷不对")
    }
    flow.close()
    print("PASS XUDP 经 UDPFlow（引擎 UDP 关联路径）回程 IPv4/UDP 包正确")
}

// MARK: - plain（非 mux 回归）

private func runPlain(port: String, uuid: String, host: String, targetPort: UInt16,
                      network rawNetwork: String, bytes: Int, parameter: String?) {
    var extra: [String: String] = [:]
    var network = rawNetwork
    if network.hasSuffix("-tls") {
        network = String(network.dropLast(4))
        extra["tls"] = "true"
        extra["skip-cert-verify"] = "true"
        extra["sni"] = "www.bing.com"
    }
    if network != "tcp" { extra["network"] = network }
    if let parameter, !parameter.isEmpty {
        if network == "ws" {
            extra["ws-path"] = parameter
        } else if network == "grpc" {
            extra["grpc-service-name"] = parameter
        } else if network == "h2" {
            extra["h2-path"] = parameter
        } else if network == "httpupgrade" {
            // VLESS 的 httpupgrade 走独立字段（mihomo: httpupgrade-opts）；
            // ws-opts 只承载 headers，不承载 path。
            extra["httpupgrade-path"] = parameter
        }
    }
    // REALITY 节点在配置里总是 tls: true 与 reality-opts 一起出现
    if let key = ProcessInfo.processInfo.environment["VLESS_SELFTEST_REALITY_PUBKEY"],
       !key.isEmpty {
        extra["tls"] = "true"
    }
    let dialer = makeDialer(port: port, uuid: uuid, extra: extra)
    let queue = DispatchQueue(label: "vless.plain.selftest")
    let stream = connect(dialer, host: host, port: targetPort, queue: queue)
    defer { stream.cancel() }
    let data = payload(size: bytes, seed: 0x11)
    guard let reply = echo(stream, data, label: "plain \(network)", queue: queue) else {
        fail("plain \(network) 回显失败")
    }
    guard reply == data else { fail("plain \(network) 回显不一致") }
    guard dialer.muxStats == nil else { fail("非 mux 节点不应创建 mux 会话池") }
    print("PASS 非 mux VLESS \(network) \(bytes)B 回显一致")
}

// MARK: - reject（负向）

/// connect 必须以指定错误失败。用于「vision + ws/grpc」「ALPN 与 network 不符」
/// 这类不该静默连上的组合。
private func runReject(port: String, uuid: String, host: String, targetPort: UInt16,
                       network: String, parameter: String, flow: String,
                       alpn: String, expected: String) {
    var extra: [String: String] = [:]
    if network != "tcp" { extra["network"] = network }
    if !parameter.isEmpty {
        if network == "ws" {
            extra["ws-path"] = parameter
        } else if network == "grpc" {
            extra["grpc-service-name"] = parameter
        }
    }
    if !flow.isEmpty { extra["flow"] = flow }
    if !alpn.isEmpty { extra["alpn"] = alpn }
    let dialer = makeDialer(port: port, uuid: uuid, extra: extra)
    let queue = DispatchQueue(label: "vless.reject.selftest")
    let sem = DispatchSemaphore(value: 0)
    let streamBox = Box<ProxyStream>()
    let errorBox = Box<Error>()
    dialer.connect(host: host, port: targetPort, queue: queue) { result in
        switch result {
        case .success(let stream): streamBox.value = stream
        case .failure(let error): errorBox.value = error
        }
        sem.signal()
    }
    guard sem.wait(timeout: .now() + 20) == .success else {
        fail("reject \(network): connect 超时")
    }
    if let stream = streamBox.value {
        stream.cancel()
        fail("reject \(network)：期望失败但连上了")
    }
    guard let error = errorBox.value else { fail("reject \(network)：既没流也没错误") }
    guard error.localizedDescription.contains(expected) else {
        fail("reject \(network)：错误信息不含「\(expected)」：\(error.localizedDescription)")
    }
    print("PASS 拒绝 \(network)\(parameter.isEmpty ? "" : " \(parameter)")：\(error.localizedDescription)")
}

// MARK: - supports

/// 节点是否会被原生实现接管（false 就回退 Go）。REALITY 由环境变量决定。
private func runSupports(network: String, flow: String, expected: Bool) {
    let uuid = "b831381d-6324-4d53-ad4f-8cda48b30811"
    var extra = ["network": network]
    if !flow.isEmpty { extra["flow"] = flow }
    let (config, maps) = makeConfig(port: "1", uuid: uuid, extra: extra)
    let actual = VLESSDialer.supports(config: config, maps: maps)
    guard actual == expected else {
        fail("supports(network=\(network) flow=\(flow.isEmpty ? "-" : flow))"
             + "=\(actual)，期望 \(expected)")
    }
    print("PASS supports(network=\(network) flow=\(flow.isEmpty ? "-" : flow)) = \(actual)")
}

// MARK: - xhttp（自定义 config/maps）

/// 单条 xhttp 会话回显：用于 headers + 三种 mode 的功能/大 payload 验证。
private func runXHTTP(port: String, uuid: String, host: String,
                      targetPort: UInt16, bytes: Int, json: String) {
    let dialer = makeDialerJSON(port: port, uuid: uuid, json: json)
    let queue = DispatchQueue(label: "vless.xhttp.selftest")
    guard echoOnce(dialer, host: host, port: targetPort, bytes: bytes,
                   label: "xhttp \(bytes)B", queue: queue) else {
        fail("xhttp \(bytes)B 回显失败")
    }
    print("PASS xhttp \(bytes)B 回显一致")
}

/// 并发 xhttp 会话：每会话各自 echo，最终报告客户端 xhttp 统计。
private func runXHTTPMulti(port: String, uuid: String, host: String,
                           targetPort: UInt16, bytes: Int, concurrency: Int,
                           json: String) {
    let dialer = makeDialerJSON(port: port, uuid: uuid, json: json)
    let queue = DispatchQueue(label: "vless.xhttp.multi.callback")
    let workQueue = DispatchQueue(label: "vless.xhttp.multi.work",
                                  attributes: .concurrent)
    let failures = Box<[String]>()
    let lock = NSLock()
    let group = DispatchGroup()
    for index in 0..<concurrency {
        group.enter()
        workQueue.async {
            defer { group.leave() }
            let ok = echoOnce(dialer, host: host, port: targetPort, bytes: bytes,
                              label: "并发会话 \(index)", queue: queue)
            if !ok {
                lock.lock(); failures.value = (failures.value ?? []) + ["\(index)"]
                lock.unlock()
            }
        }
    }
    guard group.wait(timeout: .now() + 120) == .success else { fail("xhttp 并发会话超时") }
    if let failures = failures.value, !failures.isEmpty {
        fail("xhttp 并发会话失败：\(failures.joined(separator: ","))")
    }
    let stats = dialer.xhttpStats
    print("PASS xhttp \(concurrency) 条并发会话 × \(bytes)B 回显一致"
          + "（xhttp 统计：\(stats.map { "conns=\($0.connectionsCreated) reqs=\($0.requestsIssued) closed=\($0.connectionsClosed)" } ?? "nil")）")
}

/// 顺序 xhttp 会话：用于 cMaxReuseTimes / hMaxRequestTimes 等「一个连接最多
/// 复用多少次」的计数断言。每会话 echo 后关闭，再开下一会话。
private func runXHTTPSeq(port: String, uuid: String, host: String,
                         targetPort: UInt16, bytes: Int, count: Int,
                         json: String, delayMs: Int) {
    let dialer = makeDialerJSON(port: port, uuid: uuid, json: json)
    let queue = DispatchQueue(label: "vless.xhttp.seq")
    for index in 0..<count {
        guard echoOnce(dialer, host: host, port: targetPort, bytes: bytes,
                       label: "顺序会话 \(index)", queue: queue) else {
            fail("xhttp 顺序会话 \(index) 失败")
        }
        if delayMs > 0 {
            Thread.sleep(forTimeInterval: Double(delayMs) / 1000)
        } else {
            Thread.sleep(forTimeInterval: 0.05)
        }
    }
    let stats = dialer.xhttpStats
    print("PASS xhttp 顺序 \(count) 条会话 × \(bytes)B 回显一致"
          + "（xhttp 统计：\(stats.map { "conns=\($0.connectionsCreated) reqs=\($0.requestsIssued) closed=\($0.connectionsClosed)" } ?? "nil")）")
}

/// 任意 config/maps（JSON）下的单流 echo：ws/grpc/tcp 等回归用。
private func runCustom(port: String, uuid: String, host: String,
                       targetPort: UInt16, bytes: Int, json: String) {
    let dialer = makeDialerJSON(port: port, uuid: uuid, json: json)
    let queue = DispatchQueue(label: "vless.custom.selftest")
    guard echoOnce(dialer, host: host, port: targetPort, bytes: bytes,
                   label: "custom \(bytes)B", queue: queue) else {
        fail("custom \(bytes)B 回显失败")
    }
    print("PASS custom \(bytes)B 回显一致（flow=\(dialer.testFlowForReport)）")
}

/// UDP 传输回显（vision + XUDP / 普通 xudp）。json 覆盖 flow/xudp 等配置。
private func runUDPEcho(port: String, uuid: String, host: String,
                        udpPort: UInt16, json: String) {
    let dialer = makeDialerJSON(port: port, uuid: uuid, json: json)
    let queue = DispatchQueue(label: "vless.udp.selftest")
    guard let transport = dialer.udpTransport(host: host, port: udpPort, queue: queue) else {
        fail("udpTransport 返回 nil")
    }
    defer { transport.close() }
    for size in [32, 1200, 8192] {
        let data = payload(size: size, seed: UInt8(size & 0xff))
        if let error = transport.send(data, host: host, port: udpPort) {
            fail("UDP \(size)B 发送失败：\(error.localizedDescription)")
        }
        guard let reply = receiveUDP(transport, label: "UDP \(size)B") else {
            fail("UDP \(size)B 没有收到回显")
        }
        guard reply == data else { fail("UDP \(size)B 回显不一致（\(reply.count)B）") }
    }
    print("PASS UDP 32/1200/8192B 回显一致（flow=\(dialer.testFlowForReport)）")

    // 引擎路径：UDPFlow 按 5-tuple 收包，回程要能拼出正确的 IPv4/UDP 包。
    guard let flowTransport = dialer.udpTransport(host: host, port: udpPort,
                                                  queue: queue) else {
        fail("UDPFlow 用的 udpTransport 返回 nil")
    }
    let outbound = Box<Data>()
    let semaphore = DispatchSemaphore(value: 0)
    guard let flow = UDPFlow(
        key: "vision-udp-selftest", transport: flowTransport,
        targetHost: host, targetPort: udpPort,
        targetIP: [127, 0, 0, 1], clientIP: [10, 0, 0, 2], clientPort: 40404,
        outbound: { packet in
            outbound.value = packet
            semaphore.signal()
        }
    ) else {
        fail("UDPFlow 构造失败")
    }
    flow.start()
    let probe = payload(size: 64, seed: 0x77)
    if let error = flow.send(probe) {
        fail("UDPFlow send：\(error.localizedDescription)")
    }
    guard semaphore.wait(timeout: .now() + 15) == .success,
          let packet = outbound.value,
          let parsed = UDPPacket.parse(packet) else {
        fail("UDPFlow 没有收到可解析的回程 IP 包")
    }
    guard parsed.source == [127, 0, 0, 1], parsed.sourcePort == udpPort,
          parsed.destination == [10, 0, 0, 2], parsed.destinationPort == 40404,
          parsed.payload == probe else {
        fail("UDPFlow 回程包地址/载荷不对")
    }
    flow.close()
    print("PASS UDP 经 UDPFlow（引擎 UDP 关联路径）回程 IPv4/UDP 包正确")
}

/// UDP 传输必须明确返回 nil（拒绝），json 覆盖配置。
private func runUDPReject(port: String, uuid: String, host: String,
                          udpPort: UInt16, json: String, expected: String) {
    let dialer = makeDialerJSON(port: port, uuid: uuid, json: json)
    let queue = DispatchQueue(label: "vless.udp.reject")
    guard let transport = dialer.udpTransport(host: host, port: udpPort, queue: queue) else {
        print("PASS UDP 组合被拒绝：\(expected)")
        return
    }
    transport.close()
    fail("UDP 组合应被拒绝（\(expected)）但 udpTransport 返回了 transport")
}

/// JSON 配置的 supports() 判定（xhttp headers / xmux / flow 组合校验用）。
private func runSupportsJSON(port: String, uuid: String, json: String,
                             expected: String) {
    var (config, maps) = makeConfig(port: port, uuid: uuid, extra: [:])
    if let data = json.data(using: .utf8),
       let object = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] {
        if let overrides = object["config"] as? [String: String] {
            config.merge(overrides) { _, new in new }
        }
        if let mapOverrides = object["maps"] as? [String: [String: String]] {
            maps.merge(mapOverrides) { _, new in new }
        }
    }
    let actual = VLESSDialer.supports(config: config, maps: maps)
    let wanted = expected == "yes"
    guard actual == wanted else {
        fail("supports() 实际 \(actual)，期望 \(wanted)（json=\(json)）")
    }
    print("PASS supports()=\(actual)（\(expected)）")
}

// MARK: - 入口


private let args = CommandLine.arguments
guard args.count >= 2 else {
    fail("用法：vless-mux-selftest stream|xudp|plain ...")
}

switch args[1] {
case "stream":
    guard args.count == 9 || args.count == 10,
          let targetPort = UInt16(args[5]),
          let concurrency = Int(args[6]),
          let streams = Int(args[7]),
          let expectCreated = Int(args[8]) else {
        fail("stream 参数不足")
    }
    runStream(port: args[2], uuid: args[3], targetHost: args[4],
              targetPort: targetPort, concurrency: concurrency,
              streams: streams, expectCreated: expectCreated,
              tls: args.count == 10 && args[9] == "tls")
case "xudp":
    guard args.count >= 7,
          let tcpPort = UInt16(args[5]),
          let udpPort = UInt16(args[6]) else {
        fail("xudp 参数不足")
    }
    runXUDP(port: args[2], uuid: args[3], host: args[4],
            tcpPort: tcpPort, udpPort: udpPort,
            dedicated: args.count >= 8 && args[7] == "dedicated")
case "plain":
    guard args.count >= 8,
          let targetPort = UInt16(args[5]),
          let bytes = Int(args[7]) else {
        fail("plain 参数不足")
    }
    runPlain(port: args[2], uuid: args[3], host: args[4], targetPort: targetPort,
             network: args[6], bytes: bytes,
             parameter: args.count >= 9 ? args[8] : nil)
case "supports":
    guard args.count == 5 else { fail("supports 参数不足") }
    runSupports(network: args[2], flow: args[3] == "-" ? "" : args[3],
                expected: args[4] == "yes")
case "reject":
    guard args.count == 11,
          let targetPort = UInt16(args[5]) else {
        fail("reject 参数不足")
    }
    func dash(_ value: String) -> String { value == "-" ? "" : value }
    runReject(port: args[2], uuid: args[3], host: args[4], targetPort: targetPort,
              network: args[6], parameter: dash(args[7]), flow: dash(args[8]),
              alpn: dash(args[9]), expected: args[10])
case "xhttp":
    guard args.count >= 8, let targetPort = UInt16(args[5]),
          let bytes = Int(args[7]) else { fail("xhttp 参数不足") }
    runXHTTP(port: args[2], uuid: args[3], host: args[4],
             targetPort: targetPort, bytes: bytes,
             json: args.count >= 9 ? args[8] : "{}")
case "xhttp-multi":
    guard args.count >= 9, let targetPort = UInt16(args[5]),
          let bytes = Int(args[7]), let concurrency = Int(args[8]) else {
        fail("xhttp-multi 参数不足")
    }
    runXHTTPMulti(port: args[2], uuid: args[3], host: args[4],
                  targetPort: targetPort, bytes: bytes, concurrency: concurrency,
                  json: args.count >= 10 ? args[9] : "{}")
case "xhttp-seq":
    guard args.count >= 9, let targetPort = UInt16(args[5]),
          let bytes = Int(args[7]), let count = Int(args[8]) else {
        fail("xhttp-seq 参数不足")
    }
    runXHTTPSeq(port: args[2], uuid: args[3], host: args[4],
                targetPort: targetPort, bytes: bytes, count: count,
                json: args.count >= 10 ? args[9] : "{}",
                delayMs: args.count >= 11 ? (Int(args[10]) ?? 0) : 0)
case "supports-json":
    guard args.count >= 6 else { fail("supports-json 参数不足") }
    runSupportsJSON(port: args[2], uuid: args[3], json: args[4], expected: args[5])
case "custom":
    guard args.count >= 8, let targetPort = UInt16(args[5]),
          let bytes = Int(args[6]) else { fail("custom 参数不足") }
    runCustom(port: args[2], uuid: args[3], host: args[4],
              targetPort: targetPort, bytes: bytes, json: args[7])
case "udp":
    guard args.count >= 6, let udpPort = UInt16(args[5]) else { fail("udp 参数不足") }
    runUDPEcho(port: args[2], uuid: args[3], host: args[4], udpPort: udpPort,
               json: args.count >= 7 ? args[6] : "{}")
case "udp-reject":
    guard args.count >= 7, let udpPort = UInt16(args[5]) else {
        fail("udp-reject 参数不足")
    }
    runUDPReject(port: args[2], uuid: args[3], host: args[4], udpPort: udpPort,
                 json: args[6], expected: args.count >= 8 ? args[7] : "unsupported")
default:
    fail("未知模式 \(args[1])")
}
exit(0)
