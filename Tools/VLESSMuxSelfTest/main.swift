import Foundation

setvbuf(stdout, nil, _IONBF, 0)

/// VLESS mux.cool 自检（本机 Xray 服务端 + 本机 TCP 回显）。
///
/// 用法：
///   vless-mux-selftest stream <port> <uuid> <targetHost> <targetPort>
///                             <mux-concurrency> <streams> <expectCreated> [tls]
///   vless-mux-selftest plain  <port> <uuid> <targetHost> <targetPort>
///                             <network> <bytes> [wsPath|grpcService]
///
/// REALITY 节点由环境变量描述（与服务端一致）：
///   VLESS_SELFTEST_REALITY_PUBKEY / VLESS_SELFTEST_REALITY_SHORTID / VLESS_SELFTEST_SNI
///
/// stream：并发开 <streams> 条逻辑流，各 64KB 回显，校验串行复用（上游连接数）。
/// plain：非 mux 回归（network = tcp / ws / grpc，后缀 -tls 走系统 TLS），
///        单流 <bytes> 回显。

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

private func makeDialer(port: String, uuid: String, extra: [String: String]) -> VLESSDialer {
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
    return VLESSDialer(name: "vless-mux-selftest", config: config, maps: maps)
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
        }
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

// MARK: - 入口

private let args = CommandLine.arguments
guard args.count >= 2 else {
    fail("用法：vless-mux-selftest stream|plain ...")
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
case "plain":
    guard args.count >= 8,
          let targetPort = UInt16(args[5]),
          let bytes = Int(args[7]) else {
        fail("plain 参数不足")
    }
    runPlain(port: args[2], uuid: args[3], host: args[4], targetPort: targetPort,
             network: args[6], bytes: bytes,
             parameter: args.count >= 9 ? args[8] : nil)
default:
    fail("未知模式 \(args[1])")
}
exit(0)
