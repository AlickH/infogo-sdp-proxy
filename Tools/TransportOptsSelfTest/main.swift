import Foundation

setvbuf(stdout, nil, _IONBF, 0)

/// 传输层选项自检探针。
///
/// 直接链接 `ne/Proxy` 里的真实实现（WebSocket / GRPCTransport / TransportLayer /
/// VLESSDialer / VMessDialer）与 `macapp/Core` 的 ProfileYAML，所以「YAML →
/// Profile.Proxy.maps → 线上字节」整条链路都被覆盖。
///
/// 用法：
///   transport-opts-probe ws <yaml> <name> <host> <port> <sizes 逗号分隔>
///   transport-opts-probe ws-neg <yaml> <name> <host> <port>     连接必须失败
///   transport-opts-probe ws-options <yaml> <name>               打印解析出的 ws 选项
///   transport-opts-probe ws-request <yaml> <name> <earlyBytes>  打印 Upgrade 请求
///   transport-opts-probe supports                               静态判定矩阵
///   transport-opts-probe grpc <yaml> <name> <payloadBytes>      连 h2c 服务端回显
///   transport-opts-probe grpc-ping <yaml> <name> <payloadBytes> 等 PING 后再回显
///   transport-opts-probe grpc-ping-timeout <yaml> <name> <waitSec>
///                                                              服务端不回 ACK，必须失败

private final class Counter: @unchecked Sendable {
    var value = 0
}
private let failures = Counter()

private func out(_ s: String) {
    FileHandle.standardError.write(Data((s + "\n").utf8))
}

private func fail(_ message: String) -> Never {
    out("FAIL \(message)")
    exit(1)
}

private final class Box<T>: @unchecked Sendable {
    var value: T?
}

private func dice(_ size: Int, seed: UInt8) -> Data {
    var data = Data(capacity: size)
    var state = seed
    for _ in 0..<size {
        data.append(state)
        state = state &* 13 &+ 7
    }
    return data
}

private func loadProxy(_ yamlPath: String, _ name: String) -> Profile.Proxy {
    guard let text = try? String(contentsOfFile: yamlPath, encoding: .utf8) else {
        fail("读不到 YAML：\(yamlPath)")
    }
    let profile = ProfileYAML.parse(text)
    guard let proxy = profile.proxies.first(where: { $0.name == name }) else {
        fail("YAML 里没有节点 \(name)（实际：\(profile.proxies.map(\.name))）")
    }
    return proxy
}

private func makeDialer(_ proxy: Profile.Proxy) -> ProxyDialer {
    switch proxy.type.lowercased() {
    case "vless":
        return VLESSDialer(name: proxy.name, config: proxy.fields, maps: proxy.maps)
    case "vmess":
        return VMessDialer(name: proxy.name, config: proxy.fields, maps: proxy.maps)
    default:
        fail("探针只支持 vless/vmess，实际 type=\(proxy.type)")
    }
}

private func connect(_ dialer: ProxyDialer, host: String, port: UInt16,
                     queue: DispatchQueue) -> Result<ProxyStream, Error> {
    let sem = DispatchSemaphore(value: 0)
    let box = Box<Result<ProxyStream, Error>>()
    dialer.connect(host: host, port: port, queue: queue) { result in
        box.value = result
        sem.signal()
    }
    guard sem.wait(timeout: .now() + 20) == .success, let result = box.value else {
        return .failure(DialerError.transport("连接超时"))
    }
    return result
}

// MARK: - ws 端到端

private func runWSCases(yaml: String, name: String, host: String, port: UInt16,
                        sizes: [Int]) {
    let proxy = loadProxy(yaml, name)
    let dialer = makeDialer(proxy)
    let queue = DispatchQueue(label: "ws-probe")
    switch connect(dialer, host: host, port: port, queue: queue) {
    case .failure(let error):
        fail("连接失败：\(error.localizedDescription)")
    case .success(let stream):
        for size in sizes {
            let payload = dice(size, seed: UInt8(truncatingIfNeeded: size))
            stream.send(payload) { error in
                if let error { out("FAIL 发送 \(size)B：\(error)") }
            }
            let sem = DispatchSemaphore(value: 0)
            let box = Box<Result<Data?, Error>>()
            StreamRead.exactly(stream: stream, size) { result in
                box.value = result
                sem.signal()
            }
            guard sem.wait(timeout: .now() + 20) == .success else {
                fail("\(size)B 回显超时")
            }
            switch box.value {
            case .success(.some(let echoed)) where echoed == payload:
                out("PASS \(proxy.type) ws headers \(size)B 回显一致")
            case .success(.some(let echoed)):
                fail("\(size)B 回显不一致（拿到 \(echoed.count)B）")
            case .success(.none):
                fail("\(size)B 连接被对端关闭")
            case .failure(let error):
                fail("\(size)B 读取失败：\(error)")
            case nil:
                fail("\(size)B 没有回调")
            }
        }
        stream.cancel()
    }
}

private func runWSNegative(yaml: String, name: String, host: String, port: UInt16) {
    let proxy = loadProxy(yaml, name)
    let dialer = makeDialer(proxy)
    let queue = DispatchQueue(label: "ws-neg-probe")
    switch connect(dialer, host: host, port: port, queue: queue) {
    case .success:
        fail("缺少必需 header 的连接竟然成功了（校验代理没拦住）")
    case .failure(let error):
        out("PASS 缺少 header 的连接被拒绝：\(error.localizedDescription)")
    }
}

private func runWSOptions(yaml: String, name: String) {
    let proxy = loadProxy(yaml, name)
    let options = WebSocketOptions.make(config: proxy.fields, maps: proxy.maps,
                                        server: proxy.fields["server"] ?? "",
                                        sni: proxy.fields["sni"] ?? "")
    out("PATH=\(options.path)")
    out("HOST=\(options.host)")
    out("EARLY_MAX=\(options.maxEarlyData)")
    out("EARLY_HEADER=\(options.earlyDataHeaderName)")
    for (header, value) in options.headers {
        out("HEADER \(header)=\(value)")
    }
    if let error = options.validationError { out("VALIDATION_ERROR=\(error)") }
}

private func runWSRequest(yaml: String, name: String, earlyBytes: Int) {
    let proxy = loadProxy(yaml, name)
    let options = WebSocketOptions.make(config: proxy.fields, maps: proxy.maps,
                                        server: proxy.fields["server"] ?? "",
                                        sni: proxy.fields["sni"] ?? "")
    let request = WebSocket.makeRequest(options: options, key: "dGVzdC1rZXk=",
                                        earlyData: dice(earlyBytes, seed: 1))
    out(String(data: request, encoding: .utf8) ?? "")
}

// MARK: - supports 矩阵

private func runSupports() {
    func supports(_ type: String, _ config: [String: String],
                  _ maps: [String: [String: String]]) -> Bool {
        switch type {
        case "vless": return VLESSDialer.supports(config: config, maps: maps)
        case "vmess": return VMessDialer.supports(config: config, maps: maps)
        default: return false
        }
    }
    func check(_ label: String, _ ok: Bool, _ detail: @autoclosure () -> String = "") {
        if ok {
            out("PASS \(label)")
        } else {
            failures.value += 1
            let extra = detail()
            out("FAIL \(label)\(extra.isEmpty ? "" : "：\(extra)")")
        }
    }
    let base = ["server": "127.0.0.1", "port": "443",
                "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811"]
    var vmessWS = base
    vmessWS["network"] = "ws"
    let wsHeaders = ["ws-opts": ["path": "/p", "headers.Host": "a.example.com",
                                 "headers.X-Foo": "b"]]
    check("vmess ws-opts.headers 支持", supports("vmess", vmessWS, wsHeaders))
    check("vless ws-opts.headers 支持", supports("vless", vmessWS, wsHeaders))
    var vlessWS = base
    vlessWS["network"] = "ws"
    check("vless ws-opts.headers 支持（显式 uuid）", supports("vless", vlessWS, wsHeaders))
    check("vmess ws 允许改 Host 的 early data header 名",
          supports("vmess", vmessWS,
                   ["ws-opts": ["path": "/p", "max-early-data": "2048",
                                "early-data-header-name": "Sec-WebSocket-Protocol"]]))
    check("vmess ws max-early-data 为负 → 拒绝",
          !supports("vmess", vmessWS, ["ws-opts": ["max-early-data": "-1"]]))
    check("vmess ws header 值含换行 → 拒绝",
          !supports("vmess", vmessWS,
                    ["ws-opts": ["headers.X": "a\r\nb"]]))
    var vmessTCP = base
    vmessTCP["network"] = "tcp"
    check("vmess tcp 带 early data → 拒绝",
          !supports("vmess", vmessTCP, ["ws-opts": ["max-early-data": "2048"]]))
    var vlessTCP = base
    vlessTCP["network"] = "tcp"
    check("vless tcp 带 early data → 拒绝",
          !supports("vless", vlessTCP, ["ws-opts": ["max-early-data": "2048"]]))
    check("vless ws 带 early data → 支持",
          supports("vless", vlessWS, ["ws-opts": ["max-early-data": "2048"]]))
    var vlessHU = base
    vlessHU["network"] = "httpupgrade"
    check("vless httpupgrade 带 early data → 拒绝（该传输未实现）",
          !supports("vless", vlessHU, ["ws-opts": ["max-early-data": "2048"]]))

    var grpc = base
    grpc["network"] = "grpc"
    check("vmess grpc-user-agent 支持",
          supports("vmess", grpc, ["grpc-opts": ["grpc-user-agent": "x/1.0"]]))
    check("vless grpc-opts grpc-user-agent 支持",
          supports("vless", grpc, ["grpc-opts": ["grpc-user-agent": "x/1.0"]]))
    check("vmess grpc ping-interval 支持",
          supports("vmess", grpc, ["grpc-opts": ["ping-interval": "30"]]))
    check("vmess grpc max-connections>0 → 拒绝",
          !supports("vmess", grpc, ["grpc-opts": ["max-connections": "4"]]))
    check("vless grpc min-streams>0 → 拒绝",
          !supports("vless", grpc, ["grpc-opts": ["min-streams": "2"]]))
    check("vless grpc max-streams>0 → 拒绝",
          !supports("vless", grpc, ["grpc-opts": ["max-streams": "8"]]))
    check("vmess grpc max-connections=0（等于没配）→ 支持",
          supports("vmess", grpc, ["grpc-opts": ["max-connections": "0"]]))
    check("vmess grpc ping-interval 非数字 → 拒绝",
          !supports("vmess", grpc, ["grpc-opts": ["ping-interval": "abc"]]))

    var xhttp = base
    xhttp["network"] = "xhttp"
    check("vless xhttp-opts.headers 仍明确拒绝（未实现）",
          !supports("vless", xhttp, ["xhttp-opts": ["headers.Host": "a"]]))
}

// MARK: - gRPC 传输（h2c 服务端）

private func connectGRPC(_ proxy: Profile.Proxy,
                         queue: DispatchQueue) -> ProxyStream {
    let host = proxy.fields["server"] ?? ""
    let port = UInt16(proxy.fields["port"] ?? "") ?? 0
    let sem = DispatchSemaphore(value: 0)
    let connBox = Box<ProbeTCPStream>()
    ProbeTCPStream.connect(host: host, port: port, queue: queue) { result in
        if case .success(let stream) = result { connBox.value = stream }
        sem.signal()
    }
    guard sem.wait(timeout: .now() + 10) == .success, let base = connBox.value else {
        fail("连不上 gRPC 服务端 \(host):\(port)")
    }
    let wrapped = Box<Result<ProxyStream, Error>>()
    TransportLayer.wrap(conn: base, config: proxy.fields, maps: proxy.maps,
                        server: host, sni: "", scheme: "http", queue: queue) { result in
        wrapped.value = result
        sem.signal()
    }
    guard sem.wait(timeout: .now() + 10) == .success, let result = wrapped.value else {
        fail("gRPC 传输层包装超时")
    }
    switch result {
    case .failure(let error):
        fail("gRPC 传输层失败：\(error.localizedDescription)")
    case .success(let stream):
        return stream
    }
}

/// 读一条以 `\n` 结尾的文本消息（META / PING 通知）。
///
/// HTTP2Stream 在 gRPC framing 下已经把每条消息的 5 字节头与 Hunk 前缀剥掉，
/// 对上层是连续字节流；所以测试服务端在文本消息末尾加 `\n` 作为分隔。
private func readTextMessage(_ stream: ProxyStream,
                            timeout: TimeInterval = 20) -> String? {
    let deadline = Date().addingTimeInterval(timeout)
    var buffer = Data()
    while buffer.count < 4096 {
        let sem = DispatchSemaphore(value: 0)
        let box = Box<Result<Data?, Error>>()
        StreamRead.exactly(stream: stream, 1) { result in
            box.value = result
            sem.signal()
        }
        let remaining = deadline.timeIntervalSinceNow
        guard remaining > 0, sem.wait(timeout: .now() + remaining) == .success else {
            return nil
        }
        switch box.value {
        case .success(.some(let byte)):
            if byte.first == 0x0A {
                return String(data: buffer, encoding: .utf8)
            }
            buffer.append(byte)
        default:
            return nil
        }
    }
    return nil
}

private func sendMessage(_ stream: ProxyStream, _ data: Data) -> Error? {
    let sem = DispatchSemaphore(value: 0)
    let box = Box<Error?>()
    stream.send(data) { error in
        box.value = error
        sem.signal()
    }
    _ = sem.wait(timeout: .now() + 10)
    guard let result = box.value else {
        return DialerError.transport("发送没有回调")
    }
    return result
}

private func runGRPC(yaml: String, name: String, payloadSize: Int) {
    let proxy = loadProxy(yaml, name)
    let queue = DispatchQueue(label: "grpc-probe")
    let stream = connectGRPC(proxy, queue: queue)
    guard let meta = readTextMessage(stream) else { fail("没有收到服务端 META 消息") }
    guard let expectedUA = proxy.fields["expected-user-agent"] else {
        fail("YAML 缺 expected-user-agent（探针用来校验服务端看到的 UA）")
    }
    if meta.contains("user-agent=\(expectedUA)") {
        out("PASS gRPC 服务端收到的 User-Agent = \(expectedUA)")
    } else {
        fail("User-Agent 不符：服务端回显 \(meta)，期望 \(expectedUA)")
    }
    let payload = dice(payloadSize, seed: 9)
    if let error = sendMessage(stream, payload) {
        fail("发送失败：\(error)")
    }
    let sem = DispatchSemaphore(value: 0)
    let box = Box<Result<Data?, Error>>()
    StreamRead.exactly(stream: stream, payloadSize) { result in
        box.value = result
        sem.signal()
    }
    guard sem.wait(timeout: .now() + 20) == .success else { fail("回显超时") }
    switch box.value {
    case .success(.some(let echoed)) where echoed == payload:
        out("PASS gRPC h2c \(payloadSize)B 回显一致")
    case .success(.some(let echoed)):
        fail("回显不一致（\(echoed.count)B vs \(payloadSize)B）")
    case .success(.none):
        fail("等回显时连接被关闭")
    case .failure(let error):
        fail("读回显失败：\(error)")
    case nil:
        fail("读回显没有回调")
    }
    stream.cancel()
}

private func runGRPCPing(yaml: String, name: String, payloadSize: Int) {
    let proxy = loadProxy(yaml, name)
    let queue = DispatchQueue(label: "grpc-ping-probe")
    let stream = connectGRPC(proxy, queue: queue)
    guard let meta = readTextMessage(stream) else { fail("没有收到服务端 META 消息") }
    out("PASS gRPC ping 用例已建立连接（\(meta)）")
    guard let ping = readTextMessage(stream, timeout: 25) else {
        fail("25 秒内没有收到服务端关于 PING 的通知")
    }
    guard ping.hasPrefix("PING ") else {
        fail("服务端消息不是 PING 通知：\(ping)")
    }
    out("PASS 空闲时发出了 HTTP/2 PING（服务端看到：\(ping)）")
    let payload = dice(payloadSize, seed: 11)
    if let error = sendMessage(stream, payload) {
        fail("发送失败：\(error)")
    }
    let sem = DispatchSemaphore(value: 0)
    let box = Box<Result<Data?, Error>>()
    StreamRead.exactly(stream: stream, payloadSize) { result in
        box.value = result
        sem.signal()
    }
    guard sem.wait(timeout: .now() + 20) == .success else { fail("回显超时") }
    switch box.value {
    case .success(.some(let echoed)) where echoed == payload:
        out("PASS gRPC ping 之后 \(payloadSize)B 回显一致")
    default:
        fail("ping 之后的回显不一致")
    }
    stream.cancel()
}

private func runGRPCPingTimeout(yaml: String, name: String, waitSeconds: Int) {
    let proxy = loadProxy(yaml, name)
    let queue = DispatchQueue(label: "grpc-ping-timeout-probe")
    let stream = connectGRPC(proxy, queue: queue)
    guard let meta = readTextMessage(stream) else { fail("没有收到服务端 META 消息") }
    out("INFO 已连接（\(meta)），等待 ping 超时")
    let sem = DispatchSemaphore(value: 0)
    let box = Box<Result<Data?, Error>>()
    StreamRead.exactly(stream: stream, 1) { result in
        box.value = result
        sem.signal()
    }
    guard sem.wait(timeout: .now() + Double(waitSeconds)) == .success else {
        fail("\(waitSeconds) 秒内 ping 没有超时失败（连接静默挂着）")
    }
    if case .failure(let error) = box.value {
        let text = error.localizedDescription
        guard text.lowercased().contains("ping") else {
            fail("失败原因不是 ping 超时：\(text)")
        }
        out("PASS 服务端不回 PING ACK 时明确断流：\(text)")
    } else {
        fail("期望 ping 超时失败，实际拿到数据/EOF")
    }
}

// MARK: - 入口

private let arguments = CommandLine.arguments
guard arguments.count >= 2 else {
    fail("用法见文件头")
}
switch arguments[1] {
case "ws" where arguments.count >= 7:
    let sizes = arguments[6].split(separator: ",").compactMap { Int($0) }
    runWSCases(yaml: arguments[2], name: arguments[3], host: arguments[4],
               port: UInt16(arguments[5]) ?? 0, sizes: sizes)
case "ws-neg" where arguments.count >= 6:
    runWSNegative(yaml: arguments[2], name: arguments[3], host: arguments[4],
                  port: UInt16(arguments[5]) ?? 0)
case "ws-options" where arguments.count >= 4:
    runWSOptions(yaml: arguments[2], name: arguments[3])
case "ws-request" where arguments.count >= 5:
    runWSRequest(yaml: arguments[2], name: arguments[3],
                 earlyBytes: Int(arguments[4]) ?? 0)
case "supports":
    runSupports()
case "grpc" where arguments.count >= 5:
    runGRPC(yaml: arguments[2], name: arguments[3],
            payloadSize: Int(arguments[4]) ?? 0)
case "grpc-ping" where arguments.count >= 5:
    runGRPCPing(yaml: arguments[2], name: arguments[3],
                payloadSize: Int(arguments[4]) ?? 0)
case "grpc-ping-timeout" where arguments.count >= 5:
    runGRPCPingTimeout(yaml: arguments[2], name: arguments[3],
                       waitSeconds: Int(arguments[4]) ?? 20)
default:
    fail("未知模式或参数不足：\(arguments)")
}

if failures.value > 0 {
    out("\n\(failures.value) 项失败")
    exit(1)
}
