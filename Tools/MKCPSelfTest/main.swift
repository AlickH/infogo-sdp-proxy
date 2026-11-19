// mKCP 传输自检（VMess / VLESS 的 network=kcp）。
//
// 用法：
//   mkcp-selftest unit
//   mkcp-selftest variants
//   mkcp-selftest probe <vmess|vless> <server> <port> <uuid> \
//        <targetHost> <targetPort> <totalBytes> [key=value ...]
//   mkcp-selftest expect-fail <vmess|vless> <server> <port> <uuid> \
//        <targetHost> <targetPort> [key=value ...]
//   mkcp-selftest udp-vmess <server> <port> <uuid> \
//        <targetHost> <targetPort> <size> [key=value ...]
//   mkcp-selftest stability <vmess|vless> <server> <port> <uuid> \
//        <targetHost> <targetPort> <smallRounds> <smallSize> <bigSize> \
//        [key=value ...]
//   mkcp-selftest supports <vmess|vless> [key=value ...]
//
// key=value 选项：
//   mtu=1200 tti=50 congestion=true uplink-capacity=5 downlink-capacity=20
//   write-buffer=2097152 read-buffer=2097152 seed=xxx header=srtp|none
//   network=kcp|mkcp   （默认 kcp）
//   flat=1             （把 mKCP 参数作为 mkcp-* 平铺字段传，验证 UI 直配路径）
//   tls=true sni=xxx skip=1
//   mux=true           （VLESS mux over mKCP）
// 其余 key 原样放进节点配置（如 flow=...）。
//
// 输出：每项一行 PASS/FAIL，进程退出码 0 = 全 PASS。

import Foundation

/// 自检只用到随机字节，避免把 Shadowsocks 运行时整个拖进来。
enum SSRandom {
    static func bytes(_ count: Int) -> Data {
        Data((0..<max(0, count)).map { _ in UInt8.random(in: 0...255) })
    }
}

/// 生产代码依赖的最小桩（Dialer.swift 会带入整个注册表）。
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
    func udpTransport(host: String, port: UInt16,
                      queue: DispatchQueue) -> UDPFlowTransport?
}

extension ProxyDialer {
    static func supports(config: [String: String],
                         maps: [String: [String: String]] = [:]) -> Bool { true }
    func udpTransport(host: String, port: UInt16,
                      queue: DispatchQueue) -> UDPFlowTransport? { nil }
}

// MARK: - 参数

/// 一次探针的配置：节点字段 + 嵌套 maps + 展示标签。
struct ProbeSpec {
    let proto: String
    var server = ""
    var port = ""
    var uuid = "b831381d-6324-4d53-ad4f-8cda48b30811"
    var extraConfig: [String: String] = [:]
    var maps: [String: [String: String]] = [:]
    var label = ""
    var targetHost = "127.0.0.1"
    var targetPort: UInt16 = 0
}

/// 解析 key=value 参数；mKCP 参数默认放进 `mkcp-opts` 嵌套 map（mihomo
/// 订阅的标准形态），`flat=1` 时改放 `mkcp-*` 平铺字段。
func makeProbeSpec(proto: String, server: String, port: String,
                   uuid: String, options: [String]) -> ProbeSpec {
    var spec = ProbeSpec(proto: proto, server: server, port: port, uuid: uuid)
    var kcpOptions: [String: String] = [:]
    var flat = false
    var probeOptions: [String] = []
    for pair in options {
        let parts = pair.split(separator: "=", maxSplits: 1,
                               omittingEmptySubsequences: false)
        guard parts.count == 2 else { continue }
        let key = String(parts[0])
        let value = String(parts[1])
        switch key {
        case "flat":
            flat = value == "1" || value == "true"
        case "network":
            spec.extraConfig["network"] = value
            probeOptions.append(pair)
        case "tls", "sni", "skip", "servername", "alpn":
            probeOptions.append(pair)
        case "mux":
            spec.extraConfig["mux"] = value
        case "flow":
            spec.extraConfig["flow"] = value
        case "mtu", "tti", "congestion", "uplink-capacity",
             "downlink-capacity", "write-buffer", "read-buffer", "seed", "header":
            kcpOptions[key] = value
        default:
            spec.extraConfig[key] = value
        }
    }
    if !kcpOptions.isEmpty {
        if flat {
            for (key, value) in kcpOptions {
                spec.extraConfig["mkcp-\(key)"] = value
            }
        } else {
            spec.maps["mkcp-opts"] = kcpOptions
        }
    }
    // TLS 相关：tls=true 时补 sni/skip。
    for pair in probeOptions {
        let parts = pair.split(separator: "=", maxSplits: 1,
                               omittingEmptySubsequences: false)
        guard parts.count == 2 else { continue }
        let key = String(parts[0])
        let value = String(parts[1])
        switch key {
        case "tls": spec.extraConfig["tls"] = value
        case "sni": spec.extraConfig["sni"] = value
        case "servername": spec.extraConfig["servername"] = value
        case "alpn": spec.extraConfig["alpn"] = value
        case "skip": spec.extraConfig["skip-cert-verify"] = value
        default: break
        }
    }
    var labelParts: [String] = []
    if let network = spec.extraConfig["network"] { labelParts.append("network=\(network)") }
    for key in ["mtu", "tti", "congestion", "seed", "header", "tls"] {
        if let value = kcpOptions[key] ?? spec.extraConfig[key], !value.isEmpty {
            labelParts.append("\(key)=\(value)")
        }
    }
    if spec.extraConfig["mux"] != nil { labelParts.append("mux") }
    spec.label = labelParts.joined(separator: " ")
    return spec
}

func makeDialer(spec: ProbeSpec) -> ProxyDialer? {
    var config = spec.extraConfig
    config["server"] = spec.server
    config["port"] = spec.port
    config["uuid"] = spec.uuid
    if config["network"] == nil { config["network"] = "kcp" }
    switch spec.proto {
    case "vmess":
        config["alterId"] = "0"
        config["cipher"] = "auto"
        guard VMessDialer.supports(config: config, maps: spec.maps) else { return nil }
        return VMessDialer(name: "mkcp-selftest-vmess", config: config,
                           maps: spec.maps)
    case "vless":
        guard VLESSDialer.supports(config: config, maps: spec.maps) else { return nil }
        return VLESSDialer(name: "mkcp-selftest-vless", config: config,
                           maps: spec.maps)
    default:
        return nil
    }
}

/// 探针内部错误（把可读文本从 connect() 带出来）。
struct ProbeError: Error, LocalizedError {
    let message: String
    init(_ message: String) { self.message = message }
    var errorDescription: String? { message }
}

// MARK: - 回显探针

/// 发 `payload` 并逐字节校验服务端回显。整个流程在一次连接上完成。
final class EchoProbe: @unchecked Sendable {
    private let stream: ProxyStream
    private let payload: Data
    private let done = DispatchSemaphore(value: 0)
    private let lock = NSLock()
    private var received = Data()
    private var sent = 0
    private var failure: String?
    private var verified = false
    private var startedAt = DispatchTime.now()

    init(stream: ProxyStream, payload: Data) {
        self.stream = stream
        self.payload = payload
    }

    func start() {
        startedAt = DispatchTime.now()
        readNext()
        sendNext()
    }

    /// 返回 (耗时, nil) 或 (0, 失败原因)。
    func wait(timeout: TimeInterval = 90) -> (TimeInterval, String?) {
        if done.wait(timeout: .now() + timeout) != .success {
            lock.lock()
            let failure = self.failure
            lock.unlock()
            stream.cancel()
            return (0, failure ?? "超时 \(Int(timeout)) 秒")
        }
        lock.lock()
        defer { lock.unlock() }
        return (elapsed(), failure)
    }

    private func elapsed() -> TimeInterval {
        let nanos = DispatchTime.now().uptimeNanoseconds - startedAt.uptimeNanoseconds
        return Double(nanos) / 1_000_000_000
    }

    private func fail(_ message: String) {
        lock.lock()
        if failure == nil { failure = message }
        lock.unlock()
        stream.cancel()
        done.signal()
    }

    private func readNext() {
        stream.receive(maximumLength: 65536) { [weak self] data, eof, error in
            guard let self else { return }
            if let error {
                self.fail("receive: \(error.localizedDescription)")
                return
            }
            self.lock.lock()
            if let data { self.received.append(data) }
            let count = self.received.count
            let complete = count == self.payload.count && !self.verified
            self.lock.unlock()
            if complete {
                self.verify()
                return
            }
            if count > self.payload.count {
                self.fail("回显超过 \(self.payload.count)B（收到 \(count)B）")
                return
            }
            if eof {
                self.fail("提前 EOF，只收到 \(count)B / \(self.payload.count)B")
                return
            }
            self.readNext()
        }
    }

    private func verify() {
        lock.lock()
        self.verified = true
        let bytes = [UInt8](self.received)
        let payload = self.payload
        let elapsed = self.elapsed()
        lock.unlock()
        guard bytes.count == payload.count else {
            fail("长度不一致 \(bytes.count) != \(payload.count)")
            return
        }
        for index in 0..<bytes.count where bytes[index] != payload[payload.startIndex + index] {
            fail("第 \(index) 字节不一致")
            return
        }
        stream.cancel()
        lock.lock()
        self.elapsedSeconds = elapsed
        lock.unlock()
        done.signal()
    }

    private var elapsedSeconds: TimeInterval = 0
    var duration: TimeInterval {
        lock.lock(); defer { lock.unlock() }
        return elapsedSeconds
    }

    private func sendNext() {
        guard sent < payload.count else { return }
        let count = min(32768, payload.count - sent)
        let start = payload.startIndex + sent
        let chunk = payload[start..<(start + count)]
        sent += count
        stream.send(Data(chunk)) { [weak self] error in
            guard let self else { return }
            if let error {
                self.fail("send: \(error.localizedDescription)")
                return
            }
            self.sendNext()
        }
    }
}

func pattern(_ count: Int) -> Data {
    var bytes = [UInt8](repeating: 0, count: count)
    for index in 0..<count { bytes[index] = UInt8((index * 7 + 11) % 251) }
    return Data(bytes)
}

func connect(spec: ProbeSpec, queue: DispatchQueue) -> Result<ProxyStream, ProbeError> {
    guard let dialer = makeDialer(spec: spec) else {
        return .failure(ProbeError("dialer 拒绝该配置（supports=false）"))
    }
    retainedDialer = dialer
    let semaphore = DispatchSemaphore(value: 0)
    let box = ResultBox()
    dialer.connect(host: spec.targetHost, port: spec.targetPort, queue: queue) { result in
        box.result = result
        semaphore.signal()
    }
    if semaphore.wait(timeout: .now() + 30) != .success {
        return .failure(ProbeError("connect 超时 30 秒"))
    }
    switch box.result {
    case .success(let stream): return .success(stream)
    case .failure(let error): return .failure(ProbeError(error.localizedDescription))
    case nil: return .failure(ProbeError("connect 没有回调"))
    }
}

final class ResultBox: @unchecked Sendable {
    var result: Result<ProxyStream, Error>?
}

/// 保活：VLESSMuxStream 只弱引用 mux session，session 由 VLESSMuxPool 持有，
/// pool 又由 dialer 持有。自检必须让 dialer 活到探针结束，否则 mux 流会在
/// 拿到后立刻变成「会话已释放」。
nonisolated(unsafe) var retainedDialer: ProxyDialer?

// MARK: - 模式

func runProbe(spec: ProbeSpec, total: Int, expectFailure: Bool) -> Int32 {
    let queue = DispatchQueue(label: "mkcp.selftest")
    switch connect(spec: spec, queue: queue) {
    case .failure(let message):
        if expectFailure {
            print("PASS expect-fail（建连失败）：\(message)")
            return 0
        }
        print("FAIL connect：\(message)")
        return 2
    case .success(let stream):
        if expectFailure {
            // mKCP 没有连接握手：connect 成功只代表 UDP socket ready，真正
            // 的「对端是否可用」要在发出数据后判断。这里要求探针在限时内
            // 失败，且耗时明显小于 30 秒空闲关闭，证明失败是快速明确的。
            let startedAt = DispatchTime.now()
            let probe = EchoProbe(stream: stream, payload: pattern(1200))
            probe.start()
            let (_, failure) = probe.wait(timeout: 20)
            let elapsed = Double(DispatchTime.now().uptimeNanoseconds
                                 - startedAt.uptimeNanoseconds) / 1_000_000_000
            guard let failure else {
                print("FAIL expect-fail：对端本应无法完成回显，实际却成功")
                return 2
            }
            guard elapsed < 15 else {
                print("FAIL expect-fail：失败但耗时 \(String(format: "%.1f", elapsed)) 秒（挂死）")
                return 2
            }
            print("PASS expect-fail（\(String(format: "%.1f", elapsed))s）：\(failure)")
            return 0
        }
        let probe = EchoProbe(stream: stream, payload: pattern(total))
        probe.start()
        let (elapsed, failure) = probe.wait()
        if let failure {
            print("FAIL \(spec.proto) \(total)B（\(spec.label)）：\(failure)")
            return 2
        }
        let seconds = max(probe.duration, 0.001)
        let mib = Double(total) / 1024 / 1024
        let milliseconds = String(format: "%.0f", elapsed * 1000)
        let rate = String(format: "%.2f", mib / seconds)
        print("PASS \(spec.proto) echo \(total)B（\(spec.label)）"
            + "\(milliseconds)ms \(rate)MiB/s")
        return 0
    }
}

func runStability(spec: ProbeSpec, rounds: Int, smallSize: Int,
                  bigSize: Int) -> Int32 {
    let queue = DispatchQueue(label: "mkcp.stability")
    switch connect(spec: spec, queue: queue) {
    case .failure(let message):
        print("FAIL stability connect：\(message)")
        return 2
    case .success(let stream):
        // 一条长连接上：N 个小包 + 1 个大包，全部回显逐字节校验。
        var payload = Data()
        for _ in 0..<rounds { payload.append(pattern(smallSize)) }
        var big = pattern(bigSize)
        // 大包内容与小包区分，避免顺序错位被误判为一致。
        for index in 0..<big.count {
            big[big.startIndex + index] = UInt8((index * 31 + 7) % 253)
        }
        payload.append(big)
        let probe = EchoProbe(stream: stream, payload: payload)
        probe.start()
        let (elapsed, failure) = probe.wait(timeout: 180)
        if let failure {
            print("FAIL stability \(rounds)x\(smallSize)B + \(bigSize)B：\(failure)")
            return 2
        }
        let seconds = max(probe.duration, 0.001)
        let milliseconds = String(format: "%.0f", elapsed * 1000)
        print("PASS stability \(rounds)x\(smallSize)B + \(bigSize)B 同一连接，"
            + "逐字节一致，\(milliseconds)ms")
        _ = seconds
        return 0
    }
}

/// UDP 关联探针的公共部分：建 transport、两条数据报、逐字节校验回包。
func runUDPFlow(_ dialer: ProxyDialer, label: String, spec: ProbeSpec,
                size: Int) -> Int32 {
    let queue = DispatchQueue(label: "mkcp.udp")
    let host = spec.targetHost
    let port = spec.targetPort
    let transportStartedAt = DispatchTime.now()
    guard let transport = dialer.udpTransport(host: host, port: port, queue: queue) else {
        let elapsed = Double(DispatchTime.now().uptimeNanoseconds
                             - transportStartedAt.uptimeNanoseconds) / 1_000_000_000
        print("FAIL udpTransport 返回 nil（耗时 \(String(format: "%.1f", elapsed))s）")
        return 2
    }
    defer { transport.close() }
    let payload = pattern(size)
    for round in 0..<2 {
        if let error = transport.send(payload, host: host, port: port) {
            print("FAIL UDP 第 \(round + 1) 条发送：\(error.localizedDescription)")
            return 2
        }
        let semaphore = DispatchSemaphore(value: 0)
        let box = UDPReplyBox()
        DispatchQueue.global().async {
            box.reply = transport.receive()
            semaphore.signal()
        }
        if semaphore.wait(timeout: .now() + 30) != .success {
            print("FAIL UDP 第 \(round + 1) 条回包超时")
            return 2
        }
        guard let reply = box.reply else {
            print("FAIL UDP 第 \(round + 1) 条没有回包")
            return 2
        }
        guard reply.payload == payload else {
            print("FAIL UDP 第 \(round + 1) 条回包不一致")
            return 2
        }
    }
    print("PASS \(label) \(size)B x2（\(spec.label)）")
    return 0
}

/// VMess 默认 CommandUDP（cmd=0x02）跑在 mKCP 上。
func runUDPProbe(spec: ProbeSpec, size: Int) -> Int32 {
    var config = spec.extraConfig
    config["server"] = spec.server
    config["port"] = spec.port
    config["uuid"] = spec.uuid
    config["alterId"] = "0"
    config["cipher"] = "auto"
    if config["network"] == nil { config["network"] = "kcp" }
    guard VMessDialer.supports(config: config, maps: spec.maps) else {
        print("FAIL VMessDialer.supports=false（UDP over mKCP）")
        return 2
    }
    let dialer = VMessDialer(name: "mkcp-udp-selftest", config: config,
                             maps: spec.maps)
    retainedDialer = dialer
    return runUDPFlow(dialer, label: "VMess UDP over mKCP echo",
                      spec: spec, size: size)
}

/// VLESS 的 UDP 只有 mux.cool XUDP 形态（Xray 语义），跑在 mKCP 的 mux 连接上。
func runVLESSXUDPProbe(spec: ProbeSpec, size: Int) -> Int32 {
    var config = spec.extraConfig
    config["server"] = spec.server
    config["port"] = spec.port
    config["uuid"] = spec.uuid
    if config["network"] == nil { config["network"] = "kcp" }
    config["xudp"] = "true"
    config["mux"] = "true"
    guard VLESSDialer.supports(config: config, maps: spec.maps) else {
        print("FAIL VLESSDialer.supports=false（XUDP over mKCP）")
        return 2
    }
    let dialer = VLESSDialer(name: "mkcp-vless-xudp-selftest", config: config,
                             maps: spec.maps)
    retainedDialer = dialer
    return runUDPFlow(dialer, label: "VLESS XUDP over mKCP echo",
                      spec: spec, size: size)
}

final class UDPReplyBox: @unchecked Sendable {
    var reply: (payload: Data, address: String)?
}

// MARK: - 单元 / 矩阵

func runUnit() -> Int32 {
    var ok = true
    func check(_ name: String, _ condition: Bool) {
        if condition { print("  PASS \(name)") } else {
            print("  FAIL \(name)")
            ok = false
        }
    }

    // 空 seed 混淆：封印/解封、篡改必须失败、空明文。
    for message in [Data(), Data([0x00]), Data("mKCP".utf8), pattern(1200)] {
        let sealed = MKCPSecurity.simpleSeal(message)
        check("simple seal/open \(message.count)B", MKCPSecurity.simpleOpen(sealed) == message)
    }
    let sealed = MKCPSecurity.simpleSeal(Data("hello".utf8))
    var tampered = [UInt8](sealed)
    tampered[0] ^= 0xff
    check("simple 篡改检测", MKCPSecurity.simpleOpen(Data(tampered)) == nil)
    check("simple 过短检测", MKCPSecurity.simpleOpen(Data([0, 1])) == nil)

    // XOR 链特性（Go xorfwd / xorbkd）：第二个字节起被链式混淆。
    let sealedHello = [UInt8](MKCPSecurity.simpleSeal(Data("ABCDEF".utf8)))
    check("simple 包头后已混淆",
          sealedHello.count > 5 && sealedHello[5] != UInt8("B".utf8.first!))

    // seed 混淆（AES-128-GCM）：同 seed 互通、不同 seed 失败、篡改失败。
    let secure = MKCPSecurity(seed: "mihomo-mkcp-interop")
    let plain = pattern(1350)
    if let ciphertext = try? secure.seal(plain) {
        check("gcm 同 seed 解封", (try? secure.open(ciphertext)) == plain)
        check("gcm 输出长度含 nonce+tag",
              ciphertext.count == plain.count + 12 + 16)
        let wrong = MKCPSecurity(seed: "other-seed")
        check("gcm 错误 seed 失败", (try? wrong.open(ciphertext)) == nil)
        var bad = [UInt8](ciphertext)
        bad[bad.count - 1] ^= 0x01
        check("gcm 篡改检测", (try? secure.open(Data(bad))) == nil)
    } else {
        check("gcm 封印", false)
    }

    // 段编解码逐字段一致。
    var data = MKCPDataSegment()
    data.conv = 0x1234
    data.timestamp = 0x01020304
    data.number = 7
    data.sendingNext = 5
    data.payload = Data("payload".utf8)
    let parsed = MKCPSegmentCodec.parse([UInt8](data.serialize()))
    if case .data(let decoded)? = parsed.first {
        check("data 段编解码",
              decoded.conv == 0x1234 && decoded.timestamp == 0x01020304
                && decoded.number == 7 && decoded.sendingNext == 5
                && decoded.payload == data.payload)
    } else {
        check("data 段编解码", false)
    }

    var ack = MKCPAckSegment()
    ack.conv = 0x1234
    ack.receivingWindow = 64
    ack.receivingNext = 9
    ack.timestamp = 11
    ack.numberList = [1, 2, 3, 9]
    let parsedAck = MKCPSegmentCodec.parse([UInt8](ack.serialize()))
    if case .ack(let decoded)? = parsedAck.first {
        check("ack 段编解码",
              decoded.conv == 0x1234 && decoded.receivingWindow == 64
                && decoded.receivingNext == 9 && decoded.timestamp == 11
                && decoded.numberList == [1, 2, 3, 9])
    } else {
        check("ack 段编解码", false)
    }

    var cmd = MKCPCmdSegment()
    cmd.conv = 0x1234
    cmd.command = .terminate
    cmd.receivingNext = 3
    cmd.sendingNext = 4
    cmd.peerRTO = 500
    let parsedCmd = MKCPSegmentCodec.parse([UInt8](cmd.serialize()))
    if case .cmd(let decoded)? = parsedCmd.first {
        check("terminate 段编解码",
              decoded.command == .terminate && decoded.conv == 0x1234
                && decoded.receivingNext == 3 && decoded.sendingNext == 4
                && decoded.peerRTO == 500)
    } else {
        check("terminate 段编解码", false)
    }

    // 参数默认值与拒绝语义。
    let defaults = MKCPOptions.parse(config: [:], maps: [:])
    if case .success(let options) = defaults {
        check("默认 mtu=1350", options.mtu == 1350)
        check("默认 tti=50", options.tti == 50)
        check("默认 uplink=5", options.uplinkCapacity == 5)
        check("默认 downlink=20", options.downlinkCapacity == 20)
        check("默认 congestion=false", options.congestion == false)
        check("默认 writeBuffer=2MiB", options.writeBuffer == 2 * 1024 * 1024)
        check("默认 header=none", options.header == .none)
        check("默认 seed 空", options.seed == "")
        // mtu 1350、header none、空 seed：mss = 1350 - 0 - 6 - 18 = 1326
        check("默认 mss=1326", options.mss == 1326)
        check("sendingInFlight=194", options.sendingInFlightSize == 194)
    } else {
        check("默认参数解析", false)
    }
    check("header=srtp 接受",
          (try? MKCPHeaderMode.parse("srtp").get()) == .srtp)
    check("header=utp 明确拒绝",
          (try? MKCPHeaderMode.parse("utp").get()) == nil)
    check("header=wechat-video 明确拒绝",
          (try? MKCPHeaderMode.parse("wechat-video").get()) == nil)
    check("header 未知值明确拒绝",
          (try? MKCPHeaderMode.parse("bogus").get()) == nil)
    if case .failure = MKCPOptions.parse(
        config: [:], maps: ["mkcp-opts": ["mtu": "0x100"]]) {
        check("mtu 非整数拒绝", true)
    } else {
        check("mtu 非整数拒绝", false)
    }
    if case .failure = MKCPOptions.parse(
        config: [:], maps: ["mkcp-opts": ["tti": "2000"]]) {
        check("tti 超上限拒绝", true)
    } else {
        check("tti 超上限拒绝", false)
    }
    if case .failure = MKCPOptions.parse(
        config: [:], maps: ["mkcp-opts": ["unknown-field": "1"]]) {
        check("未知 mkcp-opts 字段拒绝", true)
    } else {
        check("未知 mkcp-opts 字段拒绝", false)
    }
    if case .success(let options) = MKCPOptions.parse(
        config: ["mkcp-mtu": "1200", "mkcp-congestion": "true"], maps: [:]) {
        check("平铺 mkcp-* 解析", options.mtu == 1200 && options.congestion)
    } else {
        check("平铺 mkcp-* 解析", false)
    }
    let seededOptions: Result<MKCPOptions, MKCPConfigError> = MKCPOptions.parse(
        config: [:], maps: ["mkcp-opts": ["mtu": "1350", "seed": "s",
                                          "header": "srtp"]])
    if case .success(let options) = seededOptions {
        check("srtp+seed 开销", options.packetOverhead == 4 + 28)
        let expectedMSS = 1350 - 4 - 28 - 18
        check("srtp+seed mss", options.mss == expectedMSS)
    } else {
        check("srtp+seed 参数", false)
    }
    return ok ? 0 : 2
}

func supportsVariant(_ proto: String, config: [String: String],
                     maps: [String: [String: String]]) -> Bool {
    if proto == "vmess" { return VMessDialer.supports(config: config, maps: maps) }
    return VLESSDialer.supports(config: config, maps: maps)
}

func runVariants() -> Int32 {
    var ok = true
    func check(_ proto: String, _ name: String, _ config: [String: String],
               maps: [String: [String: String]] = [:], want: Bool) {
        let got = supportsVariant(proto, config: config, maps: maps)
        if got == want {
            print("  PASS \(proto) \(name) supports=\(got)")
        } else {
            print("  FAIL \(proto) \(name) supports=\(got)，期望 \(want)")
            ok = false
        }
    }
    let uuid = "b831381d-6324-4d53-ad4f-8cda48b30811"
    for proto in ["vmess", "vless"] {
        var base: [String: String] = ["server": "127.0.0.1", "port": "1",
                                      "uuid": uuid, "network": "kcp"]
        if proto == "vmess" {
            base["alterId"] = "0"
            base["cipher"] = "auto"
        }
        check(proto, "network=kcp 基础", base, want: true)
        var alias = base; alias["network"] = "mkcp"
        check(proto, "network=mkcp 别名", alias, want: true)
        check(proto, "mkcp-opts 全字段", base,
              maps: ["mkcp-opts": ["mtu": "1200", "tti": "50",
                                   "uplink-capacity": "5",
                                   "downlink-capacity": "20",
                                   "congestion": "true",
                                   "write-buffer": "2097152",
                                   "read-buffer": "2097152",
                                   "seed": "s3cr3t", "header": "srtp"]],
              want: true)
        check(proto, "header=none", base,
              maps: ["mkcp-opts": ["header": "none"]], want: true)
        check(proto, "header=utp 未实现明确拒绝", base,
              maps: ["mkcp-opts": ["header": "utp"]], want: false)
        check(proto, "header=dtls 未实现明确拒绝", base,
              maps: ["mkcp-opts": ["header": "dtls"]], want: false)
        check(proto, "未知 header 拒绝", base,
              maps: ["mkcp-opts": ["header": "bogus"]], want: false)
        check(proto, "tti=0 用默认", base,
              maps: ["mkcp-opts": ["tti": "0"]], want: true)
        check(proto, "tti 超上限拒绝", base,
              maps: ["mkcp-opts": ["tti": "5000"]], want: false)
        check(proto, "mtu 超范围拒绝", base,
              maps: ["mkcp-opts": ["mtu": "4000"]], want: false)
        var notKCP = base; notKCP["network"] = "tcp"
        check(proto, "network=tcp 却写 mkcp-opts 拒绝", notKCP,
              maps: ["mkcp-opts": ["mtu": "1200"]], want: false)
        var tls = base
        tls["tls"] = "true"
        check(proto, "mKCP + tls", tls, want: true)
        check(proto, "mKCP + tls + skip", tls,
              maps: ["mkcp-opts": ["header": "srtp"]], want: true)
        check(proto, "mKCP + REALITY 拒绝", base,
              maps: ["reality-opts": ["public-key": "x", "short-id": "0123"]],
              want: false)
        check(proto, "mKCP + ShadowTLS 拒绝", base,
              maps: ["shadow-tls-opts": ["host": "a.com", "password": "p",
                                         "version": "3"]], want: false)
    }
    var vmessBase: [String: String] = ["server": "127.0.0.1", "port": "1",
                                       "uuid": uuid, "alterId": "0",
                                       "cipher": "auto", "network": "kcp"]
    var uot = vmessBase; uot["packet-addr"] = "true"
    check("vmess", "mKCP + packet-addr 拒绝", uot, want: false)
    var muxVMess = vmessBase; muxVMess["mux"] = "true"
    check("vmess", "mKCP + mux（VMess 无 mux）拒绝", muxVMess, want: false)
    var vlessMux: [String: String] = ["server": "127.0.0.1", "port": "1",
                                      "uuid": uuid, "network": "kcp",
                                      "mux": "true"]
    check("vless", "mKCP + mux（VLESS 支持）", vlessMux, want: true)
    var vlessFlow = vlessMux
    vlessFlow["mux"] = nil
    vlessFlow["flow"] = "xtls-rprx-vision"
    check("vless", "mKCP + vision 拒绝", vlessFlow, want: false)
    var early: [String: String] = ["server": "127.0.0.1", "port": "1",
                                   "uuid": uuid, "network": "kcp",
                                   "max-early-data": "1024"]
    check("vless", "mKCP + early data 拒绝", early, want: false)
    var env: [String: String] = ["server": "127.0.0.1", "port": "1",
                                 "uuid": uuid, "network": "kcp"]
    check("vmess", "mKCP + 未知字段的 mkcp-opts 拒绝", env,
          maps: ["mkcp-opts": ["foo": "bar"]], want: false)
    return ok ? 0 : 2
}

// MARK: - main

let arguments = Array(CommandLine.arguments.dropFirst())
guard let mode = arguments.first else {
    FileHandle.standardError.write(Data("usage: mkcp-selftest <mode> ...\n".utf8))
    exit(1)
}

switch mode {
case "unit":
    exit(runUnit())
case "variants":
    exit(runVariants())
case "supports":
    guard arguments.count >= 2 else { exit(1) }
    let spec = makeProbeSpec(proto: arguments[1], server: "127.0.0.1",
                             port: "1",
                             uuid: "b831381d-6324-4d53-ad4f-8cda48b30811",
                             options: Array(arguments.dropFirst(2)))
    if makeDialer(spec: spec) == nil {
        print("PASS supports=false（\(spec.proto) \(spec.label)）")
        exit(0)
    }
    print("FAIL supports=true（\(spec.proto) \(spec.label)）")
    exit(2)
case "probe", "expect-fail", "stability":
    // <mode> <proto> <server> <port> <uuid> <targetHost> <targetPort> ...
    let minimum = mode == "stability" ? 10 : (mode == "probe" ? 8 : 7)
    guard arguments.count >= minimum else {
        FileHandle.standardError.write(Data(
            ("usage: mkcp-selftest \(mode) <proto> <server> <port> <uuid> "
             + "<targetHost> <targetPort> [sizes] [key=value...]\n").utf8))
        exit(1)
    }
    let optionStart = mode == "stability" ? 10 : 7
    let optionArgs: [String] = arguments.count > optionStart
        ? Array(arguments[optionStart...]) : []
    var spec = makeProbeSpec(proto: arguments[1], server: arguments[2],
                             port: arguments[3], uuid: arguments[4],
                             options: optionArgs)
    spec.targetHost = arguments[5]
    spec.targetPort = UInt16(arguments[6]) ?? 0
    switch mode {
    case "probe":
        exit(runProbe(spec: spec, total: Int(arguments[7]) ?? 0,
                      expectFailure: false))
    case "expect-fail":
        exit(runProbe(spec: spec, total: 1200, expectFailure: true))
    default:
        guard arguments.count >= 10 else {
            FileHandle.standardError.write(Data(
                ("usage: mkcp-selftest stability <proto> <server> <port> <uuid> "
                 + "<targetHost> <targetPort> <rounds> <small> <big> "
                 + "[key=value...]\n").utf8))
            exit(1)
        }
        exit(runStability(spec: spec, rounds: Int(arguments[7]) ?? 0,
                          smallSize: Int(arguments[8]) ?? 0,
                          bigSize: Int(arguments[9]) ?? 0))
    }
case "udp-vless":
    // <mode> <server> <port> <uuid> <targetHost> <targetPort> <size> [opts]
    guard arguments.count >= 7 else {
        FileHandle.standardError.write(Data(
            ("usage: mkcp-selftest udp-vless <server> <port> <uuid> "
             + "<targetHost> <targetPort> <size> [key=value...]\n").utf8))
        exit(1)
    }
    let optionArgs: [String] = arguments.count > 7
        ? Array(arguments[7...]) : []
    var spec = makeProbeSpec(proto: "vless", server: arguments[1],
                             port: arguments[2], uuid: arguments[3],
                             options: optionArgs)
    spec.targetHost = arguments[4]
    spec.targetPort = UInt16(arguments[5]) ?? 0
    exit(runVLESSXUDPProbe(spec: spec, size: Int(arguments[6]) ?? 0))
case "udp-vmess":
    // <mode> <server> <port> <uuid> <targetHost> <targetPort> <size> [opts]
    guard arguments.count >= 7 else {
        FileHandle.standardError.write(Data(
            ("usage: mkcp-selftest udp-vmess <server> <port> <uuid> "
             + "<targetHost> <targetPort> <size> [key=value...]\n").utf8))
        exit(1)
    }
    let optionArgs: [String] = arguments.count > 7
        ? Array(arguments[7...]) : []
    var spec = makeProbeSpec(proto: "vmess", server: arguments[1],
                             port: arguments[2], uuid: arguments[3],
                             options: optionArgs)
    spec.targetHost = arguments[4]
    spec.targetPort = UInt16(arguments[5]) ?? 0
    exit(runUDPProbe(spec: spec, size: Int(arguments[6]) ?? 0))
default:
    FileHandle.standardError.write(Data("unknown mode \(mode)\n".utf8))
    exit(1)
}
