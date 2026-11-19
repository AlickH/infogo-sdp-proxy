// Mekya 传输自检（VMess 的 `network: mekya`）。
//
// 用法：
//   mekya-selftest unit
//   mekya-selftest variants
//   mekya-selftest probe <server> <port> <uuid> <targetHost> <targetPort> \
//        <totalBytes> [key=value ...]
//   mekya-selftest expect-fail <server> <port> <uuid> <targetHost> <targetPort> \
//        [key=value ...]
//   mekya-selftest stability <server> <port> <uuid> <targetHost> <targetPort> \
//        <smallRounds> <smallSize> <bigSize> [key=value ...]
//   mekya-selftest udp <server> <port> <uuid> <targetHost> <targetPort> \
//        <size> [key=value ...]
//
// key=value 选项：
//   tls=true sni=xxx skip=1 alpn=h2,http/1.1 network=mekya
//   url=https://... h2-pool-size=... max-write-delay=... max-request-size=...
//   polling-interval-initial=... max-write-size=... max-write-duration-ms=...
//   max-simultaneous-write-connection=... packet-writing-buffer=...
//   kcp.mtu=1200 kcp.tti=30 kcp.congestion=true kcp.seed=xxx kcp.header=srtp ...
// 其余 key 原样放进节点配置。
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

struct ProbeSpec {
    let server: String
    let port: String
    let uuid: String
    var targetHost = "127.0.0.1"
    var targetPort: UInt16 = 0
    var extraConfig: [String: String] = [:]
    var mekyaOpts: [String: String] = [:]
    var label = ""
}

let uuidDefault = "b831381d-6324-4d53-ad4f-8cda48b30811"

func makeProbeSpec(server: String, port: String, options: [String]) -> ProbeSpec {
    var spec = ProbeSpec(server: server, port: port, uuid: uuidDefault)
    var mekyaOpts: [String: String] = [:]
    var labelParts: [String] = []
    let mekyaKeys: Set<String> = [
        "url", "h2-pool-size", "max-write-delay", "max-request-size",
        "polling-interval-initial", "max-write-size", "max-write-duration-ms",
        "max-simultaneous-write-connection", "packet-writing-buffer",
    ]
    for pair in options {
        let parts = pair.split(separator: "=", maxSplits: 1,
                               omittingEmptySubsequences: false)
        guard parts.count == 2 else { continue }
        let key = String(parts[0])
        let value = String(parts[1])
        if mekyaKeys.contains(key) {
            mekyaOpts[key] = value
            labelParts.append(pair)
        } else if key.hasPrefix("kcp.") {
            mekyaOpts[key] = value
            labelParts.append(pair)
        } else {
            switch key {
            case "tls": spec.extraConfig["tls"] = value
            case "sni": spec.extraConfig["sni"] = value
            case "servername": spec.extraConfig["servername"] = value
            case "alpn": spec.extraConfig["alpn"] = value
            case "skip": spec.extraConfig["skip-cert-verify"] = value
            case "network": spec.extraConfig["network"] = value
            default: spec.extraConfig[key] = value
            }
            labelParts.append(pair)
        }
    }
    spec.mekyaOpts = mekyaOpts
    spec.label = labelParts.joined(separator: " ")
    return spec
}

func nodeConfig(_ spec: ProbeSpec) -> [String: String] {
    var config = spec.extraConfig
    config["server"] = spec.server
    config["port"] = spec.port
    config["uuid"] = spec.uuid
    config["alterId"] = "0"
    config["cipher"] = "auto"
    config["tls"] = config["tls"] ?? "true"
    if config["network"] == nil { config["network"] = "mekya" }
    return config
}

func nodeMaps(_ spec: ProbeSpec) -> [String: [String: String]] {
    spec.mekyaOpts.isEmpty ? [:] : ["mekya-opts": spec.mekyaOpts]
}

func makeDialer(_ spec: ProbeSpec) -> VMessDialer? {
    let config = nodeConfig(spec)
    let maps = nodeMaps(spec)
    guard VMessDialer.supports(config: config, maps: maps) else { return nil }
    return VMessDialer(name: "mekya-selftest", config: config, maps: maps)
}

struct ProbeError: Error, LocalizedError {
    let message: String
    init(_ message: String) { self.message = message }
    var errorDescription: String? { message }
}

// MARK: - 回显探针

/// 发 `payload` 并逐字节校验回显。整个流程在一次连接上完成。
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
    private var elapsedSeconds: TimeInterval = 0

    init(stream: ProxyStream, payload: Data) {
        self.stream = stream
        self.payload = payload
    }

    func start() {
        startedAt = DispatchTime.now()
        readNext()
        sendNext()
    }

    func wait(timeout: TimeInterval = 120) -> (TimeInterval, String?) {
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

    var duration: TimeInterval {
        lock.lock(); defer { lock.unlock() }
        return elapsedSeconds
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
            self.lock.unlock()
            if count == self.payload.count {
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
        lock.lock()
        self.verified = true
        self.elapsedSeconds = elapsed
        lock.unlock()
        stream.cancel()
        done.signal()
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
    guard let dialer = makeDialer(spec) else {
        return .failure(ProbeError("VMessDialer.supports=false（mekya 参数/组合被拒绝）"))
    }
    retainedDialer = dialer
    let semaphore = DispatchSemaphore(value: 0)
    let box = ResultBox()
    let startedAt = DispatchTime.now()
    dialer.connect(host: spec.targetHost, port: spec.targetPort, queue: queue) { result in
        box.result = result
        semaphore.signal()
    }
    if semaphore.wait(timeout: .now() + 30) != .success {
        return .failure(ProbeError("connect 超时 30 秒"))
    }
    let elapsed = Double(DispatchTime.now().uptimeNanoseconds
                         - startedAt.uptimeNanoseconds) / 1_000_000_000
    switch box.result {
    case .success(let stream):
        return .success(stream)
    case .failure(let error):
        return .failure(ProbeError("建连失败（\(String(format: "%.2f", elapsed))s）："
            + error.localizedDescription))
    case nil:
        return .failure(ProbeError("connect 没有回调"))
    }
}

final class ResultBox: @unchecked Sendable {
    var result: Result<ProxyStream, Error>?
}

/// 保活：VMessDialer 可能被 VMessStream 弱引用以外的结构持有。
nonisolated(unsafe) var retainedDialer: ProxyDialer?

// MARK: - 模式

func runProbe(spec: ProbeSpec, total: Int, expectFailure: Bool) -> Int32 {
    let queue = DispatchQueue(label: "mekya.selftest")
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
            // 建连成功只代表 HTTP 层通了（或本来就该失败）；真正的失败要
            // 在一次收发里体现，并且必须有超时界限。
            let startedAt = DispatchTime.now()
            let probe = EchoProbe(stream: stream, payload: pattern(1200))
            probe.start()
            let (_, failure) = probe.wait(timeout: 25)
            let elapsed = Double(DispatchTime.now().uptimeNanoseconds
                                 - startedAt.uptimeNanoseconds) / 1_000_000_000
            guard let failure else {
                print("FAIL expect-fail：对端本应无法完成回显，实际却成功")
                return 2
            }
            guard elapsed < 20 else {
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
            print("FAIL vmess mekya \(total)B（\(spec.label)）：\(failure)")
            return 2
        }
        let seconds = max(probe.duration, 0.001)
        let mib = Double(total) / 1024 / 1024
        let milliseconds = String(format: "%.0f", elapsed * 1000)
        let rate = String(format: "%.2f", mib / seconds)
        print("PASS vmess mekya echo \(total)B（\(spec.label)）\(milliseconds)ms \(rate)MiB/s")
        return 0
    }
}

func runStability(spec: ProbeSpec, rounds: Int, smallSize: Int,
                  bigSize: Int) -> Int32 {
    let queue = DispatchQueue(label: "mekya.stability")
    switch connect(spec: spec, queue: queue) {
    case .failure(let message):
        print("FAIL stability connect：\(message)")
        return 2
    case .success(let stream):
        var payload = Data()
        for _ in 0..<rounds { payload.append(pattern(smallSize)) }
        var big = pattern(bigSize)
        for index in 0..<big.count {
            big[big.startIndex + index] = UInt8((index * 31 + 7) % 253)
        }
        payload.append(big)
        let probe = EchoProbe(stream: stream, payload: payload)
        probe.start()
        let (elapsed, failure) = probe.wait(timeout: 240)
        if let failure {
            print("FAIL stability \(rounds)x\(smallSize)B + \(bigSize)B：\(failure)")
            return 2
        }
        let milliseconds = String(format: "%.0f", elapsed * 1000)
        print("PASS stability \(rounds)x\(smallSize)B + \(bigSize)B 同一连接，"
            + "逐字节一致，\(milliseconds)ms")
        return 0
    }
}

/// VMess 默认 CommandUDP（cmd=0x02）跑在 Mekya 上。
func runUDPProbe(spec: ProbeSpec, size: Int) -> Int32 {
    guard let dialer = makeDialer(spec) else {
        print("FAIL VMessDialer.supports=false（UDP over mekya）")
        return 2
    }
    retainedDialer = dialer
    let queue = DispatchQueue(label: "mekya.udp")
    let host = spec.targetHost
    let port = spec.targetPort
    let startedAt = DispatchTime.now()
    guard let transport = dialer.udpTransport(host: host, port: port, queue: queue) else {
        let elapsed = Double(DispatchTime.now().uptimeNanoseconds
                             - startedAt.uptimeNanoseconds) / 1_000_000_000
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
    print("PASS VMess UDP over mekya echo \(size)B x2（\(spec.label)）")
    return 0
}

final class UDPReplyBox: @unchecked Sendable {
    var reply: (payload: Data, address: String)?
}

// MARK: - 单元 / 矩阵

func runUnit() -> Int32 {
    var ok = true
    func check(_ name: String, _ condition: Bool, _ detail: @autoclosure () -> String = "") {
        if condition {
            print("  PASS \(name)")
        } else {
            print("  FAIL \(name)" + (detail().isEmpty ? "" : "：\(detail())"))
            ok = false
        }
    }

    // 缺省参数：与 mihomo docs/config.yaml 的 mekya 示例一致；KCP 子参数按
    // transport/mkcp 的包内默认值。
    switch MekyaOptions.parse(maps: [:], server: "1.2.3.4", port: 443) {
    case .failure(let error):
        check("默认参数解析", false, error.message)
    case .success(let options):
        check("默认 url", options.url == "https://1.2.3.4:443/", options.url)
        check("默认 max-write-delay=80", options.maxWriteDelay == 80)
        check("默认 max-request-size=96000", options.maxRequestSize == 96000)
        check("默认 polling-interval-initial=200", options.pollingIntervalInitial == 200)
        check("默认 h2-pool-size=0", options.h2PoolSize == 0)
        check("默认 kcp.mtu=1350", options.kcp.mtu == 1350)
        check("默认 kcp.tti=50", options.kcp.tti == 50)
        check("默认 kcp.seed 空", options.kcp.seed == "")
        check("默认 kcp.header=none", options.kcp.header == .none)
    }
    let full: [String: [String: String]] = ["mekya-opts": [
        "url": "https://mekya.test:8443/mekya",
        "h2-pool-size": "4",
        "max-write-delay": "0",
        "max-request-size": "0",
        "polling-interval-initial": "120",
        "max-write-size": "10485760",
        "max-write-duration-ms": "5000",
        "max-simultaneous-write-connection": "128",
        "packet-writing-buffer": "65536",
        "kcp.mtu": "1200",
        "kcp.tti": "15",
        "kcp.uplink-capacity": "40",
        "kcp.downlink-capacity": "2000",
        "kcp.congestion": "true",
        "kcp.write-buffer": "67108864",
        "kcp.read-buffer": "67108864",
        "kcp.seed": "mekya-seed",
        "kcp.header": "srtp",
    ]]
    switch MekyaOptions.parse(maps: full, server: "mekya.test", port: 8443) {
    case .failure(let error):
        check("完整参数解析", false, error.message)
    case .success(let options):
        check("url 保留 path", options.url == "https://mekya.test:8443/mekya", options.url)
        check("max-write-delay=0 接受", options.maxWriteDelay == 0)
        check("max-request-size=0 接受", options.maxRequestSize == 0)
        check("polling-interval-initial", options.pollingIntervalInitial == 120)
        check("kcp.mtu", options.kcp.mtu == 1200)
        check("kcp.tti", options.kcp.tti == 15)
        check("kcp.congestion", options.kcp.congestion)
        check("kcp.seed", options.kcp.seed == "mekya-seed")
        check("kcp.header=srtp", options.kcp.header == .srtp)
        check("kcp mss（1200-4-28-18）", options.kcp.mss == 1150,
              "\(options.kcp.mss)")
    }

    // 拒绝矩阵。
    func expectFailure(_ name: String, _ maps: [String: [String: String]],
                       server: String = "1.2.3.4", port: UInt16 = 443) {
        switch MekyaOptions.parse(maps: maps, server: server, port: port) {
        case .failure: check(name, true)
        case .success: check(name, false)
        }
    }
    expectFailure("polling-interval-initial=0 拒绝",
                  ["mekya-opts": ["polling-interval-initial": "0"]])
    expectFailure("polling-interval-initial 非整数拒绝",
                  ["mekya-opts": ["polling-interval-initial": "abc"]])
    expectFailure("max-write-delay 负数拒绝",
                  ["mekya-opts": ["max-write-delay": "-1"]])
    expectFailure("url 非 https 拒绝",
                  ["mekya-opts": ["url": "http://1.2.3.4:443/"]])
    expectFailure("url host 与 server 不一致拒绝",
                  ["mekya-opts": ["url": "https://other.test:443/"]])
    expectFailure("url port 与节点 port 不一致拒绝",
                  ["mekya-opts": ["url": "https://1.2.3.4:8443/"]])
    expectFailure("未知 mekya-opts 字段拒绝",
                  ["mekya-opts": ["unknown": "1"]])
    expectFailure("未知 kcp 字段拒绝",
                  ["mekya-opts": ["kcp.foo": "1"]])
    expectFailure("kcp.header=utp 未实现拒绝",
                  ["mekya-opts": ["kcp.header": "utp"]])
    expectFailure("kcp.mtu 超范围拒绝",
                  ["mekya-opts": ["kcp.mtu": "4000"]])
    switch MekyaOptions.parse(maps: ["mekya-opts": [
        "url": "https://1.2.3.4:443/mekya"]], server: "1.2.3.4", port: 443) {
    case .success(let options):
        check("url path 保留", options.url == "https://1.2.3.4:443/mekya", options.url)
    case .failure(let error):
        check("url path 保留", false, error.message)
    }
    return ok ? 0 : 2
}

func runVariants() -> Int32 {
    var ok = true
    func check(_ name: String, _ config: [String: String],
               maps: [String: [String: String]] = [:], want: Bool) {
        let got = VMessDialer.supports(config: config, maps: maps)
        if got == want {
            print("  PASS vmess \(name) supports=\(got)")
        } else {
            print("  FAIL vmess \(name) supports=\(got)，期望 \(want)")
            ok = false
        }
    }
    let base: [String: String] = ["server": "mihomo.test", "port": "443",
                                  "uuid": uuidDefault, "alterId": "0",
                                  "cipher": "auto", "network": "mekya",
                                  "tls": "true"]
    check("network=mekya 基础", base, want: true)
    check("mekya + skip-cert-verify", base.merging(["skip-cert-verify": "true"]) {
        $1 }, want: true)
    check("mekya + sni", base.merging(["sni": "mihomo.test"]) { $1 }, want: true)
    check("mekya + 完整 mekya-opts", base, maps: ["mekya-opts": [
        "url": "https://mihomo.test:443/mekya",
        "max-write-delay": "80", "max-request-size": "96000",
        "polling-interval-initial": "200",
        "kcp.mtu": "1200", "kcp.tti": "15", "kcp.seed": "s", "kcp.header": "srtp",
    ]], want: true)
    check("mekya + alpn=h2,http/1.1",
          base.merging(["alpn": "h2,http/1.1"]) { $1 }, want: true)
    check("mekya + alpn=h3 拒绝",
          base.merging(["alpn": "h3"]) { $1 }, want: false)
    var noTLS = base; noTLS["tls"] = "false"
    check("mekya 无 tls 拒绝", noTLS, want: false)
    var tcp = base; tcp["network"] = "tcp"
    check("network=tcp 却写 mekya-opts 拒绝", tcp,
          maps: ["mekya-opts": ["url": "https://mihomo.test:443/"]], want: false)
    check("mekya + url host 不一致拒绝", base,
          maps: ["mekya-opts": ["url": "https://other.test:443/"]], want: false)
    check("mekya + 未知 opts 拒绝", base,
          maps: ["mekya-opts": ["bogus": "1"]], want: false)
    check("mekya + kcp.header=utp 拒绝", base,
          maps: ["mekya-opts": ["kcp.header": "utp"]], want: false)
    check("mekya + REALITY 拒绝", base,
          maps: ["reality-opts": ["public-key": "x", "short-id": "0123"]],
          want: false)
    check("mekya + ShadowTLS 拒绝", base,
          maps: ["shadow-tls-opts": ["host": "a.com", "password": "p",
                                     "version": "3"]], want: false)
    check("mekya + 证书 pinning 拒绝",
          base.merging(["fingerprint": String(repeating: "a", count: 64)]) { $1 },
          want: false)
    check("mekya + Restls 拒绝", base,
          maps: ["restls-opts": ["password": "p"]], want: false)
    var mux = base; mux["mux"] = "true"
    check("mekya + mux（VMess 无 mux）拒绝", mux, want: false)
    var packetAddr = base; packetAddr["packet-addr"] = "true"
    check("mekya + packet-addr 拒绝", packetAddr, want: false)
    var xudp = base; xudp["xudp"] = "true"
    check("mekya + xudp（CommandMux）支持", xudp, want: true)
    return ok ? 0 : 2
}

// MARK: - main

let arguments = Array(CommandLine.arguments.dropFirst())
guard let mode = arguments.first else {
    FileHandle.standardError.write(Data(
        "usage: mekya-selftest <unit|variants|probe|expect-fail|stability|udp> ...\n".utf8))
    exit(1)
}

switch mode {
case "unit":
    exit(runUnit())
case "variants":
    exit(runVariants())
case "probe", "expect-fail", "stability":
    // <mode> <server> <port> <uuid> <targetHost> <targetPort> ...
    let minimum = mode == "stability" ? 9 : (mode == "probe" ? 7 : 6)
    guard arguments.count >= minimum else {
        FileHandle.standardError.write(Data(
            ("usage: mekya-selftest \(mode) <server> <port> <uuid> <targetHost> "
             + "<targetPort> [sizes] [key=value...]\n").utf8))
        exit(1)
    }
    let optionStart = mode == "stability" ? 9 : (mode == "probe" ? 7 : 6)
    let optionArgs: [String] = arguments.count > optionStart
        ? Array(arguments[optionStart...]) : []
    var spec = makeProbeSpec(server: arguments[1], port: arguments[2],
                             options: optionArgs)
    spec.targetHost = arguments[4]
    spec.targetPort = UInt16(arguments[5]) ?? 0
    switch mode {
    case "probe":
        exit(runProbe(spec: spec, total: Int(arguments[6]) ?? 0,
                      expectFailure: false))
    case "expect-fail":
        exit(runProbe(spec: spec, total: 1200, expectFailure: true))
    default:
        guard arguments.count >= 9 else {
            FileHandle.standardError.write(Data(
                ("usage: mekya-selftest stability <server> <port> <uuid> "
                 + "<targetHost> <targetPort> <rounds> <small> <big> "
                 + "[key=value...]\n").utf8))
            exit(1)
        }
        exit(runStability(spec: spec, rounds: Int(arguments[6]) ?? 0,
                          smallSize: Int(arguments[7]) ?? 0,
                          bigSize: Int(arguments[8]) ?? 0))
    }
case "udp":
    // <mode> <server> <port> <uuid> <targetHost> <targetPort> <size> [opts]
    guard arguments.count >= 7 else {
        FileHandle.standardError.write(Data(
            ("usage: mekya-selftest udp <server> <port> <uuid> <targetHost> "
             + "<targetPort> <size> [key=value...]\n").utf8))
        exit(1)
    }
    let optionArgs: [String] = arguments.count > 7
        ? Array(arguments[7...]) : []
    var spec = makeProbeSpec(server: arguments[1], port: arguments[2],
                             options: optionArgs)
    spec.targetHost = arguments[4]
    spec.targetPort = UInt16(arguments[5]) ?? 0
    exit(runUDPProbe(spec: spec, size: Int(arguments[6]) ?? 0))
default:
    FileHandle.standardError.write(Data("unknown mode \(mode)\n".utf8))
    exit(1)
}
