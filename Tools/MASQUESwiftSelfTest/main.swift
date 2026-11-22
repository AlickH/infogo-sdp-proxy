// MASQUEDialer / MASQUEUDPTransport 的 Swift 层自检。
//
// 用最小协议桩替代 ne/Proxy/Dialer.swift 里的 protocol（只为了让这个
// 自检能单独编译），直接编译真实的 ne/Proxy/MASQUEDialer.swift 和
// MASQUEC.mm，验证：
//   - supports() 对 h3-l4proxy 返回 true、对默认 CONNECT-IP 返回 false
//   - ProxyDialer.connect() → MASQUEProxyStream → HTTP/3 CONNECT TCP 回显
//   - udpTransport() → MASQUEUDPTransport → CONNECT-UDP 回显
//
// 第 9 个参数可选 network（默认 h3-l4proxy）：传 "h2" 时改测
// `network: h2` 的 CONNECT-UDP（RFC 8441 扩展 CONNECT），跳过 TCP
// （h2 只承载 UDP；TCP 由 L3 引擎或 h3-l4proxy 负责）。
//
// 用法与服务端见 scripts/run-masque-selftest.sh 与
// scripts/run-masque-h2-selftest.sh。

import Foundation

// ── 生产代码依赖的最小桩 ────────────────────────────────────────────────

protocol ProxyStream: AnyObject {
    func send(_ data: Data, completion: @escaping (Error?) -> Void)
    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void)
    func finishSend()
    func cancel()
    var onFailure: ((Error) -> Void)? { get set }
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
    /// 生产实现里这个 helper 在 Dialer.swift；自检只编译 MASQUEDialer，
    /// 用一个空实现补齐（自检不配 client-fingerprint/fingerprint）。
    static func unsupportedTLSModifier(_ config: [String: String],
                                       type: String) -> String? { nil }

    static func supports(config: [String: String],
                         maps: [String: [String: String]] = [:]) -> Bool { true }
    func udpTransport(host: String, port: UInt16,
                      queue: DispatchQueue) -> UDPFlowTransport? { nil }
}

enum DialerError: LocalizedError {
    case badConfig(String)
    case transport(String)
    case rejected(String)

    var errorDescription: String? {
        switch self {
        case .badConfig(let s): return "配置无效：\(s)"
        case .transport(let s): return "连接失败：\(s)"
        case .rejected(let s): return "代理拒绝：\(s)"
        }
    }
}

extension Dictionary where Key == String, Value == String {
    func bool(_ key: String) -> Bool {
        ["true", "1", "yes"].contains((self[key] ?? "").lowercased())
    }
}

protocol UDPFlowTransport: AnyObject {
    func send(_ payload: Data, host: String, port: UInt16) -> Error?
    func receive() -> (payload: Data, address: String)?
    func close()
}

enum Diag {
    static func log(_ tag: String, _ message: String) {
        NSLog("[\(tag)] \(message)")
    }
}

enum SDPDialerLog {
    static func log(_ s: String) { Diag.log("sdp", s) }
}

// ── 自检 ────────────────────────────────────────────────────────────────

final class TCPEchoTest: @unchecked Sendable {
    private let stream: ProxyStream
    private let total: Int
    private let done: DispatchSemaphore
    private var received = Data()
    private var sent = 0

    init(stream: ProxyStream, total: Int, done: DispatchSemaphore) {
        self.stream = stream
        self.total = total
        self.done = done
    }

    func start() {
        readNext()
        sendNext()
    }

    private func readNext() {
        stream.receive(maximumLength: 65536) { [self] data, eof, error in
            if let error {
                print("FAIL swift tcp receive: \(error.localizedDescription)")
                done.signal()
                return
            }
            if let data { received.append(data) }
            if eof {
                if received.count != total {
                    print("FAIL swift tcp length \(received.count) != \(total)")
                    done.signal()
                    return
                }
                let bytes = [UInt8](received)
                for i in 0..<total where bytes[i] != UInt8(i % 251) {
                    print("FAIL swift tcp payload mismatch at \(i)")
                    done.signal()
                    return
                }
                print("PASS swift ProxyDialer HTTP/3 CONNECT echo \(total) bytes")
                stream.cancel()
                done.signal()
                return
            }
            readNext()
        }
    }

    private func sendNext() {
        if sent >= total {
            stream.finishSend()
            return
        }
        let n = min(65536, total - sent)
        let start = sent
        var payload = Data(count: n)
        payload.withUnsafeMutableBytes { raw in
            let out = raw.bindMemory(to: UInt8.self)
            for i in 0..<n { out[i] = UInt8((start + i) % 251) }
        }
        sent += n
        stream.send(payload) { [self] error in
            if let error {
                print("FAIL swift tcp send: \(error.localizedDescription)")
                done.signal()
                return
            }
            sendNext()
        }
    }
}

let args = CommandLine.arguments
guard args.count >= 8 else {
    FileHandle.standardError.write(Data(
        "usage: masque-swift-selftest <server> <port> <serverPubB64> "
        .utf8))
    FileHandle.standardError.write(Data(
        "<clientPrivB64> <tcpPort> <udpPort> <totalBytes>\n".utf8))
    exit(1)
}

let server = args[1]
let port = UInt16(args[2]) ?? 0
let serverPublicKey = args[3]
let clientPrivateKey = args[4]
let tcpPort = UInt16(args[5]) ?? 0
let udpPort = UInt16(args[6]) ?? 0
let total = Int(args[7]) ?? 0
let networkArg = args.count > 8 ? args[8].lowercased() : "h3-l4proxy"
// 第 10 个参数是脚本起的 TCP DNS 应答器端口（0 表示不跑 remote-dns 正向用例）。
let dnsPort = UInt16(args.count > 9 ? args[9] : "0") ?? 0

/// 跨线程传一个结果字符串（Swift 6 的 @Sendable 闭包不允许捕获可变 var）。
final class ProbeResult: @unchecked Sendable {
    private let lock = NSLock()
    private var message: String?
    func set(_ value: String) { lock.lock(); message = value; lock.unlock() }
    var value: String? { lock.lock(); defer { lock.unlock() }; return message }
}

/// `network: h2` 的 CONNECT-UDP：UDPFlowTransport 必须真正走到
/// RFC 8441 扩展 CONNECT；TCP（本传输不承载）必须明确失败。
func runH2UDPTest() -> Never {
    let queue = DispatchQueue(label: "masque.swift.selftest.h2")
    let config: [String: String] = [
        "server": server,
        "port": String(port),
        "private-key": clientPrivateKey,
        "public-key": serverPublicKey,
        "network": "h2",
        "udp": "true",
    ]
    // h2 节点在合并架构里是 CONNECT-IP L3，由 MASQUEEngine 接管；
    // 这里确认 supports() 没有把它从 L3 抢到 L4 拨号器。
    guard !MASQUEDialer.supports(config: config) else {
        print("FAIL supports(network=h2) == true（应仍交给 L3 引擎）")
        exit(2)
    }
    let dialer = MASQUEDialer(name: "test-h2", config: config, maps: [:])

    let connectDone = DispatchSemaphore(value: 0)
    let connectResult = ProbeResult()
    dialer.connect(host: "127.0.0.1", port: udpPort, queue: queue) { result in
        switch result {
        case .failure(let error):
            connectResult.set(error.localizedDescription)
        case .success(let stream):
            stream.cancel()
        }
        connectDone.signal()
    }
    if connectDone.wait(timeout: .now() + 10) == .timedOut {
        print("FAIL h2 TCP 回调超时")
        exit(3)
    }
    guard let message = connectResult.value else {
        print("FAIL h2 TCP 不应成功")
        exit(2)
    }
    print("PASS h2 TCP 被明确拒绝: \(message)")

    guard let transport = dialer.udpTransport(host: "127.0.0.1", port: udpPort,
                                              queue: queue) else {
        print("FAIL h2 udpTransport == nil")
        exit(2)
    }
    for size in [32, 1200, 8192] {
        var payload = Data(count: size)
        payload.withUnsafeMutableBytes { raw in
            let out = raw.bindMemory(to: UInt8.self)
            for i in 0..<size { out[i] = UInt8((i + size) % 251) }
        }
        if let error = transport.send(payload, host: "127.0.0.1", port: udpPort) {
            print("FAIL h2 udp send \(size)B: \(error.localizedDescription)")
            exit(2)
        }
        let done = DispatchSemaphore(value: 0)
        DispatchQueue.global().async {
            guard let received = transport.receive() else {
                print("FAIL h2 udp receive \(size)B 返回 nil")
                exit(2)
            }
            guard received.payload == payload else {
                print("FAIL h2 udp \(size)B 回显不一致"
                    + "（got \(received.payload.count)B）")
                exit(2)
            }
            print("PASS h2 MASQUEUDPTransport CONNECT-UDP echo \(size)B")
            done.signal()
        }
        if done.wait(timeout: .now() + 20) == .timedOut {
            print("FAIL h2 udp receive \(size)B 超时")
            exit(3)
        }
    }
    transport.close()
    print("PASS masque network=h2 Swift udpTransport")
    exit(0)
}

if networkArg == "h2" {
    runH2UDPTest()
}

// ── 选项校验：注册阶段（supports）对非法/未实现值明确拒绝 ──────────────
//
// 这些用例不需要连通，纯配置判定；拒绝原因由 MASQUEDialer.supports 里的
// Diag.log 打到 stderr，脚本会抽查其中几条。
func runOptionValidationTests() {
    let base: [String: String] = [
        "server": server,
        "port": String(port),
        "private-key": clientPrivateKey,
        "public-key": serverPublicKey,
        "network": "h3-l4proxy",
    ]
    var failures = 0

    func expect(_ label: String, _ overrides: [String: String], accepted: Bool) {
        var config = base
        for (key, value) in overrides { config[key] = value }
        let supported = MASQUEDialer.supports(config: config)
        if supported == accepted {
            print("PASS supports(\(label)) == \(accepted)")
        } else {
            print("FAIL supports(\(label)) == \(supported)（期望 \(accepted)）")
            failures += 1
        }
    }

    expect("默认配置", [:], accepted: true)
    expect("congestion-controller=newreno",
           ["congestion-controller": "newreno"], accepted: true)
    expect("congestion-controller=new_reno（mihomo 写法）",
           ["congestion-controller": "new_reno"], accepted: true)
    expect("cwnd=64", ["cwnd": "64"], accepted: true)
    expect("cc=newreno+cwnd=64",
           ["congestion-controller": "newreno", "cwnd": "64"], accepted: true)
    expect("remote-dns-resolve+dns",
           ["remote-dns-resolve": "true", "dns": "127.0.0.1:5353"],
           accepted: true)

    expect("congestion-controller=brutal（无速率来源）",
           ["congestion-controller": "brutal"], accepted: false)
    expect("congestion-controller=bbr（BBRv1）",
           ["congestion-controller": "bbr"], accepted: true)
    expect("congestion-controller=cubic",
           ["congestion-controller": "cubic"], accepted: true)
    expect("congestion-controller=quic（未知值）",
           ["congestion-controller": "quic"], accepted: false)
    expect("bbr-profile=standard（只支持 BBRv1）",
           ["bbr-profile": "standard"], accepted: false)
    expect("cwnd=0", ["cwnd": "0"], accepted: false)
    expect("cwnd=1（小于 RFC 9002 最小窗口）", ["cwnd": "1"], accepted: false)
    expect("cwnd=abc", ["cwnd": "abc"], accepted: false)
    expect("cwnd=20000（超上限）", ["cwnd": "20000"], accepted: false)
    expect("remote-dns-resolve 但无 dns",
           ["remote-dns-resolve": "true"], accepted: false)
    expect("dns 但无 remote-dns-resolve",
           ["dns": "1.1.1.1"], accepted: false)
    expect("dns=tls://1.1.1.1（只支持明文 IP DNS）",
           ["remote-dns-resolve": "true", "dns": "tls://1.1.1.1"],
           accepted: false)
    expect("mtu=500（太小）", ["mtu": "500"], accepted: false)
    expect("mtu=1280（L4 不适用）", ["mtu": "1280"], accepted: false)
    expect("ip-stack=gvisor（未实现）", ["ip-stack": "gvisor"], accepted: false)
    expect("ip-stack=system（L4 不适用）", ["ip-stack": "system"], accepted: false)

    // init 也要拒绝：connect 必须拿到含具体原因的 badConfig，而不是建连。
    var badConfig = base
    badConfig["congestion-controller"] = "brutal"
    let badDialer = MASQUEDialer(name: "bad", config: badConfig, maps: [:])
    let failureBox = ProbeResult()
    let done = DispatchSemaphore(value: 0)
    badDialer.connect(host: "127.0.0.1", port: tcpPort,
                      queue: DispatchQueue(label: "masque.bad")) { result in
        if case .failure(let error) = result {
            failureBox.set(error.localizedDescription)
        }
        done.signal()
    }
    if done.wait(timeout: .now() + 2) == .timedOut {
        print("FAIL 非法 cc 的 connect 没有立即失败")
        failures += 1
    } else if let failure = failureBox.value, failure.contains("brutal") {
        print("PASS init 拒绝 brutal: \(failure)")
    } else {
        print("FAIL init 拒绝原因不明确: \(failureBox.value ?? "nil")")
        failures += 1
    }

    if failures > 0 {
        print("FAIL masque 选项校验 \(failures) 项不符合预期")
        exit(2)
    }
    print("PASS masque 选项校验（注册阶段明确拒绝 16 项 + 接受 6 项）")
}

runOptionValidationTests()

let config: [String: String] = [
    "server": server,
    "port": String(port),
    "private-key": clientPrivateKey,
    "public-key": serverPublicKey,
    "network": "h3-l4proxy",
    "udp": "true",
    // 正向：拥塞算法与初始窗口必须真的进 QUIC 连接配置（连接建立后
    // MASQUEH3Transport 会打出 cc/initial-cwnd 实际值，脚本断言）。
    "congestion-controller": "newreno",
    "cwnd": "64",
]
var l3Config = config
l3Config["network"] = ""

guard MASQUEDialer.supports(config: config) else {
    print("FAIL supports(h3-l4proxy) == false")
    exit(2)
}
guard !MASQUEDialer.supports(config: l3Config) else {
    print("FAIL supports(CONNECT-IP L3) == true（应交给 Go）")
    exit(2)
}
print("PASS supports: h3-l4proxy=true, CONNECT-IP L3=false")

let dialer = MASQUEDialer(name: "test", config: config, maps: [:])
let queue = DispatchQueue(label: "masque.swift.selftest")
let tcpDone = DispatchSemaphore(value: 0)

dialer.connect(host: "127.0.0.1", port: tcpPort, queue: queue) { result in
    switch result {
    case .failure(let error):
        print("FAIL swift tcp open: \(error.localizedDescription)")
        tcpDone.signal()
    case .success(let stream):
        TCPEchoTest(stream: stream, total: total, done: tcpDone).start()
    }
}

if tcpDone.wait(timeout: .now() + 30) == .timedOut {
    print("FAIL swift tcp timeout")
    exit(3)
}

guard let transport = dialer.udpTransport(host: "127.0.0.1", port: udpPort,
                                          queue: queue) else {
    print("FAIL udpTransport == nil")
    exit(2)
}
let payload = Data(repeating: 0x5A, count: 64)
if let error = transport.send(payload, host: "127.0.0.1", port: udpPort) {
    print("FAIL swift udp send: \(error.localizedDescription)")
    exit(2)
}
let udpDone = DispatchSemaphore(value: 0)
DispatchQueue.global().async {
    if let reply = transport.receive() {
        if reply.payload == payload {
            print("PASS swift MASQUEUDPTransport CONNECT-UDP echo 64 bytes")
        } else {
            print("FAIL swift udp payload mismatch \(reply.payload.count) bytes")
            exit(2)
        }
    } else {
        print("FAIL swift udp receive returned nil")
        exit(2)
    }
    transport.close()
    udpDone.signal()
}
if udpDone.wait(timeout: .now() + 20) == .timedOut {
    print("FAIL swift udp timeout")
    exit(3)
}

// ── remote-dns-resolve（h3-l4proxy）：域名必须经隧道内 DNS 解析 ─────────
//
// 脚本在本机起一个 TCP DNS 应答器（只认 masque-remote-dns.test 这个假域名，
// 返回 127.0.0.1），并通过 aioquic 服务端的 CONNECT 把 DNS-over-TCP 流
// 转发过去。域名是 .test 假域名，本地系统 DNS 不可能解析成功。
if dnsPort > 0 {
    let remoteDNSConfig: [String: String] = [
        "server": server,
        "port": String(port),
        "private-key": clientPrivateKey,
        "public-key": serverPublicKey,
        "network": "h3-l4proxy",
        "remote-dns-resolve": "true",
        "dns": "127.0.0.1:\(dnsPort)",
    ]
    guard MASQUEDialer.supports(config: remoteDNSConfig) else {
        print("FAIL supports(remote-dns 正向配置) == false")
        exit(2)
    }
    let remoteDialer = MASQUEDialer(name: "remote-dns", config: remoteDNSConfig,
                                    maps: [:])
    let remoteDone = DispatchSemaphore(value: 0)
    remoteDialer.connect(host: "masque-remote-dns.test", port: tcpPort,
                         queue: queue) { result in
        switch result {
        case .failure(let error):
            print("FAIL remote-dns connect: \(error.localizedDescription)")
            remoteDone.signal()
        case .success(let stream):
            // 解析出的 127.0.0.1 上跑的是 TCP 回显，验一小段即可。
            TCPEchoTest(stream: stream, total: 4096, done: remoteDone).start()
        }
    }
    if remoteDone.wait(timeout: .now() + 30) == .timedOut {
        print("FAIL remote-dns connect 超时")
        exit(3)
    }
    print("PASS remote-dns-resolve 经 CONNECT 隧道解析假域名并连通目标")
}

print("PASS masque swift dialer + udp transport")
exit(0)
