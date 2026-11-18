// SSRDialer（原生 ShadowsocksR）自检。
//
// 用法：
//   ssr-selftest <server> <port> <password> <cipher> <protocol> <obfs> \
//                <targetHost> <targetPort> <totalBytes> [protocolParam]
//
//   ssr-selftest udp <server> <port> <password> <cipher> <protocol> <obfs> \
//                <targetHost> <targetPort> <payloadBytes> \
//                [protocolParam] [expectedReplyAddress]
//
//   ssr-selftest supports <server> <port> <password> <cipher> <protocol> <obfs>
//       （只打印 SUPPORTS true/false，不建立连接；用于 supports() 语义回归）
//
// TCP 模式：经 SSR 服务端连到本地 TCP echo，发 totalBytes 并逐字节比对回显。
//   SSR_TCP_TIMEOUT=秒（默认 60）控制整条回显的等待上限；
//   SSR_TCP_EXPECT_NO_ECHO=1 时反过来判定：回显失败/超时才算 PASS
//   （负向用例：错 password / protocol 不匹配），收到完整回显则 FAIL。
// UDP 模式：经 SSR 服务端向 <targetHost>:<targetPort>（UDP echo）发一个
// payloadBytes 的数据报，逐字节比对回包，并校验回包目标地址等于
// expectedReplyAddress（域名的回包地址是服务端解析出的 IP，所以由脚本传）。
// SSR_UDP_EXPECT_NO_REPLY=1 时反过来判定：指定时间内收不到回包才算 PASS
// （负向用例：错 password / protocol 不匹配）。

import Foundation

// ── 生产代码依赖的最小桩（Dialer.swift 会带入整个注册表）─────────────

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

let args = CommandLine.arguments

// supports 模式：只做静态判定，不拨号（避免为了一次 supports 检查真的去连
// 一个不存在的端口）。
if args.count > 1 && args[1] == "supports" {
    guard args.count >= 8 else {
        FileHandle.standardError.write(Data(
            ("usage: ssr-selftest supports <server> <port> <password> "
             + "<cipher> <protocol> <obfs>\n").utf8))
        exit(1)
    }
    let config: [String: String] = [
        "server": args[2],
        "port": args[3],
        "password": args[4],
        "cipher": args[5],
        "protocol": args[6],
        "obfs": args[7],
    ]
    print("SUPPORTS \(SSRDialer.supports(config: config))")
    exit(0)
}

let udpMode = args.count > 1 && args[1] == "udp"
let base = udpMode ? 2 : 1
guard args.count >= base + 9 else {
    let usage = """
    usage: ssr-selftest <server> <port> <password> <cipher> <protocol> \
    <obfs> <targetHost> <targetPort> <totalBytes> [protocolParam]
           ssr-selftest udp <server> <port> <password> <cipher> <protocol> \
    <obfs> <targetHost> <targetPort> <payloadBytes> [protocolParam] \
    [expectedReplyAddress]
    """
    FileHandle.standardError.write(Data(usage.utf8))
    if !usage.hasSuffix("\n") {
        FileHandle.standardError.write(Data("\n".utf8))
    }
    exit(1)
}

let protocolParam = (args.count > base + 9 && !args[base + 9].isEmpty)
    ? args[base + 9] : nil
let baseConfig: [String: String] = {
    var dict: [String: String] = [
        "server": args[base],
        "port": args[base + 1],
        "password": args[base + 2],
        "cipher": args[base + 3],
        "protocol": args[base + 4],
        "obfs": args[base + 5],
    ]
    if let protocolParam { dict["protocol-param"] = protocolParam }
    return dict
}()
guard SSRDialer.supports(config: baseConfig) else {
    print("FAIL SSRDialer.supports == false")
    exit(2)
}
let dialer = SSRDialer(name: "ssr-selftest", config: baseConfig, maps: [:])
let targetHost = args[base + 6]
let targetPort = UInt16(args[base + 7]) ?? 0
let total = Int(args[base + 8]) ?? 0
let queue = DispatchQueue(label: "ssr.selftest")

// ── UDP ─────────────────────────────────────────────────────────────

if udpMode {
    runUDPProbe()
}

func runUDPProbe() -> Never {
    let expectNoReply =
        ProcessInfo.processInfo.environment["SSR_UDP_EXPECT_NO_REPLY"] == "1"
    let expectedAddress = (args.count > base + 10 && !args[base + 10].isEmpty)
        ? args[base + 10] : nil
    guard total > 0 else {
        print("FAIL UDP payload 长度必须 > 0")
        exit(2)
    }
    guard let transport = dialer.udpTransport(host: targetHost,
                                              port: targetPort,
                                              queue: queue) else {
        print("FAIL udpTransport == nil")
        exit(2)
    }
    var payload = Data(count: total)
    payload.withUnsafeMutableBytes { raw in
        let out = raw.bindMemory(to: UInt8.self)
        for i in 0..<total { out[i] = UInt8((i * 13 + 7) % 251) }
    }
    if let error = transport.send(payload, host: targetHost, port: targetPort) {
        print("FAIL udp send: \(error.localizedDescription)")
        exit(2)
    }

    let box = UDPReplyBox()
    let transportBox = UDPTransportBox(transport)
    let semaphore = DispatchSemaphore(value: 0)
    DispatchQueue.global().async {
        box.value = transportBox.transport.receive()
        semaphore.signal()
    }
    // 负向用例只需要确认「在合理等待时间内没有回包」；正向用例给足
    // 服务端转发 + echo 的时间。
    let timeout: DispatchTimeInterval = expectNoReply ? .milliseconds(2500)
                                                      : .seconds(10)
    if semaphore.wait(timeout: .now() + timeout) == .timedOut {
        transport.close()
        if expectNoReply {
            print("PASS SSR UDP 无回包（负向，\(total)B）")
            exit(0)
        }
        print("FAIL UDP 等待回包超时（\(total)B）")
        exit(2)
    }
    let reply = box.value
    transport.close()
    if expectNoReply {
        let got = reply.map { "\($0.payload.count)B @ \($0.address)" } ?? "通道关闭"
        print("FAIL 期望无回包，实际收到 \(got)")
        exit(2)
    }
    guard let reply else {
        print("FAIL UDP 回包解码失败/通道关闭")
        exit(2)
    }
    guard reply.payload.count == payload.count else {
        print("FAIL UDP 回包长度 \(reply.payload.count)B != \(payload.count)B")
        exit(2)
    }
    for i in 0..<payload.count where reply.payload[reply.payload.startIndex + i]
        != payload[payload.startIndex + i] {
        print("FAIL UDP 第 \(i) 字节不一致")
        exit(2)
    }
    if let expectedAddress, reply.address != expectedAddress {
        print("FAIL UDP 回包地址 \(reply.address) != 期望 \(expectedAddress)")
        exit(2)
    }
    print("PASS SSR UDP echo \(total)B addr=\(reply.address) "
        + "(\(baseConfig["protocol"]!)/\(baseConfig["obfs"]!)/"
        + "\(baseConfig["cipher"]!))")
    exit(0)
}

/// UDPFlowTransport 是 class 协议，不满足 Sendable；放进盒子里给后台线程用。
final class UDPTransportBox: @unchecked Sendable {
    let transport: UDPFlowTransport
    init(_ transport: UDPFlowTransport) { self.transport = transport }
}

final class UDPReplyBox: @unchecked Sendable {
    private let lock = NSLock()
    private var stored: (payload: Data, address: String)?
    var value: (payload: Data, address: String)? {
        get { lock.lock(); defer { lock.unlock() }; return stored }
        set { lock.lock(); stored = newValue; lock.unlock() }
    }
}

// ── TCP ─────────────────────────────────────────────────────────────

final class SSRTest: @unchecked Sendable {
    private let stream: ProxyStream
    private let total: Int
    private let timeout: TimeInterval
    private let done = DispatchSemaphore(value: 0)
    private let lock = NSLock()
    private var received = Data()
    private var sent = 0
    private var verified = false
    private var failure: String?

    init(stream: ProxyStream, total: Int, timeout: TimeInterval) {
        self.stream = stream
        self.total = total
        self.timeout = timeout
    }

    func start() {
        readNext()
        sendNext()
    }

    /// 等回显结束/失败；超时返回 nil（由调用方判断是不是负向用例）。
    func wait() -> String? {
        _ = done.wait(timeout: .now() + timeout)
        lock.lock(); defer { lock.unlock() }
        return failure
    }

    /// 是否收到并校验过完整回显。
    var echoVerified: Bool {
        lock.lock(); defer { lock.unlock() }
        return verified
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
            if count > self.total {
                self.fail("回显超过 \(self.total)B")
                return
            }
            if count == self.total && !self.verified {
                self.verified = true
                self.lock.lock()
                let bytes = [UInt8](self.received)
                self.lock.unlock()
                for i in 0..<self.total where bytes[i] != UInt8((i * 7 + 11) % 251) {
                    self.fail("第 \(i) 字节不一致")
                    return
                }
                print("PASS SSR echo \(self.total)B "
                    + "(\(baseConfig["protocol"]!)/\(baseConfig["obfs"]!)/"
                    + "\(baseConfig["cipher"]!))")
                self.stream.cancel()
                self.done.signal()
                return
            }
            if eof {
                self.fail("提前 EOF，只收到 \(count)B")
                return
            }
            self.readNext()
        }
    }

    private func sendNext() {
        if sent >= total {
            return
        }
        let n = min(32768, total - sent)
        let start = sent
        var payload = Data(count: n)
        payload.withUnsafeMutableBytes { raw in
            let out = raw.bindMemory(to: UInt8.self)
            for i in 0..<n { out[i] = UInt8(((start + i) * 7 + 11) % 251) }
        }
        sent += n
        stream.send(payload) { [weak self] error in
            guard let self else { return }
            if let error {
                self.fail("send: \(error.localizedDescription)")
                return
            }
            self.sendNext()
        }
    }
}

final class RunnerSlot: @unchecked Sendable {
    private let lock = NSLock()
    private var value: SSRTest?
    func set(_ runner: SSRTest) { lock.lock(); value = runner; lock.unlock() }
    var get: SSRTest? { lock.lock(); defer { lock.unlock() }; return value }
}

let environment = ProcessInfo.processInfo.environment
let expectNoEcho = environment["SSR_TCP_EXPECT_NO_ECHO"] == "1"
let tcpTimeout = Double(environment["SSR_TCP_TIMEOUT"] ?? "") ?? 60
let slot = RunnerSlot()
dialer.connect(host: targetHost, port: targetPort, queue: queue) { result in
    switch result {
    case .failure(let error):
        print("FAIL connect: \(error.localizedDescription)")
        exit(2)
    case .success(let stream):
        let runner = SSRTest(stream: stream, total: total, timeout: tcpTimeout)
        slot.set(runner)
        runner.start()
    }
}
// 回调里已经保存了 runner；主线程等它结束。
while slot.get == nil { usleep(1000) }
if let failure = slot.get!.wait() {
    if expectNoEcho {
        print("PASS SSR TCP 无回显（负向）：\(failure)")
        exit(0)
    }
    print("FAIL \(failure)")
    exit(2)
}
if expectNoEcho {
    print("FAIL 期望无回显，但收到了完整回显")
    exit(2)
}
if !slot.get!.echoVerified {
    print("FAIL 超时未收到完整回显")
    exit(2)
}
exit(0)
