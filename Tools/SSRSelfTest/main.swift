// SSRDialer（原生 ShadowsocksR）自检。
//
// 用法：
//   ssr-selftest <server> <port> <password> <cipher> <protocol> <obfs> \
//                <targetHost> <targetPort> <totalBytes> [protocolParam]
//
// 编译真实的 ne/Proxy/SSRDialer.swift + ProxyStream/ProxyTransport，
// 通过 SSR 服务端连到本地 TCP echo，发 totalBytes 并逐字节比对回显。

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
guard args.count >= 10 else {
    FileHandle.standardError.write(Data(
        ("usage: ssr-selftest <server> <port> <password> <cipher> "
         + "<protocol> <obfs> <targetHost> <targetPort> <totalBytes>\n").utf8))
    exit(1)
}

let protocolParam = (args.count > 10 && !args[10].isEmpty) ? args[10] : nil
let base: [String: String] = {
    var dict: [String: String] = [
        "server": args[1],
        "port": args[2],
        "password": args[3],
        "cipher": args[4],
        "protocol": args[5],
        "obfs": args[6],
    ]
    if let protocolParam { dict["protocol-param"] = protocolParam }
    return dict
}()
guard SSRDialer.supports(config: base) else {
    print("FAIL SSRDialer.supports == false")
    exit(2)
}
let dialer = SSRDialer(name: "ssr-selftest", config: base, maps: [:])
let targetHost = args[7]
let targetPort = UInt16(args[8]) ?? 0
let total = Int(args[9]) ?? 0
let queue = DispatchQueue(label: "ssr.selftest")

final class SSRTest: @unchecked Sendable {
    private let stream: ProxyStream
    private let total: Int
    private let done = DispatchSemaphore(value: 0)
    private let lock = NSLock()
    private var received = Data()
    private var sent = 0
    private var verified = false
    private var failure: String?

    init(stream: ProxyStream, total: Int) {
        self.stream = stream
        self.total = total
    }

    func start() {
        readNext()
        sendNext()
    }

    func wait() -> String? {
        _ = done.wait(timeout: .now() + 60)
        lock.lock(); defer { lock.unlock() }
        return failure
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
                    + "(\(base["protocol"]!)/\(base["obfs"]!)/\(base["cipher"]!))")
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

let slot = RunnerSlot()
dialer.connect(host: targetHost, port: targetPort, queue: queue) { result in
    switch result {
    case .failure(let error):
        print("FAIL connect: \(error.localizedDescription)")
        exit(2)
    case .success(let stream):
        let runner = SSRTest(stream: stream, total: total)
        slot.set(runner)
        runner.start()
    }
}
// 回调里已经保存了 runner；主线程等它结束。
while slot.get == nil { usleep(1000) }
if let failure = slot.get!.wait() {
    print("FAIL \(failure)")
    exit(2)
}
exit(0)
