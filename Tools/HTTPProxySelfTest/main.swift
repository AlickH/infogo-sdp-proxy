// HTTP / HTTPS 代理（CONNECT）自检。
//
// 用法：
//   http-proxy-selftest --proxy <host:port> --target <host:port> --bytes <N>
//                       [--tls] [--skip-cert-verify] [--header K:V]...
//                       [--user U --pass P] [--expect-fail]
//   http-proxy-selftest --dump-request --header K:V ...
//
// 编译真实的 ne/Proxy/HTTPProxyDialer.swift + ProxyStream/ProxyTransport，
// 通过本地 CONNECT 代理连到 TCP echo：发 --bytes 字节并逐字节比对回显。
//
// 退出码：0 = 符合预期（正常打通 / --expect-fail 时确实失败）；
//         1 = 不符合预期；2 = 参数错误。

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
    func connectOver(base: ProxyStream, host: String, port: UInt16,
                     queue: DispatchQueue,
                     completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void)
    var upstreamServer: (host: String, port: UInt16)? { get }
    func udpTransport(host: String, port: UInt16,
                      queue: DispatchQueue) -> UDPFlowTransport?
}

extension ProxyDialer {
    static func supports(config: [String: String],
                         maps: [String: [String: String]] = [:]) -> Bool { true }
    func udpTransport(host: String, port: UInt16,
                      queue: DispatchQueue) -> UDPFlowTransport? { nil }
    func connectOver(base: ProxyStream, host: String, port: UInt16,
                     queue: DispatchQueue,
                     completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        completion(.failure(DialerError.badConfig("该协议不支持链式拨号")))
    }
    var upstreamServer: (host: String, port: UInt16)? { nil }
}

// ── 参数 ─────────────────────────────────────────────────────────────

func fail(_ message: String) -> Never {
    print("FAIL \(message)")
    exit(1)
}

var proxyHost = ""
var proxyPort: UInt16 = 0
var targetHost = ""
var targetPort: UInt16 = 0
var byteCount = 0
var useTLS = false
var skipVerify = false
var expectFail = false
var dumpRequest = false
var headers: [(key: String, value: String)] = []
var username = ""
var password = ""
var expectGreeting = ""

func parseHostPort(_ value: String, what: String) -> (String, UInt16) {
    let parts = value.split(separator: ":", omittingEmptySubsequences: false)
    guard parts.count == 2, let port = UInt16(parts[1]), !parts[0].isEmpty else {
        fail("\(what) 不是 host:port（\(value)）")
    }
    return (String(parts[0]), port)
}

var args = Array(CommandLine.arguments.dropFirst())
func next(_ flag: String, _ args: inout [String]) -> String {
    guard !args.isEmpty else { fail("\(flag) 缺值") }
    return args.removeFirst()
}
while !args.isEmpty {
    let flag = args.removeFirst()
    switch flag {
    case "--proxy": (proxyHost, proxyPort) = parseHostPort(next(flag, &args), what: "--proxy")
    case "--target": (targetHost, targetPort) = parseHostPort(next(flag, &args), what: "--target")
    case "--bytes": byteCount = Int(next(flag, &args)) ?? 0
    case "--tls": useTLS = true
    case "--skip-cert-verify": skipVerify = true
    case "--expect-fail": expectFail = true
    case "--dump-request": dumpRequest = true
    case "--user": username = next(flag, &args)
    case "--pass": password = next(flag, &args)
    case "--expect-greeting": expectGreeting = next(flag, &args)
    case "--header":
        let raw = next(flag, &args)
        guard let colon = raw.firstIndex(of: ":") else { fail("--header 需要 K:V") }
        let key = String(raw[..<colon]).trimmingCharacters(in: .whitespaces)
        let value = String(raw[raw.index(after: colon)...])
            .trimmingCharacters(in: .whitespaces)
        guard !key.isEmpty else { fail("--header 的 key 为空") }
        headers.append((key: key, value: value))
    default:
        fail("未知参数 \(flag)")
    }
}

let sortedHeaders = headers.sorted { $0.key < $1.key }

if dumpRequest {
    let authority = HTTPProxyDialer.authority(host: "example.com", port: 443)
    let request = HTTPProxyDialer.connectRequest(authority: authority,
                                                 username: username, password: password,
                                                 headers: sortedHeaders)
    guard let text = String(data: request, encoding: .utf8) else { fail("请求不是 UTF-8") }
    print(text, terminator: "")
    exit(0)
}

guard !proxyHost.isEmpty, proxyPort > 0 else { fail("缺少 --proxy") }
guard !targetHost.isEmpty, targetPort > 0 else { fail("缺少 --target") }
guard byteCount > 0 else { fail("缺少 --bytes") }

var config: [String: String] = [
    "server": proxyHost,
    "port": String(proxyPort),
]
if useTLS {
    config["type"] = "https"
    config["tls"] = "true"
}
if skipVerify { config["skip-cert-verify"] = "true" }
if !username.isEmpty { config["username"] = username }
if !password.isEmpty { config["password"] = password }
let maps: [String: [String: String]] = sortedHeaders.isEmpty
    ? [:] : ["headers": Dictionary(uniqueKeysWithValues: sortedHeaders.map { ($0.key, $0.value) })]

guard HTTPProxyDialer.supports(config: config, maps: maps) else {
    fail("HTTPProxyDialer.supports == false（配置被明确拒绝）")
}

let dialer = HTTPProxyDialer(name: "http-selftest", config: config, maps: maps)
let queue = DispatchQueue(label: "http-proxy.selftest", attributes: .concurrent)

// ── 拨号 + 回显比对 ──────────────────────────────────────────────────

final class HTTPProxyTest: @unchecked Sendable {
    private let dialer: ProxyDialer
    private let targetHost: String
    private let targetPort: UInt16
    private let byteCount: Int
    private let greeting: Data
    private let queue: DispatchQueue
    private let done = DispatchSemaphore(value: 0)
    private let lock = NSLock()
    private var stream: ProxyStream?
    private var received = Data()
    private var failureDescription: String?

    init(dialer: ProxyDialer, targetHost: String, targetPort: UInt16,
         byteCount: Int, greeting: Data, queue: DispatchQueue) {
        self.dialer = dialer
        self.targetHost = targetHost
        self.targetPort = targetPort
        self.byteCount = byteCount
        self.greeting = greeting
        self.queue = queue
    }

    var payload: Data {
        var data = Data(capacity: byteCount)
        for i in 0..<byteCount { data.append(UInt8(i % 251)) }
        return data
    }

    func start() {
        dialer.connect(host: targetHost, port: targetPort, queue: queue) { result in
            switch result {
            case .failure(let error):
                self.fail("拨号失败：\(error.localizedDescription)")
            case .success(let stream):
                self.stream = stream
                stream.onFailure = { [weak self] error in
                    self?.fail("流失败：\(error.localizedDescription)")
                }
                if self.greeting.isEmpty {
                    self.sendAll(stream, payload: self.payload)
                } else {
                    self.readGreeting(stream)
                }
            }
        }
    }

    /// CONNECT 成功后目标端先发数据（服务端先说话）：这段字节必须在握手阶段
    /// 读响应头时缓存下来，不能丢。这里先读校验，再发回显载荷。
    private func readGreeting(_ stream: ProxyStream) {
        stream.receive(maximumLength: greeting.count) { data, _, error in
            if let error { self.fail("读 greeting 失败：\(error.localizedDescription)"); return }
            guard let data, data == self.greeting else {
                self.fail("greeting 不一致：\(data?.count ?? -1) 字节")
                return
            }
            self.sendAll(stream, payload: self.payload)
        }
    }

    private func sendAll(_ stream: ProxyStream, payload: Data) {
        stream.send(payload) { error in
            if let error { self.fail("发送失败：\(error.localizedDescription)"); return }
            self.readLoop(stream)
        }
    }

    private func readLoop(_ stream: ProxyStream) {
        stream.receive(maximumLength: min(8192, byteCount)) { data, isDone, error in
            if let error { self.fail("接收失败：\(error.localizedDescription)"); return }
            if let data { self.lock.lock(); self.received.append(data); self.lock.unlock() }
            self.lock.lock()
            let received = self.received
            let finished = received.count >= self.byteCount
            self.lock.unlock()
            if finished {
                self.finish(received: received)
            } else if isDone {
                self.fail("对端提前关闭（收到 \(received.count)/\(self.byteCount) 字节）")
            } else {
                self.readLoop(stream)
            }
        }
    }

    private func finish(received: Data) {
        guard let stream else { fail("没有流"); return }
        stream.cancel()
        let got = Data(received.prefix(byteCount))
        if got == payload {
            self.complete(nil)
        } else {
            self.complete("回显不一致（\(got.count)/\(byteCount) 字节）")
        }
    }

    private func fail(_ description: String) {
        lock.lock()
        if failureDescription == nil { failureDescription = description }
        lock.unlock()
        stream?.cancel()
        done.signal()
    }

    private func complete(_ error: String?) {
        lock.lock()
        if failureDescription == nil { failureDescription = error }
        lock.unlock()
        done.signal()
    }

    func wait() -> String? {
        if done.wait(timeout: .now() + 20) == .timedOut {
            stream?.cancel()
            return "超时"
        }
        lock.lock(); defer { lock.unlock() }
        return failureDescription
    }
}

let test = HTTPProxyTest(dialer: dialer, targetHost: targetHost, targetPort: targetPort,
                         byteCount: byteCount,
                         greeting: Data(expectGreeting.utf8), queue: queue)
test.start()
// 等测试线程把结果写回来；wait() 在超时分支里也会 cancel。
if let description = test.wait() {
    guard expectFail else { fail(description) }
    // 负向用例：拨号/握手必须失败，且失败原因要能从输出里看到。
    print("EXPECTED-FAIL \(description)")
    exit(0)
}
if expectFail {
    // 走到这里说明拨号/回显成功了，本该失败。
    fail("--expect-fail 但连接成功")
}
print("PASS \(proxyHost):\(proxyPort) tls=\(useTLS) target=\(targetHost):\(targetPort) bytes=\(byteCount) greeting=\(expectGreeting.isEmpty ? "-" : expectGreeting)")
exit(0)
