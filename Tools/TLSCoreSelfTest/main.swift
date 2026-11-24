// 通用 TLS 修饰器自检（mTLS / ECH / pinning / name-cert-verify）。
//
// 用法见 scripts/run-tls-mtls-ech-selftest.sh。这里编译的是**生产代码**：
//   - ProxyTransport.connectStream + BoringTLSStream（BoringSSL TLS）；
//   - TrojanDialer / HTTPProxyDialer / AnyTLSDialer 的 supports() 矩阵；
//   - Trojan TLS / HTTPS 代理的真实拨号路径。
//
// 子命令：
//   raw-echo   建 TLS 流（按需走 BoringSSL）→ 发载荷 → 读回 → 逐字节比对
//   trojan     通过 TrojanDialer 连服务端 → 让服务端 CONNECT 到 echo → 回显
//   https      通过 HTTPProxyDialer（CONNECT）连 echo；默认走系统 TLS，用于回归
//   supports   supports() 接受/拒绝矩阵（不联网）
//
// 退出码：0 = 符合预期；1 = 不符合预期；2 = 参数错误。

import CommonCrypto
import Foundation
import Network

// ── 生产代码依赖的最小桩（同 Tools/HTTPProxySelfTest）────────────────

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

// ── 生产代码依赖的最小桩 ─────────────────────────────────────────────

/// SSRCFB 在 SSRDialer.swift 里（另一并行任务正在改那个文件，本自检不编它）。
/// VMess 只在 alterId>0 的旧认证路径用 CFB；这里实现同一份最小 AES-CFB，
/// 保证编译与 hack 行为一致，不用把整个 SSR 实现拖进 TLS 自检。
final class SSRCFB: @unchecked Sendable {
    private var cryptor: CCCryptorRef?

    init?(key: Data, iv: Data, encrypt: Bool) {
        guard key.count == 16 || key.count == 24 || key.count == 32,
              iv.count == 16 else { return nil }
        let operation = encrypt ? CCOperation(kCCEncrypt) : CCOperation(kCCDecrypt)
        var reference: CCCryptorRef?
        let status = key.withUnsafeBytes { keyBytes in
            iv.withUnsafeBytes { ivBytes in
                CCCryptorCreateWithMode(operation, CCMode(kCCModeCFB),
                                        CCAlgorithm(kCCAlgorithmAES),
                                        CCPadding(ccNoPadding),
                                        ivBytes.baseAddress, keyBytes.baseAddress,
                                        key.count, nil, 0, 0, 0, &reference)
            }
        }
        guard status == kCCSuccess, let reference else { return nil }
        cryptor = reference
    }

    deinit {
        if let cryptor { CCCryptorRelease(cryptor) }
    }

    func process(_ data: Data) -> Data {
        guard !data.isEmpty, let cryptor else { return Data() }
        var out = Data(count: data.count)
        var moved = 0
        let status = out.withUnsafeMutableBytes { outBytes in
            data.withUnsafeBytes { inBytes in
                CCCryptorUpdate(cryptor, inBytes.baseAddress, data.count,
                                outBytes.baseAddress, data.count, &moved)
            }
        }
        guard status == kCCSuccess else { return Data() }
        out.removeSubrange(moved..<out.count)
        return out
    }
}

/// SSRandom 在 ShadowsocksDialer.swift 里；自检只用到随机字节，这里给最小实现
/// （VLESS/VMess/WebSocket/gRPC 传输层都引用它）。
enum SSRandom {
    static func bytes(_ n: Int) -> Data {
        var rng = SystemRandomNumberGenerator()
        var out = Data(capacity: n)
        for _ in 0..<n { out.append(UInt8.random(in: .min ... .max, using: &rng)) }
        return out
    }
}

// ── 参数 ─────────────────────────────────────────────────────────────

func badArgs(_ message: String) -> Never {
    print("FAIL 参数错误：\(message)")
    exit(2)
}

func failTest(_ message: String) -> Never {
    print("FAIL \(message)")
    exit(1)
}

struct Options {
    var server = ""
    var port: UInt16 = 0
    var password = ""
    var uuid = ""
    var targetHost = ""
    var targetPort: UInt16 = 0
    var byteCount = 64
    var payloadHex = ""
    var config: [String: String] = [:]
    var maps: [String: [String: String]] = [:]
    var expectFail = ""
    var expectAnyFailure = false
    var expectECH: Bool?
    var showInfo = false
}

func parseOptions(_ args: [String]) -> Options {
    var options = Options()
    var index = 2
    while index < args.count {
        let key = args[index]
        func value() -> String {
            index += 1
            guard index < args.count else { badArgs("\(key) 缺少值") }
            return args[index]
        }
        switch key {
        case "--server": options.server = value()
        case "--port":
            guard let port = UInt16(value()) else { badArgs("--port 非数字") }
            options.port = port
        case "--password": options.password = value()
        case "--uuid": options.uuid = value()
        case "--target-host": options.targetHost = value()
        case "--target-port":
            guard let port = UInt16(value()) else { badArgs("--target-port 非数字") }
            options.targetPort = port
        case "--bytes":
            guard let n = Int(value()) else { badArgs("--bytes 非数字") }
            options.byteCount = n
        case "--payload-hex": options.payloadHex = value()
        case "--set":
            let pair = value()
            guard let eq = pair.firstIndex(of: "=") else { badArgs("--set 需要 k=v") }
            options.config[String(pair[..<eq])] = String(pair[pair.index(after: eq)...])
        case "--set-file":
            // 值 = 文件内容（测 certificate/private-key 的 PEM 文本形态）
            let pair = value()
            guard let eq = pair.firstIndex(of: "=") else { badArgs("--set-file 需要 k=path") }
            let name = String(pair[..<eq])
            let path = String(pair[pair.index(after: eq)...])
            guard let data = FileManager.default.contents(atPath: path),
                  let text = String(data: data, encoding: .utf8) else {
                badArgs("读不到 \(path)")
            }
            options.config[name] = text
        case "--set-ref":
            // 值保持路径字符串（测 certificate/private-key 的文件路径形态）
            let pair = value()
            guard let eq = pair.firstIndex(of: "=") else { badArgs("--set-ref 需要 k=path") }
            options.config[String(pair[..<eq])] = String(pair[pair.index(after: eq)...])
        case "--map":
            let pair = value()
            guard let eq = pair.firstIndex(of: "=") else { badArgs("--map 需要 map.k=v") }
            let path = String(pair[..<eq])
            let parts = path.split(separator: ".", maxSplits: 1).map(String.init)
            guard parts.count == 2 else { badArgs("--map 需要 map.k=v") }
            options.maps[parts[0], default: [:]][parts[1]] =
                String(pair[pair.index(after: eq)...])
        case "--expect-fail": options.expectFail = value()
        case "--expect-fail-any": options.expectAnyFailure = true
        case "--expect-ech":
            let v = value().lowercased()
            options.expectECH = (v == "true" || v == "1" || v == "yes")
        case "--info": options.showInfo = true
        default: badArgs("未知参数 \(key)")
        }
        index += 1
    }
    return options
}

// ── 同步等待工具 ─────────────────────────────────────────────────────

/// TLS/代理连接的结果盒（跨 @Sendable 闭包传递，用锁包住）。
final class ResultBox<Value>: @unchecked Sendable {
    private let lock = NSLock()
    private var value: Result<Value, Error>?
    func set(_ result: Result<Value, Error>) {
        lock.lock(); value = result; lock.unlock()
    }
    func get() -> Result<Value, Error>? {
        lock.lock(); defer { lock.unlock() }
        return value
    }
}

func waitFor<T>(_ box: ResultBox<T>, timeout: TimeInterval,
                what: String) -> Result<T, Error> {
    let deadline = Date().addingTimeInterval(timeout)
    while box.get() == nil {
        if Date() > deadline { failTest("\(what)超时（\(Int(timeout))s）") }
        usleep(5_000)
    }
    return box.get()!
}

/// 收满 count 字节；dev 版本用于本地自检，超时明确失败。
final class ReadBox: @unchecked Sendable {
    private let lock = NSLock()
    private var buffer = Data()
    private var finished = false
    private var failure: Error?

    func append(_ data: Data) {
        lock.lock(); buffer.append(data); lock.unlock()
    }
    func finish(_ error: Error?) {
        lock.lock(); finished = true; failure = error; lock.unlock()
    }
    func snapshot() -> (Data, Bool, Error?) {
        lock.lock(); defer { lock.unlock() }
        return (buffer, finished, failure)
    }
}

func readExactly(_ stream: ProxyStream, count: Int,
                 timeout: TimeInterval) -> Result<Data, Error> {
    let box = ReadBox()
    func step() {
        let (buffer, finished, failure) = box.snapshot()
        if let failure { box.finish(failure); return }
        if buffer.count >= count || finished { box.finish(nil); return }
        stream.receive(maximumLength: max(1, count - buffer.count)) { data, isDone, error in
            if let error { box.finish(error); return }
            if let data, !data.isEmpty { box.append(data) }
            if isDone { box.finish(nil); return }
            step()
        }
    }
    step()
    let deadline = Date().addingTimeInterval(timeout)
    while true {
        let (buffer, finished, failure) = box.snapshot()
        if let failure { return .failure(failure) }
        if buffer.count >= count { return .success(buffer) }
        if finished {
            return .failure(DialerError.transport(
                "对端提前关闭：只收到 \(buffer.count)/\(count) 字节"))
        }
        if Date() > deadline {
            return .failure(DialerError.transport("读取回显超时（\(Int(timeout))s）"))
        }
        usleep(5_000)
    }
}

func sendAndWait(_ stream: ProxyStream, _ data: Data,
                 timeout: TimeInterval) -> Error? {
    let box = ResultBox<Void>()
    stream.send(data) { error in
        if let error { box.set(.failure(error)) } else { box.set(.success(())) }
    }
    switch waitFor(box, timeout: timeout, what: "发送") {
    case .failure(let error): return error
    case .success: return nil
    }
}

/// 生成测试载荷：固定可复现（0..<n 的循环），避免随机数掩盖截断问题。
func makePayload(_ options: Options) -> Data {
    if !options.payloadHex.isEmpty {
        var data = Data()
        var index = options.payloadHex.startIndex
        while index < options.payloadHex.endIndex {
            let next = options.payloadHex.index(index, offsetBy: 2,
                                                 limitedBy: options.payloadHex.endIndex)
                ?? options.payloadHex.endIndex
            guard let byte = UInt8(options.payloadHex[index..<next], radix: 16) else {
                badArgs("--payload-hex 不是十六进制")
            }
            data.append(byte)
            index = next
        }
        return data
    }
    return Data((0..<options.byteCount).map { UInt8($0 & 0xFF) })
}

// ── TLS 协商信息输出 ─────────────────────────────────────────────────

func printTLSInfo(_ stream: ProxyStream) {
#if BORING_TLS
    guard let tls = stream as? BoringTLSStream else {
        print("TLS_BACKEND=network")
        return
    }
    print("TLS_BACKEND=boring")
    print("TLS_VERSION=\(tls.negotiatedVersion ?? "unknown")")
    print("TLS_CIPHER=\(tls.negotiatedCipher ?? "unknown")")
    print("ECH_ACCEPTED=\(tls.echAccepted ? 1 : 0)")
    if let alpn = tls.negotiatedALPN { print("TLS_ALPN=\(alpn)") }
    if let subject = tls.peerSubject { print("PEER_SUBJECT=\(subject)") }
#else
    _ = stream
    print("TLS_BACKEND=network")
#endif
}

// ── 各子命令 ─────────────────────────────────────────────────────────

func describe(_ result: Result<ProxyStream, Error>) -> String {
    switch result {
    case .success: return "成功"
    case .failure(let error): return error.localizedDescription
    }
}

func matches(_ error: Error, _ options: Options) -> Bool {
    if options.expectAnyFailure { return true }
    if options.expectFail.isEmpty { return false }
    return error.localizedDescription.contains(options.expectFail)
}

func runEcho(_ stream: ProxyStream, options: Options, label: String,
             showTLSInfo: Bool = true) -> Never {
    // 协议模式返回的是 VLESSStream/VMessStream 等包装流，看不到内层 TLS 对象，
    // 打印 TLS_BACKEND=network 会误导；这些模式靠服务端日志断言 TLS/ECH。
    if showTLSInfo { printTLSInfo(stream) }
#if BORING_TLS
    if let expectECH = options.expectECH,
       let tls = stream as? BoringTLSStream,
       tls.echAccepted != expectECH {
        stream.cancel()
        failTest("ECH_ACCEPTED=\(tls.echAccepted)，期望 \(expectECH)")
    }
#else
    if options.expectECH != nil {
        stream.cancel()
        failTest("该构建未启用 BoringTLS（-D BORING_TLS），无法验证 ECH")
    }
#endif
    // TLS 1.3 下「缺少客户端证书」这类失败可能要到握手后的第一次读写
    // 才由服务端 alert 暴露（客户端已发出 Finished），所以 --expect-fail
    // 在这里也要能命中。
    func failed(_ message: String) -> Never {
        stream.cancel()
        if options.expectAnyFailure
            || (!options.expectFail.isEmpty && message.contains(options.expectFail)) {
            print("FAILURE=\(message)")
            print("PASS 期望的失败：\(options.expectFail.isEmpty ? "任意" : options.expectFail)")
            exit(0)
        }
        failTest("回显阶段失败：\(message)")
    }
    let payload = makePayload(options)
    if let error = sendAndWait(stream, payload, timeout: 10) {
        failed(error.localizedDescription)
    }
    switch readExactly(stream, count: payload.count, timeout: 15) {
    case .failure(let error):
        failed(error.localizedDescription)
    case .success(let echo):
        if !options.expectFail.isEmpty {
            stream.cancel()
            failTest("期望失败（\(options.expectFail)）但回显成功")
        }
        stream.cancel()
        guard echo == payload else {
            failTest("回显不一致：发 \(payload.count)B，回 \(echo.count)B")
        }
        print("ECHO_BYTES=\(echo.count)")
        print("PASS \(label)")
        exit(0)
    }
}

func runCancelWrites(_ options: Options) -> Never {
    guard !options.server.isEmpty, options.port > 0 else {
        badArgs("cancel-writes 需要 --server/--port")
    }
    let tls = ProxyTLS.from(config: options.config, server: options.server,
                            maps: options.maps)
    let queue = DispatchQueue(label: "tls-core-cancel-writes")
    let box = ResultBox<ProxyStream>()
    ProxyTransport.connectStream(server: options.server, port: options.port,
                                 tls: tls, queue: queue) { result in
        box.set(result)
    }
    let result = waitFor(box, timeout: 15, what: "TLS 建连")
    guard case .success(let stream) = result else {
        failTest("cancel-writes 建连失败：\(describe(result))")
    }
    // 连续入队多条大块写后立即 cancel()：验证 writeQueue 中的所有 completion
    // 都恰好被回调一次，绝不悬挂或二次回调。
    let count = 16
    let chunk = Data(repeating: 0x5A, count: 256 * 1024)
    let lock = NSLock()
    var calls = Array(repeating: 0, count: count)
    var totalCallbacks = 0
    let sem = DispatchSemaphore(value: 0)
    for i in 0..<count {
        stream.send(chunk) { _ in
            lock.lock()
            calls[i] += 1
            totalCallbacks += 1
            let done = (totalCallbacks == count)
            lock.unlock()
            if done { sem.signal() }
        }
    }
    stream.cancel()
    guard sem.wait(timeout: .now() + 3) == .success else {
        lock.lock()
        let got = totalCallbacks
        lock.unlock()
        failTest("cancel-writes：3s 内仅收到 \(got)/\(count) 次写回调（cancel() 漏排空 writeQueue）")
    }
    Thread.sleep(forTimeInterval: 0.2)
    lock.lock()
    let snapshot = calls
    lock.unlock()
    for (idx, c) in snapshot.enumerated() where c != 1 {
        failTest("cancel-writes：send#\(idx) 回调次数 \(c) != 1")
    }
    print("PASS cancel-writes：\(count) 条排队写全部恰好回调 1 次")
    exit(0)
}

func runRawEcho(_ options: Options) -> Never {
    guard !options.server.isEmpty, options.port > 0 else {
        badArgs("raw-echo 需要 --server/--port")
    }
    let tls = ProxyTLS.from(config: options.config, server: options.server,
                            maps: options.maps)
    let queue = DispatchQueue(label: "tls-core-selftest")
    let box = ResultBox<ProxyStream>()
    ProxyTransport.connectStream(server: options.server, port: options.port,
                                 tls: tls, queue: queue) { result in
        box.set(result)
    }
    let result = waitFor(box, timeout: 15, what: "TLS 建连")
    switch result {
    case .failure(let error):
        if matches(error, options) {
            print("FAILURE=\(error.localizedDescription)")
            print("PASS 期望的失败：\(options.expectFail.isEmpty ? "任意" : options.expectFail)")
            exit(0)
        }
        failTest("建连失败：\(describe(result))")
    case .success(let stream):
        runEcho(stream, options: options, label: "raw TLS 回显 \(options.byteCount)B")
    }
}

func runTrojan(_ options: Options) -> Never {
    var config = options.config
    config["type"] = "trojan"
    guard !options.server.isEmpty, options.port > 0 else {
        badArgs("trojan 需要 --server/--port")
    }
    config["server"] = options.server
    config["port"] = "\(options.port)"
    config["password"] = options.password
    guard !options.targetHost.isEmpty, options.targetPort > 0 else {
        badArgs("trojan 需要 --target-host/--target-port")
    }
    guard TrojanDialer.supports(config: config, maps: options.maps) else {
        if !options.expectFail.isEmpty {
            print("PASS 期望的注册拒绝（supports=false）")
            exit(0)
        }
        failTest("TrojanDialer.supports 拒绝了该节点配置")
    }
    let dialer = TrojanDialer(name: "tls-core-selftest", config: config,
                              maps: options.maps)
    let queue = DispatchQueue(label: "tls-core-trojan")
    let box = ResultBox<ProxyStream>()
    dialer.connect(host: options.targetHost, port: options.targetPort,
                   queue: queue) { result in
        box.set(result)
    }
    let result = waitFor(box, timeout: 15, what: "Trojan 拨号")
    switch result {
    case .failure(let error):
        if matches(error, options) {
            print("FAILURE=\(error.localizedDescription)")
            print("PASS 期望的失败：\(options.expectFail.isEmpty ? "任意" : options.expectFail)")
            exit(0)
        }
        failTest("Trojan 拨号失败：\(describe(result))")
    case .success(let stream):
        runEcho(stream, options: options, label: "Trojan TLS 回显 \(options.byteCount)B")
    }
}

func runAnyTLS(_ options: Options) -> Never {
    var config = options.config
    config["type"] = "anytls"
    guard !options.server.isEmpty, options.port > 0 else {
        badArgs("anytls 需要 --server/--port")
    }
    config["server"] = options.server
    config["port"] = "\(options.port)"
    config["password"] = options.password
    guard !options.targetHost.isEmpty, options.targetPort > 0 else {
        badArgs("anytls 需要 --target-host/--target-port")
    }
    guard AnyTLSDialer.supports(config: config, maps: options.maps) else {
        if !options.expectFail.isEmpty || options.expectAnyFailure {
            print("PASS 期望的注册拒绝（supports=false）")
            exit(0)
        }
        failTest("AnyTLSDialer.supports 拒绝了该节点配置")
    }
    let dialer = AnyTLSDialer(name: "tls-core-selftest", config: config,
                              maps: options.maps)
    let queue = DispatchQueue(label: "tls-core-anytls")
    let box = ResultBox<ProxyStream>()
    dialer.connect(host: options.targetHost, port: options.targetPort,
                   queue: queue) { result in
        box.set(result)
    }
    let result = waitFor(box, timeout: 15, what: "AnyTLS 拨号")
    switch result {
    case .failure(let error):
        if matches(error, options) {
            print("FAILURE=\(error.localizedDescription)")
            print("PASS 期望的失败：\(options.expectFail.isEmpty ? "任意" : options.expectFail)")
            exit(0)
        }
        failTest("AnyTLS 拨号失败：\(describe(result))")
    case .success(let stream):
        runEcho(stream, options: options, label: "AnyTLS TLS 回显 \(options.byteCount)B")
    }
}

/// 通过某个真实拨号器连到目标 → 发载荷 → 读回显。
func runThroughDialer(_ dialer: ProxyDialer, options: Options,
                      label: String) -> Never {
    guard !options.targetHost.isEmpty, options.targetPort > 0 else {
        badArgs("\(label) 需要 --target-host/--target-port")
    }
    let queue = DispatchQueue(label: "tls-core-\(label)")
    let box = ResultBox<ProxyStream>()
    dialer.connect(host: options.targetHost, port: options.targetPort,
                   queue: queue) { result in
        box.set(result)
    }
    let result = waitFor(box, timeout: 15, what: "\(label) 拨号")
    switch result {
    case .failure(let error):
        if matches(error, options) {
            print("FAILURE=\(error.localizedDescription)")
            print("PASS 期望的失败：\(options.expectFail.isEmpty ? "任意" : options.expectFail)")
            exit(0)
        }
        failTest("\(label) 拨号失败：\(describe(result))")
    case .success(let stream):
        runEcho(stream, options: options, label: "\(label) 回显 \(options.byteCount)B",
                showTLSInfo: false)
    }
}

func runVLESS(_ options: Options) -> Never {
    var config = options.config
    config["type"] = "vless"
    guard !options.server.isEmpty, options.port > 0 else {
        badArgs("vless 需要 --server/--port")
    }
    config["server"] = options.server
    config["port"] = "\(options.port)"
    config["uuid"] = options.uuid
    guard VLESSDialer.supports(config: config, maps: options.maps) else {
        if !options.expectFail.isEmpty || options.expectAnyFailure {
            print("PASS 期望的注册拒绝（supports=false）")
            exit(0)
        }
        failTest("VLESSDialer.supports 拒绝了该节点配置")
    }
    let dialer = VLESSDialer(name: "tls-core-selftest", config: config,
                             maps: options.maps)
    runThroughDialer(dialer, options: options, label: "VLESS")
}

func runVMess(_ options: Options) -> Never {
    var config = options.config
    config["type"] = "vmess"
    guard !options.server.isEmpty, options.port > 0 else {
        badArgs("vmess 需要 --server/--port")
    }
    config["server"] = options.server
    config["port"] = "\(options.port)"
    config["uuid"] = options.uuid
    guard VMessDialer.supports(config: config, maps: options.maps) else {
        if !options.expectFail.isEmpty || options.expectAnyFailure {
            print("PASS 期望的注册拒绝（supports=false）")
            exit(0)
        }
        failTest("VMessDialer.supports 拒绝了该节点配置")
    }
    let dialer = VMessDialer(name: "tls-core-selftest", config: config,
                             maps: options.maps)
    runThroughDialer(dialer, options: options, label: "VMess")
}

/// VMess UDP（CommandUDP 或 xudp）探针：取真实 `udpTransport` 发一条数据报、
/// 校验回包载荷。用来确认 REALITY/ShadowTLS 的底层流复用到 UDP 路径后仍工作
/// （udpTransport 与 TCP 共用 `openTunnel`）。
func runVMessUDP(_ options: Options) -> Never {
    var config = options.config
    config["type"] = "vmess"
    guard !options.server.isEmpty, options.port > 0 else {
        badArgs("vmess-udp 需要 --server/--port")
    }
    config["server"] = options.server
    config["port"] = "\(options.port)"
    config["uuid"] = options.uuid
    guard !options.targetHost.isEmpty, options.targetPort > 0 else {
        badArgs("vmess-udp 需要 --target-host/--target-port")
    }
    guard VMessDialer.supports(config: config, maps: options.maps) else {
        if !options.expectFail.isEmpty || options.expectAnyFailure {
            print("PASS 期望的注册拒绝（supports=false）")
            exit(0)
        }
        failTest("VMessDialer.supports 拒绝了该节点配置")
    }
    let dialer = VMessDialer(name: "tls-core-selftest", config: config,
                             maps: options.maps)
    let queue = DispatchQueue(label: "tls-core-vmess-udp")
    guard let udp = dialer.udpTransport(host: options.targetHost,
                                        port: options.targetPort,
                                        queue: queue) else {
        if options.expectAnyFailure || !options.expectFail.isEmpty {
            print("FAILURE=udpTransport 返回 nil")
            print("PASS 期望的失败")
            exit(0)
        }
        failTest("udpTransport 返回 nil")
    }
    defer { udp.close() }
    let payload = makePayload(options)
    if let error = udp.send(payload, host: options.targetHost,
                            port: options.targetPort) {
        failTest("UDP 发送失败：\(error.localizedDescription)")
    }
    let semaphore = DispatchSemaphore(value: 0)
    let box = UDPReplyBox()
    DispatchQueue.global().async {
        box.reply = udp.receive()
        semaphore.signal()
    }
    if semaphore.wait(timeout: .now() + 15) != .success {
        failTest("UDP 回包超时")
    }
    guard let reply = box.reply else { failTest("UDP 没有回包") }
    guard reply.payload == payload else {
        failTest("UDP 回包 \(reply.payload.count)B 与发送 \(payload.count)B 不一致")
    }
    print("PASS VMess UDP echo \(payload.count)B（回包地址 \(reply.address)）")
    exit(0)
}

final class UDPReplyBox: @unchecked Sendable {
    var reply: (payload: Data, address: String)?
}

func runHTTPS(_ options: Options) -> Never {
    var config = options.config
    config["type"] = "https"
    guard !options.server.isEmpty, options.port > 0 else {
        badArgs("https 需要 --server/--port")
    }
    config["server"] = options.server
    config["port"] = "\(options.port)"
    guard !options.targetHost.isEmpty, options.targetPort > 0 else {
        badArgs("https 需要 --target-host/--target-port")
    }
    guard HTTPProxyDialer.supports(config: config, maps: options.maps) else {
        if !options.expectFail.isEmpty {
            print("PASS 期望的注册拒绝（supports=false）")
            exit(0)
        }
        failTest("HTTPProxyDialer.supports 拒绝了该节点配置")
    }
    let dialer = HTTPProxyDialer(name: "tls-core-selftest", config: config,
                                 maps: options.maps)
    let queue = DispatchQueue(label: "tls-core-https")
    let box = ResultBox<ProxyStream>()
    dialer.connect(host: options.targetHost, port: options.targetPort,
                   queue: queue) { result in
        box.set(result)
    }
    let result = waitFor(box, timeout: 15, what: "HTTPS 代理 CONNECT")
    switch result {
    case .failure(let error):
        if matches(error, options) {
            print("FAILURE=\(error.localizedDescription)")
            print("PASS 期望的失败：\(options.expectFail.isEmpty ? "任意" : options.expectFail)")
            exit(0)
        }
        failTest("HTTPS 代理失败：\(describe(result))")
    case .success(let stream):
        runEcho(stream, options: options, label: "HTTPS 代理 TLS 路径回显")
    }
}

// ── supports() 矩阵 ──────────────────────────────────────────────────

func runSupports() -> Never {
    var failures = 0
    func check(_ label: String, _ actual: Bool, _ expected: Bool) {
        if actual == expected {
            print("PASS supports \(label) -> \(actual)")
        } else {
            print("FAIL supports \(label) -> \(actual)（期望 \(expected)）")
            failures += 1
        }
    }
    let pem = "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n"
    let keyPEM = "-----BEGIN PRIVATE KEY-----\nTEST\n-----END PRIVATE KEY-----\n"
    // 只验证 base64 解析（真正的 ECHConfigList 内容由握手期 BoringSSL 校验）。
    let echConfig: [String: String] = [
        "enable": "true",
        "config": "AAECAwQFBgcICQ==",
    ]
    // ShadowTLS v3 的合法配置：host = 掩蔽站点 SNI，version 只支持 3。
    let shadowMaps: [String: [String: String]] = ["shadow-tls-opts": [
        "host": "mask.example.com", "password": "st-pass", "version": "3",
    ]]
    // REALITY：public-key 是 32 字节 base64url（43 个 A 解出 32 个 0 字节）。
    let realityMaps: [String: [String: String]] = ["reality-opts": [
        "public-key": String(repeating: "A", count: 43), "short-id": "0123",
    ]]
    let base: [String: String] = ["server": "example.com", "port": "443",
                                  "password": "x"]

    // Trojan
    check("trojan 基础", TrojanDialer.supports(config: base, maps: [:]), true)
    check("trojan mTLS", TrojanDialer.supports(
        config: base.merging(["certificate": pem, "private-key": keyPEM]) { _, b in b },
        maps: [:]), true)
    check("trojan ech-opts", TrojanDialer.supports(
        config: base, maps: ["ech-opts": echConfig]), true)
    check("trojan fingerprint", TrojanDialer.supports(
        config: base.merging(["fingerprint": String(repeating: "ab", count: 32)]) { _, b in b },
        maps: [:]), true)
    check("trojan name-cert-verify", TrojanDialer.supports(
        config: base.merging(["name-cert-verify": "example.com"]) { _, b in b },
        maps: [:]), true)
    check("trojan 只有 certificate", TrojanDialer.supports(
        config: base.merging(["certificate": pem]) { _, b in b }, maps: [:]), false)
    check("trojan ech 缺 config", TrojanDialer.supports(
        config: base, maps: ["ech-opts": ["enable": "true"]]), false)
    check("trojan ech query-server-name", TrojanDialer.supports(
        config: base, maps: ["ech-opts": echConfig.merging(
            ["query-server-name": "example.com"]) { a, _ in a }]), false)
    check("trojan fingerprint=chrome", TrojanDialer.supports(
        config: base.merging(["fingerprint": "chrome"]) { _, b in b }, maps: [:]), false)
    check("trojan mTLS + REALITY", TrojanDialer.supports(
        config: base.merging([
            "certificate": pem, "private-key": keyPEM,
            "reality": "true",
        ]) { _, b in b },
        maps: ["reality-opts": ["public-key": String(repeating: "A", count: 43),
                                "short-id": "0123"]]), false)
    check("trojan mTLS + quic", TrojanDialer.supports(
        config: base.merging([
            "certificate": pem, "private-key": keyPEM, "network": "quic",
        ]) { _, b in b },
        maps: [:]), false)
    check("trojan shadow-tls v3", TrojanDialer.supports(
        config: base, maps: shadowMaps), true)
    check("trojan shadow-tls 缺 version", TrojanDialer.supports(
        config: base, maps: ["shadow-tls-opts": ["password": "x"]]), false)
    check("trojan shadow-tls version=2", TrojanDialer.supports(
        config: base, maps: ["shadow-tls-opts": [
            "password": "x", "version": "2"]]), false)
    check("trojan shadow-tls + mTLS", TrojanDialer.supports(
        config: base.merging(["certificate": pem, "private-key": keyPEM]) { _, b in b },
        maps: shadowMaps), false)
    check("trojan shadow-tls + REALITY", TrojanDialer.supports(
        config: base, maps: shadowMaps.merging(realityMaps) { a, _ in a }), false)
    check("trojan shadow-tls + quic", TrojanDialer.supports(
        config: base.merging(["network": "quic"]) { _, b in b }, maps: shadowMaps), false)
    check("trojan shadow-tls + interface-name", TrojanDialer.supports(
        config: base.merging(["interface-name": "lo0"]) { _, b in b },
        maps: shadowMaps), false)
    check("trojan shadow-tls + gRPC 连接池", TrojanDialer.supports(
        config: base.merging(["network": "grpc"]) { _, b in b },
        maps: shadowMaps.merging(["grpc-opts": [
            "max-connections": "2", "min-streams": "1", "max-streams": "4",
        ]]) { a, _ in a }), false)
    check("trojan mux", TrojanDialer.supports(
        config: base.merging(["mux": "true"]) { _, b in b }, maps: [:]), false)

    // AnyTLS
    let anyBase: [String: String] = ["server": "example.com", "port": "443",
                                     "password": "x"]
    check("anytls 基础", AnyTLSDialer.supports(config: anyBase, maps: [:]), true)
    check("anytls mTLS", AnyTLSDialer.supports(
        config: anyBase.merging(["certificate": pem, "private-key": keyPEM]) { _, b in b },
        maps: [:]), true)
    check("anytls ech-opts", AnyTLSDialer.supports(
        config: anyBase, maps: ["ech-opts": echConfig]), true)
    check("anytls REALITY", AnyTLSDialer.supports(
        config: anyBase, maps: ["reality-opts": ["public-key": "x"]]), false)
    check("anytls client-fingerprint=chrome", AnyTLSDialer.supports(
        config: anyBase.merging(["client-fingerprint": "chrome"]) { _, b in b },
        maps: [:]), true)
    check("anytls client-fingerprint=firefox 拒绝", AnyTLSDialer.supports(
        config: anyBase.merging(["client-fingerprint": "firefox"]) { _, b in b },
        maps: [:]), false)
    check("anytls client-metadata", AnyTLSDialer.supports(
        config: anyBase.merging(["client-metadata": "x"]) { _, b in b },
        maps: [:]), false)
    check("anytls shadow-tls v3", AnyTLSDialer.supports(
        config: anyBase, maps: shadowMaps), true)
    check("anytls shadow-tls 缺 version", AnyTLSDialer.supports(
        config: anyBase, maps: ["shadow-tls-opts": ["password": "x"]]), false)
    check("anytls shadow-tls + mTLS", AnyTLSDialer.supports(
        config: anyBase.merging(["certificate": pem, "private-key": keyPEM]) { _, b in b },
        maps: shadowMaps), false)
    check("anytls flat shadow-tls=true（平铺形态未实现）", AnyTLSDialer.supports(
        config: anyBase.merging(["shadow-tls": "true"]) { _, b in b }, maps: [:]), false)

    // VLESS / VMess（TLS 修饰器只对 tls: true 的链路生效）
    let vlessBase: [String: String] = ["type": "vless", "server": "example.com",
                                       "port": "443", "tls": "true",
                                       "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811"]
    check("vless 基础", VLESSDialer.supports(config: vlessBase, maps: [:]), true)
    check("vless mTLS", VLESSDialer.supports(
        config: vlessBase.merging(["certificate": pem, "private-key": keyPEM]) { _, b in b },
        maps: [:]), true)
    check("vless ech-opts", VLESSDialer.supports(
        config: vlessBase, maps: ["ech-opts": echConfig]), true)
    check("vless pinning", VLESSDialer.supports(
        config: vlessBase.merging(
            ["fingerprint": String(repeating: "ab", count: 32)]) { _, b in b },
        maps: [:]), true)
    var vlessNoTLS = vlessBase
    vlessNoTLS["tls"] = "false"
    check("vless mTLS 但 tls=false", VLESSDialer.supports(
        config: vlessNoTLS.merging(["certificate": pem, "private-key": keyPEM]) { _, b in b },
        maps: [:]), false)
    check("vless REALITY + mTLS", VLESSDialer.supports(
        config: vlessBase.merging([
            "certificate": pem, "private-key": keyPEM,
            "reality": "true",
        ]) { _, b in b },
        maps: ["reality-opts": ["public-key": String(repeating: "A", count: 43),
                                "short-id": "0123"]]), false)
    check("vless ech query-server-name", VLESSDialer.supports(
        config: vlessBase, maps: ["ech-opts": echConfig.merging(
            ["query-server-name": "example.com"]) { a, _ in a }]), false)
    check("vless shadow-tls v3", VLESSDialer.supports(
        config: vlessBase, maps: shadowMaps), true)
    check("vless shadow-tls 但 tls=false", VLESSDialer.supports(
        config: vlessNoTLS, maps: shadowMaps), false)
    check("vless shadow-tls + vision", VLESSDialer.supports(
        config: vlessBase.merging(["flow": "xtls-rprx-vision"]) { _, b in b },
        maps: shadowMaps), false)
    check("vless shadow-tls + REALITY", VLESSDialer.supports(
        config: vlessBase, maps: shadowMaps.merging(realityMaps) { a, _ in a }), false)
    check("vless shadow-tls + mTLS", VLESSDialer.supports(
        config: vlessBase.merging(["certificate": pem, "private-key": keyPEM]) { _, b in b },
        maps: shadowMaps), false)
    check("vless shadow-tls + xhttp", VLESSDialer.supports(
        config: vlessBase.merging(["network": "xhttp"]) { _, b in b },
        maps: shadowMaps), false)
    check("vless shadow-tls + gRPC 连接池", VLESSDialer.supports(
        config: vlessBase.merging(["network": "grpc"]) { _, b in b },
        maps: shadowMaps.merging(["grpc-opts": [
            "max-connections": "2", "min-streams": "1", "max-streams": "4",
        ]]) { a, _ in a }), false)
    check("vless shadow-tls 缺 password", VLESSDialer.supports(
        config: vlessBase, maps: ["shadow-tls-opts": [
            "host": "mask.example.com", "version": "3"]]), false)

    let vmessBase: [String: String] = ["type": "vmess", "server": "example.com",
                                       "port": "443", "tls": "true",
                                       "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811"]
    check("vmess 基础", VMessDialer.supports(config: vmessBase, maps: [:]), true)
    check("vmess mTLS", VMessDialer.supports(
        config: vmessBase.merging(["certificate": pem, "private-key": keyPEM]) { _, b in b },
        maps: [:]), true)
    check("vmess ech-opts", VMessDialer.supports(
        config: vmessBase, maps: ["ech-opts": echConfig]), true)
    var vmessNoTLS = vmessBase
    vmessNoTLS["tls"] = "false"
    check("vmess ech 但 tls=false", VMessDialer.supports(
        config: vmessNoTLS, maps: ["ech-opts": echConfig]), false)
    check("vmess shadow-tls v3", VMessDialer.supports(
        config: vmessBase, maps: shadowMaps), true)
    check("vmess shadow-tls 但 tls=false", VMessDialer.supports(
        config: vmessNoTLS, maps: shadowMaps), false)
    check("vmess shadow-tls + REALITY", VMessDialer.supports(
        config: vmessBase, maps: shadowMaps.merging(realityMaps) { a, _ in a }), false)
    check("vmess shadow-tls + gRPC 连接池", VMessDialer.supports(
        config: vmessBase.merging(["network": "grpc"]) { _, b in b },
        maps: shadowMaps.merging(["grpc-opts": [
            "max-connections": "2", "min-streams": "1", "max-streams": "4",
        ]]) { a, _ in a }), false)
    check("vmess REALITY 参数非法（public-key 长度错）", VMessDialer.supports(
        config: vmessBase, maps: ["reality-opts": ["public-key": "x"]]), false)
    check("vmess REALITY tcp", VMessDialer.supports(
        config: vmessBase, maps: realityMaps), true)
    check("vmess REALITY + ws", VMessDialer.supports(
        config: vmessBase.merging(["network": "ws"]) { _, b in b },
        maps: realityMaps), false)
    check("vmess REALITY + grpc", VMessDialer.supports(
        config: vmessBase.merging(["network": "grpc"]) { _, b in b },
        maps: realityMaps), false)
    check("vmess REALITY + httpupgrade", VMessDialer.supports(
        config: vmessBase.merging(["network": "httpupgrade"]) { _, b in b },
        maps: realityMaps), false)
    check("vmess REALITY + mTLS", VMessDialer.supports(
        config: vmessBase.merging(["certificate": pem, "private-key": keyPEM]) { _, b in b },
        maps: realityMaps), false)
    check("vmess REALITY + client-fingerprint=chrome", VMessDialer.supports(
        config: vmessBase.merging(["client-fingerprint": "chrome"]) { _, b in b },
        maps: realityMaps), true)
    check("vmess REALITY + client-fingerprint=safari", VMessDialer.supports(
        config: vmessBase.merging(["client-fingerprint": "safari"]) { _, b in b },
        maps: realityMaps), false)

    // HTTP / HTTPS
    let httpsBase: [String: String] = ["type": "https", "server": "example.com",
                                       "port": "443"]
    var httpBase = httpsBase
    httpBase["type"] = "http"
    check("https mTLS", HTTPProxyDialer.supports(
        config: httpsBase.merging(["certificate": pem, "private-key": keyPEM]) { _, b in b },
        maps: [:]), true)
    check("https ech-opts", HTTPProxyDialer.supports(
        config: httpsBase, maps: ["ech-opts": echConfig]), true)
    check("https pinning", HTTPProxyDialer.supports(
        config: httpsBase.merging(
            ["fingerprint": String(repeating: "ab", count: 32)]) { _, b in b },
        maps: [:]), true)
    check("http + mTLS（明文代理没有 TLS）", HTTPProxyDialer.supports(
        config: httpBase.merging(["certificate": pem, "private-key": keyPEM]) { _, b in b },
        maps: [:]), false)
    check("http 基础", HTTPProxyDialer.supports(config: httpBase, maps: [:]), true)
    check("https mux", HTTPProxyDialer.supports(
        config: httpsBase.merging(["mux": "true"]) { _, b in b }, maps: [:]), false)

    if failures > 0 {
        failTest("supports 矩阵有 \(failures) 项不符合预期")
    }
    print("PASS supports 矩阵")
    exit(0)
}

// ── 入口 ─────────────────────────────────────────────────────────────

let arguments = CommandLine.arguments
guard arguments.count >= 2 else {
    badArgs("用法：TLSCoreSelfTest <raw-echo|trojan|anytls|vless|vmess|vmess-udp|https|supports> [参数]")
}
let mode = arguments[1]
if mode == "supports" { runSupports() }
let options = parseOptions(arguments)
switch mode {
case "raw-echo": runRawEcho(options)
case "cancel-writes": runCancelWrites(options)
case "trojan": runTrojan(options)
case "https": runHTTPS(options)
case "anytls": runAnyTLS(options)
case "vless": runVLESS(options)
case "vmess": runVMess(options)
case "vmess-udp": runVMessUDP(options)
default: badArgs("未知子命令 \(mode)")
}
