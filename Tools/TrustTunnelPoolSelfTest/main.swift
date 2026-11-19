import Foundation
import Network

/// TrustTunnel（H2/H3）pool / health / 并发 / 半关闭压测探针。
///
/// 与 Tools/ProxyProbe 一样，编译时把整个 ne/Proxy 源清单链进来，因此直接驱动
/// 生产 TrustTunnelDialer（DialerRegistry 注册 → connect）；health 用例另外用
/// 同一份生产 H2/H3 客户端栈对服务端 `_check` 地址做并发探测（信任根的接线与
/// 拨号器内部 health-check 完全一致）。
///
/// 用法（参数与 Clash 节点字段同名，值进 fields）：
///     ttpools --action concurrent --count 200 --payload 1024 \
///             --server 1.2.3.4 --port 18448 --quic true --sni a.example.com \
///             --username u --password p --skip-cert-verify false \
///             --target-host 1.2.3.4 --target-port 18449
/// 退出码：0 = 当前 action 全部断言通过；1 = 有失败。
setvbuf(stdout, nil, _IONBF, 0)

/// 流引用盒子：Operation 的完成回调在 init 期间捕获，不能直接引用 self。
final class PoolStreamBox: @unchecked Sendable {
    var stream: ProxyStream?
}

/// 负向用例的失败原因盒子（Operation 回调不能直接引用未初始化完的 self）。
final class DetailBox: @unchecked Sendable {
    var text = ""
}

/// 探针内部失败原因（Result 的 Failure 必须 conform Error）。
struct ProbeError: Error, CustomStringConvertible {
    let message: String
    var description: String { message }
    init(_ message: String) { self.message = message }
}

// MARK: - 参数

var fields: [String: String] = [:]
var action = ""
var count = 200
var badCount = 30
var payloadBytes = 1024
var holdSeconds = 8.0
var waves = 3
var longSeconds = 23.0
var opTimeout = 30.0
var targetHost = ""
var targetPort: UInt16 = 0
var badHost = ""
var badPort: UInt16 = 0

func fail(_ msg: String) -> Never {
    print("FAIL \(msg)")
    exit(1)
}

var argv = Array(CommandLine.arguments.dropFirst())
func next(_ flag: String) -> String {
    guard !argv.isEmpty else { fail("\(flag) 缺值") }
    return argv.removeFirst()
}
while !argv.isEmpty {
    let flag = argv.removeFirst()
    switch flag {
    case "--action": action = next(flag)
    case "--count": count = Int(next(flag)) ?? count
    case "--bad-count": badCount = Int(next(flag)) ?? badCount
    case "--payload": payloadBytes = Int(next(flag)) ?? payloadBytes
    case "--hold": holdSeconds = Double(next(flag)) ?? holdSeconds
    case "--waves": waves = Int(next(flag)) ?? waves
    case "--long-seconds": longSeconds = Double(next(flag)) ?? longSeconds
    case "--timeout": opTimeout = Double(next(flag)) ?? opTimeout
    case "--target-host": targetHost = next(flag)
    case "--target-port": targetPort = UInt16(next(flag)) ?? 0
    case "--bad-host": badHost = next(flag)
    case "--bad-port": badPort = UInt16(next(flag)) ?? 0
    default:
        guard flag.hasPrefix("--") else { fail("未知参数 \(flag)") }
        fields[String(flag.dropFirst(2))] = next(flag)
    }
}
guard !action.isEmpty else { fail("需要 --action") }
guard let server = fields["server"], !server.isEmpty else { fail("需要 --server") }
guard let portText = fields["port"], let serverPort = UInt16(portText), serverPort > 0 else {
    fail("需要有效的 --port")
}
if action != "health" {
    guard !targetHost.isEmpty, targetPort > 0 else { fail("需要 --target-host/--target-port") }
}

/// 拨号器回调只弱引用操作对象；用例进行中必须由本进程强持有一份，
/// 否则 init 返回后立即释放、group.leave 永不触发。
var keepAlive: [AnyObject] = []

let quic = fields.bool("quic")
let queue = DispatchQueue(label: "tt.pool.run")
let opQueue = DispatchQueue(label: "tt.pool.op")
let workQueue = DispatchQueue(label: "tt.pool.work", attributes: .concurrent)

func nowMs() -> Double { ProcessInfo.processInfo.systemUptime * 1000 }
func deterministicPayload(_ n: Int) -> Data {
    Data((0..<n).map { UInt8(($0 &* 31 &+ 7) & 0xFF) })
}
func percentile(_ sorted: [Double], _ fraction: Double) -> Double {
    guard !sorted.isEmpty else { return 0 }
    let idx = min(sorted.count - 1, max(0, Int((Double(sorted.count - 1) * fraction).rounded())))
    return sorted[idx]
}
func rssKB() -> Int {
    var usage = rusage()
    getrusage(RUSAGE_SELF, &usage)
    #if os(macOS)
    return Int(usage.ru_maxrss / 1024)
    #else
    return Int(usage.ru_maxrss)
    #endif
}
func fdCount() -> Int {
    (try? FileManager.default.contentsOfDirectory(atPath: "/dev/fd").count) ?? -1
}
/// 本进程到 endpoint 的 TCP established / UDP socket 数（观察池语义用）。
///
/// 直接遍历自己的 fd 用 getpeername 判断对端端口：不 fork 子进程、不受 lsof/netstat
/// 对 connected UDP socket 的可见性差异影响。
func socketCounts(remotePort: UInt16) -> (tcp: Int, udp: Int) {
    var tcp = 0
    var udp = 0
    let limit = min(Int(getdtablesize()), 4096)
    for descriptor in 0..<limit {
        let fd = Int32(descriptor)
        var socketType: Int32 = 0
        var typeLength = socklen_t(MemoryLayout<Int32>.size)
        guard getsockopt(fd, SOL_SOCKET, SO_TYPE, &socketType, &typeLength) == 0 else {
            continue
        }
        guard socketType == SOCK_STREAM || socketType == SOCK_DGRAM else { continue }
        var storage = sockaddr_storage()
        var addressLength = socklen_t(MemoryLayout<sockaddr_storage>.size)
        let peerResult = withUnsafeMutablePointer(to: &storage) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { address in
                getpeername(fd, address, &addressLength)
            }
        }
        guard peerResult == 0 else { continue }
        var peerPort: UInt16 = 0
        if storage.ss_family == sa_family_t(AF_INET) {
            withUnsafePointer(to: &storage) { pointer in
                pointer.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { address in
                    peerPort = UInt16(bigEndian: address.pointee.sin_port)
                }
            }
        } else if storage.ss_family == sa_family_t(AF_INET6) {
            withUnsafePointer(to: &storage) { pointer in
                pointer.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { address in
                    peerPort = UInt16(bigEndian: address.pointee.sin6_port)
                }
            }
        }
        guard peerPort == remotePort else { continue }
        if socketType == SOCK_STREAM { tcp += 1 } else { udp += 1 }
    }
    return (tcp, udp)
}

// MARK: - 统计

final class Stats: @unchecked Sendable {
    private let lock = NSLock()
    private(set) var success = 0
    private(set) var failure = 0
    private var latencies: [Double] = []
    private var errors: [String] = []

    func record(ok: Bool, latency: Double = 0, error: String = "") {
        lock.lock(); defer { lock.unlock() }
        if ok {
            success += 1
            latencies.append(latency)
        } else {
            failure += 1
            if errors.count < 8 { errors.append(error) }
        }
    }
    var summary: (success: Int, failure: Int, p50: Double, p95: Double,
                  max: Double, errors: [String]) {
        lock.lock(); defer { lock.unlock() }
        let sorted = latencies.sorted()
        return (success, failure, percentile(sorted, 0.50),
                percentile(sorted, 0.95), sorted.last ?? 0, errors)
    }
    var failureCount: Int { lock.lock(); defer { lock.unlock() }; return failure }
    var successCount: Int { lock.lock(); defer { lock.unlock() }; return success }
}

/// 「完成恰好一次」的一次性操作基类：超时/成功/失败三选一。
final class Operation: @unchecked Sendable {
    private let once = OnceFlag()
    private let started = nowMs()
    private let completion: (Result<Double, ProbeError>) -> Void
    private var timeoutItem: DispatchWorkItem?
    private(set) var cancelled = false

    init(timeout: Double,
         completion: @escaping (Result<Double, ProbeError>) -> Void) {
        self.completion = completion
        let item = DispatchWorkItem { [weak self] in
            self?.finish(.failure(ProbeError("超时（\(Int(timeout))s）")))
        }
        timeoutItem = item
        opQueue.asyncAfter(deadline: .now() + timeout, execute: item)
    }

    func succeed() { finish(.success(nowMs() - started)) }
    func fail(_ message: String) { finish(.failure(ProbeError(message))) }
    func cancel() {
        once.fire()
        timeoutItem?.cancel()
        cancelled = true
    }
    private func finish(_ result: Result<Double, ProbeError>) {
        guard once.fire() else { return }
        timeoutItem?.cancel()
        completion(result)
    }
}

// MARK: - 拨号器

func makeDialer() -> ProxyDialer {
    guard DialerRegistry.shared.register(policy: "pool-selftest",
                                         type: "trusttunnel", config: fields) else {
        var reason = ""
        if let rejection = DialerRegistry.shared.registrationError(for: "pool-selftest") {
            reason = "（\(rejection)）"
        }
        fail("trusttunnel 节点注册失败\(reason)")
    }
    guard let dialer = DialerRegistry.shared.dialer(for: "pool-selftest") else {
        fail("没有 trusttunnel 原生拨号器")
    }
    return dialer
}

// MARK: - 单条 CONNECT + 回显

final class EchoOperation: @unchecked Sendable {
    private let dialer: ProxyDialer
    private let payload: Data
    private let operation: Operation
    private let completion: (Result<Double, ProbeError>) -> Void
    private let box = PoolStreamBox()
    private var received = Data()

    init(dialer: ProxyDialer, host: String, port: UInt16, payload: Data,
         timeout: Double,
         completion: @escaping (Result<Double, ProbeError>) -> Void) {
        self.dialer = dialer
        self.payload = payload
        self.completion = completion
        let box = self.box
        self.operation = Operation(timeout: timeout) { result in
            box.stream?.cancel()
            switch result {
            case .success(let ms): completion(.success(ms))
            case .failure(let message): completion(.failure(message))
            }
        }
        dialer.connect(host: host, port: port, queue: opQueue) { [weak self] result in
            guard let self else { return }
            switch result {
            case .failure(let error):
                self.operation.fail("拨号失败：\(error.localizedDescription)")
            case .success(let stream):
                guard !self.operation.cancelled else { stream.cancel(); return }
                self.box.stream = stream
                stream.onFailure = { [weak self] error in
                    self?.operation.fail("连接失败：\(error.localizedDescription)")
                }
                stream.send(payload) { [weak self] error in
                    guard let self else { return }
                    if let error {
                        self.operation.fail("发送失败：\(error.localizedDescription)")
                        return
                    }
                    self.readMore()
                }
            }
        }
    }

    private func readMore() {
        box.stream?.receive(maximumLength: 64 * 1024) { [weak self] data, isDone, error in
            guard let self else { return }
            if let error {
                self.operation.fail("读取失败：\(error.localizedDescription)")
                return
            }
            if let data { self.received.append(data) }
            if self.received.count >= self.payload.count {
                if Data(self.received.prefix(self.payload.count)) == self.payload {
                    self.operation.succeed()
                } else {
                    self.operation.fail("回显内容不一致")
                }
                return
            }
            if isDone {
                self.operation.fail("回显不完整：收到 \(self.received.count)/\(self.payload.count) 字节")
            } else {
                self.readMore()
            }
        }
    }
}

/// 期望失败的负向操作（混合失败隔离）。
///
/// TrustTunnel 服务端对不可达目标的处理与协议有关：H2 可能直接回 502（CONNECT 失败），
/// H3 可能先回 200 再关流。因此「失败」允许出现在拨号阶段或拨号之后（EOF/流错误），
/// 只要没有拿回真实回显且原因明确。
final class NegativeOperation: @unchecked Sendable {
    private let operation: Operation
    private let box = PoolStreamBox()
    private let detail = DetailBox()
    private var received = Data()

    init(dialer: ProxyDialer, host: String, port: UInt16, timeout: Double,
         completion: @escaping (Bool, String) -> Void) {
        let box = self.box
        let detail = self.detail
        self.operation = Operation(timeout: timeout) { result in
            box.stream?.cancel()
            switch result {
            case .success:
                completion(true, detail.text.isEmpty ? "拨号/流被拒绝" : detail.text)
            case .failure(let error):
                completion(false, error.description)
            }
        }
        dialer.connect(host: host, port: port, queue: opQueue) { [weak self] result in
            guard let self else { return }
            switch result {
            case .failure(let error):
                self.detail.text = "拨号失败：\(error.localizedDescription)"
                self.operation.succeed()
            case .success(let stream):
                self.box.stream = stream
                stream.onFailure = { [weak self] error in
                    guard let self else { return }
                    self.detail.text = "连接失败：\(error.localizedDescription)"
                    self.operation.succeed()
                }
                stream.send(Data("unreachable-probe".utf8)) { [weak self] error in
                    guard let self else { return }
                    if let error {
                        self.detail.text = "发送失败：\(error.localizedDescription)"
                        self.operation.succeed()
                    } else {
                        self.read()
                    }
                }
            }
        }
    }

    private func read() {
        box.stream?.receive(maximumLength: 4096) { [weak self] data, isDone, error in
            guard let self else { return }
            if let error {
                self.detail.text = "读取失败：\(error.localizedDescription)"
                self.operation.succeed()
                return
            }
            if let data, !data.isEmpty {
                self.received.append(data)
                self.operation.fail("目标不可达却收到 \(data.count) 字节回显")
                return
            }
            if isDone {
                self.detail.text = "CONNECT 后流被对端关闭（EOF）"
                self.operation.succeed()
            } else {
                self.read()
            }
        }
    }
}

// MARK: - health `_check` 并发探测（生产 H2/H3 栈）

final class HealthProbe: @unchecked Sendable {
    private let operation: Operation
    private var requestCanceller: () -> Void = {}

    init(timeout: Double,
         completion: @escaping (Result<Double, ProbeError>) -> Void) {
        self.operation = Operation(timeout: timeout) { result in
            switch result {
            case .success(let ms): completion(.success(ms))
            case .failure(let message): completion(.failure(message))
            }
        }
    }
    func setRequestCanceller(_ canceller: @escaping () -> Void) {
        requestCanceller = canceller
    }
    func succeed() {
        // 正常完成（收到完整响应）后不再 cancel：对已 FIN 的流发 RESET 会让
        // 服务端收到已关闭 stream 的消息（服务端 debug 日志里的 entity not found）。
        operation.succeed()
    }
    func fail(_ message: String) {
        requestCanceller()
        operation.fail(message)
    }
}

func healthHeaders() -> [(String, String)] {
    TrustTunnelProtocol.extraConnectHeaders(
        username: fields["username"] ?? "",
        password: fields["password"] ?? "",
        userAgent: "macOS SDP")
}

func isSuccessStatus(_ fields: [(String, String)]) -> Bool {
    let status = fields.first { $0.0 == ":status" }.flatMap { Int($0.1) } ?? 0
    return TrustTunnelProtocol.isSuccessStatus(status)
}

func waveH2(client: HTTP2Client, wave: Int, count: Int,
            stats: Stats, done: @escaping () -> Void) {
    let group = DispatchGroup()
    let headers = healthHeaders()
    for _ in 0..<count {
        group.enter()
        let probe = HealthProbe(timeout: opTimeout, completion: { result in
            switch result {
            case .success(let ms): stats.record(ok: true, latency: ms)
            case .failure(let message): stats.record(ok: false, error: message.description)
            }
            group.leave()
        })
        client.openConnect(authority: TrustTunnelProtocol.healthCheckMagicAddress,
                           extraHeaders: headers) { result in
            switch result {
            case .failure(let error):
                probe.fail("openConnect 失败：\(error.localizedDescription)")
            case .success(let request):
                probe.setRequestCanceller { request.cancel() }
                var headersOK: Bool?
                request.install(onHeaders: { responseFields in
                    headersOK = isSuccessStatus(responseFields)
                    if headersOK == false {
                        let status = responseFields.first { $0.0 == ":status" }?.1 ?? "?"
                        probe.fail("_check 返回 :status=\(status)")
                    }
                }, onBody: { _ in }, onFailure: { error in
                    probe.fail("请求失败：\(error.localizedDescription)")
                }, onFinish: {
                    if let ok = headersOK, ok {
                        probe.succeed()
                    } else if headersOK == nil {
                        probe.fail("响应结束但没有 :status")
                    }
                })
            }
        }
    }
    group.notify(queue: queue) { done() }
}

func runHealthH2(then done: @escaping (Int) -> Void) {
    let client = HTTP2Client(host: server, port: serverPort,
                             sni: fields["sni"] ?? "",
                             privateKeyDER: nil, certificateDER: nil,
                             pinnedServerKeyDER: nil,
                             skipVerify: fields.bool("skip-cert-verify"))
    var failed = 0
    var runWave: ((Int) -> Void)!
    client.start { error in
        if let error {
            fail("H2 连接失败：\(error.localizedDescription)")
        }
        runWave(1)
    }
    runWave = { index in
        guard index <= waves else {
            client.close()
            done(failed == 0 ? 0 : 1)
            return
        }
        let stats = Stats()
        waveH2(client: client, wave: index, count: count, stats: stats) {
            let s = stats.summary
            print("METRIC health quic=false wave=\(index) success=\(s.success) failure=\(s.failure) p50_ms=\(String(format: "%.1f", s.p50)) p95_ms=\(String(format: "%.1f", s.p95))")
            for error in s.errors { print("MI ERROR wave=\(index) \(error)") }
            failed += s.failure
            runWave(index + 1)
        }
    }
}

func waveH3(client: HTTP3Client, wave: Int, count: Int,
            stats: Stats, done: @escaping () -> Void) {
    let group = DispatchGroup()
    let headers = TrustTunnelProtocol.h3ConnectHeaders(
        authority: TrustTunnelProtocol.healthCheckMagicAddress,
        username: fields["username"] ?? "",
        password: fields["password"] ?? "",
        userAgent: "macOS SDP")
    for _ in 0..<count {
        group.enter()
        let probe = HealthProbe(timeout: opTimeout, completion: { result in
            switch result {
            case .success(let ms): stats.record(ok: true, latency: ms)
            case .failure(let message): stats.record(ok: false, error: message.description)
            }
            group.leave()
        })
        client.openRequest(headers: headers) { result in
            switch result {
            case .failure(let error):
                probe.fail("openRequest 失败：\(error.localizedDescription)")
            case .success(let request):
                probe.setRequestCanceller { request.cancel() }
                var headersOK: Bool?
                request.install(onHeaders: { responseFields in
                    headersOK = isSuccessStatus(responseFields)
                    if headersOK == false {
                        let status = responseFields.first { $0.0 == ":status" }?.1 ?? "?"
                        probe.fail("_check 返回 :status=\(status)")
                    }
                }, onBody: { _ in }, onDatagram: { _ in },
                   onFailure: { error in
                    probe.fail("请求失败：\(error.localizedDescription)")
                }, onFinish: {
                    if let ok = headersOK, ok {
                        probe.succeed()
                    } else if headersOK == nil {
                        probe.fail("响应结束但没有 :status")
                    }
                })
            }
        }
    }
    group.notify(queue: queue) { done() }
}

func runHealthH3(then done: @escaping (Int) -> Void) {
    var configuration = SwiftQUICConnection.Configuration(alpn: ["h3"])
    let sni = fields["sni"] ?? ""
    var isIP = false
    var v4 = in_addr()
    var v6 = in6_addr()
    if inet_pton(AF_INET, sni, &v4) == 1 || inet_pton(AF_INET6, sni, &v6) == 1 {
        isIP = true
    }
    if !sni.isEmpty, !isIP { configuration.serverName = sni }
    configuration.insecure = fields.bool("skip-cert-verify")
    configuration.idleTimeout = 60
    configuration.handshakeTimeout = 15
    configuration.keepAliveInterval = 20
    configuration.initialMaxData = 16 * 1024 * 1024
    configuration.initialMaxStreamData = 4 * 1024 * 1024
    let connection = SwiftQUICConnection(host: server, port: serverPort,
                                         configuration: configuration)
    let client = HTTP3Client(connection: connection)
    var failed = 0
    var runWave: ((Int) -> Void)!
    client.start { error in
        if let error {
            fail("H3 连接失败：\(error.localizedDescription)")
        }
        runWave(1)
    }
    runWave = { index in
        guard index <= waves else {
            client.close()
            done(failed == 0 ? 0 : 1)
            return
        }
        let stats = Stats()
        waveH3(client: client, wave: index, count: count, stats: stats) {
            let s = stats.summary
            print("METRIC health quic=true wave=\(index) success=\(s.success) failure=\(s.failure) p50_ms=\(String(format: "%.1f", s.p50)) p95_ms=\(String(format: "%.1f", s.p95))")
            for error in s.errors { print("MI ERROR wave=\(index) \(error)") }
            failed += s.failure
            runWave(index + 1)
        }
    }
}

// MARK: - 各 action

func printFdAndRss(_ label: String, fdBefore: Int) {
    let fdAfter = fdCount()
    print("METRIC \(label) fd_before=\(fdBefore) fd_after=\(fdAfter) fd_delta=\(fdAfter - fdBefore) rss_kb=\(rssKB())")
}

/// 并发 N 条 CONNECT + 1KB 回显。
func runConcurrent(then done: @escaping (Int) -> Void) {
    let dialer = makeDialer()
    let fdBefore = fdCount()
    let stats = Stats()
    let payload = deterministicPayload(payloadBytes)
    let group = DispatchGroup()
    for _ in 0..<count {
        group.enter()
        let operation = EchoOperation(
            dialer: dialer, host: targetHost, port: targetPort,
            payload: payload, timeout: opTimeout) { result in
            switch result {
            case .success(let ms): stats.record(ok: true, latency: ms)
            case .failure(let message): stats.record(ok: false, error: message.description)
            }
            group.leave()
        }
        keepAlive.append(operation)
    }
    group.notify(queue: queue) {
        // 给池里空闲连接关闭留一点时间，再统计 fd。
        queue.asyncAfter(deadline: .now() + 0.5) {
            let s = stats.summary
            print("METRIC concurrent count=\(count) payload=\(payloadBytes) success=\(s.success) failure=\(s.failure) p50_ms=\(String(format: "%.1f", s.p50)) p95_ms=\(String(format: "%.1f", s.p95)) max_ms=\(String(format: "%.1f", s.max))")
            for error in s.errors { print("MI ERROR \(error)") }
            printFdAndRss("concurrent", fdBefore: fdBefore)
            done(s.failure == 0 && s.success == count ? 0 : 1)
        }
    }
}

/// 池语义：并发 count 条长连接持续 hold 秒，期间采样本进程 socket 数。
func runPoolHold(then done: @escaping (Int) -> Void) {
    let dialer = makeDialer()
    let fdBefore = fdCount()
    let payload = deterministicPayload(64)
    let stats = Stats()
    let group = DispatchGroup()
    let deadline = nowMs() + holdSeconds * 1000
    var samples: [(tcp: Int, udp: Int)] = []
    let sampleLock = NSLock()

    let sampler = DispatchSource.makeTimerSource(queue: workQueue)
    sampler.schedule(deadline: .now(), repeating: .milliseconds(200))
    sampler.setEventHandler { [weak sampler] in
        sampleLock.lock()
        let current = socketCounts(remotePort: serverPort)
        samples.append(current)
        sampleLock.unlock()
        print("POOL_SAMPLE tcp=\(current.tcp) udp=\(current.udp)")
    }
    sampler.resume()

    for _ in 0..<count {
        group.enter()
        let holder = PoolHolder(dialer: dialer, host: targetHost,
                                port: targetPort, payload: payload,
                                deadline: deadline, stats: stats) {
            group.leave()
        }
        keepAlive.append(holder)
    }
    group.notify(queue: queue) {
        sampler.cancel()
        queue.asyncAfter(deadline: .now() + 0.3) {
            let s = stats.summary
            var maxTCP = 0
            var maxUDP = 0
            sampleLock.lock()
            for sample in samples {
                maxTCP = max(maxTCP, sample.tcp)
                maxUDP = max(maxUDP, sample.udp)
            }
            sampleLock.unlock()
            print("METRIC pool-hold count=\(count) hold_s=\(String(format: "%.1f", holdSeconds)) success=\(s.success) failure=\(s.failure) samples=\(samples.count) client_tcp_max=\(maxTCP) client_udp_max=\(maxUDP)")
            for error in s.errors { print("MI ERROR \(error)") }
            printFdAndRss("pool-hold", fdBefore: fdBefore)
            let tcpOK = quic || maxTCP >= 1
            done(s.failure == 0 && tcpOK ? 0 : 1)
        }
    }
}

/// 一条长连接：每 250ms 发 64B 回显，持续到 deadline。
final class PoolHolder: @unchecked Sendable {
    private let completion: () -> Void
    private let stats: Stats
    private let payload: Data
    private let deadline: Double
    private let dialer: ProxyDialer
    private let host: String
    private let port: UInt16
    private var stream: ProxyStream?
    private var currentReceived = Data()
    private var timeoutItem: DispatchWorkItem?
    private let finished = OnceFlag()
    private var sentChunks = 0

    init(dialer: ProxyDialer, host: String, port: UInt16, payload: Data,
         deadline: Double, stats: Stats, completion: @escaping () -> Void) {
        self.dialer = dialer
        self.host = host
        self.port = port
        self.payload = payload
        self.deadline = deadline
        self.stats = stats
        self.completion = completion
        let item = DispatchWorkItem { [weak self] in
            self?.finish()
        }
        timeoutItem = item
        opQueue.asyncAfter(deadline: .now() + (deadline - nowMs()) / 1000 + 15, execute: item)
        dialer.connect(host: host, port: port, queue: opQueue) { [weak self] result in
            guard let self else { return }
            switch result {
            case .failure(let error):
                self.stats.record(ok: false, error: "拨号失败：\(error.localizedDescription)")
                self.finish()
            case .success(let stream):
                self.stream = stream
                stream.onFailure = { [weak self] error in
                    self?.stats.record(ok: false, error: "连接失败：\(error.localizedDescription)")
                    self?.finish()
                }
                self.tick()
            }
        }
    }

    private func tick() {
        guard nowMs() < deadline else {
            stats.record(ok: true, latency: nowMs())
            finish()
            return
        }
        guard let stream else { return }
        currentReceived.removeAll()
        stream.send(payload) { [weak self] error in
            guard let self else { return }
            if let error {
                self.stats.record(ok: false, error: "发送失败：\(error.localizedDescription)")
                self.finish()
                return
            }
            self.readEcho()
        }
    }

    private func readEcho() {
        stream?.receive(maximumLength: 4096) { [weak self] data, isDone, error in
            guard let self else { return }
            if let error {
                self.stats.record(ok: false, error: "读取失败：\(error.localizedDescription)")
                self.finish()
                return
            }
            if let data { self.currentReceived.append(data) }
            if self.currentReceived.count >= self.payload.count {
                self.sentChunks += 1
                opQueue.asyncAfter(deadline: .now() + 0.25) { [weak self] in
                    self?.tick()
                }
                return
            }
            if isDone {
                self.stats.record(ok: false, error: "连接提前 EOF")
                self.finish()
            } else {
                self.readEcho()
            }
        }
    }

    private func finish() {
        guard finished.fire() else { return }
        timeoutItem?.cancel()
        stream?.cancel()
        completion()
    }
}

/// 长连接 + 健康检查（health-check=true 时拨号器每隔 7s 探一次 `_check`）。
func runLong(then done: @escaping (Int) -> Void) {
    let dialer = makeDialer()
    let fdBefore = fdCount()
    let payload = deterministicPayload(200)
    let stats = Stats()
    let group = DispatchGroup()
    let deadline = nowMs() + longSeconds * 1000
    for _ in 0..<count {
        group.enter()
        let holder = LongHolder(dialer: dialer, host: targetHost, port: targetPort,
                                payload: payload, deadline: deadline,
                                stats: stats) { group.leave() }
        keepAlive.append(holder)
    }
    group.notify(queue: queue) {
        queue.asyncAfter(deadline: .now() + 0.3) {
            let s = stats.summary
            print("METRIC long count=\(count) seconds=\(String(format: "%.1f", longSeconds)) success=\(s.success) failure=\(s.failure)")
            for error in s.errors { print("MI ERROR \(error)") }
            printFdAndRss("long", fdBefore: fdBefore)
            done(s.failure == 0 && s.success == count ? 0 : 1)
        }
    }
}

final class LongHolder: @unchecked Sendable {
    private let completion: () -> Void
    private let stats: Stats
    private let payload: Data
    private let deadline: Double
    private var stream: ProxyStream?
    private var received = Data()
    private let finished = OnceFlag()
    private var timeoutItem: DispatchWorkItem?

    init(dialer: ProxyDialer, host: String, port: UInt16, payload: Data,
         deadline: Double, stats: Stats, completion: @escaping () -> Void) {
        self.payload = payload
        self.deadline = deadline
        self.stats = stats
        self.completion = completion
        let item = DispatchWorkItem { [weak self] in self?.failAndFinish("超时") }
        timeoutItem = item
        opQueue.asyncAfter(deadline: .now() + (deadline - nowMs()) / 1000 + 20, execute: item)
        dialer.connect(host: host, port: port, queue: opQueue) { [weak self] result in
            guard let self else { return }
            switch result {
            case .failure(let error):
                self.failAndFinish("拨号失败：\(error.localizedDescription)")
            case .success(let stream):
                self.stream = stream
                stream.onFailure = { [weak self] error in
                    self?.failAndFinish("连接失败：\(error.localizedDescription)")
                }
                self.tick()
            }
        }
    }

    private func tick() {
        if nowMs() >= deadline {
            stats.record(ok: true, latency: nowMs())
            finish()
            return
        }
        received.removeAll()
        stream?.send(payload) { [weak self] error in
            guard let self else { return }
            if let error { self.failAndFinish("发送失败：\(error.localizedDescription)"); return }
            self.readEcho()
        }
    }

    private func readEcho() {
        stream?.receive(maximumLength: 4096) { [weak self] data, isDone, error in
            guard let self else { return }
            if let error { self.failAndFinish("读取失败：\(error.localizedDescription)"); return }
            if let data { self.received.append(data) }
            if self.received.count >= self.payload.count {
                opQueue.asyncAfter(deadline: .now() + 0.25) { [weak self] in
                    self?.tick()
                }
                return
            }
            if isDone { self.failAndFinish("连接提前 EOF") } else { self.readEcho() }
        }
    }

    private func failAndFinish(_ message: String) {
        guard finished.fire() else { return }
        timeoutItem?.cancel()
        stats.record(ok: false, error: message)
        stream?.cancel()
        completion()
    }
    private func finish() {
        guard finished.fire() else { return }
        timeoutItem?.cancel()
        stream?.cancel()
        completion()
    }
}

/// 半关闭：发完 payload 后 finishSend，服务端回完数据再 EOF。
func runHalfClose(then done: @escaping (Int) -> Void) {
    let dialer = makeDialer()
    let fdBefore = fdCount()
    let payload = deterministicPayload(256)
    let stats = Stats()
    let group = DispatchGroup()
    for tag in 0..<count {
        group.enter()
        let operation = HalfCloseOperation(tag: tag, dialer: dialer, host: targetHost,
                                           port: targetPort, payload: payload,
                                           timeout: opTimeout) { result in
            switch result {
            case .success(let ms): stats.record(ok: true, latency: ms)
            case .failure(let message): stats.record(ok: false, error: message.description)
            }
            group.leave()
        }
        keepAlive.append(operation)
    }
    group.notify(queue: queue) {
        queue.asyncAfter(deadline: .now() + 0.3) {
            let s = stats.summary
            print("METRIC halfclose count=\(count) success=\(s.success) failure=\(s.failure) p50_ms=\(String(format: "%.1f", s.p50))")
            for error in s.errors { print("MI ERROR \(error)") }
            printFdAndRss("halfclose", fdBefore: fdBefore)
            done(s.failure == 0 && s.success == count ? 0 : 1)
        }
    }
}

final class HalfCloseOperation: @unchecked Sendable {
    private let tag: Int
    private let payload: Data
    private let completion: (Result<Double, ProbeError>) -> Void
    private let operation: Operation
    private let startedAt = nowMs()
    private let box = PoolStreamBox()
    private var received = Data()
    private var sawEOF = false

    init(tag: Int, dialer: ProxyDialer, host: String, port: UInt16, payload: Data,
         timeout: Double,
         completion: @escaping (Result<Double, ProbeError>) -> Void) {
        self.tag = tag
        self.payload = payload
        self.completion = completion
        let box = self.box
        self.operation = Operation(timeout: timeout) { result in
            box.stream?.cancel()
            switch result {
            case .success(let ms): completion(.success(ms))
            case .failure(let message): completion(.failure(message))
            }
        }
        dialer.connect(host: host, port: port, queue: opQueue) { [weak self] result in
            guard let self else { return }
            switch result {
            case .failure(let error):
                self.operation.fail("拨号失败：\(error.localizedDescription)")
            case .success(let stream):
                self.box.stream = stream
                stream.onFailure = { [weak self] error in
                    self?.operation.fail("连接失败：\(error.localizedDescription)")
                }
                print("HALFCLOSE tag=\(self.tag) stage=dialed t=\(Int(nowMs() - self.startedAt))")
                stream.send(self.payload) { [weak self] error in
                    guard let self else { return }
                    if let error {
                        self.operation.fail("发送失败：\(error.localizedDescription)")
                        return
                    }
                    print("HALFCLOSE tag=\(self.tag) stage=sent t=\(Int(nowMs() - self.startedAt))")
                    stream.finishSend()
                    print("HALFCLOSE tag=\(self.tag) stage=finishSend t=\(Int(nowMs() - self.startedAt))")
                    self.readAll()
                }
            }
        }
    }

    private func readAll() {
        box.stream?.receive(maximumLength: 4096) { [weak self] data, isDone, error in
            guard let self else { return }
            if let error {
                self.operation.fail("读取失败：\(error.localizedDescription)")
                return
            }
            if let data { self.received.append(data) }
            if isDone { self.sawEOF = true }
            print("HALFCLOSE tag=\(self.tag) stage=recv got=\(data?.count ?? 0) eof=\(isDone) total=\(self.received.count) t=\(Int(nowMs() - self.startedAt))")
            if self.received.count >= self.payload.count && self.sawEOF {
                if Data(self.received.prefix(self.payload.count)) == self.payload {
                    self.operation.succeed()
                } else {
                    self.operation.fail("半关闭回显内容不一致")
                }
            } else if isDone {
                self.operation.fail("EOF 但回显不完整：\(self.received.count)/\(self.payload.count)")
            } else {
                self.readAll()
            }
        }
    }
}

/// 混合失败隔离：good 条正常回显 + bad 条不可达目标并发。
func runMixed(then done: @escaping (Int) -> Void) {
    let dialer = makeDialer()
    let payload = deterministicPayload(payloadBytes)
    let goodStats = Stats()
    let group = DispatchGroup()
    var badExpectedFail = 0
    var badUnexpectedOk = 0
    var badSampleError = ""
    let badLock = NSLock()

    for _ in 0..<count {
        group.enter()
        let operation = EchoOperation(dialer: dialer, host: targetHost,
                                      port: targetPort, payload: payload,
                                      timeout: opTimeout) { result in
            switch result {
            case .success(let ms): goodStats.record(ok: true, latency: ms)
            case .failure(let message): goodStats.record(ok: false, error: message.description)
            }
            group.leave()
        }
        keepAlive.append(operation)
    }
    for _ in 0..<badCount {
        group.enter()
        let negative = NegativeOperation(dialer: dialer, host: badHost,
                                         port: badPort, timeout: opTimeout) { expected, message in
            badLock.lock()
            if expected {
                badExpectedFail += 1
                if badSampleError.isEmpty { badSampleError = message }
            } else {
                badUnexpectedOk += 1
                if badSampleError.isEmpty { badSampleError = message }
            }
            badLock.unlock()
            group.leave()
        }
        keepAlive.append(negative)
    }
    group.notify(queue: queue) {
        // 失败隔离后，正常目标必须仍然可用。
        let postStats = Stats()
        let postGroup = DispatchGroup()
        for _ in 0..<20 {
            postGroup.enter()
            let operation = EchoOperation(dialer: dialer, host: targetHost,
                                          port: targetPort, payload: payload,
                                          timeout: opTimeout) { result in
                switch result {
                case .success(let ms): postStats.record(ok: true, latency: ms)
                case .failure(let message): postStats.record(ok: false, error: message.description)
                }
                postGroup.leave()
            }
            keepAlive.append(operation)
        }
        postGroup.notify(queue: queue) {
            let good = goodStats.summary
            let post = postStats.summary
            badLock.lock()
            print("METRIC mixed good_count=\(count) bad_count=\(badCount) good_success=\(good.success) good_failure=\(good.failure) bad_failed=\(badExpectedFail) bad_unexpected_ok=\(badUnexpectedOk) bad_sample_error=\"\(badSampleError)\" post_success=\(post.success) post_failure=\(post.failure)")
            badLock.unlock()
            for error in good.errors { print("MI ERROR \(error)") }
            let ok = good.failure == 0 && good.success == count
                && badExpectedFail == badCount && badUnexpectedOk == 0
                && post.failure == 0 && post.success == 20
            done(ok ? 0 : 1)
        }
    }
}

// MARK: - 入口

func finish(_ code: Int) -> Never {
    print(code == 0 ? "RESULT PASS" : "RESULT FAIL")
    exit(Int32(code))
}

print("INFO action=\(action) quic=\(quic) count=\(count) server=\(server):\(serverPort)")
switch action {
case "concurrent":
    runConcurrent { finish($0) }
case "pool-hold":
    runPoolHold { finish($0) }
case "long":
    runLong { finish($0) }
case "halfclose":
    runHalfClose { finish($0) }
case "mixed":
    runMixed { finish($0) }
case "health":
    if quic {
        runHealthH3 { finish($0) }
    } else {
        runHealthH2 { finish($0) }
    }
default:
    fail("未知 action \(action)")
}
dispatchMain()
