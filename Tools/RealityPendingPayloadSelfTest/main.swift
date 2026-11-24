import Foundation

/// RealityTLS 握手完成前 sendBytes 的完成回调自检。
///
/// 被验证的缺陷：`RTLSClient::send()` 在 ready 之前把 {data, completion} 排进
/// pendingPayloads；旧版 fail()/cancel() 只对已进入 `sends` 的请求调
/// completeSends，于是 pendingPayloads 里的 completion 不会被回调，调用方
/// （ShadowTLS / Restls / JLS 适配器、VLESS 请求头）在握手失败 / 取消时永远等。
///
/// 本探针只用生产代码 `RealityTLSStream`（普通 TLS 1.3 plain 路径；pending 队列、
/// fail/cancel 与 REALITY 路径完全同一条代码），对端由脚本里的真实 TCP/TLS
/// 服务端扮演。每个模式都断言：
///   - 每个 completion 在 5s 内被回调**恰好一次**；
///   - 失败模式下 error 非空且 domain/code 符合预期；
///   - 成功模式（正常握手后发送）返回 nil error 且回显字节一致。
///
/// 用法：
///   probe pending-close <port>         对端握手阶段直接断开（EOF）
///   probe pending-alert <port>         对端回 fatal handshake_failure alert
///   probe pending-cancel <port>        握手未完成时 sendBytes × N 后 cancel()
///   probe echo <port> <size>           正常握手后发送 3 段、逐字节回显校验
enum Mode: String {
    case pendingClose = "pending-close"
    case pendingAlert = "pending-alert"
    case pendingCancel = "pending-cancel"
    case echo
    case echoProfile = "echo-profile"
    case multiRecordEOF = "multi-record-eof"
    case earlyFinishSend = "early-finish-send"
}

/// RealityTLS.h 里 RTLErrorCode 的 rawValue。头文件由 C 侧提供，Swift 侧
/// 没有使用这些常量的地方，这里按数值断言，避免桥接命名差异影响探针。
private enum RTLErrorRaw {
    static let handshake = 5
    static let connectionClosed = 7
    static let canceled = 8
}

private let rtlErrorDomain = "RTLErrorDomain"

private func fail(_ message: String) -> Never {
    print("FAIL \(message)")
    exit(1)
}

/// 5 秒硬上限：任何模式若没在 5s 内得出结论，探针自己以非 0 退出，
/// 不允许「挂住不动」被当成通过。
private func startWatchdog(_ seconds: Double, label: String) {
    DispatchQueue.global().asyncAfter(deadline: .now() + seconds) {
        print("FAIL \(label)：\(seconds)s 内没有得出结论（completion 一直没回调？）")
        exit(1)
    }
}

private final class Box<T>: @unchecked Sendable {
    private let lock = NSLock()
    private var stored: T?
    var value: T? {
        get {
            lock.lock()
            defer { lock.unlock() }
            return stored
        }
        set {
            lock.lock()
            stored = newValue
            lock.unlock()
        }
    }
}

private final class CompletionRecorder: @unchecked Sendable {
    struct Record {
        let index: Int
        let error: NSError?
        let elapsed: TimeInterval
    }

    private let lock = NSLock()
    private var records: [Record] = []
    private let semaphore = DispatchSemaphore(value: 0)
    private let started = Date()

    func completion(index: Int) -> (Error?) -> Void {
        return { [weak self] error in
            guard let self else { return }
            let nsError = error as NSError?
            self.lock.lock()
            self.records.append(Record(index: index,
                                       error: nsError,
                                       elapsed: Date().timeIntervalSince(self.started)))
            self.lock.unlock()
            self.semaphore.signal()
        }
    }

    /// 收集 count 条 completion；任何一条超过 deadline 就返回当前已收到的
    /// （由调用方断言数量，避免用前一条掩盖后一条丢失）。
    func waitFor(_ count: Int, limit: TimeInterval) -> [Record] {
        let deadline = Date().addingTimeInterval(limit)
        for _ in 0..<count {
            let remaining = deadline.timeIntervalSinceNow
            if remaining <= 0 { break }
            if semaphore.wait(timeout: .now() + remaining) != .success { break }
        }
        return snapshot()
    }

    func snapshot() -> [Record] {
        lock.lock()
        defer { lock.unlock() }
        return records
    }

    func waitQuiet(_ interval: TimeInterval = 0.3) -> [Record] {
        Thread.sleep(forTimeInterval: interval)
        return snapshot()
    }
}

private let payloadCount = 3
/// 单条 send 的载荷上限；echo 模式支持到 payloadCount * payloadSize 字节。
private let payloadSize = 512

/// 确定性测试载荷（可重复，不依赖系统随机源）。
private func makePayloads() -> [Data] {
    (0..<payloadCount).map { index in
        var bytes = [UInt8]()
        bytes.reserveCapacity(payloadSize)
        for offset in 0..<payloadSize {
            bytes.append(UInt8((index * 37 + offset * 11 + 1) & 0xff))
        }
        return Data(bytes)
    }
}

private func makePlainStream(port: UInt16) -> RealityTLSStream {
    RealityTLSStream(host: "127.0.0.1", port: port, sni: "pending-send.test",
                     alpn: ["h2", "http/1.1"], skipVerify: true)
}

/// 断言失败场景：ready 前 N 条 send 全部以 error 回调，恰好一次，≤5s。
private func runPendingFailure(mode: Mode, port: UInt16, expectedCode: Int,
                               expectErrorText: String) {
    startWatchdog(5.0, label: mode.rawValue)

    let stream = makePlainStream(port: port)
    let recorder = CompletionRecorder()
    let payloads = makePayloads()
    let failure = Box<NSError>()
    stream.failureHandler = { error in failure.value = error as NSError? }

    for (index, payload) in payloads.enumerated() {
        stream.sendBytes(payload, completion: recorder.completion(index: index))
    }
    if stream.ready {
        fail("\(mode.rawValue)：握手尚未完成就 ready=true，场景不成立")
    }

    var records = recorder.waitFor(payloadCount, limit: 5.0)
    if records.count != payloadCount {
        fail("\(mode.rawValue)：5s 内只回调 \(records.count)/\(payloadCount) 条 send "
             + "completion（pendingPayloads 里有 completion 漏回调）")
    }
    // 二次回调：再等 300ms，回调数必须仍是 N（恰好一次）。
    records = recorder.waitQuiet()
    if records.count != payloadCount {
        fail("\(mode.rawValue)：send completion 出现二次回调（共 \(records.count) 次，应为 \(payloadCount)）")
    }

    let indexes = Set(records.map(\.index))
    if indexes.count != payloadCount {
        fail("\(mode.rawValue)：completion 覆盖的 send 下标不完整：\(indexes.sorted())")
    }
    for record in records {
        guard let error = record.error else {
            fail("\(mode.rawValue)：send#\(record.index) 在失败链路上返回成功（error=nil）")
        }
        if record.elapsed > 5.0 {
            fail("\(mode.rawValue)：send#\(record.index) completion 用时 "
                 + String(format: "%.2fs", record.elapsed) + " 超过 5s")
        }
        if error.domain != rtlErrorDomain || error.code != expectedCode {
            fail("\(mode.rawValue)：send#\(record.index) 错误为 "
                 + "\(error.domain)/\(error.code)「\(error.localizedDescription)」，"
                 + "期望 \(rtlErrorDomain)/\(expectedCode)")
        }
        if !error.localizedDescription.contains(expectErrorText) {
            fail("\(mode.rawValue)：send#\(record.index) 错误文案不含「\(expectErrorText)」："
                 + error.localizedDescription)
        }
    }
    if let failure = failure.value {
        print("  failureHandler: \(failure.domain)/\(failure.code) \(failure.localizedDescription)")
    }
    for record in records.sorted(by: { $0.index < $1.index }) {
        print(String(format: "  PASS send#%d error=%ld %.3fs %@", record.index,
                     record.error?.code ?? 0, record.elapsed,
                     record.error?.localizedDescription ?? "-"))
    }
    stream.cancel()
    print("PASS \(mode.rawValue)：\(payloadCount) 条 ready 前 send 全部在 5s 内以错误回调，且没有二次回调")
}

/// ready 前 send → cancel()：同样必须全部以「已取消」回调，恰好一次。
private func runPendingCancel(port: UInt16) {
    startWatchdog(5.0, label: Mode.pendingCancel.rawValue)

    let stream = makePlainStream(port: port)
    let recorder = CompletionRecorder()
    let payloads = makePayloads()
    for (index, payload) in payloads.enumerated() {
        stream.sendBytes(payload, completion: recorder.completion(index: index))
    }
    if stream.ready {
        fail("pending-cancel：握手尚未完成就 ready=true，场景不成立")
    }
    // sendBytes 与 cancel 都 dispatch 到同一条串行队列（FIFO），这里再等 200ms
    // 让 send 先入队，确保走的是 pendingPayloads 而不是「cancel 后 send 直接报错」。
    Thread.sleep(forTimeInterval: 0.2)
    stream.cancel()

    var records = recorder.waitFor(payloadCount, limit: 5.0)
    if records.count != payloadCount {
        fail("pending-cancel：5s 内只回调 \(records.count)/\(payloadCount) 条 send completion")
    }
    records = recorder.waitQuiet()
    if records.count != payloadCount {
        fail("pending-cancel：send completion 出现二次回调（共 \(records.count) 次，应为 \(payloadCount)）")
    }
    let indexes = Set(records.map(\.index))
    if indexes.count != payloadCount {
        fail("pending-cancel：completion 覆盖的 send 下标不完整：\(indexes.sorted())")
    }
    for record in records {
        guard let error = record.error else {
            fail("pending-cancel：send#\(record.index) 在 cancel 后返回成功（error=nil）")
        }
        if record.elapsed > 5.0 {
            fail("pending-cancel：send#\(record.index) completion 用时 "
                 + String(format: "%.2fs", record.elapsed) + " 超过 5s")
        }
        if error.domain != rtlErrorDomain || error.code != RTLErrorRaw.canceled {
            fail("pending-cancel：send#\(record.index) 错误为 "
                 + "\(error.domain)/\(error.code)，期望 canceled(\(RTLErrorRaw.canceled))")
        }
    }
    for record in records.sorted(by: { $0.index < $1.index }) {
        print(String(format: "  PASS send#%d error=%ld %.3fs %@", record.index,
                     record.error?.code ?? 0, record.elapsed,
                     record.error?.localizedDescription ?? "-"))
    }
    print("PASS pending-cancel：\(payloadCount) 条 ready 前 send 在 cancel() 后全部以 canceled 回调，且没有二次回调")
}

/// 正常路径：握手完成后 send 的数据仍然成功写出并原样回显（回归既有语义）。
private func runEcho(port: UInt16, size: Int) {
    startWatchdog(10.0, label: Mode.echo.rawValue)

    let stream = makePlainStream(port: port)
    let expected = makePayloads().reduce(into: Data()) { $0.append($1) }
    let body = Data(expected.prefix(size))

    // 握手完成后发 3 段（总长 = size），每段 completion 必须成功且恰好一次。
    let chunks = split(body, into: payloadCount)
    let readyError = Box<NSError>()
    let readySem = DispatchSemaphore(value: 0)
    stream.whenReady { error in
        readyError.value = error as NSError?
        readySem.signal()
    }
    guard readySem.wait(timeout: .now() + 8) == .success else {
        fail("echo：8s 内握手没有完成")
    }
    if let error = readyError.value {
        fail("echo：正常 TLS 握手失败（\(error.domain)/\(error.code)）：\(error.localizedDescription)")
    }
    if !stream.ready {
        fail("echo：whenReady 成功但 ready=false")
    }

    let recorder = CompletionRecorder()
    for (index, chunk) in chunks.enumerated() {
        stream.sendBytes(chunk, completion: recorder.completion(index: index))
    }
    let records = recorder.waitFor(chunks.count, limit: 5.0)
    if records.count != chunks.count {
        fail("echo：5s 内只回调 \(records.count)/\(chunks.count) 条 send completion")
    }
    for record in records {
        if let error = record.error {
            fail("echo：send#\(record.index) 失败：\(error.localizedDescription)")
        }
    }

    // 读回显（TLS 记录层），逐字节比对。receive 回调都在 RTLSClient 的内部
    // 串行队列上执行，这里只与主线程通过 semaphore 交接，用 Box 避免捕获 var。
    let echoed = Box<Data>()
    echoed.value = Data()
    let readError = Box<NSError>()
    let readSem = DispatchSemaphore(value: 0)
    func receiveMore() {
        stream.receiveMaximumLength(65536) { data, eof, error in
            if let error {
                readError.value = error as NSError?
                readSem.signal()
                return
            }
            if let data, !data.isEmpty {
                var current = echoed.value ?? Data()
                current.append(data)
                echoed.value = current
            }
            if eof || (echoed.value?.count ?? 0) >= body.count {
                readSem.signal()
                return
            }
            receiveMore()
        }
    }
    receiveMore()
    let readDeadline = Date().addingTimeInterval(5)
    while (echoed.value?.count ?? 0) < body.count && Date() < readDeadline {
        if readSem.wait(timeout: .now() + 0.2) == .success { break }
    }
    if let error = readError.value {
        fail("echo：读取回显失败：\(error.localizedDescription)")
    }
    guard let echoedData = echoed.value, echoedData.count == body.count else {
        fail("echo：回显字节数 \(echoed.value?.count ?? 0) != \(body.count)")
    }
    if echoedData != body {
        fail("echo：回显内容与发送字节不一致")
    }
    stream.cancel()
    print("PASS echo：握手完成后 \(chunks.count) 段（共 \(body.count)B）send 全部成功并逐字节回显")
}

/// 把 data 均分成 count 段（前面的段多 1 字节）。
private func split(_ data: Data, into count: Int) -> [Data] {
    let per = data.count / count
    let remainder = data.count % count
    var result: [Data] = []
    var offset = 0
    for index in 0..<count {
        let length = per + (index < remainder ? 1 : 0)
        result.append(data.subdata(in: offset..<(offset + length)))
        offset += length
    }
    return result
}

/// 通用 profile + sni 的 TLS 1.3 回显（用于 ChaCha20 / P-384 / PQ 回退 / 空 SNI）。
private func runEchoProfile(port: UInt16, profile: String, sni: String, size: Int) {
    startWatchdog(5.0, label: "echo-profile(\(profile))")
    let actualSNI: String? = (sni == "-") ? "" : sni
    let stream = RealityTLSStream(host: "127.0.0.1", port: port, sni: actualSNI,
                                  alpn: ["h2", "http/1.1"], skipVerify: true,
                                  profile: profile)
    let body = Data((0..<size).map { UInt8(($0 * 17 + 3) & 0xff) })
    let sendSem = DispatchSemaphore(value: 0)
    let sendErr = Box<NSError>()
    stream.sendBytes(body) { error in
        sendErr.value = error as NSError?
        sendSem.signal()
    }
    guard sendSem.wait(timeout: .now() + 4.5) == .success else {
        fail("echo-profile(\(profile))：send 超时")
    }
    if let err = sendErr.value {
        fail("echo-profile(\(profile))：send 失败：\(err.localizedDescription)")
    }
    let echoed = Box<Data>()
    echoed.value = Data()
    let readErr = Box<NSError>()
    let readSem = DispatchSemaphore(value: 0)
    func recv() {
        stream.receiveMaximumLength(65536) { data, eof, error in
            if let error {
                readErr.value = error as NSError?
                readSem.signal()
                return
            }
            if let data, !data.isEmpty {
                var cur = echoed.value ?? Data()
                cur.append(data)
                echoed.value = cur
            }
            if eof || (echoed.value?.count ?? 0) >= body.count {
                readSem.signal()
                return
            }
            recv()
        }
    }
    recv()
    _ = readSem.wait(timeout: .now() + 4.5)
    if let err = readErr.value {
        fail("echo-profile(\(profile))：读取失败：\(err.localizedDescription)")
    }
    guard echoed.value == body else {
        fail("echo-profile(\(profile))：回显不一致（收到 \(echoed.value?.count ?? 0)B != \(body.count)B）")
    }
    stream.cancel()
    print("PASS echo-profile(\(profile), sni=\(sni))：\(body.count)B 回显一致")
}

/// 连续多条 TLS 记录后服务端立即 FIN：断言在 eof==true 前读完所有字节。
private func runMultiRecordEOF(port: UInt16, expectedTotal: Int) {
    startWatchdog(5.0, label: "multi-record-eof")
    let stream = makePlainStream(port: port)
    let sendSem = DispatchSemaphore(value: 0)
    let sendErr = Box<NSError>()
    stream.sendBytes(Data("GO".utf8)) { error in
        sendErr.value = error as NSError?
        sendSem.signal()
    }
    guard sendSem.wait(timeout: .now() + 4.5) == .success, sendErr.value == nil else {
        fail("multi-record-eof：发送触发字节失败：\(sendErr.value?.localizedDescription ?? "超时")")
    }
    // 给服务端一点时间把两条记录 + FIN 一起推进内核接收缓冲，稳定触发单次 recv 收到多条记录 + EOF。
    Thread.sleep(forTimeInterval: 0.15)
    let received = Box<Data>()
    received.value = Data()
    let readErr = Box<NSError>()
    let readSem = DispatchSemaphore(value: 0)
    func recv() {
        stream.receiveMaximumLength(65536) { data, eof, error in
            if let error {
                readErr.value = error as NSError?
                readSem.signal()
                return
            }
            if let data, !data.isEmpty {
                var cur = received.value ?? Data()
                cur.append(data)
                received.value = cur
            }
            if eof {
                readSem.signal()
                return
            }
            recv()
        }
    }
    recv()
    _ = readSem.wait(timeout: .now() + 4.5)
    if let err = readErr.value {
        fail("multi-record-eof：读取失败：\(err.localizedDescription)")
    }
    let got = received.value?.count ?? 0
    guard got == expectedTotal else {
        fail("multi-record-eof：收到 \(got)B != 期望 \(expectedTotal)B（提前报 EOF 丢尾包）")
    }
    stream.cancel()
    print("PASS multi-record-eof：连续多记录+FIN 完整读到 \(got)B")
}

/// 握手完成前调用 sendBytes + finishSend()：断言服务端完整收到数据并回显。
private func runEarlyFinishSend(port: UInt16) {
    startWatchdog(5.0, label: "early-finish-send")
    let stream = makePlainStream(port: port)
    let body = Data("HELLO_BEFORE_READY_FINISH_SEND".utf8)
    let sendSem = DispatchSemaphore(value: 0)
    let sendErr = Box<NSError>()
    stream.sendBytes(body) { error in
        sendErr.value = error as NSError?
        sendSem.signal()
    }
    stream.finishSend()

    guard sendSem.wait(timeout: .now() + 4.5) == .success else {
        fail("early-finish-send：send 超时")
    }
    if let err = sendErr.value {
        fail("early-finish-send：send 失败：\(err.localizedDescription)")
    }
    let received = Box<Data>()
    received.value = Data()
    let readErr = Box<NSError>()
    let readSem = DispatchSemaphore(value: 0)
    func recv() {
        stream.receiveMaximumLength(65536) { data, eof, error in
            if let error {
                readErr.value = error as NSError?
                readSem.signal()
                return
            }
            if let data, !data.isEmpty {
                var cur = received.value ?? Data()
                cur.append(data)
                received.value = cur
            }
            if eof || (received.value?.count ?? 0) >= body.count {
                readSem.signal()
                return
            }
            recv()
        }
    }
    recv()
    _ = readSem.wait(timeout: .now() + 4.5)
    if let err = readErr.value {
        fail("early-finish-send：读取失败：\(err.localizedDescription)")
    }
    guard received.value == body else {
        fail("early-finish-send：回显不一致（收到 \(received.value?.count ?? 0)B != \(body.count)B）")
    }
    stream.cancel()
    print("PASS early-finish-send：握手前 finishSend 延迟到写排空后执行，完整回显 \(body.count)B")
}

// ── 入口 ────────────────────────────────────────────────────────────────
@main
struct RealityPendingPayloadSelfTest {
    static func main() {
        setvbuf(stdout, nil, _IONBF, 0)
        let args = CommandLine.arguments
        guard args.count >= 3, let mode = Mode(rawValue: args[1]), let port = UInt16(args[2]) else {
            print("usage: probe <pending-close|pending-alert|pending-cancel|echo|echo-profile|multi-record-eof|early-finish-send> <port> ...")
            exit(2)
        }
        switch mode {
        case .pendingClose:
            runPendingFailure(mode: mode, port: port, expectedCode: RTLErrorRaw.connectionClosed,
                              expectErrorText: "握手完成前关闭")
        case .pendingAlert:
            runPendingFailure(mode: mode, port: port, expectedCode: RTLErrorRaw.handshake,
                              expectErrorText: "服务端拒绝握手")
        case .pendingCancel:
            runPendingCancel(port: port)
        case .echo:
            let size = args.count >= 4 ? (Int(args[3]) ?? 1200) : 1200
            guard size > 0 && size <= payloadCount * payloadSize else {
                fail("echo：size 必须在 1...\(payloadCount * payloadSize) 之间")
            }
            runEcho(port: port, size: size)
        case .echoProfile:
            guard args.count >= 6, let size = Int(args[5]) else {
                fail("usage: probe echo-profile <port> <profile> <sni|-> <size>")
            }
            runEchoProfile(port: port, profile: args[3], sni: args[4], size: size)
        case .multiRecordEOF:
            let expected = args.count >= 4 ? (Int(args[3]) ?? 1024) : 1024
            runMultiRecordEOF(port: port, expectedTotal: expected)
        case .earlyFinishSend:
            runEarlyFinishSend(port: port)
        }
    }
}
