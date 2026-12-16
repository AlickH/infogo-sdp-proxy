import Foundation

/// HTTP/2 安全与生命周期回归自检。
///
/// 1. 注入型 bridge：跨队列回调、并发 open/close、流终态排空 pending、
///    bridge 写错误传播、PADDED DATA 手动窗口回补、窗口溢出、
///    MAX_CONCURRENT_STREAMS 闸门、入站帧/流号校验、install 前缓冲上限；
/// 2. 真实 TLS（本机 Go h2 源站 + 自签 CA）：H2DefaultTLSBridge 空 SNI 时
///    对 IP 字面量按 IP SAN 校验、DNS SNI 校验、失配 fail-closed。
///
/// 用法：`h2-security-selftest <ip-san-port> <dns-only-port> <ca-pem-path>`
@main
struct H2SecuritySelfTest {
    nonisolated(unsafe) private static var passed = 0
    nonisolated(unsafe) private static var failed = 0

    private static func check(_ name: String, _ ok: Bool,
                              _ detail: @autoclosure () -> String = "") {
        if ok {
            passed += 1
            print("  PASS  \(name)")
        } else {
            failed += 1
            let extra = detail()
            print("  FAIL  \(name)\(extra.isEmpty ? "" : "：\(extra)")")
        }
    }

    private static func wait(_ sem: DispatchSemaphore, _ seconds: TimeInterval = 3) -> Bool {
        sem.wait(timeout: .now() + seconds) == .success
    }

    private static func waitUntil(_ seconds: TimeInterval = 2,
                                  _ condition: () -> Bool) -> Bool {
        let deadline = Date().addingTimeInterval(seconds)
        while Date() < deadline {
            if condition() { return true }
            Thread.sleep(forTimeInterval: 0.01)
        }
        return condition()
    }

    private final class Box<T>: @unchecked Sendable {
        private let lock = NSLock()
        private var value: T
        init(_ value: T) { self.value = value }
        var snapshot: T { lock.lock(); defer { lock.unlock() }; return value }
        func withLock<R>(_ body: (inout T) -> R) -> R {
            lock.lock(); defer { lock.unlock() }
            return body(&value)
        }
    }

    // MARK: - 帧构造/解析

    private struct Frame {
        let type: UInt8
        let flags: UInt8
        let streamID: Int
        let payload: Data
    }

    private static func makeFrame(type: UInt8, flags: UInt8, streamID: Int,
                                  payload: Data) -> Data {
        var out = Data()
        let len = payload.count
        out.append(UInt8((len >> 16) & 0xff))
        out.append(UInt8((len >> 8) & 0xff))
        out.append(UInt8(len & 0xff))
        out.append(type)
        out.append(flags)
        let sid = UInt32(streamID) & 0x7fffffff
        out.append(UInt8((sid >> 24) & 0xff))
        out.append(UInt8((sid >> 16) & 0xff))
        out.append(UInt8((sid >> 8) & 0xff))
        out.append(UInt8(sid & 0xff))
        out.append(payload)
        return out
    }

    private static func parseFrames(_ wire: Data) -> [Frame] {
        let preface = Data("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".utf8)
        var off = wire.starts(with: preface) ? preface.count : 0
        var out: [Frame] = []
        while off + 9 <= wire.count {
            let len = Int(wire[off]) << 16 | Int(wire[off + 1]) << 8 | Int(wire[off + 2])
            let type = wire[off + 3]
            let flags = wire[off + 4]
            let sid = Int(UInt32(wire[off + 5]) << 24
                | UInt32(wire[off + 6]) << 16
                | UInt32(wire[off + 7]) << 8
                | UInt32(wire[off + 8])) & 0x7fffffff
            off += 9
            guard off + len <= wire.count else { break }
            out.append(Frame(type: type, flags: flags, streamID: sid,
                             payload: Data(wire[off..<(off + len)])))
            off += len
        }
        return out
    }

    private static func windowUpdates(_ wire: Data) -> [(stream: Int, inc: Int)] {
        parseFrames(wire).compactMap { frame in
            guard frame.type == 0x08, frame.payload.count == 4 else { return nil }
            let base = frame.payload.startIndex
            let inc = Int(UInt32(frame.payload[base]) << 24
                | UInt32(frame.payload[base + 1]) << 16
                | UInt32(frame.payload[base + 2]) << 8
                | UInt32(frame.payload[base + 3])) & 0x7fffffff
            return (frame.streamID, inc)
        }
    }

    private static func rstCodes(_ wire: Data) -> [(stream: Int, code: Int)] {
        parseFrames(wire).compactMap { frame in
            guard frame.type == 0x03, frame.payload.count == 4 else { return nil }
            let base = frame.payload.startIndex
            let code = Int(UInt32(frame.payload[base]) << 24
                | UInt32(frame.payload[base + 1]) << 16
                | UInt32(frame.payload[base + 2]) << 8
                | UInt32(frame.payload[base + 3]))
            return (frame.streamID, code)
        }
    }

    private static func headersFrames(_ wire: Data) -> [Frame] {
        parseFrames(wire).filter { $0.type == 0x01 }
    }

    private static let headersEndStreamFlag: UInt8 = 0x4 | 0x1
    private static let headersEndHeadersFlag: UInt8 = 0x4

    private static func status200Headers(streamID: Int, endStream: Bool = false) -> Data {
        makeFrame(type: 0x01,
                  flags: endStream ? headersEndStreamFlag : headersEndHeadersFlag,
                  streamID: streamID,
                  payload: HPACKEncoder.encode([(":status", "200")]))
    }

    private static func dataFrame(streamID: Int, payload: Data,
                                  flags: UInt8 = 0) -> Data {
        makeFrame(type: 0x00, flags: flags, streamID: streamID, payload: payload)
    }

    private static func windowUpdateFrame(streamID: Int, increment: Int) -> Data {
        var payload = Data(count: 4)
        payload[payload.startIndex] = UInt8((increment >> 24) & 0x7f)
        payload[payload.startIndex + 1] = UInt8((increment >> 16) & 0xff)
        payload[payload.startIndex + 2] = UInt8((increment >> 8) & 0xff)
        payload[payload.startIndex + 3] = UInt8(increment & 0xff)
        return makeFrame(type: 0x08, flags: 0, streamID: streamID, payload: payload)
    }

    // MARK: - 注入型 bridge

    private final class TestBridge: H2TLSBridge, @unchecked Sendable {
        let queue: DispatchQueue
        let callbackQueue: DispatchQueue?
        var negotiatedALPN: String?
        var handshakeMilliseconds: Double = 0
        var handshakeHandler: ((Error?) -> Void)?
        var dataHandler: ((Data) -> Void)?
        var failureHandler: ((Error) -> Void)?

        private let lock = NSLock()
        private var writtenData = Data()
        private var closed = false
        private var held: [(Error?) -> Void] = []
        private var _holdWrites = false
        private var _failDataWrites = false
        private var _autoHandshake = true

        init(queue: DispatchQueue, callbackQueue: DispatchQueue? = nil,
             alpn: String? = "h2") {
            self.queue = queue
            self.callbackQueue = callbackQueue
            self.negotiatedALPN = alpn
        }

        var written: Data {
            lock.lock(); defer { lock.unlock() }
            return writtenData
        }

        var holdWrites: Bool {
            get { lock.lock(); defer { lock.unlock() }; return _holdWrites }
            set { lock.lock(); _holdWrites = newValue; lock.unlock() }
        }

        var failDataWrites: Bool {
            get { lock.lock(); defer { lock.unlock() }; return _failDataWrites }
            set { lock.lock(); _failDataWrites = newValue; lock.unlock() }
        }

        var autoHandshake: Bool {
            get { lock.lock(); defer { lock.unlock() }; return _autoHandshake }
            set { lock.lock(); _autoHandshake = newValue; lock.unlock() }
        }

        private func deliver(_ body: @escaping () -> Void) {
            (callbackQueue ?? queue).async(execute: body)
        }

        func emitHandshake(_ error: Error? = nil) {
            deliver { [weak self] in self?.handshakeHandler?(error) }
        }

        func emitData(_ data: Data) {
            deliver { [weak self] in self?.dataHandler?(data) }
        }

        func emitFailure(_ error: Error) {
            deliver { [weak self] in self?.failureHandler?(error) }
        }

        func start() {
            lock.lock()
            let auto = _autoHandshake
            lock.unlock()
            if auto { emitHandshake(nil) }
        }

        func write(_ data: Data, completion: @escaping (Error?) -> Void) {
            lock.lock()
            if closed {
                lock.unlock()
                completion(HTTP2Error.streamClosed("bridge closed"))
                return
            }
            var failure: Error?
            if _failDataWrites, data.count >= 9,
               data[data.startIndex + 3] == 0x00 {
                failure = HTTP2Error.protocolViolation("模拟 bridge 写失败")
            } else {
                writtenData.append(data)
            }
            let hold = _holdWrites
            if hold { held.append(completion) }
            lock.unlock()
            if let failure {
                completion(failure)
                return
            }
            if !hold { completion(nil) }
        }

        func releaseHeld(error: Error? = nil) {
            lock.lock()
            let completions = held
            held.removeAll()
            lock.unlock()
            for completion in completions { completion(error) }
        }

        func close() {
            lock.lock()
            closed = true
            lock.unlock()
        }
    }

    private static func makeClient(initialReceiveWindow: Int = HTTP2Client.defaultReceiveWindow,
                                   callbackQueue: DispatchQueue? = nil)
        -> (HTTP2Client, TestBridge) {
        var bridgeRef: TestBridge!
        let client = HTTP2Client(
            host: "127.0.0.1", port: 443, sni: "",
            privateKeyDER: nil, certificateDER: nil, pinnedServerKeyDER: nil,
            skipVerify: true,
            initialReceiveWindow: initialReceiveWindow,
            bridgeFactory: { queue in
                let bridge = TestBridge(queue: queue, callbackQueue: callbackQueue)
                bridgeRef = bridge
                return bridge
            })
        return (client, bridgeRef)
    }

    private static func startClient(_ client: HTTP2Client,
                                    timeout: TimeInterval = 3) -> Error? {
        let sem = DispatchSemaphore(value: 0)
        var result: Error?
        client.start { error in
            result = error
            sem.signal()
        }
        _ = wait(sem, timeout)
        return result
    }

    private static func openRequest(_ client: HTTP2Client,
                                    path: String = "/",
                                    endStream: Bool = true,
                                    manual: Bool = false,
                                    onHeaders: (([(String, String)]) -> Void)? = nil,
                                    onBody: ((Data) -> Void)? = nil,
                                    onFinish: (() -> Void)? = nil,
                                    onFailure: ((Error) -> Void)? = nil)
        -> HTTP2Request? {
        let sem = DispatchSemaphore(value: 0)
        var request: HTTP2Request?
        client.openRequest(headers: [
            (":method", "GET"), (":scheme", "https"),
            (":authority", "example.com"), (":path", path),
        ], endStream: endStream, manualReceiveWindow: manual) { result in
            if case .success(let req) = result { request = req }
            sem.signal()
        }
        guard wait(sem), let request else { return nil }
        if onHeaders != nil || onBody != nil || onFinish != nil || onFailure != nil {
            request.install(
                onHeaders: onHeaders ?? { _ in },
                onBody: onBody ?? { _ in },
                onFailure: onFailure ?? { _ in },
                onFinish: onFinish ?? {})
        }
        return request
    }

    private static func openPost(_ client: HTTP2Client, path: String = "/post",
                                 onFinish: (() -> Void)? = nil,
                                 onFailure: ((Error) -> Void)? = nil) -> HTTP2Request? {
        let sem = DispatchSemaphore(value: 0)
        var request: HTTP2Request?
        client.openRequest(headers: [
            (":method", "POST"), (":scheme", "https"),
            (":authority", "example.com"), (":path", path),
        ], endStream: false) { result in
            if case .success(let req) = result { request = req }
            sem.signal()
        }
        guard wait(sem), let request else { return nil }
        request.install(onHeaders: { _ in }, onBody: { _ in },
                        onFailure: onFailure ?? { _ in },
                        onFinish: onFinish ?? {})
        return request
    }

    // MARK: - 跨队列回调与生命周期竞态

    private static func runQueueAndLifecycleTests() {
        print("--- 注入型 bridge：跨队列回调 / 并发 open-close / 生命周期 ---")
        // 1. 回调全部来自独立并发队列；并发 open + 并发 close，不丢回调不崩溃。
        do {
            let callback = DispatchQueue(label: "h2.test.bridge.callback", attributes: .concurrent)
            let (client, bridge) = makeClient(callbackQueue: callback)
            let startErr = startClient(client)
            check("跨队列回调：握手成功", startErr == nil,
                  startErr?.localizedDescription ?? "")

            let tracker = Box((finished: 0, failures: 0, detail: ""))
            let group = DispatchGroup()
            for index in 0..<12 {
                group.enter()
                DispatchQueue.global().async {
                    client.openRequest(headers: [
                        (":method", "GET"), (":scheme", "https"),
                        (":authority", "example.com"), (":path", "/q\(index)"),
                    ], endStream: true) { result in
                        if case .success(let req) = result {
                            req.install(onHeaders: { _ in }, onBody: { _ in },
                                        onFailure: { error in
                                            tracker.withLock {
                                                $0.failures += 1
                                                $0.detail = "\(error)"
                                            }
                                        }, onFinish: {
                                            tracker.withLock { $0.finished += 1 }
                                        })
                        } else {
                            tracker.withLock {
                                $0.failures += 1
                                $0.detail = "open failed"
                            }
                        }
                        group.leave()
                    }
                }
            }
            _ = group.wait(timeout: .now() + 3)
            var feed = Data()
            for streamID in stride(from: 1, through: 23, by: 2) {
                feed.append(status200Headers(streamID: streamID, endStream: true))
            }
            bridge.emitData(feed)
            let allDone = waitUntil(3) { tracker.snapshot.finished == 12 }
            let snapshot = tracker.snapshot
            check("跨队列回调：12 个并发请求全部完成",
                  allDone && snapshot.failures == 0,
                  "finished=\(snapshot.finished) failures=\(snapshot.failures) \(snapshot.detail)")

            let counter = Box(0)
            let closeGroup = DispatchGroup()
            for index in 0..<8 {
                closeGroup.enter()
                DispatchQueue.global().async {
                    if index == 7 {
                        client.close()
                    } else {
                        client.openRequest(headers: [
                            (":method", "GET"), (":scheme", "https"),
                            (":authority", "example.com"), (":path", "/race\(index)"),
                        ], endStream: true) { _ in
                            counter.withLock { $0 += 1 }
                        }
                    }
                    closeGroup.leave()
                }
            }
            _ = closeGroup.wait(timeout: .now() + 3)
            _ = waitUntil(2) { counter.snapshot == 7 }
            check("并发 open/close：每个 open 回调恰好一次", counter.snapshot == 7,
                  "callbacks=\(counter.snapshot)")
            bridge.releaseHeld(error: HTTP2Error.streamClosed("cleanup"))
        }

        // 2. 两个并发 start 都必须收到回调（startCompletion 数组）。
        do {
            let (client, bridge) = makeClient()
            bridge.autoHandshake = false
            let sem = DispatchSemaphore(value: 0)
            let stats = Box((count: 0, errors: 0))
            DispatchQueue.global().async {
                client.start { error in
                    stats.withLock {
                        $0.count += 1
                        if error != nil { $0.errors += 1 }
                    }
                    sem.signal()
                }
            }
            DispatchQueue.global().async {
                client.start { error in
                    stats.withLock {
                        $0.count += 1
                        if error != nil { $0.errors += 1 }
                    }
                    sem.signal()
                }
            }
            Thread.sleep(forTimeInterval: 0.05)
            bridge.emitHandshake(nil)
            let gotBoth = wait(sem) && wait(sem)
            let snapshot = stats.snapshot
            check("并发 start()：两个回调都收到且成功",
                  gotBoth && snapshot.count == 2 && snapshot.errors == 0,
                  "count=\(snapshot.count) errors=\(snapshot.errors)")
            client.close()
        }

        // 3. 握手未完成时 close()：start 回调与 open 回调都必须收到错误。
        do {
            let (client, bridge) = makeClient()
            bridge.autoHandshake = false
            let startSem = DispatchSemaphore(value: 0)
            let openSem = DispatchSemaphore(value: 0)
            let result = Box((startErr: nil as Error?, openErr: nil as Error?))
            client.start { error in
                result.withLock { $0.startErr = error }
                startSem.signal()
            }
            client.openRequest(headers: [
                (":method", "GET"), (":scheme", "https"),
                (":authority", "example.com"), (":path", "/close-race"),
            ], endStream: true) { res in
                if case .failure(let error) = res {
                    result.withLock { $0.openErr = error }
                }
                openSem.signal()
            }
            client.close()
            let started = wait(startSem) && result.snapshot.startErr != nil
            let opened = wait(openSem) && result.snapshot.openErr != nil
            check("握手前 close()：start 与 open 回调均收到错误", started && opened,
                  "startErr=\(String(describing: result.snapshot.startErr))"
                    + " openErr=\(String(describing: result.snapshot.openErr))")

            // close() 之后的新 open 必须立即失败，不能挂成 pending。
            let afterSem = DispatchSemaphore(value: 0)
            var afterErr: Error?
            client.openRequest(headers: [
                (":method", "GET"), (":scheme", "https"),
                (":authority", "example.com"), (":path", "/after-close"),
            ], endStream: true) { res in
                if case .failure(let error) = res { afterErr = error }
                afterSem.signal()
            }
            let afterClosed = wait(afterSem, 1) && afterErr != nil
            check("close() 之后的 open 立即返回错误", afterClosed,
                  "err=\(String(describing: afterErr))")
        }
    }

    // MARK: - 终态排空 pending 与写错误传播

    private static func runPendingAndWriteErrorTests() {
        print("--- 终态排空 pending / bridge 写错误传播 ---")
        // 1. 流正常结束排空被流控阻塞的 pending 写。
        do {
            let (client, bridge) = makeClient()
            _ = startClient(client)
            let state = Box((writeErr: nil as Error?, finished: false))
            let request = openPost(client, path: "/pending") {
                state.withLock { $0.finished = true }
            } onFailure: { error in
                state.withLock { $0.writeErr = error }
            }
            guard let request else { check("流结束排空 pending：开流", false); return }
            let writeSem = DispatchSemaphore(value: 0)
            request.sendBody(Data(repeating: 0x41, count: 70_000)) { error in
                state.withLock { $0.writeErr = error }
                writeSem.signal()
            }
            _ = waitUntil(1) { !bridge.written.isEmpty }
            bridge.emitData(status200Headers(streamID: request.streamID, endStream: true))
            let drained = wait(writeSem, 2)
            let snapshot = state.snapshot
            check("流 END_STREAM 排空 pending 写且回调报错",
                  drained && snapshot.writeErr != nil && snapshot.finished,
                  "drained=\(drained) writeErr=\(String(describing: snapshot.writeErr))"
                    + " finished=\(snapshot.finished)")
            client.close()
        }

        // 2. RST_STREAM 排空 pending 写。
        do {
            let (client, bridge) = makeClient()
            _ = startClient(client)
            let state = Box((writeErr: nil as Error?, failed: false))
            let request = openPost(client, path: "/rst-pending") {
            } onFailure: { error in
                state.withLock { $0.writeErr = error; $0.failed = true }
            }
            guard let request else { check("RST 排空 pending：开流", false); return }
            let writeSem = DispatchSemaphore(value: 0)
            request.sendBody(Data(repeating: 0x42, count: 70_000)) { error in
                state.withLock { $0.writeErr = error }
                writeSem.signal()
            }
            _ = waitUntil(1) { !bridge.written.isEmpty }
            bridge.emitData(makeFrame(type: 0x03, flags: 0, streamID: request.streamID,
                                      payload: Data([0, 0, 0, 8])))
            let drained = wait(writeSem, 2)
            let snapshot = state.snapshot
            check("RST_STREAM 排空 pending 写且回调报错",
                  drained && snapshot.writeErr != nil && snapshot.failed,
                  "drained=\(drained) writeErr=\(String(describing: snapshot.writeErr))")
            client.close()
        }

        // 3. 已交给 bridge 但尚未完成的写：close() 也必须排空。
        do {
            let (client, bridge) = makeClient()
            _ = startClient(client)
            let request = openPost(client, path: "/inflight")
            guard let request else { check("在途写排空：开流", false); return }
            bridge.holdWrites = true
            let writeSem = DispatchSemaphore(value: 0)
            let writeErr = Box(nil as Error?)
            request.sendBody(Data(repeating: 0x43, count: 100)) { error in
                writeErr.withLock { $0 = error }
                writeSem.signal()
            }
            _ = waitUntil(1) { bridge.written.count > 0
                && parseFrames(bridge.written).contains { $0.type == 0x00 }
            }
            client.close()
            let drained = wait(writeSem, 2)
            check("close() 排空已交给 bridge 的在途写", drained && writeErr.snapshot != nil,
                  "drained=\(drained) err=\(String(describing: writeErr.snapshot))")
            bridge.releaseHeld(error: HTTP2Error.streamClosed("cleanup"))
        }

        // 4. bridge.write 返回错误：请求写回调与连接 onFailure 都要感知。
        do {
            let (client, bridge) = makeClient()
            _ = startClient(client)
            bridge.failDataWrites = true
            let failSem = DispatchSemaphore(value: 0)
            let state = Box((writeErr: nil as Error?, failure: nil as Error?))
            client.onFailure = { error in
                state.withLock { $0.failure = error }
                failSem.signal()
            }
            let request = openPost(client, path: "/write-error")
            guard let request else { check("写错误传播：开流", false); return }
            let writeSem = DispatchSemaphore(value: 0)
            request.sendBody(Data(repeating: 0x44, count: 100)) { error in
                state.withLock { $0.writeErr = error }
                writeSem.signal()
            }
            let gotWrite = wait(writeSem, 2)
            let gotFailure = wait(failSem, 2)
            let snapshot = state.snapshot
            check("bridge.write 错误传播到 sendBody 与 onFailure",
                  gotWrite && gotFailure && snapshot.writeErr != nil
                    && snapshot.failure != nil && client.isFailed,
                  "writeErr=\(String(describing: snapshot.writeErr))"
                    + " failure=\(String(describing: snapshot.failure))")
        }

        // 5. cancel() 同一队列块内排空被流控阻塞的 pending 写并发出 RST_STREAM(CANCEL)。
        do {
            let (client, bridge) = makeClient()
            _ = startClient(client)
            let request = openPost(client, path: "/cancel-pending")
            guard let request else { check("cancel 排空 pending：开流", false); return }
            let writeSem = DispatchSemaphore(value: 0)
            let writeErr = Box(nil as Error?)
            request.sendBody(Data(repeating: 0x45, count: 70_000)) { error in
                writeErr.withLock { $0 = error }
                writeSem.signal()
            }
            _ = waitUntil(1) { !bridge.written.isEmpty }
            request.cancel()
            let drained = wait(writeSem, 2)
            let rsts = rstCodes(bridge.written)
            check("cancel() 排空 pending 写并发出 RST_STREAM(CANCEL)",
                  drained && writeErr.snapshot != nil
                    && rsts.contains { $0.stream == request.streamID && $0.code == 8 },
                  "drained=\(drained) err=\(String(describing: writeErr.snapshot)) rsts=\(rsts)")
            client.close()
        }
    }

    // MARK: - 流控与 PADDED DATA 回补

    private static func runFlowControlTests() {
        print("--- 流控：PADDED DATA 回补 / 窗口溢出 ---")
        // 1. 手动窗口 + PADDED DATA：padding 立即回补，data 消费后才回补。
        do {
            let (client, bridge) = makeClient(initialReceiveWindow: 1024)
            _ = startClient(client)
            let body = Box(Data())
            let finished = Box(false)
            let request = openRequest(client, path: "/manual-padded", endStream: true,
                                      manual: true,
                                      onBody: { chunk in body.withLock { $0.append(chunk) } },
                                      onFinish: { finished.withLock { $0 = true } })
            guard let request else { check("手动窗口：开流", false); return }
            bridge.emitData(status200Headers(streamID: request.streamID, endStream: false))
            var padded = Data([7])
            padded.append(Data("padded-ok".utf8))
            padded.append(Data(repeating: 0, count: 7))
            bridge.emitData(dataFrame(streamID: request.streamID, payload: padded,
                                      flags: 0x8))
            _ = waitUntil(1) { body.snapshot == Data("padded-ok".utf8) }
            let afterData = windowUpdates(bridge.written)
            let hasPadding = afterData.contains { $0.stream == request.streamID && $0.inc == 8 }
                && afterData.contains { $0.stream == 0 && $0.inc == 8 }
            let hasDataUpdate = afterData.contains {
                ($0.stream == request.streamID || $0.stream == 0) && $0.inc == 9
            } || afterData.contains { $0.stream == 0 && $0.inc == 17 }
            check("PADDED DATA：手动窗口只回补 padding(8B)，不自动回补 data",
                  body.snapshot == Data("padded-ok".utf8) && hasPadding && !hasDataUpdate,
                  "body=\(String(data: body.snapshot, encoding: .utf8) ?? "nil")"
                    + " WU=\(afterData)")

            request.acknowledgeConsumed(9)
            let acked = waitUntil(1) {
                let updates = windowUpdates(bridge.written)
                return updates.contains { $0.stream == request.streamID && $0.inc == 9 }
                    && updates.contains { $0.stream == 0 && $0.inc == 9 }
            }
            check("acknowledgeConsumed(9) 回补流级与连接级窗口", acked,
                  "WU=\(windowUpdates(bridge.written))")
            bridge.emitData(status200Headers(streamID: request.streamID, endStream: true))
            _ = waitUntil(1) { finished.snapshot }
            client.close()
        }

        // 2. 手动窗口下对端超过本端通告窗口：RST_STREAM(FLOW_CONTROL_ERROR)。
        do {
            let (client, bridge) = makeClient(initialReceiveWindow: 1024)
            _ = startClient(client)
            let failed = Box(nil as Error?)
            let failSem = DispatchSemaphore(value: 0)
            let request = openRequest(client, path: "/recv-overflow", endStream: true,
                                      manual: true,
                                      onFailure: { error in
                                          failed.withLock { $0 = error }
                                          failSem.signal()
                                      })
            guard let request else { check("接收窗口溢出：开流", false); return }
            bridge.emitData(status200Headers(streamID: request.streamID, endStream: false))
            bridge.emitData(dataFrame(streamID: request.streamID,
                                      payload: Data(repeating: 0x41, count: 1024)))
            _ = waitUntil(0.5) { !bridge.written.isEmpty }
            let beforeOverflow = windowUpdates(bridge.written).filter {
                $0.stream == request.streamID
            }
            bridge.emitData(dataFrame(streamID: request.streamID, payload: Data([0x42])))
            let gotFailure = wait(failSem, 2)
            let rsts = rstCodes(bridge.written)
            check("手动窗口：未消费字节占满窗口后对端再发触发 RST_STREAM(FLOW_CONTROL_ERROR)",
                  beforeOverflow.isEmpty && gotFailure
                    && rsts.contains { $0.stream == request.streamID && $0.code == 3 }
                    && failed.snapshot != nil,
                  "beforeWU=\(beforeOverflow) rsts=\(rsts)")
            client.close()
        }

        // 3. 流级发送窗口 WINDOW_UPDATE 溢出 -> RST_STREAM(FLOW_CONTROL_ERROR)。
        do {
            let (client, bridge) = makeClient()
            _ = startClient(client)
            let failSem = DispatchSemaphore(value: 0)
            let request = openPost(client, path: "/send-overflow") {
            } onFailure: { _ in failSem.signal() }
            guard let request else { check("发送窗口溢出：开流", false); return }
            bridge.emitData(windowUpdateFrame(streamID: request.streamID,
                                              increment: 0x7fff_ffff))
            let gotFailure = wait(failSem, 2)
            let rsts = rstCodes(bridge.written)
            check("流发送窗口累加超过 2^31-1 -> RST_STREAM(FLOW_CONTROL_ERROR)",
                  gotFailure && rsts.contains { $0.stream == request.streamID && $0.code == 3 },
                  "rsts=\(rsts)")
            client.close()
        }

        // 4. 连接级发送窗口 WINDOW_UPDATE 溢出 -> 连接失败。
        do {
            let (client, bridge) = makeClient()
            _ = startClient(client)
            let failSem = DispatchSemaphore(value: 0)
            let state = Box(nil as Error?)
            client.onFailure = { error in
                state.withLock { $0 = error }
                failSem.signal()
            }
            bridge.emitData(windowUpdateFrame(streamID: 0, increment: 0x7fff_ffff))
            let failed = wait(failSem, 2)
            check("连接发送窗口累加超过 2^31-1 -> 连接失败",
                  failed && state.snapshot != nil && client.isFailed,
                  "err=\(String(describing: state.snapshot))")
        }

        // 5. 流级 WINDOW_UPDATE 增量为 0 -> RST_STREAM(PROTOCOL_ERROR)。
        do {
            let (client, bridge) = makeClient()
            _ = startClient(client)
            let failSem = DispatchSemaphore(value: 0)
            let request = openPost(client, path: "/zero-wu") {
            } onFailure: { _ in failSem.signal() }
            guard let request else { check("零增量 WINDOW_UPDATE：开流", false); return }
            bridge.emitData(windowUpdateFrame(streamID: request.streamID, increment: 0))
            let gotFailure = wait(failSem, 2)
            let rsts = rstCodes(bridge.written)
            check("流级 WINDOW_UPDATE 增量 0 -> RST_STREAM(PROTOCOL_ERROR)",
                  gotFailure && rsts.contains { $0.stream == request.streamID && $0.code == 1 },
                  "rsts=\(rsts)")
            client.close()
        }

        // 6. 隧道 CONNECT 手动窗口：消费前不回补（对端被背压停住），交付后才回补。
        do {
            let (client, bridge) = makeClient(initialReceiveWindow: 1024)
            _ = startClient(client)
            let sem = DispatchSemaphore(value: 0)
            let opened = Box(nil as HTTP2Request?)
            client.openConnect(authority: "example.com:443", extraHeaders: [],
                               manualReceiveWindow: true) { result in
                if case .success(let request) = result {
                    opened.withLock { $0 = request }
                }
                sem.signal()
            }
            guard wait(sem), let request = opened.snapshot else {
                check("隧道 CONNECT 手动窗口：开流", false)
                return
            }
            let body = Box(Data())
            request.install(onHeaders: { _ in },
                            onBody: { chunk in body.withLock { $0.append(chunk) } },
                            onFailure: { _ in }, onFinish: {})
            bridge.emitData(status200Headers(streamID: request.streamID, endStream: false))
            bridge.emitData(dataFrame(streamID: request.streamID,
                                      payload: Data(repeating: 0x42, count: 100)))
            _ = waitUntil(1) { body.snapshot.count == 100 }
            let beforeAck = windowUpdates(bridge.written).filter { $0.inc == 100 }
            request.acknowledgeConsumed(100)
            let acked = waitUntil(1) {
                let updates = windowUpdates(bridge.written)
                return updates.contains { $0.stream == request.streamID && $0.inc == 100 }
                    && updates.contains { $0.stream == 0 && $0.inc == 100 }
            }
            check("隧道 CONNECT 手动窗口：消费前背压停窗、交付后回补流级与连接级窗口",
                  body.snapshot.count == 100 && beforeAck.isEmpty && acked,
                  "beforeAck=\(beforeAck) WU=\(windowUpdates(bridge.written))")
            client.close()
        }
    }

    // MARK: - MAX_CONCURRENT_STREAMS 闸门

    private static func runMaxConcurrentStreamsTest() {
        print("--- P2：SETTINGS_MAX_CONCURRENT_STREAMS 闸门 ---")
        let (client, bridge) = makeClient()
        _ = startClient(client)
        // SETTINGS_MAX_CONCURRENT_STREAMS (id=3) = 1
        bridge.emitData(makeFrame(type: 0x04, flags: 0, streamID: 0,
                                  payload: Data([0x00, 0x03, 0x00, 0x00, 0x00, 0x01])))
        Thread.sleep(forTimeInterval: 0.1)

        let opens = Box([HTTP2Request]())
        let finished = Box([Int]())
        for index in 0..<3 {
            client.openRequest(headers: [
                (":method", "GET"), (":scheme", "https"),
                (":authority", "example.com"), (":path", "/mc\(index)"),
            ], endStream: true) { result in
                guard case .success(let request) = result else { return }
                opens.withLock { $0.append(request) }
                request.install(onHeaders: { _ in }, onBody: { _ in },
                                onFailure: { _ in }, onFinish: {
                                    finished.withLock { $0.append(request.streamID) }
                                })
            }
        }
        _ = waitUntil(0.5) { opens.snapshot.count == 1 }
        Thread.sleep(forTimeInterval: 0.1)
        let firstHeaders = headersFrames(bridge.written)
        check("MAX_CONCURRENT_STREAMS=1：仅提交首个 HEADERS",
              opens.snapshot.count == 1 && firstHeaders.count == 1
                && firstHeaders.first?.streamID == 1,
              "opens=\(opens.snapshot.count) headers=\(firstHeaders.map(\.streamID))")

        if let first = opens.snapshot.first {
            bridge.emitData(status200Headers(streamID: first.streamID, endStream: true))
        }
        let secondOpened = waitUntil(2) { opens.snapshot.count == 2 }
        let secondHeaders = headersFrames(bridge.written)
        check("首个流结束后才提交第二个 HEADERS（stream=3）",
              secondOpened && secondHeaders.count == 2
                && secondHeaders.last?.streamID == 3,
              "opens=\(opens.snapshot.count) headers=\(secondHeaders.map(\.streamID))")

        if opens.snapshot.count >= 2 {
            bridge.emitData(status200Headers(streamID: opens.snapshot[1].streamID,
                                             endStream: true))
        }
        let thirdOpened = waitUntil(2) { opens.snapshot.count == 3 }
        let thirdHeaders = headersFrames(bridge.written)
        check("第二个流结束后才提交第三个 HEADERS（stream=5）",
              thirdOpened && thirdHeaders.count == 3
                && thirdHeaders.last?.streamID == 5,
              "opens=\(opens.snapshot.count) headers=\(thirdHeaders.map(\.streamID))")
        if opens.snapshot.count >= 3 {
            bridge.emitData(status200Headers(streamID: opens.snapshot[2].streamID,
                                             endStream: true))
        }
        _ = waitUntil(1) { finished.snapshot.count == 3 }
        client.close()
    }

    // MARK: - 入站帧/流号校验

    private static func runFrameValidationTests() {
        print("--- B1-H6：入站帧长/流号/长度校验 ---")
        func expectConnectionFail(_ name: String, frames: Data,
                                  prepare: ((HTTP2Client) -> Void)? = nil) {
            let (client, bridge) = makeClient()
            let sem = DispatchSemaphore(value: 0)
            client.onFailure = { _ in sem.signal() }
            _ = startClient(client)
            prepare?(client)
            bridge.emitData(frames)
            let failed = wait(sem, 2)
            check(name, failed && client.isFailed,
                  "failed=\(failed) isFailed=\(client.isFailed)")
            client.close()
        }

        expectConnectionFail("DATA 流号 0 报连接错误",
                             frames: dataFrame(streamID: 0, payload: Data()))
        expectConnectionFail("SETTINGS 流号非 0 报连接错误",
                             frames: makeFrame(type: 0x04, flags: 0, streamID: 1,
                                               payload: Data()))
        expectConnectionFail("SETTINGS 长度非 6 倍数报错",
                             frames: makeFrame(type: 0x04, flags: 0, streamID: 0,
                                               payload: Data(repeating: 0, count: 5)))
        expectConnectionFail("SETTINGS ACK 带负载报错",
                             frames: makeFrame(type: 0x04, flags: 0x1, streamID: 0,
                                               payload: Data(repeating: 0, count: 6)))
        expectConnectionFail("PING 流号非 0 报连接错误",
                             frames: makeFrame(type: 0x06, flags: 0, streamID: 1,
                                               payload: Data(repeating: 0, count: 8)))
        expectConnectionFail("WINDOW_UPDATE 长度非 4 报错",
                             frames: makeFrame(type: 0x08, flags: 0, streamID: 0,
                                               payload: Data(repeating: 0, count: 3)))
        expectConnectionFail("RST_STREAM 流号 0 报连接错误",
                             frames: makeFrame(type: 0x03, flags: 0, streamID: 0,
                                               payload: Data(repeating: 0, count: 4)))
        expectConnectionFail("RST_STREAM 长度非 4 报错",
                             frames: makeFrame(type: 0x03, flags: 0, streamID: 1,
                                               payload: Data(repeating: 0, count: 3)))
        expectConnectionFail("GOAWAY 流号非 0 报连接错误",
                             frames: makeFrame(type: 0x07, flags: 0, streamID: 1,
                                               payload: Data(repeating: 0, count: 8)))
        expectConnectionFail("帧长超过本端广告 65536 报错",
                             frames: makeFrame(type: 0x00, flags: 0, streamID: 1,
                                               payload: Data(repeating: 0, count: 65_537)))
        // CONTINUATION 累计块 > 256 KiB
        var bigHeaders = Data()
        bigHeaders.append(makeFrame(type: 0x01, flags: 0, streamID: 1,
                                    payload: Data(repeating: 0x41, count: 65_536)))
        for _ in 0..<4 {
            bigHeaders.append(makeFrame(type: 0x09, flags: 0, streamID: 1,
                                        payload: Data(repeating: 0x42, count: 65_536)))
        }
        expectConnectionFail("HEADERS/CONTINUATION 块超过 256 KiB 报错",
                             frames: bigHeaders)
        expectConnectionFail("意外的 CONTINUATION 报错",
                             frames: makeFrame(type: 0x09, flags: 0x4, streamID: 1,
                                               payload: Data(repeating: 0x41, count: 4)))
        expectConnectionFail("SETTINGS_INITIAL_WINDOW_SIZE 超过 2^31-1 报连接错误",
                             frames: makeFrame(type: 0x04, flags: 0, streamID: 0,
                                               payload: Data([0x00, 0x04, 0xff, 0xff, 0xff, 0xff])))

        // install 前缓冲超过上限：取消流并只在 install 后交付 failure。
        do {
            let (client, bridge) = makeClient()
            _ = startClient(client)
            guard let request = openRequest(client, path: "/pre-install", endStream: true) else {
                check("install 前缓冲上限：开流", false)
                return
            }
            var huge = Data()
            for _ in 0..<17 {
                huge.append(dataFrame(streamID: request.streamID,
                                      payload: Data(repeating: 0x61, count: 65_536)))
            }
            bridge.emitData(huge)
            let cancelled = waitUntil(2) {
                rstCodes(bridge.written).contains {
                    $0.stream == request.streamID && $0.code == 8
                }
            }
            let failSem = DispatchSemaphore(value: 0)
            let failure = Box(nil as Error?)
            request.install(onHeaders: { _ in }, onBody: { _ in },
                            onFailure: { error in
                                failure.withLock { $0 = error }
                                failSem.signal()
                            }, onFinish: {})
            let gotFailure = wait(failSem, 2)
            check("install 前缓冲超过 1 MiB：取消流并在 install 后交付 failure",
                  cancelled && gotFailure && failure.snapshot != nil,
                  "cancelled=\(cancelled) err=\(String(describing: failure.snapshot))")
            client.close()
        }
    }

    // MARK: - P2：HPACK 单字符串上限

    private static func hpackLiteralStringHeader(length: Int) -> Data {
        var block = Data([0x00, 0x01, 0x78]) // literal without indexing, new name "x"
        block.append(0x7f) // 7-bit prefix, H=0
        var remainder = length - 127
        while remainder >= 128 {
            block.append(UInt8(remainder & 0x7f) | 0x80)
            remainder >>= 7
        }
        block.append(UInt8(remainder))
        block.append(Data(repeating: 0x61, count: length))
        return block
    }

    private static func runHPACKLimitTests() {
        print("--- P2：HPACK 单字符串/单字段上限 ---")
        do {
            let decoder = HPACKDecoder()
            var rejected = false
            do {
                _ = try decoder.decode(hpackLiteralStringHeader(length: 65_537))
            } catch {
                rejected = true
            }
            check("HPACK 字符串长度 > 64 KiB 在解码前被拒绝", rejected)
        }
        do {
            let decoder = HPACKDecoder()
            do {
                let fields = try decoder.decode(hpackLiteralStringHeader(length: 65_536))
                check("HPACK 64 KiB 字符串边界仍可解码",
                      fields.count == 1 && fields[0].0 == "x"
                        && fields[0].1.utf8.count == 65_536,
                      "count=\(fields.count)")
            } catch {
                check("HPACK 64 KiB 字符串边界仍可解码", false, "\(error)")
            }
        }
    }

    // MARK: - 真实 TLS：空 SNI / IP SAN / DNS SNI

    private static func readCADER(_ path: String) -> Data? {
        guard let pem = try? String(contentsOfFile: path, encoding: .utf8) else { return nil }
        let body = pem.components(separatedBy: .newlines)
            .filter { !$0.hasPrefix("-----") }
            .joined()
        return Data(base64Encoded: body)
    }

    private static func makeTLSClient(host: String, port: UInt16, sni: String,
                                      skipVerify: Bool, rootCA: Data?,
                                      timeout: TimeInterval = 10)
        -> (HTTP2Client, Error?) {
        let client = HTTP2Client(
            host: host, port: port, sni: sni,
            privateKeyDER: nil, certificateDER: nil, pinnedServerKeyDER: nil,
            skipVerify: skipVerify, rootCADER: rootCA)
        let sem = DispatchSemaphore(value: 0)
        var result: Error?
        client.start { error in
            result = error
            sem.signal()
        }
        _ = wait(sem, timeout)
        return (client, result)
    }

    private static func getTLS(_ client: HTTP2Client,
                               authority: String) -> (status: Int, body: Data, error: Error?) {
        let sem = DispatchSemaphore(value: 0)
        let state = Box((status: 0, body: Data(), error: nil as Error?))
        client.openRequest(headers: [
            (":method", "GET"), (":scheme", "https"),
            (":authority", authority), (":path", "/"),
        ], endStream: true) { result in
            switch result {
            case .failure(let error):
                state.withLock { $0.error = error }
                sem.signal()
            case .success(let request):
                request.install(
                    onHeaders: { fields in
                        let status = Int(fields.first { $0.0 == ":status" }?.1 ?? "0") ?? 0
                        state.withLock { $0.status = status }
                    },
                    onBody: { data in state.withLock { $0.body.append(data) } },
                    onFailure: { error in
                        state.withLock { $0.error = error }
                        sem.signal()
                    },
                    onFinish: { sem.signal() })
            }
        }
        _ = wait(sem, 10)
        return state.snapshot
    }

    private static func runTLSTests(ipPort: UInt16, dnsPort: UInt16, caPath: String) {
        print("--- 真实 TLS：空 SNI / IP SAN / DNS SNI ---")
        guard let caDER = readCADER(caPath) else {
            check("读取测试 CA", false, caPath)
            return
        }

        // 1. 空 SNI + IP 字面量：证书 IP SAN 匹配 -> 通过。
        do {
            let (client, err) = makeTLSClient(host: "127.0.0.1", port: ipPort,
                                              sni: "", skipVerify: false,
                                              rootCA: caDER)
            check("空 SNI + IP SAN 匹配：握手成功", err == nil,
                  err?.localizedDescription ?? "")
            if err == nil {
                check("空 SNI + IP SAN 匹配：negotiatedALPN=h2",
                      client.negotiatedALPN == "h2",
                      String(describing: client.negotiatedALPN))
                let response = getTLS(client, authority: "127.0.0.1:\(ipPort)")
                check("空 SNI + IP SAN 匹配：GET / 返回 200 hello-h2",
                      response.status == 200 && response.body == Data("hello-h2".utf8)
                        && response.error == nil,
                      "status=\(response.status) body=\(String(data: response.body, encoding: .utf8) ?? "nil")"
                        + " err=\(String(describing: response.error))")
            }
            client.close()
        }

        // 2. 正常 DNS SNI：证书 DNS SAN 匹配 -> 通过。
        do {
            let (client, err) = makeTLSClient(host: "127.0.0.1", port: ipPort,
                                              sni: "localhost", skipVerify: false,
                                              rootCA: caDER)
            check("DNS SNI=localhost 匹配：握手成功", err == nil,
                  err?.localizedDescription ?? "")
            if err == nil {
                let response = getTLS(client, authority: "localhost:\(ipPort)")
                check("DNS SNI=localhost 匹配：GET / 返回 200",
                      response.status == 200 && response.body == Data("hello-h2".utf8),
                      "status=\(response.status)")
            }
            client.close()
        }

        // 3. 空 SNI + IP 字面量，但证书只有 DNS SAN：必须按 IP SAN 校验失败。
        do {
            let (client, err) = makeTLSClient(host: "127.0.0.1", port: dnsPort,
                                              sni: "", skipVerify: false,
                                              rootCA: caDER)
            check("空 SNI + DNS-only 证书对 IP 字面量：fail-closed",
                  err != nil, "unexpected success")
            client.close()
        }

        // 4. SNI 与证书不匹配：fail-closed。
        do {
            let (client, err) = makeTLSClient(host: "127.0.0.1", port: ipPort,
                                              sni: "wrong.example.com",
                                              skipVerify: false, rootCA: caDER)
            check("SNI=wrong.example.com 与证书不匹配：fail-closed",
                  err != nil, "unexpected success")
            client.close()
        }

        // 5. skipVerify=true 时跳过证书校验（显式配置才放行）。
        do {
            let (client, err) = makeTLSClient(host: "127.0.0.1", port: dnsPort,
                                              sni: "", skipVerify: true,
                                              rootCA: nil)
            check("skipVerify=true 时显式跳过证书校验", err == nil,
                  err?.localizedDescription ?? "")
            client.close()
        }

        // 6. 无有效 SNI 且无 host：未配置 pin 时必须 fail-closed。
        do {
            let (client, err) = makeTLSClient(host: "", port: dnsPort,
                                              sni: "", skipVerify: false,
                                              rootCA: caDER)
            let message = err?.localizedDescription ?? ""
            check("空 SNI + 空 host 且无 pin：fail-closed",
                  err != nil && message.contains("缺少有效 SNI/host"),
                  "err=\(String(describing: err))")
            client.close()
        }
    }

    // MARK: - 主入口

    static func main() {
        print("=== HTTP/2 安全与生命周期自检 ===")
        runQueueAndLifecycleTests()
        runPendingAndWriteErrorTests()
        runFlowControlTests()
        runMaxConcurrentStreamsTest()
        runFrameValidationTests()
        runHPACKLimitTests()

        if CommandLine.arguments.count >= 4,
           let ipPort = UInt16(CommandLine.arguments[1]),
           let dnsPort = UInt16(CommandLine.arguments[2]) {
            runTLSTests(ipPort: ipPort, dnsPort: dnsPort,
                        caPath: CommandLine.arguments[3])
        } else {
            print("--- 跳过真实 TLS 测试（未提供 ipPort dnsPort caPemPath） ---")
        }

        print("  \(passed) passed, \(failed) failed")
        if failed > 0 { exit(1) }
    }
}
