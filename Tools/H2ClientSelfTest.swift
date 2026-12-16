import Foundation
import Darwin

@main
struct H2ClientSelfTest {
    private static var passed = 0
    private static var failed = 0

    private static func check(_ name: String, _ ok: Bool,
                              _ detail: @autoclosure () -> String = "") {
        if ok { passed += 1; print("  PASS  \(name)") }
        else {
            failed += 1
            let extra = detail()
            print("  FAIL  \(name)\(extra.isEmpty ? "" : "：\(extra)")")
        }
    }

    private static func header(_ fields: [(String, String)], _ name: String) -> String? {
        fields.first { $0.0.lowercased() == name.lowercased() }?.1
    }

    /// 发一个请求并收集响应头/尾/body；返回 (status, body, trailers)。
    private static func exchange(_ client: HTTP2Client,
                                 headers: [(String, String)],
                                 body: Data? = nil) -> (Int, Data, [(String, String)]) {
        let sem = DispatchSemaphore(value: 0)
        var status = 0
        var bodyOut = Data()
        var trailers: [(String, String)] = []
        var headersSeen = 0
        var failure: Error?
        client.openRequest(headers: headers, endStream: body == nil) { result in
            switch result {
            case .failure(let error):
                failure = error
                sem.signal()
            case .success(let request):
                request.install(onHeaders: { fields in
                    headersSeen += 1
                    if headersSeen == 1 {
                        status = Int(header(fields, ":status") ?? "0") ?? 0
                    } else {
                        trailers.append(contentsOf: fields)
                    }
                }, onBody: { data in
                    bodyOut.append(data)
                }, onFailure: { error in
                    failure = error
                    sem.signal()
                }, onFinish: {
                    sem.signal()
                })
                if let body {
                    request.sendBody(body) { error in
                        if let error { failure = error; sem.signal(); return }
                        request.finishSend()
                    }
                }
            }
        }
        _ = sem.wait(timeout: .now() + 10)
        if let failure { print("    [debug] failure=\(failure)") }
        return (status, bodyOut, trailers)
    }

    static func main() {
        guard CommandLine.arguments.count >= 2,
              let port = UInt16(CommandLine.arguments[1]) else {
            print("用法: h2-client-selftest <port>")
            exit(2)
        }
        print("=== HTTP/2 客户端通用请求自检（h2c origin 127.0.0.1:\(port)） ===")

        let queue = DispatchQueue(label: "h2.test.client")
        let client = HTTP2Client(
            host: "127.0.0.1", port: port, sni: "",
            privateKeyDER: nil, certificateDER: nil, pinnedServerKeyDER: nil,
            skipVerify: true,
            bridgeFactory: { q in
                try! PlainH2Bridge(host: "127.0.0.1", port: port, queue: q)
            })
        var startError: Error?
        let startSem = DispatchSemaphore(value: 0)
        client.start { error in
            startError = error
            startSem.signal()
        }
        check("连接/前言", startSem.wait(timeout: .now() + 10) == .success
              && startError == nil, startError?.localizedDescription ?? "")

        let get = exchange(client, headers: [
            (":method", "GET"), (":scheme", "http"),
            (":authority", "127.0.0.1:\(port)"), (":path", "/"),
            ("user-agent", "h2-selftest"),
        ])
        check("GET status=200", get.0 == 200, "\(get.0)")
        check("GET body", get.1 == Data("hello-h2".utf8),
              "\(String(data: get.1, encoding: .utf8) ?? "nil")")

        let payload = Data((0..<8192).map { UInt8($0 % 251) })
        let post = exchange(client, headers: [
            (":method", "POST"), (":scheme", "http"),
            (":authority", "127.0.0.1:\(port)"), (":path", "/echo"),
            ("content-length", "\(payload.count)"),
        ], body: payload)
        check("POST status=200", post.0 == 200, "\(post.0)")
        check("POST 8192B echo", post.1 == payload,
              "len=\(post.1.count)")

        let created = exchange(client, headers: [
            (":method", "GET"), (":scheme", "http"),
            (":authority", "127.0.0.1:\(port)"), (":path", "/status"),
        ])
        check("GET 非 200 status=201", created.0 == 201, "\(created.0)")

        let trailers = exchange(client, headers: [
            (":method", "GET"), (":scheme", "http"),
            (":authority", "127.0.0.1:\(port)"), (":path", "/trailers"),
        ])
        check("trailers body", trailers.1 == Data("with-trailers".utf8),
              "\(String(data: trailers.1, encoding: .utf8) ?? "nil")")
        check("trailers 字段", header(trailers.2, "x-trailer") == "yes",
              "\(trailers.2)")

        client.close()
        _ = queue

        runFrameParsingTests()
        runFlowControlAndLifecycleTests()

        print("  \(passed) passed, \(failed) failed")
        if failed > 0 { exit(1) }
    }

    private final class MockH2Bridge: H2TLSBridge, @unchecked Sendable {
        let queue: DispatchQueue
        var handshakeMilliseconds: Double = 0
        var negotiatedALPN: String? { nil }
        var handshakeHandler: ((Error?) -> Void)?
        var dataHandler: ((Data) -> Void)?
        var failureHandler: ((Error) -> Void)?
        private let lock = NSLock()
        private(set) var written = Data()

        init(queue: DispatchQueue) { self.queue = queue }
        func start() { queue.async { self.handshakeHandler?(nil) } }
        func write(_ data: Data, completion: @escaping (Error?) -> Void) {
            lock.lock(); written.append(data); lock.unlock()
            completion(nil)
        }
        func close() {}
        func feed(_ data: Data) { queue.async { self.dataHandler?(data) } }
        func snapshotWritten() -> Data { lock.lock(); defer { lock.unlock() }; return written }
    }

    private static func makeH2Frame(type: UInt8, flags: UInt8, streamID: UInt32, payload: Data) -> Data {
        var out = Data(capacity: 9 + payload.count)
        let len = payload.count
        out.append(UInt8((len >> 16) & 0xff))
        out.append(UInt8((len >> 8) & 0xff))
        out.append(UInt8(len & 0xff))
        out.append(type)
        out.append(flags)
        let sid = streamID & 0x7fffffff
        out.append(UInt8((sid >> 24) & 0xff))
        out.append(UInt8((sid >> 16) & 0xff))
        out.append(UInt8((sid >> 8) & 0xff))
        out.append(UInt8(sid & 0xff))
        out.append(payload)
        return out
    }

    private static func parseWindowUpdates(from wire: Data) -> [(streamID: UInt32, inc: UInt32)] {
        let preface = Data("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".utf8)
        var off = wire.starts(with: preface) ? preface.count : 0
        var out: [(UInt32, UInt32)] = []
        while off + 9 <= wire.count {
            let len = (Int(wire[off]) << 16) | (Int(wire[off + 1]) << 8) | Int(wire[off + 2])
            let type = wire[off + 3]
            let sid = (UInt32(wire[off + 5]) << 24 | UInt32(wire[off + 6]) << 16
                | UInt32(wire[off + 7]) << 8 | UInt32(wire[off + 8])) & 0x7fffffff
            off += 9
            guard off + len <= wire.count else { break }
            if type == 0x08 && len == 4 {
                let inc = (UInt32(wire[off]) << 24 | UInt32(wire[off + 1]) << 16
                    | UInt32(wire[off + 2]) << 8 | UInt32(wire[off + 3])) & 0x7fffffff
                out.append((sid, inc))
            }
            off += len
        }
        return out
    }

    private static func runFrameParsingTests() {
        print("--- 帧解析单元测试（PADDED HEADERS/DATA + GOAWAY ErrorCode） ---")
        // 1. PADDED HEADERS + PADDED DATA + WINDOW_UPDATE 按原始长度回补
        do {
            var bridgeRef: MockH2Bridge?
            let client = HTTP2Client(
                host: "127.0.0.1", port: 443, sni: "",
                privateKeyDER: nil, certificateDER: nil, pinnedServerKeyDER: nil,
                skipVerify: true,
                bridgeFactory: { q in
                    let b = MockH2Bridge(queue: q)
                    bridgeRef = b
                    return b
                })
            let startSem = DispatchSemaphore(value: 0)
            client.start { _ in startSem.signal() }
            _ = startSem.wait(timeout: .now() + 2)
            guard let bridge = bridgeRef else {
                check("PADDED MockBridge 创建", false); return
            }

            let reqSem = DispatchSemaphore(value: 0)
            var gotStatus = 0
            var gotBody = Data()
            var gotErr: Error?
            client.openRequest(headers: [
                (":method", "GET"), (":scheme", "http"),
                (":authority", "example.com"), (":path", "/padded"),
            ], endStream: true) { result in
                guard case .success(let req) = result else {
                    reqSem.signal(); return
                }
                req.install(onHeaders: { fields in
                    gotStatus = Int(header(fields, ":status") ?? "0") ?? 0
                }, onBody: { data in
                    gotBody.append(data)
                }, onFailure: { err in
                    gotErr = err; reqSem.signal()
                }, onFinish: {
                    reqSem.signal()
                })
                // 喂入：空 SETTINGS + PADDED HEADERS(:status=200, pad=5) + PADDED DATA("padded-ok", pad=7)
                var feedBuf = Data()
                feedBuf.append(makeH2Frame(type: 0x04, flags: 0, streamID: 0, payload: Data()))
                // HPACK indexed :status=200 是 0x88；前后加 padLen=5 与 5 字节 0x00 padding
                var hPayload = Data([5, 0x88])
                hPayload.append(Data(repeating: 0x00, count: 5))
                feedBuf.append(makeH2Frame(type: 0x01, flags: 0x04 | 0x08, streamID: 1, payload: hPayload))
                var dPayload = Data([7])
                dPayload.append(Data("padded-ok".utf8))
                dPayload.append(Data(repeating: 0x00, count: 7))
                feedBuf.append(makeH2Frame(type: 0x00, flags: 0x01 | 0x08, streamID: 1, payload: dPayload))
                bridge.feed(feedBuf)
            }
            _ = reqSem.wait(timeout: .now() + 2)
            check("PADDED HEADERS 正确剥离尾部 padding (status=200)",
                  gotStatus == 200 && gotErr == nil,
                  "status=\(gotStatus) err=\(String(describing: gotErr))")
            check("PADDED DATA 正确剥离 padLen 与尾部 padding",
                  gotBody == Data("padded-ok".utf8),
                  "got=\(gotBody.count)B \(String(data: gotBody, encoding: .utf8) ?? "<bin>")")
            let updates = parseWindowUpdates(from: bridge.snapshotWritten())
            let hasConnWU17 = updates.contains { $0.streamID == 0 && $0.inc == 17 }
            check("PADDED DATA 连接级 WINDOW_UPDATE 按原始 payload.count(17)",
                  hasConnWU17, "updates=\(updates)")
            client.close()
        }

        // 2. GOAWAY 读取字节 4..<8 的 ErrorCode（而非 0..<4 的 Last-Stream-ID）
        do {
            var bridgeRef: MockH2Bridge?
            let client = HTTP2Client(
                host: "127.0.0.1", port: 443, sni: "",
                privateKeyDER: nil, certificateDER: nil, pinnedServerKeyDER: nil,
                skipVerify: true,
                bridgeFactory: { q in
                    let b = MockH2Bridge(queue: q)
                    bridgeRef = b
                    return b
                })
            let startSem = DispatchSemaphore(value: 0)
            client.start { _ in startSem.signal() }
            _ = startSem.wait(timeout: .now() + 2)
            guard let bridge = bridgeRef else { return }

            let failSem = DispatchSemaphore(value: 0)
            var errMsg = ""
            client.openRequest(headers: [
                (":method", "GET"), (":scheme", "http"),
                (":authority", "example.com"), (":path", "/goaway"),
            ], endStream: true) { result in
                guard case .success(let req) = result else { failSem.signal(); return }
                req.install(onHeaders: { _ in }, onBody: { _ in }, onFailure: { err in
                    errMsg = err.localizedDescription
                    failSem.signal()
                }, onFinish: { failSem.signal() })
                // Last-Stream-ID = 1, ErrorCode = 11 (ENHANCE_YOUR_CALM)
                let goaway = Data([0, 0, 0, 1, 0, 0, 0, 11])
                bridge.feed(makeH2Frame(type: 0x07, flags: 0, streamID: 0, payload: goaway))
            }
            _ = failSem.wait(timeout: .now() + 2)
            check("GOAWAY 正确读取字节 4..<8 错误码 (code=11)",
                  errMsg.contains("code=11"), "err=\(errMsg)")
            client.close()
        }

        // 3. GOAWAY 负载 < 8 字节报帧大小/协议错误
        do {
            var bridgeRef: MockH2Bridge?
            let client = HTTP2Client(
                host: "127.0.0.1", port: 443, sni: "",
                privateKeyDER: nil, certificateDER: nil, pinnedServerKeyDER: nil,
                skipVerify: true,
                bridgeFactory: { q in
                    let b = MockH2Bridge(queue: q)
                    bridgeRef = b
                    return b
                })
            let startSem = DispatchSemaphore(value: 0)
            client.start { _ in startSem.signal() }
            _ = startSem.wait(timeout: .now() + 2)
            guard let bridge = bridgeRef else { return }

            let failSem = DispatchSemaphore(value: 0)
            var gotProtoErr = false
            var errDesc = ""
            client.openRequest(headers: [
                (":method", "GET"), (":scheme", "http"),
                (":authority", "example.com"), (":path", "/goaway-short"),
            ], endStream: true) { result in
                guard case .success(let req) = result else { failSem.signal(); return }
                req.install(onHeaders: { _ in }, onBody: { _ in }, onFailure: { err in
                    errDesc = "\(err)"
                    if case HTTP2Error.protocolViolation = err { gotProtoErr = true }
                    failSem.signal()
                }, onFinish: { failSem.signal() })
                bridge.feed(makeH2Frame(type: 0x07, flags: 0, streamID: 0, payload: Data([0, 0, 0, 1])))
            }
            _ = failSem.wait(timeout: .now() + 2)
            check("GOAWAY 短负载 (<8B) 报协议错误", gotProtoErr, "err=\(errDesc)")
            client.close()
        }
    }

    private static func runFlowControlAndLifecycleTests() {
        print("--- 流控与生命周期单元测试（取消流窗口回补 / 负流发送窗口 / 队列排空） ---")
        // 1. 已取消流收到 DATA 仍向 stream 0 回补连接级 WINDOW_UPDATE
        do {
            var bridgeRef: MockH2Bridge?
            let client = HTTP2Client(
                host: "127.0.0.1", port: 443, sni: "",
                privateKeyDER: nil, certificateDER: nil, pinnedServerKeyDER: nil,
                skipVerify: true,
                bridgeFactory: { q in
                    let b = MockH2Bridge(queue: q)
                    bridgeRef = b
                    return b
                })
            let startSem = DispatchSemaphore(value: 0)
            client.start { _ in startSem.signal() }
            _ = startSem.wait(timeout: .now() + 2)
            guard let bridge = bridgeRef else { return }

            let openSem = DispatchSemaphore(value: 0)
            var reqRef: HTTP2Request?
            client.openRequest(headers: [
                (":method", "GET"), (":scheme", "http"),
                (":authority", "example.com"), (":path", "/cancel-wu"),
            ], endStream: true) { result in
                if case .success(let req) = result { reqRef = req }
                openSem.signal()
            }
            _ = openSem.wait(timeout: .now() + 2)
            reqRef?.cancel()
            Thread.sleep(forTimeInterval: 0.05)
            // 取消后再给 stream 1 喂 1000B DATA
            bridge.feed(makeH2Frame(type: 0x00, flags: 0, streamID: 1, payload: Data(repeating: 0x41, count: 1000)))
            Thread.sleep(forTimeInterval: 0.05)
            let updates = parseWindowUpdates(from: bridge.snapshotWritten())
            let hasConn1000 = updates.contains { $0.streamID == 0 && $0.inc == 1000 }
            let hasStream1000 = updates.contains { $0.streamID == 1 && $0.inc == 1000 }
            check("已取消流 DATA 仍回补连接级 WINDOW_UPDATE(1000)",
                  hasConn1000 && !hasStream1000, "updates=\(updates)")
            client.close()
        }

        // 2. SETTINGS 缩小 INITIAL_WINDOW_SIZE 后允许负流发送窗口
        do {
            var bridgeRef: MockH2Bridge?
            let client = HTTP2Client(
                host: "127.0.0.1", port: 443, sni: "",
                privateKeyDER: nil, certificateDER: nil, pinnedServerKeyDER: nil,
                skipVerify: true,
                bridgeFactory: { q in
                    let b = MockH2Bridge(queue: q)
                    bridgeRef = b
                    return b
                })
            let startSem = DispatchSemaphore(value: 0)
            client.start { _ in startSem.signal() }
            _ = startSem.wait(timeout: .now() + 2)
            guard let bridge = bridgeRef else { return }

            let openSem = DispatchSemaphore(value: 0)
            var reqRef: HTTP2Request?
            client.openRequest(headers: [
                (":method", "POST"), (":scheme", "http"),
                (":authority", "example.com"), (":path", "/neg-win"),
            ], endStream: false) { result in
                if case .success(let req) = result { reqRef = req }
                openSem.signal()
            }
            _ = openSem.wait(timeout: .now() + 2)
            guard let req = reqRef else { check("负窗口测试开流", false); return }

            let firstSem = DispatchSemaphore(value: 0)
            req.sendBody(Data(repeating: 0x42, count: 50000)) { _ in firstSem.signal() }
            _ = firstSem.wait(timeout: .now() + 2)
            // SETTINGS_INITIAL_WINDOW_SIZE (id=4) = 10000 -> delta = -55535 -> window = 15535 - 55535 = -40000
            let settingsPayload = Data([0x00, 0x04, 0x00, 0x00, 0x27, 0x10])
            bridge.feed(makeH2Frame(type: 0x04, flags: 0, streamID: 0, payload: settingsPayload))
            Thread.sleep(forTimeInterval: 0.05)

            let secondSem = DispatchSemaphore(value: 0)
            var secondSentEarly = false
            req.sendBody(Data(repeating: 0x43, count: 1000)) { _ in
                secondSem.signal()
            }
            // 先给 +30000（窗口应为 -10000，绝不能发送）
            bridge.feed(makeH2Frame(type: 0x08, flags: 0, streamID: 1,
                                    payload: Data([0x00, 0x00, 0x75, 0x30])))
            if secondSem.wait(timeout: .now() + 0.15) == .success {
                secondSentEarly = true
            }
            // 再给 +15000（窗口应为 +5000，此时才发送完成）
            bridge.feed(makeH2Frame(type: 0x08, flags: 0, streamID: 1,
                                    payload: Data([0x00, 0x00, 0x3A, 0x98])))
            let finishedAfterPositive = secondSentEarly ? false : (secondSem.wait(timeout: .now() + 1) == .success)
            check("负流发送窗口：+30000 仍阻塞、再 +15000 后恢复发送",
                  !secondSentEarly && finishedAfterPositive,
                  "early=\(secondSentEarly) afterPos=\(finishedAfterPositive)")
            client.close()
        }

        // 3. HTTP2Request.cancel() 回调 pending 写 + HTTP2Client.close() 排空 pendingRequests & startCompletion
        do {
            var bridgeRef: MockH2Bridge?
            let client = HTTP2Client(
                host: "127.0.0.1", port: 443, sni: "",
                privateKeyDER: nil, certificateDER: nil, pinnedServerKeyDER: nil,
                skipVerify: true,
                bridgeFactory: { q in
                    let b = MockH2Bridge(queue: q)
                    bridgeRef = b
                    return b
                })
            let startSem = DispatchSemaphore(value: 0)
            client.start { _ in startSem.signal() }
            _ = startSem.wait(timeout: .now() + 2)
            _ = bridgeRef

            let openSem = DispatchSemaphore(value: 0)
            var reqRef: HTTP2Request?
            client.openRequest(headers: [
                (":method", "POST"), (":scheme", "http"),
                (":authority", "example.com"), (":path", "/cancel-pending"),
            ], endStream: false) { result in
                if case .success(let req) = result { reqRef = req }
                openSem.signal()
            }
            _ = openSem.wait(timeout: .now() + 2)
            if let req = reqRef {
                // 发超过 65535B 保证第二条留在 pending 里
                let blockedSem = DispatchSemaphore(value: 0)
                var blockedErr: Error?
                req.sendBody(Data(repeating: 0x44, count: 70000)) { _ in }
                req.sendBody(Data(repeating: 0x45, count: 1024)) { err in
                    blockedErr = err
                    blockedSem.signal()
                }
                req.cancel()
                let got = blockedSem.wait(timeout: .now() + 1) == .success && blockedErr != nil
                check("HTTP2Request.cancel() 回调并清空 pending 写", got, "err=\(String(describing: blockedErr))")
            }
            client.close()
        }

        // 4. HTTP2Client.close() 在握手未完成时排空 pendingRequests 与 startCompletion
        do {
            final class NeverStartBridge: H2TLSBridge, @unchecked Sendable {
                var handshakeMilliseconds: Double = 0
                var negotiatedALPN: String? { nil }
                var handshakeHandler: ((Error?) -> Void)?
                var dataHandler: ((Data) -> Void)?
                var failureHandler: ((Error) -> Void)?
                func start() {}
                func write(_ data: Data, completion: @escaping (Error?) -> Void) { completion(nil) }
                func close() {}
            }
            let client = HTTP2Client(
                host: "127.0.0.1", port: 443, sni: "",
                privateKeyDER: nil, certificateDER: nil, pinnedServerKeyDER: nil,
                skipVerify: true,
                bridgeFactory: { _ in NeverStartBridge() })
            let startSem = DispatchSemaphore(value: 0)
            let reqSem = DispatchSemaphore(value: 0)
            var startErr: Error?
            var reqErr: Error?
            client.start { err in startErr = err; startSem.signal() }
            client.openRequest(headers: [
                (":method", "GET"), (":scheme", "http"),
                (":authority", "example.com"), (":path", "/pending-close"),
            ], endStream: true) { result in
                if case .failure(let err) = result { reqErr = err }
                reqSem.signal()
            }
            client.close()
            let sOk = startSem.wait(timeout: .now() + 1) == .success && startErr != nil
            let rOk = reqSem.wait(timeout: .now() + 1) == .success && reqErr != nil
            check("HTTP2Client.close() 排空 startCompletion 与 pendingRequests",
                  sOk && rOk, "startOk=\(sOk) reqOk=\(rOk)")
        }
    }
}
