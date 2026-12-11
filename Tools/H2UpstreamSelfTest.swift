import Foundation

/// `H2UpstreamStream` 自检：h1 请求进、h1 响应出，底层是真实 h2c 帧。
@main
struct H2UpstreamSelfTest {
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

    private static func splitHead(_ data: Data) -> (head: String, body: Data)? {
        guard let range = data.range(of: Data("\r\n\r\n".utf8)) else { return nil }
        let head = String(data: data[..<range.lowerBound], encoding: .utf8) ?? ""
        return (head, Data(data[range.upperBound...]))
    }

    private static func dechunk(_ data: Data) -> (Data, [String: String]) {
        var out = Data()
        var trailers: [String: String] = [:]
        var rest = data
        while let lineEnd = rest.range(of: Data("\r\n".utf8)) {
            let line = String(data: rest[..<lineEnd.lowerBound], encoding: .utf8) ?? ""
            rest.removeSubrange(..<lineEnd.upperBound)
            if line.isEmpty { continue }
            if let size = Int(line, radix: 16) {
                if size == 0 {
                    // trailers
                    while let tEnd = rest.range(of: Data("\r\n".utf8)) {
                        let tline = String(data: rest[..<tEnd.lowerBound], encoding: .utf8) ?? ""
                        rest.removeSubrange(..<tEnd.upperBound)
                        if tline.isEmpty { break }
                        if let c = tline.firstIndex(of: ":") {
                            trailers[tline[..<c].lowercased()] =
                                tline[tline.index(after: c)...].trimmingCharacters(in: .whitespaces)
                        }
                    }
                    break
                }
                guard rest.count >= size + 2 else { break }
                out.append(rest.prefix(size))
                rest.removeFirst(size + 2)
            }
        }
        return (out, trailers)
    }

    private static func roundTrip(_ shim: H2UpstreamStream, _ request: Data,
                                  withBody: Bool) async -> Data {
        do {
            try await shim.send(request)
            if withBody {
                // 请求头/体都在 request 里，由 shim 按 Content-Length 切。
            }
            await shim.closeWrite()
        } catch {
            print("    [debug] send: \(error)")
            return Data()
        }
        var out = Data()
        do {
            while let chunk = try await shim.receive(max: 65536) {
                out.append(chunk)
            }
        } catch {
            print("    [debug] receive: \(error)")
        }
        return out
    }

    private static func poolStress(port: UInt16, authority: String) async {
        print("== 连接池并发压测 ==")
        let pool = H2UpstreamPool(idleTimeout: 0.4)
        let key = H2UpstreamPool.Key(host: "127.0.0.1", port: port,
                                     policy: "", skipVerify: true, rootCAHash: "")

        let results = await withTaskGroup(of: Bool.self) { group in
            for index in 0..<30 {
                group.addTask {
                    do {
                        let (client, release) = try await pool.acquire(key) {
                            try await makePlainClient(port: port)
                        }
                        defer { release() }
                        let shim = H2UpstreamStream(
                            client: client, authority: authority, scheme: "http",
                            log: { _ in })
                        if index % 3 == 0 {
                            shim.cancel()
                            return true
                        }
                        try await shim.send(Data(
                            ("GET / HTTP/1.1\r\nHost: \(authority)\r\n\r\n").utf8))
                        await shim.closeWrite()
                        var body = Data()
                        while let chunk = try await shim.receive(max: 65536) {
                            body.append(chunk)
                        }
                        return !body.isEmpty
                    } catch {
                        return false
                    }
                }
            }
            var ok = 0
            for await result in group where result { ok += 1 }
            return ok
        }
        check("30 个并发请求无失败", results == 30, "ok=\(results)")
        try? await Task.sleep(nanoseconds: 900_000_000)
        let remaining = await pool.count()
        check("压测后池清空", remaining == 0, "\(remaining)")
    }

    private static func makePlainClient(port: UInt16) async throws -> HTTP2Client {
        let client = HTTP2Client(
            host: "127.0.0.1", port: port, sni: "",
            privateKeyDER: nil, certificateDER: nil, pinnedServerKeyDER: nil,
            skipVerify: true,
            bridgeFactory: { q in
                try! PlainH2Bridge(host: "127.0.0.1", port: port, queue: q)
            })
        try await withCheckedThrowingContinuation {
            (continuation: CheckedContinuation<Void, Error>) in
            client.start { error in
                if let error { continuation.resume(throwing: error) }
                else { continuation.resume() }
            }
        }
        return client
    }

    static func main() async {
        guard CommandLine.arguments.count >= 2,
              let port = UInt16(CommandLine.arguments[1]) else {
            print("用法: h2-upstream-selftest <port>")
            exit(2)
        }
        print("=== h1→h2 上游适配自检（h2c origin 127.0.0.1:\(port)） ===")
        let authority = "127.0.0.1:\(port)"
        let client = HTTP2Client(
            host: "127.0.0.1", port: port, sni: "",
            privateKeyDER: nil, certificateDER: nil, pinnedServerKeyDER: nil,
            skipVerify: true,
            bridgeFactory: { q in
                try! PlainH2Bridge(host: "127.0.0.1", port: port, queue: q)
            })
        let startSem = DispatchSemaphore(value: 0)
        var startError: Error?
        client.start { error in startError = error; startSem.signal() }
        check("h2 连接", startSem.wait(timeout: .now() + 10) == .success
              && startError == nil, startError?.localizedDescription ?? "")
        if startError != nil { exit(1) }

        func newShim() -> H2UpstreamStream {
            H2UpstreamStream(client: client, authority: authority,
                             scheme: "http", log: { print("    [shim] \($0)") })
        }

        // GET：无 body，响应应带 content-length（源站小响应）
        let get = await roundTrip(newShim(), Data(("GET / HTTP/1.1\r\nHost: \(authority)\r\n\r\n").utf8),
                                  withBody: false)
        if let (head, body) = splitHead(get) {
            check("GET 状态 200", head.hasPrefix("HTTP/1.1 200"), head)
            let (decoded, _) = head.lowercased().contains("transfer-encoding: chunked")
                ? dechunk(body) : (body, [:])
            check("GET body", decoded == Data("hello-h2".utf8),
                  "\(String(data: decoded, encoding: .utf8) ?? "nil")")
        } else { check("GET 响应可解析", false) }

        // POST content-length 8KB
        let payload = Data((0..<8192).map { UInt8($0 % 251) })
        var post = Data(("POST /echo HTTP/1.1\r\nHost: \(authority)\r\n"
                         + "Content-Length: \(payload.count)\r\n\r\n").utf8)
        post.append(payload)
        let postResp = await roundTrip(newShim(), post, withBody: true)
        if let (head, body) = splitHead(postResp) {
            check("POST 状态 200", head.hasPrefix("HTTP/1.1 200"), head)
            let (decoded, _) = head.lowercased().contains("transfer-encoding: chunked")
                ? dechunk(body) : (body, [:])
            check("POST 8KB echo", decoded == payload, "len=\(decoded.count)")
        } else { check("POST 响应可解析", false) }

        // POST chunked 请求体
        let chunked = Data("chunked-body".utf8)
        var chunkReq = Data(("POST /echo HTTP/1.1\r\nHost: \(authority)\r\n"
                             + "Transfer-Encoding: chunked\r\n\r\n").utf8)
        chunkReq.append(Data("\(String(chunked.count, radix: 16))\r\n".utf8))
        chunkReq.append(chunked)
        chunkReq.append(Data("\r\n0\r\n\r\n".utf8))
        let chunkResp = await roundTrip(newShim(), chunkReq, withBody: true)
        if let (head, body) = splitHead(chunkResp) {
            check("chunked 请求状态 200", head.hasPrefix("HTTP/1.1 200"), head)
            let (decoded, _) = head.lowercased().contains("transfer-encoding: chunked")
                ? dechunk(body) : (body, [:])
            check("chunked 请求 echo", decoded == chunked,
                  "\(String(data: decoded, encoding: .utf8) ?? "nil")")
        } else { check("chunked 请求响应可解析", false) }

        // trailers：/trailers 无 content-length，应转为 chunked + 尾部
        let trailers = await roundTrip(newShim(), Data(("GET /trailers HTTP/1.1\r\nHost: \(authority)\r\n\r\n").utf8),
                                       withBody: false)
        print("    [debug] trailers raw=\(String(data: trailers, encoding: .utf8) ?? "?")")
        if let (head, body) = splitHead(trailers) {
            check("trailers 状态 200", head.hasPrefix("HTTP/1.1 200"), head)
            let (decoded, fields) = dechunk(body)
            check("trailers body", decoded == Data("with-trailers".utf8),
                  "\(String(data: decoded, encoding: .utf8) ?? "nil")")
            check("trailers 字段", fields["x-trailer"] == "yes", "\(fields)")
        } else { check("trailers 响应可解析", false) }

        // HEAD：只回头，不发 body。
        let headResp = await roundTrip(
            newShim(),
            Data(("HEAD /head HTTP/1.1\r\nHost: \(authority)\r\n\r\n").utf8),
            withBody: false)
        if let (head, body) = splitHead(headResp) {
            check("HEAD 状态 200", head.hasPrefix("HTTP/1.1 200"), head)
            check("HEAD 没有 body", body.isEmpty, "len=\(body.count)")
        } else { check("HEAD 响应可解析", false) }

        // 204 / 304：没有 body，收到头即结束。
        let noContent = await roundTrip(
            newShim(),
            Data(("GET /no-content HTTP/1.1\r\nHost: \(authority)\r\n\r\n").utf8),
            withBody: false)
        if let (head, body) = splitHead(noContent) {
            check("204 状态", head.hasPrefix("HTTP/1.1 204"), head)
            check("204 没有 body", body.isEmpty, "len=\(body.count)")
        } else { check("204 响应可解析", false) }

        let notModified = await roundTrip(
            newShim(),
            Data(("GET /not-modified HTTP/1.1\r\nHost: \(authority)\r\n\r\n").utf8),
            withBody: false)
        if let (head, body) = splitHead(notModified) {
            check("304 状态", head.hasPrefix("HTTP/1.1 304"), head)
            check("304 没有 body", body.isEmpty, "len=\(body.count)")
        } else { check("304 响应可解析", false) }

        // 1xx：丢弃临时响应，只把最终 200 交给 h1 引擎。
        let early = await roundTrip(
            newShim(),
            Data(("GET /early HTTP/1.1\r\nHost: \(authority)\r\n\r\n").utf8),
            withBody: false)
        if let (head, body) = splitHead(early) {
            check("1xx 后收到最终 200", head.hasPrefix("HTTP/1.1 200"), head)
            check("1xx 后的最终 body", !body.isEmpty, "len=\(body.count)")
        } else { check("1xx 响应可解析", false) }

        // 短 body：声明 100B 实际 10B，必须正常结束而不是挂死。
        let short = await roundTrip(
            newShim(),
            Data(("GET /short HTTP/1.1\r\nHost: \(authority)\r\n\r\n").utf8),
            withBody: false)
        if let (head, body) = splitHead(short) {
            check("短 body 状态 200", head.hasPrefix("HTTP/1.1 200"), head)
            check("短 body 原样返回", body == Data("short-body".utf8),
                  "len=\(body.count)")
        } else { check("短 body 响应可解析", false) }

        // RST_STREAM：流级失败必须显式报错，不能挂死。
        let resetShim = newShim()
        var resetError: Error?
        do {
            try await resetShim.send(Data(("GET /reset HTTP/1.1\r\nHost: \(authority)\r\n\r\n").utf8))
            await resetShim.closeWrite()
            while let _ = try await resetShim.receive(max: 65536) {}
        } catch {
            resetError = error
        }
        check("RST 流显式失败", resetError != nil,
              resetError?.localizedDescription ?? "未报错")

        // 连接池并发压测：30 个请求并发 acquire/使用/释放，其中 1/3 立即取消。
        await poolStress(port: port, authority: authority)

        client.close()
        print("  \(passed) passed, \(failed) failed")
        if failed > 0 { exit(1) }
    }
}
