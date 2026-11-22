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
        print("  \(passed) passed, \(failed) failed")
        if failed > 0 { exit(1) }
    }
}
