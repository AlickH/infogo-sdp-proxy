import Foundation
import Darwin

/// 明文 h2c 的 H2TLSBridge：只负责 TCP + 字节搬运，帧层全在 HTTP2Client。
final class PlainH2Bridge: H2TLSBridge, @unchecked Sendable {
    private let fd: Int32
    private let queue: DispatchQueue
    private let lock = NSLock()
    private var closed = false
    var handshakeMilliseconds: Double = 0
    var handshakeHandler: ((Error?) -> Void)?
    var dataHandler: ((Data) -> Void)?
    var failureHandler: ((Error) -> Void)?

    init(host: String, port: UInt16, queue: DispatchQueue) throws {
        self.queue = queue
        let sock = socket(AF_INET, SOCK_STREAM, 0)
        guard sock >= 0 else { throw HTTP2Error.protocolViolation("socket") }
        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        guard inet_pton(AF_INET, host, &addr.sin_addr) == 1 else {
            Darwin.close(sock)
            throw HTTP2Error.protocolViolation("inet_pton")
        }
        var tv = timeval(tv_sec: 5, tv_usec: 0)
        setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        let rc = withUnsafePointer(to: &addr) { ptr -> Int32 in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(sock, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard rc == 0 else {
            Darwin.close(sock)
            throw HTTP2Error.protocolViolation("connect errno=\(errno)")
        }
        self.fd = sock
    }

    func start() {
        handshakeHandler?(nil)
        // 读循环必须独立于 HTTP2Client 的串行队列：它阻塞在 recv，占住队列
        // 会让 openRequest 永远排不上。默认 TLS bridge 也是同样的分工。
        DispatchQueue.global(qos: .userInitiated).async { [self] in
            var buf = [UInt8](repeating: 0, count: 64 * 1024)
            while true {
                let n = Darwin.recv(fd, &buf, buf.count, 0)
                if n <= 0 {
                    let err = HTTP2Error.streamClosed("h2c 连接关闭 errno=\(errno)")
                    queue.async { [self] in
                        lock.lock(); let wasClosed = closed; lock.unlock()
                        if !wasClosed { failureHandler?(err) }
                    }
                    return
                }
                let data = Data(buf[0..<n])
                queue.async { [self] in
                    lock.lock(); let wasClosed = closed; lock.unlock()
                    if !wasClosed { dataHandler?(data) }
                }
            }
        }
    }

    func write(_ data: Data, completion: @escaping (Error?) -> Void) {
        lock.lock(); let done = closed; lock.unlock()
        guard !done else {
            completion(HTTP2Error.streamClosed("h2c 已关闭")); return
        }
        let sent: Int = data.withUnsafeBytes { raw in
            Darwin.send(fd, raw.baseAddress, raw.count, 0)
        }
        completion(sent == data.count ? nil : HTTP2Error.protocolViolation("短写"))
    }

    func close() {
        lock.lock()
        guard !closed else { lock.unlock(); return }
        closed = true
        lock.unlock()
        shutdown(fd, SHUT_RDWR)
        Darwin.close(fd)
    }
}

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
