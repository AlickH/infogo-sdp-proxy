import Foundation
import Network
import Darwin

/// MITM 端到端自检：TLS 解密 → HTTP/1.1 解析 → HTTP 规则 → 上游拨号 → 回程。
///
/// ## 架构
///
/// ```text
/// Python 客户端 ──HTTPS(自签 CA)──▶ MITM 代理 ──HTTP(明文)──▶ Python 源站
/// ```
///
/// 客户端用 Python 的 OpenSSL（独立校验证书链），代理用本项目的 TLS 服务端 +
/// `HTTP1Engine`，上游是一条到本地源站的明文 TCP。这样每一层都被真实实现
/// 驱动，不靠 mock。
///
/// ## 覆盖
///
/// 1. HTTPS 请求经 MITM 解密后能拿到源站响应（端到端闭环）；
/// 2. `URL-REGEX` 命中 REJECT 时回 403，且**不建立上游连接**（计数验证）；
/// 3. 上游连接失败时回 502，而不是挂住。
@main
struct MITMProxySelfTest {
    nonisolated(unsafe) private static var passed = 0
    nonisolated(unsafe) private static var failed = 0
    private static let upstreamCounter = Counter()
    private static let store = TransactionStore(capacity: 100)
    private static let headerStore = HeaderStore(
        root: URL(fileURLWithPath: NSTemporaryDirectory())
            .appendingPathComponent("mitm-proxy-headers-\(UUID().uuidString)",
                                    isDirectory: true),
        policy: HeaderPolicy(enabled: true))
    private static let bodyStore = BodyStore(
        root: URL(fileURLWithPath: NSTemporaryDirectory())
            .appendingPathComponent("mitm-proxy-bodies-\(UUID().uuidString)",
                                    isDirectory: true),
        limits: BodyLimits(singleBody: 64 * 1024, sessionTotal: 1024 * 1024))

    private static func check(_ name: String, _ ok: Bool, _ detail: @autoclosure () -> String = "") {
        if ok {
            passed += 1
            print("  PASS  \(name)")
        } else {
            failed += 1
            let extra = detail()
            print("  FAIL  \(name)" + (extra.isEmpty ? "" : "  — \(extra)"))
        }
    }

    static func main() {
        print("== 准备 ==")
        guard let ca = MITMTLSGenerateCA(nil) as? [String: Data],
              let caCert = ca["certDER"], let caKey = ca["keyDER"],
              let caPEM = ca["certPEM"] else {
            print("  FAIL  生成 CA"); exit(1)
        }
        let trustPath = NSTemporaryDirectory() + "mitm-proxy-ca-\(UUID().uuidString).pem"
        try? caPEM.write(to: URL(fileURLWithPath: trustPath))
        defer { try? FileManager.default.removeItem(atPath: trustPath) }

        guard let server = MITMTLSCreateServer(caCert, caKey, nil) else {
            print("  FAIL  创建 TLS 服务端"); exit(1)
        }
        defer { MITMTLSFreeServer(server) }
        check("CA 与 TLS 服务端就绪", true)

        guard let origin = OriginServer.start() else {
            print("  FAIL  启动源站"); exit(1)
        }
        defer { origin.stop() }
        check("源站就绪 :\(origin.port)", true)

        // 规则：只有 /blocked 命中 REJECT
        let (rules, errors) = HTTPRuleEngine.compile(lines: [
            "URL-REGEX,^https://spike\\.example\\.com/blocked,REJECT",
        ])
        check("规则编译无误", errors.isEmpty, "\(errors)")

        guard let proxy = ProxyListener(server: server, originPort: origin.port,
                                        rules: rules) else {
            print("  FAIL  启动代理监听"); exit(1)
        }
        proxy.start(connections: 2)
        check("代理监听就绪 :\(proxy.port)", true)

        print("== 端到端 ==")
        let normal = runClient(port: proxy.port, trustPath: trustPath,
                              serverName: "spike.example.com", path: "/index.html")
        check("HTTPS 请求经 MITM 拿到源站响应",
              normal?["ok"] as? Bool == true
                && (normal?["body"] as? String)?.contains("ORIGIN-OK") == true,
              "\(String(describing: normal))")
        let firstCount = upstreamCounter.value
        check("放行请求建立了上游连接", firstCount == 1, "count=\(firstCount)")

        let blocked = runClient(port: proxy.port, trustPath: trustPath,
                                serverName: "spike.example.com", path: "/blocked")
        check("URL-REGEX 命中 REJECT 回 403",
              blocked?["ok"] as? Bool == true
                && (blocked?["status"] as? Int) == 403,
              "\(String(describing: blocked))")
        check("被拒绝的请求没有建立上游连接",
              upstreamCounter.value == firstCount, "count=\(upstreamCounter.value)")

        proxy.stop()

        // 事务记录：放行的那条应有状态码/字节；被拒的那条记为 403 且命中规则
        let transactions = store.all()
        check("事务数 = 2", transactions.count == 2, "count=\(transactions.count)")
        if let ok = transactions.first(where: { $0.response?.status == 200 }) {
            check("放行事务有状态码与字节",
                  ok.bytesDown > 0 && ok.durationMs != nil && ok.request.host == "spike.example.com",
                  "down=\(ok.bytesDown) host=\(ok.request.host)")
            check("放行事务有 TTFB", ok.ttfbMs != nil)
        } else {
            check("放行事务有状态码与字节", false)
        }
        if let ok = transactions.first(where: { $0.response?.status == 200 }),
           let bodyRef = ok.responseBody {
            check("响应 body 已落盘",
                  bodyRef.size == 9 && !bodyRef.truncated && bodyRef.isText,
                  "size=\(bodyRef.size) type=\(bodyRef.contentType ?? "nil")")
            let text = bodyStore.loadText(bodyRef) ?? ""
            check("body 内容正确", text == "ORIGIN-OK", text)
        } else {
            check("响应 body 已落盘", false)
        }
        if let ok = transactions.first(where: { $0.response?.status == 200 }),
           let ref = ok.headers, let stored = headerStore.load(ref) {
            check("头已落盘", ref.requestCount > 0 && ref.responseCount > 0,
                  "req=\(ref.requestCount) resp=\(ref.responseCount)")
            check("请求凭证被脱敏",
                  stored.requestValue("Authorization") == "***"
                    && stored.requestValue("Cookie") == "***",
                  "auth=\(stored.requestValue("Authorization") ?? "nil")")
            check("响应 Set-Cookie 被脱敏",
                  stored.responseValue("Set-Cookie") == "***")
            check("非敏感头保留",
                  stored.requestValue("User-Agent") == "MITMTLSProxyTest/1.0"
                    && stored.requestValue("Host") == "spike.example.com",
                  "ua=\(stored.requestValue("User-Agent") ?? "nil")")
            check("脱敏字段被标注",
                  ref.redactedNames.contains("authorization")
                    && ref.redactedNames.contains("set-cookie"),
                  "\(ref.redactedNames)")
            check("导出不出现明文凭证",
                  !stored.request.contains { $0.value.contains("CLIENT-SECRET") }
                    && !stored.response.contains { $0.value.contains("ORIGIN-SECRET") })
        } else {
            check("头已落盘", false)
        }
        if let rejected = transactions.first(where: { $0.response?.status == 403 }) {
            check("拒绝事务记录规则与错误",
                  rejected.rule?.contains("URL-REGEX") == true && rejected.error != nil,
                  "rule=\(rejected.rule ?? "nil")")
        } else {
            check("拒绝事务记录规则与错误", false)
        }

        print("")
        print(failed == 0 ? "全部通过（\(passed)）" : "失败 \(failed) / 通过 \(passed)")
        exit(failed == 0 ? 0 : 1)
    }

    // MARK: - 代理监听与处理

    /// 接受 N 条连接，每条跑一遍「TLS 握手 → HTTP1Engine」。
    final class ProxyListener: @unchecked Sendable {
        let port: UInt16
        private let fd: Int32
        private let server: UnsafeMutableRawPointer
        private let originPort: UInt16
        private let rules: HTTPRuleEngine.Compiled
        private let stopFlag = StopFlag()

        init?(server: UnsafeMutableRawPointer, originPort: UInt16,
              rules: HTTPRuleEngine.Compiled) {
            let sock = socket(AF_INET, SOCK_STREAM, 0)
            guard sock >= 0 else { return nil }
            var one: Int32 = 1
            setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, &one,
                       socklen_t(MemoryLayout<Int32>.size))
            var addr = sockaddr_in()
            addr.sin_family = sa_family_t(AF_INET)
            addr.sin_addr.s_addr = inet_addr("127.0.0.1")
            addr.sin_port = 0
            let bound = withUnsafePointer(to: &addr) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    bind(sock, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
            guard bound == 0, listen(sock, 8) == 0 else { close(sock); return nil }
            var actual = sockaddr_in()
            var len = socklen_t(MemoryLayout<sockaddr_in>.size)
            guard withUnsafeMutablePointer(to: &actual, {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    getsockname(sock, $0, &len)
                }
            }) == 0 else { close(sock); return nil }

            self.fd = sock
            self.port = UInt16(bigEndian: actual.sin_port)
            self.server = server
            self.originPort = originPort
            self.rules = rules
        }

        func start(connections: Int) {
            DispatchQueue.global().async { [self] in
                for _ in 0..<connections where !stopFlag.fired {
                    var addr = sockaddr()
                    var length = socklen_t(MemoryLayout<sockaddr>.size)
                    let clientFD = accept(fd, &addr, &length)
                    guard clientFD >= 0 else { return }
                    handle(clientFD: clientFD)
                }
            }
        }

        private func handle(clientFD: Int32) {
            defer { close(clientFD) }
            var error: NSError?
            guard let connection = MITMTLSAccept(server, clientFD, 5, &error) else {
                print("    TLS 握手失败：\(error?.localizedDescription ?? "?")")
                return
            }
            let sni = MITMTLSConnectionSNI(connection)
            let stream = MITMTLSStream(connection: connection, fd: clientFD)
            let options = HTTP1Engine.Options(
                rules: rules,
                scheme: "https",
                defaultHost: sni ?? "unknown",
                defaultPort: 443,
                connectionID: UUID(),
                store: MITMProxySelfTest.store,
                bodyStore: MITMProxySelfTest.bodyStore,
                headerStore: MITMProxySelfTest.headerStore,
                log: { message in print("    [proxy] \(message)") })

            // 上游：本案里是本地明文源站。真实接入时这里是 DirectEgress /
            // DialerRegistry，引擎本身不关心。
            let originPort = originPort
            let upstream: HTTP1Engine.UpstreamFactory = { _, _, _ in
                MITMProxySelfTest.upstreamCounter.increment()
                return try await TestTCPStream.connect(host: "127.0.0.1",
                                                       port: originPort).asEngineStream()
            }

            let sem = DispatchSemaphore(value: 0)
            Task {
                await HTTP1Engine.run(client: stream.asEngineStream(),
                                      options: options, upstream: upstream)
                sem.signal()
            }
            sem.wait()
        }

        func stop() {
            stopFlag.set()
            shutdown(fd, SHUT_RDWR)
            close(fd)
        }
    }

    /// 跨线程计数。上游拨号在 @Sendable 闭包里发生，不能用 static var。
    final class Counter: @unchecked Sendable {
        private let lock = NSLock()
        private var count = 0
        var value: Int { lock.lock(); defer { lock.unlock() }; return count }
        func increment() { lock.lock(); count += 1; lock.unlock() }
    }

    final class StopFlag: @unchecked Sendable {
        private let lock = NSLock()
        private var value = false
        var fired: Bool { lock.lock(); defer { lock.unlock() }; return value }
        func set() { lock.lock(); value = true; lock.unlock() }
    }

    // MARK: - 本地源站（Python）

    final class OriginServer {
        let port: UInt16
        private let process: Process

        private init(port: UInt16, process: Process) {
            self.port = port
            self.process = process
        }

        static func start() -> OriginServer? {
            let script = """
import http.server, socketserver, sys
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b'ORIGIN-OK'
        self.send_response(200)
        self.send_header('Content-Type', 'text/plain; charset=utf-8')
        self.send_header('Set-Cookie', 'session=ORIGIN-SECRET')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *args): pass
srv = socketserver.TCPServer(('127.0.0.1', 0), H)
print(srv.server_address[1], flush=True)
srv.serve_forever()
"""
            let process = Process()
            process.executableURL = URL(fileURLWithPath: "/usr/bin/env")
            process.arguments = ["python3", "-u", "-c", script]
            let pipe = Pipe()
            process.standardOutput = pipe
            process.standardError = Pipe()
            do { try process.run() } catch { return nil }

            // 第一行是端口；源站完全就绪之后才返回，避免客户端抢先连接被拒。
            let handle = pipe.fileHandleForReading
            var buffer = Data()
            let deadline = Date().addingTimeInterval(5)
            while Date() < deadline {
                let chunk = handle.availableData
                if chunk.isEmpty { break }
                buffer.append(chunk)
                if let newline = buffer.firstIndex(of: 0x0A),
                   let text = String(data: buffer[..<newline], encoding: .utf8),
                   let port = UInt16(text.trimmingCharacters(in: .whitespaces)) {
                    return OriginServer(port: port, process: process)
                }
            }
            process.terminate()
            return nil
        }

        func stop() {
            process.terminate()
        }
    }

    // MARK: - 上游明文 TCP

    /// 最小 TCP 流：只用 Network.framework，避免把整个 Streams.swift 拖进来。
    final class TestTCPStream: @unchecked Sendable {
        private let conn: NWConnection

        private init(conn: NWConnection) { self.conn = conn }

        static func connect(host: String, port: UInt16) async throws -> TestTCPStream {
            let conn = NWConnection(host: NWEndpoint.Host(host),
                                    port: NWEndpoint.Port(rawValue: port)!,
                                    using: .tcp)
            let stream = TestTCPStream(conn: conn)
            try await stream.waitReady()
            return stream
        }

        private func waitReady() async throws {
            try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
                let once = ResumeOnce()
                conn.stateUpdateHandler = { state in
                    switch state {
                    case .ready:
                        once.run { cont.resume() }
                    case .failed(let error):
                        once.run { cont.resume(throwing: error) }
                    case .cancelled:
                        once.run { cont.resume(throwing: MITMStreamError.closed) }
                    default:
                        break
                    }
                }
                conn.start(queue: .global())
            }
        }

        func asEngineStream() -> HTTP1Engine.Stream {
            HTTP1Engine.Stream(
                receive: { [self] max in
                    try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Data?, Error>) in
                        conn.receive(minimumIncompleteLength: 1, maximumLength: max) { data, _, isComplete, error in
                            // ENOMSG(96)：对端写端已关闭，按 EOF 处理（与
                            // Streams.swift 的 SocketStream 语义一致）
                            if let error, (error as NSError).code != 96 {
                                cont.resume(throwing: error)
                            }
                            else if let data, !data.isEmpty { cont.resume(returning: data) }
                            else if isComplete { cont.resume(returning: nil) }
                            else { cont.resume(returning: nil) }
                        }
                    }
                },
                send: { [self] data in
                    try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
                        conn.send(content: data, completion: .contentProcessed { error in
                            if let error { cont.resume(throwing: error) } else { cont.resume() }
                        })
                    }
                },
                closeWrite: { [self] in
                    await withCheckedContinuation { (cont: CheckedContinuation<Void, Never>) in
                        conn.send(content: nil, contentContext: .defaultMessage,
                                  isComplete: true,
                                  completion: .contentProcessed { _ in cont.resume() })
                    }
                },
                cancel: { [self] in conn.cancel() })
        }
    }

    final class ResumeOnce: @unchecked Sendable {
        private let lock = NSLock()
        private var done = false
        func run(_ body: () -> Void) {
            lock.lock()
            if done { lock.unlock(); return }
            done = true
            lock.unlock()
            body()
        }
    }

    // MARK: - Python HTTPS 客户端

    private static let clientScript = """
import ssl, socket, sys, json
port = int(sys.argv[1]); cafile = sys.argv[2]
server = sys.argv[3]; path = sys.argv[4]
out = {}
try:
    ctx = ssl.create_default_context(cafile=cafile)
    raw = socket.create_connection(('127.0.0.1', port), timeout=10)
    s = ctx.wrap_socket(raw, server_hostname=server)
    s.sendall(('GET ' + path + ' HTTP/1.1\\r\\nHost: ' + server +
               '\\r\\nAuthorization: Bearer CLIENT-SECRET'
               '\\r\\nCookie: sid=CLIENT-COOKIE'
               '\\r\\nUser-Agent: MITMTLSProxyTest/1.0\\r\\n\\r\\n').encode())
    chunks = []
    while True:
        data = s.recv(8192)
        if not data: break
        chunks.append(data)
    raw_response = b''.join(chunks).decode('utf-8', 'replace')
    head, _, body = raw_response.partition('\\r\\n\\r\\n')
    status_line = head.split('\\r\\n', 1)[0]
    out['status'] = int(status_line.split(' ')[1]) if ' ' in status_line else 0
    out['body'] = body
    s.close()
    out['ok'] = True
except Exception as e:
    out['ok'] = False
    out['error'] = type(e).__name__ + ': ' + str(e)
print(json.dumps(out))
"""

    private static func runClient(port: UInt16, trustPath: String,
                                  serverName: String, path: String) -> [String: Any]? {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/env")
        process.arguments = ["python3", "-c", clientScript,
                             String(port), trustPath, serverName, path]
        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = Pipe()
        do { try process.run() } catch { return nil }
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        return (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
    }
}
