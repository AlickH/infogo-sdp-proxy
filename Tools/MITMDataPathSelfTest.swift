import Foundation
import Darwin

/// MITM 数据路径自检：**客户端 TLS → MITM → 上游 TLS → 源站** 全链路。
///
/// 用真实的两段 TLS 验证 `MITMInterceptor`：
///
/// ```text
/// Python 客户端 ──TLS(信任测试 CA)──▶ MITM 拦截器 ──TLS(信任源站 CA)──▶ Python HTTPS 源站
/// ```
///
/// 与 `run-mitm-proxy-selftest.sh` 的区别：那个测的是「TLS 服务端 + HTTP 引擎 +
/// 明文上游」；这个测的是**上游也重新做了 TLS**——只有这样才能和真实 HTTPS
/// 源站通信。两段 TLS 都成功，才说明数据路径可用。
///
/// 用法：`./scripts/run-mitm-datapath-selftest.sh`
@main
struct MITMDataPathSelfTest {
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
            print("  FAIL  \(name)" + (extra.isEmpty ? "" : "  — \(extra)"))
        }
    }

    static func main() {
        setvbuf(stdout, nil, _IONBF, 0)   // 崩在中间时也要能看到已打印的步骤
        print("== 准备 ==")
        guard let workspace = Workspace.prepare() else {
            print("  FAIL  准备工作目录/证书"); exit(1)
        }
        defer { workspace.cleanup() }

        guard let ca = MITMTLSGenerateCA(nil) as? [String: Data],
              let caCert = ca["certDER"], let caKey = ca["keyDER"],
              let caPEM = ca["certPEM"] else {
            print("  FAIL  生成 MITM CA"); exit(1)
        }
        let trustPath = workspace.root.appendingPathComponent("mitm-ca.pem").path
        try? caPEM.write(to: URL(fileURLWithPath: trustPath))
        check("MITM CA 就绪", true)

        guard let tlsServer = MITMTLSCreateServer(caCert, caKey, nil) else {
            print("  FAIL  创建 TLS 服务端"); exit(1)
        }
        defer { MITMTLSFreeServer(tlsServer) }

        guard let origin = workspace.startOrigin(port: 0) else {
            print("  FAIL  启动 HTTPS 源站"); exit(1)
        }
        defer { origin.stop() }
        check("HTTPS 源站就绪 :\(origin.port)", true)

        let store = TransactionStore(capacity: 50)
        let bodyRoot = workspace.root.appendingPathComponent("bodies", isDirectory: true)
        let bodyStore = BodyStore(root: bodyRoot,
                                  limits: BodyLimits(singleBody: 64 * 1024,
                                                     sessionTotal: 1024 * 1024))
        let headerRoot = workspace.root.appendingPathComponent("headers", isDirectory: true)
        let headerStore = HeaderStore(root: headerRoot,
                                      policy: HeaderPolicy(enabled: true))

        guard let listener = Listener() else {
            print("  FAIL  监听回环端口"); exit(1)
        }
        defer { listener.close() }
        check("拦截器监听就绪 :\(listener.port)", true)

        // 服务端：接受一条连接，跑完整 MITM 数据路径
        let sem = DispatchSemaphore(value: 0)
        let serverOK = ResultBox()
        DispatchQueue.global().async {
            defer { sem.signal() }
            var addr = sockaddr()
            var length = socklen_t(MemoryLayout<sockaddr>.size)
            let clientFD = accept(listener.fd, &addr, &length)
            guard clientFD >= 0 else { return }
            defer { close(clientFD) }

            let originPort = origin.port
            let context = MITMInterceptor.Context(
                host: "spike.example.com",
                port: 443,
                tlsServer: tlsServer,
                store: store,
                bodyStore: bodyStore,
                headerStore: headerStore,
                rules: nil,
                dialUpstream: { host, port in
                    // 测试里上游是本地源站；生产由 DirectEgress / DialerRegistry 提供。
                    try TestTCPProxyStream.connect(host: "127.0.0.1", port: originPort)
                },
                skipUpstreamVerify: true,   // 源站用自签证书
                log: { message in print("    [mitm] \(message)") })

            let semaphore = DispatchSemaphore(value: 0)
            Task {
                let ok = await MITMInterceptor.run(clientFD: clientFD, context: context)
                serverOK.set(ok)
                semaphore.signal()
            }
            semaphore.wait()
        }

        print("== 两段 TLS 全链路 ==")
        let client = workspace.runClient(port: listener.port, trustPath: trustPath,
                                         serverName: "spike.example.com",
                                         path: "/index.html")
        sem.wait()

        check("客户端拿到源站响应",
              client?["ok"] as? Bool == true
                && (client?["body"] as? String)?.contains("ORIGIN-OK") == true,
              "\(String(describing: client))")
        check("客户端看到的证书由 MITM CA 签发",
              (client?["issuer"] as? String)?.contains("SDP MITM") == true,
              "\(String(describing: client?["issuer"]))")
        check("拦截器报告成功", serverOK.value)

        let transactions = store.all()
        check("事务已记录", transactions.count == 1, "count=\(transactions.count)")
        if let transaction = transactions.first {
            check("事务状态码 200", transaction.response?.status == 200,
                  "\(String(describing: transaction.response?.status))")
            check("事务字节非零", transaction.bytesDown > 0 && transaction.bytesUp > 0,
                  "up=\(transaction.bytesUp) down=\(transaction.bytesDown)")
            if let body = transaction.responseBody {
                check("响应 body 已抓取",
                      bodyStore.loadText(body)?.contains("ORIGIN-OK") == true,
                      String(describing: bodyStore.loadText(body)))
            } else {
                check("响应 body 已抓取", false)
            }
            if let headers = transaction.headers,
               let stored = headerStore.load(headers) {
                check("请求头已抓取", stored.requestValue("Host") == "spike.example.com",
                      "\(String(describing: stored.requestValue("Host")))")
            } else {
                check("请求头已抓取", false)
            }
        }

        print("")
        print(failed == 0 ? "全部通过（\(passed)）" : "失败 \(failed) / 通过 \(passed)")
        exit(failed == 0 ? 0 : 1)
    }

    // MARK: - 工作目录：CSV/证书/进程

    /// 准备证书、启动 HTTPS 源站、跑 Python 客户端。
    final class Workspace: @unchecked Sendable {
        let root: URL
        private var processes: [Process] = []

        private init(root: URL) { self.root = root }

        static func prepare() -> Workspace? {
            let root = URL(fileURLWithPath: NSTemporaryDirectory())
                .appendingPathComponent("mitm-datapath-\(UUID().uuidString)", isDirectory: true)
            try? FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
            let workspace = Workspace(root: root)
            guard workspace.generateOriginCertificate() else { return nil }
            return workspace
        }

        /// 源站自签证书（客户端侧 BoringTLS 用 skipVerify，所以只需要能用）。
        private func generateOriginCertificate() -> Bool {
            let cert = root.appendingPathComponent("origin.pem").path
            let key = root.appendingPathComponent("origin-key.pem").path
            let process = Process()
            process.executableURL = URL(fileURLWithPath: "/usr/bin/env")
            process.arguments = [
                "openssl", "req", "-x509", "-newkey", "ec",
                "-pkeyopt", "ec_paramgen_curve:P-256",
                "-keyout", key, "-out", cert, "-days", "1", "-nodes",
                "-subj", "/O=SDP Test/CN=origin.example.com",
                "-addext", "subjectAltName=DNS:spike.example.com",
            ]
            process.standardOutput = Pipe()
            process.standardError = Pipe()
            do { try process.run() } catch { return false }
            process.waitUntilExit()
            return process.terminationStatus == 0
        }

        struct Origin {
            let port: UInt16
            let process: Process
            func stop() { process.terminate() }
        }

        static let originScript = """
import http.server, ssl, sys
cert, key, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b'ORIGIN-OK'
        self.send_response(200)
        self.send_header('Content-Type', 'text/plain; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *args): pass
srv = http.server.HTTPServer(('127.0.0.1', port), H)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(cert, key)
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
print(srv.server_address[1], flush=True)
srv.serve_forever()
"""

        func startOrigin(port: UInt16) -> Origin? {
            let cert = root.appendingPathComponent("origin.pem").path
            let key = root.appendingPathComponent("origin-key.pem").path
            let process = Process()
            process.executableURL = URL(fileURLWithPath: "/usr/bin/env")
            process.arguments = ["python3", "-u", "-c", Workspace.originScript,
                                 cert, key, String(port)]
            let pipe = Pipe()
            process.standardOutput = pipe
            process.standardError = Pipe()
            do { try process.run() } catch { return nil }

            let deadline = Date().addingTimeInterval(5)
            var buffer = Data()
            while Date() < deadline {
                let chunk = pipe.fileHandleForReading.availableData
                if chunk.isEmpty { break }
                buffer.append(chunk)
                if let newline = buffer.firstIndex(of: 0x0A),
                   let text = String(data: buffer[..<newline], encoding: .utf8),
                   let actual = UInt16(text.trimmingCharacters(in: .whitespaces)) {
                    return Origin(port: actual, process: process)
                }
            }
            process.terminate()
            return nil
        }

        static let clientScript = """
import ssl, socket, sys, json
port = int(sys.argv[1]); cafile = sys.argv[2]
server = sys.argv[3]; path = sys.argv[4]
out = {}
try:
    ctx = ssl.create_default_context(cafile=cafile)
    raw = socket.create_connection(('127.0.0.1', port), timeout=15)
    s = ctx.wrap_socket(raw, server_hostname=server)
    cert = s.getpeercert()
    out['issuer'] = ' / '.join('='.join(pair)
                               for group in cert.get('issuer', ()) for pair in group)
    out['subject'] = ' / '.join('='.join(pair)
                                for group in cert.get('subject', ()) for pair in group)
    s.sendall(('GET ' + path + ' HTTP/1.1\\r\\nHost: ' + server
               + '\\r\\nUser-Agent: MITMDataPath/1.0\\r\\n\\r\\n').encode())
    chunks = []
    while True:
        data = s.recv(8192)
        if not data: break
        chunks.append(data)
    raw_response = b''.join(chunks).decode('utf-8', 'replace')
    head, _, body = raw_response.partition('\\r\\n\\r\\n')
    out['status'] = int(head.split('\\r\\n', 1)[0].split(' ')[1]) if head else 0
    out['body'] = body
    s.close()
    out['ok'] = True
except Exception as e:
    out['ok'] = False
    out['error'] = type(e).__name__ + ': ' + str(e)
print(json.dumps(out))
"""

        func runClient(port: UInt16, trustPath: String,
                       serverName: String, path: String) -> [String: Any]? {
            let process = Process()
            process.executableURL = URL(fileURLWithPath: "/usr/bin/env")
            process.arguments = ["python3", "-c", Workspace.clientScript,
                                 String(port), trustPath, serverName, path]
            let pipe = Pipe()
            process.standardOutput = pipe
            process.standardError = Pipe()
            do { try process.run() } catch { return nil }
            let data = pipe.fileHandleForReading.readDataToEndOfFile()
            process.waitUntilExit()
            return (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
        }

        func cleanup() {
            for process in processes { process.terminate() }
            try? FileManager.default.removeItem(at: root)
        }
    }

    // MARK: - 测试辅助

    final class ResultBox: @unchecked Sendable {
        private let lock = NSLock()
        private var stored = false
        var value: Bool { lock.lock(); defer { lock.unlock() }; return stored }
        func set(_ value: Bool) { lock.lock(); stored = value; lock.unlock() }
    }

    final class Listener {
        let fd: Int32
        let port: UInt16

        init?() {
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
            guard bound == 0, listen(sock, 4) == 0 else { Darwin.close(sock); return nil }
            var actual = sockaddr_in()
            var length = socklen_t(MemoryLayout<sockaddr_in>.size)
            guard withUnsafeMutablePointer(to: &actual, {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    getsockname(sock, $0, &length)
                }
            }) == 0 else { Darwin.close(sock); return nil }
            self.fd = sock
            self.port = UInt16(bigEndian: actual.sin_port)
        }

        func close() { Darwin.close(fd) }
    }

    /// 最简 POSIX TCP 流，满足 `ProxyStream` 的约定（单接收/串行发送）。
    final class TestTCPProxyStream: ProxyStream, @unchecked Sendable {
        private let fd: Int32
        private let queue = DispatchQueue(label: "mitm.test.stream", attributes: .concurrent)
        var onFailure: ((Error) -> Void)?

        private init(fd: Int32) { self.fd = fd }

        static func connect(host: String, port: UInt16) throws -> TestTCPProxyStream {
            let fd = socket(AF_INET, SOCK_STREAM, 0)
            guard fd >= 0 else { throw MITMStreamError.tls("socket 失败") }
            var one: Int32 = 1
            setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one,
                       socklen_t(MemoryLayout<Int32>.size))
            var addr = sockaddr_in()
            addr.sin_family = sa_family_t(AF_INET)
            addr.sin_port = port.bigEndian
            guard inet_pton(AF_INET, host, &addr.sin_addr) == 1 else {
                close(fd)
                throw MITMStreamError.tls("地址无效 \(host)")
            }
            let rc = withUnsafePointer(to: &addr) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
            guard rc == 0 else {
                close(fd)
                throw MITMStreamError.tls("连接 \(host):\(port) 失败：\(String(cString: strerror(errno)))")
            }
            return TestTCPProxyStream(fd: fd)
        }

        func send(_ data: Data, completion: @escaping (Error?) -> Void) {
            queue.async {
                var offset = 0
                let bytes = [UInt8](data)
                while offset < bytes.count {
                    let written = bytes.withUnsafeBytes { raw -> Int in
                        Darwin.send(self.fd, raw.baseAddress!.advanced(by: offset),
                                    bytes.count - offset, 0)
                    }
                    if written <= 0 {
                        completion(MITMStreamError.tls("写失败"))
                        return
                    }
                    offset += written
                }
                completion(nil)
            }
        }

        func receive(maximumLength: Int,
                     completion: @escaping (Data?, Bool, Error?) -> Void) {
            queue.async {
                var buffer = [UInt8](repeating: 0, count: maximumLength)
                let got = recv(self.fd, &buffer, buffer.count, 0)
                if got > 0 {
                    completion(Data(buffer[0..<got]), false, nil)
                } else if got == 0 {
                    completion(nil, true, nil)
                } else {
                    completion(nil, true, MITMStreamError.tls("读失败"))
                }
            }
        }

        func finishSend() { shutdown(fd, SHUT_WR) }
        func cancel() { close(fd) }
    }
}
