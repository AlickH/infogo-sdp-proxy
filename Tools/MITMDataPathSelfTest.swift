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

        print("== 接管裁决（MSG_PEEK，不消费字节） ==")
        testDecision(workspace: workspace, certPEM: caPEM,
                     certPath: workspace.root.appendingPathComponent("mitm-ca.pem").path,
                     keyPath: workspace.root.appendingPathComponent("mitm-ca-key.pem").path)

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

    // MARK: - 接管裁决

    /// 用 socketpair 模拟「客户端已发首包」：写进去，再对读端做裁决。
    /// 裁决必须只读不消费——否则透传时连接会被削掉开头一段。
    private static func testDecision(workspace: Workspace, certPEM: Data,
                                     certPath: String, keyPath: String) {
        // 运行时需要 PEM 文件路径；证书已写在 certPath，私钥这里补一份。
        guard let ca = MITMTLSGenerateCA(nil) as? [String: Data],
              let keyPEM = ca["keyDER"] != nil ? caPEMWithKey(ca) : nil,
              let keyData = keyPEM as Data? else {
            check("裁决用 CA 就绪", false)
            return
        }
        let privateKeyPEM = keyData
        _ = try? privateKeyPEM.write(to: URL(fileURLWithPath: keyPath))
        _ = try? certPEM.write(to: URL(fileURLWithPath: certPath))

        let cfg: [String: Any] = [
            "mitm": [
                "enabled": true,
                "hostname": ["spike.example.com"],
                "ca-cert-path": certPath,
                "ca-key-path": keyPath,
            ],
        ]
        let runtime = MITMRuntime(cfg: cfg, ruleLines: [], sessionsRoot: nil,
                                  log: { _ in })
        check("裁决运行时可用", runtime.isActive,
              "\(runtime.issues.map(\.description))")
        guard runtime.isActive else { return }

        func decide(_ bytes: Data, host: String = "spike.example.com",
                    expectConserved: Bool = true) -> MITMRuntime.Decision? {
            var fds: [Int32] = [-1, -1]
            guard socketpair(AF_UNIX, SOCK_STREAM, 0, &fds) == 0 else { return nil }
            defer { close(fds[0]); close(fds[1]) }
            _ = bytes.withUnsafeBytes { raw in
                send(fds[0], raw.baseAddress, bytes.count, 0)
            }
            let decision = runtime.decideInterception(clientFD: fds[1],
                                                      host: host, port: 443,
                                                      timeout: 0.2)
            if expectConserved, !bytes.isEmpty {
                var buffer = [UInt8](repeating: 0, count: bytes.count)
                let got = recv(fds[1], &buffer, buffer.count, 0)
                check("裁决不消费字节", got == bytes.count
                        && Data(buffer[0..<max(0, got)]) == bytes)
            }
            return decision
        }

        // h1.1 → 接管
        let h11 = buildClientHello(sni: "spike.example.com", alpn: ["http/1.1"])
        if let decision = decide(h11) {
            check("h1.1 客户端被接管", decision.isIntercept, "\(decision)")
        } else {
            check("h1.1 客户端被接管", false)
        }

        // 只给 h2 → 透传（首期没有 h2 服务端，必须回落而不是拒掉握手）
        let h2 = buildClientHello(sni: "spike.example.com", alpn: ["h2"])
        if let decision = decide(h2), case .passthrough(let reason) = decision {
            check("仅 h2 客户端透传", reason.contains("HTTP/1.1"), reason)
        } else {
            check("仅 h2 客户端透传", false)
        }

        // ECH → 透传（看不到真实 SNI）
        let ech = buildClientHello(sni: nil, alpn: ["http/1.1"], ech: true)
        if let decision = decide(ech), case .passthrough(let reason) = decision {
            check("ECH 客户端透传", reason.contains("ECH"), reason)
        } else {
            check("ECH 客户端透传", false)
        }

        // 没有 SNI → 透传
        let noSNI = buildClientHello(sni: nil, alpn: ["http/1.1"])
        if let decision = decide(noSNI), case .passthrough(let reason) = decision {
            check("无 SNI 客户端透传", reason.contains("SNI"), reason)
        } else {
            check("无 SNI 客户端透传", false)
        }

        // SNI 不在名单 → 透传（目标域名可能来自 fake-IP，SNI 才是真的）
        let otherSNI = buildClientHello(sni: "other.example.com", alpn: ["http/1.1"])
        if let decision = decide(otherSNI), case .passthrough(let reason) = decision {
            check("SNI 不在名单时透传", reason.contains("解密名单"), reason)
        } else {
            check("SNI 不在名单时透传", false)
        }

        // 明文 HTTP → 透传
        let plain = Data("GET / HTTP/1.1\r\nHost: spike.example.com\r\n\r\n".utf8)
        if let decision = decide(plain, expectConserved: true),
           case .passthrough(let reason) = decision {
            check("非 TLS 连接透传", reason.contains("不是 TLS"), reason)
        } else {
            check("非 TLS 连接透传", false)
        }

        // 没数据 → 超时后透传
        if let decision = decide(Data(), expectConserved: false),
           case .passthrough(let reason) = decision {
            check("无首包超时透传", reason.contains("未收到"), reason)
        } else {
            check("无首包超时透传", false)
        }
    }

    /// 从 CA 生成结果里还原私钥 PEM。MITMTLSGenerateCA 只返回 DER 私钥，
    /// 裁决测试需要 PEM 给运行时读文件。
    private static func caPEMWithKey(_ ca: [String: Data]) -> Data? {
        guard let keyDER = ca["keyDER"] else { return nil }
        let base64 = keyDER.base64EncodedString(options: [.lineLength64Characters,
                                                          .endLineWithLineFeed])
        // i2d_PrivateKey 对 EC 私钥输出的是 SEC1（EC PRIVATE KEY），不是 PKCS#8；
        // PEM 标签必须与内容匹配，否则 PEM_read_bio_PrivateKey 报 DECODE_ERROR。
        return Data("-----BEGIN EC PRIVATE KEY-----\n\(base64)\n-----END EC PRIVATE KEY-----\n".utf8)
    }

    /// 手搓 ClientHello（与 run-mitm-selftest 里的构造器同形，测试专用）。
    private static func buildClientHello(sni: String?, alpn: [String],
                                         ech: Bool = false) -> Data {
        var extensions = Data()
        func tlsExtension(type: UInt16, body: Data) -> Data {
            var out = Data([UInt8(type >> 8), UInt8(type & 0xff),
                            UInt8(body.count >> 8), UInt8(body.count & 0xff)])
            out.append(body)
            return out
        }
        if let sni {
            var entry = Data([0x00])
            let name = Data(sni.utf8)
            entry.append(contentsOf: [UInt8(name.count >> 8), UInt8(name.count & 0xff)])
            entry.append(name)
            var ext = Data([UInt8(entry.count >> 8), UInt8(entry.count & 0xff)])
            ext.append(entry)
            extensions.append(tlsExtension(type: 0x0000, body: ext))
        }
        if !alpn.isEmpty {
            var list = Data()
            for proto in alpn {
                let bytes = Data(proto.utf8)
                list.append(UInt8(bytes.count))
                list.append(bytes)
            }
            var ext = Data([UInt8(list.count >> 8), UInt8(list.count & 0xff)])
            ext.append(list)
            extensions.append(tlsExtension(type: 0x0010, body: ext))
        }
        if ech {
            extensions.append(tlsExtension(type: 0xfe0d,
                                           body: Data(repeating: 0, count: 8)))
        }
        var body = Data([0x03, 0x03])
        body.append(Data(repeating: 0, count: 32))
        body.append(0x00)
        body.append(contentsOf: [0x00, 0x02, 0x13, 0x01])
        body.append(contentsOf: [0x01, 0x00])
        body.append(contentsOf: [UInt8(extensions.count >> 8),
                                 UInt8(extensions.count & 0xff)])
        body.append(extensions)
        var handshake = Data([0x01])
        handshake.append(contentsOf: [UInt8((body.count >> 16) & 0xff),
                                      UInt8((body.count >> 8) & 0xff),
                                      UInt8(body.count & 0xff)])
        handshake.append(body)
        var record = Data([0x16, 0x03, 0x01,
                           UInt8(handshake.count >> 8),
                           UInt8(handshake.count & 0xff)])
        record.append(handshake)
        return record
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
