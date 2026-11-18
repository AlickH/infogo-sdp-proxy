import Foundation
import Darwin

/// MITM TLS 服务端自检：CA 签发 → per-SNI 叶子证书 → 真实 TLS 握手 → HTTP 回环。
///
/// ## 为什么用 Python 当客户端
///
/// 自检最容易犯的错是「自己签、自己认」：用同一套代码生成证书再用同一套
/// 逻辑验证，任何参数写错都会自洽地通过。这里让 Python 的 OpenSSL 作为
/// **独立**的校验方：它用系统信任库规则校验证书链、检查 SAN 与 hostname，
/// 我们的实现只有真的签对了才能过。
///
/// ## 验证的内容
///
/// 1. CA 能签发，且叶子证书链能被独立实现验证通过；
/// 2. 同一个服务端上下文按 SNI 换证书（两个域名拿到不同 SAN）；
/// 3. ALPN 只接受 http/1.1；只给 h2 的客户端握手失败（回落透传的依据）；
/// 4. 握手之后 HTTP 明文能正常读写。
///
/// 用法：`./scripts/run-mitm-tls-selftest.sh`
@main
@MainActor
struct MITMTLSSelfTest {
    private static var passed = 0
    private static var failed = 0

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
        let queue = DispatchQueue(label: "mitm.selftest", attributes: .concurrent)
        var port: UInt16 = 0

        print("== CA ==")
        var caError: NSError?
        guard let ca = MITMTLSGenerateCA(&caError) as? [String: Data],
              let caCert = ca["certDER"], let caKey = ca["keyDER"],
              let caPEM = ca["certPEM"] else {
            print("  FAIL  生成 CA — \(caError?.localizedDescription ?? "unknown")")
            exit(1)
        }
        check("生成 CA", true)
        check("CA 证书是 PEM", String(data: caPEM, encoding: .utf8)?.contains("BEGIN CERTIFICATE") == true)

        let trustPath = NSTemporaryDirectory() + "mitm-selftest-ca-\(UUID().uuidString).pem"
        do {
            try caPEM.write(to: URL(fileURLWithPath: trustPath))
        } catch {
            print("  FAIL  写 CA 信任文件 — \(error)")
            exit(1)
        }
        defer { try? FileManager.default.removeItem(atPath: trustPath) }

        print("== 服务端上下文 ==")
        var serverError: NSError?
        guard let server = MITMTLSCreateServer(caCert, caKey, &serverError) else {
            print("  FAIL  创建服务端 — \(serverError?.localizedDescription ?? "unknown")")
            exit(1)
        }
        check("创建服务端", true)

        print("== 握手（独立校验方） ==")
        // 两个不同域名，验证 per-SNI 换证书
        check("spike.example.com：证书链/主机名/HTTP 全部通过",
              serveOne(server: server, port: &port, queue: queue,
                       expectedSNI: "spike.example.com", trustPath: trustPath,
                       alpn: "http/1.1"))
        check("other.example.com：拿到的是自己的证书",
              serveOne(server: server, port: &port, queue: queue,
                       expectedSNI: "other.example.com", trustPath: trustPath,
                       alpn: "http/1.1"))

        // 只给 h2：服务端必须拒绝，而不是降级
        check("仅 h2 的客户端被拒绝（回落透传）",
              serveOne(server: server, port: &port, queue: queue,
                       expectedSNI: "h2only.example.com", trustPath: trustPath,
                       alpn: "h2", expectHandshakeFailure: true))

        MITMTLSFreeServer(server)

        print("")
        print(failed == 0 ? "全部通过（\(passed)）" : "失败 \(failed) / 通过 \(passed)")
        exit(failed == 0 ? 0 : 1)
    }

    // MARK: - 一次握手

    /// 服务端监听、接受一次连接、完成 HTTP 回环；客户端由 Python 发起。
    private static func serveOne(server: UnsafeMutableRawPointer,
                                 port: inout UInt16,
                                 queue: DispatchQueue,
                                 expectedSNI: String,
                                 trustPath: String,
                                 alpn: String,
                                 expectHandshakeFailure: Bool = false) -> Bool {
        guard let listener = listenLoopback() else {
            print("    无法监听回环端口")
            return false
        }
        defer { close(listener.fd) }
        port = listener.port

        let sem = DispatchSemaphore(value: 0)
        let serverResult = ResultBox()

        queue.async {
            defer { sem.signal() }
            var addr = sockaddr()
            var length = socklen_t(MemoryLayout<sockaddr>.size)
            let clientFD = accept(listener.fd, &addr, &length)
            guard clientFD >= 0 else { return }
            defer { close(clientFD) }

            var error: NSError?
            guard let conn = MITMTLSAccept(server, clientFD, &error) else {
                // 期望失败的分支：握手被拒绝就是正确行为
                serverResult.set(expectHandshakeFailure)
                return
            }
            defer { MITMTLSCloseConnection(conn) }

            var readError: NSError?
            guard let request = MITMTLSRead(conn, 8192, &readError),
                  !request.isEmpty else { return }
            let body = "sni=\(MITMTLSConnectionSNI(conn) ?? "-") "
                     + "alpn=\(MITMTLSConnectionALPN(conn) ?? "-")"
            let response = "HTTP/1.1 200 OK\r\n"
                         + "Content-Length: \(body.utf8.count)\r\n"
                         + "Connection: close\r\n\r\n" + body
            var writeError: NSError?
            serverResult.set(MITMTLSWrite(conn, Data(response.utf8), &writeError))
        }

        let client = runPythonClient(port: port, trustPath: trustPath,
                                     serverName: expectedSNI, alpn: alpn)
        sem.wait()

        guard let client else {
            print("    Python 客户端没有输出")
            return false
        }
        let clientOK = client["ok"] as? Bool == true

        if expectHandshakeFailure {
            return serverResult.value && !clientOK
        }
        guard clientOK, serverResult.value else {
            print("    客户端：\(client)")
            return false
        }
        // 证书 SAN 必须等于请求的域名——这是 per-SNI 签发的直接证据
        let sans = client["san"] as? [String] ?? []
        guard sans.contains(expectedSNI) else {
            print("    SAN 不匹配：\(sans)")
            return false
        }
        guard client["alpn"] as? String == "http/1.1" else {
            print("    ALPN 不是 http/1.1：\(String(describing: client["alpn"]))")
            return false
        }
        guard (client["response"] as? String)?.contains("sni=\(expectedSNI)") == true else {
            print("    服务端读到的 SNI 不对：\(String(describing: client["response"]))")
            return false
        }
        return true
    }

    /// 跨线程传结果的小盒子。自检里只有一处读写，但 Swift 6 不允许在
    /// @Sendable 闭包里捕获可变局部变量。
    private final class ResultBox: @unchecked Sendable {
        private let lock = NSLock()
        private var stored = false
        var value: Bool { lock.lock(); defer { lock.unlock() }; return stored }
        func set(_ v: Bool) { lock.lock(); stored = v; lock.unlock() }
    }

    // MARK: - 回环监听

    private static func listenLoopback() -> (fd: Int32, port: UInt16)? {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return nil }
        var one: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, socklen_t(MemoryLayout<Int32>.size))
        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")
        addr.sin_port = 0
        let bound = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bound == 0, listen(fd, 4) == 0 else {
            close(fd)
            return nil
        }
        var actual = sockaddr_in()
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        let named = withUnsafeMutablePointer(to: &actual) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                getsockname(fd, $0, &len)
            }
        }
        guard named == 0 else { close(fd); return nil }
        return (fd, UInt16(bigEndian: actual.sin_port))
    }

    // MARK: - Python 客户端

    private static let clientScript = """
import ssl, socket, sys, json
port = int(sys.argv[1]); cafile = sys.argv[2]
server = sys.argv[3]; alpn = [p for p in sys.argv[4].split(',') if p]
out = {}
try:
    ctx = ssl.create_default_context(cafile=cafile)
    if alpn:
        ctx.set_alpn_protocols(alpn)
    raw = socket.create_connection(('127.0.0.1', port), timeout=5)
    s = ctx.wrap_socket(raw, server_hostname=server)
    cert = s.getpeercert()
    out['san'] = [v for k, v in cert.get('subjectAltName', ()) if k == 'DNS']
    out['subject'] = dict(x[0] for x in cert.get('subject', ())).get('commonName')
    out['alpn'] = s.selected_alpn_protocol()
    s.sendall(('GET / HTTP/1.1\\r\\nHost: ' + server + '\\r\\n\\r\\n').encode())
    data = s.recv(8192).decode('utf-8', 'replace')
    out['response'] = data.split('\\r\\n\\r\\n', 1)[-1]
    s.close()
    out['ok'] = True
except Exception as e:
    out['ok'] = False
    out['error'] = type(e).__name__ + ': ' + str(e)
print(json.dumps(out))
"""

    private static func runPythonClient(port: UInt16, trustPath: String,
                                        serverName: String,
                                        alpn: String) -> [String: Any]? {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/env")
        process.arguments = ["python3", "-c", clientScript,
                             String(port), trustPath, serverName, alpn]
        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = Pipe()
        do {
            try process.run()
        } catch {
            return nil
        }
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        guard let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return nil
        }
        return json
    }
}
