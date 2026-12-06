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
/// ## 覆盖的内容
///
/// 1. CA 能签发，叶子证书链能被独立实现验证；
/// 2. 同一个服务端上下文按 SNI 换证书（两个域名拿到不同 SAN）；
/// 3. ALPN 只接受 http/1.1；只给 h2 的客户端握手失败（回落透传的依据）；
/// 4. **非阻塞握手**：用 poll 驱动 MITMTLSHandshakeStep，不占线程；
/// 5. 握手有超时：客户端连上不发数据时，阻塞版必须在期限内失败而不是挂住；
/// 6. 握手之后 HTTP 明文能正常读写。
///
/// 用法：`./scripts/run-mitm-tls-selftest.sh`
@main
struct MITMTLSSelfTest {
    // 自检是单线程驱动的（后台线程只写 ResultBox），计数不需要额外同步。
    nonisolated(unsafe) private static var passed = 0
    nonisolated(unsafe) private static var failed = 0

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
        check("CA 证书是 PEM",
              String(data: caPEM, encoding: .utf8)?.contains("BEGIN CERTIFICATE") == true)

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

        print("== 非阻塞握手（独立校验方） ==")
        check("spike.example.com：证书链/主机名/HTTP 全部通过",
              serveOne(server: server, port: &port, queue: queue,
                       expectedSNI: "spike.example.com", trustPath: trustPath,
                       alpn: "http/1.1"))
        check("other.example.com：拿到的是自己的证书",
              serveOne(server: server, port: &port, queue: queue,
                       expectedSNI: "other.example.com", trustPath: trustPath,
                       alpn: "http/1.1"))

        print("== 拒绝与超时 ==")
        // 只给 h2：服务端现在支持 h2，必须协商出 h2 而不是拒绝
        check("仅 h2 的客户端协商出 h2",
              serveOne(server: server, port: &port, queue: queue,
                       expectedSNI: "h2only.example.com", trustPath: trustPath,
                       alpn: "h2", expectedALPN: "h2"))
        check("客户端不发数据时握手超时而不是挂住",
              handshakeTimesOut(server: server, queue: queue))

        print("== H2 开关与 PKCS#12 导出 ==")
        MITMTLSSetEnableH2(server, false)
        check("MITMTLSSetEnableH2(false) 后不再协商 h2（h2+http/1.1 回落到 http/1.1）",
              serveOne(server: server, port: &port, queue: queue,
                       expectedSNI: "noh2.example.com", trustPath: trustPath,
                       alpn: "h2,http/1.1", expectedALPN: "http/1.1"))
        check("MITMTLSSetEnableH2(false) 后仅 h2 的客户端握手失败",
              serveOne(server: server, port: &port, queue: queue,
                       expectedSNI: "h2reject.example.com", trustPath: trustPath,
                       alpn: "h2", expectHandshakeFailure: true))
        MITMTLSSetEnableH2(server, true)

        let base64Key = caKey.base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed])
        let caKeyPEM = Data("-----BEGIN EC PRIVATE KEY-----\n\(base64Key)\n-----END EC PRIVATE KEY-----\n".utf8)
        var p12Err: NSError?
        let p12 = MITMTLSExportPKCS12(caPEM, caKeyPEM, "testpass", "Flame Test CA", &p12Err)
        check("MITMTLSExportPKCS12 导出非空 .p12", (p12?.count ?? 0) > 100, p12Err?.localizedDescription ?? "")

        var customErr: NSError?
        let customAdded = MITMTLSAddCustomCertificatePEM(server, "custom.example.com", caPEM, caKeyPEM, &customErr)
        check("MITMTLSAddCustomCertificatePEM 注册成功", customAdded, customErr?.localizedDescription ?? "")

        MITMTLSFreeServer(server)

        print("")
        print(failed == 0 ? "全部通过（\(passed)）" : "失败 \(failed) / 通过 \(passed)")
        exit(failed == 0 ? 0 : 1)
    }

    // MARK: - 一次握手

    /// 服务端监听、接受一次连接、poll 驱动非阻塞握手、完成 HTTP 回环；
    /// 客户端由 Python 发起。
    private static func serveOne(server: UnsafeMutableRawPointer,
                                 port: inout UInt16,
                                 queue: DispatchQueue,
                                 expectedSNI: String,
                                 trustPath: String,
                                 alpn: String,
                                 expectHandshakeFailure: Bool = false,
                                 expectedALPN: String = "http/1.1") -> Bool {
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
            guard let conn = MITMTLSAcceptStart(server, clientFD, &error) else {
                serverResult.set(expectHandshakeFailure)
                return
            }
            defer { MITMTLSCloseConnection(conn) }

            // 事件驱动握手：只在 fd 就绪时推进，不阻塞线程
            let handshakeOK = driveHandshake(conn, fd: clientFD, timeout: 5)
            if expectHandshakeFailure {
                serverResult.set(!handshakeOK)
                return
            }
            guard handshakeOK else { return }

            var readError: NSError?
            guard let request = MITMTLSRead(conn, 8192, 5, &readError),
                  !request.isEmpty else { return }
            let body = "sni=\(MITMTLSConnectionSNI(conn) ?? "-") "
                     + "alpn=\(MITMTLSConnectionALPN(conn) ?? "-")"
            let response = "HTTP/1.1 200 OK\r\n"
                         + "Content-Length: \(body.utf8.count)\r\n"
                         + "Connection: close\r\n\r\n" + body
            var writeError: NSError?
            serverResult.set(MITMTLSWrite(conn, Data(response.utf8), 5, &writeError))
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
        let sans = client["san"] as? [String] ?? []
        guard sans.contains(expectedSNI) else {
            print("    SAN 不匹配：\(sans)")
            return false
        }
        guard client["alpn"] as? String == expectedALPN else {
            print("    ALPN 不是 \(expectedALPN)：\(String(describing: client["alpn"]))")
            return false
        }
        guard (client["response"] as? String)?.contains("sni=\(expectedSNI)") == true else {
            print("    服务端读到的 SNI 不对：\(String(describing: client["response"]))")
            return false
        }
        return true
    }

    /// 客户端只连不发：阻塞版握手必须在 1 秒内超时返回失败。
    private static func handshakeTimesOut(server: UnsafeMutableRawPointer,
                                          queue: DispatchQueue) -> Bool {
        guard let listener = listenLoopback() else { return false }
        defer { close(listener.fd) }

        let sem = DispatchSemaphore(value: 0)
        let hungUp = ResultBox()
        queue.async {
            defer { sem.signal() }
            var addr = sockaddr()
            var length = socklen_t(MemoryLayout<sockaddr>.size)
            let clientFD = accept(listener.fd, &addr, &length)
            guard clientFD >= 0 else { return }
            defer { close(clientFD) }
            var error: NSError?
            let started = Date()
            let conn = MITMTLSAccept(server, clientFD, 0.8, &error)
            let elapsed = Date().timeIntervalSince(started)
            // 必须失败、必须有错误、并且不能明显超过超时时间
            hungUp.set(conn == nil && error != nil && elapsed < 3.0)
            if let conn { MITMTLSCloseConnection(conn) }
        }

        // 客户端：建立 TCP 连接后什么都不发，保持住
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return false }
        defer { close(fd) }
        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")
        addr.sin_port = listener.port.bigEndian
        let connected = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard connected == 0 else { return false }
        sem.wait()
        return hungUp.value
    }

    // MARK: - 事件驱动握手

    /// 用 poll 驱动握手：SSL 说等读就等读、说等写就等写。这正是接进 NE 之后
    /// 由 hev / dispatch source 驱动的形态。
    private static func driveHandshake(_ conn: UnsafeMutableRawPointer,
                                       fd: Int32,
                                       timeout: TimeInterval) -> Bool {
        let deadline = Date().addingTimeInterval(timeout)
        while Date() < deadline {
            var error: NSError?
            switch MITMTLSHandshakeStep(conn, &error) {
            case .OK:
                return true
            case .wantRead:
                if !waitFD(fd, wantWrite: false, deadline: deadline) { return false }
            case .wantWrite:
                if !waitFD(fd, wantWrite: true, deadline: deadline) { return false }
            default:
                return false
            }
        }
        return false
    }

    private static func waitFD(_ fd: Int32, wantWrite: Bool,
                               deadline: Date) -> Bool {
        let remaining = Int32(max(0, deadline.timeIntervalSinceNow) * 1000)
        if remaining <= 0 { return false }
        var descriptor = pollfd(fd: fd,
                                events: Int16(wantWrite ? POLLOUT : POLLIN),
                                revents: 0)
        let rc = poll(&descriptor, 1, remaining)
        return rc > 0 && (descriptor.revents & Int16(POLLNVAL)) == 0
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
