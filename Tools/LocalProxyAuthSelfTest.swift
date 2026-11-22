import Foundation
import Darwin

/// 本地代理的端口/LAN/认证自检：驱动真实监听器（不是 handle* 内部方法）。
///
/// 覆盖：设置解析、HTTP 407/Basic 认证、CONNECT 隧道、SOCKS5 用户密码认证、
/// 错误凭据、无认证方法拒绝、真正的回环 echo。
@main
struct LocalProxyAuthSelfTest {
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

    private static func connect(_ port: UInt16, retries: Int = 40) -> Int32? {
        for _ in 0..<retries {
            let fd = socket(AF_INET, SOCK_STREAM, 0)
            guard fd >= 0 else { return nil }
            var addr = sockaddr_in()
            addr.sin_family = sa_family_t(AF_INET)
            addr.sin_port = port.bigEndian
            inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr)
            var tv = timeval(tv_sec: 3, tv_usec: 0)
            setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
            setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
            let rc = withUnsafePointer(to: &addr) { ptr -> Int32 in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
            if rc == 0 { return fd }
            close(fd)
            usleep(50_000)
        }
        return nil
    }

    private static func sendAll(_ fd: Int32, _ data: Data) {
        _ = data.withUnsafeBytes { buf in
            Darwin.send(fd, buf.baseAddress, buf.count, 0)
        }
    }

    private static func recv(_ fd: Int32, _ max: Int = 4096,
                             timeout: TimeInterval = 3) -> Data {
        var out = Data()
        let deadline = Date().addingTimeInterval(timeout)
        var buf = [UInt8](repeating: 0, count: max)
        while Date() < deadline {
            let n = Darwin.recv(fd, &buf, max, 0)
            if n > 0 {
                out.append(contentsOf: buf[0..<n])
                if out.count >= max { break }
                // 对端还在发就继续攒，直到短暂静默。
                continue
            }
            if n == 0 { break }
            if errno == EAGAIN || errno == EWOULDBLOCK { break }
            break
        }
        return out
    }

    private static func readHead(_ fd: Int32) -> String? {
        var data = Data()
        var buf = [UInt8](repeating: 0, count: 1)
        while data.count < 64 * 1024 {
            let n = Darwin.recv(fd, &buf, 1, 0)
            if n <= 0 { break }
            data.append(buf[0])
            if data.count >= 4, data.suffix(4) == Data([0x0D, 0x0A, 0x0D, 0x0A]) {
                return String(data: data, encoding: .utf8)
            }
        }
        return nil
    }

    private static func parsePort(_ s: String) -> UInt16? {
        UInt16(s)
    }

    static func main() {
        var args = CommandLine.arguments.dropFirst()
        guard let httpText = args.popFirst(), let httpPort = parsePort(httpText),
              let socksText = args.popFirst(), let socksPort = parsePort(socksText),
              let echoText = args.popFirst(), let echoPort = parsePort(echoText) else {
            print("用法: local-proxy-auth-selftest <http-port> <socks-port> <tcp-echo-port>")
            exit(2)
        }

        print("=== 本地代理端口/LAN/认证自检 ===")
        let (valid, validIssues) = LocalProxySettings.parse([
            "httpPort": Int(httpPort), "socksPort": Int(socksPort),
            "allowLAN": false, "username": "sdp", "password": "secret",
        ])
        check("合法设置无告警", validIssues.isEmpty, "\(validIssues)")
        check("端口按配置生效",
              valid.httpPort == httpPort && valid.socksPort == socksPort)

        let (badPort, badIssues) = LocalProxySettings.parse(["httpPort": 80])
        check("非法端口被拒", badIssues.count == 1 && badPort.httpPort == 11096,
              "\(badIssues) port=\(badPort.httpPort)")
        let (same, sameIssues) = LocalProxySettings.parse([
            "httpPort": 12000, "socksPort": 12000])
        check("相同端口被纠正", sameIssues.count == 1 && same.socksPort != 12000,
              "\(sameIssues)")
        let (lan, lanIssues) = LocalProxySettings.parse([
            "allowLAN": true, "username": "", "password": ""])
        check("LAN 无凭据被拒", lanIssues.count == 1 && !lan.allowLAN,
              "\(lanIssues)")

        LocalProxyServer.shared.setLocalProxySettings(valid)
        LocalProxyServer.shared.start()
        defer { LocalProxyServer.shared.stop() }

        let credential = Data("sdp:secret".utf8).base64EncodedString()
        let target = "127.0.0.1:\(echoPort)"

        // 1) HTTP 无凭据 → 407
        if let fd = connect(httpPort) {
            sendAll(fd, Data("CONNECT \(target) HTTP/1.1\r\nHost: \(target)\r\n\r\n".utf8))
            let head = readHead(fd) ?? ""
            check("HTTP 无凭据返回 407", head.hasPrefix("HTTP/1.1 407"),
                  head.components(separatedBy: "\r\n").first ?? "")
            close(fd)
        } else {
            check("HTTP 无凭据返回 407", false, "连接失败")
        }

        // 2) HTTP 带凭据 → 200 + echo
        if let fd = connect(httpPort) {
            sendAll(fd, Data(("CONNECT \(target) HTTP/1.1\r\nHost: \(target)\r\n"
                              + "Proxy-Authorization: Basic \(credential)\r\n\r\n").utf8))
            let head = readHead(fd) ?? ""
            check("HTTP 带凭据返回 200", head.hasPrefix("HTTP/1.1 200"),
                  head.components(separatedBy: "\r\n").first ?? "")
            sendAll(fd, Data("hello-http".utf8))
            let reply = recv(fd, 10)
            check("HTTP CONNECT 隧道 echo", reply == Data("hello-http".utf8),
                  "\(String(data: reply, encoding: .utf8) ?? "nil")")
            close(fd)
        } else {
            check("HTTP 带凭据返回 200", false, "连接失败")
        }

        // 3) SOCKS5 只提供 no-auth → 0xFF
        if let fd = connect(socksPort) {
            sendAll(fd, Data([5, 1, 0]))
            let reply = recv(fd, 2)
            check("SOCKS5 拒绝 no-auth", reply == Data([5, 0xFF]),
                  "\(Array(reply))")
            close(fd)
        } else {
            check("SOCKS5 拒绝 no-auth", false, "连接失败")
        }

        // 4) SOCKS5 错误凭据 → 1/1
        if let fd = connect(socksPort) {
            sendAll(fd, Data([5, 1, 2]))
            let method = recv(fd, 2)
            check("SOCKS5 选择用户名密码", method == Data([5, 2]), "\(Array(method))")
            var bad = Data([1, 3]); bad.append(Data("sdp".utf8))
            bad.append(Data([5])); bad.append(Data("wrong".utf8))
            sendAll(fd, bad)
            let auth = recv(fd, 2)
            check("SOCKS5 错误凭据被拒", auth == Data([1, 1]), "\(Array(auth))")
            close(fd)
        } else {
            check("SOCKS5 错误凭据被拒", false, "连接失败")
        }

        // 5) SOCKS5 正确凭据 + CONNECT + echo
        if let fd = connect(socksPort) {
            sendAll(fd, Data([5, 1, 2]))
            _ = recv(fd, 2)
            var auth = Data([1, 3]); auth.append(Data("sdp".utf8))
            auth.append(Data([6])); auth.append(Data("secret".utf8))
            sendAll(fd, auth)
            let authReply = recv(fd, 2)
            check("SOCKS5 正确凭据通过", authReply == Data([1, 0]), "\(Array(authReply))")
            var req = Data([5, 1, 0, 1])
            req.append(Data([127, 0, 0, 1]))
            req.append(UInt8(echoPort >> 8)); req.append(UInt8(echoPort & 0xFF))
            sendAll(fd, req)
            let reply = recv(fd, 10)
            check("SOCKS5 CONNECT 成功", reply.first == 5 && reply.count >= 2
                  && reply[1] == 0, "\(Array(reply))")
            sendAll(fd, Data("hello-socks".utf8))
            let echoed = recv(fd, 11)
            check("SOCKS5 隧道 echo", echoed == Data("hello-socks".utf8),
                  "\(String(data: echoed, encoding: .utf8) ?? "nil")")
            close(fd)
        } else {
            check("SOCKS5 CONNECT 成功", false, "连接失败")
        }

        check("监听端口生效",
              LocalProxyServer.shared.httpPort == httpPort,
              "\(LocalProxyServer.shared.httpPort)")

        print("  \(passed) passed, \(failed) failed")
        if failed > 0 { exit(1) }
    }
}
