import Foundation
import Network

/// HTTP / HTTPS 代理（RFC 7231 CONNECT 方法）。
///
/// `http` 是明文 HTTP 代理，`https` 是「TLS 到代理」再 CONNECT——Clash 里
/// 由 `tls: true` 区分，界面上是两个独立类型。认证只有 Basic 一种（RFC 7617），
/// 用户名密码都填了才发。
final class HTTPProxyDialer: ProxyDialer, @unchecked Sendable {
    static var types: [String] { ["http", "https"] }

    private let name: String
    private let server: String
    private let port: UInt16
    private let username: String
    private let password: String
    private let config: [String: String]

    init(name: String, config: [String: String],
         maps: [String: [String: String]] = [:]) {
        self.name = name
        self.config = config
        self.server = config["server"] ?? ""
        self.port = UInt16(config["port"] ?? "") ?? 0
        self.username = config["username"] ?? ""
        self.password = config["password"] ?? ""
    }

    func connect(host: String, port targetPort: UInt16,
                 queue: DispatchQueue,
                 completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        guard !server.isEmpty, port > 0 else {
            completion(.failure(DialerError.badConfig("http 代理需要 server 与 port")))
            return
        }
        let useTLS = config["type"] == "https" || config.bool("tls")
        let tls = useTLS ? ProxyTLS.from(config: config, server: server) : nil
        ProxyTransport.connect(server: server, port: port, tls: tls, queue: queue) { result in
            switch result {
            case .failure(let e):
                completion(.failure(e))
            case .success(let conn):
                self.connectOver(base: NWConnectionStream(conn), host: host,
                                 port: targetPort, queue: queue, completion: completion)
            }
        }
    }

    var upstreamServer: (host: String, port: UInt16)? { (server, port) }

    func connectOver(base: ProxyStream, host: String, port targetPort: UInt16,
                     queue: DispatchQueue,
                     completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        let authority = host.contains(":") ? "[\(host)]:\(targetPort)" : "\(host):\(targetPort)"
        var req = "CONNECT \(authority) HTTP/1.1\r\n"
        req += "Host: \(authority)\r\n"
        req += "Proxy-Connection: Keep-Alive\r\n"
        if !username.isEmpty || !password.isEmpty {
            let token = Data("\(username):\(password)".utf8).base64EncodedString()
            req += "Proxy-Authorization: Basic \(token)\r\n"
        }
        req += "\r\n"
        Diag.log("chain", "HTTP connectOver target=\(authority) type=\(config["type"] ?? "http")")
        base.send(Data(req.utf8)) { err in
            if let err { Diag.log("chain", "HTTP send request error \(err)") }
            if let err { completion(.failure(err)); return }
            ProxyStreamIO.readUntil(base, marker: Data("\r\n\r\n".utf8), limit: 32 * 1024) { r in
                switch r {
                case .failure(let e):
                    completion(.failure(e))
                case .success(let head):
                    guard let status = Self.statusCode(of: head) else {
                        completion(.failure(DialerError.transport("不是 HTTP 响应"))); return
                    }
                    guard (200...299).contains(status) else {
                        Diag.log("chain", "HTTP CONNECT status \(status)")
                        completion(.failure(DialerError.rejected("CONNECT 返回 \(status)"))); return
                    }
                    Diag.log("chain", "HTTP connectOver ok")
                    completion(.success(base))
                }
            }
        }
    }

    private func sendConnect(conn: NWConnection, host: String, port: UInt16,
                             completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        // IPv6 目标必须加方括号，否则 authority 解析会错
        let authority = host.contains(":") ? "[\(host)]:\(port)" : "\(host):\(port)"
        var req = "CONNECT \(authority) HTTP/1.1\r\n"
        req += "Host: \(authority)\r\n"
        req += "Proxy-Connection: Keep-Alive\r\n"
        if !username.isEmpty || !password.isEmpty {
            let token = Data("\(username):\(password)".utf8).base64EncodedString()
            req += "Proxy-Authorization: Basic \(token)\r\n"
        }
        req += "\r\n"

        ProxyTransport.send(conn, Data(req.utf8)) { err in
            if let err { completion(.failure(err)); return }
            ProxyTransport.readUntil(conn, marker: Data("\r\n\r\n".utf8), limit: 32 * 1024) { r in
                switch r {
                case .failure(let e):
                    completion(.failure(e))
                case .success(let (head, leftover)):
                    guard let status = Self.statusCode(of: head) else {
                        completion(.failure(DialerError.transport("不是 HTTP 响应")))
                        return
                    }
                    guard (200...299).contains(status) else {
                        if status == 407 {
                            completion(.failure(DialerError.rejected("代理要求认证（407）")))
                        } else {
                            completion(.failure(DialerError.rejected("CONNECT 返回 \(status)")))
                        }
                        return
                    }
                    completion(.success(NWConnectionStream(conn, prefix: leftover)))
                }
            }
        }
    }

    /// 从状态行 `HTTP/1.1 200 Connection established` 里取状态码。
    static func statusCode(of head: Data) -> Int? {
        guard let text = String(data: head, encoding: .isoLatin1) else { return nil }
        guard let line = text.components(separatedBy: "\r\n").first else { return nil }
        let parts = line.split(separator: " ")
        guard parts.count >= 2, parts[0].hasPrefix("HTTP/"), let code = Int(parts[1]) else {
            return nil
        }
        return code
    }
}
