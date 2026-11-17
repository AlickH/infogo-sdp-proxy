import Foundation
import Network

/// SOCKS5 客户端（RFC 1928 + RFC 1929 用户名密码认证）。
///
/// 第一个原生实现，用来打通「Swift 拨号 + 事件驱动转发」这条链路；
/// 之后 trojan / ss 等都按同样的形状加。
final class SOCKS5Dialer: ProxyDialer, @unchecked Sendable {
    static var types: [String] { ["socks5", "socks5-tls", "socks"] }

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
            completion(.failure(DialerError.badConfig("socks5 需要 server 与 port")))
            return
        }
        // 界面把 SOCKS5 over TLS 单独做成 socks5-tls 类型；mihomo 配置里也可能
        // 写成 socks5 + tls: true。两种都认。
        let useTLS = config.bool("tls") || config["type"] == "socks5-tls"
        let tls = useTLS ? ProxyTLS.from(config: config, server: server) : nil
        ProxyTransport.connect(server: server, port: port, tls: tls, queue: queue) { result in
            switch result {
            case .failure(let e):
                completion(.failure(e))
            case .success(let conn):
                self.handshake(conn: conn, queue: queue, host: host,
                               port: targetPort, completion: completion)
            }
        }
    }

    var upstreamServer: (host: String, port: UInt16)? { (server, port) }

    /// 在底层代理流上完成 SOCKS5 握手（Surge underlying-proxy）。
    func connectOver(base: ProxyStream, host: String, port targetPort: UInt16,
                     queue: DispatchQueue,
                     completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        let useAuth = !username.isEmpty
        var greeting: [UInt8] = [0x05, useAuth ? 2 : 1, 0x00]
        if useAuth { greeting.append(0x02) }
        base.send(Data(greeting)) { err in
            if let err { completion(.failure(err)); return }
            ProxyStreamIO.readExactly(base, 2) { r in
                switch r {
                case .failure(let e): completion(.failure(e))
                case .success(let head):
                    guard head[0] == 0x05 else {
                        completion(.failure(DialerError.transport("不是 SOCKS5 服务端"))); return
                    }
                    if head[1] == 0x02 {
                        let u = Array(self.username.utf8), p = Array(self.password.utf8)
                        guard u.count <= 255, p.count <= 255 else {
                            completion(.failure(DialerError.badConfig("用户名或密码过长"))); return
                        }
                        var req: [UInt8] = [0x01, UInt8(u.count)]; req += u
                        req.append(UInt8(p.count)); req += p
                        base.send(Data(req)) { e2 in
                            if let e2 { completion(.failure(e2)); return }
                            ProxyStreamIO.readExactly(base, 2) { a in
                                guard case .success(let ar) = a, ar[1] == 0x00 else {
                                    if case .failure(let e) = a { completion(.failure(e)) }
                                    else { completion(.failure(DialerError.rejected("认证失败"))) }
                                    return
                                }
                                self.socksRequest(base: base, host: host, port: targetPort, completion: completion)
                            }
                        }
                    } else if head[1] == 0x00 {
                        self.socksRequest(base: base, host: host, port: targetPort, completion: completion)
                    } else {
                        completion(.failure(DialerError.rejected("服务端不接受认证方式")))
                    }
                }
            }
        }
    }

    private func socksRequest(base: ProxyStream, host: String, port: UInt16,
                              completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        guard let addr = SOCKS5Address.encode(host: host, port: port) else {
            completion(.failure(DialerError.badConfig("域名过长"))); return
        }
        base.send(Data([0x05, 0x01, 0x00] + addr)) { err in
            if let err { completion(.failure(err)); return }
            ProxyStreamIO.readExactly(base, 4) { r in
                guard case .success(let head) = r else {
                    if case .failure(let e) = r { completion(.failure(e)) }
                    return
                }
                guard head[1] == 0x00 else {
                    completion(.failure(DialerError.rejected("CONNECT 返回 \(head[1])"))); return
                }
                let tailLen: Int
                switch head[3] {
                case 0x01: tailLen = 6
                case 0x04: tailLen = 18
                case 0x03:
                    ProxyStreamIO.readExactly(base, 1) { l in
                        guard case .success(let lb) = l else {
                            if case .failure(let e) = l { completion(.failure(e)) }
                            return
                        }
                        ProxyStreamIO.readExactly(base, Int(lb[0]) + 2) { _ in
                            completion(.success(base))
                        }
                    }
                    return
                default:
                    completion(.failure(DialerError.transport("未知地址类型 \(head[3])"))); return
                }
                ProxyStreamIO.readExactly(base, tailLen) { _ in completion(.success(base)) }
            }
        }
    }

    // MARK: - 握手

    private func handshake(conn: NWConnection, queue: DispatchQueue,
                           host: String, port: UInt16,
                           completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        let useAuth = !username.isEmpty

        // 1. 方法协商
        var greeting: [UInt8] = [0x05, useAuth ? 2 : 1]
        greeting.append(0x00)                       // 无需认证
        if useAuth { greeting.append(0x02) }        // 用户名密码

        ProxyTransport.send(conn, Data(greeting)) { err in
            if let err { completion(.failure(err)); return }
            ProxyTransport.readExactly(conn, 2) { r in
                switch r {
                case .failure(let e):
                    completion(.failure(e))
                case .success(let head):
                    guard head[0] == 0x05 else {
                        completion(.failure(DialerError.transport("不是 SOCKS5 服务端")))
                        return
                    }
                    let method = head[1]
                    if method == 0x02 {
                        self.auth(conn: conn, queue: queue, host: host,
                                  port: port, completion: completion)
                    } else if method == 0x00 {
                        self.request(conn: conn, queue: queue, host: host,
                                     port: port, completion: completion)
                    } else {
                        completion(.failure(DialerError.rejected("服务端不接受认证方式")))
                    }
                }
            }
        }
    }

    private func auth(conn: NWConnection, queue: DispatchQueue,
                      host: String, port: UInt16,
                      completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        let u = Array(username.utf8), p = Array(password.utf8)
        guard u.count <= 255, p.count <= 255 else {
            completion(.failure(DialerError.badConfig("用户名或密码过长")))
            return
        }
        var req: [UInt8] = [0x01, UInt8(u.count)]
        req += u
        req.append(UInt8(p.count))
        req += p

        ProxyTransport.send(conn, Data(req)) { err in
            if let err { completion(.failure(err)); return }
            ProxyTransport.readExactly(conn, 2) { r in
                switch r {
                case .failure(let e): completion(.failure(e))
                case .success(let a):
                    guard a[1] == 0x00 else {
                        completion(.failure(DialerError.rejected("认证失败")))
                        return
                    }
                    self.request(conn: conn, queue: queue, host: host,
                                 port: port, completion: completion)
                }
            }
        }
    }

    private func request(conn: NWConnection, queue: DispatchQueue,
                         host: String, port: UInt16,
                         completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        // 目标地址优先用域名：让代理解析，才能按域名选就近节点。
        guard let addr = SOCKS5Address.encode(host: host, port: port) else {
            completion(.failure(DialerError.badConfig("域名过长")))
            return
        }
        ProxyTransport.send(conn, Data([0x05, 0x01, 0x00] + addr)) { err in
            if let err { completion(.failure(err)); return }
            // 回复：VER REP RSV ATYP + 地址 + 端口，长度随 ATYP 变
            ProxyTransport.readExactly(conn, 4) { r in
                switch r {
                case .failure(let e):
                    completion(.failure(e))
                case .success(let head):
                    guard head[1] == 0x00 else {
                        completion(.failure(DialerError.rejected("CONNECT 返回 \(head[1])")))
                        return
                    }
                    let tailLen: Int
                    switch head[3] {
                    case 0x01: tailLen = 4 + 2
                    case 0x04: tailLen = 16 + 2
                    case 0x03: tailLen = 1 + 2   // 先读长度，再补
                    default:
                        completion(.failure(DialerError.transport("未知地址类型 \(head[3])")))
                        return
                    }
                    if head[3] == 0x03 {
                        ProxyTransport.readExactly(conn, 1) { r2 in
                            guard case .success(let l) = r2 else {
                                if case .failure(let e) = r2 { completion(.failure(e)) }
                                return
                            }
                            ProxyTransport.readExactly(conn, Int(l[0]) + 2) { _ in
                                completion(.success(NWConnectionStream(conn)))
                            }
                        }
                    } else {
                        ProxyTransport.readExactly(conn, tailLen) { _ in
                            completion(.success(NWConnectionStream(conn)))
                        }
                    }
                }
            }
        }
    }
}
