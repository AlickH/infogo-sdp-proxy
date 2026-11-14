import Foundation
import Network

/// SOCKS5 客户端（RFC 1928 + RFC 1929 用户名密码认证）。
///
/// 第一个原生实现，用来打通「Swift 拨号 + 事件驱动转发」这条链路；
/// 之后 trojan / ss 等都按同样的形状加。
final class SOCKS5Dialer: ProxyDialer, @unchecked Sendable {
    static var types: [String] { ["socks5", "socks"] }

    private let name: String
    private let server: String
    private let port: UInt16
    private let username: String
    private let password: String

    init(name: String, config: [String: String],
         maps: [String: [String: String]] = [:]) {
        self.name = name
        self.server = config["server"] ?? ""
        self.port = UInt16(config["port"] ?? "") ?? 0
        self.username = config["username"] ?? ""
        self.password = config["password"] ?? ""
    }

    func connect(host: String, port targetPort: UInt16,
                 queue: DispatchQueue,
                 completion: @escaping @Sendable (Result<NWConnection, Error>) -> Void) {
        guard !server.isEmpty, port > 0 else {
            completion(.failure(DialerError.badConfig("socks5 需要 server 与 port")))
            return
        }
        let params = NWParameters.tcp
        params.prohibitedInterfaceTypes = [.cellular]
        let conn = NWConnection(
            host: NWEndpoint.Host(server),
            port: NWEndpoint.Port(rawValue: port)!,
            using: params)

        // 只回调一次：失败与成功可能先后到达（例如先 ready 后 failed）
        let once = OnceFlag()
        let finish: @Sendable (Result<NWConnection, Error>) -> Void = { r in
            guard once.fire() else { return }
            completion(r)
        }

        conn.stateUpdateHandler = { [self] state in
            switch state {
            case .ready:
                handshake(conn: conn, queue: queue,
                          host: host, port: targetPort, finish: finish)
            case .failed(let e):
                finish(.failure(DialerError.transport("TCP \(e)")))
            case .cancelled:
                finish(.failure(DialerError.transport("连接被取消")))
            default:
                break
            }
        }
        conn.start(queue: queue)
    }

    // MARK: - 握手

    private func handshake(conn: NWConnection, queue: DispatchQueue,
                           host: String, port: UInt16,
                           finish: @escaping @Sendable (Result<NWConnection, Error>) -> Void) {
        let useAuth = !username.isEmpty

        // 1. 方法协商
        var greeting: [UInt8] = [0x05, useAuth ? 2 : 1]
        greeting.append(0x00)                       // 无需认证
        if useAuth { greeting.append(0x02) }        // 用户名密码

        send(conn, Data(greeting)) { err in
            if let err { finish(.failure(err)); return }
            self.read(conn, exactly: 2) { r in
                switch r {
                case .failure(let e):
                    finish(.failure(e))
                case .success(let head):
                    guard head[0] == 0x05 else {
                        finish(.failure(DialerError.transport("不是 SOCKS5 服务端")))
                        return
                    }
                    let method = head[1]
                    if method == 0x02 {
                        self.auth(conn: conn, queue: queue, host: host,
                                  port: port, finish: finish)
                    } else if method == 0x00 {
                        self.request(conn: conn, queue: queue, host: host,
                                     port: port, finish: finish)
                    } else {
                        finish(.failure(DialerError.rejected("服务端不接受认证方式")))
                    }
                }
            }
        }
    }

    private func auth(conn: NWConnection, queue: DispatchQueue,
                      host: String, port: UInt16,
                      finish: @escaping @Sendable (Result<NWConnection, Error>) -> Void) {
        let u = Array(username.utf8), p = Array(password.utf8)
        guard u.count <= 255, p.count <= 255 else {
            finish(.failure(DialerError.badConfig("用户名或密码过长")))
            return
        }
        var req: [UInt8] = [0x01, UInt8(u.count)]
        req += u
        req.append(UInt8(p.count))
        req += p

        send(conn, Data(req)) { err in
            if let err { finish(.failure(err)); return }
            self.read(conn, exactly: 2) { r in
                switch r {
                case .failure(let e): finish(.failure(e))
                case .success(let a):
                    guard a[1] == 0x00 else {
                        finish(.failure(DialerError.rejected("认证失败")))
                        return
                    }
                    self.request(conn: conn, queue: queue, host: host,
                                 port: port, finish: finish)
                }
            }
        }
    }

    private func request(conn: NWConnection, queue: DispatchQueue,
                         host: String, port: UInt16,
                         finish: @escaping @Sendable (Result<NWConnection, Error>) -> Void) {
        // 目标地址优先用域名：让代理解析，才能按域名选就近节点。
        var addr: [UInt8]
        if let v4 = IPv4Address(host) {
            addr = [0x01] + [UInt8](v4.rawValue)
        } else if let v6 = IPv6Address(host) {
            addr = [0x04] + [UInt8](v6.rawValue)
        } else {
            let d = Array(host.utf8)
            guard d.count <= 255 else {
                finish(.failure(DialerError.badConfig("域名过长")))
                return
            }
            addr = [0x03, UInt8(d.count)] + d
        }
        addr += [UInt8(port >> 8), UInt8(port & 0xff)]

        send(conn, Data([0x05, 0x01, 0x00] + addr)) { err in
            if let err { finish(.failure(err)); return }
            // 回复：VER REP RSV ATYP + 地址 + 端口，长度随 ATYP 变
            self.read(conn, exactly: 4) { r in
                switch r {
                case .failure(let e):
                    finish(.failure(e))
                case .success(let head):
                    guard head[1] == 0x00 else {
                        finish(.failure(DialerError.rejected("CONNECT 返回 \(head[1])")))
                        return
                    }
                    let tailLen: Int
                    switch head[3] {
                    case 0x01: tailLen = 4 + 2
                    case 0x04: tailLen = 16 + 2
                    case 0x03: tailLen = 1 + 2   // 先读长度，再补
                    default:
                        finish(.failure(DialerError.transport("未知地址类型 \(head[3])")))
                        return
                    }
                    if head[3] == 0x03 {
                        self.read(conn, exactly: 1) { r2 in
                            guard case .success(let l) = r2 else {
                                if case .failure(let e) = r2 { finish(.failure(e)) }
                                return
                            }
                            self.read(conn, exactly: Int(l[0]) + 2) { _ in
                                finish(.success(conn))
                            }
                        }
                    } else {
                        self.read(conn, exactly: tailLen) { _ in
                            finish(.success(conn))
                        }
                    }
                }
            }
        }
    }

    // MARK: - 收发辅助

    private func send(_ conn: NWConnection, _ data: Data,
                      completion: @escaping (Error?) -> Void) {
        conn.send(content: data, completion: .contentProcessed { err in
            completion(err.map { DialerError.transport("\($0)") })
        })
    }

    /// 精确读取 n 字节（握手阶段用；转发阶段走 NativeRelay）。
    private func read(_ conn: NWConnection, exactly n: Int,
                      completion: @escaping (Result<[UInt8], Error>) -> Void) {
        conn.receive(minimumIncompleteLength: n, maximumLength: n) { data, _, isDone, err in
            if let err {
                completion(.failure(DialerError.transport("\(err)")))
                return
            }
            guard let data, data.count == n else {
                completion(.failure(isDone ? DialerError.transport("连接已关闭")
                                           : DialerError.transport("读到的字节数不足")))
                return
            }
            completion(.success([UInt8](data)))
        }
    }
}

/// 只让第一次调用生效（跨线程）
final class OnceFlag: @unchecked Sendable {
    private let lock = NSLock()
    private var fired = false
    func fire() -> Bool {
        lock.lock(); defer { lock.unlock() }
        if fired { return false }
        fired = true
        return true
    }
}
