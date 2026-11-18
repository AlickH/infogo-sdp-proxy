import Foundation
import Network
import Darwin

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
    /// 节点级 mihomo 网络选项（interface-name / ip-version）；空 = 现行为。
    private let net: NetOptions
    /// 网络选项解析失败的明确原因；有值时建连必须直接失败。
    private let netError: String?

    static func supports(config: [String: String],
                         maps: [String: [String: String]]) -> Bool {
        NetOptions.parse(config: config).error == nil
    }

    init(name: String, config: [String: String],
         maps: [String: [String: String]] = [:]) {
        self.name = name
        self.config = config
        self.server = config["server"] ?? ""
        self.port = UInt16(config["port"] ?? "") ?? 0
        self.username = config["username"] ?? ""
        self.password = config["password"] ?? ""
        let parsed = NetOptions.parse(config: config)
        self.net = parsed.options
        self.netError = parsed.error
    }

    func connect(host: String, port targetPort: UInt16,
                 queue: DispatchQueue,
                 completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        guard !server.isEmpty, port > 0 else {
            completion(.failure(DialerError.badConfig("socks5 需要 server 与 port")))
            return
        }
        if let netError {
            completion(.failure(DialerError.badConfig("socks5 网络选项无效：\(netError)")))
            return
        }
        // 界面把 SOCKS5 over TLS 单独做成 socks5-tls 类型；mihomo 配置里也可能
        // 写成 socks5 + tls: true。两种都认。
        let useTLS = config.bool("tls") || config["type"] == "socks5-tls"
        let tls = useTLS ? ProxyTLS.from(config: config, server: server) : nil
        ProxyTransport.connect(server: server, port: port, tls: tls, net: net,
                               queue: queue) { result in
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

    /// socks5-tls 变体需要在已有流上再做一层 TLS；connectOver 只做明文
    /// SOCKS5 握手，因此该变体明确不支持链式，注册阶段拒绝。
    var supportsChaining: Bool {
        !(config.bool("tls") || config["type"] == "socks5-tls")
    }

    /// SOCKS5 UDP ASSOCIATE：控制连接完成方法协商/认证后，向服务端申请
    /// 一个 UDP relay，并返回按 SOCKS5 UDP 头封包的 transport。
    ///
    /// 这里和 Trojan/SS 一样不单独检查 `udp` 开关：现有原生 dialer 的约定是
    /// 「协议支持就提供 transport」，是否使用由上层 UDP 分流决定。
    func udpTransport(host: String, port: UInt16,
                      queue: DispatchQueue) -> UDPFlowTransport? {
        guard !server.isEmpty, self.port > 0 else { return nil }
        let sem = DispatchSemaphore(value: 0)
        let box = UDPResultBox()
        openUDPAssociate(queue: queue) { box.result = $0; sem.signal() }
        guard sem.wait(timeout: .now() + 5) == .success else {
            Diag.log("socks5", "UDP ASSOCIATE 超时 \(server):\(self.port)")
            return nil
        }
        switch box.result {
        case .success(let transport):
            return transport
        case .failure(let error):
            Diag.log("socks5", "UDP ASSOCIATE 失败 \(server):\(self.port) \(error.localizedDescription)")
            return nil
        case .none:
            return nil
        }
    }

    private func openUDPAssociate(queue: DispatchQueue,
                                  completion: @escaping @Sendable (Result<SOCKS5UDPTransport, Error>) -> Void) {
        if let netError {
            completion(.failure(DialerError.badConfig("socks5 网络选项无效：\(netError)")))
            return
        }
        let useTLS = config.bool("tls") || config["type"] == "socks5-tls"
        if useTLS {
            // RFC 1928 没有定义 TLS 下的 UDP relay 语义。这里明确采用
            // 「TLS 控制连接 + 普通 UDP relay」：只有 TCP 控制通道走 TLS，
            // UDP relay 按服务端 BND 地址直连。服务端不支持这种组合时
            // UDP ASSOCIATE 会失败，不会退回明文控制连接。
            Diag.log("socks5", "socks5-tls UDP：TLS 控制连接 + plain UDP relay")
        }
        let tls = useTLS ? ProxyTLS.from(config: config, server: server) : nil
        // 控制连接本身是 TCP，同样应用节点的网络选项；UDP relay 是独立 UDP
        // socket，网络选项在 UDP 路径上不生效（见 CHECKLIST 报告）。
        ProxyTransport.connect(server: server, port: port, tls: tls, net: net,
                               queue: queue) { result in
            switch result {
            case .failure(let error):
                completion(.failure(error))
            case .success(let conn):
                self.udpNegotiate(conn: conn, queue: queue, completion: completion)
            }
        }
    }

    private func udpNegotiate(conn: NWConnection, queue: DispatchQueue,
                              completion: @escaping @Sendable (Result<SOCKS5UDPTransport, Error>) -> Void) {
        let useAuth = !username.isEmpty
        var greeting: [UInt8] = [0x05, useAuth ? 2 : 1, 0x00]
        if useAuth { greeting.append(0x02) }
        ProxyTransport.send(conn, Data(greeting)) { error in
            if let error { conn.cancel(); completion(.failure(error)); return }
            ProxyTransport.readExactly(conn, 2) { result in
                switch result {
                case .failure(let error):
                    conn.cancel(); completion(.failure(error))
                case .success(let head):
                    guard head[0] == 0x05 else {
                        conn.cancel()
                        completion(.failure(DialerError.transport("不是 SOCKS5 服务端")))
                        return
                    }
                    if head[1] == 0x00 {
                        self.udpRequest(conn: conn, queue: queue, completion: completion)
                    } else if head[1] == 0x02, useAuth {
                        self.udpAuth(conn: conn, queue: queue, completion: completion)
                    } else {
                        conn.cancel()
                        completion(.failure(DialerError.rejected("服务端不接受认证方式")))
                    }
                }
            }
        }
    }

    private func udpAuth(conn: NWConnection, queue: DispatchQueue,
                         completion: @escaping @Sendable (Result<SOCKS5UDPTransport, Error>) -> Void) {
        let u = Array(username.utf8), p = Array(password.utf8)
        guard u.count <= 255, p.count <= 255 else {
            conn.cancel()
            completion(.failure(DialerError.badConfig("用户名或密码过长")))
            return
        }
        var req: [UInt8] = [0x01, UInt8(u.count)]
        req += u
        req.append(UInt8(p.count))
        req += p
        ProxyTransport.send(conn, Data(req)) { error in
            if let error { conn.cancel(); completion(.failure(error)); return }
            ProxyTransport.readExactly(conn, 2) { result in
                switch result {
                case .failure(let error):
                    conn.cancel(); completion(.failure(error))
                case .success(let reply):
                    guard reply[1] == 0x00 else {
                        conn.cancel()
                        completion(.failure(DialerError.rejected("认证失败")))
                        return
                    }
                    self.udpRequest(conn: conn, queue: queue, completion: completion)
                }
            }
        }
    }

    private func udpRequest(conn: NWConnection, queue: DispatchQueue,
                            completion: @escaping @Sendable (Result<SOCKS5UDPTransport, Error>) -> Void) {
        // 客户端 UDP 地址未知时发 0.0.0.0:0（RFC 1928 允许）。
        guard let clientAddr = SOCKS5Address.encode(host: "0.0.0.0", port: 0) else {
            conn.cancel()
            completion(.failure(DialerError.badConfig("UDP ASSOCIATE 地址编码失败")))
            return
        }
        ProxyTransport.send(conn, Data([0x05, 0x03, 0x00] + clientAddr)) { error in
            if let error { conn.cancel(); completion(.failure(error)); return }
            ProxyTransport.readExactly(conn, 4) { result in
                switch result {
                case .failure(let error):
                    conn.cancel(); completion(.failure(error))
                case .success(let head):
                    guard head[0] == 0x05, head[1] == 0x00 else {
                        conn.cancel()
                        completion(.failure(DialerError.rejected("UDP ASSOCIATE 返回 \(head[1])")))
                        return
                    }
                    self.readUDPRelay(conn: conn, head: head, queue: queue,
                                      completion: completion)
                }
            }
        }
    }

    private func readUDPRelay(conn: NWConnection, head: [UInt8], queue: DispatchQueue,
                              completion: @escaping @Sendable (Result<SOCKS5UDPTransport, Error>) -> Void) {
        let finish: @Sendable ([UInt8]) -> Void = { tail in
            let reply = Data([head[0], head[1], head[2], head[3]] + tail)
            guard let decoded = SOCKS5Address.decode(Data(reply.dropFirst(3))) else {
                conn.cancel()
                completion(.failure(DialerError.transport("UDP ASSOCIATE 地址解析失败")))
                return
            }
            var relayHost = decoded.host
            var relayPort = decoded.port
            // 常见服务端返回 0.0.0.0:0；按 RFC 用控制连接的对端地址。
            if relayHost == "0.0.0.0" || relayHost == "::" || relayHost.isEmpty {
                relayHost = self.server
            }
            if relayPort == 0 { relayPort = self.port }
            self.openUDPRelay(control: conn, host: relayHost, port: relayPort,
                              completion: completion)
        }
        let readTail: @Sendable (Int) -> Void = { count in
            ProxyTransport.readExactly(conn, count) { r in
                switch r {
                case .failure(let error):
                    conn.cancel(); completion(.failure(error))
                case .success(let tail):
                    finish(tail)
                }
            }
        }
        switch head[3] {
        case 0x01:
            readTail(6)
        case 0x04:
            readTail(18)
        case 0x03:
            ProxyTransport.readExactly(conn, 1) { r in
                switch r {
                case .failure(let error):
                    conn.cancel(); completion(.failure(error))
                case .success(let len):
                    readTail(Int(len[0]) + 2)
                }
            }
        default:
            conn.cancel()
            completion(.failure(DialerError.transport("未知地址类型 \(head[3])")))
        }
    }

    private func openUDPRelay(control: NWConnection, host: String, port: UInt16,
                              completion: @escaping @Sendable (Result<SOCKS5UDPTransport, Error>) -> Void) {
        var hints = addrinfo()
        hints.ai_family = AF_UNSPEC
        hints.ai_socktype = SOCK_DGRAM
        var result: UnsafeMutablePointer<addrinfo>?
        let rc = getaddrinfo(host, String(port), &hints, &result)
        guard rc == 0, let first = result else {
            control.cancel()
            completion(.failure(DialerError.transport("UDP relay 地址解析失败: \(host):\(port)")))
            return
        }
        defer { freeaddrinfo(first) }
        var cursor: UnsafeMutablePointer<addrinfo>? = first
        var lastError: Int32 = 0
        while let info = cursor {
            let fd = socket(info.pointee.ai_family, info.pointee.ai_socktype, info.pointee.ai_protocol)
            if fd >= 0 {
                if Darwin.connect(fd, info.pointee.ai_addr, info.pointee.ai_addrlen) == 0 {
                    var tv = timeval(tv_sec: 1, tv_usec: 0)
                    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv,
                               socklen_t(MemoryLayout<timeval>.size))
                    let transport = SOCKS5UDPTransport(control: control, fd: fd)
                    completion(.success(transport))
                    return
                }
                lastError = errno
                close(fd)
            } else {
                lastError = errno
            }
            cursor = info.pointee.ai_next
        }
        control.cancel()
        completion(.failure(DialerError.transport("UDP relay 连接失败 errno=\(lastError)")))
    }

    /// 在底层代理流上完成 SOCKS5 握手（Surge underlying-proxy）。
    func connectOver(base: ProxyStream, host: String, port targetPort: UInt16,
                     queue: DispatchQueue,
                     completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        if let netError {
            base.cancel()
            completion(.failure(DialerError.badConfig("socks5 网络选项无效：\(netError)")))
            return
        }
        if net.hasOptions {
            base.cancel()
            completion(.failure(DialerError.badConfig(
                "socks5 链式拨号无法应用网络选项（interface-name/ip-version）："
                + "底层连接由链式前置拨号器建立，明确拒绝而不是静默忽略")))
            return
        }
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


/// SOCKS5 UDP 报文解析。抽出来是为了让 FRAG/RSV 行为可单测，
/// 也避免 `receive` 里把“分片丢弃”和“坏报文”混在一起。
enum SOCKS5UDPFraming {
    enum Parsed {
        case payload(Data, address: String)
        case fragmented(UInt8)
        case invalid
    }

    static func parse(_ packet: Data) -> Parsed {
        guard packet.count >= 4, packet[0] == 0, packet[1] == 0 else {
            return .invalid
        }
        if packet[2] != 0 { return .fragmented(packet[2]) }
        guard let decoded = SOCKS5Address.decode(Data(packet.dropFirst(3))) else {
            return .invalid
        }
        let host = decoded.host.contains(":") && !decoded.host.hasPrefix("[")
            ? "[\(decoded.host)]" : decoded.host
        return .payload(decoded.payload, address: "\(host):\(decoded.port)")
    }
}

private final class UDPResultBox: @unchecked Sendable {
    var result: Result<SOCKS5UDPTransport, Error>?
}

/// 一条 SOCKS5 UDP ASSOCIATE 关联：控制 TCP 连接 + 已 connect 的 UDP socket。
///
/// SOCKS5 的 UDP 头只在边界出现：`send` 加 `RSV|FRAG|ATYP|ADDR|PORT`，
/// `receive` 剥掉同样的头。真正 payload 是上层 `UDPFlow` 维护的 5-tuple 数据。
private final class SOCKS5UDPTransport: UDPFlowTransport, @unchecked Sendable {
    private let control: NWConnection
    private let lock = NSLock()
    private var fd: Int32
    private var closed = false

    init(control: NWConnection, fd: Int32) {
        self.control = control
        self.fd = fd
        control.stateUpdateHandler = { [weak self] state in
            switch state {
            case .failed, .cancelled:
                self?.close()
            default:
                break
            }
        }
    }

    func send(_ payload: Data, host: String, port: UInt16) -> Error? {
        lock.lock()
        let fd = self.fd
        let closed = self.closed
        lock.unlock()
        guard !closed, fd >= 0 else {
            return DialerError.transport("SOCKS5 UDP 关联已关闭")
        }
        guard let address = SOCKS5Address.encode(host: host, port: port) else {
            return DialerError.badConfig("SOCKS5 UDP 目标地址过长")
        }
        var frame = Data([0x00, 0x00, 0x00])
        frame.append(contentsOf: address)
        frame.append(payload)
        guard frame.count <= 65507 else {
            return DialerError.badConfig("SOCKS5 UDP 报文超过 65507 字节")
        }
        let sent = frame.withUnsafeBytes { raw -> Int in
            guard let base = raw.baseAddress else { return -1 }
            return Darwin.send(fd, base, raw.count, 0)
        }
        guard sent == frame.count else {
            return DialerError.transport("SOCKS5 UDP 发送失败 errno=\(errno)")
        }
        return nil
    }

    func receive() -> (payload: Data, address: String)? {
        var buffer = [UInt8](repeating: 0, count: 65535)
        while true {
            lock.lock()
            let fd = self.fd
            let closed = self.closed
            lock.unlock()
            if closed || fd < 0 { return nil }
            let n = Darwin.recv(fd, &buffer, buffer.count, 0)
            if n < 0 {
                if errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR {
                    continue
                }
                return nil
            }
            guard n >= 4 else { continue }
            switch SOCKS5UDPFraming.parse(Data(buffer[0..<n])) {
            case .payload(let payload, let address):
                return (payload, address)
            case .fragmented(let frag):
                Diag.log("socks5", "SOCKS5 UDP 收到 FRAG=\(frag)，丢弃")
                continue
            case .invalid:
                Diag.log("socks5", "SOCKS5 UDP 响应头无效")
                continue
            }
        }
    }

    func close() {
        lock.lock()
        if closed { lock.unlock(); return }
        closed = true
        let old = fd
        fd = -1
        lock.unlock()
        if old >= 0 { Darwin.close(old) }
        control.cancel()
    }

    deinit { close() }
}
