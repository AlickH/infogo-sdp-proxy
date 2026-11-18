import Foundation
import Network
import Security

/// 代理服务器的 TLS 参数。
///
/// 除了 Network.framework 能表达的 sni/skip-verify/alpn，还有 mihomo 的通用
/// TLS 修饰器：mTLS（certificate/private-key）、ECH（ech-opts）、证书 pinning
/// （fingerprint）与显式名字校验（name-cert-verify）。这些选项在
/// `BoringTLSStream` 上生效；一个都没配时仍走原来的系统 TLS，行为不变。
struct ProxyTLS {
    /// SNI。留空时用服务器地址（域名），IP 地址时置空。
    var serverName: String
    var skipVerify: Bool
    var alpn: [String]

    /// 客户端证书/私钥（已解析成 PEM 文本；原值可能是 PEM 文本或文件路径）。
    var clientCertificatePEM: String = ""
    var clientPrivateKeyPEM: String = ""

    /// ECH：已解码的 ECHConfigList（含 2 字节长度前缀）。
    var echConfigList: Data?
    /// 证书 pinning。与 mihomo `component/ca` 一致：**整张证书 DER** 的
    /// SHA-256（十六进制，可带冒号），命中链上任意一张即通过；不是 SPKI 哈希。
    var fingerprint: String = ""
    /// 显式证书名字校验；为空时用 serverName。
    var nameCertVerify: String = ""

    /// 解析阶段发现的配置问题。dialer 在 connect 时必须把它当错误抛出，
    /// 不能忽略后按普通 TLS 连接。
    var configError: String?

    /// 是否必须走 BoringSSL 路径。默认（只有 sni/skip/alpn）仍用系统 TLS。
    var needsBoringTLS: Bool {
        !clientCertificatePEM.isEmpty || echConfigList != nil
            || !fingerprint.isEmpty || !nameCertVerify.isEmpty
    }

    /// 从节点配置里取 TLS 参数。
    /// - sni：显式覆盖；否则用 server（仅当 server 是域名）。
    static func from(config: [String: String], server: String,
                     maps: [String: [String: String]] = [:]) -> ProxyTLS {
        var name = config["sni"] ?? config["servername"] ?? ""
        if name.isEmpty { name = server }
        // 对 IP 不设 SNI：既能匹配自签证书，也避免把 IP 写进 ClientHello
        if IPv4Address(name) != nil || IPv6Address(name) != nil { name = "" }
        let skip = config.bool("skip-cert-verify")
        let alpn = (config["alpn"] ?? "")
            .split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
        var tls = ProxyTLS(serverName: name, skipVerify: skip, alpn: alpn)
        tls.applyModifiers(config: config, maps: maps)
        return tls
    }

    /// 解析通用 TLS 修饰器。任何「看起来配了但实现不了」的形态都写进
    /// `configError`，由 dialer 明确失败——静默退回系统 TLS 会让 ECH 的
    /// 外层 SNI、mTLS 的客户端证书全部失效。
    private mutating func applyModifiers(config: [String: String],
                                         maps: [String: [String: String]]) {
        let certificate = (config["certificate"] ?? "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let privateKey = (config["private-key"] ?? "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        if certificate.isEmpty != privateKey.isEmpty {
            configError = "certificate 与 private-key 必须成对配置"
            return
        }
        if !certificate.isEmpty {
            let cert = Self.loadPEM(certificate, label: "certificate")
            if let error = cert.error { configError = error; return }
            let key = Self.loadPEM(privateKey, label: "private-key")
            if let error = key.error { configError = error; return }
            clientCertificatePEM = cert.pem ?? ""
            clientPrivateKeyPEM = key.pem ?? ""
        }

        let rawFingerprint = (config["fingerprint"] ?? "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        if !rawFingerprint.isEmpty {
            let normalized = rawFingerprint
                .replacingOccurrences(of: ":", with: "")
                .lowercased()
            // mihomo 对这个字段的语义是「证书 DER 的 SHA-256」。浏览器指纹
            // 名字（chrome/firefox/...）是 client-fingerprint，混用要明确报错。
            let browserNames: Set<String> = ["chrome", "firefox", "safari", "ios",
                                             "android", "edge", "360", "qq",
                                             "random", "randomized"]
            if browserNames.contains(normalized) {
                configError = "fingerprint=「\(rawFingerprint)」是浏览器指纹；"
                    + "pinning 需要证书 DER 的 SHA-256 十六进制（浏览器指纹见 client-fingerprint）"
                return
            }
            guard normalized.count == 64,
                  normalized.allSatisfy({ $0.isHexDigit }) else {
                configError = "fingerprint 必须是 32 字节（sha256）十六进制"
                return
            }
            fingerprint = normalized
        }

        let nameVerify = (config["name-cert-verify"] ?? "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        if !nameVerify.isEmpty { nameCertVerify = nameVerify }

        guard let ech = maps["ech-opts"], !ech.isEmpty else { return }
        let allowed: Set<String> = ["enable", "config", "query-server-name"]
        if let unknown = ech.keys.first(where: { !allowed.contains($0) }) {
            configError = "ech-opts 不支持字段「\(unknown)」"
            return
        }
        let enabled = ["true", "1", "yes"].contains((ech["enable"] ?? "").lowercased())
        if !enabled {
            // mihomo：enable=false 时即使带了 config 也不开 ECH。
            return
        }
        let query = (ech["query-server-name"] ?? "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        if !query.isEmpty {
            configError = "ech-opts.query-server-name 未实现（不做 DNS HTTPS 记录查询，请直接给 config）"
            return
        }
        let encoded = (ech["config"] ?? "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        if encoded.isEmpty {
            configError = "ech-opts.enable=true 需要 ech-opts.config（base64 ECHConfigList；未实现 HTTPS 记录自动查询）"
            return
        }
        guard let list = Data(base64Encoded: encoded), !list.isEmpty else {
            configError = "ech-opts.config 不是合法 base64"
            return
        }
        echConfigList = list
    }

    /// certificate/private-key 的值可能是 PEM 文本，也可能是文件路径
    /// （mihomo 两种都支持）。NE 沙箱里读不到文件时必须明确报错。
    private static func loadPEM(_ value: String, label: String)
        -> (pem: String?, error: String?) {
        if value.contains("-----BEGIN") { return (value, nil) }
        let path = value
        guard let data = FileManager.default.contents(atPath: path),
              let text = String(data: data, encoding: .utf8) else {
            return (nil, "\(label) 既不是 PEM 文本，也不是可读文件：\(path)"
                + "（NE 扩展沙箱里只能用扩展可访问的路径）")
        }
        guard text.contains("-----BEGIN") else {
            return (nil, "\(label) 文件 \(path) 里没有 PEM 内容")
        }
        return (text, nil)
    }

#if BORING_TLS
    /// 转成 BoringSSL 路径的参数。
    func boringOptions() -> BoringTLSOptions {
        let options = BoringTLSOptions()
        options.serverName = serverName
        options.skipVerify = skipVerify
        options.alpn = alpn
        options.clientCertificatePEM = clientCertificatePEM.isEmpty
            ? nil : clientCertificatePEM
        options.clientPrivateKeyPEM = clientPrivateKeyPEM.isEmpty
            ? nil : clientPrivateKeyPEM
        options.echConfigList = echConfigList
        options.fingerprintHex = fingerprint.isEmpty ? nil : fingerprint
        options.nameCertVerify = nameCertVerify.isEmpty ? nil : nameCertVerify
        return options
    }
#endif
}

/// 建链与握手阶段的共享工具。
/// Network.framework 在对端正常关闭时，有时把「没有更多数据」报成
/// `NWError.posix(ENOMSG)` 而不是 `isComplete = true`。只有 TLS 连接会稳定
/// 给出 close_notify；明文 TCP（ss/socks5/http）上这个误报很常见。
func isPeerClosed(_ error: Error?) -> Bool {
    // ENODATA（96，"No message available on STREAM"）是 Network.framework 对
    // 明文 TCP 被对端正常关闭时的常见报法；TLS 连接一般给 isComplete。
    func closed(_ code: POSIXErrorCode) -> Bool { code == .ENODATA || code == .ENOMSG }
    if let nw = error as? NWError, case .posix(let code) = nw { return closed(code) }
    // Network.framework 有时直接把 POSIXError 传出来
    if let p = error as? POSIXError { return closed(p.code) }
    return false
}

enum ProxyTransport {
    /// 建一条到代理服务器的连接，TCP 就绪（TLS 则握手完成）后回调。
    static func connect(server: String, port: UInt16, tls: ProxyTLS?, queue: DispatchQueue,
                        completion: @escaping @Sendable (Result<NWConnection, Error>) -> Void) {
        let tcp = NWProtocolTCP.Options()
        // 代理协议都是小包交互，Nagle 会和延迟 ACK 一起制造 40ms 停顿
        tcp.noDelay = true
        let params: NWParameters
        if let tls {
            let options = NWProtocolTLS.Options()
            let sec = options.securityProtocolOptions
            if !tls.serverName.isEmpty {
                sec_protocol_options_set_tls_server_name(sec, tls.serverName)
            }
            if tls.skipVerify {
                sec_protocol_options_set_verify_block(sec, { _, _, complete in
                    complete(true)
                }, queue)
            }
            for proto in tls.alpn {
                sec_protocol_options_add_tls_application_protocol(sec, proto)
            }
            params = NWParameters(tls: options, tcp: tcp)
        } else {
            params = NWParameters(tls: nil, tcp: tcp)
        }

        // 代理服务器域名优先解析成 IPv4 再连。系统 DNS 现在会给出真实
        // A/AAAA，但 Network.framework 可能先尝试 IPv6；IPv6 路径不通时
        // 会拖到 Happy Eyeballs 超时，表现为首包慢数秒。Surge 日志也显示
        // 它会复用上次成功的 IPv4 地址。
        let endpointHost = Self.resolvedIPv4(server) ?? server
        let conn = NWConnection(host: NWEndpoint.Host(endpointHost),
                                port: NWEndpoint.Port(rawValue: port)!,
                                using: params)
        // 失败与成功可能先后到达（例如先 ready 后 failed）
        let once = OnceFlag()
        conn.stateUpdateHandler = { state in
            switch state {
            case .ready:
                if once.fire() { completion(.success(conn)) }
            case .failed(let e):
                if once.fire() { completion(.failure(DialerError.transport("TCP \(e)"))) }
            case .cancelled:
                if once.fire() { completion(.failure(DialerError.transport("连接被取消"))) }
            case .waiting(let e):
                // TLS 握手/证书校验失败在 Network.framework 里表现为 .waiting，
                // 不是 .failed；继续等只会挂到超时，错误也丢了。证书问题等不到
                // 网络恢复，明确失败（详见 Self.isFatalWaiting）。
                if Self.isFatalWaiting(e) {
                    if once.fire() {
                        completion(.failure(DialerError.transport("TLS \(e)")))
                    }
                    conn.cancel()
                }
            default:
                break
            }
        }
        conn.start(queue: queue)
    }

    /// 建一条到代理服务器的字节流。普通节点与 `connect` 完全等价（返回
    /// NWConnectionStream 包装的系统 TLS/TCP）；只有出现 mTLS / ECH /
    /// fingerprint / name-cert-verify 时才改走 BoringSSL（BoringTLSStream）。
    ///
    /// 为什么单独一个入口：这三个协议（trojan/anytls/https）现在都按
    /// ProxyStream 工作，但在需要自定义 ClientHello 的节点上系统 TLS 根本
    /// 表达不了；分层放在这里，协议的握手代码不用关心 TLS 是谁跑的。
    static func connectStream(server: String, port: UInt16, tls: ProxyTLS?,
                              queue: DispatchQueue,
                              completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        guard let tls else {
            connect(server: server, port: port, tls: nil, queue: queue) { result in
                switch result {
                case .failure(let error): completion(.failure(error))
                case .success(let conn): completion(.success(NWConnectionStream(conn)))
                }
            }
            return
        }
        if let configError = tls.configError {
            completion(.failure(DialerError.badConfig(configError)))
            return
        }
        guard tls.needsBoringTLS else {
            connect(server: server, port: port, tls: tls, queue: queue) { result in
                switch result {
                case .failure(let error): completion(.failure(error))
                case .success(let conn): completion(.success(NWConnectionStream(conn)))
                }
            }
            return
        }
#if BORING_TLS
        // 自定义 TLS 需要裸 TCP：先建明文连接，再在其上跑 BoringSSL。
        connect(server: server, port: port, tls: nil, queue: queue) { result in
            switch result {
            case .failure(let error):
                completion(.failure(error))
            case .success(let conn):
                BoringTLSStream.connect(base: NWConnectionStream(conn),
                                        options: tls.boringOptions(),
                                        queue: queue) { tlsResult in
                    completion(tlsResult.map { $0 as ProxyStream })
                }
            }
        }
#else
        // 这个构建没编 BoringTLS（大多数自检脚本按最小源清单编译）。
        // 特殊 TLS 修饰器无法实现，必须明确失败——绝不静默退回系统 TLS。
        completion(.failure(DialerError.badConfig(
            "该构建未启用 BoringTLS，无法使用 mTLS/ECH/fingerprint/name-cert-verify")))
#endif
    }

    /// `.waiting` 里哪些错误是真的等不到恢复的。
    ///
    /// 证书链/主机名/协议版本这类 TLS 错误不会因为网络恢复而变好；而
    /// `.waiting` 的其它原因（例如暂时没有可用网络路径）Network.framework
    /// 会自己重试，不应该当成失败。
    static func isFatalWaiting(_ error: NWError) -> Bool {
        if case .tls = error { return true }
        return false
    }

    private static func resolvedIPv4(_ host: String) -> String? {
        if IPv4Address(host) != nil { return host }
        var hints = addrinfo()
        hints.ai_family = AF_INET
        hints.ai_socktype = SOCK_STREAM
        hints.ai_flags = AI_ADDRCONFIG
        var result: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, nil, &hints, &result) == 0, let info = result else {
            return nil
        }
        defer { freeaddrinfo(info) }
        var addr = sockaddr_in()
        memcpy(&addr, info.pointee.ai_addr, min(MemoryLayout<sockaddr_in>.size,
                                                Int(info.pointee.ai_addrlen)))
        var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
        guard inet_ntop(AF_INET, &addr.sin_addr, &buf, socklen_t(INET_ADDRSTRLEN)) != nil else {
            return nil
        }
        return String(cString: buf)
    }

    static func send(_ conn: NWConnection, _ data: Data,
                     completion: @escaping (Error?) -> Void) {
        conn.send(content: data, completion: .contentProcessed { err in
            completion(err.map { DialerError.transport("\($0)") })
        })
    }

    /// 握手阶段精确读取 n 字节。只读 n 字节，不会把后续数据吞掉。
    static func readExactly(_ conn: NWConnection, _ n: Int,
                            completion: @escaping @Sendable (Result<[UInt8], Error>) -> Void) {
        conn.receive(minimumIncompleteLength: n, maximumLength: n) { data, _, isDone, err in
            if let err {
                completion(.failure(DialerError.transport("\(err)")))
                return
            }
            guard let data, data.count == n else {
                completion(.failure(DialerError.transport(isDone ? "连接已关闭" : "读到的字节数不足")))
                return
            }
            completion(.success([UInt8](data)))
        }
    }

    /// 读到标记为止（HTTP 代理的响应头）。多读到的字节通过 leftover 返回，
    /// 不能丢——那可能已经是目标端发来的数据。
    static func readUntil(_ conn: NWConnection, marker: Data, limit: Int,
                          completion: @escaping @Sendable (Result<(Data, Data), Error>) -> Void) {
        var buffer = Data()
        func step() {
            if let range = buffer.range(of: marker) {
                let head = buffer[..<range.upperBound]
                let tail = buffer[range.upperBound...]
                completion(.success((Data(head), Data(tail))))
                return
            }
            if buffer.count > limit {
                completion(.failure(DialerError.transport("响应头过长")))
                return
            }
            conn.receive(minimumIncompleteLength: 1, maximumLength: 4096) { data, _, isDone, err in
                if let err {
                    completion(.failure(DialerError.transport("\(err)")))
                    return
                }
                if let data, !data.isEmpty {
                    buffer.append(data)
                    step()
                } else if isDone {
                    completion(.failure(DialerError.transport("连接在响应头之前关闭")))
                } else {
                    step()
                }
            }
        }
        step()
    }
}

/// 帧格式协议共用的精确读取。
enum StreamRead {
    /// 读满 n 字节。对端在帧边界（一字节都没读到）正常关闭时返回 `.success(nil)`；
    /// 读到一半被截断则报错。
    static func exactly(_ conn: NWConnection, _ n: Int, queue: DispatchQueue,
                        completion: @escaping @Sendable (Result<Data?, Error>) -> Void) {
        guard n > 0 else { completion(.success(Data())); return }
        var buffer = Data()
        func step() {
            let want = n - buffer.count
            conn.receive(minimumIncompleteLength: want, maximumLength: want) {
                data, _, isDone, err in
                if let err {
                    if buffer.isEmpty && isPeerClosed(err) {
                        completion(.success(nil))
                    } else {
                        completion(.failure(DialerError.transport("\(err)")))
                    }
                    return
                }
                if let data, !data.isEmpty {
                    buffer.append(data)
                    if buffer.count >= n {
                        completion(.success(buffer))
                    } else {
                        step()
                    }
                } else if isDone {
                    if buffer.isEmpty {
                        completion(.success(nil))
                    } else {
                        completion(.failure(DialerError.transport("帧被截断")))
                    }
                } else {
                    queue.async { step() }
                }
            }
        }
        step()
    }
}

extension StreamRead {
    /// 从任意 ProxyStream 精确读 n 字节（WebSocket 叠在 TCP/TLS 之上时用）。
    static func exactly(stream: ProxyStream, _ n: Int,
                        completion: @escaping @Sendable (Result<Data?, Error>) -> Void) {
        guard n > 0 else { completion(.success(Data())); return }
        let reader = ExactlyReader(stream: stream, need: n, completion: completion)
        reader.step()
    }

    /// 从任意 ProxyStream 读到 marker 为止，多读到的字节作为 leftover 返回
    /// （HTTP 升级响应后可能紧跟首批数据，不能丢）。
    static func until(stream: ProxyStream, marker: Data, limit: Int,
                      completion: @escaping @Sendable (Result<(Data, Data), Error>) -> Void) {
        let reader = UntilReader(stream: stream, marker: marker, limit: limit,
                                 completion: completion)
        reader.step()
    }
}

/// 读到标记为止的累加器（同 ExactlyReader：类里存可变状态，避免跨 @Sendable 闭包）。
private final class UntilReader: @unchecked Sendable {
    private let stream: ProxyStream
    private let marker: Data
    private let limit: Int
    private let completion: (Result<(Data, Data), Error>) -> Void
    private var buffer = Data()
    private var finished = false

    init(stream: ProxyStream, marker: Data, limit: Int,
         completion: @escaping (Result<(Data, Data), Error>) -> Void) {
        self.stream = stream
        self.marker = marker
        self.limit = limit
        self.completion = completion
    }

    func step() {
        guard !finished else { return }
        if let range = buffer.range(of: marker) {
            finished = true
            completion(.success((Data(buffer[..<range.upperBound]),
                                 Data(buffer[range.upperBound...]))))
            return
        }
        if buffer.count > limit {
            finished = true
            completion(.failure(DialerError.transport("响应头过大（\(buffer.count)B）")))
            return
        }
        stream.receive(maximumLength: 16 * 1024) { data, isDone, err in
            guard !self.finished else { return }
            if let err {
                self.finished = true
                self.completion(.failure(err))
                return
            }
            if let data, !data.isEmpty {
                self.buffer.append(data)
                self.step()
                return
            }
            self.finished = true
            self.completion(.failure(DialerError.transport(
                isDone ? "握手时连接被关闭" : "读取握手响应失败")))
        }
    }
}

/// 精确读取的累加器（放类里是为了避免跨 @Sendable 闭包捕获可变局部变量）。
private final class ExactlyReader: @unchecked Sendable {
    private let stream: ProxyStream
    private let need: Int
    private let completion: (Result<Data?, Error>) -> Void
    private var buffer = Data()
    private var finished = false

    init(stream: ProxyStream, need: Int,
         completion: @escaping (Result<Data?, Error>) -> Void) {
        self.stream = stream
        self.need = need
        self.completion = completion
    }

    func step() {
        guard !finished else { return }
        if buffer.count >= need {
            finished = true
            completion(.success(buffer))
            return
        }
        // 必须强持有：exactly() 返回后局部变量就没了，weak 捕获会让回调拿到 nil，
        // 表现为「数据到了但永远没人处理」。
        stream.receive(maximumLength: need - buffer.count) { data, isDone, err in
            guard !self.finished else { return }
            if let err {
                self.finished = true
                self.completion(.failure(DialerError.transport("\(err)")))
                return
            }
            if let data, !data.isEmpty {
                self.buffer.append(data)
                self.step()
                return
            }
            if isDone {
                self.finished = true
                if self.buffer.isEmpty {
                    self.completion(.success(nil))
                } else {
                    self.completion(.failure(DialerError.transport("帧被截断")))
                }
                return
            }
            self.step()
        }
    }
}

/// 把一条 NWConnection 包装成 ProxyStream。
///
/// 状态机失败与 receive 完成回调都在 `conn.start(queue:)` 的同一个串行队列上，
/// 但 `send` / `finishSend` / `cancel` 来自调用方队列，所以下面的标志用锁保护。
final class NWConnectionStream: ProxyStream, @unchecked Sendable {
    private let conn: NWConnection
    /// 握手时多读到的字节（HTTP 代理响应之后的早期数据）
    private var prefix: Data
    var onFailure: ((Error) -> Void)?

    private let lock = NSLock()
    /// 是否有 receive 在途。在途时不能直接用状态机失败把它顶掉：
    /// Network.framework 在「我方已发 FIN、对端正常关闭」时会给出
    /// `.failed(POSIXErrorCode 50 / ENETDOWN)`，而**同一个连接**的 pending
    /// receive 仍会正常交付数据 + isDone。状态回调通常先于 receive 完成回调
    /// 到达，直接 onFailure 会把一次正常半关闭判成「Network is down」
    /// （ss/vless 等设置 `transport.onFailure` 的上层因此随机失败）。
    private var pendingReceive = false
    /// 有在途 receive 时先记下状态机失败，等该 receive 的完成回调决定终态。
    private var deferredFailure: Error?
    /// 状态机失败只上报一次。
    private var failureReported = false
    /// 读侧已经干净结束（isDone / 对端正常关闭）。
    private var readClosed = false
    /// 写侧已半关闭（finishSend）。
    private var sendFinished = false

    init(_ conn: NWConnection, prefix: Data = Data()) {
        self.conn = conn
        self.prefix = prefix
        conn.stateUpdateHandler = { [weak self] state in
            switch state {
            case .failed(let e):
                self?.reportFailure(DialerError.transport("\(e)"), state: e)
            case .cancelled:
                self?.reportFailure(DialerError.transport("连接被取消"), state: nil)
            default:
                break
            }
        }
    }

    /// 状态机的失败通知。真正的错误照旧上报；只有在途 receive 未完成、
    /// 或读侧已干净结束时才推迟/忽略，避免和 receive 完成回调抢终态。
    private func reportFailure(_ error: Error, state: NWError?) {
        lock.lock()
        if failureReported || readClosed {
            lock.unlock()
            return
        }
        if pendingReceive {
            if deferredFailure == nil { deferredFailure = error }
            lock.unlock()
            return
        }
        // 写侧已半关闭后对端正常关闭会报 .failed(ENETDOWN)（macOS 27 /
        // Swift 6.4 实测），这是 FIN 之后的连接拆解信号，不是流错误。
        // 读侧真正的问题仍会由 receive 完成回调带 error 上报，所以不在这里
        // 把流判死；否则会在 finishSend 与下一次 receive 之间的窗口里误报。
        if sendFinished, let state, case .posix(let code) = state, code == .ENETDOWN {
            lock.unlock()
            return
        }
        failureReported = true
        lock.unlock()
        onFailure?(error)
    }

    /// 在途 receive 已结束、但仍不是干净 EOF 时，把之前推迟的状态机失败补报。
    private func flushDeferredFailure(_ error: Error) {
        lock.lock()
        if failureReported || readClosed {
            lock.unlock()
            return
        }
        failureReported = true
        lock.unlock()
        onFailure?(error)
    }

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        ProxyTransport.send(conn, data, completion: completion)
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        if !prefix.isEmpty {
            let n = min(prefix.count, maximumLength)
            let chunk = prefix.prefix(n)
            prefix.removeFirst(n)
            completion(Data(chunk), false, nil)
            return
        }
        lock.lock()
        pendingReceive = true
        lock.unlock()
        conn.receive(minimumIncompleteLength: 1, maximumLength: maximumLength) {
            [weak self] data, _, isDone, err in
            guard let self else { return }
            let peerClosed = isPeerClosed(err)
            let cleanEOF = peerClosed || (err == nil && isDone)
            self.lock.lock()
            self.pendingReceive = false
            if cleanEOF {
                // 干净 EOF：之前推迟的状态机失败（典型是半关闭后的 ENETDOWN）
                // 确认是连接拆解噪声，丢弃。
                self.readClosed = true
                self.deferredFailure = nil
            } else if err != nil {
                // 真正的传输错误：由本次 completion 上报，状态机失败也就不必
                // 再补报。
                self.deferredFailure = nil
            }
            // 只有「还有数据、非终态」时保留 deferredFailure：connection
            // failed 之后 Network.framework 仍会把已在途/后续 receive 正常
            // 交付完，直到给出 isDone 或 error。
            let deferred = self.deferredFailure
            self.lock.unlock()

            if peerClosed {
                completion(data, true, nil)
            } else {
                completion(data, isDone, err.map { DialerError.transport("\($0)") })
            }
            if let deferred, err != nil {
                self.flushDeferredFailure(deferred)
            }
        }
    }

    func finishSend() {
        lock.lock()
        sendFinished = true
        lock.unlock()
        // 必须用 .finalMessage：.defaultMessage + isComplete 只会把消息标记为
        // 完成，不会发 TCP FIN（实测对端永远读不到 EOF）。
        conn.send(content: nil, contentContext: .finalMessage, isComplete: true,
                  completion: .contentProcessed { _ in })
    }

    func cancel() {
        conn.cancel()
    }
}

// MARK: - QUIC 连接与流（TUIC / trojan 的 network: quic 共用）

/// QUIC 连接建立、流包装与 ready 等待的公共部分。
///
/// SNI 由 Network.framework 取连接 endpoint 的 host——QUIC 的 TLS 选项没有
/// 暴露 server_name（旧的 NWProtocolQUIC 有 securityProtocolOptions，但它
/// 不支持多流；新的 NetworkConnection<QUIC> 没有这个入口）。
// MARK: - QUIC 传输（TUIC / trojan 的 network: quic 共用）

/// v2ray 的 QUIC 传输基座：一条 QUIC 连接、每次拨号一条双向流。
/// TUIC 与 trojan 的 quic 传输都建立在这上面；QUICProxyStream 是流到
/// ProxyStream 的适配。
///
/// SNI 由 Network.framework 取连接 endpoint 的 host——QUIC 的 TLS 选项没有
/// 暴露 server_name，和 TUIC 的情况相同。

final class QUICReadyBox: @unchecked Sendable {
    private let lock = NSLock()
    private var continuation: CheckedContinuation<Void, Error>?

    init(_ continuation: CheckedContinuation<Void, Error>) {
        self.continuation = continuation
        DispatchQueue.global().asyncAfter(deadline: .now() + 15) { [weak self] in
            self?.finish(.failure(DialerError.transport("QUIC 连接超时")))
        }
    }

    func update(_ state: NetworkChannel<QUIC>.State) {
        switch state {
        case .ready:
            finish(.success(()))
        case .failed(let error):
            finish(.failure(DialerError.transport("QUIC 连接失败：\(error)")))
        case .cancelled:
            finish(.failure(DialerError.transport("tuic 连接被取消")))
        default:
            break
        }
    }

    private func finish(_ result: Result<Void, Error>) {
        lock.lock()
        let continuation = self.continuation
        self.continuation = nil
        lock.unlock()
        continuation?.resume(with: result)
    }
}

/// 一条 QUIC 双向流，对转发层暴露 ProxyStream（TUIC / trojan 的 quic 传输共用）。
///
/// 发送走 AsyncStream 队列（保证顺序），接收用按需拉取（天然背压）：
/// 只有转发层要数据时才 await QUIC 的 receive。
final class QUICProxyStream: ProxyStream, @unchecked Sendable {
    private enum Outgoing: @unchecked Sendable {
        case data(Data, (Error?) -> Void)
        case finish
    }

    private let stream: QUIC.Stream<QUICStream>
    private let queue: DispatchQueue
    private let sendStream: AsyncStream<Outgoing>
    private let sendContinuation: AsyncStream<Outgoing>.Continuation

    private var inbound = Data()
    private var eof = false
    private var failure: Error?
    private var pendingReceive: ((Data?, Bool, Error?) -> Void)?
    private var pendingMaximum = 0
    private var pulling = false
    private var closed = false

    var onFailure: ((Error) -> Void)?

    init(stream: QUIC.Stream<QUICStream>, queue: DispatchQueue) {
        self.stream = stream
        self.queue = queue
        let pair = AsyncStream.makeStream(of: Outgoing.self)
        sendStream = pair.stream
        sendContinuation = pair.continuation
        Task { [weak self] in
            for await item in pair.stream {
                guard let self else { return }
                switch item {
                case .data(let data, let completion):
                    do {
                        try await self.stream.send(data)
                        self.queue.async { completion(nil) }
                    } catch {
                        self.queue.async {
                            completion(error)
                            self.fail(error)
                        }
                        return
                    }
                case .finish:
                    do {
                        try await self.stream.send(Data(), endOfStream: true)
                    } catch {
                        self.queue.async { self.fail(error) }
                    }
                    return
                }
            }
        }
    }

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        guard failure == nil, !closed else {
            completion(failure ?? DialerError.transport("流已关闭"))
            return
        }
        sendContinuation.yield(.data(data, completion))
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        if let failure { completion(nil, false, failure); return }
        if !inbound.isEmpty {
            let n = min(inbound.count, maximumLength)
            let chunk = Data(inbound.prefix(n))
            inbound.removeFirst(n)
            completion(chunk, false, nil)
            return
        }
        if eof {
            completion(nil, true, nil)
            return
        }
        pendingReceive = completion
        pendingMaximum = maximumLength
        pull()
    }

    func finishSend() {
        guard !closed else { return }
        closed = true
        sendContinuation.yield(.finish)
    }

    func cancel() {
        guard !closed else { return }
        closed = true
        sendContinuation.yield(.finish)
    }

    private func pull() {
        guard !pulling, !closed, failure == nil, !eof else { return }
        pulling = true
        Task { [weak self] in
            guard let self else { return }
            do {
                let message = try await self.stream.receive(atLeast: 1, atMost: 64 * 1024)
                let data = message.content
                let ended = message.metadata.endOfStream
                self.queue.async {
                    self.pulling = false
                    self.inbound.append(data)
                    if ended { self.eof = true }
                    self.deliver()
                }
            } catch {
                self.queue.async {
                    self.pulling = false
                    self.fail(error)
                }
            }
        }
    }

    private func deliver() {
        guard let completion = pendingReceive else { return }
        if !inbound.isEmpty {
            let n = min(inbound.count, max(1, pendingMaximum))
            let chunk = Data(inbound.prefix(n))
            inbound.removeFirst(n)
            pendingReceive = nil
            completion(chunk, false, nil)
        } else if eof {
            pendingReceive = nil
            completion(nil, true, nil)
        } else {
            pull()
        }
    }

    private func fail(_ error: Error) {
        guard failure == nil else { return }
        failure = error
        sendContinuation.finish()
        let pending = pendingReceive
        pendingReceive = nil
        pending?(nil, false, error)
        onFailure?(error)
    }
}

/// v2ray 的 QUIC 传输（`network: quic`）：一条 QUIC 连接上每次拨号开一条
/// 双向流，流里直接是代理协议字节（没有额外的帧头）。
///
/// SNI 由 Network.framework 取连接 endpoint 的 host——QUIC 的 TLS 选项没有
/// 暴露 server_name，和 TUIC 的情况相同。
actor QUICTransportCore {
    private let host: String
    private let port: UInt16
    private let alpn: [String]
    private let skipVerify: Bool
    private var connection: NetworkConnection<QUIC>?
    private var creating: Task<NetworkConnection<QUIC>, Error>?

    init(host: String, port: UInt16, alpn: [String], skipVerify: Bool) {
        self.host = host
        self.port = port
        self.alpn = alpn
        self.skipVerify = skipVerify
    }

    func openStream() async throws -> QUIC.Stream<QUICStream> {
        do {
            return try await openOnce()
        } catch {
            // 连接可能已经被服务端空闲关闭：丢掉重来一次
            connection = nil
            return try await openOnce()
        }
    }

    private func openOnce() async throws -> QUIC.Stream<QUICStream> {
        let conn = try await ensure()
        return try await conn.openStream(directionality: .bidirectional)
    }

    private func ensure() async throws -> NetworkConnection<QUIC> {
        if let connection { return connection }
        if let creating { return try await creating.value }
        let task = Task { try await self.createConnection() }
        creating = task
        do {
            let conn = try await task.value
            connection = conn
            creating = nil
            return conn
        } catch {
            creating = nil
            throw error
        }
    }

    private func createConnection() async throws -> NetworkConnection<QUIC> {
        var options = QUIC(alpn: alpn)
        if skipVerify {
            options = options.tls.certificateValidator { _, _ in true }
        }
        guard let endpointPort = NWEndpoint.Port(rawValue: port) else {
            throw DialerError.badConfig("QUIC 传输端口无效")
        }
        let conn = NetworkConnection(to: .hostPort(host: .init(host), port: endpointPort)) {
            options
        }
        try await withCheckedThrowingContinuation { continuation in
            let box = QUICReadyBox(continuation)
            conn.onStateUpdate { _, state in box.update(state) }
            _ = conn.start()
        }
        return conn
    }
}


import Foundation
import Network
import Security

/// 在已有 `ProxyStream` 之上跑系统 TLS。
///
/// Network.framework 的 TLS 只能挂在 `NWConnection` 的传输上，不能直接包
/// 一个已存在的流。这里在本机回环开一个一次性 TCP 监听，把接到的连接与
/// 底层 ProxyStream 双向桥接，再让 TLS `NWConnection` 连这个回环端口。
/// 对上层来说，返回的仍是普通 `NWConnectionStream`，但字节实际经过链式代理。
enum TLSOverStream {
    static func connect(base: ProxyStream,
                        serverName: String,
                        skipVerify: Bool,
                        alpn: [String] = [],
                        queue: DispatchQueue,
                        timeout: TimeInterval = 12,
                        completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        let listener: NWListener
        do {
            let tcp = NWProtocolTCP.Options()
            tcp.noDelay = true
            listener = try NWListener(using: .tcp, on: .any)
        } catch {
            completion(.failure(DialerError.transport("TLS 回环监听失败：\(error)")))
            return
        }

        let lock = NSLock()
        nonisolated(unsafe) var finished = false
        nonisolated(unsafe) var accepted: NWConnection?
        nonisolated(unsafe) var client: NWConnection?
        let finish: @Sendable (Result<ProxyStream, Error>) -> Void = { result in
            lock.lock()
            if finished { lock.unlock(); return }
            finished = true
            lock.unlock()
            listener.cancel()
            switch result {
            case .failure:
                accepted?.cancel()
                client?.cancel()
                base.cancel()
            case .success:
                break
            }
            completion(result)
        }

        // 回环上的这一端就是“底层流”的替身。
        listener.newConnectionHandler = { conn in
            lock.lock()
            if accepted != nil { lock.unlock(); conn.cancel(); return }
            accepted = conn
            lock.unlock()
            bridge(conn: conn, base: base, queue: queue) { error in
                finish(.failure(error))
            }
        }

        listener.stateUpdateHandler = { state in
            switch state {
            case .ready:
                guard let port = listener.port else {
                    finish(.failure(DialerError.transport("TLS 回环端口为空")))
                    return
                }
                let tls = NWProtocolTLS.Options()
                sec_protocol_options_set_tls_server_name(
                    tls.securityProtocolOptions, serverName)
                for proto in alpn {
                    sec_protocol_options_add_tls_application_protocol(
                        tls.securityProtocolOptions, proto)
                }
                if skipVerify {
                    sec_protocol_options_set_verify_block(
                        tls.securityProtocolOptions, { _, _, callback in callback(true) },
                        queue)
                } else {
                    sec_protocol_options_set_verify_block(
                        tls.securityProtocolOptions, { _, secTrust, callback in
                            let trust = sec_trust_copy_ref(secTrust).takeRetainedValue()
                            let policy = SecPolicyCreateSSL(true, serverName as CFString)
                            SecTrustSetPolicies(trust, policy)
                            var error: CFError?
                            callback(SecTrustEvaluateWithError(trust, &error))
                        }, queue)
                }
                let tcp = NWProtocolTCP.Options()
                tcp.noDelay = true
                let params = NWParameters(tls: tls, tcp: tcp)
                let conn = NWConnection(host: NWEndpoint.Host("localhost"),
                                        port: port, using: params)
                lock.lock(); client = conn; lock.unlock()
                conn.stateUpdateHandler = { st in
                    switch st {
                    case .ready:
                        finish(.success(NWConnectionStream(conn)))
                    case .failed(let e):
                        finish(.failure(DialerError.transport("TLS 握手失败：\(e)")))
                    default:
                        break
                    }
                }
                conn.start(queue: queue)
            case .failed(let e):
                finish(.failure(DialerError.transport("TLS 回环监听失败：\(e)")))
            default:
                break
            }
        }
        listener.start(queue: queue)
        queue.asyncAfter(deadline: .now() + timeout) {
            finish(.failure(DialerError.transport("TLS over stream 超时")))
        }
    }

    /// 回环 TCP <-> 底层 ProxyStream 双向桥。
    private static func bridge(conn: NWConnection, base: ProxyStream,
                               queue: DispatchQueue,
                               onError: @escaping @Sendable (Error) -> Void) {
        TLSBridge(conn: conn, base: base, queue: queue, onError: onError).start()
    }

}


private final class TLSBridge: @unchecked Sendable {
    private let conn: NWConnection
    private let base: ProxyStream
    private let queue: DispatchQueue
    private let onError: @Sendable (Error) -> Void
    private let lock = NSLock()
    private var active = true
    private var started = false

    init(conn: NWConnection, base: ProxyStream, queue: DispatchQueue,
         onError: @escaping @Sendable (Error) -> Void) {
        self.conn = conn
        self.base = base
        self.queue = queue
        self.onError = onError
    }

    func start() {
        // 强引用 self：TLSBridge 只由这个 handler 持有；weak 会在
        // start() 返回后立刻释放，导致回环桥从未启动、TLS 一直超时。
        conn.stateUpdateHandler = { [self] st in
            switch st {
            case .ready:
                self.begin()
            case .failed(let e):
                self.fail(e)
            case .cancelled:
                self.stop()
            default:
                break
            }
        }
        conn.start(queue: queue)
        // accepted 连接可能在设置 handler 前就已经 ready，错过回调；
        // 这里补一次，begin() 自己保证幂等。
        if conn.state == .ready { begin() }
    }

    private func begin() {
        lock.lock()
        if started || !active { lock.unlock(); return }
        started = true
        lock.unlock()
        readConn()
        readBase()
    }

    private func fail(_ error: Error) {
        onError(error)
        stop()
    }

    private func stop() {
        lock.lock()
        if !active { lock.unlock(); return }
        active = false
        lock.unlock()
        conn.cancel()
        base.cancel()
    }

    private func readConn() {
        conn.receive(minimumIncompleteLength: 1, maximumLength: 64 * 1024) {
            [weak self] data, _, complete, error in
            guard let self else { return }
            if let error { self.fail(error); return }
            if let data, !data.isEmpty {
                self.base.send(data) { [weak self] err in
                    guard let self else { return }
                    if let err { self.fail(err) } else { self.readConn() }
                }
            } else if complete {
                self.stop()
            } else {
                self.readConn()
            }
        }
    }

    private func readBase() {
        base.receive(maximumLength: 64 * 1024) { [weak self] data, complete, error in
            guard let self else { return }
            if let error { self.fail(error); return }
            if let data, !data.isEmpty {
                self.conn.send(content: data, completion: .contentProcessed { [weak self] err in
                    guard let self else { return }
                    if let err { self.fail(err) } else { self.readBase() }
                })
            } else if complete {
                self.stop()
            } else {
                self.readBase()
            }
        }
    }
}

/// 在任意 ProxyStream 上读固定长度/读到 marker 的辅助函数。
/// 链式拨号不能在已有流上重新建 NWConnection，所以 HTTP/SOCKS 的握手
/// 需要改成基于 ProxyStream 的通用读写。
enum ProxyStreamIO {
    static func readExactly(_ stream: ProxyStream, _ count: Int,
                            completion: @escaping (Result<Data, Error>) -> Void) {
        var buf = Data()
        func loop() {
            if buf.count >= count {
                completion(.success(Data(buf.prefix(count))))
                return
            }
            stream.receive(maximumLength: count - buf.count) { data, _, err in
                if let err { completion(.failure(err)); return }
                if let data { buf.append(data) }
                if buf.count >= count {
                    completion(.success(Data(buf.prefix(count))))
                } else {
                    loop()
                }
            }
        }
        loop()
    }

    /// 读到 marker 为止。marker 之后多读到的字节通过 leftover 返回，不能丢：
    /// 那可能已经是目标端发来的数据（CONNECT 成功后服务端先说话的场景）。
    static func readUntil(_ stream: ProxyStream, marker: Data, limit: Int,
                          completion: @escaping (Result<(Data, Data), Error>) -> Void) {
        var buf = Data()
        func loop() {
            if let r = buf.range(of: marker) {
                let head = Data(buf[..<r.upperBound])
                let leftover = Data(buf[r.upperBound...])
                completion(.success((head, leftover)))
                return
            }
            if buf.count > limit {
                completion(.failure(DialerError.transport("响应头超过限制")))
                return
            }
            stream.receive(maximumLength: 16 * 1024) { data, _, err in
                if let err { completion(.failure(err)); return }
                if let data { buf.append(data) }
                loop()
            }
        }
        loop()
    }
}
