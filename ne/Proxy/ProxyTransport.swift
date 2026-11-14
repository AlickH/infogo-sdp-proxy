import Foundation
import Network
import Security

/// 代理服务器的 TLS 参数。
struct ProxyTLS {
    /// SNI。留空时用服务器地址（域名），IP 地址时置空。
    var serverName: String
    var skipVerify: Bool
    var alpn: [String]

    /// 从节点配置里取 TLS 参数。
    /// - sni：显式覆盖；否则用 server（仅当 server 是域名）。
    static func from(config: [String: String], server: String) -> ProxyTLS {
        var name = config["sni"] ?? config["servername"] ?? ""
        if name.isEmpty { name = server }
        // 对 IP 不设 SNI：既能匹配自签证书，也避免把 IP 写进 ClientHello
        if IPv4Address(name) != nil || IPv6Address(name) != nil { name = "" }
        let skip = config.bool("skip-cert-verify")
        let alpn = (config["alpn"] ?? "")
            .split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
        return ProxyTLS(serverName: name, skipVerify: skip, alpn: alpn)
    }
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

        let conn = NWConnection(host: NWEndpoint.Host(server),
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
            default:
                break
            }
        }
        conn.start(queue: queue)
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
final class NWConnectionStream: ProxyStream, @unchecked Sendable {
    private let conn: NWConnection
    /// 握手时多读到的字节（HTTP 代理响应之后的早期数据）
    private var prefix: Data
    var onFailure: ((Error) -> Void)?

    init(_ conn: NWConnection, prefix: Data = Data()) {
        self.conn = conn
        self.prefix = prefix
        conn.stateUpdateHandler = { [weak self] state in
            switch state {
            case .failed(let e):
                self?.onFailure?(DialerError.transport("\(e)"))
            case .cancelled:
                self?.onFailure?(DialerError.transport("连接被取消"))
            default:
                break
            }
        }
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
        conn.receive(minimumIncompleteLength: 1, maximumLength: maximumLength) {
            data, _, isDone, err in
            if isPeerClosed(err) {
                completion(data, true, nil)
                return
            }
            completion(data, isDone, err.map { DialerError.transport("\($0)") })
        }
    }

    func finishSend() {
        // 必须用 .finalMessage：.defaultMessage + isComplete 只会把消息标记为
        // 完成，不会发 TCP FIN（实测对端永远读不到 EOF）。
        conn.send(content: nil, contentContext: .finalMessage, isComplete: true,
                  completion: .contentProcessed { _ in })
    }

    func cancel() {
        conn.cancel()
    }
}
