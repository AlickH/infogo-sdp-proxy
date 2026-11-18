import Foundation
import Network

/// 传输层自检的最小运行环境。
///
/// 目标是把 `ne/Proxy` 里真实的传输层代码（WebSocket / GRPCTransport /
/// TransportLayer / VLESSDialer / VMessDialer / ProfileYAML）编进一个命令行
/// 探针，而不拖进整个 NE target：
///   - `ProxyDialer`：与 ne/Proxy/Core/Dialer.swift 同形的协议（只留自检用到的要求）；
///   - `ProxyTransport` / `NWConnectionStream`：明文 TCP 的建连与 ProxyStream 包装
///     （E2E 只用明文 ws / h2c，不碰 TLS 路径）；
///   - `SSRandom`：与生产实现相同的随机字节来源；
///   - REALITY 相关类型：自检不跑 REALITY，桩住只为编译；
///   - `StreamRead`：生产实现在 ProxyTransport.swift 里，探针用等价实现，
///     避免被并行改动中的 TLS 代码拖住。

protocol ProxyDialer: AnyObject {
    static var types: [String] { get }
    static func supports(config: [String: String],
                         maps: [String: [String: String]]) -> Bool
    init(name: String, config: [String: String], maps: [String: [String: String]])
    func connect(host: String, port: UInt16, queue: DispatchQueue,
                 completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void)
    func udpTransport(host: String, port: UInt16,
                      queue: DispatchQueue) -> UDPFlowTransport?
}

extension ProxyDialer {
    static func supports(config: [String: String],
                         maps: [String: [String: String]]) -> Bool { true }
    func udpTransport(host: String, port: UInt16,
                      queue: DispatchQueue) -> UDPFlowTransport? { nil }
}

enum SSRandom {
    static func bytes(_ n: Int) -> Data {
        var rng = SystemRandomNumberGenerator()
        var out = Data(capacity: n)
        for _ in 0..<n { out.append(UInt8.random(in: .min ... .max, using: &rng)) }
        return out
    }
}

/// 一条监听在测试进程内的明文 TCP 连接。grpc 用例里直接用它当底层字节流。
final class ProbeTCPStream: ProxyStream, @unchecked Sendable {
    private let conn: NWConnection
    private let queue: DispatchQueue
    var onFailure: ((Error) -> Void)?
    private let failedLock = NSLock()
    private var failed = false

    private init(conn: NWConnection, queue: DispatchQueue) {
        self.conn = conn
        self.queue = queue
        conn.stateUpdateHandler = { [weak self] state in
            switch state {
            case .failed(let error):
                self?.notifyFailure(DialerError.transport("\(error)"))
            case .cancelled:
                self?.notifyFailure(DialerError.transport("连接被取消"))
            default:
                break
            }
        }
    }

    /// 连到 host:port，TCP 就绪后回调。
    static func connect(host: String, port: UInt16, queue: DispatchQueue,
                        completion: @escaping @Sendable
                        (Result<ProbeTCPStream, Error>) -> Void) {
        let tcp = NWProtocolTCP.Options()
        tcp.noDelay = true
        let conn = NWConnection(host: NWEndpoint.Host(host),
                                port: NWEndpoint.Port(rawValue: port)!,
                                using: NWParameters(tls: nil, tcp: tcp))
        let stream = ProbeTCPStream(conn: conn, queue: queue)
        let once = OnceFlag()
        conn.stateUpdateHandler = { [stream] state in
            switch state {
            case .ready:
                if once.fire() { queue.async { completion(.success(stream)) } }
            case .failed(let error):
                if once.fire() {
                    queue.async { completion(.failure(DialerError.transport("\(error)"))) }
                }
            case .waiting(let error):
                if once.fire() {
                    conn.cancel()
                    queue.async { completion(.failure(DialerError.transport("\(error)"))) }
                }
            default:
                break
            }
        }
        conn.start(queue: queue)
    }

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        conn.send(content: data, completion: .contentProcessed { error in
            completion(error.map { DialerError.transport("\($0)") })
        })
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        conn.receive(minimumIncompleteLength: 1, maximumLength: maximumLength) {
            data, _, isDone, error in
            if isPeerClosed(error) {
                completion(data, true, nil)
                return
            }
            completion(data, isDone, error.map { DialerError.transport("\($0)") })
        }
    }

    func finishSend() {
        conn.send(content: nil, contentContext: .finalMessage, isComplete: true,
                  completion: .contentProcessed { _ in })
    }

    func cancel() {
        conn.cancel()
    }

    private func notifyFailure(_ error: Error) {
        failedLock.lock()
        if failed { failedLock.unlock(); return }
        failed = true
        failedLock.unlock()
        onFailure?(error)
    }
}

// MARK: - TLS / 建连（明文 TCP）

/// 代理服务器的 TLS 参数（生产实现在 ProxyTransport.swift）。
struct ProxyTLS {
    var serverName: String
    var skipVerify: Bool
    var alpn: [String]

    static func from(config: [String: String], server: String) -> ProxyTLS {
        var name = config["sni"] ?? config["servername"] ?? ""
        if name.isEmpty { name = server }
        let skip = config.bool("skip-cert-verify")
        let alpn = (config["alpn"] ?? "").split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
        return ProxyTLS(serverName: name, skipVerify: skip, alpn: alpn)
    }
}

func isPeerClosed(_ error: Error?) -> Bool {
    func closed(_ code: POSIXErrorCode) -> Bool { code == .ENODATA || code == .ENOMSG }
    if let nw = error as? NWError, case .posix(let code) = nw { return closed(code) }
    if let p = error as? POSIXError { return closed(p.code) }
    return false
}

/// 明文 TCP 建连。探针的 E2E 只用 ws（无 TLS）/ h2c，不碰 TLS 路径，
/// 所以这里不对自写 TLS/BoringSSL 做替身，配了 tls 就明确失败。
enum ProxyTransport {
    static func connect(server: String, port: UInt16, tls: ProxyTLS?,
                        queue: DispatchQueue,
                        completion: @escaping @Sendable
                        (Result<NWConnection, Error>) -> Void) {
        if tls != nil {
            completion(.failure(DialerError.badConfig(
                "自检探针不实现 TLS（E2E 用明文 ws / h2c）")))
            return
        }
        let tcp = NWProtocolTCP.Options()
        tcp.noDelay = true
        let conn = NWConnection(host: NWEndpoint.Host(server),
                                port: NWEndpoint.Port(rawValue: port)!,
                                using: NWParameters(tls: nil, tcp: tcp))
        let once = OnceFlag()
        conn.stateUpdateHandler = { state in
            switch state {
            case .ready:
                if once.fire() { queue.async { completion(.success(conn)) } }
            case .failed(let error):
                if once.fire() {
                    queue.async { completion(.failure(DialerError.transport("\(error)"))) }
                }
            case .waiting(let error):
                if once.fire() {
                    conn.cancel()
                    queue.async { completion(.failure(DialerError.transport("\(error)"))) }
                }
            default:
                break
            }
        }
        conn.start(queue: queue)
    }
}

/// 与生产实现同形的 NWConnection → ProxyStream 包装。
final class NWConnectionStream: ProxyStream, @unchecked Sendable {
    private let conn: NWConnection
    private var prefix: Data
    var onFailure: ((Error) -> Void)?

    init(_ conn: NWConnection, prefix: Data = Data()) {
        self.conn = conn
        self.prefix = prefix
        conn.stateUpdateHandler = { [weak self] state in
            switch state {
            case .failed(let error):
                self?.onFailure?(DialerError.transport("\(error)"))
            case .cancelled:
                self?.onFailure?(DialerError.transport("连接被取消"))
            default:
                break
            }
        }
    }

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        conn.send(content: data, completion: .contentProcessed { error in
            completion(error.map { DialerError.transport("\($0)") })
        })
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
            data, _, isDone, error in
            if isPeerClosed(error) {
                completion(data, true, nil)
                return
            }
            completion(data, isDone, error.map { DialerError.transport("\($0)") })
        }
    }

    func finishSend() {
        conn.send(content: nil, contentContext: .finalMessage, isComplete: true,
                  completion: .contentProcessed { _ in })
    }

    func cancel() {
        conn.cancel()
    }
}

// MARK: - REALITY 桩（自检不跑 REALITY）

final class RealityTLSStream: @unchecked Sendable {
    var negotiatedALPN: String { "" }
    init(host: String, port: UInt16, sni: String, publicKey: Data,
         shortId: Data, alpn: [String]) {}
    func whenReady(_ handler: @escaping @Sendable (Error?) -> Void) {
        handler(DialerError.transport("REALITY 在自检探针里未实现"))
    }
    func sendBytes(_ data: Data, completion: @escaping (Error?) -> Void) {
        completion(DialerError.transport("REALITY 在自检探针里未实现"))
    }
    func cancel() {}
}

final class RealityTLSProxyStream: ProxyStream, @unchecked Sendable {
    var onFailure: ((Error) -> Void)?
    init(stream: RealityTLSStream, queue: DispatchQueue) {}
    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        completion(DialerError.transport("REALITY 在自检探针里未实现"))
    }
    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        completion(nil, false, DialerError.transport("REALITY 在自检探针里未实现"))
    }
    func finishSend() {}
    func cancel() {}
}

final class RealityVision: ProxyStream, @unchecked Sendable {
    var onFailure: ((Error) -> Void)?
    init(inner: ProxyStream, switcher: RealityTLSStream, uuid: [UInt8],
         queue: DispatchQueue) {}
    func sendPrelude(completion: @escaping (Error?) -> Void) {
        completion(DialerError.transport("REALITY 在自检探针里未实现"))
    }
    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        completion(DialerError.transport("REALITY 在自检探针里未实现"))
    }
    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        completion(nil, false, DialerError.transport("REALITY 在自检探针里未实现"))
    }
    func finishSend() {}
    func cancel() {}
}

/// VMess alterId>0 的旧认证头用的 CFB（生产实现在 SSRDialer.swift）。
/// 探针的 E2E 用 alterId=0 的 AEAD 头，这里桩成不可用即可。
final class SSRCFB: @unchecked Sendable {
    init?(key: Data, iv: Data, encrypt: Bool) { nil }
    func process(_ data: Data) -> Data { Data() }
}

// MARK: - StreamRead 的 ProxyStream 变体

enum StreamRead {
    static func exactly(stream: ProxyStream, _ n: Int,
                        completion: @escaping @Sendable (Result<Data?, Error>) -> Void) {
        guard n > 0 else { completion(.success(Data())); return }
        let reader = ProbeExactlyReader(stream: stream, need: n, completion: completion)
        reader.step()
    }

    static func until(stream: ProxyStream, marker: Data, limit: Int,
                      completion: @escaping @Sendable (Result<(Data, Data), Error>) -> Void) {
        let reader = ProbeUntilReader(stream: stream, marker: marker, limit: limit,
                                      completion: completion)
        reader.step()
    }
}

private final class ProbeUntilReader: @unchecked Sendable {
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

private final class ProbeExactlyReader: @unchecked Sendable {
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
