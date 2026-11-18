import Foundation
import Network

/// 传输层自检的最小运行环境。
///
/// 目标是把 `ne/Proxy` 里真实的传输层代码（ProxyTransport / WebSocket /
/// GRPCTransport / TransportLayer / VLESSDialer / VMessDialer / ProfileYAML）
/// 编进一个命令行探针，而不拖进整个 NE target。这里只留真正的替身：
///   - `ProxyDialer`：与 ne/Proxy/Core/Dialer.swift 同形的协议（自检用到的要求）；
///   - `SSRandom`：与生产实现相同的随机字节来源；
///   - REALITY 相关类型：自检不跑 REALITY，桩住只为编译；
///   - `SSRCFB`：VMess alterId>0 的旧认证头，自检用 AEAD 头，桩成不可用；
///   - `ProbeTCPStream`：Go h2c 服务端用例直接用的明文 TCP 字节流。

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
