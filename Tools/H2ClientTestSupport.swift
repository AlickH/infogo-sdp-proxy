// 让 HTTP2Client 能独立编译的最小桩：MASQUE 类型与默认 TLS 流。
// 自检用 PlainH2Bridge（h2c）代替 TLS，只验证帧/HPACK/请求响应语义。
import Foundation
import Darwin

enum MASQUERequestKind {
    case ip, udp, tcp
}

struct MASQUEIPRequestURI {
    let scheme: String
    let authority: String
    let path: String
    init(scheme: String, authority: String, path: String) {
        self.scheme = scheme
        self.authority = authority
        self.path = path
    }
}

func masqueLog(_ message: String) {}


/// 独立编译 HTTP2Client（携带 `-DBORING_TLS`）时的最小 NWConnectionStream 桩。
/// 生产实现在 `ne/Proxy/Core/ProxyTransport.swift`，这里只保留 BoringTLSStream
/// 需要的字节搬运语义；网络仍是真实 NWConnection，不做 mock。
final class NWConnectionStream: ProxyStream, @unchecked Sendable {
    private let conn: ManagedNWConnection
    var onFailure: ((Error) -> Void)?

    init(_ conn: ManagedNWConnection, prefix: Data = Data()) {
        self.conn = conn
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
            completion(error)
        })
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        conn.receive(minimumIncompleteLength: 1,
                     maximumLength: max(1, maximumLength)) { data, _, isDone, error in
            if let error {
                completion(nil, false, error)
                return
            }
            completion(data, isDone, nil)
        }
    }

    func finishSend() {}
    func cancel() { conn.close() }
}

/// 明文 h2c 的 H2TLSBridge：只负责 TCP + 字节搬运，帧层全在 HTTP2Client。
final class PlainH2Bridge: H2TLSBridge, @unchecked Sendable {
    private let fd: Int32
    private let queue: DispatchQueue
    private let lock = NSLock()
    private var closed = false
    var handshakeMilliseconds: Double = 0
    var negotiatedALPN: String? { nil }
    var handshakeHandler: ((Error?) -> Void)?
    var dataHandler: ((Data) -> Void)?
    var failureHandler: ((Error) -> Void)?

    init(host: String, port: UInt16, queue: DispatchQueue) throws {
        self.queue = queue
        let sock = socket(AF_INET, SOCK_STREAM, 0)
        guard sock >= 0 else { throw HTTP2Error.protocolViolation("socket") }
        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        guard inet_pton(AF_INET, host, &addr.sin_addr) == 1 else {
            Darwin.close(sock)
            throw HTTP2Error.protocolViolation("inet_pton")
        }
        var tv = timeval(tv_sec: 5, tv_usec: 0)
        setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        let rc = withUnsafePointer(to: &addr) { ptr -> Int32 in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(sock, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard rc == 0 else {
            Darwin.close(sock)
            throw HTTP2Error.protocolViolation("connect errno=\(errno)")
        }
        self.fd = sock
    }

    func start() {
        handshakeHandler?(nil)
        // 读循环必须独立于 HTTP2Client 的串行队列：它阻塞在 recv，占住队列
        // 会让 openRequest 永远排不上。默认 TLS bridge 也是同样的分工。
        DispatchQueue.global(qos: .userInitiated).async { [self] in
            var buf = [UInt8](repeating: 0, count: 64 * 1024)
            while true {
                let n = Darwin.recv(fd, &buf, buf.count, 0)
                if n <= 0 {
                    let err = HTTP2Error.streamClosed("h2c 连接关闭 errno=\(errno)")
                    queue.async { [self] in
                        lock.lock(); let wasClosed = closed; lock.unlock()
                        if !wasClosed { failureHandler?(err) }
                    }
                    return
                }
                let data = Data(buf[0..<n])
                queue.async { [self] in
                    lock.lock(); let wasClosed = closed; lock.unlock()
                    if !wasClosed { dataHandler?(data) }
                }
            }
        }
    }

    func write(_ data: Data, completion: @escaping (Error?) -> Void) {
        lock.lock(); let done = closed; lock.unlock()
        guard !done else {
            completion(HTTP2Error.streamClosed("h2c 已关闭")); return
        }
        let sent: Int = data.withUnsafeBytes { raw in
            Darwin.send(fd, raw.baseAddress, raw.count, 0)
        }
        completion(sent == data.count ? nil : HTTP2Error.protocolViolation("短写"))
    }

    func close() {
        lock.lock()
        guard !closed else { lock.unlock(); return }
        closed = true
        lock.unlock()
        shutdown(fd, SHUT_RDWR)
        Darwin.close(fd)
    }
}



// Streams.swift 依赖的 NE 类型替身（本自检不链接 NE）。
final class Tunnel {
    func send(_ data: Data) async throws {}
    func receive(max: Int) async throws -> Data? { nil }
    func cancel() {}
}

enum GatewayError: Error {
    case connect(String)
    case closed
}

enum PublicDNS {
    static func resolveIPv4(_ host: String) -> String? { nil }
    static func isIPv4(_ host: String) -> Bool { false }
}

final class Once: @unchecked Sendable {
    private var done = false
    private let lock = NSLock()
    func claim() -> Bool {
        lock.lock(); defer { lock.unlock() }
        if done { return false }
        done = true
        return true
    }
}

enum DoHHTTP2Error: Error {
    case alpnNotH2
    case transport(String)
}

protocol DoHHTTP2Session: AnyObject, Sendable {
    var isAlive: Bool { get }
    func post(path: String, host: String, body: Data, timeout: TimeInterval,
              completion: @escaping @Sendable (Result<Data, Error>) -> Void)
    func close()
}
