import Darwin
import Foundation

/// 裸 UDP socket（POSIX）。
///
/// 为什么不用 `NWConnection`：打洞要求「同一个本地端口向任意远端发包」，
/// 并读到这个端口上所有来源的 datagram。`NWConnection` 每个远端一条连接，
/// 端口不能复用，`NWListener` 也拿不到「从监听端口主动外发」的能力。
/// NAT 类型探测同理——它必须测的正是**监听端口**的映射行为。
///
/// 事件读取用 `DispatchSourceRead` + 非阻塞 socket：不占用线程，也不会
/// 像阻塞 `recv` 那样在扩展停止时卡住。
///
/// 接收用**回调列表**而不是 `AsyncStream`：同一个 socket 必须能同时喂给
/// mesh 帧解析和 STUN 探测，而 `AsyncStream` 是单消费者的——两个迭代器
/// 会互相抢包，NAT 探测就永远收不到响应。
final class UDPSocket: @unchecked Sendable {
    struct Datagram {
        var data: Data
        var source: TransportEndpoint
    }

    typealias Handler = (Datagram) -> Void

    let fd: Int32
    let localPort: UInt16
    private let queue: DispatchQueue
    private var readSource: DispatchSourceRead?
    private let lock = NSLock()
    private var handlers: [UUID: Handler] = [:]
    private var closed = false
    private var addressCache: [String: sockaddr_in] = [:]
    /// 发送被内核计数超过阈值时记录下来，热路径上不能刷日志。
    private(set) var sendBufferFullCount = 0

    init(port: UInt16, host: String = "0.0.0.0", reusePort: Bool = false) throws {
        var address = sockaddr_in()
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = port.bigEndian
        guard inet_pton(AF_INET, host, &address.sin_addr) == 1 else {
            throw UDPSocketError.invalidBindHost(host)
        }

        let fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard fd >= 0 else {
            throw UDPSocketError.systemCall("socket", errno)
        }

        var reuse: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, socklen_t(MemoryLayout<Int32>.size))
        if host != "127.0.0.1" {
            _ = PhysicalPath.bind(fd, family: AF_INET)
        }
        if reusePort {
            // 只有显式允许时才开 SO_REUSEPORT：它与「同一端口再绑一个 socket」
            // 共享接收队列，不能作为默认行为。
            setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &reuse, socklen_t(MemoryLayout<Int32>.size))
        }

        let flags = fcntl(fd, F_GETFL, 0)
        guard flags >= 0, fcntl(fd, F_SETFL, flags | O_NONBLOCK) >= 0 else {
            let code = errno
            close(fd)
            throw UDPSocketError.systemCall("fcntl", code)
        }

        var bindAddress = address
        let bindResult = withUnsafePointer(to: &bindAddress) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { socketAddress in
                bind(fd, socketAddress, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bindResult == 0 else {
            let code = errno
            close(fd)
            throw UDPSocketError.systemCall("bind", code)
        }

        var boundAddress = sockaddr_in()
        var boundLength = socklen_t(MemoryLayout<sockaddr_in>.size)
        let nameResult = withUnsafeMutablePointer(to: &boundAddress) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { socketAddress in
                getsockname(fd, socketAddress, &boundLength)
            }
        }
        guard nameResult == 0 else {
            let code = errno
            close(fd)
            throw UDPSocketError.systemCall("getsockname", code)
        }

        self.fd = fd
        self.localPort = UInt16(bigEndian: boundAddress.sin_port)
        self.queue = DispatchQueue(label: "spotier.udp.socket.\(port)")

        let source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue)
        source.setEventHandler { [weak self] in
            self?.drain()
        }
        source.setCancelHandler { [weak self] in
            guard let self else { return }
            close(self.fd)
        }
        readSource = source
        source.resume()
    }

    deinit {
        closeSocket()
    }

    @discardableResult
    func addHandler(_ handler: @escaping Handler) -> UUID {
        let token = UUID()
        lock.lock()
        handlers[token] = handler
        lock.unlock()
        return token
    }

    func removeHandler(_ token: UUID) {
        lock.lock()
        handlers[token] = nil
        lock.unlock()
    }

    func send(_ data: Data, to endpoint: TransportEndpoint) throws {
        let address = try resolvedAddress(for: endpoint)
        var target = address
        var attempts = 0
        while true {
            let sent: Int = data.withUnsafeBytes { buffer -> Int in
                guard let base = buffer.baseAddress else { return 0 }
                return withUnsafePointer(to: &target) { pointer in
                    pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { socketAddress in
                        sendto(fd, base, buffer.count, 0,
                               socketAddress, socklen_t(MemoryLayout<sockaddr_in>.size))
                    }
                }
            }
            if sent == data.count { return }
            let code = errno
            if code == ENOBUFS || code == EAGAIN || code == EWOULDBLOCK {
                // 内核发送队列满：UDP 语义允许丢包，但连续丢弃会掩盖拥塞，
                // 这里重试一次并计数，避免把错误直接吞掉。
                attempts += 1
                if attempts < 2 {
                    usleep(500)
                    continue
                }
                lock.lock()
                sendBufferFullCount += 1
                lock.unlock()
                throw UDPSocketError.sendBufferFull
            }
            if code == EINTR { continue }
            throw UDPSocketError.systemCall("sendto", code)
        }
    }

    func closeSocket() {
        lock.lock()
        if closed {
            lock.unlock()
            return
        }
        closed = true
        let source = readSource
        readSource = nil
        handlers.removeAll()
        lock.unlock()
        source?.cancel()
    }

    private func drain() {
        var buffer = [UInt8](repeating: 0, count: 64 * 1024)
        while true {
            var source = sockaddr_in()
            var length = socklen_t(MemoryLayout<sockaddr_in>.size)
            let count: Int = buffer.withUnsafeMutableBytes { raw -> Int in
                guard let base = raw.baseAddress else { return 0 }
                return withUnsafeMutablePointer(to: &source) { pointer in
                    pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { socketAddress in
                        recvfrom(fd, base, raw.count, 0, socketAddress, &length)
                    }
                }
            }
            if count < 0 {
                let code = errno
                if code == EAGAIN || code == EWOULDBLOCK { return }
                if code == EINTR { continue }
                return
            }
            guard count > 0 else { continue }
            let datagram = Datagram(
                data: Data(buffer[0..<count]),
                source: TransportEndpoint(
                    host: Self.addressString(source.sin_addr),
                    port: UInt16(bigEndian: source.sin_port)
                )
            )
            lock.lock()
            let current = Array(handlers.values)
            lock.unlock()
            for handler in current {
                handler(datagram)
            }
        }
    }

    private func resolvedAddress(for endpoint: TransportEndpoint) throws -> sockaddr_in {
        guard endpoint.scheme == "udp" else {
            throw UDPSocketError.unsupportedScheme(endpoint.scheme)
        }

        var resolved = sockaddr_in()
        var isNumeric = true
        if inet_pton(AF_INET, endpoint.host, &resolved.sin_addr) != 1 {
            isNumeric = false
        }

        if isNumeric {
            resolved.sin_family = sa_family_t(AF_INET)
            resolved.sin_port = endpoint.port.bigEndian
            return resolved
        }

        lock.lock()
        let cached = addressCache[endpoint.host]
        lock.unlock()
        if var cached {
            cached.sin_port = endpoint.port.bigEndian
            return cached
        }

        guard var host = Self.resolveIPv4(endpoint.host) else {
            throw UDPSocketError.unresolvableHost(endpoint.host)
        }
        host.sin_port = endpoint.port.bigEndian
        lock.lock()
        addressCache[endpoint.host] = host
        lock.unlock()
        return host
    }

    /// `getaddrinfo` 是阻塞调用。UDP 发送路径在扩展里很热，因此只在首次
    /// 解析时付一次代价，之后走 `addressCache`。
    static func resolveIPv4(_ host: String) -> sockaddr_in? {
        var hints = addrinfo()
        hints.ai_family = AF_INET
        hints.ai_socktype = SOCK_DGRAM
        var result: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, nil, &hints, &result) == 0,
              let first = result else {
            return nil
        }
        defer { freeaddrinfo(result) }
        guard first.pointee.ai_addrlen == MemoryLayout<sockaddr_in>.size else { return nil }
        return first.pointee.ai_addr.withMemoryRebound(
            to: sockaddr_in.self,
            capacity: 1
        ) { $0.pointee }
    }

    private static func addressString(_ address: in_addr) -> String {
        var value = address
        var buffer = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
        guard inet_ntop(AF_INET, &value, &buffer, socklen_t(buffer.count)) != nil else {
            return "0.0.0.0"
        }
        return String(cString: buffer)
    }
}

enum UDPSocketError: Error, Equatable, CustomStringConvertible {
    case invalidBindHost(String)
    case systemCall(String, Int32)
    case unsupportedScheme(String)
    case unresolvableHost(String)
    case sendBufferFull

    var description: String {
        switch self {
        case .invalidBindHost(let host):
            return "invalid bind host \(host)"
        case .systemCall(let call, let code):
            return "\(call) failed: \(String(cString: strerror(code)))"
        case .unsupportedScheme(let scheme):
            return "unsupported endpoint scheme \(scheme)"
        case .unresolvableHost(let host):
            return "cannot resolve \(host)"
        case .sendBufferFull:
            return "udp send buffer full"
        }
    }
}
