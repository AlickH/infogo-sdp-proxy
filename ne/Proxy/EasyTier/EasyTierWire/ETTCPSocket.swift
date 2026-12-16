import Darwin
import Foundation

/// 官方 TCP 隧道帧：4 字节小端长度 + ZCPacket（16 字节 peer header + payload）。
///
/// 官方 `FramedReader` 的 `max_packet_size` 是 2000，超过会直接断链，所以
/// 发送端也按 2000 限制；MTU 1360 的 IP 包 + 头部远小于该值。
final class ETTCPSocket: @unchecked Sendable {
    static let maximumFrameLength = 2000

    private var descriptor: Int32
    private let writeLock = NSLock()
    private var closed = false

    /// 锁内快照当前 fd 并确认未关闭；上层 IO 一律经此入口，禁止直接读
    /// `descriptor`，避免 close 并发置 -1 / fd 被复用后的误读（ET19）。
    private func snapshotDescriptor() -> Int32? {
        writeLock.lock()
        defer { writeLock.unlock() }
        guard !closed, descriptor >= 0 else { return nil }
        return descriptor
    }

    /// 监听端口 0 时真实绑定的端口，GetIpList 要交换它。
    var localPort: UInt16 {
        guard let descriptor = snapshotDescriptor() else { return 0 }
        var address = sockaddr_storage()
        var length = socklen_t(MemoryLayout<sockaddr_storage>.size)
        let status = withUnsafeMutablePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                getsockname(descriptor, $0, &length)
            }
        }
        guard status == 0 else { return 0 }
        if address.ss_family == AF_INET {
            return withUnsafePointer(to: &address) { pointer in
                pointer.withMemoryRebound(to: sockaddr_in.self, capacity: 1) {
                    UInt16(bigEndian: $0.pointee.sin_port)
                }
            }
        }
        if address.ss_family == AF_INET6 {
            return withUnsafePointer(to: &address) { pointer in
                pointer.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) {
                    UInt16(bigEndian: $0.pointee.sin6_port)
                }
            }
        }
        return 0
    }

    init(descriptor: Int32) {
        self.descriptor = descriptor
        var noSigPipe: Int32 = 1
        setsockopt(descriptor, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))
        var noDelay: Int32 = 1
        setsockopt(descriptor, IPPROTO_TCP, TCP_NODELAY, &noDelay, socklen_t(MemoryLayout<Int32>.size))
    }

    deinit {
        close()
    }

    static func connect(host: String, port: UInt16, timeout: TimeInterval = 5) throws -> ETTCPSocket {
        let descriptor = try resolveAndConnect(host: host, port: port, timeout: timeout)
        return ETTCPSocket(descriptor: descriptor)
    }

    static func listen(host: String, port: UInt16) throws -> ETTCPSocket {
        var hints = addrinfo()
        hints.ai_family = AF_UNSPEC
        hints.ai_socktype = SOCK_STREAM
        hints.ai_flags = AI_PASSIVE
        var result: UnsafeMutablePointer<addrinfo>?
        let status = getaddrinfo(host.isEmpty ? nil : host, String(port), &hints, &result)
        guard status == 0, let first = result else {
            throw ETWireError.socketFailure("无法解析监听地址 \(host):\(port)")
        }
        defer { freeaddrinfo(result) }

        var lastError = "无可用地址"
        var candidate: UnsafeMutablePointer<addrinfo>? = first
        while let info = candidate {
            let descriptor = socket(info.pointee.ai_family, info.pointee.ai_socktype, info.pointee.ai_protocol)
            if descriptor >= 0 {
                var reuse: Int32 = 1
                setsockopt(descriptor, SOL_SOCKET, SO_REUSEADDR, &reuse, socklen_t(MemoryLayout<Int32>.size))
                if bind(descriptor, info.pointee.ai_addr, info.pointee.ai_addrlen) == 0,
                   Darwin.listen(descriptor, 16) == 0 {
                    return ETTCPSocket(descriptor: descriptor)
                }
                lastError = String(cString: strerror(errno))
                Darwin.close(descriptor)
            } else {
                lastError = String(cString: strerror(errno))
            }
            candidate = info.pointee.ai_next
        }
        throw ETWireError.socketFailure("监听 \(host):\(port) 失败：\(lastError)")
    }

    private static func resolveAndConnect(host: String, port: UInt16, timeout: TimeInterval) throws -> Int32 {
        var hints = addrinfo()
        hints.ai_family = AF_UNSPEC
        hints.ai_socktype = SOCK_STREAM
        var result: UnsafeMutablePointer<addrinfo>?
        let status = getaddrinfo(host, String(port), &hints, &result)
        guard status == 0, let first = result else {
            throw ETWireError.socketFailure("无法解析 \(host):\(port)")
        }
        defer { freeaddrinfo(result) }

        var lastError = "无可用地址"
        var candidate: UnsafeMutablePointer<addrinfo>? = first
        while let info = candidate {
            let descriptor = socket(info.pointee.ai_family, info.pointee.ai_socktype, info.pointee.ai_protocol)
            if descriptor < 0 {
                lastError = String(cString: strerror(errno))
                candidate = info.pointee.ai_next
                continue
            }
            var noSigPipe: Int32 = 1
            setsockopt(descriptor, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))
            if host != "127.0.0.1" && host != "::1" && host.lowercased() != "localhost" {
                _ = PhysicalPath.bind(descriptor, family: info.pointee.ai_family)
            }

            let flags = fcntl(descriptor, F_GETFL, 0)
            _ = fcntl(descriptor, F_SETFL, flags | O_NONBLOCK)
            let connectResult = Darwin.connect(descriptor, info.pointee.ai_addr, info.pointee.ai_addrlen)
            if connectResult == 0 {
                _ = fcntl(descriptor, F_SETFL, flags)
                return descriptor
            }
            guard errno == EINPROGRESS else {
                lastError = String(cString: strerror(errno))
                Darwin.close(descriptor)
                candidate = info.pointee.ai_next
                continue
            }
            var pfd = pollfd(fd: descriptor, events: Int16(POLLOUT | POLLIN), revents: 0)
            let timeoutMs = max(1, Int32(timeout * 1000))
            let pollResult = Darwin.poll(&pfd, 1, timeoutMs)
            if pollResult > 0 {
                var socketError: Int32 = 0
                var length = socklen_t(MemoryLayout<Int32>.size)
                getsockopt(descriptor, SOL_SOCKET, SO_ERROR, &socketError, &length)
                if socketError == 0 {
                    _ = fcntl(descriptor, F_SETFL, flags)
                    return descriptor
                }
                lastError = String(cString: strerror(socketError))
            } else if pollResult == 0 {
                lastError = "连接超时"
            } else {
                lastError = String(cString: strerror(errno))
            }
            Darwin.close(descriptor)
            candidate = info.pointee.ai_next
        }
        throw ETWireError.socketFailure("连接 \(host):\(port) 失败：\(lastError)")
    }

    func accept() throws -> ETTCPSocket {
        while true {
            guard let descriptor = snapshotDescriptor() else {
                throw ETWireError.connectionClosed
            }
            let client = Darwin.accept(descriptor, nil, nil)
            if client >= 0 {
                return ETTCPSocket(descriptor: client)
            }
            let code = errno
            if code == EINTR { continue }
            if code == EBADF { throw ETWireError.connectionClosed }
            throw ETWireError.socketFailure("accept 失败：\(String(cString: strerror(code)))")
        }
    }

    /// 设置接收超时（TCP STUN 发现用）；socket 已关闭时抛 connectionClosed。
    func setReceiveTimeout(_ interval: TimeInterval) throws {
        guard let descriptor = snapshotDescriptor() else {
            throw ETWireError.connectionClosed
        }
        var timeout = timeval(tv_sec: time_t(interval), tv_usec: suseconds_t((interval - TimeInterval(time_t(interval))) * 1_000_000))
        setsockopt(descriptor, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
    }

    /// 先读 4 字节长度，再读整个 ZCPacket。
    func readPacket() throws -> ETPacket {
        let lengthData = try readExactly(ETPeerHeader.size + 4)
        let bodyLength = Int(lengthData.etReadLE32(at: 0))
        guard bodyLength >= ETPeerHeader.size, bodyLength <= Self.maximumFrameLength else {
            throw ETWireError.malformedPacket("TCP 帧长度 \(bodyLength) 非法")
        }
        let body = lengthData.count > 4
            ? lengthData.subdata(in: 4..<lengthData.count)
            : Data()
        var full = body
        if full.count < bodyLength {
            full.append(try readExactly(bodyLength - full.count))
        }
        return try ETPacket.decode(full)
    }

    func writePacket(_ packet: ETPacket) throws {
        let body = packet.encode()
        guard body.count <= Self.maximumFrameLength else {
            throw ETWireError.malformedPacket("发送帧 \(body.count) 超过官方 2000 字节上限")
        }
        var framed = Data()
        framed.etAppendLE32(UInt32(body.count))
        framed.append(body)
        try write(framed)
    }

    /// 阻塞读最多 `maximum` 字节；对端关闭返回空 Data。WebSocket 的 HTTP
    /// 头/帧解析需要「有多少读多少」，不能像 TCP 隧道帧那样按长度死等。
    func readSome(maximum: Int) throws -> Data {
        var buffer = [UInt8](repeating: 0, count: maximum)
        while true {
            guard let descriptor = snapshotDescriptor() else {
                throw ETWireError.connectionClosed
            }
            let count = buffer.withUnsafeMutableBytes { pointer in
                recv(descriptor, pointer.baseAddress, pointer.count, 0)
            }
            if count < 0 {
                let code = errno
                if code == EINTR { continue }
                // EBADF 等错误一律按已关闭处理（close 并发时 fd 可能已被回收）。
                throw ETWireError.connectionClosed
            }
            if count == 0 { return Data() }
            return Data(buffer.prefix(count))
        }
    }

    func readExactly(_ count: Int) throws -> Data {
        var buffer = Data()
        buffer.reserveCapacity(count)
        while buffer.count < count {
            guard let descriptor = snapshotDescriptor() else {
                throw ETWireError.connectionClosed
            }
            var chunk = [UInt8](repeating: 0, count: count - buffer.count)
            let readCount = chunk.withUnsafeMutableBytes { pointer in
                recv(descriptor, pointer.baseAddress, pointer.count, 0)
            }
            if readCount < 0 {
                let code = errno
                if code == EINTR { continue }
                throw ETWireError.connectionClosed
            }
            if readCount == 0 {
                throw ETWireError.connectionClosed
            }
            buffer.append(contentsOf: chunk.prefix(readCount))
        }
        return buffer
    }

    func write(_ data: Data) throws {
        writeLock.lock()
        defer { writeLock.unlock() }
        guard !closed else { throw ETWireError.connectionClosed }
        var sent = 0
        while sent < data.count {
            let result = data.withUnsafeBytes { pointer -> Int in
                guard let base = pointer.baseAddress else { return 0 }
                return send(descriptor, base + sent, data.count - sent, 0)
            }
            if result < 0 {
                let code = errno
                if code == EINTR { continue }
                // EBADF 等错误一律按已关闭处理。
                throw ETWireError.connectionClosed
            }
            sent += result
        }
    }

    func close() {
        writeLock.lock()
        defer { writeLock.unlock() }
        guard !closed else { return }
        closed = true
        Darwin.shutdown(descriptor, SHUT_RDWR)
        Darwin.close(descriptor)
        descriptor = -1
    }

    private static func fdZero(_ set: inout fd_set) {
        withUnsafeMutablePointer(to: &set) { pointer in
            pointer.withMemoryRebound(to: UInt8.self, capacity: MemoryLayout<fd_set>.size) { bytes in
                for index in 0..<MemoryLayout<fd_set>.size {
                    bytes[index] = 0
                }
            }
        }
    }

    private static func fdSet(_ value: Int32, _ set: inout fd_set) {
        let offset = Int(value) / 32
        let bit = Int32(1) << (value % 32)
        withUnsafeMutablePointer(to: &set.fds_bits) { pointer in
            pointer.withMemoryRebound(to: Int32.self, capacity: 32) { bits in
                bits[offset] |= bit
            }
        }
    }
}
