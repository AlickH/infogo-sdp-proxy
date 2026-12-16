import Darwin
import Foundation

/// 官方 UDP 隧道（`easytier/src/tunnel/udp.rs`）。
///
/// 每个 UDP 数据报：
/// ```
/// 8 字节 tunnel header（小端）：
///   conn_id u32 | msg_type u8 | padding u8 | len u16
/// 然后是 ZCPacket（16 字节 PeerManagerHeader + payload，len 字段 = 这部分长度）
/// ```
/// 建连：客户端发 `Syn`（8 字节 magic），服务端回 `Sack`（同 conn_id、同 magic），
/// 之后双方发送 `Data`。官方 UDP 不做额外分片，单包上限 2000 字节；MTU 1380 的
/// IP 包 + EasyTier/隧道头仍在范围内。心跳复用 PeerConn 的 Ping/Pong。
private enum ETUDPPacketType: UInt8 {
    case syn = 1
    case sack = 2
    case data = 3
    case holePunch = 5
    case v4HolePunch = 6
}

private let etUDPHeaderSize = 8
private let etUDPMaxPacketSize = 2000
private let etUDPReceiveBufferSize = 4096
private let etUDPQueueLimit = 128

private struct ETUDPPeerKey: Hashable {
    var address: String
    var connID: UInt32
}

private func etUDPHeader(connID: UInt32, type: ETUDPPacketType, length: UInt16) -> Data {
    var data = Data()
    data.etAppendLE32(connID)
    data.append(type.rawValue)
    data.append(0)
    data.etAppendLE16(length)
    return data
}

func etUDPSocketAddressLength(_ storage: sockaddr_storage) -> socklen_t {
    storage.ss_family == AF_INET6
        ? socklen_t(MemoryLayout<sockaddr_in6>.size)
        : socklen_t(MemoryLayout<sockaddr_in>.size)
}

func etUDPSocketAddressString(_ storage: sockaddr_storage) -> String {
    var address = storage
    var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
    var service = [CChar](repeating: 0, count: Int(NI_MAXSERV))
    let status = withUnsafePointer(to: &address) { pointer in
        pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            getnameinfo(
                $0,
                etUDPSocketAddressLength(storage),
                &host, socklen_t(host.count),
                &service, socklen_t(service.count),
                NI_NUMERICHOST | NI_NUMERICSERV
            )
        }
    }
    guard status == 0 else { return "unknown" }
    let hostText = String(cString: host)
    let serviceText = String(cString: service)
    return hostText.contains(":") ? "[\(hostText)]:\(serviceText)" : "\(hostText):\(serviceText)"
}

func etUDPSend(
    descriptor: Int32,
    data: Data,
    address: sockaddr_storage
) -> Bool {
    var target = address
    let sent = withUnsafePointer(to: &target) { pointer in
        pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            sendto(descriptor, (data as NSData).bytes, data.count, 0, $0,
                   etUDPSocketAddressLength(address))
        }
    }
    return sent == data.count
}

func etUDPResolve(host: String, port: UInt16, passive: Bool) throws -> sockaddr_storage {
    var hints = addrinfo()
    hints.ai_family = AF_UNSPEC
    hints.ai_socktype = SOCK_DGRAM
    hints.ai_protocol = IPPROTO_UDP
    if passive { hints.ai_flags = AI_PASSIVE }
    var result: UnsafeMutablePointer<addrinfo>?
    let status = getaddrinfo(
        passive && host.isEmpty ? nil : host,
        String(port),
        &hints,
        &result
    )
    guard status == 0, let first = result else {
        throw ETWireError.socketFailure("无法解析 UDP 地址 \(host):\(port)")
    }
    defer { freeaddrinfo(result) }
    guard first.pointee.ai_addrlen <= MemoryLayout<sockaddr_storage>.size else {
        throw ETWireError.socketFailure("UDP 地址过长 \(host):\(port)")
    }
    var storage = sockaddr_storage()
    withUnsafeMutableBytes(of: &storage) { destination in
        destination.copyMemory(from: UnsafeRawBufferPointer(
            start: first.pointee.ai_addr,
            count: Int(first.pointee.ai_addrlen)
        ))
    }
    return storage
}

private func etUDPIsLoopback(_ address: sockaddr_storage) -> Bool {
    var copy = address
    if Int32(address.ss_family) == AF_INET {
        return withUnsafePointer(to: &copy) {
            $0.withMemoryRebound(to: sockaddr_in.self, capacity: 1) {
                (UInt32(bigEndian: $0.pointee.sin_addr.s_addr) >> 24) == 127
            }
        }
    }
    if Int32(address.ss_family) == AF_INET6 {
        return withUnsafePointer(to: &copy) {
            $0.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) {
                var addr = $0.pointee.sin6_addr
                return withUnsafeBytes(of: &addr) { raw in
                    raw.prefix(15).allSatisfy { $0 == 0 } && raw[15] == 1
                }
            }
        }
    }
    return false
}

func etUDPOpenSocket(address: sockaddr_storage) throws -> Int32 {
    let descriptor = socket(Int32(address.ss_family), SOCK_DGRAM, IPPROTO_UDP)
    guard descriptor >= 0 else {
        throw ETWireError.socketFailure("创建 UDP socket 失败：\(String(cString: strerror(errno)))")
    }
    if !etUDPIsLoopback(address) {
        _ = PhysicalPath.bind(descriptor, family: Int32(address.ss_family))
    }
    var bufferSize: Int32 = 1 << 20
    setsockopt(descriptor, SOL_SOCKET, SO_RCVBUF, &bufferSize,
               socklen_t(MemoryLayout<Int32>.size))
    // 让监听/读线程每 1 秒醒一次，close() 后能退出。
    var timeout = timeval(tv_sec: 1, tv_usec: 0)
    setsockopt(descriptor, SOL_SOCKET, SO_RCVTIMEO, &timeout,
               socklen_t(MemoryLayout<timeval>.size))
    return descriptor
}

/// 阻塞队列：TCP 的 readPacket 直接阻塞在 socket 上，UDP 需要按 conn_id 从
/// 共享 socket 解复用后交给各自连接，因此用队列模拟“按连接读”。
final class ETUDPPacketQueue {
    private let condition = NSCondition()
    private var items: [Data] = []
    private var closed = false

    func push(_ item: Data) {
        condition.lock()
        if !closed && items.count < etUDPQueueLimit {
            items.append(item)
            condition.signal()
        }
        condition.unlock()
    }

    func pop() throws -> Data {
        condition.lock()
        while items.isEmpty && !closed {
            condition.wait()
        }
        if !items.isEmpty {
            let item = items.removeFirst()
            condition.unlock()
            return item
        }
        condition.unlock()
        throw ETWireError.connectionClosed
    }

    func close() {
        condition.lock()
        closed = true
        condition.broadcast()
        condition.unlock()
    }
}

/// 一条 UDP 隧道连接。监听侧由 `ETUDPListener` 解复用后 push；拨号侧自己读
/// socket。两者对上层都是 `ETWireTunnel`。
final class ETUDPConnection: ETWireTunnel, @unchecked Sendable {
    let connID: UInt32
    let remoteDescription: String
    var tunnelType: String { "udp" }

    private let descriptor: Int32
    private let ownsSocket: Bool
    private let remoteAddress: sockaddr_storage
    private let queue = ETUDPPacketQueue()
    private let sendLock = NSLock()
    private let stateLock = NSLock()
    private var closed = false
    private weak var listener: ETUDPListener?

    fileprivate init(
        descriptor: Int32,
        connID: UInt32,
        remoteAddress: sockaddr_storage,
        remoteDescription: String,
        ownsSocket: Bool,
        listener: ETUDPListener?
    ) {
        self.descriptor = descriptor
        self.connID = connID
        self.remoteAddress = remoteAddress
        self.remoteDescription = remoteDescription
        self.ownsSocket = ownsSocket
        self.listener = listener
    }

    deinit {
        close()
    }

    /// 客户端建连：Syn → Sack，然后进入数据阶段。
    static func connect(
        host: String,
        port: UInt16,
        timeout: TimeInterval = 5
    ) throws -> ETUDPConnection {
        let remote = try etUDPResolve(host: host, port: port, passive: false)
        let descriptor = try etUDPOpenSocket(address: remote)
        let connID = UInt32.random(in: 1...UInt32.max)
        let magic = UInt64.random(in: 1...UInt64.max)
        var syn = etUDPHeader(connID: connID, type: .syn, length: 8)
        syn.append(contentsOf: withUnsafeBytes(of: magic.littleEndian) { Array($0) })
        guard etUDPSend(descriptor: descriptor, data: syn, address: remote) else {
            Darwin.close(descriptor)
            throw ETWireError.socketFailure("UDP Syn 发送失败")
        }

        var handshakeTimeout = timeval(tv_sec: 0, tv_usec: 500_000)
        setsockopt(descriptor, SOL_SOCKET, SO_RCVTIMEO, &handshakeTimeout,
                   socklen_t(MemoryLayout<timeval>.size))
        let deadline = Date().addingTimeInterval(timeout)
        var lastSynAt = Date()
        var buffer = [UInt8](repeating: 0, count: etUDPReceiveBufferSize)
        while Date() < deadline {
            var sender = sockaddr_storage()
            var senderLength = socklen_t(MemoryLayout<sockaddr_storage>.size)
            let count = withUnsafeMutablePointer(to: &sender) { pointer in
                pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    recvfrom(descriptor, &buffer, buffer.count, 0, $0, &senderLength)
                }
            }
            if count < 0 {
                if errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK {
                    // 对齐官方 tunnel/udp.rs：每 500ms 重传 Syn，避免单次丢包导致 5s 超时
                    let now = Date()
                    if now.timeIntervalSince(lastSynAt) >= 0.5 && now < deadline {
                        _ = etUDPSend(descriptor: descriptor, data: syn, address: remote)
                        lastSynAt = now
                    }
                    continue
                }
                Darwin.close(descriptor)
                throw ETWireError.socketFailure(
                    "UDP 等待 Sack 失败：\(String(cString: strerror(errno)))"
                )
            }
            guard count >= etUDPHeaderSize else { continue }
            let data = Data(buffer[0..<count])
            let receivedConnID = data.etReadLE32(at: 0)
            let type = data[data.startIndex + 4]
            let payload = data.subdata(in: (data.startIndex + etUDPHeaderSize)..<data.endIndex)
            guard receivedConnID == connID,
                  type == ETUDPPacketType.sack.rawValue,
                  payload.count == 8,
                  payload.etReadLE64(at: 0) == magic else {
                continue
            }
            var readTimeout = timeval(tv_sec: 1, tv_usec: 0)
            setsockopt(descriptor, SOL_SOCKET, SO_RCVTIMEO, &readTimeout,
                       socklen_t(MemoryLayout<timeval>.size))
            let connection = ETUDPConnection(
                descriptor: descriptor,
                connID: connID,
                remoteAddress: remote,
                remoteDescription: "udp://\(host):\(port)",
                ownsSocket: true,
                listener: nil
            )
            connection.startReader()
            return connection
        }
        Darwin.close(descriptor)
        throw ETWireError.timeout
    }

    private func startReader() {
        let thread = Thread { [weak self] in
            self?.readLoop()
        }
        thread.name = "et-udp-read-\(connID)"
        thread.start()
    }

    private func readLoop() {
        var buffer = [UInt8](repeating: 0, count: etUDPReceiveBufferSize)
        while !isClosed {
            var sender = sockaddr_storage()
            var senderLength = socklen_t(MemoryLayout<sockaddr_storage>.size)
            let count = withUnsafeMutablePointer(to: &sender) { pointer in
                pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    recvfrom(descriptor, &buffer, buffer.count, 0, $0, &senderLength)
                }
            }
            if count < 0 {
                if errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK { continue }
                break
            }
            guard count > etUDPHeaderSize else { continue }
            let data = Data(buffer[0..<count])
            guard data.etReadLE32(at: 0) == connID,
                  data[data.startIndex + 4] == ETUDPPacketType.data.rawValue else {
                continue
            }
            let declaredLength = Int(data.etReadLE16(at: 6))
            let payload = data.subdata(in: (data.startIndex + etUDPHeaderSize)..<data.endIndex)
            guard payload.count == declaredLength else { continue }
            queue.push(payload)
        }
        queue.close()
    }

    fileprivate func enqueue(_ payload: Data) {
        queue.push(payload)
    }

    func readPacket() throws -> ETPacket {
        let payload = try queue.pop()
        return try ETPacket.decode(payload)
    }

    func writePacket(_ packet: ETPacket) throws {
        let body = packet.encode()
        guard body.count <= etUDPMaxPacketSize else {
            throw ETWireError.malformedPacket("UDP 包 \(body.count) 超过官方 2000 字节上限")
        }
        var datagram = etUDPHeader(connID: connID, type: .data, length: UInt16(body.count))
        datagram.append(body)
        sendLock.lock()
        defer { sendLock.unlock() }
        guard !isClosed else { throw ETWireError.connectionClosed }
        guard etUDPSend(descriptor: descriptor, data: datagram, address: remoteAddress) else {
            throw ETWireError.socketFailure("UDP 发送失败")
        }
    }

    private var isClosed: Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        return closed
    }

    func close() {
        stateLock.lock()
        if closed {
            stateLock.unlock()
            return
        }
        closed = true
        stateLock.unlock()
        queue.close()
        listener?.remove(connection: self)
        if ownsSocket {
            Darwin.close(descriptor)
        }
    }
}

/// UDP 监听：单个 socket 上按 (远端地址, conn_id) 解复用出多条连接。
final class ETUDPListener: @unchecked Sendable {
    private let descriptor: Int32
    private let localDescription: String
    /// 端口 0 时真实绑定的端口，GetIpList 要交换它。
    let localPort: UInt16
    private let stateLock = NSLock()
    private var connections: [ETUDPPeerKey: ETUDPConnection] = [:]
    private var closed = false
    private let acceptCondition = NSCondition()
    private var pending: [ETUDPConnection] = []

    init(host: String, port: UInt16) throws {
        let address = try etUDPResolve(host: host, port: port, passive: true)
        let fd = try etUDPOpenSocket(address: address)
        descriptor = fd
        localDescription = "udp://\(host):\(port)"
        var reuse: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse,
                   socklen_t(MemoryLayout<Int32>.size))
        var bindAddress = address
        let status = withUnsafePointer(to: &bindAddress) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(fd, $0, etUDPSocketAddressLength(address))
            }
        }
        guard status == 0 else {
            Darwin.close(fd)
            throw ETWireError.socketFailure(
                "UDP 监听 \(host):\(port) 失败：\(String(cString: strerror(errno)))"
            )
        }
        var bound = sockaddr_storage()
        var boundLength = socklen_t(MemoryLayout<sockaddr_storage>.size)
        let nameStatus = withUnsafeMutablePointer(to: &bound) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                getsockname(fd, $0, &boundLength)
            }
        }
        if nameStatus == 0, bound.ss_family == AF_INET {
            localPort = withUnsafePointer(to: &bound) { pointer in
                pointer.withMemoryRebound(to: sockaddr_in.self, capacity: 1) {
                    UInt16(bigEndian: $0.pointee.sin_port)
                }
            }
        } else if nameStatus == 0, bound.ss_family == AF_INET6 {
            localPort = withUnsafePointer(to: &bound) { pointer in
                pointer.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) {
                    UInt16(bigEndian: $0.pointee.sin6_port)
                }
            }
        } else {
            localPort = port
        }
    }

    func start() {
        let thread = Thread { [weak self] in
            self?.readLoop()
        }
        thread.name = "et-udp-listen"
        thread.start()
    }

    func accept() throws -> ETUDPConnection {
        acceptCondition.lock()
        while pending.isEmpty && !isClosed {
            acceptCondition.wait()
        }
        if !pending.isEmpty {
            let connection = pending.removeFirst()
            acceptCondition.unlock()
            return connection
        }
        acceptCondition.unlock()
        throw ETWireError.connectionClosed
    }

    func remove(connection: ETUDPConnection) {
        stateLock.lock()
        connections = connections.filter { $0.value !== connection }
        stateLock.unlock()
    }

    private func readLoop() {
        var buffer = [UInt8](repeating: 0, count: etUDPReceiveBufferSize)
        while !isClosed {
            var sender = sockaddr_storage()
            var senderLength = socklen_t(MemoryLayout<sockaddr_storage>.size)
            let count = withUnsafeMutablePointer(to: &sender) { pointer in
                pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    recvfrom(descriptor, &buffer, buffer.count, 0, $0, &senderLength)
                }
            }
            if count <= etUDPHeaderSize {
                if count < 0, errno != EINTR, errno != EAGAIN, errno != EWOULDBLOCK {
                    break
                }
                continue
            }
            let data = Data(buffer[0..<count])
            let connID = data.etReadLE32(at: 0)
            let type = data[data.startIndex + 4]
            let declaredLength = Int(data.etReadLE16(at: 6))
            let payload = data.subdata(in: (data.startIndex + etUDPHeaderSize)..<data.endIndex)
            guard payload.count == declaredLength else { continue }

            switch type {
            case ETUDPPacketType.syn.rawValue:
                guard payload.count == 8 else { continue }
                let key = ETUDPPeerKey(
                    address: etUDPSocketAddressString(sender),
                    connID: connID
                )
                stateLock.lock()
                let existing = connections[key]
                stateLock.unlock()
                if existing != nil {
                    // 重复 Syn：Sack 可能已丢，重发 Sack 但不新建连接。
                    var sack = etUDPHeader(connID: connID, type: .sack, length: 8)
                    sack.append(payload)
                    _ = etUDPSend(descriptor: descriptor, data: sack, address: sender)
                    continue
                }
                var sack = etUDPHeader(connID: connID, type: .sack, length: 8)
                sack.append(payload)
                _ = etUDPSend(descriptor: descriptor, data: sack, address: sender)
                let connection = ETUDPConnection(
                    descriptor: descriptor,
                    connID: connID,
                    remoteAddress: sender,
                    remoteDescription: "udp://\(etUDPSocketAddressString(sender))",
                    ownsSocket: false,
                    listener: self
                )
                stateLock.lock()
                connections[key] = connection
                stateLock.unlock()
                acceptCondition.lock()
                pending.append(connection)
                acceptCondition.broadcast()
                acceptCondition.unlock()

            case ETUDPPacketType.data.rawValue:
                let key = ETUDPPeerKey(
                    address: etUDPSocketAddressString(sender),
                    connID: connID
                )
                stateLock.lock()
                let connection = connections[key]
                stateLock.unlock()
                connection?.enqueue(payload)

            case ETUDPPacketType.v4HolePunch.rawValue:
                // 官方直连连接器从 loopback 发来 V4HolePunch：要求本监听端口
                // 向 body 里的地址发一个打洞包，从而打开本机的 NAT 映射。
                guard etUDPSocketAddressString(sender).hasPrefix("127.0.0.1:"),
                      payload.count == 6 else { continue }
                let targetHost = [UInt8](payload.prefix(4)).map(String.init)
                    .joined(separator: ".")
                let targetPort = payload.etReadLE16(at: 4)
                let target = try? etUDPResolve(host: targetHost, port: targetPort, passive: false)
                if let target {
                    var holePunch = etUDPHeader(connID: 1, type: .holePunch, length: 32)
                    holePunch.append(Data((0..<32).map { _ in UInt8.random(in: 0...255) }))
                    _ = etUDPSend(descriptor: descriptor, data: holePunch, address: target)
                }

            default:
                break
            }
        }
        close()
    }

    private var isClosed: Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        return closed
    }

    func close() {
        stateLock.lock()
        if closed {
            stateLock.unlock()
            return
        }
        closed = true
        let current = Array(connections.values)
        connections.removeAll()
        stateLock.unlock()
        acceptCondition.lock()
        acceptCondition.broadcast()
        acceptCondition.unlock()
        Darwin.close(descriptor)
        for connection in current {
            connection.close()
        }
    }
}

extension Data {
    func etReadLE64(at offset: Int) -> UInt64 {
        var value: UInt64 = 0
        for index in 0..<8 {
            value |= UInt64(self[startIndex + offset + index]) << (8 * UInt64(index))
        }
        return value
    }

    func etReadLE16(at offset: Int) -> UInt16 {
        let index = startIndex + offset
        return UInt16(self[index]) | (UInt16(self[index + 1]) << 8)
    }
}
