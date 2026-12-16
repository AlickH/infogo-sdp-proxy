import Darwin
import Foundation

/// EasyTier `wg://` 传输：把 WireGuard（`ETWGSession`）套在 EasyTier 的
/// ZCPacket 语义上。
///
/// 官方 `tunnel/wireguard.rs` 的内部模式（`WgType::InternalUse`）在 WG 数据报
/// 里塞的是一个 **假 IPv4 头 + 完整 ZCPacket**：
/// ```
/// IPv4(20B, 0x45, total_len = 20 + 16 + payload, TTL=64, proto=0, src/dst=0.0.0.0)
/// PeerManagerHeader(16B) + payload
/// ```
/// 发送前 `fill_ip_header` 只填总长度；接收时 boringtun 用 IPv4 总长度截断，
/// 官方再 `remove_ip_header` 把 20 字节剥掉。这里逐字节对齐：
///   - `wrap` 生成同样的假头（总长度取实际 buffer 长度，不是 header.len，
///     legacy 加密会把 28 字节 AEAD 尾追加在 payload 后面）；
///   - `unwrap` 只信 IPv4 总长度，与 `ETPacket.decode` 的“整段都是 payload”
///     约定一致。
final class ETWGTunnel: ETWireTunnel, @unchecked Sendable {
    var tunnelType: String { "wg" }

    let remoteDescription: String

    private let session: ETWGSession
    private let sendDatagram: (Data) -> Bool
    /// 拨号侧自带的 UDP fd；监听侧为 nil（共用 listener 的 fd）。
    private let descriptor: Int32?
    private let queue = ETUDPPacketQueue()
    private let stateLock = NSLock()
    private var closed = false
    private var routineStarted = false
    private var receiveStarted = false
    /// 监听侧：第一个可解密数据到达时把隧道交给 accept 队列（只触发一次）。
    var onFirstTunnelData: (() -> Void)?

    init(
        session: ETWGSession,
        descriptor: Int32?,
        remoteDescription: String,
        sendDatagram: @escaping (Data) -> Bool
    ) {
        self.session = session
        self.descriptor = descriptor
        self.remoteDescription = remoteDescription
        self.sendDatagram = sendDatagram
    }

    // MARK: - 拨号

    /// 拨号并完成一次 WireGuard 握手。超时视为对端没有 `wg://` 监听。
    static func connect(
        host: String,
        port: UInt16,
        networkName: String,
        networkSecret: String,
        timeout: TimeInterval = 8,
        log: @escaping (String) -> Void
    ) throws -> ETWGTunnel {
        let remote = try etUDPResolve(host: host, port: port, passive: false)
        let descriptor = try etUDPOpenSocket(address: remote)
        guard etUDPConnect(descriptor, address: remote) else {
            let message = String(cString: strerror(errno))
            Darwin.close(descriptor)
            throw ETWireError.socketFailure("wg connect 失败（\(host):\(port)）：\(message)")
        }
        let keys = ETWGKeys.fromNetworkIdentity(name: networkName, secret: networkSecret)
        let session = ETWGSession(keys: keys, log: log)
        let remoteDescription = "wg://\(host):\(port)"
        let tunnel = ETWGTunnel(
            session: session,
            descriptor: descriptor,
            remoteDescription: remoteDescription,
            sendDatagram: { data in etUDPSendConnected(descriptor, data: data) }
        )

        guard let initiation = session.startHandshake() else {
            tunnel.close()
            throw ETWireError.socketFailure("wg 握手发起失败")
        }
        guard tunnel.sendDatagram(initiation) else {
            tunnel.close()
            throw ETWireError.socketFailure("wg 握手包发送失败（\(remoteDescription)）")
        }

        let deadline = Date().addingTimeInterval(timeout)
        var buffer = [UInt8](repeating: 0, count: ETWGSession.maximumDatagramSize)
        while !session.isEstablished {
            if Date() > deadline {
                tunnel.close()
                throw ETWireError.socketFailure("wg 握手超时（\(remoteDescription)）")
            }
            let received = buffer.withUnsafeMutableBytes { pointer in
                recv(descriptor, pointer.baseAddress, pointer.count, 0)
            }
            if received <= 0 {
                if errno == EAGAIN || errno == EWOULDBLOCK {
                    continue
                }
                tunnel.close()
                throw ETWireError.socketFailure("wg 接收握手响应失败（\(remoteDescription)）")
            }
            tunnel.receiveDatagram(Data(buffer[0..<received]))
        }
        tunnel.start()
        return tunnel
    }

    /// 监听侧创建后调用：启动握手计时器线程。
    func start() {
        stateLock.lock()
        defer { stateLock.unlock() }
        guard !closed else { return }
        if !routineStarted {
            routineStarted = true
            let thread = Thread { [weak self] in self?.routineLoop() }
            thread.name = "et-wg-routine"
            thread.start()
        }
        if !receiveStarted, let descriptor {
            receiveStarted = true
            let thread = Thread { [weak self] in self?.receiveLoop(descriptor: descriptor) }
            thread.name = "et-wg-receive"
            thread.start()
        }
    }

    // MARK: - ETWireTunnel

    func readPacket() throws -> ETPacket {
        let ipPacket = try queue.pop()
        return try ETPacket.decode(try Self.unwrapIPPacket(ipPacket))
    }

    func writePacket(_ packet: ETPacket) throws {
        let body = packet.encode()
        guard 20 + body.count + 32 <= ETWGSession.maximumDatagramSize else {
            throw ETWireError.malformedPacket("wg 帧过大：\(body.count)")
        }
        let frame = Self.wrapIPPacket(body)
        let datagrams = session.encapsulate(frame)
        for datagram in datagrams {
            guard sendDatagram(datagram) else {
                throw ETWireError.socketFailure("wg 数据报发送失败（\(remoteDescription)）")
            }
        }
    }

    func close() {
        stateLock.lock()
        if closed {
            stateLock.unlock()
            return
        }
        closed = true
        let descriptorToClose = receiveStarted ? descriptor : nil
        stateLock.unlock()
        session.close()
        queue.close()
        if let descriptorToClose {
            Darwin.close(descriptorToClose)
        } else if let descriptor, !receiveStarted {
            // 握手阶段失败：接收线程还没接管 fd。
            Darwin.close(descriptor)
        }
    }

    var isClosed: Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        return closed
    }

    // MARK: - 收包

    /// 处理一个来自对端的 UDP 数据报：需要回的就地发出去，解出的 IP 包入队。
    func receiveDatagram(_ datagram: Data) {
        let outputs = session.receive(datagram)
        for output in outputs {
            switch output {
            case .network(let reply):
                _ = sendDatagram(reply)
            case .tunnel(let ipPacket):
                queue.push(ipPacket)
                if let callback = onFirstTunnelData {
                    onFirstTunnelData = nil
                    callback()
                }
            }
        }
    }

    private func receiveLoop(descriptor: Int32) {
        var buffer = [UInt8](repeating: 0, count: ETWGSession.maximumDatagramSize)
        while !isClosed {
            let received = buffer.withUnsafeMutableBytes { pointer in
                recv(descriptor, pointer.baseAddress, pointer.count, 0)
            }
            if received <= 0 {
                if errno == EAGAIN || errno == EWOULDBLOCK {
                    continue
                }
                break
            }
            receiveDatagram(Data(buffer[0..<received]))
        }
        close()
    }

    private func routineLoop() {
        while !isClosed {
            for datagram in session.updateTimers() {
                _ = sendDatagram(datagram)
            }
            Thread.sleep(forTimeInterval: 0.25)
        }
    }

    // MARK: - 假 IPv4 头

    static func wrapIPPacket(_ zcPacket: Data) -> Data {
        let total = 20 + zcPacket.count
        var header = Data(capacity: total)
        header.append(0x45)
        header.append(0)
        header.append(UInt8((total >> 8) & 0xFF))
        header.append(UInt8(total & 0xFF))
        // ID、flags/fragment、TTL=64、proto=0、checksum=0。
        header.append(contentsOf: [0, 0, 0, 0, 64, 0, 0, 0])
        // src/dst 都是 0.0.0.0。
        header.append(Data(repeating: 0, count: 8))
        header.append(zcPacket)
        return header
    }

    static func unwrapIPPacket(_ ipPacket: Data) throws -> Data {
        guard ipPacket.count >= 20 else {
            throw ETWireError.malformedPacket("wg IP 包过短：\(ipPacket.count)")
        }
        let base = ipPacket.startIndex
        let version = ipPacket[base] >> 4
        if version == 4 {
            let total = Int(ipPacket[base + 2]) << 8 | Int(ipPacket[base + 3])
            guard total >= 20, total <= ipPacket.count else {
                throw ETWireError.malformedPacket("wg IPv4 长度非法：\(total)")
            }
            return ipPacket.subdata(in: base + 20..<base + total)
        }
        if version == 6 {
            guard ipPacket.count >= 40 else {
                throw ETWireError.malformedPacket("wg IPv6 包过短：\(ipPacket.count)")
            }
            let total = Int(ipPacket[base + 4]) << 8 | Int(ipPacket[base + 5])
            guard total >= 40, total <= ipPacket.count else {
                throw ETWireError.malformedPacket("wg IPv6 长度非法：\(total)")
            }
            return ipPacket.subdata(in: base + 40..<base + total)
        }
        throw ETWireError.malformedPacket("wg 未知 IP 版本：\(version)")
    }
}

/// `wg://` 监听器：一个 UDP 端口，按远端地址解复用出多条 WireGuard 隧道。
///
/// 官方 `WgTunnelListener` 也是这样：`wg_peer_map: SocketAddr -> WgPeer`，
/// 新地址的第一个 UDP 数据报就建一条 `WgPeer` 并把 tunnel 交给 accept。
final class ETWireGuardListener: @unchecked Sendable {
    let scheme = "wg"
    let localPort: UInt16

    private let descriptor: Int32
    private let keys: ETWGKeys
    private let log: (String) -> Void
    private let accepted = ETWGTunnelQueue()
    private let lock = NSLock()
    private var sessions: [String: ETWGTunnel] = [:]
    private var lastActivity: [String: Date] = [:]
    private var closed = false
    private var thread: Thread?

    init(
        host: String,
        port: UInt16,
        networkName: String,
        networkSecret: String,
        log: @escaping (String) -> Void
    ) throws {
        let address = try etUDPResolve(host: host, port: port, passive: true)
        let descriptor = try etUDPOpenSocket(address: address)
        var bindAddress = address
        let status = withUnsafePointer(to: &bindAddress) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(descriptor, $0, etUDPSocketAddressLength(address))
            }
        }
        guard status == 0 else {
            let message = String(cString: strerror(errno))
            Darwin.close(descriptor)
            throw ETWireError.socketFailure("wg 监听 \(host):\(port) 失败：\(message)")
        }
        var local = sockaddr_storage()
        var length = socklen_t(MemoryLayout<sockaddr_storage>.size)
        withUnsafeMutablePointer(to: &local) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                _ = getsockname(descriptor, $0, &length)
            }
        }
        self.descriptor = descriptor
        self.localPort = etUDPSocketPort(local)
        self.keys = ETWGKeys.fromNetworkIdentity(name: networkName, secret: networkSecret)
        self.log = log
    }

    func start() {
        let thread = Thread { [weak self] in self?.receiveLoop() }
        thread.name = "et-wg-listen-\(localPort)"
        self.thread = thread
        thread.start()
    }

    func accept() throws -> ETWGTunnel {
        try accepted.pop()
    }

    func close() {
        lock.lock()
        if closed {
            lock.unlock()
            return
        }
        closed = true
        let current = sessions
        sessions.removeAll()
        lock.unlock()
        accepted.close()
        for tunnel in current.values { tunnel.close() }
        shutdown(descriptor, SHUT_RDWR)
        Darwin.close(descriptor)
    }

    private func receiveLoop() {
        var buffer = [UInt8](repeating: 0, count: ETWGSession.maximumDatagramSize)
        var storage = sockaddr_storage()
        var addressLength = socklen_t(MemoryLayout<sockaddr_storage>.size)
        var lastSweep = Date()
        while true {
            lock.lock()
            let stopped = closed
            lock.unlock()
            if stopped { break }

            addressLength = socklen_t(MemoryLayout<sockaddr_storage>.size)
            let received = buffer.withUnsafeMutableBytes { pointer in
                withUnsafeMutablePointer(to: &storage) { addressPointer in
                    addressPointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                        recvfrom(descriptor, pointer.baseAddress, pointer.count, 0, $0,
                                 &addressLength)
                    }
                }
            }
            if received <= 0 {
                if errno == EAGAIN || errno == EWOULDBLOCK {
                    sweepIdleSessions(&lastSweep)
                    continue
                }
                break
            }
            let key = etUDPSocketAddressString(storage)
            let datagram = Data(buffer[0..<received])
            guard let tunnel = session(for: key, address: storage) else { break }
            tunnel.receiveDatagram(datagram)
            lock.lock()
            lastActivity[key] = Date()
            lock.unlock()
            sweepIdleSessions(&lastSweep)
        }
        close()
    }

    private func session(for key: String, address: sockaddr_storage) -> ETWGTunnel? {
        lock.lock()
        guard !closed else {
            lock.unlock()
            return nil
        }
        if let existing = sessions[key], !existing.isClosed {
            lock.unlock()
            return existing
        }
        let session = ETWGSession(keys: keys, log: log)
        let remoteDescription = "wg://\(key)"
        let target = address
        let tunnel = ETWGTunnel(
            session: session,
            descriptor: nil,
            remoteDescription: remoteDescription,
            sendDatagram: { [weak self] data in
                guard let self else { return false }
                return etUDPSend(descriptor: self.descriptor, data: data, address: target)
            }
        )
        tunnel.onFirstTunnelData = { [weak self] in
            self?.accepted.push(tunnel)
        }
        sessions[key] = tunnel
        lastActivity[key] = Date()
        lock.unlock()
        tunnel.start()
        return tunnel
    }

    /// 官方 WgPeer 空闲 61 秒后从 map 里移除；这里同样回收，避免地址表无限增长。
    private func sweepIdleSessions(_ lastSweep: inout Date) {
        let now = Date()
        guard now.timeIntervalSince(lastSweep) >= 1 else { return }
        lastSweep = now
        lock.lock()
        let stale = sessions.filter { key, tunnel in
            tunnel.isClosed || now.timeIntervalSince(lastActivity[key] ?? now) > 61
        }
        for (key, _) in stale {
            sessions.removeValue(forKey: key)
            lastActivity.removeValue(forKey: key)
        }
        lock.unlock()
        for tunnel in stale.values { tunnel.close() }
    }
}

/// `accept()` 用的无界阻塞队列。
private final class ETWGTunnelQueue: @unchecked Sendable {
    private let condition = NSCondition()
    private var items: [ETWGTunnel] = []
    private var closed = false

    func push(_ tunnel: ETWGTunnel) {
        condition.lock()
        if !closed {
            items.append(tunnel)
            condition.signal()
        }
        condition.unlock()
    }

    func pop() throws -> ETWGTunnel {
        condition.lock()
        while items.isEmpty && !closed {
            condition.wait()
        }
        if !items.isEmpty {
            let tunnel = items.removeFirst()
            condition.unlock()
            return tunnel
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

// MARK: - UDP 工具

private func etUDPConnect(_ descriptor: Int32, address: sockaddr_storage) -> Bool {
    var target = address
    return withUnsafePointer(to: &target) { pointer in
        pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            Darwin.connect(descriptor, $0, etUDPSocketAddressLength(address)) == 0
        }
    }
}

/// 已 `connect()` 的 socket 必须用 `send`：macOS 的 `sendto` 带着目标地址
/// 调用会返回 `EISCONN`，不是“两者都可用”。
private func etUDPSendConnected(_ descriptor: Int32, data: Data) -> Bool {
    let sent = data.withUnsafeBytes { pointer in
        send(descriptor, pointer.baseAddress, data.count, 0)
    }
    return sent == data.count
}

private func etUDPSocketPort(_ storage: sockaddr_storage) -> UInt16 {
    var address = storage
    if address.ss_family == AF_INET6 {
        return withUnsafePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) {
                UInt16(bigEndian: $0.pointee.sin6_port)
            }
        }
    }
    return withUnsafePointer(to: &address) { pointer in
        pointer.withMemoryRebound(to: sockaddr_in.self, capacity: 1) {
            UInt16(bigEndian: $0.pointee.sin_port)
        }
    }
}
