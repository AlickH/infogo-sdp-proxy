import Darwin
import Foundation

/// KCP 代理测试用：在用户态模拟一个 TCP 应用。
///
/// 生产环境里应用的真实 TCP 段由 utun 交给 `ETWireEngine.receivePacket`，
/// 代理的 SYN-ACK/数据再经 `outboundHandler` 回到应用。测试工具没有 TUN，
/// 所以这里直接按 IPv4/TCP 收发，行为等价于一个（不协商选项的）TCP 客户端：
/// SYN → SYN-ACK → ACK，按窗口发送数据、对收到的数据回 ACK、处理 FIN。
final class SyntheticTCPClient: @unchecked Sendable {
    struct Endpoint {
        var ip: UInt32
        var port: UInt16
    }

    let local: Endpoint
    let remote: Endpoint
    private let sendPacket: (Data) -> Void
    private let lock = NSLock()

    private var localISN: UInt32
    private var sendUna: UInt32
    private var sendNxt: UInt32
    private var rcvNxt: UInt32 = 0
    private var remoteWindow: UInt16 = 65535
    private var connected = false
    private var receivedBytes: [UInt8] = []
    private var pending: [UInt8] = []
    private var outstanding: [(seq: UInt32, data: [UInt8], sentAt: Date)] = []
    private var remoteClosed = false
    private var localClosed = false
    private var closed = false

    init(local: Endpoint, remote: Endpoint, send: @escaping (Data) -> Void) {
        self.local = local
        self.remote = remote
        self.sendPacket = send
        self.localISN = UInt32.random(in: 1...UInt32.max)
        self.sendUna = localISN
        self.sendNxt = localISN &+ 1
        self.rcvNxt = 0
    }

    var isConnected: Bool {
        lock.lock()
        defer { lock.unlock() }
        return connected
    }

    var isRemoteClosed: Bool {
        lock.lock()
        defer { lock.unlock() }
        return remoteClosed
    }

    var received: [UInt8] {
        lock.lock()
        defer { lock.unlock() }
        return receivedBytes
    }

    var pendingByteCount: Int {
        lock.lock()
        defer { lock.unlock() }
        return pending.count
    }

    func begin() {
        let syn = ETKCPIPv4TCP.build(
            src: local.ip,
            dst: remote.ip,
            srcPort: local.port,
            dstPort: remote.port,
            seq: localISN,
            ack: 0,
            flags: ETKCPTCPFlags.syn,
            window: 65535,
            payload: Data(),
            mss: 1360
        )
        sendPacket(syn)
    }

    func enqueue(_ data: [UInt8]) {
        lock.lock()
        pending.append(contentsOf: data)
        lock.unlock()
    }

    /// 周期调用：按窗口发送待发数据、超时重传。
    ///
    /// 不能持锁调用 `sendPacket`：代理会同步把 ACK/数据回灌给
    /// `receive`，而 `receive` 也要拿同一把锁。
    func tick() {
        var outbound: [Data] = []
        lock.lock()
        guard connected, !closed else {
            lock.unlock()
            return
        }
        let now = Date()
        // 重传
        for index in outstanding.indices where now.timeIntervalSince(outstanding[index].sentAt) > 0.5 {
            let item = outstanding[index]
            outstanding[index].sentAt = now
            outbound.append(ETKCPIPv4TCP.build(
                src: local.ip,
                dst: remote.ip,
                srcPort: local.port,
                dstPort: remote.port,
                seq: item.seq,
                ack: rcvNxt,
                flags: ETKCPTCPFlags.ack | ETKCPTCPFlags.psh,
                window: 65535,
                payload: Data(item.data)
            ))
        }
        // 发送新数据
        let windowEnd = sendUna &+ UInt32(remoteWindow)
        while !pending.isEmpty {
            let allowed = Int32(bitPattern: windowEnd &- sendNxt)
            if allowed <= 0 { break }
            let size = min(pending.count, min(Int(allowed), 1360))
            let chunk = Array(pending[0..<size])
            pending.removeFirst(size)
            let seq = sendNxt
            sendNxt &+= UInt32(size)
            outstanding.append((seq, chunk, now))
            outbound.append(ETKCPIPv4TCP.build(
                src: local.ip,
                dst: remote.ip,
                srcPort: local.port,
                dstPort: remote.port,
                seq: seq,
                ack: rcvNxt,
                flags: ETKCPTCPFlags.ack | ETKCPTCPFlags.psh,
                window: 65535,
                payload: Data(chunk)
            ))
        }
        lock.unlock()
        for packet in outbound { sendPacket(packet) }
    }

    func close() {
        lock.lock()
        guard connected, !localClosed else {
            lock.unlock()
            return
        }
        localClosed = true
        let packet = ETKCPIPv4TCP.build(
            src: local.ip,
            dst: remote.ip,
            srcPort: local.port,
            dstPort: remote.port,
            seq: sendNxt,
            ack: rcvNxt,
            flags: ETKCPTCPFlags.fin | ETKCPTCPFlags.ack,
            window: 65535,
            payload: Data()
        )
        sendNxt &+= 1
        lock.unlock()
        sendPacket(packet)
    }

    /// 收到发往本客户端的 IP 包。
    func receive(_ packet: Data) {
        guard let parsed = ETKCPIPv4TCP.parse(packet) else { return }
        guard parsed.src == remote.ip,
              parsed.dst == local.ip,
              parsed.segment.srcPort == remote.port,
              parsed.segment.dstPort == local.port else { return }
        let segment = parsed.segment
        var outbound: [Data] = []
        lock.lock()
        if closed {
            lock.unlock()
            return
        }
        if segment.flags & ETKCPTCPFlags.rst != 0 {
            closed = true
            lock.unlock()
            return
        }
        if segment.flags & ETKCPTCPFlags.syn != 0 {
            if segment.flags & ETKCPTCPFlags.ack != 0, !connected {
                connected = true
                rcvNxt = segment.seq &+ 1
                remoteWindow = segment.window
                outbound.append(ETKCPIPv4TCP.build(
                    src: local.ip,
                    dst: remote.ip,
                    srcPort: local.port,
                    dstPort: remote.port,
                    seq: sendNxt,
                    ack: rcvNxt,
                    flags: ETKCPTCPFlags.ack,
                    window: 65535,
                    payload: Data()
                ))
            }
            lock.unlock()
            for packet in outbound { sendPacket(packet) }
            return
        }
        if segment.flags & ETKCPTCPFlags.ack != 0 {
            remoteWindow = segment.window
            let ack = segment.ack
            if Int32(bitPattern: ack &- sendUna) > 0, Int32(bitPattern: sendNxt &- ack) >= 0 {
                sendUna = ack
                outstanding.removeAll {
                    Int32(bitPattern: ack &- ($0.seq &+ UInt32($0.data.count))) >= 0
                }
            }
        }
        if !segment.payload.isEmpty {
            let count = segment.payload.count
            if segment.seq == rcvNxt {
                receivedBytes.append(contentsOf: segment.payload)
                rcvNxt &+= UInt32(count)
            } else if Int32(bitPattern: segment.seq &- rcvNxt) < 0 {
                let overlap = Int(rcvNxt &- segment.seq)
                if overlap < count {
                    receivedBytes.append(contentsOf: [UInt8](segment.payload)[overlap..<count])
                    rcvNxt &+= UInt32(count - overlap)
                }
            }
            outbound.append(ETKCPIPv4TCP.build(
                src: local.ip,
                dst: remote.ip,
                srcPort: local.port,
                dstPort: remote.port,
                seq: sendNxt,
                ack: rcvNxt,
                flags: ETKCPTCPFlags.ack,
                window: 65535,
                payload: Data()
            ))
        }
        if segment.flags & ETKCPTCPFlags.fin != 0 {
            if segment.seq &+ UInt32(segment.payload.count) == rcvNxt {
                rcvNxt &+= 1
            }
            remoteClosed = true
            outbound.append(ETKCPIPv4TCP.build(
                src: local.ip,
                dst: remote.ip,
                srcPort: local.port,
                dstPort: remote.port,
                seq: sendNxt,
                ack: rcvNxt,
                flags: ETKCPTCPFlags.ack,
                window: 65535,
                payload: Data()
            ))
        }
        lock.unlock()
        for packet in outbound { sendPacket(packet) }
    }
}

/// 本机 TCP echo 服务（目的节点拨号目标）。把收到的字节大写后回写。
final class LocalTCPEchoServer {
    let port: UInt16
    private let descriptor: Int32
    private var thread: Thread?
    private var running = true

    init() throws {
        let fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)
        guard fd >= 0 else { throw ETWireError.socketFailure("echo server socket") }
        var reuse: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse,
                   socklen_t(MemoryLayout<Int32>.size))
        var address = sockaddr_in()
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = 0
        address.sin_addr.s_addr = inet_addr("127.0.0.1")
        let bound = withUnsafePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bound == 0 else {
            Darwin.close(fd)
            throw ETWireError.socketFailure("echo server bind")
        }
        guard listen(fd, 8) == 0 else {
            Darwin.close(fd)
            throw ETWireError.socketFailure("echo server listen")
        }
        var length = socklen_t(MemoryLayout<sockaddr_in>.size)
        var actual = sockaddr_in()
        _ = withUnsafeMutablePointer(to: &actual) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                getsockname(fd, $0, &length)
            }
        }
        self.port = actual.sin_port.bigEndian
        self.descriptor = fd
        let thread = Thread { [weak self] in self?.run() }
        thread.name = "et-kcp-echo-server"
        self.thread = thread
        thread.start()
    }

    private func run() {
        while running {
            let client = accept(descriptor, nil, nil)
            guard client >= 0 else { return }
            Thread.detachNewThread {
                var buffer = [UInt8](repeating: 0, count: 65536)
                while true {
                    let count = recv(client, &buffer, buffer.count, 0)
                    if count <= 0 { break }
                    let upper = buffer[0..<count].map { byte -> UInt8 in
                        (byte >= 0x61 && byte <= 0x7A) ? byte - 0x20 : byte
                    }
                    var sent = 0
                    while sent < count {
                        let written = upper.withUnsafeBytes { raw -> Int in
                            guard let base = raw.baseAddress else { return -1 }
                            return send(client, base.advanced(by: sent), count - sent, 0)
                        }
                        if written <= 0 { break }
                        sent += written
                    }
                }
                Darwin.close(client)
            }
        }
    }

    func stop() {
        running = false
        Darwin.close(descriptor)
    }
}
