import Darwin
import Foundation

/// EasyTier 官方语义的 **KCP 代理**（`--enable-kcp-proxy`），不是 `kcp://`
/// 传输。官方 v2.6.4 的 `gateway/kcp_proxy.rs` 把虚拟网内的 TCP 流转成
/// KCP，经已有 peer 链路传输，改善高丢包线路下的 TCP 表现：
///
///   - 源节点：截获发往虚拟 IP 的 TCP SYN，自己终结 TCP（返回 SYN-ACK），
///     把字节流通过 KCP 会话发到目的 peer；SYN 的 payload 是 `KcpConnData`
///     （src/dst SocketAddr）。
///   - 目的节点：接受 KCP 会话，按 `KcpConnData.dst` 拨真实 TCP，双向拷贝。
///   - wire：`KcpSrc=11`（源→目的）、`KcpDst=12`（目的→源），KCP 包格式见
///     `ETKCPEndpoint.swift`。
///   - 能力协商：`RoutePeerInfo.feature_flag` 的 `kcp_input` / `no_relay_kcp`；
///     目的 peer 不支持时，SYN 继续走普通 TCP（回退路径）。
///
/// 这里实现的是**最小 TCP 终结栈**：只处理单条流的顺序数据、ACK、窗口、
/// FIN/RST、重传；不支持 TCP 选项协商（窗口缩放/SACK/时间戳），因此
/// SYN-ACK 只带 MSS 选项。官方用 smoltcp，本实现的语义等价于官方在
/// `--no-tun` 下的 NAT 代理路径。

// MARK: - KcpConnData / Proto 扩展

extension ETProto {
    /// 官方 `peer_rpc.KcpConnData { SocketAddr src = 1; SocketAddr dst = 4; }`
    struct KcpConnData: Equatable {
        var src: SocketAddr
        var dst: SocketAddr

        func encode() -> Data {
            var writer = PBWriter()
            writer.field(1, bytes: src.encode())
            writer.field(4, bytes: dst.encode())
            return writer.data
        }

        static func decode(_ data: Data) -> KcpConnData? {
            guard let fields = try? PBReader.parse(data) else { return nil }
            var src: SocketAddr?
            if let raw = PBReader.bytes(fields, 1) {
                src = (try? SocketAddr.decode(raw)) ?? nil
            }
            var dst: SocketAddr?
            if let raw = PBReader.bytes(fields, 4) {
                dst = (try? SocketAddr.decode(raw)) ?? nil
            }
            guard let dst else { return nil }
            return KcpConnData(
                src: src ?? SocketAddr(host: "0.0.0.0", port: 0),
                dst: dst
            )
        }
    }
}

// MARK: - IPv4 / TCP 编解码

enum ETKCPTCPFlags {
    static let fin: UInt8 = 0x01
    static let syn: UInt8 = 0x02
    static let rst: UInt8 = 0x04
    static let psh: UInt8 = 0x08
    static let ack: UInt8 = 0x10
}

enum ETKCPIPv4TCP {
    struct Segment {
        var srcPort: UInt16
        var dstPort: UInt16
        var seq: UInt32
        var ack: UInt32
        var flags: UInt8
        var window: UInt16
        var payload: Data
        /// RFC 7323 TCP Window Scale shift count (0...14)，仅在 SYN 段存在该选项时非 nil。
        var windowScale: UInt8? = nil
    }

    static func u32(_ bytes: [UInt8], _ offset: Int) -> UInt32 {
        (UInt32(bytes[offset]) << 24)
            | (UInt32(bytes[offset + 1]) << 16)
            | (UInt32(bytes[offset + 2]) << 8)
            | UInt32(bytes[offset + 3])
    }

    static func u16(_ bytes: [UInt8], _ offset: Int) -> UInt16 {
        (UInt16(bytes[offset]) << 8) | UInt16(bytes[offset + 1])
    }

    static func put32(_ value: UInt32, into bytes: inout [UInt8], at offset: Int) {
        bytes[offset] = UInt8((value >> 24) & 0xFF)
        bytes[offset + 1] = UInt8((value >> 16) & 0xFF)
        bytes[offset + 2] = UInt8((value >> 8) & 0xFF)
        bytes[offset + 3] = UInt8(value & 0xFF)
    }

    static func put16(_ value: UInt16, into bytes: inout [UInt8], at offset: Int) {
        bytes[offset] = UInt8((value >> 8) & 0xFF)
        bytes[offset + 1] = UInt8(value & 0xFF)
    }

    /// 解析 IPv4+TCP；不是 TCP 或格式不完整时返回 nil。
    static func parse(_ packet: Data) -> (src: UInt32, dst: UInt32, segment: Segment)? {
        let bytes = [UInt8](packet)
        guard bytes.count >= 20, bytes[0] >> 4 == 4 else { return nil }
        let headerLength = Int(bytes[0] & 0x0F) * 4
        guard headerLength >= 20, bytes[9] == 6 else { return nil }
        let totalLength = Int(u16(bytes, 2))
        guard totalLength >= headerLength + 20, totalLength <= bytes.count else { return nil }
        let src = u32(bytes, 12)
        let dst = u32(bytes, 16)
        let tcpStart = headerLength
        guard bytes.count >= tcpStart + 20 else { return nil }
        let dataOffset = Int(bytes[tcpStart + 12] >> 4) * 4
        guard dataOffset >= 20, tcpStart + dataOffset <= totalLength else { return nil }
        let flags = bytes[tcpStart + 13]
        var windowScale: UInt8? = nil
        if (flags & ETKCPTCPFlags.syn) != 0 && dataOffset > 20 {
            var i = tcpStart + 20
            let optEnd = tcpStart + dataOffset
            while i < optEnd {
                let kind = bytes[i]
                if kind == 0 { break } // EOL
                if kind == 1 { i += 1; continue } // NOP
                guard i + 1 < optEnd else { break }
                let len = Int(bytes[i + 1])
                guard len >= 2, i + len <= optEnd else { break }
                if kind == 3 && len == 3 {
                    windowScale = min(bytes[i + 2], 14)
                }
                i += len
            }
        }
        let segment = Segment(
            srcPort: u16(bytes, tcpStart),
            dstPort: u16(bytes, tcpStart + 2),
            seq: u32(bytes, tcpStart + 4),
            ack: u32(bytes, tcpStart + 8),
            flags: flags,
            window: u16(bytes, tcpStart + 14),
            payload: Data(bytes[(tcpStart + dataOffset)..<totalLength]),
            windowScale: windowScale
        )
        return (src, dst, segment)
    }

    static func checksum(_ bytes: [UInt8]) -> UInt16 {
        var sum: UInt32 = 0
        var index = 0
        while index + 1 < bytes.count {
            sum &+= (UInt32(bytes[index]) << 8) | UInt32(bytes[index + 1])
            index += 2
        }
        if index < bytes.count {
            sum &+= UInt32(bytes[index]) << 8
        }
        while sum > 0xFFFF {
            sum = (sum & 0xFFFF) + (sum >> 16)
        }
        return UInt16(~sum & 0xFFFF)
    }

    /// 构造 IPv4+TCP 包；`mss` / `windowScale` 非 nil 时在 SYN/SYN-ACK 段中写入对应选项。
    static func build(
        src: UInt32,
        dst: UInt32,
        srcPort: UInt16,
        dstPort: UInt16,
        seq: UInt32,
        ack: UInt32,
        flags: UInt8,
        window: UInt16,
        payload: Data,
        mss: UInt16? = nil,
        windowScale: UInt8? = nil
    ) -> Data {
        var options: [UInt8] = []
        if let mss {
            options.append(contentsOf: [0x02, 0x04, UInt8((mss >> 8) & 0xFF), UInt8(mss & 0xFF)])
        }
        if let windowScale {
            options.append(contentsOf: [0x01, 0x03, 0x03, min(windowScale, 14)])
        }
        while options.count % 4 != 0 {
            options.append(0x00)
        }
        let tcpHeaderLength = 20 + options.count
        let tcpLength = tcpHeaderLength + payload.count
        let totalLength = 20 + tcpLength

        var bytes = [UInt8](repeating: 0, count: totalLength)
        bytes[0] = 0x45
        bytes[1] = 0
        put16(UInt16(totalLength), into: &bytes, at: 2)
        put16(UInt16.random(in: 1...UInt16.max), into: &bytes, at: 4)
        bytes[6] = 0x40
        bytes[7] = 0
        bytes[8] = 64
        bytes[9] = 6
        put32(src, into: &bytes, at: 12)
        put32(dst, into: &bytes, at: 16)
        put16(checksum(Array(bytes[0..<20])), into: &bytes, at: 10)

        let base = 20
        put16(srcPort, into: &bytes, at: base)
        put16(dstPort, into: &bytes, at: base + 2)
        put32(seq, into: &bytes, at: base + 4)
        put32(ack, into: &bytes, at: base + 8)
        bytes[base + 12] = UInt8(tcpHeaderLength / 4) << 4
        bytes[base + 13] = flags
        put16(window, into: &bytes, at: base + 14)
        if !options.isEmpty {
            bytes.replaceSubrange((base + 20)..<(base + tcpHeaderLength), with: options)
        }
        if !payload.isEmpty {
            bytes.replaceSubrange((base + tcpHeaderLength)..<totalLength, with: payload)
        }

        var pseudo = [UInt8]()
        pseudo.reserveCapacity(12 + tcpLength)
        var srcBytes = [UInt8](repeating: 0, count: 4)
        var dstBytes = [UInt8](repeating: 0, count: 4)
        put32(src, into: &srcBytes, at: 0)
        put32(dst, into: &dstBytes, at: 0)
        pseudo.append(contentsOf: srcBytes)
        pseudo.append(contentsOf: dstBytes)
        pseudo.append(0)
        pseudo.append(6)
        var lengthBytes = [UInt8](repeating: 0, count: 2)
        put16(UInt16(tcpLength), into: &lengthBytes, at: 0)
        pseudo.append(contentsOf: lengthBytes)
        pseudo.append(contentsOf: bytes[base..<totalLength])
        put16(checksum(pseudo), into: &bytes, at: base + 16)
        return Data(bytes)
    }
}

// MARK: - 真实 TCP 拨号（目的侧）

/// 目的节点拨真实 TCP 用。读/写都带 1 秒超时轮询，便于 `close()` 后退出。
final class ETKCPTCPClient {
    let remoteDescription: String
    private let descriptor: Int32
    private let lock = NSLock()
    private var closed = false

    private init(descriptor: Int32, remoteDescription: String) {
        self.descriptor = descriptor
        self.remoteDescription = remoteDescription
    }

    static func connect(host: String, port: UInt16, timeout: TimeInterval) -> ETKCPTCPClient? {
        var hints = addrinfo()
        hints.ai_family = AF_UNSPEC
        hints.ai_socktype = SOCK_STREAM
        hints.ai_protocol = IPPROTO_TCP
        var result: UnsafeMutablePointer<addrinfo>?
        let status = getaddrinfo(host, String(port), &hints, &result)
        guard status == 0, let first = result else { return nil }
        defer { freeaddrinfo(result) }

        let descriptor = socket(first.pointee.ai_family, SOCK_STREAM, IPPROTO_TCP)
        guard descriptor >= 0 else { return nil }
        let flags = fcntl(descriptor, F_GETFL, 0)
        _ = fcntl(descriptor, F_SETFL, flags | O_NONBLOCK)

        let connected = Darwin.connect(
            descriptor,
            first.pointee.ai_addr,
            first.pointee.ai_addrlen
        ) == 0 || errno == EINPROGRESS
        if !connected {
            Darwin.close(descriptor)
            return nil
        }
        var pollDescriptor = pollfd(fd: descriptor, events: Int16(POLLOUT), revents: 0)
        let milliseconds = Int32(max(timeout, 0.1) * 1000)
        guard poll(&pollDescriptor, 1, milliseconds) > 0 else {
            Darwin.close(descriptor)
            return nil
        }
        var socketError: Int32 = 0
        var length = socklen_t(MemoryLayout<Int32>.size)
        getsockopt(descriptor, SOL_SOCKET, SO_ERROR, &socketError, &length)
        guard socketError == 0 else {
            Darwin.close(descriptor)
            return nil
        }
        _ = fcntl(descriptor, F_SETFL, flags & ~O_NONBLOCK)
        var noDelay: Int32 = 1
        setsockopt(descriptor, IPPROTO_TCP, TCP_NODELAY, &noDelay,
                   socklen_t(MemoryLayout<Int32>.size))
        var receiveTimeout = timeval(tv_sec: 1, tv_usec: 0)
        setsockopt(descriptor, SOL_SOCKET, SO_RCVTIMEO, &receiveTimeout,
                   socklen_t(MemoryLayout<timeval>.size))
        setsockopt(descriptor, SOL_SOCKET, SO_SNDTIMEO, &receiveTimeout,
                   socklen_t(MemoryLayout<timeval>.size))
        return ETKCPTCPClient(
            descriptor: descriptor,
            remoteDescription: "\(host):\(port)"
        )
    }

    /// 阻塞读；nil 表示 EOF 或连接已关闭。
    func read() -> Data? {
        var buffer = [UInt8](repeating: 0, count: 65536)
        while true {
            lock.lock()
            if closed {
                lock.unlock()
                return nil
            }
            lock.unlock()
            let count = recv(descriptor, &buffer, buffer.count, 0)
            if count > 0 {
                return Data(buffer[0..<count])
            }
            if count == 0 { return nil }
            if errno == EINTR { continue }
            if errno == EAGAIN || errno == EWOULDBLOCK { continue }
            return nil
        }
    }

    func write(_ data: Data) -> Bool {
        var sent = 0
        let bytes = [UInt8](data)
        while sent < bytes.count {
            lock.lock()
            if closed {
                lock.unlock()
                return false
            }
            lock.unlock()
            let count = bytes.withUnsafeBytes { buffer -> Int in
                guard let base = buffer.baseAddress else { return -1 }
                return send(descriptor, base.advanced(by: sent), bytes.count - sent, 0)
            }
            if count > 0 {
                sent += count
                continue
            }
            if count < 0, errno == EINTR { continue }
            if count < 0, errno == EAGAIN || errno == EWOULDBLOCK {
                usleep(1000)
                continue
            }
            return false
        }
        return true
    }

    /// 半关闭写方向，让对端读到 EOF（关闭前必须调用）。
    func shutdownWrite() {
        shutdown(descriptor, SHUT_WR)
    }

    func close() {
        lock.lock()
        guard !closed else {
            lock.unlock()
            return
        }
        closed = true
        lock.unlock()
        shutdown(descriptor, SHUT_RDWR)
        Darwin.close(descriptor)
    }
}

// MARK: - 源侧 TCP 流

/// 一条被 KCP 代理终结的 TCP 流（源节点侧）。
///
/// 状态由 `lock` 串行化；`handle(segment:)` 在引擎收包线程调用（只做内存
/// 操作），KCP 读写分别在独立线程，避免阻塞引擎。
final class ETKCPProxyFlow: @unchecked Sendable {
    struct Key: Hashable {
        var srcIP: UInt32
        var srcPort: UInt16
        var dstIP: UInt32
        var dstPort: UInt16

        var sourceDescription: String {
            "\(ETIPv4.string(srcIP)):\(srcPort)"
        }

        var destinationDescription: String {
            "\(ETIPv4.string(dstIP)):\(dstPort)"
        }
    }

    private struct OutSegment {
        var seq: UInt32
        var endSeq: UInt32
        var flags: UInt8
        var data: Data
        var sentAt: Date
        var retries: Int
    }

    let key: Key
    let connData: Data
    private let lock = NSCondition()
    private let mss: UInt16
    private let serverISN: UInt32
    /// RFC 7323 对端窗口缩放位移（客户端 SYN 未携带 WScale 时为 0）。
    private let peerWindowScale: UInt8
    /// RFC 7323 本端接收窗口缩放位移（客户端支持 WScale 时为 6，对应 1 MiB 接收缓冲）。
    private let localWindowScale: UInt8
    private let localReceiveWindow: Int

    private var state: State = .connecting
    private var conn: ETKCPConnection?
    private var sendUna: UInt32
    private var sendNxt: UInt32
    private var rcvNxt: UInt32
    private var appWindow: UInt32
    private var outQueue: [OutSegment] = []
    private var inbound: [Data] = []
    private var inboundBytes = 0
    private var appClosed = false
    private var remoteEOF = false
    private var finSent = false
    private var closed = false
    private var closeWriteForwarded = false
    private var lastActivity = Date()
    private var threads: [Thread] = []

    private enum State {
        case connecting
        case established
        case closing
        case closed
    }

    /// 发往本地 TCP 栈（utun/上层）的 IP 包。
    var emit: ((Data) -> Void)?
    /// 流结束（从代理表移除）。
    var onClosed: ((Key) -> Void)?
    var log: (String) -> Void

    /// 未协商窗口缩放时的 16 位接收窗口上限（64 KiB）。
    static let receiveWindow: UInt16 = 65535
    /// 协商窗口缩放后的本端接收窗口上限（1 MiB，配合 shift=6）。
    static let scaledReceiveWindow: Int = 1 * 1024 * 1024
    static let defaultLocalWindowScale: UInt8 = 6
    static let mssValue: UInt16 = 1200

    init(
        key: Key,
        clientSequence: UInt32,
        clientWindow: UInt16,
        clientWindowScale: UInt8? = nil,
        connData: Data,
        log: @escaping (String) -> Void
    ) {
        self.key = key
        self.connData = connData
        self.log = log
        self.mss = Self.mssValue
        self.serverISN = UInt32.random(in: 1...UInt32.max)
        if let clientWindowScale {
            self.peerWindowScale = min(clientWindowScale, 14)
            self.localWindowScale = Self.defaultLocalWindowScale
            self.localReceiveWindow = Self.scaledReceiveWindow
        } else {
            self.peerWindowScale = 0
            self.localWindowScale = 0
            self.localReceiveWindow = Int(Self.receiveWindow)
        }
        // SYN 消耗一个序号：SYN-ACK 的 seq=serverISN，之后数据从 serverISN+1 开始。
        self.sendUna = serverISN
        self.sendNxt = serverISN &+ 1
        self.rcvNxt = clientSequence &+ 1
        // RFC 7323 §2.2：SYN 段本身的 window 字段绝不左移缩放。
        self.appWindow = UInt32(clientWindow == 0 ? Self.receiveWindow : clientWindow)
    }

    var effectiveAppWindow: UInt32 {
        lock.lock()
        defer { lock.unlock() }
        return appWindow
    }

    var isFinished: Bool {
        lock.lock()
        defer { lock.unlock() }
        return state == .closed
    }

    var description: String {
        "\(key.sourceDescription) -> \(key.destinationDescription)"
    }

    // MARK: 建连

    /// 发送 SYN-ACK 并启动连接线程。
    func start(connect: @escaping (ETKCPProxyFlow) -> Void, timeout: TimeInterval) {
        emitSynAck()
        let thread = Thread { [weak self] in
            guard let self else { return }
            connect(self)
        }
        thread.name = "et-kcp-connect-\(key.dstPort)"
        lock.lock()
        threads.append(thread)
        lock.unlock()
        thread.start()

        let deadline = DispatchTime.now() + timeout
        DispatchQueue.global().asyncAfter(deadline: deadline) { [weak self] in
            self?.failIfConnecting("KCP 建连超时")
        }
    }

    /// 某个 hedge 尝试建立成功：接管连接并启动读写线程。返回 false 表示
    /// 已经有别的尝试赢了（调用方应关闭该连接）。
    func attach(_ connection: ETKCPConnection) -> Bool {
        lock.lock()
        guard state == .connecting, !closed else {
            lock.unlock()
            return false
        }
        conn = connection
        state = .established
        lastActivity = Date()
        let reader = Thread { [weak self] in self?.readLoop() }
        reader.name = "et-kcp-flow-read-\(key.dstPort)"
        let writer = Thread { [weak self] in self?.writeLoop() }
        writer.name = "et-kcp-flow-write-\(key.dstPort)"
        threads.append(reader)
        threads.append(writer)
        lock.broadcast()
        lock.unlock()
        reader.start()
        writer.start()
        log("KCP 代理流建立 \(description)")
        return true
    }

    func failIfConnecting(_ reason: String) {
        lock.lock()
        guard state == .connecting, !closed else {
            lock.unlock()
            return
        }
        closed = true
        state = .closed
        lock.broadcast()
        lock.unlock()
        log("KCP 代理流失败 \(description)：\(reason)")
        sendRST()
        onClosed?(key)
    }

    // MARK: 包处理（引擎收包线程）

    func handle(_ segment: ETKCPIPv4TCP.Segment) {
        lock.lock()
        guard !closed else {
            lock.unlock()
            return
        }
        lastActivity = Date()
        if segment.flags & ETKCPTCPFlags.rst != 0 {
            lock.unlock()
            teardown(reason: "本地 RST", sendReset: false)
            return
        }
        if segment.flags & ETKCPTCPFlags.ack != 0 {
            acknowledge(segment.ack)
            // RFC 7323 §2.2：仅非 SYN 段的 window 才应用缩放位移。
            if (segment.flags & ETKCPTCPFlags.syn) == 0 {
                appWindow = UInt32(segment.window) << UInt32(peerWindowScale)
            } else {
                appWindow = UInt32(segment.window)
            }
        }
        if segment.flags & ETKCPTCPFlags.syn != 0 {
            if state == .connecting {
                lock.unlock()
                emitSynAck()
                return
            }
            lock.unlock()
            return
        }
        if !segment.payload.isEmpty {
            let count = segment.payload.count
            if segment.seq == rcvNxt {
                inbound.append(segment.payload)
                inboundBytes += count
                rcvNxt &+= UInt32(count)
                lock.broadcast()
            } else if itimediff(segment.seq, rcvNxt) < 0 {
                // 部分重叠：裁掉已收到的前缀。
                let overlap = Int(rcvNxt &- segment.seq)
                if overlap < count {
                    let suffix = segment.payload.subdata(in: overlap..<count)
                    inbound.append(suffix)
                    inboundBytes += suffix.count
                    rcvNxt &+= UInt32(suffix.count)
                    lock.broadcast()
                }
            }
            // 乱序段丢弃，由本地 TCP 重传（虚拟网内链路可靠，极少发生）。
            lock.unlock()
            sendAck()
            lock.lock()
        }
        if segment.flags & ETKCPTCPFlags.fin != 0, segment.seq &+ UInt32(segment.payload.count) == rcvNxt {
            rcvNxt &+= 1
            appClosed = true
            log("KCP 代理：应用 FIN seq=\(segment.seq) \(description)")
            lock.broadcast()
            lock.unlock()
            sendAck()
            return
        }
        lock.unlock()
    }

    // MARK: 发送侧

    private func emitSynAck() {
        let ack = rcvNxt
        // RFC 7323 §2.2：SYN-ACK 本身的 window 字段不缩放；仅客户端支持 WScale 时回传 WScale 选项。
        let packet = ETKCPIPv4TCP.build(
            src: key.dstIP,
            dst: key.srcIP,
            srcPort: key.dstPort,
            dstPort: key.srcPort,
            seq: serverISN,
            ack: ack,
            flags: ETKCPTCPFlags.syn | ETKCPTCPFlags.ack,
            window: UInt16(min(localReceiveWindow, 65535)),
            payload: Data(),
            mss: mss,
            windowScale: localWindowScale > 0 ? localWindowScale : nil
        )
        emit?(packet)
    }

    private func sendAck() {
        lock.lock()
        let seq = sendNxt
        let ack = rcvNxt
        let window = availableWindowLocked()
        let closed = self.closed
        lock.unlock()
        guard !closed else { return }
        let packet = ETKCPIPv4TCP.build(
            src: key.dstIP,
            dst: key.srcIP,
            srcPort: key.dstPort,
            dstPort: key.srcPort,
            seq: seq,
            ack: ack,
            flags: ETKCPTCPFlags.ack,
            window: window,
            payload: Data()
        )
        emit?(packet)
    }

    private func availableWindowLocked() -> UInt16 {
        let used = min(max(inboundBytes, 0), localReceiveWindow)
        let free = max(0, localReceiveWindow - used)
        return UInt16(min(free >> Int(localWindowScale), 65535))
    }

    private func acknowledge(_ ack: UInt32) {
        guard itimediff(ack, sendUna) > 0, itimediff(ack, sendNxt) <= 0 else { return }
        sendUna = ack
        while let first = outQueue.first, itimediff(sendUna, first.endSeq) >= 0 {
            outQueue.removeFirst()
        }
        lock.broadcast()
    }

    /// 发送一段数据；窗口不足时阻塞（读者线程调用）。
    private func sendPayload(_ data: Data) -> Bool {
        lock.lock()
        while !closed && !finSent {
            let end = sendNxt &+ UInt32(data.count)
            let windowEnd = sendUna &+ UInt32(appWindow)
            if itimediff(end, windowEnd) <= 0 { break }
            lastActivity = Date()
            lock.wait(until: Date().addingTimeInterval(0.1))
        }
        guard !closed, !finSent else {
            lock.unlock()
            return false
        }
        let seq = sendNxt
        sendNxt &+= UInt32(data.count)
        let segment = OutSegment(
            seq: seq,
            endSeq: sendNxt,
            flags: ETKCPTCPFlags.ack | ETKCPTCPFlags.psh,
            data: data,
            sentAt: Date(),
            retries: 0
        )
        outQueue.append(segment)
        let ack = rcvNxt
        let window = availableWindowLocked()
        lock.unlock()
        emitOut(segment, ack: ack, window: window)
        return true
    }

    private func sendFin() {
        lock.lock()
        guard !closed, !finSent else {
            lock.unlock()
            return
        }
        finSent = true
        let seq = sendNxt
        sendNxt &+= 1
        let segment = OutSegment(
            seq: seq,
            endSeq: sendNxt,
            flags: ETKCPTCPFlags.fin | ETKCPTCPFlags.ack,
            data: Data(),
            sentAt: Date(),
            retries: 0
        )
        outQueue.append(segment)
        let ack = rcvNxt
        let window = availableWindowLocked()
        let state = self.state
        lock.unlock()
        emitOut(segment, ack: ack, window: window)
        _ = state
        maybeFinish()
    }

    private func emitOut(_ segment: OutSegment, ack: UInt32, window: UInt16) {
        let packet = ETKCPIPv4TCP.build(
            src: key.dstIP,
            dst: key.srcIP,
            srcPort: key.dstPort,
            dstPort: key.srcPort,
            seq: segment.seq,
            ack: ack,
            flags: segment.flags,
            window: window,
            payload: segment.data
        )
        emit?(packet)
    }

    private func sendRST() {
        lock.lock()
        let packet = ETKCPIPv4TCP.build(
            src: key.dstIP,
            dst: key.srcIP,
            srcPort: key.dstPort,
            dstPort: key.srcPort,
            seq: sendNxt,
            ack: rcvNxt,
            flags: ETKCPTCPFlags.rst | ETKCPTCPFlags.ack,
            window: 0,
            payload: Data()
        )
        lock.unlock()
        emit?(packet)
    }

    // MARK: 线程

    private func readLoop() {
        while true {
            lock.lock()
            let connection = conn
            let done = closed || finSent
            lock.unlock()
            guard !done, let connection else { return }
            guard let data = connection.read() else {
                sendFin()
                return
            }
            var offset = 0
            let bytes = [UInt8](data)
            while offset < bytes.count {
                let size = min(bytes.count - offset, Int(mss))
                let chunk = Data(bytes[offset..<(offset + size)])
                guard sendPayload(chunk) else { return }
                offset += size
            }
        }
    }

    private func writeLoop() {
        while true {
            lock.lock()
            while inbound.isEmpty && !appClosed && !closed {
                lock.wait(until: Date().addingTimeInterval(0.5))
            }
            if closed {
                lock.unlock()
                return
            }
            var chunk = Data()
            if !inbound.isEmpty {
                chunk = inbound.removeFirst()
                inboundBytes -= chunk.count
            }
            let shouldCloseWrite = appClosed && inbound.isEmpty && !closeWriteForwarded
            if shouldCloseWrite { closeWriteForwarded = true }
            let connection = conn
            lock.unlock()

            if !chunk.isEmpty {
                var offset = 0
                let bytes = [UInt8](chunk)
                while offset < bytes.count {
                    let size = min(bytes.count - offset, 8192)
                    let piece = Data(bytes[offset..<(offset + size)])
                    guard let connection, connection.write(piece) else { return }
                    offset += size
                }
            }
            if shouldCloseWrite {
                // 应用侧 FIN：把 KCP 的发送方向也关掉（KCP 队列排空后发 FIN）。
                connection?.closeWrite()
            }
        }
    }

    // MARK: 回收

    /// 每次 ACK/发送 FIN 后检查是否可以结束。
    private func maybeFinish() {
        lock.lock()
        guard !closed else {
            lock.unlock()
            return
        }
        let finished = finSent && outQueue.isEmpty && appClosed
        if finished {
            closed = true
            state = .closed
            lock.broadcast()
        }
        lock.unlock()
        guard finished else { return }
        conn?.close()
        log("KCP 代理流结束 \(description)")
        onClosed?(key)
    }

    func teardown(reason: String, sendReset: Bool = true) {
        lock.lock()
        guard !closed else {
            lock.unlock()
            return
        }
        closed = true
        state = .closed
        lock.broadcast()
        let connection = conn
        lock.unlock()
        connection?.close()
        if sendReset {
            sendRST()
        }
        log("KCP 代理流关闭 \(description)：\(reason)")
        onClosed?(key)
    }

    /// 重传：本地 TCP 的 ACK 丢失时兜底。
    func retransmitTick() {
        var expired: [(OutSegment, UInt32, UInt16)] = []
        lock.lock()
        guard !closed else {
            lock.unlock()
            return
        }
        let now = Date()
        for index in outQueue.indices {
            let segment = outQueue[index]
            let timeout = min(0.3 * pow(2.0, Double(segment.retries)), 5.0)
            if now.timeIntervalSince(segment.sentAt) < timeout { continue }
            var updated = segment
            updated.sentAt = now
            updated.retries += 1
            outQueue[index] = updated
            if updated.retries > 10 {
                lock.unlock()
                teardown(reason: "重传超限")
                return
            }
            expired.append((updated, rcvNxt, availableWindowLocked()))
        }
        lock.unlock()
        for (segment, ack, window) in expired {
            emitOut(segment, ack: ack, window: window)
        }
    }

    var idleSeconds: TimeInterval {
        lock.lock()
        defer { lock.unlock() }
        return Date().timeIntervalSince(lastActivity)
    }

    func close() {
        lock.lock()
        closed = true
        state = .closed
        lock.broadcast()
        let connection = conn
        lock.unlock()
        connection?.close()
    }

    private func itimediff(_ later: UInt32, _ earlier: UInt32) -> Int32 {
        Int32(bitPattern: later &- earlier)
    }
}

// MARK: - 源侧代理

/// 源节点：在引擎收包路径上截获 TCP SYN，把流交给 `ETKCPProxyFlow`。
final class ETKCPProxySource: @unchecked Sendable {
    /// 对端 peer 是否支持 KCP 输入、且下一跳允许转发 KCP。
    typealias KCPEligibility = (UInt32) -> Bool
    /// 按虚拟 IP 查路由 peer id。
    typealias PeerRouter = (UInt32) -> UInt32?

    private let lock = NSLock()
    private var flows: [ETKCPProxyFlow.Key: ETKCPProxyFlow] = [:]
    private let endpoint: ETKCPEndpoint
    private let localPeerID: UInt32
    private var cleaner: DispatchSourceTimer?
    private var stopped = false

    var emit: ((Data) -> Void)?
    var allowsKCPTo: KCPEligibility = { _ in false }
    var routePeer: PeerRouter = { _ in nil }
    var log: (String) -> Void = { _ in }

    init(endpoint: ETKCPEndpoint, localPeerID: UInt32) {
        self.endpoint = endpoint
        self.localPeerID = localPeerID
    }

    func start() {
        endpoint.sendPacket = { [weak self] packet in
            self?.send(packet)
        }
        endpoint.start()
        let cleaner = DispatchSource.makeTimerSource(queue: DispatchQueue.global())
        cleaner.schedule(deadline: .now() + 1, repeating: 1)
        cleaner.setEventHandler { [weak self] in self?.tick() }
        cleaner.resume()
        self.cleaner = cleaner
    }

    func stop() {
        stopped = true
        cleaner?.cancel()
        cleaner = nil
        endpoint.stop()
        lock.lock()
        let current = Array(flows.values)
        flows.removeAll()
        lock.unlock()
        for flow in current { flow.close() }
    }

    /// 供引擎分派 KcpDst 包（目的侧回来的 KCP 段）。
    func input(_ payload: Data) {
        endpoint.input(payload)
    }

    /// 截获从 utun 发出的 IP 包。返回 true 表示已被 KCP 代理接管。
    func handleOutbound(_ packet: Data) -> Bool {
        guard !stopped else { return false }
        guard let parsed = ETKCPIPv4TCP.parse(packet) else { return false }
        let key = ETKCPProxyFlow.Key(
            srcIP: parsed.src,
            srcPort: parsed.segment.srcPort,
            dstIP: parsed.dst,
            dstPort: parsed.segment.dstPort
        )

        lock.lock()
        let existing = flows[key]
        lock.unlock()
        if let flow = existing {
            flow.handle(parsed.segment)
            return true
        }

        // 只有 SYN（不含 ACK）会新建流；其它包继续走普通 TCP 路径。
        guard parsed.segment.flags & ETKCPTCPFlags.syn != 0,
              parsed.segment.flags & ETKCPTCPFlags.ack == 0 else {
            return false
        }
        guard let dstPeerID = routePeer(key.dstIP), dstPeerID != localPeerID else {
            return false
        }
        guard allowsKCPTo(dstPeerID) else {
            log("KCP 代理：目的 peer=\(dstPeerID) 不支持 KCP，回退 TCP")
            return false
        }
        let connData = ETProto.KcpConnData(
            src: ETProto.SocketAddr(host: ETIPv4.string(key.srcIP), port: key.srcPort),
            dst: ETProto.SocketAddr(host: ETIPv4.string(key.dstIP), port: key.dstPort)
        ).encode()
        let flow = ETKCPProxyFlow(
            key: key,
            clientSequence: parsed.segment.seq,
            clientWindow: parsed.segment.window,
            clientWindowScale: parsed.segment.windowScale,
            connData: connData,
            log: { [weak self] message in self?.log(message) }
        )
        flow.emit = { [weak self] data in self?.emit?(data) }
        flow.onClosed = { [weak self] key in self?.remove(key) }
        lock.lock()
        if flows[key] != nil || stopped {
            lock.unlock()
            return false
        }
        flows[key] = flow
        lock.unlock()

        flow.start(connect: { [weak self] flow in
            self?.connect(flow, dstPeerID: dstPeerID)
        }, timeout: 12)
        log("KCP 代理：新建流 \(flow.description) peer=\(dstPeerID)")
        return true
    }

    /// 当前活跃的 KCP 代理流数量（>0 表示 SYN 被 KCP 接管，否则走普通 TCP）。
    var flowCount: Int {
        lock.lock()
        defer { lock.unlock() }
        return flows.count
    }

    /// 活跃会话的 KCP 累计重传数。
    var retransmissions: Int { endpoint.activeRetransmissions }

    // MARK: 内部

    private func send(_ packet: ETKCPPacket) {
        // 源侧发出的 KCP 包固定是 KcpSrc，目的 peer = dst_session_id。
        sendRaw(ETKCPProxy.kcpSrcPacketType, packet.connID.dstSessionID, packet)
    }

    private var sendRaw: (UInt8, UInt32, ETKCPPacket) -> Void = { _, _, _ in }

    func setSender(_ sender: @escaping (UInt8, UInt32, ETKCPPacket) -> Void) {
        sendRaw = sender
    }

    func setEndpointLog(_ log: @escaping (String) -> Void) {
        endpoint.log = log
    }

    private func connect(_ flow: ETKCPProxyFlow, dstPeerID: UInt32) {
        // 官方 hedge：每 200ms 起一次，5 次并发，10 秒超时，先成功者胜出。
        for attempt in 0..<5 {
            let delay = Double(attempt) * 0.2
            DispatchQueue.global().asyncAfter(deadline: .now() + delay) { [weak self] in
                guard let self, !self.stopped, !flow.isFinished else { return }
                guard let connection = self.endpoint.connect(
                    srcSessionID: self.localPeerID,
                    dstSessionID: dstPeerID,
                    connData: flow.connData
                ) else { return }
                if !flow.attach(connection) {
                    self.endpoint.abort(connection.connID)
                }
            }
        }
    }

    private func remove(_ key: ETKCPProxyFlow.Key) {
        lock.lock()
        flows.removeValue(forKey: key)
        lock.unlock()
    }

    private func tick() {
        lock.lock()
        let current = Array(flows.values)
        lock.unlock()
        for flow in current {
            if flow.isFinished { continue }
            flow.retransmitTick()
            if flow.idleSeconds > 300 {
                flow.teardown(reason: "空闲超时")
            }
        }
    }
}

// MARK: - 目的侧代理

/// 目的节点：接受 KCP 流，按 `KcpConnData.dst` 拨真实 TCP 做双向拷贝。
final class ETKCPProxyDestination: @unchecked Sendable {
    private let endpoint: ETKCPEndpoint
    private let localVirtualIPv4: String?
    private var acceptThread: Thread?
    private var stopped = false
    private let stateLock = NSLock()
    private var active: [UUID: ETKCPConnection] = [:]

    var log: (String) -> Void = { _ in }

    init(endpoint: ETKCPEndpoint, localVirtualIPv4: String?) {
        self.endpoint = endpoint
        self.localVirtualIPv4 = localVirtualIPv4
    }

    func start() {
        endpoint.sendPacket = { [weak self] packet in
            self?.send(packet)
        }
        endpoint.start()
        let thread = Thread { [weak self] in self?.acceptLoop() }
        thread.name = "et-kcp-accept"
        acceptThread = thread
        thread.start()
    }

    func stop() {
        stateLock.lock()
        stopped = true
        let connections = Array(active.values)
        active.removeAll()
        stateLock.unlock()
        endpoint.stop()
        for connection in connections { connection.close() }
    }

    func input(_ payload: Data) {
        endpoint.input(payload)
    }

    private func send(_ packet: ETKCPPacket) {
        // 目的侧发出的 KCP 包固定是 KcpDst，目的 peer = src_session_id。
        sendRaw(ETKCPProxy.kcpDstPacketType, packet.connID.srcSessionID, packet)
    }

    private var sendRaw: (UInt8, UInt32, ETKCPPacket) -> Void = { _, _, _ in }

    func setSender(_ sender: @escaping (UInt8, UInt32, ETKCPPacket) -> Void) {
        sendRaw = sender
    }

    func setEndpointLog(_ log: @escaping (String) -> Void) {
        endpoint.log = log
    }

    private func acceptLoop() {
        while true {
            stateLock.lock()
            let stopped = self.stopped
            stateLock.unlock()
            if stopped { return }
            guard let connection = endpoint.accept(timeout: 1) else { continue }
            handle(connection)
        }
    }

    private func handle(_ connection: ETKCPConnection) {
        guard let raw = endpoint.connData(for: connection.connID),
              let connData = ETProto.KcpConnData.decode(raw) else {
            log("KCP 代理：无法解析 KcpConnData，关闭流 conv=\(connection.conv)")
            connection.close()
            return
        }
        var host = connData.dst.host
        // 与官方 `--no-tun` 一致：目标是本机虚拟 IP 时拨 127.0.0.1。
        if let localVirtualIPv4, host == localVirtualIPv4 {
            host = "127.0.0.1"
        }
        let port = connData.dst.port
        let key = UUID()
        stateLock.lock()
        if stopped {
            stateLock.unlock()
            connection.close()
            return
        }
        active[key] = connection
        stateLock.unlock()

        let thread = Thread { [weak self] in
            guard let self else { return }
            defer {
                self.stateLock.lock()
                self.active.removeValue(forKey: key)
                self.stateLock.unlock()
            }
            guard let client = ETKCPTCPClient.connect(host: host, port: port, timeout: 10) else {
                self.log("KCP 代理：拨号 \(host):\(port) 失败")
                connection.close()
                return
            }
            self.log("KCP 代理：接受流 \(connData.src.host):\(connData.src.port) -> \(host):\(port)")
            let group = DispatchGroup()
            group.enter()
            let reader = Thread {
                while let data = connection.read() {
                    if !client.write(data) { break }
                }
                client.shutdownWrite()
                group.leave()
            }
            reader.name = "et-kcp-dst-read-\(port)"
            group.enter()
            let writer = Thread {
                while let data = client.read() {
                    if !connection.write(data) { break }
                }
                connection.closeWrite()
                group.leave()
            }
            writer.name = "et-kcp-dst-write-\(port)"
            reader.start()
            writer.start()
            _ = group.wait(timeout: .now() + 3600)
            // 拷贝结束不代表 KCP FIN 已发出：等发送方向排空（或超时）。
            connection.closeWrite()
            let drainDeadline = Date().addingTimeInterval(10)
            while !connection.isSendFinished && Date() < drainDeadline {
                usleep(10_000)
            }
            connection.close()
            client.close()
            self.log("KCP 代理：流结束 \(host):\(port)")
        }
        thread.name = "et-kcp-dst-\(port)"
        thread.start()
    }
}

// MARK: - 统一门面

/// 引擎只与这个门面打交道：源/目的两个端点、包类型分派、能力查询。
final class ETKCPProxy: @unchecked Sendable {
    static let kcpSrcPacketType: UInt8 = 11
    static let kcpDstPacketType: UInt8 = 12

    let localPeerID: UInt32
    let source: ETKCPProxySource?
    let destination: ETKCPProxyDestination?
    private(set) var log: (String) -> Void = { _ in }

    /// 源侧发出的 KCP 包：`(type, 目的 peer, 包)`，引擎负责加密与按路由发送。
    var sendKCPPacket: ((UInt8, UInt32, Data) -> Void)? {
        didSet {
            let sender: (UInt8, UInt32, ETKCPPacket) -> Void = { [weak self] type, peer, packet in
                self?.sendKCPPacket?(type, peer, packet.encode())
            }
            source?.setSender(sender)
            destination?.setSender(sender)
        }
    }
    /// 交给本地 utun/上层的 IP 包。
    var deliverLocal: ((Data) -> Void)? {
        didSet { source?.emit = deliverLocal }
    }
    /// 按虚拟 IP 查路由 peer id。
    var routePeer: ((UInt32) -> UInt32?)? {
        didSet {
            if let routePeer { source?.routePeer = routePeer }
        }
    }
    /// 目的 peer / 下一跳是否允许 KCP（能力协商）。
    var allowsKCPTo: ((UInt32) -> Bool)? {
        didSet {
            if let allowsKCPTo { source?.allowsKCPTo = allowsKCPTo }
        }
    }

    init(
        localPeerID: UInt32,
        localVirtualIPv4: String?,
        enableSource: Bool,
        enableDestination: Bool,
        log: @escaping (String) -> Void = { _ in }
    ) {
        self.localPeerID = localPeerID
        self.log = log
        let sourceEndpoint = enableSource ? ETKCPEndpoint() : nil
        let destinationEndpoint = enableDestination ? ETKCPEndpoint() : nil
        if let sourceEndpoint {
            source = ETKCPProxySource(endpoint: sourceEndpoint, localPeerID: localPeerID)
        } else {
            source = nil
        }
        destination = destinationEndpoint.map {
            ETKCPProxyDestination(endpoint: $0, localVirtualIPv4: localVirtualIPv4)
        }
        source?.log = log
        destination?.log = log
        source?.setEndpointLog(log)
        destination?.setEndpointLog(log)
    }

    func start() {
        source?.start()
        destination?.start()
    }

    func stop() {
        source?.stop()
        destination?.stop()
    }

    /// 引擎收包路径：返回 true 表示这个 TCP 包已被 KCP 代理接管。
    func handleOutboundIPPacket(_ packet: Data) -> Bool {
        source?.handleOutbound(packet) ?? false
    }

    /// 从 peer 收到的 KcpSrc(11) / KcpDst(12) 包（已解密）。
    func handlePeerKCPPacket(type: UInt8, payload: Data) {
        if type == Self.kcpSrcPacketType {
            guard let destination else {
                log("KCP 代理：收到 KcpSrc 但未开启 KCP 输入，丢弃")
                return
            }
            destination.input(payload)
        } else if type == Self.kcpDstPacketType {
            guard let source else {
                log("KCP 代理：收到 KcpDst 但未开启 KCP 代理源，丢弃")
                return
            }
            source.input(payload)
        }
    }
}
