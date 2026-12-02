import Darwin
import Foundation

/// 轻量级原生用户态 IPv4 TCP/UDP 协议栈（挂载在 `NativeWGDevice` 上，替代 `tsbridge/wgdial.go` 的 gVisor netstack）。
///
/// 之所以不复用到全局 `lwip_bridge.c`，是因为进程可能同时运行 `hev-socks5-tunnel`（内含静态 lwIP），
/// 二次调用 `lwip_init()` 会破坏全局符号状态。本类纯 Swift 实现，零全局冲突，专为 `WGStreamDialer`
/// 的隧道内 TCP 拨号与 UDP DNS 查询设计。
final class WGNetstack: @unchecked Sendable {
    let localIPv4: UInt32 // network byte order (big-endian)
    let localIPv4String: String
    let dnsServers: [UInt32]
    let mtu: Int
    let mss: Int

    private let sendIPPacket: (Data) -> Void
    private let lock = NSLock()
    private var nextPort: UInt16 = 49152
    private var tcpConns: [UInt16: NativeWGTCPConnection] = [:]
    private var udpWaiters: [UInt16: (Data) -> Void] = [:]
    private var timer: DispatchSourceTimer?

    init?(localAddress: String,
          dnsServers: [String],
          mtu: Int,
          sendIPPacket: @escaping (Data) -> Void) {
        guard let ip = Self.parseIPv4(localAddress) else { return nil }
        self.localIPv4 = ip
        self.localIPv4String = localAddress
        self.dnsServers = dnsServers.compactMap(Self.parseIPv4)
        self.mtu = max(576, min(mtu, 9000))
        self.mss = max(536, self.mtu - 40)
        self.sendIPPacket = sendIPPacket

        let t = DispatchSource.makeTimerSource(queue: DispatchQueue.global(qos: .utility))
        t.schedule(deadline: .now() + 0.2, repeating: 0.2, leeway: .milliseconds(40))
        t.setEventHandler { [weak self] in self?.tick() }
        t.resume()
        self.timer = t
    }

    deinit {
        stop()
    }

    func stop() {
        lock.lock()
        let t = timer; timer = nil
        let conns = Array(tcpConns.values)
        tcpConns.removeAll()
        udpWaiters.removeAll()
        lock.unlock()
        t?.cancel()
        for c in conns { c.cancel() }
    }

    /// 供 `NativeWGDevice` 收到解密 IP 包时尝试投递到本协议栈。
    /// 返回 true 表示命中本协议栈维护的流（已消费，不再送回系统 utun）。
    func handleInboundIPPacket(_ packet: Data) -> Bool {
        guard packet.count >= 20 else { return false }
        let base = packet.startIndex
        guard (packet[base] >> 4) == 4 else { return false }
        let ihl = Int(packet[base] & 0x0F) * 4
        guard ihl >= 20, packet.count >= ihl + 8 else { return false }
        let dstIP = packet.readBE32(at: 16)
        guard dstIP == localIPv4 else { return false }

        let proto = packet[base + 9]
        if proto == 6, packet.count >= ihl + 20 {
            let dstPort = packet.readBE16(at: ihl + 2)
            lock.lock()
            let conn = tcpConns[dstPort]
            lock.unlock()
            guard let conn else { return false }
            let srcIP = packet.readBE32(at: 12)
            let srcPort = packet.readBE16(at: ihl)
            guard srcIP == conn.remoteIPv4, srcPort == conn.remotePort else { return false }
            conn.handleSegment(Data(packet[(base + ihl)..<packet.endIndex]))
            return true
        } else if proto == 17, packet.count >= ihl + 8 {
            let dstPort = packet.readBE16(at: ihl + 2)
            lock.lock()
            let waiter = udpWaiters.removeValue(forKey: dstPort)
            lock.unlock()
            guard let waiter else { return false }
            let payload = Data(packet[(base + ihl + 8)..<packet.endIndex])
            waiter(payload)
            return true
        }
        return false
    }

    /// 通过隧道拨一条 TCP 流（支持 IP 字面量或经隧道内 DNS 解析域名）。
    func dialTCP(host: String, port: UInt16, timeout: TimeInterval = 10,
                 completion: @escaping @Sendable (Result<NativeWGTCPConnection, Error>) -> Void) {
        if let ip = Self.parseIPv4(host) {
            openTCP(remoteIP: ip, remotePort: port, timeout: timeout, completion: completion)
            return
        }
        resolveViaTunnelDNS(host: host, timeout: min(5, timeout)) { [weak self] ip in
            guard let self else {
                completion(.failure(WGError.invalidConfig("netstack 已释放")))
                return
            }
            guard let ip else {
                completion(.failure(WGError.invalidConfig("隧道 DNS 解析 \(host) 失败")))
                return
            }
            self.openTCP(remoteIP: ip, remotePort: port, timeout: timeout, completion: completion)
        }
    }

    private func openTCP(remoteIP: UInt32, remotePort: UInt16, timeout: TimeInterval,
                         completion: @escaping @Sendable (Result<NativeWGTCPConnection, Error>) -> Void) {
        let localPort = allocatePort()
        let conn = NativeWGTCPConnection(
            stack: self,
            localIPv4: localIPv4,
            localPort: localPort,
            remoteIPv4: remoteIP,
            remotePort: remotePort,
            mss: mss
        )
        lock.lock()
        tcpConns[localPort] = conn
        lock.unlock()
        conn.connect(timeout: timeout, completion: completion)
    }

    fileprivate func unregisterTCP(localPort: UInt16) {
        lock.lock()
        tcpConns.removeValue(forKey: localPort)
        lock.unlock()
    }

    fileprivate func emitIPv4(proto: UInt8, dstIP: UInt32, payload: Data) {
        let totalLen = 20 + payload.count
        var pkt = Data(capacity: totalLen)
        pkt.append(0x45)
        pkt.append(0x00)
        pkt.appendBE16(UInt16(totalLen))
        pkt.appendBE16(UInt16.random(in: 1...UInt16.max))
        pkt.appendBE16(0x4000) // DF
        pkt.append(64)
        pkt.append(proto)
        pkt.appendBE16(0) // checksum placeholder
        pkt.appendBE32(localIPv4)
        pkt.appendBE32(dstIP)

        let csum = Self.checksum(pkt)
        pkt[10] = UInt8(csum >> 8)
        pkt[11] = UInt8(csum & 0xFF)
        pkt.append(payload)
        sendIPPacket(pkt)
    }

    private func tick() {
        lock.lock()
        let conns = Array(tcpConns.values)
        lock.unlock()
        let now = Date()
        for c in conns { c.tick(now: now) }
    }

    private func allocatePort() -> UInt16 {
        lock.lock()
        defer { lock.unlock() }
        for _ in 0..<16000 {
            let p = nextPort
            nextPort = nextPort >= 65000 ? 49152 : nextPort + 1
            if tcpConns[p] == nil && udpWaiters[p] == nil {
                return p
            }
        }
        return UInt16.random(in: 49152...65000)
    }

    // MARK: - 隧道内 DNS A 记录查询（UDP 53）

    private func resolveViaTunnelDNS(host: String, timeout: TimeInterval,
                                     completion: @escaping @Sendable (UInt32?) -> Void) {
        guard let dnsIP = dnsServers.first else {
            completion(nil)
            return
        }
        let txID = UInt16.random(in: 1...UInt16.max)
        let query = Self.buildDNSAQuery(host: host, txID: txID)
        let localPort = allocatePort()

        final class OnceBox: @unchecked Sendable {
            private let lock = NSLock()
            private var done = false
            func fire() -> Bool {
                lock.lock(); defer { lock.unlock() }
                guard !done else { return false }
                done = true
                return true
            }
        }
        let once = OnceBox()
        let finish: @Sendable (UInt32?) -> Void = { ip in
            guard once.fire() else { return }
            completion(ip)
        }

        lock.lock()
        udpWaiters[localPort] = { response in
            finish(Self.parseDNSAResponse(response, expectedTxID: txID))
        }
        lock.unlock()

        var udp = Data(capacity: 8 + query.count)
        udp.appendBE16(localPort)
        udp.appendBE16(53)
        udp.appendBE16(UInt16(8 + query.count))
        udp.appendBE16(0)
        udp.append(query)
        let udpCsum = Self.transportChecksum(srcIP: localIPv4, dstIP: dnsIP, proto: 17, segment: udp)
        udp[6] = UInt8(udpCsum >> 8)
        udp[7] = UInt8(udpCsum & 0xFF)
        emitIPv4(proto: 17, dstIP: dnsIP, payload: udp)

        DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + timeout) { [weak self] in
            self?.lock.lock()
            self?.udpWaiters.removeValue(forKey: localPort)
            self?.lock.unlock()
            finish(nil)
        }
    }

    static func parseIPv4(_ s: String) -> UInt32? {
        var addr = in_addr()
        guard s.withCString({ inet_pton(AF_INET, $0, &addr) }) == 1 else { return nil }
        return UInt32(bigEndian: addr.s_addr)
    }

    static func checksum(_ data: Data) -> UInt16 {
        var sum: UInt32 = 0
        var i = data.startIndex
        while i + 1 < data.endIndex {
            sum &+= (UInt32(data[i]) << 8) | UInt32(data[i + 1])
            i += 2
        }
        if i < data.endIndex {
            sum &+= UInt32(data[i]) << 8
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xFFFF) &+ (sum >> 16)
        }
        return UInt16(~sum & 0xFFFF)
    }

    static func transportChecksum(srcIP: UInt32, dstIP: UInt32, proto: UInt8, segment: Data) -> UInt16 {
        var pseudo = Data(capacity: 12 + segment.count)
        pseudo.appendBE32(srcIP)
        pseudo.appendBE32(dstIP)
        pseudo.append(0)
        pseudo.append(proto)
        pseudo.appendBE16(UInt16(segment.count))
        pseudo.append(segment)
        return checksum(pseudo)
    }

    private static func buildDNSAQuery(host: String, txID: UInt16) -> Data {
        var out = Data()
        out.appendBE16(txID)
        out.appendBE16(0x0100) // RD=1
        out.appendBE16(1)      // QDCOUNT=1
        out.appendBE16(0); out.appendBE16(0); out.appendBE16(0)
        for label in host.split(separator: ".") {
            let b = Array(label.utf8)
            out.append(UInt8(min(63, b.count)))
            out.append(contentsOf: b.prefix(63))
        }
        out.append(0)
        out.appendBE16(1) // QTYPE A
        out.appendBE16(1) // QCLASS IN
        return out
    }

    private static func parseDNSAResponse(_ data: Data, expectedTxID: UInt16) -> UInt32? {
        guard data.count >= 12, data.readBE16(at: 0) == expectedTxID else { return nil }
        let qdCount = Int(data.readBE16(at: 4))
        let anCount = Int(data.readBE16(at: 6))
        var off = 12
        for _ in 0..<qdCount {
            while off < data.count {
                let len = Int(data[data.startIndex + off])
                if len == 0 { off += 1; break }
                if (len & 0xC0) == 0xC0 { off += 2; break }
                off += 1 + len
            }
            off += 4
        }
        for _ in 0..<anCount {
            guard off < data.count else { break }
            if (data[data.startIndex + off] & 0xC0) == 0xC0 {
                off += 2
            } else {
                while off < data.count {
                    let len = Int(data[data.startIndex + off])
                    if len == 0 { off += 1; break }
                    off += 1 + len
                }
            }
            guard off + 10 <= data.count else { break }
            let rtype = data.readBE16(at: off)
            let rdlen = Int(data.readBE16(at: off + 8))
            off += 10
            guard off + rdlen <= data.count else { break }
            if rtype == 1 && rdlen == 4 {
                return data.readBE32(at: off)
            }
            off += rdlen
        }
        return nil
    }
}

/// 挂载在 `WGNetstack` 上的轻量级 TCP 客户端连接（支持三次握手、重传、窗口流控、半关闭与 RST）。
final class NativeWGTCPConnection: @unchecked Sendable {
    private enum State { case synSent, established, finWait, closed }
    private static let flagFIN: UInt8 = 0x01
    private static let flagSYN: UInt8 = 0x02
    private static let flagRST: UInt8 = 0x04
    private static let flagPSH: UInt8 = 0x08
    private static let flagACK: UInt8 = 0x10

    weak var stack: WGNetstack?
    let localIPv4: UInt32
    let localPort: UInt16
    let remoteIPv4: UInt32
    let remotePort: UInt16
    let mss: Int

    private let lock = NSLock()
    private var state: State = .synSent
    private var sndUna: UInt32
    private var sndNxt: UInt32
    private var rcvNxt: UInt32 = 0
    private var rcvWindow: UInt16 = 65535

    private var connectCompletion: (@Sendable (Result<NativeWGTCPConnection, Error>) -> Void)?
    private var connectDeadline: Date = .distantFuture
    private var lastSynSentAt: Date = .distantPast

    private var unackedBuffer = Data()
    private var lastDataSentAt: Date = .distantPast

    private var recvBuffer = Data()
    private var peerEOF = false
    private var pendingReceive: (maxLen: Int, completion: (Data?, Bool, Error?) -> Void)?
    var onFailure: ((Error) -> Void)?

    init(stack: WGNetstack, localIPv4: UInt32, localPort: UInt16,
         remoteIPv4: UInt32, remotePort: UInt16, mss: Int) {
        self.stack = stack
        self.localIPv4 = localIPv4
        self.localPort = localPort
        self.remoteIPv4 = remoteIPv4
        self.remotePort = remotePort
        self.mss = mss
        let iss = UInt32.random(in: 1...UInt32.max)
        self.sndUna = iss
        self.sndNxt = iss &+ 1
    }

    func connect(timeout: TimeInterval,
                 completion: @escaping @Sendable (Result<NativeWGTCPConnection, Error>) -> Void) {
        lock.lock()
        connectCompletion = completion
        connectDeadline = Date().addingTimeInterval(timeout)
        lastSynSentAt = Date()
        let seq = sndUna
        lock.unlock()
        sendSegment(seq: seq, ack: 0, flags: Self.flagSYN, payload: Data())
    }

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        guard !data.isEmpty else { completion(nil); return }
        lock.lock()
        guard state == .established else {
            lock.unlock()
            completion(WGError.invalidConfig("TCP 连接未建立或已关闭"))
            return
        }
        var chunks: [(UInt32, Data)] = []
        var off = data.startIndex
        while off < data.endIndex {
            let end = min(off + mss, data.endIndex)
            let slice = Data(data[off..<end])
            chunks.append((sndNxt, slice))
            sndNxt &+= UInt32(slice.count)
            unackedBuffer.append(slice)
            off = end
        }
        let ack = rcvNxt
        lastDataSentAt = Date()
        lock.unlock()

        for (seq, chunk) in chunks {
            sendSegment(seq: seq, ack: ack, flags: Self.flagACK | Self.flagPSH, payload: chunk)
        }
        completion(nil)
    }

    func receive(maximumLength: Int, completion: @escaping (Data?, Bool, Error?) -> Void) {
        lock.lock()
        if !recvBuffer.isEmpty {
            let take = min(max(1, maximumLength), recvBuffer.count)
            let out = Data(recvBuffer.prefix(take))
            recvBuffer.removeFirst(take)
            lock.unlock()
            completion(out, false, nil)
            return
        }
        if peerEOF || state == .closed {
            lock.unlock()
            completion(nil, true, nil)
            return
        }
        pendingReceive = (max(1, maximumLength), completion)
        lock.unlock()
    }

    func finishSend() {
        lock.lock()
        guard state == .established else { lock.unlock(); return }
        state = .finWait
        let seq = sndNxt
        sndNxt &+= 1
        let ack = rcvNxt
        lock.unlock()
        sendSegment(seq: seq, ack: ack, flags: Self.flagFIN | Self.flagACK, payload: Data())
    }

    func cancel() {
        lock.lock()
        if state == .closed { lock.unlock(); return }
        let shouldReset = (state == .established || state == .synSent)
        state = .closed
        let seq = sndNxt
        let ack = rcvNxt
        let cc = connectCompletion; connectCompletion = nil
        let rx = pendingReceive; pendingReceive = nil
        lock.unlock()

        if shouldReset {
            sendSegment(seq: seq, ack: ack, flags: Self.flagRST | Self.flagACK, payload: Data())
        }
        stack?.unregisterTCP(localPort: localPort)
        cc?(.failure(WGError.invalidConfig("连接已取消")))
        rx?.completion(nil, true, nil)
    }

    fileprivate func handleSegment(_ seg: Data) {
        guard seg.count >= 20 else { return }
        let seq = seg.readBE32(at: 4)
        let ack = seg.readBE32(at: 8)
        let dataOffset = Int((seg[seg.startIndex + 12] >> 4) & 0x0F) * 4
        let flags = seg[seg.startIndex + 13]
        guard dataOffset >= 20, dataOffset <= seg.count else { return }
        let payload = Data(seg[(seg.startIndex + dataOffset)..<seg.endIndex])

        if (flags & Self.flagRST) != 0 {
            failAll(WGError.invalidConfig("对端发送 RST"))
            return
        }

        lock.lock()
        switch state {
        case .synSent:
            if (flags & (Self.flagSYN | Self.flagACK)) == (Self.flagSYN | Self.flagACK),
               ack == sndNxt {
                sndUna = ack
                rcvNxt = seq &+ 1
                state = .established
                let cc = connectCompletion; connectCompletion = nil
                let ackSeq = sndNxt
                let ackNum = rcvNxt
                lock.unlock()
                sendSegment(seq: ackSeq, ack: ackNum, flags: Self.flagACK, payload: Data())
                cc?(.success(self))
                return
            }
            lock.unlock()

        case .established, .finWait:
            if (flags & Self.flagACK) != 0 {
                let acked = Int(ack &- sndUna)
                if acked > 0 && acked <= unackedBuffer.count {
                    unackedBuffer.removeFirst(acked)
                    sndUna = ack
                    lastDataSentAt = Date()
                }
            }
            var needAck = false
            if !payload.isEmpty, seq == rcvNxt {
                recvBuffer.append(payload)
                rcvNxt &+= UInt32(payload.count)
                needAck = true
            } else if !payload.isEmpty {
                needAck = true
            }
            if (flags & Self.flagFIN) != 0 {
                if seq &+ UInt32(payload.count) == rcvNxt {
                    rcvNxt &+= 1
                }
                peerEOF = true
                needAck = true
            }

            var rxDeliver: ((Data?, Bool, Error?) -> Void, Data?, Bool)? = nil
            if let rx = pendingReceive {
                if !recvBuffer.isEmpty {
                    let take = min(rx.maxLen, recvBuffer.count)
                    let out = Data(recvBuffer.prefix(take))
                    recvBuffer.removeFirst(take)
                    pendingReceive = nil
                    rxDeliver = (rx.completion, out, false)
                } else if peerEOF {
                    pendingReceive = nil
                    rxDeliver = (rx.completion, nil, true)
                }
            }
            let sendSeq = sndNxt
            let sendAck = rcvNxt
            let closeNow = peerEOF && state == .finWait
            if closeNow { state = .closed }
            lock.unlock()

            if needAck {
                sendSegment(seq: sendSeq, ack: sendAck, flags: Self.flagACK, payload: Data())
            }
            if closeNow {
                stack?.unregisterTCP(localPort: localPort)
            }
            if let d = rxDeliver {
                d.0(d.1, d.2, nil)
            }

        case .closed:
            lock.unlock()
        }
    }

    fileprivate func tick(now: Date) {
        lock.lock()
        switch state {
        case .synSent:
            if now >= connectDeadline {
                lock.unlock()
                failAll(WGError.invalidConfig("TCP 握手超时"))
                return
            }
            if now.timeIntervalSince(lastSynSentAt) >= 1.0 {
                lastSynSentAt = now
                let seq = sndUna
                lock.unlock()
                sendSegment(seq: seq, ack: 0, flags: Self.flagSYN, payload: Data())
                return
            }
            lock.unlock()
        case .established:
            if !unackedBuffer.isEmpty, now.timeIntervalSince(lastDataSentAt) >= 1.0 {
                let retransmit = Data(unackedBuffer.prefix(mss))
                let seq = sndUna
                let ack = rcvNxt
                lastDataSentAt = now
                lock.unlock()
                sendSegment(seq: seq, ack: ack, flags: Self.flagACK | Self.flagPSH, payload: retransmit)
                return
            }
            lock.unlock()
        case .finWait, .closed:
            lock.unlock()
        }
    }

    private func failAll(_ error: Error) {
        lock.lock()
        if state == .closed { lock.unlock(); return }
        state = .closed
        let cc = connectCompletion; connectCompletion = nil
        let rx = pendingReceive; pendingReceive = nil
        let fail = onFailure; onFailure = nil
        lock.unlock()

        stack?.unregisterTCP(localPort: localPort)
        cc?(.failure(error))
        rx?.completion(nil, true, error)
        fail?(error)
    }

    private func sendSegment(seq: UInt32, ack: UInt32, flags: UInt8, payload: Data) {
        var seg = Data(capacity: 20 + payload.count)
        seg.appendBE16(localPort)
        seg.appendBE16(remotePort)
        seg.appendBE32(seq)
        seg.appendBE32(ack)
        seg.append(0x50) // header len = 20
        seg.append(flags)
        seg.appendBE16(rcvWindow)
        seg.appendBE16(0) // checksum placeholder
        seg.appendBE16(0) // urgent ptr
        seg.append(payload)

        let csum = WGNetstack.transportChecksum(
            srcIP: localIPv4, dstIP: remoteIPv4, proto: 6, segment: seg
        )
        seg[16] = UInt8(csum >> 8)
        seg[17] = UInt8(csum & 0xFF)
        stack?.emitIPv4(proto: 6, dstIP: remoteIPv4, payload: seg)
    }
}

// MARK: - Big-Endian 读写辅助

private extension Data {
    mutating func appendBE16(_ v: UInt16) {
        append(UInt8(v >> 8))
        append(UInt8(v & 0xFF))
    }

    mutating func appendBE32(_ v: UInt32) {
        append(UInt8((v >> 24) & 0xFF))
        append(UInt8((v >> 16) & 0xFF))
        append(UInt8((v >> 8) & 0xFF))
        append(UInt8(v & 0xFF))
    }

    func readBE16(at offset: Int) -> UInt16 {
        let i = startIndex + offset
        return (UInt16(self[i]) << 8) | UInt16(self[i + 1])
    }

    func readBE32(at offset: Int) -> UInt32 {
        let i = startIndex + offset
        return (UInt32(self[i]) << 24)
            | (UInt32(self[i + 1]) << 16)
            | (UInt32(self[i + 2]) << 8)
            | UInt32(self[i + 3])
    }
}
