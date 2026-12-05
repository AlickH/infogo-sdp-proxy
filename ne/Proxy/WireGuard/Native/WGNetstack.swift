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
        var udpCsum = Self.transportChecksum(srcIP: localIPv4, dstIP: dnsIP, proto: 17, segment: udp)
        if udpCsum == 0 { udpCsum = 0xFFFF }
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

    @inline(__always)
    private static func accumulateChecksum(_ data: Data, into sum: inout UInt32) {
        data.withUnsafeBytes { raw in
            guard let p = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
            let n = raw.count
            var i = 0
            while i + 1 < n {
                sum &+= (UInt32(p[i]) << 8) | UInt32(p[i + 1])
                i += 2
            }
            if i < n {
                sum &+= UInt32(p[i]) << 8
            }
        }
    }

    static func checksum(_ data: Data) -> UInt16 {
        var sum: UInt32 = 0
        accumulateChecksum(data, into: &sum)
        while (sum >> 16) != 0 {
            sum = (sum & 0xFFFF) &+ (sum >> 16)
        }
        return UInt16(~sum & 0xFFFF)
    }

    static func transportChecksum(srcIP: UInt32, dstIP: UInt32, proto: UInt8, segment: Data) -> UInt16 {
        var sum: UInt32 = 0
        sum &+= (srcIP >> 16) & 0xFFFF
        sum &+= srcIP & 0xFFFF
        sum &+= (dstIP >> 16) & 0xFFFF
        sum &+= dstIP & 0xFFFF
        sum &+= UInt32(proto)
        sum &+= UInt32(UInt16(segment.count))
        accumulateChecksum(segment, into: &sum)
        while (sum >> 16) != 0 {
            sum = (sum & 0xFFFF) &+ (sum >> 16)
        }
        return UInt16(~sum & 0xFFFF)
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

    private static let maxRecvBuffer = 1 << 20 // 1 MiB
    private static let rcvWScale: UInt8 = 4
    private static let maxOOOSegments = 32

    private let lock = NSLock()
    private var state: State = .synSent
    private var sndUna: UInt32
    private var sndNxt: UInt32
    private var rcvNxt: UInt32 = 0
    private var sndWnd: Int = 65535
    private var sndWScale: UInt8 = 0

    private var connectCompletion: (@Sendable (Result<NativeWGTCPConnection, Error>) -> Void)?
    private var connectDeadline: Date = .distantFuture
    private var lastSynSentAt: Date = .distantPast

    private var unackedBuffer = Data()
    private var unackedOffset = 0
    private var pendingSendBuffer = Data()
    private var pendingSendOffset = 0
    private var lastDataSentAt: Date = .distantPast
    private var rttMeasureSeq: UInt32?
    private var rttMeasureSentAt: Date?
    private var srtt: TimeInterval = 0
    private var rttvar: TimeInterval = 0
    private var rto: TimeInterval = 1.0
    private var dupAckCount = 0
    private var lastAckSeq: UInt32 = 0
    private var finSeq: UInt32?
    private var finSentAt: Date?

    private var recvBuffer = Data()
    private var recvOffset = 0

    private var unackedCount: Int { unackedBuffer.count - unackedOffset }
    private var pendingSendCount: Int { pendingSendBuffer.count - pendingSendOffset }
    private var recvCount: Int { recvBuffer.count - recvOffset }

    @inline(__always)
    private func consumeUnackedLocked(_ n: Int) {
        unackedOffset += n
        if unackedOffset >= unackedBuffer.count {
            unackedBuffer.removeAll(keepingCapacity: true)
            unackedOffset = 0
        } else if unackedOffset >= 65536 && unackedOffset * 2 >= unackedBuffer.count {
            unackedBuffer.removeFirst(unackedOffset)
            unackedOffset = 0
        }
    }

    @inline(__always)
    private func consumePendingSendLocked(_ n: Int) {
        pendingSendOffset += n
        if pendingSendOffset >= pendingSendBuffer.count {
            pendingSendBuffer.removeAll(keepingCapacity: true)
            pendingSendOffset = 0
        } else if pendingSendOffset >= 65536 && pendingSendOffset * 2 >= pendingSendBuffer.count {
            pendingSendBuffer.removeFirst(pendingSendOffset)
            pendingSendOffset = 0
        }
    }

    @inline(__always)
    private func popRecvLocked(maxLen: Int) -> Data {
        let avail = recvCount
        let take = min(maxLen, avail)
        if recvOffset == 0 && take == recvBuffer.count {
            let out = recvBuffer
            recvBuffer = Data()
            return out
        }
        let start = recvBuffer.startIndex + recvOffset
        let out = Data(recvBuffer[start..<(start + take)])
        recvOffset += take
        if recvOffset >= recvBuffer.count {
            recvBuffer.removeAll(keepingCapacity: true)
            recvOffset = 0
        } else if recvOffset >= 65536 && recvOffset * 2 >= recvBuffer.count {
            recvBuffer.removeFirst(recvOffset)
            recvOffset = 0
        }
        return out
    }
    private var oooSegments: [UInt32: Data] = [:]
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
        let opts = makeSYNOptions()
        let wnd = advertisedRcvWindowLocked()
        lock.unlock()
        sendSegment(seq: seq, ack: 0, flags: Self.flagSYN, window: wnd, options: opts, payload: Data())
    }

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        guard !data.isEmpty else { completion(nil); return }
        lock.lock()
        guard state == .established else {
            lock.unlock()
            completion(WGError.invalidConfig("TCP 连接未建立或已关闭"))
            return
        }
        pendingSendBuffer.append(data)
        let (chunks, ack, wnd) = drainSendLocked(now: Date())
        lock.unlock()

        for (seq, chunk) in chunks {
            sendSegment(seq: seq, ack: ack, flags: Self.flagACK | Self.flagPSH, window: wnd, payload: chunk)
        }
        completion(nil)
    }

    func receive(maximumLength: Int, completion: @escaping (Data?, Bool, Error?) -> Void) {
        lock.lock()
        if recvCount > 0 {
            let out = popRecvLocked(maxLen: max(1, maximumLength))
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
        finSeq = seq
        finSentAt = Date()
        sndNxt &+= 1
        let ack = rcvNxt
        let wnd = advertisedRcvWindowLocked()
        lock.unlock()
        sendSegment(seq: seq, ack: ack, flags: Self.flagFIN | Self.flagACK, window: wnd, payload: Data())
    }

    func cancel() {
        lock.lock()
        if state == .closed { lock.unlock(); return }
        let shouldReset = (state == .established || state == .synSent || state == .finWait)
        state = .closed
        let seq = sndNxt
        let ack = rcvNxt
        let wnd = advertisedRcvWindowLocked()
        let cc = connectCompletion; connectCompletion = nil
        let rx = pendingReceive; pendingReceive = nil
        oooSegments.removeAll()
        pendingSendBuffer.removeAll()
        pendingSendOffset = 0
        lock.unlock()

        if shouldReset {
            sendSegment(seq: seq, ack: ack, flags: Self.flagRST | Self.flagACK, window: wnd, payload: Data())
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
        let rawWnd = Int(seg.readBE16(at: 14))
        guard dataOffset >= 20, dataOffset <= seg.count else { return }
        let options = dataOffset > 20 ? Data(seg[(seg.startIndex + 20)..<(seg.startIndex + dataOffset)]) : Data()
        let payload = Data(seg[(seg.startIndex + dataOffset)..<seg.endIndex])

        if (flags & Self.flagRST) != 0 {
            failAll(WGError.invalidConfig("对端发送 RST"))
            return
        }

        let now = Date()
        lock.lock()
        switch state {
        case .synSent:
            if (flags & (Self.flagSYN | Self.flagACK)) == (Self.flagSYN | Self.flagACK),
               ack == sndNxt {
                sndUna = ack
                rcvNxt = seq &+ 1
                sndWScale = Self.parseWindowScale(in: options)
                sndWnd = max(1460, rawWnd << Int(sndWScale))
                state = .established
                let cc = connectCompletion; connectCompletion = nil
                let ackSeq = sndNxt
                let ackNum = rcvNxt
                let wnd = advertisedRcvWindowLocked()
                lock.unlock()
                sendSegment(seq: ackSeq, ack: ackNum, flags: Self.flagACK, window: wnd, payload: Data())
                cc?(.success(self))
                return
            }
            lock.unlock()

        case .established, .finWait:
            var fastRetransmit: (UInt32, Data)? = nil
            if (flags & Self.flagACK) != 0 {
                sndWnd = max(1460, rawWnd << Int(sndWScale))
                let acked = Int(ack &- sndUna)
                if acked > 0 && acked <= unackedCount {
                    consumeUnackedLocked(acked)
                    sndUna = ack
                    lastDataSentAt = now
                    dupAckCount = 0
                    lastAckSeq = ack
                    if let mSeq = rttMeasureSeq, let mAt = rttMeasureSentAt, Int32(bitPattern: ack &- mSeq) >= 0 {
                        updateRTOLocked(sample: now.timeIntervalSince(mAt))
                        rttMeasureSeq = nil
                        rttMeasureSentAt = nil
                    }
                } else if let fSeq = finSeq, ack == fSeq &+ 1 {
                    if unackedCount > 0 {
                        let take = min(unackedCount, Int(fSeq &- sndUna))
                        if take > 0 { consumeUnackedLocked(take) }
                    }
                    sndUna = ack
                    finSeq = nil
                    dupAckCount = 0
                } else if ack == sndUna && unackedCount > 0 && payload.isEmpty {
                    if ack == lastAckSeq {
                        dupAckCount += 1
                    } else {
                        lastAckSeq = ack
                        dupAckCount = 1
                    }
                    if dupAckCount == 3 {
                        let start = unackedBuffer.startIndex + unackedOffset
                        let len = min(mss, unackedCount)
                        fastRetransmit = (sndUna, Data(unackedBuffer[start..<(start + len)]))
                        rttMeasureSeq = nil
                    }
                }
            }

            var needAck = false
            if !payload.isEmpty {
                let diff = Int32(bitPattern: seq &- rcvNxt)
                if diff == 0 {
                    appendReceiveLocked(payload)
                    rcvNxt &+= UInt32(payload.count)
                    drainOOOLocked()
                    needAck = true
                } else if diff > 0 {
                    if oooSegments.count < Self.maxOOOSegments, oooSegments[seq] == nil {
                        oooSegments[seq] = payload
                    }
                    needAck = true
                } else {
                    needAck = true
                }
            }
            if (flags & Self.flagFIN) != 0 {
                if seq &+ UInt32(payload.count) == rcvNxt {
                    rcvNxt &+= 1
                }
                peerEOF = true
                needAck = true
            }

            let (moreChunks, sendAck, wnd) = drainSendLocked(now: now)

            var rxDeliver: ((Data?, Bool, Error?) -> Void, Data?, Bool)? = nil
            if let rx = pendingReceive {
                if recvCount > 0 {
                    let out = popRecvLocked(maxLen: rx.maxLen)
                    pendingReceive = nil
                    rxDeliver = (rx.completion, out, false)
                } else if peerEOF {
                    pendingReceive = nil
                    rxDeliver = (rx.completion, nil, true)
                }
            }
            let sendSeq = sndNxt
            let closeNow = peerEOF && state == .finWait && finSeq == nil
            if closeNow {
                state = .closed
                oooSegments.removeAll()
                pendingSendBuffer.removeAll()
                pendingSendOffset = 0
            }
            lock.unlock()

            if let (rSeq, rChunk) = fastRetransmit {
                sendSegment(seq: rSeq, ack: sendAck, flags: Self.flagACK | Self.flagPSH, window: wnd, payload: rChunk)
            }
            for (cSeq, cData) in moreChunks {
                sendSegment(seq: cSeq, ack: sendAck, flags: Self.flagACK | Self.flagPSH, window: wnd, payload: cData)
            }
            if needAck && moreChunks.isEmpty {
                sendSegment(seq: sendSeq, ack: sendAck, flags: Self.flagACK, window: wnd, payload: Data())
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
                let opts = makeSYNOptions()
                let wnd = advertisedRcvWindowLocked()
                lock.unlock()
                sendSegment(seq: seq, ack: 0, flags: Self.flagSYN, window: wnd, options: opts, payload: Data())
                return
            }
            lock.unlock()
        case .established:
            if unackedCount > 0, now.timeIntervalSince(lastDataSentAt) >= rto {
                let start = unackedBuffer.startIndex + unackedOffset
                let len = min(mss, unackedCount)
                let retransmit = Data(unackedBuffer[start..<(start + len)])
                let seq = sndUna
                let ack = rcvNxt
                let wnd = advertisedRcvWindowLocked()
                lastDataSentAt = now
                rto = min(4.0, rto * 1.5)
                rttMeasureSeq = nil
                lock.unlock()
                sendSegment(seq: seq, ack: ack, flags: Self.flagACK | Self.flagPSH, window: wnd, payload: retransmit)
                return
            }
            lock.unlock()
        case .finWait:
            if let fAt = finSentAt, now.timeIntervalSince(fAt) >= 10.0 {
                state = .closed
                let rx = pendingReceive; pendingReceive = nil
                oooSegments.removeAll()
                pendingSendBuffer.removeAll()
                pendingSendOffset = 0
                lock.unlock()
                stack?.unregisterTCP(localPort: localPort)
                rx?.completion(nil, true, nil)
                return
            }
            if let fSeq = finSeq, let fAt = finSentAt, now.timeIntervalSince(fAt) >= rto {
                finSentAt = now
                let ack = rcvNxt
                let wnd = advertisedRcvWindowLocked()
                lock.unlock()
                sendSegment(seq: fSeq, ack: ack, flags: Self.flagFIN | Self.flagACK, window: wnd, payload: Data())
                return
            }
            lock.unlock()
        case .closed:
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
        oooSegments.removeAll()
        pendingSendBuffer.removeAll()
        pendingSendOffset = 0
        lock.unlock()

        stack?.unregisterTCP(localPort: localPort)
        cc?(.failure(error))
        rx?.completion(nil, true, error)
        fail?(error)
    }

    private func makeSYNOptions() -> Data {
        let m = UInt16(max(536, min(mss, 8960)))
        return Data([
            0x02, 0x04, UInt8(m >> 8), UInt8(m & 0xFF), // MSS
            0x01,                                        // NOP
            0x03, 0x03, Self.rcvWScale                   // Window Scale
        ])
    }

    private static func parseWindowScale(in options: Data) -> UInt8 {
        var i = options.startIndex
        while i < options.endIndex {
            let kind = options[i]
            if kind == 0 { break }
            if kind == 1 { i += 1; continue }
            guard i + 1 < options.endIndex else { break }
            let len = Int(options[i + 1])
            guard len >= 2, i + len <= options.endIndex else { break }
            if kind == 3 && len == 3 {
                return min(14, options[i + 2])
            }
            i += len
        }
        return 0
    }

    private func advertisedRcvWindowLocked() -> UInt16 {
        let free = max(0, Self.maxRecvBuffer - recvCount)
        let scaled = free >> Int(Self.rcvWScale)
        return UInt16(min(65535, scaled))
    }

    private func appendReceiveLocked(_ data: Data) {
        let space = Self.maxRecvBuffer - recvCount
        guard space > 0 else { return }
        if data.count <= space {
            recvBuffer.append(data)
        } else {
            recvBuffer.append(data.prefix(space))
        }
    }

    private func drainOOOLocked() {
        while let seg = oooSegments.removeValue(forKey: rcvNxt) {
            appendReceiveLocked(seg)
            rcvNxt &+= UInt32(seg.count)
        }
    }

    private func drainSendLocked(now: Date) -> ([(UInt32, Data)], UInt32, UInt16) {
        guard state == .established, pendingSendCount > 0 else {
            return ([], rcvNxt, advertisedRcvWindowLocked())
        }
        let avail = max(0, sndWnd - unackedCount)
        guard avail > 0 else {
            return ([], rcvNxt, advertisedRcvWindowLocked())
        }
        let toSendCount = min(avail, pendingSendCount)
        var chunks: [(UInt32, Data)] = []
        var offset = 0
        while offset < toSendCount {
            let chunkLen = min(mss, toSendCount - offset)
            let start = pendingSendBuffer.startIndex + pendingSendOffset + offset
            let slice = Data(pendingSendBuffer[start..<(start + chunkLen)])
            chunks.append((sndNxt, slice))
            if rttMeasureSeq == nil {
                rttMeasureSeq = sndNxt &+ UInt32(slice.count)
                rttMeasureSentAt = now
            }
            sndNxt &+= UInt32(slice.count)
            unackedBuffer.append(slice)
            offset += chunkLen
        }
        consumePendingSendLocked(toSendCount)
        if !chunks.isEmpty { lastDataSentAt = now }
        return (chunks, rcvNxt, advertisedRcvWindowLocked())
    }

    private func updateRTOLocked(sample: TimeInterval) {
        let s = max(0.01, min(10.0, sample))
        if srtt == 0 {
            srtt = s
            rttvar = s / 2.0
        } else {
            rttvar = 0.75 * rttvar + 0.25 * abs(srtt - s)
            srtt = 0.875 * srtt + 0.125 * s
        }
        rto = max(0.2, min(4.0, srtt + 4.0 * rttvar))
    }

    private func sendSegment(seq: UInt32, ack: UInt32, flags: UInt8,
                             window: UInt16, options: Data = Data(), payload: Data) {
        let hdrBytes = 20 + options.count
        let doffByte = UInt8((hdrBytes / 4) << 4)
        var seg = Data(capacity: hdrBytes + payload.count)
        seg.appendBE16(localPort)
        seg.appendBE16(remotePort)
        seg.appendBE32(seq)
        seg.appendBE32(ack)
        seg.append(doffByte)
        seg.append(flags)
        seg.appendBE16(window)
        seg.appendBE16(0) // checksum placeholder
        seg.appendBE16(0) // urgent ptr
        if !options.isEmpty { seg.append(options) }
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
