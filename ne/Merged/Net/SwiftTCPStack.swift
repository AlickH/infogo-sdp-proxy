import Foundation

/// 纯 Swift 单线程用户态 TCP/IP 协议栈（RFC 9293，支持 IPv4 与 IPv6）。
///
/// 替代原 `hev-socks5-tunnel` + `hev-task-system` + `liblwip` + `libyaml` + `lwip_bridge.c`：
///   - 直接消费 `PacketDispatcher` 喂入的原始 IPv4/IPv6 包，通过 `onOutput` 写回 utun；
///   - 三次握手完成后通过 `onAccept` 交付连接 ID 与真实四元组，零 `socketpair`、零本地 SOCKS5 跳板；
///   - 完整实现 MSS / Window Scale、乱序重组、滑动窗口、快速重传、RTO 指数退避、零窗口探测、
///     半关闭（FIN）与 RST 拆除；
///   - 所有方法由调用方在同一串行队列（`LwIPDirectBridge.shared.queue`）上调用，栈内零锁。
final class SwiftTCPStack {
    // MARK: - 回调类型

    typealias OutputCallback = (Data) -> Void
    typealias AcceptCallback = (UInt64, String, UInt16, String, UInt16, Bool) -> Void
    typealias RecvCallback = (UInt64, Data?, Bool) -> Void
    typealias SentCallback = (UInt64, Int) -> Void
    typealias ErrCallback = (UInt64, Int32) -> Void

    // MARK: - 常量

    private static let flagFIN: UInt8 = 0x01
    private static let flagSYN: UInt8 = 0x02
    private static let flagRST: UInt8 = 0x04
    private static let flagPSH: UInt8 = 0x08
    private static let flagACK: UInt8 = 0x10

    #if os(macOS)
    private static let maxSendBuf = 262_144
    private static let maxRcvWnd = 262_144
    private static let localWscale: UInt8 = 6
    #else
    private static let maxSendBuf = 65_536
    private static let maxRcvWnd = 65_536
    private static let localWscale: UInt8 = 4
    #endif

    private static let maxOOOSegments = 64
    private static let initialRTOMs: UInt64 = 250
    private static let maxRTOMs: UInt64 = 8_000
    private static let maxRTORetries = 8
    private static let persistInitialMs: UInt64 = 500
    private static let persistMaxMs: UInt64 = 5_000
    private static let persistMaxRetries = 16
    private static let synReceivedTimeoutMs: UInt64 = 15_000
    private static let finWait2TimeoutMs: UInt64 = 30_000
    private static let timeWaitTimeoutMs: UInt64 = 5_000
    private static let maxTimeWaitExtensions = 4
    private static let maxConnections = 4096
    private static let maxSynReceived = 1024
    private static let delayedAckMs: UInt64 = 40
    private static let closeWaitIdleTimeoutMs: UInt64 = 300_000
    private static let establishedIdleTimeoutMs: UInt64 = 1_800_000

    // MARK: - 值类型地址与四元组（零堆分配查找）

    private struct IPAddr: Hashable {
        let hi: UInt64
        let lo: UInt64
        let isV6: Bool

        static func v4(_ addr: UInt32) -> IPAddr {
            IPAddr(hi: 0, lo: UInt64(addr), isV6: false)
        }

        static func v6(_ hi: UInt64, _ lo: UInt64) -> IPAddr {
            IPAddr(hi: hi, lo: lo, isV6: true)
        }

        var v4Value: UInt32 { UInt32(truncatingIfNeeded: lo) }

        func formattedString() -> String {
            if !isV6 {
                let v = v4Value
                return "\(v >> 24).\((v >> 16) & 0xff).\((v >> 8) & 0xff).\(v & 0xff)"
            }
            var addr = in6_addr()
            var hiBE = hi.bigEndian
            var loBE = lo.bigEndian
            withUnsafeMutableBytes(of: &addr) { dst in
                withUnsafeBytes(of: &hiBE) { src in
                    _ = memcpy(dst.baseAddress!, src.baseAddress!, 8)
                }
                withUnsafeBytes(of: &loBE) { src in
                    _ = memcpy(dst.baseAddress!.advanced(by: 8), src.baseAddress!, 8)
                }
            }
            var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
            let ptr = inet_ntop(AF_INET6, &addr, &buf, socklen_t(INET6_ADDRSTRLEN))
            if ptr != nil {
                return buf.withUnsafeBufferPointer { bp in
                    String(cString: bp.baseAddress!)
                }
            }
            return "::"
        }
    }

    private struct FourTuple: Hashable {
        let srcIP: IPAddr
        let srcPort: UInt16
        let dstIP: IPAddr
        let dstPort: UInt16
    }

    // MARK: - TCP 连接状态机

    private enum ConnState {
        case synReceived
        case established
        case closeWait
        case finWait1
        case finWait2
        case closing
        case lastAck
        case timeWait
        case closed
    }

    private struct OOOSegment {
        var seq: UInt32
        var data: Data
        var fin: Bool
    }

    private final class Conn {
        let id: UInt64
        let tuple: FourTuple
        var state: ConnState = .synReceived
        var accepted = false
        var peerClosed = false
        var localClosed = false

        var iss: UInt32
        var sndUna: UInt32
        var sndNxt: UInt32
        var sndWnd: UInt32 = 65535
        var sndWscale: UInt8 = 0
        var sndWl1: UInt32 = 0
        var sndWl2: UInt32 = 0

        var rcvNxt: UInt32
        var rcvWnd: Int = SwiftTCPStack.maxRcvWnd
        var lastAdvRcvWnd: Int = SwiftTCPStack.maxRcvWnd
        var rcvWscale: UInt8 = 0
        var peerMSS: Int = 1460

        var sendBuf = Data()
        var sendBufHead = 0
        var finQueued = false
        var finSent = false
        var finSeq: UInt32 = 0

        var ooo: [OOOSegment] = []
        var oooBytes = 0
        var unackedRxPackets = 0
        var delayedAckPending = false
        var dupAckCount = 0

        var rtoDeadlineMs: UInt64 = 0
        var rtoIntervalMs: UInt64 = SwiftTCPStack.initialRTOMs
        var rtoRetries = 0
        var persistDeadlineMs: UInt64 = 0
        var persistIntervalMs: UInt64 = SwiftTCPStack.persistInitialMs
        var persistRetries = 0
        var stateDeadlineMs: UInt64 = 0
        var timeWaitExtensions = 0
        var lastActivityMs: UInt64 = 0

        init(id: UInt64, tuple: FourTuple, iss: UInt32, rcvNxt: UInt32) {
            self.id = id
            self.tuple = tuple
            self.iss = iss
            self.sndUna = iss
            self.sndNxt = iss &+ 1
            self.rcvNxt = rcvNxt
        }

        var activeSendBytes: Int { sendBuf.count - sendBufHead }

        var dataInFlight: Int {
            if finSent { return activeSendBytes }
            return min(activeSendBytes, Int(sndNxt &- sndUna))
        }

        var unsentBytes: Int {
            max(0, activeSendBytes - dataInFlight)
        }
    }

    // MARK: - 栈实例状态

    private var mtu: Int = 1500
    private var nextConnID: UInt64 = 1
    private var ipID: UInt16 = 1
    private var connsByTuple: [FourTuple: Conn] = [:]
    private var connsByID: [UInt64: Conn] = [:]

    private var onOutput: OutputCallback?
    private var onAccept: AcceptCallback?
    private var onRecv: RecvCallback?
    private var onSent: SentCallback?
    private var onErr: ErrCallback?
    private var initialized = false
    /// 单调时钟；自测注入假时钟驱动超时与重传路径。
    var timeSource: () -> UInt64 = SwiftTCPStack.monotonicNowMs

    func currentTimeMs() -> UInt64 { timeSource() }

    /// 最近一个需要唤醒的定时器期限（绝对毫秒）；nil 表示当前没有定时工作。
    ///
    /// 桥接层按此动态挂一次性定时器，空闲连接不再按固定频率轮询。
    func nextTimerDeadlineMs() -> UInt64? {
        guard initialized else { return nil }
        let now = currentTimeMs()
        var earliest: UInt64?
        func consider(_ deadline: UInt64) {
            guard deadline > 0 else { return }
            if earliest == nil || deadline < earliest! { earliest = deadline }
        }
        for conn in connsByID.values where conn.state != .closed {
            consider(conn.stateDeadlineMs)
            consider(conn.rtoDeadlineMs)
            consider(conn.persistDeadlineMs)
            if conn.delayedAckPending && conn.state != .timeWait && conn.state != .synReceived {
                consider(now &+ Self.delayedAckMs)
            }
            switch conn.state {
            case .established:
                consider(conn.lastActivityMs &+ Self.establishedIdleTimeoutMs)
            case .closeWait:
                consider(conn.lastActivityMs &+ Self.closeWaitIdleTimeoutMs)
            default:
                break
            }
        }
        return earliest
    }

    // MARK: - 生命周期接口

    func start(
        mtu: Int,
        onOutput: @escaping OutputCallback,
        onAccept: @escaping AcceptCallback,
        onRecv: @escaping RecvCallback,
        onSent: @escaping SentCallback,
        onErr: @escaping ErrCallback
    ) {
        shutdown()
        self.mtu = max(576, min(mtu, 9000))
        self.onOutput = onOutput
        self.onAccept = onAccept
        self.onRecv = onRecv
        self.onSent = onSent
        self.onErr = onErr
        self.initialized = true
    }

    func shutdown() {
        connsByTuple.removeAll(keepingCapacity: false)
        connsByID.removeAll(keepingCapacity: false)
        onOutput = nil
        onAccept = nil
        onRecv = nil
        onSent = nil
        onErr = nil
        initialized = false
    }

    func activeConnections() -> UInt32 {
        UInt32(connsByID.count)
    }

    // MARK: - 上层流控制接口

    func write(connID: UInt64, data: Data) -> Int {
        guard initialized, let conn = connsByID[connID] else { return -1 }
        guard conn.state == .established || conn.state == .closeWait else { return -1 }
        guard !conn.finQueued else { return -1 }
        let avail = max(0, Self.maxSendBuf - conn.activeSendBytes)
        if avail == 0 { return 0 }
        let take = min(avail, data.count)
        if take == 0 { return 0 }
        if take == data.count {
            conn.sendBuf.append(data)
        } else {
            conn.sendBuf.append(data[data.startIndex..<(data.startIndex + take)])
        }
        let now = currentTimeMs()
        conn.lastActivityMs = now
        flushSend(conn, nowMs: now)
        return take
    }

    func sndbuf(connID: UInt64) -> UInt32 {
        guard initialized, let conn = connsByID[connID] else { return 0 }
        guard conn.state == .established || conn.state == .closeWait else { return 0 }
        return UInt32(max(0, Self.maxSendBuf - conn.activeSendBytes))
    }

    func recved(connID: UInt64, length: Int) {
        guard initialized, length > 0, let conn = connsByID[connID] else { return }
        guard conn.state != .closed && conn.state != .timeWait else { return }
        conn.rcvWnd = min(Self.maxRcvWnd, conn.rcvWnd + length)
        let threshold = min(Self.maxRcvWnd / 4, 32_768)
        let wasZeroOrTiny = conn.lastAdvRcvWnd < conn.peerMSS && conn.rcvWnd >= conn.peerMSS
        if wasZeroOrTiny || (conn.rcvWnd - conn.lastAdvRcvWnd) >= threshold {
            sendPureAck(conn)
        }
    }

    func shutdownWrite(connID: UInt64) {
        guard initialized, let conn = connsByID[connID] else { return }
        guard !conn.finQueued else { return }
        guard conn.state == .established || conn.state == .closeWait else { return }
        conn.finQueued = true
        let now = currentTimeMs()
        conn.lastActivityMs = now
        flushSend(conn, nowMs: now)
    }

    func close(connID: UInt64) {
        guard initialized, let conn = connsByID[connID] else { return }
        conn.localClosed = true
        let now = currentTimeMs()
        conn.lastActivityMs = now
        if conn.state == .established || conn.state == .closeWait {
            conn.finQueued = true
            flushSend(conn, nowMs: now)
        } else if conn.state == .synReceived {
            abort(connID: connID)
        }
    }

    func abort(connID: UInt64) {
        guard initialized, let conn = connsByID[connID] else { return }
        if conn.state != .closed && conn.state != .timeWait {
            sendSegment(
                tuple: conn.tuple,
                seq: conn.sndNxt,
                ack: conn.rcvNxt,
                flags: Self.flagRST | Self.flagACK,
                window: 0,
                options: nil,
                payload: nil
            )
        }
        removeConn(conn)
    }

    // MARK: - 定时器驱动

    func timerTick() {
        guard initialized, !connsByID.isEmpty else { return }
        let now = currentTimeMs()
        let snapshot = Array(connsByID.values)
        for conn in snapshot {
            guard conn.state != .closed else { continue }

            // 1) 状态超时（TIME_WAIT / FIN_WAIT_2 / SYN_RECEIVED）
            if conn.stateDeadlineMs > 0 && now >= conn.stateDeadlineMs {
                let notifyErr = conn.accepted && !conn.localClosed && conn.state != .timeWait
                if conn.state == .synReceived || conn.state == .finWait2 {
                    sendReset(conn)
                }
                removeConn(conn)
                if notifyErr {
                    onErr?(conn.id, ETIMEDOUT)
                }
                continue
            }

            // 2) 空闲兜底回收：CLOSE_WAIT 下应用迟迟不收尾，或 ESTABLISHED 对端已失联却无任何活动
            let idleTimeoutMs: UInt64
            switch conn.state {
            case .established:
                idleTimeoutMs = Self.establishedIdleTimeoutMs
            case .closeWait:
                idleTimeoutMs = Self.closeWaitIdleTimeoutMs
            default:
                idleTimeoutMs = 0
            }
            if idleTimeoutMs > 0 && now >= conn.lastActivityMs &+ idleTimeoutMs {
                let notifyErr = conn.accepted && !conn.localClosed
                sendReset(conn)
                removeConn(conn)
                if notifyErr {
                    onErr?(conn.id, ETIMEDOUT)
                }
                continue
            }

            // 3) 延迟 ACK 刷新
            if conn.delayedAckPending && conn.state != .timeWait && conn.state != .synReceived {
                sendPureAck(conn)
            }

            // 4) RTO 超时重传
            if conn.rtoDeadlineMs > 0 && now >= conn.rtoDeadlineMs {
                if conn.rtoRetries >= Self.maxRTORetries {
                    let notifyErr = conn.accepted && !conn.localClosed
                    sendReset(conn)
                    removeConn(conn)
                    if notifyErr {
                        onErr?(conn.id, ETIMEDOUT)
                    }
                    continue
                }
                conn.rtoRetries += 1
                conn.rtoIntervalMs = min(conn.rtoIntervalMs * 2, Self.maxRTOMs)
                conn.rtoDeadlineMs = now + conn.rtoIntervalMs
                retransmitOldest(conn)
                continue
            }

            // 5) 零窗口持续探测
            if conn.persistDeadlineMs > 0 && now >= conn.persistDeadlineMs {
                let pendingFin = conn.finQueued && !conn.finSent
                if conn.sndWnd == 0 && (conn.unsentBytes > 0 || pendingFin) {
                    if conn.persistRetries >= Self.persistMaxRetries {
                        let notifyErr = conn.accepted && !conn.localClosed
                        sendReset(conn)
                        removeConn(conn)
                        if notifyErr {
                            onErr?(conn.id, ETIMEDOUT)
                        }
                        continue
                    }
                    conn.persistRetries += 1
                    sendZeroWindowProbe(conn)
                    conn.persistIntervalMs = min(conn.persistIntervalMs * 2, Self.persistMaxMs)
                    conn.persistDeadlineMs = now + conn.persistIntervalMs
                } else {
                    conn.persistDeadlineMs = 0
                    conn.persistRetries = 0
                }
            }
        }
    }

    // MARK: - 入站 IP 包入口

    func input(_ packet: Data) {
        guard initialized, packet.count >= 20 else { return }
        packet.withUnsafeBytes { raw in
            guard let base = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
            let count = raw.count
            let version = base[0] >> 4
            let srcIP: IPAddr
            let dstIP: IPAddr
            let tcpOffset: Int
            let tcpLen: Int

            if version == 4 {
                let ihl = Int(base[0] & 0x0f) * 4
                guard ihl >= 20, ihl <= count else { return }
                let totalLen = Int(Self.readU16(base, 2))
                guard totalLen >= ihl, totalLen <= count else { return }
                // 丢弃 IPv4 分片
                let frag = Self.readU16(base, 6)
                guard (frag & 0x3fff) == 0 else { return }
                guard base[9] == 6 else { return }
                srcIP = .v4(Self.readU32(base, 12))
                dstIP = .v4(Self.readU32(base, 16))
                tcpOffset = ihl
                tcpLen = totalLen - ihl
            } else if version == 6 {
                guard count >= 40 else { return }
                let payloadLen = Int(Self.readU16(base, 4))
                let totalLen = 40 + payloadLen
                guard totalLen <= count else { return }
                srcIP = .v6(Self.readU64(base, 8), Self.readU64(base, 16))
                dstIP = .v6(Self.readU64(base, 24), Self.readU64(base, 32))
                var nextHdr = base[6]
                var off = 40
                var hops = 0
                while nextHdr != 6 && hops < 4 {
                    if nextHdr == 0 || nextHdr == 43 || nextHdr == 60 {
                        guard off + 2 <= totalLen else { return }
                        let extNext = base[off]
                        let extLen = (Int(base[off + 1]) + 1) * 8
                        guard off + extLen <= totalLen else { return }
                        nextHdr = extNext
                        off += extLen
                        hops += 1
                    } else {
                        return
                    }
                }
                guard nextHdr == 6 else { return }
                tcpOffset = off
                tcpLen = totalLen - off
            } else {
                return
            }

            guard tcpLen >= 20 else { return }
            let tcpBase = base.advanced(by: tcpOffset)
            let dataOff = Int(tcpBase[12] >> 4) * 4
            guard dataOff >= 20, dataOff <= tcpLen else { return }

            // 校验 TCP 校验和（含伪首部）：input 仅收本机 utun 出站包，属协议健壮性加固
            var csum: UInt32 = 0
            if version == 4 {
                csum &+= Self.sumBytes(base.advanced(by: 12), 8)
                csum &+= 6
                csum &+= UInt32(tcpLen)
            } else {
                csum &+= Self.sumBytes(base.advanced(by: 8), 32)
                csum &+= UInt32(tcpLen >> 16)
                csum &+= UInt32(tcpLen & 0xffff)
                csum &+= 6
            }
            csum &+= Self.sumBytes(tcpBase, tcpLen)
            guard Self.finalizeChecksum(csum) == 0 else { return }

            let srcPort = Self.readU16(tcpBase, 0)
            let dstPort = Self.readU16(tcpBase, 2)
            let segSeq = Self.readU32(tcpBase, 4)
            let segAck = Self.readU32(tcpBase, 8)
            let flags = tcpBase[13]
            let hdrWin = Self.readU16(tcpBase, 14)

            let payloadLen = tcpLen - dataOff
            let payload: Data
            if payloadLen > 0 {
                payload = Data(bytes: tcpBase.advanced(by: dataOff), count: payloadLen)
            } else {
                payload = Data()
            }

            let tuple = FourTuple(srcIP: srcIP, srcPort: srcPort, dstIP: dstIP, dstPort: dstPort)
            let now = currentTimeMs()

            if let conn = connsByTuple[tuple] {
                handleExistingConn(
                    conn,
                    tcpBase: tcpBase,
                    optLen: dataOff - 20,
                    segSeq: segSeq,
                    segAck: segAck,
                    flags: flags,
                    hdrWin: hdrWin,
                    payload: payload,
                    nowMs: now
                )
            } else {
                handleNewSegment(
                    tuple: tuple,
                    tcpBase: tcpBase,
                    optLen: dataOff - 20,
                    segSeq: segSeq,
                    segAck: segAck,
                    flags: flags,
                    hdrWin: hdrWin,
                    payloadLen: payloadLen,
                    nowMs: now
                )
            }
        }
    }

    // MARK: - 新建连接（SYN）与无状态 RST

    private func handleNewSegment(
        tuple: FourTuple,
        tcpBase: UnsafePointer<UInt8>,
        optLen: Int,
        segSeq: UInt32,
        segAck: UInt32,
        flags: UInt8,
        hdrWin: UInt16,
        payloadLen: Int,
        nowMs: UInt64
    ) {
        if (flags & Self.flagRST) != 0 { return }

        let isSYN = (flags & Self.flagSYN) != 0
        let isACK = (flags & Self.flagACK) != 0
        guard isSYN && !isACK else {
            // 未知连接的非 SYN 包：回无状态 RST，让残留 socket 立刻失败
            if isACK {
                sendSegment(
                    tuple: tuple,
                    seq: segAck,
                    ack: 0,
                    flags: Self.flagRST,
                    window: 0,
                    options: nil,
                    payload: nil
                )
            } else {
                let segLen = UInt32(payloadLen) &+ ((flags & Self.flagFIN) != 0 ? 1 : 0) &+ (isSYN ? 1 : 0)
                sendSegment(
                    tuple: tuple,
                    seq: 0,
                    ack: segSeq &+ segLen,
                    flags: Self.flagRST | Self.flagACK,
                    window: 0,
                    options: nil,
                    payload: nil
                )
            }
            return
        }

        // 半连接配额：SYN 洪泛时先回收最旧的 SYN_RECEIVED，避免占满整张连接表
        let synCount = connsByID.values.reduce(0) { $0 + ($1.state == .synReceived ? 1 : 0) }
        if synCount >= Self.maxSynReceived {
            reapOldestSynReceived(removingAtLeast: synCount - Self.maxSynReceived + 1)
        }
        if connsByID.count >= Self.maxConnections {
            // 超限时先回收 TIME_WAIT，再回收最旧半连接，仍无空间才发 RST
            reapTimeWait()
            if connsByID.count >= Self.maxConnections {
                reapOldestSynReceived(removingAtLeast: connsByID.count - Self.maxConnections + 1)
            }
            if connsByID.count >= Self.maxConnections {
                sendSegment(
                    tuple: tuple,
                    seq: 0,
                    ack: segSeq &+ 1,
                    flags: Self.flagRST | Self.flagACK,
                    window: 0,
                    options: nil,
                    payload: nil
                )
                return
            }
        }

        let opts = Self.parseSynOptions(tcpBase.advanced(by: 20), len: optLen)
        let localMSS = max(536, mtu - (tuple.srcIP.isV6 ? 60 : 40))
        let defaultPeerMSS = tuple.srcIP.isV6 ? 1220 : 536
        let iss = UInt32.random(in: 1...UInt32.max)
        let connID = nextConnID
        nextConnID &+= 1

        let conn = Conn(id: connID, tuple: tuple, iss: iss, rcvNxt: segSeq &+ 1)
        conn.peerMSS = max(1, min(localMSS, opts.mss ?? defaultPeerMSS))
        conn.lastActivityMs = nowMs
        if let peerWS = opts.wscale {
            conn.sndWscale = min(peerWS, 14)
            conn.rcvWscale = Self.localWscale
        } else {
            conn.sndWscale = 0
            conn.rcvWscale = 0
        }
        // RFC 7323: SYN 包中的 window 字段不缩放
        conn.sndWnd = UInt32(hdrWin)
        conn.state = .synReceived
        conn.rtoIntervalMs = Self.initialRTOMs
        conn.rtoDeadlineMs = nowMs + conn.rtoIntervalMs
        conn.stateDeadlineMs = nowMs + Self.synReceivedTimeoutMs

        connsByTuple[tuple] = conn
        connsByID[connID] = conn
        sendSynAck(conn)
    }

    // MARK: - 既有连接状态机处理

    private func handleExistingConn(
        _ conn: Conn,
        tcpBase: UnsafePointer<UInt8>,
        optLen: Int,
        segSeq: UInt32,
        segAck: UInt32,
        flags: UInt8,
        hdrWin: UInt16,
        payload: Data,
        nowMs: UInt64
    ) {
        let isSYN = (flags & Self.flagSYN) != 0
        let isACK = (flags & Self.flagACK) != 0
        let isRST = (flags & Self.flagRST) != 0
        let isFIN = (flags & Self.flagFIN) != 0

        // TIME_WAIT 状态：只接受序号更新的新 SYN 复用；重复 FIN 回 ACK 但限制顺延次数
        if conn.state == .timeWait {
            if isRST {
                if segSeq == conn.rcvNxt {
                    removeConn(conn)
                }
                return
            }
            if isSYN && !isACK {
                if Self.seqGT(segSeq, conn.rcvNxt) {
                    removeConn(conn)
                    handleNewSegment(
                        tuple: conn.tuple,
                        tcpBase: tcpBase,
                        optLen: optLen,
                        segSeq: segSeq,
                        segAck: segAck,
                        flags: flags,
                        hdrWin: hdrWin,
                        payloadLen: payload.count,
                        nowMs: nowMs
                    )
                } else {
                    sendPureAck(conn)
                }
                return
            }
            if isFIN || !payload.isEmpty {
                if conn.timeWaitExtensions < Self.maxTimeWaitExtensions {
                    conn.timeWaitExtensions += 1
                    conn.stateDeadlineMs = nowMs + Self.timeWaitTimeoutMs
                }
                sendPureAck(conn)
            }
            return
        }

        // RST 处理
        if isRST {
            if conn.state == .synReceived {
                if isACK && segAck == conn.sndNxt {
                    let notifyErr = conn.accepted && !conn.localClosed
                    removeConn(conn)
                    if notifyErr {
                        onErr?(conn.id, ECONNRESET)
                    }
                }
                return
            }
            // RFC 5961: 只有序号精确等于 RCV.NXT 的 RST 才重置；窗口内其他序号回挑战 ACK
            if segSeq == conn.rcvNxt {
                let notifyErr = conn.accepted && !conn.localClosed
                removeConn(conn)
                if notifyErr {
                    onErr?(conn.id, ECONNRESET)
                }
            } else if conn.rcvWnd > 0,
                      Self.seqGT(segSeq, conn.rcvNxt),
                      Self.seqLT(segSeq, conn.rcvNxt &+ UInt32(conn.rcvWnd)) {
                sendPureAck(conn)
            }
            return
        }

        conn.lastActivityMs = nowMs

        // SYN_RECEIVED 状态
        if conn.state == .synReceived {
            if isSYN && !isACK && segSeq &+ 1 == conn.rcvNxt {
                // 对端重传 SYN：重发 SYN-ACK
                sendSynAck(conn)
                return
            }
            guard isACK else { return }
            if isSYN {
                // 同步态收到 SYN：回挑战 ACK 并丢弃
                sendPureAck(conn)
                return
            }
            guard segSeq == conn.rcvNxt else {
                sendPureAck(conn)
                return
            }
            guard segAck == conn.sndNxt else {
                // 错误 ACK：回 RST
                sendSegment(
                    tuple: conn.tuple,
                    seq: segAck,
                    ack: 0,
                    flags: Self.flagRST,
                    window: 0,
                    options: nil,
                    payload: nil
                )
                return
            }
            conn.sndUna = segAck
            conn.sndWnd = UInt32(hdrWin) << UInt32(conn.sndWscale)
            conn.sndWl1 = segSeq
            conn.sndWl2 = segAck
            conn.state = .established
            conn.rtoDeadlineMs = 0
            conn.rtoRetries = 0
            conn.rtoIntervalMs = Self.initialRTOMs
            conn.stateDeadlineMs = 0
            conn.accepted = true

            let srcIPStr = conn.tuple.srcIP.formattedString()
            let dstIPStr = conn.tuple.dstIP.formattedString()
            onAccept?(
                conn.id,
                srcIPStr,
                conn.tuple.srcPort,
                dstIPStr,
                conn.tuple.dstPort,
                conn.tuple.srcIP.isV6
            )
            // 若回调中已被上层 abort/close，停止后续处理
            guard conn.state != .closed else { return }
            // 如果三次握手最后一个 ACK 顺带携带数据或 FIN，继续走正常接收路径
            if !payload.isEmpty || isFIN {
                processIncomingDataAndFin(conn, segSeq: segSeq, payload: payload, isFIN: isFIN, nowMs: nowMs)
            }
            return
        }

        // ESTABLISHED / CLOSE_WAIT / FIN_WAIT_1 / FIN_WAIT_2 / CLOSING / LAST_ACK
        if isSYN {
            // RFC 5961: 同步态收到 SYN 一律回挑战 ACK，不当作新连接或数据
            sendPureAck(conn)
            return
        }
        guard isACK else { return }
        if !processAck(conn, segSeq: segSeq, segAck: segAck, hdrWin: hdrWin,
                       hasDataOrFin: !payload.isEmpty || isFIN, nowMs: nowMs) {
            return
        }
        if conn.state == .closed { return }

        if !payload.isEmpty || isFIN {
            processIncomingDataAndFin(conn, segSeq: segSeq, payload: payload, isFIN: isFIN, nowMs: nowMs)
        } else if Self.seqLT(segSeq, conn.rcvNxt) {
            // Keepalive 探测或旧包：回纯 ACK
            sendPureAck(conn)
        }
    }

    // MARK: - ACK 与发送窗口推进

    /// 返回 false 表示 ACK 非法（确认了未发送数据），整段已丢弃并回 ACK。
    private func processAck(
        _ conn: Conn,
        segSeq: UInt32,
        segAck: UInt32,
        hdrWin: UInt16,
        hasDataOrFin: Bool,
        nowMs: UInt64
    ) -> Bool {
        // 先校验 SEG.ACK 合法性，再更新窗口
        if Self.seqGT(segAck, conn.sndNxt) {
            sendPureAck(conn)
            return false
        }
        guard Self.seqGE(segAck, conn.sndUna) else { return true }

        let oldWnd = conn.sndWnd
        let windowFromSegment = UInt32(hdrWin) << UInt32(conn.sndWscale)
        // RFC 9293：旧段不得覆盖新窗口；同序号段要求 ACK 不旧于上次窗口更新
        if Self.seqLT(conn.sndWl1, segSeq)
            || (conn.sndWl1 == segSeq && Self.seqLE(conn.sndWl2, segAck)) {
            conn.sndWnd = windowFromSegment
            conn.sndWl1 = segSeq
            conn.sndWl2 = segAck
        }
        let newWnd = conn.sndWnd

        if Self.seqGT(segAck, conn.sndUna) {
            let totalAcked = Int(segAck &- conn.sndUna)
            let dataAcked = min(totalAcked, conn.activeSendBytes)
            if dataAcked > 0 {
                conn.sendBufHead += dataAcked
                if conn.sendBufHead >= conn.sendBuf.count {
                    conn.sendBuf.removeAll(keepingCapacity: true)
                    conn.sendBufHead = 0
                } else if conn.sendBufHead >= 65_536 && conn.sendBufHead * 2 >= conn.sendBuf.count {
                    conn.sendBuf.removeFirst(conn.sendBufHead)
                    conn.sendBufHead = 0
                }
            }
            conn.sndUna = segAck
            conn.dupAckCount = 0
            conn.rtoRetries = 0
            conn.rtoIntervalMs = Self.initialRTOMs

            let finAcked = conn.finSent && Self.seqGT(segAck, conn.finSeq)
            if conn.sndUna == conn.sndNxt {
                conn.rtoDeadlineMs = 0
            } else {
                conn.rtoDeadlineMs = nowMs + conn.rtoIntervalMs
            }

            if newWnd > 0 {
                conn.persistDeadlineMs = 0
                conn.persistIntervalMs = Self.persistInitialMs
                conn.persistRetries = 0
            }

            if finAcked {
                switch conn.state {
                case .finWait1:
                    conn.state = .finWait2
                    conn.stateDeadlineMs = nowMs + Self.finWait2TimeoutMs
                case .closing:
                    conn.state = .timeWait
                    conn.stateDeadlineMs = nowMs + Self.timeWaitTimeoutMs
                case .lastAck:
                    removeConn(conn)
                    return true
                default:
                    break
                }
            }

            if dataAcked > 0 {
                onSent?(conn.id, dataAcked)
                if conn.state == .closed { return true }
            }
            flushSend(conn, nowMs: nowMs)
        } else if segAck == conn.sndUna {
            if newWnd > oldWnd {
                // 窗口重开或扩大：清空 persist 计数，有未发数据/延后 FIN 就立即推进
                conn.persistDeadlineMs = 0
                conn.persistIntervalMs = Self.persistInitialMs
                conn.persistRetries = 0
                if conn.unsentBytes > 0 || (conn.finQueued && !conn.finSent) {
                    flushSend(conn, nowMs: nowMs)
                }
            } else if !hasDataOrFin && newWnd == oldWnd && conn.dataInFlight > 0 {
                // 快速重传（3 个重复 ACK）
                conn.dupAckCount += 1
                if conn.dupAckCount == 3 {
                    retransmitOldest(conn)
                }
            }
        }
        return true
    }

    // MARK: - 接收路径（保序 + 乱序重组 + FIN）

    private func processIncomingDataAndFin(
        _ conn: Conn,
        segSeq: UInt32,
        payload: Data,
        isFIN: Bool,
        nowMs: UInt64
    ) {
        // 对端 FIN 已交付后不再接受任何新数据，也不再回调 onRecv
        if conn.peerClosed {
            sendPureAck(conn)
            return
        }

        var seq = segSeq
        var data = payload
        var fin = isFIN

        // 裁剪左侧已接收的重叠字节
        if Self.seqLT(seq, conn.rcvNxt) {
            let overlap = Int(conn.rcvNxt &- seq)
            if overlap >= data.count {
                // 全部载荷都是旧字节；若 FIN 也已过则只回 ACK
                let finSeq = seq &+ UInt32(data.count)
                if !fin || Self.seqLT(finSeq, conn.rcvNxt) {
                    sendPureAck(conn)
                    return
                }
                data = Data()
                seq = conn.rcvNxt
            } else {
                data = Data(data[(data.startIndex + overlap)...])
                seq = conn.rcvNxt
            }
        }

        // 裁剪右侧超出接收窗口的字节
        let wndEnd = conn.rcvNxt &+ UInt32(max(conn.rcvWnd, 0))
        if Self.seqGT(seq, wndEnd) {
            sendPureAck(conn)
            return
        }
        let maxAccept = Int(wndEnd &- seq)
        if data.count > maxAccept {
            data = Data(data[data.startIndex..<(data.startIndex + maxAccept)])
            fin = false
        }

        if seq == conn.rcvNxt {
            var deliveredData = false
            var deliveredFin = false

            if !data.isEmpty {
                conn.rcvNxt &+= UInt32(data.count)
                conn.rcvWnd = max(0, conn.rcvWnd - data.count)
                deliveredData = true
                noteDataDelivered(conn, nowMs: nowMs)
                onRecv?(conn.id, data, false)
                if conn.state == .closed { return }
            }
            if fin {
                conn.rcvNxt &+= 1
                deliveredFin = true
                handlePeerFin(conn, nowMs: nowMs)
                if conn.state == .closed { return }
            }

            // 排空可衔接的乱序段
            if !conn.ooo.isEmpty && !deliveredFin {
                while !conn.ooo.isEmpty && !deliveredFin {
                    if conn.rcvWnd == 0 { break }
                    let first = conn.ooo[0]
                    if Self.seqGT(first.seq, conn.rcvNxt) { break }
                    conn.ooo.removeFirst()
                    conn.oooBytes -= first.data.count
                    var segSeq = first.seq
                    var segData = first.data
                    let segFin = first.fin
                    if Self.seqLT(segSeq, conn.rcvNxt) {
                        let ov = Int(conn.rcvNxt &- segSeq)
                        if ov >= segData.count {
                            let fSeq = segSeq &+ UInt32(segData.count)
                            if !segFin || Self.seqLT(fSeq, conn.rcvNxt) { continue }
                            segData = Data()
                            segSeq = conn.rcvNxt
                        } else {
                            segData = Data(segData[(segData.startIndex + ov)...])
                            segSeq = conn.rcvNxt
                        }
                    } else {
                        segSeq = conn.rcvNxt
                    }
                    let room = conn.rcvWnd
                    if room == 0 {
                        conn.ooo.insert(OOOSegment(seq: segSeq, data: segData, fin: segFin), at: 0)
                        conn.oooBytes += segData.count
                        break
                    }
                    if segData.count > room {
                        // 窗口只够交付前缀：剩余尾部（含 FIN）回插队首，待窗口扩大后继续
                        let prefixEnd = segData.startIndex + room
                        let prefix = segData[segData.startIndex..<prefixEnd]
                        let tail = Data(segData[prefixEnd...])
                        conn.rcvNxt &+= UInt32(room)
                        conn.rcvWnd = 0
                        deliveredData = true
                        noteDataDelivered(conn, nowMs: nowMs)
                        onRecv?(conn.id, Data(prefix), false)
                        if conn.state == .closed { return }
                        conn.ooo.insert(
                            OOOSegment(seq: segSeq &+ UInt32(room), data: tail, fin: segFin),
                            at: 0
                        )
                        conn.oooBytes += tail.count
                        break
                    }
                    if !segData.isEmpty {
                        conn.rcvNxt &+= UInt32(segData.count)
                        conn.rcvWnd = max(0, conn.rcvWnd - segData.count)
                        deliveredData = true
                        noteDataDelivered(conn, nowMs: nowMs)
                        onRecv?(conn.id, segData, false)
                        if conn.state == .closed { return }
                    }
                    if segFin {
                        conn.rcvNxt &+= 1
                        deliveredFin = true
                        handlePeerFin(conn, nowMs: nowMs)
                        if conn.state == .closed { return }
                    }
                }
            }

            if deliveredFin || conn.rcvWnd == 0 {
                sendPureAck(conn)
            } else if deliveredData {
                conn.unackedRxPackets += 1
                if conn.unackedRxPackets >= 2 {
                    sendPureAck(conn)
                } else {
                    conn.delayedAckPending = true
                }
            }
        } else {
            // 乱序包：缓存并立即回 DupACK 触发发送方快速重传；总字节与段数双重上限
            if (!data.isEmpty || fin),
               conn.ooo.count < Self.maxOOOSegments,
               conn.oooBytes + data.count <= Self.maxRcvWnd {
                insertOOO(conn, OOOSegment(seq: seq, data: data, fin: fin))
            }
            sendPureAck(conn)
        }
    }

    private func insertOOO(_ conn: Conn, _ seg: OOOSegment) {
        var idx = 0
        while idx < conn.ooo.count {
            if conn.ooo[idx].seq == seg.seq {
                let oldBytes = conn.ooo[idx].data.count
                var merged = conn.ooo[idx]
                if seg.data.count > merged.data.count {
                    merged.data = seg.data
                }
                merged.fin = merged.fin || seg.fin
                conn.ooo[idx] = merged
                conn.oooBytes += merged.data.count - oldBytes
                return
            }
            if Self.seqGT(conn.ooo[idx].seq, seg.seq) {
                break
            }
            idx += 1
        }
        conn.ooo.insert(seg, at: idx)
        conn.oooBytes += seg.data.count
    }

    private func noteDataDelivered(_ conn: Conn, nowMs: UInt64) {
        conn.lastActivityMs = nowMs
        if conn.state == .finWait2 {
            conn.stateDeadlineMs = nowMs + Self.finWait2TimeoutMs
        }
    }

    private func handlePeerFin(_ conn: Conn, nowMs: UInt64) {
        guard !conn.peerClosed else { return }
        conn.peerClosed = true
        conn.ooo.removeAll(keepingCapacity: false)
        conn.oooBytes = 0
        switch conn.state {
        case .established:
            conn.state = .closeWait
            onRecv?(conn.id, nil, true)
        case .finWait1:
            conn.state = .closing
            onRecv?(conn.id, nil, true)
        case .finWait2:
            conn.state = .timeWait
            conn.stateDeadlineMs = nowMs + Self.timeWaitTimeoutMs
            onRecv?(conn.id, nil, true)
        default:
            break
        }
    }

    // MARK: - 发送路径与重传

    private func flushSend(_ conn: Conn, nowMs: UInt64) {
        guard conn.state == .established || conn.state == .closeWait || conn.state == .finWait1 else {
            return
        }

        while conn.unsentBytes > 0 {
            let inFlight = conn.dataInFlight
            let usable = Int(conn.sndWnd) - inFlight
            if usable <= 0 {
                if inFlight == 0 && conn.sndWnd == 0 {
                    armPersistIfNeeded(conn, nowMs: nowMs)
                }
                break
            }
            let segLen = min(conn.unsentBytes, min(usable, conn.peerMSS))
            let start = conn.sendBuf.startIndex + conn.sendBufHead + inFlight
            // 直接传 sendBuf 切片，避免每段再复制一份中间 Data
            let payload = conn.sendBuf[start..<(start + segLen)]
            let isTail = (inFlight + segLen == conn.activeSendBytes)
            let flags = Self.flagACK | (isTail ? Self.flagPSH : 0)
            let seq = conn.sndNxt
            conn.sndNxt &+= UInt32(segLen)
            sendDataSegment(conn, seq: seq, flags: flags, payload: payload)
            if conn.rtoDeadlineMs == 0 {
                conn.rtoDeadlineMs = nowMs + conn.rtoIntervalMs
            }
        }

        if conn.finQueued && !conn.finSent && conn.unsentBytes == 0 {
            // FIN 也占一个序号：窗口未包含 sndNxt 时延后发送，并纳入零窗口持久探测
            guard Int(conn.sndWnd) > conn.dataInFlight else {
                if conn.sndWnd == 0 {
                    armPersistIfNeeded(conn, nowMs: nowMs)
                }
                return
            }
            conn.finSeq = conn.sndNxt
            conn.sndNxt &+= 1
            conn.finSent = true
            switch conn.state {
            case .established:
                conn.state = .finWait1
            case .closeWait:
                conn.state = .lastAck
            default:
                break
            }
            sendDataSegment(conn, seq: conn.finSeq, flags: Self.flagFIN | Self.flagACK, payload: nil)
            if conn.rtoDeadlineMs == 0 {
                conn.rtoDeadlineMs = nowMs + conn.rtoIntervalMs
            }
        }
    }

    private func armPersistIfNeeded(_ conn: Conn, nowMs: UInt64) {
        guard conn.persistDeadlineMs == 0 else { return }
        conn.persistIntervalMs = Self.persistInitialMs
        conn.persistRetries = 0
        conn.persistDeadlineMs = nowMs + conn.persistIntervalMs
    }

    private func retransmitOldest(_ conn: Conn) {
        if conn.state == .synReceived {
            sendSynAck(conn)
            return
        }
        if conn.dataInFlight > 0 {
            let segLen = min(conn.dataInFlight, conn.peerMSS)
            let start = conn.sendBuf.startIndex + conn.sendBufHead
            let payload = conn.sendBuf[start..<(start + segLen)]
            let flags = Self.flagACK | (segLen == conn.activeSendBytes ? Self.flagPSH : 0)
            sendDataSegment(conn, seq: conn.sndUna, flags: flags, payload: payload)
        } else if conn.finSent {
            sendDataSegment(conn, seq: conn.finSeq, flags: Self.flagFIN | Self.flagACK, payload: nil)
        }
    }

    private func sendZeroWindowProbe(_ conn: Conn) {
        // 以 sndNxt-1 发 0 字节保活段：不推进 sndNxt，对端回 ACK=sndUna 触发窗口更新
        sendDataSegment(conn, seq: conn.sndNxt &- 1, flags: Self.flagACK, payload: nil)
    }

    private func sendReset(_ conn: Conn) {
        sendSegment(
            tuple: conn.tuple,
            seq: conn.sndNxt,
            ack: conn.rcvNxt,
            flags: Self.flagRST | Self.flagACK,
            window: 0,
            options: nil,
            payload: nil
        )
    }

    // MARK: - 报文构造（IPv4/IPv6 + TCP + 校验和）

    private func advertisedWindow(_ conn: Conn) -> UInt16 {
        let scaled = conn.rcvWnd >> Int(conn.rcvWscale)
        let clamped = min(max(scaled, 0), Int(UInt16.max))
        conn.lastAdvRcvWnd = clamped << Int(conn.rcvWscale)
        return UInt16(clamped)
    }

    private func sendSynAck(_ conn: Conn) {
        let localMSS = UInt16(max(536, min(mtu - (conn.tuple.srcIP.isV6 ? 60 : 40), Int(UInt16.max))))
        var opts: [UInt8] = [
            2, 4, UInt8(localMSS >> 8), UInt8(localMSS & 0xff),
        ]
        if conn.rcvWscale > 0 {
            opts.append(contentsOf: [1, 3, 3, conn.rcvWscale])
        }
        // RFC 7323: SYN-ACK 里的 window 字段本身不缩放
        let synWin = UInt16(min(conn.rcvWnd, Int(UInt16.max)))
        conn.lastAdvRcvWnd = Int(synWin)
        sendSegment(
            tuple: conn.tuple,
            seq: conn.iss,
            ack: conn.rcvNxt,
            flags: Self.flagSYN | Self.flagACK,
            window: synWin,
            options: opts,
            payload: nil
        )
    }

    private func sendPureAck(_ conn: Conn) {
        conn.delayedAckPending = false
        conn.unackedRxPackets = 0
        let win = advertisedWindow(conn)
        sendSegment(
            tuple: conn.tuple,
            seq: conn.sndNxt,
            ack: conn.rcvNxt,
            flags: Self.flagACK,
            window: win,
            options: nil,
            payload: nil
        )
    }

    private func sendDataSegment(_ conn: Conn, seq: UInt32, flags: UInt8, payload: Data?) {
        conn.delayedAckPending = false
        conn.unackedRxPackets = 0
        let win = advertisedWindow(conn)
        sendSegment(
            tuple: conn.tuple,
            seq: seq,
            ack: conn.rcvNxt,
            flags: flags,
            window: win,
            options: nil,
            payload: payload
        )
    }

    private func sendSegment(
        tuple: FourTuple,
        seq: UInt32,
        ack: UInt32,
        flags: UInt8,
        window: UInt16,
        options: [UInt8]?,
        payload: Data?
    ) {
        let optCount = options?.count ?? 0
        let tcpHdrLen = 20 + optCount
        let payloadLen = payload?.count ?? 0
        let tcpLen = tcpHdrLen + payloadLen
        let ipHdrLen = tuple.srcIP.isV6 ? 40 : 20
        let totalLen = ipHdrLen + tcpLen

        var pkt = Data(count: totalLen)
        pkt.withUnsafeMutableBytes { raw in
            guard let base = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }

            // 1) IP 头（源/目的与入站四元组互换）
            if !tuple.srcIP.isV6 {
                let id = ipID
                ipID &+= 1
                base[0] = 0x45
                base[1] = 0
                Self.writeU16(base, 2, UInt16(totalLen))
                Self.writeU16(base, 4, id)
                Self.writeU16(base, 6, 0x4000) // DF
                base[8] = 64
                base[9] = 6
                Self.writeU16(base, 10, 0)
                Self.writeU32(base, 12, tuple.dstIP.v4Value)
                Self.writeU32(base, 16, tuple.srcIP.v4Value)
                let ipCsum = Self.finalizeChecksum(Self.sumBytes(base, 20))
                Self.writeU16(base, 10, ipCsum)
            } else {
                base[0] = 0x60
                base[1] = 0
                base[2] = 0
                base[3] = 0
                Self.writeU16(base, 4, UInt16(tcpLen))
                base[6] = 6
                base[7] = 64
                Self.writeU64(base, 8, tuple.dstIP.hi)
                Self.writeU64(base, 16, tuple.dstIP.lo)
                Self.writeU64(base, 24, tuple.srcIP.hi)
                Self.writeU64(base, 32, tuple.srcIP.lo)
            }

            // 2) TCP 头
            let tcp = base.advanced(by: ipHdrLen)
            Self.writeU16(tcp, 0, tuple.dstPort)
            Self.writeU16(tcp, 2, tuple.srcPort)
            Self.writeU32(tcp, 4, seq)
            Self.writeU32(tcp, 8, ack)
            tcp[12] = UInt8((tcpHdrLen / 4) << 4)
            tcp[13] = flags
            Self.writeU16(tcp, 14, window)
            Self.writeU16(tcp, 16, 0)
            Self.writeU16(tcp, 18, 0)

            if let options, !options.isEmpty {
                for i in 0..<options.count {
                    tcp[20 + i] = options[i]
                }
            }
            if let payload, !payload.isEmpty {
                payload.copyBytes(to: tcp.advanced(by: tcpHdrLen), count: payloadLen)
            }

            // 3) TCP 校验和（伪首部 + TCP 头 + 载荷）
            var sum: UInt32 = 0
            if !tuple.srcIP.isV6 {
                sum &+= Self.sumBytes(base.advanced(by: 12), 8)
                sum &+= 6
                sum &+= UInt32(tcpLen)
            } else {
                sum &+= Self.sumBytes(base.advanced(by: 8), 32)
                sum &+= UInt32(tcpLen >> 16)
                sum &+= UInt32(tcpLen & 0xffff)
                sum &+= 6
            }
            sum &+= Self.sumBytes(tcp, tcpLen)
            Self.writeU16(tcp, 16, Self.finalizeChecksum(sum))
        }

        onOutput?(pkt)
    }

    // MARK: - 连接清理

    private func removeConn(_ conn: Conn) {
        conn.state = .closed
        if connsByTuple[conn.tuple]?.id == conn.id {
            connsByTuple.removeValue(forKey: conn.tuple)
        }
        connsByID.removeValue(forKey: conn.id)
    }

    private func reapTimeWait() {
        for conn in Array(connsByID.values) where conn.state == .timeWait {
            removeConn(conn)
        }
    }

    private func reapOldestSynReceived(removingAtLeast count: Int) {
        guard count > 0 else { return }
        let syns = connsByID.values
            .filter { $0.state == .synReceived }
            .sorted { $0.lastActivityMs < $1.lastActivityMs }
        for victim in syns.prefix(count) {
            removeConn(victim)
        }
    }

    // MARK: - 工具函数

    private struct SynOptions {
        var mss: Int?
        var wscale: UInt8?
    }

    private static func parseSynOptions(_ ptr: UnsafePointer<UInt8>, len: Int) -> SynOptions {
        var out = SynOptions()
        var i = 0
        while i < len {
            let kind = ptr[i]
            if kind == 0 { break }
            if kind == 1 { i += 1; continue }
            guard i + 1 < len else { break }
            let optLen = Int(ptr[i + 1])
            guard optLen >= 2, i + optLen <= len else { break }
            if kind == 2 && optLen == 4 {
                out.mss = Int(readU16(ptr, i + 2))
            } else if kind == 3 && optLen == 3 {
                out.wscale = ptr[i + 2]
            }
            i += optLen
        }
        return out
    }

    @inline(__always)
    private static func seqLT(_ a: UInt32, _ b: UInt32) -> Bool {
        Int32(bitPattern: a &- b) < 0
    }

    @inline(__always)
    private static func seqLE(_ a: UInt32, _ b: UInt32) -> Bool {
        Int32(bitPattern: a &- b) <= 0
    }

    @inline(__always)
    private static func seqGT(_ a: UInt32, _ b: UInt32) -> Bool {
        Int32(bitPattern: a &- b) > 0
    }

    @inline(__always)
    private static func seqGE(_ a: UInt32, _ b: UInt32) -> Bool {
        Int32(bitPattern: a &- b) >= 0
    }

    @inline(__always)
    private static func readU16(_ p: UnsafePointer<UInt8>, _ off: Int) -> UInt16 {
        (UInt16(p[off]) << 8) | UInt16(p[off + 1])
    }

    @inline(__always)
    private static func readU32(_ p: UnsafePointer<UInt8>, _ off: Int) -> UInt32 {
        (UInt32(p[off]) << 24)
            | (UInt32(p[off + 1]) << 16)
            | (UInt32(p[off + 2]) << 8)
            | UInt32(p[off + 3])
    }

    @inline(__always)
    private static func readU64(_ p: UnsafePointer<UInt8>, _ off: Int) -> UInt64 {
        (UInt64(readU32(p, off)) << 32) | UInt64(readU32(p, off + 4))
    }

    @inline(__always)
    private static func writeU16(_ p: UnsafeMutablePointer<UInt8>, _ off: Int, _ v: UInt16) {
        p[off] = UInt8(truncatingIfNeeded: v >> 8)
        p[off + 1] = UInt8(truncatingIfNeeded: v)
    }

    @inline(__always)
    private static func writeU32(_ p: UnsafeMutablePointer<UInt8>, _ off: Int, _ v: UInt32) {
        p[off] = UInt8(truncatingIfNeeded: v >> 24)
        p[off + 1] = UInt8(truncatingIfNeeded: v >> 16)
        p[off + 2] = UInt8(truncatingIfNeeded: v >> 8)
        p[off + 3] = UInt8(truncatingIfNeeded: v)
    }

    @inline(__always)
    private static func writeU64(_ p: UnsafeMutablePointer<UInt8>, _ off: Int, _ v: UInt64) {
        writeU32(p, off, UInt32(truncatingIfNeeded: v >> 32))
        writeU32(p, off + 4, UInt32(truncatingIfNeeded: v))
    }

    private static func sumBytes(_ ptr: UnsafePointer<UInt8>, _ len: Int) -> UInt32 {
        var sum: UInt32 = 0
        var i = 0
        while i + 1 < len {
            sum &+= (UInt32(ptr[i]) << 8) | UInt32(ptr[i + 1])
            i += 2
        }
        if i < len {
            sum &+= UInt32(ptr[i]) << 8
        }
        return sum
    }

    private static func finalizeChecksum(_ sum: UInt32) -> UInt16 {
        var s = sum
        while (s >> 16) != 0 {
            s = (s & 0xffff) + (s >> 16)
        }
        return ~UInt16(truncatingIfNeeded: s)
    }

    private static func monotonicNowMs() -> UInt64 {
        var ts = timespec()
        clock_gettime(CLOCK_MONOTONIC, &ts)
        return UInt64(ts.tv_sec) &* 1_000 &+ UInt64(ts.tv_nsec) / 1_000_000
    }
}
