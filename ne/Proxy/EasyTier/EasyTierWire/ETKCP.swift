import Foundation

/// KCP ARQ 核心：官方 EasyTier 的 `kcp-sys` 用的是 skywind3000/KCP 的
/// `ikcp.c`（子模块固定 commit `7f98058`），这里逐行移植同一份算法，
/// 以便与官方节点在字节层面互通：
///
///   - 段头 24 字节小端：`conv(4) cmd(1) frg(1) wnd(2) ts(4) sn(4) una(4) len(4)`
///   - 发送/接收队列、乱序重排、ACK 列表、RTO 估计、快速重传、拥塞窗口
///   - `nodelay / interval / resend / nc` 与 `ikcp_nodelay` 的钳制语义一致
///   - `stream` 模式（官方 `Kcp::new` 固定 `stream = 1`）
///
/// 与 C 版唯一的差别是无法就地修改调用方缓冲区，因此用 `[UInt8]` 承载段。
/// 非线程安全：调用方（`ETKCPConnection`）必须串行化所有入口。
///
/// 参数与官方 `kcp_proxy.rs` 一致：`mtu=1200, sndwnd=1024, rcvwnd=1024,
/// nodelay=1, interval=5, resend=2, nc=1`（`kcp_proxy` 把 interval 从 10
/// 改成 5；`kcp-sys` 在 `ikcp_nodelay` 之后直接写 `interval` 字段，绕过
/// 后者 10ms 的下限，这里保持同样行为）。
struct ETKCPConfig {
    var conv: UInt32
    var mtu = 1200
    var sndWnd = 1024
    var rcvWnd = 1024
    var nodelay = 1
    var interval = 10
    var resend = 2
    var noCongestionWindow = 1
    var stream = true

    /// 官方 `KcpConfig::new_turbo` + `kcp_proxy` 的 interval 覆盖。
    static func turbo(conv: UInt32, interval: Int = 10) -> ETKCPConfig {
        var config = ETKCPConfig(conv: conv)
        config.interval = interval
        return config
    }
}

final class ETKCPSegment {
    var conv: UInt32 = 0
    var cmd: UInt8 = 0
    var frg: UInt8 = 0
    var wnd: UInt16 = 0
    var ts: UInt32 = 0
    var sn: UInt32 = 0
    var una: UInt32 = 0
    var data: [UInt8] = []
    var resendts: UInt32 = 0
    var rto: UInt32 = 0
    var fastack = 0
    var xmit = 0

    var len: Int { data.count }

    init() {}

    init(copy other: ETKCPSegment) {
        conv = other.conv
        cmd = other.cmd
        frg = other.frg
        wnd = other.wnd
        ts = other.ts
        sn = other.sn
        una = other.una
        data = other.data
        resendts = other.resendts
        rto = other.rto
        fastack = other.fastack
        xmit = other.xmit
    }
}

/// 与 `ikcp.c` 一致的 KCP 连接。
final class ETKCP {
    static let overhead = 24
    static let cmdPush: UInt8 = 81
    static let cmdAck: UInt8 = 82
    static let cmdWask: UInt8 = 83
    static let cmdWins: UInt8 = 84

    static let askSend: UInt32 = 1
    static let askTell: UInt32 = 2

    static let rtoNdl: UInt32 = 30
    static let rtoMin: UInt32 = 100
    static let rtoDef: UInt32 = 200
    static let rtoMax: UInt32 = 60000

    static let wndSnd = 32
    static let wndRcv = 128
    static let mtuDef = 1400
    static let ackFast = 3
    static let intervalDef = 100
    static let deadLink = 20
    static let threshInit: UInt32 = 2
    static let threshMin: UInt32 = 2
    static let probeInit: UInt32 = 7000
    static let probeLimit: UInt32 = 120000
    static let fastackLimit = 5

    let conv: UInt32
    private(set) var mtu: Int
    private(set) var mss: Int
    var stream: Bool

    private(set) var sndUna: UInt32 = 0
    private(set) var sndNxt: UInt32 = 0
    private(set) var rcvNxt: UInt32 = 0
    private(set) var tsRecent: UInt32 = 0
    private(set) var tsLastack: UInt32 = 0
    private(set) var tsProbe: UInt32 = 0
    private(set) var probeWait: UInt32 = 0
    private(set) var sndWnd: Int
    private(set) var rcvWnd: Int
    private(set) var rmtWnd: Int
    private(set) var cwnd: UInt32 = 0
    private(set) var incr: UInt32 = 0
    private(set) var probe: UInt32 = 0
    private var sndQueue: [ETKCPSegment] = []
    private var rcvQueue: [ETKCPSegment] = []
    private var sndBuf: [ETKCPSegment] = []
    private var rcvBuf: [ETKCPSegment] = []
    private(set) var nrcvBuf = 0
    private(set) var nsndBuf = 0
    private(set) var nrcvQue = 0
    private(set) var nsndQue = 0
    private(set) var state: UInt32 = 0
    private var ackList: [(sn: UInt32, ts: UInt32)] = []
    private(set) var rxSrtt: UInt32 = 0
    private(set) var rxRttval: UInt32 = 0
    private(set) var rxRto: UInt32 = 0
    private(set) var rxMinrto: UInt32
    private(set) var current: UInt32 = 0
    private(set) var interval: Int
    private(set) var tsFlush: UInt32
    private(set) var nodelay: Int
    private(set) var updated = 0
    private(set) var ssthresh: UInt32 = ETKCP.threshInit
    private(set) var fastresend: Int
    private(set) var fastlimit: Int
    private(set) var nocwnd: Int
    /// 累计超时重传次数（官方 `kcp->xmit`），只用于观测/测试。
    private(set) var xmit = 0
    /// 累计重传段数（含快速重传），用于验证“丢包时确实补发”。
    private(set) var retransmitted = 0
    let deadLink: Int

    /// 每次 `flush` 产生的段缓冲通过它交给上层；上层负责加 KCP 会话头。
    var output: ((Data) -> Void)?

    private let clock: DispatchTime
    /// 事件驱动下的输出次数与字节数，便于自检统计。
    private(set) var outputPacketCount = 0

    init(config: ETKCPConfig) {
        conv = config.conv
        mtu = ETKCP.mtuDef
        mss = ETKCP.mtuDef - ETKCP.overhead
        stream = config.stream
        sndWnd = ETKCP.wndSnd
        rcvWnd = ETKCP.wndRcv
        rmtWnd = ETKCP.wndRcv
        rxRto = ETKCP.rtoDef
        rxMinrto = ETKCP.rtoMin
        interval = ETKCP.intervalDef
        tsFlush = UInt32(ETKCP.intervalDef)
        nodelay = 0
        fastresend = 0
        fastlimit = ETKCP.fastackLimit
        nocwnd = 0
        deadLink = ETKCP.deadLink
        clock = DispatchTime.now()

        _ = setMTU(config.mtu)
        _ = wndSize(sndWnd: config.sndWnd, rcvWnd: config.rcvWnd)
        _ = noDelay(nodelay: config.nodelay, interval: config.interval,
                    resend: config.resend, nc: config.noCongestionWindow)
        // kcp-sys 在 apply_config 里直接写 interval 字段（绕过 ikcp_nodelay
        // 的 10ms 下限），这样 kcp_proxy 的 interval=5 才生效。
        if config.interval > 0 {
            interval = config.interval
        }
    }

    // MARK: - 时间

    func nowMs() -> UInt32 {
        let elapsed = DispatchTime.now().uptimeNanoseconds &- clock.uptimeNanoseconds
        return UInt32(truncatingIfNeeded: elapsed / 1_000_000)
    }

    var waitsnd: Int { nsndBuf + nsndQue }

    // MARK: - 参数

    @discardableResult
    func setMTU(_ value: Int) -> Bool {
        guard value >= 50, value >= ETKCP.overhead else { return false }
        mtu = value
        mss = value - ETKCP.overhead
        return true
    }

    @discardableResult
    func wndSize(sndWnd: Int, rcvWnd: Int) -> Bool {
        if sndWnd > 0 { self.sndWnd = sndWnd }
        if rcvWnd > 0 { self.rcvWnd = max(rcvWnd, ETKCP.wndRcv) }
        return true
    }

    /// 语义与 `ikcp_nodelay` 相同；`interval` 会被钳制到 [10, 5000]。
    @discardableResult
    func noDelay(nodelay: Int, interval: Int, resend: Int, nc: Int) -> Bool {
        if nodelay >= 0 {
            self.nodelay = nodelay
            rxMinrto = nodelay != 0 ? ETKCP.rtoNdl : ETKCP.rtoMin
        }
        if interval >= 0 {
            var value = interval
            if value > 5000 { value = 5000 } else if value < 10 { value = 10 }
            self.interval = value
        }
        if resend >= 0 { fastresend = resend }
        if nc >= 0 { nocwnd = nc }
        return true
    }

    // MARK: - 发送

    /// 与 `ikcp_send` 一致：stream 模式会先尝试合并进 snd_queue 尾部
    /// 未填满 mss 的段。
    @discardableResult
    func send(_ payload: [UInt8]) -> Int {
        var bytes = payload
        var sent = 0

        if stream && !sndQueue.isEmpty {
            let last = sndQueue[sndQueue.count - 1]
            if last.len < mss {
                let capacity = mss - last.len
                let extend = min(bytes.count, capacity)
                let merged = ETKCPSegment()
                merged.data = last.data
                merged.data.append(contentsOf: bytes[0..<extend])
                merged.frg = 0
                sndQueue.removeLast()
                sndQueue.append(merged)
                bytes.removeFirst(extend)
                sent = extend
            }
        }

        if bytes.isEmpty { return sent }

        let count = max(1, (bytes.count + mss - 1) / mss)
        if count >= ETKCP.wndRcv {
            return sent > 0 ? sent : -2
        }

        var offset = 0
        for index in 0..<count {
            let size = min(mss, bytes.count - offset)
            let segment = ETKCPSegment()
            segment.data = Array(bytes[offset..<(offset + size)])
            segment.frg = stream ? 0 : UInt8(count - index - 1)
            sndQueue.append(segment)
            nsndQue += 1
            offset += size
            sent += size
        }
        return sent
    }

    // MARK: - 接收

    func peekSize() -> Int {
        guard let first = rcvQueue.first else { return -1 }
        if first.frg == 0 { return first.len }
        if nrcvQue < Int(first.frg) + 1 { return -1 }
        var length = 0
        for segment in rcvQueue {
            length += segment.len
            if segment.frg == 0 { break }
        }
        return length
    }

    /// 与 `ikcp_recv` 一致：返回一个完整消息（stream 模式下就是一段数据）。
    /// 没有可读数据时返回 nil。
    func recv() -> [UInt8]? {
        guard !rcvQueue.isEmpty else { return nil }
        let peeksize = peekSize()
        guard peeksize >= 0 else { return nil }
        var recovered = false
        if nrcvQue >= rcvWnd { recovered = true }

        var output: [UInt8] = []
        output.reserveCapacity(peeksize)
        while let segment = rcvQueue.first {
            output.append(contentsOf: segment.data)
            rcvQueue.removeFirst()
            nrcvQue -= 1
            if segment.frg == 0 { break }
        }

        while let segment = rcvBuf.first {
            if segment.sn == rcvNxt && nrcvQue < rcvWnd {
                rcvBuf.removeFirst()
                nrcvBuf -= 1
                rcvQueue.append(segment)
                nrcvQue += 1
                rcvNxt &+= 1
            } else {
                break
            }
        }

        if nrcvQue < rcvWnd && recovered {
            probe |= ETKCP.askTell
        }
        return output
    }

    // MARK: - 输入

    /// 解析并处理一个或多个 KCP 段。返回 false 表示报文非法（与 C 版
    /// 返回负值等价）。
    @discardableResult
    func input(_ data: [UInt8]) -> Bool {
        guard data.count >= ETKCP.overhead else { return false }
        let previousUna = sndUna
        var maxack: UInt32 = 0
        var latestTs: UInt32 = 0
        var sawAck = false
        var offset = 0

        while data.count - offset >= ETKCP.overhead {
            let conv = readU32(data, offset)
            if conv != self.conv { return false }
            let cmd = data[offset + 4]
            let frg = data[offset + 5]
            let wnd = UInt16(data[offset + 6]) | (UInt16(data[offset + 7]) << 8)
            let ts = readU32(data, offset + 8)
            let sn = readU32(data, offset + 12)
            let una = readU32(data, offset + 16)
            let len = Int(readU32(data, offset + 20))
            offset += ETKCP.overhead

            guard data.count - offset >= len else { return false }
            guard cmd == ETKCP.cmdPush || cmd == ETKCP.cmdAck
                    || cmd == ETKCP.cmdWask || cmd == ETKCP.cmdWins else {
                return false
            }

            rmtWnd = Int(wnd)
            parseUna(una)
            shrinkBuf()

            switch cmd {
            case ETKCP.cmdAck:
                if itimediff(current, ts) >= 0 {
                    updateAck(rtt: itimediff(current, ts))
                }
                parseAck(sn: sn)
                shrinkBuf()
                if !sawAck {
                    sawAck = true
                    maxack = sn
                    latestTs = ts
                } else if itimediff(sn, maxack) > 0 {
                    if itimediff(ts, latestTs) > 0 {
                        maxack = sn
                        latestTs = ts
                    }
                }
            case ETKCP.cmdPush:
                if itimediff(sn, rcvNxt &+ UInt32(rcvWnd)) < 0 {
                    ackPush(sn: sn, ts: ts)
                    if itimediff(sn, rcvNxt) >= 0 {
                        let segment = ETKCPSegment()
                        segment.conv = conv
                        segment.cmd = cmd
                        segment.frg = frg
                        segment.wnd = wnd
                        segment.ts = ts
                        segment.sn = sn
                        segment.una = una
                        segment.data = Array(data[offset..<(offset + len)])
                        parseData(segment)
                    }
                }
            case ETKCP.cmdWask:
                probe |= ETKCP.askTell
            default:
                break
            }
            offset += len
        }

        if sawAck {
            parseFastack(sn: maxack, ts: latestTs)
        }

        if itimediff(sndUna, previousUna) > 0 {
            if cwnd < UInt32(rmtWnd) {
                let mssValue = UInt32(mss)
                if cwnd < ssthresh {
                    cwnd += 1
                    incr &+= mssValue
                } else {
                    if incr < mssValue { incr = mssValue }
                    incr &+= (mssValue &* mssValue) / max(incr, 1) &+ (mssValue / 16)
                    if (cwnd + 1) &* mssValue <= incr {
                        cwnd = (incr &+ mssValue &- 1) / max(mssValue, 1)
                    }
                }
                if cwnd > UInt32(rmtWnd) {
                    cwnd = UInt32(rmtWnd)
                    incr = UInt32(rmtWnd) &* mssValue
                }
            }
        }
        return true
    }

    // MARK: - update / flush

    func update() {
        current = nowMs()
        if updated == 0 {
            updated = 1
            tsFlush = current
        }
        var slap = itimediff(current, tsFlush)
        if slap >= 10000 || slap < -10000 {
            tsFlush = current
            slap = 0
        }
        if slap >= 0 {
            tsFlush &+= UInt32(interval)
            if itimediff(current, tsFlush) >= 0 {
                tsFlush = current &+ UInt32(interval)
            }
            flush()
        }
    }

    /// 返回距离下次应当调用 `update` 的毫秒数（`ikcp_check`）。
    func check() -> UInt32 {
        let now = nowMs()
        var flushAt = tsFlush
        if itimediff(now, flushAt) >= 10000 || itimediff(now, flushAt) < -10000 {
            flushAt = now
        }
        if itimediff(now, flushAt) >= 0 { return now }

        let tmFlush = itimediff(flushAt, now)
        var tmPacket = Int32.max
        for segment in sndBuf {
            let diff = itimediff(segment.resendts, now)
            if diff <= 0 { return now }
            if diff < tmPacket { tmPacket = diff }
        }
        var minimal = UInt32(min(tmPacket, tmFlush))
        if minimal >= UInt32(interval) { minimal = UInt32(interval) }
        return now &+ minimal
    }

    /// 等到下次 update 需要的毫秒数（供调度线程 sleep）。
    func nextUpdateDelayMs() -> UInt32 {
        let now = nowMs()
        let next = check()
        return next &- now
    }

    func flush() {
        guard updated != 0 else { return }
        var buffer: [UInt8] = []
        buffer.reserveCapacity(mtu)

        let template = ETKCPSegment()
        template.conv = conv
        template.cmd = ETKCP.cmdAck
        template.frg = 0
        template.wnd = UInt16(wndUnused())
        template.una = rcvNxt
        template.data = []
        template.sn = 0
        template.ts = 0

        func emit() {
            guard !buffer.isEmpty else { return }
            outputPacketCount += 1
            output?(Data(buffer))
            buffer.removeAll(keepingCapacity: true)
        }

        func append(_ segment: ETKCPSegment) {
            let need = ETKCP.overhead + segment.len
            if buffer.count + need > mtu {
                emit()
            }
            appendSegment(segment, to: &buffer)
        }

        // ACK
        for ack in ackList {
            if buffer.count + ETKCP.overhead > mtu { emit() }
            template.sn = ack.sn
            template.ts = ack.ts
            appendSegment(template, to: &buffer)
        }
        ackList.removeAll(keepingCapacity: true)

        // 窗口探测
        if rmtWnd == 0 {
            if probeWait == 0 {
                probeWait = ETKCP.probeInit
                tsProbe = current &+ probeWait
            } else if itimediff(current, tsProbe) >= 0 {
                if probeWait < ETKCP.probeInit { probeWait = ETKCP.probeInit }
                probeWait &+= probeWait / 2
                if probeWait > ETKCP.probeLimit { probeWait = ETKCP.probeLimit }
                tsProbe = current &+ probeWait
                probe |= ETKCP.askSend
            }
        } else {
            tsProbe = 0
            probeWait = 0
        }

        if probe & ETKCP.askSend != 0 {
            template.cmd = ETKCP.cmdWask
            append(template)
        }
        if probe & ETKCP.askTell != 0 {
            template.cmd = ETKCP.cmdWins
            append(template)
        }
        probe = 0

        var cwndLimit = min(sndWnd, rmtWnd)
        if nocwnd == 0 {
            cwndLimit = min(Int(cwnd), cwndLimit)
        }

        while itimediff(sndNxt, sndUna &+ UInt32(cwndLimit)) < 0 {
            guard !sndQueue.isEmpty else { break }
            let segment = sndQueue.removeFirst()
            sndBuf.append(segment)
            nsndQue -= 1
            nsndBuf += 1
            segment.conv = conv
            segment.cmd = ETKCP.cmdPush
            segment.wnd = UInt16(wndUnused())
            segment.ts = current
            segment.sn = sndNxt
            sndNxt &+= 1
            segment.una = rcvNxt
            segment.resendts = current
            segment.rto = rxRto
            segment.fastack = 0
            segment.xmit = 0
        }

        let resent: Int = fastresend > 0 ? fastresend : Int(UInt32.max)
        let rtomin: UInt32 = nodelay == 0 ? (rxRto >> 3) : 0
        var change = 0
        var lost = false

        for segment in sndBuf {
            var needsend = false
            if segment.xmit == 0 {
                needsend = true
                segment.xmit += 1
                segment.rto = rxRto
                segment.resendts = current &+ segment.rto &+ rtomin
            } else if itimediff(current, segment.resendts) >= 0 {
                needsend = true
                segment.xmit += 1
                xmit += 1
                retransmitted += 1
                if nodelay == 0 {
                    segment.rto &+= max(segment.rto, rxRto)
                } else {
                    let step: UInt32 = nodelay < 2 ? segment.rto : rxRto
                    segment.rto &+= step / 2
                }
                segment.resendts = current &+ segment.rto
                lost = true
            } else if segment.fastack >= resent {
                if segment.xmit <= fastlimit || fastlimit <= 0 {
                    needsend = true
                    segment.xmit += 1
                    retransmitted += 1
                    segment.fastack = 0
                    segment.resendts = current &+ segment.rto
                    change += 1
                }
            }

            if needsend {
                segment.ts = current
                segment.wnd = UInt16(wndUnused())
                segment.una = rcvNxt
                append(segment)
                if segment.xmit >= deadLink {
                    state = UInt32.max
                }
            }
        }

        emit()

        if change > 0 {
            let inflight = sndNxt &- sndUna
            ssthresh = max(inflight / 2, ETKCP.threshMin)
            cwnd = ssthresh &+ UInt32(resent)
            incr = cwnd &* UInt32(mss)
        }
        if lost {
            ssthresh = max(UInt32(cwndLimit) / 2, ETKCP.threshMin)
            cwnd = 1
            incr = UInt32(mss)
        }
        if cwnd < 1 {
            cwnd = 1
            incr = UInt32(mss)
        }
    }

    // MARK: - 内部

    private func wndUnused() -> Int {
        nrcvQue < rcvWnd ? rcvWnd - nrcvQue : 0
    }

    private func updateAck(rtt: Int32) {
        let value = UInt32(max(rtt, 0))
        if rxSrtt == 0 {
            rxSrtt = value
            rxRttval = value / 2
        } else {
            var delta = Int32(bitPattern: value &- rxSrtt)
            if delta < 0 { delta = -delta }
            rxRttval = (3 &* rxRttval &+ UInt32(delta)) / 4
            rxSrtt = (7 &* rxSrtt &+ value) / 8
            if rxSrtt < 1 { rxSrtt = 1 }
        }
        let rto = rxSrtt &+ max(UInt32(interval), 4 &* rxRttval)
        rxRto = min(max(rto, rxMinrto), ETKCP.rtoMax)
    }

    private func shrinkBuf() {
        if let first = sndBuf.first {
            sndUna = first.sn
        } else {
            sndUna = sndNxt
        }
    }

    private func parseAck(sn: UInt32) {
        guard itimediff(sn, sndUna) >= 0, itimediff(sn, sndNxt) < 0 else { return }
        for index in 0..<sndBuf.count {
            let segment = sndBuf[index]
            if sn == segment.sn {
                sndBuf.remove(at: index)
                nsndBuf -= 1
                return
            }
            if itimediff(sn, segment.sn) < 0 { return }
        }
    }

    private func parseUna(_ una: UInt32) {
        while let first = sndBuf.first, itimediff(una, first.sn) > 0 {
            sndBuf.removeFirst()
            nsndBuf -= 1
        }
    }

    private func parseFastack(sn: UInt32, ts: UInt32) {
        guard itimediff(sn, sndUna) >= 0, itimediff(sn, sndNxt) < 0 else { return }
        for segment in sndBuf {
            if itimediff(sn, segment.sn) < 0 { return }
            if sn != segment.sn, itimediff(ts, segment.ts) >= 0 {
                segment.fastack += 1
            }
        }
    }

    private func ackPush(sn: UInt32, ts: UInt32) {
        ackList.append((sn, ts))
    }

    private func parseData(_ segment: ETKCPSegment) {
        let sn = segment.sn
        if itimediff(sn, rcvNxt &+ UInt32(rcvWnd)) >= 0 || itimediff(sn, rcvNxt) < 0 {
            return
        }
        // 与 C 版一致：rcv_buf 按 sn 降序排列。
        var insertAt = 0
        var repeatSegment = false
        for index in stride(from: rcvBuf.count - 1, through: 0, by: -1) {
            let existing = rcvBuf[index]
            if existing.sn == sn {
                repeatSegment = true
                break
            }
            if itimediff(sn, existing.sn) > 0 {
                insertAt = index + 1
                break
            }
            insertAt = index
        }
        if repeatSegment { return }
        if rcvBuf.isEmpty { insertAt = 0 }
        rcvBuf.insert(segment, at: insertAt)
        nrcvBuf += 1

        while let first = rcvBuf.first {
            if first.sn == rcvNxt && nrcvQue < rcvWnd {
                rcvBuf.removeFirst()
                nrcvBuf -= 1
                rcvQueue.append(first)
                nrcvQue += 1
                rcvNxt &+= 1
            } else {
                break
            }
        }
    }

    private func appendSegment(_ segment: ETKCPSegment, to buffer: inout [UInt8]) {
        appendU32(segment.conv, to: &buffer)
        buffer.append(segment.cmd)
        buffer.append(segment.frg)
        buffer.append(UInt8(segment.wnd & 0xFF))
        buffer.append(UInt8((segment.wnd >> 8) & 0xFF))
        appendU32(segment.ts, to: &buffer)
        appendU32(segment.sn, to: &buffer)
        appendU32(segment.una, to: &buffer)
        appendU32(UInt32(segment.len), to: &buffer)
        if !segment.data.isEmpty {
            buffer.append(contentsOf: segment.data)
        }
    }

    private func itimediff(_ later: UInt32, _ earlier: UInt32) -> Int32 {
        Int32(bitPattern: later &- earlier)
    }
}

// MARK: - 小端工具

private func readU32(_ data: [UInt8], _ offset: Int) -> UInt32 {
    UInt32(data[offset])
        | (UInt32(data[offset + 1]) << 8)
        | (UInt32(data[offset + 2]) << 16)
        | (UInt32(data[offset + 3]) << 24)
}

private func appendU32(_ value: UInt32, to buffer: inout [UInt8]) {
    buffer.append(UInt8(value & 0xFF))
    buffer.append(UInt8((value >> 8) & 0xFF))
    buffer.append(UInt8((value >> 16) & 0xFF))
    buffer.append(UInt8((value >> 24) & 0xFF))
}
