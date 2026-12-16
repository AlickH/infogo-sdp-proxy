import Foundation

/// KCP 代理的会话层：官方 `kcp-sys` 的 `endpoint.rs` + `state.rs`。
///
/// KCP 段（`ETKCP`）本身不带会话标识，官方在段前加 14 字节的
/// `KcpPacketHeader` 来做多路复用与建连：
///
/// ```
/// conv u32 LE | src_session_id u32 LE | dst_session_id u32 LE | flag u8 | rsv u8
/// ```
///
/// `src/dst_session_id` 就是发起方/接收方的 peer id（`kcp_proxy.rs` 里
/// `connect(..., my_peer_id, dst_peer_id, ...)`）。flag 是 SYN/ACK/FIN/DATA/
/// RST/PING/PONG 位掩码，建连状态机与官方 `KcpConnectionFSM` 一致：
///
///   client: SYN → 收到 SYN|ACK → 回 ACK|DATA → Established
///   server: 收到 SYN → 回 SYN|ACK → 收到 ACK|DATA → Established
///
/// 建连请求（`KcpConnData`）作为 SYN 的 payload 携带；之后的 KCP 段都以
/// `DATA|ACK` 标记。PING/PONG 每 10 秒一次，60 秒无包即回收。
///
/// 与官方一样，KCP 的 `conv` 由端点从随机起点自增分配，两个方向的会话靠
/// `ConvID(conv, src_session_id, dst_session_id)` 区分。
enum ETKCPPacketFlag {
    static let syn: UInt8 = 0b0000_0001
    static let ack: UInt8 = 0b0000_0010
    static let fin: UInt8 = 0b0000_0100
    static let data: UInt8 = 0b0000_1000
    static let rst: UInt8 = 0b0001_0000
    static let ping: UInt8 = 0b0010_0000
    static let pong: UInt8 = 0b0100_0000
}

struct ETKCPConnID: Hashable {
    var conv: UInt32
    var srcSessionID: UInt32
    var dstSessionID: UInt32
}

struct ETKCPPacket {
    static let headerSize = 14

    var connID: ETKCPConnID
    var flags: UInt8
    var payload: Data

    func encode() -> Data {
        var data = Data()
        data.reserveCapacity(Self.headerSize + payload.count)
        data.etAppendLE32(connID.conv)
        data.etAppendLE32(connID.srcSessionID)
        data.etAppendLE32(connID.dstSessionID)
        data.append(flags)
        data.append(0)
        data.append(payload)
        return data
    }

    static func decode(_ data: Data) -> ETKCPPacket? {
        guard data.count >= headerSize else { return nil }
        let connID = ETKCPConnID(
            conv: data.etReadLE32(at: 0),
            srcSessionID: data.etReadLE32(at: 4),
            dstSessionID: data.etReadLE32(at: 8)
        )
        let flags = data[data.startIndex + 12]
        let payload = data.subdata(in: (data.startIndex + headerSize)..<data.endIndex)
        return ETKCPPacket(connID: connID, flags: flags, payload: payload)
    }
}

/// 官方 `KcpConnectionFSM`：只判断 SYN/ACK/FIN/RST/DATA 五个位。
enum ETKCPConnFSM: Equatable {
    case closed
    case listen
    case synReceived
    case synSent
    case established
    case localClosed
    case peerClosed

    struct Result {
        var next: ETKCPConnFSM
        var outputFlags: UInt8?
        var needRST: Bool
    }

    static func isMatch(
        _ flags: UInt8,
        syn: Bool, ack: Bool, fin: Bool, rst: Bool, data: Bool
    ) -> Bool {
        let has = { (bit: UInt8) in flags & bit != 0 }
        return has(ETKCPPacketFlag.syn) == syn
            && has(ETKCPPacketFlag.ack) == ack
            && has(ETKCPPacketFlag.fin) == fin
            && has(ETKCPPacketFlag.rst) == rst
            && has(ETKCPPacketFlag.data) == data
    }

    /// 与官方 `do_handle_packet` 的返回值一致：状态迁移、需要发送的
    /// 控制包，以及非法状态是否要回 RST（`InvalidStateNeedRst`）。
    func handle(flags: UInt8) -> Result {
        switch self {
        case .closed:
            return Result(next: self, outputFlags: nil, needRST: true)
        case .listen:
            if Self.isMatch(flags, syn: true, ack: false, fin: false, rst: false, data: false) {
                return Result(next: .synReceived,
                              outputFlags: ETKCPPacketFlag.syn | ETKCPPacketFlag.ack,
                              needRST: false)
            }
            return Result(next: self, outputFlags: nil, needRST: true)
        case .synReceived:
            if Self.isMatch(flags, syn: false, ack: true, fin: false, rst: false, data: true) {
                return Result(next: .established, outputFlags: nil, needRST: false)
            }
            if flags & ETKCPPacketFlag.rst != 0 {
                return Result(next: .closed, outputFlags: nil, needRST: false)
            }
            if flags & ETKCPPacketFlag.fin != 0 {
                return Result(next: .closed, outputFlags: nil, needRST: true)
            }
            return Result(next: self, outputFlags: nil, needRST: true)
        case .synSent:
            if Self.isMatch(flags, syn: true, ack: true, fin: false, rst: false, data: false) {
                return Result(next: .established,
                              outputFlags: ETKCPPacketFlag.ack | ETKCPPacketFlag.data,
                              needRST: false)
            }
            if flags & ETKCPPacketFlag.rst != 0 {
                return Result(next: .closed, outputFlags: nil, needRST: false)
            }
            if flags & ETKCPPacketFlag.fin != 0 {
                return Result(next: .closed, outputFlags: nil, needRST: true)
            }
            return Result(next: self, outputFlags: nil, needRST: true)
        case .established:
            if Self.isMatch(flags, syn: false, ack: true, fin: false, rst: false, data: true) {
                return Result(next: self, outputFlags: nil, needRST: false)
            }
            if flags & ETKCPPacketFlag.rst != 0 {
                return Result(next: .closed, outputFlags: nil, needRST: false)
            }
            if flags & ETKCPPacketFlag.fin != 0 {
                return Result(next: .peerClosed, outputFlags: nil, needRST: false)
            }
            return Result(next: self, outputFlags: nil, needRST: true)
        case .localClosed:
            if flags & ETKCPPacketFlag.fin != 0 {
                return Result(next: .closed, outputFlags: nil, needRST: false)
            }
            if flags & ETKCPPacketFlag.rst != 0 {
                return Result(next: .closed, outputFlags: nil, needRST: false)
            }
            // 官方：localClosed 只接受带 DATA 的包（关闭期间的对端残留数据）。
            return Result(next: self, outputFlags: nil, needRST: false)
        case .peerClosed:
            if flags & ETKCPPacketFlag.rst != 0 {
                return Result(next: .closed, outputFlags: nil, needRST: false)
            }
            return Result(next: self, outputFlags: nil, needRST: false)
        }
    }
}

/// 一条 KCP 会话的上层流：写入的数据按 KCP 段发送，读取阻塞到有数据/EOF。
///
/// 线程模型（对应官方 endpoint.rs 的 update / send / recv 三个任务）：
///   - update 线程：按 `kcp.check()` 的节奏 `update()`，把 ACK/重传写出去，
///     并把已重排好的数据搬进接收队列；
///   - send 线程：从发送队列取数据 `send + flush`，`waitsnd` 过高时等待；
///   - 读取方（代理线程）：阻塞在 `read()` 上。
final class ETKCPConnection: @unchecked Sendable {
    let connID: ETKCPConnID
    let conv: UInt32
    private let kcp: ETKCP
    private let condition = NSCondition()

    private var sendQueue: [Data] = []
    private var sendQueuedBytes = 0
    private var sendClosed = false
    private var sendDrainedNotified = false
    /// 发送方向已排空（KCP 在途数据全部 ACK），端点可以发 FIN 了。
    private var sendFinished = false
    private var recvQueue: [Data] = []
    private var recvClosed = false
    private var closed = false
    private var hasNewInput = false
    private var threads: [Thread] = []
    /// `kcp.update/flush` 产生的段先入队，解锁后再发送。发送是同步的
    /// （经 peer 链路），不能在持锁时做——两端同时对发会死锁。
    private var pendingOutput: [Data] = []

    /// 发送侧排空（对端可以收到 FIN）时调用；由端点设置。
    var onSendDrained: (() -> Void)?
    /// KCP 段输出：原始 KCP 字节（不含 14 字节会话头）。
    private let output: (Data) -> Void
    private let log: (String) -> Void

    /// 接收队列上限：超过后暂停从 KCP 取数据，让 KCP 窗口自然反压。
    private static let recvBufferLimit = 256 * 1024

    init(
        connID: ETKCPConnID,
        config: ETKCPConfig,
        output: @escaping (Data) -> Void,
        log: @escaping (String) -> Void = { _ in }
    ) {
        self.connID = connID
        self.conv = connID.conv
        self.kcp = ETKCP(config: config)
        self.output = output
        self.log = log
        self.kcp.output = { [weak self] data in self?.output(data) }
    }

    func start() {
        let updateThread = Thread { [weak self] in self?.updateLoop() }
        updateThread.name = "et-kcp-update-\(conv)"
        let sendThread = Thread { [weak self] in self?.sendLoop() }
        sendThread.name = "et-kcp-send-\(conv)"
        threads = [updateThread, sendThread]
        updateThread.start()
        sendThread.start()
        condition.lock()
        kcp.update()
        condition.unlock()
    }

    // MARK: - 上层 API

    /// 入队一条待发送数据；返回 false 表示连接已关闭。
    ///
    /// 队列超过 256KB 时阻塞，向上层（TCP 代理）反压：代理因此会停止
    /// ACK 应用数据，进而由 TCP 窗口限制发送方。官方靠 tokio mpsc 容量
    /// 做同样的事。
    @discardableResult
    func write(_ data: Data) -> Bool {
        condition.lock()
        while !closed && !sendClosed && sendQueuedBytes > 256 * 1024 {
            condition.wait(until: Date().addingTimeInterval(0.1))
        }
        guard !closed, !sendClosed else {
            condition.unlock()
            return false
        }
        sendQueue.append(data)
        sendQueuedBytes += data.count
        condition.broadcast()
        condition.unlock()
        return true
    }

    /// 关闭发送方向：KCP 发送队列排空后由端点发 FIN。
    func closeWrite() {
        condition.lock()
        sendClosed = true
        condition.broadcast()
        condition.unlock()
    }

    /// 阻塞读；返回 nil 表示对端关闭/连接关闭。
    func read() -> Data? {
        condition.lock()
        while recvQueue.isEmpty && !recvClosed && !closed {
            condition.wait()
        }
        if !recvQueue.isEmpty {
            let item = recvQueue.removeFirst()
            condition.unlock()
            return item
        }
        condition.unlock()
        return nil
    }

    /// 接收端关闭（对端 FIN 或连接被回收）。
    func closeRead() {
        condition.lock()
        recvClosed = true
        condition.broadcast()
        condition.unlock()
    }

    /// 硬关闭：立即停止所有线程并唤醒读写方。
    func close() {
        condition.lock()
        guard !closed else {
            condition.unlock()
            return
        }
        closed = true
        recvClosed = true
        sendClosed = true
        condition.broadcast()
        condition.unlock()
    }

    var isClosed: Bool {
        condition.lock()
        defer { condition.unlock() }
        return closed
    }

    /// KCP 累计重传段数（含快速重传），用于诊断/验收统计。
    var retransmissions: Int {
        condition.lock()
        defer { condition.unlock() }
        return kcp.retransmitted
    }

    /// 发送方向的数据已全部送达对端（或连接已关闭）。目的侧拷贝完成后
    /// 必须等这个标志再关连接，否则 KCP FIN 还没发出就被硬关掉了。
    var isSendFinished: Bool {
        condition.lock()
        defer { condition.unlock() }
        return sendFinished || closed
    }

    /// 官方 `handle_input`：把对端 KCP 段喂给 ARQ。
    func input(_ payload: Data) {
        condition.lock()
        guard !closed else {
            condition.unlock()
            return
        }
        _ = kcp.input([UInt8](payload))
        hasNewInput = true
        condition.broadcast()
        condition.unlock()
    }

    // MARK: - 线程

    private func updateLoop() {
        while true {
            condition.lock()
            if closed {
                condition.unlock()
                return
            }
            let delay = kcp.nextUpdateDelayMs()
            if !hasNewInput {
                let deadline = Date().addingTimeInterval(Double(delay) / 1000.0)
                _ = condition.wait(until: deadline)
            }
            hasNewInput = false
            if closed {
                condition.unlock()
                return
            }
            kcp.update()
            // 把 KCP 接收队列搬到上层队列；有上限，避免对端猛发时内存无界。
            var buffered = recvQueue.reduce(0) { $0 + $1.count }
            while buffered < Self.recvBufferLimit, let chunk = kcp.recv() {
                let data = Data(chunk)
                recvQueue.append(data)
                buffered += data.count
            }
            if kcp.state == UInt32.max {
                // 官方 dead_link：连续重传 20 次仍未送达。
                log("KCP 会话 dead link conv=\(conv)")
                closed = true
                recvClosed = true
            }
            let ready = pendingOutput
            pendingOutput.removeAll(keepingCapacity: true)
            condition.broadcast()
            condition.unlock()
            for data in ready { output(data) }
        }
    }

    private func sendLoop() {
        while true {
            condition.lock()
            while !closed && sendQueue.isEmpty && !sendClosed {
                condition.wait()
            }
            if closed {
                condition.unlock()
                return
            }
            if sendQueue.isEmpty {
                // 发送方向已关闭：等 KCP 把在途数据送完，再让端点发 FIN。
                while !closed && kcp.waitsnd > 0 {
                    let deadline = Date().addingTimeInterval(0.05)
                    _ = condition.wait(until: deadline)
                }
                if closed {
                    condition.unlock()
                    return
                }
                if !sendDrainedNotified {
                    sendDrainedNotified = true
                    sendFinished = true
                    condition.unlock()
                    onSendDrained?()
                    continue
                }
                condition.unlock()
                return
            }
            // 在途过多时等 update 线程推进窗口（官方 waitsnd > 2*sndwnd）。
            while !closed && kcp.waitsnd > 2 * kcp.sndWnd {
                let deadline = Date().addingTimeInterval(0.05)
                _ = condition.wait(until: deadline)
            }
            if closed {
                condition.unlock()
                return
            }
            let data = sendQueue.removeFirst()
            sendQueuedBytes -= data.count
            _ = kcp.send([UInt8](data))
            kcp.flush()
            let ready = pendingOutput
            pendingOutput.removeAll(keepingCapacity: true)
            condition.broadcast()
            condition.unlock()
            for packet in ready { output(packet) }
        }
    }
}

/// 官方 `KcpEndpoint`：会话表 + 建连/accept + PING/PONG + 空闲回收。
final class ETKCPEndpoint: @unchecked Sendable {
    struct Config {
        var convSeed: UInt32 = UInt32.random(in: 1...UInt32.max)
        /// 官方 `create_kcp_endpoint` 里 KcpConfig::new_turbo + interval=5。
        var kcpConfig: (UInt32) -> ETKCPConfig = { conv in
            .turbo(conv: conv, interval: 5)
        }
        var connectTimeout: TimeInterval = 10
        var pingInterval: TimeInterval = 10
        var pongTimeout: TimeInterval = 60
        var cleanupInterval: TimeInterval = 10
    }

    /// 输出一个完整的 KCP 会话包（14 字节头 + 载荷）；上层按角色决定包类型
    /// （KcpSrc/KcpDst）与目的 peer。
    var sendPacket: ((ETKCPPacket) -> Void)?
    var log: ((String) -> Void)?

    private struct ConnState {
        var fsm: ETKCPConnFSM
        var connData: Data
        var lastPong: Date
    }

    private let config: Config
    private let condition = NSCondition()
    private var states: [ETKCPConnID: ConnState] = [:]
    private var connections: [ETKCPConnID: ETKCPConnection] = [:]
    private var acceptQueue: [ETKCPConnID] = []
    private var curConv: UInt32
    private var stopped = false
    private var timers: [DispatchSourceTimer] = []
    /// 收包队列 + 单线程处理：对应官方 endpoint 的 input task。所有 FSM/
    /// 会话状态只在这个线程改；`input()` 只入队，因此两端互发时不会在
    /// 端点锁上形成锁环。
    private var inputQueue: [Data] = []
    private var inputThread: Thread?

    init(config: Config = Config()) {
        self.config = config
        self.curConv = config.convSeed
    }

    func start() {
        let thread = Thread { [weak self] in self?.inputLoop() }
        thread.name = "et-kcp-input"
        inputThread = thread
        thread.start()
        let ping = DispatchSource.makeTimerSource(queue: DispatchQueue.global())
        ping.schedule(deadline: .now() + config.pingInterval,
                      repeating: config.pingInterval)
        ping.setEventHandler { [weak self] in self?.sendPings() }
        ping.resume()
        let cleanup = DispatchSource.makeTimerSource(queue: DispatchQueue.global())
        cleanup.schedule(deadline: .now() + config.cleanupInterval,
                         repeating: config.cleanupInterval)
        cleanup.setEventHandler { [weak self] in self?.cleanup() }
        cleanup.resume()
        timers = [ping, cleanup]
    }

    func stop() {
        condition.lock()
        stopped = true
        let current = connections
        connections.removeAll()
        states.removeAll()
        acceptQueue.removeAll()
        for timer in timers { timer.cancel() }
        timers.removeAll()
        inputQueue.removeAll()
        condition.broadcast()
        condition.unlock()
        for (_, conn) in current { conn.close() }
    }

    // MARK: - 收包

    /// 输入一个完整的 KCP 会话包（只入队，由 input 线程串行处理）。
    func input(_ data: Data) {
        condition.lock()
        if !stopped && inputQueue.count < 4096 {
            inputQueue.append(data)
            // 与 accept() 共用同一个 condition，必须 broadcast：signal 可能
            // 唤醒等待 accept 的线程而不是输入线程，导致包卡在队列里。
            condition.broadcast()
        }
        condition.unlock()
    }

    private func inputLoop() {
        while true {
            condition.lock()
            while inputQueue.isEmpty && !stopped {
                condition.wait()
            }
            if stopped, inputQueue.isEmpty {
                condition.unlock()
                return
            }
            let data = inputQueue.removeFirst()
            condition.unlock()
            processInput(data)
        }
    }

    /// 端点锁内只更新会话状态，**不调用 `connection.input`、不发包、不关
    /// 连接**：发出去的控制包会同步进入对端端点的队列，若这里再持锁回调
    /// 连接，两端会形成锁环。因此在锁内收集动作，解锁后按“先喂数据、
    /// 再发控制包、最后关连接”的顺序执行。
    private func processInput(_ data: Data) {
        guard let packet = ETKCPPacket.decode(data) else {
            log?("processInput 解码失败 len=\(data.count)")
            return
        }
        var outbound: [ETKCPPacket] = []
        var feed: (connID: ETKCPConnID, payload: Data)?
        var closeReadIDs: [ETKCPConnID] = []
        var closedConns: [ETKCPConnection] = []

        condition.lock()
        guard !stopped else {
            condition.unlock()
            return
        }
        let connID = packet.connID

        // 所有入包都刷新 pong 时间。
        if var state = states[connID] {
            state.lastPong = Date()
            states[connID] = state
        }

        if packet.flags & ETKCPPacketFlag.ping != 0 {
            if packet.flags & ETKCPPacketFlag.pong == 0 {
                if let state = states[connID], state.fsm != .localClosed && state.fsm != .closed {
                    var response = packet
                    response.flags |= ETKCPPacketFlag.pong
                    outbound.append(response)
                } else {
                    outbound.append(ETKCPPacket(
                        connID: connID,
                        flags: ETKCPPacketFlag.rst,
                        payload: Data()
                    ))
                }
            }
            condition.unlock()
            for item in outbound { sendPacket?(item) }
            return
        }

        if packet.flags & ETKCPPacketFlag.data != 0, !packet.payload.isEmpty,
           connections[connID] != nil {
            feed = (connID, packet.payload)
        }

        if var state = states[connID] {
            let wasEstablished = state.fsm == .established
            let result = state.fsm.handle(flags: packet.flags)
            state.fsm = result.next
            states[connID] = state
            if let flags = result.outputFlags {
                outbound.append(ETKCPPacket(connID: connID, flags: flags, payload: Data()))
            } else if result.needRST {
                outbound.append(ETKCPPacket(
                    connID: connID,
                    flags: ETKCPPacketFlag.rst,
                    payload: Data()
                ))
            }
            if !wasEstablished && state.fsm == .established {
                acceptQueue.append(connID)
                condition.broadcast()
            }
            if state.fsm == .peerClosed || state.fsm == .closed {
                closeReadIDs.append(connID)
            }
            if state.fsm == .closed {
                if let conn = connections.removeValue(forKey: connID) {
                    closedConns.append(conn)
                }
                states.removeValue(forKey: connID)
            }
        } else {
            // 新会话：Listen 状态处理首包，SYN 的 payload 是 KcpConnData。
            let result = ETKCPConnFSM.listen.handle(flags: packet.flags)
            if result.next != .listen || result.outputFlags != nil {
                states[connID] = ConnState(fsm: result.next,
                                           connData: packet.payload,
                                           lastPong: Date())
            }
            if let flags = result.outputFlags {
                outbound.append(ETKCPPacket(connID: connID, flags: flags, payload: Data()))
            } else if result.needRST {
                outbound.append(ETKCPPacket(
                    connID: connID,
                    flags: ETKCPPacketFlag.rst,
                    payload: Data()
                ))
            }
        }
        let feedTarget = feed.flatMap { connections[$0.connID] }
        let readTargets = closeReadIDs.compactMap { connections[$0] }
        condition.unlock()

        if let feed, let feedTarget { feedTarget.input(feed.payload) }
        for item in outbound { sendPacket?(item) }
        for conn in readTargets { conn.closeRead() }
        for conn in closedConns { conn.close() }
    }

    // MARK: - 建连 / accept

    /// 官方 `KcpEndpoint::connect`：发 SYN（payload=connData），等 SYN|ACK。
    /// 与官方一致，SYN 不重传；上层用 5 次 hedge 重试。
    func connect(
        srcSessionID: UInt32,
        dstSessionID: UInt32,
        connData: Data,
        timeout: TimeInterval? = nil
    ) -> ETKCPConnection? {
        let deadline = Date().addingTimeInterval(timeout ?? config.connectTimeout)

        condition.lock()
        guard !stopped else {
            condition.unlock()
            return nil
        }
        var connID = ETKCPConnID(conv: curConv, srcSessionID: srcSessionID,
                                 dstSessionID: dstSessionID)
        repeat {
            curConv &+= 1
            connID.conv = curConv
        } while states[connID] != nil

        states[connID] = ConnState(fsm: .synSent, connData: connData, lastPong: Date())
        var syn = ETKCPPacket(connID: connID, flags: 0, payload: connData)
        syn.flags |= ETKCPPacketFlag.syn
        condition.unlock()

        // SYN 在锁外发送（sendPacket 可能阻塞在 socket 写）；官方 SYN 不重传，
        // 上层用 5 次 hedge 重试覆盖丢包。
        sendPacket?(syn)

        condition.lock()
        var established = false
        while !stopped {
            if let state = states[connID], state.fsm == .established {
                established = true
                break
            }
            if states[connID] == nil { break }
            if Date() >= deadline { break }
            condition.wait(until: min(deadline, Date().addingTimeInterval(0.1)))
        }
        if !established {
            states.removeValue(forKey: connID)
            condition.unlock()
            return nil
        }
        let conn = makeConnectionLocked(connID)
        condition.unlock()
        return conn
    }

    /// 官方 `KcpEndpoint::accept`：等待服务端会话转入 Established。
    func accept(timeout: TimeInterval? = nil) -> ETKCPConnection? {
        let deadline = timeout.map { Date().addingTimeInterval($0) }
        condition.lock()
        while !stopped {
            if let connID = acceptQueue.first {
                acceptQueue.removeFirst()
                guard let state = states[connID], state.fsm == .established else {
                    continue
                }
                let conn = makeConnectionLocked(connID)
                condition.unlock()
                return conn
            }
            if let deadline {
                if !condition.wait(until: deadline) || Date() >= deadline {
                    condition.unlock()
                    return nil
                }
            } else {
                condition.wait()
            }
        }
        condition.unlock()
        return nil
    }

    /// 当前活跃会话的 KCP 累计重传数（验收统计用）。
    var activeRetransmissions: Int {
        condition.lock()
        defer { condition.unlock() }
        return connections.values.reduce(0) { $0 + $1.retransmissions }
    }

    func connData(for connID: ETKCPConnID) -> Data? {
        condition.lock()
        defer { condition.unlock() }
        return states[connID]?.connData
    }

    /// 放弃一条已建立的会话（hedge 竞速的落败者）：给对端发 RST 并清理，
    /// 避免对端把落败连接当成正常流而一直保留。
    func abort(_ connID: ETKCPConnID) {
        condition.lock()
        guard states[connID] != nil || connections[connID] != nil else {
            condition.unlock()
            return
        }
        states.removeValue(forKey: connID)
        let conn = connections.removeValue(forKey: connID)
        condition.unlock()
        let packet = ETKCPPacket(
            connID: connID,
            flags: ETKCPPacketFlag.rst,
            payload: Data()
        )
        sendPacket?(packet)
        conn?.close()
    }

    // MARK: - 关闭

    /// 上层发送方向排空后由连接回调：给对端发 FIN，并按状态回收。
    private func finishConnection(_ connID: ETKCPConnID) {
        var outbound: ETKCPPacket?
        var removeConn = false
        condition.lock()
        if var state = states[connID] {
            switch state.fsm {
            case .established, .peerClosed, .synReceived, .synSent:
                outbound = ETKCPPacket(
                    connID: connID,
                    flags: ETKCPPacketFlag.fin,
                    payload: Data()
                )
                state.fsm = (state.fsm == .established) ? .localClosed : .closed
                states[connID] = state
                removeConn = state.fsm == .closed
            default:
                state.fsm = .closed
                states[connID] = state
                removeConn = true
            }
        }
        if removeConn, let conn = connections.removeValue(forKey: connID) {
            conn.close()
        }
        condition.unlock()
        if let outbound { sendPacket?(outbound) }
    }

    private func makeConnectionLocked(_ connID: ETKCPConnID) -> ETKCPConnection {
        if let existing = connections[connID] {
            return existing
        }
        let connection = ETKCPConnection(
            connID: connID,
            config: config.kcpConfig(connID.conv),
            output: { [weak self] data in
                guard let self else { return }
                let packet = ETKCPPacket(
                    connID: connID,
                    flags: ETKCPPacketFlag.ack | ETKCPPacketFlag.data,
                    payload: data
                )
                self.sendPacket?(packet)
            },
            log: { [weak self] message in self?.log?(message) }
        )
        connection.onSendDrained = { [weak self] in
            self?.finishConnection(connID)
        }
        connections[connID] = connection
        connection.start()
        return connection
    }

    // MARK: - 定时任务

    private func sendPings() {
        var packets: [ETKCPPacket] = []
        condition.lock()
        if !stopped {
            for (connID, state) in states where state.fsm != .closed {
                packets.append(ETKCPPacket(
                    connID: connID,
                    flags: ETKCPPacketFlag.ping,
                    payload: Data()
                ))
            }
        }
        condition.unlock()
        for packet in packets {
            sendPacket?(packet)
            usleep(5000)
        }
    }

    private func cleanup() {
        let now = Date()
        var closedConns: [ETKCPConnection] = []
        condition.lock()
        guard !stopped else {
            condition.unlock()
            return
        }
        let expired = states.filter { _, state in
            state.fsm == .closed || now.timeIntervalSince(state.lastPong) > config.pongTimeout
        }.map(\.key)
        for connID in expired {
            states.removeValue(forKey: connID)
            if let conn = connections.removeValue(forKey: connID) {
                closedConns.append(conn)
            }
        }
        let orphaned = connections.keys.filter { states[$0] == nil }
        for connID in orphaned {
            if let conn = connections.removeValue(forKey: connID) {
                closedConns.append(conn)
            }
        }
        condition.unlock()
        for conn in closedConns { conn.close() }
    }
}
