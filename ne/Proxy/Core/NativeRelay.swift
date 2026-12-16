import Foundation
import Network

/// 原生转发：字节在「hev 交出的客户端 fd」和「上游 NWConnection」之间双向搬运。
///
/// **必须事件驱动。** 早先用阻塞队列拷贝时，每条连接要占 2–3 个线程，十几条连接
/// 就耗尽全局队列——实测表现为大站超时、小站正常。现在每条连接零常驻线程。
///
/// **fd 的所有权**：构造时移交，由本对象关闭。调用方不要「dup 之后立刻 close
/// 原 fd」——`handleSocks` 是异步拨号的，它返回时拨号还没完成，那样做会在
/// 拨号回调里拿到一个已经回收的 fd 号（然后关掉别的连接的 socket）。
/// 保证 `Darwin.close(fd)` 只在所有关联的 `DispatchSource` 完成 `setCancelHandler` 后执行，
/// 避免 libdispatch 异步 `EV_DELETE` 与新复用 FD 竞态导致 kqueue 错删或读写错 socket。
private final class FDCloseGate: @unchecked Sendable {
    private let lock = NSLock()
    private let fd: Int32
    private var activeSources = 0
    private var closing = false
    private var closed = false

    init(fd: Int32) {
        self.fd = fd
    }

    func addSource() {
        lock.lock()
        activeSources += 1
        lock.unlock()
    }

    func sourceCancelled() {
        lock.lock()
        activeSources = max(0, activeSources - 1)
        let shouldClose = closing && activeSources == 0 && !closed
        if shouldClose { closed = true }
        lock.unlock()
        if shouldClose {
            Darwin.close(fd)
        }
    }

    func markClosing(on queue: DispatchQueue) {
        lock.lock()
        closing = true
        let shouldCloseNow = (activeSources == 0 && !closed)
        if shouldCloseNow { closed = true }
        lock.unlock()
        if shouldCloseNow {
            let fdToClose = fd
            queue.async { Darwin.close(fdToClose) }
        }
    }
}

final class NativeRelay: @unchecked Sendable {
    private let fd: Int32
    private let fdGate: FDCloseGate
    private let stream: ProxyStream
    private let queue: DispatchQueue
    private let callbacks: CallbackDispatcher
    private var initialBytes: Data

    private var readSource: DispatchSourceRead?
    private var readSourceActive = false
    private var writeSource: DispatchSourceWrite?
    private var writeSourceActive = false

    /// fd → conn 待发送与 O(1) 读游标（避免每次分片 removeFirst 触发 O(N) memmove）
    private var toConn = Data()
    private var toConnOffset = 0
    /// conn → fd 待写入与 O(1) 读游标
    private var toFD = Data()
    private var toFDOffset = 0

    /// 已经交给 Network.framework、还没收到完成回调的字节数。
    ///
    /// 必须允许多个 send 同时在途：一个 chunk 发完再发下一个，吞吐上限会退化成
    /// `chunk / 单次完成回调耗时`，在真实网络（几十毫秒 RTT）上只有几百 KB/s。
    /// 这里用字节预算把在途量钉住，既流水线化又不失控。
    private var inFlightBytes = 0

    private var fdEOF = false             // 客户端（hev）关了写侧
    private var connEOF = false           // 上游关了写侧
    private var sendSideFinished = false  // 已经对上游发过 FIN
    private var fdWriteShutdown = false   // 已经对 fd 关过写侧

    private var receivePaused = false
    /// `receive` 调用正在进行（完成回调可能在其内部同步到达）。
    private var receiving = false
    /// 完成回调同步到达后又请求收下一块：由 `receive` 的循环继续，而不是递归。
    private var receiveAgain = false
    /// 发送侧同样的重入保护：底层 `ProxyStream.send` 可能在同一队列同步完成，
    /// 同步进入 handleSent → flushToConn/pumpFDToConn 会递归。读取与排空
    /// 合并为一条 drain 循环，用两个待处理标记避免共用标记的死循环/漏排空。
    private var pumpingSend = false
    private var needPumpFD = false
    private var needFlush = false
    private var closed = false
    let id = UUID()
    let startedAt = Date()
    let isProxy: Bool
    let groupName: String?
    let policyName: String?
    let targetHost: String
    let targetPort: UInt16
    let ruleSource: String?
    private let activityLock = NSLock()
    private var lastActivityNs: UInt64 = DispatchTime.now().uptimeNanoseconds
    private var markedEvicted = false

    /// 累计字节数：`down` 是上游 → 本地，`up` 是本地 → 上游。
    ///
    /// 只在 relay 内部记账、结束时一次性交出：每个 chunk 都回调一次会让
    /// 上层频繁加锁，而界面上只需要「这条连接一共用了多少流量」。
    private(set) var bytesDown: UInt64 = 0
    private(set) var bytesUp: UInt64 = 0
    /// 已经计入进程级累计的字节数，用来算下一次要补交的增量。
    private var publishedBytesDown: UInt64 = 0
    private var publishedBytesUp: UInt64 = 0

    /// 第一个上行字节到达时回调一次，用于识别连接协议（协议特征只在首包）。
    var onFirstPayload: ((Data) -> Void)?
    private var firstPayloadSeen = false
    /// 可选被动载荷旁路（用于明文 HTTP 预览抓取；返回/完成后由调用方置 nil 做到零开销）。
    var onClientPayload: ((Data) -> Void)?
    var onServerPayload: ((Data) -> Void)?

    /// 第一个下行字节到达时回调一次，用于记录首字节耗时。
    var onFirstByte: (() -> Void)?
    private var firstByteReported = false

    /// 建连后发出首个上行载荷、若在此时间内未收到任何下行回包则触发无响应回调（0 表示关闭）。
    var noDataTimeoutSeconds: TimeInterval = 0
    var onNoDataTimeout: (() -> Void)?
    private var noDataTimer: DispatchWorkItem?
    private var noDataTimeoutFired = false

    static let defaultHalfCloseIdleTimeout: TimeInterval = 10.0
    var halfCloseIdleTimeout: TimeInterval = NativeRelay.defaultHalfCloseIdleTimeout
    private var halfCloseTimer: DispatchWorkItem?

    /// 连接结束（无论正常关闭还是失败）时回调一次。
    /// 调用方据此把「进行中」改成「已结束」并补上流量。
    var onFinish: ((_ down: UInt64, _ up: UInt64) -> Void)?
    /// 仅在发生异常错误导致关闭时回调一次（正常 EOF 关闭不触发），用于暴露协议中继期缺陷。
    var onErrorClose: ((_ stage: String, _ error: String, _ down: UInt64, _ up: UInt64) -> Void)?
    /// 首个触发异常关闭的阶段与错误描述。
    private var _terminalFailure: (stage: String, error: String)?

    var terminalFailure: (stage: String, error: String)? {
        activityLock.lock(); defer { activityLock.unlock() }
        return _terminalFailure
    }

    private func recordFailure(stage: String, error: Error) {
        let text = error.localizedDescription
        activityLock.lock()
        if _terminalFailure == nil {
            _terminalFailure = (stage: stage, error: text)
        }
        activityLock.unlock()
    }
    /// 流量进度回调。连接存活期间周期性上报，界面能实时看到占用。
    /// 与 `onFinish` 分开：前者可多次触发，后者只在结束时触发一次。
    var onTraffic: ((_ down: UInt64, _ up: UInt64) -> Void)?

    /// 单个方向最多缓冲这么多再对端施压（背压）
    private static let highWatermark = 256 * 1024
    /// 在途 send 的字节上限（≈ 高延迟链路的一个 BDP，内存有界）
    private static let maxInFlight = 384 * 1024
    /// 每次读写 / receive 的块大小
    /// 单次读/转发块大小。默认 64 KiB；FLAME_RELAY_CHUNK 可覆盖（4 KiB–256 KiB），
    /// 供 P1-4.3 在 1024 并发下对比内存与 CPU 时做 A/B，不改变默认行为。
    private static let chunk: Int = {
        let fallback = 64 * 1024
        guard let raw = Foundation.ProcessInfo.processInfo.environment["FLAME_RELAY_CHUNK"],
              let value = Int(raw) else { return fallback }
        return max(4 * 1024, min(value, 256 * 1024))
    }()

    /// 懒分配读缓冲：首次读 fd 时才分配，避免空闲连接各常驻 64 KiB 堆内存。
    private var readBuf: [UInt8] = []
    private static let readBufCapacity = NativeRelay.chunk - 32

    init(fd: Int32, stream: ProxyStream, queue: DispatchQueue,
         isProxy: Bool = true, groupName: String? = nil, policyName: String? = nil,
         targetHost: String = "", targetPort: UInt16 = 0, ruleSource: String? = nil,
         initialBytes: Data = Data()) {
        self.fd = fd
        self.fdGate = FDCloseGate(fd: fd)
        self.stream = stream
        self.queue = queue
        self.callbacks = CallbackDispatcher(queue: queue)
        self.initialBytes = initialBytes
        self.isProxy = isProxy
        self.groupName = groupName
        self.policyName = policyName
        self.targetHost = targetHost
        self.targetPort = targetPort
        self.ruleSource = ruleSource
    }

    var idleSeconds: TimeInterval {
        let now = DispatchTime.now().uptimeNanoseconds
        activityLock.lock()
        let elapsed = now >= lastActivityNs ? (now - lastActivityNs) : 0
        activityLock.unlock()
        return Double(elapsed) / 1_000_000_000.0
    }

    private func touchActivity(addUp: UInt64 = 0, addDown: UInt64 = 0) {
        let now = DispatchTime.now().uptimeNanoseconds
        activityLock.lock()
        lastActivityNs = now
        if addUp > 0 { bytesUp &+= addUp }
        if addDown > 0 { bytesDown &+= addDown }
        activityLock.unlock()
    }

    func cancel() {
        queue.async { [weak self] in self?.close() }
    }

    func start() {
        callbacks.run { [weak self] in
            guard let self, !self.closed else { return }
            // 非阻塞，读写都靠事件驱动
            let flags = fcntl(self.fd, F_GETFL, 0)
            if flags >= 0 { _ = fcntl(self.fd, F_SETFL, flags | O_NONBLOCK) }
            // hev 侧是回环 TCP：下行小包若撞上 Nagle + 延迟 ACK，会周期性卡 40ms
            var one: Int32 = 1
            setsockopt(self.fd, IPPROTO_TCP, TCP_NODELAY, &one,
                       socklen_t(MemoryLayout<Int32>.size))

            // 预置嗅探字节先入队发送，再启动 fd 读事件，严格保序并计入 bytesUp / inFlightBytes。
            if !self.initialBytes.isEmpty {
                let pre = self.initialBytes
                self.initialBytes = Data()
                self.touchActivity(addUp: UInt64(pre.count))
                if !self.firstPayloadSeen {
                    self.firstPayloadSeen = true
                    self.onFirstPayload?(Data(pre.prefix(2048)))
                    self.armNoDataTimerIfNeeded()
                }
                self.onClientPayload?(pre)
                self.reportTraffic()
                self.sendPayloadToConn(pre)
            }

            let rs = DispatchSource.makeReadSource(fileDescriptor: self.fd, queue: self.queue)
            let gate = self.fdGate
            gate.addSource()
            rs.setEventHandler { [weak self] in self?.pumpFDToConn() }
            rs.setCancelHandler { gate.sourceCancelled() }
            self.readSource = rs
            self.readSourceActive = true
            rs.resume()

            // 连接层自己的失败（没有 pending receive 时也要能收到）
            self.stream.onFailure = { [weak self] err in
                self?.queue.async {
                    self?.recordFailure(stage: "upstream_failure", error: err)
                    self?.close()
                }
            }
            self.receive()
        }
    }

    private var toConnAvailable: Int { toConn.count - toConnOffset }
    private var toFDAvailable: Int { toFD.count - toFDOffset }

    func noteInitialPayloadSent() {
        queue.async { [weak self] in
            self?.armNoDataTimerIfNeeded()
        }
    }

    private func armNoDataTimerIfNeeded() {
        guard noDataTimeoutSeconds > 0,
              onNoDataTimeout != nil,
              !firstByteReported,
              !closed,
              noDataTimer == nil,
              !noDataTimeoutFired else { return }
        let work = DispatchWorkItem { [weak self] in
            guard let self,
                  !self.closed,
                  !self.firstByteReported,
                  !self.noDataTimeoutFired else { return }
            self.noDataTimeoutFired = true
            self.noDataTimer = nil
            self.onNoDataTimeout?()
        }
        noDataTimer = work
        queue.asyncAfter(deadline: .now() + noDataTimeoutSeconds, execute: work)
    }

    private func cancelNoDataTimer() {
        noDataTimer?.cancel()
        noDataTimer = nil
    }

    private func armHalfCloseTimerIfNeeded() {
        guard !closed,
              fdEOF != connEOF,
              halfCloseIdleTimeout > 0,
              halfCloseTimer == nil else { return }
        scheduleHalfCloseCheck(delay: halfCloseIdleTimeout)
    }

    private func scheduleHalfCloseCheck(delay: TimeInterval) {
        let work = DispatchWorkItem { [weak self] in
            guard let self, !self.closed, self.fdEOF != self.connEOF else { return }
            self.halfCloseTimer = nil
            let idle = self.idleSeconds
            if idle >= self.halfCloseIdleTimeout {
                self.close()
            } else {
                self.scheduleHalfCloseCheck(delay: max(0.2, self.halfCloseIdleTimeout - idle))
            }
        }
        halfCloseTimer = work
        queue.asyncAfter(deadline: .now() + delay, execute: work)
    }

    private func cancelHalfCloseTimer() {
        halfCloseTimer?.cancel()
        halfCloseTimer = nil
    }

    // MARK: - fd → conn

    private func pumpFDToConn() {
        needPumpFD = true
        drainSendLoop()
    }

    /// 读取 fd 与排空 toConn 共用一个重入循环；同步 send completion 只设置
    /// 待处理标记，由最外层循环继续，不递归。
    private func drainSendLoop() {
        guard !pumpingSend else { return }
        pumpingSend = true
        defer { pumpingSend = false }
        while !closed {
            if needPumpFD {
                needPumpFD = false
                pumpFDToConnBody()
                continue
            }
            if needFlush {
                needFlush = false
                flushToConnBody()
                continue
            }
            break
        }
    }

    private func pumpFDToConnBody() {
        guard !closed else { return }
        if !fdEOF {
            if readBuf.count < Self.readBufCapacity {
                readBuf = [UInt8](repeating: 0, count: Self.readBufCapacity)
            }
            while toConnAvailable < Self.highWatermark {
                let n = readBuf.withUnsafeMutableBytes { read(fd, $0.baseAddress, $0.count) }
                if n > 0 {
                    touchActivity(addUp: UInt64(n))
                    if !firstPayloadSeen {
                        firstPayloadSeen = true
                        let head = readBuf.withUnsafeBytes { raw in
                            Data(bytes: raw.baseAddress!, count: min(n, 2048))
                        }
                        onFirstPayload?(head)
                        armNoDataTimerIfNeeded()
                    }
                    reportTraffic()
                    if toConnAvailable == 0 && inFlightBytes < Self.maxInFlight {
                        // 直通快路径：当前无积压且在途预算充足，直接单次构造 Data 发送，省掉 toConn 中转拷贝。
                        let payload = readBuf.withUnsafeBytes { raw in
                            Data(bytes: raw.baseAddress!, count: n)
                        }
                        onClientPayload?(payload)
                        sendPayloadToConn(payload)
                    } else {
                        if let tap = onClientPayload {
                            let copy = readBuf.withUnsafeBytes { raw in
                                Data(bytes: raw.baseAddress!, count: n)
                            }
                            tap(copy)
                        }
                        if toConnAvailable == 0 {
                            toConn = Data()
                            toConnOffset = 0
                        }
                        toConn.append(contentsOf: readBuf[0..<n])
                    }
                    if n < readBuf.count { break }   // 读空了
                } else if n == 0 {
                    fdEOF = true
                    cancelReadSource()
                    armHalfCloseTimerIfNeeded()
                    break
                } else if errno == EINTR {
                    continue
                } else if errno == EAGAIN || errno == EWOULDBLOCK {
                    break
                } else {
                    close()
                    return
                }
            }
        }
        // EOF 之后仍要走这里：socket 读完了，但积压还没交给上游。
        flushToConnBody()
        // 水平触发背压：积压仍达到高水位时必须挂起 DispatchSourceRead，
        // 否则 kqueue 发现 fd 可读会无限高频重入 pumpFDToConn() 打满单核 CPU。
        if !closed && !fdEOF {
            if toConnAvailable >= Self.highWatermark {
                suspendReadSource()
            } else if toConnAvailable < Self.highWatermark / 2 {
                resumeReadSource()
            }
        }
    }

    private func suspendReadSource() {
        guard let rs = readSource, readSourceActive else { return }
        readSourceActive = false
        rs.suspend()
    }

    private func resumeReadSource() {
        guard let rs = readSource, !readSourceActive, !fdEOF, !closed else { return }
        readSourceActive = true
        rs.resume()
    }

    private func cancelReadSource() {
        guard let rs = readSource else { return }
        readSource = nil
        if !readSourceActive {
            readSourceActive = true
            rs.resume()
        }
        rs.cancel()
    }

    private func sendPayloadToConn(_ payload: Data) {
        let n = payload.count
        inFlightBytes += n
        stream.send(payload) { [weak self] err in
            guard let self else { return }
            self.callbacks.run {
                self.handleSent(length: n, error: err)
            }
        }
    }

    private func handleSent(length n: Int, error err: Error?) {
        inFlightBytes -= n
        if let err {
            recordFailure(stage: "upstream_write", error: err)
            close()
            return
        }
        // 先把积压排进上游，仅在 readSource 曾被背压挂起时才恢复并主动拉取，避免每次发送完成空跑 EAGAIN read。
        flushToConn()
        if !closed && !fdEOF && !readSourceActive && toConnAvailable < Self.highWatermark / 2 {
            resumeReadSource()
            pumpFDToConn()
        }
        maybeFinishSendSide()
    }

    /// 把积压交给上游。允许多个 send 同时在途，总量受 `maxInFlight` 约束。
    /// fd 已读到 EOF 且积压发完后，对上游发 FIN（半关闭），并不立刻拆整条连接——
    /// 上游还要把响应发回来。
    private func flushToConn() {
        needFlush = true
        drainSendLoop()
    }

    private func flushToConnBody() {
        guard !closed else { return }
        while toConnAvailable > 0, inFlightBytes < Self.maxInFlight {
            let avail = toConnAvailable
            let n = min(avail, Self.chunk)
            let payload: Data
            if toConnOffset == 0 && n == toConn.count {
                payload = toConn
                toConn = Data()
            } else {
                let base = toConn.startIndex + toConnOffset
                payload = Data(toConn[base..<(base + n)])
                toConnOffset += n
                if toConnOffset >= toConn.count {
                    toConn = Data()
                    toConnOffset = 0
                } else if toConnOffset >= 64 * 1024 && toConnOffset * 2 >= toConn.count {
                    toConn = Data(toConn[(toConn.startIndex + toConnOffset)...])
                    toConnOffset = 0
                }
            }
            sendPayloadToConn(payload)
        }
        maybeFinishSendSide()
    }

    private func maybeFinishSendSide() {
        guard fdEOF, toConnAvailable == 0, inFlightBytes == 0,
              !sendSideFinished, !closed else { return }
        sendSideFinished = true
        stream.finishSend()
        queue.async { self.maybeClose() }
    }

    // MARK: - conn → fd

    private func receive() {
        guard !closed, !receivePaused, !connEOF else { return }
        if receiving {
            receiveAgain = true
            return
        }
        receiving = true
        repeat {
            receiveAgain = false
            stream.receive(maximumLength: Self.chunk) { [weak self] data, isDone, err in
                guard let self else { return }
                self.callbacks.run {
                    self.handleReceived(data, isDone: isDone, error: err)
                }
            }
        } while receiveAgain && !closed && !receivePaused && !connEOF
        receiving = false
    }

    private func handleReceived(_ data: Data?, isDone: Bool, error err: Error?) {
        guard !closed else { return }
        if let err {
            recordFailure(stage: "upstream_read", error: err)
            close()
            return
        }
        if let data, !data.isEmpty {
            touchActivity(addDown: UInt64(data.count))
            if !firstByteReported {
                firstByteReported = true
                cancelNoDataTimer()
                onFirstByte?()
            }
            onServerPayload?(data)
            reportTraffic()
            if toFDAvailable == 0 {
                // 直通快路径：无积压时直接 write(fd)，只有未写完的尾部才落入 toFD，省掉 95%+ 的下行拷贝。
                var written = -1
                repeat {
                    written = data.withUnsafeBytes { ptr -> Int in
                        guard let base = ptr.baseAddress else { return -1 }
                        return write(fd, base, data.count)
                    }
                } while written < 0 && errno == EINTR
                if written == data.count {
                    // 全部一次写完，零拷贝
                } else if written > 0 {
                    toFD = data
                    toFDOffset = written
                    enableWriteSource()
                } else if written < 0 && (errno == EAGAIN || errno == EWOULDBLOCK) {
                    toFD = data
                    toFDOffset = 0
                    enableWriteSource()
                } else {
                    close()
                    return
                }
            } else {
                toFD.append(data)
            }
        }
        if isDone {
            connEOF = true
            armHalfCloseTimerIfNeeded()
        }
        if toFDAvailable > 0 { pumpConnToFD() }
        if connEOF {
            // 上游不再发了：积压写完再对 fd 关写侧，让 hev 收到 EOF。
            // 反方向（客户端还在上传）继续跑。
            finishFDWriteIfDrained()
            maybeClose()
        } else if toFDAvailable >= Self.highWatermark {
            receivePaused = true
        } else {
            receive()
        }
    }

    private func pumpConnToFD() {
        guard !closed else { return }
        while toFDAvailable > 0 {
            let avail = toFDAvailable
            let offset = toFDOffset
            let n = toFD.withUnsafeBytes { ptr -> Int in
                guard let base = ptr.baseAddress else { return -1 }
                return write(fd, base.advanced(by: offset), avail)
            }
            if n > 0 {
                toFDOffset += n
                if toFDOffset >= toFD.count {
                    toFD = Data()
                    toFDOffset = 0
                } else if toFDOffset >= 64 * 1024 && toFDOffset * 2 >= toFD.count {
                    toFD = Data(toFD[(toFD.startIndex + toFDOffset)...])
                    toFDOffset = 0
                }
            } else if n < 0 && errno == EINTR {
                continue
            } else if n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK) {
                enableWriteSource()
                return
            } else {
                close()
                return
            }
        }
        if receivePaused && !connEOF && toFDAvailable < Self.highWatermark / 2 {
            receivePaused = false
            receive()
        }
        if toFDAvailable == 0 {
            disableWriteSource()
            finishFDWriteIfDrained()
            maybeClose()
        }
    }

    private func finishFDWriteIfDrained() {
        guard connEOF, toFDAvailable == 0, !fdWriteShutdown, !closed else { return }
        fdWriteShutdown = true
        shutdown(fd, SHUT_WR)
    }

    private func enableWriteSource() {
        guard !closed else { return }
        if let ws = writeSource {
            if !writeSourceActive {
                writeSourceActive = true
                ws.resume()
            }
            return
        }
        // 复用同一个 DispatchSourceWrite（suspend/resume），不能每次 EAGAIN 都 cancel+重建：
        // Darwin libdispatch 的 cancel 是异步 EV_DELETE，立刻对同一 fd 重建新 source 会被旧
        // EV_DELETE 误删 kqueue EVFILT_WRITE 注册，导致高速下载写满缓冲区后永久卡死。
        let ws = DispatchSource.makeWriteSource(fileDescriptor: fd, queue: queue)
        let gate = fdGate
        gate.addSource()
        ws.setEventHandler { [weak self] in
            self?.pumpConnToFD()
        }
        ws.setCancelHandler {
            gate.sourceCancelled()
        }
        writeSource = ws
        writeSourceActive = true
        ws.resume()
    }

    private func disableWriteSource() {
        guard let ws = writeSource, writeSourceActive else { return }
        writeSourceActive = false
        ws.suspend()
    }

    // MARK: - 收尾

    struct ActiveSnapshot: Sendable {
        let id: String
        let host: String
        let port: UInt16
        let rule: String
        let chains: [String]
        let upload: UInt64
        let download: UInt64
        let startedAt: Date
    }

    // 活跃转发表：Swift 侧没有别的强引用，不持有会立刻被释放
    nonisolated(unsafe) private static var active: [ObjectIdentifier: NativeRelay] = [:]
    private static let activeLock = NSLock()
    /// 进程级累计流量。中继在 `reportTraffic`（每 0.5 秒节流一次）与关闭时把增量计入这里，
    /// 于是 `totalTrafficBytes()` 是 O(1) 读取，不再遍历 `active`；收包路径上不增加原子操作。
    private static let trafficLock = NSLock()
    nonisolated(unsafe) private static var totalBytesUp: UInt64 = 0
    nonisolated(unsafe) private static var totalBytesDown: UInt64 = 0

    static func activeSnapshots() -> [ActiveSnapshot] {
        activeLock.lock()
        let list = Array(active.values)
        activeLock.unlock()
        return list.map { r in
            var chains: [String] = []
            if let p = r.policyName, !p.isEmpty { chains.append(p) }
            if let g = r.groupName, !g.isEmpty, g != r.policyName { chains.append(g) }
            if chains.isEmpty { chains.append(r.isProxy ? "PROXY" : "DIRECT") }
            r.activityLock.lock()
            let up = r.bytesUp
            let down = r.bytesDown
            r.activityLock.unlock()
            return ActiveSnapshot(
                id: r.id.uuidString,
                host: r.targetHost,
                port: r.targetPort,
                rule: r.ruleSource ?? "",
                chains: chains,
                upload: up,
                download: down,
                startedAt: r.startedAt
            )
        }
    }

    static func totalTrafficBytes() -> (up: UInt64, down: UInt64) {
        trafficLock.lock()
        let up = totalBytesUp
        let down = totalBytesDown
        trafficLock.unlock()
        return (up, down)
    }

    private static func addTraffic(up: UInt64, down: UInt64) {
        guard up > 0 || down > 0 else { return }
        trafficLock.lock()
        totalBytesUp &+= up
        totalBytesDown &+= down
        trafficLock.unlock()
    }

    @discardableResult
    static func cancelRelay(id: String) -> Bool {
        activeLock.lock()
        let target = active.values.first { $0.id.uuidString.caseInsensitiveCompare(id) == .orderedSame }
        activeLock.unlock()
        guard let target else { return false }
        target.cancel()
        return true
    }

    /// 取消全部活跃中继（代理与直连），供网络切换 / 唤醒复位使用；
    /// 复位日志的 tcp 计数含直连中继。
    @discardableResult
    static func cancelAllRelays() -> Int {
        activeLock.lock()
        let victims = Array(active.values)
        activeLock.unlock()
        for r in victims { r.cancel() }
        return victims.count
    }

    static func retain(_ relay: NativeRelay) {
        activeLock.lock()
        active[ObjectIdentifier(relay)] = relay
        activeLock.unlock()
    }

    static func release(_ relay: NativeRelay) {
        activeLock.lock()
        active.removeValue(forKey: ObjectIdentifier(relay))
        activeLock.unlock()
    }

    /// 驱逐空闲时间最长且达到 `minIdleSeconds` 的活跃中继（异步投递 cancel 到其队列）。
    static func evictMostIdle(minIdleSeconds: TimeInterval = 10) -> Bool {
        let now = DispatchTime.now().uptimeNanoseconds
        let minIdleNs = UInt64(max(0, minIdleSeconds) * 1_000_000_000.0)
        var candidate: NativeRelay?
        var maxIdle: UInt64 = 0
        activeLock.lock()
        for relay in active.values {
            relay.activityLock.lock()
            let evicted = relay.markedEvicted
            let last = relay.lastActivityNs
            relay.activityLock.unlock()
            if evicted { continue }
            let idle = now >= last ? (now - last) : 0
            if idle >= minIdleNs && idle >= maxIdle {
                maxIdle = idle
                candidate = relay
            }
        }
        if let victim = candidate {
            victim.activityLock.lock()
            if victim.markedEvicted {
                victim.activityLock.unlock()
                candidate = nil
            } else {
                victim.markedEvicted = true
                victim.activityLock.unlock()
            }
        }
        activeLock.unlock()
        guard let victim = candidate else { return false }
        victim.cancel()
        return true
    }

    /// 仅取消走代理的活跃中继（兼容接口，保留给只需要断开代理连接的调用方）。
    /// 网络切换 / 唤醒复位走 `cancelAllRelays()`，复位日志的 tcp 计数现含直连中继。
    @discardableResult
    static func cancelAllProxyRelays() -> Int {
        activeLock.lock()
        let victims = active.values.filter { $0.isProxy }
        activeLock.unlock()
        for relay in victims { relay.cancel() }
        return victims.count
    }

    /// 取消属于指定策略组的活跃中继（策略切换断开旧连接用）。
    @discardableResult
    static func cancelRelays(inGroups groups: Set<String>) -> Int {
        guard !groups.isEmpty else { return 0 }
        let lower = Set(groups.map { $0.lowercased() })
        activeLock.lock()
        let victims = active.values.filter {
            guard let g = $0.groupName?.lowercased() else { return false }
            return lower.contains(g)
        }
        activeLock.unlock()
        for relay in victims { relay.cancel() }
        return victims.count
    }

    /// 两个方向都已收尾且缓冲清空才真正拆除。
    private func maybeClose() {
        guard fdEOF, connEOF, toFDAvailable == 0, toConnAvailable == 0, inFlightBytes == 0 else {
            return
        }
        close()
    }

    /// 上报流量进度。按时间节流（最多每 0.5 秒一次）+ 字节变化判断：
    ///
    /// 请求页每秒轮询一次并用「字节差 ÷ 时间差」算瞬时速率，所以字节数必须
    /// 以秒级粒度更新。原来按 32KB 节流，慢速或小流量连接在关闭前一直显示
    /// 0 B，也算不出速率。
    private var lastReported: UInt64 = 0
    private var lastReportedAt: TimeInterval = 0

    private func reportTraffic() {
        let total = bytesDown &+ bytesUp
        guard total != lastReported else { return }
        let now = Date().timeIntervalSinceReferenceDate
        guard now - lastReportedAt >= 0.5 else { return }
        lastReported = total
        lastReportedAt = now
        publishPendingTraffic()
        onTraffic?(bytesDown, bytesUp)
    }

    /// 把上次计入进程累计之后新增的字节数交出去。
    /// 只在已节流的 `reportTraffic` 与 `close` 里调用，收包路径上没有额外开销。
    private func publishPendingTraffic() {
        let up = bytesUp &- publishedBytesUp
        let down = bytesDown &- publishedBytesDown
        guard up > 0 || down > 0 else { return }
        publishedBytesUp = bytesUp
        publishedBytesDown = bytesDown
        Self.addTraffic(up: up, down: down)
    }

    func close() {
        guard !closed else { return }
        closed = true
        cancelNoDataTimer()
        cancelHalfCloseTimer()
        onFirstPayload = nil
        onClientPayload = nil
        onServerPayload = nil
        onFirstByte = nil
        onNoDataTimeout = nil
        onTraffic = nil
        stream.onFailure = nil
        toConn = Data()
        toConnOffset = 0
        toFD = Data()
        toFDOffset = 0
        readBuf.removeAll(keepingCapacity: false)
        publishPendingTraffic()
        let down = bytesDown, up = bytesUp
        let errCB = onErrorClose
        onErrorClose = nil
        if let fail = terminalFailure {
            errCB?(fail.stage, fail.error, down, up)
        }
        if let cb = onFinish {
            onFinish = nil
            cb(down, up)
        }
        Self.release(self)
        cancelReadSource()
        if let ws = writeSource {
            writeSource = nil
            if !writeSourceActive {
                writeSourceActive = true
                ws.resume()
            }
            ws.cancel()
        }
        stream.cancel()
        // 等所有 DispatchSource 的 cancelHandler 完成后再关闭 fd，避免异步 EV_DELETE 误删复用的 FD。
        fdGate.markClosing(on: queue)
    }
}

/// 非阻塞内部 SOCKS5 握手状态机（`DispatchSourceRead` + `DispatchSourceTimer`），
/// 避免突发建连时 `handleSocks` 在全局并发队列上同步阻塞 `poll`/`recv`。
final class InternalSocksHandshake: @unchecked Sendable {
    enum State {
        case greeting
        case auth
        case request
        case done
    }

    enum HandshakeError: Error {
        case timeout
        case eof
        case protocolError(String)
        case authFailed
    }

    static let sharedConcurrentQueue = DispatchQueue(
        label: "com.alick.flame.proxy.socks-handshake",
        qos: .userInitiated,
        attributes: .concurrent
    )

    nonisolated(unsafe) private static var active: [ObjectIdentifier: InternalSocksHandshake] = [:]
    private static let activeLock = NSLock()

    private let fd: Int32
    private let socksUser: String
    private let socksPass: String
    private let timeout: TimeInterval
    private let queue: DispatchQueue
    private let onResult: @Sendable (Result<(host: String, port: UInt16), Error>) -> Void

    private var state: State = .greeting
    private var buf = Data()
    private var bufOffset = 0
    private var readSource: DispatchSourceRead?
    private var finished = false
    private var readBuf = [UInt8](repeating: 0, count: 512)

    init(fd: Int32,
         socksUser: String,
         socksPass: String,
         timeout: TimeInterval = 15,
         onResult: @escaping @Sendable (Result<(host: String, port: UInt16), Error>) -> Void) {
        self.fd = fd
        self.socksUser = socksUser
        self.socksPass = socksPass
        self.timeout = timeout
        self.queue = DispatchQueue(label: "com.alick.flame.proxy.socks-hs.\(fd)",
                                   target: Self.sharedConcurrentQueue)
        self.onResult = onResult
    }

    func start() {
        Self.activeLock.lock()
        Self.active[ObjectIdentifier(self)] = self
        Self.activeLock.unlock()

        queue.async { [self] in
            guard !self.finished else { return }
            var one: Int32 = 1
            _ = setsockopt(self.fd, SOL_SOCKET, SO_NOSIGPIPE, &one,
                           socklen_t(MemoryLayout<Int32>.size))
            let flags = fcntl(self.fd, F_GETFL, 0)
            if flags >= 0 {
                _ = fcntl(self.fd, F_SETFL, flags | O_NONBLOCK)
            }

            // 每连接两个 DispatchSource 里，超时只需要一次延迟回调，用
            // asyncAfter 代替 DispatchSourceTimer，少一个内核事件源。
            self.queue.asyncAfter(deadline: .now() + self.timeout) { [weak self] in
                self?.fail(HandshakeError.timeout)
            }

            let rs = DispatchSource.makeReadSource(fileDescriptor: self.fd, queue: self.queue)
            rs.setEventHandler { [weak self] in
                self?.onReadable()
            }
            self.readSource = rs
            rs.resume()
        }
    }

    private var available: Int { buf.count - bufOffset }

    private func byte(_ index: Int) -> UInt8 {
        buf[buf.startIndex + bufOffset + index]
    }

    private func slice(_ offset: Int, _ count: Int) -> Data {
        let start = buf.startIndex + bufOffset + offset
        return Data(buf[start..<(start + count)])
    }

    private func consume(_ count: Int) {
        bufOffset += count
        if bufOffset >= buf.count {
            buf = Data()
            bufOffset = 0
        }
    }

    private func onReadable() {
        guard !finished else { return }
        while !finished {
            let n = readBuf.withUnsafeMutableBytes { raw in
                recv(fd, raw.baseAddress, raw.count, 0)
            }
            if n > 0 {
                buf.append(contentsOf: readBuf[0..<n])
                advanceStateMachine()
                if finished { return }
            } else if n == 0 {
                fail(HandshakeError.eof)
                return
            } else if errno == EINTR {
                continue
            } else if errno == EAGAIN || errno == EWOULDBLOCK {
                return
            } else {
                fail(HandshakeError.protocolError("recv errno=\(errno)"))
                return
            }
        }
    }

    private func advanceStateMachine() {
        while !finished && state != .done {
            switch state {
            case .greeting:
                guard available >= 2 else { return }
                guard byte(0) == 0x05 else {
                    fail(HandshakeError.protocolError("bad socks version"))
                    return
                }
                let nmethods = Int(byte(1))
                guard available >= 2 + nmethods else { return }
                var hasUserPass = false
                for i in 0..<nmethods {
                    if byte(2 + i) == 0x02 {
                        hasUserPass = true
                        break
                    }
                }
                guard hasUserPass else {
                    _ = send(fd, [0x05, 0xFF] as [UInt8], 2, 0)
                    fail(HandshakeError.protocolError("no supported auth method"))
                    return
                }
                _ = send(fd, [0x05, 0x02] as [UInt8], 2, 0)
                consume(2 + nmethods)
                state = .auth

            case .auth:
                guard available >= 2 else { return }
                guard byte(0) == 0x01 else {
                    fail(HandshakeError.protocolError("bad auth version"))
                    return
                }
                let ulen = Int(byte(1))
                guard available >= 2 + ulen + 1 else { return }
                let plen = Int(byte(2 + ulen))
                let total = 2 + ulen + 1 + plen
                guard available >= total else { return }
                let user = String(data: slice(2, ulen), encoding: .utf8)
                let pass = String(data: slice(3 + ulen, plen), encoding: .utf8)
                guard user == socksUser && pass == socksPass else {
                    _ = send(fd, [0x01, 0x01] as [UInt8], 2, 0)
                    fail(HandshakeError.authFailed)
                    return
                }
                _ = send(fd, [0x01, 0x00] as [UInt8], 2, 0)
                consume(total)
                state = .request

            case .request:
                guard available >= 4 else { return }
                let cmd = byte(1)
                guard cmd == 0x01 else {
                    // 内部 SOCKS5 桥只承载 TCP CONNECT（UDP 由 StreamProxyEngine.deliverUDP 原生处理）。
                    // 若有 UDP 包漏进 hev，hev 会发 CMD=0x03 (UDP ASSOCIATE 0.0.0.0:0)；
                    // 直接回 0x07 (Command not supported) 拒绝，避免被当成 TCP 0.0.0.0:0 写入请求记录。
                    _ = send(fd, [0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0] as [UInt8], 10, 0)
                    fail(HandshakeError.protocolError("unsupported cmd \(cmd)"))
                    return
                }
                let atyp = byte(3)
                var host = ""
                var headerLen = 4
                switch atyp {
                case 0x01:
                    guard available >= 10 else { return }
                    host = "\(byte(4)).\(byte(5)).\(byte(6)).\(byte(7))"
                    headerLen = 8
                case 0x03:
                    guard available >= 5 else { return }
                    let dlen = Int(byte(4))
                    guard available >= 5 + dlen + 2 else { return }
                    host = String(data: slice(5, dlen), encoding: .utf8) ?? ""
                    headerLen = 5 + dlen
                case 0x04:
                    guard available >= 22 else { return }
                    var addrBytes = [UInt8](repeating: 0, count: 16)
                    for i in 0..<16 { addrBytes[i] = byte(4 + i) }
                    var out = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
                    let ok = addrBytes.withUnsafeBytes { raw in
                        inet_ntop(AF_INET6, raw.baseAddress, &out, socklen_t(INET6_ADDRSTRLEN)) != nil
                    }
                    host = ok ? String(cString: out) : ""
                    headerLen = 20
                default:
                    fail(HandshakeError.protocolError("unsupported atyp \(atyp)"))
                    return
                }
                let port = (UInt16(byte(headerLen)) << 8) | UInt16(byte(headerLen + 1))
                consume(headerLen + 2)
                state = .done
                succeed(host: host, port: port)

            case .done:
                return
            }
        }
    }

    private func cleanupSources(afterCancel: @escaping @Sendable () -> Void) {
        Self.activeLock.lock()
        Self.active.removeValue(forKey: ObjectIdentifier(self))
        Self.activeLock.unlock()
        if let rs = readSource {
            readSource = nil
            rs.setCancelHandler {
                afterCancel()
            }
            rs.cancel()
        } else {
            afterCancel()
        }
    }

    private func succeed(host: String, port: UInt16) {
        guard !finished else { return }
        finished = true
        let cb = onResult
        cleanupSources {
            cb(.success((host: host, port: port)))
        }
    }

    private func fail(_ error: Error) {
        guard !finished else { return }
        finished = true
        let fdToClose = fd
        let cb = onResult
        cleanupSources {
            Darwin.close(fdToClose)
            cb(.failure(error))
        }
    }
}

/// 网络切换 / 休眠唤醒去抖器：同一窗口内多次触发只放行一次，避免系统连续抛出多个
/// `pathUpdateHandler` 或 `wake` 事件导致反复清空连接池。
final class NetworkResetDebouncer: @unchecked Sendable {
    private let lock = NSLock()
    private let minInterval: TimeInterval
    private var lastTriggerAt: TimeInterval?

    init(minInterval: TimeInterval = 2.0) {
        self.minInterval = minInterval
    }

    func shouldTrigger(now: TimeInterval = Date().timeIntervalSince1970) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        if let last = lastTriggerAt, (now - last) < minInterval {
            return false
        }
        lastTriggerAt = now
        return true
    }
}
