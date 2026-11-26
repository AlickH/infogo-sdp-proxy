import Foundation

/// gost relay UDP 关联的 `UDPFlowTransport` 实现。
///
/// 协议（go-gost/x `handler/relay/conn.go` 的 udpConn + mihomo
/// `transport/gost/relay.go` 的 relayPacketConn）：relay 请求带 UDP 标志
/// （cmd 0x01|0x80、network=UDP），服务端把目标 UDP socket 定死在这一条
/// 关联上；之后每个数据报是 `长度(u16 BE) | 载荷`。
///
/// ── 写时序（曾出过一次真实 bug，改动前请读完）───────────────────────────
///
/// gost 服务端默认 `nodelay=false` 时会把 relay 响应头**合并进首个目标回包**，
/// 所以请求头必须随首个数据报一起写出（不能先单独写出再等响应，否则服务端
/// 等客户端数据、客户端等响应，互相卡死）。
///
/// 这里的写路径必须只有**一个写者**：请求头 + 首个数据报合成一次 `send`。
/// 之前版本把「先单独写请求头」放在读循环里，读循环线程与 `send()` 调用方
/// 线程会同时往同一条 `ProxyStream` 上写；NWConnection 对并发 `send` 不保证
/// 跨线程顺序，实测会出现数据帧（首字节是 2 字节长度高字节，如 1200B 的
/// 0x04）先于请求头（0x01 0x81 …）到达服务端，服务端按 relay 请求解析得到
/// `inputBytes=4` + `bad version` 并关闭连接 —— 表现为 UDP 用例间歇性
/// 「关联已关闭，没有回包」。所以：
///
///   1. 读循环不再写任何字节；
///   2. `send()` 是唯一写者，且用 `writeLock` 串行化，请求头永远拼在首个
///      数据帧前面、在同一次 `stream.send` 里发出；
///   3. 读循环在「首个写完成」后才启动，保证响应头的读取在请求写出之后。
///
/// 错误路径不变：服务端回 `unauthorized` 等状态时首读明确报错并关闭关联。
final class GostRelayUDPTransport: UDPFlowTransport, @unchecked Sendable {
    private let stream: ProxyStream
    private let targetHost: String
    private let targetPort: UInt16
    /// 回包上报给 UDPFlow 的源地址（relay UDP 关联绑定固定目标）。
    private let address: String

    private let lock = NSLock()
    /// 串行化对底层流的写：请求头 + 首帧必须在同一次写里、且不能被后续
    /// 数据帧越过（见类注释）。
    private let writeLock = NSLock()
    private var pendingRequest: Data?
    private var readStarted = false
    private var replies: [(Data, String)] = []
    private var repliesHead = 0
    private var rxBuffer = Data()
    private var rxOffset = 0
    private var closed = false
    private var failure: Error?
    private let semaphore = DispatchSemaphore(value: 0)

    init(stream: ProxyStream, request: Data,
         targetHost: String, targetPort: UInt16, address: String) {
        self.stream = stream
        self.pendingRequest = request
        self.targetHost = targetHost
        self.targetPort = targetPort
        self.address = address
        stream.onFailure = { [weak self] error in
            self?.close(with: error)
        }
        // 不在这里写请求头、也不启动读循环：UDP 关联的第一个动作一定是
        // 客户端发数据报，读循环在首个写完成后由 send() 启动。
    }

    func send(_ payload: Data, host: String, port: UInt16) -> Error? {
        lock.lock()
        let failure = self.failure
        let isClosed = self.closed
        lock.unlock()
        if let failure { return failure }
        if isClosed { return nil }
        guard host == targetHost, port == targetPort else {
            return DialerError.badConfig(
                "gost-relay UDP 关联绑定 \(targetHost):\(targetPort)，收到 \(host):\(port)")
        }
        guard payload.count <= 0xFFFF else {
            return DialerError.badConfig("gost-relay UDP 数据报过大：\(payload.count)B")
        }

        writeLock.lock()
        lock.lock()
        if closed {
            lock.unlock()
            writeLock.unlock()
            return nil
        }
        let firstRequest = pendingRequest
        if firstRequest != nil { pendingRequest = nil }
        lock.unlock()

        let isFirst = firstRequest != nil
        let prefixLen = firstRequest?.count ?? 0
        var out = Data(capacity: prefixLen + 2 + payload.count)
        if let request = firstRequest {
            out.append(request)
        }
        var lenHdr: (UInt8, UInt8) = (
            UInt8((payload.count >> 8) & 0xff),
            UInt8(payload.count & 0xff)
        )
        withUnsafeBytes(of: &lenHdr) { out.append(contentsOf: $0) }
        out.append(payload)

        // 首个数据报与请求头合成一次写；后续数据报就是单纯的长度帧。
        // 这里的拼接和 `stream.send` 都在 writeLock 内，避免两个 send 调用
        // 并发时数据帧越过请求头（跨线程 send 顺序无保证）。
        stream.send(out) { [weak self] error in
            guard let self else { return }
            if let error {
                self.close(with: error)
                return
            }
            if isFirst { self.startReadLoop() }
        }
        writeLock.unlock()
        return nil
    }

    func receive() -> (payload: Data, address: String)? {
        semaphore.wait()
        lock.lock(); defer { lock.unlock() }
        guard repliesHead < replies.count else { return nil }
        let item = replies[repliesHead]
        replies[repliesHead] = (Data(), "")
        repliesHead += 1
        if repliesHead == replies.count {
            replies.removeAll(keepingCapacity: true)
            repliesHead = 0
        } else if repliesHead >= 64 && repliesHead * 2 >= replies.count {
            replies.removeFirst(repliesHead)
            repliesHead = 0
        }
        return item
    }

    func close() {
        close(with: DialerError.transport("gost-relay UDP 关联已关闭"))
    }

    // MARK: - 读循环

    /// 读循环直接在首个写完成的回调线程上启动（与其它 UDP transport 一致，
    /// 不依赖调用方传入的队列——同步的 `receive()` 可能正好阻塞在调用方队列上，
    /// 把读循环排到同一条串行队列会自我死锁）。
    private func startReadLoop() {
        lock.lock()
        if readStarted || closed {
            lock.unlock()
            return
        }
        readStarted = true
        lock.unlock()
        readLoop()
    }

    private func readLoop() {
        if isClosed { return }
        GostRelayWire.readResponse(stream) { [weak self] error in
            guard let self else { return }
            if let error {
                // unauthorized / forbidden / 握手被拒等：明确关闭关联，
                // 调用方 receive() 返回 nil，错误记录在 failure 里。
                self.close(with: error)
                return
            }
            self.readChunk()
        }
    }

    private func readChunk() {
        if isClosed { return }
        stream.receive(maximumLength: 262_144) { [weak self] data, isDone, error in
            guard let self else { return }
            if let error {
                self.close(with: DialerError.transport(
                    "gost-relay UDP 读失败：\(gostRelayErrorText(error))"))
                return
            }
            if let data, !data.isEmpty {
                var decodedCount = 0
                self.lock.lock()
                if self.closed {
                    self.lock.unlock()
                    return
                }
                if self.rxOffset == self.rxBuffer.count {
                    self.rxBuffer = data
                    self.rxOffset = 0
                } else {
                    self.rxBuffer.append(data)
                }
                while self.rxBuffer.count - self.rxOffset >= 2 {
                    let base = self.rxBuffer.startIndex + self.rxOffset
                    let length = Int(self.rxBuffer[base]) << 8 | Int(self.rxBuffer[base + 1])
                    guard self.rxBuffer.count - self.rxOffset >= 2 + length else { break }
                    let payload: Data = length == 0
                        ? Data()
                        : Data(self.rxBuffer[(base + 2)..<(base + 2 + length)])
                    self.rxOffset += 2 + length
                    self.replies.append((payload, self.address))
                    decodedCount += 1
                }
                if self.rxOffset == self.rxBuffer.count {
                    if !self.rxBuffer.isEmpty {
                        self.rxBuffer = Data()
                        self.rxOffset = 0
                    }
                } else if self.rxOffset >= 65_536 && self.rxOffset * 2 >= self.rxBuffer.count {
                    self.rxBuffer.removeFirst(self.rxOffset)
                    self.rxOffset = 0
                }
                self.lock.unlock()
                for _ in 0..<decodedCount {
                    self.semaphore.signal()
                }
            }
            if isDone {
                self.close(with: DialerError.transport("gost-relay UDP 关联被对端关闭"))
                return
            }
            self.readChunk()
        }
    }

    private var isClosed: Bool {
        lock.lock(); defer { lock.unlock() }
        return closed
    }

    private func close(with error: Error) {
        lock.lock()
        if closed {
            lock.unlock()
            return
        }
        closed = true
        failure = error
        pendingRequest = nil
        rxBuffer = Data()
        rxOffset = 0
        lock.unlock()
        stream.cancel()
        semaphore.signal()
    }
}
