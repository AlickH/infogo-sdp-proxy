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
final class NativeRelay: @unchecked Sendable {
    private let fd: Int32
    private let conn: NWConnection
    private let queue: DispatchQueue

    private var readSource: DispatchSourceRead?
    private var writeSource: DispatchSourceWrite?

    /// fd → conn 待发送（已读进用户态、还没交给 Network.framework）
    private var toConn = Data()
    /// conn → fd 待写入（已经从 Network.framework 收到、还没写进 fd）
    private var toFD = Data()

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
    private var closed = false

    /// 单个方向最多缓冲这么多再对端施压（背压）
    private static let highWatermark = 256 * 1024
    /// 在途 send 的字节上限（≈ 高延迟链路的一个 BDP，内存有界）
    private static let maxInFlight = 384 * 1024
    /// 每次读写 / receive 的块大小
    private static let chunk = 64 * 1024

    private var readBuf = [UInt8](repeating: 0, count: NativeRelay.chunk)

    init(fd: Int32, conn: NWConnection, queue: DispatchQueue) {
        self.fd = fd
        self.conn = conn
        self.queue = queue
    }

    func start() {
        // 非阻塞，读写都靠事件驱动
        let flags = fcntl(fd, F_GETFL, 0)
        if flags >= 0 { _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK) }
        // hev 侧是回环 TCP：下行小包若撞上 Nagle + 延迟 ACK，会周期性卡 40ms
        var one: Int32 = 1
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one,
                   socklen_t(MemoryLayout<Int32>.size))

        let rs = DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue)
        rs.setEventHandler { [weak self] in self?.pumpFDToConn() }
        readSource = rs
        rs.resume()

        conn.stateUpdateHandler = { [weak self] state in
            switch state {
            case .failed, .cancelled:
                self?.close()
            default:
                break
            }
        }
        receive()
    }

    // MARK: - fd → conn

    private func pumpFDToConn() {
        guard !closed else { return }
        if !fdEOF {
            while toConn.count < Self.highWatermark {
                let n = readBuf.withUnsafeMutableBytes { read(fd, $0.baseAddress, $0.count) }
                if n > 0 {
                    toConn.append(contentsOf: readBuf[0..<n])
                    if n < readBuf.count { break }   // 读空了
                } else if n == 0 {
                    fdEOF = true
                    readSource?.cancel()
                    readSource = nil
                    break
                } else if errno == EAGAIN || errno == EWOULDBLOCK {
                    break
                } else {
                    close()
                    return
                }
            }
        }
        // EOF 之后仍要走这里：socket 读完了，但积压还没交给上游。
        flushToConn()
    }

    /// 把积压交给上游。允许多个 send 同时在途，总量受 `maxInFlight` 约束。
    /// fd 已读到 EOF 且积压发完后，对上游发 FIN（半关闭），并不立刻拆整条连接——
    /// 上游还要把响应发回来。
    private func flushToConn() {
        guard !closed else { return }
        while !toConn.isEmpty, inFlightBytes < Self.maxInFlight {
            let n = min(toConn.count, Self.chunk)
            let payload = Data(toConn.prefix(n))
            toConn.removeFirst(n)
            inFlightBytes += n
            conn.send(content: payload, completion: .contentProcessed { [weak self] err in
                guard let self else { return }
                self.queue.async {
                    self.inFlightBytes -= n
                    if err != nil {
                        self.close()
                        return
                    }
                    // **必须重新泵 fd**：DispatchSourceRead 只在「有新数据到达」时
                    // 回调，已经缓冲在 socket 里的数据（以及 FIN）不会自己唤醒它。
                    // 只调 flushToConn 的话，读到高水位停下后就再也没人读了——
                    // 表现为传输周期性卡顿、半关闭永远发不出去。
                    self.pumpFDToConn()
                    self.maybeFinishSendSide()
                }
            })
        }
        maybeFinishSendSide()
    }

    private func maybeFinishSendSide() {
        guard fdEOF, toConn.isEmpty, inFlightBytes == 0,
              !sendSideFinished, !closed else { return }
        sendSideFinished = true
        // 必须是 .finalMessage：用 .defaultMessage + isComplete 只会把消息标记为
        // 完成，不会发 TCP FIN（实测对端永远读不到 EOF）。这是 Network.framework
        // 里唯一能表达「半关闭」的组合。
        conn.send(content: nil, contentContext: .finalMessage, isComplete: true,
                  completion: .contentProcessed { [weak self] _ in
            self?.queue.async { self?.maybeClose() }
        })
    }

    // MARK: - conn → fd

    private func receive() {
        guard !closed, !receivePaused, !connEOF else { return }
        conn.receive(minimumIncompleteLength: 1,
                     maximumLength: Self.chunk) { [weak self] data, _, isDone, err in
            guard let self else { return }
            self.queue.async {
                guard !self.closed else { return }
                if err != nil {
                    self.close()
                    return
                }
                if let data, !data.isEmpty {
                    self.toFD.append(data)
                }
                if isDone { self.connEOF = true }
                self.pumpConnToFD()
                if self.connEOF {
                    // 上游不再发了：积压写完再对 fd 关写侧，让 hev 收到 EOF。
                    // 反方向（客户端还在上传）继续跑。
                    self.finishFDWriteIfDrained()
                    self.maybeClose()
                } else if self.toFD.count >= Self.highWatermark {
                    self.receivePaused = true
                } else {
                    self.receive()
                }
            }
        }
    }

    private func pumpConnToFD() {
        guard !closed else { return }
        while !toFD.isEmpty {
            let n = toFD.withUnsafeBytes { ptr -> Int in
                guard let base = ptr.baseAddress else { return -1 }
                return write(fd, base, min(toFD.count, Self.chunk))
            }
            if n > 0 {
                toFD.removeFirst(n)
            } else if n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK) {
                enableWriteSource()
                return
            } else {
                close()
                return
            }
        }
        if receivePaused && !connEOF && toFD.count < Self.highWatermark / 2 {
            receivePaused = false
            receive()
        }
        if toFD.isEmpty {
            disableWriteSource()
            finishFDWriteIfDrained()
            maybeClose()
        }
    }

    private func finishFDWriteIfDrained() {
        guard connEOF, toFD.isEmpty, !fdWriteShutdown, !closed else { return }
        fdWriteShutdown = true
        shutdown(fd, SHUT_WR)
    }

    private func enableWriteSource() {
        guard writeSource == nil, !closed else { return }
        let ws = DispatchSource.makeWriteSource(fileDescriptor: fd, queue: queue)
        ws.setEventHandler { [weak self] in
            guard let self else { return }
            self.disableWriteSource()
            self.pumpConnToFD()
        }
        writeSource = ws
        ws.resume()
    }

    private func disableWriteSource() {
        writeSource?.cancel()
        writeSource = nil
    }

    // MARK: - 收尾

    // 活跃转发表：Swift 侧没有别的强引用，不持有会立刻被释放
    nonisolated(unsafe) private static var active: [ObjectIdentifier: NativeRelay] = [:]
    private static let activeLock = NSLock()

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

    /// 两个方向都已收尾且缓冲清空才真正拆除。
    private func maybeClose() {
        guard fdEOF, connEOF, toFD.isEmpty, toConn.isEmpty, inFlightBytes == 0 else {
            return
        }
        close()
    }

    func close() {
        guard !closed else { return }
        closed = true
        Self.release(self)
        readSource?.cancel()
        readSource = nil
        disableWriteSource()
        conn.cancel()
        // 事件处理一律早退（closed 已置位），这里延后到队列尾部关闭 fd，
        // 避免把已经排队的事件处理器正在用的 fd 号提前回收。
        queue.async { Darwin.close(self.fd) }
    }
}
