import Foundation
import Network

/// 原生转发：字节在「hev 的客户端 fd」和「NWConnection」之间双向搬运。
///
/// **必须事件驱动。** 之前 Go 版接手前，这里如果用阻塞队列拷贝，每条连接要占
/// 2~3 个线程，十几条连接就耗尽全局队列——实测表现为大站超时、小站正常。
/// 现在用 `DispatchSourceRead/Write` + `NWConnection` 回调，
/// 每条连接零常驻线程。
final class NativeRelay: @unchecked Sendable {
    private let fd: Int32
    private let conn: NWConnection
    private let queue: DispatchQueue

    private var readSource: DispatchSourceRead?
    private var writeSource: DispatchSourceWrite?

    /// fd → conn 待发送
    private var toConn = Data()
    /// conn → fd 待写入
    private var toFD = Data()

    private var sendInFlight = false
    private var fdWriteBlocked = false
    private var receivePaused = false
    private var closed = false

    /// 单个方向最多缓存这么多，超过就暂停读取，形成背压
    private static let highWatermark = 256 * 1024
    private static let chunk = 32 * 1024

    init(fd: Int32, conn: NWConnection, queue: DispatchQueue) {
        self.fd = fd
        self.conn = conn
        self.queue = queue
    }

    func start() {
        // 非阻塞，读写都靠事件驱动
        let flags = fcntl(fd, F_GETFL, 0)
        _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)

        let rs = DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue)
        rs.setEventHandler { [weak self] in self?.pumpFDToConn() }
        rs.setCancelHandler { [weak self] in self?.teardownFD() }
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
        while !fdWriteBlocked && toConn.count < Self.highWatermark {
            var buf = [UInt8](repeating: 0, count: Self.chunk)
            let n = read(fd, &buf, buf.count)
            if n > 0 {
                toConn.append(contentsOf: buf[0..<n])
                if n < buf.count { break }   // 读空了
            } else if n == 0 {
                // 对端关闭：把已读的发完再收尾
                flushToConn(thenCloseWrite: true)
                return
            } else {
                if errno == EAGAIN || errno == EWOULDBLOCK { break }
                close()
                return
            }
        }
        flushToConn(thenCloseWrite: false)
    }

    private var closeWriteAfterFlush = false

    private func flushToConn(thenCloseWrite: Bool) {
        if thenCloseWrite { closeWriteAfterFlush = true }
        guard !sendInFlight, !toConn.isEmpty, !closed else {
            if closeWriteAfterFlush && toConn.isEmpty && !closed {
                conn.cancel()
                close()
            }
            return
        }
        let n = min(toConn.count, Self.chunk)
        let slice = toConn.prefix(n)
        toConn.removeFirst(n)
        sendInFlight = true

        conn.send(content: Data(slice), completion: .contentProcessed { [weak self] err in
            guard let self else { return }
            self.queue.async {
                self.sendInFlight = false
                if err != nil { self.close(); return }
                if self.toConn.isEmpty && self.closeWriteAfterFlush {
                    self.close()
                    return
                }
                // 发完继续：既要发剩下的积压，也要**重新读 fd**。
                // 之前只调 flushToConn，读到高水位停下后没有任何东西
                // 再触发读源——DispatchSourceRead 只在「有新数据到达」时
                // 回调，已经缓冲在 socket 里的数据不会自己唤醒它，
                // 于是传输周期性卡顿（实测 5MB 只跑到 127KB/s）。
                self.pumpFDToConn()
            }
        })
    }

    // MARK: - conn → fd

    private func receive() {
        guard !closed, !receivePaused else { return }
        conn.receive(minimumIncompleteLength: 1,
                     maximumLength: Self.chunk) { [weak self] data, _, isDone, err in
            guard let self else { return }
            self.queue.async {
                if err != nil { self.close(); return }
                if let data, !data.isEmpty {
                    self.toFD.append(data)
                    self.pumpConnToFD()
                }
                if isDone {
                    self.close()
                    return
                }
                // 背压：积压过多就暂停接收，等 fd 写空再恢复
                if self.toFD.count >= Self.highWatermark {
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
        // 写空了：如果之前因为积压暂停过接收，恢复
        if receivePaused && toFD.count < Self.highWatermark / 2 {
            receivePaused = false
            receive()
        }
        if toFD.isEmpty { disableWriteSource() }
    }

    private func enableWriteSource() {
        guard writeSource == nil else { return }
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

    func close() {
        guard !closed else { return }
        closed = true
        Self.release(self)
        readSource?.cancel()
        readSource = nil
        disableWriteSource()
        conn.cancel()
        // fd 由 cancelHandler 统一关闭
    }

    private func teardownFD() {
        // 只关一次；重复 close 会把别的 fd 关掉
        Self.closeOnce(fd)
    }

    nonisolated(unsafe) private static var closedFDs = Set<Int32>()
    private static let closedLock = NSLock()

    private static func closeOnce(_ fd: Int32) {
        closedLock.lock()
        let first = closedFDs.insert(fd).inserted
        closedLock.unlock()
        if first { Darwin.close(fd) }
    }
}
