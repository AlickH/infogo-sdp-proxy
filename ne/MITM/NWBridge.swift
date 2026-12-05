import Foundation
import Network

/// 把 `NWConnection` 桥到一个本地 socketpair 的 fd 上。
///
/// ## 为什么需要这层
///
/// 系统代理入口（`LocalProxyServer`）拿到的是 `NWConnection`，而 MITM 的两块
/// 逻辑都只认 fd：
///
/// - `MITMTLSAccept` 用 `SSL_set_fd` + `poll` 做非阻塞握手；
/// - 接管裁决用 `recv(MSG_PEEK)` 读 ClientHello，**不能消费字节**。
///
/// `NWConnection` 没有暴露 fd，也没有 peek。于是建一对 socketpair：一端给
/// MITM，一端由两个 pump 在 `NWConnection` 和 fd 之间双向搬字节。peek 语义
/// 天然成立（内核缓冲），透传时 fd 上的字节一个不少。
///
/// ## 阻塞与背压
///
/// - conn → fd：写入用「非阻塞 + poll」循环，socketpair 缓冲满时等待；
/// - fd → conn：只在上一块 `NWConnection.send` 完成后才读下一块，避免无限
///   缓冲把内存吃满。
///
/// 两端都由 `close()` 收尾：先 `shutdown` 唤醒阻塞的 poll/recv，再关 fd。
final class NWConnectionFD: @unchecked Sendable {
    /// 给 MITM / 裁决用的那一端。
    let fd: Int32
    /// socketpair 的另一端：所有与 `NWConnection` 之间的搬运都走这一端。
    /// 写 A 的数据只有读 B 才拿得到，所以两侧必须分开，不能用同一个 fd。
    private let peerFD: Int32
    private let conn: NWConnection
    private let lock = NSLock()
    private var closed = false
    private let pumpQueue = DispatchQueue(label: "mitm.nwfd.pump", qos: .userInitiated)
    /// 复用背压信号量，避免每个 64 KiB 块重新分配 DispatchSemaphore。
    private let sendSemaphore = DispatchSemaphore(value: 0)

    init?(_ conn: NWConnection, earlyData: Data = Data()) {
        var fds: [Int32] = [-1, -1]
        guard socketpair(AF_UNIX, SOCK_STREAM, 0, &fds) == 0 else {
            NSLog("MITM: socketpair 创建失败：%@", String(cString: strerror(errno)))
            return nil
        }
        self.fd = fds[0]
        self.peerFD = fds[1]
        self.conn = conn
        // 必须在启动 NWConnection 读循环之前先写入 earlyData，避免并发写 peerFD 导致字节乱序。
        if !earlyData.isEmpty {
            writeAll(earlyData)
        }
        startReadingConn()
        pumpQueue.async { [weak self] in self?.pumpFDToConn() }
    }

    func close() {
        lock.lock()
        if closed { lock.unlock(); return }
        closed = true
        lock.unlock()
        shutdown(fd, SHUT_RDWR)
        shutdown(peerFD, SHUT_RDWR)
        conn.cancel()
    }

    deinit {
        close()
        Darwin.close(fd)
        Darwin.close(peerFD)
    }

    /// 把已经消费过的字节补写回 fd（CONNECT 请求体、early body）。
    /// 必须在启动 MITM 之前调用，保证字节顺序。
    func writeFromClient(_ data: Data) {
        guard !data.isEmpty else { return }
        writeAll(data)
    }

    private var isClosed: Bool {
        lock.lock(); defer { lock.unlock() }
        return closed
    }

    // MARK: - conn → fd

    private func startReadingConn() {
        conn.receive(minimumIncompleteLength: 1, maximumLength: 64 * 1024) {
            [weak self] data, _, isComplete, error in
            guard let self else { return }
            if let data, !data.isEmpty {
                self.writeAll(data)
            }
            if error != nil || isComplete {
                // 客户端不再发数据：给 fd 一个半关闭，MITM 侧读到 EOF。
                shutdown(self.peerFD, SHUT_WR)
                return
            }
            if self.isClosed { return }
            self.startReadingConn()
        }
    }

    /// 把一块数据完整写进 fd。fd 可能被 MITM 侧设成非阻塞，所以 EAGAIN 要等。
    private func writeAll(_ data: Data) {
        data.withUnsafeBytes { raw in
            guard var pointer = raw.baseAddress else { return }
            var remaining = raw.count
            while remaining > 0 {
                let written = write(peerFD, pointer, remaining)
                if written > 0 {
                    remaining -= written
                    pointer = pointer.advanced(by: written)
                    continue
                }
                if written < 0, errno == EINTR { continue }
                if written < 0, errno == EAGAIN || errno == EWOULDBLOCK {
                    var descriptor = pollfd(fd: peerFD, events: Int16(POLLOUT), revents: 0)
                    if poll(&descriptor, 1, 200) < 0, errno != EINTR { return }
                    if isClosed { return }
                    continue
                }
                return
            }
        }
    }

    // MARK: - fd → conn

    private func pumpFDToConn() {
        var buffer = [UInt8](repeating: 0, count: 64 * 1024)
        while !isClosed {
            let count = recv(peerFD, &buffer, buffer.count, 0)
            if count > 0 {
                let chunk = buffer.withUnsafeBytes { raw in
                    Data(bytes: raw.baseAddress!, count: count)
                }
                sendToConn(chunk)
                continue
            }
            if count == 0 {
                // fd 侧写端已关：给 NWConnection 一个半关闭。
                conn.send(content: nil, contentContext: .defaultMessage,
                          isComplete: true, completion: .contentProcessed { _ in })
                return
            }
            if errno == EINTR { continue }
            if errno == EAGAIN || errno == EWOULDBLOCK {
                var descriptor = pollfd(fd: peerFD, events: Int16(POLLIN), revents: 0)
                _ = poll(&descriptor, 1, 200)
                continue
            }
            return
        }
    }

    /// 同步等待 `NWConnection.send` 完成，形成背压（单线程 pumpFDToConn 串行复用信号量）。
    private func sendToConn(_ data: Data) {
        let sem = sendSemaphore
        conn.send(content: data, completion: .contentProcessed { _ in sem.signal() })
        sem.wait()
    }
}

/// fd 上的 `ByteStream`，给现有 `relay(_:_:)` 用。
///
/// 只服务于「裁决为透传」那条路径：接管时 fd 交给 TLS 层，不经过这里。
final class FDByteStream: ByteStream, @unchecked Sendable {
    /// 共享并发队列：读与写必须可并发执行，否则阻塞在 recv/poll 的读循环会彻底饿死 send 导致死锁。
    private static let ioQueue = DispatchQueue(label: "mitm.fd.stream.shared",
                                               qos: .userInitiated,
                                               attributes: .concurrent)
    private let fd: Int32
    private let ownsFD: Bool
    private let lock = NSLock()
    private var cancelled = false

    init(fd: Int32, ownsFD: Bool = false) {
        self.fd = fd
        self.ownsFD = ownsFD
    }

    private var isCancelled: Bool {
        lock.lock(); defer { lock.unlock() }
        return cancelled
    }

    func send(_ data: Data) async throws {
        guard !isCancelled else { throw DialerError.transport("fd 已取消") }
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            Self.ioQueue.async { [weak self, fd] in
                var failed: Error?
                data.withUnsafeBytes { raw in
                    guard var pointer = raw.baseAddress else { return }
                    var remaining = raw.count
                    while remaining > 0 {
                        if self?.isCancelled != false {
                            failed = DialerError.transport("fd 已取消")
                            return
                        }
                        let written = write(fd, pointer, remaining)
                        if written > 0 {
                            remaining -= written
                            pointer = pointer.advanced(by: written)
                            continue
                        }
                        if written < 0, errno == EINTR { continue }
                        if written < 0, errno == EAGAIN || errno == EWOULDBLOCK {
                            var descriptor = pollfd(fd: fd, events: Int16(POLLOUT),
                                                    revents: 0)
                            let rc = poll(&descriptor, 1, 200)
                            if rc > 0, (descriptor.revents & Int16(POLLERR | POLLNVAL)) != 0 {
                                failed = DialerError.transport("fd 已关闭")
                                return
                            }
                            continue
                        }
                        failed = DialerError.transport(
                            "fd 写入失败：\(String(cString: strerror(errno)))")
                        return
                    }
                }
                if let failed {
                    continuation.resume(throwing: failed)
                } else {
                    continuation.resume()
                }
            }
        }
    }

    func receive(max: Int = 65536) async throws -> Data? {
        guard !isCancelled else { return nil }
        return try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Data?, Error>) in
            Self.ioQueue.async { [weak self, fd] in
                var data = Data(count: max)
                while true {
                    if self?.isCancelled != false {
                        continuation.resume(returning: nil)
                        return
                    }
                    let count: Int = data.withUnsafeMutableBytes { raw in
                        guard let base = raw.baseAddress else { return -1 }
                        return recv(fd, base, max, 0)
                    }
                    if count > 0 {
                        if count < max { data.count = count }
                        continuation.resume(returning: data)
                        return
                    }
                    if count == 0 {
                        continuation.resume(returning: nil)
                        return
                    }
                    if errno == EINTR { continue }
                    if errno == EAGAIN || errno == EWOULDBLOCK {
                        var descriptor = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
                        let rc = poll(&descriptor, 1, 200)
                        if rc > 0, (descriptor.revents & Int16(POLLERR | POLLNVAL)) != 0 {
                            continuation.resume(returning: nil)
                            return
                        }
                        continue
                    }
                    if self?.isCancelled != false {
                        continuation.resume(returning: nil)
                    } else {
                        continuation.resume(throwing: DialerError.transport(
                            "fd 读取失败：\(String(cString: strerror(errno)))"))
                    }
                    return
                }
            }
        }
    }

    func closeWrite() async {
        shutdown(fd, SHUT_WR)
    }

    func cancel() {
        lock.lock()
        if cancelled { lock.unlock(); return }
        cancelled = true
        lock.unlock()
        shutdown(fd, SHUT_RDWR)
        // relay 结束时调用：只关这一端，fd 的所有权在桥里。
        if ownsFD { Darwin.close(fd) }
    }
}
