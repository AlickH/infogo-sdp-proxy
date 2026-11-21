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

    init?(_ conn: NWConnection) {
        var fds: [Int32] = [-1, -1]
        guard socketpair(AF_UNIX, SOCK_STREAM, 0, &fds) == 0 else {
            NSLog("MITM: socketpair 创建失败：%@", String(cString: strerror(errno)))
            return nil
        }
        self.fd = fds[0]
        self.peerFD = fds[1]
        self.conn = conn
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
                sendToConn(Data(buffer[0..<count]))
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

    /// 同步等待 `NWConnection.send` 完成，形成背压。
    private func sendToConn(_ data: Data) {
        let semaphore = DispatchSemaphore(value: 0)
        conn.send(content: data, completion: .contentProcessed { _ in semaphore.signal() })
        semaphore.wait()
    }
}

/// fd 上的 `ByteStream`，给现有 `relay(_:_:)` 用。
///
/// 只服务于「裁决为透传」那条路径：接管时 fd 交给 TLS 层，不经过这里。
final class FDByteStream: ByteStream, @unchecked Sendable {
    private let fd: Int32
    private let queue = DispatchQueue(label: "mitm.fd.stream", qos: .userInitiated)
    private let ownsFD: Bool

    init(fd: Int32, ownsFD: Bool = false) {
        self.fd = fd
        self.ownsFD = ownsFD
    }

    func send(_ data: Data) async throws {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            queue.async { [fd] in
                data.withUnsafeBytes { raw in
                    guard var pointer = raw.baseAddress else {
                        continuation.resume(); return
                    }
                    var remaining = raw.count
                    while remaining > 0 {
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
                            _ = poll(&descriptor, 1, 200)
                            continue
                        }
                        continuation.resume(throwing: DialerError.transport(
                            "fd 写入失败：\(String(cString: strerror(errno)))"))
                        return
                    }
                }
                continuation.resume()
            }
        }
    }

    func receive(max: Int = 65536) async throws -> Data? {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Data?, Error>) in
            queue.async { [fd] in
                var buffer = [UInt8](repeating: 0, count: max)
                while true {
                    let count = recv(fd, &buffer, buffer.count, 0)
                    if count > 0 {
                        continuation.resume(returning: Data(buffer[0..<count]))
                        return
                    }
                    if count == 0 {
                        continuation.resume(returning: nil)
                        return
                    }
                    if errno == EINTR { continue }
                    if errno == EAGAIN || errno == EWOULDBLOCK {
                        var descriptor = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
                        _ = poll(&descriptor, 1, 200)
                        continue
                    }
                    continuation.resume(throwing: DialerError.transport(
                        "fd 读取失败：\(String(cString: strerror(errno)))"))
                    return
                }
            }
        }
    }

    func closeWrite() async {
        shutdown(fd, SHUT_WR)
    }

    func cancel() {
        // relay 结束时调用：只关这一端，fd 的所有权在桥里。
        if ownsFD { Darwin.close(fd) }
    }
}

/// 回调式 `ProxyStream` ← async `ByteStream` 的适配。
///
/// MITM 的上游 TLS（`BoringTLSStream`）只接受 `ProxyStream`，而系统代理入口的
/// `openUpstream` 返回 `ByteStream`。串行队列保证 `send` 按调用顺序落到传输层。
final class ByteStreamProxyStream: ProxyStream, @unchecked Sendable {
    /// `ByteStream` 本身没有标 Sendable；这里用盒子显式承诺并发安全，
    /// 适配层的串行队列保证同一时刻只有一个收发在途。
    private final class StreamBox: @unchecked Sendable {
        let base: ByteStream
        init(_ base: ByteStream) { self.base = base }
    }

    private let box: StreamBox
    private let queue = DispatchQueue(label: "mitm.byte-proxy", qos: .userInitiated)
    var onFailure: ((Error) -> Void)?

    init(_ base: ByteStream) {
        self.box = StreamBox(base)
    }

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        queue.async { [box] in
            let semaphore = DispatchSemaphore(value: 0)
            let failure = MITMBox<Error>()
            Task {
                do { try await box.base.send(data) } catch { failure.value = error }
                semaphore.signal()
            }
            semaphore.wait()
            completion(failure.value)
        }
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        queue.async { [box] in
            let semaphore = DispatchSemaphore(value: 0)
            let data = MITMBox<Data?>()
            let failure = MITMBox<Error>()
            Task {
                do { data.value = try await box.base.receive(max: maximumLength) }
                catch { failure.value = error }
                semaphore.signal()
            }
            semaphore.wait()
            // MITMBox<Data?> 的值是 Data??：外层 nil 表示「没跑完」，内层 nil 才是 EOF。
            let received: Data? = data.value ?? nil
            completion(received, received == nil, failure.value)
        }
    }

    func finishSend() {
        queue.async { [box] in
            Task { await box.base.closeWrite() }
        }
    }

    func cancel() {
        queue.async { [box] in box.base.cancel() }
    }
}

/// 小工具：跨 Task 传值用（Semaphore 已建立 happens-before）。
final class MITMBox<T>: @unchecked Sendable {
    var value: T?
}
