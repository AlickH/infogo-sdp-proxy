import Foundation
import Darwin

/// MITM 的 TLS 连接：非阻塞 SSL + poll，供 `HTTP1Engine` 的 Stream 闭包适配。
///
/// ## 为什么用「非阻塞 + poll + 互斥」而不是直接阻塞
///
/// `HTTP1Engine` 会同时跑两个方向（客户端→上游、上游→客户端）。TLS 会话
/// 不允许并发调用 `SSL_read` / `SSL_write`，所以每次 SSL 调用都要过锁；
/// 但**等待**必须在锁外做——否则读等待会把写方向饿死，直接死锁。
///
/// 因此这里的形式是：
///
/// ```text
/// lock; SSL_read 一次; unlock
///   └─ WantRead → poll(fd, POLLIN)  ← 锁外等
/// ```
///
/// `poll` 跑在 Swift 的协作线程池之外（`queue.async`），不会占住 actor。
final class MITMTLSStream: @unchecked Sendable {
    private let connection: UnsafeMutableRawPointer
    /// 强引用 MITMServer 的宿主（MITMRuntime），保证在途 TLS 连接关闭前不会调用 MITMTLSFreeServer。
    private let serverOwner: AnyObject?
    /// 共享并发 I/O 队列：避免每条 MITM 连接新建独立 DispatchQueue。
    private static let sharedQueue = DispatchQueue(label: "mitm.tls.stream.shared",
                                                   qos: .userInitiated,
                                                   attributes: .concurrent)
    private let fd: Int32
    private let lock = NSLock()
    private let timeout: TimeInterval
    private let cancelled = MITMOnceFlag()
    private let closedWrite = MITMOnceFlag()

    init(connection: UnsafeMutableRawPointer, fd: Int32, timeout: TimeInterval = 30,
         serverOwner: AnyObject? = nil) {
        self.connection = connection
        self.serverOwner = serverOwner
        self.fd = fd
        self.timeout = timeout
    }

    deinit {
        MITMTLSCloseConnection(connection)
    }

    // MARK: - 收发

    func send(_ data: Data) async throws {
        guard !cancelled.fired else { throw MITMStreamError.cancelled }
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
            Self.sharedQueue.async { [weak self] in
                guard let self else { cont.resume(throwing: MITMStreamError.cancelled); return }
                do {
                    try self.writeAll(data)
                    cont.resume()
                } catch {
                    cont.resume(throwing: error)
                }
            }
        }
    }

    func receive(max: Int) async throws -> Data? {
        guard !cancelled.fired else { return nil }
        return try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Data?, Error>) in
            Self.sharedQueue.async { [weak self] in
                guard let self else { cont.resume(returning: nil); return }
                do {
                    cont.resume(returning: try self.readOnce(max: max))
                } catch {
                    cont.resume(throwing: error)
                }
            }
        }
    }

    func closeWrite() async {
        guard closedWrite.fire() else { return }
        // 异步上下文里不能用 NSLock.lock()（Swift 6 直接编译失败），
        // 用 sync 把「加锁 + shutdown」挪回同步域。
        sync { MITMTLSShutdownWrite(connection) }
    }

    private func sync<T>(_ body: () -> T) -> T {
        lock.lock(); defer { lock.unlock() }
        return body()
    }

    func cancel() {
        guard cancelled.fire() else { return }
        // SSL_shutdown 之后关闭 fd 会由上层负责；这里只标记，让阻塞中的
        // poll 尽快返回（shutdown 会让 poll 立刻可读）。
        shutdown(fd, SHUT_RDWR)
    }

    /// 适配成 HTTP1Engine 需要的闭包流。生产里也走这个入口，避免为了自检
    /// 再造一套流类型。
    func asEngineStream() -> HTTP1Engine.Stream {
        HTTP1Engine.Stream(
            receive: { [weak self] max in
                guard let self else { return nil }
                return try await self.receive(max: max)
            },
            send: { [weak self] data in
                guard let self else { throw MITMStreamError.cancelled }
                try await self.send(data)
            },
            closeWrite: { [weak self] in await self?.closeWrite() },
            cancel: { [weak self] in self?.cancel() })
    }

    // MARK: - 内部

    private func writeAll(_ data: Data) throws {
        guard !data.isEmpty else { return }
        let deadline = Date().addingTimeInterval(timeout)
        try data.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return }
            let total = raw.count
            var offset = 0
            while offset < total {
                // 单次写入上限 64 KiB，兼顾吞吐与读方向锁公平性。
                let chunkLen = min(total - offset, 64 * 1024)
                lock.lock()
                var written: UInt = 0
                var error: NSError?
                let status = MITMTLSWriteBytesTry(
                    connection, base.advanced(by: offset), UInt(chunkLen), &written, &error)
                lock.unlock()
                switch status {
                case .OK:
                    guard written > 0 else {
                        throw MITMStreamError.tls("TLS 写返回 0 字节")
                    }
                    offset += Int(written)
                case .wantRead:
                    try waitFD(wantWrite: false, deadline: deadline)
                case .wantWrite:
                    try waitFD(wantWrite: true, deadline: deadline)
                case .closed:
                    throw MITMStreamError.closed
                case .error:
                    if cancelled.fired { throw MITMStreamError.cancelled }
                    throw MITMStreamError.tls(error?.localizedDescription ?? "写失败")
                }
            }
        }
    }

    /// 读一次。返回 nil 表示对端关闭（由上层当 EOF）。
    private func readOnce(max: Int) throws -> Data? {
        let deadline = Date().addingTimeInterval(timeout)
        while true {
            lock.lock()
            var data: NSData?
            var error: NSError?
            let maxOnly = UInt(min(max, 64 * 1024))
            let status = MITMTLSReadTry(connection, maxOnly, &data, &error)
            lock.unlock()
            switch status {
            case .OK:
                guard let data, data.length > 0 else {
                    throw MITMStreamError.tls("TLS 读返回空数据（异常截断）")
                }
                return data as Data
            case .wantRead:
                try waitFD(wantWrite: false, deadline: deadline)
            case .wantWrite:
                try waitFD(wantWrite: true, deadline: deadline)
            case .closed:
                // 仅在底层已确认收到 TLS close_notify 时返回 nil（正常 EOF）；
                // 未收到 close_notify 的 TCP 异常 EOF 已由 MITMTLSReadTry 映射为 .error。
                return nil
            case .error:
                if cancelled.fired { return nil }
                throw MITMStreamError.tls(error?.localizedDescription ?? "读失败")
            }
        }
    }

    private func waitFD(wantWrite: Bool, deadline: Date) throws {
        while true {
            if cancelled.fired { throw MITMStreamError.cancelled }
            let remaining = Int32(max(0, deadline.timeIntervalSinceNow) * 1000)
            if remaining <= 0 { throw MITMStreamError.timeout }
            var descriptor = pollfd(fd: fd,
                                    events: Int16(wantWrite ? POLLOUT : POLLIN),
                                    revents: 0)
            let rc = poll(&descriptor, 1, min(remaining, 200))
            if rc > 0 {
                if (descriptor.revents & Int16(POLLNVAL)) != 0 {
                    throw MITMStreamError.closed
                }
                if (descriptor.revents & Int16(POLLERR)) != 0 {
                    var soError: Int32 = 0
                    var len = socklen_t(MemoryLayout<Int32>.size)
                    _ = getsockopt(fd, SOL_SOCKET, SO_ERROR, &soError, &len)
                    if soError != 0 {
                        throw MITMStreamError.tls("底层连接错误：\(String(cString: strerror(soError)))")
                    }
                    throw MITMStreamError.tls("底层连接错误（POLLERR）")
                }
                if wantWrite && (descriptor.revents & Int16(POLLHUP)) != 0 {
                    throw MITMStreamError.closed
                }
                return
            }
            if rc < 0 && errno != EINTR {
                throw MITMStreamError.tls("poll 失败：\(String(cString: strerror(errno)))")
            }
            // 超时也继续循环，直到 deadline；这样取消标记能在 200ms 内生效。
        }
    }
}

enum MITMStreamError: LocalizedError {
    case cancelled
    case closed
    case timeout
    case tls(String)

    var errorDescription: String? {
        switch self {
        case .cancelled: return "连接已取消"
        case .closed: return "连接已关闭"
        case .timeout: return "等待超时"
        case .tls(let message): return message
        }
    }
}

/// 只让第一次调用生效（跨线程）。与 `ne/Proxy/Core/ProxyStream.swift` 里的
/// `MITMOnceFlag` 同名但不同模块——那个文件不在本自检的编译单元里。
final class MITMOnceFlag: @unchecked Sendable {
    private let lock = NSLock()
    private var done = false

    var fired: Bool {
        lock.lock(); defer { lock.unlock() }
        return done
    }

    func fire() -> Bool {
        lock.lock(); defer { lock.unlock() }
        if done { return false }
        done = true
        return true
    }
}
