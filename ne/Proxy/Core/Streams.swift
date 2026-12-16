import Foundation
import FlameShared
import Network

protocol ByteStream: AnyObject {
    func send(_ data: Data) async throws
    func receive(max: Int) async throws -> Data?
    func cancel()
}

extension ByteStream {
    func closeWrite() async {}
    func receive() async throws -> Data? { try await receive(max: 65536) }
}

/// 直连 TCP 流
final class SocketStream: ByteStream {
    let conn: ManagedNWConnection
    init(conn: ManagedNWConnection) { self.conn = conn }
    /// 本地代理监听器交出的连接由系统创建，这里统一交给生命周期封装持有。
    convenience init(conn: NWConnection) { self.init(conn: ManagedNWConnection(conn)) }

    func send(_ data: Data) async throws {
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
            conn.send(content: data, completion: .contentProcessed { err in
                if let err = err { cont.resume(throwing: err) } else { cont.resume() }
            })
        }
    }

    func closeWrite() async {
        await withCheckedContinuation { (cont: CheckedContinuation<Void, Never>) in
            conn.send(content: nil, contentContext: .finalMessage, isComplete: true,
                      completion: .contentProcessed { _ in cont.resume() })
        }
    }

    func receive(max: Int = 65536) async throws -> Data? {
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Data?, Error>) in
            conn.receive(minimumIncompleteLength: 1, maximumLength: max) { data, _, isComplete, err in
                if let err = err {
                    // ENOMSG(96)：对端写端已关闭，按 EOF 处理
                    if (err as NSError).code == 96 { cont.resume(returning: nil) }
                    else { cont.resume(throwing: err) }
                    return
                }
                if let data = data, !data.isEmpty { cont.resume(returning: data); return }
                cont.resume(returning: nil)
            }
        }
    }

    func cancel() { conn.close() }
}

extension Tunnel: ByteStream {}

/// 建立直连（用公共 DNS 解析，避开 fake-IP）
func dialDirect(host: String, port: UInt16, timeout: TimeInterval = 10) async throws -> ByteStream {
    let ip = PublicDNS.resolveIPv4(host) ?? (PublicDNS.isIPv4(host) ? host : nil)
    guard let target = ip else { throw GatewayError.connect("域名解析失败: \(host)") }
    let conn = ManagedNWConnection(host: NWEndpoint.Host(target),
                                   port: NWEndpoint.Port(rawValue: port)!,
                                   using: .tcp)
    do {
        try await waitForReady(conn, timeout: timeout)
    } catch {
        conn.close()
        throw error
    }
    return SocketStream(conn: conn)
}

func waitForReady(_ conn: ManagedNWConnection, timeout: TimeInterval) async throws {
    try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
        let once = OnceFlag()
        conn.stateUpdateHandler = { [weak conn] state in
            guard let conn else { return }
            switch state {
            case .ready:
                conn.stateUpdateHandler = nil
                if once.fire() { cont.resume() }
            case .failed(let e):
                conn.close()
                if once.fire() { cont.resume(throwing: GatewayError.connect(e.localizedDescription)) }
            case .cancelled:
                if once.fire() { cont.resume(throwing: GatewayError.connect("已取消")) }
            default: break
            }
        }
        conn.start(queue: .global())
        DispatchQueue.global().asyncAfter(deadline: .now() + timeout) {
            if once.fire() {
                conn.close()
                cont.resume(throwing: GatewayError.connect("超时"))
            }
        }
    }
}

/// 双向转发
func relay(_ a: ByteStream, _ b: ByteStream) async {
    // ByteStream 是未标 Sendable 的引用类型（NWConnection 封装）。两个方向各持一端、
    // 互不共享可变状态，故显式标注 unsafe 允许跨 Task 传递（行为不变）。
    nonisolated(unsafe) let sa = a
    nonisolated(unsafe) let sb = b
    await withTaskGroup(of: Void.self) { group in
        group.addTask { await pipe(sa, sb) }
        group.addTask { await pipe(sb, sa) }
        await group.waitForAll()
    }
    // 给最后一个 FIN 短暂排空窗口，避免 cancel 过早发 RST 截断尾部数据
    try? await Task.sleep(nanoseconds: 50_000_000)
    a.cancel(); b.cancel()
}

/// 无丢弃有界背压队列：用于 `pipe` 的读写流水线。
/// 不能用 `AsyncStream(.bufferingNewest)`——后者满队时会静默丢弃 TCP 字节导致数据损坏和下载卡死。
private final class BoundedDataChannel: @unchecked Sendable {
    private let lock = NSLock()
    private let capacity: Int
    private var buffer: [Data] = []
    private var head = 0
    private var finished = false
    private var producerWaiter: CheckedContinuation<Void, Never>?
    private var consumerWaiter: CheckedContinuation<Data?, Never>?

    init(capacity: Int = 16) {
        self.capacity = capacity
    }

    func send(_ data: Data) async {
        while true {
            var directConsumer: CheckedContinuation<Data?, Never>?
            let needWait: Bool = lock.withLock {
                if finished { return false }
                if let consumer = consumerWaiter {
                    consumerWaiter = nil
                    directConsumer = consumer
                    return false
                }
                if buffer.count - head < capacity {
                    buffer.append(data)
                    return false
                }
                return true
            }
            if let directConsumer {
                directConsumer.resume(returning: data)
                return
            }
            if !needWait { return }
            await withCheckedContinuation { (cont: CheckedContinuation<Void, Never>) in
                lock.lock()
                if finished || consumerWaiter != nil || buffer.count - head < capacity {
                    lock.unlock()
                    cont.resume()
                } else {
                    producerWaiter = cont
                    lock.unlock()
                }
            }
        }
    }

    func next() async -> Data? {
        var wakeProducer: CheckedContinuation<Void, Never>?
        let immediate: (Bool, Data?) = lock.withLock {
            if head < buffer.count {
                let item = buffer[head]
                head += 1
                if head >= 32 && head * 2 >= buffer.count {
                    buffer.removeFirst(head)
                    head = 0
                }
                if let p = producerWaiter, buffer.count - head < capacity {
                    producerWaiter = nil
                    wakeProducer = p
                }
                return (true, item)
            }
            if finished { return (true, nil) }
            return (false, nil)
        }
        wakeProducer?.resume()
        if immediate.0 { return immediate.1 }
        return await withCheckedContinuation { (cont: CheckedContinuation<Data?, Never>) in
            var wake: CheckedContinuation<Void, Never>?
            lock.lock()
            if head < buffer.count {
                let item = buffer[head]
                head += 1
                if head >= 32 && head * 2 >= buffer.count {
                    buffer.removeFirst(head)
                    head = 0
                }
                if let p = producerWaiter, buffer.count - head < capacity {
                    producerWaiter = nil
                    wake = p
                }
                lock.unlock()
                wake?.resume()
                cont.resume(returning: item)
            } else if finished {
                lock.unlock()
                cont.resume(returning: nil)
            } else {
                consumerWaiter = cont
                lock.unlock()
            }
        }
    }

    func finish() {
        var c: CheckedContinuation<Data?, Never>?
        var p: CheckedContinuation<Void, Never>?
        lock.lock()
        finished = true
        c = consumerWaiter; consumerWaiter = nil
        p = producerWaiter; producerWaiter = nil
        lock.unlock()
        c?.resume(returning: nil)
        p?.resume()
    }
}

private func pipe(_ from: ByteStream, _ to: ByteStream) async {
    // 接收和发送分开：接收循环在有界缓冲内不等待上一次 send 完成，允许在途多个
    // chunk（避免高 RTT 链路吞吐退化成 chunk/RTT），满队时施加背压绝不丢字节。
    let channel = BoundedDataChannel(capacity: 16)
    nonisolated(unsafe) let source = from
    nonisolated(unsafe) let target = to
    let writer = Task { @Sendable in
        do {
            while let chunk = await channel.next() {
                try await target.send(chunk)
            }
        } catch {
            channel.finish()
            source.cancel()
        }
    }
    do {
        while let chunk = try await from.receive() {
            await channel.send(chunk)
        }
    } catch {}
    channel.finish()
    await writer.value
    await target.closeWrite()
}

/// 从字节流读取恰好 n 字节
func readExactly(_ s: ByteStream, _ n: Int) async throws -> Data {
    var out = Data()
    while out.count < n {
        guard let chunk = try await s.receive(max: n - out.count) else { throw GatewayError.closed }
        out.append(chunk)
    }
    return out
}

/// 读到 CRLFCRLF（HTTP 头）
func readHTTPHeaders(_ s: ByteStream, limit: Int = 65536,
                     timeout: TimeInterval = 10) async throws -> Data {
    nonisolated(unsafe) let stream = s
    let watchdog: Task<Void, Never>? = timeout > 0 ? Task {
        do {
            try await Task.sleep(nanoseconds: UInt64(timeout * 1_000_000_000))
        } catch {
            return // 正常读完被 cancel，不能再取消客户端
        }
        stream.cancel()
    } : nil
    defer { watchdog?.cancel() }

    var buf = Data()
    let sep = Data([0x0D, 0x0A, 0x0D, 0x0A])
    while buf.count < limit {
        guard let chunk = try await s.receive(max: 4096) else { break }
        buf.append(chunk)
        if buf.range(of: sep) != nil { return buf }
    }
    if !buf.isEmpty && buf.range(of: sep) == nil {
        throw GatewayError.connect("HTTP 请求头不完整或超过上限(\(limit)B)")
    }
    return buf
}
