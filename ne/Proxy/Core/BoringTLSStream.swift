// 未启用 BoringTLS 的构建（大多数按最小源清单编译的自检脚本）里这个文件
// 是空的：它们会把 ne/Proxy 下所有 .swift 都编进去，如果这里仍有代码，
// 链接阶段会因为缺 BoringTLS.mm 的符号而失败。生产 target（SDPNE）在
// project.yml 里定义 BORING_TLS 并编入 BoringTLS.mm，才会编译下面的实现。
#if BORING_TLS
import Foundation

/// 在一条明文 TCP 流（`NWConnectionStream`）之上跑 BoringSSL TLS。
///
/// 为什么不是 `TLSOverStream`（系统 TLS 套回环监听）：那条路只能选
/// sni/alpn/skip-verify，做不了 mTLS / ECH / pinning。这里把 TLS 记录层放
/// 在内存 BIO 上，字节由底层 `ProxyStream` 搬运。
///
/// 线程模型：
///   - 所有 SSL 状态机调用都在内部串行 `work` 队列上，SSL 对象不会并发访问；
///   - 用户回调（send/receive/finishSend/start）投递到拨号器传入的 `queue`，
///     与 `NWConnection` 时代的回调队列一致；
///   - 底层一次只挂一个 receive / 一个 send，避免乱序。
final class BoringTLSStream: ProxyStream, @unchecked Sendable {
    private static let handshakeTimeout: TimeInterval = 12
    /// 密文发送缓冲上限：超过后暂停消费 writeQueue，把底层 TCP 背压真实传导给上层
    /// （避免发送回调提前完成导致 outbox 无限膨胀、触发内存拷贝退化或 NE 内存超限）。
    private static let maxOutboxBytes = 512 * 1024
    /// 写队列待发送明文总字节上限：防止上层持续 send 不等待回调导致内存无界堆积。
    private static let maxWriteQueueBytes = 4 * 1024 * 1024
    private static let readChunkSize = 262_144

    private struct PendingWrite {
        let data: Data
        var offset: Int = 0
        let completion: (Error?) -> Void
    }

    private let base: ProxyStream
    private let client: BoringTLSClient
    private let queue: DispatchQueue
    private let work: DispatchQueue

    var onFailure: ((Error) -> Void)?

    // 以下状态只在 work 队列上读写。
    private var handshakeDone = false
    private var finished = false
    private var failure: Error?
    private var baseEOF = false
    private var readingBase = false
    private var sendingBase = false
    private var outbox = Data()
    private var pendingRead: ((Data?, Bool, Error?) -> Void)?
    private var pendingReadMax = 0
    private var writeQueue: [PendingWrite] = []
    private var writeQueueHead = 0
    private var queuedWriteBytes = 0
    private var writing = false
    private var closeNotifyRequested = false
    private var closeNotifySent = false
    private var baseHalfClosed = false
    private var handshakeCompletion: ((Error?) -> Void)?

    // 握手完成时快照的协商信息，供自检输出（数据面不读）。
    private var snapshotECH = false
    private var snapshotVersion: String?
    private var snapshotCipher: String?
    private var snapshotALPN: String?
    private var snapshotSubject: String?

    init(base: ProxyStream, client: BoringTLSClient, queue: DispatchQueue) {
        self.base = base
        self.client = client
        self.queue = queue
        self.work = DispatchQueue(label: "com.alick.flame.boringtls", qos: .userInitiated)
    }

    /// 建流并完成握手。失败时底层流会被取消。
    static func connect(base: ProxyStream,
                        options: BoringTLSOptions,
                        queue: DispatchQueue,
                        completion: @escaping @Sendable (Result<BoringTLSStream, Error>) -> Void) {
        let client: BoringTLSClient
        do {
            client = try BoringTLSClient(options: options)
        } catch {
            base.cancel()
            let ns = error as NSError
            let message = "TLS 配置无效：\(ns.localizedDescription)"
            if BoringTLSIsConfigurationError(ns) {
                completion(.failure(DialerError.badConfig(message)))
            } else {
                completion(.failure(DialerError.transport(message)))
            }
            return
        }
        let stream = BoringTLSStream(base: base, client: client, queue: queue)
        stream.start { error in
            if let error {
                completion(.failure(error))
            } else {
                completion(.success(stream))
            }
        }
    }

    // MARK: - 协商信息（握手结束后有效）

    var echAccepted: Bool { snapshotECH }
    var negotiatedVersion: String? { snapshotVersion }
    var negotiatedCipher: String? { snapshotCipher }
    var negotiatedALPN: String? { snapshotALPN }
    var peerSubject: String? { snapshotSubject }

    // MARK: - 生命周期

    private func start(_ completion: @escaping (Error?) -> Void) {
        work.async {
            self.handshakeCompletion = completion
            self.base.onFailure = { [weak self] error in
                guard let self else { return }
                self.work.async { self.fail(error) }
            }
            self.work.asyncAfter(deadline: .now() + Self.handshakeTimeout) { [weak self] in
                guard let self, !self.handshakeDone, !self.finished else { return }
                self.fail(DialerError.transport("TLS 握手超时（\(Int(Self.handshakeTimeout))s）"))
            }
            self.pump()
        }
    }

    /// 状态机的唯一入口：推进握手 → 处理写队列 → 处理读 → 半关闭。
    private func pump() {
        guard !finished, failure == nil else { return }
        if !handshakeDone {
            runHandshake()
        }
        if handshakeDone {
            processWrites()
            processRead()
        }
        // 握手阶段也要把 ClientHello 发出去（wantRead 时还没有任何读回调）。
        flushOutbox()
    }

    // MARK: - 握手

    private func runHandshake() {
        var error: NSError?
        let status = client.handshake(&error)
        drainOutput()
        switch status {
        case .OK:
            handshakeDone = true
            snapshotECH = client.echAccepted
            snapshotVersion = client.negotiatedVersion
            snapshotCipher = client.negotiatedCipher
            snapshotALPN = client.negotiatedALPN
            snapshotSubject = client.peerSubject
            let completion = handshakeCompletion
            handshakeCompletion = nil
            if let completion {
                queue.async { completion(nil) }
            }
        case .wantRead:
            requestInput()
        case .wantWrite:
            // 握手输出已经 drain 到 outbox；flushOutbox 的发完回调会重新 pump。
            flushOutbox()
        case .closed:
            fail(DialerError.transport("TLS 握手时对端关闭连接"))
        case .error:
            fail(Self.tlsError(error, phase: "TLS 握手"))
        @unknown default:
            fail(DialerError.transport("TLS 握手状态未知"))
        }
    }

    // MARK: - 底层字节搬运

    /// 把 BoringSSL 产生的记录收进 outbox 并尽快发出去。
    private func drainOutput() {
        while let out = client.takeOutput() {
            if out.isEmpty { break }
            if outbox.isEmpty {
                outbox = out
            } else {
                outbox.append(out)
            }
        }
    }

    private func flushOutbox() {
        guard !finished, failure == nil else { return }
        if !sendingBase, !outbox.isEmpty {
            // 直接移交 outbox 所有权，避免 removeAll(keepingCapacity: true) 触发 Data CoW 拷贝。
            let chunk = outbox
            outbox = Data()
            sendingBase = true
            base.send(chunk) { [weak self] error in
                guard let self else { return }
                self.work.async {
                    self.sendingBase = false
                    if let error {
                        self.fail(error)
                        return
                    }
                    self.pump()
                }
            }
            return
        }
        if !sendingBase, outbox.isEmpty {
            pumpFinishSend()
        }
    }

    private func requestInput() {
        guard !finished, failure == nil else { return }
        if baseEOF {
            // 底层已经关闭：握手阶段只能失败；数据阶段由 processRead 交 EOF。
            if !handshakeDone {
                fail(DialerError.transport("TLS 握手时对端关闭了连接"))
            }
            return
        }
        guard !readingBase else { return }
        readingBase = true
        // 每次从底层 TCP 最多读 256 KiB，减少队列切换与 BIO_write 频次。
        base.receive(maximumLength: Self.readChunkSize) { [weak self] data, isDone, error in
            guard let self else { return }
            self.work.async {
                self.readingBase = false
                if let error {
                    self.fail(error)
                    return
                }
                if let data, !data.isEmpty {
                    self.client.feedInput(data)
                }
                if isDone {
                    self.baseEOF = true
                }
                self.pump()
            }
        }
    }

    // MARK: - 明文读

    private func processRead() {
        guard handshakeDone, let completion = pendingRead else { return }
        var data: NSData?
        var error: NSError?
        let status = client.readMax(UInt(pendingReadMax), data: &data, error: &error)
        drainOutput()
        switch status {
        case .OK:
            pendingRead = nil
            let plain = (data as Data?) ?? Data()
            queue.async { completion(plain, false, nil) }
        case .wantRead:
            if baseEOF {
                pendingRead = nil
                queue.async { completion(nil, true, nil) }
            } else {
                requestInput()
            }
        case .wantWrite:
            flushOutbox()
        case .closed:
            pendingRead = nil
            queue.async { completion(nil, true, nil) }
        case .error:
            fail(Self.tlsError(error, phase: "TLS 读取"))
        @unknown default:
            fail(DialerError.transport("TLS 读取状态未知"))
        }
    }

    // MARK: - 明文写

    private var hasPendingWrites: Bool { writeQueueHead < writeQueue.count }

    private func popWriteHead() {
        writeQueueHead += 1
        if writeQueueHead >= writeQueue.count {
            writeQueue.removeAll(keepingCapacity: true)
            writeQueueHead = 0
        } else if writeQueueHead >= 64 && writeQueueHead * 2 >= writeQueue.count {
            writeQueue.removeFirst(writeQueueHead)
            writeQueueHead = 0
        }
    }

    private func drainPendingWrites() -> [PendingWrite] {
        queuedWriteBytes = 0
        guard writeQueueHead < writeQueue.count else {
            writeQueue.removeAll()
            writeQueueHead = 0
            return []
        }
        let remaining = Array(writeQueue[writeQueueHead...])
        writeQueue.removeAll()
        writeQueueHead = 0
        return remaining
    }

    private func processWrites() {
        guard handshakeDone, !writing else { return }
        writing = true
        defer { writing = false }
        while writeQueueHead < writeQueue.count && outbox.count < Self.maxOutboxBytes {
            let item = writeQueue[writeQueueHead]
            let remaining = item.data.count - item.offset
            if remaining <= 0 {
                popWriteHead()
                let completion = item.completion
                queue.async { completion(nil) }
                continue
            }
            let budget = Self.maxOutboxBytes - outbox.count
            let chunkLen = min(remaining, budget)
            let start = item.data.startIndex + item.offset
            let slice: Data = (item.offset == 0 && chunkLen == item.data.count)
                ? item.data
                : item.data[start..<(start + chunkLen)]
            var consumed: UInt = 0
            var error: NSError?
            let status = client.write(slice, consumed: &consumed, error: &error)
            drainOutput()
            let advance = min(Int(consumed), remaining)
            switch status {
            case .OK:
                if advance > 0 {
                    queuedWriteBytes = max(0, queuedWriteBytes - advance)
                }
                if advance >= remaining {
                    popWriteHead()
                    let completion = item.completion
                    queue.async { completion(nil) }
                } else if advance > 0 {
                    writeQueue[writeQueueHead].offset += advance
                } else {
                    flushOutbox()
                    return
                }
            case .wantRead:
                if advance > 0 {
                    queuedWriteBytes = max(0, queuedWriteBytes - advance)
                    if advance >= remaining {
                        popWriteHead()
                        let completion = item.completion
                        queue.async { completion(nil) }
                    } else {
                        writeQueue[writeQueueHead].offset += advance
                    }
                }
                requestInput()
                pumpFinishSend()
                return
            case .wantWrite:
                if advance > 0 {
                    queuedWriteBytes = max(0, queuedWriteBytes - advance)
                    if advance >= remaining {
                        popWriteHead()
                        let completion = item.completion
                        queue.async { completion(nil) }
                    } else {
                        writeQueue[writeQueueHead].offset += advance
                    }
                }
                flushOutbox()
                pumpFinishSend()
                return
            case .closed:
                fail(DialerError.transport("TLS 写入时对端关闭了连接"))
                return
            case .error:
                fail(Self.tlsError(error, phase: "TLS 写入"))
                return
            @unknown default:
                fail(DialerError.transport("TLS 写入状态未知"))
                return
            }
        }
    }

    // MARK: - 半关闭

    private func pumpFinishSend() {
        guard handshakeDone, !finished else { return }
        if closeNotifyRequested, !closeNotifySent, outbox.isEmpty,
           !sendingBase, !writing, !hasPendingWrites {
            _ = client.sendCloseNotify(nil)
            closeNotifySent = true
            drainOutput()
            flushOutbox()
            return
        }
        if closeNotifySent, outbox.isEmpty, !sendingBase, !baseHalfClosed {
            baseHalfClosed = true
            base.finishSend()
        }
    }

    // MARK: - ProxyStream

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        work.async {
            guard !self.finished, self.failure == nil else {
                let error = self.failure ?? DialerError.transport("流已关闭")
                self.queue.async { completion(error) }
                return
            }
            guard self.handshakeDone else {
                self.queue.async { completion(DialerError.transport("TLS 尚未完成握手")) }
                return
            }
            if self.queuedWriteBytes + data.count > Self.maxWriteQueueBytes {
                let err = DialerError.transport("TLS 发送队列超过上限（\(Self.maxWriteQueueBytes) 字节）")
                self.queue.async { completion(err) }
                return
            }
            self.queuedWriteBytes += data.count
            self.writeQueue.append(PendingWrite(data: data, completion: completion))
            self.pump()
        }
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        work.async {
            guard !self.finished, self.failure == nil else {
                let error = self.failure ?? DialerError.transport("流已关闭")
                self.queue.async { completion(nil, false, error) }
                return
            }
            self.pendingRead = completion
            self.pendingReadMax = max(1, maximumLength)
            self.pump()
        }
    }

    func finishSend() {
        work.async {
            guard !self.finished else { return }
            self.closeNotifyRequested = true
            self.pump()
        }
    }

    func cancel() {
        work.async {
            guard !self.finished else { return }
            self.finished = true
            let error = DialerError.transport("连接已取消")
            let pending = self.pendingRead
            self.pendingRead = nil
            let handshake = self.handshakeCompletion
            self.handshakeCompletion = nil
            let writes = self.drainPendingWrites()
            self.base.cancel()
            self.queue.async {
                if let handshake {
                    handshake(error)
                } else {
                    pending?(nil, false, error)
                    self.onFailure?(error)
                }
                for item in writes {
                    item.completion(error)
                }
            }
        }
    }

    // MARK: - 错误

    private func fail(_ error: Error) {
        guard !finished else { return }
        finished = true
        failure = error
        let handshake = handshakeCompletion
        handshakeCompletion = nil
        let pending = pendingRead
        pendingRead = nil
        let writes = drainPendingWrites()
        base.cancel()
        queue.async {
            if let handshake {
                handshake(error)
                return
            }
            for write in writes { write.completion(error) }
            pending?(nil, false, error)
            self.onFailure?(error)
        }
    }

    private static func tlsError(_ error: NSError?, phase: String) -> Error {
        let message = error?.localizedDescription ?? "未知错误"
        if BoringTLSIsConfigurationError(error) {
            return DialerError.badConfig("\(phase)：\(message)")
        }
        return DialerError.transport("\(phase)：\(message)")
    }
}

#endif
