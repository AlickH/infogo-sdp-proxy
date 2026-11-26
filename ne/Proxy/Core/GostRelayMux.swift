import Foundation

/// gost relay 的 smux 客户端会话（xtaci/smux 协议版本 1）。
///
/// 为什么需要它：gost 服务端的 relay handler 本身不认 smux；只有把 listener
/// 换成 mux 变体（`gost -L relay+mtls://...` = TLS + smux、`relay+mtcp://...`
/// = 明文 smux）时，服务端才会先把连接拆成 smux 流，每条流再交给 relay
/// handler。mihomo 的 `transport/gost/relay.go` 用 `mux: true` 表达同一件事
/// （文档注释：「relay+mtls when tls is also true」），协议就是 smux v1
/// （mihomo 用 metacubex/smux，默认 version 1）。
///
/// ── 帧格式（xtaci/smux v1 `frame.go`）────────────────────────────────────
///
///     ver(1) | cmd(1) | length(u16 LE) | streamID(u32 LE) | payload(length 字节)
///
/// cmd：0=SYN（开流）、1=FIN（关流/EOF）、2=PSH（数据）、3=NOP（保活）、
/// 4=UPD（仅 v2 的窗口更新，v1 收到即协议错误）。
/// 客户端会话的 nextStreamID 从 1 开始，OpenStream 先 +2 → 第一条流的 ID 是 3。
///
/// ── 线程模型 ────────────────────────────────────────────────────────────
///
/// 会话状态（流表/连接状态/待写帧）由 `lock` 保护；底层字节流同一时刻只有
/// 一个 receive 在途（256 KiB 批量读循环串行链式）、只有一个 send 在途
/// （写 pump 串行并支持最高 256 KiB 批次合并）。
/// 流对象把「O(1) 游标缓冲 + 一个在途 receive」放在自己的锁里，会话只负责投递。
final class GostRelayMuxSession: @unchecked Sendable {
    /// smux 协议版本。mtls listener 默认 v1，与 mihomo 的 smux 默认版本一致。
    static let version: UInt8 = 1
    static let headerSize = 8
    /// 与服务端默认 `MaxFrameSize`（32768）一致；smux v1 的 length 是 u16。
    static let maxFrameSize = 32768
    /// 服务端 `KeepAliveTimeout` 默认 30s、`KeepAliveInterval` 默认 10s；
    /// 客户端不发保活会让空闲会话被服务端按 30s 超时关掉，所以按 10s 发 NOP。
    static let keepAliveInterval: TimeInterval = 10

    private static let rxReadSize = 262_144
    private static let maxCoalesceWriteBytes = 262_144

    private enum Command: UInt8 {
        case syn = 0
        case fin = 1
        case psh = 2
        case nop = 3
    }

    private let stream: ProxyStream
    private let queue: DispatchQueue
    private let writeQueue: DispatchQueue

    private let lock = NSLock()
    private var streams: [UInt32: GostRelayMuxStream] = [:]
    private var nextStreamID: UInt32 = 1
    private var closed = false
    private var closeError: Error?
    private var pendingWrites: [(Data, ((Error?) -> Void)?)] = []
    private var pendingWriteHead = 0
    private var inFlightCompletions: [(Error?) -> Void] = []
    private var writeInFlight = false
    private var writing = false
    private var keepAlive: DispatchSourceTimer?

    /// 读循环独占缓冲（单在途 receive 链串行访问，无需持锁）。
    private var rxBuffer = Data()
    private var rxOffset = 0

    /// 会话死掉时回调（拨号器据此清掉缓存的会话）。在会话内部队列上调用。
    var onClose: ((Error) -> Void)?

    init(stream: ProxyStream, queue: DispatchQueue) {
        self.stream = stream
        self.queue = queue
        self.writeQueue = DispatchQueue(label: "gost.relay.mux.write")
        stream.onFailure = { [weak self] error in
            self?.close(with: error)
        }
        startKeepAlive()
        readNext()
    }

    deinit {
        keepAlive?.cancel()
        keepAlive = nil
        stream.cancel()
    }

    var isClosed: Bool {
        lock.lock(); defer { lock.unlock() }
        return closed
    }

    var error: Error? {
        lock.lock(); defer { lock.unlock() }
        return closeError
    }

    /// 开一条逻辑流。成功回调在会话传入的 queue 上。
    func openStream(queue: DispatchQueue,
                    ownsSession: Bool = false,
                    completion: @escaping @Sendable (Result<GostRelayMuxStream, Error>) -> Void) {
        let sid: UInt32
        lock.lock()
        if closed {
            let error = closeError ?? DialerError.transport("gost-relay mux 会话已关闭")
            lock.unlock()
            queue.async { completion(.failure(error)) }
            return
        }
        nextStreamID += 2
        sid = nextStreamID
        let muxStream = GostRelayMuxStream(id: sid, session: self, ownsSession: ownsSession)
        streams[sid] = muxStream
        lock.unlock()

        enqueue(Self.frame(.syn, sid: sid, payload: nil)) { [weak self] error in
            if let error {
                self?.removeStream(sid)
                queue.async { completion(.failure(error)) }
            } else {
                queue.async { completion(.success(muxStream)) }
            }
        }
    }

    func close() {
        close(with: DialerError.transport("gost-relay mux 会话已关闭"))
    }

    // MARK: - 写

    func enqueue(_ data: Data, completion: ((Error?) -> Void)? = nil) {
        var failure: Error?
        lock.lock()
        if closed {
            failure = closeError ?? DialerError.transport("gost-relay mux 会话已关闭")
        } else {
            pendingWrites.append((data, completion))
        }
        let start = !writing && pendingWriteHead < pendingWrites.count
        if start { writing = true }
        lock.unlock()
        if let failure {
            completion?(failure)
            return
        }
        if start { pumpWrites() }
    }

    private func pumpWrites() {
        lock.lock()
        if closed || pendingWriteHead >= pendingWrites.count {
            pendingWrites.removeAll(keepingCapacity: true)
            pendingWriteHead = 0
            writing = false
            lock.unlock()
            return
        }
        let (firstData, firstComp) = pendingWrites[pendingWriteHead]
        pendingWriteHead += 1
        inFlightCompletions.removeAll(keepingCapacity: true)
        if let firstComp { inFlightCompletions.append(firstComp) }

        var batch = firstData
        if pendingWriteHead < pendingWrites.count && batch.count < Self.maxCoalesceWriteBytes {
            var total = batch.count
            var endIndex = pendingWriteHead
            while endIndex < pendingWrites.count {
                let nextCount = pendingWrites[endIndex].0.count
                if total + nextCount > Self.maxCoalesceWriteBytes { break }
                total += nextCount
                endIndex += 1
            }
            if endIndex > pendingWriteHead {
                var merged = Data(capacity: total)
                merged.append(batch)
                for i in pendingWriteHead..<endIndex {
                    merged.append(pendingWrites[i].0)
                    if let comp = pendingWrites[i].1 { inFlightCompletions.append(comp) }
                }
                pendingWriteHead = endIndex
                batch = merged
            }
        }
        if pendingWriteHead == pendingWrites.count {
            pendingWrites.removeAll(keepingCapacity: true)
            pendingWriteHead = 0
        } else if pendingWriteHead >= 64 && pendingWriteHead * 2 >= pendingWrites.count {
            pendingWrites.removeFirst(pendingWriteHead)
            pendingWriteHead = 0
        }
        writeInFlight = true
        lock.unlock()

        stream.send(batch) { [weak self] error in
            guard let self else {
                firstComp?(error)
                return
            }
            self.lock.lock()
            guard self.writeInFlight else {
                self.lock.unlock()
                return
            }
            self.writeInFlight = false
            let completions = self.inFlightCompletions
            self.inFlightCompletions.removeAll(keepingCapacity: true)
            let hasMore = !self.closed && self.pendingWriteHead < self.pendingWrites.count
            if !hasMore { self.writing = false }
            self.lock.unlock()
            if let error {
                for comp in completions { comp(error) }
                self.close(with: error)
                return
            }
            for comp in completions { comp(nil) }
            if hasMore {
                self.writeQueue.async { self.pumpWrites() }
            }
        }
    }

    private static func frame(_ command: Command, sid: UInt32, payload: Data?) -> Data {
        let length = payload?.count ?? 0
        var out = Data(count: headerSize + length)
        out.withUnsafeMutableBytes { dstRaw in
            guard let dst = dstRaw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
            dst[0] = version
            dst[1] = command.rawValue
            dst[2] = UInt8(length & 0xff)
            dst[3] = UInt8((length >> 8) & 0xff)
            dst[4] = UInt8(sid & 0xff)
            dst[5] = UInt8((sid >> 8) & 0xff)
            dst[6] = UInt8((sid >> 16) & 0xff)
            dst[7] = UInt8((sid >> 24) & 0xff)
            if let payload, length > 0 {
                payload.withUnsafeBytes { srcRaw in
                    if let src = srcRaw.baseAddress {
                        memcpy(dst + headerSize, src, length)
                    }
                }
            }
        }
        return out
    }

    // MARK: - 读

    private func readNext() {
        if isClosed { return }
        stream.receive(maximumLength: Self.rxReadSize) { [weak self] data, done, error in
            guard let self else { return }
            if self.isClosed { return }
            if let error {
                self.close(with: DialerError.transport(
                    "gost-relay mux 读失败：\(gostRelayErrorText(error))"))
                return
            }
            if let data, !data.isEmpty {
                if self.rxOffset == self.rxBuffer.count {
                    self.rxBuffer = data
                    self.rxOffset = 0
                } else {
                    self.rxBuffer.append(data)
                }
                if !self.drainRXBuffer() { return }
            }
            if done {
                if self.rxBuffer.count > self.rxOffset {
                    self.close(with: DialerError.transport("gost-relay mux 载荷被截断"))
                } else {
                    self.close(with: DialerError.transport("gost-relay mux 会话被对端关闭"))
                }
                return
            }
            self.readNext()
        }
    }

    private func drainRXBuffer() -> Bool {
        while true {
            let available = rxBuffer.count - rxOffset
            guard available >= Self.headerSize else { break }
            let base = rxBuffer.startIndex + rxOffset
            let ver = rxBuffer[base]
            guard ver == Self.version else {
                close(with: DialerError.transport(
                    "gost-relay mux 版本不一致：服务端发 0x\(String(format: "%02x", ver))，"
                    + "客户端是 v\(Self.version)（gost mtls 默认 smux v1；mtcp 默认 v2，"
                    + "服务端需配 mux.version=1）"))
                return false
            }
            let cmdByte = rxBuffer[base + 1]
            let command = Command(rawValue: cmdByte)
            let length = Int(rxBuffer[base + 2]) | (Int(rxBuffer[base + 3]) << 8)
            let sid = UInt32(rxBuffer[base + 4])
                | (UInt32(rxBuffer[base + 5]) << 8)
                | (UInt32(rxBuffer[base + 6]) << 16)
                | (UInt32(rxBuffer[base + 7]) << 24)

            switch command {
            case .nop:
                guard length == 0 else {
                    close(with: DialerError.transport("gost-relay mux NOP 帧带载荷"))
                    return false
                }
                rxOffset += Self.headerSize
            case .syn:
                close(with: DialerError.transport("gost-relay mux 服务端发起了流（本实现只做客户端开流）"))
                return false
            case .fin:
                guard length == 0 else {
                    close(with: DialerError.transport("gost-relay mux FIN 帧带载荷"))
                    return false
                }
                rxOffset += Self.headerSize
                lock.lock()
                let target = streams[sid]
                lock.unlock()
                target?.remoteFIN()
            case .psh:
                if length == 0 {
                    rxOffset += Self.headerSize
                    continue
                }
                guard available >= Self.headerSize + length else {
                    compactRXBufferIfNeeded()
                    return true
                }
                let pStart = base + Self.headerSize
                let payload = Data(rxBuffer[pStart..<(pStart + length)])
                rxOffset += Self.headerSize + length
                lock.lock()
                let target = streams[sid]
                lock.unlock()
                target?.append(payload)
            case nil:
                close(with: DialerError.transport(
                    "gost-relay mux 未知命令 0x\(String(format: "%02x", cmdByte))"))
                return false
            }
        }
        compactRXBufferIfNeeded()
        return true
    }

    private func compactRXBufferIfNeeded() {
        if rxOffset == rxBuffer.count {
            rxBuffer = Data()
            rxOffset = 0
        } else if rxOffset >= 65_536 && rxOffset * 2 >= rxBuffer.count {
            rxBuffer.removeFirst(rxOffset)
            rxOffset = 0
        }
    }

    func removeStream(_ sid: UInt32) {
        lock.lock()
        streams.removeValue(forKey: sid)
        lock.unlock()
    }

    // MARK: - 保活

    private func startKeepAlive() {
        let timer = DispatchSource.makeTimerSource(queue: writeQueue)
        timer.schedule(deadline: .now() + Self.keepAliveInterval,
                       repeating: Self.keepAliveInterval)
        timer.setEventHandler { [weak self] in
            guard let self, !self.isClosed else { return }
            self.enqueue(Self.frame(.nop, sid: 0, payload: nil))
        }
        timer.resume()
        keepAlive = timer
    }

    // MARK: - 关闭

    func close(with error: Error) {
        lock.lock()
        if closed {
            lock.unlock()
            return
        }
        closed = true
        closeError = error
        let victims = streams
        streams.removeAll()
        let writers = pendingWriteHead < pendingWrites.count
            ? Array(pendingWrites[pendingWriteHead...])
            : []
        pendingWrites.removeAll()
        pendingWriteHead = 0
        let inFlight = writeInFlight ? inFlightCompletions : []
        writeInFlight = false
        inFlightCompletions.removeAll()
        writing = false
        lock.unlock()

        keepAlive?.cancel()
        keepAlive = nil
        stream.cancel()
        for comp in inFlight { comp(error) }
        for (_, completion) in writers { completion?(error) }
        for (_, victim) in victims { victim.fail(error) }
        queue.async { [weak self] in
            self?.onClose?(error)
        }
    }
}

/// 一条 smux 逻辑流，对上层就是普通 `ProxyStream`。
final class GostRelayMuxStream: ProxyStream, @unchecked Sendable {
    let id: UInt32
    private let session: GostRelayMuxSession
    private let ownsSession: Bool

    private let lock = NSLock()
    private var buffer = Data()
    private var bufferOffset = 0
    private var pendingReceive: ((Int, (Data?, Bool, Error?) -> Void))?
    private var eof = false
    private var failed: Error?
    private var localFIN = false
    private var cancelled = false

    var onFailure: ((Error) -> Void)?

    init(id: UInt32, session: GostRelayMuxSession, ownsSession: Bool = false) {
        self.id = id
        self.session = session
        self.ownsSession = ownsSession
    }

    deinit {
        if ownsSession {
            session.close()
        }
    }

    // MARK: ProxyStream

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        lock.lock()
        if let failed {
            lock.unlock()
            completion(failed)
            return
        }
        if cancelled || localFIN {
            lock.unlock()
            completion(DialerError.transport("gost-relay mux 流已关闭"))
            return
        }
        lock.unlock()
        guard !data.isEmpty else {
            completion(nil)
            return
        }
        session.enqueue(GostRelayMuxSession.packedDataFrames(id: id, payload: data),
                        completion: completion)
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        lock.lock()
        if let failed {
            lock.unlock()
            completion(nil, true, failed)
            return
        }
        if buffer.count > bufferOffset {
            let chunk = takeBufferedLocked(maxLen: max(1, maximumLength))
            lock.unlock()
            completion(chunk, false, nil)
            return
        }
        if eof {
            lock.unlock()
            completion(nil, true, nil)
            return
        }
        if pendingReceive != nil {
            lock.unlock()
            completion(nil, true, DialerError.transport("gost-relay mux 流同时有两个 receive 在途"))
            return
        }
        pendingReceive = (max(1, maximumLength), completion)
        lock.unlock()
    }

    func finishSend() {
        lock.lock()
        if localFIN || cancelled || failed != nil {
            lock.unlock()
            return
        }
        localFIN = true
        lock.unlock()
        session.enqueue(GostRelayMuxSession.finFrame(id: id))
    }

    func cancel() {
        lock.lock()
        if cancelled {
            lock.unlock()
            return
        }
        cancelled = true
        let pending = pendingReceive
        pendingReceive = nil
        buffer = Data()
        bufferOffset = 0
        let hadSentFIN = localFIN
        localFIN = true
        lock.unlock()
        pending?.1(nil, true, DialerError.transport("gost-relay mux 流已取消"))
        if !hadSentFIN {
            session.enqueue(GostRelayMuxSession.finFrame(id: id))
        }
        session.removeStream(id)
        if ownsSession {
            session.close()
        }
    }

    // MARK: 会话投递

    fileprivate func append(_ data: Data) {
        var deliver: ((Int, (Data?, Bool, Error?) -> Void), Data)?
        lock.lock()
        if failed != nil || cancelled || eof {
            lock.unlock()
            return
        }
        let buffered = buffer.count - bufferOffset
        if buffered == 0, let pending = pendingReceive, data.count <= pending.0 {
            pendingReceive = nil
            deliver = (pending, data)
        } else {
            if buffered == 0 {
                buffer = data
                bufferOffset = 0
            } else {
                buffer.append(data)
            }
            if let pending = pendingReceive {
                let chunk = takeBufferedLocked(maxLen: pending.0)
                pendingReceive = nil
                deliver = (pending, chunk)
            }
        }
        lock.unlock()
        if let deliver {
            deliver.0.1(deliver.1, false, nil)
        }
    }

    private func takeBufferedLocked(maxLen: Int) -> Data {
        let buffered = buffer.count - bufferOffset
        if buffered <= maxLen && bufferOffset == 0 {
            let out = buffer
            buffer = Data()
            return out
        }
        let n = min(maxLen, buffered)
        let start = buffer.startIndex + bufferOffset
        let chunk = Data(buffer[start..<(start + n)])
        bufferOffset += n
        if bufferOffset == buffer.count {
            buffer = Data()
            bufferOffset = 0
        } else if bufferOffset >= 65_536 && bufferOffset * 2 >= buffer.count {
            buffer.removeFirst(bufferOffset)
            bufferOffset = 0
        }
        return chunk
    }

    fileprivate func remoteFIN() {
        var deliver: (Int, (Data?, Bool, Error?) -> Void)?
        lock.lock()
        eof = true
        if buffer.count == bufferOffset, let pending = pendingReceive {
            pendingReceive = nil
            deliver = pending
        }
        let bothClosed = localFIN
        lock.unlock()
        if let deliver {
            deliver.1(nil, true, nil)
        }
        if bothClosed { session.removeStream(id) }
    }

    fileprivate func fail(_ error: Error) {
        var pending: ((Int, (Data?, Bool, Error?) -> Void))?
        lock.lock()
        if failed != nil {
            lock.unlock()
            return
        }
        failed = error
        pending = pendingReceive
        pendingReceive = nil
        lock.unlock()
        pending?.1(nil, true, error)
        onFailure?(error)
    }
}

extension GostRelayMuxSession {
    static func packedDataFrames(id: UInt32, payload: Data) -> Data {
        let total = payload.count
        let chunkSize = maxFrameSize
        let frameCount = (total + chunkSize - 1) / chunkSize
        var out = Data(count: total + frameCount * headerSize)
        let id0 = UInt8(id & 0xff)
        let id1 = UInt8((id >> 8) & 0xff)
        let id2 = UInt8((id >> 16) & 0xff)
        let id3 = UInt8((id >> 24) & 0xff)
        payload.withUnsafeBytes { srcRaw in
            out.withUnsafeMutableBytes { dstRaw in
                guard let src = srcRaw.baseAddress,
                      let dst = dstRaw.baseAddress?.assumingMemoryBound(to: UInt8.self) else {
                    return
                }
                var srcOff = 0
                var dstOff = 0
                while srcOff < total {
                    let len = min(chunkSize, total - srcOff)
                    dst[dstOff] = version
                    dst[dstOff + 1] = Command.psh.rawValue
                    dst[dstOff + 2] = UInt8(len & 0xff)
                    dst[dstOff + 3] = UInt8((len >> 8) & 0xff)
                    dst[dstOff + 4] = id0
                    dst[dstOff + 5] = id1
                    dst[dstOff + 6] = id2
                    dst[dstOff + 7] = id3
                    memcpy(dst + dstOff + headerSize, src + srcOff, len)
                    srcOff += len
                    dstOff += headerSize + len
                }
            }
        }
        return out
    }

    static func dataFrame(id: UInt32, payload: Data) -> Data {
        packedDataFrames(id: id, payload: payload)
    }

    static func finFrame(id: UInt32) -> Data {
        var out = Data(count: headerSize)
        out.withUnsafeMutableBytes { dstRaw in
            guard let dst = dstRaw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
            dst[0] = version
            dst[1] = Command.fin.rawValue
            dst[2] = 0
            dst[3] = 0
            dst[4] = UInt8(id & 0xff)
            dst[5] = UInt8((id >> 8) & 0xff)
            dst[6] = UInt8((id >> 16) & 0xff)
            dst[7] = UInt8((id >> 24) & 0xff)
        }
        return out
    }
}
