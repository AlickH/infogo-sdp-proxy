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
/// 一个 receive 在途（读循环串行链式）、只有一个 send 在途（写 pump 串行）。
/// 流对象把「缓冲数据 + 一个在途 receive」放在自己的锁里，会话只负责投递。
final class GostRelayMuxSession: @unchecked Sendable {
    /// smux 协议版本。mtls listener 默认 v1，与 mihomo 的 smux 默认版本一致。
    static let version: UInt8 = 1
    static let headerSize = 8
    /// 与服务端默认 `MaxFrameSize`（32768）一致；smux v1 的 length 是 u16。
    static let maxFrameSize = 32768
    /// 服务端 `KeepAliveTimeout` 默认 30s、`KeepAliveInterval` 默认 10s；
    /// 客户端不发保活会让空闲会话被服务端按 30s 超时关掉，所以按 10s 发 NOP。
    static let keepAliveInterval: TimeInterval = 10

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
    private var writing = false
    private var keepAlive: DispatchSourceTimer?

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
        let start = !writing && !pendingWrites.isEmpty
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
        if closed || pendingWrites.isEmpty {
            writing = false
            lock.unlock()
            return
        }
        let (data, completion) = pendingWrites.removeFirst()
        lock.unlock()
        stream.send(data) { [weak self] error in
            guard let self else {
                completion?(error)
                return
            }
            if let error {
                completion?(error)
                self.close(with: error)
                return
            }
            completion?(nil)
            self.writeQueue.async { self.pumpWrites() }
        }
    }

    private static func frame(_ command: Command, sid: UInt32, payload: Data?) -> Data {
        let length = payload?.count ?? 0
        var out = Data(capacity: headerSize + length)
        out.append(version)
        out.append(command.rawValue)
        out.append(UInt8(length & 0xff))
        out.append(UInt8((length >> 8) & 0xff))
        out.append(UInt8(sid & 0xff))
        out.append(UInt8((sid >> 8) & 0xff))
        out.append(UInt8((sid >> 16) & 0xff))
        out.append(UInt8((sid >> 24) & 0xff))
        if let payload { out.append(payload) }
        return out
    }

    // MARK: - 读

    private func readNext() {
        if isClosed { return }
        StreamRead.exactly(stream: stream, Self.headerSize) { [weak self] result in
            guard let self else { return }
            switch result {
            case .failure(let error):
                self.close(with: DialerError.transport("gost-relay mux 读失败：\(gostRelayErrorText(error))"))
            case .success(nil):
                self.close(with: DialerError.transport("gost-relay mux 会话被对端关闭"))
            case .success(let data?):
                self.handleHeader([UInt8](data))
            }
        }
    }

    private func handleHeader(_ header: [UInt8]) {
        guard header[0] == Self.version else {
            close(with: DialerError.transport(
                "gost-relay mux 版本不一致：服务端发 0x\(String(format: "%02x", header[0]))，"
                + "客户端是 v\(Self.version)（gost mtls 默认 smux v1；mtcp 默认 v2，"
                + "服务端需配 mux.version=1）"))
            return
        }
        let command = Command(rawValue: header[1])
        let length = Int(header[2]) | Int(header[3]) << 8
        let sid = UInt32(header[4]) | UInt32(header[5]) << 8
            | UInt32(header[6]) << 16 | UInt32(header[7]) << 24

        switch command {
        case .nop:
            guard length == 0 else {
                close(with: DialerError.transport("gost-relay mux NOP 帧带载荷"))
                return
            }
            readNext()
        case .syn:
            // smux 服务端可以反向开流（BIND / 反向代理场景）；gost relay
            // outbound 用不到。直接按协议错误关掉，不静默忽略半支持的形态。
            close(with: DialerError.transport("gost-relay mux 服务端发起了流（本实现只做客户端开流）"))
        case .fin:
            guard length == 0 else {
                close(with: DialerError.transport("gost-relay mux FIN 帧带载荷"))
                return
            }
            lock.lock()
            let target = streams[sid]
            lock.unlock()
            target?.remoteFIN()
            readNext()
        case .psh:
            if length == 0 {
                // smux 的 recvLoop 对空 PSH 直接跳过；保持同样语义。
                readNext()
                return
            }
            StreamRead.exactly(stream: stream, length) { [weak self] result in
                guard let self else { return }
                switch result {
                case .failure(let error):
                    self.close(with: DialerError.transport(
                        "gost-relay mux 读载荷失败：\(gostRelayErrorText(error))"))
                case .success(nil):
                    self.close(with: DialerError.transport("gost-relay mux 载荷被截断"))
                case .success(let data?):
                    self.lock.lock()
                    let target = self.streams[sid]
                    self.lock.unlock()
                    target?.append(data)
                    self.readNext()
                }
            }
        case nil:
            close(with: DialerError.transport(
                "gost-relay mux 未知命令 0x\(String(format: "%02x", header[1]))"))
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
        let writers = pendingWrites
        pendingWrites.removeAll()
        writing = false
        lock.unlock()

        keepAlive?.cancel()
        keepAlive = nil
        stream.cancel()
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
        var offset = 0
        let total = data.count
        let chunkSize = GostRelayMuxSession.maxFrameSize
        while offset < total {
            let end = min(offset + chunkSize, total)
            let chunk = data.subdata(in: offset..<end)
            let isLast = end == total
            session.enqueue(GostRelayMuxSession.dataFrame(id: id, payload: chunk),
                            completion: isLast ? completion : nil)
            offset = end
        }
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        lock.lock()
        if let failed {
            lock.unlock()
            completion(nil, true, failed)
            return
        }
        if !buffer.isEmpty {
            let n = min(maximumLength, buffer.count)
            let chunk = Data(buffer.prefix(n))
            buffer.removeFirst(n)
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
        pendingReceive = (maximumLength, completion)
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
        buffer.append(data)
        if let pending = pendingReceive {
            let n = min(pending.0, buffer.count)
            let chunk = Data(buffer.prefix(n))
            buffer.removeFirst(n)
            pendingReceive = nil
            deliver = (pending, chunk)
        }
        lock.unlock()
        if let deliver {
            deliver.0.1(deliver.1, false, nil)
        }
    }

    fileprivate func remoteFIN() {
        var deliver: (Int, (Data?, Bool, Error?) -> Void)?
        lock.lock()
        eof = true
        if buffer.isEmpty, let pending = pendingReceive {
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
    static func dataFrame(id: UInt32, payload: Data) -> Data {
        var out = Data(capacity: headerSize + payload.count)
        out.append(version)
        out.append(Command.psh.rawValue)
        let length = payload.count
        out.append(UInt8(length & 0xff))
        out.append(UInt8((length >> 8) & 0xff))
        out.append(UInt8(id & 0xff))
        out.append(UInt8((id >> 8) & 0xff))
        out.append(UInt8((id >> 16) & 0xff))
        out.append(UInt8((id >> 24) & 0xff))
        out.append(payload)
        return out
    }

    static func finFrame(id: UInt32) -> Data {
        var out = Data(capacity: headerSize)
        out.append(version)
        out.append(Command.fin.rawValue)
        out.append(contentsOf: [0, 0])
        out.append(UInt8(id & 0xff))
        out.append(UInt8((id >> 8) & 0xff))
        out.append(UInt8((id >> 16) & 0xff))
        out.append(UInt8((id >> 24) & 0xff))
        return out
    }
}
