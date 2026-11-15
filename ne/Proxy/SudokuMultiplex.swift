import Foundation

/// Sudoku 会话复用（multiplex=on）的客户端实现。
///
/// KIP 握手完成后发送 StartMux，此后同一条 Sudoku 会话上承载多个逻辑流：
///
///     type(1) | streamID(u32 BE) | payloadLen(u32 BE) | payload
///
/// type：1=Open（payload 是目标地址）、2=Data、3=Close（半关闭）、
/// 4=Reset、5=Ping、6=Pong。与 mihomo transport/sudoku/multiplex 一致。
final class SudokuMuxSession: @unchecked Sendable {
    enum Frame: UInt8 {
        case open = 1
        case data = 2
        case close = 3
        case reset = 4
        case ping = 5
        case pong = 6
    }

    static let maxFrameSize = 256 * 1024
    static let maxDataPayload = 128 * 1024

    private let session: SudokuSession
    private let writeLock = NSLock()
    private let stateLock = NSLock()
    private var streams: [UInt32: SudokuMuxStream] = [:]
    private var nextID: UInt32 = 0
    private var closed = false
    private var closeError: Error?

    private let keepaliveQueue = DispatchQueue(label: "sudoku.mux.keepalive")
    private var keepaliveTimer: DispatchSourceTimer?
    private var wroteSinceTick = false

    init(session: SudokuSession) {
        self.session = session
        startReadLoop()
        startKeepalive()
    }

    var isClosed: Bool {
        stateLock.lock(); defer { stateLock.unlock() }
        return closed
    }

    private var closedError: Error {
        stateLock.lock(); defer { stateLock.unlock() }
        return closeError ?? SudokuCoreError.eof
    }

    // MARK: 帧

    func sendFrame(_ type: Frame, streamID: UInt32, payload: Data) throws {
        guard payload.count <= Self.maxFrameSize else {
            throw SudokuCoreError.message("mux 帧过大 \(payload.count)")
        }
        var frame = Data([type.rawValue])
        var sid = streamID.bigEndian
        var len = UInt32(payload.count).bigEndian
        withUnsafeBytes(of: &sid) { frame.append(contentsOf: $0) }
        withUnsafeBytes(of: &len) { frame.append(contentsOf: $0) }
        frame.append(payload)

        writeLock.lock()
        defer { writeLock.unlock() }
        stateLock.lock()
        let dead = closed
        let error = closeError
        stateLock.unlock()
        if dead { throw error ?? SudokuCoreError.eof }
        try session.writeApp([UInt8](frame))
        noteWrite()
    }

    private func noteWrite() {
        stateLock.lock()
        wroteSinceTick = true
        stateLock.unlock()
    }

    // MARK: 逻辑流

    func openStream(address: Data) throws -> SudokuMuxStream {
        stateLock.lock()
        if closed {
            let error = closeError ?? SudokuCoreError.eof
            stateLock.unlock()
            throw error
        }
        nextID &+= 1
        if nextID == 0 { nextID = 1 }
        let id = nextID
        let stream = SudokuMuxStream(id: id, owner: self)
        streams[id] = stream
        stateLock.unlock()

        do {
            try sendFrame(.open, streamID: id, payload: address)
        } catch {
            stateLock.lock()
            streams[id] = nil
            stateLock.unlock()
            throw error
        }
        return stream
    }

    func removeStream(_ id: UInt32) {
        stateLock.lock()
        if let stream = streams.removeValue(forKey: id) {
            stream.detach()
        }
        stateLock.unlock()
    }

    private func stream(_ id: UInt32) -> SudokuMuxStream? {
        stateLock.lock(); defer { stateLock.unlock() }
        return streams[id]
    }

    // MARK: 读循环

    private func startReadLoop() {
        let queue = DispatchQueue(label: "sudoku.mux.read")
        queue.async { [weak self] in
            guard let self else { return }
            self.readLoop()
        }
    }

    private func readLoop() {
        while true {
            do {
                let header = try session.readExactlyApp(9)
                let type = header[0]
                let id = header[1..<5].reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
                let length = Int(header[5..<9].reduce(UInt32(0)) { ($0 << 8) | UInt32($1) })
                guard length <= Self.maxFrameSize else {
                    throw SudokuCoreError.message("mux 帧长度非法 \(length)")
                }
                let payload = length > 0 ? Data(try session.readExactlyApp(length)) : Data()
                try dispatch(type: type, streamID: id, payload: payload)
            } catch {
                close(with: error)
                return
            }
        }
    }

    private func dispatch(type: UInt8, streamID: UInt32, payload: Data) throws {
        guard let frame = Frame(rawValue: type) else {
            throw SudokuCoreError.message("未知 mux 帧类型 \(type)")
        }
        switch frame {
        case .data:
            if streamID == 0 { return } // keepalive
            stream(streamID)?.deliver([UInt8](payload))
        case .close:
            if let stream = stream(streamID) { stream.remoteClose() }
        case .reset:
            let reason = String(decoding: payload, as: UTF8.self)
            if let stream = stream(streamID) {
                stream.fail(SudokuCoreError.message("mux reset: \(reason)"))
                removeStream(streamID)
            }
        case .ping:
            guard streamID == 0, payload.isEmpty else {
                throw SudokuCoreError.message("非法 mux ping 帧")
            }
            try sendFrame(.pong, streamID: 0, payload: Data())
        case .pong:
            if streamID != 0 || !payload.isEmpty {
                throw SudokuCoreError.message("非法 mux pong 帧")
            }
        case .open:
            // 客户端不接受对端发起的流。
            try? sendFrame(.reset, streamID: streamID, payload: Data("unexpected open".utf8))
            try? sendFrame(.close, streamID: streamID, payload: Data())
        }
    }

    // MARK: keepalive

    private func startKeepalive() {
        let timer = DispatchSource.makeTimerSource(queue: keepaliveQueue)
        timer.schedule(deadline: .now() + 15, repeating: 15)
        timer.setEventHandler { [weak self] in
            guard let self else { return }
            self.stateLock.lock()
            let idle = !self.wroteSinceTick
            self.wroteSinceTick = false
            let dead = self.closed
            self.stateLock.unlock()
            if dead { return }
            if idle {
                // 空 DATA(stream 0) 是 mux 的保活帧，对端会忽略。
                try? self.sendFrame(.data, streamID: 0, payload: Data())
                // 保活本身不算业务流量。
                self.stateLock.lock(); self.wroteSinceTick = false; self.stateLock.unlock()
            }
        }
        timer.resume()
        keepaliveTimer = timer
    }

    // MARK: 关闭

    func close(with error: Error?) {
        stateLock.lock()
        if closed {
            stateLock.unlock()
            return
        }
        closed = true
        if let error { closeError = error }
        let all = streams
        streams.removeAll()
        stateLock.unlock()
        keepaliveTimer?.cancel()
        keepaliveTimer = nil
        for (_, stream) in all {
            stream.detach()
            stream.fail(error ?? SudokuCoreError.eof)
        }
        session.transport.cancel()
    }
}

/// 一条逻辑流：对转发层暴露字节流语义。
final class SudokuMuxStream: @unchecked Sendable {
    let id: UInt32
    private var owner: SudokuMuxSession?
    private let writeLock = NSLock()
    private let state = NSCondition()

    private var inbox: [UInt8] = []
    private var inboxOffset = 0
    private var remoteEOF = false
    private var failure: Error?
    private var closed = false
    private var writeClosed = false

    init(id: UInt32, owner: SudokuMuxSession) {
        self.id = id
        self.owner = owner
    }

    func detach() {
        state.lock()
        owner = nil
        state.unlock()
    }

    func deliver(_ bytes: [UInt8]) {
        guard !bytes.isEmpty else { return }
        state.lock()
        if !closed && !remoteEOF {
            inbox.append(contentsOf: bytes)
            state.broadcast()
        }
        state.unlock()
    }

    func remoteClose() {
        state.lock()
        remoteEOF = true
        let remove = writeClosed
        state.broadcast()
        state.unlock()
        if remove { owner?.removeStream(id) }
    }

    func fail(_ error: Error) {
        state.lock()
        if failure == nil { failure = error }
        closed = true
        state.broadcast()
        state.unlock()
    }

    func send(_ data: Data) throws {
        guard !data.isEmpty else { return }
        writeLock.lock()
        defer { writeLock.unlock() }
        state.lock()
        let dead = closed
        let noWrite = writeClosed
        let owner = self.owner
        state.unlock()
        if dead { throw SudokuCoreError.message("mux 流已关闭") }
        if noWrite { throw SudokuCoreError.message("mux 流写侧已关闭") }
        guard let owner else { throw SudokuCoreError.message("mux 流已关闭") }

        var rest = data[...]
        while !rest.isEmpty {
            let n = min(SudokuMuxSession.maxDataPayload, rest.count)
            let chunk = Data(rest.prefix(n))
            rest = rest.dropFirst(n)
            try owner.sendFrame(.data, streamID: id, payload: chunk)
        }
    }

    func finishSend() {
        writeLock.lock()
        defer { writeLock.unlock() }
        state.lock()
        if closed || writeClosed {
            state.unlock()
            return
        }
        writeClosed = true
        let remove = remoteEOF
        let owner = self.owner
        state.unlock()
        try? owner?.sendFrame(.close, streamID: id, payload: Data())
        if remove { owner?.removeStream(id) }
    }

    func readSome(max: Int) throws -> Data? {
        guard max > 0 else { return Data() }
        state.lock()
        while inbox.count - inboxOffset == 0 && !remoteEOF && failure == nil && !closed {
            state.wait()
        }
        if inbox.count > inboxOffset {
            let n = min(max, inbox.count - inboxOffset)
            let out = Data(inbox[inboxOffset..<(inboxOffset + n)])
            inboxOffset += n
            if inboxOffset == inbox.count {
                inbox.removeAll(keepingCapacity: true)
                inboxOffset = 0
            }
            state.unlock()
            return out
        }
        if let failure {
            state.unlock()
            throw failure
        }
        state.unlock()
        return nil
    }

    func reset() {
        state.lock()
        if closed {
            state.unlock()
            return
        }
        closed = true
        state.broadcast()
        let owner = self.owner
        state.unlock()
        try? owner?.sendFrame(.reset, streamID: id, payload: Data("closed".utf8))
        try? owner?.sendFrame(.close, streamID: id, payload: Data())
        owner?.removeStream(id)
    }
}

/// 把 mux 逻辑流适配成转发层的 ProxyStream。
final class SudokuMuxProxyStream: ProxyStream, @unchecked Sendable {
    private let stream: SudokuMuxStream
    private let queue: DispatchQueue
    private let sendQueue = DispatchQueue(label: "sudoku.mux.send")
    private let recvQueue = DispatchQueue(label: "sudoku.mux.recv")
    var onFailure: ((Error) -> Void)?

    init(stream: SudokuMuxStream, queue: DispatchQueue) {
        self.stream = stream
        self.queue = queue
    }

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        sendQueue.async { [self] in
            do {
                try stream.send(data)
                queue.async { completion(nil) }
            } catch {
                queue.async { completion(error) }
            }
        }
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        recvQueue.async { [self] in
            do {
                let data = try stream.readSome(max: maximumLength)
                queue.async { completion(data, data == nil, nil) }
            } catch {
                let notify = onFailure
                queue.async {
                    completion(nil, true, error)
                    notify?(error)
                }
            }
        }
    }

    func finishSend() {
        stream.finishSend()
    }

    func cancel() {
        stream.reset()
    }
}
