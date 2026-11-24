import Foundation

/// kcptun 的 smux 会话（版本 2）里的一条流，对上层暴露 `ProxyStream`。
///
/// 一个 `KCPTunStream` 对应一个 ss TCP 流：自己开一条 KCP 会话、在里面开一条
/// smux 流。没有做多条 ss 连接复用同一个 kcptun 会话（那需要一个共享会话池，
/// 与「一条 ss 连接一条 KCP 会话」的语义不同），但线上协议与 kcptun 客户端
/// 完全一致：smux SYN/PSH/FIN/UPD/NOP + snappy 压缩。
///
/// 帧头（与 xtaci/smux `frame.go` 一致）：
///
///     version(1) | cmd(1) | length(2 小端) | streamID(4 小端) | payload
///
/// 客户端 stream id 用奇数（smux 约定客户端从 1 起步、每次 +2 分配）。
final class KCPTunStream: ProxyStream, @unchecked Sendable {
    private static let smuxVersion: UInt8 = 2
    private static let streamID: UInt32 = 3
    /// smux 对端在收到第一个 UPD 前假定我们有 256KB 窗口。
    private static let initialPeerWindow: Int64 = 262144
    /// 我们消费到这个量就回一个 UPD（必须 ≤ 对端初始窗口，否则下载会卡在 256KB）。
    private static let windowUpdateThreshold: Int64 = 64 * 1024
    private static let keepaliveInterval: TimeInterval = 10

    private enum Command: UInt8 {
        case syn = 0
        case fin = 1
        case psh = 2
        case nop = 3
        case upd = 4
    }

    private let options: KCPTunOptions
    private let queue: DispatchQueue
    private let session: KCPTunSession
    private let snappyWriter = KCPTunSnappyWriter()
    private let snappyReader = KCPTunSnappyReader()

    private var startCallback: ((Error?) -> Void)?
    private var startReported = false
    private var started = false
    private var closed = false
    private var failure: Error?

    private var frameBuffer: [UInt8] = []
    private var inbound = Data()
    private var eof = false
    private var pendingReceive: ((Data?, Bool, Error?) -> Void)?
    private var pendingMaximum = 0

    private struct Outgoing {
        var bytes: [UInt8]?
        var offset = 0
        var isFin = false
        var completion: ((Error?) -> Void)?
    }
    private var outgoing: [Outgoing] = []
    private var pumping = false
    private var numWritten: UInt32 = 0
    private var peerConsumed: UInt32 = 0
    private var peerWindow: Int64 = KCPTunStream.initialPeerWindow

    /// 我们已交付给上层的字节数（smux v2 的 consumed 计数）。
    private var consumed: Int64 = 0
    private var reportedConsumed: Int64 = 0
    private var keepalive: DispatchSourceTimer?
    private var sendFinished = false

    var onFailure: ((Error) -> Void)?

    init(options: KCPTunOptions, queue: DispatchQueue) {
        self.options = options
        self.queue = queue
        self.session = KCPTunSession(options: options, queue: queue)
        session.onPayload = { [weak self] bytes in self?.handlePayload(bytes) }
        session.onFailure = { [weak self] error in self?.fail(error) }
    }

    /// 建立 KCP 会话并打开 smux 流。完成时对端已经 ACK 过 KCP 段，
    /// 可以开始发 ss 首帧。
    func start(completion: @escaping (Error?) -> Void) {
        queue.async { [self] in
            guard !self.started else { return }
            self.started = true
            self.startCallback = completion
            self.session.start { [weak self] error in
                guard let self else { return }
                if let error {
                    self.reportStart(error)
                    return
                }
                self.reportStart(nil)
                self.startKeepalive()
            }
            // SYN 要立刻发：KCP 需要至少一个 PUSH 段才能拿到服务端的 ACK，
            // 握手完成的条件正是「收到第一个合法 KCP 包」。
            self.writeFrames([self.frame(.syn, [], sid: Self.streamID)])
        }
    }

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        guard !data.isEmpty else { completion(nil); return }
        queue.async {
            if let failure = self.failure { completion(failure); return }
            if self.closed || self.sendFinished {
                completion(DialerError.transport("流已关闭"))
                return
            }
            self.outgoing.append(Outgoing(bytes: [UInt8](data), completion: completion))
            self.pumpWrites()
        }
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        queue.async {
            if let failure = self.failure {
                completion(nil, false, failure)
                return
            }
            if self.closed {
                completion(nil, false, DialerError.transport("流已取消"))
                return
            }
            if !self.inbound.isEmpty {
                self.pendingReceive = completion
                self.pendingMaximum = maximumLength
                self.deliver()
                return
            }
            if self.eof {
                completion(nil, true, nil)
                return
            }
            self.pendingReceive = completion
            self.pendingMaximum = maximumLength
        }
    }

    func finishSend() {
        queue.async {
            // smux v2 的 cmdFIN 是双向关闭而非半关闭（遵循 C-2），这里只停止
            // 本地继续 send，不发送 cmdFIN，避免提前打断服务端响应。
            guard !self.closed, !self.sendFinished else { return }
            self.sendFinished = true
        }
    }

    func cancel() {
        queue.async {
            guard !self.closed else { return }
            self.closed = true
            self.keepalive?.cancel()
            self.keepalive = nil
            self.session.stop()
            let error = DialerError.transport("kcptun 流已取消")
            self.failPending(error)
        }
    }

    // MARK: - 收

    private func handlePayload(_ bytes: [UInt8]) {
        do {
            let plain = options.compression ? try snappyReader.feed(bytes) : bytes
            if !plain.isEmpty { try parseFrames(plain) }
        } catch {
            fail(error)
        }
    }

    private func parseFrames(_ bytes: [UInt8]) throws {
        frameBuffer.append(contentsOf: bytes)
        var cursor = 0
        while frameBuffer.count - cursor >= 8 {
            let version = frameBuffer[cursor]
            guard version == Self.smuxVersion else {
                throw KCPTunProtocolError(message: "smux 版本 \(version) != \(Self.smuxVersion)")
            }
            let command = Command(rawValue: frameBuffer[cursor + 1])
            let rawCommand = frameBuffer[cursor + 1]
            let length = Int(frameBuffer[cursor + 2]) | (Int(frameBuffer[cursor + 3]) << 8)
            let sid = readUInt32(frameBuffer, cursor + 4)
            guard frameBuffer.count - cursor - 8 >= length else { break }
            let start = cursor + 8
            let payload = Array(frameBuffer[start..<(start + length)])
            cursor = start + length
            guard let command else {
                throw KCPTunProtocolError(message: "未知 smux 命令 \(rawCommand)")
            }
            try handle(command, sid: sid, payload: payload)
        }
        if cursor > 0 { frameBuffer.removeFirst(cursor) }
    }

    private func handle(_ command: Command, sid: UInt32, payload: [UInt8]) throws {
        switch command {
        case .nop:
            guard payload.isEmpty else {
                throw KCPTunProtocolError(message: "NOP 带载荷")
            }
        case .syn:
            // 服务端不会反向开流；忽略。
            break
        case .fin:
            guard payload.isEmpty else {
                throw KCPTunProtocolError(message: "FIN 带载荷")
            }
            guard sid == Self.streamID else { break }
            eof = true
            deliver()
        case .psh:
            guard sid == Self.streamID else { break }
            inbound.append(contentsOf: payload)
            deliver()
        case .upd:
            guard sid == Self.streamID else { break }
            guard payload.count == 8 else {
                throw KCPTunProtocolError(message: "UPD 载荷长度 \(payload.count)")
            }
            let consumedByPeer = readUInt32(payload, 0)
            let window = Int64(readUInt32(payload, 4))
            let inflight = Int32(bitPattern: numWritten &- consumedByPeer)
            guard inflight >= 0 else {
                throw KCPTunProtocolError(
                    message: "对端报告已消费 \(consumedByPeer) 超前已发送 \(numWritten)")
            }
            peerConsumed = consumedByPeer
            peerWindow = max(0, window)
            pumpWrites()
        }
    }

    private func deliver() {
        guard let completion = pendingReceive else { return }
        if !inbound.isEmpty {
            let count = min(inbound.count, max(1, pendingMaximum))
            let chunk = Data(inbound.prefix(count))
            inbound.removeFirst(count)
            pendingReceive = nil
            consumed += Int64(count)
            if reportedConsumed == 0 || consumed - reportedConsumed >= Self.windowUpdateThreshold {
                reportedConsumed = consumed
                sendWindowUpdate()
            }
            completion(chunk, false, nil)
        } else if eof {
            pendingReceive = nil
            completion(nil, true, nil)
        }
    }

    private func sendWindowUpdate() {
        var payload = [UInt8](repeating: 0, count: 8)
        putUInt32(UInt32(truncatingIfNeeded: consumed), into: &payload, at: 0)
        putUInt32(UInt32(options.streamBuffer), into: &payload, at: 4)
        writeFrames([frame(.upd, payload, sid: Self.streamID)])
    }

    // MARK: - 发

    private func pumpWrites() {
        guard !pumping, !closed, failure == nil else { return }
        pumping = true
        var finished: [(Error?) -> Void] = []

        while let first = outgoing.first {
            if first.isFin {
                outgoing.removeFirst()
                writeFrames([frame(.fin, [], sid: Self.streamID)])
                continue
            }
            guard let bytes = first.bytes else {
                outgoing.removeFirst()
                continue
            }
            let inflight = Int64(Int32(bitPattern: numWritten &- peerConsumed))
            let available = peerWindow - inflight
            if available <= 0 { break }

            var item = first
            let remaining = bytes.count - item.offset
            let count = min(remaining, Int(available), options.frameSize)
            let chunk = Array(bytes[item.offset..<(item.offset + count)])
            writeFrames([frame(.psh, chunk, sid: Self.streamID)])
            item.offset += count
            numWritten &+= UInt32(count)
            if item.offset == bytes.count {
                outgoing.removeFirst()
                if let completion = item.completion { finished.append(completion) }
            } else {
                outgoing[0] = item
            }
        }

        pumping = false
        for completion in finished { queue.async { completion(nil) } }
    }

    private func frame(_ command: Command, _ payload: [UInt8], sid: UInt32) -> [UInt8] {
        var out = [UInt8](repeating: 0, count: 8)
        out[0] = Self.smuxVersion
        out[1] = command.rawValue
        out[2] = UInt8(payload.count & 0xff)
        out[3] = UInt8((payload.count >> 8) & 0xff)
        putUInt32(sid, into: &out, at: 4)
        out.append(contentsOf: payload)
        return out
    }

    /// smux 帧 → snappy → KCP。
    private func writeFrames(_ frames: [[UInt8]]) {
        guard failure == nil, !closed else { return }
        var raw: [UInt8] = []
        for frame in frames { raw.append(contentsOf: frame) }
        let bytes = options.compression ? snappyWriter.write(raw) : raw
        session.sendRaw(bytes)
    }

    private func startKeepalive() {
        guard keepalive == nil else { return }
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + Self.keepaliveInterval,
                       repeating: Self.keepaliveInterval)
        timer.setEventHandler { [weak self] in
            guard let self, !self.closed, self.failure == nil else { return }
            self.writeFrames([self.frame(.nop, [], sid: 0)])
        }
        timer.resume()
        keepalive = timer
    }

    // MARK: - 失败

    private func reportStart(_ error: Error?) {
        guard !startReported else { return }
        startReported = true
        let callback = startCallback
        startCallback = nil
        callback?(error)
    }

    private func fail(_ error: Error) {
        guard failure == nil, !closed else { return }
        failure = error
        reportStart(error)
        keepalive?.cancel()
        keepalive = nil
        failPending(error)
        session.stop()
        onFailure?(error)
    }

    private func failPending(_ error: Error) {
        if let completion = pendingReceive {
            pendingReceive = nil
            completion(nil, false, error)
        }
        let pending = outgoing.compactMap(\.completion)
        outgoing.removeAll()
        for completion in pending { queue.async { completion(error) } }
    }
}

// MARK: - 小端工具

private func readUInt32(_ bytes: [UInt8], _ offset: Int) -> UInt32 {
    UInt32(bytes[offset])
        | (UInt32(bytes[offset + 1]) << 8)
        | (UInt32(bytes[offset + 2]) << 16)
        | (UInt32(bytes[offset + 3]) << 24)
}

private func putUInt32(_ value: UInt32, into bytes: inout [UInt8], at offset: Int) {
    bytes[offset] = UInt8(value & 0xff)
    bytes[offset + 1] = UInt8((value >> 8) & 0xff)
    bytes[offset + 2] = UInt8((value >> 16) & 0xff)
    bytes[offset + 3] = UInt8((value >> 24) & 0xff)
}
