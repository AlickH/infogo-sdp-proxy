import Foundation

/// v2ray 的 HTTP/2 传输，给 `network: grpc` 与 `network: h2` 用。
///
/// 线上结构：
///
///     HTTP/2 连接 preface + SETTINGS
///     HEADERS  stream 1: :method | :scheme | :path | :authority | 附加头
///     DATA     stream 1: 载荷（gRPC 时是 [0x00][u32 长度][protobuf Hunk]）
///
/// gRPC 与普通 h2 只差 DATA 的封装：gRPC 每条消息前有 5 字节消息头，h2 直接
/// 是裸字节。两种都在同一个类里，避免维护两份 HTTP/2 帧状态机。
///
/// 只实现代理需要的这一个流：不做 HPACK 解码（响应头整块跳过），不做 push，
/// 不做服务端流量控制之外的优化；窗口更新按消费量逐帧回。
final class HTTP2Stream: ProxyStream, @unchecked Sendable {
    /// DATA 帧里的封装方式。
    enum Framing {
        /// gRPC：0x00（未压缩）+ u32 长度 + protobuf Hunk{ data }
        case grpc
        /// 裸字节（v2ray 的 http/h2 传输）
        case raw
    }

    private let inner: ProxyStream
    private let queue: DispatchQueue
    /// 内部串行状态机队列：send/receive/finishSend/cancel 可能来自调用方队列
    /// （例如 VMessStream.work），而 inner.receive/send 回调在底层传输队列上。
    /// 所有内部状态统一串行化到 work，避免并发读写 sendQueue/inbound/raw 触发崩溃。
    private let work = DispatchQueue(label: "com.sdp.http2.stream")
    private let failureHandlerLock = NSLock()
    private var _onFailure: ((Error) -> Void)?
    private let framing: Framing
    private let streamID: UInt32 = 1

    // 发送（O(1) 队列游标 + 单项偏移，避免 removeFirst 触发 O(N) memmove）
    private struct PendingSend {
        let data: Data
        var offset: Int = 0
        let completion: (Error?) -> Void
    }
    private var sendQueue: [PendingSend] = []
    private var sendQueueHead = 0
    private var connWindow = 65535
    private var streamWindow = 65535
    private var peerInitialWindow = 65535
    private var maxFrameSize = 16384
    private var sendEof = false
    private var endStreamSent = false
    private var responseHeadersSeen = false
    private var failed: Error?
    private var closed = false

    // 接收（全部 O(1) 读游标 + 合并 WINDOW_UPDATE，消除逐帧 2×13B 发送与 O(N) memmove）
    private var raw = Data()
    private var rawOffset = 0
    private var grpcBuffer = Data()
    private var grpcOffset = 0
    private var inbound = Data()
    private var inboundOffset = 0
    private var pendingConnWindowUpdate = 0
    private var pendingStreamWindowUpdate = 0
    private var pendingReceive: ((Data?, Bool, Error?) -> Void)?
    private var pendingMaximum = 0
    private var reading = false
    private var eof = false

    // 健康检查（mihomo gun 的 `ping-interval`）：空闲时发 HTTP/2 PING，
    // 超时没收到 ACK 就明确断流，不能让一条死连接悄悄挂着。
    private let pingInterval: TimeInterval
    private var pingTimer: DispatchSourceTimer?
    private var pingOutstanding: (payload: Data, sentAt: Date)?
    private var lastInboundAt = Date()
    private static let defaultPingTimeout: TimeInterval = 15

    private static let highWatermark = 1024 * 1024
    private static let maxSendChunk = 16000
    private static let streamInitialWindow: UInt32 = 4 * 1024 * 1024
    private static let connectionWindowIncrement = 8 * 1024 * 1024
    private static let windowUpdateThreshold = 256 * 1024
    private static let readChunk = 256 * 1024

    var onFailure: ((Error) -> Void)? {
        get { failureHandlerLock.lock(); defer { failureHandlerLock.unlock() }; return _onFailure }
        set { failureHandlerLock.lock(); _onFailure = newValue; failureHandlerLock.unlock() }
    }

    init(inner: ProxyStream, queue: DispatchQueue, framing: Framing,
         pingInterval: Int) {
        self.inner = inner
        self.queue = queue
        self.framing = framing
        self.pingInterval = TimeInterval(max(0, pingInterval))
        inner.onFailure = { [weak self] error in
            guard let self else { return }
            self.work.async { self.fail(error) }
        }
        if pingInterval > 0 {
            work.async { [weak self] in self?.startPingTimer() }
        }
    }

    // MARK: - 握手

    static func open(conn: ProxyStream, path: String, host: String, scheme: String,
                     method: String, headers: [(String, String)], framing: Framing,
                     pingInterval: Int, queue: DispatchQueue,
                     completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        let stream = HTTP2Stream(inner: conn, queue: queue, framing: framing,
                                 pingInterval: pingInterval)
        var initial = Data("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".utf8)
        initial.append(frame(type: 0x4, flags: 0, streamID: 0,
                             payload: settingsPayload()))
        initial.append(windowUpdate(streamID: 0, increment: connectionWindowIncrement))
        initial.append(frame(type: 0x1, flags: 0x4, streamID: 1,
                             payload: headersPayload(path: path, host: host, scheme: scheme,
                                                     method: method, headers: headers)))
        conn.send(initial) { err in
            if let err {
                completion(.failure(DialerError.transport("HTTP/2 握手发送失败：\(err)")))
                return
            }
            completion(.success(stream))
            stream.work.async { stream.pump() }
        }
    }

    private static func settingsPayload() -> Data {
        var payload = Data()
        // INITIAL_WINDOW_SIZE = 4MB（匹配高带宽链路 BDP，减少 WINDOW_UPDATE 频次）
        payload.append(contentsOf: [0, 4])
        Self.appendUInt32BE(&payload, Self.streamInitialWindow)
        // ENABLE_PUSH = 0
        payload.append(contentsOf: [0, 2])
        Self.appendUInt32BE(&payload, 0)
        return payload
    }

    /// RFC 7541 §5.1–§5.2：7-bit 前缀整数（H=0 非 Huffman）+ UTF-8 字节串。
    static func appendHPACKString(_ value: String, to out: inout Data) {
        let bytes = Array(value.utf8)
        let n = bytes.count
        if n < 127 {
            out.append(UInt8(n))
        } else {
            out.append(0x7f)
            var rem = n - 127
            while rem >= 128 {
                out.append(UInt8((rem & 0x7f) | 0x80))
                rem >>= 7
            }
            out.append(UInt8(rem))
        }
        out.append(contentsOf: bytes)
    }

    static func headersPayload(path: String, host: String, scheme: String,
                               method: String,
                               headers: [(String, String)]) -> Data {
        var payload = Data()
        var fields: [(String, String)] = [
            (":method", method),
            (":scheme", scheme),
            (":path", path),
            (":authority", host),
        ]
        fields.append(contentsOf: headers)
        for (name, value) in fields {
            // HPACK literal header field without indexing, new name
            payload.append(0x00)
            appendHPACKString(name, to: &payload)
            appendHPACKString(value, to: &payload)
        }
        return payload
    }

    // MARK: - ProxyStream 发送

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        work.async {
            if let failed = self.failed { completion(failed); return }
            if self.closed || self.sendEof { completion(DialerError.transport("gRPC 流已关闭")); return }
            guard !data.isEmpty else { completion(nil); return }
            self.sendQueue.append(PendingSend(data: data, completion: completion))
            self.flushSend()
        }
    }

    func finishSend() {
        work.async {
            guard !self.closed else { return }
            self.sendEof = true
            self.flushSend()
        }
    }

    private var rawAvailable: Int { raw.count - rawOffset }
    private var grpcAvailable: Int { grpcBuffer.count - grpcOffset }
    private var inboundAvailable: Int { inbound.count - inboundOffset }
    private var hasPendingSends: Bool { sendQueueHead < sendQueue.count }

    private func popSendHead() {
        sendQueueHead += 1
        if sendQueueHead >= sendQueue.count {
            sendQueue.removeAll(keepingCapacity: true)
            sendQueueHead = 0
        } else if sendQueueHead >= 64 && sendQueueHead * 2 >= sendQueue.count {
            sendQueue.removeFirst(sendQueueHead)
            sendQueueHead = 0
        }
    }

    private func drainPendingSends() -> [PendingSend] {
        guard sendQueueHead < sendQueue.count else {
            sendQueue.removeAll()
            sendQueueHead = 0
            return []
        }
        let rem = Array(sendQueue[sendQueueHead...])
        sendQueue.removeAll()
        sendQueueHead = 0
        return rem
    }

    private func takeInbound(maxLength: Int) -> Data {
        let avail = inboundAvailable
        let n = min(avail, max(1, maxLength))
        if inboundOffset == 0 && n == inbound.count {
            let out = inbound
            inbound = Data()
            return out
        }
        let base = inbound.startIndex + inboundOffset
        let out = Data(inbound[base..<(base + n)])
        inboundOffset += n
        if inboundOffset >= inbound.count {
            inbound = Data()
            inboundOffset = 0
        } else if inboundOffset >= 64 * 1024 && inboundOffset * 2 >= inbound.count {
            inbound = Data(inbound[(inbound.startIndex + inboundOffset)...])
            inboundOffset = 0
        }
        return out
    }

    private func flushWindowUpdatesIfNeeded(force: Bool = false) {
        guard !closed, failed == nil else { return }
        let threshold = force ? 1 : Self.windowUpdateThreshold
        let needConn = pendingConnWindowUpdate >= threshold
        let needStream = pendingStreamWindowUpdate >= threshold
        guard needConn || needStream else { return }
        var batch = Data(capacity: 26)
        if pendingConnWindowUpdate > 0 {
            Self.appendWindowUpdate(streamID: 0, increment: pendingConnWindowUpdate, to: &batch)
            pendingConnWindowUpdate = 0
        }
        if pendingStreamWindowUpdate > 0 {
            Self.appendWindowUpdate(streamID: streamID, increment: pendingStreamWindowUpdate, to: &batch)
            pendingStreamWindowUpdate = 0
        }
        if !batch.isEmpty {
            inner.send(batch) { _ in }
        }
    }

    func cancel() {
        work.async {
            self.stopPingTimer()
            guard !self.closed else { return }
            self.closed = true
            let error = DialerError.transport("gRPC 流已取消")
            let queued = self.drainPendingSends()
            let receive = self.pendingReceive
            self.pendingReceive = nil
            self.inner.cancel()
            for item in queued { item.completion(error) }
            receive?(nil, false, error)
        }
    }

    private func flushSend() {
        guard failed == nil, !closed, !endStreamSent else { return }
        // 把本轮能发出的所有 HTTP/2 DATA 帧合并进单块 outBatch，1 次 inner.send 发出，
        // 同时消除 proto/message/frame 三重中间拷贝与 head.data.removeFirst O(N) 搬移。
        var outBatch = Data()
        var completed: [(Error?) -> Void] = []
        sendLoop: while sendQueueHead < sendQueue.count {
            let item = sendQueue[sendQueueHead]
            let remaining = item.data.count - item.offset
            if remaining <= 0 {
                popSendHead()
                completed.append(item.completion)
                continue
            }
            let avail = min(connWindow, streamWindow)
            let n: Int
            let framePayloadLen: Int
            switch framing {
            case .grpc:
                let maxChunk = max(1, min(maxFrameSize - 10, Self.maxSendChunk))
                var candidate = min(remaining, maxChunk)
                if avail <= 10 {
                    guard avail >= 8 else { break sendLoop }
                    candidate = min(candidate, avail - 7)
                } else {
                    candidate = min(candidate, avail - 10)
                }
                guard candidate > 0 else { break sendLoop }
                let varintLen = Self.varintSize(candidate)
                let protoLen = 1 + varintLen + candidate
                let msgLen = 5 + protoLen
                guard connWindow >= msgLen, streamWindow >= msgLen else { break sendLoop }
                n = candidate
                framePayloadLen = msgLen
                Self.appendFrameHeader(length: msgLen, type: 0x0, flags: 0, streamID: streamID, to: &outBatch)
                outBatch.append(0x00)
                Self.appendUInt32BE(&outBatch, UInt32(protoLen))
                outBatch.append(0x0A)
                Self.appendVarint(&outBatch, candidate)
                let s = item.data.startIndex + item.offset
                outBatch.append(item.data[s..<(s + n)])
            case .raw:
                let maxChunk = max(1, min(maxFrameSize, Self.maxSendChunk))
                let candidate = min(remaining, min(maxChunk, avail))
                guard candidate > 0 else { break sendLoop }
                n = candidate
                framePayloadLen = n
                Self.appendFrameHeader(length: n, type: 0x0, flags: 0, streamID: streamID, to: &outBatch)
                let s = item.data.startIndex + item.offset
                outBatch.append(item.data[s..<(s + n)])
            }
            connWindow -= framePayloadLen
            streamWindow -= framePayloadLen
            if item.offset + n >= item.data.count {
                popSendHead()
                completed.append(item.completion)
            } else {
                sendQueue[sendQueueHead].offset += n
            }
        }
        if sendEof && !hasPendingSends && !endStreamSent {
            endStreamSent = true
            Self.appendFrameHeader(length: 0, type: 0x0, flags: 0x1, streamID: streamID, to: &outBatch)
        }
        if !outBatch.isEmpty {
            inner.send(outBatch) { [weak self] err in
                guard let self, let err else { return }
                self.work.async { self.fail(DialerError.transport("gRPC 发送失败：\(err)")) }
            }
        }
        for cb in completed { cb(nil) }
    }

    // MARK: - ProxyStream 接收

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        work.async {
            if let failed = self.failed { completion(nil, false, failed); return }
            if self.inboundAvailable > 0 {
                let chunk = self.takeInbound(maxLength: maximumLength)
                completion(chunk, false, nil)
                self.pump()
                return
            }
            if self.eof {
                completion(nil, true, nil)
                return
            }
            self.pendingReceive = completion
            self.pendingMaximum = max(1, maximumLength)
            self.pump()
        }
    }

    private func pump() {
        guard !closed, failed == nil, !eof, !reading else { return }
        if pendingReceive == nil && inboundAvailable >= Self.highWatermark { return }
        reading = true
        readMoreIfNeeded()
    }

    /// 先把 raw 里完整的帧解析掉，不够再向连接要数据。
    private func readMoreIfNeeded() {
        parseFrames()
        guard reading, !closed, failed == nil, !eof else { return }
        inner.receive(maximumLength: Self.readChunk) { [weak self] data, isDone, err in
            guard let self else { return }
            self.work.async {
                guard !self.closed, self.failed == nil else { return }
                if let err {
                    self.fail(DialerError.transport("\(err)"))
                    return
                }
                if let data, !data.isEmpty {
                    if self.rawAvailable == 0 {
                        self.raw = data
                        self.rawOffset = 0
                    } else {
                        self.raw.append(data)
                    }
                    self.readMoreIfNeeded()
                    return
                }
                if isDone {
                    self.eof = true
                    self.reading = false
                    self.finishReceive()
                } else {
                    self.readMoreIfNeeded()
                }
            }
        }
    }

    private func parseFrames() {
        while true {
            guard !closed, failed == nil, !eof else {
                reading = false
                return
            }
            let avail = rawAvailable
            guard avail >= 9 else {
                flushWindowUpdatesIfNeeded(force: pendingConnWindowUpdate >= 64 * 1024)
                return
            }
            let start = raw.startIndex + rawOffset
            let length = Int(raw[start]) << 16 | Int(raw[start + 1]) << 8 | Int(raw[start + 2])
            let type = raw[start + 3]
            let flags = raw[start + 4]
            let stream = (UInt32(raw[start + 5] & 0x7f) << 24)
                | (UInt32(raw[start + 6]) << 16)
                | (UInt32(raw[start + 7]) << 8)
                | UInt32(raw[start + 8])
            guard length <= 16 * 1024 * 1024 else {
                fail(DialerError.transport("gRPC 帧过大：\(length)"))
                return
            }
            guard avail >= 9 + length else {
                flushWindowUpdatesIfNeeded(force: pendingConnWindowUpdate >= 64 * 1024)
                return
            }
            let payload = raw[(start + 9)..<(start + 9 + length)]
            rawOffset += 9 + length
            if rawOffset >= raw.count {
                raw = Data()
                rawOffset = 0
            } else if rawOffset >= 64 * 1024 && rawOffset * 2 >= raw.count {
                raw = Data(raw[(raw.startIndex + rawOffset)...])
                rawOffset = 0
            }
            handleFrame(type: type, flags: flags, stream: stream,
                        length: length, payload: payload)
            if failed != nil || eof {
                reading = false
                return
            }
            if pendingReceive == nil && inboundAvailable >= Self.highWatermark {
                flushWindowUpdatesIfNeeded(force: pendingConnWindowUpdate >= 64 * 1024)
                reading = false
                return
            }
        }
    }

    private func handleFrame(type: UInt8, flags: UInt8, stream: UInt32,
                             length: Int, payload: Data) {
        lastInboundAt = Date()
        switch type {
        case 0x0:   // DATA
            if length > 0 {
                pendingConnWindowUpdate += length
                pendingStreamWindowUpdate += length
                flushWindowUpdatesIfNeeded()
            }
            var body = payload
            if flags & 0x8 != 0, !body.isEmpty {   // PADDED
                let padLength = Int(body[body.startIndex])
                if padLength + 1 <= body.count {
                    body = Data(body.dropFirst().dropLast(padLength))
                }
            }
            switch framing {
            case .grpc:
                appendGRPCMessages(body)
            case .raw:
                if inboundAvailable == 0 {
                    inbound = body
                    inboundOffset = 0
                } else {
                    inbound.append(body)
                }
                deliver()
            }
            if flags & 0x1 != 0 {   // END_STREAM
                finishReceive()
            }
        case 0x1:   // HEADERS：首个响应头校验 :status；END_STREAM 仅结束读侧
            if !responseHeadersSeen {
                responseHeadersSeen = true
                if let status = Self.extractStatus(fromHeadersPayload: payload, flags: flags),
                   status != "200" {
                    fail(DialerError.transport("HTTP/2 响应状态码非 200：\(status)"))
                    return
                }
            }
            if flags & 0x1 != 0 {
                finishReceive()
            }
        case 0x3:   // RST_STREAM
            fail(DialerError.transport("gRPC 流被重置"))
        case 0x4:   // SETTINGS
            if flags & 0x1 == 0 {
                applySettings(payload)
                sendFrame(type: 0x4, flags: 0x1, streamID: 0, payload: Data())
            }
        case 0x6:   // PING：对端 ACK 我们发出的健康检查，未 ACK 的照常回 ACK
            if flags & 0x1 != 0 {
                if let outstanding = pingOutstanding, outstanding.payload == payload {
                    pingOutstanding = nil
                }
            } else {
                sendFrame(type: 0x6, flags: 0x1, streamID: 0, payload: payload)
            }
        case 0x7:   // GOAWAY
            fail(DialerError.transport("gRPC 连接被服务端关闭"))
        case 0x8:   // WINDOW_UPDATE
            if payload.count >= 4 {
                let increment = Int(UInt32(payload[payload.startIndex] & 0x7f) << 24
                    | UInt32(payload[payload.startIndex + 1]) << 16
                    | UInt32(payload[payload.startIndex + 2]) << 8
                    | UInt32(payload[payload.startIndex + 3]))
                if stream == 0 {
                    connWindow += increment
                } else if stream == streamID {
                    streamWindow += increment
                }
                flushSend()
            }
        default:    // PRIORITY / CONTINUATION / 未知：忽略
            break
        }
    }

    private func applySettings(_ payload: Data) {
        var index = payload.startIndex
        while index + 6 <= payload.endIndex {
            let id = UInt16(payload[index]) << 8 | UInt16(payload[index + 1])
            let value = UInt32(payload[index + 2]) << 24
                | UInt32(payload[index + 3]) << 16
                | UInt32(payload[index + 4]) << 8
                | UInt32(payload[index + 5])
            switch id {
            case 4:   // INITIAL_WINDOW_SIZE
                let newValue = Int(value)
                streamWindow += newValue - peerInitialWindow
                peerInitialWindow = newValue
            case 5:   // MAX_FRAME_SIZE
                maxFrameSize = max(16384, Int(value))
            default:
                break
            }
            index += 6
        }
        flushSend()
    }

    private func appendGRPCMessages(_ data: Data) {
        if grpcAvailable == 0 {
            grpcBuffer = data
            grpcOffset = 0
        } else {
            grpcBuffer.append(data)
        }
        while grpcAvailable >= 5 {
            let start = grpcBuffer.startIndex + grpcOffset
            let compressed = grpcBuffer[start]
            let length = Int(grpcBuffer[start + 1]) << 24
                | Int(grpcBuffer[start + 2]) << 16
                | Int(grpcBuffer[start + 3]) << 8
                | Int(grpcBuffer[start + 4])
            guard compressed == 0 else {
                fail(DialerError.transport("gRPC 压缩消息不支持"))
                return
            }
            guard length <= 8 * 1024 * 1024 else {
                fail(DialerError.transport("gRPC 消息过大：\(length)"))
                return
            }
            guard grpcAvailable >= 5 + length else { break }
            let bodySlice = grpcBuffer[(start + 5)..<(start + 5 + length)]
            if let hunk = Self.hunkData(bodySlice) {
                if inboundAvailable == 0 {
                    inbound = hunk
                    inboundOffset = 0
                } else {
                    inbound.append(hunk)
                }
            }
            grpcOffset += 5 + length
            if grpcOffset >= grpcBuffer.count {
                grpcBuffer = Data()
                grpcOffset = 0
            } else if grpcOffset >= 64 * 1024 && grpcOffset * 2 >= grpcBuffer.count {
                grpcBuffer = Data(grpcBuffer[(grpcBuffer.startIndex + grpcOffset)...])
                grpcOffset = 0
            }
        }
        deliver()
    }

    /// 解析 protobuf Hunk{ data }（field 1, wire type 2）。
    private static func hunkData(_ body: Data) -> Data? {
        var offset = 0
        var result: Data?
        while offset < body.count {
            guard let tag = readVarint(body, &offset) else { return result }
            let field = tag >> 3
            let wire = tag & 7
            switch wire {
            case 0:
                guard readVarint(body, &offset) != nil else { return result }
            case 1:
                offset += 8
            case 2:
                guard let length = readVarint(body, &offset),
                      length >= 0, length <= body.count - offset else { return result }
                if field == 1 {
                    let start = body.startIndex + offset
                    result = Data(body[start..<(start + length)])
                }
                offset += length
            case 5:
                offset += 4
            default:
                return result
            }
        }
        return result
    }

    /// 从 HTTP/2 响应 HEADERS 帧负载提取 `:status`（RFC 7541 最小解析）。
    static func extractStatus(fromHeadersPayload payload: Data, flags: UInt8) -> String? {
        var offset = 0
        var pad = 0
        if flags & 0x08 != 0 { // PADDED
            guard !payload.isEmpty else { return nil }
            pad = Int(payload[payload.startIndex])
            offset = 1
        }
        if flags & 0x20 != 0 { // PRIORITY
            offset += 5
        }
        guard offset + pad <= payload.count else { return nil }
        let block = payload[(payload.startIndex + offset)..<(payload.endIndex - pad)]
        var idx = block.startIndex
        let end = block.endIndex

        func readInt(prefixBits: Int) -> Int? {
            guard idx < end else { return nil }
            let mask = (1 << prefixBits) - 1
            let first = Int(block[idx]) & mask
            idx = block.index(after: idx)
            if first < mask { return first }
            var val = first
            var shift = 0
            while idx < end {
                let b = Int(block[idx])
                idx = block.index(after: idx)
                val += (b & 0x7f) << shift
                if b & 0x80 == 0 { return val }
                shift += 7
                if shift > 28 { return nil }
            }
            return nil
        }

        func readString() -> (text: String?, isHuffman200: Bool)? {
            guard idx < end else { return nil }
            let huffman = (block[idx] & 0x80) != 0
            guard let len = readInt(prefixBits: 7),
                  block.distance(from: idx, to: end) >= len else { return nil }
            let sliceEnd = block.index(idx, offsetBy: len)
            let raw = Data(block[idx..<sliceEnd])
            idx = sliceEnd
            if !huffman {
                return (String(data: raw, encoding: .utf8), false)
            }
            // RFC 7541 Appendix B: "200" Huffman 编码为 00010 00000 00000 1 = [0x10, 0x01]
            let is200 = (raw.count == 2 && raw[0] == 0x10 && raw[1] == 0x01)
            return (is200 ? "200" : "huffman-non-200", is200)
        }

        let staticStatus: [Int: String] = [
            8: "200", 9: "204", 10: "206", 11: "304",
            12: "400", 13: "404", 14: "500",
        ]

        while idx < end {
            let b = block[idx]
            if b & 0x80 != 0 {
                // Indexed Header Field
                guard let index = readInt(prefixBits: 7) else { return nil }
                if let s = staticStatus[index] { return s }
            } else if b & 0x40 != 0 {
                // Literal Header Field with Incremental Indexing
                guard let nameIdx = readInt(prefixBits: 6) else { return nil }
                let isStatus: Bool
                if nameIdx == 0 {
                    guard let name = readString() else { return nil }
                    isStatus = (name.text == ":status")
                } else {
                    isStatus = (8...14).contains(nameIdx)
                }
                guard let val = readString() else { return nil }
                if isStatus { return val.text }
            } else if b & 0x20 != 0 {
                // Dynamic Table Size Update
                guard readInt(prefixBits: 5) != nil else { return nil }
            } else {
                // Literal Header Field without Indexing / Never Indexed
                guard let nameIdx = readInt(prefixBits: 4) else { return nil }
                let isStatus: Bool
                if nameIdx == 0 {
                    guard let name = readString() else { return nil }
                    isStatus = (name.text == ":status")
                } else {
                    isStatus = (8...14).contains(nameIdx)
                }
                guard let val = readString() else { return nil }
                if isStatus { return val.text }
            }
        }
        return nil
    }

    private static func appendVarint(_ data: inout Data, _ value: Int) {
        var v = UInt64(value)
        repeat {
            var byte = UInt8(v & 0x7f)
            v >>= 7
            if v != 0 { byte |= 0x80 }
            data.append(byte)
        } while v != 0
    }

    private static func readVarint(_ data: Data, _ offset: inout Int) -> Int? {
        var result: UInt64 = 0
        var shift = 0
        while offset < data.count {
            let byte = data[data.startIndex + offset]
            offset += 1
            if shift > 63 || (shift == 63 && byte > 0x01) { return nil }
            result |= UInt64(byte & 0x7f) << shift
            if byte & 0x80 == 0 { return Int(exactly: result) }
            shift += 7
        }
        return nil
    }

    private func finishReceive() {
        if framing == .grpc, grpcAvailable > 0 {
            fail(DialerError.transport("gRPC 消息被截断"))
            return
        }
        eof = true
        stopPingTimer()
        deliver()
    }

    private func deliver() {
        guard let completion = pendingReceive else { return }
        if inboundAvailable > 0 {
            let chunk = takeInbound(maxLength: pendingMaximum)
            pendingReceive = nil
            completion(chunk, false, nil)
        } else if eof {
            pendingReceive = nil
            completion(nil, true, nil)
        }
    }

    private func fail(_ error: Error) {
        guard failed == nil, !closed else { return }
        stopPingTimer()
        failed = error
        reading = false
        let pending = pendingReceive
        pendingReceive = nil
        pending?(nil, false, error)
        for item in drainPendingSends() { item.completion(error) }
        onFailure?(error)
    }

    // MARK: - 健康检查（HTTP/2 PING）

    /// 与 mihomo gun 的语义一致：`ping-interval` 秒内没有收到任何数据时才
    /// 发一次 PING；收到 PING ACK 前不再重复发；15 秒内没有 ACK 就断开。
    private func startPingTimer() {
        guard pingTimer == nil else { return }
        let timer = DispatchSource.makeTimerSource(queue: work)
        // 检查粒度：间隔本身较长时也不必每秒唤醒，最多 1 秒一次。
        let tick = min(max(pingInterval, 0.2), 1.0)
        timer.schedule(deadline: .now() + tick, repeating: tick)
        timer.setEventHandler { [weak self] in self?.pingTick() }
        pingTimer = timer
        timer.resume()
    }

    private func stopPingTimer() {
        pingTimer?.cancel()
        pingTimer = nil
        pingOutstanding = nil
    }

    private func pingTick() {
        guard !closed, failed == nil, !eof else {
            stopPingTimer()
            return
        }
        let now = Date()
        if let outstanding = pingOutstanding {
            if now.timeIntervalSince(outstanding.sentAt) >= Self.defaultPingTimeout {
                fail(DialerError.transport(
                    "gRPC 健康检查失败：\(Int(Self.defaultPingTimeout)) 秒内没有收到 PING ACK"))
            }
            return
        }
        guard now.timeIntervalSince(lastInboundAt) >= pingInterval else { return }
        let payload = SSRandom.bytes(8)
        pingOutstanding = (payload, now)
        sendFrame(type: 0x6, flags: 0, streamID: 0, payload: payload)
    }

    // MARK: - 帧

    private func sendFrame(type: UInt8, flags: UInt8, streamID: UInt32, payload: Data) {
        let frame = Self.frame(type: type, flags: flags, streamID: streamID, payload: payload)
        inner.send(frame) { _ in }
    }

    private func sendWindowUpdate(streamID: UInt32, increment: Int) {
        sendFrame(type: 0x8, flags: 0, streamID: streamID,
                  payload: Self.windowUpdatePayload(increment))
    }

    private static func windowUpdate(streamID: UInt32, increment: Int) -> Data {
        frame(type: 0x8, flags: 0, streamID: streamID, payload: windowUpdatePayload(increment))
    }

    private static func windowUpdatePayload(_ increment: Int) -> Data {
        var payload = Data()
        Self.appendUInt32BE(&payload, UInt32(increment) & 0x7fff_ffff)
        return payload
    }

    @inline(__always)
    private static func varintSize(_ value: Int) -> Int {
        var v = UInt64(value)
        var count = 1
        while v >= 0x80 { v >>= 7; count += 1 }
        return count
    }

    @inline(__always)
    private static func appendUInt32BE(_ data: inout Data, _ value: UInt32) {
        var be = value.bigEndian
        withUnsafeBytes(of: &be) { data.append(contentsOf: $0) }
    }

    @inline(__always)
    private static func appendFrameHeader(length: Int, type: UInt8, flags: UInt8,
                                          streamID: UInt32, to out: inout Data) {
        let hdr: (UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8) = (
            UInt8((length >> 16) & 0xff),
            UInt8((length >> 8) & 0xff),
            UInt8(length & 0xff),
            type,
            flags,
            UInt8((streamID >> 24) & 0x7f),
            UInt8((streamID >> 16) & 0xff),
            UInt8((streamID >> 8) & 0xff),
            UInt8(streamID & 0xff)
        )
        withUnsafeBytes(of: hdr) { out.append(contentsOf: $0) }
    }

    @inline(__always)
    private static func appendWindowUpdate(streamID: UInt32, increment: Int, to out: inout Data) {
        appendFrameHeader(length: 4, type: 0x8, flags: 0, streamID: streamID, to: &out)
        appendUInt32BE(&out, UInt32(increment) & 0x7fff_ffff)
    }

    private static func frame(type: UInt8, flags: UInt8, streamID: UInt32,
                              payload: Data) -> Data {
        var out = Data(capacity: 9 + payload.count)
        appendFrameHeader(length: payload.count, type: type, flags: flags, streamID: streamID, to: &out)
        out.append(payload)
        return out
    }
}

/// gRPC 传输：服务名决定 path `/<service>/Tun`（以 `/` 开头时直接当 path，
/// 与 mihomo 的 `ServiceNameToPath` 一致）。
enum GRPCStream {
    static func open(conn: ProxyStream, service: String, host: String, scheme: String,
                     userAgent: String, pingInterval: Int,
                     queue: DispatchQueue,
                     completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        let path = service.hasPrefix("/") ? service : "/\(service)/Tun"
        HTTP2Stream.open(conn: conn, path: path, host: host, scheme: scheme,
                         method: "POST",
                         headers: [("content-type", "application/grpc"),
                                   ("te", "trailers"),
                                   ("user-agent", userAgent)],
                         framing: .grpc, pingInterval: pingInterval,
                         queue: queue, completion: completion)
    }
}

/// v2ray 的 http（h2）传输：POST/PUT 到 path，DATA 是裸字节。
enum H2Stream {
    static func open(conn: ProxyStream, path: String, host: String, scheme: String,
                     queue: DispatchQueue,
                     completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        HTTP2Stream.open(conn: conn, path: path, host: host, scheme: scheme,
                         method: "PUT",
                         headers: [("accept-encoding", "identity")],
                         framing: .raw,
                         pingInterval: 0, queue: queue, completion: completion)
    }
}

struct H2Options {
    let path: String
    let host: String

    static func make(config: [String: String], maps: [String: [String: String]],
                     server: String, sni: String) -> H2Options {
        let options = maps["h2-opts"] ?? [:]
        var path = options["path"] ?? config["h2-path"] ?? ""
        if path.isEmpty { path = "/" }
        if !path.hasPrefix("/") { path = "/" + path }
        // h2-opts.host 在 Clash 里可以是列表（扁平化为逗号分隔字符串），取首个有效 host；
        // 没拿到时用 SNI / 服务器名，行为与 v2ray/mihomo 的 :authority 一致。
        let rawHost = options["host"] ?? config["h2-host"] ?? ""
        var host = rawHost
            .split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .first(where: { !$0.isEmpty }) ?? ""
        if host.isEmpty { host = sni }
        if host.isEmpty { host = server }
        return H2Options(path: path, host: host)
    }
}

/// gRPC 传输的配置。
///
/// 与 mihomo 的 `GrpcOptions` 对齐：服务名、User-Agent、`ping-interval`，以及
/// gun 连接池的 `max-connections` / `min-streams` / `max-streams`。
///
/// ── 连接池语义（mihomo `transport/gun` 为参照，按本仓库的单连接模型补齐）──
///
/// - 只要三个 pool 键里出现任意一个，该节点就走池化路径；全不写则保持原来的
///   「一次拨号 = 一条 H2 连接 + 一条 stream，用完关闭」（默认路径零变化）。
/// - `max-connections`：同一节点（同 target + 同 TLS 形态）允许的底层 H2 连接
///   上限。缺省时：如果只写了 `min-streams`，默认 1；如果写了 `max-streams`，
///   默认不限（0），由 `max-streams` 控制何时开新连接。
/// - `max-streams`：一条连接上「允许同时存在」的 stream 数。least-loaded 连接
///   的并发 stream 数达到该值时优先开新连接（受 `max-connections` 限制）。
/// - `min-streams`：连接利用率下限。least-loaded 连接的并发 stream 数低于该值
///   时优先复用它，而不是新开连接（即「一条连接至少要压到 min-streams 条流
///   才值得再开一条」）。这比 mihomo 的预热 stream 语义更保守，但真实生效、
///   可观测（见 scripts/run-grpc-pool-selftest.sh）。
/// - 到达 `max-connections` 后不再建新连接，也不会无限建连；此时 least-loaded
///   连接继续接受 stream（可能超过 max-streams），与 mihomo 的 fallback 一致。
/// - 连接空闲（无 stream）60 秒后关闭；连接失败/对端关闭时从池中摘除，在途
///   stream 全部明确失败；后续拨号按需重建（不自动无限重连）。
struct GRPCOptions {
    let service: String
    let userAgent: String
    /// 秒；0 表示不做健康检查。
    let pingInterval: Int
    /// 是否配置了 gun 连接池参数（任意一个出现即为 true）。
    let poolingRequested: Bool
    /// max-connections；0 表示不限（由 max-streams 控制）。
    let maxConnections: Int
    let minStreams: Int
    /// max-streams；0 表示不按 stream 数触发新连接。
    let maxStreams: Int
    /// 非 nil 表示配置非法，节点必须被拒绝。
    let rejection: String?

    /// 池身份里需要区分的「连接级」参数：服务名/path 与 :authority 是每条
    /// stream 自己的头，可以共享连接；但 UA/限流参数不同就不共享。
    var poolSignature: String {
        "svc=\(service)|ua=\(userAgent)|maxc=\(maxConnections)"
            + "|mins=\(minStreams)|maxs=\(maxStreams)|ping=\(pingInterval)"
    }

    static func make(config: [String: String],
                     maps: [String: [String: String]]) -> GRPCOptions {
        let grpc = maps["grpc-opts"] ?? [:]

        var service = config["grpc-service-name"] ?? config["serviceName"]
            ?? grpc["grpc-service-name"] ?? ""
        service = service.trimmingCharacters(in: .whitespaces)
        if service.isEmpty { service = "GunService" }

        var userAgent = grpc["grpc-user-agent"] ?? config["grpc-user-agent"] ?? ""
        if userAgent.isEmpty { userAgent = "grpc-swift/1.0" }

        var rejection: String?
        var pingInterval = 0
        let pingText = (grpc["ping-interval"] ?? config["ping-interval"] ?? "")
            .trimmingCharacters(in: .whitespaces)
        if !pingText.isEmpty {
            guard let value = Int(pingText), value >= 0 else {
                rejection = "grpc ping-interval 不是非负整数：\(pingText)"
                return GRPCOptions(service: service, userAgent: userAgent,
                                   pingInterval: 0, poolingRequested: false,
                                   maxConnections: 0, minStreams: 0, maxStreams: 0,
                                   rejection: rejection)
            }
            pingInterval = value
        }

        // pool 参数：区分「没写」与「写了 0」，0 对 max-connections/max-streams
        // 没有意义（>=1），显式写 0 按非法处理，避免用户以为「0=不限」。
        func parse(_ key: String) -> (present: Bool, value: Int?, error: String?) {
            let text = (grpc[key] ?? config[key] ?? "")
                .trimmingCharacters(in: .whitespaces)
            guard !text.isEmpty else { return (false, nil, nil) }
            guard let value = Int(text) else {
                return (true, nil, "grpc \(key) 不是整数：\(text)")
            }
            return (true, value, nil)
        }
        let maxConn = parse("max-connections")
        let minStreams = parse("min-streams")
        let maxStreams = parse("max-streams")
        let anyPoolKey = maxConn.present || minStreams.present || maxStreams.present

        var maxConnections = 0
        var minStreamCount = 0
        var maxStreamCount = 0
        var poolingRequested = false
        if anyPoolKey {
            if let error = maxConn.error ?? minStreams.error ?? maxStreams.error {
                rejection = error
            } else {
                if let value = maxConn.value {
                    if value < 0 { rejection = "grpc max-connections 不能为负：\(value)" }
                    else { maxConnections = value }
                }
                if rejection == nil, let value = minStreams.value {
                    if value < 0 { rejection = "grpc min-streams 不能为负：\(value)" }
                    else { minStreamCount = value }
                }
                if rejection == nil, let value = maxStreams.value {
                    if value < 0 { rejection = "grpc max-streams 不能为负：\(value)" }
                    else { maxStreamCount = value }
                }
                if rejection == nil {
                    poolingRequested = maxConnections > 0 || minStreamCount > 0 || maxStreamCount > 0
                    if poolingRequested, maxConnections == 0, maxStreamCount == 0 {
                        // 只写了 min-streams > 0：默认 1 条连接，避免放开连接上限。
                        maxConnections = 1
                    }
                    if maxStreamCount > 0, minStreamCount > maxStreamCount {
                        rejection = "grpc min-streams=\(minStreamCount) 不能大于"
                            + " max-streams=\(maxStreamCount)"
                    }
                }
            }
        }

        return GRPCOptions(service: service, userAgent: userAgent,
                           pingInterval: pingInterval,
                           poolingRequested: poolingRequested,
                           maxConnections: maxConnections,
                           minStreams: minStreamCount,
                           maxStreams: maxStreamCount,
                           rejection: rejection)
    }
}

/// 一条底层连接的建连工厂（节点级：server/port/TLS 形态固定）。
///
/// 池只负责「什么时候复用、什么时候再开一条」，真正怎么建连仍由各协议
/// 自己的连接代码决定（系统 TLS / BoringTLS / 明文 h2c 都走这里）。
final class GRPCBaseFactory: @unchecked Sendable {
    /// 连接级身份。相同 key 的工厂才允许共享连接（含 TLS 形态差异）。
    let key: String
    let open: @Sendable (DispatchQueue,
                         @escaping @Sendable (Result<ProxyStream, Error>) -> Void) -> Void

    init(key: String,
         open: @escaping @Sendable (DispatchQueue,
                                    @escaping @Sendable
                                    (Result<ProxyStream, Error>) -> Void) -> Void) {
        self.key = key
        self.open = open
    }
}

// MARK: - gun 连接池（多 stream 复用一条 HTTP/2 连接）

/// 把回调装进 `@unchecked Sendable` 盒子：ProxyStream 的 completion 闭包
/// 不是 Sendable，而池/连接的串行队列要求 @Sendable 闭包。
private final class TransportBox<T>: @unchecked Sendable {
    let value: T
    init(_ value: T) { self.value = value }
}

/// 一条 H2 连接上的代理 stream（`HTTP2Stream` 的多路复用版本）。
///
/// 与 `HTTP2Stream` 的区别：连接级状态机（SETTINGS/PING/WINDOW_UPDATE/GOAWAY）
/// 在 `GRPCPoolConnection` 里，这里只负责本 stream 的 HEADERS/DATA 收发。
/// 生命周期由连接持有，连接失败时统一失败。
final class GRPCStreamPooled: ProxyStream, @unchecked Sendable {
    private let streamID: UInt32
    private weak var connection: GRPCPoolConnection?
    let callerQueue: DispatchQueue

    struct PooledSend {
        let data: Data
        var offset: Int = 0
        let completion: (Error?) -> Void
    }

    // 以下状态只在 connection.queue 上访问（全部 O(1) 游标，消除 removeFirst O(N) memmove）
    var inbound = Data()
    var inboundOffset = 0
    var grpcBuffer = Data()
    var grpcOffset = 0
    var pendingWindowUpdate = 0
    var pendingReceive: ((Data?, Bool, Error?) -> Void)?
    var pendingMaximum = 0
    var eof = false
    var failure: Error?
    var closed = false
    var sendEof = false
    var endStreamSent = false
    var writeFinished = false
    var responseHeadersSeen = false
    var sendWindow = 65535
    var sendQueue: [PooledSend] = []
    var sendQueueHead = 0
    var onFailureStorage: ((Error) -> Void)?
    private let failureHandlerLock = NSLock()

    var inboundAvailable: Int { inbound.count - inboundOffset }
    var grpcAvailable: Int { grpcBuffer.count - grpcOffset }
    var hasPendingSends: Bool { sendQueueHead < sendQueue.count }

    var onFailure: ((Error) -> Void)? {
        get { failureHandlerLock.withLock { onFailureStorage } }
        set { failureHandlerLock.withLock { onFailureStorage = newValue } }
    }

    init(streamID: UInt32, connection: GRPCPoolConnection,
         callerQueue: DispatchQueue, initialWindow: Int) {
        self.streamID = streamID
        self.connection = connection
        self.callerQueue = callerQueue
        self.sendWindow = initialWindow
    }

    func popSendHead() {
        sendQueueHead += 1
        if sendQueueHead >= sendQueue.count {
            sendQueue.removeAll(keepingCapacity: true)
            sendQueueHead = 0
        } else if sendQueueHead >= 64 && sendQueueHead * 2 >= sendQueue.count {
            sendQueue.removeFirst(sendQueueHead)
            sendQueueHead = 0
        }
    }

    func drainPendingSends() -> [PooledSend] {
        guard sendQueueHead < sendQueue.count else {
            sendQueue.removeAll()
            sendQueueHead = 0
            return []
        }
        let rem = Array(sendQueue[sendQueueHead...])
        sendQueue.removeAll()
        sendQueueHead = 0
        return rem
    }

    private func takeInbound(maxLength: Int) -> Data {
        let avail = inboundAvailable
        let n = min(avail, max(1, maxLength))
        if inboundOffset == 0 && n == inbound.count {
            let out = inbound
            inbound = Data()
            return out
        }
        let base = inbound.startIndex + inboundOffset
        let out = Data(inbound[base..<(base + n)])
        inboundOffset += n
        if inboundOffset >= inbound.count {
            inbound = Data()
            inboundOffset = 0
        } else if inboundOffset >= 64 * 1024 && inboundOffset * 2 >= inbound.count {
            inbound = Data(inbound[(inbound.startIndex + inboundOffset)...])
            inboundOffset = 0
        }
        return out
    }

    // MARK: - ProxyStream（调用方线程 → 连接串行队列）

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        let box = TransportBox(completion)
        guard let connection else { box.value(closedError()); return }
        connection.enqueue { [weak self] in
            guard let self else {
                box.value(DialerError.transport("gRPC stream 已释放")); return
            }
            if let failure = self.failure { box.value(failure); return }
            if self.closed || self.sendEof {
                box.value(DialerError.transport("gRPC 流已关闭")); return
            }
            guard !data.isEmpty else { box.value(nil); return }
            self.sendQueue.append(PooledSend(data: data, completion: box.value))
            connection.flushStream(self)
        }
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        let box = TransportBox(completion)
        guard let connection else { box.value(nil, false, closedError()); return }
        connection.enqueue { [weak self] in
            guard let self else {
                box.value(nil, false, DialerError.transport("gRPC stream 已释放")); return
            }
            if let failure = self.failure { box.value(nil, false, failure); return }
            if self.inboundAvailable > 0 {
                let chunk = self.takeInbound(maxLength: maximumLength)
                box.value(chunk, false, nil)
                return
            }
            if self.eof { box.value(nil, true, nil); return }
            self.pendingReceive = box.value
            self.pendingMaximum = maximumLength
        }
    }

    func finishSend() {
        guard let connection else { return }
        connection.enqueue { [weak self] in
            guard let self, self.failure == nil, !self.closed else { return }
            if self.sendEof { return }
            self.sendEof = true
            connection.flushStream(self)
        }
    }

    func cancel() {
        guard let connection else { return }
        connection.enqueue { [weak self] in
            guard let self, !self.closed else { return }
            self.closed = true
            let error = DialerError.transport("gRPC 流已取消")
            let pending = self.pendingReceive
            self.pendingReceive = nil
            let queued = self.drainPendingSends()
            let queue = self.callerQueue
            connection.cancelStream(self)
            queue.async {
                pending?(nil, false, error)
                for item in queued { item.completion(error) }
            }
        }
    }

    // MARK: - 连接调用的内部接口（均在 connection.queue 上）

    var id: UInt32 { streamID }

    func deliver(_ data: Data) {
        if grpcAvailable == 0 {
            grpcBuffer = data
            grpcOffset = 0
        } else {
            grpcBuffer.append(data)
        }
        while grpcAvailable >= 5 {
            let start = grpcBuffer.startIndex + grpcOffset
            let compressed = grpcBuffer[start]
            let length = Int(grpcBuffer[start + 1]) << 24
                | Int(grpcBuffer[start + 2]) << 16
                | Int(grpcBuffer[start + 3]) << 8
                | Int(grpcBuffer[start + 4])
            guard compressed == 0 else {
                fail(DialerError.transport("gRPC 压缩消息不支持"))
                return
            }
            guard length <= 8 * 1024 * 1024 else {
                fail(DialerError.transport("gRPC 消息过大：\(length)"))
                return
            }
            guard grpcAvailable >= 5 + length else { break }
            let bodySlice = grpcBuffer[(start + 5)..<(start + 5 + length)]
            if let hunk = Self.hunkData(bodySlice) {
                if inboundAvailable == 0 {
                    inbound = hunk
                    inboundOffset = 0
                } else {
                    inbound.append(hunk)
                }
            }
            grpcOffset += 5 + length
            if grpcOffset >= grpcBuffer.count {
                grpcBuffer = Data()
                grpcOffset = 0
            } else if grpcOffset >= 64 * 1024 && grpcOffset * 2 >= grpcBuffer.count {
                grpcBuffer = Data(grpcBuffer[(grpcBuffer.startIndex + grpcOffset)...])
                grpcOffset = 0
            }
        }
        deliverToReader()
    }

    func remoteEnd() {
        guard !eof, !closed else { return }
        if grpcAvailable > 0 {
            fail(DialerError.transport("gRPC 消息被截断"))
            return
        }
        eof = true
        deliverToReader()
    }

    func fail(_ error: Error) {
        guard failure == nil, !closed else { return }
        failure = error
        let pending = pendingReceive
        pendingReceive = nil
        let queued = drainPendingSends()
        let handler = onFailure
        let queue = callerQueue
        queue.async {
            pending?(nil, false, error)
            for item in queued { item.completion(error) }
            handler?(error)
        }
    }

    private func deliverToReader() {
        guard let completion = pendingReceive else { return }
        if inboundAvailable > 0 {
            let chunk = takeInbound(maxLength: pendingMaximum)
            pendingReceive = nil
            let queue = callerQueue
            queue.async { completion(chunk, false, nil) }
        } else if eof {
            pendingReceive = nil
            let queue = callerQueue
            queue.async { completion(nil, true, nil) }
        }
    }

    private func closedError() -> Error {
        DialerError.transport("gRPC 连接已关闭")
    }

    /// 解析 protobuf Hunk{ data }（field 1, wire type 2）。
    static func hunkData(_ body: Data) -> Data? {
        var offset = 0
        var result: Data?
        while offset < body.count {
            guard let tag = readVarint(body, &offset) else { return result }
            let field = tag >> 3
            let wire = tag & 7
            switch wire {
            case 0:
                guard readVarint(body, &offset) != nil else { return result }
            case 1:
                offset += 8
            case 2:
                guard let length = readVarint(body, &offset),
                      length >= 0, length <= body.count - offset else { return result }
                if field == 1 {
                    let start = body.startIndex + offset
                    result = Data(body[start..<(start + length)])
                }
                offset += length
            case 5:
                offset += 4
            default:
                return result
            }
        }
        return result
    }

    private static func readVarint(_ data: Data, _ offset: inout Int) -> Int? {
        var result: UInt64 = 0
        var shift = 0
        while offset < data.count {
            let byte = data[data.startIndex + offset]
            offset += 1
            if shift > 63 || (shift == 63 && byte > 0x01) { return nil }
            result |= UInt64(byte & 0x7f) << shift
            if byte & 0x80 == 0 { return Int(exactly: result) }
            shift += 7
        }
        return nil
    }
}

/// 一条可复用的 HTTP/2 连接（gun 的 transport）。
///
/// 连接级状态（SETTINGS/PING/连接窗口/GOAWAY）在这里；每条代理连接对应一条
/// stream。所有状态只在内部串行队列上访问，对外方法一律 `enqueue`。
final class GRPCPoolConnection: @unchecked Sendable {
    let host: String
    let scheme: String
    private let userAgent: String
    private let inner: ProxyStream
    private let queue: DispatchQueue
    private let pingInterval: TimeInterval

    private var streams: [UInt32: GRPCStreamPooled] = [:]
    private var nextStreamID: UInt32 = 1
    private var connSendWindow = 65535
    private var peerInitialWindow = 65535
    private var maxFrameSize = 16384
    private var raw = Data()
    private var rawOffset = 0
    private var pendingConnWindowUpdate = 0
    private var reading = false
    private var closed = false
    private var failed: Error?

    private var pingTimer: DispatchSourceTimer?
    private var pingOutstanding: (payload: Data, sentAt: Date)?
    private var lastInboundAt = Date()
    private static let defaultPingTimeout: TimeInterval = 15

    private let activeLock = NSLock()
    private var activeStorage = 0
    /// 空闲起始时间（池用来判断是否关闭空闲连接），由池在 active 归零时设置。
    var idleSince: Date?

    /// 连接关闭（含失败）时回调一次，池据此清理。
    var onClose: ((GRPCPoolConnection, Error?) -> Void)?
    /// 活跃 stream 数变化时回调，池据此调度排队请求。
    var onActiveChanged: ((GRPCPoolConnection) -> Void)?

    var activeStreams: Int {
        activeLock.lock(); defer { activeLock.unlock() }
        return activeStorage
    }

    var isClosed: Bool {
        activeLock.lock(); defer { activeLock.unlock() }
        return closedStorage
    }
    private var closedStorage = false

    init(inner: ProxyStream, host: String, scheme: String, userAgent: String,
         pingInterval: Int, label: String) {
        self.inner = inner
        self.host = host
        self.scheme = scheme
        self.userAgent = userAgent
        self.pingInterval = TimeInterval(max(0, pingInterval))
        self.queue = DispatchQueue(label: label)
        inner.onFailure = { [weak self] error in
            guard let self else { return }
            self.enqueue { self.failConnection(DialerError.transport("\(error)")) }
        }
    }

    /// 发 HTTP/2 preface + SETTINGS + 连接窗口更新，然后开始读。
    func start() {
        var initial = Data("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".utf8)
        initial.append(Self.frame(type: 0x4, flags: 0, streamID: 0,
                                  payload: Self.settingsPayload()))
        initial.append(Self.windowUpdate(streamID: 0,
                                         increment: Self.connectionWindowIncrement))
        inner.send(initial) { [weak self] error in
            guard let self else { return }
            if let error {
                self.enqueue { self.failConnection(DialerError.transport("HTTP/2 握手发送失败：\(error)")) }
                return
            }
            self.enqueue {
                if self.pingInterval > 0 { self.startPingTimer() }
                self.readMore()
            }
        }
    }

    func enqueue(_ block: @escaping @Sendable () -> Void) {
        queue.async(execute: block)
    }

    // MARK: - stream 管理

    func openStream(callerQueue: DispatchQueue,
                    completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        enqueue { [weak self] in
            guard let self else {
                callerQueue.async { completion(.failure(DialerError.transport("gRPC 连接已释放"))) }
                return
            }
            if let failed = self.failed {
                callerQueue.async { completion(.failure(failed)) }
                return
            }
            if self.closed {
                callerQueue.async { completion(.failure(DialerError.transport("gRPC 连接已关闭"))) }
                return
            }
            let id = self.nextStreamID
            self.nextStreamID += 2
            let stream = GRPCStreamPooled(streamID: id, connection: self,
                                          callerQueue: callerQueue,
                                          initialWindow: self.peerInitialWindow)
            self.streams[id] = stream
            self.updateActive(1)
            let headers: [(String, String)] = [
                (":method", "POST"),
                (":scheme", self.scheme),
                (":path", self.path),
                (":authority", self.host),
                ("content-type", "application/grpc"),
                ("te", "trailers"),
                ("user-agent", self.userAgent),
            ]
            self.writeFrame(type: 0x1, flags: 0x4, streamID: id,
                            payload: Self.headerBlock(headers))
            callerQueue.async { completion(.success(stream)) }
        }
    }

    /// 每条 stream 的 :path，由池在创建连接时统一设定（同节点的 service 固定）。
    var path: String = "/GunService/Tun"

    private var rawAvailable: Int { raw.count - rawOffset }

    private func flushWindowUpdatesIfNeeded(stream: GRPCStreamPooled?, force: Bool = false) {
        guard !closed, failed == nil else { return }
        let threshold = force ? 1 : Self.windowUpdateThreshold
        let needConn = pendingConnWindowUpdate >= threshold
        let needStream = (stream?.pendingWindowUpdate ?? 0) >= threshold
        guard needConn || needStream else { return }
        var batch = Data(capacity: 26)
        if pendingConnWindowUpdate > 0 {
            Self.appendWindowUpdate(streamID: 0, increment: pendingConnWindowUpdate, to: &batch)
            pendingConnWindowUpdate = 0
        }
        if let stream, stream.pendingWindowUpdate > 0 {
            Self.appendWindowUpdate(streamID: stream.id, increment: stream.pendingWindowUpdate, to: &batch)
            stream.pendingWindowUpdate = 0
        }
        if !batch.isEmpty {
            inner.send(batch) { [weak self] error in
                guard let self, let error else { return }
                self.enqueue { self.failConnection(DialerError.transport("HTTP/2 发送失败：\(error)")) }
            }
        }
    }

    private func flushPendingWindowUpdatesEndOfBatch() {
        guard !closed, failed == nil else { return }
        var batch = Data()
        if pendingConnWindowUpdate >= 64 * 1024 {
            Self.appendWindowUpdate(streamID: 0, increment: pendingConnWindowUpdate, to: &batch)
            pendingConnWindowUpdate = 0
        }
        for stream in streams.values where stream.pendingWindowUpdate >= 64 * 1024 {
            Self.appendWindowUpdate(streamID: stream.id, increment: stream.pendingWindowUpdate, to: &batch)
            stream.pendingWindowUpdate = 0
        }
        if !batch.isEmpty {
            inner.send(batch) { [weak self] error in
                guard let self, let error else { return }
                self.enqueue { self.failConnection(DialerError.transport("HTTP/2 发送失败：\(error)")) }
            }
        }
    }

    func flushStream(_ stream: GRPCStreamPooled) {
        guard stream.failure == nil, !stream.closed else { return }
        var outBatch = Data()
        var completed: [(Error?) -> Void] = []
        while stream.sendQueueHead < stream.sendQueue.count, !stream.endStreamSent {
            let item = stream.sendQueue[stream.sendQueueHead]
            let remaining = item.data.count - item.offset
            if remaining <= 0 {
                stream.popSendHead()
                completed.append(item.completion)
                continue
            }
            let maxChunk = max(1, min(maxFrameSize - 10, Self.maxSendChunk))
            let avail = min(connSendWindow, stream.sendWindow)
            var wanted = min(remaining, maxChunk)
            if avail <= 10 {
                guard avail >= 8 else { break }
                wanted = min(wanted, avail - 7)
            } else {
                wanted = min(wanted, avail - 10)
            }
            guard wanted > 0 else { break }
            let varintLen = Self.varintSize(wanted)
            let protoLen = 1 + varintLen + wanted
            let msgLen = 5 + protoLen
            guard connSendWindow >= msgLen, stream.sendWindow >= msgLen else { break }
            connSendWindow -= msgLen
            stream.sendWindow -= msgLen
            Self.appendFrameHeader(length: msgLen, type: 0x0, flags: 0, streamID: stream.id, to: &outBatch)
            outBatch.append(0x00)
            Self.appendUInt32BE(&outBatch, UInt32(protoLen))
            outBatch.append(0x0A)
            Self.appendVarint(&outBatch, wanted)
            let s = item.data.startIndex + item.offset
            outBatch.append(item.data[s..<(s + wanted)])
            if item.offset + wanted >= item.data.count {
                stream.popSendHead()
                completed.append(item.completion)
            } else {
                stream.sendQueue[stream.sendQueueHead].offset += wanted
            }
        }
        if stream.sendEof, !stream.hasPendingSends, !stream.endStreamSent {
            stream.endStreamSent = true
            Self.appendFrameHeader(length: 0, type: 0x0, flags: 0x1, streamID: stream.id, to: &outBatch)
        }
        if !outBatch.isEmpty {
            inner.send(outBatch) { [weak self] error in
                guard let self, let error else { return }
                self.enqueue { self.failConnection(DialerError.transport("HTTP/2 发送失败：\(error)")) }
            }
        }
        if !completed.isEmpty {
            stream.callerQueue.async {
                for cb in completed { cb(nil) }
            }
        }
        if stream.endStreamSent, stream.writeFinished == false {
            stream.writeFinished = true
        }
        if stream.endStreamSent && stream.eof {
            removeStream(stream.id)
        }
    }

    func cancelStream(_ stream: GRPCStreamPooled) {
        guard streams[stream.id] != nil else { return }
        var payload = Data()
        Self.appendUInt32BE(&payload, 0x8)  // CANCEL
        writeFrame(type: 0x3, flags: 0, streamID: stream.id, payload: payload)
        removeStream(stream.id)
    }

    func close() {
        enqueue { [weak self] in
            guard let self, !self.closed else { return }
            // GOAWAY 后关底层；空闲连接不需要等对端确认。
            self.writeFrame(type: 0x7, flags: 0, streamID: 0,
                            payload: Self.goawayPayload())
            self.closed = true
            self.setClosed()
            self.stopPingTimer()
            let inner = self.inner
            self.inner.send(Data()) { _ in }  // 保证 GOAWAY 前面的帧已排入发送队列
            DispatchQueue.global().asyncAfter(deadline: .now() + 0.05) {
                inner.cancel()
            }
            self.finishClose(nil)
        }
    }

    private func removeStream(_ id: UInt32) {
        guard let stream = streams.removeValue(forKey: id) else { return }
        updateActive(-1)
        if !stream.closed, stream.failure == nil {
            stream.closed = true
        }
    }

    private func updateActive(_ delta: Int) {
        activeLock.lock()
        activeStorage += delta
        let value = activeStorage
        activeLock.unlock()
        onActiveChanged?(self)
        _ = value
    }

    private func setClosed() {
        activeLock.lock()
        closedStorage = true
        activeLock.unlock()
    }

    // MARK: - 帧读取

    private func readMore() {
        guard !closed, failed == nil else { return }
        reading = true
        parseFrames()
        continueReading()
    }

    /// 解析完当前缓冲后继续向底层要数据（HTTP/2 连接是长读循环）。
    private func continueReading() {
        guard reading, !closed, failed == nil else { reading = false; return }
        inner.receive(maximumLength: Self.readChunk) { [weak self] data, isDone, error in
            guard let self else { return }
            self.enqueue {
                if let error {
                    self.failConnection(DialerError.transport("\(error)"))
                    return
                }
                if let data, !data.isEmpty {
                    if self.rawAvailable == 0 {
                        self.raw = data
                        self.rawOffset = 0
                    } else {
                        self.raw.append(data)
                    }
                    self.parseFrames()
                    self.continueReading()
                    return
                }
                if isDone {
                    self.failConnection(nil)
                } else {
                    self.continueReading()
                }
            }
        }
    }

    private func parseFrames() {
        while true {
            guard !closed, failed == nil else { reading = false; return }
            let avail = rawAvailable
            guard avail >= 9 else {
                flushPendingWindowUpdatesEndOfBatch()
                return
            }
            let start = raw.startIndex + rawOffset
            let length = Int(raw[start]) << 16 | Int(raw[start + 1]) << 8 | Int(raw[start + 2])
            let type = raw[start + 3]
            let flags = raw[start + 4]
            let stream = (UInt32(raw[start + 5] & 0x7f) << 24)
                | (UInt32(raw[start + 6]) << 16)
                | (UInt32(raw[start + 7]) << 8)
                | UInt32(raw[start + 8])
            guard length <= 16 * 1024 * 1024 else {
                failConnection(DialerError.transport("HTTP/2 帧过大：\(length)"))
                return
            }
            guard avail >= 9 + length else {
                flushPendingWindowUpdatesEndOfBatch()
                return
            }
            let payload = raw[(start + 9)..<(start + 9 + length)]
            rawOffset += 9 + length
            if rawOffset >= raw.count {
                raw = Data()
                rawOffset = 0
            } else if rawOffset >= 64 * 1024 && rawOffset * 2 >= raw.count {
                raw = Data(raw[(raw.startIndex + rawOffset)...])
                rawOffset = 0
            }
            handleFrame(type: type, flags: flags, stream: stream,
                        length: length, payload: payload)
            if closed || failed != nil { reading = false; return }
        }
    }

    private func handleFrame(type: UInt8, flags: UInt8, stream: UInt32,
                             length: Int, payload: Data) {
        lastInboundAt = Date()
        switch type {
        case 0x0:   // DATA
            if length > 0 {
                pendingConnWindowUpdate += length
                if let item = streams[stream] {
                    item.pendingWindowUpdate += length
                    flushWindowUpdatesIfNeeded(stream: item)
                } else {
                    flushWindowUpdatesIfNeeded(stream: nil)
                }
            }
            var body = payload
            if flags & 0x8 != 0, !body.isEmpty {   // PADDED
                let padLength = Int(body[body.startIndex])
                if padLength + 1 <= body.count {
                    body = Data(body.dropFirst().dropLast(padLength))
                }
            }
            guard let item = streams[stream] else { return }
            item.deliver(body)
            if flags & 0x1 != 0 {     // END_STREAM：仅结束读侧，双向结束再移除
                item.remoteEnd()
                if item.endStreamSent { removeStream(stream) }
            }
        case 0x1:   // HEADERS：首个响应头校验 :status；END_STREAM 仅结束读侧
            if let item = streams[stream] {
                if !item.responseHeadersSeen {
                    item.responseHeadersSeen = true
                    if let status = HTTP2Stream.extractStatus(fromHeadersPayload: payload, flags: flags),
                       status != "200" {
                        item.fail(DialerError.transport("HTTP/2 响应状态码非 200：\(status)"))
                        removeStream(stream)
                        return
                    }
                }
                if flags & 0x1 != 0 {
                    item.remoteEnd()
                    if item.endStreamSent { removeStream(stream) }
                }
            }
        case 0x3:   // RST_STREAM
            if let item = streams[stream] {
                item.fail(DialerError.transport("gRPC 流被重置"))
                removeStream(stream)
            }
        case 0x4:   // SETTINGS
            if flags & 0x1 == 0 {
                applySettings(payload)
                writeFrame(type: 0x4, flags: 0x1, streamID: 0, payload: Data())
            }
        case 0x6:   // PING
            if flags & 0x1 != 0 {
                if let outstanding = pingOutstanding, outstanding.payload == payload {
                    pingOutstanding = nil
                }
            } else {
                writeFrame(type: 0x6, flags: 0x1, streamID: 0, payload: payload)
            }
        case 0x7:   // GOAWAY
            failConnection(DialerError.transport("gRPC 连接被服务端关闭"))
        case 0x8:   // WINDOW_UPDATE
            if payload.count >= 4 {
                let increment = Int(UInt32(payload[payload.startIndex] & 0x7f) << 24
                    | UInt32(payload[payload.startIndex + 1]) << 16
                    | UInt32(payload[payload.startIndex + 2]) << 8
                    | UInt32(payload[payload.startIndex + 3]))
                if stream == 0 {
                    connSendWindow += increment
                } else if let item = streams[stream] {
                    item.sendWindow += increment
                }
                for item in streams.values { flushStream(item) }
            }
        default:
            break
        }
    }

    private func applySettings(_ payload: Data) {
        var index = payload.startIndex
        while index + 6 <= payload.endIndex {
            let id = UInt16(payload[index]) << 8 | UInt16(payload[index + 1])
            let value = UInt32(payload[index + 2]) << 24
                | UInt32(payload[index + 3]) << 16
                | UInt32(payload[index + 4]) << 8
                | UInt32(payload[index + 5])
            switch id {
            case 4:   // INITIAL_WINDOW_SIZE
                let newValue = Int(value)
                let delta = newValue - peerInitialWindow
                peerInitialWindow = newValue
                for item in streams.values { item.sendWindow += delta }
            case 5:   // MAX_FRAME_SIZE
                maxFrameSize = max(16384, Int(value))
            default:
                break
            }
            index += 6
        }
        for item in streams.values { flushStream(item) }
    }

    // MARK: - 失败 / 关闭

    private func failConnection(_ error: Error?) {
        guard failed == nil, !closed else { return }
        failed = error ?? DialerError.transport("gRPC 连接被对端关闭")
        reading = false
        stopPingTimer()
        setClosed()
        let items = streams
        streams.removeAll()
        activeLock.lock()
        activeStorage = 0
        activeLock.unlock()
        for (_, stream) in items {
            stream.fail(failed ?? DialerError.transport("gRPC 连接已关闭"))
        }
        finishClose(failed)
    }

    private func finishClose(_ error: Error?) {
        inner.cancel()
        onClose?(self, error)
        onClose = nil
    }

    // MARK: - PING（健康检查）

    private func startPingTimer() {
        guard pingTimer == nil else { return }
        let timer = DispatchSource.makeTimerSource(queue: queue)
        let tick = min(max(pingInterval, 0.2), 1.0)
        timer.schedule(deadline: .now() + tick, repeating: tick)
        timer.setEventHandler { [weak self] in self?.pingTick() }
        pingTimer = timer
        timer.resume()
    }

    private func stopPingTimer() {
        pingTimer?.cancel()
        pingTimer = nil
        pingOutstanding = nil
    }

    private func pingTick() {
        guard !closed, failed == nil else { stopPingTimer(); return }
        let now = Date()
        if let outstanding = pingOutstanding {
            if now.timeIntervalSince(outstanding.sentAt) >= Self.defaultPingTimeout {
                failConnection(DialerError.transport(
                    "gRPC 健康检查失败：\(Int(Self.defaultPingTimeout)) 秒内没有收到 PING ACK"))
            }
            return
        }
        guard now.timeIntervalSince(lastInboundAt) >= pingInterval else { return }
        let payload = SSRandom.bytes(8)
        pingOutstanding = (payload, now)
        writeFrame(type: 0x6, flags: 0, streamID: 0, payload: payload)
    }

    // MARK: - 发帧

    private func writeFrame(type: UInt8, flags: UInt8, streamID: UInt32, payload: Data) {
        guard !closed else { return }
        let frame = Self.frame(type: type, flags: flags, streamID: streamID, payload: payload)
        inner.send(frame) { [weak self] error in
            guard let self, let error else { return }
            self.enqueue { self.failConnection(DialerError.transport("HTTP/2 发送失败：\(error)")) }
        }
    }

    static func headerBlock(_ fields: [(String, String)]) -> Data {
        var payload = Data()
        for (name, value) in fields {
            payload.append(0x00)
            HTTP2Stream.appendHPACKString(name, to: &payload)
            HTTP2Stream.appendHPACKString(value, to: &payload)
        }
        return payload
    }

    private static func settingsPayload() -> Data {
        var payload = Data()
        payload.append(contentsOf: [0, 4])
        appendUInt32BE(&payload, streamInitialWindow)
        payload.append(contentsOf: [0, 2])
        appendUInt32BE(&payload, 0)
        return payload
    }

    static func goawayPayload() -> Data {
        var payload = Data()
        appendUInt32BE(&payload, 0x7fff_ffff)
        appendUInt32BE(&payload, 0)
        return payload
    }

    private static func windowUpdate(streamID: UInt32, increment: Int) -> Data {
        frame(type: 0x8, flags: 0, streamID: streamID,
              payload: windowUpdatePayload(increment))
    }

    private static func windowUpdatePayload(_ increment: Int) -> Data {
        var payload = Data()
        appendUInt32BE(&payload, UInt32(increment) & 0x7fff_ffff)
        return payload
    }

    @inline(__always)
    private static func varintSize(_ value: Int) -> Int {
        var v = UInt64(value)
        var count = 1
        while v >= 0x80 { v >>= 7; count += 1 }
        return count
    }

    private static func appendVarint(_ data: inout Data, _ value: Int) {
        var v = UInt64(value)
        repeat {
            var byte = UInt8(v & 0x7f)
            v >>= 7
            if v != 0 { byte |= 0x80 }
            data.append(byte)
        } while v != 0
    }

    @inline(__always)
    private static func appendUInt32BE(_ data: inout Data, _ value: UInt32) {
        var be = value.bigEndian
        withUnsafeBytes(of: &be) { data.append(contentsOf: $0) }
    }

    @inline(__always)
    private static func appendFrameHeader(length: Int, type: UInt8, flags: UInt8,
                                          streamID: UInt32, to out: inout Data) {
        let hdr: (UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8) = (
            UInt8((length >> 16) & 0xff),
            UInt8((length >> 8) & 0xff),
            UInt8(length & 0xff),
            type,
            flags,
            UInt8((streamID >> 24) & 0x7f),
            UInt8((streamID >> 16) & 0xff),
            UInt8((streamID >> 8) & 0xff),
            UInt8(streamID & 0xff)
        )
        withUnsafeBytes(of: hdr) { out.append(contentsOf: $0) }
    }

    @inline(__always)
    private static func appendWindowUpdate(streamID: UInt32, increment: Int, to out: inout Data) {
        appendFrameHeader(length: 4, type: 0x8, flags: 0, streamID: streamID, to: &out)
        appendUInt32BE(&out, UInt32(increment) & 0x7fff_ffff)
    }

    private static func frame(type: UInt8, flags: UInt8, streamID: UInt32,
                              payload: Data) -> Data {
        var out = Data(capacity: 9 + payload.count)
        appendFrameHeader(length: payload.count, type: type, flags: flags, streamID: streamID, to: &out)
        out.append(payload)
        return out
    }

    private static let maxSendChunk = 16000
    private static let readChunk = 256 * 1024
    private static let streamInitialWindow: UInt32 = 4 * 1024 * 1024
    private static let connectionWindowIncrement = 8 * 1024 * 1024
    private static let windowUpdateThreshold = 256 * 1024
}

/// 一个节点的 gun 连接池。
///
/// 池只做调度：选一条 least-loaded 连接复用，或按限流参数/工厂新建连接。
/// 重连不在池内自动进行——建连失败只失败当前请求，后续拨号再试。
final class GRPCPool: @unchecked Sendable {
    private let queue = DispatchQueue(label: "grpc.pool")
    private let factory: GRPCBaseFactory
    private let path: String
    private let host: String
    private let scheme: String
    private let userAgent: String
    private let pingInterval: Int
    private let maxConnections: Int
    private let minStreams: Int
    private let maxStreams: Int

    private var connections: [GRPCPoolConnection] = []
    private var creating = 0
    private var pending: [(queue: DispatchQueue,
                           completion: @Sendable (Result<ProxyStream, Error>) -> Void)] = []
    private var pendingHead = 0
    private var closed = false
    private var connSeq = 0
    private var idleTimer: DispatchSourceTimer?
    private static let idleTimeout: TimeInterval = 60
    private static let idleTick: TimeInterval = 5

    init(factory: GRPCBaseFactory, service: String, host: String, scheme: String,
         userAgent: String, pingInterval: Int, maxConnections: Int,
         minStreams: Int, maxStreams: Int) {
        self.factory = factory
        self.path = service.hasPrefix("/") ? service : "/\(service)/Tun"
        self.host = host
        self.scheme = scheme
        self.userAgent = userAgent
        self.pingInterval = pingInterval
        self.maxConnections = maxConnections
        self.minStreams = minStreams
        self.maxStreams = maxStreams
    }

    func openStream(callerQueue: DispatchQueue,
                    completion: @escaping @Sendable
                    (Result<ProxyStream, Error>) -> Void) {
        queue.async {
            if self.closed {
                callerQueue.async {
                    completion(.failure(DialerError.transport("gRPC 连接池已关闭")))
                }
                return
            }
            self.pending.append((callerQueue, completion))
            self.pump()
        }
    }

    func close() {
        queue.async {
            guard !self.closed else { return }
            self.closed = true
            self.idleTimer?.cancel()
            self.idleTimer = nil
            let waiting = self.pendingHead < self.pending.count
                ? Array(self.pending[self.pendingHead...])
                : []
            self.pending = []
            self.pendingHead = 0
            for item in waiting {
                item.queue.async {
                    item.completion(.failure(DialerError.transport("gRPC 连接池已关闭")))
                }
            }
            let conns = self.connections
            self.connections = []
            for conn in conns { conn.close() }
        }
    }

    private func popPending() -> (queue: DispatchQueue, completion: @Sendable (Result<ProxyStream, Error>) -> Void) {
        let request = pending[pendingHead]
        pendingHead += 1
        if pendingHead == pending.count {
            pending.removeAll(keepingCapacity: true)
            pendingHead = 0
        } else if pendingHead >= 64 && pendingHead * 2 >= pending.count {
            pending.removeFirst(pendingHead)
            pendingHead = 0
        }
        return request
    }

    // MARK: - 调度

    private func pump() {
        guard !closed else { return }
        while pendingHead < pending.count {
            let alive = connections.filter { !$0.isClosed }
            let poolFull = maxConnections > 0 && (alive.count + creating) >= maxConnections
            if let best = alive.min(by: { $0.activeStreams < $1.activeStreams }) {
                let reuse = best.activeStreams == 0
                    || (minStreams > 0 && best.activeStreams < minStreams)
                    || poolFull
                    || (maxStreams > 0 && best.activeStreams < maxStreams)
                if reuse {
                    let request = popPending()
                    best.idleSince = nil
                    best.openStream(callerQueue: request.queue, completion: request.completion)
                    continue
                }
            } else if poolFull {
                // 连接还在建（creating 已占满额度）：等建连完成后 pump。
                return
            }
            // 需要新连接。
            let request = popPending()
            creating += 1
            factory.open(connectionQueue()) { [weak self] result in
                guard let self else { return }
                self.queue.async {
                    self.creating -= 1
                    switch result {
                    case .failure(let error):
                        request.queue.async { request.completion(.failure(error)) }
                    case .success(let base):
                        guard !self.closed else {
                            base.cancel()
                            let err = DialerError.transport("gRPC 连接池已关闭")
                            request.queue.async { request.completion(.failure(err)) }
                            return
                        }
                        self.connSeq += 1
                        let conn = GRPCPoolConnection(
                            inner: base, host: self.host, scheme: self.scheme,
                            userAgent: self.userAgent,
                            pingInterval: self.pingInterval,
                            label: "grpc.pool.conn.\(self.connSeq)")
                        conn.path = self.path
                        conn.onClose = { [weak self] closedConn, _ in
                            guard let self else { return }
                            self.queue.async {
                                self.connections.removeAll { $0 === closedConn }
                                self.pump()
                            }
                        }
                        conn.onActiveChanged = { [weak self] changed in
                            guard let self else { return }
                            self.queue.async {
                                if changed.activeStreams == 0 {
                                    changed.idleSince = Date()
                                    self.ensureIdleTimer()
                                } else {
                                    changed.idleSince = nil
                                }
                                self.pump()
                            }
                        }
                        self.connections.append(conn)
                        conn.start()
                        conn.idleSince = nil
                        conn.openStream(callerQueue: request.queue,
                                        completion: request.completion)
                    }
                    self.pump()
                }
            }
        }
        updateIdleTimer()
    }

    private func connectionQueue() -> DispatchQueue {
        queue
    }

    private func ensureIdleTimer() {
        guard idleTimer == nil, !closed else { return }
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + Self.idleTick, repeating: Self.idleTick)
        timer.setEventHandler { [weak self] in self?.checkIdle() }
        idleTimer = timer
        timer.resume()
    }

    private func updateIdleTimer() {
        if !connections.isEmpty { ensureIdleTimer() }
    }

    private func checkIdle() {
        guard !closed else { return }
        let now = Date()
        var expired: [GRPCPoolConnection] = []
        for conn in connections
        where conn.activeStreams == 0 {
            if conn.idleSince == nil { conn.idleSince = now }
            if let since = conn.idleSince,
               now.timeIntervalSince(since) >= Self.idleTimeout {
                expired.append(conn)
            }
        }
        for conn in expired {
            connections.removeAll { $0 === conn }
            conn.close()
        }
        if connections.isEmpty {
            idleTimer?.cancel()
            idleTimer = nil
        }
    }
}
