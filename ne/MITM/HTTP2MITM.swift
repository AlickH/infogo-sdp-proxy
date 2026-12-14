import Foundation
import Darwin

/// MITM 的 HTTP/2 服务端（下游是 h2，上游仍走 HTTP/1.1）。
///
/// ## 为什么上游不也做 h2
///
/// 验证 / 改写 / 抓包的所有语义都收敛在 `HTTP1Engine`（规则、URL 改写、
/// Map Local、body 抓取、事务记录）。上游保持 HTTP/1.1 就只需要在**下游**
/// 说 h2，把每个 stream 翻译成一次干净的单事务请求；上游多路复用留到
/// 后续，不影响客户端体验。
///
/// ```text
/// 客户端 ──h2(TLS)──▶ HTTP2MITM ──按 stream──▶ HTTP1Engine ──▶ 上游 TLS(h1)
/// ```
///
/// ## 复用
///
/// 帧层自己实现（`HTTP2Client` 是 CONNECT 隧道语义，不适用于请求/响应）；
/// HPACK 直接复用同模块的 `HPACKDecoder` / `HPACKEncoder`（含 Huffman 解码）。
///
/// ## 边界
///
/// - 不做服务端推送、优先级（收到 PRIORITY 忽略）、h2c；
/// - 请求 trailers 只落事务字段不转发上游；响应 trailers 提取后以 trailing
///   HEADERS（END_STREAM）补发给下游；
/// - 每个 stream 各建一条上游连接（不做上游多路复用）。
enum HTTP2MITM {
    // MARK: - 入口

    @discardableResult
    static func run(client: HTTP1Engine.Stream,
                    pipeline: MITMHTTPPipeline,
                    defaultHost: String,
                    defaultPort: UInt16,
                    log: @escaping @Sendable (String) -> Void) async -> Bool {
        let connection = H2ServerConnection(client: client, pipeline: pipeline,
                                            defaultHost: defaultHost,
                                            defaultPort: defaultPort, log: log)
        return await connection.run()
    }
}

/// `NSLock.lock()` 在 async 上下文不可用；这里提供同步作用域版本。
private extension NSLock {
    func withH2Lock<T>(_ body: () -> T) -> T {
        lock(); defer { unlock() }
        return body()
    }
}

// MARK: - 帧层小工具

enum H2FrameType {
    static let data: UInt8 = 0x0
    static let headers: UInt8 = 0x1
    static let priority: UInt8 = 0x2
    static let rstStream: UInt8 = 0x3
    static let settings: UInt8 = 0x4
    static let ping: UInt8 = 0x6
    static let goAway: UInt8 = 0x7
    static let windowUpdate: UInt8 = 0x8
    static let continuation: UInt8 = 0x9
}

enum H2Flags {
    static let endStream: UInt8 = 0x1
    static let ack: UInt8 = 0x1
    static let endHeaders: UInt8 = 0x4
    static let padded: UInt8 = 0x8
    static let priority: UInt8 = 0x20
}

enum H2SettingsID {
    static let headerTableSize: UInt16 = 0x1
    static let initialWindowSize: UInt16 = 0x4
    static let maxConcurrentStreams: UInt16 = 0x3
    static let maxFrameSize: UInt16 = 0x5
}

enum H2Frame {
    static func make(type: UInt8, flags: UInt8, streamID: UInt32,
                     payload: Data) -> Data {
        var out = Data(capacity: 9 + payload.count)
        let length = UInt32(payload.count)
        out.append(UInt8((length >> 16) & 0xff))
        out.append(UInt8((length >> 8) & 0xff))
        out.append(UInt8(length & 0xff))
        out.append(type)
        out.append(flags)
        out.append(UInt8((streamID >> 24) & 0x7f))
        out.append(UInt8((streamID >> 16) & 0xff))
        out.append(UInt8((streamID >> 8) & 0xff))
        out.append(UInt8(streamID & 0xff))
        out.append(payload)
        return out
    }

    static func settings(_ entries: [(UInt16, UInt32)]) -> Data {
        var payload = Data()
        for (identifier, value) in entries {
            payload.append(UInt8((identifier >> 8) & 0xff))
            payload.append(UInt8(identifier & 0xff))
            payload.append(UInt8((value >> 24) & 0xff))
            payload.append(UInt8((value >> 16) & 0xff))
            payload.append(UInt8((value >> 8) & 0xff))
            payload.append(UInt8(value & 0xff))
        }
        return make(type: H2FrameType.settings, flags: 0, streamID: 0,
                    payload: payload)
    }

    static func windowUpdate(streamID: UInt32, increment: UInt32) -> Data {
        var payload = Data()
        payload.append(UInt8((increment >> 24) & 0x7f))
        payload.append(UInt8((increment >> 16) & 0xff))
        payload.append(UInt8((increment >> 8) & 0xff))
        payload.append(UInt8(increment & 0xff))
        return make(type: H2FrameType.windowUpdate, flags: 0,
                    streamID: streamID, payload: payload)
    }

    static func rstStream(streamID: UInt32, code: UInt32) -> Data {
        var payload = Data()
        payload.append(UInt8((code >> 24) & 0xff))
        payload.append(UInt8((code >> 16) & 0xff))
        payload.append(UInt8((code >> 8) & 0xff))
        payload.append(UInt8(code & 0xff))
        return make(type: H2FrameType.rstStream, flags: 0,
                    streamID: streamID, payload: payload)
    }

    static func pingAck(_ payload: Data) -> Data {
        make(type: H2FrameType.ping, flags: H2Flags.ack, streamID: 0,
             payload: payload)
    }

    static func goAway(lastStreamID: UInt32, code: UInt32) -> Data {
        var payload = Data()
        payload.append(UInt8((lastStreamID >> 24) & 0x7f))
        payload.append(UInt8((lastStreamID >> 16) & 0xff))
        payload.append(UInt8((lastStreamID >> 8) & 0xff))
        payload.append(UInt8(lastStreamID & 0xff))
        payload.append(UInt8((code >> 24) & 0xff))
        payload.append(UInt8((code >> 16) & 0xff))
        payload.append(UInt8((code >> 8) & 0xff))
        payload.append(UInt8(code & 0xff))
        return make(type: H2FrameType.goAway, flags: 0, streamID: 0,
                    payload: payload)
    }
}

// MARK: - 连接

/// 串行化同一条 HTTP/2 连接的帧发送，防止并发 stream Task 交错帧字节流触发 PROTOCOL_ERROR。
private actor H2FrameWriter {
    private let send: @Sendable (Data) async throws -> Void
    private var closed = false

    init(send: @escaping @Sendable (Data) async throws -> Void) {
        self.send = send
    }

    func write(_ frame: Data) async {
        guard !closed else { return }
        do {
            try await send(frame)
        } catch {
            closed = true
        }
    }

    func close() {
        closed = true
    }
}

/// h2 服务端连接：读帧、维护 HPACK 与流表、把每个 stream 交给 HTTP1Engine。
final class H2ServerConnection: @unchecked Sendable {
    private let client: HTTP1Engine.Stream
    private let frameWriter: H2FrameWriter
    private let pipeline: MITMHTTPPipeline
    private let defaultHost: String
    private let defaultPort: UInt16
    private let log: @Sendable (String) -> Void

    private let stateLock = NSLock()
    private let connectionID = UUID()
    private var streams: [UInt32: H2ServerStream] = [:]
    private var nextSequence = 0
    private var lastStreamID: UInt32 = 0
    private var connectionSendWindow = 65_535
    private var peerInitialWindow = 65_535
    private var peerMaxFrameSize = 16_384
    private var windowEpoch: UInt64 = 0
    private var windowWaiters: [UInt32: CheckedContinuation<Void, Never>] = [:]
    private var closed = false
    private var peerGoAwayLastStreamID: UInt32?
    private var hpackDecoder = HPACKDecoder()

    private static let preface = Data("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".utf8)
    /// 单条 h2 stream 接收窗口（2 MiB）：流式转发请求体并按实际消费归还 WINDOW_UPDATE，
    /// 无请求体总大小上限，同时将单流在途缓冲封顶在 2 MiB 以保护 NE 内存。
    private static let localInitialWindow: UInt32 = 2 * 1024 * 1024
    /// 连接级接收窗口（4 MiB）：RFC 7540 默认 65535B，握手时主动扩容避免多流上传受阻。
    private static let localConnectionWindow: UInt32 = 4 * 1024 * 1024

    init(client: HTTP1Engine.Stream, pipeline: MITMHTTPPipeline,
         defaultHost: String, defaultPort: UInt16,
         log: @escaping @Sendable (String) -> Void) {
        self.client = client
        self.frameWriter = H2FrameWriter(send: client.send)
        self.pipeline = pipeline
        self.defaultHost = defaultHost
        self.defaultPort = defaultPort
        self.log = log
    }

    var isClosed: Bool {
        stateLock.withH2Lock { closed }
    }

    private static let localMaxFrameSize = 16_384
    private static let maxHeaderBlockBytes = 64 * 1024
    private static let maxConcurrentStreams = 64

    func run() async -> Bool {
        let result = await runLoop()
        let (active, waiters) = stateLock.withH2Lock { () -> ([UInt32: H2ServerStream], [CheckedContinuation<Void, Never>]) in
            closed = true
            windowEpoch &+= 1
            let snapshot = streams
            streams.removeAll()
            let pending = Array(windowWaiters.values)
            windowWaiters.removeAll()
            return (snapshot, pending)
        }
        for continuation in waiters { continuation.resume() }
        for stream in active.values { stream.cancel() }
        // 同步等待 frameWriter 关闭并取消 client，确保返回给调用方 close(clientFD) 前无在途 SSL_write。
        await frameWriter.close()
        client.cancel()
        return result
    }

    private func runLoop() async -> Bool {
        // 服务端 SETTINGS（单流窗口 + 并发流上限）与连接级初始 WINDOW_UPDATE。
        await write(H2Frame.settings([
            (H2SettingsID.initialWindowSize, Self.localInitialWindow),
            (H2SettingsID.maxConcurrentStreams, UInt32(Self.maxConcurrentStreams)),
        ]))
        if Self.localConnectionWindow > 65_535 {
            await write(H2Frame.windowUpdate(streamID: 0,
                                             increment: Self.localConnectionWindow - 65_535))
        }

        var buffer = Data()
        var bufferOffset = 0
        var prefaceChecked = false
        var pendingHeaderBlock = Data()
        var pendingHeaderStream: UInt32 = 0
        var pendingHeaderEndStream = false
        var pendingHeaderMalformed = false
        var seenAnyFrame = false

        @inline(__always)
        func compactBufferIfNeeded() {
            let unread = buffer.count - bufferOffset
            if unread == 0 {
                buffer.removeAll(keepingCapacity: buffer.count <= 64 * 1024)
                bufferOffset = 0
            } else if bufferOffset >= 64 * 1024 && bufferOffset * 2 >= buffer.count {
                buffer = Data(buffer[(buffer.startIndex + bufferOffset)...])
                bufferOffset = 0
            }
        }

        while true {
            if !prefaceChecked {
                while buffer.count - bufferOffset < Self.preface.count {
                    guard let data = try? await client.receive(16 * 1024) else {
                        return true
                    }
                    if buffer.count == bufferOffset {
                        buffer = data
                        bufferOffset = 0
                    } else {
                        buffer.append(data)
                    }
                }
                let pStart = buffer.startIndex + bufferOffset
                guard buffer[pStart..<(pStart + Self.preface.count)] == Self.preface else {
                    log("h2 预置字符串不匹配")
                    return false
                }
                bufferOffset += Self.preface.count
                prefaceChecked = true
            }
            // 至少要有 9 字节帧头才能继续解析（O(1) 游标推进，零 `[UInt8]` 头分配与 O(N) removeFirst）
            while buffer.count - bufferOffset >= 9 {
                let header: (length: Int, type: UInt8, flags: UInt8, streamID: UInt32) = buffer.withUnsafeBytes { raw in
                    let base = bufferOffset
                    let len = (Int(raw[base]) << 16) | (Int(raw[base + 1]) << 8) | Int(raw[base + 2])
                    let t = raw[base + 3]
                    let f = raw[base + 4]
                    let sid = (UInt32(raw[base + 5] & 0x7f) << 24)
                        | (UInt32(raw[base + 6]) << 16)
                        | (UInt32(raw[base + 7]) << 8)
                        | UInt32(raw[base + 8])
                    return (len, t, f, sid)
                }
                let length = header.length
                if length > Self.localMaxFrameSize {
                    log("h2 帧长度 \(length) 超出本地 MAX_FRAME_SIZE(\(Self.localMaxFrameSize))，按 FRAME_SIZE_ERROR 关闭连接")
                    await write(H2Frame.goAway(lastStreamID: lastStreamIDValue(), code: 0x6))
                    return false
                }
                guard buffer.count - bufferOffset >= 9 + length else { break }
                let type = header.type
                let flags = header.flags
                let streamID = header.streamID
                let payloadStart = buffer.startIndex + bufferOffset + 9
                let payload = Data(buffer[payloadStart..<(payloadStart + length)])
                bufferOffset += 9 + length
                compactBufferIfNeeded()

                if pendingHeaderStream != 0 && type != H2FrameType.continuation {
                    log("h2 头部块被帧类型 \(type) 打断 stream=\(pendingHeaderStream)，按 PROTOCOL_ERROR 关闭连接")
                    await write(H2Frame.goAway(lastStreamID: lastStreamIDValue(), code: 0x1))
                    return false
                }
                if !seenAnyFrame {
                    seenAnyFrame = true
                    if type != H2FrameType.settings {
                        log("h2 首帧不是 SETTINGS（type=\(type)），按 PROTOCOL_ERROR 关闭连接")
                        await write(H2Frame.goAway(lastStreamID: lastStreamIDValue(), code: 0x1))
                        return false
                    }
                }

                switch type {
                case H2FrameType.settings:
                    if streamID != 0 {
                        log("h2 SETTINGS 流号非 0（stream=\(streamID)），按 PROTOCOL_ERROR 关闭连接")
                        await write(H2Frame.goAway(lastStreamID: lastStreamIDValue(), code: 0x1))
                        return false
                    }
                    if ((flags & H2Flags.ack)) != 0 {
                        if !payload.isEmpty {
                            log("h2 SETTINGS ACK 带载荷，按 FRAME_SIZE_ERROR 关闭连接")
                            await write(H2Frame.goAway(lastStreamID: lastStreamIDValue(), code: 0x6))
                            return false
                        }
                    } else {
                        if payload.count % 6 != 0 {
                            log("h2 SETTINGS 载荷长度非 6 的倍数，按 FRAME_SIZE_ERROR 关闭连接")
                            await write(H2Frame.goAway(lastStreamID: lastStreamIDValue(), code: 0x6))
                            return false
                        }
                        guard applyPeerSettings(payload) else {
                            await write(H2Frame.goAway(lastStreamID: lastStreamIDValue(), code: 0x1))
                            return false
                        }
                        await write(H2Frame.make(type: H2FrameType.settings,
                                                 flags: H2Flags.ack,
                                                 streamID: 0, payload: Data()))
                    }
                case H2FrameType.ping:
                    if streamID != 0 {
                        log("h2 PING 流号非 0（stream=\(streamID)），按 PROTOCOL_ERROR 关闭连接")
                        await write(H2Frame.goAway(lastStreamID: lastStreamIDValue(), code: 0x1))
                        return false
                    }
                    if payload.count != 8 {
                        log("h2 PING 长度 \(payload.count) 非 8，按 FRAME_SIZE_ERROR 关闭连接")
                        await write(H2Frame.goAway(lastStreamID: lastStreamIDValue(), code: 0x6))
                        return false
                    }
                    if ((flags & H2Flags.ack)) == 0 {
                        await write(H2Frame.pingAck(payload))
                    }
                case H2FrameType.headers:
                    if streamID == 0 || streamID % 2 == 0 {
                        log("h2 HEADERS 流号非法（stream=\(streamID)），按 PROTOCOL_ERROR 关闭连接")
                        await write(H2Frame.goAway(lastStreamID: lastStreamIDValue(), code: 0x1))
                        return false
                    }
                    let parsed = parseHeadersPayload(payload, flags: flags)
                    if parsed.malformed {
                        if parsed.endHeaders {
                            log("h2 HEADERS 填充/优先级结构非法 stream=\(streamID)，RST_STREAM")
                            if existingStream(streamID) != nil {
                                await streamFailed(streamID: streamID, code: 0x1)
                            } else {
                                await write(H2Frame.rstStream(streamID: streamID, code: 0x1))
                            }
                            pendingHeaderStream = 0
                            pendingHeaderMalformed = false
                            pendingHeaderBlock.removeAll()
                        } else {
                            pendingHeaderStream = streamID
                            pendingHeaderEndStream = (flags & H2Flags.endStream) != 0
                            pendingHeaderMalformed = true
                            pendingHeaderBlock.removeAll()
                        }
                        continue
                    }
                    pendingHeaderMalformed = false
                    if parsed.block.isEmpty && parsed.endHeaders {
                        pendingHeaderBlock.removeAll()
                    } else {
                        pendingHeaderBlock = parsed.block
                    }
                    pendingHeaderStream = streamID
                    pendingHeaderEndStream = (flags & H2Flags.endStream) != 0
                    if !parsed.endHeaders {
                        continue
                    }
                    if !(await handleHeaders(streamID: streamID,
                                             block: pendingHeaderBlock,
                                             endStream: pendingHeaderEndStream)) {
                        return false
                    }
                    pendingHeaderStream = 0
                    pendingHeaderEndStream = false
                    pendingHeaderBlock.removeAll()
                case H2FrameType.continuation:
                    guard pendingHeaderStream != 0, streamID == pendingHeaderStream else {
                        log("h2 意外的 CONTINUATION 帧 stream=\(streamID)，按 PROTOCOL_ERROR 关闭连接")
                        await write(H2Frame.goAway(lastStreamID: lastStreamIDValue(), code: 0x1))
                        return false
                    }
                    if pendingHeaderMalformed {
                        if (flags & H2Flags.endHeaders) != 0 {
                            let targetStream = pendingHeaderStream
                            pendingHeaderStream = 0
                            pendingHeaderEndStream = false
                            pendingHeaderMalformed = false
                            pendingHeaderBlock.removeAll()
                            await write(H2Frame.rstStream(streamID: targetStream, code: 0x1))
                        }
                        continue
                    }
                    if pendingHeaderBlock.count + payload.count > Self.maxHeaderBlockBytes {
                        log("h2 头部块累计长度超出上限(\(Self.maxHeaderBlockBytes)B) stream=\(pendingHeaderStream)，关闭连接")
                        await write(H2Frame.goAway(lastStreamID: lastStreamIDValue(), code: 0xb))
                        return false
                    }
                    pendingHeaderBlock.append(payload)
                    if (flags & H2Flags.endHeaders) != 0 {
                        let targetStream = pendingHeaderStream
                        let targetEndStream = pendingHeaderEndStream
                        let fullBlock = pendingHeaderBlock
                        pendingHeaderStream = 0
                        pendingHeaderEndStream = false
                        pendingHeaderBlock.removeAll()
                        if !(await handleHeaders(streamID: targetStream,
                                                 block: fullBlock,
                                                 endStream: targetEndStream)) {
                            return false
                        }
                    }
                case H2FrameType.data:
                    if streamID == 0 {
                        log("h2 DATA 流号为 0，按 PROTOCOL_ERROR 关闭连接")
                        await write(H2Frame.goAway(lastStreamID: lastStreamIDValue(), code: 0x1))
                        return false
                    }
                    if existingStream(streamID) == nil && streamID > lastStreamIDValue() {
                        log("h2 DATA 落在 idle 流 stream=\(streamID)，按 PROTOCOL_ERROR 关闭连接")
                        await write(H2Frame.goAway(lastStreamID: lastStreamIDValue(), code: 0x1))
                        return false
                    }
                    if !(await handleData(streamID: streamID, payload: payload,
                                          endStream: (flags & H2Flags.endStream) != 0,
                                          padded: (flags & H2Flags.padded) != 0)) {
                        return false
                    }
                case H2FrameType.windowUpdate:
                    if payload.count != 4 {
                        if streamID == 0 {
                            log("h2 WINDOW_UPDATE 连接级载荷长度非法，按 FRAME_SIZE_ERROR 关闭连接")
                            await write(H2Frame.goAway(lastStreamID: lastStreamIDValue(), code: 0x6))
                            return false
                        }
                        log("h2 WINDOW_UPDATE 载荷长度非法 stream=\(streamID)，RST_STREAM")
                        await write(H2Frame.rstStream(streamID: streamID, code: 0x6))
                        continue
                    }
                    let increment = (UInt32(payload[payload.startIndex]) << 24) & 0x7fffffff
                        | (UInt32(payload[payload.startIndex + 1]) << 16)
                        | (UInt32(payload[payload.startIndex + 2]) << 8)
                        | UInt32(payload[payload.startIndex + 3])
                    if streamID != 0, existingStream(streamID) == nil,
                       streamID > lastStreamIDValue() {
                        log("h2 WINDOW_UPDATE 落在 idle 流 stream=\(streamID)，按 PROTOCOL_ERROR 关闭连接")
                        await write(H2Frame.goAway(lastStreamID: lastStreamIDValue(), code: 0x1))
                        return false
                    }
                    if increment == 0 {
                        if streamID == 0 {
                            log("h2 WINDOW_UPDATE 增量为 0（连接级），按 PROTOCOL_ERROR 关闭连接")
                            await write(H2Frame.goAway(lastStreamID: lastStreamIDValue(), code: 0x1))
                            return false
                        }
                        log("h2 WINDOW_UPDATE 增量为 0 stream=\(streamID)，RST_STREAM")
                        await streamFailed(streamID: streamID, code: 0x1)
                        continue
                    }
                    handleWindowUpdate(streamID: streamID, increment: increment)
                case H2FrameType.rstStream:
                    if streamID == 0 {
                        log("h2 RST_STREAM 流号为 0，按 PROTOCOL_ERROR 关闭连接")
                        await write(H2Frame.goAway(lastStreamID: lastStreamIDValue(), code: 0x1))
                        return false
                    }
                    if payload.count != 4 {
                        log("h2 RST_STREAM 载荷长度非法，按 FRAME_SIZE_ERROR 关闭连接")
                        await write(H2Frame.goAway(lastStreamID: lastStreamIDValue(), code: 0x6))
                        return false
                    }
                    if let stream = takeStream(streamID) {
                        log("h2 stream \(streamID) 被客户端 RST")
                        stream.cancel()
                    }
                case H2FrameType.goAway:
                    guard payload.count >= 8 else {
                        log("h2 GOAWAY 载荷长度非法，按 FRAME_SIZE_ERROR 关闭连接")
                        await write(H2Frame.goAway(lastStreamID: lastStreamIDValue(), code: 0x6))
                        return false
                    }
                    let peerLast = (UInt32(payload[payload.startIndex]) << 24) & 0x7fffffff
                        | (UInt32(payload[payload.startIndex + 1]) << 16)
                        | (UInt32(payload[payload.startIndex + 2]) << 8)
                        | UInt32(payload[payload.startIndex + 3])
                    let exceeding = recordPeerGoAway(peerLast)
                    log("h2 客户端 GOAWAY lastStreamID=\(peerLast)，超出者 \(exceeding.count) 条按 PROTOCOL_ERROR RST")
                    for exceededID in exceeding {
                        await streamFailed(streamID: exceededID, code: 0x1)
                    }
                    if streamsAreEmpty() {
                        return true
                    }
                    // 在飞流收尾后由监视任务取消接收以唤醒本循环；接收点前也会复查。
                    let downstream = client
                    Task { [weak self] in
                        while let self, !Task.isCancelled {
                            if self.streamsAreEmpty() {
                                downstream.cancel()
                                break
                            }
                            try? await Task.sleep(nanoseconds: 50_000_000)
                        }
                    }
                case H2FrameType.priority:
                    if streamID == 0 {
                        log("h2 PRIORITY 流号为 0，按 PROTOCOL_ERROR 关闭连接")
                        await write(H2Frame.goAway(lastStreamID: lastStreamIDValue(), code: 0x1))
                        return false
                    }
                default:
                    log("h2 忽略帧类型 \(type)")
                }
            }

            if peerGoAwayLastStreamIDValue() != nil, streamsAreEmpty() {
                return true
            }
            guard let data = try? await client.receive(64 * 1024) else {
                return true   // 客户端关闭
            }
            if buffer.count == bufferOffset {
                buffer = data
                bufferOffset = 0
            } else {
                buffer.append(data)
            }
        }
    }

    // MARK: - 设置与窗口

    /// 返回 false 表示对端设置违反 RFC 7540 的范围约束，整连接按 PROTOCOL_ERROR 关闭。
    private func applyPeerSettings(_ payload: Data) -> Bool {
        var offset = payload.startIndex
        var waitersToWake: [CheckedContinuation<Void, Never>] = []
        stateLock.lock()
        while offset + 6 <= payload.endIndex {
            let identifier = (UInt16(payload[offset]) << 8) | UInt16(payload[offset + 1])
            let value = (UInt32(payload[offset + 2]) << 24)
                | (UInt32(payload[offset + 3]) << 16)
                | (UInt32(payload[offset + 4]) << 8)
                | UInt32(payload[offset + 5])
            offset += 6
            switch identifier {
            case H2SettingsID.initialWindowSize:
                if value > 0x7fff_ffff {
                    stateLock.unlock()
                    log("h2 INITIAL_WINDOW_SIZE \(value) 超过 2^31-1，按 PROTOCOL_ERROR 关闭连接")
                    return false
                }
                let delta = Int(value) - Int(peerInitialWindow)
                peerInitialWindow = Int(value)
                for stream in streams.values {
                    stream.sendWindow += delta
                }
                if delta > 0 {
                    windowEpoch &+= 1
                    waitersToWake.append(contentsOf: windowWaiters.values)
                    windowWaiters.removeAll(keepingCapacity: true)
                }
            case H2SettingsID.maxFrameSize:
                peerMaxFrameSize = Int(max(16_384, min(value, 16_777_215)))
            default:
                break
            }
        }
        stateLock.unlock()
        for continuation in waitersToWake { continuation.resume() }
        return true
    }

    private func handleWindowUpdate(streamID: UInt32, increment: UInt32) {
        var waitersToWake: [CheckedContinuation<Void, Never>] = []
        stateLock.lock()
        windowEpoch &+= 1
        if streamID == 0 {
            connectionSendWindow += Int(increment)
            waitersToWake.append(contentsOf: windowWaiters.values)
            windowWaiters.removeAll(keepingCapacity: true)
        } else if let stream = streams[streamID] {
            stream.sendWindow += Int(increment)
            if let waiter = windowWaiters.removeValue(forKey: streamID) {
                waitersToWake.append(waiter)
            }
        }
        stateLock.unlock()
        for continuation in waitersToWake { continuation.resume() }
    }

    // MARK: - 请求

    private struct ParsedHeaders {
        var block: Data
        var endHeaders: Bool
        var malformed: Bool = false
    }

    private func parseHeadersPayload(_ payload: Data, flags: UInt8) -> ParsedHeaders {
        let endHeaders = (flags & H2Flags.endHeaders) != 0
        var body = payload
        var padLength = 0
        if (flags & H2Flags.padded) != 0 {
            guard let first = body.first else {
                return ParsedHeaders(block: Data(), endHeaders: endHeaders, malformed: true)
            }
            padLength = Int(first)
            body = body.dropFirst(1)
        }
        // RFC 7540 §6.2：填充长度字节之后先是 5 字节优先级信息，头块在前，填充在尾。
        if (flags & H2Flags.priority) != 0 {
            guard body.count >= 5 else {
                return ParsedHeaders(block: Data(), endHeaders: endHeaders, malformed: true)
            }
            body = body.dropFirst(5)
        }
        if (flags & H2Flags.padded) != 0 {
            guard padLength <= body.count else {
                return ParsedHeaders(block: Data(), endHeaders: endHeaders, malformed: true)
            }
            if padLength > 0 { body = body.dropLast(padLength) }
        }
        return ParsedHeaders(block: Data(body), endHeaders: endHeaders)
    }

    /// 返回 false 表示连接级协议/压缩错误，需立即关闭连接。
    private func handleHeaders(streamID: UInt32, block: Data, endStream: Bool) async -> Bool {
        let decoded: Result<[(String, String)], Error> = stateLock.withH2Lock {
            Result { try hpackDecoder.decode(block) }
        }
        let fields: [(String, String)]
        switch decoded {
        case .success(let value):
            fields = value
        case .failure(let error):
            // RFC 7540 §4.3：HPACK 解码错误会导致动态表失步，必须是连接级 COMPRESSION_ERROR (0x9)。
            log("h2 stream \(streamID) HPACK 解码失败：\(error)，按 COMPRESSION_ERROR 关闭连接")
            await write(H2Frame.goAway(lastStreamID: lastStreamIDValue(), code: 0x9))
            return false
        }

        // 伪头重复或头名大写在 h2 中是流级协议错误，整流 RST，不进引擎。
        var seenPseudo = Set<String>()
        for (name, _) in fields {
            if name.utf8.contains(where: { $0 >= 65 && $0 <= 90 }) {
                log("h2 stream \(streamID) 头名含大写「\(name)」，RST_STREAM")
                if existingStream(streamID) != nil {
                    await streamFailed(streamID: streamID, code: 0x1)
                } else {
                    await write(H2Frame.rstStream(streamID: streamID, code: 0x1))
                }
                return true
            }
            if name.hasPrefix(":"), !seenPseudo.insert(name).inserted {
                log("h2 stream \(streamID) 伪头重复「\(name)」，RST_STREAM")
                if existingStream(streamID) != nil {
                    await streamFailed(streamID: streamID, code: 0x1)
                } else {
                    await write(H2Frame.rstStream(streamID: streamID, code: 0x1))
                }
                return true
            }
        }

        let method = fields.first { $0.0 == ":method" }?.1
        let hasPath = fields.contains { $0.0 == ":path" }
        let hasUpgradeHeader = fields.contains {
            !$0.0.hasPrefix(":") && $0.0.lowercased() == "upgrade"
        }
        if hasUpgradeHeader || (method?.uppercased() == "CONNECT" && !hasPath) {
            log("h2 stream \(streamID) 收到 Upgrade 或无 :path 的 CONNECT，RST_STREAM，不进引擎")
            if existingStream(streamID) != nil {
                await streamFailed(streamID: streamID, code: 0x1)
            } else {
                await write(H2Frame.rstStream(streamID: streamID, code: 0x1))
            }
            return true
        }
        if peerGoAwayLastStreamIDValue() != nil, existingStream(streamID) == nil {
            log("h2 stream \(streamID) 在 GOAWAY 后新开，REFUSED_STREAM")
            await write(H2Frame.rstStream(streamID: streamID, code: 0x7))
            return true
        }
        if existingStream(streamID) == nil {
            let (isReopen, atCapacity) = stateLock.withH2Lock { () -> (Bool, Bool) in
                if streamID <= lastStreamID { return (true, false) }
                if streams.count >= Self.maxConcurrentStreams { return (false, true) }
                return (false, false)
            }
            if isReopen {
                log("h2 stream \(streamID) 重开已关闭流号（last=\(lastStreamIDValue())），按 PROTOCOL_ERROR 关闭连接")
                await write(H2Frame.goAway(lastStreamID: lastStreamIDValue(), code: 0x1))
                return false
            }
            if atCapacity {
                log("h2 并发流数达上限(\(Self.maxConcurrentStreams))，拒绝 stream=\(streamID)")
                await write(H2Frame.rstStream(streamID: streamID, code: 0x7))
                return true
            }
        }

        let stream = streamFor(streamID)
        if stream.isStarted {
            stream.recordTrailers(fields)
            if endStream {
                stream.finishRequestBody()
            }
            return true
        }
        stream.appendHeaders(fields)

        if endStream {
            var declaredLength: Int?
            for (name, value) in fields where name.lowercased() == "content-length" {
                if let parsed = Int(value.trimmingCharacters(in: .whitespaces)), parsed >= 0 {
                    declaredLength = parsed
                    break
                }
            }
            if let declaredLength, declaredLength > 0 {
                log("h2 stream \(streamID) HEADERS 带 END_STREAM 但 Content-Length=\(declaredLength)，RST_STREAM")
                await streamFailed(streamID: streamID, code: 0x1)
                return true
            }
        }

        // h2 的 `Expect: 100-continue`：客户端在等 100 才发 body，必须先回（必须带 END_HEADERS）。
        if !endStream, stream.requestHasExpectContinue() {
            await write(H2Frame.make(type: H2FrameType.headers, flags: H2Flags.endHeaders,
                                     streamID: streamID,
                                     payload: HPACKEncoder.encode([
                                        (":status", "100")])))
        }
        // 收到 HEADERS 后立即流式启动事务（不再等 END_STREAM 攒满内存），
        // 既解除请求体大小上限，也避免双向流 / gRPC 在等待 END_STREAM 时死锁。
        startTransaction(stream: stream, endStream: endStream)
        return true
    }

    /// 返回 false 表示连接级协议错误（如非法 DATA padding），需立即关闭连接。
    private func handleData(streamID: UInt32, payload: Data, endStream: Bool,
                            padded: Bool) async -> Bool {
        let flowBytes = payload.count
        var body = payload
        if padded {
            guard let padLength = body.first, Int(padLength) < body.count else {
                log("h2 DATA padding 长度非法 stream=\(streamID)，按 PROTOCOL_ERROR 关闭连接")
                await write(H2Frame.goAway(lastStreamID: lastStreamIDValue(), code: 0x1))
                return false
            }
            body = body.dropFirst(1).dropLast(Int(padLength))
        }
        // 仅投递给已由 HEADERS 打开的流，避免对已 RST/关闭的流重建僵尸 H2ServerStream。
        guard let stream = existingStream(streamID) else {
            if flowBytes > 0 {
                await returnConnectionWindow(bytes: flowBytes)
            }
            return true
        }
        // 流控窗口不再在收帧时无条件归还，而是由 H2RequestFeeder 在下游 HTTP1Engine
        // 实际消费完该块字节后异步回调归还，形成端到端背压。
        let accepted = stream.enqueueRequestData(Data(body), flowBytes: flowBytes,
                                                 endStream: endStream)
        if !accepted, flowBytes > 0 {
            await returnConnectionWindow(bytes: flowBytes)
        }
        return true
    }

    /// 消费驱动的接收窗口归还（RFC 7540：同时归还 stream 与 stream 0 连接级窗口）。
    func returnReceiveWindow(streamID: UInt32, bytes: Int) async {
        guard bytes > 0, !isClosed else { return }
        let inc = UInt32(min(bytes, 0x7fff_ffff))
        if existingStream(streamID) != nil {
            var combined = Data(capacity: 26)
            combined.append(H2Frame.windowUpdate(streamID: streamID, increment: inc))
            combined.append(H2Frame.windowUpdate(streamID: 0, increment: inc))
            await write(combined)
        } else {
            await write(H2Frame.windowUpdate(streamID: 0, increment: inc))
        }
    }

    /// 仅归还连接级接收窗口（用于已关闭/取消流丢弃的未消费字节，防止 stream 0 窗口泄漏）。
    func returnConnectionWindow(bytes: Int) async {
        guard bytes > 0, !isClosed else { return }
        let inc = UInt32(min(bytes, 0x7fff_ffff))
        await write(H2Frame.windowUpdate(streamID: 0, increment: inc))
    }

    private func existingStream(_ id: UInt32) -> H2ServerStream? {
        stateLock.lock(); defer { stateLock.unlock() }
        return streams[id]
    }

    private func streamFor(_ id: UInt32) -> H2ServerStream {
        stateLock.lock(); defer { stateLock.unlock() }
        if let existing = streams[id] { return existing }
        let stream = H2ServerStream(id: id, connection: self)
        stream.setLogger(log)
        // 流的初始发送窗口必须用**对端 SETTINGS** 里的 INITIAL_WINDOW_SIZE
        // （curl 会设成 1GB），写死 65535 会让大响应在第一窗后卡死。
        stream.sendWindow = peerInitialWindow
        streams[id] = stream
        lastStreamID = max(lastStreamID, id)
        return stream
    }

    private func takeStream(_ id: UInt32) -> H2ServerStream? {
        stateLock.lock(); defer { stateLock.unlock() }
        return streams.removeValue(forKey: id)
    }

    private func nextSequenceNumber() -> Int {
        stateLock.lock(); defer { stateLock.unlock() }
        nextSequence += 1
        return nextSequence
    }

    private func startTransaction(stream: H2ServerStream, endStream: Bool) {
        // 在返回读帧循环前同步建好 feeder 并注入请求头，保证同包后续 DATA 帧严格按序入队。
        guard let clientStream = stream.startEngineClient(defaultHost: defaultHost,
                                                          defaultPort: defaultPort,
                                                          endStream: endStream) else {
            return
        }
        let sequence = nextSequenceNumber()
        var options = pipeline.makeOptions(stream.authority ?? defaultHost,
                                           connectionID, sequence)
        options.streamID = stream.id
        let transactionStore = options.store
        let streamForTransaction = stream
        options.onTransactionBegin = { [weak streamForTransaction] transactionID in
            streamForTransaction?.setTransaction(id: transactionID, store: transactionStore)
        }
        // 事务完成（含 502 / 403 / Map Local 仅调用 cancel 的错误路径）后先确保
        // finishResponse 发完 END_STREAM，再标记 finished 并移除流，避免客户端干等超时。
        let decoded = stream
        Task {
            await HTTP1Engine.run(client: clientStream, options: options,
                                  upstream: pipeline.upstream)
            await decoded.finishResponse()
            decoded.markFinished()
            _ = self.takeStream(stream.id)
        }
    }

    // MARK: - 写给客户端

    func write(_ frame: Data) async {
        if isClosed { return }
        await frameWriter.write(frame)
    }

    /// 给某个 stream 发响应（HEADERS / DATA），超 peerMaxFrameSize 时拆为 CONTINUATION。
    /// `endStream` 只加在首个 HEADERS 帧上（trailing HEADERS 收尾用）。
    func sendResponseHead(streamID: UInt32, headers: [(String, String)],
                          endStream: Bool = false) async {
        let block = HPACKEncoder.encode(headers)
        let maxSize = stateLock.withH2Lock { max(16_384, peerMaxFrameSize) }
        let headFlags: UInt8 = H2Flags.endHeaders | (endStream ? H2Flags.endStream : 0)
        if block.count <= maxSize {
            await write(H2Frame.make(type: H2FrameType.headers, flags: headFlags,
                                     streamID: streamID, payload: block))
            return
        }
        // 合并为单个连续缓冲一次性写入，避免 CONTINUATION 与其它流的帧交错。
        var combined = Data(capacity: block.count + 9 * ((block.count / maxSize) + 1))
        var offset = block.startIndex
        var first = true
        while offset < block.endIndex {
            let end = min(offset + maxSize, block.endIndex)
            let isLast = end == block.endIndex
            let frameType = first ? H2FrameType.headers : H2FrameType.continuation
            var flags: UInt8 = isLast ? H2Flags.endHeaders : 0
            if first && endStream { flags |= H2Flags.endStream }
            combined.append(H2Frame.make(type: frameType, flags: flags,
                                         streamID: streamID,
                                         payload: Data(block[offset..<end])))
            first = false
            offset = end
        }
        await write(combined)
    }

    func reserveSendCapacity(stream: H2ServerStream, desired: Int) -> (allowed: Int, epoch: UInt64) {
        stateLock.lock(); defer { stateLock.unlock() }
        guard !closed else { return (-1, windowEpoch) }
        let allowed = min(desired, stream.sendWindow, connectionSendWindow,
                          peerMaxFrameSize)
        guard allowed > 0 else {
            log("h2 流控阻塞 stream=\(stream.id) want=\(desired) streamWin=\(stream.sendWindow) connWin=\(connectionSendWindow)")
            return (0, windowEpoch)
        }
        stream.sendWindow -= allowed
        connectionSendWindow -= allowed
        return (allowed, windowEpoch)
    }

    func waitForWindow(stream: H2ServerStream, since epoch: UInt64) async {
        await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
            let resumeNow = stateLock.withH2Lock { () -> Bool in
                if closed || stream.isFinished || windowEpoch != epoch
                    || (stream.sendWindow > 0 && connectionSendWindow > 0) {
                    return true
                }
                if let old = windowWaiters.removeValue(forKey: stream.id) {
                    old.resume()
                }
                windowWaiters[stream.id] = continuation
                return false
            }
            if resumeNow { continuation.resume() }
        }
    }

    func wakeWindowWaiter(streamID: UInt32) {
        let waiter = stateLock.withH2Lock { () -> CheckedContinuation<Void, Never>? in
            windowEpoch &+= 1
            return windowWaiters.removeValue(forKey: streamID)
        }
        waiter?.resume()
    }

    func sendData(streamID: UInt32, payload: Data, endStream: Bool) async {
        await write(H2Frame.make(type: H2FrameType.data,
                                 flags: endStream ? H2Flags.endStream : 0,
                                 streamID: streamID, payload: payload))
    }

    func streamFailed(streamID: UInt32, code: UInt32 = 0x2) async {
        let stream = takeStream(streamID)
        guard let stream else { return }
        await write(H2Frame.rstStream(streamID: streamID, code: code))
        stream.cancel()
    }

    private func lastStreamIDValue() -> UInt32 {
        stateLock.withH2Lock { lastStreamID }
    }

    private func peerGoAwayLastStreamIDValue() -> UInt32? {
        stateLock.withH2Lock { peerGoAwayLastStreamID }
    }

    private func streamsAreEmpty() -> Bool {
        stateLock.withH2Lock { streams.isEmpty }
    }

    /// 记录对端 GOAWAY 的 lastStreamID；返回超出该 id 的在飞流（按协议错误 RST）。
    private func recordPeerGoAway(_ last: UInt32) -> [UInt32] {
        stateLock.lock(); defer { stateLock.unlock() }
        peerGoAwayLastStreamID = last
        return streams.keys.filter { $0 > last }
    }
}

// MARK: - 单个 stream

/// 一个 h2 stream 的请求累积与响应输出。
///
/// 响应方向把 `HTTP1Engine` 写出的 **HTTP/1.1 原始字节** 翻译成 h2 帧：
/// 先解析响应头，响应体若是 chunked 就先解帧再发 DATA。
final class H2ServerStream: @unchecked Sendable {
    let id: UInt32
    private var log: (@Sendable (String) -> Void)?
    private weak var connection: H2ServerConnection?
    private let lock = NSLock()
    private var headers: [(String, String)] = []
    private var started = false
    private var finished = false
    private var requestChunked = false
    private var requestBodyEnded = false
    private var declaredRequestLength: Int?
    private var receivedRequestBytes = 0
    private var requestFeeder: H2RequestFeeder?
    private(set) var authority: String?
    private var transactionID: UUID?
    private var transactionStore: TransactionStore?
    private var pendingTrailerNotes: [String] = []
    /// 事务建好前暂存的请求 trailers（与 notes 同批回放）。
    private var pendingRequestTrailers: [HeaderField] = []
    var sendWindow: Int

    /// 响应编码状态（O(1) 读游标 + 阈值压缩，消除 chunked 解帧每块 removeFirst 的 O(N) 搬移）
    private var responseBuffer = Data()
    private var responseOffset = 0
    private var responseEnded = false
    /// 是否已经实际发过 END_STREAM；chunked 终止块与 finishResponse 两条
    /// 路径都可能触发收尾，必须保证只发一次。
    private var endStreamSent = false
    private var responseHeadSent = false
    private var responseChunked = false
    private var chunkState = 0        // 0=size 1=data 2=crlf 3=trailers
    private var chunkRemaining = 0

    private static let crlf = Data([13, 10])
    private static let endOfHeaders = Data([13, 10, 13, 10])
    private static let zeroChunk = Data("0\r\n\r\n".utf8)

    init(id: UInt32, connection: H2ServerConnection) {
        self.id = id
        self.connection = connection
        self.sendWindow = 65_535
    }

    func setLogger(_ log: @escaping @Sendable (String) -> Void) {
        self.log = log
    }

    var isStarted: Bool {
        lock.withH2Lock { started }
    }

    func appendHeaders(_ fields: [(String, String)]) {
        lock.lock(); defer { lock.unlock() }
        headers.append(contentsOf: fields)
        if authority == nil {
            authority = fields.first { $0.0 == ":authority" }?.1
        }
    }

    func setTransaction(id: UUID, store: TransactionStore?) {
        let pending: (notes: [String], trailers: [HeaderField]) = lock.withH2Lock {
            transactionID = id
            transactionStore = store
            let notes = pendingTrailerNotes
            let trailers = pendingRequestTrailers
            pendingTrailerNotes.removeAll()
            pendingRequestTrailers.removeAll()
            return (notes, trailers)
        }
        guard let store else { return }
        guard !pending.notes.isEmpty || !pending.trailers.isEmpty else { return }
        store.update(id) {
            $0.notes.append(contentsOf: pending.notes)
            $0.requestTrailers.append(contentsOf: pending.trailers)
        }
    }

    /// 请求 trailers 不转发上游：写事务字段并保留备注（事务未建好时先暂存）。
    func recordTrailers(_ fields: [(String, String)]) {
        let trailers = fields.filter { !$0.0.hasPrefix(":") }
        guard !trailers.isEmpty else { return }
        let headerFields = trailers.map { HeaderField(name: $0.0, value: $0.1) }
        let note = "h2 trailers: " + trailers.map { "\($0.0)=\($0.1)" }
            .joined(separator: "; ")
        log?("h2 stream \(id) \(note)")
        let target: (UUID, TransactionStore?)? = lock.withH2Lock {
            if let transactionID {
                return (transactionID, transactionStore)
            }
            pendingTrailerNotes.append(note)
            pendingRequestTrailers.append(contentsOf: headerFields)
            return nil
        }
        if let (transactionID, store) = target {
            store?.update(transactionID) {
                $0.notes.append(note)
                $0.requestTrailers.append(contentsOf: headerFields)
            }
        }
    }

    func requestHasExpectContinue() -> Bool {
        lock.lock(); defer { lock.unlock() }
        return headers.contains {
            $0.0.lowercased() == "expect" && $0.1.lowercased().contains("100-continue")
        }
    }

    func markFinished() {
        let feeder = lock.withH2Lock { () -> H2RequestFeeder? in
            finished = true
            return requestFeeder
        }
        feeder?.finish()
        connection?.wakeWindowWaiter(streamID: id)
    }

    var isFinished: Bool {
        lock.withH2Lock { finished }
    }

    private static func isSafeHeaderText(_ text: String) -> Bool {
        for b in text.utf8 {
            if b == 0x0D || b == 0x0A || b == 0x00 { return false }
        }
        return true
    }

    private static func isSafePath(_ path: String) -> Bool {
        guard !path.isEmpty else { return false }
        for b in path.utf8 {
            if b == 0x0D || b == 0x0A || b == 0x00 || b == 0x20 { return false }
        }
        return true
    }

    /// 把 h2 请求头翻译成 HTTP/1.1 请求头并同步创建流式 `HTTP1Engine.Stream`。
    ///
    /// - `!endStream` 且未带合法 `Content-Length` 时，自动注入 `Transfer-Encoding: chunked`
    ///   并将后续每个 `DATA` 帧流式封装为 HTTP/1.1 chunk；带合法 `Content-Length` 时原样透传。
    func startEngineClient(defaultHost: String, defaultPort: UInt16,
                           endStream: Bool) -> HTTP1Engine.Stream? {
        let conn = connection
        let streamID = id
        let feeder: H2RequestFeeder? = lock.withH2Lock { () -> H2RequestFeeder? in
            guard !started, !finished else { return nil }
            started = true
            requestBodyEnded = endStream

            let method = headers.first { $0.0 == ":method" }?.1 ?? "GET"
            var path = headers.first { $0.0 == ":path" }?.1 ?? "/"
            let fallbackAuthority = defaultPort == 443 ? defaultHost : "\(defaultHost):\(defaultPort)"
            let authority = headers.first { $0.0 == ":authority" }?.1 ?? fallbackAuthority
            if path.isEmpty { path = "/" }
            guard HTTP1HeadParser.isToken(method),
                  Self.isSafePath(path),
                  Self.isSafeHeaderText(authority) else {
                return nil
            }

            // 检查客户端是否提供了合法非负 Content-Length
            var validContentLength: String? = nil
            var parsedContentLength: Int? = nil
            for (name, value) in headers where name.lowercased() == "content-length" {
                let trimmed = value.trimmingCharacters(in: .whitespaces)
                if let n = Int(trimmed), n >= 0 {
                    validContentLength = "\(n)"
                    parsedContentLength = n
                    break
                }
            }
            let useChunked = !endStream && validContentLength == nil
            requestChunked = useChunked
            declaredRequestLength = parsedContentLength
            receivedRequestBytes = 0

            // 连接相关的头在 h2 → h1 时没有意义，丢掉；`expect` 我们已经在
            // h2 层自己回过 100，不再透传给上游。host 与 content-length 在下方
            // 按 authority 与实际分帧重新写入。
            var drop = HTTP1HeadParser.hopByHopHeaderNames(
                connection: headers.first { $0.0.lowercased() == "connection" }?.1,
                isUpgrade: false)
            drop.formUnion(["expect", "host", "content-length"])
            var out = "\(method) \(path) HTTP/1.1\r\nHost: \(authority)\r\n"
            for (name, value) in headers where !name.hasPrefix(":") {
                if drop.contains(name.lowercased()) { continue }
                guard HTTP1HeadParser.isToken(name), Self.isSafeHeaderText(value) else { continue }
                out += "\(name): \(value)\r\n"
            }
            if let cl = validContentLength {
                out += "Content-Length: \(cl)\r\n"
            } else if useChunked {
                out += "Transfer-Encoding: chunked\r\n"
            }
            out += "Connection: close\r\n\r\n"

            let created = H2RequestFeeder(
                initialHead: Data(out.utf8),
                idleTimeoutNanoseconds: useChunked ? 30_000_000_000 : 0,
                onConsume: { [weak conn] bytes in
                    guard let conn else { return }
                    Task { await conn.returnReceiveWindow(streamID: streamID, bytes: bytes) }
                },
                onDiscard: { [weak conn] bytes in
                    guard let conn else { return }
                    Task { await conn.returnConnectionWindow(bytes: bytes) }
                },
                onTimeout: { [weak conn] in
                    guard let conn else { return }
                    Task { await conn.streamFailed(streamID: streamID, code: 0x2) }
                }
            )
            requestFeeder = created
            return created
        }
        guard let feeder else {
            if let conn {
                Task { await conn.streamFailed(streamID: streamID) }
            }
            return nil
        }
        let streamRef = self
        return HTTP1Engine.Stream(
            receive: { max in await feeder.next(max: max) },
            send: { data in try await streamRef.consumeResponseBytes(data) },
            closeWrite: { await streamRef.finishResponse() },
            // Map Local / REJECT / 502 / 正常结束，引擎都会 cancel；这里只唤醒请求 feeder，
            // 响应收尾由 startTransaction 在 HTTP1Engine.run 返回后顺序 await finishResponse() -> markFinished()，
            // 避免 fire-and-forget Task 与 markFinished() 竞态导致 END_STREAM 被静默跳过。
            cancel: {
                feeder.finish()
            })
    }

    /// 将下游 H2 DATA 帧流式推入请求队列。返回 false 表示流已结束，调用方需直接归还连接窗口。
    func enqueueRequestData(_ body: Data, flowBytes: Int, endStream: Bool) -> Bool {
        let (feeder, chunked, shouldEmitEndChunk, isShortEnd, overLimit, keepCount, isActive) = lock.withH2Lock {
            () -> (H2RequestFeeder?, Bool, Bool, Bool, Bool, Int, Bool) in
            guard !finished, let feeder = requestFeeder else {
                return (nil, false, false, false, false, 0, false)
            }
            let previousBytes = receivedRequestBytes
            receivedRequestBytes += body.count
            let emitEnd = endStream && requestChunked && !requestBodyEnded
            let shortEnd = endStream && !requestChunked && (declaredRequestLength.map { receivedRequestBytes < $0 } ?? false)
            let over = declaredRequestLength.map { receivedRequestBytes > $0 } ?? false
            let keep = declaredRequestLength.map { max(0, $0 - previousBytes) } ?? body.count
            if endStream { requestBodyEnded = true }
            return (feeder, requestChunked, emitEnd, shortEnd, over, keep, true)
        }
        guard isActive, let feeder else { return false }

        var wire = Data()
        if !body.isEmpty {
            if chunked {
                let hex = String(body.count, radix: 16)
                wire.reserveCapacity(hex.utf8.count + 4 + body.count + (shouldEmitEndChunk ? 5 : 0))
                wire.append(contentsOf: hex.utf8)
                wire.append(contentsOf: Self.crlf)
                wire.append(body)
                wire.append(contentsOf: Self.crlf)
            } else {
                wire = Data(body.prefix(keepCount))
            }
        }
        if shouldEmitEndChunk {
            wire.append(Self.zeroChunk)
        }

        if wire.isEmpty {
            // 空 DATA 帧（例如仅带 END_STREAM 或纯 padding）：直接消费归还窗口。
            if flowBytes > 0, let conn = connection {
                let sid = id
                Task { await conn.returnReceiveWindow(streamID: sid, bytes: flowBytes) }
            }
            if endStream { feeder.markRequestBodyEnded() }
            if isShortEnd { feeder.finish() }
            if isShortEnd || overLimit { rstForFramingError() }
            return true
        }
        let accepted = feeder.append(wire, flowBytes: flowBytes)
        if endStream { feeder.markRequestBodyEnded() }
        if isShortEnd { feeder.finish() }
        if isShortEnd || overLimit { rstForFramingError() }
        return accepted
    }

    private func rstForFramingError() {
        guard let conn = connection else { return }
        let sid = id
        Task { await conn.streamFailed(streamID: sid, code: 0x1) }
    }

    /// 收到带 END_STREAM 的请求 trailers 时补发 chunked 终止块或结束短包。
    func finishRequestBody() {
        let (feeder, shouldEmitEndChunk, isShortEnd) = lock.withH2Lock { () -> (H2RequestFeeder?, Bool, Bool) in
            guard !finished, let feeder = requestFeeder else { return (nil, false, false) }
            let emitEnd = requestChunked && !requestBodyEnded
            let shortEnd = !requestChunked && (declaredRequestLength.map { receivedRequestBytes < $0 } ?? false)
            requestBodyEnded = true
            return (feeder, emitEnd, shortEnd)
        }
        if shouldEmitEndChunk {
            _ = feeder?.append(Self.zeroChunk, flowBytes: 0)
        } else if isShortEnd {
            feeder?.finish()
        }
        feeder?.markRequestBodyEnded()
        if isShortEnd { rstForFramingError() }
    }

    func cancel() {
        markFinished()
    }

    // MARK: - 响应编码

    @inline(__always)
    private func compactResponseLocked() {
        let unread = responseBuffer.count - responseOffset
        if unread == 0 {
            responseBuffer.removeAll(keepingCapacity: responseBuffer.count <= 64 * 1024)
            responseOffset = 0
        } else if responseOffset >= 64 * 1024 && responseOffset * 2 >= responseBuffer.count {
            responseBuffer = Data(responseBuffer[(responseBuffer.startIndex + responseOffset)...])
            responseOffset = 0
        }
    }

    private func consumeResponseBytes(_ data: Data) async throws {
        lock.withH2Lock {
            if responseBuffer.count == responseOffset {
                responseBuffer = data
                responseOffset = 0
            } else {
                responseBuffer.append(data)
            }
        }
        await pumpResponse()
    }

    func finishResponse() async {
        let firstTime = lock.withH2Lock { () -> Bool in
            if responseEnded { return false }
            responseEnded = true
            return true
        }
        guard firstTime else { return }
        await pumpResponse()
        let headSent = lock.withH2Lock { responseHeadSent }
        if !headSent {
            // 上游未产出合法响应头就结束：给客户端发 RST_STREAM，避免流永久挂起。
            await connection?.streamFailed(streamID: id)
            return
        }
        await flushBody(final: true)
    }

    /// 解析响应头（可能多轮），头解析完后把 body 推成 DATA。
    private func pumpResponse() async {
        while true {
            let (snapshot, headSent) = lock.withH2Lock { () -> (Data, Bool) in
                if responseHeadSent { return (Data(), true) }
                let slice: Data
                if responseOffset == 0 {
                    slice = responseBuffer
                } else {
                    slice = Data(responseBuffer[(responseBuffer.startIndex + responseOffset)...])
                }
                return (slice, false)
            }
            if headSent {
                await flushBody(final: false)
                return
            }
            switch HTTP1HeadParser.parseResponseHead(snapshot) {
            case .needMore:
                return
            case .malformed(let reason):
                log?("h2 stream \(id) 响应头非法：\(reason)")
                await connection?.streamFailed(streamID: id)
                return
            case .response(let head):
                // 1xx（含 100）：先发 informational HEADERS，继续等最终响应。
                if head.status >= 100 && head.status < 200 && head.status != 101 {
                    lock.withH2Lock {
                        responseOffset += head.headLength
                        compactResponseLocked()
                    }
                    await connection?.sendResponseHead(streamID: id, headers: [
                        (":status", String(head.status)),
                    ])
                    continue
                }
                lock.withH2Lock {
                    responseOffset += head.headLength
                    compactResponseLocked()
                    responseHeadSent = true
                    responseChunked = head.value("Transfer-Encoding")?
                        .lowercased().contains("chunked") == true
                }
                var fields: [(String, String)] = [(":status", String(head.status))]
                let responseDrop = HTTP1HeadParser.hopByHopHeaderNames(
                    connectionValues: head.headers
                        .filter { HTTP1HeadParser.asciiCaseInsensitiveEquals($0.name, "connection") }
                        .map(\.value),
                    isUpgrade: false)
                for field in head.headers {
                    let name = field.name.lowercased()
                    if responseDrop.contains(name) {
                        continue
                    }
                    // h2 要求头名全小写：上游是 HTTP/1.1，头名保留原大小写，
                    // 直接转发会被 nghttp2 判成协议错误（客户端 RST_STREAM）。
                    fields.append((field.name.lowercased(), field.value))
                }
                await connection?.sendResponseHead(streamID: id, headers: fields)
                continue
            }
        }
    }

    /// trailers 行拆分：`Name: Value`，无冒号的行不是合法字段，跳过。
    private static func parseTrailerBlock(_ text: String) -> [(String, String)] {
        var out: [(String, String)] = []
        for rawLine in text.components(separatedBy: "\r\n") where !rawLine.isEmpty {
            guard let colon = rawLine.firstIndex(of: ":") else { continue }
            let name = String(rawLine[rawLine.startIndex..<colon])
                .trimmingCharacters(in: .whitespaces)
            let value = String(rawLine[rawLine.index(after: colon)...])
                .trimmingCharacters(in: .whitespaces)
            guard !name.isEmpty, !name.hasPrefix(":") else { continue }
            out.append((name, value))
        }
        return out
    }

    /// 在持锁状态下从 responseBuffer 里解出 chunked body（O(1) 游标推进，零头部移位）。
    /// 返回 (body, done, trailers)：done 时 trailers 为终止块后的字段行（可能为空）。
    private func takeChunkedBodyLocked() -> (Data, Bool, [(String, String)]) {
        var out = Data()
        loop: while true {
            let unread = responseBuffer.count - responseOffset
            let curStart = responseBuffer.startIndex + responseOffset
            switch chunkState {
            case 0:
                guard unread > 0,
                      let range = responseBuffer[curStart..<responseBuffer.endIndex]
                        .firstRange(of: Self.crlf) else { break loop }
                let line = String(decoding: responseBuffer[curStart..<range.lowerBound],
                                  as: UTF8.self)
                let sizeText = (line.split(separator: ";").first.map(String.init) ?? line)
                    .trimmingCharacters(in: .whitespaces)
                let isPureHex = !sizeText.isEmpty && sizeText.count <= 15
                    && sizeText.utf8.allSatisfy { ($0 >= 0x30 && $0 <= 0x39) || ($0 >= 0x61 && $0 <= 0x66) || ($0 >= 0x41 && $0 <= 0x46) }
                guard isPureHex, let size = Int(sizeText, radix: 16), size >= 0 else {
                    chunkState = 3
                    compactResponseLocked()
                    return (out, true, [])
                }
                responseOffset = responseBuffer.distance(from: responseBuffer.startIndex,
                                                         to: range.upperBound)
                if size == 0 {
                    chunkState = 3
                } else {
                    chunkRemaining = size
                    chunkState = 1
                }
            case 1:
                if unread == 0 { break loop }
                let take = min(chunkRemaining, unread)
                out.append(responseBuffer[curStart..<(curStart + take)])
                responseOffset += take
                chunkRemaining -= take
                if chunkRemaining == 0 { chunkState = 2 }
            case 2:
                guard unread >= 2 else { break loop }
                responseOffset += 2
                chunkState = 0
            case 3:
                // 起始即为空行表示无 trailers，先于 \r\n\r\n 搜索判定，
                // 避免空终止块之后紧跟的其它缓冲字节被误扫成 trailer 行。
                if unread >= 2, responseBuffer[curStart] == 13, responseBuffer[curStart + 1] == 10 {
                    responseOffset += 2
                    compactResponseLocked()
                    return (out, true, [])
                }
                let slice = responseBuffer[curStart..<responseBuffer.endIndex]
                if let range = slice.firstRange(of: Self.endOfHeaders) {
                    // range.lowerBound 前是各 trailer 行（每行以 CRLF 结尾，
                    // 首个 CRLF 与终止空行的 CRLF 构成 \r\n\r\n）。
                    let trailerText = String(decoding: responseBuffer[curStart..<range.lowerBound],
                                             as: UTF8.self)
                    let trailers = Self.parseTrailerBlock(trailerText)
                    responseOffset = responseBuffer.distance(from: responseBuffer.startIndex,
                                                             to: range.upperBound)
                    compactResponseLocked()
                    return (out, true, trailers)
                }
                break loop
            default:
                break loop
            }
        }
        compactResponseLocked()
        return (out, false, [])
    }

    /// 把已解析头之后的 body 推成 DATA。chunked 时先解帧。
    private func flushBody(final: Bool) async {
        while true {
            let (chunked, headSent) = lock.withH2Lock {
                (responseChunked, responseHeadSent)
            }
            guard headSent else { return }

            if chunked {
                while true {
                    let (body, done, trailers) = lock.withH2Lock { self.takeChunkedBodyLocked() }
                    if !body.isEmpty {
                        guard await sendChunk(body, final: false) else { return }
                    }
                    if done {
                        // 先真正发出 END_STREAM 再标记 responseEnded：并发进来的
                        // finishResponse 看到 responseEnded 就会直接返回并可能移除
                        // 流，提前置位会让这里还没发出的终止帧被跳过。
                        // 有 trailers 时发 trailing HEADERS 收流（gRPC 客户端靠
                        // 它读 grpc-status）；否则维持空 DATA + END_STREAM。
                        if trailers.isEmpty {
                            _ = await sendChunk(Data(), final: true)
                        } else {
                            recordResponseTrailers(trailers)
                            _ = await sendTrailersEndStream(trailers)
                        }
                        lock.withH2Lock { responseEnded = true }
                        return
                    }
                    // 没有可发内容：等下一批字节（final 时收尾）。
                    if body.isEmpty {
                        if final { _ = await sendChunk(Data(), final: true) }
                        return
                    }
                }
            }

            let pending = lock.withH2Lock { () -> Data in
                let unread = responseBuffer.count - responseOffset
                guard unread > 0 else { return Data() }
                let value: Data
                if responseOffset == 0 {
                    value = responseBuffer
                } else {
                    value = Data(responseBuffer[(responseBuffer.startIndex + responseOffset)...])
                }
                responseBuffer.removeAll(keepingCapacity: responseBuffer.count <= 64 * 1024)
                responseOffset = 0
                return value
            }
            if !pending.isEmpty {
                var offset = pending.startIndex
                while offset < pending.endIndex {
                    let end = min(offset + 16_384, pending.endIndex)
                    let piece = Data(pending[offset..<end])
                    guard await sendChunk(piece, final: false) else { return }
                    offset = end
                }
            }
            if final {
                _ = await sendChunk(Data(), final: true)
                return
            }
            // 非 final：如果期间又来了新字节，继续下一轮；否则返回等下一次调用。
            let hasMore = lock.withH2Lock { responseBuffer.count > responseOffset }
            if !hasMore { return }
        }
    }

    /// 把响应 trailers 记入事务字段（流已收尾时事务可能已被引擎 finish，仍可更新字段）。
    private func recordResponseTrailers(_ trailers: [(String, String)]) {
        let fields = trailers.filter { !$0.0.hasPrefix(":") }
            .map { HeaderField(name: $0.0, value: $0.1) }
        guard !fields.isEmpty else { return }
        let target: (UUID, TransactionStore?)? = lock.withH2Lock {
            guard let transactionID else { return nil }
            return (transactionID, transactionStore)
        }
        guard let (transactionID, store) = target else { return }
        store?.update(transactionID) {
            if $0.responseTrailers.isEmpty {
                $0.responseTrailers = fields
            }
        }
    }

    /// 以 trailing HEADERS 帧带 END_STREAM 收流。`endStreamSent` 单次不变量
    /// 与 `sendChunk(final: true)` 共用，先到者生效。
    private func sendTrailersEndStream(_ trailers: [(String, String)]) async -> Bool {
        guard let connection, !isFinished, !connection.isClosed else { return false }
        let shouldSend = lock.withH2Lock { () -> Bool in
            if endStreamSent { return false }
            endStreamSent = true
            return true
        }
        guard shouldSend else { return true }
        let fields = trailers.filter { !$0.0.hasPrefix(":") }
            .map { ($0.0.lowercased(), $0.1) }
        guard !fields.isEmpty else {
            await connection.sendData(streamID: id, payload: Data(), endStream: true)
            return true
        }
        await connection.sendResponseHead(streamID: id, headers: fields, endStream: true)
        return true
    }

    /// 发一块 DATA；受流控时等待 WINDOW_UPDATE。返回 false 表示流或连接已失效。
    private func sendChunk(_ chunk: Data, final: Bool) async -> Bool {
        guard let connection, !isFinished, !connection.isClosed else { return false }
        var remaining = chunk
        while !remaining.isEmpty {
            if isFinished || connection.isClosed { return false }
            let (allowed, epoch) = connection.reserveSendCapacity(stream: self,
                                                                 desired: remaining.count)
            if allowed < 0 { return false }
            if allowed == 0 {
                await connection.waitForWindow(stream: self, since: epoch)
                if isFinished || connection.isClosed { return false }
                continue
            }
            let piece = Data(remaining.prefix(allowed))
            remaining = remaining.dropFirst(allowed)
            await connection.sendData(streamID: id, payload: piece,
                                      endStream: false)
        }
        if final {
            if isFinished || connection.isClosed { return false }
            let shouldSend = lock.withH2Lock { () -> Bool in
                if endStreamSent { return false }
                endStreamSent = true
                return true
            }
            guard shouldSend else { return true }
            await connection.sendData(streamID: id, payload: Data(), endStream: true)
        }
        return true
    }
}

// MARK: - 流式请求字节喂给引擎（带消费驱动 WINDOW_UPDATE 背压）

final class H2RequestFeeder: @unchecked Sendable {
    private struct Chunk {
        var data: Data
        var offset: Int
        var flowBytes: Int
    }

    private var queue: [Chunk] = []
    private var headIndex = 0
    private let lock = NSLock()
    private var finished = false
    private var requestBodyEnded = false
    private var waiter: (id: UUID, continuation: CheckedContinuation<Data?, Never>, max: Int)?
    private let idleTimeoutNanoseconds: UInt64
    private let onConsume: @Sendable (Int) -> Void
    private let onDiscard: @Sendable (Int) -> Void
    private let onTimeout: (@Sendable () -> Void)?

    private enum WaitStep {
        case data(Data, Int)
        case eof
        case wait
    }

    private enum RaceOutcome {
        case data(Data?, Int)
        case timeout
    }

    init(initialHead: Data,
         idleTimeoutNanoseconds: UInt64 = 0,
         onConsume: @escaping @Sendable (Int) -> Void,
         onDiscard: @escaping @Sendable (Int) -> Void,
         onTimeout: (@Sendable () -> Void)? = nil) {
        self.idleTimeoutNanoseconds = idleTimeoutNanoseconds
        self.onConsume = onConsume
        self.onDiscard = onDiscard
        self.onTimeout = onTimeout
        if !initialHead.isEmpty {
            self.queue.append(Chunk(data: initialHead, offset: 0, flowBytes: 0))
        }
    }

    /// 追加一段已封装好的请求字节及其对应的 H2 流控窗口字节数。
    /// 返回 false 表示 feeder 已结束（调用方应归还连接窗口）。
    func append(_ data: Data, flowBytes: Int) -> Bool {
        guard !data.isEmpty else { return true }
        var resumed: (CheckedContinuation<Data?, Never>, Data)?
        var consumedFlow = 0
        let accepted: Bool = lock.withH2Lock {
            guard !finished else { return false }
            if let pending = waiter {
                waiter = nil
                if data.count <= pending.max {
                    resumed = (pending.continuation, data)
                    consumedFlow = flowBytes
                } else {
                    let piece = Data(data.prefix(pending.max))
                    queue.append(Chunk(data: data, offset: pending.max, flowBytes: flowBytes))
                    resumed = (pending.continuation, piece)
                }
                return true
            }
            queue.append(Chunk(data: data, offset: 0, flowBytes: flowBytes))
            return true
        }
        if let (continuation, piece) = resumed {
            continuation.resume(returning: piece)
        }
        if consumedFlow > 0 {
            onConsume(consumedFlow)
        }
        return accepted
    }

    /// 客户端已发完请求体（END_STREAM）：关闭请求侧空闲超时，避免上游慢响应（>30s）误触发 RST_STREAM。
    func markRequestBodyEnded() {
        lock.withH2Lock {
            requestBodyEnded = true
        }
    }

    /// 请求字节发完后**不能返回 nil**：HTTP/1.1 引擎把「客户端 receive 返回 nil」
    /// 理解成客户端半关闭，会给上游发 close_notify，响应就没了。h2 的
    /// END_STREAM 只表示请求完整，连接要等响应。所以这里挂起，直到 cancel。
    func next(max: Int) async -> Data? {
        let (step, timeoutNs): (WaitStep, UInt64) = lock.withH2Lock {
            if let (out, flow) = popLocked(max: max) {
                return (.data(out, flow), 0)
            }
            if finished { return (.eof, 0) }
            return (.wait, requestBodyEnded ? 0 : idleTimeoutNanoseconds)
        }
        switch step {
        case .data(let data, let flow):
            if flow > 0 { onConsume(flow) }
            return data
        case .eof:
            return nil
        case .wait:
            break
        }

        if timeoutNs > 0 {
            let token = UUID()
            let outcome = await withTaskGroup(of: RaceOutcome.self) { [self] group in
                group.addTask { [self] in
                    let waited = await waitForData(token: token, max: max)
                    return .data(waited.data, waited.flow)
                }
                group.addTask {
                    try? await Task.sleep(nanoseconds: timeoutNs)
                    return .timeout
                }
                let first = await group.next() ?? .timeout
                group.cancelAll()
                if case .timeout = first {
                    // 必须在组作用域退出前摘掉并唤醒等待者，否则组会等数据子任务收尾。
                    // 若等待期间客户端刚好发完了 END_STREAM，忽略本次超时（不再误杀）。
                    var orphaned: CheckedContinuation<Data?, Never>?
                    var shouldFireTimeout = false
                    lock.withH2Lock {
                        if waiter?.id == token {
                            if !requestBodyEnded {
                                orphaned = waiter?.continuation
                                waiter = nil
                                shouldFireTimeout = true
                            }
                        }
                    }
                    if shouldFireTimeout, let orphaned {
                        orphaned.resume(returning: nil)
                        onTimeout?()
                    }
                }
                return first
            }
            switch outcome {
            case .data(let data, let flow):
                if flow > 0 { onConsume(flow) }
                return data
            case .timeout:
                if lock.withH2Lock({ requestBodyEnded && !finished }) {
                    let waited = await waitForData(token: UUID(), max: max)
                    if waited.flow > 0 { onConsume(waited.flow) }
                    return waited.data
                }
                return nil
            }
        }

        let waited = await waitForData(token: UUID(), max: max)
        if waited.flow > 0 { onConsume(waited.flow) }
        return waited.data
    }

    private func waitForData(token: UUID, max: Int) async -> (data: Data?, flow: Int) {
        var immediateFlow = 0
        let result = await withCheckedContinuation { (continuation: CheckedContinuation<Data?, Never>) in
            let immediate: WaitStep = lock.withH2Lock {
                if let (out, flow) = popLocked(max: max) {
                    return .data(out, flow)
                }
                if finished { return .eof }
                waiter = (token, continuation, max)
                return .wait
            }
            switch immediate {
            case .data(let data, let flow):
                immediateFlow = flow
                continuation.resume(returning: data)
            case .eof:
                continuation.resume(returning: nil)
            case .wait:
                break
            }
        }
        return (result, immediateFlow)
    }

    func finish() {
        let (continuation, discardedFlow) = lock.withH2Lock { () -> (CheckedContinuation<Data?, Never>?, Int) in
            finished = true
            let pending = waiter?.continuation
            waiter = nil
            var unreturned = 0
            if headIndex < queue.count {
                for i in headIndex..<queue.count {
                    unreturned += queue[i].flowBytes
                }
            }
            queue.removeAll(keepingCapacity: false)
            headIndex = 0
            return (pending, unreturned)
        }
        if discardedFlow > 0 {
            onDiscard(discardedFlow)
        }
        continuation?.resume(returning: nil)
    }

    /// 持锁从队列头部取出最多 `max` 字节；当一个 Chunk 被消费完毕时一并返回其 `flowBytes`。
    private func popLocked(max: Int) -> (Data, Int)? {
        guard headIndex < queue.count, max > 0 else { return nil }
        var chunk = queue[headIndex]
        let unread = chunk.data.count - chunk.offset
        if unread <= max {
            let out: Data
            if chunk.offset == 0 {
                out = chunk.data
            } else {
                let start = chunk.data.startIndex + chunk.offset
                out = Data(chunk.data[start...])
            }
            let flow = chunk.flowBytes
            headIndex += 1
            if headIndex == queue.count {
                queue.removeAll(keepingCapacity: queue.count <= 16)
                headIndex = 0
            } else if headIndex >= 32 && headIndex * 2 >= queue.count {
                queue.removeFirst(headIndex)
                headIndex = 0
            }
            return (out, flow)
        }
        let start = chunk.data.startIndex + chunk.offset
        let out = Data(chunk.data[start..<(start + max)])
        chunk.offset += max
        queue[headIndex] = chunk
        return (out, 0)
    }
}

// MARK: - 连接与引擎之间的公共管线

/// HTTP/1.1 与 HTTP/2 共用的引擎配置与上游工厂。
///
/// 两条路径只在「客户端怎么说话」上不同；规则、改写、抓包、上游 TLS
/// 必须是同一套实现，否则会出现「h1 能改写、h2 不改写」这类诡异差异。
struct MITMHTTPPipeline {
    let makeOptions: @Sendable (_ defaultHost: String, _ connectionID: UUID,
                                _ sequence: Int) -> HTTP1Engine.Options
    let upstream: HTTP1Engine.UpstreamFactory
}
