import Foundation
import Network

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

    private let conn: NWConnection
    private let queue: DispatchQueue
    private let framing: Framing
    private let streamID: UInt32 = 1

    // 发送
    private struct PendingSend {
        var data: Data
        let completion: (Error?) -> Void
    }
    private var sendQueue: [PendingSend] = []
    private var connWindow = 65535 + HTTP2Stream.connectionWindowIncrement
    private var streamWindow = 65535
    private var peerInitialWindow = 65535
    private var maxFrameSize = 16384
    private var sendEof = false
    private var endStreamSent = false
    private var failed: Error?
    private var closed = false

    // 接收
    private var raw = Data()
    private var grpcBuffer = Data()
    private var inbound = Data()
    private var pendingReceive: ((Data?, Bool, Error?) -> Void)?
    private var pendingMaximum = 0
    private var reading = false
    private var eof = false

    private static let highWatermark = 256 * 1024
    private static let maxSendChunk = 16000
    private static let connectionWindowIncrement = 8 * 1024 * 1024
    private static let readChunk = 64 * 1024

    var onFailure: ((Error) -> Void)?

    init(conn: NWConnection, queue: DispatchQueue, framing: Framing) {
        self.conn = conn
        self.queue = queue
        self.framing = framing
        conn.stateUpdateHandler = { [weak self] state in
            switch state {
            case .failed(let e):
                self?.onFailure?(DialerError.transport("\(e)"))
            case .cancelled:
                self?.onFailure?(DialerError.transport("连接被取消"))
            default:
                break
            }
        }
    }

    // MARK: - 握手

    static func open(conn: NWConnection, path: String, host: String, scheme: String,
                     method: String, headers: [(String, String)], framing: Framing,
                     queue: DispatchQueue,
                     completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        let stream = HTTP2Stream(conn: conn, queue: queue, framing: framing)
        var initial = Data("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".utf8)
        initial.append(frame(type: 0x4, flags: 0, streamID: 0,
                             payload: settingsPayload()))
        initial.append(windowUpdate(streamID: 0, increment: connectionWindowIncrement))
        initial.append(frame(type: 0x1, flags: 0x4, streamID: 1,
                             payload: headersPayload(path: path, host: host, scheme: scheme,
                                                     method: method, headers: headers)))
        conn.send(content: initial, completion: .contentProcessed { err in
            if let err {
                completion(.failure(DialerError.transport("HTTP/2 握手发送失败：\(err)")))
                return
            }
            completion(.success(stream))
            queue.async { stream.pump() }
        })
    }

    private static func settingsPayload() -> Data {
        var payload = Data()
        // INITIAL_WINDOW_SIZE = 1MB
        payload.append(contentsOf: [0, 4])
        appendUInt32BE(&payload, 1024 * 1024)
        // ENABLE_PUSH = 0
        payload.append(contentsOf: [0, 2])
        appendUInt32BE(&payload, 0)
        return payload
    }

    private static func headersPayload(path: String, host: String, scheme: String,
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
            payload.append(UInt8(name.utf8.count))
            payload.append(contentsOf: name.utf8)
            payload.append(UInt8(value.utf8.count))
            payload.append(contentsOf: value.utf8)
        }
        return payload
    }

    // MARK: - ProxyStream 发送

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        if let failed { completion(failed); return }
        if closed || eof { completion(DialerError.transport("gRPC 流已关闭")); return }
        guard !data.isEmpty else { completion(nil); return }
        sendQueue.append(PendingSend(data: data, completion: completion))
        flushSend()
    }

    func finishSend() {
        guard !closed else { return }
        sendEof = true
        flushSend()
    }

    func cancel() {
        closed = true
        conn.cancel()
    }

    private func flushSend() {
        guard failed == nil, !closed, !endStreamSent else { return }
        while !sendQueue.isEmpty {
            var head = sendQueue[0]
            let n = min(head.data.count, Self.maxSendChunk)
            let frameLength = n + 5
            guard connWindow >= frameLength, streamWindow >= frameLength else { break }
            let body: Data
            switch framing {
            case .grpc:
                // gRPC 消息体是 protobuf Hunk{ data: bytes }：0x0A + varint 长度 + 数据
                var proto = Data([0x0A])
                Self.appendVarint(&proto, n)
                proto.append(head.data.prefix(n))
                var message = Data([0x00])
                appendUInt32BE(&message, UInt32(proto.count))
                message.append(proto)
                body = message
            case .raw:
                body = Data(head.data.prefix(n))
            }
            let frame = Self.frame(type: 0x0, flags: 0, streamID: streamID, payload: body)
            connWindow -= frameLength
            streamWindow -= frameLength
            conn.send(content: frame, completion: .contentProcessed { [weak self] err in
                if let err { self?.fail(DialerError.transport("gRPC 发送失败：\(err)")) }
            })
            head.data.removeFirst(n)
            if head.data.isEmpty {
                sendQueue.removeFirst()
                head.completion(nil)
            } else {
                sendQueue[0] = head
            }
        }
        if sendEof && sendQueue.isEmpty && !endStreamSent {
            endStreamSent = true
            // 空 DATA + END_STREAM 表示半关闭
            let frame = Self.frame(type: 0x0, flags: 0x1, streamID: streamID, payload: Data())
            conn.send(content: frame, completion: .contentProcessed { _ in })
        }
    }

    // MARK: - ProxyStream 接收

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        if let failed { completion(nil, false, failed); return }
        if !inbound.isEmpty {
            let n = min(inbound.count, maximumLength)
            let chunk = Data(inbound.prefix(n))
            inbound.removeFirst(n)
            completion(chunk, false, nil)
            pump()
            return
        }
        if eof {
            completion(nil, true, nil)
            return
        }
        pendingReceive = completion
        pendingMaximum = maximumLength
        pump()
    }

    private func pump() {
        guard !closed, failed == nil, !eof, !reading else { return }
        if pendingReceive == nil && inbound.count >= Self.highWatermark { return }
        reading = true
        readMoreIfNeeded()
    }

    /// 先把 raw 里完整的帧解析掉，不够再向连接要数据。
    private func readMoreIfNeeded() {
        parseFrames()
        guard reading, !closed, failed == nil, !eof else { return }
        conn.receive(minimumIncompleteLength: 1, maximumLength: Self.readChunk) {
            [weak self] data, _, isDone, err in
            guard let self else { return }
            if let err {
                self.fail(DialerError.transport("\(err)"))
                return
            }
            if let data, !data.isEmpty {
                self.raw.append(data)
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

    private func parseFrames() {
        while true {
            guard !closed, failed == nil, !eof else {
                reading = false
                return
            }
            guard raw.count >= 9 else { return }
            let start = raw.startIndex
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
            guard raw.count >= 9 + length else { return }
            let payload = Data(raw[(start + 9)..<(start + 9 + length)])
            raw.removeFirst(9 + length)
            handleFrame(type: type, flags: flags, stream: stream,
                        length: length, payload: payload)
            if failed != nil || eof {
                reading = false
                return
            }
            if pendingReceive == nil && inbound.count >= Self.highWatermark {
                reading = false
                return
            }
        }
    }

    private func handleFrame(type: UInt8, flags: UInt8, stream: UInt32,
                             length: Int, payload: Data) {
        switch type {
        case 0x0:   // DATA
            if length > 0 {
                sendWindowUpdate(streamID: 0, increment: length)
                sendWindowUpdate(streamID: streamID, increment: length)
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
                inbound.append(body)
                deliver()
            }
            if flags & 0x1 != 0 {   // END_STREAM
                finishReceive()
            }
        case 0x1:   // HEADERS：不解析 HPACK；END_STREAM 当 EOF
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
        case 0x6:   // PING
            if flags & 0x1 == 0 {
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
        grpcBuffer.append(data)
        while grpcBuffer.count >= 5 {
            let start = grpcBuffer.startIndex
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
            guard grpcBuffer.count >= 5 + length else { return }
            let body = Data(grpcBuffer[(start + 5)..<(start + 5 + length)])
            if let hunk = Self.hunkData(body) {
                inbound.append(hunk)
            }
            grpcBuffer.removeFirst(5 + length)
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
                      offset + length <= body.count else { return result }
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
            result |= UInt64(byte & 0x7f) << shift
            if byte & 0x80 == 0 { return Int(result) }
            shift += 7
            if shift > 63 { return nil }
        }
        return nil
    }

    private func finishReceive() {
        if framing == .grpc, !grpcBuffer.isEmpty {
            fail(DialerError.transport("gRPC 消息被截断"))
            return
        }
        eof = true
        deliver()
    }

    private func deliver() {
        guard let completion = pendingReceive else { return }
        if !inbound.isEmpty {
            let n = min(inbound.count, max(1, pendingMaximum))
            let chunk = Data(inbound.prefix(n))
            inbound.removeFirst(n)
            pendingReceive = nil
            completion(chunk, false, nil)
        } else if eof {
            pendingReceive = nil
            completion(nil, true, nil)
        }
    }

    private func fail(_ error: Error) {
        guard failed == nil, !closed else { return }
        failed = error
        reading = false
        let pending = pendingReceive
        pendingReceive = nil
        pending?(nil, false, error)
        for item in sendQueue { item.completion(error) }
        sendQueue.removeAll()
        onFailure?(error)
    }

    // MARK: - 帧

    private func sendFrame(type: UInt8, flags: UInt8, streamID: UInt32, payload: Data) {
        let frame = Self.frame(type: type, flags: flags, streamID: streamID, payload: payload)
        conn.send(content: frame, completion: .contentProcessed { _ in })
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
        appendUInt32BE(&payload, UInt32(increment) & 0x7fff_ffff)
        return payload
    }

    private static func frame(type: UInt8, flags: UInt8, streamID: UInt32,
                              payload: Data) -> Data {
        var out = Data(capacity: 9 + payload.count)
        out.append(UInt8((payload.count >> 16) & 0xff))
        out.append(UInt8((payload.count >> 8) & 0xff))
        out.append(UInt8(payload.count & 0xff))
        out.append(type)
        out.append(flags)
        out.append(UInt8((streamID >> 24) & 0x7f))
        out.append(UInt8((streamID >> 16) & 0xff))
        out.append(UInt8((streamID >> 8) & 0xff))
        out.append(UInt8(streamID & 0xff))
        out.append(payload)
        return out
    }
}

/// gRPC 传输：服务名决定 path `/<service>/Tun`，DATA 用 gRPC 消息封装。
enum GRPCStream {
    static func open(conn: NWConnection, service: String, host: String, scheme: String,
                     queue: DispatchQueue,
                     completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        HTTP2Stream.open(conn: conn, path: "/\(service)/Tun", host: host, scheme: scheme,
                         method: "POST",
                         headers: [("content-type", "application/grpc"),
                                   ("te", "trailers"),
                                   ("user-agent", "grpc-swift/1.0")],
                         framing: .grpc, queue: queue, completion: completion)
    }
}

/// v2ray 的 http（h2）传输：POST/PUT 到 path，DATA 是裸字节。
enum H2Stream {
    static func open(conn: NWConnection, path: String, host: String, scheme: String,
                     queue: DispatchQueue,
                     completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        HTTP2Stream.open(conn: conn, path: path, host: host, scheme: scheme,
                         method: "PUT", headers: [], framing: .raw,
                         queue: queue, completion: completion)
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
        // h2-opts.host 在 Clash 里是列表，YAML 解析层只保留字符串值；
        // 没拿到时用 SNI / 服务器名，行为与 v2ray 的 :authority 一致。
        var host = options["host"] ?? config["h2-host"] ?? ""
        if host.isEmpty { host = sni }
        if host.isEmpty { host = server }
        return H2Options(path: path, host: host)
    }
}

/// gRPC 传输的配置：服务名决定 path `/<service>/Tun`。
struct GRPCOptions {
    let service: String

    static func make(config: [String: String], maps: [String: [String: String]]) -> GRPCOptions {
        var service = config["grpc-service-name"] ?? config["serviceName"] ?? ""
        if service.isEmpty {
            service = maps["grpc-opts"]?["grpc-service-name"] ?? ""
        }
        if service.isEmpty { service = "GunService" }
        return GRPCOptions(service: service)
    }
}
