import Foundation

/// WebSocket 帧方向：`up` 为客户端发出（请求方向），`down` 为客户端收到（响应方向）。
enum WSFrameDirection: String, Equatable, Sendable {
    case up
    case down
}

/// 一帧的旁路记录：payload 已去掩码；超过单帧保留上限时截断并标记。
struct WSFrameRecord: Equatable, Sendable {
    let direction: WSFrameDirection
    /// 相对事务开始的毫秒偏移。
    let offsetMs: Int
    let opcode: Int
    let fin: Bool
    let rsv1: Bool
    let payload: Data
    let originalSize: Int
    let truncated: Bool
}

/// 重组后的完整消息（分片合并后）。压缩消息展示解压后字节，`compressed` 标记来源。
struct WSMessageRecord: Equatable, Sendable {
    let direction: WSFrameDirection
    let offsetMs: Int
    let opcode: Int
    let payload: Data
    let originalSize: Int
    let compressed: Bool
    let truncated: Bool
}

/// 101 升级后的增量帧旁路解析器。
///
/// 双向泵按块喂字节，本类型逐字节推进「帧头解析 → payload 消费」状态机：
/// payload 只保留上限内前缀，其余边消费边丢弃，避免大帧把缓冲撑爆；
/// 分片消息在此重组，`permessage-deflate` 消息在重组后解压供展示。
/// 解析出错（长度非法等）时丢弃该方向后续字节，不影响透传本身。
final class WSFrameTap: @unchecked Sendable {
    static let maxFrames = 500
    static let maxMessages = 200
    static let framePayloadCap = 256 * 1024
    static let messagePayloadCap = 1024 * 1024
    static let maxFramePayloadLength: UInt64 = 64 * 1024 * 1024

    private struct PartialMessage {
        var opcode: Int
        var rsv1: Bool
        var payload = Data()
        var wireSize = 0
        var truncated = false
        var startOffsetMs = 0
    }

    private final class DirectionParser {
        var header = Data()
        var headerParsed = false
        var fin = false
        var rsv1 = false
        var opcode = 0
        var masked = false
        var maskKey: [UInt8] = []
        var payloadRemaining: UInt64 = 0
        var payloadSeen: UInt64 = 0
        var payloadRecorded = Data()
        var frameTruncated = false
        var partial: PartialMessage?
        var broken = false

        func resetFrame() {
            header = Data()
            headerParsed = false
            fin = false
            rsv1 = false
            opcode = 0
            masked = false
            maskKey = []
            payloadRemaining = 0
            payloadSeen = 0
            payloadRecorded = Data()
            frameTruncated = false
        }
    }

    private let lock = NSLock()
    private let startedAt: Date
    private let permessageDeflate: Bool
    private let upParser = DirectionParser()
    private let downParser = DirectionParser()
    private var storedFrames: [WSFrameRecord] = []
    private var storedMessages: [WSMessageRecord] = []

    init(startedAt: Date, permessageDeflate: Bool) {
        self.startedAt = startedAt
        self.permessageDeflate = permessageDeflate
    }

    var frames: [WSFrameRecord] {
        lock.lock(); defer { lock.unlock() }
        return storedFrames
    }

    var messages: [WSMessageRecord] {
        lock.lock(); defer { lock.unlock() }
        return storedMessages
    }

    func feed(_ direction: WSFrameDirection, _ data: Data) {
        guard !data.isEmpty else { return }
        lock.lock(); defer { lock.unlock() }
        let parser = direction == .up ? upParser : downParser
        guard !parser.broken else { return }
        var offset = data.startIndex
        while offset < data.endIndex {
            if !parser.headerParsed {
                let needed = Self.headerLengthNeeded(parser.header)
                let take = min(needed - parser.header.count, data.distance(from: offset, to: data.endIndex))
                guard take > 0 else { break }
                let end = data.index(offset, offsetBy: take)
                parser.header.append(data[offset..<end])
                offset = end
                if parser.header.count >= Self.headerLengthNeeded(parser.header) {
                    guard Self.parseHeader(parser) else {
                        parser.broken = true
                        return
                    }
                    parser.headerParsed = true
                    if parser.payloadRemaining == 0 {
                        finishFrame(parser, direction: direction)
                    }
                }
            } else {
                let available = UInt64(data.distance(from: offset, to: data.endIndex))
                let takeCount = min(available, parser.payloadRemaining)
                guard takeCount > 0 else { break }
                let take = Int(takeCount)
                let end = data.index(offset, offsetBy: take)
                var chunk = Data(data[offset..<end])
                if parser.masked, !parser.maskKey.isEmpty {
                    for i in chunk.indices {
                        let position = Int((parser.payloadSeen + UInt64(i - chunk.startIndex)) % 4)
                        chunk[i] ^= parser.maskKey[position]
                    }
                }
                if parser.payloadRecorded.count < Self.framePayloadCap {
                    let room = Self.framePayloadCap - parser.payloadRecorded.count
                    parser.payloadRecorded.append(chunk.prefix(room))
                }
                parser.payloadSeen += takeCount
                parser.payloadRemaining -= takeCount
                offset = end
                if parser.payloadRemaining == 0 {
                    finishFrame(parser, direction: direction)
                }
            }
        }
    }

    private static func headerLengthNeeded(_ header: Data) -> Int {
        guard header.count >= 2 else { return 2 }
        let second = header[1]
        let lengthCode = second & 0x7F
        var needed = 2
        if lengthCode == 126 { needed += 2 } else if lengthCode == 127 { needed += 8 }
        if second & 0x80 != 0 { needed += 4 }
        return needed
    }

    private static func parseHeader(_ parser: DirectionParser) -> Bool {
        let header = [UInt8](parser.header)
        guard header.count >= 2 else { return false }
        parser.fin = header[0] & 0x80 != 0
        parser.rsv1 = header[0] & 0x40 != 0
        parser.opcode = Int(header[0] & 0x0F)
        parser.masked = header[1] & 0x80 != 0
        let lengthCode = UInt64(header[1] & 0x7F)
        var cursor = 2
        let payloadLength: UInt64
        switch lengthCode {
        case 126:
            guard header.count >= 4 else { return false }
            payloadLength = UInt64(header[2]) << 8 | UInt64(header[3])
            cursor = 4
        case 127:
            guard header.count >= 10 else { return false }
            var value: UInt64 = 0
            for i in 0..<8 { value = value << 8 | UInt64(header[2 + i]) }
            payloadLength = value
            cursor = 10
        default:
            payloadLength = lengthCode
        }
        guard payloadLength <= maxFramePayloadLength else { return false }
        if parser.masked {
            guard header.count >= cursor + 4 else { return false }
            parser.maskKey = Array(header[cursor..<(cursor + 4)])
        }
        parser.payloadRemaining = payloadLength
        parser.payloadSeen = 0
        parser.payloadRecorded = Data()
        parser.frameTruncated = payloadLength > UInt64(framePayloadCap)
        return true
    }

    private func finishFrame(_ parser: DirectionParser, direction: WSFrameDirection) {
        let offsetMs = Int(Date().timeIntervalSince(startedAt) * 1000)
        let frame = WSFrameRecord(
            direction: direction,
            offsetMs: offsetMs,
            opcode: parser.opcode,
            fin: parser.fin,
            rsv1: parser.rsv1,
            payload: parser.payloadRecorded,
            originalSize: Int(clamping: parser.payloadSeen),
            truncated: parser.frameTruncated)
        if storedFrames.count < Self.maxFrames {
            storedFrames.append(frame)
        }
        switch parser.opcode {
        case 1, 2:
            if parser.fin {
                emitMessage(direction: direction, opcode: parser.opcode,
                            rsv1: parser.rsv1, payload: parser.payloadRecorded,
                            wireSize: Int(clamping: parser.payloadSeen),
                            truncated: parser.frameTruncated, offsetMs: offsetMs)
                parser.partial = nil
            } else {
                parser.partial = PartialMessage(
                    opcode: parser.opcode, rsv1: parser.rsv1,
                    payload: parser.payloadRecorded,
                    wireSize: Int(clamping: parser.payloadSeen),
                    truncated: parser.frameTruncated, startOffsetMs: offsetMs)
            }
        case 0:
            guard var partial = parser.partial else {
                parser.resetFrame()
                return
            }
            partial.wireSize += Int(clamping: parser.payloadSeen)
            if partial.payload.count < Self.messagePayloadCap {
                let room = Self.messagePayloadCap - partial.payload.count
                partial.payload.append(parser.payloadRecorded.prefix(room))
            }
            if parser.frameTruncated { partial.truncated = true }
            if partial.payload.count >= Self.messagePayloadCap { partial.truncated = true }
            if parser.fin {
                emitMessage(direction: direction, opcode: partial.opcode,
                            rsv1: partial.rsv1, payload: partial.payload,
                            wireSize: partial.wireSize,
                            truncated: partial.truncated, offsetMs: partial.startOffsetMs)
                parser.partial = nil
            } else {
                parser.partial = partial
            }
        default:
            break
        }
        parser.resetFrame()
    }

    private func emitMessage(direction: WSFrameDirection, opcode: Int, rsv1: Bool,
                             payload: Data, wireSize: Int, truncated: Bool, offsetMs: Int) {
        guard storedMessages.count < Self.maxMessages else { return }
        var display = payload
        var compressed = false
        if rsv1, permessageDeflate, !truncated,
           let inflated = Self.decompressMessage(payload) {
            display = inflated
            compressed = true
        }
        storedMessages.append(WSMessageRecord(
            direction: direction, offsetMs: offsetMs, opcode: opcode,
            payload: display, originalSize: wireSize,
            compressed: compressed, truncated: truncated))
    }

    /// permessage-deflate 消息体：raw DEFLATE 数据块（BFINAL 未置位）后接
    /// 00 00 FF FF 空同步块。保留尾标记喂入流式解码器可完整产出消息字节，
    /// 只是流不会报 END（`.partial` 即完整消息），BFINAL 完整的变体则 `.success`。
    static func decompressMessage(_ data: Data) -> Data? {
        guard !data.isEmpty else { return nil }
        switch HTTPBodyDecoder.decompress(data, encoding: "deflate",
                                          maxOutputBytes: messagePayloadCap) {
        case .success(let data), .partial(let data, _):
            return data.isEmpty ? nil : data
        case .limitExceeded, .failed:
            return nil
        }
    }
}
