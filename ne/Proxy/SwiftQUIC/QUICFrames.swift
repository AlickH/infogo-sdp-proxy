import Foundation

/// ACK 帧：ranges 按 RFC 9000 §19.3 的首尾区间（降序）。
struct QUICAckFrame {
    let largestAcknowledged: UInt64
    let ackDelay: UInt64
    let ranges: [(start: UInt64, end: UInt64)]

    var smallestAcknowledged: UInt64 { ranges.last?.start ?? largestAcknowledged }
}

/// QUIC v1 帧。
enum QUICFrame {
    case padding(Int)
    case ping
    case ack(QUICAckFrame)
    case resetStream(streamID: UInt64, applicationError: UInt64, finalSize: UInt64)
    case stopSending(streamID: UInt64, applicationError: UInt64)
    case crypto(offset: UInt64, data: [UInt8])
    case newToken([UInt8])
    case stream(streamID: UInt64, offset: UInt64, fin: Bool, data: [UInt8])
    case maxData(UInt64)
    case maxStreamData(streamID: UInt64, maximum: UInt64)
    case maxStreams(bidirectional: Bool, maximum: UInt64)
    case dataBlocked(UInt64)
    case streamDataBlocked(streamID: UInt64, maximum: UInt64)
    case streamsBlocked(bidirectional: Bool, maximum: UInt64)
    case newConnectionID(sequence: UInt64, retirePriorTo: UInt64,
                         connectionID: [UInt8], resetToken: [UInt8])
    case retireConnectionID(UInt64)
    case pathChallenge([UInt8])
    case pathResponse([UInt8])
    case connectionClose(errorCode: UInt64, frameType: UInt64?, reason: String)
    case handshakeDone
    case datagram([UInt8])

    /// ACK/PADDING/CONNECTION_CLOSE 之外都要求对端确认。
    var isAckEliciting: Bool {
        switch self {
        case .padding, .ack, .connectionClose: return false
        default: return true
        }
    }

    static func parse(_ reader: inout QUICReader) throws -> QUICFrame {
        let type = try reader.readVarint()
        switch type {
        case 0x00:
            var count = 1
            while let next = reader.bytes[safe: reader.offset], next == 0x00 {
                reader.offset += 1
                count += 1
            }
            return .padding(count)
        case 0x01:
            return .ping
        case 0x02, 0x03:
            let largest = try reader.readVarint()
            let delay = try reader.readVarint()
            let rangeCount = try reader.readVarint()
            let firstRange = try reader.readVarint()
            guard firstRange < 1 << 62, rangeCount < 1024 else {
                throw QUICError.protocolViolation("ACK 范围过大")
            }
            var ranges: [(start: UInt64, end: UInt64)] = []
            var end = largest
            guard end >= firstRange else {
                throw QUICError.protocolViolation("ACK 最大值小于范围长度")
            }
            ranges.append((end - firstRange, end))
            if rangeCount > 0 {
                for _ in 0..<rangeCount {
                    let gap = try reader.readVarint()
                    let length = try reader.readVarint()
                    guard gap < 1 << 62, length < 1 << 62 else {
                        throw QUICError.protocolViolation("ACK 间隙非法")
                    }
                    let nextEnd = ranges[ranges.count - 1].start
                    guard nextEnd >= gap + 2, nextEnd - gap - 2 >= length else {
                        throw QUICError.protocolViolation("ACK 范围下溢")
                    }
                    end = nextEnd - gap - 2
                    ranges.append((end - length, end))
                }
            }
            if type == 0x03 {
                _ = try reader.readVarint() // ECT0 Count
                _ = try reader.readVarint() // ECT1 Count
                _ = try reader.readVarint() // ECN-CE Count
            }
            return .ack(QUICAckFrame(largestAcknowledged: largest,
                                     ackDelay: delay, ranges: ranges))
        case 0x04:
            let streamID = try reader.readVarint()
            let error = try reader.readVarint()
            let finalSize = try reader.readVarint()
            return .resetStream(streamID: streamID, applicationError: error,
                                finalSize: finalSize)
        case 0x05:
            let streamID = try reader.readVarint()
            let error = try reader.readVarint()
            return .stopSending(streamID: streamID, applicationError: error)
        case 0x06:
            let offset = try reader.readVarint()
            let length = try reader.readLength(Int64.max)
            return .crypto(offset: offset, data: try reader.readBytes(length))
        case 0x07:
            let length = try reader.readLength(Int64.max)
            return .newToken(try reader.readBytes(length))
        case 0x08...0x0f:
            let streamID = try reader.readVarint()
            let hasOffset = type & 0x04 != 0
            let hasLength = type & 0x02 != 0
            let fin = type & 0x01 != 0
            let offset = hasOffset ? try reader.readVarint() : 0
            let length = hasLength ? try reader.readLength(Int64.max) : reader.remaining
            guard offset < 1 << 62 else {
                throw QUICError.protocolViolation("STREAM 偏移溢出")
            }
            return .stream(streamID: streamID, offset: offset, fin: fin,
                           data: try reader.readBytes(length))
        case 0x10:
            return .maxData(try reader.readVarint())
        case 0x11:
            let streamID = try reader.readVarint()
            return .maxStreamData(streamID: streamID, maximum: try reader.readVarint())
        case 0x12, 0x13:
            let maximum = try reader.readVarint()
            return .maxStreams(bidirectional: type == 0x12, maximum: maximum)
        case 0x14:
            return .dataBlocked(try reader.readVarint())
        case 0x15:
            let streamID = try reader.readVarint()
            return .streamDataBlocked(streamID: streamID, maximum: try reader.readVarint())
        case 0x16, 0x17:
            let maximum = try reader.readVarint()
            return .streamsBlocked(bidirectional: type == 0x16, maximum: maximum)
        case 0x18:
            let sequence = try reader.readVarint()
            let retire = try reader.readVarint()
            let length = Int(try reader.readByte())
            guard length <= 20 else {
                throw QUICError.protocolViolation("NEW_CONNECTION_ID 的 CID 过长")
            }
            let cid = try reader.readBytes(length)
            let token = try reader.readBytes(16)
            return .newConnectionID(sequence: sequence, retirePriorTo: retire,
                                    connectionID: cid, resetToken: token)
        case 0x19:
            return .retireConnectionID(try reader.readVarint())
        case 0x1a:
            return .pathChallenge(try reader.readBytes(8))
        case 0x1b:
            return .pathResponse(try reader.readBytes(8))
        case 0x1c:
            let code = try reader.readVarint()
            let frameType = try reader.readVarint()
            let length = try reader.readLength(Int64.max)
            let reason = String(bytes: try reader.readBytes(length), encoding: .utf8) ?? ""
            return .connectionClose(errorCode: code, frameType: frameType,
                                    reason: reason)
        case 0x1d:
            let code = try reader.readVarint()
            let length = try reader.readLength(Int64.max)
            let reason = String(bytes: try reader.readBytes(length), encoding: .utf8) ?? ""
            return .connectionClose(errorCode: code, frameType: nil, reason: reason)
        case 0x1e:
            return .handshakeDone
        case 0x30:
            return .datagram(try reader.readBytes(reader.remaining))
        case 0x31:
            let length = try reader.readLength(Int64.max)
            return .datagram(try reader.readBytes(length))
        default:
            throw QUICError.protocolViolation(
                String(format: "未知帧类型 0x%llx", type))
        }
    }

    func append(to writer: inout QUICWriter) {
        switch self {
        case .padding(let count):
            writer.appendPadding(count)
        case .ping:
            writer.appendVarint(0x01)
        case .ack(let frame):
            writer.appendVarint(0x02)
            writer.appendVarint(frame.largestAcknowledged)
            writer.appendVarint(frame.ackDelay)
            writer.appendVarint(UInt64(max(0, frame.ranges.count - 1)))
            guard let first = frame.ranges.first else { return }
            writer.appendVarint(first.end - first.start)
            var previous = first
            for range in frame.ranges.dropFirst() {
                writer.appendVarint(previous.start - range.end - 2)
                writer.appendVarint(range.end - range.start)
                previous = range
            }
        case .resetStream(let streamID, let error, let finalSize):
            writer.appendVarint(0x04)
            writer.appendVarint(streamID)
            writer.appendVarint(error)
            writer.appendVarint(finalSize)
        case .stopSending(let streamID, let error):
            writer.appendVarint(0x05)
            writer.appendVarint(streamID)
            writer.appendVarint(error)
        case .crypto(let offset, let data):
            writer.appendVarint(0x06)
            writer.appendVarint(offset)
            writer.appendVarint(UInt64(data.count))
            writer.append(data)
        case .newToken(let token):
            writer.appendVarint(0x07)
            writer.appendVarint(UInt64(token.count))
            writer.append(token)
        case .stream(let streamID, let offset, let fin, let data):
            writer.appendVarint(0x08 | 0x04 | 0x02 | (fin ? 0x01 : 0x00))
            writer.appendVarint(streamID)
            writer.appendVarint(offset)
            writer.appendVarint(UInt64(data.count))
            writer.append(data)
        case .maxData(let maximum):
            writer.appendVarint(0x10)
            writer.appendVarint(maximum)
        case .maxStreamData(let streamID, let maximum):
            writer.appendVarint(0x11)
            writer.appendVarint(streamID)
            writer.appendVarint(maximum)
        case .maxStreams(let bidirectional, let maximum):
            writer.appendVarint(bidirectional ? 0x12 : 0x13)
            writer.appendVarint(maximum)
        case .dataBlocked(let maximum):
            writer.appendVarint(0x14)
            writer.appendVarint(maximum)
        case .streamDataBlocked(let streamID, let maximum):
            writer.appendVarint(0x15)
            writer.appendVarint(streamID)
            writer.appendVarint(maximum)
        case .streamsBlocked(let bidirectional, let maximum):
            writer.appendVarint(bidirectional ? 0x16 : 0x17)
            writer.appendVarint(maximum)
        case .newConnectionID(let sequence, let retire, let cid, let token):
            writer.appendVarint(0x18)
            writer.appendVarint(sequence)
            writer.appendVarint(retire)
            writer.append(UInt8(cid.count))
            writer.append(cid)
            writer.append(token)
        case .retireConnectionID(let sequence):
            writer.appendVarint(0x19)
            writer.appendVarint(sequence)
        case .pathChallenge(let data):
            writer.appendVarint(0x1a)
            writer.append(data)
        case .pathResponse(let data):
            writer.appendVarint(0x1b)
            writer.append(data)
        case .connectionClose(let code, let frameType, let reason):
            let payload = [UInt8](reason.utf8)
            if let frameType {
                writer.appendVarint(0x1c)
                writer.appendVarint(code)
                writer.appendVarint(frameType)
                writer.appendVarint(UInt64(payload.count))
                writer.append(payload)
            } else {
                writer.appendVarint(0x1d)
                writer.appendVarint(code)
                writer.appendVarint(UInt64(payload.count))
                writer.append(payload)
            }
        case .handshakeDone:
            writer.appendVarint(0x1e)
        case .datagram(let data):
            writer.appendVarint(0x31)
            writer.appendVarint(UInt64(data.count))
            writer.append(data)
        }
    }
}

private extension Array {
    subscript(safe index: Int) -> Element? {
        indices.contains(index) ? self[index] : nil
    }
}
