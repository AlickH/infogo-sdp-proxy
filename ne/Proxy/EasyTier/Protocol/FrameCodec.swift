import Foundation

enum FrameCodecError: Error, Equatable {
    case unknownProtocolVersion(UInt8)
    case unknownFrameType(UInt8)
    case unknownControlMessage(UInt8)
    case truncatedFrame
    case invalidPayloadLength
    case malformedPayload
    case payloadTooLarge
}

enum FrameCodec {
    private enum ControlType: UInt8 {
        case hello = 1
        case sessionOffer = 2
        case sessionAnswer = 3
        case routeUpdate = 4
        case peerPing = 5
        case peerPong = 6
        case punch = 7
        case punchCandidates = 8
    }

    /// 单帧上限：一条 UDP datagram 必须放得下，不然 UDP 传输会直接失败。
    static let maximumFrameLength = 60 * 1024

    static func encode(_ frame: CoreFrame) throws -> Data {
        let payload = try encodePayload(frame.payload)
        guard CoreFrame.headerLength + payload.count <= maximumFrameLength else {
            throw FrameCodecError.payloadTooLarge
        }
        var data = Data()
        data.reserveCapacity(CoreFrame.headerLength + payload.count)

        data.append(CoreFrame.protocolVersion)
        data.append(frame.type.rawValue)
        data.appendUInt16(frame.flags)
        data.appendUInt64(frame.sender.rawValue)
        data.appendUInt64(frame.receiver.rawValue)
        data.appendUInt64(frame.sequence)
        data.appendUInt32(UInt32(payload.count))
        data.append(payload)
        return data
    }

    static func decode(_ data: Data) throws -> CoreFrame {
        guard data.count >= CoreFrame.headerLength else {
            throw FrameCodecError.truncatedFrame
        }

        var cursor = DataCursor(data)
        let version = try cursor.readUInt8()
        guard version == CoreFrame.protocolVersion else {
            throw FrameCodecError.unknownProtocolVersion(version)
        }

        let typeRaw = try cursor.readUInt8()
        guard let type = CoreFrameType(rawValue: typeRaw) else {
            throw FrameCodecError.unknownFrameType(typeRaw)
        }

        let flags = try cursor.readUInt16()
        let sender = PeerID(try cursor.readUInt64())
        let receiver = PeerID(try cursor.readUInt64())
        let sequence = try cursor.readUInt64()
        let payloadLength = Int(try cursor.readUInt32())

        guard payloadLength == data.count - CoreFrame.headerLength else {
            throw FrameCodecError.invalidPayloadLength
        }

        let payloadBytes = try cursor.readData(count: payloadLength)
        let payload = try decodePayload(payloadBytes, type: type)

        return CoreFrame(
            type: type,
            flags: flags,
            sender: sender,
            receiver: receiver,
            sequence: sequence,
            payload: payload
        )
    }

    private static func encodePayload(_ payload: CoreFramePayload) throws -> Data {
        switch payload {
        case .control(let message):
            return try encodeControlMessage(message)
        case .data(let packet):
            return packet.encryptedIPPacket
        }
    }

    private static func decodePayload(_ data: Data, type: CoreFrameType) throws -> CoreFramePayload {
        switch type {
        case .control:
            return .control(try decodeControlMessage(data))
        case .data:
            return .data(DataPacket(encryptedIPPacket: data))
        }
    }

    private static func encodeControlMessage(_ message: ControlMessage) throws -> Data {
        var data = Data()

        switch message {
        case .hello(let hello):
            data.append(ControlType.hello.rawValue)
            try data.appendString(hello.hostname)
            try data.appendOptionalString(hello.virtualIPv4)
            try data.appendOptionalString(hello.virtualIPv6)
            data.appendDataField(hello.publicKey)
            try data.appendString(hello.version)
            data.appendUInt16(hello.flags)
            data.append(hello.natType)
        case .sessionOffer(let payload):
            data.append(ControlType.sessionOffer.rawValue)
            data.appendDataField(payload)
        case .sessionAnswer(let payload):
            data.append(ControlType.sessionAnswer.rawValue)
            data.appendDataField(payload)
        case .routeUpdate(let payload):
            data.append(ControlType.routeUpdate.rawValue)
            data.appendDataField(payload)
        case .peerPing(let nonce):
            data.append(ControlType.peerPing.rawValue)
            data.appendUInt64(nonce)
        case .peerPong(let nonce):
            data.append(ControlType.peerPong.rawValue)
            data.appendUInt64(nonce)
        case .punch(let payload):
            data.append(ControlType.punch.rawValue)
            data.appendDataField(payload)
        case .punchCandidates(let payload):
            data.append(ControlType.punchCandidates.rawValue)
            data.appendDataField(payload)
        }

        return data
    }

    private static func decodeControlMessage(_ data: Data) throws -> ControlMessage {
        var cursor = DataCursor(data)
        let rawType = try cursor.readUInt8()
        guard let type = ControlType(rawValue: rawType) else {
            throw FrameCodecError.unknownControlMessage(rawType)
        }

        let message: ControlMessage
        switch type {
        case .hello:
            message = .hello(ControlMessage.Hello(
                hostname: try cursor.readString(),
                virtualIPv4: try cursor.readOptionalString(),
                virtualIPv6: try cursor.readOptionalString(),
                publicKey: try cursor.readDataField(),
                version: try cursor.readString(),
                flags: try cursor.readUInt16(),
                natType: try cursor.readUInt8()
            ))
        case .sessionOffer:
            message = .sessionOffer(try cursor.readDataField())
        case .sessionAnswer:
            message = .sessionAnswer(try cursor.readDataField())
        case .routeUpdate:
            message = .routeUpdate(try cursor.readDataField())
        case .peerPing:
            message = .peerPing(try cursor.readUInt64())
        case .peerPong:
            message = .peerPong(try cursor.readUInt64())
        case .punch:
            message = .punch(try cursor.readDataField())
        case .punchCandidates:
            message = .punchCandidates(try cursor.readDataField())
        }

        guard cursor.isAtEnd else {
            throw FrameCodecError.malformedPayload
        }

        return message
    }
}

struct DataCursor {
    private let data: Data
    private var offset = 0

    init(_ data: Data) {
        self.data = data
    }

    var isAtEnd: Bool {
        offset == data.count
    }

    mutating func readUInt8() throws -> UInt8 {
        guard offset + 1 <= data.count else {
            throw FrameCodecError.truncatedFrame
        }
        defer { offset += 1 }
        return data[offset]
    }

    mutating func readUInt16() throws -> UInt16 {
        let bytes = try readBytes(count: 2)
        return (UInt16(bytes[0]) << 8) | UInt16(bytes[1])
    }

    mutating func readUInt32() throws -> UInt32 {
        let bytes = try readBytes(count: 4)
        return bytes.reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
    }

    mutating func readUInt64() throws -> UInt64 {
        let bytes = try readBytes(count: 8)
        return bytes.reduce(UInt64(0)) { ($0 << 8) | UInt64($1) }
    }

    mutating func readBool() throws -> Bool {
        switch try readUInt8() {
        case 0:
            return false
        case 1:
            return true
        default:
            throw FrameCodecError.malformedPayload
        }
    }

    mutating func readData(count: Int) throws -> Data {
        guard count >= 0, offset + count <= data.count else {
            throw FrameCodecError.truncatedFrame
        }
        let range = offset..<(offset + count)
        offset += count
        return data.subdata(in: range)
    }

    mutating func readDataField() throws -> Data {
        try readData(count: Int(readUInt32()))
    }

    mutating func readString() throws -> String {
        let bytes = try readData(count: Int(readUInt16()))
        guard let value = String(data: bytes, encoding: .utf8) else {
            throw FrameCodecError.malformedPayload
        }
        return value
    }

    mutating func readOptionalString() throws -> String? {
        switch try readUInt8() {
        case 0:
            return nil
        case 1:
            return try readString()
        default:
            throw FrameCodecError.malformedPayload
        }
    }

    private mutating func readBytes(count: Int) throws -> [UInt8] {
        Array(try readData(count: count))
    }
}
