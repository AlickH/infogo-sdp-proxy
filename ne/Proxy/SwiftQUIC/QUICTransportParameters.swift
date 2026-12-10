import Foundation

/// QUIC transport parameters（RFC 9000 §18）。
enum QUICTransportParameterID: UInt64 {
    case originalDestinationConnectionID = 0x00
    case maxIdleTimeout = 0x01
    case statelessResetToken = 0x02
    case maxUDPPayloadSize = 0x03
    case initialMaxData = 0x04
    case initialMaxStreamDataBidiLocal = 0x05
    case initialMaxStreamDataBidiRemote = 0x06
    case initialMaxStreamDataUni = 0x07
    case initialMaxStreamsBidi = 0x08
    case initialMaxStreamsUni = 0x09
    case ackDelayExponent = 0x0a
    case maxAckDelay = 0x0b
    case disableActiveMigration = 0x0c
    case preferredAddress = 0x0d
    case activeConnectionIDLimit = 0x0e
    case initialSourceConnectionID = 0x0f
    case retrySourceConnectionID = 0x10
    case maxDatagramFrameSize = 0x20
}

struct QUICTransportParameters {
    var maxIdleTimeout: UInt64 = 30_000
    var maxUDPPayloadSize: UInt64 = 1472
    var initialMaxData: UInt64 = 4 * 1024 * 1024
    var initialMaxStreamDataBidiLocal: UInt64 = 1024 * 1024
    var initialMaxStreamDataBidiRemote: UInt64 = 1024 * 1024
    var initialMaxStreamDataUni: UInt64 = 1024 * 1024
    var initialMaxStreamsBidi: UInt64 = 100
    var initialMaxStreamsUni: UInt64 = 100
    var ackDelayExponent: UInt64 = 3
    var maxAckDelay: UInt64 = 25
    var activeConnectionIDLimit: UInt64 = 4
    var maxDatagramFrameSize: UInt64 = 65535
    var initialSourceConnectionID: [UInt8] = []
    /// 只有服务端发送：客户端首个 Initial 的 DCID。
    var originalDestinationConnectionID: [UInt8]?
    /// 只有服务端发送（RFC 9000 §18.2）：本端 stateless reset token（16 字节）。
    /// 客户端发送该参数是协议错误，故只在服务端角色由调用方填入。
    var statelessResetToken: [UInt8]?

    /// 客户端要发送的参数。客户端不能发送服务端专属参数（ODCID/RETRY SCID/
    /// stateless reset token/preferred address）。
    func encoded() -> [UInt8] {
        var writer = QUICWriter()
        func parameter(_ id: UInt64, _ value: [UInt8]) {
            writer.appendVarint(id)
            writer.appendVarint(UInt64(value.count))
            writer.append(value)
        }
        func varintParameter(_ id: UInt64, _ value: UInt64) {
            parameter(id, QUICVarint.encode(value))
        }
        if let originalDestinationConnectionID {
            parameter(QUICTransportParameterID.originalDestinationConnectionID.rawValue,
                      originalDestinationConnectionID)
        }
        varintParameter(QUICTransportParameterID.maxIdleTimeout.rawValue, maxIdleTimeout)
        if let statelessResetToken, statelessResetToken.count == 16 {
            parameter(QUICTransportParameterID.statelessResetToken.rawValue,
                      statelessResetToken)
        }
        varintParameter(QUICTransportParameterID.maxUDPPayloadSize.rawValue, maxUDPPayloadSize)
        varintParameter(QUICTransportParameterID.initialMaxData.rawValue, initialMaxData)
        varintParameter(QUICTransportParameterID.initialMaxStreamDataBidiLocal.rawValue,
                        initialMaxStreamDataBidiLocal)
        varintParameter(QUICTransportParameterID.initialMaxStreamDataBidiRemote.rawValue,
                        initialMaxStreamDataBidiRemote)
        varintParameter(QUICTransportParameterID.initialMaxStreamDataUni.rawValue,
                        initialMaxStreamDataUni)
        varintParameter(QUICTransportParameterID.initialMaxStreamsBidi.rawValue,
                        initialMaxStreamsBidi)
        varintParameter(QUICTransportParameterID.initialMaxStreamsUni.rawValue,
                        initialMaxStreamsUni)
        varintParameter(QUICTransportParameterID.ackDelayExponent.rawValue, ackDelayExponent)
        varintParameter(QUICTransportParameterID.maxAckDelay.rawValue, maxAckDelay)
        varintParameter(QUICTransportParameterID.activeConnectionIDLimit.rawValue,
                        activeConnectionIDLimit)
        varintParameter(QUICTransportParameterID.maxDatagramFrameSize.rawValue,
                        maxDatagramFrameSize)
        parameter(QUICTransportParameterID.initialSourceConnectionID.rawValue,
                  initialSourceConnectionID)
        return writer.bytes
    }
}

/// 对端（服务端）的 transport parameters 解析结果。
struct QUICPeerTransportParameters {
    var originalDestinationConnectionID: [UInt8]?
    var initialSourceConnectionID: [UInt8]?
    var retrySourceConnectionID: [UInt8]?
    var statelessResetToken: [UInt8]?
    var maxIdleTimeout: UInt64 = 0
    var maxUDPPayloadSize: UInt64 = 65527
    var initialMaxData: UInt64 = 0
    var initialMaxStreamDataBidiLocal: UInt64 = 0
    var initialMaxStreamDataBidiRemote: UInt64 = 0
    var initialMaxStreamDataUni: UInt64 = 0
    var initialMaxStreamsBidi: UInt64 = 0
    var initialMaxStreamsUni: UInt64 = 0
    var ackDelayExponent: UInt64 = 3
    var maxAckDelay: UInt64 = 25
    var disableActiveMigration = false
    var activeConnectionIDLimit: UInt64 = 2
    var maxDatagramFrameSize: UInt64 = 0

    static func parse(_ data: [UInt8]) throws -> QUICPeerTransportParameters {
        var parameters = QUICPeerTransportParameters()
        var reader = QUICReader(data)
        var seen: Set<UInt64> = []
        while !reader.isAtEnd {
            let id = try reader.readVarint()
            guard seen.insert(id).inserted else {
                throw QUICError.protocolViolation("重复的 transport parameter 0x\(String(id, radix: 16))")
            }
            let length = try reader.readLength(Int64.max)
            let body = try reader.readBytes(length)
            var bodyReader = QUICReader(body)
            switch id {
            case QUICTransportParameterID.originalDestinationConnectionID.rawValue:
                parameters.originalDestinationConnectionID = body
            case QUICTransportParameterID.maxIdleTimeout.rawValue:
                parameters.maxIdleTimeout = try bodyReader.readVarint()
            case QUICTransportParameterID.statelessResetToken.rawValue:
                guard body.count == 16 else {
                    throw QUICError.protocolViolation("stateless_reset_token 长度不是 16")
                }
                parameters.statelessResetToken = body
            case QUICTransportParameterID.maxUDPPayloadSize.rawValue:
                parameters.maxUDPPayloadSize = try bodyReader.readVarint()
            case QUICTransportParameterID.initialMaxData.rawValue:
                parameters.initialMaxData = try bodyReader.readVarint()
            case QUICTransportParameterID.initialMaxStreamDataBidiLocal.rawValue:
                parameters.initialMaxStreamDataBidiLocal = try bodyReader.readVarint()
            case QUICTransportParameterID.initialMaxStreamDataBidiRemote.rawValue:
                parameters.initialMaxStreamDataBidiRemote = try bodyReader.readVarint()
            case QUICTransportParameterID.initialMaxStreamDataUni.rawValue:
                parameters.initialMaxStreamDataUni = try bodyReader.readVarint()
            case QUICTransportParameterID.initialMaxStreamsBidi.rawValue:
                parameters.initialMaxStreamsBidi = try bodyReader.readVarint()
            case QUICTransportParameterID.initialMaxStreamsUni.rawValue:
                parameters.initialMaxStreamsUni = try bodyReader.readVarint()
            case QUICTransportParameterID.ackDelayExponent.rawValue:
                parameters.ackDelayExponent = try bodyReader.readVarint()
            case QUICTransportParameterID.maxAckDelay.rawValue:
                parameters.maxAckDelay = try bodyReader.readVarint()
            case QUICTransportParameterID.disableActiveMigration.rawValue:
                guard body.isEmpty else {
                    throw QUICError.protocolViolation("disable_active_migration 必须为空")
                }
                parameters.disableActiveMigration = true
            case QUICTransportParameterID.activeConnectionIDLimit.rawValue:
                parameters.activeConnectionIDLimit = try bodyReader.readVarint()
            case QUICTransportParameterID.initialSourceConnectionID.rawValue:
                parameters.initialSourceConnectionID = body
            case QUICTransportParameterID.retrySourceConnectionID.rawValue:
                parameters.retrySourceConnectionID = body
            case QUICTransportParameterID.maxDatagramFrameSize.rawValue:
                parameters.maxDatagramFrameSize = try bodyReader.readVarint()
            default:
                continue  // 未知参数按 RFC 9000 §7.4.2 忽略
            }
            // 上面这些参数里，CID/token 是原始字节串；其余是单个 varint。
            let byteStringIDs: Set<UInt64> = [
                QUICTransportParameterID.originalDestinationConnectionID.rawValue,
                QUICTransportParameterID.statelessResetToken.rawValue,
                QUICTransportParameterID.initialSourceConnectionID.rawValue,
                QUICTransportParameterID.retrySourceConnectionID.rawValue,
            ]
            if !byteStringIDs.contains(id), !bodyReader.isAtEnd {
                throw QUICError.protocolViolation("transport parameter 尾部有多余字节")
            }
        }

        guard parameters.maxUDPPayloadSize >= 1200 else {
            throw QUICError.protocolViolation("max_udp_payload_size 小于 1200")
        }
        guard parameters.ackDelayExponent <= 20 else {
            throw QUICError.protocolViolation("ack_delay_exponent 大于 20")
        }
        guard parameters.maxAckDelay < 1 << 14 else {
            throw QUICError.protocolViolation("max_ack_delay 大于 2^14")
        }
        guard parameters.activeConnectionIDLimit >= 2 else {
            throw QUICError.protocolViolation("active_connection_id_limit 小于 2")
        }
        let cidLengths = [parameters.originalDestinationConnectionID?.count,
                          parameters.initialSourceConnectionID?.count,
                          parameters.retrySourceConnectionID?.count].compactMap { $0 }
        guard cidLengths.allSatisfy({ $0 <= 20 }) else {
            throw QUICError.protocolViolation("transport parameter 里的连接 ID 超过 20 字节")
        }
        return parameters
    }
}
