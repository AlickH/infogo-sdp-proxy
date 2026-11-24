import Foundation

/// kcptun 默认在 smux 外面再套一层 snappy 流压缩（`std.CompStream`）。
///
/// 线上格式就是 `github.com/golang/snappy` 的 framed 格式：
///
///     [0xff][len=6]sNaPpY                     流标识，只出现一次
///     [0x00|0x01][len 3 字节小端][CRC32C(4)][数据]
///
/// 0x00 是 snappy 块压缩，0x01 是未压缩。写方向只发未压缩块（Go 的 Reader
/// 同样接受），读方向必须能解 0x00，因为 kcptun 服务端会压缩。
enum KCPTunSnappy {
    static let blockSize = 65536
    static let streamIdentifier: [UInt8] = [0xff, 0x06, 0x00, 0x00, 0x73, 0x4e, 0x61, 0x50, 0x70, 0x59]

    static func maskedCRC32C(_ bytes: [UInt8]) -> UInt32 {
        let crc = CRC32C.checksum(bytes)
        return ((crc >> 15) | (crc << 17)) &+ 0xa282_ead8
    }
}

struct KCPTunProtocolError: LocalizedError {
    let message: String
    var errorDescription: String? { "kcptun 协议错误：\(message)" }
}

/// 写方向：把字节流切成未压缩的 snappy framed 块。
final class KCPTunSnappyWriter {
    private var headerSent = false

    /// 返回应当喂给 KCP 的字节（每个写调用都会 flush，与 `CompStream.Write` 一致）。
    func write(_ bytes: [UInt8]) -> [UInt8] {
        var out: [UInt8] = []
        if !headerSent {
            out.append(contentsOf: KCPTunSnappy.streamIdentifier)
            headerSent = true
        }
        var offset = 0
        while offset < bytes.count {
            let count = min(KCPTunSnappy.blockSize, bytes.count - offset)
            let chunk = Array(bytes[offset..<(offset + count)])
            out.append(0x01)
            let length = count + 4
            out.append(UInt8(length & 0xff))
            out.append(UInt8((length >> 8) & 0xff))
            out.append(UInt8((length >> 16) & 0xff))
            let crc = KCPTunSnappy.maskedCRC32C(chunk)
            out.append(UInt8(crc & 0xff))
            out.append(UInt8((crc >> 8) & 0xff))
            out.append(UInt8((crc >> 16) & 0xff))
            out.append(UInt8((crc >> 24) & 0xff))
            out.append(contentsOf: chunk)
            offset += count
        }
        return out
    }
}

/// 读方向：解 framed 流（0x00 压缩块与 0x01 未压缩块都要支持）。
final class KCPTunSnappyReader {
    private var buffer: [UInt8] = []
    private var sawIdentifier = false

    func feed(_ bytes: [UInt8]) throws -> [UInt8] {
        buffer.append(contentsOf: bytes)
        var output: [UInt8] = []
        var cursor = 0
        while buffer.count - cursor >= 4 {
            let type = buffer[cursor]
            let length = Int(buffer[cursor + 1])
                | (Int(buffer[cursor + 2]) << 8)
                | (Int(buffer[cursor + 3]) << 16)
            guard length <= 16 * 1024 * 1024 else {
                throw KCPTunProtocolError(message: "snappy 块长度非法：\(length)")
            }
            guard buffer.count - cursor - 4 >= length else { break }
            let start = cursor + 4
            let end = start + length

            switch type {
            case 0xff:
                guard length == 6, Array(buffer[start..<end]) == Array("sNaPpY".utf8) else {
                    throw KCPTunProtocolError(message: "snappy 流标识不匹配")
                }
                sawIdentifier = true
            case 0x80...0xfd, 0xfe:
                // Snappy framed 规范：0x80..0xfd 为保留可跳过块，0xfe 为填充块。
                break
            case 0x00, 0x01:
                guard sawIdentifier else {
                    throw KCPTunProtocolError(message: "snappy 数据块出现在流标识之前")
                }
                guard length >= 4 else {
                    throw KCPTunProtocolError(message: "snappy 块缺少校验和")
                }
                let crc = UInt32(buffer[start]) | (UInt32(buffer[start + 1]) << 8)
                    | (UInt32(buffer[start + 2]) << 16) | (UInt32(buffer[start + 3]) << 24)
                let body = Array(buffer[(start + 4)..<end])
                let plain = type == 0x00 ? try SnappyBlock.decompress(body) : body
                guard KCPTunSnappy.maskedCRC32C(plain) == crc else {
                    throw KCPTunProtocolError(message: "snappy 块 CRC 不匹配")
                }
                output.append(contentsOf: plain)
            default:
                throw KCPTunProtocolError(message: "未知 snappy 块类型 \(type)")
            }
            cursor = end
        }
        if cursor > 0 { buffer.removeFirst(cursor) }
        return output
    }
}

/// snappy 块格式解压（`github.com/golang/snappy` 的 block 编码）。
enum SnappyBlock {
    static func decompress(_ input: [UInt8]) throws -> [UInt8] {
        var cursor = 0
        let declared = try readVarint(input, &cursor)
        guard declared >= 0 else { throw KCPTunProtocolError(message: "snappy 长度非法") }
        var output: [UInt8] = []
        output.reserveCapacity(declared)

        while cursor < input.count {
            let tag = input[cursor]
            cursor += 1
            switch tag & 0x03 {
            case 0:
                var length = Int(tag >> 2)
                if length < 60 {
                    length += 1
                } else {
                    let count = length - 59
                    guard count <= 4, input.count - cursor >= count else {
                        throw KCPTunProtocolError(message: "snappy 字面量长度截断")
                    }
                    length = 0
                    for i in 0..<count {
                        length |= Int(input[cursor + i]) << (8 * i)
                    }
                    length += 1
                    cursor += count
                }
                guard input.count - cursor >= length else {
                    throw KCPTunProtocolError(message: "snappy 字面量截断")
                }
                output.append(contentsOf: input[cursor..<(cursor + length)])
                cursor += length
            case 1:
                let length = 4 + Int((tag >> 2) & 0x07)
                guard cursor < input.count else {
                    throw KCPTunProtocolError(message: "snappy 复制偏移截断")
                }
                let offset = (Int(tag >> 5) << 8) | Int(input[cursor])
                cursor += 1
                try copyBack(&output, offset: offset, length: length)
            case 2:
                let length = Int(tag >> 2) + 1
                guard input.count - cursor >= 2 else {
                    throw KCPTunProtocolError(message: "snappy 复制偏移截断")
                }
                let offset = Int(input[cursor]) | (Int(input[cursor + 1]) << 8)
                cursor += 2
                try copyBack(&output, offset: offset, length: length)
            default:
                let length = Int(tag >> 2) + 1
                guard input.count - cursor >= 4 else {
                    throw KCPTunProtocolError(message: "snappy 复制偏移截断")
                }
                let offset = Int(input[cursor]) | (Int(input[cursor + 1]) << 8)
                    | (Int(input[cursor + 2]) << 16) | (Int(input[cursor + 3]) << 24)
                cursor += 4
                try copyBack(&output, offset: offset, length: length)
            }
            guard output.count <= declared else {
                throw KCPTunProtocolError(message: "snappy 输出超过声明长度")
            }
        }
        guard output.count == declared else {
            throw KCPTunProtocolError(message: "snappy 输出长度 \(output.count) != \(declared)")
        }
        return output
    }

    /// snappy 的复制允许 offset < length（同一段重复），必须逐字节复制。
    private static func copyBack(_ output: inout [UInt8], offset: Int, length: Int) throws {
        guard offset > 0, offset <= output.count else {
            throw KCPTunProtocolError(message: "snappy 复制偏移非法：\(offset)")
        }
        output.reserveCapacity(output.count + length)
        var index = output.count - offset
        for _ in 0..<length {
            output.append(output[index])
            index += 1
        }
    }

    private static func readVarint(_ input: [UInt8], _ cursor: inout Int) throws -> Int {
        var value = 0
        var shift = 0
        while cursor < input.count {
            let byte = input[cursor]
            cursor += 1
            value |= Int(byte & 0x7f) << shift
            if byte & 0x80 == 0 { return value }
            shift += 7
            guard shift < 64 else { break }
        }
        throw KCPTunProtocolError(message: "snappy 长度 varint 截断")
    }
}

/// Castagnoli CRC32（snappy framed 用），多项式 0x82F63B78。
enum CRC32C {
    private static let table: [UInt32] = (0..<256).map { index in
        var value = UInt32(index)
        for _ in 0..<8 {
            value = (value & 1) != 0 ? (0x82F6_3B78 ^ (value >> 1)) : (value >> 1)
        }
        return value
    }

    static func checksum(_ bytes: [UInt8]) -> UInt32 {
        var crc: UInt32 = 0xFFFF_FFFF
        for byte in bytes {
            crc = table[Int((crc ^ UInt32(byte)) & 0xff)] ^ (crc >> 8)
        }
        return crc ^ 0xFFFF_FFFF
    }
}
