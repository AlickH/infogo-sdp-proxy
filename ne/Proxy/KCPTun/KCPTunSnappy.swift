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
        maskedCRC32C(bytes[...])
    }

    @inline(__always)
    static func maskedCRC32C(_ bytes: ArraySlice<UInt8>) -> UInt32 {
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
        let blocks = bytes.isEmpty ? 0 : (bytes.count + KCPTunSnappy.blockSize - 1) / KCPTunSnappy.blockSize
        var out: [UInt8] = []
        out.reserveCapacity((headerSent ? 0 : KCPTunSnappy.streamIdentifier.count) + bytes.count + blocks * 8)
        if !headerSent {
            out.append(contentsOf: KCPTunSnappy.streamIdentifier)
            headerSent = true
        }
        var offset = 0
        while offset < bytes.count {
            let count = min(KCPTunSnappy.blockSize, bytes.count - offset)
            let slice = bytes[offset..<(offset + count)]
            out.append(0x01)
            let length = count + 4
            out.append(UInt8(length & 0xff))
            out.append(UInt8((length >> 8) & 0xff))
            out.append(UInt8((length >> 16) & 0xff))
            let crc = KCPTunSnappy.maskedCRC32C(slice)
            out.append(UInt8(crc & 0xff))
            out.append(UInt8((crc >> 8) & 0xff))
            out.append(UInt8((crc >> 16) & 0xff))
            out.append(UInt8((crc >> 24) & 0xff))
            out.append(contentsOf: slice)
            offset += count
        }
        return out
    }
}

/// 读方向：解 framed 流（0x00 压缩块与 0x01 未压缩块都要支持）。
final class KCPTunSnappyReader {
    private static let identifierPayload: [UInt8] = Array("sNaPpY".utf8)

    private var buffer: [UInt8] = []
    private var bufferOffset = 0
    private var sawIdentifier = false

    func feed(_ bytes: [UInt8]) throws -> [UInt8] {
        if bufferOffset == buffer.count {
            buffer = bytes
            bufferOffset = 0
        } else {
            buffer.append(contentsOf: bytes)
        }
        var output: [UInt8] = []
        while buffer.count - bufferOffset >= 4 {
            let cursor = bufferOffset
            let type = buffer[cursor]
            let length = Int(buffer[cursor + 1])
                | (Int(buffer[cursor + 2]) << 8)
                | (Int(buffer[cursor + 3]) << 16)
            let maxFrameLen = (type == 0x00 || type == 0x01) ? 80 * 1024 : 64 * 1024
            guard length <= maxFrameLen else {
                throw KCPTunProtocolError(message: "snappy 块长度非法：\(length)")
            }
            guard buffer.count - cursor - 4 >= length else { break }
            let start = cursor + 4
            let end = start + length

            switch type {
            case 0xff:
                guard length == 6, buffer[start..<end].elementsEqual(Self.identifierPayload) else {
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
                let body = buffer[(start + 4)..<end]
                if type == 0x01 {
                    guard KCPTunSnappy.maskedCRC32C(body) == crc else {
                        throw KCPTunProtocolError(message: "snappy 块 CRC 不匹配")
                    }
                    output.append(contentsOf: body)
                } else {
                    let plain = try SnappyBlock.decompress(body)
                    guard KCPTunSnappy.maskedCRC32C(plain) == crc else {
                        throw KCPTunProtocolError(message: "snappy 块 CRC 不匹配")
                    }
                    output.append(contentsOf: plain)
                }
            default:
                throw KCPTunProtocolError(message: "未知 snappy 块类型 \(type)")
            }
            bufferOffset = end
        }
        if bufferOffset == buffer.count {
            buffer.removeAll(keepingCapacity: true)
            bufferOffset = 0
        } else if bufferOffset >= 65536 && bufferOffset * 2 >= buffer.count {
            buffer.removeFirst(bufferOffset)
            bufferOffset = 0
        }
        return output
    }
}

/// snappy 块格式解压（`github.com/golang/snappy` 的 block 编码）。
enum SnappyBlock {
    static func decompress(_ input: [UInt8]) throws -> [UInt8] {
        try decompress(input[...])
    }

    static func decompress(_ input: ArraySlice<UInt8>,
                           maxUncompressedSize: Int = KCPTunSnappy.blockSize) throws -> [UInt8] {
        var cursor = input.startIndex
        let endIdx = input.endIndex
        let declared = try readVarint(input, &cursor)
        guard declared >= 0, declared <= maxUncompressedSize else {
            throw KCPTunProtocolError(message: "snappy 长度非法：\(declared)")
        }
        var output: [UInt8] = []
        output.reserveCapacity(declared)

        while cursor < endIdx {
            let tag = input[cursor]
            cursor += 1
            switch tag & 0x03 {
            case 0:
                var length = Int(tag >> 2)
                if length < 60 {
                    length += 1
                } else {
                    let count = length - 59
                    guard count <= 4, endIdx - cursor >= count else {
                        throw KCPTunProtocolError(message: "snappy 字面量长度截断")
                    }
                    length = 0
                    for i in 0..<count {
                        length |= Int(input[cursor + i]) << (8 * i)
                    }
                    length += 1
                    cursor += count
                }
                guard endIdx - cursor >= length else {
                    throw KCPTunProtocolError(message: "snappy 字面量截断")
                }
                output.append(contentsOf: input[cursor..<(cursor + length)])
                cursor += length
            case 1:
                let length = 4 + Int((tag >> 2) & 0x07)
                guard cursor < endIdx else {
                    throw KCPTunProtocolError(message: "snappy 复制偏移截断")
                }
                let offset = (Int(tag >> 5) << 8) | Int(input[cursor])
                cursor += 1
                try copyBack(&output, offset: offset, length: length)
            case 2:
                let length = Int(tag >> 2) + 1
                guard endIdx - cursor >= 2 else {
                    throw KCPTunProtocolError(message: "snappy 复制偏移截断")
                }
                let offset = Int(input[cursor]) | (Int(input[cursor + 1]) << 8)
                cursor += 2
                try copyBack(&output, offset: offset, length: length)
            default:
                let length = Int(tag >> 2) + 1
                guard endIdx - cursor >= 4 else {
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

    /// snappy 的复制允许 offset < length（同一段重复），非重叠时走块切片拷贝。
    private static func copyBack(_ output: inout [UInt8], offset: Int, length: Int) throws {
        guard offset > 0, offset <= output.count else {
            throw KCPTunProtocolError(message: "snappy 复制偏移非法：\(offset)")
        }
        let start = output.count - offset
        if offset >= length {
            output.append(contentsOf: output[start..<(start + length)])
            return
        }
        output.reserveCapacity(output.count + length)
        var index = start
        for _ in 0..<length {
            output.append(output[index])
            index += 1
        }
    }

    private static func readVarint(_ input: ArraySlice<UInt8>, _ cursor: inout Int) throws -> Int {
        var value: UInt64 = 0
        var shift = 0
        let endIdx = input.endIndex
        while cursor < endIdx {
            let byte = input[cursor]
            cursor += 1
            if shift > 63 || (shift == 63 && byte > 0x01) {
                throw KCPTunProtocolError(message: "snappy 长度 varint 溢出")
            }
            value |= UInt64(byte & 0x7f) << shift
            if byte & 0x80 == 0 {
                guard let exact = Int(exactly: value) else {
                    throw KCPTunProtocolError(message: "snappy 长度 varint 溢出")
                }
                return exact
            }
            shift += 7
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
        checksum(bytes[...])
    }

    static func checksum(_ bytes: ArraySlice<UInt8>) -> UInt32 {
        bytes.withUnsafeBufferPointer { buf in
            guard let base = buf.baseAddress else { return 0 }
            let count = buf.count
            var crc: UInt32 = 0xFFFF_FFFF
            return table.withUnsafeBufferPointer { tbl in
                let t = tbl.baseAddress!
                var i = 0
                while i < count {
                    crc = t[Int((crc ^ UInt32(base[i])) & 0xff)] ^ (crc >> 8)
                    i += 1
                }
                return crc ^ 0xFFFF_FFFF
            }
        }
    }
}
