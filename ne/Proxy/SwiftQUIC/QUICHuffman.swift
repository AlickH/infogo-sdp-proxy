import Foundation

/// RFC 7541 Appendix B 的 Huffman 编码表。HTTP/2 的 HPACK 与 HTTP/3 的
/// QPACK 共用同一张表。
///
/// 只实现解码：本实现发出去的头部一律不压缩（H=0），对端编码器
/// （aioquic / hyper-h2）默认会做 Huffman，所以接收侧必须能解。
enum QUICHuffman {
    enum DecodeError: Error {
        case eos
        case invalidPadding
        case codeTooLong
    }

    /// 按 (码字长度, 码字) 建索引，一次位即可查表。
    private static let decodeTable: [UInt64: UInt16] = {
        var table: [UInt64: UInt16] = [:]
        table.reserveCapacity(codes.count)
        for symbol in 0..<codes.count {
            let key = UInt64(lengths[symbol]) << 32 | UInt64(codes[symbol])
            table[key] = UInt16(symbol)
        }
        return table
    }()

    static func decode(_ data: Data) throws -> Data {
        var out = Data()
        out.reserveCapacity(data.count)
        var code: UInt32 = 0
        var bits = 0
        for byte in data {
            for shift in stride(from: 7, through: 0, by: -1) {
                code = (code << 1) | UInt32((byte >> UInt8(shift)) & 1)
                bits += 1
                if let symbol = decodeTable[UInt64(bits) << 32 | UInt64(code)] {
                    // 256 是 EOS，不能出现在正常字符串里。
                    if symbol == 256 { throw DecodeError.eos }
                    out.append(UInt8(truncatingIfNeeded: symbol))
                    code = 0
                    bits = 0
                } else if bits > 30 {
                    throw DecodeError.codeTooLong
                }
            }
        }
        // 尾部不足 8 位的填充必须全为 1（EOS 的前缀）。
        if bits > 7 || (bits > 0 && code != (1 << UInt32(bits)) - 1) {
            throw DecodeError.invalidPadding
        }
        return out
    }

    private static let codes: [UInt32] = [
        0x00001ff8, 0x007fffd8, 0x0fffffe2, 0x0fffffe3, 0x0fffffe4, 0x0fffffe5,
        0x0fffffe6, 0x0fffffe7, 0x0fffffe8, 0x00ffffea, 0x3ffffffc, 0x0fffffe9,
        0x0fffffea, 0x3ffffffd, 0x0fffffeb, 0x0fffffec, 0x0fffffed, 0x0fffffee,
        0x0fffffef, 0x0ffffff0, 0x0ffffff1, 0x0ffffff2, 0x3ffffffe, 0x0ffffff3,
        0x0ffffff4, 0x0ffffff5, 0x0ffffff6, 0x0ffffff7, 0x0ffffff8, 0x0ffffff9,
        0x0ffffffa, 0x0ffffffb, 0x00000014, 0x000003f8, 0x000003f9, 0x00000ffa,
        0x00001ff9, 0x00000015, 0x000000f8, 0x000007fa, 0x000003fa, 0x000003fb,
        0x000000f9, 0x000007fb, 0x000000fa, 0x00000016, 0x00000017, 0x00000018,
        0x00000000, 0x00000001, 0x00000002, 0x00000019, 0x0000001a, 0x0000001b,
        0x0000001c, 0x0000001d, 0x0000001e, 0x0000001f, 0x0000005c, 0x000000fb,
        0x00007ffc, 0x00000020, 0x00000ffb, 0x000003fc, 0x00001ffa, 0x00000021,
        0x0000005d, 0x0000005e, 0x0000005f, 0x00000060, 0x00000061, 0x00000062,
        0x00000063, 0x00000064, 0x00000065, 0x00000066, 0x00000067, 0x00000068,
        0x00000069, 0x0000006a, 0x0000006b, 0x0000006c, 0x0000006d, 0x0000006e,
        0x0000006f, 0x00000070, 0x00000071, 0x00000072, 0x000000fc, 0x00000073,
        0x000000fd, 0x00001ffb, 0x0007fff0, 0x00001ffc, 0x00003ffc, 0x00000022,
        0x00007ffd, 0x00000003, 0x00000023, 0x00000004, 0x00000024, 0x00000005,
        0x00000025, 0x00000026, 0x00000027, 0x00000006, 0x00000074, 0x00000075,
        0x00000028, 0x00000029, 0x0000002a, 0x00000007, 0x0000002b, 0x00000076,
        0x0000002c, 0x00000008, 0x00000009, 0x0000002d, 0x00000077, 0x00000078,
        0x00000079, 0x0000007a, 0x0000007b, 0x00007ffe, 0x000007fc, 0x00003ffd,
        0x00001ffd, 0x0ffffffc, 0x000fffe6, 0x003fffd2, 0x000fffe7, 0x000fffe8,
        0x003fffd3, 0x003fffd4, 0x003fffd5, 0x007fffd9, 0x003fffd6, 0x007fffda,
        0x007fffdb, 0x007fffdc, 0x007fffdd, 0x007fffde, 0x00ffffeb, 0x007fffdf,
        0x00ffffec, 0x00ffffed, 0x003fffd7, 0x007fffe0, 0x00ffffee, 0x007fffe1,
        0x007fffe2, 0x007fffe3, 0x007fffe4, 0x001fffdc, 0x003fffd8, 0x007fffe5,
        0x003fffd9, 0x007fffe6, 0x007fffe7, 0x00ffffef, 0x003fffda, 0x001fffdd,
        0x000fffe9, 0x003fffdb, 0x003fffdc, 0x007fffe8, 0x007fffe9, 0x001fffde,
        0x007fffea, 0x003fffdd, 0x003fffde, 0x00fffff0, 0x001fffdf, 0x003fffdf,
        0x007fffeb, 0x007fffec, 0x001fffe0, 0x001fffe1, 0x003fffe0, 0x001fffe2,
        0x007fffed, 0x003fffe1, 0x007fffee, 0x007fffef, 0x000fffea, 0x003fffe2,
        0x003fffe3, 0x003fffe4, 0x007ffff0, 0x003fffe5, 0x003fffe6, 0x007ffff1,
        0x03ffffe0, 0x03ffffe1, 0x000fffeb, 0x0007fff1, 0x003fffe7, 0x007ffff2,
        0x003fffe8, 0x01ffffec, 0x03ffffe2, 0x03ffffe3, 0x03ffffe4, 0x07ffffde,
        0x07ffffdf, 0x03ffffe5, 0x00fffff1, 0x01ffffed, 0x0007fff2, 0x001fffe3,
        0x03ffffe6, 0x07ffffe0, 0x07ffffe1, 0x03ffffe7, 0x07ffffe2, 0x00fffff2,
        0x001fffe4, 0x001fffe5, 0x03ffffe8, 0x03ffffe9, 0x0ffffffd, 0x07ffffe3,
        0x07ffffe4, 0x07ffffe5, 0x000fffec, 0x00fffff3, 0x000fffed, 0x001fffe6,
        0x003fffe9, 0x001fffe7, 0x001fffe8, 0x007ffff3, 0x003fffea, 0x003fffeb,
        0x01ffffee, 0x01ffffef, 0x00fffff4, 0x00fffff5, 0x03ffffea, 0x007ffff4,
        0x03ffffeb, 0x07ffffe6, 0x03ffffec, 0x03ffffed, 0x07ffffe7, 0x07ffffe8,
        0x07ffffe9, 0x07ffffea, 0x07ffffeb, 0x0ffffffe, 0x07ffffec, 0x07ffffed,
        0x07ffffee, 0x07ffffef, 0x07fffff0, 0x03ffffee, 0x3fffffff,
    ]

    private static let lengths: [UInt8] = [
        13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28,
        28, 28, 28, 28, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 28,
        6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6,
        5, 5, 5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10,
        13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
        7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6,
        15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6, 6, 5,
        6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28,
        20, 22, 20, 20, 22, 22, 22, 23, 22, 23, 23, 23, 23, 23, 24, 23,
        24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24,
        22, 21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23,
        21, 21, 22, 21, 23, 22, 23, 23, 20, 22, 22, 22, 23, 22, 22, 23,
        26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25,
        19, 21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27,
        20, 24, 20, 21, 22, 21, 21, 23, 22, 22, 25, 25, 24, 24, 26, 23,
        26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26,
        30,
    ]
}

/// HTTP/2 HPACK 与 HTTP/3 QPACK 共用的二进制读游标（前缀整数 / 字符串）。
struct HTTPFieldReader {
    let data: Data
    private(set) var position: Int = 0

    init(_ data: Data) { self.data = data }

    var isAtEnd: Bool { position >= data.count }

    func peek() -> UInt8? {
        position < data.count ? data[data.startIndex + position] : nil
    }

    mutating func byte() throws -> UInt8 {
        guard position < data.count else { throw HTTPFieldError.truncated }
        let value = data[data.startIndex + position]
        position += 1
        return value
    }

    mutating func skip(_ count: Int) throws {
        guard count >= 0, count <= data.count - position else {
            throw HTTPFieldError.truncated
        }
        position += count
    }

    mutating func take(_ count: Int) throws -> Data {
        guard count >= 0, count <= data.count - position else {
            throw HTTPFieldError.truncated
        }
        let start = data.startIndex + position
        position += count
        return data[start..<(start + count)]
    }

    /// RFC 7541 §5.1：以 prefixBits 为前缀长度字段的整数。
    mutating func integer(prefixBits: Int) throws -> UInt64 {
        guard let first = peek() else { throw HTTPFieldError.truncated }
        let mask: UInt8 = prefixBits >= 8 ? 0xff : (1 << UInt8(prefixBits)) - 1
        position += 1
        var value = UInt64(first & mask)
        if value < UInt64(mask) { return value }
        var shift: UInt64 = 0
        while true {
            let byte = try self.byte()
            value += UInt64(byte & 0x7f) << shift
            if byte & 0x80 == 0 { return value }
            shift += 7
            if shift > 56 { throw HTTPFieldError.integerOverflow }
        }
    }

    /// RFC 7541 §5.2 的字符串（H 位在首字节最高位，7 位长度前缀）。
    mutating func string() throws -> String {
        guard let first = peek() else { throw HTTPFieldError.truncated }
        let huffman = first & 0x80 != 0
        let length = try integer(prefixBits: 7)
        guard length <= UInt64(data.count - position) else { throw HTTPFieldError.truncated }
        let bytes = try take(Int(length))
        let decoded: Data
        if huffman {
            do {
                decoded = try QUICHuffman.decode(bytes)
            } catch {
                throw HTTPFieldError.huffman
            }
        } else {
            decoded = bytes
        }
        guard let text = String(data: decoded, encoding: .utf8) else {
            throw HTTPFieldError.invalidUTF8
        }
        return text
    }
}

/// 往 Data 里写前缀整数与不做 Huffman 的字符串。
enum HTTPFieldWriter {
    static func appendInteger(_ value: UInt64, prefixBits: Int,
                              firstByte: UInt8, to out: inout Data) {
        let mask: UInt64 = prefixBits >= 8 ? 0xff : (1 << UInt64(prefixBits)) - 1
        if value < mask {
            out.append(firstByte | UInt8(value))
            return
        }
        out.append(firstByte | UInt8(mask))
        var remaining = value - mask
        while remaining >= 128 {
            out.append(UInt8(remaining & 0x7f) | 0x80)
            remaining >>= 7
        }
        out.append(UInt8(remaining))
    }

    /// 7 位长度前缀 + 原始字节（H=0）。
    static func appendString(_ string: String, to out: inout Data) {
        let bytes = Data(string.utf8)
        appendInteger(UInt64(bytes.count), prefixBits: 7, firstByte: 0,
                      to: &out)
        out.append(bytes)
    }
}

enum HTTPFieldError: Error, CustomStringConvertible {
    case truncated
    case integerOverflow
    case invalidUTF8
    case huffman
    case invalidFieldLine(String)
    case dynamicTable(String)

    var description: String {
        switch self {
        case .truncated: return "头部块被截断"
        case .integerOverflow: return "头部块整数溢出"
        case .invalidUTF8: return "头部块不是合法 UTF-8"
        case .huffman: return "Huffman 解码失败"
        case .invalidFieldLine(let detail): return "头部字段非法：\(detail)"
        case .dynamicTable(let detail): return "动态表错误：\(detail)"
        }
    }
}
