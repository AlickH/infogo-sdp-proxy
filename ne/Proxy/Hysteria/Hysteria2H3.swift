import Foundation

/// Hysteria2 认证用的最小 HTTP/3 / QPACK 实现。
///
/// 只需要一次 `POST https://hysteria/auth`：
///   - 客户端：控制单向流（type 0x00 + SETTINGS）+ 请求双向流上的 HEADERS
///     帧；QPACK 用静态表、不做 Huffman（服务端解码两种都支持）；
///   - 服务端：HEADERS 帧里的 `:status` / `hysteria-udp` / `hysteria-cc-rx`。
///     quic-go 的 QPACK 编码器不用动态表，但值一律做 Huffman 编码，所以这里
///     带一份 RFC 7541 Appendix B 的解码表。
///
/// 不实现 SETTINGS 回执、动态表、PUSH、DATA 之外的帧语义：认证响应只有
/// HEADERS，DATA 与未知帧被跳过。
enum Hysteria2H3Error: Error, CustomStringConvertible {
    case protocolError(String)
    case unsupported(String)

    var description: String {
        switch self {
        case .protocolError(let message): return "HTTP/3: \(message)"
        case .unsupported(let message): return "HTTP/3 不支持: \(message)"
        }
    }
}

// MARK: - HPACK Huffman（RFC 7541 Appendix B）

enum Hysteria2Huffman {
    private static let table: [UInt64: UInt16] = {
        var table: [UInt64: UInt16] = [:]
        for symbol in 0..<huffmanCodes.count {
            let key = UInt64(huffmanCodeLengths[symbol]) << 32
                | UInt64(huffmanCodes[symbol])
            table[key] = UInt16(symbol)
        }
        return table
    }()

    static func decode(_ data: Data) throws -> Data {
        var out = Data()
        var code: UInt32 = 0
        var bits = 0
        for byte in data {
            for shift in stride(from: 7, through: 0, by: -1) {
                code = (code << 1) | UInt32((byte >> UInt8(shift)) & 1)
                bits += 1
                let key = UInt64(bits) << 32 | UInt64(code)
                if let symbol = table[key] {
                    if symbol == 256 {
                        throw Hysteria2H3Error.protocolError("Huffman 出现 EOS")
                    }
                    out.append(UInt8(symbol))
                    code = 0
                    bits = 0
                } else if bits > 30 {
                    throw Hysteria2H3Error.protocolError("Huffman 码字过长")
                }
            }
        }
        // 末尾不足 8 位的填充必须是 1（EOS 前缀）。
        if bits > 7 || (bits > 0 && code != (1 << UInt32(bits)) - 1) {
            throw Hysteria2H3Error.protocolError("Huffman 填充非法")
        }
        return out
    }
}

// MARK: - QPACK（只支持静态表）

enum Hysteria2QPACK {
    /// 请求头 block。调用方保证 padding 是 256..2047 的字母数字。
    static func authRequest(auth: String, ccRx: UInt64,
                            padding: String) -> Data {
        var out = Data([0x00, 0x00])  // Required Insert Count=0, Delta Base=0
        appendIndexed(20, to: &out)   // :method POST
        appendIndexed(23, to: &out)   // :scheme https
        appendLiteralNameRef(0, value: "hysteria", to: &out)  // :authority
        appendLiteralNameRef(1, value: "/auth", to: &out)     // :path
        appendLiteralName("hysteria-auth", value: auth, to: &out)
        appendLiteralName("hysteria-cc-rx", value: String(ccRx), to: &out)
        appendLiteralName("hysteria-padding", value: padding, to: &out)
        return out
    }

    static func decodeHeaderBlock(_ data: Data) throws -> [(String, String)] {
        var reader = Reader(data)
        let requiredInsertCount = try reader.integer(prefixBits: 8)
        _ = try reader.integer(prefixBits: 7)  // Delta Base
        guard requiredInsertCount == 0 else {
            throw Hysteria2H3Error.unsupported("动态表（Required Insert Count=\(requiredInsertCount)）")
        }
        var fields: [(String, String)] = []
        while !reader.isAtEnd {
            let first = try reader.peekByte()
            if first & 0x80 != 0 {
                let index = try reader.integer(prefixBits: 6)
                guard first & 0x40 != 0 else {
                    throw Hysteria2H3Error.unsupported("动态表索引 \(index)")
                }
                guard index < UInt64(qpackStaticTable.count) else {
                    throw Hysteria2H3Error.protocolError("静态表索引越界 \(index)")
                }
                fields.append(qpackStaticTable[Int(index)])
            } else if first & 0x40 != 0 {
                let index = try reader.integer(prefixBits: 4)
                guard first & 0x10 != 0 else {
                    throw Hysteria2H3Error.unsupported("动态表名字引用 \(index)")
                }
                guard index < UInt64(qpackStaticTable.count) else {
                    throw Hysteria2H3Error.protocolError("静态表名字索引越界 \(index)")
                }
                let name = qpackStaticTable[Int(index)].0
                fields.append((name, try reader.string()))
            } else if first & 0x20 != 0 {
                // 001 N H NameLen(3+)：H 是固定位 0x08，不是值字符串的 0x80。
                let huffman = first & 0x08 != 0
                let name = try reader.string(prefixBits: 3, huffman: huffman)
                fields.append((name, try reader.string()))
            } else if first & 0x10 != 0 {
                throw Hysteria2H3Error.unsupported("Post-Base 名字引用")
            } else {
                throw Hysteria2H3Error.unsupported("Post-Base 索引")
            }
        }
        return fields
    }

    private static func appendIndexed(_ index: UInt64, to out: inout Data) {
        appendInteger(index, prefixBits: 6, flags: 0xc0, to: &out)
    }

    private static func appendLiteralNameRef(_ index: UInt64, value: String,
                                             to out: inout Data) {
        appendInteger(index, prefixBits: 4, flags: 0x50, to: &out)
        appendString(value, to: &out)
    }

    private static func appendLiteralName(_ name: String, value: String,
                                          to out: inout Data) {
        appendInteger(UInt64(name.utf8.count), prefixBits: 3, flags: 0x20, to: &out)
        out.append(contentsOf: Array(name.utf8))
        appendString(value, to: &out)
    }

    private static func appendString(_ string: String, to out: inout Data) {
        let bytes = Array(string.utf8)
        appendInteger(UInt64(bytes.count), prefixBits: 7, flags: 0, to: &out)
        out.append(contentsOf: bytes)
    }

    /// QPACK 前缀整数：flags 里已含固定位，prefixBits 是低位的可用位数。
    private static func appendInteger(_ value: UInt64, prefixBits: Int,
                                      flags: UInt8, to out: inout Data) {
        let mask = UInt64((1 << prefixBits) - 1)
        if value < mask {
            out.append(flags | UInt8(value))
            return
        }
        out.append(flags | UInt8(mask))
        var remaining = value - mask
        while remaining >= 128 {
            out.append(UInt8(remaining & 0x7f) | 0x80)
            remaining >>= 7
        }
        out.append(UInt8(remaining))
    }

    private struct Reader {
        private let data: Data
        private var offset: Int

        init(_ data: Data) {
            self.data = data
            self.offset = 0
        }

        var isAtEnd: Bool { offset >= data.count }

        func peekByte() throws -> UInt8 {
            guard offset < data.count else {
                throw Hysteria2H3Error.protocolError("header block 截断")
            }
            return data[offset]
        }

        mutating func integer(prefixBits: Int) throws -> UInt64 {
            let first = try peekByte()
            let mask = UInt64((1 << prefixBits) - 1)
            var value = UInt64(first) & mask
            offset += 1
            if value < mask { return value }
            var shift: UInt64 = 0
            while true {
                let byte = try peekByte()
                offset += 1
                value += UInt64(byte & 0x7f) << shift
                if byte & 0x80 == 0 { return value }
                shift += 7
                if shift > 56 {
                    throw Hysteria2H3Error.protocolError("整数溢出")
                }
            }
        }

        mutating func string(prefixBits: Int = 7,
                             huffman: Bool? = nil) throws -> String {
            let first = try peekByte()
            let huffman = huffman ?? (first & 0x80 != 0)
            let rawLen = try integer(prefixBits: prefixBits)
            guard rawLen <= UInt64(data.count - offset) else {
                throw Hysteria2H3Error.protocolError("字符串截断")
            }
            let length = Int(rawLen)
            let raw = data.subdata(in: offset..<offset + length)
            offset += length
            let decoded = huffman ? try Hysteria2Huffman.decode(raw) : raw
            guard let string = String(data: decoded, encoding: .utf8) else {
                throw Hysteria2H3Error.protocolError("字符串不是 UTF-8")
            }
            return string
        }
    }
}

// MARK: - H3 帧

enum Hysteria2H3 {
    static func frame(type: UInt64, payload: Data) -> Data {
        var out = Data(capacity: QUICVarint.length(type) + QUICVarint.length(UInt64(payload.count)) + payload.count)
        out.append(contentsOf: QUICVarint.encode(type))
        out.append(contentsOf: QUICVarint.encode(UInt64(payload.count)))
        out.append(payload)
        return out
    }

    /// 控制流开头：stream type 0x00 + 空 SETTINGS（QPACK 动态表容量保持 0）。
    static func controlStreamPrefix() -> Data {
        var out = Data(capacity: 3)
        out.append(0x00)
        out.append(contentsOf: QUICVarint.encode(0x04))
        out.append(contentsOf: QUICVarint.encode(0))
        return out
    }

    static func headersFrame(_ block: Data) -> Data {
        frame(type: 0x01, payload: block)
    }

    /// 从响应流里增量解析出第一个 HEADERS 帧的字段。DATA/未知帧跳过，
    /// 数据不够时返回 nil。
    final class ResponseReader {
        private var buffer = Data()
        private var offset = 0

        func feed(_ data: Data) throws -> [(String, String)]? {
            if !data.isEmpty {
                if offset == buffer.count {
                    buffer = data
                    offset = 0
                } else {
                    buffer.append(data)
                }
            }
            while offset < buffer.count {
                // 帧头不完整时必须保留整个头部（type 已读出的字节也不能丢），
                // 否则下次会把 length 的字节当成新的 type。
                let frameStart = offset
                var cursor = offset
                guard let type = Hysteria2H3.readVarint(buffer, offset: &cursor),
                      let length = Hysteria2H3.readVarint(buffer, offset: &cursor) else {
                    compact()
                    return nil
                }
                guard length <= 1 << 20 else {
                    throw Hysteria2H3Error.protocolError("帧长度 \(length) 过大")
                }
                guard cursor + Int(length) <= buffer.count else {
                    offset = frameStart
                    compact()
                    return nil
                }
                let payloadStart = buffer.startIndex + cursor
                let payloadEnd = payloadStart + Int(length)
                offset = cursor + Int(length)
                if type == 0x01 {
                    let payload = Data(buffer[payloadStart..<payloadEnd])
                    compact()
                    return try Hysteria2QPACK.decodeHeaderBlock(payload)
                }
                // DATA(0x00)/未知帧：认证响应不需要，直接跳过。
            }
            compact()
            return nil
        }

        private func compact() {
            if offset == buffer.count {
                if !buffer.isEmpty {
                    buffer = Data()
                    offset = 0
                }
            } else if offset >= 65536 && offset * 2 >= buffer.count {
                buffer.removeFirst(offset)
                offset = 0
            }
        }
    }

    private static func readVarint(_ data: Data,
                                   offset: inout Int) -> UInt64? {
        guard offset < data.count else { return nil }
        let base = data.startIndex + offset
        let first = data[base]
        let length = 1 << Int(first >> 6)
        guard offset + length <= data.count else { return nil }
        var value = UInt64(first & 0x3f)
        for index in 1..<length {
            value = value << 8 | UInt64(data[base + index])
        }
        offset += length
        return value
    }
}

// MARK: - 表

let qpackStaticTable: [(String, String)] = [
    (":authority", ""),
    (":path", "/"),
    ("age", "0"),
    ("content-disposition", ""),
    ("content-length", "0"),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("referer", ""),
    ("set-cookie", ""),
    (":method", "CONNECT"),
    (":method", "DELETE"),
    (":method", "GET"),
    (":method", "HEAD"),
    (":method", "OPTIONS"),
    (":method", "POST"),
    (":method", "PUT"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "103"),
    (":status", "200"),
    (":status", "304"),
    (":status", "404"),
    (":status", "503"),
    ("accept", "*/*"),
    ("accept", "application/dns-message"),
    ("accept-encoding", "gzip, deflate, br"),
    ("accept-ranges", "bytes"),
    ("access-control-allow-headers", "cache-control"),
    ("access-control-allow-headers", "content-type"),
    ("access-control-allow-origin", "*"),
    ("cache-control", "max-age=0"),
    ("cache-control", "max-age=2592000"),
    ("cache-control", "max-age=604800"),
    ("cache-control", "no-cache"),
    ("cache-control", "no-store"),
    ("cache-control", "public, max-age=31536000"),
    ("content-encoding", "br"),
    ("content-encoding", "gzip"),
    ("content-type", "application/dns-message"),
    ("content-type", "application/javascript"),
    ("content-type", "application/json"),
    ("content-type", "application/x-www-form-urlencoded"),
    ("content-type", "image/gif"),
    ("content-type", "image/jpeg"),
    ("content-type", "image/png"),
    ("content-type", "text/css"),
    ("content-type", "text/html; charset=utf-8"),
    ("content-type", "text/plain"),
    ("content-type", "text/plain;charset=utf-8"),
    ("range", "bytes=0-"),
    ("strict-transport-security", "max-age=31536000"),
    ("strict-transport-security", "max-age=31536000; includesubdomains"),
    ("strict-transport-security", "max-age=31536000; includesubdomains; preload"),
    ("vary", "accept-encoding"),
    ("vary", "origin"),
    ("x-content-type-options", "nosniff"),
    ("x-xss-protection", "1; mode=block"),
    (":status", "100"),
    (":status", "204"),
    (":status", "206"),
    (":status", "302"),
    (":status", "400"),
    (":status", "403"),
    (":status", "421"),
    (":status", "425"),
    (":status", "500"),
    ("accept-language", ""),
    ("access-control-allow-credentials", "FALSE"),
    ("access-control-allow-credentials", "TRUE"),
    ("access-control-allow-headers", "*"),
    ("access-control-allow-methods", "get"),
    ("access-control-allow-methods", "get, post, options"),
    ("access-control-allow-methods", "options"),
    ("access-control-expose-headers", "content-length"),
    ("access-control-request-headers", "content-type"),
    ("access-control-request-method", "get"),
    ("access-control-request-method", "post"),
    ("alt-svc", "clear"),
    ("authorization", ""),
    ("content-security-policy", "script-src 'none'; object-src 'none'; base-uri 'none'"),
    ("early-data", "1"),
    ("expect-ct", ""),
    ("forwarded", ""),
    ("if-range", ""),
    ("origin", ""),
    ("purpose", "prefetch"),
    ("server", ""),
    ("timing-allow-origin", "*"),
    ("upgrade-insecure-requests", "1"),
    ("user-agent", ""),
    ("x-forwarded-for", ""),
    ("x-frame-options", "deny"),
    ("x-frame-options", "sameorigin"),
]

private let huffmanCodes: [UInt32] = [
    0x00001ff8, 0x007fffd8, 0x0fffffe2, 0x0fffffe3, 0x0fffffe4, 0x0fffffe5, 0x0fffffe6, 0x0fffffe7,
    0x0fffffe8, 0x00ffffea, 0x3ffffffc, 0x0fffffe9, 0x0fffffea, 0x3ffffffd, 0x0fffffeb, 0x0fffffec,
    0x0fffffed, 0x0fffffee, 0x0fffffef, 0x0ffffff0, 0x0ffffff1, 0x0ffffff2, 0x3ffffffe, 0x0ffffff3,
    0x0ffffff4, 0x0ffffff5, 0x0ffffff6, 0x0ffffff7, 0x0ffffff8, 0x0ffffff9, 0x0ffffffa, 0x0ffffffb,
    0x00000014, 0x000003f8, 0x000003f9, 0x00000ffa, 0x00001ff9, 0x00000015, 0x000000f8, 0x000007fa,
    0x000003fa, 0x000003fb, 0x000000f9, 0x000007fb, 0x000000fa, 0x00000016, 0x00000017, 0x00000018,
    0x00000000, 0x00000001, 0x00000002, 0x00000019, 0x0000001a, 0x0000001b, 0x0000001c, 0x0000001d,
    0x0000001e, 0x0000001f, 0x0000005c, 0x000000fb, 0x00007ffc, 0x00000020, 0x00000ffb, 0x000003fc,
    0x00001ffa, 0x00000021, 0x0000005d, 0x0000005e, 0x0000005f, 0x00000060, 0x00000061, 0x00000062,
    0x00000063, 0x00000064, 0x00000065, 0x00000066, 0x00000067, 0x00000068, 0x00000069, 0x0000006a,
    0x0000006b, 0x0000006c, 0x0000006d, 0x0000006e, 0x0000006f, 0x00000070, 0x00000071, 0x00000072,
    0x000000fc, 0x00000073, 0x000000fd, 0x00001ffb, 0x0007fff0, 0x00001ffc, 0x00003ffc, 0x00000022,
    0x00007ffd, 0x00000003, 0x00000023, 0x00000004, 0x00000024, 0x00000005, 0x00000025, 0x00000026,
    0x00000027, 0x00000006, 0x00000074, 0x00000075, 0x00000028, 0x00000029, 0x0000002a, 0x00000007,
    0x0000002b, 0x00000076, 0x0000002c, 0x00000008, 0x00000009, 0x0000002d, 0x00000077, 0x00000078,
    0x00000079, 0x0000007a, 0x0000007b, 0x00007ffe, 0x000007fc, 0x00003ffd, 0x00001ffd, 0x0ffffffc,
    0x000fffe6, 0x003fffd2, 0x000fffe7, 0x000fffe8, 0x003fffd3, 0x003fffd4, 0x003fffd5, 0x007fffd9,
    0x003fffd6, 0x007fffda, 0x007fffdb, 0x007fffdc, 0x007fffdd, 0x007fffde, 0x00ffffeb, 0x007fffdf,
    0x00ffffec, 0x00ffffed, 0x003fffd7, 0x007fffe0, 0x00ffffee, 0x007fffe1, 0x007fffe2, 0x007fffe3,
    0x007fffe4, 0x001fffdc, 0x003fffd8, 0x007fffe5, 0x003fffd9, 0x007fffe6, 0x007fffe7, 0x00ffffef,
    0x003fffda, 0x001fffdd, 0x000fffe9, 0x003fffdb, 0x003fffdc, 0x007fffe8, 0x007fffe9, 0x001fffde,
    0x007fffea, 0x003fffdd, 0x003fffde, 0x00fffff0, 0x001fffdf, 0x003fffdf, 0x007fffeb, 0x007fffec,
    0x001fffe0, 0x001fffe1, 0x003fffe0, 0x001fffe2, 0x007fffed, 0x003fffe1, 0x007fffee, 0x007fffef,
    0x000fffea, 0x003fffe2, 0x003fffe3, 0x003fffe4, 0x007ffff0, 0x003fffe5, 0x003fffe6, 0x007ffff1,
    0x03ffffe0, 0x03ffffe1, 0x000fffeb, 0x0007fff1, 0x003fffe7, 0x007ffff2, 0x003fffe8, 0x01ffffec,
    0x03ffffe2, 0x03ffffe3, 0x03ffffe4, 0x07ffffde, 0x07ffffdf, 0x03ffffe5, 0x00fffff1, 0x01ffffed,
    0x0007fff2, 0x001fffe3, 0x03ffffe6, 0x07ffffe0, 0x07ffffe1, 0x03ffffe7, 0x07ffffe2, 0x00fffff2,
    0x001fffe4, 0x001fffe5, 0x03ffffe8, 0x03ffffe9, 0x0ffffffd, 0x07ffffe3, 0x07ffffe4, 0x07ffffe5,
    0x000fffec, 0x00fffff3, 0x000fffed, 0x001fffe6, 0x003fffe9, 0x001fffe7, 0x001fffe8, 0x007ffff3,
    0x003fffea, 0x003fffeb, 0x01ffffee, 0x01ffffef, 0x00fffff4, 0x00fffff5, 0x03ffffea, 0x007ffff4,
    0x03ffffeb, 0x07ffffe6, 0x03ffffec, 0x03ffffed, 0x07ffffe7, 0x07ffffe8, 0x07ffffe9, 0x07ffffea,
    0x07ffffeb, 0x0ffffffe, 0x07ffffec, 0x07ffffed, 0x07ffffee, 0x07ffffef, 0x07fffff0, 0x03ffffee,
    0x3fffffff,
]

private let huffmanCodeLengths: [UInt8] = [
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
