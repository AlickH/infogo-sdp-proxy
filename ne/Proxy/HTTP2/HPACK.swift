import Foundation

/// HTTP/2 的 HPACK 编解码与帧层错误类型。
///
/// 与 `HTTP2Client` 拆开是为了让 MITM 的 h2 服务端也能直接复用：编解码只依赖
/// `HTTPFieldReader` / `HTTPFieldWriter`（QPACK 共享的二进制游标），不依赖
/// TrustTunnel 的传输栈。
///
enum HTTP2Error: Error, LocalizedError, CustomStringConvertible {
    case protocolViolation(String)
    case streamClosed(String)
    case connection(String)
    case unsupported(String)

    var description: String {
        switch self {
        case .protocolViolation(let message): return "HTTP/2 协议错误：\(message)"
        case .streamClosed(let message): return "HTTP/2 流已关闭：\(message)"
        case .connection(let message): return "HTTP/2 连接错误：\(message)"
        case .unsupported(let message): return "HTTP/2 不支持：\(message)"
        }
    }

    var errorDescription: String? { description }
}

// MARK: - HPACK 静态表（RFC 7541 Appendix A）

enum HPACKStaticTable {
    /// 下标与 HPACK 索引一致（0 位占位，真实条目 1...61）。
    static let fields: [(String, String)] = [
        ("", ""),
        (":authority", ""),
        (":method", "GET"),
        (":method", "POST"),
        (":path", "/"),
        (":path", "/index.html"),
        (":scheme", "http"),
        (":scheme", "https"),
        (":status", "200"),
        (":status", "204"),
        (":status", "206"),
        (":status", "304"),
        (":status", "400"),
        (":status", "404"),
        (":status", "500"),
        ("accept-charset", ""),
        ("accept-encoding", "gzip, deflate"),
        ("accept-language", ""),
        ("accept-ranges", ""),
        ("accept", ""),
        ("access-control-allow-origin", ""),
        ("age", ""),
        ("allow", ""),
        ("authorization", ""),
        ("cache-control", ""),
        ("content-disposition", ""),
        ("content-encoding", ""),
        ("content-language", ""),
        ("content-length", ""),
        ("content-location", ""),
        ("content-range", ""),
        ("content-type", ""),
        ("cookie", ""),
        ("date", ""),
        ("etag", ""),
        ("expect", ""),
        ("expires", ""),
        ("from", ""),
        ("host", ""),
        ("if-match", ""),
        ("if-modified-since", ""),
        ("if-none-match", ""),
        ("if-range", ""),
        ("if-unmodified-since", ""),
        ("last-modified", ""),
        ("link", ""),
        ("location", ""),
        ("max-forwards", ""),
        ("proxy-authenticate", ""),
        ("proxy-authorization", ""),
        ("range", ""),
        ("referer", ""),
        ("refresh", ""),
        ("retry-after", ""),
        ("server", ""),
        ("set-cookie", ""),
        ("strict-transport-security", ""),
        ("transfer-encoding", ""),
        ("user-agent", ""),
        ("vary", ""),
        ("via", ""),
        ("www-authenticate", ""),
    ]

    static func exactIndex(name: String, value: String) -> Int? {
        guard let index = fields.firstIndex(where: {
            $0.0 == name && $0.1 == value
        }), index > 0 else { return nil }
        return index
    }

    static func nameIndex(_ name: String) -> Int? {
        guard let index = fields.firstIndex(where: { $0.0 == name }),
              index > 0 else { return nil }
        return index
    }
}

/// HPACK 编码器：静态表索引 + literal without indexing，不做 Huffman、
/// 不写动态表（不需要额外的动态表同步）。
enum HPACKEncoder {
    static func encode(_ fields: [(String, String)]) -> Data {
        var out = Data()
        for (name, value) in fields {
            if let index = HPACKStaticTable.exactIndex(name: name, value: value) {
                HTTPFieldWriter.appendInteger(UInt64(index), prefixBits: 7,
                                              firstByte: 0x80, to: &out)
            } else if let index = HPACKStaticTable.nameIndex(name) {
                // 0000 + Index(4+)，literal without indexing。
                HTTPFieldWriter.appendInteger(UInt64(index), prefixBits: 4,
                                              firstByte: 0x00, to: &out)
                HTTPFieldWriter.appendString(value, to: &out)
            } else {
                HTTPFieldWriter.appendInteger(0, prefixBits: 4,
                                              firstByte: 0x00, to: &out)
                HTTPFieldWriter.appendString(name, to: &out)
                HTTPFieldWriter.appendString(value, to: &out)
            }
        }
        return out
    }
}

/// HPACK 解码器：静态表 + 动态表（服务端 hyper-h2 会做增量索引）。
final class HPACKDecoder {
    private static let maxStringBytes = 64 * 1024
    private static let maxFieldBytes = 128 * 1024

    private struct Entry {
        let name: String
        let value: String
        var size: Int { name.utf8.count + value.utf8.count + 32 }
    }

    private var dynamicTable: [Entry] = []
    private var dynamicTableSize = 0
    private var maxDynamicTableSize = 4096

    func decode(_ block: Data) throws -> [(String, String)] {
        var reader = HTTPFieldReader(block)
        var fields: [(String, String)] = []
        var decodedBytes = 0
        func appendField(_ name: String, _ value: String) throws {
            guard name.utf8.count + value.utf8.count <= Self.maxFieldBytes else {
                throw HTTP2Error.protocolViolation("HPACK 单字段长度超过上限")
            }
            decodedBytes += name.utf8.count + value.utf8.count + 32
            guard decodedBytes <= 262_144 else {
                throw HTTP2Error.protocolViolation("HPACK 头部总长度超限")
            }
            fields.append((name, value))
        }
        while !reader.isAtEnd {
            guard let first = reader.peek() else { break }
            if first & 0x80 != 0 {
                let index = try reader.integer(prefixBits: 7)
                let (name, value) = try lookup(index)
                try appendField(name, value)
            } else if first & 0x40 != 0 {
                let index = try reader.integer(prefixBits: 6)
                let name: String
                if index == 0 {
                    name = try readString(&reader)
                } else {
                    name = try lookup(index).0
                }
                let value = try readString(&reader)
                try appendField(name, value)
                insert(name: name, value: value)
            } else if first & 0x20 != 0 {
                let size = try reader.integer(prefixBits: 5)
                guard size <= 4096 else {
                    throw HTTP2Error.protocolViolation(
                        "动态表容量 \(size) 超过 4096")
                }
                maxDynamicTableSize = Int(size)
                evict()
            } else {
                let index = try reader.integer(prefixBits: 4)
                let name: String
                if index == 0 {
                    name = try readString(&reader)
                } else {
                    name = try lookup(index).0
                }
                try appendField(name, try readString(&reader))
            }
        }
        return fields
    }

    /// 在解码字符串前限制长度前缀，Huffman 解码后再限制实际展开字节数，
    /// 避免单个字段/字符串把内存撑大；编码块本身另受 256 KiB 帧块上限约束。
    private func readString(_ reader: inout HTTPFieldReader) throws -> String {
        guard let first = reader.peek() else { throw HTTPFieldError.truncated }
        let huffman = first & 0x80 != 0
        let length = try reader.integer(prefixBits: 7)
        guard length <= UInt64(Self.maxStringBytes) else {
            throw HTTP2Error.protocolViolation(
                "HPACK 字符串长度 \(length) 超过 \(Self.maxStringBytes) 字节上限")
        }
        let bytes = try reader.take(Int(length))
        let decoded: Data
        if huffman {
            do {
                decoded = try QUICHuffman.decode(bytes)
            } catch {
                throw HTTPFieldError.huffman
            }
            guard decoded.count <= Self.maxStringBytes else {
                throw HTTP2Error.protocolViolation(
                    "HPACK Huffman 解码长度 \(decoded.count) 超过上限")
            }
        } else {
            decoded = bytes
        }
        guard let text = String(data: decoded, encoding: .utf8) else {
            throw HTTPFieldError.invalidUTF8
        }
        return text
    }

    private func lookup(_ index: UInt64) throws -> (String, String) {
        guard index > 0 else {
            throw HTTP2Error.protocolViolation("HPACK 索引 0")
        }
        if index < UInt64(HPACKStaticTable.fields.count) {
            return HPACKStaticTable.fields[Int(index)]
        }
        guard index < UInt64(HPACKStaticTable.fields.count + dynamicTable.count) else {
            throw HTTP2Error.protocolViolation(
                "HPACK 动态表索引 \(index) 越界")
        }
        let dynamicIndex = Int(index) - HPACKStaticTable.fields.count
        let entry = dynamicTable[dynamicIndex]
        return (entry.name, entry.value)
    }

    private func insert(name: String, value: String) {
        let entry = Entry(name: name, value: value)
        guard entry.size <= maxDynamicTableSize else {
            dynamicTable.removeAll()
            dynamicTableSize = 0
            return
        }
        dynamicTable.insert(entry, at: 0)
        dynamicTableSize += entry.size
        evict()
    }

    private func evict() {
        while dynamicTableSize > maxDynamicTableSize, !dynamicTable.isEmpty {
            let removed = dynamicTable.removeLast()
            dynamicTableSize -= removed.size
        }
    }
}
