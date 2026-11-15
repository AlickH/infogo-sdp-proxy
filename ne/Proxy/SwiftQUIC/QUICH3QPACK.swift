import Foundation

/// RFC 9204 的 QPACK 静态表（Appendix A，共 99 项）。
enum QPACKStaticTable {
    static let fields: [(String, String)] = [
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
        ("strict-transport-security",
         "max-age=31536000; includesubdomains; preload"),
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
        ("content-security-policy",
         "script-src 'none'; object-src 'none'; base-uri 'none'"),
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

    /// 完全匹配 (name, value) 的静态索引，没有则 nil。
    static func index(of name: String, value: String) -> Int? {
        fields.firstIndex { $0.0 == name && $0.1 == value }
    }

    /// 只匹配 name 的静态索引（取第一项），没有则 nil。
    static func nameIndex(_ name: String) -> Int? {
        fields.firstIndex { $0.0 == name }
    }
}

/// QPACK 编码器：只使用静态表 + literal（with name reference / literal name），
/// 不做动态表、不做 Huffman。字段段前缀固定 Required Insert Count=0、
/// Delta Base=0（RFC 9204 §4.5.1）。
enum QPACKEncoder {
    static func fieldSection(_ fields: [(String, String)]) -> Data {
        var out = Data([0x00, 0x00])
        for (name, value) in fields {
            if let index = QPACKStaticTable.index(of: name, value: value) {
                appendIndexed(index, to: &out)
            } else if let index = QPACKStaticTable.nameIndex(name) {
                appendLiteralNameReference(index, value: value, to: &out)
            } else {
                appendLiteralName(name, value: value, to: &out)
            }
        }
        return out
    }

    /// RFC 9204 §4.5.2 Indexed Field Line：`1 T Index(6+)`，T=1 表示静态表。
    private static func appendIndexed(_ index: Int, to out: inout Data) {
        HTTPFieldWriter.appendInteger(UInt64(index), prefixBits: 6,
                                      firstByte: 0xc0, to: &out)
    }

    /// RFC 9204 §4.5.4 Literal Field Line with Name Reference：
    /// `0 1 N T Index(4+)`（N=0，允许中间件索引；T=1 静态表）。
    private static func appendLiteralNameReference(_ index: Int, value: String,
                                                   to out: inout Data) {
        HTTPFieldWriter.appendInteger(UInt64(index), prefixBits: 4,
                                      firstByte: 0x50, to: &out)
        HTTPFieldWriter.appendString(value, to: &out)
    }

    /// RFC 9204 §4.5.6 Literal Field Line with Literal Name：
    /// `0 0 1 N H NameLen(3+)`，N=0、H=0（不 Huffman）。
    private static func appendLiteralName(_ name: String, value: String,
                                          to out: inout Data) {
        let bytes = Data(name.utf8)
        HTTPFieldWriter.appendInteger(UInt64(bytes.count), prefixBits: 3,
                                      firstByte: 0x20, to: &out)
        out.append(bytes)
        HTTPFieldWriter.appendString(value, to: &out)
    }
}

/// QPACK 解码器：只接受静态表与 literal，出现动态表引用直接报错
/// （本端 SETTINGS 里 QPACK_MAX_TABLE_CAPACITY=0，合法的对端不会用）。
enum QPACKDecoder {
    static func decode(_ block: Data) throws -> [(String, String)] {
        var reader = HTTPFieldReader(block)
        let requiredInsertCount = try reader.integer(prefixBits: 8)
        _ = try reader.integer(prefixBits: 7)  // Delta Base，静态表下为 0
        guard requiredInsertCount == 0 else {
            throw HTTPFieldError.dynamicTable(
                "Required Insert Count=\(requiredInsertCount)")
        }
        var fields: [(String, String)] = []
        while !reader.isAtEnd {
            guard let first = reader.peek() else { break }
            if first & 0x80 != 0 {
                // Indexed Field Line：1 T Index(6+)
                let index = try reader.integer(prefixBits: 6)
                guard first & 0x40 != 0 else {
                    throw HTTPFieldError.dynamicTable("索引 \(index)")
                }
                guard index < UInt64(QPACKStaticTable.fields.count) else {
                    throw HTTPFieldError.invalidFieldLine("静态索引 \(index) 越界")
                }
                fields.append(QPACKStaticTable.fields[Int(index)])
            } else if first & 0x40 != 0 {
                // Literal Field Line with Name Reference：0 1 N T Index(4+)
                let index = try reader.integer(prefixBits: 4)
                guard first & 0x10 != 0 else {
                    throw HTTPFieldError.dynamicTable("名字引用 \(index)")
                }
                guard index < UInt64(QPACKStaticTable.fields.count) else {
                    throw HTTPFieldError.invalidFieldLine("静态名字索引 \(index) 越界")
                }
                let name = QPACKStaticTable.fields[Int(index)].0
                fields.append((name, try reader.string()))
            } else if first & 0x20 != 0 {
                // Literal Field Line with Literal Name：0 0 1 N H NameLen(3+)
                let huffman = first & 0x08 != 0
                let nameLength = try reader.integer(prefixBits: 3)
                guard nameLength <= 4096 else {
                    throw HTTPFieldError.invalidFieldLine("名字过长")
                }
                let nameBytes = try reader.take(Int(nameLength))
                guard let name = String(
                    data: huffman
                        ? try decodedHuffman(nameBytes)
                        : Data(nameBytes),
                    encoding: .utf8)
                else {
                    throw HTTPFieldError.invalidUTF8
                }
                fields.append((name, try reader.string()))
            } else if first & 0x10 != 0 {
                throw HTTPFieldError.dynamicTable("Post-Base Indexed")
            } else {
                throw HTTPFieldError.dynamicTable("Post-Base Name Reference")
            }
        }
        return fields
    }

    private static func decodedHuffman(_ bytes: Data) throws -> Data {
        do {
            return try QUICHuffman.decode(bytes)
        } catch {
            throw HTTPFieldError.huffman
        }
    }
}
