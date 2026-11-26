import Foundation

/// TLS ClientHello 的**只读**解析：从字节流开头取出 SNI / ALPN / ECH / 版本。
///
/// ## 为什么不能边读边丢
///
/// MITM 的决策发生在收到 ClientHello **之后**：只有看到 SNI，才知道这个 host
/// 在不在解密名单里。但此时客户端发来的字节不能丢——决定透传时要把它们原样
/// 写给上游，决定接管时要喂给 TLS 服务端。所以这里的接口是「给一段缓冲，
/// 返回解析结果」，调用方负责保留字节，解析器自己不消费任何输入。
///
/// ## 为什么需要 needMore
///
/// ClientHello 可能跨 TCP 段，也可能跨 TLS record（大证书链的客户端、GREASE、
/// 后量子 key share 都会把它撑大）。首包经常只有前几百字节，此时必须明确
/// 告诉调用方「还不够」而不是猜。调用方累计缓冲，直到解析成功或超过上限。
///
/// ## 不做什么
///
/// - 不做完整 TLS 状态机（握手由 BoringSSL 负责）；
/// - 不校验报文合法性到可以拒绝连接的程度——解析失败只表示「这次判断不了」，
///   绝不能因为解析器崩溃而断掉用户流量；
/// - 不处理 SSLv2 兼容 ClientHello（现代客户端已不发）。
enum ClientHelloParser {
    /// 解析结果。`notClientHello` 与 `malformed` 的区分很重要：
    /// 前者说明这条连接根本不是 TLS（应按 raw TCP 处理），
    /// 后者说明是 TLS 但我们读不懂（应按原路径透传，不要 MITM）。
    enum Result: Equatable {
        case needMore
        case notClientHello
        case malformed(String)
        case hello(ClientHello)
    }

    /// 一次 ClientHello 允许的最大缓冲。超过这个值仍解析不出来，就按透传处理。
    ///
    /// 2 的 16 次方是 TLS record 长度的理论上限（65535），实际 ClientHello
    /// 很少超过 8 KiB；取 64 KiB 留足余量，同时不让异常流量把内存撑大。
    static let maxBuffer = 64 * 1024

    /// 解析缓冲开头的 ClientHello。
    ///
    /// - Parameter input: 从连接起始位置开始、尚未被消费的字节。可以多于一条
    ///   ClientHello（后面跟着应用数据），多余部分忽略。
    static func parse(_ input: Data) -> Result {
        guard !input.isEmpty else { return .needMore }

        // TLS record 头固定 5 字节（用 withUnsafeBytes 直接支持非零 startIndex 切片）。
        let fastCheck: (ver: UInt16, firstLen: Int, isTLS: Bool) = input.withUnsafeBytes { raw in
            guard raw.count >= 5 else { return (0, -1, true) }
            guard raw[0] == 0x16, raw[1] == 0x03 else { return (0, 0, false) }
            let ver = (UInt16(raw[1]) << 8) | UInt16(raw[2])
            let len = (Int(raw[3]) << 8) | Int(raw[4])
            return (ver, len, true)
        }
        if !fastCheck.isTLS { return .notClientHello }
        if fastCheck.firstLen < 0 { return .needMore }
        guard fastCheck.firstLen > 0 else { return .malformed("握手 record 长度为 0") }
        guard 5 + fastCheck.firstLen <= input.count else { return .needMore }

        // 常见快路径（99.9% 的 ClientHello 落在单条 TLS record 内）：零拷贝直接切片解析。
        let firstRecStart = input.index(input.startIndex, offsetBy: 5)
        let firstRecEnd = input.index(firstRecStart, offsetBy: fastCheck.firstLen)
        let firstRecord = input[firstRecStart..<firstRecEnd]
        if fastCheck.firstLen >= 4 {
            let hsType = firstRecord[firstRecord.startIndex]
            let bodyLength = (Int(firstRecord[firstRecord.startIndex + 1]) << 16)
                | (Int(firstRecord[firstRecord.startIndex + 2]) << 8)
                | Int(firstRecord[firstRecord.startIndex + 3])
            let need = 4 + bodyLength
            guard need <= maxBuffer else {
                return .malformed("握手消息过大（\(need) 字节）")
            }
            if fastCheck.firstLen >= need {
                guard hsType == 0x01 else { return .notClientHello }
                var cursor = BodyCursor(data: firstRecord,
                                        index: 4,
                                        end: 4 + bodyLength,
                                        recordVersion: fastCheck.ver)
                return parseBody(&cursor)
            }
        }

        // 慢路径：ClientHello 跨多个 TLS handshake record，拼接后解析。
        let data = input.startIndex == 0 ? input : Data(input)
        var handshake = Data()
        handshake.reserveCapacity(min(maxBuffer, fastCheck.firstLen * 2))
        var offset = 0
        var recordVersion: UInt16 = 0
        while offset + 5 <= data.count {
            guard data[offset] == 0x16 else { break }
            guard data[offset + 1] == 0x03 else { break }
            recordVersion = UInt16(data[offset + 1]) << 8 | UInt16(data[offset + 2])
            let length = Int(data[offset + 3]) << 8 | Int(data[offset + 4])
            guard length > 0 else { return .malformed("握手 record 长度为 0") }
            let end = offset + 5 + length
            guard end <= data.count else { return .needMore }
            handshake.append(data[(offset + 5)..<end])
            offset = end

            if handshake.count >= 4 {
                let need = 4 + (Int(handshake[1]) << 16 | Int(handshake[2]) << 8 | Int(handshake[3]))
                guard need <= maxBuffer else {
                    return .malformed("握手消息过大（\(need) 字节）")
                }
                if handshake.count >= need { break }
            }
        }

        guard handshake.count >= 4 else { return .needMore }
        guard handshake[0] == 0x01 else { return .notClientHello }
        let bodyLength = Int(handshake[1]) << 16 | Int(handshake[2]) << 8 | Int(handshake[3])
        let bodyStart = 4
        guard handshake.count >= bodyStart + bodyLength else { return .needMore }

        var cursor = BodyCursor(data: handshake,
                                index: bodyStart,
                                end: bodyStart + bodyLength,
                                recordVersion: recordVersion)
        return parseBody(&cursor)
    }

    // MARK: - ClientHello 主体

    private static func parseBody(_ cursor: inout BodyCursor) -> Result {
        guard let legacyVersion = cursor.u16(),
              cursor.skip(32),                       // random
              cursor.skipVector(lengthBytes: 1),     // session_id
              cursor.skipVector(lengthBytes: 2),     // cipher_suites
              cursor.skipVector(lengthBytes: 1)      // compression_methods
        else { return .needMore }

        var serverName: String?
        var alpn: [String] = []
        var supportedVersions: [UInt16] = []
        var hasECH = false

        if cursor.remaining > 0 {
            guard let extensionsEnd = cursor.lengthDelimited(lengthBytes: 2) else {
                return .needMore
            }
            while cursor.index < extensionsEnd {
                guard let type = cursor.u16(), let length = cursor.u16() else {
                    return .malformed("扩展头被截断")
                }
                let valueEnd = cursor.index + Int(length)
                guard valueEnd <= extensionsEnd, valueEnd <= cursor.data.count else {
                    return .malformed("扩展长度越界")
                }
                let sliceStart = cursor.data.startIndex + cursor.index
                let sliceEnd = cursor.data.startIndex + valueEnd
                switch type {
                case 0x0000:   // server_name
                    serverName = parseServerName(cursor.data[sliceStart..<sliceEnd])
                case 0x0010:   // application_layer_protocol_negotiation
                    alpn = parseALPN(cursor.data[sliceStart..<sliceEnd])
                case 0x002b:   // supported_versions
                    supportedVersions = parseSupportedVersions(cursor.data[sliceStart..<sliceEnd])
                case 0xfe0d:   // encrypted_client_hello (RFC 9180 / draft-ietf-tls-esni)
                    hasECH = true
                default:
                    break
                }
                cursor.index = valueEnd
            }
        }

        return .hello(ClientHello(serverName: serverName,
                                  alpn: alpn,
                                  supportedVersions: supportedVersions,
                                  hasECH: hasECH,
                                  legacyVersion: legacyVersion,
                                  recordVersion: cursor.recordVersion))
    }

    /// server_name 扩展：`server_name_list<1..2^16-1>`，每项 `type(1) + name<1..2^16-1>`。
    /// 只取 host_name（type = 0）。
    private static func parseServerName(_ bytes: Data) -> String? {
        guard bytes.count >= 2 else { return nil }
        // 前 2 字节是列表长度，不含它自己；结束位置要加回 2。
        let declared = Int(bytes[bytes.startIndex]) << 8 | Int(bytes[bytes.startIndex + 1])
        let listEnd = min(2 + declared, bytes.count)
        var i = 2
        while i + 3 <= listEnd {
            let nameType = bytes[bytes.startIndex + i]
            let length = Int(bytes[bytes.startIndex + i + 1]) << 8
                       | Int(bytes[bytes.startIndex + i + 2])
            i += 3
            guard i + length <= listEnd else { return nil }
            let nameBytes = bytes[(bytes.startIndex + i)..<(bytes.startIndex + i + length)]
            i += length
            guard nameType == 0 else { continue }
            guard let name = String(data: Data(nameBytes), encoding: .utf8) else { return nil }
            return normalizeServerName(name)
        }
        return nil
    }

    /// ALPN 扩展：`ProtocolNameList<2..2^16-1>`，每项 `len(1) + bytes`。
    private static func parseALPN(_ bytes: Data) -> [String] {
        guard bytes.count >= 2 else { return [] }
        let declared = Int(bytes[bytes.startIndex]) << 8 | Int(bytes[bytes.startIndex + 1])
        let listEnd = min(2 + declared, bytes.count)
        var out: [String] = []
        var i = 2
        while i < listEnd {
            let length = Int(bytes[bytes.startIndex + i])
            i += 1
            guard i + length <= listEnd else { break }
            if let s = String(data: Data(bytes[(bytes.startIndex + i)..<(bytes.startIndex + i + length)]),
                              encoding: .utf8), !s.isEmpty {
                out.append(s)
            }
            i += length
        }
        return out
    }

    /// supported_versions 扩展（客户端形态）：`len(1)` 后面跟一串 2 字节版本号。
    private static func parseSupportedVersions(_ bytes: Data) -> [UInt16] {
        guard bytes.count >= 1 else { return [] }
        let listLength = Int(bytes[bytes.startIndex])
        var out: [UInt16] = []
        var i = 1
        while i + 2 <= min(1 + listLength, bytes.count) {
            out.append(UInt16(bytes[bytes.startIndex + i]) << 8
                       | UInt16(bytes[bytes.startIndex + i + 1]))
            i += 2
        }
        return out
    }

    /// SNI 规范化：小写、去尾点。证书选择与 host list 匹配都以这个形式为准。
    private static func normalizeServerName(_ raw: String) -> String? {
        var name = raw.lowercased()
        if name.hasSuffix(".") { name.removeLast() }
        // 空、超长、含控制字符或路径分隔符的名字一律按「没有 SNI」处理：
        // 拿它去签证书只会产生无效证书。
        guard !name.isEmpty, name.utf8.count <= 253 else { return nil }
        guard !name.contains("/"), !name.contains("\\"),
              !name.unicodeScalars.contains(where: { $0.value < 0x20 || $0.value == 0x7f })
        else { return nil }
        return name
    }

    /// 主体解析的游标。所有读取都带边界检查，越界返回 nil——解析器不该因为
    /// 恶意/截断的 ClientHello 而崩溃。
    private struct BodyCursor {
        let data: Data
        var index: Int
        let end: Int
        let recordVersion: UInt16

        var remaining: Int { end - index }

        mutating func u8() -> UInt8? {
            guard index < end else { return nil }
            defer { index += 1 }
            return data[data.startIndex + index]
        }

        mutating func u16() -> UInt16? {
            guard index + 1 < end else { return nil }
            defer { index += 2 }
            return UInt16(data[data.startIndex + index]) << 8
                 | UInt16(data[data.startIndex + index + 1])
        }

        /// 读取一个带 1/2 字节长度前缀的向量并跳过。
        mutating func skipVector(lengthBytes: Int) -> Bool {
            let length: Int
            if lengthBytes == 1 {
                guard let v = u8() else { return false }
                length = Int(v)
            } else {
                guard let v = u16() else { return false }
                length = Int(v)
            }
            guard index + length <= end else { return false }
            index += length
            return true
        }

        /// 读取 2 字节长度并返回该段的结束位置（不移动 index）。
        mutating func lengthDelimited(lengthBytes: Int) -> Int? {
            guard lengthBytes == 2, let length = u16() else { return nil }
            let newEnd = index + Int(length)
            guard newEnd <= end else { return nil }
            return newEnd
        }

        mutating func skip(_ count: Int) -> Bool {
            guard count >= 0, index + count <= end else { return false }
            index += count
            return true
        }
    }
}

/// 解析出的 ClientHello 摘要。只保留 MITM 决策需要的信息。
struct ClientHello: Equatable {
    /// SNI，已小写、去尾点；没有 SNI（IP 直连、ECH 隐藏）时为 nil。
    let serverName: String?
    /// ALPN 列表，按客户端偏好顺序。首期只看第一个是否含 http/1.1。
    let alpn: [String]
    /// supported_versions 扩展里的版本号（0x0304 = TLS 1.3）。
    let supportedVersions: [UInt16]
    /// 是否带了 ECH 扩展。带了就无法拿到真实 SNI，只能 bypass。
    let hasECH: Bool
    /// ClientHello 里的 legacy_version 字段。
    let legacyVersion: UInt16
    /// 承载它的 record 层版本。
    let recordVersion: UInt16

    /// 客户端是否支持 HTTP/1.1（首期 MITM 的唯一可行 ALPN）。
    ///
    /// 客户端没发 ALPN 时按「支持 h1.1」处理：ALPN 是可选扩展，
    /// HTTPS 默认就是 HTTP/1.1。
    var supportsHTTP11: Bool {
        alpn.isEmpty || alpn.contains("http/1.1")
    }

    var supportsH2: Bool { alpn.contains("h2") }
}
