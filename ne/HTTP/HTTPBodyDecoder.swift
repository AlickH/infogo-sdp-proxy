import Foundation
import Compression

/// 共享的 HTTP 正文解码与格式化工具（NE 与主 App 共用）。
///
/// 职责：
/// 1. 传输层反分块（`Transfer-Encoding: chunked`）与内容解压（`gzip` / `deflate` / `br`），
///    内置解压膨胀上限（默认 4 MiB），防止恶意压缩包撑爆内存。
/// 2. 展示层内容识别与格式化：JSON 美化、Form/Query 键值对解析、图片识别、文本提取与 Hex 预览。
enum HTTPBodyDecoder {
    /// 默认解压膨胀上限：4 MiB。
    static let defaultMaxDecompressedBytes = 4 * 1024 * 1024
    /// Hex 预览默认最大展示字节数，避免大二进制在界面排版卡顿。
    static let defaultHexPreviewBytes = 4 * 1024

    enum ContentKind: Equatable, Sendable {
        case empty
        case json
        case form
        case text
        case image(format: String)
        case binary
    }

    struct NameValue: Equatable, Sendable, Identifiable {
        let id: Int
        let name: String
        let value: String
    }

    struct DecodedPayload: Equatable, Sendable {
        let data: Data
        let wasChunked: Bool
        let chunkedComplete: Bool
        let appliedEncodings: [String]
        let decompressionFailed: Bool
        let sizeLimitExceeded: Bool
        let note: String?
    }

    struct FormattedBody: Equatable, Sendable {
        let kind: ContentKind
        let decodedData: Data
        let rawSize: Int
        let decodedSize: Int
        let wasChunked: Bool
        let chunkedComplete: Bool
        let appliedEncodings: [String]
        let decompressionFailed: Bool
        let sizeLimitExceeded: Bool
        let note: String?
        /// 格式化后的文本（JSON pretty / 纯文本）；二进制与图片为 nil。
        let formattedText: String?
        /// 原始解码后的 UTF-8 文本（未美化）；非 UTF-8 为 nil。
        let rawText: String?
        /// Form 表单键值对（仅 `application/x-www-form-urlencoded` 非空）。
        let formItems: [NameValue]
        /// 二进制 Hex 预览文本（按需生成）。
        let hexPreview: String?
    }

    // MARK: - 1. 传输与内容解码（供展示层与正文改写共用）

    /// 按 `Transfer-Encoding` 与 `Content-Encoding` 解码 HTTP 正文。
    static func decodePayload(
        _ raw: Data,
        transferEncoding: String? = nil,
        contentEncoding: String? = nil,
        isChunkedHint: Bool = false,
        maxOutputBytes: Int = defaultMaxDecompressedBytes
    ) -> DecodedPayload {
        guard !raw.isEmpty else {
            return DecodedPayload(
                data: Data(),
                wasChunked: false,
                chunkedComplete: true,
                appliedEncodings: [],
                decompressionFailed: false,
                sizeLimitExceeded: false,
                note: nil
            )
        }

        var working = raw
        var wasChunked = false
        var chunkedComplete = true
        var notes: [String] = []

        let hasChunkedHeader = (transferEncoding ?? "").lowercased().contains("chunked")
        if hasChunkedHeader || isChunkedHint {
            let unchunked = dechunk(working)
            if unchunked.validPrefix {
                working = unchunked.data
                wasChunked = true
                chunkedComplete = unchunked.complete
                if !chunkedComplete {
                    notes.append("分块数据不完整，已还原前 \(working.count) 字节")
                }
            }
        }

        let encodings = parseEncodings(contentEncoding)
        var applied: [String] = []
        var decompressionFailed = false
        var sizeLimitExceeded = false

        // HTTP Content-Encoding 按编码顺序声明，解码必须逆序执行。
        for enc in encodings.reversed() {
            if enc == "identity" { continue }
            switch decompress(working, encoding: enc, maxOutputBytes: maxOutputBytes) {
            case .success(let out):
                working = out
                applied.append(enc)
            case .limitExceeded(let partial):
                working = partial
                applied.append(enc)
                sizeLimitExceeded = true
                notes.append("解压超过 \(maxOutputBytes / (1024 * 1024)) MiB 上限，已截断")
            case .failed(let reason):
                decompressionFailed = true
                notes.append("\(enc) 解压失败（\(reason)），保留原始字节")
            }
            if decompressionFailed || sizeLimitExceeded { break }
        }

        return DecodedPayload(
            data: working,
            wasChunked: wasChunked,
            chunkedComplete: chunkedComplete,
            appliedEncodings: applied,
            decompressionFailed: decompressionFailed,
            sizeLimitExceeded: sizeLimitExceeded,
            note: notes.isEmpty ? nil : notes.joined(separator: "；")
        )
    }

    // MARK: - 2. 展示层解码与格式化

    /// 解码并格式化 HTTP 正文（建议在后台线程调用）。
    static func format(
        _ raw: Data,
        contentType: String? = nil,
        transferEncoding: String? = nil,
        contentEncoding: String? = nil,
        isChunkedHint: Bool = false,
        maxOutputBytes: Int = defaultMaxDecompressedBytes,
        maxHexBytes: Int = defaultHexPreviewBytes
    ) -> FormattedBody {
        if raw.isEmpty {
            return FormattedBody(
                kind: .empty,
                decodedData: Data(),
                rawSize: 0,
                decodedSize: 0,
                wasChunked: false,
                chunkedComplete: true,
                appliedEncodings: [],
                decompressionFailed: false,
                sizeLimitExceeded: false,
                note: nil,
                formattedText: nil,
                rawText: nil,
                formItems: [],
                hexPreview: nil
            )
        }

        let payload = decodePayload(
            raw,
            transferEncoding: transferEncoding,
            contentEncoding: contentEncoding,
            isChunkedHint: isChunkedHint,
            maxOutputBytes: maxOutputBytes
        )
        let data = payload.data
        let mime = primaryMIME(from: contentType)

        // 1) 图片识别（MIME 或魔数）
        if let imageFormat = detectImageFormat(data: data, mime: mime) {
            return FormattedBody(
                kind: .image(format: imageFormat),
                decodedData: data,
                rawSize: raw.count,
                decodedSize: data.count,
                wasChunked: payload.wasChunked,
                chunkedComplete: payload.chunkedComplete,
                appliedEncodings: payload.appliedEncodings,
                decompressionFailed: payload.decompressionFailed,
                sizeLimitExceeded: payload.sizeLimitExceeded,
                note: payload.note,
                formattedText: nil,
                rawText: nil,
                formItems: [],
                hexPreview: hexDump(data, maxBytes: maxHexBytes)
            )
        }

        // 2) UTF-8 文本尝试
        let utf8Text = String(data: data, encoding: .utf8)
        let looksTextual = isTextualMIME(mime) || (utf8Text != nil && !looksBinary(data))

        if let text = utf8Text, looksTextual {
            // 2a) JSON 格式化
            if isJSONMIME(mime) || looksLikeJSON(text),
               let pretty = prettyJSON(from: data) {
                return FormattedBody(
                    kind: .json,
                    decodedData: data,
                    rawSize: raw.count,
                    decodedSize: data.count,
                    wasChunked: payload.wasChunked,
                    chunkedComplete: payload.chunkedComplete,
                    appliedEncodings: payload.appliedEncodings,
                    decompressionFailed: payload.decompressionFailed,
                    sizeLimitExceeded: payload.sizeLimitExceeded,
                    note: payload.note,
                    formattedText: pretty,
                    rawText: text,
                    formItems: [],
                    hexPreview: nil
                )
            }

            // 2b) Form 表单解析
            if mime == "application/x-www-form-urlencoded" {
                let items = parseQueryOrForm(text)
                let pretty = items.isEmpty
                    ? text
                    : items.map { "\($0.name) = \($0.value)" }.joined(separator: "\n")
                return FormattedBody(
                    kind: .form,
                    decodedData: data,
                    rawSize: raw.count,
                    decodedSize: data.count,
                    wasChunked: payload.wasChunked,
                    chunkedComplete: payload.chunkedComplete,
                    appliedEncodings: payload.appliedEncodings,
                    decompressionFailed: payload.decompressionFailed,
                    sizeLimitExceeded: payload.sizeLimitExceeded,
                    note: payload.note,
                    formattedText: pretty,
                    rawText: text,
                    formItems: items,
                    hexPreview: nil
                )
            }

            // 2c) 普通文本
            return FormattedBody(
                kind: .text,
                decodedData: data,
                rawSize: raw.count,
                decodedSize: data.count,
                wasChunked: payload.wasChunked,
                chunkedComplete: payload.chunkedComplete,
                appliedEncodings: payload.appliedEncodings,
                decompressionFailed: payload.decompressionFailed,
                sizeLimitExceeded: payload.sizeLimitExceeded,
                note: payload.note,
                formattedText: text,
                rawText: text,
                formItems: [],
                hexPreview: nil
            )
        }

        // 3) 二进制 Hex 预览
        return FormattedBody(
            kind: .binary,
            decodedData: data,
            rawSize: raw.count,
            decodedSize: data.count,
            wasChunked: payload.wasChunked,
            chunkedComplete: payload.chunkedComplete,
            appliedEncodings: payload.appliedEncodings,
            decompressionFailed: payload.decompressionFailed,
            sizeLimitExceeded: payload.sizeLimitExceeded,
            note: payload.note,
            formattedText: nil,
            rawText: nil,
            formItems: [],
            hexPreview: hexDump(data, maxBytes: maxHexBytes)
        )
    }

    // MARK: - Chunked 反分块

    struct DechunkResult: Equatable, Sendable {
        let data: Data
        /// 是否成功解析出至少一个合法 chunk 头。
        let validPrefix: Bool
        /// 是否看到了终止块 `0\r\n...\r\n`。
        let complete: Bool
    }

    /// 解析 HTTP/1.1 chunked 编码。
    /// 支持 chunk-ext（`;...`）、大小写 hex 长度，以及不完整/截断数据的尽力还原。
    static func dechunk(_ input: Data) -> DechunkResult {
        var out = Data()
        var validPrefix = false
        let bytes = [UInt8](input)
        let n = bytes.count
        var pos = 0

        while pos < n {
            // 找行尾 \r\n
            guard let crlf = findCRLF(in: bytes, from: pos) else {
                break
            }
            let lineBytes = bytes[pos..<crlf]
            guard let line = String(bytes: lineBytes, encoding: .ascii) else {
                return DechunkResult(data: input, validPrefix: false, complete: false)
            }
            let sizeToken: String
            if let semi = line.firstIndex(of: ";") {
                sizeToken = String(line[..<semi]).trimmingCharacters(in: .whitespaces)
            } else {
                sizeToken = line.trimmingCharacters(in: .whitespaces)
            }
            guard !sizeToken.isEmpty, let chunkSize = Int(sizeToken, radix: 16), chunkSize >= 0 else {
                return DechunkResult(data: validPrefix ? out : input,
                                     validPrefix: validPrefix,
                                     complete: false)
            }
            validPrefix = true
            pos = crlf + 2

            if chunkSize == 0 {
                // 跳过可选 trailer headers 直到空行 \r\n
                if pos + 1 < n, bytes[pos] == 0x0D, bytes[pos + 1] == 0x0A {
                    return DechunkResult(data: out, validPrefix: true, complete: true)
                }
                while pos < n {
                    guard let nextCRLF = findCRLF(in: bytes, from: pos) else {
                        return DechunkResult(data: out, validPrefix: true, complete: true)
                    }
                    if nextCRLF == pos {
                        return DechunkResult(data: out, validPrefix: true, complete: true)
                    }
                    pos = nextCRLF + 2
                }
                return DechunkResult(data: out, validPrefix: true, complete: true)
            }

            let available = n - pos
            if available < chunkSize {
                // 被截断：保留当前已收到的前缀
                if available > 0 {
                    out.append(contentsOf: bytes[pos..<n])
                }
                return DechunkResult(data: out, validPrefix: true, complete: false)
            }
            out.append(contentsOf: bytes[pos..<(pos + chunkSize)])
            pos += chunkSize

            // 块后的 \r\n
            if pos + 1 < n, bytes[pos] == 0x0D, bytes[pos + 1] == 0x0A {
                pos += 2
            } else if pos < n {
                // 缺少规范 \r\n，视为截断
                return DechunkResult(data: out, validPrefix: true, complete: false)
            } else {
                return DechunkResult(data: out, validPrefix: true, complete: false)
            }
        }

        return DechunkResult(data: validPrefix ? out : input,
                             validPrefix: validPrefix,
                             complete: false)
    }

    private static func findCRLF(in bytes: [UInt8], from start: Int) -> Int? {
        guard start + 1 < bytes.count else { return nil }
        var i = start
        let limit = bytes.count - 1
        while i < limit {
            if bytes[i] == 0x0D && bytes[i + 1] == 0x0A { return i }
            i += 1
        }
        return nil
    }

    // MARK: - Content-Encoding 解压（gzip / deflate / br）

    enum DecompressOutcome: Equatable, Sendable {
        case success(Data)
        case limitExceeded(Data)
        case failed(String)
    }

    static func parseEncodings(_ header: String?) -> [String] {
        guard let header, !header.isEmpty else { return [] }
        return header
            .split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
            .filter { !$0.isEmpty }
    }

    static func decompress(
        _ input: Data,
        encoding: String,
        maxOutputBytes: Int = defaultMaxDecompressedBytes
    ) -> DecompressOutcome {
        let enc = encoding.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        switch enc {
        case "gzip", "x-gzip":
            return decompressGzip(input, maxOutputBytes: maxOutputBytes)
        case "deflate":
            // HTTP deflate 可能是 zlib 封装（RFC 1950）或 raw deflate（RFC 1951）。
            if input.count >= 2, isZlibHeader(input) {
                let rawPayload = input.dropFirst(2)
                let res = streamDecompress(Data(rawPayload), algorithm: COMPRESSION_ZLIB, maxOutputBytes: maxOutputBytes)
                if case .failed = res {
                    return streamDecompress(input, algorithm: COMPRESSION_ZLIB, maxOutputBytes: maxOutputBytes)
                }
                return res
            }
            return streamDecompress(input, algorithm: COMPRESSION_ZLIB, maxOutputBytes: maxOutputBytes)
        case "br":
            return streamDecompress(input, algorithm: COMPRESSION_BROTLI, maxOutputBytes: maxOutputBytes)
        case "identity", "":
            return .success(input)
        default:
            return .failed("不支持的编码 \(enc)")
        }
    }

    /// 剥离 RFC 1952 gzip 头并使用 raw deflate (`COMPRESSION_ZLIB`) 解压。
    private static func decompressGzip(_ input: Data, maxOutputBytes: Int) -> DecompressOutcome {
        let bytes = [UInt8](input)
        guard bytes.count >= 18, bytes[0] == 0x1F, bytes[1] == 0x8B, bytes[2] == 0x08 else {
            return .failed("非法 gzip 魔数")
        }
        let flg = bytes[3]
        var offset = 10
        // FEXTRA
        if (flg & 0x04) != 0 {
            guard offset + 2 <= bytes.count else { return .failed("gzip FEXTRA 截断") }
            let xlen = Int(bytes[offset]) | (Int(bytes[offset + 1]) << 8)
            offset += 2 + xlen
        }
        // FNAME
        if (flg & 0x08) != 0 {
            while offset < bytes.count && bytes[offset] != 0 { offset += 1 }
            offset += 1
        }
        // FCOMMENT
        if (flg & 0x10) != 0 {
            while offset < bytes.count && bytes[offset] != 0 { offset += 1 }
            offset += 1
        }
        // FHCRC
        if (flg & 0x02) != 0 {
            offset += 2
        }
        guard offset < bytes.count else { return .failed("gzip 头部截断") }
        // 尾部 8 字节为 CRC32 + ISIZE；若输入被截断（< offset + 8）仍尽量喂给 raw deflate
        let end = bytes.count >= offset + 8 ? bytes.count - 8 : bytes.count
        let deflatePayload = Data(bytes[offset..<end])
        return streamDecompress(deflatePayload, algorithm: COMPRESSION_ZLIB, maxOutputBytes: maxOutputBytes)
    }

    private static func isZlibHeader(_ data: Data) -> Bool {
        guard data.count >= 2 else { return false }
        let b0 = data[data.startIndex]
        let b1 = data[data.index(after: data.startIndex)]
        guard (b0 & 0x0F) == 8 else { return false }
        let check = (UInt16(b0) << 8) | UInt16(b1)
        return (check % 31) == 0
    }

    /// 使用 Apple `Compression` 流式解压，严格执行 `maxOutputBytes` 膨胀保护。
    private static func streamDecompress(
        _ input: Data,
        algorithm: compression_algorithm,
        maxOutputBytes: Int
    ) -> DecompressOutcome {
        guard !input.isEmpty else { return .success(Data()) }
        let limit = max(1, maxOutputBytes)

        var stream = compression_stream(
            dst_ptr: UnsafeMutablePointer<UInt8>.allocate(capacity: 1),
            dst_size: 0,
            src_ptr: UnsafePointer<UInt8>(bitPattern: 1)!,
            src_size: 0,
            state: nil
        )
        let dummyDst = stream.dst_ptr
        defer { dummyDst.deallocate() }

        let initStatus = compression_stream_init(&stream, COMPRESSION_STREAM_DECODE, algorithm)
        guard initStatus != COMPRESSION_STATUS_ERROR else {
            return .failed("初始化解码器失败")
        }
        defer { compression_stream_destroy(&stream) }

        let chunkSize = 32 * 1024
        let dstBuffer = UnsafeMutablePointer<UInt8>.allocate(capacity: chunkSize)
        defer { dstBuffer.deallocate() }

        var output = Data()
        output.reserveCapacity(min(input.count * 3, limit))

        return input.withUnsafeBytes { rawBuf -> DecompressOutcome in
            guard let base = rawBuf.bindMemory(to: UInt8.self).baseAddress else {
                return .success(Data())
            }
            stream.src_ptr = base
            stream.src_size = rawBuf.count

            while true {
                stream.dst_ptr = dstBuffer
                stream.dst_size = chunkSize
                let flags = Int32(COMPRESSION_STREAM_FINALIZE.rawValue)
                let status = compression_stream_process(&stream, flags)
                let produced = chunkSize - stream.dst_size

                if produced > 0 {
                    if output.count + produced > limit {
                        let remaining = max(0, limit - output.count)
                        if remaining > 0 {
                            output.append(dstBuffer, count: remaining)
                        }
                        return .limitExceeded(output)
                    }
                    output.append(dstBuffer, count: produced)
                }

                switch status {
                case COMPRESSION_STATUS_END:
                    return .success(output)
                case COMPRESSION_STATUS_OK:
                    if produced == 0 && stream.src_size == 0 {
                        return output.isEmpty ? .failed("压缩流提前结束") : .success(output)
                    }
                    continue
                default:
                    return output.isEmpty ? .failed("压缩流损坏") : .success(output)
                }
            }
        }
    }

    // MARK: - 压缩辅助（用于测试与验证）

    /// 将明文压缩为 gzip（RFC 1952），供自检用例与工具调用。
    static func compressGzip(_ input: Data) -> Data? {
        guard let deflated = streamCompress(input, algorithm: COMPRESSION_ZLIB) else {
            return nil
        }
        var out = Data([0x1F, 0x8B, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03])
        out.append(deflated)
        let crc = crc32(input)
        var crcLE = crc.littleEndian
        withUnsafeBytes(of: &crcLE) { out.append(contentsOf: $0) }
        var sizeLE = UInt32(truncatingIfNeeded: input.count).littleEndian
        withUnsafeBytes(of: &sizeLE) { out.append(contentsOf: $0) }
        return out
    }

    static func compressBrotli(_ input: Data) -> Data? {
        streamCompress(input, algorithm: COMPRESSION_BROTLI)
    }

    static func compressDeflate(_ input: Data) -> Data? {
        streamCompress(input, algorithm: COMPRESSION_ZLIB)
    }

    private static func streamCompress(_ input: Data, algorithm: compression_algorithm) -> Data? {
        var stream = compression_stream(
            dst_ptr: UnsafeMutablePointer<UInt8>.allocate(capacity: 1),
            dst_size: 0,
            src_ptr: UnsafePointer<UInt8>(bitPattern: 1)!,
            src_size: 0,
            state: nil
        )
        let dummy = stream.dst_ptr
        defer { dummy.deallocate() }
        guard compression_stream_init(&stream, COMPRESSION_STREAM_ENCODE, algorithm) != COMPRESSION_STATUS_ERROR else {
            return nil
        }
        defer { compression_stream_destroy(&stream) }

        let chunkSize = 32 * 1024
        let dstBuffer = UnsafeMutablePointer<UInt8>.allocate(capacity: chunkSize)
        defer { dstBuffer.deallocate() }
        var output = Data()

        return input.withUnsafeBytes { rawBuf -> Data? in
            if rawBuf.count > 0, let base = rawBuf.bindMemory(to: UInt8.self).baseAddress {
                stream.src_ptr = base
                stream.src_size = rawBuf.count
            } else {
                stream.src_size = 0
            }
            while true {
                stream.dst_ptr = dstBuffer
                stream.dst_size = chunkSize
                let status = compression_stream_process(&stream, Int32(COMPRESSION_STREAM_FINALIZE.rawValue))
                let produced = chunkSize - stream.dst_size
                if produced > 0 {
                    output.append(dstBuffer, count: produced)
                }
                if status == COMPRESSION_STATUS_END {
                    return output
                }
                if status == COMPRESSION_STATUS_ERROR {
                    return nil
                }
            }
        }
    }

    private static let crc32Table: [UInt32] = {
        (0..<256).map { i -> UInt32 in
            var c = UInt32(i)
            for _ in 0..<8 {
                c = (c & 1) != 0 ? (0xEDB88320 ^ (c >> 1)) : (c >> 1)
            }
            return c
        }
    }()

    private static func crc32(_ data: Data) -> UInt32 {
        var crc: UInt32 = 0xFFFF_FFFF
        for b in data {
            let idx = Int((crc ^ UInt32(b)) & 0xFF)
            crc = crc32Table[idx] ^ (crc >> 8)
        }
        return crc ^ 0xFFFF_FFFF
    }

    // MARK: - Query / Form / JSON / Image / Hex 工具

    /// 解析 URL 中的 query 参数。
    static func parseQuery(fromURLString urlString: String) -> [NameValue] {
        guard let qIndex = urlString.firstIndex(of: "?") else { return [] }
        let rest = urlString[urlString.index(after: qIndex)...]
        let query: Substring
        if let hash = rest.firstIndex(of: "#") {
            query = rest[..<hash]
        } else {
            query = rest
        }
        return parseQueryOrForm(String(query))
    }

    /// 解析 `a=1&b=hello+world` 形式的 Query / Form 字符串。
    static func parseQueryOrForm(_ raw: String) -> [NameValue] {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return [] }
        let parts = trimmed.split(separator: "&", omittingEmptySubsequences: true)
        var out: [NameValue] = []
        out.reserveCapacity(parts.count)
        for (idx, part) in parts.enumerated() {
            if let eq = part.firstIndex(of: "=") {
                let k = decodeFormComponent(String(part[..<eq]))
                let v = decodeFormComponent(String(part[part.index(after: eq)...]))
                out.append(NameValue(id: idx, name: k, value: v))
            } else {
                out.append(NameValue(id: idx, name: decodeFormComponent(String(part)), value: ""))
            }
        }
        return out
    }

    private static func decodeFormComponent(_ s: String) -> String {
        let withSpaces = s.replacingOccurrences(of: "+", with: " ")
        return withSpaces.removingPercentEncoding ?? withSpaces
    }

    /// JSON 美化（排序键、不转义斜杠）。
    static func prettyJSON(from data: Data) -> String? {
        guard let obj = try? JSONSerialization.jsonObject(with: data, options: [.fragmentsAllowed]) else {
            return nil
        }
        guard JSONSerialization.isValidJSONObject(obj),
              let pretty = try? JSONSerialization.data(
                withJSONObject: obj,
                options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
              ) else {
            return nil
        }
        return String(data: pretty, encoding: .utf8)
    }

    /// 识别常见图片格式（MIME 或魔数）。
    static func detectImageFormat(data: Data, mime: String? = nil) -> String? {
        if let mime, mime.hasPrefix("image/") {
            let sub = String(mime.dropFirst("image/".count))
            if !sub.isEmpty { return sub.uppercased() }
        }
        let bytes = [UInt8](data.prefix(12))
        if bytes.count >= 8,
           bytes[0] == 0x89, bytes[1] == 0x50, bytes[2] == 0x4E, bytes[3] == 0x47,
           bytes[4] == 0x0D, bytes[5] == 0x0A, bytes[6] == 0x1A, bytes[7] == 0x0A {
            return "PNG"
        }
        if bytes.count >= 3, bytes[0] == 0xFF, bytes[1] == 0xD8, bytes[2] == 0xFF {
            return "JPEG"
        }
        if bytes.count >= 6,
           bytes[0] == 0x47, bytes[1] == 0x49, bytes[2] == 0x46, bytes[3] == 0x38,
           (bytes[4] == 0x37 || bytes[4] == 0x39), bytes[5] == 0x61 {
            return "GIF"
        }
        if bytes.count >= 12,
           bytes[0] == 0x52, bytes[1] == 0x49, bytes[2] == 0x46, bytes[3] == 0x46,
           bytes[8] == 0x57, bytes[9] == 0x45, bytes[10] == 0x42, bytes[11] == 0x50 {
            return "WEBP"
        }
        if bytes.count >= 2, bytes[0] == 0x42, bytes[1] == 0x4D {
            return "BMP"
        }
        if bytes.count >= 4, bytes[0] == 0x00, bytes[1] == 0x00, bytes[2] == 0x01, bytes[3] == 0x00 {
            return "ICO"
        }
        return nil
    }

    /// 经典 16 字节/行 Hex + ASCII 预览。
    static func hexDump(_ data: Data, maxBytes: Int = defaultHexPreviewBytes) -> String {
        guard !data.isEmpty else { return "" }
        let limit = min(data.count, max(16, maxBytes))
        let bytes = [UInt8](data.prefix(limit))
        let hexChars: [Character] = Array("0123456789abcdef")
        var lines: [String] = []
        lines.reserveCapacity((limit + 15) / 16 + 1)

        var offset = 0
        while offset < limit {
            let end = min(offset + 16, limit)
            var hexPart = ""
            hexPart.reserveCapacity(49)
            var asciiPart = ""
            asciiPart.reserveCapacity(16)
            for i in 0..<16 {
                if i == 8 { hexPart.append(" ") }
                if offset + i < end {
                    let b = bytes[offset + i]
                    hexPart.append(hexChars[Int(b >> 4)])
                    hexPart.append(hexChars[Int(b & 0x0F)])
                    hexPart.append(" ")
                    asciiPart.append((b >= 0x20 && b <= 0x7E) ? Character(UnicodeScalar(b)) : ".")
                } else {
                    hexPart.append("   ")
                }
            }
            let addr = String(format: "%08x", offset)
            lines.append("\(addr)  \(hexPart) |\(asciiPart)|")
            offset += 16
        }
        if data.count > limit {
            lines.append("... 共 \(data.count) 字节，仅预览前 \(limit) 字节")
        }
        return lines.joined(separator: "\n")
    }

    // MARK: - 内部判定

    static func primaryMIME(from contentType: String?) -> String? {
        guard let contentType else { return nil }
        let base = contentType.split(separator: ";", maxSplits: 1).first
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
        return (base?.isEmpty == false) ? base : nil
    }

    private static func isJSONMIME(_ mime: String?) -> Bool {
        guard let mime else { return false }
        return mime == "application/json" || mime.hasSuffix("+json") || mime == "text/json"
    }

    private static func looksLikeJSON(_ text: String) -> Bool {
        let t = text.trimmingCharacters(in: .whitespacesAndNewlines)
        return (t.hasPrefix("{") && t.hasSuffix("}")) || (t.hasPrefix("[") && t.hasSuffix("]"))
    }

    private static func isTextualMIME(_ mime: String?) -> Bool {
        guard let mime else { return false }
        if mime.hasPrefix("text/") { return true }
        let tokens = ["json", "xml", "javascript", "ecmascript", "x-www-form-urlencoded", "graphql", "yaml", "csv"]
        return tokens.contains { mime.contains($0) }
    }

    private static func looksBinary(_ data: Data) -> Bool {
        let sample = data.prefix(512)
        guard !sample.isEmpty else { return false }
        var controlCount = 0
        for b in sample {
            if b == 0 { return true }
            if b < 0x20 && b != 0x09 && b != 0x0A && b != 0x0D {
                controlCount += 1
            }
        }
        return Double(controlCount) / Double(sample.count) > 0.15
    }

    // MARK: - 3. POSIX 安全 cURL 生成器（RequestsPane / CapturePane 共用）

    /// 将任意字符串安全转义为 POSIX sh 单引号字面量（`'` → `'\''`）。
    static func posixShellQuote(_ text: String) -> String {
        let escaped = text.replacingOccurrences(of: "'", with: "'\\''")
        return "'\(escaped)'"
    }

    /// 生成可直接粘贴到终端执行的 POSIX 安全 cURL 命令。
    static func buildCURL(
        method: String,
        url: String,
        headers: [(name: String, value: String)],
        body: Data? = nil,
        transferEncoding: String? = nil,
        contentEncoding: String? = nil
    ) -> String {
        let skipHeaders: Set<String> = [
            "host", "content-length", "transfer-encoding", "connection",
            "keep-alive", "proxy-connection", "upgrade", "te",
        ]
        var parts: [String] = ["curl"]
        let upperMethod = method.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        let hasBody = (body?.isEmpty == false)
        if !upperMethod.isEmpty && (upperMethod != "GET" || hasBody) {
            parts.append("-X \(posixShellQuote(upperMethod))")
        }
        parts.append(posixShellQuote(url))

        var hasAcceptEncoding = false
        for field in headers {
            let lower = field.name.lowercased()
            if skipHeaders.contains(lower) { continue }
            if lower == "accept-encoding" {
                hasAcceptEncoding = true
                continue
            }
            parts.append("-H \(posixShellQuote("\(field.name): \(field.value)"))")
        }
        if hasAcceptEncoding {
            parts.append("--compressed")
        }

        if let rawBody = body, !rawBody.isEmpty {
            let decoded = decodePayload(rawBody, transferEncoding: transferEncoding, contentEncoding: contentEncoding)
            let finalBody = decoded.decompressionFailed ? rawBody : decoded.data
            if let text = String(data: finalBody, encoding: .utf8), !looksBinary(finalBody) {
                parts.append("--data-raw \(posixShellQuote(text))")
            } else {
                // 二进制正文以 hex/base64 提示避免破坏终端
                let b64 = finalBody.base64EncodedString()
                parts.append("--data-binary \(posixShellQuote("base64:\(b64)"))")
            }
        }
        return parts.joined(separator: " \\\n  ")
    }

    // MARK: - 4. 压缩/分块正文解码后改写（供 HTTP1Engine 与单测共用）

    struct BodyRewriteResult: Equatable, Sendable {
        let headers: [(name: String, value: String)]
        let body: Data
        let originalDecodedSize: Int

        static func == (lhs: BodyRewriteResult, rhs: BodyRewriteResult) -> Bool {
            lhs.body == rhs.body
                && lhs.originalDecodedSize == rhs.originalDecodedSize
                && lhs.headers.count == rhs.headers.count
                && zip(lhs.headers, rhs.headers).allSatisfy { $0.name == $1.name && $0.value == $1.value }
        }
    }

    /// 对原始传输层 body（支持 chunked + gzip/deflate/br，≤ maxBytes）自动解码、
    /// 应用转换闭包，并重算 `Content-Length`、清理失效的 `Transfer-Encoding` / `Content-Encoding`。
    static func rewriteEncodedBody(
        rawBody: Data,
        headers: [(name: String, value: String)],
        maxBytes: Int = defaultMaxDecompressedBytes,
        transform: (Data) -> Data?
    ) -> BodyRewriteResult? {
        let te = headers.first { $0.name.lowercased() == "transfer-encoding" }?.value
        let ce = headers.first { $0.name.lowercased() == "content-encoding" }?.value
        let decoded = decodePayload(
            rawBody,
            transferEncoding: te,
            contentEncoding: ce,
            maxOutputBytes: maxBytes
        )
        guard !decoded.decompressionFailed, !decoded.sizeLimitExceeded else { return nil }
        if decoded.wasChunked && !decoded.chunkedComplete { return nil }
        guard let replaced = transform(decoded.data) else { return nil }

        let dropNames: Set<String> = ["content-length", "transfer-encoding", "content-encoding", "expect"]
        var newHeaders = headers.filter { !dropNames.contains($0.name.lowercased()) }
        newHeaders.append((name: "Content-Length", value: "\(replaced.count)"))
        return BodyRewriteResult(
            headers: newHeaders,
            body: replaced,
            originalDecodedSize: decoded.data.count
        )
    }
}
