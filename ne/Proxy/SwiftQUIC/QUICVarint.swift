import Foundation

/// SwiftQUIC 的错误。传输层错误用 `connection`，对端违反协议用
/// `protocolViolation`（我们据此发 CONNECTION_CLOSE）。
enum QUICError: LocalizedError, CustomStringConvertible {
    case connection(String)
    case protocolViolation(String)
    case tls(String)
    case timeout
    /// 已建立连接超过 `idleTimeout` 无任何收发（RFC 9000 §10.1 空闲回收）。
    case idleTimeout
    /// 对端以应用层正常关闭码回收连接（例如 HTTP/3 `H3_NO_ERROR = 0x100`）。
    case peerGracefulClose(UInt64, String)
    case closed(String)

    var errorDescription: String? { description }

    /// 调用方据此区分「正常空闲回收」与其它关闭原因，不解析本地化描述文本。
    var isIdleTimeout: Bool {
        if case .idleTimeout = self { return true }
        return false
    }

    /// 本端空闲回收或对端应用层正常关闭。两者都不属于连接异常。
    var isGracefulClose: Bool {
        switch self {
        case .idleTimeout, .peerGracefulClose: return true
        default: return false
        }
    }

    var description: String {
        switch self {
        case .connection(let message): return message
        case .protocolViolation(let message): return "QUIC 协议错误：\(message)"
        case .tls(let message): return "QUIC TLS 错误：\(message)"
        case .timeout: return "QUIC 连接超时"
        case .idleTimeout: return "QUIC 连接已关闭：空闲超时"
        case .peerGracefulClose(let code, let reason):
            let codeText = code == 0x100 ? "0x100 H3_NO_ERROR" : "0x\(String(code, radix: 16))"
            return "QUIC 连接已关闭：对端正常关闭（\(codeText)\(reason.isEmpty ? "" : "，\(reason)")）"
        case .closed(let message): return "QUIC 连接已关闭：\(message)"
        }
    }
}

/// RFC 9000 §20 的传输层错误码（只列本实现会主动发出的）。
enum QUICTransportError: UInt64 {
    case noError = 0x00
    case internalError = 0x01
    case connectionRefused = 0x02
    case flowControlError = 0x03
    case streamLimitError = 0x04
    case streamStateError = 0x05
    case finalSizeError = 0x06
    case frameEncodingError = 0x07
    case transportParameterError = 0x08
    case connectionIDLimitError = 0x09
    case protocolViolation = 0x0a
    case invalidToken = 0x0b
    case applicationError = 0x0c
    case cryptoBufferExceeded = 0x0d
    case keyUpdateError = 0x0e
    case aeadLimitReached = 0x0f
    case noViablePath = 0x10
}

/// RFC 9000 §16 的 QUIC varint。
enum QUICVarint {
    /// QUIC 可变整数只有 62 个值位；更大的值编码时会与前缀重叠并静默回绕，
    /// 必须在入口拦截，避免把错误长度/偏移写进线上包。
    static func length(_ value: UInt64) -> Int {
        precondition(value < (1 << 62), "QUIC varint 值超过 62 位")
        if value < 1 << 6 { return 1 }
        if value < 1 << 14 { return 2 }
        if value < 1 << 30 { return 4 }
        return 8
    }

    static func append(_ value: UInt64, to bytes: inout [UInt8]) {
        precondition(value < (1 << 62), "QUIC varint 值超过 62 位")
        switch length(value) {
        case 1:
            bytes.append(UInt8(value))
        case 2:
            bytes.append(UInt8(0x40 | (value >> 8)))
            bytes.append(UInt8(value & 0xff))
        case 4:
            bytes.append(UInt8(0x80 | (value >> 24)))
            bytes.append(UInt8((value >> 16) & 0xff))
            bytes.append(UInt8((value >> 8) & 0xff))
            bytes.append(UInt8(value & 0xff))
        default:
            bytes.append(UInt8(0xc0 | (value >> 56)))
            for shift in stride(from: 48, through: 0, by: -8) {
                bytes.append(UInt8((value >> UInt64(shift)) & 0xff))
            }
        }
    }

    static func encode(_ value: UInt64) -> [UInt8] {
        var bytes: [UInt8] = []
        append(value, to: &bytes)
        return bytes
    }
}

/// 顺序读取 QUIC 包/帧的游标。
struct QUICReader {
    let bytes: [UInt8]
    var offset: Int

    init(_ bytes: [UInt8], offset: Int = 0) {
        self.bytes = bytes
        self.offset = offset
    }

    var remaining: Int { bytes.count - offset }
    var isAtEnd: Bool { offset >= bytes.count }

    mutating func readByte() throws -> UInt8 {
        guard offset < bytes.count else {
            throw QUICError.protocolViolation("数据包在字段中间结束")
        }
        defer { offset += 1 }
        return bytes[offset]
    }

    mutating func readBytes(_ count: Int) throws -> [UInt8] {
        guard count >= 0, offset + count <= bytes.count else {
            throw QUICError.protocolViolation("数据包在字段中间结束")
        }
        defer { offset += count }
        return Array(bytes[offset..<offset + count])
    }

    mutating func readUInt16() throws -> UInt16 {
        let raw = try readBytes(2)
        return UInt16(raw[0]) << 8 | UInt16(raw[1])
    }

    mutating func readUInt32() throws -> UInt32 {
        let raw = try readBytes(4)
        return UInt32(raw[0]) << 24 | UInt32(raw[1]) << 16 |
            UInt32(raw[2]) << 8 | UInt32(raw[3])
    }

    mutating func readUInt64() throws -> UInt64 {
        let raw = try readBytes(8)
        var value: UInt64 = 0
        for byte in raw { value = value << 8 | UInt64(byte) }
        return value
    }

    mutating func readVarint() throws -> UInt64 {
        let first = try readByte()
        let length = 1 << Int(first >> 6)
        var value = UInt64(first & 0x3f)
        if length > 1 {
            for _ in 1..<length {
                value = value << 8 | UInt64(try readByte())
            }
        }
        return value
    }

    /// 读取一个长度字段并检查它不超过当前包剩余字节数（也容忍调用方
    /// 传入更小的上限），避免 UInt64→Int 溢出。
    mutating func readLength(_ limit: Int64) throws -> Int {
        let raw = try readVarint()
        guard raw <= UInt64(remaining), raw <= UInt64(limit) else {
            throw QUICError.protocolViolation("长度字段超出数据包")
        }
        return Int(raw)
    }
}

/// 顺序写入 QUIC 包/帧。
struct QUICWriter {
    private(set) var bytes: [UInt8] = []

    init() {}
    init(_ bytes: [UInt8]) { self.bytes = bytes }

    var count: Int { bytes.count }

    mutating func reserveCapacity(_ minimumCapacity: Int) {
        bytes.reserveCapacity(minimumCapacity)
    }

    mutating func reset() {
        bytes.removeAll(keepingCapacity: true)
    }

    mutating func append(_ byte: UInt8) { bytes.append(byte) }

    mutating func append(_ data: [UInt8]) { bytes.append(contentsOf: data) }

    mutating func append(_ slice: ArraySlice<UInt8>) { bytes.append(contentsOf: slice) }

    mutating func append(_ data: Data) { bytes.append(contentsOf: data) }

    mutating func appendVarint(_ value: UInt64) {
        QUICVarint.append(value, to: &bytes)
    }

    mutating func appendUInt16(_ value: UInt16) {
        bytes.append(UInt8(value >> 8))
        bytes.append(UInt8(value & 0xff))
    }

    mutating func appendUInt32(_ value: UInt32) {
        bytes.append(UInt8(value >> 24))
        bytes.append(UInt8((value >> 16) & 0xff))
        bytes.append(UInt8((value >> 8) & 0xff))
        bytes.append(UInt8(value & 0xff))
    }

    mutating func appendUInt64(_ value: UInt64) {
        for shift in stride(from: 56, through: 0, by: -8) {
            bytes.append(UInt8((value >> UInt64(shift)) & 0xff))
        }
    }

    /// 只为把包填充到 1200 字节（PADDING 帧全 0）。
    mutating func appendPadding(_ count: Int) {
        guard count > 0 else { return }
        bytes.append(contentsOf: repeatElement(0, count: count))
    }
}

/// 合并后的半开区间集合，用于 ACK 范围、已确认字节、待重传范围。
struct QUICRangeSet {
    private(set) var ranges: [Range<UInt64>] = []

    init() {}

    var isEmpty: Bool { ranges.isEmpty }

    mutating func removeAll() { ranges.removeAll() }

    mutating func insert(_ range: Range<UInt64>) {
        guard !range.isEmpty else { return }
        // 高频顺序路径 O(1) 零分配：新区间紧接在最高区间之后或被其包含。
        if let last = ranges.last {
            if range.lowerBound == last.upperBound {
                ranges[ranges.count - 1] = last.lowerBound..<range.upperBound
                return
            }
            if range.lowerBound > last.upperBound {
                ranges.append(range)
                return
            }
            if range.lowerBound >= last.lowerBound && range.upperBound <= last.upperBound {
                return
            }
        }
        var merged = range
        var result: [Range<UInt64>] = []
        result.reserveCapacity(ranges.count + 1)
        var placed = false
        for existing in ranges {
            if existing.upperBound < merged.lowerBound {
                result.append(existing)
            } else if merged.upperBound < existing.lowerBound {
                if !placed { result.append(merged); placed = true }
                result.append(existing)
            } else {
                let lower = min(existing.lowerBound, merged.lowerBound)
                let upper = max(existing.upperBound, merged.upperBound)
                merged = lower..<upper
            }
        }
        if !placed { result.append(merged) }
        ranges = result
    }

    /// 仅保留最高的 `maxCount` 个区间，防止丢包后 ACK 范围集无限增长。
    mutating func trimToHighest(_ maxCount: Int) {
        guard ranges.count > maxCount else { return }
        ranges.removeFirst(ranges.count - maxCount)
    }

    func contains(_ value: UInt64) -> Bool {
        if let last = ranges.last, value >= last.lowerBound {
            return value < last.upperBound
        }
        for range in ranges {
            if value < range.lowerBound { return false }
            if value < range.upperBound { return true }
        }
        return false
    }

    /// 第一个 >= offset 且已被覆盖的位置；没有任何区间覆盖时返回 UInt64.max。
    func nextAcked(from offset: UInt64) -> UInt64 {
        for range in ranges {
            if offset < range.lowerBound { return range.lowerBound }
            if offset < range.upperBound { return offset }
        }
        return UInt64.max
    }

    /// 从 offset 起第一个未被覆盖的位置。
    func nextMissing(from offset: UInt64) -> UInt64 {
        var cursor = offset
        for range in ranges {
            if cursor < range.lowerBound { return cursor }
            if cursor < range.upperBound { cursor = range.upperBound }
        }
        return cursor
    }

    /// 降序区间（含首尾），用于 ACK 帧。`limit` 限制最多输出多少段，避免 ACK 帧超 MTU。
    var descendingInclusive: [(UInt64, UInt64)] {
        descendingInclusive(limit: 64)
    }

    func descendingInclusive(limit: Int) -> [(UInt64, UInt64)] {
        let count = min(ranges.count, limit)
        guard count > 0 else { return [] }
        var out: [(UInt64, UInt64)] = []
        out.reserveCapacity(count)
        for idx in stride(from: ranges.count - 1, through: ranges.count - count, by: -1) {
            let r = ranges[idx]
            out.append((r.lowerBound, r.upperBound - 1))
        }
        return out
    }
}
