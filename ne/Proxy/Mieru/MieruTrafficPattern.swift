import Foundation

/// mieru `traffic-pattern`（base64 protobuf）里客户端发送侧用到的部分：
///
///     TrafficPattern.padding    { maxMiddlePaddingLen, maxEndPaddingLen }
///     TrafficPattern.lowEntropy { mode, maskRotation }
///
/// 只解析发送侧需要的字段；其余（nonce / tcpFragment / seed）属于可选伪装，
/// 不影响对端解析，保持忽略。
struct MieruTrafficPattern {
    /// 数据段前的填充上限（0 表示不填充）。
    var maxMiddlePaddingLen = 0
    /// 数据段后的填充上限（0 表示不填充）。
    var maxEndPaddingLen = 0
    var lowEntropy: MieruLowEntropy.Config?

    static func parse(_ encoded: String) -> MieruTrafficPattern? {
        let text = encoded.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !text.isEmpty, let data = Data(base64Encoded: text) else { return nil }
        var index = 0
        guard var pattern = parseMessage([UInt8](data), index: &index) else { return nil }
        return pattern
    }

    /// 配置校验：base64/protobuf 可解析，且各字段取值合法。
    static func isValid(_ encoded: String) -> Bool {
        let text = encoded.trimmingCharacters(in: .whitespacesAndNewlines)
        return text.isEmpty || parse(encoded) != nil
    }

    // MARK: protobuf

    private enum LowEntropyScan {
        case absent
        case valid(MieruLowEntropy.Config)
        case invalid
    }

    private static func parseMessage(_ bytes: [UInt8],
                                     index: inout Int) -> MieruTrafficPattern? {
        var pattern = MieruTrafficPattern()
        while index < bytes.count {
            guard let key = readVarint(bytes, index: &index) else { return nil }
            let field = Int(key >> 3)
            switch key & 7 {
            case 0:
                guard readVarint(bytes, index: &index) != nil else { return nil }
            case 1:
                guard index + 8 <= bytes.count else { return nil }
                index += 8
            case 2:
                guard let rawLen = readVarint(bytes, index: &index),
                      let len = Int(exactly: rawLen),
                      len <= bytes.count - index else { return nil }
                let end = index + len
                if field == 6 {
                    switch parseLowEntropy(bytes, start: index, end: end) {
                    case .absent:
                        break
                    case .valid(let config):
                        pattern.lowEntropy = config
                    case .invalid:
                        return nil
                    }
                } else if field == 5 {
                    guard let padding = parsePadding(bytes, start: index, end: end) else {
                        return nil
                    }
                    pattern.maxMiddlePaddingLen = padding.middle
                    pattern.maxEndPaddingLen = padding.end
                }
                index = end
            case 5:
                guard index + 4 <= bytes.count else { return nil }
                index += 4
            default:
                return nil
            }
            if index > bytes.count { return nil }
        }
        return pattern
    }

    private static func parseLowEntropy(_ bytes: [UInt8], start: Int,
                                        end: Int) -> LowEntropyScan {
        var mode: UInt8?
        var rotation: UInt8?
        var index = start
        while index < end {
            guard let key = readVarint(bytes, index: &index) else { return .invalid }
            switch key & 7 {
            case 0:
                guard let value = readVarint(bytes, index: &index) else { return .invalid }
                switch Int(key >> 3) {
                case 1: mode = UInt8(truncatingIfNeeded: value)
                case 2: rotation = UInt8(truncatingIfNeeded: value)
                default: break
                }
            case 1:
                guard index + 8 <= end else { return .invalid }
                index += 8
            case 2:
                guard let raw = readVarint(bytes, index: &index),
                      let len = Int(exactly: raw),
                      len <= end - index else { return .invalid }
                index += len
            case 5:
                guard index + 4 <= end else { return .invalid }
                index += 4
            default:
                return .invalid
            }
        }
        guard let rawMode = mode, rawMode != 0 else { return .absent }
        guard let parsedMode = MieruLowEntropy.Mode(rawValue: rawMode) else { return .invalid }
        let parsedRotation = rotation ?? 0
        guard MieruLowEntropy.isValidRotation(parsedRotation) else { return .invalid }
        return .valid(MieruLowEntropy.Config(mode: parsedMode, rotation: parsedRotation))
    }

    private static func parsePadding(_ bytes: [UInt8], start: Int,
                                     end: Int) -> (middle: Int, end: Int)? {
        var middle = 0
        var suffix = 0
        var index = start
        while index < end {
            guard let key = readVarint(bytes, index: &index) else { return nil }
            switch key & 7 {
            case 0:
                guard let value = readVarint(bytes, index: &index) else { return nil }
                let signed = Int32(bitPattern: UInt32(truncatingIfNeeded: value))
                guard signed >= 0, signed <= 255 else { return nil }
                switch Int(key >> 3) {
                case 1: middle = Int(signed)
                case 2: suffix = Int(signed)
                default: break
                }
            case 1:
                guard index + 8 <= end else { return nil }
                index += 8
            case 2:
                guard let raw = readVarint(bytes, index: &index),
                      let len = Int(exactly: raw),
                      len <= end - index else { return nil }
                index += len
            case 5:
                guard index + 4 <= end else { return nil }
                index += 4
            default:
                return nil
            }
        }
        return (middle, suffix)
    }

    private static func readVarint(_ bytes: [UInt8], index: inout Int) -> UInt64? {
        var result: UInt64 = 0
        var shift: UInt64 = 0
        while index < bytes.count, shift < 64 {
            let byte = bytes[index]
            index += 1
            result |= UInt64(byte & 0x7F) << shift
            if byte & 0x80 == 0 { return result }
            shift += 7
        }
        return nil
    }

    // MARK: 填充

    /// 生成一段 ASCII 风格填充：长度在 [min(maxLen, 24), maxLen] 内，
    /// 其中含一段连续可打印字符。对端只按 metadata 的 prefixLen/suffixLen
    /// 读取，内容不参与协议。
    static func makePadding(maxLen: Int) -> [UInt8] {
        guard maxLen > 0 else { return [] }
        let printableRun = min(maxLen, 24)
        let length = Int.random(in: printableRun...maxLen)
        var bytes = [UInt8](repeating: 0, count: length)
        for i in 0..<length { bytes[i] = UInt8.random(in: 0...255) }
        let start = Int.random(in: 0...(length - printableRun))
        for i in start..<(start + printableRun) {
            bytes[i] = UInt8.random(in: 32...126)
        }
        return bytes
    }
}
