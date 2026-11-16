import Foundation

/// mieru 的 low-entropy 载荷编码（traffic pattern `lowEntropy`）。
///
/// 每个 8 字节 chunk 承载 4/5/6/7 字节数据：数据位按每条报文随机生成的
/// 32 位 half-mask 用 PDEP 散布到 chunk 中，其余位置是统一极性的填充位。
/// mask 会按 rotation 在相邻 chunk 之间旋转。方向与长度由 metadata 携带：
///
///     byte 1     lowEntropyMode（1=32/2=40/3=48/4=56）
///     byte 25-28 half-mask（32 位，1 的个数由 mode 决定）
///     byte 29-30 extractedPayloadLen（编码前的密文长度）
///     byte 31    mask rotation
///
/// 与 mieru `pkg/protocol/low_entropy.go` 一致；解码端从第一个 chunk 推断
/// 填充位极性，因此编码端固定用 0 也能与官方客户端/服务端互通。
enum MieruLowEntropy {
    enum Mode: UInt8 {
        case bits32 = 1
        case bits40 = 2
        case bits48 = 3
        case bits56 = 4

        var sourceBytesPerChunk: Int {
            switch self {
            case .bits32: return 4
            case .bits40: return 5
            case .bits48: return 6
            case .bits56: return 7
            }
        }

        var halfMaskOnes: Int { sourceBytesPerChunk * 4 }
    }

    struct Config {
        var mode: Mode
        /// 0 = 不旋转；1..15 = 每个 chunk 右旋 n；16..240（16 的倍数）= 左旋 n/16。
        var rotation: UInt8
    }

    static let chunkLen = 8

    /// 校验 rotation 是否落在协议允许的取值集合。
    static func isValidRotation(_ rotation: UInt8) -> Bool {
        if rotation == 0 || (rotation >= 1 && rotation <= 15) { return true }
        return rotation <= 240 && rotation % 16 == 0
    }

    /// 生成一条报文用的 half-mask：恰好 mode.halfMaskOnes 个 1。
    static func randomHalfMask(_ mode: Mode) -> UInt32 {
        var positions = Array(0..<32)
        positions.shuffle()
        var mask: UInt32 = 0
        for i in 0..<mode.halfMaskOnes { mask |= UInt32(1) << UInt32(positions[i]) }
        return mask
    }

    static func encodedLength(for sourceLen: Int, mode: Mode) -> Int {
        let per = mode.sourceBytesPerChunk
        return ((sourceLen + per - 1) / per) * chunkLen
    }

    static func isValidMask(_ mask: UInt32, mode: Mode) -> Bool {
        mask.nonzeroBitCount == mode.halfMaskOnes
    }

    /// 编码：输入是 AEAD 密文体（不含 16 字节 tag）。
    static func encode(_ source: [UInt8], mode: Mode, halfMask: UInt32,
                       rotation: UInt8, paddingBit: UInt8 = 0) -> [UInt8] {
        let per = mode.sourceBytesPerChunk
        let chunkCount = (source.count + per - 1) / per
        let initialMask = UInt64(halfMask) << 32 | UInt64(halfMask)
        var out = [UInt8](repeating: 0, count: chunkCount * chunkLen)
        var offset = 0
        for chunkIndex in 0..<chunkCount {
            let sourceLen = min(per, source.count - offset)
            var scratch: UInt64 = 0
            for i in 0..<sourceLen {
                scratch |= UInt64(source[offset + i]) << UInt64(8 * (sourceLen - 1 - i))
            }
            let mask = rotateMask(initialMask, rotation: rotation, chunkIndex: chunkIndex)
            let dataMask = pdep(lowBits(sourceLen * 8), mask)
            var chunk = pdep(scratch, mask)
            if paddingBit == 1 { chunk |= ~dataMask }
            for i in 0..<chunkLen {
                out[chunkIndex * chunkLen + i] = UInt8((chunk >> UInt64(8 * (chunkLen - 1 - i))) & 0xFF)
            }
            offset += sourceLen
        }
        return out
    }

    /// 解码：返回 AEAD 密文体（不含 tag）；metadata 不合法时返回 nil。
    static func decode(_ encoded: [UInt8], extractedLen: Int, mode: Mode,
                       halfMask: UInt32, rotation: UInt8) -> [UInt8]? {
        guard extractedLen >= 0,
              encoded.count == encodedLength(for: extractedLen, mode: mode),
              isValidMask(halfMask, mode: mode), isValidRotation(rotation) else { return nil }
        let per = mode.sourceBytesPerChunk
        let initialMask = UInt64(halfMask) << 32 | UInt64(halfMask)
        var out = [UInt8](repeating: 0, count: extractedLen)
        var offset = 0
        var paddingBit: UInt8?
        for chunkIndex in stride(from: 0, to: extractedLen, by: per) {
            let sourceLen = min(per, extractedLen - chunkIndex)
            var chunk: UInt64 = 0
            for i in 0..<chunkLen {
                chunk |= UInt64(encoded[chunkIndex / per * chunkLen + i]) << UInt64(8 * (chunkLen - 1 - i))
            }
            let mask = rotateMask(initialMask, rotation: rotation, chunkIndex: chunkIndex / per)
            let dataMask = pdep(lowBits(sourceLen * 8), mask)
            let paddingMask = ~dataMask
            let padding = chunk & paddingMask
            if let expected = paddingBit {
                if (expected == 0 && padding != 0) || (expected == 1 && padding != paddingMask) {
                    return nil
                }
            } else {
                if padding == 0 {
                    paddingBit = 0
                } else if padding == paddingMask {
                    paddingBit = 1
                } else {
                    return nil
                }
            }
            let source = pext(chunk, mask)
            for i in 0..<sourceLen {
                out[offset + i] = UInt8((source >> UInt64(8 * (sourceLen - 1 - i))) & 0xFF)
            }
            offset += sourceLen
        }
        return out
    }

    private static func rotateMask(_ mask: UInt64, rotation: UInt8, chunkIndex: Int) -> UInt64 {
        if rotation == 0 || chunkIndex == 0 { return mask }
        if rotation <= 15 {
            return rotate(mask, by: (chunkIndex % 64) * Int(rotation), left: false)
        }
        return rotate(mask, by: (chunkIndex % 64) * Int(rotation / 16), left: true)
    }

    private static func rotate(_ value: UInt64, by amount: Int, left: Bool) -> UInt64 {
        let n = amount % 64
        if n == 0 { return value }
        return left ? (value << UInt64(n)) | (value >> UInt64(64 - n))
                    : (value >> UInt64(n)) | (value << UInt64(64 - n))
    }

    static func pdep(_ source: UInt64, _ mask: UInt64) -> UInt64 {
        var result: UInt64 = 0
        var sourceBit: UInt64 = 1
        var remaining = mask
        while remaining != 0 {
            let maskBit = remaining & (0 &- remaining)
            if source & sourceBit != 0 { result |= maskBit }
            sourceBit <<= 1
            remaining &= remaining - 1
        }
        return result
    }

    static func pext(_ source: UInt64, _ mask: UInt64) -> UInt64 {
        var result: UInt64 = 0
        var resultBit: UInt64 = 1
        var remaining = mask
        while remaining != 0 {
            let maskBit = remaining & (0 &- remaining)
            if source & maskBit != 0 { result |= resultBit }
            resultBit <<= 1
            remaining &= remaining - 1
        }
        return result
    }

    private static func lowBits(_ n: Int) -> UInt64 {
        if n >= 64 { return UInt64.max }
        if n <= 0 { return 0 }
        return (UInt64(1) << UInt64(n)) - 1
    }
}
