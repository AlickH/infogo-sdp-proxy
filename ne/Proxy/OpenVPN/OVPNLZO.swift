import Foundation

/// LZO1X 压缩/解压（OpenVPN `--comp-lzo` 的数据面格式）。
///
/// ## 格式
///
/// OpenVPN 的压缩帧是「1 字节命令 + 负载」：
/// - `0xFA`：负载未压缩，原样就是明文包；
/// - `0x66`：负载是 LZO1X 压缩流。
///
/// 压缩流本身是 LZO1X 的经典 token/offset 编码（LZO1X-1 产出的就是这种
/// 流）。解压器必须能处理上游 liblzo2 生成的任意合法流（包括 M1/M2/M3/M4
/// 四种匹配和「匹配后 0–3 个内联字面量」）；压缩器我们只生成 M2/M3/M4
/// （M1 只在特定上下文合法，不生成可以简化实现，格式仍然完全兼容）。
///
/// 这里刻意不链接 liblzo2：LZO 是 GPL，把 Homebrew 的 dylib 链进 App 既
/// 有许可证问题，也无法保证用户机器上有这个 dylib。实现只依赖格式本身。
enum OVPNLZO {
    /// 未压缩命令字节（OpenVPN `NO_COMPRESS_BYTE`）
    static let noCompressByte: UInt8 = 0xFA
    /// `compress stub` 的交换式帧命令字节（OpenVPN `NO_COMPRESS_BYTE_SWAP`）。
    /// `--compress stub` 在官方实现里带 `COMP_F_SWAP`：帧 = `0xFB` + 包体[1...] + 包体[0]。
    /// 这跟旧的 `comp-lzo no`（`0xFA` + 包体）不兼容。
    static let noCompressSwapByte: UInt8 = 0xFB
    /// LZO 压缩命令字节（OpenVPN `LZO_COMPRESS_BYTE`）
    static let lzoCompressByte: UInt8 = 0x66

    /// 解压输出的上限。OpenVPN 的 `frame->buf.payload_size` 是 tun_mtu 加上
    /// 协议开销，通常 < 2KB；这里放宽到 64KB（IPv4 包理论上限）以覆盖
    /// 非标准 tun-mtu，同时防止压缩炸弹把 NE 进程的内存打爆。
    static let maxDecompressedSize = 65536

    /// 小于这个长度的包不压缩：LZO1X 对短数据通常会膨胀。
    static let compressThreshold = 64

    enum Failure: LocalizedError {
        case malformed(String)
        case outputTooLarge(Int)

        var errorDescription: String? {
            switch self {
            case .malformed(let s): return "LZO1X 数据无效：\(s)"
            case .outputTooLarge(let n): return "LZO1X 解压输出超过上限 \(n)"
            }
        }
    }

    // MARK: - 帧

    /// 给一个明文包加上压缩帧。压缩没有收益时退回 `0xFA` 原样帧。
    static func compressFrame(_ packet: [UInt8]) -> [UInt8] {
        guard packet.count >= compressThreshold else {
            return [noCompressByte] + packet
        }
        guard let compressed = try? compress(packet), compressed.count < packet.count else {
            return [noCompressByte] + packet
        }
        return [lzoCompressByte] + compressed
    }

    /// 去掉压缩帧。未知命令字节直接报错（与 OpenVPN 的
    /// "Bad LZO decompression header byte" 一致），不能悄悄当明文处理。
    static func decompressFrame(_ framed: [UInt8],
                                maxOutput: Int = maxDecompressedSize) throws -> [UInt8] {
        guard let first = framed.first else {
            throw Failure.malformed("压缩帧为空")
        }
        let body = Array(framed.dropFirst())
        switch first {
        case lzoCompressByte:
            return try decompress(body, maxOutput: maxOutput)
        case noCompressByte:
            return body
        default:
            throw Failure.malformed(String(format: "未知压缩命令字节 0x%02X", first))
        }
    }

    /// 给一个明文包加上 `compress stub` 的交换帧：
    /// 首字节挪到尾部，前面补 `0xFB`（OpenVPN `COMP_F_SWAP` 的 stub_compress）。
    static func swapStubFrame(_ packet: [UInt8]) -> [UInt8] {
        guard let first = packet.first else { return [] }
        return [noCompressSwapByte] + packet.dropFirst() + [first]
    }

    /// 去掉 `compress stub` 的交换帧。首字节不是 `0xFB` 说明对端不是同一个
    /// 帧格式（例如 `comp-lzo no`），必须报错而不是当成明文。
    static func unswapStubFrame(_ framed: [UInt8]) throws -> [UInt8] {
        guard let first = framed.first else {
            throw Failure.malformed("压缩帧为空")
        }
        guard first == noCompressSwapByte else {
            throw Failure.malformed(String(format: "交换式 stub 帧的命令字节是 0x%02X", first))
        }
        var body = Array(framed.dropFirst())
        guard let head = body.popLast() else {
            throw Failure.malformed("交换式 stub 帧没有包体")
        }
        return [head] + body
    }

    // MARK: - LZO1X 解压

    private enum Step {
        case eof
        case nextToken(Int)
    }

    /// 解压一个 LZO1X 流。
    ///
    /// 结构来自 LZO1X 的 wire format（与 `lzo1x_decompress_safe` 等价）：
    /// 字面量串 + 四种匹配 token。必须严格校验边界：NE 里解压的是网络
    /// 来的数据，越界读会直接崩进程。
    static func decompress(_ input: [UInt8],
                           maxOutput: Int = maxDecompressedSize) throws -> [UInt8] {
        var ip = 0
        var out: [UInt8] = []
        out.reserveCapacity(min(maxOutput, max(64, input.count * 3)))

        func byte() throws -> Int {
            guard ip < input.count else { throw Failure.malformed("输入被截断") }
            let v = Int(input[ip])
            ip += 1
            return v
        }

        func literals(_ count: Int) throws {
            guard count >= 0 else { throw Failure.malformed("负的字面量长度") }
            guard ip + count <= input.count else { throw Failure.malformed("字面量越过输入结尾") }
            guard out.count + count <= maxOutput else {
                throw Failure.outputTooLarge(maxOutput)
            }
            out.append(contentsOf: input[ip..<(ip + count)])
            ip += count
        }

        func matchCopy(offset: Int, length: Int) throws {
            guard offset > 0, offset <= out.count else {
                throw Failure.malformed("匹配偏移 \(offset) 越过已输出数据 \(out.count)")
            }
            guard length >= 2 else { throw Failure.malformed("匹配长度 \(length) 太小") }
            guard out.count + length <= maxOutput else {
                throw Failure.outputTooLarge(maxOutput)
            }
            var src = out.count - offset
            for _ in 0..<length {
                out.append(out[src])
                src += 1
            }
        }

        /// 长度扩展：0 字节继续 +255，非零末字节再加到 base 上。
        func readExtension(_ base: Int) throws -> Int {
            var t = 0
            while true {
                let b = try byte()
                if b != 0 { return t + base + b }
                t += 255
                guard t <= maxOutput else { throw Failure.outputTooLarge(maxOutput) }
            }
        }

        /// 处理匹配 token 序列。返回 `.eof` 表示读到 EOF 标记，
        /// `.nextToken` 表示匹配后内联 0 个字面量、由外层继续读 token。
        func matchLoop(_ initial: Int) throws -> Step {
            var t = initial
            while true {
                if t >= 64 {
                    // M2：长度 3..8，偏移 1..2048
                    let b = try byte()
                    let offset = 1 + ((t >> 2) & 7) + (b << 3)
                    try matchCopy(offset: offset, length: (t >> 5) + 1)
                    let inline = t & 3
                    if inline == 0 { return .nextToken(try byte()) }
                    try literals(inline)
                    t = try byte()
                } else if t >= 32 {
                    // M3：长度 >= 3，偏移 1..16384
                    var lengthBits = t & 31
                    if lengthBits == 0 { lengthBits = try readExtension(31) }
                    let b0 = try byte()
                    let b1 = try byte()
                    let offset = 1 + (b0 >> 2) + (b1 << 6)
                    try matchCopy(offset: offset, length: lengthBits + 2)
                    let inline = b0 & 3
                    if inline == 0 { return .nextToken(try byte()) }
                    try literals(inline)
                    t = try byte()
                } else if t >= 16 {
                    // M4：偏移 16385..49151；d == 0 且 bit == 0 是 EOF
                    var lengthBits = t & 7
                    if lengthBits == 0 { lengthBits = try readExtension(7) }
                    let b0 = try byte()
                    let b1 = try byte()
                    let d = (b0 >> 2) + (b1 << 6)
                    if d == 0 && (t & 8) == 0 {
                        guard ip == input.count else {
                            throw Failure.malformed("EOF 之后还有 \(input.count - ip) 字节")
                        }
                        return .eof
                    }
                    let offset = 0x4000 + ((t & 8) << 11) + d
                    try matchCopy(offset: offset, length: lengthBits + 2)
                    let inline = b0 & 3
                    if inline == 0 { return .nextToken(try byte()) }
                    try literals(inline)
                    t = try byte()
                } else {
                    // M1：固定 2 字节匹配（出现在「匹配后内联字面量」之后）
                    let b = try byte()
                    let offset = 1 + (t >> 2) + (b << 2)
                    try matchCopy(offset: offset, length: 2)
                    let inline = t & 3
                    if inline == 0 { return .nextToken(try byte()) }
                    try literals(inline)
                    t = try byte()
                }
            }
        }

        /// 字面量串之后的第一个 token：可以是匹配，也可以是 M1（3 字节）。
        func firstLiteralRun(_ token: Int) throws -> Step {
            if token >= 16 { return try matchLoop(token) }
            let b = try byte()
            let offset = 1 + 0x0800 + (token >> 2) + (b << 2)
            try matchCopy(offset: offset, length: 3)
            let inline = token & 3
            if inline == 0 { return .nextToken(try byte()) }
            try literals(inline)
            return try matchLoop(try byte())
        }

        guard !input.isEmpty else { throw Failure.malformed("空流") }

        var t: Int
        let first = try byte()
        if first > 17 {
            // 流首的特殊字面量编码：首字节 18..255 表示 1..238 个字面量。
            let count = first - 17
            try literals(count)
            let next = try byte()
            if count < 4 {
                // 首段 1..3 字节：解压器走的是「匹配后内联字面量」路径。
                switch try matchLoop(next) {
                case .eof: return out
                case .nextToken(let v): t = v
                }
            } else {
                switch try firstLiteralRun(next) {
                case .eof: return out
                case .nextToken(let v): t = v
                }
            }
        } else {
            t = first
        }

        // 外层：字面量串 / 匹配 token 交替。
        while true {
            if t >= 16 {
                switch try matchLoop(t) {
                case .eof: return out
                case .nextToken(let v):
                    t = v
                    continue
                }
            }
            var count = t
            if count == 0 { count = try readExtension(15) }
            try literals(count + 3)
            switch try firstLiteralRun(try byte()) {
            case .eof: return out
            case .nextToken(let v): t = v
            }
        }
    }

    // MARK: - LZO1X 压缩

    /// LZO1X 压缩（贪心匹配 + 3 字节哈希链）。
    ///
    /// 不保证与 liblzo2 逐字节相同，只保证生成的流是合法 LZO1X：OpenVPN
    /// 只看「对端能不能解出原始包」。
    static func compress(_ input: [UInt8]) throws -> [UInt8] {
        let n = input.count
        guard n >= 3 else {
            // 1..2 字节：只能用首字节特殊字面量 + EOF 标记。
            var out: [UInt8] = [UInt8(17 + n)] + input
            out += [0x11, 0x00, 0x00]
            return out
        }

        // 哈希表：3 字节 → 最近一次出现位置；prev 串成链。
        let hashBits = 12
        let hashSize = 1 << hashBits
        var head = [Int32](repeating: -1, count: hashSize)
        var prev = [Int32](repeating: -1, count: n)
        var matches: [(pos: Int, length: Int, offset: Int)] = []

        func hash(_ i: Int) -> Int {
            let v = UInt32(input[i]) << 16 | UInt32(input[i + 1]) << 8 | UInt32(input[i + 2])
            return Int((v &* 2654435761) >> UInt32(32 - hashBits))
        }

        func insert(_ i: Int) {
            guard i + 2 < n else { return }
            let h = hash(i)
            prev[i] = head[h]
            head[h] = Int32(i)
        }

        // 首个位置只作为候选，不允许匹配从 0 开始：LZO 流必须以字面量开头，
        // 否则解压器会把匹配 token 当成「首字节 = 字面量长度」。
        insert(0)
        var i = 1
        while i + 2 < n {
            let h = hash(i)
            var candidate = head[h]
            var bestLen = 0
            var bestOff = 0
            var depth = 0
            while candidate >= 0 && depth < 4 {
                let c = Int(candidate)
                let off = i - c
                if off > 0xBFFF { break }
                if input[c] == input[i], input[c + 1] == input[i + 1], input[c + 2] == input[i + 2] {
                    var length = 3
                    let maxLen = n - i
                    while length < maxLen && input[c + length] == input[i + length] {
                        length += 1
                    }
                    if length > bestLen {
                        bestLen = length
                        bestOff = off
                    }
                }
                candidate = prev[c]
                depth += 1
            }

            if bestLen >= 3 {
                matches.append((pos: i, length: bestLen, offset: bestOff))
                let end = i + bestLen
                var k = i
                while k < end {
                    insert(k)
                    k += 1
                }
                i = end
            } else {
                insert(i)
                i += 1
            }
        }

        // 序列化。
        var out: [UInt8] = []
        out.reserveCapacity(n)

        func emitLiteralRun(_ range: Range<Int>) {
            let length = range.count
            precondition(length >= 1)
            if length <= 18 {
                out.append(UInt8(length - 3))
            } else {
                let extra = length - 18
                let zeros = (extra - 1) / 255
                let last = extra - zeros * 255
                out.append(0)
                for _ in 0..<zeros { out.append(0) }
                out.append(UInt8(last))
            }
            out.append(contentsOf: input[range])
        }

        func emitInitialLiterals(_ range: Range<Int>) {
            let length = range.count
            if length == 0 { return }
            if length <= 3 {
                // 首字节 18..20：解压器把它当成 match_next 前的字面量。
                out.append(UInt8(17 + length))
                out.append(contentsOf: input[range])
            } else {
                emitLiteralRun(range)
            }
        }

        func emitExtension(_ value: Int) {
            var n = value
            while n > 255 {
                out.append(0)
                n -= 255
            }
            out.append(UInt8(n))
        }

        func emitMatch(_ m: (pos: Int, length: Int, offset: Int), inline: Int) {
            let offset = m.offset
            let length = m.length
            if offset <= 0x0800 && length <= 8 {
                let d = offset - 1
                out.append(UInt8(((length - 1) << 5) | ((d & 7) << 2) | (inline & 3)))
                out.append(UInt8(d >> 3))
            } else if offset <= 0x4000 {
                let d = offset - 1
                var token = 0x20
                if length <= 33 { token |= (length - 2) }
                out.append(UInt8(token))
                if length > 33 { emitExtension(length - 33) }
                out.append(UInt8(((d & 0x3F) << 2) | (inline & 3)))
                out.append(UInt8(d >> 6))
            } else {
                let x = offset - 0x4000
                precondition(x > 0 && x <= 0xBFFF, "LZO1X 偏移超出 M4 范围")
                let high = x >> 14
                var token = 0x10 | (high << 3)
                if length <= 9 { token |= (length - 2) }
                out.append(UInt8(token))
                if length > 9 { emitExtension(length - 9) }
                let d = x & 0x3FFF
                out.append(UInt8(((d & 0x3F) << 2) | (inline & 3)))
                out.append(UInt8(d >> 6))
            }
        }

        guard let firstMatch = matches.first else {
            emitInitialLiterals(0..<n)
            out += [0x11, 0x00, 0x00]
            return out
        }

        emitInitialLiterals(0..<firstMatch.pos)
        for index in 0..<matches.count {
            let m = matches[index]
            let nextStart = index + 1 < matches.count ? matches[index + 1].pos : n
            let gap = nextStart - (m.pos + m.length)
            precondition(gap >= 0)
            if gap <= 3 {
                emitMatch(m, inline: gap)
                out.append(contentsOf: input[(m.pos + m.length)..<nextStart])
            } else {
                emitMatch(m, inline: 0)
                emitLiteralRun((m.pos + m.length)..<nextStart)
            }
        }
        out += [0x11, 0x00, 0x00]
        return out
    }
}
