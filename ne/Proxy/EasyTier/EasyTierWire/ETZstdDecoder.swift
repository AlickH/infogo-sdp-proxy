import Foundation

/// 纯 Swift RFC 8878 Zstandard (zstd) 无字典解码器。
///
/// 替代 `Vendor/Zstd/zstddeclib.c` + `ETZstdShim.c`，用于 EasyTier 压缩包解压
/// 及通用无字典 zstd 帧解压（支持 Raw / RLE / Compressed 块、单流与 4 流 Huffman、
/// Treeless 复用、FSE 预定义/自定义/RLE/Repeat 序列解码、重复偏移量以及 xxHash64 校验）。
enum ETZstdDecoder {

    enum DecodeError: Error, Equatable {
        case invalidMagic
        case truncatedInput
        case unsupportedDictionary
        case invalidFrameHeader
        case outputExceedsCapacity
        case invalidBlockHeader
        case invalidLiteralsHeader
        case missingHuffmanTable
        case invalidHuffmanTable
        case invalidFSETable
        case missingFSETable
        case invalidSequence
        case checksumMismatch
    }

    /// 解压一个或多个串联的 zstd 帧（可跳过 skippable 帧），输出上限为 `maxOutputSize`。
    static func decompress(_ input: Data, maxOutputSize: Int) -> Result<Data, DecodeError> {
        input.withUnsafeBytes { raw in
            decompress(raw.bindMemory(to: UInt8.self), maxOutputSize: maxOutputSize)
                .map { Data($0) }
        }
    }

    static func decompress(_ src: [UInt8], maxOutputSize: Int) -> Result<[UInt8], DecodeError> {
        src.withUnsafeBufferPointer { decompress($0, maxOutputSize: maxOutputSize) }
    }

    private static func decompress(
        _ src: UnsafeBufferPointer<UInt8>,
        maxOutputSize: Int
    ) -> Result<[UInt8], DecodeError> {
        guard maxOutputSize >= 0 else { return .failure(.outputExceedsCapacity) }
        var pos = 0
        var output: [UInt8] = []
        var sawFrame = false

        while true {
            // 跳过可选的 skippable 帧 (0x184D2A50 ... 0x184D2A5F)
            if let err = skipSkippableFrames(src, pos: &pos) {
                return .failure(err)
            }
            if pos == src.count {
                if !sawFrame { return .failure(.truncatedInput) }
                break
            }

            // 1. Frame Magic
            guard src.count - pos >= 4 else { return .failure(.truncatedInput) }
            guard readU32LE(src, pos) == 0xFD2F_B528 else { return .failure(.invalidMagic) }
            pos += 4
            sawFrame = true
            let frameBudget = maxOutputSize - output.count

            // 2. Frame Header Descriptor
            guard pos < src.count else { return .failure(.truncatedInput) }
            let fhd = src[pos]
            pos += 1

            let fcsFlag = Int((fhd >> 6) & 0x03)
            let singleSegment = ((fhd >> 5) & 0x01) != 0
            let reservedBit = (fhd >> 3) & 0x01
            let hasChecksum = ((fhd >> 2) & 0x01) != 0
            let dictIDFlag = Int(fhd & 0x03)

            if reservedBit != 0 {
                return .failure(.invalidFrameHeader)
            }

            // Window Descriptor (present iff !singleSegment)
            var windowSize = 0
            if !singleSegment {
                guard pos < src.count else { return .failure(.truncatedInput) }
                let wd = src[pos]
                pos += 1
                let exponent = Int(wd >> 3)
                let mantissa = Int(wd & 0x07)
                let windowLog = 10 + exponent
                if windowLog > 27 { return .failure(.invalidFrameHeader) }
                let windowBase = 1 << windowLog
                windowSize = windowBase + (windowBase >> 3) * mantissa
            }

            // Dictionary ID
            let dictIDBytes = [0, 1, 2, 4][dictIDFlag]
            guard dictIDBytes <= src.count - pos else { return .failure(.truncatedInput) }
            if dictIDBytes > 0 {
                var dictID: UInt32 = 0
                for i in 0..<dictIDBytes {
                    dictID |= UInt32(src[pos + i]) << (i * 8)
                }
                pos += dictIDBytes
                if dictID != 0 {
                    return .failure(.unsupportedDictionary)
                }
            }

            // Frame Content Size
            var expectedContentSize: Int? = nil
            switch fcsFlag {
            case 0:
                if singleSegment {
                    guard pos < src.count else { return .failure(.truncatedInput) }
                    expectedContentSize = Int(src[pos])
                    pos += 1
                }
            case 1:
                guard src.count - pos >= 2 else { return .failure(.truncatedInput) }
                expectedContentSize = Int(readU16LE(src, pos)) + 256
                pos += 2
            case 2:
                guard src.count - pos >= 4 else { return .failure(.truncatedInput) }
                let sz = readU32LE(src, pos)
                if UInt64(sz) > UInt64(frameBudget) { return .failure(.outputExceedsCapacity) }
                expectedContentSize = Int(sz)
                pos += 4
            case 3:
                guard src.count - pos >= 8 else { return .failure(.truncatedInput) }
                let sz = readU64LE(src, pos)
                if sz > UInt64(frameBudget) { return .failure(.outputExceedsCapacity) }
                expectedContentSize = Int(sz)
                pos += 8
            default:
                break
            }

            if let expected = expectedContentSize {
                if expected > frameBudget { return .failure(.outputExceedsCapacity) }
                if singleSegment {
                    windowSize = expected
                }
            }

            let maxBlockSize = min(128 * 1024, windowSize)
            var frameOutput: [UInt8] = []
            frameOutput.reserveCapacity(min(expectedContentSize ?? 0, frameBudget, 64 * 1024))

            // Frame-persistent state across blocks
            var huffTable: HuffmanTable? = nil
            var llTable: FSETable? = nil
            var ofTable: FSETable? = nil
            var mlTable: FSETable? = nil
            var rep1 = 1
            var rep2 = 4
            var rep3 = 8

            // 3. Block Loop
            var lastBlock = false
            while !lastBlock {
                guard src.count - pos >= 3 else { return .failure(.truncatedInput) }
                let bh = Int(src[pos]) | (Int(src[pos + 1]) << 8) | (Int(src[pos + 2]) << 16)
                pos += 3

                lastBlock = (bh & 1) != 0
                let blockType = (bh >> 1) & 3
                let blockSize = bh >> 3

                switch blockType {
                case 0: // Raw_Block
                    guard blockSize <= maxBlockSize else { return .failure(.invalidBlockHeader) }
                    guard blockSize <= src.count - pos else { return .failure(.truncatedInput) }
                    guard blockSize <= frameBudget - frameOutput.count else {
                        return .failure(.outputExceedsCapacity)
                    }
                    frameOutput.append(contentsOf: src[pos..<(pos + blockSize)])
                    pos += blockSize

                case 1: // RLE_Block
                    guard blockSize <= maxBlockSize else { return .failure(.invalidBlockHeader) }
                    guard pos < src.count else { return .failure(.truncatedInput) }
                    guard blockSize <= frameBudget - frameOutput.count else {
                        return .failure(.outputExceedsCapacity)
                    }
                    let byte = src[pos]
                    pos += 1
                    frameOutput.append(contentsOf: repeatElement(byte, count: blockSize))

                case 2: // Compressed_Block
                    guard blockSize <= maxBlockSize else { return .failure(.invalidBlockHeader) }
                    guard blockSize <= src.count - pos else { return .failure(.truncatedInput) }
                    let blockEnd = pos + blockSize
                    let blockOutputStart = frameOutput.count

                    // 3a. Literals Section
                    let literals: [UInt8]
                    switch decodeLiterals(
                        src,
                        pos: &pos,
                        end: blockEnd,
                        maxLiteralsSize: min(maxBlockSize, frameBudget - frameOutput.count),
                        maxBlockSize: maxBlockSize,
                        huffTable: &huffTable
                    ) {
                    case .success(let lits):
                        literals = lits
                    case .failure(let err):
                        return .failure(err)
                    }

                    // 3b. Sequences Section
                    if let err = decodeAndExecuteSequences(
                        src,
                        pos: &pos,
                        end: blockEnd,
                        literals: literals,
                        windowSize: windowSize,
                        blockOutputStart: blockOutputStart,
                        maxBlockSize: maxBlockSize,
                        llTable: &llTable,
                        ofTable: &ofTable,
                        mlTable: &mlTable,
                        rep1: &rep1,
                        rep2: &rep2,
                        rep3: &rep3,
                        output: &frameOutput,
                        maxOutputSize: frameBudget
                    ) {
                        return .failure(err)
                    }

                    pos = blockEnd

                default: // 3 = Reserved
                    return .failure(.invalidBlockHeader)
                }
            }

            // 4. Optional Content Checksum (lower 32 bits of xxHash64 with seed 0)
            if hasChecksum {
                guard src.count - pos >= 4 else { return .failure(.truncatedInput) }
                let expectedChecksum = readU32LE(src, pos)
                pos += 4
                let actual = UInt32(truncatingIfNeeded: xxHash64(frameOutput, seed: 0))
                guard actual == expectedChecksum else { return .failure(.checksumMismatch) }
            }

            if let expected = expectedContentSize, frameOutput.count != expected {
                return .failure(.invalidFrameHeader)
            }
            output.append(contentsOf: frameOutput)
        }

        return .success(output)
    }

    /// 跳过从 `pos` 开始连续出现的 Skippable Frame；遇到非 skippable 帧或不足 4 字节即停止。
    private static func skipSkippableFrames(
        _ src: UnsafeBufferPointer<UInt8>,
        pos: inout Int
    ) -> DecodeError? {
        while src.count - pos >= 4 {
            let magic = readU32LE(src, pos)
            guard magic >= 0x184D2A50, magic <= 0x184D2A5F else { return nil }
            guard src.count - pos >= 8 else { return .truncatedInput }
            let skipLen = Int(readU32LE(src, pos + 4))
            pos += 8
            guard skipLen <= src.count - pos else { return .truncatedInput }
            pos += skipLen
        }
        return nil
    }

    // MARK: - Literals Section

    private struct HuffmanEntry {
        var symbol: UInt8
        var numBits: UInt8
    }

    private struct HuffmanTable {
        var maxBits: Int
        var entries: [HuffmanEntry]
    }

    private static func decodeLiterals(
        _ src: UnsafeBufferPointer<UInt8>,
        pos: inout Int,
        end: Int,
        maxLiteralsSize: Int,
        maxBlockSize: Int,
        huffTable: inout HuffmanTable?
    ) -> Result<[UInt8], DecodeError> {
        guard pos < end else { return .failure(.truncatedInput) }
        let b0 = Int(src[pos])
        let litType = b0 & 0x03
        let sizeFormat = (b0 >> 2) & 0x03

        if litType == 0 || litType == 1 {
            // Raw or RLE literals
            let regenSize: Int
            switch sizeFormat {
            case 0, 2:
                regenSize = b0 >> 3
                pos += 1
            case 1:
                guard end - pos >= 2 else { return .failure(.truncatedInput) }
                regenSize = (b0 >> 4) | (Int(src[pos + 1]) << 4)
                pos += 2
            case 3:
                guard end - pos >= 3 else { return .failure(.truncatedInput) }
                regenSize = (b0 >> 4) | (Int(src[pos + 1]) << 4) | (Int(src[pos + 2]) << 12)
                pos += 3
            default:
                return .failure(.invalidLiteralsHeader)
            }
            guard regenSize <= maxLiteralsSize else {
                return .failure(regenSize > maxBlockSize ? .invalidBlockHeader : .outputExceedsCapacity)
            }

            if litType == 0 {
                guard regenSize <= end - pos else { return .failure(.truncatedInput) }
                let lits = Array(src[pos..<(pos + regenSize)])
                pos += regenSize
                return .success(lits)
            } else {
                guard pos < end else { return .failure(.truncatedInput) }
                let byte = src[pos]
                pos += 1
                return .success([UInt8](repeating: byte, count: regenSize))
            }
        }

        // Compressed (2) or Treeless (3) literals
        let singleStream: Bool
        let regenSize: Int
        let compSize: Int

        switch sizeFormat {
        case 0:
            guard end - pos >= 3 else { return .failure(.truncatedInput) }
            singleStream = true
            let v = b0 | (Int(src[pos + 1]) << 8) | (Int(src[pos + 2]) << 16)
            regenSize = (v >> 4) & 0x3FF
            compSize = (v >> 14) & 0x3FF
            pos += 3
        case 1:
            guard end - pos >= 3 else { return .failure(.truncatedInput) }
            singleStream = false
            let v = b0 | (Int(src[pos + 1]) << 8) | (Int(src[pos + 2]) << 16)
            regenSize = (v >> 4) & 0x3FF
            compSize = (v >> 14) & 0x3FF
            pos += 3
        case 2:
            guard end - pos >= 4 else { return .failure(.truncatedInput) }
            singleStream = false
            let v = b0 | (Int(src[pos + 1]) << 8) | (Int(src[pos + 2]) << 16) | (Int(src[pos + 3]) << 24)
            regenSize = (v >> 4) & 0x3FFF
            compSize = (v >> 18) & 0x3FFF
            pos += 4
        case 3:
            guard end - pos >= 5 else { return .failure(.truncatedInput) }
            singleStream = false
            let v0 = UInt64(b0)
            let v1 = UInt64(src[pos + 1]) << 8
            let v2 = UInt64(src[pos + 2]) << 16
            let v3 = UInt64(src[pos + 3]) << 24
            let v4 = UInt64(src[pos + 4]) << 32
            let v = v0 | v1 | v2 | v3 | v4
            regenSize = Int((v >> 4) & 0x3FFFF)
            compSize = Int((v >> 22) & 0x3FFFF)
            pos += 5
        default:
            return .failure(.invalidLiteralsHeader)
        }

        guard regenSize <= maxLiteralsSize else {
            return .failure(regenSize > maxBlockSize ? .invalidBlockHeader : .outputExceedsCapacity)
        }
        if !singleStream {
            guard regenSize >= 6 else { return .failure(.invalidLiteralsHeader) }
        }
        guard compSize <= end - pos else { return .failure(.truncatedInput) }
        let streamsEnd = pos + compSize

        if litType == 2 {
            // Read Huffman tree description
            switch readHuffmanTable(src, pos: &pos, end: streamsEnd) {
            case .success(let table):
                huffTable = table
            case .failure(let err):
                return .failure(err)
            }
        }

        guard let table = huffTable else {
            return .failure(.missingHuffmanTable)
        }

        var literals = [UInt8]()
        literals.reserveCapacity(regenSize)

        if singleStream {
            if let err = decodeHuffmanStream(
                src, start: pos, end: streamsEnd,
                expectedCount: regenSize, table: table, into: &literals
            ) {
                return .failure(err)
            }
        } else {
            guard streamsEnd - pos >= 6 else { return .failure(.truncatedInput) }
            let s1Size = Int(readU16LE(src, pos))
            let s2Size = Int(readU16LE(src, pos + 2))
            let s3Size = Int(readU16LE(src, pos + 4))
            pos += 6
            let remaining = streamsEnd - pos
            let s4Size = remaining - s1Size - s2Size - s3Size
            guard s4Size >= 0 else {
                return .failure(.invalidLiteralsHeader)
            }
            let perStream = (regenSize + 3) / 4
            let lastStream = regenSize - 3 * perStream
            guard lastStream >= 0 else { return .failure(.invalidLiteralsHeader) }

            let sizes = [(s1Size, perStream), (s2Size, perStream), (s3Size, perStream), (s4Size, lastStream)]
            var cur = pos
            for (cSize, rSize) in sizes {
                if let err = decodeHuffmanStream(
                    src, start: cur, end: cur + cSize,
                    expectedCount: rSize, table: table, into: &literals
                ) {
                    return .failure(err)
                }
                cur += cSize
            }
        }

        pos = streamsEnd
        return .success(literals)
    }

    private static func readHuffmanTable(
        _ src: UnsafeBufferPointer<UInt8>,
        pos: inout Int,
        end: Int
    ) -> Result<HuffmanTable, DecodeError> {
        guard pos < end else { return .failure(.truncatedInput) }
        let headerByte = Int(src[pos])
        pos += 1

        var weights: [Int] = []
        weights.reserveCapacity(256)

        if headerByte >= 128 {
            // Direct 4-bit weights
            let numWeights = headerByte - 127
            let byteCount = (numWeights + 1) / 2
            guard byteCount <= end - pos else { return .failure(.truncatedInput) }
            for i in 0..<numWeights {
                let b = src[pos + (i >> 1)]
                let w = (i & 1) == 0 ? Int(b >> 4) : Int(b & 0x0F)
                weights.append(w)
            }
            pos += byteCount
        } else {
            // FSE-compressed Huffman weights
            let compressedSize = headerByte
            guard compressedSize <= end - pos else { return .failure(.truncatedInput) }
            let fseEnd = pos + compressedSize
            let weightTable: FSETable
            switch readFSETable(src, pos: &pos, end: fseEnd, maxSymbol: 12, maxAccuracyLog: 6) {
            case .success(let t):
                weightTable = t
            case .failure(let err):
                return .failure(err)
            }
            guard pos < fseEnd else { return .failure(.invalidHuffmanTable) }
            guard var br = ReverseBitReader(src, start: pos, end: fseEnd) else {
                return .failure(.invalidHuffmanTable)
            }
            let al = weightTable.accuracyLog
            guard var state1 = br.readBits(al), var state2 = br.readBits(al) else {
                return .failure(.invalidHuffmanTable)
            }
            while true {
                let e1 = weightTable.entries[state1]
                weights.append(Int(e1.symbol))
                if weights.count > 255 { return .failure(.invalidHuffmanTable) }
                if br.bitsRemaining < Int(e1.numBits) {
                    let e2 = weightTable.entries[state2]
                    weights.append(Int(e2.symbol))
                    break
                }
                guard let bits1 = br.readBits(Int(e1.numBits)) else {
                    return .failure(.invalidHuffmanTable)
                }
                state1 = Int(e1.baseline) + bits1

                let e2 = weightTable.entries[state2]
                weights.append(Int(e2.symbol))
                if weights.count > 255 { return .failure(.invalidHuffmanTable) }
                if br.bitsRemaining < Int(e2.numBits) {
                    let e1Last = weightTable.entries[state1]
                    weights.append(Int(e1Last.symbol))
                    break
                }
                guard let bits2 = br.readBits(Int(e2.numBits)) else {
                    return .failure(.invalidHuffmanTable)
                }
                state2 = Int(e2.baseline) + bits2
            }
            pos = fseEnd
        }

        guard !weights.isEmpty, weights.count <= 255 else {
            return .failure(.invalidHuffmanTable)
        }

        // Compute weight sum and deduce last symbol's weight
        var weightSum = 0
        for w in weights {
            if w > 11 { return .failure(.invalidHuffmanTable) }
            if w > 0 { weightSum += 1 << (w - 1) }
        }
        guard weightSum > 0 else { return .failure(.invalidHuffmanTable) }

        let maxBits = Int.bitWidth - weightSum.leadingZeroBitCount
        guard maxBits >= 1, maxBits <= 11 else { return .failure(.invalidHuffmanTable) }

        let total = 1 << maxBits
        let leftOver = total - weightSum
        // leftOver must be a power of 2
        guard leftOver > 0, (leftOver & (leftOver - 1)) == 0 else {
            return .failure(.invalidHuffmanTable)
        }
        let lastWeight = leftOver.trailingZeroBitCount + 1
        weights.append(lastWeight)

        // Build flat Huffman decoding table of size (1 << maxBits)
        // RFC 8878 §4.2.2: assign codes from lowest weight (longest code) to highest weight,
        // ascending symbol order within each weight.
        var entries = [HuffmanEntry](repeating: HuffmanEntry(symbol: 0, numBits: 0), count: total)
        var idx = 0
        for w in 1...maxBits {
            let nbBits = UInt8(maxBits + 1 - w)
            let span = 1 << (w - 1)
            for sym in 0..<weights.count where weights[sym] == w {
                let entry = HuffmanEntry(symbol: UInt8(sym), numBits: nbBits)
                for _ in 0..<span {
                    entries[idx] = entry
                    idx += 1
                }
            }
        }
        guard idx == total else { return .failure(.invalidHuffmanTable) }
        return .success(HuffmanTable(maxBits: maxBits, entries: entries))
    }

    private static func decodeHuffmanStream(
        _ src: UnsafeBufferPointer<UInt8>,
        start: Int,
        end: Int,
        expectedCount: Int,
        table: HuffmanTable,
        into output: inout [UInt8]
    ) -> DecodeError? {
        if expectedCount == 0 {
            return end == start ? nil : .invalidHuffmanTable
        }
        guard var br = ReverseBitReader(src, start: start, end: end) else {
            return .invalidHuffmanTable
        }
        let maxBits = table.maxBits
        let entries = table.entries
        for _ in 0..<expectedCount {
            let peeked = br.peekBitsZeroPadded(maxBits)
            let entry = entries[peeked]
            let nb = Int(entry.numBits)
            guard nb > 0, br.bitsRemaining >= nb else {
                return .invalidHuffmanTable
            }
            br.consumeBits(nb)
            output.append(entry.symbol)
        }
        guard br.bitsRemaining == 0 else {
            return .invalidHuffmanTable
        }
        return nil
    }

    // MARK: - FSE Table

    private struct FSEEntry {
        var symbol: UInt8
        var numBits: UInt8
        var baseline: UInt16
    }

    private struct FSETable {
        var accuracyLog: Int
        var entries: [FSEEntry]

        static func rle(symbol: UInt8) -> FSETable {
            FSETable(
                accuracyLog: 0,
                entries: [FSEEntry(symbol: symbol, numBits: 0, baseline: 0)]
            )
        }
    }

    private static func buildFSETable(
        normalizedCounts: [Int],
        accuracyLog: Int
    ) -> Result<FSETable, DecodeError> {
        let tableSize = 1 << accuracyLog
        let tableMask = tableSize - 1
        var entries = [FSEEntry](repeating: FSEEntry(symbol: 0, numBits: 0, baseline: 0), count: tableSize)
        var symbolNext = [Int](repeating: 0, count: normalizedCounts.count)

        var highThreshold = tableSize - 1
        for (sym, count) in normalizedCounts.enumerated() {
            if count == -1 {
                entries[highThreshold].symbol = UInt8(sym)
                highThreshold -= 1
                symbolNext[sym] = 1
            } else if count > 0 {
                symbolNext[sym] = count
            }
        }

        let step = (tableSize >> 1) + (tableSize >> 3) + 3
        var pos = 0
        for (sym, count) in normalizedCounts.enumerated() where count > 0 {
            for _ in 0..<count {
                entries[pos].symbol = UInt8(sym)
                repeat {
                    pos = (pos + step) & tableMask
                } while pos > highThreshold
            }
        }
        guard pos == 0 else { return .failure(.invalidFSETable) }

        for i in 0..<tableSize {
            let sym = Int(entries[i].symbol)
            let nextState = symbolNext[sym]
            symbolNext[sym] = nextState + 1
            let highBit = (Int.bitWidth - 1) - nextState.leadingZeroBitCount
            let numBits = accuracyLog - highBit
            let baseline = (nextState << numBits) - tableSize
            entries[i].numBits = UInt8(numBits)
            entries[i].baseline = UInt16(baseline)
        }

        return .success(FSETable(accuracyLog: accuracyLog, entries: entries))
    }

    private static func readFSETable(
        _ src: UnsafeBufferPointer<UInt8>,
        pos: inout Int,
        end: Int,
        maxSymbol: Int,
        maxAccuracyLog: Int
    ) -> Result<FSETable, DecodeError> {
        var bitPos = 0
        let totalBits = (end - pos) * 8

        func peekLSB(_ n: Int) -> UInt32 {
            var val: UInt32 = 0
            for i in 0..<n {
                let bp = bitPos + i
                if bp >= totalBits { break }
                let byteIdx = pos + (bp >> 3)
                let bitIdx = bp & 7
                if (src[byteIdx] & (1 << bitIdx)) != 0 {
                    val |= (1 << i)
                }
            }
            return val
        }

        guard totalBits >= 4 else { return .failure(.truncatedInput) }
        let accuracyLog = Int(peekLSB(4)) + 5
        bitPos += 4
        guard accuracyLog <= maxAccuracyLog else { return .failure(.invalidFSETable) }

        var remaining = (1 << accuracyLog) + 1
        var threshold = 1 << accuracyLog
        var bitCount = accuracyLog + 1

        var counts = [Int](repeating: 0, count: maxSymbol + 1)
        var symbol = 0
        var previousIsZero = false

        while remaining > 1 && symbol <= maxSymbol {
            if previousIsZero {
                var repeatCount = 0
                while true {
                    guard bitPos + 2 <= totalBits else { return .failure(.truncatedInput) }
                    let r = Int(peekLSB(2))
                    bitPos += 2
                    repeatCount += r
                    if r < 3 { break }
                }
                symbol += repeatCount
                if symbol > maxSymbol { break }
            }

            let maxVal = 2 * threshold - 1 - remaining
            let lowBits = bitCount - 1
            guard bitPos + lowBits <= totalBits else { return .failure(.truncatedInput) }
            let low = Int(peekLSB(lowBits))

            let value: Int
            if low < maxVal {
                value = low
                bitPos += lowBits
            } else {
                guard bitPos + bitCount <= totalBits else { return .failure(.truncatedInput) }
                var full = Int(peekLSB(bitCount))
                bitPos += bitCount
                if full >= threshold {
                    full -= maxVal
                }
                value = full
            }

            let prob = value - 1
            counts[symbol] = prob
            remaining -= (prob < 0) ? -prob : prob
            if remaining < 1 { return .failure(.invalidFSETable) }

            previousIsZero = (prob == 0)
            symbol += 1

            while remaining < threshold {
                bitCount -= 1
                threshold >>= 1
            }
        }

        guard remaining == 1 else { return .failure(.invalidFSETable) }
        pos += (bitPos + 7) >> 3
        guard pos <= end else { return .failure(.truncatedInput) }

        return buildFSETable(normalizedCounts: Array(counts.prefix(symbol)), accuracyLog: accuracyLog)
    }

    // MARK: - Predefined FSE Tables & Sequence Baselines (RFC 8878 §3.1.1.3.2)

    private static let predefinedLLTable: FSETable = {
        let dist = [
            4, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1,
            2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 2, 1, 1, 1, 1, 1,
            -1, -1, -1, -1
        ]
        return try! buildFSETable(normalizedCounts: dist, accuracyLog: 6).get()
    }()

    private static let predefinedMLTable: FSETable = {
        let dist = [
            1, 4, 3, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1,
            1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
            1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1,
            -1, -1, -1, -1, -1
        ]
        return try! buildFSETable(normalizedCounts: dist, accuracyLog: 6).get()
    }()

    private static let predefinedOFTable: FSETable = {
        let dist = [
            1, 1, 1, 1, 1, 1, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1,
            1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1
        ]
        return try! buildFSETable(normalizedCounts: dist, accuracyLog: 5).get()
    }()

    private static let llBaseline: [Int] = [
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
        16, 18, 20, 22, 24, 28, 32, 40, 48, 64, 128, 256, 512, 1024,
        2048, 4096, 8192, 16384, 32768, 65536
    ]
    private static let llExtraBits: [Int] = [
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        1, 1, 1, 1, 2, 2, 3, 3, 4, 6, 7, 8, 9, 10,
        11, 12, 13, 14, 15, 16
    ]

    private static let mlBaseline: [Int] = [
        3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18,
        19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34,
        35, 37, 39, 41, 43, 47, 51, 59, 67, 83, 99, 131, 259, 515, 1027, 2051,
        4099, 8195, 16387, 32771, 65539
    ]
    private static let mlExtraBits: [Int] = [
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        1, 1, 1, 1, 2, 2, 3, 3, 4, 4, 5, 7, 8, 9, 10, 11,
        12, 13, 14, 15, 16
    ]

    // MARK: - Sequences Section

    private static func decodeAndExecuteSequences(
        _ src: UnsafeBufferPointer<UInt8>,
        pos: inout Int,
        end: Int,
        literals: [UInt8],
        windowSize: Int,
        blockOutputStart: Int,
        maxBlockSize: Int,
        llTable: inout FSETable?,
        ofTable: inout FSETable?,
        mlTable: inout FSETable?,
        rep1: inout Int,
        rep2: inout Int,
        rep3: inout Int,
        output: inout [UInt8],
        maxOutputSize: Int
    ) -> DecodeError? {
        guard pos < end else { return .truncatedInput }
        let b0 = Int(src[pos])
        pos += 1

        let numSeq: Int
        if b0 == 0 {
            numSeq = 0
        } else if b0 < 128 {
            numSeq = b0
        } else if b0 < 255 {
            guard pos < end else { return .truncatedInput }
            numSeq = ((b0 - 128) << 8) + Int(src[pos])
            pos += 1
        } else {
            guard end - pos >= 2 else { return .truncatedInput }
            numSeq = Int(src[pos]) + (Int(src[pos + 1]) << 8) + 0x7F00
            pos += 2
        }

        if numSeq == 0 {
            guard pos == end else { return .invalidSequence }
            guard literals.count <= maxOutputSize - output.count else {
                return .outputExceedsCapacity
            }
            output.append(contentsOf: literals)
            return nil
        }

        guard pos < end else { return .truncatedInput }
        let modes = src[pos]
        pos += 1
        guard (modes & 0x03) == 0 else { return .invalidFSETable }

        let llMode = Int((modes >> 6) & 0x03)
        let ofMode = Int((modes >> 4) & 0x03)
        let mlMode = Int((modes >> 2) & 0x03)

        func loadTable(
            mode: Int,
            predefined: FSETable,
            current: inout FSETable?,
            maxSymbol: Int,
            maxAccuracyLog: Int
        ) -> DecodeError? {
            switch mode {
            case 0:
                current = predefined
                return nil
            case 1:
                guard pos < end else { return .truncatedInput }
                let sym = src[pos]
                pos += 1
                guard Int(sym) <= maxSymbol else { return .invalidFSETable }
                current = .rle(symbol: sym)
                return nil
            case 2:
                switch readFSETable(src, pos: &pos, end: end, maxSymbol: maxSymbol, maxAccuracyLog: maxAccuracyLog) {
                case .success(let t):
                    current = t
                    return nil
                case .failure(let err):
                    return err
                }
            case 3:
                return current == nil ? .missingFSETable : nil
            default:
                return .invalidFSETable
            }
        }

        if let err = loadTable(mode: llMode, predefined: predefinedLLTable, current: &llTable, maxSymbol: 35, maxAccuracyLog: 9) {
            return err
        }
        if let err = loadTable(mode: ofMode, predefined: predefinedOFTable, current: &ofTable, maxSymbol: 31, maxAccuracyLog: 8) {
            return err
        }
        if let err = loadTable(mode: mlMode, predefined: predefinedMLTable, current: &mlTable, maxSymbol: 52, maxAccuracyLog: 9) {
            return err
        }

        guard let llT = llTable, let ofT = ofTable, let mlT = mlTable else {
            return .missingFSETable
        }

        guard var br = ReverseBitReader(src, start: pos, end: end) else {
            return .invalidSequence
        }

        // Initial states: LL, OF, ML
        guard var llState = br.readBits(llT.accuracyLog),
              var ofState = br.readBits(ofT.accuracyLog),
              var mlState = br.readBits(mlT.accuracyLog) else {
            return .invalidSequence
        }

        var litPos = 0

        for seqIdx in 0..<numSeq {
            let llE = llT.entries[llState]
            let ofE = ofT.entries[ofState]
            let mlE = mlT.entries[mlState]

            let ofCode = Int(ofE.symbol)
            let mlCode = Int(mlE.symbol)
            let llCode = Int(llE.symbol)
            guard llCode < llBaseline.count, mlCode < mlBaseline.count, ofCode <= 31 else {
                return .invalidSequence
            }

            // Extra bits order: OF, ML, LL
            guard let ofExtra = br.readBits(ofCode),
                  let mlExtra = br.readBits(mlExtraBits[mlCode]),
                  let llExtra = br.readBits(llExtraBits[llCode]) else {
                return .invalidSequence
            }

            let offsetValue = (1 << ofCode) + ofExtra
            let matchLen = mlBaseline[mlCode] + mlExtra
            let litLen = llBaseline[llCode] + llExtra

            // Update FSE states for next sequence (order: LL, ML, OF)
            if seqIdx + 1 < numSeq {
                guard let llBits = br.readBits(Int(llE.numBits)),
                      let mlBits = br.readBits(Int(mlE.numBits)),
                      let ofBits = br.readBits(Int(ofE.numBits)) else {
                    return .invalidSequence
                }
                llState = Int(llE.baseline) + llBits
                mlState = Int(mlE.baseline) + mlBits
                ofState = Int(ofE.baseline) + ofBits
            }

            // Resolve actual offset & update repeat offsets (RFC 8878 §3.1.1.5)
            let actualOffset: Int
            if ofCode > 1 {
                actualOffset = offsetValue - 3
                rep3 = rep2
                rep2 = rep1
                rep1 = actualOffset
            } else {
                let adj = (litLen == 0) ? (offsetValue + 1) : offsetValue
                switch adj {
                case 1:
                    actualOffset = rep1
                case 2:
                    actualOffset = rep2
                    rep2 = rep1
                    rep1 = actualOffset
                case 3:
                    actualOffset = rep3
                    rep3 = rep2
                    rep2 = rep1
                    rep1 = actualOffset
                case 4:
                    actualOffset = rep1 - 1
                    guard actualOffset >= 1 else { return .invalidSequence }
                    rep3 = rep2
                    rep2 = rep1
                    rep1 = actualOffset
                default:
                    return .invalidSequence
                }
            }

            // Execute sequence: copy litLen literals + matchLen match bytes
            guard litLen <= literals.count - litPos else { return .invalidSequence }
            guard litLen <= maxOutputSize - output.count else {
                return .outputExceedsCapacity
            }
            guard litLen <= maxBlockSize - (output.count - blockOutputStart) else {
                return .invalidBlockHeader
            }
            if litLen > 0 {
                output.append(contentsOf: literals[litPos..<(litPos + litLen)])
                litPos += litLen
            }

            guard actualOffset >= 1, actualOffset <= windowSize, actualOffset <= output.count else {
                return .invalidSequence
            }
            guard matchLen <= maxOutputSize - output.count else {
                return .outputExceedsCapacity
            }
            guard matchLen <= maxBlockSize - (output.count - blockOutputStart) else {
                return .invalidBlockHeader
            }
            if actualOffset == 1 {
                let byte = output[output.count - 1]
                output.append(contentsOf: repeatElement(byte, count: matchLen))
            } else if actualOffset >= matchLen {
                let copyStart = output.count - actualOffset
                output.reserveCapacity(output.count + matchLen)
                let chunkCapacity = min(matchLen, 1024)
                withUnsafeTemporaryAllocation(of: UInt8.self, capacity: chunkCapacity) { scratch in
                    var copied = 0
                    while copied < matchLen {
                        let n = min(matchLen - copied, chunkCapacity)
                        output.withUnsafeBufferPointer { source in
                            _ = memcpy(scratch.baseAddress!, source.baseAddress! + copyStart + copied, n)
                        }
                        output.append(contentsOf: UnsafeBufferPointer(start: scratch.baseAddress!, count: n))
                        copied += n
                    }
                }
            } else {
                // Overlapping RLE-style match copy
                for _ in 0..<matchLen {
                    let b = output[output.count - actualOffset]
                    output.append(b)
                }
            }
        }

        guard br.bitsRemaining == 0 else { return .invalidSequence }

        // Copy trailing literals
        if litPos < literals.count {
            let tail = literals.count - litPos
            guard tail <= maxOutputSize - output.count else {
                return .outputExceedsCapacity
            }
            guard tail <= maxBlockSize - (output.count - blockOutputStart) else {
                return .invalidBlockHeader
            }
            output.append(contentsOf: literals[litPos..<literals.count])
        }

        return nil
    }

    // MARK: - Reverse Bitstream Reader (RFC 8878 §4.2.1)

    private struct ReverseBitReader {
        private let src: UnsafeBufferPointer<UInt8>
        private let start: Int
        private var bitOffset: Int // remaining total bits from `start`
        private var cache: UInt64 = 0
        private var cacheCount: Int = 0

        var bitsRemaining: Int { bitOffset }

        init?(_ src: UnsafeBufferPointer<UInt8>, start: Int, end: Int) {
            guard end > start, end <= src.count else { return nil }
            let lastByte = src[end - 1]
            guard lastByte != 0 else { return nil }
            let paddingBits = lastByte.leadingZeroBitCount + 1
            self.src = src
            self.start = start
            self.bitOffset = (end - start) * 8 - paddingBits
            if self.bitOffset < 0 { return nil }
            refill()
        }

        /// Reads `n` bits (0...31) from the top of the reverse bitstream.
        mutating func readBits(_ n: Int) -> Int? {
            if n == 0 { return 0 }
            guard n <= Int.bitWidth, n <= bitOffset else { return nil }
            if cacheCount < n { refill() }
            let value = (cache >> (cacheCount - n)) & Self.mask(n)
            bitOffset -= n
            cacheCount -= n
            return Int(value)
        }

        /// Peeks `n` bits from the top, zero-padding on the LSB side if fewer than `n` bits remain.
        mutating func peekBitsZeroPadded(_ n: Int) -> Int {
            if n == 0 { return 0 }
            if bitOffset >= n {
                if cacheCount < n { refill() }
                return Int((cache >> (cacheCount - n)) & Self.mask(n))
            }
            if bitOffset > 0 {
                if cacheCount < bitOffset { refill() }
                return Int((cache << (n - bitOffset)) & Self.mask(n))
            }
            return 0
        }

        mutating func consumeBits(_ n: Int) {
            bitOffset -= n
            cacheCount -= n
        }

        private mutating func refill() {
            let target = min(Int.bitWidth, bitOffset)
            if cacheCount >= target { return }
            cacheCount = target
            if target == 0 {
                cache = 0
                return
            }
            let low = bitOffset - target
            let byteIndex = start + (low >> 3)
            let shift = low & 7
            let lowWord = Self.load64(src, byteIndex)
            if shift == 0 {
                cache = target == Int.bitWidth ? lowWord : lowWord & Self.mask(target)
            } else {
                let highWord = Self.load64(src, byteIndex + 8)
                let combined = (lowWord >> shift) | (highWord << (Int.bitWidth - shift))
                cache = target == Int.bitWidth ? combined : combined & Self.mask(target)
            }
        }

        @inline(__always)
        private static func mask(_ n: Int) -> UInt64 {
            n >= Int.bitWidth ? ~UInt64(0) : (UInt64(1) << n) - 1
        }

        @inline(__always)
        private static func load64(_ src: UnsafeBufferPointer<UInt8>, _ byteIndex: Int) -> UInt64 {
            let count = min(8, max(0, src.count - byteIndex))
            var value: UInt64 = 0
            for i in 0..<count {
                value |= UInt64(src[byteIndex + i]) << (8 * i)
            }
            return value
        }
    }

    // MARK: - Little-Endian Helpers & xxHash64

    @inline(__always)
    private static func readU16LE(_ b: UnsafeBufferPointer<UInt8>, _ i: Int) -> UInt16 {
        UInt16(b[i]) | (UInt16(b[i + 1]) << 8)
    }

    @inline(__always)
    private static func readU32LE(_ b: UnsafeBufferPointer<UInt8>, _ i: Int) -> UInt32 {
        UInt32(b[i])
            | (UInt32(b[i + 1]) << 8)
            | (UInt32(b[i + 2]) << 16)
            | (UInt32(b[i + 3]) << 24)
    }

    @inline(__always)
    private static func readU64LE(_ b: UnsafeBufferPointer<UInt8>, _ i: Int) -> UInt64 {
        UInt64(readU32LE(b, i)) | (UInt64(readU32LE(b, i + 4)) << 32)
    }

    @inline(__always)
    private static func rotl64(_ x: UInt64, _ r: Int) -> UInt64 {
        (x << r) | (x >> (UInt64.bitWidth - r))
    }

    /// Standard xxHash64 (used for Zstd 32-bit Content_Checksum).
    static func xxHash64(_ data: [UInt8], seed: UInt64 = 0) -> UInt64 {
        data.withUnsafeBufferPointer { xxHash64($0, seed: seed) }
    }

    private static func xxHash64(_ data: UnsafeBufferPointer<UInt8>, seed: UInt64) -> UInt64 {
        let p1: UInt64 = 0x9E37_79B1_85EB_CA87
        let p2: UInt64 = 0xC2B2_AE3D_27D4_EB4F
        let p3: UInt64 = 0x1656_67B1_9E37_79F9
        let p4: UInt64 = 0x85EB_CA77_C2B2_AE63
        let p5: UInt64 = 0x27D4_EB2F_1656_67C5

        @inline(__always)
        func round(_ acc: UInt64, _ input: UInt64) -> UInt64 {
            var a = acc &+ (input &* p2)
            a = rotl64(a, 31)
            return a &* p1
        }

        @inline(__always)
        func mergeRound(_ acc: UInt64, _ val: UInt64) -> UInt64 {
            let v = round(0, val)
            return ((acc ^ v) &* p1) &+ p4
        }

        let len = data.count
        var pos = 0
        var h64: UInt64

        if len >= 32 {
            var v1 = seed &+ p1 &+ p2
            var v2 = seed &+ p2
            var v3 = seed
            var v4 = seed &- p1

            while len - pos >= 32 {
                v1 = round(v1, readU64LE(data, pos))
                v2 = round(v2, readU64LE(data, pos + 8))
                v3 = round(v3, readU64LE(data, pos + 16))
                v4 = round(v4, readU64LE(data, pos + 24))
                pos += 32
            }

            h64 = rotl64(v1, 1) &+ rotl64(v2, 7) &+ rotl64(v3, 12) &+ rotl64(v4, 18)
            h64 = mergeRound(h64, v1)
            h64 = mergeRound(h64, v2)
            h64 = mergeRound(h64, v3)
            h64 = mergeRound(h64, v4)
        } else {
            h64 = seed &+ p5
        }

        h64 &+= UInt64(len)

        while len - pos >= 8 {
            let k1 = round(0, readU64LE(data, pos))
            h64 ^= k1
            h64 = (rotl64(h64, 27) &* p1) &+ p4
            pos += 8
        }

        if len - pos >= 4 {
            h64 ^= UInt64(readU32LE(data, pos)) &* p1
            h64 = (rotl64(h64, 23) &* p2) &+ p3
            pos += 4
        }

        while pos < len {
            h64 ^= UInt64(data[pos]) &* p5
            h64 = rotl64(h64, 11) &* p1
            pos += 1
        }

        h64 ^= h64 >> 33
        h64 &*= p2
        h64 ^= h64 >> 29
        h64 &*= p3
        h64 ^= h64 >> 32
        return h64
    }
}
