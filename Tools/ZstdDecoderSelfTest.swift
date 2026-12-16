import Foundation

/// ETZstdDecoder 回归自检：真实 zstd 压缩夹具 + 构造的边界/畸形帧。
///
/// 夹具由 scripts/run-zstd-selftest.sh 用本机 zstd CLI 生成，覆盖 Raw / RLE /
/// Compressed 块、带/不带 checksum、单流与 4 流 Huffman、小窗口多块、长 match、
/// 串联多帧与 skippable 帧。

private var passed = 0
private var failed = 0

private func check(_ condition: Bool, _ message: String) {
    if condition {
        passed += 1
        print("  [PASS] \(message)")
    } else {
        failed += 1
        print("  [FAIL] \(message)")
    }
}

private let frameMagic: [UInt8] = [0x28, 0xB5, 0x2F, 0xFD]

private func le32(_ value: UInt32) -> [UInt8] {
    [
        UInt8(truncatingIfNeeded: value),
        UInt8(truncatingIfNeeded: value >> 8),
        UInt8(truncatingIfNeeded: value >> 16),
        UInt8(truncatingIfNeeded: value >> 24),
    ]
}

private func blockHeader(last: Bool, type: Int, size: Int) -> [UInt8] {
    let bh = (size << 3) | (type << 1) | (last ? 1 : 0)
    return [
        UInt8(truncatingIfNeeded: bh),
        UInt8(truncatingIfNeeded: bh >> 8),
        UInt8(truncatingIfNeeded: bh >> 16),
    ]
}

private func skippableFrame(_ payload: [UInt8], magic: UInt32 = 0x184D_2A50) -> [UInt8] {
    le32(magic) + le32(UInt32(payload.count)) + payload
}

private func rawLiteralsHeader(_ regenSize: Int) -> [UInt8] {
    let b0 = (3 << 2) | ((regenSize & 0x0F) << 4)
    return [
        UInt8(b0),
        UInt8((regenSize >> 4) & 0xFF),
        UInt8((regenSize >> 12) & 0xFF),
    ]
}

private func rleLiteralsHeader(_ regenSize: Int) -> [UInt8] {
    let b0 = 1 | (3 << 2) | ((regenSize & 0x0F) << 4)
    return [
        UInt8(b0),
        UInt8((regenSize >> 4) & 0xFF),
        UInt8((regenSize >> 12) & 0xFF),
    ]
}

/// 两个块：Raw 1024B 前缀 + Compressed 块（1000 个 Raw literals、单条 match）。
/// match 的 actualOffset 固定为 1100，用于验证 `actualOffset <= windowSize`：
/// window=1024 时必须拒绝，window=2048 时必须成功。
private func offsetFrame(
    windowDescriptor: UInt8,
    trailingExtraBits: Int = 0
) -> (frame: [UInt8], expected: [UInt8]) {
    let block1 = (0..<1024).map { UInt8(truncatingIfNeeded: ($0 * 31 + 7) & 0xFF) }
    let literals = (0..<1000).map { UInt8(truncatingIfNeeded: ($0 * 17 + 3) & 0xFF) }
    let actualOffset = 1100
    let litLen = 1000
    let matchLen = 10
    let offsetValue = actualOffset + 3
    let ofCode = Int.bitWidth - 1 - offsetValue.leadingZeroBitCount
    let ofExtra = offsetValue - (1 << ofCode)
    let llCode = 28
    let llExtra = litLen - 512
    let mlCode = 7

    var content = rawLiteralsHeader(litLen)
    content += literals
    content.append(1) // Number_of_Sequences
    content.append(0x54) // LL/OF/ML 均为 RLE 模式
    content += [UInt8(llCode), UInt8(ofCode), UInt8(mlCode)]
    let totalBits = ofCode + 0 + 9 + trailingExtraBits
    let bitValue = (ofExtra << (9 + trailingExtraBits)) | (llExtra << trailingExtraBits)
    let full = (UInt64(1) << totalBits) | UInt64(bitValue)
    let bitBytes = (totalBits + 8) / 8
    for i in 0..<bitBytes {
        content.append(UInt8(truncatingIfNeeded: full >> (8 * i)))
    }

    var frame = frameMagic
    frame += [0x00, windowDescriptor]
    frame += blockHeader(last: false, type: 0, size: 1024)
    frame += block1
    frame += blockHeader(last: true, type: 2, size: content.count)
    frame += content

    let prefix = block1 + literals
    let matchStart = prefix.count - actualOffset
    let expected = prefix + Array(prefix[matchStart..<(matchStart + matchLen)])
    return (frame, expected)
}

/// 单个 Compressed_Block：Raw literals + 单条 sequence（RLE FSE 模式）。
/// 用于验证块输出增量上限与不同 actualOffset 的执行路径。
private func sequenceFrame(
    litLen: Int,
    matchLen: Int,
    actualOffset: Int,
    windowDescriptor: UInt8 = 0x00
) -> (frame: [UInt8], expected: [UInt8]) {
    let llBaseline: [Int] = [
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
        16, 18, 20, 22, 24, 28, 32, 40, 48, 64, 128, 256, 512, 1024,
        2048, 4096, 8192, 16384, 32768, 65536,
    ]
    let llExtraBits: [Int] = [
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        1, 1, 1, 1, 2, 2, 3, 3, 4, 6, 7, 8, 9, 10,
        11, 12, 13, 14, 15, 16,
    ]
    let mlBaseline: [Int] = [
        3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18,
        19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34,
        35, 37, 39, 41, 43, 47, 51, 59, 67, 83, 99, 131, 259, 515, 1027, 2051,
        4099, 8195, 16387, 32771, 65539,
    ]
    let mlExtraBits: [Int] = [
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        1, 1, 1, 1, 2, 2, 3, 3, 4, 4, 5, 7, 8, 9, 10, 11,
        12, 13, 14, 15, 16,
    ]

    var llCode = 0
    for i in llBaseline.indices where litLen >= llBaseline[i] { llCode = i }
    var mlCode = 0
    for i in mlBaseline.indices where matchLen >= mlBaseline[i] { mlCode = i }

    let offsetValue = actualOffset + 3
    let ofCode = Int.bitWidth - 1 - offsetValue.leadingZeroBitCount
    let ofExtra = offsetValue - (1 << ofCode)
    let llExtra = litLen - llBaseline[llCode]
    let mlExtra = matchLen - mlBaseline[mlCode]

    let literals = (0..<litLen).map { UInt8(truncatingIfNeeded: ($0 * 17 + 3) & 0xFF) }
    var content = rawLiteralsHeader(litLen)
    content += literals
    content.append(1) // Number_of_Sequences
    content.append(0x54) // LL/OF/ML 均为 RLE 模式
    content += [UInt8(llCode), UInt8(ofCode), UInt8(mlCode)]
    let totalBits = ofCode + mlExtraBits[mlCode] + llExtraBits[llCode]
    let bitValue = (ofExtra << (mlExtraBits[mlCode] + llExtraBits[llCode]))
        | (mlExtra << llExtraBits[llCode])
        | llExtra
    let full = (UInt64(1) << totalBits) | UInt64(bitValue)
    let bitBytes = (totalBits + 8) / 8
    for i in 0..<bitBytes {
        content.append(UInt8(truncatingIfNeeded: full >> (8 * i)))
    }

    var frame = frameMagic
    frame += [0x00, windowDescriptor]
    frame += blockHeader(last: true, type: 2, size: content.count)
    frame += content

    var expected = literals
    for _ in 0..<matchLen {
        expected.append(expected[expected.count - actualOffset])
    }
    return (frame, expected)
}

private func fixtureURLs(in directory: URL) -> [(name: String, raw: URL, zst: URL)] {
    let urls = (try? FileManager.default.contentsOfDirectory(
        at: directory, includingPropertiesForKeys: nil
    )) ?? []
    return urls
        .filter { $0.pathExtension == "zst" }
        .sorted { $0.lastPathComponent < $1.lastPathComponent }
        .map { zst in
            let name = zst.deletingPathExtension().lastPathComponent
            return (name, zst.deletingPathExtension().appendingPathExtension("raw"), zst)
        }
}

private func testFixtures(_ directory: URL) {
    let fixtures = fixtureURLs(in: directory)
    check(!fixtures.isEmpty, "找到真实 zstd 夹具（\(fixtures.count) 个）")
    for fixture in fixtures {
        guard let rawData = try? Data(contentsOf: fixture.raw),
              let zstData = try? Data(contentsOf: fixture.zst) else {
            check(false, "\(fixture.name): 夹具缺失")
            continue
        }
        let raw = [UInt8](rawData)
        switch ETZstdDecoder.decompress(zstData, maxOutputSize: raw.count) {
        case .success(let decoded):
            check([UInt8](decoded) == raw, "\(fixture.name): 解压逐字节一致（\(raw.count)B / \(zstData.count)B）")
        case .failure(let error):
            check(false, "\(fixture.name): 解压失败 \(error)")
        }
        if raw.count > 0 {
            switch ETZstdDecoder.decompress(zstData, maxOutputSize: raw.count - 1) {
            case .failure:
                check(true, "\(fixture.name): maxOutputSize 少 1 字节被拒绝")
            case .success:
                check(false, "\(fixture.name): maxOutputSize 少 1 字节仍成功")
            }
        }
        if raw.count <= 1024 {
            switch ETZstdDecoder.decompress([UInt8](zstData), maxOutputSize: raw.count) {
            case .success(let decoded):
                check(decoded == raw, "\(fixture.name): [UInt8] 入口解压一致")
            case .failure(let error):
                check(false, "\(fixture.name): [UInt8] 入口失败 \(error)")
            }
        }
    }
}

private func testEdgeCases() {
    let text = Array("EasyTier wire zstd edge case payload. ".utf8)
    let smallRaw = text + text
    let smallFrame = makeRawFrame(smallRaw)

    // 截断：任意真前缀都必须失败。
    var truncationOK = true
    for cut in 0..<smallFrame.count {
        if case .success = ETZstdDecoder.decompress(Array(smallFrame[0..<cut]), maxOutputSize: smallRaw.count) {
            truncationOK = false
            print("    截断位置 \(cut) 意外成功")
            break
        }
    }
    check(truncationOK, "截断帧任意前缀均被拒绝（\(smallFrame.count - 1) 个切点）")
    switch ETZstdDecoder.decompress(Data(), maxOutputSize: 128) {
    case .failure(.truncatedInput):
        check(true, "空输入返回 truncatedInput")
    default:
        check(false, "空输入应返回 truncatedInput")
    }

    // 尾随垃圾 / skippable / 串联多帧。
    switch ETZstdDecoder.decompress(smallFrame + [0xDE, 0xAD, 0xBE, 0xEF], maxOutputSize: 4096) {
    case .failure:
        check(true, "尾随非 skippable 垃圾被拒绝")
    case .success:
        check(false, "尾随非 skippable 垃圾意外成功")
    }
    let withLeading = skippableFrame([1, 2, 3, 4]) + smallFrame
    check(decodeEquals(withLeading, expected: smallRaw), "前导 skippable 帧被跳过")
    let withTrailing = smallFrame + skippableFrame([9, 8, 7], magic: 0x184D_2A5F)
    check(decodeEquals(withTrailing, expected: smallRaw), "尾随 skippable 帧被跳过")
    let multi = smallFrame + skippableFrame([]) + smallFrame
    check(decodeEquals(multi, expected: smallRaw + smallRaw), "串联多帧 + 中间 skippable 帧拼接解压")
    switch ETZstdDecoder.decompress(skippableFrame([1]), maxOutputSize: 64) {
    case .failure(.truncatedInput):
        check(true, "仅 skippable 帧无正文被拒绝")
    default:
        check(false, "仅 skippable 帧应返回 truncatedInput")
    }

    // Unused_bit 必须被忽略，Reserved_bit 必须被拒绝。
    var unused = smallFrame
    unused[4] |= 0x10
    check(decodeEquals(unused, expected: smallRaw), "Frame_Header 的 unused bit 置 1 仍可解")
    var reserved = smallFrame
    reserved[4] |= 0x08
    switch ETZstdDecoder.decompress(reserved, maxOutputSize: 4096) {
    case .failure(.invalidFrameHeader):
        check(true, "Frame_Header 的 reserved bit 置 1 被拒绝")
    case .failure(let error):
        check(false, "reserved bit 错误类型不符：\(error)")
    case .success:
        check(false, "reserved bit 置 1 意外成功")
    }

    // windowLog 上限 27。
    let wlog27: [UInt8] = frameMagic + [0x00, UInt8(17 << 3)]
        + blockHeader(last: true, type: 0, size: 4) + [1, 2, 3, 4]
    check(decodeEquals(wlog27, expected: [1, 2, 3, 4]), "windowLog=27（128 MiB）可解")
    let wlog28: [UInt8] = frameMagic + [0x00, UInt8(18 << 3)]
        + blockHeader(last: true, type: 0, size: 4) + [1, 2, 3, 4]
    switch ETZstdDecoder.decompress(wlog28, maxOutputSize: 64) {
    case .failure(.invalidFrameHeader):
        check(true, "windowLog=28 被拒绝")
    case .failure(let error):
        check(false, "windowLog=28 错误类型不符：\(error)")
    case .success:
        check(false, "windowLog=28 意外成功")
    }

    // maxBlockSize = min(128 KiB, windowSize) 对 Raw / RLE / Compressed 生效。
    let rawFrame1024: [UInt8] = frameMagic + [0x00, 0x00]
        + blockHeader(last: true, type: 0, size: 1024)
        + [UInt8](repeating: 0x5A, count: 1024)
    check(decodeEquals(rawFrame1024, expected: [UInt8](repeating: 0x5A, count: 1024)),
          "window=1024 时 Raw_Block=1024 可解")
    let rawFrame1025: [UInt8] = frameMagic + [0x00, 0x00]
        + blockHeader(last: true, type: 0, size: 1025)
        + [UInt8](repeating: 0x5A, count: 1025)
    check(errorEquals(rawFrame1025, maxOutputSize: 4096, .invalidBlockHeader),
          "window=1024 时 Raw_Block=1025 被拒绝")
    let rleFrame1025: [UInt8] = frameMagic + [0x00, 0x00]
        + blockHeader(last: true, type: 1, size: 1025) + [0x33]
    check(errorEquals(rleFrame1025, maxOutputSize: 4096, .invalidBlockHeader),
          "window=1024 时 RLE_Block=1025 被拒绝")

    let singleFCS10: [UInt8] = frameMagic + [0x20, 10]
        + blockHeader(last: true, type: 0, size: 10)
        + [UInt8](repeating: 0x11, count: 10)
    check(decodeEquals(singleFCS10, expected: [UInt8](repeating: 0x11, count: 10)),
          "single-segment FCS=10 的 10B Raw_Block 可解")
    let singleFCS10Over: [UInt8] = frameMagic + [0x20, 10]
        + blockHeader(last: true, type: 0, size: 11)
        + [UInt8](repeating: 0x11, count: 11)
    check(errorEquals(singleFCS10Over, maxOutputSize: 64, .invalidBlockHeader),
          "single-segment window=10 时 Raw_Block=11 被拒绝")

    // Compressed_Block：literal 再生尺寸先按 min(maxBlockSize, 剩余输出) 与 block 上限拦截。
    let rleLiteralsTooBig: [UInt8] = frameMagic + [0x00, 0x00]
        + blockHeader(last: true, type: 2, size: 5)
        + rleLiteralsHeader(2000) + [0x42] + [0x00]
    check(errorEquals(rleLiteralsTooBig, maxOutputSize: 4096, .invalidBlockHeader),
          "window=1024 时 RLE literals=2000 被拒绝（不分配 2000B）")
    let rleLiteralsOutputCap: [UInt8] = frameMagic + [0x00, 0x08]
        + blockHeader(last: true, type: 2, size: 5)
        + rleLiteralsHeader(1500) + [0x42] + [0x00]
    check(errorEquals(rleLiteralsOutputCap, maxOutputSize: 500, .outputExceedsCapacity),
          "window=2048 但 maxOutputSize=500 时 RLE literals=1500 被拒（输出容量）")

    // 4 流模式 regenSize < 6 校验。
    let fourStreamTooSmall: [UInt8] = frameMagic + [0x00, 0x00]
        + blockHeader(last: true, type: 2, size: 3)
        + [0x36, 0x00, 0x00]
    check(errorEquals(fourStreamTooSmall, maxOutputSize: 4096, .invalidLiteralsHeader),
          "4 流 Huffman literals regenSize=3 被拒绝")

    // 空 Huffman 流：单流 regenSize=0 且流字节为空可解，多余字节必须被拒绝。
    let emptyHuffmanContent: [UInt8] = [0x02, 0x80, 0x00, 0x80, 0x10, 0x00]
    let emptyHuffmanFrame: [UInt8] = frameMagic + [0x00, 0x00]
        + blockHeader(last: true, type: 2, size: emptyHuffmanContent.count)
        + emptyHuffmanContent
    check(decodeEquals(emptyHuffmanFrame, expected: []),
          "单流 Huffman regenSize=0 且流为空时输出为空")
    let emptyHuffmanJunkContent: [UInt8] = [0x02, 0xC0, 0x00, 0x80, 0x10, 0xFF, 0x00]
    let emptyHuffmanJunkFrame: [UInt8] = frameMagic + [0x00, 0x00]
        + blockHeader(last: true, type: 2, size: emptyHuffmanJunkContent.count)
        + emptyHuffmanJunkContent
    check(errorEquals(emptyHuffmanJunkFrame, maxOutputSize: 64, .invalidHuffmanTable),
          "单流 Huffman regenSize=0 但流区多 1 字节被拒绝")

    // 窗口偏移校验：同一压缩块在 window=2048 下成功、window=1024 下拒绝。
    let okFrame = offsetFrame(windowDescriptor: 0x08)
    switch ETZstdDecoder.decompress(okFrame.frame, maxOutputSize: okFrame.expected.count) {
    case .success(let decoded):
        check(decoded == okFrame.expected, "actualOffset=1100 在 window=2048 下成功")
    case .failure(let error):
        check(false, "actualOffset=1100 在 window=2048 下失败：\(error)")
    }
    let smallWindowFrame = offsetFrame(windowDescriptor: 0x00)
    check(errorEquals(smallWindowFrame.frame, maxOutputSize: 4096, .invalidSequence),
          "actualOffset=1100 在 window=1024 下被拒绝")
    let extraBitsFrame = offsetFrame(windowDescriptor: 0x08, trailingExtraBits: 1)
    check(errorEquals(extraBitsFrame.frame, maxOutputSize: 4096, .invalidSequence),
          "序列比特流尾部遗留 1 bit 被拒绝")

    // Compressed_Block 累计输出增量边界：恰等于 maxBlockSize 放行，超出拒绝；
    // actualOffset=1 走 RLE 快速路径。
    let boundaryFrame = sequenceFrame(litLen: 600, matchLen: 424, actualOffset: 600)
    check(decodeEquals(boundaryFrame.frame, expected: boundaryFrame.expected),
          "Compressed_Block 输出增量恰等于 maxBlockSize=1024 可解")
    let overBlockFrame = sequenceFrame(litLen: 600, matchLen: 600, actualOffset: 600)
    check(errorEquals(overBlockFrame.frame, maxOutputSize: 4096, .invalidBlockHeader),
          "Compressed_Block 累计输出 1200 > maxBlockSize=1024 被拒绝")
    let offsetOneFrame = sequenceFrame(litLen: 10, matchLen: 10, actualOffset: 1)
    check(decodeEquals(offsetOneFrame.frame, expected: offsetOneFrame.expected),
          "actualOffset=1 的 match 复制结果正确")

    // numSeq=0 后仍有块内多余字节必须拒绝。
    let numSeqExtraBytes: [UInt8] = frameMagic + [0x00, 0x00]
        + blockHeader(last: true, type: 2, size: 6)
        + rleLiteralsHeader(10) + [0x42] + [0x00, 0x00]
    check(errorEquals(numSeqExtraBytes, maxOutputSize: 100, .invalidSequence),
          "numSeq=0 后存在多余字节被拒绝")

    // FCS 为 UInt32 大值且 maxOutputSize=Int.max 时不得溢出/崩溃。
    let hugeFCS: [UInt8] = frameMagic + [0x80, 0x00] + [0xFF, 0xFF, 0xFF, 0xFF]
    switch ETZstdDecoder.decompress(hugeFCS, maxOutputSize: Int.max) {
    case .failure(.truncatedInput):
        check(true, "FCS=0xFFFFFFFF 且 maxOutputSize=Int.max 时不溢出且按截断处理")
    case .failure(let error):
        check(false, "FCS=0xFFFFFFFF 错误类型不符：\(error)")
    case .success:
        check(false, "FCS=0xFFFFFFFF 意外成功")
    }
    check(errorEquals(hugeFCS, maxOutputSize: 100, .outputExceedsCapacity),
          "FCS=0xFFFFFFFF 且 maxOutputSize=100 被容量拦截")
    switch ETZstdDecoder.decompress(smallFrame, maxOutputSize: -1) {
    case .failure(.outputExceedsCapacity):
        check(true, "maxOutputSize=-1 被拒绝")
    default:
        check(false, "maxOutputSize=-1 应返回 outputExceedsCapacity")
    }
    let badMagic: [UInt8] = [0x28, 0xB5, 0x2F, 0x00]
        + blockHeader(last: true, type: 0, size: 0)
    check(errorEquals(badMagic, maxOutputSize: 16, .invalidMagic), "错误 magic 被拒绝")
}

private func makeRawFrame(_ raw: [UInt8]) -> [UInt8] {
    frameMagic + [0x00, 0x00]
        + blockHeader(last: true, type: 0, size: raw.count)
        + raw
}

private func decodeEquals(_ input: [UInt8], expected: [UInt8]) -> Bool {
    switch ETZstdDecoder.decompress(input, maxOutputSize: max(expected.count, 1)) {
    case .success(let output):
        return output == expected
    case .failure(let error):
        print("    解码失败：\(error)")
        return false
    }
}

private func errorEquals(
    _ input: [UInt8],
    maxOutputSize: Int,
    _ expected: ETZstdDecoder.DecodeError
) -> Bool {
    switch ETZstdDecoder.decompress(input, maxOutputSize: maxOutputSize) {
    case .failure(let error):
        return error == expected
    case .success:
        return false
    }
}

@main
struct ZstdDecoderSelfTest {
    static func main() {
        let arguments = CommandLine.arguments
        guard arguments.count >= 2 else {
            print("usage: zstd-selftest <fixtures-dir>")
            exit(2)
        }
        print("=== 1. 真实 zstd 压缩数据 ===")
        testFixtures(URL(fileURLWithPath: arguments[1]))
        print("=== 2. 边界与畸形帧 ===")
        testEdgeCases()
        print("\n总计: \(passed) passed, \(failed) failed")
        if failed > 0 { exit(1) }
    }
}
