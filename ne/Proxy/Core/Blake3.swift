import Foundation

/// BLAKE3（实现 hash / derive_key / keyed_hash 三种模式）。
///
/// 实现照 BLAKE3 规范/reference_impl：压缩函数 7 轮、1024 字节一个 chunk、
/// 父节点合并用 CV 栈。SS2022 用 derive_key 派生会话子密钥；Restls 用
/// keyed_hash 做记录层 MAC/掩码（`blake3.New(32, key)` 同语义）。
///
/// 正确性由 `Tools/Blake3Check` 对官方 test_vectors.json 校验，
/// 不做"够用就行"的简化——密码学实现不能靠猜。
enum Blake3 {
    /// BLAKE3 的 KEY_LEN / OUT_LEN
    static let keyLength = 32

    private static let blockLength = 64
    private static let chunkLength = 1024

    private static let iv: [UInt32] = [
        0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
        0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
    ]

    private static let chunkStart: UInt32 = 1 << 0
    private static let chunkEnd: UInt32 = 1 << 1
    private static let parentFlag: UInt32 = 1 << 2
    private static let rootFlag: UInt32 = 1 << 3
    private static let deriveKeyContextFlag: UInt32 = 1 << 5
    private static let deriveKeyMaterialFlag: UInt32 = 1 << 6
    private static let keyedHashFlag: UInt32 = 1 << 4

    // MARK: - 对外

    /// 普通哈希。
    static func hash(_ data: [UInt8]) -> [UInt8] {
        hashed(data, keyWords: iv, flags: 0)
    }

    /// KDF 模式：`derive_key(context, material)`。
    ///
    /// 不是「普通 hash 当 key 的 keyed hash」——两者用的 flag 不同，结果也不同。
    /// 参考实现：先用 DERIVE_KEY_CONTEXT 标记哈希 context 得到 32 字节 key，
    /// 再用 DERIVE_KEY_MATERIAL 标记哈希 material。
    static func deriveKey(context: String, material: [UInt8]) -> [UInt8] {
        let contextKey = hashed(Array(context.utf8), keyWords: iv, flags: deriveKeyContextFlag)
        return hashed(material, keyWords: words32(contextKey), flags: deriveKeyMaterialFlag)
    }

    /// keyed hash（`KEYED_HASH` 模式，对应 Go 侧 `blake3.New(32, key)`）。
    ///
    /// 与 derive_key 是不同模式（flag 不同、初始 CV 不同）：Restls 的记录层
    /// MAC/掩码全部是 keyed_hash，不能用 derive_key 或「hash(key||data)」替代。
    /// key 必须是 32 字节（BLAKE3 规范）。
    static func keyed(key: [UInt8], data: [UInt8]) -> [UInt8] {
        precondition(key.count == keyLength, "BLAKE3 keyed hash 的 key 必须是 32 字节")
        return hashed(data, keyWords: words32(key), flags: keyedHashFlag)
    }

    // MARK: - 树

    private static func hashed(_ data: [UInt8], keyWords: [UInt32], flags: UInt32) -> [UInt8] {
        var stack: [[UInt32]] = []
        var chunkCounter: UInt64 = 0
        var offset = 0

        // 只有「后面还有数据」的满 chunk 才会被压进栈；最后一个 chunk
        // （可能正好 1024 字节）留给根节点路径。
        while data.count - offset > chunkLength {
            let chunk = Array(data[offset..<(offset + chunkLength)])
            offset += chunkLength
            var cv = chunkOutput(chunk, keyWords: keyWords,
                                 counter: chunkCounter, flags: flags).chainingValue()
            var totalChunks = chunkCounter + 1
            while totalChunks & 1 == 0 {
                cv = parentOutput(left: stack.removeLast(), right: cv,
                                  keyWords: keyWords, flags: flags).chainingValue()
                totalChunks >>= 1
            }
            stack.append(cv)
            chunkCounter += 1
        }

        let last = Array(data[min(offset, data.count)...])
        var output = chunkOutput(last, keyWords: keyWords,
                                 counter: chunkCounter, flags: flags)
        var remaining = stack.count
        while remaining > 0 {
            remaining -= 1
            output = parentOutput(left: stack[remaining],
                                  right: output.chainingValue(),
                                  keyWords: keyWords, flags: flags)
        }
        return output.rootBytes()
    }

    private static func chunkOutput(_ chunk: [UInt8], keyWords: [UInt32],
                                    counter: UInt64, flags: UInt32) -> Output {
        var cv = keyWords
        var blocksCompressed = 0
        var offset = 0
        // 最后一个 block（哪怕正好 64 字节）留给 Output
        while chunk.count - offset > blockLength {
            let block = Array(chunk[offset..<(offset + blockLength)])
            let startFlag = blocksCompressed == 0 ? chunkStart : 0
            cv = Array(compress(cv: cv, blockWords: words64(block), counter: counter,
                                blockLength: UInt32(blockLength),
                                flags: flags | startFlag).prefix(8))
            blocksCompressed += 1
            offset += blockLength
        }
        var lastBlock = Array(chunk[min(offset, chunk.count)...])
        let lastLen = lastBlock.count
        lastBlock.append(contentsOf: [UInt8](repeating: 0, count: blockLength - lastLen))
        let startFlag = blocksCompressed == 0 ? chunkStart : 0
        return Output(inputCV: cv, blockWords: words64(lastBlock), counter: counter,
                      blockLength: UInt32(lastLen),
                      flags: flags | startFlag | chunkEnd)
    }

    private static func parentOutput(left: [UInt32], right: [UInt32],
                                     keyWords: [UInt32], flags: UInt32) -> Output {
        Output(inputCV: keyWords, blockWords: left + right, counter: 0,
               blockLength: UInt32(blockLength), flags: flags | parentFlag)
    }

    private struct Output {
        let inputCV: [UInt32]
        let blockWords: [UInt32]
        let counter: UInt64
        let blockLength: UInt32
        let flags: UInt32

        func chainingValue() -> [UInt32] {
            Array(compress(cv: inputCV, blockWords: blockWords, counter: counter,
                           blockLength: blockLength, flags: flags).prefix(8))
        }

        /// 根节点输出：counter 固定为 0，flag 加 ROOT。
        func rootBytes() -> [UInt8] {
            let words = compress(cv: inputCV, blockWords: blockWords, counter: 0,
                                 blockLength: blockLength, flags: flags | rootFlag)
            var out = [UInt8]()
            out.reserveCapacity(32)
            for w in words.prefix(8) {
                out.append(UInt8(w & 0xff))
                out.append(UInt8((w >> 8) & 0xff))
                out.append(UInt8((w >> 16) & 0xff))
                out.append(UInt8((w >> 24) & 0xff))
            }
            return out
        }
    }

    // MARK: - 压缩函数

    private static func compress(cv: [UInt32], blockWords: [UInt32], counter: UInt64,
                                 blockLength: UInt32, flags: UInt32) -> [UInt32] {
        var v = [UInt32](repeating: 0, count: 16)
        for i in 0..<8 { v[i] = cv[i] }
        v[8] = iv[0]
        v[9] = iv[1]
        v[10] = iv[2]
        v[11] = iv[3]
        v[12] = UInt32(truncatingIfNeeded: counter)
        v[13] = UInt32(truncatingIfNeeded: counter >> 32)
        v[14] = blockLength
        v[15] = flags

        var m = blockWords
        for round in 0..<7 {
            roundFn(&v, m)
            if round < 6 { m = permuted(m) }
        }
        var out = [UInt32](repeating: 0, count: 16)
        for i in 0..<8 {
            out[i] = v[i] ^ v[i + 8]
            out[i + 8] = v[i + 8] ^ cv[i]
        }
        return out
    }

    private static func roundFn(_ v: inout [UInt32], _ m: [UInt32]) {
        g(&v, 0, 4, 8, 12, m[0], m[1])
        g(&v, 1, 5, 9, 13, m[2], m[3])
        g(&v, 2, 6, 10, 14, m[4], m[5])
        g(&v, 3, 7, 11, 15, m[6], m[7])
        g(&v, 0, 5, 10, 15, m[8], m[9])
        g(&v, 1, 6, 11, 12, m[10], m[11])
        g(&v, 2, 7, 8, 13, m[12], m[13])
        g(&v, 3, 4, 9, 14, m[14], m[15])
    }

    private static func g(_ v: inout [UInt32], _ a: Int, _ b: Int, _ c: Int, _ d: Int,
                          _ mx: UInt32, _ my: UInt32) {
        v[a] = v[a] &+ v[b] &+ mx
        v[d] = rotateRight(v[d] ^ v[a], 16)
        v[c] = v[c] &+ v[d]
        v[b] = rotateRight(v[b] ^ v[c], 12)
        v[a] = v[a] &+ v[b] &+ my
        v[d] = rotateRight(v[d] ^ v[a], 8)
        v[c] = v[c] &+ v[d]
        v[b] = rotateRight(v[b] ^ v[c], 7)
    }

    private static func rotateRight(_ value: UInt32, _ count: UInt32) -> UInt32 {
        (value >> count) | (value << (32 - count))
    }

    private static let messagePermutation = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8]

    private static func permuted(_ m: [UInt32]) -> [UInt32] {
        var out = [UInt32](repeating: 0, count: 16)
        for i in 0..<16 { out[i] = m[messagePermutation[i]] }
        return out
    }

    // MARK: - 字节序

    private static func words64(_ bytes: [UInt8]) -> [UInt32] {
        var out = [UInt32](repeating: 0, count: 16)
        for i in 0..<16 {
            let o = i * 4
            out[i] = UInt32(bytes[o]) | UInt32(bytes[o + 1]) << 8
                | UInt32(bytes[o + 2]) << 16 | UInt32(bytes[o + 3]) << 24
        }
        return out
    }

    private static func words32(_ bytes: [UInt8]) -> [UInt32] {
        var out = [UInt32](repeating: 0, count: 8)
        for i in 0..<8 {
            let o = i * 4
            out[i] = UInt32(bytes[o]) | UInt32(bytes[o + 1]) << 8
                | UInt32(bytes[o + 2]) << 16 | UInt32(bytes[o + 3]) << 24
        }
        return out
    }
}
