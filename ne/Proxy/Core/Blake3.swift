import Foundation

/// BLAKE3（实现 hash / derive_key / keyed_hash 三种模式与流式 Hasher）。
///
/// 实现照 BLAKE3 规范/reference_impl：压缩函数 7 轮、1024 字节一个 chunk、
/// 父节点合并用 CV 栈。SS2022 用 derive_key 派生会话子密钥；Restls 用
/// keyed_hash 做记录层 MAC/掩码（`blake3.New(32, key)` 同语义）。
///
/// 内部压缩函数全部使用栈上标量寄存器与原始指针读取，单块 0 堆分配。
enum Blake3 {
    /// BLAKE3 的 KEY_LEN / OUT_LEN
    static let keyLength = 32

    private static let blockLength = 64
    private static let chunkLength = 1024

    private static let iv0: UInt32 = 0x6A09E667
    private static let iv1: UInt32 = 0xBB67AE85
    private static let iv2: UInt32 = 0x3C6EF372
    private static let iv3: UInt32 = 0xA54FF53A
    private static let iv4: UInt32 = 0x510E527F
    private static let iv5: UInt32 = 0x9B05688C
    private static let iv6: UInt32 = 0x1F83D9AB
    private static let iv7: UInt32 = 0x5BE0CD19

    fileprivate static let ivTuple: CV8 = (iv0, iv1, iv2, iv3, iv4, iv5, iv6, iv7)

    private static let chunkStart: UInt32 = 1 << 0
    private static let chunkEnd: UInt32 = 1 << 1
    private static let parentFlag: UInt32 = 1 << 2
    private static let rootFlag: UInt32 = 1 << 3
    private static let keyedHashFlag: UInt32 = 1 << 4
    private static let deriveKeyContextFlag: UInt32 = 1 << 5
    private static let deriveKeyMaterialFlag: UInt32 = 1 << 6

    typealias CV8 = (UInt32, UInt32, UInt32, UInt32, UInt32, UInt32, UInt32, UInt32)

    // MARK: - 对外

    /// 普通哈希。
    static func hash(_ data: [UInt8]) -> [UInt8] {
        var h = Hasher(keyWords: ivTuple, flags: 0)
        data.withUnsafeBytes { raw in
            if let base = raw.baseAddress, raw.count > 0 {
                h.update(base, count: raw.count)
            }
        }
        return h.finalize32()
    }

    /// KDF 模式：`derive_key(context, material)`。
    static func deriveKey(context: String, material: [UInt8]) -> [UInt8] {
        var ctxHasher = Hasher(keyWords: ivTuple, flags: deriveKeyContextFlag)
        let ctxBytes = Array(context.utf8)
        ctxBytes.withUnsafeBytes { raw in
            if let base = raw.baseAddress, raw.count > 0 {
                ctxHasher.update(base, count: raw.count)
            }
        }
        let contextKeyWords = ctxHasher.finalizeCV8()
        var matHasher = Hasher(keyWords: contextKeyWords, flags: deriveKeyMaterialFlag)
        material.withUnsafeBytes { raw in
            if let base = raw.baseAddress, raw.count > 0 {
                matHasher.update(base, count: raw.count)
            }
        }
        return matHasher.finalize32()
    }

    /// keyed hash（`KEYED_HASH` 模式，对应 Go 侧 `blake3.New(32, key)`）。
    static func keyed(key: [UInt8], data: [UInt8]) -> [UInt8] {
        precondition(key.count == keyLength, "BLAKE3 keyed hash 的 key 必须是 32 字节")
        var h = Hasher(keyWords: words8(key), flags: keyedHashFlag)
        data.withUnsafeBytes { raw in
            if let base = raw.baseAddress, raw.count > 0 {
                h.update(base, count: raw.count)
            }
        }
        return h.finalize32()
    }

    /// 预解析 32 字节 key 为 8 个 LE UInt32，供流式 `Hasher` 零开销复用。
    static func keyWords(from key: [UInt8]) -> CV8 {
        precondition(key.count == keyLength, "BLAKE3 key 必须是 32 字节")
        return words8(key)
    }

    /// 流式 BLAKE3 Hasher（零拷贝分段喂入，适合 Restls 记录层 MAC/mask）。
    struct Hasher {
        private let keyWords: CV8
        private let flags: UInt32

        private var chunkCV: CV8
        private var chunkCounter: UInt64 = 0
        private var blocksCompressed: UInt8 = 0

        // 当前 64 字节块缓冲（栈上内联，0 堆分配）
        private var buf: (
            UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
            UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
            UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
            UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
            UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
            UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
            UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
            UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8
        ) = (
            0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0,
            0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0
        )
        private var bufLen: Int = 0

        // CV 栈（最多 54 层即可覆盖 2^64 字节）
        private var cvStack: [CV8] = []

        init(keyed keyWords: CV8) {
            self.keyWords = keyWords
            self.flags = Blake3.keyedHashFlag
            self.chunkCV = keyWords
        }

        fileprivate init(keyWords: CV8, flags: UInt32) {
            self.keyWords = keyWords
            self.flags = flags
            self.chunkCV = keyWords
        }

        @inline(__always)
        private var chunkBytes: Int {
            Int(blocksCompressed) * Blake3.blockLength + bufLen
        }

        mutating func update(_ rawPtr: UnsafeRawPointer, count: Int) {
            guard count > 0 else { return }
            var src = rawPtr.assumingMemoryBound(to: UInt8.self)
            var remaining = count

            while remaining > 0 {
                // 如果当前 chunk 已满 1024 字节且后面还有新字节，完成当前 chunk 并压栈。
                if chunkBytes == Blake3.chunkLength {
                    let startFlag: UInt32 = blocksCompressed == 0 ? Blake3.chunkStart : 0
                    let blockWords = withUnsafeBytes(of: buf) { raw in
                        Blake3.load16LE(raw.baseAddress!.assumingMemoryBound(to: UInt8.self))
                    }
                    var cv = Blake3.compress8(
                        cv: chunkCV, m: blockWords, counter: chunkCounter,
                        blockLength: UInt32(Blake3.blockLength),
                        flags: flags | startFlag | Blake3.chunkEnd
                    )
                    var totalChunks = chunkCounter + 1
                    while totalChunks & 1 == 0 {
                        let left = cvStack.removeLast()
                        cv = Blake3.parentCV8(left: left, right: cv,
                                              keyWords: keyWords, flags: flags)
                        totalChunks >>= 1
                    }
                    cvStack.append(cv)
                    chunkCounter += 1
                    chunkCV = keyWords
                    blocksCompressed = 0
                    bufLen = 0
                }

                // 若 buf 已满 64 字节（且 chunk 未满 1024），先压缩这个 block。
                if bufLen == Blake3.blockLength {
                    let startFlag: UInt32 = blocksCompressed == 0 ? Blake3.chunkStart : 0
                    let blockWords = withUnsafeBytes(of: buf) { raw in
                        Blake3.load16LE(raw.baseAddress!.assumingMemoryBound(to: UInt8.self))
                    }
                    chunkCV = Blake3.compress8(
                        cv: chunkCV, m: blockWords, counter: chunkCounter,
                        blockLength: UInt32(Blake3.blockLength),
                        flags: flags | startFlag
                    )
                    blocksCompressed += 1
                    bufLen = 0
                }

                // 快路径：buf 为空且剩余数据足够直接就地压缩整 64B 块（保留最后至少 1B 给 chunkEnd）。
                if bufLen == 0 {
                    while remaining > Blake3.blockLength && blocksCompressed < 15 {
                        let startFlag: UInt32 = blocksCompressed == 0 ? Blake3.chunkStart : 0
                        let blockWords = Blake3.load16LE(src)
                        chunkCV = Blake3.compress8(
                            cv: chunkCV, m: blockWords, counter: chunkCounter,
                            blockLength: UInt32(Blake3.blockLength),
                            flags: flags | startFlag
                        )
                        blocksCompressed += 1
                        src += Blake3.blockLength
                        remaining -= Blake3.blockLength
                    }
                }

                let take = min(Blake3.blockLength - bufLen, remaining)
                withUnsafeMutableBytes(of: &buf) { raw in
                    _ = memcpy(raw.baseAddress! + bufLen, src, take)
                }
                bufLen += take
                src += take
                remaining -= take
            }
        }

        mutating func update(_ bytes: [UInt8]) {
            bytes.withUnsafeBytes { raw in
                if let base = raw.baseAddress, raw.count > 0 {
                    update(base, count: raw.count)
                }
            }
        }

        mutating func update(_ data: Data) {
            data.withUnsafeBytes { raw in
                if let base = raw.baseAddress, raw.count > 0 {
                    update(base, count: raw.count)
                }
            }
        }

        /// 返回前 8 字节（Restls MAC）或前 4 字节（Restls mask）时可直接用 finalizeCV8 零分配读取。
        func finalizeCV8() -> CV8 {
            var padded = buf
            if bufLen < Blake3.blockLength {
                withUnsafeMutableBytes(of: &padded) { raw in
                    _ = memset(raw.baseAddress! + bufLen, 0, Blake3.blockLength - bufLen)
                }
            }
            let blockWords = withUnsafeBytes(of: padded) { raw in
                Blake3.load16LE(raw.baseAddress!.assumingMemoryBound(to: UInt8.self))
            }
            let startFlag: UInt32 = blocksCompressed == 0 ? Blake3.chunkStart : 0
            var outInputCV = chunkCV
            var outBlock = blockWords
            var outCounter = chunkCounter
            var outLen = UInt32(bufLen)
            var outFlags = flags | startFlag | Blake3.chunkEnd

            var i = cvStack.count
            while i > 0 {
                i -= 1
                let rightCV = Blake3.compress8(
                    cv: outInputCV, m: outBlock, counter: outCounter,
                    blockLength: outLen, flags: outFlags
                )
                let left = cvStack[i]
                outInputCV = keyWords
                outBlock = (
                    left.0, left.1, left.2, left.3, left.4, left.5, left.6, left.7,
                    rightCV.0, rightCV.1, rightCV.2, rightCV.3,
                    rightCV.4, rightCV.5, rightCV.6, rightCV.7
                )
                outCounter = 0
                outLen = UInt32(Blake3.blockLength)
                outFlags = flags | Blake3.parentFlag
            }

            return Blake3.compress8(
                cv: outInputCV, m: outBlock, counter: 0,
                blockLength: outLen, flags: outFlags | Blake3.rootFlag
            )
        }

        func finalize32() -> [UInt8] {
            let r = finalizeCV8()
            var out = [UInt8](repeating: 0, count: 32)
            out.withUnsafeMutableBytes { raw in
                let p = raw.baseAddress!.assumingMemoryBound(to: UInt8.self)
                Blake3.storeLE(r.0, to: p, at: 0)
                Blake3.storeLE(r.1, to: p, at: 4)
                Blake3.storeLE(r.2, to: p, at: 8)
                Blake3.storeLE(r.3, to: p, at: 12)
                Blake3.storeLE(r.4, to: p, at: 16)
                Blake3.storeLE(r.5, to: p, at: 20)
                Blake3.storeLE(r.6, to: p, at: 24)
                Blake3.storeLE(r.7, to: p, at: 28)
            }
            return out
        }
    }

    // MARK: - 零分配压缩函数

    private typealias Block16 = (
        UInt32, UInt32, UInt32, UInt32, UInt32, UInt32, UInt32, UInt32,
        UInt32, UInt32, UInt32, UInt32, UInt32, UInt32, UInt32, UInt32
    )

    @inline(__always)
    private static func parentCV8(left: CV8, right: CV8, keyWords: CV8, flags: UInt32) -> CV8 {
        let m: Block16 = (
            left.0, left.1, left.2, left.3, left.4, left.5, left.6, left.7,
            right.0, right.1, right.2, right.3, right.4, right.5, right.6, right.7
        )
        return compress8(cv: keyWords, m: m, counter: 0,
                         blockLength: UInt32(blockLength), flags: flags | parentFlag)
    }

    @inline(__always)
    private static func rotr(_ x: UInt32, _ n: UInt32) -> UInt32 {
        (x >> n) | (x << (32 - n))
    }

    @inline(__always)
    private static func g(_ a: inout UInt32, _ b: inout UInt32,
                          _ c: inout UInt32, _ d: inout UInt32,
                          _ mx: UInt32, _ my: UInt32) {
        a = a &+ b &+ mx
        d = rotr(d ^ a, 16)
        c = c &+ d
        b = rotr(b ^ c, 12)
        a = a &+ b &+ my
        d = rotr(d ^ a, 8)
        c = c &+ d
        b = rotr(b ^ c, 7)
    }

    private static func compress8(cv: CV8, m inputM: Block16, counter: UInt64,
                                  blockLength: UInt32, flags: UInt32) -> CV8 {
        var v0 = cv.0, v1 = cv.1, v2 = cv.2, v3 = cv.3
        var v4 = cv.4, v5 = cv.5, v6 = cv.6, v7 = cv.7
        var v8 = iv0, v9 = iv1, v10 = iv2, v11 = iv3
        var v12 = UInt32(truncatingIfNeeded: counter)
        var v13 = UInt32(truncatingIfNeeded: counter >> 32)
        var v14 = blockLength
        var v15 = flags

        var m0 = inputM.0, m1 = inputM.1, m2 = inputM.2, m3 = inputM.3
        var m4 = inputM.4, m5 = inputM.5, m6 = inputM.6, m7 = inputM.7
        var m8 = inputM.8, m9 = inputM.9, m10 = inputM.10, m11 = inputM.11
        var m12 = inputM.12, m13 = inputM.13, m14 = inputM.14, m15 = inputM.15

        for round in 0..<7 {
            g(&v0, &v4, &v8, &v12, m0, m1)
            g(&v1, &v5, &v9, &v13, m2, m3)
            g(&v2, &v6, &v10, &v14, m4, m5)
            g(&v3, &v7, &v11, &v15, m6, m7)
            g(&v0, &v5, &v10, &v15, m8, m9)
            g(&v1, &v6, &v11, &v12, m10, m11)
            g(&v2, &v7, &v8, &v13, m12, m13)
            g(&v3, &v4, &v9, &v14, m14, m15)

            if round < 6 {
                // [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8]
                let n0 = m2, n1 = m6, n2 = m3, n3 = m10
                let n4 = m7, n5 = m0, n6 = m4, n7 = m13
                let n8 = m1, n9 = m11, n10 = m12, n11 = m5
                let n12 = m9, n13 = m14, n14 = m15, n15 = m8
                m0 = n0; m1 = n1; m2 = n2; m3 = n3
                m4 = n4; m5 = n5; m6 = n6; m7 = n7
                m8 = n8; m9 = n9; m10 = n10; m11 = n11
                m12 = n12; m13 = n13; m14 = n14; m15 = n15
            }
        }

        return (
            v0 ^ v8, v1 ^ v9, v2 ^ v10, v3 ^ v11,
            v4 ^ v12, v5 ^ v13, v6 ^ v14, v7 ^ v15
        )
    }

    // MARK: - 字节序

    @inline(__always)
    private static func loadLE(_ p: UnsafePointer<UInt8>, at o: Int) -> UInt32 {
        UInt32(p[o])
            | (UInt32(p[o + 1]) << 8)
            | (UInt32(p[o + 2]) << 16)
            | (UInt32(p[o + 3]) << 24)
    }

    @inline(__always)
    private static func load16LE(_ p: UnsafePointer<UInt8>) -> Block16 {
        (
            loadLE(p, at: 0), loadLE(p, at: 4), loadLE(p, at: 8), loadLE(p, at: 12),
            loadLE(p, at: 16), loadLE(p, at: 20), loadLE(p, at: 24), loadLE(p, at: 28),
            loadLE(p, at: 32), loadLE(p, at: 36), loadLE(p, at: 40), loadLE(p, at: 44),
            loadLE(p, at: 48), loadLE(p, at: 52), loadLE(p, at: 56), loadLE(p, at: 60)
        )
    }

    @inline(__always)
    private static func storeLE(_ w: UInt32, to p: UnsafeMutablePointer<UInt8>, at o: Int) {
        p[o] = UInt8(truncatingIfNeeded: w)
        p[o + 1] = UInt8(truncatingIfNeeded: w >> 8)
        p[o + 2] = UInt8(truncatingIfNeeded: w >> 16)
        p[o + 3] = UInt8(truncatingIfNeeded: w >> 24)
    }

    private static func words8(_ bytes: [UInt8]) -> CV8 {
        bytes.withUnsafeBytes { raw in
            let p = raw.baseAddress!.assumingMemoryBound(to: UInt8.self)
            return (
                loadLE(p, at: 0), loadLE(p, at: 4), loadLE(p, at: 8), loadLE(p, at: 12),
                loadLE(p, at: 16), loadLE(p, at: 20), loadLE(p, at: 24), loadLE(p, at: 28)
            )
        }
    }
}
