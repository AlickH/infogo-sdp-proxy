import Foundation

/// Snell 的密钥派生：BLAKE2b + Argon2id。
///
/// 为什么不直接用 CryptoKit：它没有 Argon2，也没有 BLAKE2b。Snell 的
/// KDF 是固定的 `Argon2id(PSK, salt, t=3, m=8 KiB, p=1, out=32)`，参数很小，
/// 用纯 Swift 实现一次、按 RFC 9106 与 Go 的 `x/crypto/argon2` 逐字节对齐
/// 就足够；不引入第三方二进制库。
///
/// 这里的实现只覆盖 p=1（Snell 的固定参数）。p>1 的并行填充不在需求内，
/// 传入会明确报错，不做静默退化。
enum SnellCryptoError: LocalizedError {
    case argon2(String)

    var errorDescription: String? {
        switch self {
        case .argon2(let message): return "Argon2id: \(message)"
        }
    }
}

// MARK: - BLAKE2b

/// RFC 7693 BLAKE2b（无 key、可变输出长度 1...64）。
enum SnellBlake2b {
    private static let iv: [UInt64] = [
        0x6a09e667f3bcc908, 0xbb67ae8584caa73b,
        0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
        0x510e527fade682d1, 0x9b05688c2b3e6c1f,
        0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
    ]

    private static let sigma: [[Int]] = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
        [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
        [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
        [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
        [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
        [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
        [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
        [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
        [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    ]

    static func hash(_ input: [UInt8], digestLength: Int) -> [UInt8] {
        precondition(digestLength >= 1 && digestLength <= 64)
        var h = iv
        h[0] ^= 0x0101_0000 ^ UInt64(digestLength)

        var offset = 0
        var counter: UInt64 = 0
        // 除最后一个块外都需要压缩；输入长度正好是 128 的倍数时，最后
        // 一个完整块就是终块（不能再补一个空块）。
        while input.count - offset > 128 {
            counter += 128
            compress(&h, input, offset, counter: counter, last: false)
            offset += 128
        }
        let remaining = input.count - offset
        var lastBlock = [UInt8](repeating: 0, count: 128)
        if remaining > 0 {
            lastBlock.replaceSubrange(0..<remaining, with: input[offset..<input.count])
        }
        counter += UInt64(remaining)
        lastBlock.withUnsafeBufferPointer { buffer in
            compress(&h, buffer, 0, counter: counter, last: true)
        }

        var out = [UInt8]()
        out.reserveCapacity(digestLength)
        for word in h {
            var little = word.littleEndian
            withUnsafeBytes(of: &little) { out.append(contentsOf: $0) }
            if out.count >= digestLength { break }
        }
        return Array(out.prefix(digestLength))
    }

    private static func compress(_ h: inout [UInt64], _ block: [UInt8],
                                 _ offset: Int, counter: UInt64, last: Bool) {
        block.withUnsafeBufferPointer { buffer in
            compress(&h, buffer, offset, counter: counter, last: last)
        }
    }

    private static func compress(_ h: inout [UInt64],
                                 _ block: UnsafeBufferPointer<UInt8>,
                                 _ offset: Int, counter: UInt64, last: Bool) {
        var m = [UInt64](repeating: 0, count: 16)
        for i in 0..<16 {
            var word: UInt64 = 0
            for j in 0..<8 {
                word |= UInt64(block[offset + i * 8 + j]) << (8 * UInt64(j))
            }
            m[i] = word
        }
        var v = h + iv
        v[12] ^= counter
        v[13] ^= 0
        if last { v[14] ^= 0xFFFF_FFFF_FFFF_FFFF }

        for round in 0..<12 {
            let s = sigma[round]
            mix(&v, 0, 4, 8, 12, m[s[0]], m[s[1]])
            mix(&v, 1, 5, 9, 13, m[s[2]], m[s[3]])
            mix(&v, 2, 6, 10, 14, m[s[4]], m[s[5]])
            mix(&v, 3, 7, 11, 15, m[s[6]], m[s[7]])
            mix(&v, 0, 5, 10, 15, m[s[8]], m[s[9]])
            mix(&v, 1, 6, 11, 12, m[s[10]], m[s[11]])
            mix(&v, 2, 7, 8, 13, m[s[12]], m[s[13]])
            mix(&v, 3, 4, 9, 14, m[s[14]], m[s[15]])
        }
        for i in 0..<8 { h[i] ^= v[i] ^ v[i + 8] }
    }

    private static func mix(_ v: inout [UInt64], _ a: Int, _ b: Int,
                            _ c: Int, _ d: Int, _ x: UInt64, _ y: UInt64) {
        v[a] = v[a] &+ v[b] &+ x
        v[d] = rotr(v[d] ^ v[a], 32)
        v[c] = v[c] &+ v[d]
        v[b] = rotr(v[b] ^ v[c], 24)
        v[a] = v[a] &+ v[b] &+ y
        v[d] = rotr(v[d] ^ v[a], 16)
        v[c] = v[c] &+ v[d]
        v[b] = rotr(v[b] ^ v[c], 63)
    }

    private static func rotr(_ x: UInt64, _ n: UInt64) -> UInt64 {
        (x >> n) | (x << (64 - n))
    }
}

// MARK: - Argon2id

enum SnellArgon2id {
    private static let blockWords = 128
    private static let syncPoints = 4
    private static let argon2idMode: UInt64 = 2
    private static let version: UInt64 = 0x13

    /// 与 Go `argon2.IDKey(password, salt, iterations, memoryKiB, parallelism, length)` 对齐。
    static func derive(password: [UInt8], salt: [UInt8],
                       iterations: UInt32, memoryKiB: UInt32,
                       parallelism: UInt32, length: Int) throws -> [UInt8] {
        guard iterations >= 1 else { throw SnellCryptoError.argon2("iterations 必须 >= 1") }
        guard parallelism == 1 else {
            throw SnellCryptoError.argon2("只实现了 p=1，收到 p=\(parallelism)")
        }
        guard length > 0 else { throw SnellCryptoError.argon2("输出长度必须 > 0") }

        // Go: memory = memory / (4p) * (4p)，最小 8p。
        var memory = memoryKiB
        let unit = UInt32(syncPoints) * parallelism
        memory = memory / unit * unit
        if memory < 2 * unit { memory = 2 * unit }
        let lanes = Int(memory / parallelism)
        let segments = lanes / syncPoints
        precondition(segments >= 2)

        let h0 = initialHash(password: password, salt: salt,
                             iterations: iterations, memoryKiB: memoryKiB,
                             parallelism: parallelism, length: UInt32(length))

        var blocks = [[UInt64]](repeating: [UInt64](repeating: 0, count: blockWords),
                                count: Int(memory))
        initializeBlocks(&blocks, h0: h0, lanes: lanes,
                         parallelism: Int(parallelism))

        for pass in 0..<Int(iterations) {
            for slice in 0..<syncPoints {
                for lane in 0..<Int(parallelism) {
                    try processSegment(&blocks, pass: pass, slice: slice,
                                       lane: lane, lanes: lanes, segments: segments,
                                       memory: Int(memory), iterations: Int(iterations))
                }
            }
        }

        // 每条 lane 最后一个块 XOR（p=1 时就是最后一个块）。
        var final = blocks[Int(memory) - 1]
        if parallelism > 1 {
            for lane in 0..<(Int(parallelism) - 1) {
                let index = lane * lanes + lanes - 1
                for i in 0..<blockWords { final[i] ^= blocks[index][i] }
            }
        }
        var serialized = [UInt8]()
        serialized.reserveCapacity(1024)
        for word in final {
            var little = word.littleEndian
            withUnsafeBytes(of: &little) { serialized.append(contentsOf: $0) }
        }
        return hPrime(serialized, outLength: length)
    }

    private static func initialHash(password: [UInt8], salt: [UInt8],
                                    iterations: UInt32, memoryKiB: UInt32,
                                    parallelism: UInt32,
                                    length: UInt32) -> [UInt8] {
        var input = [UInt8]()
        func put32(_ v: UInt32) {
            input.append(UInt8(v & 0xff))
            input.append(UInt8((v >> 8) & 0xff))
            input.append(UInt8((v >> 16) & 0xff))
            input.append(UInt8((v >> 24) & 0xff))
        }
        put32(parallelism)
        put32(length)
        put32(memoryKiB)
        put32(iterations)
        put32(UInt32(version))
        put32(UInt32(argon2idMode))
        put32(UInt32(password.count)); input.append(contentsOf: password)
        put32(UInt32(salt.count)); input.append(contentsOf: salt)
        put32(0)  // secret
        put32(0)  // associated data
        return SnellBlake2b.hash(input, digestLength: 64)
    }

    private static func initializeBlocks(_ blocks: inout [[UInt64]], h0: [UInt8],
                                         lanes: Int, parallelism: Int) {
        for lane in 0..<parallelism {
            let base = lane * lanes
            for index in 0..<2 {
                var h = h0
                let i = UInt32(index).littleEndian
                withUnsafeBytes(of: i) { h.append(contentsOf: $0) }
                let l = UInt32(lane).littleEndian
                withUnsafeBytes(of: l) { h.append(contentsOf: $0) }
                let bytes = hPrime(h, outLength: 1024)
                var block = [UInt64](repeating: 0, count: blockWords)
                for word in 0..<blockWords {
                    var value: UInt64 = 0
                    for j in 0..<8 {
                        value |= UInt64(bytes[word * 8 + j]) << (8 * UInt64(j))
                    }
                    block[word] = value
                }
                blocks[base + index] = block
            }
        }
    }

    private static func processSegment(_ blocks: inout [[UInt64]], pass: Int,
                                       slice: Int, lane: Int, lanes: Int,
                                       segments: Int, memory: Int,
                                       iterations: Int) throws {
        var addresses = [UInt64](repeating: 0, count: blockWords)
        var inputBlock = [UInt64](repeating: 0, count: blockWords)
        let zero = [UInt64](repeating: 0, count: blockWords)
        let dataIndependent = pass == 0 && slice < syncPoints / 2
        if dataIndependent {
            inputBlock[0] = UInt64(pass)
            inputBlock[1] = UInt64(lane)
            inputBlock[2] = UInt64(slice)
            inputBlock[3] = UInt64(memory)
            inputBlock[4] = UInt64(iterations)
            inputBlock[5] = argon2idMode
        }

        var index = 0
        if pass == 0 && slice == 0 {
            index = 2
            if dataIndependent {
                inputBlock[6] += 1
                compressBlock(&addresses, inputBlock, zero, xor: false)
                compressBlock(&addresses, addresses, zero, xor: false)
            }
        }
        let laneStart = lane * lanes
        let segmentStart = laneStart + slice * segments
        while index < segments {
            let offset = segmentStart + index
            var previous = offset - 1
            if index == 0 && slice == 0 { previous += lanes }

            let random: UInt64
            if dataIndependent {
                if index % blockWords == 0 {
                    inputBlock[6] += 1
                    compressBlock(&addresses, inputBlock, zero, xor: false)
                    compressBlock(&addresses, addresses, zero, xor: false)
                }
                random = addresses[index % blockWords]
            } else {
                random = blocks[previous][0]
            }

            let reference = indexAlpha(random: random, lanes: lanes,
                                       segments: segments, pass: pass,
                                       slice: slice, lane: lane, index: index)
            compressBlock(&blocks[offset], blocks[previous], blocks[reference], xor: true)
            index += 1
        }
    }

    /// Go 的 indexAlpha + phi（p=1 时 lane 必然相等）。
    private static func indexAlpha(random: UInt64, lanes: Int, segments: Int,
                                   pass: Int, slice: Int, lane: Int,
                                   index: Int) -> Int {
        var m: UInt64
        var s: UInt64
        if pass == 0 {
            m = UInt64(slice * segments)
            s = 0
            m += UInt64(index)
        } else {
            // Go：m = 3*segments；同一 lane 再加 index。s 是下一次
            // 同步点开始的块号。
            m = UInt64(3 * segments) + UInt64(index)
            s = UInt64(((slice + 1) % syncPoints) * segments)
        }
        // p=1 时 lane 恒等于 refLane，Go 的 `index==0 || lane==refLane`
        // 条件恒成立，必须无条件减一。
        m -= 1
        // refLane 在 p=1 时只能是 0；phi 的 lane*lanes 项为 0。
        var p = random & 0xFFFF_FFFF
        p = (p &* p) >> 32
        p = (p &* m) >> 32
        return Int((s &+ m &- (p &+ 1)) % UInt64(lanes))
    }

    /// Argon2 的 G(X, Y)：`out ^= X ^ Y ^ P(X ^ Y)`（xor=false 时直接赋值）。
    private static func compressBlock(_ out: inout [UInt64],
                                      _ x: [UInt64], _ y: [UInt64],
                                      xor: Bool) {
        var t = [UInt64](repeating: 0, count: blockWords)
        for i in 0..<blockWords { t[i] = x[i] ^ y[i] }

        var i = 0
        while i < blockWords {
            blamkaRound(&t, i + 0, i + 1, i + 2, i + 3,
                        i + 4, i + 5, i + 6, i + 7,
                        i + 8, i + 9, i + 10, i + 11,
                        i + 12, i + 13, i + 14, i + 15)
            i += 16
        }
        i = 0
        while i < blockWords / 8 {
            blamkaRound(&t, i, i + 1, 16 + i, 16 + i + 1,
                        32 + i, 32 + i + 1, 48 + i, 48 + i + 1,
                        64 + i, 64 + i + 1, 80 + i, 80 + i + 1,
                        96 + i, 96 + i + 1, 112 + i, 112 + i + 1)
            i += 2
        }
        if xor {
            for k in 0..<blockWords { out[k] ^= x[k] ^ y[k] ^ t[k] }
        } else {
            for k in 0..<blockWords { out[k] = x[k] ^ y[k] ^ t[k] }
        }
    }

    private static func f(_ a: UInt64, _ b: UInt64) -> UInt64 {
        // BlaMka：a + b + 2 * low32(a) * low32(b)
        a &+ b &+ 2 &* (a & 0xFFFF_FFFF) &* (b & 0xFFFF_FFFF)
    }

    private static func blamkaRound(_ v: inout [UInt64],
                                    _ i0: Int, _ i1: Int, _ i2: Int, _ i3: Int,
                                    _ i4: Int, _ i5: Int, _ i6: Int, _ i7: Int,
                                    _ i8: Int, _ i9: Int, _ i10: Int, _ i11: Int,
                                    _ i12: Int, _ i13: Int, _ i14: Int, _ i15: Int) {
        func g(_ a: Int, _ b: Int, _ c: Int, _ d: Int) {
            v[a] = f(v[a], v[b])
            v[d] = rotr(v[d] ^ v[a], 32)
            v[c] = f(v[c], v[d])
            v[b] = rotr(v[b] ^ v[c], 24)
            v[a] = f(v[a], v[b])
            v[d] = rotr(v[d] ^ v[a], 16)
            v[c] = f(v[c], v[d])
            v[b] = rotr(v[b] ^ v[c], 63)
        }
        g(i0, i4, i8, i12)
        g(i1, i5, i9, i13)
        g(i2, i6, i10, i14)
        g(i3, i7, i11, i15)
        g(i0, i5, i10, i15)
        g(i1, i6, i11, i12)
        g(i2, i7, i8, i13)
        g(i3, i4, i9, i14)
    }

    private static func rotr(_ x: UInt64, _ n: UInt64) -> UInt64 {
        (x >> n) | (x << (64 - n))
    }

    /// Argon2 的 H'（Go `blake2bHash`）。
    private static func hPrime(_ input: [UInt8], outLength: Int) -> [UInt8] {
        var withLength = [UInt8]()
        let length = UInt32(outLength).littleEndian
        withUnsafeBytes(of: length) { withLength.append(contentsOf: $0) }
        withLength.append(contentsOf: input)

        if outLength <= 64 {
            return SnellBlake2b.hash(withLength, digestLength: outLength)
        }

        // 与 Go argon2 的 blake2bHash 完全一致：先输出 V1 的前 32 字节；
        // 只要剩余不足 64 字节就继续 V_{i+1} = H(V_i)，每次取 32 字节；
        // 最后一块用剩余长度作为 Blake2b 输出长度。
        var out = [UInt8]()
        out.reserveCapacity(outLength)
        var value = SnellBlake2b.hash(withLength, digestLength: 64)
        out.append(contentsOf: value.prefix(32))
        while outLength - out.count > 64 {
            value = SnellBlake2b.hash(value, digestLength: 64)
            out.append(contentsOf: value.prefix(32))
        }
        let remaining = outLength - out.count
        value = SnellBlake2b.hash(value, digestLength: remaining)
        out.append(contentsOf: value)
        return out
    }
}

/// 小端计数器自增（AEAD nonce / Snell 的 nonce 规则）。
@inline(__always)
func snellIncrementNonce(_ nonce: inout [UInt8]) {
    for i in 0..<nonce.count {
        nonce[i] = nonce[i] &+ 1
        if nonce[i] != 0 { return }
    }
}
