import Foundation

/// 纯 Swift 密码学原语，替代原 `NativeCryptoC.c` / `NativeCryptoC.h`。
///
/// 供原生 WireGuard / Tailscale / ZeroTier 使用：
/// HChaCha20 / ChaCha20 / HSalsa20 / Salsa20 / Poly1305 / XSalsa20-Poly1305。

@inline(__always)
private func ncLoad32LE(_ p: UnsafePointer<UInt8>) -> UInt32 {
    UInt32(p[0])
        | (UInt32(p[1]) << 8)
        | (UInt32(p[2]) << 16)
        | (UInt32(p[3]) << 24)
}

@inline(__always)
private func ncStore32LE(_ p: UnsafeMutablePointer<UInt8>, _ v: UInt32) {
    p[0] = UInt8(truncatingIfNeeded: v)
    p[1] = UInt8(truncatingIfNeeded: v >> 8)
    p[2] = UInt8(truncatingIfNeeded: v >> 16)
    p[3] = UInt8(truncatingIfNeeded: v >> 24)
}

@inline(__always)
private func ncRotl32(_ v: UInt32, _ c: UInt32) -> UInt32 {
    (v << c) | (v >> (32 &- c))
}

// MARK: - ChaCha20 & HChaCha20

@inline(__always)
private func chachaQR(
    _ x: UnsafeMutablePointer<UInt32>,
    _ a: Int, _ b: Int, _ c: Int, _ d: Int
) {
    x[a] = x[a] &+ x[b]; x[d] = ncRotl32(x[d] ^ x[a], 16)
    x[c] = x[c] &+ x[d]; x[b] = ncRotl32(x[b] ^ x[c], 12)
    x[a] = x[a] &+ x[b]; x[d] = ncRotl32(x[d] ^ x[a], 8)
    x[c] = x[c] &+ x[d]; x[b] = ncRotl32(x[b] ^ x[c], 7)
}

@inline(__always)
private func chacha20CoreRounds(_ x: UnsafeMutablePointer<UInt32>) {
    for _ in 0..<10 {
        chachaQR(x, 0, 4, 8, 12)
        chachaQR(x, 1, 5, 9, 13)
        chachaQR(x, 2, 6, 10, 14)
        chachaQR(x, 3, 7, 11, 15)
        chachaQR(x, 0, 5, 10, 15)
        chachaQR(x, 1, 6, 11, 12)
        chachaQR(x, 2, 7, 8, 13)
        chachaQR(x, 3, 4, 9, 14)
    }
}

func native_hchacha20(
    _ key: UnsafePointer<UInt8>?,
    _ nonce16: UnsafePointer<UInt8>?,
    _ out32: UnsafeMutablePointer<UInt8>?
) {
    guard let key, let nonce16, let out32 else { return }
    withUnsafeTemporaryAllocation(of: UInt32.self, capacity: 16) { x in
        x[0] = 0x6170_7865
        x[1] = 0x3320_646e
        x[2] = 0x7962_2d32
        x[3] = 0x6b20_6574
        for i in 0..<8 {
            x[4 + i] = ncLoad32LE(key.advanced(by: i * 4))
        }
        for i in 0..<4 {
            x[12 + i] = ncLoad32LE(nonce16.advanced(by: i * 4))
        }
        chacha20CoreRounds(x.baseAddress!)
        for i in 0..<4 {
            ncStore32LE(out32.advanced(by: i * 4), x[i])
            ncStore32LE(out32.advanced(by: 16 + i * 4), x[12 + i])
        }
    }
}

func native_chacha20_xor(
    _ key: UnsafePointer<UInt8>?,
    _ nonce12: UnsafePointer<UInt8>?,
    _ counter: UInt32,
    _ inBuf: UnsafePointer<UInt8>?,
    _ outBuf: UnsafeMutablePointer<UInt8>?,
    _ len: Int
) {
    guard let key, let nonce12, let inBuf, let outBuf, len > 0 else { return }
    withUnsafeTemporaryAllocation(of: UInt32.self, capacity: 32) { buf in
        let state = buf.baseAddress!
        let x = state.advanced(by: 16)
        state[0] = 0x6170_7865
        state[1] = 0x3320_646e
        state[2] = 0x7962_2d32
        state[3] = 0x6b20_6574
        for i in 0..<8 {
            state[4 + i] = ncLoad32LE(key.advanced(by: i * 4))
        }
        state[12] = counter
        state[13] = ncLoad32LE(nonce12.advanced(by: 0))
        state[14] = ncLoad32LE(nonce12.advanced(by: 4))
        state[15] = ncLoad32LE(nonce12.advanced(by: 8))

        var off = 0
        while off < len {
            for i in 0..<16 { x[i] = state[i] }
            chacha20CoreRounds(x)
            let chunk = min(len - off, 64)
            var i = 0
            while i < chunk {
                let word = x[i >> 2] &+ state[i >> 2]
                outBuf[off + i] = inBuf[off + i]
                    ^ UInt8(truncatingIfNeeded: word >> ((i & 3) * 8))
                i += 1
            }
            state[12] = state[12] &+ 1
            off += chunk
        }
    }
}

// MARK: - Salsa20 & HSalsa20

@inline(__always)
private func salsaQR(
    _ x: UnsafeMutablePointer<UInt32>,
    _ y0: Int, _ y1: Int, _ y2: Int, _ y3: Int
) {
    x[y1] ^= ncRotl32(x[y0] &+ x[y3], 7)
    x[y2] ^= ncRotl32(x[y1] &+ x[y0], 9)
    x[y3] ^= ncRotl32(x[y2] &+ x[y1], 13)
    x[y0] ^= ncRotl32(x[y3] &+ x[y2], 18)
}

@inline(__always)
private func salsa20CoreRounds(_ x: UnsafeMutablePointer<UInt32>, _ rounds: Int) {
    let doubleRounds = rounds / 2
    for _ in 0..<doubleRounds {
        salsaQR(x, 0, 4, 8, 12)
        salsaQR(x, 5, 9, 13, 1)
        salsaQR(x, 10, 14, 2, 6)
        salsaQR(x, 15, 3, 7, 11)
        salsaQR(x, 0, 1, 2, 3)
        salsaQR(x, 5, 6, 7, 4)
        salsaQR(x, 10, 11, 8, 9)
        salsaQR(x, 15, 12, 13, 14)
    }
}

func native_hsalsa20(
    _ key: UnsafePointer<UInt8>?,
    _ nonce16: UnsafePointer<UInt8>?,
    _ out32: UnsafeMutablePointer<UInt8>?
) {
    guard let key, let nonce16, let out32 else { return }
    withUnsafeTemporaryAllocation(of: UInt32.self, capacity: 16) { x in
        x[0] = 0x6170_7865
        x[1] = ncLoad32LE(key.advanced(by: 0))
        x[2] = ncLoad32LE(key.advanced(by: 4))
        x[3] = ncLoad32LE(key.advanced(by: 8))
        x[4] = ncLoad32LE(key.advanced(by: 12))
        x[5] = 0x3320_646e
        x[6] = ncLoad32LE(nonce16.advanced(by: 0))
        x[7] = ncLoad32LE(nonce16.advanced(by: 4))
        x[8] = ncLoad32LE(nonce16.advanced(by: 8))
        x[9] = ncLoad32LE(nonce16.advanced(by: 12))
        x[10] = 0x7962_2d32
        x[11] = ncLoad32LE(key.advanced(by: 16))
        x[12] = ncLoad32LE(key.advanced(by: 20))
        x[13] = ncLoad32LE(key.advanced(by: 24))
        x[14] = ncLoad32LE(key.advanced(by: 28))
        x[15] = 0x6b20_6574
        salsa20CoreRounds(x.baseAddress!, 20)
        ncStore32LE(out32.advanced(by: 0), x[0])
        ncStore32LE(out32.advanced(by: 4), x[5])
        ncStore32LE(out32.advanced(by: 8), x[10])
        ncStore32LE(out32.advanced(by: 12), x[15])
        ncStore32LE(out32.advanced(by: 16), x[6])
        ncStore32LE(out32.advanced(by: 20), x[7])
        ncStore32LE(out32.advanced(by: 24), x[8])
        ncStore32LE(out32.advanced(by: 28), x[9])
    }
}

func native_salsa20_xor(
    _ key: UnsafePointer<UInt8>?,
    _ nonce8: UnsafePointer<UInt8>?,
    _ counter: UInt64,
    _ rounds: Int32,
    _ inBuf: UnsafePointer<UInt8>?,
    _ outBuf: UnsafeMutablePointer<UInt8>?,
    _ len: Int
) {
    guard let key, let nonce8, let inBuf, let outBuf, len > 0,
          rounds == 8 || rounds == 12 || rounds == 20 else { return }
    var ctr = counter
    withUnsafeTemporaryAllocation(of: UInt32.self, capacity: 32) { buf in
        let state = buf.baseAddress!
        let x = state.advanced(by: 16)
        state[0] = 0x6170_7865
        state[1] = ncLoad32LE(key.advanced(by: 0))
        state[2] = ncLoad32LE(key.advanced(by: 4))
        state[3] = ncLoad32LE(key.advanced(by: 8))
        state[4] = ncLoad32LE(key.advanced(by: 12))
        state[5] = 0x3320_646e
        state[6] = ncLoad32LE(nonce8.advanced(by: 0))
        state[7] = ncLoad32LE(nonce8.advanced(by: 4))
        state[8] = UInt32(truncatingIfNeeded: ctr)
        state[9] = UInt32(truncatingIfNeeded: ctr >> 32)
        state[10] = 0x7962_2d32
        state[11] = ncLoad32LE(key.advanced(by: 16))
        state[12] = ncLoad32LE(key.advanced(by: 20))
        state[13] = ncLoad32LE(key.advanced(by: 24))
        state[14] = ncLoad32LE(key.advanced(by: 28))
        state[15] = 0x6b20_6574

        var off = 0
        while off < len {
            for i in 0..<16 { x[i] = state[i] }
            salsa20CoreRounds(x, Int(rounds))
            let chunk = min(len - off, 64)
            var i = 0
            while i < chunk {
                let word = x[i >> 2] &+ state[i >> 2]
                outBuf[off + i] = inBuf[off + i]
                    ^ UInt8(truncatingIfNeeded: word >> ((i & 3) * 8))
                i += 1
            }
            ctr = ctr &+ 1
            state[8] = UInt32(truncatingIfNeeded: ctr)
            state[9] = UInt32(truncatingIfNeeded: ctr >> 32)
            off += chunk
        }
    }
}

// MARK: - Poly1305 (32-bit Donna, RFC 8439)

func native_poly1305_mac(
    _ key32: UnsafePointer<UInt8>?,
    _ msg: UnsafePointer<UInt8>?,
    _ len: Int,
    _ tag16: UnsafeMutablePointer<UInt8>?
) {
    guard let key32, let tag16 else { return }
    guard len >= 0, len == 0 || msg != nil else {
        memset(tag16, 0, 16)
        return
    }
    let r0 = ncLoad32LE(key32.advanced(by: 0)) & 0x3ff_ffff
    let r1 = (ncLoad32LE(key32.advanced(by: 3)) >> 2) & 0x3ff_ff03
    let r2 = (ncLoad32LE(key32.advanced(by: 6)) >> 4) & 0x3ff_c0ff
    let r3 = (ncLoad32LE(key32.advanced(by: 9)) >> 6) & 0x3f0_3fff
    let r4 = (ncLoad32LE(key32.advanced(by: 12)) >> 8) & 0x00f_ffff

    let s1 = r1 &* 5
    let s2 = r2 &* 5
    let s3 = r3 &* 5
    let s4 = r4 &* 5

    var h0: UInt32 = 0
    var h1: UInt32 = 0
    var h2: UInt32 = 0
    var h3: UInt32 = 0
    var h4: UInt32 = 0

    var rem = len
    var cur = msg
    withUnsafeTemporaryAllocation(of: UInt8.self, capacity: 16) { buf in
        let raw = buf.baseAddress!
        let base = UnsafePointer(raw)
        while rem > 0, let p = cur {
            let hibit: UInt32
            if rem >= 16 {
                _ = memcpy(raw, p, 16)
                hibit = 1 << 24
                cur = p.advanced(by: 16)
                rem -= 16
            } else {
                memset(raw, 0, 16)
                _ = memcpy(raw, p, rem)
                raw[rem] = 1
                hibit = 0
                cur = p.advanced(by: rem)
                rem = 0
            }

            h0 = h0 &+ (ncLoad32LE(base.advanced(by: 0)) & 0x3ff_ffff)
            h1 = h1 &+ ((ncLoad32LE(base.advanced(by: 3)) >> 2) & 0x3ff_ffff)
            h2 = h2 &+ ((ncLoad32LE(base.advanced(by: 6)) >> 4) & 0x3ff_ffff)
            h3 = h3 &+ ((ncLoad32LE(base.advanced(by: 9)) >> 6) & 0x3ff_ffff)
            h4 = h4 &+ ((ncLoad32LE(base.advanced(by: 12)) >> 8) | hibit)

            let d0 = UInt64(h0) &* UInt64(r0) &+ UInt64(h1) &* UInt64(s4) &+ UInt64(h2) &* UInt64(s3) &+ UInt64(h3) &* UInt64(s2) &+ UInt64(h4) &* UInt64(s1)
            var d1 = UInt64(h0) &* UInt64(r1) &+ UInt64(h1) &* UInt64(r0) &+ UInt64(h2) &* UInt64(s4) &+ UInt64(h3) &* UInt64(s3) &+ UInt64(h4) &* UInt64(s2)
            var d2 = UInt64(h0) &* UInt64(r2) &+ UInt64(h1) &* UInt64(r1) &+ UInt64(h2) &* UInt64(r0) &+ UInt64(h3) &* UInt64(s4) &+ UInt64(h4) &* UInt64(s3)
            var d3 = UInt64(h0) &* UInt64(r3) &+ UInt64(h1) &* UInt64(r2) &+ UInt64(h2) &* UInt64(r1) &+ UInt64(h3) &* UInt64(r0) &+ UInt64(h4) &* UInt64(s4)
            var d4 = UInt64(h0) &* UInt64(r4) &+ UInt64(h1) &* UInt64(r3) &+ UInt64(h2) &* UInt64(r2) &+ UInt64(h3) &* UInt64(r1) &+ UInt64(h4) &* UInt64(r0)

            var c: UInt32
            c = UInt32(truncatingIfNeeded: d0 >> 26); h0 = UInt32(truncatingIfNeeded: d0) & 0x3ff_ffff
            d1 = d1 &+ UInt64(c); c = UInt32(truncatingIfNeeded: d1 >> 26); h1 = UInt32(truncatingIfNeeded: d1) & 0x3ff_ffff
            d2 = d2 &+ UInt64(c); c = UInt32(truncatingIfNeeded: d2 >> 26); h2 = UInt32(truncatingIfNeeded: d2) & 0x3ff_ffff
            d3 = d3 &+ UInt64(c); c = UInt32(truncatingIfNeeded: d3 >> 26); h3 = UInt32(truncatingIfNeeded: d3) & 0x3ff_ffff
            d4 = d4 &+ UInt64(c); c = UInt32(truncatingIfNeeded: d4 >> 26); h4 = UInt32(truncatingIfNeeded: d4) & 0x3ff_ffff
            h0 = h0 &+ c &* 5; c = h0 >> 26; h0 &= 0x3ff_ffff
            h1 = h1 &+ c
        }
    }

    var c: UInt32
    c = h1 >> 26; h1 &= 0x3ff_ffff
    h2 = h2 &+ c; c = h2 >> 26; h2 &= 0x3ff_ffff
    h3 = h3 &+ c; c = h3 >> 26; h3 &= 0x3ff_ffff
    h4 = h4 &+ c; c = h4 >> 26; h4 &= 0x3ff_ffff
    h0 = h0 &+ c &* 5; c = h0 >> 26; h0 &= 0x3ff_ffff
    h1 = h1 &+ c

    var g0 = h0 &+ 5; c = g0 >> 26; g0 &= 0x3ff_ffff
    var g1 = h1 &+ c; c = g1 >> 26; g1 &= 0x3ff_ffff
    var g2 = h2 &+ c; c = g2 >> 26; g2 &= 0x3ff_ffff
    var g3 = h3 &+ c; c = g3 >> 26; g3 &= 0x3ff_ffff
    var g4 = (h4 &+ c) &- (1 << 26)

    var mask = (g4 >> 31) &- 1
    g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask
    mask = ~mask
    h0 = (h0 & mask) | g0
    h1 = (h1 & mask) | g1
    h2 = (h2 & mask) | g2
    h3 = (h3 & mask) | g3
    h4 = (h4 & mask) | g4

    h0 = (h0 | (h1 << 26))
    h1 = ((h1 >> 6) | (h2 << 20))
    h2 = ((h2 >> 12) | (h3 << 14))
    h3 = ((h3 >> 18) | (h4 << 8))

    var f: UInt64
    f = UInt64(h0) &+ UInt64(ncLoad32LE(key32.advanced(by: 16))); h0 = UInt32(truncatingIfNeeded: f)
    f = UInt64(h1) &+ UInt64(ncLoad32LE(key32.advanced(by: 20))) &+ (f >> 32); h1 = UInt32(truncatingIfNeeded: f)
    f = UInt64(h2) &+ UInt64(ncLoad32LE(key32.advanced(by: 24))) &+ (f >> 32); h2 = UInt32(truncatingIfNeeded: f)
    f = UInt64(h3) &+ UInt64(ncLoad32LE(key32.advanced(by: 28))) &+ (f >> 32); h3 = UInt32(truncatingIfNeeded: f)

    ncStore32LE(tag16.advanced(by: 0), h0)
    ncStore32LE(tag16.advanced(by: 4), h1)
    ncStore32LE(tag16.advanced(by: 8), h2)
    ncStore32LE(tag16.advanced(by: 12), h3)
}

func native_ct_equal16(
    _ a: UnsafePointer<UInt8>?,
    _ b: UnsafePointer<UInt8>?
) -> Int32 {
    guard let a, let b else { return 0 }
    var diff: UInt8 = 0
    for i in 0..<16 {
        diff |= a[i] ^ b[i]
    }
    return diff == 0 ? 1 : 0
}

// MARK: - NaCl secretbox (XSalsa20-Poly1305)

func native_xsalsa20poly1305_seal(
    _ key32: UnsafePointer<UInt8>?,
    _ nonce24: UnsafePointer<UInt8>?,
    _ plaintext: UnsafePointer<UInt8>?,
    _ len: Int,
    _ outBuf: UnsafeMutablePointer<UInt8>?
) {
    guard let outBuf else { return }
    guard len >= 0, len <= Int.max - 16 else { return }
    guard let key32, let nonce24, len == 0 || plaintext != nil else {
        memset(outBuf, 0, len + 16)
        return
    }
    var subkey = [UInt8](repeating: 0, count: 32)
    native_hsalsa20(key32, nonce24, &subkey)

    var firstIn = [UInt8](repeating: 0, count: 64)
    var firstOut = [UInt8](repeating: 0, count: 64)
    let firstChunk = min(len, 32)
    if firstChunk > 0, let plaintext {
        firstIn.withUnsafeMutableBufferPointer { bp in
            _ = memcpy(bp.baseAddress!.advanced(by: 32), plaintext, firstChunk)
        }
    }
    native_salsa20_xor(subkey, nonce24.advanced(by: 16), 0, 20, firstIn, &firstOut, 64)

    if firstChunk > 0 {
        firstOut.withUnsafeBufferPointer { bp in
            _ = memcpy(outBuf.advanced(by: 16), bp.baseAddress!.advanced(by: 32), firstChunk)
        }
    }
    if len > 32, let plaintext {
        native_salsa20_xor(
            subkey,
            nonce24.advanced(by: 16),
            1,
            20,
            plaintext.advanced(by: 32),
            outBuf.advanced(by: 16 + 32),
            len - 32
        )
    }

    native_poly1305_mac(firstOut, outBuf.advanced(by: 16), len, outBuf)
}

func native_xsalsa20poly1305_open(
    _ key32: UnsafePointer<UInt8>?,
    _ nonce24: UnsafePointer<UInt8>?,
    _ inBuf: UnsafePointer<UInt8>?,
    _ inLen: Int,
    _ outBuf: UnsafeMutablePointer<UInt8>?
) -> Int32 {
    guard let key32, let nonce24, let inBuf, let outBuf, inLen >= 16 else { return 0 }
    let ctLen = inLen - 16

    var subkey = [UInt8](repeating: 0, count: 32)
    native_hsalsa20(key32, nonce24, &subkey)

    var firstIn = [UInt8](repeating: 0, count: 64)
    var firstOut = [UInt8](repeating: 0, count: 64)
    let firstChunk = min(ctLen, 32)
    if firstChunk > 0 {
        firstIn.withUnsafeMutableBufferPointer { bp in
            _ = memcpy(bp.baseAddress!.advanced(by: 32), inBuf.advanced(by: 16), firstChunk)
        }
    }
    native_salsa20_xor(subkey, nonce24.advanced(by: 16), 0, 20, firstIn, &firstOut, 64)

    var expectedTag = [UInt8](repeating: 0, count: 16)
    native_poly1305_mac(firstOut, inBuf.advanced(by: 16), ctLen, &expectedTag)
    if native_ct_equal16(expectedTag, inBuf) == 0 {
        return 0
    }

    if firstChunk > 0 {
        firstOut.withUnsafeBufferPointer { bp in
            _ = memcpy(outBuf, bp.baseAddress!.advanced(by: 32), firstChunk)
        }
    }
    if ctLen > 32 {
        native_salsa20_xor(
            subkey,
            nonce24.advanced(by: 16),
            1,
            20,
            inBuf.advanced(by: 16 + 32),
            outBuf.advanced(by: 32),
            ctLen - 32
        )
    }
    return 1
}
