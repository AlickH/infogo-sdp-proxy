import Foundation

/// edwards25519 标量运算，只用于 Sudoku 的 64 字节拆分私钥：
///
///     split = r(32B LE) || k(32B LE)，均须是 canonical scalar（< L）
///     public = (r + k mod L) * G，输出 32 字节压缩点（y || sign(x)）
///
/// 与 `filippo.io/edwards25519` 的 `Scalar.SetCanonicalBytes` / `Scalar.Add` /
/// `Point.ScalarBaseMult` / `Point.Bytes` 语义一致。BoringSSL 的 Ed25519 API
/// 只接受标准 32 字节 seed 并做 SHA-512 钳位，无法用任意标量做基点乘，
/// 所以这里用 5×51 位域运算独立实现（约 4000 次域乘，单次 < 20ms）。
enum SudokuEd25519 {
    /// 曲线阶 L = 2^252 + 27742317777372353535851937790883648493
    static let order: [UInt64] = [
        0x5812631a5cf5d3ed, 0x14def9dea2f79cd6, 0, 0x1000000000000000,
    ]

    /// 有限域元素：x = v0 + v1·2^51 + … + v4·2^204，模 p = 2^255-19。
    struct Fe {
        var v0: UInt64
        var v1: UInt64
        var v2: UInt64
        var v3: UInt64
        var v4: UInt64
    }

    private static let mask: UInt64 = (1 << 51) - 1
    private static let mask128 = UInt128(mask)

    static let zero = Fe(v0: 0, v1: 0, v2: 0, v3: 0, v4: 0)
    static let one = Fe(v0: 1, v1: 0, v2: 0, v3: 0, v4: 0)
    static let two = Fe(v0: 2, v1: 0, v2: 0, v3: 0, v4: 0)

    // MARK: 域运算

    /// 进位并折叠 2^255 ≡ 19（弱归约；输出各 limb < 2^52）。
    private static func reduce(_ input: [UInt128]) -> Fe {
        var t = input
        for _ in 0..<3 {
            var carry: UInt128 = 0
            for i in 0..<5 {
                t[i] += carry
                carry = t[i] >> 51
                t[i] &= mask128
            }
            t[0] += carry * 19
        }
        var carry: UInt128 = 0
        for i in 0..<5 {
            t[i] += carry
            carry = t[i] >> 51
            t[i] &= mask128
        }
        t[0] += carry * 19
        return Fe(v0: UInt64(t[0]), v1: UInt64(t[1]), v2: UInt64(t[2]),
                  v3: UInt64(t[3]), v4: UInt64(t[4]))
    }

    static func add(_ a: Fe, _ b: Fe) -> Fe {
        reduce([
            UInt128(a.v0) + UInt128(b.v0),
            UInt128(a.v1) + UInt128(b.v1),
            UInt128(a.v2) + UInt128(b.v2),
            UInt128(a.v3) + UInt128(b.v3),
            UInt128(a.v4) + UInt128(b.v4),
        ])
    }

    static func sub(_ a: Fe, _ b: Fe) -> Fe {
        // 加 4p 保证非负；4p 的 limb = 4·(2^51-19), 4·(2^51-1), …
        reduce([
            UInt128(a.v0) + UInt128(4 * ((1 << 51) - 19)) - UInt128(b.v0),
            UInt128(a.v1) + UInt128(4 * ((1 << 51) - 1)) - UInt128(b.v1),
            UInt128(a.v2) + UInt128(4 * ((1 << 51) - 1)) - UInt128(b.v2),
            UInt128(a.v3) + UInt128(4 * ((1 << 51) - 1)) - UInt128(b.v3),
            UInt128(a.v4) + UInt128(4 * ((1 << 51) - 1)) - UInt128(b.v4),
        ])
    }

    static func mul(_ a: Fe, _ b: Fe) -> Fe {
        let a0 = UInt128(a.v0), a1 = UInt128(a.v1), a2 = UInt128(a.v2)
        let a3 = UInt128(a.v3), a4 = UInt128(a.v4)
        let b0 = UInt128(b.v0), b1 = UInt128(b.v1), b2 = UInt128(b.v2)
        let b3 = UInt128(b.v3), b4 = UInt128(b.v4)
        let b1_19 = b1 * 19, b2_19 = b2 * 19, b3_19 = b3 * 19, b4_19 = b4 * 19
        let c0 = a0 &* b0 &+ a1 &* b4_19 &+ a2 &* b3_19 &+ a3 &* b2_19 &+ a4 &* b1_19
        let c1 = a0 &* b1 &+ a1 &* b0 &+ a2 &* b4_19 &+ a3 &* b3_19 &+ a4 &* b2_19
        let c2 = a0 &* b2 &+ a1 &* b1 &+ a2 &* b0 &+ a3 &* b4_19 &+ a4 &* b3_19
        let c3 = a0 &* b3 &+ a1 &* b2 &+ a2 &* b1 &+ a3 &* b0 &+ a4 &* b4_19
        let c4 = a0 &* b4 &+ a1 &* b3 &+ a2 &* b2 &+ a3 &* b1 &+ a4 &* b0
        return reduce([c0, c1, c2, c3, c4])
    }

    static func square(_ a: Fe) -> Fe { mul(a, a) }

    private static func pow(_ base: Fe, exponent: [UInt8]) -> Fe {
        var result = one
        var started = false
        for byteIndex in stride(from: exponent.count - 1, through: 0, by: -1) {
            for bit in stride(from: 7, through: 0, by: -1) {
                let on = (exponent[byteIndex] >> UInt8(bit)) & 1 == 1
                if !started {
                    if on { result = base; started = true }
                    continue
                }
                result = square(result)
                if on { result = mul(result, base) }
            }
        }
        return started ? result : one
    }

    static func invert(_ a: Fe) -> Fe {
        // p - 2 = 2^255 - 21
        var exponent = [UInt8](repeating: 0xFF, count: 30)
        exponent.insert(0xEB, at: 0)
        exponent.append(0x7F)
        return pow(a, exponent: exponent)
    }

    // MARK: 编码

    private static func feFromLE32(_ bytes: [UInt8]) -> Fe {
        var words = [UInt64](repeating: 0, count: 4)
        for i in 0..<4 {
            var word: UInt64 = 0
            for j in 0..<8 { word |= UInt64(bytes[i * 8 + j]) << (8 * j) }
            words[i] = word
        }
        var limbs = [UInt64](repeating: 0, count: 5)
        for i in 0..<5 {
            let bit = i * 51
            let word = bit / 64
            let shift = bit % 64
            var value = words[word] >> UInt64(shift)
            if shift + 51 > 64 && word + 1 < 4 {
                value |= words[word + 1] << UInt64(64 - shift)
            }
            limbs[i] = value & mask
        }
        return Fe(v0: limbs[0], v1: limbs[1], v2: limbs[2], v3: limbs[3], v4: limbs[4])
    }

    private static func feToLE32(_ f: Fe) -> [UInt8] {
        // 完全归约到 [0, p)：用 ref10 的 q 抵消 2^255 ≡ 19。
        var t: [UInt128] = [
            UInt128(f.v0), UInt128(f.v1), UInt128(f.v2), UInt128(f.v3), UInt128(f.v4),
        ]
        var q = (t[0] + 19) >> 51
        q = (t[1] + q) >> 51
        q = (t[2] + q) >> 51
        q = (t[3] + q) >> 51
        q = (t[4] + q) >> 51
        t[0] += 19 * q
        var carry: UInt128 = 0
        for i in 0..<5 {
            t[i] += carry
            carry = t[i] >> 51
            t[i] &= mask128
        }
        var words = [UInt64](repeating: 0, count: 4)
        for i in 0..<5 {
            let bit = i * 51
            let word = bit / 64
            let shift = bit % 64
            let value = UInt64(t[i])
            words[word] |= value << UInt64(shift)
            if shift != 0 && shift + 51 > 64 && word + 1 < 4 {
                words[word + 1] |= value >> UInt64(64 - shift)
            }
        }
        var out = [UInt8](repeating: 0, count: 32)
        for i in 0..<4 {
            for j in 0..<8 { out[i * 8 + j] = UInt8((words[i] >> UInt64(8 * j)) & 0xFF) }
        }
        out[31] &= 0x7F
        return out
    }

    // MARK: 点运算（extended coordinates，a = -1）

    struct Point {
        var x: Fe
        var y: Fe
        var z: Fe
        var t: Fe
    }

    private static let twoD: Fe = feFromLE32(
        Array(sudokuHexData("59f1b226949bd6eb56b183829a14e00030d1f3eef2808e19e7fcdf56dcd90624")!))
    private static let basePoint: Point = {
        let x = feFromLE32(Array(sudokuHexData(
            "1ad5258f602d56c9b2a7259560c72c695cdcd6fd31e2a4c0fe536ecdd3366921")!))
        let y = feFromLE32(Array(sudokuHexData(
            "5866666666666666666666666666666666666666666666666666666666666666")!))
        return Point(x: x, y: y, z: one, t: mul(x, y))
    }()

    private static let identity = Point(x: zero, y: one, z: one, t: zero)

    static func pointAdd(_ p: Point, _ q: Point) -> Point {
        let a = mul(sub(p.y, p.x), sub(q.y, q.x))
        let b = mul(add(p.y, p.x), add(q.y, q.x))
        let c = mul(mul(p.t, twoD), q.t)
        let d = mul(mul(p.z, two), q.z)
        let e = sub(b, a)
        let f = sub(d, c)
        let g = add(d, c)
        let h = add(b, a)
        return Point(x: mul(e, f), y: mul(g, h), z: mul(f, g), t: mul(e, h))
    }

    static func pointDouble(_ p: Point) -> Point {
        let a = square(p.x)
        let b = square(p.y)
        let c = mul(two, square(p.z))
        let h = add(a, b)
        let e = sub(h, square(add(p.x, p.y)))
        let g = sub(a, b)
        let f = add(c, g)
        return Point(x: mul(e, f), y: mul(g, h), z: mul(f, g), t: mul(e, h))
    }

    static func scalarMultBase(_ scalar: [UInt8]) -> Point {
        var result = identity
        for bit in stride(from: 255, through: 0, by: -1) {
            result = pointDouble(result)
            if (scalar[bit / 8] >> UInt8(bit % 8)) & 1 == 1 {
                result = pointAdd(result, basePoint)
            }
        }
        return result
    }

    static func encode(_ p: Point) -> [UInt8] {
        let zInv = invert(p.z)
        let x = mul(p.x, zInv)
        let y = mul(p.y, zInv)
        var out = feToLE32(y)
        if feToLE32(x)[0] & 1 == 1 { out[31] |= 0x80 }
        return out
    }

    // MARK: 标量

    /// 32 字节小端是否 canonical（< L）。
    static func isCanonicalScalar(_ bytes: [UInt8]) -> Bool {
        var words = [UInt64](repeating: 0, count: 4)
        for i in 0..<4 {
            var word: UInt64 = 0
            for j in 0..<8 { word |= UInt64(bytes[i * 8 + j]) << (8 * j) }
            words[i] = word
        }
        for i in stride(from: 3, through: 0, by: -1) {
            if words[i] != order[i] { return words[i] < order[i] }
        }
        return false // == L 不合法
    }

    private static func scalarWords(_ bytes: [UInt8]) -> [UInt64] {
        var words = [UInt64](repeating: 0, count: 4)
        for i in 0..<4 {
            var word: UInt64 = 0
            for j in 0..<8 { word |= UInt64(bytes[i * 8 + j]) << (8 * j) }
            words[i] = word
        }
        return words
    }

    private static func wordsToBytes(_ words: [UInt64]) -> [UInt8] {
        var out = [UInt8](repeating: 0, count: 32)
        for i in 0..<4 {
            for j in 0..<8 { out[i * 8 + j] = UInt8((words[i] >> UInt64(8 * j)) & 0xFF) }
        }
        return out
    }

    /// (a + b) mod L；a、b 都是 canonical，和 < 2L，减一次 L 即可。
    static func addScalars(_ a: [UInt8], _ b: [UInt8]) -> [UInt8] {
        let aw = scalarWords(a)
        let bw = scalarWords(b)
        var sum = [UInt64](repeating: 0, count: 4)
        var carry: UInt64 = 0
        for i in 0..<4 {
            let (s1, o1) = aw[i].addingReportingOverflow(bw[i])
            let (s2, o2) = s1.addingReportingOverflow(carry)
            sum[i] = s2
            carry = (o1 ? 1 : 0) + (o2 ? 1 : 0)
        }
        var greaterOrEqual = carry != 0
        if !greaterOrEqual {
            greaterOrEqual = true
            for i in stride(from: 3, through: 0, by: -1) {
                if sum[i] != order[i] {
                    greaterOrEqual = sum[i] > order[i]
                    break
                }
            }
        }
        if greaterOrEqual {
            var borrow: UInt64 = 0
            for i in 0..<4 {
                let (d1, b1) = sum[i].subtractingReportingOverflow(order[i])
                let (d2, b2) = d1.subtractingReportingOverflow(borrow)
                sum[i] = d2
                borrow = (b1 ? 1 : 0) + (b2 ? 1 : 0)
            }
        }
        return wordsToBytes(sum)
    }

    private static let dConst: Fe = mul(twoD, invert(two))
    private static let sqrtM1: Fe = {
        // (p - 1) / 4 = 2^253 - 5
        var exp = [UInt8](repeating: 0xFF, count: 32)
        exp[0] = 0xFB
        exp[31] = 0x1F
        return pow(two, exponent: exp)
    }()
    private static let pMinus5Div8: [UInt8] = {
        // (p - 5) / 8 = 2^252 - 3
        var exp = [UInt8](repeating: 0xFF, count: 32)
        exp[0] = 0xFD
        exp[31] = 0x0F
        return exp
    }()

    /// 检查 32 字节是否是合法的 Ed25519 压缩点（等价于 edwards25519.Point.SetBytes）。
    static func isValidCompressedPoint(_ bytes: [UInt8]) -> Bool {
        guard bytes.count == 32 else { return false }
        let sign = (bytes[31] >> 7) & 1
        var yBytes = bytes
        yBytes[31] &= 0x7F
        // 检查 y < p = 2^255 - 19（规范编码）
        let isMaxHigh = yBytes[31] == 0x7F && yBytes[1..<31].allSatisfy { $0 == 0xFF }
        if isMaxHigh && yBytes[0] >= 0xED { return false }

        let y = feFromLE32(yBytes)
        let y2 = square(y)
        let u = sub(y2, one)
        let v = add(mul(dConst, y2), one)

        // 候选平方根 x = u * v^3 * (u * v^7)^((p - 5) / 8)
        let v2 = square(v)
        let v3 = mul(v2, v)
        let v7 = mul(square(v3), v)
        let uv7 = mul(u, v7)
        let uv3 = mul(u, v3)
        var x = mul(uv3, pow(uv7, exponent: pMinus5Div8))

        let check1 = feToLE32(sub(mul(v, square(x)), u))
        if check1.contains(where: { $0 != 0 }) {
            x = mul(x, sqrtM1)
            let check2 = feToLE32(sub(mul(v, square(x)), u))
            if check2.contains(where: { $0 != 0 }) {
                return false
            }
        }
        let xBytes = feToLE32(x)
        if xBytes.allSatisfy({ $0 == 0 }) && sign == 1 {
            return false
        }
        return true
    }

    /// 32 字节私钥标量（小端）→ 32 字节压缩公钥（hex）。
    static func publicKey(fromScalar bytes: [UInt8]) -> String? {
        guard bytes.count == 32 else { return nil }
        let point = scalarMultBase(bytes)
        return encode(point).map { String(format: "%02x", $0) }.joined()
    }

    // MARK: 对外

    /// 64 字节拆分私钥（hex）→ 32 字节压缩公钥（hex）。格式不合法返回 nil。
    static func publicKey(fromSplitKey key: String) -> String? {
        guard let bytes = sudokuHexData(key), bytes.count == 64 else { return nil }
        let r = Array(bytes[0..<32])
        let k = Array(bytes[32..<64])
        guard isCanonicalScalar(r), isCanonicalScalar(k) else { return nil }
        let sum = addScalars(r, k)
        let point = scalarMultBase(sum)
        return encode(point).map { String(format: "%02x", $0) }.joined()
    }

    /// 便宜校验（不做标量乘），供 supports()/配置校验使用。
    static func isValidSplitKey(_ key: String) -> Bool {
        guard let bytes = sudokuHexData(key), bytes.count == 64 else { return false }
        return isCanonicalScalar(Array(bytes[0..<32]))
            && isCanonicalScalar(Array(bytes[32..<64]))
    }
}
