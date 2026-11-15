import Foundation
import CryptoKit
import Network

/// SDP 原生拨号器：直接和 SDP 网关建 TLS + SOCKS5 + auth + CONNECT 流。
///
/// 这是把 SDP 当成普通 stream 节点，而不是再用 hev/L3 的 SDPEngine：
/// 一个进程只能跑一份 hev（lwIP），SDPEngine 和流式引擎同时起会失败。
final class SDPDialer: ProxyDialer, @unchecked Sendable {
    static var types: [String] { ["sdp"] }

    private let gateway: String
    private let serverName: String
    private let token: String
    private let store = RuleStore()

    init(name: String, config: [String: String],
         maps: [String: [String: String]] = [:]) {
        let runtime = (SharedStore.readConfig()?["sdp"] as? [String: Any]) ?? [:]
        let gateways = (runtime["gateways"] as? [String]) ?? []
        let configured = (config["gateway"] ?? "").trimmingCharacters(in: .whitespaces)
        self.gateway = configured.isEmpty ? (gateways.first ?? "") : configured
        self.serverName = config["serverName"]
            ?? (runtime["serverName"] as? String)
            ?? "sdp.cscec5b.com.cn"
        self.token = config["token"] ?? (runtime["token"] as? String) ?? ""
        if let arr = runtime["rules"] as? [[String: Any]] {
            let parsed = arr.compactMap { d -> Rule? in
                func text(_ v: Any?) -> String {
                    if let s = v as? String { return s }
                    if let n = v as? NSNumber { return n.stringValue }
                    return ""
                }
                let p = text(d["pattern"])
                let resid = text(d["resid"])
                guard !p.isEmpty, !resid.isEmpty else { return nil }
                return Rule(pattern: p, resid: resid, ports: text(d["ports"]))
            }
            store.replacePolicy(parsed)
            SDPDialerLog.log("sdp rules=\(parsed.count)")
        }
    }

    static func supports(config: [String: String],
                         maps: [String: [String: String]] = [:]) -> Bool {
        !(config["token"] ?? "").isEmpty || (SharedStore.readConfig()?["sdp"] as? [String: Any]) != nil
    }

    func connect(host: String, port: UInt16,
                 queue: DispatchQueue,
                 completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        Task {
            do {
                let resid = store.resid(host: host, port: port)
                let liveToken = SharedToken.read() ?? token
                guard !gateway.isEmpty, !liveToken.isEmpty, !resid.isEmpty else {
                    throw DialerError.badConfig("sdp 无可用路由 resid=\(resid)")
                }
                let tunnel = try await Gateway.dial(
                    gateway: gateway, serverName: serverName,
                    token: liveToken, host: host, port: port, resid: resid)
                SDPDialerLog.log("sdp tunnel ok \(host):\(port) resid=\(resid)")
                let stream = SDPTunnelStream(tunnel: tunnel, queue: queue)
                queue.async { completion(.success(stream)) }
            } catch {
                SDPDialerLog.log("sdp fail \(host):\(port) err=\(error)")
                queue.async { completion(.failure(DialerError.transport("sdp: \(error)"))) }
            }
        }
    }
}

enum SDPDialerLog {
    static func log(_ s: String) { Diag.log("sdp", s) }
}

/// 把 Gateway.dial 得到的 Tunnel 适配成 ProxyStream。
final class SDPTunnelStream: ProxyStream, @unchecked Sendable {
    private let tunnel: Tunnel
    private let queue: DispatchQueue
    var onFailure: ((Error) -> Void)?

    init(tunnel: Tunnel, queue: DispatchQueue) {
        self.tunnel = tunnel
        self.queue = queue
    }

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        nonisolated(unsafe) let cb = completion
        let tunnel = self.tunnel
        let queue = self.queue
        Task {
            do {
                try await tunnel.send(data)
                queue.async { cb(nil) }
            } catch {
                queue.async { cb(error) }
            }
        }
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        nonisolated(unsafe) let cb = completion
        let tunnel = self.tunnel
        let queue = self.queue
        Task {
            do {
                let data = try await tunnel.receive(max: maximumLength)
                queue.async { cb(data, data == nil, nil) }
            } catch {
                queue.async { cb(nil, true, error) }
            }
        }
    }

    func finishSend() {
        nonisolated(unsafe) let conn = tunnel.conn
        conn.send(content: Data(), isComplete: true,
                  completion: .contentProcessed { _ in })
    }

    func cancel() {
        tunnel.cancel()
    }
}

// MARK: - Go math/rand 兼容生成器（sudoku 的 288 网格洗牌依赖它）

private let sudokuGoRandInt32Max: Int64 = 2_147_483_647

// RNG 常量由 /tmp 脚本从 Go 标准库生成，见文件末尾。

struct SudokuGoRand {
    private var vec = [Int64](repeating: 0, count: 607)
    private var tap = 0
    private var feed = 0

    init(seed: Int64) {
        tap = 0
        feed = 607 - 273
        var s = seed % sudokuGoRandInt32Max
        if s < 0 { s += sudokuGoRandInt32Max }
        if s == 0 { s = 89_482_311 }
        var x = Int32(truncatingIfNeeded: s)
        for i in -20..<607 {
            x = Self.seedrand(x)
            if i >= 0 {
                var u = Int64(x) << 40
                x = Self.seedrand(x)
                u ^= Int64(x) << 20
                x = Self.seedrand(x)
                u ^= Int64(x)
                u ^= sudokuGoRandCooked[i]
                vec[i] = u
            }
        }
    }

    private static func seedrand(_ x0: Int32) -> Int32 {
        let a: Int64 = 48_271, q: Int64 = 44_488, r: Int64 = 3_399
        let x = Int64(x0)
        let hi = x / q
        let lo = x % q
        var v = a * lo - r * hi
        if v < 0 { v += sudokuGoRandInt32Max }
        return Int32(truncatingIfNeeded: v)
    }

    mutating func uint64() -> UInt64 {
        tap -= 1
        if tap < 0 { tap += 607 }
        feed -= 1
        if feed < 0 { feed += 607 }
        let x = vec[feed] &+ vec[tap]
        vec[feed] = x
        return UInt64(bitPattern: x)
    }

    mutating func int63() -> Int64 {
        Int64(bitPattern: uint64() & 0x7fff_ffff_ffff_ffff)
    }

    mutating func int31() -> Int32 {
        Int32(truncatingIfNeeded: int63() >> 32)
    }

    mutating func uint32() -> UInt32 {
        UInt32(truncatingIfNeeded: int63() >> 31)
    }

    mutating func int31n(_ n: Int32) -> Int32 {
        var v = uint32()
        var prod = UInt64(v) * UInt64(n)
        var low = UInt32(truncatingIfNeeded: prod)
        if low < UInt32(n) {
            let threshold = UInt32(bitPattern: -n) % UInt32(n)
            while low < threshold {
                v = uint32()
                prod = UInt64(v) * UInt64(n)
                low = UInt32(truncatingIfNeeded: prod)
            }
        }
        return Int32(prod >> 32)
    }

    mutating func shuffle<T>(_ a: inout [T]) {
        var i = a.count - 1
        while i > 0 {
            let j = Int(int31n(Int32(i + 1)))
            a.swapAt(i, j)
            i -= 1
        }
    }
}

// MARK: - sudoku 的 wyrand（每条连接自己的 RNG）

struct SudokuWY {
    var state: UInt64

    init(seed: UInt64) { state = seed }

    static func seeded() -> SudokuWY {
        var bytes = [UInt8](repeating: 0, count: 8)
        for i in 0..<8 { bytes[i] = UInt8.random(in: .min ... .max) }
        var v: UInt64 = 0
        for b in bytes { v = (v << 8) | UInt64(b) }
        return SudokuWY(seed: v)
    }

    mutating func next() -> UInt64 {
        state &+= 0xa076_1d64_78bd_642f
        let (hi, lo) = state.multipliedFullWidth(by: state ^ 0xe703_7ed1_a0b4_28db)
        return hi ^ lo
    }

    mutating func uint32() -> UInt32 {
        UInt32(truncatingIfNeeded: next() >> 32)
    }

    mutating func intn(_ n: Int) -> Int {
        Int((UInt64(uint32()) * UInt64(n)) >> 32)
    }
}

// MARK: - 布局

struct SudokuLayout {
    let name: String
    let padMarker: UInt8
    let paddingPool: [UInt8]

    var hintIdx = [UInt8](repeating: 0x80, count: 256)
    var encodeHint = [[UInt8]](repeating: [UInt8](repeating: 0, count: 16), count: 4)
    var encodeGroup = [UInt8](repeating: 0, count: 64)
    var decodeGroup = [UInt8](repeating: 0xff, count: 256)

    static let poisonHint: UInt8 = 64
    static let notHint: UInt8 = 0x80

    mutating func indexHints(aliases: [UInt8]) {
        for i in 0..<256 { hintIdx[i] = Self.notHint }
        for b in aliases { hintIdx[Int(b)] = Self.poisonHint }
        for val in 0..<4 {
            for pos in 0..<16 {
                hintIdx[Int(encodeHint[val][pos])] = UInt8((pos << 2) | val)
            }
        }
    }

    func hintByte(val: UInt8, pos: UInt8) -> UInt8 {
        encodeHint[Int(val & 0x03)][Int(pos & 0x0f)]
    }
}

enum SudokuASCIIMode {
    static let ascii = "ascii"
    static let entropy = "entropy"

    struct Parsed {
        var up: String
        var down: String

        var canonical: String {
            if up == ascii && down == ascii { return "prefer_ascii" }
            if up == entropy && down == entropy { return "prefer_entropy" }
            return "up_\(up)_down_\(down)"
        }

        var sameDirection: Bool { up == down }
        var uplinkPreference: String { up == ascii ? "prefer_ascii" : "prefer_entropy" }
        var downlinkPreference: String { down == ascii ? "prefer_ascii" : "prefer_entropy" }
    }

    static func parse(_ mode: String) -> Parsed? {
        let raw = mode.trimmingCharacters(in: .whitespaces).lowercased()
        switch raw {
        case "", "entropy", "prefer_entropy":
            return Parsed(up: entropy, down: entropy)
        case "ascii", "prefer_ascii":
            return Parsed(up: ascii, down: ascii)
        default:
            break
        }
        guard raw.hasPrefix("up_") else { return nil }
        let rest = String(raw.dropFirst(3))
        let parts = rest.components(separatedBy: "_down_")
        guard parts.count == 2,
              let up = normalizeToken(parts[0]),
              let down = normalizeToken(parts[1]) else { return nil }
        return Parsed(up: up, down: down)
    }

    private static func normalizeToken(_ t: String) -> String? {
        switch t.trimmingCharacters(in: .whitespaces).lowercased() {
        case "ascii", "prefer_ascii": return ascii
        case "entropy", "prefer_entropy", "": return entropy
        default: return nil
        }
    }
}

// MARK: - 表

final class SudokuTable {
    private(set) var encodeTable: [[[UInt8]]]
    let paddingPool: [UInt8]
    let isASCII: Bool
    let layout: SudokuLayout
    private(set) var hint: UInt32 = 0
    var opposite: SudokuTable?
    private let hintSets: [UInt64]

    private static let lock = NSLock()
    private nonisolated(unsafe) static var cache: [String: SudokuTable] = [:]
    private nonisolated(unsafe) static var allGridsCache: [[UInt8]]?
    private nonisolated(unsafe) static var combinationsCache: [[Int]]?

    static func table(key: String, mode: String, customPattern: String = "") throws -> SudokuTable {
        let cacheKey = key + "\u{0}" + mode + "\u{0}" + customPattern
        lock.lock()
        if let hit = cache[cacheKey] { lock.unlock(); return hit }
        lock.unlock()

        let built = try build(key: key, mode: mode, customPattern: customPattern)
        lock.lock()
        cache[cacheKey] = built
        lock.unlock()
        return built
    }

    static func build(key: String, mode: String, customPattern: String) throws -> SudokuTable {
        guard let parsed = SudokuASCIIMode.parse(mode) else {
            throw SudokuCoreError.message("invalid table-type: \(mode)")
        }
        let upPattern = parsed.up == SudokuASCIIMode.entropy ? customPattern : ""
        let downPattern = parsed.down == SudokuASCIIMode.entropy ? customPattern : ""
        let hint = tableHintFingerprint(key: key, mode: parsed.canonical,
                                        uplinkPattern: upPattern, downlinkPattern: downPattern)
        let up = try single(key: key, preference: parsed.uplinkPreference, customPattern: upPattern)
        up.hint = hint
        if parsed.sameDirection {
            up.opposite = up
            return up
        }
        let down = try single(key: key, preference: parsed.downlinkPreference, customPattern: downPattern)
        down.hint = hint
        up.opposite = down
        down.opposite = up
        return up
    }

    private static func single(key: String, preference: String,
                               customPattern: String) throws -> SudokuTable {
        let layout = try resolveLayout(preference: preference, customPattern: customPattern)
        let allGrids = generateAllGrids()
        let digest = SudokuCrypto.sha256(Data(key.utf8))
        let seed = Int64(bitPattern: digest.prefix(8).reduce(UInt64(0)) { ($0 << 8) | UInt64($1) })
        var rng = SudokuGoRand(seed: seed)
        var grids = allGrids
        rng.shuffle(&grids)

        let combos = combinations()
        var hintSets = [UInt64](repeating: 0, count: 128 * 5)
        for (k, grid) in grids.enumerated() {
            for pos in 0..<16 {
                let val = Int(grid[pos]) - 1
                let index = (pos << 2) | val
                hintSets[index * 5 + (k >> 6)] |= UInt64(1) << UInt64(k & 63)
            }
        }

        let table = SudokuTable(encodeTable: [[[UInt8]]](repeating: [], count: 256),
                                paddingPool: layout.paddingPool,
                                isASCII: layout.name == "ascii", layout: layout,
                                hintSets: hintSets)
        for byteVal in 0..<256 {
            let target = grids[byteVal]
            for positions in combos {
                var hints = [UInt8](repeating: 0, count: 4)
                for i in 0..<4 {
                    let pos = positions[i]
                    hints[i] = UInt8((pos << 2) | (Int(target[pos]) - 1))
                }
                guard table.decodeHints(hints[0], hints[1], hints[2], hints[3]).1 else { continue }
                var wire = [UInt8](repeating: 0, count: 4)
                for i in 0..<4 {
                    let pos = positions[i]
                    wire[i] = layout.hintByte(val: target[pos] - 1, pos: UInt8(pos))
                }
                table.encodeTable[byteVal].append(wire)
            }
        }
        return table
    }

    private init(encodeTable: [[[UInt8]]], paddingPool: [UInt8], isASCII: Bool,
                 layout: SudokuLayout, hintSets: [UInt64],
                 hint: UInt32 = 0, opposite: SudokuTable? = nil) {
        self.encodeTable = encodeTable
        self.paddingPool = paddingPool
        self.isASCII = isASCII
        self.layout = layout
        self.hintSets = hintSets
        self.hint = hint
        self.opposite = opposite
    }

    /// 返回 (byte, 是否唯一确定)
    func decodeHints(_ a: UInt8, _ b: UInt8, _ c: UInt8, _ d: UInt8) -> (UInt8, Bool) {
        let ia = Int(a & 127) * 5
        let ib = Int(b & 127) * 5
        let ic = Int(c & 127) * 5
        let id = Int(d & 127) * 5
        let r0 = hintSets[ia] & hintSets[ib] & hintSets[ic] & hintSets[id]
        let r1 = hintSets[ia + 1] & hintSets[ib + 1] & hintSets[ic + 1] & hintSets[id + 1]
        let r2 = hintSets[ia + 2] & hintSets[ib + 2] & hintSets[ic + 2] & hintSets[id + 2]
        let r3 = hintSets[ia + 3] & hintSets[ib + 3] & hintSets[ic + 3] & hintSets[id + 3]
        let r4 = hintSets[ia + 4] & hintSets[ib + 4] & hintSets[ic + 4] & hintSets[id + 4]

        let multi = (r0 & (r0 &- 1)) | (r1 & (r1 &- 1)) | (r2 & (r2 &- 1))
            | (r3 & (r3 &- 1)) | r4
        var nonEmpty: UInt64 = 0
        var word = 0
        if r1 != 0 { nonEmpty += 1; word = 64 }
        if r2 != 0 { nonEmpty += 1; word = 128 }
        if r3 != 0 { nonEmpty += 1; word = 192 }
        if r0 != 0 { nonEmpty += 1 }
        let combined = r0 | r1 | r2 | r3
        let rank = word + combined.trailingZeroBitCount
        return (UInt8(truncatingIfNeeded: rank), (multi | (nonEmpty ^ 1)) == 0)
    }

    func pickPuzzle(_ b: UInt8, draw: UInt64) -> [UInt8] {
        let puzzles = encodeTable[Int(b)]
        let puzzle = puzzles[Int((draw >> 32) * UInt64(puzzles.count) >> 32)]
        let perm = sudokuPermShifts[Int((draw & 0xffff_ffff) * 24 >> 32)]
        return [puzzle[Int(perm[0])], puzzle[Int(perm[1])],
                puzzle[Int(perm[2])], puzzle[Int(perm[3])]]
    }

    private static func resolveLayout(preference: String, customPattern: String) throws -> SudokuLayout {
        let mode = preference.lowercased()
        switch mode {
        case "ascii", "prefer_ascii":
            return asciiLayout()
        case "entropy", "prefer_entropy", "":
            if !customPattern.trimmingCharacters(in: .whitespaces).isEmpty {
                return try customLayout(customPattern)
            }
            return entropyLayout()
        default:
            throw SudokuCoreError.message("invalid ascii mode: \(preference)")
        }
    }

    private static func asciiLayout() -> SudokuLayout {
        var padding: [UInt8] = []
        for i in 0..<32 { padding.append(UInt8(0x20 + i)) }
        var layout = SudokuLayout(name: "ascii", padMarker: 0x3f, paddingPool: padding)
        for val in 0..<4 {
            for pos in 0..<16 {
                var b = UInt8(0x40 | (UInt8(val) << 4) | UInt8(pos))
                if b == 0x7f { b = 0x0a }
                layout.encodeHint[val][pos] = b
            }
        }
        for group in 0..<64 {
            var b = UInt8(0x40 | group)
            if b == 0x7f { b = 0x0a }
            layout.encodeGroup[group] = b
        }
        var aliases: [UInt8] = []
        for b in 0..<256 {
            layout.decodeGroup[b] = 0xff
            let wire = UInt8(b)
            if (wire & 0x40) == 0x40 {
                layout.decodeGroup[b] = wire & 0x3f
                aliases.append(wire)
            }
        }
        layout.decodeGroup[Int(0x0a)] = 0x3f
        layout.indexHints(aliases: aliases)
        return layout
    }

    private static func entropyLayout() -> SudokuLayout {
        var padding: [UInt8] = []
        for i in 0..<8 {
            padding.append(UInt8(0x80 + i))
            padding.append(UInt8(0x10 + i))
        }
        var layout = SudokuLayout(name: "entropy", padMarker: 0x80, paddingPool: padding)
        for val in 0..<4 {
            for pos in 0..<16 {
                layout.encodeHint[val][pos] = (UInt8(val) << 5) | UInt8(pos)
            }
        }
        for group in 0..<64 {
            let v = UInt8(group)
            layout.encodeGroup[group] = ((v & 0x30) << 1) | (v & 0x0f)
        }
        for b in 0..<256 {
            layout.decodeGroup[b] = 0xff
            let wire = UInt8(b)
            if (wire & 0x90) != 0 { continue }
            layout.decodeGroup[b] = ((wire >> 1) & 0x30) | (wire & 0x0f)
        }
        layout.indexHints(aliases: [])
        return layout
    }

    private static func customLayout(_ pattern: String) throws -> SudokuLayout {
        let cleaned = pattern.replacingOccurrences(of: " ", with: "")
            .trimmingCharacters(in: .whitespaces).lowercased()
        guard cleaned.count == 8 else {
            throw SudokuCoreError.message("custom table must have 8 symbols, got \(cleaned.count)")
        }
        var xBits: [UInt8] = [], pBits: [UInt8] = [], vBits: [UInt8] = []
        for (i, c) in cleaned.enumerated() {
            let bit = UInt8(7 - i)
            switch c {
            case "x": xBits.append(bit)
            case "p": pBits.append(bit)
            case "v": vBits.append(bit)
            default: throw SudokuCoreError.message("invalid char \(c) in custom table")
            }
        }
        guard xBits.count == 2, pBits.count == 2, vBits.count == 4 else {
            throw SudokuCoreError.message("custom table must contain exactly 2 x, 2 p, 4 v")
        }
        var xMask: UInt8 = 0
        for b in xBits { xMask |= 1 << b }

        func encodeBits(val: UInt8, pos: UInt8, dropX: Int) -> UInt8 {
            var out = xMask
            if dropX >= 0 { out &= ~(1 << xBits[dropX]) }
            if (val & 0x02) != 0 { out |= 1 << pBits[0] }
            if (val & 0x01) != 0 { out |= 1 << pBits[1] }
            for (i, bit) in vBits.enumerated() {
                if (pos >> (3 - UInt8(i))) & 1 == 1 { out |= 1 << bit }
            }
            return out
        }

        var paddingSet = Set<UInt8>()
        var padding: [UInt8] = []
        for drop in 0..<xBits.count {
            for val in 0..<4 {
                for pos in 0..<16 {
                    let b = encodeBits(val: UInt8(val), pos: UInt8(pos), dropX: drop)
                    if b.nonzeroBitCount >= 5 && !paddingSet.contains(b) {
                        paddingSet.insert(b)
                        padding.append(b)
                    }
                }
            }
        }
        padding.sort()
        guard !padding.isEmpty else {
            throw SudokuCoreError.message("custom table produced empty padding pool")
        }

        var layout = SudokuLayout(name: "custom(\(cleaned))", padMarker: padding[0],
                                  paddingPool: padding)
        for val in 0..<4 {
            for pos in 0..<16 {
                layout.encodeHint[val][pos] = encodeBits(val: UInt8(val), pos: UInt8(pos), dropX: -1)
            }
        }
        for group in 0..<64 {
            layout.encodeGroup[group] = encodeBits(val: UInt8(group >> 4) & 0x03,
                                                   pos: UInt8(group) & 0x0f, dropX: -1)
        }
        for b in 0..<256 {
            layout.decodeGroup[b] = 0xff
            let wire = UInt8(b)
            if (wire & xMask) != xMask { continue }
            var val: UInt8 = 0
            var pos: UInt8 = 0
            if wire & (1 << pBits[0]) != 0 { val |= 0x02 }
            if wire & (1 << pBits[1]) != 0 { val |= 0x01 }
            for (i, bit) in vBits.enumerated() {
                if wire & (1 << bit) != 0 { pos |= 1 << (3 - UInt8(i)) }
            }
            layout.decodeGroup[b] = (val << 4) | pos
        }
        layout.indexHints(aliases: [])
        return layout
    }

    private static func generateAllGrids() -> [[UInt8]] {
        lock.lock()
        if let hit = allGridsCache { lock.unlock(); return hit }
        lock.unlock()

        var grids: [[UInt8]] = []
        var g = [UInt8](repeating: 0, count: 16)
        func backtrack(_ idx: Int) {
            if idx == 16 {
                grids.append(g)
                return
            }
            let row = idx / 4, col = idx % 4
            let br = (row / 2) * 2, bc = (col / 2) * 2
            for num in UInt8(1)...4 {
                var valid = true
                for i in 0..<4 {
                    if g[row * 4 + i] == num || g[i * 4 + col] == num {
                        valid = false
                        break
                    }
                }
                if valid {
                    for r in 0..<2 {
                        for c in 0..<2 {
                            if g[(br + r) * 4 + (bc + c)] == num {
                                valid = false
                                break
                            }
                        }
                        if !valid { break }
                    }
                }
                if valid {
                    g[idx] = num
                    backtrack(idx + 1)
                    g[idx] = 0
                }
            }
        }
        backtrack(0)
        lock.lock()
        allGridsCache = grids
        lock.unlock()
        return grids
    }

    private static func combinations() -> [[Int]] {
        lock.lock()
        if let hit = combinationsCache { lock.unlock(); return hit }
        lock.unlock()

        var out: [[Int]] = []
        func combine(_ start: Int, _ k: Int, _ current: inout [Int]) {
            if k == 0 {
                out.append(current)
                return
            }
            var i = start
            while i <= 16 - k {
                current.append(i)
                combine(i + 1, k - 1, &current)
                current.removeLast()
                i += 1
            }
        }
        var current: [Int] = []
        combine(0, 4, &current)

        lock.lock()
        combinationsCache = out
        lock.unlock()
        return out
    }

    private static func tableHintFingerprint(key: String, mode: String,
                                             uplinkPattern: String,
                                             downlinkPattern: String) -> UInt32 {
        let parts = ["sudoku-table-hint", key, mode,
                     uplinkPattern.trimmingCharacters(in: .whitespaces).lowercased(),
                     downlinkPattern.trimmingCharacters(in: .whitespaces).lowercased()]
        let digest = SudokuCrypto.sha256(Data(parts.joined(separator: "\u{0}").utf8))
        return digest.prefix(4).reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
    }
}

private let sudokuPermShifts: [[UInt8]] = {
    var shifts: [[UInt8]] = []
    for a in 0..<4 { for b in 0..<4 { for c in 0..<4 { for d in 0..<4 {
        if a == b || a == c || a == d || b == c || b == d || c == d { continue }
        shifts.append([UInt8(a), UInt8(b), UInt8(c), UInt8(d)])
    }}}}
    return shifts
}()

// MARK: - 编解码

enum SudokuCoreError: LocalizedError {
    case message(String)
    case eof

    var errorDescription: String? {
        switch self {
        case .message(let s): return "sudoku: \(s)"
        case .eof: return "sudoku: connection closed"
        }
    }
}

struct SudokuPureEncoder {
    let table: SudokuTable
    var rng: SudokuWY
    let threshold: UInt64

    init(table: SudokuTable, rng: SudokuWY, paddingMin: Int, paddingMax: Int) {
        var generator = rng
        let picked = Self.pickThreshold(&generator, paddingMin, paddingMax)
        self.table = table
        self.rng = generator
        self.threshold = picked
    }

    private static func pickThreshold(_ rng: inout SudokuWY, _ pMin: Int, _ pMax: Int) -> UInt64 {
        var lo = pMin, hi = pMax
        if lo < 0 { lo = 0 }
        if hi < lo { hi = lo }
        if hi > 100 { hi = 100 }
        if lo > 100 { lo = 100 }
        let probOne: UInt64 = 1 << 32
        let minV = UInt64(lo) * probOne / 100
        let maxV = UInt64(hi) * probOne / 100
        if maxV <= minV { return minV }
        let u = UInt64(rng.uint32())
        return minV + (u * (maxV - minV) >> 32)
    }

    mutating func encodeChunks(_ p: [UInt8]) -> [[UInt8]] {
        guard !p.isEmpty else { return [] }
        let expansion = threshold == 0 ? 4 : 9
        let maxPlain = max(1, (32 * 1024 - 16) / expansion)
        var chunks: [[UInt8]] = []
        var offset = 0
        while offset < p.count {
            let n = min(maxPlain, p.count - offset)
            var out: [UInt8] = []
            out.reserveCapacity(n * expansion + 16)
            appendPayload(&out, p[offset..<(offset + n)])
            chunks.append(out)
            offset += n
        }
        if threshold != 0 {
            let draw = rng.next()
            if UInt64(UInt32(truncatingIfNeeded: draw)) < threshold {
                let pool = table.paddingPool
                chunks[chunks.count - 1].append(pool[Int((draw >> 32) * UInt64(pool.count) >> 32)])
            }
        }
        return chunks
    }

    private mutating func appendPayload(_ out: inout [UInt8], _ p: ArraySlice<UInt8>) {
        let pool = table.paddingPool
        for b in p {
            let draw = rng.next()
            let puzzle = table.pickPuzzle(b, draw: draw)
            if threshold != 0 {
                for _ in 0..<2 {
                    let d = rng.next()
                    if UInt64(UInt32(truncatingIfNeeded: d)) < threshold {
                        out.append(pool[Int((d >> 32) * UInt64(pool.count) >> 32)])
                    }
                }
            }
            out.append(puzzle[0])
            if threshold == 0 {
                out.append(contentsOf: puzzle[1...])
                continue
            }
            for i in 1..<4 {
                let d = rng.next()
                if UInt64(UInt32(truncatingIfNeeded: d)) < threshold {
                    out.append(pool[Int((d >> 32) * UInt64(pool.count) >> 32)])
                }
                out.append(puzzle[i])
            }
        }
    }
}

final class SudokuPureDecoder {
    private let table: SudokuTable
    private var hintBuf: [UInt8] = []
    private var hintCount = 0

    init(table: SudokuTable) { self.table = table }

    func decode(_ chunk: ArraySlice<UInt8>, max: Int) throws -> ([UInt8], Int) {
        var out: [UInt8] = []
        out.reserveCapacity(max)
        var consumed = 0
        for b in chunk {
            if out.count >= max { break }
            let idx = table.layout.hintIdx[Int(b)]
            consumed += 1
            if idx == SudokuLayout.notHint { continue }
            if idx == SudokuLayout.poisonHint {
                throw SudokuCoreError.message("invalid sudoku map")
            }
            hintBuf.append(idx)
            hintCount += 1
            if hintCount == 4 {
                let (val, ok) = table.decodeHints(hintBuf[0], hintBuf[1], hintBuf[2], hintBuf[3])
                if !ok { throw SudokuCoreError.message("invalid sudoku map") }
                out.append(val)
                hintBuf.removeAll(keepingCapacity: true)
                hintCount = 0
            }
        }
        return (out, consumed)
    }
}

final class SudokuPackedDecoder {
    private let table: SudokuTable
    private var bitBuf: UInt64 = 0
    private var bitCount = 0

    init(table: SudokuTable) { self.table = table }

    func decode(_ chunk: ArraySlice<UInt8>, max: Int) throws -> ([UInt8], Int) {
        var out: [UInt8] = []
        out.reserveCapacity(max)
        var consumed = 0
        let layout = table.layout
        for b in chunk {
            if out.count >= max { break }
            consumed += 1
            let group = layout.decodeGroup[Int(b)]
            if group >= 64 {
                if b == layout.padMarker {
                    bitBuf = 0
                    bitCount = 0
                }
                continue
            }
            bitBuf = (bitBuf << 6) | UInt64(group)
            bitCount += 6
            if bitCount >= 8 {
                bitCount -= 8
                out.append(UInt8(truncatingIfNeeded: bitBuf >> UInt64(bitCount)))
                bitBuf &= (UInt64(1) << UInt64(bitCount)) - 1
            }
        }
        return (out, consumed)
    }
}

// MARK: - 密码学

enum SudokuCrypto {
    static func sha256(_ data: Data) -> Data {
        Data(SHA256.hash(data: data))
    }

    static func hkdfExpand(prk: Data, info: Data, count: Int) -> Data {
        let key = SymmetricKey(data: prk)
        let out = HKDF<SHA256>.expand(pseudoRandomKey: key, info: info, outputByteCount: count)
        return out.withUnsafeBytes { Data($0) }
    }

    static func hkdfExtract(ikm: Data, salt: Data) -> Data {
        let prk = HKDF<SHA256>.extract(inputKeyMaterial: SymmetricKey(data: ikm), salt: salt)
        return prk.withUnsafeBytes { Data($0) }
    }

    static func pskDirectionalBases(seed: String) -> (c2s: Data, s2c: Data) {
        let sum = sha256(Data(seed.utf8))
        return (hkdfExpand(prk: sum, info: Data("sudoku-psk-c2s".utf8), count: 32),
                hkdfExpand(prk: sum, info: Data("sudoku-psk-s2c".utf8), count: 32))
    }

    static func sessionDirectionalBases(seed: String, shared: Data,
                                        nonce: Data) -> (c2s: Data, s2c: Data) {
        let sum = sha256(Data(seed.utf8))
        var ikm = Data(); ikm.append(shared); ikm.append(nonce)
        let prk = hkdfExtract(ikm: ikm, salt: sum)
        return (hkdfExpand(prk: prk, info: Data("sudoku-session-c2s".utf8), count: 32),
                hkdfExpand(prk: prk, info: Data("sudoku-session-s2c".utf8), count: 32))
    }

    static func userHash(key: String) -> Data {
        let trimmed = key.trimmingCharacters(in: .whitespaces)
        let digest: Data
        if let b = sudokuHexData(trimmed), !b.isEmpty {
            digest = sha256(b)
        } else {
            digest = sha256(Data(trimmed.utf8))
        }
        return digest.prefix(8)
    }

    /// ClientAEADSeed：
    /// - 32 字节十六进制按（压缩点）公钥原样保留；
    /// - 64 字节十六进制是拆分私钥 r||k，用 edwards25519 恢复公钥；
    /// - 其余（UUID/口令）原样返回。
    static func clientSeed(_ key: String) throws -> String {
        let trimmed = key.trimmingCharacters(in: .whitespaces)
        guard let b = sudokuHexData(trimmed) else { return key }
        if b.count == 32 { return trimmed.lowercased() }
        if b.count == 64 {
            guard let pub = SudokuEd25519.publicKey(fromSplitKey: trimmed) else {
                throw SudokuCoreError.message("非法的 64 字节拆分私钥（两半必须 < L）")
            }
            return pub
        }
        return key
    }

    static func epochKey(base: Data, epoch: UInt32, method: String) -> Data {
        var msg = Data("sudoku-record:".utf8)
        msg.append(Data(method.utf8))
        var e = epoch.bigEndian
        withUnsafeBytes(of: &e) { msg.append(contentsOf: $0) }
        let mac = HMAC<SHA256>.authenticationCode(for: msg, using: SymmetricKey(data: base))
        return Data(mac)
    }

    static func x25519() -> Curve25519.KeyAgreement.PrivateKey {
        Curve25519.KeyAgreement.PrivateKey()
    }

    static func sharedSecret(_ priv: Curve25519.KeyAgreement.PrivateKey,
                             peerPub: Data) -> Data? {
        guard let pk = try? Curve25519.KeyAgreement.PublicKey(rawRepresentation: peerPub),
              let secret = try? priv.sharedSecretFromKeyAgreement(with: pk) else { return nil }
        return secret.withUnsafeBytes { Data($0) }
    }
}

func sudokuHexData(_ s: String) -> Data? {
    let t = s.trimmingCharacters(in: .whitespaces)
    guard t.count % 2 == 0 else { return nil }
    var out = Data(capacity: t.count / 2)
    var idx = t.startIndex
    while idx < t.endIndex {
        let next = t.index(idx, offsetBy: 2)
        guard let b = UInt8(t[idx..<next], radix: 16) else { return nil }
        out.append(b)
        idx = next
    }
    return out
}

// MARK: - 记录层

final class SudokuRecordLayer {
    enum Method: String {
        case none
        case aes128gcm = "aes-128-gcm"
        case chacha20poly1305 = "chacha20-poly1305"

        init?(_ raw: String) {
            switch raw.lowercased() {
            case "", "chacha20-poly1305": self = .chacha20poly1305
            case "aes-128-gcm": self = .aes128gcm
            case "none": self = .none
            default: return nil
            }
        }

        var overhead: Int { self == .none ? 0 : 16 }
    }

    let method: Method
    private var baseSend: Data
    private var baseRecv: Data
    private var sendEpoch: UInt32 = 0
    private var sendSeq: UInt64 = 0
    private var sendBytes: Int64 = 0
    private var sendEpochUpdates: UInt32 = 0
    private var recvEpoch: UInt32 = 0
    private var recvSeq: UInt64 = 0
    private var recvInitialized = false

    static let headerSize = 12
    static let maxBody = 65535
    static let keyUpdateAfterBytes: Int64 = 32 << 20

    init?(method raw: String, baseSend: Data, baseRecv: Data) {
        guard let m = Method(raw) else { return nil }
        method = m
        self.baseSend = baseSend
        self.baseRecv = baseRecv
        resetSend()
    }

    private func resetSend() {
        sendEpoch = Self.randomNonZero32()
        sendSeq = Self.randomNonZero64()
        sendBytes = 0
        sendEpochUpdates = 0
    }

    func rekey(baseSend: Data, baseRecv: Data) {
        self.baseSend = baseSend
        self.baseRecv = baseRecv
        resetSend()
        recvEpoch = 0
        recvSeq = 0
        recvInitialized = false
    }

    private static func randomNonZero32() -> UInt32 {
        var v: UInt32 = 0
        repeat { v = UInt32.random(in: 1..<UInt32.max) } while v == 0
        return v
    }

    private static func randomNonZero64() -> UInt64 {
        var v: UInt64 = 0
        repeat { v = UInt64.random(in: 1..<UInt64.max) } while v == 0
        return v
    }

    func frame(_ plain: Data) throws -> Data {
        if method == .none { return plain }
        var out = Data()
        var offset = 0
        let maxPlain = Self.maxBody - Self.headerSize - method.overhead
        while offset < plain.count {
            let n = min(maxPlain, plain.count - offset)
            let chunk = plain.subdata(in: offset..<(offset + n))
            var header = Data()
            var e = sendEpoch.bigEndian
            var s = sendSeq.bigEndian
            withUnsafeBytes(of: &e) { header.append(contentsOf: $0) }
            withUnsafeBytes(of: &s) { header.append(contentsOf: $0) }
            sendSeq &+= 1
            let sealed = try seal(chunk, header: header, epoch: sendEpoch, base: baseSend)
            let bodyLen = Self.headerSize + sealed.count
            var frame = Data()
            frame.append(UInt8((bodyLen >> 8) & 0xff))
            frame.append(UInt8(bodyLen & 0xff))
            frame.append(header)
            frame.append(sealed)
            out.append(frame)
            offset += n

            sendBytes += Int64(n)
            let threshold = Self.keyUpdateAfterBytes * Int64(sendEpochUpdates + 1)
            if sendBytes >= threshold {
                sendEpoch &+= 1
                sendEpochUpdates += 1
                sendSeq = Self.randomNonZero64()
            }
        }
        return out
    }

    private func seal(_ plain: Data, header: Data, epoch: UInt32, base: Data) throws -> Data {
        let key = SudokuCrypto.epochKey(base: base, epoch: epoch, method: method.rawValue)
        switch method {
        case .none:
            return plain
        case .aes128gcm:
            let box = try AES.GCM.seal(plain, using: SymmetricKey(data: key.prefix(16)),
                                       nonce: try AES.GCM.Nonce(data: header), authenticating: header)
            return box.ciphertext + box.tag
        case .chacha20poly1305:
            let box = try ChaChaPoly.seal(plain, using: SymmetricKey(data: key),
                                          nonce: try ChaChaPoly.Nonce(data: header), authenticating: header)
            return box.ciphertext + box.tag
        }
    }

    func open(_ body: Data) throws -> Data {
        let header = body.prefix(Self.headerSize)
        let cipher = body.subdata(in: Self.headerSize..<body.count)
        let epoch = header.prefix(4).reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
        let seq = header.subdata(in: 4..<12).reduce(UInt64(0)) { ($0 << 8) | UInt64($1) }
        if recvInitialized {
            if epoch < recvEpoch { throw SudokuCoreError.message("replayed epoch") }
            if epoch == recvEpoch && seq != recvSeq {
                throw SudokuCoreError.message("out of order record")
            }
            if epoch > recvEpoch && epoch - recvEpoch > 8 {
                throw SudokuCoreError.message("epoch jump too large")
            }
        }
        let key = SudokuCrypto.epochKey(base: baseRecv, epoch: epoch, method: method.rawValue)
        let plain: Data
        switch method {
        case .none:
            plain = body
        case .aes128gcm:
            let box = try AES.GCM.SealedBox(nonce: try AES.GCM.Nonce(data: header),
                                            ciphertext: cipher.prefix(cipher.count - 16),
                                            tag: cipher.suffix(16))
            plain = try AES.GCM.open(box, using: SymmetricKey(data: key.prefix(16)),
                                     authenticating: header)
        case .chacha20poly1305:
            let box = try ChaChaPoly.SealedBox(nonce: try ChaChaPoly.Nonce(data: header),
                                               ciphertext: cipher.prefix(cipher.count - 16),
                                               tag: cipher.suffix(16))
            plain = try ChaChaPoly.open(box, using: SymmetricKey(data: key),
                                        authenticating: header)
        }
        recvEpoch = epoch
        recvSeq = seq &+ 1
        recvInitialized = true
        return plain
    }
}
/// Go math/rand 的 rngCooked 表（607 个 int64，来自 Go 标准库 math/rand/rng.go）。
/// sudoku 的 288 个 4x4 网格洗牌必须与 Go 的 math/rand 完全一致，否则表不同、
/// 对端解不出任何字节。
let sudokuGoRandCooked: [Int64] = [
    -4181792142133755926, -4576982950128230565, 1395769623340756751, 5333664234075297259, -6347679516498800754, 9033628115061424579,
    7143218595135194537, 4812947590706362721, 7937252194349799378, 5307299880338848416, 8209348851763925077, -7107630437535961764,
    4593015457530856296, 8140875735541888011, -5903942795589686782, -603556388664454774, -7496297993371156308, 113108499721038619,
    4569519971459345583, -4160538177779461077, -6835753265595711384, -6507240692498089696, 6559392774825876886, 7650093201692370310,
    7684323884043752161, -8965504200858744418, -2629915517445760644, 271327514973697897, -6433985589514657524, 1065192797246149621,
    3344507881999356393, -4763574095074709175, 7465081662728599889, 1014950805555097187, -4773931307508785033, -5742262670416273165,
    2418672789110888383, 5796562887576294778, 4484266064449540171, 3738982361971787048, -4699774852342421385, 10530508058128498,
    -589538253572429690, -6598062107225984180, 8660405965245884302, 10162832508971942, -2682657355892958417, 7031802312784620857,
    6240911277345944669, 831864355460801054, -1218937899312622917, 2116287251661052151, 2202309800992166967, 9161020366945053561,
    4069299552407763864, 4936383537992622449, 457351505131524928, -8881176990926596454, -6375600354038175299, -7155351920868399290,
    4368649989588021065, 887231587095185257, -3659780529968199312, -2407146836602825512, 5616972787034086048, -751562733459939242,
    1686575021641186857, -5177887698780513806, -4979215821652996885, -1375154703071198421, 5632136521049761902, -8390088894796940536,
    -193645528485698615, -5979788902190688516, -4907000935050298721, -285522056888777828, -2776431630044341707, 1679342092332374735,
    6050638460742422078, -2229851317345194226, -1582494184340482199, 5881353426285907985, 812786550756860885, 4541845584483343330,
    -6497901820577766722, 4980675660146853729, -4012602956251539747, -329088717864244987, -2896929232104691526, 1495812843684243920,
    -2153620458055647789, 7370257291860230865, -2466442761497833547, 4706794511633873654, -1398851569026877145, 8549875090542453214,
    -9189721207376179652, -7894453601103453165, 7297902601803624459, 1011190183918857495, -6985347000036920864, 5147159997473910359,
    -8326859945294252826, 2659470849286379941, 6097729358393448602, -7491646050550022124, -5117116194870963097, -896216826133240300,
    -745860416168701406, 5803876044675762232, -787954255994554146, -3234519180203704564, -4507534739750823898, -1657200065590290694,
    505808562678895611, -4153273856159712438, -8381261370078904295, 572156825025677802, 1791881013492340891, 3393267094866038768,
    -5444650186382539299, 2352769483186201278, -7930912453007408350, -325464993179687389, -3441562999710612272, -6489413242825283295,
    5092019688680754699, -227247482082248967, 4234737173186232084, 5027558287275472836, 4635198586344772304, -536033143587636457,
    5907508150730407386, -8438615781380831356, 972392927514829904, -3801314342046600696, -4064951393885491917, -174840358296132583,
    2407211146698877100, -1640089820333676239, 3940796514530962282, -5882197405809569433, 3095313889586102949, -1818050141166537098,
    5832080132947175283, 7890064875145919662, 8184139210799583195, -8073512175445549678, -7758774793014564506, -4581724029666783935,
    3516491885471466898, -8267083515063118116, 6657089965014657519, 5220884358887979358, 1796677326474620641, 5340761970648932916,
    1147977171614181568, 5066037465548252321, 2574765911837859848, 1085848279845204775, -5873264506986385449, 6116438694366558490,
    2107701075971293812, -7420077970933506541, 2469478054175558874, -1855128755834809824, -5431463669011098282, -9038325065738319171,
    -6966276280341336160, 7217693971077460129, -8314322083775271549, 7196649268545224266, -3585711691453906209, -5267827091426810625,
    8057528650917418961, -5084103596553648165, -2601445448341207749, -7850010900052094367, 6527366231383600011, 3507654575162700890,
    9202058512774729859, 1954818376891585542, -2582991129724600103, 8299563319178235687, -5321504681635821435, 7046310742295574065,
    -2376176645520785576, -7650733936335907755, 8850422670118399721, 3631909142291992901, 5158881091950831288, -6340413719511654215,
    4763258931815816403, 6280052734341785344, -4979582628649810958, 2043464728020827976, -2678071570832690343, 4562580375758598164,
    5495451168795427352, -7485059175264624713, 553004618757816492, 6895160632757959823, -989748114590090637, 7139506338801360852,
    -672480814466784139, 5535668688139305547, 2430933853350256242, -3821430778991574732, -1063731997747047009, -3065878205254005442,
    7632066283658143750, 6308328381617103346, 3681878764086140361, 3289686137190109749, 6587997200611086848, 244714774258135476,
    -5143583659437639708, 8090302575944624335, 2945117363431356361, -8359047641006034763, 3009039260312620700, -793344576772241777,
    401084700045993341, -1968749590416080887, 4707864159563588614, -3583123505891281857, -3240864324164777915, -5908273794572565703,
    -3719524458082857382, -5281400669679581926, 8118566580304798074, 3839261274019871296, 7062410411742090847, -8481991033874568140,
    6027994129690250817, -6725542042704711878, -2971981702428546974, -7854441788951256975, 8809096399316380241, 6492004350391900708,
    2462145737463489636, -8818543617934476634, -5070345602623085213, -8961586321599299868, -3758656652254704451, -8630661632476012791,
    6764129236657751224, -709716318315418359, -3403028373052861600, -8838073512170985897, -3999237033416576341, -2920240395515973663,
    -2073249475545404416, 368107899140673753, -6108185202296464250, -6307735683270494757, 4782583894627718279, 6718292300699989587,
    8387085186914375220, 3387513132024756289, 4654329375432538231, -292704475491394206, -3848998599978456535, 7623042350483453954,
    7725442901813263321, 9186225467561587250, -5132344747257272453, -6865740430362196008, 2530936820058611833, 1636551876240043639,
    -3658707362519810009, 1452244145334316253, -7161729655835084979, -7943791770359481772, 9108481583171221009, -3200093350120725999,
    5007630032676973346, 2153168792952589781, 6720334534964750538, -3181825545719981703, 3433922409283786309, 2285479922797300912,
    3110614940896576130, -2856812446131932915, -3804580617188639299, 7163298419643543757, 4891138053923696990, 580618510277907015,
    1684034065251686769, 4429514767357295841, -8893025458299325803, -8103734041042601133, 7177515271653460134, 4589042248470800257,
    -1530083407795771245, 143607045258444228, 246994305896273627, -8356954712051676521, 6473547110565816071, 3092379936208876896,
    2058427839513754051, -4089587328327907870, 8785882556301281247, -3074039370013608197, -637529855400303673, 6137678347805511274,
    -7152924852417805802, 5708223427705576541, -3223714144396531304, 4358391411789012426, 325123008708389849, 6837621693887290924,
    4843721905315627004, -3212720814705499393, -3825019837890901156, 4602025990114250980, 1044646352569048800, 9106614159853161675,
    -8394115921626182539, -4304087667751778808, 2681532557646850893, 3681559472488511871, -3915372517896561773, -2889241648411946534,
    -6564663803938238204, -8060058171802589521, 581945337509520675, 3648778920718647903, -4799698790548231394, -7602572252857820065,
    220828013409515943, -1072987336855386047, 4287360518296753003, -4633371852008891965, 5513660857261085186, -2258542936462001533,
    -8744380348503999773, 8746140185685648781, 228500091334420247, 1356187007457302238, 3019253992034194581, 3152601605678500003,
    -8793219284148773595, 5559581553696971176, 4916432985369275664, -8559797105120221417, -5802598197927043732, 2868348622579915573,
    -7224052902810357288, -5894682518218493085, 2587672709781371173, -7706116723325376475, 3092343956317362483, -5561119517847711700,
    972445599196498113, -1558506600978816441, 1708913533482282562, -2305554874185907314, -6005743014309462908, -6653329009633068701,
    -483583197311151195, 2488075924621352812, -4529369641467339140, -4663743555056261452, 2997203966153298104, 1282559373026354493,
    240113143146674385, 8665713329246516443, 628141331766346752, -4651421219668005332, -7750560848702540400, 7596648026010355826,
    -3132152619100351065, 7834161864828164065, 7103445518877254909, 4390861237357459201, -4780718172614204074, -319889632007444440,
    622261699494173647, -3186110786557562560, -8718967088789066690, -1948156510637662747, -8212195255998774408, -7028621931231314745,
    2623071828615234808, -4066058308780939700, -5484966924888173764, -6683604512778046238, -6756087640505506466, 5256026990536851868,
    7841086888628396109, 6640857538655893162, -8021284697816458310, -7109857044414059830, -1689021141511844405, -4298087301956291063,
    -4077748265377282003, -998231156719803476, 2719520354384050532, 9132346697815513771, 4332154495710163773, -2085582442760428892,
    6994721091344268833, -2556143461985726874, -8567931991128098309, 59934747298466858, -3098398008776739403, -265597256199410390,
    2332206071942466437, -7522315324568406181, 3154897383618636503, -7585605855467168281, -6762850759087199275, 197309393502684135,
    -8579694182469508493, 2543179307861934850, 4350769010207485119, -4468719947444108136, -7207776534213261296, -1224312577878317200,
    4287946071480840813, 8362686366770308971, 6486469209321732151, -5605644191012979782, -1669018511020473564, 4450022655153542367,
    -7618176296641240059, -3896357471549267421, -4596796223304447488, -6531150016257070659, -8982326463137525940, -4125325062227681798,
    -1306489741394045544, -8338554946557245229, 5329160409530630596, 7790979528857726136, 4955070238059373407, -4304834761432101506,
    -6215295852904371179, 3007769226071157901, -6753025801236972788, 8928702772696731736, 7856187920214445904, -4748497451462800923,
    7900176660600710914, -7082800908938549136, -6797926979589575837, -6737316883512927978, 4186670094382025798, 1883939007446035042,
    -414705992779907823, 3734134241178479257, 4065968871360089196, 6953124200385847784, -7917685222115876751, -7585632937840318161,
    -5567246375906782599, -5256612402221608788, 3106378204088556331, -2894472214076325998, 4565385105440252958, 1979884289539493806,
    -6891578849933910383, 3783206694208922581, 8464961209802336085, 2843963751609577687, 3030678195484896323, -4429654462759003204,
    4459239494808162889, 402587895800087237, 8057891408711167515, 4541888170938985079, 1042662272908816815, -3666068979732206850,
    2647678726283249984, 2144477441549833761, -3417019821499388721, -2105601033380872185, 5916597177708541638, -8760774321402454447,
    8833658097025758785, 5970273481425315300, 563813119381731307, -6455022486202078793, 1598828206250873866, -4016978389451217698,
    -2988328551145513985, -6071154634840136312, 8469693267274066490, 125672920241807416, -3912292412830714870, -2559617104544284221,
    -486523741806024092, -4735332261862713930, 5923302823487327109, -9082480245771672572, -1808429243461201518, 7990420780896957397,
    4317817392807076702, 3625184369705367340, -6482649271566653105, -3480272027152017464, -3225473396345736649, -368878695502291645,
    -3981164001421868007, -8522033136963788610, 7609280429197514109, 3020985755112334161, -2572049329799262942, 2635195723621160615,
    5144520864246028816, -8188285521126945980, 1567242097116389047, 8172389260191636581, -2885551685425483535, -7060359469858316883,
    -6480181133964513127, -7317004403633452381, 6011544915663598137, 5932255307352610768, 2241128460406315459, -8327867140638080220,
    3094483003111372717, 4583857460292963101, 9079887171656594975, -384082854924064405, -3460631649611717935, 4225072055348026230,
    -7385151438465742745, 3801620336801580414, -399845416774701952, -7446754431269675473, 7899055018877642622, 5421679761463003041,
    5521102963086275121, -4975092593295409910, 8735487530905098534, -7462844945281082830, -2080886987197029914, -1000715163927557685,
    -4253840471931071485, -5828896094657903328, 6424174453260338141, 359248545074932887, -5949720754023045210, -2426265837057637212,
    3030918217665093212, -9077771202237461772, -3186796180789149575, 740416251634527158, -2142944401404840226, 6951781370868335478,
    399922722363687927, -8928469722407522623, -1378421100515597285, -8343051178220066766, -3030716356046100229, -8811767350470065420,
    9026808440365124461, 6440783557497587732, 4615674634722404292, 539897290441580544, 2096238225866883852, 8751955639408182687,
    -7316147128802486205, 7381039757301768559, 6157238513393239656, -1473377804940618233, 8629571604380892756, 5280433031239081479,
    7101611890139813254, 2479018537985767835, 7169176924412769570, -1281305539061572506, -7865612307799218120, 2278447439451174845,
    3625338785743880657, 6477479539006708521, 8976185375579272206, -3712000482142939688, 1326024180520890843, 7537449876596048829,
    5464680203499696154, 3189671183162196045, 6346751753565857109, -8982212049534145501, -6127578587196093755, -245039190118465649,
    -6320577374581628592, 7208698530190629697, 7276901792339343736, -7490986807540332668, 4133292154170828382, 2918308698224194548,
    -7703910638917631350, -3929437324238184044, -4300543082831323144, -6344160503358350167, 5896236396443472108, -758328221503023383,
    -1894351639983151068, -307900319840287220, -6278469401177312761, -2171292963361310674, 8382142935188824023, 9103922860780351547,
    4152330101494654406,
]

// MARK: - TCP 字节通道

private final class SudokuBox<T>: @unchecked Sendable {
    private let lock = NSLock()
    private var stored: T

    init(_ value: T) { stored = value }

    var value: T {
        get { lock.lock(); defer { lock.unlock() }; return stored }
        set { lock.lock(); stored = newValue; lock.unlock() }
    }
}

final class ByteTCP: SudokuByteStream, @unchecked Sendable {
    private let conn: NWConnection
    private let ioQueue = DispatchQueue(label: "sudoku.tcp")
    private var buffer = Data()
    private var bufferOffset = 0

    init(host: String, port: UInt16, tls: Bool = false, serverName: String? = nil) throws {
        guard let nwPort = NWEndpoint.Port(rawValue: port) else {
            throw SudokuCoreError.message("invalid port \(port)")
        }
        let params: NWParameters
        if tls {
            let tlsOptions = NWProtocolTLS.Options()
            let proto = tlsOptions.securityProtocolOptions
            if let serverName { sec_protocol_options_set_tls_server_name(proto, serverName) }
            params = NWParameters(tls: tlsOptions, tcp: NWProtocolTCP.Options())
        } else {
            params = NWParameters.tcp
        }
        if let tcpOptions = params.defaultProtocolStack.transportProtocol as? NWProtocolTCP.Options {
            tcpOptions.noDelay = true
        }
        conn = NWConnection(host: NWEndpoint.Host(host), port: nwPort, using: params)
    }

    func start(timeout: TimeInterval) throws {
        let sem = DispatchSemaphore(value: 0)
        let lock = NSLock()
        let settled = SudokuBox(false)
        let failure = SudokuBox<Error?>(nil)
        conn.stateUpdateHandler = { state in
            var first = false
            lock.lock()
            if !settled.value {
                switch state {
                case .ready, .failed, .cancelled:
                    settled.value = true
                    first = true
                    if case .failed(let error) = state { failure.value = error }
                default:
                    break
                }
            }
            lock.unlock()
            if first { sem.signal() }
        }
        conn.start(queue: ioQueue)
        if sem.wait(timeout: .now() + timeout) == .timedOut {
            conn.cancel()
            throw SudokuCoreError.message("tcp connect timeout")
        }
        if let error = failure.value { throw error }
    }

    func send(_ data: Data) throws {
        guard !data.isEmpty else { return }
        let sem = DispatchSemaphore(value: 0)
        let failure = SudokuBox<Error?>(nil)
        conn.send(content: data, completion: .contentProcessed { error in
            failure.value = error
            sem.signal()
        })
        if sem.wait(timeout: .now() + 30) == .timedOut {
            throw SudokuCoreError.message("tcp send timeout")
        }
        if let error = failure.value { throw error }
    }

    private func receiveOnce(max: Int) throws -> (Data, Bool) {
        let sem = DispatchSemaphore(value: 0)
        let got = SudokuBox<Data?>(nil)
        let complete = SudokuBox(false)
        let failure = SudokuBox<Error?>(nil)
        conn.receive(minimumIncompleteLength: 1, maximumLength: max) { data, _, isComplete, error in
            got.value = data
            complete.value = isComplete
            failure.value = error
            sem.signal()
        }
        if sem.wait(timeout: .now() + 60) == .timedOut {
            throw SudokuCoreError.message("tcp receive timeout")
        }
        if let error = failure.value { throw error }
        return (got.value ?? Data(), complete.value)
    }

    func readExactly(_ n: Int) throws -> Data {
        guard n > 0 else { return Data() }
        while buffer.count - bufferOffset < n {
            let (data, complete) = try receiveOnce(max: max(n - (buffer.count - bufferOffset), 1))
            if !data.isEmpty { buffer.append(data); continue }
            if complete { throw SudokuCoreError.eof }
        }
        let start = buffer.startIndex + bufferOffset
        let end = start + n
        let out = buffer.subdata(in: start..<end)
        bufferOffset += n
        if bufferOffset == buffer.count {
            buffer = Data()
            bufferOffset = 0
        } else if bufferOffset > 8192 {
            buffer.removeFirst(bufferOffset)
            bufferOffset = 0
        }
        return out
    }

    func readSome(max: Int) throws -> Data? {
        if buffer.count - bufferOffset > 0 {
            let start = buffer.startIndex + bufferOffset
            let end = min(buffer.endIndex, start + max)
            let out = buffer.subdata(in: start..<end)
            bufferOffset += out.count
            if bufferOffset == buffer.count {
                buffer = Data()
                bufferOffset = 0
            }
            return out
        }
        let (data, complete) = try receiveOnce(max: max)
        if !data.isEmpty {
            if data.count > max {
                buffer.append(data)
                let out = try readExactly(max)
                return out
            }
            return data
        }
        if complete { return nil }
        throw SudokuCoreError.eof
    }

    func finishSend() {
        conn.send(content: nil, contentContext: .finalMessage, isComplete: true,
                  completion: .contentProcessed { _ in })
    }

    func cancel() { conn.cancel() }
}

// MARK: - 会话（obfs + record + KIP 数据面）

protocol SudokuWireDecoder: AnyObject {
    func decode(_ chunk: ArraySlice<UInt8>, max: Int) throws -> ([UInt8], Int)
}

extension SudokuPureDecoder: SudokuWireDecoder {}
extension SudokuPackedDecoder: SudokuWireDecoder {}

final class SudokuSession: @unchecked Sendable {
    let transport: SudokuByteStream
    let record: SudokuRecordLayer
    var encoder: SudokuPureEncoder
    let decoder: SudokuWireDecoder

    private var raw: [UInt8] = []
    private var rawOffset = 0
    private var decoded: [UInt8] = []
    private var decodedOffset = 0
    private var app: [UInt8] = []
    private var appOffset = 0

    init(transport: SudokuByteStream, record: SudokuRecordLayer,
         encoder: SudokuPureEncoder, decoder: SudokuWireDecoder) {
        self.transport = transport
        self.record = record
        self.encoder = encoder
        self.decoder = decoder
    }

    /// 应用数据 → record 分帧 → obfs 编码 → TCP
    func writeApp(_ data: [UInt8]) throws {
        guard !data.isEmpty else { return }
        let framed = try record.frame(Data(data))
        for chunk in encoder.encodeChunks([UInt8](framed)) {
            try transport.send(Data(chunk))
        }
    }

    /// TCP → obfs 解码；返回最多 max 字节的 record 流
    private func readObfs(max: Int) throws -> [UInt8] {
        guard max > 0 else { return [] }
        while decoded.count - decodedOffset == 0 {
            if raw.count - rawOffset == 0 {
                guard let chunk = try transport.readSome(max: 32 * 1024), !chunk.isEmpty else {
                    throw SudokuCoreError.eof
                }
                raw = [UInt8](chunk)
                rawOffset = 0
            }
            let (plain, consumed) = try decoder.decode(raw[rawOffset...], max: max)
            rawOffset += consumed
            if rawOffset == raw.count { raw = []; rawOffset = 0 }
            if !plain.isEmpty { decoded.append(contentsOf: plain) }
        }
        let n = min(max, decoded.count - decodedOffset)
        let start = decoded.startIndex + decodedOffset
        let out = Array(decoded[start..<(start + n)])
        decodedOffset += n
        if decodedOffset == decoded.count { decoded = []; decodedOffset = 0 }
        return out
    }

    private func readObfsExactly(_ n: Int) throws -> [UInt8] {
        var out: [UInt8] = []
        while out.count < n {
            let part = try readObfs(max: n - out.count)
            if part.isEmpty { throw SudokuCoreError.eof }
            out.append(contentsOf: part)
        }
        return out
    }

    /// 应用层读取（KIP 或目标数据）
    func readApp(max: Int) throws -> [UInt8] {
        guard max > 0 else { return [] }
        if record.method == .none {
            return try readObfs(max: max)
        }
        while app.count - appOffset == 0 {
            let lenBytes = try readObfsExactly(2)
            let bodyLen = Int(lenBytes[0]) << 8 | Int(lenBytes[1])
            guard bodyLen >= SudokuRecordLayer.headerSize,
                  bodyLen <= SudokuRecordLayer.maxBody else {
                throw SudokuCoreError.message("invalid frame length \(bodyLen)")
            }
            let body = try readObfsExactly(bodyLen)
            let plain = try record.open(Data(body))
            app.append(contentsOf: plain)
        }
        let n = min(max, app.count - appOffset)
        let start = app.startIndex + appOffset
        let out = Array(app[start..<(start + n)])
        appOffset += n
        if appOffset == app.count { app = []; appOffset = 0 }
        return out
    }

    func readExactlyApp(_ n: Int) throws -> [UInt8] {
        var out: [UInt8] = []
        out.reserveCapacity(n)
        while out.count < n {
            out.append(contentsOf: try readApp(max: n - out.count))
        }
        return out
    }
}

// MARK: - KIP 客户端握手

enum SudokuKIPWire {
    static let magic: [UInt8] = [0x6b, 0x69, 0x70]
    static let clientHello: UInt8 = 0x01
    static let serverHello: UInt8 = 0x02
    static let openTCP: UInt8 = 0x10
    static let startMux: UInt8 = 0x11
    static let featAll: UInt32 = (1 << 0) | (1 << 1) | (1 << 2) | (1 << 4)

    static func frame(type: UInt8, payload: Data) -> Data {
        var out = Data(magic)
        out.append(type)
        out.append(UInt8((payload.count >> 8) & 0xff))
        out.append(UInt8(payload.count & 0xff))
        out.append(payload)
        return out
    }

    static func read(from session: SudokuSession) throws -> (UInt8, Data) {
        let header = try session.readExactlyApp(6)
        guard Array(header[0..<3]) == magic else {
            throw SudokuCoreError.message("bad kip magic")
        }
        let len = Int(header[4]) << 8 | Int(header[5])
        guard len <= 64 * 1024 else { throw SudokuCoreError.message("kip payload too large") }
        let payload = len > 0 ? try session.readExactlyApp(len) : []
        return (header[3], Data(payload))
    }

    static func address(host: String, port: UInt16) -> Data {
        var out = Data()
        if let v4 = sudokuIPv4(host) {
            out.append(0x01); out.append(contentsOf: v4)
        } else if let v6 = sudokuIPv6(host) {
            out.append(0x04); out.append(contentsOf: v6)
        } else {
            let bytes = Array(host.utf8)
            out.append(0x03); out.append(UInt8(bytes.count)); out.append(contentsOf: bytes)
        }
        out.append(UInt8(port >> 8)); out.append(UInt8(port & 0xff))
        return out
    }

    private static func sudokuIPv4(_ s: String) -> [UInt8]? {
        let parts = s.split(separator: ".")
        guard parts.count == 4 else { return nil }
        var out: [UInt8] = []
        for p in parts {
            guard let v = UInt8(p) else { return nil }
            out.append(v)
        }
        return out
    }

    private static func sudokuIPv6(_ s: String) -> [UInt8]? {
        var addr = in6_addr()
        guard s.withCString({ inet_pton(AF_INET6, $0, &addr) }) == 1 else { return nil }
        return withUnsafeBytes(of: &addr) { Array($0) }
    }
}

struct SudokuClientConfig {
    var server: String
    var port: UInt16
    var key: String
    var aeadMethod: String
    var tableType: String
    var customTable: String
    var paddingMin: Int
    var paddingMax: Int
    var pureDownlink: Bool
    var mask: SudokuHTTPMaskConfig
}

enum SudokuClient {
    static func connect(_ cfg: SudokuClientConfig, targetHost: String,
                        targetPort: UInt16, timeout: TimeInterval = 15) throws -> SudokuSession {
        let session = try handshake(cfg, timeout: timeout)
        let address = SudokuKIPWire.address(host: targetHost, port: targetPort)
        try session.writeApp(Array(SudokuKIPWire.frame(type: SudokuKIPWire.openTCP,
                                                       payload: address)))
        return session
    }

    /// multiplex=on：握手后发 StartMux，之后同一条会话承载多条逻辑流。
    static func multiplex(_ cfg: SudokuClientConfig,
                          timeout: TimeInterval = 15) throws -> SudokuMuxSession {
        let session = try handshake(cfg, timeout: timeout)
        try session.writeApp(Array(SudokuKIPWire.frame(type: SudokuKIPWire.startMux,
                                                       payload: Data())))
        return SudokuMuxSession(session: session)
    }

    static func handshake(_ cfg: SudokuClientConfig,
                          timeout: TimeInterval = 15) throws -> SudokuSession {
        guard !cfg.server.isEmpty, cfg.port > 0 else {
            throw SudokuCoreError.message("server/port is required")
        }
        guard !cfg.key.isEmpty else { throw SudokuCoreError.message("key is required") }

        let seed = try SudokuCrypto.clientSeed(cfg.key)
        let transport = try openTransport(cfg, seed: seed, timeout: timeout)

        let table = try SudokuTable.table(key: seed, mode: cfg.tableType,
                                          customPattern: cfg.customTable)
        let keys = SudokuCrypto.pskDirectionalBases(seed: seed)
        guard let record = SudokuRecordLayer(method: cfg.aeadMethod,
                                             baseSend: keys.c2s, baseRecv: keys.s2c) else {
            throw SudokuCoreError.message("invalid aead-method \(cfg.aeadMethod)")
        }
        let encoder = SudokuPureEncoder(table: table, rng: SudokuWY.seeded(),
                                        paddingMin: cfg.paddingMin, paddingMax: cfg.paddingMax)
        let downlinkTable = table.opposite ?? table
        let decoder: SudokuWireDecoder = cfg.pureDownlink
            ? SudokuPureDecoder(table: downlinkTable)
            : SudokuPackedDecoder(table: downlinkTable)
        let session = SudokuSession(transport: transport, record: record,
                                    encoder: encoder, decoder: decoder)

        let ephemeral = SudokuCrypto.x25519()
        let nonce = sudokuRandomData(16)
        let publicKey = ephemeral.publicKey.rawRepresentation

        var hello = Data()
        var timestamp = Int64(Date().timeIntervalSince1970).bigEndian
        withUnsafeBytes(of: &timestamp) { hello.append(contentsOf: $0) }
        hello.append(SudokuCrypto.userHash(key: cfg.key))
        hello.append(nonce)
        hello.append(publicKey)
        var features = SudokuKIPWire.featAll.bigEndian
        withUnsafeBytes(of: &features) { hello.append(contentsOf: $0) }
        try session.writeApp(Array(SudokuKIPWire.frame(type: SudokuKIPWire.clientHello,
                                                       payload: hello)))

        let (type, payload) = try SudokuKIPWire.read(from: session)
        guard type == SudokuKIPWire.serverHello else {
            throw SudokuCoreError.message("unexpected handshake message \(type)")
        }
        guard payload.count == 16 + 32 + 4 else {
            throw SudokuCoreError.message("bad server hello length \(payload.count)")
        }
        let serverNonce = payload.prefix(16)
        let serverPub = payload.subdata(in: 16..<48)
        let selectedFeatures = payload.subdata(in: 48..<52).reduce(UInt32(0)) {
            ($0 << 8) | UInt32($1)
        }
        let _ = selectedFeatures
        guard serverNonce == nonce else {
            throw SudokuCoreError.message("handshake nonce mismatch")
        }
        guard let shared = SudokuCrypto.sharedSecret(ephemeral, peerPub: serverPub) else {
            throw SudokuCoreError.message("x25519 failed")
        }
        let sessionKeys = SudokuCrypto.sessionDirectionalBases(seed: seed, shared: shared,
                                                                nonce: nonce)
        record.rekey(baseSend: sessionKeys.c2s, baseRecv: sessionKeys.s2c)
        return session
    }

    /// 按 http-mask-mode 选择底层字节通道：直连 TCP、HTTP split 隧道或 WebSocket。
    private static func openTransport(_ cfg: SudokuClientConfig, seed: String,
                                      timeout: TimeInterval) throws -> SudokuByteStream {
        if cfg.mask.enabled && cfg.mask.mode.usesHTTPTunnel {
            let opts = SudokuTunnelOptions(
                host: cfg.server, port: cfg.port, tls: cfg.mask.tls,
                hostHeader: sudokuCanonicalHost(cfg.mask.host.isEmpty ? cfg.server : cfg.mask.host,
                                                port: cfg.port, tls: cfg.mask.tls),
                pathRoot: cfg.mask.pathRoot, mode: cfg.mask.mode,
                authKey: seed, timeout: timeout)
            if cfg.mask.mode == .ws {
                return try SudokuWSConn.dial(opts)
            }
            return try SudokuTunnelConn.dial(opts)
        }
        let tcp = try ByteTCP(host: cfg.server, port: cfg.port)
        try tcp.start(timeout: timeout)
        if cfg.mask.enabled {
            try tcp.send(httpMaskHeader(host: sudokuCanonicalHost(cfg.server, port: cfg.port,
                                                                  tls: false)))
        }
        return tcp
    }

    private static func httpMaskHeader(host: String) -> Data {
        let paths = ["/api/v1/upload", "/data/sync", "/uploads/raw", "/api/report",
                     "/feed/update", "/v2/events", "/v1/telemetry", "/session",
                     "/stream", "/ws"]
        let agents = [
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Safari/605.1.15",
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
        ]
        var rng = SystemRandomNumberGenerator()
        let path = paths.randomElement(using: &rng) ?? "/api/v1/upload"
        let agent = agents.randomElement(using: &rng) ?? agents[0]
        let length = Int.random(in: 4096...1_048_576, using: &rng)
        let text = "POST \(path) HTTP/1.1\r\nHost: \(host)\r\nUser-Agent: \(agent)\r\n"
            + "Accept: */*\r\nAccept-Language: en-US,en;q=0.9\r\n"
            + "Accept-Encoding: gzip, deflate\r\nConnection: keep-alive\r\n"
            + "Content-Type: application/octet-stream\r\nContent-Length: \(length)\r\n\r\n"
        return Data(text.utf8)
    }
}

func sudokuRandomData(_ n: Int) -> Data {
    var rng = SystemRandomNumberGenerator()
    var out = Data(capacity: n)
    for _ in 0..<n { out.append(UInt8.random(in: .min ... .max, using: &rng)) }
    return out
}


// MARK: - Sudoku 原生拨号器

/// Sudoku 客户端。
///
/// 线上分层（与 mihomo transport/sudoku 一致）：
///
///     KIP 明文 → RecordConn（u16 长度 + epoch/seq 头 + AEAD）→ Sudoku 混淆 → TCP
///
/// 混淆表是用 key 的前 8 字节（SHA-256）作 Go math/rand 种子，把 288 个 4x4
/// 数独网格洗牌后，用四个提示字节表示一个明文字节。`table-type` 决定上下行
/// 布局；`enable-pure-downlink`（默认 true）让下行也用同一套纯 Sudoku 编码，
/// 否则下行是 packed 位打包格式。
///
/// HTTP 伪装支持 legacy（假的 HTTP 头后转原始流）与隧道模式
/// （stream/poll/auto/ws）；multiplex=on 时一条 Sudoku 会话上复用多条逻辑流。
final class SudokuDialer: ProxyDialer, @unchecked Sendable {
    static var types: [String] { ["sudoku"] }

    /// off：每条目标一条会话；auto：复用 HTTPMask 底层连接（每个目标仍是
    /// 独立会话）；on：一条会话上多路复用逻辑流。
    static func multiplexSupported(_ raw: String) -> Bool {
        let mode = raw.trimmingCharacters(in: .whitespaces).lowercased()
        return mode.isEmpty || mode == "off" || mode == "auto" || mode == "on"
    }

    private let clientConfig: SudokuClientConfig?
    private let configError: String?

    /// multiplex=on 时按节点复用同一份 Sudoku 会话。
    private let muxLock = NSLock()
    private var muxSession: SudokuMuxSession?

    deinit {
        muxSession?.close(with: nil)
    }

    init(name: String, config: [String: String],
         maps: [String: [String: String]] = [:]) {
        let server = (config["server"] ?? "").trimmingCharacters(in: .whitespaces)
        let port = UInt16(config["port"] ?? "") ?? 0
        let key = (config["key"] ?? "").trimmingCharacters(in: .whitespaces)
        let aead = config["aead-method"] ?? "chacha20-poly1305"
        let tableType = config["table-type"] ?? "prefer_entropy"
        let paddingMin = Int(config["padding-min"] ?? "") ?? 10
        let paddingMax = Int(config["padding-max"] ?? "") ?? 30
        let pureDownlink: Bool = config["enable-pure-downlink"] == nil
            ? true : config.bool("enable-pure-downlink")
        let mask = SudokuHTTPMaskConfig(config: config, maps: maps)

        var error: String?
        if server.isEmpty || port == 0 {
            error = "sudoku 需要 server 与 port"
        } else if key.isEmpty {
            error = "sudoku 需要 key"
        } else if SudokuRecordLayer.Method(aead) == nil {
            error = "sudoku 不支持 aead-method=\(aead)"
        } else if SudokuASCIIMode.parse(tableType) == nil {
            error = "sudoku 不支持 table-type=\(tableType)"
        } else if paddingMin < 0 || paddingMin > 100 || paddingMax < paddingMin || paddingMax > 100 {
            error = "sudoku 的 padding 必须在 0...100 且 max >= min"
        } else if let bytes = sudokuHexData(key), bytes.count == 64,
                  !SudokuEd25519.isValidSplitKey(key) {
            error = "sudoku 的 64 字节拆分私钥不合法（两半必须 < L）"
        } else if !mask.validPathRoot {
            error = "sudoku 的 http-mask-path-root 必须是单个 [A-Za-z0-9_-] 路径段"
        } else if !mask.host.isEmpty,
                  mask.host.lowercased() != server.lowercased() {
            error = "sudoku 的 http-mask-host 与 server 不同时需要独立的 TLS SNI，暂不支持"
        } else if !SudokuDialer.multiplexSupported(mask.multiplex) {
            error = "sudoku 的 multiplex=\(mask.multiplex) 尚未原生支持"
        } else {
            error = nil
        }

        if let error {
            configError = error
            clientConfig = nil
        } else {
            configError = nil
            clientConfig = SudokuClientConfig(
                server: server, port: port, key: key,
                aeadMethod: aead, tableType: tableType,
                customTable: config["custom-table"] ?? "",
                paddingMin: paddingMin, paddingMax: paddingMax,
                pureDownlink: pureDownlink, mask: mask)
        }
    }

    static func supports(config: [String: String],
                         maps: [String: [String: String]] = [:]) -> Bool {
        let server = (config["server"] ?? "").trimmingCharacters(in: .whitespaces)
        guard !server.isEmpty,
              let port = UInt16(config["port"] ?? ""), port > 0,
              !(config["key"] ?? "").trimmingCharacters(in: .whitespaces).isEmpty else {
            return false
        }
        let aead = config["aead-method"] ?? "chacha20-poly1305"
        guard SudokuRecordLayer.Method(aead) != nil else { return false }
        let tableType = config["table-type"] ?? "prefer_entropy"
        guard SudokuASCIIMode.parse(tableType) != nil else { return false }

        let paddingMin = Int(config["padding-min"] ?? "") ?? 10
        let paddingMax = Int(config["padding-max"] ?? "") ?? 30
        guard paddingMin >= 0, paddingMin <= 100,
              paddingMax >= paddingMin, paddingMax <= 100 else { return false }

        let mask = SudokuHTTPMaskConfig(config: config, maps: maps)
        guard mask.validPathRoot else { return false }
        guard mask.host.isEmpty || mask.host.lowercased() == server.lowercased() else {
            return false
        }
        guard SudokuDialer.multiplexSupported(mask.multiplex) else { return false }

        if let bytes = sudokuHexData(config["key"] ?? ""), bytes.count == 64,
           !SudokuEd25519.isValidSplitKey(config["key"] ?? "") {
            return false
        }

        if let custom = config["custom-table"], !custom.trimmingCharacters(in: .whitespaces).isEmpty {
            let cleaned = custom.replacingOccurrences(of: " ", with: "")
                .trimmingCharacters(in: .whitespaces).lowercased()
            guard cleaned.count == 8 else { return false }
            var x = 0, p = 0, v = 0
            for c in cleaned {
                switch c {
                case "x": x += 1
                case "p": p += 1
                case "v": v += 1
                default: return false
                }
            }
            guard x == 2, p == 2, v == 4 else { return false }
        }
        return true
    }

    func connect(host: String, port: UInt16,
                 queue: DispatchQueue,
                 completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        guard let clientConfig else {
            completion(.failure(DialerError.badConfig(configError ?? "sudoku 配置无效")))
            return
        }
        Task.detached(priority: .userInitiated) { [self] in
            do {
                let stream: ProxyStream
                if clientConfig.mask.multiplex == "on" {
                    stream = try dialMultiplex(clientConfig, host: host, port: port,
                                               queue: queue)
                    SDPDialerLog.log("sudoku mux ok \(host):\(port)")
                } else {
                    let session = try SudokuClient.connect(clientConfig, targetHost: host,
                                                           targetPort: port)
                    stream = SudokuProxyStream(session: session, queue: queue)
                    SDPDialerLog.log("sudoku ok \(host):\(port) aead=\(clientConfig.aeadMethod) pure=\(clientConfig.pureDownlink)")
                }
                queue.async { completion(.success(stream)) }
            } catch {
                SDPDialerLog.log("sudoku fail \(host):\(port) err=\(error)")
                queue.async {
                    completion(.failure(DialerError.transport("sudoku: \(error)")))
                }
            }
        }
    }

    /// 取当前可用 mux 会话；会话已失效时新建。
    private func obtainMux(_ cfg: SudokuClientConfig) throws -> SudokuMuxSession {
        muxLock.lock()
        if let mux = muxSession, !mux.isClosed {
            muxLock.unlock()
            return mux
        }
        let stale = muxSession
        muxSession = nil
        muxLock.unlock()
        stale?.close(with: nil)

        let created = try SudokuClient.multiplex(cfg)
        muxLock.lock()
        if let existing = muxSession, !existing.isClosed {
            muxLock.unlock()
            created.close(with: nil)
            return existing
        }
        muxSession = created
        muxLock.unlock()
        return created
    }

    private func dialMultiplex(_ cfg: SudokuClientConfig, host: String, port: UInt16,
                               queue: DispatchQueue) throws -> ProxyStream {
        let address = SudokuKIPWire.address(host: host, port: port)
        var lastError: Error?
        for _ in 0..<2 {
            let mux = try obtainMux(cfg)
            do {
                let stream = try mux.openStream(address: address)
                return SudokuMuxProxyStream(stream: stream, queue: queue)
            } catch {
                lastError = error
                muxLock.lock()
                if muxSession === mux { muxSession = nil }
                muxLock.unlock()
                mux.close(with: error)
            }
        }
        throw lastError ?? SudokuCoreError.message("mux 建流失败")
    }
}

/// 把 SudokuSession 暴露成转发层的字节流。
final class SudokuProxyStream: ProxyStream, @unchecked Sendable {
    private let session: SudokuSession
    private let queue: DispatchQueue
    private let sendQueue = DispatchQueue(label: "sudoku.send")
    private let recvQueue = DispatchQueue(label: "sudoku.recv")
    var onFailure: ((Error) -> Void)?

    init(session: SudokuSession, queue: DispatchQueue) {
        self.session = session
        self.queue = queue
    }

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        let bytes = [UInt8](data)
        sendQueue.async { [self] in
            do {
                try session.writeApp(bytes)
                queue.async { completion(nil) }
            } catch {
                queue.async { completion(error) }
            }
        }
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        recvQueue.async { [self] in
            do {
                let bytes = try session.readApp(max: maximumLength)
                let data = bytes.isEmpty ? nil : Data(bytes)
                queue.async { completion(data, bytes.isEmpty, nil) }
            } catch SudokuCoreError.eof {
                queue.async { completion(nil, true, nil) }
            } catch {
                let notify = onFailure
                queue.async {
                    completion(nil, true, error)
                    notify?(error)
                }
            }
        }
    }

    func finishSend() {
        session.transport.finishSend()
    }

    func cancel() {
        session.transport.cancel()
    }
}
enum MieruError: LocalizedError {
    case message(String)
    case eof

    var errorDescription: String? {
        switch self {
        case .message(let s): return "mieru: \(s)"
        case .eof: return "mieru: connection closed"
        }
    }
}

// MARK: - 密码学

enum MieruCrypto {
    static func sha256(_ data: Data) -> Data { Data(SHA256.hash(data: data)) }

    static func pbkdf2SHA256(password: Data, salt: Data, iterations: Int, keyLen: Int) -> Data {
        let key = SymmetricKey(data: password)
        let blockCount = (keyLen + 31) / 32
        var out = Data()
        for block in 1...blockCount {
            var counter = Data()
            var be = UInt32(block).bigEndian
            withUnsafeBytes(of: &be) { counter.append(contentsOf: $0) }
            var u = Data(HMAC<SHA256>.authenticationCode(for: salt + counter, using: key))
            var t = u
            if iterations > 1 {
                for _ in 1..<iterations {
                    u = Data(HMAC<SHA256>.authenticationCode(for: u, using: key))
                    for i in 0..<t.count { t[i] ^= u[i] }
                }
            }
            out.append(t)
        }
        return out.prefix(keyLen)
    }

    /// XChaCha20 = HChaCha20(key, nonce[0..16]) + ChaCha20-Poly1305(00 00 00 00 || nonce[16..24])
    static func hchaCha20(key: Data, nonce: Data) -> Data {
        var state = [UInt32](repeating: 0, count: 16)
        state[0] = 0x6170_7865
        state[1] = 0x3320_646e
        state[2] = 0x7962_2d32
        state[3] = 0x6b20_6574
        let kb = [UInt8](key)
        let nb = [UInt8](nonce)
        for i in 0..<8 { state[4 + i] = le32(kb, i * 4) }
        for i in 0..<4 { state[12 + i] = le32(nb, i * 4) }

        func qr(_ a: Int, _ b: Int, _ c: Int, _ d: Int) {
            state[a] &+= state[b]; state[d] ^= state[a]; state[d] = rotl(state[d], 16)
            state[c] &+= state[d]; state[b] ^= state[c]; state[b] = rotl(state[b], 12)
            state[a] &+= state[b]; state[d] ^= state[a]; state[d] = rotl(state[d], 8)
            state[c] &+= state[d]; state[b] ^= state[c]; state[b] = rotl(state[b], 7)
        }
        for _ in 0..<10 {
            qr(0, 4, 8, 12); qr(1, 5, 9, 13); qr(2, 6, 10, 14); qr(3, 7, 11, 15)
            qr(0, 5, 10, 15); qr(1, 6, 11, 12); qr(2, 7, 8, 13); qr(3, 4, 9, 14)
        }
        var out: [UInt8] = []
        for i in 0..<4 { appendLE(&out, state[i]) }
        for i in 0..<4 { appendLE(&out, state[12 + i]) }
        return Data(out)
    }

    private static func rotl(_ x: UInt32, _ n: UInt32) -> UInt32 {
        (x << n) | (x >> (32 - n))
    }

    private static func le32(_ b: [UInt8], _ off: Int) -> UInt32 {
        UInt32(b[off]) | UInt32(b[off + 1]) << 8 | UInt32(b[off + 2]) << 16 | UInt32(b[off + 3]) << 24
    }

    private static func appendLE(_ out: inout [UInt8], _ v: UInt32) {
        out.append(UInt8(v & 0xff))
        out.append(UInt8((v >> 8) & 0xff))
        out.append(UInt8((v >> 16) & 0xff))
        out.append(UInt8((v >> 24) & 0xff))
    }

    static func xSeal(key: Data, nonce24: Data, plaintext: Data) -> Data {
        let subkey = hchaCha20(key: key, nonce: nonce24.prefix(16))
        var nonce12 = Data(repeating: 0, count: 4)
        nonce12.append(nonce24.suffix(8))
        do {
            let box = try ChaChaPoly.seal(plaintext, using: SymmetricKey(data: subkey),
                                          nonce: try ChaChaPoly.Nonce(data: nonce12))
            return box.ciphertext + box.tag
        } catch {
            fatalError("mieru XChaCha20 seal failed: \(error)")
        }
    }

    static func xOpen(key: Data, nonce24: Data, ciphertext: Data) -> Data? {
        let subkey = hchaCha20(key: key, nonce: nonce24.prefix(16))
        var nonce12 = Data(repeating: 0, count: 4)
        nonce12.append(nonce24.suffix(8))
        guard let box = try? ChaChaPoly.SealedBox(nonce: try ChaChaPoly.Nonce(data: nonce12),
                                                  ciphertext: ciphertext.prefix(ciphertext.count - 16),
                                                  tag: ciphertext.suffix(16)) else { return nil }
        return try? ChaChaPoly.open(box, using: SymmetricKey(data: subkey))
    }
}

/// mieru 的有状态 XChaCha20-Poly1305：首次收发带 24 字节 nonce，
/// 之后 nonce 按大端 +1，不再出现在线上。
struct MieruCipher {
    let key: Data
    let userName: Data
    private var nonce: [UInt8]?

    init(key: Data, userName: String) {
        self.key = key
        self.userName = Data(userName.utf8)
    }

    mutating func encrypt(_ plaintext: Data) -> Data {
        if nonce == nil {
            var n = mieruRandomBytes(24)
            mieruApplyUserHint(&n, userName: userName)
            nonce = n
            var out = Data(n)
            out.append(MieruCrypto.xSeal(key: key, nonce24: Data(n), plaintext: plaintext))
            return out
        }
        mieruIncrementNonce(&nonce!)
        return MieruCrypto.xSeal(key: key, nonce24: Data(nonce!), plaintext: plaintext)
    }

    mutating func decrypt(_ ciphertext: Data) -> Data? {
        if nonce == nil {
            guard ciphertext.count >= 24 + 16 else { return nil }
            let n = [UInt8](ciphertext.prefix(24))
            nonce = n
            return MieruCrypto.xOpen(key: key, nonce24: Data(n),
                                     ciphertext: Data(ciphertext.dropFirst(24)))
        }
        mieruIncrementNonce(&nonce!)
        return MieruCrypto.xOpen(key: key, nonce24: Data(nonce!), ciphertext: ciphertext)
    }
}

private func mieruApplyUserHint(_ nonce: inout [UInt8], userName: Data) {
    guard !userName.isEmpty else { return }
    var input = Data(userName)
    input.append(contentsOf: nonce.prefix(16))
    let digest = MieruCrypto.sha256(input)
    nonce[(nonce.count - 4)..<nonce.count] = Array(digest.prefix(4))[...]
}

private func mieruIncrementNonce(_ nonce: inout [UInt8]) {
    var i = nonce.count - 1
    while i >= 0 {
        nonce[i] = nonce[i] &+ 1
        if nonce[i] != 0 { break }
        i -= 1
    }
}

func mieruRandomBytes(_ n: Int) -> [UInt8] {
    var rng = SystemRandomNumberGenerator()
    var out: [UInt8] = []
    for _ in 0..<n { out.append(UInt8.random(in: .min ... .max, using: &rng)) }
    return out
}

// MARK: - 元数据 / 分段

enum MieruProtocol {
    static let openSessionRequest: UInt8 = 2
    static let openSessionResponse: UInt8 = 3
    static let closeSessionRequest: UInt8 = 4
    static let closeSessionResponse: UInt8 = 5
    static let dataClientToServer: UInt8 = 6
    static let dataServerToClient: UInt8 = 7
    static let ackClientToServer: UInt8 = 8
    static let ackServerToClient: UInt8 = 9
    static let dataClientToServerLowEntropy: UInt8 = 10
    static let dataServerToClientLowEntropy: UInt8 = 11

    static func isSession(_ p: UInt8) -> Bool { p >= 2 && p <= 5 }
    static func isDataAck(_ p: UInt8) -> Bool { p >= 6 && p <= 11 }
    static func isAck(_ p: UInt8) -> Bool { p == 8 || p == 9 }
    static func isLowEntropy(_ p: UInt8) -> Bool { p == 10 || p == 11 }
}

struct MieruMetadata {
    var data = [UInt8](repeating: 0, count: 32)

    static func session(protocol p: UInt8, sessionID: UInt32, seq: UInt32,
                        status: UInt8 = 0, payloadLen: UInt16, suffixLen: UInt8) -> MieruMetadata {
        var m = MieruMetadata()
        m.data[0] = p
        bePut(&m.data, 2, UInt32(Date().timeIntervalSince1970 / 60))
        bePut(&m.data, 6, sessionID)
        bePut(&m.data, 10, seq)
        m.data[14] = status
        bePut(&m.data, 15, payloadLen)
        m.data[17] = suffixLen
        return m
    }

    static func data(protocol p: UInt8, sessionID: UInt32, seq: UInt32,
                     unAckSeq: UInt32, windowSize: UInt16, fragment: UInt8,
                     prefixLen: UInt8, payloadLen: UInt16,
                     suffixLen: UInt8, lowEntropyMode: UInt8 = 0,
                     lowEntropyMask: UInt32 = 0, extractedPayloadLen: UInt16 = 0,
                     lowEntropyRotation: UInt8 = 0) -> MieruMetadata {
        var m = MieruMetadata()
        m.data[0] = p
        m.data[1] = lowEntropyMode
        bePut(&m.data, 2, UInt32(Date().timeIntervalSince1970 / 60))
        bePut(&m.data, 6, sessionID)
        bePut(&m.data, 10, seq)
        bePut(&m.data, 14, unAckSeq)
        bePut(&m.data, 18, windowSize)
        m.data[20] = fragment
        m.data[21] = prefixLen
        bePut(&m.data, 22, payloadLen)
        m.data[24] = suffixLen
        bePut(&m.data, 25, lowEntropyMask)
        bePut(&m.data, 29, extractedPayloadLen)
        m.data[31] = lowEntropyRotation
        return m
    }

    var protocolType: UInt8 { data[0] }
    var sessionID: UInt32 { beGet(m: data, 6) }
    var seq: UInt32 { beGet(m: data, 10) }
    var status: UInt8 { data[14] }
    var payloadLen: UInt16 { UInt16(data[15]) << 8 | UInt16(data[16]) }
    var sessionSuffixLen: UInt8 { data[17] }
    var prefixLen: UInt8 { data[21] }
    var suffixLen: UInt8 { data[24] }
    var dataPayloadLen: UInt16 { UInt16(data[22]) << 8 | UInt16(data[23]) }
    var lowEntropyMode: UInt8 { data[1] }
    var lowEntropyMask: UInt32 { beGet(m: data, 25) }
    var extractedPayloadLen: UInt16 { UInt16(data[29]) << 8 | UInt16(data[30]) }
    var lowEntropyRotation: UInt8 { data[31] }
}

private func bePut<T: FixedWidthInteger>(_ m: inout [UInt8], _ off: Int, _ v: T) {
    var be = v.bigEndian
    withUnsafeBytes(of: &be) { raw in
        for (i, b) in raw.enumerated() { m[off + i] = b }
    }
}

private func beGet<T: FixedWidthInteger>(m: [UInt8], _ off: Int) -> T {
    var v: T = 0
    withUnsafeMutableBytes(of: &v) { raw in
        for i in 0..<MemoryLayout<T>.size { raw[i] = m[off + i] }
    }
    return T(bigEndian: v)
}

// MARK: - 会话

struct MieruClientConfig {
    var server: String
    var port: UInt16
    var username: String
    var password: String
    var trafficPattern: MieruTrafficPattern? = nil
}

fileprivate struct MieruSegment {
    var protocolType: UInt8
    var sessionID: UInt32
    var seq: UInt32
    var status: UInt8
    var payload: Data
}

final class MieruSession: @unchecked Sendable {
    let tcp: ByteTCP
    private var sendCipher: MieruCipher
    private var recvCipher: MieruCipher
    let sessionID: UInt32
    /// traffic-pattern 显式启用 low-entropy 时，上行数据段按该模式编码。
    let lowEntropy: MieruLowEntropy.Config?
    /// 发送侧填充上限（prefix = middle，suffix = end）。
    private let maxMiddlePaddingLen: Int
    private let maxEndPaddingLen: Int
    /// 供自检断言最近一次写出的填充长度。
    private(set) var lastWrittenPadding: (prefix: Int, suffix: Int) = (0, 0)
    private var sendSeq: UInt32
    private var closed = false
    private var recvStarted = false
    fileprivate(set) var readBuffer = Data()

    init(tcp: ByteTCP, key: Data, username: String, sessionID: UInt32,
         trafficPattern: MieruTrafficPattern? = nil) {
        self.tcp = tcp
        self.sendCipher = MieruCipher(key: key, userName: username)
        self.recvCipher = MieruCipher(key: key, userName: username)
        self.sessionID = sessionID
        self.lowEntropy = trafficPattern?.lowEntropy
        self.maxMiddlePaddingLen = trafficPattern?.maxMiddlePaddingLen ?? 0
        self.maxEndPaddingLen = trafficPattern?.maxEndPaddingLen ?? 0
        self.sendSeq = 1
    }

    func writeApp(_ data: Data) throws {
        var offset = 0
        // low-entropy 会放大载荷（mode 32 翻倍），chunk 取 16KB 保证编码后 < 65535。
        let maxChunk = lowEntropy == nil ? 32 * 1024 : 16 * 1024
        while offset < data.count {
            let n = min(maxChunk, data.count - offset)
            let chunk = data.subdata(in: offset..<(offset + n))
            offset += n
            // prefix/suffix 填充由 traffic-pattern 的 padding 上限决定；不加密，
            // 对端按 metadata 的长度字段跳过。
            let prefix = MieruTrafficPattern.makePadding(maxLen: maxMiddlePaddingLen)
            let suffix = MieruTrafficPattern.makePadding(maxLen: maxEndPaddingLen)
            lastWrittenPadding = (prefix.count, suffix.count)
            if let lowEntropy {
                // metadata 与 payload 是两次独立的 AEAD，顺序必须与线上一致：
                // 先加密 metadata（nonce 在前），再加密 payload。
                let mask = MieruLowEntropy.randomHalfMask(lowEntropy.mode)
                let encodedLen = MieruLowEntropy.encodedLength(for: n, mode: lowEntropy.mode)
                let meta = MieruMetadata.data(
                    protocol: MieruProtocol.dataClientToServerLowEntropy,
                    sessionID: sessionID, seq: sendSeq, unAckSeq: 0, windowSize: 256,
                    fragment: 0, prefixLen: UInt8(prefix.count), payloadLen: UInt16(encodedLen),
                    suffixLen: UInt8(suffix.count),
                    lowEntropyMode: lowEntropy.mode.rawValue, lowEntropyMask: mask,
                    extractedPayloadLen: UInt16(n), lowEntropyRotation: lowEntropy.rotation)
                sendSeq &+= 1
                var out = sendCipher.encrypt(Data(meta.data))
                out.append(contentsOf: prefix)
                let sealed = sendCipher.encrypt(chunk)
                let body = sealed.prefix(n)
                let tag = sealed.suffix(16)
                let encoded = MieruLowEntropy.encode([UInt8](body), mode: lowEntropy.mode,
                                                     halfMask: mask, rotation: lowEntropy.rotation)
                out.append(contentsOf: encoded)
                out.append(tag)
                out.append(contentsOf: suffix)
                try tcp.send(out)
            } else {
                let meta = MieruMetadata.data(protocol: MieruProtocol.dataClientToServer,
                                              sessionID: sessionID, seq: sendSeq,
                                              unAckSeq: 0, windowSize: 256, fragment: 0,
                                              prefixLen: UInt8(prefix.count),
                                              payloadLen: UInt16(n),
                                              suffixLen: UInt8(suffix.count))
                sendSeq &+= 1
                var out = sendCipher.encrypt(Data(meta.data))
                out.append(contentsOf: prefix)
                out.append(sendCipher.encrypt(chunk))
                out.append(contentsOf: suffix)
                try tcp.send(out)
            }
        }
    }

    func readApp(max: Int) throws -> Data? {
        if !readBuffer.isEmpty {
            let n = min(max, readBuffer.count)
            let out = readBuffer.prefix(n)
            readBuffer.removeFirst(n)
            return out
        }
        while true {
            let seg = try readSegment()
            switch seg.protocolType {
            case MieruProtocol.dataServerToClient:
                if !seg.payload.isEmpty {
                    readBuffer.append(seg.payload)
                    let n = min(max, readBuffer.count)
                    let out = readBuffer.prefix(n)
                    readBuffer.removeFirst(n)
                    return out
                }
            case MieruProtocol.closeSessionRequest:
                try sendCloseResponse(seq: seg.seq)
                closed = true
                return nil
            case MieruProtocol.closeSessionResponse:
                closed = true
                return nil
            case MieruProtocol.ackServerToClient:
                continue
            case MieruProtocol.dataServerToClientLowEntropy:
                if !seg.payload.isEmpty {
                    readBuffer.append(seg.payload)
                    let n = min(max, readBuffer.count)
                    let out = readBuffer.prefix(n)
                    readBuffer.removeFirst(n)
                    return out
                }
            default:
                continue
            }
        }
    }

    func finishSend() throws {
        guard !closed else { return }
        let meta = MieruMetadata.session(protocol: MieruProtocol.closeSessionRequest,
                                         sessionID: sessionID, seq: sendSeq,
                                         payloadLen: 0, suffixLen: 0)
        sendSeq &+= 1
        try tcp.send(sendCipher.encrypt(Data(meta.data)))
    }

    private func sendCloseResponse(seq: UInt32) throws {
        let meta = MieruMetadata.session(protocol: MieruProtocol.closeSessionResponse,
                                         sessionID: sessionID, seq: sendSeq,
                                         payloadLen: 0, suffixLen: 0)
        sendSeq &+= 1
        try tcp.send(sendCipher.encrypt(Data(meta.data)))
    }

    private func readSegment() throws -> MieruSegment {
        let hasNonce = !recvStarted
        if hasNonce { recvStarted = true }
        let metaLen = 32 + 16 + (hasNonce ? 24 : 0)
        let encryptedMeta = try tcp.readExactly(metaLen)
        guard let metaPlain = recvCipher.decrypt(encryptedMeta), metaPlain.count == 32 else {
            throw MieruError.message("metadata decrypt failed")
        }
        var meta = MieruMetadata()
        meta.data = [UInt8](metaPlain)
        var payload = Data()
        if MieruProtocol.isSession(meta.protocolType) {
            let payloadLen = Int(meta.payloadLen)
            if payloadLen > 0 {
                let cipherText = try tcp.readExactly(payloadLen + 16)
                guard let plain = recvCipher.decrypt(cipherText) else {
                    throw MieruError.message("payload decrypt failed")
                }
                payload = plain
            }
            let suffix = Int(meta.sessionSuffixLen)
            if suffix > 0 { _ = try tcp.readExactly(suffix) }
        } else if MieruProtocol.isDataAck(meta.protocolType) {
            let prefix = Int(meta.prefixLen)
            if prefix > 0 { _ = try tcp.readExactly(prefix) }
            let payloadLen = Int(meta.dataPayloadLen)
            if payloadLen > 0 {
                let cipherText = try tcp.readExactly(payloadLen + 16)
                if MieruProtocol.isLowEntropy(meta.protocolType) {
                    guard let mode = MieruLowEntropy.Mode(rawValue: meta.lowEntropyMode) else {
                        throw MieruError.message("unknown low entropy mode \(meta.lowEntropyMode)")
                    }
                    let extractedLen = Int(meta.extractedPayloadLen)
                    guard let body = MieruLowEntropy.decode([UInt8](cipherText.prefix(payloadLen)),
                                                            extractedLen: extractedLen, mode: mode,
                                                            halfMask: meta.lowEntropyMask,
                                                            rotation: meta.lowEntropyRotation) else {
                        throw MieruError.message("low entropy payload decode failed")
                    }
                    var reconstructed = Data(body)
                    reconstructed.append(cipherText.suffix(16))
                    guard let plain = recvCipher.decrypt(reconstructed) else {
                        throw MieruError.message("payload decrypt failed")
                    }
                    payload = plain
                } else {
                    guard let plain = recvCipher.decrypt(cipherText) else {
                        throw MieruError.message("payload decrypt failed")
                    }
                    payload = plain
                }
            }
            let suffix = Int(meta.suffixLen)
            if suffix > 0 { _ = try tcp.readExactly(suffix) }
        } else {
            throw MieruError.message("unknown metadata protocol \(meta.protocolType)")
        }
        return MieruSegment(protocolType: meta.protocolType, sessionID: meta.sessionID,
                            seq: meta.seq, status: meta.status, payload: payload)
    }

    func sendOpenSession(request: Data) throws {
        let meta = MieruMetadata.session(protocol: MieruProtocol.openSessionRequest,
                                         sessionID: sessionID, seq: 0,
                                         payloadLen: UInt16(request.count), suffixLen: 0)
        var out = sendCipher.encrypt(Data(meta.data))
        out.append(sendCipher.encrypt(request))
        try tcp.send(out)
    }

    fileprivate func readHandshakeSegment() throws -> MieruSegment { try readSegment() }
}

enum MieruClient {
    /// SOCKS5 CONNECT：一条 mieru 会话承载一条 TCP 流。
    static func connect(_ cfg: MieruClientConfig, targetHost: String,
                        targetPort: UInt16, timeout: TimeInterval = 15) throws -> MieruSession {
        try open(cfg, command: 1, targetHost: targetHost, targetPort: targetPort,
                 timeout: timeout)
    }

    /// SOCKS5 UDP ASSOCIATE：会话内用 packet-over-stream 帧承载 UDP 数据报。
    static func connectUDP(_ cfg: MieruClientConfig, targetHost: String,
                           targetPort: UInt16, timeout: TimeInterval = 15) throws -> MieruSession {
        try open(cfg, command: 3, targetHost: targetHost, targetPort: targetPort,
                 timeout: timeout)
    }

    private static func open(_ cfg: MieruClientConfig, command: UInt8,
                             targetHost: String, targetPort: UInt16,
                             timeout: TimeInterval) throws -> MieruSession {
        guard !cfg.server.isEmpty, cfg.port > 0 else {
            throw MieruError.message("server/port is required")
        }
        guard !cfg.username.isEmpty, !cfg.password.isEmpty else {
            throw MieruError.message("username/password is required")
        }
        let tcp = try ByteTCP(host: cfg.server, port: cfg.port)
        try tcp.start(timeout: timeout)

        let key = deriveKey(username: cfg.username, password: cfg.password)
        let sessionID = UInt32.random(in: 1..<UInt32.max)
        let session = MieruSession(tcp: tcp, key: key, username: cfg.username,
                                   sessionID: sessionID, trafficPattern: cfg.trafficPattern)

        var request = Data([5, command, 0])
        request.append(socks5Address(host: targetHost, port: targetPort))

        try session.sendOpenSession(request: request)

        // 读 openSessionResponse + SOCKS5 响应
        var response = Data()
        while true {
            let seg = try session.readHandshakeSegment()
            switch seg.protocolType {
            case MieruProtocol.openSessionResponse:
                if seg.status != 0 {
                    throw MieruError.message("server rejected session (status \(seg.status))")
                }
                if !seg.payload.isEmpty { response.append(seg.payload) }
            case MieruProtocol.dataServerToClient:
                response.append(seg.payload)
            case MieruProtocol.closeSessionRequest, MieruProtocol.closeSessionResponse:
                throw MieruError.message("server closed the session during handshake")
            case MieruProtocol.ackServerToClient:
                continue
            default:
                continue
            }
            if response.count >= 4 {
                if let len = mieruSocks5ResponseLength(response), response.count >= len {
                    guard response[1] == 0 else {
                        throw MieruError.message("server returned socks5 error code \(response[1])")
                    }
                    session.readBuffer = Data(response.dropFirst(len))
                    return session
                }
            }
        }
    }

    private static func deriveKey(username: String, password: String) -> Data {
        var hashedInput = Data(password.utf8)
        hashedInput.append(0)
        hashedInput.append(Data(username.utf8))
        let hashedPassword = MieruCrypto.sha256(hashedInput)

        let now = Int64(Date().timeIntervalSince1970)
        let rounded = ((now + 60) / 120) * 120
        var be = UInt64(rounded).bigEndian
        let salt = MieruCrypto.sha256(Data(bytes: &be, count: 8))
        return MieruCrypto.pbkdf2SHA256(password: hashedPassword, salt: salt,
                                        iterations: 64, keyLen: 32)
    }

    static func socks5Address(host: String, port: UInt16) -> Data {
        var out = Data()
        if let v4 = mieruIPv4(host) {
            out.append(1); out.append(contentsOf: v4)
        } else if let v6 = mieruIPv6(host) {
            out.append(4); out.append(contentsOf: v6)
        } else {
            let bytes = Array(host.utf8)
            out.append(3); out.append(UInt8(bytes.count)); out.append(contentsOf: bytes)
        }
        out.append(UInt8(port >> 8)); out.append(UInt8(port & 0xff))
        return out
    }

    private static func mieruSocks5ResponseLength(_ data: Data) -> Int? {
        guard data.count >= 4 else { return nil }
        switch data[3] {
        case 1: return 10
        case 4: return 22
        case 3:
            guard data.count >= 5 else { return nil }
            return 4 + 1 + Int(data[4]) + 2
        default: return nil
        }
    }

    private static func mieruIPv4(_ s: String) -> [UInt8]? {
        let parts = s.split(separator: ".")
        guard parts.count == 4 else { return nil }
        var out: [UInt8] = []
        for p in parts {
            guard let v = UInt8(p) else { return nil }
            out.append(v)
        }
        return out
    }

    private static func mieruIPv6(_ s: String) -> [UInt8]? {
        var addr = in6_addr()
        guard s.withCString({ inet_pton(AF_INET6, $0, &addr) }) == 1 else { return nil }
        return withUnsafeBytes(of: &addr) { Array($0) }
    }
}


// MARK: - Mieru 原生拨号器

/// Mieru（TCP 传输）。
///
/// 线上格式（docs/protocol.md）：
///
///     XChaCha20-Poly1305（24 字节 nonce，首次发送带在线上，之后大端 +1）
///     segment = [nonce] | AEAD(32 字节 metadata) | [prefix padding] |
///               [AEAD(payload)] | suffix padding
///
/// 密钥 = PBKDF2-SHA256(SHA256(password||0||username), SHA256(BE64(rounded 2min)),
/// 64 次, 32 字节)。TCP 流本身可靠，所以协议里的 ACK/重传只用于 UDP；
/// 客户端只需处理 openSessionRequest/Response 与 data 段。
///
/// 支持 TCP 与 UDP（UDP 走 SOCKS5 UDP ASSOCIATE + packet-over-stream）；
/// `traffic-pattern` 显式启用 low-entropy 时上行/下行都走 8 字节 chunk 编码。
/// multiplexing 由每条目标连接一条 session 实现，行为等价。
final class MieruDialer: ProxyDialer, @unchecked Sendable {
    static var types: [String] { ["mieru"] }

    private let clientConfig: MieruClientConfig?
    private let portRange: ClosedRange<UInt16>?
    private let configError: String?

    init(name: String, config: [String: String],
         maps: [String: [String: String]] = [:]) {
        let server = (config["server"] ?? "").trimmingCharacters(in: .whitespaces)
        let username = (config["username"] ?? "").trimmingCharacters(in: .whitespaces)
        let password = config["password"] ?? ""
        let transport = (config["transport"] ?? "TCP").trimmingCharacters(in: .whitespaces).lowercased()
        let trafficPattern = (config["traffic-pattern"] ?? "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let fixedPort = UInt16(config["port"] ?? "")
        let range = MieruDialer.parsePortRange(config["port-range"] ?? "")

        var error: String?
        var chosenPort: UInt16 = 0
        if server.isEmpty {
            error = "mieru 需要 server"
        } else if username.isEmpty || password.isEmpty {
            error = "mieru 需要 username 与 password"
        } else if !transport.isEmpty && transport != "tcp" {
            error = "mieru 原生实现只支持 TCP 传输"
        } else if !trafficPattern.isEmpty
                    && !MieruTrafficPattern.isValid(trafficPattern) {
            error = "mieru 的 traffic-pattern 不是合法的 base64 protobuf"
        } else if let fixedPort, fixedPort > 0 {
            chosenPort = fixedPort
        } else if let range {
            chosenPort = UInt16.random(in: range)
        } else {
            error = "mieru 需要 port 或 port-range"
        }

        if let error {
            configError = error
            clientConfig = nil
            portRange = nil
        } else {
            configError = nil
            clientConfig = MieruClientConfig(
                server: server, port: chosenPort, username: username, password: password,
                trafficPattern: trafficPattern.isEmpty
                    ? nil : MieruTrafficPattern.parse(trafficPattern))
            portRange = (fixedPort != nil && fixedPort! > 0) ? nil : range
        }
    }

    static func supports(config: [String: String],
                         maps: [String: [String: String]] = [:]) -> Bool {
        let server = (config["server"] ?? "").trimmingCharacters(in: .whitespaces)
        guard !server.isEmpty,
              !(config["username"] ?? "").trimmingCharacters(in: .whitespaces).isEmpty,
              !(config["password"] ?? "").isEmpty else { return false }
        let transport = (config["transport"] ?? "TCP").trimmingCharacters(in: .whitespaces).lowercased()
        guard transport.isEmpty || transport == "tcp" else { return false }
        let trafficPattern = (config["traffic-pattern"] ?? "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        guard trafficPattern.isEmpty
                || MieruTrafficPattern.isValid(trafficPattern) else { return false }
        if let port = UInt16(config["port"] ?? ""), port > 0 { return true }
        return parsePortRange(config["port-range"] ?? "") != nil
    }

    private static func parsePortRange(_ raw: String) -> ClosedRange<UInt16>? {
        let text = raw.trimmingCharacters(in: .whitespaces)
        guard !text.isEmpty else { return nil }
        let parts = text.split(separator: "-")
        if parts.count == 1, let p = UInt16(parts[0]), p > 0 {
            return p...p
        }
        if parts.count == 2,
           let lo = UInt16(parts[0]), let hi = UInt16(parts[1]),
           lo > 0, hi >= lo {
            return lo...hi
        }
        return nil
    }

    func udpTransport(host: String, port: UInt16,
                      queue: DispatchQueue) -> UDPFlowTransport? {
        guard var cfg = clientConfig else { return nil }
        if let portRange {
            cfg.port = UInt16.random(in: portRange)
        }
        return MieruUDPTransport.make(config: cfg, targetHost: host, targetPort: port)
    }

    func connect(host: String, port: UInt16,
                 queue: DispatchQueue,
                 completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        guard var cfg = clientConfig else {
            completion(.failure(DialerError.badConfig(configError ?? "mieru 配置无效")))
            return
        }
        if let portRange {
            cfg.port = UInt16.random(in: portRange)
        }
        Task.detached(priority: .userInitiated) {
            do {
                let session = try MieruClient.connect(cfg, targetHost: host, targetPort: port)
                let stream = MieruProxyStream(session: session, queue: queue)
                SDPDialerLog.log("mieru ok \(host):\(port) server=\(cfg.server):\(cfg.port)")
                queue.async { completion(.success(stream)) }
            } catch {
                SDPDialerLog.log("mieru fail \(host):\(port) err=\(error)")
                queue.async {
                    completion(.failure(DialerError.transport("mieru: \(error)")))
                }
            }
        }
    }
}

final class MieruProxyStream: ProxyStream, @unchecked Sendable {
    private let session: MieruSession
    private let queue: DispatchQueue
    private let sendQueue = DispatchQueue(label: "mieru.send")
    private let recvQueue = DispatchQueue(label: "mieru.recv")
    var onFailure: ((Error) -> Void)?

    init(session: MieruSession, queue: DispatchQueue) {
        self.session = session
        self.queue = queue
    }

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        sendQueue.async { [self] in
            do {
                try session.writeApp(data)
                queue.async { completion(nil) }
            } catch {
                queue.async { completion(error) }
            }
        }
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        recvQueue.async { [self] in
            do {
                let data = try session.readApp(max: maximumLength)
                queue.async { completion(data, data == nil, nil) }
            } catch MieruError.eof {
                queue.async { completion(nil, true, nil) }
            } catch {
                let notify = onFailure
                queue.async {
                    completion(nil, true, error)
                    notify?(error)
                }
            }
        }
    }

    func finishSend() {
        sendQueue.async { [self] in
            do { try session.finishSend() } catch {}
        }
    }

    func cancel() {
        session.tcp.cancel()
    }
}
