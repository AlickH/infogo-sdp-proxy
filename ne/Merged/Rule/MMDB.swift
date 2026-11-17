import Foundation

/// MaxMind DB（`.mmdb`）只读解析器。
///
/// ## 为什么自己实现
///
/// 项目没有包管理器依赖，而 mmdb 的**只读路径**并不复杂：元数据 + 定长节点
/// 二分查找 + 数据记录解码。引入一条依赖链（以及它在无 SPM 工程里的接入
/// 成本）比自己写三百行更重。
///
/// ## 文件布局
///
/// ```
/// [搜索树]      node_count × record_size × 2 / 8 字节
/// [16 字节分隔]
/// [数据段]      map / string / uint 等类型编码的记录
/// [元数据]      \xAB\xCD\xEFMaxMind.com + 一个 map
/// ```
///
/// 查一个 IP：从根节点按位走 32 次（IPv4），走到叶子后拿到的值若大于
/// node_count 就是数据段偏移，解码那条记录取出 `country.iso_code`。
///
/// 只实现用到的东西：不写、不支持 cache container / 大整数 / float 数组。
/// 遇到不认识的类型返回 nil 而不是崩掉——数据库升级不该让 App 挂。
final class MMDBReader: @unchecked Sendable {
    private let bytes: [UInt8]
    private let nodeCount: Int
    private let recordSize: Int
    private let searchTreeSize: Int
    /// 数据段起点（跳过 16 字节分隔符）
    private let dataSectionStart: Int
    /// IPv4 在 IPv6 树里的起始节点（IPv6 库查 IPv4 要先走 96 个 0 位）
    private let ipv4StartNode: Int

    let databaseType: String
    let buildEpoch: UInt64

    // MARK: - 打开

    init?(data: Data) {
        self.bytes = [UInt8](data)
        // 元数据标记在文件末尾：从后往前找，避免把数据段里偶然的同样字节
        // 序列当成标记。
        let marker: [UInt8] = [0xAB, 0xCD, 0xEF, 0x4D, 0x61, 0x78, 0x4D,
                               0x69, 0x6E, 0x64, 0x2E, 0x63, 0x6F, 0x6D]
        guard let r = data.range(of: Data(marker), options: .backwards) else { return nil }
        let metaStart = data.distance(from: data.startIndex, to: r.upperBound)

        guard let (meta, _) = Self.decodeValue(bytes: bytes, offset: metaStart,
                                               dataSectionStart: metaStart) as (Any?, Int)?,
              let map = meta as? [String: Any] else { return nil }

        guard let nodes = map["node_count"] as? UInt64,
              let recSize = map["record_size"] as? UInt64,
              nodes > 0, nodes <= UInt64(bytes.count),
              recSize == 24 || recSize == 28 || recSize == 32 else { return nil }
        nodeCount = Int(nodes)
        recordSize = Int(recSize)
        let treeSize = nodeCount * (recordSize / 4)
        guard treeSize >= 0, treeSize <= bytes.count - 16 else { return nil }
        searchTreeSize = treeSize
        dataSectionStart = searchTreeSize + 16
        guard dataSectionStart < bytes.count else { return nil }
        databaseType = (map["database_type"] as? String) ?? ""
        buildEpoch = (map["build_epoch"] as? UInt64) ?? 0

        // 元数据读完后才知道节点大小，此时才能算 IPv4 起始节点。
        var node = 0
        var depth = 0
        while depth < 96, node < nodeCount {
            node = Self.record(in: bytes, node: node, right: false, recordSize: recordSize)
            depth += 1
        }
        ipv4StartNode = node
    }

    static func open(path: String) -> MMDBReader? {
        guard let data = FileManager.default.contents(atPath: path) else { return nil }
        return MMDBReader(data: data)
    }

    // MARK: - 查询

    /// 查一个 IPv4 地址，返回整条记录（原始 map）。
    func lookup(ipv4: UInt32) -> [String: Any]? {
        var node = ipv4StartNode
        var shift = 31
        while shift >= 0 {
            if node >= nodeCount { break }
            let bit = (ipv4 >> UInt32(shift)) & 1
            node = Self.record(in: bytes, node: node, right: bit == 1,
                               recordSize: recordSize)
            shift -= 1
        }
        guard node > nodeCount else { return nil }
        let offset = searchTreeSize + (node - nodeCount)
        return decodeMap(at: offset)
    }

    /// 国家代码（ISO 3166-1 alpha-2）。GeoIP2/GeoLite2-Country 用这个路径。
    func countryCode(ipv4: UInt32) -> String? {
        guard let rec = lookup(ipv4: ipv4),
              let country = rec["country"] as? [String: Any],
              let code = country["iso_code"] as? String, !code.isEmpty else { return nil }
        return code
    }

    /// 国家名（英文）。用于界面展示。
    func countryName(ipv4: UInt32) -> String? {
        guard let rec = lookup(ipv4: ipv4),
              let country = rec["country"] as? [String: Any],
              let names = country["names"] as? [String: Any],
              let name = names["en"] as? String, !name.isEmpty else { return nil }
        return name
    }

    /// ASN 与所属组织（GeoLite2-ASN 用这个路径）。
    func autonomousSystem(ipv4: UInt32) -> (number: UInt64, org: String?)? {
        guard let rec = lookup(ipv4: ipv4), let n = rec["autonomous_system_number"] as? UInt64 else {
            return nil
        }
        return (n, rec["autonomous_system_organization"] as? String)
    }

    // MARK: - 搜索树

    /// 一个节点的记录值：小于 node_count 是下一个节点，等于 node_count 表示
    /// 没有数据，大于则是数据段指针。
    private static func record(in bytes: [UInt8], node: Int, right: Bool,
                               recordSize: Int) -> Int {
        guard node >= 0 else { return 0 }
        let base = node * (recordSize / 4)
        let width = recordSize / 4
        guard base >= 0, base + width <= bytes.count else { return 0 }
        switch recordSize {
        case 24:
            let o = base + (right ? 3 : 0)
            return Int(bytes[o]) << 16 | Int(bytes[o + 1]) << 8 | Int(bytes[o + 2])
        case 28:
            // 28 位：左记录是前 3 字节 + 中间字节的高 4 位；
            // 右记录是中间字节的低 4 位 + 后 3 字节。
            let mid = bytes[base + 3]
            if right {
                return Int(mid & 0x0F) << 24 | Int(bytes[base + 4]) << 16
                    | Int(bytes[base + 5]) << 8 | Int(bytes[base + 6])
            }
            return Int(mid & 0xF0) << 20 | Int(bytes[base]) << 16
                | Int(bytes[base + 1]) << 8 | Int(bytes[base + 2])
        case 32:
            let o = base + (right ? 4 : 0)
            return Int(bytes[o]) << 24 | Int(bytes[o + 1]) << 16
                | Int(bytes[o + 2]) << 8 | Int(bytes[o + 3])
        default:
            return 0
        }
    }

    // MARK: - 数据记录解码

    private func decodeMap(at offset: Int) -> [String: Any]? {
        let (value, _) = Self.decodeValue(bytes: bytes, offset: offset,
                                          dataSectionStart: dataSectionStart)
        return value as? [String: Any]
    }

    /// 解一个值，返回 (值, 下一个位置的字节偏移)。
    ///
    /// `dataSectionStart` 只用于数据段内部的指针（存的是相对数据段起点的偏移）。
    private static func decodeValue(bytes: [UInt8], offset: Int,
                                    dataSectionStart: Int) -> (Any?, Int) {
        guard offset < bytes.count else { return (nil, offset) }
        let ctrl = bytes[offset]
        var p = offset + 1

        // 指针是特例：它自己就是「跳到别处读」，没有常规的 size 语义。
        let rawType = ctrl >> 5
        if rawType == 1 {
            let selector = (ctrl >> 3) & 0x3
            var value = 0
            switch selector {
            case 0:
                guard p < bytes.count else { return (nil, p) }
                value = Int(ctrl & 0x7) << 8 | Int(bytes[p]); p += 1
            case 1:
                guard p + 1 < bytes.count else { return (nil, p) }
                value = (Int(ctrl & 0x7) << 16 | Int(bytes[p]) << 8
                         | Int(bytes[p + 1])) + 2048
                p += 2
            case 2:
                guard p + 2 < bytes.count else { return (nil, p) }
                value = (Int(ctrl & 0x7) << 24 | Int(bytes[p]) << 16
                         | Int(bytes[p + 1]) << 8 | Int(bytes[p + 2])) + 526336
                p += 3
            default:
                guard p + 3 < bytes.count else { return (nil, p) }
                value = Int(bytes[p]) << 24 | Int(bytes[p + 1]) << 16
                    | Int(bytes[p + 2]) << 8 | Int(bytes[p + 3])
                p += 4
            }
            guard value >= 0, dataSectionStart + value < bytes.count else {
                return (nil, p)
            }
            let (v, _) = decodeValue(bytes: bytes, offset: dataSectionStart + value,
                                     dataSectionStart: dataSectionStart)
            return (v, p)
        }

        // 常规类型与长度
        var type = Int(rawType)
        if type == 0 {
            // 扩展类型：真实类型 = 7 + 下一个字节
            guard p < bytes.count else { return (nil, p) }
            type = 7 + Int(bytes[p])
            p += 1
        }
        var size = Int(ctrl & 0x1F)
        switch size {
        case 29:
            guard p < bytes.count else { return (nil, p) }
            size = 29 + Int(bytes[p]); p += 1
        case 30:
            guard p + 1 < bytes.count else { return (nil, p) }
            size = 285 + (Int(bytes[p]) << 8 | Int(bytes[p + 1])); p += 2
        case 31:
            guard p + 2 < bytes.count else { return (nil, p) }
            size = 65821 + (Int(bytes[p]) << 16 | Int(bytes[p + 1]) << 8
                            | Int(bytes[p + 2]))
            p += 3
        default:
            break
        }

        switch type {
        case 2:  // utf8_string
            guard p + size <= bytes.count else { return (nil, p + size) }
            let s = String(decoding: bytes[p..<p + size], as: UTF8.self)
            return (s, p + size)

        case 3:  // double
            guard p + 8 <= bytes.count else { return (nil, p + 8) }
            var v: UInt64 = 0
            for i in 0..<8 { v = v << 8 | UInt64(bytes[p + i]) }
            return (Double(bitPattern: v), p + 8)

        case 4:  // bytes
            guard p <= bytes.count else { return (nil, p) }
            return (Data(bytes[p..<min(p + size, bytes.count)]), p + size)

        case 5, 6, 9:  // uint16 / uint32 / uint64
            var v: UInt64 = 0
            for i in 0..<size where p + i < bytes.count { v = v << 8 | UInt64(bytes[p + i]) }
            return (v, p + size)

        case 8:  // int32
            guard p + size <= bytes.count else { return (nil, p + size) }
            var v: Int64 = 0
            for i in 0..<size where p + i < bytes.count { v = v << 8 | Int64(bytes[p + i]) }
            // 符号扩展到 int32
            if size < 4, size > 0, let last = bytes[p + size - 1] as UInt8?, last & 0x80 != 0 {
                v -= Int64(1) << Int64(size * 8)
            }
            return (v, p + size)

        case 7:  // map
            guard size <= bytes.count else { return (nil, p) }
            var dict: [String: Any] = [:]
            for _ in 0..<size {
                let (k, np) = decodeValue(bytes: bytes, offset: p, dataSectionStart: dataSectionStart)
                p = np
                let (v, np2) = decodeValue(bytes: bytes, offset: p, dataSectionStart: dataSectionStart)
                p = np2
                if let key = k as? String { dict[key] = v ?? NSNull() }
            }
            return (dict, p)

        case 11:  // array
            guard size <= bytes.count else { return (nil, p) }
            var arr: [Any] = []
            for _ in 0..<size {
                let (v, np) = decodeValue(bytes: bytes, offset: p, dataSectionStart: dataSectionStart)
                p = np
                arr.append(v ?? NSNull())
            }
            return (arr, p)

        case 14:  // boolean：size 即值
            return (size != 0, p)

        case 15:  // float
            guard p + 4 <= bytes.count else { return (nil, p + 4) }
            var v: UInt32 = 0
            for i in 0..<4 { v = v << 8 | UInt32(bytes[p + i]) }
            return (Float(bitPattern: v), p + 4)

        default:
            // 不认识的类型（cache container / uint128 等）：跳过，不崩。
            return (nil, p + size)
        }
    }
}
