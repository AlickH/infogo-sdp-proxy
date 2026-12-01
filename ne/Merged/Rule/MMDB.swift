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
    private let bytes: Data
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
        self.bytes = data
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
        // 用文件映射而不是读进堆：十万级规则已占大头，GeoLite2-ASN + Country
        // 两份库再整份复制进来就是 12MB 脏页。映射后页是文件页，可回收。
        let url = URL(fileURLWithPath: path)
        guard let data = try? Data(contentsOf: url, options: .mappedIfSafe) else {
            return nil
        }
        return MMDBReader(data: data)
    }

    // MARK: - 查询

    private static let keyCountry: [UInt8] = Array("country".utf8)
    private static let keyRegisteredCountry: [UInt8] = Array("registered_country".utf8)
    private static let keyIsoCode: [UInt8] = Array("iso_code".utf8)
    private static let keyNames: [UInt8] = Array("names".utf8)
    private static let keyEn: [UInt8] = Array("en".utf8)
    private static let keyAsnNumber: [UInt8] = Array("autonomous_system_number".utf8)
    private static let keyAsnOrg: [UInt8] = Array("autonomous_system_organization".utf8)

    /// 沿搜索树查 IPv4 对应的数据段偏移（无数据时返回 nil）。
    /// `ipv4` 为网络字节序（与 `IPPrefix.parseIP` / `in_addr.s_addr` 一致），需先转为大端值再逐位提取。
    private func lookupDataOffset(ipv4: UInt32) -> Int? {
        let key = UInt32(bigEndian: ipv4)
        let count = nodeCount
        var node = ipv4StartNode
        bytes.withUnsafeBytes { rawBuf in
            let buf = rawBuf.bindMemory(to: UInt8.self)
            guard let basePtr = buf.baseAddress else { node = count; return }
            switch recordSize {
            case 24:
                var shift = 31
                while shift >= 0, node >= 0, node < count {
                    let bit = Int((key >> UInt32(shift)) & 1)
                    let o = node * 6 + bit * 3
                    node = Int(basePtr[o]) << 16 | Int(basePtr[o + 1]) << 8 | Int(basePtr[o + 2])
                    shift -= 1
                }
            case 28:
                var shift = 31
                while shift >= 0, node >= 0, node < count {
                    let right = ((key >> UInt32(shift)) & 1) != 0
                    let base = node * 7
                    let mid = basePtr[base + 3]
                    if right {
                        node = Int(mid & 0x0F) << 24 | Int(basePtr[base + 4]) << 16
                            | Int(basePtr[base + 5]) << 8 | Int(basePtr[base + 6])
                    } else {
                        node = Int(mid & 0xF0) << 20 | Int(basePtr[base]) << 16
                            | Int(basePtr[base + 1]) << 8 | Int(basePtr[base + 2])
                    }
                    shift -= 1
                }
            case 32:
                var shift = 31
                while shift >= 0, node >= 0, node < count {
                    let bit = Int((key >> UInt32(shift)) & 1)
                    let o = node * 8 + bit * 4
                    node = Int(basePtr[o]) << 24 | Int(basePtr[o + 1]) << 16
                        | Int(basePtr[o + 2]) << 8 | Int(basePtr[o + 3])
                    shift -= 1
                }
            default:
                node = count
            }
        }
        guard node > count else { return nil }
        return searchTreeSize + (node - count)
    }

    /// 查一个 IPv4 地址，返回整条记录（原始 map）。
    func lookup(ipv4: UInt32) -> [String: Any]? {
        guard let offset = lookupDataOffset(ipv4: ipv4) else { return nil }
        return decodeMap(at: offset)
    }

    /// 国家代码（ISO 3166-1 alpha-2）。GeoIP2/GeoLite2-Country 用这个路径。
    /// 定向解码 `country.iso_code`，跳过 continent / 多语言 names 等无关子树，避免整棵 map 堆分配。
    ///
    /// 只认 `country`：GEOIP 规则按这个值判定流量归属，缺字段时规则不命中。
    func countryCode(ipv4: UInt32) -> String? {
        guard let offset = lookupDataOffset(ipv4: ipv4) else { return nil }
        return bytes.withUnsafeBytes { rawBuf in
            let buf = rawBuf.bindMemory(to: UInt8.self)
            guard let code = Self.isoCode(
                buf: buf, recordOffset: offset, key: Self.keyCountry,
                dataSectionStart: dataSectionStart) else { return nil }
            return code
        }
    }

    /// 展示用的国家代码：`country` 缺失时退回 `registered_country`。
    ///
    /// 任播地址（Cloudflare、Google 等 CDN 的共享段）在库里没有单一物理所在国，
    /// 记录里只有 ISP 登记国 `registered_country`。这类地址拿不到 `country`，
    /// 界面上就只剩一个光秃秃的 IP——展示时用登记国比留空更有信息量。
    /// 分流规则不跟着变：`countryCode` 仍然是严格语义。
    func displayCountryCode(ipv4: UInt32) -> String? {
        guard let offset = lookupDataOffset(ipv4: ipv4) else { return nil }
        return bytes.withUnsafeBytes { rawBuf in
            let buf = rawBuf.bindMemory(to: UInt8.self)
            return Self.isoCode(buf: buf, recordOffset: offset, key: Self.keyCountry,
                                dataSectionStart: dataSectionStart)
                ?? Self.isoCode(buf: buf, recordOffset: offset, key: Self.keyRegisteredCountry,
                                dataSectionStart: dataSectionStart)
        }
    }

    /// 从记录里取 `<key>.iso_code`。
    private static func isoCode(buf: UnsafeBufferPointer<UInt8>, recordOffset: Int,
                                key: [UInt8], dataSectionStart: Int) -> String? {
        guard let countryOff = findMapValueOffset(
            buf: buf, mapOffset: recordOffset, keyUTF8: key,
            dataSectionStart: dataSectionStart),
              let isoOff = findMapValueOffset(
            buf: buf, mapOffset: countryOff, keyUTF8: keyIsoCode,
            dataSectionStart: dataSectionStart),
              let code = decodeUTF8String(
            buf: buf, offset: isoOff, dataSectionStart: dataSectionStart),
              !code.isEmpty else { return nil }
        return code
    }

    /// 国家名（英文）。用于界面展示。
    func countryName(ipv4: UInt32) -> String? {
        guard let offset = lookupDataOffset(ipv4: ipv4) else { return nil }
        return bytes.withUnsafeBytes { rawBuf in
            let buf = rawBuf.bindMemory(to: UInt8.self)
            guard let countryOff = Self.findMapValueOffset(
                buf: buf, mapOffset: offset, keyUTF8: Self.keyCountry,
                dataSectionStart: dataSectionStart),
                  let namesOff = Self.findMapValueOffset(
                buf: buf, mapOffset: countryOff, keyUTF8: Self.keyNames,
                dataSectionStart: dataSectionStart),
                  let enOff = Self.findMapValueOffset(
                buf: buf, mapOffset: namesOff, keyUTF8: Self.keyEn,
                dataSectionStart: dataSectionStart),
                  let name = Self.decodeUTF8String(
                buf: buf, offset: enOff, dataSectionStart: dataSectionStart),
                  !name.isEmpty else { return nil }
            return name
        }
    }

    /// ASN 与所属组织（GeoLite2-ASN 用这个路径）。
    func autonomousSystem(ipv4: UInt32) -> (number: UInt64, org: String?)? {
        guard let offset = lookupDataOffset(ipv4: ipv4) else { return nil }
        return bytes.withUnsafeBytes { rawBuf in
            let buf = rawBuf.bindMemory(to: UInt8.self)
            guard let (pairCount, firstPairOff) = Self.openMap(
                buf: buf, offset: offset, dataSectionStart: dataSectionStart) else { return nil }
            var p = firstPairOff
            var number: UInt64?
            var org: String?
            for _ in 0..<pairCount {
                guard let (matchKind, afterKey) = Self.matchASNKey(
                    buf: buf, offset: p, dataSectionStart: dataSectionStart) else { break }
                p = afterKey
                if matchKind == 1 {
                    number = Self.decodeUInt64(buf: buf, offset: p, dataSectionStart: dataSectionStart)
                } else if matchKind == 2 {
                    org = Self.decodeUTF8String(buf: buf, offset: p, dataSectionStart: dataSectionStart)
                }
                if number != nil && org != nil { break }
                p = Self.skipValue(buf: buf, offset: p, dataSectionStart: dataSectionStart)
            }
            guard let n = number else { return nil }
            return (n, org)
        }
    }

    // MARK: - 定向零分配解码辅助

    /// 解析指针：若是指针返回 (目标 offset, 指针后偏移)，否则返回 nil。
    @inline(__always)
    private static func readPointer(buf: UnsafeBufferPointer<UInt8>, offset: Int,
                                    dataSectionStart: Int) -> (target: Int, next: Int)? {
        guard offset < buf.count else { return nil }
        let ctrl = buf[offset]
        guard (ctrl >> 5) == 1 else { return nil }
        let selector = (ctrl >> 3) & 0x3
        var p = offset + 1
        let value: Int
        switch selector {
        case 0:
            guard p < buf.count else { return nil }
            value = Int(ctrl & 0x7) << 8 | Int(buf[p]); p += 1
        case 1:
            guard p + 1 < buf.count else { return nil }
            value = (Int(ctrl & 0x7) << 16 | Int(buf[p]) << 8 | Int(buf[p + 1])) + 2048
            p += 2
        case 2:
            guard p + 2 < buf.count else { return nil }
            value = (Int(ctrl & 0x7) << 24 | Int(buf[p]) << 16
                     | Int(buf[p + 1]) << 8 | Int(buf[p + 2])) + 526336
            p += 3
        default:
            guard p + 3 < buf.count else { return nil }
            value = Int(buf[p]) << 24 | Int(buf[p + 1]) << 16
                | Int(buf[p + 2]) << 8 | Int(buf[p + 3])
            p += 4
        }
        guard value >= 0, dataSectionStart + value < buf.count else { return nil }
        return (dataSectionStart + value, p)
    }

    /// 解析非指针节点的 (type, size, payloadOffset)。
    @inline(__always)
    private static func readTypeAndSize(buf: UnsafeBufferPointer<UInt8>, offset: Int)
        -> (type: Int, size: Int, payload: Int)? {
        guard offset < buf.count else { return nil }
        let ctrl = buf[offset]
        var p = offset + 1
        var type = Int(ctrl >> 5)
        if type == 0 {
            guard p < buf.count else { return nil }
            type = 7 + Int(buf[p])
            p += 1
        }
        var size = Int(ctrl & 0x1F)
        switch size {
        case 29:
            guard p < buf.count else { return nil }
            size = 29 + Int(buf[p]); p += 1
        case 30:
            guard p + 1 < buf.count else { return nil }
            size = 285 + (Int(buf[p]) << 8 | Int(buf[p + 1])); p += 2
        case 31:
            guard p + 2 < buf.count else { return nil }
            size = 65821 + (Int(buf[p]) << 16 | Int(buf[p + 1]) << 8 | Int(buf[p + 2]))
            p += 3
        default:
            break
        }
        return (type, size, p)
    }

    /// 跟随指针链（最多 16 跳），到达真实值节点。
    @inline(__always)
    private static func deref(buf: UnsafeBufferPointer<UInt8>, offset: Int,
                              dataSectionStart: Int) -> Int? {
        var cur = offset
        var hops = 0
        while cur < buf.count && (buf[cur] >> 5) == 1 {
            guard hops < 16,
                  let ptr = readPointer(buf: buf, offset: cur, dataSectionStart: dataSectionStart)
            else { return nil }
            cur = ptr.target
            hops += 1
        }
        return cur < buf.count ? cur : nil
    }

    /// 打开一个 map 节点，返回 (键值对数, 第一个键的偏移)。
    private static func openMap(buf: UnsafeBufferPointer<UInt8>, offset: Int,
                                dataSectionStart: Int) -> (count: Int, firstKeyOffset: Int)? {
        guard let real = deref(buf: buf, offset: offset, dataSectionStart: dataSectionStart),
              let header = readTypeAndSize(buf: buf, offset: real),
              header.type == 7, header.size <= buf.count else { return nil }
        return (header.size, header.payload)
    }

    /// 零分配判断 offset 处的字符串键（支持指针）是否等于 `keyUTF8`，并返回键之后的偏移。
    @inline(__always)
    private static func matchStringKey(buf: UnsafeBufferPointer<UInt8>, offset: Int,
                                       keyUTF8: [UInt8], dataSectionStart: Int)
        -> (matched: Bool, next: Int)? {
        let strOff: Int
        let nextOff: Int
        if let ptr = readPointer(buf: buf, offset: offset, dataSectionStart: dataSectionStart) {
            guard let real = deref(buf: buf, offset: ptr.target, dataSectionStart: dataSectionStart)
            else { return nil }
            strOff = real
            nextOff = ptr.next
        } else {
            guard let header = readTypeAndSize(buf: buf, offset: offset) else { return nil }
            if header.type != 2 {
                let end = skipValue(buf: buf, offset: offset, dataSectionStart: dataSectionStart)
                return (false, end)
            }
            let end = header.payload + header.size
            guard end <= buf.count else { return nil }
            return (bytesEqual(buf: buf, start: header.payload, length: header.size, expected: keyUTF8), end)
        }
        guard let header = readTypeAndSize(buf: buf, offset: strOff),
              header.type == 2, header.payload + header.size <= buf.count else {
            return (false, nextOff)
        }
        return (bytesEqual(buf: buf, start: header.payload, length: header.size, expected: keyUTF8), nextOff)
    }

    /// ASN 专用双键匹配：1 = autonomous_system_number，2 = autonomous_system_organization，0 = 其它。
    private static func matchASNKey(buf: UnsafeBufferPointer<UInt8>, offset: Int,
                                    dataSectionStart: Int) -> (kind: Int, next: Int)? {
        let strOff: Int
        let nextOff: Int
        if let ptr = readPointer(buf: buf, offset: offset, dataSectionStart: dataSectionStart) {
            guard let real = deref(buf: buf, offset: ptr.target, dataSectionStart: dataSectionStart)
            else { return nil }
            strOff = real
            nextOff = ptr.next
        } else {
            guard let header = readTypeAndSize(buf: buf, offset: offset) else { return nil }
            if header.type != 2 {
                return (0, skipValue(buf: buf, offset: offset, dataSectionStart: dataSectionStart))
            }
            let end = header.payload + header.size
            guard end <= buf.count else { return nil }
            if bytesEqual(buf: buf, start: header.payload, length: header.size, expected: keyAsnNumber) {
                return (1, end)
            }
            if bytesEqual(buf: buf, start: header.payload, length: header.size, expected: keyAsnOrg) {
                return (2, end)
            }
            return (0, end)
        }
        guard let header = readTypeAndSize(buf: buf, offset: strOff),
              header.type == 2, header.payload + header.size <= buf.count else {
            return (0, nextOff)
        }
        if bytesEqual(buf: buf, start: header.payload, length: header.size, expected: keyAsnNumber) {
            return (1, nextOff)
        }
        if bytesEqual(buf: buf, start: header.payload, length: header.size, expected: keyAsnOrg) {
            return (2, nextOff)
        }
        return (0, nextOff)
    }

    @inline(__always)
    private static func bytesEqual(buf: UnsafeBufferPointer<UInt8>, start: Int,
                                   length: Int, expected: [UInt8]) -> Bool {
        guard length == expected.count else { return false }
        for i in 0..<length {
            if buf[start + i] != expected[i] { return false }
        }
        return true
    }

    /// 在 map 中定向查找指定键，返回对应值的偏移（未找到返回 nil）。
    private static func findMapValueOffset(buf: UnsafeBufferPointer<UInt8>, mapOffset: Int,
                                           keyUTF8: [UInt8], dataSectionStart: Int) -> Int? {
        guard let (pairCount, firstKeyOff) = openMap(
            buf: buf, offset: mapOffset, dataSectionStart: dataSectionStart) else { return nil }
        var p = firstKeyOff
        for _ in 0..<pairCount {
            guard let (matched, afterKey) = matchStringKey(
                buf: buf, offset: p, keyUTF8: keyUTF8,
                dataSectionStart: dataSectionStart) else { return nil }
            if matched { return afterKey }
            p = skipValue(buf: buf, offset: afterKey, dataSectionStart: dataSectionStart)
        }
        return nil
    }

    /// 跳过当前值节点（零分配），返回紧随其后的偏移。
    private static func skipValue(buf: UnsafeBufferPointer<UInt8>, offset: Int,
                                  dataSectionStart: Int) -> Int {
        guard offset < buf.count else { return offset }
        if let ptr = readPointer(buf: buf, offset: offset, dataSectionStart: dataSectionStart) {
            return ptr.next
        }
        guard let header = readTypeAndSize(buf: buf, offset: offset) else { return buf.count }
        var p = header.payload
        switch header.type {
        case 2, 4, 5, 6, 8, 9, 10: // string / bytes / uint* / int32
            return min(p + header.size, buf.count)
        case 3: // double
            return min(p + 8, buf.count)
        case 15: // float
            return min(p + 4, buf.count)
        case 14: // boolean (size 即值，无 payload 字节)
            return p
        case 7: // map
            for _ in 0..<header.size {
                if p >= buf.count { break }
                p = skipValue(buf: buf, offset: p, dataSectionStart: dataSectionStart)
                p = skipValue(buf: buf, offset: p, dataSectionStart: dataSectionStart)
            }
            return p
        case 11: // array
            for _ in 0..<header.size {
                if p >= buf.count { break }
                p = skipValue(buf: buf, offset: p, dataSectionStart: dataSectionStart)
            }
            return p
        default:
            return min(p + header.size, buf.count)
        }
    }

    private static func decodeUTF8String(buf: UnsafeBufferPointer<UInt8>, offset: Int,
                                         dataSectionStart: Int) -> String? {
        guard let real = deref(buf: buf, offset: offset, dataSectionStart: dataSectionStart),
              let header = readTypeAndSize(buf: buf, offset: real),
              header.type == 2,
              header.payload + header.size <= buf.count else { return nil }
        let slice = UnsafeBufferPointer(
            rebasing: buf[header.payload..<(header.payload + header.size)])
        return String(decoding: slice, as: UTF8.self)
    }

    private static func decodeUInt64(buf: UnsafeBufferPointer<UInt8>, offset: Int,
                                     dataSectionStart: Int) -> UInt64? {
        guard let real = deref(buf: buf, offset: offset, dataSectionStart: dataSectionStart),
              let header = readTypeAndSize(buf: buf, offset: real),
              (header.type == 5 || header.type == 6 || header.type == 9),
              header.payload + header.size <= buf.count else { return nil }
        var v: UInt64 = 0
        for i in 0..<header.size {
            v = (v << 8) | UInt64(buf[header.payload + i])
        }
        return v
    }

    // MARK: - 搜索树

    /// 一个节点的记录值：小于 node_count 是下一个节点，等于 node_count 表示
    /// 没有数据，大于则是数据段指针。
    private static func record(in bytes: Data, node: Int, right: Bool,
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
    private static func decodeValue(bytes: Data, offset: Int,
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
