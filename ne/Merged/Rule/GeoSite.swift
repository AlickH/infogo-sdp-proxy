import Foundation

/// GEOSITE 数据（v2ray/xray 的 `geosite.dat`，protobuf）。
///
/// 只实现规则匹配需要的部分：
///   GeoSiteList.entry(1) → GeoSite.country_code(1) + GeoSite.domain(2)
///   Domain.type(1: 0=Plain,1=Regex,2=Domain,3=Full) + Domain.value(2)
///
/// 数据由用户提供（App Group 的 geoip/geosite.dat 或 `geosite-path`）；
/// 本项目不内置/不分发 geosite 数据。文件缺失时 `has()` 为 false，
/// GEOSITE 规则明确不命中并记日志，不猜。
final class GeoSiteStore: @unchecked Sendable {
    static let shared = GeoSiteStore()

    private final class GeoSite: @unchecked Sendable {
        var full: Set<String> = []
        /// 后缀域名集合（已归一化为小写、无首尾点、非空）。
        /// 查询时按域名标签逐级剥离 O(labels) 查哈希表，替代 O(N) 线性扫描。
        var suffixSet: Set<String> = []
        var plains: [String] = []
        var regexes: [NSRegularExpression] = []
    }

    private static let dotCharacterSet = CharacterSet(charactersIn: ".")

    private var sites: [String: GeoSite] = [:]
    private let lock = NSLock()
    private(set) var loadedPath: String?
    private(set) var loadedCodes: Int = 0

    private init() {}

    func has(_ code: String) -> Bool {
        let key = Self.normalizeCode(code)
        lock.lock(); defer { lock.unlock() }
        return sites[key] != nil
    }

    func matches(_ code: String, domain: String) -> Bool {
        let key = Self.normalizeCode(code)
        lock.lock()
        let site = sites[key]
        lock.unlock()
        guard let site else { return false }
        let name = Self.normalizeDomain(domain)
        if site.full.contains(name) { return true }
        if !site.suffixSet.isEmpty, !name.isEmpty {
            if site.suffixSet.contains(name) { return true }
            let utf8 = name.utf8
            var idx = utf8.startIndex
            let end = utf8.endIndex
            while idx < end {
                if utf8[idx] == 0x2E { // '.'
                    let next = utf8.index(after: idx)
                    if next < end, site.suffixSet.contains(String(name[next...])) {
                        return true
                    }
                }
                idx = utf8.index(after: idx)
            }
        }
        if !site.plains.isEmpty, site.plains.contains(where: name.contains) {
            return true
        }
        if !site.regexes.isEmpty {
            let range = NSRange(name.startIndex..<name.endIndex, in: name)
            return site.regexes.contains {
                $0.firstMatch(in: name, options: [], range: range) != nil
            }
        }
        return false
    }

    /// 常见热路径（全小写 ASCII 且无首尾点）零分配直出。
    private static func normalizeDomain(_ domain: String) -> String {
        let utf8 = domain.utf8
        guard let first = utf8.first, let last = utf8.last else { return domain }
        if first != 0x2E && last != 0x2E {
            var clean = true
            for b in utf8 {
                if b >= 0x80 || (b >= 0x41 && b <= 0x5A) {
                    clean = false
                    break
                }
            }
            if clean { return domain }
        }
        return domain.lowercased().trimmingCharacters(in: dotCharacterSet)
    }

    private static func normalizeCode(_ code: String) -> String {
        for b in code.utf8 {
            if b >= 0x80 || (b >= 0x41 && b <= 0x5A) {
                return code.lowercased()
            }
        }
        return code
    }

    /// 载入 geosite.dat。返回是否成功（文件不存在返回 false，保持空表）。
    @discardableResult
    func load(path: String) -> Bool {
        guard let data = FileManager.default.contents(atPath: path) else {
            lock.lock()
            let wasLoaded = !sites.isEmpty
            sites = [:]
            loadedPath = nil
            loadedCodes = 0
            lock.unlock()
            if wasLoaded { Diag.log("rule", "GeoSite 数据已移除：\(path)") }
            return false
        }
        var parsed: [String: GeoSite] = [:]
        var invalidRegex = 0
        var offset = 0
        while offset < data.count {
            guard let (key, value) = Self.readField(data, &offset) else { break }
            guard key.field == 1, key.wire == 2, case .bytes(let entry)? = value
            else { continue }
            guard let site = Self.parseGeoSite(entry, invalidRegex: &invalidRegex)
            else { continue }
            parsed[site.0] = site.1
        }
        lock.lock()
        sites = parsed
        loadedPath = path
        loadedCodes = parsed.count
        lock.unlock()
        Diag.log("rule", "GeoSite 已载入 \(parsed.count) 个分类（\(path)）"
                 + (invalidRegex > 0 ? "，跳过 \(invalidRegex) 条非法正则" : ""))
        return !parsed.isEmpty
    }

    private static func parseGeoSite(_ data: Data,
                                     invalidRegex: inout Int) -> (String, GeoSite)? {
        var code: String?
        let site = GeoSite()
        var offset = 0
        while offset < data.count {
            guard let (key, value) = readField(data, &offset) else { break }
            switch (key.field, key.wire, value) {
            case (1, 2, .bytes(let bytes)?):
                code = String(data: bytes, encoding: .utf8)?.lowercased()
            case (2, 2, .bytes(let bytes)?):
                guard let domain = parseDomain(bytes, invalidRegex: &invalidRegex)
                else { continue }
                let normalized = domain.value.trimmingCharacters(in: dotCharacterSet)
                switch domain.type {
                case 0:
                    if !normalized.isEmpty { site.plains.append(normalized) }
                case 1:
                    if let regex = try? NSRegularExpression(pattern: domain.value) {
                        site.regexes.append(regex)
                    } else {
                        invalidRegex += 1
                    }
                case 2:
                    if !normalized.isEmpty { site.suffixSet.insert(normalized) }
                case 3:
                    site.full.insert(normalized)
                default: break
                }
            default: break
            }
        }
        guard let code, !code.isEmpty else { return nil }
        return (code, site)
    }

    private static func parseDomain(_ data: Data,
                                    invalidRegex: inout Int) -> (type: Int, value: String)? {
        var type = 0
        var value: String?
        var offset = 0
        while offset < data.count {
            guard let (key, fieldValue) = readField(data, &offset) else { break }
            switch (key.field, key.wire, fieldValue) {
            case (1, 0, .varint(let n)?): type = Int(n)
            case (2, 2, .bytes(let bytes)?):
                // 正则不能剥首尾点（`^regex\.` 的尾点/反斜杠有语义）；
                // 域名类值在 parseGeoSite 里按类型再归一化。
                value = String(data: bytes, encoding: .utf8)?.lowercased()
            default: break
            }
        }
        guard let value, !value.isEmpty else { return nil }
        return (type, value)
    }

    private enum FieldValue {
        case varint(UInt64)
        case bytes(Data)
    }

    private static func readField(_ data: Data, _ offset: inout Int)
        -> (key: (field: Int, wire: Int), value: FieldValue?)? {
        guard let raw = readVarint(data, &offset), raw > 0 else { return nil }
        let wire = Int(raw & 7)
        let field = Int(raw >> 3)
        switch wire {
        case 0:
            guard let n = readVarint(data, &offset) else { return nil }
            return ((field, wire), .varint(n))
        case 2:
            guard let len = readVarint(data, &offset), len <= UInt64(data.count - offset)
            else { return nil }
            let n = Int(len)
            let start = offset + data.startIndex
            let slice = data[start..<(start + n)]
            offset += n
            return ((field, wire), .bytes(slice))
        default:
            // 不关心 fixed32/fixed64；跳过。
            let skip = wire == 5 ? 4 : (wire == 1 ? 8 : 0)
            guard skip > 0, offset + skip <= data.count else { return nil }
            offset += skip
            return ((field, wire), nil)
        }
    }

    private static func readVarint(_ data: Data, _ offset: inout Int) -> UInt64? {
        var result: UInt64 = 0
        var shift: UInt64 = 0
        while offset < data.count, shift < 64 {
            let byte = data[data.startIndex + offset]
            offset += 1
            result |= UInt64(byte & 0x7f) << shift
            if byte & 0x80 == 0 { return result }
            shift += 7
        }
        return nil
    }
}
