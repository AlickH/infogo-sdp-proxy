import Foundation

/// 规则集（rule-set）：把一长串规则放在外部文件或 URL 里，主配置只引用它。
///
/// 兼容两种来源：
/// - **Surge**：`RULE-SET,https://x/list.txt,策略`，文件是纯文本，
///   每行 `TYPE,VALUE`（不含策略）
/// - **Clash**：`rule-providers:` 里定义名称与 URL，规则写
///   `RULE-SET,名称,策略`；文件是 YAML 的 `payload:` 或纯文本
///
/// 两者解析后都归一到「一组不带策略的规则行」，由引用处补上策略。
public struct RuleSet: Equatable {
    /// 来源标识：http(s) URL 或本地绝对路径
    public let source: String
    /// 解析出的规则行，形如 `DOMAIN-SUFFIX,example.com`
    public var entries: [String] = []
    /// 本地缓存路径（下载后存放的位置）
    public var cachePath: String?

    /// 缓存有效期。规则集通常每天更新一次，6 小时足够新。
    public static let cacheTTL: TimeInterval = 6 * 3600
}

// MARK: - 预处理索引

/// 规则集预处理后的索引：域名排序后存进一块字节，按字节二分查找；
/// 非域名规则（IP-CIDR / DOMAIN-KEYWORD / ...）原样留在 `extras`。
///
/// 规则集在下载/刷新时构建成索引并落到 `<缓存文件>.idx`（见
/// `RuleSetLoader.cachedIndex`）。扩展启动时直接读索引，不再解析原文，
/// 也不常驻十几万个域名 String；匹配是零字符串分配的字节比较。
public final class RuleSetIndex: @unchecked Sendable {
    public enum Kind: UInt8 {
        case domain = 0
        case domainSuffix = 1
    }

    public static let magic: [UInt8] = Array("FLRIDX".utf8)
    public static let version: UInt8 = 1
    /// magic(6) + version(1) + reserved(1) + mtime(8) + size(8) +
    /// fingerprint(8) + count(4) + extrasLen(4) + blobLen(4) + reserved(4)
    private static let headerSize = 48

    public let count: Int
    public let fingerprint: UInt64
    /// 不能进域名索引的规则行（不含策略），如 `IP-CIDR,10.0.0.0/8`。
    public let extras: [String]

    private let bytes: [UInt8]
    private let offsetsStart: Int
    private let lengthsStart: Int
    private let extrasStart: Int
    private let blobStart: Int

    private init?(bytes: [UInt8], mtime: Double, size: UInt64) {
        guard bytes.count >= Self.headerSize,
              Array(bytes[0..<6]) == Self.magic,
              bytes[6] == Self.version,
              Double(bitPattern: Self.readU64(bytes, 8)) == mtime,
              Self.readU64(bytes, 16) == size else { return nil }
        let count = Int(Self.readU32(bytes, 32))
        let extrasLength = Int(Self.readU32(bytes, 36))
        let blobLength = Int(Self.readU32(bytes, 40))
        let kindsStart = Self.headerSize
        let offsetsStart = kindsStart + count
        let lengthsStart = offsetsStart + count * 4
        let extrasStart = lengthsStart + count * 2
        let blobStart = extrasStart + extrasLength
        guard blobStart >= extrasStart, blobStart + blobLength <= bytes.count else { return nil }

        self.bytes = bytes
        self.count = count
        self.fingerprint = Self.readU64(bytes, 24)
        self.offsetsStart = offsetsStart
        self.lengthsStart = lengthsStart
        self.extrasStart = extrasStart
        self.blobStart = blobStart
        if extrasLength == 0 {
            self.extras = []
        } else {
            let text = String(decoding: bytes[extrasStart..<(extrasStart + extrasLength)],
                              as: UTF8.self)
            self.extras = text.split(separator: "\n", omittingEmptySubsequences: true)
                .map(String.init)
        }
    }

    public convenience init?(data: Data, mtime: Double, size: UInt64) {
        self.init(bytes: [UInt8](data), mtime: mtime, size: size)
    }

    public var serialized: [UInt8] { bytes }

    /// 从规则行构建索引。`mtime`/`size` 是规则集缓存文件的，用来判断索引是否过期。
    public static func build(fromLines lines: [String], mtime: Double, size: UInt64) -> RuleSetIndex? {
        var entries: [(kind: UInt8, domain: [UInt8])] = []
        entries.reserveCapacity(lines.count)
        var extras: [String] = []
        for raw in lines {
            let line = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            if line.isEmpty || line.hasPrefix("#") { continue }
            guard let rule = ProfileRule.parse(line + ",DIRECT") else { continue }
            switch rule.kind {
            case .domain:
                let value = Array(rule.value.lowercased().utf8)
                if !value.isEmpty { entries.append((Kind.domain.rawValue, value)) }
            case .domainSuffix:
                var value = Array(rule.value.lowercased().utf8)
                if value.first == 0x2E { value.removeFirst() }
                if !value.isEmpty { entries.append((Kind.domainSuffix.rawValue, value)) }
            default:
                extras.append(line)
            }
        }
        entries.sort { lhs, rhs in
            let order = compareBytes(lhs.domain, rhs.domain)
            return order != 0 ? order < 0 : lhs.kind < rhs.kind
        }
        var unique: [(kind: UInt8, domain: [UInt8])] = []
        unique.reserveCapacity(entries.count)
        for entry in entries {
            if let last = unique.last, last.kind == entry.kind,
               compareBytes(last.domain, entry.domain) == 0 { continue }
            unique.append(entry)
        }

        let extraBytes = Array(extras.joined(separator: "\n").utf8)
        let blobLength = unique.reduce(0) { $0 + $1.domain.count }
        let total = Self.headerSize + unique.count * 7 + extraBytes.count + blobLength
        var bytes = [UInt8](repeating: 0, count: total)
        let kindsStart = Self.headerSize
        let offsetsStart = kindsStart + unique.count
        let lengthsStart = offsetsStart + unique.count * 4
        let extrasStart = lengthsStart + unique.count * 2
        let blobStart = extrasStart + extraBytes.count

        for (i, b) in Self.magic.enumerated() { bytes[i] = b }
        bytes[6] = Self.version
        Self.storeU64(&bytes, 8, mtime.bitPattern)
        Self.storeU64(&bytes, 16, size)
        Self.storeU32(&bytes, 32, UInt32(unique.count))
        Self.storeU32(&bytes, 36, UInt32(extraBytes.count))
        Self.storeU32(&bytes, 40, UInt32(blobLength))

        var offset = 0
        var blobCursor = blobStart
        for (i, entry) in unique.enumerated() {
            bytes[kindsStart + i] = entry.kind
            Self.storeU32(&bytes, offsetsStart + i * 4, UInt32(offset))
            Self.storeU16(&bytes, lengthsStart + i * 2, UInt16(entry.domain.count))
            for b in entry.domain {
                bytes[blobCursor] = b
                blobCursor += 1
            }
            offset += entry.domain.count
        }
        for (i, b) in extraBytes.enumerated() { bytes[extrasStart + i] = b }

        var hash: UInt64 = 0xcbf2_9ce4_8422_2325
        for i in 0..<blobLength { hash = (hash ^ UInt64(bytes[blobStart + i])) &* 0x0000_0100_0000_01b3 }
        for b in extraBytes { hash = (hash ^ UInt64(b)) &* 0x0000_0100_0000_01b3 }
        Self.storeU64(&bytes, 24, hash)
        return RuleSetIndex(bytes: bytes, mtime: mtime, size: size)
    }

    /// `host` 已由调用方归一成小写、无尾点（见 `MatchContext.domain`）。
    public func contains(_ host: String) -> Bool {
        guard count > 0 else { return false }
        let target = Array(host.utf8)
        if search(target[...], kind: Kind.domain.rawValue) { return true }
        if search(target[...], kind: Kind.domainSuffix.rawValue) { return true }
        var i = 0
        while i < target.count {
            if target[i] == 0x2E, i + 1 < target.count,
               search(target[(i + 1)...], kind: Kind.domainSuffix.rawValue) {
                return true
            }
            i += 1
        }
        return false
    }

    /// 二分找到 domain 的下界，再在相同域名的连续段里找指定类型。
    private func search(_ domain: ArraySlice<UInt8>, kind: UInt8) -> Bool {
        var low = 0
        var high = count
        while low < high {
            let mid = (low + high) / 2
            if compare(entry: mid, with: domain) < 0 { low = mid + 1 } else { high = mid }
        }
        var i = low
        while i < count, compare(entry: i, with: domain) == 0 {
            if bytes[Self.headerSize + i] == kind { return true }
            i += 1
        }
        return false
    }

    private func compare(entry index: Int, with domain: ArraySlice<UInt8>) -> Int {
        let start = Int(Self.readU32(bytes, offsetsStart + index * 4))
        let length = Int(Self.readU16(bytes, lengthsStart + index * 2))
        let shared = min(length, domain.count)
        var k = 0
        var di = domain.startIndex
        while k < shared {
            let a = bytes[blobStart + start + k]
            let b = domain[di]
            if a != b { return a < b ? -1 : 1 }
            k += 1
            di += 1
        }
        if length == domain.count { return 0 }
        return length < domain.count ? -1 : 1
    }

    private static func compareBytes(_ lhs: [UInt8], _ rhs: [UInt8]) -> Int {
        let shared = min(lhs.count, rhs.count)
        var i = 0
        while i < shared {
            if lhs[i] != rhs[i] { return lhs[i] < rhs[i] ? -1 : 1 }
            i += 1
        }
        if lhs.count == rhs.count { return 0 }
        return lhs.count < rhs.count ? -1 : 1
    }

    @inline(__always) private static func readU16(_ b: [UInt8], _ o: Int) -> UInt16 {
        UInt16(b[o]) | UInt16(b[o + 1]) << 8
    }

    @inline(__always) private static func readU32(_ b: [UInt8], _ o: Int) -> UInt32 {
        UInt32(b[o]) | UInt32(b[o + 1]) << 8 | UInt32(b[o + 2]) << 16 | UInt32(b[o + 3]) << 24
    }

    @inline(__always) private static func readU64(_ b: [UInt8], _ o: Int) -> UInt64 {
        var v: UInt64 = 0
        for i in 0..<8 { v |= UInt64(b[o + i]) << (8 * i) }
        return v
    }

    @inline(__always) private static func storeU16(_ b: inout [UInt8], _ o: Int, _ v: UInt16) {
        b[o] = UInt8(truncatingIfNeeded: v)
        b[o + 1] = UInt8(truncatingIfNeeded: v >> 8)
    }

    @inline(__always) private static func storeU32(_ b: inout [UInt8], _ o: Int, _ v: UInt32) {
        b[o] = UInt8(truncatingIfNeeded: v)
        b[o + 1] = UInt8(truncatingIfNeeded: v >> 8)
        b[o + 2] = UInt8(truncatingIfNeeded: v >> 16)
        b[o + 3] = UInt8(truncatingIfNeeded: v >> 24)
    }

    @inline(__always) private static func storeU64(_ b: inout [UInt8], _ o: Int, _ v: UInt64) {
        for i in 0..<8 { b[o + i] = UInt8(truncatingIfNeeded: v >> (8 * i)) }
    }
}

/// 规则集的解析与缓存。
public enum RuleSetLoader {

    /// 缓存目录
    public static var cacheDirectory: URL? {
        guard let base = SharedStore.dataDirectory else { return nil }
        let dir = base.appendingPathComponent("rulesets", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    /// 把来源标识映射成缓存文件名（URL 不能直接当文件名）
    public static func cacheFile(for source: String) -> URL? {
        guard let dir = cacheDirectory else { return nil }
        // 用稳定的哈希：同一 URL 每次落到同一文件
        var hash: UInt64 = 1469598103934665603
        for b in source.utf8 {
            hash ^= UInt64(b)
            hash = hash &* 1099511628211
        }
        return dir.appendingPathComponent(String(hash, radix: 16) + ".txt")
    }

    /// 读规则集内容：优先用未过期的缓存，否则下载。
    ///
    /// 下载失败时**回退到旧缓存**（哪怕已过期）——规则集是外部资源，
    /// 网络一时不通不该让整份配置失效。
    /// **只读缓存**，不发网络请求。扩展侧用这个。
    ///
    /// 原先 load() 在缓存过期时会同步下载，而引擎构建阶段串行处理 8 个
    /// 规则集，每个最长等 15 秒——足够把隧道启动拖到系统超时并杀掉。
    /// 拉取改由 App 在启动时统一做（那时网络是可靠的）。
    /// 解析结果缓存，按文件修改时间失效。
    ///
    /// 规则表每 2 秒重建一次，每次都重新读 8 个规则集文件再解析——展开后
    /// 动辄上万条规则，不缓存会把 CPU 打满（实测导致扩展被看门狗杀掉）。
    nonisolated(unsafe) private static var parseCache: [String: (mtime: Date, rules: [String])] = [:]
    private static let cacheLock = NSLock()

    private static let builtinLANRules: [String] = [
        "IP-CIDR,192.168.0.0/16",
        "IP-CIDR,10.0.0.0/8",
        "IP-CIDR,172.16.0.0/12",
        "IP-CIDR,127.0.0.0/8",
        "IP-CIDR,100.64.0.0/10",
        "IP-CIDR,169.254.0.0/16",
        "IP-CIDR,224.0.0.0/4",
        "IP-CIDR6,fe80::/10",
        "IP-CIDR6,fc00::/7",
        "DOMAIN-SUFFIX,local",
        "DOMAIN,localhost",
    ]

    public static func cached(source: String, behavior: String = "classical") -> [String] {
        if source.trimmingCharacters(in: .whitespaces).uppercased() == "LAN" {
            return builtinLANRules
        }
        guard let file = cacheFile(for: source) else { return [] }
        guard let attrs = try? FileManager.default.attributesOfItem(atPath: file.path),
              let mtime = attrs[.modificationDate] as? Date else { return [] }

        let cacheKey = "\(behavior.lowercased())|\(source)"
        cacheLock.lock()
        if let hit = parseCache[cacheKey], hit.mtime == mtime {
            cacheLock.unlock()
            return hit.rules
        }
        cacheLock.unlock()

        guard let text = try? String(contentsOf: file, encoding: .utf8) else { return [] }
        let rules = parse(text, behavior: behavior)

        cacheLock.lock()
        parseCache[cacheKey] = (mtime, rules)
        cacheLock.unlock()
        return rules
    }

    /// 缓存是否过期
    public static func isStale(source: String) -> Bool {
        if source.trimmingCharacters(in: .whitespaces).uppercased() == "LAN" {
            return false
        }
        guard let file = cacheFile(for: source),
              let attrs = try? FileManager.default.attributesOfItem(atPath: file.path),
              let modified = attrs[.modificationDate] as? Date else {
            return true
        }
        return Date().timeIntervalSince(modified) >= RuleSet.cacheTTL
    }

    /// 预处理索引的落盘路径（与规则集缓存文件一一对应）。
    public static func indexFile(for source: String) -> URL? {
        guard let file = cacheFile(for: source) else { return nil }
        return URL(fileURLWithPath: file.path + ".idx")
    }

    /// 读预处理索引；缺失或与缓存文件不匹配时用原文重建并落盘。
    ///
    /// 扩展启动时走这里，不再解析规则集原文、也不常驻域名 String。
    public static func cachedIndex(source: String, behavior: String = "classical") -> RuleSetIndex? {
        if source.trimmingCharacters(in: .whitespaces).uppercased() == "LAN" {
            return builtinIndex
        }
        guard let file = cacheFile(for: source),
              let attrs = try? FileManager.default.attributesOfItem(atPath: file.path),
              let modified = attrs[.modificationDate] as? Date,
              let size = attrs[.size] as? NSNumber else { return nil }
        let mtime = modified.timeIntervalSince1970
        let length = size.uint64Value
        if let indexFile = indexFile(for: source),
           let data = try? Data(contentsOf: indexFile),
           let index = RuleSetIndex(data: data, mtime: mtime, size: length) {
            return index
        }
        guard let text = try? String(contentsOf: file, encoding: .utf8) else { return nil }
        return writeIndex(from: parse(text, behavior: behavior), source: source,
                          mtime: mtime, size: length)
    }

    /// 把索引写到 `<cache>.idx`；写盘失败不影响本次使用。
    @discardableResult
    private static func writeIndex(from entries: [String], source: String,
                                   mtime: Double, size: UInt64) -> RuleSetIndex? {
        guard let index = RuleSetIndex.build(fromLines: entries, mtime: mtime, size: size) else {
            return nil
        }
        if let file = indexFile(for: source) {
            try? Data(index.serialized).write(to: file, options: .atomic)
        }
        return index
    }

    private static let builtinIndex: RuleSetIndex? = RuleSetIndex.build(
        fromLines: builtinLANRules, mtime: 0, size: 0)

    public static func load(source: String, behavior: String = "classical") -> [String] {
        if source.trimmingCharacters(in: .whitespaces).uppercased() == "LAN" {
            return builtinLANRules
        }
        if let file = cacheFile(for: source),
           let attrs = try? FileManager.default.attributesOfItem(atPath: file.path),
           let modified = attrs[.modificationDate] as? Date {
            let fresh = Date().timeIntervalSince(modified) < RuleSet.cacheTTL
            if fresh, let text = try? String(contentsOf: file, encoding: .utf8) {
                return parse(text, behavior: behavior)
            }
        }

        let text = fetch(source)
        if let text {
            if let file = cacheFile(for: source) {
                if FileManager.default.fileExists(atPath: file.path) {
                    let prev = URL(fileURLWithPath: file.path + ".prev")
                    try? FileManager.default.removeItem(at: prev)
                    try? FileManager.default.copyItem(at: file, to: prev)
                }
                try? text.write(to: file, atomically: true, encoding: .utf8)
                SharedStore.writeCacheMeta(for: file, source: source, text: text)
                let entries = parse(text, behavior: behavior)
                if let attrs = try? FileManager.default.attributesOfItem(atPath: file.path),
                   let modified = attrs[.modificationDate] as? Date,
                   let size = attrs[.size] as? NSNumber {
                    writeIndex(from: entries, source: source,
                               mtime: modified.timeIntervalSince1970,
                               size: size.uint64Value)
                }
                return entries
            }
            return parse(text, behavior: behavior)
        }

        // 下载失败 → 用旧缓存（即使过期）
        if let file = cacheFile(for: source),
           let text = try? String(contentsOf: file, encoding: .utf8) {
            NSLog("[ruleset] %@", "下载失败，使用过期缓存：\(source)")
            return parse(text, behavior: behavior)
        }
        NSLog("[ruleset] %@", "无法加载且无缓存：\(source)")
        return []
    }

    private static func fetch(_ source: String) -> String? {
        if source.hasPrefix("http://") || source.hasPrefix("https://") {
            guard let url = URL(string: source) else { return nil }
            final class TextBox: @unchecked Sendable {
                private let lock = NSLock()
                var value: String?
                func set(_ v: String?) { lock.lock(); value = v; lock.unlock() }
                func get() -> String? { lock.lock(); defer { lock.unlock() }; return value }
            }
            let box = TextBox()
            let sem = DispatchSemaphore(value: 0)
            let task = URLSession.shared.dataTask(with: url) { data, _, error in
                defer { sem.signal() }
                guard error == nil, let data, let s = String(data: data, encoding: .utf8) else { return }
                box.set(s)
            }
            task.resume()
            if sem.wait(timeout: .now() + 15) == .timedOut {
                task.cancel()
            }
            return box.get()
        }
        // 本地路径
        return try? String(contentsOfFile: source, encoding: .utf8)
    }

    /// 解析规则集文本。同时接受两种格式：
    /// - Surge `.list`：纯文本，每行 `TYPE,VALUE`
    /// - Clash YAML：`payload:` 下的列表项
    public static func parse(_ text: String, behavior: String = "classical") -> [String] {
        // 规则集同样不可信；限制大小和行数，防止无限输入。
        guard text.utf8.count <= 8 * 1024 * 1024 else { return [] }
        var out: [String] = []
        var lineCount = 0
        let normalized = text
            .replacingOccurrences(of: "\r\n", with: "\n")
            .replacingOccurrences(of: "\r", with: "\n")
        for raw in normalized.split(separator: "\n", omittingEmptySubsequences: false) {
            lineCount += 1
            if lineCount > 200_000 { break }
            var line = raw.trimmingCharacters(in: .whitespacesAndNewlines)

            // YAML 列表项
            if line.hasPrefix("- ") { line = String(line.dropFirst(2)) }
            else if line == "-" { continue }

            // 去引号
            if line.count >= 2,
               (line.hasPrefix("\"") && line.hasSuffix("\"")) ||
               (line.hasPrefix("'") && line.hasSuffix("'")) {
                line = String(line.dropFirst().dropLast())
            }

            // 注释与元数据行
            if line.isEmpty || line.hasPrefix("#") || line.hasPrefix("//")
                || line.hasPrefix(";") { continue }
            // Clash 的 payload: 头
            if line.hasPrefix("payload:") { continue }

            // domain/ipcidr 行为是裸值（Clash payload），没有类型前缀。
            let mode = behavior.lowercased()
            if mode == "domain" {
                var v = line
                if v.hasPrefix("+.") { v = String(v.dropFirst(2)) }
                else if v.hasPrefix(".") { v = String(v.dropFirst()) }
                if v.isEmpty { continue }
                out.append("DOMAIN-SUFFIX,\(v)")
                continue
            }
            if mode == "ipcidr" {
                if line.isEmpty { continue }
                out.append(line.contains(":") ? "IP-CIDR6,\(line)" : "IP-CIDR,\(line)")
                continue
            }

            // 逻辑规则（AND/OR/NOT）内部含逗号，整体透传（规则集内不含策略段）。
            let upperLine = line.uppercased()
            if upperLine.hasPrefix("AND,") || upperLine.hasPrefix("OR,") || upperLine.hasPrefix("NOT,") {
                out.append(line)
                continue
            }

            let parts = line.split(separator: ",", omittingEmptySubsequences: false)
            guard parts.count >= 2 else { continue }
            let type = parts[0].trimmingCharacters(in: .whitespaces).uppercased()
            guard ["DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-WILDCARD",
                   "IP-CIDR", "IP-CIDR6", "IP-SUFFIX", "SRC-IP-CIDR", "SRC-IP-CIDR6",
                   "PORT", "DST-PORT", "DEST-PORT", "IN-PORT", "IN-TYPE",
                   "GEOIP", "GEOSITE", "IP-ASN", "NETWORK", "PROTOCOL"].contains(type) else {
                continue
            }
            let value = parts[1].trimmingCharacters(in: .whitespaces)
            guard !value.isEmpty else { continue }
            out.append("\(type),\(value)")
        }
        return out
    }
}

extension Profile {
    /// 收集配置中全部需要下载/刷新的外部规则集来源：包括 Clash `rule-providers`
    /// 以及 Surge 风格直接写在 `rules` / `sub-rules` 里的 `RULE-SET` / `DOMAIN-SET` URL。
    public func allRuleSetSources(extraRules: [String] = []) -> [(source: String, behavior: String)] {
        var result: [(source: String, behavior: String)] = []
        var seen = Set<String>()
        for (_, p) in ruleProviders.sorted(by: { $0.key < $1.key }) {
            let key = "\(p.behavior.lowercased())|\(p.url)"
            if seen.insert(key).inserted {
                result.append((p.url, p.behavior))
            }
        }
        var allLines = extraRules + rules
        for name in subRules.keys.sorted() {
            allLines.append(contentsOf: subRules[name] ?? [])
        }
        for line in allLines {
            guard let r = ProfileRule.parse(line), r.kind == .ruleSet || r.kind == .domainSet else {
                continue
            }
            let val = r.value.trimmingCharacters(in: .whitespaces)
            guard !val.isEmpty, val.uppercased() != "LAN" else { continue }
            if let p = ruleProviders[val] {
                let key = "\(p.behavior.lowercased())|\(p.url)"
                if seen.insert(key).inserted {
                    result.append((p.url, p.behavior))
                }
            } else if val.hasPrefix("http://") || val.hasPrefix("https://") || val.hasPrefix("/") {
                let behavior = (r.kind == .domainSet) ? "domain" : "classical"
                let key = "\(behavior)|\(val)"
                if seen.insert(key).inserted {
                    result.append((val, behavior))
                }
            }
        }
        return result
    }
}
