import Foundation

/// GEOIP 规则的数据源：一组「国家代码 → IP 段列表」。
///
/// 数据分两层：
/// - **内置**：随 App 打包的精简版（只含常用国家，如 CN），体积小、开箱可用
/// - **自定义**：配置文件里 `geoip` 指定的 URL，下载后覆盖同名国家
///
/// 为什么内置：GEOIP 规则最常见的一条就是 `GEOIP,CN,DIRECT`。若必须
/// 先下载数据库才能用，第一次配置体验很差。内置 CN 段（约 2400 条、
/// 37KB）足以覆盖这个场景，其余国家按需下载。
final class GeoIPStore: @unchecked Sendable {
    static let shared = GeoIPStore()

    /// 国家代码 → 已解析的 IP 段（按前缀长度组织成查表结构）
    private var tables: [String: PrefixTable] = [:]
    private let lock = NSLock()
    /// 已加载的 URL（避免重复下载）
    private var loadedSources: Set<String> = []

    private init() {}

    /// 查询某 IP 属于哪个国家（返回配置里出现过的国家代码之一）。
    func country(of ip: UInt32) -> String? {
        lock.lock(); defer { lock.unlock() }
        for (code, table) in tables where table.contains(ip) {
            return code
        }
        return nil
    }

    /// 判断 IP 是否落在指定国家的段内
    func contains(_ code: String, ip: UInt32) -> Bool {
        lock.lock(); defer { lock.unlock() }
        return tables[code.uppercased()]?.contains(ip) ?? false
    }

    /// 加载内置数据 + 配置指定的自定义源。
    /// - Parameter custom: 国家代码 → URL（覆盖内置）
    func prepare(custom: [String: String]) {
        loadBundled()
        for (code, url) in custom {
            loadCustom(code: code.uppercased(), url: url)
        }
        lock.lock()
        let summary = tables.map { "\($0.key):\($0.value.count)" }.sorted().joined(separator: " ")
        lock.unlock()
        Diag.log("geoip", "已加载 " + (summary.isEmpty ? "无" : summary))
    }

    // MARK: - 内置数据

    private func loadBundled() {
        guard let url = Bundle.main.url(forResource: "geoip-cn", withExtension: "txt"),
              let text = try? String(contentsOf: url, encoding: .utf8) else {
            Diag.log("geoip", "内置 CN 数据缺失")
            return
        }
        let table = PrefixTable(cidrs: Self.parseCIDRLines(text))
        lock.lock(); tables["CN"] = table; lock.unlock()
    }

    // MARK: - 自定义数据

    private func loadCustom(code: String, url: String) {
        lock.lock()
        let already = loadedSources.contains(url)
        if !already { loadedSources.insert(url) }
        lock.unlock()
        guard !already else { return }

        guard let text = download(url) else {
            Diag.log("geoip", "下载失败 \(code): \(url)")
            return
        }
        let cidrs = Self.parseCIDRLines(text)
        guard !cidrs.isEmpty else {
            Diag.log("geoip", "解析为空 \(code): \(url)")
            return
        }
        let table = PrefixTable(cidrs: cidrs)
        lock.lock(); tables[code] = table; lock.unlock()
        Diag.log("geoip", "自定义 \(code) 载入 \(cidrs.count) 段")
    }

    private func download(_ url: String) -> String? {
        // 先看缓存
        if let file = Self.cacheFile(for: url),
           let text = try? String(contentsOf: file, encoding: .utf8) {
            return text
        }
        guard let u = URL(string: url) else { return nil }
        var result: String?
        let sem = DispatchSemaphore(value: 0)
        URLSession.shared.dataTask(with: u) { data, _, error in
            defer { sem.signal() }
            guard error == nil, let data else { return }
            result = String(data: data, encoding: .utf8)
        }.resume()
        _ = sem.wait(timeout: .now() + 15)
        if let result, let file = Self.cacheFile(for: url) {
            try? result.write(to: file, atomically: true, encoding: .utf8)
        }
        return result
    }

    static func cacheFile(for url: String) -> URL? {
        guard let base = SharedStore.dataDirectory else { return nil }
        let dir = base.appendingPathComponent("geoip", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        var hash: UInt64 = 1469598103934665603
        for b in url.utf8 { hash ^= UInt64(b); hash = hash &* 1099511628211 }
        return dir.appendingPathComponent(String(hash, radix: 16) + ".txt")
    }

    /// 解析「每行一个 CIDR」的文本（Loyalsoldier / geoip 常见格式）
    static func parseCIDRLines(_ text: String) -> [String] {
        text.split(separator: "\n").compactMap { raw in
            let line = raw.trimmingCharacters(in: .whitespaces)
            guard !line.isEmpty, !line.hasPrefix("#"), !line.hasPrefix("//") else { return nil }
            return line.contains("/") ? line : line + "/32"
        }
    }
}

/// 一组 IP 段的快速查询结构。
///
/// 用「前缀长度分桶 + 该长度的有序区间」实现：查一个 IP 时按长度从长到短
/// 逐桶二分。比逐条线性扫（CN 有 2400 条）快得多，又比完整 radix trie
/// 简单——GEOIP 只需要「是否命中」一个布尔结果，不需要最长前缀的值。
struct PrefixTable {
    /// prefixLength → 该长度下所有网段的起始地址（已排序）
    private var byLength: [Int: [UInt32]] = [:]
    private var masks: [Int: UInt32] = [:]
    let count: Int

    init(cidrs: [String]) {
        var n = 0
        for cidr in cidrs {
            guard let p = IPPrefix(cidr: cidr) else { continue }
            let len = p.prefixLength
            let base = p.address
            byLength[len, default: []].append(base)
            masks[len] = p.mask
            n += 1
        }
        for (len, list) in byLength {
            byLength[len] = list.sorted()
        }
        count = n
    }

    func contains(_ ip: UInt32) -> Bool {
        // 从最长的前缀开始查：命中即返回（最长前缀优先）
        for len in byLength.keys.sorted(by: >) {
            guard let mask = masks[len], let list = byLength[len] else { continue }
            let masked = ip & mask
            // 二分找是否存在相等的网段基址
            var lo = 0, hi = list.count - 1
            while lo <= hi {
                let mid = (lo + hi) / 2
                if list[mid] == masked { return true }
                if list[mid] < masked { lo = mid + 1 } else { hi = mid - 1 }
            }
        }
        return false
    }
}
