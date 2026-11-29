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
struct RuleSet: Equatable {
    /// 来源标识：http(s) URL 或本地绝对路径
    let source: String
    /// 解析出的规则行，形如 `DOMAIN-SUFFIX,example.com`
    var entries: [String] = []
    /// 本地缓存路径（下载后存放的位置）
    var cachePath: String?

    /// 缓存有效期。规则集通常每天更新一次，6 小时足够新。
    static let cacheTTL: TimeInterval = 6 * 3600
}

/// 规则集的解析与缓存。
enum RuleSetLoader {

    /// 缓存目录
    static var cacheDirectory: URL? {
        guard let base = SharedStore.dataDirectory else { return nil }
        let dir = base.appendingPathComponent("rulesets", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    /// 把来源标识映射成缓存文件名（URL 不能直接当文件名）
    static func cacheFile(for source: String) -> URL? {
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

    static func cached(source: String, behavior: String = "classical") -> [String] {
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
    static func isStale(source: String) -> Bool {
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

    static func load(source: String, behavior: String = "classical") -> [String] {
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
    static func parse(_ text: String, behavior: String = "classical") -> [String] {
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
    func allRuleSetSources(extraRules: [String] = []) -> [(source: String, behavior: String)] {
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
