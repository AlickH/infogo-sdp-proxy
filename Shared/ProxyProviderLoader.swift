import Foundation

/// 订阅 HTTP 响应头 `Subscription-Userinfo` 解析结果。
struct SubscriptionUserinfo: Codable, Equatable, Sendable {
    let upload: Int64
    let download: Int64
    let total: Int64
    let expire: TimeInterval?

    var used: Int64 { max(0, upload + download) }
    var remaining: Int64 { max(0, total - used) }
    var percentage: Double {
        total > 0 ? (Double(used) / Double(total) * 10_000).rounded() / 100 : 0
    }

    static func parse(header: String) -> SubscriptionUserinfo? {
        var upload: Int64 = 0
        var download: Int64 = 0
        var total: Int64 = 0
        var expire: TimeInterval?
        for part in header.split(separator: ";") {
            let kv = part.split(separator: "=", maxSplits: 1)
            guard kv.count == 2 else { continue }
            let key = kv[0].trimmingCharacters(in: .whitespaces).lowercased()
            let valStr = kv[1].trimmingCharacters(in: .whitespaces)
            guard let num = Double(valStr) else { continue }
            switch key {
            case "upload":
                upload = Int64(num)
            case "download":
                download = Int64(num)
            case "total":
                total = Int64(num)
            case "expire":
                expire = num
            default:
                break
            }
        }
        guard total > 0 else { return nil }
        return SubscriptionUserinfo(upload: upload, download: download, total: total, expire: expire)
    }
}

/// proxy-providers 的加载与缓存。
///
/// Clash 的 proxy-providers 是「把一组节点放在远端订阅里」，策略组用
/// `use: [名称]` 引用。真实订阅（机场）几乎都这么组织——节点几十上百个，
/// 直接写进配置不现实。
///
/// 缓存策略与 RuleSetLoader 一致：6 小时 TTL，下载失败回退旧缓存。
/// 节点列表变动不频繁，没必要每次读配置都拉一遍。
enum ProxyProviderLoader {

    /// 缓存目录
    static var cacheDirectory: URL? {
        guard let base = SharedStore.dataDirectory else { return nil }
        let dir = base.appendingPathComponent("providers", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    /// 同一来源固定落到同一文件
    static func cacheFile(for source: String) -> URL? {
        guard let dir = cacheDirectory else { return nil }
        var hash: UInt64 = 1469598103934665603
        for b in source.utf8 {
            hash ^= UInt64(b)
            hash = hash &* 1099511628211
        }
        return dir.appendingPathComponent(String(hash, radix: 16) + ".yaml")
    }

    static func userinfoFile(for source: String) -> URL? {
        guard let yaml = cacheFile(for: source) else { return nil }
        return yaml.deletingPathExtension().appendingPathExtension("userinfo.json")
    }

    static func cachedUserinfo(url: String) -> SubscriptionUserinfo? {
        guard let file = userinfoFile(for: url),
              let data = try? Data(contentsOf: file) else { return nil }
        return try? JSONDecoder().decode(SubscriptionUserinfo.self, from: data)
    }

    static func saveUserinfo(_ info: SubscriptionUserinfo, for url: String) {
        guard let file = userinfoFile(for: url),
              let data = try? JSONEncoder().encode(info) else { return }
        try? data.write(to: file, options: .atomic)
    }

    static func extractUserinfo(from response: URLResponse?) -> SubscriptionUserinfo? {
        guard let http = response as? HTTPURLResponse else { return nil }
        for (k, v) in http.allHeaderFields {
            if let ks = k as? String, ks.lowercased() == "subscription-userinfo",
               let vs = v as? String,
               let parsed = SubscriptionUserinfo.parse(header: vs) {
                return parsed
            }
        }
        return nil
    }

    static func fetchUserinfo(url: String) async -> SubscriptionUserinfo? {
        guard let u = URL(string: url) else { return cachedUserinfo(url: url) }
        var req = URLRequest(url: u)
        req.setValue("clash.meta", forHTTPHeaderField: "User-Agent")
        req.timeoutInterval = 15
        if let (_, response) = try? await URLSession.shared.data(for: req),
           let info = extractUserinfo(from: response) {
            saveUserinfo(info, for: url)
            return info
        }
        return cachedUserinfo(url: url)
    }

    /// **只读缓存**，绝不发起网络请求。扩展侧用这个。
    ///
    /// 扩展在引擎构建阶段拉订阅是行不通的：那时隧道刚起来，我们自己的
    /// DNS 接管正在初始化，网络处于半可用状态，4 个订阅全部超时。
    /// 由 App 进程负责拉取并缓存（它有完整网络，且不受隧道影响），
    /// 扩展只读缓存——启动也快，不阻塞引擎构建。
    static func cached(url: String) -> [Profile.Proxy] {
        guard let file = cacheFile(for: url),
              let text = try? String(contentsOf: file, encoding: .utf8) else {
            return []
        }
        return parse(name: url, text: text, quiet: true)
    }

    /// 缓存是否过期（App 用它决定要不要刷新）
    static func isStale(url: String, interval: Int = 0) -> Bool {
        guard let file = cacheFile(for: url),
              let attrs = try? FileManager.default.attributesOfItem(atPath: file.path),
              let modified = attrs[.modificationDate] as? Date else {
            return true
        }
        let ttl = interval > 0 ? TimeInterval(interval) : RuleSet.cacheTTL
        return Date().timeIntervalSince(modified) >= ttl
    }

    /// **拉取并写缓存**。App 侧用这个。
    static func refresh(name: String, url: String,
                        filter: String = "", excludeFilter: String = "") -> [Profile.Proxy] {
        guard let text = fetch(url) else {
            NSLog("[provider] %@", "拉取失败 \(name): \(url)")
            // 失败就用旧缓存，总比没有强
            return cached(url: url)
        }
        if let file = cacheFile(for: url) {
            if FileManager.default.fileExists(atPath: file.path) {
                let prev = URL(fileURLWithPath: file.path + ".prev")
                try? FileManager.default.removeItem(at: prev)
                try? FileManager.default.copyItem(at: file, to: prev)
            }
            try? text.write(to: file, atomically: true, encoding: .utf8)
            SharedStore.writeCacheMeta(for: file, source: url, text: text)
        }
        return Profile.applyFilters(parse(name: name, text: text),
                                    filter: filter, excludeFilter: excludeFilter)
    }

    private static func fetch(_ url: String) -> String? {
        guard let u = URL(string: url) else { return nil }
        final class TextBox: @unchecked Sendable {
            private let lock = NSLock()
            var value: String?
            func set(_ v: String?) { lock.lock(); value = v; lock.unlock() }
            func get() -> String? { lock.lock(); defer { lock.unlock() }; return value }
        }
        let box = TextBox()
        let sem = DispatchSemaphore(value: 0)
        // 机场订阅常见要求 UA 是 Clash，否则可能返回 HTML 或空
        var req = URLRequest(url: u)
        req.setValue("clash.meta", forHTTPHeaderField: "User-Agent")
        req.timeoutInterval = 20
        let task = URLSession.shared.dataTask(with: req) { data, response, error in
            defer { sem.signal() }
            if let info = extractUserinfo(from: response) {
                saveUserinfo(info, for: url)
            }
            guard error == nil, let data else { return }
            box.set(String(data: data, encoding: .utf8))
        }
        task.resume()
        if sem.wait(timeout: .now() + 25) == .timedOut {
            task.cancel()
        }
        return box.get()
    }

    /// 解析 provider 内容。兼容两种常见形态：
    /// - Clash：顶层有 `proxies:` 列表
    /// - 纯节点列表：每行就是 `- name: ...`（少见）
    static func parse(name: String, text: String, quiet: Bool = false) -> [Profile.Proxy] {
        let parsed = ProfileCodec.parse(text)
        if !quiet {
            NSLog("[provider] %@", "\(name) 展开 \(parsed.proxies.count) 个节点")
        }
        return parsed.proxies
    }
}
