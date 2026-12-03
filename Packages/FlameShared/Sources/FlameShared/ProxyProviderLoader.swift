import Foundation

/// 订阅 HTTP 响应头 `Subscription-Userinfo` 解析结果。
public struct SubscriptionUserinfo: Codable, Equatable, Sendable {
    public let upload: Int64
    public let download: Int64
    public let total: Int64
    public let expire: TimeInterval?

    public var used: Int64 { max(0, upload + download) }
    public var remaining: Int64 { max(0, total - used) }
    public var percentage: Double {
        total > 0 ? (Double(used) / Double(total) * 10_000).rounded() / 100 : 0
    }

    public static func parse(header: String) -> SubscriptionUserinfo? {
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
public enum ProxyProviderLoader {

    private static let cachedDirectory: URL? = {
        guard let base = SharedStore.dataDirectory else { return nil }
        let dir = base.appendingPathComponent("providers", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }()

    /// 缓存目录
    public static var cacheDirectory: URL? { cachedDirectory }

    private struct MemoryCacheEntry {
        let modified: Date?
        let size: Int64
        let proxies: [Profile.Proxy]
    }
    private final class MemoryCacheStore: @unchecked Sendable {
        private let lock = NSLock()
        private var entries: [String: MemoryCacheEntry] = [:]

        func get(path: String, modified: Date?, size: Int64) -> [Profile.Proxy]? {
            lock.lock(); defer { lock.unlock() }
            guard let hit = entries[path], hit.modified == modified, hit.size == size else {
                return nil
            }
            return hit.proxies
        }

        func set(path: String, modified: Date?, size: Int64, proxies: [Profile.Proxy]) {
            lock.lock()
            entries[path] = MemoryCacheEntry(modified: modified, size: size, proxies: proxies)
            lock.unlock()
        }

        func remove(path: String) {
            lock.lock()
            entries.removeValue(forKey: path)
            lock.unlock()
        }
    }
    private static let memoryCache = MemoryCacheStore()

    /// 同一来源固定落到同一文件
    public static func cacheFile(for source: String) -> URL? {
        guard let dir = cacheDirectory else { return nil }
        var hash: UInt64 = 1469598103934665603
        for b in source.utf8 {
            hash ^= UInt64(b)
            hash = hash &* 1099511628211
        }
        return dir.appendingPathComponent(String(hash, radix: 16) + ".yaml")
    }

    public static func userinfoFile(for source: String) -> URL? {
        guard let yaml = cacheFile(for: source) else { return nil }
        return yaml.deletingPathExtension().appendingPathExtension("userinfo.json")
    }

    public static func cachedUserinfo(url: String) -> SubscriptionUserinfo? {
        guard let file = userinfoFile(for: url),
              let data = try? Data(contentsOf: file) else { return nil }
        return try? JSONDecoder().decode(SubscriptionUserinfo.self, from: data)
    }

    public static func saveUserinfo(_ info: SubscriptionUserinfo, for url: String) {
        guard let file = userinfoFile(for: url),
              let data = try? JSONEncoder().encode(info) else { return }
        try? data.write(to: file, options: .atomic)
    }

    public static func extractUserinfo(from response: URLResponse?) -> SubscriptionUserinfo? {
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

    private static func makeEphemeralSession(timeout: TimeInterval) -> URLSession {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.requestCachePolicy = .reloadIgnoringLocalCacheData
        cfg.timeoutIntervalForRequest = timeout
        cfg.timeoutIntervalForResource = timeout + 5
        return URLSession(configuration: cfg)
    }

    public static func hasCache(url: String) -> Bool {
        guard let file = cacheFile(for: url) else { return false }
        return FileManager.default.fileExists(atPath: file.path)
    }

    public static func fetchUserinfo(url: String) async -> SubscriptionUserinfo? {
        guard let u = URL(string: url) else { return cachedUserinfo(url: url) }
        var req = URLRequest(url: u)
        req.setValue("clash.meta", forHTTPHeaderField: "User-Agent")
        req.timeoutInterval = 15
        let session = makeEphemeralSession(timeout: 15)
        defer { session.finishTasksAndInvalidate() }
        if let (_, response) = try? await session.data(for: req),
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
    public static func cached(url: String) -> [Profile.Proxy] {
        guard let file = cacheFile(for: url) else { return [] }
        guard let attrs = try? FileManager.default.attributesOfItem(atPath: file.path) else {
            memoryCache.remove(path: file.path)
            return []
        }
        let modified = attrs[.modificationDate] as? Date
        let size = (attrs[.size] as? NSNumber)?.int64Value ?? 0

        if let hit = memoryCache.get(path: file.path, modified: modified, size: size) {
            return hit
        }

        guard let text = try? String(contentsOf: file, encoding: .utf8) else {
            return []
        }
        let parsed = parse(name: url, text: text, quiet: true)
        memoryCache.set(path: file.path, modified: modified, size: size, proxies: parsed)
        return parsed
    }

    /// 缓存是否过期（App 用它决定要不要刷新）
    public static func isStale(url: String, interval: Int = 0) -> Bool {
        guard let file = cacheFile(for: url),
              let attrs = try? FileManager.default.attributesOfItem(atPath: file.path),
              let modified = attrs[.modificationDate] as? Date else {
            return true
        }
        let ttl = interval > 0 ? TimeInterval(interval) : RuleSet.cacheTTL
        return Date().timeIntervalSince(modified) >= ttl
    }

    public struct RefreshResult: Sendable {
        public let proxies: [Profile.Proxy]
        public let succeeded: Bool
        public let errorMessage: String?
    }

    /// **拉取并写缓存**。App 侧用这个。
    public static func refresh(name: String, url: String,
                        filter: String = "") -> [Profile.Proxy] {
        refreshWithStatus(name: name, url: url, filter: filter).proxies
    }

    /// 拉取并写缓存，同时返回成功/失败与错误信息。
    public static func refreshWithStatus(name: String, url: String,
                                  filter: String = "") -> RefreshResult {
        let fetched = fetch(url)
        guard let text = fetched.text else {
            let reason = fetched.error ?? "获取失败"
            NSLog("[provider] %@", "拉取失败 \(name): \(url) (\(reason))")
            // 失败就用旧缓存，总比没有强
            return RefreshResult(proxies: cached(url: url), succeeded: false, errorMessage: reason)
        }
        let allNodes = parse(name: name, text: text)
        if let file = cacheFile(for: url) {
            if FileManager.default.fileExists(atPath: file.path) {
                let prev = URL(fileURLWithPath: file.path + ".prev")
                try? FileManager.default.removeItem(at: prev)
                try? FileManager.default.copyItem(at: file, to: prev)
            }
            try? text.write(to: file, atomically: true, encoding: .utf8)
            SharedStore.writeCacheMeta(for: file, source: url, text: text)
            let attrs = try? FileManager.default.attributesOfItem(atPath: file.path)
            let modified = attrs?[.modificationDate] as? Date
            let size = (attrs?[.size] as? NSNumber)?.int64Value ?? Int64(text.utf8.count)
            memoryCache.set(path: file.path, modified: modified, size: size, proxies: allNodes)
        }
        let nodes = Profile.applyFilter(allNodes, filter: filter)
        return RefreshResult(proxies: nodes, succeeded: true, errorMessage: nil)
    }

    private static func fetch(_ url: String) -> (text: String?, error: String?) {
        guard let u = URL(string: url) else { return (nil, "无效的订阅链接") }
        final class ResultBox: @unchecked Sendable {
            private let lock = NSLock()
            var text: String?
            var error: String?
            func set(text: String?, error: String?) {
                lock.lock()
                self.text = text
                self.error = error
                lock.unlock()
            }
            func get() -> (text: String?, error: String?) {
                lock.lock()
                defer { lock.unlock() }
                return (text, error)
            }
        }
        let box = ResultBox()
        let sem = DispatchSemaphore(value: 0)
        // 机场订阅常见要求 UA 是 Clash，否则可能返回 HTML 或空
        var req = URLRequest(url: u)
        req.setValue("clash.meta", forHTTPHeaderField: "User-Agent")
        req.timeoutInterval = 20
        let session = makeEphemeralSession(timeout: 20)
        defer { session.finishTasksAndInvalidate() }
        let task = session.dataTask(with: req) { data, response, error in
            defer { sem.signal() }
            if let info = extractUserinfo(from: response) {
                saveUserinfo(info, for: url)
            }
            if let error {
                box.set(text: nil, error: error.localizedDescription)
                return
            }
            if let http = response as? HTTPURLResponse, !(200...299).contains(http.statusCode) {
                box.set(text: nil, error: "HTTP \(http.statusCode)")
                return
            }
            guard let data, !data.isEmpty,
                  let text = String(data: data, encoding: .utf8) else {
                box.set(text: nil, error: "响应内容为空或编码无效")
                return
            }
            box.set(text: text, error: nil)
        }
        task.resume()
        if sem.wait(timeout: .now() + 25) == .timedOut {
            task.cancel()
            return (nil, "请求超时")
        }
        return box.get()
    }

    /// 解析 provider 内容。兼容两种常见形态：
    /// - Clash：顶层有 `proxies:` 列表
    /// - 纯节点列表：每行就是 `- name: ...`（少见）
    public static func parse(name: String, text: String, quiet: Bool = false) -> [Profile.Proxy] {
        let parsed = ProfileCodec.parse(text)
        if !quiet {
            NSLog("[provider] %@", "\(name) 展开 \(parsed.proxies.count) 个节点")
        }
        return parsed.proxies
    }
}
