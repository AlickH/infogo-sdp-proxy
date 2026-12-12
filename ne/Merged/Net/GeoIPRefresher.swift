import Foundation
import FlameShared
import zlib

/// NE 侧的 GeoIP 数据库自动刷新。
///
/// ## 为什么放在 NE
///
/// 两个理由：
/// 1. **主 App 退出后仍要更新**。主 App 只是配置界面，可随时关闭；GeoIP 数据
///    是数据面依赖（GEOIP 规则每个连接都可能用到），不能靠 UI 进程维持。
/// 2. **NE 在隧道之外**。主 App 的 socket 落在自己 TUN 的接管范围内，App 里
///    发起的下载可能被自己的 utun 吞掉（见 ARCHITECTURE.md「故障二」）；
///    NE 进程发出的连接天然绕过自己的 TUN。
///
/// ## 更新策略
///
/// 现有的 `GeoIP.swift` 里那条「自定义源」逻辑是**每次 prepare 都下载**，
/// 既没有过期判断也没有失败保护。这里改成：
/// - 启动后延迟 60 秒再开始检查（给隧道与 DNS 接管留时间，同 ProviderRefresher）
/// - 之后每 6 小时检查一次
/// - **超过 7 天才真正下载**（MaxMind 每周二更新，日检足够）
/// - 下载失败保留旧文件，不清空
///
/// 开关与来源由主 App 写在共享配置里（`ne-config.json`），NE 只读。
final class GeoIPRefresher: @unchecked Sendable {
    static let shared = GeoIPRefresher()

    /// 检查频率。实际是否下载由 `maxAge` 决定，不是到点必拉。
    private static let interval: TimeInterval = 6 * 60 * 60
    /// 数据被视为过期的时间。MaxMind 每周二发布新版，7 天足够宽松，
    /// 又能在数据明显陈旧时更新。
    private static let maxAge: TimeInterval = 7 * 24 * 60 * 60
    /// 首次检查延迟（秒）。同 ProviderRefresher：等隧道与 DNS 就绪。
    private static let firstDelay: TimeInterval = 60

    private let lock = NSLock()
    private var inFlight = false

    /// 最近一次成功更新时间，供 state.json 上报。
    private(set) var lastSuccess: Date?
    /// 最近一次失败原因，供界面提示「降级中」。
    private(set) var lastError: String?

    private init() {}

    // MARK: - 调度

    /// 把周期检查交给共享调度器（注册幂等，重复调用不会产生双份 timer）。
    ///
    /// 参数保持改造前的值：首次延迟 60 秒（同 ProviderRefresher，等隧道与
    /// DNS 就绪），之后每 6 小时检查一次。是否真正下载仍由 `maxAge` 决定。
    func schedule(on scheduler: RefresherScheduler) {
        scheduler.register(name: "geoip", tag: "geoip", label: "GeoIP 自动刷新",
                           interval: Self.interval, firstDelay: Self.firstDelay) { [weak self] in
            self?.tick()
        }
    }

    // MARK: - 检查与更新

    private func tick() {
        // 同一时刻只允许一个下载任务，避免定时器叠加重入。
        lock.lock()
        guard !inFlight else { lock.unlock(); return }
        inFlight = true
        lock.unlock()
        defer { lock.lock(); inFlight = false; lock.unlock() }

        let cfg = SharedStore.readConfig() ?? [:]
        guard (cfg["geoipAutoUpdate"] as? Bool) != false else {
            Diag.log("geoip", "自动更新已关闭，跳过")
            return
        }
        // 来源：优先自定义 URL；为空则用内置的服务地址（自建镜像）。
        // 主 App 不再直接下载，这里才是唯一的下载入口。
        let custom = (cfg["geoipCustomURL"] as? String)?
            .trimmingCharacters(in: .whitespaces) ?? ""
        let base = custom.isEmpty ? Self.defaultBaseURL : custom

        guard let dir = SharedStore.dataDirectory?.appendingPathComponent("geoip") else {
            Diag.log("geoip", "取不到数据目录，跳过更新")
            return
        }
        // 首次安装时这个目录还不存在（早先由主 App 的 GeoIPUpdater 顺手创建）。
        // 不建它，写盘会报 "The folder ... doesn't exist" —— 而且因为先写
        // 临时文件、后 rename，错误信息会指到一个用名字拼出来的假"文件夹"，
        // 极难从字面看出是缺目录。
        do {
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        } catch {
            Diag.log("geoip", "建目录失败：\(error.localizedDescription)")
            return
        }
        let countryPath = dir.appendingPathComponent("GeoLite2-Country.mmdb").path
        let asnPath = dir.appendingPathComponent("GeoLite2-ASN.mmdb").path

        if !Self.isStale(countryPath, minimumBytes: Self.minCountryBytes)
            && !Self.isStale(asnPath) {
            Diag.log("geoip", "数据未过期，跳过下载")
            return
        }

        do {
            var sourceBase = base
            var country = try Self.download(base: base, edition: "GeoLite2-Country")
            if country.count < Self.minCountryBytes,
               base != Self.defaultBaseURL {
                Diag.log(.warning, "geoip", "Country 库仅 \(country.count)B，疑似只含部分国家；"
                         + "改用默认来源重试：\(Self.defaultBaseURL)")
                sourceBase = Self.defaultBaseURL
                country = try Self.download(base: sourceBase, edition: "GeoLite2-Country")
            }
            guard country.count >= Self.minCountryBytes else {
                Diag.log(.error, "geoip", "Country 库仍只有 \(country.count)B，保留旧库；"
                         + "检查 GeoIP 自定义来源：\(base)")
                throw GeoIPRefreshError.incompleteCountry(country.count)
            }
            let hasASNURL = !Self.candidateURLs(base: sourceBase, edition: "GeoLite2-ASN").isEmpty
            let asnData: Data? = hasASNURL
                ? try Self.download(base: sourceBase, edition: "GeoLite2-ASN")
                : nil
            // 两个都成功才落盘：避免出现「Country 换了、ASN 还是旧的」半更新态。
            try country.write(to: URL(fileURLWithPath: countryPath), options: .atomic)
            if let asnData {
                try asnData.write(to: URL(fileURLWithPath: asnPath), options: .atomic)
            }
            lock.lock(); lastSuccess = Date(); lastError = nil; lock.unlock()
            Diag.log("geoip", "更新完成 country=\(country.count)B asn=\(asnData?.count ?? 0)B source=\(sourceBase)")
            Self.reload()
        } catch {
            lock.lock(); lastError = error.localizedDescription; lock.unlock()
            Diag.log("geoip", "更新失败（保留现有数据）：\(error.localizedDescription)")
        }
    }

    /// 完整 GeoLite2-Country 为数 MB；只含中国的精简库通常只有一百多 KB。
    /// 低于该阈值视为不可用，避免把完整库覆盖成残缺库。
    private static let minCountryBytes = 1_000_000

    /// 文件缺失、超过 `maxAge` 或小于最小尺寸就算过期。
    private static func isStale(_ path: String, minimumBytes: Int = 0) -> Bool {
        let fm = FileManager.default
        guard fm.fileExists(atPath: path),
              let attrs = try? fm.attributesOfItem(atPath: path),
              let mtime = attrs[.modificationDate] as? Date else { return true }
        if minimumBytes > 0,
           let size = attrs[.size] as? NSNumber,
           size.intValue < minimumBytes {
            return true
        }
        return Date().timeIntervalSince(mtime) > maxAge
    }

    /// 下载一个库，返回 MMDB 字节。
    ///
    /// 先试 `.gz`（自建镜像会预压缩，省一半流量），失败再试未压缩。
    /// 拿到的内容必须通过 MMDB 标记校验，避免把错误页写成数据库。
    private static func download(base: String, edition: String) throws -> Data {
        let candidates = candidateURLs(base: base, edition: edition)
        guard !candidates.isEmpty else { throw GeoIPRefreshError.badURL(base) }

        var lastError: Error?
        for url in candidates {
            do {
                let raw = try get(url)
                let mmdb = url.path.hasSuffix(".gz") ? try gunzip(raw) : raw
                guard mmdb.count > 1024, containsMMDBMarker(mmdb) else {
                    throw GeoIPRefreshError.notMMDB
                }
                return mmdb
            } catch {
                lastError = error
            }
        }
        throw lastError ?? GeoIPRefreshError.notMMDB
    }

    /// 把 base / 直链解析成候选地址（纯解析，不发请求）。
    static func candidateURLs(base: String, edition: String) -> [URL] {
        let trimmed = base.trimmingCharacters(in: .whitespaces)
        guard var comps = URLComponents(string: trimmed) else { return [] }
        guard let scheme = comps.scheme?.lowercased(),
              scheme == "http" || scheme == "https",
              let host = comps.host, !host.isEmpty else { return [] }
        let path = comps.path
        if path.hasSuffix(".mmdb.gz") || path.hasSuffix(".mmdb") {
            let file = (path as NSString).lastPathComponent.lowercased()
            let matchesShortName = (edition == "GeoLite2-Country" && (file == "country.mmdb" || file == "country.mmdb.gz"))
                || (edition == "GeoLite2-ASN" && (file == "asn.mmdb" || file == "asn.mmdb.gz"))
            guard path.contains(edition) || matchesShortName, let url = comps.url else { return [] }
            return [url]
        }
        let prefix = path.hasSuffix("/") ? String(path.dropLast()) : path
        var out: [URL] = []
        for suffix in [".mmdb.gz", ".mmdb"] {
            comps.path = "\(prefix)/\(edition)\(suffix)"
            if let url = comps.url { out.append(url) }
        }
        return out
    }

    private static func get(_ url: URL) throws -> Data {
        final class FetchBox: @unchecked Sendable {
            private let lock = NSLock()
            var payload: Data?
            var failure: Error?
            func set(payload: Data?, failure: Error?) {
                lock.lock()
                self.payload = payload
                self.failure = failure
                lock.unlock()
            }
            func get() -> (Data?, Error?) {
                lock.lock(); defer { lock.unlock() }
                return (payload, failure)
            }
        }
        var req = URLRequest(url: url)
        req.timeoutInterval = 120
        let sem = DispatchSemaphore(value: 0)
        let box = FetchBox()
        let task = URLSession.shared.dataTask(with: req) { data, resp, err in
            defer { sem.signal() }
            if let err { box.set(payload: nil, failure: err); return }
            if let http = resp as? HTTPURLResponse, !(200...299).contains(http.statusCode) {
                box.set(payload: nil, failure: GeoIPRefreshError.http(http.statusCode))
                return
            }
            box.set(payload: data, failure: nil)
        }
        task.resume()
        if sem.wait(timeout: .now() + 130) == .timedOut {
            task.cancel()
        }
        let (payload, failure) = box.get()
        if let failure { throw failure }
        guard let data = payload, !data.isEmpty else { throw GeoIPRefreshError.empty }
        return data
    }

    /// 把新的数据库灌回 `GeoIPStore`，不必重启隧道。
    private static func reload() {
        guard let dir = SharedStore.dataDirectory?.appendingPathComponent("geoip") else { return }
        let country = dir.appendingPathComponent("GeoLite2-Country.mmdb").path
        let asn = dir.appendingPathComponent("GeoLite2-ASN.mmdb").path
        let fm = FileManager.default
        let hasCountry = fm.fileExists(atPath: country)
        let hasASN = fm.fileExists(atPath: asn)
        guard hasCountry || hasASN else { return }
        GeoIPStore.shared.loadMaxMind(countryPath: hasCountry ? country : nil,
                                      asnPath: hasASN ? asn : nil)
        Diag.log("geoip", "已重新载入数据库")
    }

    /// 供 state.json 上报的运行时状态。界面据此显示「更新中/失败/正常」。
    func metrics() -> [String: Any] {
        lock.lock(); defer { lock.unlock() }
        var out: [String: Any] = [
            "lastSuccess": lastSuccess?.timeIntervalSince1970 ?? 0,
            "inFlight": inFlight,
        ]
        if let lastError { out["lastError"] = lastError }
        return out
    }

    private static func containsMMDBMarker(_ data: Data) -> Bool {
        let marker = Data([0xAB, 0xCD, 0xEF, 0x4D, 0x61, 0x78, 0x4D,
                           0x69, 0x6E, 0x64, 0x2E, 0x63, 0x6F, 0x6D])
        return data.range(of: marker, options: .backwards) != nil
    }

    /// gzip 解到内存。GeoLite 单库 3~9MB，解压后 <10MB，NE 内存预算可接受。
    ///
    /// 用 zlib 的 gz* 系列（与主 App 的 GeoIPUpdater 同一实现）：它们只接受
    /// 文件路径，所以先落临时文件。`NSData.decompressed(using:)` 不适用——
    /// 它要显式指定压缩算法且对 gzip 容器支持不稳。
    private static func gunzip(_ data: Data) throws -> Data {
        let tmp = FileManager.default.temporaryDirectory
            .appendingPathComponent("geoip-\(UUID().uuidString).mmdb.gz")
        defer { try? FileManager.default.removeItem(at: tmp) }
        try data.write(to: tmp)

        guard let fp = gzopen(tmp.path, "rb") else { throw GeoIPRefreshError.gunzipFailed }
        defer { gzclose(fp) }
        var out = Data()
        var buf = [UInt8](repeating: 0, count: 256 * 1024)
        while true {
            let n = buf.withUnsafeMutableBytes { gzread(fp, $0.baseAddress, UInt32($0.count)) }
            if n < 0, gzerror(fp, nil) != nil { throw GeoIPRefreshError.gunzipFailed }
            if n == 0 { break }
            out.append(contentsOf: buf[0..<Int(n)])
        }
        guard !out.isEmpty else { throw GeoIPRefreshError.gunzipFailed }
        return out
    }

    /// 主 App 未配置自定义 URL 时用的默认镜像。
    static let defaultBaseURL = "https://geoip.663407.xyz"
}

enum GeoIPRefreshError: LocalizedError {
    case badURL(String)
    case notMMDB
    case incompleteCountry(Int)
    case http(Int)
    case empty
    case gunzipFailed

    var errorDescription: String? {
        switch self {
        case .badURL(let s): return "GeoIP 地址不可用：\(s)"
        case .notMMDB: return "下载内容不是 MMDB"
        case .incompleteCountry(let bytes): return "Country 库仅 \(bytes) 字节，疑似不完整"
        case .http(let code): return "下载失败 HTTP \(code)"
        case .empty: return "下载内容为空"
        case .gunzipFailed: return "解压失败"
        }
    }
}
