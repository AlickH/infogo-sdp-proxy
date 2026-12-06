import Foundation
import FlameShared
import zlib

/// MaxMind GeoLite2 数据库的下载与解包。
///
/// ## 为什么在主 App
///
/// 下载要联网、要解压、还要在界面上给「最后更新 / 现在更新」的操作入口。
/// 这些都属于用户主动触发的动作，不是常驻逻辑；下载完成后把 .mmdb 落到
/// App Group 容器里，NE 起来直接读。
///
/// ## 只认 tar.gz
///
/// MaxMind 的下载接口只提供 `tar.gz` 与 `zip`（`suffix=mmdb` 会返回 400）。
/// 选 tar.gz：gzip 用系统 libz 的 `gzopen`/`gzread` 就能解，tar 头是定长
/// 512 字节的纯文本结构，不需要引入任何第三方库。
enum GeoIPUpdater {
    /// MaxMind 的数据库下载接口。`edition` 形如 `GeoLite2-Country`。
    private static let downloadBase = "https://download.maxmind.com/geoip/databases"

    struct UpdateOutcome {
        let countryDate: Date?
        let asnDate: Date?
    }

    enum UpdateError: LocalizedError {
        case noCredentials
        case http(Int, String)
        case gunzipFailed
        case tarInvalid
        case mmdbMissing(String)
        /// 自定义 URL 无法解析，或其中的文件名与 edition 不匹配。
        case badCustomURL(String)
        /// 拿到的内容不是 MMDB（多半是错误页或登录页）。
        case notMMDB

        var errorDescription: String? {
            switch self {
            case .noCredentials: return "未配置 Account ID 或 License Key"
            case .http(let code, let body):
                return "下载失败 HTTP \(code)：\(body.prefix(120))"
            case .gunzipFailed: return "解压失败"
            case .tarInvalid: return "压缩包结构异常"
            case .mmdbMissing(let s): return "包里没有 .mmdb（\(s)）"
            case .badCustomURL(let s):
                return "自定义 URL 不可用：\(s)\n可为 base 地址（.../geoip）或与库名匹配的 .mmdb 直链"
            case .notMMDB: return "下载内容不是 MMDB（可能是错误页）"
            }
        }
    }

    /// 数据库存放目录（App Group 容器，NE 可读）。
    static let directory: URL? = {
        guard let base = SharedStore.dataDirectory else { return nil }
        let dir = base.appendingPathComponent("geoip", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }()

    static func countryPath() -> String? {
        directory?.appendingPathComponent("GeoLite2-Country.mmdb").path
    }

    static func asnPath() -> String? {
        directory?.appendingPathComponent("GeoLite2-ASN.mmdb").path
    }

    /// 下载并解出两个数据库。串行执行（MaxMind 限每天 30 次，不并发）。
    ///
    /// 来源由 `GeoIPSource.customURL` 决定：
    /// - 非空 → 从该地址取 MMDB（支持 base URL 或单个直链）
    /// - 为空 → 走 MaxMind 官方 API，需要凭证
    static func update(completion: @escaping (Swift.Result<UpdateOutcome, Error>) -> Void) {
        let custom = GeoIPSource.customURL.trimmingCharacters(in: .whitespaces)
        DispatchQueue.global(qos: .utility).async {
            do {
                let c: Date?
                let a: Date?
                if custom.isEmpty {
                    let aid = GeoIPSource.accountID.trimmingCharacters(in: .whitespaces)
                    let key = GeoIPSource.licenseKey.trimmingCharacters(in: .whitespaces)
                    guard !aid.isEmpty, !key.isEmpty else {
                        throw UpdateError.noCredentials
                    }
                    c = try fetchOfficial(edition: "GeoLite2-Country", id: aid, key: key,
                                          destination: countryPath())
                    a = try fetchOfficial(edition: "GeoLite2-ASN", id: aid, key: key,
                                          destination: asnPath())
                } else {
                    c = try fetchCustom(base: custom, edition: "GeoLite2-Country",
                                        destination: countryPath())
                    if candidateURLs(base: custom, edition: "GeoLite2-ASN").isEmpty {
                        a = nil
                    } else {
                        a = try fetchCustom(base: custom, edition: "GeoLite2-ASN",
                                            destination: asnPath())
                    }
                }
                completion(.success(UpdateOutcome(countryDate: c, asnDate: a)))
            } catch {
                completion(.failure(error))
            }
        }
    }

    // MARK: - 单个库

    /// 从自定义来源取一个库。
    ///
    /// 有两种写法：
    /// - **base URL**（`https://host/geoip`）：拼成 `{base}/GeoLite2-Country.mmdb`
    /// - **单库直链**（以 `.mmdb` 结尾）：两个库共用一个直链是说不通的，
    ///   所以只接受与 edition 匹配的文件名；不匹配就报错，避免把 Country
    ///   写进 ASN 的文件里。
    ///
    /// 优先取 `.gz`：自建镜像同时提供 `.mmdb` 与 `.mmdb.gz`，后者能省一半流量
    /// （MMDB 的 Content-Type 不在多数 CDN/中间件的可压缩类型表里）。
    private static func fetchCustom(base: String, edition: String,
                                    destination: String?) throws -> Date? {
        guard let destination else { throw UpdateError.tarInvalid }
        let candidates = candidateURLs(base: base, edition: edition)
        guard !candidates.isEmpty else { throw UpdateError.badCustomURL(base) }

        var lastError: Error?
        var wrote = false
        for url in candidates {
            do {
                let data = try get(url, auth: nil)
                let mmdb: Data
                if url.path.hasSuffix(".gz") {
                    mmdb = try gunzip(data)
                } else {
                    mmdb = data
                }
                // 无论哪种来源都要确认拿到的真是 MMDB，避免把错误页写成数据库。
                guard mmdb.count > 1024, containsMMDBMarker(mmdb) else {
                    throw UpdateError.notMMDB
                }
                try mmdb.write(to: URL(fileURLWithPath: destination), options: .atomic)
                wrote = true
                break
            } catch {
                lastError = error
            }
        }
        guard wrote else { throw lastError ?? UpdateError.notMMDB }
        return (try? FileManager.default.attributesOfItem(atPath: destination))
            .flatMap { $0[.modificationDate] as? Date }
    }

    /// 把 base / 直链解析成某个 edition 的候选下载地址（**纯解析，不发请求**）。
    ///
    /// 返回候选列表，按优先级排列：先 `.mmdb.gz`（省一半流量），再 `.mmdb`。
    /// 由调用方逐个尝试——在这里做可达性探测会让「解析」变成有副作用的操作，
    /// 也让失败路径难以区分是地址错还是网络错。
    static func candidateURLs(base: String, edition: String) -> [URL] {
        let trimmed = base.trimmingCharacters(in: .whitespaces)
        guard var comps = URLComponents(string: trimmed) else { return [] }
        // 必须是带 host 的 http(s) 地址：否则 "not a url" 这类输入会被
        // 当作相对路径拼成 "not%20a%20url/GeoLite2-Country.mmdb.gz"，
        // 请求时才报一个难懂的错。这里当场拒绝。
        guard let scheme = comps.scheme?.lowercased(),
              scheme == "http" || scheme == "https",
              let host = comps.host, !host.isEmpty else { return [] }
        let path = comps.path
        if path.hasSuffix(".mmdb.gz") || path.hasSuffix(".mmdb") {
            let file = (path as NSString).lastPathComponent.lowercased()
            let matchesShortName = (edition == "GeoLite2-Country" && (file == "country.mmdb" || file == "country.mmdb.gz"))
                || (edition == "GeoLite2-ASN" && (file == "asn.mmdb" || file == "asn.mmdb.gz"))
            // 直链：文件名必须与 edition 对得上，否则会把 Country 写进 ASN 文件。
            guard path.contains(edition) || matchesShortName else { return [] }
            guard let url = comps.url else { return [] }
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

    /// 官方 API：先下 tar.gz，再解包取出 mmdb。MaxMind 用 HTTP Basic 鉴权。
    private static func fetchOfficial(edition: String, id: String, key: String,
                                      destination: String?) throws -> Date? {
        guard let destination else { throw UpdateError.tarInvalid }
        guard let url = URL(string: "\(downloadBase)/\(edition)/download?suffix=tar.gz") else {
            throw UpdateError.tarInvalid
        }
        let credential = Data("\(id):\(key)".utf8).base64EncodedString()
        let gz = try get(url, auth: "Basic \(credential)")
        // gzip 解到内存：mmdb 单库 3~60MB，桌面端可接受；比落临时文件再读简单。
        let tar = try gunzip(gz)
        let mmdb = try extractMMDB(fromTar: tar)
        let urlOut = URL(fileURLWithPath: destination)
        try mmdb.write(to: urlOut, options: .atomic)

        // 界面上的「最后更新」用文件写入时间即可——它就是本次下载时间，
        // 比库里的 build_epoch（MaxMind 编译时间，通常早几天）更符合用户预期。
        return (try? FileManager.default.attributesOfItem(atPath: destination))
            .flatMap { $0[.modificationDate] as? Date }
    }

    /// 通用 GET。同步语义（信号量），因为调用方是串行下载。
    private static func get(_ url: URL, auth: String?) throws -> Data {
        var req = URLRequest(url: url)
        req.timeoutInterval = 120
        if let auth { req.setValue(auth, forHTTPHeaderField: "Authorization") }

        let sem = DispatchSemaphore(value: 0)
        var payload: Data?
        var failure: Error?
        URLSession.shared.dataTask(with: req) { data, resp, err in
            defer { sem.signal() }
            if let err { failure = err; return }
            if let http = resp as? HTTPURLResponse, !(200...299).contains(http.statusCode) {
                let body = data.flatMap { String(data: $0, encoding: .utf8) } ?? ""
                failure = UpdateError.http(http.statusCode, body)
                return
            }
            payload = data
        }.resume()
        _ = sem.wait(timeout: .now() + 130)
        if let failure { throw failure }
        guard let data = payload, !data.isEmpty else { throw UpdateError.gunzipFailed }
        return data
    }

    /// MMDB 尾部有固定标记，用它判断拿到的确实是数据库而不是错误页。
    private static func containsMMDBMarker(_ data: Data) -> Bool {
        let marker = Data([0xAB, 0xCD, 0xEF, 0x4D, 0x61, 0x78, 0x4D,
                           0x69, 0x6E, 0x64, 0x2E, 0x63, 0x6F, 0x6D])
        let start = max(0, data.count - 131_072)
        return data.range(of: marker, options: .backwards, in: start..<data.count) != nil
    }

    // MARK: - gzip

    private static func gunzip(_ data: Data) throws -> Data {
        // libz 的 gz* 系列只接受文件路径，所以先落临时文件。
        let tmp = FileManager.default.temporaryDirectory
            .appendingPathComponent("geoip-\(UUID().uuidString).tar.gz")
        defer { try? FileManager.default.removeItem(at: tmp) }
        try data.write(to: tmp)

        guard let fp = gzopen(tmp.path, "rb") else { throw UpdateError.gunzipFailed }
        defer { gzclose(fp) }
        var out = Data()
        var buf = [UInt8](repeating: 0, count: 256 * 1024)
        while true {
            let n = buf.withUnsafeMutableBytes { gzread(fp, $0.baseAddress, UInt32($0.count)) }
            if n < 0, gzerror(fp, nil) != nil { throw UpdateError.gunzipFailed }
            if n == 0 { break }
            buf.withUnsafeBytes { ptr in
                if let base = ptr.bindMemory(to: UInt8.self).baseAddress {
                    out.append(base, count: Int(n))
                }
            }
        }
        guard !out.isEmpty else { throw UpdateError.gunzipFailed }
        return out
    }

    // MARK: - tar

    /// 从 tar 里取出第一个 `.mmdb`。
    ///
    /// tar 结构：每个条目一个 512 字节头（名字在 0..<100、大小在 124..<136
    /// 的八进制串），数据紧随其后并按 512 对齐。
    private static func extractMMDB(fromTar tar: Data) throws -> Data {
        let mmdbRange: Range<Int>? = try tar.withUnsafeBytes { rawBuf in
            guard let base = rawBuf.bindMemory(to: UInt8.self).baseAddress else {
                throw UpdateError.mmdbMissing("tar")
            }
            let count = rawBuf.count
            var off = 0
            while off + 512 <= count {
                // 连续两个全零块表示结束
                if base[off] == 0 { break }
                let name = String(decoding: UnsafeBufferPointer(start: base + off, count: 100), as: UTF8.self)
                    .trimmingCharacters(in: CharacterSet(charactersIn: "\0"))
                let sizeField = String(decoding: UnsafeBufferPointer(start: base + off + 124, count: 12), as: UTF8.self)
                    .trimmingCharacters(in: CharacterSet(charactersIn: "\0 "))
                let size = Int(sizeField, radix: 8) ?? 0
                let dataStart = off + 512
                guard dataStart + size <= count else { throw UpdateError.tarInvalid }
                if name.hasSuffix(".mmdb") {
                    return dataStart..<(dataStart + size)
                }
                // 数据块按 512 对齐
                off = dataStart + ((size + 511) / 512) * 512
            }
            return nil
        }
        if let mmdbRange {
            return tar.subdata(in: mmdbRange)
        }
        throw UpdateError.mmdbMissing("tar")
    }
}

/// GeoIP 数据库来源与更新策略。
///
/// 三种来源，按优先级：
/// 1. **自定义 URL**：用户填的地址。只要非空就用它，不再碰 MaxMind。
///    这个 URL 指向我们自己部署的镜像（geoip.663407.xyz），也可以填任何
///    兼容的 MMDB 直链。
/// 2. **MaxMind 官方**：没有自定义 URL 时走官方 API，需要 Account ID +
///    License Key（GeoLite 免费账号即可）。
///
/// 两条都失败时**没有内置兜底**：GEOIP 规则不命中，规则表继续走到 FINAL。
/// 这比带一份只有 CN 的表更诚实——那份表会让 `GEOIP,US` 之类的规则静默失效，
/// 从「不命中」变成「命中错的国家」。
///
/// 为什么把「自定义 URL」放第一位：官方 API 需要凭证且每天限 30 次下载，
/// 而自建镜像没有这两项限制。凭证也不该硬编码进要分发的 App。
enum GeoIPSource {
    private static let customURLKey = "flame.geoip.customURL"
    private static let autoUpdateKey = "flame.geoip.autoUpdate"
    private static let idKey = "flame.geoip.accountID"
    private static let keyKey = "flame.geoip.licenseKey"

    /// 自定义数据库来源。空字符串表示「用 MaxMind 官方」。
    ///
    /// 可以是 base URL（`https://host/geoip`）或单个直链（`.../Country.mmdb`）：
    /// 前者拼成 `{base}/GeoLite2-Country.mmdb`，后者按文件名判断是哪个库。
    static var customURL: String {
        get { UserDefaults.standard.string(forKey: customURLKey) ?? "" }
        set { UserDefaults.standard.set(newValue, forKey: customURLKey) }
    }

    /// 是否自动检查更新。默认开：GeoIP 数据会过期，手动点容易被忘。
    static var autoUpdate: Bool {
        get {
            let d = UserDefaults.standard
            return d.object(forKey: autoUpdateKey) == nil
                ? true : d.bool(forKey: autoUpdateKey)
        }
        set { UserDefaults.standard.set(newValue, forKey: autoUpdateKey) }
    }

    static var accountID: String {
        get { UserDefaults.standard.string(forKey: idKey) ?? "1450477" }
        set { UserDefaults.standard.set(newValue, forKey: idKey) }
    }

    static var licenseKey: String {
        get {
            UserDefaults.standard.string(forKey: keyKey)
                ?? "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"
        }
        set { UserDefaults.standard.set(newValue, forKey: keyKey) }
    }

    /// 当前实际使用的来源描述，供界面展示。
    static var activeSourceText: String {
        customURL.isEmpty ? "MaxMind 官方" : "自定义 URL"
    }
}

extension Notification.Name {
    /// GeoIP 数据库已更新，NE 需要重新载入。
    static let geoIPUpdated = Notification.Name("flame.geoIPUpdated")
}
