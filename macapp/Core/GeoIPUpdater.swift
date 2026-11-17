import Foundation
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

        var errorDescription: String? {
            switch self {
            case .noCredentials: return "未配置 Account ID 或 License Key"
            case .http(let code, let body):
                return "下载失败 HTTP \(code)：\(body.prefix(120))"
            case .gunzipFailed: return "解压失败"
            case .tarInvalid: return "压缩包结构异常"
            case .mmdbMissing(let s): return "包里没有 .mmdb（\(s)）"
            }
        }
    }

    /// 数据库存放目录（App Group 容器，NE 可读）。
    static var directory: URL? {
        guard let base = SharedStore.dataDirectory else { return nil }
        let dir = base.appendingPathComponent("geoip", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    static func countryPath() -> String? {
        directory?.appendingPathComponent("GeoLite2-Country.mmdb").path
    }

    static func asnPath() -> String? {
        directory?.appendingPathComponent("GeoLite2-ASN.mmdb").path
    }

    /// 下载并解出两个数据库。串行执行（MaxMind 限每天 30 次，不并发）。
    static func update(accountID: String, licenseKey: String,
                       completion: @escaping (Swift.Result<UpdateOutcome, Error>) -> Void) {
        let aid = accountID.trimmingCharacters(in: .whitespaces)
        let key = licenseKey.trimmingCharacters(in: .whitespaces)
        guard !aid.isEmpty, !key.isEmpty else {
            completion(.failure(UpdateError.noCredentials)); return
        }
        DispatchQueue.global(qos: .utility).async {
            do {
                let c = try fetch(edition: "GeoLite2-Country", id: aid, key: key,
                                  destination: countryPath())
                let a = try fetch(edition: "GeoLite2-ASN", id: aid, key: key,
                                  destination: asnPath())
                completion(.success(UpdateOutcome(countryDate: c, asnDate: a)))
            } catch {
                completion(.failure(error))
            }
        }
    }

    // MARK: - 单个库

    /// 下载一个 edition，解出 mmdb 写到 `destination`，返回数据库构建时间。
    private static func fetch(edition: String, id: String, key: String,
                              destination: String?) throws -> Date? {
        guard let destination else { throw UpdateError.tarInvalid }
        guard let url = URL(string: "\(downloadBase)/\(edition)/download?suffix=tar.gz") else {
            throw UpdateError.tarInvalid
        }
        var req = URLRequest(url: url)
        req.timeoutInterval = 120
        // MaxMind 用 HTTP Basic：用户名是 Account ID，密码是 License Key。
        let credential = Data("\(id):\(key)".utf8).base64EncodedString()
        req.setValue("Basic \(credential)", forHTTPHeaderField: "Authorization")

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
        guard let gz = payload, !gz.isEmpty else { throw UpdateError.gunzipFailed }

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
            out.append(contentsOf: buf[0..<Int(n)])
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
        let bytes = [UInt8](tar)
        var off = 0
        while off + 512 <= bytes.count {
            // 连续两个全零块表示结束
            if bytes[off] == 0 { break }
            let name = String(decoding: bytes[off..<off + 100], as: UTF8.self)
                .trimmingCharacters(in: CharacterSet(charactersIn: "\0"))
            let sizeField = String(decoding: bytes[off + 124..<off + 136], as: UTF8.self)
                .trimmingCharacters(in: CharacterSet(charactersIn: "\0 "))
            let size = Int(sizeField, radix: 8) ?? 0
            let dataStart = off + 512
            guard dataStart + size <= bytes.count else { throw UpdateError.tarInvalid }
            if name.hasSuffix(".mmdb") {
                return Data(bytes[dataStart..<dataStart + size])
            }
            // 数据块按 512 对齐
            off = dataStart + ((size + 511) / 512) * 512
        }
        throw UpdateError.mmdbMissing("tar")
    }
}

private extension UInt64 {
    var nonZero: UInt64? { self == 0 ? nil : self }
}

/// MaxMind 账号凭据。
///
/// 存在 UserDefaults：这是本机自用工具，凭据只在本地；不写进配置文件
/// （配置会被导出/分享，凭据不该跟着走）。
///
/// 首次使用时预填默认值——用户已经提供了自己的账号，界面上再要求手填一遍
/// 没有意义；换成别的账号可以在设置里改。
enum GeoIPCredentials {
    private static let idKey = "flame.geoip.accountID"
    private static let keyKey = "flame.geoip.licenseKey"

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
}

extension Notification.Name {
    /// GeoIP 数据库已更新，NE 需要重新载入。
    static let geoIPUpdated = Notification.Name("flame.geoIPUpdated")
}
