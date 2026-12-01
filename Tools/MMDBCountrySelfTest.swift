import Foundation

/// MMDB 国家代码读取的自检：用本机真实 GeoLite2-Country 库验证两条口径。
///
/// 覆盖：
/// - `countryCode` 严格口径：有 `country.iso_code` 才返回（GEOIP 规则依赖它）
/// - `displayCountryCode` 展示口径：`country` 缺失时退回 `registered_country.iso_code`
/// - 任播段（Cloudflare / Google 共享地址）在库里有 `registered_country` 没有
///   `country`，严格口径必须返回 nil、展示口径必须返回登记国
/// - 私网 / 保留段查不到记录时两条口径都返回 nil，不编造国家
///
/// 库路径可用环境变量 `MMDB_COUNTRY` 指定；缺省用 App Group 容器里那份。
@main
struct MMDBCountrySelfTest {
    private static var passed = 0
    private static var failed = 0

    private static func check(_ name: String, _ ok: Bool, _ detail: String = "") {
        if ok {
            passed += 1
            print("  PASS  \(name)")
        } else {
            failed += 1
            print("  FAIL  \(name)\(detail.isEmpty ? "" : "  — \(detail)")")
        }
    }

    private static func parse(_ ip: String) -> UInt32? {
        var addr = in_addr()
        guard ip.withCString({ inet_pton(AF_INET, $0, &addr) }) == 1 else { return nil }
        return addr.s_addr
    }

    static func main() {
        let path = ProcessInfo.processInfo.environment["MMDB_COUNTRY"]
            ?? NSHomeDirectory()
            + "/Library/Group Containers/KLU8GF65GP.com.alick.flame/data/geoip/GeoLite2-Country.mmdb"
        guard let db = MMDBReader.open(path: path) else {
            print("跳过：找不到 GeoLite2-Country 库 \(path)")
            exit(0)
        }
        print("库：\(path)（\(db.databaseType)）")

        // Cloudflare 任播段：记录里只有 registered_country。
        if let ip = parse("104.18.11.66") {
            let record = db.lookup(ipv4: ip) ?? [:]
            let hasCountry = record["country"] != nil
            let registered = (record["registered_country"] as? [String: Any])?["iso_code"] as? String
            check("104.18.11.66 记录不含 country", !hasCountry)
            check("104.18.11.66 有 registered_country", registered != nil)
            check("104.18.11.66 严格口径返回 nil", db.countryCode(ipv4: ip) == nil,
                  String(describing: db.countryCode(ipv4: ip)))
            check("104.18.11.66 展示口径取登记国",
                  db.displayCountryCode(ipv4: ip) == registered,
                  String(describing: db.displayCountryCode(ipv4: ip)))
        } else {
            check("104.18.11.66 可解析", false)
        }

        // 有 country 的普通地址：两条口径必须一致。
        if let ip = parse("8.8.8.8") {
            let strict = db.countryCode(ipv4: ip)
            check("8.8.8.8 严格口径有值", strict != nil)
            check("8.8.8.8 两条口径一致", db.displayCountryCode(ipv4: ip) == strict,
                  "strict=\(String(describing: strict)) display=\(String(describing: db.displayCountryCode(ipv4: ip)))")
        }

        // 没有记录：都不能编造。
        for ip in ["192.168.1.1", "198.18.6.136"] {
            guard let value = parse(ip) else { continue }
            check("\(ip) 严格口径为 nil", db.countryCode(ipv4: value) == nil)
            check("\(ip) 展示口径为 nil", db.displayCountryCode(ipv4: value) == nil)
        }

        let code = db.countryCode(ipv4: parse("104.18.11.66") ?? 0)
        check("严格口径未被展示回退污染", code == nil)

        print("\n\(passed) passed, \(failed) failed")
        exit(failed == 0 ? 0 : 1)
    }
}
