import Foundation

/// GEOIP 规则的数据源：MaxMind MMDB（Country + ASN）。
///
/// ## 数据从哪来
///
/// 只走 MMDB 一条路：
/// - 数据文件由 `Merged/Net/GeoIPRefresher` 在 **NE 内**定时更新（缺失或
///   超过 7 天就重新下载，失败保留旧文件）
/// - 分发源是自建镜像，见 `scripts/geoip-sync.sh` 与 ARCHITECTURE.md
///
/// 早先还有一条「随包内置 CN 文本表 + 按国家下载文本表」的路径，已删除：
/// 它只覆盖 CN 一个国家的码，而 GEOIP 规则的契约是任意 ISO 国家码
/// （`GEOIP,US` / `GEOIP,JP` 同样合法），靠内置表兜底等于让大部分国家码
/// 静默失效。现在数据缺失时直接让规则不命中，交由规则表继续走到 FINAL——
/// 这是可预期的行为，不是故障。
final class GeoIPStore: @unchecked Sendable {
    static let shared = GeoIPStore()

    /// MaxMind 数据库。有它就用它查——覆盖全球、精度高、支持 ASN。
    private var countryDB: MMDBReader?
    private var asnDB: MMDBReader?
    private let lock = NSLock()

    private struct ASInfo {
        let number: UInt64
        let org: String?
    }
    private struct CountryEntry {
        var valid = false
        var generation: UInt64 = 0
        var ip: UInt32 = 0
        var code: String? = nil
    }
    private struct ASEntry {
        var valid = false
        var generation: UInt64 = 0
        var ip: UInt32 = 0
        var info: ASInfo? = nil
    }
    /// 规则匹配与 Smart 组会反复查同一批 IP；做一个 256 项直接映射缓存，
    /// 避免每次命中都拿数据库锁并走 MMDB。loadMaxMind 换库时递增 generation
    /// 并清表，旧结果不会跨库残留。
    private let cacheLock = NSLock()
    private var cacheGeneration: UInt64 = 0
    private var countryCache = [CountryEntry](repeating: CountryEntry(), count: 256)
    private var asnCache = [ASEntry](repeating: ASEntry(), count: 256)

    private init() {}

    /// 查询某 IP 属于哪个国家。数据库未就绪时返回 nil。
    ///
    /// 这是 GEOIP 规则与请求记录的严格判定口径：任播地址没有物理所在国时返回 nil。
    func country(of ip: UInt32) -> String? {
        let slot = Int(ip & 255)
        cacheLock.lock()
        let generation = cacheGeneration
        if countryCache[slot].valid,
           countryCache[slot].generation == generation,
           countryCache[slot].ip == ip {
            let code = countryCache[slot].code
            cacheLock.unlock()
            return code
        }
        cacheLock.unlock()

        lock.lock(); let db = countryDB; lock.unlock()
        let code = db?.countryCode(ipv4: ip)

        cacheLock.lock()
        if cacheGeneration == generation {
            countryCache[slot] = CountryEntry(valid: true, generation: generation,
                                              ip: ip, code: code)
        }
        cacheLock.unlock()
        return code
    }

    /// 展示用的国家代码：`country` 缺失时退回 `registered_country`。
    /// 只给界面看，不参与任何分流判定。
    func displayCountry(of ip: UInt32) -> String? {
        lock.lock(); let db = countryDB; lock.unlock()
        return db?.displayCountryCode(ipv4: ip)
    }

    /// 国家名（英文）。用于界面展示。
    func countryName(of ip: UInt32) -> String? {
        lock.lock(); let db = countryDB; lock.unlock()
        return db?.countryName(ipv4: ip)
    }

    /// ASN 与所属组织。数据库未就绪时返回 nil。
    func autonomousSystem(of ip: UInt32) -> (number: UInt64, org: String?)? {
        let slot = Int(ip & 255)
        cacheLock.lock()
        let generation = cacheGeneration
        if asnCache[slot].valid,
           asnCache[slot].generation == generation,
           asnCache[slot].ip == ip {
            let info = asnCache[slot].info
            cacheLock.unlock()
            guard let info else { return nil }
            return (number: info.number, org: info.org)
        }
        cacheLock.unlock()

        lock.lock(); let db = asnDB; lock.unlock()
        let result = db?.autonomousSystem(ipv4: ip)
        let info = result.map { ASInfo(number: $0.number, org: $0.org) }

        cacheLock.lock()
        if cacheGeneration == generation {
            asnCache[slot] = ASEntry(valid: true, generation: generation,
                                     ip: ip, info: info)
        }
        cacheLock.unlock()
        return result
    }

    /// 数据库构建时间，界面用来显示「最后更新」。
    var buildDate: Date? {
        lock.lock(); defer { lock.unlock() }
        let epoch = countryDB?.buildEpoch ?? asnDB?.buildEpoch ?? 0
        return epoch > 0 ? Date(timeIntervalSince1970: TimeInterval(epoch)) : nil
    }

    /// 装载 MaxMind 数据库。文件不存在就保持现状（清空该库）。
    ///
    /// 热更新时会带着新路径再调一次：`GeoIPRefresher` 落盘后用它重载，
    /// 不需要重启隧道。
    func loadMaxMind(countryPath: String?, asnPath: String?) {
        lock.lock()
        // 传 nil 表示卸载：例如 Country 文件被删掉时不能继续拿旧对象查，
        // 否则会读到已经不存在的数据。
        countryDB = countryPath.flatMap { MMDBReader.open(path: $0) }
        asnDB = asnPath.flatMap { MMDBReader.open(path: $0) }
        let hasCountry = countryDB != nil
        let hasASN = asnDB != nil
        lock.unlock()
        cacheLock.lock()
        cacheGeneration &+= 1
        countryCache = [CountryEntry](repeating: CountryEntry(), count: 256)
        asnCache = [ASEntry](repeating: ASEntry(), count: 256)
        cacheLock.unlock()
        Diag.log("geoip", "MaxMind: country=\(hasCountry ? "已载入" : "无") "
                 + "asn=\(hasASN ? "已载入" : "无")")
    }

    /// 判断 IP 是否落在指定国家的段内。
    ///
    /// 数据库缺失时返回 false——规则不命中，规则表继续往下走。这是有意的：
    /// 猜一个结果会让流量走错出口，比不命中更危险。
    /// 国家库是否已加载；DNS fallback 的 geoip 判定依赖它。
    var hasCountryDB: Bool {
        lock.lock(); defer { lock.unlock() }
        return countryDB != nil
    }

    func contains(_ code: String, ip: UInt32) -> Bool {
        guard let actual = country(of: ip) else { return false }
        let a = actual.utf8
        let b = code.utf8
        guard a.count == b.count else { return false }
        var ia = a.startIndex
        var ib = b.startIndex
        while ia < a.endIndex {
            var ca = a[ia]
            var cb = b[ib]
            if ca >= 0x61 && ca <= 0x7A { ca &-= 32 }
            if cb >= 0x61 && cb <= 0x7A { cb &-= 32 }
            if ca != cb { return false }
            ia = a.index(after: ia)
            ib = b.index(after: ib)
        }
        return true
    }
}
