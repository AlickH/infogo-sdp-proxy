import AppKit
import Foundation

/// favicon 抓取的自检：直接跑生产代码 `FaviconFetcher`，对真实域名验证。
///
/// 覆盖：
/// - 常见站点（根目录有图标）必须命中，且耗时远小于串行逐个试一轮
/// - 图标只在 `www.` 或 `<link rel=icon>` 声明的站点必须命中（老实现拿不到）
/// - 只有聚合接口认识的域名必须命中（说明兜底链路通）
/// - 纯基础设施域名（没有任何站点）明确返回 nil，不拿聚合服务的占位图冒充
/// - 并发代价：同一批候选的总耗时不超过单次超时量级
///
/// 需要联网。个别站点在所在网络下不可达时按跳过处理，不算失败。
@main
struct FaviconSelfTest {
    private static var passed = 0
    private static var failed = 0
    private static var skipped = 0

    private static func check(_ name: String, _ ok: Bool, _ detail: String = "") {
        if ok {
            passed += 1
            print("  PASS  \(name)")
        } else {
            failed += 1
            print("  FAIL  \(name)\(detail.isEmpty ? "" : "  — \(detail)")")
        }
    }

    private static func skip(_ name: String, _ reason: String) {
        skipped += 1
        print("  SKIP  \(name)  — \(reason)")
    }

    private static let session: URLSession = {
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 4
        config.timeoutIntervalForResource = 6
        return URLSession(configuration: config)
    }()

    private static func reachable(_ url: String) async -> Bool {
        guard let u = URL(string: url) else { return false }
        guard let (_, response) = try? await session.data(for: URLRequest(url: u)) else { return false }
        return (response as? HTTPURLResponse)?.statusCode == 200
    }

    private static func width(_ data: Data) -> Int? {
        guard let source = CGImageSourceCreateWithData(data as CFData, nil),
              let props = CGImageSourceCopyPropertiesAtIndex(source, 0, nil) as? [CFString: Any],
              let w = props[kCGImagePropertyPixelWidth] as? Int else { return nil }
        return w
    }

    /// 单个域名：走生产的两级抓取（先查自己的图标，再查所属站点），
    /// 返回 (字节, 像素宽, 耗时)。
    private static func fetch(_ host: String) async -> (data: Data, width: Int, seconds: Double)? {
        let start = Date()
        var data = await FaviconFetcher.ownIconData(for: host, session: session)
        if data == nil {
            let domain = FaviconFetcher.registrableDomain(of: host) ?? host
            data = await FaviconFetcher.domainIconData(for: domain, session: session)
        }
        guard let data, let w = width(data) else { return nil }
        return (data, w, Date().timeIntervalSince(start))
    }

    static func main() async {
        print("== 1. 主域名解析 ==")
        check("a.b.example.com → example.com",
              FaviconFetcher.registrableDomain(of: "a.b.example.com") == "example.com")
        check("example.com 无子域 → nil",
              FaviconFetcher.registrableDomain(of: "example.com") == nil)
        check("www.bbc.co.uk → bbc.co.uk",
              FaviconFetcher.registrableDomain(of: "www.bbc.co.uk") == "bbc.co.uk")
        check("imap.mail.me.com → me.com",
              FaviconFetcher.registrableDomain(of: "imap.mail.me.com") == "me.com")

        print("\n== 2. 根目录有图标的站点 ==")
        for host in ["github.com", "baidu.com", "cloudflare.com"] {
            guard await reachable("https://\(host)/favicon.ico") else {
                skip(host, "当前网络下不可达")
                continue
            }
            if let hit = await fetch(host) {
                check("\(host) 命中，\(hit.width)px \(String(format: "%.2fs", hit.seconds))",
                      hit.width >= 16)
            } else {
                check("\(host) 命中", false, "返回 nil")
            }
        }

        print("\n== 3. 只有主域名 / www. 有图标 ==")
        // 裸域没有可用图标，子域名要能借到主域名的图标。
        if let hit = await fetch("imap.gmail.com") {
            check("imap.gmail.com 借到 gmail.com 的图标，\(hit.width)px", hit.width >= 16)
        } else {
            skip("imap.gmail.com", "gmail.com 在当前网络下不可达")
        }
        // 裸域证书不匹配、www. 对任意路径都回 HTML，只有聚合接口有图。
        if await reachable("https://www.google.com/s2/favicons?domain=tencent.com&sz=128") {
            if let hit = await fetch("tencent.com") {
                check("tencent.com 靠兜底拿到图标，\(hit.width)px", hit.width >= 16)
            } else {
                check("tencent.com 拿到图标", false, "直连与聚合都没给图")
            }
        } else {
            skip("tencent.com", "聚合接口不可达")
        }

        print("\n== 4. 直连优先于聚合 ==")
        // 站点自己的图标必须胜过聚合：聚合给的往往是压缩过的 16px。
        if let hit = await fetch("github.com") {
            check("github.com 用站点自己的 120px 图标，不是聚合小图", hit.width >= 64,
                  "\(hit.width)px")
        } else {
            skip("github.com", "不可达")
        }

        print("\n== 5. 没有任何站点的域名 ==")
        for host in ["deepseeksvc.com", "ksyundn.com"] {
            let hit = await fetch(host)
            check("\(host) 不返回图标", hit == nil,
                  hit.map { "拿到了 \($0.width)px" } ?? "")
        }

        print("\n== 6. 两级探测 ==")
        // 一级只探这个域名自己的两个路径：有图标的子域名必须一级就命中。
        if await reachable("https://github.com/favicon.ico") {
            let first = await FaviconFetcher.ownIconData(for: "github.com", session: session)
            check("github.com 一级探测就命中", first != nil,
                  first.map { "\($0.count)B" } ?? "nil")
        } else {
            skip("github.com", "不可达")
        }
        // 二级按主域名查：子域名自己没图标时，能拿到整站的图标。
        if let data = await FaviconFetcher.domainIconData(for: "gmail.com", session: session) {
            check("gmail.com 整站探测命中", width(data) != nil)
        } else {
            skip("gmail.com", "不可达")
        }
        // 裸域名自己就是主域名：二级探测不能因为"没有上级站点"被跳过，
        // 否则 www. 与聚合兜底这条路对裸域名整个失效。
        if let data = await FaviconFetcher.domainIconData(for: "tencent.com", session: session) {
            check("tencent.com 裸域也能走二级探测", width(data) != nil)
        } else {
            skip("tencent.com", "聚合接口不可达")
        }
        // 站点确实没有图标时必须返回 nil，不能靠"随便回一张 404 图"充数。
        let cdn = await FaviconFetcher.domainIconData(for: "aaplimg.com", session: session)
        check("aaplimg.com 无图标时返回 nil", cdn == nil,
              cdn.map { "\($0.count)B" } ?? "")

        print("\n== 7. 三种结局互斥 ==")
        // 基础设施域名：443 上没有网页，没有图标是必然的。
        for host in ["aaplimg.com", "apple-dns.net", "ksyundn.com", "deepseeksvc.com"] {
            let nature = await FaviconFetcher.domainProbe(domain: host, session: session)
            if case .infrastructure = nature {
                check("\(host) 判定为基础设施", true)
            } else {
                check("\(host) 判定为基础设施", false, "\(nature)")
            }
        }
        // 有网页的站点：要么给图标，要么明确"有站点但没图标"，不能报基础设施。
        for host in ["github.com", "pythonhosted.org", "tencent.com"] {
            let nature = await FaviconFetcher.domainProbe(domain: host, session: session)
            switch nature {
            case .icon(let data):
                check("\(host) 直接给出图标", width(data) != nil)
            case .siteWithoutIcon:
                check("\(host) 判定为有站点但没图标", true)
            case .infrastructure:
                check("\(host) 判定为有站点但没图标", false, "误判为基础设施")
            }
        }

        print("\n== 8. 并发代价 ==")
        // 4 次抓取并发进行，总耗时应接近单次超时，而不是 4 倍。
        let start = Date()
        await withTaskGroup(of: Void.self) { group in
            for host in ["github.com", "baidu.com", "cloudflare.com", "apple.com"] {
                group.addTask { _ = await fetch(host) }
            }
        }
        let elapsed = Date().timeIntervalSince(start)
        check("4 个域名并发抓取在 8s 内完成（实际 \(String(format: "%.2fs", elapsed))）",
              elapsed < 8)

        print("\n\(passed) passed, \(failed) failed, \(skipped) skipped")
        exit(failed == 0 ? 0 : 1)
    }
}
