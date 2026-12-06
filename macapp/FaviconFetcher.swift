import Foundation
import ImageIO

/// 从站点上找 favicon。
///
/// ## 候选
///
/// 图标放在哪没有约定，所以下面这些地址**同时**发出去：
/// - 站点根目录的 `/apple-touch-icon.png`、`/favicon.ico`
/// - 首页 HTML 里 `<link rel="...icon...">` 声明的地址（CDN / 单页应用常见）
/// - 子域名的可注册主域名、`www.` 主域名上的同一组路径
/// - 兜底：Google / DuckDuckGo 的 favicon 聚合接口
///
/// 串行逐个试时，每次都要等前一个 404 或超时才发下一个，一列图标要几秒才
/// 补齐——这是「图标比条目慢一拍」的成因。并发之后同一批候选只花一次超时。
///
/// ## 分两级
///
/// 一级只探这个域名自己的两个约定路径（便宜），二级才去查整站与聚合接口
/// （贵）。二级结果按可注册主域名共享：一屏里 10 个 `*.aaplimg.com` 子域
/// 只查一次，不各查十遍。
///
/// ## 优先级
///
/// 直连候选（含首页声明的图标）优先：拿到像素宽 ≥64 的图就立刻定稿，不等
/// 聚合接口；直连全部有结论仍没图标（纯基础设施域名、证书不匹配、非 Web
/// 端口）时，才用已经在路上的聚合结果补位。聚合图不会顶掉站点自己的图标。
///
/// ## 质量
///
/// 先解出的小图不马上定稿：等到宽 ≥64 的候选出现，或者所有直连候选都有
/// 结论为止，取其中最大的一张。只有 16×16 `.ico` 的站点不会被更清晰的
/// `apple-touch-icon.png` 顶掉，已经足够清楚的图标也不再等。
enum FaviconFetcher {
    /// 一次整站探测的结果。
    ///
    /// 三种结局互斥且都是查明了的：拿到图标、是个站点但没做 favicon、
    /// 根本不是个网站（CDN / 调度 / 邮件这类基础设施域名）。
    /// 后两种在界面上含义不同，占位图标也不该一样。
    enum Nature {
        case icon(Data)
        /// 443 上有网页，但页面没声明图标、约定路径也没有。
        case siteWithoutIcon
        /// 443 上没有网页：它不是站点，没有图标是必然的。
        case infrastructure
    }

    /// 这个域名**自己**的图标：只探根目录的两个约定路径。
    ///
    /// 便宜（两个并发请求），凡是自己带图标的子域名都在这一步命中。
    /// 命中不了才去查它所属站点（可注册主域名）的图标——那一步贵，调用方
    /// 要按主域名去重，不能每个子域名各查一遍。
    static func ownIconData(for host: String, session: URLSession) async -> Data? {
        await largestImage(urls: standardURLs(host: host), session: session)
    }

    /// 站点级的完整探测：首页声明的图标、主域名与 `www.` 的约定路径、
    /// 整站探测：拿到图标，或者查明它为什么没有图标。
    static func domainProbe(domain: String, session: URLSession) async -> Nature {
        let direct = standardURLs(host: domain) + standardURLs(host: "www." + domain)
        var remainingDirect = direct.count + 1

        var servesWebPages = false
        return await withTaskGroup(of: Candidate.self) { group in
            for url in direct {
                group.addTask { Candidate(isDirect: true, data: await download(url, using: session)) }
            }
            // 首页声明的图标：CDN / 单页应用只有这条路径能找到。
            group.addTask {
                guard let page = await homePage(host: domain, session: session) else {
                    return Candidate(isDirect: true, data: nil)
                }
                let icon = await firstDeclaredIcon(inHTML: page, host: domain, session: session)
                return Candidate(isDirect: true, data: icon, servesWebPages: true)
            }
            for url in aggregatorURLs(domain: domain) {
                group.addTask { Candidate(isDirect: false, data: await download(url, using: session)) }
            }

            var bestDirect: Data?
            var bestWidth = 0
            var aggregatorFallback: Data?
            var graceStarted = false
            for await candidate in group {
                if candidate.servesWebPages { servesWebPages = true }
                if candidate.isGraceElapsed {
                    // 宽限期到：直连还没给出够清楚的图，就用聚合图收工。
                    group.cancelAll()
                    let icon = bestDirect ?? aggregatorFallback
                    return icon.map(Nature.icon) ?? (servesWebPages ? .siteWithoutIcon : .infrastructure)
                }
                if candidate.isDirect {
                    remainingDirect -= 1
                }
                if let data = candidate.data, let width = pixelWidth(of: data) {
                    if candidate.isDirect {
                        if width > bestWidth {
                            bestDirect = data
                            bestWidth = width
                        }
                        if bestWidth >= 64 {
                            group.cancelAll()
                            return .icon(bestDirect!)
                        }
                    } else if aggregatorFallback == nil {
                        aggregatorFallback = data
                        if remainingDirect == 0 {
                            group.cancelAll()
                            let icon = bestDirect ?? aggregatorFallback
                            return icon.map(Nature.icon) ?? (servesWebPages ? .siteWithoutIcon : .infrastructure)
                        }
                        // 聚合图先到：再给直连一个很短的窗口，让站点自己的清晰
                        // 图标有机会胜出；窗口一到就用聚合图，不陪注定超时的
                        // 直连候选走完 4 秒。
                        if !graceStarted {
                            graceStarted = true
                            group.addTask {
                                try? await Task.sleep(for: .milliseconds(600))
                                return Candidate(isDirect: false, data: nil, isGraceElapsed: true)
                            }
                        }
                    }
                }
                if remainingDirect == 0, aggregatorFallback != nil {
                    group.cancelAll()
                    let icon = bestDirect ?? aggregatorFallback
                    return icon.map(Nature.icon) ?? (servesWebPages ? .siteWithoutIcon : .infrastructure)
                }
            }
            if let icon = bestDirect ?? aggregatorFallback { return .icon(icon) }
            return servesWebPages ? .siteWithoutIcon : .infrastructure
        }
    }

    /// 一组候选并发拉取，取像素最大的一张（≥64 像素宽即提前收手）。
    private static func largestImage(urls: [URL], session: URLSession) async -> Data? {
        await withTaskGroup(of: Data?.self) { group in
            for url in urls {
                group.addTask { await download(url, using: session) }
            }
            var best: Data?
            var bestWidth = 0
            for await data in group {
                guard let data, let width = pixelWidth(of: data) else { continue }
                if width > bestWidth {
                    best = data
                    bestWidth = width
                }
                if bestWidth >= 64 {
                    group.cancelAll()
                    return best
                }
            }
            return best
        }
    }

    /// 可注册主域名（近似）：去掉子域，保留末两段；`com.cn` / `co.uk` 这类
    /// 两段后缀保留末三段。没有引入公共后缀列表——这里只是图标兜底，猜错
    /// 最多是拿不到图标，不影响任何功能。
    static func registrableDomain(of host: String) -> String? {
        let parts = host.split(separator: ".")
        guard parts.count > 2 else { return nil }
        let lastTwo = parts.suffix(2).joined(separator: ".")
        if twoPartSuffixes.contains(lastTwo) {
            return parts.count > 3 ? parts.suffix(3).joined(separator: ".") : nil
        }
        return lastTwo
    }

    private static let twoPartSuffixes: Set<String> = [
        "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn",
        "co.uk", "org.uk", "ac.uk",
        "com.au", "net.au", "co.jp", "ne.jp", "or.jp",
        "com.tw", "com.hk", "com.sg", "com.br", "com.mx", "co.kr", "co.in",
    ]

    /// 一个候选的结果。`isDirect` 为 false 的是聚合接口，只做补位。
    private struct Candidate: Sendable {
        var isDirect: Bool
        var data: Data?
        /// 宽限计时结束的哨兵，不是真的候选。
        var isGraceElapsed: Bool = false
        /// 这条候选顺带查明的事：这个域名有网页。
        var servesWebPages: Bool = false
    }

    private static func standardURLs(host: String) -> [URL] {
        ["/apple-touch-icon.png", "/favicon.ico"].compactMap { URL(string: "https://\(host)\($0)") }
    }

    private static func aggregatorURLs(domain: String) -> [URL] {
        [
            URL(string: "https://icons.duckduckgo.com/ip3/\(domain).ico"),
            URL(string: "https://www.google.com/s2/favicons?domain=\(domain)&sz=128"),
        ].compactMap { $0 }
    }

    /// 抓首页 HTML。拿不到就是"这个域名不提供网页"。
    private static func homePage(host: String, session: URLSession) async -> Data? {
        await download(URL(string: "https://\(host)/"), using: session,
                       accept: "text/html,application/xhtml+xml")
    }

    /// 在首页里找图标，取其中第一个能解码的 `<link rel=icon>`。
    private static func firstDeclaredIcon(inHTML data: Data, host: String,
                                          session: URLSession) async -> Data? {
        let urls = declaredIcons(inHTML: data, host: host)
        guard !urls.isEmpty else { return nil }
        return await withTaskGroup(of: Data?.self) { group in
            for url in urls {
                group.addTask { await download(url, using: session) }
            }
            for await data in group {
                guard let data, pixelWidth(of: data) != nil else { continue }
                group.cancelAll()
                return data
            }
            return nil
        }
    }

    /// 首页里 `<link rel=icon|shortcut icon|apple-touch-icon|mask-icon>` 的 href。
    ///
    /// 只做字符串扫描：这里要的是「值不值得试」，不需要完整 HTML 解析。
    private static func declaredIcons(inHTML data: Data, host: String) -> [URL] {
        let headSlice = data.prefix(65_536)
        guard let html = String(data: headSlice, encoding: .utf8)
                ?? String(data: headSlice, encoding: .isoLatin1) else { return [] }
        var urls: [URL] = []
        for tag in linkTags(in: html) {
            guard let rel = attribute("rel", in: tag)?.lowercased(), rel.contains("icon"),
                  var href = attribute("href", in: tag), !href.hasPrefix("data:")
            else { continue }
            if href.hasPrefix("//") {
                href = "https:" + href
            } else if href.hasPrefix("/") {
                href = "https://\(host)" + href
            } else if !href.hasPrefix("http") {
                href = "https://\(host)/" + href
            }
            if let url = URL(string: href) { urls.append(url) }
        }
        return urls
    }

    private static func linkTags(in html: String) -> [Substring] {
        var tags: [Substring] = []
        var index = html.startIndex
        while let open = html.range(of: "<link", options: .caseInsensitive,
                                    range: index..<html.endIndex) {
            guard let close = html.range(of: ">", range: open.upperBound..<html.endIndex) else { break }
            tags.append(html[open.lowerBound..<close.upperBound])
            index = close.upperBound
            if tags.count >= 64 { break }
        }
        return tags
    }

    private static func attribute(_ name: String, in tag: Substring) -> String? {
        var scan = tag.startIndex
        while let range = tag.range(of: name, options: .caseInsensitive,
                                    range: scan..<tag.endIndex) {
            var cursor = range.upperBound
            // 属性名后必须紧跟 `=` 或空白，避免 `xlink:href` 之类误命中。
            if cursor < tag.endIndex, tag[cursor] == ":" || tag[cursor].isLetter
                || tag[cursor].isNumber {
                scan = range.upperBound
                continue
            }
            while cursor < tag.endIndex, tag[cursor].isWhitespace { cursor = tag.index(after: cursor) }
            guard cursor < tag.endIndex, tag[cursor] == "=" else {
                scan = range.upperBound
                continue
            }
            cursor = tag.index(after: cursor)
            while cursor < tag.endIndex, tag[cursor].isWhitespace { cursor = tag.index(after: cursor) }
            guard cursor < tag.endIndex else { return nil }
            let quote = tag[cursor]
            if quote == "\"" || quote == "'" {
                let valueStart = tag.index(after: cursor)
                guard let valueEnd = tag[valueStart...].firstIndex(of: quote) else { return nil }
                return String(tag[valueStart..<valueEnd])
            }
            let valueEnd = tag[cursor...].firstIndex { $0.isWhitespace || $0 == "/" } ?? tag.endIndex
            return String(tag[cursor..<valueEnd])
        }
        return nil
    }

    private static let maxDownloadBytes = 2 * 1024 * 1024

    private static func download(_ url: URL?, using session: URLSession,
                                 accept: String? = nil) async -> Data? {
        guard let url else { return nil }
        var request = URLRequest(url: url)
        if let accept { request.setValue(accept, forHTTPHeaderField: "Accept") }
        guard let (data, response) = try? await session.data(for: request),
              (response as? HTTPURLResponse)?.statusCode == 200,
              data.count <= maxDownloadBytes else { return nil }
        return data
    }

    /// 能解码出图片才有像素宽——有些站点对任意路径都回 200 + HTML。
    private static func pixelWidth(of data: Data) -> Int? {
        guard let source = CGImageSourceCreateWithData(data as CFData, nil),
              CGImageSourceGetCount(source) > 0,
              let props = CGImageSourceCopyPropertiesAtIndex(source, 0, nil) as? [CFString: Any],
              let width = props[kCGImagePropertyPixelWidth] as? Int, width > 0 else { return nil }
        return width
    }
}
