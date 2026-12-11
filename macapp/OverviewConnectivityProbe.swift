import Foundation

/// 首页延迟 / 可用性探测。
///
/// 目标地址与判定逻辑照搬 Mipa 的 `DefaultOverviewLatencyLoader` /
/// `DefaultOverviewAvailabilityLoader`：延迟每个目标连续测 10 轮、每轮一
/// 结束就回一次；可用性按服务分别判定（Cloudflare trace 取地区、页面关键
/// 字、接口返回码等），每个目标一有结果就回一次。
///
/// 回调由 `OverviewProbeStore` 在主线程消费，所以这里只负责发请求与解析。
enum OverviewConnectivityProbe {
    static let latencyRounds = 10
    static let latencyTimeout: TimeInterval = 4
    static let availabilityTimeout: TimeInterval = 8

    private static let sessionLock = NSLock()
    private nonisolated(unsafe) static var _session: URLSession = makeEphemeralSession()

    private static func makeEphemeralSession() -> URLSession {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.requestCachePolicy = .reloadIgnoringLocalCacheData
        cfg.urlCache = nil
        cfg.httpCookieStorage = nil
        cfg.httpShouldSetCookies = false
        cfg.timeoutIntervalForRequest = availabilityTimeout
        cfg.timeoutIntervalForResource = availabilityTimeout + 2
        return URLSession(configuration: cfg)
    }

    private static var probeSession: URLSession {
        sessionLock.lock()
        defer { sessionLock.unlock() }
        return _session
    }

    /// 隧道切换后重置探测会话，避免复用切隧道前的旧连接或 QUIC 路径缓存。
    static func resetSession() {
        sessionLock.lock()
        let old = _session
        _session = makeEphemeralSession()
        sessionLock.unlock()
        old.finishTasksAndInvalidate()
    }

    struct AvailabilityResult {
        let status: OverviewProbeStore.AvailabilityItem.Status
        let millis: Int?
        let regionCode: String?
    }

    // MARK: 延迟

    /// 单轮延迟。失败返回 0（与 Mipa 一致：0 也作为一条采样进柱状图）。
    static func latencyMilliseconds(urlString: String) async -> Int {
        guard let url = cacheBustedURL(urlString) else { return 0 }
        var request = URLRequest(url: url)
        request.timeoutInterval = latencyTimeout
        request.cachePolicy = .reloadIgnoringLocalCacheData
        let startedAt = Date()
        do {
            let (_, response) = try await probeSession.data(for: request)
            guard let http = response as? HTTPURLResponse,
                  (200..<300).contains(http.statusCode) else {
                return 0
            }
            return max(1, Int(Date().timeIntervalSince(startedAt) * 1000))
        } catch {
            return 0
        }
    }

    private static func cacheBustedURL(_ string: String) -> URL? {
        guard var components = URLComponents(string: string) else { return nil }
        var items = components.queryItems ?? []
        items.append(URLQueryItem(name: "_",
                                  value: String(Int(Date().timeIntervalSince1970 * 1000))))
        components.queryItems = items
        return components.url
    }

    // MARK: 可用性

    static func availability(id: String) async -> AvailabilityResult {
        switch id {
        case "chatgpt": return await chatGPT()
        case "netflix": return await netflix()
        case "disneyplus": return await disneyPlus()
        case "youtube": return await youtubePremium()
        case "primevideo": return await primeVideo()
        case "hbomax": return await hboMax()
        case "hulu": return await huluJapan()
        case "spotify": return await spotify()
        case "tiktok": return await tikTok()
        case "claude": return await claude()
        default:
            return AvailabilityResult(status: .error, millis: nil, regionCode: nil)
        }
    }

    private static func chatGPT() async -> AvailabilityResult {
        let startedAt = Date()
        do {
            let (data, response, ttfb) = try await fetchWithTTFB(
                request("https://chat.openai.com/cdn-cgi/trace"))
            guard let http = response as? HTTPURLResponse, http.statusCode == 200 else {
                return AvailabilityResult(status: .unavailable, millis: ttfb, regionCode: nil)
            }
            let trace = String(decoding: data, as: UTF8.self)
            let location = trace
                .split(separator: "\n")
                .first(where: { $0.hasPrefix("loc=") })?
                .split(separator: "=")
                .last
                .map(String.init)?.uppercased()
            let status: OverviewProbeStore.AvailabilityItem.Status
            if let location {
                status = chatGPTAllowedRegions.contains(location) ? .available : .unavailable
            } else {
                status = .unavailable
            }
            return AvailabilityResult(status: status,
                                      millis: ttfb,
                                      regionCode: location)
        } catch {
            return result(status(for: error), startedAt: startedAt)
        }
    }

    private static func netflix() async -> AvailabilityResult {
        let startedAt = Date()
        do {
            let (_, response, ttfb) = try await fetchWithTTFB(
                request("https://www.netflix.com/title/81280792"))
            guard let http = response as? HTTPURLResponse else {
                return AvailabilityResult(status: .error, millis: ttfb, regionCode: nil)
            }
            let status: OverviewProbeStore.AvailabilityItem.Status = switch http.statusCode {
            case 200: .available
            case 403, 404: .unavailable
            default: .error
            }
            return AvailabilityResult(status: status, millis: ttfb, regionCode: nil)
        } catch {
            return result(status(for: error), startedAt: startedAt)
        }
    }

    private static func disneyPlus() async -> AvailabilityResult {
        let startedAt = Date()
        do {
            let body = """
            {"query":"mutation registerDevice($input: RegisterDeviceInput!) { registerDevice(registerDevice: $input) { grants { grantType assertion } } }","variables":{"input":{"applicationRuntime":"chrome","attributes":{"browserName":"safari","browserVersion":"17","manufacturer":"apple","model":null,"operatingSystem":"macos","operatingSystemVersion":"15","deviceFamily":"desktop"},"deviceFamily":"desktop","deviceProfile":"macosx"}}}
            """
            var req = request("https://disney.api.edge.bamgrid.com/graph/v1/device/graphql")
            req.httpMethod = "POST"
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
            req.setValue("en", forHTTPHeaderField: "Accept-Language")
            req.setValue("ZGlzbmV5JmJyb3dzZXImMS4wLjA.Cu56AgSfBTDag5NiRA81oLHkDZfu5L3CKadnefEAY84",
                         forHTTPHeaderField: "Authorization")
            req.httpBody = Data(body.utf8)
            let (data, response, ttfb) = try await fetchWithTTFB(req)
            guard let http = response as? HTTPURLResponse, http.statusCode == 200 else {
                return AvailabilityResult(status: .unavailable, millis: ttfb, regionCode: nil)
            }
            let payload = String(decoding: data, as: UTF8.self)
            let status: OverviewProbeStore.AvailabilityItem.Status
            if payload.contains("\"countryCode\"") && payload.contains("\"inSupportedLocation\":true") {
                status = .available
            } else if payload.contains("\"countryCode\"") {
                status = .coming
            } else {
                status = .unavailable
            }
            return AvailabilityResult(status: status,
                                      millis: ttfb,
                                      regionCode: payload.slice(after: "\"countryCode\":\"", before: "\""))
        } catch {
            return result(status(for: error), startedAt: startedAt)
        }
    }

    private static func youtubePremium() async -> AvailabilityResult {
        let startedAt = Date()
        do {
            let (data, response, ttfb) = try await fetchWithTTFB(
                request("https://www.youtube.com/premium"))
            guard let http = response as? HTTPURLResponse, http.statusCode == 200 else {
                return AvailabilityResult(status: .unavailable, millis: ttfb, regionCode: nil)
            }
            let html = String(decoding: data, as: UTF8.self)
            let status: OverviewProbeStore.AvailabilityItem.Status
            if html.contains("\"countryCode\"") || html.contains("YouTube Premium is not available in your country") {
                status = html.contains("not available in your country") ? .unavailable : .available
            } else {
                status = .error
            }
            return AvailabilityResult(status: status,
                                      millis: ttfb,
                                      regionCode: html.slice(after: "\"countryCode\":\"", before: "\""))
        } catch {
            return result(status(for: error), startedAt: startedAt)
        }
    }

    private static func primeVideo() async -> AvailabilityResult {
        let startedAt = Date()
        do {
            let (data, response, ttfb) = try await fetchWithTTFB(
                request("https://www.primevideo.com"))
            guard let http = response as? HTTPURLResponse, http.statusCode == 200 else {
                return AvailabilityResult(status: .unavailable, millis: ttfb, regionCode: nil)
            }
            let html = String(decoding: data, as: UTF8.self)
            let regionCode = html.slice(after: "\"currentTerritory\":\"", before: "\"")
            let status: OverviewProbeStore.AvailabilityItem.Status
            if html.contains("isServiceRestricted") {
                status = .unavailable
            } else if regionCode != nil {
                status = .available
            } else {
                status = .error
            }
            return AvailabilityResult(status: status,
                                      millis: ttfb,
                                      regionCode: regionCode)
        } catch {
            return result(status(for: error), startedAt: startedAt)
        }
    }

    private static func hboMax() async -> AvailabilityResult {
        let startedAt = Date()
        do {
            let (data, response, ttfb) = try await fetchWithTTFB(
                request("https://www.max.com/"))
            guard let http = response as? HTTPURLResponse else {
                return AvailabilityResult(status: .error, millis: ttfb, regionCode: nil)
            }
            let html = String(decoding: data, as: UTF8.self)
            let regionCode = http.value(forHTTPHeaderField: "Set-Cookie")?
                .slice(after: "countryCode=", before: ";") ??
                html.slice(after: "countryCode=", before: ";") ??
                html.slice(after: "\"countryCode\":\"", before: "\"")
            let supportedRegions = Set(
                html.matches(for: #""url":"/([a-z]{2})/[a-z]{2}""#)
                    .compactMap { $0.captureGroup(at: 1, in: html)?.uppercased() }
            ).union(["US"])
            let status: OverviewProbeStore.AvailabilityItem.Status
            if let regionCode {
                status = supportedRegions.contains(regionCode) ? .available : .unavailable
            } else {
                status = .error
            }
            return AvailabilityResult(status: status,
                                      millis: ttfb,
                                      regionCode: regionCode)
        } catch {
            return result(status(for: error), startedAt: startedAt)
        }
    }

    private static func huluJapan() async -> AvailabilityResult {
        let startedAt = Date()
        do {
            let (_, response, ttfb) = try await fetchWithTTFB(
                request("https://id.hulu.jp/"))
            guard let http = response as? HTTPURLResponse else {
                return AvailabilityResult(status: .error, millis: ttfb, regionCode: nil)
            }
            let finalURL = http.url?.absoluteString ?? ""
            let status: OverviewProbeStore.AvailabilityItem.Status
            if finalURL.contains("restrict") || http.statusCode == 403 {
                status = .unavailable
            } else if http.statusCode == 200 {
                status = .available
            } else {
                status = .error
            }
            return AvailabilityResult(status: status, millis: ttfb, regionCode: nil)
        } catch {
            return result(status(for: error), startedAt: startedAt)
        }
    }

    private static func spotify() async -> AvailabilityResult {
        let startedAt = Date()
        do {
            let body = "birth_day=11&birth_month=11&birth_year=2000&collect_personal_info=undefined&creation_flow=&creation_point=https%3A%2F%2Fwww.spotify.com%2Fhk-en%2F&displayname=Gay%20Lord&gender=male&iagree=1&key=a1e486e2729f46d6bb368d6b2bcda326&platform=www&referrer=&send-email=0&thirdpartyemail=0&identifier_token=AgE6YTvEzkReHNfJpO114514"
            var req = request("https://spclient.wg.spotify.com/signup/public/v1/account")
            req.httpMethod = "POST"
            req.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
            req.httpBody = Data(body.utf8)
            let (data, response, ttfb) = try await fetchWithTTFB(req)
            guard let http = response as? HTTPURLResponse, http.statusCode == 200 else {
                return AvailabilityResult(status: .unavailable, millis: ttfb, regionCode: nil)
            }
            guard
                let payload = try JSONSerialization.jsonObject(with: data) as? [String: Any],
                let statusCode = payload["status"] as? Int
            else {
                return AvailabilityResult(status: .error, millis: ttfb, regionCode: nil)
            }
            let regionCode = payload["country"] as? String
            let isCountryLaunched = payload["is_country_launched"] as? Bool
            let status: OverviewProbeStore.AvailabilityItem.Status
            switch statusCode {
            case 311:
                status = isCountryLaunched == false ? .unavailable : .available
            case 120, 320:
                status = .unavailable
            default:
                status = .error
            }
            return AvailabilityResult(status: status,
                                      millis: ttfb,
                                      regionCode: regionCode)
        } catch {
            return result(status(for: error), startedAt: startedAt)
        }
    }

    private static func tikTok() async -> AvailabilityResult {
        let startedAt = Date()
        do {
            async let homepage = fetchWithTTFB(request("https://www.tiktok.com/"))
            async let region = fetchWithTTFB(tikTokRegionRequest())
            let ((_, homepageResponse, _), (regionData, regionResponse, regionTTFB)) = try await (homepage, region)
            guard
                let homepageHTTP = homepageResponse as? HTTPURLResponse,
                let regionHTTP = regionResponse as? HTTPURLResponse,
                homepageHTTP.statusCode == 200,
                regionHTTP.statusCode == 200,
                let payload = try JSONSerialization.jsonObject(with: regionData) as? [String: Any],
                let data = payload["data"] as? [String: Any],
                let regionCode = (data["store_region"] as? String)?.uppercased()
            else {
                return AvailabilityResult(status: .error, millis: regionTTFB, regionCode: nil)
            }
            let finalURL = homepageHTTP.url?.absoluteString ?? ""
            let isUnavailableLanding = finalURL.contains("/about")
                || finalURL.contains("/status")
                || finalURL.contains("landing")
            let status: OverviewProbeStore.AvailabilityItem.Status =
                isUnavailableLanding ? .unavailable : .available
            return AvailabilityResult(status: status,
                                      millis: regionTTFB,
                                      regionCode: regionCode)
        } catch {
            return result(status(for: error), startedAt: startedAt)
        }
    }

    private static func claude() async -> AvailabilityResult {
        let startedAt = Date()
        do {
            let (data, response, ttfb) = try await fetchWithTTFB(
                request("https://claude.ai/cdn-cgi/trace"))
            guard let http = response as? HTTPURLResponse, http.statusCode == 200 else {
                return AvailabilityResult(status: .unavailable, millis: ttfb, regionCode: nil)
            }
            let trace = String(decoding: data, as: UTF8.self)
            let regionCode = trace
                .split(separator: "\n")
                .first(where: { $0.hasPrefix("loc=") })?
                .split(separator: "=")
                .last
                .map(String.init)?.uppercased()
            let status: OverviewProbeStore.AvailabilityItem.Status
            if let regionCode {
                status = claudeSupportedRegions.contains(regionCode) ? .available : .unavailable
            } else {
                status = .error
            }
            return AvailabilityResult(status: status,
                                      millis: ttfb,
                                      regionCode: regionCode)
        } catch {
            return result(status(for: error), startedAt: startedAt)
        }
    }

    // MARK: 工具

    private final class TTFBMetricsCollector: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
        private let lock = NSLock()
        private var _ttfbMillis: Int?

        var ttfbMillis: Int? {
            lock.lock()
            defer { lock.unlock() }
            return _ttfbMillis
        }

        func urlSession(_ session: URLSession, task: URLSessionTask, didFinishCollecting metrics: URLSessionTaskMetrics) {
            guard let tx = metrics.transactionMetrics.last(where: { $0.resourceFetchType == .networkLoad })
                    ?? metrics.transactionMetrics.last,
                  let responseStart = tx.responseStartDate else {
                return
            }
            let start = tx.requestStartDate ?? tx.fetchStartDate
            guard let start else { return }
            let ms = max(1, Int(responseStart.timeIntervalSince(start) * 1000))
            lock.lock()
            _ttfbMillis = ms
            lock.unlock()
        }
    }

    private static func fetchWithTTFB(_ request: URLRequest) async throws -> (Data, URLResponse, Int) {
        let startedAt = Date()
        let collector = TTFBMetricsCollector()
        let (data, response) = try await probeSession.data(for: request, delegate: collector)
        let ms = collector.ttfbMillis ?? max(1, millis(since: startedAt))
        return (data, response, ms)
    }

    private static func request(_ urlString: String) -> URLRequest {
        var request = URLRequest(url: URL(string: urlString)!)
        request.timeoutInterval = availabilityTimeout
        request.setValue("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/123.0.0.0 Safari/537.36",
                         forHTTPHeaderField: "User-Agent")
        request.setValue("en", forHTTPHeaderField: "Accept-Language")
        return request
    }

    private static func tikTokRegionRequest() -> URLRequest {
        var request = request("https://www.tiktok.com/passport/web/store_region/")
        request.httpMethod = "POST"
        return request
    }

    private static func result(
        _ status: OverviewProbeStore.AvailabilityItem.Status,
        startedAt: Date
    ) -> AvailabilityResult {
        AvailabilityResult(status: status,
                           millis: status == .timeout ? nil : millis(since: startedAt),
                           regionCode: nil)
    }

    private static func millis(since startedAt: Date) -> Int {
        Int(Date().timeIntervalSince(startedAt) * 1000)
    }

    private static func status(for error: Error) -> OverviewProbeStore.AvailabilityItem.Status {
        let nsError = error as NSError
        if nsError.domain == NSURLErrorDomain, nsError.code == NSURLErrorTimedOut {
            return .timeout
        }
        return .error
    }

    private static let chatGPTAllowedRegions: Set<String> = [
        "AL", "DZ", "AD", "AO", "AG", "AR", "AM", "AU", "AT", "AZ", "BS", "BD",
        "BB", "BE", "BZ", "BJ", "BT", "BO", "BA", "BW", "BR", "BN", "BG", "BF",
        "CV", "CA", "CL", "CO", "KM", "CR", "CI", "HR", "CY", "DK", "DJ", "DM",
        "DO", "EC", "SV", "EE", "FJ", "FI", "FR", "GA", "GM", "GE", "DE", "GH",
        "GR", "GD", "GT", "GN", "GW", "GY", "HT", "VA", "HN", "HU", "IS", "IN",
        "ID", "IQ", "IE", "IL", "IT", "JM", "JP", "JO", "KZ", "KE", "KI", "KW",
        "KG", "LV", "LB", "LS", "LR", "LI", "LT", "LU", "MG", "MW", "MY", "MV",
        "ML", "MT", "MH", "MR", "MU", "MX", "FM", "MC", "MN", "ME", "MA", "MZ",
        "MM", "NA", "NR", "NP", "NL", "NZ", "NE", "NG", "MK", "NO", "OM", "PK",
        "PW", "PS", "PA", "PG", "PY", "PE", "PH", "PL", "PT", "QA", "RO", "RW",
        "KN", "LC", "VC", "WS", "SM", "ST", "SN", "RS", "SC", "SL", "SG", "SK",
        "SI", "SB", "ZA", "KR", "ES", "LK", "SR", "SE", "CH", "TW", "TZ", "TH",
        "TL", "TG", "TO", "TT", "TN", "TR", "TV", "UG", "AE", "GB", "US", "UY",
        "VU", "ZM",
    ]

    private static let claudeSupportedRegions: Set<String> = [
        "AL", "DZ", "AD", "AO", "AG", "AR", "AM", "AU", "AT", "AZ", "BS", "BH",
        "BD", "BB", "BE", "BZ", "BJ", "BT", "BO", "BA", "BW", "BR", "BN", "BG",
        "BF", "BI", "KH", "CM", "CA", "CV", "TD", "CL", "CO", "KM", "CG", "CR",
        "HR", "CZ", "DK", "DJ", "DM", "DO", "TL", "EC", "EG", "SV", "GQ", "EE",
        "SZ", "FJ", "FI", "FR", "GA", "GM", "GE", "DE", "GH", "GR", "GD", "GT",
        "GN", "GW", "GY", "HT", "HN", "HU", "IS", "IN", "ID", "IQ", "IE", "IL",
        "IT", "CI", "JM", "JP", "JO", "KZ", "KE", "KI", "KW", "KG", "LA", "LV",
        "LB", "LS", "LR", "LI", "LT", "LU", "MG", "MW", "MY", "MV", "MT", "MH",
        "MR", "MU", "MX", "FM", "MD", "MC", "MN", "ME", "MA", "MZ", "NA", "NR",
        "NP", "NL", "NZ", "NE", "NG", "MK", "NO", "OM", "PK", "PW", "PS", "PA",
        "PG", "PY", "PE", "PH", "PL", "PT", "QA", "CY", "RO", "RW", "KN", "LC",
        "VC", "WS", "SM", "ST", "SA", "SN", "RS", "SC", "SL", "SG", "SK", "SI",
        "SB", "ZA", "KR", "ES", "LK", "SR", "SE", "CH", "TW", "TJ", "TZ", "TH",
        "TG", "TO", "TT", "TN", "TR", "TM", "TV", "UG", "UA", "AE", "GB", "US",
        "UY", "UZ", "VU", "VN", "ZM", "ZW",
    ]
}

private extension String {
    func slice(after prefix: String, before suffix: String) -> String? {
        guard let startRange = range(of: prefix) else { return nil }
        let suffixRange = self[startRange.upperBound...].range(of: suffix)
        return suffixRange.map { String(self[startRange.upperBound..<$0.lowerBound]) }
    }

    nonisolated(unsafe) private static let regexCache: NSCache<NSString, NSRegularExpression> = {
        let c = NSCache<NSString, NSRegularExpression>()
        c.countLimit = 32
        return c
    }()

    func matches(for pattern: String) -> [NSTextCheckingResult] {
        let key = pattern as NSString
        let expression: NSRegularExpression
        if let cached = Self.regexCache.object(forKey: key) {
            expression = cached
        } else if let compiled = try? NSRegularExpression(pattern: pattern) {
            Self.regexCache.setObject(compiled, forKey: key)
            expression = compiled
        } else {
            return []
        }
        let range = NSRange(startIndex..<endIndex, in: self)
        return expression.matches(in: self, range: range)
    }
}

private extension NSTextCheckingResult {
    func captureGroup(at index: Int, in string: String) -> String? {
        let range = range(at: index)
        guard range.location != NSNotFound, let swiftRange = Range(range, in: string) else {
            return nil
        }
        return String(string[swiftRange])
    }
}
