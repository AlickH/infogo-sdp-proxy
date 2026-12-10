import Foundation

/// MITM / 抓包的全局设置（不属于单份配置档案）。
///
/// ## 为什么放在 UserDefaults 而不是 profile YAML
///
/// 这两项是**本机能力开关**，和 DNS 模式、跳过代理网段一样：换一份机场配置
/// 不该改变「我这台机器解不解密 HTTPS」。真正随配置走的是规则（URL-REGEX /
/// USER-AGENT）与改写规则，它们本来就在 profile 里。
///
/// 主 App 只负责存这两个开关并把它们写进 `ne-config.json`；
/// 证书生成在 NE、信任安装在主 App（见 `MITMCA`）。
enum MITMSettings {
    /// 自定义服务器证书条目：命中主机名时出示用户自有证书而非 CA 动态签发。
    struct ServerCertificate: Codable, Equatable, Identifiable, Sendable {
        var id: String = UUID().uuidString
        var hostname: String
        var certPEM: String
        var keyPEM: String
    }

    /// 解密范围列表条目：支持启用/禁用、排除（`-` 前缀）与删除。
    struct HostnameEntry: Codable, Equatable, Identifiable, Sendable {
        var id: String = UUID().uuidString
        var pattern: String
        var enabled: Bool = true
    }

    /// 改写规则大类：对应 URL 重写 / Header 重写 / Body 重写 / Mock 四类。
    enum RewriteCategory: String, CaseIterable, Identifiable, Codable, Sendable {
        case url
        case header
        case body
        case mock

        var id: String { rawValue }

        var title: String {
            switch self {
            case .url: return "URL 重写"
            case .header: return "Header 重写"
            case .body: return "Body 重写"
            case .mock: return "Mock"
            }
        }

        var footer: String {
            switch self {
            case .url: return "使用正则匹配完整 URL 并重定向到新地址，替换目标支持 $1 等捕获组。"
            case .header: return "修改请求头或响应头（Name: Value）；将值留空（Name:）表示删除该头。"
            case .body: return "替换请求体或响应体内容（支持内联文本或本地文件，≤ 4MB）。"
            case .mock: return "命中后直接返回本地模拟响应（本地文件 / 文本 / Base64 / TinyGif），不再请求上游。"
            }
        }
    }

    /// Header / Body 重写作用方向。
    enum RewriteDirection: String, CaseIterable, Identifiable, Codable, Sendable {
        case request
        case response

        var id: String { rawValue }

        var title: String {
            switch self {
            case .request: return "请求"
            case .response: return "响应"
            }
        }
    }

    /// Mock 响应数据类型。
    enum MockDataType: String, CaseIterable, Identifiable, Codable, Sendable {
        case file
        case text
        case base64
        case tinygif

        var id: String { rawValue }

        var title: String {
            switch self {
            case .file: return "本地文件"
            case .text: return "文本"
            case .base64: return "Base64二进制"
            case .tinygif: return "TinyGif"
            }
        }
    }

    /// 结构化改写规则：UI 列表直接编辑，并双向映射为隧道核心的 `rewrite` JSON 数组。
    struct RewriteEntry: Codable, Equatable, Identifiable, Sendable {
        var id: String = UUID().uuidString
        var category: RewriteCategory
        var direction: RewriteDirection = .request
        var mockDataType: MockDataType = .text
        var match: String
        var replace: String
        var bodyIsFile: Bool = false
        var hosts: [String] = []
        var statusCode: Int = 200
        var responseHeaders: [String] = []
        var comment: String = ""
        var enabled: Bool = true

        var wireType: String {
            switch category {
            case .url: return "url"
            case .header: return direction == .request ? "header-request" : "header-response"
            case .body: return direction == .request ? "body-request" : "body-response"
            case .mock: return "map-local"
            }
        }

        var wireReplace: String {
            switch category {
            case .url, .header:
                return replace
            case .body:
                if bodyIsFile {
                    return replace.hasPrefix("file:") ? replace : "file:\(replace)"
                } else {
                    return replace.hasPrefix("inline:") ? replace : "inline:\(replace)"
                }
            case .mock:
                switch mockDataType {
                case .file:
                    return replace.hasPrefix("file:") ? replace : "file:\(replace)"
                case .text:
                    return replace.hasPrefix("inline:") ? replace : "inline:\(replace)"
                case .base64:
                    return replace.hasPrefix("base64:") ? replace : "base64:\(replace)"
                case .tinygif:
                    return "tinygif:"
                }
            }
        }

        func toWireObject() -> [String: Any] {
            var obj: [String: Any] = [
                "id": id,
                "type": wireType,
                "match": match,
                "replace": wireReplace,
                "enabled": enabled,
            ]
            if !hosts.isEmpty {
                obj["hosts"] = hosts
            }
            if category == .mock {
                obj["status-code"] = statusCode
                if !responseHeaders.isEmpty {
                    obj["response-headers"] = responseHeaders
                }
            }
            if !comment.isEmpty {
                obj["comment"] = comment
            }
            return obj
        }

        static func fromWireObject(_ item: [String: Any]) -> RewriteEntry? {
            guard let typeRaw = (item["type"] as? String ?? item["kind"] as? String)?.lowercased(),
                  let match = item["match"] as? String, !match.isEmpty else {
                return nil
            }
            let id = (item["id"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines)
            let safeID = (id?.isEmpty == false) ? id! : UUID().uuidString
            let rawReplace = (item["replace"] as? String) ?? ""
            let hosts = (item["hosts"] as? [String])?
                .map { $0.trimmingCharacters(in: .whitespaces) }
                .filter { !$0.isEmpty } ?? []
            let enabled = (item["enabled"] as? Bool) ?? true
            let comment = (item["comment"] as? String) ?? ""
            let statusCode = (item["status-code"] as? Int)
                ?? (item["status-code"] as? NSNumber)?.intValue
                ?? 200
            let responseHeaders = (item["response-headers"] as? [String])?
                .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                .filter { !$0.isEmpty } ?? []

            switch typeRaw {
            case "url":
                return RewriteEntry(id: safeID, category: .url, match: match,
                                    replace: rawReplace, hosts: hosts,
                                    comment: comment, enabled: enabled)
            case "header-request":
                return RewriteEntry(id: safeID, category: .header, direction: .request,
                                    match: match, replace: rawReplace, hosts: hosts,
                                    comment: comment, enabled: enabled)
            case "header-response":
                return RewriteEntry(id: safeID, category: .header, direction: .response,
                                    match: match, replace: rawReplace, hosts: hosts,
                                    comment: comment, enabled: enabled)
            case "body-request", "body-response":
                let dir: RewriteDirection = (typeRaw == "body-request") ? .request : .response
                let isFile = rawReplace.hasPrefix("file:")
                let payload: String
                if rawReplace.hasPrefix("file:") {
                    payload = String(rawReplace.dropFirst(5))
                } else if rawReplace.hasPrefix("inline:") {
                    payload = String(rawReplace.dropFirst(7))
                } else {
                    payload = rawReplace
                }
                return RewriteEntry(id: safeID, category: .body, direction: dir,
                                    match: match, replace: payload, bodyIsFile: isFile,
                                    hosts: hosts, comment: comment, enabled: enabled)
            case "map-local":
                let dataType: MockDataType
                let payload: String
                if rawReplace.hasPrefix("tinygif:") {
                    dataType = .tinygif
                    payload = ""
                } else if rawReplace.hasPrefix("base64:") {
                    dataType = .base64
                    payload = String(rawReplace.dropFirst(7))
                } else if rawReplace.hasPrefix("inline:") {
                    dataType = .text
                    payload = String(rawReplace.dropFirst(7))
                } else if rawReplace.hasPrefix("file:") {
                    dataType = .file
                    payload = String(rawReplace.dropFirst(5))
                } else {
                    dataType = .file
                    payload = rawReplace
                }
                return RewriteEntry(id: safeID, category: .mock, mockDataType: dataType,
                                    match: match, replace: payload, hosts: hosts,
                                    statusCode: statusCode, responseHeaders: responseHeaders,
                                    comment: comment, enabled: enabled)
            default:
                return nil
            }
        }
    }

    private enum Key {
        static let enabled = "mitm.enabled"
        static let hostnames = "mitm.hostnames"
        static let hostnameEntries = "mitm.hostnameEntries"
        static let capture = "mitm.capture"
        static let rewrite = "mitm.rewrite"
        static let upstreamCAPath = "mitm.upstreamCAPath"
        static let scriptRequest = "mitm.scriptRequest"
        static let scriptResponse = "mitm.scriptResponse"
        static let skipServerCertVerify = "mitm.skipServerCertVerify"
        static let h2 = "mitm.h2"
        static let autoQUICBlock = "mitm.autoQUICBlock"
        static let serverCerts = "mitm.serverCerts"
        static let maskSensitiveHeaders = "mitm.maskSensitiveHeaders"
        static let caP12 = "mitm.caP12"
        static let caPassphrase = "mitm.caPassphrase"
    }

    /// 是否启用 HTTPS 解密。默认关闭——解密是侵入性能力，必须显式打开。
    static var isEnabled: Bool {
        UserDefaults.standard.bool(forKey: Key.enabled)
    }

    /// 是否跳过上游服务端证书验证（默认关闭）。
    static var skipServerCertVerify: Bool {
        UserDefaults.standard.bool(forKey: Key.skipServerCertVerify)
    }

    /// 是否使用 HTTP/2 进行 MITM 解密（默认开启）。
    static var isH2Enabled: Bool {
        UserDefaults.standard.object(forKey: Key.h2) == nil
            ? true
            : UserDefaults.standard.bool(forKey: Key.h2)
    }

    /// 命中 MITM 主机名列表时是否自动屏蔽 QUIC（默认开启）。
    static var isAutoQUICBlockEnabled: Bool {
        UserDefaults.standard.object(forKey: Key.autoQUICBlock) == nil
            ? true
            : UserDefaults.standard.bool(forKey: Key.autoQUICBlock)
    }

    /// 用户配置的自定义服务器证书列表（按顺序首条命中生效）。
    static var serverCertificates: [ServerCertificate] {
        guard let data = UserDefaults.standard.data(forKey: Key.serverCerts),
              let decoded = try? JSONDecoder().decode([ServerCertificate].self, from: data) else {
            return []
        }
        return decoded
    }

    /// 解密名单的结构化条目（支持单条禁用与删除）。
    /// 首次读取若尚无结构化数据，自动从旧版 `mitm.hostnames` 纯文本迁移。
    static var hostnameEntries: [HostnameEntry] {
        if let data = UserDefaults.standard.data(forKey: Key.hostnameEntries),
           let decoded = try? JSONDecoder().decode([HostnameEntry].self, from: data) {
            return decoded
        }
        return parseHostnameLines(hostnameText).map { HostnameEntry(pattern: $0, enabled: true) }
    }

    /// 把文本按换行或逗号拆成主机模式列表（兼容粘贴多行或逗号分隔）。
    static func parseHostnameLines(_ text: String) -> [String] {
        text
            .split(whereSeparator: { $0.isNewline || $0 == "," })
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
    }

    /// 解密名单的原始文本：一行一个 Surge 风格 host 模式（仅含已启用条目）。
    static var hostnameText: String {
        UserDefaults.standard.string(forKey: Key.hostnames) ?? ""
    }

    /// 解析后的已启用 host 模式列表（传给隧道核心与摘要计数）。
    static var hostnames: [String] {
        hostnameEntries
            .filter(\.enabled)
            .map { $0.pattern.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
    }

    /// 结构化改写规则列表（由 `rewriteText` JSON 双向解析）。
    static var rewriteEntries: [RewriteEntry] {
        guard let list = parseRewrites().rules else { return [] }
        return list.compactMap(RewriteEntry.fromWireObject)
    }

    /// 将结构化改写规则序列化为隧道核心读取的 JSON 文本。
    static func encodeRewrites(_ entries: [RewriteEntry]) -> String {
        guard !entries.isEmpty else { return "" }
        let objs = entries.map { $0.toWireObject() }
        guard let data = try? JSONSerialization.data(withJSONObject: objs, options: [.prettyPrinted]),
              let json = String(data: data, encoding: .utf8) else {
            return ""
        }
        return json
    }

    /// 是否把请求/响应 body、头落盘。默认关闭，只留内存里的最近事务。
    static var isCaptureEnabled: Bool {
        UserDefaults.standard.bool(forKey: Key.capture)
    }

    /// 抓包与实时预览是否对敏感头（Authorization/Cookie/Set-Cookie 等）脱敏，默认开启。
    static var maskSensitiveHeaders: Bool {
        UserDefaults.standard.object(forKey: Key.maskSensitiveHeaders) == nil
            ? true
            : UserDefaults.standard.bool(forKey: Key.maskSensitiveHeaders)
    }

    static func setEnabled(_ enabled: Bool) {
        UserDefaults.standard.set(enabled, forKey: Key.enabled)
    }

    static func setCaptureEnabled(_ enabled: Bool) {
        UserDefaults.standard.set(enabled, forKey: Key.capture)
    }

    /// 改写规则的 JSON 原文。
    ///
    /// 为什么不发明一种行语法：规则里同时有正则、替换模板和 host 列表，
    /// 自定义分隔符迟早和用户的正则冲突。JSON 直接对应 NE 侧的
    /// `[[String: Any]]`，解析失败还能给出准确错误位置。
    static var rewriteText: String {
        UserDefaults.standard.string(forKey: Key.rewrite) ?? ""
    }

    /// MITM QuickJS 脚本源码（请求/响应各一段）。空表示不启用。
    static var scriptRequestText: String {
        UserDefaults.standard.string(forKey: Key.scriptRequest) ?? ""
    }

    static var scriptResponseText: String {
        UserDefaults.standard.string(forKey: Key.scriptResponse) ?? ""
    }

    /// 上游信任根（PEM 文件路径）。留空表示用系统信任库。
    static var upstreamCAPath: String {
        UserDefaults.standard.string(forKey: Key.upstreamCAPath) ?? ""
    }

    /// 配置 `[MITM]` 自带的 CA PKCS#12（Base64）与口令。非空时由隧道核心自动导入生效。
    static var caP12: String {
        UserDefaults.standard.string(forKey: Key.caP12) ?? ""
    }

    static var caPassphrase: String {
        UserDefaults.standard.string(forKey: Key.caPassphrase) ?? ""
    }

    /// 解析改写规则。返回 nil 表示没配；返回 (nil, 错误) 表示 JSON 不合法。
    static func parseRewrites(raw: String? = nil) -> (rules: [[String: Any]]?, error: String?) {
        let text = (raw ?? rewriteText).trimmingCharacters(in: .whitespacesAndNewlines)
        guard !text.isEmpty else { return (nil, nil) }
        guard let data = text.data(using: .utf8) else {
            return (nil, "文本编码无效")
        }
        do {
            let value = try JSONSerialization.jsonObject(with: data)
            guard let list = value as? [[String: Any]] else {
                return (nil, "顶层必须是数组，元素是对象")
            }
            for (index, rule) in list.enumerated() {
                guard let type = rule["type"] as? String, !type.isEmpty else {
                    return (nil, "第 \(index + 1) 条缺少 type")
                }
                guard let match = rule["match"] as? String, !match.isEmpty else {
                    return (nil, "第 \(index + 1) 条缺少 match")
                }
                let regex = try? NSRegularExpression(pattern: match)
                guard regex != nil || type == "map-local" else {
                    return (nil, "第 \(index + 1) 条的 match 不是合法正则")
                }
            }
            return (list, nil)
        } catch {
            return (nil, "JSON 解析失败：\(error.localizedDescription)")
        }
    }

    /// 把一台主机加进解密名单并打开 MITM（请求页右键「开启 MitM」用）。
    static func addHostname(_ host: String) {
        let trimmed = host.trimmingCharacters(in: .whitespaces)
        let lower = trimmed.lowercased()
        guard !trimmed.isEmpty else { return }
        var entries = hostnameEntries
        if let idx = entries.firstIndex(where: { $0.pattern.lowercased() == lower }) {
            entries[idx].enabled = true
        } else {
            entries.append(HostnameEntry(pattern: trimmed, enabled: true))
        }
        let defaults = UserDefaults.standard
        defaults.set(true, forKey: Key.enabled)
        if let data = try? JSONEncoder().encode(entries) {
            defaults.set(data, forKey: Key.hostnameEntries)
        }
        let activeText = entries.filter(\.enabled).map(\.pattern).joined(separator: "\n")
        defaults.set(activeText, forKey: Key.hostnames)
    }

    static func save(enabled: Bool, hostnameText: String, capture: Bool,
                     rewriteText: String, upstreamCAPath: String,
                     scriptRequest: String = MITMSettings.scriptRequestText,
                     scriptResponse: String = MITMSettings.scriptResponseText,
                     skipServerCertVerify: Bool = MITMSettings.skipServerCertVerify,
                     h2: Bool = MITMSettings.isH2Enabled,
                     autoQUICBlock: Bool = MITMSettings.isAutoQUICBlockEnabled,
                     serverCertificates: [ServerCertificate] = MITMSettings.serverCertificates,
                     maskSensitiveHeaders: Bool = MITMSettings.maskSensitiveHeaders,
                     caP12: String = MITMSettings.caP12,
                     caPassphrase: String = MITMSettings.caPassphrase,
                     hostnameEntries: [HostnameEntry]? = nil) {
        let defaults = UserDefaults.standard
        defaults.set(enabled, forKey: Key.enabled)
        if let entries = hostnameEntries {
            if let data = try? JSONEncoder().encode(entries) {
                defaults.set(data, forKey: Key.hostnameEntries)
            }
            let activeText = entries.filter(\.enabled).map(\.pattern).joined(separator: "\n")
            defaults.set(activeText, forKey: Key.hostnames)
        } else {
            defaults.set(hostnameText, forKey: Key.hostnames)
            let migrated = parseHostnameLines(hostnameText).map { HostnameEntry(pattern: $0, enabled: true) }
            if let data = try? JSONEncoder().encode(migrated) {
                defaults.set(data, forKey: Key.hostnameEntries)
            }
        }
        defaults.set(capture, forKey: Key.capture)
        defaults.set(rewriteText, forKey: Key.rewrite)
        defaults.set(upstreamCAPath, forKey: Key.upstreamCAPath)
        defaults.set(scriptRequest, forKey: Key.scriptRequest)
        defaults.set(scriptResponse, forKey: Key.scriptResponse)
        defaults.set(skipServerCertVerify, forKey: Key.skipServerCertVerify)
        defaults.set(h2, forKey: Key.h2)
        defaults.set(autoQUICBlock, forKey: Key.autoQUICBlock)
        defaults.set(maskSensitiveHeaders, forKey: Key.maskSensitiveHeaders)
        defaults.set(caP12, forKey: Key.caP12)
        defaults.set(caPassphrase, forKey: Key.caPassphrase)
        if serverCertificates.isEmpty {
            defaults.removeObject(forKey: Key.serverCerts)
        } else if let data = try? JSONEncoder().encode(serverCertificates) {
            defaults.set(data, forKey: Key.serverCerts)
        }
    }
}
