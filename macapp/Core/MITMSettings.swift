import Foundation
import Security
import os
import FlameShared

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
///
/// 例外：`caP12`、`caPassphrase` 与 `serverCertificates`（含私钥 `keyPEM`）是密钥
/// 材料，存本机 Keychain 而非 UserDefaults——UserDefaults 是明文 plist，
/// 同用户进程与备份恢复都能直接读到，未经本机界面确认的配置文本更不该写入。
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
            case .mock: return "命中后直接返回模拟响应（本地文件 / 文本 / Base64 / TinyGif / 远程 URL），不再请求原上游；远程获取失败回 502。"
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
        case remote

        var id: String { rawValue }

        var title: String {
            switch self {
            case .file: return "本地文件"
            case .text: return "文本"
            case .base64: return "Base64二进制"
            case .tinygif: return "TinyGif"
            case .remote: return "远程 URL"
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
            case .mock: return mockDataType == .remote ? "map-remote" : "map-local"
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
                case .remote:
                    return replace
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
                // remote 的 statusCode 0 表示跟随远程响应，不写覆盖值。
                if mockDataType != .remote || statusCode > 0 {
                    obj["status-code"] = statusCode
                }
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
            case "map-remote":
                let remoteStatus = (item["status-code"] as? Int)
                    ?? (item["status-code"] as? NSNumber)?.intValue
                    ?? 0
                return RewriteEntry(id: safeID, category: .mock, mockDataType: .remote,
                                    match: match, replace: rawReplace, hosts: hosts,
                                    statusCode: remoteStatus, responseHeaders: responseHeaders,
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
        static let savedCaptureFilters = "mitm.savedCaptureFilters"
        static let breakpoints = "mitm.breakpoints"
        static let caPassphrase = "mitm.caPassphrase"
    }

    // MARK: - Keychain（密钥材料）

    /// 密钥材料在 Keychain 中的位置：generic password 条目，自有 service。
    /// account 与旧 UserDefaults 键同名（caP12 / caPassphrase / serverCerts），
    /// 便于按条目迁移与排查；NE 侧 CA 私钥用另一 service（`com.alick.flame.mitm.ca`），互不混用。
    private static let keychainService = "com.alick.flame.mitm"
    private static let caP12Account = "caP12"
    private static let caPassphraseAccount = "caPassphrase"
    private static let serverCertsAccount = "serverCerts"
    private static let keychainLog = OSLog(subsystem: "com.alick.flame.mitm", category: "MITMSettings")

    /// 读一条 generic password。条目不存在返回 nil；其他失败记 fault 并返回 nil（日志不含秘密值）。
    private static func keychainData(account: String) -> Data? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: keychainService,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = item as? Data else {
            os_log("MITMSettings Keychain 读取失败 account=%{public}@ status=%d",
                   log: keychainLog, type: .fault, account, status)
            return nil
        }
        return data
    }

    /// 写一条 generic password：已有条目更新，没有则新增。
    /// 返回 false 表示写入失败并已记 fault；调用方须保留旧存储值，不得静默丢弃。
    private static func keychainSet(_ data: Data, account: String) -> Bool {
        let base: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: keychainService,
            kSecAttrAccount as String: account,
        ]
        var status = SecItemUpdate(base as CFDictionary,
                                   [kSecValueData as String: data] as CFDictionary)
        if status == errSecItemNotFound {
            var add = base
            add[kSecValueData as String] = data
            add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlock
            status = SecItemAdd(add as CFDictionary, nil)
        }
        guard status == errSecSuccess else {
            os_log("MITMSettings Keychain 写入失败 account=%{public}@ status=%d",
                   log: keychainLog, type: .fault, account, status)
            return false
        }
        return true
    }

    private static func keychainDelete(account: String) {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: keychainService,
            kSecAttrAccount as String: account,
        ]
        SecItemDelete(query as CFDictionary)
    }

    /// 密钥字符串的读路径：legacy UserDefaults 旧键有值时优先迁入 Keychain 并删旧键、
    /// 返回旧值——旧键存在即代表该值尚未成功落入 Keychain（首次迁移，或此前写入失败
    /// 回落保留），此时 Keychain 里的可能是更旧的值，不能优先于它。迁移写入失败时
    /// 已记 fault，保留旧键并返回旧值。旧键无值时才读 Keychain。
    private static func secretString(account: String, legacyKey: String) -> String {
        let legacy = UserDefaults.standard.string(forKey: legacyKey) ?? ""
        if !legacy.isEmpty {
            if keychainSet(Data(legacy.utf8), account: account) {
                UserDefaults.standard.removeObject(forKey: legacyKey)
            }
            return legacy
        }
        if let data = keychainData(account: account),
           let value = String(data: data, encoding: .utf8) {
            return value
        }
        return ""
    }

    /// 密钥字符串的写路径：空值删 Keychain 条目并清旧键；写入失败时回落旧键保留值
    /// （`keychainSet` 已记 fault），保证下次读取仍能迁移，而不是静默丢弃。
    private static func saveSecretString(_ value: String, account: String, legacyKey: String) {
        let defaults = UserDefaults.standard
        if value.isEmpty {
            keychainDelete(account: account)
            defaults.removeObject(forKey: legacyKey)
            return
        }
        if keychainSet(Data(value.utf8), account: account) {
            defaults.removeObject(forKey: legacyKey)
        } else {
            defaults.set(value, forKey: legacyKey)
        }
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
    /// 含私钥 `keyPEM`，存 Keychain。旧键有值即代表尚未成功迁入（见 `secretString`
    /// 的读路径说明），优先迁入并返回旧值；迁移失败已记 fault 并保留旧键。
    static var serverCertificates: [ServerCertificate] {
        if let legacyData = UserDefaults.standard.data(forKey: Key.serverCerts),
           let decoded = try? JSONDecoder().decode([ServerCertificate].self, from: legacyData) {
            if keychainSet(legacyData, account: serverCertsAccount) {
                UserDefaults.standard.removeObject(forKey: Key.serverCerts)
            }
            return decoded
        }
        if let data = keychainData(account: serverCertsAccount) {
            if let decoded = try? JSONDecoder().decode([ServerCertificate].self, from: data) {
                return decoded
            }
            os_log("MITMSettings Keychain 服务器证书解码失败 account=%{public}@",
                   log: keychainLog, type: .fault, serverCertsAccount)
        }
        return []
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

    /// 一条交互式断点规则（结构化编辑，双向映射 wire）。
    struct BreakpointEntry: Codable, Equatable, Identifiable, Sendable {
        var id: String = UUID().uuidString
        var match: String = "^https://example\\.com/"
        var hosts: [String] = []
        var enabled: Bool = true
        var onRequest: Bool = true
        var onResponse: Bool = false
        var timeoutSeconds: Int = 45
        var comment: String = ""

        var stageTitle: String {
            switch (onRequest, onResponse) {
            case (true, true): return "请求 + 响应"
            case (true, false): return "请求"
            case (false, true): return "响应"
            case (false, false): return "未启用阶段"
            }
        }

        func toWireObject() -> [String: Any] {
            var obj: [String: Any] = [
                "id": id,
                "match": match,
                "enabled": enabled,
                "on-request": onRequest,
                "on-response": onResponse,
                "timeout-seconds": timeoutSeconds,
            ]
            if !hosts.isEmpty { obj["hosts"] = hosts }
            if !comment.isEmpty { obj["comment"] = comment }
            return obj
        }

        static func fromWireObject(_ item: [String: Any]) -> BreakpointEntry? {
            guard let id = item["id"] as? String, !id.isEmpty,
                  let match = item["match"] as? String, !match.isEmpty else { return nil }
            var entry = BreakpointEntry(id: id, match: match)
            entry.hosts = (item["hosts"] as? [String]) ?? []
            entry.enabled = (item["enabled"] as? Bool) ?? true
            entry.onRequest = (item["on-request"] as? Bool) ?? true
            entry.onResponse = (item["on-response"] as? Bool) ?? false
            if let timeout = (item["timeout-seconds"] as? Int)
                ?? (item["timeout-seconds"] as? NSNumber)?.intValue {
                entry.timeoutSeconds = timeout
            }
            entry.comment = (item["comment"] as? String) ?? ""
            return entry
        }
    }

    /// 断点规则列表（UserDefaults JSON，重启保留）。
    static var breakpointEntries: [BreakpointEntry] {
        guard let data = UserDefaults.standard.data(forKey: Key.breakpoints),
              let decoded = try? JSONDecoder().decode([BreakpointEntry].self, from: data) else {
            return []
        }
        return decoded
    }

    static func setBreakpointEntries(_ entries: [BreakpointEntry]) {
        if let data = try? JSONEncoder().encode(entries) {
            UserDefaults.standard.set(data, forKey: Key.breakpoints)
        } else {
            UserDefaults.standard.removeObject(forKey: Key.breakpoints)
        }
    }

    /// 保存的命名过滤器（抓包页与请求页共用，重启保留）。
    static var savedCaptureFilters: [SavedCaptureFilter] {
        guard let data = UserDefaults.standard.data(forKey: Key.savedCaptureFilters),
              let decoded = try? JSONDecoder().decode([SavedCaptureFilter].self, from: data) else {
            return []
        }
        return decoded
    }

    static func setSavedCaptureFilters(_ filters: [SavedCaptureFilter]) {
        if let data = try? JSONEncoder().encode(filters) {
            UserDefaults.standard.set(data, forKey: Key.savedCaptureFilters)
        } else {
            UserDefaults.standard.removeObject(forKey: Key.savedCaptureFilters)
        }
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

    /// CA PKCS#12（Base64）。密钥材料，存 Keychain（见 `secretString` 的迁移语义）；
    /// 非空时由隧道核心自动导入生效。
    static var caP12: String {
        secretString(account: caP12Account, legacyKey: Key.caP12)
    }

    static var caPassphrase: String {
        secretString(account: caPassphraseAccount, legacyKey: Key.caPassphrase)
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
        // 密钥材料写 Keychain；写入失败时 `saveSecretString` / 下方分支已记 fault
        // 并回落旧 UserDefaults 键保留值，不静默丢弃。成功后清旧键，完成迁移。
        saveSecretString(caP12, account: caP12Account, legacyKey: Key.caP12)
        saveSecretString(caPassphrase, account: caPassphraseAccount, legacyKey: Key.caPassphrase)
        if serverCertificates.isEmpty {
            keychainDelete(account: serverCertsAccount)
            defaults.removeObject(forKey: Key.serverCerts)
        } else if let data = try? JSONEncoder().encode(serverCertificates) {
            if keychainSet(data, account: serverCertsAccount) {
                defaults.removeObject(forKey: Key.serverCerts)
            } else {
                defaults.set(data, forKey: Key.serverCerts)
            }
        }
    }
}

/// 统一管理「本机密钥库（Keychain）」与「当前配置文件 `[Keystore]` 段」的所有证书与密钥。
@MainActor
final class KeystoreStore: ObservableObject {
    static let shared = KeystoreStore()

    private nonisolated static let keychainService = "com.alick.flame.keystore"
    private nonisolated static let keychainAccount = "items"
    private nonisolated static let syncEnabledKey = "keystore.icloudSyncEnabled"
    /// 供 `MergedTunnel.providerConfigurationLocked()` 等非 MainActor 路径同步解析 `keystore:<name>`。
    private nonisolated static let cacheLock = NSLock()
    private nonisolated(unsafe) static var cachedValues: [String: String] = [:]
    private nonisolated(unsafe) static var cacheInitialized = false

    @Published private(set) var localItems: [KeystoreItem] = []
    @Published private(set) var isICloudSyncEnabled: Bool = false
    @Published private(set) var syncErrorMessage: String? = nil

    var syncSubtitle: String {
        if let err = syncErrorMessage, !err.isEmpty {
            return err
        }
        return isICloudSyncEnabled
            ? "已开启 · 通过 Apple iCloud 钥匙串在同账号 Mac 间端到端加密同步"
            : "仅保存在本机钥匙串，开启后通过 iCloud 钥匙串跨设备同步"
    }

    private init() {
        isICloudSyncEnabled = UserDefaults.standard.bool(forKey: Self.syncEnabledKey)
        localItems = Self.loadLocalItemsSync()
        syncValueCache()
    }

    func reloadFromKeychain() {
        let fresh = Self.loadLocalItemsSync()
        if fresh != localItems {
            localItems = fresh
            syncValueCache()
            ProfileStore.shared.refreshResolvedKeystore()
        }
    }

    /// 将当前本机密钥库与配置文件 `[Keystore]` 同步到线程安全缓存。
    func syncValueCache() {
        var snapshot: [String: String] = [:]
        for item in localItems {
            snapshot[item.name.lowercased()] = item.value
        }
        for item in ProfileStore.shared.profile.keystoreItems {
            snapshot[item.name.lowercased()] = item.value
        }
        Self.cacheLock.lock()
        Self.cachedValues = snapshot
        Self.cacheInitialized = true
        Self.cacheLock.unlock()
    }

    /// 在主线程解析 `keystore:<name>`（非引用原样返回；引用不存在时返回 nil）。
    func resolveValue(_ raw: String) -> String? {
        guard let refName = KeystoreReference.parseName(raw) else { return raw }
        if let profileMatch = ProfileStore.shared.profile.keystoreItems.first(where: {
            $0.name.caseInsensitiveCompare(refName) == .orderedSame
        }) {
            return profileMatch.value
        }
        return localItems.first(where: {
            $0.name.caseInsensitiveCompare(refName) == .orderedSame
        })?.value
    }

    /// 线程安全地解析 `keystore:<name>` 引用（供后台组装 NE 配置时调用）。
    nonisolated static func resolveValueSync(_ raw: String) -> String? {
        guard let refName = KeystoreReference.parseName(raw) else { return raw }
        let key = refName.lowercased()
        cacheLock.lock()
        let initialized = cacheInitialized
        let cached = cachedValues[key]
        cacheLock.unlock()
        if let cached { return cached }
        if initialized { return nil }
        // 主线程尚未初始化 KeystoreStore.shared 时的冷启动兜底：直接读取本机钥匙串。
        return loadLocalItemsSync().first(where: {
            $0.name.caseInsensitiveCompare(refName) == .orderedSame
        })?.value
    }

    func setICloudSyncEnabled(_ enabled: Bool) {
        syncErrorMessage = nil
        if enabled {
            let remote = Self.readItemsSync(synchronizable: true)
            let merged = Self.mergeItems(local: localItems, remote: remote)
            let status = Self.saveItemsSync(merged, synchronizable: true)
            guard status == errSecSuccess else {
                isICloudSyncEnabled = false
                UserDefaults.standard.set(false, forKey: Self.syncEnabledKey)
                syncErrorMessage = "无法写入 iCloud 钥匙串（状态码 \(status)），请确认已在系统设置开启「iCloud 密码与钥匙串」"
                return
            }
            isICloudSyncEnabled = true
            UserDefaults.standard.set(true, forKey: Self.syncEnabledKey)
            localItems = merged
            syncValueCache()
            ProfileStore.shared.refreshResolvedKeystore()
            AppModel.shared?.applyProfileChange()
        } else {
            let status = Self.saveItemsSync(localItems, synchronizable: false)
            if status == errSecSuccess {
                Self.deleteItemsSync(synchronizable: true)
            }
            isICloudSyncEnabled = false
            UserDefaults.standard.set(false, forKey: Self.syncEnabledKey)
            syncValueCache()
            ProfileStore.shared.refreshResolvedKeystore()
            AppModel.shared?.applyProfileChange()
        }
        objectWillChange.send()
    }

    private nonisolated static func mergeItems(local: [KeystoreItem], remote: [KeystoreItem]) -> [KeystoreItem] {
        var map: [String: KeystoreItem] = [:]
        for item in remote {
            map[item.name.lowercased()] = item
        }
        for item in local {
            let key = item.name.lowercased()
            if let existing = map[key] {
                map[key] = item.updatedAt >= existing.updatedAt ? item : existing
            } else {
                map[key] = item
            }
        }
        return map.values.sorted {
            $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending
        }
    }

    private nonisolated static func keychainBaseQuery(synchronizable: Bool) -> [String: Any] {
        var q: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: keychainService,
            kSecAttrAccount as String: keychainAccount,
        ]
        if synchronizable {
            q[kSecUseDataProtectionKeychain as String] = true
            q[kSecAttrSynchronizable as String] = kCFBooleanTrue
        }
        return q
    }

    private nonisolated static func readItemsSync(synchronizable: Bool) -> [KeystoreItem] {
        var query = keychainBaseQuery(synchronizable: synchronizable)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess, let data = result as? Data,
              let decoded = try? JSONDecoder().decode([KeystoreItem].self, from: data) else {
            return []
        }
        return decoded.map { item in
            var copy = item
            copy.storage = .keystore
            return copy
        }
    }

    @discardableResult
    private nonisolated static func saveItemsSync(_ items: [KeystoreItem], synchronizable: Bool) -> OSStatus {
        let normalized = items.map { item -> KeystoreItem in
            var copy = item
            copy.storage = .keystore
            return copy
        }
        let base = keychainBaseQuery(synchronizable: synchronizable)
        if normalized.isEmpty {
            let del = SecItemDelete(base as CFDictionary)
            return (del == errSecSuccess || del == errSecItemNotFound) ? errSecSuccess : del
        }
        guard let data = try? JSONEncoder().encode(normalized) else { return errSecParam }
        var status = SecItemUpdate(base as CFDictionary, [kSecValueData as String: data] as CFDictionary)
        if status == errSecItemNotFound {
            var add = base
            add[kSecValueData as String] = data
            add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlock
            status = SecItemAdd(add as CFDictionary, nil)
        }
        return status
    }

    private nonisolated static func deleteItemsSync(synchronizable: Bool) {
        let base = keychainBaseQuery(synchronizable: synchronizable)
        SecItemDelete(base as CFDictionary)
    }

    /// 线程安全地从本机或 iCloud 钥匙串读取密钥库条目（供 `ProfileStore.persistMerged` 等后台路径调用）。
    nonisolated static func loadLocalItemsSync() -> [KeystoreItem] {
        let preferSync = UserDefaults.standard.bool(forKey: syncEnabledKey)
        let primary = readItemsSync(synchronizable: preferSync)
        if !primary.isEmpty { return primary }
        return readItemsSync(synchronizable: !preferSync)
    }

    private static func saveLocalItemsSync(_ items: [KeystoreItem]) {
        let preferSync = UserDefaults.standard.bool(forKey: syncEnabledKey)
        let status = saveItemsSync(items, synchronizable: preferSync)
        if preferSync && status != errSecSuccess {
            _ = saveItemsSync(items, synchronizable: false)
        }
    }

    /// 合并「本机密钥库」与「当前配置文件 `[Keystore]`」的全部条目。
    var allItems: [KeystoreItem] {
        let profileItems = ProfileStore.shared.profile.keystoreItems.map { item -> KeystoreItem in
            var copy = item
            copy.storage = .profile
            return copy
        }
        return (localItems + profileItems).sorted {
            $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending
        }
    }

    /// 新增或更新条目；若存储位置发生变化，自动从原位置迁移到新位置。
    @discardableResult
    func upsert(_ item: KeystoreItem, replacing oldItem: KeystoreItem? = nil) -> String? {
        let cleanName = item.name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanName.isEmpty else { return "名称不能为空" }
        guard !item.value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            return "密钥或证书内容不能为空"
        }

        var updated = item
        updated.name = cleanName
        updated.updatedAt = Date()

        if updated.storage == .profile && ProfileStore.shared.activeIsSubscription {
            return "当前是订阅配置，无法写入配置文件；请选择「保存在密钥库」"
        }

        if let old = oldItem, (old.storage != updated.storage || old.name.caseInsensitiveCompare(updated.name) != .orderedSame) {
            removeQuietly(old)
        }

        switch updated.storage {
        case .keystore:
            if let idx = localItems.firstIndex(where: { $0.name.caseInsensitiveCompare(cleanName) == .orderedSame }) {
                localItems[idx] = updated
            } else {
                localItems.append(updated)
            }
            Self.saveLocalItemsSync(localItems)
            syncValueCache()
            ProfileStore.shared.refreshResolvedKeystore()
            AppModel.shared?.applyProfileChange()
        case .profile:
            let ok = ProfileStore.shared.upsertKeystoreItem(updated)
            if !ok { return "写入当前配置文件失败" }
            syncValueCache()
            AppModel.shared?.applyProfileChange()
        }
        objectWillChange.send()
        return nil
    }

    func delete(_ item: KeystoreItem) {
        removeQuietly(item)
        syncValueCache()
        ProfileStore.shared.refreshResolvedKeystore()
        AppModel.shared?.applyProfileChange()
        objectWillChange.send()
    }

    @discardableResult
    func moveStorage(_ item: KeystoreItem, to target: KeystoreStorage) -> String? {
        guard item.storage != target else { return nil }
        var moved = item
        moved.storage = target
        return upsert(moved, replacing: item)
    }

    private func removeQuietly(_ item: KeystoreItem) {
        switch item.storage {
        case .keystore:
            localItems.removeAll { $0.name.caseInsensitiveCompare(item.name) == .orderedSame }
            Self.saveLocalItemsSync(localItems)
        case .profile:
            _ = ProfileStore.shared.deleteKeystoreItem(name: item.name)
        }
    }
}
