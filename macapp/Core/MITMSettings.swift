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

    private enum Key {
        static let enabled = "mitm.enabled"
        static let hostnames = "mitm.hostnames"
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

    /// 解密名单的原始文本：一行一个 Surge 风格 host 模式。
    static var hostnameText: String {
        UserDefaults.standard.string(forKey: Key.hostnames) ?? ""
    }

    /// 解析后的 host 模式列表（去掉空行与行内空白）。
    static var hostnames: [String] {
        hostnameText
            .split(whereSeparator: \.isNewline)
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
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
        guard !trimmed.isEmpty, !hostnames.contains(where: { $0.lowercased() == lower }) else {
            if !trimmed.isEmpty { setEnabled(true) }
            return
        }
        var text = hostnameText
        if !text.isEmpty, !text.hasSuffix("\n") { text += "\n" }
        text += trimmed
        let defaults = UserDefaults.standard
        defaults.set(true, forKey: Key.enabled)
        defaults.set(text, forKey: Key.hostnames)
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
                     caPassphrase: String = MITMSettings.caPassphrase) {
        let defaults = UserDefaults.standard
        defaults.set(enabled, forKey: Key.enabled)
        defaults.set(hostnameText, forKey: Key.hostnames)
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
