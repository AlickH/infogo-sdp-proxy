import Foundation

/// 配置解析问题。**不静默**：一条写错的规则会让用户以为功能生效了，
/// 实际什么都没发生——这比直接报错更难排查。
struct ConfigIssue: Equatable, CustomStringConvertible {
    enum Severity: String, Equatable {
        /// 配置能加载，但这块不会按用户预期工作。
        case warning
        /// 这一项无法使用，已回退到默认值。
        case error
    }

    /// 出问题的配置路径，如 `mitm.hostname[2]`。
    let path: String
    let message: String
    let severity: Severity

    var description: String { "\(severity.rawValue) \(path)：\(message)" }

    static func warning(_ path: String, _ message: String) -> ConfigIssue {
        ConfigIssue(path: path, message: message, severity: .warning)
    }

    static func error(_ path: String, _ message: String) -> ConfigIssue {
        ConfigIssue(path: path, message: message, severity: .error)
    }
}

/// MITM 配置（对应 `ne-config.json` 的 `mitm` 对象）。
///
/// 为什么从 `[String: Any]` 解析而不是直接读 YAML：主 App 负责把 profile
/// 里的 MITM 段展开成 `ne-config.json`，NE 只读 JSON。这样 NE 不需要理解
/// YAML，也不会因为配置格式演进跟着改解析器——与现有 `cfg` 的用法一致。
struct MITMConfig: Equatable {
    /// 自定义服务器证书条目：命中主机名时出示用户自己的证书而非 CA 动态签发。
    struct CustomServerCertificate: Equatable, Sendable {
        let hostname: String
        let certPEM: String
        let keyPEM: String
    }

    /// 总开关。关掉时即使 hostname 非空也不解密。
    var enabled = false
    /// 解密范围（Surge host list 语义，顺序敏感，`-` 排除）。
    var hostname: [String] = []
    /// 是否用 HTTP/2 做 MITM（默认开启；关闭时强制 HTTP/1.1）。
    var h2 = true
    /// 命中解密名单的 QUIC 连接是否阻断（迫使客户端回落 TCP/TLS）。
    var autoQUICBlock = true
    /// 是否跳过上游服务端证书验证（默认关闭）。
    var skipServerCertVerify = false
    /// CA 是否已被信任（主 App 写入 `ca-trusted` 表示用户已把 CA 装进信任库）。
    /// 未被信任时 MITM 不激活：动态签发的叶子证书客户端不会接受。
    var caTrusted = false
    /// CA 证书 PEM 文件路径（主 App 写入共享容器）。
    var caCertificatePath: String?
    /// CA 私钥 PEM 文件路径。只在 NE 内部使用，不进日志。
    var caKeyPath: String?
    /// 配置 `[MITM]` 自带的 PKCS#12 CA（Base64 编码）与口令。
    var caP12: String = ""
    var caPassphrase: String = ""
    /// 上游信任根（PEM 原文，优先于路径；由主 App 从密钥库解析后下发）。
    var upstreamCAPEM: String = ""
    /// 上游信任根（PEM 文件路径，兼容旧配置与自测）。上游是内网/自签证书时用它，而不是跳过校验。
    var upstreamCAPath: String?
    /// 自定义服务器证书列表（按顺序首条命中生效，且主机名也需在解密名单中）。
    var serverCertificates: [CustomServerCertificate] = []
    /// MITM 脚本（QuickJS）：请求/响应各一段源码。空表示不启用。
    var scriptRequest: String = ""
    var scriptResponse: String = ""

    /// 编译后的解密范围。每次访问都重编译：条目通常只有几十条，
    /// 而配置热更新频繁，缓存反而要处理失效。
    var hostList: MITMHostList { MITMHostList(lines: hostname) }

    /// 是否应该解密某个连接。
    func shouldIntercept(host: String, port: UInt16) -> Bool {
        guard enabled else { return false }
        return hostList.shouldIntercept(host: host, port: port)
    }

    // MARK: - 解析

    static func parse(_ raw: [String: Any]?) -> (config: MITMConfig, issues: [ConfigIssue]) {
        var config = MITMConfig()
        var issues: [ConfigIssue] = []
        guard let raw else { return (config, issues) }

        config.enabled = ConfigValue.bool(raw, "enabled", path: "mitm.enabled",
                                          fallback: false, issues: &issues)
        config.h2 = ConfigValue.bool(raw, "h2", path: "mitm.h2",
                                     fallback: true, issues: &issues)
        config.autoQUICBlock = ConfigValue.bool(raw, "auto-quic-block",
                                                path: "mitm.auto-quic-block",
                                                fallback: true, issues: &issues)
        config.skipServerCertVerify = ConfigValue.bool(raw, "skip-server-cert-verify",
                                                       path: "mitm.skip-server-cert-verify",
                                                       fallback: false, issues: &issues)
        config.caTrusted = ConfigValue.bool(raw, "ca-trusted", path: "mitm.ca-trusted",
                                            fallback: false, issues: &issues)
        config.hostname = ConfigValue.stringList(raw, "hostname",
                                                 path: "mitm.hostname", issues: &issues)
        config.caCertificatePath = ConfigValue.string(raw, "ca-cert-path",
                                                      path: "mitm.ca-cert-path",
                                                      issues: &issues)
        config.caKeyPath = ConfigValue.string(raw, "ca-key-path",
                                              path: "mitm.ca-key-path",
                                              issues: &issues)
        config.caP12 = ConfigValue.string(raw, "ca-p12",
                                          path: "mitm.ca-p12",
                                          issues: &issues) ?? ""
        config.caPassphrase = ConfigValue.string(raw, "ca-passphrase",
                                                 path: "mitm.ca-passphrase",
                                                 issues: &issues) ?? ""
        config.upstreamCAPEM = ConfigValue.string(raw, "upstream-ca-pem",
                                                  path: "mitm.upstream-ca-pem",
                                                  issues: &issues) ?? ""
        config.upstreamCAPath = ConfigValue.string(raw, "upstream-ca-path",
                                                   path: "mitm.upstream-ca-path",
                                                   issues: &issues)
        if let rawCerts = raw["server-certs"] as? [[String: Any]] {
            for (index, item) in rawCerts.enumerated() {
                let host = (item["hostname"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
                let cert = (item["cert-pem"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
                let key = (item["key-pem"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
                guard !host.isEmpty, !cert.isEmpty, !key.isEmpty else {
                    issues.append(.error("mitm.server-certs[\(index)]",
                                         "自定义服务器证书缺少 hostname / cert-pem / key-pem"))
                    continue
                }
                config.serverCertificates.append(.init(hostname: host, certPEM: cert, keyPEM: key))
            }
        }
        config.scriptRequest = ConfigValue.string(raw, "script-request",
                                                  path: "mitm.script-request",
                                                  issues: &issues) ?? ""
        config.scriptResponse = ConfigValue.string(raw, "script-response",
                                                   path: "mitm.script-response",
                                                   issues: &issues) ?? ""

        // 开了 MITM 却没有解密名单：功能上等于没开。这是最常见的配置错误，
        // 必须明确提示，否则用户会一直在等「为什么没有 URL」。
        if config.enabled, config.hostname.isEmpty {
            issues.append(.warning("mitm.hostname",
                                   "MITM 已启用但 hostname 为空，不会有任何流量被解密"))
        }
        for (index, bad) in config.hostList.invalid.enumerated() {
            issues.append(.error("mitm.hostname[bad\(index)]",
                                 "无法解析的 host 条目「\(bad)」"))
        }
        return (config, issues)
    }
}

/// 配置值读取的小工具。统一处理「类型不对」的报错，避免每个字段写一遍。
enum ConfigValue {
    static func bool(_ raw: [String: Any], _ key: String, path: String,
                     fallback: Bool, issues: inout [ConfigIssue]) -> Bool {
        guard let value = raw[key] else { return fallback }
        if let bool = value as? Bool { return bool }
        // JSON 里数字 0/1 也可能是开关；接受但提示，避免用户以为写了就生效。
        if let number = value as? NSNumber {
            issues.append(.warning(path, "期望布尔值，得到数字 \(number)；按是否非零处理"))
            return number.boolValue
        }
        if let text = value as? String {
            let lower = text.lowercased()
            if ["true", "yes", "1", "on"].contains(lower) { return true }
            if ["false", "no", "0", "off"].contains(lower) { return false }
        }
        issues.append(.error(path, "期望布尔值，得到 \(type(of: value))；使用默认值 \(fallback)"))
        return fallback
    }

    static func string(_ raw: [String: Any], _ key: String, path: String,
                       issues: inout [ConfigIssue]) -> String? {
        guard let value = raw[key] else { return nil }
        guard let text = value as? String, !text.isEmpty else {
            issues.append(.error(path, "期望非空字符串，得到 \(type(of: value))；已忽略"))
            return nil
        }
        return text
    }

    static func int(_ raw: [String: Any], _ key: String, path: String,
                    fallback: Int, allowZero: Bool = true,
                    issues: inout [ConfigIssue]) -> Int {
        guard let value = raw[key] else { return fallback }
        let number: Int?
        if let int = value as? Int {
            number = int
        } else if let double = value as? Double {
            number = Int(double)
        } else if let text = value as? String {
            number = Int(text)
        } else {
            number = nil
        }
        guard let number else {
            issues.append(.error(path, "期望整数，得到 \(type(of: value))；使用默认值 \(fallback)"))
            return fallback
        }
        if number < 0 || (!allowZero && number == 0) {
            issues.append(.error(path, allowZero ? "不能为负数，按 0（不限）处理"
                                                : "必须大于 0，使用默认值 \(fallback)"))
            return allowZero ? 0 : fallback
        }
        return number
    }

    static func uint64(_ raw: [String: Any], _ key: String, path: String,
                       fallback: UInt64, issues: inout [ConfigIssue]) -> UInt64 {
        let value = int(raw, key, path: path, fallback: Int(clamping: fallback),
                        issues: &issues)
        return UInt64(max(0, value))
    }

    /// 字符串列表。同时接受 JSON 数组与逗号分隔字符串——手写配置时后者更常见。
    static func stringList(_ raw: [String: Any], _ key: String, path: String,
                           issues: inout [ConfigIssue]) -> [String] {
        guard let value = raw[key] else { return [] }
        if let list = value as? [String] {
            return list.map { $0.trimmingCharacters(in: .whitespaces) }
                .filter { !$0.isEmpty }
        }
        if let text = value as? String {
            return text.split(separator: ",")
                .map { $0.trimmingCharacters(in: .whitespaces) }
                .filter { !$0.isEmpty }
        }
        if let list = value as? [Any] {
            // JSON 数组里混进了非字符串：逐项报错，保留能用的。
            var out: [String] = []
            for (index, item) in list.enumerated() {
                if let text = item as? String, !text.isEmpty {
                    out.append(text)
                } else {
                    issues.append(.error("\(path)[\(index)]",
                                         "期望字符串，得到 \(type(of: item))；已忽略"))
                }
            }
            return out
        }
        issues.append(.error(path, "期望字符串列表，得到 \(type(of: value))；已忽略"))
        return []
    }
}
