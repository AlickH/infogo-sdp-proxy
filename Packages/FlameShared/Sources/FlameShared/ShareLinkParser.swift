import Foundation

/// 分享链接订阅（base64 节点列表）的解析。
///
/// 机场订阅的常见形态之一：整份内容是一段 base64，解码后每行一个分享链接，
/// 形如 `hysteria2://...`、`vless://...`、`ss://...`。它和 Clash YAML / Surge
/// 分段是并列的第三种格式——机场按 UA 返回不同格式，同一个链接用浏览器 UA
/// 取就是 base64，用 `clash.meta` 取才是 YAML。
///
/// 只解析能用原生 dialer 拨起来的协议；解不出来的行跳过而不是整份失败：
/// 订阅里常混着机场自己的标记节点，丢掉一条不该让整份配置不可用。
public enum ShareLinkParser {
    /// 内容是否像 base64 分享链接列表（而不是 YAML / Surge 分段）。
    public static func looksLikeShareLinks(_ text: String) -> Bool {
        guard let decoded = decodeBase64(text) else { return false }
        return decoded.split(whereSeparator: \.isNewline)
            .contains { line in
                let trimmed = line.trimmingCharacters(in: .whitespaces)
                return trimmed.contains("://")
                    && supportedSchemes.contains(where: { trimmed.lowercased().hasPrefix($0) })
            }
    }

    /// 解析成节点列表。非分享链接格式返回 nil（由上层继续尝试其它格式）。
    public static func parse(_ text: String) -> [Profile.Proxy]? {
        guard let decoded = decodeBase64(text) else { return nil }
        return parseDecodedLines(decoded)
    }

    /// 解析明文单条或多条分享链接（未经过 base64 包装）。
    public static func parsePlaintext(_ text: String) -> [Profile.Proxy]? {
        parseDecodedLines(text)
    }

    /// 解析单条分享链接。
    public static func parseSingleLine(_ line: String) -> Profile.Proxy? {
        let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        return parseLink(trimmed)
    }

    private static func parseDecodedLines(_ text: String) -> [Profile.Proxy]? {
        var proxies: [Profile.Proxy] = []
        var seen = Set<String>()
        for rawLine in text.split(whereSeparator: \.isNewline) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            guard !line.isEmpty, let proxy = parseLink(line) else { continue }
            // 机场常塞「剩余流量」「套餐到期」这类同名垃圾节点，重名会互相覆盖。
            let baseName = proxy.name.isEmpty
                ? (proxy.fields["server"].map { "\(proxy.type)-\($0)" } ?? proxy.type)
                : proxy.name
            var name = baseName
            var n = 1
            while seen.contains(name) {
                n += 1
                name = "\(baseName) (\(n))"
            }
            seen.insert(name)
            var copy = proxy
            copy.name = name
            proxies.append(copy)
        }
        return proxies.isEmpty ? nil : proxies
    }

    // MARK: - 基解码

    /// 宽松的 base64 解码：去掉换行与空白，兼容无 padding 的写法。
    ///
    /// 内容本身可能是二进制，先按 UTF-8 解出来看有没有 `://`；解不出
    /// 可读文本就当作不是 base64。
    private static func decodeBase64(_ text: String) -> String? {
        let stripped = text.filter { !$0.isWhitespace }
        guard !stripped.isEmpty else { return nil }
        // 明显的 YAML / Surge 分段直接退出，省得白解一遍。
        if stripped.contains(":") && (text.contains("[General]") || text.hasPrefix("proxies:")
            || text.hasPrefix("mixed-port:") || text.contains("\nproxies:")) {
            return nil
        }
        var padded = stripped
        let remainder = padded.count % 4
        if remainder != 0 { padded += String(repeating: "=", count: 4 - remainder) }
        guard let data = Data(base64Encoded: padded, options: [.ignoreUnknownCharacters]),
              let decoded = String(data: data, encoding: .utf8) else { return nil }
        guard decoded.contains("://") else { return nil }
        return decoded
    }

    // MARK: - 单条链接

    private static let supportedSchemes = [
        "hysteria2://", "hy2://", "hysteria://", "vless://", "vmess://",
        "trojan://", "ss://", "anytls://", "tuic://", "socks5://", "http://",
    ]

    private static func parseLink(_ line: String) -> Profile.Proxy? {
        let lower = line.lowercased()
        if lower.hasPrefix("hysteria2://") || lower.hasPrefix("hy2://") {
            return parseHysteria2(line)
        }
        if lower.hasPrefix("hysteria://") { return parseHysteria1(line) }
        if lower.hasPrefix("vless://") { return parseVLESS(line) }
        if lower.hasPrefix("vmess://") { return parseVMess(line) }
        if lower.hasPrefix("trojan://") { return parseTrojan(line) }
        if lower.hasPrefix("ss://") { return parseShadowsocks(line) }
        if lower.hasPrefix("anytls://") { return parseAnyTLS(line) }
        if lower.hasPrefix("tuic://") { return parseTUIC(line) }
        return nil
    }

    private static func parseHysteria2(_ line: String) -> Profile.Proxy? {
        guard let u = decompose(line, scheme: "hysteria2://") ?? decompose(line, scheme: "hy2://"),
              let host = u.host, !host.isEmpty else { return nil }
        var fields: [String: String] = [
            "server": host,
            "port": String(u.port ?? 443),
            "password": u.user,
        ]
        if let sni = u.query["sni"], !sni.isEmpty { fields["sni"] = sni }
        if u.query["insecure"] == "1" || u.query["insecure"] == "true" {
            fields["skip-cert-verify"] = "true"
        }
        if let obfs = u.query["obfs"], !obfs.isEmpty {
            fields["obfs"] = obfs
            if let password = u.query["obfs-password"] { fields["obfs-password"] = password }
        }
        if let ports = base64URLDecode(u.query["mport"] ?? ""), !ports.isEmpty {
            fields["ports"] = ports
        }
        if u.query["alpn"] != nil { fields["alpn"] = u.query["alpn"] }
        return Profile.Proxy(name: u.fragment, type: "hysteria2", fields: fields)
    }

    private static func parseHysteria1(_ line: String) -> Profile.Proxy? {
        guard let u = decompose(line, scheme: "hysteria://"),
              let host = u.host, !host.isEmpty else { return nil }
        var fields: [String: String] = [
            "server": host,
            "port": String(u.port ?? 443),
            "auth-str": u.user,
        ]
        for key in ["protocol", "obfs", "alpn", "up", "down", "sni"] {
            if let v = u.query[key], !v.isEmpty { fields[key] = v }
        }
        if u.query["insecure"] == "1" { fields["skip-cert-verify"] = "true" }
        return Profile.Proxy(name: u.fragment, type: "hysteria", fields: fields)
    }

    private static func parseVLESS(_ line: String) -> Profile.Proxy? {
        guard let u = decompose(line, scheme: "vless://"),
              let host = u.host, !host.isEmpty, !u.user.isEmpty else { return nil }
        var fields: [String: String] = [
            "server": host,
            "port": String(u.port ?? 443),
            "uuid": u.user,
        ]
        let q = u.query
        if q["security"] == "tls" || q["security"] == "reality" { fields["tls"] = "true" }
        if let sni = q["sni"] ?? q["servername"], !sni.isEmpty { fields["servername"] = sni }
        if q["security"] == "reality" {
            fields["reality-opts"] = ""
            if let pbk = q["pbk"] { fields["reality-public-key"] = pbk }
            if let sid = q["sid"] { fields["reality-short-id"] = sid }
        }
        if let flow = q["flow"], !flow.isEmpty { fields["flow"] = flow }
        if let fp = q["fp"], !fp.isEmpty { fields["client-fingerprint"] = fp }
        if let network = q["type"], network != "tcp", !network.isEmpty {
            fields["network"] = network
            if let path = q["path"] { fields["ws-path"] = path }
            if let hostHeader = q["host"] { fields["ws-headers.Host"] = hostHeader }
            if let serviceName = q["serviceName"] { fields["grpc-service-name"] = serviceName }
        }
        if let alpn = q["alpn"], !alpn.isEmpty { fields["alpn"] = alpn }
        if q["allowInsecure"] == "1" { fields["skip-cert-verify"] = "true" }
        return Profile.Proxy(name: u.fragment, type: "vless", fields: fields)
    }

    private static func parseTrojan(_ line: String) -> Profile.Proxy? {
        guard let u = decompose(line, scheme: "trojan://"),
              let host = u.host, !host.isEmpty else { return nil }
        var fields: [String: String] = [
            "server": host,
            "port": String(u.port ?? 443),
            "password": u.user,
        ]
        if let sni = u.query["sni"], !sni.isEmpty { fields["sni"] = sni }
        if u.query["allowInsecure"] == "1" { fields["skip-cert-verify"] = "true" }
        if let network = u.query["type"], network == "ws" {
            fields["network"] = "ws"
            if let path = u.query["path"] { fields["ws-path"] = path }
        }
        return Profile.Proxy(name: u.fragment, type: "trojan", fields: fields)
    }

    private static func parseShadowsocks(_ line: String) -> Profile.Proxy? {
        var body = line
        var fragment = ""
        if let hash = body.firstIndex(of: "#") {
            fragment = decodeComponent(String(body[body.index(after: hash)...]))
            body = String(body[..<hash])
        }
        let rest = String(body.dropFirst("ss://".count))
        // SIP002：`method:password@host:port`；旧式：整段 base64。
        var method = "", password = "", host = "", port = ""
        if let at = rest.lastIndex(of: "@") {
            let userInfo = String(rest[rest.startIndex..<at])
            let hostPart = String(rest[rest.index(after: at)...])
            let decodedUser: String
            if let data = Data(base64Encoded: padBase64(userInfo)),
               let s = String(data: data, encoding: .utf8) {
                decodedUser = s
            } else {
                decodedUser = decodeComponent(userInfo)
            }
            let parts = decodedUser.split(separator: ":", maxSplits: 1).map(String.init)
            guard parts.count == 2 else { return nil }
            method = parts[0]
            password = parts[1]
            let hp = hostPart.split(separator: ":", maxSplits: 1).map(String.init)
            guard hp.count == 2 else { return nil }
            host = hp[0]
            port = hp[1].split(separator: "/").first.map(String.init) ?? hp[1]
        } else if let data = Data(base64Encoded: padBase64(rest.split(separator: "?").first.map(String.init) ?? rest)),
                  let decoded = String(data: data, encoding: .utf8) {
            let parts = decoded.split(separator: "@", maxSplits: 1).map(String.init)
            guard parts.count == 2 else { return nil }
            let cred = parts[0].split(separator: ":", maxSplits: 1).map(String.init)
            let hp = parts[1].split(separator: ":", maxSplits: 1).map(String.init)
            guard cred.count == 2, hp.count == 2 else { return nil }
            method = cred[0]; password = cred[1]
            host = hp[0]; port = hp[1]
        } else {
            return nil
        }
        guard !host.isEmpty, Int(port) != nil else { return nil }
        return Profile.Proxy(name: fragment.isEmpty ? host : fragment, type: "ss",
                             fields: ["server": host, "port": port,
                                      "cipher": method, "password": password])
    }

    private static func parseAnyTLS(_ line: String) -> Profile.Proxy? {
        guard let u = decompose(line, scheme: "anytls://"),
              let host = u.host, !host.isEmpty else { return nil }
        var fields: [String: String] = [
            "server": host,
            "port": String(u.port ?? 443),
            "password": u.user,
        ]
        if let sni = u.query["sni"], !sni.isEmpty { fields["sni"] = sni }
        if u.query["insecure"] == "1" { fields["skip-cert-verify"] = "true" }
        return Profile.Proxy(name: u.fragment, type: "anytls", fields: fields)
    }

    private static func parseTUIC(_ line: String) -> Profile.Proxy? {
        guard let u = decompose(line, scheme: "tuic://"),
              let host = u.host, !host.isEmpty else { return nil }
        let cred = u.user.split(separator: ":", maxSplits: 1).map(String.init)
        var fields: [String: String] = [
            "server": host,
            "port": String(u.port ?? 443),
            "uuid": cred.first ?? u.user,
        ]
        if cred.count == 2 { fields["password"] = cred[1] }
        if let sni = u.query["sni"], !sni.isEmpty { fields["sni"] = sni }
        if u.query["allow_insecure"] == "1" { fields["skip-cert-verify"] = "true" }
        if let alpn = u.query["alpn"], !alpn.isEmpty { fields["alpn"] = alpn }
        return Profile.Proxy(name: u.fragment, type: "tuic", fields: fields)
    }

    /// VMess 用整段 base64 的 JSON（v2rayN 格式）。
    private static func parseVMess(_ line: String) -> Profile.Proxy? {
        let payload = String(line.dropFirst("vmess://".count))
        guard let data = Data(base64Encoded: padBase64(payload)),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return nil
        }
        func str(_ key: String) -> String {
            if let s = obj[key] as? String { return s }
            if let n = obj[key] as? NSNumber { return n.stringValue }
            return ""
        }
        let host = str("add")
        guard !host.isEmpty else { return nil }
        var fields: [String: String] = [
            "server": host,
            "port": str("port").isEmpty ? "443" : str("port"),
            "uuid": str("id"),
            "cipher": str("scy").isEmpty ? "auto" : str("scy"),
        ]
        if str("tls") == "tls" { fields["tls"] = "true" }
        if !str("sni").isEmpty { fields["servername"] = str("sni") }
        if !str("host").isEmpty { fields["ws-headers.Host"] = str("host") }
        let net = str("net")
        if !net.isEmpty, net != "tcp" {
            fields["network"] = net
            if !str("path").isEmpty { fields["ws-path"] = str("path") }
        }
        if !str("alpn").isEmpty { fields["alpn"] = str("alpn") }
        if str("allowInsecure") == "1" || str("skip-cert-verify") == "true" {
            fields["skip-cert-verify"] = "true"
        }
        let name = str("ps").isEmpty ? host : str("ps")
        return Profile.Proxy(name: name, type: "vmess", fields: fields)
    }

    // MARK: - URL 拆解

    private struct Parts {
        var user: String
        var host: String?
        var port: Int?
        var query: [String: String]
        var fragment: String
    }

    /// 手写拆解而不是用 `URLComponents`：分享链接里的 fragment 可能是
    /// 百分号编码的中文节点名，`@` 与 `?` 也可能出现在 fragment 里，
    /// `URLComponents` 对这些情况处理不一致。
    private static func decompose(_ line: String, scheme: String) -> Parts? {
        var rest = String(line.dropFirst(scheme.count))
        var fragment = ""
        if let hash = rest.firstIndex(of: "#") {
            fragment = decodeComponent(String(rest[rest.index(after: hash)...]))
            rest = String(rest[..<hash])
        }
        var query: [String: String] = [:]
        if let q = rest.firstIndex(of: "?") {
            let queryString = String(rest[rest.index(after: q)...])
            rest = String(rest[..<q])
            for pair in queryString.split(separator: "&") {
                let kv = pair.split(separator: "=", maxSplits: 1).map(String.init)
                guard let k = kv.first else { continue }
                query[k] = kv.count == 2 ? decodeComponent(kv[1]) : ""
            }
        }
        var user = ""
        var hostPort = rest
        if let at = rest.lastIndex(of: "@") {
            user = decodeComponent(String(rest[rest.startIndex..<at]))
            hostPort = String(rest[rest.index(after: at)...])
        }
        var host: String?
        var port: Int?
        // IPv6 字面量在方括号里
        if hostPort.hasPrefix("[") , let close = hostPort.firstIndex(of: "]") {
            host = String(hostPort[hostPort.index(after: hostPort.startIndex)..<close])
            let after = hostPort[hostPort.index(after: close)...]
            if after.hasPrefix(":") { port = Int(after.dropFirst()) }
        } else {
            let hp = hostPort.split(separator: ":", maxSplits: 1).map(String.init)
            host = hp.first
            if hp.count == 2 { port = Int(hp[1].split(separator: "/").first.map(String.init) ?? hp[1]) }
        }
        return Parts(user: user, host: host, port: port,
                     query: query, fragment: fragment)
    }

    private static func decodeComponent(_ s: String) -> String {
        s.removingPercentEncoding ?? s
    }

    private static func padBase64(_ s: String) -> String {
        var out = s.trimmingCharacters(in: .whitespacesAndNewlines)
        while out.count % 4 != 0 { out += "=" }
        return out
    }

    private static func base64URLDecode(_ s: String) -> String? {
        guard !s.isEmpty else { return nil }
        var v = s.replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        guard let data = Data(base64Encoded: padBase64(v)),
              let text = String(data: data, encoding: .utf8) else { return nil }
        v = text
        return v.isEmpty ? nil : v
    }
}
