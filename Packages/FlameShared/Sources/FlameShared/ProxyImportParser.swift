import Foundation

/// 解析 OpenVPN `.ovpn` 客户端配置文件，输出与 `Profile.Proxy.schema(for: "openvpn")` 对齐的字段字典。
public enum OVPNConfigParser {
    private static let inlineTags: [String: String] = [
        "ca": "ca",
        "cert": "cert",
        "key": "key",
        "tls-auth": "tls-auth",
        "tls-crypt": "tls-crypt",
        "tls-crypt-v2": "tls-crypt-v2",
    ]

    public static func looksLikeOVPN(_ raw: String) -> Bool {
        let lower = raw.lowercased()
        let hasInline = lower.contains("<ca>") || lower.contains("<cert>")
            || lower.contains("<key>") || lower.contains("<tls-crypt>")
            || lower.contains("<tls-auth>")
        let hasRemote = raw.split(whereSeparator: \.isNewline).contains { line in
            let t = line.trimmingCharacters(in: .whitespaces).lowercased()
            return t.hasPrefix("remote ") || t == "client" || t.hasPrefix("dev tun")
        }
        return hasInline || (hasRemote && (lower.contains("dev ") || lower.contains("proto ") || lower.contains("cipher ") || lower.contains("data-ciphers ")))
    }

    public static func suggestedName(from raw: String, fileName: String? = nil) -> String {
        if let fileName {
            let stem = URL(fileURLWithPath: fileName).deletingPathExtension().lastPathComponent
                .trimmingCharacters(in: .whitespacesAndNewlines)
            if !stem.isEmpty { return stem }
        }
        if let fields = parse(raw), let server = fields["server"], !server.isEmpty {
            return "OpenVPN (\(server))"
        }
        return "OpenVPN"
    }

    public static func parse(_ raw: String) -> [String: String]? {
        let normalized = raw.replacingOccurrences(of: "\r\n", with: "\n")
            .replacingOccurrences(of: "\r", with: "\n")
        let lines = normalized.components(separatedBy: "\n")

        var fields: [String: String] = [:]
        var routes: [String] = []
        var dnsServers: [String] = []

        var activeTag: String?
        var tagBuffer: [String] = []

        for rawLine in lines {
            let trimmed = rawLine.trimmingCharacters(in: .whitespaces)

            if let tag = activeTag {
                if trimmed.lowercased() == "</\(tag)>" {
                    if let fieldKey = inlineTags[tag] {
                        let body = tagBuffer.joined(separator: "\n")
                            .trimmingCharacters(in: .whitespacesAndNewlines)
                        if !body.isEmpty {
                            fields[fieldKey] = body
                        }
                    }
                    activeTag = nil
                    tagBuffer = []
                } else {
                    tagBuffer.append(rawLine)
                }
                continue
            }

            if trimmed.isEmpty || trimmed.hasPrefix("#") || trimmed.hasPrefix(";") {
                continue
            }

            if trimmed.hasPrefix("<") && trimmed.hasSuffix(">") {
                let inner = String(trimmed.dropFirst().dropLast()).lowercased()
                if inlineTags[inner] != nil {
                    activeTag = inner
                    tagBuffer = []
                    continue
                }
            }

            let tokens = tokenizeDirective(trimmed)
            guard let directive = tokens.first?.lowercased() else { continue }
            let args = Array(tokens.dropFirst())

            switch directive {
            case "remote":
                // 只取第一条 remote 作为主服务器
                if fields["server"] == nil, let host = args.first, !host.isEmpty {
                    fields["server"] = host
                    if args.count >= 2, Int(args[1]) != nil {
                        fields["port"] = args[1]
                    }
                    if args.count >= 3, let proto = normalizeProto(args[2]) {
                        fields["proto"] = proto
                    }
                }
            case "port":
                if fields["port"] == nil, let p = args.first, Int(p) != nil {
                    fields["port"] = p
                }
            case "proto":
                if fields["proto"] == nil, let rawProto = args.first, let proto = normalizeProto(rawProto) {
                    fields["proto"] = proto
                }
            case "cipher":
                if let v = args.first, !v.isEmpty { fields["cipher"] = v }
            case "data-ciphers":
                if let v = args.first, !v.isEmpty { fields["data-ciphers"] = v }
            case "data-ciphers-fallback":
                if let v = args.first, !v.isEmpty { fields["data-ciphers-fallback"] = v }
            case "auth":
                if let v = args.first, !v.isEmpty { fields["auth"] = v.uppercased() }
            case "tls-version-min":
                if let v = args.first, !v.isEmpty { fields["tls-version-min"] = v }
            case "key-direction":
                if let v = args.first, !v.isEmpty { fields["key-direction"] = v }
            case "tun-mtu", "link-mtu":
                if fields["mtu"] == nil, let v = args.first, Int(v) != nil {
                    fields["mtu"] = v
                }
            case "keepalive":
                if let interval = args.first, Int(interval) != nil {
                    fields["ping"] = interval
                }
            case "ping":
                if fields["ping"] == nil, let interval = args.first, Int(interval) != nil {
                    fields["ping"] = interval
                }
            case "ifconfig":
                if args.count >= 2 {
                    if let cidr = toCIDR(ip: args[0], mask: args[1]) {
                        fields["address"] = cidr
                    } else {
                        fields["address"] = args[0]
                    }
                } else if let ip = args.first, !ip.isEmpty {
                    fields["address"] = ip
                }
            case "route":
                if args.count >= 2, let cidr = toCIDR(ip: args[0], mask: args[1]) {
                    routes.append(cidr)
                } else if let net = args.first, !net.isEmpty {
                    routes.append(net.contains("/") ? net : "\(net)/32")
                }
            case "dhcp-option":
                if args.count >= 2, args[0].uppercased() == "DNS" {
                    dnsServers.append(args[1])
                }
            case "ca", "cert", "key", "tls-crypt", "tls-crypt-v2":
                if let path = args.first, !path.isEmpty, path != "[inline]", fields[directive] == nil {
                    fields[directive] = path
                }
            case "tls-auth":
                if let path = args.first, !path.isEmpty, path != "[inline]", fields["tls-auth"] == nil {
                    fields["tls-auth"] = path
                }
                if args.count >= 2, fields["key-direction"] == nil {
                    fields["key-direction"] = args[1]
                }
            default:
                break
            }
        }

        if !routes.isEmpty {
            fields["routes"] = routes.joined(separator: ",")
        }
        if !dnsServers.isEmpty {
            fields["dns"] = dnsServers.joined(separator: ",")
        }

        guard let server = fields["server"], !server.isEmpty else {
            return nil
        }
        if fields["port"] == nil {
            fields["port"] = "1194"
        }
        return fields
    }

    private static func normalizeProto(_ raw: String) -> String? {
        let lower = raw.trimmingCharacters(in: .whitespaces).lowercased()
        if lower.hasPrefix("udp") { return "udp" }
        if lower.hasPrefix("tcp") { return "tcp" }
        return nil
    }

    private static func toCIDR(ip: String, mask: String) -> String? {
        if ip.contains("/") { return ip }
        let octets = mask.split(separator: ".").compactMap { UInt8($0) }
        guard octets.count == 4 else { return nil }
        var prefix = 0
        var zeroSeen = false
        for byte in octets {
            for bit in (0..<8).reversed() {
                let set = (byte & (1 << bit)) != 0
                if set {
                    if zeroSeen { return nil }
                    prefix += 1
                } else {
                    zeroSeen = true
                }
            }
        }
        return "\(ip)/\(prefix)"
    }

    private static func tokenizeDirective(_ line: String) -> [String] {
        var tokens: [String] = []
        var current = ""
        var quote: Character?
        var escaped = false

        for ch in line {
            if escaped {
                current.append(ch)
                escaped = false
                continue
            }
            if ch == "\\" && quote != "'" {
                escaped = true
                continue
            }
            if let q = quote {
                if ch == q {
                    quote = nil
                } else {
                    current.append(ch)
                }
            } else if ch == "\"" || ch == "'" {
                quote = ch
            } else if ch == "#" || ch == ";" {
                break
            } else if ch.isWhitespace {
                if !current.isEmpty {
                    tokens.append(current)
                    current = ""
                }
            } else {
                current.append(ch)
            }
        }
        if !current.isEmpty {
            tokens.append(current)
        }
        return tokens
    }
}

/// 解析 `wg-quick`（`[Interface]` / `[Peer]`）配置文本。
public enum WGQuickParser {
    public static func parse(_ text: String) -> [String: String]? {
        var fields: [String: String] = [:]
        var section = ""
        for raw in text.components(separatedBy: .newlines) {
            let line = raw.trimmingCharacters(in: .whitespaces)
            if line.isEmpty || line.hasPrefix("#") { continue }
            if line.hasPrefix("[") {
                section = line.lowercased()
                continue
            }
            let parts = line.split(separator: "=", maxSplits: 1).map {
                $0.trimmingCharacters(in: .whitespaces)
            }
            guard parts.count == 2 else { continue }
            let key = parts[0].lowercased()
            let value = parts[1]
            switch (section, key) {
            case ("[interface]", "privatekey"): fields["privateKey"] = value
            case ("[interface]", "address"): fields["address"] = value
            case ("[interface]", "dns"): fields["dns"] = value
            case ("[interface]", "mtu"): fields["mtu"] = value
            case ("[peer]", "publickey"): fields["peerPublicKey"] = value
            case ("[peer]", "endpoint"): fields["endpoint"] = value
            case ("[peer]", "allowedips"): fields["allowedIPs"] = value
            case ("[peer]", "persistentkeepalive"): fields["keepalive"] = value
            case ("[peer]", "presharedkey"): fields["presharedKey"] = value
            default: break
            }
        }
        guard !(fields["privateKey"] ?? "").isEmpty,
              !(fields["peerPublicKey"] ?? "").isEmpty,
              !(fields["endpoint"] ?? "").isEmpty else {
            return nil
        }
        return fields
    }
}

/// 解析 EasyTier 官方 `.toml` 配置或 `easytier-core` 启动命令行。
public enum EasyTierConfigParser {
    public static func parse(_ raw: String) -> [String: String]? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        if looksLikeCLI(trimmed) {
            return parseCLI(trimmed)
        }
        return parseTOML(trimmed)
    }

    private static func looksLikeCLI(_ text: String) -> Bool {
        let lower = text.lowercased()
        if lower.hasPrefix("easytier") || lower.contains("easytier-core") { return true }
        return text.contains("--network-name")
            || text.contains("--network-secret")
            || text.contains("--peers")
            || text.contains("--ipv4")
            || text.contains(" -p ")
    }

    private static func parseCLI(_ raw: String) -> [String: String]? {
        let normalized = raw.replacingOccurrences(of: "\\\n", with: " ")
        let tokens = tokenizeCLI(normalized)
        var fields: [String: String] = [:]
        var peers: [String] = []
        var listeners: [String] = []
        var mappedListeners: [String] = []
        var advertisedRoutes: [String] = []
        var manualRoutes: [String] = []
        var exitNodes: [String] = []
        var stunServers: [String] = []

        func splitList(_ s: String) -> [String] {
            s.split(separator: ",").map { String($0).trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
        }

        var i = 0
        while i < tokens.count {
            var tok = tokens[i]
            var inlineVal: String?
            if tok.hasPrefix("--"), let eq = tok.firstIndex(of: "=") {
                inlineVal = String(tok[tok.index(after: eq)...])
                tok = String(tok[..<eq])
            }
            func nextVal() -> String? {
                if let inlineVal { return inlineVal }
                if i + 1 < tokens.count {
                    i += 1
                    return tokens[i]
                }
                return nil
            }
            func nextBool() -> String {
                if let inlineVal { return normalizeBool(inlineVal) }
                if i + 1 < tokens.count {
                    let peek = tokens[i + 1].lowercased()
                    if peek == "true" || peek == "false" || peek == "1" || peek == "0" {
                        i += 1
                        return normalizeBool(peek)
                    }
                }
                return "true"
            }

            switch tok {
            case "--network-name":
                if let v = nextVal() { fields["network-name"] = v }
            case "--network-secret":
                if let v = nextVal() { fields["network-secret"] = v }
            case "--instance-name", "--hostname":
                if let v = nextVal() { fields["instance-name"] = v }
            case "-i", "--ipv4":
                if let v = nextVal() { fields["virtual-ipv4"] = v }
            case "-d", "--dhcp":
                fields["dhcp"] = nextBool()
            case "-p", "--peers":
                if let v = nextVal() { peers.append(contentsOf: splitList(v)) }
            case "-l", "--listeners":
                if let v = nextVal() { listeners.append(contentsOf: splitList(v)) }
            case "--mapped-listeners":
                if let v = nextVal() { mappedListeners.append(contentsOf: splitList(v)) }
            case "-n", "--proxy-networks":
                if let v = nextVal() { advertisedRoutes.append(contentsOf: splitList(v)) }
            case "--manual-routes", "--routes":
                if let v = nextVal() { manualRoutes.append(contentsOf: splitList(v)) }
            case "--exit-nodes":
                if let v = nextVal() { exitNodes.append(contentsOf: splitList(v)) }
            case "--stun-servers":
                if let v = nextVal() { stunServers.append(contentsOf: splitList(v)) }
            case "--mtu":
                if let v = nextVal() { fields["mtu"] = v }
            case "--encryption-algorithm":
                if let v = nextVal() { fields["encryption-algorithm"] = v }
            case "--disable-encryption":
                fields["disable-encryption"] = nextBool()
            case "--private-mode", "--secure-mode":
                fields["secure-mode"] = nextBool()
            case "--disable-p2p":
                fields["disable-p2p"] = nextBool()
            case "--p2p-only":
                fields["p2p-only"] = nextBool()
            case "--disable-udp-hole-punching":
                fields["disable-udp-hole-punching"] = nextBool()
            case "--disable-tcp-hole-punching":
                fields["disable-tcp-hole-punching"] = nextBool()
            case "--enable-kcp-proxy":
                fields["enable-kcp-proxy"] = nextBool()
            case "--disable-kcp-input":
                fields["disable-kcp-input"] = nextBool()
            case "--disable-relay-kcp":
                fields["disable-relay-kcp"] = nextBool()
            case "--latency-first":
                fields["latency-first"] = nextBool()
            case "--accept-dns", "--magic-dns":
                fields["magic-dns"] = nextBool()
            case "--tld-dns-zone", "--magic-dns-zone":
                if let v = nextVal() { fields["magic-dns-zone"] = v }
            default:
                break
            }
            i += 1
        }

        if !peers.isEmpty { fields["peers"] = peers.joined(separator: ",") }
        if !listeners.isEmpty { fields["listeners"] = listeners.joined(separator: ",") }
        if !mappedListeners.isEmpty { fields["mapped-listeners"] = mappedListeners.joined(separator: ",") }
        if !advertisedRoutes.isEmpty { fields["advertised-routes"] = advertisedRoutes.joined(separator: ",") }
        if !manualRoutes.isEmpty { fields["routes"] = manualRoutes.joined(separator: ",") }
        if !exitNodes.isEmpty { fields["exit-nodes"] = exitNodes.joined(separator: ",") }
        if !stunServers.isEmpty { fields["stun-servers"] = stunServers.joined(separator: ",") }

        return isValidResult(fields) ? fields : nil
    }

    private static func parseTOML(_ raw: String) -> [String: String]? {
        var fields: [String: String] = [:]
        var peers: [String] = []
        var listeners: [String] = []
        var mappedListeners: [String] = []
        var advertisedRoutes: [String] = []
        var manualRoutes: [String] = []
        var exitNodes: [String] = []
        var stunServers: [String] = []

        var section = ""
        let lines = raw.components(separatedBy: .newlines)
        var idx = 0
        while idx < lines.count {
            let clean = stripTOMLComment(lines[idx]).trimmingCharacters(in: .whitespaces)
            idx += 1
            if clean.isEmpty { continue }

            if clean.hasPrefix("[[") && clean.hasSuffix("]]") {
                section = String(clean.dropFirst(2).dropLast(2))
                    .trimmingCharacters(in: .whitespaces).lowercased()
                continue
            }
            if clean.hasPrefix("[") && clean.hasSuffix("]") {
                section = String(clean.dropFirst().dropLast())
                    .trimmingCharacters(in: .whitespaces).lowercased()
                continue
            }
            guard let eq = clean.firstIndex(of: "=") else { continue }
            let key = String(clean[..<eq]).trimmingCharacters(in: .whitespaces).lowercased()
            var valueStr = String(clean[clean.index(after: eq)...]).trimmingCharacters(in: .whitespaces)

            if valueStr.hasPrefix("[") && !valueStr.contains("]") {
                while idx < lines.count {
                    let cont = stripTOMLComment(lines[idx]).trimmingCharacters(in: .whitespaces)
                    idx += 1
                    valueStr += " " + cont
                    if cont.contains("]") { break }
                }
            }

            if section == "peer" || section == "peers" {
                if key == "uri" || key == "url" {
                    let v = unquote(valueStr)
                    if !v.isEmpty { peers.append(v) }
                }
                continue
            }
            if section == "proxy_network" {
                if key == "cidr" {
                    let v = unquote(valueStr)
                    if !v.isEmpty { advertisedRoutes.append(v) }
                }
                continue
            }

            switch key {
            case "network_name", "network-name":
                fields["network-name"] = unquote(valueStr)
            case "network_secret", "network-secret":
                fields["network-secret"] = unquote(valueStr)
            case "instance_name", "instance-name", "hostname":
                fields["instance-name"] = unquote(valueStr)
            case "ipv4", "virtual_ipv4", "virtual-ipv4":
                fields["virtual-ipv4"] = unquote(valueStr)
            case "dhcp":
                fields["dhcp"] = normalizeBool(valueStr)
            case "peers":
                peers.append(contentsOf: parseTOMLArrayOrList(valueStr))
            case "listeners":
                listeners.append(contentsOf: parseTOMLArrayOrList(valueStr))
            case "mapped_listeners", "mapped-listeners":
                mappedListeners.append(contentsOf: parseTOMLArrayOrList(valueStr))
            case "routes", "manual_routes", "manual-routes":
                manualRoutes.append(contentsOf: parseTOMLArrayOrList(valueStr))
            case "advertised_routes", "advertised-routes", "proxy_networks", "proxy-networks":
                advertisedRoutes.append(contentsOf: parseTOMLArrayOrList(valueStr))
            case "exit_nodes", "exit-nodes":
                exitNodes.append(contentsOf: parseTOMLArrayOrList(valueStr))
            case "stun_servers", "stun-servers":
                stunServers.append(contentsOf: parseTOMLArrayOrList(valueStr))
            case "mtu":
                fields["mtu"] = unquote(valueStr)
            case "encryption_algorithm", "encryption-algorithm":
                fields["encryption-algorithm"] = unquote(valueStr)
            case "disable_encryption", "disable-encryption":
                fields["disable-encryption"] = normalizeBool(valueStr)
            case "private_mode", "private-mode", "secure_mode", "secure-mode":
                fields["secure-mode"] = normalizeBool(valueStr)
            case "secure_mode_private_key", "secure-mode-private-key":
                fields["secure-mode-private-key"] = unquote(valueStr)
            case "trusted_peer_public_keys", "trusted-peer-public-keys":
                let list = parseTOMLArrayOrList(valueStr)
                if !list.isEmpty { fields["trusted-peer-public-keys"] = list.joined(separator: ",") }
            case "latency_first", "latency-first":
                fields["latency-first"] = normalizeBool(valueStr)
            case "disable_p2p", "disable-p2p":
                fields["disable-p2p"] = normalizeBool(valueStr)
            case "p2p_only", "p2p-only":
                fields["p2p-only"] = normalizeBool(valueStr)
            case "disable_udp_hole_punching", "disable-udp-hole-punching":
                fields["disable-udp-hole-punching"] = normalizeBool(valueStr)
            case "disable_tcp_hole_punching", "disable-tcp-hole-punching":
                fields["disable-tcp-hole-punching"] = normalizeBool(valueStr)
            case "enable_kcp_proxy", "enable-kcp-proxy":
                fields["enable-kcp-proxy"] = normalizeBool(valueStr)
            case "disable_kcp_input", "disable-kcp-input":
                fields["disable-kcp-input"] = normalizeBool(valueStr)
            case "disable_relay_kcp", "disable-relay-kcp":
                fields["disable-relay-kcp"] = normalizeBool(valueStr)
            case "accept_dns", "magic_dns", "magic-dns":
                fields["magic-dns"] = normalizeBool(valueStr)
            case "tld_dns_zone", "magic_dns_zone", "magic-dns-zone":
                fields["magic-dns-zone"] = unquote(valueStr)
            default:
                break
            }
        }

        if !peers.isEmpty { fields["peers"] = peers.joined(separator: ",") }
        if !listeners.isEmpty { fields["listeners"] = listeners.joined(separator: ",") }
        if !mappedListeners.isEmpty { fields["mapped-listeners"] = mappedListeners.joined(separator: ",") }
        if !advertisedRoutes.isEmpty { fields["advertised-routes"] = advertisedRoutes.joined(separator: ",") }
        if !manualRoutes.isEmpty { fields["routes"] = manualRoutes.joined(separator: ",") }
        if !exitNodes.isEmpty { fields["exit-nodes"] = exitNodes.joined(separator: ",") }
        if !stunServers.isEmpty { fields["stun-servers"] = stunServers.joined(separator: ",") }

        return isValidResult(fields) ? fields : nil
    }

    private static func isValidResult(_ fields: [String: String]) -> Bool {
        let anchors = ["network-name", "peers", "virtual-ipv4", "dhcp", "listeners"]
        return anchors.contains { !(fields[$0] ?? "").isEmpty }
    }

    private static func stripTOMLComment(_ line: String) -> String {
        var inDouble = false
        var inSingle = false
        var escaped = false
        var out = ""
        for ch in line {
            if escaped {
                out.append(ch)
                escaped = false
                continue
            }
            if ch == "\\" && inDouble {
                out.append(ch)
                escaped = true
                continue
            }
            if ch == "\"" && !inSingle { inDouble.toggle() }
            else if ch == "'" && !inDouble { inSingle.toggle() }
            else if ch == "#" && !inDouble && !inSingle { break }
            out.append(ch)
        }
        return out
    }

    private static func unquote(_ s: String) -> String {
        let t = s.trimmingCharacters(in: .whitespaces)
        if t.count >= 2 && ((t.hasPrefix("\"") && t.hasSuffix("\"")) || (t.hasPrefix("'") && t.hasSuffix("'"))) {
            return String(t.dropFirst().dropLast())
        }
        return t
    }

    private static func normalizeBool(_ s: String) -> String {
        let lower = unquote(s).lowercased()
        if lower == "true" || lower == "1" || lower == "yes" { return "true" }
        return "false"
    }

    private static func parseTOMLArrayOrList(_ raw: String) -> [String] {
        var s = raw.trimmingCharacters(in: .whitespaces)
        if s.hasPrefix("[") && s.hasSuffix("]") {
            s = String(s.dropFirst().dropLast())
        }
        return s.split(separator: ",")
            .map { unquote(String($0)) }
            .filter { !$0.isEmpty }
    }

    private static func tokenizeCLI(_ input: String) -> [String] {
        var tokens: [String] = []
        var cur = ""
        var quote: Character?
        var escaped = false
        for ch in input {
            if escaped {
                cur.append(ch)
                escaped = false
                continue
            }
            if ch == "\\" && quote != "'" {
                escaped = true
                continue
            }
            if let q = quote {
                if ch == q { quote = nil } else { cur.append(ch) }
            } else if ch == "\"" || ch == "'" {
                quote = ch
            } else if ch.isWhitespace {
                if !cur.isEmpty { tokens.append(cur); cur = "" }
            } else {
                cur.append(ch)
            }
        }
        if !cur.isEmpty { tokens.append(cur) }
        return tokens
    }
}

/// 统一的单条/多条节点快速导入解析器：
/// 自动识别 `.ovpn`、明文/base64 分享链接、Surge `[Proxy]` 条目、`wg-quick` `.conf` 与 EasyTier `.toml`/CLI。
public enum ProxyLinkImporter {
    public static func parse(_ raw: String, defaultName: String? = nil, fileName: String? = nil) -> [Profile.Proxy] {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return [] }

        // 1. OpenVPN .ovpn 配置
        if OVPNConfigParser.looksLikeOVPN(trimmed),
           let fields = OVPNConfigParser.parse(trimmed) {
            let name = sanitizedName(defaultName)
                ?? OVPNConfigParser.suggestedName(from: trimmed, fileName: fileName)
            return [Profile.Proxy(name: name, type: "openvpn", fields: fields)]
        }

        // 2. 明文分享链接（单条或多条）
        if let plaintext = ShareLinkParser.parsePlaintext(trimmed), !plaintext.isEmpty {
            return applyDefaultNameIfSingle(plaintext, defaultName: defaultName)
        }

        // 3. Base64 分享链接列表
        if let decoded = ShareLinkParser.parse(trimmed), !decoded.isEmpty {
            return applyDefaultNameIfSingle(decoded, defaultName: defaultName)
        }

        // 4. Surge 完整段落或带 `[Proxy]` / `[WireGuard ...]` 的片段
        if trimmed.contains("[Proxy]") || trimmed.contains("[WireGuard ") {
            let parsed = ProfileSurge.parse(trimmed)
            if !parsed.proxies.isEmpty {
                return parsed.proxies
            }
        }

        // 5. 单条或多条 Surge `[Proxy]` 行（如 `name = zerotier, network-id=...`）
        var surgeLines: [Profile.Proxy] = []
        for rawLine in trimmed.split(whereSeparator: \.isNewline) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            if line.isEmpty || line.hasPrefix("#") || line.hasPrefix(";") || line.hasPrefix("//") || line.hasPrefix("[") {
                continue
            }
            if let p = ProfileSurge.parseSingleProxyLine(line) {
                surgeLines.append(p)
            }
        }
        if !surgeLines.isEmpty {
            return surgeLines
        }

        // 6. wg-quick `.conf`
        if let wgFields = WGQuickParser.parse(trimmed) {
            let name = sanitizedName(defaultName)
                ?? fileStem(fileName)
                ?? "WireGuard"
            return [Profile.Proxy(name: name, type: "wireguard", fields: wgFields)]
        }

        // 7. EasyTier `.toml` / CLI
        if let etFields = EasyTierConfigParser.parse(trimmed) {
            let name = sanitizedName(defaultName)
                ?? sanitizedName(etFields["instance-name"])
                ?? fileStem(fileName)
                ?? "EasyTier"
            return [Profile.Proxy(name: name, type: "easytier", fields: etFields)]
        }

        return []
    }

    private static func sanitizedName(_ s: String?) -> String? {
        guard let t = s?.trimmingCharacters(in: .whitespacesAndNewlines), !t.isEmpty else {
            return nil
        }
        return t
    }

    private static func fileStem(_ fileName: String?) -> String? {
        guard let fileName else { return nil }
        return sanitizedName(URL(fileURLWithPath: fileName).deletingPathExtension().lastPathComponent)
    }

    private static func applyDefaultNameIfSingle(_ proxies: [Profile.Proxy], defaultName: String?) -> [Profile.Proxy] {
        guard proxies.count == 1, let custom = sanitizedName(defaultName) else {
            return proxies
        }
        var copy = proxies[0]
        copy.name = custom
        return [copy]
    }
}
