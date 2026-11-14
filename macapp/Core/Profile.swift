import Foundation

/// 一份配置档案（profile），兼容 Clash 的 YAML 格式。
///
/// 三个顶层块与 Clash 一致：
/// ```yaml
/// proxies:      # 代理节点
///   - name: wg-home
///     type: wireguard
/// proxy-groups: # 策略组
///   - name: 自动
///     type: url-test
///     proxies: [wg-home, wg-office]
/// rules:        # 分流规则，从上到下首条命中
///   - DOMAIN-SUFFIX,google.com,SDP
///   - IP-CIDR,10.0.0.0/8,DIRECT
///   - MATCH,DIRECT
/// ```
///
/// 规则与代理都只是数据——不存在「引擎路由」这种从配置推导出来的
/// 隐式概念。要哪些网段走哪条隧道，就在 rules 里写出来。
struct Profile: Equatable {
    var proxies: [Proxy] = []
    var proxyGroups: [ProxyGroup] = []
    /// Clash 的 rule-providers 声明：名称 → 来源。
    /// Surge 风格直接写在规则里的 `RULE-SET,URL,策略` 不需要这一项。
    var ruleProviders: [String: String] = [:]
    /// GEOIP 自定义数据源：国家代码 → URL，覆盖内置数据
    var geoipSources: [String: String] = [:]
    /// 规则原文，形如 `DOMAIN-SUFFIX,google.com,SDP`。
    /// 保留字符串而不是解析后的结构，是因为要支持用户在文本框里直接编辑。
    var rules: [String] = []

    struct Proxy: Equatable, Identifiable {
        var name: String
        /// clash 的类型名。隧道类（sdp/wireguard/tailscale）与流式代理类
        /// （http/socks5/trojan/vmess…）都走这个字段，具体由
        /// MergedProvider.engineKind 决定用哪种引擎。
        var type: String
        /// 原始字段，各类型自己解释
        var fields: [String: String] = [:]
        var id: String { name }

        /// 该类型有哪些字段、分别叫什么、是不是敏感值。
        /// 界面据此渲染，新增类型只要在这里补一行。
        static func schema(for type: String) -> [Field] {
            switch type.lowercased() {
            case "wireguard":
                return [
                    .init("privateKey", "私钥", secret: true),
                    .init("address", "内网地址", hint: "10.0.0.3/32"),
                    .init("peerPublicKey", "对端公钥"),
                    .init("endpoint", "对端地址", hint: "host:port"),
                    .init("allowedIPs", "允许网段", hint: "10.0.0.0/24"),
                    .init("dns", "DNS", hint: "8.8.8.8"),
                    .init("keepalive", "保活秒数", hint: "25"),
                    .init("mtu", "MTU", hint: "1420"),
                ]
            case "tailscale":
                return [
                    .init("controlURL", "控制服务器", hint: "https://controlplane.tailscale.com"),
                    .init("hostname", "设备名"),
                    .init("authKey", "Auth Key", secret: true),
                    .init("routes", "接受网段", hint: "100.64.0.0/10"),
                    .init("mtu", "MTU", hint: "1280"),
                ]
            case "sdp":
                return [
                    .init("gateway", "网关", hint: "host:port"),
                    .init("token", "令牌", secret: true),
                ]

            // 以下为流式代理，字段直接对应 mihomo 的选项名（见
            // adapter/outbound/*.go 里的 proxy 标签），因此不需要中间映射。
            case "http", "https":
                var f: [Field] = [
                    .init("server", "服务器"),
                    .init("port", "端口", hint: "8080"),
                    .init("username", "用户名"),
                    .init("password", "密码", secret: true),
                ]
                if type.lowercased() == "https" { f.append(.init("sni", "SNI")) }
                f.append(.init("skip-cert-verify", "跳过证书校验", hint: "true / false"))
                return f

            case "socks5", "socks5-tls":
                return [
                    .init("server", "服务器"),
                    .init("port", "端口", hint: "1080"),
                    .init("username", "用户名"),
                    .init("password", "密码", secret: true),
                    .init("udp", "支持 UDP", hint: "true / false"),
                ]

            case "trojan":
                return [
                    .init("server", "服务器"),
                    .init("port", "端口", hint: "443"),
                    .init("password", "密码", secret: true),
                    .init("sni", "SNI"),
                    .init("skip-cert-verify", "跳过证书校验", hint: "true / false"),
                ]

            case "ss", "shadowsocks":
                return [
                    .init("server", "服务器"),
                    .init("port", "端口", hint: "8388"),
                    .init("cipher", "加密方式", hint: "aes-128-gcm"),
                    .init("password", "密码", secret: true),
                    .init("udp", "支持 UDP", hint: "true / false"),
                ]

            case "vmess":
                return [
                    .init("server", "服务器"),
                    .init("port", "端口", hint: "443"),
                    .init("uuid", "UUID"),
                    .init("alterId", "alterId", hint: "0"),
                    .init("cipher", "加密方式", hint: "auto"),
                    .init("tls", "启用 TLS", hint: "true / false"),
                    .init("network", "传输", hint: "ws / grpc / h2"),
                    .init("ws-path", "WS 路径", hint: "/"),
                    .init("sni", "SNI"),
                ]

            case "vless":
                return [
                    .init("server", "服务器"),
                    .init("port", "端口", hint: "443"),
                    .init("uuid", "UUID"),
                    .init("flow", "flow", hint: "xtls-rprx-vision"),
                    .init("tls", "启用 TLS", hint: "true / false"),
                    .init("network", "传输", hint: "ws / grpc / tcp"),
                    .init("ws-path", "WS 路径", hint: "/"),
                    .init("sni", "SNI"),
                ]

            case "snell":
                return [
                    .init("server", "服务器"),
                    .init("port", "端口", hint: "443"),
                    .init("psk", "PSK", secret: true),
                    .init("version", "版本", hint: "2"),
                    .init("obfs", "混淆", hint: "tls / http"),
                ]

            case "tuic":
                return [
                    .init("server", "服务器"),
                    .init("port", "端口", hint: "443"),
                    .init("uuid", "UUID"),
                    .init("password", "密码", secret: true),
                    .init("sni", "SNI"),
                    .init("alpn", "ALPN", hint: "h3"),
                    .init("skip-cert-verify", "跳过证书校验", hint: "true / false"),
                ]

            case "hysteria2", "hysteria":
                return [
                    .init("server", "服务器"),
                    .init("port", "端口", hint: "443"),
                    .init("password", "密码", secret: true),
                    .init("sni", "SNI"),
                    .init("obfs", "混淆", hint: "salamander"),
                    .init("obfs-password", "混淆密码", secret: true),
                    .init("skip-cert-verify", "跳过证书校验", hint: "true / false"),
                ]

            case "anytls":
                return [
                    .init("server", "服务器"),
                    .init("port", "端口", hint: "443"),
                    .init("password", "密码", secret: true),
                    .init("sni", "SNI"),
                    .init("skip-cert-verify", "跳过证书校验", hint: "true / false"),
                ]

            case "ssh":
                return [
                    .init("server", "服务器"),
                    .init("port", "端口", hint: "22"),
                    .init("username", "用户名"),
                    .init("password", "密码", secret: true),
                    .init("private-key", "私钥", secret: true),
                ]

            case "masque":
                return [
                    .init("server", "服务器"),
                    .init("port", "端口", hint: "443"),
                    .init("private-key", "私钥", secret: true),
                    .init("public-key", "公钥"),
                    .init("ip", "本地地址", hint: "10.0.0.3/32"),
                    .init("sni", "SNI"),
                    .init("mtu", "MTU", hint: "1280"),
                ]

            default:
                return []
            }
        }

        /// 界面上可选的代理类型。与 MergedProvider.engineKind 支持的
        /// 类型列表保持一致——那边是权威，这里只是展示用的分组。
        static let typeGroups: [(String, [(String, String)])] = [
            ("标准代理协议", [
                ("http", "HTTP"),
                ("https", "HTTPS"),
                ("socks5", "SOCKS5"),
                ("socks5-tls", "SOCKS5-TLS"),
                ("ssh", "SSH"),
                ("masque", "MASQUE"),
            ]),
            ("社区代理协议", [
                ("ss", "Shadowsocks"),
                ("ssr", "ShadowsocksR"),
                ("vmess", "VMess"),
                ("vless", "VLESS"),
                ("trojan", "Trojan"),
                ("snell", "Snell"),
                ("tuic", "TUIC v5"),
                ("hysteria", "Hysteria"),
                ("hysteria2", "Hysteria 2"),
                ("anytls", "AnyTLS"),
            ]),
            ("VPN 协议", [
                ("wireguard", "WireGuard"),
                ("tailscale", "Tailscale"),
                ("sdp", "SDP"),
            ]),
        ]

        struct Field: Identifiable {
            let key: String
            let label: String
            var hint: String = ""
            var secret: Bool = false
            var id: String { key }
            init(_ key: String, _ label: String, hint: String = "", secret: Bool = false) {
                self.key = key; self.label = label; self.hint = hint; self.secret = secret
            }
        }
    }

    struct ProxyGroup: Equatable, Identifiable {
        var name: String
        /// select / url-test / fallback
        var type: String
        var proxies: [String] = []
        var id: String { name }
    }
}

// MARK: - 规则

/// 一条解析后的规则。策略是**名字**，可能是代理名、策略组名、
/// 或 DIRECT / REJECT——具体指向谁由运行时按名字解析。
struct ProfileRule: Equatable {
    enum Kind: String {
        case domain = "DOMAIN"
        case domainSuffix = "DOMAIN-SUFFIX"
        case domainKeyword = "DOMAIN-KEYWORD"
        case ipCIDR = "IP-CIDR"
        case port = "PORT"
        /// IP 所属国家，如 GEOIP,CN,DIRECT
        case geoip = "GEOIP"
        /// 引用一个规则集。VALUE 是 URL（Surge 风格）或 rule-providers
        /// 里定义的名称（Clash 风格）。
        case ruleSet = "RULE-SET"
        case match = "MATCH"
    }

    let kind: Kind
    /// 域名 / CIDR / 端口；MATCH 为空
    let value: String
    /// 策略名：代理名、策略组名、DIRECT 或 REJECT
    let policy: String
    /// clash 的 no-resolve 选项，当前不影响行为（我们本来就不预解析）
    let noResolve: Bool

    /// 解析一行规则。格式非法返回 nil。
    static func parse(_ line: String) -> ProfileRule? {
        let trimmed = line.trimmingCharacters(in: .whitespaces)
        guard !trimmed.isEmpty, !trimmed.hasPrefix("#") else { return nil }
        let parts = trimmed.split(separator: ",", omittingEmptySubsequences: false)
                     .map { $0.trimmingCharacters(in: .whitespaces) }
        guard let first = parts.first,
              let kind = Kind(rawValue: first.uppercased()) else { return nil }

        if kind == .match {
            guard parts.count >= 2 else { return nil }
            return ProfileRule(kind: .match, value: "", policy: parts[1], noResolve: false)
        }
        guard parts.count >= 3 else { return nil }
        let noResolve = parts.count >= 4 && parts[3].lowercased() == "no-resolve"
        return ProfileRule(kind: kind, value: parts[1], policy: parts[2], noResolve: noResolve)
    }
}
