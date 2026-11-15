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
/// 规则集声明。`behavior` 决定 payload 是 `TYPE,VALUE`（classical）
/// 还是裸域名（domain）/裸 CIDR（ipcidr），不保留它就无法解析后两种。
struct RuleProvider: Equatable {
    var url: String
    var behavior: String = "classical"
    var interval: Int = 86400
}

struct Profile: Equatable {
    var proxies: [Proxy] = []
    var proxyGroups: [ProxyGroup] = []
    /// Clash 的 rule-providers 声明：名称 → 来源。
    /// Surge 风格直接写在规则里的 `RULE-SET,URL,策略` 不需要这一项。
    var ruleProviders: [String: RuleProvider] = [:]
    /// Clash 的 proxy-providers 声明：名称 → 订阅源。
    ///
    /// 用途是「把一组节点从远端订阅展开成 proxies」。组里写
    /// `use: [名称]` 就引用这里的来源，运行时拉取并展开。
    var proxyProviders: [String: ProxyProvider] = [:]

    /// 一个订阅源。除地址外还带自己的过滤与更新周期——机场订阅里
    /// 常混着「剩余流量」这类假节点，靠 filter 挡掉。
    struct ProxyProvider: Equatable, Identifiable {
        var name: String
        var url: String
        /// 只保留匹配该正则的节点
        var filter: String = ""
        /// 排除匹配该正则的节点
        var excludeFilter: String = ""
        /// 更新间隔（秒），与 Clash 的 interval 一致
        var interval: Int = 3600
        /// 追加到该订阅节点列表末尾的**本机节点名**。
        ///
        /// mihomo 的 strategy group 支持 `proxies` 与 `use` 并存（成员相加），
        /// 但订阅本身没有这个能力。这里把它补上：订阅 = 远端节点 + 本地追加，
        /// 合起来才是最终生效的列表。
        var append: [String] = []
        var id: String { name }
    }
    /// GEOIP 自定义数据源：国家代码 → URL，覆盖内置数据
    var geoipSources: [String: String] = [:]
    /// 规则原文，形如 `DOMAIN-SUFFIX,google.com,SDP`。
    /// 保留字符串而不是解析后的结构，是因为要支持用户在文本框里直接编辑。
    var rules: [String] = []

    /// 展开 proxy-providers：把远端订阅里的节点并入 proxies，
    /// 并把组的 `use:` 展开成具体的成员名。
    ///
    /// 只在**运行时**做这件事，不写回配置文件。订阅内容随时会变，
    /// 固化进本地配置后节点失效了也看不出来。
    ///
    /// - Parameter loader: (provider 名称, URL) → 节点列表。抽成闭包是为了
    ///   让调用方决定来源（生产用 ProxyProviderLoader，测试可注入固定值）。
    func expanded(loader: (String, String) -> [Proxy]) -> Profile {
        guard !proxyProviders.isEmpty || proxyGroups.contains(where: { !$0.use.isEmpty })
        else { return self }

        var out = self
        // 已存在的名字不覆盖：用户显式写的节点优先
        var existing = Set(out.proxies.map(\.name))
        var byProvider: [String: [String]] = [:]

        for (providerName, provider) in proxyProviders.sorted(by: { $0.key < $1.key }) {
            var names: [String] = []
            var nodes = loader(providerName, provider.url)
            // 订阅源自己的 filter / exclude-filter：机场会把「剩余流量」这类
            // 假节点塞进订阅，它们不可拨号，必须在这里就挡掉。
            nodes = Self.applyFilters(nodes, filter: provider.filter,
                                      excludeFilter: provider.excludeFilter)
            for node in nodes {
                // 同名节点加后缀区分，避免两个订阅撞名后互相覆盖
                var name = node.name
                var n = 1
                while existing.contains(name) {
                    n += 1
                    name = "\(node.name) (\(n))"
                }
                existing.insert(name)
                var copy = node
                copy.name = name
                out.proxies.append(copy)
                names.append(name)
            }
            // 追加本机节点：它们已在 out.proxies 里，这里只把名字加进成员表，
            // 不会再复制一份节点。
            for localName in provider.append
            where out.proxies.contains(where: { $0.name == localName }) {
                names.append(localName)
            }
            byProvider[providerName] = names
        }

        for i in out.proxyGroups.indices {
            let group = out.proxyGroups[i]
            guard !group.use.isEmpty else { continue }
            var members = group.proxies
            for providerName in group.use {
                members.append(contentsOf: byProvider[providerName] ?? [])
            }

            // 应用 filter / exclude-filter。
            //
            // 机场会在订阅里塞「剩余流量：3.11 TB」「套餐到期：长期有效」
            // 这类假节点，它们不可拨号。不排除的话 auto 组会选中它们，
            // 表现是「节点都在、但代理全不通」——实测就是这样卡住的。
            if !group.excludeFilter.isEmpty,
               let re = try? NSRegularExpression(pattern: group.excludeFilter) {
                members = members.filter { name in
                    let range = NSRange(name.startIndex..., in: name)
                    return re.firstMatch(in: name, range: range) == nil
                }
            }
            if !group.filter.isEmpty,
               let re = try? NSRegularExpression(pattern: group.filter) {
                members = members.filter { name in
                    let range = NSRange(name.startIndex..., in: name)
                    return re.firstMatch(in: name, range: range) != nil
                }
            }
            out.proxyGroups[i].proxies = members
        }
        return out
    }

    /// 代理类型 → 引擎 kind（隧道类才有 kind；流式代理返回 nil）。
    ///
    /// 与扩展侧 `MergedProvider.engineKind(forType:)` 同一套映射。放在这里
    /// 是为了让 App 侧（概览卡片、日志配色）也能按配置里的节点决定显示什么，
    /// 而不是把 sdp/wg/ts 写死在界面里。
    ///
    /// masque 不在这里：它的 L3/L4 形态由节点的 `network` 决定（扩展侧
    /// `isStreamProxy` / `resolveNodes` 分流），界面不按 kind 单列卡片。
    static func engineKind(forType type: String) -> String? {
        switch type.lowercased() {
        case "sdp": return "sdp"
        case "wireguard", "wg": return "wg"
        case "tailscale", "ts": return "ts"
        case "openvpn": return "openvpn"
        default: return nil
        }
    }

    /// 按正则过滤节点列表。组与订阅源共用同一套语义。
    static func applyFilters(_ nodes: [Proxy], filter: String,
                             excludeFilter: String) -> [Proxy] {
        var out = nodes
        if !excludeFilter.isEmpty,
           let re = try? NSRegularExpression(pattern: excludeFilter) {
            out = out.filter { n in
                re.firstMatch(in: n.name, range: NSRange(n.name.startIndex..., in: n.name)) == nil
            }
        }
        if !filter.isEmpty, let re = try? NSRegularExpression(pattern: filter) {
            out = out.filter { n in
                re.firstMatch(in: n.name, range: NSRange(n.name.startIndex..., in: n.name)) != nil
            }
        }
        return out
    }

    struct Proxy: Equatable, Identifiable {
        var name: String
        /// clash 的类型名。隧道类（sdp/wireguard/tailscale）与流式代理类
        /// （http/socks5/trojan/vmess…）都走这个字段，具体由
        /// MergedProvider.engineKind 决定用哪种引擎。
        var type: String
        /// 原始字段，各类型自己解释
        var fields: [String: String] = [:]
        /// 嵌套字段，如 reality-opts / ws-opts / grpc-opts。
        ///
        /// 订阅里这些是内联 map（`reality-opts: { public-key: x }`），
        /// 塞不进 [String: String]。带 reality 的 VLESS 节点全靠它，
        /// 丢了就注册失败——实测 163 个节点里有 60 个因此失败。
        var maps: [String: [String: String]] = [:]
        /// 由若干 map 组成的列表，如 WireGuard 的多个 peer：
        ///
        ///     peers: [{ public-key: x, endpoint: a:1 }, { public-key: y, ... }]
        ///
        /// 用行内流式写法：块式（每项单独几行）在手写解析器里要再开一层
        /// 缩进状态，风险高；流式写法 mihomo 同样能解析。
        var mapLists: [String: [[String: String]]] = [:]
        var id: String { name }

        /// 该类型有哪些字段、分别叫什么、是不是敏感值。
        /// 界面据此渲染，新增类型只要在这里补一行。
        /// 「服务器信息」段的字段：连到代理本身需要的参数。
        /// 其余字段归到「选项」段（行为开关、传输细节）。
        static let serverInfoKeys: Set<String> = [
            "server", "port", "username", "password", "uuid", "cipher",
            "psk", "private-key", "public-key", "privateKey", "peerPublicKey", "endpoint",
            "address", "allowedIPs", "gateway", "token", "authKey",
            "hostname", "controlURL", "sni", "servername", "obfs",
            "obfs-password", "auth", "auth-str", "up", "down",
            "ca", "cert", "key", "tls-auth", "tls-crypt", "tls-crypt-v2",
        ]

        /// 布尔字段：表单里渲染成开关，而不是让用户手打 true / false。
        ///
        /// 这些键在 Clash 里语义统一（开/关），跨类型含义相同，所以不再
        /// 按类型分别声明。
        static let booleanKeys: Set<String> = [
            "udp", "tls", "skip-cert-verify", "reality", "xudp", "mux",
            "tfo", "disable-sni", "client-fingerprint-enabled",
        ]

        /// 该类型下哪些字段是必填的。
        ///
        /// 单独列而不是塞进 `Field`：schema 要给几十种类型各写一遍，
        /// 必填是少数几个关键字段，集中在这里一眼能看全。
        static func requiredKeys(for type: String) -> Set<String> {
            switch type.lowercased() {
            case "wireguard":
                return ["privateKey", "address", "peerPublicKey", "endpoint"]
            case "sdp":
                return ["gateway", "token"]
            case "tailscale":
                return []
            case "zerotier":
                return ["networkID"]
            case "easytier":
                return ["networkName"]
            case "openvpn":
                return ["server", "port", "ca"]
            case "hysteria":
                return ["server", "port", "up", "down"]
            default:
                // 流式代理：至少要有服务器和端口
                return ["server", "port"]
            }
        }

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
                    .init("serverName", "服务器名", hint: "sdp.cscec5b.com.cn"),
                    .init("token", "令牌", secret: true),
                ]
            case "zerotier":
                return [
                    .init("networkID", "网络 ID", hint: "16 位十六进制"),
                    .init("identity", "身份", secret: true),
                ]
            case "easytier":
                return [
                    .init("networkName", "网络名"),
                    .init("networkSecret", "网络密码", secret: true),
                    .init("peers", "对端", hint: "tcp://host:port, udp://host:port"),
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
                var f: [Field] = [
                    .init("server", "服务器"),
                    .init("port", "端口", hint: "1080"),
                    .init("username", "用户名"),
                    .init("password", "密码", secret: true),
                    .init("udp", "支持 UDP", hint: "true / false"),
                ]
                if type.lowercased() == "socks5-tls" {
                    f.append(.init("sni", "SNI"))
                    f.append(.init("skip-cert-verify", "跳过证书校验", hint: "true / false"))
                }
                return f

            case "trojan":
                return [
                    .init("server", "服务器"),
                    .init("port", "端口", hint: "443"),
                    .init("password", "密码", secret: true),
                    .init("sni", "SNI"),
                    .init("network", "传输", hint: "tcp / ws"),
                    .init("ws-path", "WS 路径", hint: "/"),
                    .init("skip-cert-verify", "跳过证书校验", hint: "true / false"),
                ]

            case "ss", "shadowsocks":
                return [
                    .init("server", "服务器"),
                    .init("port", "端口", hint: "8388"),
                    .init("cipher", "加密方式", hint: "aes-128-gcm / 2022-blake3-aes-256-gcm"),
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
                    .init("skip-cert-verify", "跳过证书校验", hint: "true / false"),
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
                    .init("skip-cert-verify", "跳过证书校验", hint: "true / false"),
                ]

            case "sudoku":
                return [
                    .init("server", "服务器"),
                    .init("port", "端口", hint: "443"),
                    .init("key", "Key", secret: true),
                    .init("aead-method", "AEAD", hint: "chacha20-poly1305 / aes-128-gcm / none"),
                    .init("table-type", "表类型", hint: "prefer_entropy / prefer_ascii / up_*_down_*"),
                    .init("padding-min", "Padding 最小", hint: "10"),
                    .init("padding-max", "Padding 最大", hint: "30"),
                    .init("enable-pure-downlink", "纯 Sudoku 下行", hint: "true / false"),
                    .init("http-mask", "HTTP 伪装头", hint: "true / false"),
                    .init("custom-table", "自定义表", hint: "xpxvvpvv（可选）"),
                ]

            case "mieru":
                return [
                    .init("server", "服务器"),
                    .init("port", "端口", hint: "443"),
                    .init("port-range", "端口范围", hint: "可选，如 2012-2022"),
                    .init("transport", "传输", hint: "TCP"),
                    .init("username", "用户名"),
                    .init("password", "密码", secret: true),
                ]

            case "shadowquic":
                return [
                    .init("server", "服务器"),
                    .init("port", "端口", hint: "443"),
                    .init("username", "用户名"),
                    .init("password", "密码", secret: true),
                    .init("sni", "SNI", hint: "默认同 server"),
                    .init("alpn", "ALPN", hint: "默认 h3，可逗号分隔"),
                    .init("zero-rtt", "0-RTT", hint: "true 时走 Go（原生未实现）"),
                ]

            case "snell":
                return [
                    .init("server", "服务器"),
                    .init("port", "端口", hint: "443"),
                    .init("psk", "PSK", secret: true),
                    .init("version", "版本", hint: "1–6；v6 需 mode=unshaped"),
                    .init("mode", "v6 模式", hint: "unshaped（默认/v6 shaped 走 Go）"),
                    .init("obfs", "混淆", hint: "tls / http（原生不支持）"),
                ]

            case "ssr":
                return [
                    .init("server", "服务器"),
                    .init("port", "端口", hint: "443"),
                    .init("cipher", "加密", hint: "aes-256-cfb"),
                    .init("password", "密码", secret: true),
                    .init("protocol", "协议插件", hint: "origin"),
                    .init("obfs", "混淆", hint: "plain"),
                    .init("protocol-param", "协议参数"),
                    .init("obfs-param", "混淆参数"),
                ]

            case "easytier":
                return [
                    .init("network-name", "网络名称"),
                    .init("network-secret", "网络密钥", secret: true),
                    .init("instance-name", "实例名"),
                    .init("virtual-ipv4", "虚拟 IPv4", hint: "10.144.0.1/24"),
                    .init("peers", "启动节点", hint: "udp://1.2.3.4:11010，可逗号分隔"),
                    .init("listeners", "监听", hint: "udp://0.0.0.0:11010"),
                    .init("routes", "路由", hint: "10.144.0.0/24，可逗号分隔"),
                    .init("advertised-routes", "宣告路由"),
                    .init("exit-nodes", "出口节点"),
                    .init("mtu", "MTU", hint: "1380"),
                    .init("magic-dns", "MagicDNS", hint: "true / false"),
                    .init("magic-dns-zone", "MagicDNS 域", hint: "et.net"),
                    .init("disable-p2p", "禁止 P2P", hint: "true / false"),
                    .init("p2p-only", "仅 P2P", hint: "true / false"),
                    .init("disable-udp-hole-punching", "禁止 UDP 打洞", hint: "true / false"),
                ]

            case "zerotier":
                return [
                    .init("network", "网络 ID", hint: "16 位十六进制"),
                    .init("identity-secret", "身份密钥", secret: true),
                    .init("routes", "路由", hint: "10.147.17.0/24，可逗号分隔"),
                    .init("mtu", "MTU", hint: "1280"),
                    .init("primary-port", "主端口"),
                    .init("tcp-fallback", "TCP 回退", hint: "true / false"),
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

            case "hysteria2":
                return [
                    .init("server", "服务器"),
                    .init("port", "端口", hint: "443"),
                    .init("password", "密码", secret: true),
                    .init("sni", "SNI"),
                    .init("obfs", "混淆", hint: "salamander / gecko"),
                    .init("obfs-password", "混淆密码", secret: true),
                    .init("obfs-min-packet-size", "Gecko 最小包", hint: "gecko 可选，默认 512"),
                    .init("obfs-max-packet-size", "Gecko 最大包", hint: "gecko 可选，默认 1200"),
                    .init("ports", "端口跳跃", hint: "20000-30000,443（可选）"),
                    .init("hop-interval", "跳跃间隔", hint: "秒，默认 30"),
                    .init("skip-cert-verify", "跳过证书校验", hint: "true / false"),
                ]

            // Hysteria v1：与 v2 不是同一个协议。up/down 是必填的速率
            // 协商（服务端按它做 Brutal 发送），原样接受 "100 Mbps" 写法。
            case "hysteria":
                return [
                    .init("server", "服务器"),
                    .init("port", "端口", hint: "443"),
                    .init("auth", "Auth（base64）", secret: true),
                    .init("auth-str", "Auth（明文）", secret: true),
                    .init("up", "上行速率", hint: "100 Mbps"),
                    .init("down", "下行速率", hint: "100 Mbps"),
                    .init("sni", "SNI"),
                    .init("alpn", "ALPN", hint: "默认 hysteria，可逗号分隔"),
                    .init("skip-cert-verify", "跳过证书校验", hint: "true / false"),
                ]

            case "ssr":
                return [
                    .init("server", "服务器"),
                    .init("port", "端口", hint: "443"),
                    .init("cipher", "加密", hint: "aes-256-cfb"),
                    .init("password", "密码", secret: true),
                    .init("protocol", "协议插件", hint: "origin"),
                    .init("obfs", "混淆", hint: "plain"),
                    .init("protocol-param", "协议参数"),
                    .init("obfs-param", "混淆参数"),
                ]

            case "openvpn":
                // 字段名与 mihomo 的 OpenVPNOption / client.ovpn 一致。
                // ca/cert/key/tls-* 填内联 PEM 或文件路径（沙箱内需可读）。
                return [
                    .init("server", "服务器"),
                    .init("port", "端口", hint: "1194"),
                    .init("proto", "协议", hint: "udp / tcp"),
                    .init("cipher", "数据加密", hint: "AES-256-GCM"),
                    .init("data-ciphers", "候选加密", hint: "AES-256-GCM:AES-128-GCM"),
                    .init("data-ciphers-fallback", "回退加密", hint: "AES-128-CBC"),
                    .init("auth", "HMAC", hint: "SHA256"),
                    .init("ca", "CA 证书", hint: "内联 PEM 或文件路径", secret: true),
                    .init("cert", "客户端证书", hint: "内联 PEM 或文件路径", secret: true),
                    .init("key", "客户端私钥", hint: "内联 PEM 或文件路径", secret: true),
                    .init("tls-auth", "tls-auth 密钥", hint: "静态密钥文本或文件路径", secret: true),
                    .init("tls-crypt", "tls-crypt 密钥", hint: "静态密钥文本或文件路径", secret: true),
                    .init("tls-crypt-v2", "tls-crypt-v2 密钥", hint: "客户端 PEM 或文件路径", secret: true),
                    .init("key-direction", "key-direction", hint: "1 / 0"),
                    .init("username", "用户名"),
                    .init("password", "密码", secret: true),
                    .init("routes", "路由", hint: "10.8.0.0/24，可逗号分隔"),
                    .init("address", "内网地址（可选）", hint: "通常由服务端 PUSH"),
                    .init("dns", "DNS", hint: "服务端未推送时使用"),
                    .init("mtu", "MTU", hint: "1500"),
                    .init("ping", "保活秒数", hint: "通常由服务端 PUSH"),
                ]

            case "easytier":
                return [
                    .init("network-name", "网络名称"),
                    .init("network-secret", "网络密钥", secret: true),
                    .init("instance-name", "实例名"),
                    .init("virtual-ipv4", "虚拟 IPv4", hint: "10.144.0.1/24"),
                    .init("peers", "启动节点", hint: "udp://1.2.3.4:11010，可逗号分隔"),
                    .init("listeners", "监听", hint: "udp://0.0.0.0:11010"),
                    .init("routes", "路由", hint: "10.144.0.0/24，可逗号分隔"),
                    .init("advertised-routes", "宣告路由"),
                    .init("exit-nodes", "出口节点"),
                    .init("mtu", "MTU", hint: "1380"),
                    .init("magic-dns", "MagicDNS", hint: "true / false"),
                    .init("magic-dns-zone", "MagicDNS 域", hint: "et.net"),
                    .init("disable-p2p", "禁止 P2P", hint: "true / false"),
                    .init("p2p-only", "仅 P2P", hint: "true / false"),
                    .init("disable-udp-hole-punching", "禁止 UDP 打洞", hint: "true / false"),
                ]

            case "zerotier":
                return [
                    .init("network", "网络 ID", hint: "16 位十六进制"),
                    .init("identity-secret", "身份密钥", secret: true),
                    .init("routes", "路由", hint: "10.147.17.0/24，可逗号分隔"),
                    .init("mtu", "MTU", hint: "1280"),
                    .init("primary-port", "主端口"),
                    .init("tcp-fallback", "TCP 回退", hint: "true / false"),
                ]

            case "tuic":
                return [
                    .init("server", "服务器"),
                    .init("port", "端口", hint: "443"),
                    .init("uuid", "UUID"),
                    .init("password", "密码", secret: true),
                    .init("alpn", "ALPN", hint: "h3"),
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
                    .init("private-key-passphrase", "私钥口令", secret: true),
                    .init("host-key", "Host Key",
                          hint: "服务端公钥（base64 或 ssh-ed25519 AAAA...），多个用逗号分隔；留空则不校验"),
                ]

            case "masque":
                return [
                    .init("server", "服务器"),
                    .init("port", "端口", hint: "443"),
                    .init("private-key", "私钥", secret: true),
                    .init("public-key", "服务端公钥", hint: "base64 PKIX，用于 pin"),
                    .init("network", "模式",
                          hint: "留空=CONNECT-IP L3（HTTP/3）；h2=CONNECT-IP L3（HTTP/2）；h3-l4proxy=HTTP/3 CONNECT TCP"),
                    .init("udp", "支持 UDP", hint: "true：原生 CONNECT-UDP"),
                    .init("sni", "SNI"),
                    .init("ip", "本地地址", hint: "CONNECT-IP L3：10.0.0.3/32"),
                    .init("ipv6", "IPv6 地址", hint: "CONNECT-IP L3（记录但不装 IPv6 路由）"),
                    .init("uri", "CONNECT-IP URI",
                          hint: "L3：https://cloudflareaccess.com"),
                    .init("routes", "静态路由",
                          hint: "可选；默认用服务端 ROUTE_ADVERTISEMENT"),
                    .init("mtu", "MTU", hint: "1280"),
                    .init("skip-cert-verify", "跳过证书校验", hint: "true / false"),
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
                ("sudoku", "Sudoku"),
                ("mieru", "Mieru"),
            ]),
            ("VPN 协议", [
                ("wireguard", "WireGuard"),
                ("tailscale", "Tailscale"),
                ("zerotier", "ZeroTier"),
                ("easytier", "EasyTier"),
                ("openvpn", "OpenVPN"),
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
        /// select / url-test / fallback / smart
        var type: String
        /// 直接写出的成员名
        var proxies: [String] = []
        /// 引用 proxy-providers 的名称，运行时展开成具体节点
        var use: [String] = []
        /// 只要匹配这个正则的成员（mihomo 的 filter）
        var filter: String = ""
        /// 排除匹配这个正则的成员（mihomo 的 exclude-filter）
        ///
        /// 机场会在订阅里塞「剩余流量：3.11 TB」「套餐到期：长期有效」这类
        /// 假节点，它们不可拨号。不排除的话 url-test/fallback 可能选中它们，
        /// 表现是「节点都在，但代理全不通」。
        var excludeFilter: String = ""
        var id: String { name }

        /// smart 是 mihomo 的「智能选择」，语义上等价于按延迟自动选，
        /// 归到 url-test 处理。不另造一套。
        var isAutoSelect: Bool {
            let t = type.lowercased()
            return t == "url-test" || t == "smart"
        }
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
        guard let first = parts.first else { return nil }
        // DST-PORT 与 PORT 同义，两种写法都出现在真实配置里，统一成 PORT。
        // 归一化放在解析入口，避免在匹配侧为了等价类型多写一套分支。
        let rawKind = first.uppercased() == "DST-PORT" ? "PORT" : first.uppercased()
        guard let kind = Kind(rawValue: rawKind) else { return nil }

        if kind == .match {
            guard parts.count >= 2 else { return nil }
            return ProfileRule(kind: .match, value: "", policy: parts[1], noResolve: false)
        }
        guard parts.count >= 3 else { return nil }
        let noResolve = parts.count >= 4 && parts[3].lowercased() == "no-resolve"
        return ProfileRule(kind: kind, value: parts[1], policy: parts[2], noResolve: noResolve)
    }
}
