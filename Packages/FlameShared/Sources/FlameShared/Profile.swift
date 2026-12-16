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
public struct RuleProvider: Equatable, Sendable {
    public var url: String
    public var behavior: String = "classical"
    public var interval: Int = 86400

    public init(url: String, behavior: String = "classical", interval: Int = 86400) {
        self.url = url
        self.behavior = behavior
        self.interval = interval
    }
}

/// Surge 风格的四种内置拒绝策略。
///
/// - `reject` (`REJECT`): 立即拒绝（TCP 回 RST / UDP 回 ICMP unreachable / HTTP 回 403）；
///   同主机在 30 秒内触发 ≥ 50 次时自动升级为 `REJECT-DROP`。
/// - `tinygif` (`REJECT-TINYGIF`): HTTP 请求返回 200 OK + 1×1 透明 GIF；
///   非 HTTP 流量按普通拒绝处理；同样受高频自动升级为 `REJECT-DROP` 保护。
/// - `drop` (`REJECT-DROP`): 静默丢弃连接/数据包，不回 RST/ICMP/HTTP 响应，缓解重试风暴。
/// - `noDrop` (`REJECT-NO-DROP`): 始终立即拒绝，绝不因高频触发而自动升级为 `REJECT-DROP`。
public enum RejectPolicy: String, CaseIterable, Equatable, Hashable, Sendable {
    case reject = "REJECT"
    case tinygif = "REJECT-TINYGIF"
    case drop = "REJECT-DROP"
    case noDrop = "REJECT-NO-DROP"

    public static let allNames: [String] = allCases.map(\.rawValue)

    public static func parse(_ raw: String?) -> RejectPolicy? {
        guard let raw else { return nil }
        switch raw.trimmingCharacters(in: .whitespaces).uppercased() {
        case "REJECT": return .reject
        case "REJECT-TINYGIF": return .tinygif
        case "REJECT-DROP": return .drop
        case "REJECT-NO-DROP": return .noDrop
        default: return nil
        }
    }

    public static func isRejectPolicy(_ raw: String?) -> Bool {
        parse(raw) != nil
    }

    public static func isBuiltinPolicy(_ raw: String?) -> Bool {
        guard let raw else { return false }
        let upper = raw.trimmingCharacters(in: .whitespaces).uppercased()
        return upper == "DIRECT" || parse(upper) != nil
    }
}

public enum UDPNotSupportedBehaviour: String, Equatable, Sendable {
    case reject = "REJECT"
    case direct = "DIRECT"

    public static func parse(_ raw: String?) -> UDPNotSupportedBehaviour? {
        guard let raw else { return nil }
        switch raw.trimmingCharacters(in: .whitespaces).uppercased() {
        case "DIRECT": return .direct
        case "REJECT": return .reject
        default: return nil
        }
    }
}

public struct Profile: Equatable, Sendable {
    public init() {}

    /// Surge `[General]` 段落中与本机网络行为直接对应的配置项。
    public struct GeneralSettings: Equatable, Sendable {
        /// `[General]` 配置项的平台作用域（区分全平台 / 仅 iOS / 仅 macOS）。
        public enum PlatformScope: String, CaseIterable, Equatable, Hashable, Sendable {
            case all = "all"
            case iOS = "ios"
            case macOS = "macos"

            /// 当前编译目标所属平台。
            public static var current: PlatformScope {
                #if os(iOS)
                return .iOS
                #elseif os(macOS)
                return .macOS
                #else
                return .all
                #endif
            }

            /// 判断当前作用域在指定平台上是否应当生效。
            public func applies(to platform: PlatformScope = .current) -> Bool {
                switch self {
                case .all:
                    return true
                case .iOS:
                    return platform == .iOS || platform == .all
                case .macOS:
                    return platform == .macOS || platform == .all
                }
            }

            /// 解析平台标识字符串（`all` / `ios` / `macos`）。
            public static func parse(_ raw: String) -> PlatformScope? {
                switch raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
                case "all": return .all
                case "ios": return .iOS
                case "macos": return .macOS
                default: return nil
                }
            }

            /// 写回 `.conf` 时的平台注释标记行。
            public var directiveLine: String {
                "#!platform=\(rawValue)"
            }
        }

        /// 内置 `[General]` 字段的默认平台归属表（键名统一小写）。
        /// 未列出的字段默认归属 `.all`（全平台生效）。
        public static let builtinFieldPlatformScopes: [String: PlatformScope] = [
            "allow-hotspot-access": .iOS,
            "wifi-assist": .iOS,
            "all-hybrid": .iOS,
            "set-system-socks-proxy": .macOS,
        ]

        /// 规范化 `[General]` 配置键名（小写、去空白并归并历史别名）。
        public static func canonicalKey(_ key: String) -> String {
            let lower = key.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            switch lower {
            case "bypass-tun": return "tun-excluded-routes"
            case "udp-block-quic": return "block-quic"
            default: return lower
            }
        }

        /// 返回指定字段的内置默认平台作用域。
        public static func defaultPlatformScope(for key: String) -> PlatformScope {
            builtinFieldPlatformScopes[canonicalKey(key)] ?? .all
        }

        /// 解析 `[General]` 中的平台注释标记（如 `#!platform=ios` / `#!platform=macos` / `#!platform=all`）。
        public static func parsePlatformDirective(_ rawLine: String) -> PlatformScope? {
            let trimmed = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            guard trimmed.lowercased().hasPrefix("#!platform") else { return nil }
            let rest = trimmed.dropFirst("#!platform".count).trimmingCharacters(in: .whitespaces)
            guard rest.hasPrefix("=") else { return nil }
            let value = String(rest.dropFirst()).trimmingCharacters(in: .whitespaces)
            return PlatformScope.parse(value)
        }

        public var dnsServers: [String] = []
        public var encryptedDNSServers: [String] = []
        public var skipProxy: [String] = []
        public var httpListen: String? = nil
        public var socks5Listen: String? = nil
        public var allowWiFiAccess: Bool? = nil
        public var tunExcludedRoutes: [String] = []
        public var proxyTestURL: String? = nil
        public var internetTestURL: String? = nil
        public var testTimeout: Int? = nil
        public var geoipMaxmindURL: String? = nil
        public var readEtcHosts: Bool? = nil
        public var excludeSimpleHostnames: Bool? = nil
        public var udpPolicyNotSupportedBehaviour: String? = nil
        public var blockQUICMode: String? = nil
        public var hijackDNS: [String] = []
        public var logLevel: String? = nil
        /// 接管模式：`full`（TUN 模式）/ `proxyFirst`（系统代理优先）/ `standard`（非默认路由）。
        /// 兼容 Surge 的 `compatibility-mode`（0–5）自动映射。
        public var takeoverMode: String? = nil
        /// 完整 IPv6 支持：开启后查 AAAA 记录，否则只在直连 IPv6 地址时可用。
        public var ipv6: Bool? = nil
        /// VIF 的 IPv6 模式：`disabled` / `auto` / `always`。
        public var ipv6VIF: String? = nil
        /// 本地代理服务的账号（Clash `authentication: user:pass`）。
        ///
        /// 与 Surge 的 `password@` 不同：Surge 只有密码，Clash 是完整的
        /// 用户名密码。分开存，序列化到 Surge 时只用密码——这样不会把一个
        /// 用户名伪装成密码，导入回 Clash 也还能拼回去。
        public var localProxyUser: String = ""
        public var localProxyPassword: String = ""
        /// 热点下也允许局域网访问代理服务（iOS）。
        public var allowHotspotAccess: Bool? = nil
        /// 高系统负载时优先处理 UDP（俗称游戏模式）。
        public var udpPriority: Bool? = nil
        /// 走代理时用本地 DNS 结果连目标，而不是在远端再解析一次。
        public var useLocalHostItemForProxy: Bool? = nil
        /// 这些域名返回真实 IP 而不是 fake-ip。
        public var alwaysRealIP: [String] = []
        /// Wi-Fi 质量差时启用蜂窝辅助。
        public var wifiAssist: Bool? = nil
        /// Wi-Fi 与蜂窝同时使用（需无限流量）。
        public var allHybrid: Bool? = nil
        /// 这些主机名强制按 HTTP 处理，以便抓包/改写/脚本生效。
        public var forceHTTPEngineHosts: [String] = []
        /// 这些主机跳过协议嗅探，保持原始 TCP。
        public var rawTCPHosts: [String] = []
        /// 强制走 TUN 虚拟网卡的 CIDR 路由（`tun-included-routes`）。
        public var tunIncludedRoutes: [String] = []
        /// 命中 REJECT 规则的明文 HTTP 请求是否返回错误提示页（`show-error-page-for-reject`）。
        public var showErrorPageForReject: Bool? = nil
        /// 自定义 DNS 不可用时是否回退系统 DNS（`dns-fallback-system`）。
        public var dnsFallbackSystem: Bool? = nil
        /// Surge HTTP API / mihomo external-controller（`secret@host:port` 或 `host:port`）。
        public var httpAPI: String? = nil
        /// 是否启用 HTTP API Web 控制台（`http-api-web-dashboard`）。
        public var httpAPIWebDashboard: Bool? = nil
        /// 是否为 HTTP API 启用 HTTPS（`http-api-tls`）。
        public var httpAPITLS: Bool? = nil
        /// Surge `proxy-test-udp`：UDP 连通性测试参数（`hostname@ipv4`，如 `google.com@1.1.1.1`）。
        public var proxyTestUDP: String? = nil
        /// Surge `encrypted-dns-follow-outbound-mode`：加密 DNS 查询跟随出站模式（规则/全局走代理，直连走物理网卡）。
        public var encryptedDNSFollowOutboundMode: Bool? = nil
        /// mihomo `tcp-concurrent`：并发竞速连接多个解析 IP。
        public var tcpConcurrent: Bool? = nil
        /// mihomo `unified-delay`：统一采用端到端 HTTP 往返测速。
        public var unifiedDelay: Bool? = nil
        /// mihomo `find-process-mode`：`strict` / `always` / `off`。
        public var findProcessMode: String? = nil
        /// mihomo `keep-alive-interval`：TCP 保活间隔（秒）。
        public var keepAliveInterval: Int? = nil
        /// mihomo `global-client-fingerprint`：全局 TLS 指纹伪装。
        public var globalClientFingerprint: String? = nil
        /// mihomo `geodata-mode`：使用 GeoIP/GeoSite `.dat` 数据格式。
        public var geodataMode: Bool? = nil
        /// Surge Mac `set-system-socks-proxy`：启用系统代理时同步写入 macOS 系统 SOCKS 代理（需 FlameHelper）。
        public var setSystemSocksProxy: Bool? = nil
        /// Surge `always-raw-tcp-keywords`：按关键词跳过协议嗅探，保持原始 TCP。
        public var rawTCPKeywords: [String] = []
        /// Surge `allow-dns-svcb`：允许 DNS SVCB/HTTPS 记录查询（默认屏蔽以防绕过 Fake-IP）。
        public var allowDNSSVCB: Bool? = nil
        /// Surge `encrypted-dns-skip-cert-verification`：加密 DNS 跳过 TLS 证书校验。
        public var encryptedDNSSkipCertVerification: Bool? = nil
        /// Surge `icmp-forwarding`：增强模式 ICMP 转发开关（默认开启）。
        public var icmpForwarding: Bool? = nil
        /// mihomo `interface-name`：全局默认出站物理网卡名称（如 `en0`）。
        public var interfaceName: String? = nil
        /// 通过 `#!platform=ios|macos|all` 显式标注的字段平台覆盖表（键名统一规范为小写）。
        /// 仅保存与内置默认归属不同的标记，序列化写回时用于无损保留跨端配置元数据。
        public var fieldPlatformScopes: [String: PlatformScope] = [:]
        public var hasGeneralSection: Bool = false

        /// 返回指定字段实际生效的平台作用域（优先显式 `#!platform=...` 标注，其次内置归属表）。
        public func platformScope(for key: String) -> PlatformScope {
            let canonical = Self.canonicalKey(key)
            return fieldPlatformScopes[canonical] ?? Self.defaultPlatformScope(for: canonical)
        }

        /// 判断指定字段在目标平台上是否应当生效。
        public func isApplicable(key: String, on platform: PlatformScope = .current) -> Bool {
            platformScope(for: key).applies(to: platform)
        }

        /// 判断指定字段在目标平台上是否应当被忽略。
        public func shouldIgnore(key: String, on platform: PlatformScope = .current) -> Bool {
            !isApplicable(key: key, on: platform)
        }

        /// 返回按目标平台过滤后的运行时视图：非目标平台字段清零为默认值，原模型不受影响。
        public func filtered(for platform: PlatformScope = .current) -> Profile.GeneralSettings {
            var out = self
            if shouldIgnore(key: "dns-server", on: platform) { out.dnsServers = [] }
            if shouldIgnore(key: "encrypted-dns-server", on: platform) { out.encryptedDNSServers = [] }
            if shouldIgnore(key: "skip-proxy", on: platform) { out.skipProxy = [] }
            if shouldIgnore(key: "http-listen", on: platform) { out.httpListen = nil }
            if shouldIgnore(key: "socks5-listen", on: platform) { out.socks5Listen = nil }
            if shouldIgnore(key: "allow-wifi-access", on: platform) { out.allowWiFiAccess = nil }
            if shouldIgnore(key: "tun-excluded-routes", on: platform) { out.tunExcludedRoutes = [] }
            if shouldIgnore(key: "tun-included-routes", on: platform) { out.tunIncludedRoutes = [] }
            if shouldIgnore(key: "proxy-test-url", on: platform) { out.proxyTestURL = nil }
            if shouldIgnore(key: "internet-test-url", on: platform) { out.internetTestURL = nil }
            if shouldIgnore(key: "test-timeout", on: platform) { out.testTimeout = nil }
            if shouldIgnore(key: "geoip-maxmind-url", on: platform) { out.geoipMaxmindURL = nil }
            if shouldIgnore(key: "read-etc-hosts", on: platform) { out.readEtcHosts = nil }
            if shouldIgnore(key: "exclude-simple-hostnames", on: platform) { out.excludeSimpleHostnames = nil }
            if shouldIgnore(key: "udp-policy-not-supported-behaviour", on: platform) { out.udpPolicyNotSupportedBehaviour = nil }
            if shouldIgnore(key: "block-quic", on: platform) { out.blockQUICMode = nil }
            if shouldIgnore(key: "hijack-dns", on: platform) { out.hijackDNS = [] }
            if shouldIgnore(key: "loglevel", on: platform) { out.logLevel = nil }
            if shouldIgnore(key: "takeover-mode", on: platform) { out.takeoverMode = nil }
            if shouldIgnore(key: "ipv6", on: platform) { out.ipv6 = nil }
            if shouldIgnore(key: "ipv6-vif", on: platform) { out.ipv6VIF = nil }
            if shouldIgnore(key: "allow-hotspot-access", on: platform) { out.allowHotspotAccess = nil }
            if shouldIgnore(key: "udp-priority", on: platform) { out.udpPriority = nil }
            if shouldIgnore(key: "use-local-host-item-for-proxy", on: platform) { out.useLocalHostItemForProxy = nil }
            if shouldIgnore(key: "always-real-ip", on: platform) { out.alwaysRealIP = [] }
            if shouldIgnore(key: "wifi-assist", on: platform) { out.wifiAssist = nil }
            if shouldIgnore(key: "all-hybrid", on: platform) { out.allHybrid = nil }
            if shouldIgnore(key: "force-http-engine-hosts", on: platform) { out.forceHTTPEngineHosts = [] }
            if shouldIgnore(key: "always-raw-tcp-hosts", on: platform) { out.rawTCPHosts = [] }
            if shouldIgnore(key: "show-error-page-for-reject", on: platform) { out.showErrorPageForReject = nil }
            if shouldIgnore(key: "dns-fallback-system", on: platform) { out.dnsFallbackSystem = nil }
            if shouldIgnore(key: "http-api", on: platform) { out.httpAPI = nil }
            if shouldIgnore(key: "http-api-web-dashboard", on: platform) { out.httpAPIWebDashboard = nil }
            if shouldIgnore(key: "http-api-tls", on: platform) { out.httpAPITLS = nil }
            if shouldIgnore(key: "proxy-test-udp", on: platform) { out.proxyTestUDP = nil }
            if shouldIgnore(key: "encrypted-dns-follow-outbound-mode", on: platform) { out.encryptedDNSFollowOutboundMode = nil }
            if shouldIgnore(key: "tcp-concurrent", on: platform) { out.tcpConcurrent = nil }
            if shouldIgnore(key: "unified-delay", on: platform) { out.unifiedDelay = nil }
            if shouldIgnore(key: "find-process-mode", on: platform) { out.findProcessMode = nil }
            if shouldIgnore(key: "keep-alive-interval", on: platform) { out.keepAliveInterval = nil }
            if shouldIgnore(key: "global-client-fingerprint", on: platform) { out.globalClientFingerprint = nil }
            if shouldIgnore(key: "geodata-mode", on: platform) { out.geodataMode = nil }
            if shouldIgnore(key: "set-system-socks-proxy", on: platform) { out.setSystemSocksProxy = nil }
            if shouldIgnore(key: "always-raw-tcp-keywords", on: platform) { out.rawTCPKeywords = [] }
            if shouldIgnore(key: "allow-dns-svcb", on: platform) { out.allowDNSSVCB = nil }
            if shouldIgnore(key: "encrypted-dns-skip-cert-verification", on: platform) { out.encryptedDNSSkipCertVerification = nil }
            if shouldIgnore(key: "icmp-forwarding", on: platform) { out.icmpForwarding = nil }
            if shouldIgnore(key: "interface-name", on: platform) { out.interfaceName = nil }
            return out
        }

        public var hasAnyValue: Bool {
            hasGeneralSection
                || !dnsServers.isEmpty
                || !encryptedDNSServers.isEmpty
                || !skipProxy.isEmpty
                || httpListen != nil
                || socks5Listen != nil
                || allowWiFiAccess != nil
                || !tunExcludedRoutes.isEmpty
                || !tunIncludedRoutes.isEmpty
                || proxyTestURL != nil
                || internetTestURL != nil
                || testTimeout != nil
                || geoipMaxmindURL != nil
                || readEtcHosts != nil
                || excludeSimpleHostnames != nil
                || udpPolicyNotSupportedBehaviour != nil
                || blockQUICMode != nil
                || !hijackDNS.isEmpty
                || logLevel != nil
                || takeoverMode != nil
                || ipv6 != nil
                || ipv6VIF != nil
                || !localProxyUser.isEmpty || !localProxyPassword.isEmpty
                || allowHotspotAccess != nil
                || udpPriority != nil
                || useLocalHostItemForProxy != nil
                || !alwaysRealIP.isEmpty
                || wifiAssist != nil
                || allHybrid != nil
                || !forceHTTPEngineHosts.isEmpty
                || !rawTCPHosts.isEmpty
                || showErrorPageForReject != nil
                || dnsFallbackSystem != nil
                || httpAPI != nil
                || httpAPIWebDashboard != nil
                || httpAPITLS != nil
                || proxyTestUDP != nil
                || encryptedDNSFollowOutboundMode != nil
                || tcpConcurrent != nil
                || unifiedDelay != nil
                || findProcessMode != nil
                || keepAliveInterval != nil
                || globalClientFingerprint != nil
                || geodataMode != nil
                || setSystemSocksProxy != nil
                || !rawTCPKeywords.isEmpty
                || allowDNSSVCB != nil
                || encryptedDNSSkipCertVerification != nil
                || icmpForwarding != nil
                || interfaceName != nil
        }

        /// 解析并校验 `proxy-test-udp`（`hostname@ipv4`，例如 `google.com@1.1.1.1`）。
        public static func parseProxyTestUDP(_ raw: String) -> (hostname: String, serverIP: String)? {
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else { return nil }
            let parts = trimmed.split(separator: "@", maxSplits: 1, omittingEmptySubsequences: false)
            guard parts.count == 2 else { return nil }
            let host = String(parts[0]).trimmingCharacters(in: .whitespaces)
            let ip = String(parts[1]).trimmingCharacters(in: .whitespaces)
            guard !host.isEmpty,
                  host.rangeOfCharacter(from: .whitespacesAndNewlines) == nil,
                  isValidIPv4(ip) else { return nil }
            return (host, ip)
        }

        /// `ipv6-vif` 的合法取值。旧写法 `off` 归一成 `disabled`。
        public static func normalizeIPv6VIF(_ raw: String) -> String? {
            switch raw.trimmingCharacters(in: .whitespaces).lowercased() {
            case "disabled", "off": return "disabled"
            case "auto": return "auto"
            case "always": return "always"
            default: return nil
            }
        }

        public static func isValidIPv4(_ raw: String) -> Bool {
            let trimmed = raw.trimmingCharacters(in: .whitespaces)
            let parts = trimmed.split(separator: ".", omittingEmptySubsequences: false)
            guard parts.count == 4 else { return false }
            for part in parts {
                guard !part.isEmpty, part.count <= 3,
                      part.allSatisfy({ $0.isASCII && $0.isNumber }),
                      let val = Int(part), (0...255).contains(val) else {
                    return false
                }
            }
            return true
        }

        public static func isValidIPv4CIDR(_ raw: String) -> Bool {
            let trimmed = raw.trimmingCharacters(in: .whitespaces)
            let parts = trimmed.split(separator: "/", omittingEmptySubsequences: false)
            guard parts.count == 2,
                  isValidIPv4(String(parts[0])),
                  !parts[1].isEmpty,
                  parts[1].allSatisfy({ $0.isASCII && $0.isNumber }),
                  let prefix = Int(parts[1]), (0...32).contains(prefix) else {
                return false
            }
            return true
        }

        public static func parseListenAddress(_ raw: String) -> (host: String, port: Int, isWildcard: Bool)? {
            let trimmed = raw.trimmingCharacters(in: .whitespaces)
            guard !trimmed.isEmpty else { return nil }
            let host: String
            let portStr: String
            if trimmed.hasPrefix("[") {
                guard let close = trimmed.firstIndex(of: "]") else { return nil }
                host = String(trimmed[trimmed.index(after: trimmed.startIndex)..<close])
                let rest = trimmed[trimmed.index(after: close)...]
                guard rest.hasPrefix(":") else { return nil }
                portStr = String(rest.dropFirst())
                guard host.contains(":") else { return nil }
            } else {
                guard let colon = trimmed.lastIndex(of: ":") else { return nil }
                host = String(trimmed[..<colon])
                portStr = String(trimmed[trimmed.index(after: colon)...])
                guard !host.isEmpty, !host.contains(":") else { return nil }
                guard isValidIPv4(host) || host.lowercased() == "localhost" || host == "*" else {
                    return nil
                }
            }
            guard !portStr.isEmpty,
                  portStr.allSatisfy({ $0.isASCII && $0.isNumber }),
                  let port = Int(portStr), (1...65535).contains(port) else {
                return nil
            }
            let isWildcard = (host == "0.0.0.0" || host == "::" || host == "*")
            return (host, port, isWildcard)
        }

        public static func isValidHTTPURL(_ raw: String) -> Bool {
            let trimmed = raw.trimmingCharacters(in: .whitespaces)
            guard let comps = URLComponents(string: trimmed),
                  let scheme = comps.scheme?.lowercased(),
                  scheme == "http" || scheme == "https",
                  let host = comps.host, !host.isEmpty else {
                return false
            }
            return true
        }

        public static func isValidHijackDNSEntry(_ raw: String) -> Bool {
            let trimmed = raw.trimmingCharacters(in: .whitespaces)
            guard !trimmed.isEmpty else { return false }
            if trimmed == "*" || isValidIPv4(trimmed) {
                return true
            }
            guard let colon = trimmed.lastIndex(of: ":") else { return false }
            let host = String(trimmed[..<colon])
            let portStr = String(trimmed[trimmed.index(after: colon)...])
            guard !portStr.isEmpty,
                  portStr.allSatisfy({ $0.isASCII && $0.isNumber }),
                  let port = Int(portStr), (1...65535).contains(port) else {
                return false
            }
            return host == "*" || isValidIPv4(host)
        }

        public static func normalizeLogLevel(_ raw: String) -> String? {
            let lower = raw.trimmingCharacters(in: .whitespaces).lowercased()
            switch lower {
            case "verbose", "info", "notify", "warning", "error":
                return lower
            case "warn":
                return "warning"
            default:
                return nil
            }
        }

        public static func normalizeUDPNotSupportedBehaviour(_ raw: String) -> String? {
            UDPNotSupportedBehaviour.parse(raw)?.rawValue
        }

        public static func isSimpleHostname(_ raw: String) -> Bool {
            var s = raw.trimmingCharacters(in: .whitespaces)
            if s.hasSuffix(".") {
                s.removeLast()
            }
            guard !s.isEmpty else { return false }
            for ch in s {
                if ch == "." || ch == ":" || ch == "[" || ch == "]" || ch == "/" || ch.isWhitespace {
                    return false
                }
            }
            return true
        }
    }

    /// Surge `[Host]` 单条映射。
    public struct HostEntry: Equatable, Sendable {
        public var host: String
        public var value: String
        public init(host: String, value: String) {
            self.host = host
            self.value = value
        }
    }

    /// Surge `[MITM]` 段落配置。
    public struct MITMProfileSettings: Equatable, Sendable {
        public var enabled: Bool? = nil
        public var h2: Bool? = nil
        public var skipServerCertVerify: Bool? = nil
        public var autoQUICBlock: Bool? = nil
        public var hostnames: [String]? = nil
        /// 明确排除解密的主机（`hostname-disabled`）。
        public var disabledHostnames: [String] = []
        /// `tcp-connection`：是否对没有解密的主机也透传 TCP。
        public var tcpConnection: Bool? = nil
        /// 证书口令与证书本身（`ca-passphrase` / `ca-p12`）。
        ///
        /// 这两项决定「自带证书能不能用」：丢了就只能退回默认根证书，
        /// 已安装的用户侧配置全部失效，因此必须原样往返。
        public var caPassphrase: String = ""
        public var caP12: String = ""
        public var hasMITMSection: Bool = false
    }

    /// Surge `[Header Rewrite]` 单条规则。
    ///
    /// 形如 `http-request <regex> header-replace <Header> "<value>"`。与
    /// `[URL Rewrite]` 同属改写段，但作用在请求头上，不能混进 urlRewrites。
    public struct HeaderRewriteRule: Equatable, Sendable {
        /// `http-request` / `http-response`
        public var direction: String
        public var pattern: String
        /// `header-replace` / `header-add` / `header-del`
        public var action: String
        public var headerName: String
        public var value: String
    }

    /// Surge `[URL Rewrite]` 单条规则（`<pattern> <replacement> <mode>`）。
    public struct URLRewriteRule: Equatable, Sendable {
        public var pattern: String
        public var replacement: String
        public var mode: String
    }

    /// 订阅配置标记（`#!SUBSCRIBED-CONFIG`）。
    ///
    /// 文件首行出现这一行，表示内容由远端订阅托管：App 按 `interval` 拉取，
    /// 并且**不允许在编辑器里直接改**——改了下次拉取就被覆盖，用户会以为
    /// 自己改的没生效。本地导入的配置没有这一行，可自由编辑。
    ///
    /// 参数沿用 Surge `#!MANAGED-CONFIG` 那套：`<url> interval=<秒> strict=<bool>`。
    /// `strict` 为 false（默认）时，拉取失败沿用旧配置。
    ///
    /// 用我们自己的名字而不直接沿用 `MANAGED-CONFIG`：那是 Surge 的标记，
    /// 混用会让「这份文件归谁管」含糊。导入时仍认那个写法（见
    /// `ProfileCodec.subscriptionMarkers`），写出去只用 `SUBSCRIBED-CONFIG`。
    public struct ManagedConfig: Equatable, Sendable {
        public var url: String
        /// 拉取间隔（秒），缺省 86400
        public var interval: Int = 86400
        /// 到期后必须更新成功，否则不接受旧配置
        public var strict: Bool = false

        public init(url: String, interval: Int = 86400, strict: Bool = false) {
            self.url = url
            self.interval = interval
            self.strict = strict
        }
    }

    public var managed: ManagedConfig? = nil

    public var general = GeneralSettings()
    public var hosts: [HostEntry] = []
    public var mitm = MITMProfileSettings()
    public var keystoreItems: [KeystoreItem] = []
    public var urlRewrites: [URLRewriteRule] = []
    public var headerRewrites: [HeaderRewriteRule] = []
    public var proxies: [Proxy] = []
    public var proxyGroups: [ProxyGroup] = []
    /// Clash 的 rule-providers 声明：名称 → 来源。
    /// Surge 风格直接写在规则里的 `RULE-SET,URL,策略` 不需要这一项。
    public var ruleProviders: [String: RuleProvider] = [:]
    /// Clash 的 proxy-providers 声明：名称 → 订阅源。
    ///
    /// 用途是「把一组节点从远端订阅展开成 proxies」。组里写
    /// `use: [名称]` 就引用这里的来源，运行时拉取并展开。
    public var proxyProviders: [String: ProxyProvider] = [:]

    /// 一个订阅源。除地址外还带自己的过滤与更新周期——机场订阅里
    /// 常混着「剩余流量」这类假节点，靠 filter 挡掉。
    public struct ProxyProvider: Equatable, Identifiable, Sendable {
        public var name: String
        public var url: String
        /// 节点过滤正则（支持负向前瞻 `(?!...)` 表示排除）
        public var filter: String = ""
        /// 更新间隔（秒），与 Clash 的 interval 一致
        public var interval: Int = 3600
        /// 追加到该订阅节点列表末尾的**本机节点名**。
        ///
        /// mihomo 的 strategy group 支持 `proxies` 与 `use` 并存（成员相加），
        /// 但订阅本身没有这个能力。这里把它补上：订阅 = 远端节点 + 本地追加，
        /// 合起来才是最终生效的列表。
        public var append: [String] = []
        /// 批量覆写：为订阅拉回来的节点名统一加前缀/后缀
        public var overridePrefix: String = ""
        public var overrideSuffix: String = ""
        /// 批量覆写：统一开启/关闭 UDP、阻止 QUIC、或指定前置代理
        public var overrideUDP: Bool? = nil
        public var overrideBlockQUIC: Bool? = nil
        public var overrideDialerProxy: String = ""
        public var id: String { name }

        public init(
            name: String,
            url: String,
            filter: String = "",
            interval: Int = 3600,
            append: [String] = [],
            overridePrefix: String = "",
            overrideSuffix: String = "",
            overrideUDP: Bool? = nil,
            overrideBlockQUIC: Bool? = nil,
            overrideDialerProxy: String = ""
        ) {
            self.name = name
            self.url = url
            self.filter = filter
            self.interval = interval
            self.append = append
            self.overridePrefix = overridePrefix
            self.overrideSuffix = overrideSuffix
            self.overrideUDP = overrideUDP
            self.overrideBlockQUIC = overrideBlockQUIC
            self.overrideDialerProxy = overrideDialerProxy
        }
    }
    /// 规则原文，形如 `DOMAIN-SUFFIX,google.com,SDP`。
    /// 保留字符串而不是解析后的结构，是因为要支持用户在文本框里直接编辑。
    public var rules: [String] = []

    /// 子规则列表（mihomo 顶层 `sub-rules:`）：名字 → 规则原文列表。
    ///
    /// 与 mihomo 一致，这是一张**独立**的规则表：`rematch` 出站的
    /// `target-sub-rule` 命中后，重匹配改用这张表里的规则，而不是主 rules。
    /// 名字在配置里是精确字符串（不区分大小写的按键归一化会改变引用语义）。
    public var subRules: [String: [String]] = [:]

    /// YAML 解析时发现的结构性问题（如重复的 `sub-rules` 名字）。
    ///
    /// 解析器对订阅这种不可信输入不抛错（整份丢弃比跳过一行更糟），
    /// 但问题必须有去处：扩展侧启动时据此明确失败，App 侧保存校验也会读。
    public var parseIssues: [String] = []

    /// 规则与全局模式可选的出口：DIRECT / REJECT 系列固定在最前，之后是
    /// 策略组、代理节点。
    public var outboundChoices: [String] {
        var list = ["DIRECT"] + RejectPolicy.allNames
        list.append(contentsOf: proxyGroups.map(\.name))
        list.append(contentsOf: proxies.map(\.name))
        return list
    }

    /// 把出口名解析成配置里实际存在的名字（大小写不敏感）。
    /// nil 表示配置里没有这个出口。
    public func resolvedOutbound(named raw: String) -> String? {
        let name = raw.trimmingCharacters(in: .whitespaces)
        guard !name.isEmpty else { return nil }
        if let group = proxyGroups.first(where: {
            $0.name.caseInsensitiveCompare(name) == .orderedSame
        }) {
            return group.name
        }
        return proxies.first {
            $0.name.caseInsensitiveCompare(name) == .orderedSame
        }?.name
    }

    /// 配置里一处按名字引用某个出口（代理或代理组）的位置。
    public struct OutboundReference: Equatable, Sendable {
        /// 引用的位置描述（界面直接展示）。
        public let location: String
        /// 该引用是否阻止删除：规则策略与前置链（underlying/dialer）是按名
        /// 解析的标量引用，指向不存在的名字会让配置失效；组成员、包含其他
        /// 组、订阅追加是列表成员，删除时可以自动摘除，不阻止。
        public let blocksDeletion: Bool

        public init(location: String, blocksDeletion: Bool) {
            self.location = location
            self.blocksDeletion = blocksDeletion
        }
    }

    private func nameMatches(_ value: String, _ name: String) -> Bool {
        value.trimmingCharacters(in: .whitespaces)
            .caseInsensitiveCompare(name) == .orderedSame
    }

    /// 配置中所有按名字引用 `name` 的位置（自身引用不计：删掉实体时一并消失）。
    public func references(to name: String) -> [OutboundReference] {
        var out: [OutboundReference] = []
        for line in rules where ProfileRule.policy(in: line).map({ nameMatches($0, name) }) == true {
            out.append(OutboundReference(
                location: "规则：\(line)", blocksDeletion: !ProfileRule.isDisabledLine(line)))
        }
        for subName in subRules.keys.sorted() {
            for line in subRules[subName] ?? []
            where ProfileRule.policy(in: line).map({ nameMatches($0, name) }) == true {
                out.append(OutboundReference(
                    location: "子规则「\(subName)」：\(line)",
                    blocksDeletion: !ProfileRule.isDisabledLine(line)))
            }
        }
        for group in proxyGroups where !nameMatches(group.name, name) {
            if group.proxies.contains(where: { nameMatches($0, name) }) {
                out.append(OutboundReference(
                    location: "代理组「\(group.name)」的成员", blocksDeletion: false))
            }
            if group.includeOtherGroups.contains(where: { nameMatches($0, name) }) {
                out.append(OutboundReference(
                    location: "代理组「\(group.name)」包含的其他代理组", blocksDeletion: false))
            }
            if nameMatches(group.underlyingProxy, name) {
                out.append(OutboundReference(
                    location: "代理组「\(group.name)」的前置代理", blocksDeletion: true))
            }
            if nameMatches(group.dialerProxy, name) {
                out.append(OutboundReference(
                    location: "代理组「\(group.name)」的拨号前置", blocksDeletion: true))
            }
        }
        for proxy in proxies where !nameMatches(proxy.name, name) {
            if let v = proxy.fields["underlying-proxy"], nameMatches(v, name) {
                out.append(OutboundReference(
                    location: "代理「\(proxy.name)」的前置代理", blocksDeletion: true))
            }
            if let v = proxy.fields["dialer-proxy"], nameMatches(v, name) {
                out.append(OutboundReference(
                    location: "代理「\(proxy.name)」的拨号前置", blocksDeletion: true))
            }
        }
        for key in proxyProviders.keys.sorted() {
            guard let provider = proxyProviders[key] else { continue }
            if provider.append.contains(where: { nameMatches($0, name) }) {
                out.append(OutboundReference(
                    location: "订阅源「\(key)」追加的节点", blocksDeletion: false))
            }
            if nameMatches(provider.overrideDialerProxy, name) {
                out.append(OutboundReference(
                    location: "订阅源「\(key)」的拨号前置", blocksDeletion: true))
            }
        }
        return out
    }

    /// 把所有按名字引用 `oldName` 的位置改成 `newName`：规则策略、组成员、
    /// 包含其他代理组、前置链（underlying/dialer）与订阅追加/拨号前置。
    public mutating func renameOutboundReference(from oldName: String, to newName: String) {
        guard !nameMatches(oldName, newName) || oldName != newName else { return }
        for i in proxies.indices {
            for key in ["underlying-proxy", "dialer-proxy"] {
                if let v = proxies[i].fields[key], nameMatches(v, oldName) {
                    proxies[i].fields[key] = newName
                }
            }
        }
        for i in proxyGroups.indices {
            proxyGroups[i].proxies = proxyGroups[i].proxies.map {
                nameMatches($0, oldName) ? newName : $0
            }
            proxyGroups[i].includeOtherGroups = proxyGroups[i].includeOtherGroups.map {
                nameMatches($0, oldName) ? newName : $0
            }
            if nameMatches(proxyGroups[i].underlyingProxy, oldName) {
                proxyGroups[i].underlyingProxy = newName
            }
            if nameMatches(proxyGroups[i].dialerProxy, oldName) {
                proxyGroups[i].dialerProxy = newName
            }
        }
        for key in Array(proxyProviders.keys) {
            guard var provider = proxyProviders[key] else { continue }
            provider.append = provider.append.map {
                nameMatches($0, oldName) ? newName : $0
            }
            if nameMatches(provider.overrideDialerProxy, oldName) {
                provider.overrideDialerProxy = newName
            }
            proxyProviders[key] = provider
        }
        rules = rules.map { ProfileRule.rewritingPolicy(in: $0, from: oldName, to: newName) }
        for key in Array(subRules.keys) {
            subRules[key] = (subRules[key] ?? []).map {
                ProfileRule.rewritingPolicy(in: $0, from: oldName, to: newName)
            }
        }
    }

    /// 删除出口时摘除列表式成员引用（组成员、包含其他代理组、订阅追加）；
    /// 按名解析的标量引用（规则策略、前置链）不在此处理，由删除方先行阻止。
    public mutating func removeOutboundMembership(of name: String) {
        for i in proxyGroups.indices {
            proxyGroups[i].proxies.removeAll {
                $0.trimmingCharacters(in: .whitespaces)
                    .caseInsensitiveCompare(name) == .orderedSame
            }
            proxyGroups[i].includeOtherGroups.removeAll {
                $0.trimmingCharacters(in: .whitespaces)
                    .caseInsensitiveCompare(name) == .orderedSame
            }
        }
        for key in Array(proxyProviders.keys) {
            guard var provider = proxyProviders[key] else { continue }
            provider.append.removeAll { nameMatches($0, name) }
            proxyProviders[key] = provider
        }
    }

    /// 全局模式「自动」时用的出口：优先 GLOBAL / PROXY 组，否则第一个
    /// 策略组，再否则第一个节点。
    public var defaultGlobalProxyTarget: String? {
        proxyGroups.first {
            let n = $0.name.lowercased()
            return n == "global" || n == "proxy"
        }?.name ?? proxyGroups.first?.name ?? proxies.first?.name
    }

    /// 是否是一份空配置（什么都没写）。
    ///
    /// 用来判断 Addon 文件是否为空，空文件不该参与合并。
    public var isEmpty: Bool {
        proxies.isEmpty && proxyGroups.isEmpty && rules.isEmpty
            && proxyProviders.isEmpty && ruleProviders.isEmpty
            && subRules.isEmpty && hosts.isEmpty
            && urlRewrites.isEmpty && headerRewrites.isEmpty
            && !general.hasAnyValue && !mitm.hasMITMSection
    }

    /// 把一个 Addon 叠到当前配置上，返回合并结果与「哪些条目来自 Addon」。
    ///
    /// 合并规则按内容类型分三种：
    ///
    /// - **节点 / 策略组 / 各类 provider**：按**名字**判重，同名整条替换，
    ///   不同名追加。名字是唯一的身份（规则引用、组引用都按名字解析），
    ///   同名只能有一个来源，Addon 优先。
    /// - **策略组是同名整组替换**，不是成员合并：Addon 里写
    ///   `HOME = select, A, B` 就是完整的 HOME，原成员不保留。要保留旧成员
    ///   得自己写进去。
    /// - **规则**没有名字，只能**追加 + 整行去重**：Addon 的规则整体排在
    ///   前面（规则按顺序匹配，排前面即生效），主配置里**不同**的行接在后面。
    ///   注意同名不同策略的两条（`…,google.com,DIRECT` 与 `…,google.com,PROXY`）
    ///   会同时存在——这不是 bug，是刻意保留的：规则表是用户能看见、能改的，
    ///   替用户删掉主配置里那条反而会让「我的配置少了东西」说不清。
    ///
    /// `general` / `mitm` / `hosts` 等段目前**不参与合并**（Addon 里写了也不
    /// 生效），见 docs/CONFIG-FORMAT.md。
    ///
    /// 返回的 `addonProxyNames` / `addonGroupNames` 供界面打「扩展」标签；
    /// 规则按「Addon 里有这一行」判断。
    public func merging(addon: Profile) -> (profile: Profile,
                                     addonProxyNames: Set<String>,
                                     addonGroupNames: Set<String>,
                                     addonRules: Set<String>) {
        var out = self

        var proxyNames = Set<String>()
        for node in addon.proxies {
            if let i = out.proxies.firstIndex(where: { $0.name == node.name }) {
                out.proxies[i] = node
            } else {
                out.proxies.append(node)
            }
            proxyNames.insert(node.name)
        }

        var groupNames = Set<String>()
        for group in addon.proxyGroups {
            if let i = out.proxyGroups.firstIndex(where: { $0.name == group.name }) {
                out.proxyGroups[i] = group
            } else {
                out.proxyGroups.append(group)
            }
            groupNames.insert(group.name)
        }

        // 规则是有序表，覆盖没有意义：Addon 的规则排在前面（优先级更高），
        // 完全相同的行去重，免得同一条规则出现两次。
        var rules = addon.rules
        let addonRuleSet = Set(addon.rules)
        for rule in out.rules where !addonRuleSet.contains(rule) {
            rules.append(rule)
        }
        out.rules = rules

        for (name, provider) in addon.proxyProviders { out.proxyProviders[name] = provider }
        for (name, provider) in addon.ruleProviders { out.ruleProviders[name] = provider }
        for (name, sub) in addon.subRules { out.subRules[name] = sub }

        return (out, proxyNames, groupNames, addonRuleSet)
    }

    /// 展开 proxy-providers：把远端订阅里的节点并入 proxies，
    /// 并把组的 `use:` 展开成具体的成员名。
    ///
    /// 只在**运行时**做这件事，不写回配置文件。订阅内容随时会变，
    /// 固化进本地配置后节点失效了也看不出来。
    ///
    /// - Parameter loader: (provider 名称, URL) → 节点列表。抽成闭包是为了
    ///   让调用方决定来源（生产用 ProxyProviderLoader，测试可注入固定值）。
    public func expanded(loader: (String, String) -> [Proxy]) -> Profile {
        guard !proxyProviders.isEmpty || proxyGroups.contains(where: { !$0.use.isEmpty })
        else { return self }

        var out = self
        // 已存在的名字不覆盖：用户显式写的节点优先
        var existing = Set(out.proxies.map(\.name))
        var byProvider: [String: [String]] = [:]

        for (providerName, provider) in proxyProviders.sorted(by: { $0.key < $1.key }) {
            var names: [String] = []
            var nodes = loader(providerName, provider.url)
            // 订阅源自己的 filter：机场会把「剩余流量」这类
            // 假节点塞进订阅，它们不可拨号，必须在这里就挡掉。
            nodes = Self.applyFilter(nodes, filter: provider.filter)
            for node in nodes {
                var copy = node
                if !provider.overridePrefix.isEmpty {
                    copy.name = provider.overridePrefix + copy.name
                }
                if !provider.overrideSuffix.isEmpty {
                    copy.name += provider.overrideSuffix
                }
                if let udp = provider.overrideUDP {
                    copy.fields["udp"] = udp ? "true" : "false"
                }
                if let bq = provider.overrideBlockQUIC {
                    copy.fields["block-quic"] = bq ? "true" : "false"
                }
                if !provider.overrideDialerProxy.isEmpty {
                    copy.fields["dialer-proxy"] = provider.overrideDialerProxy
                }
                // 同名节点加后缀区分，避免两个订阅撞名后互相覆盖
                var name = copy.name
                var n = 1
                while existing.contains(name) {
                    n += 1
                    name = "\(copy.name) (\(n))"
                }
                existing.insert(name)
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
            guard !group.use.isEmpty || !group.includeOtherGroups.isEmpty else { continue }
            var members = group.proxies
            for providerName in group.use {
                members.append(contentsOf: byProvider[providerName] ?? [])
            }
            // include-other-group 引用的是别的组，取它们的成员表。被引用的组
            // 可能自己也有 use，所以按名字先取已经展开完的成员；同轮内按
            // 声明顺序处理，出现环时用 visited 兜住。
            for refName in group.includeOtherGroups {
                guard let targetName = out.proxyGroups.first(where: {
                    $0.name.caseInsensitiveCompare(refName) == .orderedSame
                })?.name else { continue }
                let target = out.proxyGroups.first { $0.name == targetName }
                for member in target?.proxies ?? [] where !members.contains(member) {
                    members.append(member)
                }
                for providerName in target?.use ?? [] {
                    for member in byProvider[providerName] ?? [] where !members.contains(member) {
                        members.append(member)
                    }
                }
            }

            // 应用 filter。
            //
            // 机场会在订阅里塞「剩余流量：3.11 TB」「套餐到期：长期有效」
            // 这类假节点，它们不可拨号。不排除的话 auto 组会选中它们，
            // 表现是「节点都在、但代理全不通」——实测就是这样卡住的。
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
    public static func engineKind(forType type: String) -> String? {
        switch type.lowercased() {
        case "sdp": return "sdp"
        case "wireguard", "wg": return "wg"
        case "tailscale", "ts": return "ts"
        case "openvpn": return "openvpn"
        default: return nil
        }
    }

    /// 将「命中正则」与「排除正则」合并为单条 ICU 正则（使用负向前瞻）。
    public static func combineFilter(include: String, exclude: String) -> String {
        if exclude.isEmpty { return include }
        if include.isEmpty { return "^(?!.*(?:\(exclude))).*" }
        return "^(?!.*(?:\(exclude)))(?=.*(?:\(include))).*"
    }

    /// 按正则过滤节点列表。组与订阅源共用同一套语义。
    public static func applyFilter(_ nodes: [Proxy], filter: String) -> [Proxy] {
        guard !filter.isEmpty, let re = try? NSRegularExpression(pattern: filter) else {
            return nodes
        }
        return nodes.filter { n in
            re.firstMatch(in: n.name, range: NSRange(n.name.startIndex..., in: n.name)) != nil
        }
    }

    public struct Proxy: Equatable, Identifiable, Sendable {
        public var name: String
        /// clash 的类型名。隧道类（sdp/wireguard/tailscale）与流式代理类
        /// （http/socks5/trojan/vmess…）都走这个字段，具体由
        /// MergedProvider.engineKind 决定用哪种引擎。
        public var type: String
        /// 原始字段，各类型自己解释
        public var fields: [String: String] = [:]
        /// 嵌套字段，如 reality-opts / ws-opts / grpc-opts。
        ///
        /// 订阅里这些是内联 map（`reality-opts: { public-key: x }`），
        /// 塞不进 [String: String]。带 reality 的 VLESS 节点全靠它，
        /// 丢了就注册失败——实测 163 个节点里有 60 个因此失败。
        ///
        /// 第三层 map（`ws-opts.headers`）用扁平 key 编码（`headers.Host`），
        /// 保持这里的类型不变；见 ProfileYAML.FlowMap。
        public var maps: [String: [String: String]] = [:]
        /// 由若干 map 组成的列表，如 WireGuard 的多个 peer：
        ///
        ///     peers: [{ public-key: x, endpoint: a:1 }, { public-key: y, ... }]
        ///
        /// 用行内流式写法：块式（每项单独几行）在手写解析器里要再开一层
        /// 缩进状态，风险高；流式写法 mihomo 同样能解析。
        public var mapLists: [String: [[String: String]]] = [:]
        public var id: String { name }

        public init(
            name: String,
            type: String,
            fields: [String: String] = [:],
            maps: [String: [String: String]] = [:],
            mapLists: [String: [[String: String]]] = [:]
        ) {
            self.name = name
            self.type = type
            self.fields = fields
            self.maps = maps
            self.mapLists = mapLists
        }

        /// 该类型有哪些字段、分别叫什么、是不是敏感值。
        /// 界面据此渲染，新增类型只要在这里补一行。
        ///
        /// 表单怎么分组、哪些是开关、哪些是下拉，都由 `Field` 自己声明，
        /// 不在这里另立一份键集合——两份清单迟早对不上。

        /// 没有显式 `section` 的字段归入这一段（表单里最后一张卡片）。
        public static let defaultSection = "选项"

        /// 开关行共用的灰色说明，省得每个协议各写一遍。
        private static let skipCertHelp = "只在服务端证书不受信任时打开。"
        private static let udpHelp = "允许通过该节点转发 UDP。"
        private static let clientFingerprintOptions = [
            "", "chrome", "firefox", "safari", "random",
            "chrome-133", "firefox-120", "firefox-148",
            "safari-16", "safari-26",
        ]

        /// 该类型下哪些字段是必填的。
        ///
        /// 单独列而不是塞进 `Field`：schema 要给几十种类型各写一遍，
        /// 必填是少数几个关键字段，集中在这里一眼能看全。
        public static func requiredKeys(for type: String) -> Set<String> {
            switch type.lowercased() {
            case "wireguard", "wg":
                return ["privateKey", "address", "peerPublicKey", "endpoint"]
            case "sdp":
                return ["gateway", "token"]
            case "tailscale", "ts":
                return []
            case "zerotier", "zt":
                return ["network"]
            case "easytier", "et":
                return ["network-name"]
            case "openvpn":
                return ["server", "port", "ca"]
            case "hysteria":
                return ["server", "port", "up", "down"]
            case "mieru", "hysteria2", "hy2":
                return ["server"]
            default:
                // 流式代理：至少要有服务器和端口
                return ["server", "port"]
            }
        }

        public static func schema(for type: String) -> [Field] {
            switch type.lowercased() {
            case "wireguard", "wg":
                return [
                    .init("privateKey", "私钥", secret: true, section: "服务器"),
                    .init("peerPublicKey", "对端公钥", section: "服务器"),
                    .init("presharedKey", "预共享密钥", secret: true, section: "服务器"),
                    .init("endpoint", "对端地址", hint: "host:port", section: "服务器"),
                    .init("address", "内网地址", hint: "10.0.0.3/32（支持 IPv4/IPv6 逗号分隔）", section: "网络"),
                    .init("allowedIPs", "允许网段", hint: "10.0.0.0/24（支持 IPv4/IPv6 逗号分隔）", section: "网络"),
                    .init("dns", "DNS", hint: "8.8.8.8", section: "网络"),
                    .init("mtu", "MTU", hint: "1420", section: "网络"),
                    .init("keepalive", "保活秒数", hint: "25", section: "选项",
                          help: "每隔多少秒发一次握手；在 NAT 后面时需要。"),
                    .init("allow-inbound", "允许组网设备入站", toggle: true, section: "选项",
                          help: "开启后组网对端主动连接本机虚拟地址时，转送到本机服务（127.0.0.1:<端口>）；默认关闭。"),
                    .init("reserved", "Reserved", hint: "1,2,3（可选 3 字节）", section: "选项"),
                ]
            case "tailscale", "ts":
                return [
                    .init("hostname", "设备名", section: "服务器"),
                    .init("authKey", "Auth Key", secret: true, section: "服务器"),
                    .init("control-url", "控制服务器", hint: "https://controlplane.tailscale.com",
                          section: "服务器",
                          help: "留空使用 Tailscale 官方控制面；自建 Headscale 时填写服务地址。"),
                    .init("mtu", "MTU", hint: "1280", section: "网络"),
                    .init("prefer-ipv6", "IPv6 优先", toggle: true, section: "网络",
                          help: "MagicDNS 对双栈节点优先返回 IPv6（AAAA），单栈 IPv4 节点不受影响。"),
                    .init("derp-only", "仅使用 DERP 中继", toggle: true, section: "网络",
                          help: "禁用 DISCO 直连打洞，所有流量强制经 DERP 中继转发。"),
                    .init("routes", "接受网段", hint: "100.64.0.0/10", section: "路由",
                          help: "额外并入 utun 的网段；100.64.0.0/10 默认就有。"),
                    .init("accept-routes", "接受子网路由", toggle: true, section: "路由",
                          help: "访问对端通告的子网（如 192.168.31.0/24）时必须打开。"),
                    .init("advertise-routes", "通告子网路由", hint: "192.168.1.0/24（逗号分隔）",
                          section: "路由",
                          help: "把本机可达的局域网段通告给 tailnet；需在管理后台批准生效。"),
                    .init("accept-dns", "使用 Tailscale DNS", toggle: true, defaultOn: true, section: "路由",
                          help: "开启后由 MagicDNS（100.100.100.100）解析 tailnet 域名、ExtraRecords、PTR 与 Split DNS。"),
                    .init("exit-node", "出口节点", section: "出口",
                          help: "所有流量经所选节点出网；选择「自动选择」时优先在线直连且优先级最高的出口节点。"),
                    .init("advertise-exit-node", "本机作为出口节点", toggle: true,
                          section: "出口",
                          help: "开启并保存后，到管理后台的该设备 → Edit route settings 勾选 "
                              + "「Use as exit node」批准；随后其它设备即可把本机选为出口。"),
                    .init("exit-node-allow-lan-access", "出口节点允许局域网", toggle: true,
                          section: "出口",
                          help: "经出口节点时仍可访问本机所在局域网。"),
                    .init("allow-peer-access", "允许对端访问", toggle: true, defaultOn: true,
                          section: "选项",
                          help: "关闭即启用 Shields Up：拒绝其他节点主动入站连接，仅放行本机发起会话的回包。"),
                    .init("allow-inbound", "允许组网设备入站", toggle: true, section: "选项",
                          help: "开启后组网对端主动连接本机虚拟地址时，转送到本机服务（127.0.0.1:<端口>）；需同时开启上方「允许对端访问」；默认关闭。"),
                    .init("idle-keepalive", "空闲断开秒数", hint: "0（默认常连）",
                          section: "选项",
                          help: "超过指定秒数无任何收发流量时自动休眠停止；留空或 0 表示保持常连。"),
                ]
            case "sdp":
                return [
                    .init("gateway", "网关", hint: "host:port", section: "服务器"),
                    .init("serverName", "服务器名", hint: "sdp.cscec5b.com.cn", section: "服务器"),
                    .init("token", "令牌", secret: true, section: "服务器"),
                ]
            case "zerotier", "zt":
                var f: [Field] = [
                    .init("network", "网络 ID", hint: "16 位十六进制", section: "服务器"),
                    .init("identity-secret", "身份密钥", secret: true, section: "服务器"),
                    .init("orbit", "Moon 节点", hint: "world:seed，可逗号分隔", section: "服务器",
                          help: "加入自建 Moon 根服务器；支持 worldID:seedID 逗号分隔。"),
                    .init("planet", "Planet 文件路径", hint: "可选，自建 Planet 路径", section: "服务器",
                          help: "留空使用官方 Earth Planet；自建根服务器时填写自定义 planet 文件路径。"),
                    .init("routes", "静态路由", hint: "10.147.17.0/24，可逗号分隔", section: "路由"),
                    .init("dns", "自定义 DNS", hint: "10.147.17.53，可逗号分隔", section: "路由"),
                    .init("dns-domain", "DNS 搜索域", hint: "可选，如 zt.local", section: "路由",
                          help: "自定义 ZeroTier DNS 搜索域；留空则使用控制器推送的域。"),
                    .init("allow-managed", "允许托管 IP 与路由", toggle: true, defaultOn: true, section: "路由",
                          help: "接受控制器下发的虚拟 IP 与托管内网路由（等价官方 allowManaged）。"),
                    .init("allow-global", "允许公网路由", toggle: true, defaultOn: false, section: "路由",
                          help: "允许控制器下发非私有（公网）IP 段路由（等价官方 allowGlobal）。"),
                    .init("allow-default", "允许默认出口路由", toggle: true, defaultOn: false, section: "路由",
                          help: "允许控制器下发 0.0.0.0/0 默认路由走出口节点（等价官方 allowDefault）。"),
                    .init("allow-dns", "使用 ZeroTier DNS", toggle: true, defaultOn: true, section: "路由",
                          help: "接受控制器推送的 DNS 服务器与搜索域（等价官方 allowDNS）。"),
                    .init("mtu", "MTU", hint: "1280", section: "选项"),
                    .init("primary-port", "主端口", hint: "9993", section: "选项"),
                    .init("tcp-fallback", "TCP 回退", toggle: true, section: "选项",
                          help: "UDP 不通时改用 TCP 443 连 Planet 服务器。"),
                ]
                f.append(.init("allow-inbound", "允许组网设备入站", toggle: true, section: "选项",
                               help: "开启后组网对端主动连接本机虚拟地址时，转送到本机服务（127.0.0.1:<端口>）；默认关闭。"))
                #if !os(iOS)
                f.append(.init("l3-passthrough", "L3 直通模式", toggle: true, section: "选项",
                               help: "开启后保留原生 L3/L2 透传（如局域网广播与对端源 IP），但不支持策略组故障转移、本地代理端口直通与抓包；仅 macOS 有效。"))
                #endif
                return f
            case "easytier", "et":
                var f: [Field] = [
                    .init("network-name", "网络名称", section: "身份"),
                    .init("network-secret", "网络密钥", secret: true, section: "身份"),
                    .init("instance-name", "实例名", section: "身份"),
                    .init("encryption-algorithm", "加密算法", section: "身份",
                          options: ["", "aes-gcm", "aes-256-gcm", "chacha20", "none"],
                          help: "默认 aes-gcm；需与同网络其他节点保持一致。"),
                    .init("disable-encryption", "关闭加密", toggle: true, section: "身份",
                          help: "关闭 legacy 数据面加密（仅在所有节点同时关闭时使用）。"),
                    .init("secure-mode", "安全模式 (Noise_XX)", toggle: true, section: "身份",
                          help: "开启端到端 Noise_XX / Noise_IK 会话加密，中继节点无法解密载荷。"),
                    .init("secure-mode-private-key", "安全模式私钥", hint: "可选，32 字节 X25519 base64",
                          secret: true, section: "身份",
                          help: "留空每次启动随机生成；固定私钥便于其他节点配置公钥白名单。"),
                    .init("trusted-peer-public-keys", "可信公钥白名单", hint: "可选，base64/hex 公钥逗号分隔",
                          section: "身份",
                          help: "仅允许白名单内的静态公钥完成安全模式握手（Credential 模式可留空网络密钥）。"),
                    .init("dhcp", "DHCP 自动 IP", toggle: true, section: "网络",
                          help: "未指定虚拟 IPv4 时自动从全网对齐网段并避冲突分配。"),
                    .init("virtual-ipv4", "虚拟 IPv4", hint: "10.144.0.1/24", section: "网络"),
                    .init("mtu", "MTU", hint: "1380", section: "网络"),
                    .init("magic-dns", "MagicDNS", toggle: true, section: "网络",
                          help: "用 MagicDNS 给其它节点分配可解析的域名。"),
                    .init("magic-dns-zone", "MagicDNS 域", hint: "et.net", section: "网络"),
                    .init("peers", "启动节点", hint: "udp://1.2.3.4:11010，可逗号分隔",
                          section: "连接"),
                    .init("listeners", "监听", hint: "udp://0.0.0.0:11010", section: "连接"),
                    .init("mapped-listeners", "映射监听", section: "连接"),
                    .init("stun-servers", "STUN 服务器", hint: "可选，udp://host:port 逗号分隔",
                          section: "连接",
                          help: "留空使用内置默认 STUN 列表做 NAT 类型探测与打洞。"),
                    .init("disable-p2p", "禁止 P2P", toggle: true, section: "连接",
                          help: "只通过中继转发，不和对端直连。"),
                    .init("p2p-only", "仅 P2P", toggle: true, section: "连接",
                          help: "只和对端直连，不使用中继。"),
                    .init("disable-udp-hole-punching", "禁止 UDP 打洞", toggle: true,
                          section: "连接", help: "只走中继，不做 UDP NAT 打洞。"),
                    .init("disable-tcp-hole-punching", "禁止 TCP 打洞", toggle: true,
                          section: "连接", help: "UDP 打洞失败后不再尝试 TCP 打洞。"),
                    .init("enable-kcp-proxy", "KCP 代理", toggle: true, section: "连接",
                          help: "把发往其它节点的 TCP 流转成 KCP，改善高丢包/抖动线路下的性能；对端不支持时自动回退 TCP。"),
                    .init("disable-kcp-input", "禁止 KCP 输入", toggle: true, section: "连接",
                          help: "拒绝其他节点经 KCP 代理发来的 TCP 流。"),
                    .init("disable-relay-kcp", "禁止转发 KCP", toggle: true, section: "连接",
                          help: "不替其它节点转发 KCP 段（本机仍可发起/接收 KCP 代理）。"),
                    .init("routes", "路由", hint: "10.144.0.0/24，可逗号分隔", section: "路由"),
                    .init("advertised-routes", "宣告路由", section: "路由"),
                    .init("latency-first", "延迟优先选路", toggle: true, section: "路由",
                          help: "按全网延迟选择最优路径，而非默认的最少跳数。"),
                    .init("exit-nodes", "出口节点", hint: "虚拟 IP / 节点名 / Peer ID，可逗号分隔", section: "路由"),
                ]
                f.append(.init("allow-inbound", "允许组网设备入站", toggle: true, section: "选项",
                               help: "开启后组网对端主动连接本机虚拟地址时，转送到本机服务（127.0.0.1:<端口>）；默认关闭。"))
                #if !os(iOS)
                f.append(.init("l3-passthrough", "L3 直通模式", toggle: true, section: "选项",
                               help: "开启后保留原生 L3/L2 透传（如局域网广播与对端源 IP），但不支持策略组故障转移、本地代理端口直通与抓包；仅 macOS 有效。"))
                #endif
                return f

            // 以下为流式代理，字段直接对应 mihomo 的选项名（见
            // adapter/outbound/*.go 里的 proxy 标签），因此不需要中间映射。
            // 下拉选项只列 ne/Proxy 里 supports / 解析分支接受的取值。
            case "http", "https":
                var f: [Field] = [
                    .init("server", "服务器", section: "服务器"),
                    .init("port", "端口", hint: "8080", section: "服务器"),
                    .init("username", "用户名", section: "服务器"),
                    .init("password", "密码", secret: true, section: "服务器"),
                ]
                if type.lowercased() == "https" {
                    f.append(.init("sni", "SNI", section: "传输"))
                    f.append(.init("fingerprint", "证书指纹 (SHA-256)",
                                   hint: "64 位十六进制（可选，固定服务端证书）",
                                   section: "传输"))
                    f.append(.init("skip-cert-verify", "跳过证书校验", toggle: true,
                                   section: "传输", help: skipCertHelp))
                }
                return f

            case "socks5", "socks5-tls", "socks":
                var f: [Field] = [
                    .init("server", "服务器", section: "服务器"),
                    .init("port", "端口", hint: "1080", section: "服务器"),
                    .init("username", "用户名", section: "服务器"),
                    .init("password", "密码", secret: true, section: "服务器"),
                ]
                if type.lowercased() == "socks5-tls" {
                    f.append(.init("sni", "SNI", section: "传输"))
                    f.append(.init("fingerprint", "证书指纹 (SHA-256)",
                                   hint: "64 位十六进制（可选，固定服务端证书）",
                                   section: "传输"))
                    f.append(.init("skip-cert-verify", "跳过证书校验", toggle: true,
                                   section: "传输", help: skipCertHelp))
                }
                f.append(.init("udp", "支持 UDP", toggle: true, section: "选项",
                               help: udpHelp))
                return f

            case "trojan":
                return [
                    .init("server", "服务器", section: "服务器"),
                    .init("port", "端口", hint: "443", section: "服务器"),
                    .init("password", "密码", secret: true, section: "服务器"),
                    .init("network", "传输", section: "传输",
                          options: ["", "tcp", "ws", "grpc", "h2", "httpupgrade", "quic"]),
                    .init("ws-path", "WS 路径", hint: "/", section: "传输"),
                    .init("ws-host", "WS Host", hint: "可选，覆盖 Host 头", section: "传输"),
                    .init("grpc-service-name", "gRPC Service Name", hint: "可选", section: "传输"),
                    .init("sni", "SNI", section: "传输"),
                    .init("alpn", "ALPN", hint: "h2,http/1.1（可选）", section: "传输"),
                    .init("client-fingerprint", "TLS 指纹", section: "传输",
                          options: clientFingerprintOptions),
                    .init("reality-public-key", "REALITY 公钥", hint: "base64url（可选）",
                          section: "传输"),
                    .init("reality-short-id", "REALITY Short ID", hint: "十六进制（可选）",
                          section: "传输"),
                    .init("skip-cert-verify", "跳过证书校验", toggle: true,
                          section: "传输", help: skipCertHelp),
                    .init("udp", "支持 UDP", toggle: true, defaultOn: true, section: "选项",
                          help: udpHelp),
                ]

            case "ss", "shadowsocks":
                return [
                    .init("server", "服务器", section: "服务器"),
                    .init("port", "端口", hint: "8388", section: "服务器"),
                    .init("cipher", "加密方式", section: "服务器",
                          options: ["aes-128-gcm", "aes-192-gcm", "aes-256-gcm",
                                    "chacha20-ietf-poly1305",
                                    "2022-blake3-aes-128-gcm",
                                    "2022-blake3-aes-256-gcm",
                                    "2022-blake3-chacha20-poly1305"],
                          help: "2022-* 的密码是服务端给的 base64 PSK。"),
                    .init("password", "密码", secret: true, section: "服务器"),
                    .init("plugin", "传输插件", section: "传输",
                          options: ["", "kcptun"],
                          help: "kcptun 让 ss 的 TCP 流走 KCP（UDP），适合高丢包线路。"),
                    .init("kcptun-server", "kcptun 服务器", hint: "host:port",
                          section: "传输",
                          help: "kcptun 服务端的 UDP 地址；它再转发到 ss 服务端。"),
                    .init("kcptun-key", "kcptun 密钥", secret: true, section: "传输"),
                    .init("kcptun-crypt", "kcptun 加密", section: "传输",
                          options: ["aes", "aes-128", "aes-192", "aes-256", "none"],
                          help: "要与 kcptun 服务端的 --crypt 一致。"),
                    .init("kcptun-mode", "kcptun 模式", section: "传输",
                          options: ["fast3", "fast2", "fast", "normal"],
                          help: "KCP 参数档位；fast3 = nodelay 1 / interval 10ms / resend 2（默认）。"),
                    .init("udp", "支持 UDP", toggle: true, section: "选项",
                          help: udpHelp),
                    .init("udp-over-tcp", "UDP over TCP", toggle: true, section: "选项",
                          help: "通过 TCP 隧道承载 UDP 数据包。"),
                ]

            case "vmess":
                return [
                    .init("server", "服务器", section: "服务器"),
                    .init("port", "端口", hint: "443", section: "服务器"),
                    .init("uuid", "UUID", section: "服务器"),
                    .init("alterId", "alterId", hint: "0", section: "服务器"),
                    .init("cipher", "加密方式", section: "服务器",
                          options: ["", "auto", "aes-128-gcm",
                                    "chacha20-poly1305", "none"]),
                    .init("tls", "启用 TLS", toggle: true, section: "传输",
                          help: "用 TLS 包裹传输，证书域名由 SNI 决定。"),
                    .init("network", "传输", section: "传输",
                          options: ["", "tcp", "ws", "grpc", "h2", "httpupgrade", "http"]),
                    .init("ws-path", "WS 路径", hint: "/", section: "传输"),
                    .init("ws-host", "WS Host", hint: "可选，覆盖 Host 头", section: "传输"),
                    .init("grpc-service-name", "gRPC Service Name", hint: "可选", section: "传输"),
                    .init("sni", "SNI", section: "传输"),
                    .init("alpn", "ALPN", hint: "h2,http/1.1（可选）", section: "传输"),
                    .init("fingerprint", "证书指纹 (SHA-256)", hint: "64 位十六进制（可选，固定服务端证书）",
                          section: "传输"),
                    .init("client-fingerprint", "TLS 指纹", section: "传输",
                          options: clientFingerprintOptions),
                    .init("skip-cert-verify", "跳过证书校验", toggle: true,
                          section: "传输", help: skipCertHelp),
                    .init("udp", "支持 UDP", toggle: true, defaultOn: true, section: "选项",
                          help: udpHelp),
                ]

            case "vless":
                return [
                    .init("server", "服务器", section: "服务器"),
                    .init("port", "端口", hint: "443", section: "服务器"),
                    .init("uuid", "UUID", section: "服务器"),
                    .init("tls", "启用 TLS", toggle: true, section: "传输",
                          help: "用 TLS 包裹传输。"),
                    .init("flow", "flow", section: "传输",
                          options: ["", "xtls-rprx-vision", "xtls-rprx-vision-udp443"],
                          help: "XTLS Vision 对普通 TLS 1.3 / REALITY 裸 TCP 生效；-udp443 额外放行 UDP 443。"),
                    .init("network", "传输", section: "传输",
                          options: ["", "tcp", "ws", "grpc", "h2", "httpupgrade", "xhttp", "kcp"]),
                    .init("ws-path", "WS 路径", hint: "/", section: "传输"),
                    .init("ws-host", "WS Host", hint: "可选，覆盖 Host 头", section: "传输"),
                    .init("grpc-service-name", "gRPC Service Name", hint: "可选", section: "传输"),
                    .init("xhttp-path", "XHTTP 路径", hint: "/（可选）", section: "传输"),
                    .init("xhttp-mode", "XHTTP 模式", section: "传输",
                          options: ["", "auto", "stream-one", "packet-up", "stream-up"]),
                    .init("sni", "SNI", section: "传输"),
                    .init("alpn", "ALPN", hint: "h2,http/1.1（可选）", section: "传输"),
                    .init("client-fingerprint", "TLS 指纹", section: "传输",
                          options: clientFingerprintOptions),
                    .init("reality-public-key", "REALITY 公钥", hint: "base64url",
                          section: "传输"),
                    .init("reality-short-id", "REALITY Short ID", hint: "十六进制",
                          section: "传输"),
                    .init("skip-cert-verify", "跳过证书校验", toggle: true,
                          section: "传输", help: skipCertHelp),
                    .init("mux", "mux 多路复用", toggle: true, section: "选项",
                          help: "与 flow=xtls-rprx-vision 互斥。"),
                    .init("mux-concurrency", "mux 并发上限",
                          hint: "每条上游连接，默认 8；0 不限制", section: "选项"),
                    .init("xudp", "XUDP", toggle: true, defaultOn: true, section: "选项",
                          help: "UDP 走 mux/XUDP 关联。"),
                    .init("udp", "支持 UDP", toggle: true, defaultOn: true, section: "选项",
                          help: udpHelp),
                ]

            case "sudoku":
                return [
                    .init("server", "服务器", section: "服务器"),
                    .init("port", "端口", hint: "443", section: "服务器"),
                    .init("key", "Key", secret: true, section: "服务器"),
                    .init("aead-method", "AEAD", section: "传输",
                          options: ["", "chacha20-poly1305", "aes-128-gcm", "none"]),
                    .init("table-type", "表类型", section: "传输",
                          options: ["", "prefer_entropy", "prefer_ascii",
                                    "up_entropy_down_ascii", "up_ascii_down_entropy"]),
                    .init("padding-min", "Padding 最小", hint: "10", section: "传输"),
                    .init("padding-max", "Padding 最大", hint: "30", section: "传输"),
                    .init("custom-table", "自定义表", hint: "xpxvvpvv（可选）",
                          section: "传输"),
                    .init("http-mask", "HTTP 伪装", toggle: true, defaultOn: true,
                          section: "选项", help: "把流量伪装成 HTTP 请求；服务端默认开启。"),
                    .init("http-mask-mode", "伪装模式", section: "选项",
                          options: ["", "legacy", "stream", "poll", "auto", "ws"],
                          help: "http-mask 的隧道形态。"),
                    .init("enable-pure-downlink", "纯 Sudoku 下行", toggle: true,
                          defaultOn: true, section: "选项",
                          help: "下行也用数独编码；关掉时下行走 packed 编码。"),
                ]

            case "mieru":
                return [
                    .init("server", "服务器", section: "服务器"),
                    .init("port", "端口", hint: "443（或填端口范围）", section: "服务器"),
                    .init("port-range", "端口范围", hint: "可选，如 2012-2022",
                          section: "服务器"),
                    .init("transport", "传输", section: "服务器",
                          options: ["", "TCP", "UDP"]),
                    .init("username", "用户名", section: "服务器"),
                    .init("password", "密码", secret: true, section: "服务器"),
                    .init("mtu", "MTU", hint: "UDP 模式可选（1280-1500）", section: "选项"),
                    .init("traffic-pattern", "流量模式", hint: "可选（如 seed=...）",
                          section: "选项"),
                ]

            case "shadowquic":
                return [
                    .init("server", "服务器", section: "服务器"),
                    .init("port", "端口", hint: "443", section: "服务器"),
                    .init("username", "用户名", section: "服务器"),
                    .init("password", "密码", secret: true, section: "服务器"),
                    .init("sni", "SNI", hint: "默认同 server", section: "传输"),
                    .init("alpn", "ALPN", hint: "默认 h3，可逗号分隔", section: "传输"),
                    .init("congestion-controller", "拥塞控制", section: "传输",
                          options: ["", "bbr", "cubic", "new_reno", "brutal"]),
                    .init("up", "上行速率", hint: "如 50 Mbps（可选）", section: "选项"),
                    .init("down", "下行速率", hint: "如 100 Mbps（可选）", section: "选项"),
                    .init("zero-rtt", "0-RTT", toggle: true, section: "选项"),
                    .init("udp-over-stream", "UDP over Stream", toggle: true,
                          section: "选项"),
                    .init("keep-alive-interval", "保活间隔", hint: "毫秒（可选）",
                          section: "选项"),
                ]

            case "snell":
                return [
                    .init("server", "服务器", section: "服务器"),
                    .init("port", "端口", hint: "443", section: "服务器"),
                    .init("psk", "PSK", secret: true, section: "服务器"),
                    .init("version", "版本", section: "传输",
                          options: ["", "1", "2", "3", "4", "5", "6"]),
                    .init("mode", "v6 模式", section: "传输", options: ["", "unshaped"],
                          help: "v6 原生只支持 unshaped；其它版本留空。"),
                    .init("obfs", "混淆", section: "传输", options: ["", "http", "tls"],
                          help: "simple-obfs，v6 不支持。"),
                    .init("obfs-host", "混淆域名", hint: "simple-obfs Host（可选）",
                          section: "传输"),
                ]

            case "ssr", "shadowsocksr":
                return [
                    .init("server", "服务器", section: "服务器"),
                    .init("port", "端口", hint: "443", section: "服务器"),
                    .init("cipher", "加密", section: "服务器",
                          options: ["aes-128-cfb", "aes-192-cfb", "aes-256-cfb"]),
                    .init("password", "密码", secret: true, section: "服务器"),
                    .init("protocol", "协议插件", section: "传输",
                          options: ["", "origin", "auth_sha1_v4", "auth_aes128_md5",
                                    "auth_aes128_sha1"]),
                    .init("protocol-param", "协议参数", section: "传输"),
                    .init("obfs", "混淆", section: "传输",
                          options: ["", "plain", "http_simple", "http_post",
                                    "random_head", "tls1.2_ticket_auth"]),
                    .init("obfs-param", "混淆参数", section: "传输"),
                ]

            case "tuic":
                return [
                    .init("server", "服务器", section: "服务器"),
                    .init("port", "端口", hint: "443", section: "服务器"),
                    .init("uuid", "UUID", section: "服务器"),
                    .init("password", "密码", secret: true, section: "服务器"),
                    .init("sni", "SNI", section: "传输"),
                    .init("alpn", "ALPN", hint: "h3", section: "传输"),
                    .init("fingerprint", "证书指纹 (SHA-256)", hint: "64 位十六进制（可选，固定服务端证书）",
                          section: "传输"),
                    .init("congestion-controller", "拥塞控制", section: "传输",
                          options: ["", "bbr", "cubic", "new_reno"]),
                    .init("udp-relay-mode", "UDP 中继模式", section: "选项",
                          options: ["", "native", "quic"]),
                    .init("udp-over-stream", "UDP over Stream", toggle: true, section: "选项"),
                    .init("heartbeat-interval", "心跳间隔", hint: "毫秒，默认 10000", section: "选项"),
                    .init("reduce-rtt", "0-RTT 握手", toggle: true, section: "选项"),
                    .init("disable-sni", "禁用 SNI", toggle: true, section: "选项"),
                    .init("skip-cert-verify", "跳过证书校验", toggle: true,
                          section: "传输", help: skipCertHelp),
                ]

            case "hysteria2", "hy2":
                return [
                    .init("server", "服务器", section: "服务器"),
                    .init("port", "端口", hint: "443（或填端口跳跃）", section: "服务器"),
                    .init("password", "密码", secret: true, section: "服务器"),
                    .init("sni", "SNI", section: "传输"),
                    .init("fingerprint", "证书指纹 (SHA-256)", hint: "64 位十六进制（可选，固定服务端证书）",
                          section: "传输"),
                    .init("obfs", "混淆", section: "传输",
                          options: ["", "salamander", "gecko"],
                          help: "salamander / gecko 都要填混淆密码。"),
                    .init("obfs-password", "混淆密码", secret: true, section: "传输"),
                    .init("obfs-min-packet-size", "Gecko 最小包",
                          hint: "gecko 可选，默认 512", section: "传输"),
                    .init("obfs-max-packet-size", "Gecko 最大包",
                          hint: "gecko 可选，默认 1200", section: "传输"),
                    .init("skip-cert-verify", "跳过证书校验", toggle: true,
                          section: "传输", help: skipCertHelp),
                    .init("up", "上行速率", hint: "100 Mbps（可选）", section: "选项"),
                    .init("down", "下行速率", hint: "100 Mbps（可选）", section: "选项"),
                    .init("ports", "端口跳跃", hint: "20000-30000,443（可选）", section: "选项"),
                    .init("hop-interval", "跳跃间隔", hint: "秒或区间，如 30 或 30-60", section: "选项"),
                    .init("mtu", "MTU（QUIC 包上限）", hint: "默认 1200（1200-1452）", section: "选项"),
                    .init("udp", "支持 UDP", toggle: true, defaultOn: true, section: "选项",
                          help: udpHelp),
                ]

            // Hysteria v1：与 v2 不是同一个协议。up/down 是必填的速率
            // 协商（服务端按它做 Brutal 发送），原样接受 "100 Mbps" 写法。
            case "hysteria":
                return [
                    .init("server", "服务器", section: "服务器"),
                    .init("port", "端口", hint: "443", section: "服务器"),
                    .init("auth", "Auth（base64）", secret: true, section: "服务器"),
                    .init("auth-str", "Auth（明文）", secret: true, section: "服务器"),
                    .init("sni", "SNI", section: "传输"),
                    .init("alpn", "ALPN", hint: "默认 hysteria，可逗号分隔", section: "传输"),
                    .init("fingerprint", "证书指纹 (SHA-256)", hint: "64 位十六进制（可选，固定服务端证书）",
                          section: "传输"),
                    .init("obfs", "混淆密码", hint: "可选", secret: true, section: "传输"),
                    .init("skip-cert-verify", "跳过证书校验", toggle: true,
                          section: "传输", help: skipCertHelp),
                    .init("up", "上行速率", hint: "100 Mbps", section: "选项"),
                    .init("down", "下行速率", hint: "100 Mbps", section: "选项"),
                    .init("ports", "端口跳跃", hint: "20000-30000,443（可选）", section: "选项"),
                    .init("hop-interval", "跳跃间隔", hint: "秒或区间，如 30 或 30-60", section: "选项"),
                    .init("udp", "支持 UDP", toggle: true, defaultOn: true, section: "选项",
                          help: udpHelp),
                ]

            case "openvpn":
                // 字段名与 mihomo 的 OpenVPNOption / client.ovpn 一致。
                // ca/cert/key/tls-* 填内联 PEM 或文件路径（沙箱内需可读）。
                let ciphers = ["", "AES-128-GCM", "AES-192-GCM", "AES-256-GCM",
                               "AES-128-CBC", "AES-192-CBC", "AES-256-CBC",
                               "CHACHA20-POLY1305"]
                return [
                    .init("server", "服务器", section: "服务器"),
                    .init("port", "端口", hint: "1194", section: "服务器"),
                    .init("proto", "协议", section: "服务器",
                          options: ["", "udp", "tcp"]),
                    .init("username", "用户名", section: "服务器"),
                    .init("password", "密码", secret: true, section: "服务器"),
                    .init("ca", "CA 证书", hint: "内联 PEM 或文件路径", secret: true,
                          section: "证书"),
                    .init("cert", "客户端证书", hint: "内联 PEM 或文件路径", secret: true,
                          section: "证书"),
                    .init("key", "客户端私钥", hint: "内联 PEM 或文件路径", secret: true,
                          section: "证书"),
                    .init("tls-auth", "tls-auth 密钥", hint: "静态密钥文本或文件路径",
                          secret: true, section: "证书"),
                    .init("tls-crypt", "tls-crypt 密钥", hint: "静态密钥文本或文件路径",
                          secret: true, section: "证书"),
                    .init("tls-crypt-v2", "tls-crypt-v2 密钥",
                          hint: "客户端 PEM 或文件路径", secret: true, section: "证书"),
                    .init("key-direction", "key-direction", hint: "1 / 0", section: "证书"),
                    .init("cipher", "数据加密", section: "传输", options: ciphers),
                    .init("data-ciphers", "候选加密",
                          hint: "AES-256-GCM:AES-128-GCM", section: "传输"),
                    .init("data-ciphers-fallback", "回退加密", section: "传输",
                          options: ciphers),
                    .init("auth", "HMAC", section: "传输",
                          options: ["", "MD5", "SHA1", "SHA256", "SHA384", "SHA512"]),
                    .init("tls-version-min", "最低 TLS 版本", section: "传输",
                          options: ["", "1.0", "1.1", "1.2", "1.3"],
                          help: "控制通道的最低 TLS 版本，默认 1.2。"),
                    .init("routes", "路由", hint: "10.8.0.0/24，可逗号分隔", section: "路由"),
                    .init("address", "内网地址（可选）", hint: "通常由服务端 PUSH",
                          section: "路由"),
                    .init("dns", "DNS", hint: "服务端未推送时使用", section: "路由"),
                    .init("mtu", "MTU", hint: "1500", section: "路由"),
                    .init("ping", "保活秒数", hint: "通常由服务端 PUSH", section: "路由"),
                    .init("allow-inbound", "允许组网设备入站", toggle: true, section: "选项",
                          help: "开启后组网对端主动连接本机虚拟地址时，转送到本机服务（127.0.0.1:<端口>）；默认关闭。"),
                ]

            case "anytls":
                return [
                    .init("server", "服务器", section: "服务器"),
                    .init("port", "端口", hint: "443", section: "服务器"),
                    .init("password", "密码", secret: true, section: "服务器"),
                    .init("sni", "SNI", section: "传输"),
                    .init("alpn", "ALPN", hint: "可选，逗号分隔", section: "传输"),
                    .init("fingerprint", "证书指纹 (SHA-256)", hint: "64 位十六进制（可选，固定服务端证书）",
                          section: "传输"),
                    .init("client-fingerprint", "TLS 指纹", section: "传输",
                          options: clientFingerprintOptions),
                    .init("skip-cert-verify", "跳过证书校验", toggle: true,
                          section: "传输", help: skipCertHelp),
                    .init("udp", "支持 UDP", toggle: true, section: "选项",
                          help: udpHelp),
                ]

            case "trusttunnel":
                return [
                    .init("server", "服务器", section: "服务器"),
                    .init("port", "端口", hint: "443", section: "服务器"),
                    .init("username", "用户名", section: "服务器"),
                    .init("password", "密码", secret: true, section: "服务器"),
                    .init("quic", "启用 QUIC", toggle: true, section: "传输",
                          help: "默认使用 HTTP/2，开启后改走 QUIC / HTTP/3。"),
                    .init("sni", "SNI", section: "传输"),
                    .init("alpn", "ALPN", hint: "h2 / h3（可选）", section: "传输"),
                    .init("fingerprint", "证书指纹 (SHA-256)", hint: "64 位十六进制（可选，固定服务端证书）",
                          section: "传输"),
                    .init("client-fingerprint", "TLS 指纹", section: "传输",
                          options: clientFingerprintOptions),
                    .init("skip-cert-verify", "跳过证书校验", toggle: true,
                          section: "传输", help: skipCertHelp),
                    .init("udp", "支持 UDP", toggle: true, section: "选项",
                          help: udpHelp),
                    .init("max-connections", "最大连接数", hint: "可选", section: "选项"),
                    .init("min-streams", "最小流数", hint: "可选", section: "选项"),
                    .init("max-streams", "最大流数", hint: "可选", section: "选项"),
                ]

            case "ssh":
                return [
                    .init("server", "服务器", section: "服务器"),
                    .init("port", "端口", hint: "22", section: "服务器"),
                    .init("username", "用户名", section: "服务器"),
                    .init("password", "密码", secret: true, section: "服务器"),
                    .init("private-key", "私钥", secret: true, section: "密钥"),
                    .init("private-key-passphrase", "私钥口令", secret: true,
                          section: "密钥"),
                    .init("host-key", "Host Key",
                          hint: "服务端公钥（base64 或 ssh-ed25519 AAAA...），多个用逗号分隔",
                          section: "选项",
                          help: "默认必填：留空会拒绝连接。值取自服务端公钥，用于校验服务端身份。"),
                    .init("skipVerify", "跳过 Host Key 校验", toggle: true,
                          section: "选项",
                          help: "仅在可信内网调试时打开：不校验服务端公钥（留空 host-key 也会放行），存在中间人风险。"),
                ]

            case "masque":
                return [
                    .init("server", "服务器", section: "服务器"),
                    .init("port", "端口", hint: "443", section: "服务器"),
                    .init("username", "用户名", section: "服务器"),
                    .init("password", "密码", secret: true, section: "服务器"),
                    .init("private-key", "私钥", hint: "可选（mTLS / WARP）",
                          secret: true, section: "服务器"),
                    .init("public-key", "服务端公钥",
                          hint: "可选（base64 PKIX pin）", section: "服务器"),
                    .init("uri", "CONNECT-IP URI",
                          hint: "L3：https://cloudflareaccess.com", section: "服务器"),
                    .init("network", "模式", section: "传输",
                          options: ["", "h3-l4proxy", "h2"],
                          help: "留空 = CONNECT-IP L3（HTTP/3）；h2 = CONNECT-IP L3"
                              + "（HTTP/2）；h3-l4proxy = HTTP/3 CONNECT TCP。"),
                    .init("sni", "SNI", section: "传输"),
                    .init("udp", "支持 UDP", toggle: true, section: "传输",
                          help: "走原生 CONNECT-UDP。"),
                    .init("skip-cert-verify", "跳过证书校验", toggle: true,
                          section: "传输", help: skipCertHelp),
                    .init("ip", "本地地址", hint: "CONNECT-IP L3：10.0.0.3/32",
                          section: "路由"),
                    .init("ipv6", "IPv6 地址",
                          hint: "CONNECT-IP L3（记录但不装 IPv6 路由）", section: "路由"),
                    .init("routes", "静态路由",
                          hint: "可选；默认用服务端 ROUTE_ADVERTISEMENT", section: "路由"),
                    .init("mtu", "MTU", hint: "1280", section: "路由"),
                    .init("allow-inbound", "允许组网设备入站", toggle: true, section: "选项",
                          help: "仅 CONNECT-IP 模式生效：对端主动连接本机虚拟地址时转送到本机服务（127.0.0.1:<端口>）；默认关闭。"),
                ]

            default:
                return []
            }
        }

        /// 界面上可选的代理类型。与 MergedProvider.engineKind 支持的
        /// 类型列表保持一致——那边是权威，这里只是展示用的分组。
        public static let typeGroups: [(String, [(String, String)])] = [
            ("标准代理协议", [
                ("http", "HTTP"),
                ("https", "HTTPS"),
                ("socks5", "SOCKS5"),
                ("socks5-tls", "SOCKS5-TLS"),
                ("ssh", "SSH"),
                ("masque", "MASQUE"),
                ("trusttunnel", "TrustTunnel"),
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
                ("shadowquic", "ShadowQUIC"),
            ]),
            ("VPN 协议", [
                ("wireguard", "WireGuard"),
                ("tailscale", "Tailscale"),
                ("zerotier", "ZeroTier"),
                ("easytier", "EasyTier"),
                ("openvpn", "OpenVPN"),
            ]),
        ]

        /// 一个可编辑字段。
        ///
        /// 表单怎么做由这里的声明决定：`toggle` 是开关、`options` 是下拉、
        /// `section` 决定归到哪张卡片、`help` 是控件下方的灰色说明。
        public struct Field: Identifiable, Sendable {
            public let key: String
            public let label: String
            public var hint: String = ""
            public var secret: Bool = false
            /// true 时渲染成开关；开写 "true"，关写空（`defaultOn` 时写 "false"）。
            public var toggle: Bool = false
            /// 开关默认就是打开的。dialer 对这类字段「不写就是开」，
            /// 空串无法表达「关」，所以关闭时必须显式写 "false"。
            public var defaultOn: Bool = false
            /// 分组标题；nil 归入最后的「选项」段。
            public var section: String? = nil
            /// 控件下方的说明文字。
            public var help: String? = nil
            /// 非空时渲染成下拉菜单；空串表示默认 / 不设置。
            public var options: [String] = []
            public var id: String { key }
            public init(_ key: String, _ label: String,
                 hint: String = "", secret: Bool = false,
                 toggle: Bool = false, defaultOn: Bool = false,
                 section: String? = nil, options: [String] = [],
                 help: String? = nil) {
                self.key = key; self.label = label; self.hint = hint
                self.secret = secret; self.toggle = toggle; self.defaultOn = defaultOn
                self.section = section; self.options = options; self.help = help
            }
        }
    }

    public struct ProxyGroup: Equatable, Identifiable, Sendable {
        public var name: String
        /// select / url-test / fallback / smart
        public var type: String
        /// 直接写出的成员名
        public var proxies: [String] = []
        /// 引用 proxy-providers 的名称，运行时展开成具体节点
        public var use: [String] = []
        /// Surge `include-other-group`：引用**其他策略组**的名字。
        ///
        /// 与 `use` 是两回事：`use` 引用订阅源（一批节点），这里引用的是
        /// 另一个组（它的成员表）。之前解析时把它就地展开成成员并塞进
        /// `use`，原引用关系丢失，保存回去就变成了完全不同的配置。
        public var includeOtherGroups: [String] = []
        /// 成员过滤正则（支持负向前瞻 `(?!...)` 表示排除）
        public var filter: String = ""
        /// mihomo 分组测速参数：url / interval / timeout。
        public var testURL: String = ""
        public var interval: Int = 300
        public var hasExplicitInterval: Bool = false
        public var timeout: Int = 5
        public var hasExplicitTimeout: Bool = false
        public var lazy: Bool = true
        /// Surge 式组级 underlying-proxy：组内每个成员都通过这个前置代理。
        public var underlyingProxy: String = ""
        /// mihomo 式组级 dialer-proxy：组内每个成员都通过这个前置代理。
        ///
        /// 注意：mihomo 上游**禁止**在组上写 dialer-proxy（只打 error 不生效，
        /// 见 `adapter/outboundgroup/parser.go`）；这里是本项目的兼容扩展，
        /// 语义与 underlying-proxy 的组级继承一致：成员自己配了就以成员为准。
        public var dialerProxy: String = ""
        /// Smart 组策略优先级（mihomo/vernesong 语法：`HK:0.8;JP:0.9;US:1.3`，<1 提高优先级，>1 降低优先级）。
        public var policyPriority: String = ""
        /// Smart 组是否倾向按目标 ASN 匹配历史表现（mihomo `prefer-asn`）。
        public var preferASN: Bool = false
        /// 自动切换防抖容差（毫秒；0 表示使用默认阈值）。
        public var tolerance: Int = 0
        /// Surge `include-all-proxies`：把配置中定义的所有代理都加入此策略组。
        public var includeAllProxies: Bool = false
        /// Surge `hidden`：策略组仍然生效，但不在策略选择列表中显示。
        public var hidden: Bool = false
        /// Surge `no-alert`：自动切换节点时不发送系统通知。
        public var noAlert: Bool = false
        /// 策略页面分组名称（同分组的代理组在策略页归为一组展示）。
        public var category: String = ""
        /// 负载均衡策略（round-robin / consistent-hashing / sticky-sessions）。
        public var strategy: String = ""
        /// 健康检查期望 HTTP 状态码（如 `204`、`200/302`、`200-299`）。
        public var expectedStatus: String = ""
        /// 连续失败达到此次数才判定节点不可用（0 表示默认 2 次）。
        public var maxFailedTimes: Int = 0
        /// 代理组图标（SF Symbol 名称，空串使用默认图标）。
        public var icon: String = ""
        public var id: String { name }

        public init(
            name: String,
            type: String,
            proxies: [String] = [],
            use: [String] = [],
            includeOtherGroups: [String] = [],
            filter: String = "",
            testURL: String = "",
            interval: Int = 300,
            hasExplicitInterval: Bool = false,
            timeout: Int = 5,
            hasExplicitTimeout: Bool = false,
            lazy: Bool = true,
            underlyingProxy: String = "",
            dialerProxy: String = "",
            policyPriority: String = "",
            preferASN: Bool = false,
            tolerance: Int = 0,
            includeAllProxies: Bool = false,
            hidden: Bool = false,
            noAlert: Bool = false,
            category: String = "",
            strategy: String = "",
            expectedStatus: String = "",
            maxFailedTimes: Int = 0,
            icon: String = ""
        ) {
            self.name = name
            self.type = type
            self.proxies = proxies
            self.use = use
            self.includeOtherGroups = includeOtherGroups
            self.filter = filter
            self.testURL = testURL
            self.interval = interval
            self.hasExplicitInterval = hasExplicitInterval
            self.timeout = timeout
            self.hasExplicitTimeout = hasExplicitTimeout
            self.lazy = lazy
            self.underlyingProxy = underlyingProxy
            self.dialerProxy = dialerProxy
            self.policyPriority = policyPriority
            self.preferASN = preferASN
            self.tolerance = tolerance
            self.includeAllProxies = includeAllProxies
            self.hidden = hidden
            self.noAlert = noAlert
            self.category = category
            self.strategy = strategy
            self.expectedStatus = expectedStatus
            self.maxFailedTimes = maxFailedTimes
            self.icon = icon
        }

        /// smart 是动态评分组：域名/ASN/全局三级 EWMA + 真实流量反馈 + 指数退避 + 防抖，
        /// 见 `SmartGroupRanking`。
        public var isAutoSelect: Bool {
            let t = type.lowercased()
            return t == "url-test" || t == "fallback" || t == "smart" || t == "load-balance"
        }

        /// 界面上显示的组类型标签。
        public var typeLabel: String {
            type.lowercased() == "smart" ? "SMART(智能选优)" : type.uppercased()
        }
    }
}

// MARK: - 规则

/// 一条解析后的规则。策略是**名字**，可能是代理名、策略组名、
/// 或 DIRECT / REJECT——具体指向谁由运行时按名字解析。
public struct ProfileRule: Equatable, Sendable {
    public enum Kind: String, Sendable {
        case domain = "DOMAIN"
        case domainSuffix = "DOMAIN-SUFFIX"
        case domainKeyword = "DOMAIN-KEYWORD"
        /// 通配符：`*` 任意多字符（可跨点）、`?` 单字符、`[...]` 字符类。
        /// 与 DOMAIN-KEYWORD 的区别：关键词是「包含即命中」，通配符要求
        /// **整个主机名**符合模式，能限定位置。
        case domainWildcard = "DOMAIN-WILDCARD"
        case ipCIDR = "IP-CIDR"
        case ipCIDR6 = "IP-CIDR6"
        /// 目的 IPv4 后缀匹配（mihomo IP-SUFFIX）。
        case ipSuffix = "IP-SUFFIX"
        /// 源 IPv4 / IPv6 网段（mihomo SRC-IP-CIDR）。
        case srcIPCIDR = "SRC-IP-CIDR"
        case srcIPCIDR6 = "SRC-IP-CIDR6"
        /// 传输层协议：TCP / UDP（mihomo NETWORK）。
        case network = "NETWORK"
        /// 入站类型：TUN / HTTP / SOCKS5 / MITM（mihomo IN-TYPE）。
        case inType = "IN-TYPE"
        /// 入站端口（本地代理监听端口；TUN 没有）。
        case inPort = "IN-PORT"
        /// 传为 `DEST-PORT` 的别名，解析时归一化。
        case port = "PORT"
        /// IP 所属国家，如 GEOIP,CN,DIRECT
        case geoip = "GEOIP"
        /// IP 所属自治系统，如 IP-ASN,AS13335,DIRECT
        case ipASN = "IP-ASN"
        /// geosite 分类，如 GEOSITE,cn,DIRECT（需要用户提供 geosite.dat）
        case geosite = "GEOSITE"
        /// 连接协议：TCP / UDP / DNS（应用层协议需要解密，不支持）
        case `protocol` = "PROTOCOL"
        /// User-Agent。只在**系统代理入口**可用：客户端发 CONNECT 时带的
        /// 明文头。TUN 路径下 HTTPS 是密文，读不到。见 docs/ARCHITECTURE.md。
        case userAgent = "USER-AGENT"
        /// 进程名匹配（默认仅 macOS + FlameHelper 生效；支持精确名与 `*`/`?` 通配符）。
        case processName = "PROCESS-NAME"
        /// 进程可执行文件完整路径匹配（默认仅 macOS + FlameHelper 生效；支持精确路径与 `*`/`?` 通配符）。
        case processPath = "PROCESS-PATH"
        /// 引用一个规则集。VALUE 是 URL（Surge 风格）或 rule-providers
        /// 里定义的名称（Clash 风格）。
        case ruleSet = "RULE-SET"
        /// Surge 风格纯域名列表规则集：VALUE 是 URL 或本地路径，每行一个域名（可带前导点）。
        case domainSet = "DOMAIN-SET"
        /// 按 rematch 出站写入 metadata 的 `rematch-name` 匹配（mihomo）。
        /// VALUE 是名字，可用 `/` 分隔多个名字（任一命中）。
        case rematchName = "REMATCH-NAME"
        /// 逻辑组合（mihomo 的 AND/OR/NOT）：子条件写在括号里，各自不带策略。
        /// 例：`AND,((DOMAIN-SUFFIX,example.com),(PROTOCOL,TCP)),PROXY`
        case and = "AND"
        case or = "OR"
        case not = "NOT"
        case match = "MATCH"
    }

    public let kind: Kind
    /// 域名 / CIDR / 端口；MATCH 为空
    public let value: String
    /// 策略名：代理名、策略组名、DIRECT 或 REJECT
    public let policy: String
    /// IP 类规则的 `no-resolve` 选项：为 true 时遇到域名请求跳过本地 DNS 预解析，仅匹配纯 IP 或已有真实 IP。
    public let noResolve: Bool
    /// 逻辑规则的子条件（只有 AND/OR/NOT 有）。子条件由同一套解析器递归
    /// 解析，因此可以嵌套；子条件不能再带策略。
    public var children: [ProfileRule] = []
    /// 行尾注释（不含 `//` 或 `#` 前缀），默认空串。
    public let comment: String

    public init(kind: Kind, value: String, policy: String, noResolve: Bool,
                children: [ProfileRule] = [], comment: String = "") {
        self.kind = kind
        self.value = value
        self.policy = policy
        self.noResolve = noResolve
        self.children = children
        self.comment = comment
    }

    /// 禁用规则的前缀标记。以 `#` 开头，天然被注释跳过且不会与普通注释冲突。
    public static let disabledPrefix = "#!disabled "

    public static func isDisabledLine(_ line: String) -> Bool {
        line.trimmingCharacters(in: .whitespaces).hasPrefix(disabledPrefix)
    }

    public static func activeRuleLine(_ line: String) -> String {
        let trimmed = line.trimmingCharacters(in: .whitespaces)
        guard trimmed.hasPrefix(disabledPrefix) else { return trimmed }
        return String(trimmed.dropFirst(disabledPrefix.count)).trimmingCharacters(in: .whitespaces)
    }

    public static func setDisabled(_ disabled: Bool, on line: String) -> String {
        let active = activeRuleLine(line)
        guard !active.isEmpty else { return line }
        return disabled ? "\(disabledPrefix)\(active)" : active
    }

    /// 拆出规则行尾注释：支持 `// 注释`（默认输出格式）与 `# 注释`（兼容 Clash/YAML）。
    /// 避开 URL 中的 `://` / `#fragment` 以及逻辑规则括号内的内容。
    public static func splitInlineComment(_ line: String) -> (body: String, comment: String) {
        let chars = Array(line)
        var depth = 0
        var i = 0
        while i < chars.count {
            let ch = chars[i]
            if ch == "(" {
                depth += 1
            } else if ch == ")" {
                depth = max(0, depth - 1)
            } else if depth == 0 {
                let prevIsSpace = i > 0 && (chars[i - 1] == " " || chars[i - 1] == "\t")
                if ch == "/", i + 1 < chars.count, chars[i + 1] == "/" {
                    let prevIsColon = i > 0 && chars[i - 1] == ":"
                    if prevIsSpace || (!prevIsColon && !chars[(i + 2)...].contains(",")) {
                        let body = String(chars[..<i]).trimmingCharacters(in: .whitespaces)
                        let comment = String(chars[(i + 2)...]).trimmingCharacters(in: .whitespaces)
                        return (body, comment)
                    }
                } else if ch == "#", prevIsSpace {
                    let body = String(chars[..<i]).trimmingCharacters(in: .whitespaces)
                    let comment = String(chars[(i + 1)...]).trimmingCharacters(in: .whitespaces)
                    return (body, comment)
                }
            }
            i += 1
        }
        return (line.trimmingCharacters(in: .whitespaces), "")
    }

    /// 解析一行规则。格式非法返回 nil。
    public static func parse(_ line: String) -> ProfileRule? {
        let trimmed = line.trimmingCharacters(in: .whitespaces)
        guard !trimmed.isEmpty, !trimmed.hasPrefix("#"), !trimmed.hasPrefix("//") else { return nil }
        let (body, comment) = splitInlineComment(trimmed)
        guard !body.isEmpty else { return nil }
        // 逻辑规则的子条件里带逗号，不能按裸逗号切：括号内的逗号属于 payload。
        let parts = splitFields(body)
        guard let first = parts.first else { return nil }
        let upper = first.uppercased()
        if upper == "AND" || upper == "OR" || upper == "NOT" {
            guard parts.count == 3, !parts[2].isEmpty,
                  let kind = Kind(rawValue: upper) else { return nil }
            return parseLogical(kind: kind, payload: parts[1], policy: parts[2], comment: comment)
        }
        // DEST-PORT / DST-PORT 与 PORT 同义；FINAL 与 MATCH 同义（Surge 用 FINAL 与 DEST-PORT）。
        // 归一化放在解析入口，避免在匹配侧为了等价类型多写一套分支。
        let rawKind: String
        if upper == "DST-PORT" || upper == "DEST-PORT" || upper == "PORT" {
            rawKind = "PORT"
        } else if upper == "FINAL" {
            rawKind = "MATCH"
        } else {
            rawKind = upper
        }
        guard let kind = Kind(rawValue: rawKind) else { return nil }

        if kind == .match {
            guard parts.count >= 2, !parts[1].isEmpty else { return nil }
            return ProfileRule(kind: .match, value: "", policy: parts[1], noResolve: false, comment: comment)
        }
        // REMATCH-NAME 的名字不能为空；`/` 分隔多个名字（mihomo 语义）。
        // 空名字在 mihomo 里是加载期错误，这里按「无法解析」处理，让
        // 配置校验和规则构建都能明确报出来，而不是静默不命中。
        if kind == .rematchName {
            guard parts.count >= 3, !rematchNames(parts[1]).isEmpty else { return nil }
            return ProfileRule(kind: .rematchName, value: parts[1],
                               policy: parts[2], noResolve: false, comment: comment)
        }
        guard parts.count >= 3 else { return nil }
        let noResolve = parts.count >= 4 && parts[3].lowercased() == "no-resolve"
        return ProfileRule(kind: kind, value: parts[1], policy: parts[2], noResolve: noResolve, comment: comment)
    }

    /// 顶层逗号切分：括号内的逗号不切。
    ///
    /// 只按括号深度切分，不处理引号——规则值（域名/CIDR/端口/正则）不写
    /// 引号；逻辑规则的 payload 用括号分组。
    private static func splitFields(_ line: String) -> [String] {
        var parts: [String] = []
        var buf = ""
        var depth = 0
        for ch in line {
            if ch == "(" {
                depth += 1
            } else if ch == ")" {
                depth = max(0, depth - 1)
            } else if ch == ",", depth == 0 {
                parts.append(buf.trimmingCharacters(in: .whitespaces))
                buf = ""
                continue
            }
            buf.append(ch)
        }
        parts.append(buf.trimmingCharacters(in: .whitespaces))
        return parts
    }

    /// 逻辑规则的 payload：`((DOMAIN,a),(PROTOCOL,TCP))`。
    ///
    /// 与 mihomo 的语义一致：payload 必须整体带括号；每个子条件是
    /// `(TYPE,VALUE...)`，内部可以再嵌套一层逻辑规则；MATCH / RULE-SET
    /// 不能作为子条件（前者是兜底、后者要先展开成多条规则）。
    private static func parseLogical(kind: Kind, payload: String,
                                     policy: String, comment: String = "") -> ProfileRule? {
        guard payload.hasPrefix("("), payload.hasSuffix(")") else { return nil }
        let inner = String(payload.dropFirst().dropLast())
        let elements = splitFields(inner)
        guard !elements.isEmpty, !(elements.count == 1 && elements[0].isEmpty)
        else { return nil }
        var children: [ProfileRule] = []
        for element in elements {
            guard element.hasPrefix("("), element.hasSuffix(")") else { return nil }
            let body = String(element.dropFirst().dropLast())
            guard let child = parseCondition(body) else { return nil }
            children.append(child)
        }
        if kind == .not, children.count != 1 { return nil }
        if (kind == .and || kind == .or), children.isEmpty { return nil }
        return ProfileRule(kind: kind, value: payload, policy: policy,
                           noResolve: false, children: children, comment: comment)
    }

    /// 子条件：`TYPE,VALUE[,no-resolve]` 或嵌套的逻辑规则，不带策略。
    private static func parseCondition(_ body: String) -> ProfileRule? {
        let parts = splitFields(body)
        guard let first = parts.first, !first.isEmpty else { return nil }
        let upper = first.uppercased()
        if upper == "AND" || upper == "OR" || upper == "NOT" {
            guard parts.count == 2, let kind = Kind(rawValue: upper) else { return nil }
            return parseLogical(kind: kind, payload: parts[1], policy: "")
        }
        let rawKind = (upper == "DST-PORT" || upper == "DEST-PORT" || upper == "PORT") ? "PORT" : upper
        guard let kind = Kind(rawValue: rawKind),
              kind != .match, kind != .ruleSet, kind != .domainSet else { return nil }
        guard parts.count >= 2, !parts[1].isEmpty else { return nil }
        let noResolve = parts.count >= 3 && parts[2].lowercased() == "no-resolve"
        return ProfileRule(kind: kind, value: parts[1], policy: "",
                           noResolve: noResolve)
    }

    /// 一条规则行指向的策略名（已禁用规则同样返回，调用方按需区分）。
    public static func policy(in line: String) -> String? {
        parse(activeRuleLine(line))?.policy
    }

    /// 把规则行的策略字段从旧名改成新名，其余原文（类型别名、`no-resolve`
    /// 等尾部标志、行尾注释、禁用前缀）保持不变；策略不是旧名时原样返回。
    public static func rewritingPolicy(in line: String, from oldName: String, to newName: String) -> String {
        guard let parsed = parse(activeRuleLine(line)),
              parsed.policy.caseInsensitiveCompare(oldName) == .orderedSame else { return line }
        let (body, comment) = splitInlineComment(activeRuleLine(line))
        var parts = splitFields(body)
        let head = parts.first?.uppercased() ?? ""
        let policyIndex: Int
        if head == "MATCH" || head == "FINAL" {
            policyIndex = 1
        } else if head == "AND" || head == "OR" || head == "NOT" {
            policyIndex = 2
        } else {
            var idx = parts.count - 1
            let flags: Set<String> = ["no-resolve", "src"]
            while idx >= 2, flags.contains(parts[idx].lowercased()) { idx -= 1 }
            policyIndex = idx
        }
        guard policyIndex < parts.count,
              parts[policyIndex].caseInsensitiveCompare(oldName) == .orderedSame else { return line }
        parts[policyIndex] = newName
        var rebuilt = parts.joined(separator: ",")
        if !comment.isEmpty { rebuilt += " // \(comment)" }
        return isDisabledLine(line) ? setDisabled(true, on: rebuilt) : rebuilt
    }

    /// REMATCH-NAME 的 VALUE 拆成名字列表：`alpha/beta` → ["alpha", "beta"]。
    /// 任一段为空（`alpha//beta`、空串）返回空数组，调用方据此判为非法。
    public static func rematchNames(_ raw: String) -> [String] {
        let names = raw.split(separator: "/", omittingEmptySubsequences: false)
            .map { $0.trimmingCharacters(in: .whitespaces) }
        guard !names.isEmpty, names.allSatisfy({ !$0.isEmpty }) else { return [] }
        return names
    }
}


extension Profile {
    /// 机场常把「剩余流量：3.11 TB」「套餐到期：长期有效」这类**信息节点**
    /// 塞进 `proxies` 或策略组里。它们没有可拨号的服务器地址，auto 组一旦
    /// 选中就会表现为「节点都在、但代理全不通」。
    ///
    /// 订阅自己的 `exclude-filter` 能挡掉大部分，但很多机场不写；这里给一层
    /// 兜底：按名字特征识别，只在自动选择（url-test/fallback/smart）时跳过。
    public static func isInfoNode(_ name: String) -> Bool {
        let n = name.lowercased()
        let keys = ["剩余流量", "套餐到期", "到期时间", "过期时间", "官网", "重置",
                    "流量重置", "expire", "traffic", "reset"]
        return keys.contains { n.contains($0) }
    }
}


extension Profile {
    /// 重复代理名。规则/组引用会变得不可预测，保存前必须拒绝。
    public var duplicateProxyNames: [String] {
        var seen = Set<String>(), out = Set<String>()
        for p in proxies where !seen.insert(p.name).inserted { out.insert(p.name) }
        return out.sorted()
    }

    public var duplicateGroupNames: [String] {
        var seen = Set<String>(), out = Set<String>()
        for g in proxyGroups where !seen.insert(g.name).inserted { out.insert(g.name) }
        return out.sorted()
    }
}
