import Foundation
import FlameShared
import Darwin

/// Surge `[Host]` 与 `read-etc-hosts` 解析器（带 `/etc/hosts` mtime 缓存）。
///
/// 保持无 NetworkExtension/Tsbridge 依赖，便于纯 Swift 6 独立自检编译。
final class HostsResolver: @unchecked Sendable {
    private static let proxyOverrideLock = NSLock()
    private static let proxyOverrideResolver = HostsResolver()
    private nonisolated(unsafe) static var _useLocalHostItemForProxy = false

    static func configureProxyHostOverride(
        entries: [(host: String, value: String)],
        readEtcHosts: Bool,
        enabled: Bool
    ) {
        proxyOverrideResolver.configure(entries: entries, readEtcHosts: readEtcHosts)
        proxyOverrideLock.lock()
        _useLocalHostItemForProxy = enabled
        proxyOverrideLock.unlock()
    }

    /// 当开启 `use-local-host-item-for-proxy` 且目标域名命中本地 `[Host]` / `/etc/hosts` 静态 IPv4 时，
    /// 返回映射后的 IPv4 地址供代理拨号使用；否则原样返回。
    static func proxyTargetHost(for host: String) -> String {
        proxyOverrideLock.lock()
        let enabled = _useLocalHostItemForProxy
        proxyOverrideLock.unlock()
        guard enabled, !host.isEmpty, !Profile.GeneralSettings.isValidIPv4(host), !host.contains(":") else {
            return host
        }
        if case .ipv4(let ips) = proxyOverrideResolver.lookup(host), let first = ips.first {
            return first
        }
        return host
    }
    enum LookupResult: Equatable, Sendable {
        case ipv4([String])
        case upstream(String)
        case none
    }

    private let lock = NSLock()
    private var exactEntries: [String: LookupResult] = [:]
    private var wildcardEntries: [(pattern: String, result: LookupResult)] = []
    private var readEtcHosts: Bool = false
    private let etcHostsPath: String
    private var etcHostsMtime: Date?
    private var etcHostsSize: Int64 = -1
    private var etcHostsTable: [String: [String]] = [:]
    private var _etcHostsReloadCount: Int = 0

    init(etcHostsPath: String = "/etc/hosts") {
        self.etcHostsPath = etcHostsPath
    }

    var etcHostsReloadCount: Int {
        lock.lock(); defer { lock.unlock() }
        return _etcHostsReloadCount
    }

    func configure(entries: [(host: String, value: String)], readEtcHosts: Bool) {
        var nextExact: [String: LookupResult] = [:]
        var nextWildcard: [(pattern: String, result: LookupResult)] = []

        for item in entries {
            let rawHost = item.host.trimmingCharacters(in: .whitespaces).lowercased()
            let host = rawHost.hasSuffix(".") ? String(rawHost.dropLast()) : rawHost
            guard !host.isEmpty else { continue }
            guard let parsed = Self.parseValue(item.value) else { continue }
            if host.contains("*") || host.contains("?") {
                nextWildcard.append((host, parsed))
            } else {
                nextExact[host] = parsed
            }
        }

        lock.lock()
        exactEntries = nextExact
        wildcardEntries = nextWildcard
        self.readEtcHosts = readEtcHosts
        lock.unlock()
    }

    func lookup(_ domain: String) -> LookupResult {
        var normalized = domain.trimmingCharacters(in: .whitespaces).lowercased()
        if normalized.hasSuffix(".") { normalized.removeLast() }
        guard !normalized.isEmpty else { return .none }

        lock.lock()
        defer { lock.unlock() }

        if let hit = exactEntries[normalized] {
            return hit
        }
        for entry in wildcardEntries {
            if WildcardMatch.matches(entry.pattern, normalized, caseSensitive: false) {
                return entry.result
            }
        }
        if readEtcHosts {
            reloadEtcHostsIfNeededLocked()
            if let ips = etcHostsTable[normalized], !ips.isEmpty {
                return .ipv4(ips)
            }
        }
        return .none
    }

    private static func parseValue(_ rawValue: String) -> LookupResult? {
        let trimmed = rawValue.trimmingCharacters(in: .whitespaces)
        guard !trimmed.isEmpty else { return nil }
        if trimmed.lowercased().hasPrefix("server:") {
            let server = String(trimmed.dropFirst("server:".count))
                .trimmingCharacters(in: .whitespaces)
            let lower = server.lowercased()
            guard !server.isEmpty, lower != "system", lower != "syslib" else {
                return nil
            }
            return .upstream(server)
        }
        let ips = trimmed.split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { Profile.GeneralSettings.isValidIPv4($0) }
        guard !ips.isEmpty else { return nil }
        return .ipv4(ips)
    }

    private func reloadEtcHostsIfNeededLocked() {
        guard let attrs = try? FileManager.default.attributesOfItem(atPath: etcHostsPath),
              let mtime = attrs[.modificationDate] as? Date else {
            if !etcHostsTable.isEmpty {
                etcHostsTable = [:]
            }
            etcHostsMtime = nil
            etcHostsSize = -1
            return
        }
        let size = (attrs[.size] as? NSNumber)?.int64Value ?? -1
        if etcHostsMtime == mtime && etcHostsSize == size {
            return
        }

        guard let content = try? String(contentsOfFile: etcHostsPath, encoding: .utf8) else {
            return
        }
        var table: [String: [String]] = [:]
        for rawLine in content.split(whereSeparator: \.isNewline) {
            let noComment: Substring
            if let hash = rawLine.firstIndex(of: "#") {
                noComment = rawLine[..<hash]
            } else {
                noComment = rawLine
            }
            let tokens = noComment.split(whereSeparator: { $0 == " " || $0 == "\t" })
                .map(String.init)
            guard tokens.count >= 2 else { continue }
            let ip = tokens[0]
            guard Profile.GeneralSettings.isValidIPv4(ip) else { continue }
            for alias in tokens.dropFirst() {
                var host = alias.trimmingCharacters(in: .whitespaces).lowercased()
                if host.hasSuffix(".") { host.removeLast() }
                guard !host.isEmpty else { continue }
                var list = table[host] ?? []
                if !list.contains(ip) {
                    list.append(ip)
                    table[host] = list
                }
            }
        }
        etcHostsTable = table
        etcHostsMtime = mtime
        etcHostsSize = size
        _etcHostsReloadCount += 1
    }
}

/// Surge `hijack-dns` 目标过滤器：支持 `*:53`、`*`、`<ipv4>:port`、`<ipv4>`。
struct HijackDNSFilter: Sendable {
    static let empty = HijackDNSFilter()

    private let wildcardPorts: Set<UInt16>
    private let exactTargets: Set<UInt64>

    var isEmpty: Bool { wildcardPorts.isEmpty && exactTargets.isEmpty }

    init(entries: [String] = []) {
        var ports: Set<UInt16> = []
        var targets: Set<UInt64> = []

        for raw in entries {
            let trimmed = raw.trimmingCharacters(in: .whitespaces)
            guard !trimmed.isEmpty else { continue }
            let host: String
            let port: UInt16
            if let colon = trimmed.lastIndex(of: ":") {
                host = String(trimmed[..<colon])
                let portStr = String(trimmed[trimmed.index(after: colon)...])
                guard let p = UInt16(portStr), p > 0 else { continue }
                port = p
            } else {
                host = trimmed
                port = 53
            }
            if host == "*" {
                ports.insert(port)
            } else if Profile.GeneralSettings.isValidIPv4(host) {
                var addr = in_addr()
                if host.withCString({ inet_pton(AF_INET, $0, &addr) }) == 1 {
                    let key = (UInt64(addr.s_addr) << 16) | UInt64(port)
                    targets.insert(key)
                }
            }
        }

        self.wildcardPorts = ports
        self.exactTargets = targets
    }

    @inline(__always)
    func shouldHijack(dst: UInt32, port: UInt16) -> Bool {
        if isEmpty { return false }
        if wildcardPorts.contains(port) { return true }
        return exactTargets.contains((UInt64(dst) << 16) | UInt64(port))
    }
}

/// Surge `block-quic`：全局 QUIC 屏蔽模式（per-policy / all-proxy / all / always-allow）。
enum QUICBlockMode: String, Equatable, Sendable {
    case perPolicy = "per-policy"
    case allProxy = "all-proxy"
    case all = "all"
    case alwaysAllow = "always-allow"

    static func parse(_ raw: String?) -> QUICBlockMode? {
        guard let s = raw?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(),
              !s.isEmpty else {
            return nil
        }
        return QUICBlockMode(rawValue: s)
    }
}

/// NE 侧消费的 Surge `[General]` + `[Host]` 统一运行时视图。
///
/// 优先读取 `ne-config.json["surgeRuntime"]`（由宿主 App 在保存/切换档案时同步），
/// 未提供时回退到 `profile.general` / `profile.hosts`（兼容独立启动或纯 `profile.yaml`）。
struct SurgeRuntimeConfig: Equatable, Sendable {
    var proxyTestURL: String? = nil
    var internetTestURL: String? = nil
    var testTimeout: Int? = nil
    var readEtcHosts: Bool = false
    var excludeSimpleHostnames: Bool = false
    var excludeSimpleHostnamesExplicit: Bool? = nil
    var udpPolicyNotSupportedBehaviour: UDPNotSupportedBehaviour = .reject
    var blockQUICMode: QUICBlockMode = .perPolicy
    var hijackDNS: [String] = []
    var logLevel: String? = nil
    var hosts: [Profile.HostEntry] = []
    var alwaysRealIP: [String] = []
    var tunIncludedRoutes: [String] = []
    var ipv6: Bool? = nil
    var ipv6VIF: String = ""
    var forceHTTPEngineHosts: [String] = []
    var rawTCPHosts: [String] = []
    var showErrorPageForReject: Bool = false
    var useLocalHostItemForProxy: Bool = false
    var keepAliveInterval: Int = 0
    var globalClientFingerprint: String = ""
    var unifiedDelay: Bool = true
    var tcpConcurrent: Bool = false
    var findProcessMode: String = "strict"
    var rawTCPKeywords: [String] = []
    var allowDNSSVCB: Bool = false
    var encryptedDNSSkipCertVerification: Bool = false
    var encryptedDNSFollowOutboundMode: Bool = false
    var proxyTestUDP: String = ""
    var icmpForwarding: Bool = true
    var interfaceName: String = ""

    static func resolve(cfg: [String: Any], profile: Profile) -> SurgeRuntimeConfig {
        if let raw = cfg["surgeRuntime"] as? [String: Any] {
            var out = SurgeRuntimeConfig()
            if let s = raw["proxyTestURL"] as? String, !s.isEmpty {
                out.proxyTestURL = s
            }
            if let s = raw["internetTestURL"] as? String, !s.isEmpty {
                out.internetTestURL = s
            }
            if let n = (raw["testTimeout"] as? NSNumber)?.intValue, n > 0 {
                out.testTimeout = n
            }
            out.readEtcHosts = (raw["readEtcHosts"] as? Bool) ?? false
            if let b = raw["excludeSimpleHostnames"] as? Bool {
                out.excludeSimpleHostnames = b
                out.excludeSimpleHostnamesExplicit = b
            }
            if let s = raw["udpPolicyNotSupportedBehaviour"] as? String,
               let parsed = UDPNotSupportedBehaviour.parse(s) {
                out.udpPolicyNotSupportedBehaviour = parsed
            }
            if let s = raw["blockQUICMode"] as? String,
               let parsed = QUICBlockMode.parse(s) {
                out.blockQUICMode = parsed
            }
            out.hijackDNS = (raw["hijackDNS"] as? [String]) ?? []
            if let s = raw["logLevel"] as? String, !s.isEmpty {
                out.logLevel = s
            }
            if let rawHosts = raw["hosts"] as? [[String: String]] {
                out.hosts = rawHosts.compactMap { item in
                    guard let h = item["host"], !h.isEmpty,
                          let v = item["value"], !v.isEmpty else { return nil }
                    return Profile.HostEntry(host: h, value: v)
                }
            }
            out.alwaysRealIP = (raw["alwaysRealIP"] as? [String]) ?? []
            out.tunIncludedRoutes = (raw["tunIncludedRoutes"] as? [String]) ?? []
            out.ipv6 = raw["ipv6"] as? Bool
            out.ipv6VIF = (raw["ipv6VIF"] as? String) ?? ""
            out.forceHTTPEngineHosts = (raw["forceHTTPEngineHosts"] as? [String]) ?? []
            out.rawTCPHosts = (raw["rawTCPHosts"] as? [String]) ?? []
            out.showErrorPageForReject = (raw["showErrorPageForReject"] as? Bool) ?? false
            out.useLocalHostItemForProxy = (raw["useLocalHostItemForProxy"] as? Bool) ?? false
            out.keepAliveInterval = (raw["keepAliveInterval"] as? NSNumber)?.intValue ?? 0
            out.globalClientFingerprint = (raw["globalClientFingerprint"] as? String) ?? ""
            out.unifiedDelay = (raw["unifiedDelay"] as? Bool) ?? true
            out.tcpConcurrent = (raw["tcpConcurrent"] as? Bool) ?? false
            out.findProcessMode = (raw["findProcessMode"] as? String) ?? "strict"
            out.rawTCPKeywords = (raw["rawTCPKeywords"] as? [String]) ?? []
            out.allowDNSSVCB = (raw["allowDNSSVCB"] as? Bool) ?? false
            out.encryptedDNSSkipCertVerification = (raw["encryptedDNSSkipCertVerification"] as? Bool) ?? false
            out.encryptedDNSFollowOutboundMode = (raw["encryptedDNSFollowOutboundMode"] as? Bool) ?? false
            out.proxyTestUDP = (raw["proxyTestUDP"] as? String) ?? ""
            out.icmpForwarding = (raw["icmpForwarding"] as? Bool) ?? true
            out.interfaceName = (raw["interfaceName"] as? String) ?? ""
            return out
        }

        var out = SurgeRuntimeConfig()
        // 按当前编译平台自动过滤非本平台的 `[General]` 字段
        let g = profile.general.filtered(for: .current)
        out.proxyTestURL = g.proxyTestURL
        out.internetTestURL = g.internetTestURL
        out.testTimeout = g.testTimeout
        out.readEtcHosts = g.readEtcHosts ?? false
        out.excludeSimpleHostnames = g.excludeSimpleHostnames ?? false
        out.excludeSimpleHostnamesExplicit = g.excludeSimpleHostnames
        out.udpPolicyNotSupportedBehaviour = UDPNotSupportedBehaviour.parse(g.udpPolicyNotSupportedBehaviour) ?? .reject
        out.blockQUICMode = QUICBlockMode.parse(g.blockQUICMode) ?? .perPolicy
        out.hijackDNS = g.hijackDNS
        out.logLevel = g.logLevel
        out.hosts = profile.hosts
        out.alwaysRealIP = g.alwaysRealIP
        out.tunIncludedRoutes = g.tunIncludedRoutes
        out.ipv6 = g.ipv6
        out.ipv6VIF = g.ipv6VIF ?? ""
        out.forceHTTPEngineHosts = g.forceHTTPEngineHosts
        out.rawTCPHosts = g.rawTCPHosts
        out.showErrorPageForReject = g.showErrorPageForReject ?? false
        out.useLocalHostItemForProxy = g.useLocalHostItemForProxy ?? false
        out.keepAliveInterval = g.keepAliveInterval ?? 0
        out.globalClientFingerprint = g.globalClientFingerprint ?? ""
        out.unifiedDelay = g.unifiedDelay ?? true
        out.tcpConcurrent = g.tcpConcurrent ?? false
        out.findProcessMode = g.findProcessMode ?? "strict"
        out.rawTCPKeywords = g.rawTCPKeywords
        out.allowDNSSVCB = g.allowDNSSVCB ?? false
        out.encryptedDNSSkipCertVerification = g.encryptedDNSSkipCertVerification ?? false
        out.encryptedDNSFollowOutboundMode = g.encryptedDNSFollowOutboundMode ?? false
        out.proxyTestUDP = g.proxyTestUDP ?? ""
        out.icmpForwarding = g.icmpForwarding ?? true
        out.interfaceName = g.interfaceName ?? ""
        return out
    }
}
