import Foundation
import FlameShared
import NetworkExtension

/// 合并后的唯一 VPN 配置持有者。
///
/// 合并后所有隧道节点共用同一条 VPN、同一个 `NETunnelProviderManager`。
/// SDP / WireGuard / Tailscale 与其它代理节点是平级的：都在配置档案的
/// `proxies` 里，扩展按节点建引擎，规则匹配到哪个节点就走哪个。这里只保存
/// 各节点的运行时配置（controlURL / endpoint / token 等）以及全局规则。
///
/// 状态持久化到 UserDefaults；`_configs` 由 NSLock 保护，`UserDefaults` 本身
/// 线程安全，因此 `@unchecked Sendable` 成立（Swift 6 严格并发要求静态单例可发送）。
final class MergedTunnel: @unchecked Sendable {
    static let shared = MergedTunnel()
    /// 与旧的 SystemExtension（.ne/.wg/.ts）不同的全新 bundle ID，
    /// 避免和 sysextd 数据库里残留的旧记录撞 ID 导致 app extension 无法注册。
    static let extensionID = "com.alick.flame.tunnel"
    /// 跨进程（菜单栏常驻进程 ↔ 主窗口进程）同步出站模式与全局出口的 Darwin 通知名。
    static let routingChangedNotification = "com.alick.flame.routingChanged"

    private static let configsKey = "flame.merged.configs"
    /// 用户指定的直连网段：命中这些网段的流量不进任何隧道，直接走物理网卡。
    private static let directKey = "flame.merged.directRoutes"
    /// 完整分流规则（数组，按顺序生效）。格式见 RuleEngine.build 的说明。
    private static let rulesKey = "flame.merged.rules"
    /// 节点列表（可被规则引用的出站目标）
    /// 通用设置里的「跳过代理」列表（相当于 Surge 的 skip-proxy）：
    /// 命中这些地址/网段的流量永远不走隧道，由物理网卡直连。
    private static let skipProxyKey = "flame.merged.skipProxy"
    /// 用户手动保存的跳过代理列表（切到未声明 skip-proxy 的配置时恢复）。
    private static let userSkipProxyKey = "flame.merged.userSkipProxy"
    /// 策略组的手动选择（组名 → 成员名）
    private static let selectionsKey = "flame.merged.selections"
    /// 接管模式：full / proxyFirst / standard，缺省 full。
    ///
    /// 取代旧的布尔 `sdp.merged.proxyTakeover`——布尔无法表达「默认路由
    /// 全接管」这一档。旧键仍会被读取并迁移（见 `takeoverMode`）。
    private static let takeoverModeKey = "flame.merged.takeoverMode"
    private static let helperManagesWebProxyKey = "flame.merged.helperManagesWebProxy"
    /// 旧键，仅用于迁移。
    private static let legacyProxyTakeoverKey = "flame.merged.proxyTakeover"
    /// 出站路由模式：rule / global / direct。
    private static let routingModeKey = "flame.merged.routingMode"
    /// 全局模式选定的出口名称（空字符串表示自动选择）。
    private static let globalProxyKey = "flame.merged.globalProxy"
    /// DNS 服务器模式：system / custom / mixed。
    private static let dnsModeKey = "flame.merged.dnsMode"
    /// 明文自定义 DNS。
    private static let dnsServersKey = "flame.merged.dnsServers"
    /// 加密 DNS（DoT/DoH/DoQ URL）。
    private static let dnsEncryptedKey = "flame.merged.dnsEncryptedServers"
    /// 用户手动保存的 DNS 配置（切到未声明 DNS 的配置时恢复）。
    private static let userDNSModeKey = "flame.merged.userDNSMode"
    private static let userDNSServersKey = "flame.merged.userDNSServers"
    private static let userDNSEncryptedKey = "flame.merged.userDNSEncryptedServers"
    /// 旧版合并字段；仅用于迁移。
    private static let dnsUpstreamsKey = "flame.merged.dnsUpstreams"
    private static let dnsDeadlineKey = "flame.merged.dnsDeadline"
    private static let dnsCooldownKey = "flame.merged.dnsCooldown"
    private static let dnsFallbackPhysicalKey = "flame.merged.dnsFallbackPhysical"
    /// 域名分流 DNS：一行一条 `<后缀> <上游[,上游]>`。
    private static let dnsPolicyKey = "flame.merged.dnsPolicy"
    /// fallback DNS + 污染过滤。
    private static let dnsFallbackKey = "flame.merged.dnsFallback"
    private static let dnsFallbackGeoIPKey = "flame.merged.dnsFallback.geoip"
    private static let dnsFallbackCIDRsKey = "flame.merged.dnsFallback.cidrs"
    private static let dnsFallbackDomainsKey = "flame.merged.dnsFallback.domains"
    /// 本地代理：端口、LAN、认证、外部流量 MITM。
    private static let localHTTPPortKey = "flame.merged.localProxy.httpPort"
    private static let localSOCKSPortKey = "flame.merged.localProxy.socksPort"
    private static let localHTTPBindHostKey = "flame.merged.localProxy.httpBindHost"
    private static let localSOCKSBindHostKey = "flame.merged.localProxy.socksBindHost"
    private static let localAllowLANKey = "flame.merged.localProxy.allowLAN"
    private static let localRestrictedToLANKey = "flame.merged.localProxy.restrictedToLAN"
    private static let localMITMExternalKey = "flame.merged.localProxy.mitmExternal"
    private static let localUserKey = "flame.merged.localProxy.username"
    private static let localPassKey = "flame.merged.localProxy.password"
    private static let surgeRuntimeKey = "flame.merged.surgeRuntime"
    private static let externalControllerKey = "flame.merged.externalController"
    private static let externalControllerSecretKey = "flame.merged.externalControllerSecret"
    private static let externalControllerWebDashboardKey = "flame.merged.externalControllerWebDashboard"
    private static let externalControllerTLSKey = "flame.merged.externalControllerTLS"

    private let lock = NSLock()
    private var _configs: [String: [String: Any]]
    private var _directRoutes: [String]
    private var _rules: [[String: String]]
    private var _skipProxy: [String]
    private var _userSkipProxy: [String]
    private var _selections: [String: String]
    private var _takeoverMode: TakeoverMode
    private var _helperManagesWebProxy: Bool
    private var _routingMode: RoutingMode
    private var _globalProxy: String
    private var _dnsMode: String
    private var _dnsServers: [String]
    private var _dnsEncrypted: [String]
    private var _userDNSMode: String
    private var _userDNSServers: [String]
    private var _userDNSEncrypted: [String]
    private var _dnsDeadline: Double
    private var _dnsCooldown: Double
    private var _dnsFallbackPhysical: Bool
    private var _dnsPolicy: [String]
    private var _dnsFallback: [String]
    private var _dnsFallbackGeoIP: Bool
    private var _dnsFallbackCIDRs: [String]
    private var _dnsFallbackDomains: [String]
    private var _localHTTPPort: Int
    private var _localSOCKSPort: Int
    private var _localHTTPBindHost: String
    private var _localSOCKSBindHost: String
    private var _localAllowLAN: Bool
    private var _localRestrictedToLAN: Bool
    private var _localMITMExternal: Bool
    private var _localUser: String
    private var _localPass: String
    private var _surgeRuntime: SurgeRuntimeOptions
    private var _externalController: String
    private var _externalControllerSecret: String
    private var _externalControllerWebDashboard: Bool
    private var _externalControllerTLS: Bool

    private init() {
        _configs = [:]
        _directRoutes = []
        _rules = []
        _skipProxy = []
        _userSkipProxy = []
        _selections = [:]
        _takeoverMode = .full
        _helperManagesWebProxy = false
        _routingMode = .rule
        _globalProxy = ""
        _dnsMode = "system"
        _dnsServers = []
        _dnsEncrypted = []
        _userDNSMode = "system"
        _userDNSServers = []
        _userDNSEncrypted = []
        _dnsDeadline = 2
        _dnsCooldown = 30
        _dnsFallbackPhysical = false
        _dnsPolicy = []
        _dnsFallback = []
        _dnsFallbackGeoIP = false
        _dnsFallbackCIDRs = []
        _dnsFallbackDomains = []
        _localHTTPPort = 11096
        _localSOCKSPort = 11095
        _localHTTPBindHost = ""
        _localSOCKSBindHost = ""
        _localAllowLAN = false
        _localRestrictedToLAN = true
        _localMITMExternal = false
        _localUser = ""
        _localPass = ""
        _surgeRuntime = SurgeRuntimeOptions()
        _externalController = ""
        _externalControllerSecret = ""
        _externalControllerWebDashboard = false
        _externalControllerTLS = false
        loadAllFromDefaultsLocked()
    }

    /// 从共享 UserDefaults 重新同步全部字段（菜单栏进程与主窗口进程分离时防止互相覆盖旧值）。
    func reloadFromDefaults() {
        lock.lock(); defer { lock.unlock() }
        loadAllFromDefaultsLocked()
    }

    /// 轻量同步菜单栏高频读取的状态（路由模式、全局目标、策略组选择、本地代理监听），避免重读全部配置键。
    func reloadRoutingFromDefaults() {
        let d = UserDefaults.standard
        let mode = RoutingMode.parse(d.string(forKey: Self.routingModeKey))
        let target = (d.string(forKey: Self.globalProxyKey) ?? "").trimmingCharacters(in: .whitespaces)
        let sels = (d.dictionary(forKey: Self.selectionsKey) as? [String: String]) ?? [:]
        let httpPort = d.object(forKey: Self.localHTTPPortKey) as? Int ?? 11096
        let socksPort = d.object(forKey: Self.localSOCKSPortKey) as? Int ?? 11095
        let allowLAN = d.bool(forKey: Self.localAllowLANKey)
        lock.lock()
        _routingMode = mode
        _globalProxy = target
        _selections = sels
        _localHTTPPort = httpPort
        _localSOCKSPort = socksPort
        _localAllowLAN = allowLAN
        lock.unlock()
    }

    private func loadAllFromDefaultsLocked() {
        let d = UserDefaults.standard
        _configs = (d.dictionary(forKey: Self.configsKey) as? [String: [String: Any]]) ?? [:]
        _directRoutes = d.stringArray(forKey: Self.directKey) ?? []
        _rules = (d.array(forKey: Self.rulesKey) as? [[String: String]]) ?? []
        _skipProxy = d.stringArray(forKey: Self.skipProxyKey) ?? []
        _userSkipProxy = d.stringArray(forKey: Self.userSkipProxyKey) ?? _skipProxy
        _selections = (d.dictionary(forKey: Self.selectionsKey) as? [String: String]) ?? [:]
        if let raw = d.string(forKey: Self.takeoverModeKey) {
            _takeoverMode = TakeoverMode.parse(raw)
        } else {
            _takeoverMode = d.bool(forKey: Self.legacyProxyTakeoverKey)
                ? .proxyFirst : .full
        }
        _routingMode = RoutingMode.parse(d.string(forKey: Self.routingModeKey))
        _globalProxy = (d.string(forKey: Self.globalProxyKey) ?? "").trimmingCharacters(in: .whitespaces)
        let legacy = d.stringArray(forKey: Self.dnsUpstreamsKey) ?? []
        _dnsMode = d.string(forKey: Self.dnsModeKey) ?? (legacy.isEmpty ? "system" : "custom")
        _dnsServers = d.stringArray(forKey: Self.dnsServersKey)
            ?? legacy.filter { !Self.isEncryptedDNS($0) }
        _dnsEncrypted = d.stringArray(forKey: Self.dnsEncryptedKey)
            ?? legacy.filter { Self.isEncryptedDNS($0) }
        _userDNSMode = d.string(forKey: Self.userDNSModeKey) ?? _dnsMode
        _userDNSServers = d.stringArray(forKey: Self.userDNSServersKey) ?? _dnsServers
        _userDNSEncrypted = d.stringArray(forKey: Self.userDNSEncryptedKey) ?? _dnsEncrypted
        _dnsDeadline = d.object(forKey: Self.dnsDeadlineKey) as? Double ?? 2
        _dnsCooldown = d.object(forKey: Self.dnsCooldownKey) as? Double ?? 30
        _dnsFallbackPhysical = d.bool(forKey: Self.dnsFallbackPhysicalKey)
        _dnsPolicy = d.stringArray(forKey: Self.dnsPolicyKey) ?? []
        _dnsFallback = d.stringArray(forKey: Self.dnsFallbackKey) ?? []
        _dnsFallbackGeoIP = d.bool(forKey: Self.dnsFallbackGeoIPKey)
        _dnsFallbackCIDRs = d.stringArray(forKey: Self.dnsFallbackCIDRsKey) ?? []
        _dnsFallbackDomains = d.stringArray(forKey: Self.dnsFallbackDomainsKey) ?? []
        _localHTTPPort = d.object(forKey: Self.localHTTPPortKey) as? Int ?? 11096
        _localSOCKSPort = d.object(forKey: Self.localSOCKSPortKey) as? Int ?? 11095
        _localHTTPBindHost = d.string(forKey: Self.localHTTPBindHostKey) ?? ""
        _localSOCKSBindHost = d.string(forKey: Self.localSOCKSBindHostKey) ?? ""
        _localAllowLAN = d.bool(forKey: Self.localAllowLANKey)
        _localRestrictedToLAN = d.object(forKey: Self.localRestrictedToLANKey) as? Bool ?? true
        _localMITMExternal = d.bool(forKey: Self.localMITMExternalKey)
        _localUser = d.string(forKey: Self.localUserKey) ?? ""
        _localPass = d.string(forKey: Self.localPassKey) ?? ""
        _surgeRuntime = SurgeRuntimeOptions.fromDictionary(d.dictionary(forKey: Self.surgeRuntimeKey))
        _externalController = d.string(forKey: Self.externalControllerKey) ?? ""
        _externalControllerSecret = d.string(forKey: Self.externalControllerSecretKey) ?? ""
        _externalControllerWebDashboard = d.bool(forKey: Self.externalControllerWebDashboardKey)
        _externalControllerTLS = d.bool(forKey: Self.externalControllerTLSKey)
    }

    private func persistLocked() {
        let d = UserDefaults.standard
        d.set(_configs, forKey: Self.configsKey)
        d.set(_directRoutes, forKey: Self.directKey)
        d.set(_rules, forKey: Self.rulesKey)
        d.set(_skipProxy, forKey: Self.skipProxyKey)
        d.set(_userSkipProxy, forKey: Self.userSkipProxyKey)
        d.set(_selections, forKey: Self.selectionsKey)
        _helperManagesWebProxy = d.bool(forKey: Self.helperManagesWebProxyKey)
        d.set(_takeoverMode.rawValue, forKey: Self.takeoverModeKey)
        d.set(_routingMode.rawValue, forKey: Self.routingModeKey)
        d.set(_globalProxy, forKey: Self.globalProxyKey)
        d.set(_dnsMode, forKey: Self.dnsModeKey)
        d.set(_dnsServers, forKey: Self.dnsServersKey)
        d.set(_dnsEncrypted, forKey: Self.dnsEncryptedKey)
        d.set(_userDNSMode, forKey: Self.userDNSModeKey)
        d.set(_userDNSServers, forKey: Self.userDNSServersKey)
        d.set(_userDNSEncrypted, forKey: Self.userDNSEncryptedKey)
        d.set(_dnsDeadline, forKey: Self.dnsDeadlineKey)
        d.set(_dnsCooldown, forKey: Self.dnsCooldownKey)
        d.set(_dnsFallbackPhysical, forKey: Self.dnsFallbackPhysicalKey)
        d.set(_dnsPolicy, forKey: Self.dnsPolicyKey)
        d.set(_dnsFallback, forKey: Self.dnsFallbackKey)
        d.set(_dnsFallbackGeoIP, forKey: Self.dnsFallbackGeoIPKey)
        d.set(_dnsFallbackCIDRs, forKey: Self.dnsFallbackCIDRsKey)
        d.set(_dnsFallbackDomains, forKey: Self.dnsFallbackDomainsKey)
        d.set(_localHTTPPort, forKey: Self.localHTTPPortKey)
        d.set(_localSOCKSPort, forKey: Self.localSOCKSPortKey)
        d.set(_localHTTPBindHost, forKey: Self.localHTTPBindHostKey)
        d.set(_localSOCKSBindHost, forKey: Self.localSOCKSBindHostKey)
        d.set(_localAllowLAN, forKey: Self.localAllowLANKey)
        d.set(_localRestrictedToLAN, forKey: Self.localRestrictedToLANKey)
        d.set(_localMITMExternal, forKey: Self.localMITMExternalKey)
        d.set(_localUser, forKey: Self.localUserKey)
        d.set(_localPass, forKey: Self.localPassKey)
        d.set(_surgeRuntime.toDictionary(), forKey: Self.surgeRuntimeKey)
        d.set(_externalController, forKey: Self.externalControllerKey)
        d.set(_externalControllerSecret, forKey: Self.externalControllerSecretKey)
        d.set(_externalControllerWebDashboard, forKey: Self.externalControllerWebDashboardKey)
        d.set(_externalControllerTLS, forKey: Self.externalControllerTLSKey)
        // 同时写共享文件：扩展读它来应用配置。
        // 扩展是沙箱进程，读不到本进程的 UserDefaults。
        SharedStore.writeConfigIfChanged(providerConfigurationLocked())
    }

    /// 在已持锁的前提下组装 providerConfiguration。
    ///
    /// 每个节点带上自己的配置：`nodes[i].config`。扩展按节点建引擎时
    /// 直接取这一份，不再按 kind 共用——否则 wg-home 与 wg-office 会拿
    /// 同一份配置去连同一个对端，多节点等于没做。
    ///
    /// 同时保留旧的顶层 `sdp` / `wg` / `ts` 三份配置：老版本配置文件与
    /// 现有 Manager 仍按 kind 读写，留着重启后的迁移路径更平滑。
    private func providerConfigurationLocked() -> [String: Any] {
        var out: [String: Any] = [:]
        for (k, v) in _configs where k != "sdp" && k != "wg" && k != "ts" {
            out[k] = v
        }
        out["sdp"] = _configs["sdp"] ?? [:]
        out["wg"] = _configs["wg"] ?? [:]
        out["ts"] = _configs["ts"] ?? [:]
        // 规则与直连网段。之前这里漏了它们——syncSharedConfig 走的正是
        // 这个函数，于是每次启动都把配置文件里的 rules 写成 null，
        // 扩展永远读到「无用户规则」，用户在界面上加的规则全部失效。
        out["rules"] = _rules
        out["directRoutes"] = _directRoutes
        out["skipProxy"] = _skipProxy
        out["requestLogLimit"] = RequestsLimit.value
        out["selections"] = _selections
        out["takeoverMode"] = _takeoverMode.configValue
        out["helperManagesWebProxy"] = _helperManagesWebProxy
        out["mode"] = _routingMode.configValue
        if !_globalProxy.isEmpty { out["globalProxy"] = _globalProxy }
        out["dnsMode"] = _dnsMode
        out["dnsUpstreams"] = _dnsServers + _dnsEncrypted
        out["dnsDeadline"] = _dnsDeadline
        out["dnsCooldown"] = _dnsCooldown
        out["dnsFallbackPhysical"] = _dnsFallbackPhysical
        out["dnsPolicy"] = _dnsPolicy
        out["dnsFallback"] = _dnsFallback
        out["fallbackFilter"] = [
            "geoip": _dnsFallbackGeoIP,
            "ipcidr": _dnsFallbackCIDRs,
            "domain": _dnsFallbackDomains,
        ]
        out["localProxy"] = [
            "httpPort": _localHTTPPort,
            "socksPort": _localSOCKSPort,
            "httpBindHost": _localHTTPBindHost,
            "socksBindHost": _localSOCKSBindHost,
            "allowLAN": _localAllowLAN,
            "restrictedToLAN": _localRestrictedToLAN,
            "mitmExternal": _localMITMExternal,
            "username": _localUser,
            "password": _localPass,
        ]
        // GeoIP 的自动更新与来源：读的是主 App 的 UserDefaults，但下载由 NE
        // 执行（NE 在隧道之外，且主 App 退出后仍要更新），所以必须写进共享配置。
        out["geoipAutoUpdate"] = GeoIPSource.autoUpdate
        out["geoipCustomURL"] = GeoIPSource.customURL
        var runtimeDict = _surgeRuntime.toDictionary()
        let localLogLevel = LogLevelPreference.value
        if !localLogLevel.isEmpty {
            runtimeDict["logLevel"] = localLogLevel
        }
        out["surgeRuntime"] = runtimeDict
        out["externalController"] = _externalController
        out["externalControllerSecret"] = _externalControllerSecret
        out["externalControllerWebDashboard"] = _externalControllerWebDashboard
        out["externalControllerTLS"] = _externalControllerTLS
        // MITM / 抓包：本机能力开关，不随配置档案走（见 MITMSettings）。
        // 证书路径不在这里写：由 NE 在共享容器里生成并回报到 state.json。
        var mitmPayload: [String: Any] = [
            "enabled": MITMSettings.isEnabled,
            "hostname": MITMSettings.hostnames,
            "h2": MITMSettings.isH2Enabled,
            "auto-quic-block": MITMSettings.isAutoQUICBlockEnabled,
            "skip-server-cert-verify": MITMSettings.skipServerCertVerify,
            // CA 是否已被本机信任：NE 侧据此决定是否真的解密，未信任时不应把流量引到
            // 一张客户端必然拒绝的证书上。字段缺失（旧配置）时 NE 按 false 处理。
            "ca-trusted": MITMCA.status().isTrusted,
        ]
        let upstreamCA = MITMSettings.upstreamCAPath.trimmingCharacters(in: .whitespacesAndNewlines)
        if !upstreamCA.isEmpty {
            if KeystoreReference.isReference(upstreamCA) {
                if let resolved = KeystoreStore.resolveValueSync(upstreamCA)?
                    .trimmingCharacters(in: .whitespacesAndNewlines),
                   !resolved.isEmpty {
                    mitmPayload["upstream-ca-pem"] = resolved
                } else {
                    mitmPayload["upstream-ca-pem"] = "INVALID_KEYSTORE_REFERENCE(\(upstreamCA))"
                }
            } else if upstreamCA.contains("BEGIN CERTIFICATE") {
                mitmPayload["upstream-ca-pem"] = upstreamCA
            } else {
                mitmPayload["upstream-ca-path"] = upstreamCA
            }
        }
        let caP12 = MITMSettings.caP12.trimmingCharacters(in: .whitespacesAndNewlines)
        if !caP12.isEmpty {
            mitmPayload["ca-p12"] = caP12
            mitmPayload["ca-passphrase"] = MITMSettings.caPassphrase
        }
        let serverCerts = MITMSettings.serverCertificates
        if !serverCerts.isEmpty {
            mitmPayload["server-certs"] = serverCerts.map { item in
                let certPEM = KeystoreStore.resolveValueSync(item.certPEM)?
                    .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
                let keyPEM = KeystoreStore.resolveValueSync(item.keyPEM)?
                    .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
                return ["hostname": item.hostname, "cert-pem": certPEM, "key-pem": keyPEM]
            }
        }
        let scriptRequest = MITMSettings.scriptRequestText
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let scriptResponse = MITMSettings.scriptResponseText
            .trimmingCharacters(in: .whitespacesAndNewlines)
        if !scriptRequest.isEmpty { mitmPayload["script-request"] = scriptRequest }
        if !scriptResponse.isEmpty { mitmPayload["script-response"] = scriptResponse }
        out["mitm"] = mitmPayload
        // 改写规则：JSON 原文解析后直接给 NE；解析失败时不写（界面会提示），
        // 避免把一个「看起来配了、实际没生效」的配置下发下去。
        if let rules = MITMSettings.parseRewrites().rules {
            out["rewrite"] = rules
        } else {
            out["rewrite"] = []
        }
        out["breakpoints"] = MITMSettings.breakpointEntries.map { $0.toWireObject() }
        let maskHeaders = MITMSettings.maskSensitiveHeaders
        out["capture"] = [
            "enabled": MITMSettings.isCaptureEnabled,
            "limits": ["seconds": 900, "requests": 500, "bytes": 100 * 1024 * 1024],
            "bodies": ["enabled": true, "single-body": 4 * 1024 * 1024,
                       "session-total": 50 * 1024 * 1024],
            "headers": ["enabled": true, "mask-sensitive": maskHeaders],
            "retention-days": 7,
        ]
        return out
    }

    /// SDP / WG / TS 在 profile.proxies 里的本地节点。
    /// SDP 节点只把静态标识字段写入配置文件，运行时派生的 routes / excludeRoutes /
    /// gateways / mtu / token / rules / directDomains 只留在内存与 ne-config.json 下发给扩展。
    private static func sdpProfileFields(from config: [String: Any]) -> [String: String] {
        var fields: [String: String] = [:]
        if let serverName = config["serverName"] as? String, !serverName.isEmpty {
            fields["serverName"] = serverName
        }
        if let gateway = config["gateway"] as? String, !gateway.isEmpty {
            fields["gateway"] = gateway
        } else if let gateways = config["gateways"] as? [String], let first = gateways.first, !first.isEmpty {
            fields["gateway"] = first
        } else if let gatewaysStr = config["gateways"] as? String,
                  let first = gatewaysStr.split(separator: ",").first, !first.isEmpty {
            fields["gateway"] = String(first)
        }
        return fields
    }

    /// 引擎只从 profile.proxies 建——运行时配置不能脱离节点存在。
    /// 保留传入的节点名：配置档案里可能叫「SDP」「WG」，不能强行改成小写。
    private static func localProxy(name: String, config: [String: Any]) -> Profile.Proxy? {
        let type: String
        switch name.lowercased() {
        case "sdp": type = "sdp"
        case "wg": type = "wireguard"
        case "ts": type = "tailscale"
        default: return nil
        }
        let fields: [String: String]
        if type == "sdp" {
            fields = sdpProfileFields(from: config)
        } else {
            var dict: [String: String] = [:]
            for (k, v) in config { dict[k] = describe(v) }
            fields = dict
        }
        return Profile.Proxy(name: name, type: type, fields: fields)
    }

    /// 确保某类型在档案里至少有一个节点，返回要写入配置的节点名。
    /// 没有节点时就按 `name` 建一个本地节点——节点是引擎存在的唯一依据。
    func ensureNode(kind: String, type: String, name: String, config: [String: Any]) -> String {
        if let existing = proxyNames(ofType: type).first { return existing }
        let nodeName = name.isEmpty ? kind : name
        let fields: [String: String]
        if kind == "sdp" {
            fields = Self.sdpProfileFields(from: config)
        } else {
            var dict: [String: String] = [:]
            for (k, v) in config { dict[k] = Self.describe(v) }
            fields = dict
        }
        ProfileStore.shared.upsertLocalProxy(
            Profile.Proxy(name: nodeName, type: type, fields: fields))
        return nodeName
    }

    private static func describe(_ v: Any) -> String {
        if let a = v as? [String] { return a.joined(separator: ",") }
        if let n = v as? Int { return String(n) }
        if let b = v as? Bool { return b ? "true" : "false" }
        if let s = v as? String { return s }
        return ""
    }

    /// 某类型在配置档案里的所有代理名。
    ///
    /// 运行时配置（登录态、密钥解析结果）要按这些名字存放，扩展才能
    /// 按 proxy.name 查到自己的那份。类型名用 Clash 的写法。
    func proxyNames(ofType type: String) -> [String] {
        ProfileStore.shared.profile.proxies
            .filter { $0.type.lowercased() == type.lowercased() }
            .map(\.name)
    }

    /// 对 SDP / WG / TS 这类本地节点，这里同时把节点补进档案。
    /// SDP 仅在配置里已存在 `type == "sdp"` 节点时同步，不再自动注入。
    func setNodeConfig(_ id: String, config: [String: Any]) {
        lock.lock(); defer { lock.unlock() }
        if id.lowercased() == "sdp",
           ProfileStore.shared.profile.proxies.first(where: { $0.type.lowercased() == "sdp" }) == nil {
            return
        }
        _configs[id] = config
        if let proxy = Self.localProxy(name: id, config: config) {
            ProfileStore.shared.upsertLocalProxy(proxy)
        }
        persistLocked()
    }

    /// 启动时把共享配置文件与 UserDefaults 对齐。
    ///
    /// 为什么需要：`ne-config.json` 是**派生数据**，只有 `setNodeConfig()` 或
    /// `applyConfigLive()` 被调用时才会重写。如果配置是在 App 未运行时
    /// 被改的（命令行 defaults、或上次退出前最后一步没来得及写），
    /// 文件里就会留着与 UserDefaults 不一致的旧内容——扩展读的是文件，
    /// 于是按旧规则跑。曾出现过配置文件残留 `FINAL → reject`，
    /// 导致 WG/TS 的流量全被丢弃、看起来像功能失效。
    ///
    /// 启动时无条件按内存状态重写一次，让文件永远反映真实配置。
    @discardableResult
    func syncSharedConfig() -> Bool {
        lock.lock(); defer { lock.unlock() }
        return SharedStore.writeConfigIfChanged(providerConfigurationLocked())
    }

    /// 用户配置的直连网段（CIDR）
    var directRoutes: [String] {
        lock.lock(); defer { lock.unlock() }
        return _directRoutes
    }

    /// 策略组的选择结果（组名 → 成员名）
    func selection(for group: String) -> String? {
        lock.lock(); defer { lock.unlock() }
        return _selections[group]
    }

    func setSelection(group: String, member: String?) {
        lock.lock()
        loadAllFromDefaultsLocked()
        if let member {
            guard _selections[group] != member else { lock.unlock(); return }
            _selections[group] = member
        } else {
            guard _selections.removeValue(forKey: group) != nil else { lock.unlock(); return }
        }
        persistLocked()
        lock.unlock()
        postRoutingChangedNotification()
    }

    var selections: [String: String] {
        lock.lock(); defer { lock.unlock() }
        return _selections
    }

    /// 改名时同步迁移选择记录：组名是键、成员名是值，两侧都要改。
    func renameSelectionReference(from oldName: String, to newName: String) {
        guard oldName != newName else { return }
        lock.lock()
        var changed = false
        if let member = _selections.removeValue(forKey: oldName) {
            _selections[newName] = member == oldName ? newName : member
            changed = true
        }
        for group in Array(_selections.keys) where _selections[group] == oldName {
            _selections[group] = newName
            changed = true
        }
        if changed { persistLocked() }
        lock.unlock()
        if changed { postRoutingChangedNotification() }
    }

    /// 删除时清掉指向该名字的选择记录（自身的键与其他组选中的成员值）。
    func clearSelectionReferences(to name: String) {
        lock.lock()
        var changed = _selections.removeValue(forKey: name) != nil
        for group in Array(_selections.keys) where _selections[group] == name {
            _selections.removeValue(forKey: group)
            changed = true
        }
        if changed { persistLocked() }
        lock.unlock()
        if changed { postRoutingChangedNotification() }
    }

    /// 跳过代理的地址/网段（相当于 Surge 的 skip-proxy）
    var skipProxy: [String] {
        lock.lock(); defer { lock.unlock() }
        return _skipProxy
    }

    /// GeoIP 的更新策略变了：把新的来源/开关刷进共享配置，NE 下一轮定时
    /// 检查就会读到。不需要重建隧道，所以只写配置、不动网络设置。
    func syncGeoIPSettings() {
        lock.lock(); defer { lock.unlock() }
        persistLocked()
    }

    /// MITM/抓包开关变更后重写 `ne-config.json`。
    ///
    /// NE 侧配置热更新会重建 MITMRuntime：改了开关或解密名单，不需要重连隧道。
    func refreshMITMConfig() {
        lock.lock(); defer { lock.unlock() }
        persistLocked()
    }

    func setSkipProxy(_ list: [String]) {
        lock.lock(); defer { lock.unlock() }
        guard _skipProxy != list || _userSkipProxy != list else { return }
        _skipProxy = list
        _userSkipProxy = list
        persistLocked()
    }

    /// 按当前激活配置应用 skip-proxy：配置有声明则覆盖，未声明则恢复用户手动配置。
    func applyProfileSkipProxy(_ list: [String]?) {
        lock.lock(); defer { lock.unlock() }
        let next = (list != nil && !list!.isEmpty) ? list! : _userSkipProxy
        guard _skipProxy != next else { return }
        _skipProxy = next
        persistLocked()
    }

    func setDirectRoutes(_ list: [String]) {
        lock.lock(); defer { lock.unlock() }
        guard _directRoutes != list else { return }
        _directRoutes = list
        persistLocked()
    }

    /// 删除某个节点的运行时配置与档案里的本地节点。
    /// 规则、引擎都按节点名引用，删了配置就必须把节点一起去掉。
    func removeNodeConfig(_ id: String) {
        lock.lock(); defer { lock.unlock() }
        _configs.removeValue(forKey: id)
        ProfileStore.shared.removeLocalProxy(name: id)
        persistLocked()
    }

    /// 只清除 `ne-config.json` 中残留的运行时覆盖字段，不动 `ProfileStore` 里的节点。
    func clearRuntimeConfig(_ id: String) {
        let trimmed = id.trimmingCharacters(in: .whitespaces)
        guard !trimmed.isEmpty else { return }
        lock.lock(); defer { lock.unlock() }
        guard _configs.removeValue(forKey: trimmed) != nil else { return }
        persistLocked()
    }

    /// 生成扩展侧 MergedProvider 需要的配置
    func providerConfiguration() -> [String: Any] {
        // 与 providerConfigurationLocked 共用同一份实现：两处各写一套时
        // 加字段极易漏改一边，或像这里一度写出重复键
        // （"nodes" 出现两次 → Swift 直接 fatalError: duplicate keys，
        //  App 启动即崩溃）。
        //
        // 这里必须先取锁——但 locked 版本假定调用方已持锁，所以不能
        // 直接在外面再加一次（NSLock 不可重入，会死锁）。
        lock.lock(); defer { lock.unlock() }
        return providerConfigurationLocked()
    }

    /// 更新接管模式的运行时状态并写入 ne-config.json。
    ///
    /// 不再通过 `saveToPreferences` 改 VPN 配置：那会重建会话。provider
    /// 读这份配置，在下一次 `setTunnelNetworkSettings` 里应用/撤销系统代理。
    struct LocalProxyConfig: Equatable {
        var httpPort: Int
        var socksPort: Int
        var httpBindHost: String = ""
        var socksBindHost: String = ""
        var allowLAN: Bool
        var restrictedToLAN: Bool = true
        var mitmExternal: Bool = false
        var username: String
        var password: String
    }

    var localProxyConfig: LocalProxyConfig {
        lock.lock(); defer { lock.unlock() }
        return LocalProxyConfig(httpPort: _localHTTPPort, socksPort: _localSOCKSPort,
                                httpBindHost: _localHTTPBindHost,
                                socksBindHost: _localSOCKSBindHost,
                                allowLAN: _localAllowLAN,
                                restrictedToLAN: _localRestrictedToLAN,
                                mitmExternal: _localMITMExternal,
                                username: _localUser, password: _localPass)
    }

    func setLocalProxyConfig(_ config: LocalProxyConfig) {
        lock.lock(); defer { lock.unlock() }
        let current = LocalProxyConfig(httpPort: _localHTTPPort, socksPort: _localSOCKSPort,
                                       httpBindHost: _localHTTPBindHost,
                                       socksBindHost: _localSOCKSBindHost,
                                       allowLAN: _localAllowLAN,
                                       restrictedToLAN: _localRestrictedToLAN,
                                       mitmExternal: _localMITMExternal,
                                       username: _localUser, password: _localPass)
        guard current != config else { return }
        _localHTTPPort = config.httpPort
        _localSOCKSPort = config.socksPort
        _localHTTPBindHost = config.httpBindHost
        _localSOCKSBindHost = config.socksBindHost
        _localAllowLAN = config.allowLAN
        _localRestrictedToLAN = config.restrictedToLAN
        _localMITMExternal = config.mitmExternal
        _localUser = config.username
        _localPass = config.password
        persistLocked()
    }

    struct SurgeRuntimeOptions: Equatable, Sendable {
        var proxyTestURL: String = ""
        var internetTestURL: String = ""
        var testTimeout: Int = 0
        var readEtcHosts: Bool = false
        var excludeSimpleHostnames: Bool? = nil
        var udpPolicyNotSupportedBehaviour: String = ""
        var blockQUICMode: String = "per-policy"
        var hijackDNS: [String] = []
        var logLevel: String = ""
        var hosts: [[String: String]] = []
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

        func toDictionary() -> [String: Any] {
            var out: [String: Any] = [
                "proxyTestURL": proxyTestURL,
                "internetTestURL": internetTestURL,
                "testTimeout": testTimeout,
                "readEtcHosts": readEtcHosts,
                "udpPolicyNotSupportedBehaviour": udpPolicyNotSupportedBehaviour,
                "blockQUICMode": blockQUICMode,
                "hijackDNS": hijackDNS,
                "logLevel": logLevel,
                "hosts": hosts,
                "alwaysRealIP": alwaysRealIP,
                "tunIncludedRoutes": tunIncludedRoutes,
                "ipv6VIF": ipv6VIF,
                "forceHTTPEngineHosts": forceHTTPEngineHosts,
                "rawTCPHosts": rawTCPHosts,
                "showErrorPageForReject": showErrorPageForReject,
                "useLocalHostItemForProxy": useLocalHostItemForProxy,
                "keepAliveInterval": keepAliveInterval,
                "globalClientFingerprint": globalClientFingerprint,
                "unifiedDelay": unifiedDelay,
                "tcpConcurrent": tcpConcurrent,
                "findProcessMode": findProcessMode,
                "rawTCPKeywords": rawTCPKeywords,
                "allowDNSSVCB": allowDNSSVCB,
                "encryptedDNSSkipCertVerification": encryptedDNSSkipCertVerification,
                "encryptedDNSFollowOutboundMode": encryptedDNSFollowOutboundMode,
                "proxyTestUDP": proxyTestUDP,
                "icmpForwarding": icmpForwarding,
                "interfaceName": interfaceName,
            ]
            if let excludeSimpleHostnames {
                out["excludeSimpleHostnames"] = excludeSimpleHostnames
            }
            if let ipv6 {
                out["ipv6"] = ipv6
            }
            return out
        }

        static func fromDictionary(_ dict: [String: Any]?) -> SurgeRuntimeOptions {
            guard let dict else { return SurgeRuntimeOptions() }
            var opts = SurgeRuntimeOptions()
            opts.proxyTestURL = dict["proxyTestURL"] as? String ?? ""
            opts.internetTestURL = dict["internetTestURL"] as? String ?? ""
            opts.testTimeout = (dict["testTimeout"] as? NSNumber)?.intValue ?? 0
            opts.readEtcHosts = dict["readEtcHosts"] as? Bool ?? false
            if let b = dict["excludeSimpleHostnames"] as? Bool {
                opts.excludeSimpleHostnames = b
            }
            opts.udpPolicyNotSupportedBehaviour = dict["udpPolicyNotSupportedBehaviour"] as? String ?? ""
            opts.blockQUICMode = dict["blockQUICMode"] as? String ?? "per-policy"
            opts.hijackDNS = dict["hijackDNS"] as? [String] ?? []
            opts.logLevel = dict["logLevel"] as? String ?? ""
            opts.hosts = dict["hosts"] as? [[String: String]] ?? []
            opts.alwaysRealIP = dict["alwaysRealIP"] as? [String] ?? []
            opts.tunIncludedRoutes = dict["tunIncludedRoutes"] as? [String] ?? []
            if let b = dict["ipv6"] as? Bool {
                opts.ipv6 = b
            }
            opts.ipv6VIF = dict["ipv6VIF"] as? String ?? ""
            opts.forceHTTPEngineHosts = dict["forceHTTPEngineHosts"] as? [String] ?? []
            opts.rawTCPHosts = dict["rawTCPHosts"] as? [String] ?? []
            opts.showErrorPageForReject = dict["showErrorPageForReject"] as? Bool ?? false
            opts.useLocalHostItemForProxy = dict["useLocalHostItemForProxy"] as? Bool ?? false
            opts.keepAliveInterval = (dict["keepAliveInterval"] as? NSNumber)?.intValue ?? 0
            opts.globalClientFingerprint = dict["globalClientFingerprint"] as? String ?? ""
            opts.unifiedDelay = dict["unifiedDelay"] as? Bool ?? true
            opts.tcpConcurrent = dict["tcpConcurrent"] as? Bool ?? false
            opts.findProcessMode = dict["findProcessMode"] as? String ?? "strict"
            opts.rawTCPKeywords = dict["rawTCPKeywords"] as? [String] ?? []
            opts.allowDNSSVCB = dict["allowDNSSVCB"] as? Bool ?? false
            opts.encryptedDNSSkipCertVerification = dict["encryptedDNSSkipCertVerification"] as? Bool ?? false
            opts.encryptedDNSFollowOutboundMode = dict["encryptedDNSFollowOutboundMode"] as? Bool ?? false
            opts.proxyTestUDP = dict["proxyTestUDP"] as? String ?? ""
            opts.icmpForwarding = dict["icmpForwarding"] as? Bool ?? true
            opts.interfaceName = dict["interfaceName"] as? String ?? ""
            return opts
        }
    }

    func setSurgeRuntimeOptions(_ options: SurgeRuntimeOptions) {
        lock.lock()
        guard _surgeRuntime != options else {
            lock.unlock()
            return
        }
        _surgeRuntime = options
        persistLocked()
        lock.unlock()
    }

    struct DNSFallbackConfig: Equatable {
        var servers: [String]
        var geoip: Bool
        var cidrs: [String]
        var domains: [String]
    }

    var dnsFallbackConfig: DNSFallbackConfig {
        lock.lock(); defer { lock.unlock() }
        return DNSFallbackConfig(servers: _dnsFallback, geoip: _dnsFallbackGeoIP,
                                 cidrs: _dnsFallbackCIDRs,
                                 domains: _dnsFallbackDomains)
    }

    func setDNSFallback(_ config: DNSFallbackConfig) {
        lock.lock(); defer { lock.unlock() }
        let current = DNSFallbackConfig(servers: _dnsFallback, geoip: _dnsFallbackGeoIP,
                                        cidrs: _dnsFallbackCIDRs,
                                        domains: _dnsFallbackDomains)
        guard current != config else { return }
        _dnsFallback = config.servers
        _dnsFallbackGeoIP = config.geoip
        _dnsFallbackCIDRs = config.cidrs
        _dnsFallbackDomains = config.domains
        persistLocked()
    }

    /// 域名分流 DNS（原始文本行）。
    var dnsPolicy: [String] {
        lock.lock(); defer { lock.unlock() }
        return _dnsPolicy
    }

    func setDNSPolicy(_ lines: [String]) {
        let normalized = lines
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
        lock.lock(); defer { lock.unlock() }
        guard _dnsPolicy != normalized else { return }
        _dnsPolicy = normalized
        persistLocked()
    }

    var dnsMode: String {
        lock.lock(); defer { lock.unlock() }
        return _dnsMode
    }

    var dnsServers: [String] {
        lock.lock(); defer { lock.unlock() }
        return _dnsServers
    }

    var dnsEncryptedServers: [String] {
        lock.lock(); defer { lock.unlock() }
        return _dnsEncrypted
    }

    /// 设置完整 DNS 配置。列表按是否加密分开保存。
    func setDNSConfig(mode: String, servers: [String], encrypted: [String]) {
        lock.lock(); defer { lock.unlock() }
        guard _dnsMode != mode || _dnsServers != servers || _dnsEncrypted != encrypted ||
              _userDNSMode != mode || _userDNSServers != servers || _userDNSEncrypted != encrypted else { return }
        _dnsMode = mode
        _dnsServers = servers
        _dnsEncrypted = encrypted
        _userDNSMode = mode
        _userDNSServers = servers
        _userDNSEncrypted = encrypted
        persistLocked()
    }

    /// 按当前激活配置应用 DNS：配置有声明则覆盖为 custom，未声明则恢复用户手动配置。
    func applyProfileDNSConfig(servers: [String], encrypted: [String]) {
        lock.lock(); defer { lock.unlock() }
        let nextMode: String
        let nextServers: [String]
        let nextEncrypted: [String]
        if !servers.isEmpty || !encrypted.isEmpty {
            nextMode = "custom"
            nextServers = servers
            nextEncrypted = encrypted
        } else {
            nextMode = _userDNSMode
            nextServers = _userDNSServers
            nextEncrypted = _userDNSEncrypted
        }
        guard _dnsMode != nextMode || _dnsServers != nextServers || _dnsEncrypted != nextEncrypted else { return }
        _dnsMode = nextMode
        _dnsServers = nextServers
        _dnsEncrypted = nextEncrypted
        persistLocked()
    }

    /// 解析 Surge `http-api`（`secret@host:port` 或 `host:port`）为监听地址与密钥。
    static func parseHTTPAPI(_ raw: String?) -> (address: String, secret: String) {
        let trimmed = (raw ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return ("", "") }
        if let at = trimmed.lastIndex(of: "@") {
            let secret = String(trimmed[..<at]).trimmingCharacters(in: .whitespacesAndNewlines)
            let addr = String(trimmed[trimmed.index(after: at)...]).trimmingCharacters(in: .whitespacesAndNewlines)
            return (addr, secret)
        }
        return (trimmed, "")
    }

    /// 批量应用从激活配置解析出的运行时设置，避免多次调用 `persistLocked()` 重复写 UserDefaults 与 ne-config.json。
    func applyProfileSettingsBatch(
        skipProxy: [String]?,
        dnsServers: [String],
        dnsEncrypted: [String],
        directRoutes: [String],
        localProxy: LocalProxyConfig?,
        runtime: SurgeRuntimeOptions,
        externalController: String = "",
        externalControllerSecret: String = "",
        externalControllerWebDashboard: Bool = false,
        externalControllerTLS: Bool = false,
        dnsFallbackSystem: Bool? = nil
    ) {
        lock.lock(); defer { lock.unlock() }
        var changed = false

        let nextSkip = (skipProxy != nil && !skipProxy!.isEmpty) ? skipProxy! : _userSkipProxy
        if _skipProxy != nextSkip {
            _skipProxy = nextSkip
            changed = true
        }

        let nextDNSMode: String
        let nextDNSServers: [String]
        let nextDNSEncrypted: [String]
        if !dnsServers.isEmpty || !dnsEncrypted.isEmpty {
            nextDNSMode = (_userDNSMode == "mixed" && dnsServers == _userDNSServers && dnsEncrypted == _userDNSEncrypted)
                ? "mixed" : "custom"
            nextDNSServers = dnsServers
            nextDNSEncrypted = dnsEncrypted
        } else {
            nextDNSMode = _userDNSMode
            nextDNSServers = _userDNSServers
            nextDNSEncrypted = _userDNSEncrypted
        }
        if _dnsMode != nextDNSMode || _dnsServers != nextDNSServers || _dnsEncrypted != nextDNSEncrypted {
            _dnsMode = nextDNSMode
            _dnsServers = nextDNSServers
            _dnsEncrypted = nextDNSEncrypted
            changed = true
        }

        if _directRoutes != directRoutes {
            _directRoutes = directRoutes
            changed = true
        }

        if let localProxy {
            let currentLocal = LocalProxyConfig(httpPort: _localHTTPPort, socksPort: _localSOCKSPort,
                                                httpBindHost: _localHTTPBindHost,
                                                socksBindHost: _localSOCKSBindHost,
                                                allowLAN: _localAllowLAN,
                                                restrictedToLAN: _localRestrictedToLAN,
                                                mitmExternal: _localMITMExternal,
                                                username: _localUser, password: _localPass)
            if currentLocal != localProxy {
                _localHTTPPort = localProxy.httpPort
                _localSOCKSPort = localProxy.socksPort
                _localHTTPBindHost = localProxy.httpBindHost
                _localSOCKSBindHost = localProxy.socksBindHost
                _localAllowLAN = localProxy.allowLAN
                _localRestrictedToLAN = localProxy.restrictedToLAN
                _localMITMExternal = localProxy.mitmExternal
                _localUser = localProxy.username
                _localPass = localProxy.password
                changed = true
            }
        }

        if _surgeRuntime != runtime {
            _surgeRuntime = runtime
            changed = true
        }

        if _externalController != externalController {
            _externalController = externalController
            changed = true
        }
        if _externalControllerSecret != externalControllerSecret {
            _externalControllerSecret = externalControllerSecret
            changed = true
        }
        if _externalControllerWebDashboard != externalControllerWebDashboard {
            _externalControllerWebDashboard = externalControllerWebDashboard
            changed = true
        }
        if _externalControllerTLS != externalControllerTLS {
            _externalControllerTLS = externalControllerTLS
            changed = true
        }

        if let dnsFallbackSystem, _dnsFallbackPhysical != dnsFallbackSystem {
            _dnsFallbackPhysical = dnsFallbackSystem
            changed = true
        }

        if changed {
            persistLocked()
        }
    }

    static func isEncryptedDNS(_ value: String) -> Bool {
        let v = value.lowercased()
        return v.hasPrefix("tls://") || v.hasPrefix("https://") || v.hasPrefix("quic://")
    }

    var dnsDeadline: Double {
        lock.lock(); defer { lock.unlock() }
        return _dnsDeadline
    }

    var dnsCooldown: Double {
        lock.lock(); defer { lock.unlock() }
        return _dnsCooldown
    }

    var dnsFallbackPhysical: Bool {
        lock.lock(); defer { lock.unlock() }
        return _dnsFallbackPhysical
    }

    func setDNSFallbackPhysical(_ enabled: Bool) {
        lock.lock(); defer { lock.unlock() }
        guard _dnsFallbackPhysical != enabled else { return }
        _dnsFallbackPhysical = enabled
        persistLocked()
    }

    func setDNSTiming(deadline: Double, cooldown: Double) {
        let nextDeadline = max(0.2, deadline)
        let nextCooldown = max(1, cooldown)
        lock.lock(); defer { lock.unlock() }
        guard _dnsDeadline != nextDeadline || _dnsCooldown != nextCooldown else { return }
        _dnsDeadline = nextDeadline
        _dnsCooldown = nextCooldown
        persistLocked()
    }

    func setTakeoverMode(_ mode: TakeoverMode) {
        lock.lock(); defer { lock.unlock() }
        guard _takeoverMode != mode else { return }
        _takeoverMode = mode
        persistLocked()
    }

    var helperManagesWebProxy: Bool {
        lock.lock(); defer { lock.unlock() }
        return _helperManagesWebProxy
    }

    func setHelperManagesWebProxy(_ enabled: Bool) {
        lock.lock(); defer { lock.unlock() }
        guard _helperManagesWebProxy != enabled else { return }
        _helperManagesWebProxy = enabled
        UserDefaults.standard.set(enabled, forKey: Self.helperManagesWebProxyKey)
        persistLocked()
    }

    var routingMode: RoutingMode {
        lock.lock(); defer { lock.unlock() }
        return _routingMode
    }

    func setRoutingMode(_ mode: RoutingMode) {
        lock.lock()
        loadAllFromDefaultsLocked()
        guard _routingMode != mode else { lock.unlock(); return }
        _routingMode = mode
        persistLocked()
        lock.unlock()
        postRoutingChangedNotification()
    }

    var globalProxy: String {
        lock.lock(); defer { lock.unlock() }
        return _globalProxy
    }

    func setGlobalProxy(_ target: String) {
        let trimmed = target.trimmingCharacters(in: .whitespaces)
        lock.lock()
        loadAllFromDefaultsLocked()
        guard _globalProxy != trimmed else { lock.unlock(); return }
        _globalProxy = trimmed
        persistLocked()
        lock.unlock()
        postRoutingChangedNotification()
    }

    private func postRoutingChangedNotification() {
        CFNotificationCenterPostNotification(
            CFNotificationCenterGetDarwinNotifyCenter(),
            CFNotificationName(Self.routingChangedNotification as CFString),
            nil,
            nil,
            true
        )
    }

    /// 迁移：删掉旧架构里 .wg / .ts 两条 VPN 配置。
    /// 合并后它们的扩展二进制已不在 App 里，留着会和新隧道抢路由、且永远连不上。
    static func cleanupLegacyConfigs(completion: @escaping @MainActor () -> Void) {
        let legacy: Set<String> = ["com.alick.sdp-proxy.tunnel", "com.alick.sdp-proxy.wg", "com.alick.sdp-proxy.ts"]
        NETunnelProviderManager.loadAllFromPreferences { managers, _ in
            let doomed = (managers ?? []).filter {
                guard let bid = ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier
                else { return false }
                return legacy.contains(bid)
            }
            let group = DispatchGroup()
            for m in doomed {
                group.enter()
                m.connection.stopVPNTunnel()
                m.removeFromPreferences { _ in group.leave() }
            }
            group.notify(queue: .main) {
                NSLog("[Merged] 已清理 %d 条旧 VPN 配置", doomed.count)
                Task { @MainActor in completion() }
            }
        }
    }

    /// 把三个 Manager 各自的状态轮询消息路由到对应引擎。
    /// MergedProvider 的 PacketDispatcher 按 `name:` 前缀分发。
    static func command(_ engine: String, _ body: String = "status") -> Data {
        Data("\(engine):\(body)".utf8)
    }

    /// 请求扩展测速（"probe"）或读取已有延迟（"latency"），返回
    /// 策略名 → 毫秒。隧道没连时回调空字典。
    static func probeLatencies(measure: Bool,
                               policies: [String]? = nil,
                               completion: @escaping ([String: Int]) -> Void) {
        // sendProviderMessage 的回调是 @Sendable，非 Sendable 的 completion
        // 需要显式放行（回调里只解析 JSON 并切回主队列）。
        nonisolated(unsafe) let reply = completion
        // 显式空列表 = 本组无可测节点，直接返回，不能回退成全量测速。
        if measure, let policies, policies.isEmpty {
            DispatchQueue.main.async { reply([:]) }
            return
        }
        let body: String
        if !measure {
            body = "latency"
        } else if let policies,
                  let data = try? JSONEncoder().encode(policies),
                  let json = String(data: data, encoding: .utf8) {
            body = "probe-nodes:\(json)"
        } else {
            body = "probe"
        }
        withConnectedSession(onDisconnected: {
            DispatchQueue.main.async { reply([:]) }
        }) { session in
            // 测速批次可达分钟级，长超时只兜底发送失败/回调丢失，避免"测速中"状态永久挂起。
            sendProviderMessageWithTimeout(session, payload: Data(body.utf8),
                                           timeout: measure ? 900 : 5) { data in
                var out: [String: Int] = [:]
                if let data,
                   let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Int] {
                    out = obj
                }
                DispatchQueue.main.async { reply(out) }
            }
        }
    }

    /// 抓包会话的运行时启停：`capture-start` / `capture-stop` / `capture-status`。
    ///
    /// 走 provider message 而不是写配置 + 热更新：后者会重建引擎/网络设置，
    /// 为了开关抓包不值得。回调是扩展返回的 JSON 原文，隧道没连时回调 nil。
    static func captureCommand(_ body: String,
                               completion: @escaping (String?) -> Void) {
        nonisolated(unsafe) let reply = completion
        withConnectedSession(onDisconnected: {
            DispatchQueue.main.async { reply(nil) }
        }) { session in
            try? session.sendProviderMessage(Data(body.utf8)) { data in
                let text = data.flatMap { String(data: $0, encoding: .utf8) }
                DispatchQueue.main.async { reply(text) }
            }
        }
    }

    /// 向 NE 请求导出加密的 MITM CA `.p12` 字节（私钥位于 NE 的 Keychain）。
    static func exportMITMPKCS12(password: String,
                                 completion: @escaping (Result<Data, Error>) -> Void) {
        captureCommand("mitm-export-p12:\(password)") { text in
            let makeError = { (msg: String) -> Error in
                NSError(domain: "MITMExport", code: 1,
                        userInfo: [NSLocalizedDescriptionKey: msg])
            }
            guard let text, let data = text.data(using: .utf8),
                  let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
                completion(.failure(makeError("无法联系隧道扩展，请先连接隧道后再导出 .p12")))
                return
            }
            if let err = obj["error"] as? String, !err.isEmpty {
                completion(.failure(makeError(err)))
                return
            }
            guard let b64 = obj["p12"] as? String, let p12 = Data(base64Encoded: b64) else {
                completion(.failure(makeError("返回的 .p12 数据无效")))
                return
            }
            completion(.success(p12))
        }
    }

    /// 请求 NE 立即生成（或覆盖重新生成）MITM CA 根证书并热加载。
    static func generateMITMCA(completion: @escaping (Result<Void, Error>) -> Void) {
        captureCommand("mitm-generate-ca") { text in
            let makeError = { (msg: String) -> Error in
                NSError(domain: "MITMGenerateCA", code: 1,
                        userInfo: [NSLocalizedDescriptionKey: msg])
            }
            guard let text, let data = text.data(using: .utf8),
                  let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
                completion(.failure(makeError("无法联系隧道扩展，请先连接隧道后再生成 CA 证书")))
                return
            }
            if let err = obj["error"] as? String, !err.isEmpty {
                completion(.failure(makeError(err)))
                return
            }
            guard (obj["ok"] as? Bool) == true else {
                completion(.failure(makeError("生成 CA 证书失败")))
                return
            }
            completion(.success(()))
        }
    }

    /// Smart 策略组节点运行时观测指标（由 NE `smart-stats` 或 `state.json["smart"]` 提供）。
    struct SmartNodeStat: Equatable, Sendable {
        let scoreMs: Int
        let successRate: Int
        let ewmaMs: Int?
        let samples: Int
        let cooldownSec: Int
        let consecutiveFailures: Int
        let udpSuccessRate: Int?
    }

    /// 读取 NE 当前的 Smart 节点统计快照；隧道未连接时尝试回退读取 `state.json`。
    static func fetchSmartStats(completion: @escaping ([String: SmartNodeStat]) -> Void) {
        captureCommand("smart-stats") { text in
            if let text, let data = text.data(using: .utf8),
               let obj = try? JSONSerialization.jsonObject(with: data) as? [String: [String: Any]] {
                completion(parseSmartStats(obj))
                return
            }
            if let state = SharedStore.readState(),
               let obj = state["smart"] as? [String: [String: Any]] {
                completion(parseSmartStats(obj))
                return
            }
            completion([:])
        }
    }

    /// 清空 NE 内存中的 Smart 统计与持久化文件 `smart-stats.json`。
    static func resetSmartStats(completion: @escaping (Bool) -> Void) {
        captureCommand("smart-reset") { text in
            guard let text, let data = text.data(using: .utf8),
                  let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                  (obj["ok"] as? Bool) == true else {
                completion(false)
                return
            }
            completion(true)
        }
    }

    private static func parseSmartStats(_ raw: [String: [String: Any]]) -> [String: SmartNodeStat] {
        var out: [String: SmartNodeStat] = [:]
        out.reserveCapacity(raw.count)
        for (name, dict) in raw {
            let scoreMs = (dict["scoreMs"] as? NSNumber)?.intValue ?? 0
            let successRate = (dict["successRate"] as? NSNumber)?.intValue ?? 100
            let ewmaMs = (dict["ewmaMs"] as? NSNumber)?.intValue
            let samples = (dict["samples"] as? NSNumber)?.intValue ?? 0
            let cooldownSec = (dict["cooldownSec"] as? NSNumber)?.intValue ?? 0
            let consecutiveFailures = (dict["consecutiveFailures"] as? NSNumber)?.intValue ?? 0
            let udpSuccessRate = (dict["udpSuccessRate"] as? NSNumber)?.intValue
            out[name] = SmartNodeStat(
                scoreMs: scoreMs,
                successRate: successRate,
                ewmaMs: ewmaMs,
                samples: samples,
                cooldownSec: cooldownSec,
                consecutiveFailures: consecutiveFailures,
                udpSuccessRate: udpSuccessRate)
        }
        return out
    }

    /// 查询规则命中次数（规则原文 → 次数）。隧道已连接时向 NE 查询实时值，
    /// 未连接时从 App Group 持久化的 `rule-hits.json` 兜底读取。
    static func fetchRuleHits(completion: @escaping ([String: Int]) -> Void) {
        sendRuleHitsMessage("rule-hits", completion: completion)
    }

    /// 清零规则命中次数（同时清空持久化文件与 NE 内存）。
    static func resetRuleHits(completion: (() -> Void)? = nil) {
        SharedStore.clearRuleHits()
        sendRuleHitsMessage("rule-hits-reset") { _ in
            completion?()
        }
    }

    /// 打断一条连接（按 relay id，来自请求记录的 `relayID`）。
    ///
    /// 只有流式引擎承载的连接有 relay；三层隧道的记录没有 id，界面会置灰。
    static func closeConnection(relayID: String, completion: @escaping (Bool) -> Void) {
        nonisolated(unsafe) let reply = completion
        withConnectedSession(onDisconnected: {
            DispatchQueue.main.async { reply(false) }
        }) { session in
            try? session.sendProviderMessage(Data("close-connection:\(relayID)".utf8)) { data in
                var closed = false
                if let data,
                   let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
                    closed = obj["closed"] as? Bool ?? false
                }
                DispatchQueue.main.async { reply(closed) }
            }
        }
    }

    /// 查询 NE 内存里的最近请求（含瞬时上下行速率）。
    ///
    /// 走 `sendProviderMessage` 而不是读 state.json：请求记录是运行时数据，
    /// 不需要持久化，也不该让界面等文件监听那 150ms 防抖。
    /// 隧道没连（问不到）时回调 nil；确实没有请求时回调空数组。
    /// 注意：NEIPC 的 replyHandler 在主线程回调，必须先切到后台队列再做 JSON 反序列化与
    /// ObjC→Swift 字典桥接，避免每秒在主线程同步解析阻塞动画。
    /// 带超时保护的 provider IPC 发送：避免刚连接或会话切换瞬间 `sendProviderMessage`
    /// 丢弃 responseHandler 导致 `withCheckedContinuation` 或 `DispatchGroup` 永久挂起。
    private static func sendProviderMessageWithTimeout(
        _ session: NETunnelProviderSession,
        payload: Data,
        timeout: TimeInterval = 2.5,
        completion: @escaping @Sendable (Data?) -> Void
    ) {
        final class Gate: @unchecked Sendable {
            private let lock = NSLock()
            private var done = false
            private let cb: @Sendable (Data?) -> Void
            init(_ cb: @escaping @Sendable (Data?) -> Void) { self.cb = cb }
            func fire(_ data: Data?) {
                lock.lock()
                if done { lock.unlock(); return }
                done = true
                lock.unlock()
                cb(data)
            }
        }
        let gate = Gate(completion)
        DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + timeout) {
            gate.fire(nil)
        }
        do {
            try session.sendProviderMessage(payload) { data in
                if data == nil { invalidateLiveSessionCache() }
                gate.fire(data)
            }
        } catch {
            invalidateLiveSessionCache()
            gate.fire(nil)
        }
    }

    static func fetchRequestsData(completion: @escaping @Sendable (Data?) -> Void) {
        let send: (NETunnelProviderManager?) -> Void = { mgr in
            guard let mgr,
                  let session = mgr.connection as? NETunnelProviderSession,
                  mgr.connection.status == .connected else {
                invalidateLiveSessionCache()
                DispatchQueue.main.async { completion(nil) }
                return
            }
            sendProviderMessageWithTimeout(session, payload: Data("requests".utf8), completion: completion)
        }
        // 复用已缓存的 live manager，避免每秒一次 loadAllFromPreferences 跨进程 XPC。
        if let cached = getCachedLiveManager(), cached.connection.status == .connected {
            send(cached)
            return
        }
        NETunnelProviderManager.loadAllFromPreferences { managers, _ in
            let found = managers?.first(where: {
                ($0.protocolConfiguration as? NETunnelProviderProtocol)?
                    .providerBundleIdentifier == extensionID
            })
            setCachedLiveManager(found)
            send(found)
        }
    }

    /// 查询 NE 内存里的实时 MITM 事务列表（最近 200 条，支持 sinceRevision 增量跳过）。
    static func fetchMITMTransactionsData(
        sinceRevision: UInt64? = nil,
        completion: @escaping @Sendable (Data?) -> Void
    ) {
        let msg = sinceRevision.map { "mitm-transactions:\($0)" } ?? "mitm-transactions:"
        let payload = Data(msg.utf8)
        let send: (NETunnelProviderManager?) -> Void = { mgr in
            guard let mgr,
                  let session = mgr.connection as? NETunnelProviderSession,
                  mgr.connection.status == .connected else {
                invalidateLiveSessionCache()
                DispatchQueue.main.async { completion(nil) }
                return
            }
            sendProviderMessageWithTimeout(session, payload: payload, completion: completion)
        }
        if let cached = getCachedLiveManager(), cached.connection.status == .connected {
            send(cached)
            return
        }
        NETunnelProviderManager.loadAllFromPreferences { managers, _ in
            let found = managers?.first(where: {
                ($0.protocolConfiguration as? NETunnelProviderProtocol)?
                    .providerBundleIdentifier == extensionID
            })
            setCachedLiveManager(found)
            send(found)
        }
    }

    static func fetchEasyTierStatus(engineName: String,
                                    completion: @escaping @Sendable (Data?) -> Void) {
        fetchEngineStatus(engineName: engineName, completion: completion)
    }

    static func fetchZeroTierStatus(engineName: String,
                                    completion: @escaping @Sendable (Data?) -> Void) {
        fetchEngineStatus(engineName: engineName, completion: completion)
    }

    static func fetchWireGuardStatus(engineName: String,
                                     completion: @escaping @Sendable (Data?) -> Void) {
        fetchEngineStatus(engineName: engineName, command: "status-json", completion: completion)
    }

    static func fetchOpenVPNStatus(engineName: String,
                                   completion: @escaping @Sendable (Data?) -> Void) {
        fetchEngineStatus(engineName: engineName, completion: completion)
    }

    /// 按需拉取指定引擎的运行时状态（发 `<引擎名>:<command>`，由 PacketDispatcher
    /// 按名分发到对应引擎的 handleMessage）。
    static func fetchEngineStatus(engineName: String,
                                  command: String = "status",
                                  completion: @escaping @Sendable (Data?) -> Void) {
        let payload = Data("\(engineName):\(command)".utf8)
        let send: (NETunnelProviderManager?) -> Void = { mgr in
            guard let mgr,
                  let session = mgr.connection as? NETunnelProviderSession,
                  mgr.connection.status == .connected else {
                invalidateLiveSessionCache()
                DispatchQueue.main.async { completion(nil) }
                return
            }
            sendProviderMessageWithTimeout(session, payload: payload, completion: completion)
        }
        if let cached = getCachedLiveManager(), cached.connection.status == .connected {
            send(cached)
            return
        }
        NETunnelProviderManager.loadAllFromPreferences { managers, _ in
            let found = managers?.first(where: {
                ($0.protocolConfiguration as? NETunnelProviderProtocol)?
                    .providerBundleIdentifier == extensionID
            })
            setCachedLiveManager(found)
            send(found)
        }
    }

    /// 按需拉取单条连接的事件时间线（Connection / DNS / Rule / Proxy / TLS / Socket / Finish）。
    static func fetchRequestEvents(id: String,
                                   completion: @escaping @Sendable (Data?) -> Void) {
        let payload = Data("request-events:\(id)".utf8)
        let send: (NETunnelProviderManager?) -> Void = { mgr in
            guard let mgr,
                  let session = mgr.connection as? NETunnelProviderSession,
                  mgr.connection.status == .connected else {
                invalidateLiveSessionCache()
                DispatchQueue.main.async { completion(nil) }
                return
            }
            sendProviderMessageWithTimeout(session, payload: payload, completion: completion)
        }
        if let cached = getCachedLiveManager(), cached.connection.status == .connected {
            send(cached)
            return
        }
        NETunnelProviderManager.loadAllFromPreferences { managers, _ in
            let found = managers?.first(where: {
                ($0.protocolConfiguration as? NETunnelProviderProtocol)?
                    .providerBundleIdentifier == extensionID
            })
            setCachedLiveManager(found)
            send(found)
        }
    }

    /// 按需拉取单条实时 MITM 事务详情（脱敏头 + 前 128 KiB body 预览）。
    /// 拉取当前挂起断点列表（兼作 NE 心跳）。completion 在任意队列回调。
    static func fetchMITMBreakpoints(completion: @escaping @Sendable (Data?) -> Void) {
        let payload = Data("mitm-breakpoints".utf8)
        let send: (NETunnelProviderManager?) -> Void = { mgr in
            guard let mgr,
                  let session = mgr.connection as? NETunnelProviderSession,
                  mgr.connection.status == .connected else {
                invalidateLiveSessionCache()
                DispatchQueue.main.async { completion(nil) }
                return
            }
            sendProviderMessageWithTimeout(session, payload: payload, completion: completion)
        }
        if let cached = getCachedLiveManager(), cached.connection.status == .connected {
            send(cached)
            return
        }
        NETunnelProviderManager.loadAllFromPreferences { managers, _ in
            let found = managers?.first(where: {
                ($0.protocolConfiguration as? NETunnelProviderProtocol)?
                    .providerBundleIdentifier == extensionID
            })
            setCachedLiveManager(found)
            send(found)
        }
    }

    /// 回传断点编辑决策。completion 收到 NE 的 {"ok":bool}。
    static func resolveMITMBreakpoint(decision: BreakpointDecisionPayload,
                                      completion: @escaping @Sendable (Data?) -> Void) {
        guard let body = try? JSONEncoder().encode(decision),
              let bodyText = String(data: body, encoding: .utf8) else {
            DispatchQueue.main.async { completion(nil) }
            return
        }
        let payload = Data("mitm-breakpoint-resolve:\(bodyText)".utf8)
        let send: (NETunnelProviderManager?) -> Void = { mgr in
            guard let mgr,
                  let session = mgr.connection as? NETunnelProviderSession,
                  mgr.connection.status == .connected else {
                invalidateLiveSessionCache()
                DispatchQueue.main.async { completion(nil) }
                return
            }
            sendProviderMessageWithTimeout(session, payload: payload, completion: completion)
        }
        if let cached = getCachedLiveManager(), cached.connection.status == .connected {
            send(cached)
            return
        }
        NETunnelProviderManager.loadAllFromPreferences { managers, _ in
            let found = managers?.first(where: {
                ($0.protocolConfiguration as? NETunnelProviderProtocol)?
                    .providerBundleIdentifier == extensionID
            })
            setCachedLiveManager(found)
            send(found)
        }
    }

    static func fetchMITMTransactionDetail(id: String,
                                           completion: @escaping @Sendable (Data?) -> Void) {
        let payload = Data("mitm-transaction-detail:\(id)".utf8)
        let send: (NETunnelProviderManager?) -> Void = { mgr in
            guard let mgr,
                  let session = mgr.connection as? NETunnelProviderSession,
                  mgr.connection.status == .connected else {
                invalidateLiveSessionCache()
                DispatchQueue.main.async { completion(nil) }
                return
            }
            sendProviderMessageWithTimeout(session, payload: payload, completion: completion)
        }
        if let cached = getCachedLiveManager(), cached.connection.status == .connected {
            send(cached)
            return
        }
        NETunnelProviderManager.loadAllFromPreferences { managers, _ in
            let found = managers?.first(where: {
                ($0.protocolConfiguration as? NETunnelProviderProtocol)?
                    .providerBundleIdentifier == extensionID
            })
            setCachedLiveManager(found)
            send(found)
        }
    }

    private static func sendRuleHitsMessage(_ body: String,
                                            completion: @escaping ([String: Int]) -> Void) {
        // 回调是 @Sendable，非 Sendable 的 completion 需要显式放行
        //（回调里只解析 JSON 并切回主队列）。
        nonisolated(unsafe) let reply = completion
        withConnectedSession(onDisconnected: {
            DispatchQueue.global(qos: .utility).async {
                let fallback = body == "rule-hits" ? SharedStore.readRuleHits() : [:]
                DispatchQueue.main.async { reply(fallback) }
            }
        }) { session in
            try? session.sendProviderMessage(Data(body.utf8)) { data in
                var out: [String: Int] = [:]
                if let data,
                   let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Int] {
                    out = obj
                }
                DispatchQueue.main.async { reply(out) }
            }
        }
    }

    /// NE 实时运行指标（经 `sendProviderMessage("live-metrics")` 内存直传，绕开 `state.json` 写盘与文件监听防抖）。
    struct LiveMetrics: Sendable {
        let updatedAt: Double
        let startedAt: Date?
        let up: UInt64
        let down: UInt64
        let activeTCP: Int
        let activeUDP: Int
        let memoryBytes: UInt64
        let activeRequestCount: Int?
    }

    private static let liveSessionLock = NSLock()
    nonisolated(unsafe) private static var cachedLiveManager: NETunnelProviderManager?

    private static func getCachedLiveManager() -> NETunnelProviderManager? {
        liveSessionLock.lock(); defer { liveSessionLock.unlock() }
        return cachedLiveManager
    }

    private static func setCachedLiveManager(_ manager: NETunnelProviderManager?) {
        liveSessionLock.lock(); defer { liveSessionLock.unlock() }
        cachedLiveManager = manager
    }

    static func invalidateLiveSessionCache() {
        setCachedLiveManager(nil)
    }

    private static func withConnectedSession(
        onDisconnected: @escaping @Sendable () -> Void,
        action: @escaping @Sendable (NETunnelProviderSession) -> Void
    ) {
        if let cached = getCachedLiveManager(),
           cached.connection.status == .connected,
           let session = cached.connection as? NETunnelProviderSession {
            action(session)
            return
        }
        NETunnelProviderManager.loadAllFromPreferences { managers, _ in
            let found = managers?.first(where: {
                ($0.protocolConfiguration as? NETunnelProviderProtocol)?
                    .providerBundleIdentifier == Self.extensionID
            })
            setCachedLiveManager(found)
            guard let found,
                  found.connection.status == .connected,
                  let session = found.connection as? NETunnelProviderSession else {
                invalidateLiveSessionCache()
                onDisconnected()
                return
            }
            action(session)
        }
    }

    private static func resolveConnectedSession() async -> NETunnelProviderSession? {
        if let cached = getCachedLiveManager(),
           cached.connection.status == .connected,
           let session = cached.connection as? NETunnelProviderSession {
            return session
        }
        await withCheckedContinuation { (cont: CheckedContinuation<Void, Never>) in
            NETunnelProviderManager.loadAllFromPreferences { managers, _ in
                let found = managers?.first(where: {
                    ($0.protocolConfiguration as? NETunnelProviderProtocol)?
                        .providerBundleIdentifier == Self.extensionID
                })
                setCachedLiveManager(found)
                cont.resume()
            }
        }
        guard let manager = getCachedLiveManager(),
              manager.connection.status == .connected,
              let session = manager.connection as? NETunnelProviderSession else {
            return nil
        }
        return session
    }

    /// 异步向 NE 拉取内存级实时指标；仅在缓存失效或隧道未连接时刷新一次 manager。
    static func fetchLiveMetrics() async -> LiveMetrics? {
        guard let session = await resolveConnectedSession() else { return nil }

        let data: Data? = await withCheckedContinuation { cont in
            sendProviderMessageWithTimeout(session, payload: Data("live-metrics".utf8)) { data in
                cont.resume(returning: data)
            }
        }
        guard let data else {
            invalidateLiveSessionCache()
            return nil
        }
        return await withCheckedContinuation { cont in
            DispatchQueue.global(qos: .utility).async {
                guard let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
                    invalidateLiveSessionCache()
                    cont.resume(returning: nil)
                    return
                }
                let startedAtTs = (obj["startedAt"] as? NSNumber)?.doubleValue
                let startedAt = (startedAtTs != nil && startedAtTs! > 0) ? Date(timeIntervalSince1970: startedAtTs!) : nil
                let metrics = LiveMetrics(
                    updatedAt: (obj["updatedAt"] as? NSNumber)?.doubleValue ?? Date().timeIntervalSince1970,
                    startedAt: startedAt,
                    up: (obj["up"] as? NSNumber)?.uint64Value ?? 0,
                    down: (obj["down"] as? NSNumber)?.uint64Value ?? 0,
                    activeTCP: (obj["activeTcpConnections"] as? NSNumber)?.intValue ?? 0,
                    activeUDP: (obj["activeUDPFlows"] as? NSNumber)?.intValue ?? 0,
                    memoryBytes: (obj["memoryBytes"] as? NSNumber)?.uint64Value ?? 0,
                    activeRequestCount: (obj["activeRequestCount"] as? NSNumber)?.intValue
                )
                cont.resume(returning: metrics)
            }
        }
    }

    private static let wifiSSIDLock = NSLock()
    nonisolated(unsafe) private static var lastReportedWiFiSSID: String? = nil

    /// 上报当前 Wi-Fi SSID 给 NE，用于按 SSID 拆分网络接口统计。
    static func reportWiFiSSID(_ ssid: String?, force: Bool = false) {
        let cleaned = (ssid ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        wifiSSIDLock.lock()
        if !force, lastReportedWiFiSSID == cleaned {
            wifiSSIDLock.unlock()
            return
        }
        lastReportedWiFiSSID = cleaned
        wifiSSIDLock.unlock()

        let send: (NETunnelProviderManager?) -> Void = { mgr in
            guard let mgr,
                  let session = mgr.connection as? NETunnelProviderSession,
                  mgr.connection.status == .connected else {
                return
            }
            try? session.sendProviderMessage(Data("set-wifi-ssid:\(cleaned)".utf8)) { _ in }
        }
        if let cached = getCachedLiveManager(), cached.connection.status == .connected {
            send(cached)
            return
        }
        NETunnelProviderManager.loadAllFromPreferences { managers, _ in
            let found = managers?.first(where: {
                ($0.protocolConfiguration as? NETunnelProviderProtocol)?
                    .providerBundleIdentifier == Self.extensionID
            })
            setCachedLiveManager(found)
            send(found)
        }
    }

    /// 实时统计快照（经 `sendProviderMessage("traffic-stats")` 内存直传）。
    struct InterfaceTrafficStat: Identifiable, Equatable, Sendable {
        var id: String { name }
        let name: String
        /// 物理接口 BSD 名（en0 / bridge100 / en5 …）；未知时为空。
        let bsdName: String
        /// wifi / ethernet / hotspot / cellular / other
        let kind: String
        /// Wi-Fi SSID（NE 已按 SSID 拆分时非空）。
        let ssid: String?
        let active: Bool
        let totalIn: UInt64
        let totalOut: UInt64
        let rateIn: Double
        let rateOut: Double
        let peakIn: Double
        let peakOut: Double
        let hourly: [UInt64]

        var totalBytes: UInt64 { totalIn &+ totalOut }
    }

    struct PolicyTrafficStat: Identifiable, Equatable, Sendable {
        var id: String { name }
        let name: String
        let totalIn: UInt64
        let totalOut: UInt64
        let rateIn: Double
        let rateOut: Double
        let peakIn: Double
        let peakOut: Double
        let hourly: [UInt64]

        var totalBytes: UInt64 { totalIn &+ totalOut }
        var totalRate: Double { rateIn + rateOut }
        var isIdle: Bool { rateIn < 1 && rateOut < 1 }
    }

    struct LiveTrafficStats: Equatable, Sendable {
        let startedAt: Date
        let now: Date
        let currentHour: Int
        let totalIn: UInt64
        let totalOut: UInt64
        let rateIn: Double
        let rateOut: Double
        let peakIn: Double
        let peakOut: Double
        let interfaces: [InterfaceTrafficStat]
        let policies: [PolicyTrafficStat]

        var totalBytes: UInt64 { totalIn &+ totalOut }
    }

    /// 异步向 NE 拉取「实时统计」完整快照（运行时长、网络接口、各策略总量/实时/峰值/24 小时分时柱状图）。
    static func fetchTrafficStats() async -> LiveTrafficStats? {
        guard let session = await resolveConnectedSession() else { return nil }

        let data: Data? = await withCheckedContinuation { cont in
            sendProviderMessageWithTimeout(session, payload: Data("traffic-stats".utf8)) { data in
                cont.resume(returning: data)
            }
        }
        guard let data else { return nil }

        return await withCheckedContinuation { cont in
            DispatchQueue.global(qos: .utility).async {
                guard let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
                    cont.resume(returning: nil)
                    return
                }
                let startedAt = Date(timeIntervalSince1970: (obj["startedAt"] as? NSNumber)?.doubleValue ?? Date().timeIntervalSince1970)
                let now = Date(timeIntervalSince1970: (obj["now"] as? NSNumber)?.doubleValue ?? Date().timeIntervalSince1970)
                let currentHour = (obj["currentHour"] as? NSNumber)?.intValue ?? Calendar.current.component(.hour, from: now)
                let rawIfaces = obj["interfaces"] as? [[String: Any]] ?? []
                let interfaces: [InterfaceTrafficStat] = rawIfaces.map { item in
                    let hourlyNums = item["hourly"] as? [NSNumber] ?? []
                    var hourly = hourlyNums.prefix(24).map(\.uint64Value)
                    if hourly.count < 24 {
                        hourly.append(contentsOf: repeatElement(UInt64(0), count: 24 - hourly.count))
                    }
                    let rawSSID = (item["ssid"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines)
                    return InterfaceTrafficStat(
                        name: item["name"] as? String ?? "Wi-Fi / Ethernet",
                        bsdName: item["bsdName"] as? String ?? "",
                        kind: item["kind"] as? String ?? "other",
                        ssid: (rawSSID?.isEmpty == false) ? rawSSID : nil,
                        active: (item["active"] as? NSNumber)?.boolValue ?? false,
                        totalIn: (item["totalIn"] as? NSNumber)?.uint64Value ?? 0,
                        totalOut: (item["totalOut"] as? NSNumber)?.uint64Value ?? 0,
                        rateIn: (item["rateIn"] as? NSNumber)?.doubleValue ?? 0,
                        rateOut: (item["rateOut"] as? NSNumber)?.doubleValue ?? 0,
                        peakIn: (item["peakIn"] as? NSNumber)?.doubleValue ?? 0,
                        peakOut: (item["peakOut"] as? NSNumber)?.doubleValue ?? 0,
                        hourly: hourly
                    )
                }
                let rawPolicies = obj["policies"] as? [[String: Any]] ?? []
                let policies: [PolicyTrafficStat] = rawPolicies.map { item in
                    let hourlyNums = item["hourly"] as? [NSNumber] ?? []
                    var hourly = hourlyNums.prefix(24).map(\.uint64Value)
                    if hourly.count < 24 {
                        hourly.append(contentsOf: repeatElement(UInt64(0), count: 24 - hourly.count))
                    }
                    return PolicyTrafficStat(
                        name: item["name"] as? String ?? "",
                        totalIn: (item["totalIn"] as? NSNumber)?.uint64Value ?? 0,
                        totalOut: (item["totalOut"] as? NSNumber)?.uint64Value ?? 0,
                        rateIn: (item["rateIn"] as? NSNumber)?.doubleValue ?? 0,
                        rateOut: (item["rateOut"] as? NSNumber)?.doubleValue ?? 0,
                        peakIn: (item["peakIn"] as? NSNumber)?.doubleValue ?? 0,
                        peakOut: (item["peakOut"] as? NSNumber)?.doubleValue ?? 0,
                        hourly: hourly
                    )
                }
                let stats = LiveTrafficStats(
                    startedAt: startedAt,
                    now: now,
                    currentHour: currentHour,
                    totalIn: (obj["totalIn"] as? NSNumber)?.uint64Value ?? 0,
                    totalOut: (obj["totalOut"] as? NSNumber)?.uint64Value ?? 0,
                    rateIn: (obj["rateIn"] as? NSNumber)?.doubleValue ?? 0,
                    rateOut: (obj["rateOut"] as? NSNumber)?.doubleValue ?? 0,
                    peakIn: (obj["peakIn"] as? NSNumber)?.doubleValue ?? 0,
                    peakOut: (obj["peakOut"] as? NSNumber)?.doubleValue ?? 0,
                    interfaces: interfaces,
                    policies: policies
                )
                cont.resume(returning: stats)
            }
        }
    }

    /// 局域网代理共享接入的客户端设备记录（经 `sendProviderMessage("lan-proxy-clients")` 获取）。
    struct LANProxyClient: Identifiable, Equatable, Sendable {
        var id: String { ip }
        let ip: String
        let firstSeen: Date
        let lastSeen: Date
        let activeConnections: Int
        let totalConnections: Int
        let bytesIn: UInt64
        let bytesOut: UInt64
        let protocols: [String]
        let deviceHint: String?
        let lastUserAgent: String?
        let online: Bool

        var totalBytes: UInt64 { bytesIn &+ bytesOut }
    }

    /// 异步向 NE 拉取通过局域网代理（HTTP/SOCKS5）接入的设备列表。
    static func fetchLANProxyClients() async -> [LANProxyClient] {
        guard let session = await resolveConnectedSession() else { return [] }
        let data: Data? = await withCheckedContinuation { cont in
            sendProviderMessageWithTimeout(session, payload: Data("lan-proxy-clients".utf8)) { data in
                cont.resume(returning: data)
            }
        }
        guard let data else { return [] }
        return await withCheckedContinuation { cont in
            DispatchQueue.global(qos: .utility).async {
                guard let arr = try? JSONSerialization.jsonObject(with: data) as? [[String: Any]] else {
                    cont.resume(returning: [])
                    return
                }
                let clients: [LANProxyClient] = arr.compactMap { item in
                    guard let ip = item["ip"] as? String, !ip.isEmpty else { return nil }
                    let firstTs = (item["firstSeen"] as? NSNumber)?.doubleValue ?? 0
                    let lastTs = (item["lastSeen"] as? NSNumber)?.doubleValue ?? 0
                    return LANProxyClient(
                        ip: ip,
                        firstSeen: Date(timeIntervalSince1970: firstTs),
                        lastSeen: Date(timeIntervalSince1970: lastTs),
                        activeConnections: (item["activeConnections"] as? NSNumber)?.intValue ?? 0,
                        totalConnections: (item["totalConnections"] as? NSNumber)?.intValue ?? 0,
                        bytesIn: (item["bytesIn"] as? NSNumber)?.uint64Value ?? 0,
                        bytesOut: (item["bytesOut"] as? NSNumber)?.uint64Value ?? 0,
                        protocols: item["protocols"] as? [String] ?? [],
                        deviceHint: item["deviceHint"] as? String,
                        lastUserAgent: item["lastUserAgent"] as? String,
                        online: (item["online"] as? NSNumber)?.boolValue ?? false
                    )
                }
                cont.resume(returning: clients)
            }
        }
    }

    /// 清除 NE 内存中已离线的局域网代理设备记录。
    static func clearOfflineLANProxyClients() async {
        guard let session = await resolveConnectedSession() else { return }
        _ = await withCheckedContinuation { (cont: CheckedContinuation<Data?, Never>) in
            sendProviderMessageWithTimeout(session, payload: Data("lan-proxy-clients-clear".utf8)) { data in
                cont.resume(returning: data)
            }
        }
    }

    /// 移除 NE 内存中指定 IP 的局域网代理设备记录。
    static func removeLANProxyClient(ip: String) async {
        guard let session = await resolveConnectedSession() else { return }
        _ = await withCheckedContinuation { (cont: CheckedContinuation<Data?, Never>) in
            sendProviderMessageWithTimeout(session, payload: Data("lan-proxy-client-remove:\(ip)".utf8)) { data in
                cont.resume(returning: data)
            }
        }
    }

    /// 局域网网关（旁路由）接入的客户端设备记录（经 `sendProviderMessage("lan-gateway-clients")` 获取）。
    struct LANGatewayClient: Identifiable, Equatable, Sendable {
        var id: String { ip }
        let ip: String
        let firstSeen: Date
        let lastSeen: Date
        let activeConnections: Int
        let totalConnections: Int
        let bytesIn: UInt64
        let bytesOut: UInt64
        let protocols: [String]
        let online: Bool

        var totalBytes: UInt64 { bytesIn &+ bytesOut }
    }

    /// 异步向 NE 拉取通过局域网网关（旁路由）接入的设备列表。
    static func fetchLANGatewayClients() async -> [LANGatewayClient] {
        guard let session = await resolveConnectedSession() else { return [] }
        let data: Data? = await withCheckedContinuation { cont in
            sendProviderMessageWithTimeout(session, payload: Data("lan-gateway-clients".utf8)) { data in
                cont.resume(returning: data)
            }
        }
        guard let data else { return [] }
        return await withCheckedContinuation { cont in
            DispatchQueue.global(qos: .utility).async {
                guard let arr = try? JSONSerialization.jsonObject(with: data) as? [[String: Any]] else {
                    cont.resume(returning: [])
                    return
                }
                let clients: [LANGatewayClient] = arr.compactMap { item in
                    guard let ip = item["ip"] as? String, !ip.isEmpty else { return nil }
                    let firstTs = (item["firstSeen"] as? NSNumber)?.doubleValue ?? 0
                    let lastTs = (item["lastSeen"] as? NSNumber)?.doubleValue ?? 0
                    return LANGatewayClient(
                        ip: ip,
                        firstSeen: Date(timeIntervalSince1970: firstTs),
                        lastSeen: Date(timeIntervalSince1970: lastTs),
                        activeConnections: (item["activeConnections"] as? NSNumber)?.intValue ?? 0,
                        totalConnections: (item["totalConnections"] as? NSNumber)?.intValue ?? 0,
                        bytesIn: (item["bytesIn"] as? NSNumber)?.uint64Value ?? 0,
                        bytesOut: (item["bytesOut"] as? NSNumber)?.uint64Value ?? 0,
                        protocols: item["protocols"] as? [String] ?? [],
                        online: (item["online"] as? NSNumber)?.boolValue ?? false
                    )
                }
                cont.resume(returning: clients)
            }
        }
    }

    /// 清除 NE 内存中已离线的局域网网关设备记录。
    static func clearOfflineLANGatewayClients() async {
        guard let session = await resolveConnectedSession() else { return }
        _ = await withCheckedContinuation { (cont: CheckedContinuation<Data?, Never>) in
            sendProviderMessageWithTimeout(session, payload: Data("lan-gateway-clients-clear".utf8)) { data in
                cont.resume(returning: data)
            }
        }
    }

    /// 移除 NE 内存中指定 IP 的局域网网关设备记录。
    static func removeLANGatewayClient(ip: String) async {
        guard let session = await resolveConnectedSession() else { return }
        _ = await withCheckedContinuation { (cont: CheckedContinuation<Data?, Never>) in
            sendProviderMessageWithTimeout(session, payload: Data("lan-gateway-client-remove:\(ip)".utf8)) { data in
                cont.resume(returning: data)
            }
        }
    }

    /// 不带引擎名的命令：扩展会广播给所有引擎，取第一个非空回复。
    /// 用于「节点名由用户随便改」的场景（例如 Tailscale 节点叫「测试TS」），
    /// 避免命令前缀写死导致消息被静默丢弃。
    static func broadcast(_ body: String) -> Data {
        Data(body.utf8)
    }
}

/// 本机日志级别偏好（应用级设置，不随配置切换变化；空字符串表示跟随配置中的 loglevel 或使用默认级别）。
enum LogLevelPreference {
    static let key = "flame.app.logLevel"

    /// 规范值：`""`（默认/跟随配置）、`"verbose"`、`"info"`、`"notify"`、`"warning"`、`"error"`。
    static var value: String {
        get {
            let raw = (UserDefaults.standard.string(forKey: key) ?? "")
                .trimmingCharacters(in: .whitespacesAndNewlines)
                .lowercased()
            return ["verbose", "info", "notify", "warning", "error"].contains(raw) ? raw : ""
        }
        set {
            let norm = newValue.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if ["verbose", "info", "notify", "warning", "error"].contains(norm) {
                UserDefaults.standard.set(norm, forKey: key)
            } else {
                UserDefaults.standard.removeObject(forKey: key)
            }
        }
    }
}

/// 一个可被规则引用的节点。
///
/// 节点就是配置档案 `proxies` 里的一项：`sdp` / `wireguard` / `tailscale`
/// 与其它代理类型完全平级，没有额外的「功能开关」。
/// 规则按节点名选出站；扩展按节点建引擎。
