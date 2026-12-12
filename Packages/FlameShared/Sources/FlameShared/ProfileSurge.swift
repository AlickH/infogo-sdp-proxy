import Foundation

/// 配置文件格式：默认 Surge `.conf`（扁平分段），同时完整兼容 Clash/mihomo YAML。
public enum ProfileFormat: Equatable {
    case surge
    case yaml
    /// base64 编码的分享链接列表（`hysteria2://…`、`vless://…` 每行一条）。
    case shareLinks
}

/// 统一配置编解码入口：自动探测 Surge `.conf` 或 Clash/mihomo YAML。
public enum ProfileCodec {
    private static let surgeSectionHeaders: Set<String> = [
        "[general]", "[proxy]", "[proxy group]", "[rule]",
        "[mitm]", "[keystore]", "[url rewrite]", "[header rewrite]", "[host]",
    ]

    /// 自动生成的组名。与 Clash 订阅的习惯一致，便于用户对照。
    private static let generatedSelectGroupName = "Proxy"
    private static let generatedAutoGroupName = "Auto"

    /// 为「只有节点、没有组」的配置生成可用的组。
    ///
    /// 与 Clash 订阅同构：
    /// - `Proxy`（select）：全部节点 + `Auto`，让用户能手动指定出口；
    /// - `Auto`（url-test）：全部节点，按延迟自动选。
    ///
    /// 两个组都按节点顺序列成员。节点很多时（实测 74 个）组表会很长，但
    /// 这正是用户要看的：哪条规则能指到哪些节点，一眼可数。
    private static func generatedGroups(for proxies: [Profile.Proxy]) -> [Profile.ProxyGroup] {
        guard !proxies.isEmpty else { return [] }
        let names = proxies.map(\.name)
        var auto = Profile.ProxyGroup(name: generatedAutoGroupName, type: "url-test")
        auto.proxies = names
        auto.testURL = "http://www.gstatic.com/generate_204"
        auto.interval = 300
        var select = Profile.ProxyGroup(name: generatedSelectGroupName, type: "select")
        select.proxies = names + [generatedAutoGroupName]
        return [select, auto]
    }

    /// base64 订阅里那几条机场信息节点的默认排除规则。
    ///
    /// 用「包含」而不是「开头」：这类节点的名字常带 emoji 前缀
    /// （`🔄建议每日更新订阅`），开头锚定会漏。
    private static let shareLinkJunkFilter =
        "剩余流量|距离下次重置|套餐到期|建议每日更新|有超时请重启"

    /// 订阅标记。本项目的写法是 `#!SUBSCRIBED-CONFIG`。
    ///
    /// 同时认 Surge 的 `#!MANAGED-CONFIG`：机场给的托管配置带着它，导入时
    /// 要能认出来「这是订阅、不能手改」，否则会被当成普通本地配置，之后
    /// 再也不更新。写出去一律用我们自己的名字。
    public static let subscriptionMarkers = ["#!SUBSCRIBED-CONFIG", "#!MANAGED-CONFIG"]

    /// 行首的订阅标记（没有则 nil）。
    public static func subscriptionMarker(in line: String) -> String? {
        subscriptionMarkers.first { line.hasPrefix($0) }
    }

    /// 自动探测文本是否为 Surge `.conf` 格式。
    public static func detectFormat(_ text: String) -> ProfileFormat {
        // base64 分享链接列表按 YAML 之外的第三类处理：它没有分段头也没有
        // YAML 顶层键，靠探测内容形状识别。
        if ShareLinkParser.looksLikeShareLinks(text) { return .shareLinks }
        for rawLine in text.split(whereSeparator: \.isNewline) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            // 订阅标记出现即判 Surge 分段格式。必须排在通用注释跳过之前，
            // 否则会被当注释吃掉。
            if ProfileCodec.subscriptionMarker(in: line) != nil { return .surge }
            if line.isEmpty || line.hasPrefix("#") || line.hasPrefix(";") || line.hasPrefix("//") {
                continue
            }
            let lower = line.lowercased()
            if surgeSectionHeaders.contains(lower)
                || (lower.hasPrefix("[wireguard ") && lower.hasSuffix("]"))
                || (lower.hasPrefix("[openvpn ") && lower.hasSuffix("]"))
                || (lower.hasPrefix("[easytier ") && lower.hasSuffix("]"))
                || (lower.hasPrefix("[zerotier ") && lower.hasSuffix("]"))
                || (lower.hasPrefix("[tailscale ") && lower.hasSuffix("]"))
                || (lower.hasPrefix("[sub-rule ") && lower.hasSuffix("]")) {
                return .surge
            }
            // 首条有效内容是 YAML 顶层块（如 `proxies:` / `rules:`）时直接判为 YAML。
            if lower.hasPrefix("proxies:") || lower.hasPrefix("proxy-groups:")
                || lower.hasPrefix("rules:") || lower.hasPrefix("port:")
                || lower.hasPrefix("mixed-port:") || lower.hasPrefix("dns:") {
                return .yaml
            }
        }
        return .yaml
    }

    /// 自动识别并解析配置文本（Surge `.conf` 或 Clash/mihomo YAML）。
    public static func parse(_ text: String) -> Profile {
        switch detectFormat(text) {
        case .surge:
            return ProfileSurge.parse(text)
        case .yaml:
            return ProfileYAML.parse(text)
        case .shareLinks:
            var profile = Profile()
            // 机场在这类订阅里固定塞「剩余流量 / 距离下次重置 / 套餐到期」
            // 三条假节点，它们同名同参数、不可拨号。Clash 侧靠组的
            // `filter` 挡掉，但 base64 订阅没有组，只能在这里默认排除。
            profile.proxies = Profile.applyFilter(
                ShareLinkParser.parse(text) ?? [],
                filter: Profile.combineFilter(include: "", exclude: Self.shareLinkJunkFilter))
            // 分享链接只给节点。光有节点没有组，规则就没法引用它们——
            // 转换的活儿就是把「一堆节点」变成「能用的配置」，所以这里
            // 补上与 Clash 订阅同构的两个组。
            profile.proxyGroups = Self.generatedGroups(for: profile.proxies)
            // 规则也补：匹配全部走自动选优组，而不是直连。
            profile.rules = profile.proxies.isEmpty
                ? ["MATCH,DIRECT"]
                : ["MATCH,\(Self.generatedAutoGroupName)"]
            return profile
        }
    }

    /// 按指定格式序列化配置（默认 Surge `.conf`）。
    public static func serialize(_ profile: Profile, format: ProfileFormat = .surge) -> String {
        switch format {
        case .surge, .shareLinks:
            // 自有格式就是分段样式：分享链接转过来之后一律按它存，
            // 不再写回 base64——那是订阅的传输形态，不是配置文件格式。
            return ProfileSurge.serialize(profile)
        case .yaml:
            return ProfileYAML.serialize(profile)
        }
    }

    /// 保持与参考文本一致的格式进行序列化（编辑已有配置时避免无端切换用户格式）。
    public static func serialize(_ profile: Profile, matching referenceText: String) -> String {
        let trimmed = referenceText.trimmingCharacters(in: .whitespacesAndNewlines)
        let format: ProfileFormat = trimmed.isEmpty ? .surge : detectFormat(trimmed)
        return serialize(profile, format: format)
    }
}

/// 配置导入：把外部配置（Surge `.conf` / Clash YAML）转成本项目自己的样式。
///
/// 自有样式就是 Surge 的分段语法（`[General]` / `[Proxy]` / `[Proxy Group]` /
/// `[Rule]` …）：它比 YAML 拓扑直观，Loon / Quantumult / Shadowrocket 用户
/// 也熟。转换后保存的就是这一段文本，之后 App 只认这个样式。
///
/// 转换一定是有损的：模型表达不了的内容（例如 Surge 的 `[Ponte]`）会消失。
/// 因此返回 `losses`，由预览界面明确告诉用户丢了什么——静默丢失是最难
/// 自己发现的问题。
public struct ProfileImportResult {
    /// 转换后的文本（自有样式）
    public let text: String
    /// 转换后的模型
    public let profile: Profile
    /// 原文格式
    public let sourceFormat: ProfileFormat
    /// 原文里有、转换后表达不了的内容，逐条说明
    public let losses: [String]

    public var hasLosses: Bool { !losses.isEmpty }
}

public enum ProfileImporter {
    /// 把外部配置文本转成本项目样式。
    ///
    /// - Parameter subscribeURL: 订阅来源地址。非空时首行写
    ///   `#!SUBSCRIBED-CONFIG`，表示这份配置由远端托管。
    /// - Parameter interval: 订阅拉取周期（秒）。
    public static func convert(_ raw: String,
                        subscribeURL: String? = nil,
                        interval: Int = 86400,
                        strict: Bool = false) -> ProfileImportResult {
        let sourceFormat = ProfileCodec.detectFormat(raw)
        var profile = ProfileCodec.parse(raw)

        if let subscribeURL, !subscribeURL.isEmpty {
            profile.managed = Profile.ManagedConfig(url: subscribeURL,
                                                    interval: interval,
                                                    strict: strict)
        }

        // 保留远端声明过的订阅信息（机场的配置自带 `#!SUBSCRIBED-CONFIG`）。

        let text = ProfileCodec.serialize(profile, format: .surge)
        let losses = detectLosses(raw: raw, converted: profile, text: text)
        return ProfileImportResult(text: text, profile: profile,
                                   sourceFormat: sourceFormat, losses: losses)
    }

    /// 找出原文里有、但转换后表达不了的内容。
    ///
    /// 只做「段级」比对：模型之外的段落（`[Ponte]` 这类 Surge 专有段）
    /// 会整段丢失，这是最能说清楚、也最容易验证的一类。段内字段级别的差异
    /// 不在这里猜——猜错的提示比不提示更糟。
    private static func detectLosses(raw: String,
                                     converted profile: Profile,
                                     text: String) -> [String] {
        var losses: [String] = []

        let sourceSections = sections(in: raw)
        let outputSections = Set(sections(in: text).map { $0.lowercased() })
        for section in sourceSections where !outputSections.contains(section.lowercased()) {
            losses.append("整段未保留：\(section)（本项目的配置模型里没有对应内容）")
        }

        if !profile.parseIssues.isEmpty {
            for issue in profile.parseIssues {
                losses.append("解析告警：\(issue)")
            }
        }
        return losses
    }

    /// 抽取文本里所有 `[Section]` 标题，保持出现顺序并去重。
    private static func sections(in text: String) -> [String] {
        var seen = Set<String>()
        var out: [String] = []
        for rawLine in text.split(whereSeparator: \.isNewline) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            guard line.hasPrefix("["), line.hasSuffix("]") else { continue }
            // `[WireGuard X]` 与 `[Sub-Rule X]` 归到以第一个词表达的种类上，
            // 具体名字不参与「是否保留」的判断。
            guard seen.insert(line.lowercased()).inserted else { continue }
            out.append(line)
        }
        return out
    }
}

/// Surge `.conf` 格式解析与序列化器。
///
/// 支持标准 Surge 段落：
/// - `[General]`：`dns-server`、`encrypted-dns-server`、`skip-proxy`
/// - `[Proxy]`：`Name = protocol, host, port, key=value, ...`（含 WireGuard `section-name` 关联）
/// - `[WireGuard <SectionName>]`：私钥、本地 IP、DNS、MTU、多 `peer = (...)`
/// - `[Proxy Group]`：`select` / `url-test` / `fallback` / `smart` / `load-balance` / `persistent`，
///   支持 `policy-path`、`policy-regex-filter`、`include-all-proxies`、`policy-priority`、`prefer-asn`、`tolerance`
/// - `[Rule]`：规则行（兼容 `FINAL` / `MATCH`、`DEST-PORT`、`RULE-SET`、`AND/OR/NOT`）
/// - `[Sub-Rule <Name>]`：rematch 子规则表（无损往返）
/// - `[MITM]`：`enable`、`h2`、`skip-server-cert-verify`、`auto-quic-block`、`hostname`
/// - `[URL Rewrite]`：`<regex> <replacement> <302|307|header|reject>`
public enum ProfileSurge {
    private struct WireGuardSection {
        var privateKey: String = ""
        var selfIP: String = ""
        var selfIPv6: String = ""
        var dnsServers: String = ""
        var mtu: String = ""
        var allowInbound: String = ""
        var reserved: String = ""
        var peers: [[String: String]] = []
    }

    // MARK: - 解析

    private static let vpnSectionTitles: [String: String] = [
        "openvpn": "OpenVPN",
        "easytier": "EasyTier",
        "zerotier": "ZeroTier",
        "tailscale": "Tailscale",
    ]

    private static func vpnSectionTypeAndName(from header: String) -> (type: String, name: String)? {
        let lower = header.lowercased()
        for type in vpnSectionTitles.keys {
            let prefix = "\(type) "
            if lower.hasPrefix(prefix) {
                let name = String(header.dropFirst(prefix.count)).trimmingCharacters(in: .whitespaces)
                if !name.isEmpty { return (type, name) }
            }
        }
        return nil
    }

    public static func parse(_ text: String) -> Profile {
        var profile = Profile()
        var currentSection = ""
        var wgSections: [String: WireGuardSection] = [:]
        var deferredWGProxies: [(index: Int, sectionName: String)] = []
        var vpnSections: [String: [String: String]] = [:]
        var deferredVPNProxies: [(index: Int, type: String, sectionName: String)] = []
        var includeAllGroups: Set<Int> = []
        var includeOtherGroupRefs: [(index: Int, refs: [String])] = []
        var seenSubRules: Set<String> = []
        var explicitGeneralPlatform: Profile.GeneralSettings.PlatformScope? = nil
        var readingMultilineCAP12 = false

        for rawLine in text.split(omittingEmptySubsequences: false, whereSeparator: \.isNewline) {
            let trimmed = rawLine.trimmingCharacters(in: .whitespaces)
            if ProfileCodec.subscriptionMarker(in: trimmed) != nil {
                profile.managed = parseManagedConfig(trimmed)
                continue
            }
            if currentSection.lowercased() == "general",
               let directiveScope = Profile.GeneralSettings.parsePlatformDirective(trimmed) {
                explicitGeneralPlatform = directiveScope
                continue
            }
            if currentSection.lowercased() == "rule", ProfileRule.isDisabledLine(trimmed) {
                let inner = stripInlineComment(ProfileRule.activeRuleLine(trimmed))
                if !inner.isEmpty {
                    profile.rules.append(ProfileRule.setDisabled(true, on: normalizeRuleLine(inner)))
                }
                continue
            }
            if trimmed.isEmpty || trimmed.hasPrefix("#") || trimmed.hasPrefix(";") || trimmed.hasPrefix("//") {
                continue
            }

            if trimmed.hasPrefix("["), trimmed.hasSuffix("]") {
                let inner = String(trimmed.dropFirst().dropLast()).trimmingCharacters(in: .whitespaces)
                currentSection = inner
                explicitGeneralPlatform = nil
                readingMultilineCAP12 = false
                let lower = inner.lowercased()
                if lower == "general" {
                    profile.general.hasGeneralSection = true
                } else if lower == "mitm" {
                    profile.mitm.hasMITMSection = true
                } else if lower.hasPrefix("sub-rule ") {
                    let subName = String(inner.dropFirst("sub-rule ".count))
                        .trimmingCharacters(in: .whitespaces)
                    if !subName.isEmpty {
                        if !seenSubRules.insert(subName).inserted {
                            profile.parseIssues.append("重复的 sub-rules 名称：\(subName)")
                        } else if profile.subRules[subName] == nil {
                            profile.subRules[subName] = []
                        }
                    }
                }
                continue
            }

            let sectionLower = currentSection.lowercased()
            if sectionLower == "general" {
                parseGeneralLine(trimmed, platformScope: explicitGeneralPlatform, into: &profile.general)
            } else if sectionLower == "proxy" {
                if let parsed = parseProxyLine(trimmed) {
                    let idx = profile.proxies.count
                    profile.proxies.append(parsed.proxy)
                    if let secName = parsed.sectionName {
                        if parsed.proxy.type == "wireguard" {
                            deferredWGProxies.append((idx, secName))
                        } else if vpnSectionTitles[parsed.proxy.type] != nil {
                            deferredVPNProxies.append((idx, parsed.proxy.type, secName))
                        }
                    }
                }
            } else if sectionLower.hasPrefix("wireguard ") {
                let secName = String(currentSection.dropFirst("wireguard ".count))
                    .trimmingCharacters(in: .whitespaces)
                if !secName.isEmpty {
                    var sec = wgSections[secName.lowercased()] ?? WireGuardSection()
                    parseWireGuardSectionLine(trimmed, into: &sec)
                    wgSections[secName.lowercased()] = sec
                }
            } else if let vpnSec = vpnSectionTypeAndName(from: currentSection) {
                let key = "\(vpnSec.type)|\(vpnSec.name.lowercased())"
                var fields = vpnSections[key] ?? [:]
                parseVPNSectionLine(trimmed, into: &fields)
                vpnSections[key] = fields
            } else if sectionLower == "proxy group" {
                if let parsed = parseProxyGroupLine(trimmed, providers: &profile.proxyProviders) {
                    let idx = profile.proxyGroups.count
                    profile.proxyGroups.append(parsed.group)
                    if parsed.includeAllProxies {
                        includeAllGroups.insert(idx)
                    }
                    if !parsed.includeOtherGroups.isEmpty {
                        includeOtherGroupRefs.append((idx, parsed.includeOtherGroups))
                    }
                }
            } else if sectionLower == "rule" {
                let cleaned = stripInlineComment(trimmed)
                if !cleaned.isEmpty {
                    profile.rules.append(normalizeRuleLine(cleaned))
                }
            } else if sectionLower.hasPrefix("sub-rule ") {
                let subName = String(currentSection.dropFirst("sub-rule ".count))
                    .trimmingCharacters(in: .whitespaces)
                let cleaned = stripInlineComment(trimmed)
                if !subName.isEmpty, !cleaned.isEmpty {
                    profile.subRules[subName, default: []].append(normalizeRuleLine(cleaned))
                }
            } else if sectionLower == "mitm" {
                if readingMultilineCAP12 && isBase64ContinuationLine(trimmed) {
                    profile.mitm.caP12 += trimmed
                } else {
                    readingMultilineCAP12 = parseMITMLine(trimmed, into: &profile.mitm)
                }
            } else if sectionLower == "keystore" {
                if let item = parseKeystoreLine(trimmed) {
                    if let idx = profile.keystoreItems.firstIndex(where: {
                        $0.name.caseInsensitiveCompare(item.name) == .orderedSame
                    }) {
                        profile.keystoreItems[idx] = item
                    } else {
                        profile.keystoreItems.append(item)
                    }
                }
            } else if sectionLower == "host" {
                if let entry = parseHostLine(trimmed) {
                    if let idx = profile.hosts.firstIndex(where: {
                        $0.host.caseInsensitiveCompare(entry.host) == .orderedSame
                    }) {
                        profile.hosts[idx] = entry
                    } else {
                        profile.hosts.append(entry)
                    }
                }
            } else if sectionLower == "url rewrite" {
                if let rule = parseURLRewriteLine(trimmed) {
                    profile.urlRewrites.append(rule)
                }
            } else if sectionLower == "header rewrite" {
                if let rule = parseHeaderRewriteLine(trimmed) {
                    profile.headerRewrites.append(rule)
                }
            }
        }

        // 将 `[WireGuard <SectionName>]` 段落合并进对应的 `[Proxy]` 节点
        for (idx, secName) in deferredWGProxies {
            guard let sec = wgSections[secName.lowercased()], idx < profile.proxies.count else { continue }
            var p = profile.proxies[idx]
            if !sec.privateKey.isEmpty { p.fields["privateKey"] = sec.privateKey }
            if !sec.selfIP.isEmpty { p.fields["address"] = sec.selfIP }
            if !sec.dnsServers.isEmpty { p.fields["dns"] = sec.dnsServers }
            if !sec.mtu.isEmpty { p.fields["mtu"] = sec.mtu }
            if !sec.allowInbound.isEmpty { p.fields["allow-inbound"] = sec.allowInbound }
            if !sec.reserved.isEmpty { p.fields["reserved"] = sec.reserved }
            if let firstPeer = sec.peers.first {
                if let pk = firstPeer["public-key"], !pk.isEmpty { p.fields["peerPublicKey"] = pk }
                if let ep = firstPeer["endpoint"], !ep.isEmpty { p.fields["endpoint"] = ep }
                if let ips = firstPeer["allowed-ips"], !ips.isEmpty { p.fields["allowedIPs"] = ips }
                if let ka = firstPeer["keepalive"], !ka.isEmpty { p.fields["keepalive"] = ka }
                if let psk = firstPeer["preshared-key"], !psk.isEmpty { p.fields["presharedKey"] = psk }
            }
            if sec.peers.count > 1 {
                p.mapLists["peers"] = sec.peers
            }
            profile.proxies[idx] = p
        }

        // 将 `[OpenVPN/EasyTier/ZeroTier/Tailscale <SectionName>]` 段落合并进对应的 `[Proxy]` 节点
        for (idx, type, secName) in deferredVPNProxies {
            let lookupKey = "\(type)|\(secName.lowercased())"
            guard let secFields = vpnSections[lookupKey], idx < profile.proxies.count else { continue }
            var p = profile.proxies[idx]
            for (k, v) in secFields where p.fields[k] == nil {
                p.fields[k] = v
            }
            profile.proxies[idx] = p
        }

        // 处理 `include-all-proxies = true`
        if !includeAllGroups.isEmpty {
            let allNames = profile.proxies.map(\.name)
            for idx in includeAllGroups where idx < profile.proxyGroups.count {
                var group = profile.proxyGroups[idx]
                let existing = Set(group.proxies)
                for name in allNames where !existing.contains(name) {
                    group.proxies.append(name)
                }
                profile.proxyGroups[idx] = group
            }
        }

        // `include-other-group = "A, B"`：只记录引用关系，成员在运行时按
        // 被引用组展开。就地展开会让「引用组」变成「引用订阅源」，存回去
        // 语义就变了。
        if !includeOtherGroupRefs.isEmpty {
            for (idx, refs) in includeOtherGroupRefs where idx < profile.proxyGroups.count {
                var group = profile.proxyGroups[idx]
                for refName in refs where !group.includeOtherGroups.contains(where: {
                    $0.caseInsensitiveCompare(refName) == .orderedSame
                }) {
                    group.includeOtherGroups.append(refName)
                }
                profile.proxyGroups[idx] = group
            }
        }

        return profile
    }

    // MARK: - 序列化

    public static func serialize(_ profile: Profile) -> String {
        var sections: [String] = []

        // 1. [General]（按平台作用域分组输出，保留跨端配置并兼容标准 Surge / mihomo 解析）
        if profile.general.hasAnyValue {
            let g = profile.general
            var entries: [(key: String, line: String)] = []
            func appendEntry(_ key: String, _ line: String) {
                entries.append((key, line))
            }

            if let logLevel = g.logLevel, !logLevel.isEmpty {
                appendEntry("loglevel", "loglevel = \(logLevel)")
            }
            if !g.dnsServers.isEmpty {
                appendEntry("dns-server", "dns-server = \(g.dnsServers.joined(separator: ", "))")
            }
            if !g.encryptedDNSServers.isEmpty {
                appendEntry("encrypted-dns-server", "encrypted-dns-server = \(g.encryptedDNSServers.joined(separator: ", "))")
            }
            if !g.skipProxy.isEmpty {
                appendEntry("skip-proxy", "skip-proxy = \(g.skipProxy.joined(separator: ", "))")
            }
            if let httpListen = g.httpListen, !httpListen.isEmpty {
                // Surge 的监听串只有 `password@`，没有用户名位，因此只带密码。
                let pass = g.localProxyPassword
                appendEntry("http-listen", "http-listen = \(pass.isEmpty ? "" : "\(pass)@")\(httpListen)")
            }
            if let socks5Listen = g.socks5Listen, !socks5Listen.isEmpty {
                appendEntry("socks5-listen", "socks5-listen = \(socks5Listen)")
            }
            if let allowWiFi = g.allowWiFiAccess {
                appendEntry("allow-wifi-access", "allow-wifi-access = \(allowWiFi ? "true" : "false")")
            }
            if !g.tunExcludedRoutes.isEmpty {
                appendEntry("tun-excluded-routes", "tun-excluded-routes = \(g.tunExcludedRoutes.joined(separator: ", "))")
            }
            if let proxyTestURL = g.proxyTestURL, !proxyTestURL.isEmpty {
                appendEntry("proxy-test-url", "proxy-test-url = \(proxyTestURL)")
            }
            if let internetTestURL = g.internetTestURL, !internetTestURL.isEmpty {
                appendEntry("internet-test-url", "internet-test-url = \(internetTestURL)")
            }
            if let testTimeout = g.testTimeout {
                appendEntry("test-timeout", "test-timeout = \(testTimeout)")
            }
            if let geoipURL = g.geoipMaxmindURL, !geoipURL.isEmpty {
                appendEntry("geoip-maxmind-url", "geoip-maxmind-url = \(geoipURL)")
            }
            if let readEtcHosts = g.readEtcHosts {
                appendEntry("read-etc-hosts", "read-etc-hosts = \(readEtcHosts ? "true" : "false")")
            }
            if let excludeSimple = g.excludeSimpleHostnames {
                appendEntry("exclude-simple-hostnames", "exclude-simple-hostnames = \(excludeSimple ? "true" : "false")")
            }
            if let udpBehaviour = g.udpPolicyNotSupportedBehaviour, !udpBehaviour.isEmpty {
                appendEntry("udp-policy-not-supported-behaviour", "udp-policy-not-supported-behaviour = \(udpBehaviour)")
            }
            if let quicMode = g.blockQUICMode, !quicMode.isEmpty {
                appendEntry("block-quic", "block-quic = \(quicMode)")
            }
            if !g.hijackDNS.isEmpty {
                appendEntry("hijack-dns", "hijack-dns = \(g.hijackDNS.joined(separator: ", "))")
            }
            if let v = g.ipv6 {
                appendEntry("ipv6", "ipv6 = \(v ? "true" : "false")")
            }
            if let v = g.ipv6VIF, !v.isEmpty {
                appendEntry("ipv6-vif", "ipv6-vif = \(v)")
            }
            if let v = g.allowHotspotAccess {
                appendEntry("allow-hotspot-access", "allow-hotspot-access = \(v ? "true" : "false")")
            }
            if let v = g.udpPriority {
                appendEntry("udp-priority", "udp-priority = \(v ? "true" : "false")")
            }
            if let v = g.useLocalHostItemForProxy {
                appendEntry("use-local-host-item-for-proxy", "use-local-host-item-for-proxy = \(v ? "true" : "false")")
            }
            if !g.alwaysRealIP.isEmpty {
                appendEntry("always-real-ip", "always-real-ip = \(g.alwaysRealIP.joined(separator: ", "))")
            }
            if let v = g.wifiAssist {
                appendEntry("wifi-assist", "wifi-assist = \(v ? "true" : "false")")
            }
            if let v = g.allHybrid {
                appendEntry("all-hybrid", "all-hybrid = \(v ? "true" : "false")")
            }
            if !g.forceHTTPEngineHosts.isEmpty {
                appendEntry("force-http-engine-hosts", "force-http-engine-hosts = \(g.forceHTTPEngineHosts.joined(separator: ", "))")
            }
            if !g.rawTCPHosts.isEmpty {
                appendEntry("always-raw-tcp-hosts", "always-raw-tcp-hosts = \(g.rawTCPHosts.joined(separator: ", "))")
            }
            if !g.tunIncludedRoutes.isEmpty {
                appendEntry("tun-included-routes", "tun-included-routes = \(g.tunIncludedRoutes.joined(separator: ", "))")
            }
            if let v = g.showErrorPageForReject {
                appendEntry("show-error-page-for-reject", "show-error-page-for-reject = \(v ? "true" : "false")")
            }
            if let v = g.dnsFallbackSystem {
                appendEntry("dns-fallback-system", "dns-fallback-system = \(v ? "true" : "false")")
            }
            if let v = g.httpAPI, !v.isEmpty {
                appendEntry("http-api", "http-api = \(v)")
            }
            if let v = g.httpAPIWebDashboard {
                appendEntry("http-api-web-dashboard", "http-api-web-dashboard = \(v ? "true" : "false")")
            }
            if let v = g.httpAPITLS {
                appendEntry("http-api-tls", "http-api-tls = \(v ? "true" : "false")")
            }
            if let v = g.proxyTestUDP, !v.isEmpty {
                appendEntry("proxy-test-udp", "proxy-test-udp = \(v)")
            }
            if let v = g.encryptedDNSFollowOutboundMode {
                appendEntry("encrypted-dns-follow-outbound-mode", "encrypted-dns-follow-outbound-mode = \(v ? "true" : "false")")
            }
            if let v = g.tcpConcurrent {
                appendEntry("tcp-concurrent", "tcp-concurrent = \(v ? "true" : "false")")
            }
            if let v = g.unifiedDelay {
                appendEntry("unified-delay", "unified-delay = \(v ? "true" : "false")")
            }
            if let v = g.findProcessMode, !v.isEmpty {
                appendEntry("find-process-mode", "find-process-mode = \(v)")
            }
            if let v = g.keepAliveInterval, v > 0 {
                appendEntry("keep-alive-interval", "keep-alive-interval = \(v)")
            }
            if let v = g.globalClientFingerprint, !v.isEmpty {
                appendEntry("global-client-fingerprint", "global-client-fingerprint = \(v)")
            }
            if let v = g.geodataMode {
                appendEntry("geodata-mode", "geodata-mode = \(v ? "true" : "false")")
            }
            if let v = g.setSystemSocksProxy {
                appendEntry("set-system-socks-proxy", "set-system-socks-proxy = \(v ? "true" : "false")")
            }
            if !g.rawTCPKeywords.isEmpty {
                appendEntry("always-raw-tcp-keywords", "always-raw-tcp-keywords = \(g.rawTCPKeywords.joined(separator: ", "))")
            }
            if let v = g.allowDNSSVCB {
                appendEntry("allow-dns-svcb", "allow-dns-svcb = \(v ? "true" : "false")")
            }
            if let v = g.encryptedDNSSkipCertVerification {
                appendEntry("encrypted-dns-skip-cert-verification", "encrypted-dns-skip-cert-verification = \(v ? "true" : "false")")
            }
            if let v = g.icmpForwarding {
                appendEntry("icmp-forwarding", "icmp-forwarding = \(v ? "true" : "false")")
            }
            if let v = g.interfaceName, !v.isEmpty {
                appendEntry("interface-name", "interface-name = \(v)")
            }
            if let v = g.takeoverMode, !v.isEmpty {
                appendEntry("takeover-mode", "takeover-mode = \(v)")
            }

            let allEntries = entries.filter { g.platformScope(for: $0.key) == .all }
            let macOSEntries = entries.filter { g.platformScope(for: $0.key) == .macOS }
            let iOSEntries = entries.filter { g.platformScope(for: $0.key) == .iOS }

            var lines = ["[General]"]
            if !allEntries.isEmpty {
                let needsExplicitAll = allEntries.contains {
                    Profile.GeneralSettings.defaultPlatformScope(for: $0.key) != .all
                }
                if needsExplicitAll {
                    lines.append(Profile.GeneralSettings.PlatformScope.all.directiveLine)
                }
                lines.append(contentsOf: allEntries.map(\.line))
            }
            if !macOSEntries.isEmpty {
                lines.append(Profile.GeneralSettings.PlatformScope.macOS.directiveLine)
                lines.append(contentsOf: macOSEntries.map(\.line))
            }
            if !iOSEntries.isEmpty {
                lines.append(Profile.GeneralSettings.PlatformScope.iOS.directiveLine)
                lines.append(contentsOf: iOSEntries.map(\.line))
            }
            sections.append(lines.joined(separator: "\n"))
        }

        // 1.5 [Host]
        if !profile.hosts.isEmpty {
            var hostLines = ["[Host]"]
            for entry in profile.hosts {
                hostLines.append("\(entry.host) = \(entry.value)")
            }
            sections.append(hostLines.joined(separator: "\n"))
        }

        // 2. [Proxy] & [WireGuard / OpenVPN / EasyTier / ZeroTier / Tailscale ...]
        var proxyLines = ["[Proxy]"]
        var sectionBlocks: [String] = []
        for p in profile.proxies {
            let typeLower = p.type.lowercased()
            if typeLower == "wireguard" || typeLower == "wg" {
                // 参数齐全才拆出 `[WireGuard …]` 段。节点参数可能来自运行时
                // 配置（ne-config.json）而不在配置文件里，那种情况写一个空段
                // 只会让下次解析读到一张空表——不如只留一行引用。
                if Self.hasWireGuardSectionContent(p) {
                    let secName = p.name
                    proxyLines.append("\(p.name) = wireguard, section-name=\(quoteIfNeeded(secName))")
                    sectionBlocks.append(serializeWireGuardSection(name: secName, proxy: p))
                } else {
                    proxyLines.append("\(p.name) = wireguard")
                }
            } else if let sectionTitle = vpnSectionTitles[typeLower == "ts" ? "tailscale" : (typeLower == "et" ? "easytier" : typeLower)] {
                let canonicalType = typeLower == "ts" ? "tailscale" : (typeLower == "et" ? "easytier" : typeLower)
                if Self.hasVPNSectionContent(p) {
                    let secName = p.name
                    proxyLines.append("\(p.name) = \(canonicalType), section-name=\(quoteIfNeeded(secName))")
                    sectionBlocks.append(serializeVPNSection(title: sectionTitle, name: secName, proxy: p))
                } else {
                    proxyLines.append("\(p.name) = \(canonicalType)")
                }
            } else {
                proxyLines.append(serializeProxyLine(p))
            }
        }
        sections.append(proxyLines.joined(separator: "\n"))
        sections.append(contentsOf: sectionBlocks)

        // 3. [Proxy Group]
        if !profile.proxyGroups.isEmpty {
            var groupLines = ["[Proxy Group]"]
            for g in profile.proxyGroups {
                groupLines.append(contentsOf: serializeProxyGroupLines(
                    g, providers: profile.proxyProviders))
            }
            sections.append(groupLines.joined(separator: "\n"))
        }

        // 4. [Rule]
        //
        // Surge 的规则集直接写在规则行里（`RULE-SET,<url>,策略`），没有
        // 独立的声明段。Clash 的 `rule-providers` 是「名字 → URL」的声明表，
        // 规则里只写名字；转成 Surge 必须把名字换成 URL，否则这一行到了
        // Surge 侧就是个解析不了的名字，规则集整条失效。
        var ruleLines = ["[Rule]"]
        for raw in profile.rules {
            let trimmed = raw.trimmingCharacters(in: .whitespaces)
            guard !trimmed.isEmpty else { continue }
            if ProfileRule.isDisabledLine(trimmed) {
                let inner = ProfileRule.activeRuleLine(trimmed)
                guard !inner.isEmpty else { continue }
                ruleLines.append(ProfileRule.setDisabled(true, on: serializeRuleLine(inner, ruleProviders: profile.ruleProviders)))
            } else {
                ruleLines.append(serializeRuleLine(trimmed, ruleProviders: profile.ruleProviders))
            }
        }
        sections.append(ruleLines.joined(separator: "\n"))

        // 5. [Sub-Rule <name>]
        for name in profile.subRules.keys.sorted() {
            var subLines = ["[Sub-Rule \(name)]"]
            for r in profile.subRules[name] ?? [] {
                subLines.append(r)
            }
            sections.append(subLines.joined(separator: "\n"))
        }

        // 6. [MITM]
        if profile.mitm.hasMITMSection || !profile.mitm.caP12.isEmpty || !profile.mitm.caPassphrase.isEmpty {
            var mitmLines = ["[MITM]"]
            if let enabled = profile.mitm.enabled {
                mitmLines.append("enable = \(enabled ? "true" : "false")")
            }
            if let h2 = profile.mitm.h2 {
                mitmLines.append("h2 = \(h2 ? "true" : "false")")
            }
            if let skip = profile.mitm.skipServerCertVerify {
                mitmLines.append("skip-server-cert-verify = \(skip ? "true" : "false")")
            }
            if let quic = profile.mitm.autoQUICBlock {
                mitmLines.append("auto-quic-block = \(quic ? "true" : "false")")
            }
            if let hosts = profile.mitm.hostnames, !hosts.isEmpty {
                mitmLines.append("hostname = \(hosts.joined(separator: ", "))")
            }
            if !profile.mitm.disabledHostnames.isEmpty {
                mitmLines.append("hostname-disabled = \(profile.mitm.disabledHostnames.joined(separator: ", "))")
            }
            if let tcp = profile.mitm.tcpConnection {
                mitmLines.append("tcp-connection = \(tcp ? "true" : "false")")
            }
            if !profile.mitm.caPassphrase.isEmpty {
                mitmLines.append("ca-passphrase = \(profile.mitm.caPassphrase)")
            }
            if !profile.mitm.caP12.isEmpty {
                mitmLines.append("ca-p12 = \(profile.mitm.caP12)")
            }
            sections.append(mitmLines.joined(separator: "\n"))
        }

        // 6.5 [Keystore]
        if !profile.keystoreItems.isEmpty {
            var ksLines = ["[Keystore]"]
            for item in profile.keystoreItems {
                ksLines.append(serializeKeystoreLine(item))
            }
            sections.append(ksLines.joined(separator: "\n"))
        }

        // 7. [URL Rewrite]
        if !profile.urlRewrites.isEmpty {
            var rwLines = ["[URL Rewrite]"]
            for rw in profile.urlRewrites {
                rwLines.append("\(rw.pattern) \(rw.replacement) \(rw.mode)")
            }
            sections.append(rwLines.joined(separator: "\n"))
        }

        // 8. [Header Rewrite]
        if !profile.headerRewrites.isEmpty {
            var hwLines = ["[Header Rewrite]"]
            for hw in profile.headerRewrites {
                let value = hw.value.isEmpty ? "" : " \"\(hw.value)\""
                hwLines.append("\(hw.direction) \(hw.pattern) \(hw.action) \(hw.headerName)\(value)")
            }
            sections.append(hwLines.joined(separator: "\n"))
        }

        let body = sections.joined(separator: "\n\n") + "\n"
        guard let managed = profile.managed else { return body }
        return managedLine(managed) + "\n\n" + body
    }

    /// `#!SUBSCRIBED-CONFIG <url> interval=<秒> strict=<true|false>`
    private static func managedLine(_ m: Profile.ManagedConfig) -> String {
        var line = "#!SUBSCRIBED-CONFIG \(m.url) interval=\(m.interval)"
        if m.strict { line += " strict=true" }
        return line
    }

    private static func parseManagedConfig(_ line: String) -> Profile.ManagedConfig? {
        guard let marker = ProfileCodec.subscriptionMarker(in: line) else { return nil }
        let rest = line.dropFirst(marker.count)
            .trimmingCharacters(in: .whitespaces)
        guard !rest.isEmpty else { return nil }
        let tokens = rest.split(whereSeparator: { $0 == " " || $0 == "\t" }).map(String.init)
        guard let url = tokens.first, !url.isEmpty else { return nil }
        var managed = Profile.ManagedConfig(url: url)
        for token in tokens.dropFirst() {
            guard let (key, value) = splitKeyValue(token) else { continue }
            switch key.lowercased() {
            case "interval":
                if let n = Int(value.trimmingCharacters(in: .whitespaces)), n > 0 { managed.interval = n }
            case "strict":
                managed.strict = isTrue(value)
            default:
                break
            }
        }
        return managed
    }

    // MARK: - 各段解析实现

    private static func parseGeneralLine(
        _ line: String,
        platformScope: Profile.GeneralSettings.PlatformScope? = nil,
        into general: inout Profile.GeneralSettings
    ) {
        guard let (key, rawValue) = splitKeyValue(line) else { return }
        let inlineScope = extractInlinePlatformDirective(rawValue)
        let effectiveExplicitScope = inlineScope ?? platformScope
        let value = stripInlineComment(rawValue)
        let trimmedUpper = value.trimmingCharacters(in: .whitespaces).uppercased()
        let isInsert = trimmedUpper.hasPrefix("%INSERT%")
        let canonical = Profile.GeneralSettings.canonicalKey(key)

        // 解析阶段始终保留字段原值（避免跨端保存时丢失另一端配置）；
        // 若存在显式 `#!platform=...` 标记，记录到 fieldPlatformScopes 供运行态过滤与序列化使用。
        func recordExplicitPlatformScope(for targetKey: String = canonical) {
            guard let scope = effectiveExplicitScope else { return }
            let norm = Profile.GeneralSettings.canonicalKey(targetKey)
            if scope == Profile.GeneralSettings.defaultPlatformScope(for: norm) {
                general.fieldPlatformScopes.removeValue(forKey: norm)
            } else {
                general.fieldPlatformScopes[norm] = scope
            }
        }

        switch key.lowercased() {
        case "dns-server":
            let items = splitCommaRespectingQuotes(value)
                .map { stripSurgeListPrefix($0) }
                .filter { !$0.isEmpty && $0.lowercased() != "system" }
            var plainItems: [String] = []
            var encItems: [String] = []
            for item in items {
                let lower = item.lowercased()
                if lower.hasPrefix("tls://") || lower.hasPrefix("https://") || lower.hasPrefix("quic://") {
                    encItems.append(item)
                } else {
                    plainItems.append(item)
                }
            }
            mergeUnique(plainItems, into: &general.dnsServers, insertAtFront: isInsert)
            mergeUnique(encItems, into: &general.encryptedDNSServers, insertAtFront: isInsert)
        case "encrypted-dns-server":
            let items = splitCommaRespectingQuotes(value)
                .map { stripSurgeListPrefix($0) }
                .filter { !$0.isEmpty && $0.lowercased() != "off" }
            mergeUnique(items, into: &general.encryptedDNSServers, insertAtFront: isInsert)
        case "skip-proxy":
            let items = splitCommaRespectingQuotes(value)
                .map { stripSurgeListPrefix($0) }
                .filter { !$0.isEmpty }
            mergeUnique(items, into: &general.skipProxy, insertAtFront: isInsert)
        case "http-listen":
            let v = unquote(value).trimmingCharacters(in: .whitespaces)
            let segs = v.split(separator: "@", maxSplits: 1).map(String.init)
            let address = segs.count == 2 ? segs[1] : v
            if segs.count == 2 { general.localProxyPassword = segs[0] }
            if Profile.GeneralSettings.parseListenAddress(address) != nil {
                general.httpListen = address
            }
        case "socks5-listen":
            let v = unquote(value).trimmingCharacters(in: .whitespaces)
            if Profile.GeneralSettings.parseListenAddress(v) != nil {
                general.socks5Listen = v
            }
        case "allow-wifi-access":
            if let b = parseBool(unquote(value)) {
                general.allowWiFiAccess = b
            }
        case "tun-excluded-routes", "bypass-tun":
            mergeSurgeList(value, into: &general.tunExcludedRoutes,
                           filter: Profile.GeneralSettings.isValidIPv4CIDR)
        case "tun-included-routes":
            mergeSurgeList(value, into: &general.tunIncludedRoutes,
                           filter: Profile.GeneralSettings.isValidIPv4CIDR)
        case "proxy-test-url":
            let v = unquote(value).trimmingCharacters(in: .whitespaces)
            if Profile.GeneralSettings.isValidHTTPURL(v) {
                general.proxyTestURL = v
            }
        case "internet-test-url":
            let v = unquote(value).trimmingCharacters(in: .whitespaces)
            if Profile.GeneralSettings.isValidHTTPURL(v) {
                general.internetTestURL = v
            }
        case "test-timeout":
            let v = unquote(value).trimmingCharacters(in: .whitespaces)
            if let n = Int(v), n > 0 {
                general.testTimeout = n
            }
        case "geoip-maxmind-url":
            let v = unquote(value).trimmingCharacters(in: .whitespaces)
            if Profile.GeneralSettings.isValidHTTPURL(v) {
                general.geoipMaxmindURL = v
            }
        case "read-etc-hosts":
            if let b = parseBool(unquote(value)) {
                general.readEtcHosts = b
            }
        case "exclude-simple-hostnames":
            if let b = parseBool(unquote(value)) {
                general.excludeSimpleHostnames = b
            }
        case "udp-policy-not-supported-behaviour":
            if let norm = Profile.GeneralSettings.normalizeUDPNotSupportedBehaviour(unquote(value)) {
                general.udpPolicyNotSupportedBehaviour = norm
            }
        case "block-quic", "udp-block-quic":
            let norm = unquote(value).trimmingCharacters(in: .whitespaces).lowercased()
            if ["per-policy", "all-proxy", "all"].contains(norm) {
                general.blockQUICMode = norm
            }
        case "hijack-dns":
            mergeSurgeList(value, into: &general.hijackDNS,
                           filter: Profile.GeneralSettings.isValidHijackDNSEntry)
        case "loglevel":
            if let norm = Profile.GeneralSettings.normalizeLogLevel(unquote(value)) {
                general.logLevel = norm
            }
        case "ipv6":
            if let b = parseBool(unquote(value)) {
                general.ipv6 = b
            }
        case "ipv6-vif":
            if let norm = Profile.GeneralSettings.normalizeIPv6VIF(unquote(value)) {
                general.ipv6VIF = norm
            }
        case "allow-hotspot-access":
            if let b = parseBool(unquote(value)) {
                general.allowHotspotAccess = b
            }
        case "udp-priority":
            if let b = parseBool(unquote(value)) {
                general.udpPriority = b
            }
        case "use-local-host-item-for-proxy":
            if let b = parseBool(unquote(value)) {
                general.useLocalHostItemForProxy = b
            }
        case "always-real-ip":
            mergeSurgeList(value, into: &general.alwaysRealIP,
                           filter: { !$0.isEmpty })
        case "wifi-assist":
            if let b = parseBool(unquote(value)) {
                general.wifiAssist = b
            }
        case "all-hybrid":
            if let b = parseBool(unquote(value)) {
                general.allHybrid = b
            }
        case "force-http-engine-hosts":
            mergeSurgeList(value, into: &general.forceHTTPEngineHosts,
                           filter: { !$0.isEmpty })
        case "always-raw-tcp-hosts":
            mergeSurgeList(value, into: &general.rawTCPHosts,
                           filter: { !$0.isEmpty })
        case "show-error-page-for-reject":
            if let b = parseBool(unquote(value)) {
                general.showErrorPageForReject = b
            }
        case "dns-fallback-system":
            if let b = parseBool(unquote(value)) {
                general.dnsFallbackSystem = b
            }
        case "http-api":
            let v = unquote(value).trimmingCharacters(in: .whitespaces)
            if !v.isEmpty {
                general.httpAPI = v
            }
        case "http-api-web-dashboard":
            if let b = parseBool(unquote(value)) {
                general.httpAPIWebDashboard = b
            }
        case "http-api-tls":
            if let b = parseBool(unquote(value)) {
                general.httpAPITLS = b
            }
        case "proxy-test-udp":
            let v = unquote(value).trimmingCharacters(in: .whitespaces)
            if Profile.GeneralSettings.parseProxyTestUDP(v) != nil {
                general.proxyTestUDP = v
            }
        case "encrypted-dns-follow-outbound-mode":
            if let b = parseBool(unquote(value)) {
                general.encryptedDNSFollowOutboundMode = b
            }
        case "tcp-concurrent":
            if let b = parseBool(unquote(value)) {
                general.tcpConcurrent = b
            }
        case "unified-delay":
            if let b = parseBool(unquote(value)) {
                general.unifiedDelay = b
            }
        case "find-process-mode":
            let v = unquote(value).trimmingCharacters(in: .whitespaces).lowercased()
            if ["strict", "always", "off"].contains(v) {
                general.findProcessMode = v
            }
        case "keep-alive-interval":
            let v = unquote(value).trimmingCharacters(in: .whitespaces)
            if let n = Int(v), n > 0 {
                general.keepAliveInterval = n
            }
        case "global-client-fingerprint":
            let v = unquote(value).trimmingCharacters(in: .whitespaces).lowercased()
            if ["chrome", "firefox", "safari", "ios", "android", "edge", "random", "none"].contains(v) {
                general.globalClientFingerprint = v
            }
        case "geodata-mode":
            if let b = parseBool(unquote(value)) {
                general.geodataMode = b
            }
        case "set-system-socks-proxy":
            if let b = parseBool(unquote(value)) {
                general.setSystemSocksProxy = b
            }
        case "always-raw-tcp-keywords":
            mergeSurgeList(value, into: &general.rawTCPKeywords,
                           filter: { !$0.isEmpty })
        case "allow-dns-svcb":
            if let b = parseBool(unquote(value)) {
                general.allowDNSSVCB = b
            }
        case "encrypted-dns-skip-cert-verification":
            if let b = parseBool(unquote(value)) {
                general.encryptedDNSSkipCertVerification = b
            }
        case "icmp-forwarding":
            if let b = parseBool(unquote(value)) {
                general.icmpForwarding = b
            }
        case "interface-name":
            let v = unquote(value).trimmingCharacters(in: .whitespaces)
            if !v.isEmpty {
                general.interfaceName = v
                recordExplicitPlatformScope()
            }
        case "takeover-mode":
            let v = unquote(value).trimmingCharacters(in: .whitespaces).lowercased()
            switch v {
            case "full", "tun":
                general.takeoverMode = TakeoverMode.full.rawValue
            case "proxyfirst", "proxy-first", "proxy_first", "proxy":
                general.takeoverMode = TakeoverMode.proxyFirst.rawValue
            case "standard", "non-default", "nondefault":
                general.takeoverMode = TakeoverMode.standard.rawValue
            default:
                return
            }
        case "compatibility-mode":
            // 兼容 Surge 的 compatibility-mode（0–5）：仅在未显式声明 takeover-mode 时映射。
            // 0（Auto，5.8+ 同 3）/ 3（VIF Only）/ 5（VIF Only 多路由）-> full（TUN 模式）
            // 1（Proxy + VIF）/ 2（Proxy Only，近似）/ 4（Proxy + VIF via VIF addr）-> proxyFirst（系统代理优先）
            guard general.takeoverMode == nil else { return }
            let v = unquote(value).trimmingCharacters(in: .whitespaces)
            switch Int(v) {
            case 0, 3, 5:
                general.takeoverMode = TakeoverMode.full.rawValue
            case 1, 2, 4:
                general.takeoverMode = TakeoverMode.proxyFirst.rawValue
            default:
                return
            }
            recordExplicitPlatformScope(for: "takeover-mode")
            return
        default:
            return
        }
        recordExplicitPlatformScope()
    }

    private static func parseHostLine(_ line: String) -> Profile.HostEntry? {
        guard let (rawHost, rawVal) = splitKeyValue(line) else { return nil }
        let host = unquote(rawHost).trimmingCharacters(in: .whitespaces)
        let val = unquote(stripInlineComment(rawVal)).trimmingCharacters(in: .whitespaces)
        guard !host.isEmpty, !val.isEmpty else { return nil }
        return Profile.HostEntry(host: host, value: val)
    }

    private static func mergeSurgeList(_ rawValue: String, into list: inout [String],
                                       filter: (String) -> Bool = { _ in true }) {
        let isInsert = rawValue.trimmingCharacters(in: .whitespaces).uppercased().hasPrefix("%INSERT%")
        let items = splitCommaRespectingQuotes(rawValue)
            .map { stripSurgeListPrefix($0) }
            .filter { !$0.isEmpty && filter($0) }
        mergeUnique(items, into: &list, insertAtFront: isInsert)
    }

    private static func mergeUnique(_ items: [String], into list: inout [String], insertAtFront: Bool) {
        if insertAtFront {
            var inserted: [String] = []
            for item in items where !list.contains(item) && !inserted.contains(item) {
                inserted.append(item)
            }
            if !inserted.isEmpty {
                list.insert(contentsOf: inserted, at: 0)
            }
        } else {
            for item in items where !list.contains(item) {
                list.append(item)
            }
        }
    }

    /// 解析单行 Surge `[Proxy]` 节点定义（用于节点快速导入）。
    public static func parseSingleProxyLine(_ line: String) -> Profile.Proxy? {
        parseProxyLine(line)?.proxy
    }

    private static func parseProxyLine(_ line: String) -> (proxy: Profile.Proxy, sectionName: String?)? {
        guard let (rawName, rawRHS) = splitKeyValue(line) else { return nil }
        let name = rawName.trimmingCharacters(in: .whitespaces)
        guard !name.isEmpty else { return nil }
        let rhs = stripInlineComment(rawRHS)
        let tokens = splitCommaRespectingQuotes(rhs)
        guard let first = tokens.first, !first.isEmpty else { return nil }

        let rawType = unquote(first).lowercased()
        // Surge 内置策略别名不作为节点对象
        if rawType == "direct" || rawType == "reject" || rawType == "reject-tinygif"
            || rawType == "reject-drop" || rawType == "reject-no-drop" {
            return nil
        }

        let normalizedType: String
        switch rawType {
        case "shadowsocks", "custom": normalizedType = "ss"
        case "wg": normalizedType = "wireguard"
        case "ts": normalizedType = "tailscale"
        case "et": normalizedType = "easytier"
        default: normalizedType = rawType
        }

        var fields: [String: String] = [:]
        var maps: [String: [String: String]] = [:]
        var positional: [String] = []
        var sectionName: String?

        for token in tokens.dropFirst() {
            if let (k, v) = splitKeyValue(token) {
                let key = k.lowercased()
                let val = unquote(v)
                switch key {
                case "section-name":
                    sectionName = val
                case "encrypt-method":
                    fields["cipher"] = val
                case "udp-relay":
                    fields["udp"] = val
                case "ws":
                    if isTrue(val) { fields["network"] = "ws" }
                case "ws-headers":
                    // Surge 写法: `ws-headers=Host:a.com|X-Foo:bar`
                    for pair in val.split(separator: "|") {
                        if let colon = pair.firstIndex(of: ":") {
                            let hk = pair[..<colon].trimmingCharacters(in: .whitespaces)
                            let hv = pair[pair.index(after: colon)...].trimmingCharacters(in: .whitespaces)
                            if !hk.isEmpty {
                                maps["ws-opts", default: [:]]["headers.\(hk)"] = hv
                            }
                        }
                    }
                case "ws-path":
                    fields["ws-path"] = val
                    maps["ws-opts", default: [:]]["path"] = val
                case "vmess-aead":
                    if isTrue(val) { fields["alterId"] = "0" }
                case "reality-public-key", "reality-pbk":
                    maps["reality-opts", default: [:]]["public-key"] = val
                case "reality-short-id", "reality-sid":
                    maps["reality-opts", default: [:]]["short-id"] = val
                case "server-cert-fingerprint-sha256":
                    fields["fingerprint"] = val
                default:
                    // 支持 `map.subkey = val`（例如 `reality-opts.public-key = xxx`、`headers.X-Custom = xxx`）
                    if let dot = k.firstIndex(of: ".") {
                        let mapName = String(k[..<dot]).lowercased()
                        let rawSubKey = String(k[k.index(after: dot)...])
                        if mapName.hasSuffix("-opts") || mapName == "ws-opts"
                            || mapName == "grpc-opts" || mapName == "reality-opts"
                            || mapName == "headers" {
                            maps[mapName, default: [:]][rawSubKey] = val
                            continue
                        }
                    }
                    fields[k] = val
                }
            } else {
                positional.append(unquote(token))
            }
        }

        // 位置参数映射：大多数协议为 `type, server, port`；http/https/socks5 支持 `type, server, port, user, pass`
        if normalizedType != "wireguard" && normalizedType != "tailscale"
            && normalizedType != "sdp" && normalizedType != "zerotier"
            && normalizedType != "easytier" && normalizedType != "rematch" {
            if positional.count >= 1, fields["server"] == nil {
                fields["server"] = positional[0]
            }
            if positional.count >= 2, fields["port"] == nil {
                fields["port"] = positional[1]
            }
            if ["http", "https", "socks5", "socks5-tls"].contains(normalizedType) {
                if positional.count >= 3, fields["username"] == nil {
                    fields["username"] = positional[2]
                }
                if positional.count >= 4, fields["password"] == nil {
                    fields["password"] = positional[3]
                }
            }
        }

        // Surge 的 VMess / VLESS 把 UUID 写在 `username = <uuid>`
        if (normalizedType == "vmess" || normalizedType == "vless"),
           fields["uuid"] == nil,
           let u = fields.removeValue(forKey: "username") {
            fields["uuid"] = u
        }

        return (Profile.Proxy(name: name, type: normalizedType, fields: fields, maps: maps), sectionName)
    }

    private static func parseVPNSectionLine(_ line: String, into fields: inout [String: String]) {
        guard let (k, rawV) = splitKeyValue(line) else { return }
        let key = k.trimmingCharacters(in: .whitespaces)
        let val = unquote(stripInlineComment(rawV))
        if !key.isEmpty, !val.isEmpty {
            fields[key] = val
        }
    }

    private static func parseWireGuardSectionLine(_ line: String, into sec: inout WireGuardSection) {
        guard let (k, rawV) = splitKeyValue(line) else { return }
        let key = k.lowercased()
        let val = unquote(stripInlineComment(rawV))
        switch key {
        case "private-key":
            sec.privateKey = val
        case "self-ip":
            sec.selfIP = val
        case "self-ip-v6":
            sec.selfIPv6 = val
        case "dns-server":
            sec.dnsServers = val
        case "mtu":
            sec.mtu = val
        case "allow-inbound", "allowinbound":
            sec.allowInbound = val
        case "reserved":
            sec.reserved = val
        case "peer":
            var inner = val.trimmingCharacters(in: .whitespaces)
            if inner.hasPrefix("("), inner.hasSuffix(")") {
                inner = String(inner.dropFirst().dropLast())
            }
            var peer: [String: String] = [:]
            for item in splitCommaRespectingQuotes(inner) {
                if let (pk, pv) = splitKeyValue(item) {
                    peer[pk.lowercased()] = unquote(pv)
                }
            }
            if !peer.isEmpty {
                sec.peers.append(peer)
            }
        default:
            break
        }
    }

    private static func parseProxyGroupLine(
        _ line: String,
        providers: inout [String: Profile.ProxyProvider]
    ) -> (group: Profile.ProxyGroup, includeAllProxies: Bool, includeOtherGroups: [String])? {
        guard let (rawName, rawRHS) = splitKeyValue(line) else { return nil }
        let name = rawName.trimmingCharacters(in: .whitespaces)
        guard !name.isEmpty else { return nil }
        let rhs = stripInlineComment(rawRHS)
        let tokens = splitCommaRespectingQuotes(rhs)
        guard let first = tokens.first, !first.isEmpty else { return nil }

        let rawType = unquote(first).lowercased()
        let groupType: String
        switch rawType {
        case "select", "url-test", "fallback", "smart", "load-balance", "persistent":
            groupType = rawType
        default:
            groupType = "select"
        }

        var group = Profile.ProxyGroup(name: name, type: groupType)
        var policyPath = ""
        var updateInterval = 3600
        var includeAll = false
        var excludeFilter = ""
        var overridePrefix = ""
        var overrideSuffix = ""
        var overrideUDP: Bool? = nil
        var overrideBlockQUIC: Bool? = nil
        var overrideDialerProxy = ""
        var includeOtherGroups: [String] = []

        for token in tokens.dropFirst() {
            if let (k, v) = splitKeyValue(token) {
                let key = k.lowercased()
                let val = unquote(v)
                switch key {
                case "url":
                    group.testURL = val
                case "interval":
                    if let n = Int(val), n > 0 {
                        group.interval = n
                        group.hasExplicitInterval = true
                    }
                case "timeout":
                    if let n = Int(val), n > 0 {
                        group.timeout = n
                        group.hasExplicitTimeout = true
                    }
                case "tolerance":
                    if let n = Int(val), n >= 0 { group.tolerance = n }
                case "policy-path":
                    policyPath = val
                case "update-interval":
                    if let n = Int(val), n > 0 { updateInterval = n }
                case "policy-regex-filter", "filter":
                    group.filter = val
                case "exclude-filter":
                    excludeFilter = val
                case "policy-priority":
                    group.policyPriority = val
                case "prefer-asn":
                    group.preferASN = isTrue(val)
                case "underlying-proxy":
                    group.underlyingProxy = val
                case "dialer-proxy":
                    group.dialerProxy = val
                case "include-all-proxies":
                    includeAll = isTrue(val)
                    group.includeAllProxies = includeAll
                case "hidden":
                    group.hidden = isTrue(val)
                case "no-alert":
                    group.noAlert = isTrue(val)
                case "category", "section":
                    group.category = val
                case "strategy":
                    group.strategy = val.lowercased()
                case "expected-status":
                    group.expectedStatus = val
                case "max-failed-times":
                    if let n = Int(val), n >= 0 { group.maxFailedTimes = n }
                case "lazy":
                    group.lazy = isTrue(val)
                case "icon":
                    group.icon = val
                case "override-prefix":
                    overridePrefix = val
                case "override-suffix":
                    overrideSuffix = val
                case "override-udp":
                    overrideUDP = isTrue(val)
                case "override-block-quic":
                    overrideBlockQUIC = isTrue(val)
                case "override-dialer-proxy":
                    overrideDialerProxy = val
                case "include-other-group":
                    for g in val.split(separator: ",").map({ unquote(String($0).trimmingCharacters(in: .whitespaces)) }) where !g.isEmpty {
                        includeOtherGroups.append(g)
                    }
                case "use":
                    for p in val.split(separator: "|").map({ $0.trimmingCharacters(in: .whitespaces) }) where !p.isEmpty {
                        group.use.append(p)
                    }
                default:
                    break
                }
            } else {
                let member = unquote(token)
                if !member.isEmpty {
                    group.proxies.append(member)
                }
            }
        }

        group.filter = Profile.combineFilter(include: group.filter, exclude: excludeFilter)

        if !policyPath.isEmpty {
            // provider 名取组名：一个 `policy-path` 就是一个订阅源挂在某个组上，
            // 两者本来就是一对一。之前加 `surge-` 前缀，序列化多 provider 时
            // 会叠成 `surge-PROXY · kuiben`，既难读又和订阅名对不上。
            var providerKey = name
            var n = 1
            while providers[providerKey] != nil {
                n += 1
                providerKey = "\(name) (\(n))"
            }
            providers[providerKey] = Profile.ProxyProvider(
                name: providerKey,
                url: policyPath,
                filter: group.filter,
                interval: updateInterval,
                overridePrefix: overridePrefix,
                overrideSuffix: overrideSuffix,
                overrideUDP: overrideUDP,
                overrideBlockQUIC: overrideBlockQUIC,
                overrideDialerProxy: overrideDialerProxy)
            if !group.use.contains(providerKey) {
                group.use.append(providerKey)
            }
        }

        return (group, includeAll, includeOtherGroups)
    }

    /// 解析 `[Keystore]` 单行：`name = type=..., value-base64=..., passphrase="...", note="..."`
    /// 同时兼容旧版明文/转义 `value="..."` 以及 `mitm-ca` 直接存储的 PKCS#12 Base64（`value=...`）。
    private static func parseKeystoreLine(_ line: String) -> KeystoreItem? {
        guard let (rawName, rawRHS) = splitKeyValue(line) else { return nil }
        let name = rawName.trimmingCharacters(in: .whitespaces)
        guard !name.isEmpty else { return nil }
        let rhs = stripInlineComment(rawRHS)
        let tokens = splitCommaRespectingQuotes(rhs)
        var kind: KeystoreKind = .secret
        var value = ""
        var passphrase = ""
        var note = ""
        for token in tokens {
            guard let (k, v) = splitKeyValue(token) else { continue }
            let val = unquote(v)
            switch k.lowercased() {
            case "type", "kind":
                kind = KeystoreKind(rawValue: val.lowercased()) ?? .secret
            case "value-base64", "data-base64", "base64":
                let compact = val.components(separatedBy: .whitespacesAndNewlines).joined()
                if let decoded = Data(base64Encoded: compact),
                   let text = String(data: decoded, encoding: .utf8) {
                    value = text
                }
            case "value", "data", "content":
                value = val
            case "passphrase", "password":
                passphrase = val
            case "note", "comment":
                note = val
            default:
                break
            }
        }
        guard !value.isEmpty else { return nil }
        return KeystoreItem(
            name: name,
            kind: kind,
            storage: .profile,
            value: value,
            passphrase: passphrase,
            note: note
        )
    }

    private static func serializeKeystoreLine(_ item: KeystoreItem) -> String {
        var parts = [
            "type=\(item.kind.rawValue)",
        ]
        if item.kind == .mitmCA {
            // MITM CA (PKCS#12) 本身已是 Base64，与 [MITM] ca-p12 一致，避免二次编码。
            let compact = item.value.components(separatedBy: .whitespacesAndNewlines).joined()
            parts.append("value=\(compact)")
        } else {
            let encoded = Data(item.value.utf8).base64EncodedString()
            parts.append("value-base64=\(encoded)")
        }
        if !item.passphrase.isEmpty {
            parts.append("passphrase=\(quoteIfNeeded(item.passphrase))")
        }
        if !item.note.isEmpty {
            parts.append("note=\(quoteIfNeeded(item.note))")
        }
        return "\(item.name) = \(parts.joined(separator: ", "))"
    }

    /// 解析 `[MITM]` 单行配置；若该行为 `ca-p12 = ...` 则返回 `true`，提示后续行可能为多行 Base64 续行。
    @discardableResult
    private static func parseMITMLine(_ line: String, into mitm: inout Profile.MITMProfileSettings) -> Bool {
        guard let (k, rawV) = splitKeyValue(line) else { return false }
        let val = stripInlineComment(rawV)
        switch k.lowercased() {
        case "enable", "enabled":
            mitm.enabled = isTrue(val)
        case "h2":
            mitm.h2 = isTrue(val)
        case "skip-server-cert-verify":
            mitm.skipServerCertVerify = isTrue(val)
        case "auto-quic-block":
            mitm.autoQUICBlock = isTrue(val)
        case "hostname":
            let items = splitCommaRespectingQuotes(val)
                .map { stripSurgeListPrefix($0) }
                .filter { !$0.isEmpty }
            if mitm.hostnames == nil {
                mitm.hostnames = items
            } else {
                for item in items where !(mitm.hostnames?.contains(item) ?? false) {
                    mitm.hostnames?.append(item)
                }
            }
        case "hostname-disabled":
            mitm.disabledHostnames = splitCommaRespectingQuotes(val)
                .map { stripSurgeListPrefix($0) }
                .filter { !$0.isEmpty }
        case "tcp-connection":
            mitm.tcpConnection = isTrue(val)
        case "ca-passphrase":
            mitm.caPassphrase = unquote(val)
        case "ca-p12":
            mitm.caP12 = unquote(val).filter { !$0.isWhitespace && !$0.isNewline }
            return true
        default:
            break
        }
        return false
    }

    /// 判断 `[MITM]` 中紧跟 `ca-p12 =` 之后的行是否为 Base64 续行。
    private static func isBase64ContinuationLine(_ line: String) -> Bool {
        let s = line.trimmingCharacters(in: .whitespaces)
        guard !s.isEmpty else { return false }
        if let eq = s.firstIndex(of: "=") {
            if !s[eq...].allSatisfy({ $0 == "=" }) {
                return false
            }
        }
        return s.unicodeScalars.allSatisfy { sc in
            (sc.value >= 65 && sc.value <= 90)
                || (sc.value >= 97 && sc.value <= 122)
                || (sc.value >= 48 && sc.value <= 57)
                || sc == "+" || sc == "/" || sc == "="
        }
    }

    /// `[Header Rewrite]`：`http-request <regex> header-replace Name "value"`。
    ///
    /// 动作与头名之间的值可能带空格、也可能用引号包住，因此按「前两段
    /// 固定、动作固定、头名固定，剩下整段算值」来切，不按空格全切。
    private static func parseHeaderRewriteLine(_ line: String) -> Profile.HeaderRewriteRule? {
        let cleaned = stripInlineComment(line)
        let tokens = cleaned.split(whereSeparator: { $0 == " " || $0 == "\t" })
            .map(String.init)
        guard tokens.count >= 4 else { return nil }
        let direction = tokens[0].lowercased()
        guard direction == "http-request" || direction == "http-response" else { return nil }
        let pattern = tokens[1]
        let action = tokens[2].lowercased()
        let headerName = tokens[3]
        let rest = tokens.dropFirst(4).joined(separator: " ")
        return Profile.HeaderRewriteRule(direction: direction,
                                         pattern: pattern,
                                         action: action,
                                         headerName: headerName,
                                         value: unquote(rest.trimmingCharacters(in: .whitespaces)))
    }

    private static func parseURLRewriteLine(_ line: String) -> Profile.URLRewriteRule? {
        let cleaned = stripInlineComment(line)
        let parts = cleaned.split(whereSeparator: { $0 == " " || $0 == "\t" }).map(String.init)
        guard parts.count >= 2 else { return nil }
        if parts.count == 2 && parts[1].lowercased() == "reject" {
            return Profile.URLRewriteRule(pattern: parts[0], replacement: "", mode: "reject")
        }
        guard parts.count >= 3 else { return nil }
        return Profile.URLRewriteRule(pattern: parts[0], replacement: parts[1], mode: parts[2].lowercased())
    }

    // MARK: - 各段序列化实现

    private static func serializeProxyLine(_ p: Profile.Proxy) -> String {
        var parts: [String] = [p.type]
        var remaining = p.fields
        let typeLower = p.type.lowercased()
        if typeLower == "sdp" {
            for runtimeKey in ["routes", "excludeRoutes", "gateways", "mtu", "token", "rules", "directDomains"] {
                remaining.removeValue(forKey: runtimeKey)
            }
        }

        if let server = remaining.removeValue(forKey: "server"), !server.isEmpty {
            parts.append(server)
            if let port = remaining.removeValue(forKey: "port"), !port.isEmpty {
                parts.append(port)
            }
        }
        if typeLower == "ss", let cipher = remaining.removeValue(forKey: "cipher"), !cipher.isEmpty {
            parts.append("encrypt-method=\(quoteIfNeeded(cipher))")
        }
        if (typeLower == "vmess" || typeLower == "vless"),
           let uuid = remaining.removeValue(forKey: "uuid"), !uuid.isEmpty {
            parts.append("username=\(quoteIfNeeded(uuid))")
        }
        for key in remaining.keys.sorted() {
            guard let val = remaining[key], !val.isEmpty else { continue }
            if key == "udp" {
                parts.append("udp-relay=\(val)")
            } else if key == "network", val.lowercased() == "ws" {
                parts.append("ws=true")
            } else {
                parts.append("\(key)=\(quoteIfNeeded(val))")
            }
        }
        for mapName in p.maps.keys.sorted() {
            guard let map = p.maps[mapName] else { continue }
            if mapName == "ws-opts" {
                if let path = map["path"], !path.isEmpty, p.fields["ws-path"] == nil {
                    parts.append("ws-path=\(quoteIfNeeded(path))")
                }
                let headers = map.keys.sorted().filter { $0.hasPrefix("headers.") }
                    .compactMap { k -> String? in
                        guard let v = map[k], !v.isEmpty else { return nil }
                        return "\(k.dropFirst("headers.".count)):\(v)"
                    }
                if !headers.isEmpty {
                    parts.append("ws-headers=\(quoteIfNeeded(headers.joined(separator: "|")))")
                }
            } else {
                for subKey in map.keys.sorted() {
                    guard let v = map[subKey], !v.isEmpty else { continue }
                    parts.append("\(mapName).\(subKey)=\(quoteIfNeeded(v))")
                }
            }
        }
        return "\(p.name) = \(parts.joined(separator: ", "))"
    }

    /// 单条规则的序列化：`MATCH` → `FINAL`，并把规则集名字换成 URL。
    private static func serializeRuleLine(_ line: String,
                                          ruleProviders: [String: RuleProvider]) -> String {
        let parts = line.split(separator: ",", omittingEmptySubsequences: false)
            .map { $0.trimmingCharacters(in: .whitespaces) }
        if let first = parts.first, first.uppercased() == "MATCH" {
            return "FINAL," + parts.dropFirst().joined(separator: ",")
        }
        guard parts.count >= 2, parts[0].uppercased() == "RULE-SET" else { return line }
        // 第二段已经是 URL 就照原样；是名字则查声明表换成 URL。
        let target = parts[1]
        if target.contains("://") { return line }
        guard let provider = ruleProviders[target],
              !provider.url.isEmpty else { return line }
        var rebuilt = [parts[0], provider.url]
        rebuilt.append(contentsOf: parts.dropFirst(2))
        return rebuilt.joined(separator: ",")
    }

    /// 该 WireGuard 节点是否有可写入 `[WireGuard …]` 段的字段。
    private static func hasWireGuardSectionContent(_ p: Profile.Proxy) -> Bool {
        !p.fields.isEmpty || !p.mapLists.isEmpty
    }

    private static func hasVPNSectionContent(_ p: Profile.Proxy) -> Bool {
        p.fields.values.contains { !$0.isEmpty }
    }

    private static func serializeVPNSection(title: String, name: String, proxy p: Profile.Proxy) -> String {
        var lines = ["[\(title) \(name)]"]
        for key in p.fields.keys.sorted() {
            guard let val = p.fields[key], !val.isEmpty else { continue }
            lines.append("\(key) = \(quoteIfNeeded(val))")
        }
        return lines.joined(separator: "\n")
    }

    private static func serializeWireGuardSection(name: String, proxy p: Profile.Proxy) -> String {
        var lines = ["[WireGuard \(name)]"]
        if let pk = p.fields["privateKey"], !pk.isEmpty {
            lines.append("private-key = \(pk)")
        }
        if let addr = p.fields["address"], !addr.isEmpty {
            lines.append("self-ip = \(addr)")
        }
        if let dns = p.fields["dns"], !dns.isEmpty {
            lines.append("dns-server = \(dns)")
        }
        if let mtu = p.fields["mtu"], !mtu.isEmpty {
            lines.append("mtu = \(mtu)")
        }
        if let allowInbound = p.fields["allow-inbound"] ?? p.fields["allowInbound"], !allowInbound.isEmpty {
            lines.append("allow-inbound = \(allowInbound)")
        }
        if let reserved = p.fields["reserved"], !reserved.isEmpty {
            lines.append("reserved = \(reserved)")
        }
        if let peers = p.mapLists["peers"], !peers.isEmpty {
            for peer in peers {
                var items: [String] = []
                for k in peer.keys.sorted() {
                    guard let v = peer[k], !v.isEmpty else { continue }
                    items.append("\(k) = \(quoteIfNeeded(v))")
                }
                if !items.isEmpty {
                    lines.append("peer = (\(items.joined(separator: ", ")))")
                }
            }
        } else if let pub = p.fields["peerPublicKey"], !pub.isEmpty {
            var items = ["public-key = \(pub)"]
            if let ips = p.fields["allowedIPs"], !ips.isEmpty {
                items.append("allowed-ips = \(quoteIfNeeded(ips))")
            }
            if let ep = p.fields["endpoint"], !ep.isEmpty {
                items.append("endpoint = \(ep)")
            }
            if let ka = p.fields["keepalive"], !ka.isEmpty {
                items.append("keepalive = \(ka)")
            }
            if let psk = p.fields["presharedKey"], !psk.isEmpty {
                items.append("preshared-key = \(psk)")
            }
            lines.append("peer = (\(items.joined(separator: ", ")))")
        }
        return lines.joined(separator: "\n")
    }

    /// 一个组可能引用多个订阅源（Clash 的 `use: [a, b]`）。Surge 的一个组
    /// 只能带一个 `policy-path`，因此拆成「每个订阅源一个子组 + 主组引用
    /// 这些子组」——这是 Surge 侧唯一能表达「汇聚多个订阅」的形式。
    ///
    /// 子组名用 `组名 · 订阅名`：避免与用户自己的组撞名，也能一眼看出从哪来。
    private static func serializeProxyGroupLines(
        _ g: Profile.ProxyGroup,
        providers: [String: Profile.ProxyProvider]
    ) -> [String] {
        guard g.use.count > 1 else {
            return [serializeProxyGroupLine(g, providers: providers)]
        }
        var lines: [String] = []
        var childNames: [String] = []
        for providerName in g.use {
            guard providers[providerName] != nil else { continue }
            let childName = "\(g.name) · \(providerName)"
            var child = Profile.ProxyGroup(name: childName, type: g.type)
            child.use = [providerName]
            child.filter = g.filter
            child.testURL = g.testURL
            child.interval = g.interval
            child.hasExplicitInterval = g.hasExplicitInterval
            child.timeout = g.timeout
            child.hasExplicitTimeout = g.hasExplicitTimeout
            lines.append(serializeProxyGroupLine(child, providers: providers))
            childNames.append(childName)
        }
        guard !childNames.isEmpty else {
            return [serializeProxyGroupLine(g, providers: providers)]
        }
        var parent = g
        // 父组：成员是显式写出的那些 + 各子组。filter 已经下沉到子组，
        // 父组若再过滤一遍会把子组名筛掉。
        parent.use = []
        parent.filter = ""
        parent.includeOtherGroups = childNames + g.includeOtherGroups.filter {
            !childNames.contains($0)
        }
        lines.append(serializeProxyGroupLine(parent, providers: providers))
        return lines
    }

    private static func serializeProxyGroupLine(
        _ g: Profile.ProxyGroup,
        providers: [String: Profile.ProxyProvider]
    ) -> String {
        var parts: [String] = [g.type]
        parts.append(contentsOf: g.proxies)
        if g.use.count == 1, let provider = providers[g.use[0]] {
            parts.append("policy-path=\(quoteIfNeeded(provider.url))")
            if provider.interval != 3600 {
                parts.append("update-interval=\(provider.interval)")
            }
            if !provider.overridePrefix.isEmpty {
                parts.append("override-prefix=\(quoteIfNeeded(provider.overridePrefix))")
            }
            if !provider.overrideSuffix.isEmpty {
                parts.append("override-suffix=\(quoteIfNeeded(provider.overrideSuffix))")
            }
            if let udp = provider.overrideUDP {
                parts.append("override-udp=\(udp ? "true" : "false")")
            }
            if let bq = provider.overrideBlockQUIC {
                parts.append("override-block-quic=\(bq ? "true" : "false")")
            }
            if !provider.overrideDialerProxy.isEmpty {
                parts.append("override-dialer-proxy=\(quoteIfNeeded(provider.overrideDialerProxy))")
            }
        } else if !g.use.isEmpty {
            parts.append("use=\(g.use.joined(separator: "|"))")
        }
        if !g.includeOtherGroups.isEmpty {
            parts.append("include-other-group=\"\(g.includeOtherGroups.joined(separator: ", "))\"")
        }
        if g.includeAllProxies { parts.append("include-all-proxies=true") }
        if g.hidden { parts.append("hidden=true") }
        if g.noAlert { parts.append("no-alert=true") }
        if !g.category.isEmpty { parts.append("category=\(quoteIfNeeded(g.category))") }
        if !g.icon.isEmpty { parts.append("icon=\(quoteIfNeeded(g.icon))") }
        let isSmartRR = g.type.lowercased() == "smart" && g.strategy.lowercased() == "round-robin"
        let isLBNonDefault = g.type.lowercased() == "load-balance" && !g.strategy.isEmpty && g.strategy.lowercased() != "round-robin"
        if isSmartRR || isLBNonDefault { parts.append("strategy=\(g.strategy.lowercased())") }
        if !g.expectedStatus.isEmpty { parts.append("expected-status=\(quoteIfNeeded(g.expectedStatus))") }
        if g.maxFailedTimes > 0 { parts.append("max-failed-times=\(g.maxFailedTimes)") }
        if !g.lazy { parts.append("lazy=false") }
        if !g.testURL.isEmpty { parts.append("url=\(quoteIfNeeded(g.testURL))") }
        if g.interval != 300 { parts.append("interval=\(g.interval)") }
        if g.hasExplicitTimeout || g.timeout != 5 { parts.append("timeout=\(g.timeout)") }
        if g.tolerance > 0 { parts.append("tolerance=\(g.tolerance)") }
        if !g.filter.isEmpty { parts.append("policy-regex-filter=\(quoteIfNeeded(g.filter))") }
        if !g.policyPriority.isEmpty { parts.append("policy-priority=\(quoteIfNeeded(g.policyPriority))") }
        if g.preferASN { parts.append("prefer-asn=true") }
        if !g.underlyingProxy.isEmpty { parts.append("underlying-proxy=\(quoteIfNeeded(g.underlyingProxy))") }
        if !g.dialerProxy.isEmpty { parts.append("dialer-proxy=\(quoteIfNeeded(g.dialerProxy))") }
        return "\(g.name) = \(parts.joined(separator: ", "))"
    }

    // MARK: - 词法辅助

    private static func normalizeRuleLine(_ line: String) -> String {
        let upper = line.uppercased()
        if upper.hasPrefix("FINAL,") {
            // 只换首个关键字，后面的策略与参数原样保留：`FINAL,HOME,dns-failed`
            // 的 `dns-failed` 同样有效，丢掉它就是改了回落行为。
            let rest = line.dropFirst("FINAL,".count)
            if !rest.trimmingCharacters(in: .whitespaces).isEmpty {
                return "MATCH,\(rest)"
            }
        }
        return line
    }

    private static func splitKeyValue(_ s: String) -> (String, String)? {
        var inQuote: Character?
        for idx in s.indices {
            let ch = s[idx]
            if let q = inQuote {
                if ch == q { inQuote = nil }
            } else if ch == "\"" || ch == "'" {
                inQuote = ch
            } else if ch == "=" {
                let k = s[..<idx].trimmingCharacters(in: .whitespaces)
                let v = s[s.index(after: idx)...].trimmingCharacters(in: .whitespaces)
                guard !k.isEmpty else { return nil }
                return (k, v)
            }
        }
        return nil
    }

    private static func splitCommaRespectingQuotes(_ s: String) -> [String] {
        var out: [String] = []
        var buf = ""
        var inQuote: Character?
        var escaped = false
        var parenDepth = 0
        for ch in s {
            if let q = inQuote {
                if escaped {
                    escaped = false
                    buf.append(ch)
                    continue
                }
                if ch == "\\" && q == "\"" {
                    escaped = true
                    buf.append(ch)
                    continue
                }
                if ch == q { inQuote = nil }
                buf.append(ch)
            } else if ch == "\"" || ch == "'" {
                inQuote = ch
                buf.append(ch)
            } else if ch == "(" {
                parenDepth += 1
                buf.append(ch)
            } else if ch == ")" {
                parenDepth = max(0, parenDepth - 1)
                buf.append(ch)
            } else if ch == "," && parenDepth == 0 {
                out.append(buf.trimmingCharacters(in: .whitespaces))
                buf = ""
            } else {
                buf.append(ch)
            }
        }
        let tail = buf.trimmingCharacters(in: .whitespaces)
        if !tail.isEmpty { out.append(tail) }
        return out
    }

    private static func extractInlinePlatformDirective(_ s: String) -> Profile.GeneralSettings.PlatformScope? {
        var inQuote: Character?
        var escaped = false
        var prevWasSpace = false
        var idx = s.startIndex
        while idx < s.endIndex {
            let ch = s[idx]
            if let q = inQuote {
                if escaped {
                    escaped = false
                } else if ch == "\\" && q == "\"" {
                    escaped = true
                } else if ch == q {
                    inQuote = nil
                }
            } else if ch == "\"" || ch == "'" {
                inQuote = ch
            } else if prevWasSpace && ch == "#" {
                let comment = String(s[idx...])
                return Profile.GeneralSettings.parsePlatformDirective(comment)
            }
            prevWasSpace = (ch == " " || ch == "\t")
            idx = s.index(after: idx)
        }
        return nil
    }

    private static func stripInlineComment(_ s: String) -> String {
        var inQuote: Character?
        var escaped = false
        var prevWasSpace = false
        var idx = s.startIndex
        while idx < s.endIndex {
            let ch = s[idx]
            if let q = inQuote {
                if escaped {
                    escaped = false
                } else if ch == "\\" && q == "\"" {
                    escaped = true
                } else if ch == q {
                    inQuote = nil
                }
            } else if ch == "\"" || ch == "'" {
                inQuote = ch
            } else if prevWasSpace && (ch == "#" || ch == ";") {
                return s[..<idx].trimmingCharacters(in: .whitespaces)
            } else if prevWasSpace && ch == "/" {
                let next = s.index(after: idx)
                if next < s.endIndex && s[next] == "/" {
                    return s[..<idx].trimmingCharacters(in: .whitespaces)
                }
            }
            prevWasSpace = (ch == " " || ch == "\t")
            idx = s.index(after: idx)
        }
        return s.trimmingCharacters(in: .whitespaces)
    }

    private static func stripSurgeListPrefix(_ item: String) -> String {
        var v = unquote(item).trimmingCharacters(in: .whitespaces)
        for prefix in ["%APPEND%", "%INSERT%"] {
            if v.uppercased().hasPrefix(prefix) {
                v = String(v.dropFirst(prefix.count)).trimmingCharacters(in: .whitespaces)
            }
        }
        return v
    }

    private static func unquote(_ s: String) -> String {
        let t = s.trimmingCharacters(in: .whitespaces)
        guard t.count >= 2 else { return t }
        if t.hasPrefix("'") && t.hasSuffix("'") {
            return String(t.dropFirst().dropLast())
        }
        if t.hasPrefix("\"") && t.hasSuffix("\"") {
            let inner = t.dropFirst().dropLast()
            var out = ""
            out.reserveCapacity(inner.count)
            var escaped = false
            for ch in inner {
                if escaped {
                    escaped = false
                    switch ch {
                    case "\\": out.append("\\")
                    case "\"": out.append("\"")
                    case "n": out.append("\n")
                    case "r": out.append("\r")
                    default:
                        out.append("\\")
                        out.append(ch)
                    }
                } else if ch == "\\" {
                    escaped = true
                } else {
                    out.append(ch)
                }
            }
            if escaped { out.append("\\") }
            return out
        }
        return t
    }

    private static func quoteIfNeeded(_ s: String) -> String {
        if s.contains(",") || s.contains(";") || s.contains("=") || s.contains(" ")
            || s.contains("\n") || s.contains("\r") || s.contains("\"") || s.contains("\\") {
            let escaped = s
                .replacingOccurrences(of: "\\", with: "\\\\")
                .replacingOccurrences(of: "\"", with: "\\\"")
                .replacingOccurrences(of: "\r", with: "\\r")
                .replacingOccurrences(of: "\n", with: "\\n")
            return "\"\(escaped)\""
        }
        return s
    }

    private static func isTrue(_ s: String) -> Bool {
        parseBool(s) == true
    }

    private static func parseBool(_ s: String) -> Bool? {
        let lower = s.trimmingCharacters(in: .whitespaces).lowercased()
        switch lower {
        case "true", "yes", "1", "on": return true
        case "false", "no", "0", "off": return false
        default: return nil
        }
    }
}
