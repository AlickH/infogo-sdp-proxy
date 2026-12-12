import Foundation
import FlameShared
import Combine

/// 配置档案的读写。
///
/// 规则、代理、策略组都只存在于 YAML 文件里——它们是**用户数据**，
/// 不是代码常量。这样用户能直接看到实际生效的全部规则，也能手改、
/// 导出、同步。
///
/// 落盘分两层：
/// - `profiles/<id>.yaml`：档案原文（完整内容，含敏感值），编辑与备份用
/// - `profile.yaml`：当前生效、扩展读的那份。**不含敏感值**——
///   password / privateKey / token 等拆到同目录的 `secrets.json`（0600），
///   扩展解析后再合并回对应节点字段
///
/// 内存里的 `profile` / `effective` 始终是完整配置，界面和引擎逻辑不受影响。
final class ProfileStore: ObservableObject, @unchecked Sendable {
    static let shared = ProfileStore()

    /// 当前档案
    @Published private(set) var profile = Profile()
    /// 展开订阅后的配置：proxies 含订阅节点，策略组的 use 已展开成成员。
    ///
    /// UI 显示与规则里的策略选择都必须用它——原始 profile 的组是空的
    /// （成员在 proxy-providers 里），选不到、也显示不出来。
    @Published private(set) var effective = Profile()
    /// 原始配置文本（界面文本框直接编辑它）
    @Published private(set) var text = ""

    /// 全部扩展（Addon）。启用的按顺序叠在主配置之上。
    @Published private(set) var addons: [ProfileCatalog.AddonEntry] = []
    /// 已启用扩展解析后的内容，顺序即叠加顺序。
    private var activeAddonProfiles: [(id: String, profile: Profile)] = []
    /// `effective` 里哪些条目来自 Addon，供界面打「扩展」标签。
    @Published private(set) var addonProxyNames: Set<String> = []
    @Published private(set) var addonGroupNames: Set<String> = []
    @Published private(set) var addonRules: Set<String> = []

    /// 全部配置档案
    @Published private(set) var entries: [ProfileEntry] = []
    /// 当前生效的档案 id
    @Published private(set) var activeID = ""

    private let lock = NSLock()
    private var loaded = false


    private init() {}

    // MARK: - 路径

    /// 用户可直接打开的那份。
    ///
    /// **与容器内的是同一个文件**（App Group 容器路径本身就可以在
    /// Finder 里访问）。早先想再存一份到 Application Support，但那是
    /// App 沙箱内的路径，扩展读不到——两份文件不同步正是「规则改了
    /// 不生效」的根源。
    static var userVisibleURL: URL? {
        SharedStore.fileURL("profile.yaml")
    }

    // MARK: - 读写

    func load() {
        lock.lock(); defer { lock.unlock() }
        guard !loaded else { return }
        loaded = true

        // 先建目录：老版本只有单个 profile.yaml，这里把它收编成 default
        let idx = ProfileCatalog.migrateIfNeeded()
        entries = idx.entries
        activeID = idx.activeID
        addons = idx.addons
        reloadAddons()
        if let s = ProfileCatalog.read(idx.activeID) {
            apply(raw: s)
            maybeAutoRefreshSubscription()
            return
        }
        // 当前 id 没有内容文件（比如刚建的订阅配置）：照常读生效文件
        // 兜底，最后统一触发一次订阅拉取。

        // 优先读用户可见位置（用户可能手工编辑过）
        var raw: String?
        if let url = Self.userVisibleURL, let s = try? String(contentsOf: url, encoding: .utf8) {
            raw = s
        }

        if let raw, !raw.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            // 只有生效文件（脱敏版）可读：敏感值要从 secrets.json 补回来。
            apply(raw: raw, mergeSecrets: true)
        } else {
            // 首次运行：写入默认档案。默认内容只是「能跑通」的最小集，
            // 不预置任何企业内网规则——那些属于用户数据。
            let defaults = Self.defaultProfile()
            let s = ProfileCodec.serialize(defaults, format: .surge)
            text = s
            profile = defaults
            mergeLocalProxies()
            rebuildEffective()
            persist(s)
        }
        // 订阅配置按更新周期自动拉取。放在这里而不是某个分支里：
        // 内容文件可能还不存在（刚建的订阅），走哪条路径都要触发。
        maybeAutoRefreshSubscription()
    }

    /// 合并后的档案：profile.yaml 的代理字段 + 运行时配置里实际生效的值。
    ///
    /// 为什么需要合并：endpoint、密钥、SDP 的 112 条网段这些是由登录流程
    /// 与各 Manager 写入 ne-config.json 的，不在配置文件里。若配置面板只
    /// 显示 profile.yaml，用户看到的是空表单，而「实际生效的值」藏在别处，
    /// 既看不到也无法确认。
    ///
    /// 合并方向：运行时值覆盖文件值——它是最新的真实状态。
    /// 展开 proxy-providers 后的配置：节点来自远端订阅，组的 use 已展开。
    ///
    /// 引擎构建与节点列表展示都应该用这个，而不是原始 profile——否则
    /// 订阅里的节点完全看不到，指向它们的规则会因空组而失效。
    func effectiveProfile() -> Profile { effective }

    /// 供页面在订阅更新后主动重算
    func rebuildEffectivePublic() { rebuildEffective() }

    /// 用一段 YAML 更新内存状态（不改磁盘目录）
    ///
    /// - Parameter mergeSecrets: 传入的是扩展读的 **profile.yaml**（已脱敏）
    ///   时置 true，从 secrets.json 把 password / privateKey / token 等补回来。
    ///   档案原文（profiles/*.yaml）本身含完整字段，不能合并——否则切换档案时
    ///   会把另一份档案的敏感值串进来。
    private func apply(raw: String, mergeSecrets: Bool = false) {
        text = raw
        var parsedProfile = ProfileCodec.parse(raw)
        if mergeSecrets {
            parsedProfile = parsedProfile.mergingSecrets(ProfileSecrets.load())
            // 编辑器展示完整内容，否则用户保存一次就把补回来的敏感字段写丢。
            text = ProfileCodec.serialize(parsedProfile, matching: raw)
        }
        profile = parsedProfile
        mergeLocalProxies()
        rebuildEffective()
        persistMerged()
        syncSurgeSettingsIfPresent(parsedProfile)
    }

    /// 当配置（如 Surge `.conf`）显式声明了 `[General]` 或 `[URL Rewrite]` 时，
    /// 将其非空项同步到本机运行设置并刷新 `ne-config.json`；未声明的段落恢复本机用户设置，
    /// 避免上一个配置的覆盖项残留到下一个配置。
    ///
    /// `[MITM]` 的安全开关与 CA 材料不从配置同步：它们只由本机 UI 决定，
    /// 配置文件无权打开解密、放宽证书校验或改写本机证书材料。
    private func syncSurgeSettingsIfPresent(_ parsed: Profile) {
        // 按当前编译平台过滤 `[General]`：自动忽略非当前平台专属或 `#!platform=` 限定的字段，
        // 同时保留 `parsed.general` 原值以支持跨端配置无损保存。
        let g = parsed.general.filtered(for: .current)
        let validRoutes = g.hasGeneralSection
            ? g.tunExcludedRoutes.filter(Profile.GeneralSettings.isValidIPv4CIDR)
            : []

        var localOverride: MergedTunnel.LocalProxyConfig?
        if g.hasGeneralSection {
            if g.httpListen != nil || g.socks5Listen != nil || g.allowWiFiAccess != nil
                || !g.localProxyUser.isEmpty || !g.localProxyPassword.isEmpty {
                let prev = MergedTunnel.shared.localProxyConfig
                var local = prev
                var wildcardListen = false

                if let rawHTTP = g.httpListen,
                   let parsedHTTP = Profile.GeneralSettings.parseListenAddress(rawHTTP),
                   (1024...65535).contains(parsedHTTP.port) {
                    local.httpPort = parsedHTTP.port
                    local.httpBindHost = parsedHTTP.host
                    if parsedHTTP.isWildcard { wildcardListen = true }
                }
                if let rawSOCKS = g.socks5Listen,
                   let parsedSOCKS = Profile.GeneralSettings.parseListenAddress(rawSOCKS),
                   (1024...65535).contains(parsedSOCKS.port) {
                    local.socksPort = parsedSOCKS.port
                    local.socksBindHost = parsedSOCKS.host
                    if parsedSOCKS.isWildcard { wildcardListen = true }
                }
                if local.httpPort == local.socksPort {
                    if g.httpListen == nil {
                        local.socksPort = prev.socksPort
                    } else if g.socks5Listen == nil {
                        local.httpPort = prev.httpPort
                    } else {
                        local.socksPort = prev.socksPort
                    }
                }
                let desiredAllowLAN: Bool
                if let explicit = g.allowWiFiAccess {
                    desiredAllowLAN = explicit
                } else if wildcardListen {
                    desiredAllowLAN = true
                } else {
                    desiredAllowLAN = prev.allowLAN
                }
                local.allowLAN = desiredAllowLAN
                if !g.localProxyUser.isEmpty {
                    local.username = g.localProxyUser.trimmingCharacters(in: .whitespaces)
                }
                if !g.localProxyPassword.isEmpty {
                    local.password = g.localProxyPassword
                }
                localOverride = local
            }
            if let geoURL = g.geoipMaxmindURL?.trimmingCharacters(in: .whitespaces),
               Profile.GeneralSettings.isValidHTTPURL(geoURL),
               GeoIPSource.customURL != geoURL {
                GeoIPSource.customURL = geoURL
                MergedTunnel.shared.syncGeoIPSettings()
            }
            if let rawTakeover = g.takeoverMode?.trimmingCharacters(in: .whitespaces),
               !rawTakeover.isEmpty {
                let targetMode = TakeoverMode.parse(rawTakeover)
                if MergedVPN.shared.takeoverMode != targetMode {
                    MergedVPN.shared.setTakeoverMode(targetMode)
                }
            }
        }
        let runtime = MergedTunnel.SurgeRuntimeOptions(
            proxyTestURL: g.proxyTestURL ?? "",
            internetTestURL: g.internetTestURL ?? "",
            testTimeout: g.testTimeout ?? 0,
            readEtcHosts: g.readEtcHosts ?? false,
            excludeSimpleHostnames: g.excludeSimpleHostnames,
            udpPolicyNotSupportedBehaviour: g.udpPolicyNotSupportedBehaviour ?? "",
            blockQUICMode: g.blockQUICMode ?? "per-policy",
            hijackDNS: g.hijackDNS,
            logLevel: g.logLevel ?? "",
            hosts: parsed.hosts.map { ["host": $0.host, "value": $0.value] },
            alwaysRealIP: g.hasGeneralSection ? g.alwaysRealIP : [],
            tunIncludedRoutes: g.hasGeneralSection ? g.tunIncludedRoutes.filter(Profile.GeneralSettings.isValidIPv4CIDR) : [],
            ipv6: g.hasGeneralSection ? g.ipv6 : nil,
            ipv6VIF: g.hasGeneralSection ? (g.ipv6VIF ?? "") : "",
            forceHTTPEngineHosts: g.hasGeneralSection ? g.forceHTTPEngineHosts : [],
            rawTCPHosts: g.hasGeneralSection ? g.rawTCPHosts : [],
            showErrorPageForReject: g.hasGeneralSection ? (g.showErrorPageForReject ?? false) : false,
            useLocalHostItemForProxy: g.hasGeneralSection ? (g.useLocalHostItemForProxy ?? false) : false,
            keepAliveInterval: g.hasGeneralSection ? (g.keepAliveInterval ?? 0) : 0,
            globalClientFingerprint: g.hasGeneralSection ? (g.globalClientFingerprint ?? "") : "",
            unifiedDelay: g.hasGeneralSection ? (g.unifiedDelay ?? true) : true,
            tcpConcurrent: g.hasGeneralSection ? (g.tcpConcurrent ?? false) : false,
            findProcessMode: g.hasGeneralSection ? (g.findProcessMode ?? "strict") : "strict",
            rawTCPKeywords: g.hasGeneralSection ? g.rawTCPKeywords : [],
            allowDNSSVCB: g.hasGeneralSection ? (g.allowDNSSVCB ?? false) : false,
            encryptedDNSSkipCertVerification: g.hasGeneralSection ? (g.encryptedDNSSkipCertVerification ?? false) : false,
            encryptedDNSFollowOutboundMode: g.hasGeneralSection ? (g.encryptedDNSFollowOutboundMode ?? false) : false,
            proxyTestUDP: g.hasGeneralSection ? (g.proxyTestUDP ?? "") : "",
            icmpForwarding: g.hasGeneralSection ? (g.icmpForwarding ?? true) : true,
            interfaceName: g.hasGeneralSection ? (g.interfaceName ?? "") : ""
        )
        let ec = MergedTunnel.parseHTTPAPI(g.hasGeneralSection ? g.httpAPI : nil)
        MergedTunnel.shared.applyProfileSettingsBatch(
            skipProxy: g.hasGeneralSection && !g.skipProxy.isEmpty ? g.skipProxy : nil,
            dnsServers: g.hasGeneralSection ? g.dnsServers : [],
            dnsEncrypted: g.hasGeneralSection ? g.encryptedDNSServers : [],
            directRoutes: validRoutes,
            localProxy: localOverride,
            runtime: runtime,
            externalController: ec.address,
            externalControllerSecret: ec.secret,
            externalControllerWebDashboard: g.hasGeneralSection ? (g.httpAPIWebDashboard ?? false) : false,
            externalControllerTLS: g.hasGeneralSection ? (g.httpAPITLS ?? false) : false,
            dnsFallbackSystem: g.hasGeneralSection ? g.dnsFallbackSystem : nil
        )
        // 同步配置里的 URL 重写规则与显式携带的 `ca-p12`/`ca-passphrase`（支持 `keystore:` 引用）：
        // - 配置含非空 `ca-p12` 时同步写入本机 Keychain，确保跨设备导入/同步共用同一张 CA；
        // - 配置未携带 `ca-p12` 时不清空本机已存的 CA 材料。
        let resolvedForMITM = KeystoreResolver.resolve(
            profile: parsed,
            localItems: KeystoreStore.loadLocalItemsSync()
        )
        let hasProfileCAP12 = !resolvedForMITM.mitm.caP12.isEmpty
            && (resolvedForMITM.mitm.caP12 != MITMSettings.caP12 || resolvedForMITM.mitm.caPassphrase != MITMSettings.caPassphrase)
        if !parsed.urlRewrites.isEmpty || hasProfileCAP12 {
            var rewriteText = MITMSettings.rewriteText
            if !parsed.urlRewrites.isEmpty {
                let items: [[String: Any]] = parsed.urlRewrites.enumerated().map { idx, rw in
                    var obj: [String: Any] = [
                        "id": "surge-rw-\(idx + 1)",
                        "type": rw.mode == "reject" ? "reject" : "url",
                        "match": rw.pattern,
                    ]
                    if !rw.replacement.isEmpty {
                        obj["replace"] = rw.replacement
                    }
                    return obj
                }
                if let data = try? JSONSerialization.data(withJSONObject: items, options: [.prettyPrinted]),
                   let json = String(data: data, encoding: .utf8) {
                    rewriteText = json
                }
            }
            let effectiveCAP12 = resolvedForMITM.mitm.caP12.isEmpty ? MITMSettings.caP12 : resolvedForMITM.mitm.caP12
            let effectiveCAPassphrase = resolvedForMITM.mitm.caP12.isEmpty ? MITMSettings.caPassphrase : resolvedForMITM.mitm.caPassphrase
            MITMSettings.save(
                enabled: MITMSettings.isEnabled,
                hostnameText: MITMSettings.hostnameText,
                capture: MITMSettings.isCaptureEnabled,
                rewriteText: rewriteText,
                upstreamCAPath: MITMSettings.upstreamCAPath,
                scriptRequest: MITMSettings.scriptRequestText,
                scriptResponse: MITMSettings.scriptResponseText,
                skipServerCertVerify: MITMSettings.skipServerCertVerify,
                h2: MITMSettings.isH2Enabled,
                autoQUICBlock: MITMSettings.isAutoQUICBlockEnabled,
                serverCertificates: MITMSettings.serverCertificates,
                maskSensitiveHeaders: MITMSettings.maskSensitiveHeaders,
                caP12: effectiveCAP12,
                caPassphrase: effectiveCAPassphrase,
                hostnameEntries: MITMSettings.hostnameEntries)
            MergedTunnel.shared.refreshMITMConfig()
        }
    }

    /// 重算展开视图。配置变更或订阅刷新后调用。
    ///
    /// 顺序：主配置 → 展开订阅源 → 叠加 Addon。
    /// Addon 放最后是因为它代表用户的显式意图：即使主配置里的订阅刷新出
    /// 同名节点，也应当以 Addon 为准。
    private func rebuildEffective() {
        mergeLocalProxies()
        var merged = profile
        merged.proxies = mergedProxies
        var expanded = merged.expanded { _, url in
            ProxyProviderLoader.cached(url: url)
        }
        var proxyNames = Set<String>()
        var groupNames = Set<String>()
        var rules = Set<String>()
        for (_, addonProfile) in activeAddonProfiles where !addonProfile.isEmpty {
            let m = expanded.merging(addon: addonProfile)
            expanded = m.profile
            // 后面的扩展能覆盖前面的同名条目，来源集合取并集即可：
            // 只要最后这条来自扩展，就该标「扩展」。
            proxyNames.formUnion(m.addonProxyNames)
            groupNames.formUnion(m.addonGroupNames)
            rules.formUnion(m.addonRules)
        }
        addonProxyNames = proxyNames
        addonGroupNames = groupNames
        addonRules = rules
        effective = expanded
    }

    /// 拉取所有订阅源并写缓存。由 App 在载入/保存配置后调用。
    ///
    /// **只负责首次拉取**：扩展启动时隧道还没起来，我们自己的 DNS 接管正在
    /// 初始化，此时拉订阅会全部超时（实测 4 个源全返回 0）。所以由主 App
    /// 在网络正常时先把缓存写好，NE 起来就能读到节点。
    ///
    /// 之后**的定期刷新由 NE 的 `ProviderRefresher` 负责**：主 App 退出后
    /// 订阅若不再更新，机场换节点、规则集加域名都不会生效，而隧道还在跑，
    /// 这种「看起来正常但数据是旧的」比直接断开更难察觉。
    func refreshProviders() {
        let providers = profile.proxyProviders
        let ruleSetSources = profile.allRuleSetSources(extraRules: profile.rules)
        if !providers.isEmpty {
            Task { @MainActor in
                ProviderRefreshCoordinator.shared.refreshStaleProviders()
            }
        }
        guard !ruleSetSources.isEmpty else { return }

        DispatchQueue.global(qos: .utility).async {
            var refreshedSets = 0
            for item in ruleSetSources where RuleSetLoader.isStale(source: item.source) {
                _ = RuleSetLoader.load(source: item.source, behavior: item.behavior)
                refreshedSets += 1
            }

            guard refreshedSets > 0 else { return }
            NSLog("[provider] %@", "已刷新 \(refreshedSets) 个规则集")
            DispatchQueue.main.async {
                self.rebuildEffective()
            }
        }
    }

    /// 用一段新的配置文本（Surge `.conf` 或 YAML）替换当前档案。
    /// 返回解析结果是否包含有效规则（供界面提示）。
    @discardableResult
    func replace(text newText: String) -> Bool {
        let parsed = ProfileCodec.parse(newText)
        lock.lock()
        text = newText
        profile = parsed
        rebuildEffective()
        persist(newText)
        syncSurgeSettingsIfPresent(parsed)
        let syncedEntry = entries.first { $0.id == activeID }
        lock.unlock()
        if let syncedEntry {
            ICloudProfileSync.shared.push(entry: syncedEntry, text: newText)
        }
        return !parsed.rules.isEmpty
    }

    /// 校验一段配置（Surge `.conf` 或 YAML），返回问题描述（空数组表示没问题）
    func validate(_ candidate: String) -> [String] {
        var problems: [String] = []
        let parsed = ProfileCodec.parse(candidate)

        // 重复名字会让规则引用/策略选择变得不可预测：解析器按逐项赋值
        // 保留最后一项，但用户看到的和规则命中的可能不是同一个。
        // 在保存前显式拒绝，而不是静默覆盖。
        for name in parsed.duplicateProxyNames {
            problems.append("代理名称重复：\(name)")
        }
        for name in parsed.duplicateGroupNames {
            problems.append("策略组名称重复：\(name)")
        }

        let activeRules = parsed.rules.filter { !ProfileRule.isDisabledLine($0) }
        if activeRules.isEmpty {
            problems.append("没有任何规则：所有流量都会走系统默认路由")
        }
        let hasMatch = activeRules.contains {
            ProfileRule.parse($0)?.kind == .match
        }
        if !hasMatch {
            problems.append("缺少 MATCH 兜底规则：未命中的流量将直连")
        }

        // 规则里引用的策略必须存在（已通过 `#!disabled ` 禁用的规则跳过校验）
        let known = Set(parsed.proxies.map(\.name) + parsed.proxyGroups.map(\.name)
                        + ["DIRECT"] + RejectPolicy.allNames)
        for line in activeRules {
            guard let r = ProfileRule.parse(line) else {
                problems.append("无法解析的规则：\(line)")
                continue
            }
            if !known.contains(r.policy) && !RejectPolicy.isBuiltinPolicy(r.policy) {
                problems.append("规则引用了不存在的策略「\(r.policy)」：\(line)")
            }
        }
        return problems
    }

    // MARK: - 持久化

    private func persist(_ content: String) {
        // 同时写两处：
        //   profiles/<activeID>.yaml —— 该档案自己的内容（订阅原文，不含本地节点）
        //   profile.yaml             —— 当前生效，扩展读这个（订阅 + 本地节点合并后）
        if !activeID.isEmpty {
            ProfileCatalog.write(activeID, text: content)
            touchEntry(activeID)
        }
        persistMerged()
    }

    /// 把「当前 profile + 本地节点」序列化进扩展读的 profile.yaml。
    /// 扩展不读 UserDefaults，只读这个文件。
    ///
    /// 写之前先把敏感字段拆出去：`profile.yaml` 只留普通配置，
    /// password / privateKey / token 等写进同目录的 secrets.json（0600）。
    /// 扩展读回 profile.yaml 后按代理名+字段合并（见 MergedProvider.loadProfile）。
    private func persistMerged() {
        guard let url = Self.userVisibleURL else { return }
        mergeLocalProxies()
        var snapshot = profile
        snapshot.proxies = mergedProxies
        // 规则只取主配置（含订阅展开后的结果），**不能**用 `mergedRules`：
        // 那已经叠上扩展了，写进去等于把扩展的内容固化进主配置，
        // 之后禁用扩展也删不掉，换了主配置还会带着上一份的扩展规则。
        snapshot.rules = profile.rules
        snapshot = KeystoreResolver.resolve(
            profile: snapshot,
            localItems: KeystoreStore.loadLocalItemsSync()
        )
        let (clean, secrets) = snapshot.splitSecrets()
        // 先写 secrets 再写 profile.yaml：扩展按 profile.yaml 的 mtime 判断
        // 是否重读，看到新 mtime 时 secrets.json 必然已经就位。反过来写的话
        // 新配置会先被看到、敏感值还是旧的。
        guard secrets.save() else { return }
        let merged = ProfileYAML.serialize(clean)
        let data = Data(merged.utf8)
        if let existing = try? Data(contentsOf: url), existing == data {
            return
        }
        try? data.write(to: url, options: .atomic)
        SharedStore.secure(url)
    }

    private(set) var mergedProxies: [Profile.Proxy] = []

    /// 合并后的节点表：就是主配置里的节点。
    ///
    /// 以前这里还要叠一层 `localProxies`（UserDefaults 覆盖层），现在撤了：
    /// 本地档案的改动直接写回 `.flm`，订阅档案的追加走扩展，两条路都有
    /// 明确的落点，再留一层内存覆盖只会让「文件里到底有什么」说不清。
    private func mergeLocalProxies() {
        mergedProxies = profile.proxies
    }

    /// 界面上的节点增删改统一走这里。
    ///
    /// 落点由档案模式决定：
    /// - **本地档案**：直接改主配置并写回 `.flm`。用户看到的就是文件内容，
    ///   不会出现「界面上有、文件里没有」。
    /// - **订阅档案**：内容来自远端，改了下次拉取就覆盖，所以**不允许**从
    ///   界面写。要加东西请用扩展（Addon）。
    ///
    /// 返回是否写入成功；订阅档案会返回 false，由界面给出提示。
    @discardableResult
    func upsertProxy(_ proxy: Profile.Proxy) -> Bool {
        guard !activeIsSubscription else { return false }
        lock.lock(); defer { lock.unlock() }
        if let i = profile.proxies.firstIndex(where: { $0.name == proxy.name }) {
            profile.proxies[i] = proxy
        } else {
            profile.proxies.append(proxy)
        }
        writeBackToProfileFile()
        return true
    }

    /// 重命名并更新节点：替换原节点条目，并把策略组里对 `oldName` 的引用就地
    /// 改成新名字，避免改名时丢失策略组成员。
    @discardableResult
    func renameProxy(from oldName: String, to updated: Profile.Proxy) -> Bool {
        guard !activeIsSubscription else { return false }
        lock.lock(); defer { lock.unlock() }
        if oldName != updated.name {
            profile.proxies.removeAll { $0.name == updated.name }
            if let i = profile.proxies.firstIndex(where: { $0.name == oldName }) {
                profile.proxies[i] = updated
            } else {
                profile.proxies.append(updated)
            }
            for i in profile.proxyGroups.indices {
                for j in profile.proxyGroups[i].proxies.indices
                where profile.proxyGroups[i].proxies[j] == oldName {
                    profile.proxyGroups[i].proxies[j] = updated.name
                }
            }
        } else if let i = profile.proxies.firstIndex(where: { $0.name == updated.name }) {
            profile.proxies[i] = updated
        } else {
            profile.proxies.append(updated)
        }
        writeBackToProfileFile()
        return true
    }

    /// 界面上的节点删除。订阅档案不允许，理由同上。
    @discardableResult
    func deleteProxy(_ name: String) -> Bool {
        guard !activeIsSubscription else { return false }
        lock.lock(); defer { lock.unlock() }
        profile.proxies.removeAll { $0.name == name }
        for i in profile.proxyGroups.indices {
            profile.proxyGroups[i].proxies.removeAll { $0 == name }
        }
        writeBackToProfileFile()
        return true
    }

    /// 把内存里的主配置写回档案文件，并刷新生效配置。
    ///
    /// 调用方必须已持有 `lock`。
    private func writeBackToProfileFile() {
        if profile.mitm.hasMITMSection && profile.mitm.caP12.isEmpty && !MITMSettings.caP12.isEmpty {
            profile.mitm.caP12 = MITMSettings.caP12
            profile.mitm.caPassphrase = MITMSettings.caPassphrase
        }
        let body = ProfileCodec.serialize(profile, matching: text)
        text = body
        ProfileCatalog.write(activeID, text: body)
        profile = ProfileCodec.parse(body)
        mergeLocalProxies()
        rebuildEffective()
        persistMerged()
    }

    /// 新增/更新一个本地节点（SDP / TS / WG），并立即同步给扩展。
    ///
    /// 兼容旧调用点：内部转到 `upsertProxy`，走同一套「本地档案才写」的规则。
    func upsertLocalProxy(_ proxy: Profile.Proxy) {
        _ = upsertProxy(proxy)
    }

    /// 删除一个节点（对应的 SDP / WG / TS 配置被删除时调用）。
    ///
    /// 兼容旧调用点：转到 `deleteProxy`，订阅档案会被拒绝（返回 false）。
    func removeLocalProxy(name: String) {
        _ = deleteProxy(name)
    }

    /// 新增或更新当前配置文件 `[Keystore]` 段中的密钥条目。
    @discardableResult
    func upsertKeystoreItem(_ item: KeystoreItem) -> Bool {
        guard !activeIsSubscription else { return false }
        lock.lock(); defer { lock.unlock() }
        var copy = item
        copy.storage = .profile
        if let i = profile.keystoreItems.firstIndex(where: {
            $0.name.caseInsensitiveCompare(copy.name) == .orderedSame
        }) {
            profile.keystoreItems[i] = copy
        } else {
            profile.keystoreItems.append(copy)
        }
        writeBackToProfileFile()
        return true
    }

    /// 删除当前配置文件 `[Keystore]` 段中的指定密钥条目。
    @discardableResult
    func deleteKeystoreItem(name: String) -> Bool {
        guard !activeIsSubscription else { return false }
        lock.lock(); defer { lock.unlock() }
        profile.keystoreItems.removeAll { $0.name.caseInsensitiveCompare(name) == .orderedSame }
        writeBackToProfileFile()
        return true
    }

    /// 本机 Keychain 密钥库变动后重新解析 `keystore:` 引用并下发给 NE。
    func refreshResolvedKeystore() {
        lock.lock(); defer { lock.unlock() }
        persistMerged()
    }

    /// 合并后的规则：扩展的在前（优先级更高），主配置的在后。
    ///
    /// 依赖 `effective`——它已经包含「主配置 → 展开订阅 → 叠加扩展」的
    /// 结果，规则顺序也在那一步拼好了。
    var mergedRules: [String] { effective.rules }

    /// 这条规则是否来自扩展（界面据此标「扩展」、并禁止就地编辑）。
    func isAddonRule(_ line: String) -> Bool { addonRules.contains(line) }

    /// 整表替换规则。本地档案直接写回 `.flm`；订阅档案不允许，返回 false。
    @discardableResult
    func setRules(_ rules: [String]) -> Bool {
        guard !activeIsSubscription else { return false }
        lock.lock(); defer { lock.unlock() }
        profile.rules = rules
        writeBackToProfileFile()
        return true
    }

    // MARK: - 扩展（Addon）

    /// 重新读取并解析所有扩展。启用状态来自索引，内容来自各自的 `.add` 文件。
    private func reloadAddons() {
        var parsed: [(id: String, profile: Profile)] = []
        for entry in addons where entry.enabled {
            guard let text = ProfileCatalog.readAddon(entry.id),
                  !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { continue }
            parsed.append((entry.id, ProfileCodec.parse(text)))
        }
        activeAddonProfiles = parsed
    }

    /// 某个扩展的原文，供编辑器展示。
    func addonText(_ id: String) -> String {
        ProfileCatalog.readAddon(id) ?? ""
    }

    /// 保存扩展内容。空内容视为删除。
    @discardableResult
    func saveAddonText(_ id: String, text: String) -> Bool {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty {
            ProfileCatalog.removeAddon(id)
        } else if !ProfileCatalog.writeAddon(id, text: text) {
            return false
        }
        if let i = addons.firstIndex(where: { $0.id == id }) {
            addons[i].updatedAt = Date()
        }
        persistIndex()
        lock.lock()
        reloadAddons()
        rebuildEffective()
        persistMerged()
        lock.unlock()
        return true
    }

    /// 新建一个扩展。`content` 为空时用空白模板。
    ///
    /// 只在用户确认保存后调用：新建流程先是 sheet 编辑，取消了就什么都不留。
    @discardableResult
    func createAddon(name: String,
                     group: String = ProfileCatalog.AddonEntry.ungroupedName,
                     content: String? = nil) -> ProfileCatalog.AddonEntry? {
        let trimmed = name.trimmingCharacters(in: .whitespaces)
        let finalName = trimmed.isEmpty ? "扩展" : trimmed
        let base = finalName.lowercased().replacingOccurrences(of: " ", with: "-")
        var id = base
        var n = 1
        while addons.contains(where: { $0.id == id }) {
            n += 1
            id = "\(base)-\(n)"
        }
        let body = content ?? AddonEditor.blankTemplate
        guard ProfileCatalog.writeAddon(id, text: body) else { return nil }
        let entry = ProfileCatalog.AddonEntry(id: id, name: finalName, group: group)
        addons.append(entry)
        persistIndex()
        lock.lock()
        reloadAddons()
        rebuildEffective()
        persistMerged()
        lock.unlock()
        return entry
    }

    /// 改扩展的分组。
    func setAddonGroup(_ id: String, _ group: String) {
        guard let i = addons.firstIndex(where: { $0.id == id }) else { return }
        addons[i].group = group
        persistIndex()
    }

    /// 现有的分组名（去重、按出现顺序），供选择器用。
    var addonGroups: [String] {
        var seen = Set<String>()
        var out: [String] = [ProfileCatalog.AddonEntry.ungroupedName]
        seen.insert(ProfileCatalog.AddonEntry.ungroupedName)
        for a in addons {
            let g = a.effectiveGroup
            if seen.insert(g).inserted { out.append(g) }
        }
        return out
    }

    /// 启用/禁用一个扩展。禁用后它不参与合并，但文件保留。
    func setAddonEnabled(_ id: String, _ enabled: Bool) {
        guard let i = addons.firstIndex(where: { $0.id == id }) else { return }
        addons[i].enabled = enabled
        persistIndex()
        lock.lock()
        reloadAddons()
        rebuildEffective()
        persistMerged()
        lock.unlock()
    }

    func renameAddon(_ id: String, to name: String) {
        let trimmed = name.trimmingCharacters(in: .whitespaces)
        guard !trimmed.isEmpty, let i = addons.firstIndex(where: { $0.id == id }) else { return }
        addons[i].name = trimmed
        persistIndex()
    }

    func deleteAddon(_ id: String) {
        addons.removeAll { $0.id == id }
        ProfileCatalog.removeAddon(id)
        persistIndex()
        lock.lock()
        reloadAddons()
        rebuildEffective()
        persistMerged()
        lock.unlock()
    }

    private func persistIndex() {
        ProfileCatalog.saveIndex(.init(entries: entries, activeID: activeID, addons: addons))
    }

    /// 扩展的空白模板。与主配置同一种语法，用户可以直接照着写。
    enum AddonEditor {
        static var blankTemplate: String {
            ProfileCodec.serialize(Profile(), format: .surge)
        }
    }

    /// 当前档案是否订阅来源。
    var activeIsSubscription: Bool {
        entries.first { $0.id == activeID }?.mode == .subscription
    }

    /// 该节点是否来自远端订阅（因此刷新会被覆盖、不可编辑）。
    ///
    /// 判据是**档案模式**：订阅档案里的节点来自远端；本地档案里的节点是
    /// 用户自己写在配置文件里的，全部可编辑。
    /// 扩展来的节点单独标（见 `addonProxyNames`），不算订阅。
    func isSubscriptionProxy(_ name: String) -> Bool {
        activeIsSubscription && !addonProxyNames.contains(name)
    }

    /// 删除一个节点（任意来源：订阅节点、手写节点、本地节点）。
    /// 订阅节点删掉后，下次刷新订阅会重新出现——这一点由调用方提示用户。
    /// 删除一个节点。兼容旧调用点：转到 `deleteProxy`。
    func removeProxy(name: String) {
        _ = deleteProxy(name)
    }

    /// 更新档案的修改时间并落盘目录
    private func touchEntry(_ id: String) {
        guard let i = entries.firstIndex(where: { $0.id == id }) else { return }
        entries[i].updatedAt = Date()
        ProfileCatalog.saveIndex(.init(entries: entries, activeID: activeID))
    }

    // MARK: - 配置档案管理

    /// 切换到另一份配置。先落盘当前内容，再读入目标并同步到生效文件。
    @discardableResult
    func switchTo(_ id: String) -> Bool {
        guard id != activeID, entries.contains(where: { $0.id == id }) else { return false }
        lock.lock(); defer { lock.unlock() }
        // 订阅档案的内容只由远端拉取写入，切走时不要回写。
        if entries.first(where: { $0.id == activeID })?.mode != .subscription {
            ProfileCatalog.write(activeID, text: text)
        }
        guard let raw = ProfileCatalog.read(id) else { return false }
        activeID = id
        // profile.yaml 由 apply → persistMerged 脱敏后重写；不直接拷档案原文。
        apply(raw: raw)
        ProfileCatalog.saveIndex(.init(entries: entries, activeID: activeID))
        DispatchQueue.main.async {
            MergedVPN.shared.applyConfigLive()
        }
        return true
    }

    /// 新建一份配置。`mode` 为订阅时传 url，内容先放空模板等拉取。
    @discardableResult
    func createProfile(name: String, mode: ProfileEntry.Mode = .text,
                       url: String = "", content: String? = nil) -> ProfileEntry? {
        lock.lock()
        let id = ProfileCatalog.newID(basedOn: name, existing: entries)
        // 空模板也用自有样式：订阅内容拉回来是分段格式，模板若写成 YAML，
        // 用户在拉取前打开编辑器会看到另一种语法，与拉取后的内容对不上。
        let body = content ?? Self.blankTemplate(for: mode, url: url)
        guard ProfileCatalog.write(id, text: body) else {
            lock.unlock()
            return nil
        }
        let entry = ProfileEntry(id: id, name: name, mode: mode, url: url, updatedAt: Date())
        entries.append(entry)
        ProfileCatalog.saveIndex(.init(entries: entries, activeID: activeID))
        lock.unlock()
        ICloudProfileSync.shared.push(entry: entry, text: body)
        return entry
    }

    /// 新建配置的初始内容。
    ///
    /// 订阅用带 `#!SUBSCRIBED-CONFIG` 的空模板（尚无节点，等首次拉取填充）；
    /// 本地配置用同一套分段样式的空白模板。
    private static func blankTemplate(for mode: ProfileEntry.Mode, url: String) -> String {
        var profile = Profile()
        profile.rules = ["MATCH,DIRECT"]
        if mode == .subscription, !url.isEmpty {
            profile.managed = Profile.ManagedConfig(url: url,
                                                    interval: defaultSubscriptionInterval)
        }
        return ProfileCodec.serialize(profile, format: .surge)
    }

    @discardableResult
    func duplicateProfile(_ id: String) -> ProfileEntry? {
        guard let e = entries.first(where: { $0.id == id }),
              let body = ProfileCatalog.read(id) else { return nil }
        return createProfile(name: e.name + " 副本", mode: e.mode, url: e.url, content: body)
    }

    func renameProfile(_ id: String, to name: String) {
        let trimmed = name.trimmingCharacters(in: .whitespaces)
        guard !trimmed.isEmpty else { return }
        lock.lock()
        guard let i = entries.firstIndex(where: { $0.id == id }) else {
            lock.unlock()
            return
        }
        entries[i].name = trimmed
        entries[i].updatedAt = Date()
        let updated = entries[i]
        ProfileCatalog.saveIndex(.init(entries: entries, activeID: activeID))
        let body = (id == activeID) ? text : (ProfileCatalog.read(id) ?? "")
        lock.unlock()
        if !body.isEmpty {
            ICloudProfileSync.shared.push(entry: updated, text: body)
        }
    }

    /// 删除。删掉当前生效的那份时自动切到剩下第一条；全删光则重建默认。
    func deleteProfile(_ id: String) {
        lock.lock()
        let deleted = entries.first { $0.id == id }
        entries.removeAll { $0.id == id }
        fetchedRawByProfile.removeValue(forKey: id)
        subscriptionMarkerCache.removeValue(forKey: id)
        ProfileCatalog.remove(id)
        var recreated: ProfileEntry?
        if entries.isEmpty {
            let entry = ProfileEntry(id: "default", name: "默认配置", mode: .text,
                                     url: "", updatedAt: Date())
            ProfileCatalog.write("default", text: ProfileCatalog.blankTemplate)
            entries = [entry]
            activeID = "default"
            apply(raw: ProfileCatalog.blankTemplate)
            recreated = entry
        } else if activeID == id {
            activeID = entries[0].id
            if let raw = ProfileCatalog.read(activeID) {
                apply(raw: raw)
            }
        }
        ProfileCatalog.saveIndex(.init(entries: entries, activeID: activeID))
        lock.unlock()
        if let deleted {
            ICloudProfileSync.shared.delete(entry: deleted)
        }
        if let recreated {
            ICloudProfileSync.shared.push(entry: recreated, text: ProfileCatalog.blankTemplate)
        }
    }

    /// 导入：整份配置文本（Surge .conf 或 Clash YAML）成为一份新配置
    @discardableResult
    /// 导入外部配置：转成本项目自有样式后存盘。
    ///
    /// 存的是**转换后**的文本，不是原文——原文只作为转换输入，之后 App 只
    /// 认自有样式。转换丢了什么由调用方在预览里告知用户（`ProfileImporter`
    /// 返回的 `losses`），这里只管落盘。
    func importProfile(text raw: String,
                       name: String,
                       convertedText: String) -> ProfileEntry? {
        createProfile(name: name, mode: .text, content: convertedText)
    }

    /// 写入指定配置。若它就是当前生效的，同时更新生效文件与内存状态。
    @discardableResult
    func replace(text newText: String, profileID id: String) -> Bool {
        let parsed = ProfileCodec.parse(newText)
        lock.lock()
        // 档案原文保留完整字段（用户编辑的就是它）；扩展读的 profile.yaml
        // 由 persistMerged 统一脱敏后写，不能再直接写 newText。
        ProfileCatalog.write(id, text: newText)
        touchEntry(id)
        let syncedEntry = entries.first { $0.id == id }
        if id == activeID {
            text = newText
            profile = parsed
            rebuildEffective()
            persistMerged()
            syncSurgeSettingsIfPresent(parsed)
        }
        lock.unlock()
        if let syncedEntry {
            ICloudProfileSync.shared.push(entry: syncedEntry, text: newText)
        }
        return !parsed.rules.isEmpty
    }

    /// 合入从 iCloud Drive 拉取的远端配置。返回当前生效配置是否发生变化（用于通知 NE 热加载）。
    @discardableResult
    func applySyncedProfiles(_ remotes: [ICloudProfileSyncEngine.RemoteProfile]) -> Bool {
        guard !remotes.isEmpty else { return false }
        lock.lock(); defer { lock.unlock() }
        var activeChanged = false
        var indexDirty = false
        for remote in remotes {
            guard ProfileCatalog.write(remote.id, text: remote.content) else { continue }
            if let i = entries.firstIndex(where: { $0.id == remote.id }) {
                entries[i].name = remote.name
                entries[i].mode = remote.mode
                entries[i].url = remote.url
                entries[i].updatedAt = remote.updatedAt
            } else {
                entries.append(ProfileEntry(
                    id: remote.id,
                    name: remote.name,
                    mode: remote.mode,
                    url: remote.url,
                    updatedAt: remote.updatedAt
                ))
            }
            indexDirty = true
            if remote.id == activeID {
                apply(raw: remote.content)
                activeChanged = true
            }
        }
        if indexDirty {
            ProfileCatalog.saveIndex(.init(entries: entries, activeID: activeID))
        }
        return activeChanged
    }

    /// 启动时：当前配置是订阅且已过期，就在后台更新一次
    private func maybeAutoRefreshSubscription() {
        guard let e = entries.first(where: { $0.id == activeID }),
              e.mode == .subscription else { return }
        // 每次启动都拉：订阅内容决定哪些节点算「订阅」，不拉就会沿用
        // 旧内容（包括历史遗留的本地节点），来源判断随之失真。
        fetchSubscription(id: e.id, completion: nil)
    }

    // MARK: - 订阅

    /// 拉取订阅并落盘。完成回调在主线程。
    ///
    /// 订阅返回的是整份 Clash 配置（proxies / proxy-groups / rules 等），
    /// 直接作为这份配置的内容——不需要解析后再拼装。
    func fetchSubscription(id: String, completion: (@MainActor @Sendable (Bool) -> Void)? = nil) {
        guard let e = entries.first(where: { $0.id == id }),
              e.mode == .subscription else {
            if let completion { DispatchQueue.main.async { MainActor.assumeIsolated { completion(false) } } }
            return
        }
        guard let url = URL(string: e.url.trimmingCharacters(in: .whitespaces)),
              !e.url.isEmpty else {
            NSLog("[profile] %@", "订阅 \(id) 没有地址")
            if let completion { DispatchQueue.main.async { MainActor.assumeIsolated { completion(false) } } }
            return
        }

        // 先用 Surge 的 UA 拉。
        //
        // 机场普遍按 UA 决定返回哪种格式，而 Surge 客户端自己请求时拿到的
        // 是**原生分段配置**——恰好就是本项目的自有格式，不用转换，也就
        // 不存在转换丢字段的问题。实测 xsus 订阅这样能拿到 74 个节点、
        // 3 个组、506 条规则，比转换 YAML 那条路更干净。
        //
        // UA 必须写成真实客户端那个样子（`Surge iOS/4037 SurgeCore/6012000`）：
        // `Surge/5.0` 这类简化写法机场不认，返回的 [Proxy] 段是空的。
        Self.fetchText(url: url, userAgent: Self.surgeUserAgent) { surgeText in
            var raw = surgeText
            var parsed = raw.map { ProfileCodec.parse($0) }
            // Surge 版没有节点（有的机场只给规则模板）就当它没拿到
            if parsed?.proxies.isEmpty ?? true {
                if surgeText != nil {
                    NSLog("[profile] %@", "Surge UA 未拿到节点，回退 clash.meta")
                }
                raw = Self.fetchTextSync(url: url, userAgent: "clash.meta")
                parsed = raw.map { ProfileCodec.parse($0) }
            }

            guard let raw, let parsed,
                  !parsed.proxies.isEmpty || !parsed.rules.isEmpty else {
                NSLog("[profile] %@", "订阅 \(id) 拉取失败：两种 UA 都没拿到有效配置")
                if let completion { DispatchQueue.main.async { MainActor.assumeIsolated { completion(false) } } }
                return
            }
            // 订阅内容一律带上 `#!SUBSCRIBED-CONFIG`：它是「这份文件由远端订阅、
            // 不允许手改」的唯一标记。机场返回的原文里通常没有这一行（各家
            // 写法不一），所以由我们补；已有则按远端声明为准。
            let managedText = Self.managedSubscriptionText(
                parsed: parsed, url: e.url,
                interval: parsed.managed?.interval ?? Self.defaultSubscriptionInterval,
                strict: parsed.managed?.strict ?? false)

            // 落盘可以在后台做（不碰 UI 状态）
            ProfileCatalog.write(id, text: managedText)

            // 其余全是 `@Published` 的修改，必须在主线程：`entries` / `profile`
            // 被 SwiftUI 的视图观察着，在 URLSession 的回调线程上改会触发
            // 「在非主 actor 上修改主 actor 状态」的并发断言，直接 SIGTRAP。
            DispatchQueue.main.async {
                MainActor.assumeIsolated {
                    self.lock.lock()
                    self.fetchedRawByProfile[id] = raw
                    self.subscriptionMarkerCache.removeValue(forKey: id)
                    self.touchEntry(id)
                    let syncedEntry = self.entries.first { $0.id == id }
                    if id == self.activeID {
                        // profile.yaml 由 apply → persistMerged 脱敏后写；不要在这里
                        // 直接写订阅原文，否则 password / token 会落进扩展读的文件。
                        self.apply(raw: managedText)
                    }
                    self.lock.unlock()
                    if let syncedEntry {
                        ICloudProfileSync.shared.push(entry: syncedEntry, text: raw)
                    }
                    NSLog("[profile] %@", "订阅 \(id) 已更新：\(parsed.proxies.count) 个节点")
                    // 打开着的编辑器要跟着换内容：拉取在后台完成，编辑器若
                    // 只听 completion，创建订阅那条路径（completion 里只刷新
                    // 引擎）就会一直显示创建时的空模板。
                    NotificationCenter.default.post(name: .profileContentChanged,
                                                    object: nil,
                                                    userInfo: ["id": id])
                    completion?(true)
                }
            }
        }
    }

    /// Surge 客户端的真实 UA。机场靠它决定返回哪种格式：写成这个能拿到
    /// 原生分段配置（= 本项目自有格式），写 `Surge/5.0` 只会拿到规则模板。
    private static let surgeUserAgent = "Surge iOS/4037 SurgeCore/6012000"

    /// 异步取文本。失败或空内容回调 nil。
    private static func fetchText(url: URL, userAgent: String,
                                  completion: @escaping (String?) -> Void) {
        var req = URLRequest(url: url)
        req.timeoutInterval = 25
        req.setValue(userAgent, forHTTPHeaderField: "User-Agent")
        URLSession.shared.dataTask(with: req) { data, response, error in
            guard error == nil, let data,
                  let text = String(data: data, encoding: .utf8),
                  !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
                completion(nil)
                return
            }
            if let info = ProxyProviderLoader.extractUserinfo(from: response) {
                ProxyProviderLoader.saveUserinfo(info, for: url.absoluteString)
            }
            completion(text)
        }.resume()
    }

    /// 同步取文本，供异步回调里串联第二次请求用（已经在后台线程）。
    private static func fetchTextSync(url: URL, userAgent: String) -> String? {
        var req = URLRequest(url: url)
        req.timeoutInterval = 25
        req.setValue(userAgent, forHTTPHeaderField: "User-Agent")
        let semaphore = DispatchSemaphore(value: 0)
        var result: String?
        URLSession.shared.dataTask(with: req) { data, _, error in
            defer { semaphore.signal() }
            guard error == nil, let data,
                  let text = String(data: data, encoding: .utf8),
                  !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return }
            result = text
        }.resume()
        semaphore.wait()
        return result
    }

    /// 最近一次拉取到的订阅原文（机场原样返回的内容），供转换对比预览用。
    private var fetchedRawByProfile: [String: String] = [:]

    func lastFetchedRaw(for id: String) -> String? { fetchedRawByProfile[id] }

    /// 订阅配置的落盘文本：保证首行有 `#!SUBSCRIBED-CONFIG <url> interval=… strict=…`。
    ///
    /// 原文里已经有这一行时整段照用（那是服务端声明的拉取策略）；没有则按
    /// 条目的订阅地址与默认周期补一行。
    private static let defaultSubscriptionInterval = 86400

    private static func managedSubscriptionText(parsed: Profile,
                                                url: String,
                                                interval: Int,
                                                strict: Bool) -> String {
        var copy = parsed
        copy.managed = parsed.managed ?? Profile.ManagedConfig(url: url, interval: interval, strict: strict)
        return ProfileCodec.serialize(copy, format: .surge)
    }

    /// 文本是否带订阅标记（本项目 `#!SUBSCRIBED-CONFIG`，或 Surge 的旧写法）。
    static func hasSubscriptionMarker(_ text: String) -> Bool {
        text.hasPrefix("#!SUBSCRIBED-CONFIG") || text.hasPrefix("#!MANAGED-CONFIG")
    }

    private var subscriptionMarkerCache: [String: (updatedAt: Date, hasMarker: Bool)] = [:]

    /// 能否在文本编辑器里改这份档案。
    ///
    /// 两条都满足才行：本地档案（mode == .text），且文本里没有
    /// `#!SUBSCRIBED-CONFIG`——订阅配置改了下次拉取就覆盖，等于白改。
    func canEditAsText(_ entry: ProfileEntry) -> Bool {
        guard entry.editableAsText else { return false }
        if entry.id == activeID {
            return !Self.hasSubscriptionMarker(text)
        }
        if let cached = subscriptionMarkerCache[entry.id], cached.updatedAt == entry.updatedAt {
            return !cached.hasMarker
        }
        let hasMarker: Bool
        if let url = ProfileCatalog.fileURL(for: entry.id),
           let fh = try? FileHandle(forReadingFrom: url) {
            let prefixData = (try? fh.read(upToCount: 32)) ?? Data()
            try? fh.close()
            let prefix = String(decoding: prefixData, as: UTF8.self)
            hasMarker = Self.hasSubscriptionMarker(prefix)
        } else {
            hasMarker = false
        }
        subscriptionMarkerCache[entry.id] = (entry.updatedAt, hasMarker)
        return !hasMarker
    }

    /// 导出/编辑器读取配置文本（保留 `[MITM]` 的 `ca-p12` 与 `ca-passphrase`，与 Surge 一致）。
    func exportText(_ id: String) -> String? {
        id == activeID ? text : ProfileCatalog.read(id)
    }

    // MARK: - 默认档案

    /// 首次运行时写入的默认档案。
    ///
    /// 只包含「让三条隧道各自的网段能通」的最小规则集——这些值
    /// 来自各引擎的配置（WG 的 allowedIPs、TS 的 CGNAT 段），
    /// 写出来是为了让用户**看见**它们也是一条条规则，可以改、可以删。
    ///
    /// 不预置任何企业内网规则：那些属于 SDP 服务端下发的内容。
    static func defaultProfile() -> Profile {
        // 不预置任何节点：节点是用户数据，由配置文件决定有什么。
        // 早先这里写死了 SDP / WG / TS 三个节点和两条网段规则，等于把
        // 「用哪几条隧道」编码进了程序——配置里删掉它们，界面照样显示。
        //
        // 只留 MATCH,DIRECT：保证任何时候都有一条兜底规则，不会因为
        // 规则缺失把流量丢进不存在的出口。
        var p = Profile()
        p.rules = ["MATCH,DIRECT"]
        return p
    }

}

extension Notification.Name {
    /// 某份档案的内容被后台改写（订阅拉取），`userInfo["id"]` 是档案 id
    static let profileContentChanged = Notification.Name("sdp.profile.contentChanged")
}

extension Notification.Name {
    /// 规则页标题栏的「添加规则」
    static let ruleAdd = Notification.Name("sdp.rule.add")
    /// 规则页标题栏「更多」里的「重置规则命中计数」
    static let ruleResetHits = Notification.Name("sdp.rule.resetHits")
}
