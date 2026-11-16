import Foundation
import Combine

/// 配置档案的读写。
///
/// 规则、代理、策略组都只存在于这一个 YAML 文件里——它们是**用户数据**，
/// 不是代码常量。这样用户能直接看到实际生效的全部规则，也能手改、
/// 导出、同步。
///
/// 存两份：
/// - App Group 里一份，扩展读它（沙箱进程只能访问容器）
/// - 用户可见位置一份，供编辑与备份
final class ProfileStore: ObservableObject, @unchecked Sendable {
    static let shared = ProfileStore()

    /// 当前档案
    @Published private(set) var profile = Profile()
    /// 展开订阅后的配置：proxies 含订阅节点，策略组的 use 已展开成成员。
    ///
    /// UI 显示与规则里的策略选择都必须用它——原始 profile 的组是空的
    /// （成员在 proxy-providers 里），选不到、也显示不出来。
    @Published private(set) var effective = Profile()
    /// 原始 YAML 文本（界面文本框直接编辑它）
    @Published private(set) var text = ""

    /// 全部配置档案
    @Published private(set) var entries: [ProfileEntry] = []
    /// 当前生效的档案 id
    @Published private(set) var activeID = ""

    private let lock = NSLock()
    private var loaded = false

    /// App 侧本地节点（SDP / TG / WG 等）。订阅刷新会整份覆盖 profile.yaml，
    /// 本地节点不能写进订阅内容里，否则下次刷新就丢；所以单独存，加载/刷新时
    /// 合并进 proxies，再序列化进扩展读的 profile.yaml。
    private static let localProxiesKey = "sdp.merged.localProxies"
    private var localProxies: [String: [String: String]] = [:]

    private init() {}

    // MARK: - 路径

    /// 扩展读的那份（App Group 容器内）
    static var containerPath: String {
        SharedStore.fileURL("profile.yaml")?.path ?? ""
    }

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
        if let saved = UserDefaults.standard.dictionary(forKey: Self.localProxiesKey)
            as? [String: [String: String]] {
            localProxies = saved
        }

        // 先建目录：老版本只有单个 profile.yaml，这里把它收编成 default
        let idx = ProfileCatalog.migrateIfNeeded()
        entries = idx.entries
        activeID = idx.activeID
        if let s = ProfileCatalog.read(idx.activeID) {
            ProfileCatalog.activate(idx.activeID)
            apply(raw: s)
            maybeAutoRefreshSubscription()
            logLoadDiagnostics()
            return
        }
        // 当前 id 没有内容文件（比如刚建的订阅配置）：照常读生效文件
        // 兜底，最后统一触发一次订阅拉取。

        // 优先读用户可见位置（用户可能手工编辑过），没有再读容器内
        var raw: String?
        if let url = Self.userVisibleURL, let s = try? String(contentsOf: url, encoding: .utf8) {
            raw = s
        } else if !Self.containerPath.isEmpty,
                  let s = try? String(contentsOfFile: Self.containerPath, encoding: .utf8) {
            raw = s
        }

        if let raw, !raw.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            text = raw
            let parsedProfile = ProfileYAML.parse(raw)
            subscribedProxyNames = Set(parsedProfile.proxies.map(\.name))
            profile = parsedProfile
            pruneShadowedLocalProxies()
            mergeLocalProxies()
            rebuildEffective()
            persistMerged()
        } else {
            // 首次运行：写入默认档案。默认内容只是「能跑通」的最小集，
            // 不预置任何企业内网规则——那些属于用户数据。
            let defaults = Self.defaultProfile()
            let s = ProfileYAML.serialize(defaults)
            text = s
            profile = defaults
            mergeLocalProxies()
            rebuildEffective()
            persist(s)
        }
        // 订阅配置按更新周期自动拉取。放在这里而不是某个分支里：
        // 内容文件可能还不存在（刚建的订阅），走哪条路径都要触发。
        maybeAutoRefreshSubscription()

        logLoadDiagnostics()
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

    /// 诊断：把解析结果写进容器日志，方便确认 load 到底跑没跑
    private func logLoadDiagnostics() {
        guard let url = SharedStore.fileURL("profile-debug.log") else { return }
        let msg = "load: proxies=\(profile.proxies.count) rules=\(profile.rules.count)\n"
        if let h = try? FileHandle(forWritingTo: url) {
            h.seekToEndOfFile(); h.write(Data(msg.utf8)); try? h.close()
        } else {
            try? msg.write(to: url, atomically: true, encoding: .utf8)
        }
    }

    /// 用一段 YAML 更新内存状态（不改磁盘目录）
    private func apply(raw: String) {
        text = raw
        let parsedProfile = sanitize(ProfileYAML.parse(raw))
        let recorded = subscribedNamesByProfile[activeID] ?? []
        subscribedProxyNames = recorded.isEmpty
            ? Set(parsedProfile.proxies.map(\.name))
            : Set(recorded)
        profile = parsedProfile
        pruneShadowedLocalProxies()
        mergeLocalProxies()
        rebuildEffective()
        persistMerged()
    }

    /// 重算展开视图。配置变更或订阅刷新后调用。
    private func rebuildEffective() {
        mergeLocalProxies()
        var merged = profile
        merged.proxies = mergedProxies
        effective = merged.expanded { _, url in
            ProxyProviderLoader.cached(url: url)
        }
    }

    /// 拉取所有订阅源并写缓存。由 App 在载入/保存配置后调用。
    ///
    /// 放在 App 而不是扩展里是因为：扩展启动时隧道还没起来，我们自己的
    /// DNS 接管正在初始化，此时拉订阅会全部超时（实测 4 个源全返回 0）。
    func refreshProviders() {
        let providers = profile.proxyProviders
        let ruleSets = profile.ruleProviders
        guard !providers.isEmpty || !ruleSets.isEmpty else { return }

        DispatchQueue.global(qos: .utility).async {
            var refreshedProviders = 0
            for (name, provider) in providers.sorted(by: { $0.key < $1.key })
            where ProxyProviderLoader.isStale(url: provider.url, interval: provider.interval) {
                _ = ProxyProviderLoader.refresh(name: name, url: provider.url,
                                                 filter: provider.filter,
                                                 excludeFilter: provider.excludeFilter)
                refreshedProviders += 1
            }

            var refreshedSets = 0
            for (_, p) in ruleSets.sorted(by: { $0.key < $1.key })
            where RuleSetLoader.isStale(source: p.url) {
                _ = RuleSetLoader.load(source: p.url, behavior: p.behavior)
                refreshedSets += 1
            }

            guard refreshedProviders > 0 || refreshedSets > 0 else { return }
            NSLog("[provider] %@", "已刷新 \(refreshedProviders) 个订阅源、\(refreshedSets) 个规则集")
            DispatchQueue.main.async {
                self.rebuildEffective()
                NotificationCenter.default.post(name: .providerRefreshed, object: nil)
            }
        }
    }

    func mergedProfile() -> Profile {
        var result = profile
        guard let cfg = SharedStore.readConfig() else { return result }

        for i in result.proxies.indices {
            let p = result.proxies[i]
            // 与扩展同样的查找顺序：代理名 → 内部 kind 名
            let kind = ["wireguard": "wg", "tailscale": "ts", "sdp": "sdp"][p.type.lowercased()]
                ?? p.type.lowercased()
            var merged = p.fields
            for key in [p.name, kind] {
                guard let runtime = cfg[key] as? [String: Any] else { continue }
                for (k, v) in runtime { merged[k] = Self.describe(v) }
                break
            }
            result.proxies[i].fields = merged
        }
        return result
    }

    /// 把运行时配置里的值转成配置文件里的写法。
    /// 数组用逗号连接（`allowedIPs: a, b`），其余照原样。
    private static func describe(_ v: Any) -> String {
        if let arr = v as? [String] { return arr.joined(separator: ",") }
        if let n = v as? Int { return String(n) }
        if let b = v as? Bool { return b ? "true" : "false" }
        if let s = v as? String { return s }
        return ""
    }

    /// 从磁盘重新读（丢弃内存中的值）
    func reload() {
        lock.lock()
        loaded = false
        lock.unlock()
        load()
    }

    /// 用一段新的 YAML 文本替换当前档案。
    /// 返回解析结果是否包含有效规则（供界面提示）。
    @discardableResult
    func replace(text newText: String) -> Bool {
        let parsed = ProfileYAML.parse(newText)
        lock.lock()
        text = newText
        profile = parsed
        rebuildEffective()
        persist(newText)
        lock.unlock()
        return !parsed.rules.isEmpty
    }

    /// 校验一段 YAML，返回问题描述（空数组表示没问题）
    func validate(_ candidate: String) -> [String] {
        var problems: [String] = []
        let parsed = ProfileYAML.parse(candidate)

        if parsed.rules.isEmpty {
            problems.append("没有任何规则：所有流量都会走系统默认路由")
        }
        let hasMatch = parsed.rules.contains {
            ProfileRule.parse($0)?.kind == .match
        }
        if !hasMatch {
            problems.append("缺少 MATCH 兜底规则：未命中的流量将直连")
        }

        // 规则里引用的策略必须存在
        let known = Set(parsed.proxies.map(\.name) + parsed.proxyGroups.map(\.name)
                        + ["DIRECT", "REJECT"])
        for line in parsed.rules {
            guard let r = ProfileRule.parse(line) else {
                problems.append("无法解析的规则：\(line)")
                continue
            }
            if !known.contains(r.policy) {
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
    private func persistMerged() {
        guard let url = Self.userVisibleURL else { return }
        mergeLocalProxies()
        var snapshot = profile
        snapshot.proxies = mergedProxies
        let merged = ProfileYAML.serialize(snapshot)
        try? merged.write(to: url, atomically: true, encoding: .utf8)
    }

    /// 把 App 侧本地节点合并进当前 profile（订阅原文 -> 运行配置）。
    /// 订阅内容里出现的节点名（合并本地节点之前的原始档案）。
    /// 「本地还是订阅」必须以此为准：只看 localProxies 会把「曾经存过本地的
    /// 订阅节点」误判成本地，进而允许编辑。
    private(set) var subscribedProxyNames: Set<String> = []
    /// 每个档案最近一次「订阅链接返回的节点名」。这是唯一可信的来源：
    /// 文件里可能有历史遗留的本地节点，不能拿来判断。
    private static let subscribedNamesKey = "profile.subscribedNames"
    private var subscribedNamesByProfile: [String: [String]] {
        get { UserDefaults.standard.dictionary(forKey: Self.subscribedNamesKey) as? [String: [String]] ?? [:] }
        set { UserDefaults.standard.set(newValue, forKey: Self.subscribedNamesKey) }
    }

    /// 合并后的节点列表（订阅原文 + 本地节点），只存在内存里。
    /// profile 永远是订阅原文，绝不能被本地节点污染——否则下次载入时
    /// 本地节点会被当成订阅内容，来源判断全错。
    private(set) var mergedProxies: [Profile.Proxy] = []

    /// 历史遗留：旧版本把本地原生节点写进了 profile.yaml（运行缓存）。
    /// 载入时把「本地也有、且类型是原生」的节点从订阅内容里剔除，
    /// 它们会由 mergeLocalProxies 重新加回来，来源标记因此正确。
    /// 原生节点（sdp/wg/ts/zt/et/openvpn）永远属于本地，订阅内容里不该有。
    /// 旧版本把合并结果写回了订阅文件，导致它们混在订阅内容里；载入时统一
    /// 迁回 localProxies 并从订阅内容剔除，来源标记随之正确。
    private func sanitize(_ parsed: Profile) -> Profile {
        var out = parsed
        var changed = false
        out.proxies.removeAll { p in
            guard NativeProxyTypes.entry(for: p.type) != nil else { return false }
            if localProxies[p.name] == nil {
                var stored = p.fields
                stored["type"] = p.type
                localProxies[p.name] = stored
                changed = true
            }
            return true
        }
        if changed {
            UserDefaults.standard.set(localProxies, forKey: Self.localProxiesKey)
        }
        return out
    }

    private func mergeLocalProxies() {
        var list = profile.proxies
        for (name, stored) in localProxies {
            guard let type = stored["type"], !type.isEmpty else { continue }
            var fields = stored
            fields.removeValue(forKey: "type")
            let proxy = Profile.Proxy(name: name, type: type, fields: fields)
            if let i = list.firstIndex(where: { $0.name == name }) {
                list[i] = proxy
            } else {
                list.append(proxy)
            }
        }
        mergedProxies = list
    }

    /// 新增/更新一个本地节点（SDP / TS / WG），并立即同步给扩展。
    func upsertLocalProxy(_ proxy: Profile.Proxy) {
        lock.lock(); defer { lock.unlock() }
        var stored = proxy.fields
        stored["type"] = proxy.type
        localProxies[proxy.name] = stored
        UserDefaults.standard.set(localProxies, forKey: Self.localProxiesKey)
        mergeLocalProxies()
        rebuildEffective()
        persistMerged()
    }

    /// 删除一个本地节点（对应的 SDP / WG / TS 配置被删除时调用）。
    /// 只动本地节点；订阅里同名的节点会在下次载入时重新合并。
    func removeLocalProxy(name: String) {
        lock.lock(); defer { lock.unlock() }
        guard localProxies.removeValue(forKey: name) != nil else { return }
        UserDefaults.standard.set(localProxies, forKey: Self.localProxiesKey)
        profile.proxies.removeAll { $0.name == name }
        rebuildEffective()
        persistMerged()
    }

    /// 该节点是否由本地维护（App 内新建/登录写入），而不是订阅内容。
    /// 订阅档案里的普通节点一律算订阅；本地节点单独存 localProxies。
    func isLocalProxy(_ name: String) -> Bool {
        localProxies[name] != nil && !subscribedProxyNames.contains(name)
    }

    /// 订阅内容里已存在的同名节点，本地记录没有意义（会被订阅覆盖），
    /// 清掉它，避免历史脏数据把它长期标成「本地」。
    private func pruneShadowedLocalProxies() {
        let shadowed = localProxies.keys.filter { subscribedProxyNames.contains($0) }
        guard !shadowed.isEmpty else { return }
        for name in shadowed { localProxies.removeValue(forKey: name) }
        UserDefaults.standard.set(localProxies, forKey: Self.localProxiesKey)
    }

    /// 当前档案是否订阅来源。
    var activeIsSubscription: Bool {
        entries.first { $0.id == activeID }?.mode == .subscription
    }

    /// 删除一个节点（任意来源：订阅节点、手写节点、本地节点）。
    /// 订阅节点删掉后，下次刷新订阅会重新出现——这一点由调用方提示用户。
    func removeProxy(name: String) {
        lock.lock(); defer { lock.unlock() }
        localProxies.removeValue(forKey: name)
        UserDefaults.standard.set(localProxies, forKey: Self.localProxiesKey)
        profile.proxies.removeAll { $0.name == name }
        // 组里也一并摘掉，否则规则引用到组时会落到空成员
        for i in profile.proxyGroups.indices {
            profile.proxyGroups[i].proxies.removeAll { $0 == name }
        }
        rebuildEffective()
        persistMerged()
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
        ProfileCatalog.write(activeID, text: text)
        guard let raw = ProfileCatalog.read(id) else { return false }
        activeID = id
        ProfileCatalog.activate(id)
        apply(raw: raw)
        ProfileCatalog.saveIndex(.init(entries: entries, activeID: activeID))
        return true
    }

    /// 新建一份配置。`mode` 为订阅时传 url，内容先放空模板等拉取。
    @discardableResult
    func createProfile(name: String, mode: ProfileEntry.Mode = .text,
                       url: String = "", content: String? = nil) -> ProfileEntry? {
        lock.lock(); defer { lock.unlock() }
        let id = ProfileCatalog.newID(basedOn: name, existing: entries)
        let body = content ?? (mode == .subscription ? "proxies:\nrules:\n  - MATCH,DIRECT\n"
                                                     : ProfileCatalog.blankTemplate)
        guard ProfileCatalog.write(id, text: body) else { return nil }
        let entry = ProfileEntry(id: id, name: name, mode: mode, url: url, updatedAt: Date())
        entries.append(entry)
        ProfileCatalog.saveIndex(.init(entries: entries, activeID: activeID))
        return entry
    }

    @discardableResult
    func duplicateProfile(_ id: String) -> ProfileEntry? {
        guard let e = entries.first(where: { $0.id == id }),
              let body = ProfileCatalog.read(id) else { return nil }
        return createProfile(name: e.name + " 副本", mode: e.mode, url: e.url, content: body)
    }

    func renameProfile(_ id: String, to name: String) {
        let trimmed = name.trimmingCharacters(in: .whitespaces)
        guard !trimmed.isEmpty, let i = entries.firstIndex(where: { $0.id == id }) else { return }
        lock.lock(); defer { lock.unlock() }
        entries[i].name = trimmed
        ProfileCatalog.saveIndex(.init(entries: entries, activeID: activeID))
    }

    /// 删除。删掉当前生效的那份时自动切到剩下第一条；全删光则重建默认。
    func deleteProfile(_ id: String) {
        lock.lock(); defer { lock.unlock() }
        entries.removeAll { $0.id == id }
        ProfileCatalog.remove(id)
        if entries.isEmpty {
            let entry = ProfileEntry(id: "default", name: "默认配置", mode: .text,
                                     url: "", updatedAt: Date())
            ProfileCatalog.write("default", text: ProfileCatalog.blankTemplate)
            entries = [entry]
            activeID = "default"
            ProfileCatalog.activate("default")
            apply(raw: ProfileCatalog.blankTemplate)
        } else if activeID == id {
            activeID = entries[0].id
            if let raw = ProfileCatalog.read(activeID) {
                ProfileCatalog.activate(activeID)
                apply(raw: raw)
            }
        }
        ProfileCatalog.saveIndex(.init(entries: entries, activeID: activeID))
    }

    /// 导入：整份 YAML 文本成为一份新配置
    @discardableResult
    func importProfile(text raw: String, name: String) -> ProfileEntry? {
        createProfile(name: name, mode: .text, content: raw)
    }

    /// 写入指定配置。若它就是当前生效的，同时更新生效文件与内存状态。
    @discardableResult
    func replace(text newText: String, profileID id: String) -> Bool {
        let parsed = ProfileYAML.parse(newText)
        lock.lock(); defer { lock.unlock() }
        ProfileCatalog.write(id, text: newText)
        touchEntry(id)
        guard id == activeID else { return !parsed.rules.isEmpty }
        text = newText
        profile = parsed
        rebuildEffective()
        if let url = Self.userVisibleURL {
            try? newText.write(to: url, atomically: true, encoding: .utf8)
        }
        return !parsed.rules.isEmpty
    }

    /// 启动时：当前配置是订阅且已过期，就在后台更新一次
    private func maybeAutoRefreshSubscription() {
        guard let e = entries.first(where: { $0.id == activeID }),
              e.mode == .subscription else { return }
        let age = Date().timeIntervalSince(e.updatedAt)
        // updatedAt 由 JSONEncoder 以 2001 为基准编码，解码回来是正确时间
        guard age > 3600 else { return }
        NSLog("[profile] %@", "订阅「\(e.name)」已 \(Int(age / 60)) 分钟未更新，后台拉取")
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

        var req = URLRequest(url: url)
        req.timeoutInterval = 25
        // 机场订阅普遍按 UA 区分返回内容，非 Clash UA 可能拿到网页或空
        req.setValue("clash.meta", forHTTPHeaderField: "User-Agent")

        URLSession.shared.dataTask(with: req) { data, _, error in
            guard error == nil, let data,
                  let raw = String(data: data, encoding: .utf8),
                  !raw.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
                NSLog("[profile] %@", "订阅 \(id) 拉取失败: \(error?.localizedDescription ?? "空内容")")
                if let completion { DispatchQueue.main.async { MainActor.assumeIsolated { completion(false) } } }
                return
            }
            let parsed = ProfileYAML.parse(raw)
            guard !parsed.proxies.isEmpty || !parsed.rules.isEmpty else {
                NSLog("[profile] %@", "订阅 \(id) 内容不是有效配置（无 proxies / rules）")
                if let completion { DispatchQueue.main.async { MainActor.assumeIsolated { completion(false) } } }
                return
            }

            self.lock.lock()
            var names = self.subscribedNamesByProfile
            names[id] = parsed.proxies.map(\.name)
            self.subscribedNamesByProfile = names
            ProfileCatalog.write(id, text: raw)
            self.touchEntry(id)
            if id == self.activeID {
                if let dst = ProfileCatalog.activeFile {
                    try? raw.write(to: dst, atomically: true, encoding: .utf8)
                }
                self.apply(raw: raw)
            }
            self.lock.unlock()

            NSLog("[profile] %@", "订阅 \(id) 已更新：\(parsed.proxies.count) 个节点")
            if let completion { DispatchQueue.main.async { MainActor.assumeIsolated { completion(true) } } }
        }.resume()
    }

    /// 订阅的地址（供 UI 显示/编辑）
    func subscriptionURL(_ id: String) -> String? {
        entries.first { $0.id == id }.flatMap { $0.mode == .subscription ? $0.url : nil }
    }

    /// 导出：写到临时目录，交给调用方弹保存面板
    func exportText(_ id: String) -> String? {
        if id == activeID { return text }
        return ProfileCatalog.read(id)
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
    /// 配置页的「保存」按钮
    static let profileSave = Notification.Name("sdp.profile.save")
    /// 配置页的「重新载入」按钮
    static let profileReload = Notification.Name("sdp.profile.reload")
    /// 订阅源刷新完成
    static let providerRefreshed = Notification.Name("sdp.provider.refreshed")
}

extension Notification.Name {
    /// 规则页标题栏的「添加规则」
    static let ruleAdd = Notification.Name("sdp.rule.add")
}
