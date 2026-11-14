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

    private let lock = NSLock()
    private var loaded = false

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
            profile = ProfileYAML.parse(raw)
            rebuildEffective()
        } else {
            // 首次运行：写入默认档案。默认内容只是「能跑通」的最小集，
            // 不预置任何企业内网规则——那些属于用户数据。
            let defaults = Self.defaultProfile()
            let s = ProfileYAML.serialize(defaults)
            text = s
            profile = defaults
            rebuildEffective()
            persist(s)
        }
        // 诊断：把这个结果写进容器日志，方便确认 load 到底跑没跑
        if let url = SharedStore.fileURL("profile-debug.log") {
            let msg = "load: loaded=\(loaded) proxies=\(profile.proxies.count) rules=\(profile.rules.count) containerPath=\(Self.containerPath) userVisible=\(Self.userVisibleURL?.path ?? "nil")\n"
            if let h = try? FileHandle(forWritingTo: url) {
                h.seekToEndOfFile(); h.write(Data(msg.utf8)); try? h.close()
            } else {
                try? msg.write(to: url, atomically: true, encoding: .utf8)
            }
        }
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

    /// 重算展开视图。配置变更或订阅刷新后调用。
    private func rebuildEffective() {
        effective = profile.expanded { _, url in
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
            for (_, url) in ruleSets.sorted(by: { $0.key < $1.key })
            where RuleSetLoader.isStale(source: url) {
                _ = RuleSetLoader.load(source: url)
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
        // 只有一份文件。两份会在「哪份是权威」上产生歧义，
        // 而且沙箱内那份扩展根本读不到。
        guard let url = Self.userVisibleURL else { return }
        try? content.write(to: url, atomically: true, encoding: .utf8)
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
        var p = Profile()
        p.proxies = [
            .init(name: "SDP", type: "sdp"),
            .init(name: "WG", type: "wireguard"),
            .init(name: "TS", type: "tailscale"),
        ]
        p.rules = [
            // Tailscale 的 CGNAT 段固定，先写出来
            "IP-CIDR,100.64.0.0/10,TS",
            // WireGuard 的 allowedIPs 由用户配置决定，默认常见值
            "IP-CIDR,10.0.0.0/24,WG",
            // 其余一律直连：不经隧道，不会因规则缺失而断网
            "MATCH,DIRECT",
        ]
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
