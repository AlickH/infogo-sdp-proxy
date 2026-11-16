import Foundation
import NetworkExtension

/// 合并后的唯一 VPN 配置持有者。
///
/// 三个 UI 开关（SDP 代理 / WireGuard / Tailscale）在旧架构里各建一条 VPN；
/// 合并后它们只是 `features` 里的三个布尔位，共用同一条隧道、同一个
/// `NETunnelProviderManager`。三个 Manager 类保留为门面，负责自己的配置与状态解析，
/// 但 providerConfiguration 一律从这里生成。
///
/// 状态持久化到 UserDefaults：App 每次启动都是新进程，而三个 Manager 的
/// `autoStartIfConfigured()` 调用顺序不定，不能让先跑的那个把 features 覆盖成只有自己。
/// `_features` / `_configs` 全部由 NSLock 保护，`UserDefaults` 本身线程安全，
/// 因此 `@unchecked Sendable` 成立（Swift 6 严格并发要求静态单例可发送）。
final class MergedTunnel: @unchecked Sendable {
    static let shared = MergedTunnel()
    /// 与旧的 SystemExtension（.ne/.wg/.ts）不同的全新 bundle ID，
    /// 避免和 sysextd 数据库里残留的旧记录撞 ID 导致 app extension 无法注册。
    static let extensionID = "com.alick.sdp-proxy.tunnel"

    private static let featuresKey = "sdp.merged.features"
    private static let configsKey = "sdp.merged.configs"
    /// 用户指定的直连网段：命中这些网段的流量不进任何隧道，直接走物理网卡。
    private static let directKey = "sdp.merged.directRoutes"
    /// 完整分流规则（数组，按顺序生效）。格式见 RuleEngine.build 的说明。
    private static let rulesKey = "sdp.merged.rules"
    /// 节点列表（可被规则引用的出站目标）
    /// 通用设置里的「跳过代理」列表（相当于 Surge 的 skip-proxy）：
    /// 命中这些地址/网段的流量永远不走隧道，由物理网卡直连。
    private static let skipProxyKey = "sdp.merged.skipProxy"
    /// 策略组的手动选择（组名 → 成员名）
    private static let selectionsKey = "sdp.merged.selections"

    private let lock = NSLock()
    private var _features: Set<String>
    private var _configs: [String: [String: Any]]
    private var _directRoutes: [String]
    private var _rules: [[String: String]]
    private var _skipProxy: [String]
    private var _selections: [String: String]

    private init() {
        let d = UserDefaults.standard
        _features = Set(d.stringArray(forKey: Self.featuresKey) ?? [])
        _configs = (d.dictionary(forKey: Self.configsKey) as? [String: [String: Any]]) ?? [:]
        _directRoutes = d.stringArray(forKey: Self.directKey) ?? []
        _rules = (d.array(forKey: Self.rulesKey) as? [[String: String]]) ?? []
        _skipProxy = d.stringArray(forKey: Self.skipProxyKey) ?? []
        _selections = (d.dictionary(forKey: Self.selectionsKey) as? [String: String]) ?? [:]
    }

    private func persistLocked() {
        let d = UserDefaults.standard
        d.set(_features.sorted(), forKey: Self.featuresKey)
        d.set(_configs, forKey: Self.configsKey)
        d.set(_directRoutes, forKey: Self.directKey)
        d.set(_rules, forKey: Self.rulesKey)
        d.set(_skipProxy, forKey: Self.skipProxyKey)
        d.set(_selections, forKey: Self.selectionsKey)
        // 同时写共享文件：扩展读它来应用配置。
        // 扩展是沙箱进程，读不到本进程的 UserDefaults。
        SharedStore.writeConfig(providerConfigurationLocked())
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
        var out: [String: Any] = ["features": _features.sorted()]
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
        out["selections"] = _selections
        return out
    }

    /// 开关某个功能；传 config 时同时更新该功能自己的配置
    func set(_ name: String, enabled: Bool, config: [String: Any]? = nil) {
        lock.lock(); defer { lock.unlock() }
        if enabled {
            _features.insert(name)
            if let config {
                _configs[name] = config
                if let proxy = Self.localProxy(name: name, config: config) {
                    ProfileStore.shared.upsertLocalProxy(proxy)
                }
            }
        } else {
            _features.remove(name)
        }
        persistLocked()
    }

    /// SDP / TS / WG 在 profile.proxies 里的本地节点。
    /// 引擎只从 profile.proxies 建；这三个不能再只存在于 ne-config 的 feature 通道。
    private static func localProxy(name: String, config: [String: Any]) -> Profile.Proxy? {
        switch name.lowercased() {
        case "sdp":
            // SDP 就是 SDP：原生的 sdp dialer（Gateway.dial），不是 socks5 本地代理。
            var fields: [String: String] = [:]
            for (k, v) in config { fields[k] = describe(v) }
            if fields["gateway"] == nil,
               let gw = fields["gateways"]?.split(separator: ",").first {
                fields["gateway"] = String(gw)
            }
            return Profile.Proxy(name: "sdp", type: "sdp", fields: fields)
        case "wg":
            var fields: [String: String] = [:]
            for (k, v) in config { fields[k] = describe(v) }
            return Profile.Proxy(name: "wg", type: "wireguard", fields: fields)
        case "ts":
            var fields: [String: String] = [:]
            for (k, v) in config { fields[k] = describe(v) }
            return Profile.Proxy(name: "ts", type: "tailscale", fields: fields)
        default:
            return nil
        }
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

    /// 只写某个节点的配置，不动 features / 节点列表。
    ///
    /// 与 `set(_:enabled:config:)` 的区别：那个是「开关功能」的语义，
    /// 会把 name 塞进 features。节点配置更新（比如改了 WG 的对端）
    /// 不该改变功能开关状态，也不该把节点 id 当成功能名写进 features。
    func setNodeConfig(_ id: String, config: [String: Any]) {
        lock.lock(); defer { lock.unlock() }
        _configs[id] = config
        if let proxy = Self.localProxy(name: id, config: config) {
            ProfileStore.shared.upsertLocalProxy(proxy)
        }
        persistLocked()
    }

    /// 启动时把共享配置文件与 UserDefaults 对齐。
    ///
    /// 为什么需要：`ne-config.json` 是**派生数据**，只有 `set()` 或
    /// `applyFeaturesLive()` 被调用时才会重写。如果配置是在 App 未运行时
    /// 被改的（命令行 defaults、或上次退出前最后一步没来得及写），
    /// 文件里就会留着与 UserDefaults 不一致的旧内容——扩展读的是文件，
    /// 于是按旧规则跑。曾出现过配置文件残留 `FINAL → reject`，
    /// 导致 WG/TS 的流量全被丢弃、看起来像功能失效。
    ///
    /// 启动时无条件按内存状态重写一次，让文件永远反映真实配置。
    func syncSharedConfig() {
        lock.lock(); defer { lock.unlock() }
        SharedStore.writeConfig(providerConfigurationLocked())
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
        lock.lock(); defer { lock.unlock() }
        if let member { _selections[group] = member }
        else { _selections.removeValue(forKey: group) }
        persistLocked()
    }

    var selections: [String: String] {
        lock.lock(); defer { lock.unlock() }
        return _selections
    }

    /// 跳过代理的地址/网段（相当于 Surge 的 skip-proxy）
    var skipProxy: [String] {
        lock.lock(); defer { lock.unlock() }
        return _skipProxy
    }

    func setSkipProxy(_ list: [String]) {
        lock.lock(); defer { lock.unlock() }
        _skipProxy = list
        persistLocked()
    }

    /// 完整分流规则（按顺序生效）
    var routingRules: [[String: String]] {
        lock.lock(); defer { lock.unlock() }
        return _rules
    }

    func setRoutingRules(_ list: [[String: String]]) {
        lock.lock(); defer { lock.unlock() }
        _rules = list
        persistLocked()
    }

    func setDirectRoutes(_ list: [String]) {
        lock.lock(); defer { lock.unlock() }
        _directRoutes = list
        persistLocked()
    }

    var features: Set<String> {
        lock.lock(); defer { lock.unlock() }
        return _features
    }

    /// UI 开关的唯一真相：合并后三个 Manager 共用一条 VPN，
    /// 不能拿「隧道已连接」当成「本功能已启用」。
    func isEnabled(_ name: String) -> Bool { features.contains(name) }

    var isEmpty: Bool { features.isEmpty }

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

    /// 迁移：删掉旧架构里 .wg / .ts 两条 VPN 配置。
    /// 合并后它们的扩展二进制已不在 App 里，留着会和新隧道抢路由、且永远连不上。
    static func cleanupLegacyConfigs(completion: @escaping @MainActor () -> Void) {
        let legacy: Set<String> = ["com.alick.sdp-proxy.wg", "com.alick.sdp-proxy.ts"]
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

    /// 不带引擎名的命令：扩展会广播给所有引擎，取第一个非空回复。
    /// 用于「节点名由用户随便改」的场景（例如 Tailscale 节点叫「测试TS」），
    /// 避免命令前缀写死导致消息被静默丢弃。
    static func broadcast(_ body: String) -> Data {
        Data(body.utf8)
    }
}

/// 一个可被规则引用的节点。
///
/// 合并架构里「功能」和「节点」是两层概念：
/// - **功能**（sdp / wg / ts）决定用哪种协议，各自有配置表单
/// - **节点**（node）是规则里可以被指名的出站目标
///
/// 当前实现里一个功能只对应一个节点（name == 功能名），
/// 这样规则写 `"outbound": "wg"` 与旧的 `features` 语义完全等价，
/// 现有配置无需迁移即可继续工作。
///
/// 为什么现在就要引入这层：规则引擎需要按名字选出站，而「同时启用
/// 多个 WireGuard 节点」要求同一协议下有多个可区分的实例。把名字从
/// 功能名解耦出来，后续加多节点只是往列表里多塞几条，规则格式不变。
