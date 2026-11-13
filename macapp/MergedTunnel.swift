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
    private static let nodesKey = "sdp.merged.nodes"
    /// 通用设置里的「跳过代理」列表（相当于 Surge 的 skip-proxy）：
    /// 命中这些地址/网段的流量永远不走隧道，由物理网卡直连。
    private static let skipProxyKey = "sdp.merged.skipProxy"

    private let lock = NSLock()
    private var _features: Set<String>
    private var _configs: [String: [String: Any]]
    private var _directRoutes: [String]
    private var _rules: [[String: String]]
    private var _nodes: [TunnelNode]
    private var _skipProxy: [String]

    private init() {
        let d = UserDefaults.standard
        _features = Set(d.stringArray(forKey: Self.featuresKey) ?? [])
        _configs = (d.dictionary(forKey: Self.configsKey) as? [String: [String: Any]]) ?? [:]
        _directRoutes = d.stringArray(forKey: Self.directKey) ?? []
        _rules = (d.array(forKey: Self.rulesKey) as? [[String: String]]) ?? []
        // 节点列表：老用户没有这个键时，按 features 自动补一份，
        // 保证规则里写的 "wg" / "ts" 仍然能解析到节点。
        if let raw = d.data(forKey: Self.nodesKey),
           let decoded = try? JSONDecoder().decode([TunnelNode].self, from: raw) {
            _nodes = decoded
        } else {
            _nodes = _features.sorted().map { TunnelNode(id: $0, kind: $0) }
        }
        _skipProxy = d.stringArray(forKey: Self.skipProxyKey) ?? []
    }

    private func persistLocked() {
        let d = UserDefaults.standard
        d.set(_features.sorted(), forKey: Self.featuresKey)
        d.set(_configs, forKey: Self.configsKey)
        d.set(_directRoutes, forKey: Self.directKey)
        d.set(_rules, forKey: Self.rulesKey)
        d.set(try? JSONEncoder().encode(_nodes), forKey: Self.nodesKey)
        d.set(_skipProxy, forKey: Self.skipProxyKey)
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
        out["nodes"] = nodePayloadsLocked()
        // 规则与直连网段。之前这里漏了它们——syncSharedConfig 走的正是
        // 这个函数，于是每次启动都把配置文件里的 rules 写成 null，
        // 扩展永远读到「无用户规则」，用户在界面上加的规则全部失效。
        out["rules"] = _rules
        out["directRoutes"] = _directRoutes
        out["skipProxy"] = _skipProxy
        return out
    }

    /// 开关某个功能；传 config 时同时更新该功能自己的配置
    func set(_ name: String, enabled: Bool, config: [String: Any]? = nil) {
        lock.lock(); defer { lock.unlock() }
        if enabled {
            _features.insert(name)
            if let config { _configs[name] = config }
            // 节点列表跟随功能开关：开启时确保有这个节点
            if !_nodes.contains(where: { $0.id == name }) {
                _nodes.append(TunnelNode(id: name, kind: name))
                _nodes.sort { $0.id < $1.id }
            }
        } else {
            _features.remove(name)
            _nodes.removeAll { $0.id == name }
        }
        persistLocked()
    }

    /// 组装下发给扩展的节点列表（调用方需持锁）。
    ///
    /// 配置回退规则：**只有该类型只有一个节点时**才回退到 kind 级配置。
    /// 同类有多个节点时，没有独立配置的节点就是「未配置」——
    /// 若此时仍回退，wg-home 与 wg-office 会连同一个对端，用户以为
    /// 配了两个出口、实际只有一条。
    private func nodePayloadsLocked() -> [[String: Any]] {
        var kindCount: [String: Int] = [:]
        for n in _nodes { kindCount[n.kind, default: 0] += 1 }

        return _nodes.map { n -> [String: Any] in
            var d: [String: Any] = ["id": n.id, "kind": n.kind, "enabled": n.enabled]
            if let own = _configs[n.id] {
                d["config"] = own
            } else if kindCount[n.kind] == 1, let fallback = _configs[n.kind] {
                // 单节点：沿用 kind 级配置（旧数据迁移路径）
                d["config"] = fallback
            }
            return d
        }
    }

    /// 只写某个节点的配置，不动 features / 节点列表。
    ///
    /// 与 `set(_:enabled:config:)` 的区别：那个是「开关功能」的语义，
    /// 会把 name 塞进 features。节点配置更新（比如改了 WG 的对端）
    /// 不该改变功能开关状态，也不该把节点 id 当成功能名写进 features。
    func setNodeConfig(_ id: String, config: [String: Any]) {
        lock.lock(); defer { lock.unlock() }
        _configs[id] = config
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

    /// 节点列表（规则可引用的出站目标）
    var nodes: [TunnelNode] {
        lock.lock(); defer { lock.unlock() }
        return _nodes
    }

    /// 新增节点
    func addNode(_ node: TunnelNode) {
        lock.lock(); defer { lock.unlock() }
        guard !_nodes.contains(where: { $0.id == node.id }) else { return }
        _nodes.append(node)
        _nodes.sort { $0.id < $1.id }
        persistLocked()
    }

    /// 按 id 删除节点。
    /// 同时把它从 features 里摘掉（若有），否则冷启动会按 features 又建回来。
    func removeNode(_ id: String) {
        lock.lock(); defer { lock.unlock() }
        _nodes.removeAll { $0.id == id }
        _features.remove(id)
        persistLocked()
    }

    func setNodeEnabled(_ id: String, _ enabled: Bool) {
        lock.lock(); defer { lock.unlock() }
        guard let idx = _nodes.firstIndex(where: { $0.id == id }) else { return }
        _nodes[idx].enabled = enabled
        if enabled { _features.insert(id) } else { _features.remove(id) }
        persistLocked()
    }

    /// 按 id 查节点
    func node(_ id: String) -> TunnelNode? {
        lock.lock(); defer { lock.unlock() }
        return _nodes.first { $0.id == id }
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
        lock.lock(); defer { lock.unlock() }
        return [
            "features": _features.sorted(),
            "sdp": _configs["sdp"] ?? [:],
            "wg": _configs["wg"] ?? [:],
            "ts": _configs["ts"] ?? [:],
            "nodes": nodePayloadsLocked(),
            // 命中这些网段的流量走 DIRECT（不经过任何隧道）。
            // 与 excludedRoutes 的区别：后者是把网段整体推给内核、
            // 作用于所有流量；这里是规则级别的，后续可挂到具体节点。
            "directRoutes": _directRoutes,
            // 完整规则（按顺序生效）。有它时扩展优先用规则引擎，
            // directRoutes 退化为简写形式。
            "rules": _rules,
            // 节点列表：扩展据此为每个节点创建独立的引擎实例，
            // 同一 kind 可以有多个（多节点并行）。
            "nodes": _nodes.map { ["id": $0.id, "kind": $0.kind, "enabled": $0.enabled] },
        ]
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
struct TunnelNode: Codable, Equatable, Identifiable {
    /// 规则里引用的名字，全局唯一
    var id: String
    /// 协议类型：sdp / wg / ts
    var kind: String
    /// 是否参与当前隧道
    var enabled: Bool
    /// 展示名
    var label: String

    init(id: String, kind: String, enabled: Bool = true, label: String = "") {
        self.id = id
        self.kind = kind
        self.enabled = enabled
        self.label = label.isEmpty ? id : label
    }
}
