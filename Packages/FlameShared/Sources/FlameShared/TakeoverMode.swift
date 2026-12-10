import Foundation

/// 接管模式：App 与 NE 共用（本文件同时编入两个 target）。
///
/// 三个取值是「路由范围 × 是否叠加系统代理」的组合：
///
/// | 模式         | 路由范围         | 系统代理 |
/// |-------------|-----------------|---------|
/// | `full`      | 默认路由（全接管）| 关      |
/// | `proxyFirst`| 默认路由（全接管）| **开**  |
/// | `standard`  | 子路由（非默认）  | 关      |
///
/// 未保存过配置时是 `full`（TUN 模式）。
public enum TakeoverMode: String, CaseIterable, Sendable {
    /// 默认路由：用标准默认路由（`0.0.0.0/0`）接管全部 IPv4 流量。
    ///
    /// 不漏流量，但所有包都进用户态处理，且可能影响局域网发现类应用
    /// （HomeKit 等）。代理服务器、DNS 上游、局域网必须进 excludedRoutes。
    case full

    /// 系统代理优先：默认全局 TUN 接管 + 同时下发系统代理。
    ///
    /// 认系统代理的 App 直接给出域名和请求头，省掉「包 → 用户态重组 → 再解析」
    /// 这一圈开销，也让 USER-AGENT 这类需要读请求头的规则生效。不认代理的
    /// App、UDP 与直连 IP 流量仍由全局 TUN 兜底，所以是**叠加**而非替代。
    case proxyFirst

    /// 非默认路由：只用各引擎声明的网段 + 假 IP 段接管，不安装默认路由。
    ///
    /// 直连真实 IP 的公网流量不进隧道（会走物理网卡）。兼容性最好，
    /// 但存在流量逃逸，需要靠 DNS 假 IP 把域名流量拉进来。
    case standard

    /// 配置文件里的键名。改它会让已保存的配置失效。
    public var configValue: String { rawValue }

    /// UI 标题（下拉菜单里显示）。
    public var title: String {
        switch self {
        case .full: return "全局接管"
        case .proxyFirst: return "系统代理优先"
        case .standard: return "按需接管"
        }
    }

    /// UI 说明。选中的模式在下方逐行展示。
    public var explanation: String {
        switch self {
        case .full:
            return "通过 TUN 虚拟网卡接管本机所有网络流量（含终端工具与 UDP），无需应用支持代理，日常默认推荐。"
        case .proxyFirst:
            return "浏览器等支持代理的应用优先走本地代理，吞吐更高、更省 CPU，其余流量仍由虚拟网卡兜底。"
        case .standard:
            return "采用非默认路由，仅接管需要代理的域名和内网网段，直连流量直接走物理网卡，兼容性最好、对系统干扰最小。"
        }
    }

    /// 补充说明：这条模式的代价/限制。UI 用次要样式展示。
    public var caveat: String? {
        switch self {
        case .full:
            return "极少数局域网设备发现类应用（如 HomeKit）可能受影响。"
        case .proxyFirst:
            return "少数检测系统代理的应用可能拒绝联网。"
        case .standard:
            return "直接访问公网 IP 或自带安全 DNS（DoH）的应用不会经过分流。"
        }
    }

    /// 是否下发系统代理。
    public var appliesSystemProxy: Bool { self == .proxyFirst }

    /// 是否安装标准默认路由（`0.0.0.0/0`）全接管（`full` 与 `proxyFirst` 均启用全局 TUN 兜底）。
    public var installsDefaultRoute: Bool { self == .full || self == .proxyFirst }

    /// 解析配置值，未知或缺省时回退到 `full`（TUN 模式）。
    public static func parse(_ raw: String?) -> TakeoverMode {
        guard let raw, let mode = TakeoverMode(rawValue: raw) else { return .full }
        return mode
    }
}

/// 出站路由模式：App 与 NE 共用（规则 / 全局 / 直连）。
public enum RoutingMode: String, CaseIterable, Identifiable, Sendable {
    case rule = "rule"
    case global = "global"
    case direct = "direct"

    public var id: String { rawValue }
    public var configValue: String { rawValue }

    public var title: String {
        switch self {
        case .rule: return "规则"
        case .global: return "全局"
        case .direct: return "直连"
        }
    }

    public var menuTitle: String {
        switch self {
        case .rule: return "规则模式"
        case .global: return "全局代理"
        case .direct: return "直接连接"
        }
    }

    public var explanation: String {
        switch self {
        case .rule: return "按分流规则决定每个请求的出站节点。"
        case .global: return "所有流量统一经选定的全局代理出口转发。"
        case .direct: return "所有流量直接连接，不经过任何代理节点。"
        }
    }

    public var symbol: String {
        switch self {
        case .rule: return "arrow.triangle.branch"
        case .global: return "globe"
        case .direct: return "arrow.right.circle"
        }
    }

    public static func parse(_ raw: String?) -> RoutingMode {
        guard let raw else { return .direct }
        switch raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
        case "rule": return .rule
        case "global": return .global
        case "direct": return .direct
        default: return .direct
        }
    }
}
