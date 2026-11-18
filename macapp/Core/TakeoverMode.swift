import Foundation

/// 接管模式：App 与 NE 共用（本文件同时编入两个 target）。
///
/// 与 Surge 的「接管模式」三选一同义。三个值不是「三选一的三种路由方式」，
/// 而是「路由范围 × 是否叠加系统代理」的两种组合——因为 Surge 的
/// 「代理接管优先」是在标准模式基础上叠加系统代理，不是第三种路由范围。
///
/// | 模式        | 路由范围        | 系统代理 |
/// |------------|----------------|---------|
/// | `standard` | 子路由（默认）   | 关      |
/// | `proxyFirst` | 子路由         | **开**  |
/// | `full`     | 默认路由（全接管）| 关      |
enum TakeoverMode: String, CaseIterable, Sendable {
    /// 非默认路由：只用各引擎声明的网段 + 假 IP 段接管。
    ///
    /// 直连真实 IP 的公网流量不进隧道（会走物理网卡）。兼容性最好，
    /// 但存在流量逃逸，需要靠 DNS 假 IP 把域名流量拉进来。
    case standard

    /// 代理接管优先：标准路由 + 同时下发系统代理。
    ///
    /// 认系统代理的 App 直接给出域名和请求头，省掉「包 → 用户态重组 → 再解析」
    /// 这一圈开销，也让 USER-AGENT 这类需要读请求头的规则生效。不认代理的
    /// App 与 UDP 流量仍由 TUN 兜底，所以是**叠加**而非替代。
    case proxyFirst

    /// 默认路由：用分割默认路由接管全部 IPv4 流量。
    ///
    /// 不漏流量，但所有包都进用户态处理，且可能影响局域网发现类应用
    /// （HomeKit 等）。代理服务器、DNS 上游、局域网必须进 excludedRoutes。
    case full

    /// 配置文件里的键名。改它会让已保存的配置失效。
    var configValue: String { rawValue }

    /// UI 标题（下拉菜单里显示）。
    var title: String {
        switch self {
        case .standard: return "非默认路由"
        case .proxyFirst: return "代理接管优先"
        case .full: return "默认"
        }
    }

    /// UI 说明。选中的模式在下方逐行展示。
    var explanation: String {
        switch self {
        case .standard:
            return "只用节点声明的网段与假 IP 段接管，不把隧道设为默认路由。"
        case .proxyFirst:
            return "在标准接管的基础上同时配置系统代理，减少接管请求时的额外开销。"
        case .full:
            return "以默认路由对整个网络进行接管，所有流量都进隧道。"
        }
    }

    /// 补充说明：这条模式的代价/限制。UI 用次要样式展示。
    var caveat: String? {
        switch self {
        case .standard:
            return "不经过系统 DNS 的流量（直连真实 IP、自带 DoH）不会进隧道。"
        case .proxyFirst:
            return "部分应用可能拒绝在代理模式下工作。"
        case .full:
            return "所有流量都经用户态处理，局域网发现类应用（如 HomeKit）可能受影响。"
        }
    }

    /// 是否下发系统代理。
    var appliesSystemProxy: Bool { self == .proxyFirst }

    /// 是否用分割默认路由全接管。
    var installsDefaultRoute: Bool { self == .full }

    /// 解析配置值，未知或缺省时回退到 `standard`。
    ///
    /// 回退必须是 `standard`：这是历史默认行为，不能让老配置在升级后
    /// 突然变成全接管。
    static func parse(_ raw: String?) -> TakeoverMode {
        guard let raw, let mode = TakeoverMode(rawValue: raw) else { return .standard }
        return mode
    }
}
