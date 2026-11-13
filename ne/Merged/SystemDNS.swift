import Foundation
import SystemConfiguration

/// 系统 DNS 快照。
///
/// 为什么需要「快照」而不是运行时查询：接管 DNS 之后，系统配置里
/// 就是我们自己的地址了，这时候再去读只会读到自己，形成递归。
/// 所以必须在**接管之前**记下来。
///
/// 用 `SystemConfiguration` 读 `State:/Network/Service/*/DNS`——
/// 这是系统保留的原始配置，不受我们后面设置的 dnsSettings 影响。
enum SystemDNS {
    /// 读一次当前的系统 DNS 服务器地址。
    /// 返回空数组表示读不到（调用方需自行兜底）。
    static func snapshot() -> [String] {
        let store = SCDynamicStoreCreate(nil, "sdpproxy.dns" as CFString, nil, nil)
        guard let store else { return [] }
        guard let keys = SCDynamicStoreCopyKeyList(store, "State:/Network/Service/[^/]+/DNS" as CFString)
                as? [String] else { return [] }

        var out: [String] = []
        for key in keys {
            guard let dict = SCDynamicStoreCopyValue(store, key as CFString) as? [String: Any],
                  let servers = dict["ServerAddresses"] as? [String] else { continue }
            for s in servers where !s.contains(":") && !s.hasPrefix("198.18.") {
                if !out.contains(s) { out.append(s) }
            }
        }
        return out
    }
}
