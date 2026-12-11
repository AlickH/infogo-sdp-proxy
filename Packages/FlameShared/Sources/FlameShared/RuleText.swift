import Foundation

/// 规则文本工具。
///
/// 原先这里还导出 `surge.list` / `clash.list` 供外部代理软件订阅（配合本地
/// SOCKS5 端口做「与 Surge 共存」）。App 现在自己完成分流，那套用法已废弃，
/// 导出随之删除；剩下的只是主 App 生成路由表时要用的地址工具。
public enum RuleText {
    public static func ipRangeToCIDRs(_ start: String, _ end: String) -> [String] {
        guard let s = ipv4ToUInt(start), let e = ipv4ToUInt(end) else { return [] }
        var lo = min(s, e), hi = max(s, e)
        var out: [String] = []
        while lo <= hi && out.count < 512 {
            var bits: UInt32 = 32
            while bits > 0 {
                let mask: UInt32 = ~UInt32(0) << (32 - (bits - 1))
                if lo & mask != lo { break }
                bits -= 1
            }
            while bits < 32 {
                let blockEnd = lo &+ (UInt32(1) << (32 - bits)) &- 1
                if blockEnd > hi { bits += 1; continue }
                break
            }
            let size = UInt32(1) << (32 - bits)
            out.append("\(uintToIPv4(lo))/\(bits)")
            // hi=255.255.255.255 时最后一块 +1 会回绕到 0，不能继续循环，
            // 否则会在 /32 之后追加一个错误的 0.0.0.0/0。
            let next = lo &+ size
            if size == 0 || next <= lo { break }
            lo = next
        }
        return out
    }

    private static func ipv4ToUInt(_ s: String) -> UInt32? {
        let o = s.split(separator: ".").compactMap { UInt32($0) }
        guard o.count == 4, o.allSatisfy({ $0 <= 255 }) else { return nil }
        return (o[0] << 24) | (o[1] << 16) | (o[2] << 8) | o[3]
    }

    private static func uintToIPv4(_ v: UInt32) -> String {
        "\((v >> 24) & 255).\((v >> 16) & 255).\((v >> 8) & 255).\(v & 255)"
    }
}
