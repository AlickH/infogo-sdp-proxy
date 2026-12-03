import Foundation
import FlameShared

/// wg-quick 文本（`[Interface]` / `[Peer]`）的解析结果。
///
/// 字段键与 `Profile.Proxy.schema(for: "wireguard")` 一致，导入时可以直接
/// 写进节点表单；没有出现的键不会写入，交给节点原有的默认值。
struct WGQuickConfig {
    var privateKey = ""
    var address = ""
    var dns = ""
    var mtu = ""
    var peerPublicKey = ""
    var endpoint = ""
    var allowedIPs = ""
    var keepalive = ""

    var valid: Bool {
        !privateKey.isEmpty && !peerPublicKey.isEmpty && !endpoint.isEmpty
    }

    var fields: [String: String] {
        let pairs = [
            ("privateKey", privateKey),
            ("address", address),
            ("dns", dns),
            ("mtu", mtu),
            ("peerPublicKey", peerPublicKey),
            ("endpoint", endpoint),
            ("allowedIPs", allowedIPs),
            ("keepalive", keepalive),
        ]
        var out: [String: String] = [:]
        for (key, value) in pairs where !value.isEmpty { out[key] = value }
        return out
    }

    /// 解析失败（缺 PrivateKey / PublicKey / Endpoint）返回 nil。
    static func parse(_ text: String) -> WGQuickConfig? {
        var cfg = WGQuickConfig()
        var section = ""
        for raw in text.components(separatedBy: .newlines) {
            let line = raw.trimmingCharacters(in: .whitespaces)
            if line.isEmpty || line.hasPrefix("#") { continue }
            if line.hasPrefix("[") {
                section = line.lowercased()
                continue
            }
            let parts = line.split(separator: "=", maxSplits: 1).map {
                $0.trimmingCharacters(in: .whitespaces)
            }
            guard parts.count == 2 else { continue }
            let key = parts[0].lowercased()
            let value = parts[1]
            switch (section, key) {
            case ("[interface]", "privatekey"): cfg.privateKey = value
            case ("[interface]", "address"): cfg.address = value
            case ("[interface]", "dns"): cfg.dns = value
            case ("[interface]", "mtu"): cfg.mtu = value
            case ("[peer]", "publickey"): cfg.peerPublicKey = value
            case ("[peer]", "endpoint"): cfg.endpoint = value
            case ("[peer]", "allowedips"): cfg.allowedIPs = value
            case ("[peer]", "persistentkeepalive"): cfg.keepalive = value
            default: break
            }
        }
        return cfg.valid ? cfg : nil
    }
}
