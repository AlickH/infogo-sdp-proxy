import Foundation

/// 已迁移到原生实现的代理类型。
///
/// 「迁移一个、加一个」：这里列出的类型同时出现在「代理」页右上角的
/// 「+」菜单里，用户可以直接新建对应类型的节点。
///
/// **这份清单必须与扩展侧的 `DialerRegistry.implementations` 一致。**
/// 那边是真正的实现（metatype），这边只是给界面用的描述；不一致会导致
/// 菜单里能选、但拨号没有实现（或反之）。扩展启动时会做一次一致性校验
/// 并写日志。
public enum NativeProxyTypes {
    public struct Entry: Sendable {
        public let type: String        // Clash 类型名（小写）
        public let title: String       // 菜单显示名
        public let hint: String        // 建好后提示用户要填什么
    }

    /// 声明顺序是迁移历史（先做完的在前），**不是**菜单顺序：菜单按协议档
    /// 分组、组内按显示名排序。新增一项直接追加在末尾即可。
    public static let all: [Entry] = [
        .init(type: "socks5", title: "SOCKS5",
              hint: "填 server / port，可选 username / password"),
        .init(type: "socks5-tls", title: "SOCKS5 over TLS",
              hint: "填 server / port，可选 username / password / sni"),
        .init(type: "http", title: "HTTP 代理",
              hint: "填 server / port，可选 username / password"),
        .init(type: "https", title: "HTTPS 代理",
              hint: "TLS 连到代理服务器，再 CONNECT 目标"),
        .init(type: "trojan", title: "Trojan",
              hint: "填 server / port / password，通常配 sni"),
        .init(type: "anytls", title: "AnyTLS",
              hint: "填 server / port / password，通常配 sni"),
        .init(type: "tuic", title: "TUIC v5",
              hint: "QUIC：填 server / port / uuid / password"),
        .init(type: "ss", title: "Shadowsocks",
              hint: "填 server / port / cipher / password（经典 AEAD 或 2022）"),
        .init(type: "ssr", title: "ShadowsocksR",
              hint: "填 server / port / cipher / password；protocol=origin、obfs=plain 走原生"),
        .init(type: "vless", title: "VLESS",
              hint: "填 server / port / uuid，可选 tls / sni"),
        .init(type: "vmess", title: "VMess",
              hint: "填 server / port / uuid，cipher 默认 auto"),
        .init(type: "hysteria", title: "Hysteria v1",
              hint: "QUIC：填 server / port / up / down；auth 为 base64 或 auth-str 明文"),
        .init(type: "hysteria2", title: "Hysteria 2",
              hint: "QUIC：填 server / port / password；可选 obfs=salamander/gecko、ports 端口跳跃"),
        .init(type: "ssh", title: "SSH",
              hint: "填 server / port / username，password 或 private-key 二选一；host-key 必填（或显式开启 skipVerify）"),
        .init(type: "snell", title: "Snell",
              hint: "填 server / port / psk；原生支持 version=1–5 plain 与 v6 unshaped"),
        .init(type: "sdp", title: "SDP",
              hint: "填 gateway / serverName / token；原生 SDP 网关（TLS + SOCKS5）"),
        .init(type: "wireguard", title: "WireGuard",
              hint: "填 privateKey / address / peerPublicKey / endpoint / allowedIPs"),
        .init(type: "openvpn", title: "OpenVPN",
              hint: "填 server / port / ca / cert / key（或 username / password）"),
        .init(type: "tailscale", title: "Tailscale",
              hint: "填 authKey；可选 controlURL / hostname"),
        .init(type: "zerotier", title: "ZeroTier",
              hint: "填 networkID（16 位十六进制）；可选 identity"),
        .init(type: "easytier", title: "EasyTier",
              hint: "填 networkName / networkSecret；可选 peers"),
        .init(type: "sudoku", title: "Sudoku",
              hint: "填 server / port / key；可选 aead-method / padding"),
        .init(type: "mieru", title: "Mieru",
              hint: "填 server / port / username / password；transport=TCP"),
        .init(type: "shadowquic", title: "ShadowQuic",
              hint: "QUIC + JLS：填 server / port / username / password"),
        .init(type: "masque", title: "MASQUE",
              hint: "填 server / port / private-key / public-key；"
                  + "默认 CONNECT-IP（HTTP/3）、network=h2 走 HTTP/2，"
                  + "h3-l4proxy 走 L4 TCP（均经统一四层引擎）"),
        .init(type: "trusttunnel", title: "TrustTunnel",
              hint: "填 server / port / username / password；"
                  + "默认 HTTP/2 CONNECT；udp: true 开启 UDP；quic=true 走 HTTP/3"),
    ]

    /// 不是 Swift `ProxyDialer` 的类型：L3 隧道引擎（wireguard/tailscale/
    /// zerotier/easytier/openvpn）。它们仍出现在菜单里，但 catalogMismatch
    /// 不能把它们当成「仅菜单」。hysteria/hysteria2/snell 已经是原生
    /// ProxyDialer，不再列在这里。
    public static let goNative: Set<String> = [
        "wireguard", "tailscale", "zerotier", "easytier", "openvpn",
    ]

    public static func entry(for type: String) -> Entry? {
        all.first { $0.type == type.lowercased() }
    }
}
