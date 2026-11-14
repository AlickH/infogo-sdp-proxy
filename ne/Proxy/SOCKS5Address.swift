import Network

/// SOCKS5 地址编码（ATYP + ADDR + PORT），socks5 / trojan / anytls 共用。
enum SOCKS5Address {
    static func encode(host: String, port: UInt16) -> [UInt8]? {
        var out: [UInt8]
        if let v4 = IPv4Address(host) {
            out = [0x01] + [UInt8](v4.rawValue)
        } else if let v6 = IPv6Address(host) {
            out = [0x04] + [UInt8](v6.rawValue)
        } else {
            let d = Array(host.utf8)
            guard d.count <= 255 else { return nil }
            out = [0x03, UInt8(d.count)] + d
        }
        out += [UInt8(port >> 8), UInt8(port & 0xff)]
        return out
    }
}
