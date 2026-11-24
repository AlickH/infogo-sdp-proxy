import Foundation
import Network

/// SOCKS5 地址编码（ATYP + ADDR + PORT），socks5 / trojan / anytls 共用。
enum SOCKS5Address {
    /// 解析 ATYP+ADDR+PORT，返回地址、端口和剩余载荷（SS/Trojan UDP 用）。
    static func decode(_ data: Data) -> (host: String, port: UInt16, payload: Data)? {
        let bytes = [UInt8](data)
        guard let first = bytes.first else { return nil }
        var offset = 1
        let host: String
        switch first {
        case 0x01:
            guard bytes.count >= 1 + 4 + 2 else { return nil }
            host = "\(bytes[1]).\(bytes[2]).\(bytes[3]).\(bytes[4])"
            offset = 5
        case 0x03:
            guard bytes.count >= 2 else { return nil }
            let length = Int(bytes[1])
            guard bytes.count >= 2 + length + 2 else { return nil }
            host = String(decoding: bytes[2..<(2 + length)], as: UTF8.self)
            offset = 2 + length
        case 0x04:
            guard bytes.count >= 1 + 16 + 2 else { return nil }
            var addr = in6_addr()
            withUnsafeMutableBytes(of: &addr) { dst in
                for i in 0..<16 { dst[i] = bytes[1 + i] }
            }
            var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
            inet_ntop(AF_INET6, &addr, &buf, socklen_t(INET6_ADDRSTRLEN))
            host = String(cString: buf)
            offset = 17
        default:
            return nil
        }
        guard bytes.count >= offset + 2 else { return nil }
        let port = UInt16(bytes[offset]) << 8 | UInt16(bytes[offset + 1])
        offset += 2
        return (host, port, Data(bytes[offset...]))
    }

    static func encode(host: String, port: UInt16) -> [UInt8]? {
        let normalized = (host.hasPrefix("[") && host.hasSuffix("]"))
            ? String(host.dropFirst().dropLast()) : host
        var out: [UInt8]
        if let v4 = IPv4Address(normalized) {
            out = [0x01] + [UInt8](v4.rawValue)
        } else if let v6 = IPv6Address(normalized) {
            out = [0x04] + [UInt8](v6.rawValue)
        } else {
            let d = Array(normalized.utf8)
            guard d.count <= 255 else { return nil }
            out = [0x03, UInt8(d.count)] + d
        }
        out += [UInt8(port >> 8), UInt8(port & 0xff)]
        return out
    }
}
