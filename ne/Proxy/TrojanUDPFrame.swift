import Foundation
import Network

/// Trojan UDP 的帧格式：[ATYP+ADDR+PORT][length(2)][CRLF][payload]。
enum TrojanUDPFrame {
    static func encode(host: String, port: UInt16, payload: Data) -> Data? {
        guard payload.count <= 65535,
              let address = SOCKS5Address.encode(host: host, port: port) else { return nil }
        var out = Data(address)
        out.append(contentsOf: [UInt8(payload.count >> 8), UInt8(payload.count & 0xff),
                                0x0D, 0x0A])
        out.append(payload)
        return out
    }

    static func parse(_ buffer: inout Data) -> (host: String, port: UInt16, payload: Data)? {
        let bytes = [UInt8](buffer)
        guard let first = bytes.first else { return nil }
        var offset = 1
        let host: String
        switch first {
        case 0x01:
            guard bytes.count >= 1 + 4 + 2 + 2 + 2 else { return nil }
            host = "\(bytes[1]).\(bytes[2]).\(bytes[3]).\(bytes[4])"
            offset = 5
        case 0x03:
            guard bytes.count >= 2 else { return nil }
            let length = Int(bytes[1])
            guard bytes.count >= 2 + length + 2 + 2 + 2 else { return nil }
            host = String(decoding: bytes[2..<(2 + length)], as: UTF8.self)
            offset = 2 + length
        case 0x04:
            guard bytes.count >= 1 + 16 + 2 + 2 + 2 else { return nil }
            let groups = stride(from: 1, to: 17, by: 2).map {
                String(format: "%02x%02x", bytes[$0], bytes[$0 + 1])
            }
            host = groups.joined(separator: ":")
            offset = 17
        default:
            return nil
        }
        guard bytes.count >= offset + 2 + 2 + 2 else { return nil }
        let port = UInt16(bytes[offset]) << 8 | UInt16(bytes[offset + 1])
        offset += 2
        let length = Int(bytes[offset]) << 8 | Int(bytes[offset + 1])
        offset += 2
        guard bytes[offset] == 0x0D, bytes[offset + 1] == 0x0A else { return nil }
        offset += 2
        guard bytes.count >= offset + length else { return nil }
        let payload = Data(bytes[offset..<(offset + length)])
        buffer.removeFirst(offset + length)
        return (host, port, payload)
    }
}

