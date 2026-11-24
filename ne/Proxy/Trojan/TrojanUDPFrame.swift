import Darwin
import Foundation
import Network

/// Trojan UDP 的帧格式：[ATYP+ADDR+PORT][length(2)][CRLF][payload]。
enum TrojanUDPFrame {
    static let maxChunkSize = 8192

    enum ParseResult: Equatable {
        case frame(host: String, port: UInt16, payload: Data)
        case needMore
        case malformed(String)
    }

    static func encodeFrames(host: String, port: UInt16, payload: Data) -> [Data]? {
        guard let address = SOCKS5Address.encode(host: host, port: port) else { return nil }
        if payload.isEmpty {
            var out = Data(address)
            out.append(contentsOf: [0x00, 0x00, 0x0D, 0x0A])
            return [out]
        }
        var frames: [Data] = []
        var offset = payload.startIndex
        while offset < payload.endIndex {
            let end = payload.index(offset, offsetBy: min(maxChunkSize, payload.distance(from: offset, to: payload.endIndex)))
            let slice = payload[offset..<end]
            let count = slice.count
            var out = Data(address)
            out.append(contentsOf: [UInt8(count >> 8), UInt8(count & 0xff), 0x0D, 0x0A])
            out.append(slice)
            frames.append(out)
            offset = end
        }
        return frames
    }

    static func encode(host: String, port: UInt16, payload: Data) -> Data? {
        guard let frames = encodeFrames(host: host, port: port, payload: payload) else { return nil }
        if frames.count == 1 { return frames[0] }
        var combined = Data()
        for f in frames { combined.append(f) }
        return combined
    }

    static func parseResult(_ buffer: inout Data) -> ParseResult {
        let bytes = [UInt8](buffer)
        guard let first = bytes.first else { return .needMore }
        var offset = 1
        let host: String
        switch first {
        case 0x01:
            guard bytes.count >= 1 + 4 + 2 + 2 + 2 else { return .needMore }
            host = "\(bytes[1]).\(bytes[2]).\(bytes[3]).\(bytes[4])"
            offset = 5
        case 0x03:
            guard bytes.count >= 2 else { return .needMore }
            let length = Int(bytes[1])
            guard bytes.count >= 2 + length + 2 + 2 + 2 else { return .needMore }
            host = String(decoding: bytes[2..<(2 + length)], as: UTF8.self)
            offset = 2 + length
        case 0x04:
            guard bytes.count >= 1 + 16 + 2 + 2 + 2 else { return .needMore }
            var addr = in6_addr()
            withUnsafeMutableBytes(of: &addr) { dst in
                for i in 0..<16 { dst[i] = bytes[1 + i] }
            }
            var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
            inet_ntop(AF_INET6, &addr, &buf, socklen_t(INET6_ADDRSTRLEN))
            host = String(cString: buf)
            offset = 17
        default:
            return .malformed("未知 ATYP \(first)")
        }
        guard bytes.count >= offset + 2 + 2 + 2 else { return .needMore }
        let port = UInt16(bytes[offset]) << 8 | UInt16(bytes[offset + 1])
        offset += 2
        let length = Int(bytes[offset]) << 8 | Int(bytes[offset + 1])
        offset += 2
        guard bytes[offset] == 0x0D, bytes[offset + 1] == 0x0A else {
            return .malformed("Trojan UDP 帧缺少 CRLF")
        }
        offset += 2
        guard bytes.count >= offset + length else { return .needMore }
        let payload = Data(bytes[offset..<(offset + length)])
        buffer.removeFirst(offset + length)
        return .frame(host: host, port: port, payload: payload)
    }

    static func parse(_ buffer: inout Data) -> (host: String, port: UInt16, payload: Data)? {
        switch parseResult(&buffer) {
        case .frame(let host, let port, let payload):
            return (host, port, payload)
        case .needMore, .malformed:
            return nil
        }
    }
}

