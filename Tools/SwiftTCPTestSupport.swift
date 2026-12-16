import Foundation

// 纯 Swift TCP 自测共用的原始 IPv4/IPv6 + TCP 报文构造与解析（不经过真实网卡）。

struct TestTCPPacket {
    let seq: UInt32
    let ack: UInt32
    let flags: UInt8
    let payload: [UInt8]
}

enum TestTCPPacketBuilder {
    static func inetChecksum(_ bytes: [UInt8]) -> UInt16 {
        var sum: UInt32 = 0
        var i = 0
        while i + 1 < bytes.count {
            sum += (UInt32(bytes[i]) << 8) | UInt32(bytes[i + 1])
            i += 2
        }
        if i < bytes.count {
            sum += UInt32(bytes[i]) << 8
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16)
        }
        return ~UInt16(sum & 0xFFFF)
    }

    static func build(
        v6: Bool,
        src: [UInt8], dst: [UInt8],
        srcPort: UInt16, dstPort: UInt16,
        seq: UInt32, ack: UInt32,
        flags: UInt8, window: UInt16 = 65535,
        options: [UInt8] = [], payload: [UInt8] = []
    ) -> Data {
        let tcpHdrLen = 20 + options.count
        let tcpLen = tcpHdrLen + payload.count
        var tcp = [UInt8](repeating: 0, count: tcpLen)
        tcp[0] = UInt8(srcPort >> 8); tcp[1] = UInt8(srcPort & 0xFF)
        tcp[2] = UInt8(dstPort >> 8); tcp[3] = UInt8(dstPort & 0xFF)
        tcp[4] = UInt8((seq >> 24) & 0xFF); tcp[5] = UInt8((seq >> 16) & 0xFF)
        tcp[6] = UInt8((seq >> 8) & 0xFF); tcp[7] = UInt8(seq & 0xFF)
        tcp[8] = UInt8((ack >> 24) & 0xFF); tcp[9] = UInt8((ack >> 16) & 0xFF)
        tcp[10] = UInt8((ack >> 8) & 0xFF); tcp[11] = UInt8(ack & 0xFF)
        tcp[12] = UInt8((tcpHdrLen / 4) << 4)
        tcp[13] = flags
        tcp[14] = UInt8(window >> 8); tcp[15] = UInt8(window & 0xFF)
        if !options.isEmpty {
            tcp.replaceSubrange(20..<(20 + options.count), with: options)
        }
        if !payload.isEmpty {
            tcp.replaceSubrange(tcpHdrLen..<tcpLen, with: payload)
        }

        var pseudo: [UInt8] = []
        if v6 {
            pseudo.append(contentsOf: src)
            pseudo.append(contentsOf: dst)
            pseudo.append(contentsOf: [
                0, 0, UInt8((tcpLen >> 8) & 0xFF), UInt8(tcpLen & 0xFF),
                0, 0, 0, 6,
            ])
        } else {
            pseudo.append(contentsOf: src)
            pseudo.append(contentsOf: dst)
            pseudo.append(contentsOf: [0, 6, UInt8((tcpLen >> 8) & 0xFF), UInt8(tcpLen & 0xFF)])
        }
        let tcpCsum = inetChecksum(pseudo + tcp)
        tcp[16] = UInt8(tcpCsum >> 8)
        tcp[17] = UInt8(tcpCsum & 0xFF)

        if v6 {
            var ip = [UInt8](repeating: 0, count: 40)
            ip[0] = 0x60
            ip[4] = UInt8((tcpLen >> 8) & 0xFF)
            ip[5] = UInt8(tcpLen & 0xFF)
            ip[6] = 6
            ip[7] = 64
            ip[8...23] = src[0...15]
            ip[24...39] = dst[0...15]
            return Data(ip + tcp)
        }
        let totalLen = 20 + tcpLen
        var ip = [UInt8](repeating: 0, count: 20)
        ip[0] = 0x45
        ip[2] = UInt8((totalLen >> 8) & 0xFF)
        ip[3] = UInt8(totalLen & 0xFF)
        ip[6] = 0x40
        ip[8] = 64
        ip[9] = 6
        ip[12...15] = src[0...3]
        ip[16...19] = dst[0...3]
        let ipCsum = inetChecksum(ip)
        ip[10] = UInt8(ipCsum >> 8)
        ip[11] = UInt8(ipCsum & 0xFF)
        return Data(ip + tcp)
    }

    static func parse(_ pkt: Data) -> TestTCPPacket? {
        let bytes = [UInt8](pkt)
        guard bytes.count >= 40 else { return nil }
        let ver = bytes[0] >> 4
        let ipLen: Int
        if ver == 4 {
            ipLen = Int(bytes[0] & 0x0F) * 4
        } else if ver == 6 {
            ipLen = 40
        } else {
            return nil
        }
        guard bytes.count >= ipLen + 20 else { return nil }
        let seq = (UInt32(bytes[ipLen + 4]) << 24) | (UInt32(bytes[ipLen + 5]) << 16)
            | (UInt32(bytes[ipLen + 6]) << 8) | UInt32(bytes[ipLen + 7])
        let ack = (UInt32(bytes[ipLen + 8]) << 24) | (UInt32(bytes[ipLen + 9]) << 16)
            | (UInt32(bytes[ipLen + 10]) << 8) | UInt32(bytes[ipLen + 11])
        let tcpHdrLen = Int(bytes[ipLen + 12] >> 4) * 4
        let flags = bytes[ipLen + 13]
        let dataStart = ipLen + tcpHdrLen
        let payload = dataStart < bytes.count ? Array(bytes[dataStart...]) : []
        return TestTCPPacket(seq: seq, ack: ack, flags: flags, payload: payload)
    }

    static func corruptTCPChecksum(_ pkt: Data, v6: Bool) -> Data {
        var bytes = [UInt8](pkt)
        let tcpOffset = v6 ? 40 : 20
        bytes[tcpOffset + 16] ^= 0xFF
        return Data(bytes)
    }
}
