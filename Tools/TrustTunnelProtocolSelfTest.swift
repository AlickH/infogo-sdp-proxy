import Foundation

/// TrustTunnel 纯协议自检：Basic 认证、CONNECT 头、UDP 分帧、状态码。
/// 不依赖 HTTP2/NE，可用 swiftc 独立编译。
@main
struct TrustTunnelProtocolSelfTest {
    private static var passed = 0
    private static var failed = 0

    private static func check(_ name: String, _ ok: Bool) {
        if ok { passed += 1; print("  PASS  \(name)") }
        else { failed += 1; print("  FAIL  \(name)") }
    }

    private static func be32(_ data: Data, _ offset: Int) -> UInt32 {
        let base = data.startIndex + offset
        return (UInt32(data[base]) << 24) | (UInt32(data[base + 1]) << 16)
            | (UInt32(data[base + 2]) << 8) | UInt32(data[base + 3])
    }

    private static func serverUDPFrame(address: String, port: UInt16,
                                       payload: Data) -> Data {
        var out = Data()
        let length = UInt32(36 + payload.count)
        out.append(contentsOf: [UInt8(length >> 24), UInt8((length >> 16) & 0xFF),
                                UInt8((length >> 8) & 0xFF), UInt8(length & 0xFF)])
        out.append(contentsOf: TrustTunnelProtocol.ipv4OrIPv6Bytes(address)!)
        out.append(contentsOf: [UInt8(port >> 8), UInt8(port & 0xFF)])
        out.append(contentsOf: [UInt8](repeating: 0, count: 18))
        out.append(payload)
        return out
    }

    static func main() {
        print("TrustTunnelProtocolSelfTest")

        check("Basic auth",
              TrustTunnelProtocol.basicAuthorization(username: "alice", password: "s3cret")
              == "Basic YWxpY2U6czNjcmV0")
        check("authority IPv4",
              TrustTunnelProtocol.authority(host: "example.com", port: 443)
              == "example.com:443")
        check("authority IPv6",
              TrustTunnelProtocol.authority(host: "2001:db8::1", port: 443)
              == "[2001:db8::1]:443")

        let extra = TrustTunnelProtocol.extraConnectHeaders(
            username: "u", password: "p", userAgent: "macOS SDP")
        check("extra headers 不含伪头",
              extra.allSatisfy { !$0.0.hasPrefix(":") })
        check("extra user-agent",
              extra.first { $0.0 == "user-agent" }?.1 == "macOS SDP")
        check("extra auth",
              extra.first { $0.0 == "proxy-authorization" }?.1
              == TrustTunnelProtocol.basicAuthorization(username: "u", password: "p"))
        let emptyAuth = TrustTunnelProtocol.extraConnectHeaders(
            username: "", password: "", userAgent: "macOS SDP")
        check("empty auth sends Basic Og==",
              emptyAuth.first { $0.0 == "proxy-authorization" }?.1 == "Basic Og==")

        // 最终 CONNECT 头：伪头各恰好一次，且没有 :scheme/:path。
        let final = TrustTunnelProtocol.finalConnectHeaders(
            authority: "example.com:443", username: "u", password: "p",
            userAgent: "macOS SDP")
        check("CONNECT :method 恰好一次",
              final.filter { $0.0 == ":method" }.count == 1)
        check("CONNECT :method=CONNECT",
              final.first { $0.0 == ":method" }?.1 == "CONNECT")
        check("CONNECT :authority 恰好一次",
              final.filter { $0.0 == ":authority" }.count == 1)
        check("CONNECT :authority 值",
              final.first { $0.0 == ":authority" }?.1 == "example.com:443")
        check("CONNECT 不含 :scheme",
              !final.contains { $0.0.hasPrefix(":scheme") })
        check("CONNECT 不含 :path",
              !final.contains { $0.0.hasPrefix(":path") })
        check("CONNECT 无重复 user-agent",
              final.filter { $0.0 == "user-agent" }.count == 1)

        // H3 的 CONNECT 头与 ALPN 选择（H3 E2E 的纯逻辑部分）。
        let h3 = TrustTunnelProtocol.h3ConnectHeaders(
            authority: "_udp2", username: "u", password: "p",
            userAgent: "macOS SDP")
        check("H3 :method 恰好一次",
              h3.filter { $0.0 == ":method" }.count == 1)
        check("H3 :authority 恰好一次",
              h3.filter { $0.0 == ":authority" }.count == 1)
        check("H3 :authority 值",
              h3.first { $0.0 == ":authority" }?.1 == "_udp2")
        check("H3 无 :scheme/:path",
              !h3.contains { $0.0.hasPrefix(":scheme") || $0.0.hasPrefix(":path") })
        check("H3 extra 无伪头",
              h3.filter { $0.0.hasPrefix(":") }.count == 2)
        check("H3 ALPN", TrustTunnelProtocol.alpn(quic: true) == ["h3"])
        check("H2 ALPN", TrustTunnelProtocol.alpn(quic: false) == ["h2"])
        check("ALPN h3 合法",
              TrustTunnelProtocol.alpnValidationError(
                configured: "h3", quic: true) == nil)
        check("ALPN h2 配 quic 非法",
              TrustTunnelProtocol.alpnValidationError(
                configured: "h2", quic: true) != nil)
        check("ALPN h2 配 H2 合法",
              TrustTunnelProtocol.alpnValidationError(
                configured: "h2", quic: false) == nil)
        check("ALPN h3 配 H2 非法",
              TrustTunnelProtocol.alpnValidationError(
                configured: "h3", quic: false) != nil)

        check("200 成功", TrustTunnelProtocol.isSuccessStatus(200))
        check("204 成功", TrustTunnelProtocol.isSuccessStatus(204))
        check("403 失败", !TrustTunnelProtocol.isSuccessStatus(403))
        check("错误状态文案",
              TrustTunnelProtocol.statusFailureDescription(403)
              == "TrustTunnel 服务端返回 HTTP 403")

        let payload = Data("hello-udp".utf8)
        guard let frame = TrustTunnelProtocol.encodeUDP(
            payload: payload, destinationHost: "1.2.3.4",
            destinationPort: 5353, appName: "SDP") else {
            check("encodeUDP", false); return
        }
        check("UDP 长度字段",
              be32(frame, 0) == UInt32(16 + 2 + 16 + 2 + 1 + 3 + payload.count))
        check("UDP 源地址清零", frame[4..<22].allSatisfy { $0 == 0 })
        check("UDP 目的 IPv4", Array(frame[22..<38]) == [0,0,0,0,0,0,0,0,0,0,0,0,1,2,3,4])
        check("UDP 目的端口", frame[38] == 0x14 && frame[39] == 0xE9)
        check("UDP appNameLen", frame[40] == 3)
        check("UDP appName", Array(frame[41..<44]) == Array("SDP".utf8))
        check("UDP payload", Data(frame[44...]) == payload)

        var buffer = serverUDPFrame(address: "5.6.7.8", port: 443,
                                    payload: payload)
        let decoded = TrustTunnelProtocol.decodeUDP(from: &buffer)
        check("UDP 解码成功", decoded != nil)
        check("UDP 解码源地址", decoded?.address == "5.6.7.8")
        check("UDP 解码源端口", decoded?.port == 443)
        check("UDP 解码载荷", decoded?.payload == payload)
        check("UDP 解码消费完整帧", buffer.isEmpty)

        var partial = serverUDPFrame(address: "5.6.7.8", port: 443, payload: payload)
        partial.removeLast()
        check("UDP 半帧返回 nil", TrustTunnelProtocol.decodeUDP(from: &partial) == nil)
        check("UDP 半帧不消费", partial.count == 4 + 36 + payload.count - 1)

        check("IPv6 字符化",
              TrustTunnelProtocol.addressString(
                TrustTunnelProtocol.ipv4OrIPv6Bytes("2001:db8::1")!) == "2001:db8::1")

        print("  \(passed) passed, \(failed) failed")
        if failed > 0 { exit(1) }
    }
}
