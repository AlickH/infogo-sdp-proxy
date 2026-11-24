import Foundation

/// TrustTunnel 的纯协议部分：Basic 认证、CONNECT 请求头、UDP `_udp2` 分帧。
///
/// 协议来源：https://github.com/trusttunnel/trusttunnel （Apache-2.0）。
/// 本文件按公开协议独立实现，没有复制 mihomo/`sing-trusttunnel` 的 GPL 代码。
enum TrustTunnelProtocol {
    static let udpMagicAddress = "_udp2"
    static let icmpMagicAddress = "_icmp"
    static let healthCheckMagicAddress = "_check"

    /// HTTP Basic 认证头。用户名/密码为空时也返回 `Basic Og==`；
    /// 是否发送由调用方决定（TrustTunnel 服务端通常要求非空）。
    static func basicAuthorization(username: String, password: String) -> String {
        let raw = Data("\(username):\(password)".utf8)
        return "Basic " + raw.base64EncodedString()
    }

    /// CONNECT 的 `:authority`。IPv6 必须加方括号。
    static func authority(host: String, port: UInt16) -> String {
        if host.contains(":") && !host.hasPrefix("[") {
            return "[\(host)]:\(port)"
        }
        return "\(host):\(port)"
    }

    /// CONNECT 的**非伪头**。`:method` / `:authority` 由 HTTP2Client 负责，
    /// 这里不能出现任何以 `:` 开头的字段（RFC 9113 只允许一个伪头）。
    static func extraConnectHeaders(username: String, password: String,
                                    userAgent: String) -> [(String, String)] {
        var headers: [(String, String)] = [("user-agent", userAgent)]
        if !username.isEmpty || !password.isEmpty {
            headers.append(("proxy-authorization",
                            basicAuthorization(username: username,
                                               password: password)))
        }
        return headers
    }

    /// 完整 CONNECT 头，仅用于自检验证「伪头恰好各一次」。
    /// 实际发送路径是 `HTTP2Client.openConnect`（它自己加伪头 + 校验
    /// `extraHeaders` 不含 `:` 字段），两边规则必须一致。
    static func finalConnectHeaders(authority: String, username: String,
                                    password: String, userAgent: String)
        -> [(String, String)] {
        var headers: [(String, String)] = [
            (":method", "CONNECT"),
            (":authority", authority),
        ]
        headers.append(contentsOf: extraConnectHeaders(
            username: username, password: password, userAgent: userAgent))
        return headers
    }

    /// H3 的完整 CONNECT 头。`:method`/`:authority` 由这里唯一负责，
    /// 其余字段复用 `extraConnectHeaders`。
    static func h3ConnectHeaders(authority: String, username: String,
                                 password: String, userAgent: String)
        -> [(String, String)] {
        var headers: [(String, String)] = [
            (":method", "CONNECT"),
            (":authority", authority),
        ]
        headers.append(contentsOf: extraConnectHeaders(
            username: username, password: password, userAgent: userAgent))
        return headers
    }

    /// ALPN 校验。返回 nil 表示合法，否则是给日志/配置错误用的说明。
    static func alpnValidationError(configured: String, quic: Bool) -> String? {
        let trimmed = configured.trimmingCharacters(in: .whitespaces).lowercased()
        guard !trimmed.isEmpty else { return nil }
        let items = trimmed.split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
        let required = quic ? "h3" : "h2"
        guard items.contains(required) else {
            return quic
                ? "trusttunnel quic 模式需要 alpn 包含 h3（当前 alpn=\(configured)）"
                : "trusttunnel H2 模式需要 alpn 包含 h2（当前 alpn=\(configured)）"
        }
        return nil
    }

    /// 实际使用的 ALPN：H3 固定 h3，H2 固定 h2。`client-fingerprint`/ECH
    /// 尚未接线，但 ALPN 不能由用户配置随意改。
    static func alpn(quic: Bool) -> [String] { quic ? ["h3"] : ["h2"] }

    /// HTTP CONNECT 成功状态。TrustTunnel 服务端正常返回 200。
    static func isSuccessStatus(_ status: Int) -> Bool {
        status >= 200 && status < 300
    }

    static func statusFailureDescription(_ status: Int) -> String {
        "TrustTunnel 服务端返回 HTTP \(status)"
    }

    /// 客户端 → 服务端 UDP 帧。
    ///
    /// 布局（网络序）：
    ///   length(4) | source ip(16) | source port(2)
    ///            | destination ip(16) | destination port(2)
    ///            | appNameLen(1) | appName | payload
    ///
    /// 客户端不知道源地址，source 段写 0。
    static func encodeUDP(payload: Data, destinationHost: String,
                          destinationPort: UInt16,
                          appName: String) -> Data? {
        guard let address = ipv4OrIPv6Bytes(destinationHost) else { return nil }
        var app = Array(appName.utf8)
        if app.count > 255 { app = Array(app.prefix(255)) }
        let bodyLength = 16 + 2 + 16 + 2 + 1 + app.count + payload.count
        guard bodyLength <= Int(UInt32.max) else { return nil }
        var out = Data(capacity: 4 + bodyLength)
        out.appendTTBigEndian(UInt32(bodyLength))
        out.append(contentsOf: [UInt8](repeating: 0, count: 18))
        out.append(contentsOf: address)
        out.appendTTBigEndian(destinationPort)
        out.append(UInt8(app.count))
        out.append(contentsOf: app)
        out.append(payload)
        return out
    }

    enum UDPDecodeResult {
        case frame(payload: Data, address: String, port: UInt16)
        case needMore
        case malformed(String)
    }

    /// 服务端 → 客户端 UDP 帧（区分半帧与坏帧，length < 36 返回 `.malformed` 不卡死流）。
    static func decodeUDPResult(from buffer: inout Data) -> UDPDecodeResult {
        guard buffer.count >= 4 else { return .needMore }
        let length = Int(buffer.readBigEndianUInt32(at: 0))
        // 固定头 = 16 + 2 + 16 + 2；短于它一定是坏帧。
        guard length >= 36 else {
            return .malformed("TrustTunnel UDP 帧长度非法：\(length) < 36")
        }
        guard buffer.count >= 4 + length else { return .needMore }
        let start = buffer.startIndex
        let source = Array(buffer[(start + 4)..<(start + 20)])
        let sourcePort = UInt16(buffer[start + 20]) << 8 | UInt16(buffer[start + 21])
        let payloadStart = start + 4 + 36
        let payload = Data(buffer[payloadStart..<(start + 4 + length)])
        buffer.removeFirst(4 + length)
        return .frame(payload: payload, address: addressString(source), port: sourcePort)
    }

    /// 服务端 → 客户端 UDP 帧。成功时从 `buffer` 消费完整一帧。
    /// 返回载荷、源地址和源端口。
    static func decodeUDP(from buffer: inout Data)
        -> (payload: Data, address: String, port: UInt16)? {
        if case .frame(let payload, let address, let port) = decodeUDPResult(from: &buffer) {
            return (payload, address, port)
        }
        return nil
    }

    // MARK: - 地址

    static func ipv4OrIPv6Bytes(_ text: String) -> [UInt8]? {
        var v4 = in_addr()
        if inet_pton(AF_INET, text, &v4) == 1 {
            return [UInt8](repeating: 0, count: 12) + withUnsafeBytes(of: v4.s_addr) { Array($0) }
        }
        var v6 = in6_addr()
        if inet_pton(AF_INET6, text, &v6) == 1 {
            return withUnsafeBytes(of: v6) { Array($0) }
        }
        return nil
    }

    /// TrustTunnel 用 16 字节承载 IPv4/IPv6；IPv4 是前 12 字节 0 的映射形式。
    static func addressString(_ bytes: [UInt8]) -> String {
        guard bytes.count == 16 else { return "?" }
        let isIPv4 = bytes.prefix(12).allSatisfy { $0 == 0 }
            && !(bytes[12] == 0 && bytes[13] == 0 && bytes[14] == 0 && bytes[15] == 1)
        if isIPv4 {
            return "\(bytes[12]).\(bytes[13]).\(bytes[14]).\(bytes[15])"
        }
        var addr = in6_addr()
        withUnsafeMutableBytes(of: &addr) { $0.copyBytes(from: bytes) }
        var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        inet_ntop(AF_INET6, &addr, &buf, socklen_t(INET6_ADDRSTRLEN))
        return String(cString: buf)
    }
}

private extension Data {
    mutating func appendTTBigEndian(_ value: UInt16) {
        append(UInt8(value >> 8))
        append(UInt8(value & 0xFF))
    }

    mutating func appendTTBigEndian(_ value: UInt32) {
        append(UInt8((value >> 24) & 0xFF))
        append(UInt8((value >> 16) & 0xFF))
        append(UInt8((value >> 8) & 0xFF))
        append(UInt8(value & 0xFF))
    }

    func readBigEndianUInt32(at index: Int) -> UInt32 {
        let base = startIndex + index
        return (UInt32(self[base]) << 24) | (UInt32(self[base + 1]) << 16)
            | (UInt32(self[base + 2]) << 8) | UInt32(self[base + 3])
    }
}
