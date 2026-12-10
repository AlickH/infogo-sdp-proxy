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
        return [
            ("user-agent", userAgent),
            ("proxy-authorization",
             basicAuthorization(username: username, password: password)),
        ]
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
        var v4 = in_addr()
        var v6 = in6_addr()
        let isV4 = inet_pton(AF_INET, destinationHost, &v4) == 1
        let isV6 = !isV4 && inet_pton(AF_INET6, destinationHost, &v6) == 1
        guard isV4 || isV6 else { return nil }

        let appUTF8 = appName.utf8
        let appLen = min(appUTF8.count, 255)
        let bodyLength = 16 + 2 + 16 + 2 + 1 + appLen + payload.count
        guard bodyLength <= Int(UInt32.max) else { return nil }

        var out = Data(count: 4 + bodyLength)
        out.withUnsafeMutableBytes { raw in
            guard let dst = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
            let len32 = UInt32(bodyLength)
            dst[0] = UInt8((len32 >> 24) & 0xFF)
            dst[1] = UInt8((len32 >> 16) & 0xFF)
            dst[2] = UInt8((len32 >> 8) & 0xFF)
            dst[3] = UInt8(len32 & 0xFF)
            // source ip(16) + source port(2) = 18 zero bytes (Data(count:) is already zero-initialized)
            if isV4 {
                // dst[22..<34] already 0; copy 4-byte IPv4 at dst[34..<38]
                _ = withUnsafeBytes(of: &v4.s_addr) { src in
                    memcpy(dst.advanced(by: 34), src.baseAddress!, 4)
                }
            } else {
                _ = withUnsafeBytes(of: &v6) { src in
                    memcpy(dst.advanced(by: 22), src.baseAddress!, 16)
                }
            }
            dst[38] = UInt8(destinationPort >> 8)
            dst[39] = UInt8(destinationPort & 0xFF)
            dst[40] = UInt8(appLen)
            var pos = 41
            if appLen > 0 {
                var copied = 0
                for b in appUTF8 {
                    if copied >= appLen { break }
                    dst[pos] = b
                    pos += 1
                    copied += 1
                }
            }
            if !payload.isEmpty {
                payload.withUnsafeBytes { src in
                    if let base = src.baseAddress {
                        memcpy(dst.advanced(by: pos), base, payload.count)
                    }
                }
            }
        }
        return out
    }

    enum UDPDecodeResult {
        case frame(payload: Data, address: String, port: UInt16)
        case needMore
        case malformed(String)
    }

    /// 零拷贝游标解码：直接从 `buffer[offset...]` 解析完整一帧并推进 `offset`，
    /// 消除每帧 `buffer.removeFirst` 与 16 字节地址数组堆分配。
    static func decodeUDPResult(from buffer: Data, offset: inout Int) -> UDPDecodeResult {
        let available = buffer.count - offset
        guard available >= 4 else { return .needMore }
        let start = buffer.startIndex + offset
        let length = Int((UInt32(buffer[start]) << 24)
            | (UInt32(buffer[start + 1]) << 16)
            | (UInt32(buffer[start + 2]) << 8)
            | UInt32(buffer[start + 3]))
        // 固定头 = 16 + 2 + 16 + 2；短于它或超过最大 UDP 载荷一定是坏帧。
        guard length >= 36, length <= 65535 + 36 else {
            return .malformed("TrustTunnel UDP 帧长度非法：\(length)")
        }
        guard available >= 4 + length else { return .needMore }
        let sourcePort = UInt16(buffer[start + 20]) << 8 | UInt16(buffer[start + 21])
        let addr = addressString(buffer, at: offset + 4)
        let payloadStart = start + 4 + 36
        let payloadEnd = start + 4 + length
        let payload: Data = payloadStart == payloadEnd
            ? Data()
            : Data(buffer[payloadStart..<payloadEnd])
        offset += 4 + length
        return .frame(payload: payload, address: addr, port: sourcePort)
    }

    /// 服务端 → 客户端 UDP 帧（区分半帧与坏帧，length < 36 返回 `.malformed` 不卡死流）。
    static func decodeUDPResult(from buffer: inout Data) -> UDPDecodeResult {
        var offset = 0
        let result = decodeUDPResult(from: buffer, offset: &offset)
        if offset > 0 {
            if offset == buffer.count {
                buffer.removeAll(keepingCapacity: true)
            } else {
                buffer.removeFirst(offset)
            }
        }
        return result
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

    // MARK: - ICMP（PROTOCOL.md §7，`_icmp` 流）

    /// §7.3 Echo 请求头（固定 23 字节）：ID(2) | 目标地址(16) | 序列号(2)
    /// | TTL/HopLimit(1) | Data Size(2)。echo 数据不上线（Data Size 仅声明
    /// 大小），服务端据此构造 ICMP Echo。IPv4 目标前补 12 字节 0。
    static func encodeICMPRequest(identifier: UInt16, destinationHost: String,
                                  sequence: UInt16, ttl: UInt8,
                                  dataSize: UInt16) -> Data? {
        guard let address = ipv4OrIPv6Bytes(destinationHost), address.count == 16 else {
            return nil
        }
        var out = Data(capacity: 23)
        out.append(UInt8(identifier >> 8)); out.append(UInt8(identifier & 0xff))
        out.append(contentsOf: address)
        out.append(UInt8(sequence >> 8)); out.append(UInt8(sequence & 0xff))
        out.append(ttl)
        out.append(UInt8(dataSize >> 8)); out.append(UInt8(dataSize & 0xff))
        return out
    }

    enum ICMPDecodeResult {
        case reply(identifier: UInt16, source: String, type: UInt8, code: UInt8,
                   sequence: UInt16)
        case needMore
    }

    /// §7.4 Echo 回包头（固定 22 字节）：ID(2) | 源地址(16) | Type(1)
    /// | Code(1) | 序列号(2)。流上回包背靠背排布，无长度前缀。
    static func decodeICMPReplyResult(from buffer: Data, offset: inout Int) -> ICMPDecodeResult {
        guard buffer.count - offset >= 22 else { return .needMore }
        let start = buffer.startIndex + offset
        let identifier = UInt16(buffer[start]) << 8 | UInt16(buffer[start + 1])
        let source = addressString(buffer, at: offset + 2)
        let type = buffer[start + 18]
        let code = buffer[start + 19]
        let sequence = UInt16(buffer[start + 20]) << 8 | UInt16(buffer[start + 21])
        offset += 22
        return .reply(identifier: identifier, source: source, type: type,
                      code: code, sequence: sequence)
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

    /// 从 Data[offset..<(offset+16)] 直接格式化 IPv4/IPv6 地址（零数组堆分配）。
    private static func addressString(_ data: Data, at offset: Int) -> String {
        guard offset + 16 <= data.count else { return "?" }
        let b = data.startIndex + offset
        var prefixZero = true
        for i in 0..<12 {
            if data[b + i] != 0 { prefixZero = false; break }
        }
        if prefixZero && !(data[b + 12] == 0 && data[b + 13] == 0 && data[b + 14] == 0 && data[b + 15] == 1) {
            return "\(data[b + 12]).\(data[b + 13]).\(data[b + 14]).\(data[b + 15])"
        }
        var addr = in6_addr()
        data.withUnsafeBytes { raw in
            guard let src = raw.baseAddress else { return }
            _ = withUnsafeMutableBytes(of: &addr) { dst in
                memcpy(dst.baseAddress!, src.advanced(by: offset), 16)
            }
        }
        var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        inet_ntop(AF_INET6, &addr, &buf, socklen_t(INET6_ADDRSTRLEN))
        return String(cString: buf)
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
