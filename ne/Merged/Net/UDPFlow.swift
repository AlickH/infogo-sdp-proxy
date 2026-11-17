import Foundation

/// Hysteria2 UDP 会话的抽象；生产实现是 `Hysteria2UDPTransport`，自检用 mock。
protocol UDPFlowTransport: AnyObject {
    func send(_ payload: Data, host: String, port: UInt16) -> Error?
    /// 阻塞读取一个响应；连接关闭/失败返回 nil。
    func receive() -> (payload: Data, address: String)?
    func close()
}

/// IPv4/IPv6 UDP 包的解析与构造（只做引擎需要的最小子集）。
///
/// 地址用 `[UInt8]` 表示，长度就是协议族（4 = IPv4，16 = IPv6）。
/// IPv6 只支持「下一个头就是 UDP」：扩展头（分片、路由、逐跳）一律拒绝，
/// 与 IPv4 侧「分片不支持」的取舍一致。
enum UDPPacket {
    struct Parsed {
        let source: [UInt8]
        let destination: [UInt8]
        let sourcePort: UInt16
        let destinationPort: UInt16
        let payload: Data

        var isIPv6: Bool { source.count == 16 }
        var sourceString: String { UDPPacket.string(source) }
        var destinationString: String { UDPPacket.string(destination) }
    }

    /// 地址的文本形式（日志与会话键；IPv4 是点分十进制，IPv6 用 inet_ntop
    /// 的规范压缩形式，与 hev 交出 SOCKS5 请求时的写法一致）。
    static func string(_ address: [UInt8]) -> String {
        if address.count == 4 {
            return address.map(String.init).joined(separator: ".")
        }
        guard address.count == 16 else { return "?" }
        var addr = in6_addr()
        withUnsafeMutableBytes(of: &addr) { $0.copyBytes(from: address) }
        var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        inet_ntop(AF_INET6, &addr, &buf, socklen_t(INET6_ADDRSTRLEN))
        return String(cString: buf)
    }

    static func parse(_ packet: Data) -> Parsed? {
        switch packet.first.map({ $0 >> 4 }) {
        case 4: return parseIPv4(packet)
        case 6: return parseIPv6(packet)
        default: return nil
        }
    }

    private static func parseIPv4(_ packet: Data) -> Parsed? {
        guard packet.count >= 28 else { return nil }
        let ihl = Int(packet[0] & 0x0f) * 4
        guard ihl >= 20, packet[9] == 17 else { return nil }
        let fragment = UInt16(packet[6]) << 8 | UInt16(packet[7])
        guard fragment & 0x3fff == 0 else { return nil }       // 分片不支持
        let total = Int(packet[2]) << 8 | Int(packet[3])
        let end = total == 0 ? packet.count : min(total, packet.count)
        guard end >= ihl + 8 else { return nil }
        let source = Array(packet[12..<16])
        let destination = Array(packet[16..<20])
        let sourcePort = UInt16(packet[ihl]) << 8 | UInt16(packet[ihl + 1])
        let destinationPort = UInt16(packet[ihl + 2]) << 8 | UInt16(packet[ihl + 3])
        let udpLength = Int(packet[ihl + 4]) << 8 | Int(packet[ihl + 5])
        guard udpLength >= 8, ihl + udpLength <= end else { return nil }
        let payload = Data(packet[(ihl + 8)..<(ihl + udpLength)])
        return Parsed(source: source, destination: destination,
                      sourcePort: sourcePort, destinationPort: destinationPort,
                      payload: payload)
    }

    private static func parseIPv6(_ packet: Data) -> Parsed? {
        guard packet.count >= 48, packet[6] == 17 else { return nil }  // 扩展头不支持
        let payloadLength = Int(packet[4]) << 8 | Int(packet[5])
        let end = 40 + payloadLength
        guard payloadLength >= 8, end <= packet.count else { return nil }
        let source = Array(packet[8..<24])
        let destination = Array(packet[24..<40])
        let sourcePort = UInt16(packet[40]) << 8 | UInt16(packet[41])
        let destinationPort = UInt16(packet[42]) << 8 | UInt16(packet[43])
        let udpLength = Int(packet[44]) << 8 | Int(packet[45])
        guard udpLength >= 8, 40 + udpLength <= end else { return nil }
        let payload = Data(packet[(40 + 8)..<(40 + udpLength)])
        return Parsed(source: source, destination: destination,
                      sourcePort: sourcePort, destinationPort: destinationPort,
                      payload: payload)
    }

    static func build(source: [UInt8], sourcePort: UInt16,
                      destination: [UInt8], destinationPort: UInt16,
                      payload: Data) -> Data? {
        guard source.count == destination.count,
              source.count == 4 || source.count == 16,
              payload.count <= 65507 else { return nil }
        if source.count == 16 {
            return buildIPv6(source: source, sourcePort: sourcePort,
                             destination: destination,
                             destinationPort: destinationPort, payload: payload)
        }
        var udp = Data()
        udp.append(contentsOf: [UInt8(sourcePort >> 8), UInt8(sourcePort & 0xff)])
        udp.append(contentsOf: [UInt8(destinationPort >> 8), UInt8(destinationPort & 0xff)])
        let udpLength = UInt16(8 + payload.count)
        udp.append(contentsOf: [UInt8(udpLength >> 8), UInt8(udpLength & 0xff)])
        udp.append(contentsOf: [0, 0])                          // checksum 占位
        udp.append(payload)
        let pseudo = source + destination + [0, 17, UInt8(udpLength >> 8), UInt8(udpLength & 0xff)]
        var checksum = onesComplement(pseudo + Array(udp))
        if checksum == 0 { checksum = 0xffff }                  // UDP checksum 0 表示未计算
        udp[6] = UInt8(checksum >> 8)
        udp[7] = UInt8(checksum & 0xff)

        var ip = Data([0x45, 0x00])
        let total = UInt16(20 + udp.count)
        ip.append(contentsOf: [UInt8(total >> 8), UInt8(total & 0xff)])
        ip.append(contentsOf: [0, 0, 0, 0, 64, 17, 0, 0])
        ip.append(contentsOf: source)
        ip.append(contentsOf: destination)
        let headerChecksum = onesComplement(Array(ip))
        ip[10] = UInt8(headerChecksum >> 8)
        ip[11] = UInt8(headerChecksum & 0xff)
        ip.append(udp)
        return ip
    }

    /// IPv6 版构造：UDP 校验和在这里是**必填**（与 IPv4 不同），
    /// 伪首部是 16 字节源 + 16 字节目的 + 4 字节长度 + 4 字节下一头。
    private static func buildIPv6(source: [UInt8], sourcePort: UInt16,
                                  destination: [UInt8], destinationPort: UInt16,
                                  payload: Data) -> Data? {
        let udpLength = UInt16(8 + payload.count)
        var udp = Data()
        udp.append(contentsOf: [UInt8(sourcePort >> 8), UInt8(sourcePort & 0xff)])
        udp.append(contentsOf: [UInt8(destinationPort >> 8), UInt8(destinationPort & 0xff)])
        udp.append(contentsOf: [UInt8(udpLength >> 8), UInt8(udpLength & 0xff)])
        udp.append(contentsOf: [0, 0])                          // checksum 占位
        udp.append(payload)
        let pseudo = source + destination
            + [0, 0, UInt8(udpLength >> 8), UInt8(udpLength & 0xff), 0, 0, 0, 17]
        var checksum = onesComplement(pseudo + Array(udp))
        if checksum == 0 { checksum = 0xffff }
        udp[6] = UInt8(checksum >> 8)
        udp[7] = UInt8(checksum & 0xff)

        var ip = Data([0x60, 0x00, 0x00, 0x00])
        ip.append(contentsOf: [UInt8(udpLength >> 8), UInt8(udpLength & 0xff)])
        ip.append(contentsOf: [17, 64])
        ip.append(contentsOf: source)
        ip.append(contentsOf: destination)
        ip.append(udp)
        return ip
    }

    static func verifyChecksums(_ packet: Data) -> Bool {
        guard let version = packet.first.map({ $0 >> 4 }) else { return false }
        if version == 6 {
            guard packet.count >= 48, packet[6] == 17 else { return false }
            let udpLength = Int(packet[44]) << 8 | Int(packet[45])
            guard udpLength >= 8, 40 + udpLength <= packet.count else { return false }
            let source = Array(packet[8..<24])
            let destination = Array(packet[24..<40])
            let pseudo = source + destination
                + [0, 0, UInt8(udpLength >> 8), UInt8(udpLength & 0xff), 0, 0, 0, 17]
            return onesComplement(pseudo + Array(packet[40..<(40 + udpLength)])) == 0
        }
        guard version == 4, packet.count >= 28 else { return false }
        let ihl = Int(packet[0] & 0x0f) * 4
        guard packet.count >= ihl + 8, packet[9] == 17 else { return false }
        if onesComplement(Array(packet[0..<ihl])) != 0 { return false }
        let udpLength = Int(packet[ihl + 4]) << 8 | Int(packet[ihl + 5])
        guard udpLength >= 8, ihl + udpLength <= packet.count else { return false }
        let source = Array(packet[12..<16])
        let destination = Array(packet[16..<20])
        let pseudo = source + destination + [0, 17, UInt8(udpLength >> 8), UInt8(udpLength & 0xff)]
        return onesComplement(pseudo + Array(packet[ihl..<(ihl + udpLength)])) == 0
    }

    private static func onesComplement(_ bytes: [UInt8]) -> UInt16 {
        var sum: UInt32 = 0
        var i = 0
        while i + 1 < bytes.count {
            sum += UInt32(bytes[i]) << 8 | UInt32(bytes[i + 1])
            i += 2
        }
        if i < bytes.count { sum += UInt32(bytes[i]) << 8 }
        while sum >> 16 != 0 { sum = (sum & 0xffff) + (sum >> 16) }
        return ~UInt16(sum & 0xffff)
    }
}

/// 一个 Hysteria2 UDP 5-tuple 会话：客户端 src → 目标 dst。
final class UDPFlow: @unchecked Sendable {
    let key: String
    var onClose: (() -> Void)?

    private let transport: UDPFlowTransport
    private let targetHost: String
    private let targetPort: UInt16
    private let targetIP: [UInt8]
    private let clientIP: [UInt8]
    private let clientPort: UInt16
    private let outbound: (Data) -> Void
    private let readQueue = DispatchQueue(label: "hy2.udp.read")
    private let lock = NSLock()
    private var closed = false
    private var _lastActivity = Date()

    var lastActivity: Date {
        lock.lock(); defer { lock.unlock() }
        return _lastActivity
    }

    init?(key: String, transport: UDPFlowTransport, targetHost: String,
          targetPort: UInt16, targetIP: [UInt8], clientIP: [UInt8],
          clientPort: UInt16, outbound: @escaping (Data) -> Void) {
        guard targetIP.count == clientIP.count,
              targetIP.count == 4 || targetIP.count == 16 else { return nil }
        self.key = key
        self.transport = transport
        self.targetHost = targetHost
        self.targetPort = targetPort
        self.targetIP = targetIP
        self.clientIP = clientIP
        self.clientPort = clientPort
        self.outbound = outbound
    }

    func start() {
        readQueue.async { [weak self] in self?.receiveLoop() }
    }

    func send(_ payload: Data) -> Error? {
        if isClosed { return nil }
        touch()
        return transport.send(payload, host: targetHost, port: targetPort)
    }

    private var isClosed: Bool {
        lock.lock(); defer { lock.unlock() }
        return closed
    }

    private func touch() {
        lock.lock(); _lastActivity = Date(); lock.unlock()
    }

    private func receiveLoop() {
        while !isClosed {
            guard let reply = transport.receive() else { break }
            touch()
            guard let packet = UDPPacket.build(
                source: targetIP, sourcePort: targetPort,
                destination: clientIP, destinationPort: clientPort,
                payload: reply.payload
            ) else { continue }
            outbound(packet)
        }
        close()
    }

    func close() {
        lock.lock()
        if closed { lock.unlock(); return }
        closed = true
        lock.unlock()
        transport.close()
        onClose?()
    }
}
