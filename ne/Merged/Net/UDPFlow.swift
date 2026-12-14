import Foundation

/// Hysteria2 UDP 会话的抽象；生产实现是 `Hysteria2UDPTransport`，自检用 mock。
protocol UDPFlowTransport: AnyObject {
    func send(_ payload: Data, host: String, port: UInt16) -> Error?
    /// 阻塞读取一个响应；连接关闭/失败返回 nil。
    func receive() -> (payload: Data, address: String)?
    func close()
    /// 是否支持 Endpoint-Independent Mapping（同一上游会话按包目标转发并回传真实源地址）。
    var isEndpointIndependent: Bool { get }
    /// 可选推送式接收：支持时直接把回包派发到 `queue` 上的 `handler`，不再占用阻塞接收线程。
    func startReceiving(
        on queue: DispatchQueue,
        handler: @escaping @Sendable ((payload: Data, address: String)?) -> Void
    ) -> Bool
}

extension UDPFlowTransport {
    var isEndpointIndependent: Bool { false }
    func startReceiving(
        on queue: DispatchQueue,
        handler: @escaping @Sendable ((payload: Data, address: String)?) -> Void
    ) -> Bool { false }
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
        /// 复制而非切片：Foundation 的 `Data` 范围下标会复制，真要零拷贝需自己管理整包
        /// 生命周期；UDP 载荷通常 ≤1500B，复制成本低于生命周期管理复杂度，故保留复制。
        let payload: Data

        var isIPv6: Bool { source.count == 16 }
        var sourceString: String { UDPPacket.string(source) }
        var destinationString: String { UDPPacket.string(destination) }
    }

    /// 地址的文本形式（日志与会话键；IPv4 是点分十进制，IPv6 用 inet_ntop
    /// 的规范压缩形式，与 hev 交出 SOCKS5 请求时的写法一致）。
    static func string(_ address: [UInt8]) -> String {
        if address.count == 4 {
            return "\(address[0]).\(address[1]).\(address[2]).\(address[3])"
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
        packet.withUnsafeBytes { raw -> Parsed? in
            guard raw.count >= 28, let base = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else {
                return nil
            }
            let ihl = Int(base[0] & 0x0f) * 4
            guard ihl >= 20, base[9] == 17 else { return nil }
            let fragment = UInt16(base[6]) << 8 | UInt16(base[7])
            guard fragment & 0x3fff == 0 else { return nil }       // 分片不支持
            let total = Int(base[2]) << 8 | Int(base[3])
            let end = total == 0 ? raw.count : min(total, raw.count)
            guard end >= ihl + 8 else { return nil }
            let source = [base[12], base[13], base[14], base[15]]
            let destination = [base[16], base[17], base[18], base[19]]
            let sourcePort = UInt16(base[ihl]) << 8 | UInt16(base[ihl + 1])
            let destinationPort = UInt16(base[ihl + 2]) << 8 | UInt16(base[ihl + 3])
            let udpLength = Int(base[ihl + 4]) << 8 | Int(base[ihl + 5])
            guard udpLength >= 8, ihl + udpLength <= end else { return nil }
            let payload = Data(bytes: base.advanced(by: ihl + 8), count: udpLength - 8)
            return Parsed(source: source, destination: destination,
                          sourcePort: sourcePort, destinationPort: destinationPort,
                          payload: payload)
        }
    }

    private static func parseIPv6(_ packet: Data) -> Parsed? {
        packet.withUnsafeBytes { raw -> Parsed? in
            guard raw.count >= 48, let base = raw.baseAddress?.assumingMemoryBound(to: UInt8.self),
                  base[6] == 17 else { return nil }  // 扩展头不支持
            let payloadLength = Int(base[4]) << 8 | Int(base[5])
            let end = 40 + payloadLength
            guard payloadLength >= 8, end <= raw.count else { return nil }
            let source = Array(UnsafeBufferPointer(start: base.advanced(by: 8), count: 16))
            let destination = Array(UnsafeBufferPointer(start: base.advanced(by: 24), count: 16))
            let sourcePort = UInt16(base[40]) << 8 | UInt16(base[41])
            let destinationPort = UInt16(base[42]) << 8 | UInt16(base[43])
            let udpLength = Int(base[44]) << 8 | Int(base[45])
            guard udpLength >= 8, 40 + udpLength <= end else { return nil }
            let payload = Data(bytes: base.advanced(by: 48), count: udpLength - 8)
            return Parsed(source: source, destination: destination,
                          sourcePort: sourcePort, destinationPort: destinationPort,
                          payload: payload)
        }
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
        let udpLength = 8 + payload.count
        let totalLength = 20 + udpLength
        var packet = Data(count: totalLength)
        packet.withUnsafeMutableBytes { raw in
            guard let out = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
            // IPv4 首部 (20B)
            out[0] = 0x45
            out[1] = 0x00
            out[2] = UInt8((totalLength >> 8) & 0xff)
            out[3] = UInt8(totalLength & 0xff)
            out[4] = 0; out[5] = 0; out[6] = 0; out[7] = 0
            out[8] = 64
            out[9] = 17
            out[10] = 0; out[11] = 0
            out[12] = source[0]; out[13] = source[1]; out[14] = source[2]; out[15] = source[3]
            out[16] = destination[0]; out[17] = destination[1]; out[18] = destination[2]; out[19] = destination[3]

            let ipSum = foldOnesComplement(accumulateOnesComplement(out, count: 20))
            out[10] = UInt8(ipSum >> 8)
            out[11] = UInt8(ipSum & 0xff)

            // UDP 首部 (8B) + payload
            out[20] = UInt8(sourcePort >> 8)
            out[21] = UInt8(sourcePort & 0xff)
            out[22] = UInt8(destinationPort >> 8)
            out[23] = UInt8(destinationPort & 0xff)
            out[24] = UInt8((udpLength >> 8) & 0xff)
            out[25] = UInt8(udpLength & 0xff)
            out[26] = 0; out[27] = 0
            if !payload.isEmpty {
                payload.withUnsafeBytes { pRaw in
                    if let pBase = pRaw.baseAddress {
                        memcpy(out.advanced(by: 28), pBase, pRaw.count)
                    }
                }
            }

            // IPv4 UDP 伪首部：src(4) + dst(4) + zero(1) + proto(17) + udpLen(2)
            // 注意 src+dst 已连续位于 out[12..<20]，直接累加避免额外数组分配。
            var udpAcc = accumulateOnesComplement(out.advanced(by: 12), count: 8)
            udpAcc &+= 17 &+ UInt32(udpLength)
            udpAcc &+= accumulateOnesComplement(out.advanced(by: 20), count: udpLength)
            var udpSum = foldOnesComplement(udpAcc)
            if udpSum == 0 { udpSum = 0xffff }                  // UDP checksum 0 表示未计算
            out[26] = UInt8(udpSum >> 8)
            out[27] = UInt8(udpSum & 0xff)
        }
        return packet
    }

    /// IPv6 版构造：UDP 校验和在这里是**必填**（与 IPv4 不同），
    /// 伪首部是 16 字节源 + 16 字节目的 + 4 字节长度 + 4 字节下一头。
    private static func buildIPv6(source: [UInt8], sourcePort: UInt16,
                                  destination: [UInt8], destinationPort: UInt16,
                                  payload: Data) -> Data? {
        let udpLength = 8 + payload.count
        let totalLength = 40 + udpLength
        var packet = Data(count: totalLength)
        packet.withUnsafeMutableBytes { raw in
            guard let out = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
            // IPv6 首部 (40B)
            out[0] = 0x60; out[1] = 0x00; out[2] = 0x00; out[3] = 0x00
            out[4] = UInt8((udpLength >> 8) & 0xff)
            out[5] = UInt8(udpLength & 0xff)
            out[6] = 17
            out[7] = 64
            source.withUnsafeBytes { sRaw in
                if let sBase = sRaw.baseAddress { memcpy(out.advanced(by: 8), sBase, 16) }
            }
            destination.withUnsafeBytes { dRaw in
                if let dBase = dRaw.baseAddress { memcpy(out.advanced(by: 24), dBase, 16) }
            }

            // UDP 首部 (8B) + payload
            out[40] = UInt8(sourcePort >> 8)
            out[41] = UInt8(sourcePort & 0xff)
            out[42] = UInt8(destinationPort >> 8)
            out[43] = UInt8(destinationPort & 0xff)
            out[44] = UInt8((udpLength >> 8) & 0xff)
            out[45] = UInt8(udpLength & 0xff)
            out[46] = 0; out[47] = 0
            if !payload.isEmpty {
                payload.withUnsafeBytes { pRaw in
                    if let pBase = pRaw.baseAddress {
                        memcpy(out.advanced(by: 48), pBase, pRaw.count)
                    }
                }
            }

            // IPv6 UDP 伪首部：src(16) + dst(16) 已连续位于 out[8..<40]
            var udpAcc = accumulateOnesComplement(out.advanced(by: 8), count: 32)
            udpAcc &+= UInt32(udpLength) &+ 17
            udpAcc &+= accumulateOnesComplement(out.advanced(by: 40), count: udpLength)
            var udpSum = foldOnesComplement(udpAcc)
            if udpSum == 0 { udpSum = 0xffff }
            out[46] = UInt8(udpSum >> 8)
            out[47] = UInt8(udpSum & 0xff)
        }
        return packet
    }

    static func verifyChecksums(_ packet: Data) -> Bool {
        packet.withUnsafeBytes { raw -> Bool in
            guard raw.count >= 1, let base = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else {
                return false
            }
            let version = base[0] >> 4
            if version == 6 {
                guard raw.count >= 48, base[6] == 17 else { return false }
                let udpLength = Int(base[44]) << 8 | Int(base[45])
                guard udpLength >= 8, 40 + udpLength <= raw.count else { return false }
                var acc = accumulateOnesComplement(base.advanced(by: 8), count: 32)
                acc &+= UInt32(udpLength) &+ 17
                acc &+= accumulateOnesComplement(base.advanced(by: 40), count: udpLength)
                return foldOnesComplement(acc) == 0
            }
            guard version == 4, raw.count >= 28 else { return false }
            let ihl = Int(base[0] & 0x0f) * 4
            guard ihl >= 20, raw.count >= ihl + 8, base[9] == 17 else { return false }
            if foldOnesComplement(accumulateOnesComplement(base, count: ihl)) != 0 { return false }
            let udpLength = Int(base[ihl + 4]) << 8 | Int(base[ihl + 5])
            guard udpLength >= 8, ihl + udpLength <= raw.count else { return false }
            var acc = accumulateOnesComplement(base.advanced(by: 12), count: 8)
            acc &+= 17 &+ UInt32(udpLength)
            acc &+= accumulateOnesComplement(base.advanced(by: ihl), count: udpLength)
            return foldOnesComplement(acc) == 0
        }
    }

    @inline(__always)
    private static func accumulateOnesComplement(_ ptr: UnsafePointer<UInt8>, count: Int) -> UInt32 {
        var sum: UInt32 = 0
        var i = 0
        while i + 1 < count {
            sum &+= (UInt32(ptr[i]) << 8) | UInt32(ptr[i + 1])
            i += 2
        }
        if i < count {
            sum &+= UInt32(ptr[i]) << 8
        }
        return sum
    }

    @inline(__always)
    private static func foldOnesComplement(_ initial: UInt32) -> UInt16 {
        var sum = initial
        while (sum >> 16) != 0 {
            sum = (sum & 0xffff) &+ (sum >> 16)
        }
        return ~UInt16(sum & 0xffff)
    }

    /// 解析 `host:port`（支持 IPv4、带方括号 `[ipv6]:port`、不带方括号 `ipv6:port` 及域名）。
    static func parseHostPort(_ address: String) -> (host: String, port: UInt16)? {
        let trimmed = address.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        if trimmed.hasPrefix("[") {
            guard let close = trimmed.firstIndex(of: "]") else { return nil }
            let host = String(trimmed[trimmed.index(after: trimmed.startIndex)..<close])
            let rest = trimmed[trimmed.index(after: close)...]
            guard !host.isEmpty, rest.hasPrefix(":"),
                  let port = UInt16(rest.dropFirst()) else { return nil }
            return (host, port)
        }
        guard let colon = trimmed.lastIndex(of: ":") else { return nil }
        let host = String(trimmed[..<colon])
        let portText = String(trimmed[trimmed.index(after: colon)...])
        guard !host.isEmpty, let port = UInt16(portText) else { return nil }
        return (host, port)
    }

    /// 解析 IPv4（4 字节）或 IPv6（16 字节）字面量；非 IP 返回 nil。
    static func parseIPBytes(_ host: String) -> [UInt8]? {
        var trimmed = host.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.hasPrefix("[") && trimmed.hasSuffix("]") {
            trimmed = String(trimmed.dropFirst().dropLast())
        }
        var v4 = in_addr()
        if trimmed.withCString({ inet_pton(AF_INET, $0, &v4) }) == 1 {
            return withUnsafeBytes(of: &v4) { Array($0) }
        }
        var v6 = in6_addr()
        if trimmed.withCString({ inet_pton(AF_INET6, $0, &v6) }) == 1 {
            return withUnsafeBytes(of: &v6) { Array($0) }
        }
        return nil
    }

    /// 归一化 peerMap 的查询键：`[ipv6]:port` 或 `host:port`（小写）。
    static func canonicalPeerKey(host: String, port: UInt16) -> String {
        var h = host.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if h.hasPrefix("[") && h.hasSuffix("]") {
            h = String(h.dropFirst().dropLast())
        }
        return h.contains(":") ? "[\(h)]:\(port)" : "\(h):\(port)"
    }
}

/// UDP 地址的数值形式：IPv4 一个 `UInt32`，IPv6 两个 `UInt64`（均按大端解读）。
enum UDPAddress: Hashable {
    case ipv4(UInt32)
    case ipv6(high: UInt64, low: UInt64)

    init(_ bytes: [UInt8]) {
        switch bytes.count {
        case 4:
            var value: UInt32 = 0
            withUnsafeMutableBytes(of: &value) { $0.copyBytes(from: bytes) }
            self = .ipv4(UInt32(bigEndian: value))
        case 16:
            var high: UInt64 = 0
            var low: UInt64 = 0
            withUnsafeMutableBytes(of: &high) { $0.copyBytes(from: bytes[0..<8]) }
            withUnsafeMutableBytes(of: &low) { $0.copyBytes(from: bytes[8..<16]) }
            self = .ipv6(high: UInt64(bigEndian: high), low: UInt64(bigEndian: low))
        default:
            preconditionFailure("UDP 地址必须是 4 或 16 字节")
        }
    }

    /// 文本形式；只用于建流与日志等非每包路径。
    var string: String {
        switch self {
        case .ipv4(let value):
            return "\(value >> 24 & 0xff).\(value >> 16 & 0xff).\(value >> 8 & 0xff).\(value & 0xff)"
        case .ipv6(let high, let low):
            var bytes: [UInt8] = []
            bytes.reserveCapacity(16)
            var h = high.bigEndian
            var l = low.bigEndian
            withUnsafeBytes(of: &h) { bytes.append(contentsOf: $0) }
            withUnsafeBytes(of: &l) { bytes.append(contentsOf: $0) }
            return UDPPacket.string(bytes)
        }
    }
}

/// UDP 会话在 `udpFlows` / `pendingUDP` 中的键：策略数值 id、源、目的、EI 标志。
///
/// 字符串键每包都要把地址格式化成文本再拼接、哈希；这里每包只做定长字节拷贝。
/// EI 会话不区分目标，目的地址与端口固定为零值，同一策略下同源端口复用一条会话。
struct UDPFlowKey: Hashable {
    let policyID: UInt32
    let source: UDPAddress
    let sourcePort: UInt16
    let destination: UDPAddress
    let destinationPort: UInt16
    let isEndpointIndependent: Bool

    init(policyID: UInt32, udp: UDPPacket.Parsed, isEndpointIndependent: Bool) {
        self.policyID = policyID
        self.source = UDPAddress(udp.source)
        self.sourcePort = udp.sourcePort
        self.isEndpointIndependent = isEndpointIndependent
        if isEndpointIndependent {
            self.destination = .ipv4(0)
            self.destinationPort = 0
        } else {
            self.destination = UDPAddress(udp.destination)
            self.destinationPort = udp.destinationPort
        }
    }

    /// 显示用会话标识（与原字符串键格式一致）；建流时构造一次。
    func displayKey(policy: String) -> String {
        let sourceText = source.string
        if isEndpointIndependent {
            return "\(policy)|\(sourceText):\(sourcePort)"
        }
        return "\(policy)|\(sourceText):\(sourcePort)|\(destination.string):\(destinationPort)"
    }
}

/// 一个 UDP 会话：Endpoint-Independent（`policy|src:port`）或 5-tuple。
final class UDPFlow: @unchecked Sendable {
    /// 显示用会话标识，建流时构造一次；字典键是 `UDPFlowKey`，不要用它查表。
    let key: String
    let isEndpointIndependent: Bool
    let groupName: String?
    var onClose: (() -> Void)?
    /// 流量增量回调（节流 0.5s），供 RequestLog 刷新进行中 UDP 会话的字节数与速率。
    var onTraffic: ((_ bytesIn: UInt64, _ bytesOut: UInt64) -> Void)?
    /// 会话关闭回调（带累计下行/上行字节数与可选错误），供 RequestLog.finish 使用。
    var onFinish: ((_ bytesIn: UInt64, _ bytesOut: UInt64, _ error: String?) -> Void)?
    /// 收到首个上游回包时触发一次（用于 Smart 组记录真实 UDP 首包 RTT）。
    var onFirstReply: (() -> Void)?
    /// 首包发出后超时仍未收到任何上游回包时触发一次（用于识别 UDP 黑洞节点）。
    var onFirstReplyTimeout: (() -> Void)?

    private let transport: UDPFlowTransport
    private let targetHost: String
    private let targetPort: UInt16
    private let targetIP: [UInt8]
    private let clientIP: [UInt8]
    private let clientPort: UInt16
    private let outbound: (Data) -> Void
    private let resolveDomainToFakeIP: ((String) -> [UInt8]?)?
    private let lock = NSLock()
    private var closed = false
    private var repliedOnce = false
    private var txPacketsWithoutReply = 0
    private static let noReplyDatagramThreshold = 6
    private var firstReplyTimer: DispatchWorkItem?
    /// 单调纳秒；send/touch 按 100 ms 粒度采样写入，避免每包取墙钟。
    private var _lastActivityNanoseconds = DispatchTime.now().uptimeNanoseconds
    private static let activitySampleIntervalNanoseconds: UInt64 = 100_000_000
    private var _idleTimeout: TimeInterval
    private var bytesIn: UInt64 = 0
    private var bytesOut: UInt64 = 0
    private var lastTrafficReportAtNanoseconds: UInt64 = 0
    private static let trafficReportIntervalNanoseconds: UInt64 = 500_000_000

    /// EI 模式下「上游视角地址 → 应用视角目的地址」映射（上限 512 项，LRU 淘汰）。
    private static let maxPeerEntries = 512
    private var peerMap: [String: (ip: [UInt8], port: UInt16, seq: UInt64)] = [:]
    private var peerSeq: UInt64 = 0
    private var _droppedReplies = 0

    /// EI 目标登记参数（含回包映射要用的目的 IP）；与最近一次登记相同就跳过重复登记。
    private struct PeerRegistration: Equatable {
        let host: String
        let port: UInt16
        let ip: [UInt8]
    }
    private var lastTargetPeer: PeerRegistration?
    private var lastRealIPPeer: PeerRegistration?

    private static let pushQueues: [DispatchQueue] = (0..<4).map {
        DispatchQueue(label: "com.alick.flame.udp.push.\($0)", qos: .utility)
    }
    private static let blockingReceiveQueue: OperationQueue = {
        let q = OperationQueue()
        q.name = "com.alick.flame.udp.blocking-recv"
        q.qualityOfService = .utility
        q.maxConcurrentOperationCount = 32
        return q
    }()

    var lastActivity: Date {
        lock.lock()
        let last = _lastActivityNanoseconds
        lock.unlock()
        let idleNanoseconds = DispatchTime.now().uptimeNanoseconds &- last
        return Date(timeIntervalSinceNow: -Double(idleNanoseconds) / 1_000_000_000)
    }

    /// 空闲判定与内部时间戳同用单调时钟，避免墙钟跳变影响 sweep。
    func isIdle(at nowNanoseconds: UInt64) -> Bool {
        lock.lock(); defer { lock.unlock() }
        return Double(nowNanoseconds &- _lastActivityNanoseconds) > _idleTimeout * 1_000_000_000
    }

    var idleTimeout: TimeInterval {
        lock.lock(); defer { lock.unlock() }
        return _idleTimeout
    }

    var droppedReplies: Int {
        lock.lock(); defer { lock.unlock() }
        return _droppedReplies
    }

    func updateIdleTimeout(_ candidate: TimeInterval) {
        lock.lock()
        if candidate > _idleTimeout { _idleTimeout = candidate }
        lock.unlock()
    }

    init?(key: String, transport: UDPFlowTransport, targetHost: String,
          targetPort: UInt16, targetIP: [UInt8], clientIP: [UInt8],
          clientPort: UInt16, idleTimeout: TimeInterval = 60,
          groupName: String? = nil,
          resolveDomainToFakeIP: ((String) -> [UInt8]?)? = nil,
          outbound: @escaping (Data) -> Void) {
        guard targetIP.count == clientIP.count,
              targetIP.count == 4 || targetIP.count == 16 else { return nil }
        self.key = key
        self.isEndpointIndependent = transport.isEndpointIndependent
        self.groupName = groupName
        self.transport = transport
        self.targetHost = targetHost
        self.targetPort = targetPort
        self.targetIP = targetIP
        self.clientIP = clientIP
        self.clientPort = clientPort
        self._idleTimeout = max(1, idleTimeout)
        self.resolveDomainToFakeIP = resolveDomainToFakeIP
        self.outbound = outbound
    }

    func start() {
        lock.lock()
        if closed {
            lock.unlock()
            return
        }
        lock.unlock()
        if onFirstReplyTimeout != nil {
            let timer = DispatchWorkItem { [weak self] in
                guard let self else { return }
                var fireTimeout: (() -> Void)?
                self.lock.lock()
                if !self.closed && !self.repliedOnce {
                    fireTimeout = self.onFirstReplyTimeout
                    self.onFirstReplyTimeout = nil
                }
                self.firstReplyTimer = nil
                self.lock.unlock()
                fireTimeout?()
            }
            lock.lock()
            if !closed && !repliedOnce {
                firstReplyTimer = timer
                lock.unlock()
                DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + 5.0, execute: timer)
            } else {
                lock.unlock()
            }
        }
        let pushQueue = Self.pushQueues[abs(key.hashValue) % Self.pushQueues.count]
        if transport.startReceiving(on: pushQueue, handler: { [weak self] reply in
            guard let self else { return }
            if let reply {
                self.handleReply(reply)
            } else {
                self.close()
            }
        }) {
            return
        }
        Self.blockingReceiveQueue.addOperation { [weak self] in
            self?.receiveLoop()
        }
    }

    func send(_ payload: Data) -> Error? {
        send(payload, dstIP: targetIP, dstPort: targetPort, targetHost: targetHost)
    }

    func send(_ payload: Data, dstIP: [UInt8], dstPort: UInt16,
              targetHost: String, realIP: String? = nil,
              timeoutCandidate: TimeInterval? = nil) -> Error? {
        var fireBlackhole: (() -> Void)?
        var timerToCancel: DispatchWorkItem?
        lock.lock()
        if closed { lock.unlock(); return nil }
        markActivityLocked(nowNanoseconds: DispatchTime.now().uptimeNanoseconds)
        if let timeoutCandidate, timeoutCandidate > _idleTimeout {
            _idleTimeout = timeoutCandidate
        }
        if isEndpointIndependent {
            let targetPeer = PeerRegistration(host: targetHost, port: dstPort, ip: dstIP)
            if targetPeer != lastTargetPeer || peerMap.count >= Self.maxPeerEntries {
                recordPeerLocked(host: targetHost, port: dstPort, dstIP: dstIP, dstPort: dstPort)
                lastTargetPeer = targetPeer
            }
            if let realIP, !realIP.isEmpty, realIP != targetHost {
                let realIPPeer = PeerRegistration(host: realIP, port: dstPort, ip: dstIP)
                if realIPPeer != lastRealIPPeer || peerMap.count >= Self.maxPeerEntries {
                    recordPeerLocked(host: realIP, port: dstPort, dstIP: dstIP, dstPort: dstPort)
                    lastRealIPPeer = realIPPeer
                }
            }
        }
        if !repliedOnce && onFirstReplyTimeout != nil {
            txPacketsWithoutReply += 1
            if txPacketsWithoutReply >= Self.noReplyDatagramThreshold {
                fireBlackhole = onFirstReplyTimeout
                onFirstReplyTimeout = nil
                timerToCancel = firstReplyTimer
                firstReplyTimer = nil
            }
        }
        lock.unlock()
        timerToCancel?.cancel()
        if let fireBlackhole {
            Diag.log("proxy", "UDP 连续发出 \(Self.noReplyDatagramThreshold) 个包无回包，记录失败样本 \(targetHost):\(targetPort)")
            fireBlackhole()
        }
        let err = transport.send(payload, host: targetHost, port: dstPort)
        if err == nil && !payload.isEmpty {
            reportTraffic(inDelta: 0, outDelta: UInt64(payload.count))
        }
        return err
    }

    private func markActivityLocked(nowNanoseconds: UInt64) {
        guard nowNanoseconds &- _lastActivityNanoseconds >= Self.activitySampleIntervalNanoseconds else {
            return
        }
        _lastActivityNanoseconds = nowNanoseconds
    }

    private func reportTraffic(inDelta: UInt64, outDelta: UInt64) {
        var callback: ((UInt64, UInt64) -> Void)?
        var snapshotIn: UInt64 = 0
        var snapshotOut: UInt64 = 0
        lock.lock()
        bytesIn &+= inDelta
        bytesOut &+= outDelta
        if !closed, let cb = onTraffic {
            let now = DispatchTime.now().uptimeNanoseconds
            if now &- lastTrafficReportAtNanoseconds >= Self.trafficReportIntervalNanoseconds {
                lastTrafficReportAtNanoseconds = now
                callback = cb
                snapshotIn = bytesIn
                snapshotOut = bytesOut
            }
        }
        lock.unlock()
        callback?(snapshotIn, snapshotOut)
    }

    private func recordPeerLocked(host: String, port: UInt16, dstIP: [UInt8], dstPort: UInt16) {
        let peerKey = UDPPacket.canonicalPeerKey(host: host, port: port)
        peerSeq &+= 1
        peerMap[peerKey] = (ip: dstIP, port: dstPort, seq: peerSeq)
        if peerMap.count > Self.maxPeerEntries {
            if let oldest = peerMap.min(by: { $0.value.seq < $1.value.seq })?.key {
                peerMap.removeValue(forKey: oldest)
            }
        }
    }

    private var isClosed: Bool {
        lock.lock(); defer { lock.unlock() }
        return closed
    }

    private func touch() {
        let now = DispatchTime.now().uptimeNanoseconds
        lock.lock()
        markActivityLocked(nowNanoseconds: now)
        lock.unlock()
    }

    private func receiveLoop() {
        while !isClosed {
            guard let reply = transport.receive() else { break }
            handleReply(reply)
        }
        close()
    }

    private func handleReply(_ reply: (payload: Data, address: String)) {
        if isClosed { return }
        touch()
        var fireFirst: (() -> Void)?
        var timerToCancel: DispatchWorkItem?
        lock.lock()
        if !repliedOnce {
            repliedOnce = true
            fireFirst = onFirstReply
            onFirstReply = nil
            onFirstReplyTimeout = nil
            timerToCancel = firstReplyTimer
            firstReplyTimer = nil
        }
        lock.unlock()
        timerToCancel?.cancel()
        fireFirst?()

        let sourceIP: [UInt8]
        let sourcePort: UInt16
        if !isEndpointIndependent {
            sourceIP = targetIP
            sourcePort = targetPort
        } else {
            guard let parsed = UDPPacket.parseHostPort(reply.address) else {
                lock.lock(); _droppedReplies += 1; lock.unlock()
                return
            }
            let peerKey = UDPPacket.canonicalPeerKey(host: parsed.host, port: parsed.port)
            lock.lock()
            let mapped = peerMap[peerKey]
            lock.unlock()
            if let mapped, mapped.ip.count == clientIP.count {
                sourceIP = mapped.ip
                sourcePort = mapped.port
            } else if let ipBytes = UDPPacket.parseIPBytes(parsed.host) {
                guard ipBytes.count == clientIP.count else {
                    lock.lock(); _droppedReplies += 1; lock.unlock()
                    return
                }
                if ipBytes.count == 4 && ipBytes[0] == 198 && ipBytes[1] == 18 {
                    lock.lock(); _droppedReplies += 1; lock.unlock()
                    return
                }
                sourceIP = ipBytes
                sourcePort = parsed.port
            } else if clientIP.count == 4,
                      let fakeBytes = resolveDomainToFakeIP?(parsed.host),
                      fakeBytes.count == 4 {
                sourceIP = fakeBytes
                sourcePort = parsed.port
            } else {
                lock.lock(); _droppedReplies += 1; lock.unlock()
                return
            }
        }

        guard let packet = UDPPacket.build(
            source: sourceIP, sourcePort: sourcePort,
            destination: clientIP, destinationPort: clientPort,
            payload: reply.payload
        ) else { return }
        outbound(packet)
        if !reply.payload.isEmpty {
            reportTraffic(inDelta: UInt64(reply.payload.count), outDelta: 0)
        }
    }

    func close(error: String? = nil) {
        lock.lock()
        if closed { lock.unlock(); return }
        closed = true
        let timerToCancel = firstReplyTimer
        firstReplyTimer = nil
        let finishCb = onFinish
        let closeCb = onClose
        let finalIn = bytesIn
        let finalOut = bytesOut
        onTraffic = nil
        onFinish = nil
        onFirstReply = nil
        onFirstReplyTimeout = nil
        onClose = nil
        lock.unlock()
        timerToCancel?.cancel()
        transport.close()
        finishCb?(finalIn, finalOut, error)
        closeCb?()
    }
}

/// 异步建流期间的待发送 UDP 队列：防止新流握手阻塞 TUN readPackets 回调。
final class PendingUDPFlow {
    struct QueuedPacket {
        let packet: Data
        let udp: UDPPacket.Parsed
        let domain: String?
        let realIP: String?
        let rule: String?

        init(packet: Data, udp: UDPPacket.Parsed,
             domain: String?, realIP: String?, rule: String? = nil) {
            self.packet = packet
            self.udp = udp
            self.domain = domain
            self.realIP = realIP
            self.rule = rule
        }
    }

    static let maxPackets = 16
    static let maxBytes = 65_536

    private(set) var queued: [QueuedPacket] = []
    private(set) var queuedBytes = 0
    let createdAt = Date()

    /// 入队一个报文；超限（16 包或 64 KiB）时丢弃最旧报文，返回本次丢弃包数。
    @discardableResult
    func enqueue(_ item: QueuedPacket) -> Int {
        queued.append(item)
        queuedBytes += item.udp.payload.count
        var dropped = 0
        while queued.count > Self.maxPackets || (queuedBytes > Self.maxBytes && queued.count > 1) {
            let removed = queued.removeFirst()
            queuedBytes -= removed.udp.payload.count
            dropped += 1
        }
        return dropped
    }

    func drainQueued() -> [QueuedPacket] {
        guard !queued.isEmpty else { return [] }
        let out = queued
        queued.removeAll(keepingCapacity: true)
        queuedBytes = 0
        return out
    }
}

/// UDP 分级空闲超时配置：短交互（DNS/NTP）快速释放槽位，QUIC 长流延长保留。
struct UDPTimeoutConfig: Sendable, Equatable {
    var dns: TimeInterval = 10
    var ntp: TimeInterval = 10
    var quic: TimeInterval = 120
    var defaultTimeout: TimeInterval = 60
    var portOverrides: [UInt16: TimeInterval] = [:]

    func timeout(forPort port: UInt16) -> TimeInterval {
        if let custom = portOverrides[port], custom > 0 { return custom }
        switch port {
        case 53, 853, 5353: return dns
        case 123: return ntp
        case 443: return quic
        default: return defaultTimeout
        }
    }

    static func parse(_ raw: [String: Any]?) -> UDPTimeoutConfig {
        var cfg = UDPTimeoutConfig()
        guard let raw else { return cfg }
        func positiveSeconds(_ v: Any) -> TimeInterval? {
            if let n = v as? NSNumber {
                let d = n.doubleValue
                return d > 0 ? d : nil
            }
            if let s = v as? String, let d = Double(s.trimmingCharacters(in: .whitespaces)), d > 0 {
                return d
            }
            return nil
        }
        for (k, v) in raw {
            guard let sec = positiveSeconds(v) else { continue }
            switch k.lowercased() {
            case "dns": cfg.dns = sec
            case "ntp": cfg.ntp = sec
            case "quic": cfg.quic = sec
            case "default": cfg.defaultTimeout = sec
            default:
                if let port = UInt16(k) {
                    cfg.portOverrides[port] = sec
                }
            }
        }
        return cfg
    }
}
