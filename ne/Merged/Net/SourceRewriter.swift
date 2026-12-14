import Foundation
import Darwin

/// 三层隧道（WireGuard / MASQUE CONNECT-IP）的**双向地址转换**。
///
/// ## 要解决的矛盾
///
/// 单 utun 上内核只会给应用的连接挑隧道自己的地址 `198.19.0.1` 做源。
/// 但 WireGuard 对端只认协议内的本机地址 `10.0.0.3`：
///
/// - 不改写：对端收到源 `198.19.0.1`，它没有这个地址，不回包
/// - 只改出向：对端回给 `10.0.0.3`，内核发现这个目的地址不属于任何已建立
///   的连接（连接是 `198.19.0.1` 发起的），直接回 RST
///
/// 抓包实测的第三条正是 RST：
/// ```
/// 198.19.0.1 > 10.0.0.2:5666  SYN
/// 10.0.0.2   > 10.0.0.3:5666  SYN-ACK
/// 10.0.0.3   > 10.0.0.2:5666  R      ← 内核重置
/// ```
///
/// ## 解法
///
/// 做完整的双向转换，让两侧各自看到的地址始终一致：
/// - OS → 引擎：源 `198.19.0.1` → `10.0.0.3`
/// - 引擎 → OS：目的 `10.0.0.3` → `198.19.0.1`
///
/// 内核侧看到的连接自始至终是 `198.19.0.1`，WireGuard 隧道内自始至终是
/// `10.0.0.3`。这正是 mihomo/Clash 那种用户态协议栈天然具备的行为。
///
/// IPv4 与 IPv6 各有一套：改地址必须同步重算传输层校验和（IPv6 没有
/// IP 头校验和，但 TCP/UDP/ICMPv6 的伪首部含地址）。
enum SourceRewriter {
    /// 改写源地址（OS → 引擎方向，IPv4）。
    /// 返回 nil 表示无需处理（已经是目标地址）或无法处理（非 IPv4）。
    static func rewrite(_ packet: Data, source to: String) -> Data? {
        guard let addr = parseAddress(to) else { return nil }
        return replace(packet, ipFrom: 12, ipTo: 16, with: addr)
    }

    /// 改写目的地址（引擎 → OS 方向，IPv4，NAT 还原）。
    /// 返回 nil 表示无需处理或无法处理。
    static func rewrite(_ packet: Data, destination to: String) -> Data? {
        guard let addr = parseAddress(to) else { return nil }
        return replace(packet, ipFrom: 16, ipTo: 20, with: addr)
    }

    /// 预解析版本的源地址改写。
    ///
    /// `address` 的表示与 `IPPrefix.parseIP` / `IPPrefix.source` 一致：
    /// **网络字节序值**（把报文里的 4 个地址字节按本机字节序读成 UInt32）。
    /// 不要传「首个八位组在高字节」的主机序值——两者在小端机上互为字节交换，
    /// 传错会得到 `9.0.66.10` 这种地址（VM E2E 实测踩过）。
    ///
    /// 为什么需要：热路径上每包都拿 `String` 调 `inet_pton` 是纯浪费——
    /// 隧道地址在配置生效时就是固定的，调用方缓存 UInt32 即可。
    static func rewrite(_ packet: Data, sourceAddress address: UInt32) -> Data? {
        replace(packet, ipFrom: 12, ipTo: 16, with: address)
    }

    /// 预解析版本的目的地址改写（NAT 还原）。
    static func rewrite(_ packet: Data, destinationAddress address: UInt32) -> Data? {
        replace(packet, ipFrom: 16, ipTo: 20, with: address)
    }

    /// IPv4 字符串 → 网络字节序 UInt32（与 `IPPrefix.parseIP` 同一表示）。非法返回 nil。
    static func parseAddress(_ text: String) -> UInt32? {
        var addr = in_addr()
        guard text.withCString({ inet_pton(AF_INET, $0, &addr) }) == 1 else { return nil }
        return addr.s_addr
    }

    /// 改写源地址（OS → 引擎方向，IPv6）。
    static func rewriteIPv6(_ packet: Data, source to: String) -> Data? {
        guard let addr = IPv6Addr.parseIP(to) else { return nil }
        return replaceIPv6(packet, ipOffset: 8, with: addr)
    }

    /// 预解析版本的源地址改写：隧道源地址在批量内只解析一次，热路径上
    /// 省掉每包 `inet_pton`。
    static func rewriteIPv6(_ packet: Data, sourceAddress address: IPv6Addr) -> Data? {
        replaceIPv6(packet, ipOffset: 8, with: address)
    }

    /// 改写目的地址（引擎 → OS 方向，IPv6，NAT 还原）。
    static func rewriteIPv6(_ packet: Data, destination to: String) -> Data? {
        guard let addr = IPv6Addr.parseIP(to) else { return nil }
        return replaceIPv6(packet, ipOffset: 24, with: addr)
    }

    /// 预解析版本的目的地址改写（NAT 还原）。
    static func rewriteIPv6(_ packet: Data, destinationAddress address: IPv6Addr) -> Data? {
        replaceIPv6(packet, ipOffset: 24, with: address)
    }

    /// 把 IP 头里 `[ipFrom, ipTo)` 这 4 字节换成 `address`（网络字节序），
    /// 并用 RFC 1624 增量校验和在 O(1) 内更新 IP 头与 TCP/UDP 校验和。
    ///
    /// 相比旧版（`[UInt8]` ↔ `Data` 5 次整包拷贝 + O(N) 重算整包负载校验和）：
    /// - 未变化时零拷贝返回 `nil`；
    /// - 变化时仅 1 次 `Data` 写时复制 + 常量级指令，不扫描传输层负载。
    private static func replace(_ packet: Data, ipFrom: Int, ipTo: Int,
                                with address: UInt32) -> Data? {
        guard packet.count >= 20 else { return nil }
        let host = UInt32(bigEndian: address)
        let n0 = UInt8((host >> 24) & 0xFF)
        let n1 = UInt8((host >> 16) & 0xFF)
        let n2 = UInt8((host >> 8) & 0xFF)
        let n3 = UInt8(host & 0xFF)

        // 先只读检查，非 IPv4 / 长度不足 / 地址相同直接返回，避免无谓拷贝。
        let ihl: Int = packet.withUnsafeBytes { raw in
            guard let b = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return -1 }
            guard (b[0] >> 4) == 4 else { return -1 }
            let h = Int(b[0] & 0x0F) * 4
            guard h >= 20, raw.count >= h, raw.count >= ipTo else { return -1 }
            if b[ipFrom] == n0 && b[ipFrom + 1] == n1 &&
               b[ipFrom + 2] == n2 && b[ipFrom + 3] == n3 {
                return -1
            }
            return h
        }
        guard ihl >= 20 else { return nil }

        var out = packet
        out.withUnsafeMutableBytes { raw in
            guard let p = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
            let count = raw.count
            let old1 = UInt16(p[ipFrom]) << 8 | UInt16(p[ipFrom + 1])
            let old2 = UInt16(p[ipFrom + 2]) << 8 | UInt16(p[ipFrom + 3])
            let new1 = UInt16(n0) << 8 | UInt16(n1)
            let new2 = UInt16(n2) << 8 | UInt16(n3)

            p[ipFrom] = n0
            p[ipFrom + 1] = n1
            p[ipFrom + 2] = n2
            p[ipFrom + 3] = n3

            // 1. 更新 IPv4 头校验和（RFC 1624 Eq. 3）；若原包未填校验和（测试构造包），
            //    就地重算 20+ 字节 IP 头，仍是 O(1) 且零分配。
            let oldIPC = UInt16(p[10]) << 8 | UInt16(p[11])
            if oldIPC != 0 {
                let newIPC = incrementalChecksum(old: oldIPC,
                                                 old1: old1, old2: old2,
                                                 new1: new1, new2: new2)
                p[10] = UInt8(newIPC >> 8)
                p[11] = UInt8(newIPC & 0xFF)
            } else {
                p[10] = 0; p[11] = 0
                let newIPC = checksumBytes(p, offset: 0, length: ihl)
                p[10] = UInt8(newIPC >> 8)
                p[11] = UInt8(newIPC & 0xFF)
            }

            // 2. 更新 TCP/UDP 传输层校验和（伪首部含源/目的 IP）。
            //    非首片分片没有传输层头；首片带 MF 时不能按片段重算，但 RFC 1624
            //    增量更新只依赖改变的 4 字节地址，对首片同样精确。
            let proto = p[9]
            guard proto == 6 || proto == 17 else { return }
            let fragField = Int(p[6]) << 8 | Int(p[7])
            let moreFragments = (fragField & 0x2000) != 0
            let fragmentOffset = fragField & 0x1FFF
            guard fragmentOffset == 0 else { return }

            let totalLen = min(count, Int(p[2]) << 8 | Int(p[3]))
            let transportLen = totalLen - ihl
            let field: Int
            if proto == 6 {
                guard transportLen >= 20 else { return }
                let tcpHeaderLen = Int(p[ihl + 12] >> 4) * 4
                guard tcpHeaderLen >= 20, tcpHeaderLen <= transportLen else { return }
                field = ihl + 16
            } else {
                guard transportLen >= 8 else { return }
                field = ihl + 6
            }
            guard field + 1 < count else { return }

            let oldTC = UInt16(p[field]) << 8 | UInt16(p[field + 1])
            if proto == 17 && oldTC == 0 {
                // UDP 校验和为 0 表示未启用，保持 0。
                return
            }
            if oldTC != 0 || moreFragments {
                var newTC = incrementalChecksum(old: oldTC,
                                                old1: old1, old2: old2,
                                                new1: new1, new2: new2)
                if proto == 17 && newTC == 0 { newTC = 0xFFFF }
                p[field] = UInt8(newTC >> 8)
                p[field + 1] = UInt8(newTC & 0xFF)
            } else {
                // 原 TCP 校验和为 0（例如未填校验和的测试包）：退回就地全量重算。
                p[field] = 0; p[field + 1] = 0
                var c = ipv4TransportChecksum(p, ihl: ihl, totalLen: totalLen, proto: proto)
                if proto == 17 && c == 0 { c = 0xFFFF }
                p[field] = UInt8(c >> 8)
                p[field + 1] = UInt8(c & 0xFF)
            }
        }
        return out
    }

    /// RFC 1624 Eq. 3 增量校验和：替换 2 个 16-bit word（4 字节 IPv4 地址）。
    @inline(__always)
    private static func incrementalChecksum(old: UInt16,
                                            old1: UInt16, old2: UInt16,
                                            new1: UInt16, new2: UInt16) -> UInt16 {
        var sum = UInt32(~old & 0xFFFF)
        sum &+= UInt32(~old1 & 0xFFFF) &+ UInt32(~old2 & 0xFFFF)
        sum &+= UInt32(new1) &+ UInt32(new2)
        sum = (sum & 0xFFFF) &+ (sum >> 16)
        sum = (sum & 0xFFFF) &+ (sum >> 16)
        return UInt16(~sum & 0xFFFF)
    }

    /// 就地计算连续字节段的 16-bit 1's complement 校验和（零分配）。
    @inline(__always)
    private static func checksumBytes(_ base: UnsafePointer<UInt8>,
                                      offset: Int, length: Int) -> UInt16 {
        var sum: UInt32 = 0
        var i = offset
        let end = offset + length
        while i + 1 < end {
            sum &+= (UInt32(base[i]) << 8) | UInt32(base[i + 1])
            i += 2
        }
        if i < end { sum &+= UInt32(base[i]) << 8 }
        while sum >> 16 != 0 { sum = (sum & 0xFFFF) &+ (sum >> 16) }
        return UInt16(~sum & 0xFFFF)
    }

    /// 就地计算 IPv4 伪首部 + 传输层段校验和（零分配）。
    @inline(__always)
    private static func ipv4TransportChecksum(_ p: UnsafePointer<UInt8>,
                                              ihl: Int, totalLen: Int,
                                              proto: UInt8) -> UInt16 {
        var sum: UInt32 = 0
        // 伪首部：src(12..15) + dst(16..19) + proto + segLen
        sum &+= (UInt32(p[12]) << 8) | UInt32(p[13])
        sum &+= (UInt32(p[14]) << 8) | UInt32(p[15])
        sum &+= (UInt32(p[16]) << 8) | UInt32(p[17])
        sum &+= (UInt32(p[18]) << 8) | UInt32(p[19])
        sum &+= UInt32(proto)
        sum &+= UInt32(totalLen - ihl)
        var i = ihl
        while i + 1 < totalLen {
            sum &+= (UInt32(p[i]) << 8) | UInt32(p[i + 1])
            i += 2
        }
        if i < totalLen { sum &+= UInt32(p[i]) << 8 }
        while sum >> 16 != 0 { sum = (sum & 0xFFFF) &+ (sum >> 16) }
        return UInt16(~sum & 0xFFFF)
    }

    /// 把 IPv6 头里从 `ipOffset` 开始的 16 字节换成 `target`，并更新
    /// TCP/UDP/ICMPv6 校验和（IPv6 伪首部包含地址）。
    private static func replaceIPv6(_ packet: Data, ipOffset: Int, with target: IPv6Addr) -> Data? {
        guard packet.count >= 40, packet.count >= ipOffset + 16 else { return nil }
        let changed: Bool = packet.withUnsafeBytes { raw in
            guard let b = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return false }
            guard (b[0] >> 4) == 6 else { return false }
            for i in 0..<16 {
                if b[ipOffset + i] != target.byte(i) { return true }
            }
            return false
        }
        guard changed else { return nil }

        var out = packet
        out.withUnsafeMutableBytes { raw in
            guard let p = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
            let count = raw.count
            var oldAddr = (UInt8(0), UInt8(0), UInt8(0), UInt8(0),
                           UInt8(0), UInt8(0), UInt8(0), UInt8(0),
                           UInt8(0), UInt8(0), UInt8(0), UInt8(0),
                           UInt8(0), UInt8(0), UInt8(0), UInt8(0))
            withUnsafeMutableBytes(of: &oldAddr) { dst in
                for i in 0..<16 {
                    dst[i] = p[ipOffset + i]
                    p[ipOffset + i] = target.byte(i)
                }
            }
            withUnsafeBytes(of: oldAddr) { oldRaw in
                let oldPtr = oldRaw.baseAddress!.assumingMemoryBound(to: UInt8.self)
                fixIPv6ChecksumsInPlace(p, count: count,
                                        oldAddr: oldPtr, newAddr: p.advanced(by: ipOffset))
            }
        }
        return out
    }

    /// 重算 IPv4 头校验和与 TCP/UDP 校验和（就地零额外数组分配）。
    static func fixChecksums(_ data: Data) -> Data {
        guard data.count >= 20, (data[0] >> 4) == 4 else { return data }
        let ihl = Int(data[0] & 0x0F) * 4
        guard ihl >= 20, data.count >= ihl else { return data }

        var out = data
        out.withUnsafeMutableBytes { raw in
            guard let p = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
            let count = raw.count

            p[10] = 0; p[11] = 0
            let ipc = checksumBytes(p, offset: 0, length: ihl)
            p[10] = UInt8(ipc >> 8); p[11] = UInt8(ipc & 0xFF)

            let proto = p[9]
            let totalLen = min(count, Int(p[2]) << 8 | Int(p[3]))
            // 分片包不能按当前片段长度重算传输层校验和：
            // - 非首片根本没有传输层头；
            // - 首片带 MF 时，传输层校验和覆盖的是整条数据报，不是这一片。
            let fragField = Int(p[6]) << 8 | Int(p[7])
            let fragmented = (fragField & 0x2000) != 0 || (fragField & 0x1FFF) != 0
            if (proto == 6 || proto == 17), !fragmented, totalLen >= ihl + 8 {
                let transportLen = totalLen - ihl
                if proto == 6 {
                    guard transportLen >= 20 else { return }
                    let tcpHeaderLen = Int(p[ihl + 12] >> 4) * 4
                    guard tcpHeaderLen >= 20, tcpHeaderLen <= transportLen else { return }
                } else {
                    guard transportLen >= 8 else { return }
                }
                let off = proto == 6 ? 16 : 6
                p[ihl + off] = 0; p[ihl + off + 1] = 0
                var c = ipv4TransportChecksum(p, ihl: ihl, totalLen: totalLen, proto: proto)
                if proto == 17 && c == 0 { c = 0xFFFF }
                p[ihl + off] = UInt8(c >> 8); p[ihl + off + 1] = UInt8(c & 0xFF)
            }
        }
        return out
    }

    /// 就地更新 IPv6 的传输层校验和（TCP/UDP/ICMPv6）：
    /// 已有非零校验和时直接用 RFC 1624 O(1) 增量更新；原校验和为 0 时退回全量重算。
    private static func fixIPv6ChecksumsInPlace(_ p: UnsafeMutablePointer<UInt8>,
                                                count: Int,
                                                oldAddr: UnsafePointer<UInt8>,
                                                newAddr: UnsafePointer<UInt8>) {
        guard count >= 40 else { return }
        let payloadLength = Int(p[4]) << 8 | Int(p[5])
        var next = p[6]
        var offset = 40
        var fragmentOffset = 0
        var moreFragments = false
        var fragmentHeaderSeen = false
        for _ in 0..<8 {
            switch next {
            case 0, 43, 60:
                guard offset + 2 <= count else { return }
                next = p[offset]
                offset += (Int(p[offset + 1]) + 1) * 8
            case 44:
                guard offset + 8 <= count else { return }
                fragmentHeaderSeen = true
                next = p[offset]
                fragmentOffset = (Int(p[offset + 2]) << 8 | Int(p[offset + 3])) >> 3
                moreFragments = (p[offset + 3] & 0x01) != 0
                offset += 8
            case 51:
                guard offset + 2 <= count else { return }
                next = p[offset]
                offset += (Int(p[offset + 1]) + 2) * 4
            case 59:
                return
            default:
                guard offset < count else { return }
                let upperLength = 40 + payloadLength - offset
                guard upperLength > 0, offset + upperLength <= count else { return }
                guard fragmentOffset == 0 else { return }
                let checksumOffset: Int
                switch next {
                case 6: checksumOffset = 16
                case 17: checksumOffset = 6
                case 58: checksumOffset = 2
                default: return
                }
                if next == 6 {
                    guard upperLength >= 20 else { return }
                    let tcpHeaderLen = Int(p[offset + 12] >> 4) * 4
                    guard tcpHeaderLen >= 20, tcpHeaderLen <= upperLength else { return }
                } else if next == 17 {
                    guard upperLength >= 8 else { return }
                }
                let field = offset + checksumOffset
                guard field + 1 < offset + upperLength else { return }
                let oldHC = UInt16(p[field]) << 8 | UInt16(p[field + 1])
                if oldHC != 0 || (moreFragments && fragmentHeaderSeen) {
                    var sum = UInt32(~oldHC & 0xFFFF)
                    for i in stride(from: 0, to: 16, by: 2) {
                        let oldW = UInt16(oldAddr[i]) << 8 | UInt16(oldAddr[i + 1])
                        let newW = UInt16(newAddr[i]) << 8 | UInt16(newAddr[i + 1])
                        sum &+= UInt32(~oldW & 0xFFFF) &+ UInt32(newW)
                    }
                    while sum >> 16 != 0 { sum = (sum & 0xFFFF) &+ (sum >> 16) }
                    var checksum = UInt16(~sum & 0xFFFF)
                    if next == 17 && checksum == 0 { checksum = 0xFFFF }
                    p[field] = UInt8(checksum >> 8)
                    p[field + 1] = UInt8(checksum & 0xFF)
                    return
                }
                // 原校验和为 0（例如测试构造包）：全量重算
                p[field] = 0; p[field + 1] = 0
                var sum: UInt32 = 0
                for i in stride(from: 8, to: 40, by: 2) {
                    sum &+= UInt32(p[i]) << 8 | UInt32(p[i + 1])
                }
                sum &+= UInt32((upperLength >> 16) & 0xFFFF)
                sum &+= UInt32(upperLength & 0xFFFF)
                sum &+= UInt32(next)
                var i = offset
                let end = offset + upperLength
                while i + 1 < end {
                    sum &+= (UInt32(p[i]) << 8) | UInt32(p[i + 1])
                    i += 2
                }
                if i < end { sum &+= UInt32(p[i]) << 8 }
                while sum >> 16 != 0 { sum = (sum & 0xFFFF) &+ (sum >> 16) }
                var checksum = UInt16(~sum & 0xFFFF)
                if next == 17 && checksum == 0 { checksum = 0xFFFF }
                p[field] = UInt8(checksum >> 8)
                p[field + 1] = UInt8(checksum & 0xFF)
                return
            }
        }
    }

    /// L3 隧道（WireGuard / MASQUE CONNECT-IP）多源 IP 回程 NAT 表。
    ///
    /// - 本机隧道源 IP（如 `198.19.0.1`）走零分配快路径，不写入多源表；
    /// - 局域网旁路由设备（如 `192.168.1.50`）在源地址改写为 WG 协议地址前登记
    ///   `(proto, remoteIP, localPort, remotePort) → originalSrcIP`（ICMP Echo 使用 Echo ID 作为端口），
    ///   回程查表精确还原为对应局域网设备 IP 后写回 utun。
    final class MultiSourceNATTable: @unchecked Sendable {
        struct FlowKey: Hashable {
            let proto: UInt8
            let remoteIP: UInt32
            let localPort: UInt16
            let remotePort: UInt16
        }

        private let lock = NSLock()
        private var table: [FlowKey: (srcIP: UInt32, lastSeenNs: UInt64)] = [:]
        let localTunnelIP: UInt32
        let limit: Int
        let idleTimeoutNs: UInt64

        init(localTunnelIP: UInt32 = SourceRewriter.parseAddress("198.19.0.1") ?? 0,
             limit: Int = 8192,
             idleTimeoutNs: UInt64 = 600_000_000_000) {
            self.localTunnelIP = localTunnelIP
            self.limit = limit
            self.idleTimeoutNs = idleTimeoutNs
        }

        var count: Int {
            lock.lock()
            defer { lock.unlock() }
            return table.count
        }

        /// 从裸 IPv4 包提取 (proto, remoteIP, localPort, remotePort)。
        /// 支持 TCP(6)、UDP(17) 与 ICMP(1, Echo Request/Reply Identifier)。
        static func extractFlowKey(from packet: Data, outbound: Bool) -> FlowKey? {
            packet.withUnsafeBytes { raw in
                guard raw.count >= 20 else { return nil }
                guard (raw[0] >> 4) == 4 else { return nil }
                let ihl = Int(raw[0] & 0x0F) * 4
                guard ihl >= 20, raw.count >= ihl else { return nil }
                // 非首片分片不含传输层头，必须拒绝提取端口/ICMP ID
                let fragOffset = (UInt16(raw[6] & 0x1F) << 8) | UInt16(raw[7])
                guard fragOffset == 0 else { return nil }
                let proto = raw[9]
                let src = raw.loadUnaligned(fromByteOffset: 12, as: UInt32.self)
                let dst = raw.loadUnaligned(fromByteOffset: 16, as: UInt32.self)
                let remoteIP = outbound ? dst : src

                if proto == 6 || proto == 17 {
                    guard raw.count >= ihl + 4 else { return nil }
                    let sp = (UInt16(raw[ihl]) << 8) | UInt16(raw[ihl + 1])
                    let dp = (UInt16(raw[ihl + 2]) << 8) | UInt16(raw[ihl + 3])
                    return FlowKey(
                        proto: proto,
                        remoteIP: remoteIP,
                        localPort: outbound ? sp : dp,
                        remotePort: outbound ? dp : sp
                    )
                } else if proto == 1 {
                    // ICMP Echo Request (8) / Echo Reply (0): Identifier at ihl+4..ihl+5
                    guard raw.count >= ihl + 8 else { return nil }
                    let icmpType = raw[ihl]
                    guard icmpType == 8 || icmpType == 0 else { return nil }
                    let echoID = (UInt16(raw[ihl + 4]) << 8) | UInt16(raw[ihl + 5])
                    return FlowKey(proto: 1, remoteIP: remoteIP, localPort: echoID, remotePort: 0)
                }
                return nil
            }
        }

        /// 出向登记：若源 IP 等于本机隧道 IP，返回 false（走零分配快路径）；否则写入多源表并返回 true。
        @discardableResult
        func recordOutbound(_ packet: Data, nowNs: UInt64 = DispatchTime.now().uptimeNanoseconds) -> Bool {
            guard packet.count >= 20 else { return false }
            let srcIP = packet.withUnsafeBytes { $0.loadUnaligned(fromByteOffset: 12, as: UInt32.self) }
            guard let key = Self.extractFlowKey(from: packet, outbound: true) else {
                return false
            }
            if srcIP == localTunnelIP {
                lock.lock()
                if !table.isEmpty {
                    table.removeValue(forKey: key)
                }
                lock.unlock()
                return false
            }
            lock.lock()
            table[key] = (srcIP, nowNs)
            if table.count > limit {
                table = table.filter { nowNs &- $0.value.lastSeenNs < idleTimeoutNs }
                if table.count > limit {
                    let keep = table.sorted { $0.value.lastSeenNs > $1.value.lastSeenNs }.prefix(limit / 2)
                    table = Dictionary(uniqueKeysWithValues: keep.map { ($0.key, $0.value) })
                }
            }
            lock.unlock()
            return true
        }

        /// 回程查询：命中多源表返回对应局域网设备原 IP，否则回退 `localTunnelIP`。
        func resolveReturnDestination(for packet: Data, nowNs: UInt64 = DispatchTime.now().uptimeNanoseconds) -> UInt32 {
            guard let key = Self.extractFlowKey(from: packet, outbound: false) else {
                return localTunnelIP
            }
            lock.lock()
            defer { lock.unlock() }
            guard let entry = table[key] else {
                return localTunnelIP
            }
            table[key] = (entry.srcIP, nowNs)
            return entry.srcIP
        }

        func sweep(nowNs: UInt64 = DispatchTime.now().uptimeNanoseconds) {
            lock.lock()
            table = table.filter { nowNs &- $0.value.lastSeenNs < idleTimeoutNs }
            lock.unlock()
        }
    }
}
