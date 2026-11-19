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
        replaceIPv6(packet, ipOffset: 8, with: to)
    }

    /// 改写目的地址（引擎 → OS 方向，IPv6，NAT 还原）。
    static func rewriteIPv6(_ packet: Data, destination to: String) -> Data? {
        replaceIPv6(packet, ipOffset: 24, with: to)
    }

    /// 把 IP 头里 `[ipFrom, ipTo)` 这 4 字节换成 `address`（主机序），并重算校验和。
    private static func replace(_ packet: Data, ipFrom: Int, ipTo: Int,
                                with address: UInt32) -> Data? {
        var p = [UInt8](packet)
        guard p.count >= 20, (p[0] >> 4) == 4 else { return nil }
        let ihl = Int(p[0] & 0x0F) * 4
        guard p.count >= ihl, p.count >= ipTo else { return nil }

        // address 是网络字节序值：先转成「首个八位组在高字节」再取字节，
        // 这样在大端机上也不依赖内存布局。
        let host = UInt32(bigEndian: address)
        let target = [UInt8((host >> 24) & 0xFF), UInt8((host >> 16) & 0xFF),
                      UInt8((host >> 8) & 0xFF), UInt8(host & 0xFF)]
        if p[ipFrom] == target[0], p[ipFrom + 1] == target[1],
           p[ipFrom + 2] == target[2], p[ipFrom + 3] == target[3] {
            return nil
        }
        let oldAddr = Array(p[ipFrom..<ipTo])
        p[ipFrom] = target[0]; p[ipFrom + 1] = target[1]
        p[ipFrom + 2] = target[2]; p[ipFrom + 3] = target[3]

        // 首片带 MF 时传输层校验和覆盖整条数据报，不能按片段长度重算；
        // 用 RFC 1624 的增量更新只改地址带来的差值。非首片没有传输层字段。
        let fragField = Int(p[6]) << 8 | Int(p[7])
        let moreFragments = (fragField & 0x2000) != 0
        let fragmentOffset = fragField & 0x1FFF
        if ipFrom == 12, moreFragments, fragmentOffset == 0 {
            adjustFirstFragmentChecksum(&p, ihl: ihl, proto: p[9],
                                        oldAddr: oldAddr, newAddr: target)
        }

        return fixChecksums(Data(p))
    }

    /// 首片分片的 TCP/UDP 校验和增量更新（IPv4）。
    /// 只处理源地址改写；目的地址改写（回程）不会走分片首片这条路径。
    private static func adjustFirstFragmentChecksum(_ p: inout [UInt8], ihl: Int,
                                                     proto: UInt8,
                                                     oldAddr: [UInt8],
                                                     newAddr: [UInt8]) {
        guard proto == 6 || proto == 17, oldAddr.count == 4, newAddr.count == 4 else { return }
        let field = ihl + (proto == 6 ? 16 : 6)
        guard field + 1 < p.count else { return }
        let oldChecksum = UInt16(p[field]) << 8 | UInt16(p[field + 1])
        // UDP 校验和为 0 表示未启用，不要凭空造一个。
        if proto == 17, oldChecksum == 0 { return }
        let old1 = UInt16(oldAddr[0]) << 8 | UInt16(oldAddr[1])
        let old2 = UInt16(oldAddr[2]) << 8 | UInt16(oldAddr[3])
        let new1 = UInt16(newAddr[0]) << 8 | UInt16(newAddr[1])
        let new2 = UInt16(newAddr[2]) << 8 | UInt16(newAddr[3])
        var sum = UInt32(~oldChecksum & 0xFFFF)
        sum += UInt32(~old1 & 0xFFFF) + UInt32(~old2 & 0xFFFF)
        sum += UInt32(new1) + UInt32(new2)
        while sum >> 16 != 0 { sum = (sum & 0xFFFF) + (sum >> 16) }
        var checksum = UInt16(~sum & 0xFFFF)
        if checksum == 0 { checksum = 0xFFFF }
        p[field] = UInt8(checksum >> 8)
        p[field + 1] = UInt8(checksum & 0xFF)
    }

    /// 把 IPv6 头里从 `ipOffset` 开始的 16 字节换成 `to`，并重算
    /// TCP/UDP/ICMPv6 校验和（IPv6 伪首部包含地址）。
    private static func replaceIPv6(_ packet: Data, ipOffset: Int, with to: String) -> Data? {
        var p = [UInt8](packet)
        guard p.count >= 40, (p[0] >> 4) == 6 else { return nil }
        guard let target = IPv6Prefix.parseIP(to), target.count == 16 else { return nil }
        guard ipOffset + 16 <= p.count else { return nil }
        let oldAddr = Array(p[ipOffset..<ipOffset + 16])
        var changed = false
        for i in 0..<16 where p[ipOffset + i] != target[i] {
            changed = true
        }
        guard changed else { return nil }
        for i in 0..<16 { p[ipOffset + i] = target[i] }
        fixIPv6Checksums(&p, oldAddr: oldAddr)
        return Data(p)
    }

    /// 重算 IPv4 头校验和与 TCP/UDP 校验和。
    ///
    /// 原先在旧的 SDP L3 引擎里，连同拨号逻辑一起；IPv6 改写也需要同一个
    /// 校验和实现，所以挪到这里——这个文件现在只依赖 Darwin，可以被
    /// 纯逻辑自检单独编译。
    static func fixChecksums(_ data: Data) -> Data {
        var p = [UInt8](data)
        guard p.count >= 20, (p[0] >> 4) == 4 else { return data }
        let ihl = Int(p[0] & 0x0F) * 4
        guard p.count >= ihl else { return data }

        func cs(_ bytes: ArraySlice<UInt8>) -> UInt16 {
            var sum: UInt32 = 0
            var i = bytes.startIndex
            while i + 1 < bytes.endIndex {
                sum += UInt32(bytes[i]) << 8 | UInt32(bytes[i+1])
                i += 2
            }
            if i < bytes.endIndex { sum += UInt32(bytes[i]) << 8 }
            while sum >> 16 != 0 { sum = (sum & 0xFFFF) + (sum >> 16) }
            return UInt16(~sum & 0xFFFF)
        }

        p[10] = 0; p[11] = 0
        let ipc = cs(p[0..<ihl])
        p[10] = UInt8(ipc >> 8); p[11] = UInt8(ipc & 0xFF)

        let proto = p[9]
        let totalLen = min(p.count, Int(p[2]) << 8 | Int(p[3]))
        // 分片包不能按当前片段长度重算传输层校验和：
        // - 非首片根本没有传输层头；
        // - 首片带 MF 时，传输层校验和覆盖的是整条数据报，不是这一片。
        // 只改 IP 头校验和，传输层字段保持原样。
        let fragField = Int(p[6]) << 8 | Int(p[7])
        let fragmented = (fragField & 0x2000) != 0 || (fragField & 0x1FFF) != 0
        if (proto == 6 || proto == 17), !fragmented, totalLen >= ihl + 8 {
            let transportLen = totalLen - ihl
            if proto == 6 {
                // TCP 头至少 20 字节，data offset 必须落在片段内；
                // 伪首部 + 校验和字段都在这个范围内。
                guard transportLen >= 20 else { return Data(p) }
                let tcpHeaderLen = Int(p[ihl + 12] >> 4) * 4
                guard tcpHeaderLen >= 20, tcpHeaderLen <= transportLen else { return Data(p) }
            } else {
                guard transportLen >= 8 else { return Data(p) }
            }
            let off = proto == 6 ? 16 : 6
            p[ihl + off] = 0; p[ihl + off + 1] = 0
            var pseudo = [UInt8]()
            pseudo.append(contentsOf: p[12..<16])
            pseudo.append(contentsOf: p[16..<20])
            pseudo.append(0); pseudo.append(proto)
            let segLen = UInt16(totalLen - ihl)
            pseudo.append(UInt8(segLen >> 8)); pseudo.append(UInt8(segLen & 0xFF))
            pseudo.append(contentsOf: p[ihl..<totalLen])
            var c = cs(pseudo[...])
            if c == 0 { c = 0xFFFF }
            p[ihl + off] = UInt8(c >> 8); p[ihl + off + 1] = UInt8(c & 0xFF)
        }
        return Data(p)
    }

    /// 首片 IPv6 分片的传输层校验和增量更新。
    /// 只处理源地址改写；目的地址改写走回程，同样只用差分。
    private static func adjustIPv6FirstFragmentChecksum(_ p: inout [UInt8], field: Int,
                                                        oldAddr: [UInt8],
                                                        newAddr: [UInt8]) {
        guard oldAddr.count == 16, newAddr.count == 16 else { return }
        let oldHC = UInt16(p[field]) << 8 | UInt16(p[field + 1])
        var sum = UInt32(~oldHC & 0xFFFF)
        for i in stride(from: 0, to: 16, by: 2) {
            let old = UInt16(oldAddr[i]) << 8 | UInt16(oldAddr[i + 1])
            let new = UInt16(newAddr[i]) << 8 | UInt16(newAddr[i + 1])
            sum += UInt32(~old & 0xFFFF) + UInt32(new)
        }
        while sum >> 16 != 0 { sum = (sum & 0xFFFF) + (sum >> 16) }
        var checksum = UInt16(~sum & 0xFFFF)
        if checksum == 0 { checksum = 0xFFFF }
        p[field] = UInt8(checksum >> 8)
        p[field + 1] = UInt8(checksum & 0xFF)
    }

    /// 重算 IPv6 的传输层校验和（TCP/UDP/ICMPv6）。
    ///
    /// 需要沿扩展头链找到上层协议头；IPv6 头校验和不存在。分片包只有
    /// 第一片带传输层头，后续分片没有校验和可改（改地址不影响它们）。
    private static func fixIPv6Checksums(_ p: inout [UInt8], oldAddr: [UInt8]? = nil) {
        guard p.count >= 40 else { return }
        let payloadLength = Int(p[4]) << 8 | Int(p[5])
        var next = p[6]
        var offset = 40
        var fragmentOffset = 0
        var moreFragments = false
        var fragmentHeaderSeen = false
        for _ in 0..<8 {   // 扩展头链最多走 8 层，避免畸形包死循环
            switch next {
            case 0, 43, 60:   // Hop-by-Hop / Routing / Destination Options
                guard offset + 2 <= p.count else { return }
                next = p[offset]
                offset += (Int(p[offset + 1]) + 1) * 8
            case 44:          // Fragment
                guard offset + 8 <= p.count else { return }
                fragmentHeaderSeen = true
                next = p[offset]
                fragmentOffset = (Int(p[offset + 2]) << 8 | Int(p[offset + 3])) >> 3
                moreFragments = (p[offset + 3] & 0x01) != 0
                offset += 8
            case 51:          // Authentication Header
                guard offset + 2 <= p.count else { return }
                next = p[offset]
                offset += (Int(p[offset + 1]) + 2) * 4
            case 59:          // No Next Header
                return
            default:
                guard offset < p.count else { return }
                let upperLength = 40 + payloadLength - offset
                guard upperLength > 0, offset + upperLength <= p.count else { return }
                // 非首片没有传输层头；首片带 MF 时校验和覆盖整条
                // 数据报，不能按这一片的长度重算，改为增量更新地址差值。
                guard fragmentOffset == 0 else { return }
                let checksumOffset: Int
                switch next {
                case 6: checksumOffset = 16      // TCP
                case 17: checksumOffset = 6      // UDP
                case 58: checksumOffset = 2      // ICMPv6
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
                if moreFragments, fragmentHeaderSeen {
                    if let oldAddr {
                        adjustIPv6FirstFragmentChecksum(&p, field: field,
                                                        oldAddr: oldAddr,
                                                        newAddr: Array(p[8..<24]))
                    }
                    return
                }
                p[field] = 0; p[field + 1] = 0
                var sum: UInt32 = 0
                // 伪首部：源/目的地址（16+16）+ 32 位上层长度 + 24 位零 + next
                for i in stride(from: 8, to: 40, by: 2) {
                    sum += UInt32(p[i]) << 8 | UInt32(p[i + 1])
                }
                sum += UInt32((upperLength >> 16) & 0xFFFF)
                sum += UInt32(upperLength & 0xFFFF)
                sum += UInt32(next)
                var i = offset
                while i < offset + upperLength {
                    let hi = UInt32(p[i]) << 8
                    let lo = i + 1 < offset + upperLength ? UInt32(p[i + 1]) : 0
                    sum += hi | lo
                    i += 2
                }
                while sum >> 16 != 0 { sum = (sum & 0xFFFF) + (sum >> 16) }
                var checksum = UInt16(~sum & 0xFFFF)
                if checksum == 0 { checksum = 0xFFFF }
                p[field] = UInt8(checksum >> 8)
                p[field + 1] = UInt8(checksum & 0xFF)
                return
            }
        }
    }
}
