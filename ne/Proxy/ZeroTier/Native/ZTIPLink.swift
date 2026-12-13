import Darwin
import Foundation

/// ZeroTier L2↔L3 透明适配器（纯 Swift 实现，对齐 `zerotier-go/mac.go` 与 `iplink`）。
///
/// 负责：
/// - 基于 `(networkID, address)` 派生确定性 48 位虚拟 MAC 与反向地址还原
/// - 维护 IPv4 ARP 缓存、响应对端 ARP Request、为未知目的 IP 发 ARP Request 并缓存待发 IP 包
/// - 处理 IPv4 (0x0800) 与 IPv6 (0x86DD) 以太网帧与裸 IP 包双向转换
final class ZTIPLink: @unchecked Sendable {
    static let etherTypeIPv4: UInt16 = 0x0800
    static let etherTypeARP: UInt16 = 0x0806
    static let etherTypeIPv6: UInt16 = 0x86DD
    static let broadcastMAC = Data([0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF])

    let networkID: UInt64
    let localAddress: ZTAddress
    let localMAC: Data

    private struct ManagedViaRoute {
        let network: UInt32
        let mask: UInt32
        let prefixLen: Int
        let gatewayIP: UInt32
    }

    private let lock = NSLock()
    private let sendFrame: (Data, UInt16, Data) -> Void
    private var localIPv4: UInt32 = 0
    private var localIPv6: Data? = nil
    private var arpTable: [UInt32: (mac: Data, updatedAt: Date)] = [:]
    private var ndpTable: [Data: (mac: Data, updatedAt: Date)] = [:]
    private var pendingIPv4: [UInt32: [Data]] = [:]
    private var managedViaRoutes: [ManagedViaRoute] = []

    init(networkID: UInt64,
         localAddress: ZTAddress,
         sendFrame: @escaping (Data, UInt16, Data) -> Void) {
        self.networkID = networkID
        self.localAddress = localAddress
        self.localMAC = Self.virtualMAC(networkID: networkID, address: localAddress)
        self.sendFrame = sendFrame
    }

    /// 严格对齐 `zerotier-go/mac.go:MACForAddress`。
    static func virtualMAC(networkID: UInt64, address: ZTAddress) -> Data {
        var b0 = UInt8(networkID & 0xFE) | 0x02
        if b0 == 0x52 { b0 = 0x32 }
        var m = UInt64(b0) << 40
        m |= address.rawValue
        m ^= ((networkID >> 8) & 0xFF) << 32
        m ^= ((networkID >> 16) & 0xFF) << 24
        m ^= ((networkID >> 24) & 0xFF) << 16
        m ^= ((networkID >> 32) & 0xFF) << 8
        m ^= (networkID >> 40) & 0xFF
        m &= 0xFFFF_FFFF_FFFF
        return Data([
            UInt8((m >> 40) & 0xFF),
            UInt8((m >> 32) & 0xFF),
            UInt8((m >> 24) & 0xFF),
            UInt8((m >> 16) & 0xFF),
            UInt8((m >> 8) & 0xFF),
            UInt8(m & 0xFF),
        ])
    }

    /// 严格对齐 `zerotier-go/mac.go:MAC.Address`。
    static func address(fromMAC mac: Data, networkID: UInt64) -> ZTAddress? {
        guard mac.count == 6 else { return nil }
        let b = mac.startIndex
        let v = (UInt64(mac[b]) << 40) | (UInt64(mac[b + 1]) << 32)
            | (UInt64(mac[b + 2]) << 24) | (UInt64(mac[b + 3]) << 16)
            | (UInt64(mac[b + 4]) << 8)  | UInt64(mac[b + 5])
        var a = v & 0x0000_00FF_FFFF_FFFF
        a ^= ((networkID >> 8) & 0xFF) << 32
        a ^= ((networkID >> 16) & 0xFF) << 24
        a ^= ((networkID >> 24) & 0xFF) << 16
        a ^= ((networkID >> 32) & 0xFF) << 8
        a ^= (networkID >> 40) & 0xFF
        return ZTAddress(a)
    }

    func updateAssignedAddresses(_ cidrs: [String]) {
        var foundV4: UInt32 = 0
        var foundV6: Data? = nil
        for raw in cidrs {
            let ipStr = raw.split(separator: "/").first.map(String.init) ?? raw
            if foundV4 == 0 {
                var addr = in_addr()
                if ipStr.withCString({ inet_pton(AF_INET, $0, &addr) }) == 1 {
                    foundV4 = UInt32(bigEndian: addr.s_addr)
                    continue
                }
            }
            if foundV6 == nil {
                var addr6 = in6_addr()
                if ipStr.withCString({ inet_pton(AF_INET6, $0, &addr6) }) == 1 {
                    foundV6 = withUnsafeBytes(of: &addr6) { Data($0) }
                }
            }
        }
        lock.lock()
        if foundV4 != 0 { localIPv4 = foundV4 }
        if let foundV6 { localIPv6 = foundV6 }
        lock.unlock()
    }

    /// 解析形如 `"192.168.10.0/24 via 10.147.20.1"` 的托管路由，命中时对网关 IP 做 ARP。
    func updateManagedRoutes(_ routes: [String]) {
        var parsed: [ManagedViaRoute] = []
        for raw in routes {
            let parts = raw.split(separator: " ").map(String.init)
            guard parts.count == 3, parts[1].lowercased() == "via" else { continue }
            let cidrParts = parts[0].split(separator: "/", maxSplits: 1)
            guard let targetStr = cidrParts.first else { continue }
            let bits = cidrParts.count == 2 ? (Int(cidrParts[1]) ?? -1) : 32
            guard (0...32).contains(bits) else { continue }
            var tAddr = in_addr()
            var gAddr = in_addr()
            guard String(targetStr).withCString({ inet_pton(AF_INET, $0, &tAddr) }) == 1,
                  parts[2].withCString({ inet_pton(AF_INET, $0, &gAddr) }) == 1 else { continue }
            let mask: UInt32 = bits == 0 ? 0 : (0xFFFF_FFFF << (32 - bits))
            let net = UInt32(bigEndian: tAddr.s_addr) & mask
            parsed.append(ManagedViaRoute(
                network: net,
                mask: mask,
                prefixLen: bits,
                gatewayIP: UInt32(bigEndian: gAddr.s_addr)
            ))
        }
        parsed.sort { $0.prefixLen > $1.prefixLen }
        lock.lock()
        managedViaRoutes = parsed
        lock.unlock()
    }

    private func nextHopIPv4Locked(for dstIP: UInt32) -> UInt32 {
        for r in managedViaRoutes where (dstIP & r.mask) == r.network {
            return r.gatewayIP
        }
        return dstIP
    }

    /// 从 ARP/NDP 缓存反查已通信对等节点的虚拟 IP（基于 ZeroTier 确定性虚拟 MAC 还原节点地址）。
    func knownPeerIPs() -> [ZTAddress: [String]] {
        lock.lock()
        let v4 = arpTable
        let v6 = ndpTable
        lock.unlock()

        var result: [ZTAddress: [String]] = [:]
        for (ip, entry) in v4 {
            guard let addr = Self.address(fromMAC: entry.mac, networkID: networkID),
                  addr != localAddress, !addr.isReserved else { continue }
            let ipStr = "\((ip >> 24) & 0xFF).\((ip >> 16) & 0xFF).\((ip >> 8) & 0xFF).\(ip & 0xFF)"
            var list = result[addr] ?? []
            if !list.contains(ipStr) { list.append(ipStr) }
            result[addr] = list
        }
        for (raw6, entry) in v6 where raw6.count == 16 {
            guard let addr = Self.address(fromMAC: entry.mac, networkID: networkID),
                  addr != localAddress, !addr.isReserved else { continue }
            var in6 = in6_addr()
            _ = withUnsafeMutableBytes(of: &in6) { dst in
                raw6.copyBytes(to: dst)
            }
            var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
            if inet_ntop(AF_INET6, &in6, &buf, socklen_t(INET6_ADDRSTRLEN)) != nil {
                let ipStr = String(cString: buf)
                var list = result[addr] ?? []
                if !list.contains(ipStr) { list.append(ipStr) }
                result[addr] = list
            }
        }
        for key in result.keys {
            result[key]?.sort()
        }
        return result
    }

    /// 本机 L3 IP 包 → 封装成以太网帧（若缺 ARP 映射则先发 ARP Request 并排队）。
    func sendIPPacket(_ ipPacket: Data) -> Bool {
        guard !ipPacket.isEmpty else { return false }
        let ver = ipPacket[ipPacket.startIndex] >> 4
        if ver == 4 {
            guard ipPacket.count >= 20 else { return false }
            let base = ipPacket.startIndex
            let dstIP = readBE32(ipPacket, base + 16)
            if dstIP == 0xFFFF_FFFF || (dstIP & 0xF000_0000) == 0xE000_0000 {
                sendFrame(Self.broadcastMAC, Self.etherTypeIPv4, ipPacket)
                return true
            }
            lock.lock()
            let nextHopIP = nextHopIPv4Locked(for: dstIP)
            let cached = arpTable[nextHopIP]
            let srcIP = localIPv4 != 0 ? localIPv4 : readBE32(ipPacket, base + 12)
            if let entry = cached, Date().timeIntervalSince(entry.updatedAt) < 300 {
                lock.unlock()
                sendFrame(entry.mac, Self.etherTypeIPv4, ipPacket)
                return true
            }
            var q = pendingIPv4[nextHopIP] ?? []
            if q.count < 16 { q.append(ipPacket) }
            pendingIPv4[nextHopIP] = q
            lock.unlock()

            sendARPRequest(srcIP: srcIP, targetIP: nextHopIP)
            return true
        } else if ver == 6 {
            guard ipPacket.count >= 40 else { return false }
            let base = ipPacket.startIndex
            let dstIP6 = Data(ipPacket[(base + 24)..<(base + 40)])
            if dstIP6[0] == 0xFF {
                let mcastMAC = Data([0x33, 0x33, dstIP6[12], dstIP6[13], dstIP6[14], dstIP6[15]])
                sendFrame(mcastMAC, Self.etherTypeIPv6, ipPacket)
                return true
            }
            lock.lock()
            let cached = ndpTable[dstIP6]
            lock.unlock()
            if let entry = cached, Date().timeIntervalSince(entry.updatedAt) < 300 {
                sendFrame(entry.mac, Self.etherTypeIPv6, ipPacket)
            } else {
                sendFrame(Self.broadcastMAC, Self.etherTypeIPv6, ipPacket)
            }
            return true
        }
        return false
    }

    /// 收到对端 L2 帧 → 若为 ARP 则学习/应答并冲刷排队包；若为 IPv4/IPv6 则学习 MAC 并返回裸 IP 包。
    func handleIncomingEthernet(srcMAC: Data, etherType: UInt16, payload: Data) -> Data? {
        switch etherType {
        case Self.etherTypeARP:
            handleARP(payload: payload)
            return nil
        case Self.etherTypeIPv4:
            guard payload.count >= 20, (payload[payload.startIndex] >> 4) == 4 else { return nil }
            let srcIP = readBE32(payload, payload.startIndex + 12)
            if srcMAC.count == 6 {
                learnARP(ip: srcIP, mac: srcMAC)
            }
            return payload
        case Self.etherTypeIPv6:
            guard payload.count >= 40, (payload[payload.startIndex] >> 4) == 6 else { return nil }
            let base = payload.startIndex
            if srcMAC.count == 6 {
                let srcIP6 = Data(payload[(base + 8)..<(base + 24)])
                lock.lock()
                ndpTable[srcIP6] = (mac: srcMAC, updatedAt: Date())
                lock.unlock()
            }
            if payload[base + 6] == 58, payload.count >= 64, payload[base + 40] == 135 {
                handleNDPNeighborSolicitation(payload, srcMAC: srcMAC)
                return nil
            }
            return payload
        default:
            return nil
        }
    }

    private func handleNDPNeighborSolicitation(_ pkt: Data, srcMAC: Data) {
        guard srcMAC.count == 6, pkt.count >= 64 else { return }
        let base = pkt.startIndex
        let targetIP6 = Data(pkt[(base + 48)..<(base + 64)])
        lock.lock()
        let myIP6 = localIPv6
        lock.unlock()
        guard let myIP6, myIP6 == targetIP6 else { return }
        let requesterIP6 = Data(pkt[(base + 8)..<(base + 24)])
        let dstIP6 = requesterIP6.allSatisfy({ $0 == 0 })
            ? Data([0xFF, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])
            : requesterIP6

        var icmp = Data(capacity: 32)
        icmp.append(136)
        icmp.append(0)
        icmp.append(contentsOf: [0, 0])
        icmp.append(contentsOf: [0x60, 0x00, 0x00, 0x00])
        icmp.append(myIP6)
        icmp.append(2); icmp.append(1)
        icmp.append(localMAC)

        let csum = Self.icmpv6Checksum(src: myIP6, dst: dstIP6, payload: icmp)
        icmp[2] = UInt8(csum >> 8)
        icmp[3] = UInt8(csum & 0xFF)

        var ip6 = Data(capacity: 40 + icmp.count)
        ip6.append(contentsOf: [0x60, 0x00, 0x00, 0x00])
        appendBE16(&ip6, UInt16(icmp.count))
        ip6.append(58)
        ip6.append(255)
        ip6.append(myIP6)
        ip6.append(dstIP6)
        ip6.append(icmp)
        sendFrame(srcMAC, Self.etherTypeIPv6, ip6)
    }

    private static func icmpv6Checksum(src: Data, dst: Data, payload: Data) -> UInt16 {
        var sum: UInt32 = 0
        func addBytes(_ d: Data) {
            var i = d.startIndex
            while i + 1 < d.endIndex {
                sum += (UInt32(d[i]) << 8) | UInt32(d[i + 1])
                i += 2
            }
            if i < d.endIndex {
                sum += UInt32(d[i]) << 8
            }
        }
        addBytes(src)
        addBytes(dst)
        let len = UInt32(payload.count)
        sum += (len >> 16) & 0xFFFF
        sum += len & 0xFFFF
        sum += 58
        addBytes(payload)
        while (sum >> 16) != 0 { sum = (sum & 0xFFFF) + (sum >> 16) }
        return ~UInt16(sum & 0xFFFF)
    }

    private func handleARP(payload: Data) {
        guard payload.count >= 28 else { return }
        let b = payload.startIndex
        let htype = readBE16(payload, b)
        let ptype = readBE16(payload, b + 2)
        let oper = readBE16(payload, b + 6)
        guard htype == 1, ptype == Self.etherTypeIPv4 else { return }

        let sha = Data(payload[(b + 8)..<(b + 14)])
        let spa = readBE32(payload, b + 14)
        let tpa = readBE32(payload, b + 24)
        learnARP(ip: spa, mac: sha)

        if oper == 1 { // ARP Request
            lock.lock()
            let myIP = localIPv4
            lock.unlock()
            if myIP != 0 && tpa == myIP {
                sendARPReply(targetMAC: sha, targetIP: spa, myIP: myIP)
            }
        }
    }

    private func learnARP(ip: UInt32, mac: Data) {
        lock.lock()
        arpTable[ip] = (mac: mac, updatedAt: Date())
        let flushed = pendingIPv4.removeValue(forKey: ip) ?? []
        lock.unlock()
        for pkt in flushed {
            sendFrame(mac, Self.etherTypeIPv4, pkt)
        }
    }

    private func sendARPRequest(srcIP: UInt32, targetIP: UInt32) {
        var arp = Data(capacity: 28)
        appendBE16(&arp, 1) // Ethernet
        appendBE16(&arp, Self.etherTypeIPv4)
        arp.append(6); arp.append(4)
        appendBE16(&arp, 1) // Request
        arp.append(localMAC)
        appendBE32(&arp, srcIP)
        arp.append(Data(count: 6))
        appendBE32(&arp, targetIP)
        sendFrame(Self.broadcastMAC, Self.etherTypeARP, arp)
    }

    private func sendARPReply(targetMAC: Data, targetIP: UInt32, myIP: UInt32) {
        var arp = Data(capacity: 28)
        appendBE16(&arp, 1)
        appendBE16(&arp, Self.etherTypeIPv4)
        arp.append(6); arp.append(4)
        appendBE16(&arp, 2) // Reply
        arp.append(localMAC)
        appendBE32(&arp, myIP)
        arp.append(targetMAC)
        appendBE32(&arp, targetIP)
        sendFrame(targetMAC, Self.etherTypeARP, arp)
    }

    private func readBE16(_ d: Data, _ i: Int) -> UInt16 {
        (UInt16(d[i]) << 8) | UInt16(d[i + 1])
    }

    private func readBE32(_ d: Data, _ i: Int) -> UInt32 {
        (UInt32(d[i]) << 24) | (UInt32(d[i + 1]) << 16) | (UInt32(d[i + 2]) << 8) | UInt32(d[i + 3])
    }

    private func appendBE16(_ d: inout Data, _ v: UInt16) {
        d.append(UInt8(v >> 8)); d.append(UInt8(v & 0xFF))
    }

    private func appendBE32(_ d: inout Data, _ v: UInt32) {
        d.append(UInt8((v >> 24) & 0xFF)); d.append(UInt8((v >> 16) & 0xFF))
        d.append(UInt8((v >> 8) & 0xFF)); d.append(UInt8(v & 0xFF))
    }
}
