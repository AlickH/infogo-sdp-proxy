import Darwin
import Foundation

/// Mesh 路由表。
///
/// 与官方 EasyTier 的 OSPF 式路由对齐的语义：
///
/// - **直接邻居** cost = 1，自己 cost = 0；
/// - 收到邻居通告时 cost = 通告 cost + 1，下一跳 = 邻居；
/// - 同一 owner 只保留一条：优先更小 cost；cost 相同保留现有（避免抖动），
///   但现有的已经过期时用新的；
/// - 邻居消失时立刻删掉「经它到达」的所有路由，并重新通告；
/// - 一段时间没有刷新的路由过期删除（邻居崩了没人通知的兜底）；
/// - 发送通告时做**水平分割**：不把「下一跳是该邻居」的路由发回给它。
struct MeshRouteTable: Equatable {
    /// 跳数上限，防止路由环路把包无限转发。
    static let maximumCost = 16

    private var entries: [PeerID: MeshRoute] = [:]

    var routes: [MeshRoute] {
        entries.values.sorted { lhs, rhs in
            if lhs.cost != rhs.cost { return lhs.cost < rhs.cost }
            return lhs.ownerPeerID.rawValue < rhs.ownerPeerID.rawValue
        }
    }

    var isEmpty: Bool { entries.isEmpty }

    func route(to peerID: PeerID) -> MeshRoute? {
        entries[peerID]
    }

    /// 登记直接邻居（hello 后调用）。
    @discardableResult
    mutating func setDirectPeer(
        peerID: PeerID,
        ipv4: String?,
        ipv6: String?,
        now: Date
    ) -> Bool {
        var changed = false
        let previous = entries[peerID]
        let proxyCIDRs = previous?.proxyCIDRs ?? []
        let updated = MeshRoute(
            ownerPeerID: peerID,
            nextHopPeerID: peerID,
            cost: 1,
            ipv4: ipv4,
            ipv6: ipv6,
            proxyCIDRs: proxyCIDRs,
            updatedAt: now
        )
        if previous != updated {
            entries[peerID] = updated
            changed = true
        }
        return changed
    }

    /// 邻居宣告的 proxy CIDR（advertised-routes）更新到它自己的路由上。
    @discardableResult
    mutating func setProxyCIDRs(
        _ cidrs: [String],
        for peerID: PeerID,
        now: Date
    ) -> Bool {
        guard var route = entries[peerID] else { return false }
        let normalized = Self.normalizedCIDRs(cidrs)
        guard route.proxyCIDRs != normalized else {
            route.updatedAt = now
            entries[peerID] = route
            return false
        }
        route.proxyCIDRs = normalized
        route.updatedAt = now
        entries[peerID] = route
        return true
    }

    /// 应用一条邻居路由通告。返回路由表是否发生变化。
    @discardableResult
    mutating func apply(
        _ advertisement: RouteAdvertisement,
        from neighbor: PeerID,
        now: Date
    ) -> Bool {
        var changed = false
        for entry in advertisement.entries {
            guard entry.ownerPeerID != neighbor else { continue }
            let cost = entry.cost + 1
            guard cost <= Self.maximumCost else { continue }

            let candidate = MeshRoute(
                ownerPeerID: entry.ownerPeerID,
                nextHopPeerID: neighbor,
                cost: cost,
                ipv4: entry.ipv4,
                ipv6: entry.ipv6,
                proxyCIDRs: Self.normalizedCIDRs(entry.proxyCIDRs),
                updatedAt: now
            )

            if let existing = entries[entry.ownerPeerID] {
                if existing.nextHopPeerID == neighbor {
                    // 同一来源：刷新内容与时间。
                    if existing.ipv4 != candidate.ipv4
                        || existing.ipv6 != candidate.ipv6
                        || existing.proxyCIDRs != candidate.proxyCIDRs
                        || existing.cost != candidate.cost {
                        entries[entry.ownerPeerID] = candidate
                        changed = true
                    } else {
                        entries[entry.ownerPeerID]?.updatedAt = now
                    }
                    continue
                }

                // 不同来源：成本更低才替换；成本相同优先保留直连路径。
                if candidate.cost < existing.cost {
                    entries[entry.ownerPeerID] = candidate
                    changed = true
                } else if candidate.cost == existing.cost,
                          !existing.isDirect,
                          candidate.isDirect {
                    entries[entry.ownerPeerID] = candidate
                    changed = true
                }
                // 等价路径不替换：避免两条路径互相抢占导致抖动。
            } else {
                entries[entry.ownerPeerID] = candidate
                changed = true
            }
        }
        return changed
    }

    /// 邻居断开：删掉经它到达的所有路由（它自己会被调用方另行处理）。
    @discardableResult
    mutating func removeRoutes(via peerID: PeerID) -> Bool {
        let before = entries.count
        entries = entries.filter { $0.value.nextHopPeerID != peerID || $0.key == peerID }
        return entries.count != before
    }

    @discardableResult
    mutating func remove(peerID: PeerID) -> Bool {
        entries.removeValue(forKey: peerID) != nil
    }

    /// 过期清理。返回是否有变化。
    @discardableResult
    mutating func expire(now: Date, timeout: TimeInterval) -> Bool {
        let before = entries.count
        entries = entries.filter { now.timeIntervalSince($0.value.updatedAt) < timeout }
        return entries.count != before
    }

    /// 生成发给某个邻居的通告。
    ///
    /// - Parameter ownEntry: 本节点自己的路由（cost 0 + 本机宣告的 proxy CIDR）。
    /// - Parameter neighbor: 接收方，水平分割用。
    func advertisement(
        ownEntry: RouteAdvertisement.Entry,
        to neighbor: PeerID,
        peerInfo: (PeerID) -> (publicKey: Data, hostname: String)?
    ) -> RouteAdvertisement {
        var entries: [RouteAdvertisement.Entry] = [ownEntry]
        for route in self.entries.values {
            guard route.ownerPeerID != neighbor else { continue }
            // 水平分割：这条路由是经该邻居学来的，不要发回去。
            guard route.nextHopPeerID != neighbor else { continue }
            guard route.cost <= Self.maximumCost else { continue }
            guard let info = peerInfo(route.ownerPeerID), info.publicKey.count == 32 else {
                continue
            }
            entries.append(RouteAdvertisement.Entry(
                ownerPeerID: route.ownerPeerID,
                cost: route.cost,
                publicKey: info.publicKey,
                hostname: info.hostname,
                ipv4: route.ipv4,
                ipv6: route.ipv6,
                proxyCIDRs: route.proxyCIDRs
            ))
        }
        return RouteAdvertisement(entries: entries)
    }

    // MARK: - 查找

    /// 按目的地址找路由。
    ///
    /// 与官方一致：先按 peer 的虚拟地址**精确匹配**（同一虚拟网段里的
    /// 地址不能按 /24 前缀整段路由，否则会发错 peer），再按 proxy CIDR
    /// 做最长前缀匹配。
    func bestRoute(forAddress address: String) -> MeshRoute? {
        let lowered = address.lowercased()
        var exact: MeshRoute?
        for route in entries.values {
            if route.hostIPv4?.lowercased() == lowered || route.hostIPv6?.lowercased() == lowered {
                if let current = exact {
                    if route.cost < current.cost
                        || (route.cost == current.cost && route.updatedAt > current.updatedAt) {
                        exact = route
                    }
                } else {
                    exact = route
                }
            }
        }
        if let exact { return exact }

        var best: MeshRoute?
        var bestPrefix = -1
        for route in entries.values {
            for cidr in route.proxyCIDRs {
                guard Self.contains(cidr: cidr, address: address),
                      let prefix = Self.prefixLength(cidr) else { continue }
                if prefix > bestPrefix
                    || (prefix == bestPrefix && (best == nil || route.cost < best!.cost)) {
                    bestPrefix = prefix
                    best = route
                }
            }
        }
        return best
    }

    /// 广播/组播的接收者：所有有虚拟 IPv4 的 peer（IPv4 广播）。
    func peersWithIPv4() -> [PeerID] {
        entries.values.filter { $0.hostIPv4 != nil }.map(\.ownerPeerID)
    }

    func allPeerIDs() -> [PeerID] {
        Array(entries.keys)
    }

    // MARK: - 工具

    static func normalizedCIDRs(_ cidrs: [String]) -> [String] {
        var seen = Set<String>()
        var result: [String] = []
        for raw in cidrs {
            let trimmed = raw.trimmingCharacters(in: .whitespaces)
            guard !trimmed.isEmpty else { continue }
            let normalized: String
            if trimmed.contains("/") {
                normalized = trimmed
            } else if trimmed.contains(":") {
                normalized = "\(trimmed)/128"
            } else {
                normalized = "\(trimmed)/32"
            }
            if seen.insert(normalized).inserted {
                result.append(normalized)
            }
        }
        return result.sorted()
    }

    static func prefixLength(_ cidr: String) -> Int? {
        let parts = cidr.split(separator: "/", maxSplits: 1)
        guard parts.count == 2 else { return nil }
        return Int(parts[1])
    }

    static func hostPart(_ cidr: String) -> String {
        cidr.split(separator: "/", maxSplits: 1).first.map(String.init) ?? cidr
    }

    static func contains(cidr: String, address: String) -> Bool {
        let parts = cidr.split(separator: "/", maxSplits: 1).map(String.init)
        guard parts.count == 2, let prefix = Int(parts[1]) else {
            return parts.first?.lowercased() == address.lowercased()
        }
        if cidr.contains(":") || address.contains(":") {
            return ipv6Contains(network: parts[0], prefix: prefix, address: address)
        }
        return ipv4Contains(network: parts[0], prefix: prefix, address: address)
    }

    private static func ipv4Contains(network: String, prefix: Int, address: String) -> Bool {
        guard (0...32).contains(prefix),
              let networkValue = parseIPv4(network),
              let addressValue = parseIPv4(address) else {
            return false
        }
        let mask = prefix == 0 ? UInt32(0) : UInt32.max << (32 - prefix)
        return (networkValue & mask) == (addressValue & mask)
    }

    private static func ipv6Contains(network: String, prefix: Int, address: String) -> Bool {
        guard (0...128).contains(prefix),
              let networkBytes = parseIPv6(network),
              let addressBytes = parseIPv6(address) else {
            return false
        }
        let fullBytes = prefix / 8
        let remainingBits = prefix % 8
        if fullBytes > 0, networkBytes[0..<fullBytes] != addressBytes[0..<fullBytes] {
            return false
        }
        guard remainingBits > 0 else { return true }
        let mask = UInt8.max << (8 - remainingBits)
        return (networkBytes[fullBytes] & mask) == (addressBytes[fullBytes] & mask)
    }

    static func parseIPv4(_ address: String) -> UInt32? {
        let bytes = address.split(separator: ".").compactMap { UInt8($0) }
        guard bytes.count == 4 else { return nil }
        return bytes.reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
    }

    static func parseIPv6(_ address: String) -> [UInt8]? {
        var storage = in6_addr()
        let result = address.withCString { inet_pton(AF_INET6, $0, &storage) }
        guard result == 1 else { return nil }
        return withUnsafeBytes(of: storage) { Array($0) }
    }
}
