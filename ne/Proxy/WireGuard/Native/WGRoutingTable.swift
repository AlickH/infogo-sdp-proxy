import Darwin
import Foundation

/// IPv4 / IPv6 `AllowedIPs` 前缀路由表（Radix Trie，最长前缀匹配）。
/// 支持多 Peer 动态增删、出向目的 IP 选 Peer 以及入向源 IP 的 RPF（反向路径）校验。
final class WGRoutingTable<Value: AnyObject>: @unchecked Sendable {
    struct Prefix: Hashable, Sendable {
        let isIPv6: Bool
        let bytes: [UInt8] // 4 bytes for IPv4, 16 bytes for IPv6 (network byte order, masked)
        let prefixLength: Int

        init?(cidr: String) {
            let trimmed = cidr.trimmingCharacters(in: .whitespaces)
            let parts = trimmed.split(separator: "/", maxSplits: 1)
            guard let first = parts.first else { return nil }
            let host = String(first)

            var v4 = in_addr()
            if host.withCString({ inet_pton(AF_INET, $0, &v4) }) == 1 {
                let len = parts.count == 2 ? (Int(parts[1]) ?? -1) : 32
                guard (0...32).contains(len) else { return nil }
                var raw = withUnsafeBytes(of: v4.s_addr) { Array($0) }
                Self.maskBytes(&raw, prefixLength: len)
                self.isIPv6 = false
                self.bytes = raw
                self.prefixLength = len
                return
            }

            var v6 = in6_addr()
            if host.withCString({ inet_pton(AF_INET6, $0, &v6) }) == 1 {
                let len = parts.count == 2 ? (Int(parts[1]) ?? -1) : 128
                guard (0...128).contains(len) else { return nil }
                var raw = withUnsafeBytes(of: v6) { Array($0) }
                Self.maskBytes(&raw, prefixLength: len)
                self.isIPv6 = true
                self.bytes = raw
                self.prefixLength = len
                return
            }
            return nil
        }

        private static func maskBytes(_ bytes: inout [UInt8], prefixLength: Int) {
            let fullBytes = prefixLength / 8
            let remBits = prefixLength % 8
            if fullBytes < bytes.count {
                if remBits > 0 {
                    let mask: UInt8 = 0xFF << (8 - remBits)
                    bytes[fullBytes] &= mask
                    for i in (fullBytes + 1)..<bytes.count { bytes[i] = 0 }
                } else {
                    for i in fullBytes..<bytes.count { bytes[i] = 0 }
                }
            }
        }

        var cidrString: String {
            if !isIPv6 {
                return "\(bytes[0]).\(bytes[1]).\(bytes[2]).\(bytes[3])/\(prefixLength)"
            }
            var addr = in6_addr()
            withUnsafeMutableBytes(of: &addr) { dst in
                bytes.withUnsafeBytes { src in
                    dst.copyMemory(from: src)
                }
            }
            var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
            inet_ntop(AF_INET6, &addr, &buf, socklen_t(INET6_ADDRSTRLEN))
            return "\(String(cString: buf))/\(prefixLength)"
        }
    }

    private final class TrieNode {
        var zero: TrieNode?
        var one: TrieNode?
        weak var value: Value?
    }

    private var rwlock = pthread_rwlock_t()
    private var rootV4 = TrieNode()
    private var rootV6 = TrieNode()
    private var entries: [(Prefix, Value)] = []

    init() {
        pthread_rwlock_init(&rwlock, nil)
    }

    deinit {
        pthread_rwlock_destroy(&rwlock)
    }

    func insert(prefix: Prefix, value: Value) {
        pthread_rwlock_wrlock(&rwlock)
        defer { pthread_rwlock_unlock(&rwlock) }

        let root = prefix.isIPv6 ? rootV6 : rootV4
        var node = root
        for bitIdx in 0..<prefix.prefixLength {
            let bit = (prefix.bytes[bitIdx >> 3] >> (7 - (bitIdx & 7))) & 1
            if bit == 0 {
                if node.zero == nil { node.zero = TrieNode() }
                node = node.zero!
            } else {
                if node.one == nil { node.one = TrieNode() }
                node = node.one!
            }
        }
        node.value = value

        entries.removeAll { $0.0 == prefix }
        entries.append((prefix, value))
    }

    func removeAll(for value: Value) {
        pthread_rwlock_wrlock(&rwlock)
        defer { pthread_rwlock_unlock(&rwlock) }
        entries.removeAll { $0.1 === value }
        rebuildLocked()
    }

    func removeAll() {
        pthread_rwlock_wrlock(&rwlock)
        defer { pthread_rwlock_unlock(&rwlock) }
        entries.removeAll()
        rootV4 = TrieNode()
        rootV6 = TrieNode()
    }

    func prefixes(for value: Value) -> [Prefix] {
        pthread_rwlock_rdlock(&rwlock)
        defer { pthread_rwlock_unlock(&rwlock) }
        return entries.compactMap { $0.1 === value ? $0.0 : nil }
    }

    /// 查找裸 IP 包（IPv4 或 IPv6）的目的地址对应的 Peer（出向路由）。
    func lookupDestination(in ipPacket: Data) -> Value? {
        guard ipPacket.count >= 20 else { return nil }
        let base = ipPacket.startIndex
        let ver = ipPacket[base] >> 4
        if ver == 4 {
            return lookupIPv4(ipPacket, offset: base + 16)
        } else if ver == 6, ipPacket.count >= 40 {
            return lookupIPv6(ipPacket, offset: base + 24)
        }
        return nil
    }

    /// 查找裸 IP 包的源地址对应的 Peer（入向 RPF 校验）。
    func lookupSource(in ipPacket: Data) -> Value? {
        guard ipPacket.count >= 20 else { return nil }
        let base = ipPacket.startIndex
        let ver = ipPacket[base] >> 4
        if ver == 4 {
            return lookupIPv4(ipPacket, offset: base + 12)
        } else if ver == 6, ipPacket.count >= 40 {
            return lookupIPv6(ipPacket, offset: base + 8)
        }
        return nil
    }

    private func lookupIPv4(_ data: Data, offset: Int) -> Value? {
        pthread_rwlock_rdlock(&rwlock)
        defer { pthread_rwlock_unlock(&rwlock) }
        var node: TrieNode? = rootV4
        var best: Value? = rootV4.value
        for bitIdx in 0..<32 {
            guard let cur = node else { break }
            let byte = data[offset + (bitIdx >> 3)]
            let bit = (byte >> (7 - (bitIdx & 7))) & 1
            node = (bit == 0) ? cur.zero : cur.one
            if let v = node?.value { best = v }
        }
        return best
    }

    private func lookupIPv6(_ data: Data, offset: Int) -> Value? {
        pthread_rwlock_rdlock(&rwlock)
        defer { pthread_rwlock_unlock(&rwlock) }
        var node: TrieNode? = rootV6
        var best: Value? = rootV6.value
        for bitIdx in 0..<128 {
            guard let cur = node else { break }
            let byte = data[offset + (bitIdx >> 3)]
            let bit = (byte >> (7 - (bitIdx & 7))) & 1
            node = (bit == 0) ? cur.zero : cur.one
            if let v = node?.value { best = v }
        }
        return best
    }

    private func rebuildLocked() {
        rootV4 = TrieNode()
        rootV6 = TrieNode()
        for (prefix, value) in entries {
            let root = prefix.isIPv6 ? rootV6 : rootV4
            var node = root
            for bitIdx in 0..<prefix.prefixLength {
                let bit = (prefix.bytes[bitIdx >> 3] >> (7 - (bitIdx & 7))) & 1
                if bit == 0 {
                    if node.zero == nil { node.zero = TrieNode() }
                    node = node.zero!
                } else {
                    if node.one == nil { node.one = TrieNode() }
                    node = node.one!
                }
            }
            node.value = value
        }
    }
}
