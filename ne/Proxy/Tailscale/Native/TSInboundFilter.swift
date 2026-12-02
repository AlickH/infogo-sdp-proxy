import Foundation

/// Tailscale 入站访问控制（对应截图「允许对端访问」/ `ShieldsUp`）与空闲保活追踪器。
///
/// - `allowPeerAccess == true`：放行所有来自 tailnet 对端的主动入站连接（默认互通模式）。
/// - `allowPeerAccess == false`：仅放行本机主动发起会话对应的回包（五元组状态过滤），阻断陌生 TCP SYN / UDP 首包。
final class TSInboundFilter: @unchecked Sendable {
    private struct FlowKey: Hashable {
        let proto: UInt8
        let localIP: UInt32
        let localPort: UInt16
        let remoteIP: UInt32
        let remotePort: UInt16
    }

    private let lock = NSLock()
    private var allowPeerAccess: Bool
    private var outboundFlows: [FlowKey: Date] = [:]
    private var lastActivityAt = Date()

    init(allowPeerAccess: Bool = true) {
        self.allowPeerAccess = allowPeerAccess
    }

    func setAllowPeerAccess(_ allow: Bool) {
        lock.lock()
        allowPeerAccess = allow
        if allow { outboundFlows.removeAll() }
        lock.unlock()
    }

    var lastActivity: Date {
        lock.lock(); defer { lock.unlock() }
        return lastActivityAt
    }

    func touchActivity() {
        lock.lock(); lastActivityAt = Date(); lock.unlock()
    }

    /// 记录本机发往对端的出向包，用于关闭「允许对端访问」时放行对应回包。
    func recordOutbound(_ ipPacket: Data) {
        lock.lock()
        lastActivityAt = Date()
        guard !allowPeerAccess else { lock.unlock(); return }
        lock.unlock()

        guard let key = extractKey(ipPacket, outbound: true) else { return }
        lock.lock()
        outboundFlows[key] = Date()
        if outboundFlows.count > 4096 {
            let cutoff = Date().addingTimeInterval(-120)
            outboundFlows = outboundFlows.filter { $0.value > cutoff }
        }
        lock.unlock()
    }

    /// 校验来自对端的入站包是否放行。
    func shouldAllowInbound(_ ipPacket: Data) -> Bool {
        lock.lock()
        lastActivityAt = Date()
        if allowPeerAccess {
            lock.unlock()
            return true
        }
        lock.unlock()

        guard let key = extractKey(ipPacket, outbound: false) else { return true }
        lock.lock()
        let allowed = outboundFlows[key].map { Date().timeIntervalSince($0) < 180 } ?? false
        if allowed { outboundFlows[key] = Date() }
        lock.unlock()
        return allowed
    }

    private func extractKey(_ pkt: Data, outbound: Bool) -> FlowKey? {
        guard pkt.count >= 20 else { return nil }
        let base = pkt.startIndex
        guard (pkt[base] >> 4) == 4 else { return nil }
        let ihl = Int(pkt[base] & 0x0F) * 4
        let proto = pkt[base + 9]
        guard proto == 6 || proto == 17, pkt.count >= ihl + 4 else { return nil }

        let srcIP = readBE32(pkt, base + 12)
        let dstIP = readBE32(pkt, base + 16)
        let srcPort = readBE16(pkt, base + ihl)
        let dstPort = readBE16(pkt, base + ihl + 2)
        if outbound {
            return FlowKey(proto: proto, localIP: srcIP, localPort: srcPort, remoteIP: dstIP, remotePort: dstPort)
        } else {
            return FlowKey(proto: proto, localIP: dstIP, localPort: dstPort, remoteIP: srcIP, remotePort: srcPort)
        }
    }

    private func readBE16(_ d: Data, _ i: Int) -> UInt16 {
        (UInt16(d[i]) << 8) | UInt16(d[i + 1])
    }

    private func readBE32(_ d: Data, _ i: Int) -> UInt32 {
        (UInt32(d[i]) << 24) | (UInt32(d[i + 1]) << 16) | (UInt32(d[i + 2]) << 8) | UInt32(d[i + 3])
    }
}
