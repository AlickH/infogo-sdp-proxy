import Foundation
import Darwin
import FlameShared

// MARK: - RFC 2131 DHCP 报文编解码（纯 Swift 边界安全，零 C 指针解析）

public enum DHCPMessageType: UInt8, Equatable, Sendable {
    case discover = 1
    case offer = 2
    case request = 3
    case decline = 4
    case ack = 5
    case nak = 6
    case release = 7
    case inform = 8
}

public struct DHCPMessage: Equatable, Sendable {
    public static let magicCookie: [UInt8] = [0x63, 0x82, 0x53, 0x63]

    public var op: UInt8 // 1 = BOOTREQUEST, 2 = BOOTREPLY
    public var htype: UInt8
    public var hlen: UInt8
    public var hops: UInt8
    public var xid: UInt32
    public var secs: UInt16
    public var flags: UInt16
    public var ciaddr: UInt32 // network byte order
    public var yiaddr: UInt32 // network byte order
    public var siaddr: UInt32 // network byte order
    public var giaddr: UInt32 // network byte order
    public var chaddr: [UInt8] // 6 bytes MAC

    // Parsed / encoded options
    public var messageType: DHCPMessageType?
    public var subnetMask: UInt32?
    public var router: UInt32?
    public var dnsServers: [UInt32]
    public var hostname: String?
    public var requestedIP: UInt32?
    public var leaseTime: UInt32?
    public var serverIdentifier: UInt32?
    public var renewalT1: UInt32?
    public var rebindingT2: UInt32?
    public var paramRequestList: [UInt8]
    public var vendorClassID: String?

    public init(
        op: UInt8 = 1,
        htype: UInt8 = 1,
        hlen: UInt8 = 6,
        hops: UInt8 = 0,
        xid: UInt32,
        secs: UInt16 = 0,
        flags: UInt16 = 0,
        ciaddr: UInt32 = 0,
        yiaddr: UInt32 = 0,
        siaddr: UInt32 = 0,
        giaddr: UInt32 = 0,
        chaddr: [UInt8],
        messageType: DHCPMessageType? = nil,
        subnetMask: UInt32? = nil,
        router: UInt32? = nil,
        dnsServers: [UInt32] = [],
        hostname: String? = nil,
        requestedIP: UInt32? = nil,
        leaseTime: UInt32? = nil,
        serverIdentifier: UInt32? = nil,
        renewalT1: UInt32? = nil,
        rebindingT2: UInt32? = nil,
        paramRequestList: [UInt8] = [],
        vendorClassID: String? = nil
    ) {
        self.op = op
        self.htype = htype
        self.hlen = hlen
        self.hops = hops
        self.xid = xid
        self.secs = secs
        self.flags = flags
        self.ciaddr = ciaddr
        self.yiaddr = yiaddr
        self.siaddr = siaddr
        self.giaddr = giaddr
        self.chaddr = Array(chaddr.prefix(6))
        self.messageType = messageType
        self.subnetMask = subnetMask
        self.router = router
        self.dnsServers = dnsServers
        self.hostname = hostname
        self.requestedIP = requestedIP
        self.leaseTime = leaseTime
        self.serverIdentifier = serverIdentifier
        self.renewalT1 = renewalT1
        self.rebindingT2 = rebindingT2
        self.paramRequestList = paramRequestList
        self.vendorClassID = vendorClassID
    }

    public var isBroadcastFlagSet: Bool {
        (flags & 0x8000) != 0
    }

    public static func decode(_ data: Data) -> DHCPMessage? {
        guard data.count >= 240 else { return nil }
        let b = Array(data)
        guard b[236] == magicCookie[0],
              b[237] == magicCookie[1],
              b[238] == magicCookie[2],
              b[239] == magicCookie[3] else {
            return nil
        }

        let op = b[0]
        let htype = b[1]
        let hlen = b[2]
        guard htype == 1, hlen == 6 else { return nil }
        let hops = b[3]
        let xid = readBE32(b, 4)
        let secs = readBE16(b, 8)
        let flags = readBE16(b, 10)
        let ciaddr = readBE32(b, 12).bigEndian
        let yiaddr = readBE32(b, 16).bigEndian
        let siaddr = readBE32(b, 20).bigEndian
        let giaddr = readBE32(b, 24).bigEndian
        let chaddr = Array(b[28..<34])

        var msg = DHCPMessage(
            op: op, htype: htype, hlen: hlen, hops: hops,
            xid: xid, secs: secs, flags: flags,
            ciaddr: ciaddr, yiaddr: yiaddr, siaddr: siaddr, giaddr: giaddr,
            chaddr: chaddr
        )

        var idx = 240
        while idx < b.count {
            let code = b[idx]
            idx += 1
            if code == 0 { continue } // Pad
            if code == 255 { break }  // End
            guard idx < b.count else { break }
            let len = Int(b[idx])
            idx += 1
            guard idx + len <= b.count else { break }
            let val = b[idx..<(idx + len)]
            idx += len

            switch code {
            case 1 where len == 4:
                msg.subnetMask = readBE32(Array(val), 0).bigEndian
            case 3 where len >= 4:
                msg.router = readBE32(Array(val), 0).bigEndian
            case 6 where len >= 4 && len % 4 == 0:
                let arr = Array(val)
                var servers: [UInt32] = []
                for off in stride(from: 0, to: arr.count, by: 4) {
                    servers.append(readBE32(arr, off).bigEndian)
                }
                msg.dnsServers = servers
            case 12 where len > 0:
                let cleaned = DeviceFingerprinter.decodeLANHostname(val)
                if !cleaned.isEmpty { msg.hostname = String(cleaned.prefix(64)) }
            case 50 where len == 4:
                msg.requestedIP = readBE32(Array(val), 0).bigEndian
            case 51 where len == 4:
                msg.leaseTime = readBE32(Array(val), 0)
            case 53 where len == 1:
                msg.messageType = DHCPMessageType(rawValue: val[val.startIndex])
            case 54 where len == 4:
                msg.serverIdentifier = readBE32(Array(val), 0).bigEndian
            case 55 where len > 0:
                msg.paramRequestList = Array(val)
            case 58 where len == 4:
                msg.renewalT1 = readBE32(Array(val), 0)
            case 59 where len == 4:
                msg.rebindingT2 = readBE32(Array(val), 0)
            case 60 where len > 0:
                let raw = String(decoding: val, as: UTF8.self)
                let cleaned = raw.trimmingCharacters(in: .controlCharacters.union(.whitespacesAndNewlines))
                if !cleaned.isEmpty { msg.vendorClassID = String(cleaned.prefix(64)) }
            default:
                break
            }
        }
        return msg
    }

    public func encode() -> Data {
        var b = [UInt8](repeating: 0, count: 240)
        b[0] = op
        b[1] = htype
        b[2] = hlen
        b[3] = hops
        writeBE32(&b, 4, xid)
        writeBE16(&b, 8, secs)
        writeBE16(&b, 10, flags)
        writeBE32(&b, 12, UInt32(bigEndian: ciaddr))
        writeBE32(&b, 16, UInt32(bigEndian: yiaddr))
        writeBE32(&b, 20, UInt32(bigEndian: siaddr))
        writeBE32(&b, 24, UInt32(bigEndian: giaddr))
        for i in 0..<min(6, chaddr.count) {
            b[28 + i] = chaddr[i]
        }
        b[236] = Self.magicCookie[0]
        b[237] = Self.magicCookie[1]
        b[238] = Self.magicCookie[2]
        b[239] = Self.magicCookie[3]

        if let mt = messageType {
            b.append(contentsOf: [53, 1, mt.rawValue])
        }
        if let sid = serverIdentifier {
            appendIPOption(&b, code: 54, ip: sid)
        }
        if let lt = leaseTime {
            appendU32Option(&b, code: 51, value: lt)
        }
        if let t1 = renewalT1 {
            appendU32Option(&b, code: 58, value: t1)
        }
        if let t2 = rebindingT2 {
            appendU32Option(&b, code: 59, value: t2)
        }
        if let mask = subnetMask {
            appendIPOption(&b, code: 1, ip: mask)
        }
        if let rtr = router {
            appendIPOption(&b, code: 3, ip: rtr)
        }
        if !dnsServers.isEmpty {
            let count = min(dnsServers.count, 4)
            b.append(6)
            b.append(UInt8(count * 4))
            for i in 0..<count {
                let h = UInt32(bigEndian: dnsServers[i])
                b.append(UInt8((h >> 24) & 0xFF))
                b.append(UInt8((h >> 16) & 0xFF))
                b.append(UInt8((h >> 8) & 0xFF))
                b.append(UInt8(h & 0xFF))
            }
        }
        if let reqIP = requestedIP {
            appendIPOption(&b, code: 50, ip: reqIP)
        }
        if let hn = hostname, !hn.isEmpty {
            let utf8 = Array(hn.utf8.prefix(64))
            b.append(12)
            b.append(UInt8(utf8.count))
            b.append(contentsOf: utf8)
        }
        if !paramRequestList.isEmpty {
            let prl = Array(paramRequestList.prefix(64))
            b.append(55)
            b.append(UInt8(prl.count))
            b.append(contentsOf: prl)
        }
        if let vc = vendorClassID, !vc.isEmpty {
            let utf8 = Array(vc.utf8.prefix(64))
            b.append(60)
            b.append(UInt8(utf8.count))
            b.append(contentsOf: utf8)
        }
        b.append(255) // End option
        // RFC 2131 / BOOTP minimum packet size padding (300 bytes)
        if b.count < 300 {
            b.append(contentsOf: repeatElement(UInt8(0), count: 300 - b.count))
        }
        return Data(b)
    }

    public static func buildProbeDiscover(xid: UInt32, clientMAC: [UInt8]) -> Data {
        let msg = DHCPMessage(
            op: 1,
            xid: xid,
            flags: 0x8000,
            chaddr: clientMAC,
            messageType: .discover
        )
        return msg.encode()
    }

    private static func readBE16(_ b: [UInt8], _ off: Int) -> UInt16 {
        (UInt16(b[off]) << 8) | UInt16(b[off + 1])
    }

    private static func readBE32(_ b: [UInt8], _ off: Int) -> UInt32 {
        (UInt32(b[off]) << 24)
            | (UInt32(b[off + 1]) << 16)
            | (UInt32(b[off + 2]) << 8)
            | UInt32(b[off + 3])
    }

    private func writeBE16(_ b: inout [UInt8], _ off: Int, _ val: UInt16) {
        b[off] = UInt8((val >> 8) & 0xFF)
        b[off + 1] = UInt8(val & 0xFF)
    }

    private func writeBE32(_ b: inout [UInt8], _ off: Int, _ val: UInt32) {
        b[off] = UInt8((val >> 24) & 0xFF)
        b[off + 1] = UInt8((val >> 16) & 0xFF)
        b[off + 2] = UInt8((val >> 8) & 0xFF)
        b[off + 3] = UInt8(val & 0xFF)
    }

    private func appendU32Option(_ b: inout [UInt8], code: UInt8, value: UInt32) {
        b.append(code)
        b.append(4)
        b.append(UInt8((value >> 24) & 0xFF))
        b.append(UInt8((value >> 16) & 0xFF))
        b.append(UInt8((value >> 8) & 0xFF))
        b.append(UInt8(value & 0xFF))
    }

    private func appendIPOption(_ b: inout [UInt8], code: UInt8, ip: UInt32) {
        appendU32Option(&b, code: code, value: UInt32(bigEndian: ip))
    }
}

// MARK: - RFC 2131 状态机与租约引擎（纯 Swift，无系统 I/O，可直接属性测试）

public struct DHCPServerSettings: Equatable, Sendable {
    public var mode: DHCPMode
    public var serverIP: UInt32 // network byte order
    public var subnetMask: UInt32 // network byte order
    public var routerIP: UInt32 // network byte order
    public var dnsIP: UInt32 // network byte order
    public var poolStartHost: UInt32 // host byte order
    public var poolEndHost: UInt32 // host byte order
    public var leaseSeconds: UInt32
    public var minLeaseSeconds: UInt32
    public var maxLeaseSeconds: UInt32
    public var oneLeasePerClient: Bool
    public var pingCheck: Bool

    public init(
        mode: DHCPMode,
        serverIP: UInt32,
        subnetMask: UInt32,
        routerIP: UInt32,
        dnsIP: UInt32,
        poolStartHost: UInt32,
        poolEndHost: UInt32,
        leaseSeconds: UInt32,
        minLeaseSeconds: UInt32 = 300,
        maxLeaseSeconds: UInt32 = 86400,
        oneLeasePerClient: Bool = true,
        pingCheck: Bool = true
    ) {
        self.mode = mode
        self.serverIP = serverIP
        self.subnetMask = subnetMask
        self.routerIP = routerIP
        self.dnsIP = dnsIP
        self.poolStartHost = min(poolStartHost, poolEndHost)
        self.poolEndHost = max(poolStartHost, poolEndHost)
        let clampedMin = max(60, min(86400, minLeaseSeconds))
        let clampedMax = max(clampedMin, min(604800, maxLeaseSeconds))
        self.minLeaseSeconds = clampedMin
        self.maxLeaseSeconds = clampedMax
        self.leaseSeconds = max(clampedMin, min(clampedMax, leaseSeconds))
        self.oneLeasePerClient = oneLeasePerClient
        self.pingCheck = pingCheck
    }
}

public struct PersistedDHCPState: Codable, Equatable, Sendable {
    public struct DeviceRecord: Codable, Equatable, Sendable {
        public var mac: String
        public var ip: String
        public var hostname: String
        public var expiresAt: Double
        public var staticIP: String?
        public var allowed: Bool
        public var whitelisted: Bool?
        public var blacklisted: Bool?
        public var lastSeen: Double
        public var model: String?
        public var osHint: String?

        public init(
            mac: String,
            ip: String,
            hostname: String,
            expiresAt: Double,
            staticIP: String?,
            allowed: Bool,
            whitelisted: Bool? = nil,
            blacklisted: Bool? = nil,
            lastSeen: Double,
            model: String? = nil,
            osHint: String? = nil
        ) {
            self.mac = mac
            self.ip = ip
            self.hostname = hostname
            self.expiresAt = expiresAt
            self.staticIP = staticIP
            self.allowed = allowed
            self.whitelisted = whitelisted
            self.blacklisted = blacklisted
            self.lastSeen = lastSeen
            self.model = model
            self.osHint = osHint
        }

        public func isAllowed(for mode: DHCPMode) -> Bool {
            switch mode {
            case .whitelist:
                return whitelisted ?? allowed
            case .blacklist:
                return !(blacklisted ?? !allowed)
            case .global:
                return true
            }
        }
    }

    public var devices: [String: DeviceRecord]
    public init(devices: [String: DeviceRecord] = [:]) {
        self.devices = devices
    }
}

public final class DHCPLeaseEngine: @unchecked Sendable {
    public static let maxTrackedDevices = 512

    public struct ReplyAction: Equatable, Sendable {
        public let reply: DHCPMessage
        public let broadcast: Bool
    }

    private let lock = NSLock()
    private var settings: DHCPServerSettings
    private var devices: [String: PersistedDHCPState.DeviceRecord] = [:]
    private var pendingOffers: [String: (ipHost: UInt32, expiresAt: Double)] = [:]
    private var conflictedIPs: [UInt32: Double] = [:] // hostIP -> ignoreUntil
    private var paused: Bool = false

    public var arpConflictChecker: ((UInt32) -> Bool)?

    public init(settings: DHCPServerSettings, initialState: PersistedDHCPState = PersistedDHCPState()) {
        self.settings = settings
        self.devices = initialState.devices
    }

    public func updateSettings(_ newSettings: DHCPServerSettings) {
        lock.lock()
        settings = newSettings
        lock.unlock()
    }

    public func setPaused(_ value: Bool) {
        lock.lock()
        paused = value
        lock.unlock()
    }

    public func isPaused() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return paused
    }

    public func setDevicePolicy(mac: String, allowed: Bool, staticIP: String?, now: Double) -> Bool {
        let normMAC = mac.lowercased().trimmingCharacters(in: .whitespacesAndNewlines)
        guard let macBytes = RawFrameCodec.parseMAC(normMAC),
              Self.isValidClientMAC(macBytes) else { return false }
        var validatedStatic: String? = nil
        if let staticIP, !staticIP.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            let trimmed = staticIP.trimmingCharacters(in: .whitespacesAndNewlines)
            guard GatewayRuleBuilder.parseIPv4(trimmed) != nil else { return false }
            validatedStatic = trimmed
        }

        lock.lock()
        var rec = devices[normMAC] ?? PersistedDHCPState.DeviceRecord(
            mac: normMAC,
            ip: validatedStatic ?? "",
            hostname: "",
            expiresAt: 0,
            staticIP: validatedStatic,
            allowed: allowed,
            whitelisted: allowed,
            blacklisted: !allowed,
            lastSeen: now
        )
        rec.allowed = allowed
        rec.whitelisted = allowed
        rec.blacklisted = !allowed
        rec.staticIP = validatedStatic
        if let validatedStatic {
            rec.ip = validatedStatic
        }
        devices[normMAC] = rec
        lock.unlock()
        return true
    }

    public func exportPersistedState() -> PersistedDHCPState {
        lock.lock()
        defer { lock.unlock() }
        return PersistedDHCPState(devices: devices)
    }

    public func snapshotLeases(now: Double) -> (leases: [DHCPLeaseInfo], discovered: [DHCPLeaseInfo]) {
        lock.lock()
        let copy = devices
        let mode = settings.mode
        lock.unlock()

        var leases: [DHCPLeaseInfo] = []
        var discovered: [DHCPLeaseInfo] = []
        for rec in copy.values {
            let hasActiveLease = !rec.ip.isEmpty && (rec.expiresAt > now || rec.staticIP != nil)
            let isOnline = (now - rec.lastSeen) < 600 || rec.expiresAt > now
            let cleanHostname = rec.hostname.contains("\u{FFFD}") ? "" : rec.hostname
            let info = DHCPLeaseInfo(
                mac: rec.mac,
                ip: rec.ip,
                hostname: cleanHostname,
                expiresAt: rec.expiresAt,
                staticBound: rec.staticIP != nil,
                staticIP: rec.staticIP,
                allowed: rec.isAllowed(for: mode),
                lastSeen: rec.lastSeen,
                online: isOnline,
                model: rec.model,
                vendor: DeviceFingerprinter.vendorForMAC(rec.mac),
                osHint: rec.osHint,
                isPrivateMAC: DeviceFingerprinter.isPrivateMAC(rec.mac)
            )
            if hasActiveLease {
                leases.append(info)
            } else {
                discovered.append(info)
            }
        }
        leases.sort { $0.ip < $1.ip }
        discovered.sort { $0.lastSeen > $1.lastSeen }
        return (leases, discovered)
    }

    public static func isValidClientMAC(_ chaddr: [UInt8]) -> Bool {
        guard chaddr.count == 6 else { return false }
        if (chaddr[0] & 0x01) != 0 { return false } // multicast / broadcast
        if chaddr.allSatisfy({ $0 == 0 }) { return false } // all-zero
        return true
    }

    public func handleMessage(_ msg: DHCPMessage, now: Double) -> ReplyAction? {
        handleMessageWithDirtyFlag(msg, now: now).action
    }

    public func handleMessageWithDirtyFlag(_ msg: DHCPMessage, now: Double) -> (action: ReplyAction?, stateChanged: Bool) {
        guard msg.op == 1, Self.isValidClientMAC(msg.chaddr), let type = msg.messageType else {
            return (nil, false)
        }
        let mac = RawFrameCodec.formatMAC(msg.chaddr)
        let inferredOS = DeviceFingerprinter.osHintFromDHCP(
            vendorClass: msg.vendorClassID,
            paramRequestList: msg.paramRequestList,
            hostname: msg.hostname
        )
        let observedIPNet: UInt32? = msg.ciaddr != 0 ? msg.ciaddr : msg.requestedIP
        var observedLANIP: String? = nil
        if let observedIPNet {
            let obsHost = UInt32(bigEndian: observedIPNet)
            if obsHost != 0 {
                lock.lock()
                let maskHost = UInt32(bigEndian: settings.subnetMask)
                let serverNet = UInt32(bigEndian: settings.serverIP) & maskHost
                lock.unlock()
                if maskHost == 0 || (obsHost & maskHost) == serverNet {
                    observedLANIP = GatewayRuleBuilder.formatIPv4(in_addr(s_addr: observedIPNet))
                }
            }
        }

        lock.lock()
        var dirty = false
        let mode = settings.mode
        var rec: PersistedDHCPState.DeviceRecord
        if let existing = devices[mac] {
            rec = existing
            if abs(now - rec.lastSeen) >= 30 {
                rec.lastSeen = now
                dirty = true
            }
            if rec.hostname.contains("\u{FFFD}") {
                rec.hostname = ""
                dirty = true
            }
            if let hn = msg.hostname, !hn.isEmpty, hn != rec.hostname {
                rec.hostname = hn
                dirty = true
            }
            if let inferredOS, rec.osHint == nil || (rec.osHint == "Apple" && inferredOS != "Apple") {
                rec.osHint = inferredOS
                dirty = true
            }
            if let observedLANIP,
               rec.ip.isEmpty,
               rec.expiresAt <= now,
               rec.staticIP == nil {
                rec.ip = observedLANIP
                dirty = true
            }
            devices[mac] = rec
        } else {
            if devices.count >= Self.maxTrackedDevices {
                // 优先淘汰最久未见且无租约/静态绑定/显式策略的设备，防随机 MAC 洪水打爆内存
                let evictCandidate = devices
                    .filter { $0.value.expiresAt <= now && $0.value.staticIP == nil && $0.value.whitelisted == nil && $0.value.blacklisted == nil }
                    .min(by: { $0.value.lastSeen < $1.value.lastSeen })?.key
                if let evictKey = evictCandidate {
                    devices.removeValue(forKey: evictKey)
                } else {
                    lock.unlock()
                    return (nil, false)
                }
            }
            rec = PersistedDHCPState.DeviceRecord(
                mac: mac,
                ip: observedLANIP ?? "",
                hostname: msg.hostname ?? "",
                expiresAt: 0,
                staticIP: nil,
                allowed: mode != .whitelist,
                whitelisted: false,
                blacklisted: false,
                lastSeen: now,
                osHint: inferredOS
            )
            devices[mac] = rec
            dirty = true
        }

        let isAllowed = rec.isAllowed(for: mode)
        let isPausedNow = paused
        let curSettings = settings
        lock.unlock()

        // 未授权设备：静默忽略，让主路由 DHCP 继续服务它们
        guard isAllowed else { return (nil, dirty) }

        switch type {
        case .discover:
            guard !isPausedNow else { return (nil, dirty) }
            guard let offerIPHost = allocateIP(forMAC: mac, requestedNetIP: msg.requestedIP, settings: curSettings, now: now) else {
                return (nil, dirty)
            }
            lock.lock()
            pendingOffers[mac] = (offerIPHost, now + 60)
            lock.unlock()
            let reply = makeReply(for: msg, type: .offer, yiaddrHost: offerIPHost, settings: curSettings)
            return (ReplyAction(reply: reply, broadcast: msg.isBroadcastFlagSet || msg.ciaddr == 0), dirty)

        case .request:
            guard !isPausedNow else { return (nil, dirty) }
            if let sid = msg.serverIdentifier, sid != curSettings.serverIP {
                // 客户端选择了局域网内其他 DHCP 服务器
                lock.lock()
                pendingOffers.removeValue(forKey: mac)
                lock.unlock()
                return (nil, dirty)
            }
            let targetNetIP = msg.requestedIP ?? (msg.ciaddr != 0 ? msg.ciaddr : nil)
            let chosenHost: UInt32?
            if let targetNetIP {
                let targetHost = UInt32(bigEndian: targetNetIP)
                if canAssignIP(targetHost, toMAC: mac, settings: curSettings, now: now) {
                    chosenHost = targetHost
                } else {
                    // 共存与接管平衡：若用户已在白名单中明确授权接管此设备（whitelist 模式或 whitelisted == true），
                    // 当设备以 INIT-REBOOT（serverIdentifier == nil）继续续约主路由旧 IP 时，立即回复 DHCPNAK 促使设备发起 DHCPDISCOVER，
                    // 从而平滑切换到 Flame 的地址池与旁路由网关/DNS；仅对非白名单自动放行设备保持静默共存。
                    if msg.serverIdentifier == nil {
                        let maskHost = UInt32(bigEndian: curSettings.subnetMask)
                        let serverNet = UInt32(bigEndian: curSettings.serverIP) & maskHost
                        let inOurPool = (targetHost >= curSettings.poolStartHost && targetHost <= curSettings.poolEndHost)
                        lock.lock()
                        let explicitlyWhitelisted = (curSettings.mode == .whitelist) || (devices[mac]?.whitelisted == true)
                        let hasFlameRecord = (devices[mac]?.staticIP != nil) || (!(devices[mac]?.ip.isEmpty ?? true) && (devices[mac]?.expiresAt ?? 0) > now)
                        lock.unlock()
                        if !explicitlyWhitelisted && (targetHost & maskHost) == serverNet && !inOurPool && !hasFlameRecord {
                            return (nil, dirty)
                        }
                    }
                    let nak = DHCPMessage(
                        op: 2,
                        xid: msg.xid,
                        flags: msg.flags,
                        giaddr: msg.giaddr,
                        chaddr: msg.chaddr,
                        messageType: .nak,
                        serverIdentifier: curSettings.serverIP
                    )
                    return (ReplyAction(reply: nak, broadcast: true), dirty)
                }
            } else {
                chosenHost = allocateIP(forMAC: mac, requestedNetIP: nil, settings: curSettings, now: now)
            }

            guard let ipHost = chosenHost else { return (nil, dirty) }
            let grantedLease = Self.effectiveLeaseSeconds(for: msg, settings: curSettings)
            let ipStr = GatewayRuleBuilder.formatIPv4(in_addr(s_addr: ipHost.bigEndian))
            lock.lock()
            pendingOffers.removeValue(forKey: mac)
            if var existing = devices[mac] {
                existing.ip = ipStr
                existing.expiresAt = now + Double(grantedLease)
                existing.lastSeen = now
                devices[mac] = existing
                dirty = true
            }
            lock.unlock()

            let reply = makeReply(for: msg, type: .ack, yiaddrHost: ipHost, settings: curSettings)
            return (ReplyAction(reply: reply, broadcast: msg.isBroadcastFlagSet || msg.ciaddr == 0), dirty)

        case .release:
            if let sid = msg.serverIdentifier, sid != curSettings.serverIP {
                return (nil, dirty)
            }
            lock.lock()
            pendingOffers.removeValue(forKey: mac)
            if var existing = devices[mac] {
                let ciaddrStr = msg.ciaddr != 0 ? GatewayRuleBuilder.formatIPv4(in_addr(s_addr: msg.ciaddr)) : nil
                if ciaddrStr == nil || existing.ip == ciaddrStr {
                    existing.expiresAt = 0
                    devices[mac] = existing
                    dirty = true
                }
            }
            lock.unlock()
            return (nil, dirty)

        case .decline:
            if let sid = msg.serverIdentifier, sid != curSettings.serverIP {
                return (nil, dirty)
            }
            if let reqIP = msg.requestedIP {
                let hostIP = UInt32(bigEndian: reqIP)
                let reqIPStr = GatewayRuleBuilder.formatIPv4(in_addr(s_addr: reqIP))
                lock.lock()
                let ownedOffer = pendingOffers[mac]?.ipHost == hostIP && (pendingOffers[mac]?.expiresAt ?? 0) > now
                let ownedLease = devices[mac]?.ip == reqIPStr && (devices[mac]?.expiresAt ?? 0) > now
                if ownedOffer || ownedLease {
                    conflictedIPs[hostIP] = now + 600 // 冲突地址冷却 10 分钟
                    pendingOffers.removeValue(forKey: mac)
                    if var existing = devices[mac], existing.ip == reqIPStr {
                        existing.ip = ""
                        existing.expiresAt = 0
                        devices[mac] = existing
                    }
                    dirty = true
                }
                lock.unlock()
            }
            return (nil, dirty)

        case .inform:
            guard !isPausedNow else { return (nil, dirty) }
            let reply = DHCPMessage(
                op: 2,
                xid: msg.xid,
                flags: msg.flags,
                ciaddr: msg.ciaddr,
                yiaddr: 0,
                siaddr: curSettings.serverIP,
                giaddr: msg.giaddr,
                chaddr: msg.chaddr,
                messageType: .ack,
                subnetMask: curSettings.subnetMask,
                router: curSettings.routerIP,
                dnsServers: [curSettings.dnsIP],
                serverIdentifier: curSettings.serverIP
            )
            return (ReplyAction(reply: reply, broadcast: msg.isBroadcastFlagSet || msg.ciaddr == 0), dirty)

        default:
            return (nil, dirty)
        }
    }

    private static func effectiveLeaseSeconds(for req: DHCPMessage, settings: DHCPServerSettings) -> UInt32 {
        if let requested = req.leaseTime, requested > 0 {
            return max(settings.minLeaseSeconds, min(settings.maxLeaseSeconds, requested))
        }
        return settings.leaseSeconds
    }

    private func makeReply(
        for req: DHCPMessage,
        type: DHCPMessageType,
        yiaddrHost: UInt32,
        settings: DHCPServerSettings
    ) -> DHCPMessage {
        let lease = Self.effectiveLeaseSeconds(for: req, settings: settings)
        return DHCPMessage(
            op: 2,
            xid: req.xid,
            flags: req.flags,
            ciaddr: type == .ack ? req.ciaddr : 0,
            yiaddr: yiaddrHost.bigEndian,
            siaddr: settings.serverIP,
            giaddr: req.giaddr,
            chaddr: req.chaddr,
            messageType: type,
            subnetMask: settings.subnetMask,
            router: settings.routerIP,
            dnsServers: [settings.dnsIP],
            leaseTime: lease,
            serverIdentifier: settings.serverIP,
            renewalT1: lease / 2,
            rebindingT2: (lease * 7) / 8
        )
    }

    private func isReservedOrConflictedLocked(_ hostIP: UInt32, settings: DHCPServerSettings, now: Double) -> Bool {
        let serverHost = UInt32(bigEndian: settings.serverIP)
        let routerHost = UInt32(bigEndian: settings.routerIP)
        if hostIP == serverHost || hostIP == routerHost { return true }
        let maskHost = UInt32(bigEndian: settings.subnetMask)
        let netHost = serverHost & maskHost
        let bcastHost = netHost | ~maskHost
        if hostIP == netHost || hostIP == bcastHost { return true }
        if let until = conflictedIPs[hostIP], until > now { return true }
        return false
    }

    private func isIPInUseByOtherLocked(_ hostIP: UInt32, mac: String, now: Double) -> Bool {
        let ipStr = GatewayRuleBuilder.formatIPv4(in_addr(s_addr: hostIP.bigEndian))
        for (otherMAC, rec) in devices where otherMAC != mac {
            if rec.staticIP == ipStr { return true }
            if rec.ip == ipStr && rec.expiresAt > now { return true }
        }
        for (otherMAC, pending) in pendingOffers where otherMAC != mac {
            if pending.ipHost == hostIP && pending.expiresAt > now { return true }
        }
        return false
    }

    private func canAssignIP(_ hostIP: UInt32, toMAC mac: String, settings: DHCPServerSettings, now: Double) -> Bool {
        let maskHost = UInt32(bigEndian: settings.subnetMask)
        let serverNet = UInt32(bigEndian: settings.serverIP) & maskHost
        guard (hostIP & maskHost) == serverNet else { return false }

        lock.lock()
        defer { lock.unlock() }
        if isReservedOrConflictedLocked(hostIP, settings: settings, now: now) { return false }
        if isIPInUseByOtherLocked(hostIP, mac: mac, now: now) { return false }

        // 若该 MAC 已有静态绑定，必须使用静态绑定地址
        if let staticStr = devices[mac]?.staticIP,
           let staticAddr = GatewayRuleBuilder.parseIPv4(staticStr) {
            return UInt32(bigEndian: staticAddr.s_addr) == hostIP
        }
        return hostIP >= settings.poolStartHost && hostIP <= settings.poolEndHost
    }

    private func allocateIP(
        forMAC mac: String,
        requestedNetIP: UInt32?,
        settings: DHCPServerSettings,
        now: Double
    ) -> UInt32? {
        lock.lock()
        let maskHost = UInt32(bigEndian: settings.subnetMask)
        let serverNet = UInt32(bigEndian: settings.serverIP) & maskHost

        // 1. 静态 IP 绑定优先（必须属于当前子网、非保留/冲突且未被其他 MAC 占用）
        if let staticStr = devices[mac]?.staticIP,
           let staticAddr = GatewayRuleBuilder.parseIPv4(staticStr) {
            let h = UInt32(bigEndian: staticAddr.s_addr)
            if (h & maskHost) == serverNet,
               !isReservedOrConflictedLocked(h, settings: settings, now: now),
               !isIPInUseByOtherLocked(h, mac: mac, now: now) {
                lock.unlock()
                return h
            }
        }
        // 2. one-lease-per-client 开启时，优先复用该客户端已有同网段租约或挂起 offer，确保单客户端仅保留一条租约
        if settings.oneLeasePerClient {
            if let existingStr = devices[mac]?.ip,
               let existingAddr = GatewayRuleBuilder.parseIPv4(existingStr) {
                let h = UInt32(bigEndian: existingAddr.s_addr)
                if h >= settings.poolStartHost && h <= settings.poolEndHost &&
                    !isReservedOrConflictedLocked(h, settings: settings, now: now) &&
                    !isIPInUseByOtherLocked(h, mac: mac, now: now) {
                    lock.unlock()
                    return h
                }
            }
            if let pending = pendingOffers[mac], pending.expiresAt > now,
               pending.ipHost >= settings.poolStartHost && pending.ipHost <= settings.poolEndHost,
               !isReservedOrConflictedLocked(pending.ipHost, settings: settings, now: now),
               !isIPInUseByOtherLocked(pending.ipHost, mac: mac, now: now) {
                lock.unlock()
                return pending.ipHost
            }
        }
        // 3. 客户端请求的 IP 若在池内且空闲
        if let reqNet = requestedNetIP {
            let h = UInt32(bigEndian: reqNet)
            if h >= settings.poolStartHost && h <= settings.poolEndHost &&
                !isReservedOrConflictedLocked(h, settings: settings, now: now) &&
                !isIPInUseByOtherLocked(h, mac: mac, now: now) {
                lock.unlock()
                if settings.pingCheck && checkARPConflict(hostIP: h, now: now) {
                    // ARP 冲突检测发现被占，继续顺延扫描地址池
                } else {
                    return h
                }
                lock.lock()
            }
        }
        // one-lease-per-client 关闭且无有效请求 IP 时，再回退复用已有租约
        if !settings.oneLeasePerClient,
           let existingStr = devices[mac]?.ip,
           let existingAddr = GatewayRuleBuilder.parseIPv4(existingStr) {
            let h = UInt32(bigEndian: existingAddr.s_addr)
            if h >= settings.poolStartHost && h <= settings.poolEndHost &&
                !isReservedOrConflictedLocked(h, settings: settings, now: now) &&
                !isIPInUseByOtherLocked(h, mac: mac, now: now) {
                lock.unlock()
                return h
            }
        }

        // 4. 顺序扫描地址池，跳过冲突与已用地址
        var candidates: [UInt32] = []
        var cur = settings.poolStartHost
        while cur <= settings.poolEndHost {
            if !isReservedOrConflictedLocked(cur, settings: settings, now: now) &&
                !isIPInUseByOtherLocked(cur, mac: mac, now: now) {
                candidates.append(cur)
                if candidates.count >= 64 { break }
            }
            if cur == UInt32.max { break }
            cur += 1
        }
        lock.unlock()

        for candidate in candidates {
            if !settings.pingCheck || !checkARPConflict(hostIP: candidate, now: now) {
                return candidate
            }
        }
        return nil
    }

    private func checkARPConflict(hostIP: UInt32, now: Double) -> Bool {
        guard let checker = arpConflictChecker else { return false }
        if checker(hostIP.bigEndian) {
            lock.lock()
            conflictedIPs[hostIP] = now + 600
            lock.unlock()
            return true
        }
        return false
    }
}

#if !HELPER_ATTRIBUTION_STANDALONE_TEST
/// 运行时 BPF DHCP 服务器：管理 `/dev/bpf*` 收发、冲突探测与 `/Library/Application Support/Flame/dhcp-leases.json` 持久化。
final class DHCPServer: @unchecked Sendable {
    static let leasesFilePath = "/Library/Application Support/Flame/dhcp-leases.json"

    private let lock = NSLock()
    private let bpf = BPFDevice()
    private let discovery: LANDeviceDiscoveryService?
    private let controlQueue = DispatchQueue(label: "com.alick.flame.helper.dhcp.control", qos: .userInitiated)

    init(discovery: LANDeviceDiscoveryService? = nil) {
        self.discovery = discovery
    }
    private let logQueue = DispatchQueue(label: "com.alick.flame.helper.dhcp.log", qos: .utility)
    private let persistQueue = DispatchQueue(label: "com.alick.flame.helper.dhcp.persist", qos: .utility)
    private let scanQueue = DispatchQueue(label: "com.alick.flame.helper.dhcp.scan", qos: .utility)
    private var persistTimer: DispatchSourceTimer?
    private var sweptNeighbors: [(ip: String, mac: String, seenAt: Double)] = []
    private var isScanning = false

    private var config = DHCPConfigPayload(enabled: false)
    private var isRunning = false
    private var activeInterface = ""
    private var serverMAC: [UInt8] = []
    private var serverIPNet: UInt32 = 0
    private var engine: DHCPLeaseEngine?
    private var conflictDetected = false
    private var conflictServerIP: String?
    private var lastError: String?
    private var pausedForWatchdog = false

    var running: Bool {
        lock.lock()
        defer { lock.unlock() }
        return isRunning
    }

    func setPaused(_ paused: Bool) {
        lock.lock()
        pausedForWatchdog = paused
        let eng = engine
        lock.unlock()
        eng?.setPaused(paused)
    }

    func applyConfig(
        _ newConfig: DHCPConfigPayload,
        gatewayNet: GatewayController.ActiveNetwork?
    ) -> (Bool, String?) {
        controlQueue.sync {
            if !newConfig.enabled {
                stopLocked(syncPersist: true)
                return (true, nil)
            }
            return startOrRefreshLocked(config: newConfig, gatewayNet: gatewayNet)
        }
    }

    func refreshForNetworkChange(gatewayNet: GatewayController.ActiveNetwork?) {
        controlQueue.async { [weak self] in
            guard let self else { return }
            self.lock.lock()
            let active = self.isRunning
            let cfg = self.config
            self.lock.unlock()
            guard active, cfg.enabled else { return }
            _ = self.startOrRefreshLocked(config: cfg, gatewayNet: gatewayNet)
        }
    }

    func stop(syncPersist: Bool = false) {
        controlQueue.sync {
            stopLocked(syncPersist: syncPersist)
        }
    }

    private func stopLocked(syncPersist: Bool) {
        bpf.close()
        lock.lock()
        isRunning = false
        conflictDetected = false
        conflictServerIP = nil
        lastError = nil
        config.enabled = false
        let state = engine?.exportPersistedState()
        lock.unlock()

        persistQueue.sync {
            persistTimer?.cancel()
            persistTimer = nil
            if syncPersist, let state {
                Self.writePersistedState(state)
            }
        }
        if !syncPersist {
            scheduleSaveLeases()
        }
    }

    func setDevicePolicy(mac: String, allowed: Bool, staticIP: String?) -> (Bool, String?) {
        let now = Date().timeIntervalSince1970
        let normMAC = mac.lowercased().trimmingCharacters(in: .whitespacesAndNewlines)
        guard let macBytes = RawFrameCodec.parseMAC(normMAC),
              DHCPLeaseEngine.isValidClientMAC(macBytes) else {
            return (false, "MAC 地址格式无效")
        }
        var validatedStatic: String? = nil
        if let staticIP, !staticIP.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            let trimmed = staticIP.trimmingCharacters(in: .whitespacesAndNewlines)
            guard GatewayRuleBuilder.parseIPv4(trimmed) != nil else {
                return (false, "静态 IP 格式无效")
            }
            validatedStatic = trimmed
        }

        lock.lock()
        let eng = engine
        lock.unlock()

        if let eng {
            guard eng.setDevicePolicy(mac: normMAC, allowed: allowed, staticIP: validatedStatic, now: now) else {
                return (false, "MAC 地址或静态 IP 格式无效")
            }
            scheduleSaveLeases()
            return (true, nil)
        }

        // DHCP 未运行时也允许预先持久化设备白名单/静态 IP（串行化到 persistQueue，避免竞态）
        persistQueue.sync {
            var state = Self.loadPersistedState()
            var rec = state.devices[normMAC] ?? PersistedDHCPState.DeviceRecord(
                mac: normMAC,
                ip: validatedStatic ?? "",
                hostname: "",
                expiresAt: 0,
                staticIP: validatedStatic,
                allowed: allowed,
                whitelisted: allowed,
                blacklisted: !allowed,
                lastSeen: now
            )
            rec.allowed = allowed
            rec.whitelisted = allowed
            rec.blacklisted = !allowed
            rec.staticIP = validatedStatic
            if let validatedStatic {
                rec.ip = validatedStatic
            }
            state.devices[normMAC] = rec
            Self.writePersistedState(state)
        }
        return (true, nil)
    }

    func triggerRescan(gatewayNet: GatewayController.ActiveNetwork?) {
        discovery?.rescan()
        lock.lock()
        if isScanning {
            lock.unlock()
            return
        }
        isScanning = true
        let candidateIface = activeInterface.isEmpty ? config.interfaceName : activeInterface
        lock.unlock()

        scanQueue.async { [weak self] in
            guard let self else { return }
            defer {
                self.lock.lock()
                self.isScanning = false
                self.lock.unlock()
            }

            let interfaces = GatewayController.listPhysicalInterfaces()
            let targetName = !candidateIface.isEmpty
                ? candidateIface
                : (gatewayNet?.interfaceName ?? interfaces.first(where: \.isPrimary)?.name ?? interfaces.first?.name ?? "")
            guard let iface = interfaces.first(where: { $0.name == targetName }),
                  let macBytes = RawFrameCodec.parseMAC(iface.macAddress),
                  let senderIP = GatewayRuleBuilder.parseIPv4(iface.ipAddress)?.s_addr,
                  let maskNet = GatewayRuleBuilder.parseIPv4(iface.subnetMask)?.s_addr else {
                return
            }

            let swept = BPFDevice.arpSweep(
                interfaceName: iface.name,
                senderMAC: macBytes,
                senderIP: senderIP,
                subnetMask: maskNet
            )
            let now = Date().timeIntervalSince1970
            self.lock.lock()
            self.sweptNeighbors = swept.map { ($0.ip, $0.mac, now) }
            self.lock.unlock()

            for item in swept.prefix(64) {
                self.discovery?.probeDeviceIfNeeded(
                    ip: item.ip,
                    needsHostname: true,
                    needsModel: true,
                    force: true
                )
            }
        }
    }

    func leasesPayload() -> DHCPLeasesPayload {
        let now = Date().timeIntervalSince1970
        lock.lock()
        let run = isRunning
        let cfg = config
        var iface = activeInterface.isEmpty ? cfg.interfaceName : activeInterface
        let conflict = conflictDetected
        let conflictIP = conflictServerIP
        let err = lastError
        let eng = engine
        let sIPNet = serverIPNet
        let freshSwept = sweptNeighbors.filter { now - $0.seenAt < 600 }
        lock.unlock()

        if iface.isEmpty {
            iface = GatewayController.listPhysicalInterfaces().first(where: \.isPrimary)?.name ?? ""
        }

        var leases: [DHCPLeaseInfo]
        var discovered: [DHCPLeaseInfo]
        if let eng {
            (leases, discovered) = eng.snapshotLeases(now: now)
        } else {
            let persisted = persistQueue.sync { Self.loadPersistedState() }
            let dummyEngine = DHCPLeaseEngine(
                settings: DHCPServerSettings(
                    mode: cfg.mode,
                    serverIP: sIPNet,
                    subnetMask: 0,
                    routerIP: 0,
                    dnsIP: 0,
                    poolStartHost: 0,
                    poolEndHost: 0,
                    leaseSeconds: 1800
                ),
                initialState: persisted
            )
            (leases, discovered) = dummyEngine.snapshotLeases(now: now)
        }

        // 合并当前物理网卡 ARP 邻居表与主动 ARP 扫描结果，并建立 MAC -> IP 映射回填缺失 IP
        var arpByMAC: [String: String] = [:]
        for item in freshSwept {
            arpByMAC[item.mac.lowercased()] = item.ip
        }

        let routerIP = GatewayController.readPhysicalRouterIP(forInterface: iface.isEmpty ? nil : iface)
        if !iface.isEmpty, GatewayRuleBuilder.isValidPhysicalInterfaceName(iface) {
            let ifaceInfo = GatewayController.listPhysicalInterfaces().first(where: { $0.name == iface })
            let effectiveServerIPNet = sIPNet != 0 ? sIPNet : (ifaceInfo.flatMap { GatewayRuleBuilder.parseIPv4($0.ipAddress)?.s_addr } ?? 0)
            let selfIPStr = effectiveServerIPNet != 0
                ? GatewayRuleBuilder.formatIPv4(in_addr(s_addr: effectiveServerIPNet))
                : (ifaceInfo?.ipAddress ?? "")
            let subnetMask = ifaceInfo.flatMap { GatewayRuleBuilder.parseIPv4($0.subnetMask)?.s_addr } ?? 0
            let arpNeighbors = Self.readARPNeighbors(
                interfaceName: iface,
                serverIPNet: effectiveServerIPNet,
                subnetMaskNet: subnetMask,
                excludeIP: selfIPStr
            )
            for neighbor in arpNeighbors {
                arpByMAC[neighbor.mac.lowercased()] = neighbor.ip
            }

            let knownMACs = Set((leases + discovered).map { $0.mac.lowercased() })
            var appendedMACs = Set<String>()
            for (mac, ip) in arpByMAC where !knownMACs.contains(mac) && appendedMACs.insert(mac).inserted {
                discovered.append(DHCPLeaseInfo(
                    mac: mac,
                    ip: ip,
                    hostname: "",
                    expiresAt: 0,
                    staticBound: false,
                    staticIP: nil,
                    allowed: cfg.mode != .whitelist,
                    lastSeen: now,
                    online: true,
                    vendor: DeviceFingerprinter.vendorForMAC(mac),
                    isPrivateMAC: DeviceFingerprinter.isPrivateMAC(mac)
                ))
            }
        }

        func enrich(_ item: DHCPLeaseInfo) -> DHCPLeaseInfo {
            let normMAC = item.mac.lowercased()
            let resolvedIP = item.ip.isEmpty ? (arpByMAC[normMAC] ?? "") : item.ip
            let mdns = discovery?.lookup(ip: resolvedIP, mac: normMAC)

            let cleanItemHost = item.hostname.contains("\u{FFFD}") ? "" : item.hostname
            let cleanMDNSHost = (mdns?.name?.contains("\u{FFFD}") == false) ? mdns?.name : nil
            let resolvedHostname: String = {
                if let m = cleanMDNSHost, !m.isEmpty {
                    if cleanItemHost.isEmpty || LANDeviceDiscoveryService.nameRichness(m) > LANDeviceDiscoveryService.nameRichness(cleanItemHost) {
                        return m
                    }
                }
                return cleanItemHost
            }()

            var resolvedModel = item.model ?? mdns?.model
            if (resolvedModel?.isEmpty ?? true), !resolvedHostname.isEmpty {
                resolvedModel = DeviceFingerprinter.modelHintFromHostname(resolvedHostname)
            }

            if !resolvedIP.isEmpty {
                discovery?.probeDeviceIfNeeded(
                    ip: resolvedIP,
                    needsHostname: resolvedHostname.isEmpty,
                    needsModel: resolvedModel == nil
                )
            }

            var resolvedOS = item.osHint
            if mdns?.osHint == "iOS" {
                resolvedOS = "iOS"
            } else if resolvedOS == nil {
                resolvedOS = mdns?.osHint
            }
            if !resolvedHostname.isEmpty,
               let hostOS = DeviceFingerprinter.osHintFromDHCP(vendorClass: nil, paramRequestList: [], hostname: resolvedHostname),
               resolvedOS == nil || (resolvedOS == "Apple" && hostOS != "Apple") {
                resolvedOS = hostOS
            }

            let resolvedVendor = item.vendor ?? DeviceFingerprinter.vendorForMAC(normMAC)
            let priv = item.isPrivateMAC ?? DeviceFingerprinter.isPrivateMAC(normMAC)
            let routerFlag = (routerIP != nil && !resolvedIP.isEmpty && resolvedIP == routerIP)
            let resolvedOnline = (arpByMAC[normMAC] != nil) || item.online
            return DHCPLeaseInfo(
                mac: item.mac,
                ip: resolvedIP,
                hostname: resolvedHostname,
                expiresAt: item.expiresAt,
                staticBound: item.staticBound,
                staticIP: item.staticIP,
                allowed: item.allowed,
                lastSeen: item.lastSeen,
                online: resolvedOnline,
                model: resolvedModel,
                vendor: resolvedVendor,
                osHint: resolvedOS,
                isPrivateMAC: priv,
                isRouter: routerFlag
            )
        }

        leases = leases.map(enrich)
        // 仅保留接管设备/静态绑定设备与当前在线的局域网设备，避免临时连入过的设备变成长期僵尸记录
        discovered = discovered.map(enrich).filter { $0.allowed || $0.staticBound || $0.online }

        return DHCPLeasesPayload(
            running: run,
            mode: cfg.mode,
            interfaceName: iface,
            poolStart: cfg.poolStart,
            poolEnd: cfg.poolEnd,
            leaseSeconds: cfg.leaseSeconds,
            minLeaseSeconds: cfg.minLeaseSeconds,
            maxLeaseSeconds: cfg.maxLeaseSeconds,
            oneLeasePerClient: cfg.oneLeasePerClient,
            pingCheck: cfg.pingCheck,
            conflictDetected: conflict,
            conflictServerIP: conflictIP,
            leases: leases,
            discoveredDevices: discovered,
            lastError: err
        )
    }

    private static func readARPNeighbors(
        interfaceName: String,
        serverIPNet: UInt32,
        subnetMaskNet: UInt32,
        excludeIP: String
    ) -> [(ip: String, mac: String)] {
        var pipefd: [Int32] = [0, 0]
        guard pipe(&pipefd) == 0 else { return [] }
        _ = fcntl(pipefd[0], F_SETFD, FD_CLOEXEC)
        _ = fcntl(pipefd[1], F_SETFD, FD_CLOEXEC)

        var actions: posix_spawn_file_actions_t?
        posix_spawn_file_actions_init(&actions)
        posix_spawn_file_actions_adddup2(&actions, pipefd[1], STDOUT_FILENO)
        posix_spawn_file_actions_addclose(&actions, pipefd[0])
        posix_spawn_file_actions_addclose(&actions, pipefd[1])

        let cArgs = ["/usr/sbin/arp", "-an", "-i", interfaceName].map { strdup($0) }
        var argv: [UnsafeMutablePointer<CChar>?] = cArgs + [nil]
        defer {
            posix_spawn_file_actions_destroy(&actions)
            for ptr in cArgs { free(ptr) }
        }

        var child: pid_t = -1
        let rc = posix_spawn(&child, "/usr/sbin/arp", &actions, nil, &argv, environ)
        close(pipefd[1])
        guard rc == 0, child > 0 else {
            close(pipefd[0])
            return []
        }

        var outData = Data()
        var buf = [UInt8](repeating: 0, count: 4096)
        while true {
            let n = read(pipefd[0], &buf, buf.count)
            if n < 0 {
                if errno == EINTR { continue }
                break
            }
            if n == 0 { break }
            outData.append(contentsOf: buf[0..<n])
        }
        close(pipefd[0])
        while waitpid(child, nil, 0) < 0 && errno == EINTR {}

        let text = String(decoding: outData, as: UTF8.self)
        var results: [(ip: String, mac: String)] = []
        var seenMAC = Set<String>()
        let serverNetHost = (serverIPNet != 0 && subnetMaskNet != 0)
            ? (UInt32(bigEndian: serverIPNet) & UInt32(bigEndian: subnetMaskNet))
            : 0
        let maskHost = UInt32(bigEndian: subnetMaskNet)

        for line in text.components(separatedBy: .newlines) {
            // 格式：? (192.168.77.5) at 7a:66:49:4d:b0:b on en0 ifscope [ethernet]
            guard let lparen = line.firstIndex(of: "("),
                  let rparen = line.firstIndex(of: ")"),
                  lparen < rparen,
                  let atRange = line.range(of: " at ") else { continue }
            let ipStr = String(line[line.index(after: lparen)..<rparen])
            guard ipStr != excludeIP,
                  !ipStr.hasPrefix("169.254."),
                  !ipStr.hasPrefix("224."),
                  !ipStr.hasPrefix("255."),
                  let ipAddr = GatewayRuleBuilder.parseIPv4(ipStr) else { continue }

            let ipHost = UInt32(bigEndian: ipAddr.s_addr)
            if (ipHost & 0xF000_0000) == 0xE000_0000 { continue } // 过滤全部 224.0.0.0/4 组播地址
            if serverNetHost != 0 && maskHost != 0 {
                let bcastHost = serverNetHost | ~maskHost
                if (ipHost & maskHost) != serverNetHost || ipHost == serverNetHost || ipHost == bcastHost {
                    continue
                }
            }

            let afterAt = line[atRange.upperBound...]
            guard let rawMAC = afterAt.split(separator: " ").first.map(String.init),
                  rawMAC != "(incomplete)" else { continue }
            let parts = rawMAC.split(separator: ":")
            guard parts.count == 6 else { continue }
            var padded: [String] = []
            var rawBytes: [UInt8] = []
            var valid = true
            for p in parts {
                guard let byte = UInt8(p, radix: 16) else { valid = false; break }
                rawBytes.append(byte)
                padded.append(String(format: "%02x", byte))
            }
            guard valid, DHCPLeaseEngine.isValidClientMAC(rawBytes) else { continue }
            let normMAC = padded.joined(separator: ":")
            if seenMAC.insert(normMAC).inserted {
                results.append((ip: ipStr, mac: normMAC))
            }
        }
        return results
    }

    private func startOrRefreshLocked(
        config cfg: DHCPConfigPayload,
        gatewayNet: GatewayController.ActiveNetwork?
    ) -> (Bool, String?) {
        let interfaces = GatewayController.listPhysicalInterfaces()
        let targetName = !cfg.interfaceName.isEmpty
            ? cfg.interfaceName
            : (gatewayNet?.interfaceName ?? interfaces.first(where: \.isPrimary)?.name ?? "")

        guard GatewayRuleBuilder.isValidPhysicalInterfaceName(targetName),
              flame_if_is_physical_eligible(targetName),
              let iface = interfaces.first(where: { $0.name == targetName }) else {
            let msg = "DHCP 找不到可用的物理网卡 \(targetName)"
            setError(msg)
            return (false, msg)
        }
        guard let macBytes = RawFrameCodec.parseMAC(iface.macAddress),
              let serverAddr = GatewayRuleBuilder.parseIPv4(iface.ipAddress),
              let maskAddr = GatewayRuleBuilder.parseIPv4(iface.subnetMask) else {
            let msg = "无法获取网卡 \(iface.name) 的 MAC/IP/掩码"
            setError(msg)
            return (false, msg)
        }

        let serverHost = UInt32(bigEndian: serverAddr.s_addr)
        let maskHost = UInt32(bigEndian: maskAddr.s_addr)
        let netHost = serverHost & maskHost
        let bcastHost = netHost | ~maskHost

        // 默认地址池：/24 及以上网段优先落在高位段（.201–.250），尽量错开常见主路由默认池（.2–.200 / .100–.199）；
        // 小网段（如 /26../30）则自适应避开网络/网关/广播地址。
        let usableCount = bcastHost > netHost + 2 ? (bcastHost - netHost - 2) : 0
        let defaultStart: UInt32
        let defaultEnd: UInt32
        if usableCount >= 220 {
            defaultStart = min(bcastHost - 2, netHost &+ 201)
            defaultEnd = min(bcastHost - 1, netHost &+ 250)
        } else if usableCount > 60 {
            defaultStart = min(bcastHost - 2, netHost &+ (usableCount - 48))
            defaultEnd = bcastHost - 1
        } else {
            defaultStart = min(bcastHost - 1, netHost &+ 2)
            defaultEnd = bcastHost > 1 ? bcastHost - 1 : netHost
        }
        let poolStartHost = GatewayRuleBuilder.parseIPv4(cfg.poolStart).map { UInt32(bigEndian: $0.s_addr) } ?? defaultStart
        let poolEndHost = GatewayRuleBuilder.parseIPv4(cfg.poolEnd).map { UInt32(bigEndian: $0.s_addr) } ?? defaultEnd

        guard (poolStartHost & maskHost) == netHost,
              (poolEndHost & maskHost) == netHost,
              poolStartHost <= poolEndHost else {
            let msg = "DHCP 地址池 \(cfg.poolStart)–\(cfg.poolEnd) 不在当前网段 \(iface.subnetCIDR) 内"
            setError(msg)
            return (false, msg)
        }

        let routerNet = cfg.routerIP.flatMap { GatewayRuleBuilder.parseIPv4($0)?.s_addr } ?? serverAddr.s_addr
        let dnsNet = cfg.dnsIP.flatMap { GatewayRuleBuilder.parseIPv4($0)?.s_addr } ?? serverAddr.s_addr
        let minLeaseSecs = max(60, min(86400, cfg.minLeaseSeconds ?? 300))
        let maxLeaseSecs = max(minLeaseSecs, min(604800, cfg.maxLeaseSeconds ?? 86400))
        let leaseSecs = max(minLeaseSecs, min(maxLeaseSecs, cfg.leaseSeconds == 0 ? 1800 : cfg.leaseSeconds))
        let oneLease = cfg.oneLeasePerClient ?? true
        let pingChk = cfg.pingCheck ?? true

        let settings = DHCPServerSettings(
            mode: cfg.mode,
            serverIP: serverAddr.s_addr,
            subnetMask: maskAddr.s_addr,
            routerIP: routerNet,
            dnsIP: dnsNet,
            poolStartHost: poolStartHost,
            poolEndHost: poolEndHost,
            leaseSeconds: leaseSecs,
            minLeaseSeconds: minLeaseSecs,
            maxLeaseSeconds: maxLeaseSecs,
            oneLeasePerClient: oneLease,
            pingCheck: pingChk
        )

        // 启动前主动探测局域网是否已存在其他 DHCP 服务器（全局模式向 UI 告警）
        let detectedOther = BPFDevice.probeExistingDHCPServer(interfaceName: iface.name, srcMAC: macBytes, timeoutMs: 500)

        lock.lock()
        let prevEngine = engine
        let pausedNow = pausedForWatchdog
        lock.unlock()

        let persisted = prevEngine?.exportPersistedState() ?? persistQueue.sync { Self.loadPersistedState() }
        let leaseEngine = DHCPLeaseEngine(settings: settings, initialState: persisted)
        leaseEngine.setPaused(pausedNow)
        // 避免在 DHCPDISCOVER 热路径同步阻塞 120ms 发 ARP 探测导致抢答永远输给主路由（主路由 1–3ms 即回包）；
        // 改用内存 ARP 邻居快照（0ms）做冲突规避，将 DHCPOFFER 延迟压到 1ms 内。
        let initialNeighbors = Self.readARPNeighbors(
            interfaceName: iface.name,
            serverIPNet: serverAddr.s_addr,
            subnetMaskNet: maskAddr.s_addr,
            excludeIP: iface.ipAddress
        )
        let arpOccupiedIPs = Set(initialNeighbors.compactMap { GatewayRuleBuilder.parseIPv4($0.ip)?.s_addr })
        leaseEngine.arpConflictChecker = { [weak self] targetNetIP in
            if arpOccupiedIPs.contains(targetNetIP) { return true }
            guard let self else { return false }
            let targetStr = GatewayRuleBuilder.formatIPv4(in_addr(s_addr: targetNetIP))
            self.lock.lock()
            let hit = self.sweptNeighbors.contains(where: { $0.ip == targetStr })
            self.lock.unlock()
            return hit
        }

        // 直接在 BPF 专属串行 readQueue 回调中即时响应，消除额外队列切换延迟
        let opened = bpf.open(interfaceName: iface.name) { [weak self] rawFrame in
            self?.handleInboundFrame(rawFrame)
        }
        guard opened else {
            lock.lock()
            self.isRunning = false
            self.lastError = "打开 /dev/bpf* 绑定网卡 \(iface.name) 失败"
            lock.unlock()
            return (false, "打开 /dev/bpf* 绑定网卡 \(iface.name) 失败")
        }

        let effectiveStartStr = GatewayRuleBuilder.formatIPv4(in_addr(s_addr: poolStartHost.bigEndian))
        let effectiveEndStr = GatewayRuleBuilder.formatIPv4(in_addr(s_addr: poolEndHost.bigEndian))

        lock.lock()
        self.engine = leaseEngine
        self.isRunning = true
        self.activeInterface = iface.name
        self.serverMAC = macBytes
        self.serverIPNet = serverAddr.s_addr
        self.conflictDetected = (detectedOther != nil)
        self.conflictServerIP = detectedOther
        self.lastError = nil
        var committedConfig = cfg
        committedConfig.interfaceName = iface.name
        committedConfig.poolStart = effectiveStartStr
        committedConfig.poolEnd = effectiveEndStr
        committedConfig.leaseSeconds = leaseSecs
        committedConfig.minLeaseSeconds = minLeaseSecs
        committedConfig.maxLeaseSeconds = maxLeaseSecs
        committedConfig.oneLeasePerClient = oneLease
        committedConfig.pingCheck = pingChk
        self.config = committedConfig
        lock.unlock()

        scheduleSaveLeases()
        return (true, nil)
    }

    private static let helperLogPath = "/tmp/flame-helper.log"
    nonisolated(unsafe) private static let logDateFormatter = ISO8601DateFormatter()

    private static func appendLogLocked(_ line: String) {
        let ts = logDateFormatter.string(from: Date())
        let full = "\(ts) [dhcp] \(line)\n"
        guard let data = full.data(using: .utf8) else { return }
        if let attrs = try? FileManager.default.attributesOfItem(atPath: helperLogPath),
           let size = attrs[.size] as? UInt64, size > 512 * 1024 {
            try? Data().write(to: URL(fileURLWithPath: helperLogPath), options: .atomic)
        }
        if FileManager.default.fileExists(atPath: helperLogPath),
           let fh = FileHandle(forWritingAtPath: helperLogPath) {
            defer { try? fh.close() }
            _ = try? fh.seekToEnd()
            try? fh.write(contentsOf: data)
        } else {
            try? data.write(to: URL(fileURLWithPath: helperLogPath), options: .atomic)
            chmod(helperLogPath, 0o644)
        }
    }

    private func handleInboundFrame(_ frame: Data) {
        guard let udp = RawFrameCodec.parseEthernetIPv4UDPFrame(frame),
              udp.dstPort == 67,
              let msg = DHCPMessage.decode(udp.payload) else {
            return
        }

        lock.lock()
        let eng = engine
        let sMAC = serverMAC
        let sIP = serverIPNet
        lock.unlock()
        guard let eng, sMAC.count == 6 else { return }

        let now = Date().timeIntervalSince1970
        let (action, dirty) = eng.handleMessageWithDirtyFlag(msg, now: now)

        // 热路径优先：先立刻通过 BPF 发出 OFFER / ACK / NAK，再异步写日志与持久化租约，
        // 避免同步磁盘 I/O 拖慢数毫秒导致双 DHCP 共存时抢输主路由。
        if let action {
            let payload = action.reply.encode()
            let dstMAC = action.broadcast ? RawFrameCodec.broadcastMAC : action.reply.chaddr
            let dstIP: UInt32 = action.broadcast
                ? 0xFFFF_FFFF
                : (action.reply.yiaddr != 0 ? action.reply.yiaddr : (msg.ciaddr != 0 ? msg.ciaddr : 0xFFFF_FFFF))

            if let outFrame = RawFrameCodec.buildEthernetIPv4UDPFrame(
                srcMAC: sMAC,
                dstMAC: dstMAC,
                srcIP: sIP,
                dstIP: dstIP,
                srcPort: 67,
                dstPort: 68,
                payload: payload
            ) {
                bpf.sendFrame(outFrame)
            }
        }

        if dirty {
            scheduleSaveLeases()
        }

        logQueue.async {
            let macStr = RawFrameCodec.formatMAC(msg.chaddr)
            let reqIPStr = msg.requestedIP.map { GatewayRuleBuilder.formatIPv4(in_addr(s_addr: $0)) } ?? "-"
            let ciStr = msg.ciaddr != 0 ? GatewayRuleBuilder.formatIPv4(in_addr(s_addr: msg.ciaddr)) : "-"
            let sidStr = msg.serverIdentifier.map { GatewayRuleBuilder.formatIPv4(in_addr(s_addr: $0)) } ?? "-"
            let rxType = msg.messageType.map { String(describing: $0) } ?? "?"
            if let action {
                let yiStr = action.reply.yiaddr != 0 ? GatewayRuleBuilder.formatIPv4(in_addr(s_addr: action.reply.yiaddr)) : "-"
                let txType = action.reply.messageType.map { String(describing: $0) } ?? "?"
                Self.appendLogLocked("RX \(rxType) mac=\(macStr) host=\(msg.hostname ?? "-") ci=\(ciStr) req=\(reqIPStr) sid=\(sidStr) -> TX \(txType) yi=\(yiStr) bcast=\(action.broadcast)")
            } else {
                Self.appendLogLocked("RX \(rxType) mac=\(macStr) host=\(msg.hostname ?? "-") ci=\(ciStr) req=\(reqIPStr) sid=\(sidStr) -> ignored")
            }
        }
    }

    private func setError(_ msg: String) {
        lock.lock()
        lastError = msg
        lock.unlock()
    }

    private func scheduleSaveLeases() {
        persistQueue.async { [weak self] in
            guard let self, self.persistTimer == nil else { return }
            let timer = DispatchSource.makeTimerSource(queue: self.persistQueue)
            timer.schedule(deadline: .now() + .seconds(2))
            timer.setEventHandler { [weak self] in
                guard let self else { return }
                self.persistTimer?.cancel()
                self.persistTimer = nil
                self.lock.lock()
                let state = self.engine?.exportPersistedState()
                self.lock.unlock()
                if let state {
                    Self.writePersistedState(state)
                }
            }
            timer.resume()
            self.persistTimer = timer
        }
    }

    private static func loadPersistedState() -> PersistedDHCPState {
        let url = URL(fileURLWithPath: leasesFilePath)
        guard let data = try? Data(contentsOf: url),
              let state = try? JSONDecoder().decode(PersistedDHCPState.self, from: data) else {
            return PersistedDHCPState()
        }
        return state
    }

    private static func writePersistedState(_ state: PersistedDHCPState) {
        let now = Date().timeIntervalSince1970
        let prunedDevices = state.devices.filter { _, rec in
            rec.whitelisted == true
                || rec.blacklisted == true
                || rec.staticIP != nil
                || rec.expiresAt > now
                || (now - rec.lastSeen) < 600
        }
        let prunedState = PersistedDHCPState(devices: prunedDevices)
        let url = URL(fileURLWithPath: leasesFilePath)
        let dir = url.deletingLastPathComponent()
        try? FileManager.default.createDirectory(
            at: dir,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o755]
        )
        let enc = JSONEncoder()
        enc.outputFormatting = [.prettyPrinted, .sortedKeys]
        if let data = try? enc.encode(prunedState) {
            try? data.write(to: url, options: .atomic)
            try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: leasesFilePath)
        }
    }
}
#endif
