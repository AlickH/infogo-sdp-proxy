import Foundation

/// 原生 WireGuard 设备注册表与 UAPI 解析器（替代 `tsbridge/wgbridge.go` 的句柄表与 `IpcSet`）。
///
/// 统一管理所有 `WGEngine` 实例（handle 0 = 默认实例，>=1 为多节点实例）以及
/// 附挂在同设备上的 `WGNetstack`（供 `WGStreamDialer` 流式拨号）。
final class WGDeviceRegistry: @unchecked Sendable {
    static let shared = WGDeviceRegistry()

    private final class Entry {
        let device: NativeWGDevice
        var netstack: WGNetstack?
        /// 返回 true 表示已消费（探测回包等）；false 时继续交给 netstack。
        var outboundHandler: ((Data) -> Bool)?

        init(device: NativeWGDevice) {
            self.device = device
        }
    }

    private let lock = NSLock()
    private var entries: [Int32: Entry] = [:]
    private var nextHandle: Int32 = 1

    private init() {}

    func allocateHandle() -> Int32 {
        lock.lock()
        defer { lock.unlock() }
        let h = nextHandle
        nextHandle += 1
        return h
    }

    /// 用 UAPI 字符串启动指定句柄的原生 WireGuard 设备。
    /// `onOutbound` 先于 netstack 被询问，返回 true 表示已消费该包
    /// （如延迟探测回包配对）；其余包交给 netstack 终结，未命中的直接丢弃。
    func start(handle: Int32, uapi: String, mtu: Int = 0, onOutbound: @escaping (Data) -> Bool) throws {
        let parsed = try parseUAPI(uapi)
        let device = try NativeWGDevice(
            privateKeyBytes: parsed.privateKey,
            transport: WGUDPTransport(listenPort: parsed.listenPort),
            amneziaConfig: parsed.amnezia.isEnabled ? parsed.amnezia : nil,
            globalReserved: parsed.reserved,
            mtu: mtu
        )
        for p in parsed.peers {
            device.upsertPeer(
                publicKey: p.publicKey,
                presharedKey: p.presharedKey,
                endpoint: p.endpoint,
                allowedIPs: p.allowedIPs,
                persistentKeepalive: TimeInterval(p.keepalive),
                reserved: p.reserved
            )
        }

        let entry = Entry(device: device)
        entry.outboundHandler = onOutbound

        lock.lock()
        let old = entries.removeValue(forKey: handle)
        entries[handle] = entry
        lock.unlock()

        old?.netstack?.stop()
        old?.device.stop()

        try device.start { [weak entry] packet in
            guard let entry else { return }
            if entry.outboundHandler?(packet) == true {
                return
            }
            if let ns = entry.netstack, ns.handleInboundIPPacket(packet) {
                return
            }
            // 四层模式：未被协议栈终结的明文包不写回 utun（虚拟 IP 无接口地址）。
        }
    }

    func stop(handle: Int32) {
        lock.lock()
        let old = entries.removeValue(forKey: handle)
        lock.unlock()
        old?.netstack?.stop()
        old?.device.stop()
    }

    func deliver(handle: Int32, packet: Data) {
        lock.lock()
        let dev = entries[handle]?.device
        lock.unlock()
        dev?.deliverInboundIPPacket(packet)
    }

    func deliverBatch(handle: Int32, packets: [Data]) {
        lock.lock()
        let dev = entries[handle]?.device
        lock.unlock()
        guard let dev else { return }
        for p in packets {
            dev.deliverInboundIPPacket(p)
        }
    }

    func statusUAPI(handle: Int32) -> String {
        lock.lock()
        let dev = entries[handle]?.device
        lock.unlock()
        return dev?.statusUAPI() ?? ""
    }

    func metrics(handle: Int32) -> (decrypted: UInt64, droppedInbound: UInt64) {
        lock.lock()
        let dev = entries[handle]?.device
        lock.unlock()
        return dev?.metrics() ?? (0, 0)
    }

    /// 初始化或复用指定设备的共享协议栈（供流式拨号器使用）。
    /// 地址、DNS、MTU 或 `allowInbound` 与现存栈不一致时停用旧栈并新建。
    func ensureNetstack(handle: Int32, localAddress: String, dnsServers: [String],
                        mtu: Int, allowInbound: Bool = false) throws -> TunnelNetstack {
        lock.lock()
        guard let entry = entries[handle] else {
            lock.unlock()
            throw WGError.invalidConfig("WireGuard 设备 \(handle) 未启动")
        }
        if let existing = entry.netstack,
           existing.localIPv4String == localAddress,
           existing.dnsServers == dnsServers.compactMap(TunnelNetstack.parseIPv4),
           existing.mtu == max(576, min(mtu, 9000)),
           existing.allowInbound == allowInbound {
            lock.unlock()
            return existing
        }
        let old = entry.netstack
        entry.netstack = nil
        let dev = entry.device
        guard let ns = TunnelNetstack(localAddress: localAddress, dnsServers: dnsServers,
                                      mtu: mtu, allowInbound: allowInbound,
                                      sendIPPacket: { pkt in
            dev.deliverInboundIPPacket(pkt)
        }) else {
            lock.unlock()
            old?.stop()
            throw WGError.invalidConfig("WireGuard netstack 本地地址非法: \(localAddress)")
        }
        entry.netstack = ns
        lock.unlock()
        old?.stop()
        return ns
    }

    // MARK: - UAPI 解析

    private struct ParsedPeer {
        var publicKey: Data
        var presharedKey: Data = WGCrypto.zeroKey
        var endpoint: WGEndpoint?
        var allowedIPs: [String] = []
        var keepalive: Int = 0
        var reserved: (UInt8, UInt8, UInt8)?
    }

    private struct ParsedUAPI {
        var privateKey = Data()
        var listenPort: UInt16 = 0
        var reserved: (UInt8, UInt8, UInt8)?
        var amnezia = WGAmneziaConfig()
        var peers: [ParsedPeer] = []
    }

    private func parseUAPI(_ uapi: String) throws -> ParsedUAPI {
        var out = ParsedUAPI()
        var currentPeer: ParsedPeer? = nil

        func flushPeer() {
            if let p = currentPeer {
                out.peers.append(p)
                currentPeer = nil
            }
        }

        for rawLine in uapi.split(separator: "\n", omittingEmptySubsequences: false) {
            let line = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            if line.isEmpty { break }
            guard let eq = line.firstIndex(of: "=") else { continue }
            let key = String(line[..<eq])
            let val = String(line[line.index(after: eq)...])

            if key == "public_key" {
                flushPeer()
                guard let pk = WGCrypto.data(fromHex: val), pk.count == 32 else {
                    throw WGError.invalidKey("UAPI public_key 非法")
                }
                currentPeer = ParsedPeer(publicKey: pk)
                continue
            }

            if currentPeer != nil {
                switch key {
                case "preshared_key":
                    guard let psk = WGCrypto.data(fromHex: val), psk.count == 32 else {
                        throw WGError.invalidKey("UAPI preshared_key 非法")
                    }
                    currentPeer?.presharedKey = psk
                case "endpoint":
                    currentPeer?.endpoint = WGEndpoint.parse(val)
                case "allowed_ip":
                    currentPeer?.allowedIPs.append(val)
                case "persistent_keepalive_interval":
                    currentPeer?.keepalive = Int(val) ?? 0
                case "reserved":
                    currentPeer?.reserved = Self.parseReserved(val)
                default:
                    break
                }
            } else {
                switch key {
                case "private_key":
                    guard let sk = WGCrypto.data(fromHex: val), sk.count == 32 else {
                        throw WGError.invalidKey("UAPI private_key 非法")
                    }
                    out.privateKey = sk
                case "listen_port":
                    out.listenPort = UInt16(val) ?? 0
                case "reserved":
                    out.reserved = Self.parseReserved(val)
                case "jc": out.amnezia.jc = Int(val) ?? 0
                case "jmin": out.amnezia.jmin = Int(val) ?? 0
                case "jmax": out.amnezia.jmax = Int(val) ?? 0
                case "s1": out.amnezia.s1 = Int(val) ?? 0
                case "s2": out.amnezia.s2 = Int(val) ?? 0
                case "s3": out.amnezia.s3 = Int(val) ?? 0
                case "s4": out.amnezia.s4 = Int(val) ?? 0
                case "h1": if let r = WGAmneziaConfig.UInt32Range(string: val) { out.amnezia.h1 = r }
                case "h2": if let r = WGAmneziaConfig.UInt32Range(string: val) { out.amnezia.h2 = r }
                case "h3": if let r = WGAmneziaConfig.UInt32Range(string: val) { out.amnezia.h3 = r }
                case "h4": if let r = WGAmneziaConfig.UInt32Range(string: val) { out.amnezia.h4 = r }
                case "i1", "i2", "i3", "i4", "i5":
                    out.amnezia.iPackets.append(val)
                case "header_protection_key":
                    if let k = WGCrypto.data(fromHex: val), k.count == 32 {
                        out.amnezia.headerProtectionKey = k
                    }
                case "content_padding_addition":
                    out.amnezia.contentPaddingAddition = WGAmneziaConfig.UInt32Range(string: val)
                case "random_trailers":
                    out.amnezia.randomTrailers = (val == "true" || val == "1")
                case "disable_cookies":
                    out.amnezia.disableCookies = (val == "true" || val == "1")
                case "rekey_after_time":
                    out.amnezia.rekeyAfterTime = WGAmneziaConfig.UInt32Range(string: val)
                case "rekey_timeout":
                    out.amnezia.rekeyTimeout = WGAmneziaConfig.UInt32Range(string: val)
                case "reject_after_time":
                    out.amnezia.rejectAfterTime = WGAmneziaConfig.UInt32Range(string: val)
                case "keepalive_timeout":
                    out.amnezia.keepaliveTimeout = WGAmneziaConfig.UInt32Range(string: val)
                case "max_handshake_attempts":
                    out.amnezia.maxHandshakeAttempts = WGAmneziaConfig.UInt32Range(string: val)
                default:
                    break
                }
            }
        }
        flushPeer()
        guard out.privateKey.count == 32 else {
            throw WGError.invalidKey("UAPI 缺少 private_key")
        }
        return out
    }

    private static func parseReserved(_ raw: String) -> (UInt8, UInt8, UInt8)? {
        let parts = raw.split(whereSeparator: { $0 == "," || $0 == " " })
        guard parts.count == 3,
              let a = UInt8(parts[0]), let b = UInt8(parts[1]), let c = UInt8(parts[2]) else {
            return nil
        }
        return (a, b, c)
    }
}
