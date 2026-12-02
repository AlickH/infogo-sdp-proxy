import Foundation

/// ZeroTier VL1/VL2 原生节点引擎（对齐 `zerotier-go/node.go`）。
///
/// 负责：
/// - Planet / Moon 根服务器连接与 `HELLO` / `OK` / `WHOIS` / `ECHO` / `RENDEZVOUS` 信令
/// - `NETWORK_CONFIG_REQUEST` / `NETWORK_CONFIG` 分片重组与配置应用
/// - `FRAME` / `EXT_FRAME` / `MULTICAST_FRAME` 虚拟以太网帧收发
/// - 配合 `ZTIPLink` 实现零冲突 L2↔L3 透明适配
final class ZTNode: @unchecked Sendable {
    struct PeerState {
        var identity: ZTIdentity
        var sharedKey: Data
        var directEndpoint: WGEndpoint?
        var lastReceive: Date = .distantPast
        var isRoot: Bool = false
    }

    private struct ConfigAssembly {
        var data: Data
        var received: [Bool]
        var count: Int = 0
    }

    let identity: ZTIdentity
    let networkID: UInt64
    let planet: ZTWorld
    private let listenPort: UInt16
    private let lock = NSLock()

    private let udp: WGUDPTransport
    private var peers: [ZTAddress: PeerState] = [:]
    private var rootAddresses: [ZTAddress] = []
    private var config: ZTNetworkConfig?
    private var assemblies: [UInt64: ConfigAssembly] = [:]
    private var ipLink: ZTIPLink?
    private var onIPPacket: ((Data) -> Void)?
    private var onConfigUpdated: ((ZTNetworkConfig) -> Void)?
    private var timer: DispatchSourceTimer?
    private var running = false
    private var lastConfigRequest: Date = .distantPast

    init(identity: ZTIdentity, networkID: UInt64, planet: ZTWorld, listenPort: UInt16 = 0) {
        self.identity = identity
        self.networkID = networkID
        self.planet = planet
        self.listenPort = listenPort
        self.udp = WGUDPTransport(listenPort: listenPort)

        for root in planet.roots {
            if let key = try? identity.agree(with: root.identity) {
                peers[root.identity.address] = PeerState(
                    identity: root.identity,
                    sharedKey: key,
                    directEndpoint: root.endpoints.first,
                    lastReceive: .distantPast,
                    isRoot: true
                )
                rootAddresses.append(root.identity.address)
            }
        }
    }

    deinit { stop() }

    func start(onIPPacket: @escaping (Data) -> Void,
               onConfigUpdated: @escaping (ZTNetworkConfig) -> Void) throws {
        lock.lock()
        self.onIPPacket = onIPPacket
        self.onConfigUpdated = onConfigUpdated
        self.running = true
        let link = ZTIPLink(networkID: networkID, localAddress: identity.address) { [weak self] dstMAC, etherType, payload in
            self?.sendEthernetFrame(dstMAC: dstMAC, etherType: etherType, payload: payload)
        }
        self.ipLink = link
        lock.unlock()

        try udp.start { [weak self] datagram, srcEP in
            self?.handleDatagram(datagram, from: srcEP)
        }

        sendHelloToRoots()
        requestNetworkConfigIfNeeded(force: true)

        let t = DispatchSource.makeTimerSource(queue: DispatchQueue.global(qos: .utility))
        t.schedule(deadline: .now() + 5, repeating: 15)
        t.setEventHandler { [weak self] in
            self?.tick()
        }
        lock.lock(); timer = t; lock.unlock()
        t.resume()
    }

    func stop() {
        lock.lock()
        running = false
        let t = timer; timer = nil
        onIPPacket = nil
        onConfigUpdated = nil
        ipLink = nil
        lock.unlock()
        t?.cancel()
        udp.stop()
    }

    /// 注入本机发往 ZeroTier 网络的裸 IP 包（L3 -> L2 封装发送）。
    func deliverOutboundIPPacket(_ ipPacket: Data) -> Bool {
        lock.lock()
        let link = ipLink
        let alive = running
        lock.unlock()
        guard alive, let link else { return false }
        return link.sendIPPacket(ipPacket)
    }

    /// 生成与 `ZeroTierEngine.swift` 完全兼容的运行时状态 JSON。
    func statusSnapshot() -> [String: Any] {
        lock.lock()
        let cfg = config
        let now = Date()
        let peerList = peers.values.filter { !$0.isRoot || now.timeIntervalSince($0.lastReceive) < 120 }
        let online = peers.values.contains { $0.isRoot && now.timeIntervalSince($0.lastReceive) < 120 }
        lock.unlock()

        let peersArr: [[String: Any]] = peerList.map { p in
            [
                "address": p.identity.address.description,
                "role": p.isRoot ? "PLANET" : "LEAF",
                "direct": p.directEndpoint != nil && now.timeIntervalSince(p.lastReceive) < 60,
            ]
        }
        return [
            "address": identity.address.description,
            "network": String(format: "%016llx", networkID),
            "online": online || cfg != nil,
            "assigned": cfg?.assigned ?? [],
            "routes": cfg?.routes ?? [],
            "mtu": cfg?.mtu ?? 1280,
            "dns": cfg?.dnsServers ?? [],
            "dnsDomain": cfg?.dnsDomain ?? "",
            "peers": peersArr,
        ]
    }

    // MARK: - 定时保活与配置拉取

    private func tick() {
        lock.lock()
        let alive = running
        lock.unlock()
        guard alive else { return }
        sendHelloToRoots()
        requestNetworkConfigIfNeeded(force: false)
    }

    private func sendHelloToRoots() {
        lock.lock()
        let roots = rootAddresses.compactMap { peers[$0] }
        lock.unlock()
        for root in roots {
            if let ep = root.directEndpoint {
                sendHello(to: root, endpoint: ep)
            }
        }
    }

    private func requestNetworkConfigIfNeeded(force: Bool) {
        let controllerAddr = ZTAddress.controller(ofNetworkID: networkID)
        lock.lock()
        let hasConfig = (config != nil)
        let elapsed = Date().timeIntervalSince(lastConfigRequest)
        if !force && hasConfig && elapsed < 120 { lock.unlock(); return }
        lastConfigRequest = Date()
        let ctrlPeer = peers[controllerAddr]
        lock.unlock()

        if let ctrlPeer {
            sendNetworkConfigRequest(to: ctrlPeer)
        } else {
            sendWhois(target: controllerAddr)
        }
    }

    // MARK: - VL1 报文构造与发送

    private func sendHello(to peer: PeerState, endpoint: WGEndpoint) {
        var body = Data()
        body.append(12) // protocol version
        body.append(1); body.append(14); appendBE16(&body, 0) // 1.14.0
        appendBE64(&body, UInt64(Date().timeIntervalSince1970 * 1000))
        identity.appendBinary(to: &body, includePrivate: false)
        ZTWorld.appendInetAddress(endpoint, to: &body)
        appendBE64(&body, planet.id)
        appendBE64(&body, planet.timestamp)

        var pkt = ZTPacket(destination: peer.identity.address, source: identity.address, verb: .hello, payload: body)
        if (try? pkt.armor(sharedKey: peer.sharedKey, encrypt: false)) != nil {
            udp.send(pkt.data, to: endpoint)
        }
    }

    private func sendWhois(target: ZTAddress) {
        lock.lock()
        let roots = rootAddresses.compactMap { peers[$0] }
        lock.unlock()
        for root in roots {
            guard let ep = root.directEndpoint else { continue }
            var pkt = ZTPacket(destination: root.identity.address, source: identity.address,
                               verb: .whois, payload: target.bytes)
            if (try? pkt.armor(sharedKey: root.sharedKey, encrypt: true)) != nil {
                udp.send(pkt.data, to: ep)
            }
        }
    }

    private func sendNetworkConfigRequest(to controller: PeerState) {
        let meta = ZTDictionary.encode([
            ("v", Data("7".utf8)),
            ("vend", Data("1".utf8)),
            ("pv", Data("c".utf8)),
            ("majv", Data("1".utf8)),
            ("minv", Data("e".utf8)),
            ("revv", Data("0".utf8)),
            ("mr", Data("400".utf8)),
            ("o", Data("macos/arm64".utf8)),
        ])
        var body = Data()
        appendBE64(&body, networkID)
        appendBE16(&body, UInt16(meta.count))
        body.append(meta)
        lock.lock()
        let rev = config?.revision ?? 0
        let ts = config?.timestamp ?? 0
        lock.unlock()
        appendBE64(&body, rev)
        appendBE64(&body, ts)

        var pkt = ZTPacket(destination: controller.identity.address, source: identity.address,
                           verb: .networkConfigRequest, payload: body)
        pkt.compressIfSmaller()
        sendPacket(pkt, to: controller)
    }

    private func sendEthernetFrame(dstMAC: Data, etherType: UInt16, payload: Data) {
        guard dstMAC.count == 6 else { return }
        let isBroadcast = dstMAC.allSatisfy { $0 == 0xFF } || (dstMAC[0] & 0x01) != 0

        if isBroadcast {
            var body = Data(capacity: 8 + 1 + 6 + 4 + 2 + payload.count)
            appendBE64(&body, networkID)
            body.append(0) // flags
            body.append(dstMAC)
            body.append(Data(count: 4)) // ADI = 0
            appendBE16(&body, etherType)
            body.append(payload)

            lock.lock()
            let targets = Array(peers.values)
            lock.unlock()
            for p in targets {
                var pkt = ZTPacket(destination: p.identity.address, source: identity.address,
                                   verb: .multicastFrame, payload: body)
                pkt.compressIfSmaller()
                sendPacket(pkt, to: p)
            }
            return
        }

        // 单播：按 zerotier-go/mac.go 公式从虚拟 MAC 还原对端 40-bit 地址
        guard let dstAddr = ZTIPLink.address(fromMAC: dstMAC, networkID: networkID), !dstAddr.isReserved else { return }
        lock.lock()
        let peer = peers[dstAddr]
        lock.unlock()

        guard let peer else {
            sendWhois(target: dstAddr)
            return
        }

        var body = Data(capacity: 8 + 2 + payload.count)
        appendBE64(&body, networkID)
        appendBE16(&body, etherType)
        body.append(payload)

        var pkt = ZTPacket(destination: dstAddr, source: identity.address, verb: .frame, payload: body)
        pkt.compressIfSmaller()
        sendPacket(pkt, to: peer)
    }

    private func sendPacket(_ packet: ZTPacket, to peer: PeerState) {
        var pkt = packet
        guard (try? pkt.armor(sharedKey: peer.sharedKey, encrypt: true)) != nil else { return }
        if let ep = peer.directEndpoint {
            udp.send(pkt.data, to: ep)
            return
        }
        // 无直连路径时经由 Planet 根服务器中继
        lock.lock()
        let relayEP = rootAddresses.compactMap { peers[$0]?.directEndpoint }.first
        lock.unlock()
        if let relayEP {
            udp.send(pkt.data, to: relayEP)
        }
    }

    // MARK: - VL1 入站报文处理

    private func handleDatagram(_ data: Data, from srcEP: WGEndpoint) {
        guard var pkt = ZTPacket(wire: data),
              pkt.destination == identity.address else { return }
        let srcAddr = pkt.source

        // 特殊处理明文 HELLO（可能来自尚未缓存身份的新对端）
        if pkt.cipher == .c25519Poly1305None && pkt.verb == .hello {
            handleCleartextHello(&pkt, from: srcEP)
            return
        }

        lock.lock()
        guard let peer = peers[srcAddr] else {
            lock.unlock()
            sendWhois(target: srcAddr)
            return
        }
        lock.unlock()

        guard (try? pkt.dearmor(sharedKey: peer.sharedKey)) != nil,
              (try? pkt.uncompress()) != nil else { return }

        lock.lock()
        peers[srcAddr]?.lastReceive = Date()
        if pkt.hops == 0 {
            peers[srcAddr]?.directEndpoint = srcEP
        }
        lock.unlock()

        let payload = pkt.payload
        switch pkt.verb {
        case .hello:
            replyOK(inRePacketID: pkt.packetID, inReVerb: .hello, to: peer, endpoint: srcEP)

        case .echo:
            replyOK(inRePacketID: pkt.packetID, inReVerb: .echo, to: peer, endpoint: srcEP)

        case .ok:
            handleOK(payload: payload, from: srcAddr)

        case .networkConfig:
            handleNetworkConfigChunk(payload: payload, packetID: pkt.packetID)

        case .frame:
            guard payload.count >= 10 else { return }
            let nwid = readBE64(payload, 0)
            guard nwid == networkID else { return }
            let etherType = readBE16(payload, 8)
            let ethPayload = Data(payload.dropFirst(10))
            let srcMAC = ZTIPLink.virtualMAC(networkID: nwid, address: srcAddr)
            deliverL2ToIPLink(srcMAC: srcMAC, etherType: etherType, payload: ethPayload)

        case .extFrame:
            guard payload.count >= 23 else { return }
            let nwid = readBE64(payload, 0)
            guard nwid == networkID else { return }
            let srcMAC = Data(payload[15..<21])
            let etherType = readBE16(payload, 21)
            let ethPayload = Data(payload.dropFirst(23))
            deliverL2ToIPLink(srcMAC: srcMAC, etherType: etherType, payload: ethPayload)

        case .multicastFrame:
            guard payload.count >= 21 else { return }
            let nwid = readBE64(payload, 0)
            guard nwid == networkID else { return }
            let etherType = readBE16(payload, 19)
            let ethPayload = Data(payload.dropFirst(21))
            let srcMAC = ZTIPLink.virtualMAC(networkID: nwid, address: srcAddr)
            deliverL2ToIPLink(srcMAC: srcMAC, etherType: etherType, payload: ethPayload)

        default:
            break
        }
    }

    private func handleCleartextHello(_ pkt: inout ZTPacket, from srcEP: WGEndpoint) {
        let body = pkt.payload
        guard body.count >= 13 + 72,
              let (senderID, _) = try? ZTIdentity.parseBinary(body, offset: 13),
              senderID.address == pkt.source,
              let sharedKey = try? identity.agree(with: senderID) else { return }
        guard (try? pkt.dearmor(sharedKey: sharedKey)) != nil else { return }

        lock.lock()
        let isRoot = peers[senderID.address]?.isRoot ?? false
        let updated = PeerState(identity: senderID, sharedKey: sharedKey,
                                directEndpoint: pkt.hops == 0 ? srcEP : peers[senderID.address]?.directEndpoint,
                                lastReceive: Date(), isRoot: isRoot)
        peers[senderID.address] = updated
        lock.unlock()

        replyOK(inRePacketID: pkt.packetID, inReVerb: .hello, to: updated, endpoint: srcEP)
    }

    private func replyOK(inRePacketID: UInt64, inReVerb: ZTVerb, to peer: PeerState, endpoint: WGEndpoint) {
        var body = Data()
        body.append(inReVerb.rawValue)
        appendBE64(&body, inRePacketID)
        if inReVerb == .hello {
            appendBE64(&body, UInt64(Date().timeIntervalSince1970 * 1000))
            body.append(12); body.append(1); body.append(14); appendBE16(&body, 0)
            ZTWorld.appendInetAddress(endpoint, to: &body)
        }
        var pkt = ZTPacket(destination: peer.identity.address, source: identity.address, verb: .ok, payload: body)
        if (try? pkt.armor(sharedKey: peer.sharedKey, encrypt: true)) != nil {
            udp.send(pkt.data, to: endpoint)
        }
    }

    private func handleOK(payload: Data, from srcAddr: ZTAddress) {
        guard payload.count >= 9 else { return }
        let inReVerb = ZTVerb(rawValue: payload[payload.startIndex]) ?? .nop
        let rest = Data(payload.dropFirst(9))
        switch inReVerb {
        case .whois:
            if let (peerID, _) = try? ZTIdentity.parseBinary(rest, offset: 0),
               let sharedKey = try? identity.agree(with: peerID) {
                lock.lock()
                if peers[peerID.address] == nil {
                    peers[peerID.address] = PeerState(identity: peerID, sharedKey: sharedKey)
                }
                let ctrlPeer = peers[ZTAddress.controller(ofNetworkID: networkID)]
                lock.unlock()
                if peerID.address == ZTAddress.controller(ofNetworkID: networkID), let ctrlPeer {
                    sendNetworkConfigRequest(to: ctrlPeer)
                }
            }
        case .networkConfigRequest:
            handleNetworkConfigChunk(payload: rest, packetID: readBE64(payload, 1))
        default:
            break
        }
        _ = srcAddr
    }

    private func handleNetworkConfigChunk(payload: Data, packetID: UInt64) {
        guard payload.count >= 10 else { return }
        let nwid = readBE64(payload, 0)
        guard nwid == networkID else { return }
        let chunkLen = Int(readBE16(payload, 8))
        guard 10 + chunkLen <= payload.count else { return }
        let chunk = Data(payload[10..<(10 + chunkLen)])
        let tailOffset = 10 + chunkLen

        let updateID: UInt64
        let totalLen: Int
        let chunkIdx: Int
        if tailOffset == payload.count {
            updateID = packetID
            totalLen = chunkLen
            chunkIdx = 0
        } else {
            guard tailOffset + 17 <= payload.count else { return }
            updateID = readBE64(payload, tailOffset + 1)
            totalLen = Int(readBE32(payload, tailOffset + 9))
            chunkIdx = Int(readBE32(payload, tailOffset + 13))
            guard totalLen > 0, totalLen <= 1_048_576, chunkIdx >= 0, chunkIdx + chunkLen <= totalLen else { return }
        }

        lock.lock()
        var asm = assemblies[updateID] ?? ConfigAssembly(data: Data(count: totalLen), received: [Bool](repeating: false, count: totalLen))
        for i in 0..<chunkLen {
            let at = chunkIdx + i
            asm.data[at] = chunk[chunk.startIndex + i]
            if !asm.received[at] {
                asm.received[at] = true
                asm.count += 1
            }
        }
        assemblies[updateID] = asm
        let finishedData: Data? = (asm.count == totalLen) ? asm.data : nil
        if finishedData != nil { assemblies.removeValue(forKey: updateID) }
        lock.unlock()

        if let fullRaw = finishedData, let parsed = try? ZTNetworkConfig.parse(fullRaw) {
            lock.lock()
            self.config = parsed
            let link = self.ipLink
            let cb = self.onConfigUpdated
            lock.unlock()
            link?.updateAssignedAddresses(parsed.assigned)
            cb?(parsed)
        }
    }

    private func deliverL2ToIPLink(srcMAC: Data, etherType: UInt16, payload: Data) {
        lock.lock()
        let link = ipLink
        let cb = onIPPacket
        lock.unlock()
        if let ipPacket = link?.handleIncomingEthernet(srcMAC: srcMAC, etherType: etherType, payload: payload) {
            cb?(ipPacket)
        }
    }

    private func appendBE16(_ d: inout Data, _ v: UInt16) {
        d.append(UInt8(v >> 8)); d.append(UInt8(v & 0xFF))
    }

    private func appendBE64(_ d: inout Data, _ v: UInt64) {
        for shift in stride(from: 56, through: 0, by: -8) {
            d.append(UInt8((v >> shift) & 0xFF))
        }
    }

    private func readBE16(_ d: Data, _ i: Int) -> UInt16 {
        let b = d.startIndex + i
        return (UInt16(d[b]) << 8) | UInt16(d[b + 1])
    }

    private func readBE32(_ d: Data, _ i: Int) -> UInt32 {
        let b = d.startIndex + i
        return (UInt32(d[b]) << 24) | (UInt32(d[b + 1]) << 16) | (UInt32(d[b + 2]) << 8) | UInt32(d[b + 3])
    }

    private func readBE64(_ d: Data, _ i: Int) -> UInt64 {
        let b = d.startIndex + i
        return (UInt64(d[b]) << 56) | (UInt64(d[b + 1]) << 48)
            | (UInt64(d[b + 2]) << 40) | (UInt64(d[b + 3]) << 32)
            | (UInt64(d[b + 4]) << 24) | (UInt64(d[b + 5]) << 16)
            | (UInt64(d[b + 6]) << 8)  | UInt64(d[b + 7])
    }
}
