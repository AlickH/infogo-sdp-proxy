import Darwin
import Foundation

/// Tailscale Magicsock 传输层（实现 `WGTransport` 协议，直接挂载在 `NativeWGDevice` 上）。
final class TSMagicTransport: WGTransport, @unchecked Sendable {
    static let discoMagic = Data([0x54, 0x53, 0xF0, 0x9F, 0x92, 0xAC])
    private static let discoPing: UInt8 = 0x01
    private static let discoPong: UInt8 = 0x02
    private static let discoCallMeMaybe: UInt8 = 0x03

    struct PeerPathInfo: Sendable {
        let nodePublicKey: Data
        let discoPublicKey: Data?
        let homeDERP: Int
        let candidateEndpoints: [WGEndpoint]
    }

    struct PeerPathState: Sendable {
        var directEndpoint: WGEndpoint?
        var directLastPong: Date = .distantPast
        var isDirect: Bool { directEndpoint != nil && Date().timeIntervalSince(directLastPong) < 30 }
    }

    private let nodeKey: WGCrypto.KeyPair
    private let discoKey: WGCrypto.KeyPair
    private let lock = NSLock()

    private var derpOnly: Bool
    private var derpMap: TSControlTypes.DERPMap?
    private var homeRegionID: Int = 0
    private var derpClients: [Int: TSDERPClient] = [:]

    private var peersByNodeKey: [Data: PeerPathInfo] = [:]
    private var peersByDiscoKey: [Data: PeerPathInfo] = [:]
    private var pathStates: [Data: PeerPathState] = [:]
    private var sharedDiscoKeys: [Data: Data] = [:]

    private let udpTransport = WGUDPTransport(listenPort: 0)
    private var wgReceiveHandler: (@Sendable (Data, WGEndpoint) -> Void)?
    private var localEndpoints: [String] = []
    private var running = false

    init(nodeKey: WGCrypto.KeyPair, discoKey: WGCrypto.KeyPair, derpOnly: Bool = false) {
        self.nodeKey = nodeKey
        self.discoKey = discoKey
        self.derpOnly = derpOnly
    }

    deinit { stop() }

    var currentHomeRegion: Int {
        lock.lock(); defer { lock.unlock() }
        return homeRegionID
    }

    func setDERPOnly(_ enabled: Bool) {
        lock.lock()
        derpOnly = enabled
        if enabled {
            for k in pathStates.keys { pathStates[k]?.directEndpoint = nil }
        }
        lock.unlock()
    }

    func updateDERPMap(_ map: TSControlTypes.DERPMap, preferredRegionID: Int? = nil) {
        lock.lock()
        self.derpMap = map
        let chosen: Int
        if let pref = preferredRegionID, pref > 0 {
            chosen = pref
        } else if homeRegionID > 0 {
            chosen = homeRegionID
        } else {
            let sortedIDs = (map.Regions?.values.map(\.RegionID) ?? []).sorted()
            chosen = sortedIDs.first ?? 1
        }
        self.homeRegionID = chosen
        let isRunning = running
        lock.unlock()

        if isRunning {
            ensureDERPConnected(regionID: chosen, preferred: true)
        }
    }

    func updatePeers(_ peers: [PeerPathInfo]) {
        lock.lock()
        peersByNodeKey.removeAll()
        peersByDiscoKey.removeAll()
        for p in peers {
            peersByNodeKey[p.nodePublicKey] = p
            if let dk = p.discoPublicKey {
                peersByDiscoKey[dk] = p
                if sharedDiscoKeys[dk] == nil,
                   let sk = try? TSNaClBox.sharedKey(myPrivate: discoKey, peerPublic: dk) {
                    sharedDiscoKeys[dk] = sk
                }
            }
        }
        lock.unlock()
    }

    func peerDirectStatus(nodeKey: Data) -> (direct: Bool, relayCode: String) {
        lock.lock(); defer { lock.unlock() }
        let state = pathStates[nodeKey]
        let regionID = peersByNodeKey[nodeKey]?.homeDERP ?? homeRegionID
        let code = derpMap?.Regions?["\(regionID)"]?.RegionCode ?? (regionID > 0 ? "derp-\(regionID)" : "")
        return (state?.isDirect ?? false, code)
    }

    func start(onReceive: @escaping @Sendable (Data, WGEndpoint) -> Void) throws {
        lock.lock()
        self.wgReceiveHandler = onReceive
        self.running = true
        let home = homeRegionID
        lock.unlock()

        try? udpTransport.start { [weak self] datagram, srcEP in
            self?.handleUDPDatagram(datagram, from: srcEP)
        }
        if home > 0 {
            ensureDERPConnected(regionID: home, preferred: true)
        }
    }

    func send(_ datagram: Data, to endpoint: WGEndpoint) {
        guard case let .virtual(nodeKeyHex) = endpoint,
              let dstNodeKey = WGCrypto.data(fromHex: nodeKeyHex),
              dstNodeKey.count == 32 else {
            udpTransport.send(datagram, to: endpoint)
            return
        }

        lock.lock()
        let onlyDERP = derpOnly
        let pState = pathStates[dstNodeKey]
        let info = peersByNodeKey[dstNodeKey]
        let home = homeRegionID
        lock.unlock()

        if !onlyDERP, let state = pState, state.isDirect, let directEP = state.directEndpoint {
            udpTransport.send(datagram, to: directEP)
            return
        }

        let targetRegion = (info?.homeDERP ?? 0) > 0 ? info!.homeDERP : home
        if targetRegion > 0 {
            ensureDERPConnected(regionID: targetRegion, preferred: targetRegion == home)
            lock.lock()
            let client = derpClients[targetRegion]
            lock.unlock()
            client?.sendPacket(datagram, toNodeKey: dstNodeKey)
        }

        if !onlyDERP, let info, let discoPub = info.discoPublicKey {
            probeDirectPath(peer: info, discoPub: discoPub, targetRegion: targetRegion)
        }
    }

    func stop() {
        lock.lock()
        running = false
        let clients = Array(derpClients.values)
        derpClients.removeAll()
        wgReceiveHandler = nil
        lock.unlock()

        udpTransport.stop()
        for c in clients { c.stop() }
    }

    private func ensureDERPConnected(regionID: Int, preferred: Bool) {
        lock.lock()
        guard running else { lock.unlock(); return }
        if derpClients[regionID] != nil { lock.unlock(); return }
        guard let region = derpMap?.Regions?["\(regionID)"],
              let node = region.Nodes?.first(where: { $0.STUNOnly != true }) else {
            lock.unlock()
            return
        }
        let port = UInt16(node.DERPPort ?? 443)
        let client = TSDERPClient(regionID: regionID, host: node.HostName, port: port,
                                  nodeKey: nodeKey, preferred: preferred)
        derpClients[regionID] = client
        lock.unlock()

        client.start(
            onReady: { _ in },
            onPacket: { [weak self] srcNodeKey, payload in
                self?.handleDERPPacket(srcNodeKey: srcNodeKey, payload: payload)
            },
            onDisconnect: { [weak self] _ in
                guard let self else { return }
                self.lock.lock()
                if self.derpClients[regionID] === client {
                    self.derpClients.removeValue(forKey: regionID)
                }
                let stillRunning = self.running && regionID == self.homeRegionID
                self.lock.unlock()
                if stillRunning {
                    DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + 2.0) { [weak self] in
                        self?.ensureDERPConnected(regionID: regionID, preferred: true)
                    }
                }
            }
        )
    }

    private func handleDERPPacket(srcNodeKey: Data, payload: Data) {
        if isDiscoPacket(payload) {
            handleDiscoPacket(payload, fromUDP: nil, viaDERPSource: srcNodeKey)
            return
        }
        lock.lock()
        let cb = wgReceiveHandler
        lock.unlock()
        cb?(payload, .virtual(id: WGCrypto.hex(from: srcNodeKey)))
    }

    private func handleUDPDatagram(_ datagram: Data, from srcEP: WGEndpoint) {
        if isDiscoPacket(datagram) {
            handleDiscoPacket(datagram, fromUDP: srcEP, viaDERPSource: nil)
            return
        }
        lock.lock()
        let cb = wgReceiveHandler
        lock.unlock()
        cb?(datagram, srcEP)
    }

    private func isDiscoPacket(_ data: Data) -> Bool {
        data.count >= 6 + 32 + 24 + 16 && data.prefix(6) == Self.discoMagic
    }

    private func handleDiscoPacket(_ packet: Data, fromUDP srcEP: WGEndpoint?, viaDERPSource: Data?) {
        let base = packet.startIndex
        let senderDiscoPub = Data(packet[(base + 6)..<(base + 38)])
        let nonce = Data(packet[(base + 38)..<(base + 62)])
        let boxed = Data(packet[(base + 62)..<packet.endIndex])

        lock.lock()
        let peer = peersByDiscoKey[senderDiscoPub]
        let shared = sharedDiscoKeys[senderDiscoPub]
        let onlyDERP = derpOnly
        lock.unlock()

        guard !onlyDERP, let peer, let shared,
              let plain = TSNaClBox.open(ciphertextWithTag: boxed, nonce24: nonce, sharedKey: shared),
              plain.count >= 2 else {
            return
        }

        let msgType = plain[plain.startIndex]
        let body = Data(plain.dropFirst(2))

        switch msgType {
        case Self.discoPing:
            guard body.count >= 12, let srcEP else { return }
            let txID = Data(body.prefix(12))
            if let pong = buildDiscoPong(txID: txID, srcEP: srcEP, sharedKey: shared) {
                udpTransport.send(pong, to: srcEP)
            }
            recordDirectPath(nodeKey: peer.nodePublicKey, endpoint: srcEP)

        case Self.discoPong:
            guard body.count >= 30, let srcEP else { return }
            recordDirectPath(nodeKey: peer.nodePublicKey, endpoint: srcEP)

        case Self.discoCallMeMaybe:
            var off = body.startIndex
            while off + 18 <= body.endIndex {
                if let ep = parseAddrPort18(Data(body[off..<(off + 18)])) {
                    if let ping = buildDiscoPing(sharedKey: shared) {
                        udpTransport.send(ping, to: ep)
                    }
                }
                off += 18
            }
        default:
            break
        }
        _ = viaDERPSource
    }

    private func recordDirectPath(nodeKey: Data, endpoint: WGEndpoint) {
        lock.lock()
        var st = pathStates[nodeKey] ?? PeerPathState()
        st.directEndpoint = endpoint
        st.directLastPong = Date()
        pathStates[nodeKey] = st
        lock.unlock()
    }

    private func probeDirectPath(peer: PeerPathInfo, discoPub: Data, targetRegion: Int) {
        lock.lock()
        let shared = sharedDiscoKeys[discoPub]
        let client = derpClients[targetRegion]
        lock.unlock()
        guard let shared else { return }
        if let ping = buildDiscoPing(sharedKey: shared) {
            for ep in peer.candidateEndpoints {
                udpTransport.send(ping, to: ep)
            }
        }
        if let cmm = buildDiscoCallMeMaybe(sharedKey: shared) {
            client?.sendPacket(cmm, toNodeKey: peer.nodePublicKey)
        }
    }

    private func buildDiscoPing(sharedKey: Data) -> Data? {
        var inner = Data(capacity: 2 + 12 + 32)
        inner.append(Self.discoPing)
        inner.append(0)
        inner.append(WGCrypto.randomBytes(12))
        inner.append(nodeKey.publicKey)
        return sealDisco(inner, sharedKey: sharedKey)
    }

    private func buildDiscoPong(txID: Data, srcEP: WGEndpoint, sharedKey: Data) -> Data? {
        guard let ep18 = encodeAddrPort18(srcEP) else { return nil }
        var inner = Data(capacity: 2 + 12 + 18)
        inner.append(Self.discoPong)
        inner.append(0)
        inner.append(txID)
        inner.append(ep18)
        return sealDisco(inner, sharedKey: sharedKey)
    }

    private func buildDiscoCallMeMaybe(sharedKey: Data) -> Data? {
        var inner = Data([Self.discoCallMeMaybe, 0])
        lock.lock()
        let eps = localEndpoints
        lock.unlock()
        for raw in eps {
            if let ep = WGEndpoint.parse(raw), let ep18 = encodeAddrPort18(ep) {
                inner.append(ep18)
            }
        }
        return sealDisco(inner, sharedKey: sharedKey)
    }

    private func sealDisco(_ inner: Data, sharedKey: Data) -> Data {
        let nonce = WGCrypto.randomBytes(24)
        let boxed = TSNaClBox.seal(plaintext: inner, nonce24: nonce, sharedKey: sharedKey)
        var out = Data(capacity: 6 + 32 + 24 + boxed.count)
        out.append(Self.discoMagic)
        out.append(discoKey.publicKey)
        out.append(nonce)
        out.append(boxed)
        return out
    }

    private func encodeAddrPort18(_ ep: WGEndpoint) -> Data? {
        guard case let .udp(host, port) = ep else { return nil }
        var out = Data(count: 18)
        var v4 = in_addr()
        if host.withCString({ inet_pton(AF_INET, $0, &v4) }) == 1 {
            out[10] = 0xFF; out[11] = 0xFF
            withUnsafeBytes(of: &v4.s_addr) { src in
                for i in 0..<4 { out[12 + i] = src[i] }
            }
        } else {
            var v6 = in6_addr()
            guard host.withCString({ inet_pton(AF_INET6, $0, &v6) }) == 1 else { return nil }
            withUnsafeBytes(of: &v6) { src in
                for i in 0..<16 { out[i] = src[i] }
            }
        }
        out[16] = UInt8(port >> 8)
        out[17] = UInt8(port & 0xFF)
        return out
    }

    private func parseAddrPort18(_ d: Data) -> WGEndpoint? {
        guard d.count == 18 else { return nil }
        let base = d.startIndex
        let port = (UInt16(d[base + 16]) << 8) | UInt16(d[base + 17])
        guard port > 0 else { return nil }
        let isV4Mapped = (0..<10).allSatisfy { d[base + $0] == 0 } && d[base + 10] == 0xFF && d[base + 11] == 0xFF
        if isV4Mapped {
            return .udp(host: "\(d[base + 12]).\(d[base + 13]).\(d[base + 14]).\(d[base + 15])", port: port)
        }
        var v6 = in6_addr()
        withUnsafeMutableBytes(of: &v6) { dst in
            d.copyBytes(to: dst.bindMemory(to: UInt8.self), from: base..<(base + 16))
        }
        var buf = [UInt8](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        inet_ntop(AF_INET6, &v6, &buf, socklen_t(INET6_ADDRSTRLEN))
        return .udp(host: String(decoding: buf.prefix(while: { $0 != 0 }), as: UTF8.self), port: port)
    }
}
