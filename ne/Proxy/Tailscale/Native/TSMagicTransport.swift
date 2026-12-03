import Darwin
import Foundation
import Network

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
        var directRTT: TimeInterval?
        var lastProbeSentAt: Date = .distantPast
        var isDirect: Bool { directEndpoint != nil && Date().timeIntervalSince(directLastPong) < 30 }
    }

    private struct STUNProbe {
        let regionID: Int
        let sentAt: Date
    }

    private struct DiscoPingProbe {
        let nodeKey: Data
        let endpoint: WGEndpoint
        let sentAt: Date
    }

    private let nodeKey: WGCrypto.KeyPair
    private let discoKey: WGCrypto.KeyPair
    private let lock = NSLock()

    var onEndpointsChanged: (@Sendable ([String], Int) -> Void)?

    private var derpOnly: Bool
    private var derpMap: TSControlTypes.DERPMap?
    private var homeRegionID: Int = 0
    private var derpClients: [Int: TSDERPClient] = [:]

    private var peersByNodeKey: [Data: PeerPathInfo] = [:]
    private var peersByDiscoKey: [Data: PeerPathInfo] = [:]
    private var nodeKeyByHex: [String: Data] = [:]
    private var pathStates: [Data: PeerPathState] = [:]
    private var sharedDiscoKeys: [Data: Data] = [:]
    private var pendingDiscoPings: [Data: DiscoPingProbe] = [:]
    private var lastInitiation: [Data: (datagram: Data, sentAt: Date)] = [:]

    private let udpTransport = WGUDPTransport(listenPort: 0)
    private var wgReceiveHandler: (@Sendable (Data, WGEndpoint) -> Void)?
    private var localEndpoints: [String] = []
    private var stunPublicEndpoints: Set<String> = []
    private var pendingSTUN: [Data: STUNProbe] = [:]
    private var regionRTTs: [Int: TimeInterval] = [:]
    private var stunTimer: DispatchSourceTimer?
    private var pathMonitor: NWPathMonitor?
    private var sawInitialPath = false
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
        } else if let bestByRTT = regionRTTs.min(by: { $0.value < $1.value })?.key {
            chosen = bestByRTT
        } else {
            let sortedIDs = (map.Regions?.values.map(\.RegionID) ?? []).sorted()
            chosen = sortedIDs.first ?? 1
        }
        let changedHome = (chosen != self.homeRegionID)
        self.homeRegionID = chosen
        let isRunning = running
        let eps = localEndpoints
        let cb = onEndpointsChanged
        lock.unlock()

        if isRunning {
            ensureDERPConnected(regionID: chosen, preferred: true)
            probeSTUNAllRegions(map: map)
            if changedHome {
                cb?(eps, chosen)
            }
        }
    }

    func updatePeers(_ peers: [PeerPathInfo]) {
        lock.lock()
        peersByNodeKey.removeAll()
        peersByDiscoKey.removeAll()
        nodeKeyByHex.removeAll()
        for p in peers {
            peersByNodeKey[p.nodePublicKey] = p
            nodeKeyByHex[WGCrypto.hex(from: p.nodePublicKey)] = p.nodePublicKey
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
        let map = derpMap
        lock.unlock()

        try? udpTransport.start { [weak self] datagram, srcEP in
            self?.handleUDPDatagram(datagram, from: srcEP)
        }
        refreshLocalEndpoints()

        let t = DispatchSource.makeTimerSource(queue: DispatchQueue.global(qos: .utility))
        t.schedule(deadline: .now() + 25, repeating: 30)
        t.setEventHandler { [weak self] in
            guard let self else { return }
            self.refreshLocalEndpoints()
            self.lock.lock()
            let curMap = self.derpMap
            self.lock.unlock()
            if let curMap { self.probeSTUNAllRegions(map: curMap) }
        }
        lock.lock()
        stunTimer?.cancel()
        stunTimer = t
        sawInitialPath = false
        lock.unlock()
        t.resume()

        let monitor = NWPathMonitor()
        monitor.pathUpdateHandler = { [weak self] _ in
            guard let self else { return }
            self.lock.lock()
            let isFirst = !self.sawInitialPath
            self.sawInitialPath = true
            let curMap = self.derpMap
            let active = self.running
            if !isFirst && active {
                self.stunPublicEndpoints.removeAll()
                self.regionRTTs.removeAll()
            }
            self.lock.unlock()
            guard !isFirst, active else { return }
            self.udpTransport.clearResolvedCache()
            self.refreshLocalEndpoints(forceNotify: true)
            if let curMap { self.probeSTUNAllRegions(map: curMap) }
        }
        lock.lock()
        pathMonitor?.cancel()
        pathMonitor = monitor
        lock.unlock()
        monitor.start(queue: DispatchQueue.global(qos: .utility))

        if home > 0 {
            ensureDERPConnected(regionID: home, preferred: true)
        }
        if let map {
            probeSTUNAllRegions(map: map)
        }
    }

    func send(_ datagram: Data, to endpoint: WGEndpoint) {
        let resolvedDstKey: Data?
        if case let .virtual(nodeKeyHex) = endpoint {
            lock.lock()
            let cached = nodeKeyByHex[nodeKeyHex]
            lock.unlock()
            if let cached {
                resolvedDstKey = cached
            } else if let raw = WGCrypto.data(fromHex: nodeKeyHex), raw.count == 32 {
                resolvedDstKey = raw
            } else {
                resolvedDstKey = nil
            }
        } else {
            resolvedDstKey = nil
        }

        guard let dstNodeKey = resolvedDstKey else {
            udpTransport.send(datagram, to: endpoint)
            return
        }

        let now = Date()
        lock.lock()
        let onlyDERP = derpOnly
        let pState = pathStates[dstNodeKey]
        let info = peersByNodeKey[dstNodeKey]
        let home = homeRegionID
        let shouldRenewDirect = !onlyDERP
            && (pState?.isDirect == true)
            && pState?.directEndpoint != nil
            && now.timeIntervalSince(pState?.directLastPong ?? .distantPast) >= 15
            && now.timeIntervalSince(pState?.lastProbeSentAt ?? .distantPast) >= 5
        if shouldRenewDirect {
            pathStates[dstNodeKey]?.lastProbeSentAt = now
        }
        lock.unlock()

        if !onlyDERP, let state = pState, state.isDirect, let directEP = state.directEndpoint {
            udpTransport.send(datagram, to: directEP)
            if shouldRenewDirect, let info, let discoPub = info.discoPublicKey {
                lock.lock()
                let shared = sharedDiscoKeys[discoPub]
                lock.unlock()
                if let shared, let (ping, txID) = buildDiscoPing(sharedKey: shared) {
                    lock.lock()
                    pendingDiscoPings[txID] = DiscoPingProbe(nodeKey: dstNodeKey, endpoint: directEP, sentAt: now)
                    lock.unlock()
                    udpTransport.send(ping, to: directEP)
                }
            }
            return
        }

        // 缓存最近一次在途 WG Handshake Initiation，切入直连时立即重发避免 5s 冷却
        if datagram.count == 148,
           datagram[datagram.startIndex] == 1,
           datagram[datagram.startIndex + 1] == 0,
           datagram[datagram.startIndex + 2] == 0,
           datagram[datagram.startIndex + 3] == 0 {
            lock.lock()
            lastInitiation[dstNodeKey] = (datagram, now)
            lock.unlock()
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
            let canProbe: Bool
            lock.lock()
            let lastProbe = pathStates[dstNodeKey]?.lastProbeSentAt ?? .distantPast
            if now.timeIntervalSince(lastProbe) >= 3 {
                var st = pathStates[dstNodeKey] ?? PeerPathState()
                st.lastProbeSentAt = now
                pathStates[dstNodeKey] = st
                canProbe = true
            } else {
                canProbe = false
            }
            lock.unlock()
            if canProbe {
                probeDirectPath(peer: info, discoPub: discoPub, targetRegion: targetRegion)
            }
        }
    }

    func stop() {
        lock.lock()
        running = false
        let t = stunTimer; stunTimer = nil
        let mon = pathMonitor; pathMonitor = nil
        let clients = Array(derpClients.values)
        derpClients.removeAll()
        pendingSTUN.removeAll()
        pendingDiscoPings.removeAll()
        lastInitiation.removeAll()
        wgReceiveHandler = nil
        lock.unlock()

        t?.cancel()
        mon?.cancel()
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
        if let stun = Self.parseSTUNResponse(datagram) {
            handleSTUNResponse(stun)
            return
        }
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
            recordDirectPath(nodeKey: peer.nodePublicKey, endpoint: srcEP, rtt: nil)

        case Self.discoPong:
            guard body.count >= 30, let srcEP else { return }
            let txID = Data(body.prefix(12))
            let now = Date()
            lock.lock()
            let probe = pendingDiscoPings.removeValue(forKey: txID)
            lock.unlock()
            let rtt = probe.map { now.timeIntervalSince($0.sentAt) }
            recordDirectPath(nodeKey: peer.nodePublicKey, endpoint: srcEP, rtt: rtt)

        case Self.discoCallMeMaybe:
            var off = body.startIndex
            while off + 18 <= body.endIndex {
                if let ep = parseAddrPort18(Data(body[off..<(off + 18)])) {
                    if let (ping, txID) = buildDiscoPing(sharedKey: shared) {
                        lock.lock()
                        pendingDiscoPings[txID] = DiscoPingProbe(nodeKey: peer.nodePublicKey, endpoint: ep, sentAt: Date())
                        lock.unlock()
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

    static func shouldSwitchDirectPath(current: WGEndpoint?,
                                       currentRTT: TimeInterval?,
                                       lastPong: Date,
                                       candidate: WGEndpoint,
                                       candidateRTT: TimeInterval?,
                                       now: Date = Date()) -> Bool {
        guard let current, now.timeIntervalSince(lastPong) < 30 else { return true }
        if current == candidate { return true }
        guard let candRTT = candidateRTT else { return false }
        guard let curRTT = currentRTT else { return true }
        return candRTT < curRTT * 0.9
    }

    private func recordDirectPath(nodeKey: Data, endpoint: WGEndpoint, rtt: TimeInterval?) {
        let now = Date()
        var resendInit: Data? = nil
        lock.lock()
        var st = pathStates[nodeKey] ?? PeerPathState()
        let wasDirect = st.isDirect
        if Self.shouldSwitchDirectPath(
            current: st.directEndpoint,
            currentRTT: st.directRTT,
            lastPong: st.directLastPong,
            candidate: endpoint,
            candidateRTT: rtt,
            now: now
        ) {
            st.directEndpoint = endpoint
            st.directLastPong = now
            if let rtt { st.directRTT = rtt }
            pathStates[nodeKey] = st
            if !wasDirect, let cached = lastInitiation[nodeKey], now.timeIntervalSince(cached.sentAt) < 5.0 {
                resendInit = cached.datagram
            }
        }
        lock.unlock()

        if let resendInit {
            udpTransport.send(resendInit, to: endpoint)
        }
    }

    private func probeDirectPath(peer: PeerPathInfo, discoPub: Data, targetRegion: Int) {
        let now = Date()
        lock.lock()
        let shared = sharedDiscoKeys[discoPub]
        let client = derpClients[targetRegion]
        pendingDiscoPings = pendingDiscoPings.filter { now.timeIntervalSince($0.value.sentAt) < 10 }
        lock.unlock()
        guard let shared else { return }
        for ep in peer.candidateEndpoints {
            if let (ping, txID) = buildDiscoPing(sharedKey: shared) {
                lock.lock()
                pendingDiscoPings[txID] = DiscoPingProbe(nodeKey: peer.nodePublicKey, endpoint: ep, sentAt: now)
                lock.unlock()
                udpTransport.send(ping, to: ep)
            }
        }
        if let cmm = buildDiscoCallMeMaybe(sharedKey: shared) {
            client?.sendPacket(cmm, toNodeKey: peer.nodePublicKey)
        }
    }

    private func buildDiscoPing(sharedKey: Data) -> (packet: Data, txID: Data)? {
        let txID = WGCrypto.randomBytes(12)
        var inner = Data(capacity: 2 + 12 + 32)
        inner.append(Self.discoPing)
        inner.append(0)
        inner.append(txID)
        inner.append(nodeKey.publicKey)
        let sealed = sealDisco(inner, sharedKey: sharedKey)
        return (sealed, txID)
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

    // MARK: - STUN 探测、Home DERP 选优与本地端点采集

    struct STUNResponse: Sendable {
        let txID: Data
        let mappedEndpoint: String
    }

    static func buildSTUNBindingRequest(txID: Data) -> Data {
        precondition(txID.count == 12)
        var req = Data(capacity: 20)
        req.append(contentsOf: [0x00, 0x01]) // Binding Request
        req.append(contentsOf: [0x00, 0x00]) // Length = 0
        req.append(contentsOf: [0x21, 0x12, 0xA4, 0x42]) // Magic Cookie
        req.append(txID)
        return req
    }

    static func parseSTUNResponse(_ data: Data) -> STUNResponse? {
        guard data.count >= 20 else { return nil }
        let b = data.startIndex
        guard data[b] == 0x01, data[b + 1] == 0x01 else { return nil } // Binding Success Response
        guard data[b + 4] == 0x21, data[b + 5] == 0x12, data[b + 6] == 0xA4, data[b + 7] == 0x42 else {
            return nil
        }
        let msgLen = (Int(data[b + 2]) << 8) | Int(data[b + 3])
        guard data.count >= 20 + msgLen else { return nil }
        let txID = Data(data[(b + 8)..<(b + 20)])

        var off = b + 20
        let end = b + 20 + msgLen
        while off + 4 <= end {
            let attrType = (UInt16(data[off]) << 8) | UInt16(data[off + 1])
            let attrLen = (Int(data[off + 2]) << 8) | Int(data[off + 3])
            off += 4
            guard off + attrLen <= end else { break }

            if attrType == 0x0020 || attrType == 0x0001 { // XOR-MAPPED-ADDRESS / MAPPED-ADDRESS
                let isXOR = (attrType == 0x0020)
                if attrLen >= 8 {
                    let family = data[off + 1]
                    var port = (UInt16(data[off + 2]) << 8) | UInt16(data[off + 3])
                    if isXOR { port ^= 0x2112 }
                    if family == 0x01, attrLen >= 8, port > 0 {
                        var ipBytes = [data[off + 4], data[off + 5], data[off + 6], data[off + 7]]
                        if isXOR {
                            ipBytes[0] ^= 0x21; ipBytes[1] ^= 0x12; ipBytes[2] ^= 0xA4; ipBytes[3] ^= 0x42
                        }
                        let ep = "\(ipBytes[0]).\(ipBytes[1]).\(ipBytes[2]).\(ipBytes[3]):\(port)"
                        return STUNResponse(txID: txID, mappedEndpoint: ep)
                    } else if family == 0x02, attrLen >= 20, port > 0 {
                        var v6Bytes = Array(data[(off + 4)..<(off + 20)])
                        if isXOR {
                            let cookie: [UInt8] = [0x21, 0x12, 0xA4, 0x42] + Array(txID)
                            for i in 0..<16 { v6Bytes[i] ^= cookie[i] }
                        }
                        var v6 = in6_addr()
                        withUnsafeMutableBytes(of: &v6) { dst in
                            _ = v6Bytes.withUnsafeBytes { memcpy(dst.baseAddress!, $0.baseAddress!, 16) }
                        }
                        var buf = [UInt8](repeating: 0, count: Int(INET6_ADDRSTRLEN))
                        inet_ntop(AF_INET6, &v6, &buf, socklen_t(INET6_ADDRSTRLEN))
                        let host = String(decoding: buf.prefix(while: { $0 != 0 }), as: UTF8.self)
                        return STUNResponse(txID: txID, mappedEndpoint: "[\(host)]:\(port)")
                    }
                }
            }
            let padded = (attrLen + 3) & ~3
            off += padded
        }
        return nil
    }

    private func probeSTUNAllRegions(map: TSControlTypes.DERPMap) {
        guard let regions = map.Regions else { return }
        let now = Date()
        var targets: [(regionID: Int, host: String, port: UInt16)] = []
        for (_, region) in regions {
            guard let node = region.Nodes?.first else { continue }
            let stunPort = UInt16(node.STUNPort ?? 3478)
            guard stunPort > 0 else { continue }
            let host = node.IPv4 ?? node.HostName
            targets.append((region.RegionID, host, stunPort))
        }
        guard !targets.isEmpty else { return }

        lock.lock()
        pendingSTUN = pendingSTUN.filter { now.timeIntervalSince($0.value.sentAt) < 10 }
        lock.unlock()

        for t in targets {
            let txID = WGCrypto.randomBytes(12)
            lock.lock()
            pendingSTUN[txID] = STUNProbe(regionID: t.regionID, sentAt: now)
            lock.unlock()
            let req = Self.buildSTUNBindingRequest(txID: txID)
            udpTransport.send(req, to: .udp(host: t.host, port: t.port))
        }
    }

    private func handleSTUNResponse(_ resp: STUNResponse) {
        let now = Date()
        lock.lock()
        guard let probe = pendingSTUN.removeValue(forKey: resp.txID) else {
            lock.unlock()
            return
        }
        let rtt = now.timeIntervalSince(probe.sentAt)
        regionRTTs[probe.regionID] = rtt
        let bestRegion = regionRTTs.min(by: { $0.value < $1.value })?.key ?? homeRegionID
        let homeChanged = (bestRegion > 0 && bestRegion != homeRegionID)
        if homeChanged {
            homeRegionID = bestRegion
        }
        let addedPublic = stunPublicEndpoints.insert(resp.mappedEndpoint).inserted
        lock.unlock()

        if homeChanged {
            ensureDERPConnected(regionID: bestRegion, preferred: true)
        }
        if addedPublic || homeChanged {
            refreshLocalEndpoints(forceNotify: true)
        }
    }

    private func refreshLocalEndpoints(forceNotify: Bool = false) {
        let p4 = udpTransport.boundPort4
        let p6 = udpTransport.boundPort6
        var eps: [String] = []
        if p4 > 0 || p6 > 0 {
            var ifap: UnsafeMutablePointer<ifaddrs>?
            if getifaddrs(&ifap) == 0, let first = ifap {
                defer { freeifaddrs(first) }
                var cur: UnsafeMutablePointer<ifaddrs>? = first
                while let ptr = cur {
                    let ifa = ptr.pointee
                    cur = ifa.ifa_next
                    guard let addr = ifa.ifa_addr else { continue }
                    let name = String(cString: ifa.ifa_name)
                    if name.hasPrefix("lo") || name.hasPrefix("utun") { continue }
                    let flags = Int32(ifa.ifa_flags)
                    guard (flags & IFF_UP) != 0, (flags & IFF_LOOPBACK) == 0 else { continue }
                    let family = Int32(addr.pointee.sa_family)
                    if family == AF_INET, p4 > 0 {
                        var sin = sockaddr_in()
                        memcpy(&sin, addr, MemoryLayout<sockaddr_in>.size)
                        var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
                        var inAddr = sin.sin_addr
                        inet_ntop(AF_INET, &inAddr, &buf, socklen_t(INET_ADDRSTRLEN))
                        let ip = String(cString: buf)
                        if !ip.hasPrefix("169.254.") && !ip.hasPrefix("100.64.") {
                            let ep = "\(ip):\(p4)"
                            if !eps.contains(ep) { eps.append(ep) }
                        }
                    } else if family == AF_INET6, p6 > 0 {
                        var sin6 = sockaddr_in6()
                        memcpy(&sin6, addr, MemoryLayout<sockaddr_in6>.size)
                        let bytes = withUnsafeBytes(of: &sin6.sin6_addr) { Array($0) }
                        // 跳过 link-local (fe80::/10) 与 Tailscale ULA (fd7a::/16)
                        if bytes[0] == 0xfe && (bytes[1] & 0xc0) == 0x80 { continue }
                        if bytes[0] == 0xfd && bytes[1] == 0x7a { continue }
                        var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
                        var in6 = sin6.sin6_addr
                        inet_ntop(AF_INET6, &in6, &buf, socklen_t(INET6_ADDRSTRLEN))
                        let ip = String(cString: buf)
                        let ep = "[\(ip)]:\(p6)"
                        if !eps.contains(ep) { eps.append(ep) }
                    }
                }
            }
        }

        lock.lock()
        for pub in stunPublicEndpoints.sorted() where !eps.contains(pub) {
            eps.insert(pub, at: 0)
        }
        let changed = (eps != localEndpoints)
        localEndpoints = eps
        let home = homeRegionID
        let cb = onEndpointsChanged
        lock.unlock()

        if changed || forceNotify {
            cb?(eps, home)
        }
    }
}
