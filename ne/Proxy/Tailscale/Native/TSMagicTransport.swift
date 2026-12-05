import Darwin
import Foundation
import Network
import SystemConfiguration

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
        var isDirect: Bool { directEndpoint != nil && Date().timeIntervalSince(directLastPong) < 45 }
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
    var onHomeDERPChanged: (@Sendable (Int) -> Void)?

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
    private var lastCallMeMaybeSentAt: [Data: Date] = [:]

    private let udpTransport = WGUDPTransport(listenPort: 0)
    private var wgReceiveHandler: (@Sendable (Data, WGEndpoint) -> Void)?
    private var localEndpoints: [String] = []
    private var stunPublicEndpoints: Set<String> = []
    private var pendingSTUN: [Data: STUNProbe] = [:]
    private var regionRTTs: [Int: TimeInterval] = [:]
    private var stunTimer: DispatchSourceTimer?
    private var homeFallbackTimer: DispatchSourceTimer?
    private var pathMonitor: NWPathMonitor?
    private var sawInitialPath = false
    private var lastPhysicalPathKey = ""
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
        // 若旧 homeRegionID 已不在最新 DERPMap 中或不可用，则清空等待重新测速
        if homeRegionID > 0 {
            let existing = map.Regions?["\(homeRegionID)"]
            if existing == nil || existing?.canServeDERP != true || existing?.Avoid == true {
                homeRegionID = 0
            }
        }
        let chosen: Int
        if let pref = preferredRegionID, pref > 0, map.Regions?["\(pref)"]?.canServeDERP == true {
            chosen = pref
        } else if homeRegionID > 0 {
            chosen = homeRegionID
        } else if let bestByRTT = bestDERPRegionLocked(map: map)?.regionID {
            chosen = bestByRTT
        } else {
            // 尚未收到 STUN RTT 时不盲选 Region 1 (nyc)，先发起探测并设短兜底定时器
            chosen = 0
        }
        let changedHome = (chosen > 0 && chosen != self.homeRegionID)
        if chosen > 0 {
            self.homeRegionID = chosen
        }
        let isRunning = running
        let eps = localEndpoints
        let cb = onEndpointsChanged
        let homeCb = onHomeDERPChanged
        lock.unlock()

        if isRunning {
            probeSTUNAllRegions(map: map)
            if chosen > 0 {
                ensureDERPConnected(regionID: chosen, preferred: true)
                if changedHome {
                    cb?(eps, chosen)
                    homeCb?(chosen)
                }
            } else {
                scheduleHomeFallbackIfNeeded()
            }
        }
    }

    private func bestDERPRegionLocked(map: TSControlTypes.DERPMap) -> (regionID: Int, rtt: TimeInterval)? {
        guard let regions = map.Regions else { return nil }
        var best: (Int, TimeInterval)?
        for (rid, rtt) in regionRTTs {
            guard let reg = regions["\(rid)"], reg.canServeDERP, reg.Avoid != true else { continue }
            if best == nil || rtt < best!.1 {
                best = (rid, rtt)
            }
        }
        if let best { return best }
        for (rid, rtt) in regionRTTs {
            guard let reg = regions["\(rid)"], reg.canServeDERP else { continue }
            if best == nil || rtt < best!.1 {
                best = (rid, rtt)
            }
        }
        return best
    }

    private func scheduleHomeFallbackIfNeeded() {
        lock.lock()
        guard running, homeRegionID == 0, homeFallbackTimer == nil else {
            lock.unlock()
            return
        }
        let t = DispatchSource.makeTimerSource(queue: DispatchQueue.global(qos: .utility))
        homeFallbackTimer = t
        lock.unlock()

        t.schedule(deadline: .now() + 0.8)
        t.setEventHandler { [weak self] in
            guard let self else { return }
            self.lock.lock()
            let stillNoHome = self.running && self.homeRegionID == 0
            let map = self.derpMap
            self.lock.unlock()
            if stillNoHome, let map {
                // 0.8s 内 STUN 未返回时，自动启动基于物理网卡的 TCP 直连测速（绕过 utun，1 RTT 对齐官方 /derp/latency-check 思路）
                self.probeDERPTCPFallback(map: map)
            }
            // 再等待 1.5s，若 TCP 测速也未选出则执行最终兜底
            DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + 1.5) { [weak self] in
                guard let self else { return }
                self.lock.lock()
                self.homeFallbackTimer?.cancel()
                self.homeFallbackTimer = nil
                guard self.running, self.homeRegionID == 0, let map = self.derpMap, let regions = map.Regions else {
                    self.lock.unlock()
                    return
                }
                let fallbackID: Int
                if let best = self.bestDERPRegionLocked(map: map)?.regionID {
                    fallbackID = best
                } else {
                    let usable = regions.values.filter { $0.canServeDERP && $0.Avoid != true }
                    let custom = usable.filter { $0.RegionID >= 900 }.sorted { $0.RegionID < $1.RegionID }
                    if let firstCustom = custom.first {
                        fallbackID = firstCustom.RegionID
                    } else if let firstUsable = usable.sorted(by: { $0.RegionID < $1.RegionID }).first {
                        fallbackID = firstUsable.RegionID
                    } else {
                        fallbackID = regions.values.map(\.RegionID).sorted().first ?? 1
                    }
                }
                self.homeRegionID = fallbackID
                let code = regions["\(fallbackID)"]?.RegionCode ?? "derp-\(fallbackID)"
                let eps = self.localEndpoints
                let cb = self.onEndpointsChanged
                let homeCb = self.onHomeDERPChanged
                self.lock.unlock()

                Diag.log("ts", "STUN/TCP 兜底选择 HomeDERP -> region=\(fallbackID)(\(code))")
                self.ensureDERPConnected(regionID: fallbackID, preferred: true)
                cb?(eps, fallbackID)
                homeCb?(fallbackID)
            }
        }
        t.resume()
    }

    func updatePeers(_ peers: [PeerPathInfo]) {
        lock.lock()
        let prevPeers = peersByNodeKey
        var activeNodeKeys = Set<Data>()
        var activeDiscoKeys = Set<Data>()
        peersByNodeKey.removeAll()
        peersByDiscoKey.removeAll()
        nodeKeyByHex.removeAll()
        for p in peers {
            activeNodeKeys.insert(p.nodePublicKey)
            peersByNodeKey[p.nodePublicKey] = p
            nodeKeyByHex[WGCrypto.hex(from: p.nodePublicKey)] = p.nodePublicKey
            // 对端 DiscoKey 轮换时重置直连状态，促使立即重新打洞
            if let old = prevPeers[p.nodePublicKey], old.discoPublicKey != p.discoPublicKey {
                pathStates.removeValue(forKey: p.nodePublicKey)
            }
            if let dk = p.discoPublicKey {
                activeDiscoKeys.insert(dk)
                peersByDiscoKey[dk] = p
                if sharedDiscoKeys[dk] == nil,
                   let sk = try? TSNaClBox.sharedKey(myPrivate: discoKey, peerPublic: dk) {
                    sharedDiscoKeys[dk] = sk
                }
            }
        }
        // 清理已移除对端的遗留状态，避免长期运行内存增长
        pathStates = pathStates.filter { activeNodeKeys.contains($0.key) }
        lastInitiation = lastInitiation.filter { activeNodeKeys.contains($0.key) }
        lastCallMeMaybeSentAt = lastCallMeMaybeSentAt.filter { activeNodeKeys.contains($0.key) }
        sharedDiscoKeys = sharedDiscoKeys.filter { activeDiscoKeys.contains($0.key) }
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
        requestNATPMPMapping()

        let t = DispatchSource.makeTimerSource(queue: DispatchQueue.global(qos: .utility))
        t.schedule(deadline: .now() + 20, repeating: 20)
        t.setEventHandler { [weak self] in
            guard let self else { return }
            self.udpTransport.rebindPhysicalInterface()
            self.refreshLocalEndpoints()
            self.renewActiveDirectPaths()
            self.lock.lock()
            let curMap = self.derpMap
            self.lock.unlock()
            if let curMap { self.probeSTUNAllRegions(map: curMap) }
        }
        lock.lock()
        stunTimer?.cancel()
        stunTimer = t
        sawInitialPath = false
        lastPhysicalPathKey = ""
        lock.unlock()
        t.resume()

        let monitor = NWPathMonitor()
        monitor.pathUpdateHandler = { [weak self] path in
            guard let self else { return }
            let physIfs = path.availableInterfaces
                .map(\.name)
                .filter { !$0.hasPrefix("utun") && !$0.hasPrefix("lo") && !$0.hasPrefix("awdl") && !$0.hasPrefix("llw") }
                .sorted()
                .joined(separator: ",")
            let pathKey = "\(path.status)|\(PhysicalPath.shared.index)|\(physIfs)"
            self.lock.lock()
            let isFirst = !self.sawInitialPath
            self.sawInitialPath = true
            let changed = (pathKey != self.lastPhysicalPathKey)
            self.lastPhysicalPathKey = pathKey
            let curMap = self.derpMap
            let active = self.running
            if !isFirst && active && changed {
                self.stunPublicEndpoints.removeAll()
                self.regionRTTs.removeAll()
            }
            self.lock.unlock()
            guard !isFirst, active, changed else { return }
            self.udpTransport.rebindPhysicalInterface()
            self.udpTransport.clearResolvedCache()
            self.refreshLocalEndpoints(forceNotify: true)
            self.requestNATPMPMapping()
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
        let isHandshakeInit = (datagram.count == WGConstants.initiationSize || datagram.count == WGConstants.hybridInitiationSize)
            && (datagram.readLE32(at: 0) & WGConstants.messageTypeMask) == WGConstants.msgInitiation
        lock.lock()
        let onlyDERP = derpOnly
        let pState = pathStates[dstNodeKey]
        let info = peersByNodeKey[dstNodeKey]
        let home = homeRegionID
        if isHandshakeInit {
            // 缓存最近一次在途 WG Handshake Initiation（兼容 148B 标准握手与 1348B 后量子混合握手），
            // DERP 就绪或切入直连时立即重发，消除冷启动 5s 握手冷却。
            lastInitiation[dstNodeKey] = (datagram, now)
        }
        let shouldRenewDirect = !onlyDERP
            && (pState?.isDirect == true)
            && pState?.directEndpoint != nil
            && now.timeIntervalSince(pState?.directLastPong ?? .distantPast) >= 15
            && now.timeIntervalSince(pState?.lastProbeSentAt ?? .distantPast) >= 5
        if shouldRenewDirect {
            pathStates[dstNodeKey]?.lastProbeSentAt = now
        }
        lock.unlock()

        let targetRegion = (info?.homeDERP ?? 0) > 0 ? info!.homeDERP : home
        if !onlyDERP, let state = pState, state.isDirect, let directEP = state.directEndpoint {
            udpTransport.send(datagram, to: directEP)
            // 对齐官方 magicsock：Handshake Initiation 同时经 DERP 双发，
            // 避免 NAT 映射失效或半开时卡在 30s 直连缓存窗口内无法重握。
            if isHandshakeInit, targetRegion > 0 {
                ensureDERPConnected(regionID: targetRegion, preferred: targetRegion == home)
                lock.lock()
                let client = derpClients[targetRegion]
                lock.unlock()
                client?.sendPacket(datagram, toNodeKey: dstNodeKey)
            }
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
        let ft = homeFallbackTimer; homeFallbackTimer = nil
        let mon = pathMonitor; pathMonitor = nil
        let clients = Array(derpClients.values)
        derpClients.removeAll()
        pendingSTUN.removeAll()
        pendingDiscoPings.removeAll()
        lastInitiation.removeAll()
        lastCallMeMaybeSentAt.removeAll()
        wgReceiveHandler = nil
        lock.unlock()

        t?.cancel()
        ft?.cancel()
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
        let client = TSDERPClient(
            regionID: regionID,
            host: node.HostName,
            dialHost: node.effectiveIPv4,
            port: node.effectiveDERPPort,
            certName: node.CertName,
            insecureForTests: node.InsecureForTests == true,
            nodeKey: nodeKey,
            preferred: preferred
        )
        derpClients[regionID] = client
        lock.unlock()

        client.start(
            onReady: { [weak self] readyRegion in
                self?.flushPendingInitiations(forRegion: readyRegion)
            },
            onPacket: { [weak self] srcNodeKey, payload in
                self?.handleDERPPacket(srcNodeKey: srcNodeKey, payload: payload, regionID: regionID)
            },
            onPeerGone: { [weak self] goneNodeKey in
                guard let self else { return }
                self.lock.lock()
                self.lastInitiation.removeValue(forKey: goneNodeKey)
                self.lock.unlock()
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

    /// DERP 通道就绪时，立即补发 5 秒内因冷启动（尚未选出 HomeDERP 或 DERP 未就绪）滞留的 WG Handshake Initiation。
    private func flushPendingInitiations(forRegion regionID: Int) {
        let now = Date()
        var toSend: [(Data, Data)] = []
        lock.lock()
        let client = derpClients[regionID]
        let home = homeRegionID
        for (nodeKey, cached) in lastInitiation {
            guard now.timeIntervalSince(cached.sentAt) < 5.0 else { continue }
            let peerHome = peersByNodeKey[nodeKey]?.homeDERP ?? 0
            let effectiveRegion = peerHome > 0 ? peerHome : home
            if effectiveRegion == regionID {
                toSend.append((nodeKey, cached.datagram))
            }
        }
        lock.unlock()
        guard let client, !toSend.isEmpty else { return }
        for (nodeKey, initPkt) in toSend {
            client.sendPacket(initPkt, toNodeKey: nodeKey)
        }
    }

    private func handleDERPPacket(srcNodeKey: Data, payload: Data, regionID: Int) {
        if isDiscoPacket(payload) {
            handleDiscoPacket(payload, fromUDP: nil, viaDERPSource: srcNodeKey, viaDERPRegion: regionID)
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
            handleDiscoPacket(datagram, fromUDP: srcEP, viaDERPSource: nil, viaDERPRegion: nil)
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

    private func handleDiscoPacket(_ packet: Data, fromUDP srcEP: WGEndpoint?, viaDERPSource: Data?, viaDERPRegion: Int?) {
        let base = packet.startIndex
        let senderDiscoPub = Data(packet[(base + 6)..<(base + 38)])
        let nonce = Data(packet[(base + 38)..<(base + 62)])
        let boxed = Data(packet[(base + 62)..<packet.endIndex])

        lock.lock()
        let peer = peersByDiscoKey[senderDiscoPub]
        let shared = sharedDiscoKeys[senderDiscoPub]
        let onlyDERP = derpOnly
        lock.unlock()

        guard let peer, let shared,
              let plain = TSNaClBox.open(ciphertextWithTag: boxed, nonce24: nonce, sharedKey: shared),
              plain.count >= 2 else {
            return
        }

        let msgType = plain[plain.startIndex]
        let body = Data(plain.dropFirst(2))

        switch msgType {
        case Self.discoPing:
            guard body.count >= 12 else { return }
            let txID = Data(body.prefix(12))
            if let srcEP {
                guard !onlyDERP else { return }
                if let pong = buildDiscoPong(txID: txID, srcEP: srcEP, sharedKey: shared) {
                    udpTransport.send(pong, to: srcEP)
                }
                recordDirectPath(nodeKey: peer.nodePublicKey, endpoint: srcEP, rtt: nil)
            } else if let regionID = viaDERPRegion, regionID > 0 {
                // 对齐官方 magicsock：经 DERP 收到的 DISCO Ping（如 `tailscale ping`）经由 DERP 回 Pong，
                // Pong.Src 填 DerpMagicIPAddr (127.3.3.40) + regionID。
                let derpSrc = WGEndpoint.udp(host: "127.3.3.40", port: UInt16(clamping: regionID))
                if let pong = buildDiscoPong(txID: txID, srcEP: derpSrc, sharedKey: shared) {
                    let dstKey = viaDERPSource ?? peer.nodePublicKey
                    let replyRegion = peer.homeDERP > 0 ? peer.homeDERP : regionID
                    ensureDERPConnected(regionID: replyRegion, preferred: replyRegion == currentHomeRegion)
                    lock.lock()
                    let client = derpClients[replyRegion] ?? derpClients[regionID]
                    lock.unlock()
                    client?.sendPacket(pong, toNodeKey: dstKey)
                }
            }

        case Self.discoPong:
            guard !onlyDERP, body.count >= 30, let srcEP else { return }
            let txID = Data(body.prefix(12))
            let now = Date()
            lock.lock()
            let probe = pendingDiscoPings.removeValue(forKey: txID)
            lock.unlock()
            let rtt = probe.map { now.timeIntervalSince($0.sentAt) }
            recordDirectPath(nodeKey: peer.nodePublicKey, endpoint: srcEP, rtt: rtt)

            // 从 Pong.Src (body[12..<30]) 学习对端看到的本机公网映射地址（即使 STUN 3478 被网络屏蔽也能拿到公网端点供双 NAT 打洞）
            if let reflected = parseAddrPort18(Data(body[body.startIndex + 12 ..< body.startIndex + 30])),
               case let .udp(host, port) = reflected,
               Self.isPublicUnicastIP(host), port > 0 {
                let epStr = reflected.description
                lock.lock()
                let inserted = stunPublicEndpoints.insert(epStr).inserted
                lock.unlock()
                if inserted {
                    Diag.log("ts", "从 DISCO Pong 学习到本机公网映射地址 -> \(epStr)")
                    refreshLocalEndpoints(forceNotify: true)
                }
            }

        case Self.discoCallMeMaybe:
            guard !onlyDERP else { return }
            let now = Date()
            var off = body.startIndex
            while off + 18 <= body.endIndex {
                if let ep = parseAddrPort18(Data(body[off..<(off + 18)])) {
                    if let (ping, txID) = buildDiscoPing(sharedKey: shared) {
                        lock.lock()
                        pendingDiscoPings[txID] = DiscoPingProbe(nodeKey: peer.nodePublicKey, endpoint: ep, sentAt: now)
                        lock.unlock()
                        udpTransport.send(ping, to: ep)
                    }
                }
                off += 18
            }
            // 若当前尚未直连，回发一次 CallMeMaybe 让对端同步拿到本机最新公网映射端口（双向同时打洞）
            let shouldReciprocate: Bool
            let targetRegion: Int
            lock.lock()
            let isAlreadyDirect = pathStates[peer.nodePublicKey]?.isDirect == true
            let lastCMM = lastCallMeMaybeSentAt[peer.nodePublicKey] ?? .distantPast
            if !isAlreadyDirect && now.timeIntervalSince(lastCMM) >= 3.0 {
                lastCallMeMaybeSentAt[peer.nodePublicKey] = now
                shouldReciprocate = true
            } else {
                shouldReciprocate = false
            }
            targetRegion = peer.homeDERP > 0 ? peer.homeDERP : homeRegionID
            lock.unlock()
            if shouldReciprocate, targetRegion > 0, let cmm = buildDiscoCallMeMaybe(sharedKey: shared) {
                ensureDERPConnected(regionID: targetRegion, preferred: targetRegion == currentHomeRegion)
                lock.lock()
                let client = derpClients[targetRegion]
                lock.unlock()
                client?.sendPacket(cmm, toNodeKey: peer.nodePublicKey)
            }
        default:
            break
        }
    }

    private static func isPublicUnicastIP(_ host: String) -> Bool {
        var v4 = in_addr()
        if host.withCString({ inet_pton(AF_INET, $0, &v4) }) == 1 {
            let ip = UInt32(bigEndian: v4.s_addr)
            let a = (ip >> 24) & 0xFF
            let b = (ip >> 16) & 0xFF
            if a == 0 || a == 10 || a == 127 { return false }
            if a == 100 && (b >= 64 && b <= 127) { return false } // CGNAT
            if a == 169 && b == 254 { return false }              // link-local
            if a == 172 && (b >= 16 && b <= 31) { return false }  // RFC1918
            if a == 192 && b == 168 { return false }              // RFC1918
            if a >= 224 { return false }                          // multicast/reserved
            return true
        }
        var v6 = in6_addr()
        if host.withCString({ inet_pton(AF_INET6, $0, &v6) }) == 1 {
            let bytes = withUnsafeBytes(of: &v6) { Array($0) }
            if bytes[0] == 0xfe && (bytes[1] & 0xc0) == 0x80 { return false } // link-local
            if (bytes[0] & 0xfe) == 0xfc { return false }                     // ULA fc00::/7
            if bytes[0] == 0xff { return false }                              // multicast
            if bytes.prefix(15).allSatisfy({ $0 == 0 }) { return false }      // :: / ::1
            return true
        }
        return false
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

    /// 后台空闲期间为当前已直连对端定期发送 DISCO Ping，保持直连路径与 NAT 映射不过期。
    private func renewActiveDirectPaths() {
        let now = Date()
        var targets: [(nodeKey: Data, endpoint: WGEndpoint, sharedKey: Data)] = []
        lock.lock()
        guard running, !derpOnly else { lock.unlock(); return }
        for (nodeKey, state) in pathStates {
            guard state.isDirect,
                  let ep = state.directEndpoint,
                  now.timeIntervalSince(state.directLastPong) >= 15,
                  now.timeIntervalSince(state.lastProbeSentAt) >= 5,
                  let discoPub = peersByNodeKey[nodeKey]?.discoPublicKey,
                  let shared = sharedDiscoKeys[discoPub] else { continue }
            pathStates[nodeKey]?.lastProbeSentAt = now
            targets.append((nodeKey, ep, shared))
        }
        lock.unlock()
        for t in targets {
            if let (ping, txID) = buildDiscoPing(sharedKey: t.sharedKey) {
                lock.lock()
                pendingDiscoPings[txID] = DiscoPingProbe(nodeKey: t.nodeKey, endpoint: t.endpoint, sentAt: now)
                lock.unlock()
                udpTransport.send(ping, to: t.endpoint)
            }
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
        udpTransport.rebindPhysicalInterface()
        guard let regions = map.Regions else { return }
        let now = Date()
        var targets: [(regionID: Int, host: String, port: UInt16)] = []
        for (_, region) in regions {
            guard let node = region.Nodes?.first(where: { $0.effectiveSTUNPort != nil }),
                  let stunPort = node.effectiveSTUNPort else { continue }
            let host = node.effectiveDialHost
            guard !host.isEmpty else { continue }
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
        let map = derpMap
        var homeChanged = false
        var chosenRegion = homeRegionID
        var chosenRTT = rtt
        var chosenCode = ""
        if let map, let best = bestDERPRegionLocked(map: map) {
            let currentRTT = homeRegionID > 0 ? regionRTTs[homeRegionID] : nil
            let shouldSwitch: Bool
            if homeRegionID == 0 || currentRTT == nil {
                shouldSwitch = true
            } else if best.regionID != homeRegionID, let cur = currentRTT {
                // 迟滞阈值 15ms，避免多个近邻 DERP 之间频繁抖动
                shouldSwitch = (best.rtt + 0.015 < cur)
            } else {
                shouldSwitch = false
            }
            if shouldSwitch {
                homeRegionID = best.regionID
                chosenRegion = best.regionID
                chosenRTT = best.rtt
                chosenCode = map.Regions?["\(best.regionID)"]?.RegionCode ?? "derp-\(best.regionID)"
                homeChanged = true
                homeFallbackTimer?.cancel()
                homeFallbackTimer = nil
            }
        }
        let addedPublic = stunPublicEndpoints.insert(resp.mappedEndpoint).inserted
        let homeCb = onHomeDERPChanged
        lock.unlock()

        if homeChanged {
            Diag.log("ts", "STUN 选优 HomeDERP -> region=\(chosenRegion)(\(chosenCode)) rtt=\(Int(chosenRTT * 1000))ms public=\(resp.mappedEndpoint)")
            ensureDERPConnected(regionID: chosenRegion, preferred: true)
            homeCb?(chosenRegion)
        }
        if addedPublic || homeChanged {
            refreshLocalEndpoints(forceNotify: true)
        }
    }

    /// STUN（UDP 3478）全部无响应时，通过物理网卡直连 TCP 建连测量 DERP 延迟（1 RTT，比 HTTPS /derp/latency-check 更快且完全绕过 utun）。
    private func probeDERPTCPFallback(map: TSControlTypes.DERPMap) {
        guard let regions = map.Regions else { return }
        let usable = regions.values.filter { $0.canServeDERP && $0.Avoid != true }
        let custom = usable.filter { $0.RegionID >= 900 }.sorted { $0.RegionID < $1.RegionID }
        let official = usable.filter { $0.RegionID < 900 }.sorted { $0.RegionID < $1.RegionID }.prefix(6)
        let candidates = Array(custom) + Array(official)
        guard !candidates.isEmpty else { return }

        let probeQueue = DispatchQueue.global(qos: .utility)
        for region in candidates {
            guard let node = region.Nodes?.first(where: { $0.STUNOnly != true }) else { continue }
            let host = node.effectiveDialHost
            guard !host.isEmpty else { continue }
            let port = node.effectiveDERPPort
            let rid = region.RegionID
            let code = region.RegionCode ?? "derp-\(rid)"
            let sentAt = Date()
            DirectEgress.dial(host: host, port: port, queue: probeQueue) { [weak self] result in
                guard let self else { return }
                guard case let .success(stream) = result else { return }
                stream.cancel()
                let rtt = Date().timeIntervalSince(sentAt)
                self.recordTCPDERPProbeRTT(regionID: rid, code: code, rtt: rtt)
            }
        }
    }

    private func recordTCPDERPProbeRTT(regionID: Int, code: String, rtt: TimeInterval) {
        lock.lock()
        guard running else { lock.unlock(); return }
        regionRTTs[regionID] = rtt
        guard let map = derpMap, let best = bestDERPRegionLocked(map: map) else {
            lock.unlock()
            return
        }
        let currentRTT = homeRegionID > 0 ? regionRTTs[homeRegionID] : nil
        let shouldSwitch: Bool
        if homeRegionID == 0 || currentRTT == nil {
            shouldSwitch = true
        } else if best.regionID != homeRegionID, let cur = currentRTT {
            shouldSwitch = (best.rtt + 0.015 < cur)
        } else {
            shouldSwitch = false
        }
        var homeChanged = false
        var chosenRegion = homeRegionID
        var chosenCode = code
        if shouldSwitch {
            homeRegionID = best.regionID
            chosenRegion = best.regionID
            chosenCode = map.Regions?["\(best.regionID)"]?.RegionCode ?? "derp-\(best.regionID)"
            homeChanged = true
            homeFallbackTimer?.cancel()
            homeFallbackTimer = nil
        }
        let homeCb = onHomeDERPChanged
        lock.unlock()

        if homeChanged {
            Diag.log("ts", "TCP 选优 HomeDERP -> region=\(chosenRegion)(\(chosenCode)) rtt=\(Int(best.rtt * 1000))ms")
            ensureDERPConnected(regionID: chosenRegion, preferred: true)
            homeCb?(chosenRegion)
            refreshLocalEndpoints(forceNotify: true)
        }
    }

    /// 轻量 NAT-PMP (RFC 6886) 自动端口映射：向默认网关 UDP:5351 请求公网 IP 与本机 WireGuard UDP 端口映射。
    private func requestNATPMPMapping() {
        let localPort = udpTransport.boundPort4
        guard localPort > 0 else { return }
        DispatchQueue.global(qos: .utility).async { [weak self] in
            guard let self, let gw = Self.defaultIPv4Gateway() else { return }
            guard let transport = DirectUDPTransport(host: gw, port: 5351) else { return }
            defer { transport.close() }

            // Step 1: External Address Request (version=0, op=0)
            let extReq = Data([0x00, 0x00])
            guard transport.send(extReq, host: gw, port: 5351) == nil,
                  let extResp = transport.receive(),
                  extResp.payload.count >= 12,
                  extResp.payload[0] == 0x00, extResp.payload[1] == 0x80,
                  extResp.payload[2] == 0x00, extResp.payload[3] == 0x00 else { return }
            let extIP = "\(extResp.payload[8]).\(extResp.payload[9]).\(extResp.payload[10]).\(extResp.payload[11])"
            guard Self.isPublicUnicastIP(extIP) else { return }

            // Step 2: Map UDP Port Request (version=0, op=1, internalPort, externalPort, lifetime=3600s)
            var mapReq = Data(capacity: 12)
            mapReq.append(contentsOf: [0x00, 0x01, 0x00, 0x00])
            mapReq.append(UInt8(localPort >> 8)); mapReq.append(UInt8(localPort & 0xFF))
            mapReq.append(UInt8(localPort >> 8)); mapReq.append(UInt8(localPort & 0xFF))
            let lifetime: UInt32 = 3600
            mapReq.append(UInt8((lifetime >> 24) & 0xFF))
            mapReq.append(UInt8((lifetime >> 16) & 0xFF))
            mapReq.append(UInt8((lifetime >> 8) & 0xFF))
            mapReq.append(UInt8(lifetime & 0xFF))
            guard transport.send(mapReq, host: gw, port: 5351) == nil,
                  let mapResp = transport.receive(),
                  mapResp.payload.count >= 16,
                  mapResp.payload[0] == 0x00, mapResp.payload[1] == 0x81,
                  mapResp.payload[2] == 0x00, mapResp.payload[3] == 0x00 else { return }
            let mappedPort = (UInt16(mapResp.payload[10]) << 8) | UInt16(mapResp.payload[11])
            guard mappedPort > 0 else { return }
            let ep = "\(extIP):\(mappedPort)"
            self.lock.lock()
            let inserted = self.stunPublicEndpoints.insert(ep).inserted
            self.lock.unlock()
            if inserted {
                Diag.log("ts", "NAT-PMP 端口映射成功 -> \(ep) (local=\(localPort), gw=\(gw))")
                self.refreshLocalEndpoints(forceNotify: true)
            }
        }
    }

    private static func defaultIPv4Gateway() -> String? {
        guard let store = SCDynamicStoreCreate(nil, "FlameTSNATPMP" as CFString, nil, nil),
              let dict = SCDynamicStoreCopyValue(store, "State:/Network/Global/IPv4" as CFString) as? [String: Any],
              let router = dict["Router"] as? String, !router.isEmpty else {
            return nil
        }
        return router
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
