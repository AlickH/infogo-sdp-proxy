import Foundation
import FlameShared
import NetworkExtension

/// 原生 Swift + C Tailscale 运行时（实现 `TailscaleRuntime`，彻底替代 `Tools/TSBridgeRuntime.swift` 与 `tsnet`）。
///
/// 组装：
/// - `TSStateStore`（App Group 持久化密钥与登录态）
/// - `TSControlClient`（`ts2021` 官方控制面：register / map 流 / SSO / AuthKey / Hostname / RoutableIPs）
/// - `TSMagicTransport`（DERP v2 中继 + DISCO 直连打洞 + `derp-only` 开关）
/// - `NativeWGDevice`（复用 Phase 1 原生 WireGuard 数据面）
/// - `TSMagicDNS`（本地 `100.100.100.100:53` A/AAAA 应答 + 双栈 IPv6 优先）
/// - `TSInboundFilter`（`allow-peer-access` 五元组状态过滤 + `idle-keepalive` 空闲保活）
final class NativeTSRuntime: TailscaleRuntime, @unchecked Sendable {
    private let flow: NEPacketTunnelFlow
    private let ownsFlow: Bool
    private let handle: Int32

    private let lock = NSLock()
    private var stateStore: TSStateStore?
    private var controlClient: TSControlClient?
    private var magicTransport: TSMagicTransport?
    private var wgDevice: NativeWGDevice?
    private let magicDNS = TSMagicDNS()
    private let inboundFilter = TSInboundFilter(allowPeerAccess: true)

    private var outboundHandler: ((Data) -> Void)?
    /// 四层模式协议栈提供者（由 TSEngine 注入）：明文回包先经栈终结、
    /// MagicDNS 回复优先喂栈，未被栈消费的包不再写回 utun。
    var l4StackProvider: (() -> TunnelNetstack?)?
    private var applySettingsRef: ((NEPacketTunnelNetworkSettings, @escaping (Error?) -> Void) -> Void)?
    private var currentConfig: [String: Any] = [:]

    // 运行时快照（用于输出与 TSManager / TSEngine 完全兼容的 JSON）
    private var backendState = "Stopped"
    private var authURL = ""
    private var lastError = ""
    private var netMap = TSControlClient.NetMapSnapshot()
    private var activeExitNodeID: String?
    private var activeExitNodeIPs: [String] = []
    private var acceptRoutes = false
    private var acceptDNS = true
    private var preferIPv6 = false
    private var derpOnly = false
    private var idleKeepaliveSeconds: TimeInterval = 0
    private var idleTimer: DispatchSourceTimer?
    private var activeProbeStack: WGNetstack?
    private var stopped = false

    init(packetFlow: NEPacketTunnelFlow, handle: Int32 = 0, ownsFlow: Bool = false) {
        self.flow = packetFlow
        self.handle = handle
        self.ownsFlow = ownsFlow
    }

    deinit { stop {} }

    func setOutboundHandler(_ handler: @escaping (Data) -> Void) {
        lock.lock(); outboundHandler = handler; lock.unlock()
    }

    func deliver(_ packet: Data) {
        inboundFilter.recordOutbound(packet)

        // 拦截本地 MagicDNS 查询（100.100.100.100:53）：支持本地记录、ExtraRecords、PTR 与 Split DNS 异步转发
        if acceptDNS {
            switch magicDNS.handleOutboundPacketResult(packet) {
            case .immediateReply(let reply):
                emitOutbound(reply)
                return
            case .forwardedAsync:
                return
            case .notMagicDNS:
                break
            }
        }

        lock.lock()
        let dev = wgDevice
        lock.unlock()
        dev?.deliverInboundIPPacket(packet)
    }

    /// 四层模式栈的发送路径：与 `deliver` 同源（过滤器登记 + MagicDNS 拦截），
    /// 但 MagicDNS 同步回复喂回协议栈命中会话，而不是写回 utun。
    /// 设备每次动态读取，logout 重建设备后自动跟随。
    func sendFromStack(_ packet: Data) {
        inboundFilter.recordOutbound(packet)
        if acceptDNS {
            switch magicDNS.handleOutboundPacketResult(packet) {
            case .immediateReply(let reply):
                emitToStack(reply)
                return
            case .forwardedAsync:
                return
            case .notMagicDNS:
                break
            }
        }
        lock.lock()
        let dev = wgDevice
        lock.unlock()
        dev?.deliverInboundIPPacket(packet)
    }

    /// 协议栈优先消费回复包（MagicDNS 同步/异步回复）；未命中回落原有写回路径。
    private func emitToStack(_ packet: Data) {
        if let stack = l4StackProvider?(), stack.handleInboundIPPacket(packet) {
            return
        }
        emitOutbound(packet)
    }

    /// 设备明文包入口（启动与 logout 重建共用）：探测栈 → 入站过滤 → 四层栈，
    /// 未被终结的包丢弃（四层模式下虚拟地址没有 utun 接口地址）。
    private func handlePlaintext(_ plaintext: Data) {
        if let probe = activeProbeStackSnapshot(), probe.handleInboundIPPacket(plaintext) {
            return
        }
        guard inboundFilter.shouldAllowInbound(plaintext) else { return }
        if let stack = l4StackProvider?(), stack.handleInboundIPPacket(plaintext) {
            return
        }
    }

    func start(configuration: [String: Any],
               applySettings: @escaping (NEPacketTunnelNetworkSettings, @escaping (Error?) -> Void) -> Void,
               completion: @escaping (Error?) -> Void) {
        lock.lock()
        self.currentConfig = configuration
        self.applySettingsRef = applySettings
        self.stopped = false
        self.backendState = "Starting"
        self.lastError = ""
        lock.unlock()

        let dir = resolveStateDir(configuration: configuration)
        let store = TSStateStore(stateDir: dir)
        let opts = parseOptions(configuration)

        let transport = TSMagicTransport(nodeKey: store.nodeKey, discoKey: store.discoKey, derpOnly: opts.derpOnly)
        let device: NativeWGDevice
        do {
            device = try NativeWGDevice(
                privateKeyBytes: store.nodeKey.privateKeyData,
                transport: transport,
                allowEndpointRoaming: false
            )
        } catch {
            completion(error)
            return
        }

        magicDNS.setAsyncReplyHandler { [weak self] reply in
            self?.emitToStack(reply)
        }
        let ctrlCfg = makeControlConfig(from: configuration, opts: opts)
        let ctrl = TSControlClient(stateStore: store, config: ctrlCfg)
        transport.onEndpointsChanged = { [weak ctrl] eps, homeDERP in
            ctrl?.updateEndpoints(eps, preferredDERP: homeDERP)
        }
        transport.onHomeDERPChanged = { [weak self] _ in
            guard let self else { return }
            self.lock.lock()
            let apply = self.applySettingsRef
            self.lock.unlock()
            let dummy = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "100.100.100.100")
            apply?(dummy) { _ in }
        }

        lock.lock()
        self.stateStore = store
        self.magicTransport = transport
        self.wgDevice = device
        self.controlClient = ctrl
        self.acceptRoutes = opts.acceptRoutes
        self.acceptDNS = opts.acceptDNS
        self.preferIPv6 = opts.preferIPv6
        self.derpOnly = opts.derpOnly
        self.idleKeepaliveSeconds = opts.idleKeepalive
        self.inboundFilter.setAllowPeerAccess(opts.allowPeerAccess)
        lock.unlock()

        do {
            try device.start { [weak self] plaintext in
                self?.handlePlaintext(plaintext)
            }
        } catch {
            completion(error)
            return
        }

        ctrl.start { [weak self] event in
            self?.handleControlEvent(event)
        }

        startIdleMonitorIfNeeded()
        completion(nil)
    }

    /// 运行期热更新配置选项（hostname / exit-node / accept-routes / accept-dns / derp-only / allow-peer-access / advertise-*）。
    func reconfigure(_ configuration: [String: Any]) {
        let opts = parseOptions(configuration)
        lock.lock()
        currentConfig = configuration
        acceptRoutes = opts.acceptRoutes
        acceptDNS = opts.acceptDNS
        preferIPv6 = opts.preferIPv6
        derpOnly = opts.derpOnly
        idleKeepaliveSeconds = opts.idleKeepalive
        let transport = magicTransport
        let ctrl = controlClient
        let snapshot = netMap
        lock.unlock()

        inboundFilter.setAllowPeerAccess(opts.allowPeerAccess)
        transport?.setDERPOnly(opts.derpOnly)
        ctrl?.updateConfig(makeControlConfig(from: configuration, opts: opts), triggerMapRefresh: true)
        applyNetMapToWireGuard(snapshot)
        startIdleMonitorIfNeeded()
    }

    /// 全局递增句柄分配器（替代 `TsbridgeNewDevice()`）。
    private static let handleLock = NSLock()
    nonisolated(unsafe) private static var nextHandle: Int32 = 1

    static func allocateHandle() -> Int32 {
        handleLock.lock()
        defer { handleLock.unlock() }
        let h = nextHandle
        nextHandle &+= 1
        return h
    }

    /// 运行期 JSON 选项更新（替代 `TsbridgeDeviceConfigurePrefs`）。
    @discardableResult
    func configurePrefs(json: String) -> Bool {
        guard let data = json.data(using: .utf8),
              let patch = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return false
        }
        lock.lock()
        var merged = currentConfig
        for (k, v) in patch { merged[k] = v }
        lock.unlock()
        reconfigure(merged)
        return true
    }

    /// 测量到指定 tailnet 对端 IP 的连通耗时（用户态 TCP 探测）。
    func probeLatency(target: String, timeoutMS: Int = 3000) -> Double? {
        lock.lock()
        let dev = wgDevice
        let selfIP = (netMap.selfIPs.first { !$0.contains(":") })
            ?? (stateStore?.cachedSelfIPs.first { !$0.contains(":") })
        lock.unlock()
        guard let dev, let selfIP,
              let stack = WGNetstack(localAddress: selfIP, dnsServers: [], mtu: 1280,
                                     consumeUnmatchedInbound: false,
                                     sendIPPacket: { pkt in
                  dev.deliverInboundIPPacket(pkt)
              }) else { return nil }
        lock.lock()
        activeProbeStack = stack
        lock.unlock()
        defer {
            lock.lock()
            if activeProbeStack === stack { activeProbeStack = nil }
            lock.unlock()
            stack.stop()
        }
        let start = Date()
        let sema = DispatchSemaphore(value: 0)
        final class Box: @unchecked Sendable { var ok = false }
        let box = Box()
        stack.dialTCP(host: target, port: 80, timeout: Double(timeoutMS) / 1000.0) { result in
            if case .success(let conn) = result {
                box.ok = true
                conn.cancel()
            }
            sema.signal()
        }
        _ = sema.wait(timeout: .now() + .milliseconds(timeoutMS + 200))
        return box.ok ? Date().timeIntervalSince(start) : nil
    }

    func statusJSON() -> Data? {
        lock.lock()
        let state = backendState
        let aURL = authURL
        let errStr = lastError
        let nm = netMap
        let cachedIPs = stateStore?.cachedSelfIPs ?? []
        let cachedTailnet = stateStore?.cachedTailnet ?? ""
        let dev = wgDevice
        let transport = magicTransport
        let exitID = activeExitNodeID
        let exitIPs = activeExitNodeIPs
        lock.unlock()

        let selfIPs = nm.selfIPs.isEmpty ? cachedIPs : nm.selfIPs
        let tailnet = nm.tailnet.isEmpty ? cachedTailnet : nm.tailnet
        var peersArr: [[String: Any]] = []
        var peerRoutes: [String] = []
        var totalRx: UInt64 = 0
        var totalTx: UInt64 = 0

        for (_, p) in nm.peers {
            let cleanAddrs = (p.Addresses ?? []).compactMap { raw -> String? in
                let s = raw.split(separator: "/").first.map(String.init) ?? ""
                return s.isEmpty ? nil : s
            }
            let ip = cleanAddrs.first(where: { !$0.contains(":") }) ?? cleanAddrs.first ?? ""
            let ipv6 = cleanAddrs.first(where: { $0.contains(":") }) ?? ""
            let name = (p.Name ?? p.Hostinfo?.Hostname ?? ip).trimmingCharacters(in: CharacterSet(charactersIn: "."))
            let pubData = TSControlTypes.rawKeyData(p.Key)
            let directInfo = pubData.flatMap { transport?.peerPathDetails(nodeKey: $0) }
            var isHybridPQ = false
            var wgProtocol = ""
            var peerRx: UInt64 = 0
            var peerTx: UInt64 = 0
            var peerLastHandshake: Int64 = 0
            if let pubData, let wgPeer = dev?.peer(forPublicKey: pubData) {
                let snap = wgPeer.snapshot()
                peerRx = snap.rxBytes
                peerTx = snap.txBytes
                peerLastHandshake = snap.lastHandshakeUnixSec
                totalRx &+= snap.rxBytes
                totalTx &+= snap.txBytes
                isHybridPQ = snap.isHybrid
                if snap.lastHandshakeUnixSec > 0 {
                    wgProtocol = snap.isHybrid ? "wg-v1-ts-pqh-v1" : "wg-v1"
                }
            }
            var subnetRoutes: [String] = []
            if let pr = p.PrimaryRoutes {
                for r in pr {
                    if !peerRoutes.contains(r) { peerRoutes.append(r) }
                    if r != "0.0.0.0/0" && r != "::/0" && !subnetRoutes.contains(r) {
                        subnetRoutes.append(r)
                    }
                }
            }
            let isExitActive = (!exitIPs.isEmpty && cleanAddrs.contains(where: { exitIPs.contains($0) }))
                || (exitID != nil && (p.StableID == exitID || p.ID.map(String.init) == exitID))
            var peerObj: [String: Any] = [
                "name": name,
                "ip": ip,
                "online": p.Online ?? false,
                "direct": directInfo?.direct ?? false,
                "os": p.Hostinfo?.OS ?? "",
                "relay": (directInfo?.direct == true) ? "" : (directInfo?.relayCode ?? ""),
                "exitNodeOption": p.isExitNodeOption,
                "exitNodeActive": isExitActive,
                "protocol": wgProtocol,
                "hybridPQ": isHybridPQ,
                "rxBytes": Int64(peerRx),
                "txBytes": Int64(peerTx),
                "lastHandshake": peerLastHandshake,
            ]
            if !ipv6.isEmpty { peerObj["ipv6"] = ipv6 }
            if !subnetRoutes.isEmpty { peerObj["routes"] = subnetRoutes.sorted() }
            if let ep = directInfo?.endpoint, !ep.isEmpty { peerObj["endpoint"] = ep }
            if let rtt = directInfo?.rttMs { peerObj["latencyMs"] = rtt }
            peersArr.append(peerObj)
        }

        var obj: [String: Any] = [
            "backendState": state,
            "selfIPs": selfIPs,
            "authURL": aURL,
            "tailnet": tailnet,
            "peers": peersArr,
            "rxBytes": Int64(totalRx),
            "txBytes": Int64(totalTx),
            "peerRoutes": peerRoutes.sorted(),
        ]
        if !errStr.isEmpty { obj["error"] = errStr }
        if let exitID, !exitID.isEmpty {
            obj["exitNode"] = ["id": exitID, "online": true, "ips": exitIPs]
        }
        return try? JSONSerialization.data(withJSONObject: obj)
    }

    func logout() {
        lock.lock()
        let ctrl = controlClient
        let oldDev = wgDevice
        let oldTransport = magicTransport
        let store = stateStore
        let derpOnlyFlag = derpOnly
        netMap = TSControlClient.NetMapSnapshot()
        authURL = ""
        lastError = ""
        backendState = "NeedsLogin"
        lock.unlock()

        // 先由控制面注销旧 nodeKey 并轮换本地密钥，再重建使用新 nodeKey 的传输层与 WireGuard 设备
        ctrl?.logout()
        oldDev?.stop()
        oldTransport?.stop()

        guard let store else { return }
        let newTransport = TSMagicTransport(nodeKey: store.nodeKey, discoKey: store.discoKey, derpOnly: derpOnlyFlag)
        newTransport.onEndpointsChanged = { [weak ctrl] eps, homeDERP in
            ctrl?.updateEndpoints(eps, preferredDERP: homeDERP)
        }
        guard let newDevice = try? NativeWGDevice(
            privateKeyBytes: store.nodeKey.privateKeyData,
            transport: newTransport,
            allowEndpointRoaming: false
        ) else {
            return
        }
        lock.lock()
        guard !stopped else { lock.unlock(); return }
        self.magicTransport = newTransport
        self.wgDevice = newDevice
        lock.unlock()
        try? newDevice.start { [weak self] plaintext in
            self?.handlePlaintext(plaintext)
        }
    }

    private func activeProbeStackSnapshot() -> WGNetstack? {
        lock.lock(); defer { lock.unlock() }
        return activeProbeStack
    }

    var activeDERPOutboundTargets: [String] {
        lock.lock()
        let dm = netMap.derpMap
        let home = magicTransport?.currentHomeRegion ?? 0
        let peers = Array(netMap.peers.values)
        lock.unlock()

        guard let regions = dm?.Regions else { return [] }
        var regionIDs = Set<Int>()
        if home > 0 { regionIDs.insert(home) }
        for p in peers {
            if let r = p.effectiveHomeDERP, r > 0 { regionIDs.insert(r) }
        }
        var out: [String] = []
        for rid in regionIDs.sorted() {
            guard let nodes = regions["\(rid)"]?.Nodes else { continue }
            for n in nodes where n.STUNOnly != true {
                let port = n.DERPPort ?? 443
                let host = n.HostName
                let formatted = host.contains(":") && !host.hasPrefix("[") ? "[\(host)]" : host
                let target = "\(formatted):\(port)"
                if !out.contains(target) { out.append(target) }
            }
        }
        return out
    }

    func loginInteractive() {
        lock.lock()
        let ctrl = controlClient
        lock.unlock()
        ctrl?.requestInteractiveLogin()
    }

    func stop(completion: @escaping () -> Void) {
        lock.lock()
        stopped = true
        let timer = idleTimer; idleTimer = nil
        let ctrl = controlClient; controlClient = nil
        let dev = wgDevice; wgDevice = nil
        let transport = magicTransport; magicTransport = nil
        backendState = "Stopped"
        lock.unlock()

        timer?.cancel()
        ctrl?.stop()
        dev?.stop()
        transport?.stop()
        completion()
    }

    // MARK: - 控制面事件与拓扑下发

    private func handleControlEvent(_ event: TSControlClient.Event) {
        switch event {
        case .stateChanged(let st):
            Diag.log("ts", "控制面状态 -> \(st)")
            lock.lock(); backendState = st; lock.unlock()
        case .authURL(let url):
            Diag.log("ts", "收到交互式授权链接: \(url)")
            lock.lock(); authURL = url; backendState = "NeedsLogin"; lock.unlock()
        case .popBrowserURL(let url):
            // 控制面要求用户在浏览器打开该链接（登录过期等场景）：只暂存
            // 供 UI 展示，不切 backendState（与官方 PopBrowserURL 语义一致）。
            Diag.log("ts", "控制面要求打开链接: \(url)")
            lock.lock(); authURL = url; lock.unlock()
        case .error(let msg):
            Diag.log("ts", "控制面错误: \(msg)")
            lock.lock(); lastError = msg; lock.unlock()
        case .netMapUpdated(let snapshot):
            Diag.log("ts", "收到 NetMap 更新: selfIPs=\(snapshot.selfIPs.joined(separator: ",")) peers=\(snapshot.peers.count) tailnet=\(snapshot.tailnet)")
            lock.lock()
            let prevIPs = netMap.selfIPs
            let prevTailnet = netMap.tailnet
            netMap = snapshot
            backendState = "Running"
            authURL = ""
            lastError = ""
            let apply = applySettingsRef
            lock.unlock()

            applyNetMapToWireGuard(snapshot)
            if snapshot.selfIPs != prevIPs || snapshot.tailnet != prevTailnet {
                let dummy = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "100.100.100.100")
                apply?(dummy) { _ in }
            }
        }
    }

    private func applyNetMapToWireGuard(_ snapshot: TSControlClient.NetMapSnapshot) {
        lock.lock()
        let dev = wgDevice
        let transport = magicTransport
        let accRoutes = acceptRoutes
        let prefV6 = preferIPv6
        let exitTarget = (currentConfig["exit-node"] as? String) ?? (currentConfig["exitNode"] as? String) ?? ""
        lock.unlock()

        inboundFilter.updatePacketFilter(snapshot.packetFilter)
        if let dm = snapshot.derpMap {
            transport?.updateDERPMap(dm)
        }

        var pathInfos: [TSMagicTransport.PeerPathInfo] = []
        var dnsEntries: [(name: String, ips: [String])] = []
        if let selfNode = snapshot.selfNode, let name = selfNode.Name {
            dnsEntries.append((name: name, ips: snapshot.selfIPs))
        }

        var matchedExitID: String?
        var matchedExitIPs: [String] = []
        let normExit = exitTarget.trimmingCharacters(in: .whitespaces).lowercased()
        let autoExitTargetPubKey: Data? = normExit.hasPrefix("auto:")
            ? Self.selectAutoExitNode(expr: String(normExit.dropFirst(5)), peers: Array(snapshot.peers.values), transport: transport)
            : nil

        let selfAllowsHybrid = !(snapshot.selfNode?.hasCap(TSControlTypes.disableHybridHandshakesCap) ?? false)
        for (_, peer) in snapshot.peers {
            guard let pubData = TSControlTypes.rawKeyData(peer.Key) else { continue }
            let pubHex = WGCrypto.hex(from: pubData)
            let discoData = TSControlTypes.rawKeyData(peer.DiscoKey)
            let candidateEPs = (peer.Endpoints ?? []).compactMap(WGEndpoint.parse)
            let homeDERP = peer.effectiveHomeDERP ?? 0

            pathInfos.append(.init(
                nodePublicKey: pubData,
                discoPublicKey: discoData,
                homeDERP: homeDERP,
                candidateEndpoints: candidateEPs
            ))

            var allowed: [String] = []
            if let addrs = peer.Addresses { allowed.append(contentsOf: addrs) }
            if accRoutes, let pr = peer.PrimaryRoutes { allowed.append(contentsOf: pr) }

            let peerName = (peer.Name ?? peer.Hostinfo?.Hostname ?? "").trimmingCharacters(in: CharacterSet(charactersIn: "."))
            let peerPlainIPs = (peer.Addresses ?? []).map { $0.split(separator: "/").first.map(String.init) ?? $0 }
            if !peerName.isEmpty {
                dnsEntries.append((name: peerName, ips: peerPlainIPs))
            }

            // Exit Node 匹配（支持精确 IP、MagicDNS 名、以及 auto:any / auto:<country|city>）
            if !normExit.isEmpty, peer.isExitNodeOption {
                let shortName = peerName.split(separator: ".").first.map(String.init)?.lowercased() ?? ""
                let isMatched: Bool
                if let autoPub = autoExitTargetPubKey {
                    isMatched = (pubData == autoPub)
                } else {
                    isMatched = peerPlainIPs.contains(normExit) || peerName.lowercased() == normExit || shortName == normExit
                }
                if isMatched {
                    allowed.append("0.0.0.0/0")
                    allowed.append("::/0")
                    matchedExitID = peer.StableID ?? peer.ID.map(String.init) ?? pubHex
                    matchedExitIPs = peerPlainIPs
                }
            }

            dev?.upsertPeer(
                publicKey: pubData,
                endpoint: .virtual(id: pubHex),
                allowedIPs: allowed,
                persistentKeepalive: 25,
                hybridHandshake: selfAllowsHybrid && peer.supportsHybridHandshake
            )
        }

        lock.lock()
        activeExitNodeID = matchedExitID
        activeExitNodeIPs = matchedExitIPs
        lock.unlock()

        transport?.updatePeers(pathInfos)
        magicDNS.update(suffix: snapshot.tailnet, entries: dnsEntries, preferIPv6: prefV6, dnsConfig: snapshot.dnsConfig)
    }

    /// 对齐官方 `auto:any` / `auto:<country|city>` Exit Node 选择策略：优先在线、直连、Location.Priority 高的对端。
    private static func selectAutoExitNode(expr: String,
                                           peers: [TSControlTypes.NodeInfo],
                                           transport: TSMagicTransport?) -> Data? {
        let needle = expr.trimmingCharacters(in: .whitespaces).lowercased()
        guard !needle.isEmpty else { return nil }
        let candidates = peers.filter { p in
            guard p.isExitNodeOption, p.Online == true, TSControlTypes.rawKeyData(p.Key) != nil else { return false }
            if needle == "any" { return true }
            guard let loc = p.Hostinfo?.Location else { return false }
            let fields = [loc.CountryCode, loc.Country, loc.CityCode, loc.City]
                .compactMap { $0?.lowercased() }
            return fields.contains(needle)
        }
        let best = candidates.max { lhs, rhs in
            let lPub = TSControlTypes.rawKeyData(lhs.Key)
            let rPub = TSControlTypes.rawKeyData(rhs.Key)
            let lDirect = lPub.map { transport?.peerDirectStatus(nodeKey: $0).direct == true } ?? false
            let rDirect = rPub.map { transport?.peerDirectStatus(nodeKey: $0).direct == true } ?? false
            if lDirect != rDirect { return !lDirect && rDirect }
            let lPrio = lhs.Hostinfo?.Location?.Priority ?? 0
            let rPrio = rhs.Hostinfo?.Location?.Priority ?? 0
            if lPrio != rPrio { return lPrio < rPrio }
            return (lhs.ID ?? 0) > (rhs.ID ?? 0)
        }
        return best.flatMap { TSControlTypes.rawKeyData($0.Key) }
    }

    private func emitOutbound(_ packet: Data) {
        lock.lock()
        let cb = outboundHandler
        lock.unlock()
        if ownsFlow {
            let ver = (packet.first ?? 0) >> 4
            flow.writePackets([packet], withProtocols: [NSNumber(value: ver == 6 ? 30 : 2)])
        } else {
            cb?(packet)
        }
    }

    private func startIdleMonitorIfNeeded() {
        lock.lock()
        let old = idleTimer; idleTimer = nil
        let limit = idleKeepaliveSeconds
        lock.unlock()
        old?.cancel()
        guard limit > 0 else { return }

        let t = DispatchSource.makeTimerSource(queue: DispatchQueue.global(qos: .utility))
        t.schedule(deadline: .now() + 5, repeating: 5)
        t.setEventHandler { [weak self] in
            guard let self else { return }
            if Date().timeIntervalSince(self.inboundFilter.lastActivity) >= limit {
                self.stop {}
            }
        }
        lock.lock(); idleTimer = t; lock.unlock()
        t.resume()
    }

    // MARK: - 配置解析

    private struct ParsedOptions {
        var acceptRoutes = false
        var acceptDNS = true
        var preferIPv6 = false
        var derpOnly = false
        var allowPeerAccess = true
        var advertiseExitNode = false
        var advertiseRoutes: [String] = []
        var idleKeepalive: TimeInterval = 0
    }

    private func parseOptions(_ cfg: [String: Any]) -> ParsedOptions {
        func boolVal(_ keys: String..., default def: Bool) -> Bool {
            for k in keys {
                if let b = cfg[k] as? Bool { return b }
                if let s = cfg[k] as? String {
                    switch s.trimmingCharacters(in: .whitespaces).lowercased() {
                    case "true", "1", "yes", "on": return true
                    case "false", "0", "no", "off": return false
                    default: continue
                    }
                }
            }
            return def
        }
        var o = ParsedOptions()
        o.acceptRoutes = boolVal("accept-routes", "acceptRoutes", default: false)
        o.acceptDNS = boolVal("accept-dns", "acceptDNS", default: true)
        o.preferIPv6 = boolVal("prefer-ipv6", "preferIPv6", default: false)
        o.derpOnly = boolVal("derp-only", "derpOnly", default: false)
        o.advertiseExitNode = boolVal("advertise-exit-node", "advertiseExitNode", default: false)
        if let raw = (cfg["advertise-routes"] as? String) ?? (cfg["advertiseRoutes"] as? String) {
            o.advertiseRoutes = raw.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
        } else if let arr = (cfg["advertise-routes"] as? [String]) ?? (cfg["advertiseRoutes"] as? [String]) {
            o.advertiseRoutes = arr
        }
        // 开启通告 Exit Node 或通告路由时自动允许对端访问
        o.allowPeerAccess = (o.advertiseExitNode || !o.advertiseRoutes.isEmpty)
            ? true
            : boolVal("allow-peer-access", "allowPeerAccess", default: true)
        if let n = cfg["idle-keepalive"] as? Int, n > 0 {
            o.idleKeepalive = TimeInterval(n)
        } else if let s = cfg["idle-keepalive"] as? String, let n = Int(s.trimmingCharacters(in: .whitespaces)), n > 0 {
            o.idleKeepalive = TimeInterval(n)
        }
        return o
    }

    private func makeControlConfig(from cfg: [String: Any], opts: ParsedOptions) -> TSControlClient.Config {
        var routable = opts.advertiseRoutes
        if opts.advertiseExitNode {
            if !routable.contains("0.0.0.0/0") { routable.append("0.0.0.0/0") }
            if !routable.contains("::/0") { routable.append("::/0") }
        }
        return TSControlClient.Config(
            controlURL: (cfg["controlURL"] as? String) ?? (cfg["control-url"] as? String) ?? "https://controlplane.tailscale.com",
            hostname: (cfg["hostname"] as? String) ?? "",
            authKey: (cfg["authKey"] as? String) ?? (cfg["auth-key"] as? String) ?? "",
            ephemeral: (cfg["ephemeral"] as? Bool) ?? false,
            routableIPs: routable
        )
    }

    private func resolveStateDir(configuration: [String: Any]) -> String {
        if let custom = configuration["stateDir"] as? String, !custom.isEmpty {
            return custom
        }
        let fm = FileManager.default
        let base = fm.containerURL(forSecurityApplicationGroupIdentifier: SharedStore.groupID)
            ?? URL(fileURLWithPath: NSTemporaryDirectory(), isDirectory: true)
        let suffix = handle == 0 ? "tsnet" : "tsnet-\(handle)"
        return base.appendingPathComponent(suffix, isDirectory: true).path
    }
}
