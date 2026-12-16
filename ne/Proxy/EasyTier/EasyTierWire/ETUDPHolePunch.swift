import Darwin
import Foundation

// MARK: - NAT 类型辅助

extension UdpNATType {
    /// 官方 `UdpNatType::Open`：OpenInternet / NoPat。
    var isOpenNAT: Bool { self == .openInternet || self == .noPAT }
    var isHardSymmetricNAT: Bool { self == .symmetric || self == .symUDPFirewall }
    var isEasySymmetricNAT: Bool {
        self == .symmetricEasyInc || self == .symmetricEasyDec
    }
    var isSymmetricNAT: Bool { isHardSymmetricNAT || isEasySymmetricNAT }

    /// 官方 `is_symmetric_tcp_nat`：Symmetric / SymmetricEasyInc / SymmetricEasyDec。
    var isSymmetricTCPNAT: Bool { self == .symmetric || isEasySymmetricNAT }

    /// easy symmetric 的映射端口是递增还是递减。
    var easySymmetricIncremental: Bool? {
        switch self {
        case .symmetricEasyInc: return true
        case .symmetricEasyDec: return false
        default: return nil
        }
    }
}

/// 官方 `UdpPunchClientMethod`。
enum ETUDPPunchMethod {
    case none
    case coneToCone
    case symToCone
    case easySymToEasySym

    /// 与官方 `UdpNatType::get_punch_hole_method` 一一对应。
    static func choose(my: UdpNATType, peer: UdpNATType) -> ETUDPPunchMethod {
        if peer == .unknown {
            return my.isSymmetricNAT ? .symToCone : .coneToCone
        }
        if my == .unknown {
            return peer.isSymmetricNAT ? .none : .coneToCone
        }
        if my.isOpenNAT || peer.isOpenNAT { return .none }
        if my.isCone {
            return peer.isSymmetricNAT ? .none : .coneToCone
        }
        if my.isEasySymmetricNAT {
            if peer.isHardSymmetricNAT { return .none }
            if peer.isEasySymmetricNAT { return .easySymToEasySym }
            return .symToCone
        }
        if my.isHardSymmetricNAT {
            return peer.isSymmetricNAT ? .none : .symToCone
        }
        return .none
    }

    /// 官方 `can_punch_hole_as_client`：easy-sym 双方只让 peer id 小的一侧发起，
    /// 避免两端同时打洞。
    func canInitiate(myPeerID: UInt32, peerID: UInt32) -> Bool {
        switch self {
        case .none: return false
        case .coneToCone, .symToCone: return true
        case .easySymToEasySym: return myPeerID < peerID
        }
    }
}

// MARK: - 打洞监听

/// 官方 `UdpHolePunchListener`：一个绑在随机端口上的 UDP socket，
/// 既用于向对端发打洞包，也用于 accept 对端打洞成功后拨进来的 Syn。
final class ETUDPPunchListener: @unchecked Sendable {
    let socket: UDPSocket
    let transport: ETUDPTransport
    let mapped: TransportEndpoint
    /// 官方 `port_mapping_lease`：为自身端口申请的 NAT-PMP/UPnP 映射租约（无则 nil）。
    let portMappingLease: NATPortMappingResult?
    private weak var engine: ETWireEngine?
    private let stateLock = NSLock()
    private var lastActive = Date()
    private var connCount = 0
    private var closed = false

    var hasPortMappingLease: Bool { portMappingLease != nil }

    init(
        engine: ETWireEngine,
        socket: UDPSocket,
        transport: ETUDPTransport,
        mapped: TransportEndpoint,
        portMappingLease: NATPortMappingResult? = nil
    ) {
        self.engine = engine
        self.socket = socket
        self.transport = transport
        self.mapped = mapped
        self.portMappingLease = portMappingLease
        transport.start()
        let thread = Thread { [weak self] in
            self?.acceptLoop()
        }
        thread.name = "et-punch-accept-\(mapped.port)"
        thread.start()
    }

    var isRunning: Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        return !closed
    }

    var lastActiveTime: Date {
        stateLock.lock()
        defer { stateLock.unlock() }
        return lastActive
    }

    var connectionCount: Int {
        stateLock.lock()
        defer { stateLock.unlock() }
        return connCount
    }

    func touch() {
        stateLock.lock()
        lastActive = Date()
        stateLock.unlock()
    }

    private func acceptLoop() {
        while isRunning {
            let session: ETUDPTunnelSession
            do {
                session = try transport.accept()
            } catch {
                return
            }
            touch()
            guard let engine else {
                session.close()
                return
            }
            do {
                let link = try ETPeerLink.accept(
                    engine: engine,
                    tunnel: session,
                    remoteDescription: session.remoteDescription
                )
                stateLock.lock()
                connCount += 1
                stateLock.unlock()
                engine.addDirectLink(link)
                engine.log("P2P：打洞监听 \(mapped) 接收入站直连 peer=\(link.remotePeerID)")
            } catch {
                engine.log("P2P：打洞监听 \(mapped) 入站握手失败：\(error.localizedDescription)")
                session.close()
            }
        }
    }

    func stop() {
        stateLock.lock()
        if closed {
            stateLock.unlock()
            return
        }
        closed = true
        stateLock.unlock()
        if let lease = portMappingLease {
            DispatchQueue.global().async {
                NATPortMapper.deleteMapping(lease)
            }
        }
        transport.stop()
        socket.closeSocket()
    }
}

// MARK: - 打洞服务端

/// 官方 `UdpHolePunchRpc` 服务端（`connector/udp_hole_punch/*.rs`）。
final class ETUDPHolePunchServer: @unchecked Sendable {
    private weak var engine: ETWireEngine?
    private let lock = NSLock()
    private var listeners: [ETUDPPunchListener] = []
    private let shuffledPorts: [UInt16]
    private var bothEasySymTask: Task<Void, Never>?
    /// busy 占位与 bothEasySymTask 同锁（lock）保护：检查+占位原子完成，
    /// 避免并发 RPC 双双通过 isBusy 检查各开一簇 socket。
    private var bothEasySymBusy = false

    private static let maxListeners = 4

    init(engine: ETWireEngine) {
        self.engine = engine
        var ports = Array(1...65535).map { UInt16($0) }
        ports.shuffle()
        shuffledPorts = ports
    }

    private func withLock<T>(_ body: () -> T) -> T {
        lock.lock()
        defer { lock.unlock() }
        return body()
    }

    func stop() {
        let task = withLock { () -> Task<Void, Never>? in
            let t = bothEasySymTask
            bothEasySymTask = nil
            bothEasySymBusy = false
            return t
        }
        task?.cancel()
        lock.lock()
        let current = listeners
        listeners.removeAll()
        lock.unlock()
        for listener in current { listener.stop() }
    }

    func findListener(mapped: TransportEndpoint) -> ETUDPPunchListener? {
        lock.lock()
        defer { lock.unlock() }
        return listeners.first { $0.mapped == mapped && $0.isRunning }
    }

    func findListener(localPort: UInt16) -> ETUDPPunchListener? {
        lock.lock()
        defer { lock.unlock() }
        return listeners.first { $0.socket.localPort == localPort && $0.isRunning }
    }

    private func pruneLocked() {
        let cutoff = Date().addingTimeInterval(-40)
        listeners.removeAll { listener in
            let stale = listener.lastActiveTime < cutoff && listener.connectionCount == 0
            if stale { listener.stop() }
            return stale
        }
    }

    private func pickReusableLocked() -> ETUDPPunchListener? {
        let running = listeners.filter { $0.isRunning && $0.mapped.host != "0.0.0.0" }
        // 官方 prefer 时优先选持有端口映射租约的 listener（`common.rs` selectPunchListener）。
        let leased = running.filter(\.hasPortMappingLease)
        return (leased.isEmpty ? running : leased)
            .max { $0.lastActiveTime < $1.lastActiveTime }
    }

    /// 官方 `SelectPunchListener`：按需创建（最多 4 个）并复用一个带公网映射的 listener。
    func selectPunchListener(
        forceNew: Bool,
        preferPortMapping: Bool
    ) async throws -> ETProto.SelectPunchListenerResponse {
        if preferPortMapping,
           let leased = withLock({ pruneLocked(); return pickReusableLocked() }),
           leased.hasPortMappingLease {
            leased.touch()
            return ETProto.SelectPunchListenerResponse(
                listenerMappedAddr: ETProto.SocketAddr(endpoint: leased.mapped)
            )
        }
        if preferPortMapping, let mapped = engine?.activeUDPMappedEndpoint {
            if let existing = findListener(mapped: mapped) {
                existing.touch()
                return ETProto.SelectPunchListenerResponse(
                    listenerMappedAddr: ETProto.SocketAddr(endpoint: existing.mapped)
                )
            }
        }
        let (reusable, count) = withLock {
            pruneLocked()
            return (pickReusableLocked(), listeners.count)
        }
        let shouldCreate = count == 0 || (forceNew && count < Self.maxListeners)
            || (reusable == nil && count < Self.maxListeners)

        if shouldCreate {
            // 无 v4 公网但已发现公网 v6 时建 v6 listener（v6 多为无 NAT，映射即地址本身）；
            // 其余路径与既有 v4 行为一致。
            let preferV6 = (engine?.natInfo?.publicIPs.isEmpty ?? true)
                && engine?.publicIPv6 != nil
            let listener = try await createListener(family: preferV6 ? AF_INET6 : AF_INET)
            // await 期间并发请求可能已把计数推到上限：append 前在同一把锁内复查，
            // 超限则关掉刚建的这个（其租约由 stop() 释放）并改走复用路径。
            let accepted = withLock { () -> Bool in
                pruneLocked()
                guard listeners.count < Self.maxListeners else { return false }
                listeners.append(listener)
                return true
            }
            if accepted {
                engine?.log("P2P：创建打洞监听 mapped=\(listener.mapped) lease=\(listener.hasPortMappingLease)")
                return ETProto.SelectPunchListenerResponse(
                    listenerMappedAddr: ETProto.SocketAddr(endpoint: listener.mapped)
                )
            }
            listener.stop()
            if let fallback = withLock({ pickReusableLocked() }) {
                fallback.touch()
                return ETProto.SelectPunchListenerResponse(
                    listenerMappedAddr: ETProto.SocketAddr(endpoint: fallback.mapped)
                )
            }
            throw ETWireError.socketFailure("打洞 listener 数量已达上限且无可复用者")
        }
        guard let reusable else {
            throw ETWireError.socketFailure("没有可复用的 UDP 打洞 listener")
        }
        reusable.touch()
        return ETProto.SelectPunchListenerResponse(
            listenerMappedAddr: ETProto.SocketAddr(endpoint: reusable.mapped)
        )
    }

    private func createListener(family: Int32 = AF_INET) async throws -> ETUDPPunchListener {
        guard let engine else { throw ETWireError.notRunning }
        if family == AF_INET6 {
            let socket = try UDPSocket(port: 0, family: AF_INET6)
            let v6URLs = engine.configurationSnapshot?.stunServersV6.isEmpty == false
                ? (engine.configurationSnapshot?.stunServersV6 ?? [])
                : NATDetector.officialUDPV6STUNURLs
            guard let mapped6 = await NATDetector.mappedIPv6(socket: socket, urls: v6URLs) else {
                socket.closeSocket()
                throw ETWireError.timeout
            }
            let transport = ETUDPTransport(socket: socket)
            return ETUDPPunchListener(
                engine: engine,
                socket: socket,
                transport: transport,
                mapped: TransportEndpoint(scheme: "udp", host: mapped6, port: socket.localPort),
                portMappingLease: nil
            )
        }
        let servers = engine.configuredSTUNServers()
        guard !servers.isEmpty else {
            throw ETWireError.socketFailure("未配置 STUN，无法获取打洞 listener 的公网映射")
        }
        let socket = try UDPSocket(port: 0)
        guard let stunMapped = await ETUDPMapping.discover(socket: socket, servers: servers) else {
            socket.closeSocket()
            throw ETWireError.timeout
        }
        // 官方 listener 创建时为自身端口申请 NAT-PMP/UPnP 映射租约
        //（`resolve_udp_public_addr`）：拿到租约时 mapped 用映射地址。
        let lease = await NATPortMapper.mapPort(
            proto: "udp", internalPort: socket.localPort, lifetime: 3600)
        let mapped = lease.map {
            TransportEndpoint(scheme: "udp", host: $0.publicIP, port: $0.externalPort)
        } ?? stunMapped
        let transport = ETUDPTransport(socket: socket)
        return ETUDPPunchListener(
            engine: engine,
            socket: socket,
            transport: transport,
            mapped: mapped,
            portMappingLease: lease
        )
    }

    /// 官方 `SendPunchPacketCone`：从指定 listener 向 `dest_addr` 发若干打洞包。
    func sendPunchPacketCone(_ request: ETProto.SendPunchPacketConeRequest) async throws {
        guard let mapped = request.listenerMappedAddr?.endpoint,
              let listener = findListener(mapped: mapped) else {
            throw ETWireError.socketFailure("找不到 listener \(String(describing: request.listenerMappedAddr))")
        }
        guard let dest = request.destAddr else {
            throw ETWireError.socketFailure("SendPunchPacketCone 缺少 dest_addr")
        }
        guard ETIPv4.value(dest.host) != nil, dest.host != "0.0.0.0" else {
            throw ETWireError.socketFailure("dest_addr 非法：\(dest.host)")
        }
        let batches = max(1, Int(request.packetBatchCount))
        let perBatch = max(1, Int(request.packetCountPerBatch))
        let interval = min(Double(request.packetIntervalMs), 1000) / 1000
        listener.touch()
        for _ in 0..<batches {
            for _ in 0..<perBatch {
                try? listener.socket.send(
                    ETUDPFrame.makeHolePunch(transactionID: request.transactionID),
                    to: dest.endpoint
                )
            }
            if interval > 0 {
                try? await Task.sleep(nanoseconds: UInt64(interval * 1_000_000_000))
            }
        }
    }

    /// 官方 `SendPunchPacketHardSym`：对称 NAT 端口不可预测，向随机端口扫描。
    func sendPunchPacketHardSym(
        _ request: ETProto.SendPunchPacketHardSymRequest
    ) async throws -> ETProto.SendPunchPacketHardSymResponse {
        guard let mapped = request.listenerMappedAddr?.endpoint,
              let listener = findListener(mapped: mapped) else {
            throw ETWireError.socketFailure("找不到 listener")
        }
        let publicIPs = request.publicIPs.map { ETIPv4.string($0) }
        guard !publicIPs.isEmpty else {
            throw ETWireError.socketFailure("SendPunchPacketHardSym 缺少 public_ips")
        }
        listener.touch()
        let round = max(request.round, 1)
        var maxK2 = UInt32.random(in: 600...800)
        if round > 2 {
            maxK2 = max(maxK2 * 2 / round, 180)
        }
        // 与官方 `sym_to_cone.rs` 一致：两批都从 last_port_index 同起点重发同段，
        // 返回值取第二批的 next_port_index（旧本地客户端接续时会重叠重扫一段，无丢失）。
        let startIndex = Int(request.portIndex)
        var index = startIndex
        for _ in 0..<2 {
            index = await Self.sendSymmetricHolePunchPackets(
                ports: shuffledPorts,
                socket: listener.socket,
                transactionID: request.transactionID,
                publicIPs: publicIPs,
                portStartIndex: startIndex,
                maxPackets: Int(maxK2)
            )
        }
        return ETProto.SendPunchPacketHardSymResponse(nextPortIndex: UInt32(index))
    }

    /// 官方 `SendPunchPacketEasySym`：端口按固定步长递增/递减，向预测区间发包。
    func sendPunchPacketEasySym(_ request: ETProto.SendPunchPacketEasySymRequest) async throws {
        guard let mapped = request.listenerMappedAddr?.endpoint,
              let listener = findListener(mapped: mapped) else {
            throw ETWireError.socketFailure("找不到 listener")
        }
        let publicIPs = request.publicIPs.map { ETIPv4.string($0) }
        guard !publicIPs.isEmpty else {
            throw ETWireError.socketFailure("SendPunchPacketEasySym 缺少 public_ips")
        }
        let base = Int(request.basePortNum)
        let maxPort = max(Int(request.maxPortNum), 1)
        let start = request.isIncremental ? base + 1 : base - maxPort
        let end = request.isIncremental ? base + maxPort : base - 1
        guard end > start, start > 0, end <= Int(UInt16.max) else {
            throw ETWireError.socketFailure("SendPunchPacketEasySym 端口区间非法 \(start)...\(end)")
        }
        let ports = (start...end).map { UInt16($0) }
        listener.touch()
        for _ in 0..<2 {
            _ = await Self.sendSymmetricHolePunchPackets(
                ports: ports,
                socket: listener.socket,
                transactionID: request.transactionID,
                publicIPs: publicIPs,
                portStartIndex: 0,
                maxPackets: ports.count
            )
        }
    }

    /// 官方 `send_symmetric_hole_punch_packet`：每个端口向所有公网 IP 发 3 包。
    static func sendSymmetricHolePunchPackets(
        ports: [UInt16],
        socket: UDPSocket,
        transactionID: UInt32,
        publicIPs: [String],
        portStartIndex: Int,
        maxPackets: Int
    ) async -> Int {
        guard !ports.isEmpty else { return portStartIndex }
        let packet = ETUDPFrame.makeHolePunch(transactionID: transactionID)
        var sent = 0
        var index = portStartIndex
        while sent < maxPackets {
            let port = ports[index % ports.count]
            for ip in publicIPs {
                let target = TransportEndpoint(scheme: "udp", host: ip, port: port)
                for _ in 0..<3 {
                    try? socket.send(packet, to: target)
                }
                sent += 1
            }
            index &+= 1
            try? await Task.sleep(nanoseconds: 1_000_000)
        }
        return index % ports.count
    }

    /// 官方 `SendPunchPacketBothEasySym`：nat4 ↔ nat4，双方各开一簇端口并互相预测。
    func sendPunchPacketBothEasySym(
        _ request: ETProto.SendPunchPacketBothEasySymRequest
    ) async throws -> ETProto.SendPunchPacketBothEasySymResponse {
        // 检查与占位在同一把锁内原子完成；后续任何 throw 都要先释放。
        let reserved: Bool = withLock {
            if bothEasySymBusy { return false }
            bothEasySymBusy = true
            return true
        }
        guard reserved else {
            return ETProto.SendPunchPacketBothEasySymResponse(isBusy: true)
        }
        guard let engine else {
            withLock { bothEasySymBusy = false }
            throw ETWireError.notRunning
        }
        let servers = engine.configuredSTUNServers()
        guard let publicIP = request.publicIP.map({ ETIPv4.string($0) }),
              let baseMapping = await baseMappedPort(servers: servers) else {
            withLock { bothEasySymBusy = false }
            throw ETWireError.socketFailure("both-easy-sym 缺少 STUN 公网映射")
        }
        let socketCount = min(max(Int(request.socketCount), 1), 32)
        let destination = TransportEndpoint(
            scheme: "udp",
            host: publicIP,
            port: UInt16(truncatingIfNeeded: request.dstPortNum)
        )
        let tid = request.transactionID
        let waitTime = min(Double(request.waitTimeMs), 8000) / 1000

        let task = Task { [weak self] in
            defer {
                if let self {
                    self.withLock {
                        self.bothEasySymTask = nil
                        self.bothEasySymBusy = false
                    }
                }
            }
            guard let self else { return }
            let array = try? ETUDPSocketArray(
                count: socketCount,
                family: destination.host.contains(":") ? AF_INET6 : AF_INET)
            guard let array else { return }
            let punched = await array.waitForPunch(
                transactionID: tid,
                remote: destination,
                sendCount: 3,
                timeout: waitTime
            )
            for (socket, transport) in array.allSockets() {
                if let punched, punched.socket === socket {
                    // 保活并等待对端拨入，最后作为打洞 listener 收下。
                    let listener = ETUDPPunchListener(
                        engine: engine,
                        socket: socket,
                        transport: transport,
                        mapped: TransportEndpoint(
                            scheme: "udp",
                            host: publicIP,
                            port: socket.localPort
                        )
                    )
                    self.withLock { self.listeners.append(listener) }
                    engine.log("P2P：both-easy-sym listener 就绪 \(publicIP):\(socket.localPort)")
                    array.stop(keeping: socket)
                    return
                }
            }
            array.stop()
        }
        withLock { bothEasySymTask = task }
        return ETProto.SendPunchPacketBothEasySymResponse(
            isBusy: false,
            baseMappedAddr: ETProto.SocketAddr(
                host: baseMapping.host,
                port: baseMapping.port
            )
        )
    }

    private func baseMappedPort(servers: [TransportEndpoint]) async -> TransportEndpoint? {
        guard let socket = try? UDPSocket(port: 0) else { return nil }
        defer { socket.closeSocket() }
        return await ETUDPMapping.discover(socket: socket, servers: servers)
    }
}

// MARK: - 打洞客户端

/// 官方 `UdpHolePunchConnector` 的客户端部分。
enum ETUDPHolePunchClient {
    static func attempt(engine: ETWireEngine, peerID: UInt32) async -> Bool {
        guard !engine.hasDirectLink(peerID) else { return true }
        let my = engine.myNATType
        let peer = engine.natType(for: peerID)
        let method = ETUDPPunchMethod.choose(my: my, peer: peer)
        guard method.canInitiate(myPeerID: engine.localPeerID, peerID: peerID) else {
            engine.log(
                "P2P：peer=\(peerID) NAT 类型本机=\(my.label) 对端=\(peer.label)，"
                    + "官方策略下不主动打洞（等待对端或继续中继）"
            )
            return false
        }
        if engine.configuredSTUNServers().isEmpty {
            engine.log("P2P：未配置 STUN，跳过 UDP 打洞（peer=\(peerID)）")
            return false
        }
        do {
            switch method {
            case .coneToCone:
                return try await punchCone(engine: engine, peerID: peerID)
            case .symToCone:
                return try await punchSymToCone(engine: engine, peerID: peerID)
            case .easySymToEasySym:
                return try await punchBothEasySym(engine: engine, peerID: peerID)
            case .none:
                return false
            }
        } catch {
            engine.log("P2P：UDP 打洞 peer=\(peerID) 失败：\(error.localizedDescription)")
            return false
        }
    }

    // MARK: cone ↔ cone

    private static func punchCone(engine: ETWireEngine, peerID: UInt32) async throws -> Bool {
        let remote = try await selectRemoteListener(engine: engine, peerID: peerID)
        let socket = try UDPSocket(port: 0)
        let transport = ETUDPTransport(socket: socket)
        transport.start()
        let servers = engine.configuredSTUNServers()
        guard let localMapping = await ETUDPMapping.discover(socket: socket, servers: servers) else {
            transport.stop()
            socket.closeSocket()
            throw ETWireError.socketFailure("STUN 未返回本端映射，无法打洞")
        }
        let tid = UInt32.random(in: 1...UInt32.max)
        let punched = ETUDPPunchedSignal()
        transport.onHolePunch = { received, endpoint in
            guard received == tid else { return }
            punched.signal(socket: socket, transport: transport, endpoint: endpoint)
        }
        let punchedSocket = await runPunch(
            engine: engine,
            peerID: peerID,
            socket: socket,
            transport: transport,
            remote: remote,
            localMapping: localMapping,
            transactionID: tid,
            punched: punched,
            duration: 8
        )
        guard let punchedSocket else {
            transport.stop()
            socket.closeSocket()
            engine.log(.info, "P2P：cone 打洞 peer=\(peerID) 超时，回退中继")
            return false
        }
        return finishPunchSession(
            engine: engine,
            peerID: peerID,
            socket: punchedSocket.socket,
            transport: punchedSocket.transport,
            remote: remote,
            description: "UDP 打洞（cone↔cone）"
        )
    }

    /// 单向打洞主循环：本端持续发包 + 请求对端回包，直到收到对端的打洞包。
    private static func runPunch(
        engine: ETWireEngine,
        peerID: UInt32,
        socket: UDPSocket,
        transport: ETUDPTransport,
        remote: TransportEndpoint,
        localMapping: TransportEndpoint,
        transactionID: UInt32,
        punched: ETUDPPunchedSignal,
        duration: TimeInterval
    ) async -> (socket: UDPSocket, transport: ETUDPTransport)? {
        let packet = ETUDPFrame.makeHolePunch(transactionID: transactionID)
        for _ in 0..<3 {
            try? socket.send(packet, to: remote)
        }
        let request = ETProto.SendPunchPacketConeRequest(
            listenerMappedAddr: ETProto.SocketAddr(endpoint: remote),
            destAddr: ETProto.SocketAddr(endpoint: localMapping),
            transactionID: transactionID,
            packetCountPerBatch: 2,
            packetBatchCount: 5,
            packetIntervalMs: 400
        )
        Task {
            do {
                _ = try await ETDirectConnector.rpc(
                    engine: engine,
                    to: peerID,
                    descriptor: ETProto.udpPunchDescriptor(
                        networkName: engine.networkName,
                        method: 2
                    ),
                    request: request.encode(),
                    timeout: 5
                )
            } catch {
                engine.log("P2P：请求对端 \(peerID) 回打洞包失败：\(error.localizedDescription)")
            }
        }

        let deadline = Date().addingTimeInterval(duration)
        while Date() < deadline {
            if Task.isCancelled { return nil }
            if punched.take() != nil {
                return (socket, transport)
            }
            try? socket.send(packet, to: remote)
            try? await Task.sleep(nanoseconds: 200_000_000)
            if Task.isCancelled { return nil }
        }
        _ = punched.take()
        return nil
    }

    private static func selectRemoteListener(
        engine: ETWireEngine,
        peerID: UInt32
    ) async throws -> TransportEndpoint {
        let request = ETProto.SelectPunchListenerRequest(
            forceNew: false,
            preferPortMapping: true
        )
        let raw = try await ETDirectConnector.rpc(
            engine: engine,
            to: peerID,
            descriptor: ETProto.udpPunchDescriptor(networkName: engine.networkName, method: 1),
            request: request.encode(),
            timeout: 8
        )
        let response = try ETProto.SelectPunchListenerResponse.decode(raw)
        guard let address = response.listenerMappedAddr else {
            throw ETWireError.socketFailure("对端没有返回打洞 listener 地址")
        }
        return address.endpoint
    }

    // MARK: 对称 NAT → cone

    private static func punchSymToCone(engine: ETWireEngine, peerID: UInt32) async throws -> Bool {
        let remote = try await selectRemoteListener(engine: engine, peerID: peerID)

        // 官方先尝试直接用对端 listener 地址拨号（cone 对端可能根本不需要打洞）。
        if let fastSocket = try? UDPSocket(port: 0) {
            let fastTransport = ETUDPTransport(socket: fastSocket)
            if (try? fastTransport.connect(remote: remote, timeout: 2)) != nil {
                if finishPunchSession(
                    engine: engine,
                    peerID: peerID,
                    socket: fastSocket,
                    transport: fastTransport,
                    remote: remote,
                    description: "UDP 直连（对称 NAT 快速路径）"
                ) {
                    return true
                }
            }
            fastTransport.stop()
            fastSocket.closeSocket()
        }

        let my = engine.myNATType
        let publicIPs = (engine.natInfo?.publicIPs ?? []).compactMap { ETIPv4.value($0) }
        guard !publicIPs.isEmpty || engine.publicIPv6 != nil else {
            throw ETWireError.socketFailure("本机没有公网 IP（v4/v6），无法做对称 NAT 打洞")
        }
        let servers = engine.configuredSTUNServers()
        // 关键顺序：EasySym 下必须先测基准端口 basePort，再让 84 个 socket 发包
        // 占用 basePort+1 ... basePort+84（或递减区间）；若先发包再测 basePort，
        // 预测窗口会正好错开已占用的端口段。
        let basePort: UInt16?
        if my.isEasySymmetricNAT {
            basePort = await baseMappedPort(servers: servers)
        } else {
            basePort = nil
        }

        let array = try ETUDPSocketArray(
            count: 84, family: remote.host.contains(":") ? AF_INET6 : AF_INET)
        let tid = UInt32.random(in: 1...UInt32.max)
        let punched = ETUDPPunchedSignal()
        array.addInterest(transactionID: tid, signal: punched)
        let punchPacket = ETUDPFrame.makeHolePunch(transactionID: tid)
        // 与官方 `send_with_all` 一致：初始每 socket 发 3 包打开 NAT 映射。
        array.sendAll(punchPacket, to: remote, repeatCount: 3)

        // 与官方 `check_hole_punch_result` 一致：每 200ms 每 socket 发 3 包保活；
        // 服务端发送任务完成后再给 1s 宽限，仍未命中才退出本阶段（无硬 deadline）。
        func keepalivePhase(sendBox: ETPunchSendBox) async -> ETUDPPunchedSignal.Hit? {
            var graceDeadline: Date?
            while !Task.isCancelled {
                array.sendAll(punchPacket, to: remote, repeatCount: 3)
                if let hit = await punched.wait(timeout: 0.2) {
                    return hit
                }
                if engine.hasDirectLink(peerID) { return nil }
                if sendBox.isFinished {
                    if let graceDeadline {
                        if Date() >= graceDeadline { return nil }
                    } else {
                        graceDeadline = Date().addingTimeInterval(1)
                    }
                }
            }
            return nil
        }

        var usedEasySym = false
        if let basePort, let incremental = my.easySymmetricIncremental {
            usedEasySym = true
            let box = ETPunchSendBox()
            let request = ETProto.SendPunchPacketEasySymRequest(
                listenerMappedAddr: ETProto.SocketAddr(endpoint: remote),
                publicIPs: publicIPs,
                transactionID: tid,
                basePortNum: UInt32(basePort),
                maxPortNum: 100,
                isIncremental: incremental
            )
            let easyTask = Task {
                _ = try? await ETDirectConnector.rpc(
                    engine: engine,
                    to: peerID,
                    descriptor: ETProto.udpPunchDescriptor(
                        networkName: engine.networkName,
                        method: 4
                    ),
                    request: request.encode(),
                    timeout: 6
                )
                box.finish(nextPortIndex: nil)
            }
            if let hit = await keepalivePhase(sendBox: box) {
                easyTask.cancel()
                let ok = finishPunchSession(
                    engine: engine,
                    peerID: peerID,
                    socket: hit.socket,
                    transport: hit.transport,
                    remote: remote,
                    description: "UDP 打洞（easy-sym→cone）"
                )
                array.stop(keeping: ok ? hit.socket : nil)
                return ok
            }
            easyTask.cancel()
            if Task.isCancelled || engine.hasDirectLink(peerID) {
                array.stop()
                return engine.hasDirectLink(peerID)
            }
        }

        // HardSym 一轮：portIndex/round 按 peer 持久化（官方外层循环跨 attempt 持有），
        // 本 attempt 只跑一轮 RPC 扫口，失败后由引擎退避在下个 attempt 继续递增 round。
        let (round, portIndex) = engine.symPunchState(for: peerID)
        let box = ETPunchSendBox()
        let hardRequest = ETProto.SendPunchPacketHardSymRequest(
            listenerMappedAddr: ETProto.SocketAddr(endpoint: remote),
            publicIPs: publicIPs,
            transactionID: tid,
            portIndex: portIndex,
            round: round
        )
        let hardTask = Task {
            var next: UInt32?
            if let raw = try? await ETDirectConnector.rpc(
                engine: engine,
                to: peerID,
                descriptor: ETProto.udpPunchDescriptor(
                    networkName: engine.networkName,
                    method: 3
                ),
                request: hardRequest.encode(),
                timeout: 6
            ), let rsp = try? ETProto.SendPunchPacketHardSymResponse.decode(raw) {
                next = rsp.nextPortIndex
            }
            box.finish(nextPortIndex: next)
        }
        let hit = await keepalivePhase(sendBox: box)
        hardTask.cancel()
        if let hit {
            let ok = finishPunchSession(
                engine: engine,
                peerID: peerID,
                socket: hit.socket,
                transport: hit.transport,
                remote: remote,
                description: usedEasySym ? "UDP 打洞（easy-sym→cone）" : "UDP 打洞（对称→cone）"
            )
            array.stop(keeping: ok ? hit.socket : nil)
            return ok
        }
        if box.isFinished {
            engine.updateSymPunchState(
                peerID: peerID,
                nextPortIndex: box.resultNextPortIndex,
                roundIncremented: true
            )
        }
        array.stop()
        if Task.isCancelled || engine.hasDirectLink(peerID) {
            return engine.hasDirectLink(peerID)
        }
        engine.log("P2P：对称 NAT 打洞 peer=\(peerID) 本轮未命中（round=\(round)），退避后继续")
        return false
    }

    // MARK: easy-sym ↔ easy-sym

    private static func punchBothEasySym(engine: ETWireEngine, peerID: UInt32) async throws -> Bool {
        guard let publicIP = engine.natInfo?.publicIPs.compactMap({ ETIPv4.value($0) }).first else {
            throw ETWireError.socketFailure("本机没有公网 IP，无法做 both-easy-sym 打洞")
        }
        let my = engine.myNATType
        guard let myIncremental = my.easySymmetricIncremental else {
            throw ETWireError.socketFailure("本机 NAT 类型不是 easy-sym")
        }
        let servers = engine.configuredSTUNServers()
        guard let baseMapping = await baseMapped(servers: servers) else {
            throw ETWireError.socketFailure("STUN 未返回本端映射")
        }
        let tid = UInt32.random(in: 1...UInt32.max)
        let base = Int(baseMapping.port)
        let dstPort = myIncremental ? base + 20 : base - 20
        guard dstPort > 0, dstPort <= Int(UInt16.max) else {
            throw ETWireError.socketFailure("both-easy-sym 目标端口越界")
        }
        let request = ETProto.SendPunchPacketBothEasySymRequest(
            socketCount: 25,
            publicIP: publicIP,
            transactionID: tid,
            dstPortNum: UInt32(dstPort),
            waitTimeMs: 5000
        )
        let raw = try await ETDirectConnector.rpc(
            engine: engine,
            to: peerID,
            descriptor: ETProto.udpPunchDescriptor(networkName: engine.networkName, method: 5),
            request: request.encode(),
            timeout: 8
        )
        let response = try ETProto.SendPunchPacketBothEasySymResponse.decode(raw)
        guard !response.isBusy, let remoteBase = response.baseMappedAddr else {
            engine.log("P2P：对端 \(peerID) both-easy-sym 正忙，稍后重试")
            return false
        }
        let peer = engine.natType(for: peerID)
        guard let peerIncremental = peer.easySymmetricIncremental else {
            throw ETWireError.socketFailure("对端 NAT 类型不是 easy-sym")
        }
        let remotePort = peerIncremental
            ? Int(remoteBase.port) + 20
            : Int(remoteBase.port) - 20
        guard remotePort > 0, remotePort <= Int(UInt16.max) else {
            throw ETWireError.socketFailure("both-easy-sym 对端预测端口越界")
        }
        let remote = TransportEndpoint(
            scheme: "udp",
            host: remoteBase.host,
            port: UInt16(remotePort)
        )
        let array = try ETUDPSocketArray(
            count: 25, family: remote.host.contains(":") ? AF_INET6 : AF_INET)
        let punched = ETUDPPunchedSignal()
        array.addInterest(transactionID: tid, signal: punched)
        let packet = ETUDPFrame.makeHolePunch(transactionID: tid)
        let deadline = Date().addingTimeInterval(7)
        while Date() < deadline {
            if Task.isCancelled { break }
            array.sendAll(packet, to: remote)
            if let hit = punched.take() {
                let ok = finishPunchSession(
                    engine: engine,
                    peerID: peerID,
                    socket: hit.socket,
                    transport: hit.transport,
                    remote: remote,
                    description: "UDP 打洞（easy-sym↔easy-sym）"
                )
                array.stop(keeping: ok ? hit.socket : nil)
                return ok
            }
            try? await Task.sleep(nanoseconds: 100_000_000)
        }
        array.stop()
        engine.log(.info, "P2P：both-easy-sym 打洞 peer=\(peerID) 超时，回退中继")
        return false
    }

    // MARK: - 收尾

    private static func finishPunchSession(
        engine: ETWireEngine,
        peerID: UInt32,
        socket: UDPSocket,
        transport: ETUDPTransport,
        remote: TransportEndpoint,
        description: String
    ) -> Bool {
        var lastError: String?
        for _ in 0..<2 {
            do {
                let session = try transport.connect(remote: remote, timeout: 2)
                let link = try ETPeerLink.connect(
                    engine: engine,
                    tunnel: session,
                    remoteDescription: session.remoteDescription
                )
                guard link.remotePeerID == peerID else {
                    lastError = "握手得到 peer=\(link.remotePeerID)，期望 \(peerID)"
                    link.close()
                    continue
                }
                engine.addDirectLink(link)
                engine.log("P2P：\(description) 成功 peer=\(peerID) via \(remote)")
                return true
            } catch {
                lastError = error.localizedDescription
            }
        }
        transport.stop()
        socket.closeSocket()
        engine.log("P2P：打洞后建立隧道失败 peer=\(peerID)：\(lastError ?? "未知错误")")
        return false
    }

    private static func baseMappedPort(servers: [TransportEndpoint]) async -> UInt16? {
        await baseMapped(servers: servers)?.port
    }

    private static func baseMapped(servers: [TransportEndpoint]) async -> TransportEndpoint? {
        guard let socket = try? UDPSocket(port: 0) else { return nil }
        defer { socket.closeSocket() }
        return await ETUDPMapping.discover(socket: socket, servers: servers)
    }
}

/// 打洞包到达信号。官方用共享的 `UdpSocketArray` + tid 过滤；这里用一把锁把
/// 「哪个 socket 收到了包」交给等待方（只保留首个 hit，与官方 `try_fetch_punched_socket` 一致）。
/// 等待走 continuation（不阻塞协作线程）；无虚假唤醒问题：超时与信号都经
/// 同一 exactly-once 状态盒 resume，等待前先在锁内复查 hit。
final class ETUDPPunchedSignal: @unchecked Sendable {
    struct Hit {
        let socket: UDPSocket
        let transport: ETUDPTransport
        let endpoint: TransportEndpoint
    }

    private final class WaiterBox: @unchecked Sendable {
        private let lock = NSLock()
        private var continuation: CheckedContinuation<Hit?, Never>?
        private var resumed = false

        func install(_ continuation: CheckedContinuation<Hit?, Never>) -> Bool {
            lock.lock()
            defer { lock.unlock() }
            if resumed { return false }
            self.continuation = continuation
            return true
        }

        func resume(with hit: Hit?) {
            lock.lock()
            if resumed {
                lock.unlock()
                return
            }
            resumed = true
            let pending = continuation
            continuation = nil
            lock.unlock()
            pending?.resume(returning: hit)
        }

        var isResumed: Bool {
            lock.lock()
            defer { lock.unlock() }
            return resumed
        }
    }

    private let lock = NSLock()
    private var hit: Hit?
    private var waiter: WaiterBox?

    func signal(socket: UDPSocket, transport: ETUDPTransport, endpoint: TransportEndpoint) {
        lock.lock()
        if hit == nil {
            hit = Hit(socket: socket, transport: transport, endpoint: endpoint)
        }
        let currentHit = hit
        let pendingWaiter = waiter
        lock.unlock()
        pendingWaiter?.resume(with: currentHit)
    }

    func take() -> Hit? {
        lock.lock()
        defer { lock.unlock() }
        let current = hit
        hit = nil
        return current
    }

    /// 同步辅助：有现成 hit 直接取出消费，否则登记 waiter。加锁收在同步函数内，
    /// 避开 Swift 6 对 async 上下文直接用 NSLock 的限制。
    private func beginWait(box: WaiterBox) -> Hit? {
        lock.lock()
        defer { lock.unlock() }
        if let current = hit {
            hit = nil
            return current
        }
        waiter = box
        return nil
    }

    /// 异步等待首个 hit（消费语义同 `take()`），超时返回 nil；等待期间不占用协作线程。
    func wait(timeout: TimeInterval) async -> Hit? {
        let box = WaiterBox()
        if let current = beginWait(box: box) {
            return current
        }
        return await withCheckedContinuation { (continuation: CheckedContinuation<Hit?, Never>) in
            guard box.install(continuation) else {
                continuation.resume(returning: self.take())
                return
            }
            // 已有 hit 时 signal 可能已发生：复查并直接 resume。
            if let current = self.take() {
                box.resume(with: current)
                return
            }
            Task {
                try? await Task.sleep(nanoseconds: UInt64(max(0, timeout) * 1_000_000_000))
                box.resume(with: nil)
            }
        }
    }
}

/// 跟踪一次服务端发送任务的完成状态与返回的 nextPortIndex（对称打洞退出条件用）。
final class ETPunchSendBox: @unchecked Sendable {
    private let lock = NSLock()
    private var finishedFlag = false
    private var nextIndex: UInt32?

    func finish(nextPortIndex: UInt32?) {
        lock.lock()
        finishedFlag = true
        nextIndex = nextPortIndex
        lock.unlock()
    }

    var isFinished: Bool {
        lock.lock()
        defer { lock.unlock() }
        return finishedFlag
    }

    var resultNextPortIndex: UInt32? {
        lock.lock()
        defer { lock.unlock() }
        return nextIndex
    }
}

/// 一簇临时 UDP 端口，用于对称 NAT 的生日攻击。
final class ETUDPSocketArray: @unchecked Sendable {
    private var sockets: [UDPSocket] = []
    private var transports: [ETUDPTransport] = []
    private var transactionID: UInt32 = 0
    private var signal: ETUDPPunchedSignal?

    init(count: Int, family: Int32 = AF_INET) throws {
        for _ in 0..<count {
            let socket = try UDPSocket(port: 0, family: family)
            let transport = ETUDPTransport(socket: socket)
            transport.start()
            sockets.append(socket)
            transports.append(transport)
        }
    }

    func allSockets() -> [(socket: UDPSocket, transport: ETUDPTransport)] {
        Array(zip(sockets, transports))
    }

    func addInterest(transactionID: UInt32, signal: ETUDPPunchedSignal) {
        self.transactionID = transactionID
        self.signal = signal
        for index in sockets.indices {
            let socket = sockets[index]
            let transport = transports[index]
            transport.onHolePunch = { [weak self] received, endpoint in
                guard let self, received == self.transactionID,
                      let signal = self.signal else { return }
                signal.signal(socket: socket, transport: transport, endpoint: endpoint)
            }
        }
    }

    func sendAll(_ packet: Data, to endpoint: TransportEndpoint, repeatCount: Int = 3) {
        let count = max(1, repeatCount)
        for socket in sockets {
            for _ in 0..<count {
                try? socket.send(packet, to: endpoint)
            }
        }
    }

    func waitForPunch(
        transactionID: UInt32,
        remote: TransportEndpoint,
        sendCount: Int,
        timeout: TimeInterval
    ) async -> (socket: UDPSocket, transport: ETUDPTransport)? {
        let signal = ETUDPPunchedSignal()
        addInterest(transactionID: transactionID, signal: signal)
        let packet = ETUDPFrame.makeHolePunch(transactionID: transactionID)
        let deadline = Date().addingTimeInterval(timeout)
        while Date() < deadline {
            for _ in 0..<sendCount {
                sendAll(packet, to: remote)
            }
            if let hit = signal.take() {
                return (hit.socket, hit.transport)
            }
            try? await Task.sleep(nanoseconds: 100_000_000)
        }
        return nil
    }

    /// 停止整簇 socket。`keeping` 指向打洞成功的那个：它的所有权转交给
    /// 已建立的隧道，不能再关掉，否则刚建立的直连会立刻断。
    func stop(keeping: UDPSocket? = nil) {
        var keptIndex: Int?
        for index in sockets.indices where sockets[index] === keeping {
            keptIndex = index
        }
        for index in sockets.indices {
            if index == keptIndex {
                transports[index].onHolePunch = nil
                continue
            }
            transports[index].onHolePunch = nil
            transports[index].stop()
            sockets[index].closeSocket()
        }
        sockets.removeAll()
        transports.removeAll()
    }
}

// MARK: - ET9: TCP 打洞（官方 v2.6.4 TcpHolePunchRpc / ExchangeMappedAddr）

enum ETTCPHolePunch {
    /// 解析主机名为 IPv4 网络序地址：IP 字面量直通，其余走 `getaddrinfo`（与官方一致）。
    static func resolveIPv4Address(_ host: String) -> in_addr_t? {
        var literal = in_addr()
        if inet_pton(AF_INET, host, &literal) == 1 {
            return literal.s_addr
        }
        var hints = addrinfo()
        hints.ai_family = AF_INET
        hints.ai_socktype = SOCK_STREAM
        var result: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, nil, &hints, &result) == 0, let first = result else {
            return nil
        }
        defer { freeaddrinfo(result) }
        guard let address = first.pointee.ai_addr else { return nil }
        return address.withMemoryRebound(to: sockaddr_in.self, capacity: 1) {
            $0.pointee.sin_addr.s_addr
        }
    }

    /// 绑定一个带 SO_REUSEADDR + SO_REUSEPORT + 物理网卡绑定的本地 TCP 端口，返回实际本地端口。
    static func bindReusableLocalPort() -> (fd: Int32, port: UInt16)? {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return nil }
        var one: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, socklen_t(MemoryLayout<Int32>.size))
        setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, socklen_t(MemoryLayout<Int32>.size))
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
        _ = PhysicalPath.bind(fd, family: AF_INET)
        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = 0
        addr.sin_addr.s_addr = INADDR_ANY
        let ok = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard ok == 0 else {
            close(fd)
            return nil
        }
        var bound = sockaddr_in()
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        let got = withUnsafeMutablePointer(to: &bound) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                getsockname(fd, $0, &len)
            }
        }
        guard got == 0 else {
            close(fd)
            return nil
        }
        return (fd, UInt16(bigEndian: bound.sin_port))
    }

    /// 从指定本地端口发起带 SO_REUSEADDR + SO_REUSEPORT 的 TCP 同时打开（3 次重试，每次 2s 超时）。
    static func connectSimultaneous(
        localPort: UInt16,
        remoteHost: String,
        remotePort: UInt16,
        retries: Int = 3,
        perAttemptTimeout: TimeInterval = 2.0
    ) -> ETTCPSocket? {
        for _ in 0..<max(1, retries) {
            let fd = socket(AF_INET, SOCK_STREAM, 0)
            guard fd >= 0 else { continue }
            var one: Int32 = 1
            setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, socklen_t(MemoryLayout<Int32>.size))
            setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, socklen_t(MemoryLayout<Int32>.size))
            setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
            _ = PhysicalPath.bind(fd, family: AF_INET)

            var local = sockaddr_in()
            local.sin_family = sa_family_t(AF_INET)
            local.sin_port = localPort.bigEndian
            local.sin_addr.s_addr = INADDR_ANY
            let bound = withUnsafePointer(to: &local) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
            guard bound == 0 else {
                close(fd)
                continue
            }

            let flags = fcntl(fd, F_GETFL, 0)
            _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)

            var remote = sockaddr_in()
            remote.sin_family = sa_family_t(AF_INET)
            remote.sin_port = remotePort.bigEndian
            guard let resolvedAddress = resolveIPv4Address(remoteHost) else {
                close(fd)
                return nil
            }
            remote.sin_addr.s_addr = resolvedAddress
            let rc = withUnsafePointer(to: &remote) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
            if rc != 0 && errno != EINPROGRESS {
                close(fd)
                continue
            }
            if rc != 0 {
                var pfd = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
                let ms = Int32(max(200, min(perAttemptTimeout * 1000, 5000)))
                let ready = poll(&pfd, 1, ms)
                var soErr: Int32 = 0
                var errLen = socklen_t(MemoryLayout<Int32>.size)
                getsockopt(fd, SOL_SOCKET, SO_ERROR, &soErr, &errLen)
                guard ready > 0 && soErr == 0 else {
                    close(fd)
                    continue
                }
            }
            _ = fcntl(fd, F_SETFL, flags)
            return ETTCPSocket(descriptor: fd)
        }
        return nil
    }

    /// 从指定本地端口向各 STUN 服务器发 TCP Binding，收集各自看到的映射地址；
    /// 同一 localPort 连打多台服务器即 TCP NAT 粗分类的观测素材（官方 `TcpNatTypeDetector`）。
    static func discoverTCPMappedEndpoints(
        localPort: UInt16,
        servers: [TransportEndpoint],
        timeout: TimeInterval = 1.5,
        stopAfterFirstSuccess: Bool = false
    ) -> [TransportEndpoint] {
        var results: [TransportEndpoint] = []
        for server in servers.prefix(3) {
            guard let sock = connectSimultaneous(
                localPort: localPort,
                remoteHost: server.host,
                remotePort: server.port,
                retries: 1,
                perAttemptTimeout: timeout
            ) else { continue }
            defer { sock.close() }
            var tid = Data(count: 12)
            for idx in 0..<12 { tid[idx] = UInt8.random(in: 0...255) }
            guard let req = STUNMessage.bindingRequest(
                transactionID: tid,
                changeIP: false,
                changePort: false
            ) else { continue }
            try? sock.setReceiveTimeout(1.5)
            do {
                try sock.write(req)
            } catch {
                continue
            }
            guard let buf = try? sock.readSome(maximum: 512), buf.count >= 20,
                  let msg = STUNMessage.decode(buf),
                  msg.transactionID == tid,
                  let mapped = msg.mappedEndpoint else { continue }
            results.append(mapped)
            if stopAfterFirstSuccess { return results }
        }
        return results
    }

    /// 从指定 `SO_REUSEPORT` 本地端口向 STUN 服务器发一次 TCP Binding，获取真实外部 TCP 映射。
    static func discoverTCPMappedEndpoint(
        localPort: UInt16,
        servers: [TransportEndpoint],
        timeout: TimeInterval = 1.5
    ) -> TransportEndpoint? {
        discoverTCPMappedEndpoints(
            localPort: localPort, servers: servers, timeout: timeout, stopAfterFirstSuccess: true
        ).first
    }

    static func resolvePublicIPv4(engine: ETWireEngine) -> String? {
        if let ip = engine.natInfo?.publicIPs.first, ETIPv4.value(ip) != nil {
            return ip
        }
        for urlStr in engine.configuredMappedListeners {
            if let url = URL(string: urlStr), let host = url.host, ETIPv4.value(host) != nil {
                return host
            }
        }
        return NATDetector.localIPv4()
    }

    /// 角色按 RPC 身份（官方 tcp_hole_punch.rs）：发起方固定 server 角色
    ///（`add_tunnel_as_server`），响应方固定 client 角色（`add_client_tunnel`）。
    static func establishLink(
        engine: ETWireEngine,
        peerID: UInt32,
        socket: ETTCPSocket,
        remote: ETProto.SocketAddr,
        asClient: Bool
    ) -> Bool {
        let desc = "tcp://\(remote.host):\(remote.port)"
        do {
            let link: ETPeerLink
            if asClient {
                link = try ETPeerLink.connect(engine: engine, tunnel: socket, remoteDescription: desc)
            } else {
                link = try ETPeerLink.accept(engine: engine, tunnel: socket, remoteDescription: desc)
            }
            guard link.remotePeerID == peerID else {
                link.close()
                return false
            }
            engine.addDirectLink(link)
            engine.log("P2P：TCP 打洞成功 peer=\(peerID) via \(desc)")
            return true
        } catch {
            socket.close()
            engine.log("P2P：TCP 打洞握手失败 peer=\(peerID)：\(error.localizedDescription)")
            return false
        }
    }
}

/// 官方 `TcpHolePunchRpc` 服务端（method 1: `ExchangeMappedAddr`）。
final class ETTCPHolePunchServer: @unchecked Sendable {
    private weak var engine: ETWireEngine?

    init(engine: ETWireEngine) {
        self.engine = engine
    }

    func handleExchangeMappedAddr(
        from peerID: UInt32,
        request: ETProto.TcpHolePunchRequest
    ) throws -> ETProto.TcpHolePunchResponse {
        guard let engine else { throw ETWireError.notRunning }
        // 与官方一致：自身 TCP NAT 类型 Unknown 时拒绝（`exchange_mapped_addr`）。
        if engine.myTCPNATType == .unknown {
            throw ETWireError.socketFailure("tcp nat type unknown not supported")
        }
        guard let remoteAddr = request.connectorMappedAddr,
              ETIPv4.value(remoteAddr.host) != nil,
              remoteAddr.port > 0 else {
            throw ETWireError.socketFailure("TcpHolePunchRequest 缺少有效 connector_mapped_addr")
        }
        guard let bound = ETTCPHolePunch.bindReusableLocalPort() else {
            throw ETWireError.socketFailure("绑定 SO_REUSEPORT TCP socket 失败")
        }
        let localPort = bound.port
        close(bound.fd)

        // 与客户端对称：用同一套 TCP 发现拿本端映射（失败才回退公网 IP + localPort 假设）。
        let mapped = ETTCPHolePunch.discoverTCPMappedEndpoint(
            localPort: localPort,
            servers: engine.tcpSTUNServers()
        )
        let listenerEndpoint = mapped
            ?? TransportEndpoint(
                scheme: "tcp",
                host: ETTCPHolePunch.resolvePublicIPv4(engine: engine) ?? "0.0.0.0",
                port: localPort
            )
        guard ETIPv4.value(listenerEndpoint.host) != nil else {
            throw ETWireError.socketFailure("无法获取本端公网 IPv4 用于 TCP 打洞")
        }

        DispatchQueue.global().async { [weak engine] in
            guard let engine, !engine.hasDirectLink(peerID) else { return }
            if let sock = ETTCPHolePunch.connectSimultaneous(
                localPort: localPort,
                remoteHost: remoteAddr.host,
                remotePort: remoteAddr.port,
                retries: 3,
                perAttemptTimeout: 2.0
            ) {
                _ = ETTCPHolePunch.establishLink(
                    engine: engine, peerID: peerID, socket: sock, remote: remoteAddr,
                    asClient: true
                )
            }
        }
        return ETProto.TcpHolePunchResponse(
            listenerMappedAddr: ETProto.SocketAddr(
                host: listenerEndpoint.host, port: listenerEndpoint.port)
        )
    }
}

/// 官方 `TcpHolePunchRpc` 客户端（method 1: `ExchangeMappedAddr`）。
enum ETTCPHolePunchClient {
    static func attempt(engine: ETWireEngine, peerID: UInt32) async -> Bool {
        guard !engine.hasDirectLink(peerID) else { return true }
        // 与官方一致：本端 TCP NAT 类型 Symmetric/Unknown 时跳过（用 TCP 类型而非 UDP 类型）。
        let myTCPType = engine.myTCPNATType
        if myTCPType == .unknown || myTCPType.isSymmetricTCPNAT {
            engine.log("P2P：本端 TCP NAT 类型=\(myTCPType.label)，跳过 TCP 打洞 peer=\(peerID)")
            return false
        }
        guard let bound = ETTCPHolePunch.bindReusableLocalPort() else {
            return false
        }
        let localPort = bound.port
        close(bound.fd)

        let mappedEndpoint = ETTCPHolePunch.discoverTCPMappedEndpoint(
            localPort: localPort,
            servers: engine.tcpSTUNServers()
        )
        let publicIP = mappedEndpoint?.host ?? ETTCPHolePunch.resolvePublicIPv4(engine: engine)
        let mappedPort = mappedEndpoint?.port ?? localPort
        guard let publicIP else { return false }

        let req = ETProto.TcpHolePunchRequest(
            connectorMappedAddr: ETProto.SocketAddr(host: publicIP, port: mappedPort)
        )
        do {
            let raw = try await ETDirectConnector.rpc(
                engine: engine,
                to: peerID,
                descriptor: ETProto.tcpPunchDescriptor(networkName: engine.networkName, method: 1),
                request: req.encode(),
                timeout: 5
            )
            let rsp = try ETProto.TcpHolePunchResponse.decode(raw)
            guard let remote = rsp.listenerMappedAddr,
                  ETIPv4.value(remote.host) != nil,
                  remote.port > 0 else {
                return false
            }
            return await withCheckedContinuation { cont in
                DispatchQueue.global().async {
                    guard let sock = ETTCPHolePunch.connectSimultaneous(
                        localPort: localPort,
                        remoteHost: remote.host,
                        remotePort: remote.port,
                        retries: 3,
                        perAttemptTimeout: 2.0
                    ) else {
                        cont.resume(returning: false)
                        return
                    }
                    let ok = ETTCPHolePunch.establishLink(
                        engine: engine, peerID: peerID, socket: sock, remote: remote,
                        asClient: false
                    )
                    cont.resume(returning: ok)
                }
            }
        } catch {
            engine.log("P2P：TCP 打洞 peer=\(peerID) 失败：\(error.localizedDescription)")
            return false
        }
    }
}
