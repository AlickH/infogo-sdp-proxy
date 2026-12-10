import Foundation

/// 官方 `PeerCenterRpc`（`easytier/src/peer_center/*`）。
///
/// v2.6.4 的 peer center **只交换直连 peer 的延迟**（`PeerInfoForGlobalMap`），
/// 不交换监听地址：
/// - `ReportPeers`：每个节点周期上报自己的直连 peer 与延迟；
/// - `GetGlobalPeerMap`：从 center（所有节点里 peer id 最小的那个）拉全量
///   src→dst 直连表，路由代价计算用它（直连取实测延迟，其余 500）。
///
/// 候选地址的交换在 `DirectConnectorRpc.GetIpList` 与
/// `UdpHolePunchRpc.SelectPunchListener`，见 `ETDirectConnector` /
/// `ETUDPHolePunch`。
final class ETPeerCenter: @unchecked Sendable {
    private weak var engine: ETWireEngine?
    private let lock = NSLock()
    /// src peer → (dst peer → 延迟 ms)
    private var globalMap: [UInt32: [UInt32: Int32]] = [:]
    private var pairUpdatedAt: [String: Date] = [:]
    private var digest: UInt64 = 0
    /// 上次成功应用全局表的时间：超过 120s 未更新则把 digest 清零强制全量
    /// 拉取（对齐官方 peer_center/instance.rs 的 digest 重置语义）。
    private var lastGlobalMapUpdate = Date.distantPast

    private var running = false
    private var job: Task<Void, Never>?
    private var lastReport = Date.distantPast
    private var lastGet = Date.distantPast
    private var lastCenter: UInt32?
    private var lastReportedPeers: Set<UInt32> = []

    init(engine: ETWireEngine) {
        self.engine = engine
    }

    /// Swift 6 把 `NSLock.lock()` 标记为 async 上下文不可用；把加锁收进
    /// 同步方法里，异步代码只通过它访问共享状态。
    private func withLock<T>(_ body: () -> T) -> T {
        lock.lock()
        defer { lock.unlock() }
        return body()
    }

    func start() {
        lock.lock()
        if running {
            lock.unlock()
            return
        }
        running = true
        lock.unlock()
        job = Task { [weak self] in
            while !Task.isCancelled {
                guard let self else { return }
                await self.jobStep()
                try? await Task.sleep(nanoseconds: 5_000_000_000)
            }
        }
    }

    func stop() {
        lock.lock()
        running = false
        lock.unlock()
        job?.cancel()
        job = nil
    }

    func tick() {
        // 周期任务在 start() 的 Task 里跑；tick 保留给引擎统一调度。
    }

    // MARK: - 客户端周期任务

    private func jobStep() async {
        guard let engine else { return }
        prune()
        guard withLock({ running }) else { return }

        var candidateIDs = engine.routedPeers().map(\.peerID)
        candidateIDs.append(engine.localPeerID)
        guard let center = candidateIDs.min() else { return }

        if center == engine.localPeerID {
            // 自己就是 center：直接写入本地 map，并保留 digest。
            handleReportPeers(ETProto.ReportPeersRequest(
                myPeerID: engine.localPeerID,
                peerInfos: directPeerInfo(engine: engine)
            ))
            lastCenter = center
            return
        }

        let now = Date()
        let directPeers = Set(engine.directPeerIDs())
        let needsReport = withLock {
            lastCenter != center
                || now.timeIntervalSince(lastReport) >= 60
                || lastReportedPeers != directPeers
        }
        if needsReport {
            let request = ETProto.ReportPeersRequest(
                myPeerID: engine.localPeerID,
                peerInfos: directPeerInfo(engine: engine)
            )
            do {
                _ = try await ETDirectConnector.rpc(
                    engine: engine,
                    to: center,
                    descriptor: ETProto.peerCenterDescriptor(
                        networkName: engine.networkName,
                        method: 1
                    ),
                    request: request.encode(),
                    timeout: 5
                )
                lastReport = now
                lastCenter = center
                lastReportedPeers = directPeers
            } catch {
                engine.log("PeerCenter：向 center=\(center) 上报直连 peer 失败：\(error.localizedDescription)")
            }
        }

        let (needsGet, currentDigest) = withLock {
            if digest != 0, now.timeIntervalSince(lastGlobalMapUpdate) > 120 {
                digest = 0
            }
            return (now.timeIntervalSince(lastGet) >= 15, digest)
        }
        guard needsGet else { return }
        do {
            let raw = try await ETDirectConnector.rpc(
                engine: engine,
                to: center,
                descriptor: ETProto.peerCenterDescriptor(
                    networkName: engine.networkName,
                    method: 2
                ),
                request: ETProto.GetGlobalPeerMapRequest(digest: currentDigest).encode(),
                timeout: 5
            )
            let response = try ETProto.GetGlobalPeerMapResponse.decode(raw)
            lastGet = now
            if response.entries.isEmpty {
                return
            }
            withLock {
                globalMap.removeAll()
                pairUpdatedAt.removeAll()
                let updated = Date()
                for entry in response.entries {
                    for peer in entry.info.directPeers {
                        globalMap[entry.peerID, default: [:]][peer.peerID] = peer.latencyMs
                        pairUpdatedAt["\(entry.peerID):\(peer.peerID)"] = updated
                    }
                }
                digest = response.digest ?? responseDigest(globalMap)
                lastGlobalMapUpdate = updated
            }
            engine.onPeerCenterMapUpdated()
            engine.log(
                "PeerCenter：从 center=\(center) 更新直连表 "
                    + response.entries.map { "\($0.peerID)->\($0.info.directPeers.count)" }
                        .joined(separator: ",")
            )
        } catch {
            engine.log("PeerCenter：从 center=\(center) 拉取全局直连表失败：\(error.localizedDescription)")
        }
    }

    private func directPeerInfo(engine: ETWireEngine) -> ETProto.PeerInfoForGlobalMap {
        ETProto.PeerInfoForGlobalMap(
            directPeers: engine.directPeerIDs().map {
                ETProto.DirectPeerLatency(
                    peerID: $0,
                    latencyMs: engine.peerLatencyMs($0)
                )
            }
        )
    }

    // MARK: - 服务端

    func handleReportPeers(_ request: ETProto.ReportPeersRequest) {
        lock.lock()
        let now = Date()
        for peer in request.peerInfos.directPeers {
            globalMap[request.myPeerID, default: [:]][peer.peerID] = peer.latencyMs
            pairUpdatedAt["\(request.myPeerID):\(peer.peerID)"] = now
        }
        digest = responseDigest(globalMap)
        lock.unlock()
    }

    func latencyMs(from src: UInt32, to dst: UInt32) -> Int32? {
        lock.lock()
        defer { lock.unlock() }
        return globalMap[src]?[dst] ?? globalMap[dst]?[src]
    }

    func snapshotMap() -> [UInt32: [UInt32: Int32]] {
        lock.lock()
        defer { lock.unlock() }
        return globalMap
    }

    func handleGetGlobalPeerMap(
        _ request: ETProto.GetGlobalPeerMapRequest
    ) -> ETProto.GetGlobalPeerMapResponse {
        lock.lock()
        defer { lock.unlock() }
        if request.digest != 0, request.digest == digest {
            // 官方 server 用 `GetGlobalPeerMapResponse::default()` 表示没变化；
            // 不能带 digest，否则官方客户端会把它当成新数据并用空 map 覆盖。
            return ETProto.GetGlobalPeerMapResponse(entries: [], digest: nil)
        }
        let entries = globalMap
            .sorted { $0.key < $1.key }
            .map { source, peers in
                ETProto.GlobalPeerMapEntry(
                    peerID: source,
                    info: ETProto.PeerInfoForGlobalMap(
                        directPeers: peers
                            .sorted { $0.key < $1.key }
                            .map { ETProto.DirectPeerLatency(peerID: $0.key, latencyMs: $0.value) }
                    )
                )
            }
        return ETProto.GetGlobalPeerMapResponse(entries: entries, digest: digest)
    }

    /// 官方用 `DefaultHasher` 对排序后的 (src,dst) 求 digest；digest 只在
    /// 同一个 center 的请求/响应之间比较，算法本身不跨实现，这里用 FNV-1a。
    private func responseDigest(_ map: [UInt32: [UInt32: Int32]]) -> UInt64 {
        var hash: UInt64 = 0xcbf2_9ce4_8422_2325
        let pairs = map.keys.sorted().flatMap { source in
            (map[source]?.keys.sorted() ?? []).map { (source, $0) }
        }
        for (source, destination) in pairs {
            for value in [source, destination] {
                var number = UInt64(value)
                for _ in 0..<4 {
                    hash ^= number & 0xFF
                    hash = hash &* 0x100_0000_01b3
                    number >>= 8
                }
            }
        }
        return hash
    }

    /// 清理 180 秒没有更新的条目（官方 `clean_outdated_peer_data`）。
    func prune() {
        lock.lock()
        defer { lock.unlock() }
        let cutoff = Date().addingTimeInterval(-180)
        for (key, updated) in pairUpdatedAt where updated < cutoff {
            pairUpdatedAt.removeValue(forKey: key)
            let parts = key.split(separator: ":").compactMap { UInt32($0) }
            guard parts.count == 2 else { continue }
            globalMap[parts[0]]?.removeValue(forKey: parts[1])
            if globalMap[parts[0]]?.isEmpty == true {
                globalMap.removeValue(forKey: parts[0])
            }
        }
        digest = responseDigest(globalMap)
    }
}
