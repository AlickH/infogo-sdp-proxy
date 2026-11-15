import Foundation

/// 打洞候选通告（会话密钥加密后经控制面交换）。
///
/// 内容是「我这边能被外部看到的候选地址」：
/// - cone NAT：唯一映射地址；
/// - 端口可预测的对称 NAT：映射地址 + 按步长预测的若干个端口；
/// - 难打洞的对称 NAT：映射地址 + ±20 的端口窗口。
struct PunchAdvertisement: Codable, Equatable {
    var natType: UInt8
    var candidates: [String]
    var timestamp: Double

    init(natType: UdpNATType, candidates: [TransportEndpoint], timestamp: Date = Date()) {
        self.natType = natType.rawValue
        self.candidates = candidates.map { "\($0.host):\($0.port)" }
        self.timestamp = timestamp.timeIntervalSince1970
    }

    var endpoints: [TransportEndpoint] {
        candidates.compactMap { value in
            let parts = value.split(separator: ":", maxSplits: 1)
            guard parts.count == 2, let port = UInt16(parts[1]) else { return nil }
            return TransportEndpoint(scheme: "udp", host: String(parts[0]), port: port)
        }
    }
}

/// 打洞探测包的内容（会话密钥 AEAD 加密）。
struct PunchToken: Equatable {
    enum Kind: UInt8 {
        case request = 0
        case reply = 1
    }

    var kind: Kind
    var nonce: UInt64

    func encode() -> Data {
        var data = Data()
        data.append(kind.rawValue)
        data.appendUInt64(nonce)
        return data
    }

    init(kind: Kind, nonce: UInt64) {
        self.kind = kind
        self.nonce = nonce
    }

    init?(data: Data) {
        guard data.count == 9 else { return nil }
        guard let kind = Kind(rawValue: data[0]) else { return nil }
        self.kind = kind
        self.nonce = data.readUInt64(at: 1)
    }
}

/// 一次打洞尝试要发出的包。
struct PunchDirective: Equatable {
    var peerID: PeerID
    var endpoint: TransportEndpoint
    var nonce: UInt64
}

/// 打洞状态机。
///
/// 语义对齐官方 EasyTier 的退避表 `[1,1,2,4,4,8,8,16,64]s`：
/// 每轮在 4 秒内持续向所有候选地址发探测包（官方同样是短间隔连发），
/// 一轮失败后按退避表进入下一轮；同时**立刻退回中继**保证可达性，
/// 打洞在后台继续。确认直连后停止打洞。
final class HolePunchCoordinator: @unchecked Sendable {
    enum Phase: Equatable {
        case idle
        case waitingCandidates
        case punching
        case direct
    }

    /// 每轮内探测包的发送间隔。
    static let burstInterval: TimeInterval = 0.2
    /// 每轮持续时间。
    static let burstDuration: TimeInterval = 4
    /// 轮与轮之间的退避（秒），与官方一致。
    static let backoffSchedule: [TimeInterval] = [1, 1, 2, 4, 4, 8, 8, 16, 64]

    private struct State {
        var phase: Phase
        var candidates: [TransportEndpoint]
        var peerNATType: UdpNATType
        var nextBurstAt: Date
        var nextSendAt: Date
        var burstEndsAt: Date
        var attempt: Int
        var confirmedEndpoint: TransportEndpoint?
        var nonce: UInt64
        var lastPunchSentAt: Date?
    }

    private let localPeerID: PeerID
    private let lock = NSLock()
    private var states: [PeerID: State] = [:]
    private var enabled: Bool

    init(localPeerID: PeerID, enabled: Bool) {
        self.localPeerID = localPeerID
        self.enabled = enabled
    }

    func setEnabled(_ enabled: Bool) {
        lock.lock()
        self.enabled = enabled
        lock.unlock()
    }

    /// 收到对端候选后开始/更新打洞。返回是否应该立即开始。
    @discardableResult
    func receiveAdvertisement(
        _ advertisement: PunchAdvertisement,
        from peerID: PeerID,
        now: Date = Date()
    ) -> Bool {
        guard enabled else { return false }
        var candidates = advertisement.endpoints.filter { $0.port != 0 }
        candidates = Array(Set(candidates))
        guard !candidates.isEmpty else { return false }

        lock.lock()
        defer { lock.unlock() }
        if var existing = states[peerID] {
            if existing.phase == .direct || existing.phase == .punching {
                // 已在打洞：补充新候选，不重置已消耗的退避轮次。
                let merged = Set(existing.candidates).union(candidates)
                existing.candidates = Array(merged)
                states[peerID] = existing
                return false
            }
            existing.phase = .punching
            existing.candidates = candidates
            existing.peerNATType = UdpNATType(rawValue: advertisement.natType) ?? .unknown
            existing.nextBurstAt = now
            existing.nextSendAt = now
            existing.burstEndsAt = .distantPast
            existing.attempt = 0
            states[peerID] = existing
            return true
        }

        states[peerID] = State(
            phase: .punching,
            candidates: candidates,
            peerNATType: UdpNATType(rawValue: advertisement.natType) ?? .unknown,
            nextBurstAt: now,
            nextSendAt: now,
            burstEndsAt: .distantPast,
            attempt: 0,
            confirmedEndpoint: nil,
            nonce: Self.randomNonce(),
            lastPunchSentAt: nil
        )
        return true
    }

    /// 周期调用：返回此刻要发出的探测包。
    func tick(now: Date = Date()) -> [PunchDirective] {
        lock.lock()
        defer { lock.unlock() }
        guard enabled else { return [] }

        var directives: [PunchDirective] = []
        for (peerID, original) in states {
            guard original.phase == .punching else { continue }
            var state = original

            // 新一轮 burst 开始：换一个 nonce，重新连发。
            if now >= state.nextBurstAt {
                state.burstEndsAt = now.addingTimeInterval(Self.burstDuration)
                state.nextSendAt = now
                state.nonce = Self.randomNonce()
            }

            if now >= state.nextSendAt, now < state.burstEndsAt {
                for endpoint in state.candidates {
                    directives.append(PunchDirective(
                        peerID: peerID,
                        endpoint: endpoint,
                        nonce: state.nonce
                    ))
                }
                state.nextSendAt = now.addingTimeInterval(Self.burstInterval)
            }

            if now >= state.burstEndsAt {
                let backoff = Self.backoffSchedule[
                    min(state.attempt, Self.backoffSchedule.count - 1)
                ]
                state.attempt += 1
                state.nextBurstAt = state.burstEndsAt.addingTimeInterval(backoff)
            }
            states[peerID] = state
        }
        return directives.sorted { lhs, rhs in
            if lhs.peerID != rhs.peerID { return lhs.peerID.rawValue < rhs.peerID.rawValue }
            return lhs.endpoint.port < rhs.endpoint.port
        }
    }

    /// 收到对端的打洞探测包（AEAD 已验证）。返回需要回给它的探测地址。
    func receivePunch(
        from peerID: PeerID,
        endpoint: TransportEndpoint,
        nonce: UInt64,
        now: Date = Date()
    ) -> TransportEndpoint? {
        lock.lock()
        defer { lock.unlock() }
        guard enabled else { return nil }
        var state = states[peerID] ?? State(
            phase: .punching,
            candidates: [],
            peerNATType: .unknown,
            nextBurstAt: now,
            nextSendAt: now,
            burstEndsAt: .distantPast,
            attempt: 0,
            confirmedEndpoint: nil,
            nonce: Self.randomNonce(),
            lastPunchSentAt: nil
        )
        // 对端能往这个地址打进来，说明这条路径（至少单向）是通的。
        // 双向确认由 reply 完成；这里先记录候选，reply 到达再升级为 direct。
        if !state.candidates.contains(endpoint) {
            state.candidates.append(endpoint)
        }
        states[peerID] = state
        _ = nonce
        return endpoint
    }

    /// 收到对端的 reply：直连成立。
    func confirmDirect(
        peerID: PeerID,
        endpoint: TransportEndpoint,
        now: Date = Date()
    ) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard var state = states[peerID] else { return false }
        if state.phase == .direct, state.confirmedEndpoint == endpoint {
            return false
        }
        state.phase = .direct
        state.confirmedEndpoint = endpoint
        state.candidates = [endpoint]
        states[peerID] = state
        return true
    }

    /// 直连路径失效（长时间没有流量）：重新开始打洞。
    func invalidateDirect(peerID: PeerID, now: Date = Date()) {
        lock.lock()
        defer { lock.unlock() }
        guard var state = states[peerID] else { return }
        state.phase = .punching
        state.confirmedEndpoint = nil
        state.attempt = 0
        state.nextBurstAt = now
        state.nextSendAt = now
        state.burstEndsAt = .distantPast
        states[peerID] = state
    }

    func phase(for peerID: PeerID) -> Phase {
        lock.lock()
        defer { lock.unlock() }
        return states[peerID]?.phase ?? .idle
    }

    func directEndpoint(for peerID: PeerID) -> TransportEndpoint? {
        lock.lock()
        defer { lock.unlock() }
        return states[peerID]?.confirmedEndpoint
    }

    func forget(peerID: PeerID) {
        lock.lock()
        defer { lock.unlock() }
        states.removeValue(forKey: peerID)
    }

    /// 只有「打洞进行中/已直连」的 peer 值得用直连地址；否则走中继。
    func preference(for peerID: PeerID) -> TransportPreference {
        switch phase(for: peerID) {
        case .direct: return .direct
        case .punching, .waitingCandidates, .idle: return .relay
        }
    }

    private static func randomNonce() -> UInt64 {
        var value: UInt64 = 0
        for _ in 0..<8 {
            value = (value << 8) | UInt64.random(in: 0...255)
        }
        return value
    }
}
