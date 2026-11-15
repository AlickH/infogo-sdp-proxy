import Darwin
import Foundation

/// UDP NAT 类型。取值与官方 EasyTier `NatType` 枚举一致（`common.proto`），
/// 直接写进 `running_info` 的 `stun_info.udp_nat_type`。
enum UdpNATType: UInt8, Codable, Equatable {
    case unknown = 0
    case openInternet = 1
    case noPAT = 2
    case fullCone = 3
    case restricted = 4
    case portRestricted = 5
    case symmetric = 6
    case symUDPFirewall = 7
    case symmetricEasyInc = 8
    case symmetricEasyDec = 9

    var isCone: Bool {
        switch self {
        case .openInternet, .noPAT, .fullCone, .restricted, .portRestricted:
            return true
        default:
            return false
        }
    }

    var isSymmetric: Bool {
        switch self {
        case .symmetric, .symmetricEasyInc, .symmetricEasyDec:
            return true
        default:
            return false
        }
    }

    var label: String {
        switch self {
        case .unknown: return "unknown"
        case .openInternet: return "open-internet"
        case .noPAT: return "no-pat"
        case .fullCone: return "full-cone"
        case .restricted: return "restricted"
        case .portRestricted: return "port-restricted"
        case .symmetric: return "symmetric"
        case .symUDPFirewall: return "symmetric-udp-firewall"
        case .symmetricEasyInc: return "symmetric-easy-inc"
        case .symmetricEasyDec: return "symmetric-easy-dec"
        }
    }
}

/// 一次 NAT 探测的完整结果。
struct NATDetectionResult: Equatable {
    var type: UdpNATType
    var localPort: UInt16
    var localIPv4: String?
    /// 各服务器看到的映射地址（去重后按端口排序）。
    var mappedEndpoints: [TransportEndpoint]
    var publicIPs: [String]
    var observations: [STUNObservation]
    var detectedAt: Date
    /// 对称 NAT 下的端口预测（对端可以按这些候选打洞）。
    var predictedEndpoints: [TransportEndpoint]

    static func empty(localPort: UInt16) -> NATDetectionResult {
        NATDetectionResult(
            type: .unknown,
            localPort: localPort,
            localIPv4: nil,
            mappedEndpoints: [],
            publicIPs: [],
            observations: [],
            detectedAt: Date(),
            predictedEndpoints: []
        )
    }

    var primaryMapped: TransportEndpoint? {
        mappedEndpoints.first
    }

    var minPort: UInt16? { mappedEndpoints.map(\.port).min() }
    var maxPort: UInt16? { mappedEndpoints.map(\.port).max() }
}

/// NAT 类型探测。
///
/// 语义与官方 EasyTier `StunNatTypeDetectResult::nat_type_udp` 对齐：
///
/// 1. 至少两个不同来源地址的 STUN 响应才算有效（否则 `Unknown`）；
/// 2. 所有映射相同 = cone：再按 CHANGE-REQUEST 的两种换址响应区分
///    OpenInternet / NoPAT / FullCone / Restricted / PortRestricted；
/// 3. 映射不同 = symmetric：公网 IP 不唯一、可用映射不足或端口跨度 > 15
///    直接判 Symmetric；否则若同端口二次绑定的映射端口与观测范围相差
///    1..99，判 SymmetricEasyInc/Dec（这些 NAT 端口按固定步长递增/递减）。
final class NATDetector: @unchecked Sendable {
    /// 官方默认 STUN 服务器（可用时优先，失败不影响分类）。
    static let defaultServers: [TransportEndpoint] = [
        TransportEndpoint(scheme: "udp", host: "stun.miwifi.com", port: 3478),
        TransportEndpoint(scheme: "udp", host: "stun.nextcloud.com", port: 3478)
    ]

    private let localPort: UInt16
    private let timeout: TimeInterval

    init(localPort: UInt16, timeout: TimeInterval = 2.5) {
        self.localPort = localPort
        self.timeout = timeout
    }

    /// - Parameter servers: 主探测用的 STUN 服务器。
    /// - Parameter extraServer: 「额外映射探测」用的服务器，必须与主探测的
    ///   目的地址不同：对称 NAT 下它会产生一个新映射，用它的端口和观测到的
    ///   端口范围比较，就能区分端口步长可预测的 symmetric-easy。
    ///   （官方用同端口再绑一个 socket 做同样的事；对 NAT 来说映射键都是
    ///   同一个本地 IP:端口 + 同一个目的地址才会命中同一条映射，因此必须
    ///   换目的地址才测得到「下一个映射」。）
    func detect(
        socket: UDPSocket,
        servers: [TransportEndpoint] = NATDetector.defaultServers,
        extraServer: TransportEndpoint? = nil
    ) async -> NATDetectionResult {
        let demux = STUNDemultiplexer(socket: socket)
        defer { demux.close() }

        var observations: [STUNObservation] = []
        await withTaskGroup(of: [STUNObservation].self) { group in
            for server in servers {
                group.addTask { [timeout] in
                    // 三种 CHANGE-REQUEST 组合并发探测，和官方一致。
                    await withTaskGroup(of: STUNObservation?.self) { inner in
                        for (changeIP, changePort) in [(false, false), (false, true), (true, true)] {
                            inner.addTask {
                                await demux.request(
                                    server: server,
                                    changeIP: changeIP,
                                    changePort: changePort,
                                    timeout: timeout
                                )
                            }
                        }
                        var results: [STUNObservation] = []
                        for await observation in inner {
                            if let observation { results.append(observation) }
                        }
                        return results
                    }
                }
            }
            for await responses in group {
                observations.append(contentsOf: responses)
            }
        }

        let localIPv4 = Self.localIPv4()
        let extraMapped: TransportEndpoint?
        if let extraServer, !servers.contains(extraServer) {
            let observation = await demux.request(
                server: extraServer,
                changeIP: false,
                changePort: false,
                timeout: timeout
            )
            extraMapped = observation?.mapped
        } else {
            extraMapped = nil
        }

        return Self.classify(
            observations: observations,
            localPort: socket.localPort,
            localIPv4: localIPv4,
            extraBindMapped: extraMapped
        )
    }



    // MARK: - 分类

    static func classify(
        observations: [STUNObservation],
        localPort: UInt16,
        localIPv4: String?,
        extraBindMapped: TransportEndpoint?
    ) -> NATDetectionResult {
        let usable = observations.filter { $0.mapped != nil }
        let mapped = Set(usable.compactMap(\.mapped))
            .sorted { $0.port < $1.port }
        let serverCount = Set(observations.map(\.responseSource)).count
        let publicIPs = Set(mapped.map(\.host)).sorted()

        var type = UdpNATType.unknown
        if serverCount >= 2, !usable.isEmpty {
            let isCone = mapped.count == 1
            if isCone {
                let ipChanged = observations.contains(where: { observation in
                    observation.responseSource.host != observation.server.host
                        || observation.sourceAddress.map { $0.host != observation.server.host } ?? false
                })
                let portChanged = observations.contains(where: { observation in
                    observation.responseSource.port != observation.server.port
                        || observation.sourceAddress.map { $0.port != observation.server.port } ?? false
                })
                let mappedToSelf = mapped.contains(where: {
                    $0.port == localPort && (localIPv4 == nil || $0.host == localIPv4)
                })
                let portUnchanged = mapped.contains(where: { $0.port == localPort })
                if ipChanged {
                    type = mappedToSelf ? .openInternet : (portUnchanged ? .noPAT : .fullCone)
                } else if portChanged {
                    type = .restricted
                } else {
                    type = .portRestricted
                }
            } else {
                let minPort = mapped.map(\.port).min() ?? 0
                let maxPort = mapped.map(\.port).max() ?? 0
                if publicIPs.count != 1 || usable.count <= 1 || maxPort - minPort > 15 {
                    type = .symmetric
                } else if let extra = extraBindMapped {
                    let extraPort = Int(extra.port)
                    let maxDiff = extraPort - Int(maxPort)
                    let minDiff = Int(minPort) - extraPort
                    if maxDiff > 0 && maxDiff < 100 {
                        type = .symmetricEasyInc
                    } else if minDiff > 0 && minDiff < 100 {
                        type = .symmetricEasyDec
                    } else {
                        type = .symmetric
                    }
                } else {
                    type = .symmetric
                }
            }
        }

        let predictions = predictedEndpoints(
            type: type,
            mapped: mapped,
            extraBindMapped: extraBindMapped
        )

        return NATDetectionResult(
            type: type,
            localPort: localPort,
            localIPv4: localIPv4,
            mappedEndpoints: mapped,
            publicIPs: publicIPs,
            observations: observations,
            detectedAt: Date(),
            predictedEndpoints: predictions
        )
    }

    /// 端口预测候选。
    ///
    /// - easy-inc/dec：按观测到的步长向前预测，最多 8 个；
    /// - hard symmetric：端口不可预测，按官方打洞的 ±20 窗口给候选；
    /// - cone：映射唯一，不需要预测。
    static func predictedEndpoints(
        type: UdpNATType,
        mapped: [TransportEndpoint],
        extraBindMapped: TransportEndpoint?
    ) -> [TransportEndpoint] {
        guard let primary = mapped.first else { return [] }
        var candidates: [TransportEndpoint] = []

        func append(offset: Int) {
            let value = Int(primary.port) + offset
            guard value > 0, value <= Int(UInt16.max) else { return }
            let endpoint = TransportEndpoint(
                scheme: "udp",
                host: primary.host,
                port: UInt16(value)
            )
            if !candidates.contains(endpoint) {
                candidates.append(endpoint)
            }
        }

        switch type {
        case .symmetricEasyInc:
            let delta = portStep(mapped: mapped, extraBindMapped: extraBindMapped) ?? 1
            for index in 1...8 { append(offset: delta * index) }
        case .symmetricEasyDec:
            let delta = portStep(mapped: mapped, extraBindMapped: extraBindMapped) ?? 1
            for index in 1...8 { append(offset: -delta * index) }
        case .symmetric:
            for offset in stride(from: -20, through: 20, by: 1) where offset != 0 {
                append(offset: offset)
            }
        default:
            break
        }
        return candidates
    }

    private static func portStep(
        mapped: [TransportEndpoint],
        extraBindMapped: TransportEndpoint?
    ) -> Int? {
        guard mapped.count >= 2 else {
            if let extra = extraBindMapped, let first = mapped.first {
                let diff = Int(extra.port) - Int(first.port)
                return diff == 0 ? nil : abs(diff)
            }
            return nil
        }
        let sorted = mapped.map { Int($0.port) }.sorted()
        var steps: [Int] = []
        for index in 1..<sorted.count {
            let step = sorted[index] - sorted[index - 1]
            if step > 0 { steps.append(step) }
        }
        guard let first = steps.first else { return nil }
        return steps.allSatisfy({ $0 == first }) ? first : nil
    }

    /// 本机在物理网卡上的 IPv4（向外部地址 connect 后读 `getsockname`，
    /// 不真的发包）。没有网络时返回 nil。
    static func localIPv4() -> String? {
        let fd = socket(AF_INET, SOCK_DGRAM, 0)
        guard fd >= 0 else { return nil }
        defer { close(fd) }
        var address = sockaddr_in()
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = in_port_t(53).bigEndian
        guard inet_pton(AF_INET, "223.5.5.5", &address.sin_addr) == 1 else { return nil }
        let result = withUnsafePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { socketAddress in
                connect(fd, socketAddress, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard result == 0 else { return nil }
        var local = sockaddr_in()
        var length = socklen_t(MemoryLayout<sockaddr_in>.size)
        let nameResult = withUnsafeMutablePointer(to: &local) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { socketAddress in
                getsockname(fd, socketAddress, &length)
            }
        }
        guard nameResult == 0 else { return nil }
        var value = local.sin_addr
        var buffer = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
        guard inet_ntop(AF_INET, &value, &buffer, socklen_t(buffer.count)) != nil else {
            return nil
        }
        return String(cString: buffer)
    }
}
