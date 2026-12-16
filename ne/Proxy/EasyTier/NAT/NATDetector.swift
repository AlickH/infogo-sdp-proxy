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
        TransportEndpoint(scheme: "udp", host: "stun.chat.bilibili.com", port: 3478),
        TransportEndpoint(scheme: "udp", host: "stun.hitv.com", port: 3478)
    ]

    /// 官方 `DEFAULT_UDP_STUN_SERVERS`（`common/stun.rs`）：txt 动态列表居首，其后为固定项。
    static let officialUDPSTUNURLs: [String] = [
        "txt:stun.easytier.cn",
        "udp://stun.miwifi.com:3478",
        "udp://stun.chat.bilibili.com:3478",
        "udp://stun.hitv.com:3478"
    ]

    /// 官方 `DEFAULT_UDP_V6_STUN_SERVERS`（`common/stun.rs`）：IPv6 公网地址发现专用。
    static let officialUDPV6STUNURLs: [String] = ["txt:stun-v6.easytier.cn"]

    /// 向 IPv6 STUN 服务器发一次 Binding，返回服务器看到的本机公网 IPv6 地址。
    /// 与官方 `StunInfoCollector::get_public_ipv6` 一致：绑 `[::]:0` 后逐台尝试，
    /// 任意一台返回 XOR-MAPPED-ADDRESS（IPv6 族）即采用；无 IPv6 出口时返回 nil。
    static func discoverPublicIPv6(urls: [String], timeout: TimeInterval = 2) async -> String? {
        let endpoints = await resolveSTUNEndpoints(urls: urls)
        guard !endpoints.isEmpty else { return nil }
        return await withCheckedContinuation { (continuation: CheckedContinuation<String?, Never>) in
            DispatchQueue.global().async {
                continuation.resume(returning: Self.publicIPv6(endpoints: endpoints, timeout: timeout))
            }
        }
    }

    /// 从既有 v6 socket 发 Binding 取映射公网 IPv6（打洞 listener 创建用）：
    /// 与 discoverPublicIPv6 同样的逐台尝试与 XOR-MAPPED 解析，区别只是 socket 由调用方持有。
    static func mappedIPv6(socket: UDPSocket, urls: [String], timeout: TimeInterval = 2) async -> String? {
        let endpoints = await resolveSTUNEndpoints(urls: urls)
        guard !endpoints.isEmpty else { return nil }
        for endpoint in endpoints.prefix(3) {
            var tid = Data(count: 12)
            for index in 0..<12 { tid[index] = UInt8.random(in: 0...255) }
            guard let request = STUNMessage.bindingRequest(
                transactionID: tid, changeIP: false, changePort: false) else { continue }
            let mapped: String? = await withCheckedContinuation { (continuation: CheckedContinuation<String?, Never>) in
                final class OnceBox: @unchecked Sendable {
                    private let lock = NSLock()
                    private var continuation: CheckedContinuation<String?, Never>?
                    init(_ continuation: CheckedContinuation<String?, Never>) { self.continuation = continuation }
                    func resume(_ value: String?) {
                        lock.lock()
                        let pending = continuation
                        continuation = nil
                        lock.unlock()
                        pending?.resume(returning: value)
                    }
                }
                let box = OnceBox(continuation)
                let token = socket.addHandler { datagram in
                    guard let message = STUNMessage.decode(datagram.data),
                          message.transactionID == tid,
                          message.messageClass == .successResponse,
                          let value = xorMappedIPv6(message) else { return }
                    box.resume(value)
                }
                try? socket.send(request, to: endpoint)
                DispatchQueue.global().asyncAfter(deadline: .now() + timeout) {
                    socket.removeHandler(token)
                    box.resume(nil)
                }
            }
            if let mapped { return mapped }
        }
        return nil
    }

    private static func publicIPv6(endpoints: [TransportEndpoint], timeout: TimeInterval) -> String? {
        let fd = socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP)
        guard fd >= 0 else { return nil }
        defer { close(fd) }
        var bindAddress = sockaddr_in6()
        bindAddress.sin6_family = sa_family_t(AF_INET6)
        let bindResult = withUnsafePointer(to: &bindAddress) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                bind(fd, sa, socklen_t(MemoryLayout<sockaddr_in6>.size))
            }
        }
        guard bindResult == 0 else { return nil }

        for endpoint in endpoints.prefix(3) {
            guard let server = resolveIPv6(endpoint.host, port: endpoint.port) else { continue }
            var tid = Data(count: 12)
            for index in 0..<12 { tid[index] = UInt8.random(in: 0...255) }
            guard let request = STUNMessage.bindingRequest(
                transactionID: tid, changeIP: false, changePort: false) else { continue }
            var target = server
            let sent = request.withUnsafeBytes { raw in
                withUnsafePointer(to: &target) { pointer in
                    pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                        sendto(fd, raw.baseAddress, raw.count, 0, sa,
                               socklen_t(MemoryLayout<sockaddr_in6>.size))
                    }
                }
            }
            guard sent == request.count else { continue }
            var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
            let ms = Int32(max(100, min(timeout * 1000, 5000)))
            guard poll(&pfd, 1, ms) > 0, pfd.revents & Int16(POLLIN) != 0 else { continue }
            var buffer = [UInt8](repeating: 0, count: 2048)
            let received = recv(fd, &buffer, buffer.count, 0)
            guard received >= 20 else { continue }
            let response = Data(buffer.prefix(received))
            guard let message = STUNMessage.decode(response),
                  message.transactionID == tid,
                  message.messageClass == .successResponse,
                  let mapped = xorMappedIPv6(message) else { continue }
            return mapped
        }
        return nil
    }

    private static func xorMappedIPv6(_ message: STUNMessage) -> String? {
        for attribute in message.attributes where attribute.type == 0x0020 || attribute.type == 0x0001 {
            let value = attribute.value
            guard value.count >= 20, value[value.startIndex + 1] == 0x02 else { continue }
            let xor = attribute.type == 0x0020
            var mask = Data()
            mask.append(UInt8((STUNMessage.magicCookie >> 24) & 0xFF))
            mask.append(UInt8((STUNMessage.magicCookie >> 16) & 0xFF))
            mask.append(UInt8((STUNMessage.magicCookie >> 8) & 0xFF))
            mask.append(UInt8(STUNMessage.magicCookie & 0xFF))
            mask.append(message.transactionID)
            var addressBytes: [UInt8] = []
            for index in 0..<16 {
                var byte = value[value.startIndex + 4 + index]
                if xor { byte ^= mask[mask.startIndex + index] }
                addressBytes.append(byte)
            }
            guard let mapped = ETIPv6.string(bytes: addressBytes) else { continue }
            return mapped
        }
        return nil
    }

    private static func resolveIPv6(_ host: String, port: UInt16) -> sockaddr_in6? {
        var hints = addrinfo()
        hints.ai_family = AF_INET6
        hints.ai_socktype = SOCK_DGRAM
        var result: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, String(port), &hints, &result) == 0, let first = result else {
            return nil
        }
        defer { freeaddrinfo(result) }
        guard first.pointee.ai_addrlen == MemoryLayout<sockaddr_in6>.size else { return nil }
        return first.pointee.ai_addr.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { $0.pointee }
    }

    /// 官方 `DEFAULT_TCP_STUN_SERVERS`（`common/stun.rs`）：TCP 映射发现/TCP NAT 探测专用。
    static let officialTCPSTUNServers: [TransportEndpoint] = [
        "stun.hot-chilli.net", "stun.fitauto.ru", "fwa.lifesizecloud.com",
        "global.turn.twilio.com", "turn.cloudflare.com",
        "stun.voip.blackberry.com", "stun.radiojar.com"
    ].map { TransportEndpoint(scheme: "tcp", host: $0, port: 3478) }

    /// 解析一条 STUN 配置字符串：支持 `udp://host:port`、`host:port`、裸 `host`（3478）。
    static func parseSTUNServerString(_ raw: String) -> TransportEndpoint? {
        let text = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !text.isEmpty, !text.hasPrefix("txt:") else { return nil }
        if text.contains("://") {
            return try? TransportEndpoint(urlString: text)
        }
        let parts = text.split(separator: ":", maxSplits: 1)
        guard let host = parts.first, !host.isEmpty else { return nil }
        let port: UInt16 = parts.count == 2
            ? (UInt16(String(parts[1])).flatMap { $0 > 0 ? $0 : nil } ?? 3478)
            : 3478
        return TransportEndpoint(scheme: "udp", host: String(host), port: port)
    }

    /// 展开配置列表：`txt:` 前缀先查 TXT 记录（空格分隔的主机名列表，缺端口按 3478），
    /// 其余条目同步解析；txt 查询失败只跳过该项（固定项仍可用）。
    static func resolveSTUNEndpoints(urls: [String]) async -> [TransportEndpoint] {
        var endpoints: [TransportEndpoint] = []
        for raw in urls {
            let text = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            if text.hasPrefix("txt:") {
                let domain = String(text.dropFirst(4))
                if let txt = await txtRecord(domain: domain) {
                    for host in txt.split(separator: " ").compactMap({ parseSTUNServerString(String($0)) }) {
                        endpoints.append(host)
                    }
                }
            } else if let endpoint = parseSTUNServerString(text) {
                endpoints.append(endpoint)
            }
        }
        return endpoints
    }

    /// 向官方默认公共 DNS（223.5.5.5 / 180.184.1.1，与上游 `get_default_resolver_config` 一致）
    /// 发一条 UDP DNS TXT 查询，返回首条 TXT 记录的第一个字符串。
    static func txtRecord(domain: String) async -> String? {
        for server in ["223.5.5.5", "180.184.1.1"] {
            if let record = await txtRecord(domain: domain, server: server) {
                return record
            }
        }
        return nil
    }

    private static func txtRecord(domain: String, server: String) async -> String? {
        await withCheckedContinuation { (continuation: CheckedContinuation<String?, Never>) in
            DispatchQueue.global().async {
                continuation.resume(returning: Self.dnsTXTQuery(domain: domain, server: server))
            }
        }
    }

    private static func dnsTXTQuery(domain: String, server: String) -> String? {
        let fd = socket(AF_INET, SOCK_DGRAM, 0)
        guard fd >= 0 else { return nil }
        defer { close(fd) }
        var timeout = timeval(tv_sec: 3, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))

        var query = Data()
        let queryID = UInt16.random(in: 0...UInt16.max)
        query.append(UInt8(queryID >> 8))
        query.append(UInt8(queryID & 0xFF))
        query.append(contentsOf: [0x01, 0x00]) // RD
        query.append(contentsOf: [0x00, 0x01]) // QDCOUNT
        query.append(contentsOf: [0x00, 0x00]) // ANCOUNT
        query.append(contentsOf: [0x00, 0x00]) // NSCOUNT
        query.append(contentsOf: [0x00, 0x00]) // ARCOUNT
        for label in domain.split(separator: ".") {
            let bytes = Array(label.utf8)
            guard !bytes.isEmpty, bytes.count < 64 else { return nil }
            query.append(UInt8(bytes.count))
            query.append(contentsOf: bytes)
        }
        query.append(0)
        query.append(contentsOf: [0x00, 0x10]) // TYPE TXT
        query.append(contentsOf: [0x00, 0x01]) // CLASS IN

        var serverAddr = sockaddr_in()
        serverAddr.sin_family = sa_family_t(AF_INET)
        serverAddr.sin_port = UInt16(53).bigEndian
        guard inet_pton(AF_INET, server, &serverAddr.sin_addr) == 1 else { return nil }
        let sent = query.withUnsafeBytes { raw in
            withUnsafePointer(to: &serverAddr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                    sendto(fd, raw.baseAddress, raw.count, 0, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
        }
        guard sent == query.count else { return nil }

        var buffer = [UInt8](repeating: 0, count: 2048)
        let received = recv(fd, &buffer, buffer.count, 0)
        guard received > 12, buffer.count >= received else { return nil }
        let responseID = (UInt16(buffer[0]) << 8) | UInt16(buffer[1])
        guard responseID == queryID else { return nil }
        let questionCount = (Int(buffer[4]) << 8) | Int(buffer[5])
        let answerCount = (Int(buffer[6]) << 8) | Int(buffer[7])
        guard answerCount > 0 else { return nil }

        func skipName(_ offset: Int) -> Int? {
            var position = offset
            while position < received {
                let length = Int(buffer[position])
                if length == 0 { return position + 1 }
                if length & 0xC0 == 0xC0 { return position + 2 }
                position += 1 + length
            }
            return nil
        }
        var cursor = 12
        for _ in 0..<questionCount {
            guard let nameEnd = skipName(cursor), nameEnd + 4 <= received else { return nil }
            cursor = nameEnd + 4
        }
        for _ in 0..<answerCount {
            guard let nameEnd = skipName(cursor), nameEnd + 10 <= received else { return nil }
            let type = (Int(buffer[nameEnd]) << 8) | Int(buffer[nameEnd + 1])
            let dataLength = (Int(buffer[nameEnd + 8]) << 8) | Int(buffer[nameEnd + 9])
            let dataStart = nameEnd + 10
            guard dataStart + dataLength <= received else { return nil }
            if type == 16 { // TXT
                var strings: [String] = []
                var position = dataStart
                let end = dataStart + dataLength
                while position < end {
                    let length = Int(buffer[position])
                    position += 1
                    guard position + length <= end else { return nil }
                    strings.append(String(decoding: buffer[position..<position + length], as: UTF8.self))
                    position += length
                }
                return strings.first
            }
            cursor = dataStart + dataLength
        }
        return nil
    }

    /// TCP NAT 粗分类，与官方 `nat_type_tcp` 对齐（无 CHANGE-REQUEST 换址探测，
    /// 故不区分 OpenInternet 之外的 cone 子类；映射全等即 cone，端口全等于本地端口再判 NoPat）。
    static func tcpNATType(
        mappedEndpoints: [TransportEndpoint],
        localPort: UInt16,
        localIPv4: String?
    ) -> UdpNATType {
        guard mappedEndpoints.count >= 2 else { return .unknown }
        let unique = Set(mappedEndpoints)
        guard unique.count == 1, let only = unique.first else { return .symmetric }
        if let localIPv4, only.host == localIPv4, only.port == localPort {
            return .openInternet
        }
        if only.port == localPort {
            return .noPAT
        }
        return .fullCone
    }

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
        var extraMapped: TransportEndpoint?
        if let extraServer, !servers.contains(extraServer) {
            let observation = await demux.request(
                server: extraServer,
                changeIP: false,
                changePort: false,
                timeout: timeout
            )
            extraMapped = observation?.mapped
        }
        // 兜底（与官方 Rust easytier-core 一致）：若 extraServer 未配置或超时，
        // 另绑一个新本地端口的临时 UDPSocket，向主探测已确认可达的 STUN 发一次 Binding，
        // 借新五元组拿到下一条 NAT 映射端口，从而准确区分 SymmetricEasyInc / Dec。
        if extraMapped == nil,
           let reachableServer = observations.first(where: { $0.mapped != nil })?.server,
           let extraSocket = try? UDPSocket(port: 0) {
            defer { extraSocket.closeSocket() }
            let extraDemux = STUNDemultiplexer(socket: extraSocket)
            defer { extraDemux.close() }
            let observation = await extraDemux.request(
                server: reachableServer,
                changeIP: false,
                changePort: false,
                timeout: timeout
            )
            extraMapped = observation?.mapped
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
        _ = PhysicalPath.bind(fd, family: AF_INET)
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

// MARK: - NAT-PMP (RFC 6886) & UPnP IGD 端口映射（ET9）

struct NATPortMappingResult: Equatable, Sendable {
    let proto: String          // "udp" | "tcp"
    let publicIP: String
    let externalPort: UInt16
    let internalPort: UInt16
    let lifetimeSeconds: UInt32
    let source: String         // "nat-pmp" | "upnp"
    let gateway: String?
    let controlURL: URL?
    let serviceType: String?

    var listenerURL: String {
        "\(proto)://\(publicIP):\(externalPort)"
    }
}

/// 纯 Swift 轻量 NAT 端口映射客户端（NAT-PMP RFC 6886 + UPnP IGD SSDP/SOAP）。
/// 失败或超时（≤2s）静默返回 nil，绝不阻塞引擎启动。
enum NATPortMapper {
    // MARK: NAT-PMP (RFC 6886)

    static let natPMPPort: UInt16 = 5351

    static func buildNATPMPExternalIPRequest() -> Data {
        Data([0x00, 0x00]) // version=0, op=0
    }

    static func parseNATPMPExternalIPResponse(_ data: Data) -> String? {
        guard data.count >= 12 else { return nil }
        let base = data.startIndex
        guard data[base] == 0x00, data[base + 1] == 0x80 else { return nil }
        let resultCode = (UInt16(data[base + 2]) << 8) | UInt16(data[base + 3])
        guard resultCode == 0 else { return nil }
        return "\(data[base + 8]).\(data[base + 9]).\(data[base + 10]).\(data[base + 11])"
    }

    static func buildNATPMPMapRequest(
        proto: String,
        internalPort: UInt16,
        externalPort: UInt16,
        lifetime: UInt32 = 3600
    ) -> Data {
        let op: UInt8 = proto.lowercased() == "tcp" ? 2 : 1
        return Data([
            0x00, op, 0x00, 0x00,
            UInt8(internalPort >> 8), UInt8(internalPort & 0xFF),
            UInt8(externalPort >> 8), UInt8(externalPort & 0xFF),
            UInt8((lifetime >> 24) & 0xFF), UInt8((lifetime >> 16) & 0xFF),
            UInt8((lifetime >> 8) & 0xFF), UInt8(lifetime & 0xFF),
        ])
    }

    static func parseNATPMPMapResponse(
        _ data: Data,
        expectedProto: String
    ) -> (internalPort: UInt16, externalPort: UInt16, lifetime: UInt32)? {
        guard data.count >= 16 else { return nil }
        let base = data.startIndex
        let expectedOp: UInt8 = (expectedProto.lowercased() == "tcp" ? 2 : 1) | 0x80
        guard data[base] == 0x00, data[base + 1] == expectedOp else { return nil }
        let resultCode = (UInt16(data[base + 2]) << 8) | UInt16(data[base + 3])
        guard resultCode == 0 else { return nil }
        let intPort = (UInt16(data[base + 8]) << 8) | UInt16(data[base + 9])
        let extPort = (UInt16(data[base + 10]) << 8) | UInt16(data[base + 11])
        let life = (UInt32(data[base + 12]) << 24) | (UInt32(data[base + 13]) << 16)
            | (UInt32(data[base + 14]) << 8) | UInt32(data[base + 15])
        return (intPort, extPort, life)
    }

    /// 推导默认网关（家用私网 /24 取 .1；无法推导时返回 nil）。
    static func inferGatewayIPv4(from localIP: String?) -> String? {
        guard let localIP else { return nil }
        let parts = localIP.split(separator: ".")
        guard parts.count == 4,
              let a = Int(parts[0]), let b = Int(parts[1]), let c = Int(parts[2]) else {
            return nil
        }
        let isPrivate = (a == 10) || (a == 172 && (16...31).contains(b)) || (a == 192 && b == 168)
        guard isPrivate else { return nil }
        return "\(a).\(b).\(c).1"
    }

    static func mapViaNATPMP(
        gateway: String,
        proto: String,
        internalPort: UInt16,
        lifetime: UInt32 = 3600,
        timeout: TimeInterval = 1.5
    ) -> NATPortMappingResult? {
        guard let extIPData = udpExchange(
            host: gateway, port: natPMPPort,
            payload: buildNATPMPExternalIPRequest(), timeout: timeout),
              let publicIP = parseNATPMPExternalIPResponse(extIPData),
              publicIP != "0.0.0.0" else {
            return nil
        }
        guard let mapData = udpExchange(
            host: gateway, port: natPMPPort,
            payload: buildNATPMPMapRequest(
                proto: proto, internalPort: internalPort,
                externalPort: internalPort, lifetime: lifetime),
            timeout: timeout),
              let mapped = parseNATPMPMapResponse(mapData, expectedProto: proto),
              mapped.externalPort > 0 else {
            return nil
        }
        return NATPortMappingResult(
            proto: proto.lowercased(),
            publicIP: publicIP,
            externalPort: mapped.externalPort,
            internalPort: mapped.internalPort,
            lifetimeSeconds: mapped.lifetime,
            source: "nat-pmp",
            gateway: gateway,
            controlURL: nil,
            serviceType: nil
        )
    }

    // MARK: UPnP IGD (SSDP + SOAP)

    static let ssdpHost = "239.255.255.250"
    static let ssdpPort: UInt16 = 1900

    static func buildSSDPSearch(
        st: String = "urn:schemas-upnp-org:device:InternetGatewayDevice:1"
    ) -> Data {
        let text = "M-SEARCH * HTTP/1.1\r\n"
            + "HOST: 239.255.255.250:1900\r\n"
            + "MAN: \"ssdp:discover\"\r\n"
            + "MX: 1\r\n"
            + "ST: \(st)\r\n\r\n"
        return Data(text.utf8)
    }

    static func parseSSDPLocation(_ response: Data) -> URL? {
        guard let text = String(data: response, encoding: .utf8) else { return nil }
        for line in text.components(separatedBy: "\r\n") {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.lowercased().hasPrefix("location:"),
               let colon = trimmed.firstIndex(of: ":") {
                let value = trimmed[trimmed.index(after: colon)...]
                    .trimmingCharacters(in: .whitespaces)
                if let url = URL(string: value) { return url }
            }
        }
        return nil
    }

    static func parseUPnPControlURL(
        deviceXML: String,
        baseURL: URL
    ) -> (controlURL: URL, serviceType: String)? {
        let targets = [
            "urn:schemas-upnp-org:service:WANIPConnection:2",
            "urn:schemas-upnp-org:service:WANIPConnection:1",
            "urn:schemas-upnp-org:service:WANPPPConnection:1",
        ]
        let blocks = deviceXML.components(separatedBy: "<service>")
        for block in blocks.dropFirst() {
            let endBlock = block.components(separatedBy: "</service>").first ?? block
            guard let st = extractXMLTag("serviceType", from: endBlock),
                  targets.contains(st),
                  let rawCtrl = extractXMLTag("controlURL", from: endBlock),
                  !rawCtrl.isEmpty else {
                continue
            }
            if let resolved = URL(string: rawCtrl, relativeTo: baseURL)?.absoluteURL {
                return (resolved, st)
            }
        }
        return nil
    }

    static func buildSOAPGetExternalIPAddress(serviceType: String) -> Data {
        let xml = "<?xml version=\"1.0\"?>"
            + "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" "
            + "s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">"
            + "<s:Body><u:GetExternalIPAddress xmlns:u=\"\(serviceType)\"/>"
            + "</s:Body></s:Envelope>"
        return Data(xml.utf8)
    }

    static func buildSOAPAddPortMapping(
        serviceType: String,
        proto: String,
        internalIP: String,
        internalPort: UInt16,
        externalPort: UInt16,
        lifetime: UInt32 = 3600
    ) -> Data {
        let upperProto = proto.uppercased() == "TCP" ? "TCP" : "UDP"
        let xml = "<?xml version=\"1.0\"?>"
            + "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" "
            + "s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">"
            + "<s:Body><u:AddPortMapping xmlns:u=\"\(serviceType)\">"
            + "<NewRemoteHost></NewRemoteHost>"
            + "<NewExternalPort>\(externalPort)</NewExternalPort>"
            + "<NewProtocol>\(upperProto)</NewProtocol>"
            + "<NewInternalPort>\(internalPort)</NewInternalPort>"
            + "<NewInternalClient>\(internalIP)</NewInternalClient>"
            + "<NewEnabled>1</NewEnabled>"
            + "<NewPortMappingDescription>EasyTier</NewPortMappingDescription>"
            + "<NewLeaseDuration>\(lifetime)</NewLeaseDuration>"
            + "</u:AddPortMapping></s:Body></s:Envelope>"
        return Data(xml.utf8)
    }

    static func buildSOAPDeletePortMapping(
        serviceType: String,
        proto: String,
        externalPort: UInt16
    ) -> Data {
        let upperProto = proto.uppercased() == "TCP" ? "TCP" : "UDP"
        let xml = "<?xml version=\"1.0\"?>"
            + "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" "
            + "s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">"
            + "<s:Body><u:DeletePortMapping xmlns:u=\"\(serviceType)\">"
            + "<NewRemoteHost></NewRemoteHost>"
            + "<NewExternalPort>\(externalPort)</NewExternalPort>"
            + "<NewProtocol>\(upperProto)</NewProtocol>"
            + "</u:DeletePortMapping></s:Body></s:Envelope>"
        return Data(xml.utf8)
    }

    static func parseSOAPExternalIP(_ xml: String) -> String? {
        guard let ip = extractXMLTag("NewExternalIPAddress", from: xml),
              !ip.isEmpty, ip != "0.0.0.0" else { return nil }
        return ip
    }

    private static func extractXMLTag(_ tag: String, from xml: String) -> String? {
        guard let open = xml.range(of: "<\(tag)>"),
              let close = xml.range(of: "</\(tag)>", range: open.upperBound..<xml.endIndex) else {
            return nil
        }
        return xml[open.upperBound..<close.lowerBound]
            .trimmingCharacters(in: .whitespacesAndNewlines)
    }

    static func mapViaUPnP(
        proto: String,
        internalIP: String,
        internalPort: UInt16,
        lifetime: UInt32 = 3600,
        timeout: TimeInterval = 2.0
    ) async -> NATPortMappingResult? {
        guard let ssdpResp = udpExchange(
            host: ssdpHost, port: ssdpPort,
            payload: buildSSDPSearch(), timeout: min(timeout, 1.5)),
              let locationURL = parseSSDPLocation(ssdpResp) else {
            return nil
        }
        let cfg = URLSessionConfiguration.ephemeral
        cfg.timeoutIntervalForRequest = timeout
        cfg.timeoutIntervalForResource = timeout
        let session = URLSession(configuration: cfg)
        defer { session.invalidateAndCancel() }

        guard let (xmlData, _) = try? await session.data(from: locationURL),
              let xmlStr = String(data: xmlData, encoding: .utf8),
              let ctrl = parseUPnPControlURL(deviceXML: xmlStr, baseURL: locationURL) else {
            return nil
        }

        var ipReq = URLRequest(url: ctrl.controlURL)
        ipReq.httpMethod = "POST"
        ipReq.setValue("text/xml; charset=\"utf-8\"", forHTTPHeaderField: "Content-Type")
        ipReq.setValue("\"\(ctrl.serviceType)#GetExternalIPAddress\"", forHTTPHeaderField: "SOAPACTION")
        ipReq.httpBody = buildSOAPGetExternalIPAddress(serviceType: ctrl.serviceType)
        guard let (ipRespData, ipResp) = try? await session.data(for: ipReq),
              (ipResp as? HTTPURLResponse)?.statusCode == 200,
              let ipXML = String(data: ipRespData, encoding: .utf8),
              let publicIP = parseSOAPExternalIP(ipXML) else {
            return nil
        }

        var addReq = URLRequest(url: ctrl.controlURL)
        addReq.httpMethod = "POST"
        addReq.setValue("text/xml; charset=\"utf-8\"", forHTTPHeaderField: "Content-Type")
        addReq.setValue("\"\(ctrl.serviceType)#AddPortMapping\"", forHTTPHeaderField: "SOAPACTION")
        addReq.httpBody = buildSOAPAddPortMapping(
            serviceType: ctrl.serviceType, proto: proto,
            internalIP: internalIP, internalPort: internalPort,
            externalPort: internalPort, lifetime: lifetime
        )
        guard let (addRespData, addResp) = try? await session.data(for: addReq),
              (addResp as? HTTPURLResponse)?.statusCode == 200 else {
            return nil
        }
        let addBody = String(data: addRespData, encoding: .utf8) ?? ""
        if addBody.contains("<Fault>") || addBody.contains(":Fault>") { return nil }

        return NATPortMappingResult(
            proto: proto.lowercased(),
            publicIP: publicIP,
            externalPort: internalPort,
            internalPort: internalPort,
            lifetimeSeconds: lifetime,
            source: "upnp",
            gateway: nil,
            controlURL: ctrl.controlURL,
            serviceType: ctrl.serviceType
        )
    }

    /// 优先尝试 NAT-PMP，失败后回退 UPnP IGD；全程 ≤2s，失败静默返回 nil。
    static func mapPort(
        proto: String,
        internalPort: UInt16,
        lifetime: UInt32 = 3600
    ) async -> NATPortMappingResult? {
        let localIP = NATDetector.localIPv4()
        if let gw = inferGatewayIPv4(from: localIP),
           let pmp = mapViaNATPMP(gateway: gw, proto: proto, internalPort: internalPort,
                                  lifetime: lifetime, timeout: 1.0) {
            return pmp
        }
        if let localIP {
            return await mapViaUPnP(proto: proto, internalIP: localIP,
                                    internalPort: internalPort, lifetime: lifetime, timeout: 1.8)
        }
        return nil
    }

    /// 停止引擎时 best-effort 释放映射。
    static func deleteMapping(_ mapping: NATPortMappingResult) {
        if mapping.source == "nat-pmp", let gw = mapping.gateway {
            _ = udpExchange(
                host: gw, port: natPMPPort,
                payload: buildNATPMPMapRequest(
                    proto: mapping.proto,
                    internalPort: mapping.internalPort,
                    externalPort: 0,
                    lifetime: 0
                ),
                timeout: 0.5
            )
            return
        }
        if mapping.source == "upnp", let ctrlURL = mapping.controlURL, let st = mapping.serviceType {
            let cfg = URLSessionConfiguration.ephemeral
            cfg.timeoutIntervalForRequest = 1.0
            let session = URLSession(configuration: cfg)
            var req = URLRequest(url: ctrlURL)
            req.httpMethod = "POST"
            req.setValue("text/xml; charset=\"utf-8\"", forHTTPHeaderField: "Content-Type")
            req.setValue("\"\(st)#DeletePortMapping\"", forHTTPHeaderField: "SOAPACTION")
            req.httpBody = buildSOAPDeletePortMapping(
                serviceType: st, proto: mapping.proto, externalPort: mapping.externalPort)
            session.dataTask(with: req) { _, _, _ in
                session.finishTasksAndInvalidate()
            }.resume()
        }
    }

    private static func udpExchange(
        host: String,
        port: UInt16,
        payload: Data,
        timeout: TimeInterval
    ) -> Data? {
        let fd = socket(AF_INET, SOCK_DGRAM, 0)
        guard fd >= 0 else { return nil }
        defer { close(fd) }

        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        guard inet_pton(AF_INET, host, &addr.sin_addr) == 1 else { return nil }

        let sent = payload.withUnsafeBytes { raw in
            withUnsafePointer(to: &addr) { aPtr in
                aPtr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                    sendto(fd, raw.baseAddress, raw.count, 0, sa,
                           socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
        }
        guard sent == payload.count else { return nil }

        var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
        let ms = Int32(max(100, min(timeout * 1000, 3000)))
        guard poll(&pfd, 1, ms) > 0 else { return nil }

        var buf = [UInt8](repeating: 0, count: 2048)
        let n = recv(fd, &buf, buf.count, 0)
        guard n > 0 else { return nil }
        return Data(buf[0..<n])
    }
}
