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
