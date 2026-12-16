import Foundation

/// MASQUE 的两种传输：HTTP/3（默认）与 `network: h2`。
enum MASQUETransportKind {
    case h3
    case h2
}

enum MASQUERequestKind {
    case tcp
    case udp
    case ip
}

struct MASQUEIPRequestURI {
    let scheme: String
    let authority: String
    let path: String
}

/// 一条已建立的 MASQUE 请求流（响应 2xx 之后）。
///
/// `sendBody` 是请求流上的 DATA 字节；`sendPayload` 是 UDP/IP 载荷，
/// 由传输自己决定用 HTTP Datagram 还是 DATAGRAM capsule：
///   - HTTP/3：协商到 H3_DATAGRAM 且载荷不超过 1200 时用 datagram，
///     否则 UDP 退回 capsule（CONNECT-IP 只能走 datagram）；
///   - HTTP/2：一律 capsule。
protocol MASQUETransportRequest: AnyObject {
    var kind: MASQUERequestKind { get }
    var transportKind: MASQUETransportKind { get }
    /// UDP：单个 datagram 能承载的 UDP 载荷；IP：单个 IP 包上限。
    /// 0 表示没有可用的 datagram 承载（UDP 会退回 capsule）。
    var maxDatagramPayload: Int { get }

    func sendBody(_ data: Data, completion: @escaping (Error?) -> Void)
    func sendPayload(_ payload: Data, completion: @escaping (Error?) -> Void)
    func sendPayloads(_ payloads: [Data])
    func finishSend()
    func cancel()
    /// 消费方已实际处理 `count` 字节入站 DATA（含 capsule 封装字节）后回补接收窗口。
    func acknowledgeConsumed(_ count: Int)

    /// 安装数据面处理器；安装前到达的事件会被缓存。
    func install(onBody: @escaping (Data) -> Void,
                 onDatagram: @escaping (Data) -> Void,
                 onFailure: @escaping (Error) -> Void,
                 onFinish: @escaping () -> Void)
}

extension MASQUETransportRequest {
    func sendPayloads(_ payloads: [Data]) {
        for payload in payloads {
            sendPayload(payload) { _ in }
        }
    }
}

protocol MASQUETransport: AnyObject {
    var onFailure: ((Error) -> Void)? { get set }
    func start(_ completion: @escaping (Error?) -> Void)
    func open(kind: MASQUERequestKind, host: String, port: UInt16,
              uri: MASQUEIPRequestURI?,
              completion: @escaping (Result<MASQUETransportRequest, Error>) -> Void)
    func rttMilliseconds(_ completion: @escaping (Double) -> Void)
    func close()
}

func masqueIsIPLiteral(_ text: String) -> Bool {
    var v4 = in_addr()
    if inet_pton(AF_INET, text, &v4) == 1 { return true }
    var v6 = in6_addr()
    return inet_pton(AF_INET6, text, &v6) == 1
}

func masqueAuthority(_ host: String, _ port: UInt16,
                     alwaysPort: Bool = false) -> String {
    let name = host.contains(":") && !host.hasPrefix("[") ? "[\(host)]" : host
    if !alwaysPort && port == 443 { return name }
    return "\(name):\(port)"
}

// MARK: - 节点选项（congestion-controller / cwnd / bbr-profile / mtu / dns）

/// `dns` 里的一条上游（只接受 IP 字面量，可带端口，默认 53）。
///
/// mihomo 的 dns.ParseNameServer 还接受 `tls://` / `https://` 等形态；
/// 本实现只用隧道内的明文 DNS（L4 是 DNS-over-TCP over CONNECT，L3 是
/// 直接声明隧道 DNS），其余形态没有实现，明确拒绝而不是忽略。
struct MASQUEDNSServer: Equatable {
    let host: String
    let port: UInt16

    init?(raw: String) {
        let text = raw.trimmingCharacters(in: .whitespaces)
        guard !text.isEmpty else { return nil }
        var host = text
        var port: UInt16 = 53
        if text.hasPrefix("[") {
            guard let close = text.firstIndex(of: "]") else { return nil }
            host = String(text[text.index(after: text.startIndex)..<close])
            let rest = text[text.index(after: close)...]
            if !rest.isEmpty {
                guard rest.hasPrefix(":"),
                      let parsed = UInt16(rest.dropFirst()) else { return nil }
                port = parsed
            }
        } else if text.filter({ $0 == ":" }).count == 1,
                  let colon = text.lastIndex(of: ":") {
            // "1.1.1.1:5353"：IPv6 字面量不加括号时不可能只有一个冒号。
            let parsedHost = String(text[..<colon])
            if let parsedPort = UInt16(text[text.index(after: colon)...]) {
                host = parsedHost
                port = parsedPort
            }
        }
        guard masqueIsIPLiteral(host), port > 0 else { return nil }
        self.host = host
        self.port = port
    }
}

/// 选项解析/校验失败的明确原因。
struct MASQUEOptionError: LocalizedError {
    let message: String
    init(_ message: String) { self.message = message }
    var errorDescription: String? { message }
}

/// 节点的 QUIC 与 CONNECT-IP 选项。
///
/// 语义对齐 mihomo `adapter/outbound/masque.go` 的 MasqueOption：
///   - `congestion-controller`：QUIC 拥塞控制算法。SwiftQUIC 支持 newreno /
///     newreno / cubic / bbr / brutal；brutal 需要恒定发送速率（mihomo 从 Hysteria2 的 up/down
///     拿），MASQUE 节点没有速率字段，所以 brutal 明确拒绝。
///   - `cwnd`：初始拥塞窗口，单位是包（mihomo 把 cwnd 当包数交给 quic-go）。
///     本实现换算成字节（×1200，QUIC 初始包长）作为 newreno 的起窗，只影响
///     起窗，不改变拥塞算法本身。
///   - `bbr-profile`：只对 BBR 有意义；SwiftQUIC 没有 BBR，任何非空值都
///     明确拒绝，不假装支持。
///   - `mtu` / `remote-dns-resolve` / `dns` / `ip-stack`：只对 CONNECT-IP
///     L3 有意义，L4（h3-l4proxy）调用方会拒绝（见 MASQUEDialer）。
struct MASQUEOptions: Equatable {
    /// QUIC 初始包长（cwnd 的包→字节换算，与 SwiftQUIC 的 MSS 一致）。
    static let initialPacketSize = 1200

    var congestionControl: QUICCongestionControlKind = .cubic
    /// 是否显式配置过 congestion-controller（h2 下要拒绝 QUIC 选项）。
    var congestionControlConfigured = false
    /// 初始拥塞窗口，单位包；nil = 用 QUIC 默认初始窗口。
    var cwndPackets: Int?
    var mtu: Int?
    var remoteDNSResolve = false
    var dnsServers: [MASQUEDNSServer] = []
    /// CONNECT-IP 的 IP 栈选择；本实现只支持 "system"（透传原始 IP 包）。
    var ipStack: String?

    var initialCongestionWindowBytes: Int {
        (cwndPackets ?? 0) * Self.initialPacketSize
    }

    /// 是否带 QUIC 连接级选项（h2 传输没有 QUIC）。
    var hasQUICOptions: Bool {
        congestionControlConfigured || cwndPackets != nil
    }

    static func parse(_ values: [String: String]) throws -> MASQUEOptions {
        var options = MASQUEOptions()

        func trimmed(_ key: String) -> String? {
            guard let value = values[key]?.trimmingCharacters(in: .whitespaces),
                  !value.isEmpty else { return nil }
            return value
        }

        let rawCC = trimmed("congestion-controller")
        switch rawCC?.lowercased() {
        case nil:
            break
        case "newreno", "new_reno", "new-reno", "reno":
            options.congestionControl = .newReno
            options.congestionControlConfigured = true
        case "brutal":
            throw MASQUEOptionError("congestion-controller=brutal 需要恒定发送速率"
                + "（mihomo 取 Hysteria2 的 up/down），MASQUE 节点没有速率来源")
        case "cubic":
            options.congestionControl = .cubic
            options.congestionControlConfigured = true
        case "bbr":
            options.congestionControl = .bbr
            options.congestionControlConfigured = true
        case "bbr_meta_v1", "bbr_meta_v2":
            throw MASQUEOptionError("congestion-controller=\(rawCC ?? "") 是 mihomo "
                + "的 BBR 变体；SwiftQUIC 只实现 BBRv1，请用 bbr")
        case let other?:
            throw MASQUEOptionError("congestion-controller=\(other) 不是支持的值"
                + "（newreno）")
        }

        if let rawCWND = trimmed("cwnd") {
            guard let cwnd = Int(rawCWND) else {
                throw MASQUEOptionError("cwnd=\(rawCWND) 不是整数（单位：包）")
            }
            guard cwnd >= 2 else {
                throw MASQUEOptionError("cwnd=\(cwnd) 太小：初始窗口至少 2 个包"
                    + "（RFC 9002 最小窗口）")
            }
            guard cwnd <= 10000 else {
                throw MASQUEOptionError("cwnd=\(cwnd) 太大：上限 10000 个包（约 12MB）")
            }
            options.cwndPackets = cwnd
        }

        if let profile = trimmed("bbr-profile") {
            throw MASQUEOptionError("bbr-profile=\(profile)：SwiftQUIC 只实现 BBRv1，"
                + "该选项无意义，明确拒绝")
        }

        if let rawMTU = trimmed("mtu") {
            guard let mtu = Int(rawMTU) else {
                throw MASQUEOptionError("mtu=\(rawMTU) 不是整数")
            }
            guard (576...1280).contains(mtu) else {
                throw MASQUEOptionError("mtu=\(mtu) 超出范围 576...1280：小于 IPv4 最小"
                    + "载荷 576，或大于 CONNECT-IP over QUIC DATAGRAM 的安全"
                    + "上限 1280")
            }
            options.mtu = mtu
        }

        var remoteDNSResolve = false
        if let raw = trimmed("remote-dns-resolve") {
            switch raw.lowercased() {
            case "true", "1", "yes":
                remoteDNSResolve = true
            case "false", "0", "no":
                remoteDNSResolve = false
            default:
                throw MASQUEOptionError("remote-dns-resolve=\(raw) 不是布尔值")
            }
        }
        var dnsServers: [MASQUEDNSServer] = []
        if let rawDNS = trimmed("dns") {
            for entry in rawDNS.split(separator: ",") {
                let text = entry.trimmingCharacters(in: .whitespaces)
                guard let server = MASQUEDNSServer(raw: text) else {
                    throw MASQUEOptionError("dns 条目「\(text)」不是合法 IP[:port]"
                        + "（只支持纯 IP 的明文 DNS）")
                }
                dnsServers.append(server)
            }
        }
        if remoteDNSResolve && dnsServers.isEmpty {
            throw MASQUEOptionError("remote-dns-resolve=true 需要同时配置 dns")
        }
        if !remoteDNSResolve && !dnsServers.isEmpty {
            throw MASQUEOptionError("dns 只有 remote-dns-resolve=true 时才生效，"
                + "拒绝静默忽略")
        }
        options.remoteDNSResolve = remoteDNSResolve
        options.dnsServers = dnsServers

        if let rawStack = trimmed("ip-stack")?.lowercased() {
            guard rawStack == "system" else {
                throw MASQUEOptionError("ip-stack=\(rawStack) 未实现：本实现把 CONNECT-IP"
                    + " 的 IP 包透传给系统协议栈（只有 system），"
                    + "不支持 gvisor/mips/auto")
            }
            options.ipStack = "system"
        }

        return options
    }
}

// MARK: - HTTP/3

/// 把 `HTTP3Client` 适配成 MASQUE 传输。请求在收到 2xx 响应后才算建立。
final class MASQUEH3Transport: MASQUETransport, @unchecked Sendable {
    private let connection: SwiftQUICConnection
    private let h3: HTTP3Client
    private let queue: DispatchQueue
    private let serverAuthority: String
    private let proxyAuthorization: String?
    private let options: MASQUEOptions
    private let failureLock = NSLock()
    private var failure: Error?
    var onFailure: ((Error) -> Void)?

    init(host: String, port: UInt16, sni: String?, privateKeyDER: Data?,
         certificateDER: Data?, pinnedKeyDER: Data?, skipVerify: Bool,
         proxyAuthorization: String? = nil,
         options: MASQUEOptions = MASQUEOptions()) {
        var configuration = SwiftQUICConnection.Configuration(alpn: ["h3"])
        self.proxyAuthorization = proxyAuthorization
        self.options = options
        // 与 mihomo 的 MASQUE 一致：拥塞算法与初始窗口直接进 QUIC 连接配置。
        configuration.congestionControl = options.congestionControl
        configuration.initialCongestionWindow = options.initialCongestionWindowBytes
        // 1420B 外层 UDP 数据报 → datagramPayloadLimit 1320B（扣 H3/Context ID 后 >= 1318B），
        // 让 1280B 内层 IP 包单帧直出，避免 ipv4Fragments 把每个 1280B 包拆成两片。
        configuration.maxDatagramSize = 1420
        configuration.sessionCache = QUICSessionCache.shared
        if let sni, !sni.isEmpty, !masqueIsIPLiteral(sni) {
            configuration.serverName = sni
        }
        configuration.insecure = skipVerify || pinnedKeyDER != nil
        if let certificateDER, let privateKeyDER {
            configuration.clientCertificateChainDER = [certificateDER]
            configuration.clientPrivateKeyDER = privateKeyDER
        }
        configuration.pinnedServerPublicKeyDER = skipVerify ? nil : pinnedKeyDER
        configuration.idleTimeout = 60
        configuration.handshakeTimeout = 15
        // 与旧 ngtcp2 栈的 keep_alive_timeout=20s 一致：CONNECT-IP 隧道可能
        // 长时间没有业务包，不能让 NAT 映射与 QUIC idle timer 先失效。
        configuration.keepAliveInterval = 20
        configuration.initialMaxData = 64 * 1024 * 1024
        configuration.initialMaxStreamData = 16 * 1024 * 1024
        self.connection = SwiftQUICConnection(host: host, port: port,
                                              configuration: configuration)
        self.queue = connection.queue
        self.h3 = HTTP3Client(connection: connection)
        self.serverAuthority = masqueAuthority(host, port)
        h3.onFailure = { [weak self] error in
            guard let self else { return }
            self.failureLock.lock()
            self.failure = error
            self.failureLock.unlock()
            self.onFailure?(error)
        }
    }

    func start(_ completion: @escaping (Error?) -> Void) {
        h3.start { [weak self] error in
            guard let self else {
                completion(error)
                return
            }
            if error == nil {
                // 连接建立后一次性打出真实生效的拥塞控制/窗口，供自检与
                // 线上排查确认配置没有在某一层被丢掉。
                let stats = self.connection.statistics()
                let initial = self.options.cwndPackets.map {
                    "\($0 * MASQUEOptions.initialPacketSize)B"
                } ?? "default"
                masqueLog("H3 QUIC cc=\(stats.congestionControl) "
                    + "initial-cwnd=\(initial) "
                    + "window=\(stats.congestionWindow)B "
                    + "pacing=\(Int(stats.pacingRate))B/s")
            }
            completion(error)
        }
    }

    func open(kind: MASQUERequestKind, host: String, port: UInt16,
              uri: MASQUEIPRequestURI?,
              completion: @escaping (Result<MASQUETransportRequest, Error>) -> Void) {
        failureLock.lock()
        let currentFailure = failure
        failureLock.unlock()
        guard currentFailure == nil else {
            completion(.failure(currentFailure ?? HTTP3Error.streamClosed("连接已关闭")))
            return
        }
        let headers = requestHeaders(kind: kind, host: host, port: port, uri: uri)
        let loggedHeaders = headers.map {
            $0.0 == "proxy-authorization" ? ($0.0, "<redacted>") : $0
        }
        masqueLog("H3 open \(kind) \(host):\(port) headers=\(loggedHeaders)")
        h3.openRequest(headers: headers) { [weak self] result in
            guard let self else { return }
            switch result {
            case .failure(let error):
                completion(.failure(error))
            case .success(let request):
                masqueLog("H3 请求对象就绪 kind=\(kind) stream=\(request.streamID)")
                let wrapper = MASQUEH3RequestTransport(
                    request: request, kind: kind, completion: completion)
                request.install(
                    onHeaders: { [weak wrapper] fields in
                        wrapper?.receiveHeaders(fields)
                    },
                    onBody: { [weak wrapper] data in
                        wrapper?.receiveBody(data)
                    },
                    onDatagram: { [weak wrapper] payload in
                        wrapper?.receiveDatagram(payload)
                    },
                    onFailure: { [weak wrapper] error in
                        wrapper?.receiveFailure(error)
                    },
                    onFinish: { [weak wrapper] in
                        wrapper?.receiveFinish()
                    })
            }
        }
    }

    private func requestHeaders(kind: MASQUERequestKind, host: String,
                                port: UInt16,
                                uri: MASQUEIPRequestURI?) -> [(String, String)] {
        var headers: [(String, String)] = [(":method", "CONNECT")]
        switch kind {
        case .tcp:
            headers.append((":authority",
                            masqueAuthority(host, port, alwaysPort: true)))
        case .udp:
            let target = host.contains(":") ? "[\(host)]" : host
            headers.append((":protocol", "connect-udp"))
            headers.append((":scheme", "https"))
            headers.append((":authority", serverAuthority))
            headers.append((":path",
                            "/.well-known/masque/udp/\(target)/\(port)/"))
            headers.append(("capsule-protocol", "?1"))
        case .ip:
            let uri = uri ?? MASQUEIPRequestURI(
                scheme: "https", authority: "cloudflareaccess.com", path: "/")
            headers.append((":protocol", "connect-ip"))
            headers.append((":scheme", uri.scheme))
            headers.append((":authority", uri.authority))
            headers.append((":path", uri.path))
            headers.append(("capsule-protocol", "?1"))
        }
        if let proxyAuthorization, !proxyAuthorization.isEmpty {
            headers.append(("proxy-authorization", proxyAuthorization))
        }
        return headers
    }

    func rttMilliseconds(_ completion: @escaping (Double) -> Void) {
        queue.async {
            completion(self.connection.statistics().smoothedRTT * 1000)
        }
    }

    func close() {
        h3.close()
    }
}

/// 一条 HTTP/3 MASQUE 请求。等 2xx（并校验 capsule-protocol）之后才把
/// 句柄交给上层；此前到达的 body/datagram 先缓存。
final class MASQUEH3RequestTransport: MASQUETransportRequest, @unchecked Sendable {
    let kind: MASQUERequestKind
    let transportKind = MASQUETransportKind.h3
    let maxDatagramPayload: Int

    private let request: HTTP3Request
    private let completion:
        (Result<MASQUETransportRequest, Error>) -> Void
    private let queue: DispatchQueue
    private var status: Int?
    private var capsuleProtocol = false
    private var opened = false
    private var completed = false
    private var installed = false
    private var bufferedBodies: [Data] = []
    private var bufferedDatagrams: [Data] = []
    private var bufferedFinish = false
    private var bufferedFailure: Error?
    private var onBody: ((Data) -> Void)?
    private var onDatagram: ((Data) -> Void)?
    private var onFailure: ((Error) -> Void)?
    private var onFinish: (() -> Void)?
    /// 响应头到达前没有人持有这个包装对象（transport 只保存了 completion），
    /// 这里临时自持有一份，open 有结果后立即释放。
    private var selfRetain: MASQUEH3RequestTransport?

    init(request: HTTP3Request, kind: MASQUERequestKind,
         completion: @escaping (Result<MASQUETransportRequest, Error>) -> Void) {
        self.request = request
        self.kind = kind
        self.completion = completion
        self.queue = request.queue
        // CONNECT-IP 的 datagram 载荷 = Context ID(1 字节 varint) + IP 包。
        self.maxDatagramPayload = kind == .ip
            ? max(0, request.maxDatagramPayload - 1)
            : request.maxDatagramPayload
        self.selfRetain = self
    }

    func receiveHeaders(_ fields: [(String, String)]) {
        guard !completed else { return }
        var status = 0
        var capsule = false
        for (name, value) in fields {
            if name == ":status" { status = Int(value) ?? 0 }
            if name == "capsule-protocol" { capsule = value == "?1" }
        }
        self.status = status
        if capsule { capsuleProtocol = true }
        masqueLog("H3 响应 kind=\(kind) status=\(status) capsule=\(capsule)")
        guard !opened else { return }  // trailers
        if status >= 100 && status < 200 { return }
        if status >= 200 && status < 300 {
            if kind == .udp && !capsuleProtocol {
                failOpen(masqueError(.protocol, "CONNECT-UDP 响应缺少 capsule-protocol: ?1"))
                return
            }
            if kind == .ip && request.maxDatagramPayload == 0 {
                failOpen(masqueError(
                    .protocol,
                    "CONNECT-IP 需要服务端开启 HTTP/3 datagram"
                    + "（SETTINGS_H3_DATAGRAM=1）"))
                return
            }
            finishOpen(.success(self))
            flushBuffered()
            return
        }
        failOpen(masqueError(.httpStatus, "CONNECT 被拒绝 (HTTP \(status))"))
    }

    func receiveBody(_ data: Data) {
        if installed {
            onBody?(data)
        } else {
            bufferedBodies.append(data)
        }
    }

    func receiveDatagram(_ payload: Data) {
        let data: Data
        if kind == .ip {
            // RFC 9484 §6：H3 datagram 载荷 = Context ID(varint) + IP 包；
            // 只有 Context ID 0 是 IP 载荷，其它 ID 本实现没有注册。
            guard let (contextID, used) = MASQUEVarint.read(payload, at: 0),
                  contextID == 0 else { return }
            data = Data(payload.dropFirst(used))
        } else {
            data = payload.startIndex == 0 ? payload : Data(payload)
        }
        if installed {
            onDatagram?(data)
        } else {
            bufferedDatagrams.append(data)
        }
    }

    func receiveFailure(_ error: Error) {
        completed = true
        if installed {
            onFailure?(error)
            onFailure = nil
        } else {
            bufferedFailure = error
        }
        if !opened {
            finishOpen(.failure(error))
        }
    }

    func receiveFinish() {
        if installed {
            onFinish?()
        } else {
            bufferedFinish = true
        }
    }

    func install(onBody: @escaping (Data) -> Void,
                 onDatagram: @escaping (Data) -> Void,
                 onFailure: @escaping (Error) -> Void,
                 onFinish: @escaping () -> Void) {
        queue.async {
            guard !self.installed else { return }
            self.installed = true
            self.onBody = onBody
            self.onDatagram = onDatagram
            self.onFailure = onFailure
            self.onFinish = onFinish
            self.flushBuffered()
        }
    }

    private func flushBuffered() {
        guard installed else { return }
        let bodies = bufferedBodies
        let datagrams = bufferedDatagrams
        bufferedBodies.removeAll()
        bufferedDatagrams.removeAll()
        for data in bodies { onBody?(data) }
        for payload in datagrams { onDatagram?(payload) }
        if let error = bufferedFailure {
            bufferedFailure = nil
            onFailure?(error)
            onFailure = nil
        } else if bufferedFinish {
            bufferedFinish = false
            onFinish?()
        }
    }

    private func failOpen(_ error: Error) {
        completed = true
        finishOpen(.failure(error))
    }

    private func finishOpen(_ result: Result<MASQUETransportRequest, Error>) {
        guard !opened else { return }
        opened = true
        completion(result)
        selfRetain = nil
    }

    func sendBody(_ data: Data, completion: @escaping (Error?) -> Void) {
        request.sendBody(data, completion: completion)
    }

    func sendPayload(_ payload: Data, completion: @escaping (Error?) -> Void) {
        switch kind {
        case .tcp:
            request.sendBody(payload, completion: completion)
        case .ip:
            guard request.maxDatagramPayload > 0 else {
                completion(masqueError(.protocol,
                                       "CONNECT-IP 未协商到 HTTP/3 datagram"))
                return
            }
            request.trySendIPDatagram(payload) { delivered in
                if delivered {
                    completion(nil)
                } else {
                    completion(masqueError(
                        .protocol,
                        "IP 包 \(payload.count) 字节超过 QUIC DATAGRAM 上限"
                        + " \(self.maxDatagramPayload)"))
                }
            }
        case .udp:
            if request.maxDatagramPayload > 0,
               payload.count <= request.maxDatagramPayload {
                request.trySendDatagram(payload) { delivered in
                    if delivered {
                        completion(nil)
                    } else {
                        self.sendCapsule(payload, completion: completion)
                    }
                }
            } else {
                sendCapsule(payload, completion: completion)
            }
        }
    }

    func sendPayloads(_ payloads: [Data]) {
        if kind == .ip, request.maxDatagramPayload > 0 {
            request.trySendIPDatagrams(payloads)
            return
        }
        for payload in payloads {
            sendPayload(payload) { _ in }
        }
    }

    private func sendCapsule(_ payload: Data, completion: @escaping (Error?) -> Void) {
        var body = Data()
        MASQUEVarint.append(0x00, to: &body)          // DATAGRAM capsule
        MASQUEVarint.append(UInt64(payload.count), to: &body)
        body.append(payload)
        request.sendBody(body, completion: completion)
    }

    func finishSend() {
        request.finishSend()
    }

    func cancel() {
        request.cancel()
    }

    func acknowledgeConsumed(_ count: Int) {
        // H3 的流控由 QUIC 层自动维护，无需应用层回补。
    }
}
