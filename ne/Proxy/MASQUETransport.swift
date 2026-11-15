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
    func finishSend()
    func cancel()

    /// 安装数据面处理器；安装前到达的事件会被缓存。
    func install(onBody: @escaping (Data) -> Void,
                 onDatagram: @escaping (Data) -> Void,
                 onFailure: @escaping (Error) -> Void,
                 onFinish: @escaping () -> Void)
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

// MARK: - HTTP/3

/// 把 `HTTP3Client` 适配成 MASQUE 传输。请求在收到 2xx 响应后才算建立。
final class MASQUEH3Transport: MASQUETransport, @unchecked Sendable {
    private let connection: SwiftQUICConnection
    private let h3: HTTP3Client
    private let queue: DispatchQueue
    private let serverAuthority: String
    private var failure: Error?
    var onFailure: ((Error) -> Void)?

    init(host: String, port: UInt16, sni: String?, privateKeyDER: Data?,
         certificateDER: Data?, pinnedKeyDER: Data?, skipVerify: Bool) {
        var configuration = SwiftQUICConnection.Configuration(alpn: ["h3"])
        if let sni, !sni.isEmpty, !masqueIsIPLiteral(sni) {
            configuration.serverName = sni
        }
        configuration.insecure = skipVerify || pinnedKeyDER != nil
        if let certificateDER, let privateKeyDER {
            configuration.clientCertificateChainDER = [certificateDER]
            configuration.clientPrivateKeyDER = privateKeyDER
        }
        configuration.pinnedServerPublicKeyDER = pinnedKeyDER
        configuration.idleTimeout = 60
        configuration.handshakeTimeout = 15
        // 与旧 ngtcp2 栈的 keep_alive_timeout=20s 一致：CONNECT-IP 隧道可能
        // 长时间没有业务包，不能让 NAT 映射与 QUIC idle timer 先失效。
        configuration.keepAliveInterval = 20
        configuration.initialMaxData = 16 * 1024 * 1024
        configuration.initialMaxStreamData = 4 * 1024 * 1024
        self.connection = SwiftQUICConnection(host: host, port: port,
                                              configuration: configuration)
        self.queue = connection.queue
        self.h3 = HTTP3Client(connection: connection)
        self.serverAuthority = masqueAuthority(host, port)
        h3.onFailure = { [weak self] error in
            guard let self else { return }
            self.failure = error
            self.onFailure?(error)
        }
    }

    func start(_ completion: @escaping (Error?) -> Void) {
        h3.start(completion: completion)
    }

    func open(kind: MASQUERequestKind, host: String, port: UInt16,
              uri: MASQUEIPRequestURI?,
              completion: @escaping (Result<MASQUETransportRequest, Error>) -> Void) {
        guard failure == nil else {
            completion(.failure(failure ?? HTTP3Error.streamClosed("连接已关闭")))
            return
        }
        let headers = requestHeaders(kind: kind, host: host, port: port, uri: uri)
        masqueLog("H3 open \(kind) \(host):\(port) headers=\(headers)")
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
            if kind != .tcp && !capsuleProtocol {
                let label = kind == .ip ? "CONNECT-IP" : "CONNECT-UDP"
                failOpen(masqueError(.protocol, "\(label) 响应缺少 capsule-protocol: ?1"))
                return
            }
            if kind == .ip && request.maxDatagramPayload == 0 {
                failOpen(masqueError(
                    .protocol,
                    "CONNECT-IP 需要服务端开启 HTTP/3 datagram"
                    + "（SETTINGS_H3_DATAGRAM=1）"))
                return
            }
            opened = true
            completion(.success(self))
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
        var data = payload
        if kind == .ip {
            // RFC 9484 §6：H3 datagram 载荷 = Context ID(varint) + IP 包；
            // 只有 Context ID 0 是 IP 载荷，其它 ID 本实现没有注册。
            guard let (contextID, used) = MASQUEVarint.read(payload, at: 0),
                  contextID == 0 else { return }
            data = payload.subdata(in: used..<payload.count)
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
            var framed = Data([0])  // Context ID 0 = IP 载荷
            framed.append(payload)
            request.trySendDatagram(framed) { delivered in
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
}
