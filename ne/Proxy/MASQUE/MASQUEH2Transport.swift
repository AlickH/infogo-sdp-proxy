import Foundation

// MARK: - HTTP/2

/// 把 `HTTP2Client` 适配成 MASQUE 传输。CONNECT-UDP 要等服务端
/// SETTINGS_ENABLE_CONNECT_PROTOCOL，CONNECT-IP 不依赖它。
final class MASQUEH2Transport: MASQUETransport, @unchecked Sendable {
    private let client: HTTP2Client
    private let queue: DispatchQueue
    private let failureLock = NSLock()
    private var failure: Error?
    var onFailure: ((Error) -> Void)?

    init(host: String, port: UInt16, sni: String?, privateKeyDER: Data?,
         certificateDER: Data?, pinnedKeyDER: Data?, skipVerify: Bool,
         proxyAuthorization: String? = nil) {
        self.client = HTTP2Client(host: host, port: port, sni: sni ?? "",
                                  privateKeyDER: privateKeyDER,
                                  certificateDER: certificateDER,
                                  pinnedServerKeyDER: pinnedKeyDER,
                                  skipVerify: skipVerify,
                                  proxyAuthorization: proxyAuthorization,
                                  initialReceiveWindow: HTTP2Client.tunnelReceiveWindow)
        self.queue = DispatchQueue(label: "masque.h2.transport")
        client.onFailure = { [weak self] error in
            guard let self else { return }
            self.failureLock.lock()
            self.failure = error
            self.failureLock.unlock()
            self.queue.async {
                self.onFailure?(error)
            }
        }
    }

    func start(_ completion: @escaping (Error?) -> Void) {
        client.start(completion: completion)
    }

    func open(kind: MASQUERequestKind, host: String, port: UInt16,
              uri: MASQUEIPRequestURI?,
              completion: @escaping (Result<MASQUETransportRequest, Error>) -> Void) {
        failureLock.lock()
        let currentFailure = failure
        failureLock.unlock()
        guard currentFailure == nil else {
            completion(.failure(currentFailure ?? HTTP2Error.connection("连接已关闭")))
            return
        }
        client.open(kind: kind, host: host, port: port, uri: uri) { [weak self] result in
            guard let self else { return }
            switch result {
            case .failure(let error):
                completion(.failure(error))
            case .success(let request):
                let wrapper = MASQUEH2RequestTransport(
                    request: request, kind: kind, completion: completion)
                request.install(
                    onHeaders: { [weak wrapper] fields in
                        wrapper?.receiveHeaders(fields)
                    },
                    onBody: { [weak wrapper] data in
                        wrapper?.receiveBody(data)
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

    func rttMilliseconds(_ completion: @escaping (Double) -> Void) {
        client.rttMilliseconds(completion)
    }

    func close() {
        client.close()
    }
}

/// 一条 HTTP/2 MASQUE 请求（CAPSULE 一律走 DATA 帧）。
final class MASQUEH2RequestTransport: MASQUETransportRequest, @unchecked Sendable {
    let kind: MASQUERequestKind
    let transportKind = MASQUETransportKind.h2
    /// h2 没有 HTTP Datagram：UDP 载荷全部走 DATAGRAM capsule；
    /// CONNECT-IP 的内层 MTU 沿用 1280。
    var maxDatagramPayload: Int { kind == .ip ? 1280 : 0 }

    private let request: HTTP2Request
    private let completion:
        (Result<MASQUETransportRequest, Error>) -> Void
    private let queue: DispatchQueue
    private var opened = false
    private var completed = false
    private var installed = false
    private var bufferedBodies: [Data] = []
    private var bufferedFinish = false
    private var bufferedFailure: Error?
    private var onBody: ((Data) -> Void)?
    private var onDatagram: ((Data) -> Void)?
    private var onFailure: ((Error) -> Void)?
    private var onFinish: (() -> Void)?
    /// 同 H3：等响应头期间自持有，避免 transport 的 completion 成为
    /// 唯一引用导致包装对象提前释放。
    private var selfRetain: MASQUEH2RequestTransport?

    init(request: HTTP2Request, kind: MASQUERequestKind,
         completion: @escaping (Result<MASQUETransportRequest, Error>) -> Void) {
        self.request = request
        self.kind = kind
        self.completion = completion
        self.queue = request.queue
        self.selfRetain = self
    }

    func receiveHeaders(_ fields: [(String, String)]) {
        guard !opened, !completed else { return }
        var status = 0
        var capsule = false
        for (name, value) in fields {
            if name == ":status" { status = Int(value) ?? 0 }
            if name == "capsule-protocol" { capsule = value == "?1" }
        }
        if status >= 100 && status < 200 { return }
        if status >= 200 && status < 300 {
            // h2 的 CONNECT-IP 不要求 capsule-protocol（Cloudflare 的
            // cf-connect-ip 形态没有这个头）；CONNECT-UDP 必须有。
            if kind == .udp && !capsule {
                failOpen(masqueError(
                    .protocol,
                    "CONNECT-UDP 响应缺少 capsule-protocol: ?1"))
                return
            }
            if kind == .ip && !capsule {
                // 与 mihomo 一致：h2 CONNECT-IP 没有 capsule-protocol 也接受。
            }
            finishOpen(.success(self))
            flushBuffered()
            return
        }
        failOpen(masqueError(.httpStatus,
                             "CONNECT 被拒绝 (HTTP \(status))"))
    }

    func receiveBody(_ data: Data) {
        if installed { onBody?(data) } else { bufferedBodies.append(data) }
    }

    func receiveFailure(_ error: Error) {
        completed = true
        if installed {
            onFailure?(error)
            onFailure = nil
        } else {
            bufferedFailure = error
        }
        if !opened { finishOpen(.failure(error)) }
    }

    func receiveFinish() {
        if installed { onFinish?() } else { bufferedFinish = true }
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
        bufferedBodies.removeAll()
        for data in bodies { onBody?(data) }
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
        request.acknowledgeConsumed(count)
    }
}
