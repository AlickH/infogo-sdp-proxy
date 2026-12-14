import Foundation
import Network

/// HTTP/2 客户端的 TLS 传输抽象。
///
/// TrustTunnel 的 H2 默认走 `HTTP2TLSStream`（BoringSSL + 自持 TCP socket，
/// 只支持 sni/alpn/skip-verify 与证书 pin）。mihomo 的 TrustTunnel 还支持
/// 通用 TLS 修饰器：`ech-opts`（ECH）需要 `BoringTLSStream`（TLS 记录层跑在
/// 一条 ProxyStream 上），`client-fingerprint: chrome` 需要 `RealityTLSStream`
/// 的通用 Chrome ClientHello 引擎。两者都不是 `HTTP2TLSStream`，所以 HTTP/2
/// 帧层只依赖这个「字节流 + 握手回调」抽象。
///
/// 默认实现 `H2DefaultTLSBridge` 是对 `HTTP2TLSStream` 的纯转发：未配置
/// ECH/fingerprint 的节点行为与实现本抽象之前逐字节一致。
protocol H2TLSBridge: AnyObject, Sendable {
    var handshakeMilliseconds: Double { get }
    var handshakeHandler: ((Error?) -> Void)? { get set }
    var dataHandler: ((Data) -> Void)? { get set }
    var failureHandler: ((Error) -> Void)? { get set }
    /// 开始 TLS 握手（TCP 连接由实现自己建立）。
    func start()
    /// 发送明文字节；进入发送队列即回调 nil（不表示对端已收到）。
    func write(_ data: Data, completion: @escaping (Error?) -> Void)
    /// 本地关闭，不再触发回调。
    func close()
}

/// 默认路径：`HTTP2TLSStream` 的零逻辑适配（行为与旧实现完全一致）。
final class H2DefaultTLSBridge: H2TLSBridge, @unchecked Sendable {
    private let stream: HTTP2TLSStream

    init(stream: HTTP2TLSStream) {
        self.stream = stream
    }

    var handshakeMilliseconds: Double { stream.handshakeMilliseconds }

    var handshakeHandler: ((Error?) -> Void)? {
        get { stream.handshakeHandler }
        set { stream.handshakeHandler = newValue }
    }

    var dataHandler: ((Data) -> Void)? {
        get { stream.dataHandler }
        set { stream.dataHandler = newValue }
    }

    var failureHandler: ((Error) -> Void)? {
        get { stream.failureHandler }
        set { stream.failureHandler = newValue }
    }

    func start() { stream.start() }

    func write(_ data: Data, completion: @escaping (Error?) -> Void) {
        stream.write(data, completion: completion)
    }

    func close() { stream.close() }
}

/// 最小 HTTP/2 客户端（RFC 9113），只覆盖 MASQUE `network: h2` 需要的部分：
///   - TLS + ALPN h2（由 `HTTP2TLSStream` 完成）；
///   - HPACK（静态表 + literal + 动态表解码，Huffman 只解不压）；
///   - HEADERS / CONTINUATION / DATA / WINDOW_UPDATE / SETTINGS / PING /
///     RST_STREAM / GOAWAY；
///   - RFC 8441 扩展 CONNECT（`:protocol=connect-udp`）；
///   - Cloudflare 的 CONNECT-IP 形态（普通 CONNECT + `cf-connect-proto`）。
///
/// 不做：服务端推送、优先级、h2c、动态表编码（本端只用静态表）。
// MARK: - 帧常量

enum HTTP2FrameType: UInt8 {
    case data = 0x0
    case headers = 0x1
    case priority = 0x2
    case rstStream = 0x3
    case settings = 0x4
    case pushPromise = 0x5
    case ping = 0x6
    case goaway = 0x7
    case windowUpdate = 0x8
    case continuation = 0x9
}

enum HTTP2Flag {
    static let endStream: UInt8 = 0x1
    static let ack: UInt8 = 0x1
    static let endHeaders: UInt8 = 0x4
    static let padded: UInt8 = 0x8
    static let priority: UInt8 = 0x20
}

enum HTTP2SettingID: UInt16 {
    case headerTableSize = 0x1
    case enablePush = 0x2
    case maxConcurrentStreams = 0x3
    case initialWindowSize = 0x4
    case maxFrameSize = 0x5
    case maxHeaderListSize = 0x6
    case enableConnectProtocol = 0x8
}

// MARK: - 请求

/// 一条 HTTP/2 请求流。响应事件在 `install` 之前先缓存（发送 HEADERS
/// 与到达的响应可能在同一个队列轮次里交错）。
final class HTTP2Request: @unchecked Sendable {
    let streamID: Int
    private weak var client: HTTP2Client?
    let queue: DispatchQueue

    private enum Event {
        case headers([(String, String)])
        case body(Data)
        case finish
        case failure(Error)
    }

    private var installed = false
    private var events: [Event] = []
    private var onHeaders: (([(String, String)]) -> Void)?
    private var onBody: ((Data) -> Void)?
    private var onFailure: ((Error) -> Void)?
    private var onFinish: (() -> Void)?

    /// 手动接收窗口：true 时本流 DATA 不自动回补，须由消费方按交付字节回补。
    let manualReceiveWindow: Bool
    private var sendFinished = false
    private var endStreamQueued = false
    private var closed = false
    private var pending: [(data: Data, offset: Int,
                          completion: ((Error?) -> Void)?)] = []
    private var pendingHead = 0
    private(set) var streamSendWindow: Int
    private var maxFrameSize = 16384

    init(client: HTTP2Client, streamID: Int, queue: DispatchQueue,
         initialWindow: Int, manualReceiveWindow: Bool = false) {
        self.client = client
        self.streamID = streamID
        self.queue = queue
        self.streamSendWindow = initialWindow
        self.manualReceiveWindow = manualReceiveWindow
    }

    /// 手动窗口模式下按已交付给上层的字节回补流级与连接级窗口。
    func acknowledgeConsumed(_ count: Int) {
        guard manualReceiveWindow, count > 0 else { return }
        queue.async {
            self.client?.acknowledgeWindowUpdate(streamID: self.streamID, count: count)
        }
    }

    /// 安装处理器；之前缓存的事件按顺序回放。由传输层在创建后立刻调用。
    func install(onHeaders: @escaping ([(String, String)]) -> Void,
                 onBody: @escaping (Data) -> Void,
                 onFailure: @escaping (Error) -> Void,
                 onFinish: @escaping () -> Void) {
        queue.async {
            guard !self.installed else { return }
            self.onHeaders = onHeaders
            self.onBody = onBody
            self.onFailure = onFailure
            self.onFinish = onFinish
            self.installed = true
            let pendingEvents = self.events
            self.events.removeAll()
            for event in pendingEvents { self.dispatch(event) }
        }
    }

    private func emit(_ event: Event) {
        if installed {
            dispatch(event)
        } else {
            events.append(event)
        }
    }

    private func dispatch(_ event: Event) {
        guard !closed else { return }
        switch event {
        case .headers(let fields): onHeaders?(fields)
        case .body(let data): onBody?(data)
        case .finish:
            if !closed {
                closed = true
                onFinish?()
            }
        case .failure(let error):
            if !closed {
                closed = true
                onFailure?(error)
            }
        }
        if closed { client?.forgetRequest(streamID) }
    }

    // MARK: 发送

    func sendBody(_ data: Data, completion: @escaping (Error?) -> Void) {
        queue.async {
            guard !self.closed else {
                completion(HTTP2Error.streamClosed("流已关闭"))
                return
            }
            guard !self.sendFinished else {
                completion(HTTP2Error.protocolViolation("写侧已关闭"))
                return
            }
            guard !data.isEmpty else {
                completion(nil)
                return
            }
            self.pending.append((data, 0, completion))
            self.flush()
        }
    }

    func finishSend() {
        queue.async {
            guard !self.sendFinished, !self.closed else { return }
            self.sendFinished = true
            self.flush()
        }
    }

    func cancel() {
        queue.async {
            guard !self.closed else { return }
            self.closed = true
            let error = HTTP2Error.streamClosed("请求已取消")
            let queued = Array(self.pending[self.pendingHead...])
            self.pending.removeAll()
            self.pendingHead = 0
            for chunk in queued { chunk.completion?(error) }
            self.client?.cancelRequest(self.streamID)
            self.client?.forgetRequest(self.streamID)
        }
    }

    fileprivate func flush() {
        guard let client, !closed else { return }
        while pendingHead < pending.count {
            var chunk = pending[pendingHead]
            let alreadyConsumed = Int(client.connectionSendWindow)
            let allowance = min(chunk.data.count - chunk.offset,
                                min(streamSendWindow, alreadyConsumed))
            let limit = min(maxFrameSize, allowance)
            if limit <= 0 { return }
            let payload: Data
            if chunk.offset == 0 && limit == chunk.data.count {
                payload = chunk.data
            } else {
                let start = chunk.data.startIndex + chunk.offset
                payload = Data(chunk.data[start..<(start + limit)])
            }
            chunk.offset += limit
            streamSendWindow -= limit
            client.consumeConnectionWindow(limit)
            let last = chunk.offset == chunk.data.count
            var flags: UInt8 = 0
            if last && sendFinished {
                flags |= HTTP2Flag.endStream
                endStreamQueued = true
            }
            client.sendDataFrame(streamID: self.streamID, payload: payload,
                                 flags: flags)
            if last {
                let completion = chunk.completion
                pending[pendingHead].data = Data()
                pending[pendingHead].completion = nil
                pendingHead += 1
                if pendingHead == pending.count {
                    pending.removeAll(keepingCapacity: true)
                    pendingHead = 0
                } else if pendingHead >= 64 && pendingHead * 2 >= pending.count {
                    pending.removeFirst(pendingHead)
                    pendingHead = 0
                }
                completion?(nil)
            } else {
                pending[pendingHead] = chunk
            }
        }
        if sendFinished && pendingHead == pending.count && !endStreamQueued {
            endStreamQueued = true
            client.sendDataFrame(streamID: self.streamID, payload: Data(),
                                 flags: HTTP2Flag.endStream)
        }
    }

    fileprivate func adjustSendWindow(_ delta: Int) {
        streamSendWindow += delta
        flush()
    }

    fileprivate func setMaxFrameSize(_ value: Int) {
        maxFrameSize = value
        flush()
    }

    fileprivate func receiveHeaders(_ fields: [(String, String)], endStream: Bool) {
        emit(.headers(fields))
        if endStream { emit(.finish) }
    }

    fileprivate func receiveData(_ data: Data) {
        emit(.body(data))
    }

    fileprivate func receiveEndStream() {
        emit(.finish)
    }

    fileprivate func fail(_ error: Error) {
        emit(.failure(error))
    }

    fileprivate var isClosed: Bool { closed }
}

// MARK: - 客户端

final class HTTP2Client: @unchecked Sendable {
    /// 可选协议级异常诊断回调（由 NE 主控挂接，独立单测默认 nil 零开销）。
    nonisolated(unsafe) static var diagnosticSink: (@Sendable (_ stage: String, _ message: String) -> Void)?
    private let queue = DispatchQueue(label: "masque.h2.client")
    /// TLS 传输抽象：默认实现是 HTTP2TLSStream 的零逻辑适配（行为不变）；
    /// TrustTunnel 的 ech-opts/client-fingerprint 会注入 BoringTLS/RealityTLS
    /// 的 ProxyStream 桥（见 ne/Proxy/TrustTunnel/H2TLSBridge.swift）。
    private let bridge: H2TLSBridge
    private let host: String
    private let port: UInt16
    private let proxyAuthorization: String?

    private var started = false
    private var ready = false
    private var failed: Error?
    private var closing = false
    // failed/closing 只在客户队列上写，池 checkout 在其它执行器上读，须经锁读镜像。
    private let livenessLock = NSLock()
    private var failedFlag = false
    private var closedFlag = false
    private var startCompletion: ((Error?) -> Void)?

    private var nextStreamID = 1
    private var requests: [Int: HTTP2Request] = [:]
    private var remoteSettingsReceived = false
    private var remoteExtendedConnect = false
    private var remoteInitialWindow = 65535
    private var remoteMaxFrameSize = 16384
    fileprivate var connectionSendWindow = 65535
    private var decoder = HPACKDecoder()
    private var incoming = Data()
    private var incomingOffset = 0
    // pending 窗口记账可能在接收队列与客户队列两个上下文写入，须以同一把锁合并。
    private let windowUpdateLock = NSLock()
    private var pendingWindowUpdates: [Int: Int] = [:]
    private var pendingConnectionWindowUpdate = 0
    private var pendingHeadersBlock: [UInt8] = []
    private var pendingHeadersStream: Int = 0
    private var pendingHeadersEndStream = false
    private var awaitingContinuation = false
    private var pingTimer: DispatchSourceTimer?

    private struct PendingOpen {
        let kind: MASQUERequestKind
        let host: String
        let port: UInt16
        let uri: MASQUEIPRequestURI?
        let completion: (Result<HTTP2Request, Error>) -> Void
    }
    private var pendingOpens: [PendingOpen] = []

    /// 普通 HTTP/2 CONNECT（RFC 9113 8.5），供 TrustTunnel 这类
    /// “CONNECT + 双向 body 就是字节流”的协议使用。MASQUE 的扩展
    /// CONNECT 仍走 `open(kind:)`。
    private struct PendingConnect {
        let authority: String
        let extraHeaders: [(String, String)]
        let completion: (Result<HTTP2Request, Error>) -> Void
    }
    private var pendingConnects: [PendingConnect] = []

    /// 普通 HTTP/2 请求（非 CONNECT）：MITM 上游 h2 用。
    private struct PendingRequest {
        let headers: [(String, String)]
        let endStream: Bool
        let manualReceiveWindow: Bool
        let completion: (Result<HTTP2Request, Error>) -> Void
    }
    private var pendingRequests: [PendingRequest] = []

    /// 连接级失败（握手、GOAWAY、TLS 关闭）。只回调一次。
    var onFailure: ((Error) -> Void)?

    init(host: String, port: UInt16, sni: String, privateKeyDER: Data?,
         certificateDER: Data?, pinnedServerKeyDER: Data?,
         skipVerify: Bool,
         allowMissingALPN: Bool = false,
         proxyAuthorization: String? = nil,
         bridgeFactory: ((DispatchQueue) -> H2TLSBridge)? = nil) {
        self.host = host
        self.port = port
        self.proxyAuthorization = proxyAuthorization
        if let bridgeFactory {
            self.bridge = bridgeFactory(queue)
        } else {
            self.bridge = H2DefaultTLSBridge(stream: HTTP2TLSStream(
                host: host, port: port, sni: sni.isEmpty ? nil : sni,
                privateKeyDER: privateKeyDER, certificateDER: certificateDER,
                pinnedServerKeyDER: pinnedServerKeyDER, skipVerify: skipVerify,
                allowMissingALPN: allowMissingALPN, queue: queue))
        }
    }

    var handshakeMilliseconds: Double {
        bridge.handshakeMilliseconds
    }

    /// 连接已失败或已关闭；供池在任意执行器上同步判断条目是否可复用。
    var isFailed: Bool {
        livenessLock.lock()
        defer { livenessLock.unlock() }
        return failedFlag || closedFlag
    }

    func start(completion: @escaping (Error?) -> Void) {
        queue.async {
            if let failed = self.failed { completion(failed); return }
            if self.ready { completion(nil); return }
            self.startCompletion = completion
            guard !self.started else { return }
            self.started = true

            self.bridge.handshakeHandler = { [weak self] error in
                guard let self else { return }
                if let error {
                    self.fail(error)
                    return
                }
                self.sendConnectionPreface()
                self.ready = true
                self.startPingTimer()
                if let completion = self.startCompletion {
                    self.startCompletion = nil
                    completion(nil)
                }
                // CONNECT-IP 不依赖服务端 SETTINGS，可以先提交。
                self.processPendingOpens()
                self.processPendingConnects()
                self.processPendingRequests()
            }
            self.bridge.dataHandler = { [weak self] data in
                guard let self else { return }
                self.receive(data)
            }
            self.bridge.failureHandler = { [weak self] error in
                guard let self else { return }
                self.fail(error)
            }
            self.bridge.start()
        }
    }

    /// 普通 CONNECT：`:method=CONNECT` + `:authority`，不带 `:scheme`/`:path`。
    /// `extraHeaders` 用于 `proxy-authorization` / `user-agent` 等。
    func openConnect(authority: String,
                     extraHeaders: [(String, String)],
                     completion: @escaping (Result<HTTP2Request, Error>) -> Void) {
        queue.async {
            if let failed = self.failed {
                completion(.failure(failed))
                return
            }
            // 伪头由这里唯一负责；extraHeaders 只允许普通字段。否则
            // 服务端会因重复 :method/:authority 直接 PROTOCOL_ERROR。
            guard !extraHeaders.contains(where: { $0.0.hasPrefix(":") }) else {
                completion(.failure(HTTP2Error.protocolViolation(
                    "openConnect 的 extraHeaders 不能包含以 : 开头的伪头")))
                return
            }
            self.pendingConnects.append(PendingConnect(
                authority: authority, extraHeaders: extraHeaders,
                completion: completion))
            if !self.started { self.start { _ in } }
            self.processPendingConnects()
        }
    }

    /// 普通请求：调用方给完整伪头（:method/:scheme/:authority/:path）与普通头。
    /// `endStream=true` 表示没有请求体；有请求体时后续用 `HTTP2Request.sendBody`。
    /// `manualReceiveWindow=true` 时本流不自动回补 WINDOW_UPDATE，须由调用方
    /// 在真正消费字节后调 `HTTP2Request.acknowledgeConsumed(_:)` 回补。
    func openRequest(headers: [(String, String)], endStream: Bool,
                     manualReceiveWindow: Bool = false,
                     completion: @escaping (Result<HTTP2Request, Error>) -> Void) {
        queue.async {
            if let failed = self.failed {
                completion(.failure(failed))
                return
            }
            guard headers.contains(where: { $0.0 == ":method" }),
                  headers.contains(where: { $0.0 == ":path" }) else {
                completion(.failure(HTTP2Error.protocolViolation(
                    "openRequest 缺少 :method/:path")))
                return
            }
            self.pendingRequests.append(PendingRequest(
                headers: headers, endStream: endStream,
                manualReceiveWindow: manualReceiveWindow, completion: completion))
            if !self.started { self.start { _ in } }
            self.processPendingRequests()
        }
    }

    private func processPendingRequests() {
        guard ready, failed == nil, !closing else { return }
        let opens = pendingRequests
        pendingRequests = []
        for open in opens {
            let streamID = nextStreamID
            nextStreamID += 2
            let request = HTTP2Request(client: self, streamID: streamID,
                                       queue: queue,
                                       initialWindow: remoteInitialWindow,
                                       manualReceiveWindow: open.manualReceiveWindow)
            requests[streamID] = request
            sendHeaders(streamID: streamID, headers: open.headers,
                        endStream: open.endStream)
            open.completion(.success(request))
        }
    }

    private func processPendingConnects() {
        guard ready, failed == nil, !closing else { return }
        let connects = pendingConnects
        pendingConnects = []
        for open in connects {
            let streamID = nextStreamID
            nextStreamID += 2
            var headers: [(String, String)] = [
                (":method", "CONNECT"),
                (":authority", open.authority),
            ]
            headers.append(contentsOf: open.extraHeaders)
            let request = HTTP2Request(client: self, streamID: streamID,
                                       queue: queue,
                                       initialWindow: remoteInitialWindow)
            requests[streamID] = request
            sendHeaders(streamID: streamID, headers: headers, endStream: false)
            open.completion(.success(request))
        }
    }

    func open(kind: MASQUERequestKind, host: String, port: UInt16,
              uri: MASQUEIPRequestURI?,
              completion: @escaping (Result<HTTP2Request, Error>) -> Void) {
        queue.async {
            if let failed = self.failed {
                completion(.failure(failed))
                return
            }
            self.pendingOpens.append(PendingOpen(
                kind: kind, host: host, port: port, uri: uri,
                completion: completion))
            if !self.started { self.start { _ in } }
            self.processPendingOpens()
        }
    }

    private func processPendingOpens() {
        guard ready, failed == nil, !closing else { return }
        let opens = pendingOpens
        pendingOpens = []
        var remaining: [PendingOpen] = []
        for open in opens {
            switch open.kind {
            case .ip:
                submit(open)
            case .udp:
                if !remoteSettingsReceived {
                    remaining.append(open)
                    continue
                }
                if !remoteExtendedConnect {
                    open.completion(.failure(HTTP2Error.unsupported(
                        "服务端未启用 RFC 8441 扩展 CONNECT"
                        + "（SETTINGS_ENABLE_CONNECT_PROTOCOL=0），"
                        + "无法承载 CONNECT-UDP")))
                    continue
                }
                submit(open)
            case .tcp:
                open.completion(.failure(HTTP2Error.unsupported(
                    "h2 模式没有 L4 TCP 字节流；"
                    + "TCP 请用 network=h3-l4proxy，或用 CONNECT-IP L3")))
            }
        }
        pendingOpens = remaining
    }

    private func submit(_ open: PendingOpen) {
        let streamID = nextStreamID
        nextStreamID += 2
        var headers: [(String, String)] = [(":method", "CONNECT")]
        switch open.kind {
        case .ip:
            let uri = open.uri ?? MASQUEIPRequestURI(
                scheme: "https", authority: "cloudflareaccess.com", path: "/")
            headers.append((":authority", uri.authority))
            headers.append(("cf-connect-proto", "cf-connect-ip"))
            headers.append(("pq-enabled", "false"))
            headers.append(("user-agent", ""))
        case .udp:
            let targetHost = open.host.contains(":")
                ? "[\(open.host)]" : open.host
            let path = "/.well-known/masque/udp/\(targetHost)/\(open.port)/"
            headers.append((":protocol", "connect-udp"))
            headers.append((":scheme", "https"))
            headers.append((":authority", authority(host, port)))
            headers.append((":path", path))
            headers.append(("capsule-protocol", "?1"))
        case .tcp:
            break
        }
        if let proxyAuthorization, !proxyAuthorization.isEmpty {
            headers.append(("proxy-authorization", proxyAuthorization))
        }
        let request = HTTP2Request(client: self, streamID: streamID,
                                   queue: queue,
                                   initialWindow: remoteInitialWindow)
        requests[streamID] = request
        let loggedHeaders = headers.map {
            $0.0 == "proxy-authorization" ? ($0.0, "<redacted>") : $0
        }
        masqueLog("h2 请求流=\(streamID) headers=\(loggedHeaders)")
        sendHeaders(streamID: streamID, headers: headers, endStream: false)
        open.completion(.success(request))
    }

    private func authority(_ host: String, _ port: UInt16) -> String {
        if host.contains(":") && !host.hasPrefix("[") {
            return "[\(host)]:\(port)"
        }
        // 443 是 https 的默认端口；MASQUE 服务端 authority 保留显式端口更稳。
        return "\(host):\(port)"
    }

    // MARK: 发送

    private func sendConnectionPreface() {
        var data = Data("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".utf8)
        var settings = Data()
        appendSetting(&settings, .initialWindowSize, 16 * 1024 * 1024)
        appendSetting(&settings, .maxConcurrentStreams, 128)
        appendSetting(&settings, .maxFrameSize, 65536)
        appendSetting(&settings, .enablePush, 0)
        data.append(frame(type: .settings, flags: 0, streamID: 0,
                          payload: settings))
        // 连接级接收窗口从 65535 扩到 32 MiB。
        var windowUpdate = Data()
        windowUpdate.appendBigEndian(UInt32(32 * 1024 * 1024 - 65535))
        data.append(frame(type: .windowUpdate, flags: 0, streamID: 0,
                          payload: windowUpdate))
        bridge.write(data) { _ in }
    }

    private func appendSetting(_ data: inout Data, _ id: HTTP2SettingID,
                               _ value: UInt32) {
        data.append(UInt8((id.rawValue >> 8) & 0xff))
        data.append(UInt8(id.rawValue & 0xff))
        data.appendBigEndian(value)
    }

    fileprivate func sendHeaders(streamID: Int, headers: [(String, String)],
                                 endStream: Bool) {
        let block = HPACKEncoder.encode(headers)
        let limit = max(1, min(remoteMaxFrameSize, 16384))
        var offset = 0
        var first = true
        while offset < block.count || first {
            let end = min(offset + limit, block.count)
            let chunk = block.subdata(in: offset..<end)
            var flags: UInt8 = 0
            if end == block.count { flags |= HTTP2Flag.endHeaders }
            if first && endStream { flags |= HTTP2Flag.endStream }
            if first {
                sendFrame(type: .headers, flags: flags, streamID: streamID,
                          payload: chunk)
                first = false
            } else {
                sendFrame(type: .continuation, flags: flags,
                          streamID: streamID, payload: chunk)
            }
            offset = end
            if offset >= block.count { break }
        }
    }

    fileprivate func sendDataFrame(streamID: Int, payload: Data, flags: UInt8) {
        sendFrame(type: .data, flags: flags, streamID: streamID,
                  payload: payload)
    }

    fileprivate func consumeConnectionWindow(_ count: Int) {
        connectionSendWindow -= count
    }

    fileprivate func forgetRequest(_ streamID: Int) {
        requests.removeValue(forKey: streamID)
    }

    fileprivate func cancelRequest(_ streamID: Int) {
        var payload = Data()
        payload.appendBigEndian(UInt32(0x8))  // CANCEL
        sendFrame(type: .rstStream, flags: 0, streamID: streamID,
                  payload: payload)
    }

    private func frame(type: HTTP2FrameType, flags: UInt8, streamID: Int,
                       payload: Data) -> Data {
        let length = payload.count
        var out = Data(count: 9 + length)
        out.withUnsafeMutableBytes { dstRaw in
            guard let dst = dstRaw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
            dst[0] = UInt8((length >> 16) & 0xff)
            dst[1] = UInt8((length >> 8) & 0xff)
            dst[2] = UInt8(length & 0xff)
            dst[3] = type.rawValue
            dst[4] = flags
            let sid = UInt32(streamID) & 0x7fffffff
            dst[5] = UInt8((sid >> 24) & 0xff)
            dst[6] = UInt8((sid >> 16) & 0xff)
            dst[7] = UInt8((sid >> 8) & 0xff)
            dst[8] = UInt8(sid & 0xff)
            if length > 0 {
                payload.withUnsafeBytes { srcRaw in
                    if let src = srcRaw.baseAddress {
                        memcpy(dst.advanced(by: 9), src, length)
                    }
                }
            }
        }
        return out
    }

    private func sendFrame(type: HTTP2FrameType, flags: UInt8,
                           streamID: Int, payload: Data) {
        bridge.write(frame(type: type, flags: flags, streamID: streamID,
                               payload: payload)) { _ in }
    }

    // MARK: 接收

    private func receive(_ data: Data) {
        if !data.isEmpty {
            if incomingOffset == incoming.count {
                incoming = data
                incomingOffset = 0
            } else {
                incoming.append(data)
            }
        }
        while incoming.count - incomingOffset >= 9 {
            let base = incoming.startIndex + incomingOffset
            let length = Int(incoming[base]) << 16
                | Int(incoming[base + 1]) << 8
                | Int(incoming[base + 2])
            let typeValue = incoming[base + 3]
            let flags = incoming[base + 4]
            let streamID = Int(UInt32(incoming[base + 5]) << 24
                | UInt32(incoming[base + 6]) << 16
                | UInt32(incoming[base + 7]) << 8
                | UInt32(incoming[base + 8])) & 0x7fffffff
            guard length <= 16 * 1024 * 1024 else {
                fail(HTTP2Error.protocolViolation("帧长度 \(length) 过大"))
                return
            }
            guard incoming.count - incomingOffset >= 9 + length else { break }
            let payloadStart = base + 9
            let payload: Data = length == 0
                ? Data()
                : Data(incoming[payloadStart..<(payloadStart + length)])
            incomingOffset += 9 + length
            guard let type = HTTP2FrameType(rawValue: typeValue) else {
                // 未知帧按 RFC 9113 §4.1 忽略。
                continue
            }
            handleFrame(type: type, flags: flags, streamID: streamID,
                        payload: payload)
            if failed != nil || closing { return }
        }
        flushPendingWindowUpdates()
        compactIncoming()
    }

    private func compactIncoming() {
        if incomingOffset == incoming.count {
            if !incoming.isEmpty {
                incoming = Data()
                incomingOffset = 0
            }
        } else if incomingOffset >= 65_536 && incomingOffset * 2 >= incoming.count {
            incoming.removeFirst(incomingOffset)
            incomingOffset = 0
        }
    }

    private func handleFrame(type: HTTP2FrameType, flags: UInt8,
                             streamID: Int, payload: Data) {
        if awaitingContinuation && type != .continuation {
            fail(HTTP2Error.protocolViolation("CONTINUATION 序列被非 CONTINUATION 帧打断"))
            return
        }
        switch type {
        case .data:
            guard let request = requests[streamID] else {
                if !payload.isEmpty {
                    enqueueConnectionWindowUpdate(payload.count)
                }
                return
            }
            var data = payload
            if flags & HTTP2Flag.padded != 0 {
                guard !payload.isEmpty else {
                    fail(HTTP2Error.protocolViolation("带 padding 的 DATA 为空"))
                    return
                }
                let pad = Int(payload[payload.startIndex])
                guard 1 + pad <= payload.count else {
                    fail(HTTP2Error.protocolViolation("DATA padding 非法"))
                    return
                }
                data = payload.subdata(in: (payload.startIndex + 1)..<(payload.endIndex - pad))
            }
            if !data.isEmpty {
                request.receiveData(data)
            }
            // 手动模式把回补推迟到消费方交付字节，避免窗口被收方缓冲无限透支。
            if !payload.isEmpty, !request.manualReceiveWindow {
                updateReceiveWindow(streamID: streamID, count: payload.count)
            }
            if flags & HTTP2Flag.endStream != 0 { request.receiveEndStream() }
        case .headers:
            guard streamID != 0 else {
                fail(HTTP2Error.protocolViolation("HEADERS 的流号是 0"))
                return
            }
            if awaitingContinuation {
                fail(HTTP2Error.protocolViolation("CONTINUATION 序列被插入"))
                return
            }
            var offset = 0
            var padding = 0
            if flags & HTTP2Flag.padded != 0 {
                guard !payload.isEmpty else {
                    fail(HTTP2Error.protocolViolation("带 padding 的 HEADERS 为空"))
                    return
                }
                padding = Int(payload[payload.startIndex])
                offset = 1
            }
            if flags & HTTP2Flag.priority != 0 {
                guard payload.count >= offset + 5 else {
                    fail(HTTP2Error.protocolViolation("HEADERS priority 非法"))
                    return
                }
                offset += 5
            }
            guard payload.count >= offset + padding else {
                fail(HTTP2Error.protocolViolation("HEADERS padding 非法"))
                return
            }
            let end = payload.count - padding
            let block = payload.subdata(
                in: (payload.startIndex + offset)..<(payload.startIndex + end))
            pendingHeadersBlock = [UInt8](block)
            pendingHeadersStream = streamID
            pendingHeadersEndStream = flags & HTTP2Flag.endStream != 0
            if flags & HTTP2Flag.endHeaders != 0 {
                finishHeaders()
            } else {
                awaitingContinuation = true
            }
        case .continuation:
            guard awaitingContinuation, streamID == pendingHeadersStream else {
                fail(HTTP2Error.protocolViolation("意外的 CONTINUATION"))
                return
            }
            guard pendingHeadersBlock.count + payload.count <= 262_144 else {
                fail(HTTP2Error.protocolViolation("HEADERS/CONTINUATION 帧块过大"))
                return
            }
            pendingHeadersBlock.append(contentsOf: payload)
            if flags & HTTP2Flag.endHeaders != 0 { finishHeaders() }
        case .settings:
            if flags & HTTP2Flag.ack != 0 { return }
            applySettings(payload)
            sendFrame(type: .settings, flags: HTTP2Flag.ack, streamID: 0,
                      payload: Data())
        case .windowUpdate:
            guard payload.count >= 4 else {
                fail(HTTP2Error.protocolViolation("WINDOW_UPDATE 长度非法"))
                return
            }
            let increment = Int(UInt32(payload[payload.startIndex]) << 24
                | UInt32(payload[payload.startIndex + 1]) << 16
                | UInt32(payload[payload.startIndex + 2]) << 8
                | UInt32(payload[payload.startIndex + 3])) & 0x7fffffff
            guard increment > 0 else {
                fail(HTTP2Error.protocolViolation("WINDOW_UPDATE 增量为 0"))
                return
            }
            if streamID == 0 {
                connectionSendWindow += increment
                flushAll()
            } else if let request = requests[streamID] {
                request.adjustSendWindow(increment)
            }
        case .ping:
            guard payload.count == 8 else {
                fail(HTTP2Error.protocolViolation("PING 长度非法"))
                return
            }
            if flags & HTTP2Flag.ack == 0 {
                sendFrame(type: .ping, flags: HTTP2Flag.ack, streamID: 0,
                          payload: payload)
            }
        case .rstStream:
            guard let request = requests[streamID] else { return }
            let code = payload.count >= 4
                ? UInt32(payload[payload.startIndex]) << 24
                    | UInt32(payload[payload.startIndex + 1]) << 16
                    | UInt32(payload[payload.startIndex + 2]) << 8
                    | UInt32(payload[payload.startIndex + 3])
                : 0
            if code != 0 {
                Self.diagnosticSink?("h2_rst", "stream=\(streamID) code=\(code)")
            }
            request.fail(HTTP2Error.streamClosed(
                "流被重置 (code=\(code))"))
        case .goaway:
            guard payload.count >= 8 else {
                fail(HTTP2Error.protocolViolation("GOAWAY 帧长度非法 (\(payload.count) < 8)"))
                return
            }
            let code = UInt32(payload[payload.startIndex + 4]) << 24
                | UInt32(payload[payload.startIndex + 5]) << 16
                | UInt32(payload[payload.startIndex + 6]) << 8
                | UInt32(payload[payload.startIndex + 7])
            Self.diagnosticSink?("h2_goaway", "code=\(code)")
            fail(HTTP2Error.connection("收到 GOAWAY (code=\(code))"))
        case .pushPromise:
            fail(HTTP2Error.protocolViolation("服务端发送了 PUSH_PROMISE"))
        case .priority:
            break
        }
    }

    private func finishHeaders() {
        awaitingContinuation = false
        let block = Data(pendingHeadersBlock)
        pendingHeadersBlock = []
        let streamID = pendingHeadersStream
        let endStream = pendingHeadersEndStream
        let fields: [(String, String)]
        do {
            fields = try decoder.decode(block)
        } catch {
            fail(HTTP2Error.protocolViolation("HPACK 解码失败：\(error)"))
            requests[streamID]?.fail(HTTP2Error.protocolViolation("HPACK 解码失败"))
            return
        }
        guard let request = requests[streamID] else { return }
        request.receiveHeaders(fields, endStream: endStream)
    }

    private func applySettings(_ payload: Data) {
        var offset = 0
        while offset + 6 <= payload.count {
            let id = UInt16(payload[payload.startIndex + offset]) << 8
                | UInt16(payload[payload.startIndex + offset + 1])
            let value = UInt32(payload[payload.startIndex + offset + 2]) << 24
                | UInt32(payload[payload.startIndex + offset + 3]) << 16
                | UInt32(payload[payload.startIndex + offset + 4]) << 8
                | UInt32(payload[payload.startIndex + offset + 5])
            offset += 6
            guard let setting = HTTP2SettingID(rawValue: id) else { continue }
            switch setting {
            case .initialWindowSize:
                guard value <= 0x7fff_ffff else {
                    fail(HTTP2Error.protocolViolation("SETTINGS_INITIAL_WINDOW_SIZE 溢出：\(value)"))
                    return
                }
                let newValue = Int(value)
                let delta = newValue - remoteInitialWindow
                remoteInitialWindow = newValue
                for request in requests.values {
                    request.adjustSendWindow(delta)
                }
            case .maxFrameSize:
                guard value >= 16384 && value <= 16_777_215 else {
                    fail(HTTP2Error.protocolViolation("SETTINGS_MAX_FRAME_SIZE 非法：\(value)"))
                    return
                }
                remoteMaxFrameSize = Int(value)
                for request in requests.values {
                    request.setMaxFrameSize(remoteMaxFrameSize)
                }
            case .enableConnectProtocol:
                remoteExtendedConnect = value == 1
            case .headerTableSize, .enablePush, .maxConcurrentStreams,
                 .maxHeaderListSize:
                break
            }
        }
        remoteSettingsReceived = true
        processPendingOpens()
    }

    private func updateReceiveWindow(streamID: Int, count: Int) {
        enqueueWindowUpdate(streamID: streamID, count: count)
    }

    /// 流级与连接级必须成对记账：手动模式在消费时调用本方法一次，
    /// 自动模式在收帧时调用一次，两路互斥，窗口不会重复累加。
    private func enqueueWindowUpdate(streamID: Int, count: Int) {
        guard count > 0 else { return }
        windowUpdateLock.lock()
        pendingWindowUpdates[streamID, default: 0] += count
        pendingConnectionWindowUpdate += count
        windowUpdateLock.unlock()
    }

    private func enqueueConnectionWindowUpdate(_ count: Int) {
        guard count > 0 else { return }
        windowUpdateLock.lock()
        pendingConnectionWindowUpdate += count
        windowUpdateLock.unlock()
    }

    fileprivate func acknowledgeWindowUpdate(streamID: Int, count: Int) {
        enqueueWindowUpdate(streamID: streamID, count: count)
        flushPendingWindowUpdates()
    }

    private func flushPendingWindowUpdates() {
        windowUpdateLock.lock()
        let streamUpdates = pendingWindowUpdates.filter { $0.value > 0 }
        let connectionUpdate = pendingConnectionWindowUpdate
        pendingConnectionWindowUpdate = 0
        pendingWindowUpdates.removeAll(keepingCapacity: true)
        windowUpdateLock.unlock()
        guard connectionUpdate > 0 || !streamUpdates.isEmpty,
              !closing, failed == nil else {
            return
        }
        let frameCount = (connectionUpdate > 0 ? 1 : 0) + streamUpdates.count
        var out = Data(count: frameCount * 13)
        out.withUnsafeMutableBytes { raw in
            guard let dst = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
            var pos = 0
            @inline(__always)
            func writeWU(streamID: Int, increment: Int) {
                dst[pos] = 0
                dst[pos + 1] = 0
                dst[pos + 2] = 4
                dst[pos + 3] = HTTP2FrameType.windowUpdate.rawValue
                dst[pos + 4] = 0
                let sid = UInt32(streamID) & 0x7fffffff
                dst[pos + 5] = UInt8((sid >> 24) & 0xff)
                dst[pos + 6] = UInt8((sid >> 16) & 0xff)
                dst[pos + 7] = UInt8((sid >> 8) & 0xff)
                dst[pos + 8] = UInt8(sid & 0xff)
                let inc = UInt32(increment) & 0x7fffffff
                dst[pos + 9] = UInt8((inc >> 24) & 0xff)
                dst[pos + 10] = UInt8((inc >> 16) & 0xff)
                dst[pos + 11] = UInt8((inc >> 8) & 0xff)
                dst[pos + 12] = UInt8(inc & 0xff)
                pos += 13
            }
            for (sid, inc) in streamUpdates {
                writeWU(streamID: sid, increment: inc)
            }
            if connectionUpdate > 0 {
                writeWU(streamID: 0, increment: connectionUpdate)
            }
        }
        bridge.write(out) { _ in }
    }

    private func flushAll() {
        for request in requests.values { request.flush() }
    }

    private func startPingTimer() {
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + 25, repeating: 25)
        timer.setEventHandler { [weak self] in
            guard let self, !self.closing, self.failed == nil else { return }
            var payload = Data(count: 8)
            for index in 0..<8 {
                payload[payload.startIndex + index] = UInt8.random(in: 0...255)
            }
            self.sendFrame(type: .ping, flags: 0, streamID: 0,
                           payload: payload)
        }
        timer.resume()
        pingTimer = timer
    }

    private func fail(_ error: Error) {
        masqueLog("h2 失败: \(error)")
        guard failed == nil else { return }
        Self.diagnosticSink?("h2_error", "\(error)")
        failed = error
        closing = true
        livenessLock.lock()
        failedFlag = true
        closedFlag = true
        livenessLock.unlock()
        pingTimer?.cancel()
        pingTimer = nil
        bridge.close()
        let pending = pendingOpens
        pendingOpens.removeAll()
        for open in pending { open.completion(.failure(error)) }
        let connects = pendingConnects
        pendingConnects.removeAll()
        for open in connects { open.completion(.failure(error)) }
        let reqs = pendingRequests
        pendingRequests.removeAll()
        for req in reqs { req.completion(.failure(error)) }
        let snapshot = Array(requests.values)
        for request in snapshot { request.fail(error) }
        requests.removeAll()
        if let completion = startCompletion {
            startCompletion = nil
            completion(error)
        }
        onFailure?(error)
    }

    /// 到端点的 RTT：h2 下只有 TCP+TLS 握手耗时这一项采样。
    func rttMilliseconds(_ completion: @escaping (Double) -> Void) {
        queue.async {
            completion(self.bridge.handshakeMilliseconds)
        }
    }


    func close() {
        // 同步标记使随后的 isFailed 读取在队列块执行前也已可见。
        livenessLock.lock()
        closedFlag = true
        livenessLock.unlock()
        queue.async {
            guard !self.closing else { return }
            self.closing = true
            self.pingTimer?.cancel()
            self.pingTimer = nil
            self.bridge.close()
            let closeError = HTTP2Error.streamClosed("连接已关闭")
            let pending = self.pendingOpens
            self.pendingOpens.removeAll()
            for open in pending { open.completion(.failure(closeError)) }
            let connects = self.pendingConnects
            self.pendingConnects.removeAll()
            for open in connects { open.completion(.failure(closeError)) }
            let reqs = self.pendingRequests
            self.pendingRequests.removeAll()
            for req in reqs { req.completion(.failure(closeError)) }
            let snapshot = Array(self.requests.values)
            for request in snapshot {
                request.fail(closeError)
            }
            self.requests.removeAll()
            if let completion = self.startCompletion {
                self.startCompletion = nil
                completion(closeError)
            }
        }
    }
}

extension Data {
    mutating func appendBigEndian(_ value: UInt32) {
        append(UInt8((value >> 24) & 0xff))
        append(UInt8((value >> 16) & 0xff))
        append(UInt8((value >> 8) & 0xff))
        append(UInt8(value & 0xff))
    }
}

/// 基于 `NWConnection` 的 TLS 桥接，供 `HTTP2Client` 复用于 DoH 长连接（支持 `requiredInterface` 与 ALPN 协商检查）。
final class H2NWConnectionBridge: H2TLSBridge, @unchecked Sendable {
    private let host: String
    private let port: UInt16
    private let iface: NWInterface
    private let queue: DispatchQueue
    private var conn: NWConnection?
    private var closed = false
    private var handshakeStartedAt: Date?
    private(set) var handshakeMilliseconds: Double = 0

    var handshakeHandler: ((Error?) -> Void)?
    var dataHandler: ((Data) -> Void)?
    var failureHandler: ((Error) -> Void)?

    init(host: String, port: UInt16, iface: NWInterface, queue: DispatchQueue) {
        self.host = host
        self.port = port
        self.iface = iface
        self.queue = queue
    }

    func start() {
        queue.async { [self] in
            guard !self.closed else { return }
            self.handshakeStartedAt = Date()
            let tls = NWProtocolTLS.Options()
            sec_protocol_options_set_tls_server_name(tls.securityProtocolOptions, self.host)
            sec_protocol_options_add_tls_application_protocol(tls.securityProtocolOptions, "h2")
            sec_protocol_options_add_tls_application_protocol(tls.securityProtocolOptions, "http/1.1")
            let tcp = NWProtocolTCP.Options()
            tcp.noDelay = true
            let params = NWParameters(tls: tls, tcp: tcp)
            params.requiredInterface = self.iface
            guard let nwPort = NWEndpoint.Port(rawValue: self.port) else {
                self.handshakeHandler?(DoHHTTP2Error.transport("invalid port"))
                return
            }
            let c = NWConnection(host: NWEndpoint.Host(self.host), port: nwPort, using: params)
            self.conn = c
            c.stateUpdateHandler = { [weak self] st in
                guard let self, !self.closed else { return }
                switch st {
                case .ready:
                    if let started = self.handshakeStartedAt {
                        self.handshakeMilliseconds = Date().timeIntervalSince(started) * 1000
                    }
                    let alpnOK: Bool = {
                        guard let meta = c.metadata(definition: NWProtocolTLS.definition)
                                as? NWProtocolTLS.Metadata else { return false }
                        let proto = sec_protocol_metadata_get_negotiated_protocol(meta.securityProtocolMetadata)
                        guard let proto else { return false }
                        return String(cString: proto) == "h2"
                    }()
                    guard alpnOK else {
                        self.closed = true
                        c.cancel()
                        self.handshakeHandler?(DoHHTTP2Error.alpnNotH2)
                        return
                    }
                    let hh = self.handshakeHandler
                    self.handshakeHandler = nil
                    hh?(nil)
                    self.readLoop()
                case .failed(let err):
                    self.closed = true
                    if let hh = self.handshakeHandler {
                        self.handshakeHandler = nil
                        hh(err)
                    } else {
                        self.failureHandler?(err)
                    }
                default:
                    break
                }
            }
            c.start(queue: self.queue)
        }
    }

    private func readLoop() {
        guard !closed, let c = conn else { return }
        c.receive(minimumIncompleteLength: 1, maximumLength: 262_144) { [weak self] data, _, complete, err in
            guard let self, !self.closed else { return }
            if let data, !data.isEmpty {
                self.dataHandler?(data)
            }
            if let err {
                self.closed = true
                self.failureHandler?(err)
                return
            }
            if complete {
                self.closed = true
                self.failureHandler?(HTTP2Error.streamClosed("TLS EOF"))
                return
            }
            self.readLoop()
        }
    }

    func write(_ data: Data, completion: @escaping (Error?) -> Void) {
        queue.async { [self] in
            guard !self.closed, let c = self.conn else {
                completion(HTTP2Error.streamClosed("bridge closed"))
                return
            }
            c.send(content: data, completion: .contentProcessed { err in
                completion(err)
            })
        }
    }

    func close() {
        queue.async { [self] in
            guard !self.closed else { return }
            self.closed = true
            self.handshakeHandler = nil
            self.dataHandler = nil
            self.failureHandler = nil
            self.conn?.cancel()
            self.conn = nil
        }
    }
}

/// 复用 `HTTP2Client` 的 DoH 会话适配器。
final class DoHHTTP2ClientSession: DoHHTTP2Session, @unchecked Sendable {
    private let client: HTTP2Client
    private let lock = NSLock()
    private var alive = true
    private let onClose: @Sendable () -> Void

    init(host: String, port: UInt16, iface: NWInterface,
         skipVerify: Bool = false,
         onClose: @escaping @Sendable () -> Void) {
        self.onClose = onClose
        self.client = HTTP2Client(
            host: host, port: port, sni: host,
            privateKeyDER: nil, certificateDER: nil,
            pinnedServerKeyDER: nil, skipVerify: skipVerify,
            allowMissingALPN: false
        ) { queue in
            H2NWConnectionBridge(host: host, port: port, iface: iface, queue: queue)
        }
        self.client.onFailure = { [weak self] _ in
            guard let self else { return }
            self.lock.lock()
            let wasAlive = self.alive
            self.alive = false
            self.lock.unlock()
            if wasAlive { self.onClose() }
        }
    }

    var isAlive: Bool {
        lock.lock(); defer { lock.unlock() }
        return alive
    }

    func post(path: String, host: String, body: Data, timeout: TimeInterval,
              completion: @escaping @Sendable (Result<Data, Error>) -> Void) {
        let headers: [(String, String)] = [
            (":method", "POST"),
            (":scheme", "https"),
            (":authority", host),
            (":path", path),
            ("content-type", "application/dns-message"),
            ("accept", "application/dns-message"),
            ("content-length", "\(body.count)")
        ]
        let once = Once()
        let timer = DispatchWorkItem {
            guard once.claim() else { return }
            completion(.failure(DoHHTTP2Error.transport("timeout")))
        }
        DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + timeout, execute: timer)

        client.openRequest(headers: headers, endStream: false) { res in
            switch res {
            case .failure(let err):
                guard once.claim() else { return }
                timer.cancel()
                completion(.failure(err))
            case .success(let req):
                var statusOK = false
                var respBody = Data()
                req.install(
                    onHeaders: { hdrs in
                        for (k, v) in hdrs where k == ":status" {
                            statusOK = (v == "200")
                        }
                    },
                    onBody: { chunk in
                        respBody.append(chunk)
                    },
                    onFailure: { err in
                        guard once.claim() else { return }
                        timer.cancel()
                        completion(.failure(err))
                    },
                    onFinish: {
                        guard once.claim() else { return }
                        timer.cancel()
                        if statusOK && !respBody.isEmpty {
                            completion(.success(respBody))
                        } else {
                            completion(.failure(DoHHTTP2Error.transport("bad status/body")))
                        }
                    }
                )
                req.sendBody(body) { sendErr in
                    if let sendErr {
                        guard once.claim() else { return }
                        timer.cancel()
                        completion(.failure(sendErr))
                        return
                    }
                    req.finishSend()
                }
            }
        }
    }

    func close() {
        lock.lock()
        alive = false
        lock.unlock()
        client.close()
    }
}
