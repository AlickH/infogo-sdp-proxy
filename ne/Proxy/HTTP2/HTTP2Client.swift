import Foundation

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
enum HTTP2Error: Error, LocalizedError, CustomStringConvertible {
    case protocolViolation(String)
    case streamClosed(String)
    case connection(String)
    case unsupported(String)

    var description: String {
        switch self {
        case .protocolViolation(let message): return "HTTP/2 协议错误：\(message)"
        case .streamClosed(let message): return "HTTP/2 流已关闭：\(message)"
        case .connection(let message): return "HTTP/2 连接错误：\(message)"
        case .unsupported(let message): return "HTTP/2 不支持：\(message)"
        }
    }

    var errorDescription: String? { description }
}

// MARK: - HPACK 静态表（RFC 7541 Appendix A）

enum HPACKStaticTable {
    /// 下标与 HPACK 索引一致（0 位占位，真实条目 1...61）。
    static let fields: [(String, String)] = [
        ("", ""),
        (":authority", ""),
        (":method", "GET"),
        (":method", "POST"),
        (":path", "/"),
        (":path", "/index.html"),
        (":scheme", "http"),
        (":scheme", "https"),
        (":status", "200"),
        (":status", "204"),
        (":status", "206"),
        (":status", "304"),
        (":status", "400"),
        (":status", "404"),
        (":status", "500"),
        ("accept-charset", ""),
        ("accept-encoding", "gzip, deflate"),
        ("accept-language", ""),
        ("accept-ranges", ""),
        ("accept", ""),
        ("access-control-allow-origin", ""),
        ("age", ""),
        ("allow", ""),
        ("authorization", ""),
        ("cache-control", ""),
        ("content-disposition", ""),
        ("content-encoding", ""),
        ("content-language", ""),
        ("content-length", ""),
        ("content-location", ""),
        ("content-range", ""),
        ("content-type", ""),
        ("cookie", ""),
        ("date", ""),
        ("etag", ""),
        ("expect", ""),
        ("expires", ""),
        ("from", ""),
        ("host", ""),
        ("if-match", ""),
        ("if-modified-since", ""),
        ("if-none-match", ""),
        ("if-range", ""),
        ("if-unmodified-since", ""),
        ("last-modified", ""),
        ("link", ""),
        ("location", ""),
        ("max-forwards", ""),
        ("proxy-authenticate", ""),
        ("proxy-authorization", ""),
        ("range", ""),
        ("referer", ""),
        ("refresh", ""),
        ("retry-after", ""),
        ("server", ""),
        ("set-cookie", ""),
        ("strict-transport-security", ""),
        ("transfer-encoding", ""),
        ("user-agent", ""),
        ("vary", ""),
        ("via", ""),
        ("www-authenticate", ""),
    ]

    static func exactIndex(name: String, value: String) -> Int? {
        guard let index = fields.firstIndex(where: {
            $0.0 == name && $0.1 == value
        }), index > 0 else { return nil }
        return index
    }

    static func nameIndex(_ name: String) -> Int? {
        guard let index = fields.firstIndex(where: { $0.0 == name }),
              index > 0 else { return nil }
        return index
    }
}

/// HPACK 编码器：静态表索引 + literal without indexing，不做 Huffman、
/// 不写动态表（不需要额外的动态表同步）。
enum HPACKEncoder {
    static func encode(_ fields: [(String, String)]) -> Data {
        var out = Data()
        for (name, value) in fields {
            if let index = HPACKStaticTable.exactIndex(name: name, value: value) {
                HTTPFieldWriter.appendInteger(UInt64(index), prefixBits: 7,
                                              firstByte: 0x80, to: &out)
            } else if let index = HPACKStaticTable.nameIndex(name) {
                // 0000 + Index(4+)，literal without indexing。
                HTTPFieldWriter.appendInteger(UInt64(index), prefixBits: 4,
                                              firstByte: 0x00, to: &out)
                HTTPFieldWriter.appendString(value, to: &out)
            } else {
                HTTPFieldWriter.appendInteger(0, prefixBits: 4,
                                              firstByte: 0x00, to: &out)
                HTTPFieldWriter.appendString(name, to: &out)
                HTTPFieldWriter.appendString(value, to: &out)
            }
        }
        return out
    }
}

/// HPACK 解码器：静态表 + 动态表（服务端 hyper-h2 会做增量索引）。
final class HPACKDecoder {
    private struct Entry {
        let name: String
        let value: String
        var size: Int { name.utf8.count + value.utf8.count + 32 }
    }

    private var dynamicTable: [Entry] = []
    private var dynamicTableSize = 0
    private var maxDynamicTableSize = 4096

    func decode(_ block: Data) throws -> [(String, String)] {
        var reader = HTTPFieldReader(block)
        var fields: [(String, String)] = []
        while !reader.isAtEnd {
            guard let first = reader.peek() else { break }
            if first & 0x80 != 0 {
                let index = try reader.integer(prefixBits: 7)
                fields.append(try lookup(index))
            } else if first & 0x40 != 0 {
                let index = try reader.integer(prefixBits: 6)
                let name: String
                if index == 0 {
                    name = try reader.string()
                } else {
                    name = try lookup(index).0
                }
                let value = try reader.string()
                fields.append((name, value))
                insert(name: name, value: value)
            } else if first & 0x20 != 0 {
                let size = try reader.integer(prefixBits: 5)
                guard size <= 4096 else {
                    throw HTTP2Error.protocolViolation(
                        "动态表容量 \(size) 超过 4096")
                }
                maxDynamicTableSize = Int(size)
                evict()
            } else {
                let index = try reader.integer(prefixBits: 4)
                let name: String
                if index == 0 {
                    name = try reader.string()
                } else {
                    name = try lookup(index).0
                }
                fields.append((name, try reader.string()))
            }
        }
        return fields
    }

    private func lookup(_ index: UInt64) throws -> (String, String) {
        guard index > 0 else {
            throw HTTP2Error.protocolViolation("HPACK 索引 0")
        }
        if index < UInt64(HPACKStaticTable.fields.count) {
            return HPACKStaticTable.fields[Int(index)]
        }
        let dynamicIndex = Int(index) - HPACKStaticTable.fields.count
        guard dynamicIndex < dynamicTable.count else {
            throw HTTP2Error.protocolViolation(
                "HPACK 动态表索引 \(index) 越界")
        }
        let entry = dynamicTable[dynamicIndex]
        return (entry.name, entry.value)
    }

    private func insert(name: String, value: String) {
        let entry = Entry(name: name, value: value)
        guard entry.size <= maxDynamicTableSize else {
            dynamicTable.removeAll()
            dynamicTableSize = 0
            return
        }
        dynamicTable.insert(entry, at: 0)
        dynamicTableSize += entry.size
        evict()
    }

    private func evict() {
        while dynamicTableSize > maxDynamicTableSize, !dynamicTable.isEmpty {
            let removed = dynamicTable.removeLast()
            dynamicTableSize -= removed.size
        }
    }
}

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

    private var sendFinished = false
    private var endStreamQueued = false
    private var closed = false
    private var pending: [(data: Data, offset: Int,
                          completion: ((Error?) -> Void)?)] = []
    private(set) var streamSendWindow: Int
    private var maxFrameSize = 16384

    init(client: HTTP2Client, streamID: Int, queue: DispatchQueue,
         initialWindow: Int) {
        self.client = client
        self.streamID = streamID
        self.queue = queue
        self.streamSendWindow = initialWindow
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
            self.client?.cancelRequest(self.streamID)
            self.client?.forgetRequest(self.streamID)
        }
    }

    fileprivate func flush() {
        guard let client, !closed else { return }
        while !pending.isEmpty {
            var chunk = pending[0]
            let alreadyConsumed = Int(client.connectionSendWindow)
            let allowance = min(chunk.data.count - chunk.offset,
                                min(streamSendWindow, alreadyConsumed))
            let limit = min(maxFrameSize, allowance)
            if limit <= 0 { return }
            let start = chunk.data.startIndex + chunk.offset
            let slice = chunk.data[start..<(start + limit)]
            chunk.offset += limit
            streamSendWindow -= limit
            client.consumeConnectionWindow(limit)
            let last = chunk.offset == chunk.data.count
            var flags: UInt8 = 0
            if last && sendFinished {
                flags |= HTTP2Flag.endStream
                endStreamQueued = true
            }
            client.sendDataFrame(streamID: self.streamID, payload: Data(slice),
                                 flags: flags)
            if last {
                pending.removeFirst()
                chunk.completion?(nil)
            } else {
                pending[0] = chunk
            }
        }
        if sendFinished && pending.isEmpty && !endStreamQueued {
            endStreamQueued = true
            client.sendDataFrame(streamID: self.streamID, payload: Data(),
                                 flags: HTTP2Flag.endStream)
        }
    }

    fileprivate func adjustSendWindow(_ delta: Int) {
        streamSendWindow = max(0, streamSendWindow + delta)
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
    private let queue = DispatchQueue(label: "masque.h2.client")
    /// TLS 传输抽象：默认实现是 HTTP2TLSStream 的零逻辑适配（行为不变）；
    /// TrustTunnel 的 ech-opts/client-fingerprint 会注入 BoringTLS/RealityTLS
    /// 的 ProxyStream 桥（见 ne/Proxy/TrustTunnel/H2TLSBridge.swift）。
    private let bridge: H2TLSBridge
    private let host: String
    private let port: UInt16

    private var started = false
    private var ready = false
    private var failed: Error?
    private var closing = false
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

    /// 连接级失败（握手、GOAWAY、TLS 关闭）。只回调一次。
    var onFailure: ((Error) -> Void)?

    init(host: String, port: UInt16, sni: String, privateKeyDER: Data?,
         certificateDER: Data?, pinnedServerKeyDER: Data?,
         skipVerify: Bool,
         allowMissingALPN: Bool = false,
         bridgeFactory: ((DispatchQueue) -> H2TLSBridge)? = nil) {
        self.host = host
        self.port = port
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
        let request = HTTP2Request(client: self, streamID: streamID,
                                   queue: queue,
                                   initialWindow: remoteInitialWindow)
        requests[streamID] = request
        masqueLog("h2 请求流=\(streamID) headers=\(headers)")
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
        appendSetting(&settings, .initialWindowSize, 4 * 1024 * 1024)
        appendSetting(&settings, .maxConcurrentStreams, 16)
        appendSetting(&settings, .enablePush, 0)
        data.append(frame(type: .settings, flags: 0, streamID: 0,
                          payload: settings))
        // 连接级接收窗口从 65535 扩到 16 MiB。
        var windowUpdate = Data()
        windowUpdate.appendBigEndian(UInt32(16 * 1024 * 1024 - 65535))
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
        let limit = min(remoteMaxFrameSize, 16384)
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
        var out = Data()
        let length = payload.count
        out.append(UInt8((length >> 16) & 0xff))
        out.append(UInt8((length >> 8) & 0xff))
        out.append(UInt8(length & 0xff))
        out.append(type.rawValue)
        out.append(flags)
        out.appendBigEndian(UInt32(streamID) & 0x7fffffff)
        out.append(payload)
        return out
    }

    private func sendFrame(type: HTTP2FrameType, flags: UInt8,
                           streamID: Int, payload: Data) {
        bridge.write(frame(type: type, flags: flags, streamID: streamID,
                               payload: payload)) { _ in }
    }

    // MARK: 接收

    private func receive(_ data: Data) {
        incoming.append(data)
        while true {
            guard incoming.count >= 9 else { return }
            let header = incoming
            let length = Int(header[header.startIndex]) << 16
                | Int(header[header.startIndex + 1]) << 8
                | Int(header[header.startIndex + 2])
            let typeValue = header[header.startIndex + 3]
            let flags = header[header.startIndex + 4]
            let streamID = Int(UInt32(header[header.startIndex + 5]) << 24
                | UInt32(header[header.startIndex + 6]) << 16
                | UInt32(header[header.startIndex + 7]) << 8
                | UInt32(header[header.startIndex + 8])) & 0x7fffffff
            guard length <= 16 * 1024 * 1024 else {
                fail(HTTP2Error.protocolViolation("帧长度 \(length) 过大"))
                return
            }
            guard incoming.count >= 9 + length else { return }
            let payload = incoming.subdata(
                in: (incoming.startIndex + 9)..<(incoming.startIndex + 9 + length))
            let frameEnd = incoming.startIndex + 9 + length
            incoming.removeSubrange(incoming.startIndex..<frameEnd)
            guard let type = HTTP2FrameType(rawValue: typeValue) else {
                // 未知帧按 RFC 9113 §4.1 忽略。
                continue
            }
            handleFrame(type: type, flags: flags, streamID: streamID,
                        payload: payload)
            if failed != nil || closing { return }
        }
    }

    private func handleFrame(type: HTTP2FrameType, flags: UInt8,
                             streamID: Int, payload: Data) {
        switch type {
        case .data:
            guard let request = requests[streamID] else { return }
            if !payload.isEmpty {
                request.receiveData(payload)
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
            if flags & HTTP2Flag.padded != 0 {
                guard !payload.isEmpty else {
                    fail(HTTP2Error.protocolViolation("带 padding 的 HEADERS 为空"))
                    return
                }
                let padding = Int(payload[payload.startIndex])
                offset = 1
                guard payload.count >= offset + padding else {
                    fail(HTTP2Error.protocolViolation("HEADERS padding 非法"))
                    return
                }
                _ = padding
            }
            if flags & HTTP2Flag.priority != 0 {
                guard payload.count >= offset + 5 else {
                    fail(HTTP2Error.protocolViolation("HEADERS priority 非法"))
                    return
                }
                offset += 5
            }
            let end = payload.count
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
            request.fail(HTTP2Error.streamClosed(
                "流被重置 (code=\(code))"))
        case .goaway:
            let code = payload.count >= 4
                ? UInt32(payload[payload.startIndex]) << 24
                    | UInt32(payload[payload.startIndex + 1]) << 16
                    | UInt32(payload[payload.startIndex + 2]) << 8
                    | UInt32(payload[payload.startIndex + 3])
                : 0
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
        guard let request = requests[streamID] else { return }
        do {
            let fields = try decoder.decode(block)
            request.receiveHeaders(fields, endStream: endStream)
        } catch {
            fail(HTTP2Error.protocolViolation("HPACK 解码失败：\(error)"))
            request.fail(HTTP2Error.protocolViolation("HPACK 解码失败"))
            return
        }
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
                let newValue = Int(value)
                let delta = newValue - remoteInitialWindow
                remoteInitialWindow = newValue
                for request in requests.values {
                    request.adjustSendWindow(delta)
                }
            case .maxFrameSize:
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
        guard count > 0 else { return }
        var payload = Data()
        payload.appendBigEndian(UInt32(count))
        sendFrame(type: .windowUpdate, flags: 0, streamID: streamID,
                  payload: payload)
        sendFrame(type: .windowUpdate, flags: 0, streamID: 0,
                  payload: payload)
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
        failed = error
        closing = true
        pingTimer?.cancel()
        pingTimer = nil
        bridge.close()
        let pending = pendingOpens
        pendingOpens.removeAll()
        for open in pending { open.completion(.failure(error)) }
        let connects = pendingConnects
        pendingConnects.removeAll()
        for open in connects { open.completion(.failure(error)) }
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
        queue.async {
            guard !self.closing else { return }
            self.closing = true
            self.pingTimer?.cancel()
            self.pingTimer = nil
            self.bridge.close()
            let snapshot = Array(self.requests.values)
            for request in snapshot {
                request.fail(HTTP2Error.streamClosed("连接已关闭"))
            }
            self.requests.removeAll()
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
