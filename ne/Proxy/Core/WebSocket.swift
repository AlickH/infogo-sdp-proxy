import CryptoKit
import Foundation

/// WebSocket 传输层（RFC 6455），给 trojan / vless / vmess 的 `network: ws` 用。
///
/// 客户端只做「二进制帧 + 掩码」，服务器帧不掩码；控制帧只处理 ping/pong/close。
/// 握手是标准 HTTP Upgrade，校验 `101` 与 `Sec-WebSocket-Accept`（RFC 里明确要求，
/// 不校验等于放弃对中间盒/错端口的区分能力）。
///
/// 选项语义与 mihomo 的 `ws-opts` 对齐：
///   - `path` / Host；
///   - `headers`：任意请求头（含 Host 覆盖，Host 同时可作为 TLS SNI 的默认值，
///     见 `hostHeader`）；
///   - `max-early-data` / `early-data-header-name`：握手时把首批应用字节
///     base64url（无填充）塞进 Upgrade 请求，服务端在 101 之前就能拿到握手，
///     省一个 RTT。`early-data-header-name` 为空时追加到 path 后面（老 V2Ray
///     形态），否则放进该请求头（Xray/mihomo 的 `Sec-WebSocket-Protocol` 形态）；
///   - path 里带 `?ed=N` 时按 Xray 约定取 N 并强制用 `Sec-WebSocket-Protocol`。
///
/// early data 必须等业务层写入第一批字节才知道要提前发什么，所以有 early data
/// 时返回一个「懒握手」的流：第一次 send/finishSend 才真正发 Upgrade 请求。
/// 这样 VLESS / VMess / Trojan 不需要各自复制一份 early data 代码。
enum WebSocket {
    static let guid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

    /// 在已就绪的字节流上做 Upgrade，成功后返回字节流。
    ///
    /// `conn` 是下层传输：系统 TLS 时是 NWConnectionStream，REALITY 时是
    /// RealityTLSProxyStream——两者都满足 ProxyStream，所以 ws 不关心 TLS 是谁实现的。
    static func open(conn: ProxyStream, options: WebSocketOptions,
                     queue: DispatchQueue,
                     completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        if let error = options.validationError {
            conn.cancel()
            completion(.failure(DialerError.badConfig(error)))
            return
        }
        if options.httpUpgrade {
            openHTTPUpgrade(conn: conn, options: options, queue: queue,
                            completion: completion)
            return
        }
        if options.maxEarlyData > 0 {
            // 懒握手：等业务层的第一批字节，把它们塞进 Upgrade 请求。
            let stream = WebSocketEarlyDataStream(inner: conn, options: options,
                                                  queue: queue)
            completion(.success(stream))
            return
        }
        handshake(conn: conn, options: options, earlyData: Data(),
                  queue: queue) { result in
            switch result {
            case .failure(let error):
                completion(.failure(error))
            case .success(let stream):
                completion(.success(stream))
            }
        }
    }

    /// 兼容入口（shadowsocks 的 v2ray-plugin 直接用它）：没有 headers / early data。
    static func open(conn: ProxyStream, path: String, host: String,
                     queue: DispatchQueue,
                     completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        let options = WebSocketOptions(path: path, host: host, headers: [],
                                       maxEarlyData: 0, earlyDataHeaderName: "")
        open(conn: conn, options: options, queue: queue, completion: completion)
    }

    /// 发 Upgrade 请求、校验 101，返回 WebSocket 帧流。
    ///
    /// `earlyData` 非空时先 base64url 编码，按 options 决定放 path 还是请求头；
    /// 这些字节在 101 之前就发出去了，调用方不能再发一次。
    static func handshake(conn: ProxyStream, options: WebSocketOptions,
                          earlyData: Data, queue: DispatchQueue,
                          completion: @escaping @Sendable
                          (Result<WebSocketStream, Error>) -> Void) {
        let key = SSRandom.bytes(16).base64EncodedString()
        let request = makeRequest(options: options, key: key, earlyData: earlyData)
        conn.send(request) { err in
            if let err { completion(.failure(err)); return }
            StreamRead.until(stream: conn, marker: Data("\r\n\r\n".utf8),
                             limit: 32 * 1024) { result in
                switch result {
                case .failure(let e):
                    completion(.failure(e))
                case .success(let (head, leftover)):
                    do {
                        try validateHandshake(head: head, key: key)
                        let stream = WebSocketStream(inner: conn, prefix: leftover,
                                                     queue: queue)
                        completion(.success(stream))
                    } catch {
                        completion(.failure(error))
                    }
                }
            }
        }
    }

    /// 共享 `v2ray-http-upgrade` 握手：HTTP/1.1 `Upgrade: websocket` + `Connection: Upgrade`，
    /// 不发 `Sec-WebSocket-Key`，握手后透传裸字节流。
    static func openHTTPUpgrade(conn: ProxyStream, options: WebSocketOptions,
                                queue: DispatchQueue,
                                completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        if options.httpUpgradeFastOpen {
            let stream = HTTPUpgradeFastOpenStream(inner: conn, options: options, queue: queue)
            completion(.success(stream))
            return
        }
        let request = makeHTTPUpgradeRequest(options: options)
        conn.send(request) { err in
            if let err {
                conn.cancel()
                completion(.failure(err))
                return
            }
            StreamRead.until(stream: conn, marker: Data("\r\n\r\n".utf8),
                             limit: 32 * 1024) { result in
                switch result {
                case .failure(let e):
                    conn.cancel()
                    completion(.failure(e))
                case .success(let (head, leftover)):
                    do {
                        try validateHTTPUpgradeHandshake(head: head)
                        let stream = HTTPUpgradeRawStream(inner: conn, prefix: leftover)
                        completion(.success(stream))
                    } catch {
                        conn.cancel()
                        completion(.failure(error))
                    }
                }
            }
        }
    }

    static func makeHTTPUpgradeRequest(options: WebSocketOptions) -> Data {
        let path = options.path.isEmpty ? "/" : options.path
        var request = "GET \(path) HTTP/1.1\r\n"
        request += "Host: \(options.host)\r\n"
        request += "Connection: Upgrade\r\n"
        request += "Upgrade: websocket\r\n"
        var hasUserAgent = false
        for (name, value) in options.headers {
            let lower = name.lowercased()
            if lower == "connection" || lower == "upgrade" || lower == "host" {
                continue
            }
            if lower == "user-agent" { hasUserAgent = true }
            request += "\(name): \(value)\r\n"
        }
        if !hasUserAgent { request += "User-Agent: SDP\r\n" }
        request += "\r\n"
        return Data(request.utf8)
    }

    static func validateHTTPUpgradeHandshake(head: Data) throws {
        guard let text = String(data: head, encoding: .isoLatin1) else {
            throw DialerError.transport("httpupgrade 响应不是文本")
        }
        let lines = text.components(separatedBy: "\r\n")
        guard let statusLine = lines.first else {
            throw DialerError.transport("httpupgrade 响应为空")
        }
        let parts = statusLine.split(separator: " ")
        guard parts.count >= 2, parts[0].hasPrefix("HTTP/"), Int(parts[1]) == 101 else {
            throw DialerError.rejected("httpupgrade 握手失败：\(statusLine)")
        }
        var hasUpgrade = false
        var hasConnection = false
        for line in lines.dropFirst() {
            let pair = line.split(separator: ":", maxSplits: 1)
            guard pair.count == 2 else { continue }
            let key = pair[0].trimmingCharacters(in: .whitespaces).lowercased()
            let val = pair[1].trimmingCharacters(in: .whitespaces).lowercased()
            if key == "upgrade" && val == "websocket" {
                hasUpgrade = true
            } else if key == "connection" {
                let tokens = val.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }
                if tokens.contains("upgrade") { hasConnection = true }
            }
        }
        guard hasUpgrade && hasConnection else {
            throw DialerError.rejected("httpupgrade 响应缺少 Upgrade: websocket 或 Connection: Upgrade")
        }
    }

    /// Upgrade 请求文本（含 early data 的两种形态）。
    static func makeRequest(options: WebSocketOptions, key: String,
                            earlyData: Data) -> Data {
        var path = options.path.isEmpty ? "/" : options.path
        var earlyHeader: (String, String)?
        if !earlyData.isEmpty {
            let encoded = base64URL(earlyData)
            if options.earlyDataHeaderName.isEmpty {
                // 追加到 path：`/tunnel` + base64url；有 query 时插在 query 前。
                if let questionMark = path.firstIndex(of: "?") {
                    let query = String(path[path.index(after: questionMark)...])
                    path = String(path[..<questionMark]) + encoded + "?" + query
                } else {
                    path += encoded
                }
            } else {
                earlyHeader = (options.earlyDataHeaderName, encoded)
            }
        }
        var request = "GET \(path) HTTP/1.1\r\n"
        request += "Host: \(options.host)\r\n"
        request += "Upgrade: websocket\r\n"
        request += "Connection: Upgrade\r\n"
        request += "Sec-WebSocket-Key: \(key)\r\n"
        request += "Sec-WebSocket-Version: 13\r\n"
        var hasUserAgent = false
        for (name, value) in options.headers {
            let lower = name.lowercased()
            if lower == "connection" || lower == "upgrade"
                || lower.hasPrefix("sec-websocket-") {
                continue
            }
            if lower == "user-agent" { hasUserAgent = true }
            if let earlyHeader, lower == earlyHeader.0.lowercased() {
                continue
            }
            request += "\(name): \(value)\r\n"
        }
        if !hasUserAgent { request += "User-Agent: SDP\r\n" }
        if let earlyHeader {
            request += "\(earlyHeader.0): \(earlyHeader.1)\r\n"
        }
        request += "\r\n"
        return Data(request.utf8)
    }

    /// base64url（无填充），Xray / mihomo 的 early data 与 VMess 头都用这个。
    static func base64URL(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    static func validateHandshake(head: Data, key: String) throws {
        guard let text = String(data: head, encoding: .isoLatin1) else {
            throw DialerError.transport("websocket 响应不是文本")
        }
        let lines = text.components(separatedBy: "\r\n")
        guard let statusLine = lines.first else {
            throw DialerError.transport("websocket 响应为空")
        }
        let parts = statusLine.split(separator: " ")
        guard parts.count >= 2, parts[0].hasPrefix("HTTP/"), Int(parts[1]) == 101 else {
            throw DialerError.rejected("websocket 握手失败：\(statusLine)")
        }
        var accept: String?
        var hasUpgrade = false
        var hasConnection = false
        for line in lines.dropFirst() {
            let pair = line.split(separator: ":", maxSplits: 1)
            guard pair.count == 2 else { continue }
            let headerKey = pair[0].trimmingCharacters(in: .whitespaces).lowercased()
            let headerVal = pair[1].trimmingCharacters(in: .whitespaces)
            if headerKey == "sec-websocket-accept" {
                accept = headerVal
            } else if headerKey == "upgrade" && headerVal.lowercased() == "websocket" {
                hasUpgrade = true
            } else if headerKey == "connection" {
                let tokens = headerVal.lowercased().split(separator: ",")
                    .map { $0.trimmingCharacters(in: .whitespaces) }
                if tokens.contains("upgrade") { hasConnection = true }
            }
        }
        guard hasUpgrade && hasConnection else {
            throw DialerError.rejected("websocket 响应缺少 Upgrade: websocket 或 Connection: Upgrade")
        }
        let digest = Data(Insecure.SHA1.hash(data: Data((key + guid).utf8)))
        let expected = digest.base64EncodedString()
        guard accept == expected else {
            throw DialerError.rejected("websocket Sec-WebSocket-Accept 不匹配")
        }
    }
}

/// `network: ws` 的选项。
struct WebSocketOptions {
    let path: String
    let host: String
    /// 自定义请求头（已剔除 Host，Host 由 `host` 决定）。
    let headers: [(String, String)]
    let maxEarlyData: Int
    let earlyDataHeaderName: String
    let httpUpgrade: Bool
    let httpUpgradeFastOpen: Bool

    init(path: String, host: String, headers: [(String, String)],
         maxEarlyData: Int, earlyDataHeaderName: String,
         httpUpgrade: Bool = false, httpUpgradeFastOpen: Bool = false) {
        self.path = path
        self.host = host
        self.headers = headers
        self.maxEarlyData = maxEarlyData
        self.earlyDataHeaderName = earlyDataHeaderName
        self.httpUpgrade = httpUpgrade
        self.httpUpgradeFastOpen = httpUpgrade ? httpUpgradeFastOpen : false
    }

    /// 配置自洽性检查；nil 表示可用。
    var validationError: String? {
        if Self.hasLineBreak(path) || path.contains(" ") {
            return "ws path 含换行或空格：\(path)"
        }
        if Self.hasLineBreak(host) {
            return "ws host 含换行：\(host)"
        }
        if maxEarlyData < 0 { return "ws max-early-data 不能为负：\(maxEarlyData)" }
        if maxEarlyData > 32 * 1024 {
            return "ws max-early-data=\(maxEarlyData) 过大（Upgrade 请求会超过 32KB 上限）"
        }
        for (name, value) in headers {
            guard !name.isEmpty else { return "ws headers 里有空头名" }
            // 注意：CRLF 在 Swift 里是**一个** Character（字素簇），
            // `String.contains("\r")` 对它返回 false；必须查 unicode scalar。
            guard !name.contains(":") && !name.contains(" ") && !Self.hasLineBreak(name) else {
                return "ws headers 的头名非法：\(name)"
            }
            if Self.hasLineBreak(value) {
                return "ws headers 的 \(name) 值含换行"
            }
        }
        if !earlyDataHeaderName.isEmpty {
            guard !earlyDataHeaderName.contains(":")
                    && !Self.hasLineBreak(earlyDataHeaderName) else {
                return "ws early-data-header-name 非法：\(earlyDataHeaderName)"
            }
        }
        return nil
    }

    /// mihomo 的语义：显式配置的 servername/sni 优先；没有时 ws headers 里的
    /// Host 是 TLS SNI 的默认值，最后才退回服务器地址。
    static func hostHeader(config: [String: String],
                           maps: [String: [String: String]]) -> String? {
        let explicit = (config["sni"] ?? config["servername"] ?? "")
            .trimmingCharacters(in: .whitespaces)
        guard explicit.isEmpty else { return nil }
        let ws = maps["ws-opts"] ?? [:]
        let candidates = ws.filter { $0.key.lowercased() == "headers.host" }
        guard let host = candidates.values.first else { return nil }
        let trimmed = host.trimmingCharacters(in: .whitespaces)
        return trimmed.isEmpty ? nil : trimmed
    }

    static func make(config: [String: String], maps: [String: [String: String]],
                     server: String, sni: String) -> WebSocketOptions {
        let ws = maps["ws-opts"] ?? [:]
        var path = (ws["path"] ?? config["ws-path"] ?? "/")
            .trimmingCharacters(in: .whitespaces)
        if path.isEmpty { path = "/" }
        else if !path.hasPrefix("/") { path = "/" + path }

        // headers 在 Profile 里是扁平编码（`headers.Host`），这里还原成头列表。
        var headers: [(String, String)] = []
        var headerHost: String?
        for key in ws.keys.sorted() where key.hasPrefix("headers.") {
            let name = String(key.dropFirst("headers.".count))
            let value = ws[key] ?? ""
            guard !name.isEmpty else { continue }
            if name.lowercased() == "host" {
                // Host 覆盖请求行里的 Host（mihomo: request.Host = header）。
                headerHost = value
                continue
            }
            headers.append((name, value))
        }

        var host = headerHost ?? ""
        if host.isEmpty {
            host = (config["ws-host"] ?? "").trimmingCharacters(in: .whitespaces)
        }
        if host.isEmpty { host = sni.isEmpty ? server : sni }

        // early data 的两个来源：ws-opts 字段 / path 的 `?ed=N`（Xray 约定）。
        var maxEarlyData = Int((ws["max-early-data"]
            ?? config["max-early-data"] ?? "")
            .trimmingCharacters(in: .whitespaces)) ?? 0
        var headerName = (ws["early-data-header-name"]
            ?? config["early-data-header-name"] ?? "")
            .trimmingCharacters(in: .whitespaces)
        (path, maxEarlyData, headerName) = applyEdQuery(
            path: path, maxEarlyData: maxEarlyData, headerName: headerName)

        let httpUpgrade = ["true", "1", "yes"].contains(
            (ws["v2ray-http-upgrade"] ?? config["v2ray-http-upgrade"] ?? "")
                .trimmingCharacters(in: .whitespaces).lowercased())
        let httpUpgradeFastOpen = httpUpgrade && ["true", "1", "yes"].contains(
            (ws["v2ray-http-upgrade-fast-open"] ?? config["v2ray-http-upgrade-fast-open"] ?? "")
                .trimmingCharacters(in: .whitespaces).lowercased())

        return WebSocketOptions(path: path, host: host, headers: headers,
                                maxEarlyData: maxEarlyData,
                                earlyDataHeaderName: headerName,
                                httpUpgrade: httpUpgrade,
                                httpUpgradeFastOpen: httpUpgradeFastOpen)
    }

    /// 头名/头值里是否含 CR 或 LF（请求头注入）。
    ///
    /// 不能写成 `value.contains("\r")`：Swift 把 CRLF 当成一个 Character，
    /// 单个 CR 查不到，会漏掉 `\r\n` 这种真实注入形态。
    static func hasLineBreak(_ value: String) -> Bool {
        value.utf8.contains(0x0D) || value.utf8.contains(0x0A)
    }

    /// path 里的 `?ed=N`：取 N 作为 max-early-data，并强制用
    /// `Sec-WebSocket-Protocol` 头（Xray 的 ws 早数据形态），然后从 query 里删掉。
    static func applyEdQuery(path: String, maxEarlyData: Int,
                             headerName: String) -> (String, Int, String) {
        guard let questionMark = path.firstIndex(of: "?") else {
            return (path, maxEarlyData, headerName)
        }
        let query = String(path[path.index(after: questionMark)...])
        var kept: [String] = []
        var edValue: Int?
        for part in query.split(separator: "&", omittingEmptySubsequences: false) {
            if part.hasPrefix("ed=") {
                edValue = Int(part.dropFirst("ed=".count))
                continue
            }
            kept.append(String(part))
        }
        guard let edValue else { return (path, maxEarlyData, headerName) }
        let rest = kept.filter { !$0.isEmpty }.joined(separator: "&")
        let base = String(path[..<questionMark])
        let rebuilt = rest.isEmpty ? base : base + "?" + rest
        return (rebuilt, edValue, "Sec-WebSocket-Protocol")
    }
}

/// 带 early data 的懒握手流。
///
/// 第一次写入时把首批字节（最多 `maxEarlyData`）编码进 Upgrade 请求，收到 101
/// 之后再建 `WebSocketStream`；剩余字节和后续写入都走正常 WebSocket 帧。
/// 握手失败会明确回给第一次写入的 completion，并让后续读写都失败。
final class WebSocketEarlyDataStream: ProxyStream, @unchecked Sendable {
    private let inner: ProxyStream
    private let options: WebSocketOptions
    private let queue: DispatchQueue
    private let lock = NSLock()

    private var stream: WebSocketStream?
    private var failed: Error?
    private var closed = false
    private var opening = false
    private var finishAfterOpen = false
    private var queuedSends: [(Data, (Error?) -> Void)] = []
    private var queuedReceives: [(Int, (Data?, Bool, Error?) -> Void)] = []
    private var onFailureStorage: ((Error) -> Void)?

    var onFailure: ((Error) -> Void)? {
        get { lock.lock(); defer { lock.unlock() }; return onFailureStorage }
        set {
            lock.lock()
            let error = failed
            onFailureStorage = newValue
            lock.unlock()
            if let error { newValue?(error) }
        }
    }

    init(inner: ProxyStream, options: WebSocketOptions, queue: DispatchQueue) {
        self.inner = inner
        self.options = options
        self.queue = queue
        inner.onFailure = { [weak self] error in self?.fail(error) }
    }

    // MARK: - ProxyStream

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        lock.lock()
        if let failed { lock.unlock(); completion(failed); return }
        if closed { lock.unlock(); completion(DialerError.transport("websocket 已关闭")); return }
        if let stream { lock.unlock(); stream.send(data, completion: completion); return }
        queuedSends.append((data, completion))
        let shouldOpen = !opening
        opening = true
        lock.unlock()
        if shouldOpen { open() }
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        lock.lock()
        if let failed { lock.unlock(); completion(nil, false, failed); return }
        if closed { lock.unlock(); completion(nil, true, nil); return }
        if let stream { lock.unlock(); stream.receive(maximumLength: maximumLength,
                                                      completion: completion); return }
        // 不在首写前抢先用空 Data() 触发握手，等待首次 send()/finishSend() 带上真实 early data。
        queuedReceives.append((maximumLength, completion))
        lock.unlock()
    }

    func finishSend() {
        lock.lock()
        if let failed { lock.unlock(); return }
        if closed { lock.unlock(); return }
        if let stream { lock.unlock(); stream.finishSend(); return }
        finishAfterOpen = true
        let shouldOpen = !opening
        opening = true
        lock.unlock()
        if shouldOpen { open() }
    }

    func cancel() {
        lock.lock()
        guard !closed else { lock.unlock(); return }
        closed = true
        let stream = self.stream
        let sends = queuedSends
        let receives = queuedReceives
        queuedSends = []
        queuedReceives = []
        lock.unlock()
        if let stream { stream.cancel() } else { inner.cancel() }
        let error = DialerError.transport("websocket 已取消")
        for (_, completion) in sends { completion(error) }
        for (_, completion) in receives { completion(nil, false, error) }
    }

    // MARK: - 懒握手

    private func open() {
        lock.lock()
        let earlyLimit = options.maxEarlyData
        let first = queuedSends.first
        lock.unlock()
        // 只提前发第一批写入的前 N 字节；没有待写数据就发空 early data。
        let early = first.map { Data($0.0.prefix(earlyLimit)) } ?? Data()
        WebSocket.handshake(conn: inner, options: options, earlyData: early,
                            queue: queue) { [weak self] result in
            guard let self else { return }
            switch result {
            case .failure(let error):
                self.fail(error)
            case .success(let stream):
                self.finishOpen(stream: stream, earlyCount: early.count)
            }
        }
    }

    private func finishOpen(stream: WebSocketStream, earlyCount: Int) {
        lock.lock()
        guard failed == nil, !closed else {
            lock.unlock()
            stream.cancel()
            return
        }
        self.stream = stream
        stream.onFailure = { [weak self] error in self?.fail(error) }
        let sends = queuedSends
        let receives = queuedReceives
        let finish = finishAfterOpen
        queuedSends = []
        queuedReceives = []
        lock.unlock()

        if !sends.isEmpty {
            let (data, completion) = sends[0]
            let remainder = Data(data.dropFirst(earlyCount))
            if remainder.isEmpty {
                completion(nil)
            } else {
                stream.send(remainder, completion: completion)
            }
            for (data, completion) in sends.dropFirst() {
                stream.send(data, completion: completion)
            }
        }
        for (maximumLength, completion) in receives {
            stream.receive(maximumLength: maximumLength, completion: completion)
        }
        if finish { stream.finishSend() }
    }

    private func fail(_ error: Error) {
        lock.lock()
        guard failed == nil, !closed else { lock.unlock(); return }
        failed = error
        let sends = queuedSends
        let receives = queuedReceives
        let handler = onFailureStorage
        queuedSends = []
        queuedReceives = []
        lock.unlock()
        for (_, completion) in sends { completion(error) }
        for (_, completion) in receives { completion(nil, false, error) }
        handler?(error)
    }
}

/// 一条 WebSocket 连接上的字节流。
final class WebSocketStream: ProxyStream, @unchecked Sendable {
    private let inner: ProxyStream
    private let queue: DispatchQueue
    private let work = DispatchQueue(label: "sdp.ws.stream")

    /// 未解析的帧字节（握手后可能已经有第一批）
    private var raw: Data
    /// 已解析、待交付的数据帧载荷
    private var inflow = Data()

    private var pendingReceive: ((Data?, Bool, Error?) -> Void)?
    private var pendingMaximum = 0
    private var eof = false
    private var failure: Error?
    private var closed = false
    private var reading = false

    private static let highWatermark = 256 * 1024
    private static let readChunk = 64 * 1024

    var onFailure: ((Error) -> Void)?

    init(inner: ProxyStream, prefix: Data, queue: DispatchQueue) {
        self.inner = inner
        self.queue = queue
        self.raw = prefix
        inner.onFailure = { [weak self] error in
            guard let self else { return }
            self.work.async { self.fail(error) }
        }
    }

    // MARK: - ProxyStream

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        work.async {
            if let failure = self.failure { completion(failure); return }
            if self.closed || self.eof {
                completion(DialerError.transport("websocket 已关闭")); return
            }
            guard !data.isEmpty else { completion(nil); return }
            var out = Data()
            var rest = data
            while !rest.isEmpty {
                let n = min(rest.count, 32 * 1024)
                out.append(Self.frame(rest.prefix(n)))
                rest.removeFirst(n)
            }
            self.inner.send(out) { err in
                completion(err.map { DialerError.transport("websocket 发送失败：\($0)") })
            }
        }
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        work.async {
            if let failure = self.failure { completion(nil, false, failure); return }
            if self.closed { completion(nil, false, DialerError.transport("websocket 已取消")); return }
            if !self.inflow.isEmpty {
                let n = min(self.inflow.count, max(1, maximumLength))
                let chunk = Data(self.inflow.prefix(n))
                self.inflow.removeFirst(n)
                completion(chunk, false, nil)
                self.pump()
                return
            }
            if self.eof {
                completion(nil, true, nil)
                return
            }
            self.pendingReceive = completion
            self.pendingMaximum = maximumLength
            self.pump()
        }
    }

    func finishSend() {
        work.async {
            guard !self.closed else { return }
            // 先发 close 帧，再 FIN（ProxyStream 的发送保序）
            self.inner.send(Self.frame(Data(), opcode: 0x8)) { _ in }
            self.inner.finishSend()
        }
    }

    func cancel() {
        work.async {
            guard !self.closed else { return }
            self.closed = true
            self.reading = false
            let pending = self.pendingReceive
            self.pendingReceive = nil
            self.inner.cancel()
            pending?(nil, false, DialerError.transport("websocket 已取消"))
        }
    }

    // MARK: - 收帧

    private func pump() {
        guard !closed, failure == nil, !eof else { return }
        if pendingReceive == nil && inflow.count >= Self.highWatermark { return }
        if reading { return }
        reading = true
        parseLoop()
    }

    private func parseLoop() {
        while true {
            guard !closed, failure == nil else { return }
            let start = raw.startIndex
            guard raw.count >= 2 else { return readMore() }
            let b0 = raw[start]
            let b1 = raw[start + 1]
            let opcode = b0 & 0x0f
            let masked = (b1 & 0x80) != 0
            var length = Int(b1 & 0x7f)
            var headerLength = 2
            if length == 126 {
                guard raw.count >= headerLength + 2 else { return readMore() }
                length = Int(raw[start + 2]) << 8 | Int(raw[start + 3])
                headerLength += 2
            } else if length == 127 {
                guard raw.count >= headerLength + 8 else { return readMore() }
                var value: UInt64 = 0
                for i in 0..<8 {
                    value = value << 8 | UInt64(raw[start + 2 + i])
                }
                guard value <= 16 * 1024 * 1024 else {
                    fail(DialerError.transport("websocket 帧过大：\(value)"))
                    return
                }
                length = Int(value)
                headerLength += 8
            }
            var maskKey: [UInt8] = []
            if masked {
                guard raw.count >= headerLength + 4 else { return readMore() }
                maskKey = (0..<4).map { raw[start + headerLength + $0] }
                headerLength += 4
            }
            guard raw.count >= headerLength + length else { return readMore() }
            var payload = Data(raw[(start + headerLength)..<(start + headerLength + length)])
            raw.removeFirst(headerLength + length)
            if masked { payload = Self.unmask(payload, key: maskKey) }

            switch opcode {
            case 0x8:                       // close
                eof = true
                reading = false
                deliver()
                return
            case 0x9:                       // ping → pong
                sendControl(opcode: 0xA, payload: payload)
            case 0xA:                       // pong
                break
            default:                        // text/binary/continuation
                inflow.append(payload)
                deliver()
                if pendingReceive == nil && inflow.count >= Self.highWatermark {
                    reading = false
                    return
                }
            }
        }
    }

    private func readMore() {
        inner.receive(maximumLength: Self.readChunk) { [weak self] data, isDone, err in
            guard let self else { return }
            self.work.async {
                guard !self.closed, self.failure == nil else { return }
                if let err {
                    self.fail(DialerError.transport("\(err)"))
                    return
                }
                if let data, !data.isEmpty {
                    self.raw.append(data)
                    self.parseLoop()
                    return
                }
                if isDone {
                    self.eof = true
                    self.reading = false
                    self.deliver()
                } else {
                    self.parseLoop()
                }
            }
        }
    }

    private func deliver() {
        guard let completion = pendingReceive else { return }
        if !inflow.isEmpty {
            let n = min(inflow.count, max(1, pendingMaximum))
            let chunk = Data(inflow.prefix(n))
            inflow.removeFirst(n)
            pendingReceive = nil
            completion(chunk, false, nil)
        } else if eof {
            pendingReceive = nil
            completion(nil, true, nil)
        }
    }

    private func fail(_ error: Error) {
        guard failure == nil, !closed else { return }
        failure = error
        reading = false
        let pending = pendingReceive
        pendingReceive = nil
        pending?(nil, false, error)
        onFailure?(error)
    }

    // MARK: - 帧编解码

    private static func frame(_ data: Data, opcode: UInt8 = 0x2) -> Data {
        var out = Data()
        out.append(0x80 | opcode)          // FIN + opcode
        let n = data.count
        if n <= 125 {
            out.append(0x80 | UInt8(n))    // MASK + 长度
        } else if n <= 65535 {
            out.append(0x80 | 126)
            out.append(UInt8(n >> 8))
            out.append(UInt8(n & 0xff))
        } else {
            out.append(0x80 | 127)
            for shift in stride(from: 56, through: 0, by: -8) {
                out.append(UInt8((UInt64(n) >> UInt64(shift)) & 0xff))
            }
        }
        let mask = [UInt8](SSRandom.bytes(4))
        out.append(contentsOf: mask)
        var masked = [UInt8](repeating: 0, count: n)
        let bytes = [UInt8](data)
        for i in 0..<n { masked[i] = bytes[i] ^ mask[i & 3] }
        out.append(contentsOf: masked)
        return out
    }

    private static func unmask(_ data: Data, key: [UInt8]) -> Data {
        var out = [UInt8](repeating: 0, count: data.count)
        let bytes = [UInt8](data)
        for i in 0..<bytes.count { out[i] = bytes[i] ^ key[i & 3] }
        return Data(out)
    }

    private func sendControl(opcode: UInt8, payload: Data) {
        guard !closed, !eof else { return }
        inner.send(Self.frame(payload, opcode: opcode)) { _ in }
    }
}

/// HTTPUpgrade 握手完成后的裸字节流（保留响应头之后的 leftover 字节）。
final class HTTPUpgradeRawStream: ProxyStream, @unchecked Sendable {
    private let inner: ProxyStream
    private let lock = NSLock()
    private var prefix: Data

    var onFailure: ((Error) -> Void)? {
        get { inner.onFailure }
        set { inner.onFailure = newValue }
    }

    init(inner: ProxyStream, prefix: Data) {
        self.inner = inner
        self.prefix = prefix
    }

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        inner.send(data, completion: completion)
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        lock.lock()
        if !prefix.isEmpty {
            let n = min(prefix.count, max(1, maximumLength))
            let chunk = Data(prefix.prefix(n))
            prefix.removeFirst(n)
            lock.unlock()
            completion(chunk, false, nil)
            return
        }
        lock.unlock()
        inner.receive(maximumLength: maximumLength, completion: completion)
    }

    func finishSend() { inner.finishSend() }
    func cancel() { inner.cancel() }
}

/// `v2ray-http-upgrade-fast-open` 懒握手流：首包随 HTTPUpgrade 请求一并发出，
/// 首次 `receive` 时读取并校验 101 响应头后再交付裸字节。
final class HTTPUpgradeFastOpenStream: ProxyStream, @unchecked Sendable {
    private let inner: ProxyStream
    private let options: WebSocketOptions
    private let queue: DispatchQueue
    private let work = DispatchQueue(label: "sdp.httpupgrade.fastopen")
    private var requestSent = false
    private var responseValidated = false
    private var validatingResponse = false
    private var prefix = Data()
    private var pendingReceives: [(Int, (Data?, Bool, Error?) -> Void)] = []
    private var closed = false
    private var failure: Error?

    var onFailure: ((Error) -> Void)?

    init(inner: ProxyStream, options: WebSocketOptions, queue: DispatchQueue) {
        self.inner = inner
        self.options = options
        self.queue = queue
        inner.onFailure = { [weak self] err in
            guard let self else { return }
            self.work.async { self.fail(err) }
        }
    }

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        work.async {
            if let failure = self.failure { completion(failure); return }
            if self.closed { completion(DialerError.transport("httpupgrade 已关闭")); return }
            if !self.requestSent {
                self.requestSent = true
                var packet = WebSocket.makeHTTPUpgradeRequest(options: self.options)
                packet.append(data)
                self.inner.send(packet, completion: completion)
            } else {
                self.inner.send(data, completion: completion)
            }
        }
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        work.async {
            if let failure = self.failure { completion(nil, false, failure); return }
            if self.closed { completion(nil, false, DialerError.transport("httpupgrade 已取消")); return }
            if self.responseValidated {
                self.deliverOrForward(maximumLength: maximumLength, completion: completion)
                return
            }
            self.pendingReceives.append((maximumLength, completion))
            guard !self.validatingResponse else { return }
            self.validatingResponse = true
            // 若还没发请求，先发 Upgrade 请求再读 101
            if !self.requestSent {
                self.requestSent = true
                let req = WebSocket.makeHTTPUpgradeRequest(options: self.options)
                self.inner.send(req) { [weak self] err in
                    guard let self else { return }
                    self.work.async {
                        if let err { self.fail(err); return }
                        self.readResponseHead()
                    }
                }
            } else {
                self.readResponseHead()
            }
        }
    }

    func finishSend() {
        work.async {
            guard !self.closed else { return }
            if !self.requestSent {
                self.requestSent = true
                let req = WebSocket.makeHTTPUpgradeRequest(options: self.options)
                self.inner.send(req) { [weak self] _ in
                    self?.inner.finishSend()
                }
            } else {
                self.inner.finishSend()
            }
        }
    }

    func cancel() {
        work.async {
            guard !self.closed else { return }
            self.closed = true
            let err = DialerError.transport("httpupgrade 已取消")
            let receives = self.pendingReceives
            self.pendingReceives.removeAll()
            self.inner.cancel()
            for (_, cb) in receives { cb(nil, false, err) }
        }
    }

    private func readResponseHead() {
        StreamRead.until(stream: inner, marker: Data("\r\n\r\n".utf8),
                         limit: 32 * 1024) { [weak self] result in
            guard let self else { return }
            self.work.async {
                guard !self.closed, self.failure == nil else { return }
                switch result {
                case .failure(let err):
                    self.fail(err)
                case .success(let (head, leftover)):
                    do {
                        try WebSocket.validateHTTPUpgradeHandshake(head: head)
                        self.responseValidated = true
                        self.prefix = leftover
                        let queued = self.pendingReceives
                        self.pendingReceives.removeAll()
                        for (maxLen, cb) in queued {
                            self.deliverOrForward(maximumLength: maxLen, completion: cb)
                        }
                    } catch {
                        self.fail(error)
                    }
                }
            }
        }
    }

    private func deliverOrForward(maximumLength: Int,
                                  completion: @escaping (Data?, Bool, Error?) -> Void) {
        if !prefix.isEmpty {
            let n = min(prefix.count, max(1, maximumLength))
            let chunk = Data(prefix.prefix(n))
            prefix.removeFirst(n)
            completion(chunk, false, nil)
            return
        }
        inner.receive(maximumLength: maximumLength, completion: completion)
    }

    private func fail(_ error: Error) {
        guard failure == nil, !closed else { return }
        failure = error
        let receives = pendingReceives
        pendingReceives.removeAll()
        inner.cancel()
        for (_, cb) in receives { cb(nil, false, error) }
        onFailure?(error)
    }
}
