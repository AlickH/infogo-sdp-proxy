import Foundation
import Network
import CryptoKit

// MARK: - 配置与安全策略

/// Clash / mihomo 兼容外部控制 API（`external-controller`）配置。
///
/// 安全红线：绑定地址非回环（非 `127.0.0.1` / `::1` / `localhost`）且 `secret` 为空时，
/// 强制拒绝非回环监听并回退至 `127.0.0.1`，绝不暴露无鉴权控制面。
struct ExternalControllerSettings: Equatable, Sendable {
    var bindHost: String = "127.0.0.1"
    var port: UInt16 = 0
    var secret: String = ""

    var enabled: Bool { port > 0 }
    var isLoopback: Bool { Self.isLoopbackHost(bindHost) }

    static func isLoopbackHost(_ raw: String) -> Bool {
        let h = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            .trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
            .lowercased()
        return h == "127.0.0.1" || h == "::1" || h == "localhost"
    }

    static func parse(address: String?, secret: String?)
        -> (settings: ExternalControllerSettings, issues: [String])
    {
        var settings = ExternalControllerSettings()
        var issues: [String] = []
        let trimmedSecret = (secret ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        settings.secret = trimmedSecret

        let rawAddr = (address ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        guard !rawAddr.isEmpty else {
            return (settings, issues)
        }

        let host: String
        let portStr: String
        if rawAddr.hasPrefix("[") {
            // [::1]:9090
            guard let closeBracket = rawAddr.firstIndex(of: "]") else {
                issues.append("external-controller 地址无效：\(rawAddr)")
                return (settings, issues)
            }
            host = String(rawAddr[rawAddr.index(after: rawAddr.startIndex)..<closeBracket])
            let rest = rawAddr[rawAddr.index(after: closeBracket)...]
            guard rest.hasPrefix(":") else {
                issues.append("external-controller 缺少端口：\(rawAddr)")
                return (settings, issues)
            }
            portStr = String(rest.dropFirst())
        } else if rawAddr.hasPrefix(":") {
            // :9090 → 通配非回环，后续会被无 secret 策略拦截回退
            host = "0.0.0.0"
            portStr = String(rawAddr.dropFirst())
        } else if let colon = rawAddr.lastIndex(of: ":") {
            host = String(rawAddr[..<colon])
            portStr = String(rawAddr[rawAddr.index(after: colon)...])
        } else {
            issues.append("external-controller 缺少端口：\(rawAddr)")
            return (settings, issues)
        }

        guard let portNum = Int(portStr), (1...65535).contains(portNum) else {
            issues.append("external-controller 端口无效：\(portStr)")
            return (settings, issues)
        }

        let cleanHost = host.trimmingCharacters(in: .whitespacesAndNewlines)
        var effectiveHost = cleanHost.isEmpty ? "0.0.0.0" : cleanHost
        if !isLoopbackHost(effectiveHost) && trimmedSecret.isEmpty {
            issues.append("外部控制面非回环地址 \(effectiveHost) 必须设置 secret；已拒绝并回退回环 127.0.0.1")
            effectiveHost = "127.0.0.1"
        }

        settings.bindHost = effectiveHost
        settings.port = UInt16(portNum)
        return (settings, issues)
    }
}

// MARK: - 后端抽象（便于解耦运行态与单元测试）

protocol ExternalControllerBackend: AnyObject {
    func getConfigs() -> [String: Any]
    func patchConfigs(_ patch: [String: Any]) -> String?
    func getProxies() -> [String: Any]
    func getProxy(named name: String) -> [String: Any]?
    func selectProxy(group: String, member: String) -> (status: Int, error: String?)
    func testProxyDelay(name: String, url: String, timeoutMs: Int,
                        completion: @escaping @Sendable (Result<Int, Error>) -> Void)
    func getRules() -> [[String: Any]]
    func getConnections() -> [String: Any]
    func closeAllConnections()
    func closeConnection(id: String) -> Bool
    func currentTrafficBytes() -> (up: UInt64, down: UInt64)
}

// MARK: - HTTP/1.1 & WebSocket 路由（纯逻辑，可直接单测）

struct ExternalHTTPRequest: Sendable {
    let method: String
    let path: String
    let queryItems: [String: String]
    let headers: [String: String] // 小写键
    let body: Data

    var isWebSocketUpgrade: Bool {
        (headers["upgrade"]?.lowercased() == "websocket")
            && (headers["sec-websocket-key"] != nil)
    }

    static func parse(_ raw: Data) -> ExternalHTTPRequest? {
        let sep = Data([0x0D, 0x0A, 0x0D, 0x0A])
        guard let range = raw.range(of: sep) else { return nil }
        guard let headText = String(data: raw[..<range.lowerBound], encoding: .utf8) else { return nil }
        let lines = headText.components(separatedBy: "\r\n")
        guard let requestLine = lines.first else { return nil }
        let parts = requestLine.split(separator: " ", maxSplits: 2)
        guard parts.count >= 2 else { return nil }
        let method = String(parts[0]).uppercased()
        let rawTarget = String(parts[1])

        let pathPart: String
        var queryItems: [String: String] = [:]
        if let qIdx = rawTarget.firstIndex(of: "?") {
            pathPart = String(rawTarget[..<qIdx])
            let qStr = String(rawTarget[rawTarget.index(after: qIdx)...])
            for pair in qStr.split(separator: "&") {
                let kv = pair.split(separator: "=", maxSplits: 1)
                let k = String(kv[0]).removingPercentEncoding ?? String(kv[0])
                let v = kv.count > 1 ? (String(kv[1]).removingPercentEncoding ?? String(kv[1])) : ""
                queryItems[k] = v
            }
        } else {
            pathPart = rawTarget
        }

        var headers: [String: String] = [:]
        for line in lines.dropFirst() {
            guard let colon = line.firstIndex(of: ":") else { continue }
            let k = line[..<colon].trimmingCharacters(in: .whitespaces).lowercased()
            let v = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
            headers[k] = v
        }

        let body = Data(raw[range.upperBound...])
        return ExternalHTTPRequest(
            method: method,
            path: pathPart,
            queryItems: queryItems,
            headers: headers,
            body: body
        )
    }

    /// 解析 `Content-Length` 头：缺失返回 0；非法（非数字、负数或超过上限）返回 nil。
    static func parseContentLength(fromHeaderText headStr: String,
                                   maxBodyBytes: Int = 1_048_576) -> Int? {
        for line in headStr.components(separatedBy: "\r\n") {
            if line.lowercased().hasPrefix("content-length:"),
               let colon = line.firstIndex(of: ":") {
                let raw = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
                guard let val = Int(raw), val >= 0, val <= maxBodyBytes else {
                    return nil
                }
                return val
            }
        }
        return 0
    }
}

struct ExternalHTTPResponse: Sendable {
    let status: Int
    let reason: String
    let contentType: String?
    let body: Data
    let extraHeaders: [(String, String)]

    static func json(_ status: Int, _ object: Any) -> ExternalHTTPResponse {
        let data = (try? JSONSerialization.data(withJSONObject: object, options: [.sortedKeys]))
            ?? Data("{}".utf8)
        return ExternalHTTPResponse(
            status: status,
            reason: Self.reasonPhrase(status),
            contentType: "application/json; charset=utf-8",
            body: data,
            extraHeaders: []
        )
    }

    static func empty(_ status: Int) -> ExternalHTTPResponse {
        ExternalHTTPResponse(
            status: status,
            reason: Self.reasonPhrase(status),
            contentType: nil,
            body: Data(),
            extraHeaders: []
        )
    }

    static func reasonPhrase(_ status: Int) -> String {
        switch status {
        case 101: return "Switching Protocols"
        case 200: return "OK"
        case 204: return "No Content"
        case 400: return "Bad Request"
        case 401: return "Unauthorized"
        case 404: return "Not Found"
        case 405: return "Method Not Allowed"
        case 500: return "Internal Server Error"
        case 504: return "Gateway Timeout"
        default: return "Error"
        }
    }

    func serialize() -> Data {
        var head = "HTTP/1.1 \(status) \(reason)\r\n"
        head += "Access-Control-Allow-Origin: *\r\n"
        head += "Access-Control-Allow-Methods: GET, POST, PUT, PATCH, DELETE, OPTIONS\r\n"
        head += "Access-Control-Allow-Headers: Authorization, Content-Type\r\n"
        if let contentType {
            head += "Content-Type: \(contentType)\r\n"
        }
        for (k, v) in extraHeaders {
            head += "\(k): \(v)\r\n"
        }
        if status != 101 {
            head += "Content-Length: \(body.count)\r\n"
            head += "Connection: close\r\n"
        }
        head += "\r\n"
        var out = Data(head.utf8)
        out.append(body)
        return out
    }
}

enum ExternalControllerAction: Sendable {
    case http(ExternalHTTPResponse)
    case webSocketTraffic(handshake: Data)
    case webSocketLogs(handshake: Data)
}

final class ExternalControllerRouter: @unchecked Sendable {
    private let lock = NSLock()
    private var secret: String
    private weak var backend: ExternalControllerBackend?

    static let wsMagicGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

    init(secret: String, backend: ExternalControllerBackend?) {
        self.secret = secret
        self.backend = backend
    }

    func update(secret: String, backend: ExternalControllerBackend?) {
        lock.lock()
        self.secret = secret
        self.backend = backend
        lock.unlock()
    }

    /// 校验鉴权：OPTIONS 预检免鉴权；HTTP 校验 Bearer，WebSocket 额外支持 `?token=`。
    func isAuthorized(_ req: ExternalHTTPRequest) -> Bool {
        lock.lock()
        let expected = secret
        lock.unlock()
        guard !expected.isEmpty else { return true }
        if req.method == "OPTIONS" { return true }
        if let auth = req.headers["authorization"] {
            let parts = auth.split(separator: " ", maxSplits: 1)
            if parts.count == 2,
               parts[0].lowercased() == "bearer",
               String(parts[1]) == expected {
                return true
            }
        }
        if req.isWebSocketUpgrade, let token = req.queryItems["token"], token == expected {
            return true
        }
        return false
    }

    /// RFC 6455 Sec-WebSocket-Accept 计算与 101 响应构造。
    static func webSocketHandshakeResponse(key: String) -> Data {
        let digest = Insecure.SHA1.hash(data: Data((key + wsMagicGUID).utf8))
        let accept = Data(digest).base64EncodedString()
        let resp = ExternalHTTPResponse(
            status: 101,
            reason: "Switching Protocols",
            contentType: nil,
            body: Data(),
            extraHeaders: [
                ("Upgrade", "websocket"),
                ("Connection", "Upgrade"),
                ("Sec-WebSocket-Accept", accept),
            ]
        )
        return resp.serialize()
    }

    /// 编码 RFC 6455 服务端未掩码文本帧（FIN=1, opcode=0x1）。
    static func encodeWebSocketTextFrame(_ text: String) -> Data {
        let payload = Data(text.utf8)
        var frame = Data(capacity: payload.count + 10)
        frame.append(0x81) // FIN + text
        let len = payload.count
        if len < 126 {
            frame.append(UInt8(len))
        } else if len <= 0xFFFF {
            frame.append(126)
            frame.append(UInt8((len >> 8) & 0xFF))
            frame.append(UInt8(len & 0xFF))
        } else {
            frame.append(127)
            let len64 = UInt64(len)
            for shift in stride(from: 56, through: 0, by: -8) {
                frame.append(UInt8((len64 >> shift) & 0xFF))
            }
        }
        frame.append(payload)
        return frame
    }

    func handle(_ req: ExternalHTTPRequest,
                completion: @escaping @Sendable (ExternalControllerAction) -> Void) {
        if req.method == "OPTIONS" {
            completion(.http(.empty(204)))
            return
        }
        guard isAuthorized(req) else {
            completion(.http(.json(401, ["message": "Unauthorized"])))
            return
        }

        lock.lock()
        let backend = self.backend
        lock.unlock()

        let path = req.path.hasSuffix("/") && req.path.count > 1
            ? String(req.path.dropLast())
            : req.path

        // WebSocket 端点：/traffic 与 /logs
        if req.method == "GET", req.isWebSocketUpgrade,
           let wsKey = req.headers["sec-websocket-key"] {
            if path == "/traffic" {
                completion(.webSocketTraffic(handshake: Self.webSocketHandshakeResponse(key: wsKey)))
                return
            }
            if path == "/logs" {
                completion(.webSocketLogs(handshake: Self.webSocketHandshakeResponse(key: wsKey)))
                return
            }
        }

        // GET /version
        if req.method == "GET", path == "/version" {
            completion(.http(.json(200, ["version": "Flame-2.0.0", "meta": true])))
            return
        }

        guard let backend else {
            completion(.http(.json(500, ["message": "Controller backend unavailable"])))
            return
        }

        // GET / PATCH /configs
        if path == "/configs" {
            if req.method == "GET" {
                completion(.http(.json(200, backend.getConfigs())))
                return
            }
            if req.method == "PATCH" {
                guard let obj = (try? JSONSerialization.jsonObject(with: req.body)) as? [String: Any] else {
                    completion(.http(.json(400, ["message": "Invalid JSON body"])))
                    return
                }
                if let err = backend.patchConfigs(obj) {
                    completion(.http(.json(400, ["message": err])))
                } else {
                    completion(.http(.empty(204)))
                }
                return
            }
            completion(.http(.json(405, ["message": "Method Not Allowed"])))
            return
        }

        // /proxies, /proxies/:name, /proxies/:name/delay
        if path == "/proxies", req.method == "GET" {
            completion(.http(.json(200, ["proxies": backend.getProxies()])))
            return
        }
        if path.hasPrefix("/proxies/") {
            let sub = String(path.dropFirst("/proxies/".count))
            if sub.hasSuffix("/delay"), req.method == "GET" {
                let rawName = String(sub.dropLast("/delay".count))
                let name = rawName.removingPercentEncoding ?? rawName
                let url = req.queryItems["url"] ?? "http://www.gstatic.com/generate_204"
                let timeoutMs = Int(req.queryItems["timeout"] ?? "") ?? 5000
                backend.testProxyDelay(name: name, url: url, timeoutMs: max(500, min(timeoutMs, 30_000))) { result in
                    switch result {
                    case .success(let ms):
                        completion(.http(.json(200, ["delay": ms])))
                    case .failure(let err):
                        completion(.http(.json(504, ["message": err.localizedDescription])))
                    }
                }
                return
            }
            let name = sub.removingPercentEncoding ?? sub
            if req.method == "GET" {
                if let proxy = backend.getProxy(named: name) {
                    completion(.http(.json(200, proxy)))
                } else {
                    completion(.http(.json(404, ["message": "Proxy not found"])))
                }
                return
            }
            if req.method == "PUT" {
                guard let obj = (try? JSONSerialization.jsonObject(with: req.body)) as? [String: Any],
                      let member = obj["name"] as? String, !member.isEmpty else {
                    completion(.http(.json(400, ["message": "Missing target name"])))
                    return
                }
                let res = backend.selectProxy(group: name, member: member)
                if let err = res.error {
                    completion(.http(.json(res.status, ["message": err])))
                } else {
                    completion(.http(.empty(res.status)))
                }
                return
            }
            completion(.http(.json(405, ["message": "Method Not Allowed"])))
            return
        }

        // GET /rules
        if path == "/rules", req.method == "GET" {
            completion(.http(.json(200, ["rules": backend.getRules()])))
            return
        }

        // /connections & /connections/:id
        if path == "/connections" {
            if req.method == "GET" {
                completion(.http(.json(200, backend.getConnections())))
                return
            }
            if req.method == "DELETE" {
                backend.closeAllConnections()
                completion(.http(.empty(204)))
                return
            }
            completion(.http(.json(405, ["message": "Method Not Allowed"])))
            return
        }
        if path.hasPrefix("/connections/"), req.method == "DELETE" {
            let rawID = String(path.dropFirst("/connections/".count))
            let id = rawID.removingPercentEncoding ?? rawID
            if backend.closeConnection(id: id) {
                completion(.http(.empty(204)))
            } else {
                completion(.http(.json(404, ["message": "Connection not found"])))
            }
            return
        }

        completion(.http(.json(404, ["message": "Not Found"])))
    }
}

// MARK: - 网络监听与 WebSocket 推送服务

final class ExternalController: @unchecked Sendable {
    static let shared = ExternalController()

    private let lock = NSLock()
    private var settings = ExternalControllerSettings()
    private var listener: NWListener?
    private weak var backend: ExternalControllerBackend?
    private let router = ExternalControllerRouter(secret: "", backend: nil)
    private let queue = DispatchQueue(label: "com.alick.flame.external-controller", qos: .utility)

    private var trafficClients: [ObjectIdentifier: NWConnection] = [:]
    private var trafficTimer: DispatchSourceTimer?
    private var lastTrafficSample: (up: UInt64, down: UInt64) = (0, 0)

    private var logClients: [ObjectIdentifier: NWConnection] = [:]

    private init() {}

    func currentSettings() -> ExternalControllerSettings {
        lock.lock(); defer { lock.unlock() }
        return settings
    }

    func configure(address: String?, secret: String?, backend: ExternalControllerBackend?) {
        let parsed = ExternalControllerSettings.parse(address: address, secret: secret)
        for issue in parsed.issues {
            Diag.log("controller", issue)
        }
        let next = parsed.settings
        lock.lock()
        let changed = (next != settings) || (self.backend !== backend)
        let wasRunning = listener != nil
        settings = next
        self.backend = backend
        lock.unlock()

        router.update(secret: next.secret, backend: backend)

        if !next.enabled {
            if wasRunning { stop() }
            return
        }
        if changed || !wasRunning {
            stop()
            startListener(next)
        }
    }

    func stop() {
        lock.lock()
        let oldListener = listener
        listener = nil
        let tTimer = trafficTimer
        trafficTimer = nil
        let tClients = Array(trafficClients.values)
        trafficClients.removeAll()
        let lClients = Array(logClients.values)
        logClients.removeAll()
        lock.unlock()

        Diag.setStreamHandler(nil)
        tTimer?.cancel()
        oldListener?.cancel()
        for c in tClients { c.cancel() }
        for c in lClients { c.cancel() }
    }

    private func startListener(_ cfg: ExternalControllerSettings) {
        guard let port = NWEndpoint.Port(rawValue: cfg.port) else {
            Diag.log("controller", "外部控制面端口无效：\(cfg.port)")
            return
        }
        let params = NWParameters.tcp
        params.allowLocalEndpointReuse = true
        params.requiredLocalEndpoint = .hostPort(host: NWEndpoint.Host(cfg.bindHost), port: port)
        guard let newListener = try? NWListener(using: params) else {
            Diag.log("controller", "外部控制面监听 \(cfg.bindHost):\(cfg.port) 失败")
            return
        }
        let loopbackOnly = cfg.isLoopback
        newListener.stateUpdateHandler = { state in
            if case .failed(let err) = state {
                Diag.log("controller", "外部控制面监听异常：\(err.localizedDescription)")
            }
        }
        newListener.newConnectionHandler = { [weak self] conn in
            if loopbackOnly, !Self.isLoopbackEndpoint(conn.currentPath?.remoteEndpoint ?? conn.endpoint) {
                Diag.log("controller", "拒绝非回环控制面连接：\(conn.endpoint)")
                conn.cancel()
                return
            }
            conn.start(queue: self?.queue ?? .global())
            self?.receiveHTTPRequest(on: conn, buffer: Data())
        }
        newListener.start(queue: queue)
        lock.lock()
        listener = newListener
        lock.unlock()
        Diag.log("controller", "外部控制面监听 \(cfg.bindHost):\(cfg.port)"
                 + (cfg.secret.isEmpty ? "（仅回环无密钥）" : "（Bearer 鉴权已启用）"))
    }

    private func receiveHTTPRequest(on conn: NWConnection, buffer: Data) {
        conn.receive(minimumIncompleteLength: 1, maximumLength: 65536) { [weak self] data, _, isComplete, err in
            guard let self else { conn.cancel(); return }
            if err != nil { conn.cancel(); return }
            var acc = buffer
            if let data { acc.append(data) }
            if acc.count > 1_048_576 {
                conn.cancel()
                return
            }
            let sep = Data([0x0D, 0x0A, 0x0D, 0x0A])
            if let range = acc.range(of: sep) {
                // 检查 Content-Length 是否合法且已收齐
                let headStr = String(data: acc[..<range.lowerBound], encoding: .utf8) ?? ""
                guard let expectedBody = ExternalHTTPRequest.parseContentLength(fromHeaderText: headStr),
                      range.upperBound + expectedBody <= 1_048_576 else {
                    let bad = ExternalHTTPResponse.json(400, ["message": "Invalid Content-Length"]).serialize()
                    conn.send(content: bad, completion: .contentProcessed { _ in conn.cancel() })
                    return
                }
                let gotBody = acc.count - range.upperBound
                if gotBody >= expectedBody {
                    let full = Data(acc.prefix(range.upperBound + expectedBody))
                    self.dispatchParsedRequest(full, on: conn)
                    return
                }
            }
            if isComplete {
                if !acc.isEmpty {
                    self.dispatchParsedRequest(acc, on: conn)
                } else {
                    conn.cancel()
                }
                return
            }
            self.receiveHTTPRequest(on: conn, buffer: acc)
        }
    }

    private func dispatchParsedRequest(_ raw: Data, on conn: NWConnection) {
        guard let req = ExternalHTTPRequest.parse(raw) else {
            let bad = ExternalHTTPResponse.json(400, ["message": "Malformed HTTP request"]).serialize()
            conn.send(content: bad, completion: .contentProcessed { _ in conn.cancel() })
            return
        }
        router.handle(req) { [weak self] action in
            guard let self else { conn.cancel(); return }
            switch action {
            case .http(let resp):
                conn.send(content: resp.serialize(), completion: .contentProcessed { _ in
                    conn.cancel()
                })
            case .webSocketTraffic(let handshake):
                conn.send(content: handshake, completion: .contentProcessed { err in
                    if err != nil { conn.cancel(); return }
                    self.registerTrafficClient(conn)
                })
            case .webSocketLogs(let handshake):
                conn.send(content: handshake, completion: .contentProcessed { err in
                    if err != nil { conn.cancel(); return }
                    self.registerLogClient(conn)
                })
            }
        }
    }

    // MARK: - /traffic WebSocket

    private func registerTrafficClient(_ conn: NWConnection) {
        let key = ObjectIdentifier(conn)
        lock.lock()
        if trafficClients.isEmpty {
            lastTrafficSample = backend?.currentTrafficBytes() ?? (0, 0)
            let timer = DispatchSource.makeTimerSource(queue: queue)
            timer.schedule(deadline: .now() + 1, repeating: 1)
            timer.setEventHandler { [weak self] in
                self?.broadcastTrafficTick()
            }
            trafficTimer = timer
            timer.resume()
        }
        trafficClients[key] = conn
        lock.unlock()
        watchWebSocketClose(conn) { [weak self] in
            self?.removeTrafficClient(key)
        }
    }

    private func removeTrafficClient(_ key: ObjectIdentifier) {
        lock.lock()
        trafficClients.removeValue(forKey: key)
        let timerToCancel: DispatchSourceTimer? = trafficClients.isEmpty ? trafficTimer : nil
        if trafficClients.isEmpty { trafficTimer = nil }
        lock.unlock()
        timerToCancel?.cancel()
    }

    private func broadcastTrafficTick() {
        lock.lock()
        let clients = Array(trafficClients.values)
        let prev = lastTrafficSample
        let cur = backend?.currentTrafficBytes() ?? prev
        lastTrafficSample = cur
        lock.unlock()
        guard !clients.isEmpty else { return }

        let upDelta = cur.up >= prev.up ? (cur.up - prev.up) : 0
        let downDelta = cur.down >= prev.down ? (cur.down - prev.down) : 0
        let payload = "{\"up\":\(upDelta),\"down\":\(downDelta)}"
        let frame = ExternalControllerRouter.encodeWebSocketTextFrame(payload)
        for conn in clients {
            conn.send(content: frame, completion: .contentProcessed { [weak self] err in
                if err != nil {
                    conn.cancel()
                    self?.removeTrafficClient(ObjectIdentifier(conn))
                }
            })
        }
    }

    // MARK: - /logs WebSocket

    private func registerLogClient(_ conn: NWConnection) {
        let key = ObjectIdentifier(conn)
        lock.lock()
        let wasEmpty = logClients.isEmpty
        logClients[key] = conn
        lock.unlock()
        if wasEmpty {
            Diag.setStreamHandler { [weak self] level, tag, message in
                self?.broadcastLog(level: level, tag: tag, message: message)
            }
        }
        watchWebSocketClose(conn) { [weak self] in
            self?.removeLogClient(key)
        }
    }

    private func removeLogClient(_ key: ObjectIdentifier) {
        lock.lock()
        logClients.removeValue(forKey: key)
        let nowEmpty = logClients.isEmpty
        lock.unlock()
        if nowEmpty {
            Diag.setStreamHandler(nil)
        }
    }

    private func broadcastLog(level: Diag.Level, tag: String, message: String) {
        lock.lock()
        let clients = Array(logClients.values)
        lock.unlock()
        guard !clients.isEmpty else { return }
        let typeStr: String
        switch level {
        case .verbose: typeStr = "debug"
        case .info, .notify: typeStr = "info"
        case .warning: typeStr = "warning"
        case .error: typeStr = "error"
        }
        let obj: [String: Any] = ["type": typeStr, "payload": "[\(tag)] \(message)"]
        guard let data = try? JSONSerialization.data(withJSONObject: obj),
              let text = String(data: data, encoding: .utf8) else { return }
        let frame = ExternalControllerRouter.encodeWebSocketTextFrame(text)
        for conn in clients {
            conn.send(content: frame, completion: .contentProcessed { [weak self] err in
                if err != nil {
                    conn.cancel()
                    self?.removeLogClient(ObjectIdentifier(conn))
                }
            })
        }
    }

    private func watchWebSocketClose(_ conn: NWConnection, onClose: @escaping @Sendable () -> Void) {
        conn.receive(minimumIncompleteLength: 1, maximumLength: 4096) { [weak self] data, _, isComplete, err in
            if isComplete || err != nil {
                conn.cancel()
                onClose()
                return
            }
            if let data, let first = data.first, (first & 0x0F) == 0x08 {
                // 客户端发来 Close 帧
                conn.cancel()
                onClose()
                return
            }
            self?.watchWebSocketClose(conn, onClose: onClose)
        }
    }

    private static func isLoopbackEndpoint(_ endpoint: NWEndpoint) -> Bool {
        guard case .hostPort(let host, _) = endpoint else { return false }
        switch host {
        case .ipv4(let v4):
            return v4.rawValue.first == 127
        case .ipv6(let v6):
            let bytes = Array(v6.rawValue)
            return bytes == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
        case .name(let name, _):
            return ExternalControllerSettings.isLoopbackHost(name)
        @unknown default:
            return false
        }
    }
}
